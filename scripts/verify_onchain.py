"""Deterministic on-chain verification for ConditionalBequestVault (studionet).

Covers the deposit and bequest validation surface, the seal boundary, evidence
commitment verification (including a substituted hash), one satisfied and one
failed condition under real validator consensus, and the deterministic settlement
that pays the satisfied share and returns the remainder to the residual heir.

Usage (from the repository root):

  python scripts/verify_onchain.py
  python scripts/verify_onchain.py --address 0x...

Signing key resolution:
  1. STUDIONET_PRIVATE_KEY environment variable, or
  2. .wallets/studionet.json (gitignored) with a "private_key" field.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import genlayer_py as g
from genlayer_py import accounts

ROOT = Path(__file__).resolve().parents[1]
NETWORK = "studionet"
DEFAULT_CONTRACT = "contracts/conditional_bequest_vault.py"
DEFAULT_BASE = (
    "https://raw.githubusercontent.com/dhozil/conditional-bequest-vault/main/evidence"
)

VAULT_ID = "estate-2026"
WINDOW = 3600
AMOUNT = 10**16
MEMO = "Education and small-business fund for the Rahman family"

CONDITION_DEGREE = (
    "Aisha Rahman completes a recognised nursing degree before 1 January 2030."
)
CONDITION_SHOP = (
    "Bob Santoso opens a licensed bakery in Bandung before 1 January 2030."
)
DIPLOMA = "aisha-diploma.md"
PLAN = "bakery-business-plan.md"
WRONG_SHA = "a" * 64


def _load_private_key() -> str:
    key = os.environ.get("STUDIONET_PRIVATE_KEY", "").strip()
    if key:
        return key
    path = ROOT / ".wallets" / f"{NETWORK}.json"
    if not path.exists():
        raise SystemExit(
            f"No key found. Set STUDIONET_PRIVATE_KEY or create {path} with a "
            "private_key field."
        )
    return json.loads(path.read_text(encoding="utf-8"))["private_key"]


def _evidence_sha(name: str) -> str:
    """Hash the exact published bytes. The local file is the committed blob, so a
    machine without egress still commits the same hash the validators will see."""
    return hashlib.sha256((ROOT / "evidence" / name).read_bytes()).hexdigest()


class Harness:
    def __init__(self) -> None:
        self.account = accounts.create_account(_load_private_key())
        self.client = g.create_client(chain=g.studionet, account=self.account)
        self.alice = accounts.create_account()
        self.bob = accounts.create_account()
        self.executor = accounts.create_account()
        self.stranger = accounts.create_account()
        self.address = ""
        self.passed = 0
        self.failed = 0
        self.tx_hashes: list[str] = []
        self.fees = self.quota(self.client.estimate_transaction_fees)

    # -- plumbing -------------------------------------------------------------

    def quota(self, fn, *args, **kwargs):
        """Retry only transient failures: rate limits and short network blips."""
        last = None
        for attempt in range(20):
            try:
                return fn(*args, **kwargs)
            except Exception as exc:
                last = exc
                message = str(exc)
                if "Rate limit" in message or "rate limit" in message:
                    wait = 120 if "500 requests per hour" in message else 45
                    print(f"    [rate limited -> wait {wait}s]", flush=True)
                    time.sleep(wait)
                    continue
                if attempt < 2:
                    print(f"    [rpc error, retrying: {message[:120]}]", flush=True)
                    time.sleep(5 * (attempt + 1))
                    continue
                raise
        raise SystemExit(f"rpc call failed: {last}")

    def order(self, fn: str) -> list[str]:
        if not hasattr(self, "_schema"):
            self._schema = self.quota(self.client.get_contract_schema, self.address)
        return [p[0] for p in self._schema["methods"][fn]["params"]]

    def write(self, fn: str, *, account=None, value: int = 0, **kw):
        args = [kw.get(p) for p in self.order(fn)]
        tx = self.quota(
            self.client.write_contract,
            address=self.address,
            function_name=fn,
            account=account or self.account,
            value=value,
            leader_only=False,
            args=args,
            fees=self.fees,
        )
        receipt = self.quota(
            self.client.wait_for_transaction_receipt,
            tx,
            wait_until="decided",
            interval=5000,
            retries=180,
        )
        self.tx_hashes.append(tx)
        if fn in ("submit_evidence", "settle_vault", "revoke_vault"):
            print(f"    tx: {tx}", flush=True)
        return tx, receipt

    def read(self, fn: str, **kw):
        args = [kw.get(p) for p in self.order(fn)]
        return self.quota(
            self.client.read_contract, address=self.address, function_name=fn, args=args
        )

    def exec_result(self, receipt: dict) -> str:
        leader = (receipt.get("consensus_data") or {}).get("leader_receipt") or {}
        if isinstance(leader, list):
            leader = leader[0] if leader else {}
        return str(leader.get("execution_result", ""))

    def consensus_round(self, receipt: dict) -> tuple[int, int]:
        data = receipt.get("consensus_data") or {}
        validators = data.get("validators") or []
        agree = 0
        for vote in validators:
            if isinstance(vote, dict):
                value = str(vote.get("vote", vote.get("result", ""))).upper()
            else:
                value = str(vote).upper()
            if value in ("AGREE", "AGREED", "TRUE", "PASS"):
                agree += 1
        return agree, len(validators)

    def read_soft(self, fn: str, **kw):
        """Read without retries: a missing row is a legitimate state, not a blip."""
        try:
            args = [kw.get(p) for p in self.order(fn)]
            return self.client.read_contract(
                address=self.address, function_name=fn, args=args
            )
        except BaseException:
            return None

    def snapshot(self) -> str:
        vault = self.read_soft("get_vault", vault_id=VAULT_ID)
        if vault is None:
            return "<missing>"
        return json.dumps(
            {
                "status": vault["status"],
                "amount": vault["amount"],
                "paid_total": vault["paid_total"],
                "satisfied_count": vault["satisfied_count"],
            },
            sort_keys=True,
        )

    def check(self, label: str, ok: bool, detail: str = "") -> None:
        if ok:
            self.passed += 1
            print(f"  PASS  {label}")
        else:
            self.failed += 1
            print(f"  FAIL  {label} {detail}")

    def expect_fail(self, label: str, fn: str, **kw) -> None:
        before = self.snapshot()
        try:
            _, receipt = self.write(fn, **kw)
            reverted = self.exec_result(receipt) == "ERROR"
        except BaseException:
            reverted = True
        after = self.snapshot()
        self.check(
            label,
            reverted and before == after,
            f"(reverted={reverted}, changed={before != after})",
        )

    def expect_ok(self, label: str, fn: str, **kw) -> dict:
        _, receipt = self.write(fn, **kw)
        ok = self.exec_result(receipt) == "SUCCESS"
        self.check(label, ok, f"(exec={self.exec_result(receipt)})")
        return receipt

    # -- scenario -------------------------------------------------------------

    def run(self, base: str) -> None:
        diploma_url = f"{base}/{DIPLOMA}"
        plan_url = f"{base}/{PLAN}"
        diploma_sha = _evidence_sha(DIPLOMA)
        plan_sha = _evidence_sha(PLAN)

        print(f"  evidence: {diploma_url}")
        print(f"  sha256:   {diploma_sha}")

        print("\n[1] vault economics")
        self.expect_fail(
            "a zero-value vault is rejected",
            "create_vault",
            vault_id="zero",
            executor=self.executor.address,
            residual_beneficiary=self.stranger.address,
            memo=MEMO,
            evidence_window_seconds=WINDOW,
            value=0,
        )
        self.expect_fail(
            "a window below one hour is rejected",
            "create_vault",
            vault_id="short-window",
            executor=self.executor.address,
            residual_beneficiary=self.stranger.address,
            memo=MEMO,
            evidence_window_seconds=60,
            value=AMOUNT,
        )
        self.expect_fail(
            "a window above 180 days is rejected",
            "create_vault",
            vault_id="long-window",
            executor=self.executor.address,
            residual_beneficiary=self.stranger.address,
            memo=MEMO,
            evidence_window_seconds=15552001,
            value=AMOUNT,
        )
        self.expect_fail(
            "an invalid residual beneficiary is rejected",
            "create_vault",
            vault_id="bad-residual",
            executor=self.executor.address,
            residual_beneficiary="0x1234",
            memo=MEMO,
            evidence_window_seconds=WINDOW,
            value=AMOUNT,
        )
        self.expect_ok(
            "the pot is escrowed and the terms are recorded",
            "create_vault",
            vault_id=VAULT_ID,
            executor=self.executor.address,
            residual_beneficiary=self.stranger.address,
            memo=MEMO,
            evidence_window_seconds=WINDOW,
            value=AMOUNT,
        )
        vault = self.read("get_vault", vault_id=VAULT_ID)
        self.check(
            "the depositor owns the vault and the pot is intact",
            vault["status"] == "draft"
            and vault["amount"] == AMOUNT
            and vault["depositor"].lower() == self.account.address.lower(),
        )
        self.expect_fail(
            "a duplicate vault id is rejected",
            "create_vault",
            vault_id=VAULT_ID,
            executor=self.executor.address,
            residual_beneficiary=self.stranger.address,
            memo=MEMO,
            evidence_window_seconds=WINDOW,
            value=AMOUNT,
        )

        print("\n[2] bequest terms")
        self.expect_fail(
            "a stranger cannot add a bequest",
            "add_bequest",
            account=self.stranger,
            vault_id=VAULT_ID,
            bequest_id="degree",
            beneficiary=self.alice.address,
            share_bps=1000,
            condition_text=CONDITION_DEGREE,
        )
        self.expect_fail(
            "a zero share is rejected",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="degree",
            beneficiary=self.alice.address,
            share_bps=0,
            condition_text=CONDITION_DEGREE,
        )
        self.expect_fail(
            "a share above the pot is rejected",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="degree",
            beneficiary=self.alice.address,
            share_bps=10001,
            condition_text=CONDITION_DEGREE,
        )
        self.expect_fail(
            "a one-word condition is rejected",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="degree",
            beneficiary=self.alice.address,
            share_bps=6000,
            condition_text="degree",
        )
        self.expect_ok(
            "the degree bequest is recorded at 60 percent",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="degree",
            beneficiary=self.alice.address,
            share_bps=6000,
            condition_text=CONDITION_DEGREE,
        )
        self.expect_fail(
            "shares may not exceed 100 percent of the pot",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="shop",
            beneficiary=self.bob.address,
            share_bps=5000,
            condition_text=CONDITION_SHOP,
        )
        self.expect_ok(
            "the bakery bequest is recorded at 30 percent",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="shop",
            beneficiary=self.bob.address,
            share_bps=3000,
            condition_text=CONDITION_SHOP,
        )
        self.expect_fail(
            "a duplicate bequest id is rejected",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="shop",
            beneficiary=self.bob.address,
            share_bps=100,
            condition_text=CONDITION_SHOP,
        )
        self.check(
            "bequest ids are enumerated in insertion order",
            self.read("get_bequest_ids", vault_id=VAULT_ID) == ["degree", "shop"],
        )

        print("\n[3] seal boundary")
        self.expect_fail(
            "evidence cannot be submitted before the seal",
            "submit_evidence",
            vault_id=VAULT_ID,
            bequest_id="degree",
            evidence_url=diploma_url,
            evidence_sha256=diploma_sha,
        )
        self.expect_fail(
            "a stranger cannot seal the vault",
            "seal_vault",
            account=self.stranger,
            vault_id=VAULT_ID,
        )
        self.expect_ok("the depositor seals the terms", "seal_vault", vault_id=VAULT_ID)
        vault = self.read("get_vault", vault_id=VAULT_ID)
        self.check(
            "sealing records a deadline and a 64-hex terms binding",
            vault["status"] == "sealed"
            and vault["evidence_deadline"] != ""
            and len(vault["terms_binding"]) == 64,
        )
        self.expect_fail(
            "terms cannot change after the seal",
            "add_bequest",
            vault_id=VAULT_ID,
            bequest_id="late",
            beneficiary=self.alice.address,
            share_bps=100,
            condition_text=CONDITION_DEGREE,
        )
        self.expect_fail(
            "the vault cannot be sealed twice",
            "seal_vault",
            vault_id=VAULT_ID,
        )

        print("\n[4] evidence commitment")
        self.expect_fail(
            "a stranger cannot submit evidence",
            "submit_evidence",
            account=self.stranger,
            vault_id=VAULT_ID,
            bequest_id="degree",
            evidence_url=diploma_url,
            evidence_sha256=diploma_sha,
        )
        self.expect_fail(
            "a non-http evidence URL is rejected",
            "submit_evidence",
            vault_id=VAULT_ID,
            bequest_id="degree",
            evidence_url="ftp://records.example.com/a.md",
            evidence_sha256=diploma_sha,
        )

        # The hash is checked before any model runs, so a substituted document
        # costs one attempt and is recorded, never paid.
        _, receipt = self.write(
            "submit_evidence",
            account=self.alice,
            vault_id=VAULT_ID,
            bequest_id="degree",
            evidence_url=diploma_url,
            evidence_sha256=WRONG_SHA,
        )
        bequest = self.read("get_bequest", vault_id=VAULT_ID, bequest_id="degree")
        self.check(
            "a substituted hash is recorded as unsatisfied",
            self.exec_result(receipt) == "SUCCESS"
            and bequest["satisfied"] is False
            and bequest["attempts"] == 1
            and bequest["status"] == "pending"
            and "hash does not match" in bequest["reasoning"],
        )

        _, receipt = self.write(
            "submit_evidence",
            account=self.alice,
            vault_id=VAULT_ID,
            bequest_id="degree",
            evidence_url=diploma_url,
            evidence_sha256=diploma_sha,
        )
        agree, total = self.consensus_round(receipt)
        bequest = self.read("get_bequest", vault_id=VAULT_ID, bequest_id="degree")
        print(f"    consensus: {agree}/{total} validators agree")
        self.check(
            "the verified diploma satisfies the degree bequest",
            bequest["satisfied"] is True
            and bequest["status"] == "satisfied"
            and bequest["attempts"] == 2,
        )
        self.check(
            "the verdict carries 64-hex evidence and verdict bindings",
            len(bequest["evidence_binding"]) == 64
            and len(bequest["verdict_binding"]) == 64,
        )
        self.expect_fail(
            "a satisfied bequest cannot be resubmitted",
            "submit_evidence",
            account=self.alice,
            vault_id=VAULT_ID,
            bequest_id="degree",
            evidence_url=diploma_url,
            evidence_sha256=diploma_sha,
        )

        print("\n[5] a condition that is not met")
        for attempt in range(1, 4):
            _, receipt = self.write(
                "submit_evidence",
                account=self.bob,
                vault_id=VAULT_ID,
                bequest_id="shop",
                evidence_url=plan_url,
                evidence_sha256=plan_sha,
            )
            bequest = self.read("get_bequest", vault_id=VAULT_ID, bequest_id="shop")
            agree, total = self.consensus_round(receipt)
            print(
                f"    attempt {attempt}: {agree}/{total} agree, "
                f"satisfied={bequest['satisfied']}"
            )
            self.check(
                f"attempt {attempt} rejects a business plan as proof",
                bequest["satisfied"] is False
                and bequest["attempts"] == attempt,
            )
        self.check(
            "the attempt bound freezes the bequest as unsatisfied",
            bequest["status"] == "unsatisfied"
            and bequest["attempts"] == 3,
        )

        print("\n[6] settlement")
        self.expect_fail(
            "a stranger cannot settle before the evidence window closes",
            "settle_vault",
            account=self.stranger,
            vault_id=VAULT_ID,
        )
        _, receipt = self.write("settle_vault", account=self.executor, vault_id=VAULT_ID)
        vault = self.read("get_vault", vault_id=VAULT_ID)
        degree = self.read("get_bequest", vault_id=VAULT_ID, bequest_id="degree")
        shop = self.read("get_bequest", vault_id=VAULT_ID, bequest_id="shop")
        expected_degree = AMOUNT * 6000 // 10000
        expected_residual = AMOUNT - expected_degree
        self.check(
            "the executor settles early once every bequest is terminal",
            self.exec_result(receipt) == "SUCCESS"
            and vault["status"] == "settled"
            and vault["satisfied_count"] == 1,
        )
        self.check(
            "the satisfied bequest is paid its exact share",
            degree["amount"] == expected_degree
            and vault["paid_total"] == expected_degree,
            f"(got {degree['amount']})",
        )
        self.check(
            "the lapsed bequest is paid nothing and marked lapsed",
            shop["status"] == "lapsed" and shop["amount"] == 0,
        )
        self.check(
            "the remainder is returned to the residual beneficiary",
            vault["residual_paid"] == expected_residual,
            f"(got {vault['residual_paid']})",
        )
        self.check(
            "settlement carries a 64-hex distribution binding",
            len(vault["distribution_binding"]) == 64,
        )
        self.expect_fail(
            "a settled vault cannot be settled twice",
            "settle_vault",
            account=self.executor,
            vault_id=VAULT_ID,
        )
        self.expect_fail(
            "a settled vault cannot be revoked",
            "revoke_vault",
            vault_id=VAULT_ID,
        )

        print("\n[7] views")
        self.check(
            "the vault id is enumerated",
            VAULT_ID in self.read("get_vault_ids"),
        )
        self.expect_fail(
            "an unknown vault is rejected",
            "get_vault",
            vault_id="nope",
        )
        self.expect_fail(
            "an unknown bequest is rejected",
            "get_bequest",
            vault_id=VAULT_ID,
            bequest_id="nope",
        )


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="")
    parser.add_argument("--contract", default=DEFAULT_CONTRACT)
    parser.add_argument("--base-url", default=DEFAULT_BASE)
    args = parser.parse_args(argv)

    harness = Harness()
    harness.address = args.address.strip()
    if not harness.address:
        raise SystemExit(
            "Deploy first, then pass --address. See README for the deploy command."
        )

    print("=" * 62)
    print("ON-CHAIN VERIFICATION: ConditionalBequestVault")
    print("=" * 62)
    print(f"  contract: {harness.address}")
    print(f"  network:  {NETWORK}")
    print(f"  signer:   {harness.account.address}")

    try:
        harness.run(args.base_url)
    finally:
        print(f"\n  txs submitted: {len(harness.tx_hashes)}")
        if harness.tx_hashes:
            print(f"  first tx: {harness.tx_hashes[0]}")
            print(f"  last tx:  {harness.tx_hashes[-1]}")

    total = harness.passed + harness.failed
    print(f"\nRESULT: {harness.passed}/{total} checks passed")
    if harness.failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
