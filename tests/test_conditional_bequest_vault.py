"""Direct-mode tests for the ConditionalBequestVault contract."""

import hashlib
import json
import re
from datetime import datetime, timedelta

from gltest.direct import create_address

VAULT_ID = "estate-1"
DEPOSITOR_ADDR = create_address("cbv-depositor")
EXECUTOR_ADDR = create_address("cbv-executor")
ALICE_ADDR = create_address("cbv-alice")
BOB_ADDR = create_address("cbv-bob")
RESIDUAL_ADDR = create_address("cbv-residual")
STRANGER_ADDR = create_address("cbv-stranger")
DEPOSITOR = "0x" + DEPOSITOR_ADDR.hex()
EXECUTOR = "0x" + EXECUTOR_ADDR.hex()
ALICE = "0x" + ALICE_ADDR.hex()
BOB = "0x" + BOB_ADDR.hex()
RESIDUAL = "0x" + RESIDUAL_ADDR.hex()
STRANGER = "0x" + STRANGER_ADDR.hex()

AMOUNT = 1000
WINDOW = 3600
MEMO = "Family education fund"

CONDITION = (
    "Aisha Rahman completes a recognised nursing degree before 1 January 2030."
)
EVIDENCE_URL = "https://records.example.com/aisha-diploma.md"
EVIDENCE_URL_2 = "https://records.example.com/aisha-transcript.md"

DIPLOMA = """# Diploma

Institution: Northbridge Institute of Health
Awarded to: Aisha Rahman
Qualification: Bachelor of Nursing (Registered Nurse)
Conferred: 12 June 2029
"""

TRANSCRIPT = """# Academic transcript

Student: Aisha Rahman
Programme: Bachelor of Nursing
Status: all requirements completed, degree conferred 12 June 2029.
"""


def _verdict(satisfied=True, reasoning="The diploma names Aisha Rahman and dates conferral before 2030."):
    return json.dumps({"satisfied": satisfied, "reasoning": reasoning})


def _mock_review(direct_vm, satisfied=True, body=DIPLOMA, url=EVIDENCE_URL):
    direct_vm.mock_web(re.escape(url), {"status": 200, "body": body})
    direct_vm.mock_llm(r"independent executor verifying one conditional bequest", _verdict(satisfied))


def _create(
    direct_vm,
    contract,
    vault_id=VAULT_ID,
    executor=EXECUTOR,
    residual=RESIDUAL,
    memo=MEMO,
    window=WINDOW,
    value=AMOUNT,
    sender=DEPOSITOR_ADDR,
):
    direct_vm.sender = sender
    direct_vm.value = value
    return contract.create_vault(
        vault_id=vault_id,
        executor=executor,
        residual_beneficiary=residual,
        memo=memo,
        evidence_window_seconds=window,
    )


def _add(
    direct_vm,
    contract,
    bequest_id="degree",
    beneficiary=ALICE,
    share=6000,
    condition=CONDITION,
    vault_id=VAULT_ID,
    sender=DEPOSITOR_ADDR,
):
    direct_vm.sender = sender
    direct_vm.value = 0
    return contract.add_bequest(
        vault_id=vault_id,
        bequest_id=bequest_id,
        beneficiary=beneficiary,
        share_bps=share,
        condition_text=condition,
    )


def _seal(direct_vm, contract, vault_id=VAULT_ID, sender=DEPOSITOR_ADDR):
    direct_vm.sender = sender
    direct_vm.value = 0
    return contract.seal_vault(vault_id)


def _submit(
    direct_vm,
    contract,
    bequest_id="degree",
    url=EVIDENCE_URL,
    body=DIPLOMA,
    sender=ALICE_ADDR,
    sha=None,
    vault_id=VAULT_ID,
):
    direct_vm.sender = sender
    direct_vm.value = 0
    return contract.submit_evidence(
        vault_id=vault_id,
        bequest_id=bequest_id,
        evidence_url=url,
        evidence_sha256=sha or hashlib.sha256(body.encode()).hexdigest(),
    )


def _settled_vault(direct_vm, contract, alice_share=6000, bob_share=3000):
    """One satisfied bequest, one unanswered bequest, and a residual heir."""
    _create(direct_vm, contract)
    _add(direct_vm, contract, "degree", ALICE, alice_share, CONDITION)
    _add(
        direct_vm,
        contract,
        "shop",
        BOB,
        bob_share,
        "Bob opens a licensed bakery in Bandung before 2030.",
    )
    _seal(direct_vm, contract)
    _mock_review(direct_vm)
    _submit(direct_vm, contract)


def test_create_vault_validates_every_term(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    direct_vm.check_pickling = True

    with direct_vm.expect_revert("Vault id must be 1-64 characters"):
        _create(direct_vm, contract, vault_id="")
    with direct_vm.expect_revert("Vault id may only contain"):
        _create(direct_vm, contract, vault_id="bad id")

    with direct_vm.expect_revert("Invalid Ethereum address"):
        _create(direct_vm, contract, executor="0xnot-an-address")
    with direct_vm.expect_revert("Address must not be the zero address"):
        _create(direct_vm, contract, residual="0x" + "0" * 40)
    with direct_vm.expect_revert("Memo is too long"):
        _create(direct_vm, contract, memo="x" * 301)
    with direct_vm.expect_revert("Evidence window is too short"):
        _create(direct_vm, contract, window=60)
    with direct_vm.expect_revert("Evidence window exceeds 180 days"):
        _create(direct_vm, contract, window=15552001)
    with direct_vm.expect_revert("The escrowed amount must be positive"):
        _create(direct_vm, contract, value=0)

    created = _create(direct_vm, contract)
    assert created["status"] == "draft"
    assert created["amount"] == AMOUNT
    assert created["depositor"].lower() == DEPOSITOR.lower()
    with direct_vm.expect_revert("Vault already exists"):
        _create(direct_vm, contract)


def test_add_bequest_validates_shares_and_conditions(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)

    with direct_vm.expect_revert("Only the depositor can add bequests"):
        _add(direct_vm, contract, sender=ALICE_ADDR)
    with direct_vm.expect_revert("Bequest id must be 1-64 characters"):
        _add(direct_vm, contract, bequest_id="")
    with direct_vm.expect_revert("Invalid Ethereum address"):
        _add(direct_vm, contract, beneficiary="0x1234")
    with direct_vm.expect_revert("Bequest share must be between 1 and 10000 bps"):
        _add(direct_vm, contract, share=0)
    with direct_vm.expect_revert("Bequest share must be between 1 and 10000 bps"):
        _add(direct_vm, contract, share=10001)
    with direct_vm.expect_revert("Condition text is too short"):
        _add(direct_vm, contract, condition="too short"[:5])
    with direct_vm.expect_revert("Condition text is too long"):
        _add(direct_vm, contract, condition="x" * 601)

    added = _add(direct_vm, contract)
    assert added["share_bps"] == 6000
    assert added["status"] == "pending"
    with direct_vm.expect_revert("Bequest already exists"):
        _add(direct_vm, contract)
    with direct_vm.expect_revert("Bequest shares exceed 100% of the pot"):
        _add(direct_vm, contract, bequest_id="second", share=5000)
    _add(direct_vm, contract, bequest_id="second", share=4000)


def test_seal_requires_the_depositor_and_a_bequest(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)

    with direct_vm.expect_revert("Only the depositor can seal the vault"):
        _seal(direct_vm, contract, sender=STRANGER_ADDR)
    with direct_vm.expect_revert("A vault needs at least one bequest"):
        _seal(direct_vm, contract)

    _add(direct_vm, contract)
    sealed = _seal(direct_vm, contract)
    assert sealed["status"] == "sealed"
    assert len(sealed["terms_binding"]) == 64
    assert sealed["bequest_count"] == 1
    with direct_vm.expect_revert("Vault is not a draft"):
        _seal(direct_vm, contract)
    with direct_vm.expect_revert("Vault terms are sealed"):
        _add(direct_vm, contract, bequest_id="late")


def test_add_funds_is_depositor_only_and_grows_the_pot(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)

    direct_vm.sender = STRANGER_ADDR
    direct_vm.value = 500
    with direct_vm.expect_revert("Only the depositor can add funds"):
        contract.add_funds(VAULT_ID)

    direct_vm.sender = DEPOSITOR_ADDR
    direct_vm.value = 0
    with direct_vm.expect_revert("The added amount must be positive"):
        contract.add_funds(VAULT_ID)

    direct_vm.value = 500
    result = contract.add_funds(VAULT_ID)
    assert result["amount"] == AMOUNT + 500
    assert contract.get_vault(VAULT_ID)["amount"] == AMOUNT + 500


def test_evidence_requires_a_party_and_a_valid_commitment(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract)

    with direct_vm.expect_revert("Vault is not open for evidence"):
        _submit(direct_vm, contract)

    _seal(direct_vm, contract)
    with direct_vm.expect_revert("Bequest not found"):
        _submit(direct_vm, contract, bequest_id="missing")
    with direct_vm.expect_revert(
        "Only the beneficiary, depositor or executor can submit evidence"
    ):
        _submit(direct_vm, contract, sender=STRANGER_ADDR)
    with direct_vm.expect_revert("Evidence URL must be http(s)"):
        _submit(direct_vm, contract, url="ftp://records.example.com/a.md")
    with direct_vm.expect_revert("Evidence URL must use a public hostname"):
        _submit(direct_vm, contract, url="http://127.0.0.1/a.md")
    with direct_vm.expect_revert("Evidence hash must be 64 hex characters"):
        _submit(direct_vm, contract, sha="abc")

    # The depositor and the executor may also submit for a beneficiary.
    _mock_review(direct_vm)
    result = _submit(direct_vm, contract, sender=EXECUTOR_ADDR)
    assert result["satisfied"] is True


def test_satisfied_evidence_marks_the_bequest(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract)
    _seal(direct_vm, contract)
    _mock_review(direct_vm)

    result = _submit(direct_vm, contract)
    assert result["status"] == "satisfied"
    assert result["satisfied"] is True
    assert result["attempt"] == 1
    assert result["attempts_left"] == 2
    assert len(result["evidence_binding"]) == 64
    assert len(result["verdict_binding"]) == 64

    bequest = contract.get_bequest(VAULT_ID, "degree")
    assert bequest["satisfied"] is True
    assert bequest["status"] == "satisfied"
    assert bequest["evidence_url"] == EVIDENCE_URL
    assert bequest["evidence_sha256"] == hashlib.sha256(DIPLOMA.encode()).hexdigest()
    assert "Aisha Rahman" in bequest["reasoning"]

    with direct_vm.expect_revert("Bequest is already satisfied"):
        _submit(direct_vm, contract)


def test_unverifiable_evidence_is_recorded_not_paid(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract)
    _seal(direct_vm, contract)

    # A hash that does not match the fetched bytes is substituted evidence.
    direct_vm.mock_web(re.escape(EVIDENCE_URL), {"status": 200, "body": DIPLOMA})
    result = _submit(direct_vm, contract, sha="a" * 64)
    assert result["satisfied"] is False
    assert result["status"] == "pending"
    assert "hash does not match" in result["reasoning"]

    # An unreachable document is recorded the same way.
    direct_vm.clear_mocks()
    direct_vm.mock_web(re.escape(EVIDENCE_URL), {"status": 404, "body": "gone"})
    result = _submit(direct_vm, contract)
    assert result["satisfied"] is False
    assert "404" in result["reasoning"]
    assert contract.get_bequest(VAULT_ID, "degree")["attempts"] == 2


def test_attempt_limit_freezes_the_bequest(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract)
    _seal(direct_vm, contract)
    _mock_review(direct_vm, satisfied=False, body=TRANSCRIPT, url=EVIDENCE_URL_2)

    for attempt in range(1, 4):
        result = _submit(direct_vm, contract, url=EVIDENCE_URL_2, body=TRANSCRIPT)
        assert result["attempt"] == attempt
        assert result["satisfied"] is False
    assert result["status"] == "unsatisfied"
    with direct_vm.expect_revert("Evidence attempt limit reached"):
        _submit(direct_vm, contract, url=EVIDENCE_URL_2, body=TRANSCRIPT)


def test_settle_pays_satisfied_bequests_and_the_residual(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _settled_vault(direct_vm, contract)

    # Before the deadline only the executor may settle, and only when every
    # bequest has a verdict.
    direct_vm.sender = STRANGER_ADDR
    with direct_vm.expect_revert("Evidence window has not closed"):
        contract.settle_vault(VAULT_ID)
    direct_vm.sender = EXECUTOR_ADDR
    with direct_vm.expect_revert(
        "Every bequest must reach a verdict before early settlement"
    ):
        contract.settle_vault(VAULT_ID)

    direct_vm.warp((datetime.now() + timedelta(seconds=WINDOW + 60)).isoformat())
    direct_vm.sender = STRANGER_ADDR
    result = contract.settle_vault(VAULT_ID)
    assert result["status"] == "settled"
    assert result["pot"] == AMOUNT
    assert result["satisfied_bequests"] == 1
    assert result["paid_total"] == 600
    assert result["residual_paid"] == 400
    assert len(result["distribution_binding"]) == 64

    vault = contract.get_vault(VAULT_ID)
    assert vault["status"] == "settled"
    assert vault["paid_total"] == 600
    assert vault["residual_paid"] == 400
    assert vault["satisfied_count"] == 1

    alice = contract.get_bequest(VAULT_ID, "degree")
    assert alice["amount"] == 600
    bob = contract.get_bequest(VAULT_ID, "shop")
    assert bob["status"] == "lapsed"
    assert bob["amount"] == 0

    with direct_vm.expect_revert("Vault is not awaiting settlement"):
        contract.settle_vault(VAULT_ID)


def test_early_settlement_by_the_executor(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract, "degree", ALICE, 10000, CONDITION)
    _seal(direct_vm, contract)
    _mock_review(direct_vm)
    _submit(direct_vm, contract)

    direct_vm.sender = EXECUTOR_ADDR
    result = contract.settle_vault(VAULT_ID)
    assert result["paid_total"] == AMOUNT
    assert result["residual_paid"] == 0


def test_revoke_refunds_the_depositor(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract)
    _seal(direct_vm, contract)

    with direct_vm.expect_revert("Only the depositor can revoke the vault"):
        _revoke_sender(direct_vm, contract, STRANGER_ADDR)

    result = _revoke_sender(direct_vm, contract, DEPOSITOR_ADDR)
    assert result["status"] == "revoked"
    assert result["refunded"] == AMOUNT
    assert contract.get_vault(VAULT_ID)["status"] == "revoked"
    assert contract.get_bequest(VAULT_ID, "degree")["status"] == "lapsed"

    with direct_vm.expect_revert("Vault cannot be revoked"):
        _revoke_sender(direct_vm, contract, DEPOSITOR_ADDR)


def _revoke_sender(direct_vm, contract, sender):
    direct_vm.sender = sender
    direct_vm.value = 0
    return contract.revoke_vault(VAULT_ID)


def test_views_expose_ids_and_reject_unknown(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract, "degree")
    _add(direct_vm, contract, "shop", BOB, 4000, "Bob opens a bakery.")

    assert contract.get_vault_ids() == [VAULT_ID]
    assert contract.get_bequest_ids(VAULT_ID) == ["degree", "shop"]
    vault = contract.get_vault(VAULT_ID)
    assert vault["bequest_count"] == 2
    assert vault["memo"] == MEMO
    assert vault["evidence_deadline"] == ""

    with direct_vm.expect_revert("Vault not found"):
        contract.get_vault("missing")
    with direct_vm.expect_revert("Bequest not found"):
        contract.get_bequest(VAULT_ID, "missing")
    with direct_vm.expect_revert("Vault not found"):
        contract.get_bequest_ids("missing")


def test_validator_requires_the_same_boolean(direct_vm, direct_deploy):
    contract = direct_deploy("contracts/conditional_bequest_vault.py")
    _create(direct_vm, contract)
    _add(direct_vm, contract)
    _seal(direct_vm, contract)
    _mock_review(direct_vm)
    _submit(direct_vm, contract)

    # Reasoning is audit-only; the boolean must match exactly.
    assert direct_vm.run_validator(
        leader_result={"satisfied": True, "reasoning": "different words"}
    ) is True
    assert direct_vm.run_validator(
        leader_result={"satisfied": False, "reasoning": "no"}
    ) is False
    assert direct_vm.run_validator(
        leader_result={"satisfied": True, "reasoning": ""}
    ) is False
    assert direct_vm.run_validator(leader_result={"satisfied": True}) is False
    assert direct_vm.run_validator(
        leader_result={"satisfied": "true", "reasoning": "string bool"}
    ) is False
    assert direct_vm.run_validator(leader_result="not a dict") is False
