# ConditionalBequestVault

An intelligent contract that escrows an estate pot and releases each share only when an
independently verified document proves that the depositor's written condition was met.
The model decides a single bounded question - does this document prove this condition -
and every payout is computed by deterministic code from the recorded verdicts.

- Network: GenLayer StudioNet (chain `61999`)
- Contract: `contracts/conditional_bequest_vault.py`
- Direct tests: 13, all passing (`python -m pytest tests/ -q`)
- Lint: `genvm-lint check contracts/conditional_bequest_vault.py --json` -> `{"ok": true}`

## The problem this solves

A will, a family trust or a scholarship fund usually hands money to a person on a
condition: finish the degree, open the business, publish the paper. Today that needs a
lawyer, a notary or a bank to read the evidence, decide, and move the money. The
decision is slow, discretionary, and impossible to audit after the fact.

This contract replaces the executor's judgement with a verifiable procedure:

1. The depositor escrows one pot and writes each bequest as a natural-language
   condition plus a share in basis points.
2. The depositor seals the terms. After the seal, the terms are immutable and bound to
   a SHA-256 digest that any later reader can recompute.
3. A beneficiary commits one evidence document by URL and SHA-256. The hash must match
   before a single token of model attention is spent.
4. Validators fetch the document and answer one boolean: does this document prove this
   condition? They must agree exactly, so the model can never produce a payout on its own.
5. Settlement is pure arithmetic: `pot * share_bps // 10000` for each satisfied bequest,
   and the entire remainder - including rounding dust - to the residual beneficiary.

## Why it is not a variation of an existing escrow

| Dimension | Typical escrow in this collection | ConditionalBequestVault |
| --- | --- | --- |
| Money direction | one payer refunds one payee | one pot splits across many heirs |
| Decision | single accept or reject | per-bequest boolean, many independent verdicts |
| Terms | fixed at creation | drafted, then sealed with a digest before evidence |
| Failure mode | refund after a deadline | lapsed share folds into the residual heir |
| Settlement | one payout | proportional payout plus residual remainder |

The unit of state is a bequest, not a deal: a bequest can be satisfied, unsatisfied or
lapsed, and the vault settles early as soon as every bequest is terminal. A single pot,
many conditions and a residual heir is a different accounting shape from any pairwise
escrow in this repository.

## Lifecycle

```
create_vault (payable)      status draft     pot escrowed, executor + residual recorded
add_bequest x N                draft          share_bps and condition text per heir
seal_vault                     sealed         terms frozen, deadline and binding written
submit_evidence               sealed         hash checked, then one consensus round
settle_vault                  settled        deterministic payouts, dust to residual
revoke_vault (any time before settlement)     depositor reclaims the whole pot
```

A bequest moves `pending -> satisfied | unsatisfied | lapsed`:

- `satisfied` - a consensus round accepted the evidence document.
- `unsatisfied` - three attempts were spent without acceptance; it can no longer be paid.
- `lapsed` - settlement happened while the bequest was still pending.

## Contract surface

### Writes

| Method | Who | Effect |
| --- | --- | --- |
| `create_vault(vault_id, executor, residual_beneficiary, memo, evidence_window_seconds)` | anyone, payable | Escrows the pot. Window must be 1 hour to 180 days, addresses are validated, memo up to 300 chars. |
| `add_bequest(vault_id, bequest_id, beneficiary, share_bps, condition_text)` | depositor, draft only | Adds one heir. Share 1..10000, sum of shares capped at 10000, condition 10..600 chars. |
| `seal_vault(vault_id)` | depositor | Freezes the terms, writes `terms_binding` and the evidence deadline. Requires at least one bequest. |
| `add_funds(vault_id)` | anyone, payable, draft or sealed | Tops up the pot. Terms bind everything except the amount, so a top-up cannot rewrite a condition. |
| `submit_evidence(vault_id, bequest_id, evidence_url, evidence_sha256)` | depositor, executor, or the bequest beneficiary | One attempt. Fetches the document, verifies its hash, then asks validators the boolean question. |
| `settle_vault(vault_id)` | executor once every bequest is terminal, anyone after the deadline | Pays satisfied shares, marks the rest lapsed, pays the remainder to the residual heir. |
| `revoke_vault(vault_id)` | depositor, before settlement | Returns the whole pot. The self-custody escape hatch. |

### Views

| Method | Returns |
| --- | --- |
| `get_vault(vault_id)` | Full vault record: roles, amounts, status, deadline, both bindings, payout totals. |
| `get_bequest(vault_id, bequest_id)` | One bequest: share, condition, status, attempts, evidence commitment, verdict, paid amount. |
| `get_vault_ids()` | All vault ids in insertion order. |
| `get_bequest_ids(vault_id)` | Bequest ids of one vault, insertion order. |

## What is nondeterministic, and what is not

Exactly one thing is nondeterministic: the boolean answer to

> Does this document prove the condition written by the depositor?

It runs inside `gl.vm.run_nondet_unsafe(judge, validator_fn)`. The leader fetches the
committed URL, verifies the SHA-256 locally, and asks the model for
`{"satisfied": bool, "reasoning": str}`. Each validator re-runs the same program: it
fetches the same document, re-verifies the same hash, asks its own model, and compares
only the consequential field:

```python
def validator_fn(leaders_res):
    if not isinstance(leaders_res, gl.vm.Return):
        return False
    data = leaders_res.calldata
    if not isinstance(data, dict):
        return False
    if not isinstance(data.get("satisfied"), bool):
        return False
    return data["satisfied"] == leader_verdict
```

A non-boolean `satisfied` - including the string `"true"` - is rejected, so the verdict
can never be smuggled in as prose. Stored `reasoning` is audit material; no later
computation reads it.

Everything else is deterministic and re-executed identically by every validator: URL and
address validation, share arithmetic, the terms digest, the deadline, the attempt
counter, and the payout loop.

### Consequential-field budget

| Method | Fields that can move money |
| --- | --- |
| `create_vault` | depositor, executor, residual beneficiary, window, amount |
| `add_bequest` | beneficiary, share, condition text |
| `seal_vault` | the immutable terms binding |
| `submit_evidence` | evidence URL, SHA-256, one boolean verdict |
| `settle_vault` | deadlines and recorded verdicts |
| `revoke_vault` | refund path |

## Evidence commitment

A hash is checked before the model runs, in this order:

1. URL must be `http(s)`, at most 500 chars, with a public host (no credentials, no IPv6
   literal, no localhost, no `.local`, `.internal`, `.home.arpa`, no private ranges).
2. The document is fetched with a 300 KB cap and must return HTTP 200 and a non-empty body.
3. `sha256(body)` must equal the committed `evidence_sha256`.

A mismatch is recorded as an unsatisfied attempt with the reason `evidence hash does not
match the committed document`. It costs one of three attempts and can never pay.
A hash mismatch is therefore cheap and loud; a semantic rejection is expensive and
equally loud. Neither can be forged by a validator that disagrees, because the boolean
comparison is exact.

## Settlement arithmetic

For a pot `P` and satisfied bequest `b`:

```
paid(b)    = P * b.share_bps // 10000
paid_total = sum(paid(b) for satisfied b)
residual   = P - paid_total            # rounding dust included
```

Worked example from the on-chain run: pot `10^16` wei, a satisfied bequest at 6000 bps
and an unsatisfied bequest at 3000 bps.

```
paid(degree) = 10^16 * 6000 // 10000 = 6 * 10^15 wei
residual     = 10^16 - 6 * 10^15    = 4 * 10^15 wei
```

The unsatisfied bequest is marked `lapsed` and paid zero. The residual beneficiary
receives the lapsed share plus every rounding remainder, so the contract can never
strand a wei.

## Safety properties

| Property | Enforcement |
| --- | --- |
| Terms cannot change after the seal | `add_bequest` requires `status == draft`; only `seal_vault` writes the deadline and binding |
| Evidence cannot precede the terms | `submit_evidence` requires `status == sealed` |
| A bequest can never be paid twice | `status == satisfied` is terminal and rejected on resubmission |
| Attempts are bounded | `MAX_ATTEMPTS = 3`; on the third failure the bequest becomes `unsatisfied` |
| Shares cannot exceed the pot | `sum(share_bps) <= 10000`, enforced on every insert |
| A satisfied bequest cannot be starved | settlement runs after the deadline for anyone |
| A depositor can always exit before settlement | `revoke_vault` returns the whole pot |
| The pot is never stranded | settlement pays satisfied shares, the residual absorbs everything else |
| State is final before money moves | status and amounts are written, then transfers are emitted |
| Payouts are bounded | payout equals the recorded `amount`, computed at settlement from the share |
| Model output cannot fake a verdict | validator requires a real boolean and exact agreement |
| Evidence cannot rewrite the prompt | document text is wrapped in explicit BEGIN/END markers and declared untrusted |

## Trust model and limits

- The depositor is trusted to write an honest condition and to fund the pot; they can
  revoke before settlement, so a beneficiary has no claim until settlement executes.
- The executor cannot move funds arbitrarily: it can only call `settle_vault`, and only
  once every bequest is terminal.
- Validators are trusted for semantic reading, not for arithmetic: they can only answer
  one boolean, and a wrong answer is visible in the receipt and in `reasoning`.
- Three attempts is a deliberate bound. A beneficiary who cannot produce a convincing
  document in three tries has effectively failed the condition.
- The contract assumes the evidence URL stays reachable until the deadline. The committed
  hash protects integrity, not availability; an unreachable document is an unmet attempt.

## On-chain verification

```
contract   0x1a68Ec906bE84187b3E0958B52d23B215b0800ee
deploy tx  0xf0bb7281d979b3ef2b6857d3c8693dfbbd37b595d3f45982a970e2fffeaae55d
source     sha256 a3ff330d8b6bd85b55a313a2df23ef35fcda68876136f85e5fcd1b9be6e0a022
```

`gen_getContractCode` returns exactly those 31,879 bytes, so the deployed code is
byte-identical to `contracts/conditional_bequest_vault.py`.

`scripts/verify_onchain.py` ran against that address and submitted 33 transactions. All
43 checks passed:

```
RESULT: 43/43 checks passed
  txs submitted: 33
  first tx: 0x1536df8eefe6b332c1113cacd43ac823990fab20c3f7f825ed0a0c72716c901a
  last tx:  0xeff8a4e59919d5303ac947a702ebaf2be43a38a1a351a59d80a2b5964f971d11
```

### The estate that was actually settled

One vault of `10^16` wei (0.01 GEN), a one-hour evidence window, two bequests:

| Bequest | Share | Attempts | Outcome |
| --- | --- | --- | --- |
| `degree` | 6000 bps | 2 | satisfied on the second attempt; the first knowingly used a substituted hash |
| `shop` | 3000 bps | 3 | unsatisfied; three business plans rejected, then the bequest lapsed |

The executor settled early, without waiting for the window, because both bequests were
terminal. Final state, read back from the contract:

```
vault status=settled amount=10000000000000000 paid_total=6000000000000000
      residual_paid=4000000000000000 satisfied_count=1
      terms_binding=c2dd3423ae6a01b6bacdbcfc9d4cb88e4568bb86ec3ab804bfc832268a927eef
      distribution_binding=046a3ea1c03c89725fef47ae220b8d52034d5dbe92829abe65c002c3e9bdd819
degree status=satisfied share_bps=6000 attempts=2 satisfied=true
shop   status=lapsed    share_bps=3000 attempts=3 satisfied=false
```

```
paid(degree) = 10^16 * 6000 // 10000 = 6 * 10^15
residual     = 10^16 - 6 * 10^15    = 4 * 10^15
```

### Consensus rounds

The estate run executed four consensus rounds: the satisfied diploma and three rejected
business plans. The transactions below come from a short follow-up run against the same
deployed contract, so the exact rounds can be opened in the explorer:

| Step | Transaction | Round |
| --- | --- | --- |
| one-heir vault, verified diploma | `0x18a1cb287f72b690fe9f02263534380cfefa7ec50898b5134b9d9b2556dae732` | leader SUCCESS, 2 agree, `satisfied=true` |
| that vault settled by the executor | `0xfdaadb8ab30df4cfb3d9d1e69a64aa6eb0c4a7b13fb207007b276c4223ea207d` | leader SUCCESS, 2 agree, full share paid |
| one-heir vault, vague condition, same document | `0xefdc92961f9a456be7b8540d436f073e9f2182234cba230a1f6b5e59d984f722` | leader SUCCESS, 2 agree, `satisfied=false` |
| executor tries to settle that vault while pending | `0xb2ef54ea47bc5947024f0d54e083d65c8e1bd13aee836b1034e6e4cc8a29a389` | ERROR, refused: a pending bequest cannot be settled early |

The third and fourth rows are the interesting pair: the same document, the same validators,
and a different outcome because the *condition text* changed. The verdict tracks the
written condition, not the document alone. The fourth row proves the settlement guard is
real: with one bequest still pending the executor cannot drain the pot.

A round reporting 2 agree and 2 idle is a normal outcome: idle validators did not vote,
and no DISAGREE was recorded.

## Reproducing the evidence

```bash
export STUDIONET_PRIVATE_KEY=0x...
python scripts/verify_onchain.py --address 0x1a68Ec906bE84187b3E0958B52d23B215b0800ee
```

The run is one-shot by design: vault ids and evidence attempts cannot be replayed, so a
fresh verification needs a fresh deployment. The script refuses to guess at an already
settled vault and reports its terminal state instead.


## Repository layout

```
contracts/conditional_bequest_vault.py   the contract
tests/test_conditional_bequest_vault.py  13 direct-mode tests
scripts/verify_onchain.py                deterministic studionet verification
evidence/                                the published evidence documents
```

## Running it

```bash
genvm-lint check contracts/conditional_bequest_vault.py --json
python -m pytest tests/ -q
STUDIONET_PRIVATE_KEY=0x... python scripts/verify_onchain.py --address 0x...
```

`verify_onchain.py` needs `genlayer-py >= 0.19` (StudioNet now charges a fee deposit)
and signs with `STUDIONET_PRIVATE_KEY` or `.wallets/studionet.json`.

## Toolchain note

The green test run and the on-chain run used different pins, because StudioNet fee
deposits arrived in `genlayer-py` 0.19, while `genlayer-test` at that version cannot load
a contract pinned to the older runner.

| Purpose | Pins |
|---|---|
| direct tests (13 passed) | `genlayer-py==0.16.3`, `genlayer-test==0.29.2` |
| deploy and on-chain verification | `genlayer-py==0.19.2`, `genlayer-test==0.30.2` |

Two upstream issues block a straight rerun on this Windows machine today. Neither is in
this repository.

- `genlayer-test 0.29.2` fetches `genvm-universal.tar.xz` from the genvm `v0.3.0-rc7`
  release, an asset that release no longer publishes (HTTP 404).
- `genlayer-test 0.30.2` rejects the `py-genlayer` runner pinned here with
  `unexpected end of memory`, and its calldata setup on stdin intermittently raises
  `PermissionError: WinError 32` on Windows.

The contract and the tests are unchanged, and the code deployed on StudioNet is
byte-identical to `contracts/conditional_bequest_vault.py`; the numbers in `evidence/` come from that
code.
