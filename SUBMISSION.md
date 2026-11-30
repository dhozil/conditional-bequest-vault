# Submission: ConditionalBequestVault

## Category
Intelligent Contracts

## Contract Name
ConditionalBequestVault

## Summary
A conditional inheritance vault: one pot, many heirs, and a written condition per heir.
The depositor escrows the pot, drafts the bequests, and **seals** them, which freezes the
terms behind a SHA-256 binding and starts the evidence window. Each beneficiary then
commits one document by URL and SHA-256. Validators fetch it, verify the hash, and answer
one categorical question: does this document prove the condition this depositor wrote?
A `true` marks that bequest satisfied; a `false` spends one of three attempts and the
bequest lapses when they run out. Settlement is pure arithmetic:
`pot * share_bps // 10000` per satisfied bequest, and the whole remainder to the residual
beneficiary. If a bequest lapses, its share does not vanish and it does not go to the
beneficiary - it folds into the residual. The depositor can revoke before settlement.

## What Makes This Unique
- **The unit of state is a bequest, not a deal.** One pot divides into named shares with
  independent verdicts, so the accounting shape is a distribution, not a swap.
- **Draft, then seal.** Terms are editable while the vault is a draft and immutable once
  sealed, so a depositor cannot rewrite a condition after seeing an heir struggle with it.
- **A verdict is a commitment, not a number.** The model returns one boolean; every payout
  is `amount * share_bps // 10000` computed by code from recorded verdicts.
- **Hash before attention.** The committed SHA-256 is verified before the model is called,
  so a substituted document can never be judged and is recorded as a failed attempt.
- **The residual absorbs every failure.** A lapsed share, a rejected document and rounding
  dust all land on the residual beneficiary, so the pot cannot be stranded.
- **Settlement is bounded by state, not by patience.** The executor settles as soon as
  every bequest is terminal; anyone may settle after the deadline; an unmet claim never
  blocks the rest of the estate.
- **Self-custody exit.** `revoke_vault` returns the whole pot to the depositor before
  settlement, so the contract never becomes a trap.

## How Consensus Is Used
`submit_evidence` runs `gl.vm.run_nondet_unsafe(judge, validator_fn)`.

- `judge` validates the URL, fetches it under a 300 KB cap, requires HTTP 200, compares
  SHA-256 with the commitment, and only then calls `gl.nondet.exec_prompt(...)` with the
  sealed condition and the fetched document (`response_format="json"`). A hash mismatch
  returns a deterministic rejection without any model call.
- `validator_fn` receives the leader calldata and accepts only when the payload is a dict,
  `satisfied` is a real boolean, and its own re-execution produced the same boolean.
  Prose, key order and extra keys are ignored.
- The verdict is stored as one boolean plus a reason, and settlement reads only the
  boolean; no model prose ever reaches the accounting.

## Technical Details
- Python GenLayer Intelligent Contract, pinned runner
  `py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6`
- Storage: class-level `TreeMap` for vaults and bequests plus two insertion-order indexes;
  `u256` for the pot, shares, attempts and payout totals
- Bounds: 100 vaults, 25 bequests per vault, window 1 hour to 180 days, share 1..10000 bps,
  sum of shares <= 10000, condition 10..600 chars, memo <= 300 chars, 300 KB evidence
- Methods: 11 (7 write, 4 view), no constructor params
- `genvm-lint check`: passed

## Use Case
Wills and family trusts that pay out on a life event, scholarship and grant disbursement
tied to a certificate, milestone-based family funds, endowment payouts conditional on a
published work, and any estate where several heirs each need to prove something different
before their share leaves the pot.

## Security Review
Full report: `AUDIT.md`.

| ID | Severity | Issue | Outcome |
|---|---|---|---|
| H-1 | High | A bequest could be paid twice by replaying evidence | `satisfied` is terminal; resubmission rejected |
| H-2 | High | The model could authorise a payout on its own | Validator requires a real boolean and exact agreement; arithmetic is deterministic |
| H-3 | High | The depositor could rewrite terms once evidence started | Terms are frozen at the seal; evidence requires a sealed vault |
| H-4 | High | The executor could drain the pot early | `settle_vault` requires every bequest to be terminal, or the deadline to have passed |
| M-1 | Medium | Unlimited retries until a favourable reading | `MAX_ATTEMPTS = 3`, then the bequest is `unsatisfied` |
| M-2 | Medium | A substituted document judged in place of the committed one | SHA-256 gate before the model; a mismatch costs an attempt and records the reason |
| M-3 | Medium | Rounding dust stranded in the contract | The residual receives `amount - paid_total` |
| M-4 | Medium | Shares exceeding the pot | Running sum capped at 10000 bps on every insert |
| M-5 | Medium | A lapsed share blocking settlement | Lapsed shares are folded into the residual at settlement |
| L-1 | Low | Prompt injection from the evidence document | Untrusted-content framing plus exact boolean agreement |

## Verification
- 13/13 direct-mode tests (`python -m pytest tests/ -q`)
- Deterministic on-chain verification on studionet (`scripts/verify_onchain.py`): **43/43 PASS**, 33 transactions
- Full AI consensus on studionet, on the deployed contract:
  - verified diploma, condition satisfied: 2 `agree`, 0 `disagree`, leader `SUCCESS`,
    tx `0x18a1cb287f72b690fe9f02263534380cfefa7ec50898b5134b9d9b2556dae732`
  - the same document against a vague condition: 2 `agree`, `satisfied=false`,
    tx `0xefdc92961f9a456be7b8540d436f073e9f2182234cba230a1f6b5e59d984f722`
  - executor settlement of the one-heir probe vault: 2 `agree`, full share paid,
    tx `0xfdaadb8ab30df4cfb3d9d1e69a64aa6eb0c4a7b13fb207007b276c4223ea207d`
  - estate settlement in the main run: final state `paid_total=6 * 10^15`,
    `residual_paid=4 * 10^15`, `status=settled`, read back from the contract
  - executor settlement attempt while a bequest was pending: `ERROR`, refused,
    tx `0xb2ef54ea47bc5947024f0d54e083d65c8e1bd13aee836b1034e6e4cc8a29a389`
- On-chain code byte-identical to `contracts/conditional_bequest_vault.py` (sha256 `a3ff330d8b6bd85b55a313a2df23ef35fcda68876136f85e5fcd1b9be6e0a022`)

## Live Deployment
Deployed on GenLayer studionet (chain `61999`):
[`0x1a68Ec906bE84187b3E0958B52d23B215b0800ee`](https://explorer-studio.genlayer.com/address/0x1a68Ec906bE84187b3E0958B52d23B215b0800ee)

## Source Code
See `contracts/conditional_bequest_vault.py`
