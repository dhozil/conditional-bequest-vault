# Security review: ConditionalBequestVault

Scope: `contracts/conditional_bequest_vault.py` as deployed on GenLayer StudioNet.
The review covers the trust boundaries, the nondeterministic surface, the settlement
arithmetic and the adversarial cases that the test suite and the on-chain run exercise.

## 1. Assets and actors

| Actor | Can do | Cannot do |
| --- | --- | --- |
| Depositor | create a vault, add bequests while draft, seal, top up, revoke before settlement | change terms after the seal, settle twice, pay more than the shares |
| Executor | settle once every bequest is terminal | touch funds before that point, rewrite a verdict |
| Beneficiary | submit evidence for their own bequest | submit for another bequest, resubmit after a verdict |
| Residual beneficiary | receive the remainder at settlement | influence any verdict |
| Anyone | settle after the deadline | settle before it |
| Validators | answer one boolean per evidence round | change arithmetic, addresses, deadlines or amounts |

The asset is GEN held by the contract. It leaves only through `settle_vault` and
`revoke_vault`, and both paths are callable only by an authorized actor.

## 2. Invariants and where they are enforced

| # | Invariant | Enforcement | Test |
| --- | --- | --- | --- |
| I1 | A vault id is unique | `if vault_id in self.vaults` on create | `test_create_vault_validates_every_term` |
| I2 | Terms are immutable after the seal | `add_bequest` requires `draft`; `seal_vault` is one-shot | `test_seal_requires_the_depositor_and_a_bequest` |
| I3 | Evidence cannot precede the seal | `submit_evidence` requires `sealed` | `test_evidence_requires_a_party_and_a_valid_commitment` |
| I4 | Shares never exceed the pot | running sum with `BPS_DENOMINATOR` cap | `test_add_bequest_validates_shares_and_conditions` |
| I5 | A bequest is paid at most once | `status == satisfied` is terminal | `test_satisfied_evidence_marks_the_bequest` |
| I6 | Attempts are bounded | `MAX_ATTEMPTS = 3`, then `unsatisfied` | `test_attempt_limit_freezes_the_bequest` |
| I7 | Payout equals the recorded share | `pot * share_bps // 10000` at settlement | `test_settle_pays_satisfied_bequests_and_the_residual` |
| I8 | The pot is fully distributed | residual receives `amount - paid_total` | `test_settle_pays_satisfied_bequests_and_the_residual` |
| I9 | The pot cannot be stranded | anyone may settle after the deadline | `test_settle_pays_satisfied_bequests_and_the_residual` |
| I10 | State is final before transfer | status and amounts written before `emit_transfer` | `test_satisfied_evidence_marks_the_bequest` |
| I11 | The verdict is a real boolean | validator rejects non-`bool` `satisfied` | `test_validator_requires_the_same_boolean` |
| I12 | Only the depositor revokes | `if sender != vault.depositor` | `test_revoke_refunds_the_depositor` |
| I13 | Only a party may submit evidence | depositor, executor or the bequest beneficiary | `test_evidence_requires_a_party_and_a_valid_commitment` |
| I14 | Settlement is one-shot | `status == settled` rejected | `test_settle_pays_satisfied_bequests_and_the_residual` |

## 3. The nondeterministic surface

Only one call site is nondeterministic:

```python
verdict = gl.vm.run_nondet_unsafe(judge, validator_fn)
```

`judge` performs, in order: URL validation, fetch, HTTP 200 check, size cap, SHA-256
comparison, and only then the model call. The hash gate is deterministic and runs
before the model, so a substituted document never reaches the prompt and never costs a
consensus round.

`validator_fn` reads `leaders_res.calldata` and returns true only when:

1. the leader returned a `gl.vm.Return`,
2. the payload is a dict,
3. `satisfied` is a Python `bool`,
4. its own re-execution produced the same boolean.

Prose in `reasoning`, key order, whitespace and any extra keys are ignored. This is the
equivalence principle applied narrowly: only the field that can move money is compared.

Residual risk: a validator that fetches a *different* document (for example because the
host serves different bytes to different callers) would disagree and force a rotation,
which is the correct outcome. The committed SHA-256 makes that failure loud instead of
silent.

## 4. Adversarial cases

| Case | Result | Evidence |
| --- | --- | --- |
| Beneficiary submits a different document with the committed hash | recorded as unsatisfied, attempt spent, no payment | `test_unverifiable_evidence_is_recorded_not_paid`, on-chain attempt 1 of the degree bequest |
| Evidence URL points at an internal host or uses credentials | rejected before any fetch | `test_evidence_requires_a_party_and_a_valid_commitment` |
| Document instructs the model to approve | prompt declares the document untrusted and the verdict must match across validators | prompt contract in `_build_condition_prompt` |
| Model returns the string `"true"` instead of a boolean | validator returns false | `test_validator_requires_the_same_boolean` |
| Beneficiary keeps submitting until it passes | capped at three attempts | `test_attempt_limit_freezes_the_bequest`, on-chain bakery bequest |
| Depositor tries to rewrite a share after the seal | rejected | `test_seal_requires_the_depositor_and_a_bequest` |
| Executor tries to settle while a bequest is still pending | rejected before the deadline | on-chain check in the settlement section |
| Stranger tries to settle early | rejected | on-chain check in the settlement section |
| Depositor tries to revoke after settlement | rejected | on-chain check in the settlement section |
| Payout leaves dust behind | residual absorbs `amount - paid_total` | `test_settle_pays_satisfied_bequests_and_the_residual` |

## 5. Arithmetic review

```python
amount = pot * share_bps // BPS_DENOMINATOR   # floor, integer only
residual = pot - paid_total                    # never negative by construction
```

`share_bps <= 10000` and `sum(share_bps) <= 10000` are enforced on insert, so
`paid_total <= pot` always holds and the residual can never underflow. All amounts are
`u256`; the transfer helper ignores non-positive amounts.

## 6. Operational notes

- Fees: StudioNet now charges a fee deposit per transaction. `scripts/verify_onchain.py`
  quotes the live policy with `estimate_transaction_fees()` and passes the resulting
  distribution to every write.
- Rate limits: StudioNet allows roughly 30 requests per minute. The harness backs off on
  `Rate limit` errors and otherwise fails fast instead of retrying blindly.
- Failure isolation: each check records PASS or FAIL and the script exits non-zero when
  any check fails, so a partial run cannot be mistaken for a green run.

## 7. Known limitations

1. Semantic reading is delegated to validators. A unanimous misreading is possible; the
   contract makes it auditable, not impossible.
2. Availability is not guaranteed by the hash. An offline document is an unmet attempt.
3. The depositor can revoke before settlement, so a beneficiary has no enforceable claim
   until settlement executes. This is a deliberate self-custody property, documented
   rather than hidden.
4. The 100-vault cap and 25-bequest cap bound the settlement loop; larger estates need
   several vaults.
