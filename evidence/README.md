# Evidence pack

These files are fetched on-chain by the deployed contract through
`raw.githubusercontent.com`, so their bytes are the evidence a validator sees.

| File | Used for | Expected verdict |
| --- | --- | --- |
| `aisha-diploma.md` | The nursing-degree condition | satisfied |
| `bakery-business-plan.md` | The bakery condition (a plan, not a licence) | not satisfied |

The SHA-256 printed by `scripts/verify_onchain.py` is computed over the exact bytes
served from the raw URL, which is what the contract hashes before review.