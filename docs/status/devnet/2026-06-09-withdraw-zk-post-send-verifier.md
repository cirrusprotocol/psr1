# Devnet withdraw_zk post-send verifier — 2026-06-09

> **Scope:** Read-only operational verifier added after the first live `withdraw_zk --send`.
> No transaction broadcast. No signing. No chain mutation. No proof generation.
> No deposit or root submission.
>
> **Devnet alpha only. Unaudited. Not for real funds.**

---

## Why it exists

After a guarded live `withdraw_zk --send` (see
[`2026-06-08-withdraw-zk-live-send-smoke.md`](2026-06-08-withdraw-zk-live-send-smoke.md)),
operators had to manually check:

- whether the transaction signature finalized,
- whether the nullifier marker PDA was created at the expected address,
- whether the account is owned by the deployed program,
- whether the account data length matches `NullifierMarker::LEN = 9`,
- current balances for recipient, relayer, and pool.

`scripts/ops/verify_withdraw_zk_send_devnet.ts` makes those checks repeatable and
machine-readable.

---

## What it verifies

The helper reads a `send_result.json` file produced by
`withdraw_zk_devnet.ts --send --json` and performs the following read-only checks:

| Check | Method |
|---|---|
| Parse `send_result.json` | Validates all required fields (`mode`, `signature`, `programId`, `nullifierHash`, `nullifierMarker`, `recipient`, `relayer`, `denomination`, `fee`, `recipientGets`, `root`, `txHash`) |
| Signature status | RPC `getSignatureStatuses` with `searchTransactionHistory: true` |
| Nullifier marker PDA derivation | `PublicKey.findProgramAddressSync([b"nullifier", nullifier_hash_bytes], programId)` |
| PDA match | Compares derived PDA to `nullifierMarker` from the send result |
| Account existence | `getAccountInfo` on the derived PDA |
| Account owner | Checks `owner === programId` |
| Account data length | Checks `data.length === 9` (`DISCRIMINATOR_SIZE (8) + used: bool (1)`) |
| Recipient lamports | `getAccountInfo` on `recipient` |
| Relayer lamports | `getAccountInfo` on `relayer` |
| Pool lamports | `getAccountInfo` on the `pool_state` PDA (derived from `programId`) |
| Regression nullifier | Optional `--check-regression-nullifier <64-hex>`: derives that PDA and reports whether the account exists |

Exit code 0 only when all core checks pass: signature found with no transaction error,
derived PDA matches the send result, account exists, owner matches, data length matches.

---

## What it does not do

- Does not rebroadcast or retry the transaction.
- Does not sign anything.
- Does not spend notes or submit roots.
- Does not verify circuit correctness or proof soundness.
- Does not prove privacy or measure anonymity.
- Does not make the system production-ready.
- Does not audit the protocol.

---

## Safety boundary

- Read-only helper: `getSignatureStatuses` and `getAccountInfo` only.
- Devnet-alpha operator tool.
- Not a privacy guarantee.
- Not a production audit.
- Not for real funds.

Static scan confirms no `sendRawTransaction`, no `Keypair.generate()`, and no `--send`
flag handling in the verifier source.

---

## Test result

| Suite | Result |
|---|---|
| `npx mocha tests/ops_verify_withdraw_zk_send_devnet.ts` | 35 passing |
| `npm run test:zk-indexer` | 1119 passing |

Tests use fake/mock connection dependencies. No live devnet required.

Test cases cover:

- Happy path: valid send result, finalized signature, correct nullifier account → `ok: true`
- Missing send result file → clear error
- Malformed JSON → clear error
- `mode` not `"send"` → clear error
- Missing required field → clear error
- Derived PDA mismatch → `ok: false`
- Nullifier account absent → `ok: false`
- Account owner mismatch → `ok: false`
- Account data length mismatch → `ok: false`
- Signature not found → `ok: false`
- Transaction error present → `ok: false`
- Regression nullifier absent → `regressionNullifierExists: false`, no warning
- Regression nullifier present → `[REGRESSION_NULLIFIER_EXISTS]` warning emitted
- JSON output shape
- CLI parse errors and exit codes
- Static source scan

---

## Relationship to previous records

This verifier does not replace the live send record. It standardizes the post-send
validation step that follows a send.

- **Real-proof simulation record:**
  [`2026-06-08-withdraw-zk-real-proof-smoke.md`](2026-06-08-withdraw-zk-real-proof-smoke.md)
  — Groth16 `withdraw_zk` simulation on devnet: `simulationOk: true`,
  `unitsConsumed: 119953`.

- **First live send record:**
  [`2026-06-08-withdraw-zk-live-send-smoke.md`](2026-06-08-withdraw-zk-live-send-smoke.md)
  — Fresh sacrificial note deposited, proved, and spent on devnet; nullifier PDA created;
  balances settled; regression fixture preserved.
