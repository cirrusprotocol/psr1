# withdraw_zk devnet-alpha end-to-end rehearsal

> **Date:** 2026-06-11
> **Scope:** devnet-alpha mechanical rehearsal only — not an audit, not a privacy claim.

This record documents a single controlled end-to-end exercise of the `withdraw_zk`
operator path on Solana devnet: deposit a note, submit its tree root, generate a
Groth16 proof, simulate, and execute one live withdrawal. Every on-chain mutation
was individually gated and approved.

## Deployment

| Field | Value |
|---|---|
| Program ID | `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq` |
| Network | Solana devnet (`https://api.devnet.solana.com`) |

## Sequence and signatures

| Step | Signature |
|---|---|
| Deposit note (leaf index 3) | `2kSnWKYwKW5NHHTkhfWAKRk8Zhpo1ZivMUZb3BkXHb67bG6wVXPaucJWa2tTSs3rnmkZhC76gGKa3A2Ro3qEkFgp` |
| Submit allowed root | `Jgmb5nBc2wZJ2U8uEDcLPhoZeY3p28vNst8fMx4LSFmjCZEoKz5QH11GPsfwWrhxLt3rL2K66aozmC2m1AfkDRk` |
| `withdraw_zk` live send | `5BT96KZucpWRftKgWNQyRgcpYjjGiDMU1BqVVPyqGzC5rmcqUDagdUth2QtZE8oL479snQtdbBDgcT6s2AcCkcmP` |

## Note and settlement parameters

| Field | Value |
|---|---|
| Leaf index | 3 |
| Root | `1dfee540b25da71561827a4361e188c8637a02c8e57d2db0f98db3de94e2b1be` |
| Nullifier hash | `0ee7e82b60eefa53229f458eb646acf04d44580935524479e4ccb5bbdc419de5` |
| Denomination | 1,000,000,000 lamports |
| Fee | 1,200,000 lamports |
| Recipient amount | 998,800,000 lamports |
| Relayer fee | 1,200,000 lamports |
| Compute units | 120,063 total / ~119,913 program CU |

## Post-send verification

Verified read-only after the send:

- Confirmation status: finalized
- `transactionError`: null
- Nullifier marker account exists
- Nullifier marker owner matches the program ID
- Nullifier marker account data length: 9 bytes
- Warnings: none

The nullifier marker now exists on-chain; the note is permanently spent and the
nullifier cannot be reused.

## Repo and tooling state

- Repo working tree clean after the run; no repository files changed.
- Proof generated with `snarkjs` 0.7.4 via the `npx` cache; no `package.json` change.
- All runtime proof/input artifacts and the note secret were kept outside the
  repository and are not referenced here.

## Caveats

- Devnet only. Unaudited. Not production-ready.
- This is not a privacy guarantee. Recipient, relayer, and amount are plaintext
  on-chain in the withdrawal transaction.
- ZK artifact and key custody remain operator-managed.
- The note exercised here is now spent and cannot be reused.

See `docs/DEVNET_ALPHA_RUNBOOK.md` for the full operator procedure and
`docs/DIAGNOSTIC_LAYER_SCOPE.md` for the scope of the read-only diagnostics used
during this rehearsal.
