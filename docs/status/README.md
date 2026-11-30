# Status Notes

This folder keeps historical planning and implementation notes.

These files are useful for understanding how the project got here, but they are not the
primary source of current operator guidance.

For current status, start with:

- [`../../README.md`](../../README.md)
- [`../SECURITY_MODEL.md`](../SECURITY_MODEL.md)
- [`../KNOWN_LIMITATIONS.md`](../KNOWN_LIMITATIONS.md)
- [`../DEVNET_ALPHA_RUNBOOK.md`](../DEVNET_ALPHA_RUNBOOK.md)
- [`../ZK_REAL_PROOF_CU_BENCHMARK.md`](../ZK_REAL_PROOF_CU_BENCHMARK.md)

## Devnet smoke records

See [`devnet/`](devnet/) for devnet simulation and smoke test records.

| Record | Summary |
|---|---|
| [`devnet/2026-06-08-withdraw-zk-real-proof-smoke.md`](devnet/2026-06-08-withdraw-zk-real-proof-smoke.md) | Real-proof `withdraw_zk` simulation: `simulationOk: true`, `unitsConsumed: 119953`, Groth16 accepted |
| [`devnet/2026-06-08-withdraw-zk-live-send-smoke.md`](devnet/2026-06-08-withdraw-zk-live-send-smoke.md) | First live `withdraw_zk --send`: fresh note deposited, proved, spent on-chain; nullifier PDA created, balances settled |
| [`devnet/2026-06-09-withdraw-zk-post-send-verifier.md`](devnet/2026-06-09-withdraw-zk-post-send-verifier.md) | Read-only post-send verifier: signature status, nullifier PDA derivation, account owner/length, balances; 35 tests, 1119 total passing |
| [`devnet/2026-06-09-snapshot-hygiene-report.md`](devnet/2026-06-09-snapshot-hygiene-report.md) | Read-only local snapshot hygiene report: leaf count, latest selected leaf, denomination bucket population; no RPC/secrets/proofs; 46 focused tests, 1183 total passing |

## Adapter promotion records

Guarded manual devnet promotion records for private-action adapters. These are
index/summary records; the authoritative evidence for each run lives in its
dedicated result doc under [`../`](../).

| Record | Summary |
|---|---|
| [`devnet/2026-07-07-private-claim-v1-devnet-promotion.md`](devnet/2026-07-07-private-claim-v1-devnet-promotion.md) | Guarded manual `PRIVATE_CLAIM_V1` (adapter #2) devnet promotion: fresh sacrificial note deposited, claim root submitted, Groth16 claim proof accepted on devnet, global nullifier consumed by one live claim (`markerUsed: true`); no SOL moved, no event emitted; verdict **PASS**. Devnet-only, manual, unaudited, not mainnet-ready, not production-ready. Authoritative evidence: [`../PRIVATE_CLAIM_V1_DEVNET_PROMOTION_RESULT.md`](../PRIVATE_CLAIM_V1_DEVNET_PROMOTION_RESULT.md) |

## Identity allocation records

| Record | Summary |
|---|---|
| [`../PSR1_LITE_V1_D1_CONTRACT_IDENTITY_ALLOCATION.md`](../PSR1_LITE_V1_D1_CONTRACT_IDENTITY_ALLOCATION.md) | PSR-1 Lite V1 D1 contract-scoped numeric identity allocation: the nine frozen contract-scoped roles bound to numerals across both language registries — `9`–`16` in the shared domain-tag numeral space, `1` in a newly established contract-encoding version namespace; `NEXT_AVAILABLE_DOMAIN_TAG` advanced `9` → `17`. Relation-scoped roles deliberately unallocated. Identity only — no PSR-1 runtime, circuit, artifact or deployment |

## PSR-1 Lite V1 devnet promotion

| Record | Summary |
|---|---|
| [`psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md`](psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md) | B15 outcome **PROMOTED (Model B, public devnet only)**, owner-accepted 2026-11-21. Isolated program `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` at release commit `411c556a` (`.so` `04f716e5…`). The flow: D1 deposit of 20,000,000 lamports → recipient recovery → S2 spend (settle 15,000,000, change 5,000,000) → change recovery → same-nullifier replay refused (6072) → verification-only checks. Devnet-only, no real value, unaudited; the release remains non-promotable; E-12 surplus returns not authorized. Runbook: [`../PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md`](../PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md) |

## Phase 4

See [`phase4/`](phase4/) for historical `withdraw_zk` / Groth16 integration notes.
