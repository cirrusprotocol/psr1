# Devnet withdraw_zk real-proof smoke — 2026-06-08

> **Scope:** Simulation-only. No transaction was broadcast. No on-chain state was committed.
> The proof was verified by the on-chain verifier inside a dry-run simulation context;
> it does not constitute a settled withdrawal.

> **Status note (2026-06-08):** This record documents the simulation-only session only.
> A guarded `--send` path was subsequently added to `withdraw_zk_devnet.ts` and a live send
> smoke succeeded on the same date — a fresh note was deposited, proved, and spent on-chain;
> the nullifier PDA was created and balances settled.
> See [`2026-06-08-withdraw-zk-live-send-smoke.md`](2026-06-08-withdraw-zk-live-send-smoke.md)
> for that record.

---

## What was tested

End-to-end proof path from devnet snapshot → Groth16 proof → on-chain simulation:

1. Fetched the live devnet note tree snapshot using `scripts/zk_indexer_rpc_fetch.ts` with the
   `anchor-event-parser` decoder (the `event-json` decoder returned zero events for this deployment).
2. Exported the circuit witness for leaf 1 using `scripts/zk_prover_export_witness.ts` with
   `--circuit-input-output` to produce the `circuit_input.json` consumed by the proving step.
3. Generated a Groth16 proof with `snarkjs groth16 fullprove` against external wasm/zkey artifacts.
4. Ran `scripts/ops/withdraw_zk_devnet.ts --simulate --input-json circuit_input.json` against devnet.

The simulation call invoked all on-chain semantic checks and the real Groth16 verifier via the
`alt_bn128_versioned_pairing` syscall. The simulation succeeded; no transaction was sent.

---

## Program and deployment

| Field | Value |
|---|---|
| Program ID | `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq` |
| Deploy slot | 467969547 |
| Instructions | 13 (includes `withdraw_zk`) |
| Mock-verifier sentinels | absent (real build confirmed by deploy guard) |

---

## Snapshot and note

| Field | Value |
|---|---|
| Leaf count | 2 |
| Root used | `1862084a0ab3dc7e5681616ffc59ba313ce778f9136b4c2acba1c397dbc86c1a` |
| Leaf 0 (public smoke) | commitment `0123456789abcdef...`, denomination 1000, not ZK-provable |
| Leaf 1 (ZK smoke) | commitment `1272545a5658b4e1f669d69a87f12d86afbd467c07566b43a1aa57c9142987d4` |
| Leaf 1 formula | `Poseidon(TAG_LEAF=2, secret=12345, denomination=1_000_000_000)` |
| Denomination (leaf 1) | 1,000,000,000 lamports (1 SOL) |

The `circuit_input.json` used for proving was generated from the live devnet snapshot. It is not
committed to the repository.

---

## Proof parameters

| Field | Value |
|---|---|
| Secret | 12345 (devnet-only fixture; this note and secret are public) |
| Denomination | 1,000,000,000 lamports |
| Fee | 10,000,000 lamports |
| Expiry slot | fresh slot set at proof generation time |
| Circuit version | 1 |
| Chain ID | 1 |

---

## Verifying key

| Field | Value |
|---|---|
| VK name | `WITHDRAW_SOL_V1_VK` |
| Source | `programs/shielded_pool_anchor/src/zk_vk_withdraw_sol_v1.rs` (binary-embedded) |
| VK SHA-256 | `2f13a8318ad49fdca7abc0e475b2d17b090d8eecdf69a483266d9c08f9197b84` |
| Public inputs | 3: `[root, nullifier_hash, tx_hash]` |
| `nr_pubinputs` in VK | 4 (3 public + 1 constant term, i.e. `IC.length = 4`) |
| Curve | BN254 / Groth16 |

---

## Simulation result

```
simulationOk: true
unitsConsumed: 119953
settlement complete, denomination=1000000000, fee=10000000
```

The on-chain logs confirmed: Groth16 proof accepted, `tx_hash` recomputed and matched,
nullifier marked as consumed (in simulation state), funds settled in simulation.

Measured CU (119,953) is consistent with the LiteSVM benchmark of 119,664 CU documented
in `docs/ZK_REAL_PROOF_CU_BENCHMARK.md`. Recommended devnet-alpha `SetComputeUnitLimit`: 200,000.

---

## What was NOT tested

- **No live send (this session).** This session was simulation-only; no transaction was broadcast. A guarded `--send` path has since been added to `withdraw_zk_devnet.ts` and a live send smoke succeeded — see the status note above.
- **No pool debit.** Pool balance unchanged; no lamports moved on-chain.
- **No nullifier consumed on-chain.** The nullifier PDA was not created; the same note can still be proved again.
- **No relay fee paid.** The relayer received nothing.
- **No frontend.** All steps were CLI-only.

---

## External artifact dependency

The proof generation step requires snarkjs-compatible proving artifacts that are not committed
to this repository:

- `.wasm` (circuit witness generator, compiled from `circuits/WITHDRAW_SOL_V1.circom`)
- `.zkey` (Phase 2 proving key, from the trusted setup)

These artifacts must be available locally before running `snarkjs groth16 fullprove`.
See `docs/DEVNET_ALPHA_RUNBOOK.md` for operator artifact management.

The on-chain verifying key (`WITHDRAW_SOL_V1_VK`) is binary-embedded in the program and
does not require external files for verification.

---

## Caveats

- **Devnet alpha, unaudited.** This codebase has not been independently audited.
- **Simulation only.** This record does not confirm a live end-to-end settlement.
- **Single-operator deployment.** The root submitter authority, admin, and upgrade authority
  are all controlled by a single operator. The allowed-roots allowlist is not trustless.
- **No privacy.** Even through the ZK path, withdrawal execution details — recipient, relayer,
  denomination, fee — are plaintext on-chain. The proof confirms note ownership and Merkle
  membership; it does not hide transaction parameters.
- **Not for real funds.** Do not use with real funds at any denomination.
