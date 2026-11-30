# Devnet withdraw_zk live send smoke — 2026-06-08

> **Scope:** Full end-to-end devnet withdrawal. A fresh sacrificial note was deposited,
> proved, and spent on-chain. A real Groth16 proof gated a real `withdraw_zk` transaction
> that finalized on devnet. Lamports moved. The nullifier marker PDA was created.
>
> **Devnet alpha only. Unaudited. Not for real funds.**

---

## What was tested

Full withdrawal pipeline from fresh deposit through on-chain settlement:

1. Generated a fresh secret and computed its Poseidon commitment.
2. Ran the commitment self-test: `computeNoteCommitment(12345n, 1_000_000_000n)` matched
   the known fixture value, confirming the commitment helper is correct.
3. Deposited the fresh note on-chain via `scripts/ops/deposit_note_devnet.ts --yes`.
4. Fetched an updated snapshot with `scripts/zk_indexer_rpc_fetch.ts` using the
   `anchor-event-parser` decoder; confirmed fresh commitment at leaf index 2.
5. Submitted the snapshot root to `allowed_roots` via `scripts/ops/submit_root_devnet.ts --yes`;
   confirmed `expectedRootPresent: true`.
6. Exported the circuit witness for the fresh note via `scripts/zk_prover_export_witness.ts --yes`
   with `--circuit-input-output` to produce `circuit_input.json`.
7. Generated a Groth16 proof with `snarkjs groth16 fullprove` against external wasm/zkey
   artifacts; verified proof size, public size, and all three public inputs.
8. Ran `scripts/ops/withdraw_zk_devnet.ts --simulate`; confirmed `simulationOk: true`.
9. Ran `scripts/ops/withdraw_zk_devnet.ts --send`; transaction finalized on devnet.
10. Verified nullifier marker PDA exists on-chain with correct owner and length.
11. Confirmed pool, recipient, and relayer balances changed as expected.
12. Confirmed regression fixture nullifier PDA (`secret=12345`) remains absent.

---

## Program and deployment

| Field | Value |
|---|---|
| RPC | `https://api.devnet.solana.com` |
| Program ID | `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq` |
| Pool PDA | `HcAkT4obzEEaHyevyVvmU7drEtSUg1m4XxF1VTWGoCdm` |
| Config PDA | `6DUXKzex1nLyFSvAfRRneaukfH1YXrQQ6t58vcYZpHJu` |
| Relayer | `3NpDL8TgCvgVqig4REBPDos1YuQarFqh7PEebcq7WGhu` |
| Recipient | `FTu67mwyPuoaRB7U3zewHfAmRXvHC7y7zEt5a5eEwx8o` |

---

## Fresh note

The fresh note was sacrificial. The secret has been deleted and is not documented here.

| Field | Value |
|---|---|
| Commitment | `02a1518b9d24d9cfbc131772cc6bde57b2d861d3873876faadbbc81390bfc5d8` |
| Leaf index | 2 |
| Denomination | 1,000,000,000 lamports (1 SOL) |
| Fee | 10,000,000 lamports |
| Recipient gets | 990,000,000 lamports |

---

## Deposit

| Field | Value |
|---|---|
| Deposit transaction | `3syfofa1LJTrkwjmHRqVfbeJGANVAM5pWP9g5hn1QgPegwQBD5k13yAQfV7gNG8E2b1jzrxiTe8hVZQat5Vg3B9P` |
| Snapshot leaf count after deposit | 3 |
| Snapshot root | `0c66fb95e53cb75f38c4e78cf7bfafc9f2f3bd2909b18985ac6462b9a038424a` |
| Root submit transaction | `4wpE61oRQkBw6efEdMRm18pPy6bG8ZEnQMffwLo6mz7fbEgBeWexeUVAS1YhzYhuViiqCVqZjjQ4yEGUWvC7o7PB` |
| `allowedRootCount` after submit | 3 |
| `expectedRootPresent` | `true` |
| `full` | `false` |

Snapshot fetch used `anchor-event-parser` decoder, `target/idl/shielded_pool_anchor.json`,
`--limit 1000`, `--commitment confirmed`.

---

## Witness, proof, and simulation

| Field | Value |
|---|---|
| Expiry slot | `468216906` |
| Circuit version | 1 |
| Chain ID | 1 |
| Nullifier hash | `14c5eb23d6fde3badb953fdb1bed38957afc8d28ae81ebaa155e24d52a481ba9` |
| Nullifier marker PDA | `EBd4boMPxUHb6YWoCWUzm4sRwtLpdvw9H8KbyBd6LxXN` |
| Tx hash | `00383bcd68e7547e3b75cc42c8eb2e41b73401bf6a578677dc14de7064ff9aab` |

Proof output checks:

| Check | Result |
|---|---|
| `proof_size` | 805 bytes |
| `public_size` | 243 bytes |
| `public_len` | 3 |
| Public root matches input root | yes |
| Public nullifier hash matches input | yes |
| Public tx hash matches input | yes |
| `PROOF_OUTPUT_OK` | `YES` |

Simulation result:

| Field | Value |
|---|---|
| `simulationOk` | `true` |
| `simulationError` | `null` |
| `unitsConsumed` | 126,010 |
| Log: `Instruction: WithdrawZk` | present |
| Log: `withdraw_zk: settlement complete` | present |
| `SIMULATION_OK` | `YES` |

The simulation CU (126,010) is slightly higher than the earlier real-proof simulation
benchmark (119,953 in `2026-06-08-withdraw-zk-real-proof-smoke.md`), which used leaf 1
and a two-leaf tree. A three-leaf tree requires a deeper Merkle path, adding a small number
of hash rounds. Both are comfortably within the 200,000 CU limit.

---

## Live send

| Field | Value |
|---|---|
| Transaction signature | `eX6V1KGii3UHn3w61eAJHXLCnSmEzsUgp41RopsxFe3FzuU9d7Z5hqQair8T6GHq7VFyeftsY17WtAbTYttDkFV` |
| Exit code | 0 |
| `solana confirm` result | `Finalized` |

Send result fields from JSON stdout:

| Field | Value |
|---|---|
| `mode` | `send` |
| `root` | `0c66fb95e53cb75f38c4e78cf7bfafc9f2f3bd2909b18985ac6462b9a038424a` |
| `nullifierHash` | `14c5eb23d6fde3badb953fdb1bed38957afc8d28ae81ebaa155e24d52a481ba9` |
| `nullifierMarker` | `EBd4boMPxUHb6YWoCWUzm4sRwtLpdvw9H8KbyBd6LxXN` |
| `txHash` | `00383bcd68e7547e3b75cc42c8eb2e41b73401bf6a578677dc14de7064ff9aab` |
| `unitsConsumed` | 126,010 |

---

## Post-send verification

### Nullifier marker PDA

| Field | Value |
|---|---|
| Public key | `EBd4boMPxUHb6YWoCWUzm4sRwtLpdvw9H8KbyBd6LxXN` |
| Balance | 0.00095352 SOL |
| Owner | `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq` |
| Executable | `false` |
| Length | 9 bytes |
| Raw data | `a0 7c 53 2a b9 0e 8d 65 01` |

The account length (9 bytes) matches the `NullifierMarker` layout (`NULLIFIER_MARKER_LEN = 9`).

### Balances

| Account | Pre-send | Post-send | Change |
|---|---|---|---|
| Relayer | 5.00000000 SOL | 5.00904148 SOL | +0.00904148 SOL (fee minus tx costs) |
| Recipient | 1.49191256 SOL | 2.48191256 SOL | +0.99000000 SOL |
| Pool | 10.00128860 SOL | 9.00128860 SOL | −1.00000000 SOL |

Recipient received `denomination − fee = 990,000,000 lamports = 0.99 SOL`.
Pool decreased by the full denomination (1 SOL). Relayer received the fee net of transaction
and rent costs.

### Regression fixture preserved

The `secret=12345` regression fixture was not touched. Its nullifier PDA does not exist.

| Field | Value |
|---|---|
| Regression nullifier hash | `27cb78d0541f3912c8645bd60acbe7a7205225e0e6f55a17f4843ac719e3eafe` |
| Regression nullifier PDA | `2GXqoSTg4B5bYKjfuJS2uRCRXRe5EppQigQvYDrbV2ga` |
| `solana account` result | `AccountNotFound` |

---

## External artifact dependency

The proof generation step requires snarkjs-compatible proving artifacts that are not committed
to this repository:

- `.wasm` (circuit witness generator, compiled from `circuits/WITHDRAW_SOL_V1.circom`)
- `.zkey` (Phase 2 proving key, from the trusted setup)

These artifacts must be available locally before running `snarkjs groth16 fullprove`.
See `docs/DEVNET_ALPHA_RUNBOOK.md` for operator artifact management.

---

## Caveats

- **Devnet alpha, unaudited.** This codebase has not been independently audited.
- **Single sacrificial note.** This smoke used one fresh note on devnet. It confirms the
  current operator path works end-to-end; it does not establish production readiness.
- **Fresh secret deleted.** The secret used to generate the fresh note was deleted from
  `/tmp/devnet_live_send_smoke/fresh_secret.hex` and is not recorded here or elsewhere.
  Runtime artifacts under `/tmp/devnet_live_send_smoke/` were not committed.
- **Single-operator deployment.** Root submitter authority, admin, and upgrade authority
  are controlled by a single operator. The allowed-roots allowlist is not trustless.
- **On-chain transparency.** Recipient, relayer, fee, denomination, and settlement details
  are plaintext on-chain. The Groth16 proof gates note ownership and Merkle membership;
  it does not hide transaction parameters.
- **Not for real funds.** Do not use with real funds at any denomination.
