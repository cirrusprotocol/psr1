# Phase 4 `withdraw_zk` Interface Specification

> **Historical status note.** This document records Phase 4 `withdraw_zk` interface
> planning at the time it was written. The interface is now implemented. See
> [`README.md`](../../../README.md) and
> [`docs/ZK_REAL_PROOF_CU_BENCHMARK.md`](../../ZK_REAL_PROOF_CU_BENCHMARK.md) for current
> status.
>
> **Scope:** This document specifies the intended on-chain account layout, instruction
> arguments, verification logic, and binding semantics for the `withdraw_zk` instruction
> before implementation. It is a pre-implementation interface gate, not implementation
> code.
>
> This document covers the on-chain interface boundary only. It does not specify circuit
> internals, BN254 library selection, or the VK key ceremony. Those are separate concerns.
>
> This document does NOT implement anything. No program code, no Rust, no TypeScript
> changes. Read the source files listed below to understand current state.

---

## 1. Scope and Non-Goals

**In scope:**

- Proposed `withdraw_zk` account list and instruction argument signatures
- Public input order and binding to on-chain accounts / instruction args
- Root allowlist enforcement semantics
- Nullifier replay protection model for the ZK path
- Recipient, relayer, fee, expiry slot, chain ID, and circuit version binding
- Error codes required
- Mock verifier boundary (first implementation pass) and its honest limitations
- Real Groth16 verifier boundary (future)
- Account sizing and migration implications
- Test plan for future implementation
- Open questions that must be resolved before implementation PRs

**Not in scope:**

- Circuit design, constraint counts, or proving key size
- BN254 Groth16 library selection (`arkworks-rs`, `bellman`, external verifier program)
- Verification Key (VK) generation, storage format, or trust ceremony
- SPL token support (SOL only in this alpha)
- Cross-chain settlement
- WebSocket live ingestion
- Formal security proofs or external audit

---

## 2. Current Phase 4 Preparation State

For an implementation status snapshot and the remaining Groth16 integration checklist,
see [`PHASE4_STATUS_AND_GROTH16_CHECKLIST.md`](PHASE4_STATUS_AND_GROTH16_CHECKLIST.md).

The following have been completed before this document:

| Milestone                                                      | Status              | Reference                                                              |
| -------------------------------------------------------------- | ------------------- | ---------------------------------------------------------------------- |
| `deposit_note` instruction and `NoteTreeState` PDA             | Implemented         | `programs/shielded_pool_anchor/src/instructions/deposit_note.rs`       |
| Off-chain Merkle tree indexer with Anchor EventParser adapter  | Implemented         | `lib/zk_indexer/`                                                      |
| Guarded root submission to `allowed_roots`                     | Implemented         | `scripts/ops/submit_root_devnet.ts`                                    |
| Devnet positive smoke: NoteDeposited → root in `allowed_roots` | Verified            | `docs/DEVNET_ALPHA_RUNBOOK.md` §2.5–§2.7                               |
| Phase 4 prover-input export (`witness.json`, `public.json`)    | Implemented         | `docs/PHASE4_WITNESS_EXPORT.md`, `scripts/zk_prover_export_witness.ts` |
| `withdraw_zk` instruction                                      | Scaffolded + on-chain tx_hash recomputation + local-test-only mock proof fixture validation (mock verifier; `#[cfg(feature = "mock-verifier")]`) | `programs/shielded_pool_anchor/src/instructions/withdraw_zk.rs`, `programs/shielded_pool_anchor/src/zk_hash.rs` |
| On-chain Groth16 verifier                                      | **Not implemented** | This document (future)                                                 |

The `withdraw_zk` instruction is scaffolded with on-chain `tx_hash` recomputation and
a local-test-only mock proof fixture validator. The implementation includes all semantic
checks (paused gate, circuit version, denomination bucket, fee bounds, expiry, canonical
Fr checks for `root` and `nullifier_hash`, root allowlist fail-closed, nullifier replay
protection), lamport accounting, and event emission. On-chain `tx_hash` is computed via
`zk_hash.rs` using `solana-poseidon` (BN254 x5, big-endian) — byte-identical to
`circomlibjs 0.1.7` for the same inputs. In mock-verifier mode
(`#[cfg(feature = "mock-verifier")]`) the computed `tx_hash` is validated against a
deterministic local-test-only proof fixture (see §15). The default build returns
`InvalidProof` before any state mutation. Real Groth16 proof verification remains future
work.

---

## 3. `withdraw_zk` Purpose

`withdraw_zk` is the ZK withdrawal path. It replaces the verifier-committee threshold
attestation model used by `withdraw` with a Groth16 ZK membership proof.

**Key differences from existing `withdraw`:**

| Property                           | `withdraw` (existing)                        | `withdraw_zk` (proposed)                           |
| ---------------------------------- | -------------------------------------------- | -------------------------------------------------- |
| Authorization model                | Threshold Ed25519 committee attestation      | Groth16 ZK proof                                   |
| Nullifier source                   | Arbitrary `intent.nullifier` bytes           | `Poseidon(TAG_NULLIFIER=1, secret)`                |
| Root allowlist check               | Opt-in (skipped if `allowed_roots` is empty) | **Mandatory** (fail-closed)                        |
| `allowed_roots` empty →            | Silently accepted                            | `NoAllowedRootsConfigured` error                   |
| `commitment` field                 | Signed in intent hash; not verified on-chain | Verified by Groth16 membership proof               |
| `tx_hash`                          | Not present                                  | Computed on-chain, used as proof public input      |
| Instructions sysvar                | Required                                     | Not required                                       |
| `nonce`, `audit_hash`, `policy_id` | Present in `WithdrawIntent`                  | Not present                                        |
| `denomination` vs `amount`         | `amount` is the gross withdrawal amount      | `denomination` is the note value (same as deposit) |

`withdraw_zk` does NOT replace `withdraw`. Both coexist for MVP. They operate on
independent codepaths with no shared handler logic.

---

## 4. Proposed Account List

| Account            | Seeds / Derivation                           | Writable | Signer | Notes                                                                                                                                            |
| ------------------ | -------------------------------------------- | -------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `relayer`          | (transaction signer)                         | Yes      | Yes    | Transaction fee payer; receives `fee` lamports on success; pubkey bound through `tx_hash` in real verifier mode only                             |
| `pool_state`       | `[b"pool_state"]`, `bump = pool_state.bump`  | Yes      | No     | Debited `denomination` lamports                                                                                                                  |
| `config`           | `[b"verifier_config"]`, `bump = config.bump` | No       | No     | Source of `allowed_roots`, `chain_id`, `paused`; read-only                                                                                       |
| `nullifier_marker` | `[b"nullifier", nullifier_hash_bytes]`       | Yes      | No     | `init_if_needed`; 9-byte `NullifierMarker` account; `used` flag                                                                                  |
| `recipient`        | (passed account)                             | Yes      | No     | Receives `denomination - fee` lamports; in real verifier mode its pubkey is bound through `tx_hash` and Groth16 public input check; in mock verifier mode it is bound through the local-test-only fixture (`proof_c[0..32]` and `tx_hash` via `pubkeys_hash`) |
| `system_program`   | Fixed `11111111111111111111111111111111`     | No       | No     | Required for lamport transfer                                                                                                                    |

**Account count: 6.** No new PDA types are required for the initial implementation.
`NullifierMarker` is the existing account type (`LEN = 9 bytes`).

**`note_tree_state` is not required.** The Merkle root authenticity is established by
`allowed_roots` membership, not by comparing against `note_tree_state`. `NoteTreeState`
does not store a root (see `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §3). Including it as a
required account would add no on-chain security guarantee.

**Recipient and relayer binding:** there is no instruction arg for `recipient` or
`relayer` pubkeys. They are taken from the account addresses. In the mock verifier phase
neither is cryptographically bound to the proof. In the real verifier phase their pubkeys
enter the on-chain `tx_hash` recomputation and the Groth16 verifier checks
`[root, nullifier_hash, tx_hash]`, enforcing the binding implicitly. See §10.

**Open question:** if an explicit `recipient` instruction arg is desired to enable an
early semantic address check (before proof verification), it should be added as an
open question to the implementation PR. See §20.

---

## 5. Proposed Instruction Args

```
withdraw_zk(
    proof_a:         [u8; 64],    // Groth16 π_A — G1 point, uncompressed affine
    proof_b:         [u8; 128],   // Groth16 π_B — G2 point, uncompressed affine
    proof_c:         [u8; 64],    // Groth16 π_C — G1 point, uncompressed affine
    root:            [u8; 32],    // Merkle root — 32-byte big-endian BN254 Fr
    nullifier_hash:  [u8; 32],    // Nullifier hash — 32-byte big-endian BN254 Fr
    denomination:    u64,         // Note denomination in lamports
    fee:             u64,         // Withdrawal fee in lamports
    expiry_slot:     u64,         // Intent expiry slot
    circuit_version: u64,         // Circuit version (see §12)
)
```

**Args that are NOT present (and why):**

- `tx_hash` — not submitted by the client. Computed on-chain from account addresses and
  instruction args (see §7). In mock-verifier mode the computed `tx_hash` is validated
  against the local-test-only proof fixture (`proof_b[0..32]`, see §15); this is a
  byte-level test harness check, not Groth16 proof security. In the real verifier phase,
  the Groth16 verifier checks `[root, nullifier_hash, tx_hash]` cryptographically.
- `chain_id` — not submitted; read authoritatively from `config.chain_id`. It enters the
  on-chain `tx_hash` recomputation but there is no explicit `InvalidChainId` check in the
  first interface design. Wrong-chain proofs fail as `InvalidProof` at real Groth16
  verification. See §11.
- `recipient`, `relayer` — taken from account addresses, not instruction args. See §4 and §10.
- `program_id`, `pool_pda`, `config_pda` — taken from `ctx.program_id` and account keys.

**Proof encoding convention:** the uncompressed affine point encoding (`[u8; 64]` for G1,
`[u8; 128]` for G2) is the expected format for Solana's `alt_bn128` syscalls. The actual
encoding must be confirmed against the target library during the real Groth16 integration
PR.

---

## 6. Public Input Order

The public input order is locked (spec §1). It must not change without a full circuit
re-keying.

| Position in IC accumulation | Signal           | Source in `withdraw_zk`                  |
| --------------------------- | ---------------- | ---------------------------------------- |
| `IC[0]`                     | constant term    | (Groth16 verifier internal)              |
| `IC[1]`                     | `root`           | `root` instruction arg                   |
| `IC[2]`                     | `nullifier_hash` | `nullifier_hash` instruction arg         |
| `IC[3]`                     | `tx_hash`        | computed on-chain from accounts and args |

`public.json` (produced by `scripts/zk_prover_export_witness.ts`) matches this order. See
`docs/PHASE4_WITNESS_EXPORT.md` for the off-chain export tool.

---

## 7. Proof Input Mapping

This section describes how `public.json`, `witness.json`, and future proof bytes map into
the on-chain `withdraw_zk` call.

### Off-chain → On-chain mapping

| Off-chain artifact                                                    | On-chain destination                                                  |
| --------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `public.json` → `root_be_hex`                                         | `root` instruction arg (`[u8; 32]`, big-endian)                       |
| `public.json` → `nullifier_hash_be_hex`                               | `nullifier_hash` instruction arg (`[u8; 32]`)                         |
| `public.json` → `tx_hash_be_hex`                                      | **not submitted**; computed on-chain (see below)                      |
| Groth16 prover output `proof_a`                                       | `proof_a` instruction arg                                             |
| Groth16 prover output `proof_b`                                       | `proof_b` instruction arg                                             |
| Groth16 prover output `proof_c`                                       | `proof_c` instruction arg                                             |
| `witness.json` → `denomination`                                       | `denomination` instruction arg                                        |
| `witness.json` → `fee`                                                | `fee` instruction arg                                                 |
| `witness.json` → `expiry_slot`                                        | `expiry_slot` instruction arg                                         |
| `witness.json` → `circuit_version`                                    | `circuit_version` instruction arg                                     |
| `witness.json` → `leaf_index`, `path_elements_be_hex`, `path_indices` | **not submitted**; used only by the prover, not the on-chain verifier |

### On-chain `tx_hash` recomputation

The on-chain handler computes the expected `tx_hash` using Poseidon (the same formula
locked in `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §1):

```
pubkeys_hash = Poseidon(TAG_TX_INNER=5,
                 program_id_lo,   program_id_hi,
                 pool_pda_lo,     pool_pda_hi,
                 config_pda_lo,   config_pda_hi,
                 recipient_lo,    recipient_hi,
                 relayer_lo,      relayer_hi)

tx_hash = Poseidon(TAG_TX=4,
            pubkeys_hash,
            denomination,
            fee,
            chain_id,        ← from config.chain_id (NOT instruction arg)
            expiry_slot,
            circuit_version)
```

The pubkey split convention (little-endian `lo`/`hi`) follows spec §1 exactly:

```
lo = key_bytes[0..16] as little-endian 128-bit integer
hi = key_bytes[16..32] as little-endian 128-bit integer
```

All account public keys are taken from the Accounts struct: `ctx.program_id`,
`ctx.accounts.pool_state.key()`, `ctx.accounts.config.key()`,
`ctx.accounts.recipient.key()`, `ctx.accounts.relayer.key()`.

**Security note — mock vs. real verifier:** in the mock verifier phase, `tx_hash` is
computed on-chain and validated against the local-test-only proof fixture
(`proof_b[0..32]`). This is not Groth16 verification — it validates a byte-level
convention between the test client and the on-chain code, not a cryptographic proof.
The real Groth16 verifier will replace this with a pairing check over
`[root, nullifier_hash, tx_hash]`. See §15.

**On-chain Poseidon dependency:** `solana-poseidon 3.1.12` (BN254 x5, circom-compatible)
is used for on-chain hashing. On BPF it calls the `sol_poseidon` syscall (avoids the
4 KB stack limit of direct `ark-ff` usage). On native targets it uses `light-poseidon
0.4.0` directly — byte-identical to `circomlibjs 0.1.7` for all tested arities.
Parity is verified by the Rust unit tests in `zk_hash.rs` and the TS parity suite in
`tests/zk_tx_hash_parity.ts`.

**Naming: `tx_hash` and future claim domains.** `tx_hash` is the settlement hash for
the current WITHDRAW_SOL_V1 domain. The name is intentional and locked: the field name
in code, the public input label, and the public input order `[root, nullifier_hash,
tx_hash]` must not change without a full circuit re-keying. Future protocol domains
(e.g., private claim settlement for non-SOL assets) may generalize this into a
`claim_hash` with a different domain tag or input structure, but that generalization
is explicitly out of scope until private SOL withdrawal works end-to-end.

### Groth16 verifier call (real verifier only)

After semantic checks pass and `tx_hash` is computed, the real Groth16 verifier is called:

```
verify_groth16(
    proof = (proof_a, proof_b, proof_c),
    public_inputs = [root, nullifier_hash, tx_hash]
)
→ bool
```

If the verifier returns `false`, the instruction fails with `InvalidProof` (new error; see
§13). The verifier must be called AFTER all semantic checks (paused, root allowlist,
nullifier marker, expiry, circuit version) so that failures with a clear error message are
reported before an opaque proof failure.

---

## 8. Root Allowlist Semantics

For `withdraw_zk`, the root allowlist check is **mandatory and fail-closed**. There is no
opt-in mode.

**Check order:**

1. If `config.allowed_roots` is empty → error `NoAllowedRootsConfigured` (new; see §13).
2. If `root` arg is not present in `config.allowed_roots` → error `UnknownMerkleRoot`
   (existing error, already in `errors.rs`).

This is stricter than the existing `withdraw` behavior, which skips the root check when
`allowed_roots` is empty. The difference is intentional: `withdraw` is a verifier-attested
path where the verifier is responsible for root validity; `withdraw_zk` replaces the
verifier committee with a ZK proof, so the root check is the only on-chain defense against
a proof generated for a non-existent or malicious tree state.

**Client preparation:** before calling `withdraw_zk`, the client must confirm the root
used in `public.json` is currently present in `config.allowed_roots`. Use
`scripts/ops/inspect_allowed_roots_devnet.ts` to verify. See
`docs/PHASE4_WITNESS_EXPORT.md` §Root allowlist boundary.

**Root pruning:** if the root was evicted from `allowed_roots` by FIFO rotation between
proof generation and withdrawal submission, the withdrawal fails with `UnknownMerkleRoot`.
The note is not lost; the prover must generate a new proof under a currently-allowed root.
See `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §7–§8.

---

## 9. Nullifier Replay Protection Model

`withdraw_zk` uses the existing `NullifierMarker` account and seeds format:

```
seeds = [b"nullifier", nullifier_hash_bytes]
program_id = shielded_pool_anchor
```

where `nullifier_hash_bytes` is the 32-byte big-endian representation of the
`nullifier_hash` instruction arg.

**PDA uniqueness:** `Poseidon(TAG_NULLIFIER=1, secret)` is deterministic. Once a
`NullifierMarker` PDA for a given `nullifier_hash` is created and set `used = true`, any
subsequent `withdraw_zk` call with the same `nullifier_hash` fails with
`NullifierAlreadyUsed` (existing error code).

**`init_if_needed` atomicity:** a failed `withdraw_zk` does not consume the nullifier.
Solana instruction atomicity rolls back the `NullifierMarker` account creation on any
failure, identical to the behavior in `withdraw`.

**Duplicate-commitment note:** if a depositor deposited the same `(secret, denomination)`
pair twice, both produce the same `nullifier_hash`. Only the first `withdraw_zk` call
succeeds; the second fails with `NullifierAlreadyUsed`. The second note leaf is
permanently unspendable. This matches the behavior documented in
`docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §2.

**Cross-path nullifier namespace:** the existing `withdraw` instruction uses
`seeds = [b"nullifier", intent.nullifier.as_ref()]` where `intent.nullifier` is arbitrary
bytes. `withdraw_zk` uses the same seed prefix with `nullifier_hash_bytes` derived via
Poseidon. There is no collision risk in practice: predicting a `nullifier_hash` value in
advance requires knowledge of the note secret. An open question exists about whether a
separate seed prefix (e.g., `b"zk_nullifier"`) is preferable for clarity. See §20.

---

## 10. Recipient / Relayer / Fee Semantics

### Transfer model

```
pool debit       = denomination
recipient credit = denomination - fee
relayer credit   = fee
```

This matches the model documented in `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §2 and the
existing `withdraw` instruction (`withdraw.rs` lines 176–201).

### Recipient and relayer binding

`recipient` and `relayer` are passed accounts, not instruction args. There is no
`recipient` pubkey arg and no Anchor `address =` constraint that checks them against any
instruction-arg value.

**Mock verifier phase:** recipient and relayer are bound through the local-test-only
proof fixture. `recipient.key()` must appear in `proof_c[0..32]` and enters the
on-chain `tx_hash` recomputation (via `pubkeys_hash`), making `proof_b[0..32]`
sensitive to the recipient address. Likewise, `relayer.key()` must appear in
`proof_c[32..64]` and also enters `tx_hash` via `pubkeys_hash`. A caller who substitutes
a different recipient or relayer account will see `InvalidProof` from the fixture check.
This is not Groth16 verification — it is a byte-level test convention, not a
cryptographic guarantee.

**Real verifier phase:** recipient and relayer are bound because the on-chain `tx_hash`
recomputation uses `ctx.accounts.recipient.key()` and `ctx.accounts.relayer.key()`. The
real Groth16 verifier then checks `[root, nullifier_hash, tx_hash]`. A caller who
substitutes a different recipient or relayer account produces a mismatched `tx_hash` and
the proof fails with `InvalidProof`.

If an explicit `recipient` instruction arg is desired for an early semantic address check
before proof verification, this is listed as an open question in §20 and is NOT part of
the current interface design.

### `denomination` vs `amount`

The existing `withdraw` uses `intent.amount` (arbitrary gross amount). `withdraw_zk` uses
`denomination`, which is the exact value committed in the note leaf:

```
note_leaf = Poseidon(TAG_LEAF=2, secret, denomination)
```

This value is also bound in `tx_hash`. The depositor committed to `denomination` at
deposit time; the prover committed to it in the circuit; the on-chain handler uses it for
the lamport transfer.

### Fee constraints

The following checks apply in both mock and real verifier modes (direct arg checks, not
proof-bound):

1. `fee <= denomination` — error `InvalidFee` (existing).
2. `fee >= rent.minimum_balance(NullifierMarker::LEN)` — error `FeeTooLow` (existing).
3. Pool spendable balance ≥ `denomination` — error `InsufficientPoolBalance` (existing).

---

## 11. Expiry Slot and Chain ID Semantics

### Expiry slot

`expiry_slot` is an instruction arg and is bound into `tx_hash` via the circuit. The
on-chain check runs in both mock and real verifier modes:

```rust
require!(clock.slot <= expiry_slot, ShieldedPoolError::SettlementExpired);
```

This is a direct comparison against the `expiry_slot` instruction arg, not derived from
the proof. It provides a meaningful semantic rejection even before proof verification.

### Chain ID

`chain_id` is NOT an instruction arg. It is read from `config.chain_id` and used as an
input to the on-chain `tx_hash` recomputation:

```
tx_hash = Poseidon(TAG_TX=4,
            pubkeys_hash, denomination, fee,
            config.chain_id, expiry_slot, circuit_version)
```

**There is no explicit `InvalidChainId` check in the `withdraw_zk` first interface
design.** Because `chain_id` is not submitted by the client, there is no submitted value
to compare it against. If a proof was generated with the wrong `chain_id`, the on-chain
recomputed `tx_hash` will differ from the value embedded in the proof, and the real
Groth16 verifier will return `false` → `InvalidProof`. This failure mode is only
detectable at real Groth16 integration; the mock verifier cannot catch it.

The existing `InvalidChainId` error code (used by the `withdraw` instruction) remains
in `errors.rs` and is unchanged. It is NOT proposed for `withdraw_zk` in this interface
design.

A future revision could add `chain_id` as an explicit instruction arg for an early
semantic check. This is listed as an open question in §20.

For this alpha: `config.chain_id = 1`.

---

## 12. Circuit Version Semantics

`circuit_version` is a `u64` instruction arg. It is bound into `tx_hash` via:

```
tx_hash = Poseidon(TAG_TX=4,
            pubkeys_hash, denomination, fee,
            chain_id, expiry_slot, circuit_version)
```

**First implementation:** `circuit_version` is compared against a hardcoded constant
before any other checks:

```rust
const SUPPORTED_CIRCUIT_VERSION: u64 = 1;
require!(circuit_version == SUPPORTED_CIRCUIT_VERSION, ShieldedPoolError::InvalidCircuitVersion);
```

This check runs in both mock and real verifier modes because it is a direct arg
comparison, not proof-bound. A caller submitting the wrong circuit version gets an
explicit `InvalidCircuitVersion` error rather than an opaque `InvalidProof`.

**Future:** if multiple circuit versions must be supported simultaneously, `circuit_version`
could be stored in `VerifierConfig` alongside a per-version VK. This is out of scope for
the first implementation PR.

**VK binding:** the Verification Key is specific to a particular circuit. Incrementing
`CIRCUIT_VERSION` requires new proving and verification keys. All existing proofs for the
old version become invalid.

---

## 13. Error Code Strategy

New codes require entries in `programs/shielded_pool_anchor/src/errors.rs` under a new
`// ── ZK withdrawal ──` section.

**New error codes (not yet in `errors.rs`):**

| Code                       | Message                                                                                  | When                                                 |
| -------------------------- | ---------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| `NoAllowedRootsConfigured` | `"Merkle root allowlist is empty; no ZK withdrawals possible until a root is submitted"` | `allowed_roots.is_empty()` at start of `withdraw_zk` |
| `InvalidProof`             | `"Groth16 proof verification failed"`                                                    | Real Groth16 verifier returns false                  |
| `InvalidCircuitVersion`    | `"circuit_version does not match the supported verifier version"`                        | `circuit_version != SUPPORTED_CIRCUIT_VERSION`       |

**Existing error codes that apply unchanged:**

| Code                      | When in `withdraw_zk`                              |
| ------------------------- | -------------------------------------------------- |
| `Paused`                  | `config.paused == true`                            |
| `SettlementExpired`       | `clock.slot > expiry_slot` (direct arg check)      |
| `NullifierAlreadyUsed`    | nullifier PDA already `used = true`                |
| `UnknownMerkleRoot`       | `root` arg not in `config.allowed_roots`           |
| `InvalidFee`              | `fee > denomination`                               |
| `FeeTooLow`               | `fee < rent.minimum_balance(NullifierMarker::LEN)` |
| `InsufficientPoolBalance` | pool spendable < `denomination`                    |
| `ArithmeticOverflow`      | lamport checked arithmetic                         |

**`InvalidChainId` is NOT in the error table for `withdraw_zk`.** `chain_id` is not an
instruction arg in the current design; wrong-chain proofs fail as `InvalidProof` at real
Groth16 verification. See §11.

**`NoAllowedRootsConfigured`** is documented in `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §8
as required but is not currently in `errors.rs`. The implementation PR must add it.

---

## 14. Account Sizing and Migration Implications

### `NullifierMarker` — no change

`NullifierMarker::LEN = 9 bytes` (8-byte discriminator + 1-byte `used` flag). The existing
type is reused. No migration is needed.

### `VerifierConfig` — no change for first implementation

For the initial mock-verifier implementation, no new fields are needed. The `allowed_roots`
list already exists.

For a real Groth16 verifier with a stored VK, `VerifierConfig` may need extension. A
Groth16 VK for 3 public inputs is approximately 700–1000 bytes depending on encoding.
Adding it inline would require a migration instruction. A separate `VkRegistry` PDA is the
preferred approach. This is deferred to the Groth16 integration PR.

### `PoolState` — no change

No new fields are needed. The lamport transfer model is unchanged.

### `NoteTreeState` — not required at withdrawal time

Not passed to `withdraw_zk`. No changes to its layout.

### Program binary — new instruction requires program upgrade

Adding `withdraw_zk` to `lib.rs` requires a program binary upgrade. The freeze override
`[freeze-ok]` CI annotation is required for PRs touching `programs/`.

---

## 15. Mock Verifier Boundary

The mock verifier scaffolds `withdraw_zk` behind a compile-time feature flag
(`#[cfg(feature = "mock-verifier")]`). It performs all semantic checks and validates
a deterministic local-test-only proof fixture before allowing state mutation. It does
not perform real Groth16 cryptographic verification.

### What the mock verifier does

- Accepts `proof_a`, `proof_b`, `proof_c` args (instruction signature is stable and
  matches the final real interface).
- Performs ALL semantic checks that do not depend on cryptographic proof binding.
- Validates the local-test-only proof fixture (see below). Returns `InvalidProof` if
  the fixture does not match the instruction parameters and account pubkeys.
- Does NOT verify that `proof_a`, `proof_b`, `proof_c` are valid BN254 points.
- Does NOT perform a Groth16 pairing check.

### Local-test-only mock proof fixture format

The fixture encodes the expected public inputs and account pubkeys into the proof byte
arrays. This is a test-harness convention, not a cryptographic construction.

Fixture format:

- `root`, `nullifier_hash`, and `tx_hash` are 32-byte values using the same byte
  representation as the instruction/public-input boundary.
- `program_id`, pool state PDA, config PDA, `recipient`, and `relayer` are raw 32-byte
  Solana pubkey bytes.

```
proof_a[0..32]   = root
proof_a[32..64]  = nullifier_hash
proof_b[0..32]   = tx_hash  (Poseidon over pubkeys_hash and scalar params)
proof_b[32..64]  = program_id
proof_b[64..96]  = pool_state PDA
proof_b[96..128] = config PDA
proof_c[0..32]   = recipient pubkey
proof_c[32..64]  = relayer pubkey
```

The TypeScript helper `buildMockWithdrawProof` in `tests/withdraw_zk.ts` computes
the correct fixture for a given set of withdrawal parameters. The on-chain handler
(`verify_mock_withdraw_zk_proof` in `withdraw_zk.rs`) compares each segment byte-by-byte
and returns `InvalidProof` on any mismatch.

### Tests feasible with mock verifier

Semantic check tests (all checked before proof validation):

| Test                                           | Error expected                                                              |
| ---------------------------------------------- | --------------------------------------------------------------------------- |
| `config.paused = true`                         | `Paused`                                                                    |
| `allowed_roots` empty                          | `NoAllowedRootsConfigured`                                                  |
| `root` not in `allowed_roots`                  | `UnknownMerkleRoot`                                                         |
| `nullifier_hash` already marked used           | `NullifierAlreadyUsed`                                                      |
| Same call submitted twice                      | `NullifierAlreadyUsed` on second                                            |
| `clock.slot > expiry_slot`                     | `SettlementExpired`                                                         |
| `circuit_version != SUPPORTED_CIRCUIT_VERSION` | `InvalidCircuitVersion`                                                     |
| `fee > denomination`                           | `InvalidFee`                                                                |
| `fee < NullifierMarker rent`                   | `FeeTooLow`                                                                 |
| Pool balance < `denomination`                  | `InsufficientPoolBalance`                                                   |
| Valid call — lamport accounting                | `pool -= denomination`, `recipient += denomination - fee`, `relayer += fee` |
| Valid call — `total_withdrawals` accounting    | increments by `denomination`                                                |
| Valid call — `NullifierMarker.used = true`     | confirmed after success                                                     |
| `denomination = 0`                             | `InvalidDenomination` (see §20)                                             |

Fixture binding tests (validate that `InvalidProof` is returned on mismatch):

| Test                                        | Mismatch location          | Error expected |
| ------------------------------------------- | -------------------------- | -------------- |
| Random/zero proof bytes                     | all segments               | `InvalidProof` |
| Fixture built with wrong `root`             | `proof_a[0..32]`           | `InvalidProof` |
| Fixture built with wrong `nullifier_hash`   | `proof_a[32..64]`          | `InvalidProof` |
| Fixture built for different `recipient`     | `proof_c[0..32]`           | `InvalidProof` |
| Fixture built with wrong `fee`              | `proof_b[0..32]` (tx_hash) | `InvalidProof` |
| Fixture built with wrong `chain_id`         | `proof_b[0..32]` (tx_hash) | `InvalidProof` |

### Tests deferred to real Groth16 integration

These require the real pairing verifier:

- Tampered real Groth16 proof (flip one byte → pairing check fails → `InvalidProof`)
- Proof generated with wrong VK → `InvalidProof`
- End-to-end: real prover output accepted by on-chain Groth16 verifier

### Non-production marking — mandatory

The mock verifier MUST be protected by a compile-time feature flag:

```rust
#[cfg(feature = "mock-verifier")]
```

The default feature set must NOT include `mock-verifier`. A binary with `mock-verifier =
true` can be drained by any caller who constructs semantically valid instruction args
without a valid ZK proof. This limitation must be documented in `KNOWN_LIMITATIONS.md`
when added.

---

## 16. Real Groth16 Verifier Boundary

The real Groth16 verifier replaces the mock and performs the actual BN254 pairing check.

### Solana BN254 syscall availability

Solana has added BN254 (`alt_bn128`) syscalls in recent runtime versions, covering G1
point addition, G1 scalar multiplication, and pairing checks. Whether these syscalls are
available and stable in the version of `solana-program` currently used by this crate
(`"3.0.0"`) must be confirmed during the Groth16 integration PR by reviewing the Solana
release notes and running a proof-of-concept invocation. Do not assume availability
without testing.

### Compute budget

A Groth16 verify for 3 public inputs involves G1 additions, G1 scalar multiplications,
and a multi-pairing check. Combined with on-chain Poseidon for `tx_hash` recomputation,
the total compute unit cost is expected to be substantial. **The exact figures are unknown
and must be benchmarked** against the target Solana runtime version before the Groth16
integration PR. A transaction-level `ComputeBudget::set_compute_unit_limit` instruction
may be required.

### VK storage

The Verification Key for a Groth16 circuit with 3 public inputs consists of:

- `alpha_g1`: 64 bytes (G1, uncompressed)
- `beta_g2`: 128 bytes (G2, uncompressed)
- `gamma_g2`: 128 bytes (G2, uncompressed)
- `delta_g2`: 128 bytes (G2, uncompressed)
- `ic[0]` through `ic[3]`: 4 × 64 = 256 bytes (constant term + one per public input)

Total VK size: approximately 704 bytes (encoding-dependent; confirm against target library).

**Preferred storage model:** a dedicated `VkRegistry` PDA initialized by the admin and
read by `withdraw_zk`. This avoids touching `VerifierConfig` sizing and allows VK rotation
without a config migration.

**Alternative:** hardcode the VK as a program constant array. Simpler but requires a
binary upgrade on each circuit change.

This decision is deferred to the Groth16 integration PR.

### BN254 library selection

Candidate approaches:

- `ark-groth16` + `ark-bn254` (arkworks ecosystem) — BPF binary size and compute budget
  must be evaluated
- `bellman` — BPF/no-std compatibility must be verified
- Minimal syscall-based implementation — uses Solana `alt_bn128` syscalls directly;
  lower binary overhead but requires implementing the IC accumulation loop manually
- External verifier program via CPI — offloads computation; adds cross-program dependency

Library selection is out of scope for this document. The Groth16 integration PR must
evaluate binary size, compute cost, and BPF compatibility.

### On-chain Poseidon dependency

`light-poseidon 0.4.0` must be added to `programs/shielded_pool_anchor/Cargo.toml`. It
is not currently a program dependency. Before adding it:

1. Confirm `light-poseidon 0.4.0` is BPF-compatible (no `std` allocation, no OS syscalls).
2. Verify byte-identical output to `circomlibjs 0.1.7` for all relevant arities using
   known vectors from `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §1.

---

## 17. Test Plan for Future Implementation

### Mock verifier tests (testable without a real circuit)

See the complete list in §15. These cover all semantic checks independent of proof binding.

**Lamport accounting test in detail:**

Given:

- `denomination = 1_000_000_000` lamports
- `fee = 10_000_000` lamports (> NullifierMarker rent)
- Pool spendable ≥ denomination

Expected after success:

- Pool lamports decrease by exactly `denomination`.
- `pool_state.total_withdrawals` increases by exactly `denomination`.
- Recipient lamports increase by `denomination - fee = 990_000_000`.
- Relayer lamports increase by `fee = 10_000_000`.
- `NullifierMarker.used = true`.

### Tests deferred to real Groth16 integration

These require a real proving key and a Groth16 prover:

- Valid proof for known test fixture vector → success.
- Wrong recipient account → on-chain `tx_hash` recomputed with wrong pubkey → `InvalidProof`.
- Wrong relayer public key → `tx_hash` mismatch → `InvalidProof`.
- Wrong `chain_id` baked into proof → `tx_hash` mismatch → `InvalidProof`.
- Tampered proof (flip one byte) → `InvalidProof`.
- Proof for wrong public inputs (`root`, `nullifier_hash`) → `InvalidProof`.
- Proof generated with wrong VK → `InvalidProof`.
- Root present in `allowed_roots` but proof generated for a different (pruned) root →
  `UnknownMerkleRoot` or `InvalidProof` depending on whether the submitted `root` matches
  the circuit's `root` public input.

### Cross-implementation Poseidon parity test (prerequisite)

Before any deployment, the on-chain `light-poseidon 0.4.0` must be verified to produce
byte-identical `tx_hash` output to `circomlibjs 0.1.7` for the same inputs. Use known
vectors from `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §1.

---

## 18. Security Limitations

The following limitations apply to `withdraw_zk` and must be documented in
`KNOWN_LIMITATIONS.md` when the implementation PR is merged.

**Mock verifier is not production-safe.** Any binary with `mock-verifier = true` can be
drained by any caller who constructs valid-looking instruction args without a valid ZK
proof. The feature flag must be disabled before any deployment that holds real value.

**Recipient and relayer not cryptographically bound in mock verifier phase.** The
local-test-only proof fixture checks that the correct pubkeys appear in `proof_c` and
enter `tx_hash` via `pubkeys_hash`, but this is a byte-level test convention, not a
cryptographic guarantee. Anyone who can construct a valid fixture for any recipient can
submit it. Cryptographic binding is enforced only at real Groth16 integration.

**No circuit audit.** The ZK circuit has not been externally audited.

**VK trust:** whoever deploys the VK controls what the verifier accepts. VK rotation is a
protocol-critical admin operation.

**Groth16 malleability:** standard Groth16 proofs are not non-malleable. This does not
allow double-spending (nullifier prevents it) but a manipulated variant of a valid proof
landing first can cause the original transaction to fail.

**Public denomination and fee:** both are plaintext instruction args visible on-chain.
Denomination privacy is not provided.

**Recipient not hidden:** the recipient account is visible on-chain.

**Circuit version is a hard commitment.** Circuit upgrades require new VK and invalidate
all existing proofs.

**On-chain Poseidon correctness.** Divergence between the on-chain and off-chain Poseidon
implementations causes all proofs to fail. Parity tests are required before deployment.

---

## 19. Out-of-Scope for First Implementation PR

- Real Groth16 proof verification (mock only)
- VK generation, storage format, or `VkRegistry` PDA
- BN254 library selection and benchmarking
- Denomination privacy or recipient privacy
- Groth16 malleability hardening
- SPL token support
- Multi-denomination unlinkability improvements
- Upgrade timelock or governance for VK rotation
- External security audit of circuit or program
- `withdraw_zk` event schema final design (see §20 open question 3)
- `chain_id` update instruction (existing limitation)
- Emergency drain instruction (existing limitation)
- WebSocket live ingestion

---

## 20. Open Questions

| #   | Question                                                                                                                                                                                       | Options                                                                                               | Recommendation                                                                                            |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| 1   | **Nullifier seed prefix:** share `[b"nullifier", ...]` with `withdraw`, or use `[b"zk_nullifier", ...]`?                                                                                       | Shared (simpler, one account type); separate (cleaner isolation)                                      | Shared for first implementation; revisit before production                                                |
| 2   | **Mock-public-input convention:** should the mock verifier encode expected public inputs into proof bytes and compare them explicitly, enabling binding tests before real Groth16 integration? | Yes (early coverage); No (defers binding to real verifier)                                            | **Resolved — implemented.** The mock verifier now validates the local-test-only proof fixture (see §15). Binding tests for `root`, `nullifier_hash`, `fee`, `chain_id`, `recipient`, and proof structure are in `tests/withdraw_zk.ts`. |
| 3   | **`withdraw_zk` event schema:** new `ZkWithdrawExecuted` event, or reuse `WithdrawExecuted`?                                                                                                   | New event (clean, decoupled); reuse (fewer changes)                                                   | New `ZkWithdrawExecuted` to avoid coupling the ZK path to the verifier-attested schema                    |
| 4   | **VK storage:** hardcode in program binary, dedicated `VkRegistry` PDA, or inline in `VerifierConfig`?                                                                                         | Binary (simple, upgrade to change); PDA (flexible admin rotation); inline config (migration required) | `VkRegistry` PDA for production; binary constant for initial mock/test phase                              |
| 5   | **Compute budget:** what is the actual CU cost of Groth16 pairing + on-chain Poseidon?                                                                                                         | Must benchmark against target runtime                                                                 | Defer to Groth16 integration PR; expect `ComputeBudget::set_compute_unit_limit` to be required            |
| 6   | **`denomination = 0` check:** use existing `InvalidAmount` or existing `InvalidDenomination`? Should `withdraw_zk` also re-check denomination bucket membership (`ALLOWED_BUCKET_AMOUNTS`)?    | `InvalidDenomination` + bucket check (defense-in-depth); skip (circuit proves note membership)        | Use `InvalidDenomination`; add bucket membership check for defense-in-depth (circuit does not enforce it) |
| 7   | **Explicit `recipient` instruction arg:** add `recipient: Pubkey` as an instruction arg to enable an early Anchor `address =` constraint before proof verification?                            | Yes (early semantic check); No (binding deferred entirely to proof)                                   | No in current design; add if operators need clearer rejection on wrong recipient before proof failure     |
| 8   | **Explicit `chain_id` instruction arg:** add `chain_id: u64` as an instruction arg for an early `InvalidChainId` check, rather than relying on proof failure for wrong-chain submissions?      | Yes (early reject, clearer error); No (wrong-chain proofs fail at `InvalidProof`)                     | No in current design; add if diagnostic clarity becomes a pain point in practice                          |
| 9   | **`withdraw` root check alignment:** should the existing `withdraw` instruction's root check eventually be made mandatory (non-opt-in) to align with `withdraw_zk`?                            | Mandatory (consistency); opt-in (backwards-compatible)                                                | Keep opt-in for existing `withdraw` to avoid breaking current alpha deployment                            |

---

## Pointer back to the deposit side

For the deposit instruction (`deposit_note`), tree parameters, event schema, and
Phase 3 scaffold status, see:

- `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` — locked hash constructions, tree parameters,
  root lifecycle, privacy model
- `docs/PHASE4_WITNESS_EXPORT.md` — prover-input export tool (`witness.json`,
  `public.json`)
