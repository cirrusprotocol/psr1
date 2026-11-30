# Phase 4 Groth16 Verifier Wiring Plan

> **Historical status note.** This document records Phase 4 Groth16 verifier wiring
> planning at the time it was written. The real verifier path is now implemented.
> See [`README.md`](../../../README.md) and
> [`docs/ZK_REAL_PROOF_CU_BENCHMARK.md`](../../ZK_REAL_PROOF_CU_BENCHMARK.md) for current
> status. This is not production-ready or mainnet-safe.

---

## 1. Current Verifier Boundary

The `withdraw_zk` handler
(`programs/shielded_pool_anchor/src/instructions/withdraw_zk.rs`) follows this
control flow:

**Section 1 — Semantic checks** (all before state mutation, ~lines 122–167):
- Pause gate (`config.paused`)
- Circuit version check (`circuit_version == SUPPORTED_CIRCUIT_VERSION`)
- Denomination bucket membership (`ALLOWED_BUCKET_AMOUNTS`)
- Fee bounds (`fee <= denomination`, `fee >= NullifierMarker rent`)
- Expiry slot (`clock.slot <= expiry_slot`)
- Canonical BN254 Fr check for `root` (via `is_canonical_fr`)
- Canonical BN254 Fr check for `nullifier_hash` (via `is_canonical_fr`)
- Root allowlist fail-closed (empty `allowed_roots` → `NoAllowedRootsConfigured`)
- Root allowlist membership (`root` ∈ `config.allowed_roots`)
- Pool spendable balance check
- Nullifier replay protection (`nullifier_marker.used`)

**Section 2 — tx_hash recomputation and proof validation** (~lines 184–233):

Under `#[cfg(feature = "mock-verifier")]`: copies account keys, calls
`crate::zk_hash::compute_tx_hash(...)`, then calls `verify_mock_withdraw_zk_proof(...)`.
The mock verifier is a byte-level test harness, not a Groth16 pairing check.

Under `#[cfg(not(feature = "mock-verifier"))]`:
```rust
{
    return Err(error!(ShieldedPoolError::InvalidProof));
}
```

This block is the **real verifier insertion point**. It is the only unconditional
`InvalidProof` in the default build. It runs after all semantic checks and before
any state mutation.

**Sections 3–5** — state mutation (`nullifier_marker.used = true`), lamport
settlement, and event emission — occur only after the proof path succeeds.

**Handler attribute:** `#[allow(unused_variables, unreachable_code)]` is present on
the handler (line 103) because everything after the default-build early return is
unreachable in the current non-mock build. This attribute must be removed when the
real verifier is wired.

**`zk_hash.rs` suppression:** `#![cfg_attr(not(feature = "mock-verifier"), allow(dead_code))]`
at the top of `zk_hash.rs` suppresses `dead_code` warnings because `compute_tx_hash`
is currently called only from the mock-verifier path. This must be removed when the
real verifier is wired (the function will then be called unconditionally).

---

## 2. Real Verifier Insertion Plan

The `#[cfg(not(feature = "mock-verifier"))]` early-return stub must be replaced with
a block that:
1. Copies pool/config/recipient/relayer keys (needed for `tx_hash` computation).
2. Computes `tx_hash` using `crate::zk_hash::compute_tx_hash`.
3. Builds the public inputs array in the locked order.
4. Calls `crate::zk_verifier::verify_withdraw_sol_v1_proof(...)`.
5. Only then proceeds to nullifier mutation, lamport settlement, and events (unchanged).

**Pseudocode — do not apply until a real VK and proof artifact exist:**

```rust
#[cfg(not(feature = "mock-verifier"))]
{
    let pool_state_key = pool_state.key();
    let config_key = config.key();
    let recipient_key = ctx.accounts.recipient.key();
    let relayer_key = ctx.accounts.relayer.key();

    let tx_hash = crate::zk_hash::compute_tx_hash(
        ctx.program_id,
        &pool_state_key,
        &config_key,
        &recipient_key,
        &relayer_key,
        denomination,
        fee,
        config.chain_id,
        expiry_slot,
        circuit_version,
    )?;

    let public_inputs: [[u8; 32]; crate::zk_verifier::WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT] = [
        root,
        nullifier_hash,
        tx_hash,
    ];

    crate::zk_verifier::verify_withdraw_sol_v1_proof(
        &proof_a,
        &proof_b,
        &proof_c,
        &public_inputs,
    )?;
}
```

State mutation (`nullifier_marker.used = true`), lamport settlement, and event
emission follow unchanged after this block. The no-state-mutation-before-proof
invariant is preserved because the verifier call either returns `Ok(())` or
propagates an error.

---

## 3. Public Input Order

The public input order is locked by the circuit IC accumulation and must not change
without a full circuit re-keying:

| Position | Signal           | Source                                            |
| -------- | ---------------- | ------------------------------------------------- |
| IC[0]    | constant term    | (Groth16 verifier internal, `vk_ic[0]`)           |
| IC[1]    | `root`           | `root` instruction arg                            |
| IC[2]    | `nullifier_hash` | `nullifier_hash` instruction arg                  |
| IC[3]    | `tx_hash`        | computed on-chain from accounts and args          |

In the public inputs array passed to `verify_withdraw_sol_v1_proof`:

```
public_inputs[0] = root           // IC[1]
public_inputs[1] = nullifier_hash // IC[2]
public_inputs[2] = tx_hash        // IC[3]
```

**Field validity:**

- `root` — already validated as a canonical BN254 Fr element by `is_canonical_fr`
  before reaching the verifier block.
- `nullifier_hash` — already validated as a canonical BN254 Fr element by
  `is_canonical_fr` before reaching the verifier block.
- `tx_hash` — Poseidon (BN254 x5, big-endian) output. Poseidon is defined over BN254 Fr
  and always outputs a canonical Fr element by construction. No separate `is_canonical_fr`
  check is required.
- `groth16-solana` `verify()` additionally calls `is_less_than_bn254_field_size_be` on
  each public input internally as defense-in-depth. This will always pass for the above
  inputs.

**This order is locked.** Changing it requires circuit re-keying and regenerating all
artifacts.

---

## 4. `verify_withdraw_sol_v1_proof` Target Implementation

The current stub in `zk_verifier.rs`:

```rust
pub fn verify_withdraw_sol_v1_proof(
    _proof_a: &[u8; 64],
    _proof_b: &[u8; 128],
    _proof_c: &[u8; 64],
    _public_inputs: &[[u8; 32]; WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT],
) -> Result<()> {
    Err(error!(crate::errors::ShieldedPoolError::InvalidProof))
}
```

**This signature is final.** No changes to the function signature are needed for the
real implementation. Rationale:

- `&[u8; 64]`, `&[u8; 128]`, `&[u8; 64]` match `Groth16Verifier::new` exactly.
- `&[[u8; 32]; WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT]` matches the const-generic
  `NR_INPUTS = 3` parameter.
- `Result<()>` (Anchor's `Result`) is correct — library errors are mapped internally.
- No heap allocation (`Vec`) needed — fixed-size const-generic arrays are cleaner
  on-chain.

**Target implementation pseudocode (do not apply until real VK exists):**

```rust
pub fn verify_withdraw_sol_v1_proof(
    proof_a: &[u8; 64],
    proof_b: &[u8; 128],
    proof_c: &[u8; 64],
    public_inputs: &[[u8; 32]; WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT],
) -> Result<()> {
    let mut verifier = groth16_solana::groth16::Groth16Verifier::new(
        proof_a,
        proof_b,
        proof_c,
        public_inputs,
        &WITHDRAW_SOL_V1_VK,
    )
    .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    verifier
        .verify()
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    Ok(())
}
```

Use `verify()`, not `verify_unchecked()`. `verify()` validates each public input
`< Fr::MODULUS` via `is_less_than_bn254_field_size_be` before running the pairing
check. `verify()` returns `Result<(), Groth16Error>` — not a `bool`.

---

## 5. Verifying Key Strategy

### Option A: Binary-Embedded VK Constant

**Pros:**
- Smallest implementation scope for first integration
- No IDL changes, no new account type, no governance design
- No extra account passed to the instruction
- Deterministic and reviewable (VK bytes visible in the diff)
- Simplest path to a working end-to-end local test

**Cons:**
- VK rotation requires a program upgrade (upgrade authority keypair required)
- Binary hash changes on every VK change
- Commit policy for generated VK bytes must be defined explicitly

### Option B: `VkRegistry` PDA

**Pros:**
- Supports VK rotation without program upgrade
- Production-friendly governance path

**Cons:**
- New account type; requires IDL changes
- Admin authority, rotation policy, and migration design required
- More migration risk and test surface
- Complicates the first real verifier integration

### Recommendation

**Use binary-embedded VK constant for first real verifier integration.**

The code already anticipates this path: the comment in `zk_verifier.rs` states
"A real WITHDRAW_SOL_V1_VK constant (type Groth16Verifyingkey) will be added when
circuit artifacts are available." The `VkRegistry` PDA is the preferred production
follow-up but should not block the first integration.

**The binary-embedded VK must be explicitly documented as temporary:** VK rotation
requires a program upgrade until `VkRegistry` is implemented. This must be noted in the
VK module file and in the deployment checklist.

---

## 6. VK Module Structure

Recommended new file: `programs/shielded_pool_anchor/src/zk_vk_withdraw_sol_v1.rs`

This file should be generated by `parse_vk_to_rust.js` from `verification_key.json`
and then reviewed before committing. Isolating VK bytes in a separate file keeps the
diff reviewable and clearly separates generated content from hand-written logic.

**File shape:**

```rust
// AUTO-GENERATED from verification_key.json.
// VK sha256: <hex — must match artifact_manifest.json verification_key_hash_sha256>
//
// VK rotation requires a program upgrade.
// Do not reuse for other circuits.
// Verify sha256 of verification_key.json before committing.

use groth16_solana::groth16::Groth16Verifyingkey;

static VK_IC: [[u8; 64]; 4] = [
    // IC[0]: constant term
    [/* 64 bytes */],
    // IC[1]: root
    [/* 64 bytes */],
    // IC[2]: nullifier_hash
    [/* 64 bytes */],
    // IC[3]: tx_hash
    [/* 64 bytes */],
];

pub static WITHDRAW_SOL_V1_VK: Groth16Verifyingkey<'static> = Groth16Verifyingkey {
    nr_pubinputs: 4,         // IC.length = 3 public inputs + 1 constant term
    vk_alpha_g1: [/* 64 bytes */],
    vk_beta_g2: [/* 128 bytes */],
    vk_gamme_g2: [/* 128 bytes */], // note: "gamme" is an intentional typo in the crate
    vk_delta_g2: [/* 128 bytes */],
    vk_ic: &VK_IC,
};
```

**`vk_ic` length rule:** `Groth16Verifier::new` enforces
`public_inputs.len() + 1 == verifyingkey.vk_ic.len()` at construction. For
`WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT = 3`, `vk_ic` must have **4 entries**.

**`vk_gamme_g2` typo:** the field name `vk_gamme_g2` (not `vk_gamma_g2`) is an
intentional typo baked into the groth16-solana 0.2.0 release. Any VK constant in this
codebase must use the typo exactly. `parse_vk_to_rust.js` output must also use the typo.

**Pre-commit validation:** before committing a real `zk_vk_withdraw_sol_v1.rs`, validate
the `verification_key.json` shape using `lib/zk_prover/vk_parser.ts`:

```typescript
import { loadAndEncodeSnarkjsGroth16VerificationKey } from "./lib/zk_prover/vk_parser";
const vk = loadAndEncodeSnarkjsGroth16VerificationKey("path/to/verification_key.json");
// vk.nrPubinputs must be 4; vk.vkIc.length must be 4
```

The synthetic VK parser shape tests in `tests/zk_vk_parser_shape.ts` pin the expected
byte layout. Run `npm run test:zk-indexer` to confirm the parser is healthy before
generating the real VK constant.

**`nr_pubinputs`:** set to `4` (matches `IC.length` from `parse_vk_to_rust.js`, which
is `n_public_inputs + 1`).

**Module registration:** when this file is added:
- `lib.rs` must add `pub mod zk_vk_withdraw_sol_v1;`
- `zk_verifier.rs` must import `WITHDRAW_SOL_V1_VK` from the new module.

---

## 7. Required Code Changes When Real Verifier Lands

These changes are coupled and should land in the same PR:

1. **Add** `programs/shielded_pool_anchor/src/zk_vk_withdraw_sol_v1.rs` — generated VK
   constant with sha256 hash comment.
2. **Modify** `programs/shielded_pool_anchor/src/lib.rs` — add module declaration
   `pub mod zk_vk_withdraw_sol_v1;`.
3. **Modify** `programs/shielded_pool_anchor/src/zk_verifier.rs` — import
   `WITHDRAW_SOL_V1_VK` from the new module; replace stub with real
   `Groth16Verifier::new` + `verify()` implementation.
4. **Modify** `programs/shielded_pool_anchor/src/instructions/withdraw_zk.rs`:
   - Replace the `#[cfg(not(feature = "mock-verifier"))] { return Err(InvalidProof) }`
     block with the tx_hash + public_inputs + verifier call block (see §2).
   - Remove `#[allow(unused_variables, unreachable_code)]` from the handler (line 103).
5. **Modify** `programs/shielded_pool_anchor/src/zk_hash.rs`:
   - Remove `#![cfg_attr(not(feature = "mock-verifier"), allow(dead_code))]` (line 4).
6. **Keep** the mock-verifier path intact and all mock-verifier tests passing.
7. **Update** `tests/fixtures/zk/withdraw_sol_v1/artifact_manifest.json` — status from
   `"placeholder"` to `"real"`, with all hash fields populated.

---

## 8. Error Handling Policy

All `Groth16Error` variants from `Groth16Verifier::new(...)` or `verifier.verify()` map
to `ShieldedPoolError::InvalidProof`. No new error variants are needed.

**Known `Groth16Error` variants (groth16-solana 0.2.0):**

| Variant                         | Origin                                        |
| ------------------------------- | --------------------------------------------- |
| `ProofVerificationFailed`       | pairing result is not 1                       |
| `PreparingInputsG1MulFailed`    | `alt_bn128_multiplication` syscall error      |
| `PreparingInputsG1AdditionFailed` | `alt_bn128_addition` syscall error          |
| `InvalidPublicInputsLength`     | `vk_ic.len() != NR_INPUTS + 1`               |
| `PublicInputGreaterThanFieldSize` | public input ≥ Fr modulus (from `verify()`) |
| `InvalidG1Length`               | proof_a or proof_c wrong length               |
| `InvalidG2Length`               | proof_b wrong length                          |

All of these are opaque failures from the caller's perspective. The semantic checks
before the verifier call already handle the known-good cases. A single `InvalidProof`
surface is simpler and does not leak internal verifier state.

**`InvalidPublicInputsLength` note:** with a correctly constructed VK constant
(`vk_ic.len() == 4`), this variant should never fire. It still maps to `InvalidProof`.

---

## 9. Compute Budget Risk

The real verification cost has not been measured for this program. Key estimates and
unknowns:

| Component                              | Estimate                 | Notes                                       |
| -------------------------------------- | ------------------------ | ------------------------------------------- |
| `compute_tx_hash` (two Poseidon calls) | ~15,000–30,000 CU        | CU checkpoints in mock-verifier path        |
| `alt_bn128_multiplication` × 3         | unknown                  | one per public input, `prepare_inputs`      |
| `alt_bn128_addition` × 3              | unknown                  | IC accumulation, `prepare_inputs`           |
| `alt_bn128_pairing` (4 pairs)          | unknown, likely dominant | groth16-solana: "less than 200,000 CU total"|

The groth16-solana README states total verification costs less than 200,000 CU. The
default Solana transaction compute limit is 200,000 CU. This means clients will very
likely need a `ComputeBudget::set_compute_unit_limit` instruction. The exact required
limit must be measured with a real proof against the target runtime.

**Do not document or rely on a fixed CU value until real benchmarks are available.**

---

## 10. Test Plan After Real Artifacts

All of these tests require a real Groth16 proof and VK.

**Happy path:**
- Real proof accepted (canonical test vector)
- `NullifierConsumed` event emitted on success
- `ZkWithdrawExecuted` event emitted on success
- `nullifier_marker.used = true` after success
- Pool balance decremented correctly after success

**Tamper/rejection tests (all must return `InvalidProof`):**
- Tampered `proof_a` bytes
- Tampered `proof_b` bytes
- Tampered `proof_c` bytes
- Wrong `root` (valid Fr, in allowed_roots, mismatches proof)
- Wrong `nullifier_hash` (valid Fr, unused, mismatches proof)
- Wrong `recipient` → different on-chain `tx_hash`
- Wrong `relayer` → different on-chain `tx_hash`
- Wrong `fee` → different on-chain `tx_hash`
- Wrong `denomination` → different on-chain `tx_hash`
- Wrong `chain_id` baked into proof → different on-chain `tx_hash`
- Wrong `expiry_slot` baked into proof
- Wrong `circuit_version` baked into proof
- Proof generated with wrong VK

**Invariant preservation:**
- Nullifier replay still returns `NullifierAlreadyUsed` after real proof success
- Semantic checks still fire before verifier call (ordering preserved)
- No state mutation on proof failure (pool balance and `nullifier_marker.used` unchanged)
- `Paused`, `UnknownMerkleRoot`, `NonCanonicalRoot`, `NonCanonicalNullifierHash`,
  `SettlementExpired` all fire before the verifier call with the expected error

**Mock-verifier preservation:** all existing tests in `tests/withdraw_zk.ts` must
continue to pass under the mock-verifier build. The real verifier integration does not
deprecate the mock suite.

---

## 11. Deployment Safety

The following constraints apply when the real verifier lands:

- **Mock-verifier guard** (`scripts/ops/check_deploy_artifact_not_mock.sh`) must remain.
  The guard scans the compiled `.so` for sentinel strings present only in mock-verifier
  builds. Real verifier integration does not remove the mock-verifier feature — it changes
  the default build only.
- **Binary-embedded VK:** the program binary hash changes on every VK rotation. Release
  docs must record `sha256sum target/deploy/shielded_pool_anchor.so` and
  `sha256sum verification_key.json` for each deployment. Both hashes must be traceable
  to the reviewed `artifact_manifest.json`.
- **VK rotation = program upgrade:** until `VkRegistry` PDA is implemented, any VK
  change requires the upgrade authority keypair. Document this in
  `docs/DEVNET_ALPHA_RUNBOOK.md`.
- **Deploy checklist additions** (required for first real verifier deploy):
  - Record binary hash and VK hash in release docs
  - Confirm `verification_key_hash_sha256` in `artifact_manifest.json` matches the
    committed VK bytes in `zk_vk_withdraw_sol_v1.rs`
  - Run `check_deploy_artifact_not_mock.sh` — must still pass
  - Document required `ComputeBudget::set_compute_unit_limit` value for callers

---

## 12. Proposed PR Sequence

1. **`docs(zk): plan real Groth16 verifier wiring`**
2. **`test(zk): add verification_key parser shape tests`** — `lib/zk_prover/vk_parser.ts`
   and synthetic VK shape fixture; pins expected `Groth16Verifyingkey` byte layout;
   validates `vk_parser.ts` is ready before real VK generation
3. **Operational** — generate real `WITHDRAW_SOL_V1` artifacts (not a code PR):

   Before this operational pass starts:
   - final `WITHDRAW_SOL_V1.circom` source must be located
   - circuit source hash must be recorded
   - public signal order must be confirmed as `[root, nullifier_hash, tx_hash]`
   - circuit must be frozen for this artifact pass

   If the circuit source is missing or still changing, stop before generating `.r1cs`, `.zkey`, VK, proof, or public input artifacts.

   - Follow [`PHASE4_REAL_ARTIFACT_PREFLIGHT_RUNBOOK.md`](PHASE4_REAL_ARTIFACT_PREFLIGHT_RUNBOOK.md) for the complete preflight checklist
   - Follow procedure in `tests/fixtures/zk/withdraw_sol_v1/README.md`
   - Produce `proof.json`, `public.json`, `verification_key.json`
   - Validate `verification_key.json` with `vk_parser.ts` before proceeding
   - Hash all artifacts; update `artifact_manifest.json`

   The operational artifact-generation pass should follow the preflight runbook before any VK constant PR.

4. **`feat(zk): embed WITHDRAW_SOL_V1 VK constant [freeze-ok]`**:
   - Add `zk_vk_withdraw_sol_v1.rs` with `WITHDRAW_SOL_V1_VK` constant
   - Update `lib.rs` and `zk_verifier.rs`
   - Update `artifact_manifest.json` status to `"real"`
5. **`feat(zk): wire real Groth16 verifier into withdraw_zk [freeze-ok]`**:
   - Replace default-build `InvalidProof` stub
   - Implement `verify_withdraw_sol_v1_proof` with `Groth16Verifier::new + verify()`
   - Remove `#[allow(unused_variables, unreachable_code)]` from handler
   - Remove dead_code suppression from `zk_hash.rs`
6. **`test(zk): add real Groth16 proof integration suite`**:
   - All tamper/rejection/invariant tests from §10
   - Compute budget measurement and `ComputeBudget` instruction
7. **`docs(ops): document compute budget and verifier deployment procedure`**:
   - Required `ComputeBudget::set_compute_unit_limit` value
   - Updated deploy checklist with VK hash verification step
8. **`feat(zk): design VkRegistry PDA`** (future, production):
   - New account layout, admin rotation, IDL changes
   - Migration path from binary-embedded VK

**Note on combining steps 3 and 4:** these are tightly coupled — the embedded VK is
required before the verifier call is meaningful. If testing them independently is not
practical, they may be combined into a single `[freeze-ok]` PR.

---

## 13. Blockers Before Code Wiring

The following are hard blockers before any of the feat PRs above can land:

- No real `verification_key.json` — `artifact_manifest.json.verification_key_hash_sha256`
  is `null`
- No real `proof.json` — `artifact_manifest.json.canonical_proof_fixture_hash_sha256`
  is `null`
- `artifact_manifest.json` status is still `"placeholder"`
- Compute budget unmeasured — required `ComputeBudget` value unknown
- No real proof integration tests

---

## 14. Cross-References

| Document / File | Purpose |
| --- | --- |
| [`PHASE4_STATUS_AND_GROTH16_CHECKLIST.md`](PHASE4_STATUS_AND_GROTH16_CHECKLIST.md) | Integration status and full checklist |
| [`PHASE4_WITNESS_EXPORT.md`](PHASE4_WITNESS_EXPORT.md) | Off-chain prover-input export tool; proof encoding boundary |
| [`PHASE4_WITHDRAW_ZK_INTERFACE.md`](PHASE4_WITHDRAW_ZK_INTERFACE.md) | Full instruction interface specification |
| `tests/fixtures/zk/withdraw_sol_v1/README.md` | Canonical artifact generation procedure |
| `tests/fixtures/zk/withdraw_sol_v1/artifact_manifest.json` | Artifact status and hash registry |
| `programs/shielded_pool_anchor/src/zk_verifier.rs` | Verifier stub and `WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT` |
| `programs/shielded_pool_anchor/src/instructions/withdraw_zk.rs` | Handler; insertion point at `#[cfg(not(feature = "mock-verifier"))]` block |
| `programs/shielded_pool_anchor/src/zk_hash.rs` | `compute_tx_hash` and `compute_pubkeys_hash` |
| `programs/shielded_pool_anchor/src/constants.rs` | `is_canonical_fr`, `BN254_FR_MODULUS` |
