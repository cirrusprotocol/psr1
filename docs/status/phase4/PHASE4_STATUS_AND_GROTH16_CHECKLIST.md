# Phase 4 Status and Groth16 Integration Checklist

> **Historical Phase 4 planning and checklist snapshot.**
>
> **Current state (2026-06-08):** The real `WITHDRAW_SOL_V1` Groth16 verifier is wired and
> deployed on devnet. The verifying key is binary-embedded in
> `programs/shielded_pool_anchor/src/zk_vk_withdraw_sol_v1.rs`. LiteSVM real-proof
> integration tests pass (`programs/shielded_pool_anchor/tests/litesvm_real_proof.rs`).
> CU measured: 119,664 (LiteSVM), 119,953 (devnet simulation), 126,010 (devnet live send).
> A real-proof devnet simulation succeeded (`simulationOk: true`), and a guarded
> `withdraw_zk --send` live send subsequently succeeded on devnet: transaction finalized,
> nullifier PDA created, balances settled.
>
> See
> [`../devnet/2026-06-08-withdraw-zk-real-proof-smoke.md`](../devnet/2026-06-08-withdraw-zk-real-proof-smoke.md)
> (simulation record) and
> [`../devnet/2026-06-08-withdraw-zk-live-send-smoke.md`](../devnet/2026-06-08-withdraw-zk-live-send-smoke.md)
> (live send record).
>
> **The sections below are a historical planning record.** The "Current Implemented State"
> section (§1) and "What Is Not Implemented" section (§4) describe the codebase at the time
> this document was written, not the current state. Do not treat the unresolved items in §4
> as currently outstanding — the core verifier integration is complete.
>
> **The mock-verifier path (`--features mock-verifier`) remains available** for local
> integration tests and must never be deployed with real value.

---

## 1. Current Implemented State

The following are fully implemented and merged:

**`withdraw_zk` instruction scaffold** (`programs/shielded_pool_anchor/src/instructions/withdraw_zk.rs`)

- Instruction signature is stable and matches the intended real-verifier interface:
  `proof_a: [u8; 64]`, `proof_b: [u8; 128]`, `proof_c: [u8; 64]`, `root: [u8; 32]`,
  `nullifier_hash: [u8; 32]`, `denomination: u64`, `fee: u64`, `expiry_slot: u64`,
  `circuit_version: u64`
- All semantic checks are implemented in order before any state mutation:
  - Pause gate (`config.paused`)
  - Circuit version check (`circuit_version == SUPPORTED_CIRCUIT_VERSION`)
  - Denomination bucket membership (`ALLOWED_BUCKET_AMOUNTS`)
  - Fee bounds (`fee <= denomination`, `fee >= NullifierMarker rent`)
  - Expiry slot (`clock.slot <= expiry_slot`)
  - Canonical BN254 Fr check for `root`
  - Canonical BN254 Fr check for `nullifier_hash`
  - Root allowlist fail-closed (empty `allowed_roots` → `NoAllowedRootsConfigured`)
  - Root allowlist membership (`root` ∈ `config.allowed_roots`)
  - Pool spendable balance check
  - Nullifier replay protection (`nullifier_marker.used`)
- Lamport settlement: `pool -= denomination`, `recipient += denomination - fee`, `relayer += fee`
- `NullifierMarker.used = true` after success
- `NullifierConsumed` and `ZkWithdrawExecuted` events emitted on success

**On-chain `tx_hash` recomputation** (`programs/shielded_pool_anchor/src/zk_hash.rs`)

- `tx_hash` is computed on-chain using `solana-poseidon` (BN254 x5, big-endian)
- Formula is locked and byte-identical to `circomlibjs 0.1.7` for the same inputs
- Rust unit tests and TypeScript parity suite (`tests/zk_tx_hash_parity.ts`) pin the vectors

**Mock-verifier mode** (`#[cfg(feature = "mock-verifier")]`)

- Validates a deterministic local-test-only proof fixture (see §4)
- Integration test suite (`tests/withdraw_zk.ts`) covers all semantic checks and fixture
  binding tests
- `scripts/run_all_tests.sh` manages the mock-verifier build and test lifecycle

**Deploy guard** (`scripts/ops/check_deploy_artifact_not_mock.sh`)

- Scans the compiled `.so` for sentinel strings present only in mock-verifier builds
- `scripts/deploy_devnet.sh` always rebuilds without feature flags before deploying and
  runs this guard; deploy is blocked if sentinels are found

**Default build (no feature flag)** — _historical; see preamble for current state_

- ~~`withdraw_zk` returns `InvalidProof` unconditionally before any state mutation~~
- ~~This is the safe non-production default~~
- The real `WITHDRAW_SOL_V1` verifier path (`crate::zk_verifier::verify_withdraw_sol_v1_proof`)
  has replaced the unconditional stub. The two lines above are no longer accurate.

**`groth16-solana` dependency probe** (`programs/shielded_pool_anchor/src/zk_verifier.rs`)

_Historical: at the time of writing, `zk_verifier.rs` was a dependency-probe stub that did
not perform real Groth16 verification. The real verifier call is now wired; the stub note
below no longer applies._

~~A dependency-probe module for the future verifier boundary exists in
`programs/shielded_pool_anchor/src/zk_verifier.rs`. It does not perform real Groth16
verification yet; the default `withdraw_zk` build still returns `InvalidProof` until real
VK/proof integration lands.~~

**Historical note:** Real Groth16 proof verification was outstanding at the time of writing.
It is now implemented and confirmed on devnet. See the preamble.

---

## 2. Public Input Boundary

The public input order is locked and must not change without a full circuit re-keying.

```
public[0] = root
public[1] = nullifier_hash
public[2] = tx_hash
```

`tx_hash` is computed on-chain as:

```
pubkeys_hash = Poseidon(TAG_TX_INNER=5,
                 program_id_lo,  program_id_hi,
                 pool_pda_lo,    pool_pda_hi,
                 config_pda_lo,  config_pda_hi,
                 recipient_lo,   recipient_hi,
                 relayer_lo,     relayer_hi)

tx_hash = Poseidon(TAG_TX=4,
            pubkeys_hash, denomination, fee,
            config.chain_id, expiry_slot, circuit_version)
```

Each pubkey is split into two 128-bit little-endian halves (`lo = key_bytes[0..16]`,
`hi = key_bytes[16..32]`) and encoded as 32-byte big-endian field elements.

`chain_id` is read from `config.chain_id` — it is NOT an instruction arg.

**`tx_hash` binds:** `program_id`, pool state PDA, config PDA, `recipient`, `relayer`,
`denomination`, `fee`, `config.chain_id`, `expiry_slot`, `circuit_version`.

**`claim_hash` / multi-asset generalization:** out of scope until private SOL withdrawal
works end-to-end. The field name `tx_hash` and the public input order are locked for
`WITHDRAW_SOL_V1`.

---

## 3. Mock-Verifier Boundary

In mock-verifier mode, the program validates a deterministic local-test-only proof
fixture instead of performing a Groth16 pairing check.

**Fixture format:**

| Field            | Description                                                    |
| ---------------- | -------------------------------------------------------------- |
| `proof_a[0..32]` | `root` — same byte representation as the instruction arg      |
| `proof_a[32..64]`| `nullifier_hash` — same byte representation                   |
| `proof_b[0..32]` | `tx_hash` — Poseidon output, 32-byte big-endian               |
| `proof_b[32..64]`| `program_id` — raw 32-byte Solana pubkey bytes                |
| `proof_b[64..96]`| pool state PDA — raw 32-byte Solana pubkey bytes              |
| `proof_b[96..128]`| config PDA — raw 32-byte Solana pubkey bytes                 |
| `proof_c[0..32]` | `recipient` pubkey — raw 32-byte Solana pubkey bytes          |
| `proof_c[32..64]`| `relayer` pubkey — raw 32-byte Solana pubkey bytes            |

**What this is:**

- A byte-level test harness convention, not a cryptographic construction
- `verify_mock_withdraw_zk_proof` in `withdraw_zk.rs` compares each segment byte-by-byte
- Returns `InvalidProof` if any segment mismatches
- Anyone who can construct a valid fixture for any recipient can pass mock verification;
  there is no cryptographic proof security

**What this is not:**

- Not a Groth16 proof
- Not BN254 point validation
- Not a pairing check

The TypeScript helper `buildMockWithdrawProof` in `tests/withdraw_zk.ts` builds the
correct fixture for a given set of parameters. The `CHAIN_ID` constant in that file
must match `config.chain_id` in the on-chain config.

---

## 4. What Is Not Implemented

> **Historical (superseded).** The items below were outstanding when this document was
> written. The core integration — real verifier call, binary-embedded VK, proof point
> handling, CU benchmarking, and the full prover-to-chain path — is now complete and
> confirmed on devnet. The **audit** item remains outstanding; this codebase has not been
> independently audited. See the preamble for current status.

The following remained for the real Groth16 integration at the time of writing:

- **Real Groth16 verifier call.** The on-chain program currently returns `InvalidProof`
  unconditionally in the default build. The real pairing check has not been integrated.
- **Verifying key (VK) storage strategy.** Binary-embedded constant vs. `VkRegistry` PDA
  — not yet decided or implemented.
- **VK governance / update policy.** Who can rotate the VK, under what conditions, with
  what on-chain enforcement.
- **Proof point decoding.** `proof_a`, `proof_b`, `proof_c` must be decoded and validated
  as BN254 G1/G2 points before the pairing check. No BN254 point validation is currently
  performed.
- **Public input canonicalization for the verifier call.** Packing `[root, nullifier_hash,
  tx_hash]` into the format expected by the Groth16 library has not been implemented.
- **Production circuit artifact pinning.** No real proving key or verifying key exists.
  No circuit has been compiled for WITHDRAW_SOL_V1.
- **Real prover-to-chain path.** The full path from note secret → witness export →
  Groth16 prover → `withdraw_zk` transaction with real proof bytes has not been exercised.
- **Real proof encoder validation against circuit output.** `lib/zk_prover/proof_encoder.ts` provides snarkjs proof shape/serialization tests, but the encoding has not yet been verified against real circuit output.
- **Compute budget benchmarking.** The CU cost of on-chain Poseidon + Groth16
  verification for 3 public inputs has not been measured.
- **Real-proof integration tests.** Tests with actual Groth16 output (tamper, wrong root,
  wrong VK, wrong public inputs) cannot run until the prover and VK exist.
- **Audit.** The circuit and on-chain verifier integration have not been audited.
- **Mainnet readiness.** None of the above is done; mainnet deployment is not planned.

---

## 5. Groth16 Integration Checklist

> **Historical checklist.** Sections B through F below were substantially completed as of
> 2026-06-08: VK is binary-embedded, real verifier is wired, LiteSVM real-proof tests pass,
> CU is measured, and the deploy guard is confirmed. Section A has remaining items around
> trusted-setup ceremony and artifact distribution. The checklist is preserved as a planning
> record; individual checkboxes are not retroactively updated here — see the preamble for
> a summary of current state.

### A. Circuit / prover artifacts

- [x] Document real artifact generation preflight runbook (see [`PHASE4_REAL_ARTIFACT_PREFLIGHT_RUNBOOK.md`](PHASE4_REAL_ARTIFACT_PREFLIGHT_RUNBOOK.md))
- [ ] Run real artifact generation preflight
- [ ] Validate real `verification_key.json` with `vk_parser.ts`
- [ ] Validate real `proof.json` with `proof_encoder.ts`
- [x] Add `public.json` normalization/order checker (`lib/zk_prover/public_inputs.ts`, `tests/zk_public_inputs_shape.ts`)
- [ ] Run `public.json` normalization/order checker against real `public.json`
- [ ] Record SHA-256 hashes in `artifact_manifest.json`
- [ ] Confirm no ignored proving/witness artifacts are staged
- [x] Add initial `WITHDRAW_SOL_V1.circom` source draft (`circuits/WITHDRAW_SOL_V1.circom`)
- [ ] Review circuit source against locked TS/Rust hash formulas
- [ ] Confirm circom public signal order is `[root, nullifier_hash, tx_hash]` (run `snarkjs r1cs info` after compile)
- [ ] Confirm circuit source uses `nPublic = 3` / expected `IC.length = 4`
- [ ] Record circuit source SHA-256 before artifact generation (store in `artifact_manifest.json.circuit_source_hash_sha256`)
- [ ] Freeze circuit design for WITHDRAW_SOL_V1
- [ ] Define canonical artifact generation command sequence (see `tests/fixtures/zk/withdraw_sol_v1/README.md` — template already documented)
- [x] Define trusted setup policy for devnet/private-alpha artifacts (see `docs/PHASE4_REAL_ARTIFACT_PREFLIGHT_RUNBOOK.md` §2.5)
- [ ] Verify official `powersOfTau28_hez_final_13.ptau` source and SHA-256
- [ ] Record ptau source URL and SHA-256 in `artifact_manifest.json`
- [ ] Run single local Phase 2 contribution with non-deterministic entropy
- [ ] Record Phase 2 contribution hash in `artifact_manifest.json`
- [ ] Generate proving key and verifying key (trusted setup / ceremony)
- [ ] Export `verification_key.json` from final `.zkey`
- [ ] Generate canonical witness for the deterministic test vector (`public_test_vector.json` params)
- [ ] Generate canonical `proof.json` and `public.json` from the canonical witness
- [ ] Verify proof locally (`snarkjs groth16 verify`) before proceeding
- [ ] Confirm `public.json` equals `[root, nullifier_hash, tx_hash]` in the locked order
- [ ] Run `lib/zk_prover/proof_encoder.ts` against real `proof.json` — confirm no validation errors and byte layout matches `groth16-solana` expectations end-to-end
- [ ] Hash all generated artifacts (`sha256sum`) and record in `artifact_manifest.json`
- [ ] Update `artifact_manifest.json` from `"placeholder"` to `"real"` with all hash fields populated in a reviewed PR
- [ ] Produce a canonical real proof fixture from the prover for the standard test vector
- [ ] Record artifact hashes in docs and pin in tests
- [x] Decide artifact location and `.gitignore` policy for large or private files

The initial fixture directory is `tests/fixtures/zk/withdraw_sol_v1/`; it currently contains a deterministic public-input test vector and a placeholder artifact manifest, not real proof/VK material.

**The current repository intentionally does not commit real proof, VK, or proving artifacts.** The artifact directory contains only public-input and synthetic shape fixtures. No proving key, verifying key, `.r1cs`, `.wtns`, or real `proof.json` is present. `artifact_manifest.json` status is `"placeholder"` and all hash fields are `null` until real artifacts are generated and reviewed.

### B. Verifying key strategy

- [ ] Decide: binary-embedded VK constant vs. `VkRegistry` PDA
  - Binary-embedded: simpler for first integration; requires binary upgrade on VK rotation;
    document this explicitly as a temporary step
  - `VkRegistry` PDA: preferred production direction; requires authority, migration,
    and freeze behavior design
- [ ] If binary-embedded: document upgrade requirements and commit policy for the VK bytes
- [ ] If PDA-based: define `VkRegistry` account layout, authority, and admin rotation
- [ ] Add tests: wrong VK → `InvalidProof`

### C. On-chain verifier integration

See [`PHASE4_GROTH16_VERIFIER_WIRING_PLAN.md`](PHASE4_GROTH16_VERIFIER_WIRING_PLAN.md)
for the detailed wiring plan: insertion point, pseudocode, VK module structure, error
handling policy, and proposed PR sequence. The plan is derived from groth16-solana 0.2.0
source analysis and is source-backed but not yet applied.

- [ ] Confirm `alt_bn128` BN254 syscalls are available and stable in the target runtime version
- [x] Select BN254 / Groth16 library path for first integration (`groth16-solana 0.2.0` dependency probe; real verifier wiring still pending)
- [ ] Verify snarkjs proof encoder output against real circuit proof and VK
      (Source-level byte layout confirmed via groth16-solana 0.2.0 source inspection:
       `proof_a` = `x_BE || negateFq(y)_BE`; `proof_b` = `x.c1_BE || x.c0_BE || y.c1_BE || y.c0_BE`;
       `proof_c` = `x_BE || y_BE`. End-to-end verification with real WITHDRAW_SOL_V1 proof
       and VK remains pending.)
- [x] Add synthetic verification_key parser shape tests — `lib/zk_prover/vk_parser.ts` and
      `tests/zk_vk_parser_shape.ts` pin expected `Groth16Verifyingkey` byte layout:
      G1 = `x_BE||y_BE` (no y-negation), G2 = `x.c1_BE||x.c0_BE||y.c1_BE||y.c0_BE`,
      IC length 4, crate typo `vk_gamme_g2`; 52 shape tests
- [ ] Validate real `verification_key.json` using `lib/zk_prover/vk_parser.ts` before
      committing VK bytes (run `loadAndEncodeSnarkjsGroth16VerificationKey` and confirm
      `nrPubinputs === 4`, `vkIc.length === 4`)
- [ ] Generate reviewed `zk_vk_withdraw_sol_v1.rs` from real `verification_key.json`
- [ ] Add binary-embedded `WITHDRAW_SOL_V1_VK` constant module (`zk_vk_withdraw_sol_v1.rs`);
      confirm `vk_ic` length is 4 (3 public inputs + 1 constant term); confirm `vk_gamme_g2`
      field name matches groth16-solana 0.2.0 crate spelling
- [ ] Decode `proof_a` (G1), `proof_b` (G2), `proof_c` (G1) into expected structures
- [ ] Validate proof point encoding and canonicality (reject non-curve or non-canonical points)
- [ ] Build public input array `[root, nullifier_hash, tx_hash]` from instruction args and
      on-chain computation
- [ ] Wire default-build `withdraw_zk` path: compute `tx_hash`, build `public_inputs`, call
      `verify_withdraw_sol_v1_proof` — see wiring plan §2 for pseudocode
- [ ] Replace `verify_withdraw_sol_v1_proof` stub with `Groth16Verifier::new` + `verify()`
      (use `verify()`, not `verify_unchecked()`); all `Groth16Error` variants → `InvalidProof`
- [ ] Call Groth16 verifier; return `InvalidProof` on any failure
- [ ] Keep all semantic checks before the expensive verifier call — do not change the check order
- [ ] Confirm no state mutation can occur before proof success
- [ ] Remove the `#[cfg(not(feature = "mock-verifier"))] { return Err(error!(InvalidProof)); }`
      stub and replace with the real verifier call in the default build
- [ ] Remove `#[allow(unused_variables, unreachable_code)]` from `withdraw_zk` handler
      (attribute is only needed while the default-build path is unreachable after the stub)
- [ ] Remove `#![cfg_attr(not(feature = "mock-verifier"), allow(dead_code))]` from `zk_hash.rs`
      (suppression is only needed while `compute_tx_hash` is called only from mock path)
- [ ] Benchmark compute units with a real proof; document required
      `ComputeBudget::set_compute_unit_limit` value for callers

### D. Compute budget

- [ ] Benchmark: Poseidon tx_hash + Groth16 pairing CU cost for 3 public inputs
- [ ] Decide: must clients include a `ComputeBudget::set_compute_unit_limit` instruction?
- [ ] Document the required compute unit limit for callers
- [ ] Add integration test that verifies the expected budget is sufficient

### E. Tests

- [ ] Real proof accepted (happy path with actual Groth16 output)
- [ ] Tampered proof bytes rejected (`InvalidProof`)
- [ ] Wrong `root` in proof rejected
- [ ] Wrong `nullifier_hash` in proof rejected
- [ ] Wrong `recipient` (different tx_hash) rejected
- [ ] Wrong `relayer` (different tx_hash) rejected
- [ ] Wrong `fee` in proof (different tx_hash) rejected
- [ ] Wrong `denomination` in proof (different tx_hash) rejected
- [ ] Wrong `chain_id` baked into proof (different tx_hash) rejected
- [ ] Wrong `expiry_slot` baked into proof rejected
- [ ] Wrong `circuit_version` baked into proof rejected
- [ ] Proof generated with wrong VK rejected
- [ ] Nullifier replay still rejected after proof success
- [ ] All semantic checks still fire before the verifier where expected (ordering preserved)
- [ ] Default build no longer returns unconditional `InvalidProof` after real verifier lands
- [ ] Mock-verifier deploy guard still blocks mock artifacts after real verifier is integrated

### F. Deployment safety

- [ ] Keep the mock-verifier deploy guard (`scripts/ops/check_deploy_artifact_not_mock.sh`)
- [ ] Confirm sentinel strings remain present in mock builds after any code changes
- [ ] Confirm no-feature deploy artifact passes the guard after real verifier is integrated
- [ ] Document the release build command and expected artifact hash for each deployment
- [ ] Confirm no keypairs, proving keys, or large artifact files are committed to git
- [ ] If the VK is binary-embedded, store the VK bytes hash and source separately in docs

---

## 6. Suggested PR Sequence

The following is a suggested order. It is not final; adjust based on what the circuit
and prover tooling require.

1. `docs(zk): add Phase 4 status and Groth16 integration checklist`
2. `test(zk): add real prover fixture artifact plumbing` — wire the prover output path
   end-to-end in CI without yet touching the on-chain verifier
3. `test(zk): add snarkjs proof encoder shape tests` — offline TypeScript encoder and
   synthetic shape tests; no real proof/VK artifacts
4. `feat(zk): wire real Groth16 verifier for withdraw_zk [freeze-ok]` — replace the
   unconditional `InvalidProof` stub with the real verifier call; update mock-verifier
   path if the witness format changes
5. `test(zk): real proof integration suite` — positive and negative tests against actual
   Groth16 output; covers VK rotation, tampered bytes, wrong public inputs
6. `docs(ops): compute budget and deployment procedure for real verifier` — document CU
   requirements, required `ComputeBudget` instructions, and the updated deploy checklist

Uncertainties that may change this order:

- BN254 library selection and BPF compatibility (may require a separate evaluation PR)
- Whether the VK is binary-embedded or PDA-based (affects the `feat` PR scope)
- Whether the compute budget can be determined statically or requires runtime measurement

---

## 7. Current Validation Snapshot

Run the following to confirm the codebase is healthy before any Groth16 integration work:

```bash
npm run lint
npx tsc --noEmit
cargo test
npm run test:zk-indexer
bash scripts/run_all_tests.sh
anchor build
bash scripts/ops/check_deploy_artifact_not_mock.sh target/deploy/shielded_pool_anchor.so
```

Expected: all checks pass; the guard prints `no mock-verifier sentinel strings found`.
See `scripts/run_all_tests.sh` for the current suite list and expected output.

---

## 8. Cross-References

| Document | Purpose |
| --- | --- |
| [`PHASE4_WITHDRAW_ZK_INTERFACE.md`](PHASE4_WITHDRAW_ZK_INTERFACE.md) | Full interface spec: account list, instruction args, check order, mock verifier boundary, open questions |
| [`PHASE4_WITNESS_EXPORT.md`](PHASE4_WITNESS_EXPORT.md) | Off-chain prover-input export tool (`witness.json`, `public.json`) |
| [`docs/KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md) | Mock verifier limitation details, deploy guard description |
| [`docs/SECURITY_MODEL.md`](SECURITY_MODEL.md) | Event table, mock-verifier deployment guard, upgrade authority model |
| [`docs/DEVNET_ALPHA_RUNBOOK.md`](DEVNET_ALPHA_RUNBOOK.md) | Operator procedures including root submission and allowed-roots inspection |
| `programs/shielded_pool_anchor/src/instructions/withdraw_zk.rs` | On-chain handler with mock-verifier and default-build paths |
| `programs/shielded_pool_anchor/src/zk_hash.rs` | `compute_tx_hash` and `compute_pubkeys_hash` — locked formula |
| `tests/withdraw_zk.ts` | Integration suite; `buildMockWithdrawProof` fixture helper |
