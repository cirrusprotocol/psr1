# Phase 4 Real Artifact Preflight Runbook

> **Historical status note.** This document records Phase 4 artifact generation
> planning at the time it was written. See [`README.md`](../../../README.md) and
> [`docs/ZK_REAL_PROOF_CU_BENCHMARK.md`](../../ZK_REAL_PROOF_CU_BENCHMARK.md) for current
> status.
>
> This runbook documents the procedure for real `WITHDRAW_SOL_V1` artifact generation.
> Do not run the generation commands casually. Do not commit proving keys,
> witnesses, or private prover inputs.

---

## 1. Scope

This runbook covers the preflight for generating:

- compiled circuit metadata / `.r1cs` hash
- final proving key hash
- `verification_key.json` validation
- `proof.json` validation
- `public.json` order validation
- `artifact_manifest.json` update plan

This runbook does **not** cover:

- mainnet deployment
- audited circuit readiness
- `VkRegistry` PDA governance

The trusted setup ceremony policy for devnet/private-alpha artifacts is covered in §2.5.

---

## 2. Current repository state

- Real artifacts are not committed
- `artifact_manifest.json` is `"placeholder"` and all hash fields are `null`
- Synthetic proof and VK fixtures exist only for parser shape tests
- `proof_encoder.ts` and `vk_parser.ts` exist and are shape-tested
- `verification_key.json` remains git-ignored
- `proof.json` remains git-ignored
- `*.zkey` / `*.r1cs` / `*.wtns` remain git-ignored

---

## 2.5 Trusted setup ceremony policy

For `WITHDRAW_SOL_V1` devnet/private-alpha artifacts, the following policy applies. All artifacts generated under this policy are labeled `devnet-only` and `not-audited`. Do not use them in any environment where real user funds are at risk.

### Phase 1 — Powers of Tau

Use `powersOfTau28_hez_final_13.ptau` (power 13, supports up to 8192 constraints).

The current witness dry-run reports 6552 non-linear constraints. Power 13 provides sufficient capacity with approximately 25% headroom. If the circuit is restructured such that the constraint count exceeds 8192, the entire artifact set must be regenerated from an appropriately sized ptau.

The ptau file is not committed to this repo.

Before running any setup command:

1. Download the ptau from the official iden3/snarkjs or Hermez source. The iden3 organization is the authoritative source.
2. Verify the SHA-256 of the downloaded file against the officially published hash. Do not proceed if verification fails.
3. Do not use mirrors or unverified re-hosts.
4. Record the verified source URL in `artifact_manifest.json.ptau_source_url`.
5. Record the verified SHA-256 in `artifact_manifest.json.ptau_hash_sha256`.
6. Stop if the official hash cannot be found or verified from the iden3 source.

This document does not hardcode a ptau URL or hash. Verify the official hash at download time; do not transcribe it from a prior document.

### Phase 2 — Circuit-specific ceremony

A single local Phase 2 contribution is acceptable for devnet/private-alpha artifacts.

Contribution entropy must come from a real random source. Deterministic, fixed, checked-in, or reused entropy is not acceptable. Entropy must not be stored after the contribution command completes.

Record the contribution hash printed by snarkjs in `artifact_manifest.json.phase2_contribution_hash`.

Mainnet promotion requires a multi-contributor Phase 2 ceremony with at least three independent contributors and published contribution hashes.

### Operator-controlled proving key (`.zkey`)

The final `.zkey` is an operator-controlled proving key. It is not a cryptographic secret that enables false-proof forgery — Groth16 soundness prevents that — but it enables valid proof generation for satisfiable inputs. Keep it out of git and public or shared infrastructure.

Record its SHA-256 in `artifact_manifest.json.proving_key_hash_sha256`.

After VK export and canonical proof/public generation, either archive the `.zkey` to secure operator storage outside the repo or discard it. Document that choice in `artifact_manifest.json.notes` during the artifact generation pass.

### Verification key, proof, and public input commit policy

| Artifact | Default commit policy | Notes |
| --- | --- | --- |
| `.zkey` | Never commit | Operator-controlled proving key; record SHA-256 in manifest. |
| `verification_key.json` | Do not commit by default | Record SHA-256 in manifest; preferred committed VK form is Rust constant. |
| `proof.json` | Do not commit by default | Record SHA-256 if generated; validate through proof/public-input helpers. |
| `public.json` | Do not commit by default | Normalize and compare through existing public input helpers. |
| `zk_vk_withdraw_sol_v1.rs` | Commit later in reviewed `[freeze-ok]` PR | Generated Rust VK constant used by the program. |
| `artifact_manifest.json` | Commit when updated deliberately | Tracks hashes, source URLs, audit status, and deployment scope. |

Raw `verification_key.json`, `proof.json`, and `public.json` may only be committed as deliberate reviewed exceptions.

### Circuit source hash gate

Before running `snarkjs groth16 setup`, record the circuit source hash:

```bash
sha256sum circuits/WITHDRAW_SOL_V1.circom
```

Store the result in `artifact_manifest.json.circuit_source_hash_sha256` immediately before setup. This field is `null` in this PR and is populated during the operational artifact generation pass, after confirming no circuit source changes are pending.

### Devnet scope and audit status

Artifacts generated under this policy carry:

- `artifact_manifest.json.audit_status = "not-audited"`
- `artifact_manifest.json.deployment_scope = "devnet-only"`

**Do not use these artifacts on mainnet or in any environment where real user funds are at risk.** Mainnet promotion requires an external circuit audit and a multi-contributor Phase 2 ceremony with published contribution hashes.

---

## Circuit source readiness gate

Real artifact generation must not start until the `WITHDRAW_SOL_V1` circuit source has been reviewed and frozen.

A source draft is now available at `circuits/WITHDRAW_SOL_V1.circom`. This draft has not yet been reviewed against the locked TS/Rust hash formulas and has not been compiled. It must be reviewed before any generation step. Artifact generation is still blocked until the review and freeze gates below are cleared.

The circuit source must match all of the following locked project assumptions:

- Circuit name: `WITHDRAW_SOL_V1`
- 3 public inputs: `root`, `nullifier_hash`, `tx_hash` (in that IC order)
- `IC.length = 4` (`nPublic + 1`)
- `circuit_version = 1` (matches `SUPPORTED_CIRCUIT_VERSION` on-chain)
- Same Poseidon/hash construction as `computeTxHash` in `lib/zk_prover/witness.ts` (BN254 x5, circomlib-compatible)
- Same Merkle tree depth and empty subtree constants as documented in the repo (`TREE_DEPTH = 20`)

Do not generate artifacts from an unfrozen circuit. If the circuit changes after artifacts are generated, the entire artifact set (`.r1cs`, `.zkey`, VK, proof, `public.json`) is invalidated and must be regenerated.

If the circuit source lives outside this repo, record before starting:

- exact path or repository URL
- commit hash or other immutable source reference
- SHA-256 hash of the `.circom` source file
- circom version used to compile it
- snarkjs version used for setup and proof generation

The circuit source hash should be captured alongside the `.r1cs` hash. `artifact_manifest.json` records `circuit_hash_sha256` for the compiled `.r1cs` and `circuit_source_hash_sha256` for the circuit source file. Record the circuit source hash in `artifact_manifest.json.circuit_source_hash_sha256` immediately before setup.

**Before generation, confirm:**

- [ ] `WITHDRAW_SOL_V1.circom` source is located
- [ ] source is final/frozen for this artifact pass
- [ ] public signal order is `[root, nullifier_hash, tx_hash]`
- [ ] `nPublic = 3`
- [ ] expected VK `IC.length = 4`
- [ ] circuit version is `1`
- [ ] Poseidon/hash inputs match `computeTxHash`
- [ ] circuit source hash recorded in `artifact_manifest.json.circuit_source_hash_sha256`
- [ ] compile command recorded
- [ ] circom/snarkjs versions recorded

---

## 3. Files and commit policy

| File / pattern | Purpose | Commit policy |
| --- | --- | --- |
| `*.zkey` | proving key | never commit |
| `*.wtns` | witness | never commit |
| `witness.json` / `witness_export.json` | private/derived witness data | never commit |
| `*.r1cs` | compiled circuit constraints | do not commit unless explicitly approved; record hash |
| `verification_key.json` | snarkjs verifying key output | normally keep ignored; validate with `vk_parser.ts`; commit only if explicitly approved |
| `proof.json` | canonical proof fixture | normally keep ignored; validate with `proof_encoder.ts`; commit only if sanitized and approved |
| `public.json` | public inputs | may be committed only if deterministic/non-private and reviewed |
| `artifact_manifest.json` | metadata/hash record | commit updated version when real artifacts are accepted |
| `zk_vk_withdraw_sol_v1.rs` | future generated Rust VK constant | commit in dedicated `[freeze-ok]` PR only |

---

## 4. Preflight environment checks

Run these before generating any artifacts:

```bash
git status --short
node --version
npm --version
cargo --version
anchor --version
solana --version
npm run lint
npx tsc --noEmit
npm run test:zk-indexer
```

If the repo is dirty, stop. If tests fail, stop. If parser shape tests fail, stop.

---

## 5. Generation command template

The commands below are a template only. Do not run without final circuit paths and reviewed parameters.

**If `CIRCUIT_SOURCE` is unknown, stop. Do not compile or generate artifacts.**

```bash
# TEMPLATE ONLY — do not run without final circuit paths and reviewed parameters.

CIRCUIT_NAME=WITHDRAW_SOL_V1
CIRCUIT_SOURCE=<path-to-WITHDRAW_SOL_V1.circom>
CIRCUIT_SOURCE_SHA256=<sha256-of-circom-source>
ARTIFACT_DIR=tests/fixtures/zk/withdraw_sol_v1
BUILD_DIR=<path-to-circuit-build>
PTAU=<path-to-reviewed-ptau>
R1CS=<path-to-WITHDRAW_SOL_V1.r1cs>
WASM=<path-to-WITHDRAW_SOL_V1.wasm>
ZKEY_FINAL=<path-to-WITHDRAW_SOL_V1_final.zkey>
INPUT_JSON=<path-to-canonical-input.json>

# Compile circuit
# circom "$CIRCUIT_SOURCE" --r1cs --wasm --sym -o "$BUILD_DIR"

# Setup / zkey generation
# snarkjs groth16 setup "$R1CS" "$PTAU" <initial.zkey>
# snarkjs zkey contribute <initial.zkey> "$ZKEY_FINAL" --name="<name>" -e="<entropy>"

# Export VK
# snarkjs zkey export verificationkey "$ZKEY_FINAL" "$ARTIFACT_DIR/verification_key.json"

# Generate witness
# node "$BUILD_DIR/${CIRCUIT_NAME}_js/generate_witness.js" \
#   "$WASM" "$INPUT_JSON" "$ARTIFACT_DIR/witness.wtns"

# Generate proof
# snarkjs groth16 prove "$ZKEY_FINAL" "$ARTIFACT_DIR/witness.wtns" \
#   "$ARTIFACT_DIR/proof.json" "$ARTIFACT_DIR/public.json"

# Verify proof locally
# snarkjs groth16 verify "$ARTIFACT_DIR/verification_key.json" \
#   "$ARTIFACT_DIR/public.json" "$ARTIFACT_DIR/proof.json"
```

Verify all paths, ptau file, and parameters against the actual circuit toolchain before running any of the above commands.

---

## 6. Validate `verification_key.json`

After exporting `verification_key.json`, validate it with `lib/zk_prover/vk_parser.ts` before proceeding:

```bash
npx ts-node -e '
const { loadAndEncodeSnarkjsGroth16VerificationKey } = require("./lib/zk_prover/vk_parser");
const vk = loadAndEncodeSnarkjsGroth16VerificationKey("tests/fixtures/zk/withdraw_sol_v1/verification_key.json");
console.log({
  nrPubinputs: vk.nrPubinputs,
  vkIcLength: vk.vkIc.length,
  alphaLen: vk.vkAlphaG1.length,
  betaLen: vk.vkBetaG2.length,
  gammeLen: vk.vkGammeG2.length,
  deltaLen: vk.vkDeltaG2.length
});
'
```

Expected output:

```text
{ nrPubinputs: 4, vkIcLength: 4, alphaLen: 64, betaLen: 128, gammeLen: 128, deltaLen: 128 }
```

The parser checks:

- `protocol === "groth16"`
- `curve === "bn128"`
- `nPublic === 3`
- `IC.length === 4`
- G1 shape: `[x_dec, y_dec, "1"]`; G2 shape: `[[c0,c1],[c0,c1],[z0,z1]]`
- All coordinates are canonical BN254 Fq field elements (< Fq modulus)
- `vk_gamma_2` maps to `vkGammeG2` in the output (note: snarkjs uses `vk_gamma_2`; crate field is `vk_gamme_g2` — intentional typo in groth16-solana 0.2.0)

If the parser throws, do not proceed to the VK constant PR.

---

## 7. Validate `proof.json`

After generating `proof.json`, validate it with `lib/zk_prover/proof_encoder.ts`:

```bash
npx ts-node -e '
const { loadAndEncodeSnarkjsGroth16Proof } = require("./lib/zk_prover/proof_encoder");
const proof = loadAndEncodeSnarkjsGroth16Proof("tests/fixtures/zk/withdraw_sol_v1/proof.json");
console.log({
  proofALen: proof.proofA.length,
  proofBLen: proof.proofB.length,
  proofCLen: proof.proofC.length
});
'
```

Expected output:

```text
{ proofALen: 64, proofBLen: 128, proofCLen: 64 }
```

This does **not** verify cryptographic validity. It checks shape, decimal field encoding, Fq coordinate bounds, projective z-coordinates, and byte serialization order. A proof that passes the encoder is not confirmed valid until local `snarkjs groth16 verify` succeeds.

---

## 8. Validate `public.json`

Expected public input order:

```text
public[0] = root
public[1] = nullifier_hash
public[2] = tx_hash
```

Use `lib/zk_prover/public_inputs.ts` to normalize and compare `public.json` against `public_test_vector.json`:

```bash
npx ts-node -e '
const { loadAndComparePublicInputs, formatPublicInputComparison } = require("./lib/zk_prover/public_inputs");
const result = loadAndComparePublicInputs(
  "tests/fixtures/zk/withdraw_sol_v1/public.json",
  "tests/fixtures/zk/withdraw_sol_v1/public_test_vector.json"
);
console.log(formatPublicInputComparison(result));
if (!result.ok) process.exit(1);
'
```

Expected output:

```text
PASS — public inputs match test vector
```

This validates:

- `public.json` is an array of exactly 3 strict decimal strings
- decimal values convert correctly to 64-char big-endian hex
- `public[0]` (root) matches `public_test_vector.json.root_be_hex`
- `public[1]` (nullifier_hash) matches `nullifier_hash_be_hex`
- `public[2]` (tx_hash) matches `tx_hash_be_hex` (locked parity vector: `08801aacd949e6f3725c5e1f2d399504c1f8ef2507bcd57eba04a19dc663637a`)
- `public_test_vector.json.public_inputs_order` equals `["root", "nullifier_hash", "tx_hash"]`

This does **not** verify cryptographic proof validity. Run after `snarkjs groth16 prove` and in addition to `snarkjs groth16 verify`.

---

## 9. Hash artifacts

Record SHA-256 hashes of all generated artifacts before updating `artifact_manifest.json`:

```bash
sha256sum \
  <path-to-WITHDRAW_SOL_V1.r1cs> \
  <path-to-WITHDRAW_SOL_V1_final.zkey> \
  tests/fixtures/zk/withdraw_sol_v1/verification_key.json \
  tests/fixtures/zk/withdraw_sol_v1/proof.json \
  tests/fixtures/zk/withdraw_sol_v1/public.json
```

Mapping to `artifact_manifest.json` fields:

| Hash | Manifest field |
| --- | --- |
| `.r1cs` | `circuit_hash_sha256` |
| final `.zkey` | `proving_key_hash_sha256` |
| `verification_key.json` | `verification_key_hash_sha256` |
| `proof.json` or encoded proof fixture | `canonical_proof_fixture_hash_sha256` |

`public.json` hash can be noted alongside the other artifact hashes for traceability, but the current manifest schema does not have a dedicated field for it.

The manifest records `circuit_hash_sha256` for the compiled `.r1cs` and `circuit_source_hash_sha256` for the circuit source file. The circuit source hash ties the artifact set to the specific circuit version and must be retrievable if the artifacts are ever audited.

---

## 10. Updating `artifact_manifest.json`

`status` changes from `"placeholder"` to `"real"` only after all of the following are true:

- local `snarkjs groth16 verify` passes
- `vk_parser.ts` accepts `verification_key.json`
- `proof_encoder.ts` accepts `proof.json`
- `public.json` order is confirmed
- all required SHA-256 hashes are recorded
- a reviewer confirms no private data is committed

Example shape when ready:

```json
{
  "schema_version": "2",
  "circuit": "WITHDRAW_SOL_V1",
  "status": "real",
  "audit_status": "not-audited",
  "deployment_scope": "devnet-only",
  "notes": "Real artifact hashes recorded after official ptau verification, local Phase 2 contribution, proof verification, and parser validation.",
  "ptau_source_url": "<verified-iden3-source-url>",
  "ptau_hash_sha256": "<sha256-ptau-file>",
  "circuit_source_hash_sha256": "<sha256-WITHDRAW_SOL_V1.circom>",
  "phase2_contribution_hash": "<contribution-hash-printed-by-snarkjs>",
  "circuit_hash_sha256": "<sha256-r1cs>",
  "proving_key_hash_sha256": "<sha256-final-zkey>",
  "verification_key_hash_sha256": "<sha256-verification-key-json>",
  "canonical_proof_fixture_hash_sha256": "<sha256-proof-json-or-encoded-proof>",
  "generated_at": "<ISO-8601 timestamp>",
  "generator_tool": "snarkjs@<version> + circom@<version>"
}
```

Do not modify `artifact_manifest.json` until all gate conditions above are met. `tests/zk_real_fixture_shape.ts` asserts `status === "placeholder"` and will fail when `status` changes — this is intentional. Update that test in the same PR that updates the manifest.

---

## 11. Gate before VK constant PR

Before `feat(zk): embed WITHDRAW_SOL_V1 VK constant [freeze-ok]` can land:

- `artifact_manifest.json` reviewed and ready to update
- `verification_key.json` passes `vk_parser.ts` with `nrPubinputs === 4` and `vkIc.length === 4`
- `proof.json` passes `proof_encoder.ts` with `proofALen === 64`, `proofBLen === 128`, `proofCLen === 64`
- `public.json` order confirmed as `[root, nullifier_hash, tx_hash]`
- local `snarkjs groth16 verify` passes
- SHA-256 hashes recorded
- no ignored private/proving artifacts staged (`git status --short` clean of `*.zkey`, `*.wtns`, `witness.json`)
- exact Rust VK generation strategy reviewed (see `docs/PHASE4_GROTH16_VERIFIER_WIRING_PLAN.md` §5–6)

---

## 12. Git safety checks

Run before any commit during the artifact generation pass:

```bash
git status --short
git check-ignore tests/fixtures/zk/withdraw_sol_v1/verification_key.json
git check-ignore tests/fixtures/zk/withdraw_sol_v1/proof.json
git check-ignore tests/fixtures/zk/withdraw_sol_v1/witness.wtns
git check-ignore tests/fixtures/zk/withdraw_sol_v1/witness.json
git check-ignore tests/fixtures/zk/withdraw_sol_v1/witness_export.json
git check-ignore <path-to-WITHDRAW_SOL_V1_final.zkey>
git diff --cached --name-status
```

Each `git check-ignore` should print the path (confirming it is ignored). If a path is not printed, that file is not git-ignored and must not be staged.

`git diff --cached --name-status` must not show any proving key, witness, or private artifact paths.

---

## 13. Failure handling

If any validation step fails:

- Do not patch around parser errors by editing `vk_parser.ts` or `proof_encoder.ts` without source-level review.
- Do not reorder public inputs in `public.json` without confirming the circuit's IC accumulation order.
- Do not commit generated files when validation is failing.
- If the parser rejects the VK or proof, investigate the snarkjs output and encoder assumptions before proceeding.
- If `snarkjs groth16 verify` fails, the proving key or VK generation may have an error — regenerate rather than committing a bad artifact.

---

## 14. Next step after this runbook

After this runbook lands, the next work item is an operational artifact-generation pass, not a code PR. The result of that pass determines the next code PR:

- If `vk_parser.ts` and `proof_encoder.ts` both accept the outputs → proceed to `feat(zk): embed WITHDRAW_SOL_V1 VK constant [freeze-ok]`
- If the encoder rejects a coordinate or the parser finds a layout mismatch → fix the mismatch in a separate PR first
- If the circuit changes → update the circuit, regenerate artifacts, and revalidate before committing VK bytes

See [`PHASE4_GROTH16_VERIFIER_WIRING_PLAN.md`](PHASE4_GROTH16_VERIFIER_WIRING_PLAN.md) §12 for the full proposed PR sequence.
