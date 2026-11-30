# PRIVATE_CLAIM_V1 Stage 4C-lite — VK transcription review procedure

> Devnet-alpha only. Unaudited. This is a **design and review-procedure
> document only**. It promotes no artifact, commits no verifying key, adds no
> generated verifier, implements no verifier logic, touches no handler, and
> changes no program. Everything it describes about a repository VK
> representation is a **candidate representation** — a design for a future,
> separately-gated stage, not an actual representation. It makes no
> trusted-setup quality claim and no production-readiness claim. A
> structurally valid VK is not privacy; a valid proof is not privacy, claim
> truth, user entitlement, identity correctness, or safe metadata.
> `WITHDRAW_SOL_V1` remains a frozen reference adapter.

## 1. Status

**DESIGN / REVIEW PROCEDURE ONLY.**

- No artifact promotion.
- No generated verifier.
- No `verification_key.json` committed — none exists to commit; every
  PRIVATE_CLAIM_V1 ceremony so far was a scratch dev rehearsal, deleted and
  non-promotable by rule.
- No handler work.
- No `programs/`, `circuits/`, or package changes. This document is the only
  repository change of this stage.

## 2. Background

- **Stage 4B-lite** created the structural readiness gate:
  `validatePrivateClaimV1VkShape` in
  `lib/zk_prover/private_claim_vk_readiness.ts` pins the expected R1CS shape
  and VK shape and decides only whether a VK-shaped object **may enter human
  review** — never that it is approved, promoted, or secure.
- **Stage 4B-full** proved, entirely in scratch, that a fresh compile
  reproduces the shape of record and that a scratch-exported
  `verification_key.json` passes that real helper (8/8 checks), round-trips a
  proof, and rejects a tampered public signal. The scratch was deleted;
  nothing was promoted.
- **Stage 4C-lite (this document)** defines the missing piece between those
  gates and any future committed representation: the exact transcription
  format a future promotion candidate would use, and the field-by-field
  review procedure a human reviewer would run before such a representation
  could even be considered.

The repository already contains one complete, working precedent for this
pattern — the `WITHDRAW_SOL_V1` verifier representation — which this design
models itself on **without touching, reusing, or generalizing it**:

| Existing WITHDRAW_SOL_V1 file | Role |
|---|---|
| `programs/shielded_pool_anchor/src/zk_vk_withdraw_sol_v1.rs` | Auto-generated Rust constants module (`Groth16Verifyingkey`, `nr_pubinputs: 4`, per-index IC comments, provenance header with source-VK sha256) |
| `scripts/generate_rust_vk.ts` | Hash-gated generator: refuses to emit unless the source VK JSON matches an expected sha256; enforces `nrPubinputs = 4` and `IC.length = 4` |
| `lib/zk_prover/vk_parser.ts` | Strict snarkjs-VK shape validation + byte encoding (G1/G2 layouts, Fq membership, projective-z checks) |
| `programs/shielded_pool_anchor/src/zk_verifier.rs` | Verify entry point plus Rust unit self-checks (`nr_pubinputs == 4`, `vk_ic.len() == 4`) |
| `tests/fixtures/zk/withdraw_sol_v1/artifact_manifest.json` + `docs/ZK_ARTIFACTS.md` | Provenance record: circuit source hash, ptau source + hash, zkey hash, VK hash, tool versions, audit status |

PRIVATE_CLAIM_V1 remains additive and separate: no settlement semantics, no
recipient/relayer/fee/amount/pool fields, and no generalization of
`WITHDRAW_SOL_V1` into claim behavior are imported from that precedent —
only the artifact discipline.

## 3. Candidate representation (future; nothing created in this stage)

### 3.1 Recommended format

The recommended future **candidate representation** is an auto-generated
Rust constants module, parallel to and fully independent of the
`WITHDRAW_SOL_V1` module:

```text
programs/shielded_pool_anchor/src/zk_vk_private_claim_v1.rs   (FUTURE — not created)
```

containing, in the layout of `groth16_solana::groth16::Groth16Verifyingkey`:

```text
static PRIVATE_CLAIM_V1_VK_IC: [[u8; 64]; 4] = [
    // IC[0]: constant term
    // IC[1]: claim_root
    // IC[2]: claim_nullifier
    // IC[3]: claim_intent_hash
];

pub(crate) static PRIVATE_CLAIM_V1_VK: Groth16Verifyingkey<'static> = Groth16Verifyingkey {
    nr_pubinputs: 4,          // = IC.length = nPublic(3) + constant_term(1)
    vk_alpha_g1: [...],       // 64 bytes:  x_BE(32) || y_BE(32), no y-negation
    vk_beta_g2:  [...],       // 128 bytes: x.c1_BE || x.c0_BE || y.c1_BE || y.c0_BE
    vk_gamme_g2: [...],       // 128 bytes; crate's intentional field-name typo
    vk_delta_g2: [...],       // 128 bytes
    vk_ic: &PRIVATE_CLAIM_V1_VK_IC,
};
```

Required properties of the candidate representation:

- **Exposes:** protocol marker Groth16; curve marker BN254/bn128; public
  input count 3; `IC`/`gamma_abc` length 4; the locked public input order
  `[claim_root, claim_nullifier, claim_intent_hash]` (as the per-index IC
  comments and as test assertions); the alpha/beta/gamma/delta/IC points as
  Groth16 constants.
- **Header records:** the source `verification_key.json` sha256; the matching
  future claim artifact-manifest reference; devnet-only / not-audited scope;
  "do not manually edit"; "do not reuse this constant for other circuits";
  VK rotation requires regeneration plus program upgrade.
- **Must NOT expose:** `claim_context_commitment` in any form (not as a
  public input, not as metadata, not as a comment implying it is public);
  `pool_pda`; `recipient`; `relayer`; `fee`; `settlement`; `amount`;
  withdraw fields in any spelling; any claim-truth / identity / entitlement
  metadata.

### 3.2 Transcription procedure (future)

A future scratch `verification_key.json` becomes the candidate representation
only through a **hash-gated generator**, never by hand:

1. The source VK is produced by a fresh, reviewer-witnessed export whose full
   provenance record (§6) exists first.
2. The source VK **must pass the real Stage 4B-lite helper**
   (`validatePrivateClaimV1VkShape` → `ready = true`) before transcription —
   this is the entry gate to review, not the review itself.
3. A future **claim-specific generator script** (modeled on
   `scripts/generate_rust_vk.ts`, but a new file — the existing generator is
   withdraw-specific, hardcodes withdraw IC names, and is not modified or
   reused) reads the VK path plus an expected sha256, fails hard on any
   mismatch, enforces `nrPubinputs = 4` / `IC.length = 4`, encodes points
   with the same byte discipline as `lib/zk_prover/vk_parser.ts` (G1
   `x_BE || y_BE` without negation; G2 `x.c1 || x.c0 || y.c1 || y.c0`,
   imaginary-first; BN254 Fq membership; projective z `"1"` / `["1","0"]`),
   and emits the module with claim IC comments.
4. The raw `verification_key.json` is never copied into the repository; only
   its sha256 is recorded in the future claim artifact manifest.
5. Manual edits to the generated module are forbidden; any change means
   regeneration from a re-verified source VK.

### 3.3 Files intentionally NOT created yet

None of the following exists after this stage, and this document authorizes
none of them:

- `programs/shielded_pool_anchor/src/zk_vk_private_claim_v1.rs` (candidate
  representation)
- any claim-specific generator script (e.g. a future
  `scripts/generate_rust_vk_private_claim.ts`)
- any claim-scoped VK byte-encoder/parser module or its tests
- `tests/fixtures/zk/private_claim_v1/artifact_manifest.json` (future claim
  provenance manifest)
- any claim verify function, verifier module change, instruction, handler,
  account context, or event
- any `verification_key.json`, proving artifact, or generated verifier code
  in any language

Each of those requires its own explicitly authorized stage and, where it
embeds artifact-derived values, the §9 approval record.

## 4. Field-by-field review procedure (future promotion candidate)

A future reviewer compares the committed candidate representation against a
**fresh scratch `verification_key.json` export** (same circuit source commit,
provenance per §6), field by field. Every row must match exactly; any
mismatch is a stop condition (§8), not a patch.

| # | Field | Check |
|---|---|---|
| 1 | `protocol` | source VK says `groth16`; representation is a Groth16 constants struct |
| 2 | `curve` | source VK says `bn128` (BN254); representation targets the BN254 verifier |
| 3 | `nPublic` | `3` in the source VK |
| 4 | `IC` / `gamma_abc` length | exactly `4` in the source VK; `nr_pubinputs: 4` and a 4-entry IC array in the representation |
| 5 | `vk_alpha_1` | byte-for-byte equal to the encoded `vk_alpha_g1` (64 bytes, `x_BE ‖ y_BE`) |
| 6 | `vk_beta_2` | byte-for-byte equal to the encoded `vk_beta_g2` (128 bytes, `x.c1 ‖ x.c0 ‖ y.c1 ‖ y.c0`) |
| 7 | `vk_gamma_2` | byte-for-byte equal to the encoded `vk_gamme_g2` (crate typo spelling preserved) |
| 8 | `vk_delta_2` | byte-for-byte equal to the encoded `vk_delta_g2` |
| 9 | `IC[0]` | byte-for-byte equal; mapped as the **constant term** |
| 10 | `IC[1]` | byte-for-byte equal; mapped as the **`claim_root` coefficient** |
| 11 | `IC[2]` | byte-for-byte equal; mapped as the **`claim_nullifier` coefficient** |
| 12 | `IC[3]` | byte-for-byte equal; mapped as the **`claim_intent_hash` coefficient** |
| 13 | no extra IC entry | representation has no 5th point |
| 14 | no missing IC entry | representation has no 3-point IC |
| 15 | order mapping | public-input mapping is exactly `[claim_root, claim_nullifier, claim_intent_hash]` — no reordering relative to `PRIVATE_CLAIM_V1_PUBLIC_INPUTS_ORDER`, the circuit's `main {public [...]}` annotation, and `buildPrivateClaimV1VerifierPublicInputs` |
| 16 | no `claim_context_commitment` | it appears nowhere: not as a public input, not in metadata, not in comments implying it is public |
| 17 | source-VK hash | the sha256 in the representation header matches the reviewed source VK and the future claim artifact manifest |

The IC order comparison is grounded in behavior, not comments: the reviewer
re-runs the scratch proof round-trip (Stage 4B-full pattern) and confirms
`public.json` order matches the builder's `publicSignals` and the locked
Stage 1B `claim_intent_hash` vector
`25e916b8eb702fbe2d58836abf327df898e8e0b4cba1c8d96b18f32d26a4bbce`, and that
a tampered public signal is rejected.

## 5. Self-checks required in the candidate representation

The future committed package must carry its own executable assertions
(Rust unit tests parallel to the existing `zk_verifier.rs` tests, plus
TypeScript tests where applicable):

- `PRIVATE_CLAIM_V1_PUBLIC_INPUT_COUNT == 3` (already pinned in
  `lib/zk_prover/private_claim_interface.ts`; the Rust side must pin its own
  equivalent constant and assert equality with the VK).
- `IC.len() == 4` (`vk_ic.len() == 4` and `nr_pubinputs == 4` as Rust unit
  tests inside the program crate).
- Public input order exactly `[claim_root, claim_nullifier,
  claim_intent_hash]` — asserted against
  `PRIVATE_CLAIM_V1_PUBLIC_INPUTS_ORDER` on the TypeScript side and encoded
  as the reviewed IC mapping on the Rust side.
- **The Stage 4B-lite helper passes on the source VK before transcription**
  (`validatePrivateClaimV1VkShape` → `ready = true`, recorded output in the
  promotion PR).
- No forbidden settlement/withdraw field in any metadata the package adds
  (the Stage 4A scanner `assertPrivateClaimV1NoSettlementFields` applied to
  any JSON/TS surface; reviewer eyes on the Rust surface).
- Any generated verifier representation has **no unsupported public
  inputs**: nothing beyond the locked triple, no 5th IC coefficient, no
  alternate order, no `claim_context_commitment`.

## 6. Required provenance record

A future promotion PR must include a written record of ALL of the following
(extending Stage 4B-lite §4; the Stage 4B-full report shows the shape of
such a record for a rehearsal):

- circuit source commit (tree containing `circuits/PRIVATE_CLAIM_V1.circom`)
- circuit file hash
- R1CS sha256
- R1CS shape: 3 public / 55 private / 6744 constraints / 6779 wires /
  25262 labels / bn-128 (the shape of record pinned in
  `PRIVATE_CLAIM_V1_EXPECTED_R1CS_SHAPE`)
- exact circom version
- exact snarkjs version
- exact circomlib version (scratch-installed; never a repo dependency)
- ptau provenance (source or generation record, size, hash, ceremony status
  — a dev-rehearsal ptau is never promotable material)
- zkey ceremony/provenance (contributions, entropy handling, hash; a
  dev-rehearsal zkey is never promotable material)
- `snarkjs zkey verify` output (`ZKey Ok!`)
- exact verification-key export command
- Stage 4B-lite readiness helper output (`ready = true`, all checks listed)
- proof round-trip output (`WITNESS IS CORRECT`, verify `OK!`, public-signal
  order and Stage 1B vector match)
- tampered-public negative result (`Invalid proof`)
- artifact scan result at export time
- **explicit human reviewer approval, per artifact (§9)**

## 7. Artifact allowlist / denylist

### 7.1 This Stage 4C-lite PR

- **Allowlist:** only this document.
- **Denylist:** `.ptau`, `.zkey`, `.r1cs`, `.wasm`, `.sym`, `.wtns`,
  `verification_key.json`, proof/public/input/witness json, generated
  verifier code (Rust or Solidity or any other), keypairs, secrets, scratch
  paths.

### 7.2 A future actual promotion PR

- The committed candidate representation (the generated Rust constants
  module, its generator, manifest, and tests) must be **explicitly
  allowlisted by the reviewer, per file**, in the approval record.
- Source scratch artifacts remain denied: no `.zkey`, `.ptau`,
  `.r1cs`/`.wasm`/`.sym`/`.wtns`, no proof/public/input/witness json, and no
  raw `verification_key.json` — only its sha256 in the manifest.
- No keypairs, secrets, or ceremony entropy, ever.

## 8. Stop conditions (block promotion)

Stop any future promotion immediately if:

- the R1CS shape drifts from the §6 shape of record
- public input count ≠ 3
- `IC`/`gamma_abc` length ≠ 4
- the public input order drifts from
  `[claim_root, claim_nullifier, claim_intent_hash]`
- `claim_context_commitment` becomes a public input or appears in VK
  metadata or the representation
- any pool/recipient/relayer/fee/settlement/amount/withdraw field appears in
  any spelling, at any depth
- the Stage 4B-lite readiness helper fails on the source VK
- `snarkjs zkey verify` fails
- the proof round-trip fails
- a tampered public signal is accepted
- the committed representation does not match the exported VK
  **field-by-field** (§4, any row)
- generated verifier code is opaque or unreviewed
- `package.json` / `package-lock.json` changed unexpectedly
- `programs/` or `circuits/` changed in a transcription-only PR beyond the
  explicitly allowlisted representation files
- any text implies a valid proof means privacy, entitlement, identity, or
  claim truth

## 9. Human approval gate

Future artifact promotion requires explicit, recorded, per-item approval
for:

1. the exact source commit
2. the exact R1CS hash and shape
3. the exact VK JSON source (by sha256 and provenance record)
4. the exact transcription (field-by-field, §4)
5. the exact representation format (§3.1)
6. the exact generated verifier format, if any
7. the exact artifact allowlist
8. the exact artifact denylist
9. no settlement/withdraw leak
10. no `claim_context_commitment` public leak

The structural helper and the procedures in this document cannot substitute
for any of these: they gate entry to review; they do not perform review.

## 10. Privacy / security caveat

- A structurally valid VK is not privacy.
- A promoted VK is not privacy.
- A valid proof is not privacy.
- A valid proof is not claim truth.
- A valid proof is not entitlement.
- A valid proof is not identity correctness.
- A valid proof is not safe metadata.
- Privacy surfaces remain open and `requires review`: candidate-set size,
  deposit→claim timing, adapter rarity at low volume, claim-context
  (opaque-commitment) linkability, submitter/fee-payer/RPC metadata, and
  operational metadata.

## 11. Recommended next milestone

Two candidate paths follow this stage; neither is begun here and each
requires explicit authorization:

- **Stage 4C-full — actual VK representation review:** run a fresh,
  reviewer-witnessed export with the full §6 provenance record, build the
  claim-specific generator and candidate representation, and execute the §4
  field-by-field review plus the §9 approval record. This front-loads the
  cryptographic surface: the adapter gains a reviewable verifying key before
  any handler exists, but requires reviewer availability and a ceremony
  decision (what ptau/zkey provenance the reviewer will accept).
- **Stage 5A — handler scaffold without verifier promotion:** implement the
  Stage 4A handler boundary (accounts, argument shapes, nullifier-marker
  discipline, forbidden-field enforcement) with verification stubbed behind
  the locked public-input interface, deferring all VK work. This
  front-loads the on-chain shape review and keeps the cryptographic gate
  untouched, but risks rework if the representation review later forces an
  interface adjustment, and a stubbed verifier must be impossible to deploy
  as if it verified.

**Recommendation:** Stage 4C-full first. The Stage 4A boundary is already
locked and test-pinned, so handler rework risk is low either way — but a
reviewed candidate representation makes the eventual handler stage
verifiable end-to-end on arrival, and Stage 4B-full has already rehearsed
every step the export needs. The deciding constraint is reviewer
availability; if no reviewer can witness an export soon, Stage 5A is the
better use of the interim.
