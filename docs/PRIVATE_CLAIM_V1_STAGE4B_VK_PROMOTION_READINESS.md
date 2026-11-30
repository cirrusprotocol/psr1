# PRIVATE_CLAIM_V1 Stage 4B-lite — verifying-key promotion readiness

> Devnet-alpha only. Unaudited. This is a **readiness gate**, not a promotion.
> No verifying key is generated, exported, transcribed, or committed by this
> stage; no trusted setup is run; no generated verifier exists; no on-chain
> integration is performed. This package defines the safety gate any future
> PRIVATE_CLAIM_V1 verifying key must clear **before a human review for
> promotion may even begin** — clearing it approves nothing. A structurally
> valid VK is not privacy, not claim truth, not user entitlement, not identity
> correctness, and not safe metadata. It makes no production-readiness,
> compliance, regulatory, or anonymity claim. `WITHDRAW_SOL_V1` remains a
> frozen reference adapter.

## Status and scope

- **Status:** Stage 4B-lite — documentation plus a source-level structural
  readiness helper and tests. Off-chain only, artifact-free.
- **What this stage adds:** this document,
  `lib/zk_prover/private_claim_vk_readiness.ts`, and
  `tests/zk_private_claim_vk_readiness.ts`.
- **What this stage does NOT do:** no VK generation or export, no
  `verification_key.json`, no trusted setup, no `.ptau`/`.zkey`/`.r1cs`/
  `.wasm`/`.sym`/`.wtns`/proof/public/witness/input artifact, no generated
  verifier code, no handler, no `programs/`/`circuits/`/`package*.json`
  change.

## Baseline

```text
branch = feat/private-claim-v1-vk-readiness
HEAD   = bbb672e feat(zk): add PRIVATE_CLAIM_V1 Stage 4A integration boundary package
```

Foundation: Stage 3B (export discipline plan), Stage 3C (scratch-only Groth16
prove/verify rehearsal — VK observed as groth16 / bn128 / `nPublic = 3` /
`IC.length = 4`, tampered public signal rejected), Stage 4A (locked
handler/verifier boundary and forbidden-field scanner).

## 1. What a promotion review would examine

A future "promote a PRIVATE_CLAIM_V1 verifying key" review examines, in
order:

1. **Provenance** — the full generation record (§4): where the key came from,
   from which circuit source, with which tools, through which ceremony.
2. **Structure** — the mechanical shape checks (§3), which must already have
   passed before the review starts.
3. **Binding** — that the key's public-input surface is exactly the Stage 4A
   locked boundary (§7).
4. **Transcription** — field-by-field comparison of any committed
   representation (e.g. a future Rust VK module) against the scratch export,
   including the `IC.length == 4` self-check.
5. **Hygiene** — artifact allowlist/denylist compliance and a clean
   artifact/secret scan.

## 2. Expected VK shape for this adapter

Pinned in source as `PRIVATE_CLAIM_V1_EXPECTED_VK_SHAPE` and
`PRIVATE_CLAIM_V1_EXPECTED_R1CS_SHAPE`:

```text
protocol            groth16
curve               BN254 / bn128-compatible spelling (bn128, bn-128, bn254, alt_bn128)
nPublic             3 (when the field exists; the IC length is authoritative)
IC / gamma_abc      exactly ONE such array, length 4 (nPublic + 1 constant term)
public inputs       [claim_root, claim_nullifier, claim_intent_hash] — locked order,
                    no extra names, no reordering
claim_context_commitment   NEVER present — not as a public input, not as metadata
settlement fields   NEVER present — no pool_pda/recipient/relayer/fee/settlement/
                    amount/withdraw key in any spelling, at any depth
```

R1CS shape of record the source circuit must reproduce at export time
(measured Stage 2C, reproduced Stages 3A and 3C):

```text
public inputs 3 · private inputs 55 · constraints 6744 · wires 6779 ·
labels 25262 · curve bn-128
```

## 3. Structural checks that run before human review

`validatePrivateClaimV1VkShape(vk)` runs mechanically over a parsed VK-shaped
object (never a file path, never via snarkjs) and reports:

1. plain-object shape (null/array/scalar → not ready)
2. `protocol === "groth16"`
3. curve is a BN254/bn128-compatible spelling (canonicalized comparison)
4. `nPublic === 3` when present (absent → noted, IC decides)
5. **exactly one** IC-equivalent key (`IC`/`ic`/`gamma_abc`/`gamma_abc_g1`),
   an array of length 4 — zero present or multiple present are both failures
   (multiple is ambiguous: which array would the verifier trust?)
6. no forbidden settlement/withdraw field anywhere in the metadata
   (recursive; snake_case, camelCase, suffix, and case variants — the
   Stage 4A scanner)
7. `claim_context_commitment` appears nowhere — not as a key at any depth,
   not as a string value (e.g. inside a name array)
8. public-input-name metadata: absent is fine (snarkjs VKs carry none);
   exactly one declaration must equal the locked triple exactly; multiple
   declarations are ambiguous and fail

`assertPrivateClaimV1VkReadyForReview(vk)` throws with the full failure list;
`summarizePrivateClaimV1VkReadiness(vk)` renders a human-readable report that
always ends with the mandatory caveat. **These checks are structural only**:
they perform no cryptographic verification, no pairing checks, no
trusted-setup assessment. Passing means one thing — the object may be
submitted for human review.

## 4. Provenance a future export must document

No VK enters review without a written record of ALL of:

- exact circuit source commit (hash of the tree containing
  `circuits/PRIVATE_CLAIM_V1.circom`)
- exact circom version
- exact snarkjs version
- exact circomlib version (scratch-installed; never a repo dependency)
- exact R1CS hash and shape, matching §2's shape of record
- exact ptau provenance (size, source or generation record, dev vs.
  production ceremony status)
- exact zkey ceremony provenance (contributions, entropy handling, dev-only
  labeling; a dev-rehearsal zkey — e.g. Stage 3C's — is never promotable)
- exact verification-key export command
- exact public-signal comparison against the Stage 4A helper output
  (`buildPrivateClaimV1VerifierPublicInputs` / the locked Stage 1B
  `claim_intent_hash` vector)
- exact artifact scan result at the time of export

## 5. Artifacts that remain forbidden

Unchanged from Stage 3B's taxonomy — this stage adds **nothing** to the
allowlist:

- **Never in the repo:** `verification_key.json`, `.ptau`, `.zkey`, `.r1cs`,
  `.wasm`, `.sym`, `.wtns`, proof json, public json, witness/input json,
  generated verifier code (Rust or Solidity), keypairs, secrets, ceremony
  entropy.
- **Committed today (allowlist):** circuit source, TypeScript
  builder/interface/readiness modules, parity and boundary tests, stage docs.
- **Possible future generated source** (a Rust VK module of hardcoded
  constants) remains approval-gated per Stage 3B §2 — it is out of scope for
  this stage and is not pre-approved by it.

## 6. What a human reviewer must explicitly approve later

Per-artifact, recorded approval on each of:

1. circuit source hash/commit
2. R1CS shape (against §2's shape of record)
3. public-input order
4. VK structural fields (field-by-field)
5. VK transcription format (how the key is represented in any committed form)
6. generated verifier representation, if any
7. artifact allowlist
8. artifact denylist
9. no settlement/withdraw field leak
10. no claim_context_commitment public-signal leak

The structural helper cannot substitute for any of these: it gates entry to
review; it does not perform review.

## 7. Connection to the Stage 4A locked boundary

The VK is the cryptographic embodiment of Stage 4A's locked interface:

- Its IC accumulation order must map to
  `[claim_root, claim_nullifier, claim_intent_hash]` — the same order pinned
  by `PRIVATE_CLAIM_V1_PUBLIC_INPUTS_ORDER`, the circuit's `main {public
  [...]}` annotation, and `buildPrivateClaimV1VerifierPublicInputs`.
- `IC.length = 4` is `PRIVATE_CLAIM_V1_PUBLIC_INPUT_COUNT + 1` — the readiness
  helper derives it from the Stage 4A constant rather than hardcoding it.
- `claim_context_commitment` stays where Stage 4A put it: internal to the
  circuit, a candidate opaque handler argument, never a public signal — so it
  can never legitimately appear in a VK.
- The forbidden-field scan is the same Stage 4A scanner
  (`assertPrivateClaimV1NoSettlementFields`), applied to VK metadata.

A future verify function consumes exactly the Stage 4A public-input vector
against this VK; any drift between the two surfaces is a stop condition, not
a patch.

## 8. Stop conditions (block promotion)

Any of the following halts the readiness/promotion path immediately:

- public-input count ≠ 3, or `IC`/`gamma_abc` length ≠ 4
- public-input order drift from
  `[claim_root, claim_nullifier, claim_intent_hash]`
- `claim_context_commitment` appearing as a public input or anywhere in VK
  metadata
- any pool/recipient/relayer/fee/settlement/amount/withdraw field appearing
  in any spelling
- circuit shape drift from §2 without a separate, versioned adapter decision
- any proving artifact appearing in `git status`
- any `package.json` / `package-lock.json` change
- any `programs/` or `circuits/` change during a readiness stage
- any text that implies a valid proof means privacy, entitlement, claim
  truth, or identity correctness
- reuse of a dev-rehearsal zkey/VK (e.g. Stage 3C's scratch ceremony) as
  promotion material

## 9. Privacy boundary (mandatory framing)

- A valid witness is not privacy. A valid Groth16 proof is not privacy. A
  structurally valid VK is not privacy. A promoted verifier is not privacy.
- A valid claim proof does not imply claim truth, user entitlement, identity
  correctness, or safe metadata.
- Privacy surfaces remain open and `requires review`: candidate-set size,
  deposit→claim timing, adapter rarity at low volume, claim-context
  (opaque-commitment) linkability, submitter/fee-payer/RPC metadata, and
  operational metadata.

## 10. What enforces this gate now, and next milestone

- `tests/zk_private_claim_vk_readiness.ts` (18 tests): acceptance of a
  minimal correct snarkjs-like shape and curve/key-name variants; rejection of
  protocol/curve/nPublic/IC-length mismatches, ambiguous multiple IC or
  name declarations, `claim_context_commitment` leaks (name, key, nested),
  settlement/withdraw metadata in snake_case and camelCase, and malformed
  inputs; summary/caveat discipline.
- Stage 4A suites continue to pin the boundary the VK must embody.

Suggested next milestone (requires explicit authorization; nothing here
begins it): **Stage 4B (full) — scratch-only VK export rehearsal**: re-run the
Stage 3C pipeline with a fresh ceremony, pipe the scratch
`verification_key.json` through `validatePrivateClaimV1VkShape`, produce the
§4 provenance record, and document the result — still without committing any
artifact. Only after that, and per-artifact reviewer approval (§6), does a
committed VK representation (Implementation Plan Stage 4) become discussable.
