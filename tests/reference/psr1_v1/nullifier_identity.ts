// PSR-1 Lite V1 — Batch 3 CHECKPOINT 5: the STAGE-1 nullifier identity kernel.
//
// NON-PRODUCTION. See ./README.md. This module computes the frozen EC-21
// derivation `NF = H_FOLD(CS-03, nk, C)` over two supplied canonical field
// elements, using the merged reference H_FOLD, and NOTHING ELSE.
//
// WHAT THIS DOOR IS
//   A CALCULATOR over two supplied atoms. It takes the note/nullifier key `nk`
//   and a leaf commitment `C` and returns the one inert canonical Fr the frozen
//   fold produces. It is B03 execution plan §4.1 ITEM 8 — NEM §12.2's STAGE 1,
//   "derive the nullifier identity from the opening" — and no other row.
//
// IDENTITY IS NOT STATE — the distinction this checkpoint exists to keep
//   The value returned here IS the protocol-wide PSR nullifier IDENTITY: EC-21
//   makes it one canonical, protocol-wide, program-scoped, shard-independent
//   BN254 Fr, and that is asserted at full strength. An IDENTITY IS A VALUE.
//
//   MUTABLE KEYSPACE STATE IS A DIFFERENT QUESTION, and this module answers
//   none of it. Deriving NF does NOT establish that the nullifier is unused,
//   does not read or hold global nullifier keyspace state, does not claim
//   uniqueness in mutable state, does not create or publish a marker, does not
//   enforce single use, does not order active nullifiers, and selects no
//   canonical writer. Marker publication and single-use are B11/B12; the P2
//   strict-ascending comparator is B07/B09/B12; the canonical writer is B12.
//
//   Separately, this is NOT the adapter object `GLOBAL_NULLIFIER_V1`
//   (`TAG_NULLIFIER`, tag 1). CS-03 exists precisely to separate the PSR
//   nullifier derivation from it, and the two are never interchangeable.
//
// WHAT THIS DOOR IS NOT
//   It is NOT a provenance authority. NEM §12.2's STAGE 0 — verify the
//   commitment opening — is `NOT PERFORMED BY B03` (RV-02 §9.1), and B03's
//   scope record is `STAGE_0_STAGE_1_PROVENANCE: NOT_ESTABLISHED_BY_B03`.
//   Accepting `nk` and `C` as plain data confers no opening provenance: this
//   module cannot and does not verify that `C` really came from `COMMIT(theta)`,
//   and it asserts nothing about the opening on the caller's behalf.
//
//   Computing NF therefore does NOT mean: the opening was authenticated, the
//   commitment is a member of any tree, the nullifier is unused, the nullifier
//   is spent, a marker exists, the transition is valid, an output is
//   COMMIT-eligible, an output is insertable, or anything was inserted.
//
//   It evaluates NO clause: it never calls `evaluateCandidateClauseValidity`,
//   and a `C` folded from an opening that FAILS C1-C6 yields an ordinary inert
//   NF here, exactly as one that passes does. It performs NO normalization: it
//   never calls `constructSuccessorSchedule`. Checkpoints 1, 2, 3 and 4 are NOT
//   imported — not a door, not a type, not an inert numeral. No brand, Symbol,
//   WeakSet, capability token, or runtime provenance/evidence registry is used —
//   DATA_PREDICATES_ONLY.
//
//   The one import from `psr1_identity_registry` is NOT such a machine: it is the
//   merged D1 identity registry, and it carries a STATIC NUMERAL (CS-03) rather
//   than encoding behaviour or any runtime state. The reference isolation
//   boundary expressly allows identity registries for exactly that reason, and a
//   fourth transcription of the numeral would be pure drift surface.
//
// A SUCCESSOR HAS NO NULLIFIER
//   RV-02 §9.2: for carrier B, `STAGE 0 -- DOES NOT EXIST` and `STAGE 1 -- DOES
//   NOT EXIST ... it is not consumed, so no nullifier identity is derived from
//   it`, and simulating STAGE 0/1 for carrier B "would be a frozen violation."
//   This module accordingly never accepts a successor construction and never
//   imports the normalization kernel that would produce one.
//
// THE ORIGINAL OPENING, NEVER THE N_t IMAGE
//   The frozen order is STAGE 1 < EB-2 < STAGE 2, so `nk` and `C` are the
//   ORIGINAL opening's values, never values recomputed over the `N_t` image
//   (EC-21, EC-28, RV-02 §9.1). That order is a property of the CALLER's stage
//   sequence and is discharged as a positive, finite, value-level test over the
//   merged checkpoint 1 and checkpoint 3 calculators — NOT as a pipeline door
//   here, and not as an exhaustive static proof that a forbidden path is absent.
//
// WHAT IS DELIBERATELY ABSENT — later work, not oversight
//   Transition flow and the N_OUT carrier; conservation T-B'; domain
//   preservation T-C; zero-face classification, `n_out_pos` and insertion
//   counts; the `own = 0` atom gate; the E01 canonical-encoding gate; C1-C6;
//   COMMIT eligibility; membership and physical tree insertion; nullifier
//   marker creation; the canonical transition writer; account state; P2
//   ordering; `SAME_OWNER_ACTIVE_INPUT_V1`; TID and OP-10; BIND; delivery;
//   settlement and `DIRECT_ONLY_V1`; proof and witness; circuits; programs/;
//   crates/; lib/ production code; byte/hex serialization; fixtures; emitter.
//   No parent B03 blocker is closed here.
//
// `CONST_PSR1_V1_SLOT_PAD_NULLIFIER = 14n` (CS-06) IS RECORDED, NOT ENFORCED.
//   The B03 plan marks the prohibition on it as an ACTIVE nullifier "recorded
//   only — encoding is B07". There is therefore no special case for `14n` here:
//   it folds like any other field element.
//
// THE ARITHMETIC BOUNDARY, AND WHAT IT IS NOT
//   Both children and the role tag must be canonical Fr — a bigint with
//   0 <= x < r. That precondition is ALREADY ENFORCED INSIDE THE REUSED
//   PRIMITIVE by `assertCanonicalFr`, which rejects x < 0 and x >= r and NEVER
//   REDUCES. No guard is added here and nothing is caught here: a non-canonical
//   or non-bigint input THROWS FROM THE H_FOLD INPUT ASSERTION, exactly as
//   checkpoint 3 settled for this same condition.
//
//   That throw is an ARITHMETIC precondition, not a semantic verdict. This
//   module mints NO refusal identity of its own, has no result union, no
//   `outcome` field and no error object, and it does not import, rename or
//   re-describe the E01 encoding/canonicality authority. Malformed or
//   out-of-domain JavaScript is API MISUSE — not modelled, not caught, not
//   renamed into a protocol refusal.
//
// H_FOLD REUSE IS LOAD-BEARING
//   There is EXACTLY ONE semantic `hFold` call in this file, and no local
//   H_FOLD machinery: no Poseidon rounds, no round constants, no MDS matrix, no
//   field permutation, no second fold implementation, no width-specific hash.
//   `hfold_params` is not imported. The frozen shape is two semantic children
//   [nk, C], three external inputs including the tag, and state width t = 4 —
//   `hFold` infers that width from the child count, so no `t` is passed.

import { hFold } from "./hfold";
import { TAG_PSR1_V1_NULLIFIER_DERIVE } from "../../../lib/zk_indexer/psr1_identity_registry";

/**
 * The STAGE-1 nullifier identity preimage: the two frozen EC-21 inputs and
 * nothing else.
 *
 * A plain data record. No brand, no kind field, no marker, no provenance field.
 * The name is NOT `Verified*`, `Valid*`, `Eligible*`, `Unspent*` or
 * `AuthenticatedOpening*`: frozen authority grants none of those qualifications
 * to an arbitrary supplied pair, and this module asserts none of them.
 *
 * A RECORD RATHER THAN TWO POSITIONAL ARGUMENTS, deliberately: `nk` and `C` are
 * both bare `bigint`, so a positional door would let a caller transpose them
 * silently. Naming each field makes that transposition impossible to write by
 * accident — and the transposed fold is a genuinely different identity.
 *
 * `leafCommitment` is admitted as CALLER-SUPPLIED canonical Fr data. This module
 * does not recompute it, does not call checkpoint 3 to obtain it, and does not
 * prove its origin.
 */
export interface NullifierIdentityPreimage {
  readonly nk: bigint;
  readonly leafCommitment: bigint;
}

/**
 * THE CALCULATOR — the one public semantic door of checkpoint 5.
 *
 * `NF = H_FOLD(CS-03, nk, C)`. The role tag is external input 0; the two
 * semantic children follow in the frozen order `nk` THEN `C`; the H_FOLD state
 * is `[0, CS-03, nk, C]` and the result is `state[0]` after the final
 * permutation. Three external inputs including the tag, state width t = 4.
 *
 * RETURNS A BARE `bigint` — one canonical Fr in [0, r). NF has exactly ONE fold
 * node, so there is no intermediate node to expose and a result record would
 * carry no information; it would only invite a later status field. There is no
 * result union because this door has no refusal arm.
 *
 * The returned value is an IDENTITY, not a status. It confers nothing: not
 * provenance, not C1-C6 validity, not COMMIT eligibility, not single use, not
 * unusedness, not insertion.
 *
 * PURE. `preimage` is read and never mutated; no state, cache, memo or counter
 * is retained between calls, so the same pair always produces the same value.
 * RESULT-OBJECT FRESHNESS IS NOT APPLICABLE: a `bigint` is a primitive with no
 * object identity, so value equality — which determinism already states — is
 * the property that applies, and no wrapper is introduced to make freshness
 * testable. Out-of-range inputs throw from the H_FOLD input contract above.
 */
export function deriveNullifierIdentity(
  preimage: NullifierIdentityPreimage
): bigint {
  return hFold(TAG_PSR1_V1_NULLIFIER_DERIVE, [
    preimage.nk, // the ORIGINAL opening's nk — atom A8, never an N_t image
    preimage.leafCommitment, // C — the ORIGINAL opening's leaf commitment
  ]);
}
