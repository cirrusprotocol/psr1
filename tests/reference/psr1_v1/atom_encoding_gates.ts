// PSR-1 Lite V1 — Batch 3 CHECKPOINT 6: the STAGE-3 atom-level encoding and
// validity gate pair.
//
// NON-PRODUCTION. See ./README.md. This module makes exactly two frozen
// atom-level gates executable and NOTHING ELSE:
//
//   B03 execution plan §4.1 ROW 10       the atom-level `own` gate (EC-22)
//   B03 execution plan §4.1 ROW 11 PART 1 the canonical domain-id encoding gate
//                                         (P4-DOM §10.1 PART 1)
//
// No frozen artifact names a "checkpoint 6"; the label is this repository's
// working sequence position, and rows 10 and 11 PART 1 are the responsibilities
// discharged.
//
// WHAT THESE DOORS ARE
//   Two CLASSIFIERS over one supplied atom each. Each reads a single `bigint`
//   and returns one inert verdict describing that value. Neither returns a field
//   element, neither returns a boolean, and neither reports on the other's
//   subject: `own` and `dom` are different atoms with different frozen rules.
//
// ROW 11 IS SPLIT, AND ONLY PART 1 IS HERE — the distinction this module keeps
//   P4-DOM §10.1 separates the domain question into three parts:
//
//     PART 1  the canonical domain-id ENCODING gate      <- THIS MODULE
//     PART 2  `C6(dom) := dom ∈ D_V1`                    <- checkpoint 2, and
//             it stays checkpoint 2's; no second evaluator is written here
//     PART 3  the `dom = 1` derived simplification, which P4-DOM says MUST NOT
//             BE STATED ALONE; it is therefore stated nowhere in this module
//
//   PART 1 is expressly "NOT MERGED INTO C6 AND MUST NOT BE", and is "prior and
//   separate". `domEncodingGate` therefore asks ONLY whether the supplied value
//   is a canonical field element. It performs NO finite-set membership, so a
//   canonical value outside `D_V1` — `dom = 2`, say — is ADMITTED here and
//   rejected by C6. Those are two different questions with two different
//   answers, and collapsing them would destroy the frozen separation.
//
//   The ZERO EXCLUSION is likewise PART 2's, not PART 1's: `C6(0) = FALSE`
//   unconditionally, while `0` is a perfectly canonical encoding and is
//   ADMITTED by this gate.
//
// THE `own` GATE — EC-22, and its two distinct refusals
//   EC-22 fixes `own = x(P)` as ONE canonical `Fr` strictly below `r`, and makes
//   `own = 0` the IDENTITY LOCUS, which is rejected. Those are TWO REASONS AND
//   THEY ARE NEVER FUSED: `OWN_NON_CANONICAL` reports a value that is not a
//   canonical field element at all, `OWN_IDENTITY_LOCUS` reports a value that is
//   perfectly canonical but names the identity. The conditions are disjoint by
//   construction — `own === 0n` is canonical, so it can never satisfy the
//   non-canonical test — and no input can make one mask the other.
//
// THE ADMITTED DOMAIN IS EVERY `bigint`, AND THAT DIFFERS FROM CP1–CP3
//   Checkpoints 1, 2 and 3 treat a negative `bigint` as out-of-domain API misuse
//   with no semantic refusal identifier. THIS CHECKPOINT DOES NOT, because the
//   frozen register assigns negatives a NAMED semantic refusal: `own < 0` is
//   `OWN_NON_CANONICAL` and `dom < 0` is `DOM_NON_CANONICAL`. Both doors are
//   therefore TOTAL over every `bigint`, and this divergence is required by the
//   frozen text rather than an inconsistency with the earlier checkpoints.
//
// NEVER REDUCE — load-bearing
//   Neither door reduces a caller's value modulo `r`, and neither returns a
//   field element, so there is nothing to reduce. `r`, `r + 1` and `2r + 1` each
//   REFUSE; `r + 1` must never behave as `1`. There is no `%` in this file, no
//   modular reduction helper and no canonicalization-by-reduction. The gates
//   CLASSIFY the input; they do not transform it.
//
// REFUSAL IS DATA
//   Every verdict is a freshly constructed inert record, on the discipline
//   checkpoints 1, 2 and 4 already established. No exception is thrown, no
//   `null` or `undefined` is returned, no numeric error code is invented, and no
//   provenance evidence, brand or capability token is attached to any result.
//
// WHAT THIS MODULE IS NOT
//   It is NOT curve membership. `VALID_OWN` (V2), (V3) and (V4) — the Baby
//   Jubjub curve equation, the point reconstruction and the subgroup claim — are
//   DEFERRED to B08/B09. There is no curve equation here, no square root in
//   `F_r`, no scalar multiplication, no subgroup validation and no
//   image-of-`Pub` claim. No new cryptographic primitive is introduced and no
//   hash is computed: this module calls no `hFold`, no permutation and no
//   Poseidon, and builds no commitment and no nullifier.
//
//   It is NOT the generic 32-byte atom decoder. This layer operates on `bigint`;
//   the byte-array decoding boundary is a separate concern and is not moved here.
//
//   It is NOT the `atomFromU64` / `ATOM_U64_RANGE` register-support row. There is
//   deliberately no `dom < 2^64` test inside `domEncodingGate`: row 11 PART 1 is
//   canonical `Fr` validity at this layer, and a u64 range gate would be a
//   different predicate answering a different question.
//
//   It gives NO aggregate "the atoms are valid" boolean. Such a signal would be
//   read as the COMMIT-eligibility claim B03 must not make. Admission here
//   confers no C1-C6 validity, no COMMIT eligibility, no membership, no
//   insertion, no ownership authority and no provenance: STAGE 0, "verify the
//   commitment opening", is NOT PERFORMED BY B03.
//
// WHAT THIS CHECKPOINT DOES NOT CLOSE
//   B03 execution plan §4.1 ROW 3 (terminal value) and ROW 9 (output
//   classification, `n_out_pos`, insertion counting) remain OPEN B03
//   responsibilities and are implemented NOWHERE in this module. B03 is
//   therefore NOT closed by this checkpoint, and no parent B03 blocker is closed
//   by it.

import { BN254_FR_MODULUS } from "./hfold_params";

/**
 * The `own` gate's three arms — B03 execution plan §4.1 row 10.
 *
 * `OWN_NON_CANONICAL` and `OWN_IDENTITY_LOCUS` are the frozen refusal
 * identifiers verbatim; `OWN_ATOM_ADMITTED` is an ARM LABEL for the admitting
 * case, not a refusal identity, and carries no numeral.
 */
export type OwnAtomGateResult =
  | { readonly outcome: "OWN_ATOM_ADMITTED" }
  | { readonly outcome: "OWN_NON_CANONICAL" }
  | { readonly outcome: "OWN_IDENTITY_LOCUS" };

/**
 * The domain-id ENCODING gate's two arms — §4.1 row 11 PART 1 only.
 *
 * There is deliberately no `WRONG_DOMAIN`, no `DOM_NOT_IN_SET` and no
 * `C6_FALSE` arm: finite-set membership is PART 2, it belongs to checkpoint 2,
 * and naming its outcome here would fuse the two frozen parts.
 */
export type DomEncodingGateResult =
  | { readonly outcome: "DOM_ENCODING_ADMITTED" }
  | { readonly outcome: "DOM_NON_CANONICAL" };

/**
 * EC-22's atom-level `own` gate.
 *
 * Total over every `bigint`, pure, deterministic and stateless. The two refusal
 * conditions are evaluated in the frozen order and are disjoint: canonicality
 * first, then the identity locus, which is itself a canonical value.
 *
 * The caller's `own` is read and never reduced, rewritten or returned.
 */
export function ownAtomValidity(own: bigint): OwnAtomGateResult {
  if (own < 0n || own >= BN254_FR_MODULUS) {
    return { outcome: "OWN_NON_CANONICAL" };
  }
  if (own === 0n) {
    return { outcome: "OWN_IDENTITY_LOCUS" };
  }
  return { outcome: "OWN_ATOM_ADMITTED" };
}

/**
 * P4-DOM §10.1 PART 1 — the canonical domain-id ENCODING gate.
 *
 * Total over every `bigint`, pure, deterministic and stateless. It asks exactly
 * one question: is the supplied value a canonical `Fr`? It does NOT ask whether
 * the value is in `D_V1`, and it must not be read as answering that. `0` is
 * canonical and is ADMITTED here even though `C6(0)` is unconditionally false.
 *
 * The caller's `dom` is read and never reduced, rewritten or returned.
 */
export function domEncodingGate(dom: bigint): DomEncodingGateResult {
  if (dom < 0n || dom >= BN254_FR_MODULUS) {
    return { outcome: "DOM_NON_CANONICAL" };
  }
  return { outcome: "DOM_ENCODING_ADMITTED" };
}
