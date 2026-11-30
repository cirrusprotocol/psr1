// PSR-1 Lite V1 — Layer-B atoms, atom gates, and the typed leaf fold.
//
// B04-CP4. Ten exports: six erased declarations and four runtime doors. Two pure
// calculators over supplied atoms, and two total classifiers over one supplied atom
// each. Nothing here is an authority.
//
// COMPUTE_COMMITMENT != COMMIT_ELIGIBILITY — the boundary this module exists to keep.
//   NEM §4.3 E08-5: COMMIT "MUST NOT be evaluated on an opening that fails E01's
//   canonicality gate or C1-C6", and a value computed from such an opening "is not a
//   PSR-1 Lite V1 commitment". That separates three layers:
//
//     A  the raw mathematical fold mapping — deterministic roots from Fr atoms;
//     B  THIS MODULE — a pure calculator exposing only those inert roots;
//     C  the later protocol COMMIT action — which MUST establish E01 canonicality and
//        all of C1-C6 BEFORE treating, binding, publishing or inserting a calculated
//        value as a PSR-1 Lite V1 commitment.
//
//   THIS MODULE IS LAYER B EXACTLY. Its output IS COMMIT(theta) only once layer C has
//   established E01 and C1-C6 — which this module neither performs nor asserts, and
//   which nothing here weakens. A caller that skips layer C holds a field element, not
//   a commitment. Layer C is equally NOT pulled in here.
//
//   Holding any result of this module establishes nothing about validity, eligibility,
//   provenance, admission, membership, publication or insertion.
//
// NO NORMALIZATION, NO CLAUSES.
//   Nothing is sorted, coalesced, zero-dropped, padded, moved, re-timestamped or
//   repaired; `m` is never derived; `v` is never derived. `./schedule` (CP2) and
//   `./validity` (CP3) are NOT imported — not a door, not a type, not an inert numeral.
//   E08-2/E08-3 fix COMMIT over the MINT-TIME form, never recomputed over an N_t image,
//   so a leaf module that reached the normalization door would be non-conformant.
//
// TWO TOTALITY REGIMES, AND THE ASYMMETRY IS REQUIRED BY THE FROZEN TEXT.
//   `ownAtomValidity` and `domEncodingGate` are TOTAL over every bigint, negatives
//   included, and never throw: EC-22 and P4-DOM §10.1 assign negatives a NAMED semantic
//   refusal. `computeLeafCommitment` and `deriveNullifierIdentity` are total on the
//   canonical-Fr domain only; outside it the call THROWS FROM THE CP1 H_FOLD INPUT
//   CONTRACT. That throw is an arithmetic precondition failure — API misuse — with no
//   clause meaning, no refusal identity and no error ABI. No second domain layer is
//   added here and nothing is caught here.
//
// ZERO NEW REFUSAL IDENTITIES.
//   Three FROZEN refusal identities are emitted: OWN_NON_CANONICAL and
//   OWN_IDENTITY_LOCUS (EC-22), DOM_NON_CANONICAL (P4-DOM §10.1 PART 1). The two
//   admitting arm labels — OWN_ATOM_ADMITTED, DOM_ENCODING_ADMITTED — are this
//   checkpoint's SELECTED SOURCE-API labels, not frozen protocol identities: the frozen
//   text fixes the admission BEHAVIOUR and no spelling for the admitting arm.
//
// EXACT TYPESCRIPT SOURCE API, NO PROTOCOL ABI.
//   The ten declarations below are fixed for this implementation checkpoint. No
//   protocol, wire, on-chain or cross-language serialization ABI is defined or implied.
//
// PURE. No state, no cache, no memo, no counter, no I/O, no clock, no randomness, no
// environment read, no logging. Caller data is read and never mutated; every result
// object is freshly constructed. No brand, Symbol, WeakSet, Proxy or capability token —
// DATA_PREDICATES_ONLY.

import {
  TAG_PSR1_V1_GSCRIPT_FOLD,
  TAG_PSR1_V1_LEAF_COMMIT,
  TAG_PSR1_V1_NULLIFIER_DERIVE,
} from "./constants";
import { isCanonicalFr } from "./fr";
import { hFold } from "./hfold";

/**
 * One knot slot of the supplied preimage: a timestamp and an increment.
 *
 * Declared locally, and structurally compatible with CP2's `CanonicalKnotSlot` and
 * CP3's `CandidateKnotSlot` — that is convenience for a caller, never authority, and it
 * does not make this module a consumer of either.
 */
export interface PreimageKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The nine supplied atoms, in the frozen SLOT-MAJOR order of NEM §5.3.
 *
 * `preimage` is NEM §4.3's own heading word. The name is NOT `Verified*`, `Valid*`,
 * `Eligible*` or `CanonicalOpening*`: frozen authority grants none of those
 * qualifications to an arbitrary supplied atom bundle.
 *
 * `t` is ABSENT BY DESIGN — normalization and validity context, never a leaf atom. `m`
 * is absent too: never an input (NEM §4.1) and never in the fold (§7.4), so both slots
 * fold identically whatever their shape.
 */
export interface LeafCommitmentPreimageK2 {
  readonly g0: bigint; // A0
  readonly slots: readonly [PreimageKnotSlot, PreimageKnotSlot]; // A1..A4
  readonly own: bigint; // A5
  readonly dom: bigint; // A6
  readonly r: bigint; // A7
  readonly nk: bigint; // A8
}

/**
 * The two inert deterministic roots, and nothing else.
 *
 * `gscriptCommitment` is observable because NEM §7.3 forbids proving topology by output
 * comparison, and §14.3 item 9 requires `N_GSCRIPT` as its own checked vector.
 *
 * Deliberately absent: any `valid`/eligibility field, a COMMIT outcome, a refusal code,
 * publication or insertion status, an outcome discriminator, a serialization, a
 * caller-supplied `m`, and any count or length.
 */
export interface LeafCommitmentResult {
  readonly gscriptCommitment: bigint; // N_GSCRIPT
  readonly leafCommitment: bigint; // N_LEAF == COMMIT(theta)
}

/**
 * The two frozen EC-21 inputs, named so they cannot be transposed by accident.
 *
 * A record rather than two positional arguments: `nk` and `C` are both bare `bigint`,
 * so a positional door would let a caller transpose them silently, and the transposed
 * fold is a genuinely different identity.
 *
 * `leafCommitment` is admitted as CALLER-SUPPLIED canonical Fr data. This module does
 * not recompute it, does not call its own calculator to obtain it, and does not prove
 * its origin.
 */
export interface NullifierIdentityPreimage {
  readonly nk: bigint;
  readonly leafCommitment: bigint;
}

/**
 * EC-22's three arms. `OWN_NON_CANONICAL` and `OWN_IDENTITY_LOCUS` are the frozen
 * refusal identifiers verbatim; `OWN_ATOM_ADMITTED` is a selected API arm label for the
 * admitting case, not a refusal identity, and carries no numeral.
 */
export type OwnAtomGateResult =
  | { readonly outcome: "OWN_ATOM_ADMITTED" }
  | { readonly outcome: "OWN_NON_CANONICAL" }
  | { readonly outcome: "OWN_IDENTITY_LOCUS" };

/**
 * P4-DOM §10.1 PART 1's two arms.
 *
 * There is deliberately no `WRONG_DOMAIN`, no `DOM_NOT_IN_SET` and no `C6_FALSE` arm:
 * finite-set membership is PART 2, it belongs to `./validity`, and naming its outcome
 * here would fuse the two frozen parts.
 */
export type DomEncodingGateResult =
  | { readonly outcome: "DOM_ENCODING_ADMITTED" }
  | { readonly outcome: "DOM_NON_CANONICAL" };

/**
 * The inner node: `N_GSCRIPT := H_FOLD(CS-01, A0, A1, A2, A3, A4)`.
 *
 * Module-private: its value is already observable through
 * `LeafCommitmentResult.gscriptCommitment`, so exporting it would create a second,
 * untyped commitment door for no gain.
 *
 * Five children, six external inputs including the tag, natural width t = 7. A5..A8
 * are not reachable from here — this helper is given `g0` and `slots` and nothing else.
 */
function foldGscriptNode(
  g0: bigint,
  slots: readonly [PreimageKnotSlot, PreimageKnotSlot]
): bigint {
  return hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    g0, // A0
    slots[0].tau, // A1
    slots[0].delta, // A2
    slots[1].tau, // A3
    slots[1].delta, // A4
  ]);
}

/**
 * The leaf calculator — `N_GSCRIPT` then `N_LEAF`, strictly bottom-up.
 *
 * The outer fold receives the Gscript root AS ONE CHILD at position 1; the five raw
 * Gscript atoms are never flattened into it. Positions 2..5 are A5..A8 as themselves,
 * each exactly one Fr. Both nodes: one tag at external input 0, five children, natural
 * width t = 7, output `state[0]`.
 *
 * The topology is IDENTICAL FOR EVERY LEAF: padded slots are ordinary `(0, 0)` atoms,
 * so there is no representation-sensitive branch here and the fold cannot leak `m`
 * through its shape (NEM §7.4).
 *
 * Neither atom gate is called: this calculator folds `own = 0n` and any other supplied
 * atom ordinarily, and asserts nothing about them.
 *
 * PURE. `preimage` and its slots are read and never mutated; the result is freshly
 * constructed; nothing is retained between calls. Out-of-range atoms throw from the
 * CP1 H_FOLD input contract and are given no semantic meaning here.
 */
export function computeLeafCommitment(
  preimage: LeafCommitmentPreimageK2
): LeafCommitmentResult {
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);

  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, // position 1 — the Gscript SUBTREE ROOT, not raw atoms
    preimage.own, // A5
    preimage.dom, // A6
    preimage.r, // A7
    preimage.nk, // A8
  ]);

  return { gscriptCommitment, leafCommitment };
}

/**
 * The STAGE-1 nullifier identity — `NF = H_FOLD(CS-03, nk, C)` (EC-21).
 *
 * The role tag is external input 0; the two semantic children follow in the frozen
 * order `nk` THEN `C`; natural width t = 4. The LEAF-COMMITMENT variant: the
 * append-position variant is eliminated and is not offered.
 *
 * Returns a bare `bigint` — one canonical Fr. NF has exactly one fold node, so there is
 * no intermediate to expose and a wrapper would only invite a later status field.
 *
 * IDENTITY IS NOT STATE. The value IS the protocol-wide PSR nullifier identity, at full
 * strength. It establishes nothing about mutable keyspace state: not unusedness, not
 * uniqueness in state, not a marker, not single use, not ordering, not a canonical
 * writer. It is also NOT the adapter object `GLOBAL_NULLIFIER_V1` (tag 1); CS-03 exists
 * precisely to separate them.
 *
 * `CONST_PSR1_V1_SLOT_PAD_NULLIFIER = 14n` is RECORDED, NOT ENFORCED here — its
 * prohibition as an ACTIVE nullifier is B07 encoding, so `14n` folds like any other
 * field element.
 *
 * PURE and deterministic. Out-of-range inputs throw from the CP1 H_FOLD input contract.
 */
export function deriveNullifierIdentity(
  preimage: NullifierIdentityPreimage
): bigint {
  return hFold(TAG_PSR1_V1_NULLIFIER_DERIVE, [
    preimage.nk, // the ORIGINAL opening's nk — atom A8, never an N_t image
    preimage.leafCommitment, // C — the ORIGINAL opening's leaf commitment
  ]);
}

/**
 * EC-22's atom-level `own` gate.
 *
 * TOTAL over every `bigint`, pure, deterministic, stateless, and it never throws. The
 * two refusal conditions are evaluated in the frozen order and are DISJOINT BY
 * CONSTRUCTION: `0n` is canonical, so it can never satisfy the non-canonical test, and
 * no input can make one refusal mask the other.
 *
 * The caller's `own` is read and never reduced, rewritten or returned: `p`, `p + 1` and
 * `2p + 1` each refuse, and `p + 1` never behaves as `1`.
 *
 * NOT curve membership. The Baby Jubjub curve equation, point reconstruction, the
 * subgroup claim and the image-of-`Pub` claim are B08/B09 and appear nowhere here.
 */
export function ownAtomValidity(own: bigint): OwnAtomGateResult {
  const canonical = isCanonicalFr(own);
  if (!canonical) {
    return { outcome: "OWN_NON_CANONICAL" };
  }
  if (own === 0n) {
    return { outcome: "OWN_IDENTITY_LOCUS" };
  }
  return { outcome: "OWN_ATOM_ADMITTED" };
}

/**
 * P4-DOM §10.1 PART 1 — the canonical domain-id ENCODING gate, and PART 1 ONLY.
 *
 * TOTAL over every `bigint`, pure, deterministic, stateless, and it never throws. It
 * asks exactly one question: is the supplied value a canonical Fr? PART 1 is expressly
 * "NOT MERGED INTO C6 AND MUST NOT BE", and is prior and separate.
 *
 * Consequences that are not accidents:
 *   `dom = 0n` is a perfectly canonical encoding and is ADMITTED here, even though
 *     `C6(0) = FALSE` unconditionally — the zero exclusion is PART 2's, not PART 1's;
 *   `dom = 2n` is canonical and is ADMITTED here, and is rejected by C6 — two different
 *     questions with two different answers.
 *
 * There is no `D_V1` read, no finite-set membership, no `dom = 1` rule (PART 3 must not
 * be stated alone and is stated nowhere), and no u64 range predicate. The caller's
 * `dom` is read and never reduced, rewritten or returned.
 */
export function domEncodingGate(dom: bigint): DomEncodingGateResult {
  const canonical = isCanonicalFr(dom);
  if (!canonical) {
    return { outcome: "DOM_NON_CANONICAL" };
  }
  return { outcome: "DOM_ENCODING_ADMITTED" };
}
