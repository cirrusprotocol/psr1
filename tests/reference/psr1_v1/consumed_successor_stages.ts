// PSR-1 Lite V1 — Batch 3 CHECKPOINT 4: the consumed -> successor stage boundary.
//
// NON-PRODUCTION. See ./README.md. This module makes the frozen EB-2 STAGE ORDER
// executable — Batch-3 execution plan §4.1 item 13, "the EB-2 stage ordering as an
// executable property of the evaluator's own pipeline" [NEM §12.2] — and nothing
// else. No frozen artifact names a "checkpoint 4"; the label is this repository's
// working sequence position, and the responsibility it discharges is item 13.
//
// THE FROZEN ORDER, NEM §12.2, with its own stage labels:
//
//   STAGE 0   verify the commitment opening              (commitment binding)
//   STAGE 1   derive the nullifier identity from the opening
//   ───────── THE EB-2 BOUNDARY ──────────────────────────────────────────────────
//   STAGE 2   N_t                                         <- FIRST SEMANTIC OPERATION
//   STAGE 3   every other semantic predicate, including output construction
//
// RV-02 §9.1/§9.2 index the two carriers against it: the CONSUMED OPENING supplies
// STAGE 2's subject, and the PROPOSED SUCCESSOR is constructed at STAGE 3. This door
// executes exactly that order and makes the refusal a control-flow gate: the STAGE-3
// call is not reached at all when STAGE 2 refuses, and `successorStage` is then
// STRUCTURALLY ABSENT from the result. That absence is the executable form of item
// 13 — STAGE 3 cannot have run before, or without, STAGE 2. Frozen basis for
// stopping: NEM §6.1 ("wrap is REJECT") and NEM §6.5 ("the transition FAILS BEFORE
// ANY STATE MUTATION") — once the consume side refuses there is no transition whose
// outputs could be constructed.
//
// WHAT THIS DOOR IS NOT
//   It does NOT verify, attest, re-run, simulate or assert STAGE 0 or STAGE 1. It
//   RECEIVES a consumed opening already positioned after that boundary; positioning
//   is a scope record, not a claim (RV-02 §8: STAGE_0_STAGE_1_PROVENANCE:
//   NOT_ESTABLISHED_BY_B03). "Consumed" is NEM §6.1's own word for a leaf's PIPELINE
//   POSITION ("the relation's first operation on a consumed leaf"), adopted by RV-02
//   §13.1's rename `normalizeVerifiedOpening -> normalizeConsumedOpening`; `verified`
//   appears in no name or label here. `t` is received as the inert bigint value
//   already positioned by the pipeline and is NOT authenticated here.
//
//   It is not distinguished by any tag field, `kind`, Symbol, WeakSet, brand,
//   registry, capability or caller-asserted provenance token: inert plain data goes
//   in, freshly constructed inert plain data comes out — DATA_PREDICATES_ONLY.
//
// CHECKPOINT 1 IS REUSED, NOT DUPLICATED
//   Both stages run through checkpoint 1's single public door
//   `constructSuccessorSchedule`, which is the only route to its one module-private
//   STEPS 1-7 kernel. Duplicating those steps would manufacture exactly the
//   two-implementation divergence NEM §14.1 forbids, and exporting checkpoint 1's
//   private kernel would create a second untyped normalization door. NO SECOND
//   NORMALIZATION IMPLEMENTATION EXISTS HERE: this module contains no sort, no
//   coalescing, no zero elimination, no padding, no capacity test and no V_MAX
//   comparison. Checkpoint 1 is not edited; neither is checkpoint 2 or 3.
//
//   RV-02 §9.3 permits the shared kernel and forbids a shared PUBLIC entry, because
//   one public door would erase the stage index and because carrier A carries the
//   exactly-K=2 precondition that carrier B does not. Both are honoured: the
//   precondition lives on this module's OWN input type, and this module's own door
//   names the stage index.
//
//   The two calls are TWO DIFFERENT SUBJECTS at TWO DIFFERENT FROZEN STAGES — the
//   raw consumed schedule, and the caller's proposed contributions. Neither subject
//   is normalized twice, and no `N_t` image is ever re-normalized.
//
// NO VALUE CROSSES THE STAGE BOUNDARY — the load-bearing negative
//   The successor's `g0` and contributions are CALLER-SUPPLIED and reach checkpoint 1
//   unchanged. Nothing derived from the consumed opening is written into the
//   successor stage. This is a determination from frozen authority, not a
//   simplification: the architecture freeze §N states K does NOT determine fan-in or
//   fan-out and fixes no per-output allocation rule; the only input->output law is
//   T-B′, an AGGREGATE per-domain transition law over Σ_out and Σ_in with A_d and
//   S_d, evaluated at STAGE 3 over the whole transition (NEM §12.2); and RV-02 §13.1
//   says carrier B is "NOT a transition object: no own, dom, r, nk, output slot, BIND
//   field, conservation term or input side". Deriving a successor base or
//   contributions from one consumed opening would fix a split and allocation policy
//   no frozen artifact fixes.
//
//   CHECKPOINT 4 OWNS THE ORDER, NOT A VALUE MAPPING.
//
// MERGE-CAP — observed, never re-ruled
//   NEM §6.5 makes MERGE-CAP a relation-level, pre-mutation unsatisfiability
//   condition and expressly withdraws the program-side check. RV-02 A-04 quantifies
//   it over the PROPOSED SUCCESSOR; RV-02 §13.3 reaches it "only from carrier B, only
//   at STEP 6, only on the post-coalescing, post-zero-elimination count m'". This
//   module adds no capacity rule, threshold, counter, truncation or cap, measures no
//   m', and treats MERGE-CAP as nothing but data forwarded from checkpoint 1. The
//   capacity subject remains checkpoint 1's: m' is the number of SURVIVING DISTINCT
//   POSITIVE FUTURE KNOTS after STEPS 2-4, never a raw input length.
//
//   On the exactly-K=2 consumed domain STEP 6 is structurally unreachable (RV-02 §10:
//   retention cannot increase cardinality and coalescing and zero elimination can
//   only reduce it, so m' <= 2 always). That is NOT re-typed away here: checkpoint
//   1's wider return union is retained verbatim, and unreachability is carried by the
//   focused suite as a FINITE POSITIVE WITNESS SET beside the closed-form argument —
//   never as an asserted universal over malformed JavaScript inputs.
//
// WHAT IS DELIBERATELY ABSENT — later responsibilities, not oversight
//   Cryptographic opening verification, provenance attestation, the E01 canonicality
//   gate, C1-C6 (checkpoint 2 is neither imported nor called), leaf commitment or any
//   H_FOLD use (checkpoint 3 is neither imported nor called), NF / EC-21 derivation,
//   nullifier insertion, tree insertion, membership, BIND, TID, settlement,
//   replay, conservation / T-B′, T-C, ORD, SETTLE-ISOLATION, B20 windows, the
//   terminal value v, zero-face classification, n_out_pos, own or domain encoding
//   gates, COMMIT eligibility, publication, proof, witness, circuit, programs/,
//   validator, devnet behaviour, byte or hex serialization, fixtures and emitters.
//
// TOTALITY, AND ITS EXACT SCOPE
//   Over the admitted domain this function is TOTAL, pure and deterministic. A
//   refusal is DATA — never an exception, never null, never a sentinel. Out-of-domain
//   input (a negative value, a non-bigint, a non-array, a slot tuple of length != 2)
//   is API MISUSE, exactly as checkpoints 1, 2 and 3 rule: outside the totality
//   claim, given NO semantic refusal identifier and no runtime domain guard. The
//   exactly-two precondition is expressed by the tuple TYPE and erased at runtime —
//   DATA_PREDICATES_ONLY admits no runtime brand, and inventing one would be the
//   deleted carrier architecture.
//
// NO STABLE PRODUCTION RESULT ABI IS DEFINED OR IMPLIED.

import {
  SuccessorContribution,
  SuccessorScheduleCanonicalK2,
  SuccessorScheduleResult,
  SuccessorScheduleStep1Wrap,
  SuccessorScheduleStep6MergeCap,
  constructSuccessorSchedule,
} from "./successor_normalization";

/**
 * One slot of a consumed opening's `N_t` INPUTS: an increment `delta` at timestamp
 * `tau`.
 *
 * Declared here rather than borrowed from checkpoint 1's `CanonicalKnotSlot`, whose
 * name would assert a canonicality this object has not earned — the same reason
 * checkpoints 2 and 3 declared `CandidateKnotSlot` and `PreimageKnotSlot`. All four
 * stay structurally compatible, so no cast is ever needed.
 */
export interface ConsumedKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The `N_t` INPUTS of ONE consumed opening: `g0` and EXACTLY TWO `(tau, delta)`
 * slots.
 *
 * The exactly-two width is the frozen `K = 2` slot rule (NEM §5.1/§5.3/§6.4) and
 * RV-02 §13.1's carrier A — "g0 plus exactly two slots, each (tau, delta)". It is
 * carried by this tuple TYPE, which is the whole of the precondition: there is no
 * runtime guard, no brand and no admission registry.
 *
 * NOT PART OF THIS TYPE, and not accepted anywhere: `own`, `dom`, `r`, `nk`, the
 * commitment, `NF` or any nullifier identity, `m` (derived, never supplied — NEM
 * §4.1), B20 windows, BIND fields, A_d / S_d conservation terms, any input-side
 * aggregate, and any STAGE-0 / STAGE-1 field, flag or token.
 */
export interface ConsumedOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [ConsumedKnotSlot, ConsumedKnotSlot];
}

/**
 * A PROPOSED-SUCCESSOR construction request: its OWN `g0` and an ARBITRARY FINITE
 * contribution sequence — length 0 admitted, duplicate timestamps admitted, a zero
 * delta admitted (RV-02 §13.2, "finiteness only"; unchanged from checkpoint 1).
 *
 * These values are the CALLER's. Nothing here is derived from the consumed opening.
 */
export interface ProposedSuccessorConstruction {
  readonly g0: bigint;
  readonly contributions: readonly SuccessorContribution[];
}

/**
 * The exhaustive, mutually exclusive two-arm result. `outcome` is the INTEGRATION
 * ARM DISCRIMINATOR — a statement about which stages ran — and is NOT a new semantic
 * refusal reason: this module mints ZERO refusal identifiers, and the nested
 * checkpoint 1 outcome (`N_T_STEP1_WRAP` or `N_T_STEP6_MERGE_CAP`) is the only
 * semantic refusal identity there is, retained verbatim.
 *
 * `successorStage` is structurally absent in the refusal arm — see the module header.
 *
 * ABSENT, DELIBERATELY: any `valid` / `eligible` / `openingVerified` /
 * `authenticated` / `proven` / `commitEligible` or aggregate boolean; any commitment,
 * digest, byte or hex form; `m`; `n_out_pos`; a zero-face class; a terminal value
 * `v`; a refusal-precedence code; a trace schema.
 *
 * A returned `BOTH_STAGES_EVALUATED` value is NOT a verified opening, NOT a valid
 * opening, NOT a C1-C6-satisfying opening, NOT a commitment, NOT COMMIT-eligible, NOT
 * publishable, NOT insertable, NOT a proven transition, and NOT evidence that STAGE 0
 * or STAGE 1 ever ran. `COMPUTE_COMMITMENT != COMMIT_ELIGIBILITY` stands unchanged:
 * later protocol COMMIT must establish E01 and C1-C6 BEFORE treating, binding,
 * publishing or inserting any calculated value as a PSR-1 Lite V1 commitment. NO
 * AUTHORITY BY NAMING.
 */
export type ConsumedSuccessorStageResult =
  | {
      readonly outcome: "CONSUMED_STAGE_REFUSED";
      readonly consumedStage:
        | SuccessorScheduleStep1Wrap
        | SuccessorScheduleStep6MergeCap;
    }
  | {
      readonly outcome: "BOTH_STAGES_EVALUATED";
      readonly consumedStage: SuccessorScheduleCanonicalK2;
      readonly successorStage: SuccessorScheduleResult;
    };

/**
 * THE INTEGRATION DOOR — the one public semantic entry of checkpoint 4.
 *
 * STAGE 2 first: the consumed opening's `N_t`, over `g0` and its two slots forwarded
 * as themselves — not sorted, filtered, coalesced, padded, repaired or re-timestamped
 * by this module before the call. Then, and ONLY if STAGE 2 returned
 * `SUCCESS_CANONICAL_K2`, STAGE 3: the proposed successor's construction, with the
 * caller's contribution array passed by reference, unchanged.
 *
 * Pure and deterministic. No caller object, array or slot is mutated;
 * `successor.contributions` is read, never written, never sorted in place; the result
 * and every object it owns are freshly constructed. No module-level mutable state,
 * cache, memo, counter or lazy initializer exists.
 */
export function normalizeConsumedThenConstructSuccessor(
  consumed: ConsumedOpeningK2,
  successor: ProposedSuccessorConstruction,
  t: bigint
): ConsumedSuccessorStageResult {
  // STAGE 2 — the consumed opening's N_t, through checkpoint 1's single door.
  const consumedStage = constructSuccessorSchedule(
    consumed.g0,
    [consumed.slots[0], consumed.slots[1]],
    t
  );

  // THE GATE. A consumed-stage refusal ends the evaluation here: the STAGE-3 call
  // below is not reached, and no `successorStage` key exists on what is returned.
  if (consumedStage.outcome !== "SUCCESS_CANONICAL_K2") {
    return { outcome: "CONSUMED_STAGE_REFUSED", consumedStage };
  }

  // STAGE 3 — the proposed successor's construction, from the CALLER's own values.
  // Nothing computed above is read here; `consumedStage` is carried, never consulted.
  const successorStage = constructSuccessorSchedule(
    successor.g0,
    successor.contributions,
    t
  );

  return { outcome: "BOTH_STAGES_EVALUATED", consumedStage, successorStage };
}
