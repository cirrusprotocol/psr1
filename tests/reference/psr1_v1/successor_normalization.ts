// PSR-1 Lite V1 — Batch 3 CHECKPOINT 1: the proposed-successor construction door.
//
// NON-PRODUCTION. See ./README.md. This module executes the frozen normalization
// relation N_t (NEM §6.1, STEPS 1-7) over ONE semantic domain — the PROPOSED
// SUCCESSOR, at Stage 3 — and nothing else.
//
// WHAT THIS DOOR IS
//   A construction / successor entry taking `g0`, an ARBITRARY FINITE unordered
//   sequence of (tau, delta) contributions, and the slot context `t`. Length 0 is
//   admitted; duplicated timestamps are admitted; a zero delta is admitted.
//   Authority for applying STEPS 1-7 to a proposed successor at STAGE 3:
//     RV-02 A-04   MERGE-CAP is quantified over the PROPOSED SUCCESSOR.
//     RV-02 A-05   outputs are constructed at STAGE 3, already canonical, by STEP 7.
//     RV-02 §9.2   STAGE 3 = "STEP 1..7 output construction".
//     RV-02 §13.2  successor preconditions: "finiteness only".
//   NEM §6.1's own signature line is the STAGE-2 consume statement; this door does
//   not rely on it and does not restate it. The algorithm is identical; the carrier
//   and the stage are not.
//
// WHAT THIS DOOR IS NOT
//   It is NOT a consumed opening. It asserts NO Stage-0 / Stage-1 provenance and
//   carries no such claim on the caller's behalf. It is NOT a generic normalize(raw)
//   entry. It is not distinguished by any tag field, Symbol, WeakSet, brand,
//   registry, capability or caller-asserted provenance token: inert plain data goes
//   in, freshly constructed inert plain data comes out. Exactly ONE public semantic
//   door exists in this module and NO consumed-opening entry is exposed.
//
// WHAT IS DELIBERATELY ABSENT — later checkpoints, not oversight
//   C1-C6 validity, dom / D_V1, atom validity, A5-A8, H_FOLD, Gscript commitment,
//   leaf commitment, COMMIT, NF / EC-21, n_out_pos, zero-face insertion, membership,
//   proof/witness, circuit, programs/, validator and devnet behaviour. In
//   particular C5's TERMINAL-FACE bound (v = g0 + Σ active future δ ≤ V_MAX) is NOT
//   evaluated here. Checkpoint 1 owns STEP 1's own wide-checked mature fold and no
//   other V_MAX rule; corrected NEM §6 / EC-01 additionally forbids an independent
//   per-atom cap, and none is introduced.
//
// TOTALITY, AND ITS EXACT SCOPE
//   Over the admitted semantic domain above this function is TOTAL, pure and
//   deterministic: every path returns one of the three results of the frozen result
//   model, and a refusal is DATA — never an exception, never null, never a sentinel
//   number. Malformed JavaScript or API misuse (a negative value, a non-bigint, a
//   non-array) is OUT-OF-DOMAIN input: it is outside this totality claim and is
//   deliberately given no semantic refusal identifier, because reporting it as one
//   would make a semantic refusal mean two different things.
//
// FROZEN CANONICAL ORDER OF OPERATIONS — NEM §6.1, normative, no reordering
// permitted, transcribed verbatim and implemented in exactly this order:
//
//   STEP 1  MATURE FOLD.      g0' := g0 + Σ { δ_j : τ_j ≤ t }
//                             Every knot slot whose timestamp is at or before t is
//                             mature and its increment is absorbed into g0'.
//                             Wide-checked; wrap is REJECT.
//   STEP 2  FUTURE RETENTION. Retain the multiset { (τ_j, δ_j) : τ_j > t and δ_j > 0 }.
//   STEP 3  COALESCE.         Group the retained multiset by EQUAL τ and sum the δ
//                             values coordinatewise. Exact addition. Never an
//                             approximation.
//   STEP 4  ZERO ELIMINATION. Drop every coordinate whose δ is 0.
//   STEP 5  SORT.             Sort the surviving knots strictly ascending by τ.
//   STEP 6  CAPACITY TEST.    Let m' be the number of surviving knots.
//                             If m' > K = 2 → REJECT (MERGE-CAP), before any state
//                             change.
//   STEP 7  PAD.              Emit slots 1..m' as the surviving knots in ascending
//                             order, and slots m'+1..2 as the literal pair (0, 0).
//
//   STEP 1 before STEP 2 is frozen and observable: a candidate that wraps at STEP 1
//   never reaches STEP 6. STEP 3 before STEP 5 is immaterial to the result but is
//   fixed anyway, so no implementation is free to choose. m' is the count of
//   SURVIVING DISTINCT POSITIVE FUTURE KNOTS after STEPS 2-4 — NEVER the raw input
//   length: two contributions at one τ consume ONE unit of capacity, never two.
//   There is NO truncation: m' > K refuses, and never silently drops, merges,
//   reorders or caps a knot.

/**
 * V_MAX = 2^64 - 1. Corrected NEM §6.2 (A-T3): "Values in [0, V_MAX]; every sum
 * computed wide and checked; wrap is a validity failure."
 *
 * An inert authority numeral, not a door. Checkpoint 1 applies it at STEP 1 only.
 */
export const PSR1_V1_V_MAX = 18446744073709551615n;

/** K = 2 — the frozen canonical schedule width (NEM §6.1 STEPS 6-7). Not a parameter. */
export const PSR1_V1_K = 2;

/** One proposed contribution: an increment `delta` landing at timestamp `tau`. */
export interface SuccessorContribution {
  readonly tau: bigint;
  readonly delta: bigint;
}

/** One canonical output slot. A padding slot is the literal pair (0, 0). */
export interface CanonicalKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/** STEP 7 succeeded: the canonical K = 2 schedule (g0', slot 1, slot 2). */
export interface SuccessorScheduleCanonicalK2 {
  readonly outcome: "SUCCESS_CANONICAL_K2";
  readonly g0Prime: bigint;
  readonly slots: readonly [CanonicalKnotSlot, CanonicalKnotSlot];
}

/** STEP 1 refused: the wide-checked mature fold left [0, V_MAX]. */
export interface SuccessorScheduleStep1Wrap {
  readonly outcome: "N_T_STEP1_WRAP";
}

/** STEP 6 refused: more than K surviving knots reached the capacity test. */
export interface SuccessorScheduleStep6MergeCap {
  readonly outcome: "N_T_STEP6_MERGE_CAP";
}

/**
 * The exhaustive, mutually exclusive result model. Three cases and no fourth; NEM
 * §6.1: the rejects are "exactly STEP 1 wrap and STEP 6 capacity; there is no third".
 *
 * NO STABLE PRODUCTION RESULT ABI IS DEFINED OR IMPLIED. This shape is provisional
 * and may change freely in checkpoint 2.
 */
export type SuccessorScheduleResult =
  | SuccessorScheduleCanonicalK2
  | SuccessorScheduleStep1Wrap
  | SuccessorScheduleStep6MergeCap;

/**
 * The STEPS 1-7 kernel, implemented exactly once.
 *
 * MODULE-PRIVATE ON PURPOSE: it is precondition-free and untyped as to carrier, so
 * exporting it would create a second, untyped normalization door — precisely the
 * thing checkpoint 1 exists to avoid. The single exported door below is the only
 * entry, and it is typed to the proposed-successor domain.
 */
function normalizeProposedSuccessor(
  g0: bigint,
  contributions: readonly SuccessorContribution[],
  t: bigint
): SuccessorScheduleResult {
  // STEP 1 — MATURE FOLD, wide-checked.
  //
  // bigint addition is exact and unbounded, so the fold cannot silently wrap; the
  // frozen wide check is therefore the comparison of the EXACT total against V_MAX.
  // Every term is non-negative, so the running total is monotone and testing the
  // total once is equivalent to testing every prefix.
  let g0Prime = g0;
  for (const contribution of contributions) {
    if (contribution.tau <= t) g0Prime += contribution.delta;
  }
  if (g0Prime > PSR1_V1_V_MAX) return { outcome: "N_T_STEP1_WRAP" };

  // STEP 2 — FUTURE RETENTION: strictly-future timestamps with a positive delta.
  // τ = t is MATURE (STEP 1 already absorbed it); τ = t + 1 is future.
  const retained: SuccessorContribution[] = [];
  for (const contribution of contributions) {
    if (contribution.tau > t && contribution.delta > 0n)
      retained.push(contribution);
  }

  // STEP 3 — COALESCE by EQUAL τ with exact addition.
  //
  // A linear accumulation into freshly constructed groups, deliberately NOT a keyed
  // container: the focused suite's independent oracle coalesces with a Map, and the
  // two formulations must stay different so their agreement is evidence rather than
  // a shared transcription. No caller object is ever mutated.
  const coalesced: { tau: bigint; delta: bigint }[] = [];
  for (const knot of retained) {
    let group: { tau: bigint; delta: bigint } | undefined;
    for (const candidate of coalesced) {
      if (candidate.tau === knot.tau) {
        group = candidate;
        break;
      }
    }
    if (group === undefined)
      coalesced.push({ tau: knot.tau, delta: knot.delta });
    else group.delta += knot.delta;
  }

  // STEP 4 — ZERO ELIMINATION. Frozen STEP 2 already excludes a zero future delta,
  // so this step is currently vacuous on the admitted domain; it stays in the
  // mandatory sequence because the frozen order does not permit deleting a step.
  const survivors: { tau: bigint; delta: bigint }[] = [];
  for (const group of coalesced) {
    if (group.delta !== 0n) survivors.push(group);
  }

  // STEP 5 — SORT strictly ascending by τ. After STEP 3 every τ is distinct.
  survivors.sort((a, b) => (a.tau < b.tau ? -1 : a.tau > b.tau ? 1 : 0));

  // STEP 6 — CAPACITY TEST on m' = the number of SURVIVORS, never the raw length.
  // MERGE-CAP is relation unsatisfiability: refuse, never truncate.
  if (survivors.length > PSR1_V1_K) return { outcome: "N_T_STEP6_MERGE_CAP" };

  // STEP 7 — PAD the suffix with the literal pair (0, 0) to exactly K slots.
  const slots: CanonicalKnotSlot[] = [];
  for (const survivor of survivors)
    slots.push({ tau: survivor.tau, delta: survivor.delta });
  while (slots.length < PSR1_V1_K) slots.push({ tau: 0n, delta: 0n });

  return {
    outcome: "SUCCESS_CANONICAL_K2",
    g0Prime,
    slots: [slots[0], slots[1]],
  };
}

/**
 * THE CONSTRUCTION DOOR — the one public semantic entry of checkpoint 1.
 *
 * Normalizes a PROPOSED SUCCESSOR: a base value `g0`, an arbitrary finite unordered
 * sequence of proposed `(tau, delta)` contributions, and the slot context `t`. It
 * returns the canonical K = 2 schedule, the STEP-1 mature-fold refusal, or the
 * STEP-6 post-coalescing capacity refusal — always as inert data.
 *
 * This is NOT a consumed-opening entry and NOT a generic raw-normalization entry;
 * see the module header. `contributions` is read but never mutated, and the result
 * is freshly constructed.
 */
export function constructSuccessorSchedule(
  g0: bigint,
  contributions: readonly SuccessorContribution[],
  t: bigint
): SuccessorScheduleResult {
  return normalizeProposedSuccessor(g0, contributions, t);
}
