// PSR-1 Lite V1 — the production schedule surface: `N_t` STEPS 1-7 and the EB-2
// stage composition.
//
// B04-CP2. This module owns the frozen normalization relation `N_t` (NEM §6.1,
// STEPS 1-7), its two frozen refusals, and the EB-2 stage ordering as an executable
// property (NEM §12.2). It owns nothing else.
//
// FROZEN CANONICAL ORDER OF OPERATIONS — NEM §6.1, normative, no reordering
// permitted, transcribed and implemented in exactly this order:
//
//   STEP 1  MATURE FOLD.      g0' := g0 + Σ { δ_j : τ_j ≤ t }
//                             Wide-checked; wrap is REJECT.
//   STEP 2  FUTURE RETENTION. Retain the multiset { (τ_j, δ_j) : τ_j > t and δ_j > 0 }.
//   STEP 3  COALESCE.         Group the retained multiset by EQUAL τ and sum δ
//                             coordinatewise. Exact addition, never an approximation.
//   STEP 4  ZERO ELIMINATION. Drop every coordinate whose δ is 0.
//   STEP 5  SORT.             Sort the surviving knots strictly ascending by τ.
//   STEP 6  CAPACITY TEST.    m' := |survivors|. If m' > K -> REJECT (MERGE-CAP),
//                             before any state change.
//   STEP 7  PAD.              Slots 1..m' = the survivors ascending; slots m'+1..K =
//                             the literal pair (0, 0).
//
// WHAT THE ORDER MEANS, AND WHERE IT IS OBSERVABLE
//   STEP 1 BEFORE STEP 2 is frozen and observable: an input that would both wrap at
//   STEP 1 and present three distinct positive future knots returns the STEP-1 wrap
//   and never reaches STEP 6. STEP 3 BEFORE STEP 6 is frozen and observable: equal
//   timestamps coalesce BEFORE capacity is measured, so simultaneity never consumes
//   two slots, and m' is the count of SURVIVING DISTINCT POSITIVE FUTURE KNOTS after
//   STEPS 2-4 — NEVER the raw input length. STEP 3 BEFORE STEP 5 is fixed and is
//   value-invisible: a kernel that sorted first and grouped adjacent equal τ would
//   return the identical result on every admitted input. It is fixed anyway so that
//   no implementation is free to choose, and it is therefore carried by the named
//   private step helpers below rather than by any value this module returns.
//
// TOTALITY, AND ITS EXACT SCOPE
//   DECLARED SEMANTIC INPUT DOMAIN: `g0`, `tau`, `delta` and `t` are non-negative
//   bigints, a knot list is a finite array of `ScheduleKnot`, and a consumed opening
//   carries exactly two slots. Over that domain the algorithm is TOTAL, pure and
//   deterministic: every input yields exactly one of the three `ScheduleResult` arms,
//   and a refusal is INERT DATA — never an exception, never null, never a sentinel
//   number. There are EXACTLY TWO refusals and there is no third:
//     N_T_STEP1_WRAP        STEP 1's wide-checked mature fold left [0, V_MAX]
//     N_T_STEP6_MERGE_CAP   m' > K reached the capacity test
//   Out-of-domain JavaScript (a negative value, a non-bigint, a non-array, a
//   wrong-length tuple) is a PROGRAMMING ERROR at the call site, not a protocol
//   condition. No runtime domain guard is added, no error ABI exists, and NEITHER
//   frozen refusal identity is ever constructed, returned or named by an input-shape,
//   type, arity, arrayness or negativity check: giving a semantic refusal a second
//   meaning is the defect. Each identity has exactly one construction site, reached
//   only from its own frozen step.
//
// NO TRUNCATION, NO RECOVERY
//   MERGE-CAP is relation unsatisfiability: STEP 6 refuses and never truncates,
//   drops, merges, reorders or caps a knot. No rounding, no rollover, no hidden
//   re-coalescing, no migration. No capacity rule, threshold or counter exists here
//   beyond STEP 6 itself, and the composition door measures no m' of its own.
//
// `V_MAX` SCOPE — STEP 1's OWN RULE AND NO OTHER
//   C5's terminal-face bound (v = g0 + Σ active future δ ≤ V_MAX) is not evaluated
//   here, C1-C6 are not evaluated here, and `T_SCHED_MAX` is C2's bound and is not
//   read here: enforcing τ ≤ T_SCHED_MAX in this module would pre-empt a later
//   checkpoint. A strictly-future τ beyond that later limit is normalized in the
//   ordinary way, and `g0` = V_MAX together with a strictly-future positive δ does
//   NOT wrap, because STEP 1 folds only τ_j ≤ t.
//
// K, N_IN AND N_OUT ARE THREE AXES AND ARE NOT COLLAPSED
//   `PSR1_LITE_V1_K` is the canonical schedule SLOT WIDTH of one leaf, and it is the
//   only one of the three this module reads. Transition fan-in and fan-out are not
//   schedule properties: their numerals coincide with K's, their ROLES do not, and K
//   determines neither. K has ONE declaration site — the identity registry, reached
//   through ./constants — so it is never re-declared, re-derived or spelled as a
//   numeral here.
//
// THIS MODULE COMPUTES NO IDENTITY
//   No nullifier, no commitment, no digest, no H_FOLD call, no Fr encoding, no byte
//   or hex form. It imports neither ./hfold nor ./fr, so no identity is derivable
//   inside it at all, and no function here consumes a normalization result as the
//   input of a derivation: there is no post-normalization identity path to expose.
//   The upstream ordering precondition is honoured structurally and negatively:
//
//     STAGE 0   opening verification                             upstream of CP2
//     STAGE 1   nullifier / original-opening identity derivation upstream of CP2
//     ───────── THE EB-2 BOUNDARY ────────────────────────────────────────────────
//     STAGE 2   the ENTIRE consumed `N_t` STEPS 1-7 operation
//     STAGE 3   output construction
//
//   By the time either public door below is invoked, original-opening identity
//   derivation is already complete. There is no STAGE-1 consumer after a door
//   returns and no result here feeds one. This module does NOT verify, attest,
//   re-run or simulate STAGE 0 or STAGE 1, and asserts nothing about them: pipeline
//   positioning is a SCOPE RECORD, never a claim. Nothing is distinguished by a tag
//   field, `kind`, Symbol, WeakSet, brand, registry, capability or caller-asserted
//   provenance token — inert plain data goes in, freshly constructed inert plain data
//   comes out. That the composition door does not mutate the caller's consumed
//   opening is a PURITY property and nothing more: it licenses no post-call use.
//
// AUTHORITY BY NAMING DOES NOT EXIST HERE
//   A result of this module authorizes NOTHING. It is not a validity verdict, not
//   eligibility, not admission, not proof, and not evidence that STAGE 0 or STAGE 1
//   ever ran. It mutates nothing: no protocol state, no marker, no keyspace, no
//   account, no filesystem, no module-level state, and no caller object.

import { PSR1_LITE_V1_K, PSR1_V1_V_MAX } from "./constants";

// ── The public type surface — 9 erased type exports ───────────────────────────

/**
 * One INPUT `(tau, delta)` pair.
 *
 * It asserts NO canonicality and NO stage: it is the element type of BOTH subjects,
 * the consumed opening's slots and the proposed successor's contributions.
 */
export interface ScheduleKnot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * One STEP-7 OUTPUT slot. The name is EARNED: only STEP 7 produces one, and a
 * padding slot is the literal pair `(0, 0)`.
 */
export interface CanonicalKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/** STEP 7 succeeded: the canonical schedule `(g0', slot 1, slot 2)`. */
export interface CanonicalScheduleK2 {
  readonly outcome: "SUCCESS_CANONICAL_K2";
  readonly g0Prime: bigint;
  readonly slots: readonly [CanonicalKnotSlot, CanonicalKnotSlot];
}

/** STEP 1 refused: the wide-checked mature fold left `[0, V_MAX]`. */
export interface ScheduleStep1Wrap {
  readonly outcome: "N_T_STEP1_WRAP";
}

/** STEP 6 refused: `m' > K` reached the capacity test. */
export interface ScheduleStep6MergeCap {
  readonly outcome: "N_T_STEP6_MERGE_CAP";
}

/**
 * The exhaustive, mutually exclusive result model: three cases and no fourth.
 *
 * NEM §6.1's rejects are exactly STEP 1's wrap and STEP 6's capacity refusal; there
 * is no third semantic refusal identity; the two frozen refusal identities are
 * constructed only by their owning STEP 1 and STEP 6 paths.
 */
export type ScheduleResult =
  | CanonicalScheduleK2
  | ScheduleStep1Wrap
  | ScheduleStep6MergeCap;

/**
 * The `N_t` INPUTS of ONE consumed opening: `g0` and EXACTLY TWO `(tau, delta)`
 * slots.
 *
 * The exactly-two width IS the frozen `K = 2` slot rule, and it is carried by this
 * tuple TYPE and by nothing else: there is no runtime guard, no brand and no
 * admission registry.
 *
 * NOT PART OF THIS TYPE, and not accepted anywhere: `own`, `dom`, `r`, `nk`, a
 * commitment, `NF` or any nullifier identity, `m` (derived, never supplied), B20
 * windows, BIND fields, conservation terms, any input-side aggregate, and any
 * STAGE-0 / STAGE-1 field, flag, brand or token.
 */
export interface ConsumedOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [ScheduleKnot, ScheduleKnot];
}

/**
 * A PROPOSED-SUCCESSOR construction request: its OWN `g0` and an ARBITRARY FINITE
 * contribution list — length 0 admitted, duplicate timestamps admitted, a zero delta
 * admitted. Finiteness is the whole precondition.
 *
 * These values are the CALLER's. Nothing here is derived from a consumed opening.
 */
export interface ProposedSuccessorConstruction {
  readonly g0: bigint;
  readonly contributions: readonly ScheduleKnot[];
}

/**
 * The exhaustive, mutually exclusive two-arm integration result.
 *
 * `outcome` is the INTEGRATION ARM DISCRIMINATOR — a statement about WHICH STAGES
 * RAN — and is NOT a new semantic refusal reason: this integration result mints no
 * NEW semantic refusal identity; the module's only semantic refusals are the two
 * frozen `N_t` refusals `N_T_STEP1_WRAP` and `N_T_STEP6_MERGE_CAP`, retained
 * verbatim in `consumedStage` or `successorStage`. `successorStage` is STRUCTURALLY
 * ABSENT from the refusal arm: not `undefined`, not `null`, not a placeholder — the
 * key does not exist.
 *
 * ABSENT, DELIBERATELY: any `valid` / `eligible` / `openingVerified` /
 * `authenticated` / `proven` / `commitEligible` or aggregate boolean; any
 * commitment, digest, byte or hex form; `m`; `n_out_pos`; a zero-face class; a
 * terminal value `v`; a refusal-precedence code; a trace schema.
 */
export type ConsumedSuccessorStageResult =
  | {
      readonly outcome: "CONSUMED_STAGE_REFUSED";
      readonly consumedStage: ScheduleStep1Wrap | ScheduleStep6MergeCap;
    }
  | {
      readonly outcome: "BOTH_STAGES_EVALUATED";
      readonly consumedStage: CanonicalScheduleK2;
      readonly successorStage: ScheduleResult;
    };

// ── The seven module-private step helpers ─────────────────────────────────────
//
// STEPS 1-7 are implemented ONCE, by seven uniquely named private helpers that
// `runNtSteps` invokes exactly once each in frozen order. Each helper performs its
// OWN step and no other. They are module-private because the frozen order is the
// thing being carried, not a public capability: none is exported, none is called
// from anywhere but the kernel, and none of them — nor the kernel — exposes a trace,
// step log, phase enum, instrumentation hook or caller-observable step counter.

/** STEP 1's total when the wide-checked fold stayed inside `[0, V_MAX]`. */
interface MatureFoldG0Prime {
  readonly g0Prime: bigint;
}

/**
 * STEP 1 — MATURE FOLD, wide-checked, and no other step.
 *
 * `g0' := g0 + Σ { δ_j : τ_j ≤ t }`. bigint addition is exact and unbounded, so the
 * fold cannot silently wrap; the frozen wide check is therefore the comparison of
 * the EXACT total against `V_MAX`. Every term is non-negative, so the running total
 * is monotone and testing the total once is equivalent to testing every prefix.
 *
 * A future positive δ is NOT part of this sum. This is the module's ONLY `V_MAX`
 * rule and the ONLY construction site of `N_T_STEP1_WRAP`.
 */
function step1MatureFold(
  g0: bigint,
  knots: readonly ScheduleKnot[],
  t: bigint
): MatureFoldG0Prime | ScheduleStep1Wrap {
  let matured = g0;
  for (const knot of knots) {
    if (knot.tau <= t) matured += knot.delta;
  }
  if (matured > PSR1_V1_V_MAX) return { outcome: "N_T_STEP1_WRAP" };
  return { g0Prime: matured };
}

/**
 * STEP 2 — FUTURE RETENTION, and no other step.
 *
 * Retain exactly `τ_j > t` AND `δ_j > 0`; the `τ` comparison is strict, so `τ = t`
 * is MATURE (STEP 1 already absorbed it) and `τ = t + 1` is future. Multiplicity is
 * preserved: two contributions at one `τ` are still two members here.
 *
 * Each retained knot is copied into a fresh object, so nothing downstream of this
 * point can be reference-identical to a caller's input.
 */
function step2RetainFuture(
  knots: readonly ScheduleKnot[],
  t: bigint
): ScheduleKnot[] {
  const retained: ScheduleKnot[] = [];
  for (const knot of knots) {
    if (knot.tau > t && knot.delta > 0n)
      retained.push({ tau: knot.tau, delta: knot.delta });
  }
  return retained;
}

/**
 * STEP 3 — COALESCE by EQUAL `τ` with exact addition, and no other step.
 *
 * KEYED EQUAL-`τ` ACCUMULATION: equality here is a MAP KEY, never a compare. This
 * step removes duplicate-timestamp freedom and loses no contribution; it is where
 * COALESCING begins, not where normalization begins — normalization began at STEP 1.
 *
 * A keyed accumulation is deliberately a different formulation from the linear scan
 * over freshly constructed groups used by the non-production conformance reference,
 * so that agreement between the two is evidence rather than a shared transcription.
 * This body performs no ordering: it holds no sort, no comparator and no relational
 * `τ` comparison, because a body needing one is not coalescing.
 */
function step3CoalesceEqualTau(
  retained: readonly ScheduleKnot[]
): ScheduleKnot[] {
  const totalByTau = new Map<bigint, bigint>();
  for (const knot of retained) {
    const running = totalByTau.get(knot.tau);
    totalByTau.set(
      knot.tau,
      running === undefined ? knot.delta : running + knot.delta
    );
  }
  const grouped: ScheduleKnot[] = [];
  for (const entry of totalByTau)
    grouped.push({ tau: entry[0], delta: entry[1] });
  return grouped;
}

/**
 * STEP 4 — ZERO ELIMINATION, and no other step.
 *
 * Drop every coordinate whose `δ` is 0, removing zero-coordinate freedom. STEP 2
 * already excludes a zero future delta, so on the admitted domain this step changes
 * nothing; it stays in the mandatory sequence because the frozen order does not
 * permit deleting a step.
 */
function step4DropZero(grouped: readonly ScheduleKnot[]): ScheduleKnot[] {
  const survivors: ScheduleKnot[] = [];
  for (const knot of grouped) {
    if (knot.delta !== 0n) survivors.push(knot);
  }
  return survivors;
}

/**
 * STEP 5 — SORT strictly ascending by `τ`, and no other step.
 *
 * ASCENDING-BY-`τ` ORDERING, removing ordering freedom. After STEP 3 every `τ` is
 * distinct. The sort is applied to a FRESH COPY, so no caller array is ever sorted
 * in place, and the explicit comparator reads ONLY `.tau` and returns the NUMBER
 * -1, 0 or 1: `a.tau - b.tau` is a bigint, which `Array.prototype.sort` would pass
 * to `ToNumber`, and `ToNumber` throws on a bigint. This body accumulates nothing
 * and adds no two deltas, because a body summing deltas is not sorting.
 */
function step5SortAscending(
  survivors: readonly ScheduleKnot[]
): ScheduleKnot[] {
  const ordered = survivors.slice();
  ordered.sort((left, right) =>
    left.tau < right.tau ? -1 : left.tau > right.tau ? 1 : 0
  );
  return ordered;
}

/**
 * STEP 6 — CAPACITY TEST, and no other step.
 *
 * `m'` is the count of SURVIVING DISTINCT POSITIVE FUTURE KNOTS after STEPS 2-4 —
 * never a raw input length. `m' > K` REFUSES: nothing is truncated, dropped, merged,
 * reordered or capped, and the refusal happens before any state change. `K` is a
 * bigint registry numeral and the count is a number, so the comparison is made in
 * bigint; there is no local `2` and no second `K`.
 *
 * This is the ONLY construction site of `N_T_STEP6_MERGE_CAP`. `undefined` here
 * means only "the capacity test did not refuse": it is a private control-flow value
 * that never leaves the kernel, never reaches a caller and is not a result.
 */
function step6CapacityCheck(
  ordered: readonly ScheduleKnot[]
): ScheduleStep6MergeCap | undefined {
  if (BigInt(ordered.length) > PSR1_LITE_V1_K)
    return { outcome: "N_T_STEP6_MERGE_CAP" };
  return undefined;
}

/**
 * STEP 7 — PAD to exactly `K` slots, and no other step.
 *
 * Slots `1..m'` are the survivors ascending; slots `m'+1..K` are the literal pair
 * `(0, 0)`. This removes padding-position and padding-value freedom, so one semantic
 * schedule has exactly one canonical encoded representation. Every emitted slot is
 * freshly allocated.
 */
function step7PadToK(
  g0Prime: bigint,
  ordered: readonly ScheduleKnot[]
): CanonicalScheduleK2 {
  const slots: CanonicalKnotSlot[] = [];
  for (const survivor of ordered)
    slots.push({ tau: survivor.tau, delta: survivor.delta });
  while (BigInt(slots.length) < PSR1_LITE_V1_K)
    slots.push({ tau: 0n, delta: 0n });
  return {
    outcome: "SUCCESS_CANONICAL_K2",
    g0Prime,
    slots: [slots[0], slots[1]],
  };
}

/**
 * THE ONE `N_t` STEPS 1-7 KERNEL, implemented exactly once.
 *
 * MODULE-PRIVATE ON PURPOSE: its contract is PRECONDITION-FREE — a total function
 * over `(g0, ANY finite knot list, t)` with exactly the two frozen refusals — so
 * exporting it would create a second, untyped normalization door with no stage
 * index, which is precisely what the two-door rule exists to prevent. Every
 * precondition lives on the public doors, where it cannot be erased.
 *
 * The seven step helpers are invoked exactly once each, in frozen order
 * 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7. No second STEPS 1-7 implementation exists in this
 * module.
 */
function runNtSteps(
  g0: bigint,
  knots: readonly ScheduleKnot[],
  t: bigint
): ScheduleResult {
  // STEP 1 — MATURE FOLD. Wrap is REJECT, and it is decided here, before retention.
  const matured = step1MatureFold(g0, knots, t);
  if ("outcome" in matured) return matured;

  // STEP 2 — FUTURE RETENTION.
  const retained = step2RetainFuture(knots, t);

  // STEP 3 — COALESCE. Before STEP 5, and before the STEP-6 capacity test.
  const grouped = step3CoalesceEqualTau(retained);

  // STEP 4 — ZERO ELIMINATION.
  const survivors = step4DropZero(grouped);

  // STEP 5 — SORT strictly ascending by tau.
  const ordered = step5SortAscending(survivors);

  // STEP 6 — CAPACITY TEST on the surviving count, never the raw input length.
  const overCapacity = step6CapacityCheck(ordered);
  if (overCapacity !== undefined) return overCapacity;

  // STEP 7 — PAD to the canonical width.
  return step7PadToK(matured.g0Prime, ordered);
}

// ── The two public doors ──────────────────────────────────────────────────────

/**
 * THE CONSTRUCTION DOOR — STAGE 3, output construction.
 *
 * Normalizes a PROPOSED SUCCESSOR: a base value `g0`, an arbitrary finite unordered
 * list of proposed `(tau, delta)` contributions, and the slot context `t`. It
 * returns the canonical schedule, the STEP-1 mature-fold refusal or the STEP-6
 * post-coalescing capacity refusal — always as inert data, never as an exception.
 *
 * `contributions` is read, never written and never sorted in place; the result and
 * every object it owns are freshly constructed, and no returned slot is
 * reference-identical to a caller-supplied object.
 *
 * This is NOT a consumed-opening entry and NOT a generic raw-normalization entry.
 */
export function constructSuccessorSchedule(
  g0: bigint,
  contributions: readonly ScheduleKnot[],
  t: bigint
): ScheduleResult {
  return runNtSteps(g0, contributions, t);
}

/**
 * THE INTEGRATION DOOR — STAGE 2, then conditionally STAGE 3.
 *
 * STAGE 2 first: the consumed opening's `N_t`, over `g0` and its two slots forwarded
 * AS THEMSELVES — not sorted, filtered, coalesced, padded, repaired or
 * re-timestamped by this door before the call. THE GATE: a consumed-stage refusal
 * ends the evaluation here, the STAGE-3 call below is NOT REACHED, and no
 * `successorStage` key exists on what is returned. That structural absence is the
 * executable form of the frozen order — STAGE 3 cannot have run before, or without,
 * STAGE 2 — and its frozen basis is that a refused consume side leaves no transition
 * whose outputs could be constructed.
 *
 * STAGE 3 then runs from the CALLER's OWN values, with the contribution array passed
 * to the kernel by reference, unchanged. `consumedStage` is CARRIED, never CONSULTED:
 * NOTHING derived from the consumed opening is written into the successor stage —
 * not `g0'`, not a slot, not a `tau`, not a `delta`, not a count. This door owns the
 * ORDER, not a value mapping.
 *
 * It contains no sort, no coalescing, no zero elimination, no padding, no capacity
 * test and no `V_MAX` comparison of its own: it reaches all seven steps only through
 * the one kernel, and it measures no `m'`. Pure and deterministic; no caller object,
 * array or slot is mutated.
 */
export function normalizeConsumedThenConstructSuccessor(
  consumed: ConsumedOpeningK2,
  successor: ProposedSuccessorConstruction,
  t: bigint
): ConsumedSuccessorStageResult {
  const consumedStage = runNtSteps(
    consumed.g0,
    [consumed.slots[0], consumed.slots[1]],
    t
  );

  if (consumedStage.outcome !== "SUCCESS_CANONICAL_K2") {
    return { outcome: "CONSUMED_STAGE_REFUSED", consumedStage };
  }

  const successorStage = runNtSteps(successor.g0, successor.contributions, t);

  return { outcome: "BOTH_STAGES_EVALUATED", consumedStage, successorStage };
}
