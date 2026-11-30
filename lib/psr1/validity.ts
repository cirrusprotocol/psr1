// PSR-1 Lite V1 — the production validity surface: C1-C6 as six independently
// rejecting predicates.
//
// B04-CP3. This module owns the SIX FROZEN VALIDITY CLAUSES (NEM §4.1 = Turn-07
// §7.1, T-A′) over ONE subject — a CANDIDATE K = 2 opening — together with the
// schedule length `m`, DERIVED here and never supplied. It owns nothing else.
//
// THE SIX FROZEN CLAUSES — NEM §4.1, verbatim. Every leaf minted at slot `t`
// satisfies, for some m ∈ [0, K]:
//
//   (C1)  δ_j > 0                              for 1 ≤ j ≤ m
//   (C2)  t < τ₁ < … < τ_m ≤ T_SCHED_MAX
//   (C3)  (τ_j, δ_j) = (0,0)                   for m < j ≤ K
//   (C4)  NO UNFOLDED MATURE KNOT: no active knot satisfies τ ≤ t; equivalently
//         g₀ = G_out(t). This is a condition on the OUTPUT ALONE. The tie to
//         inputs is T-B′, not an equality with total input openness.
//   (C5)  0 ≤ g₀ and v = g₀ + Σ_{j≤m} δ_j ≤ V_MAX, checked, no wrap
//   (C6)  dom ∈ D
//
// THE INDEPENDENCE OBLIGATION — NEM §4.1, verbatim: "the six are independently
// checkable and independently rejectable … An implementation MUST NOT fuse two
// clauses into one test, MUST NOT short-circuit in a way that makes one clause's
// rejection unreachable, and MUST report which clause rejected."
//
// ALL SIX ARE THEREFORE ALWAYS COMPUTED. No clause gates another, no clause
// consumes another's verdict, there is no precedence and there is no
// first-failure code. The clause NAME is the report.
//
// `m` IS DERIVED, NEVER SUPPLIED — NEM §4.1, §6.4: "m is the number of leading
// slots with δ_j > 0." ONE derivation feeds ALL SIX clauses, and nothing is
// normalized on the strength of it. The leading run STOPS AT THE FIRST
// NON-POSITIVE δ even when a later slot is active; C3 is what reports that
// shape, and `m` is never adjusted to describe it away.
//
// A VALIDITY OBSERVER, NOT A GATE. This module ADMITS objects that violate the
// clauses — that is the precondition of being able to reject them — and returns
// the verdicts as inert data. It repairs nothing, normalizes nothing and
// authorizes nothing: no sort, no coalescing, no zero-drop, no padding, no slot
// move, no timestamp adjustment. A slot is never rewritten to make a clause
// pass, and neither door of the schedule module is called from here.
//
// THE FOUR FROZEN BOUNDARIES THIS MODULE MUST NOT BLUR
//   B-1  C5's TERMINAL FACE is NOT the schedule module's STEP-1 mature fold.
//        STEP 1 sums over τ ≤ t; C5 sums over the ACTIVE PREFIX, which C2 and C4
//        place at τ > t. THE INDEX SETS ARE DISJOINT, so a STEP-1 pass does not
//        imply a C5 pass.
//   B-2  C5's INDEX SET IS j ≤ m, NOT j ≤ K. The two coincide on a canonical
//        subject because the suffix is (0,0); they differ on exactly the
//        non-canonical subjects C3 exists to reject. Following the frozen index
//        set is what keeps C5 INDEPENDENT OF C3.
//   B-3  C6 IS NOT THE dom ENCODING GATE. P4-DOM §10.1 PART 1: the canonical
//        domain-id encoding gate is "NOT MERGED INTO C6 AND MUST NOT BE" — it is
//        PRIOR and SEPARATE, it belongs to the leaf layer, and this module is
//        SILENT on it.
//   B-4  C3's padding pair is a frozen LITERAL (0,0) and consumes no allocated
//        numeral. The slot-padding constants of the B07 placement axis are a
//        different thing on a different axis, and neither appears here.
//
// NO AGGREGATE BOOLEAN. There is no `isValid` field, export or module-private
// name, because such a field would be read as the COMMIT-eligibility signal this
// module must not provide. "All six true" is the CALLER's own conjunction and
// carries no commitment, insertion, admission or promotion meaning.
// COMMIT_ORIGIN_REQUIREMENT = DATA_PREDICATES_ONLY is unchanged: holding a
// ClauseValidityResult establishes NOTHING about eligibility or provenance.
//
// ZERO REFUSAL IDENTITIES. A clause verdict is not a refusal. The schedule
// module's two frozen refusals are ITS OWN, are constructed only by their owning
// steps, and appear nowhere here — not as a value, a type, a comparison or a
// re-export. The atom gates belong to the leaf layer and are equally absent.
//
// ONE IMPORT, THREE NUMERALS, THREE ROLES. This module imports `./constants` and
// nothing else — not the schedule module, not the fold kernel, not the field
// codec, no node builtin, no package. Keeping `N_t` apart from C1-C6 keeps the
// EB-2 boundary VISIBLE IN THE CODE: a validity module that imported the
// normalization door would make C1-C6 depend on `N_t`. Each numeral is read by
// exactly one clause — V_MAX is C5's, T_SCHED_MAX is C2's, D_V1 is C6's — and by
// no other. K is NOT imported: the frozen slot width is carried by the TUPLE
// TYPE and by nothing else, so loop bounds read the tuple's own length and no
// second, decorative declaration of the width appears in a module that never
// compares anything against it.
//
// TOTALITY, AND ITS EXACT SCOPE. The admitted semantic domain is: `g0`, `tau`,
// `delta`, `t` and `dom` are NON-NEGATIVE bigints and `slots` is a two-element
// tuple. Over that domain the door is TOTAL, PURE and DETERMINISTIC, and
// semantic invalidity is DATA — never an exception, never null, never a sentinel
// number. `tau` is NOT upper-bounded by the type: C2's "τ > T_SCHED_MAX"
// rejection MUST BE REACHABLE, and the canonical Fr / u64 encoding gate is a
// SEPARATE gate outside this module. Out-of-domain JavaScript — a negative
// value, a non-bigint, a non-array, a wrong-length array — is API MISUSE: it is
// OUTSIDE the totality claim, NO SEMANTIC CLAUSE MEANING IS ASSIGNED TO IT,
// there are no runtime domain guards and none is added. Such a call may well
// return bits, and any bits it returns are OUTSIDE THE SEMANTIC CONTRACT.
//
// THREE CONJUNCTS ARE STRUCTURALLY UNREACHABLE AND ARE STILL EVALUATED. C1's
// prefix positivity cannot fail under the leading-run derivation of `m`; C3's
// no-δ-in-suffix test cannot fail while the exact-(0,0) test holds; C5's
// `0 ≤ g₀` cannot fail on the admitted non-negative domain. All three are
// computed anyway, each as a DISTINCT conjunct of its own clause, on the
// precedent the schedule module already set for the vacuous STEP 4: a frozen
// element "stays in the mandatory sequence because the frozen order does not
// permit deleting a step." Deleting any of the three is a DEFECT, not an
// optimization.

import { PSR1_V1_D_V1, PSR1_V1_T_SCHED_MAX, PSR1_V1_V_MAX } from "./constants";

// ── The public type surface — 5 erased type exports ───────────────────────────

/**
 * One CANDIDATE knot slot.
 *
 * A candidate slot MAY be non-canonical — that is exactly what C1 and C3 exist
 * to reject — so the schedule module's `CanonicalKnotSlot` is deliberately NOT
 * reused here: borrowing a type whose name says "Canonical" would assert a
 * qualifier the object has not earned. The two stay structurally compatible, so
 * a canonical schedule needs no cast to become a subject.
 */
export interface CandidateKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The subject: a candidate K = 2 opening face under evaluation.
 *
 * THE FROZEN SLOT WIDTH K IS CARRIED BY THIS TUPLE TYPE AND BY NOTHING ELSE.
 * There is no `m` field: NEM §4.1 forbids `m` as an INPUT, and the door takes
 * exactly one parameter with no overload, no options bag and no optional second
 * argument. `t` and `dom` are supplied independently of the slots; EC-27 binds
 * `t := w_hi` for emitted outputs, and that is the CALLER's obligation, so no
 * window machinery is imported here.
 */
export interface CandidateOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [CandidateKnotSlot, CandidateKnotSlot];
  readonly t: bigint;
  readonly dom: bigint;
}

/** The six frozen clause names, each reportable in its own right. */
export type ClauseId = "C1" | "C2" | "C3" | "C4" | "C5" | "C6";

/**
 * The six verdicts. All six fields are ALWAYS present and ALWAYS computed —
 * there is no short-circuit, no refusal precedence and no first-failure code.
 */
export interface ClauseVerdicts {
  readonly C1: boolean;
  readonly C2: boolean;
  readonly C3: boolean;
  readonly C4: boolean;
  readonly C5: boolean;
  readonly C6: boolean;
}

/**
 * One inert validity result.
 *
 * `m` is exposed because it is DERIVED and load-bearing for the index ranges of
 * C1, C2, C3 and C5, so a suite can check the derivation itself; NEM §4.1
 * forbids `m` as an INPUT, not as an output.
 *
 * `failedClauses` is DERIVED from `clauses` in the fixed order C1..C6. It is a
 * convenience view and never the only way to learn which clause failed: every
 * clause is independently readable at `result.clauses.Cn`.
 *
 * NO AGGREGATE BOOLEAN IS RETURNED, and NO STABLE RESULT ABI IS IMPLIED.
 */
export interface ClauseValidityResult {
  readonly clauses: ClauseVerdicts;
  readonly m: number;
  readonly failedClauses: readonly ClauseId[];
}

/**
 * The frozen reporting order. Module-private: it is a REPORTING ORDER, not a
 * semantic door, and it is not exported. It is read and never written.
 */
const CLAUSE_ORDER: readonly ClauseId[] = ["C1", "C2", "C3", "C4", "C5", "C6"];

// ── The derived schedule length — one derivation, feeding all six ─────────────

/**
 * `m` := the length of the LEADING RUN of slots whose δ is positive.
 *
 * NEM §4.1/§6.4. Never a parameter, never re-derived inside a clause, and never
 * a reason to rewrite a slot: the run STOPS at the first non-positive δ even
 * when a later slot is active, and C3 is what reports that shape.
 *
 * The tuple is walked once and the run length is counted while the leading flag
 * still stands; the flag clears at the first non-positive δ and never re-arms,
 * so a later active slot cannot extend the run.
 */
function deriveLeadingActiveRun(slots: CandidateOpeningK2["slots"]): number {
  let leadingRunLength = 0;
  let stillLeading = true;
  for (const slot of slots) {
    if (!(slot.delta > 0n)) stillLeading = false;
    if (stillLeading) leadingRunLength += 1;
  }
  return leadingRunLength;
}

// ── The six clause predicates — separately computed, separately reported ──────

/**
 * C1 — `δ_j > 0 for 1 ≤ j ≤ m`, plus NEM §13's zero-timestamp rule.
 *
 * NEM §13: "REJECT if any slot in 1..m has δ = 0, or if a δ > 0 appears at a
 * slot with τ = 0." The two conjuncts are computed separately and combined.
 *
 *   R-C1-a  prefix positivity over the leading run. STRUCTURALLY UNREACHABLE
 *           under the derivation of `m`, and evaluated regardless.
 *   R-C1-b  no `(τ = 0, δ > 0)` ANYWHERE IN THE WHOLE TUPLE — the load-bearing
 *           half, and deliberately NOT restricted to the prefix. Corrected NEM
 *           §6.2: "(0, δ) with δ > 0 … non-canonical and MUST be rejected by
 *           C1/C3", and the offending slot may sit in the suffix.
 *
 * Reads δ and τ only: no V_MAX and no per-atom cap, which corrected NEM §6.2
 * forbids.
 */
function evaluateC1(slots: CandidateOpeningK2["slots"], m: number): boolean {
  const activePrefixIsPositive = slots
    .slice(0, m)
    .every((slot) => slot.delta > 0n);
  const hasPositiveDeltaAtZeroTau = slots.some(
    (slot) => slot.delta > 0n && slot.tau === 0n
  );
  return activePrefixIsPositive && !hasPositiveDeltaAtZeroTau;
}

/**
 * C2 — `t < τ₁ < … < τ_m ≤ T_SCHED_MAX`.
 *
 * NEM §13: "REJECT if τ_1 ≤ t, if τ_1 ≥ τ_2 while both active, or if any active
 * τ > T_SCHED_MAX."
 *
 *   R-C2-a  the chain threaded from `t`. The lower bound and the strict ascent
 *           are THE SAME frozen relation applied at successive positions, so one
 *           walk seeded with `t` expresses both.
 *   R-C2-b  τ ≤ T_SCHED_MAX, INCLUSIVE.
 *
 * BOTH ARE EVALUATED OVER THE ACTIVE PREFIX ONLY — a padded slot is the literal
 * (0,0) by C3 and is never compared (EC-03) — and both are VACUOUSLY TRUE at
 * m = 0. `T_SCHED_MAX` is C2's numeral and is read here and nowhere else.
 */
function evaluateC2(
  slots: CandidateOpeningK2["slots"],
  m: number,
  t: bigint
): boolean {
  const activePrefix = slots.slice(0, m);
  const chain = activePrefix.reduce<{ ascending: boolean; previous: bigint }>(
    (state, slot) => ({
      ascending: state.ascending && slot.tau > state.previous,
      previous: slot.tau,
    }),
    { ascending: true, previous: t }
  );
  const withinScheduleMax = activePrefix.every(
    (slot) => slot.tau <= PSR1_V1_T_SCHED_MAX
  );
  return chain.ascending && withinScheduleMax;
}

/**
 * C3 — `(τ_j, δ_j) = (0,0) for m < j ≤ K`.
 *
 * NEM §13: "REJECT if any suffix slot is not exactly (0,0), or if an active slot
 * follows a padded slot"; NEM §6.4: "Active-in-suffix or padding-in-prefix …
 * REJECT."
 *
 *   R-C3-a  every suffix slot is the EXACT LITERAL PAIR (0,0). Both fields are
 *           read: a suffix slot with δ = 0 but τ ≠ 0 is still not (0,0), and one
 *           with τ = 0 but δ ≠ 0 is not either.
 *   R-C3-b  no suffix slot carries δ > 0. STRUCTURALLY UNREACHABLE — it cannot
 *           fail while R-C3-a holds, because such a slot has already broken the
 *           exact-(0,0) test — and computed regardless, as its own conjunct,
 *           because the frozen text names it.
 *
 * The padding pair is a frozen LITERAL and consumes no allocated numeral.
 */
function evaluateC3(slots: CandidateOpeningK2["slots"], m: number): boolean {
  const suffix = slots.slice(m);
  const suffixIsLiteralPadding = suffix.every(
    (slot) => slot.tau === 0n && slot.delta === 0n
  );
  const suffixHasNoActiveSlot = suffix.every((slot) => !(slot.delta > 0n));
  return suffixIsLiteralPadding && suffixHasNoActiveSlot;
}

/**
 * C4 — NO UNFOLDED MATURE KNOT: no active knot satisfies `τ ≤ t`.
 *
 * `G_out(t)` is deliberately NOT introduced as a new input and is not computed:
 * this uses NEM §13's clause-local executable form — "REJECT if any active knot
 * has τ ≤ t in an emitted output" — which is exact, is evaluable on
 * intentionally invalid candidates, and avoids importing another clause's
 * failure. The T-B′ tie to inputs is expressly outside C4.
 *
 *   R-C4-a  no active knot has τ ≤ t.
 *
 * OVER THE ACTIVE PREFIX ONLY, and VACUOUSLY TRUE at m = 0: a padded slot's
 * τ = 0 is ≤ every `t` and must break nothing.
 */
function evaluateC4(
  slots: CandidateOpeningK2["slots"],
  m: number,
  t: bigint
): boolean {
  const hasMatureActiveKnot = slots.slice(0, m).some((slot) => slot.tau <= t);
  return !hasMatureActiveKnot;
}

/**
 * C5 — `0 ≤ g₀` and `v = g₀ + Σ_{j≤m} δ_j ≤ V_MAX`, checked, no wrap.
 *
 *   R-C5-a  g₀ ≥ 0. STRUCTURALLY UNREACHABLE on the admitted non-negative
 *           domain, computed regardless as its own conjunct. It is the frozen
 *           NON-STRICT lower bound: `g₀ = 0` PASSES.
 *   R-C5-b  the exact total against V_MAX, INCLUSIVE: `v = V_MAX` PASSES.
 *
 * THE SUMMATION INDEX SET IS `j ≤ m`, NOT `j ≤ K` (B-2). bigint addition is
 * exact and unbounded, so the sum cannot silently wrap and the frozen wide check
 * IS the comparison of the exact total against V_MAX.
 *
 * This is the TERMINAL FACE and NOT the schedule module's STEP-1 mature fold
 * (B-1). No per-atom V_MAX rule is added — corrected NEM §6.2 / EC-01 forbid one
 * — and `v` is COMPUTED but NOT RETURNED, NOT exported and NOT classified: the
 * terminal value as an emitted object belongs to a later checkpoint.
 * `V_MAX` is C5's numeral and is read here and nowhere else.
 */
function evaluateC5(
  g0: bigint,
  slots: CandidateOpeningK2["slots"],
  m: number
): boolean {
  const baseIsNonNegative = g0 >= 0n;
  const terminalFace = slots
    .slice(0, m)
    .reduce((total, slot) => total + slot.delta, g0);
  return baseIsNonNegative && terminalFace <= PSR1_V1_V_MAX;
}

/**
 * C6 — `dom ∈ D_V1 = { 1 }`.
 *
 *   R-C6-a  EXACT FINITE-SET MEMBERSHIP over the frozen singleton, walked as a
 *           set. It is NOT a range test, NOT a width test and NOT an
 *           enumeration-cardinality test: `C6(0)` is FALSE unconditionally,
 *           `C6(2)` is FALSE, and `C6(2^64)` is FALSE for the same single
 *           reason. Equality is the only comparison this clause performs.
 *
 * Reads the domain atom and nothing else — not a slot, not `g0`, not `t`, not
 * `m` — so it cannot fuse with another clause even by accident. The canonical
 * domain-id ENCODING validity gate remains SEPARATE and is not merged in (B-3).
 * `D_V1` is C6's numeral and is read here and nowhere else.
 */
function evaluateC6(dom: bigint): boolean {
  return PSR1_V1_D_V1.some((member) => dom === member);
}

// ── The one public semantic door ──────────────────────────────────────────────

/**
 * THE VALIDITY DOOR — the ONE public semantic entry of this module.
 *
 * Derives `m` ONCE, evaluates all six frozen clauses over the candidate AS
 * GIVEN, and returns the six verdicts, the derived `m` and the ordered
 * `failedClauses` view as freshly constructed inert data. There is no second
 * door: a `validateOpening`, a per-clause public predicate, a batch entry or a
 * "strict" variant would be a defect, not a convenience.
 *
 * THE SIX CALL SITES ARE UNCONDITIONAL AND IN THE FROZEN ORDER C1..C6, inside
 * ONE object literal, with no branch, no early return and no loop between them.
 * Every clause is computed on every input, including inputs on which an earlier
 * clause has already failed.
 *
 * It OBSERVES validity; it does not make invalid data valid. The candidate and
 * its slots are READ AND NEVER WRITTEN: nothing is sorted, coalesced, dropped,
 * moved, re-timestamped or repaired. Nothing is cached, memoized, interned or
 * shared between calls, so two calls on the same input return two distinct
 * objects that compare deep-equal. The module needs no initialization and has
 * none.
 */
export function evaluateCandidateClauseValidity(
  candidate: CandidateOpeningK2
): ClauseValidityResult {
  const slots = candidate.slots;
  const m = deriveLeadingActiveRun(slots);

  const clauses: ClauseVerdicts = {
    C1: evaluateC1(slots, m),
    C2: evaluateC2(slots, m, candidate.t),
    C3: evaluateC3(slots, m),
    C4: evaluateC4(slots, m, candidate.t),
    C5: evaluateC5(candidate.g0, slots, m),
    C6: evaluateC6(candidate.dom),
  };

  const failedClauses: readonly ClauseId[] = CLAUSE_ORDER.filter(
    (clause) => !clauses[clause]
  );

  return { clauses, m, failedClauses };
}
