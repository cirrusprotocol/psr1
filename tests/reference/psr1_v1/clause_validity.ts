// PSR-1 Lite V1 — Batch 3 CHECKPOINT 2: the C1-C6 validity evaluator.
//
// NON-PRODUCTION. See ./README.md. This module evaluates the six frozen clauses
// C1-C6 (NEM §4.1 = Turn-07 §7.1, T-A′) over ONE subject — a CANDIDATE K = 2
// opening — and reports all six verdicts. Nothing else.
//
// WHAT THIS DOOR IS
//   A validity OBSERVER. It takes `g0`, the two candidate `(tau, delta)` knot
//   slots, the slot context `t` and the domain atom `dom`, and returns the six
//   clause verdicts as inert data. It ADMITS objects that violate the clauses —
//   RV-02 A-11: "B03's evaluator must be able to evaluate C1-C6 and reject —
//   therefore it must be able to HOLD openings that violate them."
//
//   The subject's authorized name is CANDIDATE, not "verified opening" — RV-02
//   §6: "It is a candidate K = 2 opening under evaluation — the very thing C1-C6
//   exist to reject." No provenance is asserted and no brand, Symbol, WeakSet,
//   registry or capability token is used; DATA_PREDICATES_ONLY stands.
//
// WHAT THIS DOOR IS NOT
//   It performs NO normalization: it does not sort, coalesce, drop zeros, move
//   slots, adjust timestamps or repair an invalid candidate, and it never calls
//   `constructSuccessorSchedule`. Importing that door would make validity depend
//   on normalization and would make checkpoint 1 perform C1-C6 in effect;
//   checkpoint 2 therefore adds NO second normalization door and makes ZERO
//   edits to checkpoint 1. Exactly TWO inert numerals are imported from it —
//   `PSR1_V1_V_MAX` and `PSR1_V1_K` — because one frozen constant needs one
//   declaration site in the reference tree or two copies of V_MAX can drift.
//   Neither is a door and neither is re-exported.
//
//   It computes NO commitment and decides NO COMMIT eligibility. There is
//   deliberately no aggregate `valid` boolean (see the result model below).
//
// WHAT IS DELIBERATELY ABSENT — later checkpoints, not oversight
//   H_FOLD, Gscript commitment, leaf commitment, COMMIT, commitment eligibility,
//   NF / EC-21, nullifier flow, consumed-opening integration, F-08 / F-10
//   closure, n_out_pos, zero-face classes and insertion, tree insertion,
//   membership, proof/witness, circuit, programs/, validator, devnet, fixtures,
//   emitter, scanner, atom validity for A5-A8, the canonical Fr / u64 encoding
//   gate, B20 windows (w_lo / w_hi), T-B′, T-C, ORD / SETTLE-ISOLATION and BIND.
//   No parent B03 blocker is closed here.
//
// TOTALITY, AND ITS EXACT SCOPE
//   The admitted semantic domain is: `g0`, `tau`, `delta`, `t` and `dom` are
//   NON-NEGATIVE bigints and `slots` is a two-element tuple. Over that domain the
//   door is TOTAL, pure and deterministic, and semantic invalidity is DATA —
//   never an exception, never null, never a sentinel number. `tau` is NOT
//   upper-bounded by the type: C2's "tau > T_SCHED_MAX" rejection must be
//   reachable, and the canonical Fr / u64 encoding gate is a SEPARATE gate that
//   is out of scope here. Malformed JavaScript or API misuse — a negative value,
//   a non-bigint, a non-array — is OUT-OF-DOMAIN: the totality claim does not
//   apply to it and NO SEMANTIC REFUSAL IDENTIFIER IS ASSIGNED, exactly as
//   checkpoint 1 rules. There are no runtime domain guards and none is added:
//   such a call may well return bits, and any bits it returns are OUTSIDE THE
//   SEMANTIC CONTRACT and carry no clause meaning.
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
// NEM §4.1 is equally explicit about HOW they are evaluated: "the six are
// independently checkable and independently rejectable … An implementation MUST
// NOT fuse two clauses into one test, MUST NOT short-circuit in a way that makes
// one clause's rejection unreachable, and MUST report which clause rejected."
// All six are therefore ALWAYS computed here; no clause gates another.
//
// `m` IS DERIVED, NEVER SUPPLIED — NEM §4.1, §6.4: "m is the number of leading
// slots with δ_j > 0." One derivation feeds all six clauses, and nothing is
// normalized on the strength of it.
//
// TWO CONJUNCTS ARE STRUCTURALLY UNREACHABLE AND ARE STILL EVALUATED. C5's
// `0 ≤ g₀` cannot fail on the admitted non-negative domain, and C1's
// prefix-positivity disjunct cannot fail under the leading-run derivation of
// `m`. Both are computed anyway, on checkpoint 1's precedent for the vacuous
// STEP 4: a frozen element "stays in the mandatory sequence because the frozen
// order does not permit deleting a step."

import { PSR1_V1_K, PSR1_V1_V_MAX } from "./successor_normalization";

/**
 * T_SCHED_MAX = 2^64 - 1 (EC-03/04, OP-02 CLOSED). An inert authority numeral,
 * not a door. C2's upper bound on active timestamps is its only use.
 */
export const PSR1_V1_T_SCHED_MAX = 18446744073709551615n;

/**
 * D_V1 = { 1 } (EC-05/06, OP-03 CLOSED) — DOMAIN_ID 1 = NATIVE_SOL_LAMPORT_V1,
 * measurement unit lamport. Cardinality 1, no reserved slots, no future
 * headroom. C6 is EXACT FINITE-SET MEMBERSHIP in this literal set: not a range
 * check and not an enumeration-width test. The registry cannot widen it, and
 * `TAG_PSR1_V1_DOM_ID = 12` names the namespace without being a member of it.
 *
 * FROZEN AT RUNTIME, not merely `readonly` in the type system. `as const` alone
 * supplies a TypeScript type and leaves the array writable, so an external
 * consumer could assign into it and change what C6 accepts on every later call —
 * the frozen authority set, and the door's purity and determinism with it, would
 * be a caller's to edit. `Object.freeze` is the minimum runtime-immutable form
 * consistent with this surface; no registry and no Set abstraction is added.
 */
export const PSR1_V1_D_V1 = Object.freeze([1n] as const);

/**
 * One candidate knot slot.
 *
 * Deliberately NOT `CanonicalKnotSlot` from checkpoint 1: a candidate slot may
 * be NON-canonical — that is exactly what C1 and C3 exist to reject — so
 * borrowing a type whose name says "Canonical" would assert a qualifier the
 * object has not earned. The two stay structurally compatible, so a checkpoint 1
 * result needs no cast.
 */
export interface CandidateKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The subject: a candidate K = 2 opening face under evaluation.
 *
 * Where checkpoint 1 feeds checkpoint 2, its `SUCCESS_CANONICAL_K2` result
 * supplies `g0 := g0Prime` and the two slots. `t` and `dom` are supplied
 * independently: checkpoint 1 reads `t` but does not carry it in its result, and
 * normalization deliberately never reads `dom` at all. EC-27 binds `t := w_hi`
 * for emitted outputs — that is the CALLER's obligation, and no window machinery
 * is imported here.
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
 * convenience view and never the only way to learn which clause failed.
 *
 * NO AGGREGATE BOOLEAN IS RETURNED. That is deliberate: an `isValid` field would
 * be read as the COMMIT-eligibility signal this checkpoint must not provide.
 * "All six true" is the caller's own conjunction and carries no commitment,
 * insertion or promotion meaning.
 *
 * NO STABLE PRODUCTION RESULT ABI IS DEFINED OR IMPLIED.
 */
export interface ClauseValidityResult {
  readonly clauses: ClauseVerdicts;
  readonly m: number;
  readonly failedClauses: readonly ClauseId[];
}

/** The frozen reporting order. Module-private: it is not a semantic door. */
const CLAUSE_ORDER: readonly ClauseId[] = ["C1", "C2", "C3", "C4", "C5", "C6"];

/**
 * `m` := the length of the LEADING RUN of slots whose delta is positive.
 *
 * NEM §4.1/§6.4. Never a parameter, never re-derived per clause, and never a
 * reason to rewrite a slot: the run stops at the first non-positive delta even
 * when a later slot is active, and C3 is what reports that shape.
 */
function deriveLeadingActiveRun(slots: readonly CandidateKnotSlot[]): number {
  let m = 0;
  while (m < PSR1_V1_K && slots[m].delta > 0n) m += 1;
  return m;
}

/**
 * C1 — `δ_j > 0 for 1 ≤ j ≤ m`, plus NEM §13's zero-timestamp rule.
 *
 * NEM §13: "REJECT if any slot in 1..m has δ = 0, or if a δ > 0 appears at a
 * slot with τ = 0." The second conjunct is the load-bearing half — corrected NEM
 * §6.2: "(0, δ) with δ > 0 … non-canonical and MUST be rejected by C1/C3."
 *
 * The first conjunct is structurally unreachable under the leading-run
 * derivation of `m` and is evaluated regardless (see the module header). Reads
 * A2/A4 for δ and A1/A3 for the τ = 0 disjunct; no V_MAX and no per-atom cap,
 * which corrected NEM §6.2 forbids.
 */
function evaluateC1(slots: readonly CandidateKnotSlot[], m: number): boolean {
  let activePrefixPositive = true;
  for (let j = 0; j < m; j += 1) {
    if (!(slots[j].delta > 0n)) activePrefixPositive = false;
  }
  let noPositiveDeltaAtZeroTau = true;
  for (let j = 0; j < PSR1_V1_K; j += 1) {
    if (slots[j].delta > 0n && slots[j].tau === 0n)
      noPositiveDeltaAtZeroTau = false;
  }
  return activePrefixPositive && noPositiveDeltaAtZeroTau;
}

/**
 * C2 — `t < τ₁ < … < τ_m ≤ T_SCHED_MAX`.
 *
 * NEM §13: "REJECT if τ_1 ≤ t, if τ_1 ≥ τ_2 while both active, or if any active
 * τ > T_SCHED_MAX." The chain is walked once from `t`, so the lower bound and
 * the strict ascent are the same frozen relation applied at successive
 * positions. It bounds ACTIVE KNOTS ONLY — a padded slot is the literal (0,0)
 * by C3 and is never compared (EC-03) — and is VACUOUSLY TRUE at m = 0.
 */
function evaluateC2(
  slots: readonly CandidateKnotSlot[],
  m: number,
  t: bigint
): boolean {
  let strictlyAscendingFromT = true;
  let previous = t;
  for (let j = 0; j < m; j += 1) {
    if (!(slots[j].tau > previous)) strictlyAscendingFromT = false;
    previous = slots[j].tau;
  }
  let withinScheduleMax = true;
  for (let j = 0; j < m; j += 1) {
    if (slots[j].tau > PSR1_V1_T_SCHED_MAX) withinScheduleMax = false;
  }
  return strictlyAscendingFromT && withinScheduleMax;
}

/**
 * C3 — `(τ_j, δ_j) = (0,0) for m < j ≤ K`.
 *
 * NEM §13: "REJECT if any suffix slot is not exactly (0,0), or if an active slot
 * follows a padded slot"; NEM §6.4: "Active-in-suffix or padding-in-prefix …
 * REJECT." The padding pair is a frozen LITERAL and consumes no allocated
 * numeral. Both conjuncts are computed separately; under the leading-run
 * derivation of `m` the second cannot fail while the first holds, and it is kept
 * because the frozen text names it.
 */
function evaluateC3(slots: readonly CandidateKnotSlot[], m: number): boolean {
  let suffixIsLiteralPadding = true;
  let noActiveSlotInSuffix = true;
  for (let j = m; j < PSR1_V1_K; j += 1) {
    if (slots[j].tau !== 0n || slots[j].delta !== 0n)
      suffixIsLiteralPadding = false;
    if (slots[j].delta > 0n) noActiveSlotInSuffix = false;
  }
  return suffixIsLiteralPadding && noActiveSlotInSuffix;
}

/**
 * C4 — NO UNFOLDED MATURE KNOT: no active knot satisfies `τ ≤ t`.
 *
 * `G_out(t)` is DERIVED rather than supplied, and is deliberately NOT introduced
 * as a new input: the evaluator uses NEM §13's active-knot rejection — "REJECT
 * if any active knot has τ ≤ t in an emitted output" — as the exact clause-local
 * executable form, including on intentionally invalid candidates, where it
 * avoids importing another clause's failure. The T-B′ tie to inputs is expressly
 * outside C4 and outside this checkpoint. Vacuously true at m = 0.
 */
function evaluateC4(
  slots: readonly CandidateKnotSlot[],
  m: number,
  t: bigint
): boolean {
  let noMatureActiveKnot = true;
  for (let j = 0; j < m; j += 1) {
    if (slots[j].tau <= t) noMatureActiveKnot = false;
  }
  return noMatureActiveKnot;
}

/**
 * C5 — `0 ≤ g₀` and `v = g₀ + Σ_{j≤m} δ_j ≤ V_MAX`, checked, no wrap.
 *
 * THE SUMMATION INDEX SET IS `j ≤ m`, NOT `j ≤ K`. On a canonical subject the
 * two coincide because the suffix is (0,0); on a non-canonical subject they
 * differ, and following the frozen index set is what keeps C5 independent of C3.
 *
 * bigint addition is exact and unbounded, so the sum cannot silently wrap and
 * the frozen wide check IS the comparison of the exact total against V_MAX —
 * checkpoint 1's own reasoning, reused unchanged.
 *
 * This is the TERMINAL FACE, and it is NOT checkpoint 1's STEP-1 mature fold:
 * that sum ranges over `τ ≤ t`, this one over the active prefix, which C2/C4
 * place at `τ > t`. The index sets are disjoint, so STEP-1 PASS does not imply
 * C5 PASS. No per-atom V_MAX rule is added — corrected NEM §6.2 / EC-01 forbid
 * one, and `g₀ ≤ V_MAX` and `Σδ ≤ V_MAX − g₀` are consequences, never
 * independent literals.
 */
function evaluateC5(
  g0: bigint,
  slots: readonly CandidateKnotSlot[],
  m: number
): boolean {
  const baseIsNonNegative = g0 >= 0n;
  let v = g0;
  for (let j = 0; j < m; j += 1) v += slots[j].delta;
  return baseIsNonNegative && v <= PSR1_V1_V_MAX;
}

/**
 * C6 — `dom ∈ D_V1 = { 1 }`.
 *
 * Exact finite-set membership over the frozen singleton, walked as a set rather
 * than written as a range or a width test. Reads atom A6 and nothing else;
 * `C6(0)` is FALSE unconditionally. The canonical domain-id ENCODING validity
 * gate remains SEPARATE and is not merged into C6 (EC-05).
 */
function evaluateC6(dom: bigint): boolean {
  let isMember = false;
  for (const member of PSR1_V1_D_V1) {
    if (dom === member) isMember = true;
  }
  return isMember;
}

/**
 * THE VALIDITY DOOR — the one public semantic entry of checkpoint 2.
 *
 * Derives `m` once, evaluates all six frozen clauses over the candidate as
 * given, and returns the six verdicts, the derived `m` and the ordered
 * `failedClauses` view as freshly constructed inert data.
 *
 * It OBSERVES validity; it does not make invalid data valid. The candidate and
 * its slots are read and never mutated: nothing is sorted, coalesced, dropped,
 * moved, re-timestamped or repaired, and no clause result is normalized away.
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

  const failedClauses: ClauseId[] = [];
  for (const clause of CLAUSE_ORDER) {
    if (!clauses[clause]) failedClauses.push(clause);
  }

  return { clauses, m, failedClauses };
}
