// PSR-1 Lite V1 — Batch 3 CHECKPOINT 7: the observable terminal value and the
// output-slot classification.
//
// NON-PRODUCTION. See ./README.md. This module makes exactly two frozen B03
// responsibilities executable and NOTHING ELSE:
//
//   B03 execution plan §4.1 ROW 3  the observable terminal value
//                                  v = g0 + Σ_{j≤m} δ_j, wide-checked (EC-01)
//   B03 execution plan §4.1 ROW 9  output-slot classification (normative and
//                                  diagnostic), `n_out_pos` and the insertion
//                                  count (EC-12/13/14; NEM §9.1)
//
// No frozen artifact names a "checkpoint 7"; the label is this repository's
// working sequence position, and rows 3 and 9 are the responsibilities
// discharged. With them every §4.1 responsibility has a real executable owner —
// see ./README.md for the ledger, and for the exact and narrow meaning of that.
//
// WHAT THESE DOORS ARE
//   One VALUE door and four CLASSIFIER/COUNT doors over canonical schedules.
//   `terminalValue` returns the OBSERVABLE value `v`; `classifyOutput`,
//   `diagnoseOutput`, `nOutPos` and `insertionCount` all obtain `v` by CALLING
//   it. There is exactly ONE terminal-value kernel in this module and row 9 is
//   its caller: no door re-derives `m`, re-sums a schedule or compares the
//   terminal bound a second time.
//
// `m` IS DERIVED INTERNALLY AND IS NEVER PUBLIC
//   NEM §4.1: "m is DERIVED, not stored ... No implementation may accept m as an
//   input." `terminalValue` therefore takes exactly ONE argument and no `m`
//   parameter exists. It also returns no `m` field: its success arm carries `v`
//   ALONE. Internal derivation and public observability are different things —
//   the OBSERVABLE derived `m` is §4.1 row 4, and row 4 is checkpoint 2's.
//
// THE SUMMATION INDEX SET IS THE LEADING ACTIVE PREFIX
//   `j ≤ m`, the leading run of δ_j > 0 — never `j ≤ K`, and never a maturity
//   predicate. This is NOT checkpoint 1's STEP-1 mature fold: that sum ranges
//   over τ ≤ t, this one over the active prefix, which C2/C4 place at τ > t. The
//   index sets are disjoint, and the slot context `t` is not even an input here,
//   so no maturity test is expressible by this door.
//
// THE WIDE CHECK
//   bigint addition is exact and unbounded, so there is no machine wrap to
//   detect and the frozen wide check IS the comparison of the exact total
//   against V_MAX — checkpoint 1's and checkpoint 2's own reasoning, reused
//   unchanged. On a canonical schedule every δ_j for j ≤ m is strictly positive,
//   so the partial sums are strictly increasing and testing the final total once
//   is exactly a per-step test. No modular reduction and no wrapping arithmetic
//   occurs anywhere in this file.
//
//   NO `0 ≤ g₀` CONJUNCT IS ADDED. EC-01 makes `g₀ ≤ V_MAX` and `Σδ ≤ V_MAX − g₀`
//   CONSEQUENCES, never independent literals; `0 ≤ g₀` is C5's conjunct and C5 is
//   checkpoint 2's.
//
// THE NORMATIVE CLASSIFICATION PREDICATE IS `v_o > 0`, AND IT IS THE ONLY ONE
//   zero-face §21.3 STEP C: "There is no second predicate, no tie-break, no
//   current-face test, no maturity test, and no presence bit." In particular
//   EC-13 makes the rule "g0 == 0 ⇒ non-insert" NON-CONFORMANT: a FUTURE-ONLY
//   positive output is `SEMANTIC_LIVE_OUTPUT`, economically real, and receives
//   one normal insertion. `g0` is read by the DIAGNOSTIC layer alone.
//
// THE DIAGNOSTIC LAYER IS REQUIRED, AND IS STRUCTURALLY INERT
//   A09 §6.1.1 keeps two levels. LEVEL 1 — `classifyOutput` — is the only level
//   any rule may key on, and it alone determines `n_out_pos` and the insertion
//   count. LEVEL 2 — `diagnoseOutput` — reports LIVE_IMMEDIATE /
//   LIVE_FUTURE_ONLY / ALL_ZERO_INACTIVE and MUST NOT be an input to
//   `classifyOutput`, to `nOutPos`, to `insertionCount`, to any C-clause, to
//   padding placement or to any insertion decision. The dependency direction in
//   this file is one-way and mechanical: terminalValue → classifyOutput →
//   nOutPos → insertionCount, and `diagnoseOutput` is called by nothing.
//
// `insertionCount` IS A PURE DERIVED COUNT AND INSERTS NOTHING
//   A09 §6.2: it is "=== nOutPos(outputs), IDENTICALLY". It DELEGATES and
//   returns that result unchanged rather than re-classifying, so its refusal
//   behaviour is identical by construction rather than by coincidence. It counts
//   how many commitments a valid transition WOULD insert. It inserts nothing,
//   writes nothing, and touches no tree, no account and no state: physical
//   commitment-tree mutation, account mutation and the canonical writer are
//   B06/B11/B12 and remain wholly outside B03.
//
// REFUSAL IS DATA, AND NO NEW REFUSAL IDENTITY IS INTRODUCED
//   Exactly two refusal identities occur here and both are already in the frozen
//   register: `TERMINAL_VALUE_WRAP` (row 3) and `OUT_PREFIX_VIOLATION` (row 9).
//   `TERMINAL_VALUE_OK` and `OUT_POS_OK` are ARM LABELS, not refusal identities,
//   and carry no numeral — checkpoint 6's `OWN_ATOM_ADMITTED` precedent. Where a
//   classifier's dependency refuses, that refusal is SURFACED verbatim rather
//   than renamed: a wrapping schedule is not a classification failure, it is
//   row 3's already-registered refusal passed through. No exception is thrown,
//   no `null` or `undefined` is returned, no numeric sentinel is invented, and
//   no refusal arm carries a partial `v` or a partial count.
//
//   `TERMINAL_VALUE_WRAP` is NOT checkpoint 2's namespaced `C5_TERMINAL_VALUE_WRAP`
//   and NOT checkpoint 1's `N_T_STEP1_WRAP`. `OUT_PREFIX_VIOLATION` is on the
//   TRANSITION axis and is a different object from `C3_ACTIVE_SLOT_AFTER_PADDED_SLOT`,
//   the schedule-padding suffix rule inside one 𝒢 — NEM §4.2: "THE TWO PADDING
//   CONCEPTS ARE DIFFERENT OBJECTS AT DIFFERENT LAYERS. THEY MUST NEVER BE MIXED,
//   SHARED, OR IMPLEMENTED BY ONE CONSTANT."
//
// CANONICALITY IS A PRECONDITION, NOT A REFUSAL OF THESE DOORS
//   The admitted domain is the CANONICAL schedule: slots 1..m carry δ > 0 and the
//   suffix is the literal (0,0). These doors do not re-run N_t, do not validate
//   prior-stage canonicality and do not repair anything. A negative δ, a negative
//   g0, an unsorted pair or a non-(0,0) suffix is API misuse and is deliberately
//   given NO semantic refusal identifier: `0 ≤ g₀` is C5's, slot canonicality is
//   checkpoint 1's STEP 7 and C1/C3's, and `τ > t` is C2/C4's. Inventing
//   `TERMINAL_VALUE_NEGATIVE` or `SCHEDULE_NON_CANONICAL` would move another
//   checkpoint's responsibility into this one. Over the admitted domain every
//   door here is TOTAL, pure, deterministic and stateless, mutates no input, and
//   returns a freshly constructed inert record.
//
// THE CARRIER IS PLAIN DATA
//   RV-02: `COMMIT_ORIGIN_REQUIREMENT = DATA_PREDICATES_ONLY`. The schedule and
//   the ordered output pair carry no brand, no `kind` field, no Symbol, no
//   WeakSet/WeakMap, no capability token and no valid-transition constructor.
//   Holding one establishes NOTHING about a valid transition, provenance,
//   conservation, proof verification or tree insertion.
//
// WHAT IS DELIBERATELY ABSENT — later batches, not oversight
//   Field construction and verification for the transition binding, physical
//   commitment-tree mutation and membership, the canonical writer, the proof
//   system, circuit, gadget and VK, global nullifier keyspace state, single-use
//   enforcement and marker publication, the P2 strict-ascending comparator,
//   conservation T-B′, domain preservation T-C, delivery, TID/OP-10, and STAGE 0
//   provenance — "verify the commitment opening" is NOT PERFORMED BY B03. No
//   aggregate "the transition is valid" boolean is returned by any door here.

import { PSR1_V1_K, PSR1_V1_V_MAX } from "./successor_normalization";

/**
 * N_OUT = 2 — the frozen ordered output width (A09 §5.2 numerals; EC-30 OP-12).
 *
 * An inert authority numeral, not a door. It is this repository's first
 * declaration site for it, and it is deliberately NOT the schedule width `K`:
 * NEM §4.2 keeps the two apart, and they coincide numerically by accident of
 * value rather than by any shared rule.
 */
export const PSR1_V1_N_OUT = 2;

/**
 * One canonical schedule slot. A padding slot is the literal pair (0, 0).
 *
 * Structurally compatible with checkpoint 1's `CanonicalKnotSlot`, so a
 * checkpoint 1 result needs no cast.
 */
export interface CanonicalScheduleSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The subject of rows 3 and 9: a NORMALIZED canonical opening — the base value
 * and the ordered K = 2 slot pair.
 *
 * Purpose-named here rather than borrowed from checkpoint 1 on checkpoint 2's
 * accepted precedent: checkpoint 1's carrier is tagged `outcome:
 * "SUCCESS_CANONICAL_K2"` and names its base `g0Prime`, which are that door's
 * RESULT shape, not this door's INPUT shape. The two stay structurally
 * compatible. There is deliberately no `t` field: no door here applies a
 * maturity predicate, and no `dom` field: no door here decides membership.
 */
export interface CanonicalSchedule {
  readonly g0: bigint;
  readonly slots: readonly [CanonicalScheduleSlot, CanonicalScheduleSlot];
}

/**
 * Row 3's two-arm result.
 *
 * The success arm carries `v` ALONE. There is no `m` field, no boolean verdict,
 * no echo of the schedule and no provenance: a bare boolean is C5's shape, not
 * row 3's, and returning one would re-create the very gap this row closes. The
 * refusal arm carries no `v`, so an out-of-range value cannot escape.
 *
 * NO STABLE PRODUCTION RESULT ABI IS DEFINED OR IMPLIED.
 */
export type TerminalValueResult =
  | { readonly outcome: "TERMINAL_VALUE_OK"; readonly v: bigint }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * LEVEL 1, NORMATIVE — the only level any rule may key on.
 *
 * `TERMINAL_VALUE_WRAP` appears because row 3's refusal is SURFACED, not because
 * classification has a refusal of its own; A09 §6.2 registers none for it.
 */
export type OutputClassResult =
  | { readonly outcome: "SEMANTIC_LIVE_OUTPUT" }
  | { readonly outcome: "ALL_ZERO_INACTIVE_FACE" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * LEVEL 2, DIAGNOSTIC — required to EXIST, forbidden to FEED anything.
 *
 * `LIVE_IMMEDIATE` and `LIVE_FUTURE_ONLY` are two readings of ONE normative
 * class. The subclass changes nothing about liveness, and nothing in this module
 * consumes this type.
 */
export type OutputDiagnosisResult =
  | { readonly outcome: "LIVE_IMMEDIATE" }
  | { readonly outcome: "LIVE_FUTURE_ONLY" }
  | { readonly outcome: "ALL_ZERO_INACTIVE" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * The `nOutPos` / `insertionCount` result.
 *
 * `n_out_pos ∈ [0, N_OUT]` (NEM §9.1), so `0` is an ACCEPTED count and never a
 * refusal — A09's vector V08b pins that explicitly. No count accompanies either
 * refusal arm.
 */
export type OutPosResult =
  | { readonly outcome: "OUT_POS_OK"; readonly nOutPos: 0 | 1 | 2 }
  | { readonly outcome: "OUT_PREFIX_VIOLATION" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * `m` := the length of the LEADING RUN of slots whose delta is positive.
 *
 * NEM §4.1/§6.4. MODULE-PRIVATE, and never a parameter of any door: exporting it
 * would publish an observable derived `m`, which is row 4 and belongs to
 * checkpoint 2. The run stops at the first non-positive delta; on the admitted
 * canonical domain the suffix is the literal (0, 0), so the run is exactly the
 * active prefix and the padded suffix is never reached by the sum.
 */
function deriveLeadingActiveRun(
  slots: readonly CanonicalScheduleSlot[]
): number {
  let m = 0;
  while (m < PSR1_V1_K && slots[m].delta > 0n) m += 1;
  return m;
}

/**
 * ROW 3 — THE OBSERVABLE TERMINAL VALUE. The single terminal-value kernel.
 *
 * Takes exactly ONE argument: the canonical schedule. `m` is derived from the
 * leading active prefix inside this function and is never supplied and never
 * returned. The value is accumulated exactly in bigint over `j ≤ m` and the
 * exact total is compared against the frozen bound; a total above it is
 * `TERMINAL_VALUE_WRAP` as inert data, with no partial `v` and no reduction.
 *
 * The schedule and its slots are read and never mutated, and the result is
 * freshly constructed on every call.
 */
export function terminalValue(
  schedule: CanonicalSchedule
): TerminalValueResult {
  const slots = schedule.slots;
  const m = deriveLeadingActiveRun(slots);

  let v = schedule.g0;
  for (let j = 0; j < m; j += 1) v += slots[j].delta;

  if (v > PSR1_V1_V_MAX) return { outcome: "TERMINAL_VALUE_WRAP" };
  return { outcome: "TERMINAL_VALUE_OK", v };
}

/**
 * ROW 9, LEVEL 1 — THE NORMATIVE OUTPUT-SLOT CLASS.
 *
 * Obtains `v_o` by CALLING `terminalValue`, then applies EXACTLY ONE predicate,
 * `v_o > 0`. Nothing else participates: not `g0` alone, not `m` alone, not
 * current-face presence, accessibility, maturity, future-knot presence alone, a
 * presence bit, COMMIT eligibility, proof status, provenance or tree state.
 *
 * `g0 == 0` does NOT imply inactive. EC-12's biconditional fixes the zero set
 * exactly — `v_o = 0` iff `g0 = 0` AND `m = 0` — so the all-zero inactive face is
 * reached by one schedule shape and every other canonical schedule is live.
 */
export function classifyOutput(schedule: CanonicalSchedule): OutputClassResult {
  const terminal = terminalValue(schedule);
  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };
  return { outcome: "ALL_ZERO_INACTIVE_FACE" };
}

/**
 * ROW 9, LEVEL 2 — THE DIAGNOSTIC OUTPUT-SLOT SUBCLASS. NON-NORMATIVE.
 *
 * Obtains `v_o` by CALLING `terminalValue` — it does not re-sum — and then reads
 * `g0` to split the live case. That `g0` read is legitimate HERE and only here:
 * this level feeds no decision. Nothing in this module calls this function, and
 * A09 §6.1.1 forbids its result from reaching `classifyOutput`, `nOutPos`,
 * `insertionCount`, any C-clause, padding placement or any insertion decision.
 *
 * It introduces no refusal of its own; row 3's refusal is surfaced unchanged.
 */
export function diagnoseOutput(
  schedule: CanonicalSchedule
): OutputDiagnosisResult {
  const terminal = terminalValue(schedule);
  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  if (terminal.v === 0n) return { outcome: "ALL_ZERO_INACTIVE" };
  if (schedule.g0 > 0n) return { outcome: "LIVE_IMMEDIATE" };
  return { outcome: "LIVE_FUTURE_ONLY" };
}

/**
 * ROW 9 — `n_out_pos`, THE COUNT OF LIVE OUTPUT SLOTS.
 *
 * Classifies each of the N_OUT = 2 ordered slots through `classifyOutput`, in
 * order. It never inspects `g0` or a slot array to decide a class, never re-sums
 * a schedule and never compares the terminal bound itself.
 *
 * P4-DOM §5.4 makes the live outputs the canonical PREFIX
 * `POS_OUT = { o : 1 ≤ o ≤ n_out_pos }`, so a live slot after an inactive one is
 * `OUT_PREFIX_VIOLATION`. A slot whose terminal value refuses has no class at
 * all, so that dependency refusal is surfaced immediately and NO PARTIAL COUNT
 * is formed or returned.
 */
export function nOutPos(
  outputs: readonly [CanonicalSchedule, CanonicalSchedule]
): OutPosResult {
  let livePrefixLength = 0;
  let inactiveSeen = false;

  for (let o = 0; o < PSR1_V1_N_OUT; o += 1) {
    const slotClass = classifyOutput(outputs[o]);
    if (slotClass.outcome === "TERMINAL_VALUE_WRAP") {
      return { outcome: "TERMINAL_VALUE_WRAP" };
    }
    if (slotClass.outcome === "ALL_ZERO_INACTIVE_FACE") {
      inactiveSeen = true;
      continue;
    }
    if (inactiveSeen) return { outcome: "OUT_PREFIX_VIOLATION" };
    livePrefixLength += 1;
  }

  // The loop runs exactly N_OUT = 2 times and increments at most once per
  // iteration, so the count lies in {0, 1, 2} by construction. It is returned
  // through that literal range rather than through a cast, so the bound is
  // carried by the type system instead of asserted away.
  if (livePrefixLength === 0) return { outcome: "OUT_POS_OK", nOutPos: 0 };
  if (livePrefixLength === 1) return { outcome: "OUT_POS_OK", nOutPos: 1 };
  return { outcome: "OUT_POS_OK", nOutPos: 2 };
}

/**
 * ROW 9 — THE INSERTION COUNT. A PURE DERIVED COUNT.
 *
 * A09 §6.2: "=== nOutPos(outputs), IDENTICALLY". It DELEGATES and returns that
 * result unchanged. It does not classify the outputs again, does not count
 * again and does not inspect a slot independently, so its refusal behaviour is
 * identical by construction rather than by coincidence.
 *
 * IT PERFORMS NO INSERTION. It inserts no commitment, touches no tree, writes no
 * file, mutates no account and no state, calls no canonical writer and publishes
 * nothing. Physical insertion is later-batch work.
 */
export function insertionCount(
  outputs: readonly [CanonicalSchedule, CanonicalSchedule]
): OutPosResult {
  return nOutPos(outputs);
}
