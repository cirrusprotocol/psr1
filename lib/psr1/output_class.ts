/**
 * PSR-1 Lite V1 — B04-CP5
 * `lib/psr1/output_class.ts` — the observable terminal value, the output
 * classes, `n_out_pos` and the derived count.
 *
 * THIS MODULE OWNS EXACTLY TWO FROZEN ROWS AND NOTHING ELSE.
 *
 *   ROW 3  THE OBSERVABLE TERMINAL VALUE
 *          v = g0 + Σ_{j ≤ m} δ_j, WIDE-CHECKED against V_MAX.
 *          Authority: EC-01.
 *   ROW 9  OUTPUT-SLOT CLASSIFICATION (normative and diagnostic), `n_out_pos`,
 *          and the derived count.
 *          Authority: EC-12, EC-13, EC-14; NEM §9.1; zero-face §21.3 STEP C/D;
 *          P4-DOM §5.4 SET DEFINITIONS; A09 §6.1.1, §6.2.
 *
 * THE SUMMATION INDEX SET IS THE LEADING ACTIVE RUN, NOT THE SLOT WIDTH.
 * NEM §4.1 fixes `m` as the number of leading slots with `δ_j > 0`, and at
 * K = 2 the quantifier range instantiates as `1 ≤ j ≤ m`. In array
 * coordinates that is `{ i : 0 ≤ i < m }`. It is NOT `{ i : 0 ≤ i < K }`, NOT
 * `slots.length`, NOT `PSR1_V1_N_OUT` (which counts OUTPUT slots, not SCHEDULE
 * slots), NOT the set of ALL positive slots, and NOT any set filtered by `τ`.
 * On the admitted canonical domain the padded suffix is the literal (0, 0), so
 * every one of those wrong sets yields the SAME `v` on every reachable input.
 * Value agreement is therefore not evidence of conformance here, and the
 * distinction is enforced structurally rather than by comparing numbers.
 *
 * A CP5 RESULT IS A DATA PREDICATE OVER A CANONICAL OPENING. It establishes the
 * terminal value, the normative class, the diagnostic subclass and the count.
 * It establishes NOTHING about transition validity (C1…C6 are CP3's), about
 * eligibility to be committed, about provenance or opening validity (STAGE 0 is
 * not performed), about conservation, domain preservation, ORD or settle
 * isolation, about proof verification or BIND, or about whether any insertion
 * has occurred, may occur, or is authorised. EC-13 says in terms that terminal
 * positivity "does NOT replace the remaining output-validity gates".
 *
 * CANONICALITY IS A PRECONDITION, NOT A REFUSAL OF THESE DOORS. The admitted
 * domain is the canonical schedule: slots 1..m carry δ > 0 and the suffix is the
 * literal (0, 0). A negative δ, a negative g0, an unsorted pair or a non-(0,0)
 * suffix is API misuse and is deliberately given no semantic refusal identifier:
 * `0 ≤ g0` is C5's, slot canonicality is CP2 STEP 7 and C1/C3's, and `τ > t` is
 * C2/C4's. Over the admitted domain every door is total, pure, deterministic and
 * stateless.
 *
 * NO NEW REFUSAL IDENTITY IS INTRODUCED. Exactly two occur, both already in the
 * frozen register: `TERMINAL_VALUE_WRAP` (row 3, EC-01) and
 * `OUT_PREFIX_VIOLATION` (row 9, NEM §9.1 / P4-DOM §5.4 / EC-13 / EC-14).
 * `TERMINAL_VALUE_OK` and `OUT_POS_OK` are ARM LABELS carrying no numeral.
 * Refusal is DATA: no door throws, returns null/undefined, invents a numeric
 * sentinel, or carries a partial `v` or a partial count on a refusal arm.
 *
 * NO STABLE PRODUCTION RESULT ABI IS DEFINED OR IMPLIED.
 */

import { PSR1_V1_V_MAX, PSR1_V1_N_OUT } from "./constants";

/**
 * One canonical schedule slot. A padding slot is the literal pair (0, 0).
 *
 * Structurally compatible with CP2's and CP3's slot carriers by shape rather
 * than by name, which is what a differential comparison needs.
 */
export interface OutputKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The subject of rows 3 and 9: a NORMALIZED canonical opening — the base value
 * and the ordered K = 2 slot pair.
 *
 * THE EXACTLY-TWO WIDTH IS THE FROZEN K = 2 SLOT RULE and it is carried by this
 * TUPLE TYPE, exactly as CP2 and CP3 already carry it. `K` is not imported
 * because it is not a constant export, and CP5 must not add one: that would
 * edit CP1's closed surface.
 *
 * There is deliberately NO `t` field, so no maturity predicate is expressible in
 * this module, and NO `dom` field, because no door here decides membership.
 * Carrying no provenance, prior-constructor identity or stage brand is
 * deliberate: `COMMIT_ORIGIN_REQUIREMENT` is `DATA_PREDICATES_ONLY`.
 */
export interface OutputOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [OutputKnotSlot, OutputKnotSlot];
}

/**
 * ROW 3's two-arm result.
 *
 * The success arm carries `v` ALONE: no `m`, no boolean verdict, no echo of the
 * input. A bare boolean is C5's shape, not row 3's. The refusal arm carries no
 * `v`, so an out-of-range total cannot escape as a value.
 */
export type TerminalValueResult =
  | { readonly outcome: "TERMINAL_VALUE_OK"; readonly v: bigint }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * ROW 9 LEVEL 1, NORMATIVE — the only level any rule may key on.
 *
 * `TERMINAL_VALUE_WRAP` appears because row 3's refusal is SURFACED, not because
 * classification owns a refusal of its own; A09 §6.2 registers none for it.
 */
export type OutputClassResult =
  | { readonly outcome: "SEMANTIC_LIVE_OUTPUT" }
  | { readonly outcome: "ALL_ZERO_INACTIVE_FACE" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * ROW 9 LEVEL 2, DIAGNOSTIC — required to EXIST, forbidden to FEED anything.
 *
 * `LIVE_IMMEDIATE` and `LIVE_FUTURE_ONLY` are two readings of ONE normative
 * class. The subclass changes nothing about liveness, and nothing in this module
 * consumes this type. Being called by nothing is its SPECIFICATION, not a defect.
 */
export type OutputDiagnosisResult =
  | { readonly outcome: "LIVE_IMMEDIATE" }
  | { readonly outcome: "LIVE_FUTURE_ONLY" }
  | { readonly outcome: "ALL_ZERO_INACTIVE" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * ROW 9 — the count. `n_out_pos ∈ [0, N_OUT]` (NEM §9.1), so `0` is an ACCEPTED
 * count and never a refusal; A09's vector V08b pins that explicitly. No count
 * accompanies either refusal arm.
 */
export type OutPosResult =
  | { readonly outcome: "OUT_POS_OK"; readonly nOutPos: 0 | 1 | 2 }
  | { readonly outcome: "OUT_PREFIX_VIOLATION" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };

/**
 * `m` := the length of the LEADING RUN of slots whose `delta` is positive.
 *
 * The run STOPS AT THE FIRST non-positive `delta`; it is not a count of all
 * positive slots, and those two derivations coincide only because the admitted
 * input is canonical. MODULE-PRIVATE and never a parameter of any door:
 * exporting it would publish an observable derived `m`, which is row 4 and
 * CP3's. NEM §4.1: "No implementation may accept `m` as an input."
 */
function deriveLeadingActiveRun(slots: readonly OutputKnotSlot[]): number {
  let run = 0;
  while (run < slots.length && slots[run].delta > 0n) run += 1;
  return run;
}

/**
 * ROW 3 — THE OBSERVABLE TERMINAL VALUE. The single terminal-value kernel.
 *
 * `m` is derived here from the leading active run and is never supplied and
 * never returned. The sum ranges over exactly `{ i : 0 ≤ i < m }`. Accumulation
 * is exact `bigint` arithmetic, which is unbounded, so there is no machine wrap
 * to detect: the frozen "wide check" IS the comparison of the exact total
 * against `V_MAX`, performed ONCE.
 *
 * The bound is INCLUSIVE — `v = V_MAX` is admitted and the first refusal is
 * `V_MAX + 1`. `g0 ≤ V_MAX` and `Σδ ≤ V_MAX − g0` are CONSEQUENCES of EC-01, not
 * independent conjuncts, and neither is added here; nor is `0 ≤ g0`, which is
 * C5's and therefore CP3's.
 *
 * The opening and its slots are read and never mutated, and the result is
 * freshly constructed on every call.
 */
export function terminalValue(opening: OutputOpeningK2): TerminalValueResult {
  const slots = opening.slots;
  const m = deriveLeadingActiveRun(slots);

  let total = opening.g0;
  for (let i = 0; i < m; i += 1) total += slots[i].delta;

  if (total > PSR1_V1_V_MAX) return { outcome: "TERMINAL_VALUE_WRAP" };
  return { outcome: "TERMINAL_VALUE_OK", v: total };
}

/**
 * ROW 9, LEVEL 1 — THE NORMATIVE OUTPUT-SLOT CLASS.
 *
 * Obtains `v_o` by CALLING `terminalValue`, then applies EXACTLY ONE predicate,
 * `v_o > 0`. Zero-face §21.3 STEP C: "There is NO SECOND PREDICATE, NO
 * TIE-BREAK, NO CURRENT-FACE TEST, NO MATURITY TEST, AND NO PRESENCE BIT."
 *
 * `g0` IS NOT READ HERE. EC-13 makes the rule `g0 == 0 ⇒ non-insert`
 * NON-CONFORMANT: a future-only positive output is SEMANTICALLY LIVE and
 * receives one normal insertion. EC-12's biconditional fixes the zero set
 * exactly — `v_o = 0` iff `g0 = 0` AND `m = 0` — so the all-zero inactive face is
 * reached by one schedule shape and every other canonical schedule is live.
 * Writing the predicate as `v > 0n || g0 > 0n` would be extensionally identical
 * on this domain and is still forbidden: it is a SECOND predicate.
 *
 * Returning `SEMANTIC_LIVE_OUTPUT` is NOT a decision that a commitment may be
 * inserted. It is the statement that this opening's terminal value is positive.
 */
export function classifyOutput(opening: OutputOpeningK2): OutputClassResult {
  const terminal = terminalValue(opening);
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
 * `g0` to split the live case. That `g0` read is legitimate HERE and only here,
 * precisely because this level feeds no decision. Nothing in this module calls
 * this function, and A09 §6.1.1 forbids its result from reaching
 * `classifyOutput`, `nOutPos`, the derived count, any C-clause, C_PAD placement
 * or any insertion decision.
 *
 * The guard order below is one of two correct orders. Testing `g0 > 0` first and
 * `v === 0` second is equally conformant: authority fixes the PARTITION, never an
 * evaluation order. What would be wrong is dropping the `v === 0` branch, which
 * would send the all-zero face to `LIVE_FUTURE_ONLY`.
 *
 * It introduces no refusal of its own; row 3's refusal is surfaced unchanged.
 */
export function diagnoseOutput(
  opening: OutputOpeningK2
): OutputDiagnosisResult {
  const terminal = terminalValue(opening);
  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  if (terminal.v === 0n) return { outcome: "ALL_ZERO_INACTIVE" };
  if (opening.g0 > 0n) return { outcome: "LIVE_IMMEDIATE" };
  return { outcome: "LIVE_FUTURE_ONLY" };
}

/**
 * ROW 9 — `n_out_pos`, THE COUNT OF LIVE OUTPUT SLOTS.
 *
 * Classifies each of the `N_OUT = 2` ordered openings through `classifyOutput`,
 * in order. The frozen numeral arrives from CP1 and is LOAD-BEARING as the loop
 * bound rather than decorative.
 *
 * P4-DOM §5.4 makes the live outputs the canonical PREFIX
 * `POS_OUT = { o : 1 ≤ o ≤ n_out_pos }`, so a live slot AFTER an inactive one is
 * `OUT_PREFIX_VIOLATION` — a TRANSITION-layer object, and a DIFFERENT OBJECT from
 * CP3's `C3_ACTIVE_SLOT_AFTER_PADDED_SLOT`, the schedule-padding suffix rule
 * inside one 𝒢. NEM §4.2 forbids mixing, sharing or fusing the two.
 *
 * It never reads `g0`, never re-sums an opening, and NEVER COMPARES THE TERMINAL
 * BOUND ITSELF. EC-01 is explicit that `V_MAX` is "NOT a sum-of-all-leaves
 * bound": two outputs that are each individually admitted may have a combined
 * value far above `V_MAX` and still count 2. A pure count must not decide a
 * validity condition it does not own.
 *
 * An opening whose terminal value refuses has no class at all, so that dependency
 * refusal is surfaced immediately from EITHER position and NO PARTIAL COUNT is
 * formed or returned.
 */
export function nOutPos(
  outputs: readonly [OutputOpeningK2, OutputOpeningK2]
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
  // through that literal range rather than through a cast, so the bound stays
  // carried by the type system instead of asserted away.
  if (livePrefixLength === 0) return { outcome: "OUT_POS_OK", nOutPos: 0 };
  if (livePrefixLength === 1) return { outcome: "OUT_POS_OK", nOutPos: 1 };
  return { outcome: "OUT_POS_OK", nOutPos: 2 };
}

/**
 * ROW 9 — THE DERIVED COUNT. A09 §6.2: "=== nOutPos(outputs), IDENTICALLY".
 *
 * It DELEGATES: one call to `nOutPos`, on its own parameter unchanged, returning
 * that result unchanged. It does not re-classify, does not re-count and does not
 * inspect an opening independently, so its refusal behaviour is identical BY
 * CONSTRUCTION rather than by coincidence.
 *
 * IT COUNTS. IT DOES NOT INSERT. It writes no file, mutates no account, touches
 * no tree, calls no writer and publishes nothing. "Exactly `n_out_pos`
 * commitments are inserted" (NEM §9.1) is a statement ABOUT a valid transition
 * that a later batch performs: CP5 supplies the NUMBER, B06/B11/B12 the ACT.
 */
export function insertionCount(
  outputs: readonly [OutputOpeningK2, OutputOpeningK2]
): OutPosResult {
  return nOutPos(outputs);
}
