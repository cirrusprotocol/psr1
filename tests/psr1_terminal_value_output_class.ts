// PSR-1 Lite V1 — Batch 3 CHECKPOINT 7: the observable terminal value and the
// output-slot classification.
//
// SCOPE. This suite exercises exactly two frozen B03 responsibilities — B03
// execution plan §4.1 ROW 3 (the observable terminal value, EC-01) and §4.1
// ROW 9 (output-slot classification, `n_out_pos` and the insertion count,
// EC-12/13/14 and NEM §9.1) — and nothing else. There is no normalization here,
// no C1-C6 evaluator of its own, no leaf commitment, no nullifier, no atom gate,
// no COMMIT eligibility, no membership, no physical tree insertion, no
// transition flow, no proof and no on-chain behaviour. Where a family's premise
// is simply absent, the status is NOT_APPLICABLE_TO_CHECKPOINT_7. No fixture is
// created and none is modified.
//
// WHAT THIS CHECKPOINT DOES AND DOES NOT CLOSE. Rows 3 and 9 were the last two
// §4.1 responsibilities without a real executable owner, so after this
// checkpoint the B03 gap set is empty and every §4.1 responsibility now has a
// real executable reference owner. That is B03 REAL-SOURCE closure and it is not
// more than itself: it is NOT full PSR-1 implementation,
// not the transition pipeline, not BIND construction or verification, not
// physical commitment-tree mutation or membership, not the canonical writer, not
// the proof system, circuit, gadget or VK, not nullifier keyspace state or
// single-use enforcement, not the P2 comparator, not conservation T-B′ or domain
// preservation T-C, not delivery or TID/OP-10, and not STAGE 0 provenance —
// "verify the commitment opening" is NOT PERFORMED BY B03.
//
// THE ORACLE IS THE FROZEN TEXT, HAND-TRANSCRIBED — THE DOORS ARE NEVER
// CONSULTED FOR AN EXPECTATION.
//
//   Every expected value, class, subclass, count and refusal below is a LITERAL
//   written into this file from EC-01, EC-12/13/14, zero-face §21.3, NEM §9.1
//   and P4-DOM §5.4/clause (0). No expectation is obtained by calling
//   `terminalValue`, `classifyOutput`, `diagnoseOutput`, `nOutPos` or
//   `insertionCount`, and none is generated, emitted or derived from a fixture.
//
//   The numerals V_MAX, K and N_OUT are written out INDEPENDENTLY here and are
//   then asserted equal to the reference constants, so a drift in either is
//   caught rather than shared.
//
//   The oracle uses a DIFFERENT FORMULATION from every door. Schedules are
//   `[tau, delta]` TUPLES here where the doors take records; the door counts the
//   leading active run with a while loop while the oracle SELECTS that prefix
//   with `findIndex` + `slice` and folds it with `reduce`; the door refuses on
//   the exclusive test `v > V_MAX` while the oracle admits on the INCLUSIVE test
//   `v <= ORACLE_V_MAX`; and the door walks the output pair statefully while the
//   oracle compares a live TOTAL against a prefix LENGTH. Agreement between the
//   two is therefore evidence rather than a shared transcription.
//
// CHECKPOINT 2 IS A TEST-SUBJECT PRODUCER, NEVER THE ORACLE. R3-13 needs a real
//   `C5` verdict to show that the two readings of one frozen sum do not diverge,
//   so `evaluateCandidateClauseValidity` is called to OBSERVE C5. Its answers
//   are not authority: both subjects are compared against the SAME hand-pinned
//   literal, and neither supplies the other's expected value. NO SECOND C1-C6
//   EVALUATOR IS WRITTEN HERE, and no checkpoint 2 file is edited.
//
// DETERMINISM. No `Math.random`, no crypto randomness, no `Date.now`, no process
// time, no environment seed and no generator is used or seeded anywhere in this
// file. Every schedule, every output pair and every expected arm is a literal in
// this source, so every failure is reproducible from the test name and the row
// id alone. Exhaustive coverage of `bigint` is NOT claimed.
//
// THE SOURCE-TEXT CHECKS ARE BOUNDED POLICY GUARDS, NOT UNIVERSAL PROOFS.
//   Needles and regexes live HERE, in the suite. The scanned region is the
//   MODULE file, which this file's text cannot enter — so no guard can match its
//   own assertion. Each guard first runs a POSITIVE CONTROL over that region, so
//   none can pass vacuously on a misread or empty file. What they cannot do is
//   prove that no semantically equivalent computation exists by other means. In
//   particular SG-3 counts one raw token; it does NOT prove that an equivalent
//   second terminal-value kernel could not be written with entirely different
//   literals or expressions. Every value-level claim is decided against a
//   hand-pinned literal instead.

import * as fs from "fs";
import { expect } from "chai";
import * as terminalValueOutputClassModule from "./reference/psr1_v1/terminal_value_output_class";
import {
  CanonicalSchedule,
  OutPosResult,
  OutputClassResult,
  OutputDiagnosisResult,
  PSR1_V1_N_OUT,
  TerminalValueResult,
  classifyOutput,
  diagnoseOutput,
  insertionCount,
  nOutPos,
  terminalValue,
} from "./reference/psr1_v1/terminal_value_output_class";
import {
  PSR1_V1_K,
  PSR1_V1_V_MAX,
} from "./reference/psr1_v1/successor_normalization";
import { evaluateCandidateClauseValidity } from "./reference/psr1_v1/clause_validity";

const MODULE_PATH = "tests/reference/psr1_v1/terminal_value_output_class.ts";
const SUITE_PATH = "tests/psr1_terminal_value_output_class.ts";
const README_PATH = "tests/reference/psr1_v1/README.md";

// ── The independent oracle footing ────────────────────────────────────────────

/** V_MAX = 2^64 - 1 (EC-01), written out here independently of the module. */
const ORACLE_V_MAX = 18446744073709551615n;

/** K = 2 — the frozen canonical schedule width (NEM §6.1 STEPS 6-7). */
const ORACLE_K = 2;

/** N_OUT = 2 — the frozen ordered output width (A09 §5.2; EC-30 OP-12). */
const ORACLE_N_OUT = 2;

/** Row 3's two arms, as frozen literals. */
const TV_OK = "TERMINAL_VALUE_OK";
const TV_WRAP = "TERMINAL_VALUE_WRAP";

/** Row 9 LEVEL 1 — the normative classes. */
const LIVE = "SEMANTIC_LIVE_OUTPUT";
const INACTIVE_FACE = "ALL_ZERO_INACTIVE_FACE";

/** Row 9 LEVEL 2 — the diagnostic subclasses. */
const DIAG_IMMEDIATE = "LIVE_IMMEDIATE";
const DIAG_FUTURE = "LIVE_FUTURE_ONLY";
const DIAG_ZERO = "ALL_ZERO_INACTIVE";

/** Row 9 — the count arm and its refusal. */
const OUT_OK = "OUT_POS_OK";
const OUT_PREFIX_VIOLATION = "OUT_PREFIX_VIOLATION";

/**
 * Checkpoint 2's namespaced C5 wrap identifier and checkpoint 1's STEP-1 wrap
 * identifier, written out to pin that row 3's refusal is NOT either of them.
 * Likewise C3's padding refusal, which NEM §4.2 keeps a different object from
 * `OUT_PREFIX_VIOLATION` at a different layer.
 */
const CP2_C5_WRAP = "C5_TERMINAL_VALUE_WRAP";
const CP1_STEP1_WRAP = "N_T_STEP1_WRAP";
const CP2_C3_PADDING_REFUSAL = "C3_ACTIVE_SLOT_AFTER_PADDED_SLOT";

/** The five function doors this checkpoint must own. */
const DOOR_NAMES: readonly string[] = [
  "terminalValue",
  "classifyOutput",
  "diagnoseOutput",
  "nOutPos",
  "insertionCount",
];

// ── The oracle, in a different formulation from every door ────────────────────

/** One slot as a TUPLE `[tau, delta]`. The doors take records. */
type OracleSlot = readonly [bigint, bigint];

interface OracleTerminal {
  readonly outcome: string;
  readonly v: bigint | null;
}

interface OracleCount {
  readonly outcome: string;
  readonly count: number | null;
}

/**
 * The leading active prefix, SELECTED rather than counted: locate the first
 * non-positive delta and slice there. The door counts with a while loop.
 */
function oracleActivePrefix(
  slots: readonly OracleSlot[]
): readonly OracleSlot[] {
  const firstInactive = slots.findIndex((slot) => !(slot[1] > 0n));
  return firstInactive === -1 ? slots.slice() : slots.slice(0, firstInactive);
}

/**
 * `v = g0 + Σ_{j≤m} δ_j`, folded with `reduce` over the selected prefix, and
 * admitted on the INCLUSIVE bound `v <= ORACLE_V_MAX`. The door accumulates in a
 * loop and refuses on the exclusive complement.
 */
function oracleTerminalValue(
  g0: bigint,
  slots: readonly OracleSlot[]
): OracleTerminal {
  const v = oracleActivePrefix(slots).reduce(
    (total, slot) => total + slot[1],
    g0
  );
  if (v <= ORACLE_V_MAX) return { outcome: TV_OK, v };
  return { outcome: TV_WRAP, v: null };
}

/** zero-face §21.3 STEP C/D — the single predicate `v_o > 0`, re-expressed. */
function oracleNormativeClass(
  g0: bigint,
  slots: readonly OracleSlot[]
): string {
  const terminal = oracleTerminalValue(g0, slots);
  if (terminal.v === null) return TV_WRAP;
  return terminal.v > 0n ? LIVE : INACTIVE_FACE;
}

/** A09 §6.1.1 LEVEL 2 — the diagnostic split, re-expressed. */
function oracleDiagnosticClass(
  g0: bigint,
  slots: readonly OracleSlot[]
): string {
  const terminal = oracleTerminalValue(g0, slots);
  if (terminal.v === null) return TV_WRAP;
  if (terminal.v === 0n) return DIAG_ZERO;
  return g0 > 0n ? DIAG_IMMEDIATE : DIAG_FUTURE;
}

/**
 * P4-DOM §5.4 / clause (0), re-expressed WITHOUT a stateful walk: the live slots
 * must be exactly the prefix, so the TOTAL number of live slots must equal the
 * LENGTH of the leading live run. A dependency refusal dominates, because a
 * wrapping slot has no class to place in a prefix at all.
 *
 * Its input is the pinned class LITERALS of the two slots, never a call to
 * `classifyOutput`.
 */
function oracleOutPos(pinnedClasses: readonly string[]): OracleCount {
  if (pinnedClasses.some((slot) => slot === TV_WRAP)) {
    return { outcome: TV_WRAP, count: null };
  }
  const firstInactive = pinnedClasses.findIndex(
    (slot) => slot === INACTIVE_FACE
  );
  const livePrefixLength =
    firstInactive === -1 ? pinnedClasses.length : firstInactive;
  const liveTotal = pinnedClasses.filter((slot) => slot === LIVE).length;
  if (liveTotal !== livePrefixLength) {
    return { outcome: OUT_PREFIX_VIOLATION, count: null };
  }
  return { outcome: OUT_OK, count: livePrefixLength };
}

// ── The pinned schedule matrix — every arm hand-transcribed ───────────────────

interface ScheduleRow {
  readonly id: string;
  /** The internally derived leading run, recorded for the reader ONLY. */
  readonly m: number;
  readonly g0: bigint;
  readonly slots: readonly [OracleSlot, OracleSlot];
  readonly terminal: string;
  readonly v: bigint | null;
  readonly normativeClass: string;
  readonly diagnosticClass: string;
  /** Checkpoint 2's C5 for the same row, hand-pinned for the R3-13 gate. */
  readonly c5: boolean;
}

/**
 * Fourteen canonical rows. Every one satisfies the admitted precondition —
 * slots 1..m carry δ > 0 and the suffix is the literal (0,0) — and every
 * expected arm below is a literal transcribed from the frozen rules.
 *
 * `m` is recorded as documentation for the reader. IT IS NEVER PASSED TO A DOOR
 * AND IS NEVER READ BACK FROM ONE: no door accepts it and no result carries it.
 */
const SCHEDULE_MATRIX: readonly ScheduleRow[] = [
  {
    id: "S01 g0=0 m=0",
    m: 0,
    g0: 0n,
    slots: [
      [0n, 0n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 0n,
    normativeClass: INACTIVE_FACE,
    diagnosticClass: DIAG_ZERO,
    c5: true,
  },
  {
    id: "S02 g0=7 m=0",
    m: 0,
    g0: 7n,
    slots: [
      [0n, 0n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 7n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S03 g0=10 m=0",
    m: 0,
    g0: 10n,
    slots: [
      [0n, 0n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 10n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S04 g0=10 m=1",
    m: 1,
    g0: 10n,
    slots: [
      [5n, 3n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 13n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S05 g0=10 m=2",
    m: 2,
    g0: 10n,
    slots: [
      [5n, 3n],
      [9n, 4n],
    ],
    terminal: TV_OK,
    v: 17n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S06 g0=0 m=1 v=7",
    m: 1,
    g0: 0n,
    slots: [
      [5n, 7n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 7n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_FUTURE,
    c5: true,
  },
  {
    id: "S07 g0=0 m=2 v=7",
    m: 2,
    g0: 0n,
    slots: [
      [5n, 3n],
      [9n, 4n],
    ],
    terminal: TV_OK,
    v: 7n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_FUTURE,
    c5: true,
  },
  {
    id: "S08 g0=0 m=1 v=1",
    m: 1,
    g0: 0n,
    slots: [
      [1n, 1n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 1n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_FUTURE,
    c5: true,
  },
  {
    id: "S09 v=V_MAX m=0",
    m: 0,
    g0: 18446744073709551615n,
    slots: [
      [0n, 0n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 18446744073709551615n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S10 v=V_MAX m=1",
    m: 1,
    g0: 18446744073709551610n,
    slots: [
      [5n, 5n],
      [0n, 0n],
    ],
    terminal: TV_OK,
    v: 18446744073709551615n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S11 v=V_MAX m=2",
    m: 2,
    g0: 18446744073709551612n,
    slots: [
      [5n, 1n],
      [9n, 2n],
    ],
    terminal: TV_OK,
    v: 18446744073709551615n,
    normativeClass: LIVE,
    diagnosticClass: DIAG_IMMEDIATE,
    c5: true,
  },
  {
    id: "S12 v=V_MAX+1 m=1",
    m: 1,
    g0: 18446744073709551615n,
    slots: [
      [5n, 1n],
      [0n, 0n],
    ],
    terminal: TV_WRAP,
    v: null,
    normativeClass: TV_WRAP,
    diagnosticClass: TV_WRAP,
    c5: false,
  },
  {
    id: "S13 v=V_MAX+1 m=2",
    m: 2,
    g0: 18446744073709551614n,
    slots: [
      [5n, 1n],
      [9n, 1n],
    ],
    terminal: TV_WRAP,
    v: null,
    normativeClass: TV_WRAP,
    diagnosticClass: TV_WRAP,
    c5: false,
  },
  {
    id: "S14 v=V_MAX+1 future-only",
    m: 2,
    g0: 0n,
    slots: [
      [5n, 18446744073709551615n],
      [9n, 1n],
    ],
    terminal: TV_WRAP,
    v: null,
    normativeClass: TV_WRAP,
    diagnosticClass: TV_WRAP,
    c5: false,
  },
];

function rowById(id: string): ScheduleRow {
  const row = SCHEDULE_MATRIX.find((candidate) => candidate.id.startsWith(id));
  if (row === undefined) throw new Error(`unknown pinned row ${id}`);
  return row;
}

/** Build the door's record carrier from the suite's tuple carrier. */
function toSchedule(row: ScheduleRow): CanonicalSchedule {
  return {
    g0: row.g0,
    slots: [
      { tau: row.slots[0][0], delta: row.slots[0][1] },
      { tau: row.slots[1][0], delta: row.slots[1][1] },
    ],
  };
}

/**
 * The slot context and domain used ONLY to form a checkpoint 2 candidate for the
 * R3-13 gate. C5 reads neither, and no door of this checkpoint takes either.
 * `t = 0` keeps every pinned active timestamp strictly future, so each row is a
 * genuinely canonical candidate rather than one C1-C4 would reject.
 */
const GATE_T = 0n;
const GATE_DOM = 1n;

function toCandidate(row: ScheduleRow) {
  return {
    g0: row.g0,
    slots: [
      { tau: row.slots[0][0], delta: row.slots[0][1] },
      { tau: row.slots[1][0], delta: row.slots[1][1] },
    ] as const,
    t: GATE_T,
    dom: GATE_DOM,
  };
}

// ── The pinned ordered output-pair matrix ─────────────────────────────────────

interface PairRow {
  readonly id: string;
  readonly first: string;
  readonly second: string;
  readonly outcome: string;
  readonly count: number | null;
}

/**
 * The complete N_OUT = 2 truth table (four cases) plus the five ordered
 * dependency-refusal cases. Every outcome and count is a hand-transcribed
 * literal.
 */
const PAIR_MATRIX: readonly PairRow[] = [
  {
    id: "P01 [inactive, inactive]",
    first: "S01",
    second: "S01",
    outcome: OUT_OK,
    count: 0,
  },
  {
    id: "P02 [live, inactive]",
    first: "S04",
    second: "S01",
    outcome: OUT_OK,
    count: 1,
  },
  {
    id: "P03 [future-only live, inactive]",
    first: "S06",
    second: "S01",
    outcome: OUT_OK,
    count: 1,
  },
  {
    id: "P04 [live, live]",
    first: "S04",
    second: "S06",
    outcome: OUT_OK,
    count: 2,
  },
  {
    id: "P05 [future-only live, live]",
    first: "S06",
    second: "S04",
    outcome: OUT_OK,
    count: 2,
  },
  {
    id: "P06 [inactive, live]",
    first: "S01",
    second: "S04",
    outcome: OUT_PREFIX_VIOLATION,
    count: null,
  },
  {
    id: "P07 [inactive, future-only live]",
    first: "S01",
    second: "S06",
    outcome: OUT_PREFIX_VIOLATION,
    count: null,
  },
  {
    id: "P08 [wrap, inactive]",
    first: "S12",
    second: "S01",
    outcome: TV_WRAP,
    count: null,
  },
  {
    id: "P09 [inactive, wrap]",
    first: "S01",
    second: "S12",
    outcome: TV_WRAP,
    count: null,
  },
  {
    id: "P10 [wrap, live]",
    first: "S12",
    second: "S04",
    outcome: TV_WRAP,
    count: null,
  },
  {
    id: "P11 [live, wrap]",
    first: "S04",
    second: "S12",
    outcome: TV_WRAP,
    count: null,
  },
  {
    id: "P12 [wrap, wrap]",
    first: "S12",
    second: "S12",
    outcome: TV_WRAP,
    count: null,
  },
];

function toPair(
  pair: PairRow
): readonly [CanonicalSchedule, CanonicalSchedule] {
  return [toSchedule(rowById(pair.first)), toSchedule(rowById(pair.second))];
}

/** The two slots' hand-pinned classes, fed to the oracle instead of the door. */
function pinnedPairClasses(pair: PairRow): readonly string[] {
  return [
    rowById(pair.first).normativeClass,
    rowById(pair.second).normativeClass,
  ];
}

// ── Bounded source inspection ─────────────────────────────────────────────────
//
// `stripComments`, `moduleSpecifiers` and `uniqueSorted` are the repository's
// established test-side extraction pattern, reused verbatim. No second general
// JavaScript parser is written here.

/** Remove comments while preserving string/template literals verbatim. */
function stripComments(src: string): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];
    if (c === '"' || c === "'" || c === "`") {
      const quote = c;
      out += c;
      i++;
      while (i < n) {
        if (src[i] === "\\") {
          out += src[i] + (src[i + 1] ?? "");
          i += 2;
          continue;
        }
        out += src[i];
        if (src[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (c === "/" && next === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/** Every module specifier the code actually references. */
function moduleSpecifiers(code: string): string[] {
  const specifiers: string[] = [];
  const patterns = [
    /\bimport\s+[^;]*?\bfrom\s*["'`]([^"'`]+)["'`]/g,
    /\bimport\s*["'`]([^"'`]+)["'`]/g,
    /\bexport\s+[^;]*?\bfrom\s*["'`]([^"'`]+)["'`]/g,
    /\brequire\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g,
    /\bimport\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) specifiers.push(m[1]);
  }
  return specifiers;
}

function uniqueSorted(values: readonly string[]): string[] {
  return Array.from(new Set(values)).sort();
}

function countOccurrences(haystack: string, needle: string): number {
  return haystack.split(needle).length - 1;
}

/**
 * SG-1's forbidden needles — PHYSICAL INSERTION AND WRITER CONSTRUCTS ONLY.
 *
 * Every entry is a filesystem writer, a tree-insertion API name or the array
 * append CALL FORM through which a tree accumulator would be grown. There is
 * deliberately no single-character needle and no generic word: a bare letter
 * would occur inside required identifiers such as `insertionCount` and refuse
 * conforming source.
 */
const SG1_PHYSICAL_NEEDLES: readonly string[] = [
  "readdirSync",
  "writeFileSync",
  "appendFile",
  "insertLeaf",
  "IncrementalTree",
  ".push(",
];

/** SG-2's provenance-brand needles — RV-02 DATA_PREDICATES_ONLY. */
const SG2_BRAND_NEEDLES: readonly string[] = [
  "Symbol(",
  "WeakSet",
  "WeakMap",
  "__brand",
];

/** SG-5's later-batch authority needles. */
const SG5_LATER_BATCH_NEEDLES: readonly string[] = [
  "BIND",
  "TID",
  "C_PAD",
  "n_domain_active",
  "nullifierMarker",
];

/** The declared-head parse for static type exports. The bar is a REAL bar. */
const STATIC_DECL_RE =
  /\bexport\s+(?:type|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)/g;

/** Names the module must contain, used to prove no needle can false-match. */
const REQUIRED_MODULE_NAMES: readonly string[] = [
  "terminalValue",
  "classifyOutput",
  "diagnoseOutput",
  "nOutPos",
  "insertionCount",
  "PSR1_V1_N_OUT",
  "CanonicalScheduleSlot",
  "CanonicalSchedule",
  "TerminalValueResult",
  "OutputClassResult",
  "OutputDiagnosisResult",
  "OutPosResult",
  TV_OK,
  TV_WRAP,
  LIVE,
  INACTIVE_FACE,
  DIAG_IMMEDIATE,
  DIAG_FUTURE,
  DIAG_ZERO,
  OUT_OK,
  OUT_PREFIX_VIOLATION,
];

describe("PSR-1 Lite V1 — B03 checkpoint 7: terminal value and output class", function () {
  this.timeout(120000);

  let strippedModuleSource = "";
  let readmeText = "";

  before(() => {
    strippedModuleSource = stripComments(fs.readFileSync(MODULE_PATH, "utf8"));
    readmeText = fs.readFileSync(README_PATH, "utf8");
  });

  /** The positive control every source guard runs before it is trusted. */
  function expectModuleRegionSound(): void {
    expect(strippedModuleSource.length).to.be.greaterThan(0);
    for (const door of DOOR_NAMES) {
      expect(strippedModuleSource, door).to.contain(door);
    }
  }

  // ── oracle footing ──────────────────────────────────────────────────────────

  describe("oracle footing", () => {
    it("the independently written numerals equal the reference constants", () => {
      expect(ORACLE_V_MAX).to.equal(PSR1_V1_V_MAX);
      expect(ORACLE_K).to.equal(PSR1_V1_K);
      expect(ORACLE_N_OUT).to.equal(PSR1_V1_N_OUT);
    });

    it("the frozen numerals are the values the authority fixes", () => {
      expect(ORACLE_V_MAX).to.equal(2n ** 64n - 1n);
      expect(ORACLE_K).to.equal(2);
      expect(ORACLE_N_OUT).to.equal(2);
    });

    it("the inclusive oracle bound is not the door's exclusive test", () => {
      // Decided by inspection: V_MAX is the largest admitted total and V_MAX + 1
      // is the first refused one.
      expect(
        oracleTerminalValue(ORACLE_V_MAX, [
          [0n, 0n],
          [0n, 0n],
        ]).outcome
      ).to.equal(TV_OK);
      expect(
        oracleTerminalValue(ORACLE_V_MAX + 1n, [
          [0n, 0n],
          [0n, 0n],
        ]).outcome
      ).to.equal(TV_WRAP);
    });

    it("the pinned matrix is fixed, non-empty and covers both arms", () => {
      expect(SCHEDULE_MATRIX.length).to.equal(14);
      expect(
        SCHEDULE_MATRIX.filter((row) => row.terminal === TV_OK).length
      ).to.equal(11);
      expect(
        SCHEDULE_MATRIX.filter((row) => row.terminal === TV_WRAP).length
      ).to.equal(3);
      expect(PAIR_MATRIX.length).to.equal(12);
    });

    it("every pinned row satisfies the admitted canonical precondition", () => {
      // The doors do NOT re-run normalization and do NOT validate prior-stage
      // canonicality, so the suite must supply only canonical subjects. This is
      // a property of the MATRIX, checked here rather than assumed.
      for (const row of SCHEDULE_MATRIX) {
        const slots = row.slots;
        for (let j = 0; j < ORACLE_K; j += 1) {
          if (j < row.m) {
            expect(slots[j][1] > 0n, `${row.id} active delta`).to.equal(true);
            expect(slots[j][0] > GATE_T, `${row.id} future tau`).to.equal(true);
          } else {
            expect(slots[j], `${row.id} padded suffix`).to.deep.equal([0n, 0n]);
          }
        }
        for (let j = 1; j < row.m; j += 1) {
          expect(
            slots[j][0] > slots[j - 1][0],
            `${row.id} strictly ascending tau`
          ).to.equal(true);
        }
      }
    });

    it("the oracle agrees with every hand-pinned arm, so neither is alone", () => {
      // A CROSS-CHECK OF THE ORACLE AGAINST THE LITERALS, not of either against
      // a door. If the two disagree the row is wrong before any subject runs.
      for (const row of SCHEDULE_MATRIX) {
        const terminal = oracleTerminalValue(row.g0, row.slots);
        expect(terminal.outcome, row.id).to.equal(row.terminal);
        expect(terminal.v, row.id).to.equal(row.v);
        expect(oracleNormativeClass(row.g0, row.slots), row.id).to.equal(
          row.normativeClass
        );
        expect(oracleDiagnosticClass(row.g0, row.slots), row.id).to.equal(
          row.diagnosticClass
        );
      }
      for (const pair of PAIR_MATRIX) {
        const counted = oracleOutPos(pinnedPairClasses(pair));
        expect(counted.outcome, pair.id).to.equal(pair.outcome);
        expect(counted.count, pair.id).to.equal(pair.count);
      }
    });
  });

  // ── R3-01 / R3-02 / R3-03 ───────────────────────────────────────────────────

  describe("R3-01/02/03 the terminal value over leading runs of 0, 1 and 2", () => {
    const rows: readonly (readonly [string, string, bigint])[] = [
      ["R3-01", "S01", 0n],
      ["R3-01", "S02", 7n],
      ["R3-01", "S03", 10n],
      ["R3-02", "S04", 13n],
      ["R3-02", "S06", 7n],
      ["R3-02", "S08", 1n],
      ["R3-03", "S05", 17n],
      ["R3-03", "S07", 7n],
    ];

    for (const [family, id, expectedV] of rows) {
      it(`${family} ${id} -> v = ${expectedV}`, () => {
        expect(terminalValue(toSchedule(rowById(id)))).to.deep.equal({
          outcome: TV_OK,
          v: expectedV,
        });
      });
    }

    it("R3-01 g0 alone is the whole value when the leading run is empty", () => {
      // EC-12's biconditional: v_o = 0 iff g0 = 0 AND m = 0. S01 is the unique
      // zero shape; S02 and S03 differ from it only in g0.
      expect(terminalValue(toSchedule(rowById("S01")))).to.deep.equal({
        outcome: TV_OK,
        v: 0n,
      });
      expect(terminalValue(toSchedule(rowById("S03")))).to.deep.equal({
        outcome: TV_OK,
        v: 10n,
      });
    });
  });

  // ── R3-04 ───────────────────────────────────────────────────────────────────

  describe("R3-04 the padded (0,0) suffix is ignored, not summed", () => {
    it("the padded slot contributes exactly zero", () => {
      // S04 and S05 share g0 and slot 1 and differ ONLY in slot 2, which is the
      // literal (0,0) in S04 and the active knot (9, 4) in S05. The observed
      // difference is exactly delta_2 = 4, so the padded slot added nothing.
      const padded = terminalValue(toSchedule(rowById("S04")));
      const active = terminalValue(toSchedule(rowById("S05")));
      if (padded.outcome !== TV_OK || active.outcome !== TV_OK) {
        throw new Error("R3-04 expects both pinned rows to admit");
      }
      expect(padded.v).to.equal(13n);
      expect(active.v).to.equal(17n);
      expect(active.v - padded.v).to.equal(4n);
    });

    it("neither the padded tau nor the padded delta enters the sum", () => {
      // If tau were summed S04 would be 18, not 13; if the whole K-wide slot
      // array were summed S06 would still be 7 but S04's padded pair would have
      // to contribute, and 13 pins that it did not.
      expect(terminalValue(toSchedule(rowById("S04")))).to.deep.equal({
        outcome: TV_OK,
        v: 13n,
      });
      expect(terminalValue(toSchedule(rowById("S06")))).to.deep.equal({
        outcome: TV_OK,
        v: 7n,
      });
    });
  });

  // ── R3-05 ───────────────────────────────────────────────────────────────────

  describe("R3-05 `m` is derived internally, never supplied and never public", () => {
    it("the door takes exactly ONE argument, so no caller-supplied m exists", () => {
      expect(terminalValue.length).to.equal(1);
    });

    it("the input carrier has no `m`, and no `t` for a maturity test either", () => {
      const schedule = toSchedule(rowById("S05"));
      expect(Object.keys(schedule).sort()).to.deep.equal(["g0", "slots"]);
      expect(schedule).to.not.have.property("m");
      expect(schedule).to.not.have.property("t");
    });

    it("the success result key set is exactly [outcome, v]", () => {
      for (const row of SCHEDULE_MATRIX) {
        if (row.terminal !== TV_OK) continue;
        const result = terminalValue(toSchedule(row));
        expect(Object.keys(result), row.id).to.deep.equal(["outcome", "v"]);
        expect(result, row.id).to.not.have.property("m");
      }
    });

    it("schedules whose leading runs differ still produce the pinned v", () => {
      // g0 = 10 held fixed while the internal leading run is 0, 1 then 2. The
      // three values 10, 13 and 17 are only reachable if the door derives the
      // active prefix itself, and `m` is exposed nowhere to make this easy.
      expect(rowById("S03").m).to.equal(0);
      expect(rowById("S04").m).to.equal(1);
      expect(rowById("S05").m).to.equal(2);
      expect(terminalValue(toSchedule(rowById("S03")))).to.deep.equal({
        outcome: TV_OK,
        v: 10n,
      });
      expect(terminalValue(toSchedule(rowById("S04")))).to.deep.equal({
        outcome: TV_OK,
        v: 13n,
      });
      expect(terminalValue(toSchedule(rowById("S05")))).to.deep.equal({
        outcome: TV_OK,
        v: 17n,
      });
    });

    it("no door of this checkpoint accepts a second argument", () => {
      expect(classifyOutput.length).to.equal(1);
      expect(diagnoseOutput.length).to.equal(1);
      expect(nOutPos.length).to.equal(1);
      expect(insertionCount.length).to.equal(1);
    });
  });

  // ── R3-06 / R3-07 ───────────────────────────────────────────────────────────

  describe("R3-06 v = V_MAX exactly is admitted", () => {
    for (const id of ["S09", "S10", "S11"]) {
      it(`${id} -> TERMINAL_VALUE_OK with v = V_MAX`, () => {
        expect(terminalValue(toSchedule(rowById(id)))).to.deep.equal({
          outcome: TV_OK,
          v: ORACLE_V_MAX,
        });
      });
    }

    it("the admitted boundary is reached three different ways", () => {
      // m = 0, m = 1 and m = 2 all land exactly on V_MAX, so the bound is on the
      // TOTAL and not on g0 or on any single delta.
      expect(rowById("S09").m).to.equal(0);
      expect(rowById("S10").m).to.equal(1);
      expect(rowById("S11").m).to.equal(2);
    });
  });

  describe("R3-07 v = V_MAX + 1 is the first refusal", () => {
    for (const id of ["S12", "S13", "S14"]) {
      it(`${id} -> TERMINAL_VALUE_WRAP`, () => {
        expect(terminalValue(toSchedule(rowById(id)))).to.deep.equal({
          outcome: TV_WRAP,
        });
      });
    }

    it("V_MAX admits and V_MAX + 1 refuses across one increment", () => {
      // S09 and S12 share g0 = V_MAX and differ only by the active knot (5, 1),
      // so the refusal is caused by the total crossing the bound by exactly one.
      expect(rowById("S09").g0).to.equal(ORACLE_V_MAX);
      expect(rowById("S12").g0).to.equal(ORACLE_V_MAX);
      expect(terminalValue(toSchedule(rowById("S09"))).outcome).to.equal(TV_OK);
      expect(terminalValue(toSchedule(rowById("S12"))).outcome).to.equal(
        TV_WRAP
      );
    });

    it("no modular reduction occurs: V_MAX + 1 does not behave as 0", () => {
      // Under a 2^64 wrap the total would be 0 and the row would classify as the
      // all-zero inactive face. It refuses instead.
      expect(terminalValue(toSchedule(rowById("S12"))).outcome).to.not.equal(
        TV_OK
      );
      expect(classifyOutput(toSchedule(rowById("S12"))).outcome).to.not.equal(
        INACTIVE_FACE
      );
    });
  });

  // ── R3-08 ───────────────────────────────────────────────────────────────────

  describe("R3-08 no mature-knot confusion", () => {
    it("the door has no slot context, so no maturity predicate is expressible", () => {
      // Checkpoint 1's STEP-1 fold ranges over tau <= t. There is no `t` in this
      // door's input at all, so the two index sets cannot be conflated here.
      const schedule = toSchedule(rowById("S05"));
      expect(Object.keys(schedule).sort()).to.deep.equal(["g0", "slots"]);
      expect(terminalValue.length).to.equal(1);
    });

    it("the mature fold and the terminal value differ on a pinned row", () => {
      // S05 at t = 0: every active tau (5 and 9) is strictly future, so the
      // mature fold over tau <= t absorbs NOTHING and equals g0 = 10, which is
      // hand-pinned here. The terminal value sums the active prefix and is 17.
      const matureFoldAtGateT = 10n;
      const row = rowById("S05");
      expect(row.g0).to.equal(matureFoldAtGateT);
      for (let j = 0; j < row.m; j += 1) {
        expect(row.slots[j][0] > GATE_T, "strictly future").to.equal(true);
      }
      const terminal = terminalValue(toSchedule(row));
      if (terminal.outcome !== TV_OK)
        throw new Error("R3-08 expects admission");
      expect(terminal.v).to.equal(17n);
      expect(terminal.v).to.not.equal(matureFoldAtGateT);
    });
  });

  // ── R3-09 ───────────────────────────────────────────────────────────────────

  describe("R3-09 the value is observable and no arm is a bare boolean", () => {
    it("every admitted row carries a bigint v", () => {
      for (const row of SCHEDULE_MATRIX) {
        if (row.terminal !== TV_OK) continue;
        const result = terminalValue(toSchedule(row));
        if (result.outcome !== TV_OK) throw new Error(`${row.id} expected OK`);
        expect(typeof result.v, row.id).to.equal("bigint");
        expect(result.v, row.id).to.equal(row.v);
      }
    });

    it("no result is a boolean and no result field is a boolean", () => {
      for (const row of SCHEDULE_MATRIX) {
        const schedule = toSchedule(row);
        const results: readonly Record<string, unknown>[] = [
          terminalValue(schedule) as unknown as Record<string, unknown>,
          classifyOutput(schedule) as unknown as Record<string, unknown>,
          diagnoseOutput(schedule) as unknown as Record<string, unknown>,
        ];
        for (const result of results) {
          expect(typeof result, row.id).to.equal("object");
          for (const key of Object.keys(result)) {
            expect(typeof result[key], `${row.id}.${key}`).to.not.equal(
              "boolean"
            );
          }
        }
      }
    });

    it("no result carries an aggregate validity or eligibility field", () => {
      for (const row of SCHEDULE_MATRIX) {
        const schedule = toSchedule(row);
        for (const forbidden of [
          "valid",
          "isValid",
          "eligible",
          "commitEligible",
          "verdict",
          "clauses",
          "provenance",
          "evidence",
        ]) {
          expect(
            terminalValue(schedule),
            `${row.id}.${forbidden}`
          ).to.not.have.property(forbidden);
          expect(
            classifyOutput(schedule),
            `${row.id}.${forbidden}`
          ).to.not.have.property(forbidden);
        }
      }
    });
  });

  // ── R3-10 ───────────────────────────────────────────────────────────────────

  describe("R3-10 determinism and per-call freshness", () => {
    for (const row of SCHEDULE_MATRIX) {
      it(`${row.id} repeats deep-equal and returns a fresh record`, () => {
        const schedule = toSchedule(row);
        const first = terminalValue(schedule);
        const second = terminalValue(schedule);
        expect(second).to.deep.equal(first);
        expect(second).to.not.equal(first);

        const firstClass = classifyOutput(schedule);
        const secondClass = classifyOutput(schedule);
        expect(secondClass).to.deep.equal(firstClass);
        expect(secondClass).to.not.equal(firstClass);
      });
    }
  });

  // ── R3-11 ───────────────────────────────────────────────────────────────────

  describe("R3-11 the caller's schedule is never mutated", () => {
    for (const row of SCHEDULE_MATRIX) {
      it(`${row.id} is unchanged after every door has read it`, () => {
        const schedule = toSchedule(row);
        const beforeG0 = schedule.g0;
        const beforeSlots = [
          { tau: schedule.slots[0].tau, delta: schedule.slots[0].delta },
          { tau: schedule.slots[1].tau, delta: schedule.slots[1].delta },
        ];

        terminalValue(schedule);
        classifyOutput(schedule);
        diagnoseOutput(schedule);
        nOutPos([schedule, schedule]);
        insertionCount([schedule, schedule]);

        expect(schedule.g0, `${row.id} g0`).to.equal(beforeG0);
        expect(
          [
            { tau: schedule.slots[0].tau, delta: schedule.slots[0].delta },
            { tau: schedule.slots[1].tau, delta: schedule.slots[1].delta },
          ],
          `${row.id} slots`
        ).to.deep.equal(beforeSlots);
      });
    }
  });

  // ── R3-12 ───────────────────────────────────────────────────────────────────

  describe("R3-12 refusal is data and carries no partial value", () => {
    for (const id of ["S12", "S13", "S14"]) {
      it(`${id} refuses without throwing and without a v`, () => {
        const schedule = toSchedule(rowById(id));
        expect(() => terminalValue(schedule)).to.not.throw();
        const result = terminalValue(schedule);
        expect(result).to.not.equal(null);
        expect(result).to.not.equal(undefined);
        expect(Object.keys(result)).to.deep.equal(["outcome"]);
        expect(result).to.not.have.property("v");
        expect(typeof result.outcome).to.equal("string");
      });
    }

    it("the refusal identity is exactly the frozen unnamespaced string", () => {
      expect(terminalValue(toSchedule(rowById("S12")))).to.deep.equal({
        outcome: "TERMINAL_VALUE_WRAP",
      });
      // NOT checkpoint 2's namespaced clause id, and NOT checkpoint 1's STEP-1
      // mature-fold refusal. Three different semantic objects.
      expect(TV_WRAP).to.not.equal(CP2_C5_WRAP);
      expect(TV_WRAP).to.not.equal(CP1_STEP1_WRAP);
    });
  });

  // ── R3-13 ───────────────────────────────────────────────────────────────────

  describe("R3-13 the non-divergence gate against checkpoint 2's C5", () => {
    it("checkpoint 2 is reachable and answers on the pinned domain", () => {
      // A positive control on the PRODUCER: without it the gate could pass
      // because C5 was false everywhere for an unrelated reason.
      const admitted = evaluateCandidateClauseValidity(
        toCandidate(rowById("S05"))
      );
      expect(admitted.clauses.C5).to.equal(true);
      const refused = evaluateCandidateClauseValidity(
        toCandidate(rowById("S12"))
      );
      expect(refused.clauses.C5).to.equal(false);
    });

    for (const row of SCHEDULE_MATRIX) {
      it(`${row.id}: TERMINAL_VALUE_OK <-> C5, both against the pinned literal`, () => {
        // g0 >= 0 holds on every pinned row, which is the overlap where both
        // readings are semantically defined. CP2 is a SUBJECT here, not the
        // oracle: each side is compared to `row.c5`, never to the other.
        expect(row.g0 >= 0n, `${row.id} g0 >= 0`).to.equal(true);
        expect(
          terminalValue(toSchedule(row)).outcome === TV_OK,
          `${row.id} row 3`
        ).to.equal(row.c5);
        expect(
          evaluateCandidateClauseValidity(toCandidate(row)).clauses.C5,
          `${row.id} C5`
        ).to.equal(row.c5);
      });
    }

    it("the gate is not vacuous: both verdicts occur in the matrix", () => {
      expect(SCHEDULE_MATRIX.filter((row) => row.c5).length).to.equal(11);
      expect(SCHEDULE_MATRIX.filter((row) => !row.c5).length).to.equal(3);
    });

    it("the two kernels stay separate: checkpoint 2 exposes no v", () => {
      // The reason row 3 exists. C5 returns a BOOLEAN inside a six-clause map
      // and discards the value; the observable v has no owner there.
      const result = evaluateCandidateClauseValidity(
        toCandidate(rowById("S05"))
      );
      expect(Object.keys(result).sort()).to.deep.equal([
        "clauses",
        "failedClauses",
        "m",
      ]);
      expect(result).to.not.have.property("v");
      expect(typeof result.clauses.C5).to.equal("boolean");
    });
  });

  // ── R3-14 / §38 / §39 ───────────────────────────────────────────────────────

  describe("R3-14 import and export ownership", () => {
    it("the runtime export surface is exactly the six doors and numerals", () => {
      const keys = Object.keys(terminalValueOutputClassModule).sort();
      expect(keys).to.deep.equal([
        "PSR1_V1_N_OUT",
        "classifyOutput",
        "diagnoseOutput",
        "insertionCount",
        "nOutPos",
        "terminalValue",
      ]);
      expect(keys.length).to.equal(6);
    });

    it("five runtime exports are functions and one is the inert numeral", () => {
      const runtime = terminalValueOutputClassModule as unknown as Record<
        string,
        unknown
      >;
      for (const door of DOOR_NAMES) {
        expect(typeof runtime[door], door).to.equal("function");
      }
      expect(typeof terminalValueOutputClassModule.PSR1_V1_N_OUT).to.equal(
        "number"
      );
      expect(terminalValueOutputClassModule.PSR1_V1_N_OUT).to.equal(2);
    });

    it("the static type export surface is exactly six declared heads", () => {
      // A PARSE PRODUCING A SET. `Object.keys` cannot see type exports at all
      // and is deliberately not used here: the two measurements are separate.
      expectModuleRegionSound();
      const declared: string[] = [];
      const re = new RegExp(STATIC_DECL_RE.source, "g");
      let match: RegExpExecArray | null;
      while ((match = re.exec(strippedModuleSource)) !== null) {
        declared.push(match[1]);
      }
      expect(uniqueSorted(declared)).to.deep.equal([
        "CanonicalSchedule",
        "CanonicalScheduleSlot",
        "OutPosResult",
        "OutputClassResult",
        "OutputDiagnosisResult",
        "TerminalValueResult",
      ]);
      expect(uniqueSorted(declared).length).to.equal(6);
    });

    it("the declared-head parse uses real alternation", () => {
      // Guards the exact defect of an escaped bar, which would match the literal
      // text `type|interface` and silently extract nothing.
      const re = new RegExp(STATIC_DECL_RE.source, "g");
      const probe = "export type A = 1;\nexport interface B { x: 1 }\n";
      expect(uniqueSorted(probe.match(re) ?? []).length).to.equal(2);
    });

    it("all six exported types are load-bearing at compile time", () => {
      // If any type export were removed the annotations below stop compiling, so
      // ts-node fails before any assertion runs.
      const schedule: CanonicalSchedule = toSchedule(rowById("S05"));
      const terminal: TerminalValueResult = terminalValue(schedule);
      const klass: OutputClassResult = classifyOutput(schedule);
      const diagnosis: OutputDiagnosisResult = diagnoseOutput(schedule);
      const counted: OutPosResult = nOutPos([schedule, schedule]);
      expect(terminal.outcome).to.equal(TV_OK);
      expect(klass.outcome).to.equal(LIVE);
      expect(diagnosis.outcome).to.equal(DIAG_IMMEDIATE);
      expect(counted.outcome).to.equal(OUT_OK);
    });

    it("V_MAX and K are imported, never re-declared", () => {
      // One frozen constant, one declaration site in the reference tree.
      expectModuleRegionSound();
      expect(strippedModuleSource).to.not.contain(String(ORACLE_V_MAX));
      expect(strippedModuleSource).to.not.contain("PSR1_V1_V_MAX =");
      expect(strippedModuleSource).to.not.contain("PSR1_V1_K =");
    });
  });

  // ── R9-01 / R9-02 / R9-03 ───────────────────────────────────────────────────

  describe("R9-01/02/03 the normative class on every pinned row", () => {
    for (const row of SCHEDULE_MATRIX) {
      it(`${row.id} -> ${row.normativeClass}`, () => {
        expect(classifyOutput(toSchedule(row))).to.deep.equal({
          outcome: row.normativeClass,
        });
      });
    }

    it("R9-01 the unique zero shape is the all-zero inactive face", () => {
      // EC-12: v_o = 0 iff g0 = 0 AND m = 0. S01 is that shape.
      expect(classifyOutput(toSchedule(rowById("S01")))).to.deep.equal({
        outcome: INACTIVE_FACE,
      });
    });

    it("R9-02 an immediate positive output is live", () => {
      for (const id of ["S02", "S03", "S04", "S05"]) {
        expect(rowById(id).g0 > 0n, id).to.equal(true);
        expect(classifyOutput(toSchedule(rowById(id))).outcome, id).to.equal(
          LIVE
        );
      }
    });

    it("R9-03 a FUTURE-ONLY positive output is live", () => {
      // EC-13 makes the rule "g0 == 0 => non-insert" NON-CONFORMANT. These rows
      // have g0 = 0 and are semantically live, economically positive resources.
      for (const id of ["S06", "S07", "S08"]) {
        expect(rowById(id).g0, id).to.equal(0n);
        expect(classifyOutput(toSchedule(rowById(id))).outcome, id).to.equal(
          LIVE
        );
      }
    });
  });

  // ── R9-04 ───────────────────────────────────────────────────────────────────

  describe("R9-04 the diagnostic subclass never alters normative liveness", () => {
    for (const row of SCHEDULE_MATRIX) {
      it(`${row.id} -> ${row.diagnosticClass}`, () => {
        expect(diagnoseOutput(toSchedule(row))).to.deep.equal({
          outcome: row.diagnosticClass,
        });
      });
    }

    it("the A09 §6.1.1 invariant holds in BOTH directions", () => {
      for (const row of SCHEDULE_MATRIX) {
        const normative = classifyOutput(toSchedule(row)).outcome;
        const diagnostic = diagnoseOutput(toSchedule(row)).outcome;
        const diagnosedLive =
          diagnostic === DIAG_IMMEDIATE || diagnostic === DIAG_FUTURE;
        expect(diagnosedLive, `${row.id} live <-> live`).to.equal(
          normative === LIVE
        );
        expect(diagnostic === DIAG_ZERO, `${row.id} zero <-> zero`).to.equal(
          normative === INACTIVE_FACE
        );
      }
    });

    it("both live subclasses map onto the one normative class", () => {
      expect(diagnoseOutput(toSchedule(rowById("S04"))).outcome).to.equal(
        DIAG_IMMEDIATE
      );
      expect(diagnoseOutput(toSchedule(rowById("S06"))).outcome).to.equal(
        DIAG_FUTURE
      );
      expect(classifyOutput(toSchedule(rowById("S04"))).outcome).to.equal(LIVE);
      expect(classifyOutput(toSchedule(rowById("S06"))).outcome).to.equal(LIVE);
    });

    it("swapping the diagnostic subclass changes no count", () => {
      // The behavioural face of the non-interference rule: P02 and P03 differ
      // ONLY in the diagnostic subclass of their live slot, and both count 1.
      // P04 and P05 likewise both count 2.
      expect(nOutPos(toPair(PAIR_MATRIX[1]))).to.deep.equal(
        nOutPos(toPair(PAIR_MATRIX[2]))
      );
      expect(nOutPos(toPair(PAIR_MATRIX[3]))).to.deep.equal(
        nOutPos(toPair(PAIR_MATRIX[4]))
      );
    });
  });

  // ── R9-05 ───────────────────────────────────────────────────────────────────

  describe("R9-05 the classifier keys on v_o > 0 ALONE", () => {
    it("three rows with one v and different g0 and m share one class", () => {
      // S02 (g0 = 7, m = 0), S06 (g0 = 0, m = 1) and S07 (g0 = 0, m = 2) all
      // have v = 7. g0, m and knot presence all move; the class does not.
      for (const id of ["S02", "S06", "S07"]) {
        const row = rowById(id);
        expect(row.v, id).to.equal(7n);
        expect(classifyOutput(toSchedule(row)).outcome, id).to.equal(LIVE);
      }
      expect(rowById("S02").g0).to.not.equal(rowById("S06").g0);
      expect(rowById("S06").m).to.not.equal(rowById("S07").m);
    });

    it("g0 = 0 alone does NOT make an output inactive", () => {
      // The rule "g0 == 0 => non-insert" is NON-CONFORMANT (EC-13). S01 and S06
      // share g0 = 0 and classify differently, so g0 is not the predicate.
      expect(rowById("S01").g0).to.equal(0n);
      expect(rowById("S06").g0).to.equal(0n);
      expect(classifyOutput(toSchedule(rowById("S01"))).outcome).to.equal(
        INACTIVE_FACE
      );
      expect(classifyOutput(toSchedule(rowById("S06"))).outcome).to.equal(LIVE);
    });

    it("m alone does NOT decide the class either", () => {
      // S03 (m = 0) is live and S01 (m = 0) is not; S06 (m = 1) is live. The
      // leading run is not the predicate any more than g0 is.
      expect(rowById("S01").m).to.equal(rowById("S03").m);
      expect(classifyOutput(toSchedule(rowById("S01"))).outcome).to.not.equal(
        classifyOutput(toSchedule(rowById("S03"))).outcome
      );
    });

    it("the class follows the value across the whole matrix", () => {
      for (const row of SCHEDULE_MATRIX) {
        if (row.terminal !== TV_OK) continue;
        const expected = (row.v as bigint) > 0n ? LIVE : INACTIVE_FACE;
        expect(classifyOutput(toSchedule(row)).outcome, row.id).to.equal(
          expected
        );
      }
    });
  });

  // ── R9-06 … R9-10 ───────────────────────────────────────────────────────────

  describe("R9-06/07/08/09/10 the ordered N_OUT = 2 truth table", () => {
    it("N_OUT is exactly 2 and the carrier is an ordered pair", () => {
      expect(PSR1_V1_N_OUT).to.equal(2);
      expect(ORACLE_N_OUT).to.equal(2);
      expect(toPair(PAIR_MATRIX[0]).length).to.equal(2);
    });

    for (const pair of PAIR_MATRIX) {
      it(`${pair.id} -> ${pair.outcome}${
        pair.count === null ? "" : ` n_out_pos = ${pair.count}`
      }`, () => {
        const expected =
          pair.count === null
            ? { outcome: pair.outcome }
            : { outcome: pair.outcome, nOutPos: pair.count };
        expect(nOutPos(toPair(pair))).to.deep.equal(expected);
      });
    }

    it("R9-08 n_out_pos = 0 is ACCEPTED, not a refusal", () => {
      // NEM §9.1 fixes the range as [0, N_OUT]; A09's vector V08b pins the zero
      // case as accepted explicitly.
      const result = nOutPos(toPair(PAIR_MATRIX[0]));
      expect(result).to.deep.equal({ outcome: OUT_OK, nOutPos: 0 });
      expect(result.outcome).to.not.equal(OUT_PREFIX_VIOLATION);
      expect(result.outcome).to.not.equal(TV_WRAP);
    });

    it("R9-09 and R9-10 the counts 1 and 2 are both reached", () => {
      expect(nOutPos(toPair(PAIR_MATRIX[1]))).to.deep.equal({
        outcome: OUT_OK,
        nOutPos: 1,
      });
      expect(nOutPos(toPair(PAIR_MATRIX[3]))).to.deep.equal({
        outcome: OUT_OK,
        nOutPos: 2,
      });
    });

    it("every count returned lies in {0, 1, 2}", () => {
      for (const pair of PAIR_MATRIX) {
        const result = nOutPos(toPair(pair));
        if (result.outcome !== OUT_OK) continue;
        expect([0, 1, 2], pair.id).to.contain(result.nOutPos);
      }
    });

    it("the count uses classifyOutput rather than inspecting slots", () => {
      // A future-only live slot and an immediate live slot are indistinguishable
      // to the count, which is exactly what keying on the normative class means.
      expect(nOutPos(toPair(PAIR_MATRIX[2]))).to.deep.equal({
        outcome: OUT_OK,
        nOutPos: 1,
      });
    });
  });

  // ── R9-07 ───────────────────────────────────────────────────────────────────

  describe("R9-07 a live slot after an inactive one refuses", () => {
    it("[inactive, live] -> OUT_PREFIX_VIOLATION with no count", () => {
      const result = nOutPos(toPair(PAIR_MATRIX[5]));
      expect(result).to.deep.equal({ outcome: OUT_PREFIX_VIOLATION });
      expect(Object.keys(result)).to.deep.equal(["outcome"]);
      expect(result).to.not.have.property("nOutPos");
    });

    it("the same two schedules in the other order are accepted", () => {
      // P02 is exactly P06 reversed, so the refusal is about ORDER and not about
      // either schedule being unacceptable in itself.
      expect(PAIR_MATRIX[1].first).to.equal(PAIR_MATRIX[5].second);
      expect(PAIR_MATRIX[1].second).to.equal(PAIR_MATRIX[5].first);
      expect(nOutPos(toPair(PAIR_MATRIX[1])).outcome).to.equal(OUT_OK);
      expect(nOutPos(toPair(PAIR_MATRIX[5])).outcome).to.equal(
        OUT_PREFIX_VIOLATION
      );
    });
  });

  // ── the dependency refusal ──────────────────────────────────────────────────

  describe("nOutPos surfaces its dependency's refusal without a partial count", () => {
    for (const pair of PAIR_MATRIX) {
      if (pair.outcome !== TV_WRAP) continue;
      it(`${pair.id} -> TERMINAL_VALUE_WRAP`, () => {
        const result = nOutPos(toPair(pair));
        expect(result).to.deep.equal({ outcome: TV_WRAP });
        expect(Object.keys(result)).to.deep.equal(["outcome"]);
        expect(result).to.not.have.property("nOutPos");
      });
    }

    it("no new refusal identity is invented for a wrapping slot", () => {
      // The already-frozen row-3 identity is surfaced verbatim; there is no
      // OUT_SLOT_WRAP and no other per-slot name.
      for (const pair of PAIR_MATRIX) {
        const outcome = nOutPos(toPair(pair)).outcome;
        expect([OUT_OK, OUT_PREFIX_VIOLATION, TV_WRAP], pair.id).to.contain(
          outcome
        );
      }
    });

    it("a wrapping slot dominates a prefix violation", () => {
      // P09 is [inactive, wrap]: the second slot has no class to place in a
      // prefix at all, so the dependency refusal is what surfaces.
      expect(nOutPos(toPair(PAIR_MATRIX[8])).outcome).to.equal(TV_WRAP);
    });
  });

  // ── R9-11 ───────────────────────────────────────────────────────────────────

  describe("R9-11 insertionCount === nOutPos, identically", () => {
    for (const pair of PAIR_MATRIX) {
      it(`${pair.id} agrees on both doors`, () => {
        const outputs = toPair(pair);
        expect(insertionCount(outputs)).to.deep.equal(nOutPos(outputs));
      });
    }

    it("the agreement includes every refusal arm", () => {
      for (const pair of PAIR_MATRIX) {
        if (pair.outcome === OUT_OK) continue;
        const outputs = toPair(pair);
        expect(insertionCount(outputs), pair.id).to.deep.equal({
          outcome: pair.outcome,
        });
        expect(insertionCount(outputs), pair.id).to.deep.equal(
          nOutPos(outputs)
        );
      }
    });

    it("both refusal arms and all three counts are exercised", () => {
      // Without this the identity claim could hold vacuously on one arm.
      const outcomes = PAIR_MATRIX.map((pair) => pair.outcome);
      expect(outcomes).to.contain(OUT_OK);
      expect(outcomes).to.contain(OUT_PREFIX_VIOLATION);
      expect(outcomes).to.contain(TV_WRAP);
      const counts = PAIR_MATRIX.map((pair) => pair.count);
      expect(counts).to.contain(0);
      expect(counts).to.contain(1);
      expect(counts).to.contain(2);
    });
  });

  // ── R9-12 ───────────────────────────────────────────────────────────────────

  describe("R9-12 no physical insertion and no state mutation — SG-1", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expectModuleRegionSound();
    });

    it("no filesystem writer or tree-insertion construct occurs", () => {
      // BOUNDED. A finite needle list over one file. It does not prove that no
      // mutation could be expressed by other means; physical insertion being
      // B06/B11/B12 work is an authority fact, not a fact this guard settles.
      for (const needle of SG1_PHYSICAL_NEEDLES) {
        expect(strippedModuleSource, needle).to.not.contain(needle);
      }
    });

    it("no needle can false-match a required checkpoint 7 identifier", () => {
      // The guard would be worthless — and would refuse conforming source — if a
      // needle were a substring of a name the module MUST contain.
      for (const needle of SG1_PHYSICAL_NEEDLES) {
        expect(needle.length, needle).to.be.greaterThan(1);
        for (const name of REQUIRED_MODULE_NAMES) {
          expect(name.includes(needle), `${needle} in ${name}`).to.equal(false);
        }
      }
    });

    it("counting the outputs mutates neither of them", () => {
      const first = toSchedule(rowById("S04"));
      const second = toSchedule(rowById("S06"));
      const snapshot = JSON.stringify([first, second], (_key, value) =>
        typeof value === "bigint" ? value.toString() : value
      );
      nOutPos([first, second]);
      insertionCount([first, second]);
      const after = JSON.stringify([first, second], (_key, value) =>
        typeof value === "bigint" ? value.toString() : value
      );
      expect(after).to.equal(snapshot);
    });

    it("no result carries a tree, writer, marker or publication surface", () => {
      for (const pair of PAIR_MATRIX) {
        const result = nOutPos(toPair(pair));
        for (const forbidden of [
          "tree",
          "root",
          "leaf",
          "leaves",
          "inserted",
          "insertions",
          "writer",
          "marker",
          "published",
          "account",
        ]) {
          expect(result, `${pair.id}.${forbidden}`).to.not.have.property(
            forbidden
          );
        }
      }
    });
  });

  // ── R9-13 ───────────────────────────────────────────────────────────────────

  describe("R9-13 DATA_PREDICATES_ONLY — SG-2", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expectModuleRegionSound();
    });

    it("the module constructs no provenance brand or capability token", () => {
      for (const needle of SG2_BRAND_NEEDLES) {
        expect(strippedModuleSource, needle).to.not.contain(needle);
      }
    });

    it("no brand needle can false-match a required identifier", () => {
      for (const needle of SG2_BRAND_NEEDLES) {
        expect(needle.length, needle).to.be.greaterThan(1);
        for (const name of REQUIRED_MODULE_NAMES) {
          expect(name.includes(needle), `${needle} in ${name}`).to.equal(false);
        }
      }
    });

    it("every result is a plain inert record with no symbol keys", () => {
      for (const row of SCHEDULE_MATRIX) {
        const schedule = toSchedule(row);
        const results: readonly object[] = [
          terminalValue(schedule),
          classifyOutput(schedule),
          diagnoseOutput(schedule),
          nOutPos([schedule, schedule]),
          insertionCount([schedule, schedule]),
        ];
        for (const result of results) {
          expect(Object.getPrototypeOf(result), row.id).to.equal(
            Object.prototype
          );
          expect(Object.getOwnPropertySymbols(result), row.id).to.deep.equal(
            []
          );
        }
      }
    });

    it("holding a schedule establishes nothing about a transition", () => {
      // The carrier is plain data: no kind field, no brand, no constructor.
      const schedule = toSchedule(rowById("S05"));
      expect(Object.getPrototypeOf(schedule)).to.equal(Object.prototype);
      expect(Object.keys(schedule).sort()).to.deep.equal(["g0", "slots"]);
      expect(schedule).to.not.have.property("kind");
      expect(schedule).to.not.have.property("brand");
    });
  });

  // ── R9-14 ───────────────────────────────────────────────────────────────────

  describe("R9-14 no later-batch authority creep — SG-5", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expectModuleRegionSound();
    });

    it("no later-batch identifier occurs in the module", () => {
      for (const needle of SG5_LATER_BATCH_NEEDLES) {
        expect(strippedModuleSource, needle).to.not.contain(needle);
      }
    });

    it("no later-batch needle can false-match a required identifier", () => {
      for (const needle of SG5_LATER_BATCH_NEEDLES) {
        expect(needle.length, needle).to.be.greaterThan(1);
        for (const name of REQUIRED_MODULE_NAMES) {
          expect(name.includes(needle), `${needle} in ${name}`).to.equal(false);
        }
      }
    });

    it("the module imports no checkpoint other than checkpoint 1", () => {
      const specifiers = uniqueSorted(moduleSpecifiers(strippedModuleSource));
      for (const forbidden of [
        "./clause_validity",
        "./leaf_commitment",
        "./consumed_successor_stages",
        "./nullifier_identity",
        "./atom_encoding_gates",
        "./hfold",
        "./hfold_params",
        "./vector_emitter",
      ]) {
        expect(specifiers, forbidden).to.not.contain(forbidden);
      }
    });

    it("no door returns an aggregate transition verdict", () => {
      const outputs = toPair(PAIR_MATRIX[3]);
      const result = nOutPos(outputs);
      for (const forbidden of [
        "valid",
        "isValid",
        "eligible",
        "conserved",
        "proof",
        "membership",
        "provenance",
      ]) {
        expect(result, forbidden).to.not.have.property(forbidden);
      }
      expect(Object.keys(result).sort()).to.deep.equal(["nOutPos", "outcome"]);
    });
  });

  // ── R9-15 ───────────────────────────────────────────────────────────────────

  describe("R9-15 exactly one terminal-value kernel — SG-3", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expectModuleRegionSound();
    });

    it("the raw V_MAX token occurs in the module EXACTLY twice", () => {
      // Occurrence 1 is the named import, which SG-4 pins structurally below;
      // occurrence 2 is the sole non-import use, `terminalValue`'s bound
      // comparison. With occurrence 1 fixed, the count fixes occurrence 2, so no
      // classifier compares the bound directly.
      //
      // BOUNDED POLICY GUARD, NOT A UNIVERSAL PROOF: it does not establish that
      // an equivalent bound could not be rewritten with a different literal or
      // expression. It needs no parser and no AST.
      expect(countOccurrences(strippedModuleSource, "PSR1_V1_V_MAX")).to.equal(
        2
      );
    });

    it("row 9 tracks row 3's arm exactly, on every pinned row", () => {
      // The behavioural face of the same claim: the classifiers refuse when and
      // only when the terminal value refuses, which a second kernel could not
      // guarantee.
      for (const row of SCHEDULE_MATRIX) {
        const schedule = toSchedule(row);
        const wrapped = terminalValue(schedule).outcome === TV_WRAP;
        expect(
          classifyOutput(schedule).outcome === TV_WRAP,
          `${row.id} classify`
        ).to.equal(wrapped);
        expect(
          diagnoseOutput(schedule).outcome === TV_WRAP,
          `${row.id} diagnose`
        ).to.equal(wrapped);
      }
    });
  });

  // ── SG-4 ────────────────────────────────────────────────────────────────────

  describe("SG-4 the module's import graph is exactly { ./successor_normalization }", () => {
    it("positive control: the extracted specifier set is non-empty", () => {
      expectModuleRegionSound();
      expect(moduleSpecifiers(strippedModuleSource).length).to.be.greaterThan(
        0
      );
    });

    it("the structurally extracted specifier set is exactly checkpoint 1", () => {
      // The extractor returns PARSED SPECIFIER STRINGS. `Object.keys(module)` is
      // not used here — it proves exports, never imports, and the two
      // measurements are kept apart.
      expect(
        uniqueSorted(moduleSpecifiers(strippedModuleSource))
      ).to.deep.equal(["./successor_normalization"]);
    });

    it("the named specifiers taken from it are exactly the two numerals", () => {
      const clause =
        /\bimport\s*\{([^}]*)\}\s*from\s*["'`]\.\/successor_normalization["'`]/.exec(
          strippedModuleSource
        );
      expect(clause, "the checkpoint 1 import clause").to.not.equal(null);
      const named = uniqueSorted(
        (clause as RegExpExecArray)[1]
          .split(",")
          .map((entry) => entry.trim().replace(/\s+as\s+[\s\S]*$/, ""))
          .filter((entry) => entry.length > 0)
      );
      expect(named).to.deep.equal(["PSR1_V1_K", "PSR1_V1_V_MAX"]);
    });

    it("no dynamic import, require or re-export exists", () => {
      expect(strippedModuleSource).to.not.match(/\brequire\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bimport\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bexport\s+\*/);
      expect(strippedModuleSource).to.not.match(/\bexport\s*\{/);
    });
  });

  // ── R9-16 ───────────────────────────────────────────────────────────────────

  describe("R9-16 OUT_PREFIX_VIOLATION is not C3", () => {
    it("the two identities are different strings", () => {
      // NEM §4.2: "THE TWO PADDING CONCEPTS ARE DIFFERENT OBJECTS AT DIFFERENT
      // LAYERS. THEY MUST NEVER BE MIXED, SHARED, OR IMPLEMENTED BY ONE
      // CONSTANT."
      expect(OUT_PREFIX_VIOLATION).to.not.equal(CP2_C3_PADDING_REFUSAL);
    });

    it("a prefix violation occurs between two C1-C6-canonical schedules", () => {
      // The decisive witness. Both members of P06 satisfy C3 individually — each
      // is a canonical schedule inside one G — yet the ORDERED PAIR refuses at
      // the transition layer. A shared constant could not produce that.
      const pair = PAIR_MATRIX[5];
      for (const id of [pair.first, pair.second]) {
        const verdicts = evaluateCandidateClauseValidity(
          toCandidate(rowById(id))
        ).clauses;
        expect(verdicts.C3, `${id} C3`).to.equal(true);
        expect(verdicts.C1, `${id} C1`).to.equal(true);
      }
      expect(nOutPos(toPair(pair)).outcome).to.equal(OUT_PREFIX_VIOLATION);
    });

    it("the checkpoint introduces exactly the two frozen refusal identities", () => {
      const seen = new Set<string>();
      for (const row of SCHEDULE_MATRIX) {
        const schedule = toSchedule(row);
        seen.add(terminalValue(schedule).outcome);
        seen.add(classifyOutput(schedule).outcome);
        seen.add(diagnoseOutput(schedule).outcome);
      }
      for (const pair of PAIR_MATRIX) {
        seen.add(nOutPos(toPair(pair)).outcome);
      }
      expect(Array.from(seen).sort()).to.deep.equal([
        "ALL_ZERO_INACTIVE",
        "ALL_ZERO_INACTIVE_FACE",
        "LIVE_FUTURE_ONLY",
        "LIVE_IMMEDIATE",
        "OUT_POS_OK",
        "OUT_PREFIX_VIOLATION",
        "SEMANTIC_LIVE_OUTPUT",
        "TERMINAL_VALUE_OK",
        "TERMINAL_VALUE_WRAP",
      ]);
    });
  });

  // ── B03 accounting ──────────────────────────────────────────────────────────

  describe("B03 real-source closure accounting", () => {
    it("this suite records NOT_APPLICABLE_TO_CHECKPOINT_7", () => {
      // A POSITIVE containment check on this file, which is self-reference safe:
      // it asserts the token is PRESENT, exactly as checkpoints 4, 5 and 6 do.
      const raw = fs.readFileSync(SUITE_PATH, "utf8");
      expect(raw).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_7");
    });

    it("the README records this checkpoint as rows 3 and 9 only", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      for (const phrase of [
        "row 3 and row 9 only",
        "the terminal value is OBSERVABLE",
        "`terminalValue` is the single row-3 kernel",
        "row 9 CALLS it",
        "keys on `v_o > 0` ALONE",
        "the diagnostic class feeds no normative decision",
      ]) {
        expect(flowed, phrase).to.contain(phrase);
      }
    });

    it("the README records the count contract", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      for (const phrase of [
        "N_OUT = 2",
        "n_out_pos in {0, 1, 2}",
        "n_out_pos = 0 is ACCEPTED",
        "`insertionCount` === `nOutPos`, identically",
        "a PURE DERIVED COUNT",
        "no physical insertion",
      ]) {
        expect(flowed, phrase).to.contain(phrase);
      }
    });

    it("the README records the checkpoint 7 exclusions", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      for (const phrase of [
        "DATA_PREDICATES_ONLY",
        "mutates no state",
        "no provenance",
        "no BIND",
      ]) {
        expect(flowed, phrase).to.contain(phrase);
      }
    });

    it("the README carries the full ownership ledger", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      for (const phrase of [
        "CP1 -> rows 2, 12",
        "CP2 -> rows 4, 5, 11-PART-2",
        "CP3 -> rows 1, 6, 7",
        "CP4 -> row 13",
        "CP5 -> row 8",
        "CP6 -> rows 10, 11-PART-1",
        "this checkpoint -> rows 3, 9",
        "13 of 13 owned",
      ]) {
        expect(flowed, phrase).to.contain(phrase);
      }
    });

    it("the README separates B03 real-source closure from PSR-1 completion", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      expect(flowed).to.contain(
        "every §4.1 responsibility now has a real executable owner"
      );
      expect(flowed).to.contain(
        "B03 real-source closure is NOT PSR-1 completion"
      );
      expect(flowed).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_7");
    });

    it("the README still never claims a parent B03 blocker is closed", () => {
      // The inherited discipline: EVERY occurrence of the closure label in the
      // README is a NEGATED one, and this checkpoint adds no bare claim.
      const occurrences = countOccurrences(readmeText, "CLOSED_FOR_B03");
      expect(occurrences).to.be.greaterThan(0);
      const negated = (readmeText.match(/never `CLOSED_FOR_B03`/g) ?? [])
        .length;
      expect(negated).to.equal(occurrences);
    });

    it("the suite is registered so that it actually runs", () => {
      // package.json's test:zk-indexer is an explicit file list, not a glob.
      const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
      const script: string = pkg.scripts["test:zk-indexer"];
      expect(script).to.contain(SUITE_PATH);
    });
  });
});
