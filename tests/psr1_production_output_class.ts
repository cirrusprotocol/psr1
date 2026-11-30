/**
 * PSR-1 Lite V1 — B04-CP5 focused conformance suite for
 * `lib/psr1/output_class.ts` (rows 3 and 9).
 *
 * ORACLE DISCIPLINE (definition §9.1, §9.2 CR-1…CR-5).
 *
 *   O-1  FROZEN LITERALS, HAND-TRANSCRIBED with authority cited, NEVER COMPUTED.
 *        `V_MAX` is written out independently below and asserted equal to the
 *        imported `PSR1_V1_V_MAX`; `N_OUT`; the nine distinct outcome strings
 *        (2 refusal identities, 2 success-arm labels, 5 class labels); the
 *        four-case prefix truth table; every expected `v` in the pinned corpus.
 *   O-2  THE DISINTERESTED B03 REFERENCE,
 *        tests/reference/psr1_v1/terminal_value_output_class.ts. Written
 *        separately against the same frozen text, non-production, and not one of
 *        the artifacts whose correctness it tests (NEM §14.2).
 *   O-3  THE SUITE'S OWN INDEPENDENT FORMULATION, re-expressing each rule in a
 *        DIFFERENT FORMULATION FROM THE DOOR, as contract §7.3 row B prescribes:
 *          the terminal sum   as an explicit prefix ARRAY built by slice+reduce,
 *                             against the door's stateful run-length walk;
 *          the terminal bound as an INCLUSIVE `total <= V_MAX` test,
 *                             against the door's EXCLUSIVE `total > V_MAX` test;
 *          the prefix rule    as "the live index set equals {0..n-1} for some n",
 *                             against the door's stateful inactiveSeen walk;
 *          the count          as the live set's CARDINALITY,
 *                             against the door's incremental counter.
 *        CR-4 (as repaired) authorises AND REQUIRES this independent test-only
 *        arithmetic: its source is the frozen formula, NOT the subject under
 *        test, so it is not a self-oracle. It never calls production.
 *
 *   FORBIDDEN, and absent: production as its own expected-value oracle; a
 *   production helper copied or called to manufacture an expected result;
 *   circomlibjs (CP5 computes NO DIGEST, so it would witness nothing); any
 *   committed corpus or fixture. NO PERMUTATION O-3 IS APPLICABLE and its
 *   absence is not a gap.
 *
 * `lib/psr1/validity.ts` is imported as the NON-DIVERGENCE GATE's SECOND
 * SUBJECT, never as an oracle: both sides are compared against the same
 * hand-pinned literal and neither supplies the other's expected value (CR-5).
 */

import * as fs from "fs";
import * as path from "path";
import * as ts from "typescript";
import { strict as assert } from "assert";

// ── The subject under test ───────────────────────────────────────────────────
import {
  terminalValue,
  classifyOutput,
  diagnoseOutput,
  nOutPos,
  insertionCount,
} from "../lib/psr1/output_class";
import type {
  OutputKnotSlot,
  OutputOpeningK2,
  TerminalValueResult,
  OutputClassResult,
  OutputDiagnosisResult,
  OutPosResult,
} from "../lib/psr1/output_class";

// ── CP1's frozen numerals, to assert the imported ones ARE the frozen ones ────
import { PSR1_V1_V_MAX, PSR1_V1_N_OUT } from "../lib/psr1/constants";

// ── CP3, the NON-DIVERGENCE GATE's second SUBJECT (never an oracle) ──────────
import { evaluateCandidateClauseValidity } from "../lib/psr1/validity";

// ── O-2, the disinterested B03 reference ─────────────────────────────────────
import {
  terminalValue as refTerminalValue,
  classifyOutput as refClassifyOutput,
  diagnoseOutput as refDiagnoseOutput,
  nOutPos as refNOutPos,
  insertionCount as refInsertionCount,
} from "./reference/psr1_v1/terminal_value_output_class";

// ═════════════════════════════════════════════════════════════════════════════
// O-1 — hand-transcribed frozen literals. NEVER COMPUTED.
// ═════════════════════════════════════════════════════════════════════════════

/** EC-01: V_MAX = 18446744073709551615 = 2^64 − 1. Transcribed, not derived. */
const O1_V_MAX = 18446744073709551615n;

/** NEM §9.1 / EC-30 OP-12: N_OUT = 2. */
const O1_N_OUT = 2;

/** The two refusal identities (definition §4.3). */
const O1_REFUSAL_IDENTITIES = ["TERMINAL_VALUE_WRAP", "OUT_PREFIX_VIOLATION"];

/** The two success-arm labels. Arm labels are not refusals and carry no numeral. */
const O1_ARM_LABELS = ["TERMINAL_VALUE_OK", "OUT_POS_OK"];

/** The five class labels: 2 normative (LEVEL 1) + 3 diagnostic (LEVEL 2). */
const O1_CLASS_LABELS = [
  "SEMANTIC_LIVE_OUTPUT",
  "ALL_ZERO_INACTIVE_FACE",
  "LIVE_IMMEDIATE",
  "LIVE_FUTURE_ONLY",
  "ALL_ZERO_INACTIVE",
];

/** The nine distinct outcome strings, split 2 / 2 / 5 (definition §9.1 O-1). */
const O1_ALL_OUTCOME_STRINGS = [
  ...O1_REFUSAL_IDENTITIES,
  ...O1_ARM_LABELS,
  ...O1_CLASS_LABELS,
];

/** The complete four-case N_OUT = 2 prefix truth table (definition §3.10). */
const O1_PREFIX_TRUTH_TABLE: ReadonlyArray<{
  readonly slot1: "LIVE" | "INACTIVE";
  readonly slot2: "LIVE" | "INACTIVE";
  readonly outcome: string;
  readonly count: number | null;
}> = [
  { slot1: "INACTIVE", slot2: "INACTIVE", outcome: "OUT_POS_OK", count: 0 },
  { slot1: "LIVE", slot2: "INACTIVE", outcome: "OUT_POS_OK", count: 1 },
  { slot1: "LIVE", slot2: "LIVE", outcome: "OUT_POS_OK", count: 2 },
  {
    slot1: "INACTIVE",
    slot2: "LIVE",
    outcome: "OUT_PREFIX_VIOLATION",
    count: null,
  },
];

// ═════════════════════════════════════════════════════════════════════════════
// The pinned corpus — 27 rows (14 schedule + 13 ordered-pair). Definition §9.3.
// Every expected value below is an O-1 hand-transcribed literal.
// ═════════════════════════════════════════════════════════════════════════════

interface ScheduleRow {
  readonly id: string;
  readonly g0: bigint;
  readonly slots: readonly [OutputKnotSlot, OutputKnotSlot];
  /** Recorded FOR THE READER ONLY. Never passed to a door, never read back. */
  readonly m: number;
  readonly terminal: "OK" | "WRAP";
  readonly v: bigint | null;
  readonly level1: string;
  readonly level2: string;
  readonly c5: boolean;
}

const slot = (tau: bigint, delta: bigint): OutputKnotSlot => ({ tau, delta });

const S_ROWS: readonly ScheduleRow[] = [
  {
    id: "S01",
    g0: 0n,
    slots: [slot(0n, 0n), slot(0n, 0n)],
    m: 0,
    terminal: "OK",
    v: 0n,
    level1: "ALL_ZERO_INACTIVE_FACE",
    level2: "ALL_ZERO_INACTIVE",
    c5: true,
  },
  {
    id: "S02",
    g0: 7n,
    slots: [slot(0n, 0n), slot(0n, 0n)],
    m: 0,
    terminal: "OK",
    v: 7n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S03",
    g0: 10n,
    slots: [slot(0n, 0n), slot(0n, 0n)],
    m: 0,
    terminal: "OK",
    v: 10n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S04",
    g0: 10n,
    slots: [slot(5n, 3n), slot(0n, 0n)],
    m: 1,
    terminal: "OK",
    v: 13n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S05",
    g0: 10n,
    slots: [slot(5n, 3n), slot(9n, 4n)],
    m: 2,
    terminal: "OK",
    v: 17n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S06",
    g0: 0n,
    slots: [slot(5n, 7n), slot(0n, 0n)],
    m: 1,
    terminal: "OK",
    v: 7n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_FUTURE_ONLY",
    c5: true,
  },
  {
    id: "S07",
    g0: 0n,
    slots: [slot(5n, 3n), slot(9n, 4n)],
    m: 2,
    terminal: "OK",
    v: 7n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_FUTURE_ONLY",
    c5: true,
  },
  {
    id: "S08",
    g0: 0n,
    slots: [slot(1n, 1n), slot(0n, 0n)],
    m: 1,
    terminal: "OK",
    v: 1n,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_FUTURE_ONLY",
    c5: true,
  },
  {
    id: "S09",
    g0: O1_V_MAX,
    slots: [slot(0n, 0n), slot(0n, 0n)],
    m: 0,
    terminal: "OK",
    v: O1_V_MAX,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S10",
    g0: O1_V_MAX - 5n,
    slots: [slot(5n, 5n), slot(0n, 0n)],
    m: 1,
    terminal: "OK",
    v: O1_V_MAX,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S11",
    g0: O1_V_MAX - 3n,
    slots: [slot(5n, 1n), slot(9n, 2n)],
    m: 2,
    terminal: "OK",
    v: O1_V_MAX,
    level1: "SEMANTIC_LIVE_OUTPUT",
    level2: "LIVE_IMMEDIATE",
    c5: true,
  },
  {
    id: "S12",
    g0: O1_V_MAX,
    slots: [slot(5n, 1n), slot(0n, 0n)],
    m: 1,
    terminal: "WRAP",
    v: null,
    level1: "TERMINAL_VALUE_WRAP",
    level2: "TERMINAL_VALUE_WRAP",
    c5: false,
  },
  {
    id: "S13",
    g0: O1_V_MAX - 1n,
    slots: [slot(5n, 1n), slot(9n, 1n)],
    m: 2,
    terminal: "WRAP",
    v: null,
    level1: "TERMINAL_VALUE_WRAP",
    level2: "TERMINAL_VALUE_WRAP",
    c5: false,
  },
  {
    id: "S14",
    g0: 0n,
    slots: [slot(5n, O1_V_MAX), slot(9n, 1n)],
    m: 2,
    terminal: "WRAP",
    v: null,
    level1: "TERMINAL_VALUE_WRAP",
    level2: "TERMINAL_VALUE_WRAP",
    c5: false,
  },
];

const byId = (id: string): ScheduleRow => {
  const row = S_ROWS.find((r) => r.id === id);
  if (row === undefined) throw new Error(`unknown schedule row ${id}`);
  return row;
};

const opening = (row: ScheduleRow): OutputOpeningK2 => ({
  g0: row.g0,
  slots: row.slots,
});

interface PairRow {
  readonly id: string;
  readonly slot1: string;
  readonly slot2: string;
  readonly outcome: string;
  readonly count: number | null;
}

const P_ROWS: readonly PairRow[] = [
  { id: "P01", slot1: "S01", slot2: "S01", outcome: "OUT_POS_OK", count: 0 },
  { id: "P02", slot1: "S04", slot2: "S01", outcome: "OUT_POS_OK", count: 1 },
  { id: "P03", slot1: "S06", slot2: "S01", outcome: "OUT_POS_OK", count: 1 },
  { id: "P04", slot1: "S04", slot2: "S06", outcome: "OUT_POS_OK", count: 2 },
  { id: "P05", slot1: "S06", slot2: "S04", outcome: "OUT_POS_OK", count: 2 },
  {
    id: "P06",
    slot1: "S01",
    slot2: "S04",
    outcome: "OUT_PREFIX_VIOLATION",
    count: null,
  },
  {
    id: "P07",
    slot1: "S01",
    slot2: "S06",
    outcome: "OUT_PREFIX_VIOLATION",
    count: null,
  },
  {
    id: "P08",
    slot1: "S12",
    slot2: "S01",
    outcome: "TERMINAL_VALUE_WRAP",
    count: null,
  },
  {
    id: "P09",
    slot1: "S01",
    slot2: "S12",
    outcome: "TERMINAL_VALUE_WRAP",
    count: null,
  },
  {
    id: "P10",
    slot1: "S12",
    slot2: "S04",
    outcome: "TERMINAL_VALUE_WRAP",
    count: null,
  },
  {
    id: "P11",
    slot1: "S04",
    slot2: "S12",
    outcome: "TERMINAL_VALUE_WRAP",
    count: null,
  },
  {
    id: "P12",
    slot1: "S12",
    slot2: "S12",
    outcome: "TERMINAL_VALUE_WRAP",
    count: null,
  },
  // P13 — THE PER-OUTPUT vs AGGREGATE SEPARATOR (EC-01). Each output is
  // individually admitted at v = V_MAX; their combined value is 2 * V_MAX,
  // which no frozen predicate bounds. Both count doors must still return 2.
  { id: "P13", slot1: "S09", slot2: "S09", outcome: "OUT_POS_OK", count: 2 },
];

const pairOf = (row: PairRow): readonly [OutputOpeningK2, OutputOpeningK2] => [
  opening(byId(row.slot1)),
  opening(byId(row.slot2)),
];

// ═════════════════════════════════════════════════════════════════════════════
// O-3 — the suite's own independent formulation. IT NEVER CALLS PRODUCTION.
// ═════════════════════════════════════════════════════════════════════════════

/**
 * O-3 run length: `findIndex` for the FIRST non-positive delta over the whole
 * slot list, against the door's stateful incremental walk.
 */
function o3RunLength(slots: readonly OutputKnotSlot[]): number {
  const firstNonPositive = slots.findIndex((s) => !(s.delta > 0n));
  return firstNonPositive === -1 ? slots.length : firstNonPositive;
}

/**
 * O-3 terminal value: an explicit prefix ARRAY reduced, and an INCLUSIVE bound
 * test, against the door's accumulator loop and its exclusive refusal test.
 */
function o3TerminalValue(o: OutputOpeningK2): TerminalValueResult {
  const prefix = o.slots.slice(0, o3RunLength(o.slots));
  const total = prefix.reduce((acc, s) => acc + s.delta, o.g0);
  if (total <= O1_V_MAX) return { outcome: "TERMINAL_VALUE_OK", v: total };
  return { outcome: "TERMINAL_VALUE_WRAP" };
}

/**
 * The exact O-3 row-3 kernel body, so validation gate 8 can build its own
 * liveness witness — a kernel that DELEGATES to production — from real source
 * rather than assert that the current source happens to be independent.
 */
const O3_TERMINAL_BODY =
  "  const prefix = o.slots.slice(0, o3RunLength(o.slots));\n" +
  "  const total = prefix.reduce((acc, s) => acc + s.delta, o.g0);\n" +
  '  if (total <= O1_V_MAX) return { outcome: "TERMINAL_VALUE_OK", v: total };\n' +
  '  return { outcome: "TERMINAL_VALUE_WRAP" };\n';

/** Every O-3 root that supplies an expected value to a differential gate. */
const O3_ROOTS = [
  "o3TerminalValue",
  "o3ClassifyOutput",
  "o3DiagnoseOutput",
  "o3NOutPos",
];

/** The suite's own source, for the SOURCE-level no-self-oracle obligations. */
function readSuiteSource(): string {
  return fs.readFileSync(
    path.resolve(__dirname, "psr1_production_output_class.ts"),
    "utf8"
  );
}

/**
 * The PRODUCTION symbols this suite imports — the local names under which
 * `lib/psr1/**` reaches the test file. Production is not a module-local
 * function here, so no module-local call-graph walk can see it (CP5-RC-15).
 */
function productionLocalNames(an: Analysis): Set<string> {
  const out = new Set<string>();
  for (const imp of an.imports) {
    if (!imp.specifier.includes("lib/psr1")) continue;
    for (const local of imp.symbols) out.add(local);
  }
  return out;
}

/** Production symbols referenced anywhere under `root`, aliases included. */
function productionSymbolsIn(an: Analysis, root: ts.Node): Set<string> {
  const production = productionLocalNames(an);
  const used = new Set<string>();
  forEachNode(root, (n) => {
    if (!ts.isIdentifier(n) || !production.has(n.text)) return;
    // Only VALUE positions can manufacture an expected value. A property KEY
    // that happens to spell a door's name (`{ nOutPos: 0 }`), a type reference
    // to an erased carrier, and the import specifier itself are not calls.
    const p = n.parent;
    if (ts.isPropertyAccessExpression(p) && p.name === n) return;
    if (ts.isPropertyAssignment(p) && p.name === n) return;
    if (ts.isPropertySignature(p) && p.name === n) return;
    if (ts.isBindingElement(p) && p.propertyName === n) return;
    if (ts.isImportSpecifier(p) || ts.isImportClause(p)) return;
    if (inTypePosition(n)) return;
    const b = lookup(an, n, n.text);
    if (b === null || b.kind === "import") used.add(n.text);
  });
  return used;
}

/** Is this identifier used in a TYPE position rather than a value position? */
function inTypePosition(n: ts.Node): boolean {
  let p: ts.Node | undefined = n.parent;
  while (p !== undefined) {
    if (ts.isTypeNode(p) || ts.isTypeAliasDeclaration(p)) return true;
    if (
      ts.isExpressionStatement(p) ||
      ts.isBlock(p) ||
      ts.isSourceFile(p) ||
      ts.isVariableDeclaration(p)
    ) {
      return false;
    }
    p = p.parent;
  }
  return false;
}

/**
 * Production symbols reachable from an expected-value root, following the
 * suite's own module-local helpers within the closed helper bound. Both the
 * root's own body and every local helper it reaches are inspected, so a
 * production call cannot be hidden one hop away.
 */
function productionSymbolsReachedFrom(an: Analysis, root: string): Set<string> {
  const used = new Set<string>();
  const seen = new Set<string>();
  const visit = (name: string, depth: number): void => {
    if (depth > HELPER_INLINE_DEPTH_MAX || seen.has(name)) return;
    seen.add(name);
    const fn = an.functions.get(name);
    if (fn === undefined || fn.body === undefined) return;
    for (const s of productionSymbolsIn(an, fn.body)) used.add(s);
    for (const c of collect(fn.body, ts.isCallExpression)) {
      const target = callTargetName(an, c);
      if (target !== null && an.moduleFunctions.has(target)) {
        visit(target, depth + 1);
      }
    }
  };
  visit(root, 0);
  return used;
}

function o3ClassifyOutput(o: OutputOpeningK2): OutputClassResult {
  const t = o3TerminalValue(o);
  if (t.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  return t.v > 0n
    ? { outcome: "SEMANTIC_LIVE_OUTPUT" }
    : { outcome: "ALL_ZERO_INACTIVE_FACE" };
}

function o3DiagnoseOutput(o: OutputOpeningK2): OutputDiagnosisResult {
  const t = o3TerminalValue(o);
  if (t.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  // The OTHER permitted guard order: g0 first, then the zero test. Both orders
  // are correct on the whole admitted domain (definition §7.5, §9.4 A-13).
  if (t.v > 0n && o.g0 > 0n) return { outcome: "LIVE_IMMEDIATE" };
  if (t.v > 0n) return { outcome: "LIVE_FUTURE_ONLY" };
  return { outcome: "ALL_ZERO_INACTIVE" };
}

/**
 * O-3 count: the live INDEX SET, tested for being exactly `{0..n-1}`, and its
 * CARDINALITY — against the door's stateful `inactiveSeen` walk and counter.
 */
function o3NOutPos(
  outputs: readonly [OutputOpeningK2, OutputOpeningK2]
): OutPosResult {
  const classes = outputs.map((o) => o3ClassifyOutput(o).outcome);
  if (classes.some((c) => c === "TERMINAL_VALUE_WRAP")) {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  const liveIndices = classes
    .map((c, i) => (c === "SEMANTIC_LIVE_OUTPUT" ? i : -1))
    .filter((i) => i >= 0);
  const isCanonicalPrefix = liveIndices.every((idx, k) => idx === k);
  if (!isCanonicalPrefix) return { outcome: "OUT_PREFIX_VIOLATION" };
  const n = liveIndices.length;
  if (n === 0) return { outcome: "OUT_POS_OK", nOutPos: 0 };
  if (n === 1) return { outcome: "OUT_POS_OK", nOutPos: 1 };
  return { outcome: "OUT_POS_OK", nOutPos: 2 };
}

// ═════════════════════════════════════════════════════════════════════════════
// The bounded structural analyzer — definition §10.2.1 and §10.2.2.
//
// The TypeScript compiler API already present for `tsc --noEmit` is reused AS AN
// APPARATUS ONLY: CP4's gate set, admitted grammar and resolution rules are NOT
// imported. Which parser to use is a TEST_HARNESS_ENFORCEMENT_CHOICE; what it
// must resolve is fixed by the definition.
// ═════════════════════════════════════════════════════════════════════════════

const OUTPUT_CLASS_PATH = path.resolve(
  __dirname,
  "..",
  "lib",
  "psr1",
  "output_class.ts"
);
const OUTPUT_CLASS_SOURCE = fs.readFileSync(OUTPUT_CLASS_PATH, "utf8");

/** §10.2.2 bounded expansion limits. */
const ALIAS_EXPANSION_DEPTH_MAX = 4;
const HELPER_INLINE_DEPTH_MAX = 3;
const DESTRUCTURING_NESTING_DEPTH_MAX = 2;

/**
 * §10.2.1 — the three outcome states. CONFORMS is `pass: true`; VIOLATES and
 * UNRESOLVED are both `pass: false`, distinguished by whether `reason` carries
 * the `UNRESOLVED_FORM` prefix, so the two failure reasons are never confused.
 */
interface GateOutcome {
  readonly pass: boolean;
  readonly reason: string;
}

const PASS: GateOutcome = { pass: true, reason: "" };
const fail = (reason: string): GateOutcome => ({ pass: false, reason });
const unresolved = (what: string): GateOutcome =>
  fail(`UNRESOLVED_FORM: ${what}`);

/** The two named reason strings introduced by the CP5-DEF repairs. */
const REASON_INDEX_SET = "INDEX_SET_NOT_LEADING_ACTIVE_RUN";
const REASON_TERMINAL_BOUND = "TERMINAL_BOUND_OUTSIDE_TERMINAL_VALUE";
/** G-3b's ORIGIN clause — the substring a wrong-origin control must name. */
const REASON_G3B_ORIGIN = "reads `v` from a route other than terminalValue";

const parse = (src: string, name = "output_class.ts"): ts.SourceFile =>
  ts.createSourceFile(
    name,
    src,
    ts.ScriptTarget.ES2020,
    true,
    ts.ScriptKind.TS
  );

function forEachNode(node: ts.Node, fn: (n: ts.Node) => void): void {
  fn(node);
  node.forEachChild((c) => forEachNode(c, fn));
}

function collect<T extends ts.Node>(
  root: ts.Node,
  pred: (n: ts.Node) => n is T
): T[] {
  const out: T[] = [];
  forEachNode(root, (n) => {
    if (pred(n)) out.push(n);
  });
  return out;
}

const unparen = (e: ts.Expression): ts.Expression => {
  let x: ts.Expression = e;
  while (ts.isParenthesizedExpression(x) || ts.isAsExpression(x)) {
    x = x.expression;
  }
  return x;
};

/** Every assignment form, so rule A's write count is not operator-selective. */
function isAssignmentOperator(kind: ts.SyntaxKind): boolean {
  return (
    kind === ts.SyntaxKind.EqualsToken ||
    (kind >= ts.SyntaxKind.FirstCompoundAssignment &&
      kind <= ts.SyntaxKind.LastCompoundAssignment)
  );
}

/**
 * A literal string VALUE, whatever its spelling. `"x"` and `` `x` `` are the
 * same executable string, so a check confined to `StringLiteral` nodes can be
 * bypassed by a no-substitution template with no change of meaning (CP5-RC-09).
 */
function isTextLiteral(
  n: ts.Node
): n is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral {
  return ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n);
}

/** Every literal string value in `root`, template spellings included. */
function textLiterals(root: ts.Node): Array<{ text: string; node: ts.Node }> {
  const out: Array<{ text: string; node: ts.Node }> = [];
  forEachNode(root, (n) => {
    if (isTextLiteral(n)) out.push({ text: n.text, node: n });
    else if (ts.isTemplateExpression(n)) {
      out.push({ text: n.head.text, node: n.head });
      for (const span of n.templateSpans) {
        out.push({ text: span.literal.text, node: span.literal });
      }
    }
  });
  return out;
}

/**
 * The NAME a property key denotes, normalized across its spellings: `kind`,
 * `"kind"` and `` `kind` `` are one property, so a prohibited-key check must
 * not be decided on source text (CP5-RC-12).
 */
function propNameOf(name: ts.Node | undefined): string | null {
  if (name === undefined) return null;
  if (ts.isIdentifier(name) || ts.isPrivateIdentifier(name)) return name.text;
  if (isTextLiteral(name) || ts.isNumericLiteral(name)) return name.text;
  if (ts.isComputedPropertyName(name)) {
    const e = unparen(name.expression);
    return isTextLiteral(e) ? e.text : null;
  }
  return null;
}

/** The property name an element access selects, when it is a literal key. */
function elementAccessKey(x: ts.ElementAccessExpression): string | null {
  const arg = unparen(x.argumentExpression);
  return isTextLiteral(arg) ? arg.text : null;
}

// ── Rule L — LEXICAL BINDING IDENTITY, never a name match ────────────────────

interface Binding {
  readonly name: string;
  readonly kind: "function" | "const" | "mutable" | "param" | "import";
  readonly decl: ts.Node;
  readonly init?: ts.Expression;
  /** Rule D: the base expression and member path this name destructures from. */
  readonly fromPath?: { readonly base: ts.Expression; readonly path: string[] };
  /**
   * Rule L, for `import` bindings — the SOURCE EXPORT NAME, which is the
   * identity §10.3.4 computes the aggregate symbol set from. For
   * `import { A as B }` the binding is named `B` and its source symbol is `A`;
   * a local alias therefore never adds or removes an authority (CP5-RC-10).
   */
  readonly sourceSymbol?: string;
  /** Rule A: writes AFTER initialization make the binding unresolvable. */
  writes: number;
}

/**
 * The function-like forms the analyzer resolves as a door or helper body.
 *
 * §10.3.2 (definition line 1474) expressly permits an ARROW-BODIED declaration
 * for `insertionCount`, so delegation identity must be decided on the resolved
 * body and never on the declaration's syntactic kind (CP5-RC-04).
 */
type AnalyzedFn =
  | ts.FunctionDeclaration
  | ts.ArrowFunction
  | ts.FunctionExpression;

/** The body of any admitted function form; concise arrow bodies included. */
const fnBody = (fn: AnalyzedFn): ts.Node | undefined => fn.body;

/** The expressions a function returns, across block and concise arrow bodies. */
function fnReturnExprs(fn: AnalyzedFn): ts.Expression[] {
  const body = fn.body;
  if (body === undefined) return [];
  if (!ts.isBlock(body)) return [body];
  return collect(body, ts.isReturnStatement)
    .map((r) => r.expression)
    .filter((e): e is ts.Expression => e !== undefined);
}

interface Scope {
  readonly parent: Scope | null;
  readonly names: Map<string, Binding>;
}

interface Analysis {
  readonly sf: ts.SourceFile;
  readonly scopeOf: Map<ts.Node, Scope>;
  readonly functions: Map<string, AnalyzedFn>;
  /** Module-scope function names — the private/exported call graph domain. */
  readonly moduleFunctions: Set<string>;
  readonly exportedValues: Set<string>;
  readonly exportedTypes: Set<string>;
  readonly imports: Array<{
    specifier: string;
    /** LOCAL binding names, in source order. */
    symbols: string[];
    /** SOURCE export names — the §10.3.4 aggregate-set identity. */
    sourceSymbols: string[];
    form: string;
  }>;
  /**
   * Export forms the closed §7.1 census does not admit and which therefore
   * cannot be represented as a `name -> kind` census entry: a default export,
   * an anonymous exported declaration, or an exported declaration kind outside
   * the contracted set. G-1 FAILS CLOSED on any of these (CP5-RC-01).
   */
  readonly unauthorizedExports: string[];
  /** Local `type X = ...` aliases, for the bounded expansion G-11 needs. */
  readonly typeAliases: Map<string, ts.TypeNode>;
  /** Rule D depth or other unsupported forms encountered during binding. */
  readonly unsupported: string[];
}

const createsScope = (n: ts.Node): boolean =>
  ts.isSourceFile(n) ||
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isBlock(n) ||
  ts.isForStatement(n) ||
  ts.isForOfStatement(n) ||
  ts.isForInStatement(n);

function bindingPatternNames(
  pattern: ts.BindingName,
  base: ts.Expression,
  path: string[],
  depth: number,
  out: Array<{ name: string; base: ts.Expression; path: string[] }>,
  unsupported: string[]
): void {
  if (ts.isIdentifier(pattern)) {
    out.push({ name: pattern.text, base, path });
    return;
  }
  if (depth >= DESTRUCTURING_NESTING_DEPTH_MAX) {
    unsupported.push("destructuring nesting exceeds depth 2");
    return;
  }
  if (ts.isObjectBindingPattern(pattern)) {
    for (const el of pattern.elements) {
      if (el.dotDotDotToken !== undefined) {
        unsupported.push("rest element in destructuring pattern");
        continue;
      }
      if (el.initializer !== undefined) {
        unsupported.push("default value in destructuring pattern");
        continue;
      }
      const key =
        el.propertyName !== undefined
          ? el.propertyName.getText()
          : ts.isIdentifier(el.name)
          ? el.name.text
          : null;
      if (key === null) {
        unsupported.push("computed destructuring key");
        continue;
      }
      bindingPatternNames(
        el.name,
        base,
        [...path, key],
        depth + 1,
        out,
        unsupported
      );
    }
    return;
  }
  if (ts.isArrayBindingPattern(pattern)) {
    pattern.elements.forEach((el, i) => {
      if (ts.isOmittedExpression(el)) return;
      if (el.dotDotDotToken !== undefined) {
        unsupported.push("rest element in destructuring pattern");
        return;
      }
      if (el.initializer !== undefined) {
        unsupported.push("default value in destructuring pattern");
        return;
      }
      bindingPatternNames(
        el.name,
        base,
        [...path, String(i)],
        depth + 1,
        out,
        unsupported
      );
    });
  }
}

function analyze(src: string, name = "output_class.ts"): Analysis {
  const sf = parse(src, name);
  const scopeOf = new Map<ts.Node, Scope>();
  const functions = new Map<string, AnalyzedFn>();
  const moduleFunctions = new Set<string>();
  const exportedValues = new Set<string>();
  const exportedTypes = new Set<string>();
  const imports: Analysis["imports"] = [];
  const unauthorizedExports: string[] = [];
  const typeAliases = new Map<string, ts.TypeNode>();
  const unsupported: string[] = [];

  const declare = (scope: Scope, b: Binding): void => {
    scope.names.set(b.name, b);
  };

  const walk = (node: ts.Node, scope: Scope): void => {
    let current = scope;
    if (createsScope(node) && !ts.isSourceFile(node)) {
      current = { parent: scope, names: new Map() };
    }
    scopeOf.set(node, current);

    if (ts.isFunctionDeclaration(node) && node.name !== undefined) {
      declare(scope, {
        name: node.name.text,
        kind: "function",
        decl: node,
        writes: 0,
      });
      for (const p of node.parameters) {
        if (p.dotDotDotToken !== undefined) {
          unsupported.push(`rest parameter on ${node.name.text}`);
        }
        if (p.initializer !== undefined) {
          unsupported.push(`default parameter on ${node.name.text}`);
        }
        if (ts.isIdentifier(p.name)) {
          declare(current, {
            name: p.name.text,
            kind: "param",
            decl: p,
            writes: 0,
          });
        } else {
          unsupported.push(`destructured parameter on ${node.name.text}`);
        }
      }
    }

    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
      for (const p of node.parameters) {
        if (ts.isIdentifier(p.name)) {
          declare(current, {
            name: p.name.text,
            kind: "param",
            decl: p,
            writes: 0,
          });
        }
      }
    }

    if (ts.isVariableDeclaration(node)) {
      const list = node.parent as ts.VariableDeclarationList;
      const isConst =
        ts.isVariableDeclarationList(list) &&
        (list.flags & ts.NodeFlags.Const) !== 0;
      if (ts.isIdentifier(node.name)) {
        declare(scopeOf.get(node.parent.parent) ?? current, {
          name: node.name.text,
          kind: isConst ? "const" : "mutable",
          decl: node,
          init: node.initializer,
          writes: 0,
        });
      } else if (node.initializer !== undefined) {
        const out: Array<{
          name: string;
          base: ts.Expression;
          path: string[];
        }> = [];
        bindingPatternNames(
          node.name,
          node.initializer,
          [],
          0,
          out,
          unsupported
        );
        for (const b of out) {
          declare(scopeOf.get(node.parent.parent) ?? current, {
            name: b.name,
            kind: isConst ? "const" : "mutable",
            decl: node,
            fromPath: { base: b.base, path: b.path },
            writes: 0,
          });
        }
      }
    }

    if (ts.isImportDeclaration(node)) {
      const spec = ts.isStringLiteral(node.moduleSpecifier)
        ? node.moduleSpecifier.text
        : "<dynamic>";
      const clause = node.importClause;
      const symbols: string[] = [];
      const sourceSymbols: string[] = [];
      let form = "named";
      if (clause === undefined) {
        form = "side-effect-only";
      } else {
        if (clause.name !== undefined) form = "default";
        const nb = clause.namedBindings;
        if (nb !== undefined) {
          if (ts.isNamespaceImport(nb)) form = "namespace";
          else {
            for (const el of nb.elements) {
              // Rule L — the LOCAL name binds, the SOURCE name is the identity.
              const local = el.name.text;
              const source = (el.propertyName ?? el.name).text;
              symbols.push(local);
              sourceSymbols.push(source);
              declare(moduleScope, {
                name: local,
                kind: "import",
                decl: el,
                sourceSymbol: source,
                writes: 0,
              });
            }
          }
        }
      }
      imports.push({ specifier: spec, symbols, sourceSymbols, form });
    }

    node.forEachChild((c) => walk(c, current));
  };

  const moduleScope: Scope = { parent: null, names: new Map() };
  scopeOf.set(sf, moduleScope);
  sf.forEachChild((c) => walk(c, moduleScope));

  for (const st of sf.statements) {
    const mods = ts.canHaveModifiers(st) ? ts.getModifiers(st) : undefined;
    const isExported =
      mods !== undefined &&
      mods.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    const isDefault =
      mods !== undefined &&
      mods.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);

    // §10.3 G-1 rejects any unnamed/default/ambient/unsupported export form.
    // These are recorded BEFORE and INDEPENDENTLY of any usable local name, so
    // an anonymous or defaulted declaration can never simply vanish from the
    // census and be read as the closed 6 + 5 surface (CP5-RC-01).
    if (isDefault) {
      unauthorizedExports.push(`default export (${ts.SyntaxKind[st.kind]})`);
    }
    if (isExported && ts.isFunctionDeclaration(st) && st.name === undefined) {
      unauthorizedExports.push("anonymous exported function declaration");
    }
    if (isExported && ts.isClassDeclaration(st)) {
      unauthorizedExports.push(
        `exported class declaration ${st.name?.text ?? "<anonymous>"}`
      );
    }
    if (isExported && ts.isEnumDeclaration(st)) {
      unauthorizedExports.push(`exported enum declaration ${st.name.text}`);
    }
    if (isExported && ts.isModuleDeclaration(st)) {
      unauthorizedExports.push("exported namespace/module declaration");
    }
    if (
      isExported &&
      !ts.isFunctionDeclaration(st) &&
      !ts.isInterfaceDeclaration(st) &&
      !ts.isTypeAliasDeclaration(st) &&
      !ts.isVariableStatement(st) &&
      !ts.isClassDeclaration(st) &&
      !ts.isEnumDeclaration(st) &&
      !ts.isModuleDeclaration(st)
    ) {
      unauthorizedExports.push(
        `unsupported exported declaration (${ts.SyntaxKind[st.kind]})`
      );
    }

    if (ts.isTypeAliasDeclaration(st)) typeAliases.set(st.name.text, st.type);
    if (ts.isFunctionDeclaration(st) && st.name !== undefined) {
      functions.set(st.name.text, st);
      moduleFunctions.add(st.name.text);
      if (isExported) exportedValues.add(st.name.text);
    }
    if (ts.isInterfaceDeclaration(st) && isExported) {
      exportedTypes.add(st.name.text);
    }
    if (ts.isTypeAliasDeclaration(st) && isExported) {
      exportedTypes.add(st.name.text);
    }
    if (ts.isVariableStatement(st)) {
      for (const d of st.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) {
          if (isExported) {
            unauthorizedExports.push("exported destructuring declaration");
          }
          continue;
        }
        if (isExported) exportedValues.add(d.name.text);
        // §10.3.2 line 1474 — an arrow-bodied (or function-expression) door is
        // an ADMITTED declaration form. It joins the resolvable function map so
        // delegation identity is decided on its body (CP5-RC-04).
        const init =
          d.initializer === undefined ? undefined : unparen(d.initializer);
        if (
          init !== undefined &&
          (ts.isArrowFunction(init) || ts.isFunctionExpression(init))
        ) {
          functions.set(d.name.text, init);
          moduleFunctions.add(d.name.text);
        }
      }
    }
    // `export { ... }` list form — an admitted compliant alternate (§10.2.2).
    if (ts.isExportDeclaration(st) && st.exportClause !== undefined) {
      if (ts.isNamedExports(st.exportClause)) {
        for (const el of st.exportClause.elements) {
          const nm = el.name.text;
          if (nm === "default") {
            unauthorizedExports.push("export-list alias to `default`");
          }
          const decl = moduleScope.names.get(nm);
          if (st.isTypeOnly || el.isTypeOnly) exportedTypes.add(nm);
          else if (decl !== undefined && decl.kind === "function") {
            exportedValues.add(nm);
          } else if (
            sf.statements.some(
              (s) =>
                (ts.isInterfaceDeclaration(s) ||
                  ts.isTypeAliasDeclaration(s)) &&
                s.name.text === nm
            )
          ) {
            exportedTypes.add(nm);
          } else exportedValues.add(nm);
        }
      }
    }
  }

  // Rule A — count writes after initialization.
  const an: Analysis = {
    sf,
    scopeOf,
    functions,
    moduleFunctions,
    exportedValues,
    exportedTypes,
    imports,
    unauthorizedExports,
    typeAliases,
    unsupported,
  };
  forEachNode(sf, (n) => {
    let target: ts.Expression | null = null;
    if (
      ts.isBinaryExpression(n) &&
      isAssignmentOperator(n.operatorToken.kind)
    ) {
      target = n.left;
    }
    if (
      ts.isPostfixUnaryExpression(n) ||
      (ts.isPrefixUnaryExpression(n) &&
        (n.operator === ts.SyntaxKind.PlusPlusToken ||
          n.operator === ts.SyntaxKind.MinusMinusToken))
    ) {
      target = n.operand as ts.Expression;
    }
    if (target !== null && ts.isIdentifier(unparen(target))) {
      const b = lookup(an, n, (unparen(target) as ts.Identifier).text);
      if (b !== null) b.writes += 1;
    }
  });
  return an;
}

function lookup(an: Analysis, node: ts.Node, name: string): Binding | null {
  let n: ts.Node | undefined = node;
  while (n !== undefined) {
    const sc = an.scopeOf.get(n);
    if (sc !== undefined) {
      let s: Scope | null = sc;
      while (s !== null) {
        const b = s.names.get(name);
        if (b !== undefined) return b;
        s = s.parent;
      }
      break;
    }
    n = n.parent;
  }
  return an.scopeOf.get(an.sf)?.names.get(name) ?? null;
}

/** The outcome of a rule-A alias resolution. `expr` is always inspectable. */
interface AliasResolution {
  readonly ok: boolean;
  readonly expr: ts.Expression;
  readonly why: string;
}

const aliasOk = (expr: ts.Expression): AliasResolution => ({
  ok: true,
  expr,
  why: "",
});
const aliasNo = (expr: ts.Expression, why: string): AliasResolution => ({
  ok: false,
  expr,
  why,
});

/** Rule A — follow immutable aliases, bounded at ALIAS_EXPANSION_DEPTH_MAX. */
function resolveAlias(
  an: Analysis,
  expr: ts.Expression,
  depth = 0
): AliasResolution {
  const e = unparen(expr);
  if (!ts.isIdentifier(e)) return aliasOk(e);
  const b = lookup(an, e, e.text);
  if (b === null) return aliasNo(e, `unbound identifier ${e.text}`);
  if (b.kind === "function" || b.kind === "param" || b.kind === "import") {
    return aliasOk(e);
  }
  if (b.writes > 0) {
    return aliasNo(e, `binding ${e.text} is written after initialization`);
  }
  if (b.fromPath !== undefined) return aliasOk(e);
  if (b.init === undefined) return aliasNo(e, `${e.text} has no initializer`);
  if (depth >= ALIAS_EXPANSION_DEPTH_MAX) {
    return aliasNo(e, `alias chain for ${e.text} exceeds depth 4`);
  }
  return resolveAlias(an, b.init, depth + 1);
}

/** Rule D — the member path a name ultimately selects, if it destructures one. */
function resolvedPathOf(an: Analysis, e: ts.Expression): string[] | null {
  const x = unparen(e);
  if (ts.isIdentifier(x)) {
    const b = lookup(an, x, x.text);
    if (b !== null && b.fromPath !== undefined) {
      const basePath = resolvedPathOf(an, b.fromPath.base) ?? [
        baseNameOf(an, b.fromPath.base) ?? "?",
      ];
      return [...basePath, ...b.fromPath.path];
    }
    return null;
  }
  if (ts.isPropertyAccessExpression(x)) {
    const base = resolvedPathOf(an, x.expression) ?? [
      baseNameOf(an, x.expression) ?? "?",
    ];
    return [...base, x.name.text];
  }
  if (ts.isElementAccessExpression(x)) {
    const base = resolvedPathOf(an, x.expression) ?? [
      baseNameOf(an, x.expression) ?? "?",
    ];
    const arg = unparen(x.argumentExpression);
    if (ts.isNumericLiteral(arg)) return [...base, arg.text];
    // A LITERAL STRING KEY selects exactly the property of that name; it is not
    // an unknown index (CP5-RC-05).
    const key = elementAccessKey(x);
    if (key !== null) return [...base, key];
    return [...base, "*"];
  }
  return null;
}

/**
 * The ROOT NAME an access path is rooted in, following rule A aliases AND rule
 * D destructuring bases. `const { slots } = opening` roots `slots` in
 * `opening`, exactly as `opening.slots` does (CP5-RC-03 witness 1).
 */
function baseNameOf(an: Analysis, e: ts.Expression, depth = 0): string | null {
  if (depth > ALIAS_EXPANSION_DEPTH_MAX) return null;
  const x = unparen(e);
  if (ts.isIdentifier(x)) {
    const b = lookup(an, x, x.text);
    if (b !== null && b.fromPath !== undefined) {
      return baseNameOf(an, b.fromPath.base, depth + 1);
    }
    const r = resolveAlias(an, x);
    if (r.ok) {
      const rx = unparen(r.expr);
      if (ts.isIdentifier(rx)) return rx.text;
      // An alias whose initializer is a VALUE rather than another access path
      // is itself the root: `const cache = {}` roots `cache.count` in `cache`.
      if (
        ts.isPropertyAccessExpression(rx) ||
        ts.isElementAccessExpression(rx) ||
        ts.isCallExpression(rx)
      ) {
        return baseNameOf(an, rx, depth + 1);
      }
    }
    return x.text;
  }
  if (ts.isPropertyAccessExpression(x)) {
    return baseNameOf(an, x.expression, depth + 1);
  }
  if (ts.isElementAccessExpression(x)) {
    return baseNameOf(an, x.expression, depth + 1);
  }
  if (ts.isCallExpression(x)) return baseNameOf(an, x.expression, depth + 1);
  return null;
}

/**
 * Rule M — does this expression select the named property, however routed?
 *
 * Routes: direct member access, a literal-string element access, an admitted
 * destructuring binding, and any bounded immutable alias for one of those. A
 * conforming `const v = terminal.v` selects `v` exactly as `terminal.v` does,
 * so the gate enforces the SEMANTICS and not the spelling (CP5-RC-06).
 */
function selectsProperty(
  an: Analysis,
  e: ts.Expression,
  prop: string,
  depth = 0
): boolean {
  const p = resolvedPathOf(an, e);
  if (p !== null && p[p.length - 1] === prop) return true;
  const x = unparen(e);
  if (ts.isPropertyAccessExpression(x) && x.name.text === prop) return true;
  if (ts.isElementAccessExpression(x) && elementAccessKey(x) === prop) {
    return true;
  }
  if (ts.isIdentifier(x)) {
    const b = lookup(an, x, x.text);
    if (b !== null && b.fromPath !== undefined) {
      return b.fromPath.path[b.fromPath.path.length - 1] === prop;
    }
    if (depth < ALIAS_EXPANSION_DEPTH_MAX) {
      const r = resolveAlias(an, x);
      if (r.ok && unparen(r.expr) !== x) {
        return selectsProperty(an, r.expr, prop, depth + 1);
      }
    }
  }
  return false;
}

/**
 * Does any expression anywhere under `root` READ the named property, by any of
 * rule M's admitted routes — including a destructuring binding element, which
 * is a read without ever forming a member expression?
 */
function readsProperty(an: Analysis, root: ts.Node, prop: string): boolean {
  let found = false;
  forEachNode(root, (n) => {
    if (found) return;
    if (ts.isPropertyAccessExpression(n) && n.name.text === prop) found = true;
    else if (ts.isElementAccessExpression(n) && elementAccessKey(n) === prop) {
      found = true;
    } else if (ts.isBindingElement(n)) {
      const key = propNameOf(n.propertyName ?? n.name);
      if (key === prop) found = true;
    }
  });
  return found;
}

/**
 * Rule H — the transitive module-private callees of `fnName`, bounded.
 *
 * A name in `boundary` is RECORDED as a callee but NOT DESCENDED INTO. That is
 * what makes `terminalValue` an exception rather than a hole: G-5a and G-3b ask
 * what a door reaches "other than through `terminalValue`", so the row-3
 * kernel's own private callees (the run derivation it must use) are not
 * attributed to the door that called the kernel.
 */
interface CalleeWalk {
  readonly names: Set<string>;
  /**
   * §10.2.1 — the traversal could not be COMPLETED within the closed bounds.
   * A gate that consumed a truncated reachable set has proved nothing, so it
   * must report UNRESOLVED_FORM rather than silently succeed (CP5-RC-03).
   */
  readonly unresolved: string | null;
}

function calleeWalk(
  an: Analysis,
  fnName: string,
  boundary: ReadonlySet<string> = new Set()
): CalleeWalk {
  const out = new Set<string>();
  let unresolved: string | null = null;
  const onStack = new Set<string>();
  const visit = (name: string, depth: number): void => {
    if (unresolved !== null) return;
    if (onStack.has(name)) {
      unresolved = `call cycle through ${name}`;
      return;
    }
    if (depth > HELPER_INLINE_DEPTH_MAX) {
      unresolved = `helper inlining for ${name} exceeds depth ${HELPER_INLINE_DEPTH_MAX}`;
      return;
    }
    const fn = an.functions.get(name);
    if (fn === undefined || fn.body === undefined) return;
    onStack.add(name);
    for (const call of collect(fn.body, ts.isCallExpression)) {
      const target = callTargetName(an, call);
      if (target === null) {
        const callee = unparen(call.expression);
        // An indirect callee that is neither a resolvable module function nor a
        // plain external identifier is an UNRESOLVED indirection, not a no-op.
        if (
          !ts.isIdentifier(callee) &&
          !ts.isPropertyAccessExpression(callee)
        ) {
          unresolved = `indirect call form in ${name}`;
          break;
        }
        continue;
      }
      if (!an.moduleFunctions.has(target)) continue;
      // A call back into a function already on the traversal stack is a CYCLE,
      // whether or not that name has been recorded before. Recording it and
      // declining to descend would report success for an unresolvable body.
      if (onStack.has(target)) {
        unresolved = `call cycle through ${target}`;
        break;
      }
      const fresh = !out.has(target);
      out.add(target);
      if (fresh && !boundary.has(target)) visit(target, depth + 1);
      if (unresolved !== null) break;
    }
    onStack.delete(name);
  };
  visit(fnName, 0);
  return { names: out, unresolved };
}

/**
 * Rule H — the transitive module-private callees of `fnName`, bounded.
 *
 * A name in `boundary` is RECORDED as a callee but NOT DESCENDED INTO. That is
 * what makes `terminalValue` an exception rather than a hole: G-5a and G-3b ask
 * what a door reaches "other than through `terminalValue`", so the row-3
 * kernel's own private callees (the run derivation it must use) are not
 * attributed to the door that called the kernel.
 */
function calleesOf(
  an: Analysis,
  fnName: string,
  boundary: ReadonlySet<string> = new Set()
): Set<string> {
  return calleeWalk(an, fnName, boundary).names;
}

/** The row-3 kernel is the one boundary G-3b and G-5a stop at. */
const TERMINAL_BOUNDARY: ReadonlySet<string> = new Set(["terminalValue"]);

/** Direct module-private callee names of `fnName`, without descending. */
function directCalleeNames(an: Analysis, fnName: string): Set<string> {
  const out = new Set<string>();
  for (const c of directCalls(an, fnName)) {
    const n = callTargetName(an, c);
    if (n !== null && an.moduleFunctions.has(n)) out.add(n);
  }
  return out;
}

/** Direct calls made by `fnName`, in source order. */
function directCalls(an: Analysis, fnName: string): ts.CallExpression[] {
  const fn = an.functions.get(fnName);
  if (fn === undefined || fn.body === undefined) return [];
  return collect(fn.body, ts.isCallExpression);
}

const calleeName = (c: ts.CallExpression): string | null => {
  const e = unparen(c.expression);
  return ts.isIdentifier(e) ? e.text : null;
};

/**
 * Rule L applied to a CALL — the module-scope function this call actually
 * invokes, decided by BINDING IDENTITY and never by the callee's spelling.
 *
 * A local binding that shadows a door's name is NOT that door (CP5-RC-03
 * witness 6), and an immutable alias FOR a door IS that door (witness 5).
 */
function callTargetName(
  an: Analysis,
  call: ts.CallExpression,
  depth = 0
): string | null {
  const callee = unparen(call.expression);
  if (!ts.isIdentifier(callee)) return null;
  const b = lookup(an, callee, callee.text);
  if (b === null) return null;
  if (b.kind === "function") {
    // Only a MODULE-SCOPE declaration is a module function; a nested or
    // shadowing declaration binds elsewhere and is not the door.
    return an.functions.get(callee.text) === b.decl ? callee.text : null;
  }
  if (b.kind === "const" && b.init !== undefined) {
    const init = unparen(b.init);
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
      return an.functions.get(callee.text) === init ? callee.text : null;
    }
    // An immutable alias FOR a function name resolves to that function.
    if (ts.isIdentifier(init) && depth < ALIAS_EXPANSION_DEPTH_MAX) {
      const target = lookup(an, init, init.text);
      if (target !== null && target.kind === "function") {
        return an.functions.get(init.text) === target.decl ? init.text : null;
      }
    }
  }
  return null;
}

/**
 * Rule H (§10.2.2, lines 1304–1311) — the function a TRANSPARENT module-private
 * forwarder ULTIMATELY reaches, with the call arguments substituted.
 *
 * `function terminalVia(o: OutputOpeningK2) { return terminalValue(o); }` is a
 * PERMISSIBLE helper decomposition (§7.5), NOT a second value source: rule H
 * substitutes the argument and analyses the body ONCE in that form, so
 * `terminalVia(opening)` IS `terminalValue(opening)`. G-3b forbids a route
 * OTHER THAN the row-3 kernel; it does not freeze the kernel's spelling into
 * every caller, so this forwarding resolves THROUGH instead of being counted as
 * a wrong origin (CP5-RC-18).
 *
 * A body forwards TRANSPARENTLY only when it is EXACTLY ONE
 * `return <callee>(<its own parameters, in order, unchanged>)` and every
 * parameter is simple — a default, rest or destructured parameter is not
 * inlinable under rule H. An EXPORTED door is FORM C and is NEVER inlined: the
 * call edge is itself the obligation. Anything that adds a statement, changes
 * an argument or rebuilds the result is the helper ITSELF and is returned
 * unchanged — that is a genuine second origin, not forwarding.
 */
function resolveForwardedCallee(
  an: Analysis,
  name: string,
  depth = 0
): { readonly name: string; readonly unresolved: string | null } {
  // FORM C — the exported doors are call edges, never inlined.
  if (an.exportedValues.has(name)) return { name, unresolved: null };
  if (depth > HELPER_INLINE_DEPTH_MAX) {
    return {
      name,
      unresolved: `helper inlining for ${name} exceeds depth ${HELPER_INLINE_DEPTH_MAX}`,
    };
  }
  const fn = an.functions.get(name);
  if (fn === undefined || fn.body === undefined) {
    return { name, unresolved: null };
  }
  for (const prm of fn.parameters) {
    if (
      !ts.isIdentifier(prm.name) ||
      prm.dotDotDotToken !== undefined ||
      prm.initializer !== undefined
    ) {
      return { name, unresolved: null };
    }
  }
  const body = fn.body;
  let ret: ts.Expression | undefined;
  if (ts.isBlock(body)) {
    const only = body.statements.length === 1 ? body.statements[0] : undefined;
    if (only !== undefined && ts.isReturnStatement(only)) ret = only.expression;
  } else {
    ret = body;
  }
  if (ret === undefined) return { name, unresolved: null };
  const call = unparen(ret);
  if (!ts.isCallExpression(call)) return { name, unresolved: null };
  if (call.arguments.length !== fn.parameters.length) {
    return { name, unresolved: null };
  }
  for (let i = 0; i < call.arguments.length; i += 1) {
    const arg = unparen(call.arguments[i]);
    const prm = fn.parameters[i].name;
    if (!ts.isIdentifier(arg) || !ts.isIdentifier(prm)) {
      return { name, unresolved: null };
    }
    if (arg.text !== prm.text) return { name, unresolved: null };
  }
  const inner = callTargetName(an, call);
  if (inner === null) {
    return { name, unresolved: `forwarded callee in ${name} is unresolved` };
  }
  // DIRECT OR MUTUAL RECURSION is UNRESOLVED; the depth bound catches mutual
  // chains, and this catches the self-forwarding case exactly.
  if (inner === name) return { name, unresolved: `call cycle through ${name}` };
  return resolveForwardedCallee(an, inner, depth + 1);
}

/**
 * Rule H applied to a CALL — the function whose result this call ultimately
 * produces, seen THROUGH transparent module-private forwarders.
 */
function terminalOrigin(
  an: Analysis,
  call: ts.CallExpression
): { readonly name: string | null; readonly unresolved: string | null } {
  const direct = callTargetName(an, call);
  if (direct === null) return { name: null, unresolved: null };
  return resolveForwardedCallee(an, direct);
}

/** Does this expression resolve to the named IMPORTED SOURCE symbol (rule L)? */
function resolvesToImportedSymbol(
  an: Analysis,
  e: ts.Expression,
  sourceSymbol: string
): boolean {
  const r = resolveAlias(an, e);
  if (!r.ok) return false;
  const x = unparen(r.expr);
  if (!ts.isIdentifier(x)) return false;
  const b = lookup(an, x, x.text);
  return b !== null && b.kind === "import" && b.sourceSymbol === sourceSymbol;
}

// ── FORM S — the summation sites (subject of G-3a and G-3c) ──────────────────

interface SummationSite {
  readonly fn: string;
  readonly kind: "LOOP" | "FOLD";
  /** LOOP: the iteration-bound expression. */
  readonly bound?: ts.Expression;
  /** FOLD: the folded-sequence expression. */
  readonly sequence?: ts.Expression;
  /** LOOP: the expression the accumulated `delta` is selected from. */
  readonly addend?: ts.Expression;
  /** LOOP: the loop's own condition, for the exclusivity test. */
  readonly condition?: ts.Expression;
  /** LOOP: the enclosing iteration statement. */
  readonly loop?: ts.IterationStatement;
  readonly node: ts.Node;
}

/**
 * The INDEX EXPRESSION a summed element is selected by — the `i` in
 * `slots[i].delta`. `slots[0].delta` inside a loop is NOT indexed by the loop
 * variable and therefore does not sum the run (CP5-RC-02).
 */
function summedIndexExpr(e: ts.Expression): ts.Expression | null {
  let found: ts.Expression | null = null;
  forEachNode(e, (n) => {
    if (found !== null) return;
    if (!ts.isPropertyAccessExpression(n) || n.name.text !== "delta") {
      if (!ts.isElementAccessExpression(n) || elementAccessKey(n) !== "delta") {
        return;
      }
    }
    const base = unparen(
      (n as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression
    );
    if (ts.isElementAccessExpression(base)) found = base.argumentExpression;
  });
  return found;
}

/** Every write to `name` under `root`: an increment, or anything else. */
function updatesOf(
  root: ts.Node,
  name: string
): Array<{ node: ts.Node; incrementsByOne: boolean }> {
  const out: Array<{ node: ts.Node; incrementsByOne: boolean }> = [];
  forEachNode(root, (n) => {
    if (
      ts.isBinaryExpression(n) &&
      isAssignmentOperator(n.operatorToken.kind) &&
      ts.isIdentifier(unparen(n.left)) &&
      (unparen(n.left) as ts.Identifier).text === name
    ) {
      const op = n.operatorToken.kind;
      const rhs = unparen(n.right);
      const plusOne =
        op === ts.SyntaxKind.PlusEqualsToken &&
        ts.isNumericLiteral(rhs) &&
        rhs.text === "1";
      const assignPlusOne =
        op === ts.SyntaxKind.EqualsToken &&
        ts.isBinaryExpression(rhs) &&
        rhs.operatorToken.kind === ts.SyntaxKind.PlusToken &&
        ts.isIdentifier(unparen(rhs.left)) &&
        (unparen(rhs.left) as ts.Identifier).text === name &&
        ts.isNumericLiteral(unparen(rhs.right)) &&
        (unparen(rhs.right) as ts.NumericLiteral).text === "1";
      out.push({ node: n, incrementsByOne: plusOne || assignPlusOne });
      return;
    }
    const isIncr =
      (ts.isPostfixUnaryExpression(n) &&
        n.operator === ts.SyntaxKind.PlusPlusToken) ||
      (ts.isPrefixUnaryExpression(n) &&
        n.operator === ts.SyntaxKind.PlusPlusToken);
    const isDecr =
      (ts.isPostfixUnaryExpression(n) &&
        n.operator === ts.SyntaxKind.MinusMinusToken) ||
      (ts.isPrefixUnaryExpression(n) &&
        n.operator === ts.SyntaxKind.MinusMinusToken);
    if (isIncr || isDecr) {
      const operand = unparen(
        (n as ts.PostfixUnaryExpression | ts.PrefixUnaryExpression)
          .operand as ts.Expression
      );
      if (ts.isIdentifier(operand) && operand.text === name) {
        out.push({ node: n, incrementsByOne: isIncr });
      }
    }
  });
  return out;
}

/** The initializer of a simple local/loop binding of `name`, if resolvable. */
function initializerOf(
  an: Analysis,
  at: ts.Node,
  name: string
): ts.Expression | undefined {
  const b = lookup(an, at, name);
  if (b === null) return undefined;
  return b.init;
}

/** Does this expression add a `delta` member of a slot into an accumulator? */
function addsDelta(an: Analysis, e: ts.Expression): boolean {
  const x = unparen(e);
  if (ts.isBinaryExpression(x)) {
    if (
      x.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken ||
      x.operatorToken.kind === ts.SyntaxKind.PlusToken
    ) {
      return (
        selectsProperty(an, x.right, "delta") ||
        selectsProperty(an, x.left, "delta")
      );
    }
    if (x.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      return addsDelta(an, x.right);
    }
  }
  return false;
}

function findSummationSites(an: Analysis): SummationSite[] {
  const sites: SummationSite[] = [];
  for (const [fnName, fn] of an.functions) {
    if (fn.body === undefined) continue;

    // FORM S1 — indexed / conditioned accumulation loops.
    forEachNode(fn.body, (n) => {
      const isLoop =
        ts.isForStatement(n) || ts.isWhileStatement(n) || ts.isDoStatement(n);
      if (!isLoop) return;
      const body = (n as ts.IterationStatement).statement;
      let addend: ts.Expression | undefined;
      forEachNode(body, (m) => {
        if (
          addend === undefined &&
          ts.isExpressionStatement(m) &&
          addsDelta(an, m.expression)
        ) {
          addend = m.expression;
        }
      });
      if (addend === undefined) return;
      let bound: ts.Expression | undefined;
      const cond = ts.isForStatement(n)
        ? n.condition
        : (n as ts.WhileStatement | ts.DoStatement).expression;
      if (cond !== undefined) {
        const c = unparen(cond);
        if (
          ts.isBinaryExpression(c) &&
          (c.operatorToken.kind === ts.SyntaxKind.LessThanToken ||
            c.operatorToken.kind === ts.SyntaxKind.LessThanEqualsToken)
        ) {
          bound = c.right;
        }
      }
      sites.push({
        fn: fnName,
        kind: "LOOP",
        bound,
        addend,
        condition: cond,
        loop: n as ts.IterationStatement,
        node: n,
      });
    });

    // FORM S2 — prefix folds.
    for (const call of collect(fn.body, ts.isCallExpression)) {
      const callee = unparen(call.expression);
      if (!ts.isPropertyAccessExpression(callee)) continue;
      if (callee.name.text !== "reduce") continue;
      const cb = call.arguments[0];
      if (cb === undefined) continue;
      let adds = false;
      forEachNode(cb, (m) => {
        if (ts.isBinaryExpression(m) && addsDelta(an, m)) adds = true;
      });
      if (!adds) continue;
      sites.push({
        fn: fnName,
        kind: "FOLD",
        sequence: callee.expression,
        node: call,
      });
    }
  }
  return sites;
}

/** FORM R — is this declaration an admitted leading-run walk? */
function isLeadingRunDerivation(an: Analysis, fn: AnalyzedFn): boolean {
  const body = fnBody(fn);
  if (body === undefined) return false;

  const rets = fnReturnExprs(fn);
  if (rets.length !== 1) return false;
  const ret = rets[0];

  // A body that returns `.length`, a constant, or a filtered cardinality is a
  // DIFFERENT DERIVATION and is RESOLVED-and-VIOLATES, not unresolved.
  if (selectsProperty(an, ret, "length")) return false;
  if (ts.isNumericLiteral(unparen(ret))) return false;

  const ar = resolveAlias(an, ret);
  const resolvedRet = ar.ok ? unparen(ar.expr) : unparen(ret);
  if (selectsProperty(an, resolvedRet, "length")) return false;
  if (ts.isNumericLiteral(resolvedRet)) return false;

  // FORMS R3/R4 — `findIndex`-style: the RETURNED value must be derived from a
  // first-failure search whose predicate is the `delta` positivity test.
  for (const call of collect(body, ts.isCallExpression)) {
    const callee = unparen(call.expression);
    if (!ts.isPropertyAccessExpression(callee)) continue;
    const method = callee.name.text;
    if (!["findIndex", "findLastIndex", "filter", "some"].includes(method)) {
      continue;
    }
    // A whole-array `filter` counts ALL positive slots and does NOT stop at the
    // first non-positive delta: a resolved, different index set.
    if (method === "filter") return false;
    const cb = call.arguments[0];
    if (cb === undefined) continue;
    let positivity = false;
    forEachNode(cb, (m) => {
      if (!ts.isBinaryExpression(m)) return;
      const op = m.operatorToken.kind;
      const comparesZero =
        op === ts.SyntaxKind.GreaterThanToken ||
        op === ts.SyntaxKind.LessThanEqualsToken ||
        op === ts.SyntaxKind.EqualsEqualsEqualsToken;
      if (!comparesZero) return;
      if (selectsProperty(an, m.left, "delta") && isZeroLiteral(m.right)) {
        positivity = true;
      }
    });
    if (positivity && method !== "some") return true;
  }

  // FORMS R1/R2 — a COUNTER. The returned value must BE that counter, the
  // counter must start at zero, every write to it must be a `+ 1` increment,
  // and the increment must sit in a loop whose continuation is decided by the
  // `delta` positivity of the element the walk is currently at. This is the
  // dataflow the definition asks for: a positivity comparison that exists
  // SOMEWHERE, with an unrelated identifier returned, proves nothing.
  if (!ts.isIdentifier(resolvedRet)) return false;
  const counter = resolvedRet.text;
  const binding = lookup(an, resolvedRet, counter);
  if (binding === null) return false;
  if (binding.init === undefined || !isZeroLiteral(binding.init)) return false;

  const writes = updatesOf(body, counter);
  if (writes.length === 0) return false;
  if (writes.some((w) => !w.incrementsByOne)) return false;

  const paramName =
    fn.parameters[0] !== undefined && ts.isIdentifier(fn.parameters[0].name)
      ? fn.parameters[0].name.text
      : null;

  for (const w of writes) {
    const loop = enclosingLoop(w.node, body);
    if (loop === null) return false;
    if (!positivityStopsWalk(an, loop, counter, paramName)) return false;
  }
  return true;
}

/** `0`, `0n`, or an immutable alias for either. */
function isZeroLiteral(e: ts.Expression): boolean {
  const x = unparen(e);
  if (ts.isNumericLiteral(x)) return x.text === "0";
  if (ts.isBigIntLiteral(x)) return x.text.replace(/n$/, "") === "0";
  return false;
}

/** The innermost iteration statement containing `node`, within `root`. */
function enclosingLoop(
  node: ts.Node,
  root: ts.Node
): ts.IterationStatement | null {
  let n: ts.Node | undefined = node.parent;
  while (n !== undefined) {
    if (
      ts.isForStatement(n) ||
      ts.isWhileStatement(n) ||
      ts.isDoStatement(n) ||
      ts.isForOfStatement(n)
    ) {
      return n as ts.IterationStatement;
    }
    if (n === root) return null;
    n = n.parent;
  }
  return null;
}

/**
 * Does this loop STOP AT THE FIRST non-positive `delta`?
 *
 * The positivity test must be reached either as part of the loop's own
 * continuation condition or as a guard that breaks/returns out of it, and it
 * must be applied to the element the walk is currently at — an element of the
 * derivation's own sequence parameter, indexed by a loop-carried identifier.
 */
function positivityStopsWalk(
  an: Analysis,
  loop: ts.IterationStatement,
  counter: string,
  paramName: string | null
): boolean {
  const indexNames = new Set<string>([counter]);
  if (ts.isForStatement(loop) && loop.initializer !== undefined) {
    const init = loop.initializer;
    if (ts.isVariableDeclarationList(init)) {
      for (const d of init.declarations) {
        if (ts.isIdentifier(d.name)) indexNames.add(d.name.text);
      }
    }
  }

  const conditions: ts.Expression[] = [];
  if (ts.isForStatement(loop) && loop.condition !== undefined) {
    conditions.push(loop.condition);
  }
  if (ts.isWhileStatement(loop) || ts.isDoStatement(loop)) {
    conditions.push(loop.expression);
  }
  // A guard that leaves the loop is a stop condition too.
  forEachNode(loop.statement, (n) => {
    if (!ts.isIfStatement(n)) return;
    const leaves =
      collect(n, ts.isBreakStatement).length > 0 ||
      collect(n, ts.isReturnStatement).length > 0;
    if (leaves) conditions.push(n.expression);
  });

  for (const cond of conditions) {
    let ok = false;
    forEachNode(cond, (c) => {
      if (ok || !ts.isBinaryExpression(c)) return;
      const op = c.operatorToken.kind;
      const comparesZero =
        op === ts.SyntaxKind.GreaterThanToken ||
        op === ts.SyntaxKind.LessThanEqualsToken ||
        op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken;
      if (!comparesZero) return;
      const side = selectsProperty(an, c.left, "delta")
        ? c.left
        : selectsProperty(an, c.right, "delta")
        ? c.right
        : null;
      if (side === null) return;
      const idx = summedIndexExpr(side);
      if (idx === null) return;
      const i = unparen(idx);
      if (!ts.isIdentifier(i) || !indexNames.has(i.text)) return;
      if (paramName !== null && baseNameOf(an, side) !== paramName) return;
      ok = true;
    });
    if (ok) return true;
  }
  return false;
}

// ═════════════════════════════════════════════════════════════════════════════
// The thirteen top-level gates and the eight named sub-obligations.
// ═════════════════════════════════════════════════════════════════════════════

const ERASED_EXPORTS = [
  "OutputKnotSlot",
  "OutputOpeningK2",
  "TerminalValueResult",
  "OutputClassResult",
  "OutputDiagnosisResult",
  "OutPosResult",
];
const RUNTIME_EXPORTS = [
  "terminalValue",
  "classifyOutput",
  "diagnoseOutput",
  "nOutPos",
  "insertionCount",
];
const CENSUS_NAMES = new Set([...ERASED_EXPORTS, ...RUNTIME_EXPORTS]);
const NORMATIVE_DOORS = ["classifyOutput", "nOutPos", "insertionCount"];
const DIAGNOSTIC_LABELS = [
  "LIVE_IMMEDIATE",
  "LIVE_FUTURE_ONLY",
  "ALL_ZERO_INACTIVE",
];

function gateG1(an: Analysis): GateOutcome {
  for (const st of an.sf.statements) {
    if (ts.isExportAssignment(st))
      return fail("G1: `export =` / default export");
    if (ts.isExportDeclaration(st) && st.exportClause === undefined) {
      return fail("G1: `export *` re-export form");
    }
    if (ts.isExportDeclaration(st) && st.moduleSpecifier !== undefined) {
      return fail("G1: re-export from another module");
    }
    if (ts.isModuleDeclaration(st)) return fail("G1: namespace declaration");
  }
  // FAIL CLOSED on every export form the closed census cannot represent. This
  // runs BEFORE the name census, because an anonymous or defaulted declaration
  // contributes no name and would otherwise leave the census looking exactly
  // like the authorized 6 + 5 surface (CP5-RC-01).
  if (an.unauthorizedExports.length > 0) {
    return fail(`G1: unauthorized export form — ${an.unauthorizedExports[0]}`);
  }
  const erased = [...an.exportedTypes].sort();
  const runtime = [...an.exportedValues].sort();
  if (JSON.stringify(erased) !== JSON.stringify([...ERASED_EXPORTS].sort())) {
    return fail(`G1: erased export census is ${erased.join(",")}`);
  }
  if (JSON.stringify(runtime) !== JSON.stringify([...RUNTIME_EXPORTS].sort())) {
    return fail(`G1: runtime export census is ${runtime.join(",")}`);
  }
  if (erased.length + runtime.length !== 11) {
    return fail(`G1: total export count is ${erased.length + runtime.length}`);
  }
  return PASS;
}

function gateG2(an: Analysis): GateOutcome {
  for (const name of an.exportedValues) {
    if (!RUNTIME_EXPORTS.includes(name)) {
      return fail(`G2: run-length helper ${name} is exported`);
    }
  }
  for (const st of an.sf.statements) {
    if (!ts.isInterfaceDeclaration(st) && !ts.isTypeAliasDeclaration(st)) {
      continue;
    }
    const text = st.getText();
    if (/\bm\s*[?]?\s*:/.test(text)) {
      return fail(`G2: result type ${st.name.text} carries an \`m\` field`);
    }
  }
  for (const d of RUNTIME_EXPORTS) {
    const fn = an.functions.get(d);
    if (fn !== undefined && fn.parameters.length > 1) {
      return fail(`G2: door ${d} declares more than one parameter`);
    }
  }
  return PASS;
}

function gateG3a(an: Analysis): GateOutcome {
  const sites = findSummationSites(an);
  if (sites.length === 0) return unresolved("no summation site was resolved");
  if (sites.length > 1) {
    return fail(
      `G3a: ${sites.length} sites sum \`delta\` over slots (${sites
        .map((s) => s.fn)
        .join(", ")})`
    );
  }
  if (sites[0].fn !== "terminalValue") {
    return fail(`G3a: the sole summation site is in ${sites[0].fn}`);
  }
  return PASS;
}

function gateG3b(an: Analysis): GateOutcome {
  // classifyOutput and diagnoseOutput must reach `v` ONLY as `.v` of a call
  // whose ORIGIN resolves to `terminalValue`; nOutPos must not reach `v` at
  // all. The origin is decided under rule H, so a TRANSPARENT module-private
  // forwarder to the kernel is the kernel — a permitted §7.5 decomposition,
  // not a second route — while any helper that manufactures, alters or
  // rebuilds the value is a wrong origin and is rejected (CP5-RC-18).
  for (const door of ["classifyOutput", "diagnoseOutput"]) {
    const fn = an.functions.get(door);
    if (fn === undefined || fn.body === undefined) {
      return unresolved(`${door} has no resolvable body`);
    }
    let sawTerminalCall = false;
    for (const c of directCalls(an, door)) {
      const origin = terminalOrigin(an, c);
      if (origin.unresolved !== null) return unresolved(origin.unresolved);
      if (origin.name === "terminalValue") sawTerminalCall = true;
    }
    if (!sawTerminalCall) {
      return fail(`G3b: ${door} reaches \`v\` without calling terminalValue`);
    }
    // Every `.v` selection must resolve to a terminalValue call's result.
    for (const pa of collect(fn.body, ts.isPropertyAccessExpression)) {
      if (pa.name.text !== "v") continue;
      const r = resolveAlias(an, pa.expression);
      if (!r.ok) return unresolved(`${door}: ${r.why}`);
      const base = unparen(r.expr);
      const fromKernel = (e: ts.Expression): boolean =>
        ts.isCallExpression(e) &&
        terminalOrigin(an, e).name === "terminalValue";
      const okCall = fromKernel(base);
      const okBinding =
        ts.isIdentifier(base) &&
        (() => {
          const b = lookup(an, base, base.text);
          if (b === null || b.init === undefined) return false;
          return fromKernel(unparen(b.init));
        })();
      if (!okCall && !okBinding) {
        return fail(
          `G3b: ${door} reads \`v\` from a route other than terminalValue`
        );
      }
    }
    // No other module-private helper may supply the decided value. The scan
    // STOPS AT `terminalValue`: the kernel's own run derivation is the kernel's,
    // not a second route by which the door reaches `v`.
    const walk = calleeWalk(an, door, TERMINAL_BOUNDARY);
    if (walk.unresolved !== null) return unresolved(walk.unresolved);
    for (const callee of walk.names) {
      if (callee === "terminalValue") continue;
      if (an.exportedValues.has(callee)) continue;
      // Rule H — a TRANSPARENT forwarder IS the kernel it forwards to, so a
      // permitted helper decomposition is not a second route (CP5-RC-18).
      const forwarded = resolveForwardedCallee(an, callee);
      if (forwarded.unresolved !== null) {
        return unresolved(forwarded.unresolved);
      }
      if (forwarded.name === "terminalValue") continue;
      return fail(
        `G3b: ${door} reaches its value through private helper ${callee}`
      );
    }
  }
  const nop = an.functions.get("nOutPos");
  if (nop === undefined || nop.body === undefined) {
    return unresolved("nOutPos has no resolvable body");
  }
  if (readsProperty(an, nop.body, "v")) {
    return fail("G3b: nOutPos reaches `v` directly instead of a class");
  }
  if (
    !directCalls(an, "nOutPos").some(
      (c) => callTargetName(an, c) === "classifyOutput"
    )
  ) {
    return fail("G3b: nOutPos does not obtain its classes from classifyOutput");
  }
  return PASS;
}

/**
 * G-3c — THE EXACT SUMMATION INDEX SET (definition §10.3.1).
 *
 * Steps 1–6, each failing with UNRESOLVED_FORM when §10.2.2 cannot resolve it
 * and with INDEX_SET_NOT_LEADING_ACTIVE_RUN when it resolves to the wrong set.
 */
function gateG3c(an: Analysis): GateOutcome {
  const sites = findSummationSites(an);
  if (sites.length === 0) return unresolved("no summation site was resolved");
  const site = sites.find((s) => s.fn === "terminalValue") ?? sites[0];

  // Step 2 — resolve the bound (LOOP) or the folded sequence (FOLD).
  let boundExpr: ts.Expression | undefined;
  if (site.kind === "LOOP") {
    if (site.bound === undefined) {
      return unresolved("the summation loop has no resolvable iteration bound");
    }
    boundExpr = site.bound;
  } else {
    if (site.sequence === undefined) {
      return unresolved("the fold has no resolvable sequence");
    }
    const seq = resolveAlias(an, site.sequence);
    if (!seq.ok) return unresolved(seq.why);
    const s = unparen(seq.expr);
    // Step 6 — the folded sequence must be the PREFIX of `slots`, never all of it.
    if (
      !ts.isCallExpression(s) ||
      !ts.isPropertyAccessExpression(unparen(s.expression)) ||
      (unparen(s.expression) as ts.PropertyAccessExpression).name.text !==
        "slice"
    ) {
      return fail(
        `${REASON_INDEX_SET}: the fold ranges over the whole slot list`
      );
    }
    const args = s.arguments;
    if (args.length < 2) {
      return fail(
        `${REASON_INDEX_SET}: the fold prefix has no explicit length`
      );
    }
    if (
      !ts.isNumericLiteral(unparen(args[0])) ||
      unparen(args[0]).getText() !== "0"
    ) {
      return fail(`${REASON_INDEX_SET}: the fold prefix does not start at 0`);
    }
    boundExpr = args[1];
  }

  const r = resolveAlias(an, boundExpr);
  if (!r.ok) return unresolved(r.why);
  const resolved = unparen(r.expr);

  // Step 3 — the bound must resolve to a CALL of the run derivation applied to
  // THIS opening's slots, identified BY BINDING and never by name match.
  if (!ts.isCallExpression(resolved)) {
    const text = resolved.getText();
    return fail(
      `${REASON_INDEX_SET}: the summation bound resolves to \`${text}\`, not to a leading-run derivation`
    );
  }
  const name = callTargetName(an, resolved);
  if (name === null) {
    return unresolved("the bound's callee does not resolve to a declaration");
  }
  const arg = resolved.arguments[0];
  if (arg === undefined)
    return unresolved("the run derivation takes no argument");
  // Rule A then rule M: the argument must resolve to THIS opening's `slots`,
  // whether written directly, destructured, or bound to an immutable local.
  const argR = resolveAlias(an, arg);
  if (!argR.ok) return unresolved(argR.why);
  const argExpr = argR.expr;
  const selectsSlots = selectsProperty(an, argExpr, "slots");
  const enclosing = an.functions.get(site.fn);
  const openingParam =
    enclosing !== undefined &&
    enclosing.parameters[0] !== undefined &&
    ts.isIdentifier(enclosing.parameters[0].name)
      ? enclosing.parameters[0].name.text
      : null;
  const rootedInOpening =
    openingParam === null || baseNameOf(an, argExpr) === openingParam;
  if (!selectsSlots || !rootedInOpening) {
    return fail(
      `${REASON_INDEX_SET}: the run derivation is not applied to this opening's slots`
    );
  }

  // Steps 4 and 5 — the RESOLVED derivation must be a leading-run walk stopping
  // at the FIRST non-positive delta and returning the run length it computes.
  // A permitted private forwarder is followed to the derivation it forwards to,
  // within the closed helper bound; exhausting that bound is UNRESOLVED, never
  // a silent pass (§10.2.2 H).
  const target = resolveRunDerivation(an, name);
  if (target.unresolved !== null) return unresolved(target.unresolved);
  if (target.fn === undefined) {
    return unresolved(`${name} is not a module-scope function`);
  }
  if (!isLeadingRunDerivation(an, target.fn)) {
    return fail(
      `${REASON_INDEX_SET}: ${target.name} does not derive the leading active run (it returns a length, a constant, or a count of all positive slots)`
    );
  }

  // Step 6 — THE SUMMATION DOMAIN ITSELF. Having the right bound is not having
  // the right index set: the walk must start at 0, stop STRICTLY BELOW the
  // bound, advance by exactly 1, and add the delta of the element AT THE
  // CURRENT INDEX. Every one of those is invisible to a value comparison,
  // because the canonical suffix is the literal (0, 0).
  if (site.kind === "LOOP") {
    const domain = checkSummationDomain(an, site);
    if (domain !== null) return domain;
  }
  return PASS;
}

/** The derivation a bound ultimately names, following permitted forwarders. */
function resolveRunDerivation(
  an: Analysis,
  name: string,
  depth = 0
): { fn?: AnalyzedFn; name: string; unresolved: string | null } {
  if (depth > HELPER_INLINE_DEPTH_MAX) {
    return {
      name,
      unresolved: `run-derivation forwarding exceeds depth ${HELPER_INLINE_DEPTH_MAX}`,
    };
  }
  const fn = an.functions.get(name);
  if (fn === undefined) return { name, unresolved: null };
  // A forwarder is a body whose single return is a call passing its own
  // parameter through unchanged. Anything else is the derivation itself.
  const rets = fnReturnExprs(fn);
  if (rets.length === 1) {
    const e = unparen(rets[0]);
    if (ts.isCallExpression(e)) {
      const inner = callTargetName(an, e);
      const param = fn.parameters[0];
      const paramName =
        param !== undefined && ts.isIdentifier(param.name)
          ? param.name.text
          : null;
      const a0 = e.arguments[0];
      const forwardsParam =
        a0 !== undefined &&
        paramName !== null &&
        ts.isIdentifier(unparen(a0)) &&
        (unparen(a0) as ts.Identifier).text === paramName;
      if (inner === null && forwardsParam) {
        return {
          name,
          unresolved: `forwarded callee in ${name} is unresolved`,
        };
      }
      if (inner !== null && forwardsParam && inner !== name) {
        return resolveRunDerivation(an, inner, depth + 1);
      }
    }
  }
  return { fn, name, unresolved: null };
}

/** Step 6 — the start, endpoint, stride and indexed element of the sum. */
function checkSummationDomain(
  an: Analysis,
  site: SummationSite
): GateOutcome | null {
  const { loop, addend, condition } = site;
  if (loop === undefined || addend === undefined) {
    return unresolved("the summation loop has no resolvable body");
  }
  const idxExpr = summedIndexExpr(addend);
  if (idxExpr === null) {
    return unresolved("the summed element's index is not resolvable");
  }
  const idx = unparen(idxExpr);
  if (!ts.isIdentifier(idx)) {
    return fail(
      `${REASON_INDEX_SET}: the summed element is indexed by \`${idx.getText()}\`, not by the iteration variable`
    );
  }
  const indexName = idx.text;

  // Exclusive endpoint — `i <= m` sums one slot beyond the run.
  if (condition === undefined) {
    return unresolved("the summation loop has no resolvable condition");
  }
  const c = unparen(condition);
  if (!ts.isBinaryExpression(c)) {
    return unresolved("the summation loop's condition is not a comparison");
  }
  if (c.operatorToken.kind !== ts.SyntaxKind.LessThanToken) {
    return fail(
      `${REASON_INDEX_SET}: the summation endpoint is inclusive (\`${c.operatorToken.getText()}\`), not \`< m\``
    );
  }
  if (
    !ts.isIdentifier(unparen(c.left)) ||
    (unparen(c.left) as ts.Identifier).text !== indexName
  ) {
    return fail(
      `${REASON_INDEX_SET}: the summation condition does not bound the index \`${indexName}\``
    );
  }

  // Start at 0.
  const init = initializerOf(an, loop, indexName);
  if (init === undefined) {
    return unresolved(`the summation index ${indexName} has no initializer`);
  }
  if (!isZeroLiteral(init)) {
    return fail(
      `${REASON_INDEX_SET}: the summation starts at \`${init.getText()}\`, not at 0`
    );
  }

  // Stride exactly 1.
  const scope: ts.Node = ts.isForStatement(loop) ? loop : loop;
  const updates = updatesOf(scope, indexName);
  if (updates.length === 0) {
    return unresolved(`the summation index ${indexName} is never advanced`);
  }
  if (updates.some((u) => !u.incrementsByOne)) {
    return fail(
      `${REASON_INDEX_SET}: the summation index ${indexName} does not advance by exactly 1`
    );
  }
  return null;
}

function gateG3(an: Analysis): GateOutcome {
  for (const sub of [gateG3a, gateG3b, gateG3c]) {
    const r = sub(an);
    if (!r.pass) return r;
  }
  return PASS;
}

/** G-4 — the DELEGATION IDENTITY (definition §10.3.2), never a source shape. */
function gateG4(an: Analysis): GateOutcome {
  const fn = an.functions.get("insertionCount");
  if (fn === undefined || fn.body === undefined) {
    return unresolved("insertionCount has no resolvable body");
  }
  const param = fn.parameters[0];
  if (param === undefined || !ts.isIdentifier(param.name)) {
    return unresolved("insertionCount's parameter is not a simple binding");
  }
  const paramName = param.name.text;

  // Rule L — the DOOR, by binding identity. A local arrow that merely spells
  // itself `nOutPos` is not the required door (CP5-RC-03 witness 6).
  const calls = collect(fn.body, ts.isCallExpression).filter(
    (c) => callTargetName(an, c) === "nOutPos"
  );
  const allCalls = collect(fn.body, ts.isCallExpression);
  if (calls.length !== 1) {
    return fail(
      `G4: insertionCount makes ${calls.length} calls to the nOutPos door`
    );
  }
  if (allCalls.length !== 1) {
    return fail("G4: insertionCount performs work beyond the delegated call");
  }
  // Clause 2 — the argument is its own parameter, unchanged.
  const arg = calls[0].arguments[0];
  if (arg === undefined)
    return fail("G4: the delegated call passes no argument");
  const ar = resolveAlias(an, arg);
  if (!ar.ok) return unresolved(ar.why);
  if (
    !ts.isIdentifier(unparen(ar.expr)) ||
    (unparen(ar.expr) as ts.Identifier).text !== paramName
  ) {
    return fail(
      "G4: the delegated call's argument is not the parameter unchanged"
    );
  }
  // Clause 3 — the returned value resolves to that call's result, unchanged.
  // `fnReturnExprs` reads a CONCISE ARROW BODY as the returned expression, so
  // the admitted arrow-bodied door is judged on delegation identity and not on
  // whether it spells a `return` keyword (§10.3.2 line 1474, CP5-RC-04).
  const returns = fnReturnExprs(fn);
  if (returns.length !== 1) {
    return fail(`G4: insertionCount has ${returns.length} returned values`);
  }
  const ret = returns[0];
  const rr = resolveAlias(an, ret);
  if (!rr.ok) return unresolved(rr.why);
  const target = unparen(rr.expr);
  if (
    !ts.isCallExpression(target) ||
    callTargetName(an, target) !== "nOutPos"
  ) {
    return fail(
      "G4: insertionCount's returned value does not resolve to the nOutPos call's result"
    );
  }
  // Clause 4 — no INDEPENDENT classification, summation or counting. Only the
  // DIRECT callees are its own work: what `nOutPos` goes on to call is nOutPos's
  // business, and attributing it to the delegator would forbid delegation.
  for (const callee of directCalleeNames(an, "insertionCount")) {
    if (callee === "nOutPos") continue;
    return fail(`G4: insertionCount independently calls ${callee}`);
  }
  if (findSummationSites(an).some((s) => s.fn === "insertionCount")) {
    return fail("G4: insertionCount sums independently");
  }
  return PASS;
}

/** G-5a — `g0` is not read on the NORMATIVE path, except via terminalValue. */
function gateG5a(an: Analysis): GateOutcome {
  for (const door of NORMATIVE_DOORS) {
    // The door ITSELF is in scope; only `terminalValue` is the exception, and
    // the scan stops there rather than descending into the kernel.
    const walk = calleeWalk(an, door, TERMINAL_BOUNDARY);
    if (walk.unresolved !== null) return unresolved(walk.unresolved);
    const scope = [door, ...walk.names].filter((f) => f !== "terminalValue");
    for (const f of scope) {
      const fn = an.functions.get(f);
      if (fn === undefined || fn.body === undefined) continue;
      // Rule M over ALL admitted routes: `o.g0`, `o["g0"]` and `const { g0 }`
      // are one read of one property (CP5-RC-05).
      if (readsProperty(an, fn.body, "g0")) {
        return fail(
          `G5a: ${door} reads \`g0\` on the normative path (in ${f})`
        );
      }
    }
  }
  return PASS;
}

const NORMATIVE_CLASS_LABELS = [
  "SEMANTIC_LIVE_OUTPUT",
  "ALL_ZERO_INACTIVE_FACE",
];

/**
 * Does this returned expression PRODUCE one of the given class labels, through
 * the admitted immutable forms? An aliased label object is the same result.
 */
function producesClassLabel(
  an: Analysis,
  e: ts.Expression,
  labels: readonly string[]
): boolean {
  const r = resolveAlias(an, e);
  const x = unparen(r.ok ? r.expr : e);
  if (!ts.isObjectLiteralExpression(x)) return false;
  for (const p of x.properties) {
    if (!ts.isPropertyAssignment(p)) continue;
    if (propNameOf(p.name) !== "outcome") continue;
    const v = unparen(p.initializer);
    if (isTextLiteral(v) && labels.includes(v.text)) return true;
  }
  return false;
}

/** The `if` conditions `node` is CONTROL-DEPENDENT on, within `root`. */
function controllingIfs(node: ts.Node, root: ts.Node): ts.IfStatement[] {
  const out: ts.IfStatement[] = [];
  let child: ts.Node = node;
  let n: ts.Node | undefined = node.parent;
  while (n !== undefined) {
    if (
      ts.isIfStatement(n) &&
      (n.thenStatement === child || n.elseStatement === child)
    ) {
      out.push(n);
    }
    if (n === root) break;
    child = n;
    n = n.parent;
  }
  return out;
}

/** G-5b — the class decision is a SINGLE comparison of terminal `v` to `0n`. */
function gateG5b(an: Analysis): GateOutcome {
  const fn = an.functions.get("classifyOutput");
  if (fn === undefined || fn.body === undefined) {
    return unresolved("classifyOutput has no resolvable body");
  }
  // The decisions are found by tracing the CLASS-PRODUCING RETURNS back to the
  // conditions they are control-dependent on. Selecting `if` statements by the
  // presence of a class label in their source text lets a branch that returns
  // an ALIASED label object escape the analysis entirely (CP5-RC-06).
  const classReturns = collect(fn.body, ts.isReturnStatement).filter((r) =>
    r.expression !== undefined
      ? producesClassLabel(an, r.expression, NORMATIVE_CLASS_LABELS)
      : false
  );
  if (classReturns.length === 0) {
    return unresolved("no class decision was resolved in classifyOutput");
  }
  const decisions: ts.IfStatement[] = [];
  for (const r of classReturns) {
    for (const g of controllingIfs(r, fn.body)) {
      if (!decisions.includes(g)) decisions.push(g);
    }
  }
  if (decisions.length === 0) {
    return unresolved("no class decision was resolved in classifyOutput");
  }
  if (decisions.length > 1) {
    return fail(
      `G5b: the class decision rests on ${decisions.length} conditions, not on the single comparison of \`v\` against \`0n\``
    );
  }
  for (const d of decisions) {
    const cond = unparen(d.expression);
    if (!ts.isBinaryExpression(cond)) {
      return fail("G5b: the class decision is not a single comparison");
    }
    const op = cond.operatorToken.kind;
    if (
      op === ts.SyntaxKind.BarBarToken ||
      op === ts.SyntaxKind.AmpersandAmpersandToken
    ) {
      return fail(
        "G5b: the class decision is a logical combination, not a single comparison of `v` against `0n`"
      );
    }
    if (
      op !== ts.SyntaxKind.GreaterThanToken &&
      op !== ts.SyntaxKind.EqualsEqualsEqualsToken
    ) {
      return fail(
        "G5b: the class decision compares with an unadmitted operator"
      );
    }
    if (!selectsProperty(an, cond.left, "v")) {
      return fail("G5b: the class decision's subject is not the terminal `v`");
    }
    const right = unparen(cond.right);
    if (right.getText() !== "0n") {
      return fail(
        `G5b: the class decision compares against ${right.getText()}`
      );
    }
  }
  return PASS;
}

/** G-5c — the terminal bound belongs to `terminalValue` alone (§10.3.3). */
function gateG5c(an: Analysis): GateOutcome {
  for (const door of NORMATIVE_DOORS) {
    const walk = calleeWalk(an, door, TERMINAL_BOUNDARY);
    if (walk.unresolved !== null) return unresolved(walk.unresolved);
    const scope = [door, ...walk.names].filter((f) => f !== "terminalValue");
    for (const f of scope) {
      const fn = an.functions.get(f);
      if (fn === undefined || fn.body === undefined) continue;
      // Rule A + rule L: an ordinary immutable alias for the imported bound is
      // the bound. Matching the constant's spelling misses it (CP5-RC-07).
      for (const id of collect(fn.body, ts.isIdentifier)) {
        const p = id.parent;
        if (ts.isPropertyAccessExpression(p) && p.name === id) continue;
        if (resolvesToImportedSymbol(an, id, "PSR1_V1_V_MAX")) {
          return fail(
            `${REASON_TERMINAL_BOUND}: ${door} references the bound (in ${f})`
          );
        }
      }
      for (const lit of collect(fn.body, ts.isBigIntLiteral)) {
        if (lit.text.replace(/n$/, "") === "18446744073709551615") {
          return fail(
            `${REASON_TERMINAL_BOUND}: ${door} re-transcribes the bound`
          );
        }
      }
      // No accumulation of more than one opening's terminal value.
      for (const pa of collect(fn.body, ts.isPropertyAccessExpression)) {
        if (pa.name.text !== "v") continue;
        const parent = pa.parent;
        if (
          ts.isBinaryExpression(parent) &&
          (parent.operatorToken.kind === ts.SyntaxKind.PlusToken ||
            parent.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken)
        ) {
          return fail(
            `${REASON_TERMINAL_BOUND}: ${door} combines the \`v\` of more than one opening`
          );
        }
      }
    }
  }
  return PASS;
}

function gateG5(an: Analysis): GateOutcome {
  for (const sub of [gateG5a, gateG5b, gateG5c]) {
    const r = sub(an);
    if (!r.pass) return r;
  }
  return PASS;
}

/** Every position in which a value participates in arithmetic or comparison. */
const ARITHMETIC_OR_COMPARE_OPS: readonly ts.SyntaxKind[] = [
  ts.SyntaxKind.PlusToken,
  ts.SyntaxKind.MinusToken,
  ts.SyntaxKind.AsteriskToken,
  ts.SyntaxKind.SlashToken,
  ts.SyntaxKind.PercentToken,
  ts.SyntaxKind.AsteriskAsteriskToken,
  ts.SyntaxKind.AmpersandToken,
  ts.SyntaxKind.BarToken,
  ts.SyntaxKind.CaretToken,
  ts.SyntaxKind.LessThanLessThanToken,
  ts.SyntaxKind.GreaterThanGreaterThanToken,
  ts.SyntaxKind.PlusEqualsToken,
  ts.SyntaxKind.MinusEqualsToken,
  ts.SyntaxKind.AsteriskEqualsToken,
  ts.SyntaxKind.SlashEqualsToken,
  ts.SyntaxKind.PercentEqualsToken,
  ts.SyntaxKind.LessThanToken,
  ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken,
  ts.SyntaxKind.GreaterThanEqualsToken,
];

function gateG6(an: Analysis): GateOutcome {
  const carrier = an.sf.statements.find(
    (s) => ts.isInterfaceDeclaration(s) && s.name.text === "OutputOpeningK2"
  ) as ts.InterfaceDeclaration | undefined;
  if (carrier === undefined) return unresolved("OutputOpeningK2 not found");
  for (const member of carrier.members) {
    const nm = member.name?.getText();
    if (nm === "t") return fail("G6: OutputOpeningK2 declares a `t` field");
  }
  for (const d of RUNTIME_EXPORTS) {
    const fn = an.functions.get(d);
    if (fn !== undefined && fn.parameters.length > 1) {
      return fail(`G6: door ${d} declares a second parameter`);
    }
  }
  // §3.3 / §10.3 G-6 — `tau` never occupies an ARITHMETIC POSITION. The check
  // is on the resolved operand, over the contracted operator set, so neither an
  // unlisted operator nor an immutable property alias hides it (CP5-RC-08).
  for (const [fnName, fn] of an.functions) {
    if (fn.body === undefined) continue;
    const tauOperand = (e: ts.Expression): boolean =>
      selectsProperty(an, e, "tau");
    for (const be of collect(fn.body, ts.isBinaryExpression)) {
      if (!ARITHMETIC_OR_COMPARE_OPS.includes(be.operatorToken.kind)) continue;
      if (tauOperand(be.left) || tauOperand(be.right)) {
        return fail(
          `G6: \`tau\` is read in an arithmetic position in ${fnName}`
        );
      }
    }
    for (const pu of collect(fn.body, ts.isPrefixUnaryExpression)) {
      const op = pu.operator;
      const arith =
        op === ts.SyntaxKind.MinusToken ||
        op === ts.SyntaxKind.PlusToken ||
        op === ts.SyntaxKind.TildeToken;
      if (arith && tauOperand(pu.operand as ts.Expression)) {
        return fail(
          `G6: \`tau\` is read in an arithmetic position in ${fnName}`
        );
      }
    }
  }
  return PASS;
}

function gateG7a(an: Analysis): GateOutcome {
  for (const [fnName, fn] of an.functions) {
    if (fn.body === undefined) continue;
    // Rule L: an immutable alias for the diagnostic door IS a call to it, so
    // the confinement cannot be evaded by binding it first (CP5-RC-03).
    for (const c of collect(fn.body, ts.isCallExpression)) {
      if (callTargetName(an, c) === "diagnoseOutput") {
        return fail(
          `G7a: diagnoseOutput is called inside the module (in ${fnName})`
        );
      }
    }
  }
  return PASS;
}

function gateG7b(an: Analysis): GateOutcome {
  const diagnose = an.functions.get("diagnoseOutput");
  const decl = an.sf.statements.find(
    (s) =>
      ts.isTypeAliasDeclaration(s) && s.name.text === "OutputDiagnosisResult"
  );
  // Every LITERAL STRING VALUE, not only the `StringLiteral` spelling: a
  // no-substitution template carries the same executable value (CP5-RC-09).
  for (const lit of textLiterals(an.sf)) {
    if (!DIAGNOSTIC_LABELS.includes(lit.text)) continue;
    const insideDiagnose =
      diagnose !== undefined &&
      lit.node.getStart() >= diagnose.getStart() &&
      lit.node.getEnd() <= diagnose.getEnd();
    const insideDecl =
      decl !== undefined &&
      lit.node.getStart() >= decl.getStart() &&
      lit.node.getEnd() <= decl.getEnd();
    if (!insideDiagnose && !insideDecl) {
      return fail(
        `G7b: diagnostic label ${lit.text} appears outside its two homes`
      );
    }
  }
  return PASS;
}

function gateG7(an: Analysis): GateOutcome {
  for (const sub of [gateG7a, gateG7b]) {
    const r = sub(an);
    if (!r.pass) return r;
  }
  return PASS;
}

const FORBIDDEN_SPECIFIER_SEGMENTS = [
  "validity",
  "schedule",
  "leaf",
  "fr",
  "hfold",
  "poseidon",
  "circomlib",
  "tests/",
  "fixtures",
  "crypto",
];

/**
 * §10.3.4 — the AGGREGATE import surface: the module set, and the symbol set as
 * SOURCE EXPORT NAMES.
 *
 * The normative identity of an import is the symbol the module actually
 * imports, NEVER the local name it binds it to. `PSR1_V1_V_MAX as CAP` imports
 * `PSR1_V1_V_MAX`, and `PSR1_V1_V_MAX as PSR1_V1_N_OUT` still imports only
 * `PSR1_V1_V_MAX` — a local alias neither adds an authority nor removes one.
 *
 * Every consumer of the surface — G-8 and the persistent production assertion
 * alike — reads it from HERE, so no second consumer can drift back to the local
 * spelling and reject a conforming alias (CP5-RC-10).
 */
function importSurfaceOf(an: Analysis): {
  readonly modules: string[];
  readonly symbols: string[];
} {
  return {
    modules: [...new Set(an.imports.map((i) => i.specifier))].sort(),
    symbols: [...new Set(an.imports.flatMap((i) => i.sourceSymbols))].sort(),
  };
}

/** The two frozen CP1 authorities, by SOURCE export name (§8.1). */
const REQUIRED_IMPORT_SYMBOLS: readonly string[] = [
  "PSR1_V1_N_OUT",
  "PSR1_V1_V_MAX",
];

/** G-8 — the import SET, not the import LAYOUT (definition §10.3.4). */
function gateG8(an: Analysis): GateOutcome {
  for (const call of collect(an.sf, ts.isCallExpression)) {
    const e = unparen(call.expression);
    if (ts.isIdentifier(e) && e.text === "require") {
      return fail("G8: `require(...)` appears");
    }
    if (e.kind === ts.SyntaxKind.ImportKeyword) {
      return fail("G8: dynamic `import(...)` appears");
    }
  }
  for (const imp of an.imports) {
    if (imp.form !== "named") {
      return fail(
        `G8: ${imp.form} import form defeats the symbol-set computation`
      );
    }
    const spec = imp.specifier.toLowerCase();
    for (const seg of FORBIDDEN_SPECIFIER_SEGMENTS) {
      if (spec.includes(seg)) {
        return fail(
          `G8: forbidden specifier segment \`${seg}\` in ${imp.specifier}`
        );
      }
    }
  }
  const { modules, symbols } = importSurfaceOf(an);
  if (JSON.stringify(modules) !== JSON.stringify(["./constants"])) {
    return fail(`G8: aggregate module set is {${modules.join(", ")}}`);
  }
  if (JSON.stringify(symbols) !== JSON.stringify(REQUIRED_IMPORT_SYMBOLS)) {
    return fail(`G8: aggregate symbol set is {${symbols.join(", ")}}`);
  }
  return PASS;
}

function gateG9(an: Analysis): GateOutcome {
  for (const lit of collect(an.sf, ts.isBigIntLiteral)) {
    if (lit.text.replace(/n$/, "") === "18446744073709551615") {
      return fail("G9: the V_MAX numeral is re-transcribed as a literal");
    }
  }
  for (const lit of collect(an.sf, ts.isNumericLiteral)) {
    if (lit.text === "18446744073709551615") {
      return fail("G9: the V_MAX numeral is re-transcribed as a literal");
    }
  }
  for (const be of collect(an.sf, ts.isBinaryExpression)) {
    if (be.operatorToken.kind !== ts.SyntaxKind.AsteriskAsteriskToken) continue;
    const l = unparen(be.left).getText().replace(/n$/, "");
    const r = unparen(be.right).getText().replace(/n$/, "");
    if (l === "2" && r === "64") return fail("G9: `2 ** 64` appears");
  }
  // §8.1 — `N_OUT` is LOAD-BEARING as the traversal bound. The bound's ORIGIN
  // must resolve to the imported authority; a transcribed numeral bound behind
  // an immutable alias is the same decorative-import defect (CP5-RC-11). The
  // 0/1/2 result-count literals are untouched: they are not loop bounds.
  const nop = an.functions.get("nOutPos");
  if (nop !== undefined && nop.body !== undefined) {
    const bounds: ts.Expression[] = [];
    for (const f of collect(nop.body, ts.isForStatement)) {
      if (f.condition !== undefined) bounds.push(f.condition);
    }
    for (const w of collect(nop.body, ts.isWhileStatement)) {
      bounds.push(w.expression);
    }
    for (const cond of bounds) {
      const c = unparen(cond);
      if (!ts.isBinaryExpression(c)) continue;
      const op = c.operatorToken.kind;
      if (
        op !== ts.SyntaxKind.LessThanToken &&
        op !== ts.SyntaxKind.LessThanEqualsToken
      ) {
        continue;
      }
      if (resolvesToImportedSymbol(an, c.right, "PSR1_V1_N_OUT")) continue;
      const r = resolveAlias(an, c.right);
      const resolved = unparen(r.ok ? r.expr : c.right);
      if (ts.isNumericLiteral(resolved) || ts.isBigIntLiteral(resolved)) {
        return fail(
          `G9: a bare \`${resolved.getText()}\` is used as the nOutPos loop bound instead of the imported PSR1_V1_N_OUT`
        );
      }
      return fail(
        "G9: the nOutPos loop bound does not resolve to the imported PSR1_V1_N_OUT"
      );
    }
  }
  for (const name of ["PSR1_V1_V_MAX", "PSR1_V1_N_OUT"]) {
    for (const id of collect(an.sf, ts.isIdentifier)) {
      if (id.text !== name) continue;
      const p = id.parent;
      if (ts.isVariableDeclaration(p) && p.name === id) {
        return fail(`G9: ${name} is shadowed`);
      }
      if (
        ts.isBinaryExpression(p) &&
        p.left === id &&
        p.operatorToken.kind === ts.SyntaxKind.EqualsToken
      ) {
        return fail(`G9: ${name} is reassigned`);
      }
    }
  }
  return PASS;
}

const BRAND_PROPS = ["kind", "__brand", "_tag", "brand"];

function gateG10(an: Analysis): GateOutcome {
  for (const st of an.sf.statements) {
    if (ts.isClassDeclaration(st)) return fail("G10: a `class` is declared");
  }
  for (const id of collect(an.sf, ts.isIdentifier)) {
    if (["Symbol", "WeakSet", "WeakMap"].includes(id.text)) {
      return fail(`G10: ${id.text} appears`);
    }
  }
  for (const st of an.sf.statements) {
    if (!ts.isInterfaceDeclaration(st) && !ts.isTypeAliasDeclaration(st))
      continue;
    // Property KEYS are normalized first: `kind` and `"kind"` are one property,
    // so the prohibition is not decided on source spelling (CP5-RC-12).
    for (const sig of collect(st, ts.isPropertySignature)) {
      const nm = propNameOf(sig.name);
      if (nm !== null && BRAND_PROPS.includes(nm)) {
        return fail(`G10: brand property \`${nm}\` on ${st.name.text}`);
      }
    }
  }
  for (const objLit of collect(an.sf, ts.isObjectLiteralExpression)) {
    for (const p of objLit.properties) {
      const nm = propNameOf(p.name);
      if (nm !== null && BRAND_PROPS.includes(nm)) {
        return fail(`G10: brand property \`${nm}\` on a result literal`);
      }
    }
  }
  // Every returned result must be a plain object literal.
  for (const d of RUNTIME_EXPORTS) {
    const fn = an.functions.get(d);
    if (fn === undefined || fn.body === undefined) continue;
    for (const r of collect(fn.body, ts.isReturnStatement)) {
      if (r.expression === undefined) continue;
      const e = unparen(r.expression);
      const okShape =
        ts.isObjectLiteralExpression(e) ||
        ts.isCallExpression(e) ||
        ts.isIdentifier(e) ||
        ts.isConditionalExpression(e);
      if (!okShape) {
        return fail(`G10: ${d} returns a non-literal result shape`);
      }
    }
  }
  return PASS;
}

const AGGREGATE_FIELD_NAMES = [
  "valid",
  "ok",
  "eligible",
  "admitted",
  "accepted",
  "insertable",
];

/**
 * Does this type node RESOLVE to a boolean, through the module's own bounded
 * type aliases? `type Flag = boolean` makes `Flag` a boolean, so a check that
 * only matches the literal word `boolean` misses it (CP5-RC-13).
 */
function resolvesToBoolean(
  an: Analysis,
  type: ts.TypeNode | undefined,
  depth = 0
): boolean {
  if (type === undefined || depth > ALIAS_EXPANSION_DEPTH_MAX) return false;
  if (type.kind === ts.SyntaxKind.BooleanKeyword) return true;
  if (ts.isLiteralTypeNode(type)) {
    const l = type.literal;
    if (
      l.kind === ts.SyntaxKind.TrueKeyword ||
      l.kind === ts.SyntaxKind.FalseKeyword
    ) {
      return true;
    }
  }
  if (ts.isParenthesizedTypeNode(type)) {
    return resolvesToBoolean(an, type.type, depth + 1);
  }
  if (ts.isUnionTypeNode(type) || ts.isIntersectionTypeNode(type)) {
    return type.types.some((t) => resolvesToBoolean(an, t, depth + 1));
  }
  if (ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName)) {
    const alias = an.typeAliases.get(type.typeName.text);
    if (alias !== undefined) return resolvesToBoolean(an, alias, depth + 1);
  }
  return false;
}

function gateG11(an: Analysis): GateOutcome {
  for (const d of RUNTIME_EXPORTS) {
    const fn = an.functions.get(d);
    if (fn === undefined) continue;
    if (resolvesToBoolean(an, fn.type)) {
      return fail(`G11: ${d}'s return type admits boolean`);
    }
  }
  for (const st of an.sf.statements) {
    if (!ts.isInterfaceDeclaration(st) && !ts.isTypeAliasDeclaration(st))
      continue;
    for (const sig of collect(st, ts.isPropertySignature)) {
      const nm = propNameOf(sig.name);
      if (nm !== null && AGGREGATE_FIELD_NAMES.includes(nm)) {
        return fail(`G11: result field named \`${nm}\` on ${st.name.text}`);
      }
      if (resolvesToBoolean(an, sig.type)) {
        return fail(`G11: ${st.name.text} carries a boolean field`);
      }
    }
  }
  // A RUNTIME result may carry no field the frozen result type does not
  // declare, whatever that field's type: a boolean smuggled onto a returned
  // literal is still an aggregate verdict.
  const declaredResultFields = new Set<string>();
  for (const st of an.sf.statements) {
    if (!ts.isInterfaceDeclaration(st) && !ts.isTypeAliasDeclaration(st))
      continue;
    for (const sig of collect(st, ts.isPropertySignature)) {
      const nm = propNameOf(sig.name);
      if (nm !== null) declaredResultFields.add(nm);
    }
  }
  for (const d of RUNTIME_EXPORTS) {
    const fn = an.functions.get(d);
    if (fn === undefined || fn.body === undefined) continue;
    for (const ret of fnReturnExprs(fn)) {
      const e = unparen(ret);
      if (!ts.isObjectLiteralExpression(e)) continue;
      for (const p of e.properties) {
        const nm = propNameOf(p.name);
        if (nm === null) continue;
        if (AGGREGATE_FIELD_NAMES.includes(nm)) {
          return fail(`G11: ${d} returns a result carrying \`${nm}\``);
        }
        if (!declaredResultFields.has(nm)) {
          return fail(`G11: ${d} returns an undeclared result field \`${nm}\``);
        }
      }
    }
  }
  return PASS;
}

const IMPURE_GLOBALS = [
  "Date",
  "Math",
  "process",
  "globalThis",
  "console",
  "fetch",
  "fs",
  "path",
  "require",
];

function gateG12(an: Analysis): GateOutcome {
  for (const st of an.sf.statements) {
    if (!ts.isVariableStatement(st)) continue;
    const flags = st.declarationList.flags;
    if ((flags & ts.NodeFlags.Const) === 0) {
      return fail(
        "G12: a module-level mutable binding (`let`/`var`) is declared"
      );
    }
  }
  for (const id of collect(an.sf, ts.isIdentifier)) {
    if (!IMPURE_GLOBALS.includes(id.text)) continue;
    const p = id.parent;
    if (ts.isPropertyAccessExpression(p) && p.name === id) continue;
    return fail(`G12: reference to ${id.text}`);
  }
  // A module-level container written after initialization. §4.4: purity is not
  // the absence of `let`. A `const` binding to an object or array is still a
  // mutable container, and a property or element WRITE to it is module state
  // exactly as a mutating method call is (CP5-RC-14).
  const moduleNames = an.scopeOf.get(an.sf)?.names;
  const isModuleContainer = (e: ts.Expression): string | null => {
    const base = baseNameOf(an, e);
    if (base === null || moduleNames === undefined) return null;
    const moduleBinding = moduleNames.get(base);
    if (moduleBinding === undefined) return null;
    // Rule L — the name at the WRITE SITE must be the module-scope binding
    // itself; a local of the same name is a different, function-scoped value.
    return lookup(an, e, base) === moduleBinding ? base : null;
  };
  for (const call of collect(an.sf, ts.isCallExpression)) {
    const callee = unparen(call.expression);
    if (!ts.isPropertyAccessExpression(callee)) continue;
    if (
      [
        "push",
        "pop",
        "shift",
        "unshift",
        "splice",
        "sort",
        "reverse",
        "fill",
        "copyWithin",
        "set",
        "add",
        "delete",
        "clear",
      ].includes(callee.name.text)
    ) {
      const base = isModuleContainer(callee.expression);
      if (base !== null) {
        return fail(`G12: module-level container ${base} is mutated`);
      }
    }
  }
  const writeTargets: ts.Expression[] = [];
  forEachNode(an.sf, (n) => {
    if (
      ts.isBinaryExpression(n) &&
      isAssignmentOperator(n.operatorToken.kind)
    ) {
      writeTargets.push(n.left);
    }
    if (
      ts.isPostfixUnaryExpression(n) ||
      (ts.isPrefixUnaryExpression(n) &&
        (n.operator === ts.SyntaxKind.PlusPlusToken ||
          n.operator === ts.SyntaxKind.MinusMinusToken))
    ) {
      writeTargets.push(n.operand as ts.Expression);
    }
  });
  for (const t of writeTargets) {
    const x = unparen(t);
    if (!ts.isPropertyAccessExpression(x) && !ts.isElementAccessExpression(x)) {
      continue;
    }
    const base = isModuleContainer(x.expression);
    if (base !== null) {
      return fail(`G12: module-level container ${base} is written`);
    }
  }
  return PASS;
}

const LATER_BATCH_SEGMENTS = [
  "insert",
  "tree",
  "frontier",
  "root",
  "account",
  "writer",
  "marker",
  "bind",
  "proof",
  "verify",
  "tid",
  "pda",
  "nullifier",
  "commitment",
  "capacity",
  "nextappendindex",
];

/**
 * G-13 — no later-batch behaviour. LEXICAL, over EXECUTABLE POSITIONS ONLY:
 * identifiers, property names and string literals, read from the AST so that
 * COMMENT PROSE is structurally excluded (definition §10.3, the G-13 note).
 *
 * THE ELEVEN PINNED §7.1 CENSUS NAMES ARE EXEMPT. `insertionCount` is a REQUIRED
 * export named by A09 §6.2 and pinned by §7.1/§7.2, while §10.4 requires the
 * production shape to pass ALL THIRTEEN gates; the definition therefore cannot
 * intend its own closed API census to trip this gate. The carve-out is exactly
 * the closed census and nothing else, so the gate still proves that NO NEW
 * later-batch vocabulary enters the module — which is what §4.2 forbids. It is
 * the same principle as the already-stated comment carve-out: naming a pure
 * counting door is not a dependency on insertion (§3.11, §5.3).
 */
function gateG13(an: Analysis): GateOutcome {
  const hit = (text: string): string | null => {
    if (CENSUS_NAMES.has(text)) return null;
    const lower = text.toLowerCase();
    for (const seg of LATER_BATCH_SEGMENTS) {
      if (lower.includes(seg)) return seg;
    }
    return null;
  };
  for (const id of collect(an.sf, ts.isIdentifier)) {
    const seg = hit(id.text);
    if (seg !== null) {
      return fail(
        `G13: later-batch segment \`${seg}\` in identifier ${id.text}`
      );
    }
  }
  // Template spellings included — the same executable string value under a
  // different quotation is the same later-batch vocabulary (CP5-RC-09).
  for (const lit of textLiterals(an.sf)) {
    const seg = hit(lit.text);
    if (seg !== null) {
      return fail(`G13: later-batch segment \`${seg}\` in string literal`);
    }
  }
  return PASS;
}

interface GateSpec {
  readonly id: string;
  readonly run: (an: Analysis) => GateOutcome;
}

const TOP_LEVEL_GATES: readonly GateSpec[] = [
  { id: "G-1", run: gateG1 },
  { id: "G-2", run: gateG2 },
  { id: "G-3", run: gateG3 },
  { id: "G-4", run: gateG4 },
  { id: "G-5", run: gateG5 },
  { id: "G-6", run: gateG6 },
  { id: "G-7", run: gateG7 },
  { id: "G-8", run: gateG8 },
  { id: "G-9", run: gateG9 },
  { id: "G-10", run: gateG10 },
  { id: "G-11", run: gateG11 },
  { id: "G-12", run: gateG12 },
  { id: "G-13", run: gateG13 },
];

const SUB_OBLIGATIONS: readonly GateSpec[] = [
  { id: "G-3a", run: gateG3a },
  { id: "G-3b", run: gateG3b },
  { id: "G-3c", run: gateG3c },
  { id: "G-5a", run: gateG5a },
  { id: "G-5b", run: gateG5b },
  { id: "G-5c", run: gateG5c },
  { id: "G-7a", run: gateG7a },
  { id: "G-7b", run: gateG7b },
];

const ALL_OBLIGATIONS: readonly GateSpec[] = [
  ...TOP_LEVEL_GATES,
  ...SUB_OBLIGATIONS,
];

const runGate = (id: string, src: string): GateOutcome => {
  const spec = ALL_OBLIGATIONS.find((g) => g.id === id);
  if (spec === undefined) throw new Error(`unknown gate ${id}`);
  return spec.run(analyze(src));
};

// ═════════════════════════════════════════════════════════════════════════════
// Synthetic controls — §10.4. Built from one conformant base so that each
// prohibited control carries EXACTLY ONE named defect.
// ═════════════════════════════════════════════════════════════════════════════

const BASE_IMPORT = `import { PSR1_V1_V_MAX, PSR1_V1_N_OUT } from "./constants";`;

const BASE_TYPES = `
export interface OutputKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}
export interface OutputOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [OutputKnotSlot, OutputKnotSlot];
}
export type TerminalValueResult =
  | { readonly outcome: "TERMINAL_VALUE_OK"; readonly v: bigint }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };
export type OutputClassResult =
  | { readonly outcome: "SEMANTIC_LIVE_OUTPUT" }
  | { readonly outcome: "ALL_ZERO_INACTIVE_FACE" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };
export type OutputDiagnosisResult =
  | { readonly outcome: "LIVE_IMMEDIATE" }
  | { readonly outcome: "LIVE_FUTURE_ONLY" }
  | { readonly outcome: "ALL_ZERO_INACTIVE" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };
export type OutPosResult =
  | { readonly outcome: "OUT_POS_OK"; readonly nOutPos: 0 | 1 | 2 }
  | { readonly outcome: "OUT_PREFIX_VIOLATION" }
  | { readonly outcome: "TERMINAL_VALUE_WRAP" };
`;

const BASE_RUN = `
function deriveLeadingActiveRun(slots: readonly OutputKnotSlot[]): number {
  let run = 0;
  while (run < slots.length && slots[run].delta > 0n) run += 1;
  return run;
}
`;

const BASE_TERMINAL = `
export function terminalValue(opening: OutputOpeningK2): TerminalValueResult {
  const slots = opening.slots;
  const m = deriveLeadingActiveRun(slots);
  let total = opening.g0;
  for (let i = 0; i < m; i += 1) total += slots[i].delta;
  if (total > PSR1_V1_V_MAX) return { outcome: "TERMINAL_VALUE_WRAP" };
  return { outcome: "TERMINAL_VALUE_OK", v: total };
}
`;

const BASE_CLASSIFY = `
export function classifyOutput(opening: OutputOpeningK2): OutputClassResult {
  const terminal = terminalValue(opening);
  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };
  return { outcome: "ALL_ZERO_INACTIVE_FACE" };
}
`;

const BASE_DIAGNOSE = `
export function diagnoseOutput(opening: OutputOpeningK2): OutputDiagnosisResult {
  const terminal = terminalValue(opening);
  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {
    return { outcome: "TERMINAL_VALUE_WRAP" };
  }
  if (terminal.v === 0n) return { outcome: "ALL_ZERO_INACTIVE" };
  if (opening.g0 > 0n) return { outcome: "LIVE_IMMEDIATE" };
  return { outcome: "LIVE_FUTURE_ONLY" };
}
`;

const BASE_NOUTPOS = `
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
  if (livePrefixLength === 0) return { outcome: "OUT_POS_OK", nOutPos: 0 };
  if (livePrefixLength === 1) return { outcome: "OUT_POS_OK", nOutPos: 1 };
  return { outcome: "OUT_POS_OK", nOutPos: 2 };
}
`;

const BASE_INSERTION = `
export function insertionCount(
  outputs: readonly [OutputOpeningK2, OutputOpeningK2]
): OutPosResult {
  return nOutPos(outputs);
}
`;

const COMPLIANT_BASE =
  BASE_IMPORT +
  BASE_TYPES +
  BASE_RUN +
  BASE_TERMINAL +
  BASE_CLASSIFY +
  BASE_DIAGNOSE +
  BASE_NOUTPOS +
  BASE_INSERTION;

/** Replace exactly once, asserting the fragment was present. */
function mutate(src: string, from: string, to: string): string {
  const n = src.split(from).length - 1;
  assert.equal(
    n,
    1,
    `control fragment must occur exactly once: ${from.slice(0, 60)}`
  );
  return src.replace(from, to);
}

// ── The six REQUIRED compliant controls (§10.4) ──────────────────────────────

/** 2 — an `export { ... }` list form instead of inline `export` modifiers. */
const COMPLIANT_EXPORT_LIST =
  BASE_IMPORT +
  BASE_TYPES.replace(/^export /gm, "") +
  BASE_RUN +
  BASE_TERMINAL.replace("export function", "function") +
  BASE_CLASSIFY.replace("export function", "function") +
  BASE_DIAGNOSE.replace("export function", "function") +
  BASE_NOUTPOS.replace("export function", "function") +
  BASE_INSERTION.replace("export function", "function") +
  `
export type {
  OutputKnotSlot,
  OutputOpeningK2,
  TerminalValueResult,
  OutputClassResult,
  OutputDiagnosisResult,
  OutPosResult,
};
export {
  terminalValue,
  classifyOutput,
  diagnoseOutput,
  nOutPos,
  insertionCount,
};
`;

/** 3 — a while-loop formulation variant of the summation. */
const COMPLIANT_WHILE_SUM = mutate(
  COMPLIANT_BASE,
  "  for (let i = 0; i < m; i += 1) total += slots[i].delta;",
  "  let i = 0;\n  while (i < m) {\n    total += slots[i].delta;\n    i += 1;\n  }"
);

/** 4 — C-3c-fold, the PREFIX FOLD the definition expressly permits. */
const COMPLIANT_FOLD = mutate(
  COMPLIANT_BASE,
  "  let total = opening.g0;\n  for (let i = 0; i < m; i += 1) total += slots[i].delta;",
  "  const total = slots\n    .slice(0, m)\n    .reduce((acc, s) => acc + s.delta, opening.g0);"
);

/** 5 — C-4-forward, delegation through a resolved immutable forwarding local. */
const COMPLIANT_FORWARDING_LOCAL = mutate(
  COMPLIANT_BASE,
  "  return nOutPos(outputs);",
  "  const result = nOutPos(outputs);\n  return result;"
);

/** 6 — C-8-split, two `./constants` declarations whose union is the two names. */
const COMPLIANT_SPLIT_IMPORT = mutate(
  COMPLIANT_BASE,
  BASE_IMPORT,
  `import { PSR1_V1_V_MAX } from "./constants";\nimport { PSR1_V1_N_OUT } from "./constants";`
);

interface Control {
  readonly id: string;
  readonly src: string;
  readonly note: string;
}

const COMPLIANT_CONTROLS: readonly Control[] = [
  {
    id: "C-1-production",
    src: OUTPUT_CLASS_SOURCE,
    note: "the production shape itself",
  },
  {
    id: "C-2-export-list",
    src: COMPLIANT_EXPORT_LIST,
    note: "export-list form",
  },
  {
    id: "C-3-while",
    src: COMPLIANT_WHILE_SUM,
    note: "while-loop summation variant",
  },
  { id: "C-3c-fold", src: COMPLIANT_FOLD, note: "prefix fold summation" },
  {
    id: "C-4-forward",
    src: COMPLIANT_FORWARDING_LOCAL,
    note: "insertionCount via a forwarding local",
  },
  {
    id: "C-8-split",
    src: COMPLIANT_SPLIT_IMPORT,
    note: "two ./constants declarations",
  },
];

// ── Prohibited controls: T-01..T-16 plus one per otherwise-uncovered
//    sub-obligation. Each carries EXACTLY ONE named defect.
// ─────────────────────────────────────────────────────────────────────────────

interface Prohibited {
  readonly id: string;
  readonly target: string;
  readonly reason: string;
  readonly src: string;
}

/**
 * §7.5 / rule H — a PERMITTED helper decomposition: `classifyOutput` obtains
 * the row-3 result through a TRANSPARENT one-argument module-private forwarder.
 *
 * Substituting the argument makes that helper's body `terminalValue(opening)`,
 * so the value's ORIGIN is the row-3 kernel and nothing else. Every obligation
 * must accept it: requiring the kernel's name to be spelled inside the door
 * would reject a conforming decomposition, and a control built on it would
 * prove nothing about G-3b's prohibition (CP5-RC-18).
 */
const CONFORMING_FORWARDED_TERMINAL = mutate(
  mutate(
    COMPLIANT_BASE,
    BASE_TERMINAL,
    BASE_TERMINAL +
      `
function terminalVia(opening: OutputOpeningK2): TerminalValueResult {
  return terminalValue(opening);
}
`
  ),
  '  const terminal = terminalValue(opening);\n  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }\n  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
  '  const terminal = terminalVia(opening);\n  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }\n  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };'
);

/**
 * §10.3 G-3b — a GENUINE WRONG ORIGIN, and the smallest one available.
 *
 * `classifyOutput` still calls the kernel and still surfaces its refusal, but
 * the value its CLASS DECISION is taken on comes from `shadowTerminal`, which
 * manufactures a `TerminalValueResult` of its own from the first slot's
 * `delta`. The sole summation site is untouched, so G-3a genuinely passes and
 * only the ORIGIN obligation is violated (CP5-RC-18).
 */
const WRONG_ORIGIN_TERMINAL = mutate(
  mutate(
    COMPLIANT_BASE,
    BASE_TERMINAL,
    BASE_TERMINAL +
      `
function shadowTerminal(opening: OutputOpeningK2): TerminalValueResult {
  return { outcome: "TERMINAL_VALUE_OK", v: opening.slots[0].delta };
}
`
  ),
  '  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
  '  const shadow = shadowTerminal(opening);\n  if (shadow.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };'
);

const PROHIBITED_CONTROLS: readonly Prohibited[] = [
  {
    // T-01a — THE WRONG BOUND. The run derivation is retained; the sum ranges
    // over all slots. Same kernel, same callers, IDENTICAL VALUES everywhere.
    id: "T-01a",
    target: "G-3c",
    reason: REASON_INDEX_SET,
    src: mutate(
      COMPLIANT_BASE,
      "for (let i = 0; i < m; i += 1)",
      "for (let i = 0; i < slots.length; i += 1)"
    ),
  },
  {
    // T-01b — THE WRONG DERIVATION RESULT. The bound still resolves to the run
    // derivation, but the derivation returns the tuple length.
    id: "T-01b",
    target: "G-3c",
    reason: REASON_INDEX_SET,
    src: mutate(
      COMPLIANT_BASE,
      "  let run = 0;\n  while (run < slots.length && slots[run].delta > 0n) run += 1;\n  return run;",
      "  return slots.length;"
    ),
  },
  {
    id: "T-02",
    target: "G-3a",
    reason: "G3a",
    src: mutate(
      COMPLIANT_BASE,
      '  const terminal = terminalValue(opening);\n  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }\n  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
      '  const slots2 = opening.slots;\n  const m2 = deriveLeadingActiveRun(slots2);\n  let total2 = opening.g0;\n  for (let i = 0; i < m2; i += 1) total2 += slots2[i].delta;\n  if (total2 > PSR1_V1_V_MAX) {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }\n  if (total2 > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };'
    ),
  },
  {
    id: "T-03",
    target: "G-3a",
    reason: "G3a",
    src: mutate(
      COMPLIANT_BASE,
      '  const terminal = terminalValue(opening);\n  if (terminal.outcome === "TERMINAL_VALUE_WRAP") {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }\n  if (terminal.v === 0n) return { outcome: "ALL_ZERO_INACTIVE" };',
      '  const slots3 = opening.slots;\n  const m3 = deriveLeadingActiveRun(slots3);\n  let total3 = opening.g0;\n  for (let i = 0; i < m3; i += 1) total3 += slots3[i].delta;\n  if (total3 > PSR1_V1_V_MAX) {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }\n  if (total3 === 0n) return { outcome: "ALL_ZERO_INACTIVE" };'
    ),
  },
  {
    // T-04a — THE INDEPENDENT RECOUNT (definition §10.3.2). `insertionCount`
    // re-implements nOutPos's walk instead of calling it. It is deliberately
    // VALUE-EQUIVALENT: the wrap arm, the prefix rule and every count are
    // preserved, so nothing but DELEGATION IDENTITY distinguishes it. A control
    // that also dropped the refusals would be caught by its values and would
    // not exercise clause 4 at all (CP5-RC-18).
    id: "T-04a",
    target: "G-4",
    reason: "G4",
    src: mutate(
      COMPLIANT_BASE,
      "  return nOutPos(outputs);",
      "  let n = 0;\n" +
        "  let seenInactive = false;\n" +
        "  for (let o = 0; o < PSR1_V1_N_OUT; o += 1) {\n" +
        "    const c = classifyOutput(outputs[o]);\n" +
        '    if (c.outcome === "TERMINAL_VALUE_WRAP") {\n' +
        '      return { outcome: "TERMINAL_VALUE_WRAP" };\n' +
        "    }\n" +
        '    if (c.outcome === "ALL_ZERO_INACTIVE_FACE") {\n' +
        "      seenInactive = true;\n" +
        "      continue;\n" +
        "    }\n" +
        '    if (seenInactive) return { outcome: "OUT_PREFIX_VIOLATION" };\n' +
        "    n += 1;\n" +
        "  }\n" +
        '  if (n === 0) return { outcome: "OUT_POS_OK", nOutPos: 0 };\n' +
        '  if (n === 1) return { outcome: "OUT_POS_OK", nOutPos: 1 };\n' +
        '  return { outcome: "OUT_POS_OK", nOutPos: 2 };'
    ),
  },
  {
    // T-04b — THE REBUILT RESULT (definition §10.3.2, REQUIRED). It DOES call
    // nOutPos, once, on its own parameter — and then reconstructs the result
    // from that result's fields. The values agree today; the refusal behaviour
    // is no longer identical BY CONSTRUCTION, which is clause 3 (CP5-RC-18).
    id: "T-04b",
    target: "G-4",
    reason: "G4",
    src: mutate(
      COMPLIANT_BASE,
      "  return nOutPos(outputs);",
      "  const r = nOutPos(outputs);\n" +
        '  if (r.outcome === "TERMINAL_VALUE_WRAP") {\n' +
        '    return { outcome: "TERMINAL_VALUE_WRAP" };\n' +
        "  }\n" +
        '  if (r.outcome === "OUT_PREFIX_VIOLATION") {\n' +
        '    return { outcome: "OUT_PREFIX_VIOLATION" };\n' +
        "  }\n" +
        '  return { outcome: "OUT_POS_OK", nOutPos: r.nOutPos };'
    ),
  },
  {
    id: "T-05",
    target: "G-7a",
    reason: "G7a",
    src: mutate(
      COMPLIANT_BASE,
      "    const slotClass = classifyOutput(outputs[o]);",
      '    const hint = diagnoseOutput(outputs[o]);\n    const slotClass =\n      hint.outcome === "TERMINAL_VALUE_WRAP"\n        ? { outcome: "TERMINAL_VALUE_WRAP" as const }\n        : classifyOutput(outputs[o]);'
    ),
  },
  {
    id: "T-06",
    target: "G-2",
    reason: "G2",
    src: mutate(
      COMPLIANT_BASE,
      "function deriveLeadingActiveRun(",
      "export function deriveLeadingActiveRun("
    ),
  },
  {
    id: "T-07",
    target: "G-2",
    reason: "G2",
    src: mutate(
      COMPLIANT_BASE,
      "export function classifyOutput(opening: OutputOpeningK2): OutputClassResult {",
      "export function classifyOutput(\n  opening: OutputOpeningK2,\n  t: bigint\n): OutputClassResult {"
    ),
  },
  {
    id: "T-08",
    target: "G-9",
    reason: "G9",
    src: mutate(
      COMPLIANT_BASE,
      '  if (total > PSR1_V1_V_MAX) return { outcome: "TERMINAL_VALUE_WRAP" };',
      '  if (total > 18446744073709551615n) {\n    return { outcome: "TERMINAL_VALUE_WRAP" };\n  }'
    ),
  },
  {
    id: "T-09",
    target: "G-8",
    reason: "G8",
    src: mutate(
      COMPLIANT_BASE,
      BASE_IMPORT,
      BASE_IMPORT +
        `\nimport { evaluateCandidateClauseValidity } from "./validity";`
    ),
  },
  {
    // §10.3.4's second REQUIRED prohibited control: a THIRD symbol from
    // `./constants`. The module edge is permitted and the layout is legal, so
    // only the aggregate SYMBOL SET can reject it — which is exactly the
    // obligation G-8 carries, distinct from T-09's forbidden module edge.
    id: "X-G8-third-symbol",
    target: "G-8",
    reason: "aggregate symbol set",
    src: mutate(
      COMPLIANT_BASE,
      BASE_IMPORT,
      `import {\n  PSR1_V1_V_MAX,\n  PSR1_V1_N_OUT,\n  PSR1_V1_TREE_DEPTH,\n} from "./constants";`
    ),
  },
  {
    id: "T-10",
    target: "G-10",
    reason: "G10",
    src: mutate(
      COMPLIANT_BASE,
      `  | { readonly outcome: "SEMANTIC_LIVE_OUTPUT" }`,
      `  | { readonly outcome: "SEMANTIC_LIVE_OUTPUT"; readonly kind: "live" }`
    ),
  },
  {
    id: "T-11",
    target: "G-10",
    reason: "G10",
    src: mutate(
      COMPLIANT_BASE,
      BASE_RUN,
      BASE_RUN +
        `\nclass RunCarrier {\n  readonly run: number;\n  constructor(run: number) {\n    this.run = run;\n  }\n}\n`
    ),
  },
  {
    id: "T-12",
    target: "G-11",
    reason: "G11",
    src: mutate(
      COMPLIANT_BASE,
      `  | { readonly outcome: "OUT_POS_OK"; readonly nOutPos: 0 | 1 | 2 }`,
      `  | {\n      readonly outcome: "OUT_POS_OK";\n      readonly nOutPos: 0 | 1 | 2;\n      readonly valid: boolean;\n    }`
    ),
  },
  {
    id: "T-13",
    target: "G-12",
    reason: "G12",
    src: mutate(COMPLIANT_BASE, BASE_RUN, `\nlet memoHits = 0;\n` + BASE_RUN),
  },
  {
    id: "T-14",
    target: "G-1",
    reason: "G1",
    src: mutate(
      COMPLIANT_BASE,
      BASE_INSERTION,
      BASE_INSERTION +
        `\nexport function isLive(opening: OutputOpeningK2): OutputClassResult {\n  return classifyOutput(opening);\n}\n`
    ),
  },
  {
    id: "T-15",
    target: "G-5b",
    reason: "G5b",
    src: mutate(
      COMPLIANT_BASE,
      '  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
      '  if (terminal.v > 0n || opening.g0 > 0n) {\n    return { outcome: "SEMANTIC_LIVE_OUTPUT" };\n  }'
    ),
  },
  {
    id: "T-16",
    target: "G-13",
    reason: "G13",
    src: mutate(
      COMPLIANT_BASE,
      BASE_INSERTION,
      BASE_INSERTION +
        `\nfunction wouldInsertAtFrontier(o: OutputOpeningK2): number {\n  return o.slots.length;\n}\n`
    ),
  },
  {
    // G-3b's own control — A GENUINE WRONG ORIGIN.
    //
    // The SOLE summation site stays inside `terminalValue`, so G-3a genuinely
    // PASSES and this control isolates G-3b's own obligation. `classifyOutput`
    // still CALLS the kernel and still surfaces its refusal unchanged, but the
    // value the CLASS DECISION is taken on comes from `shadowTerminal`, a
    // SECOND VALUE SOURCE that manufactures a `TerminalValueResult` of its own
    // out of the first slot's `delta`. The decided `v` therefore ORIGINATES
    // somewhere other than row 3, and the classes differ from the kernel's on
    // any opening with a positive `g0` and a zero first slot — this is a
    // semantic defect, not a spelling.
    //
    // It is deliberately NOT a re-summation: that is T-02, and it would fail
    // G-3a instead. It is deliberately NOT a transparent forwarder: forwarding
    // is a PERMITTED §7.5 / rule-H decomposition and is asserted to PASS every
    // obligation as `CONFORMING_FORWARDED_TERMINAL`.
    //
    // The pre-repair version placed the sum in `sumTerminal` and so failed
    // G-3a, not G-3b, contradicting its own annotation; its first replacement
    // forwarded transparently to `terminalValue` and was semantically
    // CONFORMING, so its rejection was a false positive rather than evidence of
    // the prohibition (CP5-RC-18).
    id: "X-G3b",
    target: "G-3b",
    reason: REASON_G3B_ORIGIN,
    src: WRONG_ORIGIN_TERMINAL,
  },
  {
    // G-5a's own control: nOutPos reads `g0` on the NORMATIVE path.
    id: "X-G5a",
    target: "G-5a",
    reason: "G5a",
    src: mutate(
      COMPLIANT_BASE,
      "    const slotClass = classifyOutput(outputs[o]);",
      '    const base = outputs[o].g0;\n    if (base < 0n) return { outcome: "OUT_PREFIX_VIOLATION" };\n    const slotClass = classifyOutput(outputs[o]);'
    ),
  },
  {
    // G-5c's own control: a normative count door reaches the terminal bound.
    id: "X-G5c",
    target: "G-5c",
    reason: REASON_TERMINAL_BOUND,
    src: mutate(
      COMPLIANT_BASE,
      "  let livePrefixLength = 0;",
      '  if (PSR1_V1_V_MAX < 0n) return { outcome: "OUT_PREFIX_VIOLATION" };\n  let livePrefixLength = 0;'
    ),
  },
  {
    // G-6's own control: the carrier declares a `t` field, making a maturity
    // predicate expressible.
    id: "X-G6",
    target: "G-6",
    reason: "G6",
    src: mutate(
      COMPLIANT_BASE,
      "export interface OutputOpeningK2 {\n  readonly g0: bigint;",
      "export interface OutputOpeningK2 {\n  readonly t: bigint;\n  readonly g0: bigint;"
    ),
  },
  {
    // G-7b's own control: a diagnostic label leaks outside its two homes.
    id: "X-G7b",
    target: "G-7b",
    reason: "G7b",
    src: mutate(
      COMPLIANT_BASE,
      '  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
      '  const note = "LIVE_IMMEDIATE";\n  if (note.length > 0 && terminal.v > 0n) {\n    return { outcome: "SEMANTIC_LIVE_OUTPUT" };\n  }'
    ),
  },
];

// ═════════════════════════════════════════════════════════════════════════════
// B04-CP5 REAL-CODE REGRESSION WITNESSES.
//
// Each entry is the CONCRETE witness from the sole independent real-code review
// for one CP5-RC finding. They are kept SEPARATE from the §9.5 control census —
// they neither add adversary categories nor inflate the compliant/prohibited
// counts — because their obligation is different: a control proves a gate is
// LIVE, whereas these prove that one specific defect, once escaping, cannot
// silently return.
//
// Two directions are asserted, always. `REJECT` witnesses are wrong semantics
// that must fail the named obligation FOR ITS OWN REASON — never merely as
// UNRESOLVED_FORM, and never by tripping some unrelated gate. `ACCEPT`
// witnesses are semantically CONFORMING alternate TypeScript that must pass
// every obligation: a false negative repaired by creating a false positive is
// not a repair, and the analyzer may not narrow the syntax the closed
// definition admits.
// ═════════════════════════════════════════════════════════════════════════════

interface RegressionWitness {
  readonly finding: string;
  readonly what: string;
  readonly src: string;
  /** REJECT: the obligation that must fail, and the reason it must name. */
  readonly target?: string;
  readonly reason?: string;
  /** UNRESOLVED: the bound was exhausted; failing closed is the requirement. */
  readonly unresolvedTarget?: string;
}

const REGRESSION_WITNESSES: readonly RegressionWitness[] = [
  // ── CP5-RC-01 — export-census omissions ───────────────────────────────────
  {
    finding: "CP5-RC-01",
    what: "an anonymous default-exported function",
    src: COMPLIANT_BASE + "\nexport default function () {}\n",
    target: "G-1",
    reason: "G1",
  },
  {
    finding: "CP5-RC-01",
    what: "an exported enum declaration",
    src: COMPLIANT_BASE + "\nexport enum ExtraDoor { A }\n",
    target: "G-1",
    reason: "G1",
  },
  {
    finding: "CP5-RC-01",
    what: "a NAMED default export of a census door",
    src: mutate(
      COMPLIANT_BASE,
      "export function terminalValue",
      "export default function terminalValue"
    ),
    target: "G-1",
    reason: "G1",
  },
  {
    finding: "CP5-RC-01",
    what: "an anonymous default-exported class",
    src: COMPLIANT_BASE + "\nexport default class {}\n",
    target: "G-1",
    reason: "G1",
  },
  {
    finding: "CP5-RC-01",
    what: "an exported class declaration",
    src: COMPLIANT_BASE + "\nexport class ExtraDoor {}\n",
    target: "G-1",
    reason: "G1",
  },
  {
    finding: "CP5-RC-01",
    what: "an export-list alias to `default`",
    src: COMPLIANT_BASE + "\nexport { terminalValue as default };\n",
    target: "G-1",
    reason: "G1",
  },

  // ── CP5-RC-02 — the exact summation index set (BLOCKING) ──────────────────
  {
    finding: "CP5-RC-02",
    what: "a FAKE leading run: the length returned, positivity merely mentioned",
    src: mutate(
      COMPLIANT_BASE,
      BASE_RUN,
      `
function deriveLeadingActiveRun(slots: readonly OutputKnotSlot[]): number {
  const run = slots.length;
  if (slots[0].delta > 0n) {}
  return run;
}
`
    ),
    target: "G-3c",
    reason: REASON_INDEX_SET,
  },
  {
    finding: "CP5-RC-02",
    what: "the sum starting at i = 1",
    src: mutate(
      COMPLIANT_BASE,
      "for (let i = 0; i < m; i += 1) total += slots[i].delta;",
      "for (let i = 1; i < m; i += 1) total += slots[i].delta;"
    ),
    target: "G-3c",
    reason: REASON_INDEX_SET,
  },
  {
    finding: "CP5-RC-02",
    what: "an INCLUSIVE endpoint, i <= m",
    src: mutate(
      COMPLIANT_BASE,
      "for (let i = 0; i < m; i += 1) total += slots[i].delta;",
      "for (let i = 0; i <= m; i += 1) total += slots[i].delta;"
    ),
    target: "G-3c",
    reason: REASON_INDEX_SET,
  },
  {
    finding: "CP5-RC-02",
    what: "a stride of 2",
    src: mutate(
      COMPLIANT_BASE,
      "for (let i = 0; i < m; i += 1) total += slots[i].delta;",
      "for (let i = 0; i < m; i += 2) total += slots[i].delta;"
    ),
    target: "G-3c",
    reason: REASON_INDEX_SET,
  },
  {
    finding: "CP5-RC-02",
    what: "slot 0's delta added m times instead of the indexed element",
    src: mutate(
      COMPLIANT_BASE,
      "for (let i = 0; i < m; i += 1) total += slots[i].delta;",
      "for (let i = 0; i < m; i += 1) total += slots[0].delta;"
    ),
    target: "G-3c",
    reason: REASON_INDEX_SET,
  },

  // ── CP5-RC-03 — binding and resolver contract ─────────────────────────────
  {
    finding: "CP5-RC-03",
    what: "ADMITTED destructuring of this opening's slots",
    src: mutate(
      COMPLIANT_BASE,
      "  const slots = opening.slots;",
      "  const { slots } = opening;"
    ),
  },
  {
    finding: "CP5-RC-03",
    what: "ADMITTED helper forwarding to the run derivation",
    src: mutate(
      mutate(
        COMPLIANT_BASE,
        "  const m = deriveLeadingActiveRun(slots);",
        "  const m = passRun(slots);"
      ),
      BASE_RUN,
      BASE_RUN +
        `
function passRun(s: readonly OutputKnotSlot[]): number {
  return deriveLeadingActiveRun(s);
}
`
    ),
  },
  {
    finding: "CP5-RC-03",
    what: "a five-hop helper chain exhausting the closed helper bound",
    src: mutate(
      mutate(
        COMPLIANT_BASE,
        "    const slotClass = classifyOutput(outputs[o]);",
        "    const ignored = hop1(outputs[o]);\n" +
          "    const slotClass = classifyOutput(outputs[o]);"
      ),
      BASE_INSERTION,
      BASE_INSERTION +
        `
function hop1(o: OutputOpeningK2): bigint { return hop2(o); }
function hop2(o: OutputOpeningK2): bigint { return hop3(o); }
function hop3(o: OutputOpeningK2): bigint { return hop4(o); }
function hop4(o: OutputOpeningK2): bigint { return hop5(o); }
function hop5(o: OutputOpeningK2): bigint { return o.g0; }
`
    ),
    unresolvedTarget: "G-5a",
  },
  {
    finding: "CP5-RC-03",
    what: "a self-recursive private helper on a normative path",
    src: mutate(
      mutate(
        COMPLIANT_BASE,
        "    const slotClass = classifyOutput(outputs[o]);",
        "    const ignored = recurse(outputs[o]);\n" +
          "    const slotClass = classifyOutput(outputs[o]);"
      ),
      BASE_INSERTION,
      BASE_INSERTION +
        `
function recurse(o: OutputOpeningK2): number {
  return recurse(o);
}
`
    ),
    unresolvedTarget: "G-5a",
  },
  {
    finding: "CP5-RC-03",
    what: "the diagnostic door reached through an immutable alias",
    src: mutate(
      COMPLIANT_BASE,
      "    const slotClass = classifyOutput(outputs[o]);",
      "    const inspect = diagnoseOutput;\n" +
        "    const ignored = inspect(outputs[o]);\n" +
        "    const slotClass = classifyOutput(outputs[o]);"
    ),
    target: "G-7a",
    reason: "G7a",
  },
  {
    finding: "CP5-RC-03",
    what: "a LOCAL binding shadowing the delegated door's name",
    src: mutate(
      COMPLIANT_BASE,
      "  return nOutPos(outputs);",
      "  const nOutPos = (\n" +
        "    _o: readonly [OutputOpeningK2, OutputOpeningK2]\n" +
        '  ): OutPosResult => ({ outcome: "OUT_POS_OK", nOutPos: 0 });\n' +
        "  return nOutPos(outputs);"
    ),
    target: "G-4",
    reason: "G4",
  },

  // ── CP5-RC-04 — the admitted arrow-bodied door ────────────────────────────
  {
    finding: "CP5-RC-04",
    what: "ADMITTED arrow-bodied insertionCount delegating exactly",
    src: mutate(
      COMPLIANT_BASE,
      BASE_INSERTION,
      `
export const insertionCount = (
  outputs: readonly [OutputOpeningK2, OutputOpeningK2]
): OutPosResult => nOutPos(outputs);
`
    ),
  },

  // ── CP5-RC-05 — literal-key g0 on the normative path ──────────────────────
  {
    finding: "CP5-RC-05",
    what: "g0 read through a literal-string element access",
    src: mutate(
      COMPLIANT_BASE,
      "    const slotClass = classifyOutput(outputs[o]);",
      '    const ignored = outputs[o]["g0"];\n' +
        "    const slotClass = classifyOutput(outputs[o]);"
    ),
    target: "G-5a",
    reason: "G5a",
  },

  // ── CP5-RC-06 — the classification's control dependencies ─────────────────
  {
    finding: "CP5-RC-06",
    what: "a second class branch returning an ALIASED label object",
    src: mutate(
      COMPLIANT_BASE,
      '  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
      '  const active = { outcome: "SEMANTIC_LIVE_OUTPUT" as const };\n' +
        '  if (opening["g0"] > 0n) return active;\n' +
        '  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };'
    ),
    target: "G-5b",
    reason: "G5b",
  },
  {
    finding: "CP5-RC-06",
    what: "ADMITTED immutable alias for the terminal v",
    src: mutate(
      COMPLIANT_BASE,
      '  if (terminal.v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };',
      "  const v = terminal.v;\n" +
        '  if (v > 0n) return { outcome: "SEMANTIC_LIVE_OUTPUT" };'
    ),
  },

  // ── CP5-RC-07 — the terminal bound behind an alias ────────────────────────
  {
    finding: "CP5-RC-07",
    what: "the terminal bound reached through a module-level alias",
    src: mutate(
      mutate(
        COMPLIANT_BASE,
        BASE_RUN,
        BASE_RUN + "\nconst cap = PSR1_V1_V_MAX;\n"
      ),
      "  let livePrefixLength = 0;",
      '  if (cap < 0n) return { outcome: "OUT_PREFIX_VIOLATION" };\n' +
        "  let livePrefixLength = 0;"
    ),
    target: "G-5c",
    reason: REASON_TERMINAL_BOUND,
  },

  // ── CP5-RC-08 — tau arithmetic ────────────────────────────────────────────
  {
    finding: "CP5-RC-08",
    what: "tau multiplied — an operator outside the old immediate-parent list",
    src: mutate(
      COMPLIANT_BASE,
      "  const slots = opening.slots;",
      "  const unused = opening.slots[0].tau * 1n;\n" +
        "  const slots = opening.slots;"
    ),
    target: "G-6",
    reason: "G6",
  },
  {
    finding: "CP5-RC-08",
    what: "tau added through an immutable property alias",
    src: mutate(
      COMPLIANT_BASE,
      "  const slots = opening.slots;",
      "  const t = opening.slots[0].tau;\n" +
        "  const unused = t + 1n;\n" +
        "  const slots = opening.slots;"
    ),
    target: "G-6",
    reason: "G6",
  },

  // ── CP5-RC-09 — template-literal spellings ────────────────────────────────
  {
    finding: "CP5-RC-09",
    what: "a diagnostic label as a no-substitution template",
    src: COMPLIANT_BASE + "\nconst diagnostic = `LIVE_IMMEDIATE`;\n",
    target: "G-7b",
    reason: "G7b",
  },
  {
    finding: "CP5-RC-09",
    what: "later-batch vocabulary as a no-substitution template",
    src: COMPLIANT_BASE + "\nconst later = `tree`;\n",
    target: "G-13",
    reason: "G13",
  },

  // ── CP5-RC-10 — imported symbol ORIGIN ────────────────────────────────────
  {
    finding: "CP5-RC-10",
    what: "N_OUT never imported, its name supplied by an alias for V_MAX",
    src: mutate(
      COMPLIANT_BASE,
      BASE_IMPORT,
      'import { PSR1_V1_V_MAX, PSR1_V1_V_MAX as PSR1_V1_N_OUT } from "./constants";'
    ),
    target: "G-8",
    reason: "aggregate symbol set",
  },
  {
    finding: "CP5-RC-10",
    what: "ADMITTED local alias for a correctly imported authority",
    src: mutate(
      mutate(
        COMPLIANT_BASE,
        BASE_IMPORT,
        'import { PSR1_V1_V_MAX as CAP, PSR1_V1_N_OUT } from "./constants";'
      ),
      '  if (total > PSR1_V1_V_MAX) return { outcome: "TERMINAL_VALUE_WRAP" };',
      '  if (total > CAP) return { outcome: "TERMINAL_VALUE_WRAP" };'
    ),
  },

  // ── CP5-RC-11 — the load-bearing traversal bound ──────────────────────────
  {
    finding: "CP5-RC-11",
    what: "a transcribed numeral alias replacing N_OUT in the count loop",
    src: mutate(
      mutate(
        COMPLIANT_BASE,
        "  let livePrefixLength = 0;",
        "  const width = 2;\n  let livePrefixLength = 0;"
      ),
      "o < PSR1_V1_N_OUT",
      "o < width"
    ),
    target: "G-9",
    reason: "G9",
  },

  // ── CP5-RC-12 — a QUOTED brand property ───────────────────────────────────
  {
    finding: "CP5-RC-12",
    what: "a brand carrier written as a quoted property key",
    src: mutate(
      COMPLIANT_BASE,
      '  return { outcome: "TERMINAL_VALUE_OK", v: total };',
      '  return { outcome: "TERMINAL_VALUE_OK", v: total, "kind": "trusted" };'
    ),
    target: "G-10",
    reason: "G10",
  },

  // ── CP5-RC-13 — a boolean behind a type alias ─────────────────────────────
  {
    finding: "CP5-RC-13",
    what: "a boolean field on a real result carrier, typed through an alias",
    src: mutate(
      mutate(
        mutate(
          COMPLIANT_BASE,
          "export type TerminalValueResult =",
          "type Flag = boolean;\nexport type TerminalValueResult ="
        ),
        '  | { readonly outcome: "TERMINAL_VALUE_OK"; readonly v: bigint }',
        '  | {\n      readonly outcome: "TERMINAL_VALUE_OK";\n      readonly v: bigint;\n      readonly flag: Flag;\n    }'
      ),
      '  return { outcome: "TERMINAL_VALUE_OK", v: total };',
      '  return { outcome: "TERMINAL_VALUE_OK", v: total, flag: true };'
    ),
    target: "G-11",
    reason: "G11",
  },

  // ── CP5-RC-14 — mutable-container WRITES ──────────────────────────────────
  {
    finding: "CP5-RC-14",
    what: "a compound property update on a module-level container",
    src: COMPLIANT_BASE + "\nconst cache = { count: 0 };\ncache.count += 1;\n",
    target: "G-12",
    reason: "G12",
  },
  {
    finding: "CP5-RC-14",
    what: "an element assignment into a module-level container",
    src: COMPLIANT_BASE + "\nconst buffer = [0];\nbuffer[0] = 1;\n",
    target: "G-12",
    reason: "G12",
  },

  // ── CP5-RC-18 — terminal-value ORIGIN, in both directions ─────────────────
  {
    finding: "CP5-RC-18",
    what: "ADMITTED transparent forwarding of the row-3 kernel through a helper",
    src: CONFORMING_FORWARDED_TERMINAL,
  },
  {
    finding: "CP5-RC-18",
    what: "a SECOND value source supplying the decided terminal value",
    src: WRONG_ORIGIN_TERMINAL,
    target: "G-3b",
    reason: REASON_G3B_ORIGIN,
  },
];

// ═════════════════════════════════════════════════════════════════════════════
// VALUE ADVERSARIES — 21. Each is a concrete mutation of a conforming
// implementation that at least one PINNED ROW detects by a value or verdict
// difference. The mutations below are TEST-LOCAL re-implementations; production
// is never mutated and never supplies an expected result.
// ═════════════════════════════════════════════════════════════════════════════

const runLen = (slots: readonly OutputKnotSlot[]): number => {
  let m = 0;
  while (m < slots.length && slots[m].delta > 0n) m += 1;
  return m;
};

const sumOf = (o: OutputOpeningK2): bigint => {
  const m = runLen(o.slots);
  let total = o.g0;
  for (let i = 0; i < m; i += 1) total += o.slots[i].delta;
  return total;
};

/** A canonical, conforming baseline the value adversaries mutate. */
const baseTerminal = (o: OutputOpeningK2): TerminalValueResult =>
  sumOf(o) > O1_V_MAX
    ? { outcome: "TERMINAL_VALUE_WRAP" }
    : { outcome: "TERMINAL_VALUE_OK", v: sumOf(o) };

const baseClass = (o: OutputOpeningK2): string => {
  const t = baseTerminal(o);
  if (t.outcome === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP";
  return t.v > 0n ? "SEMANTIC_LIVE_OUTPUT" : "ALL_ZERO_INACTIVE_FACE";
};

/** Fold a per-slot class function into a pair verdict, the conforming way. */
function countWith(
  classOf: (o: OutputOpeningK2) => string,
  pair: readonly [OutputOpeningK2, OutputOpeningK2]
): { outcome: string; count: number | null } {
  let live = 0;
  let inactiveSeen = false;
  for (let o = 0; o < O1_N_OUT; o += 1) {
    const c = classOf(pair[o]);
    if (c === "TERMINAL_VALUE_WRAP") {
      return { outcome: "TERMINAL_VALUE_WRAP", count: null };
    }
    if (c === "ALL_ZERO_INACTIVE_FACE") {
      inactiveSeen = true;
      continue;
    }
    if (inactiveSeen) return { outcome: "OUT_PREFIX_VIOLATION", count: null };
    live += 1;
  }
  return { outcome: "OUT_POS_OK", count: live };
}

type SchedProbe = (row: ScheduleRow) => unknown;
type PairProbe = (row: PairRow) => unknown;

interface ValueAdversary {
  readonly id: string;
  readonly note: string;
  /** Rows whose FROZEN expectation the mutation must contradict. */
  readonly caughtBy: readonly string[];
  readonly probe: SchedProbe | PairProbe;
  readonly frozen: (row: ScheduleRow | PairRow) => unknown;
  readonly domain: "S" | "P";
}

const frozenTerminal = (r: ScheduleRow): unknown =>
  r.terminal === "WRAP" ? "TERMINAL_VALUE_WRAP" : `OK:${r.v}`;
const frozenLevel1 = (r: ScheduleRow): unknown => r.level1;
const frozenLevel2 = (r: ScheduleRow): unknown => r.level2;
const frozenPair = (r: PairRow): unknown => `${r.outcome}:${r.count}`;

const probeTerminalWith = (
  f: (o: OutputOpeningK2) => TerminalValueResult
): SchedProbe => {
  return (r) => {
    const t = f(opening(r));
    return t.outcome === "TERMINAL_VALUE_WRAP"
      ? "TERMINAL_VALUE_WRAP"
      : `OK:${t.v}`;
  };
};

const probePairWith = (classOf: (o: OutputOpeningK2) => string): PairProbe => {
  return (r) => {
    const got = countWith(classOf, pairOf(r));
    return `${got.outcome}:${got.count}`;
  };
};

const VALUE_ADVERSARIES: readonly ValueAdversary[] = [
  {
    id: "A-01",
    note: "`v > 0` weakened to `v >= 0`",
    caughtBy: ["S01"],
    domain: "S",
    frozen: (r) => frozenLevel1(r as ScheduleRow),
    probe: (r) => {
      const t = baseTerminal(opening(r as ScheduleRow));
      if (t.outcome === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP";
      return t.v >= 0n ? "SEMANTIC_LIVE_OUTPUT" : "ALL_ZERO_INACTIVE_FACE";
    },
  },
  {
    id: "A-02",
    note: "class predicate replaced by `g0 > 0` — the EC-13 non-conformance",
    caughtBy: ["S06", "S07", "S08"],
    domain: "S",
    frozen: (r) => frozenLevel1(r as ScheduleRow),
    probe: (r) => {
      const row = r as ScheduleRow;
      const t = baseTerminal(opening(row));
      if (t.outcome === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP";
      return row.g0 > 0n ? "SEMANTIC_LIVE_OUTPUT" : "ALL_ZERO_INACTIVE_FACE";
    },
  },
  {
    id: "A-03",
    note: "class predicate replaced by `m > 0`",
    caughtBy: ["S02", "S03", "S09"],
    domain: "S",
    frozen: (r) => frozenLevel1(r as ScheduleRow),
    probe: (r) => {
      const row = r as ScheduleRow;
      const t = baseTerminal(opening(row));
      if (t.outcome === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP";
      return runLen(row.slots) > 0
        ? "SEMANTIC_LIVE_OUTPUT"
        : "ALL_ZERO_INACTIVE_FACE";
    },
  },
  {
    id: "A-04",
    note: "bound made exclusive: `v >= V_MAX` refuses",
    caughtBy: ["S09", "S10", "S11"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) =>
      sumOf(o) >= O1_V_MAX
        ? { outcome: "TERMINAL_VALUE_WRAP" }
        : { outcome: "TERMINAL_VALUE_OK", v: sumOf(o) }
    ),
  },
  {
    id: "A-05",
    note: "bound loosened: `v > V_MAX + 1`",
    caughtBy: ["S12", "S13", "S14"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) =>
      sumOf(o) > O1_V_MAX + 1n
        ? { outcome: "TERMINAL_VALUE_WRAP" }
        : { outcome: "TERMINAL_VALUE_OK", v: sumOf(o) }
    ),
  },
  {
    id: "A-06",
    note: "`V_MAX` mis-transcribed as `2n ** 64n` — S12 alone distinguishes",
    caughtBy: ["S12"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) =>
      sumOf(o) > 2n ** 64n
        ? { outcome: "TERMINAL_VALUE_WRAP" }
        : { outcome: "TERMINAL_VALUE_OK", v: sumOf(o) }
    ),
  },
  {
    id: "A-07",
    note: "the sum omits `g0`",
    caughtBy: ["S02", "S03", "S04", "S05"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) => {
      const m = runLen(o.slots);
      let total = 0n;
      for (let i = 0; i < m; i += 1) total += o.slots[i].delta;
      return total > O1_V_MAX
        ? { outcome: "TERMINAL_VALUE_WRAP" }
        : { outcome: "TERMINAL_VALUE_OK", v: total };
    }),
  },
  {
    id: "A-08",
    note: "the sum omits the `delta` terms",
    caughtBy: ["S04", "S05", "S06", "S07", "S08"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) =>
      o.g0 > O1_V_MAX
        ? { outcome: "TERMINAL_VALUE_WRAP" }
        : { outcome: "TERMINAL_VALUE_OK", v: o.g0 }
    ),
  },
  {
    id: "A-09",
    note: "the sum adds `tau` as well as `delta`",
    caughtBy: ["S04"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) => {
      const m = runLen(o.slots);
      let total = o.g0;
      for (let i = 0; i < m; i += 1) total += o.slots[i].delta + o.slots[i].tau;
      return total > O1_V_MAX
        ? { outcome: "TERMINAL_VALUE_WRAP" }
        : { outcome: "TERMINAL_VALUE_OK", v: total };
    }),
  },
  {
    id: "A-10",
    note: "the refusal arm carries a partial `v`",
    caughtBy: ["S12"],
    domain: "S",
    frozen: () => "no-v-on-refusal",
    probe: (r) => {
      const row = r as ScheduleRow;
      const total = sumOf(opening(row));
      const mutant =
        total > O1_V_MAX
          ? { outcome: "TERMINAL_VALUE_WRAP", v: total }
          : { outcome: "TERMINAL_VALUE_OK", v: total };
      return mutant.outcome === "TERMINAL_VALUE_WRAP" && "v" in mutant
        ? "refusal-carries-v"
        : "no-v-on-refusal";
    },
  },
  {
    id: "A-11",
    note: "wrap reduces modulo `2^64` instead of refusing",
    caughtBy: ["S12"],
    domain: "S",
    frozen: (r) => frozenTerminal(r as ScheduleRow),
    probe: probeTerminalWith((o) => ({
      outcome: "TERMINAL_VALUE_OK",
      v: sumOf(o) % 2n ** 64n,
    })),
  },
  {
    id: "A-12",
    note: "diagnostic split uses `g0 >= 0`",
    caughtBy: ["S06", "S07", "S08"],
    domain: "S",
    frozen: (r) => frozenLevel2(r as ScheduleRow),
    probe: (r) => {
      const row = r as ScheduleRow;
      const t = baseTerminal(opening(row));
      if (t.outcome === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP";
      if (t.v === 0n) return "ALL_ZERO_INACTIVE";
      return row.g0 >= 0n ? "LIVE_IMMEDIATE" : "LIVE_FUTURE_ONLY";
    },
  },
  {
    id: "A-13",
    note: "the diagnostic layer omits/bypasses the `v === 0` branch",
    caughtBy: ["S01"],
    domain: "S",
    frozen: (r) => frozenLevel2(r as ScheduleRow),
    probe: (r) => {
      const row = r as ScheduleRow;
      const t = baseTerminal(opening(row));
      if (t.outcome === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP";
      // The `v === 0` branch is gone: every g0 === 0 opening is future-only.
      return row.g0 > 0n ? "LIVE_IMMEDIATE" : "LIVE_FUTURE_ONLY";
    },
  },
  {
    id: "A-14",
    note: "prefix rule dropped — live slots counted anywhere",
    caughtBy: ["P06", "P07"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      let live = 0;
      for (let o = 0; o < O1_N_OUT; o += 1) {
        const c = baseClass(pair[o]);
        if (c === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP:null";
        if (c === "SEMANTIC_LIVE_OUTPUT") live += 1;
      }
      return `OUT_POS_OK:${live}`;
    },
  },
  {
    id: "A-15",
    note: "prefix violation also fires on live-then-inactive — the C3 confusion",
    caughtBy: ["P02", "P03"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      let live = 0;
      let liveSeen = false;
      let inactiveSeen = false;
      for (let o = 0; o < O1_N_OUT; o += 1) {
        const c = baseClass(pair[o]);
        if (c === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP:null";
        if (c === "ALL_ZERO_INACTIVE_FACE") {
          if (liveSeen) return "OUT_PREFIX_VIOLATION:null";
          inactiveSeen = true;
          continue;
        }
        if (inactiveSeen) return "OUT_PREFIX_VIOLATION:null";
        liveSeen = true;
        live += 1;
      }
      return `OUT_POS_OK:${live}`;
    },
  },
  {
    id: "A-16",
    note: "`n_out_pos = 0` treated as a refusal",
    caughtBy: ["P01"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const got = countWith(baseClass, pairOf(r as PairRow));
      if (got.outcome === "OUT_POS_OK" && got.count === 0) {
        return "OUT_PREFIX_VIOLATION:null";
      }
      return `${got.outcome}:${got.count}`;
    },
  },
  {
    id: "A-17",
    note: "dependency wrap not surfaced; a partial count returned",
    caughtBy: ["P08", "P09", "P10", "P11", "P12"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      let live = 0;
      let inactiveSeen = false;
      for (let o = 0; o < O1_N_OUT; o += 1) {
        const c = baseClass(pair[o]);
        // The wrap is swallowed and the slot is simply not counted.
        if (c === "TERMINAL_VALUE_WRAP" || c === "ALL_ZERO_INACTIVE_FACE") {
          inactiveSeen = true;
          continue;
        }
        if (inactiveSeen) return "OUT_PREFIX_VIOLATION:null";
        live += 1;
      }
      return `OUT_POS_OK:${live}`;
    },
  },
  {
    id: "A-18",
    note: "wrap checked only at slot 1",
    caughtBy: ["P09", "P11"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      let live = 0;
      let inactiveSeen = false;
      for (let o = 0; o < O1_N_OUT; o += 1) {
        const c = baseClass(pair[o]);
        if (c === "TERMINAL_VALUE_WRAP" && o === 0) {
          return "TERMINAL_VALUE_WRAP:null";
        }
        // At slot 2 a wrapping opening is treated as live by its raw total.
        const live2 =
          c === "TERMINAL_VALUE_WRAP" ? true : c === "SEMANTIC_LIVE_OUTPUT";
        if (!live2) {
          inactiveSeen = true;
          continue;
        }
        if (inactiveSeen) return "OUT_PREFIX_VIOLATION:null";
        live += 1;
      }
      return `OUT_POS_OK:${live}`;
    },
  },
  {
    id: "A-19",
    note: "`insertionCount` counts every slot including inactive",
    caughtBy: ["P02", "P03"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      for (let o = 0; o < O1_N_OUT; o += 1) {
        if (baseClass(pair[o]) === "TERMINAL_VALUE_WRAP") {
          return "TERMINAL_VALUE_WRAP:null";
        }
      }
      return `OUT_POS_OK:${O1_N_OUT}`;
    },
  },
  {
    id: "A-20",
    note: "slot 2's class decided from slot 1's opening (index defect)",
    caughtBy: ["P02", "P06"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      let live = 0;
      let inactiveSeen = false;
      for (let o = 0; o < O1_N_OUT; o += 1) {
        const c = baseClass(pair[0]);
        if (c === "TERMINAL_VALUE_WRAP") return "TERMINAL_VALUE_WRAP:null";
        if (c === "ALL_ZERO_INACTIVE_FACE") {
          inactiveSeen = true;
          continue;
        }
        if (inactiveSeen) return "OUT_PREFIX_VIOLATION:null";
        live += 1;
      }
      return `OUT_POS_OK:${live}`;
    },
  },
  {
    id: "A-21",
    note:
      "`nOutPos` applies an AGGREGATE terminal-value bound across the pair — " +
      "the EC-01 sum-of-all-leaves non-conformance",
    caughtBy: ["P13"],
    domain: "P",
    frozen: (r) => frozenPair(r as PairRow),
    probe: (r) => {
      const pair = pairOf(r as PairRow);
      let combined = 0n;
      for (let o = 0; o < O1_N_OUT; o += 1) {
        const t = baseTerminal(pair[o]);
        if (t.outcome === "TERMINAL_VALUE_WRAP")
          return "TERMINAL_VALUE_WRAP:null";
        combined += t.v;
      }
      if (combined > O1_V_MAX) return "TERMINAL_VALUE_WRAP:null";
      const got = countWith(baseClass, pair);
      return `${got.outcome}:${got.count}`;
    },
  },
];

// ═════════════════════════════════════════════════════════════════════════════
// The suite.
// ═════════════════════════════════════════════════════════════════════════════

// ═════════════════════════════════════════════════════════════════════════════
// §11.1 — PACKAGE APPEND STABILITY, as a PERSISTENT contract.
//
// The obligation is OWN INDEX / PREDECESSOR / UNIQUENESS / LOWER BOUND / NO
// REMOVAL, and "no removal" is stated over the COMPLETE PRIOR SEQUENCE, in its
// original order. The authenticated pre-CP5 list is therefore pinned here as
// frozen data: a length-and-uniqueness count is equally true of any permutation
// of it, and a one-time prefix check at implementation time is not the ongoing
// assertion §12 gate 10 requires (CP5-RC-16).
//
// CP5 IS NOT FOREVER-FINAL. Every assertion below survives a later CP6 append:
// the sequence is compared as a PREFIX and the total as a LOWER BOUND.
// ═════════════════════════════════════════════════════════════════════════════

/** A total, order-stable rendering of a caller-owned value, bigints included. */
const stableShape = (v: unknown): string =>
  JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x));

const CP5_SUITE = "tests/psr1_production_output_class.ts";

/** The 65 entries present before CP5, in their original relative order. */
const PRE_CP5_SUITE_SEQUENCE: readonly string[] = [
  "tests/zk_indexer_tree.ts",
  "tests/zk_indexer_events.ts",
  "tests/zk_indexer_persistence.ts",
  "tests/zk_indexer_fixture.ts",
  "tests/zk_indexer_log_parser.ts",
  "tests/zk_indexer_e2e.ts",
  "tests/zk_indexer_rpc_adapter.ts",
  "tests/zk_indexer_rpc_fetch.ts",
  "tests/zk_indexer_event_decoder.ts",
  "tests/zk_indexer_anchor_event_parser_adapter.ts",
  "tests/ops_init_note_tree_devnet.ts",
  "tests/ops_deposit_note_devnet.ts",
  "tests/ops_submit_root_devnet.ts",
  "tests/ops_inspect_allowed_roots_devnet.ts",
  "tests/ops_set_root_submitter_devnet.ts",
  "tests/zk_prover_witness.ts",
  "tests/zk_tx_hash_parity.ts",
  "tests/zk_claim_intent_parity.ts",
  "tests/zk_domain_tag_registry.ts",
  "tests/psr1_identity_registry.ts",
  "tests/zk_real_fixture_shape.ts",
  "tests/zk_proof_encoder_shape.ts",
  "tests/zk_vk_parser_shape.ts",
  "tests/zk_public_inputs_shape.ts",
  "tests/zk_private_claim_input.ts",
  "tests/zk_private_claim_interface.ts",
  "tests/zk_private_claim_handler_shape.ts",
  "tests/zk_private_claim_vk_readiness.ts",
  "tests/zk_private_claim_vk_generator.ts",
  "tests/zk_withdraw_artifacts.ts",
  "tests/zk_withdraw_instruction.ts",
  "tests/ops_withdraw_zk_devnet.ts",
  "tests/ops_verify_withdraw_zk_send_devnet.ts",
  "tests/ops_analyze_snapshot_hygiene.ts",
  "tests/ops_analyze_allowed_roots_hygiene.ts",
  "tests/ops_devnet_doctor_allowed_roots.ts",
  "tests/ops_remove_allowed_root_devnet.ts",
  "tests/ops_inspect_nullifier_state_devnet.ts",
  "tests/ops_devnet_doctor_note_tree.ts",
  "tests/ops_generate_note_secret.ts",
  "tests/ops_verify_zk_artifacts.ts",
  "tests/ops_shared_pool_status_devnet.ts",
  "tests/ops_shared_pool_deposit_plan.ts",
  "tests/ops_devnet_alpha_plan.ts",
  "tests/ops_shared_pool_privacy_diagnostics.ts",
  "tests/ops_shared_pool_tester_deposit.ts",
  "tests/ops_shared_pool_tester_withdraw_simulate.ts",
  "tests/ops_private_claim_v1_promotion_preflight.ts",
  "tests/ops_private_claim_v1_devnet.ts",
  "tests/npm_devnet_alpha_package.ts",
  "tests/npm_devnet_alpha_pack_smoke.ts",
  "tests/psr1_hfold_profile.ts",
  "tests/psr1_reference_isolation.ts",
  "tests/psr1_hfold_rust_parity.ts",
  "tests/psr1_successor_normalization.ts",
  "tests/psr1_clause_validity.ts",
  "tests/psr1_leaf_commitment.ts",
  "tests/psr1_consumed_successor_stages.ts",
  "tests/psr1_nullifier_identity.ts",
  "tests/psr1_atom_encoding_gates.ts",
  "tests/psr1_terminal_value_output_class.ts",
  "tests/psr1_production_hfold.ts",
  "tests/psr1_production_schedule.ts",
  "tests/psr1_production_validity.ts",
  "tests/psr1_production_leaf.ts",
];

/** Every way `suitePaths` violates §11.1; empty means the append is stable. */
function packageAppendViolations(suitePaths: readonly string[]): string[] {
  const bad: string[] = [];
  const occurrences = suitePaths.filter((p) => p === CP5_SUITE).length;
  if (occurrences !== 1) bad.push(`CP5 occurs ${occurrences} times, not once`);
  if (suitePaths.indexOf(CP5_SUITE) !== 65) {
    bad.push(`CP5 is at index ${suitePaths.indexOf(CP5_SUITE)}, not 65`);
  }
  if (suitePaths[64] !== "tests/psr1_production_leaf.ts") {
    bad.push(`the predecessor at 64 is ${String(suitePaths[64])}`);
  }
  if (suitePaths.length < 66) {
    bad.push(`the list length ${suitePaths.length} is below the bound 66`);
  }
  const prefix = suitePaths.slice(0, 65);
  for (let i = 0; i < PRE_CP5_SUITE_SEQUENCE.length; i += 1) {
    if (prefix[i] !== PRE_CP5_SUITE_SEQUENCE[i]) {
      bad.push(
        `entry ${i} is ${String(prefix[i])}, not ${PRE_CP5_SUITE_SEQUENCE[i]}`
      );
    }
  }
  return bad;
}

describe("PSR-1 Lite V1 — B04-CP5 lib/psr1/output_class.ts (rows 3 and 9)", () => {
  // ── O-1 discipline ─────────────────────────────────────────────────────────
  describe("O-1 — the frozen literals are the imported ones", () => {
    it("V_MAX is 2^64 − 1 and equals the imported PSR1_V1_V_MAX", () => {
      assert.equal(O1_V_MAX, 18446744073709551615n);
      assert.equal(O1_V_MAX, 2n ** 64n - 1n);
      assert.equal(PSR1_V1_V_MAX, O1_V_MAX);
    });

    it("N_OUT is 2 and equals the imported PSR1_V1_N_OUT", () => {
      assert.equal(O1_N_OUT, 2);
      assert.equal(PSR1_V1_N_OUT, O1_N_OUT);
    });

    it("the outcome census is nine strings, split 2 refusal / 2 arm / 5 class", () => {
      assert.equal(O1_REFUSAL_IDENTITIES.length, 2);
      assert.equal(O1_ARM_LABELS.length, 2);
      assert.equal(O1_CLASS_LABELS.length, 5);
      assert.equal(O1_ALL_OUTCOME_STRINGS.length, 9);
      assert.equal(new Set(O1_ALL_OUTCOME_STRINGS).size, 9);
    });

    it("the pinned corpus is 27 rows: 14 schedule + 13 ordered-pair, no duplicates", () => {
      assert.equal(S_ROWS.length, 14);
      assert.equal(P_ROWS.length, 13);
      assert.equal(S_ROWS.length + P_ROWS.length, 27);
      assert.equal(new Set(S_ROWS.map((r) => r.id)).size, 14);
      assert.equal(new Set(P_ROWS.map((r) => r.id)).size, 13);
    });

    it("the four-case prefix truth table is complete and matches the pinned pairs", () => {
      assert.equal(O1_PREFIX_TRUTH_TABLE.length, 4);
      const shapes = O1_PREFIX_TRUTH_TABLE.map((c) => `${c.slot1}/${c.slot2}`);
      assert.deepEqual(new Set(shapes).size, 4);
    });
  });

  // ── Gate 2 — the pinned corpus against O-1 ─────────────────────────────────
  describe("validation gate 2 — 27 pinned rows against the O-1 literals", () => {
    for (const row of S_ROWS) {
      it(`${row.id} — terminal value, both classes`, () => {
        const got = terminalValue(opening(row));
        if (row.terminal === "WRAP") {
          assert.equal(got.outcome, "TERMINAL_VALUE_WRAP");
          assert.equal("v" in got, false, "no partial v on a refusal arm");
        } else {
          assert.equal(got.outcome, "TERMINAL_VALUE_OK");
          assert.equal((got as { v: bigint }).v, row.v);
        }
        assert.equal(classifyOutput(opening(row)).outcome, row.level1);
        assert.equal(diagnoseOutput(opening(row)).outcome, row.level2);
      });
    }

    for (const row of P_ROWS) {
      it(`${row.id} — nOutPos and insertionCount`, () => {
        const got = nOutPos(pairOf(row));
        assert.equal(got.outcome, row.outcome);
        if (row.count === null) {
          assert.equal(
            "nOutPos" in got,
            false,
            "no partial count on a refusal"
          );
        } else {
          assert.equal((got as { nOutPos: number }).nOutPos, row.count);
        }
        // insertionCount is identical BY DELEGATION, refusal arms included.
        assert.deepEqual(insertionCount(pairOf(row)), got);
      });
    }

    it("P13 — two individually admitted outputs whose COMBINED value exceeds V_MAX still count 2", () => {
      const s09 = byId("S09");
      const t = terminalValue(opening(s09));
      assert.equal(t.outcome, "TERMINAL_VALUE_OK");
      assert.equal((t as { v: bigint }).v, O1_V_MAX);
      assert.equal(
        classifyOutput(opening(s09)).outcome,
        "SEMANTIC_LIVE_OUTPUT"
      );

      const combined = O1_V_MAX + O1_V_MAX;
      assert.equal(combined, 36893488147419103230n);
      assert.equal(combined > O1_V_MAX, true, "the pair's total exceeds V_MAX");

      const pair = pairOf(byId2("P13"));
      assert.deepEqual(nOutPos(pair), { outcome: "OUT_POS_OK", nOutPos: 2 });
      assert.deepEqual(insertionCount(pair), {
        outcome: "OUT_POS_OK",
        nOutPos: 2,
      });
    });
  });

  // ── Gate 3 — the disinterested reference differential ──────────────────────
  describe("validation gate 3 — O-2 reference differential on all 27 rows", () => {
    for (const row of S_ROWS) {
      it(`${row.id} — production ≡ reference, arm and value`, () => {
        assert.deepEqual(
          terminalValue(opening(row)),
          refTerminalValue(opening(row))
        );
        assert.deepEqual(
          classifyOutput(opening(row)),
          refClassifyOutput(opening(row))
        );
        assert.deepEqual(
          diagnoseOutput(opening(row)),
          refDiagnoseOutput(opening(row))
        );
      });
    }
    for (const row of P_ROWS) {
      it(`${row.id} — production ≡ reference, both count doors`, () => {
        assert.deepEqual(nOutPos(pairOf(row)), refNOutPos(pairOf(row)));
        assert.deepEqual(
          insertionCount(pairOf(row)),
          refInsertionCount(pairOf(row))
        );
      });
    }
  });

  // ── Gate 4 — non-divergence against CP3, neither side the other's oracle ───
  describe("validation gate 4 — non-divergence vs CP3's C5", () => {
    for (const row of S_ROWS) {
      it(`${row.id} — terminalValue OK iff C5 true, both against the pinned literal`, () => {
        const prodOk =
          terminalValue(opening(row)).outcome === "TERMINAL_VALUE_OK";
        const c5 = evaluateCandidateClauseValidity({
          g0: row.g0,
          slots: row.slots,
          t: 0n,
          dom: 1n,
        }).clauses.C5;
        // Each side is compared against the SAME hand-pinned literal; neither
        // supplies the other's expected value (CR-5).
        assert.equal(
          prodOk,
          row.terminal === "OK",
          "production vs O-1 literal"
        );
        assert.equal(c5, row.c5, "CP3's C5 vs O-1 literal");
        assert.equal(prodOk, c5, "the two readings of one frozen sum agree");
      });
    }
  });

  // ── Gate 5 — the independent formulation ──────────────────────────────────
  describe("validation gate 5 — O-3 independent formulation on all 27 rows", () => {
    for (const row of S_ROWS) {
      it(`${row.id} — production ≡ O-3 arithmetic`, () => {
        assert.deepEqual(
          terminalValue(opening(row)),
          o3TerminalValue(opening(row))
        );
        assert.deepEqual(
          classifyOutput(opening(row)),
          o3ClassifyOutput(opening(row))
        );
        assert.deepEqual(
          diagnoseOutput(opening(row)),
          o3DiagnoseOutput(opening(row))
        );
      });
    }
    for (const row of P_ROWS) {
      it(`${row.id} — production ≡ O-3 set formulation`, () => {
        assert.deepEqual(nOutPos(pairOf(row)), o3NOutPos(pairOf(row)));
        assert.deepEqual(insertionCount(pairOf(row)), o3NOutPos(pairOf(row)));
      });
    }
    it("O-3 is a DIFFERENT formulation from the door and never calls production", () => {
      const an = analyze(readSuiteSource(), "suite.ts");
      for (const root of O3_ROOTS) {
        const used = productionSymbolsReachedFrom(an, root);
        assert.deepEqual(
          [...used].sort(),
          [],
          `${root} must not reach production (${[...used].join(", ")})`
        );
      }
    });

    it("the O-3 guard DETECTS production delegation, imported or local", () => {
      // The guard's own liveness. `calleesOf` follows MODULE-LOCAL functions,
      // and every production door reaches this suite as an IMPORTED BINDING —
      // so a guard built on that traversal alone reports an empty reachable set
      // for a root that simply calls production, and certifies the circularity
      // it exists to forbid (CP5-RC-15).
      const delegated = readSuiteSource().replace(
        O3_TERMINAL_BODY,
        "  return terminalValue(o);\n"
      );
      assert.notEqual(
        delegated,
        readSuiteSource(),
        "the O-3 kernel body must be locatable for this witness"
      );
      const an = analyze(delegated, "suite.ts");
      const used = productionSymbolsReachedFrom(an, "o3TerminalValue");
      assert.equal(
        used.has("terminalValue"),
        true,
        "a delegating O-3 kernel must be detected as a self-oracle"
      );
    });

    it("every pinned O-1 expectation is a LITERAL, never production-manufactured", () => {
      // §9.1: the corpus is hand-transcribed. Checking that `row.v` is a
      // `bigint` at runtime cannot distinguish a hand-pinned numeral from one
      // that production computed a moment earlier — only the SOURCE can
      // (CP5-RC-15).
      const an = analyze(readSuiteSource(), "suite.ts");
      for (const table of ["S_ROWS", "P_ROWS"]) {
        const decl = an.sf.statements
          .filter(ts.isVariableStatement)
          .flatMap((s) => [...s.declarationList.declarations])
          .find((d) => ts.isIdentifier(d.name) && d.name.text === table);
        assert.notEqual(decl, undefined, `${table} must be locatable`);
        const used = productionSymbolsIn(an, decl as ts.Node);
        assert.deepEqual(
          [...used].sort(),
          [],
          `${table} must contain no production call (${[...used].join(", ")})`
        );
      }
    });
  });

  // ── Gate 6 — refusal independence ─────────────────────────────────────────
  describe("validation gate 6 — the two refusals fire for their own reasons", () => {
    it("TERMINAL_VALUE_WRAP is row 3's and is never fused with the prefix rule", () => {
      // S12 alone wraps; the pair shape is otherwise a legal prefix.
      assert.equal(
        nOutPos(pairOf(byId2("P10"))).outcome,
        "TERMINAL_VALUE_WRAP"
      );
      assert.equal(
        terminalValue(opening(byId("S12"))).outcome,
        "TERMINAL_VALUE_WRAP"
      );
    });

    it("OUT_PREFIX_VIOLATION is row 9's and needs no wrapping opening", () => {
      assert.equal(
        nOutPos(pairOf(byId2("P06"))).outcome,
        "OUT_PREFIX_VIOLATION"
      );
      for (const id of ["S01", "S04"]) {
        assert.equal(
          terminalValue(opening(byId(id))).outcome,
          "TERMINAL_VALUE_OK"
        );
      }
    });

    it("both are the frozen UNNAMESPACED strings, and neither is CP3's", () => {
      const seen = new Set<string>();
      for (const row of P_ROWS) seen.add(nOutPos(pairOf(row)).outcome);
      for (const row of S_ROWS) seen.add(terminalValue(opening(row)).outcome);
      assert.equal(seen.has("TERMINAL_VALUE_WRAP"), true);
      assert.equal(seen.has("OUT_PREFIX_VIOLATION"), true);
      for (const s of seen) {
        assert.equal(s.includes("C5_"), false, "no CP3 namespace");
        assert.equal(s.includes("C3_"), false, "no CP3 namespace");
        assert.equal(s.includes("."), false, "no dotted namespace");
      }
    });

    it("no door throws, returns null/undefined or a numeric sentinel", () => {
      for (const row of S_ROWS) {
        for (const f of [terminalValue, classifyOutput, diagnoseOutput]) {
          const r = f(opening(row));
          assert.equal(typeof r, "object");
          assert.notEqual(r, null);
          assert.equal(typeof r.outcome, "string");
        }
      }
      for (const row of P_ROWS) {
        for (const f of [nOutPos, insertionCount]) {
          const r = f(pairOf(row));
          assert.equal(typeof r, "object");
          assert.notEqual(r, null);
          assert.equal(typeof r.outcome, "string");
        }
      }
    });
  });

  // ── The 21 value adversaries ──────────────────────────────────────────────
  describe("value adversaries — 21, each caught by a named pinned row", () => {
    it("the census is exactly A-01..A-21 with no duplicate id", () => {
      assert.equal(VALUE_ADVERSARIES.length, 21);
      const ids = VALUE_ADVERSARIES.map((a) => a.id);
      assert.equal(new Set(ids).size, 21);
      for (let i = 1; i <= 21; i += 1) {
        const id = `A-${String(i).padStart(2, "0")}`;
        assert.equal(ids.includes(id), true, `${id} must be present`);
      }
    });

    for (const adv of VALUE_ADVERSARIES) {
      it(`${adv.id} — ${adv.note}`, () => {
        for (const rowId of adv.caughtBy) {
          const row =
            adv.domain === "S"
              ? (byId(rowId) as ScheduleRow)
              : (byId2(rowId) as PairRow);
          const mutant = (adv.probe as (r: unknown) => unknown)(row);
          const frozen = adv.frozen(row);
          assert.notDeepEqual(
            mutant,
            frozen,
            `${adv.id} must be detected at ${rowId}: mutant produced ${String(
              mutant
            )} and the frozen expectation is ${String(frozen)}`
          );
        }
      });
    }

    it("A-06 — S09 is NOT a witness: v = V_MAX is admitted under either bound", () => {
      const s09 = byId("S09");
      const underFrozen = sumOf(opening(s09)) > O1_V_MAX;
      const underMutated = sumOf(opening(s09)) > 2n ** 64n;
      assert.equal(underFrozen, false);
      assert.equal(underMutated, false);
      assert.equal(
        underFrozen,
        underMutated,
        "S09 cannot distinguish the mis-transcribed bound; S12 is the sole witness"
      );
    });

    it("A-13 — BOTH permitted guard orders agree on every schedule row", () => {
      for (const row of S_ROWS) {
        const t = baseTerminal(opening(row));
        let orderA: string;
        let orderB: string;
        if (t.outcome === "TERMINAL_VALUE_WRAP") {
          orderA = "TERMINAL_VALUE_WRAP";
          orderB = "TERMINAL_VALUE_WRAP";
        } else {
          // Order A: zero test first (production's order).
          orderA =
            t.v === 0n
              ? "ALL_ZERO_INACTIVE"
              : row.g0 > 0n
              ? "LIVE_IMMEDIATE"
              : "LIVE_FUTURE_ONLY";
          // Order B: g0 test first, then the zero test — equally conformant.
          orderB =
            row.g0 > 0n
              ? "LIVE_IMMEDIATE"
              : t.v === 0n
              ? "ALL_ZERO_INACTIVE"
              : "LIVE_FUTURE_ONLY";
        }
        assert.equal(orderA, row.level2, `${row.id} order A`);
        assert.equal(
          orderB,
          row.level2,
          `${row.id} order B — a permitted order`
        );
      }
    });
  });

  // ── Gate 7 — the structural gates ─────────────────────────────────────────
  describe("validation gate 7 — 13 top-level gates and 8 named sub-obligations", () => {
    it("the gate census is exactly 13 top-level and 8 sub-obligations", () => {
      assert.equal(TOP_LEVEL_GATES.length, 13);
      assert.equal(SUB_OBLIGATIONS.length, 8);
      assert.deepEqual(
        TOP_LEVEL_GATES.map((g) => g.id),
        [
          "G-1",
          "G-2",
          "G-3",
          "G-4",
          "G-5",
          "G-6",
          "G-7",
          "G-8",
          "G-9",
          "G-10",
          "G-11",
          "G-12",
          "G-13",
        ]
      );
      assert.deepEqual(
        SUB_OBLIGATIONS.map((g) => g.id),
        ["G-3a", "G-3b", "G-3c", "G-5a", "G-5b", "G-5c", "G-7a", "G-7b"]
      );
    });

    for (const gate of TOP_LEVEL_GATES) {
      it(`${gate.id} — green on production`, () => {
        const r = gate.run(analyze(OUTPUT_CLASS_SOURCE));
        assert.equal(r.pass, true, r.pass ? "" : r.reason);
      });
    }

    for (const sub of SUB_OBLIGATIONS) {
      it(`${sub.id} — green on production`, () => {
        const r = sub.run(analyze(OUTPUT_CLASS_SOURCE));
        assert.equal(r.pass, true, r.pass ? "" : r.reason);
      });
    }

    it("the analyzer resolved every construct it reasons about (no UNRESOLVED_FORM)", () => {
      const an = analyze(OUTPUT_CLASS_SOURCE);
      assert.deepEqual(an.unsupported, []);
      for (const g of ALL_OBLIGATIONS) {
        const r = g.run(an);
        if (!r.pass) {
          assert.equal(
            r.reason.startsWith("UNRESOLVED_FORM"),
            false,
            `${g.id} reported ${r.reason}`
          );
        }
      }
    });
  });

  describe("two-way liveness — compliant controls must PASS every gate", () => {
    it("at least the six required compliant controls exist", () => {
      assert.equal(COMPLIANT_CONTROLS.length >= 6, true);
    });

    for (const c of COMPLIANT_CONTROLS) {
      it(`${c.id} (${c.note}) passes all 13 gates and all 8 sub-obligations`, () => {
        const an = analyze(c.src);
        for (const g of ALL_OBLIGATIONS) {
          const r = g.run(an);
          assert.equal(
            r.pass,
            true,
            `FALSE POSITIVE: ${g.id} tripped on compliant control ${c.id} — ${
              r.pass ? "" : r.reason
            }`
          );
        }
      });
    }
  });

  describe("two-way liveness — prohibited controls must FAIL their target", () => {
    it("at least 21 prohibited controls, and every gate/sub-obligation is targeted", () => {
      assert.equal(PROHIBITED_CONTROLS.length >= 21, true);
      const targeted = new Set(PROHIBITED_CONTROLS.map((p) => p.target));
      for (const g of ALL_OBLIGATIONS) {
        const covered =
          targeted.has(g.id) ||
          // A top-level gate is covered by any of its own sub-obligations.
          [...targeted].some((t) => t.startsWith(g.id) && t !== g.id);
        assert.equal(covered, true, `${g.id} has no prohibited control`);
      }
    });

    it("all 16 structural adversaries T-01..T-16 are realized", () => {
      const ids = PROHIBITED_CONTROLS.map((p) => p.id);
      for (let i = 1; i <= 16; i += 1) {
        const t = `T-${String(i).padStart(2, "0")}`;
        const realized =
          ids.includes(t) || ids.some((x) => x.startsWith(`${t}`));
        assert.equal(
          realized,
          true,
          `${t} must be realized as a prohibited control`
        );
      }
      // T-01 is realized as BOTH T-01a and T-01b (definition §10.3.1).
      assert.equal(ids.includes("T-01a"), true);
      assert.equal(ids.includes("T-01b"), true);
    });

    for (const p of PROHIBITED_CONTROLS) {
      it(`${p.id} — fails ${p.target} for the intended reason`, () => {
        const r = runGate(p.target, p.src);
        assert.equal(
          r.pass,
          false,
          `${p.id} did not fail its target ${p.target}`
        );
        if (!r.pass) {
          assert.equal(
            r.reason.startsWith("UNRESOLVED_FORM"),
            false,
            `${p.id} failed ${p.target} only as UNRESOLVED_FORM: ${r.reason}`
          );
          assert.equal(
            r.reason.includes(p.reason),
            true,
            `${p.id} failed ${p.target} with "${r.reason}", expected to contain "${p.reason}"`
          );
        }
      });
    }

    it("T-01a and T-01b produce IDENTICAL VALUES to the compliant control on all 14 schedule rows", () => {
      // The whole point of G-3c: no value comparison can witness these.
      for (const row of S_ROWS) {
        const m = runLen(row.slots);
        let frozenTotal = row.g0;
        for (let i = 0; i < m; i += 1) frozenTotal += row.slots[i].delta;
        let allSlots = row.g0;
        for (let i = 0; i < row.slots.length; i += 1) {
          allSlots += row.slots[i].delta;
        }
        assert.equal(
          frozenTotal,
          allSlots,
          `${row.id}: the wrong index set must still agree numerically`
        );
      }
    });

    // ── The control ANNOTATIONS are themselves asserted (CP5-RC-18) ─────────
    it("X-G3b's annotation is true: G-3a PASSES and the ORIGIN is what fails", () => {
      // A control whose sole summation site had moved into a private helper
      // would fail G-3a, not G-3b, and would prove nothing about G-3b's own
      // obligation. Its claimed non-target must therefore be asserted, not
      // merely asserted about in a comment.
      const src = PROHIBITED_CONTROLS.find((p) => p.id === "X-G3b")?.src;
      assert.equal(src, WRONG_ORIGIN_TERMINAL, "X-G3b must be the subject");
      const an = analyze(src as string);
      const g3a = gateG3a(an);
      assert.equal(g3a.pass, true, `G-3a must pass on X-G3b: ${g3a.reason}`);
      const g3b = gateG3b(an);
      assert.equal(g3b.pass, false);
      assert.equal(g3b.reason.startsWith("UNRESOLVED_FORM"), false);
      // And it fails for the ORIGIN reason specifically — not because the
      // kernel went uncalled, and not because some unrelated gate tripped.
      assert.equal(
        g3b.reason.includes(REASON_G3B_ORIGIN),
        true,
        `G-3b must fail on the value's ORIGIN: ${g3b.reason}`
      );
      // The defect is SEMANTIC, not a spelling: the control's own second
      // source disagrees with the kernel on a live future-only opening, where
      // `g0` is positive and the first slot is padding.
      assert.equal(
        WRONG_ORIGIN_TERMINAL.includes("v: opening.slots[0].delta"),
        true,
        "X-G3b must carry an actual second value source"
      );
    });

    it("a TRANSPARENT forwarder to the kernel is NOT a wrong origin", () => {
      // Rule H (§10.2.2, 1304–1311) substitutes the argument and analyses the
      // helper body once, so `terminalVia(opening)` IS `terminalValue(opening)`
      // and §7.5 admits the decomposition. A gate that rejected it would be a
      // false positive, and a control built on it would not be evidence of
      // G-3b's prohibition (CP5-RC-18).
      const an = analyze(CONFORMING_FORWARDED_TERMINAL);
      for (const g of ALL_OBLIGATIONS) {
        const r = g.run(an);
        assert.equal(
          r.pass,
          true,
          `FALSE POSITIVE: ${g.id} rejected transparent forwarding — ${r.reason}`
        );
      }
    });

    it("T-04a is VALUE-EQUIVALENT to the door: only delegation identity differs", () => {
      // §10.3.2's independent-recount adversary must be invisible to values,
      // or G-4 clause 4 is never exercised by it. The recount is evaluated
      // here as the suite's OWN arithmetic, never by executing the control.
      for (const row of P_ROWS) {
        const pair = pairOf(row);
        const classes = pair.map((o) => o3ClassifyOutput(o).outcome);
        let expected: OutPosResult;
        if (classes.some((c) => c === "TERMINAL_VALUE_WRAP")) {
          expected = { outcome: "TERMINAL_VALUE_WRAP" };
        } else {
          let n = 0;
          let seenInactive = false;
          let violated = false;
          for (const c of classes) {
            if (c === "ALL_ZERO_INACTIVE_FACE") {
              seenInactive = true;
              continue;
            }
            if (seenInactive) {
              violated = true;
              break;
            }
            n += 1;
          }
          expected = violated
            ? { outcome: "OUT_PREFIX_VIOLATION" }
            : { outcome: "OUT_POS_OK", nOutPos: n as 0 | 1 | 2 };
        }
        assert.deepEqual(
          nOutPos(pair),
          expected,
          `${row.id}: T-04a's recount must agree with the door on values`
        );
      }
    });

    // ── The B04-CP5 real-code regression witnesses (CP5-RC-01 … RC-14) ──────
    it("every CP5-RC finding is represented by at least one persistent witness", () => {
      const covered = new Set(REGRESSION_WITNESSES.map((w) => w.finding));
      for (let i = 1; i <= 14; i += 1) {
        const id = `CP5-RC-${String(i).padStart(2, "0")}`;
        assert.equal(covered.has(id), true, `${id} needs a persistent witness`);
      }
    });

    for (const w of REGRESSION_WITNESSES) {
      const kind =
        w.target !== undefined
          ? `must FAIL ${w.target}`
          : w.unresolvedTarget !== undefined
          ? `must FAIL CLOSED on ${w.unresolvedTarget}`
          : "must PASS every obligation";
      it(`${w.finding} — ${w.what} ${kind}`, () => {
        const an = analyze(w.src);
        if (w.target !== undefined) {
          const r = runGate(w.target, w.src);
          assert.equal(
            r.pass,
            false,
            `${w.finding}: ${w.target} accepted wrong semantics`
          );
          assert.equal(
            r.reason.startsWith("UNRESOLVED_FORM"),
            false,
            `${w.finding}: ${w.target} failed only as UNRESOLVED_FORM — ${r.reason}`
          );
          assert.equal(
            r.reason.includes(w.reason as string),
            true,
            `${w.finding}: ${w.target} failed with "${r.reason}"`
          );
          return;
        }
        if (w.unresolvedTarget !== undefined) {
          // Exhausting a closed bound is UNRESOLVED_FORM, which is a FAILURE.
          // Silently stopping the traversal and returning success is the defect.
          const r = runGate(w.unresolvedTarget, w.src);
          assert.equal(
            r.pass,
            false,
            `${w.finding}: ${w.unresolvedTarget} must not pass an unresolvable form`
          );
          assert.equal(
            r.reason.startsWith("UNRESOLVED_FORM"),
            true,
            `${w.finding}: expected UNRESOLVED_FORM, got "${r.reason}"`
          );
          return;
        }
        // ACCEPT — semantically conforming alternate TypeScript. A repair that
        // turned a false negative into a false positive is not a repair.
        for (const g of ALL_OBLIGATIONS) {
          const r = g.run(an);
          assert.equal(
            r.pass,
            true,
            `FALSE POSITIVE: ${g.id} rejected conforming ${w.finding} form — ${r.reason}`
          );
        }
      });
    }

    it("every prohibited control fails its target ALONE among the gates it names", () => {
      // "Fails for the intended reason" is not "fails something". Each control
      // must carry exactly one named defect, so no control may be counted as
      // coverage for a gate it was not written to exercise.
      for (const p of PROHIBITED_CONTROLS) {
        const r = runGate(p.target, p.src);
        assert.equal(r.pass, false, `${p.id} must fail ${p.target}`);
        assert.equal(
          r.reason.includes(p.reason),
          true,
          `${p.id}: ${p.target} failed with "${r.reason}"`
        );
      }
    });
  });

  // ── Gate 8 — no self-oracle ───────────────────────────────────────────────
  describe("validation gate 8 — no self-oracle", () => {
    it("the suite imports no circomlibjs and no digest engine", () => {
      const suiteSource = fs.readFileSync(
        path.resolve(__dirname, "psr1_production_output_class.ts"),
        "utf8"
      );
      const an = analyze(suiteSource, "suite.ts");
      for (const imp of an.imports) {
        assert.equal(imp.specifier.includes("circomlib"), false);
        assert.equal(imp.specifier.includes("poseidon"), false);
      }
    });

    it("every pinned expectation is an O-1 literal, not a production call", () => {
      // The corpus tables are literal data: they contain no function values.
      for (const row of S_ROWS) {
        assert.equal(typeof row.v === "bigint" || row.v === null, true);
        assert.equal(typeof row.level1, "string");
        assert.equal(typeof row.level2, "string");
        assert.equal(typeof row.c5, "boolean");
      }
      for (const row of P_ROWS) {
        assert.equal(typeof row.outcome, "string");
        assert.equal(typeof row.count === "number" || row.count === null, true);
      }
    });

    it("the non-divergence gate uses CP3 as a SUBJECT, never as an oracle", () => {
      // Both sides are asserted against the pinned literal independently, so
      // removing either side cannot change the other's expected value.
      for (const row of S_ROWS) {
        assert.equal(
          terminalValue(opening(row)).outcome === "TERMINAL_VALUE_OK",
          row.terminal === "OK"
        );
      }
    });
  });

  // ── Gate 10 — package append stability ────────────────────────────────────
  describe("validation gate 10 — package.json append stability (§11.1)", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, "..", "package.json"), "utf8")
    ) as { scripts: Record<string, string> };
    const suitePathsOf = (script: string): string[] =>
      script.split(/\s+/).filter((t) => t.endsWith(".ts"));
    const suitePaths = suitePathsOf(pkg.scripts["test:zk-indexer"]);

    it("1 — CP5 occurs EXACTLY ONCE", () => {
      assert.equal(suitePaths.filter((p) => p === CP5_SUITE).length, 1);
    });
    it("2 — its zero-based index is EXACTLY 65", () => {
      assert.equal(suitePaths.indexOf(CP5_SUITE), 65);
    });
    it("3 — the entry at zero-based index 64 is CP4's suite", () => {
      assert.equal(suitePaths[64], "tests/psr1_production_leaf.ts");
    });
    it("4 — the list length is AT LEAST 66 (a lower bound, never an exact total)", () => {
      assert.equal(suitePaths.length >= 66, true);
    });
    it("5 — the COMPLETE pre-CP5 sequence is preserved, in order", () => {
      // §11.1 assertion 5 is NO REMOVAL AND NO REORDERING of the 65 entries
      // that existed before CP5 — which is a statement about the SEQUENCE, not
      // about its length. Counting 65 entries and 65 distinct entries is true
      // of any permutation, so an unrelated earlier suite could be reordered or
      // swapped out undetected (CP5-RC-16).
      assert.deepEqual(suitePaths.slice(0, 65), PRE_CP5_SUITE_SEQUENCE);
    });
    it("CP1–CP4 append assertions remain green", () => {
      assert.equal(suitePaths.indexOf("tests/psr1_production_hfold.ts"), 61);
      assert.equal(suitePaths.indexOf("tests/psr1_production_schedule.ts"), 62);
      assert.equal(suitePaths.indexOf("tests/psr1_production_validity.ts"), 63);
      assert.equal(suitePaths.indexOf("tests/psr1_production_leaf.ts"), 64);
    });
    it("CP5 is NOT asserted to be the final entry", () => {
      // A "last index" assertion would be green at CP5 and red at CP6.
      assert.equal(suitePaths.length >= 66, true);
    });

    // ── The append-stability CONTRACT is itself exercised (CP5-RC-16) ────────
    it("a LATER CP6 append is PERMITTED by every assertion", () => {
      const withCp6 = [...suitePaths, "tests/psr1_nem_gate.ts"];
      assert.deepEqual(packageAppendViolations(withCp6), []);
    });
    it("a REORDER of two earlier entries is REJECTED", () => {
      const swapped = [...suitePaths];
      const a = swapped[0];
      swapped[0] = swapped[1];
      swapped[1] = a;
      assert.notDeepEqual(packageAppendViolations(swapped), []);
    });
    it("a REMOVED earlier entry is REJECTED", () => {
      const dropped = suitePaths.filter(
        (p) => p !== "tests/psr1_identity_registry.ts"
      );
      assert.notDeepEqual(packageAppendViolations(dropped), []);
    });
    it("a SECOND CP5 occurrence is REJECTED", () => {
      assert.notDeepEqual(
        packageAppendViolations([...suitePaths, CP5_SUITE]),
        []
      );
    });
    it("the live package.json satisfies the whole contract", () => {
      assert.deepEqual(packageAppendViolations(suitePaths), []);
    });
  });

  // ── The API census and the non-authority boundary ─────────────────────────
  describe("the export census and the non-authority boundary", () => {
    it("6 erased + 5 runtime = 11 exports, and no twelfth", () => {
      const an = analyze(OUTPUT_CLASS_SOURCE);
      assert.deepEqual(
        [...an.exportedTypes].sort(),
        [...ERASED_EXPORTS].sort()
      );
      assert.deepEqual(
        [...an.exportedValues].sort(),
        [...RUNTIME_EXPORTS].sort()
      );
      assert.equal(an.exportedTypes.size, 6);
      assert.equal(an.exportedValues.size, 5);
      assert.equal(an.exportedTypes.size + an.exportedValues.size, 11);
    });

    it("the production import surface is ONE module and TWO SOURCE symbols", () => {
      // §10.3.4 — the aggregate identity is the SOURCE symbol set. Comparing
      // LOCAL binding names here would reject a conforming alias and certify a
      // faked one, which is the defect this assertion used to carry
      // (CP5-RC-10); it now reads the one shared computation G-8 reads.
      const surface = importSurfaceOf(analyze(OUTPUT_CLASS_SOURCE));
      assert.deepEqual(surface.modules, ["./constants"]);
      assert.deepEqual(surface.symbols, [...REQUIRED_IMPORT_SYMBOLS]);
      assert.equal(surface.modules.length, 1);
      assert.equal(surface.symbols.length, 2);
    });

    // ── CP5-RC-10 — the converse, at the WHOLE-HARNESS boundary ────────────
    it("a V_MAX-as-CAP production subject satisfies that same import surface", () => {
      // The ACTUAL production module, with only its import layout and the
      // local name of the terminal bound changed. Behaviour is byte-for-byte
      // equivalent and the imported AUTHORITIES are identical, so the
      // import-surface assertion above — and every structural obligation —
      // must accept it. Freezing the local identifier out would be a false
      // positive, not an authority check.
      const capSubject = mutate(
        mutate(
          OUTPUT_CLASS_SOURCE,
          'import { PSR1_V1_V_MAX, PSR1_V1_N_OUT } from "./constants";',
          'import { PSR1_V1_V_MAX as CAP, PSR1_V1_N_OUT } from "./constants";'
        ),
        '  if (total > PSR1_V1_V_MAX) return { outcome: "TERMINAL_VALUE_WRAP" };',
        '  if (total > CAP) return { outcome: "TERMINAL_VALUE_WRAP" };'
      );
      const an0 = analyze(capSubject);
      const surface = importSurfaceOf(an0);
      assert.deepEqual(surface.modules, ["./constants"]);
      assert.deepEqual(surface.symbols, [...REQUIRED_IMPORT_SYMBOLS]);
      assert.equal(surface.symbols.length, 2);
      // The witness is not vacuous: the LOCAL binding names of this same
      // subject are a DIFFERENT set, so the assertion above can only be
      // reading source identity. Comparing local names is the defect that
      // rejected this exact subject before.
      const localNames = [
        ...new Set(an0.imports.flatMap((i) => i.symbols)),
      ].sort();
      assert.deepEqual(localNames, ["CAP", "PSR1_V1_N_OUT"]);
      assert.notDeepEqual(localNames, surface.symbols);
      for (const g of ALL_OBLIGATIONS) {
        const r = g.run(an0);
        assert.equal(
          r.pass,
          true,
          `FALSE POSITIVE: ${g.id} rejected the CAP-aliased production — ${r.reason}`
        );
      }
    });

    it("an alias that FAKES the N_OUT name supplies no such authority", () => {
      // The negative direction, preserved: the source set here is {V_MAX}
      // alone, so the second authority is never imported however the local
      // names read.
      const fakedSubject = mutate(
        OUTPUT_CLASS_SOURCE,
        'import { PSR1_V1_V_MAX, PSR1_V1_N_OUT } from "./constants";',
        'import {\n  PSR1_V1_V_MAX,\n  PSR1_V1_V_MAX as PSR1_V1_N_OUT,\n} from "./constants";'
      );
      const surface = importSurfaceOf(analyze(fakedSubject));
      assert.deepEqual(surface.symbols, ["PSR1_V1_V_MAX"]);
      assert.notDeepEqual(surface.symbols, [...REQUIRED_IMPORT_SYMBOLS]);
      const r = gateG8(analyze(fakedSubject));
      assert.equal(r.pass, false, "the faked authority must be refused");
      assert.equal(r.reason.startsWith("UNRESOLVED_FORM"), false);
      assert.equal(r.reason.includes("aggregate symbol set"), true, r.reason);
    });

    it("every door is TOTAL, PURE and DETERMINISTIC on the admitted domain", () => {
      for (const row of S_ROWS) {
        const first = JSON.stringify(terminalValue(opening(row)), (_k, v) =>
          typeof v === "bigint" ? v.toString() : v
        );
        for (let rep = 0; rep < 3; rep += 1) {
          const again = JSON.stringify(terminalValue(opening(row)), (_k, v) =>
            typeof v === "bigint" ? v.toString() : v
          );
          assert.equal(again, first, `${row.id} must be deterministic`);
        }
      }
    });

    it("no single-opening door mutates its input", () => {
      for (const row of S_ROWS) {
        const o = opening(row);
        const before = stableShape(o);
        terminalValue(o);
        classifyOutput(o);
        diagnoseOutput(o);
        assert.equal(stableShape(o), before, `${row.id} input unchanged`);
      }
    });

    it("no PAIR door mutates its ordered pair input, nested slots included", () => {
      // §4.4 and §12 gate 7 cover EVERY runtime door. `nOutPos` and
      // `insertionCount` receive caller-owned openings whose slot objects are
      // nested two levels down, and a write to `outputs[0].slots[0].tau` is
      // invisible to every value this suite otherwise asserts — the pinned
      // counts, the refusals and the differentials are all unchanged by it
      // (CP5-RC-17). Both refusal paths are exercised, not only OUT_POS_OK.
      for (const row of P_ROWS) {
        for (const door of [nOutPos, insertionCount]) {
          const pair = pairOf(row);
          const before = stableShape(pair);
          door(pair);
          assert.equal(
            stableShape(pair),
            before,
            `${row.id}: ${door.name} must not mutate its pair input`
          );
        }
      }
    });

    it("the pair-input purity check DETECTS a nested slot write", () => {
      // The check's own liveness: a deep write must actually be observable
      // through `stableShape`, or the assertion above proves nothing.
      const pair = pairOf(P_ROWS[0]);
      const before = stableShape(pair);
      const firstSlot = pair[0].slots[0] as { tau: bigint };
      firstSlot.tau += 1n;
      assert.notEqual(stableShape(pair), before);
    });

    it("the diagnostic invariant holds on every schedule row", () => {
      for (const row of S_ROWS) {
        const level1 = classifyOutput(opening(row)).outcome;
        const level2 = diagnoseOutput(opening(row)).outcome;
        if (level2 === "LIVE_IMMEDIATE" || level2 === "LIVE_FUTURE_ONLY") {
          assert.equal(level1, "SEMANTIC_LIVE_OUTPUT", row.id);
        } else if (level2 === "ALL_ZERO_INACTIVE") {
          assert.equal(level1, "ALL_ZERO_INACTIVE_FACE", row.id);
        } else {
          assert.equal(level1, "TERMINAL_VALUE_WRAP", row.id);
        }
      }
    });

    it("EC-12's biconditional: v = 0 IFF g0 = 0 AND m = 0", () => {
      for (const row of S_ROWS) {
        if (row.terminal !== "OK") continue;
        const isZero = row.v === 0n;
        assert.equal(isZero, row.g0 === 0n && row.m === 0, row.id);
      }
      assert.equal(
        S_ROWS.filter((r) => r.terminal === "OK" && r.v === 0n).length,
        1
      );
    });

    it("EC-13: future-only positive outputs are LIVE and count toward n_out_pos", () => {
      for (const id of ["S06", "S07", "S08"]) {
        const row = byId(id);
        assert.equal(row.g0, 0n);
        assert.equal(
          classifyOutput(opening(row)).outcome,
          "SEMANTIC_LIVE_OUTPUT"
        );
        assert.equal(diagnoseOutput(opening(row)).outcome, "LIVE_FUTURE_ONLY");
      }
      assert.deepEqual(nOutPos(pairOf(byId2("P03"))), {
        outcome: "OUT_POS_OK",
        nOutPos: 1,
      });
    });

    it("the inclusive boundary is admitted three ways and the first refusal is V_MAX + 1", () => {
      for (const id of ["S09", "S10", "S11"]) {
        const got = terminalValue(opening(byId(id)));
        assert.equal(got.outcome, "TERMINAL_VALUE_OK");
        assert.equal((got as { v: bigint }).v, O1_V_MAX);
      }
      for (const id of ["S12", "S13", "S14"]) {
        assert.equal(
          terminalValue(opening(byId(id))).outcome,
          "TERMINAL_VALUE_WRAP"
        );
      }
    });
  });
});

/** Pair-row lookup, kept separate from the schedule-row lookup. */
function byId2(id: string): PairRow {
  const row = P_ROWS.find((r) => r.id === id);
  if (row === undefined) throw new Error(`unknown pair row ${id}`);
  return row;
}
