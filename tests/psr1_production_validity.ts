// PSR-1 Lite V1 — B04-CP3 production validity conformance.
//
// The one CP3 suite. Its subject is `lib/psr1/validity.ts` — the six frozen
// validity clauses C1-C6 (NEM §4.1 = Turn-07 §7.1, T-A′) over ONE subject, a
// CANDIDATE K = 2 opening, together with the derived schedule length `m` — and
// nothing else. No normalization, no atom encoding, no terminal value as an emitted
// object, no leaf commitment, no digest, no nullifier, no tree, no BIND, no
// delivery, no circuit, no witness and no on-chain behaviour is exercised here,
// because none of it is CP3's.
//
// ORACLE HIERARCHY, STATED ONCE — THE THREE LAYERS ARE NEVER CONFLATED
//
//   literals written out in THIS file      O-1. FROZEN SEMANTIC EXPECTATION. Every
//                                          corpus row's six-character verdict, its
//                                          `m` and its `failedClauses` are
//                                          HAND-DERIVED from NEM §4.1/§6.2/§6.4/§13
//                                          with the authority cited. They are NEVER
//                                          computed.
//   tests/reference/psr1_v1/clause_validity.ts
//                                          O-2. NON-PRODUCTION CONFORMANCE
//                                          REFERENCE (B03 CP2). A separately written
//                                          reading of the same frozen text: it walks
//                                          indexed loops with mutable flags where
//                                          production uses array predicates over
//                                          slices.
//   the per-rule re-expressions below      O-3. Each frozen rule restated in a shape
//                                          different from BOTH bodies — `findIndex`,
//                                          `filter`, pairwise chains and `includes`.
//                                          NOT A FOURTH EVALUATOR: no function here
//                                          returns a `ClauseValidityResult`.
//   lib/psr1/**                            SUBJECT UNDER TEST, never its own oracle.
//                                          No expected value in this file is obtained
//                                          by calling it.
//
// CP2 IS A SUBJECT PRODUCER, NEVER AN ORACLE (CR-5). `constructSuccessorSchedule` is
// called in exactly one role — to PRODUCE the W-20 subject for the frozen §5 boundary
// row that a STEP-1 pass does not imply a C5 pass. It never supplies an expected
// clause verdict, an expected `m` or an expected `failedClauses` list, and the CP3
// production module never calls it at all.
//
// THE INSUFFICIENCY STANDARD. A green test that would also pass a plausible incorrect
// implementation is insufficient. Several frozen properties of CP3 are
// VALUE-INVISIBLE — every admitted input yields identical verdicts under the correct
// and the wrong reading — and for those, and only those, the gate is STRUCTURAL:
//
//   ALL SIX ALWAYS COMPUTED         a short-circuit answers "is this valid" the same
//   ONE DERIVED m FOR ALL SIX       six agreeing re-derivations differ in no verdict
//   R-C1-a / R-C3-b / R-C5-a        three frozen conjuncts that cannot fail
//   C1 AND C4 NON-SEPARABILITY      a "repair" into separability shows up nowhere
//   ERASED TYPE EXPORTS             types vanish; `Object.keys` cannot see them
//
// C5's index set `j <= m` is NOT in that list. It is VALUE-VISIBLE over CP3's
// admitted candidate domain — §8.1 admits non-canonical candidates, and W-15 is one —
// so it is closed by an ordinary VALUE witness (A-1) and no structural gate binds the
// C5 iteration bound.
//
// A structural gate never asserts a value, and a value gate is never credited with
// proving a structural property. Every structural gate is a pure function over a
// source string, exercised against SYNTHETIC prohibited AND SYNTHETIC compliant input
// in the liveness controls. NO REPOSITORY FILE IS EVER MUTATED TO RUN A CONTROL, and
// a guard that rejects the real production surface is a DEFECT IN THE GUARD.

import * as fs from "fs";
import { expect } from "chai";

import * as validityModule from "../lib/psr1/validity";
import {
  CandidateKnotSlot,
  CandidateOpeningK2,
  ClauseId,
  ClauseValidityResult,
  ClauseVerdicts,
  evaluateCandidateClauseValidity,
} from "../lib/psr1/validity";
import {
  PSR1_LITE_V1_K,
  PSR1_V1_D_V1,
  PSR1_V1_T_SCHED_MAX,
  PSR1_V1_V_MAX,
} from "../lib/psr1/constants";
import { constructSuccessorSchedule } from "../lib/psr1/schedule";
import { evaluateCandidateClauseValidity as referenceEvaluateCandidateClauseValidity } from "./reference/psr1_v1/clause_validity";

const VALIDITY_PATH = "lib/psr1/validity.ts";
const THIS_SUITE_PATH = "tests/psr1_production_validity.ts";
const CP1_SUITE_PATH = "tests/psr1_production_hfold.ts";
const CP2_SUITE_PATH = "tests/psr1_production_schedule.ts";
const PACKAGE_PATH = "package.json";

/** Read once: every source guard below reads the module AS IT EXISTS ON DISK. */
const VALIDITY_SOURCE = fs.readFileSync(VALIDITY_PATH, "utf8");

// ── Authority numerals, written out here and never imported as expectations ────
//
// Each is the suite's OWN literal, hand-transcribed from the frozen text, and each is
// asserted equal to `./constants`' own export in the numeral-agreement gate below.
// That is the only direction the equality may be read: `./constants` is checked
// AGAINST these, never the reverse.

/** V_MAX = 2^64 - 1. Corrected NEM §6.2 (A-T3), EC-01/EC-12. */
const ORACLE_V_MAX = 18446744073709551615n;

/** T_SCHED_MAX = 2^64 - 1. EC-03/EC-04, OP-02 CLOSED. */
const ORACLE_T_SCHED_MAX = 18446744073709551615n;

/** D_V1 = { 1 }. EC-05/EC-06, OP-03 CLOSED. Cardinality 1, no headroom. */
const ORACLE_D_V1: readonly bigint[] = [1n];

/** K = 2 — the frozen canonical slot width, carried by the candidate tuple TYPE. */
const ORACLE_K = 2n;

/** The frozen reporting order, written out here rather than imported (§7.4). */
const ORACLE_CLAUSE_ORDER: readonly ClauseId[] = [
  "C1",
  "C2",
  "C3",
  "C4",
  "C5",
  "C6",
];

/** The slot context every corpus row is evaluated at, unless stated otherwise. */
const T = 1000n;

// ── The exact public surface, asserted at COMPILE TIME ────────────────────────
//
// Five of CP3's six exports are ERASED, so `Object.keys` cannot see them: it cannot
// count the five, reject a sixth, or pin `ClauseId`'s exact membership. The surface
// is therefore asserted structurally at compile time, with every shape written out
// INDEPENDENTLY here, and again over source in the export-declaration scan further
// below.
//
// `Equals<A, B>` is the standard conditional-type identity check reduced to a literal
// `true`, consumed by a `const` declaration — so a mismatch is a COMPILE ERROR under
// `npx tsc --noEmit` and under `ts-node/register` when this suite is loaded. No
// test-only type is converted into a runtime value in order to inspect it.

type Equals<A, B> = (<T1>() => T1 extends A ? 1 : 2) extends <
  T2
>() => T2 extends B ? 1 : 2
  ? true
  : false;

interface ExpectedCandidateKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

interface ExpectedCandidateOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [
    ExpectedCandidateKnotSlot,
    ExpectedCandidateKnotSlot
  ];
  readonly t: bigint;
  readonly dom: bigint;
}

type ExpectedClauseId = "C1" | "C2" | "C3" | "C4" | "C5" | "C6";

interface ExpectedClauseVerdicts {
  readonly C1: boolean;
  readonly C2: boolean;
  readonly C3: boolean;
  readonly C4: boolean;
  readonly C5: boolean;
  readonly C6: boolean;
}

interface ExpectedClauseValidityResult {
  readonly clauses: ExpectedClauseVerdicts;
  readonly m: number;
  readonly failedClauses: readonly ExpectedClauseId[];
}

type ExpectedDoor = (
  candidate: ExpectedCandidateOpeningK2
) => ExpectedClauseValidityResult;

const _slotShape: Equals<CandidateKnotSlot, ExpectedCandidateKnotSlot> = true;
const _subjectShape: Equals<CandidateOpeningK2, ExpectedCandidateOpeningK2> =
  true;
const _clauseIdShape: Equals<ClauseId, ExpectedClauseId> = true;
const _verdictsShape: Equals<ClauseVerdicts, ExpectedClauseVerdicts> = true;
const _resultShape: Equals<ClauseValidityResult, ExpectedClauseValidityResult> =
  true;
const _doorShape: Equals<typeof evaluateCandidateClauseValidity, ExpectedDoor> =
  true;

/** The door takes EXACTLY ONE parameter: no overload, no options bag, no second. */
const _doorArity: Equals<
  Parameters<typeof evaluateCandidateClauseValidity>,
  [CandidateOpeningK2]
> = true;

/** `m` is a NUMBER, not a bigint, and it is an OUTPUT, never an input. */
const _mIsNumber: Equals<ClauseValidityResult["m"], number> = true;
const _subjectCarriesNoM: Equals<
  keyof CandidateOpeningK2,
  "g0" | "slots" | "t" | "dom"
> = true;

/** The result carries EXACTLY three keys — no aggregate boolean among them. */
const _resultKeys: Equals<
  keyof ClauseValidityResult,
  "clauses" | "m" | "failedClauses"
> = true;

/** The verdict record carries EXACTLY the six clause keys. */
const _verdictKeys: Equals<
  keyof ClauseVerdicts,
  "C1" | "C2" | "C3" | "C4" | "C5" | "C6"
> = true;

// NEGATIVE CONTROLS — `Equals` must DISCRIMINATE, or every line above is vacuous.
const _negNarrowedUnion: Equals<ClauseId, "C1" | "C2" | "C3" | "C4" | "C5"> =
  false;
const _negWidenedResult: Equals<
  keyof ClauseValidityResult,
  "clauses" | "m" | "failedClauses" | "isValid"
> = false;
const _negMWidth: Equals<ClauseValidityResult["m"], bigint> = false;
const _negPrimitive: Equals<number, string> = false;

// ── One tokenizer, three views — the basis of every bounded source guard ───────
//
// A DEPENDENCY, a DECLARATION and a MENTION are three different things, and a guard
// that cannot tell them apart is either vacuous or wrong. The tokenizer removes
// comments and lifts every string literal out of the code. That is what lets each
// guard be exercised against synthetic source strings without those probes being
// mistaken for this suite's own dependencies.
//
// A TEMPLATE LITERAL IS NOT INERT. Its static text is prose, but every `${ ... }`
// interpolation is EXECUTABLE JAVASCRIPT, so a forbidden construction hidden there
// must stay visible. A template is therefore split: static text becomes literal
// chunks, interpolation bodies are retained as CODE. This is the same bounded lexical
// split B04 already established at CP1 and CP2, and it is exactly the tokenizer
// principle §15.1's canonical counting model is stated in terms of.

interface Tokenized {
  /** Comment-free source, each literal chunk replaced by \x00<index>\x00. */
  code: string;
  /** The literal contents, in source order. */
  literals: string[];
}

function tokenize(src: string): Tokenized {
  const literals: string[] = [];
  let code = "";
  let i = 0;
  const n = src.length;

  const interpolations: number[] = [];
  let braceDepth = 0;
  let templateText: string | null = null;

  const emitLiteral = (value: string): void => {
    code += `\x00${literals.length}\x00`;
    literals.push(value);
  };

  while (i < n) {
    const c = src[i];
    const next = src[i + 1];

    if (templateText !== null) {
      if (c === "\\") {
        templateText += c + (next ?? "");
        i += 2;
        continue;
      }
      if (c === "$" && next === "{") {
        emitLiteral(templateText);
        templateText = null;
        code += "${";
        interpolations.push(braceDepth);
        braceDepth++;
        i += 2;
        continue;
      }
      if (c === "`") {
        emitLiteral(templateText);
        templateText = null;
        i++;
        continue;
      }
      templateText += c;
      i++;
      continue;
    }

    if (c === '"' || c === "'") {
      const quote = c;
      let value = "";
      i++;
      while (i < n) {
        if (src[i] === "\\") {
          value += src[i] + (src[i + 1] ?? "");
          i += 2;
          continue;
        }
        if (src[i] === quote) {
          i++;
          break;
        }
        value += src[i];
        i++;
      }
      emitLiteral(value);
      continue;
    }

    if (c === "`") {
      templateText = "";
      i++;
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

    if (c === "{") {
      braceDepth++;
      code += c;
      i++;
      continue;
    }
    if (c === "}") {
      const openedAt = interpolations[interpolations.length - 1];
      if (interpolations.length > 0 && braceDepth - 1 === openedAt) {
        interpolations.pop();
        braceDepth--;
        code += c;
        templateText = "";
        i++;
        continue;
      }
      braceDepth--;
      code += c;
      i++;
      continue;
    }

    code += c;
    i++;
  }

  if (templateText !== null) emitLiteral(templateText);
  return { code, literals };
}

/**
 * STAGE 1 of §15.1 — the EXECUTABLE-CODE VIEW `V_exec`.
 *
 * Comments are removed; the CONTENT of every ordinary string literal is removed; the
 * STATIC TEXT of every template literal is removed; and the executable expression
 * inside EVERY `${ ... }` interpolation is preserved verbatim, recursively. Each
 * removed chunk collapses to an empty `""` rather than to its positional marker, so
 * the marker's own digits can never be mistaken for a numeric literal.
 */
function executableCodeView(src: string): string {
  return tokenize(src).code.replace(/\x00\d+\x00/g, '""');
}

/**
 * STAGE 2 of §15.1 — the EXECUTABLE-USE VIEW `V_use`.
 *
 * `V_exec` with EVERY IMPORT DECLARATION REMOVED IN FULL, its specifier list
 * included. Import declarations are a region DISJOINT from `V_use`: an authorized
 * import can never be counted as an executable use, which is precisely why G-5 owns
 * the import requirement and G-16 owns the executable-read count.
 */
function executableUseView(src: string): string {
  return executableCodeView(src).replace(/^[ \t]*import\b[^;]*;/gm, "");
}

/** Comments removed, string contents kept: for path-literal dependency checks. */
function codeWithLiterals(src: string): string {
  const { code, literals } = tokenize(src);
  return code.replace(
    /\x00(\d+)\x00/g,
    (_m, index: string) => `"${literals[Number(index)]}"`
  );
}

/**
 * Module specifiers reached by import / export-from / require / dynamic import.
 *
 * Only TOP-LEVEL literals can be specifiers, so a probe string that merely contains
 * `require(...)` text cannot register as a dependency of the file holding it.
 */
function moduleSpecifiers(src: string): string[] {
  const { code, literals } = tokenize(src);
  const specifiers: string[] = [];
  const patterns = [
    /\bfrom\s*\x00(\d+)\x00/g,
    /\bimport\s*\x00(\d+)\x00/g,
    /\brequire\s*\(\s*\x00(\d+)\x00\s*\)/g,
    /\bimport\s*\(\s*\x00(\d+)\x00\s*\)/g,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null)
      specifiers.push(literals[Number(m[1])]);
  }
  return [...new Set(specifiers)].sort();
}

/** Whitespace-normalized. */
function normalizeSpacing(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

/** Split a list on commas that are not nested inside (), [], {} or <>. */
function splitTopLevel(list: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of list) {
    if ("([{<".includes(ch)) depth++;
    else if (")]}>".includes(ch)) depth--;
    if (ch === "," && depth === 0) {
      out.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim() !== "") out.push(current);
  return out.map(normalizeSpacing).filter((p) => p !== "");
}

/**
 * The named import specifiers `src` takes from exactly `moduleName`.
 *
 * An aliased import is reported in its `imported as local` form, so a substitution
 * hidden behind a local rename stays visible at SYMBOL granularity.
 */
function namedImportsFrom(src: string, moduleName: string): string[] {
  const { code, literals } = tokenize(src);
  const out: string[] = [];
  const clause = /\bimport\s*(?:type\s+)?\{([^}]*)\}\s*from\s*\x00(\d+)\x00/g;
  let m: RegExpExecArray | null;
  while ((m = clause.exec(code)) !== null) {
    if (literals[Number(m[2])] !== moduleName) continue;
    for (const entry of splitTopLevel(m[1])) out.push(entry);
  }
  return out.sort();
}

/** Every identifier token in a prepared view. Exact tokens, never substrings. */
function identifierTokens(view: string): string[] {
  return view.match(/[A-Za-z_$][\w$]*/g) ?? [];
}

/** Every numeric literal in a prepared view, bigint suffix included. */
function numericLiterals(view: string): string[] {
  return view.match(/\b\d[\d_]*n?\b/g) ?? [];
}

/** Occurrences of an identifier as a whole word, in a prepared view. */
function identifierOccurrences(view: string, name: string): number {
  const matches = view.match(new RegExp(`\\b${name}\\b`, "g"));
  return matches === null ? 0 : matches.length;
}

/** Declared function names in a prepared view. */
function declaredFunctions(view: string): string[] {
  const names: string[] = [];
  const re = /\bfunction\s+([A-Za-z_$][\w$]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(view)) !== null) names.push(m[1]);
  return names;
}

/**
 * The initializer of a `const` / `let` / `var` statement — the text after its
 * ASSIGNMENT `=`, which is the first `=` that is not part of `=>`, `==`, `!=`, `<=`
 * or `>=`.
 *
 * Reading the assignment operator rather than splitting on the first `=` is what
 * classifies a CALLABLE-TYPED binding correctly: in
 * `const helper: (x: number) => boolean = (x) => true`, the annotation's own `=>`
 * must not be mistaken for the assignment.
 */
function bindingInitializer(statement: string): string {
  for (let i = 0; i < statement.length; i += 1) {
    if (statement[i] !== "=") continue;
    if (statement[i + 1] === "=" || statement[i + 1] === ">") continue;
    if ("=!<>".includes(statement[i - 1] ?? "")) continue;
    return statement.slice(i + 1).trim();
  }
  return "";
}

/**
 * An initializer that opens with an arrow head — `(a, b) =>`, `x =>`, or a GENERIC
 * arrow head such as `<T>(value: T): T =>`.
 *
 * CP3-RC-01: the generic form is a valid, Prettier-stable TypeScript arrow that a
 * recognizer keyed only on `(` or a bare identifier walks straight past, so a generic
 * identity helper could sit at module level uncounted. One bounded, NON-NESTED
 * `<...>` group is therefore admitted ahead of the parameter list.
 */
const ARROW_INITIALIZER =
  /^(?:async\s+)?(?:<[^<>]*>\s*)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]*?)?=>/;

/** An initializer that opens with a function expression. */
const FUNCTION_EXPRESSION_INITIALIZER = /^(?:async\s+)?function\b/;

/**
 * G-2's CENSUS SUBJECT — every NAMED CALLABLE the module under test introduces.
 *
 * `declaredFunctions` above recognizes one of the three name-bearing callable forms.
 * A census built on it ALONE would let the other two straight past while still
 * claiming "exactly seven helpers and one door", so this layers the missing two on
 * top of it without altering it:
 *
 *   function helper(...) { ... }             a declaration   — declaredFunctions
 *   const helper = (...) => ...              an arrow binding
 *   const helper = function (...) { ... }    a function-expression binding
 *
 * `let` and `var` are admitted alongside `const` because the scanner admits them, and
 * an `export` prefix is admitted because the public door carries one.
 *
 * THE BINDING FORMS ARE ANCHORED AT COLUMN 0 — the same MODULE-LEVEL rule
 * `moduleLevelMutableBindings` already uses. A prettier-formatted module indents every
 * nested statement, so an anonymous CALLBACK — `.every((slot) => …)`,
 * `.reduce((total, slot) => …)`, `.filter((clause) => …)` — can never begin a line
 * unindented, and is correctly not a named module-level helper. A binding counts only
 * when its INITIALIZER opens with a function expression or an arrow head, so the
 * module's own `CLAUSE_ORDER` array is correctly not a callable either.
 *
 * The `function` DECLARATION form stays UNANCHORED, which is stronger than the
 * module-level requirement rather than weaker: a named declaration smuggled into a
 * helper body is still counted, and still fails the census.
 *
 * The view passed in is always a PREPARED one, so a name appearing only in a comment
 * or inside a string is never evidence of a callable.
 *
 * BOUND, STATED: GENERIC arrow heads are covered — `<T>(value: T): T => value` — up
 * to one non-nested `<...>` group. A parameter list carrying nested parentheses (a
 * defaulted `(a = f(1)) => …`) and a nested generic argument
 * (`<T extends Array<string>>`) are outside the pattern. `lib/psr1/validity.ts`
 * carries no arrow binding at all, and G-6 pins every helper's declared parameter list
 * separately.
 */
function namedCallableCensus(view: string): string[] {
  const names = declaredFunctions(view);

  const bound =
    /^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)([^;]*);/gm;
  let m: RegExpExecArray | null;
  while ((m = bound.exec(view)) !== null) {
    const initializer = bindingInitializer(m[2]);
    if (
      ARROW_INITIALIZER.test(initializer) ||
      FUNCTION_EXPRESSION_INITIALIZER.test(initializer)
    )
      names.push(m[1]);
  }

  return names;
}

/**
 * CALL sites of `name` in a prepared view — occurrences of `name(` that are NOT the
 * declaration itself. A helper that is declared and never invoked scores 0.
 */
function callSites(view: string, name: string): number {
  const all = view.match(new RegExp(`\\b${name}\\s*\\(`, "g"));
  const declarations = view.match(
    new RegExp(`\\bfunction\\s+${name}\\s*\\(`, "g")
  );
  return (all === null ? 0 : all.length) - (declarations === null ? 0 : 1);
}

/**
 * The body of `function <name>(...)`, braces included, read from an already prepared
 * view of the source.
 *
 * Returns the empty string when no such declaration exists, so a guard can never
 * pass vacuously on a missing helper.
 */
function functionBodyIn(view: string, name: string): string {
  const start = new RegExp(`\\bfunction\\s+${name}\\s*\\(`).exec(view);
  if (start === null) return "";

  let i = start.index + start[0].length;
  let depth = 1;
  while (i < view.length && depth > 0) {
    if (view[i] === "(") depth++;
    else if (view[i] === ")") depth--;
    i++;
  }

  const open = view.indexOf("{", i);
  if (open === -1) return "";
  depth = 0;
  let j = open;
  for (; j < view.length; j++) {
    if (view[j] === "{") depth++;
    else if (view[j] === "}") {
      depth--;
      if (depth === 0) {
        j++;
        break;
      }
    }
  }
  return view.slice(open, j);
}

/** The declared parameter list of `function <name>(...)`, one entry per parameter. */
function declaredParameters(view: string, name: string): string[] {
  const start = new RegExp(`\\bfunction\\s+${name}\\s*\\(`).exec(view);
  if (start === null) return [];
  let i = start.index + start[0].length;
  let depth = 1;
  let list = "";
  while (i < view.length && depth > 0) {
    const ch = view[i];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        i++;
        break;
      }
    }
    list += ch;
    i++;
  }
  return splitTopLevel(list);
}

/** Parameter NAMES only, with the type annotation and any modifier stripped. */
function parameterNames(view: string, name: string): string[] {
  return declaredParameters(view, name).map((p) =>
    p
      .replace(/^\.\.\./, "")
      .split(/[:=?]/)[0]
      .trim()
  );
}

// ── BOUNDED GUARD · the exported declaration surface (G-1, G-18) ──────────────

interface ExportSurface {
  types: string[];
  values: string[];
  forbiddenForms: string[];
}

function exportedDeclarations(src: string): ExportSurface {
  const code = executableCodeView(src);
  const types: string[] = [];
  const values: string[] = [];
  const forbiddenForms: string[] = [];
  let m: RegExpExecArray | null;

  const typeRe = /\bexport\s+(?:interface|type)\s+([A-Za-z_$][\w$]*)/g;
  while ((m = typeRe.exec(code)) !== null) types.push(m[1]);

  const valueRe =
    /\bexport\s+(?:async\s+)?(?:function|const|let|var|class|enum)\s+([A-Za-z_$][\w$]*)/g;
  while ((m = valueRe.exec(code)) !== null) values.push(m[1]);

  if (/\bexport\s*\*/.test(code)) forbiddenForms.push("export *");
  if (/\bexport\s+default\b/.test(code)) forbiddenForms.push("export default");
  if (/\bexport\s*\{/.test(code))
    forbiddenForms.push("export { ... } re-export");

  return { types: types.sort(), values: values.sort(), forbiddenForms };
}

// ── BOUNDED GUARD · the import boundary (G-5) ─────────────────────────────────

const NODE_BUILTINS: readonly string[] = [
  "fs",
  "path",
  "crypto",
  "os",
  "process",
  "util",
  "assert",
  "child_process",
];

/**
 * PATH-SHAPED tokens, refused as SUBSTRINGS of the literal-bearing view.
 *
 * Every one contains a `/` or a leading `.`, so none can ever be a fragment of an
 * identifier: a path literal is the second way to reach a forbidden module, and it is
 * refused alongside the specifier itself.
 */
const FORBIDDEN_PATH_LITERALS: readonly string[] = [
  "./schedule",
  "./hfold",
  "./fr",
  "tests/",
  "tests/reference",
  "tests/fixtures",
  "reference/psr1_v1",
  "../zk_indexer",
  "../zk_prover",
  "../crypto",
];

/**
 * PACKAGE names, refused as exact MODULE SPECIFIERS and never as substrings.
 *
 * A bare package name is a legal fragment of an ordinary identifier — `chain` carries
 * `chai` — so a substring test here would reject a compliant module. A package can
 * only ever enter through a specifier, which is exactly where it is refused.
 */
const FORBIDDEN_PACKAGES: readonly string[] = [
  "chai",
  "circomlibjs",
  "ffjavascript",
];

/** Every import-boundary violation `src` carries, named. */
function importBoundaryOffenders(src: string): string[] {
  const offenders: string[] = [];
  const withLiterals = codeWithLiterals(src);
  const specifiers = moduleSpecifiers(src);

  for (const spec of specifiers)
    if (spec !== "./constants") offenders.push(`module ${spec}`);
  for (const builtin of NODE_BUILTINS)
    if (specifiers.includes(builtin)) offenders.push(`builtin ${builtin}`);
  for (const dependency of FORBIDDEN_PACKAGES)
    if (specifiers.includes(dependency))
      offenders.push(`package ${dependency}`);
  for (const token of FORBIDDEN_PATH_LITERALS)
    if (withLiterals.includes(token)) offenders.push(`literal ${token}`);

  const code = executableCodeView(src);
  if (/\brequire\s*\(/.test(code)) offenders.push("require(");
  if (/\bimport\s*\(/.test(code)) offenders.push("dynamic import(");
  if (/\bimport\s+\*\s+as\b/.test(code)) offenders.push("namespace import");
  if (/\bimport\s+[A-Za-z_$][\w$]*\s+from\b/.test(code))
    offenders.push("default import");

  return [...new Set(offenders)].sort();
}

// ── BOUNDED GUARD · forbidden identifier tokens (G-8, G-9, G-10, G-12, G-15) ──

/** Exact identifier-token matches, so `ClauseValidityResult` is never a `valid`. */
function forbiddenIdentifiers(
  src: string,
  forbidden: readonly string[]
): string[] {
  const tokens = new Set(identifierTokens(executableCodeView(src)));
  return forbidden.filter((name) => tokens.has(name));
}

/** The same names, looked for inside string-literal CONTENT rather than code. */
function forbiddenInLiterals(
  src: string,
  forbidden: readonly string[]
): string[] {
  const literals = tokenize(src).literals;
  return forbidden.filter((name) =>
    literals.some((value) => new RegExp(`\\b${name}\\b`).test(value))
  );
}

const AGGREGATE_BOOLEAN_NAMES: readonly string[] = [
  "valid",
  "isValid",
  "ok",
  "accepted",
  "eligible",
  "admissible",
  "commitEligible",
  "passed",
];

const CP2_REFUSAL_NAMES: readonly string[] = [
  "N_T_STEP1_WRAP",
  "N_T_STEP6_MERGE_CAP",
];

const ATOM_GATE_NAMES: readonly string[] = [
  "OWN_NON_CANONICAL",
  "OWN_IDENTITY_LOCUS",
  "DOM_NON_CANONICAL",
];

const DOMAIN_GUARD_TOKENS: readonly string[] = [
  "typeof",
  "instanceof",
  "throw",
];

const NORMALIZATION_NAMES: readonly string[] = [
  "sort",
  "coalesce",
  "normalize",
  "repair",
  "merge",
  "pad",
  "constructSuccessorSchedule",
  "normalizeConsumedThenConstructSuccessor",
];

const MUTATION_METHOD_NAMES: readonly string[] = [
  "push",
  "splice",
  "sort",
  "reverse",
  "fill",
  "copyWithin",
];

/** A SCREAMING_SNAKE constant whose initializer is a bare string literal. */
function screamingSnakeStringConstants(src: string): string[] {
  const code = executableCodeView(src);
  const out: string[] = [];
  const re = /\b(?:const|let|var)\s+([A-Z][A-Z0-9_]*)\s*(?::[^=]*?)?=\s*""/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) out.push(m[1]);
  return out;
}

/**
 * Module-level `let` / `var` bindings — mutable module state (G-13).
 *
 * Anchored at COLUMN 0: a prettier-formatted TypeScript module indents every nested
 * statement, so a top-level binding is the only one that starts a line unindented.
 * A function-local `let` — the derivation's own run counter, for instance — is
 * correctly not module state and is correctly not reported.
 */
function moduleLevelMutableBindings(src: string): string[] {
  const out: string[] = [];
  const re = /^(?:let|var)\s+([A-Za-z_$][\w$]*)/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(executableCodeView(src))) !== null) out.push(m[1]);
  return out;
}

// ── BOUNDED GUARD · caller-owned mutation, by SHAPE (G-13, CP3-RC-03) ─────────
//
// A mutation that writes the SAME value changes no later observation, so a
// before/after value snapshot cannot see it. The source side must therefore read the
// ASSIGNMENT ITSELF, and must reach the two shapes a slot-index scan misses: a write
// into a caller FIELD, and a write into a NESTED slot field. Mechanisms that mutate
// without an `=` — `Object.assign` and friends — are named directly.

const CALLER_MUTATION_MECHANISMS: readonly string[] = [
  "Object.assign",
  "Object.defineProperty",
  "Object.defineProperties",
  "Object.setPrototypeOf",
  "Reflect.set",
  "Reflect.defineProperty",
  "Reflect.deleteProperty",
];

/** The caller-owned roots a validity module may read but must never write. */
const CALLER_OWNED_ROOTS: readonly string[] = ["candidate", "slots", "slot"];

/**
 * Assignments into caller-owned data, found by SHAPE rather than by observed value.
 *
 * The left-hand side must be one of the caller-owned roots followed by at least one
 * member access or index, and the `=` must be an assignment rather than the head of
 * `==`, `===`, `=>`, `<=`, `>=` or `!=`. An IDEMPOTENT write is caught for the same
 * reason any other write is: the guard never looks at the value.
 *
 * A local `const` or a local counter is untouched — its left-hand side is a bare
 * identifier and carries no member access — so this does not globally prohibit `=`.
 */
function callerMutationOffenders(src: string): string[] {
  const view = executableCodeView(src);
  const offenders: string[] = [];

  for (const mechanism of CALLER_MUTATION_MECHANISMS)
    if (view.includes(mechanism)) offenders.push(mechanism);

  const roots = CALLER_OWNED_ROOTS.join("|");
  const assignment = new RegExp(
    `\\b(${roots})\\b((?:\\s*\\.\\s*[A-Za-z_$][\\w$]*|\\s*\\[[^\\]]*\\])+)\\s*=(?!=|>)`,
    "g"
  );
  let m: RegExpExecArray | null;
  while ((m = assignment.exec(view)) !== null)
    offenders.push(`${m[1]}${normalizeSpacing(m[2])} =`);

  const deletion = new RegExp(`\\bdelete\\s+(${roots})\\b`, "g");
  while ((m = deletion.exec(view)) !== null) offenders.push(`delete ${m[1]}`);

  return [...new Set(offenders)].sort();
}

// ── BOUNDED GUARD · `m` re-derivation inside a clause (G-7, CP3-RC-02) ────────

/**
 * The argument text of each `.<method>(...)` call in a prepared view, balanced.
 *
 * An explicit type argument — `.reduce<{ ascending: boolean }>(` — is admitted, so a
 * typed call is not silently skipped.
 */
function callArguments(view: string, method: string): string[] {
  const out: string[] = [];
  const re = new RegExp(`\\.${method}\\s*(?:<[^<>]*>)?\\s*\\(`, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(view)) !== null) {
    let depth = 1;
    let i = m.index + m[0].length;
    let args = "";
    while (i < view.length && depth > 0) {
      const ch = view[i];
      if (ch === "(") depth++;
      else if (ch === ")") {
        depth--;
        if (depth === 0) break;
      }
      args += ch;
      i++;
    }
    out.push(args);
  }
  return out;
}

/**
 * LEADING-RUN RE-DERIVATION idioms inside one clause helper body.
 *
 * A clause that reproduces `deriveLeadingActiveRun` and consumes its own count is
 * value-identical on every subject, which is exactly why the gate is structural. The
 * scan needs stop-state, so the idioms that can carry it are named: the derivation
 * helper itself, `findIndex`, a mutable `let`, and a `while` / `for` loop.
 *
 * THE `reduce` CASE IS DISCRIMINATED, NOT BANNED. C5 legitimately folds the terminal
 * sum with `reduce`, and C2 legitimately threads the ascent chain with one. What a
 * leading-run re-derivation additionally needs is the ACTIVITY TEST `delta > 0n`
 * inside the accumulator — so only a `reduce` whose callback carries that test is an
 * offender. C5's `(total, slot) => total + slot.delta` and C2's `tau` comparison are
 * untouched.
 */
function leadingRunRederivationOffenders(body: string): string[] {
  const offenders: string[] = [];
  for (const token of ["deriveLeadingActiveRun", "findIndex"])
    if (body.includes(token)) offenders.push(token);
  for (const keyword of ["let", "while", "for"])
    if (new RegExp(`\\b${keyword}\\b`).test(body)) offenders.push(keyword);
  for (const args of callArguments(body, "reduce"))
    if (/delta\s*>\s*0n/.test(args)) offenders.push("reduce over delta > 0n");
  return [...new Set(offenders)].sort();
}

// ── BOUNDED GUARD · numeric-literal MULTIPLICITY (G-16, CP3-RC-05) ────────────

/**
 * Numeric literals with their OCCURRENCE COUNTS.
 *
 * Reducing the tokens to a set discards the only evidence a locally synthesized
 * numeral leaves behind: writing the slot width as `1 + 1` introduces no new token
 * CLASS, so a set-based check cannot see it, while the count can.
 */
function numericLiteralTally(view: string): Map<string, number> {
  const tally = new Map<string, number>();
  for (const token of numericLiterals(view))
    tally.set(token, (tally.get(token) ?? 0) + 1);
  return tally;
}

/** Occurrences of a bounded pattern in a prepared view. */
function occurrencesOf(view: string, pattern: RegExp): number {
  const matches = view.match(new RegExp(pattern.source, "g"));
  return matches === null ? 0 : matches.length;
}

// ── BOUNDED GUARD · clause call order and unconditionality (G-3) ──────────────

/** The braced text of the first object literal appearing after `marker`. */
function objectLiteralAfter(view: string, marker: string): string {
  const at = view.indexOf(marker);
  if (at === -1) return "";
  const open = view.indexOf("{", at);
  if (open === -1) return "";
  let depth = 0;
  for (let j = open; j < view.length; j++) {
    if (view[j] === "{") depth++;
    else if (view[j] === "}") {
      depth--;
      if (depth === 0) return view.slice(open, j + 1);
    }
  }
  return "";
}

const CONTROL_FLOW_TOKENS: readonly string[] = [
  "if",
  "for",
  "while",
  "do",
  "switch",
  "return",
  "throw",
  "break",
  "continue",
];

/** Control-flow and short-circuit constructions found inside a source region. */
function controlFlowOffenders(region: string): string[] {
  const offenders = CONTROL_FLOW_TOKENS.filter((token) =>
    new RegExp(`\\b${token}\\b`).test(region)
  );
  if (region.includes("&&")) offenders.push("&&");
  if (region.includes("||")) offenders.push("||");
  if (region.replace(/\?\?/g, "").includes("?")) offenders.push("?:");
  return offenders;
}

/** The clause keys of a verdict object literal, in SOURCE ORDER. */
function clauseKeyOrder(literal: string): string[] {
  const out: string[] = [];
  const re = /\b(C[1-6])\s*:/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(literal)) !== null) out.push(m[1]);
  return out;
}

// ── BOUNDED GUARD · the three frozen unreachable conjuncts (G-17) ─────────────
//
// A gate that only looked for a TOKEN would accept a conjunct that had been
// NEUTRALIZED to the constant `true`, or FOLDED into its sibling's expression. The
// guard therefore reads the helper's RETURN as a list of top-level `&&` operands and
// RESOLVES each bare identifier operand to the expression its `const` was bound
// from — so removal, neutralization and folding are all visible, and `R-C3-b`, which
// has no value witness anywhere in this checkpoint, is actually guarded.

/** The `const name = <expr>;` bindings declared inside a helper body. */
function constInitializers(view: string, name: string): Map<string, string> {
  const body = functionBodyIn(view, name);
  const out = new Map<string, string>();
  const re = /\bconst\s+([A-Za-z_$][\w$]*)\s*(?::[^=]*?)?=\s*([\s\S]*?);/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) out.set(m[1], normalizeSpacing(m[2]));
  return out;
}

/** Split an expression on `&&` that is not nested inside brackets. */
function splitConjunction(expression: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let current = "";
  for (let i = 0; i < expression.length; i++) {
    const ch = expression[i];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    if (depth === 0 && ch === "&" && expression[i + 1] === "&") {
      out.push(current);
      current = "";
      i++;
      continue;
    }
    current += ch;
  }
  out.push(current);
  return out.map(normalizeSpacing).filter((p) => p !== "");
}

/**
 * The helper's return expression, split into top-level `&&` operands, with every bare
 * identifier operand replaced by the expression its `const` was bound from.
 *
 * A folded implementation yields ONE operand; a neutralized one yields the literal
 * `true`; a removed one yields an operand list that no longer carries the conjunct's
 * shape. All three are therefore detectable.
 */
function resolvedReturnConjuncts(view: string, name: string): string[] {
  const body = functionBodyIn(view, name);
  const returned = /\breturn\s+([\s\S]*?);/.exec(body);
  if (returned === null) return [];
  const bindings = constInitializers(view, name);
  return splitConjunction(returned[1]).map((operand) => {
    const bare = /^!?\s*([A-Za-z_$][\w$]*)$/.exec(operand);
    if (bare === null) return operand;
    const initializer = bindings.get(bare[1]);
    if (initializer === undefined) return operand;
    return `${operand.startsWith("!") ? "!" : ""}${initializer}`;
  });
}

/** Split an expression on `||` that is not nested inside brackets. */
function splitDisjunction(expression: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let current = "";
  for (let i = 0; i < expression.length; i++) {
    const ch = expression[i];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth--;
    if (depth === 0 && ch === "|" && expression[i + 1] === "|") {
      out.push(current);
      current = "";
      i++;
      continue;
    }
    current += ch;
  }
  out.push(current);
  return out.map(normalizeSpacing).filter((p) => p !== "");
}

/** The bounded constant-TRUE forms a neutralized conjunct is written in. */
const CONSTANT_TRUE = /^(?:true|!false|!0|!!true)$/;

/**
 * A conjunct is NEUTRALIZED when its value is forced TRUE whatever it computes
 * (CP3-RC-06).
 *
 * The bare constant is one form. The other is a top-level DISJUNCTION carrying a
 * constant-true operand: `requiredExpression || true` still contains every token the
 * shape test looks for, and still computes the required expression, while throwing the
 * answer away. Token presence is therefore not sufficient, and this predicate is
 * applied to the real module as well as to the controls.
 *
 * BOUND, STATED: the constant forms recognized are `true`, `!false`, `!0` and
 * `!!true`, split on top-level `||` only. This is a bounded shape guard over the
 * prohibited neutralization shapes, not a theorem prover.
 */
function isNeutralizedConjunct(operand: string): boolean {
  return splitDisjunction(operand).some((part) =>
    CONSTANT_TRUE.test(normalizeSpacing(part).replace(/^\((.*)\)$/, "$1"))
  );
}

// ── SYNTHETIC LIVENESS FIXTURES — in memory, never a repository file ──────────
//
// Every control below is a string. NO REPOSITORY FILE IS EVER MUTATED TO RUN ONE, and
// each structural gate is exercised in BOTH directions: the compliant shape must be
// ACCEPTED and the prohibited shape must be DETECTED. A guard that rejected the real
// production surface would be a defect in the guard, not in production.

const SYNTHETIC_AUTHORIZED_IMPORT =
  'import { PSR1_V1_D_V1, PSR1_V1_T_SCHED_MAX, PSR1_V1_V_MAX } from "./constants";';

/** COMPLIANT: the exact authorized export surface — 5 erased types, 1 value. */
const SYNTHETIC_EXACT_EXPORT_SURFACE = [
  "export interface CandidateKnotSlot { readonly tau: bigint; readonly delta: bigint; }",
  "export interface CandidateOpeningK2 { readonly g0: bigint; }",
  "export type ClauseId = string;",
  "export interface ClauseVerdicts { readonly C1: boolean; }",
  "export interface ClauseValidityResult { readonly m: number; }",
  "export function evaluateCandidateClauseValidity(candidate) { return null; }",
].join("\n");

/** PROHIBITED: the same surface plus ONE extra exported type. */
const SYNTHETIC_EXTRA_EXPORTED_TYPE = [
  SYNTHETIC_EXACT_EXPORT_SURFACE,
  "export interface ClauseTrace { readonly steps: readonly string[]; }",
].join("\n");

/** PROHIBITED: a runtime constant exported — every numeral comes from ./constants. */
const SYNTHETIC_EXPORTED_CONSTANT = [
  SYNTHETIC_EXACT_EXPORT_SURFACE,
  'export const CLAUSE_ORDER = ["C1", "C2"];',
].join("\n");

/** PROHIBITED: a second public semantic door. */
const SYNTHETIC_SECOND_DOOR = [
  SYNTHETIC_EXACT_EXPORT_SURFACE,
  "export function validateOpening(candidate) { return null; }",
].join("\n");

const SYNTHETIC_STAR_REEXPORT = 'export * from "./constants";';
const SYNTHETIC_NAMED_REEXPORT = 'export { PSR1_V1_V_MAX } from "./constants";';
const SYNTHETIC_DEFAULT_EXPORT =
  "export default function evaluate(candidate) { return null; }";
const SYNTHETIC_EXPORTED_HELPER =
  "export function evaluateC5(g0, slots, m) { return true; }";

/** COMPLIANT: the frozen door — six unconditional call sites, one object literal. */
const SYNTHETIC_FROZEN_DOOR = [
  "function evaluateCandidateClauseValidity(candidate) {",
  "  const slots = candidate.slots;",
  "  const m = deriveLeadingActiveRun(slots);",
  "  const clauses = {",
  "    C1: evaluateC1(slots, m),",
  "    C2: evaluateC2(slots, m, candidate.t),",
  "    C3: evaluateC3(slots, m),",
  "    C4: evaluateC4(slots, m, candidate.t),",
  "    C5: evaluateC5(candidate.g0, slots, m),",
  "    C6: evaluateC6(candidate.dom),",
  "  };",
  "  const failedClauses = CLAUSE_ORDER.filter((clause) => !clauses[clause]);",
  "  return { clauses, m, failedClauses };",
  "}",
].join("\n");

/** PROHIBITED: a short-circuit that makes a later clause's rejection unreachable. */
const SYNTHETIC_SHORT_CIRCUIT_DOOR = [
  "function evaluateCandidateClauseValidity(candidate) {",
  "  const slots = candidate.slots;",
  "  const m = deriveLeadingActiveRun(slots);",
  "  const c1 = evaluateC1(slots, m);",
  "  if (!c1) return { clauses: { C1: false }, m, failedClauses: [] };",
  "  const clauses = {",
  "    C1: c1,",
  "    C2: evaluateC2(slots, m, candidate.t),",
  "    C3: evaluateC3(slots, m),",
  "    C4: evaluateC4(slots, m, candidate.t),",
  "    C5: evaluateC5(candidate.g0, slots, m),",
  "    C6: evaluateC6(candidate.dom),",
  "  };",
  "  return { clauses, m, failedClauses: [] };",
  "}",
].join("\n");

/** PROHIBITED: one clause gated on another inside the literal itself. */
const SYNTHETIC_TERNARY_DOOR = [
  "function evaluateCandidateClauseValidity(candidate) {",
  "  const slots = candidate.slots;",
  "  const m = deriveLeadingActiveRun(slots);",
  "  const c1 = evaluateC1(slots, m);",
  "  const clauses = {",
  "    C1: c1,",
  "    C2: c1 ? evaluateC2(slots, m, candidate.t) : false,",
  "    C3: evaluateC3(slots, m),",
  "    C4: evaluateC4(slots, m, candidate.t),",
  "    C5: evaluateC5(candidate.g0, slots, m),",
  "    C6: evaluateC6(candidate.dom),",
  "  };",
  "  return { clauses, m, failedClauses: [] };",
  "}",
].join("\n");

/** PROHIBITED: the frozen reporting order broken in the literal. */
const SYNTHETIC_REORDERED_DOOR = [
  "function evaluateCandidateClauseValidity(candidate) {",
  "  const slots = candidate.slots;",
  "  const m = deriveLeadingActiveRun(slots);",
  "  const clauses = {",
  "    C1: evaluateC1(slots, m),",
  "    C3: evaluateC3(slots, m),",
  "    C2: evaluateC2(slots, m, candidate.t),",
  "    C4: evaluateC4(slots, m, candidate.t),",
  "    C5: evaluateC5(candidate.g0, slots, m),",
  "    C6: evaluateC6(candidate.dom),",
  "  };",
  "  return { clauses, m, failedClauses: [] };",
  "}",
].join("\n");

/** PROHIBITED: a helper invoked twice — the derivation or a clause done again. */
const SYNTHETIC_DOUBLE_INVOKED_DERIVATION = [
  "function deriveLeadingActiveRun(slots) { return 0; }",
  "function evaluateC5(g0, slots, m) { return true; }",
  "function evaluateCandidateClauseValidity(candidate) {",
  "  const m = deriveLeadingActiveRun(candidate.slots);",
  "  const again = deriveLeadingActiveRun(candidate.slots);",
  "  return { m, again };",
  "}",
].join("\n");

/** PROHIBITED: a declared helper that is never invoked — a clause not computed. */
const SYNTHETIC_UNINVOKED_HELPER = [
  "function evaluateC6(dom) { return true; }",
  "function evaluateCandidateClauseValidity(candidate) { return {}; }",
].join("\n");

/**
 * G-2's CENSUS controls — one compliant module and three prohibited ninth callables.
 *
 * The compliant fixture carries NESTED ARROW CALLBACKS in five helpers and in the
 * door, so accepting it at exactly eight names is what proves `.every((slot) => …)`
 * and its siblings are not miscounted as module helpers. It also mentions a callable
 * in a COMMENT and inside a STRING, so an accepted census proves neither is treated
 * as evidence of one.
 */
function syntheticCallableCensusModule(extraCallable: string): string {
  const base = [
    SYNTHETIC_AUTHORIZED_IMPORT,
    'const CLAUSE_ORDER = ["C1", "C2", "C3", "C4", "C5", "C6"];',
    "// const commentedEvaluator = (slots) => slots.length > 0;",
    'const CENSUS_NOTE = "const quotedEvaluator = (slots) => true;";',
    "function deriveLeadingActiveRun(slots) {",
    "  let leadingRunLength = 0;",
    "  let stillLeading = true;",
    "  for (const slot of slots) {",
    "    if (!(slot.delta > 0n)) stillLeading = false;",
    "    if (stillLeading) leadingRunLength += 1;",
    "  }",
    "  return leadingRunLength;",
    "}",
    "function evaluateC1(slots, m) {",
    "  const positive = slots.slice(0, m).every((slot) => slot.delta > 0n);",
    "  const atZeroTau = slots.some((slot) => slot.delta > 0n && slot.tau === 0n);",
    "  return positive && !atZeroTau;",
    "}",
    "function evaluateC2(slots, m, t) {",
    "  return slots.slice(0, m).every((slot) => slot.tau <= PSR1_V1_T_SCHED_MAX);",
    "}",
    "function evaluateC3(slots, m) {",
    "  return slots.slice(m).every((slot) => slot.tau === 0n && slot.delta === 0n);",
    "}",
    "function evaluateC4(slots, m, t) {",
    "  return slots.slice(0, m).filter((slot) => slot.tau <= t).length === 0;",
    "}",
    "function evaluateC5(g0, slots, m) {",
    "  const face = slots.slice(0, m).reduce((total, slot) => total + slot.delta, g0);",
    "  return g0 >= 0n && face <= PSR1_V1_V_MAX;",
    "}",
    "function evaluateC6(dom) {",
    "  return PSR1_V1_D_V1.some((member) => dom === member);",
    "}",
    "export function evaluateCandidateClauseValidity(candidate) {",
    "  const slots = candidate.slots;",
    "  const m = deriveLeadingActiveRun(slots);",
    "  const clauses = {",
    "    C1: evaluateC1(slots, m),",
    "    C2: evaluateC2(slots, m, candidate.t),",
    "    C3: evaluateC3(slots, m),",
    "    C4: evaluateC4(slots, m, candidate.t),",
    "    C5: evaluateC5(candidate.g0, slots, m),",
    "    C6: evaluateC6(candidate.dom),",
    "  };",
    "  const failedClauses = CLAUSE_ORDER.filter((clause) => !clauses[clause]);",
    "  return { clauses, m, failedClauses };",
    "}",
  ];
  return (extraCallable === "" ? base : [...base, extraCallable]).join("\n");
}

/** CONTROL A · COMPLIANT — the exact eight, with nested callbacks throughout. */
const SYNTHETIC_CALLABLE_CENSUS_COMPLIANT = syntheticCallableCensusModule("");

/** CONTROL B · PROHIBITED — a ninth callable as a traditional declaration. */
const SYNTHETIC_HIDDEN_CALLABLE_DECLARATION = syntheticCallableCensusModule(
  "function hiddenEvaluator(slots) { return slots.length > 0; }"
);

/** CONTROL C · PROHIBITED — a ninth callable as an ARROW binding. */
const SYNTHETIC_HIDDEN_CALLABLE_ARROW = syntheticCallableCensusModule(
  "const hiddenEvaluator = (slots) => slots.length > 0;"
);

/** CONTROL D · PROHIBITED — a ninth callable as a FUNCTION-EXPRESSION binding. */
const SYNTHETIC_HIDDEN_CALLABLE_EXPRESSION = syntheticCallableCensusModule(
  "const hiddenEvaluator = function (slots) { return slots.length > 0; };"
);

/** CONTROL E · PROHIBITED — a ninth callable as a GENERIC ARROW binding (CP3-RC-01). */
const SYNTHETIC_HIDDEN_CALLABLE_GENERIC_ARROW = syntheticCallableCensusModule(
  "const hiddenEvaluator = <T>(value: T): T => value;"
);

/** COMPLIANT: a clause helper that reads no other clause. */
const SYNTHETIC_CLAUSE_LOCAL_HELPER =
  "function evaluateC3(slots, m) { return slots.slice(m).every((s) => s.tau === 0n); }";

/** PROHIBITED: one clause consuming another clause's verdict. */
const SYNTHETIC_CLAUSE_CROSS_READ =
  "function evaluateC3(slots, m) { return verdicts.C1 && slots.length === m; }";

/** PROHIBITED: the normalization door imported into the validity layer. */
const SYNTHETIC_SCHEDULE_IMPORT = [
  'import { constructSuccessorSchedule } from "./schedule";',
  "function evaluateC5(g0, slots, m) { return constructSuccessorSchedule(g0, slots, 0n); }",
].join("\n");

/** PROHIBITED: a node builtin at layer B. */
const SYNTHETIC_FS_IMPORT = [
  'import * as fs from "fs";',
  SYNTHETIC_AUTHORIZED_IMPORT,
].join("\n");

/** PROHIBITED: a fourth imported symbol — the decorative K numeral. */
const SYNTHETIC_FOURTH_SYMBOL_IMPORT =
  'import { PSR1_LITE_V1_K, PSR1_V1_D_V1, PSR1_V1_T_SCHED_MAX, PSR1_V1_V_MAX } from "./constants";';

/** PROHIBITED: a package dependency at layer B. */
const SYNTHETIC_PACKAGE_IMPORT = [
  'import { expect } from "chai";',
  SYNTHETIC_AUTHORIZED_IMPORT,
].join("\n");

/** COMPLIANT: an identifier that merely CONTAINS a package name is not that import. */
const SYNTHETIC_PACKAGE_SUBSTRING_ONLY = [
  SYNTHETIC_AUTHORIZED_IMPORT,
  "function evaluateC2(slots, m, t) {",
  "  const chain = slots.slice(0, m).map((s) => s.tau);",
  "  return chain.every((tau) => tau <= PSR1_V1_T_SCHED_MAX);",
  "}",
].join("\n");

/** PROHIBITED: the conformance reference made a production dependency. */
const SYNTHETIC_REFERENCE_IMPORT = [
  'import { evaluateCandidateClauseValidity } from "../../tests/reference/psr1_v1/clause_validity";',
  "function evaluate(candidate) { return evaluateCandidateClauseValidity(candidate); }",
].join("\n");

/** COMPLIANT: the six helper signatures exactly as §7.4 fixes them. */
const SYNTHETIC_EXACT_PARAMETERS = [
  "function deriveLeadingActiveRun(slots) { return 0; }",
  "function evaluateC1(slots, m) { return true; }",
  "function evaluateC2(slots, m, t) { return true; }",
  "function evaluateC3(slots, m) { return true; }",
  "function evaluateC4(slots, m, t) { return true; }",
  "function evaluateC5(g0, slots, m) { return true; }",
  "function evaluateC6(dom) { return true; }",
].join("\n");

/** PROHIBITED: a helper that takes the whole candidate — a fusion risk. */
const SYNTHETIC_WHOLE_CANDIDATE_HELPER =
  "function evaluateC1(candidate: CandidateOpeningK2) { return true; }";

/** PROHIBITED: `evaluateC6` able to reach a slot. */
const SYNTHETIC_C6_EXTRA_PARAMETER =
  "function evaluateC6(dom, slots) { return true; }";

/** PROHIBITED: `m` re-derived inside a clause with a mutable scan. */
const SYNTHETIC_PER_CLAUSE_M_LOOP = [
  "function evaluateC5(g0, slots, m) {",
  "  let run = 0;",
  "  while (run < slots.length && slots[run].delta > 0n) run += 1;",
  "  return g0 >= 0n;",
  "}",
].join("\n");

/** PROHIBITED: `m` re-derived inside a clause with `findIndex`. */
const SYNTHETIC_PER_CLAUSE_M_FINDINDEX = [
  "function evaluateC5(g0, slots, m) {",
  "  const own = slots.findIndex((s) => !(s.delta > 0n));",
  "  return g0 >= 0n;",
  "}",
].join("\n");

/** COMPLIANT: a clause helper that consumes the derived `m` and derives nothing. */
const SYNTHETIC_CLAUSE_CONSUMES_M =
  "function evaluateC5(g0, slots, m) { const total = slots.slice(0, m).reduce((a, s) => a + s.delta, g0); return g0 >= 0n && total <= PSR1_V1_V_MAX; }";

/** PROHIBITED: `m` re-derived inside a clause with a `reduce` accumulator (CP3-RC-02). */
const SYNTHETIC_PER_CLAUSE_M_REDUCE = [
  "function evaluateC5(g0, slots, m) {",
  "  const own = slots.reduce(",
  "    (acc, slot) =>",
  "      acc.stopped || !(slot.delta > 0n)",
  "        ? { count: acc.count, stopped: true }",
  "        : { count: acc.count + 1, stopped: false },",
  "    { count: 0, stopped: false }",
  "  );",
  "  const face = slots.slice(0, own.count).reduce((total, slot) => total + slot.delta, g0);",
  "  return g0 >= 0n && face <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

/** PROHIBITED: `m` re-derived inside a clause with a `for` loop over a const holder. */
const SYNTHETIC_PER_CLAUSE_M_FOR_CONST = [
  "function evaluateC5(g0, slots, m) {",
  "  const own = { count: 0, stopped: false };",
  "  for (const slot of slots) {",
  "    if (!own.stopped && slot.delta > 0n) own.count += 1;",
  "    else own.stopped = true;",
  "  }",
  "  return g0 >= 0n && own.count >= 0;",
  "}",
].join("\n");

/** COMPLIANT: names that merely CONTAIN a forbidden word are not that word. */
const SYNTHETIC_SUBSTRING_ONLY_NAMES = [
  "export interface ClauseValidityResult { readonly m: number; }",
  "export function evaluateCandidateClauseValidity(candidate) { return null; }",
  "function evaluateC3(slots, m) { const suffixIsLiteralPadding = true; return suffixIsLiteralPadding; }",
].join("\n");

/** PROHIBITED: the aggregate commit-eligibility boolean, as a binding. */
const SYNTHETIC_AGGREGATE_BINDING =
  "function evaluate(candidate) { const isValid = true; return { isValid }; }";

/** PROHIBITED: the same signal as a property name. */
const SYNTHETIC_AGGREGATE_PROPERTY =
  "function evaluate(candidate) { return { clauses: {}, valid: true }; }";

/** PROHIBITED: the same signal as a string. */
const SYNTHETIC_AGGREGATE_STRING =
  'function evaluate(candidate) { return { status: "eligible" }; }';

/** COMPLIANT: the module-private reporting order — an ARRAY, not a string constant. */
const SYNTHETIC_CLAUSE_ORDER_ARRAY =
  'const CLAUSE_ORDER = ["C1", "C2", "C3", "C4", "C5", "C6"];';

/** PROHIBITED: a refusal identity minted at CP3. */
const SYNTHETIC_MINTED_REFUSAL =
  'const C5_TERMINAL_FACE_EXCEEDED = "C5_TERMINAL_FACE_EXCEEDED";';

/** PROHIBITED: CP2's refusal referenced from the validity layer. */
const SYNTHETIC_CP2_REFUSAL_REFERENCE =
  'function evaluateC5(g0, slots, m) { return { outcome: "N_T_STEP1_WRAP" }; }';

/** PROHIBITED: an atom gate pulled forward into the validity layer. */
const SYNTHETIC_ATOM_GATE =
  'function evaluateC6(dom) { return dom === 1n ? true : "DOM_NON_CANONICAL"; }';

/** COMPLIANT: C6 as membership — the arrow is not a relational operator. */
const SYNTHETIC_C6_MEMBERSHIP =
  "function evaluateC6(dom) { return PSR1_V1_D_V1.some((member) => dom === member); }";

/** PROHIBITED: C6 as a range test. */
const SYNTHETIC_C6_RANGE =
  "function evaluateC6(dom) { return dom >= 0n && dom <= 1n; }";

/** PROHIBITED: C6 as a width test. */
const SYNTHETIC_C6_WIDTH =
  "function evaluateC6(dom) { return dom < PSR1_V1_D_V1.length; }";

/** PROHIBITED: a runtime domain guard mapping API misuse onto clause semantics. */
const SYNTHETIC_DOMAIN_GUARD = [
  "function evaluateCandidateClauseValidity(candidate) {",
  '  if (typeof candidate.g0 !== "bigint") throw new Error("bad g0");',
  "  return {};",
  "}",
].join("\n");

/** PROHIBITED: an arrayness guard. */
const SYNTHETIC_ARRAYNESS_GUARD =
  "function evaluateC1(slots, m) { return Array.isArray(slots); }";

/** COMPLIANT: a total door with no domain guard at all. */
const SYNTHETIC_NO_DOMAIN_GUARD =
  "function evaluateCandidateClauseValidity(candidate) { return { clauses: {}, m: 0, failedClauses: [] }; }";

/** PROHIBITED: the result accumulated by mutation. */
const SYNTHETIC_PUSH_MUTATION = [
  "function evaluateCandidateClauseValidity(candidate) {",
  "  const failedClauses = [];",
  "  for (const clause of CLAUSE_ORDER) failedClauses.push(clause);",
  "  return { failedClauses };",
  "}",
].join("\n");

/** PROHIBITED: a module-level cache — impurity across calls. */
const SYNTHETIC_MODULE_LEVEL_CACHE = [
  "let lastResult = null;",
  "function evaluateCandidateClauseValidity(candidate) { return lastResult; }",
].join("\n");

/** PROHIBITED: a caller slot rewritten to make a clause pass. */
const SYNTHETIC_SLOT_ASSIGNMENT =
  "function evaluateC3(slots, m) { slots[1] = { tau: 0n, delta: 0n }; return true; }";

/** COMPLIANT: local computation and a local counter — no caller data is written. */
const SYNTHETIC_LOCAL_COMPUTATION_ONLY = [
  "function deriveLeadingActiveRun(slots) {",
  "  let leadingRunLength = 0;",
  "  let stillLeading = true;",
  "  for (const slot of slots) {",
  "    if (!(slot.delta > 0n)) stillLeading = false;",
  "    if (stillLeading) leadingRunLength += 1;",
  "  }",
  "  return leadingRunLength;",
  "}",
].join("\n");

/** PROHIBITED: a write into a CALLER FIELD (CP3-RC-03). */
const SYNTHETIC_CALLER_FIELD_MUTATION =
  "function evaluateCandidateClauseValidity(candidate) { candidate.g0 = 0n; return null; }";

/** PROHIBITED: a write into a NESTED SLOT FIELD (CP3-RC-03). */
const SYNTHETIC_SLOT_FIELD_MUTATION =
  "function evaluateC3(slots, m) { slots[1].tau = 0n; return true; }";

/** PROHIBITED: an IDEMPOTENT write — invisible to any before/after value snapshot. */
const SYNTHETIC_IDEMPOTENT_MUTATION = [
  "function evaluateCandidateClauseValidity(candidate) {",
  "  candidate.g0 = candidate.g0;",
  "  candidate.slots[0].tau = candidate.slots[0].tau;",
  "  return null;",
  "}",
].join("\n");

/** PROHIBITED: a caller mutation carrying NO assignment operator at all. */
const SYNTHETIC_OBJECT_ASSIGN_MUTATION =
  "function evaluateCandidateClauseValidity(candidate) { Object.assign(candidate, { g0: candidate.g0 }); return null; }";

/** COMPLIANT: the derivation's numeral surface — one counter step, no width literal. */
const SYNTHETIC_COMPLIANT_NUMERAL_SURFACE = [
  "function deriveLeadingActiveRun(slots) {",
  "  let leadingRunLength = 0;",
  "  let stillLeading = true;",
  "  for (const slot of slots) {",
  "    if (!(slot.delta > 0n)) stillLeading = false;",
  "    if (stillLeading) leadingRunLength += 1;",
  "  }",
  "  return leadingRunLength;",
  "}",
].join("\n");

/** PROHIBITED: the frozen slot width SYNTHESIZED as `1 + 1` (CP3-RC-05). */
const SYNTHETIC_SYNTHESIZED_SLOT_WIDTH = [
  "function deriveLeadingActiveRun(slots) {",
  "  let leadingRunLength = 0;",
  "  let stillLeading = true;",
  "  for (let index = 0; index < 1 + 1; index += 1) {",
  "    const slot = slots[index];",
  "    if (!(slot.delta > 0n)) stillLeading = false;",
  "    if (stillLeading) leadingRunLength += 1;",
  "  }",
  "  return leadingRunLength;",
  "}",
].join("\n");

/** PROHIBITED: normalization introduced at the validity layer. */
const SYNTHETIC_SORT_NORMALIZATION =
  "function evaluateC2(slots, m) { const ordered = slots.slice(0, m).sort(); return ordered.length === m; }";

/** COMPLIANT: a validity layer that walks the chain and never orders it. */
const SYNTHETIC_WALK_NOT_SORT =
  "function evaluateC2(slots, m, t) { const active = slots.slice(0, m); return active.every((s) => s.tau > t); }";

// ── G-16's five liveness controls — the ONE canonical V_exec -> V_use model ────
//
// Controls 3, 4 and 5 are the ones that PIN the model: 3 proves interpolation code IS
// reached, while 4 and 5 prove template prose and comments are NOT. A guard that
// passes 1 and 2 but not 3 is counting too little; one that fails 4 or 5 is counting
// too much.

/** CONTROL 1 · COMPLIANT — one authorized import + one read in the owning helper. */
const G16_CONTROL_1_COMPLIANT = [
  SYNTHETIC_AUTHORIZED_IMPORT,
  "function evaluateC5(g0, slots, m) {",
  "  return g0 >= 0n && g0 <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

/** CONTROL 2 · PROHIBITED — the same import, TWO executable reads. */
const G16_CONTROL_2_DUPLICATE_READ = [
  SYNTHETIC_AUTHORIZED_IMPORT,
  "function evaluateC5(g0, slots, m) {",
  "  const cap = PSR1_V1_V_MAX;",
  "  return g0 >= 0n && cap <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

/** CONTROL 3 · PROHIBITED — a second read inside a TEMPLATE INTERPOLATION. */
const G16_CONTROL_3_TEMPLATE_INTERPOLATION = [
  SYNTHETIC_AUTHORIZED_IMPORT,
  "function evaluateC5(g0, slots, m) {",
  "  const note = `cap ${PSR1_V1_V_MAX}`;",
  "  return g0 >= 0n && g0 <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

/** CONTROL 4 · COMPLIANT — the identifier appears only as TEMPLATE STATIC TEXT. */
const G16_CONTROL_4_TEMPLATE_STATIC_TEXT = [
  SYNTHETIC_AUTHORIZED_IMPORT,
  "function evaluateC5(g0, slots, m) {",
  "  const note = `V_MAX is PSR1_V1_V_MAX`;",
  "  return g0 >= 0n && g0 <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

/** CONTROL 5 · COMPLIANT — the identifier appears only in a comment and a string. */
const G16_CONTROL_5_COMMENT_AND_STRING = [
  SYNTHETIC_AUTHORIZED_IMPORT,
  "// PSR1_V1_V_MAX is C5's numeral",
  "function evaluateC5(g0, slots, m) {",
  '  const note = "PSR1_V1_V_MAX";',
  "  return g0 >= 0n && g0 <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

// ── G-17's six liveness controls — removal, neutralization and folding ────────

function syntheticC3(body: string): string {
  return [`function evaluateC3(slots, m) ${body}`].join("\n");
}

/** COMPLIANT: both C3 conjuncts computed separately and combined. */
const G17_C3_COMPLIANT = syntheticC3(
  [
    "{",
    "  const suffix = slots.slice(m);",
    "  const suffixIsLiteralPadding = suffix.every((s) => s.tau === 0n && s.delta === 0n);",
    "  const suffixHasNoActiveSlot = suffix.every((s) => !(s.delta > 0n));",
    "  return suffixIsLiteralPadding && suffixHasNoActiveSlot;",
    "}",
  ].join("\n")
);

/** PROHIBITED 2: `R-C3-b` REMOVED — the frozen conjunct simply deleted. */
const G17_C3B_REMOVED = syntheticC3(
  [
    "{",
    "  const suffix = slots.slice(m);",
    "  const suffixIsLiteralPadding = suffix.every((s) => s.tau === 0n && s.delta === 0n);",
    "  return suffixIsLiteralPadding;",
    "}",
  ].join("\n")
);

/** PROHIBITED 4: `R-C3-b` present in source but NEUTRALIZED to a constant. */
const G17_C3B_CONSTANT_TRUE = syntheticC3(
  [
    "{",
    "  const suffix = slots.slice(m);",
    "  const suffixIsLiteralPadding = suffix.every((s) => s.tau === 0n && s.delta === 0n);",
    "  const suffixHasNoActiveSlot = true;",
    "  return suffixIsLiteralPadding && suffixHasNoActiveSlot;",
    "}",
  ].join("\n")
);

/** PROHIBITED 6: `R-C3-b` computed and then FORCED TRUE by `|| true` (CP3-RC-06). */
const G17_C3B_DISJUNCTIVE_TRUE = syntheticC3(
  [
    "{",
    "  const suffix = slots.slice(m);",
    "  const suffixIsLiteralPadding = suffix.every((s) => s.tau === 0n && s.delta === 0n);",
    "  const suffixHasNoActiveSlot = !suffix.some((s) => s.delta > 0n) || true;",
    "  return suffixIsLiteralPadding && suffixHasNoActiveSlot;",
    "}",
  ].join("\n")
);

/** PROHIBITED 5: `R-C3-b` FOLDED into `R-C3-a`'s own expression. */
const G17_C3B_FOLDED = syntheticC3(
  [
    "{",
    "  const suffix = slots.slice(m);",
    "  const suffixIsLiteralPadding = suffix.every((s) => s.tau === 0n && s.delta === 0n && !(s.delta > 0n));",
    "  return suffixIsLiteralPadding;",
    "}",
  ].join("\n")
);

/** COMPLIANT: C1's two conjuncts computed separately. */
const G17_C1_COMPLIANT = [
  "function evaluateC1(slots, m) {",
  "  const activePrefixIsPositive = slots.slice(0, m).every((s) => s.delta > 0n);",
  "  const hasPositiveDeltaAtZeroTau = slots.some((s) => s.delta > 0n && s.tau === 0n);",
  "  return activePrefixIsPositive && !hasPositiveDeltaAtZeroTau;",
  "}",
].join("\n");

/** PROHIBITED 1: `R-C1-a` REMOVED as unreachable. */
const G17_C1A_REMOVED = [
  "function evaluateC1(slots, m) {",
  "  const hasPositiveDeltaAtZeroTau = slots.some((s) => s.delta > 0n && s.tau === 0n);",
  "  return !hasPositiveDeltaAtZeroTau;",
  "}",
].join("\n");

/** COMPLIANT: C5's two conjuncts computed separately. */
const G17_C5_COMPLIANT = [
  "function evaluateC5(g0, slots, m) {",
  "  const baseIsNonNegative = g0 >= 0n;",
  "  const terminalFace = slots.slice(0, m).reduce((total, s) => total + s.delta, g0);",
  "  return baseIsNonNegative && terminalFace <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

/** PROHIBITED 3: `R-C5-a` REMOVED as unreachable on the admitted domain. */
const G17_C5A_REMOVED = [
  "function evaluateC5(g0, slots, m) {",
  "  const terminalFace = slots.slice(0, m).reduce((total, s) => total + s.delta, g0);",
  "  return terminalFace <= PSR1_V1_V_MAX;",
  "}",
].join("\n");

// ── The 20-row pinned corpus — HAND-DERIVED, never computed ───────────────────
//
// Each row is `g0 · [(τ₁,δ₁), (τ₂,δ₂)] · t · dom` and carries a hand-derived
// six-character verdict literal in the frozen order C1..C6, the expected `m` and the
// expected `failedClauses`. Every row is asserted three ways: O-1 pinned, O-2
// differential against the B03 reference, O-3 against this suite's own re-expression.

type Pair = readonly [bigint, bigint];

interface CorpusRow {
  readonly id: string;
  readonly what: string;
  readonly candidate: CandidateOpeningK2;
  readonly verdict: string;
  readonly m: number;
  readonly failedClauses: readonly ClauseId[];
}

function candidate(
  g0: bigint,
  first: Pair,
  second: Pair,
  t: bigint,
  dom: bigint
): CandidateOpeningK2 {
  return {
    g0,
    slots: [
      { tau: first[0], delta: first[1] },
      { tau: second[0], delta: second[1] },
    ],
    t,
    dom,
  };
}

/**
 * W-20's subject is PRODUCED BY CP2 and by nothing else (§5.4, CR-5).
 *
 * `constructSuccessorSchedule` supplies `g0Prime` and both slots; it supplies NO
 * expected verdict, NO expected `m` and NO expected `failedClauses`. The row's pinned
 * expectation below is hand-derived exactly as the other nineteen are.
 */
const W20_PRODUCED = constructSuccessorSchedule(
  ORACLE_V_MAX,
  [{ tau: 2000n, delta: 5n }],
  T
);

const W20_SUBJECT: CandidateOpeningK2 =
  W20_PRODUCED.outcome === "SUCCESS_CANONICAL_K2"
    ? { g0: W20_PRODUCED.g0Prime, slots: W20_PRODUCED.slots, t: T, dom: 1n }
    : candidate(0n, [0n, 0n], [0n, 0n], T, 0n);

const CORPUS: readonly CorpusRow[] = [
  {
    id: "W-1",
    what: "canonical one-knot; C2 and C4 are PREFIX-ONLY, the padded τ=0 breaks neither",
    candidate: candidate(10n, [2000n, 5n], [0n, 0n], T, 1n),
    verdict: "TTTTTT",
    m: 1,
    failedClauses: [],
  },
  {
    id: "W-2",
    what: "canonical two-knot at capacity; strict ascent satisfied; empty suffix",
    candidate: candidate(10n, [2000n, 5n], [3000n, 7n], T, 1n),
    verdict: "TTTTTT",
    m: 2,
    failedClauses: [],
  },
  {
    id: "W-3",
    what: "all-padding; C2 and C4 VACUOUS at m = 0",
    candidate: candidate(10n, [0n, 0n], [0n, 0n], T, 1n),
    verdict: "TTTTTT",
    m: 0,
    failedClauses: [],
  },
  {
    id: "W-4",
    what: "g₀ = 0 at C5's NON-STRICT lower conjunct; v = 0",
    candidate: candidate(0n, [0n, 0n], [0n, 0n], T, 1n),
    verdict: "TTTTTT",
    m: 0,
    failedClauses: [],
  },
  {
    id: "W-5",
    what: "C2 ALONE: descending active prefix",
    candidate: candidate(10n, [3000n, 7n], [2000n, 4n], T, 1n),
    verdict: "TFTTTT",
    m: 2,
    failedClauses: ["C2"],
  },
  {
    id: "W-6",
    what: "C2 ALONE: ascent is STRICT, τ₁ = τ₂ fails",
    candidate: candidate(10n, [2000n, 5n], [2000n, 7n], T, 1n),
    verdict: "TFTTTT",
    m: 2,
    failedClauses: ["C2"],
  },
  {
    id: "W-7",
    what: "C2's upper bound is INCLUSIVE",
    candidate: candidate(0n, [ORACLE_T_SCHED_MAX, 1n], [0n, 0n], T, 1n),
    verdict: "TTTTTT",
    m: 1,
    failedClauses: [],
  },
  {
    id: "W-8",
    what: "C2's lower bound is STRICT; at τ₁ = t, C2 and C4 CO-FAIL and are reported separately",
    candidate: candidate(10n, [1000n, 5n], [0n, 0n], T, 1n),
    verdict: "TFTFTT",
    m: 1,
    failedClauses: ["C2", "C4"],
  },
  {
    id: "W-9",
    what: "the RV-02 §6 authority row: (0, δ>0) ACTIVE",
    candidate: candidate(10n, [0n, 5n], [0n, 0n], 10n, 1n),
    verdict: "FFTFTT",
    m: 1,
    failedClauses: ["C1", "C2", "C4"],
  },
  {
    id: "W-10",
    what: "the same NEM §13 disjunct in the SUFFIX, where C3 co-fails instead",
    candidate: candidate(10n, [0n, 0n], [0n, 5n], 1n, 1n),
    verdict: "FTFTTT",
    m: 0,
    failedClauses: ["C1", "C3"],
  },
  {
    id: "W-11",
    what: "C3 ALONE: a suffix slot with δ = 0 but τ ≠ 0 is still not (0,0)",
    candidate: candidate(10n, [2000n, 5n], [7n, 0n], T, 1n),
    verdict: "TTFTTT",
    m: 1,
    failedClauses: ["C3"],
  },
  {
    id: "W-12",
    what: "C3 ALONE: active-in-suffix; and m = 0, NOT 1",
    candidate: candidate(10n, [0n, 0n], [2000n, 5n], T, 1n),
    verdict: "TTFTTT",
    m: 0,
    failedClauses: ["C3"],
  },
  {
    id: "W-13",
    what: "C5 ALONE: the terminal face crosses V_MAX although STEP 1 would pass",
    candidate: candidate(ORACLE_V_MAX, [2000n, 5n], [0n, 0n], T, 1n),
    verdict: "TTTTFT",
    m: 1,
    failedClauses: ["C5"],
  },
  {
    id: "W-14",
    what: "C5's bound is INCLUSIVE: v = V_MAX exactly PASSES",
    candidate: candidate(ORACLE_V_MAX - 5n, [2000n, 5n], [0n, 0n], T, 1n),
    verdict: "TTTTTT",
    m: 1,
    failedClauses: [],
  },
  {
    id: "W-15",
    what: "C5's index set is j ≤ m: summing to j ≤ K would wrongly fail C5 here",
    candidate: candidate(ORACLE_V_MAX, [0n, 0n], [2000n, 5n], T, 1n),
    verdict: "TTFTTT",
    m: 0,
    failedClauses: ["C3"],
  },
  {
    id: "W-16",
    what: "C6 ALONE: the nearest non-member above",
    candidate: candidate(10n, [2000n, 5n], [0n, 0n], T, 2n),
    verdict: "TTTTTF",
    m: 1,
    failedClauses: ["C6"],
  },
  {
    id: "W-17",
    what: "C6 ALONE: C6(0) is FALSE unconditionally; 0 ∉ D_V1",
    candidate: candidate(10n, [2000n, 5n], [0n, 0n], T, 0n),
    verdict: "TTTTTF",
    m: 1,
    failedClauses: ["C6"],
  },
  {
    id: "W-18",
    what: "C6 ALONE: exact membership, not a width or range test",
    candidate: candidate(10n, [2000n, 5n], [0n, 0n], T, 2n ** 64n),
    verdict: "TTTTTF",
    m: 1,
    failedClauses: ["C6"],
  },
  {
    id: "W-19",
    what: "C2 ALONE: one past the inclusive upper bound",
    candidate: candidate(0n, [ORACLE_T_SCHED_MAX + 1n, 1n], [0n, 0n], T, 1n),
    verdict: "TFTTTT",
    m: 1,
    failedClauses: ["C2"],
  },
  {
    id: "W-20",
    what: "the CP2-PRODUCED subject: constructSuccessorSchedule supplies g0Prime and the slots",
    candidate: W20_SUBJECT,
    verdict: "TTTTFT",
    m: 1,
    failedClauses: ["C5"],
  },
];

function row(id: string): CorpusRow {
  const found = CORPUS.find((r) => r.id === id);
  if (found === undefined) throw new Error(`unknown corpus row ${id}`);
  return found;
}

/** The six verdicts as the frozen six-character literal. */
function verdictString(clauses: ClauseVerdicts): string {
  return ORACLE_CLAUSE_ORDER.map((id) => (clauses[id] ? "T" : "F")).join("");
}

// ── The bounded exhaustive grid ───────────────────────────────────────────────

const GRID_TAUS: readonly bigint[] = [0n, 1n, 2n, 3n];
const GRID_DELTAS: readonly bigint[] = [0n, 1n, 2n];
const GRID_TS: readonly bigint[] = [0n, 1n, 2n];
const GRID_G0S: readonly bigint[] = [0n, 1n];
const GRID_DOMS: readonly bigint[] = [0n, 1n, 2n];

function gridPoints(): CandidateOpeningK2[] {
  const points: CandidateOpeningK2[] = [];
  for (const tau1 of GRID_TAUS)
    for (const delta1 of GRID_DELTAS)
      for (const tau2 of GRID_TAUS)
        for (const delta2 of GRID_DELTAS)
          for (const t of GRID_TS)
            for (const g0 of GRID_G0S)
              for (const dom of GRID_DOMS)
                points.push(
                  candidate(g0, [tau1, delta1], [tau2, delta2], t, dom)
                );
  return points;
}

const GRID = gridPoints();

// ── O-3 · the per-rule re-expressions ─────────────────────────────────────────
//
// Each rule is restated in a shape different from BOTH the production body and the
// reference body: `findIndex` where production carries a flag, SLICES and `filter`
// where production uses `every` and `some`, an explicit pairwise chain where
// production threads a `reduce`, a literal padding TUPLE where production compares
// fields, and `includes` where production walks the set with `some`.
//
// THIS IS NOT A FOURTH EVALUATOR: nothing here returns a `ClauseValidityResult`, and
// no expected value in this suite is obtained from `lib/psr1/**`.

/** `m`, re-expressed with `findIndex`: the first non-positive δ; -1 ⇒ the length. */
function oracleM(slots: readonly CandidateKnotSlot[]): number {
  const firstNonPositive = slots.findIndex((slot) => !(slot.delta > 0n));
  return firstNonPositive === -1 ? slots.length : firstNonPositive;
}

/** C1, re-expressed with a prefix SLICE and a whole-array FILTER. */
function oracleC1(slots: readonly CandidateKnotSlot[], m: number): boolean {
  const prefix = slots.slice(0, m);
  const positive = prefix.filter((slot) => slot.delta > 0n);
  const activeAtZeroTau = slots.filter(
    (slot) => slot.tau === 0n && slot.delta > 0n
  );
  return positive.length === prefix.length && activeAtZeroTau.length === 0;
}

/** C2, re-expressed as PAIRWISE comparison across the active slice, seeded with t. */
function oracleC2(
  slots: readonly CandidateKnotSlot[],
  m: number,
  t: bigint
): boolean {
  const active = slots.slice(0, m);
  const chain = [t, ...active.map((slot) => slot.tau)];
  let ascending = true;
  for (let i = 1; i < chain.length; i += 1)
    if (!(chain[i] > chain[i - 1])) ascending = false;
  const beyondBound = active.filter((slot) => slot.tau > ORACLE_T_SCHED_MAX);
  return ascending && beyondBound.length === 0;
}

/** C3, re-expressed against a literal padding TUPLE, element by element. */
function oracleC3(slots: readonly CandidateKnotSlot[], m: number): boolean {
  const padding: Pair = [0n, 0n];
  return slots
    .slice(m)
    .every((slot) => slot.tau === padding[0] && slot.delta === padding[1]);
}

/** C4, re-expressed by FILTERING the active slice and requiring length 0. */
function oracleC4(
  slots: readonly CandidateKnotSlot[],
  m: number,
  t: bigint
): boolean {
  return slots.slice(0, m).filter((slot) => slot.tau <= t).length === 0;
}

/** C5, re-expressed by summing the active slice FIRST, then comparing. */
function oracleC5(
  g0: bigint,
  slots: readonly CandidateKnotSlot[],
  m: number
): boolean {
  const activeTotal = slots
    .slice(0, m)
    .reduce((sum, slot) => sum + slot.delta, 0n);
  return g0 >= 0n && g0 + activeTotal <= ORACLE_V_MAX;
}

/** C6, re-expressed as `includes` — membership, never equality against a member. */
function oracleC6(dom: bigint): boolean {
  return ORACLE_D_V1.includes(dom);
}

/** O-3's six per-rule verdicts, in the frozen order. Six booleans, never a result. */
function oracleVerdicts(subject: CandidateOpeningK2): readonly boolean[] {
  const m = oracleM(subject.slots);
  return [
    oracleC1(subject.slots, m),
    oracleC2(subject.slots, m, subject.t),
    oracleC3(subject.slots, m),
    oracleC4(subject.slots, m, subject.t),
    oracleC5(subject.g0, subject.slots, m),
    oracleC6(subject.dom),
  ];
}

function oracleVerdictString(subject: CandidateOpeningK2): string {
  return oracleVerdicts(subject)
    .map((held) => (held ? "T" : "F"))
    .join("");
}

function oracleFailedClauses(subject: CandidateOpeningK2): ClauseId[] {
  const verdicts = oracleVerdicts(subject);
  return ORACLE_CLAUSE_ORDER.filter((_id, index) => !verdicts[index]);
}

/** A deep snapshot of a subject, for the no-mutation assertions. */
function snapshot(subject: CandidateOpeningK2): string {
  return [
    subject.g0,
    subject.slots[0].tau,
    subject.slots[0].delta,
    subject.slots[1].tau,
    subject.slots[1].delta,
    subject.t,
    subject.dom,
  ].join("|");
}

interface WriteTrappedSubject {
  readonly writes: string[];
  readonly candidate: CandidateOpeningK2;
}

/**
 * A candidate that RECORDS every write made to it (G-13, CP3-RC-03).
 *
 * Every own field — on the subject, on the slot tuple, and on each slot — is replaced
 * by an accessor pair whose setter appends to `writes`. A snapshot comparison can only
 * see a write that CHANGES a value; this sees the write itself, so an idempotent
 * `candidate.g0 = candidate.g0` and an `Object.assign` of identical fields are both
 * recorded. Reads are untouched, so the door computes exactly what it otherwise would.
 */
function writeTrappedCandidate(
  subject: CandidateOpeningK2
): WriteTrappedSubject {
  const writes: string[] = [];
  const trap = (target: object, path: string): void => {
    const holder = target as Record<string, unknown>;
    for (const key of Object.keys(holder)) {
      let held = holder[key];
      Object.defineProperty(holder, key, {
        configurable: true,
        enumerable: true,
        get: () => held,
        set: (value: unknown) => {
          writes.push(`${path}.${key}`);
          held = value;
        },
      });
    }
  };

  const slots = subject.slots.map((slot) => ({
    tau: slot.tau,
    delta: slot.delta,
  }));
  slots.forEach((slot, index) => trap(slot, `slots[${index}]`));
  const slotTuple = [slots[0], slots[1]];
  trap(slotTuple, "slots");
  const candidate = {
    g0: subject.g0,
    slots: slotTuple,
    t: subject.t,
    dom: subject.dom,
  };
  trap(candidate, "candidate");
  return { writes, candidate: candidate as unknown as CandidateOpeningK2 };
}

/** An evaluator's failed-clause list over one subject — G-14's bounded input. */
type FailedClausesOf = (subject: CandidateOpeningK2) => readonly ClauseId[];

/**
 * ALONE-FAIL COUNTS over the §13.1 grid, for ANY evaluator (G-14, CP3-RC-04).
 *
 * Factored out of the production assertion so the same bounded predicate can be
 * applied to in-memory synthetic controls in both directions.
 */
function aloneFailCountsOverGrid(
  failedClausesOf: FailedClausesOf
): Map<ClauseId, number> {
  const counts = new Map<ClauseId, number>(
    ORACLE_CLAUSE_ORDER.map((id) => [id, 0])
  );
  for (const point of GRID) {
    const failed = failedClausesOf(point);
    if (failed.length === 1)
      counts.set(failed[0], (counts.get(failed[0]) ?? 0) + 1);
  }
  return counts;
}

/** The frozen property: neither C1 nor C4 has an alone-fail witness. */
function nonSeparabilityHolds(counts: Map<ClauseId, number>): boolean {
  return counts.get("C1") === 0 && counts.get("C4") === 0;
}

/**
 * A SYNTHETIC "repaired into separability" evaluator — a LIVENESS CONTROL ONLY.
 *
 * It takes the suite's own O-3 verdicts and, wherever `clause` fails, suppresses every
 * co-failure so that clause stands alone. IT INVENTS NO FROZEN WITNESS and is never
 * compared against a corpus expectation: it exists solely to prove that the bounded
 * non-separability predicate fires in the prohibited direction.
 */
function separabilityRepairedFailedClauses(clause: ClauseId): FailedClausesOf {
  return (subject) => {
    const failed = oracleFailedClauses(subject);
    return failed.includes(clause) ? [clause] : failed;
  };
}

// ── Counters, asserted in the accounting section ──────────────────────────────

let corpusRowsPinned = 0;
let corpusRowsDifferentiated = 0;
let corpusRowsReExpressed = 0;
let gridPointsCompared = 0;
const adversarialCasesExercised = new Set<string>();
const structuralGatesExercised = new Set<string>();

function accountFor(...caseIds: string[]): void {
  for (const id of caseIds) adversarialCasesExercised.add(id);
}

function accountForGate(...gateIds: string[]): void {
  for (const id of gateIds) structuralGatesExercised.add(id);
}

const V_EXEC = executableCodeView(VALIDITY_SOURCE);
const V_USE = executableUseView(VALIDITY_SOURCE);

const PRIVATE_HELPERS: readonly string[] = [
  "deriveLeadingActiveRun",
  "evaluateC1",
  "evaluateC2",
  "evaluateC3",
  "evaluateC4",
  "evaluateC5",
  "evaluateC6",
];

const CLAUSE_HELPERS: readonly string[] = [
  "evaluateC1",
  "evaluateC2",
  "evaluateC3",
  "evaluateC4",
  "evaluateC5",
  "evaluateC6",
];

const DOOR_NAME = "evaluateCandidateClauseValidity";

const EXPECTED_HELPER_PARAMETERS: ReadonlyArray<{
  readonly helper: string;
  readonly params: readonly string[];
}> = [
  { helper: "deriveLeadingActiveRun", params: ["slots"] },
  { helper: "evaluateC1", params: ["slots", "m"] },
  { helper: "evaluateC2", params: ["slots", "m", "t"] },
  { helper: "evaluateC3", params: ["slots", "m"] },
  { helper: "evaluateC4", params: ["slots", "m", "t"] },
  { helper: "evaluateC5", params: ["g0", "slots", "m"] },
  { helper: "evaluateC6", params: ["dom"] },
];

describe("PSR-1 Lite V1 — B04-CP3 production validity (lib/psr1/validity.ts)", function () {
  this.timeout(120000);

  // ── The numerals this suite writes out, checked against ./constants ─────────

  describe("authority numerals", () => {
    it("agrees with ./constants on V_MAX, T_SCHED_MAX, D_V1 and K", () => {
      expect(PSR1_V1_V_MAX).to.equal(ORACLE_V_MAX);
      expect(PSR1_V1_T_SCHED_MAX).to.equal(ORACLE_T_SCHED_MAX);
      expect([...PSR1_V1_D_V1]).to.deep.equal([...ORACLE_D_V1]);
      expect(PSR1_LITE_V1_K).to.equal(ORACLE_K);
    });

    it("CP3-PARAM-1 · K equals the candidate slot tuple's arity, asserted HERE", () => {
      // §5.3: the frozen slot width is carried by the TUPLE TYPE and by nothing
      // else, and `validity.ts` imports no K numeral. The K <-> arity agreement is
      // asserted where it belongs — in the SUITE, not in a production module that
      // never compares anything against K.
      const subject = row("W-1").candidate;
      expect(BigInt(subject.slots.length)).to.equal(PSR1_LITE_V1_K);
      expect(BigInt(subject.slots.length)).to.equal(ORACLE_K);
      const arity: Equals<CandidateOpeningK2["slots"]["length"], 2> = true;
      expect(arity).to.equal(true);
      accountForGate("G-16");
    });

    it("D_V1 is FROZEN at runtime, so C6's authority set is not a caller's to edit", () => {
      expect(Object.isFrozen(PSR1_V1_D_V1)).to.equal(true);
    });
  });

  // ── W-20's producer, before the row is used as a subject ────────────────────

  describe("the CP2 subject producer (CR-5, §5.4)", () => {
    it("constructSuccessorSchedule produced W-20's subject, and supplied no verdict", () => {
      expect(W20_PRODUCED.outcome).to.equal("SUCCESS_CANONICAL_K2");
      expect(snapshot(W20_SUBJECT)).to.equal(
        [ORACLE_V_MAX, 2000n, 5n, 0n, 0n, T, 1n].join("|")
      );
      // The producer is not consulted for the expectation: W-20's pinned verdict is
      // hand-derived exactly as the other nineteen rows are.
      expect(row("W-20").verdict).to.equal("TTTTFT");
      expect(row("W-20").failedClauses).to.deep.equal(["C5"]);
    });
  });

  // ── O-1 / O-2 / O-3 over the 20 pinned rows ─────────────────────────────────

  describe("the pinned corpus, asserted three ways", () => {
    for (const corpusRow of CORPUS) {
      it(`O-1 pinned literal · ${corpusRow.id} — ${corpusRow.what}`, () => {
        const result = evaluateCandidateClauseValidity(corpusRow.candidate);
        expect(verdictString(result.clauses)).to.equal(corpusRow.verdict);
        expect(result.m).to.equal(corpusRow.m);
        expect(result.failedClauses).to.deep.equal(corpusRow.failedClauses);
        // Every clause is independently readable, and the satisfied ones are TRUE.
        for (const clause of ORACLE_CLAUSE_ORDER)
          expect(result.clauses[clause]).to.equal(
            !corpusRow.failedClauses.includes(clause)
          );
        corpusRowsPinned += 1;
      });
    }

    for (const corpusRow of CORPUS) {
      it(`O-2 differential vs the B03 reference · ${corpusRow.id}`, () => {
        const produced = evaluateCandidateClauseValidity(corpusRow.candidate);
        const referred = referenceEvaluateCandidateClauseValidity(
          corpusRow.candidate
        );
        expect(verdictString(produced.clauses)).to.equal(
          verdictString(referred.clauses)
        );
        expect(produced.m).to.equal(referred.m);
        expect(produced.failedClauses).to.deep.equal(referred.failedClauses);
        corpusRowsDifferentiated += 1;
      });
    }

    for (const corpusRow of CORPUS) {
      it(`O-3 suite re-expression · ${corpusRow.id}`, () => {
        const produced = evaluateCandidateClauseValidity(corpusRow.candidate);
        expect(oracleVerdictString(corpusRow.candidate)).to.equal(
          corpusRow.verdict
        );
        expect(oracleM(corpusRow.candidate.slots)).to.equal(corpusRow.m);
        expect(oracleFailedClauses(corpusRow.candidate)).to.deep.equal(
          corpusRow.failedClauses
        );
        expect(oracleVerdictString(corpusRow.candidate)).to.equal(
          verdictString(produced.clauses)
        );
        corpusRowsReExpressed += 1;
      });
    }
  });

  // ── The bounded exhaustive grid ─────────────────────────────────────────────

  describe("the bounded exhaustive grid", () => {
    it("has exactly the product of its axis lengths, and is NON-VACUOUS", () => {
      expect(
        GRID_TAUS.length *
          GRID_DELTAS.length *
          GRID_TAUS.length *
          GRID_DELTAS.length *
          GRID_TS.length *
          GRID_G0S.length *
          GRID_DOMS.length
      ).to.equal(2592);
      expect(GRID.length).to.equal(2592);
      const allSixTrue = GRID.filter(
        (point) =>
          verdictString(evaluateCandidateClauseValidity(point).clauses) ===
          "TTTTTT"
      );
      expect(allSixTrue.length).to.be.greaterThan(0);
    });

    it("production ≡ reference ≡ suite oracle at every one of the 2592 points", () => {
      const mismatches: string[] = [];
      for (const point of GRID) {
        const produced = evaluateCandidateClauseValidity(point);
        const referred = referenceEvaluateCandidateClauseValidity(point);
        const producedVerdict = verdictString(produced.clauses);
        const referredVerdict = verdictString(referred.clauses);
        const oracleVerdict = oracleVerdictString(point);
        if (
          producedVerdict !== referredVerdict ||
          producedVerdict !== oracleVerdict ||
          produced.m !== referred.m ||
          produced.m !== oracleM(point.slots) ||
          produced.failedClauses.join(",") !==
            referred.failedClauses.join(",") ||
          produced.failedClauses.join(",") !==
            oracleFailedClauses(point).join(",")
        )
          mismatches.push(
            `${snapshot(
              point
            )} prod=${producedVerdict} ref=${referredVerdict} oracle=${oracleVerdict}`
          );
        gridPointsCompared += 1;
      }
      expect(mismatches, mismatches.slice(0, 5).join(" · ")).to.deep.equal([]);
      expect(gridPointsCompared).to.equal(2592);
    });
  });

  // ── A-1 .. A-18 · the VALUE tier ────────────────────────────────────────────

  describe("A-1 · C5's index set is j ≤ m, never j ≤ K", () => {
    it("W-15 — C5 holds, and the j ≤ K reading would wrongly reject it", () => {
      const subject = row("W-15").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(result.clauses.C5).to.equal(true);
      expect(result.m).to.equal(0);
      // The mutant's own arithmetic, computed HERE, shows the witness is live: the
      // whole-tuple sum crosses V_MAX where the frozen j ≤ m sum does not.
      const wholeTupleTotal = subject.slots.reduce(
        (sum, slot) => sum + slot.delta,
        subject.g0
      );
      expect(wholeTupleTotal > ORACLE_V_MAX).to.equal(true);
      accountFor("A-1");
    });
  });

  describe("A-2 · C5's terminal face is not STEP 1's mature fold", () => {
    it("W-13 — C5 fails, and the τ ≤ t reading would wrongly accept it", () => {
      const subject = row("W-13").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(result.clauses.C5).to.equal(false);
      const matureFoldTotal = subject.slots
        .filter((slot) => slot.tau <= subject.t)
        .reduce((sum, slot) => sum + slot.delta, subject.g0);
      expect(matureFoldTotal).to.equal(ORACLE_V_MAX);
      expect(matureFoldTotal <= ORACLE_V_MAX).to.equal(true);
      accountFor("A-2");
    });
  });

  describe("A-3 · C5's V_MAX bound is INCLUSIVE", () => {
    it("W-14 — v = V_MAX exactly PASSES", () => {
      const subject = row("W-14").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(result.clauses.C5).to.equal(true);
      expect(subject.g0 + subject.slots[0].delta).to.equal(ORACLE_V_MAX);
      accountFor("A-3");
    });
  });

  describe("A-4 · C5's lower bound is NON-STRICT", () => {
    it("W-4 — g₀ = 0 gives C5 TRUE, where a strict g₀ > 0 mutant gives FALSE", () => {
      const subject = row("W-4").candidate;
      expect(subject.g0).to.equal(0n);
      expect(evaluateCandidateClauseValidity(subject).clauses.C5).to.equal(
        true
      );
      expect(subject.g0 > 0n).to.equal(false);
      accountFor("A-4");
    });
  });

  describe("A-5 · C2's T_SCHED_MAX bound is INCLUSIVE", () => {
    it("W-7 — τ = T_SCHED_MAX PASSES", () => {
      const subject = row("W-7").candidate;
      expect(subject.slots[0].tau).to.equal(ORACLE_T_SCHED_MAX);
      expect(evaluateCandidateClauseValidity(subject).clauses.C2).to.equal(
        true
      );
      accountFor("A-5");
    });
  });

  describe("A-6 · C2's upper bound exists at all", () => {
    it("W-19 — τ = T_SCHED_MAX + 1 fails C2, and ONLY C2", () => {
      const subject = row("W-19").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(subject.slots[0].tau).to.equal(ORACLE_T_SCHED_MAX + 1n);
      expect(result.clauses.C2).to.equal(false);
      expect(result.failedClauses).to.deep.equal(["C2"]);
      accountFor("A-6");
    });
  });

  describe("A-7 · C2's lower bound is STRICT", () => {
    it("W-8 — τ₁ = t fails C2", () => {
      const subject = row("W-8").candidate;
      expect(subject.slots[0].tau).to.equal(subject.t);
      expect(evaluateCandidateClauseValidity(subject).clauses.C2).to.equal(
        false
      );
      accountFor("A-7");
    });
  });

  describe("A-8 · C2's ascent is STRICT", () => {
    it("W-6 — τ₁ = τ₂ fails C2", () => {
      const subject = row("W-6").candidate;
      expect(subject.slots[0].tau).to.equal(subject.slots[1].tau);
      expect(evaluateCandidateClauseValidity(subject).clauses.C2).to.equal(
        false
      );
      accountFor("A-8");
    });
  });

  describe("A-9 · C2 is evaluated over the ACTIVE PREFIX, not all K slots", () => {
    it("W-1 — the padded τ = 0 after τ = 2000 breaks nothing", () => {
      const subject = row("W-1").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(result.m).to.equal(1);
      expect(subject.slots[1].tau).to.equal(0n);
      expect(result.clauses.C2).to.equal(true);
      accountFor("A-9");
    });
  });

  describe("A-10 · C2 is VACUOUS at m = 0", () => {
    it("W-3 and W-12 — no active knot, C2 holds", () => {
      for (const id of ["W-3", "W-12"]) {
        const result = evaluateCandidateClauseValidity(row(id).candidate);
        expect(result.m, id).to.equal(0);
        expect(result.clauses.C2, id).to.equal(true);
      }
      accountFor("A-10");
    });
  });

  describe("A-11 · C1's zero-τ disjunct is present", () => {
    it("W-9 — the RV-02 §6 authority row fails C1", () => {
      const subject = row("W-9").candidate;
      expect(subject.slots[0].tau).to.equal(0n);
      expect(subject.slots[0].delta > 0n).to.equal(true);
      expect(evaluateCandidateClauseValidity(subject).clauses.C1).to.equal(
        false
      );
      accountFor("A-11");
    });
  });

  describe("A-12 · C1's zero-τ disjunct scans the WHOLE tuple", () => {
    it("W-10 — the offending slot is in the SUFFIX and C1 still fails", () => {
      const subject = row("W-10").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(result.m).to.equal(0);
      expect(subject.slots[1].tau).to.equal(0n);
      expect(subject.slots[1].delta > 0n).to.equal(true);
      expect(result.clauses.C1).to.equal(false);
      accountFor("A-12");
    });
  });

  describe("A-13 · C3 reads τ, not δ alone", () => {
    it("W-11 — the suffix (7, 0) has δ = 0 and is still not (0,0)", () => {
      const subject = row("W-11").candidate;
      expect(subject.slots[1].delta).to.equal(0n);
      expect(subject.slots[1].tau).to.equal(7n);
      expect(evaluateCandidateClauseValidity(subject).clauses.C3).to.equal(
        false
      );
      accountFor("A-13");
    });
  });

  describe("A-14 · C3 reads δ, not τ alone", () => {
    it("W-10 — both suffix slots have τ = 0 and (0, 5) is still not (0,0)", () => {
      const subject = row("W-10").candidate;
      const result = evaluateCandidateClauseValidity(subject);
      expect(result.m).to.equal(0);
      expect(subject.slots[0].tau).to.equal(0n);
      expect(subject.slots[1].tau).to.equal(0n);
      expect(subject.slots[1].delta).to.equal(5n);
      expect(result.clauses.C3).to.equal(false);
      accountFor("A-14");
    });
  });

  describe("A-15 · C4 is evaluated over the ACTIVE PREFIX, not all K slots", () => {
    it("W-1 — the padded τ = 0 ≤ t = 1000 does not fail C4", () => {
      const subject = row("W-1").candidate;
      expect(subject.slots[1].tau <= subject.t).to.equal(true);
      expect(evaluateCandidateClauseValidity(subject).clauses.C4).to.equal(
        true
      );
      accountFor("A-15");
    });
  });

  describe("A-16 · C4 is VACUOUS at m = 0", () => {
    it("W-3 and W-12 — no active knot, C4 holds", () => {
      for (const id of ["W-3", "W-12"]) {
        const result = evaluateCandidateClauseValidity(row(id).candidate);
        expect(result.m, id).to.equal(0);
        expect(result.clauses.C4, id).to.equal(true);
      }
      accountFor("A-16");
    });
  });

  describe("A-17 · C6 is EXACT MEMBERSHIP, not a range or width test", () => {
    it("W-16, W-17, W-18 — 0, 2 and 2^64 are all FALSE while 1 is TRUE", () => {
      for (const id of ["W-16", "W-17", "W-18"]) {
        const result = evaluateCandidateClauseValidity(row(id).candidate);
        expect(result.clauses.C6, id).to.equal(false);
        expect(result.failedClauses, id).to.deep.equal(["C6"]);
      }
      expect(row("W-17").candidate.dom).to.equal(0n);
      expect(row("W-18").candidate.dom).to.equal(2n ** 64n);
      expect(
        evaluateCandidateClauseValidity(row("W-1").candidate).clauses.C6
      ).to.equal(true);
      accountFor("A-17");
    });
  });

  describe("A-18 · m STOPS at the first non-positive δ", () => {
    it("W-12 and W-15 — m is 0, not 1, although a later slot is active", () => {
      for (const id of ["W-12", "W-15"]) {
        const subject = row(id).candidate;
        expect(subject.slots[0].delta, id).to.equal(0n);
        expect(subject.slots[1].delta > 0n, id).to.equal(true);
        expect(evaluateCandidateClauseValidity(subject).m, id).to.equal(0);
      }
      accountFor("A-18");
    });
  });

  // ── A-19 .. A-28 · the STRUCTURAL tier, over source and over the grid ───────

  describe("G-1 · the export census is exactly 6 (A-20 support)", () => {
    it("declares exactly the five erased types and the one runtime value", () => {
      const surface = exportedDeclarations(VALIDITY_SOURCE);
      expect(surface.types).to.deep.equal([
        "CandidateKnotSlot",
        "CandidateOpeningK2",
        "ClauseId",
        "ClauseValidityResult",
        "ClauseVerdicts",
      ]);
      expect(surface.values).to.deep.equal([DOOR_NAME]);
      expect(surface.types.length + surface.values.length).to.equal(6);
      expect(surface.forbiddenForms).to.deep.equal([]);
      expect(V_EXEC.includes("export const")).to.equal(false);
      expect(V_EXEC.includes("export let")).to.equal(false);
      expect(V_EXEC.includes("export var")).to.equal(false);
      for (const helper of PRIVATE_HELPERS)
        expect(surface.values, `${helper} is exported`).to.not.contain(helper);
      accountForGate("G-1");
    });

    it("LIVENESS · the exact surface ACCEPTED; every seventh export DETECTED", () => {
      const exact = exportedDeclarations(SYNTHETIC_EXACT_EXPORT_SURFACE);
      expect(exact.types.length).to.equal(5);
      expect(exact.values.length).to.equal(1);
      expect(exact.forbiddenForms).to.deep.equal([]);

      expect(
        exportedDeclarations(SYNTHETIC_EXTRA_EXPORTED_TYPE).types.length
      ).to.equal(6);
      expect(
        exportedDeclarations(SYNTHETIC_EXPORTED_CONSTANT).values
      ).to.contain("CLAUSE_ORDER");
      expect(exportedDeclarations(SYNTHETIC_SECOND_DOOR).values).to.contain(
        "validateOpening"
      );
      expect(
        exportedDeclarations(SYNTHETIC_STAR_REEXPORT).forbiddenForms
      ).to.contain("export *");
      expect(
        exportedDeclarations(SYNTHETIC_NAMED_REEXPORT).forbiddenForms
      ).to.contain("export { ... } re-export");
      expect(
        exportedDeclarations(SYNTHETIC_DEFAULT_EXPORT).forbiddenForms
      ).to.contain("export default");
      expect(exportedDeclarations(SYNTHETIC_EXPORTED_HELPER).values).to.contain(
        "evaluateC5"
      );
    });
  });

  describe("G-2 · the private helper census is exactly 7, each invoked once (A-20)", () => {
    it("declares the seven helpers and the one door, and nothing else", () => {
      // THE CENSUS COVERS EVERY NAMED CALLABLE FORM, not just `function name(...)`.
      // An arrow binding and a function-expression binding carry names too, and a
      // census blind to them would assert an exactness it does not enforce.
      const census = namedCallableCensus(V_EXEC).sort();
      expect(census).to.deep.equal([...PRIVATE_HELPERS, DOOR_NAME].sort());
      expect(census.length).to.equal(8);
      expect(PRIVATE_HELPERS.length, "private helpers").to.equal(7);
      expect(
        census.filter((name) => PRIVATE_HELPERS.includes(name)).length,
        "private helpers in census"
      ).to.equal(7);
      expect(
        census.filter((name) => name === DOOR_NAME).length,
        "public doors in census"
      ).to.equal(1);
      for (const helper of PRIVATE_HELPERS)
        expect(callSites(V_EXEC, helper), `${helper} call sites`).to.equal(1);
      accountFor("A-20");
      accountForGate("G-2");
    });

    it("LIVENESS · one invocation ACCEPTED; two or zero DETECTED", () => {
      expect(callSites(SYNTHETIC_FROZEN_DOOR, "evaluateC5")).to.equal(1);
      expect(
        callSites(SYNTHETIC_DOUBLE_INVOKED_DERIVATION, "deriveLeadingActiveRun")
      ).to.equal(2);
      expect(callSites(SYNTHETIC_UNINVOKED_HELPER, "evaluateC6")).to.equal(0);
    });

    it("LIVENESS · the CENSUS is live across all three named callable forms", () => {
      // CONTROL A — COMPLIANT: exactly seven helpers and one public door. The fixture
      // carries nested arrow CALLBACKS and names a callable in a comment and in a
      // string, so accepting it at eight also proves none of those is miscounted.
      const compliant = namedCallableCensus(
        executableCodeView(SYNTHETIC_CALLABLE_CENSUS_COMPLIANT)
      ).sort();
      expect(compliant, "control A").to.deep.equal(
        [...PRIVATE_HELPERS, DOOR_NAME].sort()
      );
      expect(compliant.length, "control A").to.equal(8);
      expect(SYNTHETIC_CALLABLE_CENSUS_COMPLIANT).to.contain(
        ".every((slot) => slot.delta > 0n)"
      );
      expect(SYNTHETIC_CALLABLE_CENSUS_COMPLIANT).to.contain(
        ".reduce((total, slot) => total + slot.delta, g0)"
      );
      for (const callbackParameter of ["slot", "member", "total", "clause"])
        expect(
          compliant,
          `callback ${callbackParameter} counted`
        ).to.not.contain(callbackParameter);
      for (const quoted of ["commentedEvaluator", "quotedEvaluator"])
        expect(compliant, `${quoted} counted`).to.not.contain(quoted);

      // CONTROLS B, C, D — PROHIBITED: a ninth callable, once in each form.
      const prohibited: ReadonlyArray<readonly [string, string]> = [
        ["control B · declaration", SYNTHETIC_HIDDEN_CALLABLE_DECLARATION],
        ["control C · arrow binding", SYNTHETIC_HIDDEN_CALLABLE_ARROW],
        [
          "control D · function expression",
          SYNTHETIC_HIDDEN_CALLABLE_EXPRESSION,
        ],
        [
          "control E · generic arrow binding",
          SYNTHETIC_HIDDEN_CALLABLE_GENERIC_ARROW,
        ],
      ];
      for (const [label, fixture] of prohibited) {
        const census = namedCallableCensus(executableCodeView(fixture));
        expect(census, label).to.contain("hiddenEvaluator");
        expect(census.length, label).to.equal(9);
      }
    });
  });

  describe("G-3 · six unconditional call sites, in the frozen order (A-19)", () => {
    it("binds the call ORDER and the UNCONDITIONAL computation together", () => {
      const doorBody = functionBodyIn(V_EXEC, DOOR_NAME);
      expect(doorBody).to.not.equal("");
      const literal = objectLiteralAfter(doorBody, "clauses");
      expect(literal).to.not.equal("");
      expect(clauseKeyOrder(literal)).to.deep.equal([...ORACLE_CLAUSE_ORDER]);
      for (const clause of ORACLE_CLAUSE_ORDER)
        expect(literal, `${clause} call site`).to.contain(
          `${clause}: evaluate${clause}(`
        );
      expect(controlFlowOffenders(literal)).to.deep.equal([]);
      // The door itself is straight-line: one return, no branch, no loop.
      expect(controlFlowOffenders(doorBody).sort()).to.deep.equal(["return"]);
      expect(identifierOccurrences(doorBody, "return")).to.equal(1);
      accountFor("A-19");
      accountForGate("G-3");
    });

    it("LIVENESS · the frozen door ACCEPTED; short-circuit, ternary and reorder DETECTED", () => {
      const frozen = objectLiteralAfter(
        functionBodyIn(SYNTHETIC_FROZEN_DOOR, DOOR_NAME),
        "clauses"
      );
      expect(clauseKeyOrder(frozen)).to.deep.equal([...ORACLE_CLAUSE_ORDER]);
      expect(controlFlowOffenders(frozen)).to.deep.equal([]);

      const shortCircuit = functionBodyIn(
        SYNTHETIC_SHORT_CIRCUIT_DOOR,
        DOOR_NAME
      );
      expect(controlFlowOffenders(shortCircuit)).to.contain("if");
      expect(identifierOccurrences(shortCircuit, "return")).to.be.greaterThan(
        1
      );

      const ternary = objectLiteralAfter(
        functionBodyIn(SYNTHETIC_TERNARY_DOOR, DOOR_NAME),
        "clauses"
      );
      expect(controlFlowOffenders(ternary)).to.contain("?:");

      const reordered = objectLiteralAfter(
        functionBodyIn(SYNTHETIC_REORDERED_DOOR, DOOR_NAME),
        "clauses"
      );
      expect(clauseKeyOrder(reordered)).to.not.deep.equal([
        ...ORACLE_CLAUSE_ORDER,
      ]);
    });
  });

  describe("G-4 · no clause reads another clause's verdict (A-20)", () => {
    it("no clause identifier appears inside another clause helper's body", () => {
      const withLiterals = codeWithLiterals(VALIDITY_SOURCE);
      for (const helper of CLAUSE_HELPERS) {
        const own = helper.replace("evaluate", "");
        const body = functionBodyIn(withLiterals, helper);
        expect(body, `${helper} body`).to.not.equal("");
        const found = (body.match(/\bC[1-6]\b/g) ?? []).filter(
          (id) => id !== own
        );
        expect(found, `${helper} reads ${found.join(",")}`).to.deep.equal([]);
      }
      accountForGate("G-4");
    });

    it("LIVENESS · a clause-local helper ACCEPTED; a cross-read DETECTED", () => {
      const clean = functionBodyIn(SYNTHETIC_CLAUSE_LOCAL_HELPER, "evaluateC3");
      expect((clean.match(/\bC[1-6]\b/g) ?? []).length).to.equal(0);
      const crossed = functionBodyIn(SYNTHETIC_CLAUSE_CROSS_READ, "evaluateC3");
      expect(crossed.match(/\bC[1-6]\b/g)).to.deep.equal(["C1"]);
    });
  });

  describe("G-5 · the import boundary is one module and three symbols", () => {
    it("imports ./constants and exactly the three authorized numerals", () => {
      expect(moduleSpecifiers(VALIDITY_SOURCE)).to.deep.equal(["./constants"]);
      expect(namedImportsFrom(VALIDITY_SOURCE, "./constants")).to.deep.equal([
        "PSR1_V1_D_V1",
        "PSR1_V1_T_SCHED_MAX",
        "PSR1_V1_V_MAX",
      ]);
      expect(importBoundaryOffenders(VALIDITY_SOURCE)).to.deep.equal([]);
      expect(
        codeWithLiterals(VALIDITY_SOURCE).includes("PSR1_LITE_V1_K")
      ).to.equal(false);
      accountForGate("G-5");
    });

    it("LIVENESS · the authorized import ACCEPTED; every forbidden edge DETECTED", () => {
      expect(importBoundaryOffenders(G16_CONTROL_1_COMPLIANT)).to.deep.equal(
        []
      );
      // A package name inside an ORDINARY IDENTIFIER is not an import of it.
      expect(
        importBoundaryOffenders(SYNTHETIC_PACKAGE_SUBSTRING_ONLY)
      ).to.deep.equal([]);
      expect(importBoundaryOffenders(SYNTHETIC_SCHEDULE_IMPORT)).to.contain(
        "module ./schedule"
      );
      expect(importBoundaryOffenders(SYNTHETIC_FS_IMPORT)).to.contain(
        "builtin fs"
      );
      expect(importBoundaryOffenders(SYNTHETIC_PACKAGE_IMPORT)).to.contain(
        "package chai"
      );
      expect(importBoundaryOffenders(SYNTHETIC_REFERENCE_IMPORT)).to.contain(
        "literal tests/reference"
      );
      expect(
        namedImportsFrom(SYNTHETIC_FOURTH_SYMBOL_IMPORT, "./constants").length
      ).to.equal(4);
    });
  });

  describe("G-6 · parameter discipline; no helper takes the whole candidate (A-20)", () => {
    it("declares exactly the seven §7.4 parameter lists", () => {
      for (const expected of EXPECTED_HELPER_PARAMETERS) {
        expect(
          parameterNames(V_EXEC, expected.helper),
          expected.helper
        ).to.deep.equal([...expected.params]);
        for (const declaration of declaredParameters(V_EXEC, expected.helper)) {
          expect(declaration, expected.helper).to.not.match(/^\.\.\./);
          expect(declaration, expected.helper).to.not.match(
            /^[A-Za-z_$][\w$]*\s*\?/
          );
          expect(declaration, expected.helper).to.not.match(
            /(^|[^=!<>])=(?![=>])/
          );
          expect(declaration, expected.helper).to.not.match(
            /:\s*CandidateOpeningK2\s*$/
          );
        }
      }
      expect(parameterNames(V_EXEC, "evaluateC6")).to.deep.equal(["dom"]);
      accountForGate("G-6");
    });

    it("LIVENESS · the exact lists ACCEPTED; a whole candidate and a widened C6 DETECTED", () => {
      for (const expected of EXPECTED_HELPER_PARAMETERS)
        expect(
          parameterNames(SYNTHETIC_EXACT_PARAMETERS, expected.helper)
        ).to.deep.equal([...expected.params]);
      expect(
        declaredParameters(SYNTHETIC_WHOLE_CANDIDATE_HELPER, "evaluateC1")[0]
      ).to.match(/:\s*CandidateOpeningK2\s*$/);
      expect(
        parameterNames(SYNTHETIC_C6_EXTRA_PARAMETER, "evaluateC6")
      ).to.deep.equal(["dom", "slots"]);
    });
  });

  describe("G-7 · `m` is derived ONCE, in the door (A-21)", () => {
    it("one derivation call site, inside the door, and no clause re-derives it", () => {
      expect(callSites(V_EXEC, "deriveLeadingActiveRun")).to.equal(1);
      expect(
        functionBodyIn(V_EXEC, DOOR_NAME).includes("deriveLeadingActiveRun(")
      ).to.equal(true);
      for (const helper of CLAUSE_HELPERS) {
        const body = functionBodyIn(V_EXEC, helper);
        // No clause re-derives the leading run, in ANY of its carrying idioms.
        expect(
          leadingRunRederivationOffenders(body),
          `${helper} re-derives m`
        ).to.deep.equal([]);
        // CONSUMPTION: a clause declaring `m` must actually READ the supplied one,
        // which is what a body computing its own count quietly stops doing.
        if (parameterNames(V_EXEC, helper).includes("m"))
          expect(body, `${helper} ignores the supplied m`).to.match(/\bm\b/);
      }
      accountFor("A-21");
      accountForGate("G-7");
    });

    it("LIVENESS · a consuming clause ACCEPTED; every re-deriving clause DETECTED", () => {
      // COMPLIANT — it consumes the supplied `m`, and its `reduce` folds the terminal
      // sum rather than an activity test, so the discriminating guard leaves it alone.
      const clean = functionBodyIn(SYNTHETIC_CLAUSE_CONSUMES_M, "evaluateC5");
      expect(
        leadingRunRederivationOffenders(clean),
        "compliant clause"
      ).to.deep.equal([]);
      expect(clean).to.match(/\bm\b/);

      // PROHIBITED — each idiom that can carry a leading-run scan.
      const prohibited: ReadonlyArray<readonly [string, string]> = [
        ["let / while loop", SYNTHETIC_PER_CLAUSE_M_LOOP],
        ["findIndex", SYNTHETIC_PER_CLAUSE_M_FINDINDEX],
        ["reduce accumulator", SYNTHETIC_PER_CLAUSE_M_REDUCE],
        ["for loop over a const holder", SYNTHETIC_PER_CLAUSE_M_FOR_CONST],
      ];
      for (const [label, fixture] of prohibited)
        expect(
          leadingRunRederivationOffenders(
            functionBodyIn(executableCodeView(fixture), "evaluateC5")
          ),
          label
        ).to.not.deep.equal([]);
      // The reduce fixture ignores its own `m` parameter — the consumption half.
      expect(
        functionBodyIn(
          executableCodeView(SYNTHETIC_PER_CLAUSE_M_REDUCE),
          "evaluateC5"
        )
      ).to.not.match(/\bm\b/);

      // AND `reduce` IS NOT BANNED GLOBALLY: production's own C5 terminal-sum fold and
      // C2 ascent-chain fold are accepted by the very same predicate.
      for (const helper of ["evaluateC2", "evaluateC5"]) {
        const body = functionBodyIn(V_EXEC, helper);
        expect(
          callArguments(body, "reduce").length,
          `${helper} reduce`
        ).to.equal(1);
        expect(
          leadingRunRederivationOffenders(body),
          `${helper} reduce accepted`
        ).to.deep.equal([]);
      }
    });
  });

  describe("G-8 · there is no aggregate boolean anywhere (A-22)", () => {
    it("no `valid` / `isValid` / `eligible` identifier, property or string", () => {
      expect(
        forbiddenIdentifiers(VALIDITY_SOURCE, AGGREGATE_BOOLEAN_NAMES)
      ).to.deep.equal([]);
      expect(
        forbiddenInLiterals(VALIDITY_SOURCE, AGGREGATE_BOOLEAN_NAMES)
      ).to.deep.equal([]);
      // And nothing at runtime either: the result carries exactly three keys.
      const result = evaluateCandidateClauseValidity(row("W-1").candidate);
      expect(Object.keys(result).sort()).to.deep.equal([
        "clauses",
        "failedClauses",
        "m",
      ]);
      expect(Object.keys(result.clauses)).to.deep.equal([
        ...ORACLE_CLAUSE_ORDER,
      ]);
      accountFor("A-22");
      accountForGate("G-8");
    });

    it("LIVENESS · substring-only names ACCEPTED; binding, property and string DETECTED", () => {
      expect(
        forbiddenIdentifiers(
          SYNTHETIC_SUBSTRING_ONLY_NAMES,
          AGGREGATE_BOOLEAN_NAMES
        )
      ).to.deep.equal([]);
      expect(
        forbiddenIdentifiers(SYNTHETIC_AGGREGATE_BINDING, ["isValid"])
      ).to.deep.equal(["isValid"]);
      expect(
        forbiddenIdentifiers(SYNTHETIC_AGGREGATE_PROPERTY, ["valid"])
      ).to.deep.equal(["valid"]);
      expect(
        forbiddenInLiterals(SYNTHETIC_AGGREGATE_STRING, ["eligible"])
      ).to.deep.equal(["eligible"]);
    });
  });

  describe("G-9 · zero refusal identities, and silence on CP2's two (A-23)", () => {
    it("mints no refusal and names neither of CP2's", () => {
      expect(codeWithLiterals(VALIDITY_SOURCE).match(/\boutcome\b/)).to.equal(
        null
      );
      for (const name of CP2_REFUSAL_NAMES)
        expect(codeWithLiterals(VALIDITY_SOURCE), name).to.not.contain(name);
      expect(screamingSnakeStringConstants(VALIDITY_SOURCE)).to.deep.equal([]);
      accountFor("A-23");
      accountForGate("G-9");
    });

    it("LIVENESS · the CLAUSE_ORDER array ACCEPTED; a minted refusal DETECTED", () => {
      expect(
        screamingSnakeStringConstants(SYNTHETIC_CLAUSE_ORDER_ARRAY)
      ).to.deep.equal([]);
      expect(
        screamingSnakeStringConstants(SYNTHETIC_MINTED_REFUSAL)
      ).to.deep.equal(["C5_TERMINAL_FACE_EXCEEDED"]);
      expect(codeWithLiterals(SYNTHETIC_CP2_REFUSAL_REFERENCE)).to.contain(
        "N_T_STEP1_WRAP"
      );
      expect(
        codeWithLiterals(SYNTHETIC_CP2_REFUSAL_REFERENCE).match(/\boutcome\b/)
      ).to.not.equal(null);
    });
  });

  describe("G-10 · silence on the atom gates (A-24)", () => {
    it("names no atom gate identifier", () => {
      expect(
        forbiddenIdentifiers(VALIDITY_SOURCE, ATOM_GATE_NAMES)
      ).to.deep.equal([]);
      expect(
        forbiddenInLiterals(VALIDITY_SOURCE, ATOM_GATE_NAMES)
      ).to.deep.equal([]);
      accountForGate("G-10");
    });

    it("LIVENESS · a clean C6 ACCEPTED; a pulled-forward atom gate DETECTED", () => {
      expect(
        forbiddenIdentifiers(SYNTHETIC_C6_MEMBERSHIP, ATOM_GATE_NAMES)
      ).to.deep.equal([]);
      expect(
        forbiddenInLiterals(SYNTHETIC_ATOM_GATE, ATOM_GATE_NAMES)
      ).to.deep.equal(["DOM_NON_CANONICAL"]);
    });
  });

  describe("G-11 · C6 carries no ordering comparison (A-24)", () => {
    it("evaluateC6's body holds membership only — no <, >, <= or >=", () => {
      // `=>` is an arrow, not a relational operator: it is removed before the scan,
      // and the liveness control below proves the scan still sees a real comparison.
      const body = functionBodyIn(V_EXEC, "evaluateC6").replace(/=>/g, " ");
      expect(body).to.not.equal("");
      expect(body).to.not.match(/[<>]/);
      expect(functionBodyIn(V_EXEC, "evaluateC6")).to.contain("PSR1_V1_D_V1");
      accountFor("A-24");
      accountForGate("G-11");
    });

    it("LIVENESS · membership ACCEPTED; a range and a width test DETECTED", () => {
      expect(
        functionBodyIn(SYNTHETIC_C6_MEMBERSHIP, "evaluateC6").replace(
          /=>/g,
          " "
        )
      ).to.not.match(/[<>]/);
      expect(
        functionBodyIn(SYNTHETIC_C6_RANGE, "evaluateC6").replace(/=>/g, " ")
      ).to.match(/[<>]/);
      expect(
        functionBodyIn(SYNTHETIC_C6_WIDTH, "evaluateC6").replace(/=>/g, " ")
      ).to.match(/[<>]/);
    });
  });

  describe("G-12 · no runtime domain guard, and none is added (A-26)", () => {
    it("carries no typeof, Array.isArray, instanceof, throw or new Error", () => {
      expect(
        forbiddenIdentifiers(VALIDITY_SOURCE, DOMAIN_GUARD_TOKENS)
      ).to.deep.equal([]);
      expect(V_EXEC).to.not.contain("Array.isArray");
      expect(V_EXEC).to.not.contain("new Error");
      accountFor("A-26");
      accountForGate("G-12");
    });

    it("LIVENESS · a guardless door ACCEPTED; a domain guard DETECTED", () => {
      expect(
        forbiddenIdentifiers(SYNTHETIC_NO_DOMAIN_GUARD, DOMAIN_GUARD_TOKENS)
      ).to.deep.equal([]);
      expect(
        forbiddenIdentifiers(SYNTHETIC_DOMAIN_GUARD, DOMAIN_GUARD_TOKENS).sort()
      ).to.deep.equal(["throw", "typeof"]);
      expect(executableCodeView(SYNTHETIC_ARRAYNESS_GUARD)).to.contain(
        "Array.isArray"
      );
    });
  });

  describe("G-13 · immutability and purity (A-25)", () => {
    it("mutates nothing, caches nothing, and constructs the result fresh", () => {
      expect(
        forbiddenIdentifiers(VALIDITY_SOURCE, MUTATION_METHOD_NAMES)
      ).to.deep.equal([]);
      expect(V_EXEC).to.not.match(/\bslots\s*\[[^\]]*\]\s*=[^=]/);
      // CALLER-OWNED MUTATION BY SHAPE — a field write, a nested slot-field write and
      // a non-assignment mechanism are refused whatever value they would have written.
      expect(callerMutationOffenders(VALIDITY_SOURCE)).to.deep.equal([]);
      expect(moduleLevelMutableBindings(VALIDITY_SOURCE)).to.deep.equal([]);
      const doorBody = functionBodyIn(V_EXEC, DOOR_NAME);
      expect(doorBody).to.contain("const clauses");
      expect(doorBody).to.contain("const failedClauses");
      accountForGate("G-13");
    });

    it("A-25 · two calls on one subject are deep-equal and NOT identical", () => {
      for (const corpusRow of CORPUS) {
        const before = snapshot(corpusRow.candidate);
        const first = evaluateCandidateClauseValidity(corpusRow.candidate);
        const second = evaluateCandidateClauseValidity(corpusRow.candidate);
        expect(first, corpusRow.id).to.deep.equal(second);
        expect(first === second, corpusRow.id).to.equal(false);
        expect(first.clauses === second.clauses, corpusRow.id).to.equal(false);
        expect(
          first.failedClauses === second.failedClauses,
          corpusRow.id
        ).to.equal(false);
        expect(snapshot(corpusRow.candidate), corpusRow.id).to.equal(before);
      }
      accountFor("A-25");
    });

    it("LIVENESS · the fresh construction ACCEPTED; push, cache and slot write DETECTED", () => {
      expect(
        forbiddenIdentifiers(SYNTHETIC_FROZEN_DOOR, MUTATION_METHOD_NAMES)
      ).to.deep.equal([]);
      expect(
        forbiddenIdentifiers(SYNTHETIC_PUSH_MUTATION, MUTATION_METHOD_NAMES)
      ).to.deep.equal(["push"]);
      expect(
        moduleLevelMutableBindings(SYNTHETIC_MODULE_LEVEL_CACHE)
      ).to.deep.equal(["lastResult"]);
      expect(executableCodeView(SYNTHETIC_SLOT_ASSIGNMENT)).to.match(
        /\bslots\s*\[[^\]]*\]\s*=[^=]/
      );

      // CP3-RC-03 · caller-owned mutation by SHAPE, in both directions.
      expect(
        callerMutationOffenders(SYNTHETIC_LOCAL_COMPUTATION_ONLY),
        "compliant local computation"
      ).to.deep.equal([]);
      expect(
        callerMutationOffenders(SYNTHETIC_CALLER_FIELD_MUTATION),
        "caller field write"
      ).to.deep.equal(["candidate.g0 ="]);
      expect(
        callerMutationOffenders(SYNTHETIC_SLOT_FIELD_MUTATION),
        "nested slot field write"
      ).to.deep.equal(["slots[1].tau ="]);
      expect(
        callerMutationOffenders(SYNTHETIC_IDEMPOTENT_MUTATION),
        "idempotent write"
      ).to.deep.equal(["candidate.g0 =", "candidate.slots[0].tau ="]);
      expect(
        callerMutationOffenders(SYNTHETIC_OBJECT_ASSIGN_MUTATION),
        "non-assignment mechanism"
      ).to.contain("Object.assign");
    });

    it("A-25 · no write reaches the caller, observed by a WRITE TRAP not a snapshot", () => {
      // A snapshot can only see a write that CHANGES a value. The trap sees the write
      // itself, so an idempotent one has nowhere to hide.
      for (const corpusRow of CORPUS) {
        const trapped = writeTrappedCandidate(corpusRow.candidate);
        const result = evaluateCandidateClauseValidity(trapped.candidate);
        expect(trapped.writes, corpusRow.id).to.deep.equal([]);
        expect(verdictString(result.clauses), corpusRow.id).to.equal(
          corpusRow.verdict
        );
        expect(result.m, corpusRow.id).to.equal(corpusRow.m);
        expect(result.failedClauses, corpusRow.id).to.deep.equal(
          corpusRow.failedClauses
        );
      }
    });

    it("LIVENESS · the write trap DETECTS an idempotent caller write", () => {
      const control = writeTrappedCandidate(row("W-1").candidate);
      const mutable = control.candidate as unknown as {
        g0: bigint;
        slots: Array<{ tau: bigint; delta: bigint }>;
      };
      const before = snapshot(control.candidate);
      mutable.g0 = mutable.g0;
      mutable.slots[0].tau = mutable.slots[0].tau;
      Object.assign(mutable, { g0: mutable.g0 });
      // EVERY write above was idempotent, so the snapshot is unchanged — which is
      // exactly why the snapshot alone could not close this finding.
      expect(snapshot(control.candidate), "snapshot is blind").to.equal(before);
      expect(control.writes, "the trap is live").to.deep.equal([
        "candidate.g0",
        "slots[0].tau",
        "candidate.g0",
      ]);
    });
  });

  describe("G-14 · C1/C4 non-separability is PRESERVED, not repaired (A-28)", () => {
    it("over the grid: C1 and C4 have NO alone-fail witness; C2, C3, C6 do", () => {
      const alone = aloneFailCountsOverGrid(
        (point) => evaluateCandidateClauseValidity(point).failedClauses
      );
      expect(alone.get("C1"), "C1 alone-fail count").to.equal(0);
      expect(alone.get("C4"), "C4 alone-fail count").to.equal(0);
      expect(nonSeparabilityHolds(alone), "production").to.equal(true);
      expect(alone.get("C2")).to.be.greaterThan(0);
      expect(alone.get("C3")).to.be.greaterThan(0);
      expect(alone.get("C6")).to.be.greaterThan(0);
      accountFor("A-28");
      accountForGate("G-14");
    });

    it("W-9 and W-10 — C1 and C4 are reported individually, satisfied clauses stay TRUE", () => {
      for (const id of ["W-9", "W-10"]) {
        const expected = row(id);
        const result = evaluateCandidateClauseValidity(expected.candidate);
        expect(typeof result.clauses.C1, id).to.equal("boolean");
        expect(typeof result.clauses.C4, id).to.equal("boolean");
        expect(result.clauses.C1, id).to.equal(
          !expected.failedClauses.includes("C1")
        );
        expect(result.clauses.C4, id).to.equal(
          !expected.failedClauses.includes("C4")
        );
        expect(result.failedClauses, id).to.deep.equal(expected.failedClauses);
        for (const clause of ORACLE_CLAUSE_ORDER)
          if (!expected.failedClauses.includes(clause))
            expect(result.clauses[clause], `${id} ${clause}`).to.equal(true);
      }
      // C1 always co-fails with C2 or C3; C4 always co-fails with C2.
      for (const point of GRID) {
        const failed = evaluateCandidateClauseValidity(point).failedClauses;
        if (failed.includes("C1"))
          expect(failed.includes("C2") || failed.includes("C3")).to.equal(true);
        if (failed.includes("C4")) expect(failed.includes("C2")).to.equal(true);
      }
    });

    it("LIVENESS · the frozen co-failure ACCEPTED; a separability repair DETECTED", () => {
      // COMPLIANT — the suite's OWN O-3 re-expression reproduces the frozen
      // co-failure structure, and the bounded predicate accepts it.
      const compliant = aloneFailCountsOverGrid((point) =>
        oracleFailedClauses(point)
      );
      expect(nonSeparabilityHolds(compliant), "compliant control").to.equal(
        true
      );
      expect(
        compliant.get("C2"),
        "compliant control is non-vacuous"
      ).to.be.greaterThan(0);

      // PROHIBITED — C1 and C4 each "repaired" into separability, one at a time.
      // NO FROZEN WITNESS IS INVENTED: these are synthetic mutant evaluators used
      // only to prove the predicate fires in the other direction, and neither is ever
      // compared against a corpus or grid expectation.
      const c1Repaired = aloneFailCountsOverGrid(
        separabilityRepairedFailedClauses("C1")
      );
      expect(c1Repaired.get("C1"), "C1-alone mutant").to.be.greaterThan(0);
      expect(nonSeparabilityHolds(c1Repaired), "C1-alone mutant").to.equal(
        false
      );

      const c4Repaired = aloneFailCountsOverGrid(
        separabilityRepairedFailedClauses("C4")
      );
      expect(c4Repaired.get("C4"), "C4-alone mutant").to.be.greaterThan(0);
      expect(nonSeparabilityHolds(c4Repaired), "C4-alone mutant").to.equal(
        false
      );

      // The frozen fact itself is untouched: production still has neither witness.
      expect(
        aloneFailCountsOverGrid(
          (point) => evaluateCandidateClauseValidity(point).failedClauses
        ).get("C1")
      ).to.equal(0);
    });
  });

  describe("G-15 · no normalization is introduced (A-27)", () => {
    it("names no ordering, coalescing, padding or repair routine, and no CP2 door", () => {
      expect(
        forbiddenIdentifiers(VALIDITY_SOURCE, NORMALIZATION_NAMES)
      ).to.deep.equal([]);
      expect(moduleSpecifiers(VALIDITY_SOURCE)).to.deep.equal(["./constants"]);
      accountFor("A-27");
      accountForGate("G-15");
    });

    it("LIVENESS · a walking C2 ACCEPTED; a sorting C2 and a CP2 call DETECTED", () => {
      expect(
        forbiddenIdentifiers(SYNTHETIC_WALK_NOT_SORT, NORMALIZATION_NAMES)
      ).to.deep.equal([]);
      expect(
        forbiddenIdentifiers(SYNTHETIC_SORT_NORMALIZATION, NORMALIZATION_NAMES)
      ).to.deep.equal(["sort"]);
      expect(
        forbiddenIdentifiers(SYNTHETIC_SCHEDULE_IMPORT, NORMALIZATION_NAMES)
      ).to.contain("constructSuccessorSchedule");
    });
  });

  describe("G-16 · numeral discipline over the canonical V_use view (§15.1)", () => {
    it("each numeral is read EXACTLY ONCE, inside its owning clause helper", () => {
      const owners: ReadonlyArray<readonly [string, string]> = [
        ["PSR1_V1_V_MAX", "evaluateC5"],
        ["PSR1_V1_T_SCHED_MAX", "evaluateC2"],
        ["PSR1_V1_D_V1", "evaluateC6"],
      ];
      for (const [numeral, owner] of owners) {
        expect(identifierOccurrences(V_USE, numeral), numeral).to.equal(1);
        expect(
          identifierOccurrences(functionBodyIn(V_USE, owner), numeral),
          `${numeral} in ${owner}`
        ).to.equal(1);
        for (const other of PRIVATE_HELPERS)
          if (other !== owner)
            expect(
              identifierOccurrences(functionBodyIn(V_USE, other), numeral),
              `${numeral} leaked into ${other}`
            ).to.equal(0);
      }
      accountForGate("G-16");
    });

    it("the import declaration region is DISJOINT from V_use", () => {
      // Each numeral is imported once (G-5's region) and read once (G-16's region).
      // V_exec still holds the import, V_use does not — that is the whole point.
      for (const numeral of [
        "PSR1_V1_V_MAX",
        "PSR1_V1_T_SCHED_MAX",
        "PSR1_V1_D_V1",
      ]) {
        expect(identifierOccurrences(V_EXEC, numeral), numeral).to.equal(2);
        expect(identifierOccurrences(V_USE, numeral), numeral).to.equal(1);
      }
      expect(V_EXEC).to.match(/\bimport\b/);
      expect(V_USE).to.not.match(/\bimport\b/);
    });

    it("no local numeric literal substitutes for a frozen numeral", () => {
      // MULTIPLICITY IS PRESERVED. Reducing the tokens to a set discards the only
      // evidence a synthesized numeral leaves: writing the slot width as `1 + 1` adds
      // `1` OCCURRENCES without adding a token CLASS, so a set cannot see it.
      const literals = numericLiterals(V_EXEC);
      const tally = numericLiteralTally(V_EXEC);
      for (const forbidden of [
        "1n",
        "2",
        "2n",
        "18446744073709551615",
        "18446744073709551615n",
      ])
        expect(tally.get(forbidden) ?? 0, `local ${forbidden}`).to.equal(0);

      // The exact multiset, each class with its role:
      //   0n  x8  the frozen zero comparisons and the (0,0) padding pair
      //   0   x5  four `slice(0, …)` origins and the run-counter initializer
      //   1   x1  the run-counter STEP, and nothing else
      expect([...tally.keys()].sort()).to.deep.equal(["0", "0n", "1"]);
      expect(tally.get("0n"), "0n occurrences").to.equal(8);
      expect(tally.get("0"), "0 occurrences").to.equal(5);
      expect(tally.get("1"), "1 occurrences").to.equal(1);
      expect(literals.length, "total numeric tokens").to.equal(14);

      // OWNERSHIP, the durable half: every `1` is a counter STEP and every `0` is a
      // slice origin or the counter initializer. A width built as `1 + 1` breaks both.
      expect(tally.get("1"), "every 1 is a counter step").to.equal(
        occurrencesOf(V_EXEC, /\+=\s*1\b/)
      );
      expect(tally.get("0"), "every 0 is an origin or an initializer").to.equal(
        occurrencesOf(V_EXEC, /slice\(\s*0\s*,/) +
          occurrencesOf(V_EXEC, /=\s*0;/)
      );
    });

    it("LIVENESS · the compliant numeral surface ACCEPTED; a `1 + 1` width DETECTED", () => {
      const compliant = executableCodeView(SYNTHETIC_COMPLIANT_NUMERAL_SURFACE);
      const compliantTally = numericLiteralTally(compliant);
      expect(compliantTally.get("1"), "compliant `1` count").to.equal(1);
      expect(compliantTally.get("1")).to.equal(
        occurrencesOf(compliant, /\+=\s*1\b/)
      );

      // PROHIBITED — the slot width synthesized as `1 + 1`. It introduces NO new token
      // class, so the set-based form of this check passed it; the occurrence count
      // does not.
      const substituted = executableCodeView(SYNTHETIC_SYNTHESIZED_SLOT_WIDTH);
      const substitutedTally = numericLiteralTally(substituted);
      expect(
        [...substitutedTally.keys()].sort(),
        "no new token class is introduced"
      ).to.deep.equal(["0", "0n", "1"]);
      expect(
        substitutedTally.get("1"),
        "`1` multiplicity exceeds the counter steps"
      ).to.be.greaterThan(occurrencesOf(substituted, /\+=\s*1\b/));
    });

    it("LIVENESS 1-5 · the canonical model, pinned in BOTH directions", () => {
      const readsIn = (src: string): number =>
        identifierOccurrences(executableUseView(src), "PSR1_V1_V_MAX");
      // 1 COMPLIANT: one authorized import + one read in the owning helper.
      expect(readsIn(G16_CONTROL_1_COMPLIANT), "control 1").to.equal(1);
      // 2 DETECTED: a duplicate executable read.
      expect(readsIn(G16_CONTROL_2_DUPLICATE_READ), "control 2").to.equal(2);
      // 3 DETECTED: interpolation IS executable code and IS counted.
      expect(
        readsIn(G16_CONTROL_3_TEMPLATE_INTERPOLATION),
        "control 3"
      ).to.equal(2);
      // 4 ACCEPTED: template STATIC TEXT is not counted.
      expect(readsIn(G16_CONTROL_4_TEMPLATE_STATIC_TEXT), "control 4").to.equal(
        1
      );
      // 5 ACCEPTED: a comment and an ordinary quoted string are not counted.
      expect(readsIn(G16_CONTROL_5_COMMENT_AND_STRING), "control 5").to.equal(
        1
      );
    });
  });

  describe("G-17 · the three frozen unreachable conjuncts are present and DISTINCT", () => {
    it("R-C1-a, R-C3-b and R-C5-a each exist as their own computed conjunct", () => {
      const c1 = resolvedReturnConjuncts(V_EXEC, "evaluateC1");
      expect(c1.length, "C1 conjuncts").to.equal(2);
      expect(
        c1.some(
          (part) =>
            /\.slice\(\s*0\s*,\s*m\s*\)/.test(part) && /every/.test(part)
        ),
        "R-C1-a"
      ).to.equal(true);
      expect(
        c1.some((part) => /some/.test(part) && /tau === 0n/.test(part)),
        "R-C1-b"
      ).to.equal(true);

      const c3 = resolvedReturnConjuncts(V_EXEC, "evaluateC3");
      expect(c3.length, "C3 conjuncts").to.equal(2);
      expect(
        c3.some((part) => /tau === 0n/.test(part) && /delta === 0n/.test(part)),
        "R-C3-a"
      ).to.equal(true);
      expect(
        c3.some((part) => /delta > 0n/.test(part) && !/tau === 0n/.test(part)),
        "R-C3-b"
      ).to.equal(true);

      const c5 = resolvedReturnConjuncts(V_EXEC, "evaluateC5");
      expect(c5.length, "C5 conjuncts").to.equal(2);
      expect(
        c5.some((part) => /g0 >= 0n/.test(part)),
        "R-C5-a"
      ).to.equal(true);
      expect(
        c5.some((part) => /PSR1_V1_V_MAX/.test(part)),
        "R-C5-b"
      ).to.equal(true);

      // NEUTRALIZATION, not just token presence: a conjunct forced TRUE by a bare
      // constant OR by a top-level `|| true` is refused, on the real module.
      for (const conjuncts of [c1, c3, c5])
        for (const part of conjuncts)
          expect(
            isNeutralizedConjunct(part),
            `neutralized conjunct: ${part}`
          ).to.equal(false);
      accountForGate("G-17");
    });

    it("LIVENESS · compliant ACCEPTED; removal, neutralization and folding DETECTED", () => {
      const compliantC3 = resolvedReturnConjuncts(
        G17_C3_COMPLIANT,
        "evaluateC3"
      );
      expect(compliantC3.length, "compliant C3").to.equal(2);
      expect(
        compliantC3.some(
          (part) => /delta > 0n/.test(part) && !/tau === 0n/.test(part)
        )
      ).to.equal(true);

      // PROHIBITED 1 — R-C1-a removed.
      const c1Removed = resolvedReturnConjuncts(G17_C1A_REMOVED, "evaluateC1");
      expect(c1Removed.length, "R-C1-a removed").to.equal(1);
      // PROHIBITED 2 — R-C3-b removed.
      expect(
        resolvedReturnConjuncts(G17_C3B_REMOVED, "evaluateC3").length,
        "R-C3-b removed"
      ).to.equal(1);
      // PROHIBITED 3 — R-C5-a removed.
      expect(
        resolvedReturnConjuncts(G17_C5A_REMOVED, "evaluateC5").length,
        "R-C5-a removed"
      ).to.equal(1);
      // PROHIBITED 4 — R-C3-b present in source but neutralized to `true`.
      const neutralized = resolvedReturnConjuncts(
        G17_C3B_CONSTANT_TRUE,
        "evaluateC3"
      );
      expect(neutralized.length).to.equal(2);
      expect(
        neutralized.some((part) => isNeutralizedConjunct(part)),
        "bare constant"
      ).to.equal(true);
      // PROHIBITED 5 — R-C3-b folded into R-C3-a's own expression.
      const folded = resolvedReturnConjuncts(G17_C3B_FOLDED, "evaluateC3");
      expect(folded.length, "R-C3-b folded").to.equal(1);
      // PROHIBITED 6 — R-C3-b computed and then FORCED TRUE by `|| true`. It keeps two
      // operands and still carries every token the R-C3-b shape test looks for, so the
      // shape test alone passes it; the neutralization predicate is what refuses it.
      const disjunctive = resolvedReturnConjuncts(
        G17_C3B_DISJUNCTIVE_TRUE,
        "evaluateC3"
      );
      expect(disjunctive.length, "`|| true` operand count").to.equal(2);
      expect(
        disjunctive.some(
          (part) => /delta > 0n/.test(part) && !/tau === 0n/.test(part)
        ),
        "`|| true` still satisfies the R-C3-b shape test"
      ).to.equal(true);
      expect(
        disjunctive.some((part) => isNeutralizedConjunct(part)),
        "`|| true` neutralization DETECTED"
      ).to.equal(true);

      // And the two remaining compliant controls are ACCEPTED.
      expect(
        resolvedReturnConjuncts(G17_C1_COMPLIANT, "evaluateC1").length
      ).to.equal(2);
      expect(
        resolvedReturnConjuncts(G17_C5_COMPLIANT, "evaluateC5").length
      ).to.equal(2);
    });
  });

  describe("G-18 · the five type exports are ERASED", () => {
    it("the runtime namespace has exactly one own enumerable key", () => {
      expect(Object.keys(validityModule)).to.deep.equal([DOOR_NAME]);
      expect(Object.keys(validityModule).length).to.equal(1);
      expect(typeof validityModule.evaluateCandidateClauseValidity).to.equal(
        "function"
      );
      expect(validityModule.evaluateCandidateClauseValidity.length).to.equal(1);
      accountForGate("G-18");
    });

    it("LIVENESS · `Equals` discriminates, so the compile-time surface is not vacuous", () => {
      expect(_slotShape).to.equal(true);
      expect(_subjectShape).to.equal(true);
      expect(_clauseIdShape).to.equal(true);
      expect(_verdictsShape).to.equal(true);
      expect(_resultShape).to.equal(true);
      expect(_doorShape).to.equal(true);
      expect(_doorArity).to.equal(true);
      expect(_mIsNumber).to.equal(true);
      expect(_subjectCarriesNoM).to.equal(true);
      expect(_resultKeys).to.equal(true);
      expect(_verdictKeys).to.equal(true);
      expect(_negNarrowedUnion).to.equal(false);
      expect(_negWidenedResult).to.equal(false);
      expect(_negMWidth).to.equal(false);
      expect(_negPrimitive).to.equal(false);
    });
  });

  // ── package.json wiring, and V-14 across all three checkpoints ──────────────

  describe("package wiring", () => {
    it("appends this suite after all 63 pre-existing entries, changing nothing else", () => {
      // THE LOCATION AND ORDER ARE PINNED; THE TOTAL IS NOT. This suite is entry 64
      // at index 63, immediately after the CP2 suite and the CP1 suite before it.
      // A pinned total would be an assertion CP4 must break: `test:zk-indexer` gains
      // one entry at CP4 and again at CP6. CP1 and CP2 pin their own index and a
      // lower bound for exactly this reason, and CP3 follows them.
      const pkg = JSON.parse(fs.readFileSync(PACKAGE_PATH, "utf8"));
      const script: string = pkg.scripts["test:zk-indexer"];
      const files = script.split(/\s+/).filter((s) => s.endsWith(".ts"));

      expect(files.indexOf(THIS_SUITE_PATH)).to.equal(63);
      expect(files.filter((f) => f === THIS_SUITE_PATH).length).to.equal(1);
      expect(files[62]).to.equal(CP2_SUITE_PATH);
      expect(files[61]).to.equal(CP1_SUITE_PATH);
      expect(files.length).to.be.at.least(64);
      expect(new Set(files).size).to.equal(files.length);
      expect(script).to.not.contain("tests/reference");
      expect(
        script.startsWith("mocha -r ts-node/register --extensions ts")
      ).to.equal(true);
    });

    it("V-14 · all three B04 suites pin an index and a LOWER BOUND, never a total", () => {
      const expectedIndex: ReadonlyArray<readonly [string, number]> = [
        [CP1_SUITE_PATH, 61],
        [CP2_SUITE_PATH, 62],
        [THIS_SUITE_PATH, 63],
      ];
      for (const [suitePath, index] of expectedIndex) {
        const source = fs.readFileSync(suitePath, "utf8");
        expect(
          new RegExp(
            `expect\\(files\\.indexOf\\(THIS_SUITE_PATH\\)\\)\\.to\\.equal\\(${index}\\)`
          ).test(source),
          `${suitePath} pins index ${index}`
        ).to.equal(true);
        expect(
          /expect\(files\.length\)\.to\.be\.at\.least\(\d+\)/.test(source),
          `${suitePath} pins a lower bound`
        ).to.equal(true);
        expect(
          /expect\(files\.length\)\.to\.equal\(/.test(source),
          `${suitePath} pins an exact total`
        ).to.equal(false);
      }
    });
  });

  // ── CP3 accounting ──────────────────────────────────────────────────────────

  describe("CP3 accounting", () => {
    it("exercised every one of the 20 corpus rows three ways", () => {
      expect(CORPUS.length).to.equal(20);
      expect(new Set(CORPUS.map((r) => r.id)).size).to.equal(20);
      expect(corpusRowsPinned).to.equal(20);
      expect(corpusRowsDifferentiated).to.equal(20);
      expect(corpusRowsReExpressed).to.equal(20);
      expect(gridPointsCompared).to.equal(2592);
    });

    it("accounted for all 28 adversarial cases, 18 value and 10 structural", () => {
      const valueTier = Array.from({ length: 18 }, (_v, i) => `A-${i + 1}`);
      const structuralTier = Array.from(
        { length: 10 },
        (_v, i) => `A-${i + 19}`
      );
      expect(valueTier.length).to.equal(18);
      expect(structuralTier.length).to.equal(10);
      expect(valueTier.length + structuralTier.length).to.equal(28);
      expect([...adversarialCasesExercised].sort()).to.deep.equal(
        [...valueTier, ...structuralTier].sort()
      );
      expect(adversarialCasesExercised.size).to.equal(28);
    });

    it("exercised all 18 structural gates G-1..G-18", () => {
      const gates = Array.from({ length: 18 }, (_v, i) => `G-${i + 1}`);
      expect([...structuralGatesExercised].sort()).to.deep.equal(
        [...gates].sort()
      );
      expect(structuralGatesExercised.size).to.equal(18);
    });

    it("reports the CP3 counters", () => {
      const register = [
        `CP3_CORPUS_ROWS_PINNED: ${corpusRowsPinned}`,
        `CP3_CORPUS_ROWS_DIFFERENTIATED: ${corpusRowsDifferentiated}`,
        `CP3_CORPUS_ROWS_RE_EXPRESSED: ${corpusRowsReExpressed}`,
        `CP3_GRID_POINT_COUNT: ${gridPointsCompared}`,
        `CP3_ADVERSARIAL_CASES: ${adversarialCasesExercised.size}`,
        `CP3_STRUCTURAL_GATES: ${structuralGatesExercised.size}`,
        `CP3_VALUE_EXPORT_COUNT: ${Object.keys(validityModule).length}`,
        `CP3_TYPE_EXPORT_COUNT: ${
          exportedDeclarations(VALIDITY_SOURCE).types.length
        }`,
        `CP3_PUBLIC_EXPORT_COUNT: ${
          Object.keys(validityModule).length +
          exportedDeclarations(VALIDITY_SOURCE).types.length
        }`,
        `CP3_PRIVATE_HELPER_COUNT: ${PRIVATE_HELPERS.length}`,
        `CP3_REFUSAL_IDENTITY_COUNT: 0`,
        `CP3_IMPORTED_MODULE_COUNT: ${
          moduleSpecifiers(VALIDITY_SOURCE).length
        }`,
        `CP3_IMPORTED_SYMBOL_COUNT: ${
          namedImportsFrom(VALIDITY_SOURCE, "./constants").length
        }`,
      ].join("\n      ");
      // eslint-disable-next-line no-console
      console.log(`      ${register}`);
      expect(register).to.contain("CP3_PUBLIC_EXPORT_COUNT: 6");
      expect(register).to.contain("CP3_ADVERSARIAL_CASES: 28");
      expect(register).to.contain("CP3_STRUCTURAL_GATES: 18");
      expect(register).to.contain("CP3_GRID_POINT_COUNT: 2592");
    });
  });
});
