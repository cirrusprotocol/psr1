// PSR-1 Lite V1 — B04-CP2 production schedule conformance.
//
// The one CP2 suite. Its subject is `lib/psr1/schedule.ts` — the frozen
// normalization relation `N_t` (NEM §6.1, STEPS 1-7), its two frozen refusals, and
// the EB-2 stage composition (NEM §12.2) — and nothing else. No C1-C6 validity, no
// atom encoding, no terminal value, no leaf commitment, no digest, no nullifier, no
// tree, no BIND, no delivery, no circuit, no witness and no on-chain behaviour is
// exercised here, because none of it is CP2's.
//
// ORACLE HIERARCHY, STATED ONCE — THE THREE LAYERS ARE NEVER CONFLATED
//
//   literals written out in THIS file      FROZEN SEMANTIC EXPECTATION. Every row's
//                                          expected outcome, `g0'` and both slots are
//                                          hand-transcribed from NEM §6.1/§6.2/§6.4/
//                                          §6.5 and §12.2 with the authority cited.
//                                          They are NEVER computed.
//   tests/reference/psr1_v1/{successor_normalization,consumed_successor_stages}.ts
//                                          NON-PRODUCTION CONFORMANCE REFERENCE. A
//                                          separately written reading of the same
//                                          frozen text: it coalesces by a linear scan
//                                          over freshly constructed groups where
//                                          production uses a keyed accumulation.
//   the per-rule re-expressions below      O-3. Each frozen rule restated in a shape
//                                          different from BOTH bodies. They are a set
//                                          of per-rule assertions, NOT a fourth
//                                          evaluator: no function here returns a
//                                          `ScheduleResult`.
//   lib/psr1/**                            SUBJECT UNDER TEST, never its own oracle.
//                                          No expected value in this file is obtained
//                                          by calling it.
//
// THE INSUFFICIENCY STANDARD. A green test that would also pass a plausible incorrect
// implementation is insufficient. Five frozen properties of CP2 are VALUE-INVISIBLE —
// every admitted input yields byte-identical results under the correct and the wrong
// reading — and for those, and only those, the gate is STRUCTURAL:
//
//   STEP 3 BEFORE STEP 5            sort-then-group-adjacent is value-equivalent
//   PADDING FOLDED THROUGH STEP 1   the two paths are numerically identical
//   K vs N_OUT (both = 2)           substituting one for the other changes no byte
//   IDENTITY DERIVED AND DISCARDED  an ignored computation has no output signature
//   ERASED TYPE EXPORTS             types vanish; `Object.keys` cannot see them
//
// A structural gate never asserts a value, and a value gate is never credited with
// proving a structural property. Every structural gate is a pure function over a
// source string, exercised against SYNTHETIC prohibited AND SYNTHETIC compliant input
// in the liveness section. NO REPOSITORY FILE IS EVER MUTATED TO RUN A CONTROL, and a
// guard that rejects the real production surface is a DEFECT IN THE GUARD.

import * as fs from "fs";
import { expect } from "chai";

import * as scheduleModule from "../lib/psr1/schedule";
import {
  CanonicalKnotSlot,
  CanonicalScheduleK2,
  ConsumedOpeningK2,
  ConsumedSuccessorStageResult,
  ProposedSuccessorConstruction,
  ScheduleKnot,
  ScheduleResult,
  ScheduleStep1Wrap,
  ScheduleStep6MergeCap,
  constructSuccessorSchedule,
  normalizeConsumedThenConstructSuccessor,
} from "../lib/psr1/schedule";
import { PSR1_LITE_V1_K, PSR1_V1_V_MAX } from "../lib/psr1/constants";
import { constructSuccessorSchedule as referenceConstructSuccessorSchedule } from "./reference/psr1_v1/successor_normalization";
import { normalizeConsumedThenConstructSuccessor as referenceNormalizeConsumedThenConstructSuccessor } from "./reference/psr1_v1/consumed_successor_stages";

const SCHEDULE_PATH = "lib/psr1/schedule.ts";
const THIS_SUITE_PATH = "tests/psr1_production_schedule.ts";
const PACKAGE_PATH = "package.json";

/** Read once: every source guard below reads the module AS IT EXISTS ON DISK. */
const SCHEDULE_SOURCE = fs.readFileSync(SCHEDULE_PATH, "utf8");

// ── Authority numerals, written out here and never imported as expectations ────

/** V_MAX = 2^64 - 1. Corrected NEM §6.2 (A-T3). The suite's own literal. */
const ORACLE_V_MAX = 18446744073709551615n;

/** K = 2 — the frozen canonical schedule slot width, NEM §6.1 STEPS 6-7. */
const ORACLE_K = 2n;

/**
 * T_SCHED_MAX = 2^64 - 1 — C2's bound, written out here ONLY to construct A-17's
 * anti-gate vector. CP2 neither reads nor enforces it; that is gate 23's assertion.
 */
const ORACLE_T_SCHED_MAX = 18446744073709551615n;

/** The slot context every row below is evaluated at, unless stated otherwise. */
const T = 1000n;

// ── Gate 24, part A · the ERASED type surface, asserted at COMPILE TIME ────────
//
// The nine type exports are ERASED, so `Object.keys` cannot see them: it cannot count
// the nine, reject a tenth, or pin either union's exact membership. A narrowed
// `ScheduleResult` is invisible to every runtime witness set. The surface is therefore
// asserted structurally at compile time, with the shapes written out INDEPENDENTLY
// here, and again over source in the export-declaration scan further below.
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

interface ExpectedScheduleKnot {
  readonly tau: bigint;
  readonly delta: bigint;
}

interface ExpectedCanonicalKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

interface ExpectedCanonicalScheduleK2 {
  readonly outcome: "SUCCESS_CANONICAL_K2";
  readonly g0Prime: bigint;
  readonly slots: readonly [
    ExpectedCanonicalKnotSlot,
    ExpectedCanonicalKnotSlot
  ];
}

interface ExpectedScheduleStep1Wrap {
  readonly outcome: "N_T_STEP1_WRAP";
}

interface ExpectedScheduleStep6MergeCap {
  readonly outcome: "N_T_STEP6_MERGE_CAP";
}

type ExpectedScheduleResult =
  | ExpectedCanonicalScheduleK2
  | ExpectedScheduleStep1Wrap
  | ExpectedScheduleStep6MergeCap;

interface ExpectedConsumedOpeningK2 {
  readonly g0: bigint;
  readonly slots: readonly [ExpectedScheduleKnot, ExpectedScheduleKnot];
}

interface ExpectedProposedSuccessorConstruction {
  readonly g0: bigint;
  readonly contributions: readonly ExpectedScheduleKnot[];
}

type ExpectedConsumedSuccessorStageResult =
  | {
      readonly outcome: "CONSUMED_STAGE_REFUSED";
      readonly consumedStage:
        | ExpectedScheduleStep1Wrap
        | ExpectedScheduleStep6MergeCap;
    }
  | {
      readonly outcome: "BOTH_STAGES_EVALUATED";
      readonly consumedStage: ExpectedCanonicalScheduleK2;
      readonly successorStage: ExpectedScheduleResult;
    };

/* eslint-disable @typescript-eslint/no-unused-vars */

// The nine exported types, each structurally equal to its independently written shape.
const _type1: Equals<ScheduleKnot, ExpectedScheduleKnot> = true;
const _type2: Equals<CanonicalKnotSlot, ExpectedCanonicalKnotSlot> = true;
const _type3: Equals<CanonicalScheduleK2, ExpectedCanonicalScheduleK2> = true;
const _type4: Equals<ScheduleStep1Wrap, ExpectedScheduleStep1Wrap> = true;
const _type5: Equals<ScheduleStep6MergeCap, ExpectedScheduleStep6MergeCap> =
  true;
const _type6: Equals<ScheduleResult, ExpectedScheduleResult> = true;
const _type7: Equals<ConsumedOpeningK2, ExpectedConsumedOpeningK2> = true;
const _type8: Equals<
  ProposedSuccessorConstruction,
  ExpectedProposedSuccessorConstruction
> = true;
const _type9: Equals<
  ConsumedSuccessorStageResult,
  ExpectedConsumedSuccessorStageResult
> = true;

// `ScheduleResult` is EXACTLY the three-member union — no wider and NO NARROWER.
const _resultNotNarrower: Equals<
  ScheduleResult,
  ExpectedCanonicalScheduleK2 | ExpectedScheduleStep1Wrap
> = false;
const _resultNotWider: Equals<
  ScheduleResult,
  ExpectedScheduleResult | { readonly outcome: "N_T_STEP_FOURTH" }
> = false;

// `ConsumedSuccessorStageResult` is EXACTLY the two arms, with `successorStage`
// ABSENT from the refusal arm — not optional, not `undefined`, not present.
const _refusalArmCarriesNoSuccessorStage: Equals<
  ConsumedSuccessorStageResult,
  | {
      readonly outcome: "CONSUMED_STAGE_REFUSED";
      readonly consumedStage:
        | ExpectedScheduleStep1Wrap
        | ExpectedScheduleStep6MergeCap;
      readonly successorStage: ExpectedScheduleResult;
    }
  | {
      readonly outcome: "BOTH_STAGES_EVALUATED";
      readonly consumedStage: ExpectedCanonicalScheduleK2;
      readonly successorStage: ExpectedScheduleResult;
    }
> = false;

// Both public function signatures, parameters and return type, asserted exactly.
type ExpectedConstructSuccessorSchedule = (
  g0: bigint,
  contributions: readonly ExpectedScheduleKnot[],
  t: bigint
) => ExpectedScheduleResult;

type ExpectedNormalizeConsumedThenConstructSuccessor = (
  consumed: ExpectedConsumedOpeningK2,
  successor: ExpectedProposedSuccessorConstruction,
  t: bigint
) => ExpectedConsumedSuccessorStageResult;

const _signature1: Equals<
  typeof constructSuccessorSchedule,
  ExpectedConstructSuccessorSchedule
> = true;
const _signature2: Equals<
  typeof normalizeConsumedThenConstructSuccessor,
  ExpectedNormalizeConsumedThenConstructSuccessor
> = true;

// Compile-time liveness: `Equals` DISCRIMINATES. If it collapsed to `true` the eleven
// assertions above would be vacuous, so a wrong signature is pinned as `false` here.
const _signatureGateIsLive: Equals<
  typeof constructSuccessorSchedule,
  (
    g0: bigint,
    contributions: readonly ExpectedScheduleKnot[]
  ) => ExpectedScheduleResult
> = false;

/* eslint-enable @typescript-eslint/no-unused-vars */

// ── One tokenizer, three views — the basis of every bounded source guard ───────
//
// A DEPENDENCY, a DECLARATION and a MENTION are three different things, and a guard
// that cannot tell them apart is either vacuous or wrong. The tokenizer removes
// comments and lifts every string literal out of the code. That is what lets each
// guard be exercised against synthetic source strings without those probes being
// mistaken for this suite's own dependencies: a quote inside a probe literal is never
// a top-level literal, so it can never forge an import specifier.
//
// A TEMPLATE LITERAL IS NOT INERT. Its static text is prose, but every `${ ... }`
// interpolation is EXECUTABLE JAVASCRIPT, so a forbidden construction hidden there
// must stay visible. A template is therefore split: static text becomes literal
// chunks, interpolation bodies are retained as CODE. This is a bounded lexical split,
// not a TypeScript parser.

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
 * Comments and string CONTENTS removed: what the source actually executes.
 *
 * Each literal collapses to an empty `""` rather than to its positional marker, so
 * the marker's own digits can never be mistaken for a numeric literal by the
 * capacity-numeral guard.
 */
function codeWithoutLiterals(src: string): string {
  return tokenize(src).code.replace(/\x00\d+\x00/g, '""');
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

/** Every identifier introduced by a function, class, const, let or var declaration. */
function declaredNames(src: string): string[] {
  const code = codeWithoutLiterals(src);
  const names: string[] = [];
  const patterns = [
    /\b(?:function|class)\s+([A-Za-z_$][\w$]*)/g,
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)/g,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) names.push(m[1]);
  }
  return names;
}

/** Occurrences of an identifier as a whole word, in the executable code. */
function identifierOccurrences(code: string, name: string): number {
  const matches = code.match(new RegExp(`\\b${name}\\b`, "g"));
  return matches === null ? 0 : matches.length;
}

/**
 * The body of `function <name>(...)`, braces included, read from an already prepared
 * view of the source (with or without literal contents, both comment-free).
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

interface DeclaredSignature {
  found: boolean;
  params: string[];
  returnType: string;
  hasRest: boolean;
  hasDefault: boolean;
  hasOptional: boolean;
}

/**
 * The declared call surface of `function <name>(...)`.
 *
 * `Function.length` stops counting at the first rest or defaulted parameter, so a
 * fourth control channel would be invisible to it. The DECLARATION is read instead.
 */
function declaredSignature(src: string, name: string): DeclaredSignature {
  const code = codeWithoutLiterals(src);
  const params = declaredParameters(code, name);
  const start = new RegExp(`\\bfunction\\s+${name}\\s*\\(`).exec(code);
  if (start === null)
    return {
      found: false,
      params: [],
      returnType: "",
      hasRest: false,
      hasDefault: false,
      hasOptional: false,
    };

  const body = functionBodyIn(code, name);
  const bodyAt = body === "" ? -1 : code.indexOf(body, start.index);
  const closingParen = code.lastIndexOf(
    ")",
    bodyAt === -1 ? code.length : bodyAt
  );
  const annotation = bodyAt === -1 ? "" : code.slice(closingParen + 1, bodyAt);
  const colon = annotation.indexOf(":");

  return {
    found: true,
    params,
    returnType:
      colon === -1 ? "" : normalizeSpacing(annotation.slice(colon + 1)),
    hasRest: params.some((p) => p.startsWith("...")),
    hasDefault: params.some((p) => /(^|[^=!<>])=(?![=>])/.test(p)),
    hasOptional: params.some((p) => /^[A-Za-z_$][\w$]*\s*\?/.test(p)),
  };
}

// ── BOUNDED GUARD 1 · production / test-tree separation (gate 11) ─────────────

const FORBIDDEN_TEST_TREE_REFERENCES: readonly string[] = [
  "tests/",
  "tests/reference",
  "tests/fixtures",
  "reference/psr1_v1",
  "schedule_vectors",
];

/** Test-tree references present in `src` as a dependency or a path literal. */
function crossBoundaryOffenders(src: string): string[] {
  const code = codeWithLiterals(src);
  return FORBIDDEN_TEST_TREE_REFERENCES.filter((f) => code.includes(f));
}

const FILESYSTEM_TOKENS: readonly string[] = [
  "readFileSync",
  "readFile",
  "createReadStream",
  "JSON.parse",
];

/** Runtime file-read mechanisms present in `src`. */
function fileReadOffenders(src: string): string[] {
  const code = codeWithoutLiterals(src);
  const offenders = FILESYSTEM_TOKENS.filter((token) => code.includes(token));
  for (const spec of moduleSpecifiers(src)) {
    if (spec === "fs" || spec === "path" || spec.startsWith("fs/"))
      offenders.push(`import ${spec}`);
  }
  return offenders;
}

// ── BOUNDED GUARD 2 · the identity guard (gate 21, A-13) ──────────────────────
//
// CP2 computes no identity, and the guard is NEGATIVE AND STRUCTURAL rather than a
// credential: `schedule.ts` imports neither `./hfold` nor `./fr`, so no identity is
// derivable inside it at all; it names no digest, hash, Fr-encode, byte or hex
// routine; it exports no identity form; and no function takes a NORMALIZATION RESULT
// as a parameter, so there is no post-normalization identity path to expose.
//
// Consuming an intermediate is NOT itself the defect — STEP 7's own frozen input
// state is `(ordered survivors, g0')`. The defect is a DERIVATION, and its two
// halves are refuted separately: no derivation routine exists anywhere in the module,
// and no result type is ever an input.

const FORBIDDEN_IDENTITY_TOKENS: ReadonlyArray<{
  role: string;
  token: string;
}> = [
  { role: "H_FOLD kernel", token: "hFold" },
  { role: "H_FOLD kernel", token: "H_FOLD" },
  { role: "H_FOLD kernel", token: "initPsr1HFold" },
  { role: "permutation primitive", token: "poseidon" },
  { role: "digest", token: "digest" },
  { role: "digest", token: "hash" },
  { role: "digest", token: "keccak" },
  { role: "digest", token: "sha256" },
  { role: "digest", token: "blake" },
  { role: "commitment", token: "commit" },
  { role: "commitment", token: "commitment" },
  { role: "nullifier identity", token: "nullifier" },
  { role: "Fr admission", token: "assertCanonicalFr" },
  { role: "Fr admission", token: "isCanonicalFr" },
  { role: "Fr admission", token: "frFromU64" },
  { role: "Fr admission", token: "frFromU128" },
  { role: "byte / hex form", token: "frToBytes32BE" },
  { role: "byte / hex form", token: "frFromBytes32BE" },
  { role: "byte / hex form", token: "toBytes" },
  { role: "byte / hex form", token: "fromBytes" },
  { role: "byte / hex form", token: "toHex" },
  { role: "byte / hex form", token: "fromHex" },
  { role: "byte / hex form", token: "Buffer" },
];

const FORBIDDEN_IDENTITY_MODULES: readonly string[] = [
  "hfold",
  "/fr",
  "poseidon",
  "crypto",
  "zk_indexer",
  "zk_prover",
  "incremental_tree",
];

/** Parameter tokens that would make a normalization RESULT the input of a call. */
const FORBIDDEN_DERIVATION_INPUTS: readonly string[] = [
  "consumedStage",
  "successorStage",
  "CanonicalScheduleK2",
  "ScheduleResult",
  "ConsumedSuccessorStageResult",
];

/** Every identity-derivation route present in `src`. Empty means none exists. */
function identityOffenders(src: string): string[] {
  const code = codeWithoutLiterals(src);
  const offenders: string[] = [];

  for (const { role, token } of FORBIDDEN_IDENTITY_TOKENS) {
    if (new RegExp(`\\b${token}\\b`, "i").test(code))
      offenders.push(`${token} (${role})`);
  }
  for (const spec of moduleSpecifiers(src)) {
    for (const forbidden of FORBIDDEN_IDENTITY_MODULES) {
      if (spec.toLowerCase().includes(forbidden))
        offenders.push(`import ${spec} (identity source)`);
    }
  }
  for (const name of declaredNames(src)) {
    for (const parameter of declaredParameters(code, name)) {
      for (const forbidden of FORBIDDEN_DERIVATION_INPUTS) {
        if (new RegExp(`\\b${forbidden}\\b`).test(parameter))
          offenders.push(
            `${name}(${parameter}) (normalization result as input)`
          );
      }
    }
  }
  return offenders;
}

// ── BOUNDED GUARD 3 · STEP semantics, identity and order (gate 22, A-14) ──────
//
// STEP 3 BEFORE STEP 5 is value-invisible, so no output comparison can gate it, and
// two weaker gates are rejected explicitly. COMMENT ORDER IS NOT THE GATE: a kernel
// can hold every `// STEP n` comment in correct order while sorting under the STEP-3
// anchor. NAMES PLUS CALL ORDER ARE NOT THE GATE EITHER: a kernel can call
// `step3CoalesceEqualTau` and `step5SortAscending` in the right order while
// implementing THE SORT INSIDE the first and THE COALESCE INSIDE the second.
// Identifiers are not evidence about bodies. THE GATE BINDS STEP SEMANTICS TO STEP
// IDENTITY TO STEP ORDER, and the two prohibited controls below keep every comment
// correctly ordered so that comments are proved irrelevant to it.

const STEP_HELPERS: readonly string[] = [
  "step1MatureFold",
  "step2RetainFuture",
  "step3CoalesceEqualTau",
  "step4DropZero",
  "step5SortAscending",
  "step6CapacityCheck",
  "step7PadToK",
];

const KERNEL_NAME = "runNtSteps";

/** A relational comparison with a `tau` on either side of it. */
const RELATIONAL_TAU =
  /(\.tau\s*(?:<=|>=|<|>))|((?:<=|>=|<|>)\s*[A-Za-z_$][\w$]*\.tau)/;

function countMatches(body: string, re: RegExp): number {
  const found = body.match(re);
  return found === null ? 0 : found.length;
}

/**
 * STEP 3's required body shape: KEYED EQUAL-`τ` ACCUMULATION.
 *
 * Equality is a MAP KEY, never a compare. A body needing a relational `tau` compare
 * is not coalescing, and a body holding a sort or a comparator is STEP 5's.
 */
function stepThreeBodyOffenders(body: string): string[] {
  const offenders: string[] = [];
  if (body === "") return ["step3CoalesceEqualTau is not declared"];
  if (countMatches(body, /new Map\b/g) !== 1)
    offenders.push("not exactly one Map construction");
  if (!/\.get\(/.test(body)) offenders.push("no keyed .get( read");
  if (!/\.set\(/.test(body)) offenders.push("no keyed .set( accumulation");
  if (!/\+\s*[A-Za-z_$][\w$]*\.delta\b/.test(body))
    offenders.push("no exact bigint delta addition");
  if (/\.sort\(/.test(body)) offenders.push("contains a .sort( call");
  if (RELATIONAL_TAU.test(body))
    offenders.push("contains a relational tau comparison");
  if (/-1/.test(body)) offenders.push("contains a comparator return value");
  return offenders;
}

/**
 * STEP 5's required body shape: ASCENDING-BY-`τ` ORDERING.
 *
 * Exactly one `.sort(` on a FRESH COPY, an explicit two-argument comparator reading
 * ONLY `.tau` and returning the NUMBER -1, 0 or 1. `a.tau - b.tau` is forbidden
 * outright: it is a bigint, and `Array.prototype.sort` applies `ToNumber` to the
 * comparator's result, which THROWS on a bigint. A body summing deltas is not sorting.
 */
function stepFiveBodyOffenders(body: string): string[] {
  const offenders: string[] = [];
  if (body === "") return ["step5SortAscending is not declared"];
  if (countMatches(body, /\.sort\(/g) !== 1)
    offenders.push("not exactly one .sort( call");
  if (!/\.slice\(\s*\)|\[\s*\.\.\./.test(body))
    offenders.push("the sort is not applied to a fresh copy");
  if (
    !/\.sort\(\s*\(\s*[A-Za-z_$][\w$]*\s*,\s*[A-Za-z_$][\w$]*\s*\)\s*=>/.test(
      body
    )
  )
    offenders.push("no explicit two-argument comparator");
  if (!RELATIONAL_TAU.test(body))
    offenders.push("the comparator does not compare tau relationally");
  if (!/\?\s*-1\s*:/.test(body) || !/\?\s*1\s*:\s*0/.test(body))
    offenders.push("the comparator does not return the NUMBER -1, 0 or 1");
  if (/\.tau\s*-/.test(body))
    offenders.push("contains the forbidden a.tau - b.tau comparator form");
  if (/new Map\b/.test(body)) offenders.push("contains a Map construction");
  if (/\.get\(|\.set\(/.test(body))
    offenders.push("contains a .get / .set accumulation");
  if (/\.delta\b/.test(body)) offenders.push("reads or adds a delta value");
  return offenders;
}

/** The step-helper call identifiers inside a kernel body, in SOURCE ORDER. */
function stepCallSequence(kernelBody: string): string[] {
  const hits: Array<{ name: string; index: number }> = [];
  for (const name of STEP_HELPERS) {
    const re = new RegExp(`\\b${name}\\s*\\(`, "g");
    let m: RegExpExecArray | null;
    while ((m = re.exec(kernelBody)) !== null)
      hits.push({ name, index: m.index });
  }
  return hits.sort((a, b) => a.index - b.index).map((hit) => hit.name);
}

// ── BOUNDED GUARD 4 · symbol, role and refusal siting (gate 23, A-12/A-16/A-17)
//
// K, N_IN and N_OUT are three axes whose numerals coincide, so NO VALUE TEST CAN
// SEPARATE THEM: substituting `PSR1_V1_N_OUT` for `PSR1_LITE_V1_K` in the STEP-6
// capacity test or the STEP-7 pad width produces BYTE-IDENTICAL results on every
// input. The separation is enforced on the SYMBOL AND ITS ROLE, over source, never on
// the number. A LOCAL LITERAL `2` IS NOT AN ESCAPE: K has one declaration site.

const ALLOWED_CONSTANTS_MODULE = "./constants";

const AUTHORIZED_CONSTANT_IMPORTS: readonly string[] = [
  "PSR1_LITE_V1_K",
  "PSR1_V1_V_MAX",
];

const FORBIDDEN_SYMBOLS: ReadonlyArray<{ role: string; token: string }> = [
  { role: "transition fan-out, not a schedule width", token: "PSR1_V1_N_OUT" },
  { role: "transition fan-in, not a schedule property", token: "N_IN" },
  { role: "C2's bound — CP3's, not CP2's", token: "PSR1_V1_T_SCHED_MAX" },
  { role: "C2's bound — CP3's, not CP2's", token: "T_SCHED_MAX" },
  { role: "C6's domain vector — CP3's", token: "PSR1_V1_D_V1" },
  { role: "later-validity verdict", token: "isValid" },
  { role: "later-validity verdict", token: "validity" },
  { role: "C5's terminal face — CP5's", token: "terminalValue" },
  { role: "CP5's zero-face class", token: "zeroFace" },
  { role: "CP5's positive output count", token: "nOutPos" },
  { role: "derived m — never supplied", token: "derivedM" },
];

/** Forbidden later-checkpoint or wrong-role symbols present in `src` as code. */
function forbiddenSymbolOffenders(src: string): string[] {
  const code = codeWithoutLiterals(src);
  const offenders: string[] = [];
  for (const { role, token } of FORBIDDEN_SYMBOLS) {
    if (new RegExp(`\\b${token}\\b`).test(code))
      offenders.push(`${token} (${role})`);
  }
  return offenders;
}

/**
 * Occurrences of the numeral 2 as a VALUE in `src`.
 *
 * Anchored so that `K2` in a type name, `step2RetainFuture` in an identifier and the
 * `2` inside a longer numeral are all left alone: only a standalone `2` or `2n` is a
 * second declaration site for K.
 */
function literalTwoOffenders(src: string): string[] {
  const code = codeWithoutLiterals(src);
  const found = code.match(/(?<![A-Za-z0-9_$.])2n?(?![A-Za-z0-9_$])/g);
  return found === null ? [] : found;
}

/** A second declaration of the capacity numeral under any spelling. */
function secondCapacityDeclarationOffenders(src: string): string[] {
  const code = codeWithoutLiterals(src);
  const offenders: string[] = [];
  for (const name of ["K", "PSR1_LITE_V1_K", "SCHEDULE_WIDTH", "SLOT_COUNT"]) {
    if (
      new RegExp(`\\b(?:const|let|var|function|class)\\s+${name}\\b`).test(code)
    )
      offenders.push(name);
  }
  return offenders;
}

const FROZEN_REFUSAL_IDENTITIES: readonly string[] = [
  "N_T_STEP1_WRAP",
  "N_T_STEP6_MERGE_CAP",
];

/** Construction sites `{ outcome: "<identity>" }` of one frozen refusal identity. */
function refusalConstructionSites(src: string, identity: string): number {
  const view = codeWithLiterals(src);
  return countMatches(
    view,
    new RegExp(`\\{\\s*outcome:\\s*"${identity}"\\s*\\}`, "g")
  );
}

/** Every textual occurrence of one frozen refusal identity, in code. */
function refusalMentions(src: string, identity: string): number {
  return countMatches(codeWithLiterals(src), new RegExp(`"${identity}"`, "g"));
}

/**
 * Input-shape / type / arity / arrayness / negativity checks present in `src`.
 *
 * NONE may exist: out-of-domain calls are outside the semantic conformance result
 * contract, no runtime domain guard is added, and a frozen refusal identity may never
 * be minted by one. Measuring the survivor count with `.length` at STEP 6 is the
 * frozen capacity test, not an arrayness check, and is deliberately not listed.
 */
const MISUSE_CHECK_TOKENS: readonly string[] = [
  "typeof",
  "instanceof",
  "isArray",
  "isInteger",
  "isNaN",
  "isFinite",
  "arguments",
  "< 0n",
  "<0n",
];

function misuseCheckOffenders(source: string): string[] {
  const code = codeWithoutLiterals(source);
  return MISUSE_CHECK_TOKENS.filter((token) => code.includes(token));
}

// ── BOUNDED GUARD 5 · the exported declaration surface (gate 24, A-18) ────────

interface ExportSurface {
  types: string[];
  values: string[];
  forbiddenForms: string[];
}

function exportedDeclarations(src: string): ExportSurface {
  const code = codeWithoutLiterals(src);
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

// ── SYNTHETIC LIVENESS FIXTURES — in memory, never a repository file ──────────
//
// Every control below is a string. NO REPOSITORY FILE IS EVER MUTATED TO RUN ONE, and
// each structural gate is exercised in BOTH directions: the compliant shape must be
// ACCEPTED and the prohibited shape must be DETECTED. A guard that rejected the real
// production surface would be a defect in the guard, not in production.

const SYNTHETIC_STEP3_KEYED_BODY = [
  "{",
  "  const totalByTau = new Map();",
  "  for (const knot of retained) {",
  "    const running = totalByTau.get(knot.tau);",
  "    totalByTau.set(",
  "      knot.tau,",
  "      running === undefined ? knot.delta : running + knot.delta",
  "    );",
  "  }",
  "  const grouped = [];",
  "  for (const entry of totalByTau)",
  "    grouped.push({ tau: entry[0], delta: entry[1] });",
  "  return grouped;",
  "}",
].join("\n");

const SYNTHETIC_STEP5_SORT_BODY = [
  "{",
  "  const ordered = survivors.slice();",
  "  ordered.sort((left, right) =>",
  "    left.tau < right.tau ? -1 : left.tau > right.tau ? 1 : 0",
  "  );",
  "  return ordered;",
  "}",
].join("\n");

/**
 * A synthetic kernel module, assembled from the two constrained bodies and one call
 * order. Every `// STEP n` comment stays in correct ascending 1..7 order in EVERY
 * variant, which is exactly what proves comments are irrelevant to gate 22.
 */
function syntheticKernelModule(options: {
  step3Body: string;
  step5Body: string;
  callOrder: "FROZEN" | "STEP5_BEFORE_STEP3";
}): string {
  const frozenCalls = [
    "  // STEP 1",
    "  const matured = step1MatureFold(g0, knots, t);",
    '  if ("outcome" in matured) return matured;',
    "  // STEP 2",
    "  const retained = step2RetainFuture(knots, t);",
    "  // STEP 3",
    "  const grouped = step3CoalesceEqualTau(retained);",
    "  // STEP 4",
    "  const survivors = step4DropZero(grouped);",
    "  // STEP 5",
    "  const ordered = step5SortAscending(survivors);",
  ];
  const swappedCalls = [
    "  // STEP 1",
    "  const matured = step1MatureFold(g0, knots, t);",
    '  if ("outcome" in matured) return matured;',
    "  // STEP 2",
    "  const retained = step2RetainFuture(knots, t);",
    "  // STEP 3",
    "  const sortedFirst = step5SortAscending(retained);",
    "  // STEP 4",
    "  const survivors = step4DropZero(sortedFirst);",
    "  // STEP 5",
    "  const ordered = step3CoalesceEqualTau(survivors);",
  ];
  return [
    'import { PSR1_LITE_V1_K, PSR1_V1_V_MAX } from "./constants";',
    "function step1MatureFold(g0, knots, t) {",
    "  let matured = g0;",
    "  for (const knot of knots) {",
    "    if (knot.tau <= t) matured += knot.delta;",
    "  }",
    '  if (matured > PSR1_V1_V_MAX) return { outcome: "N_T_STEP1_WRAP" };',
    "  return { g0Prime: matured };",
    "}",
    "function step2RetainFuture(knots, t) {",
    "  const retained = [];",
    "  for (const knot of knots) {",
    "    if (knot.tau > t && knot.delta > 0n)",
    "      retained.push({ tau: knot.tau, delta: knot.delta });",
    "  }",
    "  return retained;",
    "}",
    `function step3CoalesceEqualTau(retained) ${options.step3Body}`,
    "function step4DropZero(grouped) {",
    "  const survivors = [];",
    "  for (const knot of grouped) {",
    "    if (knot.delta !== 0n) survivors.push(knot);",
    "  }",
    "  return survivors;",
    "}",
    `function step5SortAscending(survivors) ${options.step5Body}`,
    "function step6CapacityCheck(ordered) {",
    "  if (BigInt(ordered.length) > PSR1_LITE_V1_K)",
    '    return { outcome: "N_T_STEP6_MERGE_CAP" };',
    "  return undefined;",
    "}",
    "function step7PadToK(g0Prime, ordered) {",
    "  const slots = [];",
    "  for (const survivor of ordered)",
    "    slots.push({ tau: survivor.tau, delta: survivor.delta });",
    "  while (BigInt(slots.length) < PSR1_LITE_V1_K)",
    "    slots.push({ tau: 0n, delta: 0n });",
    '  return { outcome: "SUCCESS_CANONICAL_K2", g0Prime, slots: [slots[0], slots[1]] };',
    "}",
    "function runNtSteps(g0, knots, t) {",
    ...(options.callOrder === "FROZEN" ? frozenCalls : swappedCalls),
    "  // STEP 6",
    "  const overCapacity = step6CapacityCheck(ordered);",
    "  if (overCapacity !== undefined) return overCapacity;",
    "  // STEP 7",
    "  return step7PadToK(matured.g0Prime, ordered);",
    "}",
  ].join("\n");
}

/** COMPLIANT: correct bodies, frozen call order. */
const SYNTHETIC_COMPLIANT_KERNEL = syntheticKernelModule({
  step3Body: SYNTHETIC_STEP3_KEYED_BODY,
  step5Body: SYNTHETIC_STEP5_SORT_BODY,
  callOrder: "FROZEN",
});

/** PROHIBITED: correct bodies, STEP 5 CALLED BEFORE STEP 3. Comments still 1..7. */
const SYNTHETIC_REORDERED_KERNEL = syntheticKernelModule({
  step3Body: SYNTHETIC_STEP3_KEYED_BODY,
  step5Body: SYNTHETIC_STEP5_SORT_BODY,
  callOrder: "STEP5_BEFORE_STEP3",
});

/** PROHIBITED: frozen call order, STEP-3 / STEP-5 BODIES SWAPPED, names unchanged. */
const SYNTHETIC_BODY_SWAPPED_KERNEL = syntheticKernelModule({
  step3Body: SYNTHETIC_STEP5_SORT_BODY,
  step5Body: SYNTHETIC_STEP3_KEYED_BODY,
  callOrder: "FROZEN",
});

/** COMPLIANT: an ordinary schedule-shaped module with no identity route at all. */
const SYNTHETIC_CLEAN_MODULE = [
  'import { PSR1_LITE_V1_K, PSR1_V1_V_MAX } from "./constants";',
  "function step6CapacityCheck(ordered) {",
  "  if (BigInt(ordered.length) > PSR1_LITE_V1_K)",
  '    return { outcome: "N_T_STEP6_MERGE_CAP" };',
  "  return undefined;",
  "}",
].join("\n");

/** PROHIBITED: the H_FOLD kernel imported into the schedule layer. */
const SYNTHETIC_HFOLD_IMPORT_MODULE = [
  'import { hFold } from "./hfold";',
  'import { TAG_PSR1_V1_LEAF_COMMIT } from "./constants";',
  "function foldSlots(slots) {",
  "  return hFold(TAG_PSR1_V1_LEAF_COMMIT, [slots[0].tau, slots[0].delta]);",
  "}",
].join("\n");

/** PROHIBITED: an identity derived from the NORMALIZED image — the frozen order reversed. */
const SYNTHETIC_POST_NORMALIZATION_DERIVATION = [
  'import { PSR1_LITE_V1_K } from "./constants";',
  "function deriveLeafIdentity(consumedStage) {",
  "  return digest([consumedStage.g0Prime, consumedStage.slots[0].tau]);",
  "}",
].join("\n");

/** PROHIBITED: the equal-valued fan-out numeral substituted for the schedule width. */
const SYNTHETIC_N_OUT_SUBSTITUTION = [
  'import { PSR1_V1_N_OUT, PSR1_V1_V_MAX } from "./constants";',
  "function step6CapacityCheck(ordered) {",
  "  if (BigInt(ordered.length) > BigInt(PSR1_V1_N_OUT))",
  '    return { outcome: "N_T_STEP6_MERGE_CAP" };',
  "  return undefined;",
  "}",
].join("\n");

/** PROHIBITED: C2's later bound pulled into the schedule layer. */
const SYNTHETIC_T_SCHED_MAX_IMPORT = [
  'import { PSR1_LITE_V1_K, PSR1_V1_T_SCHED_MAX } from "./constants";',
  "function step2RetainFuture(knots, t) {",
  "  return knots.filter((knot) => knot.tau > t && knot.tau <= PSR1_V1_T_SCHED_MAX);",
  "}",
].join("\n");

/** PROHIBITED: a frozen semantic refusal minted by a programming-misuse check. */
const SYNTHETIC_REFUSAL_FROM_DOMAIN_CHECK = [
  'import { PSR1_V1_V_MAX } from "./constants";',
  "function step1MatureFold(g0, knots, t) {",
  '  if (typeof g0 !== "bigint") return { outcome: "N_T_STEP1_WRAP" };',
  "  let matured = g0;",
  "  for (const knot of knots) {",
  "    if (knot.tau <= t) matured += knot.delta;",
  "  }",
  '  if (matured > PSR1_V1_V_MAX) return { outcome: "N_T_STEP1_WRAP" };',
  "  return { g0Prime: matured };",
  "}",
].join("\n");

/** PROHIBITED: the capacity numeral spelled out locally instead of consumed. */
const SYNTHETIC_LOCAL_TWO = [
  "function step6CapacityCheck(ordered) {",
  '  if (BigInt(ordered.length) > 2n) return { outcome: "N_T_STEP6_MERGE_CAP" };',
  "  return undefined;",
  "}",
].join("\n");

/** PROHIBITED: the conformance reference made a production dependency. */
const SYNTHETIC_REFERENCE_IMPORT = [
  'import { constructSuccessorSchedule } from "../../tests/reference/psr1_v1/successor_normalization";',
  "function normalize(g0, knots, t) {",
  "  return constructSuccessorSchedule(g0, knots, t);",
  "}",
].join("\n");

/** PROHIBITED: a runtime fixture read inside production. */
const SYNTHETIC_FIXTURE_READ = [
  'import * as fs from "fs";',
  'const rows = JSON.parse(fs.readFileSync("tests/fixtures/psr1/v1/schedule_vectors.json", "utf8"));',
].join("\n");

/** COMPLIANT: the exact authorized export surface — 9 types, 2 values. */
const SYNTHETIC_EXACT_EXPORT_SURFACE = [
  "export interface ScheduleKnot { readonly tau: bigint; readonly delta: bigint; }",
  "export interface CanonicalKnotSlot { readonly tau: bigint; readonly delta: bigint; }",
  "export interface CanonicalScheduleK2 { readonly outcome: string; }",
  "export interface ScheduleStep1Wrap { readonly outcome: string; }",
  "export interface ScheduleStep6MergeCap { readonly outcome: string; }",
  "export type ScheduleResult = CanonicalScheduleK2 | ScheduleStep1Wrap;",
  "export interface ConsumedOpeningK2 { readonly g0: bigint; }",
  "export interface ProposedSuccessorConstruction { readonly g0: bigint; }",
  "export type ConsumedSuccessorStageResult = { readonly outcome: string };",
  "export function constructSuccessorSchedule(g0, contributions, t) { return null; }",
  "export function normalizeConsumedThenConstructSuccessor(consumed, successor, t) { return null; }",
].join("\n");

/** PROHIBITED: the same values plus ONE extra exported type. */
const SYNTHETIC_EXTRA_EXPORTED_TYPE = [
  SYNTHETIC_EXACT_EXPORT_SURFACE,
  "export interface ScheduleStepTrace { readonly steps: readonly string[]; }",
].join("\n");

/** PROHIBITED: re-export, star export, default export and an exported kernel. */
const SYNTHETIC_STAR_REEXPORT = 'export * from "./constants";';
const SYNTHETIC_NAMED_REEXPORT =
  'export { PSR1_LITE_V1_K } from "./constants";';
const SYNTHETIC_DEFAULT_EXPORT =
  "export default function schedule(g0, knots, t) { return null; }";
const SYNTHETIC_EXPORTED_KERNEL =
  "export function runNtSteps(g0, knots, t) { return null; }";

// ── The mandatory corpus — EXACTLY ENUMERATED, never an unspecified "shared set" ─
//
// Rows are `[tau, delta]` TUPLES here where both doors take RECORDS, so the suite's
// own formulation differs from the thing it checks. Every row below carries a pinned
// literal expected result (O-1), participates in the production ↔ reference
// differential (O-2) and is covered by the per-rule re-expressions (O-3).

type Pair = readonly [bigint, bigint];

interface ExpectedSuccessRow {
  readonly outcome: "SUCCESS_CANONICAL_K2";
  readonly g0Prime: bigint;
  readonly slots: readonly [Pair, Pair];
}

interface ExpectedRefusalRow {
  readonly outcome: "N_T_STEP1_WRAP" | "N_T_STEP6_MERGE_CAP";
}

type ExpectedRow = ExpectedSuccessRow | ExpectedRefusalRow;

interface CorpusRow {
  readonly id: string;
  readonly what: string;
  readonly g0: bigint;
  readonly t: bigint;
  readonly pairs: readonly Pair[];
  readonly expected: ExpectedRow;
}

/** The suite's tuple rows, converted to the record shape both doors accept. */
function knotsOf(pairs: readonly Pair[]): ScheduleKnot[] {
  return pairs.map(([tau, delta]) => ({ tau, delta }));
}

/** One hand-written expectation, expanded into the exact object shape to compare. */
function pinnedOf(expected: ExpectedRow): unknown {
  if (expected.outcome !== "SUCCESS_CANONICAL_K2")
    return { outcome: expected.outcome };
  return {
    outcome: "SUCCESS_CANONICAL_K2",
    g0Prime: expected.g0Prime,
    slots: [
      { tau: expected.slots[0][0], delta: expected.slots[0][1] },
      { tau: expected.slots[1][0], delta: expected.slots[1][1] },
    ],
  };
}

/** The canonical padding slot: the literal pair (0, 0), NEM §6.1 STEP 7. */
const PAD: Pair = [0n, 0n];

/**
 * A-9's proposed successor, fixed across every consumed opening it is paired with.
 * Two contributions at ONE future timestamp, so the row also exercises coalescing on
 * the STAGE-3 arm.
 */
const A9_SUCCESSOR_G0 = 7n;
const A9_SUCCESSOR_PAIRS: readonly Pair[] = [
  [3000n, 4n],
  [3000n, 6n],
];
const A9_SUCCESSOR_EXPECTED: ExpectedRow = {
  outcome: "SUCCESS_CANONICAL_K2",
  g0Prime: 7n,
  slots: [[3000n, 10n], PAD],
};

/** A-10's consumed opening: it wraps at STEP 1, so STAGE 3 is never reached. */
const A10_CONSUMED_G0 = ORACLE_V_MAX;
const A10_CONSUMED_SLOTS: readonly [Pair, Pair] = [
  [0n, 1n],
  [0n, 0n],
];

/**
 * A-11's finite POSITIVE WITNESS SET, beside the closed-form argument.
 *
 * A consumed opening holds exactly two slots. STEP 2 retains a SUBSET, so
 * |retained| ≤ 2; STEP 3 is a surjection onto distinct `τ`, so it can only preserve
 * or REDUCE cardinality; STEP 4 can only reduce further. Therefore m' ≤ 2 ALWAYS and
 * STEP 6's predicate m' > K is FALSE for every consumed-opening input. The set below
 * WITNESSES that positively — it is NOT an asserted universal negative over malformed
 * JavaScript, which no test suite could prove.
 */
const A11_WITNESSES: ReadonlyArray<{
  readonly id: string;
  readonly what: string;
  readonly g0: bigint;
  readonly slots: readonly [Pair, Pair];
  readonly expected: ExpectedRow;
}> = [
  {
    id: "A-11/equal-tau",
    what: "two slots at ONE future timestamp — coalescing on the consumed arm",
    g0: 0n,
    slots: [
      [2000n, 3n],
      [2000n, 4n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [[2000n, 7n], PAD],
    },
  },
  {
    id: "A-11/both-future-distinct",
    what: "two distinct future timestamps — both slots survive, and K is not exceeded",
    g0: 0n,
    slots: [
      [2000n, 1n],
      [3000n, 2n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [
        [2000n, 1n],
        [3000n, 2n],
      ],
    },
  },
  {
    id: "A-11/both-mature",
    what: "both slots at or before t — everything folds into g0'",
    g0: 5n,
    slots: [
      [10n, 3n],
      [20n, 4n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 12n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-11/mixed",
    what: "one mature slot and one future slot",
    g0: 100n,
    slots: [
      [500n, 5n],
      [9000n, 3n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 105n,
      slots: [[9000n, 3n], PAD],
    },
  },
  {
    id: "A-11/zero-delta-future",
    what: "a future slot carrying delta 0 — STEP 2 does not retain it",
    g0: 0n,
    slots: [
      [2000n, 0n],
      [3000n, 5n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [[3000n, 5n], PAD],
    },
  },
  {
    id: "A-11/tau-zero-padding",
    what: "a canonical opening whose two slots are both padding",
    g0: 42n,
    slots: [PAD, PAD],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 42n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-11/descending-future",
    what: "two future timestamps presented in DESCENDING order",
    g0: 0n,
    slots: [
      [5000n, 1n],
      [2000n, 2n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [
        [2000n, 2n],
        [5000n, 1n],
      ],
    },
  },
  {
    id: "A-11/wrap-at-padding-tau",
    what: "a mature increment that leaves [0, V_MAX] — the STEP-1 refusal, not MERGE-CAP",
    g0: ORACLE_V_MAX,
    slots: [
      [0n, 1n],
      [0n, 0n],
    ],
    expected: { outcome: "N_T_STEP1_WRAP" },
  },
  {
    id: "A-11/wrap-by-two-mature",
    what: "two mature increments whose exact total exceeds V_MAX by one",
    g0: ORACLE_V_MAX - 1n,
    slots: [
      [100n, 1n],
      [200n, 1n],
    ],
    expected: { outcome: "N_T_STEP1_WRAP" },
  },
  {
    id: "A-11/exactly-v-max",
    what: "a mature total of EXACTLY V_MAX — inside [0, V_MAX], so no refusal",
    g0: ORACLE_V_MAX - 1n,
    slots: [
      [100n, 1n],
      [3000n, 5n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: ORACLE_V_MAX,
      slots: [[3000n, 5n], PAD],
    },
  },
];

/**
 * THE MANDATORY CORPUS. Every row of A-1 … A-7, A-9, A-10, A-15 and A-17, plus the
 * A-11 witness set, evaluated through the construction door.
 *
 * A-15 IS MANDATORY AND MAY NOT BE DROPPED: without it the corpus contains no row
 * whose distinct surviving timestamps arrive in descending order, and an
 * implementation that coalesces correctly but preserves FIRST-SEEN order passes
 * everything else.
 */
const MANDATORY_CORPUS: readonly CorpusRow[] = [
  {
    id: "A-1",
    what: "STEP 1 before STEP 6: an input that both wraps and shows three future knots",
    g0: ORACLE_V_MAX,
    t: T,
    pairs: [
      [500n, 1n],
      [2000n, 1n],
      [3000n, 2n],
      [4000n, 3n],
    ],
    expected: { outcome: "N_T_STEP1_WRAP" },
  },
  {
    id: "A-2",
    what: "coalescing is not sorting, and capacity is not raw length — the verdict flip",
    g0: 0n,
    t: T,
    pairs: [
      [2000n, 300n],
      [4000n, 11n],
      [2000n, 700n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [
        [2000n, 1000n],
        [4000n, 11n],
      ],
    },
  },
  {
    id: "A-3",
    what: "three distinct surviving future knots REFUSE — nothing is truncated",
    g0: 0n,
    t: T,
    pairs: [
      [2000n, 1n],
      [3000n, 2n],
      [4000n, 3n],
    ],
    expected: { outcome: "N_T_STEP6_MERGE_CAP" },
  },
  {
    id: "A-4/mature-boundary",
    what: "tau = t is MATURE: the maturity boundary is tau <= t, strictly",
    g0: 5n,
    t: T,
    pairs: [[1000n, 7n]],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 12n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-4/first-future",
    what: "tau = t + 1 is FUTURE: it is retained, not folded",
    g0: 5n,
    t: T,
    pairs: [[1001n, 7n]],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 5n,
      slots: [[1001n, 7n], PAD],
    },
  },
  {
    id: "A-5",
    what: "STEP 2 drops a zero delta at a future tau — STEP 4 is not the only zero path",
    g0: 0n,
    t: T,
    pairs: [
      [2000n, 0n],
      [3000n, 5n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [[3000n, 5n], PAD],
    },
  },
  {
    id: "A-6/fixed-point-active",
    what: "A-2's own canonical output, re-normalized at the SAME t",
    g0: 0n,
    t: T,
    pairs: [
      [2000n, 1000n],
      [4000n, 11n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [
        [2000n, 1000n],
        [4000n, 11n],
      ],
    },
  },
  {
    id: "A-6/fixed-point-padded",
    what: "an all-padding canonical output, re-normalized at the SAME t",
    g0: 12n,
    t: T,
    pairs: [PAD, PAD],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 12n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-7/zero-length",
    what: "the empty contribution list — padding does not depend on a survivor",
    g0: 5n,
    t: T,
    pairs: [],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 5n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-7/all-mature",
    what: "every contribution mature — g0' absorbs them and both slots pad",
    g0: 5n,
    t: T,
    pairs: [
      [10n, 3n],
      [20n, 4n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 12n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-9/successor",
    what: "A-9's fixed proposed successor, evaluated alone",
    g0: A9_SUCCESSOR_G0,
    t: T,
    pairs: A9_SUCCESSOR_PAIRS,
    expected: A9_SUCCESSOR_EXPECTED,
  },
  {
    id: "A-9/consumed-1",
    what: "A-9's first consumed opening: both slots padding",
    g0: 0n,
    t: T,
    pairs: [PAD, PAD],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [PAD, PAD],
    },
  },
  {
    id: "A-9/consumed-2",
    what: "A-9's second consumed opening: one mature slot, one future slot",
    g0: 100n,
    t: T,
    pairs: [
      [500n, 5n],
      [9000n, 3n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 105n,
      slots: [[9000n, 3n], PAD],
    },
  },
  {
    id: "A-9/consumed-3",
    what: "A-9's third consumed opening: two slots at one future timestamp",
    g0: 1n,
    t: T,
    pairs: [
      [2000n, 4n],
      [2000n, 6n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 1n,
      slots: [[2000n, 10n], PAD],
    },
  },
  {
    id: "A-9/consumed-4",
    what: "A-9's fourth consumed opening: two future slots in descending order",
    g0: 9n,
    t: T,
    pairs: [
      [3000n, 1n],
      [2000n, 2n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 9n,
      slots: [
        [2000n, 2n],
        [3000n, 1n],
      ],
    },
  },
  {
    id: "A-10/consumed",
    what: "A-10's consumed opening, evaluated alone: it wraps at STEP 1",
    g0: A10_CONSUMED_G0,
    t: T,
    pairs: A10_CONSUMED_SLOTS,
    expected: { outcome: "N_T_STEP1_WRAP" },
  },
  {
    id: "A-15",
    what: "two distinct surviving future knots presented in DESCENDING order",
    g0: 0n,
    t: T,
    pairs: [
      [5000n, 1n],
      [2000n, 2n],
    ],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [
        [2000n, 2n],
        [5000n, 1n],
      ],
    },
  },
  {
    id: "A-17/anti-gate-A",
    what: "a strictly-future tau BEYOND C2's later bound is normalized in the ordinary way",
    g0: 0n,
    t: T,
    pairs: [[ORACLE_T_SCHED_MAX + 1n, 9n]],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: 0n,
      slots: [[ORACLE_T_SCHED_MAX + 1n, 9n], PAD],
    },
  },
  {
    id: "A-17/anti-gate-B",
    what: "g0 = V_MAX with a strictly-future positive delta does NOT wrap at STEP 1",
    g0: ORACLE_V_MAX,
    t: T,
    pairs: [[2000n, 1n]],
    expected: {
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: ORACLE_V_MAX,
      slots: [[2000n, 1n], PAD],
    },
  },
  ...A11_WITNESSES.map((witness) => ({
    id: witness.id,
    what: witness.what,
    g0: witness.g0,
    t: T,
    pairs: witness.slots as readonly Pair[],
    expected: witness.expected,
  })),
];

// ── The composition corpus — the EB-2 stage order, with pinned literals ───────

interface CompositionRow {
  readonly id: string;
  readonly what: string;
  readonly consumedG0: bigint;
  readonly consumedSlots: readonly [Pair, Pair];
  readonly successorG0: bigint;
  readonly successorPairs: readonly Pair[];
  readonly t: bigint;
  readonly expected:
    | {
        readonly outcome: "CONSUMED_STAGE_REFUSED";
        readonly consumedStage: ExpectedRow;
      }
    | {
        readonly outcome: "BOTH_STAGES_EVALUATED";
        readonly consumedStage: ExpectedRow;
        readonly successorStage: ExpectedRow;
      };
}

function consumedOf(row: {
  consumedG0: bigint;
  consumedSlots: readonly [Pair, Pair];
}): ConsumedOpeningK2 {
  return {
    g0: row.consumedG0,
    slots: [
      { tau: row.consumedSlots[0][0], delta: row.consumedSlots[0][1] },
      { tau: row.consumedSlots[1][0], delta: row.consumedSlots[1][1] },
    ],
  };
}

function successorOf(row: {
  successorG0: bigint;
  successorPairs: readonly Pair[];
}): ProposedSuccessorConstruction {
  return { g0: row.successorG0, contributions: knotsOf(row.successorPairs) };
}

function pinnedCompositionOf(expected: CompositionRow["expected"]): unknown {
  if (expected.outcome === "CONSUMED_STAGE_REFUSED")
    return {
      outcome: "CONSUMED_STAGE_REFUSED",
      consumedStage: pinnedOf(expected.consumedStage),
    };
  return {
    outcome: "BOTH_STAGES_EVALUATED",
    consumedStage: pinnedOf(expected.consumedStage),
    successorStage: pinnedOf(expected.successorStage),
  };
}

/**
 * A-9's four accepting consumed openings share ONE successor, so `successorStage`
 * must be deeply INVARIANT across them: NOTHING derived from the consumed opening —
 * not `g0'`, not a slot, not a `tau`, not a `delta`, not a count — may be written
 * into the successor stage. CP2 owns the ORDER, not a value mapping.
 */
const COMPOSITION_CORPUS: readonly CompositionRow[] = [
  ...(
    [
      [
        "A-9/consumed-1",
        0n,
        [PAD, PAD] as readonly [Pair, Pair],
        0n,
        [PAD, PAD],
      ],
      [
        "A-9/consumed-2",
        100n,
        [
          [500n, 5n],
          [9000n, 3n],
        ] as readonly [Pair, Pair],
        105n,
        [[9000n, 3n], PAD],
      ],
      [
        "A-9/consumed-3",
        1n,
        [
          [2000n, 4n],
          [2000n, 6n],
        ] as readonly [Pair, Pair],
        1n,
        [[2000n, 10n], PAD],
      ],
      [
        "A-9/consumed-4",
        9n,
        [
          [3000n, 1n],
          [2000n, 2n],
        ] as readonly [Pair, Pair],
        9n,
        [
          [2000n, 2n],
          [3000n, 1n],
        ],
      ],
    ] as ReadonlyArray<
      readonly [string, bigint, readonly [Pair, Pair], bigint, readonly Pair[]]
    >
  ).map(([id, consumedG0, consumedSlots, g0Prime, slots]) => ({
    id,
    what: "both stages evaluated; the successor stage is invariant across consumed openings",
    consumedG0,
    consumedSlots,
    successorG0: A9_SUCCESSOR_G0,
    successorPairs: A9_SUCCESSOR_PAIRS,
    t: T,
    expected: {
      outcome: "BOTH_STAGES_EVALUATED" as const,
      consumedStage: {
        outcome: "SUCCESS_CANONICAL_K2" as const,
        g0Prime,
        slots: slots as readonly [Pair, Pair],
      },
      successorStage: A9_SUCCESSOR_EXPECTED,
    },
  })),
  {
    id: "A-10",
    what: "STAGE 3 is unreachable without STAGE 2: the consumed opening wraps",
    consumedG0: A10_CONSUMED_G0,
    consumedSlots: A10_CONSUMED_SLOTS,
    successorG0: A9_SUCCESSOR_G0,
    successorPairs: A9_SUCCESSOR_PAIRS,
    t: T,
    expected: {
      outcome: "CONSUMED_STAGE_REFUSED",
      consumedStage: { outcome: "N_T_STEP1_WRAP" },
    },
  },
];

// ── O-3 · the per-rule re-expressions ─────────────────────────────────────────
//
// Each rule is restated in a shape different from BOTH the production body and the
// reference body, and each is asserted INDEPENDENTLY against production's result.
// THIS IS NOT A FOURTH EVALUATOR: no function here returns a `ScheduleResult`, and no
// expected value in this suite is obtained by composing them.

/** STEP 1, re-expressed as a FILTER-THEN-REDUCE over the mature sub-list. */
function oracleMatureSubList(pairs: readonly Pair[], t: bigint): Pair[] {
  return pairs.filter(([tau]) => tau <= t);
}

function oracleMatureTotal(
  g0: bigint,
  pairs: readonly Pair[],
  t: bigint
): bigint {
  return oracleMatureSubList(pairs, t).reduce(
    (total, [, delta]) => total + delta,
    g0
  );
}

/**
 * STEP 1's monotone equivalence, re-expressed PREFIX-WISE against production's single
 * exact-total comparison: every term is non-negative, so testing the total once is
 * equivalent to testing every prefix.
 */
function oracleEveryMaturePrefixWithinVMax(
  g0: bigint,
  pairs: readonly Pair[],
  t: bigint
): boolean {
  let running = g0;
  for (const [, delta] of oracleMatureSubList(pairs, t)) {
    running += delta;
    if (running > ORACLE_V_MAX) return false;
  }
  return running <= ORACLE_V_MAX;
}

/**
 * STEP 3, re-expressed as SORT-FIRST-THEN-GROUP-ADJACENT-EQUAL-`τ`, against
 * production's keyed accumulation and the reference's linear scan over fresh groups.
 * The three formulations must agree for agreement to be evidence.
 */
function oracleGroupsSortFirst(
  pairs: readonly Pair[],
  t: bigint
): Array<{ tau: bigint; delta: bigint }> {
  const future = pairs
    .filter(([tau, delta]) => tau > t && delta > 0n)
    .map(([tau, delta]) => ({ tau, delta }));
  const sorted = [...future].sort((a, b) =>
    a.tau < b.tau ? -1 : a.tau > b.tau ? 1 : 0
  );
  const grouped: Array<{ tau: bigint; delta: bigint }> = [];
  for (const knot of sorted) {
    const last = grouped[grouped.length - 1];
    if (last !== undefined && last.tau === knot.tau) last.delta += knot.delta;
    else grouped.push({ tau: knot.tau, delta: knot.delta });
  }
  return grouped.filter((group) => group.delta !== 0n);
}

/** STEP 6, re-expressed as the SIZE OF A SET of distinct surviving `τ`, not a length. */
function oracleDistinctSurvivingTauCount(
  pairs: readonly Pair[],
  t: bigint
): number {
  return new Set(oracleGroupsSortFirst(pairs, t).map((group) => group.tau))
    .size;
}

// ── Counters, asserted in the accounting section ──────────────────────────────

let corpusRowsPinned = 0;
let corpusRowsDifferentiated = 0;
let corpusRowsReExpressed = 0;
let compositionRowsPinned = 0;
let compositionRowsDifferentiated = 0;
const adversarialCasesExercised = new Set<string>();

function accountFor(...caseIds: string[]): void {
  for (const id of caseIds) adversarialCasesExercised.add(id);
}

describe("PSR-1 Lite V1 — B04-CP2 production schedule (lib/psr1/schedule.ts)", function () {
  this.timeout(120000);

  // ── Gates 5, 6, 7 · the mandatory corpus, asserted three ways ───────────────

  describe("the mandatory corpus (gates 5, 6, 7)", () => {
    for (const row of MANDATORY_CORPUS) {
      it(`O-1 pinned literal · ${row.id} — ${row.what}`, () => {
        const actual = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        expect(actual).to.deep.equal(pinnedOf(row.expected));
        corpusRowsPinned++;
      });

      it(`O-2 production ≡ reference · ${row.id}`, () => {
        // Two SEPARATELY WRITTEN readings of STEPS 1-7: production accumulates into a
        // keyed Map, the reference scans a list of freshly constructed groups.
        const production = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        const reference = referenceConstructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        expect(production).to.deep.equal(reference);
        corpusRowsDifferentiated++;
      });

      it(`O-3 per-rule re-expression · ${row.id}`, () => {
        const actual = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );

        // STEP 1 — filter-then-reduce, plus the prefix-wise monotone equivalence.
        const matureTotal = oracleMatureTotal(row.g0, row.pairs, row.t);
        expect(
          oracleEveryMaturePrefixWithinVMax(row.g0, row.pairs, row.t),
          "the prefix-wise and total-once formulations must agree"
        ).to.equal(matureTotal <= ORACLE_V_MAX);
        expect(actual.outcome === "N_T_STEP1_WRAP").to.equal(
          matureTotal > ORACLE_V_MAX
        );

        if (actual.outcome === "N_T_STEP1_WRAP") {
          corpusRowsReExpressed++;
          return;
        }

        // STEP 3 — sort-first-then-group-adjacent-equal-tau.
        const groups = oracleGroupsSortFirst(row.pairs, row.t);

        // STEP 6 — m' recovered as the SIZE OF A SET of distinct surviving tau.
        const distinctSurvivors = oracleDistinctSurvivingTauCount(
          row.pairs,
          row.t
        );
        expect(distinctSurvivors).to.equal(groups.length);
        expect(actual.outcome === "N_T_STEP6_MERGE_CAP").to.equal(
          BigInt(distinctSurvivors) > ORACLE_K
        );

        if (actual.outcome === "N_T_STEP6_MERGE_CAP") {
          corpusRowsReExpressed++;
          return;
        }

        // STEP 1's value, and STEP 7's prefix/suffix split asserted POSITIONALLY.
        expect(actual.g0Prime).to.equal(matureTotal);
        expect(BigInt(actual.slots.length)).to.equal(ORACLE_K);
        for (let index = 0; index < actual.slots.length; index++) {
          if (index < groups.length) {
            expect(actual.slots[index].tau, `slot ${index} tau`).to.equal(
              groups[index].tau
            );
            expect(actual.slots[index].delta, `slot ${index} delta`).to.equal(
              groups[index].delta
            );
          } else {
            expect(actual.slots[index].tau, `pad ${index} tau`).to.equal(0n);
            expect(actual.slots[index].delta, `pad ${index} delta`).to.equal(
              0n
            );
          }
        }
        // The active prefix is strictly ascending; padding is the suffix.
        for (let index = 1; index < groups.length; index++) {
          expect(
            actual.slots[index - 1].tau < actual.slots[index].tau,
            "the active prefix must be strictly ascending by tau"
          ).to.equal(true);
        }
        corpusRowsReExpressed++;
      });
    }
  });

  // ── Gate 8 · end-to-end STEPS 1-7, both REJECT paths reached ────────────────

  describe("end-to-end STEPS 1-7 composition (gate 8)", () => {
    it("reaches every step on one row: fold, retain, coalesce, drop, sort, measure, pad", () => {
      // One input that exercises all seven steps at once: a mature increment to fold,
      // a zero-delta future knot to drop, two contributions at one future tau to
      // coalesce, two distinct surviving knots to order and measure, and no padding.
      const result = constructSuccessorSchedule(
        1n,
        knotsOf([
          [900n, 4n],
          [5000n, 1n],
          [2000n, 6n],
          [7000n, 0n],
          [2000n, 3n],
        ]),
        T
      );
      expect(result).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 5n,
        slots: [
          { tau: 2000n, delta: 9n },
          { tau: 5000n, delta: 1n },
        ],
      });
      accountFor("A-2", "A-4", "A-5", "A-15");
    });

    it("reaches the STEP-1 refusal path", () => {
      const result = constructSuccessorSchedule(
        ORACLE_V_MAX,
        knotsOf([[500n, 1n]]),
        T
      );
      expect(result).to.deep.equal({ outcome: "N_T_STEP1_WRAP" });
    });

    it("reaches the STEP-6 refusal path", () => {
      const result = constructSuccessorSchedule(
        0n,
        knotsOf([
          [2000n, 1n],
          [3000n, 2n],
          [4000n, 3n],
        ]),
        T
      );
      expect(result).to.deep.equal({ outcome: "N_T_STEP6_MERGE_CAP" });
    });

    it("returns EXACTLY the two frozen refusal identities and no third", () => {
      const outcomes = new Set<string>();
      for (const row of MANDATORY_CORPUS)
        outcomes.add(
          constructSuccessorSchedule(row.g0, knotsOf(row.pairs), row.t).outcome
        );
      expect([...outcomes].sort()).to.deep.equal([
        "N_T_STEP1_WRAP",
        "N_T_STEP6_MERGE_CAP",
        "SUCCESS_CANONICAL_K2",
      ]);
      expect(FROZEN_REFUSAL_IDENTITIES.length).to.equal(2);
    });

    it("returns a refusal as INERT DATA — never a throw, a null or a sentinel", () => {
      for (const row of MANDATORY_CORPUS) {
        const result = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        expect(result, `${row.id} returned a non-object`).to.be.an("object");
        expect(typeof result.outcome).to.equal("string");
      }
    });
  });

  // ── A-1 · STEP 1 before STEP 6 ─────────────────────────────────────────────

  describe("A-1 · STEP 1 is evaluated before STEP 6", () => {
    it("wraps rather than refusing for capacity, on an input that would do both", () => {
      // The input carries THREE distinct positive future knots AND a mature increment
      // that leaves [0, V_MAX]. An implementation testing capacity first — or
      // evaluating both and preferring the capacity reject — answers
      // N_T_STEP6_MERGE_CAP. The frozen order says the STEP-6 test is never reached.
      const pairs: readonly Pair[] = [
        [500n, 1n],
        [2000n, 1n],
        [3000n, 2n],
        [4000n, 3n],
      ];
      const result = constructSuccessorSchedule(
        ORACLE_V_MAX,
        knotsOf(pairs),
        T
      );
      expect(result).to.deep.equal({ outcome: "N_T_STEP1_WRAP" });
      expect(oracleDistinctSurvivingTauCount(pairs, T)).to.equal(3);
      accountFor("A-1");
    });
  });

  // ── A-2 / A-3 · coalescing precedes capacity, and capacity never truncates ──

  describe("A-2 · capacity is measured on survivors, never on the raw length", () => {
    it("accepts a coalescible three-element input, which raw length would refuse", () => {
      // THIS is the row that kills a raw-length capacity check: raw length 3, but the
      // two contributions at tau = 2000 coalesce into ONE surviving knot. A wrong
      // implementation returns the OPPOSITE VERDICT on this same input.
      const pairs: readonly Pair[] = [
        [2000n, 300n],
        [4000n, 11n],
        [2000n, 700n],
      ];
      const result = constructSuccessorSchedule(0n, knotsOf(pairs), T);
      expect(result).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 0n,
        slots: [
          { tau: 2000n, delta: 1000n },
          { tau: 4000n, delta: 11n },
        ],
      });
      expect(pairs.length).to.equal(3);
      expect(oracleDistinctSurvivingTauCount(pairs, T)).to.equal(2);
      accountFor("A-2");
    });
  });

  describe("A-3 · three distinct surviving knots refuse, and nothing is truncated", () => {
    it("returns MERGE-CAP rather than a SUCCESS holding two of the three knots", () => {
      const pairs: readonly Pair[] = [
        [2000n, 1n],
        [3000n, 2n],
        [4000n, 3n],
      ];
      const result = constructSuccessorSchedule(0n, knotsOf(pairs), T);
      expect(result).to.deep.equal({ outcome: "N_T_STEP6_MERGE_CAP" });
      // A-3 does NOT separate a raw-length check from the correct post-normalization
      // one — this input has raw length 3 AND three survivors, so both readings
      // refuse. A-2 above is the row that separates them.
      expect(pairs.length).to.equal(3);
      expect(oracleDistinctSurvivingTauCount(pairs, T)).to.equal(3);
      accountFor("A-3");
    });
  });

  // ── A-4 / A-5 · the maturity boundary and the two zero paths ───────────────

  describe("A-4 · the maturity boundary is tau <= t, strictly", () => {
    it("folds tau = t and retains tau = t + 1 — the two results are not swapped", () => {
      expect(
        constructSuccessorSchedule(5n, knotsOf([[1000n, 7n]]), T)
      ).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 12n,
        slots: [
          { tau: 0n, delta: 0n },
          { tau: 0n, delta: 0n },
        ],
      });
      expect(
        constructSuccessorSchedule(5n, knotsOf([[1001n, 7n]]), T)
      ).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 5n,
        slots: [
          { tau: 1001n, delta: 7n },
          { tau: 0n, delta: 0n },
        ],
      });
      accountFor("A-4");
    });
  });

  describe("A-5 · a zero delta at a future tau is not an active slot", () => {
    it("drops (2000, 0) rather than emitting a non-canonical (tau, 0) pair", () => {
      const result = constructSuccessorSchedule(
        0n,
        knotsOf([
          [2000n, 0n],
          [3000n, 5n],
        ]),
        T
      );
      expect(result).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 0n,
        slots: [
          { tau: 3000n, delta: 5n },
          { tau: 0n, delta: 0n },
        ],
      });
      accountFor("A-5");
    });
  });

  // ── A-6 · the canonical fixed point, OBSERVABLE BEHAVIOUR ONLY ─────────────

  describe("A-6 · a canonical schedule round-trips through N_t unchanged", () => {
    it("reproduces every accepted corpus output when re-normalized at the SAME t", () => {
      // A-6 CLAIMS NOTHING ABOUT THE INTERNAL PATH. Folding a (0,0) padding slot
      // through STEP 1 and skipping it are NUMERICALLY IDENTICAL by authority, so no
      // black-box assertion can prove the fold executed. STEP 1 remains the frozen
      // path; that is gated structurally by gate 22, not here.
      let fixedPoints = 0;
      for (const row of MANDATORY_CORPUS) {
        const first = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        if (first.outcome !== "SUCCESS_CANONICAL_K2") continue;
        const again = constructSuccessorSchedule(
          first.g0Prime,
          [first.slots[0], first.slots[1]],
          row.t
        );
        expect(again, `${row.id} is not a fixed point`).to.deep.equal(first);
        fixedPoints++;
      }
      expect(fixedPoints).to.be.greaterThan(0);
      accountFor("A-6");
    });
  });

  // ── A-7 · zero-length and all-mature inputs ────────────────────────────────

  describe("A-7 · padding does not depend on there being a survivor", () => {
    it("pads both slots for the empty list and for an all-mature list", () => {
      expect(constructSuccessorSchedule(5n, [], T)).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 5n,
        slots: [
          { tau: 0n, delta: 0n },
          { tau: 0n, delta: 0n },
        ],
      });
      expect(
        constructSuccessorSchedule(
          5n,
          knotsOf([
            [10n, 3n],
            [20n, 4n],
          ]),
          T
        )
      ).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 12n,
        slots: [
          { tau: 0n, delta: 0n },
          { tau: 0n, delta: 0n },
        ],
      });
      accountFor("A-7");
    });
  });

  // ── A-8 · caller input is never mutated, and no reference is reused ────────

  describe("A-8 · purity: no caller object, array or slot is mutated", () => {
    it("accepts deeply frozen inputs at both doors and returns fresh objects", () => {
      const consumedSlotA = Object.freeze({ tau: 5000n, delta: 1n });
      const consumedSlotB = Object.freeze({ tau: 2000n, delta: 2n });
      const consumedSlots = Object.freeze([
        consumedSlotA,
        consumedSlotB,
      ] as const);
      const consumed: ConsumedOpeningK2 = Object.freeze({
        g0: 3n,
        slots: consumedSlots,
      });

      const contributionA = Object.freeze({ tau: 9000n, delta: 4n });
      const contributionB = Object.freeze({ tau: 4000n, delta: 6n });
      const contributions = Object.freeze([contributionA, contributionB]);
      const successor: ProposedSuccessorConstruction = Object.freeze({
        g0: 11n,
        contributions,
      });

      const snapshotBefore = JSON.stringify([consumed, successor], (_k, v) =>
        typeof v === "bigint" ? v.toString() : v
      );

      // A DESCENDING pair at each door, so an in-place sort would be observable both
      // as a mutation and as a TypeError from the frozen array.
      const constructed = constructSuccessorSchedule(
        successor.g0,
        contributions,
        T
      );
      const composed = normalizeConsumedThenConstructSuccessor(
        consumed,
        successor,
        T
      );

      const snapshotAfter = JSON.stringify([consumed, successor], (_k, v) =>
        typeof v === "bigint" ? v.toString() : v
      );
      expect(snapshotAfter).to.equal(snapshotBefore);
      expect(consumed.slots[0]).to.equal(consumedSlotA);
      expect(consumed.slots[1]).to.equal(consumedSlotB);
      expect(successor.contributions[0]).to.equal(contributionA);
      expect(successor.contributions[1]).to.equal(contributionB);

      // NO RESULT SLOT IS REFERENCE-IDENTICAL TO AN INPUT OBJECT.
      const inputs: readonly unknown[] = [
        consumedSlotA,
        consumedSlotB,
        contributionA,
        contributionB,
        consumedSlots,
        contributions,
        consumed,
        successor,
      ];
      const emitted: unknown[] = [];
      if (constructed.outcome === "SUCCESS_CANONICAL_K2")
        emitted.push(constructed.slots, ...constructed.slots);
      if (composed.outcome === "BOTH_STAGES_EVALUATED") {
        emitted.push(
          composed.consumedStage.slots,
          ...composed.consumedStage.slots
        );
        if (composed.successorStage.outcome === "SUCCESS_CANONICAL_K2")
          emitted.push(
            composed.successorStage.slots,
            ...composed.successorStage.slots
          );
      }
      expect(emitted.length).to.be.greaterThan(0);
      for (const produced of emitted) {
        for (const supplied of inputs)
          expect(
            produced === supplied,
            "a result reused a caller-supplied object"
          ).to.equal(false);
      }
      accountFor("A-8");
    });

    it("returns deeply equal results for equal inputs, every time", () => {
      for (const row of MANDATORY_CORPUS) {
        const first = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        const second = constructSuccessorSchedule(
          row.g0,
          knotsOf(row.pairs),
          row.t
        );
        expect(second).to.deep.equal(first);
        expect(second).to.not.equal(first);
      }
    });
  });

  // ── Gate 9 · the EB-2 composition: A-9 value flow and A-10 structural absence

  describe("the EB-2 stage composition (gate 9)", () => {
    for (const row of COMPOSITION_CORPUS) {
      it(`O-1 pinned literal · composition ${row.id} — ${row.what}`, () => {
        const actual = normalizeConsumedThenConstructSuccessor(
          consumedOf(row),
          successorOf(row),
          row.t
        );
        expect(actual).to.deep.equal(pinnedCompositionOf(row.expected));
        compositionRowsPinned++;
      });

      it(`O-2 production ≡ reference · composition ${row.id}`, () => {
        const production = normalizeConsumedThenConstructSuccessor(
          consumedOf(row),
          successorOf(row),
          row.t
        );
        const reference = referenceNormalizeConsumedThenConstructSuccessor(
          consumedOf(row),
          successorOf(row),
          row.t
        );
        expect(production).to.deep.equal(reference);
        compositionRowsDifferentiated++;
      });
    }

    it("A-9 · no value crosses the EB-2 boundary", () => {
      // The successor is FIXED; the consumed opening's g0 and both slots VARY across
      // a set of accepting inputs. `successorStage` must be deeply INVARIANT: an
      // implementation deriving the successor base or contributions from the consumed
      // opening produces a successorStage that changes with `consumed`.
      const successor = successorOf({
        successorG0: A9_SUCCESSOR_G0,
        successorPairs: A9_SUCCESSOR_PAIRS,
      });
      const stages: unknown[] = [];
      const consumedStages: string[] = [];
      for (const row of COMPOSITION_CORPUS) {
        if (row.expected.outcome !== "BOTH_STAGES_EVALUATED") continue;
        const result = normalizeConsumedThenConstructSuccessor(
          consumedOf(row),
          successor,
          row.t
        );
        expect(result.outcome).to.equal("BOTH_STAGES_EVALUATED");
        if (result.outcome !== "BOTH_STAGES_EVALUATED") return;
        stages.push(result.successorStage);
        consumedStages.push(
          JSON.stringify(result.consumedStage, (_k, v) =>
            typeof v === "bigint" ? v.toString() : v
          )
        );
      }
      expect(stages.length).to.equal(4);
      for (const stage of stages)
        expect(stage).to.deep.equal(pinnedOf(A9_SUCCESSOR_EXPECTED));
      // and the consumed stages really did differ, so the invariance is not vacuous
      expect(new Set(consumedStages).size).to.equal(4);
      accountFor("A-9");
    });

    it("A-10 · STAGE 3 is unreachable without STAGE 2, and its key does not exist", () => {
      const successorAlone = constructSuccessorSchedule(
        A9_SUCCESSOR_G0,
        knotsOf(A9_SUCCESSOR_PAIRS),
        T
      );
      expect(successorAlone.outcome).to.equal("SUCCESS_CANONICAL_K2");

      const result = normalizeConsumedThenConstructSuccessor(
        consumedOf({
          consumedG0: A10_CONSUMED_G0,
          consumedSlots: A10_CONSUMED_SLOTS,
        }),
        successorOf({
          successorG0: A9_SUCCESSOR_G0,
          successorPairs: A9_SUCCESSOR_PAIRS,
        }),
        T
      );
      expect(result.outcome).to.equal("CONSUMED_STAGE_REFUSED");
      // STRUCTURALLY ABSENT: not undefined, not null, not a placeholder.
      expect("successorStage" in result).to.equal(false);
      expect(Object.keys(result).sort()).to.deep.equal([
        "consumedStage",
        "outcome",
      ]);
      expect(result).to.deep.equal({
        outcome: "CONSUMED_STAGE_REFUSED",
        consumedStage: { outcome: "N_T_STEP1_WRAP" },
      });
      accountFor("A-10");
    });

    it("forwards the two consumed slots AS THEMSELVES, not repaired before the call", () => {
      // A descending, coalescible consumed opening: if the door sorted, filtered,
      // coalesced, padded or re-timestamped the slots before STAGE 2, the STAGE-2
      // result would differ from the same two slots taken through the kernel directly.
      const consumed = consumedOf({
        consumedG0: 9n,
        consumedSlots: [
          [3000n, 1n],
          [2000n, 2n],
        ],
      });
      const composed = normalizeConsumedThenConstructSuccessor(
        consumed,
        successorOf({ successorG0: 0n, successorPairs: [] }),
        T
      );
      const direct = constructSuccessorSchedule(
        9n,
        [consumed.slots[0], consumed.slots[1]],
        T
      );
      expect(composed.outcome).to.equal("BOTH_STAGES_EVALUATED");
      if (composed.outcome !== "BOTH_STAGES_EVALUATED") return;
      expect(composed.consumedStage).to.deep.equal(direct);
    });
  });

  // ── A-11 · the consumed arm's STEP-6 unreachability, positively witnessed ──

  describe("A-11 · MERGE-CAP never appears on the consumed arm", () => {
    it("returns SUCCESS or N_T_STEP1_WRAP for every witness, and never MERGE-CAP", () => {
      const outcomes: string[] = [];
      for (const witness of A11_WITNESSES) {
        const composed = normalizeConsumedThenConstructSuccessor(
          consumedOf({
            consumedG0: witness.g0,
            consumedSlots: witness.slots,
          }),
          successorOf({ successorG0: 0n, successorPairs: [] }),
          T
        );
        const consumedStage = composed.consumedStage;
        expect(consumedStage.outcome, `${witness.id}`).to.be.oneOf([
          "SUCCESS_CANONICAL_K2",
          "N_T_STEP1_WRAP",
        ]);
        expect(consumedStage).to.deep.equal(pinnedOf(witness.expected));
        outcomes.push(consumedStage.outcome);
      }
      expect(outcomes.length).to.equal(10);
      expect(outcomes).to.not.contain("N_T_STEP6_MERGE_CAP");
      // The closed-form argument the witness set stands beside: a consumed opening
      // holds exactly two slots, STEP 2 retains a subset, STEP 3 can only preserve or
      // reduce cardinality and STEP 4 can only reduce further, so m' <= K always.
      for (const witness of A11_WITNESSES) {
        expect(witness.slots.length).to.equal(2);
        expect(
          BigInt(oracleDistinctSurvivingTauCount(witness.slots, T)) <= ORACLE_K,
          `${witness.id} exceeded the frozen capacity bound`
        ).to.equal(true);
      }
      accountFor("A-11");
    });

    it("keeps the wider return union on the consumed arm — it is not re-typed away", () => {
      // The MERGE-CAP case is reachable from the SUCCESSOR arm, through the same
      // kernel and the same return type. Removing it from the union would break this.
      const composed = normalizeConsumedThenConstructSuccessor(
        consumedOf({ consumedG0: 0n, consumedSlots: [PAD, PAD] }),
        successorOf({
          successorG0: 0n,
          successorPairs: [
            [2000n, 1n],
            [3000n, 2n],
            [4000n, 3n],
          ],
        }),
        T
      );
      expect(composed.outcome).to.equal("BOTH_STAGES_EVALUATED");
      if (composed.outcome !== "BOTH_STAGES_EVALUATED") return;
      expect(composed.successorStage).to.deep.equal({
        outcome: "N_T_STEP6_MERGE_CAP",
      });
    });
  });

  // ── A-15 · the descending-survivor row, asserted in all three ways ─────────

  describe("A-15 · coalescing WITHOUT deterministic ascending order is detected", () => {
    it("orders two descending distinct survivors ascending, not first-seen", () => {
      const pairs: readonly Pair[] = [
        [5000n, 1n],
        [2000n, 2n],
      ];

      // O-1 — the pinned literal.
      const production = constructSuccessorSchedule(0n, knotsOf(pairs), T);
      expect(production).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 0n,
        slots: [
          { tau: 2000n, delta: 2n },
          { tau: 5000n, delta: 1n },
        ],
      });

      // O-2 — the production ↔ reference differential.
      expect(production).to.deep.equal(
        referenceConstructSuccessorSchedule(0n, knotsOf(pairs), T)
      );

      // O-3 — an independently stated POSITIONAL ascending-order assertion.
      expect(production.outcome).to.equal("SUCCESS_CANONICAL_K2");
      if (production.outcome !== "SUCCESS_CANONICAL_K2") return;
      expect(
        production.slots[0].tau < production.slots[1].tau,
        "slots[0].tau must be strictly less than slots[1].tau"
      ).to.equal(true);
      expect(production.slots[0].tau).to.not.equal(pairs[0][0]);
      accountFor("A-15");
    });
  });

  // ── A-17 · the anti-gate vectors: CP2 stays SILENT on later validity ───────

  describe("A-17 · CP2 implements no later-checkpoint rule", () => {
    it("A · a strictly-future tau beyond T_SCHED_MAX is normalized in the ordinary way", () => {
      // C2's bound is CP3's, evaluated later and elsewhere. STEP 2 asks only tau > t;
      // STEP 5 orders; STEP 7 places. No refusal, no clamp, no drop, no re-timing.
      const beyond = ORACLE_T_SCHED_MAX + 1n;
      const result = constructSuccessorSchedule(0n, knotsOf([[beyond, 9n]]), T);
      expect(result).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: 0n,
        slots: [
          { tau: beyond, delta: 9n },
          { tau: 0n, delta: 0n },
        ],
      });
      accountFor("A-17");
    });

    it("B · g0 = V_MAX with a strictly-future positive delta does NOT wrap", () => {
      // STEP 1 folds ONLY increments with tau <= t, so the exact mature total is still
      // V_MAX. The combined terminal face v = g0 + Σ active future δ exceeding V_MAX
      // is C5's verdict at CP5 — not STEP 1's, and not observable at CP2 at all.
      const result = constructSuccessorSchedule(
        ORACLE_V_MAX,
        knotsOf([[2000n, 1n]]),
        T
      );
      expect(result).to.deep.equal({
        outcome: "SUCCESS_CANONICAL_K2",
        g0Prime: ORACLE_V_MAX,
        slots: [
          { tau: 2000n, delta: 1n },
          { tau: 0n, delta: 0n },
        ],
      });
      // These vectors AUTHORIZE NO LATER RULE: they prove CP2 does not implement one.
      expect(ORACLE_V_MAX + 1n > ORACLE_V_MAX).to.equal(true);
    });
  });

  // ── Gate 12 · the RUNTIME export surface — the two VALUES only ──────────────

  describe("runtime export surface (gate 12)", () => {
    it("exports exactly the two public doors and nothing else at runtime", () => {
      // SCOPED DELIBERATELY: this gate covers the TWO RUNTIME VALUES. The nine type
      // exports are ERASED and are gate 24's, not this gate's — `Object.keys` cannot
      // count them, reject a tenth, or pin either union's membership.
      expect(Object.keys(scheduleModule).sort()).to.deep.equal([
        "constructSuccessorSchedule",
        "normalizeConsumedThenConstructSuccessor",
      ]);
      expect(Object.keys(scheduleModule).length).to.equal(2);
    });

    it("does not reach the private kernel or any step helper from the namespace", () => {
      const namespace = scheduleModule as unknown as Record<string, unknown>;
      expect(namespace[KERNEL_NAME]).to.equal(undefined);
      for (const helper of STEP_HELPERS)
        expect(namespace[helper], `${helper} is reachable`).to.equal(undefined);
    });

    it("declares both doors with exactly three parameters and nothing wider", () => {
      // `Function.length` stops counting at the first rest or defaulted parameter, so
      // the DECLARATION is read as well: a fourth control channel would be invisible.
      expect(constructSuccessorSchedule.length).to.equal(3);
      expect(normalizeConsumedThenConstructSuccessor.length).to.equal(3);

      const construction = declaredSignature(
        SCHEDULE_SOURCE,
        "constructSuccessorSchedule"
      );
      expect(construction.found).to.equal(true);
      expect(construction.params).to.deep.equal([
        "g0: bigint",
        "contributions: readonly ScheduleKnot[]",
        "t: bigint",
      ]);
      expect(construction.returnType).to.equal("ScheduleResult");

      const composition = declaredSignature(
        SCHEDULE_SOURCE,
        "normalizeConsumedThenConstructSuccessor"
      );
      expect(composition.found).to.equal(true);
      expect(composition.params).to.deep.equal([
        "consumed: ConsumedOpeningK2",
        "successor: ProposedSuccessorConstruction",
        "t: bigint",
      ]);
      expect(composition.returnType).to.equal("ConsumedSuccessorStageResult");

      for (const signature of [construction, composition]) {
        expect(
          signature.hasRest,
          "a rest parameter is a fourth channel"
        ).to.equal(false);
        expect(
          signature.hasDefault,
          "a defaulted/options parameter is a fourth channel"
        ).to.equal(false);
        expect(
          signature.hasOptional,
          "an optional parameter is a fourth channel"
        ).to.equal(false);
      }
    });
  });

  // ── Gate 24 / A-18 · the erased type surface, over SOURCE ───────────────────

  describe("A-18 · the erased type surface is exact (gate 24, BOUNDED GUARD)", () => {
    it("declares exactly the nine type exports and the two value exports", () => {
      const surface = exportedDeclarations(SCHEDULE_SOURCE);
      expect(surface.types).to.deep.equal([
        "CanonicalKnotSlot",
        "CanonicalScheduleK2",
        "ConsumedOpeningK2",
        "ConsumedSuccessorStageResult",
        "ProposedSuccessorConstruction",
        "ScheduleKnot",
        "ScheduleResult",
        "ScheduleStep1Wrap",
        "ScheduleStep6MergeCap",
      ]);
      expect(surface.types.length).to.equal(9);
      expect(surface.values).to.deep.equal([
        "constructSuccessorSchedule",
        "normalizeConsumedThenConstructSuccessor",
      ]);
      expect(surface.values.length).to.equal(2);
      expect(surface.types.length + surface.values.length).to.equal(11);
      accountFor("A-18");
    });

    it("carries no tenth type, no re-export, no export * and no default export", () => {
      const surface = exportedDeclarations(SCHEDULE_SOURCE);
      expect(surface.forbiddenForms).to.deep.equal([]);
      expect(surface.values).to.not.contain(KERNEL_NAME);
      for (const helper of STEP_HELPERS)
        expect(surface.values, `${helper} is exported`).to.not.contain(helper);
      // No exported constant either: V_MAX and K have their one declaration site.
      expect(
        codeWithoutLiterals(SCHEDULE_SOURCE).includes("export const")
      ).to.equal(false);
    });

    it("LIVENESS · the exact surface ACCEPTED, one extra exported type DETECTED", () => {
      const exact = exportedDeclarations(SYNTHETIC_EXACT_EXPORT_SURFACE);
      expect(exact.types.length).to.equal(9);
      expect(exact.values.length).to.equal(2);
      expect(exact.forbiddenForms).to.deep.equal([]);

      const extra = exportedDeclarations(SYNTHETIC_EXTRA_EXPORTED_TYPE);
      expect(extra.types.length).to.equal(10);
      expect(extra.types).to.contain("ScheduleStepTrace");

      expect(
        exportedDeclarations(SYNTHETIC_STAR_REEXPORT).forbiddenForms
      ).to.contain("export *");
      expect(
        exportedDeclarations(SYNTHETIC_NAMED_REEXPORT).forbiddenForms
      ).to.contain("export { ... } re-export");
      expect(
        exportedDeclarations(SYNTHETIC_DEFAULT_EXPORT).forbiddenForms
      ).to.contain("export default");
      expect(exportedDeclarations(SYNTHETIC_EXPORTED_KERNEL).values).to.contain(
        KERNEL_NAME
      );
    });
  });

  // ── Gate 11 · production / test-tree separation, and no runtime fixture ─────

  describe("no reference import and no runtime fixture (gate 11, BOUNDED GUARD)", () => {
    it("carries no test-tree dependency or path literal", () => {
      expect(crossBoundaryOffenders(SCHEDULE_SOURCE)).to.deep.equal([]);
    });

    it("performs no runtime file read of any kind", () => {
      expect(fileReadOffenders(SCHEDULE_SOURCE)).to.deep.equal([]);
    });

    it("LIVENESS · a compliant module ACCEPTED, a reference import and a fixture read DETECTED", () => {
      expect(crossBoundaryOffenders(SYNTHETIC_CLEAN_MODULE)).to.deep.equal([]);
      expect(fileReadOffenders(SYNTHETIC_CLEAN_MODULE)).to.deep.equal([]);
      expect(
        crossBoundaryOffenders(SYNTHETIC_REFERENCE_IMPORT).length
      ).to.be.greaterThan(0);
      expect(
        fileReadOffenders(SYNTHETIC_FIXTURE_READ).length
      ).to.be.greaterThan(0);
      expect(
        crossBoundaryOffenders(SYNTHETIC_FIXTURE_READ).length
      ).to.be.greaterThan(0);
    });

    it("reads CODE, not prose: a path named in a comment is not a dependency", () => {
      const prose =
        "// the conformance reference lives at tests/reference/psr1_v1/\n" +
        'import { PSR1_LITE_V1_K } from "./constants";';
      expect(crossBoundaryOffenders(prose)).to.deep.equal([]);
      expect(moduleSpecifiers(prose)).to.deep.equal(["./constants"]);
    });

    it("a forbidden dependency hidden in a template interpolation IS SEEN", () => {
      const hidden =
        "const r = `${require('../../tests/reference/psr1_v1/successor_normalization')}`;";
      expect(moduleSpecifiers(hidden)).to.deep.equal([
        "../../tests/reference/psr1_v1/successor_normalization",
      ]);
      expect(crossBoundaryOffenders(hidden).length).to.be.greaterThan(0);
    });
  });

  // ── Gate 13 · no later-checkpoint pull-forward ──────────────────────────────

  describe("no pull-forward of a later checkpoint (gate 13)", () => {
    it("exports no C1-C6, no m, no v, no n_out_pos, no zero-face class", () => {
      const surface = exportedDeclarations(SCHEDULE_SOURCE);
      const exported = [...surface.types, ...surface.values].join(" ");
      for (const forbidden of [
        "Validity",
        "Clause",
        "TerminalValue",
        "ZeroFace",
        "OutPos",
        "Commitment",
        "Digest",
        "Nullifier",
        "Bytes",
        "Hex",
      ])
        expect(exported, `${forbidden} is exported`).to.not.contain(forbidden);
    });

    it("names no later-checkpoint symbol anywhere in the module", () => {
      expect(forbiddenSymbolOffenders(SCHEDULE_SOURCE)).to.deep.equal([]);
    });
  });

  // ── Gate 21 / A-13 · the identity guard ─────────────────────────────────────

  describe("A-13 · no identity path, and none can appear later (gate 21, BOUNDED GUARD)", () => {
    it("imports neither ./hfold nor ./fr, and names no digest, hash or byte routine", () => {
      // The guard is NEGATIVE AND STRUCTURAL, never a credential: with neither module
      // imported, no identity is DERIVABLE inside schedule.ts at all.
      expect(identityOffenders(SCHEDULE_SOURCE)).to.deep.equal([]);
      expect(moduleSpecifiers(SCHEDULE_SOURCE)).to.deep.equal([
        ALLOWED_CONSTANTS_MODULE,
      ]);
      accountFor("A-13");
    });

    it("exposes no post-normalization identity path", () => {
      // No function takes a normalization RESULT as a parameter, so nothing can
      // consume `consumedStage`, a `CanonicalScheduleK2` or a STEP-1..7 intermediate
      // as the input of a derivation — and no derivation routine exists to be reached.
      const code = codeWithoutLiterals(SCHEDULE_SOURCE);
      for (const name of declaredNames(SCHEDULE_SOURCE)) {
        for (const parameter of declaredParameters(code, name)) {
          for (const forbidden of FORBIDDEN_DERIVATION_INPUTS)
            expect(
              new RegExp(`\\b${forbidden}\\b`).test(parameter),
              `${name} takes ${parameter}`
            ).to.equal(false);
        }
      }
    });

    it("LIVENESS · a clean module ACCEPTED; an ./hfold import and a post-normalization derivation DETECTED", () => {
      expect(identityOffenders(SYNTHETIC_CLEAN_MODULE)).to.deep.equal([]);

      const hfoldOffenders = identityOffenders(SYNTHETIC_HFOLD_IMPORT_MODULE);
      expect(hfoldOffenders.length).to.be.greaterThan(0);
      expect(hfoldOffenders.join(" ")).to.contain("hFold");

      const derivationOffenders = identityOffenders(
        SYNTHETIC_POST_NORMALIZATION_DERIVATION
      );
      expect(derivationOffenders.length).to.be.greaterThan(0);
      expect(derivationOffenders.join(" ")).to.contain("consumedStage");
      expect(derivationOffenders.join(" ")).to.contain("digest");
    });
  });

  // ── Gate 22 / A-14 · STEP semantics, STEP identity and STEP order ───────────

  describe("A-14 · the frozen seven-step order (gate 22, BOUNDED GUARD)", () => {
    const code = codeWithoutLiterals(SCHEDULE_SOURCE);

    it("A · step3CoalesceEqualTau HAS the keyed accumulation and NO sort or tau compare", () => {
      expect(
        stepThreeBodyOffenders(functionBodyIn(code, "step3CoalesceEqualTau"))
      ).to.deep.equal([]);
    });

    it("A · step5SortAscending HAS the tau-only comparator sort and NO Map or delta addition", () => {
      expect(
        stepFiveBodyOffenders(functionBodyIn(code, "step5SortAscending"))
      ).to.deep.equal([]);
      accountFor("A-14");
    });

    it("B · runNtSteps invokes the seven named helpers EXACTLY ONCE, in frozen order", () => {
      const kernelBody = functionBodyIn(code, KERNEL_NAME);
      expect(kernelBody, "runNtSteps is not declared").to.not.equal("");
      expect(stepCallSequence(kernelBody)).to.deep.equal([...STEP_HELPERS]);
      expect(STEP_HELPERS.length).to.equal(7);
    });

    it("B · each helper is declared once, called once, and never exported", () => {
      for (const helper of STEP_HELPERS) {
        expect(
          identifierOccurrences(code, helper),
          `${helper} must appear exactly twice: one declaration and one call`
        ).to.equal(2);
        expect(
          functionBodyIn(code, helper),
          `${helper} is not declared`
        ).to.not.equal("");
      }
      const surface = exportedDeclarations(SCHEDULE_SOURCE);
      expect(surface.values).to.not.contain(KERNEL_NAME);
      for (const helper of STEP_HELPERS)
        expect(surface.values).to.not.contain(helper);
    });

    it("B · no second STEPS 1-7 kernel exists in the module", () => {
      // One sort, one Map construction, one V_MAX comparison and one capacity test in
      // the whole module — and the composition door holds none of them.
      expect(countMatches(code, /\.sort\(/g)).to.equal(1);
      expect(countMatches(code, /new Map\b/g)).to.equal(1);

      const composition = functionBodyIn(
        code,
        "normalizeConsumedThenConstructSuccessor"
      );
      expect(composition).to.not.equal("");
      expect(/\.sort\(/.test(composition)).to.equal(false);
      expect(/new Map\b/.test(composition)).to.equal(false);
      expect(composition.includes("PSR1_V1_V_MAX")).to.equal(false);
      expect(composition.includes("PSR1_LITE_V1_K")).to.equal(false);
      // It reaches all seven steps only through the one kernel: two stage calls.
      expect(identifierOccurrences(composition, KERNEL_NAME)).to.equal(2);
      expect(
        identifierOccurrences(
          functionBodyIn(code, "constructSuccessorSchedule"),
          KERNEL_NAME
        )
      ).to.equal(1);
    });

    it("LIVENESS · compliant bodies + correct call order are ACCEPTED", () => {
      const compliant = codeWithoutLiterals(SYNTHETIC_COMPLIANT_KERNEL);
      expect(
        stepThreeBodyOffenders(
          functionBodyIn(compliant, "step3CoalesceEqualTau")
        )
      ).to.deep.equal([]);
      expect(
        stepFiveBodyOffenders(functionBodyIn(compliant, "step5SortAscending"))
      ).to.deep.equal([]);
      expect(
        stepCallSequence(functionBodyIn(compliant, KERNEL_NAME))
      ).to.deep.equal([...STEP_HELPERS]);
    });

    it("LIVENESS · correct bodies with STEP 5 CALLED BEFORE STEP 3 are DETECTED", () => {
      const reordered = codeWithoutLiterals(SYNTHETIC_REORDERED_KERNEL);
      // The IDENTITY half still accepts — which is exactly why order alone is not the
      // gate and identity alone is not the gate.
      expect(
        stepThreeBodyOffenders(
          functionBodyIn(reordered, "step3CoalesceEqualTau")
        )
      ).to.deep.equal([]);
      expect(
        stepFiveBodyOffenders(functionBodyIn(reordered, "step5SortAscending"))
      ).to.deep.equal([]);
      expect(
        stepCallSequence(functionBodyIn(reordered, KERNEL_NAME))
      ).to.not.deep.equal([...STEP_HELPERS]);
      // and every // STEP n comment remains in correct ascending 1..7 order
      const comments = SYNTHETIC_REORDERED_KERNEL.match(/\/\/ STEP \d/g) ?? [];
      expect(comments).to.deep.equal([
        "// STEP 1",
        "// STEP 2",
        "// STEP 3",
        "// STEP 4",
        "// STEP 5",
        "// STEP 6",
        "// STEP 7",
      ]);
    });

    it("LIVENESS · correct call order with the STEP-3 / STEP-5 BODIES SWAPPED is DETECTED", () => {
      const swapped = codeWithoutLiterals(SYNTHETIC_BODY_SWAPPED_KERNEL);
      // The ORDER half still accepts, and both identifiers and all comments are
      // untouched: identifiers are not evidence about bodies.
      expect(
        stepCallSequence(functionBodyIn(swapped, KERNEL_NAME))
      ).to.deep.equal([...STEP_HELPERS]);
      const threeOffenders = stepThreeBodyOffenders(
        functionBodyIn(swapped, "step3CoalesceEqualTau")
      );
      const fiveOffenders = stepFiveBodyOffenders(
        functionBodyIn(swapped, "step5SortAscending")
      );
      expect(threeOffenders.length).to.be.greaterThan(0);
      expect(fiveOffenders.length).to.be.greaterThan(0);
      expect(threeOffenders.join(" ")).to.contain(".sort(");
      expect(fiveOffenders.join(" ")).to.contain("Map");
      const comments =
        SYNTHETIC_BODY_SWAPPED_KERNEL.match(/\/\/ STEP \d/g) ?? [];
      expect(comments.length).to.equal(7);
    });

    it("exports no trace, phase enum, step log or caller-observable step counter", () => {
      const exported = [
        ...exportedDeclarations(SCHEDULE_SOURCE).types,
        ...exportedDeclarations(SCHEDULE_SOURCE).values,
      ].join(" ");
      for (const forbidden of ["Trace", "Phase", "StepLog", "Counter", "Hook"])
        expect(exported).to.not.contain(forbidden);
    });
  });

  // ── Gate 23 / A-12, A-16, A-17 · symbol, role and refusal siting ────────────

  describe("A-16 · K is a ROLE, not the numeral 2 (gate 23, BOUNDED GUARD)", () => {
    it("imports EXACTLY PSR1_V1_V_MAX and PSR1_LITE_V1_K from ./constants", () => {
      expect(moduleSpecifiers(SCHEDULE_SOURCE)).to.deep.equal([
        ALLOWED_CONSTANTS_MODULE,
      ]);
      expect(
        namedImportsFrom(SCHEDULE_SOURCE, ALLOWED_CONSTANTS_MODULE)
      ).to.deep.equal([...AUTHORIZED_CONSTANT_IMPORTS]);
      // A THIRD imported symbol from ./constants would be a violation even though
      // ./constants itself is the one allowed module.
      expect(
        namedImportsFrom(SCHEDULE_SOURCE, ALLOWED_CONSTANTS_MODULE).length
      ).to.equal(2);
      accountFor("A-16");
    });

    it("uses PSR1_LITE_V1_K for the capacity test AND the pad width, in role", () => {
      // The ROLE is asserted, never the number: both are 2, so no value test could
      // separate PSR1_LITE_V1_K from PSR1_V1_N_OUT.
      const code = codeWithoutLiterals(SCHEDULE_SOURCE);
      const capacity = functionBodyIn(code, "step6CapacityCheck");
      const pad = functionBodyIn(code, "step7PadToK");
      const fold = functionBodyIn(code, "step1MatureFold");
      expect(capacity).to.contain("PSR1_LITE_V1_K");
      expect(pad).to.contain("PSR1_LITE_V1_K");
      expect(fold).to.contain("PSR1_V1_V_MAX");
      // V_MAX is STEP 1's own rule and no other; K is STEPS 6-7's and no other.
      expect(capacity.includes("PSR1_V1_V_MAX")).to.equal(false);
      expect(pad.includes("PSR1_V1_V_MAX")).to.equal(false);
      expect(fold.includes("PSR1_LITE_V1_K")).to.equal(false);
      expect(identifierOccurrences(code, "PSR1_LITE_V1_K")).to.equal(3);
      expect(identifierOccurrences(code, "PSR1_V1_V_MAX")).to.equal(2);
    });

    it("declares no local 2 and no second capacity numeral", () => {
      expect(literalTwoOffenders(SCHEDULE_SOURCE)).to.deep.equal([]);
      expect(secondCapacityDeclarationOffenders(SCHEDULE_SOURCE)).to.deep.equal(
        []
      );
      // The registry numeral is consumed as a bigint and never narrowed.
      expect(PSR1_LITE_V1_K).to.equal(ORACLE_K);
      expect(typeof PSR1_LITE_V1_K).to.equal("bigint");
      expect(PSR1_V1_V_MAX).to.equal(ORACLE_V_MAX);
    });

    it("LIVENESS · the correct symbol ACCEPTED; an equal-valued N_OUT substitution DETECTED", () => {
      expect(
        namedImportsFrom(SYNTHETIC_CLEAN_MODULE, ALLOWED_CONSTANTS_MODULE)
      ).to.deep.equal([...AUTHORIZED_CONSTANT_IMPORTS]);
      expect(forbiddenSymbolOffenders(SYNTHETIC_CLEAN_MODULE)).to.deep.equal(
        []
      );
      expect(literalTwoOffenders(SYNTHETIC_CLEAN_MODULE)).to.deep.equal([]);

      const substituted = forbiddenSymbolOffenders(
        SYNTHETIC_N_OUT_SUBSTITUTION
      );
      expect(substituted.length).to.be.greaterThan(0);
      expect(substituted.join(" ")).to.contain("PSR1_V1_N_OUT");
      expect(
        namedImportsFrom(SYNTHETIC_N_OUT_SUBSTITUTION, ALLOWED_CONSTANTS_MODULE)
      ).to.not.deep.equal([...AUTHORIZED_CONSTANT_IMPORTS]);
    });

    it("LIVENESS · an imported T_SCHED_MAX and a local literal 2 are DETECTED", () => {
      const later = forbiddenSymbolOffenders(SYNTHETIC_T_SCHED_MAX_IMPORT);
      expect(later.length).to.be.greaterThan(0);
      expect(later.join(" ")).to.contain("T_SCHED_MAX");
      expect(literalTwoOffenders(SYNTHETIC_LOCAL_TWO)).to.deep.equal(["2n"]);
    });
  });

  describe("A-12 · API misuse is never mapped onto a frozen refusal (gate 23)", () => {
    it("gives each frozen refusal identity EXACTLY ONE construction site", () => {
      for (const identity of FROZEN_REFUSAL_IDENTITIES) {
        expect(
          refusalConstructionSites(SCHEDULE_SOURCE, identity),
          `${identity} construction sites`
        ).to.equal(1);
        // One construction plus one type-literal declaration, and nothing else.
        expect(
          refusalMentions(SCHEDULE_SOURCE, identity),
          `${identity} occurrences`
        ).to.equal(2);
      }
    });

    it("sites each identity inside its OWN frozen step and nowhere else", () => {
      const view = codeWithLiterals(SCHEDULE_SOURCE);
      const fold = functionBodyIn(view, "step1MatureFold");
      const capacity = functionBodyIn(view, "step6CapacityCheck");
      expect(fold).to.contain('{ outcome: "N_T_STEP1_WRAP" }');
      expect(capacity).to.contain('{ outcome: "N_T_STEP6_MERGE_CAP" }');
      expect(fold.includes("N_T_STEP6_MERGE_CAP")).to.equal(false);
      expect(capacity.includes("N_T_STEP1_WRAP")).to.equal(false);
    });

    it("adds no runtime domain guard anywhere in the module", () => {
      // A-12 ASSERTS NO RESULT for an out-of-domain call — not success, not refusal,
      // not a throw. Out-of-domain JavaScript is outside the semantic conformance
      // result contract, and asserting an outcome for it would be unimplementable
      // under the exact return union. What IS asserted is a SOURCE property: no
      // input-shape, type, arity, arrayness or negativity check exists to mint one.
      expect(misuseCheckOffenders(SCHEDULE_SOURCE)).to.deep.equal([]);
      accountFor("A-12");
    });

    it("LIVENESS · a refusal returned from a domain check is DETECTED", () => {
      expect(misuseCheckOffenders(SYNTHETIC_CLEAN_MODULE)).to.deep.equal([]);
      expect(
        refusalConstructionSites(SYNTHETIC_CLEAN_MODULE, "N_T_STEP6_MERGE_CAP")
      ).to.equal(1);

      const offending = SYNTHETIC_REFUSAL_FROM_DOMAIN_CHECK;
      expect(refusalConstructionSites(offending, "N_T_STEP1_WRAP")).to.equal(2);
      expect(misuseCheckOffenders(offending)).to.contain("typeof");
    });
  });

  // ── package.json wiring ────────────────────────────────────────────────────

  describe("package wiring", () => {
    it("appends this suite after all 62 pre-existing entries, changing nothing else", () => {
      // THE LOCATION AND ORDER ARE PINNED; THE TOTAL IS NOT. This suite is entry 63,
      // immediately after the CP1 suite and after every one of the 62 entries that
      // preceded it — which is exactly "appended to the end of that one list, after
      // tests/psr1_production_hfold.ts". Its INDEX states that durably, where a pinned
      // total would not: `test:zk-indexer` gains one entry at every remaining B04
      // checkpoint, so an assertion that the list holds exactly 63 files is an
      // assertion that CP3 must break. The B03 checkpoint suites pin membership for
      // this reason, and this suite follows them rather than pinning a count.
      const pkg = JSON.parse(fs.readFileSync(PACKAGE_PATH, "utf8"));
      const script: string = pkg.scripts["test:zk-indexer"];
      const files = script.split(/\s+/).filter((s) => s.endsWith(".ts"));

      expect(files.indexOf(THIS_SUITE_PATH)).to.equal(62);
      expect(files.filter((f) => f === THIS_SUITE_PATH).length).to.equal(1);
      expect(files[61]).to.equal("tests/psr1_production_hfold.ts");
      expect(files[60]).to.equal("tests/psr1_terminal_value_output_class.ts");
      expect(files.length).to.be.at.least(63);
      expect(new Set(files).size).to.equal(files.length);
      expect(script).to.not.contain("tests/reference");
      expect(
        script.startsWith("mocha -r ts-node/register --extensions ts")
      ).to.equal(true);
    });
  });

  // ── CP2 accounting ─────────────────────────────────────────────────────────

  describe("CP2 accounting", () => {
    it("exercised every mandatory corpus row three ways", () => {
      expect(MANDATORY_CORPUS.length).to.equal(29);
      expect(corpusRowsPinned).to.equal(MANDATORY_CORPUS.length);
      expect(corpusRowsDifferentiated).to.equal(MANDATORY_CORPUS.length);
      expect(corpusRowsReExpressed).to.equal(MANDATORY_CORPUS.length);
      expect(A11_WITNESSES.length).to.equal(10);
    });

    it("exercised every composition row twice", () => {
      expect(COMPOSITION_CORPUS.length).to.equal(5);
      expect(compositionRowsPinned).to.equal(COMPOSITION_CORPUS.length);
      expect(compositionRowsDifferentiated).to.equal(COMPOSITION_CORPUS.length);
    });

    it("accounted for all 18 adversarial cases, 13 value and 5 structural", () => {
      const valueTier = [
        "A-1",
        "A-2",
        "A-3",
        "A-4",
        "A-5",
        "A-6",
        "A-7",
        "A-8",
        "A-9",
        "A-10",
        "A-11",
        "A-15",
        "A-17",
      ];
      const structuralTier = ["A-12", "A-13", "A-14", "A-16", "A-18"];
      expect(valueTier.length).to.equal(13);
      expect(structuralTier.length).to.equal(5);
      expect(valueTier.length + structuralTier.length).to.equal(18);
      expect([...adversarialCasesExercised].sort()).to.deep.equal(
        [...valueTier, ...structuralTier].sort()
      );
      expect(adversarialCasesExercised.size).to.equal(18);
    });

    it("reports the CP2 counters", () => {
      const register = [
        `CP2_CORPUS_ROWS_PINNED: ${corpusRowsPinned}`,
        `CP2_CORPUS_ROWS_DIFFERENTIATED: ${corpusRowsDifferentiated}`,
        `CP2_CORPUS_ROWS_RE_EXPRESSED: ${corpusRowsReExpressed}`,
        `CP2_COMPOSITION_ROWS_PINNED: ${compositionRowsPinned}`,
        `CP2_COMPOSITION_ROWS_DIFFERENTIATED: ${compositionRowsDifferentiated}`,
        `CP2_A11_WITNESS_COUNT: ${A11_WITNESSES.length}`,
        `CP2_ADVERSARIAL_CASES: ${adversarialCasesExercised.size}`,
        `CP2_VALUE_EXPORT_COUNT: ${Object.keys(scheduleModule).length}`,
        `CP2_TYPE_EXPORT_COUNT: ${
          exportedDeclarations(SCHEDULE_SOURCE).types.length
        }`,
        `CP2_PUBLIC_EXPORT_COUNT: ${
          Object.keys(scheduleModule).length +
          exportedDeclarations(SCHEDULE_SOURCE).types.length
        }`,
        `CP2_PRIVATE_STEP_HELPER_COUNT: ${STEP_HELPERS.length}`,
        `CP2_REFUSAL_IDENTITY_COUNT: ${FROZEN_REFUSAL_IDENTITIES.length}`,
      ].join("\n      ");
      // eslint-disable-next-line no-console
      console.log(`      ${register}`);
      expect(register).to.contain("CP2_PUBLIC_EXPORT_COUNT: 11");
      expect(register).to.contain("CP2_ADVERSARIAL_CASES: 18");
    });
  });
});
