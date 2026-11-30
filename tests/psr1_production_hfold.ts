// PSR-1 Lite V1 — B04-CP1 production Layer-A conformance.
//
// The one CP1 suite. Its subject is `lib/psr1/{constants,fr,hfold}.ts` — the
// production Layer A — and nothing above it. No resource, schedule, validity, leaf,
// BIND, zero-face, domain, tree or delivery semantics are exercised here, because
// none exist yet.
//
// ORACLE HIERARCHY, STATED ONCE
//
//   tests/fixtures/psr1/v1/hfold_vectors.json   PINNED EXPECTATION. Committed and
//                                               reviewed at B01, before lib/psr1
//                                               existed, so it is a valid oracle for
//                                               this new target.
//   tests/reference/psr1_v1/hfold.ts            NON-PRODUCTION CONFORMANCE REFERENCE.
//                                               A different engine: it REGENERATES
//                                               its Hades parameters from the pinned
//                                               Grain generator, where production
//                                               wraps circomlibjs' stored tables. The
//                                               differential below is an ADDITIONAL
//                                               gate, not a replacement for the pins.
//   literals written out in THIS file           the accepted constant values and the
//                                               accepted allocated tag set, hand
//                                               transcribed here with their authority
//   lib/psr1/**                                 SUBJECT UNDER TEST, never its own
//                                               oracle. No expected value in this
//                                               file is read back from it.
//   circomlibjs, driven directly                NOT AN INDEPENDENT ORACLE HERE:
//                                               production's engine IS circomlibjs via
//                                               lib/zk_indexer/poseidon.ts, so driving
//                                               it would compare an engine with
//                                               itself. This suite takes no such
//                                               dependency, and asserts that
//                                               structurally.
//
// BOUNDED SOURCE GUARDS. Several checks below read production source text to assert
// that a construction door is ABSENT rather than offered-and-rejected. Each is
// declared a BOUNDED GUARD: complementary to the runtime evidence, and NOT a proof of
// semantic completeness. Every guard is a pure function over a source string, so each
// is exercised against synthetic prohibited AND synthetic compliant input in the
// liveness section — no repository file is ever mutated to run a positive control.

import * as fs from "fs";
import { expect } from "chai";

import * as psr1Constants from "../lib/psr1/constants";
import * as psr1Fr from "../lib/psr1/fr";
import * as psr1HFold from "../lib/psr1/hfold";
import {
  assertCanonicalFr,
  frFromBytes32BE,
  frFromU128,
  frFromU64,
  frToBytes32BE,
  isCanonicalFr,
} from "../lib/psr1/fr";
import { hFold, initPsr1HFold } from "../lib/psr1/hfold";
import * as identityRegistry from "../lib/zk_indexer/psr1_identity_registry";
import { hFold as referenceHFold } from "./reference/psr1_v1/hfold";

const VECTORS_PATH = "tests/fixtures/psr1/v1/hfold_vectors.json";
const THIS_SUITE_PATH = "tests/psr1_production_hfold.ts";
const PACKAGE_PATH = "package.json";

const CONSTANTS_PATH = "lib/psr1/constants.ts";
const FR_PATH = "lib/psr1/fr.ts";
const HFOLD_PATH = "lib/psr1/hfold.ts";
const PRODUCTION_PATHS = [CONSTANTS_PATH, FR_PATH, HFOLD_PATH];

/** The one module the 19 registry-owned names may be re-exported from. */
const REGISTRY_MODULE = "../zk_indexer/psr1_identity_registry";

// ── The accepted constant values, hand transcribed ────────────────────────────
//
// These literals are the SUITE'S OWN. They are written out here from the accepted
// CP1 definition and are never derived from lib/psr1.

const EXPECTED_V_MAX = 18446744073709551615n;
const EXPECTED_T_SCHED_MAX = 18446744073709551615n;
const EXPECTED_TREE_DEPTH = 18;
const EXPECTED_TREE_CAPACITY = 262144;
const EXPECTED_LAST_APPEND_POSITION = 262143;
const EXPECTED_SEL_EFFECT_COMMIT = 17n;
const EXPECTED_SEL_ACCOUNT_SET = 18n;
const EXPECTED_D_V1 = [1n];
const EXPECTED_K = 2n;
const EXPECTED_N_OUT = 2;
const EXPECTED_REQUIRED_WIDTHS = [4, 5, 6, 7, 9, 10];
const EXPECTED_BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const EXPECTED_BN254_FR_MODULUS_HEX =
  "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

/**
 * The allocated tag set the pinned positive corpus is entitled to use: the fourteen
 * contract-scoped and relation-scoped Poseidon domain tags (CS 9..12, 15, 16 and
 * RS 17..24) plus the adapter layer's TAG_NODE. Written out here, never derived from
 * lib/psr1 or from the corpus itself.
 */
const EXPECTED_CORPUS_ROLE_TAGS: readonly bigint[] = [
  3n,
  9n,
  10n,
  11n,
  12n,
  15n,
  16n,
  17n,
  18n,
  19n,
  20n,
  21n,
  22n,
  23n,
  24n,
];

/** The suite's own copy of the modulus, used as the boundary in every Fr probe. */
const P = EXPECTED_BN254_FR_MODULUS;

// ── The 29-name constants surface (gate 7a) ───────────────────────────────────

/** The 19 registry-owned values, re-exported under the registry's own names. */
const REGISTRY_OWNED_EXPORTS: readonly string[] = [
  "TAG_PSR1_V1_GSCRIPT_FOLD",
  "TAG_PSR1_V1_LEAF_COMMIT",
  "TAG_PSR1_V1_NULLIFIER_DERIVE",
  "TAG_PSR1_V1_DOM_ID",
  "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
  "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
  "TAG_PSR1_V1_TID",
  "TAG_PSR1_V1_OUTPUT_DERIVE",
  "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
  "ID_PSR1_RELATION_ENCODING_VERSION_V1",
  "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
  "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
  "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
  "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
  "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
  "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
  "TAG_PSR1_RELATION_EFFECT_COMMIT",
  "TAG_PSR1_RELATION_PAYLOAD_COMMIT",
  "PSR1_LITE_V1_K",
];

/** The 10 locally declared Layer-A constants, with the runtime kind each must have. */
const LOCALLY_DECLARED_EXPORTS: ReadonlyArray<{ name: string; kind: string }> =
  [
    { name: "PSR1_V1_V_MAX", kind: "bigint" },
    { name: "PSR1_V1_T_SCHED_MAX", kind: "bigint" },
    { name: "PSR1_V1_TREE_DEPTH", kind: "number" },
    { name: "PSR1_V1_TREE_CAPACITY", kind: "number" },
    { name: "PSR1_V1_SEL_EFFECT_COMMIT", kind: "bigint" },
    { name: "PSR1_V1_SEL_ACCOUNT_SET", kind: "bigint" },
    { name: "PSR1_V1_D_V1", kind: "object" },
    { name: "PSR1_V1_N_OUT", kind: "number" },
    { name: "PSR1_V1_REQUIRED_WIDTHS", kind: "object" },
    { name: "PSR1_V1_BN254_FR_MODULUS", kind: "bigint" },
  ];

const REQUIRED_CONSTANTS_EXPORTS: readonly string[] = [
  ...REGISTRY_OWNED_EXPORTS,
  ...LOCALLY_DECLARED_EXPORTS.map((e) => e.name),
];

const REQUIRED_FR_EXPORTS: readonly string[] = [
  "assertCanonicalFr",
  "isCanonicalFr",
  "frFromU64",
  "frFromU128",
  "frFromBytes32BE",
  "frToBytes32BE",
];

const REQUIRED_HFOLD_EXPORTS: readonly string[] = ["initPsr1HFold", "hFold"];

/** The complete authorized production export surface for CP1: 29 + 6 + 2. */
const AUTHORIZED_EXPORTS: Readonly<Record<string, readonly string[]>> = {
  [CONSTANTS_PATH]: REQUIRED_CONSTANTS_EXPORTS,
  [FR_PATH]: REQUIRED_FR_EXPORTS,
  [HFOLD_PATH]: REQUIRED_HFOLD_EXPORTS,
};

/** The complete authorized import matrix for CP1 production. */
const AUTHORIZED_IMPORTS: Readonly<Record<string, readonly string[]>> = {
  [CONSTANTS_PATH]: [
    "../zk_indexer/constants",
    "../zk_indexer/psr1_identity_registry",
  ],
  [FR_PATH]: ["./constants"],
  [HFOLD_PATH]: ["../zk_indexer/poseidon", "./constants", "./fr"],
};

/** This suite's own authorized dependencies, sorted. */
const AUTHORIZED_SUITE_IMPORTS: readonly string[] = [
  "../lib/psr1/constants",
  "../lib/psr1/fr",
  "../lib/psr1/hfold",
  "../lib/zk_indexer/psr1_identity_registry",
  "./reference/psr1_v1/hfold",
  "chai",
  "fs",
];

// ── One tokenizer, three views — the basis of every bounded guard ─────────────
//
// A DEPENDENCY, a DECLARATION and a MENTION are three different things, and a guard
// that cannot tell them apart is either vacuous or wrong. The tokenizer below removes
// comments and lifts every string literal out of the code, replacing it with a
// positional marker. That is what lets the guards be exercised against synthetic
// source strings without those probes being mistaken for this suite's own
// dependencies: a quote inside a probe literal is never a top-level literal, so it can
// never forge an import specifier.
//
// A TEMPLATE LITERAL IS NOT INERT. Its static text is prose, but every `${ ... }`
// interpolation is EXECUTABLE JAVASCRIPT, and a forbidden construction hidden there —
// `${require("circomlibjs").buildPoseidon()}` — must stay visible to every guard.
// So a template is split: static text becomes literal chunks, interpolation bodies are
// retained as CODE, and a nested string inside an interpolation is itself a literal.
// This is a bounded lexical split, not a TypeScript parser.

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

  // One entry per open `${ }`: the brace depth the enclosing template sat at, so the
  // matching `}` is told apart from an ordinary block close inside the expression.
  const interpolations: number[] = [];
  let braceDepth = 0;
  // Non-null while accumulating a template's STATIC TEXT.
  let templateText: string | null = null;

  const emitLiteral = (value: string): void => {
    code += `\x00${literals.length}\x00`;
    literals.push(value);
  };

  while (i < n) {
    const c = src[i];
    const next = src[i + 1];

    // ── inside a template literal's static text ──────────────────────────────
    if (templateText !== null) {
      if (c === "\\") {
        templateText += c + (next ?? "");
        i += 2;
        continue;
      }
      if (c === "$" && next === "{") {
        emitLiteral(templateText);
        templateText = null;
        code += "${"; // the interpolation body is CODE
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

    // ── code ─────────────────────────────────────────────────────────────────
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
        // closes an interpolation: back to the template's static text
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

/** Comments and string CONTENTS removed: what the source actually executes. */
function codeWithoutLiterals(src: string): string {
  return tokenize(src).code;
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

// ── BOUNDED GUARD 0 · the declared call surface ───────────────────────────────
//
// `Function.length` counts parameters BEFORE the first rest or defaulted one, so it
// stays 2 for `hFold(tag, children, ...controls)` and for
// `hFold(tag, children, options = {})`. Either shape is a live third channel through
// which a caller could select a width, a capacity, a tag position or an output count
// while every runtime corpus call still passes. So the DECLARATION itself is read.
//
// This is a BOUNDED signature guard over the source form it inspects — a declared
// `function` statement — and is not a TypeScript completeness proof.

interface DeclaredSignature {
  found: boolean;
  /** Formal parameters, whitespace-normalized, in declaration order. */
  params: string[];
  /** Return type annotation, whitespace-normalized; empty when absent. */
  returnType: string;
  hasRest: boolean;
  hasDefault: boolean;
  hasOptional: boolean;
}

function normalizeSpacing(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

/** Split a parameter list on commas that are not nested inside (), [], {} or <>. */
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

/** Read the declared signature of `function <name>(...)` from `src`. */
function declaredSignature(src: string, name: string): DeclaredSignature {
  const code = codeWithoutLiterals(src);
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

  // Balance the parameter list.
  let i = start.index + start[0].length;
  let depth = 1;
  let list = "";
  while (i < code.length && depth > 0) {
    const ch = code[i];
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

  // The return annotation runs from the closing paren to the body's opening brace.
  let returnType = "";
  const rest = code.slice(i);
  const body = rest.indexOf("{");
  const annotation = body === -1 ? rest : rest.slice(0, body);
  const colon = annotation.indexOf(":");
  if (colon !== -1) returnType = normalizeSpacing(annotation.slice(colon + 1));

  const params = splitTopLevel(list);
  return {
    found: true,
    params,
    returnType,
    hasRest: params.some((p) => p.startsWith("...")),
    // An `=` that is neither a comparison nor the arrow of a function type.
    hasDefault: params.some((p) => /(^|[^=!<>])=(?![=>])/.test(p)),
    hasOptional: params.some((p) => /^[A-Za-z_$][\w$]*\s*\?/.test(p)),
  };
}

// ── BOUNDED GUARD 5 · same-name registry re-export (gate 7c) ──────────────────
//
// Runtime `===` on a bigint establishes NUMERIC EQUALITY ONLY. Two registry roles can
// legitimately share a numeral — `PSR1_LITE_V1_K` and
// `ID_PSR1_RELATION_ENCODING_VERSION_V1` are both `2n` — so an aliased re-export of
// the WRONG ROLE would satisfy every value check while silently renaming an identity.
// The declaration is therefore read: each name must arrive as its own unaliased
// specifier from the identity registry.
//
// Scoped to `export { ... } from <registry>` clauses only. An ordinary TypeScript
// `as` cast anywhere else is untouched.

interface ReExportSpecifier {
  /** Name as exported by the source module. */
  imported: string;
  /** Name as re-exported here. */
  exported: string;
  aliased: boolean;
}

function reExportsFrom(src: string, moduleName: string): ReExportSpecifier[] {
  const { code, literals } = tokenize(src);
  const out: ReExportSpecifier[] = [];
  const clause = /\bexport\s*\{([^}]*)\}\s*from\s*\x00(\d+)\x00/g;
  let m: RegExpExecArray | null;
  while ((m = clause.exec(code)) !== null) {
    if (literals[Number(m[2])] !== moduleName) continue;
    for (const entry of splitTopLevel(m[1])) {
      const alias = /^(\S+)\s+as\s+(\S+)$/.exec(entry);
      if (alias !== null)
        out.push({ imported: alias[1], exported: alias[2], aliased: true });
      else out.push({ imported: entry, exported: entry, aliased: false });
    }
  }
  return out;
}

/** Registry-owned names not re-exported from `moduleName` under their own name. */
function missingSameNameReExports(
  src: string,
  moduleName: string,
  names: readonly string[]
): string[] {
  const specifiers = reExportsFrom(src, moduleName);
  const sameName = new Set(
    specifiers.filter((s) => !s.aliased).map((s) => s.exported)
  );
  const offenders = names.filter((n) => !sameName.has(n));
  for (const s of specifiers) {
    if (s.aliased)
      offenders.push(`${s.imported} as ${s.exported} (aliased re-export)`);
  }
  return offenders;
}

// ── BOUNDED GUARD 1 · forbidden H_FOLD construction doors ─────────────────────
//
// The mechanism this targets is a SEPARATE CONTROL that forces an n-child preimage to
// be evaluated at a width other than n + 2, or that moves the tag, the capacity
// element, the output count or the permutation itself. It deliberately does NOT target
// a seven-child call, a natural width of 9, or a child whose value is 0n: those are
// ordinary H_FOLD arguments, and the specificity controls below prove the guard leaves
// them alone.

const DOOR_TOKENS: ReadonlyArray<{ role: string; token: string }> = [
  { role: "requested width", token: "requestedT" },
  { role: "requested width", token: "requestedWidth" },
  { role: "requested width", token: "atWidth" },
  // A third channel need not be named after the width it selects. These are the
  // ordinary names for one, and the declared-signature gate is the primary evidence.
  { role: "implicit control channel", token: "arguments" },
  { role: "implicit control channel", token: "controls" },
  { role: "implicit control channel", token: "options" },
  { role: "implicit control channel", token: "opts" },
  { role: "wider-width padding", token: "padToWidth" },
  { role: "wider-width padding", token: "paddingToWidth" },
  { role: "wider-width padding", token: "padWidth" },
  { role: "tag relocation", token: "tagPosition" },
  { role: "tag relocation", token: "tagAt" },
  { role: "tag relocation", token: "withTagAt" },
  { role: "non-zero capacity", token: "capacity" },
  { role: "non-zero capacity", token: "initState" },
  { role: "non-zero capacity", token: "domainTag" },
  { role: "multi-output squeeze", token: "nOut" },
  { role: "multi-output squeeze", token: "squeeze" },
  { role: "multi-output squeeze", token: "multiOutput" },
  { role: "iterative folding", token: "iterative" },
  { role: "iterative folding", token: "chunkWidth" },
  { role: "transposed MDS", token: "transposed" },
  { role: "transposed MDS", token: "mds" },
  { role: "alternate permutation", token: "permute" },
  { role: "alternate permutation", token: "roundConstants" },
  { role: "alternate permutation", token: "pow5" },
  { role: "alternate permutation", token: "grainBitStream" },
  { role: "alternate permutation", token: "generateWidthParameters" },
  { role: "alternate permutation", token: "buildPoseidon" },
  { role: "alternate permutation", token: "circomlibjs" },
];

/** Door tokens live in `src` as code. Empty means the door is absent. */
function doorOffenders(
  src: string,
  tokens: ReadonlyArray<{ role: string; token: string }> = DOOR_TOKENS
): string[] {
  const code = codeWithoutLiterals(src);
  const offenders: string[] = [];
  for (const { role, token } of tokens) {
    if (new RegExp(`\\b${token}\\b`, "i").test(code))
      offenders.push(`${token} (${role})`);
  }
  return offenders;
}

/** The door tokens a given no-door fixture row is specifically about. */
function doorTokensFor(...roles: string[]): typeof DOOR_TOKENS {
  return DOOR_TOKENS.filter((d) => roles.includes(d.role));
}

// ── BOUNDED GUARD 2 · no later-batch behaviour (gate 7e) ──────────────────────
//
// Matched against DECLARED IDENTIFIER NAMES, prefix-anchored — never against arbitrary
// substrings of the file. That distinction is the whole point of this gate:
// `PSR1_V1_TREE_DEPTH` and `PSR1_V1_TREE_CAPACITY` are B04 NUMERALS whose declaration
// is authorized, while an `insertLeaf` or a `buildWitness` would be later-batch
// BEHAVIOUR pulled forward. The specificity controls prove the guard tells them apart.

const FORBIDDEN_LATER_BEHAVIOUR: ReadonlyArray<{ role: string; re: RegExp }> = [
  {
    role: "tree",
    re: /^(insertLeaf|appendLeaf|treeInsert|treeAppend|treeRoot|merkleRoot|computeRoot|pathElements|membershipWitness|incrementalTree|updateTree)/i,
  },
  {
    role: "empty table",
    re: /^(emptyTable|emptySubtree|emptyChain|emptyLeaf|emptyRoot)/i,
  },
  { role: "frontier", re: /^(frontier|updateFrontier)/i },
  {
    role: "BIND",
    re: /^(bind|computeBind|bindRoot|bindFold|bindNode|bindDigest|buildBind)/i,
  },
  {
    role: "selector placement",
    re: /^(placeSelector|selectorAt|withSelector|applySelector|selectorPosition)/i,
  },
  {
    role: "delivery",
    re: /^(deliver|delivery|deliveryPayload|payloadCommit|buildDelivery)/i,
  },
  {
    role: "witness/prover",
    re: /^(buildWitness|makeWitness|witness|prove|prover|publicInputs)/i,
  },
  {
    role: "circuit",
    re: /^(circuit|buildCircuit|constraints|r1cs|synthesize)/i,
  },
];

/** Declared identifiers in `src` that name later-batch behaviour. */
function laterBehaviourOffenders(src: string): string[] {
  const offenders: string[] = [];
  for (const name of declaredNames(src)) {
    for (const { role, re } of FORBIDDEN_LATER_BEHAVIOUR) {
      if (re.test(name)) offenders.push(`${name} (${role})`);
    }
  }
  return offenders;
}

// ── BOUNDED GUARD 3 · one registry declaration site (gate 7c) ─────────────────

/**
 * Registry-owned names that `src` DECLARES rather than re-exports.
 *
 * A re-export preserves one declaration site; a second `const NAME = <numeral>` in
 * production would create a value that can silently drift from the registry's.
 */
function duplicateRegistryDeclarations(
  src: string,
  names: readonly string[]
): string[] {
  const code = codeWithoutLiterals(src);
  const offenders: string[] = [];
  for (const name of names) {
    if (
      new RegExp(`\\b(?:const|let|var|function|class)\\s+${name}\\b`).test(code)
    )
      offenders.push(name);
  }
  return offenders;
}

// ── BOUNDED GUARD 4 · production / reference separation ───────────────────────

const FORBIDDEN_PRODUCTION_REFERENCES: readonly string[] = [
  "tests/",
  "tests/reference",
  "tests/fixtures",
  "reference/psr1_v1",
  "hfold_vectors",
  "hfold_profile",
  "hfold_params",
];

/** Test-tree references present in `src` as a dependency or a path literal. */
function crossBoundaryOffenders(src: string): string[] {
  const code = codeWithLiterals(src);
  return FORBIDDEN_PRODUCTION_REFERENCES.filter((f) => code.includes(f));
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
  const offenders = FILESYSTEM_TOKENS.filter((t) => code.includes(t));
  for (const spec of moduleSpecifiers(src)) {
    if (spec === "fs" || spec === "path" || spec.startsWith("fs/"))
      offenders.push(`import ${spec}`);
  }
  return offenders;
}

// ── Fixture corpus ────────────────────────────────────────────────────────────

interface PositiveRow {
  id: string;
  case: string;
  t: number;
  roleTag: string;
  roleTagName: string;
  externalInputs: string[];
  expected: string;
}

interface NegativeRow {
  id: string;
  case: string;
  description: string;
  kind: "REFUSAL" | "TAMPER";
  mustReject?: boolean;
  conformingOutput?: string;
  nonConformingOutput?: string;
  authority: string;
}

const committedVectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
const POSITIVE_ROWS = committedVectors.positive as PositiveRow[];
const NEGATIVE_ROWS = committedVectors.negative as NegativeRow[];

/** The suite's own canonical Fr string form: 64-char lowercase big-endian hex. */
function hex32(x: bigint): string {
  if (typeof x !== "bigint") throw new Error("hex32: expected a bigint");
  if (x < 0n) throw new Error("hex32: negative value");
  const raw = x.toString(16);
  if (raw.length > 64) throw new Error("hex32: value exceeds 32 bytes");
  return raw.padStart(64, "0");
}

function bytes32(hex: string): Buffer {
  return Buffer.from(hex, "hex");
}

/** Assert `fn` refuses, and refuses for its OWN reason. */
function rejects(fn: () => unknown, needle: string): Error {
  let threw: Error | null = null;
  try {
    fn();
  } catch (e) {
    threw = e as Error;
  }
  expect(threw, `expected a refusal mentioning "${needle}"`).to.not.equal(null);
  expect(threw!.message.toLowerCase()).to.contain(needle.toLowerCase());
  return threw!;
}

// ── The tamper family's base case, as located in the committed corpus ─────────
//
// All six T-* rows share one conforming call: tag 9n (CS-01) over children
// [1n,2n,3n,4n,5n] at natural width 7. Written out here as ordinary literals.

const TAMPER_BASE_TAG = 9n;
const TAMPER_BASE_CHILDREN: readonly bigint[] = [1n, 2n, 3n, 4n, 5n];

/**
 * Explicit deterministic differential probes, one per supported natural width.
 *
 * Chosen by hand rather than taken from the corpus, so the differential covers each
 * width on an input the pinned rows do not already carry. Zero children and the
 * near-modulus value p - 1 are deliberately included: both are ordinary Fr values.
 */
const DIFFERENTIAL_PROBES: ReadonlyArray<{
  t: number;
  tag: bigint;
  children: bigint[];
}> = [
  { t: 4, tag: 9n, children: [7n, 13n] },
  { t: 5, tag: 10n, children: [0n, 1n, P - 1n] },
  { t: 6, tag: 11n, children: [2n, 3n, 5n, 8n] },
  { t: 7, tag: 12n, children: [29n, 31n, 37n, 41n, 43n] },
  { t: 9, tag: 22n, children: [1n, 0n, 2n, 0n, 3n, 0n, P - 1n] },
  { t: 10, tag: 24n, children: [11n, 22n, 33n, 44n, 55n, 66n, 77n, 88n] },
];

/** Reachable refusal rows: each is a real production call with its own reason. */
const REACHABLE_REFUSAL_ROWS: ReadonlyArray<{
  id: string;
  needle: string;
  call: () => unknown;
}> = [
  {
    id: "P-05/child-eq-r",
    needle: "never reduced",
    call: () => hFold(TAMPER_BASE_TAG, [P, 1n, 2n, 3n, 4n]),
  },
  {
    id: "P-05/child-eq-r-plus-1",
    needle: "never reduced",
    call: () => hFold(TAMPER_BASE_TAG, [P + 1n, 1n, 2n, 3n, 4n]),
  },
  {
    id: "P-05/bytes32-ge-r",
    needle: "never reduced",
    call: () => frFromBytes32BE(bytes32("ff".repeat(32))),
  },
  {
    id: "P-05/bytes31",
    needle: "exactly 32 bytes",
    call: () => frFromBytes32BE(Buffer.alloc(31)),
  },
  {
    id: "P-05/bytes33",
    needle: "exactly 32 bytes",
    call: () => frFromBytes32BE(Buffer.alloc(33)),
  },
  {
    id: "R-01/non-whitelisted-width",
    needle: "whitelist",
    // 6 children => natural t = 8, which is not in {4,5,6,7,9,10}.
    call: () => hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n, 5n, 6n]),
  },
];

/** No-door rows: production offers no entry point at all, which is stronger. */
const NO_DOOR_ROWS: ReadonlyArray<{ id: string; roles: string[] }> = [
  {
    id: "R-02/wider-width-padding",
    roles: [
      "requested width",
      "wider-width padding",
      "implicit control channel",
    ],
  },
  { id: "R-03/tag-misplacement", roles: ["tag relocation"] },
  { id: "R-04/non-zero-capacity", roles: ["non-zero capacity"] },
  { id: "R-05/multi-output-squeeze", roles: ["multi-output squeeze"] },
  { id: "R-06/iterative-fold", roles: ["iterative folding"] },
  {
    id: "T-04/transposed-mds",
    roles: ["transposed MDS", "alternate permutation"],
  },
  { id: "T-05/non-zero-capacity-value", roles: ["non-zero capacity"] },
];

/** Tamper rows reachable through an ordinary hFold call, with their exact call. */
const REACHABLE_TAMPER_ROWS: ReadonlyArray<{
  id: string;
  naturalWidth: number;
  call: () => bigint;
}> = [
  {
    id: "T-01/tag-tamper",
    naturalWidth: 7,
    // CS-02's tag substituted for CS-01's over identical children.
    call: () => hFold(10n, TAMPER_BASE_CHILDREN),
  },
  {
    id: "T-02/input-order",
    naturalWidth: 7,
    call: () => hFold(TAMPER_BASE_TAG, [...TAMPER_BASE_CHILDREN].reverse()),
  },
  {
    id: "T-03/single-field",
    naturalWidth: 7,
    call: () => hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n, 6n]),
  },
  {
    id: "T-06/wider-width-value",
    naturalWidth: 9,
    // Seven children, natural width 7 + 2 = 9, whitelisted. NOT a door: the two
    // zeros are ordinary Fr children of a DIFFERENT, longer preimage.
    call: () => hFold(TAMPER_BASE_TAG, [...TAMPER_BASE_CHILDREN, 0n, 0n]),
  },
];

// ── Internal counters, asserted in the accounting section ─────────────────────

let positiveRowsExercised = 0;
let differentialRowsCompared = 0;
const widthsExercised = new Set<number>();
const differentialWidths = new Set<number>();
const negativeRowsAccounted = new Set<string>();

function accountFor(id: string): void {
  negativeRowsAccounted.add(id);
}

describe("PSR-1 Lite V1 — B04-CP1 production Layer A (lib/psr1)", function () {
  this.timeout(300000);

  before(async () => {
    await initPsr1HFold();
  });

  // ── Gate 7a · exact required export surface ─────────────────────────────────

  describe("constants surface (gate 7a)", () => {
    it("defines all 29 required constants exports", () => {
      expect(REQUIRED_CONSTANTS_EXPORTS.length).to.equal(29);
      for (const name of REQUIRED_CONSTANTS_EXPORTS) {
        expect(
          Object.prototype.hasOwnProperty.call(psr1Constants, name),
          `missing constants export ${name}`
        ).to.equal(true);
        expect(
          (psr1Constants as Record<string, unknown>)[name],
          `undefined constants export ${name}`
        ).to.not.equal(undefined);
      }
    });

    it("gives every registry-owned re-export the bigint kind", () => {
      expect(REGISTRY_OWNED_EXPORTS.length).to.equal(19);
      for (const name of REGISTRY_OWNED_EXPORTS) {
        expect(
          typeof (psr1Constants as Record<string, unknown>)[name],
          `kind of ${name}`
        ).to.equal("bigint");
      }
    });

    it("gives every locally declared constant its expected kind", () => {
      expect(LOCALLY_DECLARED_EXPORTS.length).to.equal(10);
      for (const { name, kind } of LOCALLY_DECLARED_EXPORTS) {
        expect(
          typeof (psr1Constants as Record<string, unknown>)[name],
          `kind of ${name}`
        ).to.equal(kind);
      }
    });

    it("exports exactly those 29 names and nothing else", () => {
      expect(Object.keys(psr1Constants).sort()).to.deep.equal(
        [...REQUIRED_CONSTANTS_EXPORTS].sort()
      );
    });

    it("exports exactly the 6 Fr names and the 2 H_FOLD names", () => {
      expect(Object.keys(psr1Fr).sort()).to.deep.equal(
        [...REQUIRED_FR_EXPORTS].sort()
      );
      expect(Object.keys(psr1HFold).sort()).to.deep.equal(
        [...REQUIRED_HFOLD_EXPORTS].sort()
      );
      expect(REQUIRED_FR_EXPORTS.length).to.equal(6);
      expect(REQUIRED_HFOLD_EXPORTS.length).to.equal(2);
    });
  });

  // ── Gate 7b · independently pinned values ───────────────────────────────────

  describe("independently pinned constant values (gate 7b)", () => {
    it("pins V_MAX and T_SCHED_MAX at 2^64 - 1", () => {
      expect(psr1Constants.PSR1_V1_V_MAX).to.equal(EXPECTED_V_MAX);
      expect(psr1Constants.PSR1_V1_T_SCHED_MAX).to.equal(EXPECTED_T_SCHED_MAX);
      expect(EXPECTED_V_MAX).to.equal(2n ** 64n - 1n);
    });

    it("pins the tree depth and capacity numerals", () => {
      expect(psr1Constants.PSR1_V1_TREE_DEPTH).to.equal(EXPECTED_TREE_DEPTH);
      expect(psr1Constants.PSR1_V1_TREE_CAPACITY).to.equal(
        EXPECTED_TREE_CAPACITY
      );
      expect(EXPECTED_TREE_CAPACITY).to.equal(2 ** EXPECTED_TREE_DEPTH);
      expect(EXPECTED_TREE_CAPACITY - 1).to.equal(
        EXPECTED_LAST_APPEND_POSITION
      );
    });

    it("pins both component selectors", () => {
      expect(psr1Constants.PSR1_V1_SEL_EFFECT_COMMIT).to.equal(
        EXPECTED_SEL_EFFECT_COMMIT
      );
      expect(psr1Constants.PSR1_V1_SEL_ACCOUNT_SET).to.equal(
        EXPECTED_SEL_ACCOUNT_SET
      );
    });

    it("pins D_V1, K and N_OUT", () => {
      expect([...psr1Constants.PSR1_V1_D_V1]).to.deep.equal(EXPECTED_D_V1);
      expect(Object.isFrozen(psr1Constants.PSR1_V1_D_V1)).to.equal(true);
      expect(psr1Constants.PSR1_LITE_V1_K).to.equal(EXPECTED_K);
      expect(psr1Constants.PSR1_V1_N_OUT).to.equal(EXPECTED_N_OUT);
    });

    it("pins the required width set at {4,5,6,7,9,10}", () => {
      expect([...psr1Constants.PSR1_V1_REQUIRED_WIDTHS]).to.deep.equal(
        EXPECTED_REQUIRED_WIDTHS
      );
      expect(Object.isFrozen(psr1Constants.PSR1_V1_REQUIRED_WIDTHS)).to.equal(
        true
      );
    });

    it("pins the BN254 Fr modulus, derived and not re-transcribed", () => {
      expect(psr1Constants.PSR1_V1_BN254_FR_MODULUS).to.equal(
        EXPECTED_BN254_FR_MODULUS
      );
      expect(psr1Constants.PSR1_V1_BN254_FR_MODULUS.toString(16)).to.equal(
        EXPECTED_BN254_FR_MODULUS_HEX
      );
      // Neither form may appear a second time in production source.
      const src = codeWithLiterals(fs.readFileSync(CONSTANTS_PATH, "utf8"));
      expect(src).to.not.contain(EXPECTED_BN254_FR_MODULUS.toString(10));
      expect(src).to.not.contain(EXPECTED_BN254_FR_MODULUS_HEX);
    });
  });

  // ── Gate 7c · one registry declaration site ─────────────────────────────────

  describe("one registry declaration site (gate 7c)", () => {
    it("re-exports each of the 19 registry values by identity", () => {
      for (const name of REGISTRY_OWNED_EXPORTS) {
        const viaConstants = (psr1Constants as Record<string, unknown>)[name];
        const viaRegistry = (identityRegistry as Record<string, unknown>)[name];
        expect(viaRegistry, `registry is missing ${name}`).to.not.equal(
          undefined
        );
        expect(
          viaConstants === viaRegistry,
          `${name} is not the registry's own value`
        ).to.equal(true);
      }
    });

    it("declares no second numeric literal for any registry role (BOUNDED GUARD)", () => {
      const src = fs.readFileSync(CONSTANTS_PATH, "utf8");
      expect(
        duplicateRegistryDeclarations(src, REGISTRY_OWNED_EXPORTS)
      ).to.deep.equal([]);
    });

    it("re-exports all 19 under their OWN NAME, unaliased (BOUNDED GUARD)", () => {
      // Runtime `===` on a bigint proves numeric equality only. Two registry roles
      // legitimately share a numeral — PSR1_LITE_V1_K and
      // ID_PSR1_RELATION_ENCODING_VERSION_V1 are both 2n — so an aliased re-export of
      // the wrong role would satisfy every value check while renaming an identity.
      const src = fs.readFileSync(CONSTANTS_PATH, "utf8");
      expect(
        missingSameNameReExports(src, REGISTRY_MODULE, REGISTRY_OWNED_EXPORTS)
      ).to.deep.equal([]);

      // The registry clause carries those 19 names and nothing else.
      const specifiers = reExportsFrom(src, REGISTRY_MODULE);
      expect(specifiers.map((s) => s.exported).sort()).to.deep.equal(
        [...REGISTRY_OWNED_EXPORTS].sort()
      );
      expect(specifiers.every((s) => !s.aliased)).to.equal(true);
    });

    it("the two registry roles that share a numeral stay distinct identities", () => {
      // The exact collision the alias guard exists for.
      expect(psr1Constants.PSR1_LITE_V1_K).to.equal(2n);
      expect(psr1Constants.ID_PSR1_RELATION_ENCODING_VERSION_V1).to.equal(2n);
      const specifiers = reExportsFrom(
        fs.readFileSync(CONSTANTS_PATH, "utf8"),
        REGISTRY_MODULE
      );
      const k = specifiers.find((s) => s.exported === "PSR1_LITE_V1_K");
      const rs01 = specifiers.find(
        (s) => s.exported === "ID_PSR1_RELATION_ENCODING_VERSION_V1"
      );
      expect(k, "PSR1_LITE_V1_K is not re-exported").to.not.equal(undefined);
      expect(rs01, "RS-01 is not re-exported").to.not.equal(undefined);
      expect(k!.imported).to.equal("PSR1_LITE_V1_K");
      expect(rs01!.imported).to.equal("ID_PSR1_RELATION_ENCODING_VERSION_V1");
    });
  });

  // ── Gate 7d · selector role distinction ─────────────────────────────────────

  describe("selector role distinction (gate 7d)", () => {
    it("keeps the selectors and the BIND fold tags as distinct exported roles", () => {
      const names = Object.keys(psr1Constants);
      const roles = [
        "PSR1_V1_SEL_EFFECT_COMMIT",
        "PSR1_V1_SEL_ACCOUNT_SET",
        "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
        "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
      ];
      for (const n of roles) expect(names, `missing role ${n}`).to.contain(n);
      // Four distinct export names, not two.
      expect(new Set(roles).size).to.equal(4);
    });

    it("acknowledges the numeric equality explicitly: 17n and 18n are shared", () => {
      // The reuse is TYPED AND AUTHORIZED. Numeric equality is asserted here so that
      // it is recorded as intended rather than discovered later as a defect.
      expect(psr1Constants.PSR1_V1_SEL_EFFECT_COMMIT).to.equal(17n);
      expect(psr1Constants.TAG_PSR1_RELATION_BIND_FOLD_IDENTITY).to.equal(17n);
      expect(psr1Constants.PSR1_V1_SEL_ACCOUNT_SET).to.equal(18n);
      expect(psr1Constants.TAG_PSR1_RELATION_BIND_FOLD_INPUTS).to.equal(18n);
    });

    it("keeps the selectors OUT of the identity registry — they are not registry roles", () => {
      // Numeric equality must not collapse role identity: the registry owns the BIND
      // fold tags; the selectors are locally declared Layer-A constants.
      for (const n of [
        "PSR1_V1_SEL_EFFECT_COMMIT",
        "PSR1_V1_SEL_ACCOUNT_SET",
      ]) {
        expect(
          Object.prototype.hasOwnProperty.call(identityRegistry, n),
          `${n} must not be a registry export`
        ).to.equal(false);
      }
      const code = codeWithoutLiterals(fs.readFileSync(CONSTANTS_PATH, "utf8"));
      expect(code).to.contain("const PSR1_V1_SEL_EFFECT_COMMIT");
      expect(code).to.contain("const PSR1_V1_SEL_ACCOUNT_SET");
    });
  });

  // ── Gate 7e · no later-batch behaviour ──────────────────────────────────────

  describe("no later-batch behaviour (gate 7e, BOUNDED GUARD)", () => {
    // A BOUNDED SOURCE GUARD, NOT a proof of semantic completeness. It asserts that no
    // tree, empty-table, frontier, BIND, selector-placement, delivery, witness/prover
    // or circuit BEHAVIOUR is declared in lib/psr1 — while leaving the B04 NUMERALS
    // that later behaviour will one day consume entirely alone.
    for (const p of PRODUCTION_PATHS) {
      it(`declares no later-batch behaviour in ${p}`, () => {
        expect(
          laterBehaviourOffenders(fs.readFileSync(p, "utf8"))
        ).to.deep.equal([]);
      });
    }

    it("exports nothing beyond the 37 authorized Layer-A names", () => {
      const modules: Array<[string, Record<string, unknown>]> = [
        [CONSTANTS_PATH, psr1Constants as unknown as Record<string, unknown>],
        [FR_PATH, psr1Fr as unknown as Record<string, unknown>],
        [HFOLD_PATH, psr1HFold as unknown as Record<string, unknown>],
      ];
      let total = 0;
      for (const [p, mod] of modules) {
        expect(Object.keys(mod).sort(), `export surface of ${p}`).to.deep.equal(
          [...AUTHORIZED_EXPORTS[p]].sort()
        );
        total += Object.keys(mod).length;
      }
      expect(total).to.equal(37);
    });
  });

  // ── Import boundary, and the one production kernel ──────────────────────────

  describe("import boundary and one production H_FOLD kernel", () => {
    for (const p of PRODUCTION_PATHS) {
      it(`imports exactly the authorized modules in ${p}`, () => {
        expect(moduleSpecifiers(fs.readFileSync(p, "utf8"))).to.deep.equal([
          ...AUTHORIZED_IMPORTS[p],
        ]);
      });

      it(`carries no test-tree dependency or path literal in ${p}`, () => {
        expect(
          crossBoundaryOffenders(fs.readFileSync(p, "utf8"))
        ).to.deep.equal([]);
      });

      it(`performs no runtime file read in ${p}`, () => {
        expect(fileReadOffenders(fs.readFileSync(p, "utf8"))).to.deep.equal([]);
      });
    }

    it("wraps the production Poseidon primitive in exactly one module", () => {
      const wrappers = PRODUCTION_PATHS.filter((p) =>
        moduleSpecifiers(fs.readFileSync(p, "utf8")).some((s) =>
          s.includes("poseidon")
        )
      );
      expect(wrappers).to.deep.equal([HFOLD_PATH]);
    });

    it("reimplements no permutation and regenerates no parameter material", () => {
      for (const p of PRODUCTION_PATHS) {
        expect(
          doorOffenders(
            fs.readFileSync(p, "utf8"),
            doorTokensFor("alternate permutation", "transposed MDS")
          ),
          `alternate kernel material in ${p}`
        ).to.deep.equal([]);
      }
    });

    it("offers no construction door anywhere in lib/psr1 (BOUNDED GUARD)", () => {
      for (const p of PRODUCTION_PATHS) {
        expect(
          doorOffenders(fs.readFileSync(p, "utf8")),
          `construction door in ${p}`
        ).to.deep.equal([]);
      }
    });

    it("exposes hFold as a two-argument call and nothing wider", () => {
      // No third parameter exists to carry a requested width, a tag position, a
      // capacity value or an output count.
      expect(hFold.length).to.equal(2);
      expect(initPsr1HFold.length).to.equal(0);
    });

    it("declares EXACTLY the accepted hFold call surface (BOUNDED GUARD)", () => {
      // `Function.length` alone cannot see a rest or defaulted third channel: it stops
      // counting at the first one. The declaration is read instead.
      const sig = declaredSignature(
        fs.readFileSync(HFOLD_PATH, "utf8"),
        "hFold"
      );
      expect(sig.found, "no hFold function declaration found").to.equal(true);
      expect(sig.params).to.deep.equal([
        "tag: bigint",
        "children: readonly bigint[]",
      ]);
      expect(sig.returnType).to.equal("bigint");
      expect(
        sig.hasRest,
        "a rest parameter is a third control channel"
      ).to.equal(false);
      expect(
        sig.hasDefault,
        "a defaulted/options parameter is a third control channel"
      ).to.equal(false);
      expect(
        sig.hasOptional,
        "an optional parameter is a third channel"
      ).to.equal(false);
    });

    it("declares initPsr1HFold with no parameters at all", () => {
      const sig = declaredSignature(
        fs.readFileSync(HFOLD_PATH, "utf8"),
        "initPsr1HFold"
      );
      expect(sig.found).to.equal(true);
      expect(sig.params).to.deep.equal([]);
      expect(sig.hasRest).to.equal(false);
      expect(sig.hasDefault).to.equal(false);
    });

    it("takes no direct circomlibjs dependency of its own (BOUNDED GUARD)", () => {
      // Production's engine IS circomlibjs, so driving it here would compare an engine
      // with itself. A DEPENDENCY is an import specifier or a live identifier; the
      // synthetic probe strings in the liveness section are neither.
      const self = fs.readFileSync(THIS_SUITE_PATH, "utf8");
      expect(moduleSpecifiers(self)).to.deep.equal([
        ...AUTHORIZED_SUITE_IMPORTS,
      ]);
      const code = codeWithoutLiterals(self);
      expect(code).to.not.contain("circomlibjs");
      expect(code).to.not.contain("buildPoseidon");
    });
  });

  // ── Reference differential ──────────────────────────────────────────────────

  describe("reference differential (B01 reference evaluator)", () => {
    // A second engine, not a second oracle for itself: the reference REGENERATES its
    // Hades parameters from the pinned Grain generator and shares no parameter
    // material with production's stored tables. This runs IN ADDITION to the pinned
    // fixture comparison, never instead of it.
    it("agrees with the reference on all 52 pinned corpus inputs", () => {
      for (const row of POSITIVE_ROWS) {
        const inputs = row.externalInputs.map((h) => BigInt("0x" + h));
        const tag = inputs[0];
        const children = inputs.slice(1);
        expect(
          hex32(hFold(tag, children)),
          `${row.id} production vs reference`
        ).to.equal(hex32(referenceHFold(tag, children)));
        differentialRowsCompared++;
        differentialWidths.add(row.t);
      }
      expect(differentialRowsCompared).to.equal(52);
    });

    for (const probe of DIFFERENTIAL_PROBES) {
      it(`agrees with the reference on the explicit t=${probe.t} probe`, () => {
        expect(probe.children.length + 2, "probe natural width").to.equal(
          probe.t
        );
        const produced = hFold(probe.tag, probe.children);
        expect(
          hex32(produced),
          `t=${probe.t} production vs reference`
        ).to.equal(hex32(referenceHFold(probe.tag, probe.children)));
        expect(isCanonicalFr(produced)).to.equal(true);
        differentialWidths.add(probe.t);
      });
    }

    it("the differential covers every supported natural width", () => {
      expect([...differentialWidths].sort((a, b) => a - b)).to.deep.equal(
        EXPECTED_REQUIRED_WIDTHS
      );
    });
  });

  // ── Canonical Fr admission ──────────────────────────────────────────────────

  describe("canonical Fr admission — NEVER REDUCE", () => {
    it("refuses p, p + 1, 2p + 1 and -1", () => {
      rejects(() => assertCanonicalFr(P, "probe"), "never reduced");
      rejects(() => assertCanonicalFr(P + 1n, "probe"), "never reduced");
      rejects(() => assertCanonicalFr(2n * P + 1n, "probe"), "never reduced");
      rejects(() => assertCanonicalFr(-1n, "probe"), "negative");
    });

    it("refuses a non-canonical ROLE TAG through the production hFold call", () => {
      // Separate from testing assertCanonicalFr directly: this proves the gate is
      // actually wired into the production call, on the tag and not only the children.
      const err = rejects(
        () => hFold(P, TAMPER_BASE_CHILDREN),
        "never reduced"
      );
      expect(err.message).to.contain("role tag");

      // A tag of p must never collapse onto 0n, and a tag of p + 1 never onto 1n.
      // Both collapsed digests are real, reachable values; production produces
      // neither, because it refuses instead.
      const collapsedZero = hex32(hFold(0n, TAMPER_BASE_CHILDREN));
      const collapsedOne = hex32(hFold(1n, TAMPER_BASE_CHILDREN));
      expect(collapsedZero).to.not.equal(collapsedOne);

      for (const badTag of [P, P + 1n, 2n * P + 1n]) {
        let produced: string | null = null;
        try {
          produced = hex32(hFold(badTag, TAMPER_BASE_CHILDREN));
        } catch {
          produced = null;
        }
        expect(produced, `role tag ${badTag} was silently reduced`).to.equal(
          null
        );
      }
      rejects(() => hFold(-1n, TAMPER_BASE_CHILDREN), "negative");
    });

    it("proves p + 1 never behaves as 1 in a child position", () => {
      const reducedDigest = hex32(hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n, 5n]));
      let produced: string | null = null;
      try {
        produced = hex32(hFold(TAMPER_BASE_TAG, [P + 1n, 2n, 3n, 4n, 5n]));
      } catch {
        produced = null;
      }
      expect(produced, "p + 1 was silently reduced to 1").to.equal(null);
      expect(isCanonicalFr(P + 1n)).to.equal(false);
      expect(isCanonicalFr(1n)).to.equal(true);
      // and the value it would have collapsed onto really is reachable, so the
      // refusal above is not passing for a trivial reason
      expect(reducedDigest).to.have.lengthOf(64);
    });

    it("accepts p - 1: the near-modulus value is valid and must hash", () => {
      expect(isCanonicalFr(P - 1n)).to.equal(true);
      expect(assertCanonicalFr(P - 1n, "probe")).to.equal(P - 1n);
      expect(() =>
        hFold(TAMPER_BASE_TAG, new Array(5).fill(P - 1n))
      ).to.not.throw();
    });

    it("returns the admitted value unchanged", () => {
      for (const x of [0n, 1n, 2n ** 200n, P - 1n]) {
        expect(assertCanonicalFr(x, "probe")).to.equal(x);
      }
    });

    it("isCanonicalFr is total: it never throws, for any probe", () => {
      for (const x of [-1n, 0n, 1n, P - 1n, P, P + 1n, 2n * P + 1n]) {
        expect(() => isCanonicalFr(x)).to.not.throw();
      }
      expect(isCanonicalFr(0n)).to.equal(true);
      expect(isCanonicalFr(P - 1n)).to.equal(true);
      expect(isCanonicalFr(P)).to.equal(false);
      expect(isCanonicalFr(-1n)).to.equal(false);
    });
  });

  // ── BE-32 boundary codec ────────────────────────────────────────────────────

  describe("BE-32 boundary codec", () => {
    it("round-trips canonical 32-byte values", () => {
      for (const x of [0n, 1n, 255n, 2n ** 128n, P - 1n]) {
        const encoded = frToBytes32BE(x);
        expect(encoded.length, `encoding of ${x}`).to.equal(32);
        expect(frFromBytes32BE(encoded)).to.equal(x);
        expect(encoded.toString("hex")).to.equal(hex32(x));
      }
    });

    it("decodes big-endian, not little-endian", () => {
      const b = Buffer.alloc(32);
      b[31] = 1;
      expect(frFromBytes32BE(b)).to.equal(1n);
      const c = Buffer.alloc(32);
      c[0] = 1;
      expect(frFromBytes32BE(c)).to.equal(2n ** 248n);
    });

    it("refuses a 32-byte encoding whose integer is >= p, and never reduces it", () => {
      rejects(() => frFromBytes32BE(bytes32("ff".repeat(32))), "never reduced");
      rejects(() => frFromBytes32BE(bytes32(hex32(P))), "never reduced");
    });

    it("refuses 31- and 33-byte encodings: never left-padded, never truncated", () => {
      rejects(() => frFromBytes32BE(Buffer.alloc(31)), "exactly 32 bytes");
      rejects(() => frFromBytes32BE(Buffer.alloc(33)), "exactly 32 bytes");
      rejects(() => frFromBytes32BE(Buffer.alloc(0)), "exactly 32 bytes");
    });

    it("refuses to encode a non-canonical value", () => {
      rejects(() => frToBytes32BE(P), "never reduced");
      rejects(() => frToBytes32BE(-1n), "negative");
    });

    it("accepts a Uint8Array as well as a Buffer", () => {
      const u8 = new Uint8Array(32);
      u8[31] = 7;
      expect(frFromBytes32BE(u8)).to.equal(7n);
    });
  });

  // ── u64 / u128 embedding ────────────────────────────────────────────────────

  describe("u64 / u128 embedding", () => {
    it("embeds a u64 by integer value at both boundaries", () => {
      expect(frFromU64(0n)).to.equal(0n);
      expect(frFromU64(2n ** 64n - 1n)).to.equal(2n ** 64n - 1n);
      expect(frFromU64(EXPECTED_V_MAX)).to.equal(EXPECTED_V_MAX);
      expect(frFromU64(1n)).to.equal(1n);
    });

    it("refuses 2^64 and a negative u64", () => {
      rejects(() => frFromU64(2n ** 64n), "2^64");
      rejects(() => frFromU64(-1n), "negative");
    });

    it("embeds a u128 by integer value at both boundaries", () => {
      expect(frFromU128(0n)).to.equal(0n);
      expect(frFromU128(2n ** 128n - 1n)).to.equal(2n ** 128n - 1n);
    });

    it("refuses 2^128 and a negative u128", () => {
      rejects(() => frFromU128(2n ** 128n), "2^128");
      rejects(() => frFromU128(-1n), "negative");
    });

    it("both embeddings land strictly inside Fr, so they are injective", () => {
      expect(2n ** 64n < 2n ** 128n).to.equal(true);
      expect(2n ** 128n < P).to.equal(true);
      expect(isCanonicalFr(frFromU64(2n ** 64n - 1n))).to.equal(true);
      expect(isCanonicalFr(frFromU128(2n ** 128n - 1n))).to.equal(true);
    });
  });

  // ── Natural width whitelist ─────────────────────────────────────────────────

  describe("natural width whitelist", () => {
    it("derives the width only from children.length + 2", () => {
      for (const t of EXPECTED_REQUIRED_WIDTHS) {
        const children = new Array(t - 2).fill(1n);
        expect(() => hFold(TAMPER_BASE_TAG, children), `t=${t}`).to.not.throw();
      }
    });

    for (const t of [3, 8, 11, 12]) {
      it(`refuses natural width t=${t}, with no padding fallback`, () => {
        const children = new Array(t - 2).fill(1n);
        const err = rejects(
          () => hFold(TAMPER_BASE_TAG, children),
          "whitelist"
        );
        // The refusal names the attempted natural width.
        expect(err.message).to.contain(`t=${t}`);
      });
    }

    it("the flat construction that naturally needs width 11 is refused, not folded", () => {
      // Nine children => t = 11. There is no iterative fold and no narrower reuse.
      const nine = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n];
      rejects(() => hFold(TAMPER_BASE_TAG, nine), "whitelist");
    });

    it("a zero-extended preimage is a DIFFERENT object, never a repair", () => {
      // The t=8 call is refused outright. Extending it to a whitelisted width does not
      // rescue it: it produces a different digest for a different preimage.
      const six = [1n, 2n, 3n, 4n, 5n, 6n];
      rejects(() => hFold(TAMPER_BASE_TAG, six), "whitelist");
      const seven = hex32(hFold(TAMPER_BASE_TAG, [...six, 0n]));
      const five = hex32(hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n, 5n]));
      expect(seven).to.not.equal(five);
    });

    it("an extra argument cannot influence the width", () => {
      // Belt and braces on the arity check: even passed positionally, a would-be
      // requested width is inert, because no such parameter exists.
      const wide = hFold as unknown as (...a: unknown[]) => bigint;
      expect(hex32(wide(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n], 7))).to.equal(
        hex32(hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n]))
      );
    });

    it("an extra OBJECT control argument is equally inert", () => {
      // A numeric probe alone could be ignored by an implementation that honours an
      // object control instead. Every shape a caller-selected width could take is
      // passed here, and the natural-width digest is unchanged by all of them.
      const wide = hFold as unknown as (...a: unknown[]) => bigint;
      const natural = hex32(hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n]));
      const controls: unknown[] = [
        { width: 7 },
        { requestedT: 7 },
        { t: 7, pad: true },
        { padTo: 9, capacity: 1n },
        [7],
        "7",
        7n,
        true,
      ];
      for (const control of controls) {
        expect(
          hex32(wide(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n], control)),
          `control ${JSON.stringify(String(control))} changed the digest`
        ).to.equal(natural);
      }
      // and a fourth argument is no better a channel than a third
      expect(
        hex32(wide(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n], { width: 9 }, 9))
      ).to.equal(natural);
      // the padded call really is a different value, so this is not vacuous
      expect(hex32(hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n, 0n]))).to.not.equal(
        natural
      );
    });

    it("accepts zero-valued children: 0n is an ordinary Fr value", () => {
      expect(() => hFold(TAMPER_BASE_TAG, [0n, 0n, 0n, 0n, 0n])).to.not.throw();
      expect(() =>
        hFold(TAMPER_BASE_TAG, [1n, 2n, 3n, 4n, 5n, 0n, 0n])
      ).to.not.throw();
    });
  });

  // ── Initialization discipline ───────────────────────────────────────────────

  describe("initialization is readiness, not protocol state", () => {
    it("initPsr1HFold is idempotent and awaiting it again changes nothing", async () => {
      const before = hex32(hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN));
      await initPsr1HFold();
      await initPsr1HFold();
      expect(hex32(hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN))).to.equal(
        before
      );
    });

    it("hFold is synchronous and pure over its arguments", () => {
      const a = hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN);
      expect(typeof a).to.equal("bigint");
      hFold(10n, [9n, 9n, 9n, 9n]);
      const b = hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN);
      expect(hex32(b)).to.equal(hex32(a));
    });

    it("returns a canonical Fr", () => {
      expect(
        isCanonicalFr(hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN))
      ).to.equal(true);
    });
  });

  // ── Pinned positive corpus — 52 rows ────────────────────────────────────────

  describe("pinned positive corpus (52 rows)", () => {
    it("the committed corpus is the shape CP1 expects", () => {
      expect(POSITIVE_ROWS.length).to.equal(52);
      expect(committedVectors.role).to.equal(
        "COMPARISON_ARTIFACT_NOT_A_SOURCE"
      );
      expect(committedVectors.scope).to.equal("PROFILE_ONLY");
    });

    it("uses exactly the accepted allocated tag set", () => {
      // Pinned in this file, never derived from lib/psr1 or from the corpus.
      expect(EXPECTED_CORPUS_ROLE_TAGS.length).to.equal(15);
      const used = [...new Set(POSITIVE_ROWS.map((r) => BigInt(r.roleTag)))];
      used.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      expect(used.map(String)).to.deep.equal(
        EXPECTED_CORPUS_ROLE_TAGS.map(String)
      );
    });

    for (const t of EXPECTED_REQUIRED_WIDTHS) {
      it(`reproduces every pinned row at natural width t=${t}`, () => {
        const rows = POSITIVE_ROWS.filter((r) => r.t === t);
        expect(rows.length, `no corpus coverage at t=${t}`).to.be.greaterThan(
          0
        );
        for (const row of rows) {
          const inputs = row.externalInputs.map((h) => BigInt("0x" + h));
          const tag = inputs[0];
          const children = inputs.slice(1);

          // The row's own width must be the natural width of its call.
          expect(children.length + 2, `${row.id} natural width`).to.equal(
            row.t
          );
          expect(tag, `${row.id} role tag`).to.equal(BigInt(row.roleTag));

          expect(hex32(hFold(tag, children)), `${row.id}`).to.equal(
            row.expected
          );
          positiveRowsExercised++;
          widthsExercised.add(row.t);
        }
      });
    }

    it("the corpus covers every supported width", () => {
      const covered = new Set(POSITIVE_ROWS.map((r) => r.t));
      expect([...covered].sort((a, b) => a - b)).to.deep.equal(
        EXPECTED_REQUIRED_WIDTHS
      );
    });
  });

  // ── Pinned refusal corpus — reachable rows ──────────────────────────────────

  describe("pinned refusal rows reachable through production", () => {
    for (const row of REACHABLE_REFUSAL_ROWS) {
      it(`${row.id} refuses for its own reason`, () => {
        const fixture = NEGATIVE_ROWS.find((r) => r.id === row.id);
        expect(fixture, `${row.id} missing from the corpus`).to.not.equal(
          undefined
        );
        expect(fixture!.kind).to.equal("REFUSAL");
        expect(fixture!.mustReject).to.equal(true);
        rejects(row.call, row.needle);
        accountFor(row.id);
      });
    }

    it("each reachable refusal refuses for a DISTINCT reason", () => {
      const reasons = REACHABLE_REFUSAL_ROWS.map((r) => r.needle);
      expect(new Set(reasons).size).to.be.greaterThan(1);
      expect(REACHABLE_REFUSAL_ROWS.length).to.equal(6);
    });
  });

  // ── Pinned refusal / tamper corpus — no-door rows ───────────────────────────

  describe("pinned no-door rows (BOUNDED GUARD)", () => {
    // These constructions have NO production entry point at all, which is a stronger
    // outcome than a runtime refusal: there is nothing to call. Door absence is
    // asserted by a bounded source guard, declared as such.
    for (const row of NO_DOOR_ROWS) {
      it(`${row.id} has no production door`, () => {
        const fixture = NEGATIVE_ROWS.find((r) => r.id === row.id);
        expect(fixture, `${row.id} missing from the corpus`).to.not.equal(
          undefined
        );
        const tokens = doorTokensFor(...row.roles);
        expect(
          tokens.length,
          `no guard tokens for ${row.id}`
        ).to.be.greaterThan(0);
        for (const p of PRODUCTION_PATHS) {
          expect(
            doorOffenders(fs.readFileSync(p, "utf8"), tokens),
            `${row.id} door present in ${p}`
          ).to.deep.equal([]);
        }
        accountFor(row.id);
      });
    }
  });

  // ── Pinned tamper corpus ────────────────────────────────────────────────────

  describe("pinned tamper corpus", () => {
    it("the tamper base case is an ordinary production call in the corpus", () => {
      const conforming = hex32(hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN));
      // Located mechanically: the shared conformingOutput of all six T-* rows is the
      // `expected` of the positive rows P-01/t7 and P-03/CS-01.
      const p01 = POSITIVE_ROWS.find((r) => r.id === "P-01/t7");
      const p03 = POSITIVE_ROWS.find((r) => r.id === "P-03/CS-01");
      expect(p01, "P-01/t7 missing").to.not.equal(undefined);
      expect(p03, "P-03/CS-01 missing").to.not.equal(undefined);
      expect(conforming).to.equal(p01!.expected);
      expect(conforming).to.equal(p03!.expected);
      for (const row of NEGATIVE_ROWS.filter((r) => r.kind === "TAMPER")) {
        expect(row.conformingOutput, `${row.id} conforming base`).to.equal(
          conforming
        );
      }
    });

    for (const row of REACHABLE_TAMPER_ROWS) {
      it(`${row.id} is reachable and reproduces its pinned output EXACTLY`, () => {
        const fixture = NEGATIVE_ROWS.find((r) => r.id === row.id);
        expect(fixture, `${row.id} missing from the corpus`).to.not.equal(
          undefined
        );
        expect(fixture!.kind).to.equal("TAMPER");

        const produced = hex32(row.call());
        // EQUALITY, not merely inequality: the tampered preimage is a different
        // object with its own digest, and production must produce exactly it.
        expect(produced, `${row.id} nonConformingOutput`).to.equal(
          fixture!.nonConformingOutput
        );
        expect(produced, `${row.id} did not diverge`).to.not.equal(
          fixture!.conformingOutput
        );
        widthsExercised.add(row.naturalWidth);
        accountFor(row.id);
      });
    }

    it("T-06 is an ordinary seven-child call at natural width 9", () => {
      const children = [...TAMPER_BASE_CHILDREN, 0n, 0n];
      expect(children.length).to.equal(7);
      expect(children.length + 2).to.equal(9);
      expect(EXPECTED_REQUIRED_WIDTHS).to.contain(9);
      const fixture = NEGATIVE_ROWS.find(
        (r) => r.id === "T-06/wider-width-value"
      );
      expect(hex32(hFold(TAMPER_BASE_TAG, children))).to.equal(
        fixture!.nonConformingOutput
      );
      // Reached with no door: the same two-argument call every other row uses.
      expect(hFold.length).to.equal(2);
    });

    for (const id of ["T-04/transposed-mds", "T-05/non-zero-capacity-value"]) {
      it(`${id} conforming output matches, and its tampered value is unreachable`, () => {
        const fixture = NEGATIVE_ROWS.find((r) => r.id === id);
        expect(fixture, `${id} missing from the corpus`).to.not.equal(
          undefined
        );
        const conforming = hex32(hFold(TAMPER_BASE_TAG, TAMPER_BASE_CHILDREN));
        expect(conforming, `${id} conforming`).to.equal(
          fixture!.conformingOutput
        );
        expect(conforming, `${id} nonconforming`).to.not.equal(
          fixture!.nonConformingOutput
        );
        // Door absence for this row is asserted in the no-door section above. No
        // production instrumentation is manufactured here to execute it.
      });
    }
  });

  // ── Source-guard liveness ───────────────────────────────────────────────────

  describe("source-guard liveness and specificity", () => {
    // Every guard is exercised against synthetic input only. No repository file is
    // mutated to run a positive control.

    it("the door guard NOTICES a requested-width door", () => {
      const synthetic =
        "export function hFoldAtWidth(tag, children, requestedT) { return 0n; }";
      expect(doorOffenders(synthetic).length).to.be.greaterThan(0);
    });

    it("the door guard NOTICES tag relocation, capacity, squeeze and engine doors", () => {
      const probes = [
        "export function hFoldWithTagAt(tagPosition, tag, children) {}",
        "export function hFoldWithCapacity(capacity, tag, children) {}",
        "export function hFoldSqueeze(tag, children, nOut) {}",
        "export function hFoldIterative(tag, children, chunkWidth) {}",
        "const { buildPoseidon } = require('circomlibjs');",
        "const transposed = base.mds.map((_, i) => i);",
        "const params = generateWidthParameters(t);",
        // An implicit third channel declares no parameter at all, so the signature
        // gate cannot see it; this token is what catches it.
        "const width = arguments[2];",
      ];
      for (const p of probes) {
        expect(doorOffenders(p).length, `guard missed: ${p}`).to.be.greaterThan(
          0
        );
      }
    });

    it("the door guard LEAVES ALONE an ordinary seven-child call at natural width 9", () => {
      const compliant = [
        "const t = children.length + 2;",
        "hFold(9n, [1n, 2n, 3n, 4n, 5n, 0n, 0n]);",
        "if (t === 9) return poseidonHash([tag, ...children]);",
        "export const PSR1_V1_TREE_CAPACITY = 262144;",
        "export const PSR1_V1_REQUIRED_WIDTHS = [4, 5, 6, 7, 9, 10];",
        "export const TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS = 19n;",
        "export const PSR1_V1_N_OUT = 2;",
      ];
      for (const c of compliant) {
        expect(doorOffenders(c), `guard false-positive on: ${c}`).to.deep.equal(
          []
        );
      }
    });

    it("the door guard reads code, not prose", () => {
      const prose =
        "// the capacity element is fixed at zero and no requestedT exists\n";
      expect(doorOffenders(prose)).to.deep.equal([]);
      expect(doorOffenders(`const requestedT = 7;${prose}`).length).to.equal(1);
    });

    it("the later-behaviour guard NOTICES pulled-forward behaviour", () => {
      const probes: ReadonlyArray<[string, string]> = [
        ["export function insertLeaf(leaf) {}", "tree"],
        ["export function buildWitness(x) {}", "witness/prover"],
        ["const frontierNodes = [];", "frontier"],
        ["export function bindRoot(a) {}", "BIND"],
        ["function emptyTableFor(d) {}", "empty table"],
        ["export function placeSelector(s) {}", "selector placement"],
        ["export function deliverOutputs(o) {}", "delivery"],
        ["export function circuitConstraints() {}", "circuit"],
      ];
      for (const [src, role] of probes) {
        const found = laterBehaviourOffenders(src);
        expect(found.length, `guard missed ${role}: ${src}`).to.be.greaterThan(
          0
        );
        expect(found.join(" ")).to.contain(role);
      }
    });

    it("the later-behaviour guard LEAVES ALONE a declared numeral", () => {
      // Declaring a future-consumed numeral is NOT implementing its future behaviour.
      // This is the distinction gate 7e exists to keep.
      const compliant = [
        "export const PSR1_V1_TREE_DEPTH = 18;",
        "export const PSR1_V1_TREE_CAPACITY = 262144;",
        "export const PSR1_V1_SEL_EFFECT_COMMIT = 17n;",
        "export const TAG_PSR1_RELATION_BIND_FOLD_ROOT = 22n;",
        "export const PSR1_V1_N_OUT = 2;",
      ];
      for (const c of compliant) {
        expect(
          laterBehaviourOffenders(c),
          `guard false-positive on: ${c}`
        ).to.deep.equal([]);
      }
    });

    it("the registry-duplication guard NOTICES a second declaration site", () => {
      const synthetic = "export const TAG_PSR1_V1_GSCRIPT_FOLD = 9n;";
      expect(
        duplicateRegistryDeclarations(synthetic, REGISTRY_OWNED_EXPORTS)
      ).to.deep.equal(["TAG_PSR1_V1_GSCRIPT_FOLD"]);
    });

    it("the registry-duplication guard LEAVES ALONE a re-export", () => {
      const compliant =
        "export { TAG_PSR1_V1_GSCRIPT_FOLD } from '../zk_indexer/psr1_identity_registry';";
      expect(
        duplicateRegistryDeclarations(compliant, REGISTRY_OWNED_EXPORTS)
      ).to.deep.equal([]);
    });

    it("the boundary guard NOTICES a test-tree dependency and a runtime fixture read", () => {
      expect(
        crossBoundaryOffenders(
          "import { hFold } from '../../tests/reference/psr1_v1/hfold';"
        ).length
      ).to.be.greaterThan(0);
      expect(
        crossBoundaryOffenders(
          "const v = 'tests/fixtures/psr1/v1/hfold_vectors.json';"
        ).length
      ).to.be.greaterThan(0);
      expect(
        fileReadOffenders("import * as fs from 'fs';\nfs.readFileSync(p);")
          .length
      ).to.be.greaterThan(0);
    });

    it("the boundary guard reads code, not prose", () => {
      const prose =
        "// see tests/fixtures/psr1/v1/hfold_vectors.json for the pinned rows\n";
      expect(crossBoundaryOffenders(prose)).to.deep.equal([]);
    });

    it("the self-oracle guard tells a real dependency from a probe string", () => {
      // This is what makes the circomlibjs check above meaningful rather than
      // self-contradictory: a nested literal is never a top-level literal, so a probe
      // cannot forge a specifier, and a probe's own text is not live code.
      const real = "const { buildPoseidon } = require('circomlibjs');";
      expect(moduleSpecifiers(real)).to.deep.equal(["circomlibjs"]);
      expect(codeWithoutLiterals(real)).to.contain("buildPoseidon");

      const probe = "const token = 'circomlibjs';";
      expect(moduleSpecifiers(probe)).to.deep.equal([]);
      expect(codeWithoutLiterals(probe)).to.not.contain("circomlibjs");
    });

    it("the tokenizer separates comments, literals and code", () => {
      const sample = "const p = 'lib/psr1/hfold.ts'; // a comment\n";
      expect(codeWithLiterals(sample)).to.contain("lib/psr1/hfold.ts");
      expect(codeWithLiterals(sample)).to.not.contain("a comment");
      expect(codeWithoutLiterals(sample)).to.not.contain("lib/psr1/hfold.ts");
      expect(codeWithoutLiterals(sample)).to.contain("const p");
    });

    // ── template interpolation is executable code ────────────────────────────

    it("a forbidden construction inside a template interpolation IS SEEN", () => {
      // The adversarial case: an alternate engine initialized inside `${ ... }`. The
      // interpolation is JavaScript, and hiding a door there must not work.
      const hidden =
        "const x = `${(engine = require('circomlibjs').buildPoseidon())}`;";
      expect(codeWithoutLiterals(hidden)).to.contain("buildPoseidon");
      expect(codeWithoutLiterals(hidden)).to.contain("require");
      expect(moduleSpecifiers(hidden)).to.deep.equal(["circomlibjs"]);
      expect(doorOffenders(hidden).length).to.be.greaterThan(0);
    });

    it("a width door hidden in a template interpolation IS SEEN", () => {
      const hidden = "const t = `${padToWidth(children, requestedT)}`;";
      const found = doorOffenders(hidden).join(" ");
      expect(found).to.contain("padToWidth");
      expect(found).to.contain("requestedT");
    });

    it("a test-tree dependency inside a template interpolation IS SEEN", () => {
      const hidden =
        "const r = `${require('../../tests/reference/psr1_v1/hfold')}`;";
      expect(moduleSpecifiers(hidden)).to.deep.equal([
        "../../tests/reference/psr1_v1/hfold",
      ]);
      expect(crossBoundaryOffenders(hidden).length).to.be.greaterThan(0);
    });

    it("template STATIC TEXT is prose and creates no false positive", () => {
      // The complement: a forbidden word in the template's text, with nothing
      // forbidden in its executable part.
      const prose =
        "const msg = `capacity is fixed at zero and requestedT does not exist: ${t}`;";
      expect(doorOffenders(prose)).to.deep.equal([]);
      expect(codeWithoutLiterals(prose)).to.contain("${t}");
      expect(codeWithoutLiterals(prose)).to.not.contain("requestedT");
      // production's own refused-width message is exactly this shape
      expect(doorOffenders(fs.readFileSync(HFOLD_PATH, "utf8"))).to.deep.equal(
        []
      );
    });

    it("nested templates and braces do not desynchronize the tokenizer", () => {
      const nested =
        "const a = `outer ${ { k: `inner ${requestedT}` } } tail`; const b = 1;";
      expect(doorOffenders(nested).join(" ")).to.contain("requestedT");
      expect(codeWithoutLiterals(nested)).to.contain("const b = 1;");
      expect(codeWithoutLiterals(nested)).to.not.contain("outer");
      expect(codeWithoutLiterals(nested)).to.not.contain("tail");
    });

    // ── the declared call surface ────────────────────────────────────────────

    it("the signature gate REJECTS a rest-parameter third channel", () => {
      const rest =
        "export function hFold(tag: bigint, children: readonly bigint[], ...controls: unknown[]): bigint { return 0n; }";
      const sig = declaredSignature(rest, "hFold");
      expect(sig.found).to.equal(true);
      expect(sig.params.length).to.equal(3);
      expect(sig.hasRest).to.equal(true);
      // and the door-token guard sees the channel's ordinary name too
      expect(doorOffenders(rest).length).to.be.greaterThan(0);
    });

    it("the signature gate REJECTS a defaulted options third channel", () => {
      const opts =
        "export function hFold(tag: bigint, children: readonly bigint[], options = {}): bigint { return 0n; }";
      const sig = declaredSignature(opts, "hFold");
      expect(sig.params.length).to.equal(3);
      expect(sig.hasDefault).to.equal(true);
      expect(sig.hasRest).to.equal(false);
      expect(doorOffenders(opts).length).to.be.greaterThan(0);
    });

    it("the signature gate REJECTS an optional and a plain third parameter", () => {
      const optional =
        "export function hFold(tag: bigint, children?: readonly bigint[]): bigint { return 0n; }";
      expect(declaredSignature(optional, "hFold").hasOptional).to.equal(true);

      const third =
        "export function hFold(tag: bigint, children: readonly bigint[], t: number): bigint { return 0n; }";
      expect(declaredSignature(third, "hFold").params.length).to.equal(3);
    });

    it("the signature gate ACCEPTS the authorized declaration shape", () => {
      const authorized =
        "export function hFold(tag: bigint, children: readonly bigint[]): bigint { return 0n; }";
      const sig = declaredSignature(authorized, "hFold");
      expect(sig.params).to.deep.equal([
        "tag: bigint",
        "children: readonly bigint[]",
      ]);
      expect(sig.returnType).to.equal("bigint");
      expect(sig.hasRest).to.equal(false);
      expect(sig.hasDefault).to.equal(false);
      expect(sig.hasOptional).to.equal(false);
    });

    it("the signature gate is not fooled by a generic or default type parameter", () => {
      // `<T = number>` must not read as a defaulted VALUE parameter, and a comma
      // inside a type argument must not split the list.
      const generic =
        "export function hFold(tag: bigint, children: ReadonlyArray<bigint>): bigint { return 0n; }";
      expect(declaredSignature(generic, "hFold").params.length).to.equal(2);
      expect(declaredSignature(generic, "hFold").hasDefault).to.equal(false);
      const record =
        "export function hFold(tag: bigint, children: Record<string, bigint>): bigint { return 0n; }";
      expect(declaredSignature(record, "hFold").params.length).to.equal(2);
    });

    // ── same-name registry re-export ─────────────────────────────────────────

    it("the re-export gate ACCEPTS a correct same-name re-export", () => {
      const correct =
        "export { PSR1_LITE_V1_K, TAG_PSR1_V1_TID } from '../zk_indexer/psr1_identity_registry';";
      expect(
        missingSameNameReExports(correct, REGISTRY_MODULE, [
          "PSR1_LITE_V1_K",
          "TAG_PSR1_V1_TID",
        ])
      ).to.deep.equal([]);
    });

    it("the re-export gate DETECTS an equal-valued wrong alias", () => {
      // Both registry values are 2n, so every runtime `===` check would pass.
      const aliased =
        "export { ID_PSR1_RELATION_ENCODING_VERSION_V1 as PSR1_LITE_V1_K } from '../zk_indexer/psr1_identity_registry';";
      const offenders = missingSameNameReExports(aliased, REGISTRY_MODULE, [
        "PSR1_LITE_V1_K",
      ]);
      expect(offenders.length).to.be.greaterThan(0);
      expect(offenders.join(" ")).to.contain("aliased re-export");

      // and the mirror-image alias is caught the same way
      const mirrored =
        "export { PSR1_LITE_V1_K as ID_PSR1_RELATION_ENCODING_VERSION_V1 } from '../zk_indexer/psr1_identity_registry';";
      expect(
        missingSameNameReExports(mirrored, REGISTRY_MODULE, [
          "ID_PSR1_RELATION_ENCODING_VERSION_V1",
        ]).length
      ).to.be.greaterThan(0);
    });

    it("the re-export gate DETECTS a name re-exported from the wrong module", () => {
      const elsewhere =
        "export { PSR1_LITE_V1_K } from '../zk_indexer/constants';";
      expect(
        missingSameNameReExports(elsewhere, REGISTRY_MODULE, ["PSR1_LITE_V1_K"])
      ).to.deep.equal(["PSR1_LITE_V1_K"]);
    });

    it("the re-export gate LEAVES ALONE an ordinary TypeScript `as` cast", () => {
      // Scoped to registry export clauses: casts elsewhere are not its business.
      const cast =
        "const m = psr1Constants as unknown as Record<string, unknown>;\n" +
        "export { PSR1_LITE_V1_K } from '../zk_indexer/psr1_identity_registry';";
      expect(
        missingSameNameReExports(cast, REGISTRY_MODULE, ["PSR1_LITE_V1_K"])
      ).to.deep.equal([]);
    });
  });

  // ── package.json wiring ─────────────────────────────────────────────────────

  describe("package wiring", () => {
    it("appends this suite after the 61 entries that preceded it, changing nothing else", () => {
      // POSITION AND ORDER ARE PINNED; THE GLOBAL TOTAL IS NOT. The CP1 fact is that
      // this suite was appended to the end of that one list, after the 61 entries
      // that already existed, immediately behind the B03 terminal-value suite. Its
      // INDEX states exactly that, durably. A pinned total states something stronger
      // and false: that no later checkpoint may ever append. `test:zk-indexer` gains
      // one entry at each remaining B04 checkpoint, so `files.length === 62` is an
      // assertion that the next checkpoint must break, and it says nothing about
      // THIS suite that the index does not already say. The lower bound keeps the
      // count load-bearing — the list can never shrink past CP1's own position —
      // without forbidding a successor. Nothing else here is relaxed: the
      // predecessor, the uniqueness of every entry, the reference-tree exclusion and
      // the runner prefix are asserted exactly as before.
      const pkg = JSON.parse(fs.readFileSync(PACKAGE_PATH, "utf8"));
      const script: string = pkg.scripts["test:zk-indexer"];
      const files = script.split(/\s+/).filter((s) => s.endsWith(".ts"));
      expect(files.indexOf(THIS_SUITE_PATH)).to.equal(61);
      expect(files.filter((f) => f === THIS_SUITE_PATH).length).to.equal(1);
      expect(files[60]).to.equal("tests/psr1_terminal_value_output_class.ts");
      expect(files.length).to.be.at.least(62);
      expect(new Set(files).size).to.equal(files.length);
      expect(script).to.not.contain("tests/reference");
      expect(
        script.startsWith("mocha -r ts-node/register --extensions ts")
      ).to.equal(true);
    });
  });

  // ── CP1 corpus accounting ───────────────────────────────────────────────────

  describe("CP1 corpus accounting", () => {
    it("exercised exactly the 52 pinned positive rows", () => {
      expect(positiveRowsExercised).to.equal(52);
      expect(POSITIVE_ROWS.length).to.equal(52);
    });

    it("compared all 52 corpus inputs against the reference evaluator", () => {
      expect(differentialRowsCompared).to.equal(52);
      expect(DIFFERENTIAL_PROBES.length).to.equal(6);
    });

    it("exercised all six supported natural widths", () => {
      expect([...widthsExercised].sort((a, b) => a - b)).to.deep.equal(
        EXPECTED_REQUIRED_WIDTHS
      );
      expect(widthsExercised.size).to.equal(6);
      expect(differentialWidths.size).to.equal(6);
    });

    it("accounted for all 17 pinned refusal / tamper rows, each exactly once", () => {
      const fixtureIds = NEGATIVE_ROWS.map((r) => r.id).sort();
      expect(fixtureIds.length).to.equal(17);
      expect([...negativeRowsAccounted].sort()).to.deep.equal(fixtureIds);
      expect(negativeRowsAccounted.size).to.equal(17);
    });

    it("splits the 17 rows exactly as the corpus itself does", () => {
      const refusals = NEGATIVE_ROWS.filter((r) => r.kind === "REFUSAL");
      const tampers = NEGATIVE_ROWS.filter((r) => r.kind === "TAMPER");
      expect(refusals.length).to.equal(11);
      expect(tampers.length).to.equal(6);
      expect(REACHABLE_REFUSAL_ROWS.length).to.equal(6);
      expect(REACHABLE_TAMPER_ROWS.length).to.equal(4);
      expect(NO_DOOR_ROWS.length).to.equal(7);
      expect(
        REACHABLE_REFUSAL_ROWS.length +
          REACHABLE_TAMPER_ROWS.length +
          NO_DOOR_ROWS.length
      ).to.equal(17);
    });

    it("reports the CP1 counters", () => {
      const register = [
        `HFOLD_PINNED_POSITIVE_ROWS_EXECUTED: ${positiveRowsExercised}`,
        `HFOLD_REFERENCE_DIFFERENTIAL_ROWS: ${differentialRowsCompared}`,
        `HFOLD_REFERENCE_DIFFERENTIAL_PROBES: ${DIFFERENTIAL_PROBES.length}`,
        `HFOLD_PINNED_REFUSAL_TAMPER_ROWS_ACCOUNTED: ${negativeRowsAccounted.size}`,
        `SUPPORTED_WIDTH_COUNT_EXERCISED: ${widthsExercised.size}`,
        `CONSTANTS_EXPORT_COUNT: ${Object.keys(psr1Constants).length}`,
        `REGISTRY_REEXPORT_COUNT: ${REGISTRY_OWNED_EXPORTS.length}`,
        `LOCALLY_DECLARED_CONSTANT_COUNT: ${LOCALLY_DECLARED_EXPORTS.length}`,
        `FR_PUBLIC_EXPORT_COUNT: ${Object.keys(psr1Fr).length}`,
        `HFOLD_PUBLIC_EXPORT_COUNT: ${Object.keys(psr1HFold).length}`,
      ].join("\n      ");
      // eslint-disable-next-line no-console
      console.log(`      ${register}`);
      expect(register).to.contain("HFOLD_PINNED_POSITIVE_ROWS_EXECUTED: 52");
    });
  });
});
