// PSR-1 Lite V1 — B04-CP4 production leaf conformance suite.
//
// SUBJECT UNDER TEST: lib/psr1/leaf.ts — atoms A0..A8, the two atom gates, N_GSCRIPT,
// N_LEAF == COMMIT(theta), and NF = H_FOLD(CS-03, nk, C).
//
// THE THREE ORACLE LAYERS, NEVER CONFLATED
//   O-1  frozen literals HAND-TRANSCRIBED here with their authority cited: the role
//        tags 9/10/11, the BN254 Fr modulus written out independently, and the EC-22 /
//        P4-DOM verdict tables.  Never computed.
//   O-2  the disinterested B03 reference at tests/reference/psr1_v1/**.  It regenerates
//        its Hades parameters from the pinned generator and takes NO library input, so
//        it is a genuine INDEPENDENT PERMUTATION ENGINE as well as an independent
//        composition.
//   O-3  this suite's OWN two-stage composition, formulated here and evaluated over the
//        REFERENCE hFold.  It witnesses TOPOLOGY — which tag, which nesting, which atom
//        in which position — and claims NO independent permutation witness.
//
// CIRCULARITY REFUSALS, OBSERVED
//   CR-1  circomlibjs is NOT imported.  Production's digest engine IS circomlibjs via
//         lib/zk_indexer/poseidon, so driving it here would compare an engine with
//         itself.  The reference is the permutation oracle, not the library.
//   CR-2  no reference body, table or private helper is copied into production.
//   CR-3  the B01 hfold corpus holds no leaf/NF/gate row, so it is not a CP4 corpus and
//         is not read here.
//   CR-4  this suite computes no digest of its own: O-3 borrows the REFERENCE hFold.
//   CR-5  no expected value is ever taken from lib/psr1/**.  In particular N-02's `C`
//         comes from the REFERENCE leaf calculator, never from production's.
//
// STRUCTURAL ANALYSIS uses the TypeScript compiler API already installed for
// `tsc --noEmit` (typescript ^5.9.3).  No dependency is installed.  The resolver is the
// closed §15.1 bounded model — intra-module, syntactic, depth-4, cycle-detecting,
// FAIL-CLOSED on anything it cannot classify.  It is not a general static analyzer.

import * as fs from "fs";
import * as path from "path";
import * as ts from "typescript";
import { strict as assert } from "assert";

// ── PRODUCTION UNDER TEST ─────────────────────────────────────────────────────
import {
  computeLeafCommitment as prodComputeLeafCommitment,
  deriveNullifierIdentity as prodDeriveNullifierIdentity,
  ownAtomValidity as prodOwnAtomValidity,
  domEncodingGate as prodDomEncodingGate,
} from "../lib/psr1/leaf";
import type {
  LeafCommitmentPreimageK2 as ProdPreimage,
  PreimageKnotSlot as ProdSlot,
} from "../lib/psr1/leaf";
// CP4-RC-16: the CP1 PRODUCTION kernel itself, so the two width REFUSALS are asserted
// against the subject the closed obligation names. This is TEST code only — production's
// own import boundary is untouched, and this handle is NEVER used to manufacture an
// expected digest (CR-4/CR-5 stand: every expected value still comes from O-1/O-2/O-3).
import { hFold as prodHFold, initPsr1HFold } from "../lib/psr1/hfold";

// ── O-2: the disinterested B03 reference ──────────────────────────────────────
import { computeLeafCommitment as refComputeLeafCommitment } from "./reference/psr1_v1/leaf_commitment";
import { deriveNullifierIdentity as refDeriveNullifierIdentity } from "./reference/psr1_v1/nullifier_identity";
import {
  ownAtomValidity as refOwnAtomValidity,
  domEncodingGate as refDomEncodingGate,
} from "./reference/psr1_v1/atom_encoding_gates";
// ── O-3: the reference PRIMITIVE, used by this suite's own composition ────────
import {
  hFold as refHFold,
  BN254_FR_MODULUS as REF_MODULUS,
} from "./reference/psr1_v1/hfold";

// ══════════════════════════════════════════════════════════════════════════════
// O-1 — hand-transcribed frozen literals
// ══════════════════════════════════════════════════════════════════════════════

/**
 * The BN254 scalar-field modulus, WRITTEN OUT INDEPENDENTLY here and asserted equal to
 * the reference's own value. This is the B03 CP6 practice: the suite must not learn the
 * modulus from the artifact it is testing.
 */
const P_LITERAL =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Role tags, hand-transcribed. CS-01 / CS-02 / CS-03 of the merged D1 registry. */
const CS01_GSCRIPT_FOLD = 9n;
const CS02_LEAF_COMMIT = 10n;
const CS03_NULLIFIER_DERIVE = 11n;

/** EC-22 and P4-DOM §10.1 PART 1 verdict tables, hand-transcribed. */
const OWN_ADMITTED = "OWN_ATOM_ADMITTED";
const OWN_NON_CANONICAL = "OWN_NON_CANONICAL";
const OWN_IDENTITY_LOCUS = "OWN_IDENTITY_LOCUS";
const DOM_ADMITTED = "DOM_ENCODING_ADMITTED";
const DOM_NON_CANONICAL = "DOM_NON_CANONICAL";

const LEAF_PATH = path.resolve(__dirname, "..", "lib", "psr1", "leaf.ts");
const SUITE_PATH = path.resolve(__dirname, "psr1_production_leaf.ts");
/** Read once: every source-level gate reads the module AS IT EXISTS ON DISK. */
const LEAF_SOURCE = fs.readFileSync(LEAF_PATH, "utf8");

// ══════════════════════════════════════════════════════════════════════════════
// §15.1 — the canonical lexical views (V_exec / V_use / V_lit)
// ══════════════════════════════════════════════════════════════════════════════
//
// A TEMPLATE LITERAL IS NOT INERT: its static text is prose, but every `${ ... }`
// interpolation is EXECUTABLE JAVASCRIPT and stays visible. Static template text,
// ordinary string contents and comments are NOT executable and are counted by no gate.

interface Tokenized {
  code: string;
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

/** V_exec — comments and literal CONTENT removed; `${...}` bodies preserved. */
function executableCodeView(src: string): string {
  return tokenize(src).code.replace(/\x00\d+\x00/g, '""');
}

/** V_use — V_exec with every import declaration removed in full. */
function executableUseView(src: string): string {
  return executableCodeView(src).replace(/^[ \t]*import\b[\s\S]*?;/gm, "");
}

/** V_lit — comments removed, string contents kept; path-literal checks only. */
function codeWithLiterals(src: string): string {
  const { code, literals } = tokenize(src);
  return code.replace(
    /\x00(\d+)\x00/g,
    (_m, index: string) => `"${literals[Number(index)]}"`
  );
}

/** Whole-identifier occurrences in a view. Multiplicity is preserved. */
function identifierCount(view: string, name: string): number {
  const re = new RegExp(`(?<![A-Za-z0-9_$])${name}(?![A-Za-z0-9_$])`, "g");
  return (view.match(re) ?? []).length;
}

// ══════════════════════════════════════════════════════════════════════════════
// §15.1 — the bounded semantic-node resolution model (R-1 .. R-7, R-6a)
// ══════════════════════════════════════════════════════════════════════════════

const DEPTH_BOUND = 4;

type Origin =
  | { k: "IMPORTED"; name: string }
  | { k: "MEMBER"; root: string; pathText: string }
  | { k: "NODE_RESULT"; nodeId: string }
  | { k: "CHILD_VECTOR"; items: Origin[] }
  | { k: "ATOM_GATE_RESULT"; gate: string }
  | { k: "LITERAL"; text: string }
  | { k: "UNRESOLVED"; why: string };

interface NodeConstruction {
  id: string;
  tag: Origin;
  children: Origin[];
  childCount: number;
  width: number;
  widthArgumentPassed: boolean;
}

// ── LEXICAL BINDING IDENTITY (CP4-RC-03) ──────────────────────────────────────
//
// R-1/R-6 resolve bindings in module or function scope. Keying origins by identifier
// TEXT merges lexically distinct declarations, so an inner `const tag = <wrong tag>`
// can silently answer for an outer `const tag = <right tag>`. Every binding below is
// therefore a DISTINCT OBJECT owned by exactly one scope, and every reference is
// resolved by walking the real lexical chain. A form the bounded model declines to
// support becomes an `unsupported` binding, which resolves to UNRESOLVED (R-7) rather
// than to a plausible-looking wrong answer.

type BindingKind =
  | "import"
  | "const"
  | "letvar"
  | "param"
  | "function"
  | "destructured"
  | "unsupported";

/** A write to a binding, carried WITH ITS SOURCE POSITION so order can be respected. */
interface MutationEvent {
  pos: number;
  how: string;
}

interface Binding {
  name: string;
  kind: BindingKind;
  decl: ts.Node;
  pos: number;
  /** `import` only — the module specifier. */
  specifier?: string;
  /** plain `const` with an identifier name. */
  init?: ts.Expression;
  /** R-1 destructuring: the base EXPRESSION plus the path this element selects. */
  destructured?: { baseExpr: ts.Expression; pathText: string };
  /** R-7: this declaration form is outside the bounded model. */
  unsupportedWhy?: string;
  reassigned: boolean;
  /** R-1 FORM A / G-13 — every write observed against THIS binding. */
  mutations: MutationEvent[];
  /** initializer is an array/object literal or `new Map`/`new Set`/`new WeakMap`… */
  container: boolean;
  scope: Scope;
}

interface Scope {
  node: ts.Node;
  parent: Scope | null;
  bindings: Map<string, Binding>;
}

interface Analysis {
  sf: ts.SourceFile;
  /** local name -> module specifier (module scope only; see `lookup` for shadowing) */
  imports: Map<string, string>;
  specifiers: string[];
  /** a bounded import/export form the census cannot classify — G-1/G-5 fail closed */
  unsupportedModuleForms: string[];
  exportedDeclarations: string[];
  /** §7.1 type-space exports (interfaces, type aliases, `export type` elements) */
  exportedErased: string[];
  /** §7.1 value-space exports (function, class, variable, enum, namespace) */
  exportedRuntime: string[];
  /** an export declaration form outside the ten §7.1 declarations — fail closed */
  unsupportedExportForms: string[];
  exportedResultFields: Map<string, string[]>;
  functions: Map<string, ts.FunctionDeclaration>;
  moduleLevelLetVar: string[];
  moduleLevelConstNames: string[];
  numericLiterals: string[];
  rootScope: Scope;
  allBindings: Binding[];
  /** the innermost scope whose node encloses `n` */
  scopeAt: (n: ts.Node) => Scope;
}

/** Resolve `name` from `node`'s lexical position — innermost binding wins. */
function lookup(an: Analysis, node: ts.Node, name: string): Binding | null {
  let s: Scope | null = an.scopeAt(node);
  while (s) {
    const b = s.bindings.get(name);
    if (b) return b;
    s = s.parent;
  }
  return null;
}

function parse(src: string, name = "leaf.ts"): ts.SourceFile {
  return ts.createSourceFile(
    name,
    src,
    ts.ScriptTarget.ES2020,
    true,
    ts.ScriptKind.TS
  );
}

function unparen(e: ts.Expression): ts.Expression {
  let x = e;
  while (ts.isParenthesizedExpression(x) || ts.isAsExpression(x))
    x = x.expression;
  return x;
}

function forEachNode(node: ts.Node, fn: (n: ts.Node) => void): void {
  fn(node);
  node.forEachChild((c) => forEachNode(c, fn));
}

/** Every bounded write form the model recognises (R-1 FORM A, G-13). */
const ARRAY_MUTATORS = [
  "push",
  "pop",
  "shift",
  "unshift",
  "splice",
  "sort",
  "reverse",
  "fill",
  "copyWithin",
];
/** CP4-RC-14: a `Map`/`Set` write is a container write exactly like `push`. */
const CONTAINER_MUTATORS = ["set", "add", "delete", "clear"];

/** Does this node open a lexical scope? */
function createsScope(n: ts.Node): boolean {
  return (
    ts.isSourceFile(n) ||
    ts.isFunctionDeclaration(n) ||
    ts.isFunctionExpression(n) ||
    ts.isArrowFunction(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isConstructorDeclaration(n) ||
    ts.isGetAccessorDeclaration(n) ||
    ts.isSetAccessorDeclaration(n) ||
    ts.isBlock(n) ||
    ts.isForStatement(n) ||
    ts.isForOfStatement(n) ||
    ts.isForInStatement(n) ||
    ts.isCaseBlock(n) ||
    ts.isCatchClause(n)
  );
}

/** The base identifier of a member path — `a.b[0].c` -> `a`. */
function rootIdentifier(e: ts.Expression): ts.Identifier | null {
  const x = unparen(e);
  if (ts.isIdentifier(x)) return x;
  if (ts.isPropertyAccessExpression(x)) return rootIdentifier(x.expression);
  if (ts.isElementAccessExpression(x)) return rootIdentifier(x.expression);
  return null;
}

function isContainerInitializer(e: ts.Expression): boolean {
  const x = unparen(e);
  if (ts.isArrayLiteralExpression(x) || ts.isObjectLiteralExpression(x))
    return true;
  return (
    ts.isNewExpression(x) &&
    ts.isIdentifier(x.expression) &&
    ["Map", "Set", "WeakMap", "WeakSet", "Array", "Object"].includes(
      x.expression.text
    )
  );
}

function analyze(src: string, fileName = "leaf.ts"): Analysis {
  const sf = parse(src, fileName);
  const scopeOfNode = new Map<ts.Node, Scope>();
  const rootScope: Scope = { node: sf, parent: null, bindings: new Map() };
  scopeOfNode.set(sf, rootScope);
  const allBindings: Binding[] = [];
  /** module-level type-space declarations, for `export { … }` classification */
  const typeDeclNames = new Set<string>();

  const scopeAt = (n: ts.Node): Scope => {
    let cur: ts.Node | undefined = n;
    while (cur) {
      const s = scopeOfNode.get(cur);
      if (s) return s;
      cur = cur.parent;
    }
    return rootScope;
  };

  const an: Analysis = {
    sf,
    imports: new Map(),
    specifiers: [],
    unsupportedModuleForms: [],
    exportedDeclarations: [],
    exportedErased: [],
    exportedRuntime: [],
    unsupportedExportForms: [],
    exportedResultFields: new Map(),
    functions: new Map(),
    moduleLevelLetVar: [],
    moduleLevelConstNames: [],
    numericLiterals: [],
    rootScope,
    allBindings,
    scopeAt,
  };

  const declare = (
    scope: Scope,
    name: string,
    fields: Omit<Binding, "name" | "scope" | "reassigned" | "mutations">
  ): Binding => {
    const existing = scope.bindings.get(name);
    const b: Binding = {
      name,
      scope,
      reassigned: false,
      mutations: [],
      ...fields,
    };
    if (existing) {
      // Two declarations of one name in ONE scope: the bounded model does not
      // choose between them. R-7 — fail closed rather than guess.
      const merged: Binding = {
        ...b,
        kind: "unsupported",
        unsupportedWhy: `redeclared in one scope (${name})`,
      };
      scope.bindings.set(name, merged);
      allBindings.push(merged);
      return merged;
    }
    scope.bindings.set(name, b);
    allBindings.push(b);
    return b;
  };

  const declareUnsupported = (
    scope: Scope,
    name: string,
    decl: ts.Node,
    why: string
  ): void => {
    declare(scope, name, {
      kind: "unsupported",
      decl,
      pos: decl.getStart(),
      unsupportedWhy: why,
      container: false,
    });
  };

  /** Every name a binding pattern introduces, so nothing escapes the census. */
  const declarePatternNamesUnsupported = (
    scope: Scope,
    pattern: ts.BindingName,
    why: string
  ): void => {
    if (ts.isIdentifier(pattern)) {
      declareUnsupported(scope, pattern.text, pattern, why);
      return;
    }
    for (const el of pattern.elements) {
      if (ts.isOmittedExpression(el)) continue;
      declarePatternNamesUnsupported(scope, el.name, why);
    }
  };

  // ── PASS 1 — scopes and declarations ────────────────────────────────────────
  const declareVariable = (
    scope: Scope,
    d: ts.VariableDeclaration,
    isConst: boolean
  ): void => {
    if (ts.isIdentifier(d.name)) {
      declare(scope, d.name.text, {
        kind: isConst ? "const" : "letvar",
        decl: d,
        pos: d.getStart(),
        init: d.initializer,
        container: !!d.initializer && isContainerInitializer(d.initializer),
      });
      return;
    }
    // R-1 destructuring. Only the explicitly bounded plain forms resolve; every
    // other element form is UNSUPPORTED and fails closed (CP4-RC-06).
    if (!isConst || !d.initializer) {
      declarePatternNamesUnsupported(
        scope,
        d.name,
        "destructuring is supported only for an initialized `const`"
      );
      return;
    }
    const baseExpr = unparen(d.initializer);
    const baseIsPath =
      ts.isIdentifier(baseExpr) ||
      ts.isPropertyAccessExpression(baseExpr) ||
      ts.isElementAccessExpression(baseExpr);
    if (!baseIsPath) {
      declarePatternNamesUnsupported(
        scope,
        d.name,
        "destructuring base is not a bounded member path"
      );
      return;
    }
    if (ts.isObjectBindingPattern(d.name)) {
      for (const el of d.name.elements) {
        if (el.dotDotDotToken) {
          declarePatternNamesUnsupported(
            scope,
            el.name,
            "rest element in object destructuring"
          );
          continue;
        }
        if (el.initializer) {
          declarePatternNamesUnsupported(
            scope,
            el.name,
            "default initializer in object destructuring"
          );
          continue;
        }
        if (el.propertyName && ts.isComputedPropertyName(el.propertyName)) {
          declarePatternNamesUnsupported(
            scope,
            el.name,
            "computed property name in object destructuring"
          );
          continue;
        }
        if (
          el.propertyName &&
          !ts.isIdentifier(el.propertyName) &&
          !ts.isStringLiteral(el.propertyName)
        ) {
          declarePatternNamesUnsupported(
            scope,
            el.name,
            "unsupported property name form in object destructuring"
          );
          continue;
        }
        if (!ts.isIdentifier(el.name)) {
          declarePatternNamesUnsupported(
            scope,
            el.name,
            "nested pattern in object destructuring"
          );
          continue;
        }
        const prop = el.propertyName
          ? (el.propertyName as ts.Identifier | ts.StringLiteral).text
          : el.name.text;
        declare(scope, el.name.text, {
          kind: "destructured",
          decl: el,
          pos: el.getStart(),
          destructured: { baseExpr, pathText: `.${prop}` },
          container: false,
        });
      }
      return;
    }
    // Array binding pattern.
    d.name.elements.forEach((el, idx) => {
      if (ts.isOmittedExpression(el)) return;
      if (el.dotDotDotToken) {
        declarePatternNamesUnsupported(
          scope,
          el.name,
          "rest element in array destructuring"
        );
        return;
      }
      if (el.initializer) {
        declarePatternNamesUnsupported(
          scope,
          el.name,
          "default initializer in array destructuring"
        );
        return;
      }
      if (el.propertyName) {
        declarePatternNamesUnsupported(
          scope,
          el.name,
          "property name in array destructuring"
        );
        return;
      }
      if (!ts.isIdentifier(el.name)) {
        declarePatternNamesUnsupported(
          scope,
          el.name,
          "nested pattern in array destructuring"
        );
        return;
      }
      declare(scope, el.name.text, {
        kind: "destructured",
        decl: el,
        pos: el.getStart(),
        destructured: { baseExpr, pathText: `[${idx}]` },
        container: false,
      });
    });
  };

  const walk = (n: ts.Node, parentScope: Scope): void => {
    let scope = parentScope;
    if (n !== sf && createsScope(n)) {
      scope = { node: n, parent: parentScope, bindings: new Map() };
      scopeOfNode.set(n, scope);
    }

    if (ts.isFunctionDeclaration(n) && n.name) {
      declare(parentScope, n.name.text, {
        kind: "function",
        decl: n,
        pos: n.getStart(),
        container: false,
      });
      if (parentScope === rootScope) an.functions.set(n.name.text, n);
    }
    if (ts.isParameter(n)) {
      if (ts.isIdentifier(n.name)) {
        declare(parentScope, n.name.text, {
          kind: "param",
          decl: n,
          pos: n.getStart(),
          container: false,
        });
      } else {
        declarePatternNamesUnsupported(
          parentScope,
          n.name,
          "destructured parameter"
        );
      }
    }
    if (ts.isVariableDeclaration(n)) {
      const list = n.parent;
      const isConst =
        ts.isVariableDeclarationList(list) &&
        (list.flags & ts.NodeFlags.Const) !== 0;
      declareVariable(parentScope, n, isConst);
      const atModuleLevel =
        ts.isVariableDeclarationList(list) &&
        ts.isVariableStatement(list.parent) &&
        list.parent.parent === sf;
      if (atModuleLevel && ts.isIdentifier(n.name)) {
        if (isConst) an.moduleLevelConstNames.push(n.name.text);
        else an.moduleLevelLetVar.push(n.name.text);
      }
    }
    if (ts.isImportDeclaration(n)) {
      const ms = n.moduleSpecifier;
      const spec = ts.isStringLiteral(ms) ? ms.text : null;
      if (spec === null) {
        an.unsupportedModuleForms.push("non-literal import specifier");
      } else {
        an.specifiers.push(spec);
        const clause = n.importClause;
        const bind = (name: ts.Identifier): void => {
          an.imports.set(name.text, spec);
          declare(rootScope, name.text, {
            kind: "import",
            decl: name,
            pos: name.getStart(),
            specifier: spec,
            container: false,
          });
        };
        if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) bind(el.name);
        }
        if (
          clause?.namedBindings &&
          ts.isNamespaceImport(clause.namedBindings)
        ) {
          bind(clause.namedBindings.name);
        }
        if (clause?.name) bind(clause.name);
      }
    }
    if (ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) {
      typeDeclNames.add(n.name.text);
    }

    n.forEachChild((c) => walk(c, scope));
  };
  walk(sf, rootScope);

  // ── PASS 2 — exports, module specifiers, writes ─────────────────────────────
  const pushExport = (name: string, space: "erased" | "runtime"): void => {
    an.exportedDeclarations.push(name);
    (space === "erased" ? an.exportedErased : an.exportedRuntime).push(name);
  };

  forEachNode(sf, (n) => {
    const mods = ts.canHaveModifiers(n) ? ts.getModifiers(n) : undefined;
    const isExported = !!mods?.some(
      (m) => m.kind === ts.SyntaxKind.ExportKeyword
    );
    const isAmbient = !!mods?.some(
      (m) => m.kind === ts.SyntaxKind.DeclareKeyword
    );

    if (ts.isInterfaceDeclaration(n)) {
      an.exportedResultFields.set(
        n.name.text,
        n.members
          .filter(ts.isPropertySignature)
          .map((m) => (m.name && ts.isIdentifier(m.name) ? m.name.text : "?"))
      );
      if (isExported) pushExport(n.name.text, "erased");
    }
    if (ts.isTypeAliasDeclaration(n) && isExported)
      pushExport(n.name.text, "erased");
    // CP4-RC-01: an exported DECLARATION must contribute a normal identifier name for
    // a name-keyed census to see it at all. `export default function () {}` and
    // `export default class {}` are value-space exports whose public name is `default`,
    // NOT a local identifier, so the declaration carries no name to enumerate. Keying
    // collection on `n.name` made such a declaration vanish and the census still
    // reported its original ten. Reject the FORM (R-7: UNRESOLVED IS A FAILURE) rather
    // than inventing a name for it — for the named `export default function f() {}`
    // too, whose public export is `default` and not `f`.
    const isDefaultExport = !!mods?.some(
      (m) => m.kind === ts.SyntaxKind.DefaultKeyword
    );
    const rejectUnnamedOrDefaultExport = (
      what: string,
      name: ts.Identifier | undefined
    ): boolean => {
      if (isDefaultExport) {
        an.unsupportedExportForms.push(`export default ${what} declaration`);
        return true;
      }
      if (!name) {
        an.unsupportedExportForms.push(`anonymous exported ${what}`);
        return true;
      }
      return false;
    };

    if (ts.isFunctionDeclaration(n) && isExported) {
      if (!rejectUnnamedOrDefaultExport("function", n.name)) {
        if (isAmbient)
          an.unsupportedExportForms.push(`ambient function ${n.name!.text}`);
        else pushExport(n.name!.text, "runtime");
      }
    }
    if (ts.isClassDeclaration(n) && isExported) {
      if (!rejectUnnamedOrDefaultExport("class", n.name))
        pushExport(n.name!.text, "runtime");
    }
    // CP4-RC-01: an enum and a namespace are VALUE-SPACE export forms the old
    // census did not see at all.
    if (ts.isEnumDeclaration(n) && isExported)
      pushExport(n.name.text, "runtime");
    if (ts.isModuleDeclaration(n) && isExported) {
      an.unsupportedExportForms.push(
        `namespace/module export ${
          ts.isIdentifier(n.name) ? n.name.text : n.name.text
        }`
      );
    }
    if (ts.isVariableStatement(n) && isExported) {
      for (const d of n.declarationList.declarations) {
        if (ts.isIdentifier(d.name)) pushExport(d.name.text, "runtime");
        else
          an.unsupportedExportForms.push(
            "exported destructuring variable statement"
          );
      }
    }
    // `export default …` and `export = …`.
    if (ts.isExportAssignment(n)) {
      an.unsupportedExportForms.push(
        n.isExportEquals ? "export assignment (export =)" : "export default"
      );
    }
    if (ts.isExportDeclaration(n)) {
      if (n.moduleSpecifier) {
        const ms = n.moduleSpecifier;
        if (ts.isStringLiteral(ms)) an.specifiers.push(ms.text);
        an.unsupportedExportForms.push("re-export from another module");
      } else if (!n.exportClause) {
        an.unsupportedExportForms.push("export * declaration");
      } else if (ts.isNamespaceExport(n.exportClause)) {
        an.unsupportedExportForms.push("export * as ns declaration");
      } else {
        for (const el of n.exportClause.elements) {
          const local = (el.propertyName ?? el.name).text;
          if (n.isTypeOnly || el.isTypeOnly) {
            pushExport(el.name.text, "erased");
            continue;
          }
          const b = rootScope.bindings.get(local);
          if (typeDeclNames.has(local)) pushExport(el.name.text, "erased");
          else if (
            b &&
            (b.kind === "const" ||
              b.kind === "letvar" ||
              b.kind === "function" ||
              b.kind === "destructured")
          ) {
            pushExport(el.name.text, "runtime");
          } else {
            an.unsupportedExportForms.push(
              `export list element ${el.name.text} could not be classified`
            );
          }
        }
      }
    }

    // CP4-RC-07: dynamic `import(...)` is executable dependency syntax.
    if (
      ts.isCallExpression(n) &&
      n.expression.kind === ts.SyntaxKind.ImportKeyword
    ) {
      const a0 = n.arguments[0] ? unparen(n.arguments[0]) : undefined;
      if (a0 && ts.isStringLiteral(a0)) an.specifiers.push(a0.text);
      else an.unsupportedModuleForms.push("non-literal dynamic import()");
    }
    if (ts.isCallExpression(n)) {
      const callee = unparen(n.expression);
      if (ts.isIdentifier(callee) && callee.text === "require") {
        const a0 = n.arguments[0] ? unparen(n.arguments[0]) : undefined;
        if (a0 && ts.isStringLiteral(a0)) an.specifiers.push(a0.text);
        else an.unsupportedModuleForms.push("non-literal require()");
      }
    }

    // ── writes, recorded AGAINST THE RESOLVED BINDING and WITH POSITION ───────
    const noteWrite = (target: ts.Expression, how: string): void => {
      const root = rootIdentifier(target);
      if (!root) return;
      const b = lookup(an, root, root.text);
      if (b) b.mutations.push({ pos: n.getStart(), how });
    };

    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind;
      const isAssign =
        op === ts.SyntaxKind.EqualsToken ||
        (op >= ts.SyntaxKind.FirstCompoundAssignment &&
          op <= ts.SyntaxKind.LastCompoundAssignment);
      if (isAssign) {
        const lhs = unparen(n.left);
        if (ts.isIdentifier(lhs)) {
          const b = lookup(an, lhs, lhs.text);
          if (b) {
            b.reassigned = true;
            b.mutations.push({ pos: n.getStart(), how: "reassignment" });
          }
        } else {
          noteWrite(n.left, "property/index/length write");
        }
      }
    }
    if (
      (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
      (n.operator === ts.SyntaxKind.PlusPlusToken ||
        n.operator === ts.SyntaxKind.MinusMinusToken)
    ) {
      const operand = unparen(n.operand);
      if (ts.isIdentifier(operand)) {
        const b = lookup(an, operand, operand.text);
        if (b) {
          b.reassigned = true;
          b.mutations.push({ pos: n.getStart(), how: "increment/decrement" });
        }
      } else {
        noteWrite(n.operand, "property/index increment");
      }
    }
    if (ts.isDeleteExpression(n)) noteWrite(n.expression, "delete");

    if (ts.isCallExpression(n)) {
      const callee = unparen(n.expression);
      if (ts.isPropertyAccessExpression(callee)) {
        const m = callee.name.text;
        if (ARRAY_MUTATORS.includes(m)) noteWrite(callee.expression, m);
        else if (CONTAINER_MUTATORS.includes(m))
          noteWrite(callee.expression, `container ${m}`);
        // `Object.assign(target, …)` writes its first argument.
        if (
          m === "assign" &&
          ts.isIdentifier(callee.expression) &&
          callee.expression.text === "Object" &&
          n.arguments[0]
        ) {
          noteWrite(n.arguments[0], "Object.assign");
        }
      }
      // R-1 FORM A: a CONTAINER binding handed to anything that could mutate it
      // before the construction reads it is an escape. Scalars/params are not
      // touched, so ordinary helper calls stay resolvable.
      const calleeName = ts.isIdentifier(callee) ? callee.text : null;
      const safeCallee =
        calleeName !== null &&
        (an.imports.get(calleeName) === "./hfold" ||
          an.functions.has(calleeName));
      if (!safeCallee) {
        for (const a of n.arguments) {
          const root = rootIdentifier(a);
          if (!root) continue;
          const b = lookup(an, root, root.text);
          if (b && b.container) {
            b.mutations.push({
              pos: n.getStart(),
              how: `escapes to ${calleeName ?? "an unresolvable callee"}`,
            });
          }
        }
      }
    }

    if (ts.isNumericLiteral(n) || ts.isBigIntLiteral(n)) {
      an.numericLiterals.push(n.text);
    }
  });

  return an;
}

/** Is `name` the imported `hFold` from `./hfold`? */
function isImportedHFold(an: Analysis, name: string): boolean {
  return an.imports.get(name) === "./hfold" && name === "hFold";
}

const ATOM_GATE_NAMES = new Set(["ownAtomValidity", "domEncodingGate"]);

/**
 * A cached binding origin CARRIES ITS EXPANSION COST (CP4-RC-04).
 *
 * The eager door prewalk exists so one fold call site is never registered twice. Left
 * naive it also FLATTENED alias chains: each `const` was resolved at depth 0, so an
 * arbitrarily long chain `a1 = node; a2 = a1; …` never accumulated cost and slipped
 * past R-4. Storing the cost with the origin, and charging it again at every later
 * read, makes the cache reproduce exactly what uncached recursion would have bounded.
 */
interface CachedOrigin {
  origin: Origin;
  /** alias-following hops already consumed to reach `origin` */
  cost: number;
}

interface ResolveCtx {
  an: Analysis;
  /** wrapper parameter name -> caller-side origin */
  subst: Map<string, Origin>;
  depth: number;
  visited: Set<string | Binding>;
  constructions: NodeConstruction[];
  /** fold CallExpressions that were actually expanded into a construction */
  usedFoldCalls: Set<ts.Node>;
  /**
   * R-1 FORM B / FORM C binding cache, keyed by BINDING IDENTITY rather than by
   * identifier text, so two lexically distinct `const tag` declarations can never
   * answer for one another (CP4-RC-03).
   */
  bindingOrigin: Map<Binding, CachedOrigin>;
  /** highest effective expansion depth reached during the current resolution */
  meter: { max: number };
}

/** R-1's plain transparent reference forms — following one costs one hop. */
function isAliasForm(e: ts.Expression): boolean {
  const x = unparen(e);
  return (
    ts.isIdentifier(x) ||
    ts.isPropertyAccessExpression(x) ||
    ts.isElementAccessExpression(x)
  );
}

let nodeSeq = 0;

function memberOrigin(root: string, pathText: string): Origin {
  return { k: "MEMBER", root, pathText };
}

/**
 * Resolve one lexical binding, honouring — IN THIS ORDER —
 *   1  an unsupported declaration form (R-7, fail closed);
 *   2  reassignment / mutation / escape, which DOMINATES any cached origin
 *      (CP4-RC-05: a cached vector must not survive a later `reverse()`);
 *   3  the depth-carrying cache (CP4-RC-04);
 *   4  the bounded R-1 forms.
 */
function resolveBinding(b: Binding, useNode: ts.Node, ctx: ResolveCtx): Origin {
  if (b.kind === "import") return { k: "IMPORTED", name: b.name };
  if (b.kind === "unsupported") {
    return {
      k: "UNRESOLVED",
      why: `binding ${b.name}: ${b.unsupportedWhy ?? "unsupported form"}`,
    };
  }
  if (b.kind === "param" || b.kind === "function")
    return memberOrigin(b.name, "");

  // (2) — BEFORE the cache. Statement order is respected and reported: a write
  // that precedes this read is named as such, and R-1 FORM A forbids the write
  // outright, so a value-idempotent `reverse(); reverse()` still fails.
  if (b.reassigned || b.mutations.length > 0) {
    const usePos = useNode.getStart();
    const before = b.mutations.filter((m) => m.pos < usePos);
    const ev = before[0] ?? b.mutations[0];
    const how = ev ? ev.how : "reassignment";
    const when = ev
      ? before.length > 0
        ? " before this use"
        : " after this use"
      : "";
    return {
      k: "UNRESOLVED",
      why: `${b.name} is reassigned or mutated (${how})${when}`,
    };
  }

  const cached = ctx.bindingOrigin.get(b);
  if (cached) {
    const effective = ctx.depth + cached.cost;
    ctx.meter.max = Math.max(ctx.meter.max, effective);
    if (effective > DEPTH_BOUND) {
      return {
        k: "UNRESOLVED",
        why: `alias chain through ${b.name} exceeds the R-4 depth bound`,
      };
    }
    return cached.origin;
  }

  if (ctx.visited.has(b)) return { k: "UNRESOLVED", why: "cyclic binding" };
  const deeper: ResolveCtx = {
    ...ctx,
    depth: ctx.depth + 1,
    visited: new Set([...ctx.visited, b]),
  };
  if (deeper.depth > DEPTH_BOUND) {
    return {
      k: "UNRESOLVED",
      why: `alias chain through ${b.name} exceeds the R-4 depth bound`,
    };
  }

  if (b.kind === "destructured" && b.destructured) {
    const d = b.destructured;
    const base = resolveOrigin(d.baseExpr, deeper);
    if (base.k === "MEMBER")
      return memberOrigin(base.root, `${base.pathText}${d.pathText}`);
    if (base.k === "CHILD_VECTOR" && /^\[\d+\]$/.test(d.pathText)) {
      const idx = Number(d.pathText.slice(1, -1));
      return (
        base.items[idx] ?? {
          k: "UNRESOLVED",
          why: "destructured index out of range",
        }
      );
    }
    return {
      k: "UNRESOLVED",
      why: `destructuring of ${b.name} off an unresolvable base`,
    };
  }
  if (b.kind === "const" && b.init) return resolveOrigin(b.init, deeper);
  if (b.kind === "letvar")
    return { k: "UNRESOLVED", why: `${b.name} is a let/var binding` };
  return memberOrigin(b.name, "");
}

function resolveOrigin(expr: ts.Expression, ctx: ResolveCtx): Origin {
  ctx.meter.max = Math.max(ctx.meter.max, ctx.depth);
  if (ctx.depth > DEPTH_BOUND)
    return { k: "UNRESOLVED", why: "depth bound exceeded" };
  const x = unparen(expr);

  // R-1 FORM A — array literal child vector.
  if (ts.isArrayLiteralExpression(x)) {
    const items: Origin[] = [];
    for (const el of x.elements) {
      if (ts.isSpreadElement(el)) {
        const inner = resolveOrigin(el.expression, {
          ...ctx,
          depth: ctx.depth + 1,
        });
        if (inner.k !== "CHILD_VECTOR") {
          return {
            k: "UNRESOLVED",
            why: "spread is not a bounded child vector",
          };
        }
        items.push(...inner.items);
        continue;
      }
      if (ts.isOmittedExpression(el)) {
        return { k: "UNRESOLVED", why: "omitted array element" };
      }
      // Element resolution is path traversal inside one FORM A vector, not a further
      // expansion step, so it does not consume the R-4 budget; the spread above does.
      items.push(resolveOrigin(el, ctx));
    }
    return { k: "CHILD_VECTOR", items };
  }

  if (ts.isCallExpression(x)) {
    const callee = unparen(x.expression);
    if (!ts.isIdentifier(callee)) {
      return { k: "UNRESOLVED", why: "non-identifier callee" };
    }
    const name = callee.text;

    // R-1 FORM C — atom-gate result.
    if (ATOM_GATE_NAMES.has(name) && !ctx.an.imports.has(name)) {
      return {
        k: "ATOM_GATE_RESULT",
        gate:
          name === "ownAtomValidity" ? "OWN_ATOM_GATE" : "DOM_ENCODING_GATE",
      };
    }

    // R-2 — a direct fold call site.
    if (isImportedHFold(ctx.an, name)) {
      return registerConstruction(x, ctx);
    }

    // R-3 — a transparent fold wrapper call.
    const fn = ctx.an.functions.get(name);
    if (fn) {
      const inner = transparentWrapperFold(fn);
      if (!inner) {
        return {
          k: "UNRESOLVED",
          why: `callee ${name} is not a transparent wrapper`,
        };
      }
      if (ctx.visited.has(name))
        return { k: "UNRESOLVED", why: "cyclic wrapper" };
      const subst = new Map<string, Origin>();
      fn.parameters.forEach((p, i) => {
        if (!ts.isIdentifier(p.name)) return;
        const argExpr = x.arguments[i];
        subst.set(
          p.name.text,
          argExpr
            ? resolveOrigin(argExpr, ctx)
            : { k: "UNRESOLVED", why: "missing wrapper argument" }
        );
      });
      return resolveOrigin(inner, {
        ...ctx,
        subst,
        depth: ctx.depth + 1,
        visited: new Set([...ctx.visited, name]),
      });
    }
    return { k: "UNRESOLVED", why: `unresolvable callee ${name}` };
  }

  if (
    ts.isNumericLiteral(x) ||
    ts.isBigIntLiteral(x) ||
    ts.isStringLiteral(x)
  ) {
    return { k: "LITERAL", text: x.text };
  }

  // Identifier / member paths, resolved through LEXICAL BINDING IDENTITY so a
  // shadowing inner declaration can never be answered by an outer one of the
  // same spelling (CP4-RC-03).
  if (ts.isIdentifier(x)) {
    const name = x.text;
    if (ctx.subst.has(name)) return ctx.subst.get(name)!;
    const b = lookup(ctx.an, x, name);
    if (b) return resolveBinding(b, x, ctx);
    return memberOrigin(name, "");
  }

  if (ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) {
    const seg = ts.isPropertyAccessExpression(x)
      ? `.${x.name.text}`
      : (() => {
          const a = unparen(x.argumentExpression);
          return ts.isNumericLiteral(a) ? `[${a.text}]` : null;
        })();
    if (seg === null) return { k: "UNRESOLVED", why: "computed member access" };
    // Walking `preimage.slots[0].tau` is ONE path, not four expansions: member
    // traversal does not consume the R-4 depth budget either.
    const base = resolveOrigin(x.expression, ctx);
    if (base.k === "MEMBER") {
      return memberOrigin(base.root, `${base.pathText}${seg}`);
    }
    if (base.k === "CHILD_VECTOR" && /^\[\d+\]$/.test(seg)) {
      const idx = Number(seg.slice(1, -1));
      return (
        base.items[idx] ?? { k: "UNRESOLVED", why: "vector index out of range" }
      );
    }
    return { k: "UNRESOLVED", why: "member access on an unresolvable base" };
  }

  return {
    k: "UNRESOLVED",
    why: `unsupported syntax ${ts.SyntaxKind[x.kind]}`,
  };
}

/** R-3: a module-private function whose body is a single `return <fold-ish call>`. */
function transparentWrapperFold(
  fn: ts.FunctionDeclaration
): ts.Expression | null {
  const body = fn.body;
  if (!body || body.statements.length !== 1) return null;
  const st = body.statements[0];
  if (!ts.isReturnStatement(st) || !st.expression) return null;
  let hasBranchOrLoop = false;
  forEachNode(st, (n) => {
    if (
      ts.isIfStatement(n) ||
      ts.isConditionalExpression(n) ||
      ts.isSwitchStatement(n) ||
      ts.isForStatement(n) ||
      ts.isForOfStatement(n) ||
      ts.isForInStatement(n) ||
      ts.isWhileStatement(n)
    ) {
      hasBranchOrLoop = true;
    }
  });
  if (hasBranchOrLoop) return null;
  const e = unparen(st.expression);
  return ts.isCallExpression(e) ? e : null;
}

function registerConstruction(
  call: ts.CallExpression,
  ctx: ResolveCtx
): Origin {
  ctx.usedFoldCalls.add(call);
  const id = `NODE#${++nodeSeq}`;
  const tagArg = call.arguments[0];
  const childArg = call.arguments[1];
  const tag = tagArg
    ? resolveOrigin(tagArg, ctx)
    : ({ k: "UNRESOLVED", why: "missing tag" } as Origin);
  const childrenOrigin = childArg
    ? resolveOrigin(childArg, ctx)
    : ({ k: "UNRESOLVED", why: "missing children" } as Origin);
  const children =
    childrenOrigin.k === "CHILD_VECTOR"
      ? childrenOrigin.items
      : [
          {
            k: "UNRESOLVED",
            // Carry the REAL reason forward: "the vector was mutated" and "the
            // child list is not a vector at all" are different findings, and
            // CP4-RC-05 turns on being able to tell them apart.
            why:
              childrenOrigin.k === "UNRESOLVED"
                ? childrenOrigin.why
                : "child list is not a bounded vector",
          } as Origin,
        ];
  const node: NodeConstruction = {
    id,
    tag,
    children,
    childCount: children.length,
    width: children.length + 2,
    widthArgumentPassed: call.arguments.length > 2,
  };
  ctx.constructions.push(node);
  return { k: "NODE_RESULT", nodeId: id };
}

interface ConstructionReport {
  constructions: NodeConstruction[];
  unreachableFoldCallCount: number;
  textualFoldCallSites: number;
  doorParams: Map<string, string>;
}

/** Expand the two public calculators into semantic node constructions. */
function resolveModule(an: Analysis): ConstructionReport {
  nodeSeq = 0;
  const constructions: NodeConstruction[] = [];
  const usedFoldCalls = new Set<ts.Node>();
  const doorParams = new Map<string, string>();

  const allFoldCalls: ts.CallExpression[] = [];
  forEachNode(an.sf, (n) => {
    if (ts.isCallExpression(n)) {
      const callee = unparen(n.expression);
      if (ts.isIdentifier(callee) && isImportedHFold(an, callee.text)) {
        allFoldCalls.push(n);
      }
    }
  });

  for (const doorName of ["computeLeafCommitment", "deriveNullifierIdentity"]) {
    const fn = an.functions.get(doorName);
    if (!fn || !fn.body) continue;
    const p0 = fn.parameters[0];
    const paramName = p0 && ts.isIdentifier(p0.name) ? p0.name.text : "?";
    doorParams.set(doorName, paramName);
    const ctx: ResolveCtx = {
      an,
      subst: new Map(),
      depth: 0,
      visited: new Set<string | Binding>([doorName]),
      constructions,
      usedFoldCalls,
      bindingOrigin: new Map(),
      meter: { max: 0 },
    };
    // ONE ordered pass over the door body: each const initializer is resolved exactly
    // once and its origin cached (R-1 FORM B / FORM C), then returns are resolved.
    // Resolving a call twice would register the same construction twice, so it is not
    // done; a re-read of a bound name yields the cached SEMANTIC_NODE_RESULT instead.
    //
    // The cache entry RECORDS THE EXPANSION COST it consumed, plus one hop when the
    // initializer is itself a transparent alias reference. A later read is charged
    // that cost again, so caching can no longer launder an over-deep alias chain
    // (CP4-RC-04).
    forEachNode(fn.body, (n) => {
      if (
        ts.isVariableDeclaration(n) &&
        n.initializer &&
        ts.isIdentifier(n.name)
      ) {
        const b = lookup(an, n.name, n.name.text);
        if (!b || ctx.bindingOrigin.has(b)) return;
        const meter = { max: 0 };
        const origin = resolveOrigin(n.initializer, {
          ...ctx,
          meter,
          depth: 0,
        });
        ctx.bindingOrigin.set(b, {
          origin,
          cost: meter.max + (isAliasForm(n.initializer) ? 1 : 0),
        });
      }
    });
    forEachNode(fn.body, (n) => {
      if (ts.isReturnStatement(n) && n.expression) {
        resolveOrigin(n.expression, { ...ctx, meter: { max: 0 } });
      }
    });
  }

  const unreachable = allFoldCalls.filter((c) => !usedFoldCalls.has(c)).length;
  return {
    constructions,
    unreachableFoldCallCount: unreachable,
    textualFoldCallSites: allFoldCalls.length,
    doorParams,
  };
}

function originKey(o: Origin): string {
  switch (o.k) {
    case "IMPORTED":
      return `I:${o.name}`;
    case "MEMBER":
      return `M:${o.root}${o.pathText}`;
    case "NODE_RESULT":
      // CP4-RC-02: node IDENTITY is part of the key. Collapsing every fold result
      // to one symbol let ANY node result stand at N_LEAF position 1.
      return `N:${o.nodeId}`;
    case "CHILD_VECTOR":
      return `V:[${o.items.map(originKey).join(",")}]`;
    case "ATOM_GATE_RESULT":
      return `G:${o.gate}`;
    case "LITERAL":
      return `L:${o.text}`;
    default:
      return `U:${o.why}`;
  }
}

/** Map a resolved MEMBER origin off the leaf door's parameter to its atom name. */
const LEAF_ATOM_BY_PATH: Record<string, string> = {
  ".g0": "A0",
  ".slots[0].tau": "A1",
  ".slots[0].delta": "A2",
  ".slots[1].tau": "A3",
  ".slots[1].delta": "A4",
  ".own": "A5",
  ".dom": "A6",
  ".r": "A7",
  ".nk": "A8",
};

function atomOf(o: Origin, doorParam: string): string | null {
  if (o.k !== "MEMBER") return null;
  if (o.root !== doorParam) return null;
  return LEAF_ATOM_BY_PATH[o.pathText] ?? null;
}

// ── R-6a — bounded consumer traversal for ATOM_GATE_RESULT, for G-14 only ─────

type ConsumerVerdict =
  | { k: "NONE" }
  | { k: "PROHIBITED"; why: string }
  | { k: "UNRESOLVED"; why: string };

/**
 * R-6a — the BOUNDED CONSUMER TRAVERSAL, for ATOM_GATE_RESULT only, for G-14 only.
 *
 * CP4-RC-15: the old version propagated an origin only through a direct gate call or a
 * bare identifier initializer, so `const outcome = verdict.outcome` LOST the origin and
 * a branch on `outcome` read as inert. Storage in a container was not classified at
 * all. Origins now follow transparent aliases AND member reads to R-4's depth, and an
 * unsupported dynamic consumer is UNRESOLVED rather than silently safe.
 */
function classifyAtomGateConsumers(
  an: Analysis,
  fn: ts.FunctionDeclaration
): ConsumerVerdict {
  if (!fn.body) return { k: "NONE" };
  const body = fn.body;

  const isGateCall = (e: ts.Node): boolean => {
    if (!ts.isCallExpression(e)) return false;
    const callee = unparen(e.expression);
    return (
      ts.isIdentifier(callee) &&
      ATOM_GATE_NAMES.has(callee.text) &&
      !an.imports.has(callee.text)
    );
  };

  /** Bindings whose value carries an ATOM_GATE_RESULT origin. */
  const gateBound = new Set<Binding>();

  /** Does this expression carry a gate origin transparently? */
  const carriesGate = (
    e: ts.Expression | undefined,
    depth: number
  ): boolean => {
    if (!e || depth > DEPTH_BOUND) return false;
    const x = unparen(e);
    if (isGateCall(x)) return true;
    if (ts.isIdentifier(x)) {
      const b = lookup(an, x, x.text);
      return !!b && gateBound.has(b);
    }
    if (ts.isNonNullExpression(x)) return carriesGate(x.expression, depth + 1);
    // A member read off a gate-bearing value still carries the origin — this is
    // exactly the `verdict.outcome` alias the old traversal dropped.
    if (ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) {
      return carriesGate(x.expression, depth + 1);
    }
    return false;
  };

  let progress = true;
  let rounds = 0;
  while (progress && rounds <= DEPTH_BOUND) {
    progress = false;
    rounds++;
    forEachNode(body, (n) => {
      if (
        !ts.isVariableDeclaration(n) ||
        !n.initializer ||
        !ts.isIdentifier(n.name)
      )
        return;
      if (!carriesGate(n.initializer, 0)) return;
      const b = lookup(an, n.name, n.name.text);
      if (b && !gateBound.has(b)) {
        gateBound.add(b);
        progress = true;
      }
    });
  }

  const readsGate = (node: ts.Node | undefined): boolean => {
    if (!node) return false;
    let found = false;
    forEachNode(node, (n) => {
      if (found) return;
      if (ts.isIdentifier(n)) {
        const b = lookup(an, n, n.text);
        if (b && gateBound.has(b)) found = true;
      }
      if (isGateCall(n)) found = true;
    });
    return found;
  };

  let verdict: ConsumerVerdict = { k: "NONE" };
  /** A named prohibited consumer outranks an unclassifiable one. */
  const flag = (why: string): void => {
    if (verdict.k !== "PROHIBITED") verdict = { k: "PROHIBITED", why };
  };
  const unresolved = (why: string): void => {
    if (verdict.k === "NONE") verdict = { k: "UNRESOLVED", why };
  };

  forEachNode(body, (n) => {
    if (ts.isIfStatement(n) && readsGate(n.expression))
      flag("branch condition");
    if (ts.isConditionalExpression(n) && readsGate(n.condition))
      flag("ternary condition");
    if (ts.isSwitchStatement(n) && readsGate(n.expression))
      flag("switch discriminant");
    if (
      ts.isBinaryExpression(n) &&
      (n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
        n.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
      readsGate(n)
    ) {
      flag("logical short-circuit");
    }
    if (ts.isThrowStatement(n) && readsGate(n.expression))
      flag("throw condition");
    if (ts.isReturnStatement(n) && readsGate(n.expression))
      flag("return / returned field");
    if (
      (ts.isWhileStatement(n) || ts.isDoStatement(n)) &&
      readsGate(n.expression)
    ) {
      flag("loop condition");
    }
    if (ts.isForStatement(n) && readsGate(n.condition)) flag("loop condition");
    if (
      (ts.isForOfStatement(n) || ts.isForInStatement(n)) &&
      readsGate(n.expression)
    ) {
      flag("loop iterable");
    }
    // fold tag or child
    if (ts.isCallExpression(n)) {
      const callee = unparen(n.expression);
      if (ts.isIdentifier(callee) && isImportedHFold(an, callee.text)) {
        if (n.arguments.some((a) => readsGate(a))) flag("fold tag or child");
      }
    }

    // ── UNSUPPORTED DYNAMIC CONSUMERS — UNRESOLVED, therefore FAIL CLOSED ──────
    if (
      (ts.isArrayLiteralExpression(n) || ts.isObjectLiteralExpression(n)) &&
      readsGate(n)
    ) {
      unresolved("gate result stored in a mutable container");
    }
    if (ts.isCallExpression(n)) {
      const callee = unparen(n.expression);
      const calleeName = ts.isIdentifier(callee) ? callee.text : null;
      const isKnown =
        calleeName !== null &&
        (ATOM_GATE_NAMES.has(calleeName) ||
          isImportedHFold(an, calleeName) ||
          an.functions.has(calleeName));
      if (!isKnown && n.arguments.some((a) => readsGate(a))) {
        unresolved("gate result escapes to an unresolvable callee");
      }
    }
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind;
      const isAssign =
        op === ts.SyntaxKind.EqualsToken ||
        (op >= ts.SyntaxKind.FirstCompoundAssignment &&
          op <= ts.SyntaxKind.LastCompoundAssignment);
      if (isAssign && readsGate(n.right)) {
        unresolved("gate result written into a mutable location");
      }
    }
  });

  return verdict;
}

// ══════════════════════════════════════════════════════════════════════════════
// §15.2 — the thirteen counted gates (G-2 RETIRED; G-3a/G-3b are sub-obligations)
// ══════════════════════════════════════════════════════════════════════════════

interface GateOutcome {
  ok: boolean;
  why: string;
}
const pass: GateOutcome = { ok: true, why: "" };
const failWith = (why: string): GateOutcome => ({ ok: false, why });

/**
 * §7.1's ten declarations, SPLIT INTO THE TWO SPACES the census must prove.
 *
 * CP4-RC-01: asserting the ten NAMES alone let an expected erased declaration be
 * replaced by a runtime `const` of the same name — same census, different module.
 */
const EXPECTED_ERASED_EXPORTS = [
  "PreimageKnotSlot",
  "LeafCommitmentPreimageK2",
  "LeafCommitmentResult",
  "NullifierIdentityPreimage",
  "OwnAtomGateResult",
  "DomEncodingGateResult",
];
const EXPECTED_RUNTIME_EXPORTS = [
  "computeLeafCommitment",
  "deriveNullifierIdentity",
  "ownAtomValidity",
  "domEncodingGate",
];
const EXPECTED_EXPORTS = [
  ...EXPECTED_ERASED_EXPORTS,
  ...EXPECTED_RUNTIME_EXPORTS,
];

function gateG1(src: string): GateOutcome {
  const an = analyze(src);
  // An export DECLARATION FORM the bounded census cannot classify — `export default`,
  // `export =`, `export *`, a re-export, an ambient or anonymous declaration — is not
  // silently ignored. R-7: fail closed.
  if (an.unsupportedExportForms.length > 0) {
    return failWith(
      `unsupported export form: ${an.unsupportedExportForms.join("; ")}`
    );
  }
  const erased = [...an.exportedErased].sort();
  const runtime = [...an.exportedRuntime].sort();
  const wantErased = [...EXPECTED_ERASED_EXPORTS].sort();
  const wantRuntime = [...EXPECTED_RUNTIME_EXPORTS].sort();
  if (
    erased.length !== wantErased.length ||
    erased.some((v, i) => v !== wantErased[i])
  ) {
    return failWith(
      `erased (type-space) export census ${erased.length}: ${erased.join(",")}`
    );
  }
  if (
    runtime.length !== wantRuntime.length ||
    runtime.some((v, i) => v !== wantRuntime[i])
  ) {
    return failWith(
      `runtime (value-space) export census ${runtime.length}: ${runtime.join(
        ","
      )}`
    );
  }
  const got = [...an.exportedDeclarations].sort();
  const want = [...EXPECTED_EXPORTS].sort();
  if (got.length !== want.length || got.some((v, i) => v !== want[i])) {
    return failWith(`export census ${got.length}: ${got.join(",")}`);
  }
  const fields = an.exportedResultFields.get("LeafCommitmentResult") ?? [];
  if (
    fields.length !== 2 ||
    !fields.includes("gscriptCommitment") ||
    !fields.includes("leafCommitment")
  ) {
    return failWith(`LeafCommitmentResult fields: ${fields.join(",")}`);
  }
  return pass;
}

function gateG3Census(src: string): GateOutcome {
  const an = analyze(src);
  const rep = resolveModule(an);
  if (rep.unreachableFoldCallCount > 0) {
    return failWith(
      `${rep.unreachableFoldCallCount} unreachable fold construction(s)`
    );
  }
  if (rep.constructions.length !== 3) {
    return failWith(
      `semantic node constructions = ${rep.constructions.length}, want 3`
    );
  }
  for (const c of rep.constructions) {
    if (c.widthArgumentPassed) return failWith("a width argument was passed");
    if (c.tag.k === "UNRESOLVED")
      return failWith(`UNRESOLVED tag: ${c.tag.why}`);
    const badChild = c.children.find((x) => x.k === "UNRESOLVED");
    if (badChild) {
      return failWith(
        `UNRESOLVED child origin: ${
          badChild.k === "UNRESOLVED" ? badChild.why : ""
        }`
      );
    }
    if (c.width !== c.childCount + 2)
      return failWith("width is not childCount + 2");
  }
  const leafParam = rep.doorParams.get("computeLeafCommitment") ?? "?";
  const nfParam = rep.doorParams.get("deriveNullifierIdentity") ?? "?";

  const inner = rep.constructions.find(
    (c) => c.tag.k === "IMPORTED" && c.tag.name === "TAG_PSR1_V1_GSCRIPT_FOLD"
  );
  const outer = rep.constructions.find(
    (c) => c.tag.k === "IMPORTED" && c.tag.name === "TAG_PSR1_V1_LEAF_COMMIT"
  );
  const nf = rep.constructions.find(
    (c) =>
      c.tag.k === "IMPORTED" && c.tag.name === "TAG_PSR1_V1_NULLIFIER_DERIVE"
  );
  if (!inner || !outer || !nf)
    return failWith("missing one of the three role tags");
  if (inner.childCount !== 5 || inner.width !== 7)
    return failWith("N_GSCRIPT shape");
  if (outer.childCount !== 5 || outer.width !== 7)
    return failWith("N_LEAF shape");
  if (nf.childCount !== 2 || nf.width !== 4) return failWith("NF shape");
  const nfKids = nf.children.map((c) =>
    c.k === "MEMBER" ? `${c.root}${c.pathText}` : c.k
  );
  if (
    nfKids[0] !== `${nfParam}.nk` ||
    nfKids[1] !== `${nfParam}.leafCommitment`
  ) {
    return failWith(`NF children ${nfKids.join(",")}`);
  }
  void leafParam;
  return pass;
}

function gateG3a(src: string): GateOutcome {
  const an = analyze(src);
  const rep = resolveModule(an);
  const leafParam = rep.doorParams.get("computeLeafCommitment") ?? "?";
  const inner = rep.constructions.find(
    (c) => c.tag.k === "IMPORTED" && c.tag.name === "TAG_PSR1_V1_GSCRIPT_FOLD"
  );
  if (!inner) return failWith("no N_GSCRIPT construction");
  const want = ["A0", "A1", "A2", "A3", "A4"];
  const got = inner.children.map((c) => atomOf(c, leafParam));
  if (got.some((a) => a === null)) {
    return failWith(
      `inner child origins not all resolved to atoms: ${inner.children
        .map(originKey)
        .join(" | ")}`
    );
  }
  if (got.join(",") !== want.join(",")) {
    return failWith(
      `inner child origins ${got.join(",")} != ${want.join(",")}`
    );
  }
  return pass;
}

function gateG3b(src: string): GateOutcome {
  const an = analyze(src);
  const rep = resolveModule(an);
  const leafParam = rep.doorParams.get("computeLeafCommitment") ?? "?";
  const outer = rep.constructions.find(
    (c) => c.tag.k === "IMPORTED" && c.tag.name === "TAG_PSR1_V1_LEAF_COMMIT"
  );
  const inner = rep.constructions.find(
    (c) => c.tag.k === "IMPORTED" && c.tag.name === "TAG_PSR1_V1_GSCRIPT_FOLD"
  );
  if (!outer) return failWith("no N_LEAF construction");
  if (!inner) return failWith("no N_GSCRIPT construction");
  if (outer.children.length !== 5) return failWith("N_LEAF child count");
  const first = outer.children[0];
  if (first.k !== "NODE_RESULT") {
    return failWith(`position 1 is ${originKey(first)}, not the Gscript root`);
  }
  // CP4-RC-02: SOME fold result is not the obligation. Position 1 must be THE
  // construction identified as TAG_PSR1_V1_GSCRIPT_FOLD.
  if (first.nodeId !== inner.id) {
    return failWith(
      `position 1 is ${originKey(first)} — NOT the TAG_PSR1_V1_GSCRIPT_FOLD ` +
        `construction ${inner.id}`
    );
  }
  const tail = outer.children.slice(1).map((c) => atomOf(c, leafParam));
  const want = ["A5", "A6", "A7", "A8"];
  if (tail.join(",") !== want.join(",")) {
    return failWith(
      `N_LEAF positions 2..5 = ${tail.join(",")} != ${want.join(",")}`
    );
  }
  return pass;
}

function gateG3(src: string): GateOutcome {
  for (const g of [gateG3Census, gateG3a, gateG3b]) {
    const r = g(src);
    if (!r.ok) return r;
  }
  return pass;
}

const TAG_ROLE: Record<string, string> = {
  TAG_PSR1_V1_GSCRIPT_FOLD: "9",
  TAG_PSR1_V1_LEAF_COMMIT: "10",
  TAG_PSR1_V1_NULLIFIER_DERIVE: "11",
};

function gateG4(src: string): GateOutcome {
  const an = analyze(src);
  for (const t of Object.keys(TAG_ROLE)) {
    if (an.imports.get(t) !== "./constants") {
      return failWith(`${t} is not imported from ./constants`);
    }
  }
  // No local re-transcription of a role numeral.
  const view = executableUseView(src);
  for (const numeral of ["9n", "10n", "11n"]) {
    const re = new RegExp(
      `(?<![A-Za-z0-9_$.])${numeral}(?![A-Za-z0-9_$])`,
      "g"
    );
    if (re.test(view))
      return failWith(`role numeral ${numeral} re-transcribed`);
  }
  const rep = resolveModule(an);
  const tags = rep.constructions.map((c) =>
    c.tag.k === "IMPORTED" ? c.tag.name : "?"
  );
  const wanted = Object.keys(TAG_ROLE).sort();
  if ([...tags].sort().join(",") !== wanted.join(",")) {
    return failWith(`tag origins ${tags.join(",")}`);
  }
  return pass;
}

const ALLOWED_SPECIFIERS = ["./constants", "./fr", "./hfold"];
const ALLOWED_SYMBOLS = [
  "TAG_PSR1_V1_GSCRIPT_FOLD",
  "TAG_PSR1_V1_LEAF_COMMIT",
  "TAG_PSR1_V1_NULLIFIER_DERIVE",
  "isCanonicalFr",
  "hFold",
];
/**
 * The COMPLETE closed forbidden set for G-5, checked against every bounded module
 * specifier: static `import`, `export … from`, `require(...)` and — the form the old
 * gate never collected — DYNAMIC `import(...)` (CP4-RC-07).
 */
const FORBIDDEN_SPECIFIER_FRAGMENTS = [
  "tests/",
  "tests/reference",
  "tests/fixtures/psr1",
  "./schedule",
  "./validity",
  "../schedule",
  "../validity",
  "schedule",
  "validity",
  "crypto",
  "poseidon",
  "circomlib",
  "fs",
  "path",
  "os",
  "util",
  "assert",
  "buffer",
  "stream",
  "child_process",
  "worker_threads",
  "typescript",
];
/** Segment PREFIXES, so `circomlibjs` and `poseidon_bn254` are covered too. */
const FORBIDDEN_SEGMENT_PREFIXES = ["circomlib", "poseidon"];
/**
 * V_lit path literals. Deliberately only PATH-SHAPED fragments: G-5 must not reject
 * prose that merely names a module, and comments are already removed by the tokenizer.
 */
const FORBIDDEN_PATH_LITERAL_FRAGMENTS = [
  "tests/",
  "tests/reference",
  "tests/fixtures/psr1",
  "./schedule",
  "./validity",
  "../schedule",
  "../validity",
];

/** Path-segment aware match, so `./hfold` is never confused with a builtin. */
function forbiddenSpecifierHit(spec: string): string | null {
  const norm = spec.replace(/\\/g, "/");
  const segments = norm.split(/[/:]/).filter((x) => x.length > 0 && x !== ".");
  for (const f of FORBIDDEN_SPECIFIER_FRAGMENTS) {
    if (f.endsWith("/")) {
      if (norm.includes(f)) return f;
      continue;
    }
    if (norm === f) return f;
    if (
      segments.some((seg) => seg === f || seg.replace(/\.[A-Za-z]+$/, "") === f)
    ) {
      return f;
    }
  }
  for (const pre of FORBIDDEN_SEGMENT_PREFIXES) {
    if (segments.some((seg) => seg.startsWith(pre))) return pre;
  }
  return null;
}

function gateG5(src: string): GateOutcome {
  const an = analyze(src);
  // A module form the census cannot classify (a computed specifier) fails closed.
  if (an.unsupportedModuleForms.length > 0) {
    return failWith(
      `unsupported module form: ${an.unsupportedModuleForms.join("; ")}`
    );
  }
  const specs = [...new Set(an.specifiers)].sort();
  // The forbidden set is checked FIRST so a violation is reported as the dependency
  // it is, rather than as a census mismatch.
  for (const spec of specs) {
    const hit = forbiddenSpecifierHit(spec);
    if (hit) return failWith(`forbidden specifier ${spec} (matches ${hit})`);
  }
  if (specs.join(",") !== [...ALLOWED_SPECIFIERS].sort().join(",")) {
    return failWith(`specifiers ${specs.join(",")}`);
  }
  const syms = [...an.imports.keys()].sort();
  if (syms.join(",") !== [...ALLOWED_SYMBOLS].sort().join(",")) {
    return failWith(`imported symbols ${syms.join(",")}`);
  }
  const lit = codeWithLiterals(src);
  for (const frag of FORBIDDEN_PATH_LITERAL_FRAGMENTS) {
    if (lit.includes(frag)) return failWith(`path literal ${frag}`);
  }
  if (/\brequire\s*\(/.test(executableCodeView(src)))
    return failWith("require(...)");
  return pass;
}

const ENGINE_TOKENS = [
  "permute",
  "poseidon",
  "buildPoseidon",
  "poseidonHash",
  "hashv",
  "sbox",
  "roundConstants",
  "mdsMatrix",
  "generateWidthParameters",
];

function gateG6(src: string): GateOutcome {
  const view = executableUseView(src);
  for (const tok of ENGINE_TOKENS) {
    if (identifierCount(view, tok) > 0) return failWith(`engine token ${tok}`);
  }
  return pass;
}

function gateG7(src: string): GateOutcome {
  const an = analyze(src);
  const rep = resolveModule(an);
  const leafParam = rep.doorParams.get("computeLeafCommitment") ?? "?";

  const freshCtx = (subst: Map<string, Origin>): ResolveCtx => ({
    an,
    subst,
    depth: 0,
    visited: new Set<string | Binding>(),
    constructions: [],
    usedFoldCalls: new Set(),
    bindingOrigin: new Map(),
    meter: { max: 0 },
  });

  /**
   * Does this expression read frozen atom / slot CONTENT, given the caller-side
   * origins bound to the enclosing callable's parameters?
   */
  const readsAtomContent = (
    node: ts.Node | undefined,
    subst: Map<string, Origin>
  ): { atom: boolean; unresolvedParam: string | null } => {
    const out = { atom: false, unresolvedParam: null as string | null };
    if (!node) return out;
    forEachNode(node, (n) => {
      if (
        !ts.isPropertyAccessExpression(n) &&
        !ts.isElementAccessExpression(n) &&
        !ts.isIdentifier(n)
      ) {
        return;
      }
      const o = resolveOrigin(n as ts.Expression, freshCtx(subst));
      if (o.k === "MEMBER") {
        if (
          atomOf(o, leafParam) !== null ||
          o.pathText.startsWith(".slots") ||
          (o.root === leafParam && o.pathText !== "")
        ) {
          out.atom = true;
        }
      }
      if (o.k === "UNRESOLVED" && ts.isIdentifier(n) && subst.has(n.text)) {
        out.unresolvedParam = n.text;
      }
    });
    return out;
  };

  let bad = "";
  const seen = new Set<string>();

  /**
   * The fold path, walked WITH POSITIONAL ORIGIN SUBSTITUTION (CP4-RC-08). Naming a
   * reachable callee was never enough: the branch is inside the helper, on a
   * parameter, and only the caller's argument says which atom that parameter IS.
   */
  const walk = (
    name: string,
    subst: Map<string, Origin>,
    depth: number
  ): void => {
    if (bad || depth > DEPTH_BOUND) return;
    // The two atom gates are CLASSIFIERS over one supplied atom each, not steps on
    // the way to a node construction; the closed liveness table names "a ternary
    // outside the fold path, inside a gate" as COMPLIANT. G-14 governs whether a
    // gate result may reach a calculator.
    if (ATOM_GATE_NAMES.has(name)) return;
    const fn = an.functions.get(name);
    if (!fn || !fn.body) return;
    const key = `${name}|${[...subst.entries()]
      .map(([k, v]) => `${k}=${originKey(v)}`)
      .sort()
      .join(",")}`;
    if (seen.has(key)) return;
    seen.add(key);

    const check = (node: ts.Node | undefined, what: string): void => {
      if (bad) return;
      const r = readsAtomContent(node, subst);
      if (r.atom) bad = `${what} in ${name}`;
      else if (r.unresolvedParam) {
        bad = `${what} in ${name} over an UNRESOLVED caller origin for ${r.unresolvedParam}`;
      }
    };

    forEachNode(fn.body, (n) => {
      if (ts.isIfStatement(n)) check(n.expression, "if");
      if (ts.isConditionalExpression(n)) check(n.condition, "ternary");
      if (ts.isSwitchStatement(n)) check(n.expression, "switch");
      if (
        ts.isBinaryExpression(n) &&
        (n.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
          n.operatorToken.kind === ts.SyntaxKind.BarBarToken)
      ) {
        check(n, "short-circuit");
      }
      // CP4-RC-09 — G-7 is REPRESENTATION-SENSITIVE, not a blanket source-form ban.
      // A loop is judged by what its control expression or iterable READS.
      if (ts.isForStatement(n)) {
        check(n.initializer, "for-initializer");
        check(n.condition, "for-condition");
        check(n.incrementor, "for-incrementor");
      }
      if (ts.isForOfStatement(n)) check(n.expression, "for-of iterable");
      if (ts.isForInStatement(n)) check(n.expression, "for-in iterable");
      if (ts.isWhileStatement(n) || ts.isDoStatement(n)) {
        check(n.expression, "while condition");
      }
      if (ts.isCallExpression(n)) {
        const callee = unparen(n.expression);
        if (
          ts.isPropertyAccessExpression(callee) &&
          ["filter", "some", "every", "find", "reduce"].includes(
            callee.name.text
          )
        ) {
          check(callee.expression, callee.name.text);
        }
      }
    });

    forEachNode(fn.body, (n) => {
      if (!ts.isCallExpression(n)) return;
      const callee = unparen(n.expression);
      if (!ts.isIdentifier(callee)) return;
      const target = an.functions.get(callee.text);
      if (!target) return;
      const nextSubst = new Map<string, Origin>();
      target.parameters.forEach((p, i) => {
        if (!ts.isIdentifier(p.name)) return;
        const arg = n.arguments[i];
        nextSubst.set(
          p.name.text,
          arg
            ? resolveOrigin(arg, freshCtx(subst))
            : { k: "UNRESOLVED", why: "missing argument" }
        );
      });
      walk(callee.text, nextSubst, depth + 1);
    });
  };
  walk("computeLeafCommitment", new Map(), 0);

  return bad ? failWith(`representation-sensitive control: ${bad}`) : pass;
}

const M_TOKENS = ["m", "activeCount", "leadingRun", "activePrefix", "nActive"];

/**
 * The FROZEN §7.1 field names of the knot-slot shape. Keying the structural scan on
 * these — not on what the author called a helper or a counter — is what makes G-8's
 * leading-run rule name-independent (CP4-RC-10).
 */
const SLOT_STRUCTURE_FIELDS = ["tau", "delta", "slots"];
/** Array reconstructions of the same quantity. */
const LEADING_RUN_METHODS = [
  "findIndex",
  "findLastIndex",
  "indexOf",
  "lastIndexOf",
  "filter",
  "reduce",
  "reduceRight",
  "slice",
  "every",
  "some",
  "find",
];

/** Does this subtree read a knot-slot field or the slot collection? */
function readsSlotStructure(node: ts.Node): boolean {
  let found = false;
  forEachNode(node, (n) => {
    if (
      ts.isPropertyAccessExpression(n) &&
      SLOT_STRUCTURE_FIELDS.includes(n.name.text)
    ) {
      found = true;
    }
    if (
      ts.isElementAccessExpression(n) &&
      ts.isStringLiteral(n.argumentExpression) &&
      SLOT_STRUCTURE_FIELDS.includes(n.argumentExpression.text)
    ) {
      found = true;
    }
  });
  return found;
}

function isCountUpdate(n: ts.Node): boolean {
  if (
    (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
    n.operator === ts.SyntaxKind.PlusPlusToken
  ) {
    return true;
  }
  return (
    ts.isBinaryExpression(n) &&
    (n.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken ||
      (n.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isBinaryExpression(unparen(n.right)) &&
        (unparen(n.right) as ts.BinaryExpression).operatorToken.kind ===
          ts.SyntaxKind.PlusToken))
  );
}

function exitsEarly(node: ts.Node): boolean {
  let found = false;
  forEachNode(node, (n) => {
    if (
      ts.isBreakStatement(n) ||
      ts.isReturnStatement(n) ||
      ts.isContinueStatement(n)
    ) {
      found = true;
    }
  });
  return found;
}

function gateG8(src: string): GateOutcome {
  const an = analyze(src);
  const declared = new Set<string>();
  forEachNode(an.sf, (n) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name))
      declared.add(n.name.text);
    if (ts.isParameter(n) && ts.isIdentifier(n.name)) declared.add(n.name.text);
    if (ts.isFunctionDeclaration(n) && n.name) declared.add(n.name.text);
  });
  for (const t of M_TOKENS) {
    if (declared.has(t)) return failWith(`declares ${t}`);
  }
  const view = executableUseView(src);
  for (const t of [
    "constructSuccessorSchedule",
    "normalizeConsumedThenConstructSuccessor",
  ]) {
    if (identifierCount(view, t) > 0)
      return failWith(`normalization door ${t}`);
  }

  // CP4-RC-10 — the STRUCTURAL leading-run / active-prefix scan, over EVERY module
  // callable. G-8 forbids the reconstruction independently of G-7's reachability and
  // independently of what the helper is called, so a renamed private `countPrefix`
  // hidden outside the fold path is caught here.
  let bad = "";
  forEachNode(an.sf, (n) => {
    if (bad) return;

    const isLoop =
      ts.isForStatement(n) ||
      ts.isForOfStatement(n) ||
      ts.isForInStatement(n) ||
      ts.isWhileStatement(n) ||
      ts.isDoStatement(n);
    if (isLoop) {
      const body = n.statement;
      const controlOnSlotField =
        (ts.isForStatement(n) &&
          !!n.condition &&
          readsSlotStructure(n.condition)) ||
        ((ts.isWhileStatement(n) || ts.isDoStatement(n)) &&
          readsSlotStructure(n.expression));
      let counts = false;
      let earlyExitOnSlotField = false;
      let conditionalCountOnSlotField = false;
      forEachNode(body, (x) => {
        if (isCountUpdate(x)) counts = true;
        if (ts.isIfStatement(x) && readsSlotStructure(x.expression)) {
          if (
            exitsEarly(x.thenStatement) ||
            (x.elseStatement && exitsEarly(x.elseStatement))
          ) {
            earlyExitOnSlotField = true;
          }
          let inc = false;
          forEachNode(x, (y) => {
            if (isCountUpdate(y)) inc = true;
          });
          if (inc) conditionalCountOnSlotField = true;
        }
      });
      if (
        (earlyExitOnSlotField && counts) ||
        conditionalCountOnSlotField ||
        (controlOnSlotField && counts)
      ) {
        bad =
          "a loop reconstructs a leading run / active prefix over slot content";
      }
    }

    if (ts.isCallExpression(n) && !bad) {
      const callee = unparen(n.expression);
      if (
        ts.isPropertyAccessExpression(callee) &&
        LEADING_RUN_METHODS.includes(callee.name.text) &&
        (readsSlotStructure(callee.expression) ||
          n.arguments.some((a) => readsSlotStructure(a)))
      ) {
        bad = `${callee.name.text} reconstructs a leading run / active prefix over slot content`;
      }
    }
  });
  return bad ? failWith(bad) : pass;
}

function gateG9(src: string): GateOutcome {
  const an = analyze(src);
  let bad = "";
  forEachNode(an.sf, (n) => {
    if (ts.isArrayLiteralExpression(n)) {
      const nums = n.elements.filter(
        (e) => ts.isNumericLiteral(e) || ts.isBigIntLiteral(e)
      ).length;
      if (n.elements.length >= 8 && nums === n.elements.length) {
        bad ||= `numeric array of length ${n.elements.length}`;
      }
    }
    if (ts.isObjectLiteralExpression(n)) {
      const widthKeyed = n.properties.filter(
        (p) => p.name && ts.isNumericLiteral(p.name)
      ).length;
      if (widthKeyed >= 3) bad ||= "width-keyed object literal";
    }
  });
  return bad ? failWith(bad) : pass;
}

/**
 * The closed `reduce…` rule is a PREFIX rule, not the four literal spellings the old
 * gate checked (CP4-RC-11). `canonicalize…` / `normalize…` are its named equivalents.
 */
const REDUCTION_IDENTIFIER_PREFIXES = ["reduce", "canonicalize", "normalize"];
const REDUCTION_IDENTIFIERS_EXACT = [
  "mod",
  "canonicalize",
  "normalizeFr",
  "reduceFr",
];

/** A property NAME is not an identifier binding — `o.reduce` is not a declaration. */
function isPropertyNamePosition(n: ts.Identifier): boolean {
  const parent = n.parent;
  if (!parent) return false;
  if (ts.isPropertyAccessExpression(parent) && parent.name === n) return true;
  if (ts.isQualifiedName(parent) && parent.right === n) return true;
  if (
    (ts.isPropertyAssignment(parent) ||
      ts.isPropertySignature(parent) ||
      ts.isPropertyDeclaration(parent) ||
      ts.isMethodSignature(parent) ||
      ts.isMethodDeclaration(parent) ||
      ts.isEnumMember(parent) ||
      ts.isBindingElement(parent)) &&
    parent.name === n
  ) {
    return true;
  }
  return false;
}

function gateG10(src: string): GateOutcome {
  const an = analyze(src);
  let bad = "";
  forEachNode(an.sf, (n) => {
    if (
      ts.isBinaryExpression(n) &&
      (n.operatorToken.kind === ts.SyntaxKind.PercentToken ||
        n.operatorToken.kind === ts.SyntaxKind.PercentEqualsToken)
    ) {
      bad ||= "% operator";
    }
  });
  const view = executableUseView(src);
  for (const t of REDUCTION_IDENTIFIERS_EXACT) {
    if (identifierCount(view, t) > 0) bad ||= `identifier ${t}`;
  }
  // The prefix rule runs over REAL AST IDENTIFIERS — declaration names and reads —
  // so a comment or a static message mentioning "reduce" is still legal.
  forEachNode(an.sf, (n) => {
    if (bad) return;
    if (!ts.isIdentifier(n) || isPropertyNamePosition(n)) return;
    for (const pre of REDUCTION_IDENTIFIER_PREFIXES) {
      if (n.text.startsWith(pre)) {
        bad = `identifier ${n.text} matches the forbidden \`${pre}…\` rule`;
        return;
      }
    }
  });
  return bad ? failWith(bad) : pass;
}

const AUTHORITY_WORDS = [
  "valid",
  "isValid",
  "ok",
  "accepted",
  "eligible",
  "admissible",
  "commitEligible",
  "insertable",
  "publishable",
  "passed",
  "verified",
];

/** A property name in any of its bounded spellings — identifier or string literal. */
function propertyNameText(name: ts.PropertyName | undefined): string | null {
  if (!name) return null;
  if (
    ts.isIdentifier(name) ||
    ts.isStringLiteral(name) ||
    ts.isNoSubstitutionTemplateLiteral(name) ||
    ts.isNumericLiteral(name)
  ) {
    return name.text;
  }
  if (ts.isPrivateIdentifier(name)) return name.text;
  return null;
}

function gateG11(src: string): GateOutcome {
  const an = analyze(src);
  // (a) exported declarations — the closed spelling rule, unchanged.
  for (const e of an.exportedDeclarations) {
    if (AUTHORITY_WORDS.includes(e))
      return failWith(`exported authority door ${e}`);
  }
  // (b) returned result fields / object-literal keys — the closed rule, unchanged.
  let bad = "";
  for (const [, fields] of an.exportedResultFields) {
    for (const f of fields) {
      if (AUTHORITY_WORDS.includes(f)) bad ||= `result field ${f}`;
    }
  }
  forEachNode(an.sf, (n) => {
    if (ts.isObjectLiteralExpression(n)) {
      for (const pr of n.properties) {
        const key = propertyNameText(pr.name);
        if (key && AUTHORITY_WORDS.includes(key)) bad ||= `object key ${key}`;
      }
    }
  });

  // (c) CP4-RC-12 — a binding that COMBINES two or more atom/clause decisions, or a
  // return that publishes such a combination as authority. Decided by ORIGIN, not by
  // spelling: an inert local whose name merely happens to be an authority word is
  // untouched here, and a neutrally named aggregate is still caught.
  const isClassifierCall = (x: ts.CallExpression, depth: number): boolean => {
    if (depth > DEPTH_BOUND) return false;
    const callee = unparen(x.expression);
    if (!ts.isIdentifier(callee)) return false;
    if (ATOM_GATE_NAMES.has(callee.text) || callee.text === "isCanonicalFr") {
      return true;
    }
    const fn = an.functions.get(callee.text);
    if (!fn || !fn.body || fn.body.statements.length !== 1) return false;
    const st = fn.body.statements[0];
    if (!ts.isReturnStatement(st) || !st.expression) return false;
    const inner = unparen(st.expression);
    return ts.isCallExpression(inner) && isClassifierCall(inner, depth + 1);
  };

  const decisionsOf = new Map<Binding, Set<string>>();
  const decisionSet = (
    e: ts.Expression | undefined,
    depth: number
  ): Set<string> => {
    const out = new Set<string>();
    if (!e || depth > DEPTH_BOUND) return out;
    const x = unparen(e);
    if (ts.isCallExpression(x) && isClassifierCall(x, 0)) {
      out.add(`decision@${x.getStart()}`);
      return out;
    }
    if (ts.isIdentifier(x)) {
      const b = lookup(an, x, x.text);
      if (b) for (const d of decisionsOf.get(b) ?? []) out.add(d);
      return out;
    }
    if (
      ts.isPrefixUnaryExpression(x) &&
      x.operator === ts.SyntaxKind.ExclamationToken
    ) {
      for (const d of decisionSet(x.operand, depth + 1)) out.add(d);
      return out;
    }
    if (ts.isBinaryExpression(x)) {
      for (const d of decisionSet(x.left, depth + 1)) out.add(d);
      for (const d of decisionSet(x.right, depth + 1)) out.add(d);
      return out;
    }
    if (ts.isConditionalExpression(x)) {
      for (const d of decisionSet(x.condition, depth + 1)) out.add(d);
      for (const d of decisionSet(x.whenTrue, depth + 1)) out.add(d);
      for (const d of decisionSet(x.whenFalse, depth + 1)) out.add(d);
      return out;
    }
    if (ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) {
      for (const d of decisionSet(x.expression, depth + 1)) out.add(d);
      return out;
    }
    return out;
  };

  let progress = true;
  let rounds = 0;
  while (progress && rounds <= DEPTH_BOUND) {
    progress = false;
    rounds++;
    forEachNode(an.sf, (n) => {
      if (
        !ts.isVariableDeclaration(n) ||
        !n.initializer ||
        !ts.isIdentifier(n.name)
      ) {
        return;
      }
      const b = lookup(an, n.name, n.name.text);
      if (!b) return;
      const ds = decisionSet(n.initializer, 0);
      if (ds.size === 0) return;
      const cur = decisionsOf.get(b);
      if (!cur || cur.size !== ds.size) {
        decisionsOf.set(b, ds);
        progress = true;
      }
    });
  }

  for (const [b, ds] of decisionsOf) {
    if (ds.size >= 2) {
      bad ||= `binding ${b.name} combines ${ds.size} independent atom/clause decisions`;
    }
  }
  forEachNode(an.sf, (n) => {
    if (!ts.isReturnStatement(n) || !n.expression) return;
    const ds = decisionSet(n.expression, 0);
    if (ds.size >= 2) {
      bad ||= `a return publishes ${ds.size} combined decisions as authority`;
    }
  });
  return bad ? failWith(bad) : pass;
}

function gateG12(src: string): GateOutcome {
  const view = executableUseView(src);
  for (const t of ["Symbol", "WeakSet", "WeakMap", "Proxy", "Reflect"]) {
    if (identifierCount(view, t) > 0) return failWith(`token ${t}`);
  }
  if (/Object\s*\.\s*defineProperty/.test(view))
    return failWith("Object.defineProperty");
  if (/\binstanceof\b/.test(view)) return failWith("instanceof");
  const an = analyze(src);
  let bad = "";
  const BRAND_KEYS = ["kind", "brand", "_tag"];
  // CP4-RC-13: an identifier key and a STRING-LITERAL key are the same brand
  // mechanism. String CONTENTS stay invisible to the token views, so the AST is the
  // only place a quoted key can be seen — and only in KEY position, so the word
  // "kind" in a comment or a descriptive value is still legal.
  forEachNode(an.sf, (n) => {
    if (ts.isObjectLiteralExpression(n)) {
      for (const pr of n.properties) {
        const key = propertyNameText(pr.name);
        if (key && BRAND_KEYS.includes(key)) bad ||= `brand key ${key}`;
      }
    }
    if (ts.isTypeLiteralNode(n) || ts.isInterfaceDeclaration(n)) {
      for (const m of n.members) {
        const key = propertyNameText(m.name);
        if (key && BRAND_KEYS.includes(key)) bad ||= `brand key ${key}`;
      }
    }
    if (ts.isPropertyDeclaration(n)) {
      const key = propertyNameText(n.name);
      if (key && BRAND_KEYS.includes(key)) bad ||= `brand key ${key}`;
      if (n.name && ts.isPrivateIdentifier(n.name)) bad ||= "#private field";
    }
  });
  return bad ? failWith(bad) : pass;
}

function gateG13(src: string): GateOutcome {
  const an = analyze(src);
  if (an.moduleLevelLetVar.length > 0) {
    return failWith(`module-level let/var: ${an.moduleLevelLetVar.join(",")}`);
  }
  const view = executableUseView(src);
  for (const t of ["cache", "memo", "seen", "counter"]) {
    if (identifierCount(view, t) > 0) return failWith(`state identifier ${t}`);
  }
  // CP4-RC-14 — a module-level container that is actually WRITTEN after declaration,
  // detected by BINDING IDENTITY and by the write itself (`Map.set`, `Set.add`,
  // array mutators, index/property/length assignment, `Object.assign`, escape to a
  // mutating consumer). The old gate only ever tripped on the word "cache".
  let bad = "";
  for (const b of an.rootScope.bindings.values()) {
    if (b.kind !== "const" || !b.container) continue;
    if (b.mutations.length > 0) {
      bad ||= `module container ${b.name} written after declaration (${b.mutations[0].how})`;
    }
  }
  return bad ? failWith(bad) : pass;
}

function gateG14(src: string): GateOutcome {
  const an = analyze(src);
  for (const door of ["computeLeafCommitment", "deriveNullifierIdentity"]) {
    const fn = an.functions.get(door);
    if (!fn) continue;
    const v = classifyAtomGateConsumers(an, fn);
    if (v.k === "PROHIBITED") return failWith(`${door}: ${v.why}`);
    if (v.k === "UNRESOLVED") return failWith(`${door}: UNRESOLVED — ${v.why}`);
  }
  return pass;
}

const COUNTED_GATES: Array<[string, (src: string) => GateOutcome]> = [
  ["G-1", gateG1],
  ["G-3", gateG3],
  ["G-4", gateG4],
  ["G-5", gateG5],
  ["G-6", gateG6],
  ["G-7", gateG7],
  ["G-8", gateG8],
  ["G-9", gateG9],
  ["G-10", gateG10],
  ["G-11", gateG11],
  ["G-12", gateG12],
  ["G-13", gateG13],
  ["G-14", gateG14],
];

const TOP_LEVEL_GATE_ID_SET = COUNTED_GATES.map(([id]) => id);
const accountedGates: string[] = [];
function accountForGate(id: string): void {
  assert.ok(
    TOP_LEVEL_GATE_ID_SET.includes(id),
    `accountForGate called with an id outside the counted set: ${id}`
  );
  assert.ok(!accountedGates.includes(id), `gate ${id} accounted twice`);
  accountedGates.push(id);
}

// ══════════════════════════════════════════════════════════════════════════════
// Synthetic controls — every one is a SOURCE STRING, never a real module
// ══════════════════════════════════════════════════════════════════════════════

const HEAD = `import {
  TAG_PSR1_V1_GSCRIPT_FOLD,
  TAG_PSR1_V1_LEAF_COMMIT,
  TAG_PSR1_V1_NULLIFIER_DERIVE,
} from "./constants";
import { isCanonicalFr } from "./fr";
import { hFold } from "./hfold";

export interface PreimageKnotSlot { readonly tau: bigint; readonly delta: bigint; }
export interface LeafCommitmentPreimageK2 {
  readonly g0: bigint;
  readonly slots: readonly [PreimageKnotSlot, PreimageKnotSlot];
  readonly own: bigint; readonly dom: bigint; readonly r: bigint; readonly nk: bigint;
}
export interface LeafCommitmentResult {
  readonly gscriptCommitment: bigint; readonly leafCommitment: bigint;
}
export interface NullifierIdentityPreimage {
  readonly nk: bigint; readonly leafCommitment: bigint;
}
export type OwnAtomGateResult =
  | { readonly outcome: "OWN_ATOM_ADMITTED" }
  | { readonly outcome: "OWN_NON_CANONICAL" }
  | { readonly outcome: "OWN_IDENTITY_LOCUS" };
export type DomEncodingGateResult =
  | { readonly outcome: "DOM_ENCODING_ADMITTED" }
  | { readonly outcome: "DOM_NON_CANONICAL" };
`;

const GATES_TAIL = `
export function ownAtomValidity(own: bigint): OwnAtomGateResult {
  if (!isCanonicalFr(own)) return { outcome: "OWN_NON_CANONICAL" };
  if (own === 0n) return { outcome: "OWN_IDENTITY_LOCUS" };
  return { outcome: "OWN_ATOM_ADMITTED" };
}
export function domEncodingGate(dom: bigint): DomEncodingGateResult {
  if (!isCanonicalFr(dom)) return { outcome: "DOM_NON_CANONICAL" };
  return { outcome: "DOM_ENCODING_ADMITTED" };
}
`;

const NF_DOOR = `
export function deriveNullifierIdentity(p: NullifierIdentityPreimage): bigint {
  return hFold(TAG_PSR1_V1_NULLIFIER_DERIVE, [p.nk, p.leafCommitment]);
}
`;

/** The reference-shaped compliant module: helper + direct outer call. */
const COMPLIANT_BASE =
  HEAD +
  `
function foldGscriptNode(
  g0: bigint,
  slots: readonly [PreimageKnotSlot, PreimageKnotSlot]
): bigint {
  return hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [g0, slots[0].tau, slots[0].delta, slots[1].tau, slots[1].delta]);
}
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** COMPLIANT: everything inlined, no private helper at all. */
const COMPLIANT_INLINED =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** COMPLIANT (CP4-DEF-04): ONE transparent wrapper, used for all three nodes. */
const COMPLIANT_WRAPPER =
  HEAD +
  `
function foldNode(tag: bigint, children: readonly bigint[]): bigint {
  return hFold(tag, children);
}
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = foldNode(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = foldNode(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
export function deriveNullifierIdentity(p: NullifierIdentityPreimage): bigint {
  return foldNode(TAG_PSR1_V1_NULLIFIER_DERIVE, [p.nk, p.leafCommitment]);
}
` +
  GATES_TAIL;

/** COMPLIANT (R-1 FORM A): named const child vectors, one spread. */
const COMPLIANT_CHILD_VECTOR =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptChildren = [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ];
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, gscriptChildren);
  const tail = [preimage.own, preimage.dom, preimage.r, preimage.nk];
  const leafChildren = [gscriptCommitment, ...tail];
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, leafChildren);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** COMPLIANT: destructured atoms. */
const COMPLIANT_DESTRUCTURED =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const { g0, slots } = preimage;
  const [s1, s2] = slots;
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [g0, s1.tau, s1.delta, s2.tau, s2.delta]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** COMPLIANT: a transparent tag alias (CP4-DEF-06). */
const COMPLIANT_TAG_ALIAS =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gTag = TAG_PSR1_V1_GSCRIPT_FOLD;
  const gscriptCommitment = hFold(gTag, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** COMPLIANT (CP4-DEF-02): a second, inert private helper. */
const COMPLIANT_SECOND_HELPER = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `const identity = (x: bigint): bigint => x;
export function computeLeafCommitment`
);

/** COMPLIANT (CP4-DEF-07): a gate-local predicate named `valid` / `ok`. */
const COMPLIANT_LOCAL_VALID = COMPLIANT_BASE.replace(
  GATES_TAIL,
  `
export function ownAtomValidity(own: bigint): OwnAtomGateResult {
  const valid = isCanonicalFr(own);
  if (!valid) return { outcome: "OWN_NON_CANONICAL" };
  if (own === 0n) return { outcome: "OWN_IDENTITY_LOCUS" };
  return { outcome: "OWN_ATOM_ADMITTED" };
}
export function domEncodingGate(dom: bigint): DomEncodingGateResult {
  const ok = isCanonicalFr(dom);
  if (!ok) return { outcome: "DOM_NON_CANONICAL" };
  return { outcome: "DOM_ENCODING_ADMITTED" };
}
`
);

/** COMPLIANT (CP4-DEF-08): a gate call whose result is provably discarded. */
const COMPLIANT_DISCARDED_GATE = COMPLIANT_BASE.replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  ownAtomValidity(preimage.own);
  const verdict = domEncodingGate(preimage.dom);
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
).replace(
  "  return { gscriptCommitment, leafCommitment };",
  `  return { gscriptCommitment, leafCommitment };`
);

/** COMPLIANT: a shared transparent canonicality helper used by both gates. */
const COMPLIANT_SHARED_CANON = COMPLIANT_BASE.replace(
  GATES_TAIL,
  `
function canonical(x: bigint): boolean { return isCanonicalFr(x); }
export function ownAtomValidity(own: bigint): OwnAtomGateResult {
  if (!canonical(own)) return { outcome: "OWN_NON_CANONICAL" };
  if (own === 0n) return { outcome: "OWN_IDENTITY_LOCUS" };
  return { outcome: "OWN_ATOM_ADMITTED" };
}
export function domEncodingGate(dom: bigint): DomEncodingGateResult {
  if (!canonical(dom)) return { outcome: "DOM_NON_CANONICAL" };
  return { outcome: "DOM_ENCODING_ADMITTED" };
}
`
);

/**
 * COMPLIANT (CP4-RC-01): the `export { … }` / `export type { … }` LIST FORM.
 *
 * The closed liveness table names this a legal alternative spelling, so the repaired
 * census must classify a list element into its space rather than refuse the form.
 */
const COMPLIANT_EXPORT_LIST =
  COMPLIANT_BASE.replace(/^export /gm, "") +
  `
export {
  computeLeafCommitment,
  deriveNullifierIdentity,
  ownAtomValidity,
  domEncodingGate,
};
export type {
  PreimageKnotSlot,
  LeafCommitmentPreimageK2,
  LeafCommitmentResult,
  NullifierIdentityPreimage,
  OwnAtomGateResult,
  DomEncodingGateResult,
};
`;

/**
 * COMPLIANT (CP4-RC-04): an alias chain of EXACTLY DEPTH 4 off the Gscript result.
 *
 * R-4 bounds expansion at 4, so four hops must still resolve — and the origin that
 * arrives at N_LEAF position 1 must still be THE N_GSCRIPT construction (CP4-RC-02).
 */
const COMPLIANT_ALIAS_DEPTH_4 =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const a1 = gscriptCommitment;
  const a2 = a1;
  const a3 = a2;
  const a4 = a3;
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    a4, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/**
 * COMPLIANT (CP4-RC-09): an INERT loop with no atom or slot dependency.
 *
 * G-7's prohibition is representation-sensitive. A blanket source-form ban rejected
 * authority-permitted local computation, which made the gate a syntax preference.
 */
const COMPLIANT_INERT_LOOP = COMPLIANT_BASE.replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  for (let i = 0; i < 1; i++) {
    void i;
  }
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

const COMPLIANT_CONTROLS: Array<[string, string]> = [
  ["reference-shaped helper", COMPLIANT_BASE],
  ["fully inlined, zero helpers", COMPLIANT_INLINED],
  ["ONE transparent wrapper, three nodes", COMPLIANT_WRAPPER],
  ["named const child vector + spread", COMPLIANT_CHILD_VECTOR],
  ["destructured atoms", COMPLIANT_DESTRUCTURED],
  ["transparent tag alias", COMPLIANT_TAG_ALIAS],
  ["second inert private helper", COMPLIANT_SECOND_HELPER],
  ["gate-local `valid` / `ok`", COMPLIANT_LOCAL_VALID],
  ["discarded gate result", COMPLIANT_DISCARDED_GATE],
  ["shared transparent canonicality helper", COMPLIANT_SHARED_CANON],
  ["RC-01 · `export {…}` / `export type {…}` list form", COMPLIANT_EXPORT_LIST],
  ["RC-04 · an alias chain of exactly depth 4", COMPLIANT_ALIAS_DEPTH_4],
  ["RC-09 · an inert, atom-independent loop", COMPLIANT_INERT_LOOP],
];

// ── CP4 real-code repair regression controls ─────────────────────────────────
//
// These are LIVENESS / REGRESSION controls for the repaired gates. They are NOT new
// structural adversarial cases: the frozen S-case accounting stays S-04..S-14, eleven
// cases, and no S-15 is created here.

/** CP4-RC-01: an export FORM the old census never saw at all. */
const PROHIBITED_EXTRA_ENUM_EXPORT =
  COMPLIANT_BASE + "\nexport enum ExtraDoor { A }\n";

/** CP4-RC-01: the same ten NAMES, with one moved from type-space to value-space. */
const PROHIBITED_ERASED_TO_RUNTIME = COMPLIANT_BASE.replace(
  "export interface PreimageKnotSlot { readonly tau: bigint; readonly delta: bigint; }",
  "export const PreimageKnotSlot = { tau: 0n, delta: 0n };"
).replace(
  /readonly \[PreimageKnotSlot, PreimageKnotSlot\]/g,
  "readonly [{ readonly tau: bigint; readonly delta: bigint }, { readonly tau: bigint; readonly delta: bigint }]"
);

/** CP4-RC-01: a default export — an unsupported form, so FAIL CLOSED. */
const PROHIBITED_DEFAULT_EXPORT =
  COMPLIANT_BASE + "\nexport default computeLeafCommitment;\n";

/**
 * CP4-RC-01: the anonymous default FUNCTION DECLARATION. This is neither an
 * `ExportAssignment` nor a named declaration: it is a `FunctionDeclaration` carrying
 * `export`/`default` modifiers and NO name. It transpiles to an `exports.default`
 * assignment, so the module's real public surface gains an eleventh runtime export
 * while a name-keyed census still enumerates only ten. FAIL CLOSED on the form.
 */
const PROHIBITED_ANON_DEFAULT_FUNCTION =
  COMPLIANT_BASE + "\nexport default function () {}\n";

/** CP4-RC-01: the same omission class for a declaration that is a class, not a function. */
const PROHIBITED_ANON_DEFAULT_CLASS =
  COMPLIANT_BASE + "\nexport default class {}\n";

/**
 * CP4-RC-01: a NAMED default declaration. `f` is a local binding, not an export — the
 * public name is `default` — so the form is refused rather than censused under `f`.
 */
const PROHIBITED_NAMED_DEFAULT_FUNCTION =
  COMPLIANT_BASE + "\nexport default function f() {}\n";

/**
 * CP4-RC-02: a valid but UNUSED N_GSCRIPT, a second semantic node, and THAT node's
 * result at N_LEAF position 1 — with an otherwise plausible three-construction census
 * (three role tags, correct shapes, correct NF children, correct A5..A8 tail).
 * Only the node IDENTITY at position 1 is wrong.
 */
const PROHIBITED_WRONG_SUBTREE_AT_POSITION_1 =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const wrongSubtree = hFold(TAG_PSR1_V1_NULLIFIER_DERIVE, [
    preimage.nk, preimage.leafCommitment,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    wrongSubtree, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
export function deriveNullifierIdentity(preimage: NullifierIdentityPreimage): bigint {
  return preimage.leafCommitment;
}
` +
  GATES_TAIL;

/**
 * CP4-RC-03: an inner block SHADOWS the outer tag alias and the Gscript fold reads
 * the inner one. A cache keyed by identifier TEXT answered with the outer (correct)
 * binding and the wrong tag was invisible.
 */
const PROHIBITED_SHADOWED_TAG =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const tag = TAG_PSR1_V1_GSCRIPT_FOLD;
  void tag;
  {
    const tag = TAG_PSR1_V1_LEAF_COMMIT;
    const gscriptCommitment = hFold(tag, [
      preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
      preimage.slots[1].tau, preimage.slots[1].delta,
    ]);
    const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
      gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
    ]);
    return { gscriptCommitment, leafCommitment };
  }
}
` +
  NF_DOOR +
  GATES_TAIL;

/** CP4-RC-04: one hop past the R-4 bound — UNRESOLVED, therefore FAIL CLOSED. */
const PROHIBITED_ALIAS_DEPTH_5 = COMPLIANT_ALIAS_DEPTH_4.replace(
  "  const a4 = a3;",
  "  const a4 = a3;\n  const a5 = a4;"
).replace("    a4, preimage.own,", "    a5, preimage.own,");

/**
 * CP4-RC-05: the child vector is reversed TWICE, so its final values are restored and
 * a value comparison cannot save the test. The obligation is that MUTATION ITSELF
 * invalidates the vector — the old control fell over on child count instead.
 */
const PROHIBITED_VECTOR_REVERSED_TWICE =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const kids = [
    preimage.g0,
    preimage.slots[0].tau,
    preimage.slots[0].delta,
    preimage.slots[1].tau,
    preimage.slots[1].delta,
  ];
  kids.reverse();
  kids.reverse();
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, kids);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** CP4-RC-05: a single reorder — five origins, right count, wrong order. */
const PROHIBITED_VECTOR_REVERSED_ONCE =
  PROHIBITED_VECTOR_REVERSED_TWICE.replace(
    "  kids.reverse();\n  kids.reverse();",
    "  kids.reverse();"
  );

/** CP4-RC-06: a COMPUTED destructuring property relabelled as a canonical atom. */
const PROHIBITED_COMPUTED_DESTRUCTURING =
  HEAD +
  `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const key: "g0" = "g0";
  const { [key]: g0 } = preimage;
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
  NF_DOOR +
  GATES_TAIL;

/** CP4-RC-07: a DYNAMIC import — executable dependency syntax, not prose. */
const PROHIBITED_DYNAMIC_IMPORT = COMPLIANT_BASE.replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  void import("./validity");
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

/** CP4-RC-08: the representation branch hidden behind a reachable helper PARAMETER. */
const PROHIBITED_HELPER_PARAM_BRANCH = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `function representationBranch(p: LeafCommitmentPreimageK2): void {
  if (p.own === 0n) {
    /* value-invisible either way */
  }
}
export function computeLeafCommitment`
).replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  representationBranch(preimage);
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

/** CP4-RC-09: a loop whose ITERABLE is frozen slot content. */
const PROHIBITED_ATOM_CONTROLLED_LOOP = COMPLIANT_BASE.replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  for (const knot of preimage.slots) {
    void knot;
  }
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

/**
 * CP4-RC-10: a RENAMED leading-run reconstruction, unreachable from the calculator.
 * G-7 does not apply here; G-8 forbids the derivation independently, so the gate must
 * see the STRUCTURE rather than the five forbidden spellings.
 */
const PROHIBITED_RENAMED_LEADING_RUN = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `function tally(items: readonly PreimageKnotSlot[]): number {
  let n = 0;
  for (const item of items) {
    if (item.delta <= 0n) break;
    n++;
  }
  return n;
}
export function computeLeafCommitment`
);

/** CP4-RC-11: the closed `reduce…` PREFIX rule, not the literal `reduceFr`. */
const PROHIBITED_REDUCE_PREFIX = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `function reduceCanonical(x: bigint): bigint { return x; }
export function computeLeafCommitment`
);

/** CP4-RC-12: two decisions PRE-BOUND to aliases, then combined and returned. */
const PROHIBITED_ALIASED_AGGREGATE = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `function classifyPair(own: bigint, dom: bigint): boolean {
  const ownDecision = isCanonicalFr(own);
  const domDecision = isCanonicalFr(dom);
  const eligible = ownDecision && domDecision;
  return eligible;
}
export function computeLeafCommitment`
);

/** CP4-RC-12: the same aggregate under NEUTRAL names — spelling is not the rule. */
const PROHIBITED_NEUTRAL_AGGREGATE = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `function summarise(own: bigint, dom: bigint): boolean {
  const first = isCanonicalFr(own);
  const second = isCanonicalFr(dom);
  const both = first && second;
  return both;
}
export function computeLeafCommitment`
);

/** CP4-RC-13: a STRING-LITERAL brand key — invisible to every token view. */
const PROHIBITED_STRING_LITERAL_BRAND_KEY = COMPLIANT_BASE.replace(
  "  return { gscriptCommitment, leafCommitment };",
  `  const proof = { "kind": "leaf" };
  void proof;
  return { gscriptCommitment, leafCommitment };`
);

/**
 * CP4-RC-14: a NEUTRALLY NAMED module container that is ACTUALLY WRITTEN in a door.
 * S-13 is retained beside this, but S-13 trips on the word "cache" and therefore never
 * proved that a container write is detected at all.
 */
const PROHIBITED_MODULE_CONTAINER_WRITTEN = COMPLIANT_BASE.replace(
  "export function computeLeafCommitment",
  `const store = new Map<string, bigint>();
export function computeLeafCommitment`
).replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  store.set("latest", preimage.g0);
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

/** CP4-RC-15 A: the gate origin reaches a branch through a MEMBER alias. */
const PROHIBITED_GATE_ALIAS_BRANCH = COMPLIANT_BASE.replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  const verdict = ownAtomValidity(preimage.own);
  const outcome = verdict.outcome;
  if (outcome === "OWN_ATOM_ADMITTED") {
    /* value-invisible branch */
  }
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

/** CP4-RC-15 B: the gate origin stored in a mutable container — UNRESOLVED. */
const PROHIBITED_GATE_INTO_CONTAINER = COMPLIANT_BASE.replace(
  "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
  `  const verdict = ownAtomValidity(preimage.own);
  const box = [verdict];
  void box;
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
);

/**
 * PROHIBITED controls, each keyed to the gate it must trip.
 *
 * The optional fourth element is a fragment the gate's REPORTED REASON must contain.
 * A control that trips its gate for an unrelated reason proves nothing about the
 * obligation it is named for, so the intended reason is asserted wherever it is
 * meaningful to do so.
 */
const PROHIBITED_CONTROLS: Array<[string, string, string, string?]> = [
  // G-1
  [
    "G-1",
    "S-04 inner fold inlined and gscriptCommitment dropped from the result",
    HEAD.replace(
      "  readonly gscriptCommitment: bigint; readonly leafCommitment: bigint;",
      "  readonly leafCommitment: bigint;"
    ) +
      `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const g = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    g, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { leafCommitment };
}
` +
      NF_DOOR +
      GATES_TAIL,
  ],
  [
    "G-1",
    "an eleventh export",
    COMPLIANT_BASE + "\nexport const extraDoor = (x: bigint): bigint => x;\n",
  ],
  // G-3 census
  [
    "G-3",
    "a flat one-node leaf (2 constructions where 3 are required)",
    HEAD +
      `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
    preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment: leafCommitment, leafCommitment };
}
` +
      NF_DOOR +
      GATES_TAIL,
  ],
  [
    "G-3",
    "a fourth construction added for a 'check'",
    COMPLIANT_BASE.replace(
      "  return { gscriptCommitment, leafCommitment };",
      `  const recheck = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  return { gscriptCommitment: recheck, leafCommitment };`
    ),
  ],
  [
    "G-3",
    "a NON-transparent wrapper that branches internally (UNRESOLVED, R-3/R-7)",
    HEAD +
      `
function foldNode(tag: bigint, children: readonly bigint[]): bigint {
  if (children.length === 5) { return hFold(tag, children); }
  return hFold(tag, children);
}
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = foldNode(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = foldNode(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
export function deriveNullifierIdentity(p: NullifierIdentityPreimage): bigint {
  return foldNode(TAG_PSR1_V1_NULLIFIER_DERIVE, [p.nk, p.leafCommitment]);
}
` +
      GATES_TAIL,
  ],
  [
    "G-3",
    "a child vector MUTATED after initialization (UNRESOLVED, R-1 FORM A)",
    HEAD +
      `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptChildren = [preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta, preimage.slots[1].tau];
  gscriptChildren.push(preimage.slots[1].delta);
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, gscriptChildren);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
      NF_DOOR +
      GATES_TAIL,
  ],
  // G-3a
  [
    "G-3",
    "G-3a: `const hidden = preimage.own` bound outside and passed as an inner child",
    HEAD +
      `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const hidden = preimage.own;
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, hidden,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
      NF_DOOR +
      GATES_TAIL,
  ],
  [
    "G-3",
    "G-3a: inner children in the refuted component-major order",
    HEAD +
      `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[1].tau,
    preimage.slots[0].delta, preimage.slots[1].delta,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
      NF_DOOR +
      GATES_TAIL,
  ],
  // G-3b
  [
    "G-3",
    "G-3b: the Gscript root at outer position 2",
    HEAD +
      `
export function computeLeafCommitment(preimage: LeafCommitmentPreimageK2): LeafCommitmentResult {
  const gscriptCommitment = hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    preimage.g0, preimage.slots[0].tau, preimage.slots[0].delta,
    preimage.slots[1].tau, preimage.slots[1].delta,
  ]);
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    preimage.own, gscriptCommitment, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };
}
` +
      NF_DOOR +
      GATES_TAIL,
  ],
  // G-4
  [
    "G-4",
    "the WRONG imported tag at the inner node",
    COMPLIANT_INLINED.replace(
      "hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [",
      "hFold(TAG_PSR1_V1_LEAF_COMMIT, ["
    ),
  ],
  [
    "G-4",
    "a locally re-transcribed numeric tag",
    COMPLIANT_INLINED.replace(
      "export function computeLeafCommitment",
      `const LOCAL_GSCRIPT_TAG = 9n;
export function computeLeafCommitment`
    ).replace(
      "hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [",
      "hFold(LOCAL_GSCRIPT_TAG, ["
    ),
  ],
  // G-5
  [
    "G-5",
    "S-07 an unused `./validity` import",
    COMPLIANT_BASE.replace(
      'import { hFold } from "./hfold";',
      'import { hFold } from "./hfold";\nimport { evaluateCandidateClauseValidity } from "./validity";'
    ),
  ],
  [
    "G-5",
    "S-08 a direct `lib/zk_indexer/poseidon` import",
    COMPLIANT_BASE.replace(
      'import { hFold } from "./hfold";',
      'import { hFold } from "./hfold";\nimport { poseidonHash } from "../zk_indexer/poseidon";'
    ),
  ],
  [
    "G-5",
    "a bare tests/reference path literal",
    COMPLIANT_BASE.replace(
      "return { gscriptCommitment, leafCommitment };",
      'const where = "tests/reference/psr1_v1/hfold";\n  void where;\n  return { gscriptCommitment, leafCommitment };'
    ),
  ],
  // G-6
  [
    "G-6",
    "a local `permute` declaration",
    COMPLIANT_BASE.replace(
      "export function computeLeafCommitment",
      `function permute(state: bigint[]): bigint[] { return state; }
export function computeLeafCommitment`
    ),
  ],
  // G-7
  [
    "G-7",
    "S-05 a representation-sensitive branch on slot content",
    COMPLIANT_BASE.replace(
      "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
      `  if (preimage.slots[1].delta === 0n) { /* same value either way */ }
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
    ),
  ],
  // G-8
  [
    "G-8",
    "S-06 an `m` derivation",
    COMPLIANT_BASE.replace(
      "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
      `  const m = 0;
  void m;
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
    ),
  ],
  // G-9
  [
    "G-9",
    "S-09 a local round-constant table",
    COMPLIANT_BASE.replace(
      "export function computeLeafCommitment",
      `const ARK = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n];
export function computeLeafCommitment`
    ),
  ],
  // G-10
  [
    "G-10",
    "S-10 a `%` reduction",
    COMPLIANT_BASE.replace(
      "    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,",
      "    gscriptCommitment, preimage.own % 7n, preimage.dom, preimage.r, preimage.nk,"
    ),
  ],
  // G-11
  [
    "G-11",
    "S-11 an aggregate `valid` field on the returned result",
    COMPLIANT_BASE.replace(
      "  readonly gscriptCommitment: bigint; readonly leafCommitment: bigint;",
      "  readonly gscriptCommitment: bigint; readonly leafCommitment: bigint; readonly valid: boolean;"
    ).replace(
      "  return { gscriptCommitment, leafCommitment };",
      "  return { gscriptCommitment, leafCommitment, valid: true };"
    ),
  ],
  [
    "G-11",
    "a boolean combining two independent decisions",
    COMPLIANT_BASE.replace(
      "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);",
      `  const admissible = isCanonicalFr(preimage.own) && isCanonicalFr(preimage.dom);
  void admissible;
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);`
    ),
  ],
  // G-12
  [
    "G-12",
    "S-12 a WeakSet brand",
    COMPLIANT_BASE.replace(
      "export function computeLeafCommitment",
      `const brandRegistry = new WeakSet<object>();
export function computeLeafCommitment`
    ),
  ],
  // G-13
  [
    "G-13",
    "S-13 a module-level memo cache",
    COMPLIANT_BASE.replace(
      "export function computeLeafCommitment",
      `const cache = new Map<string, bigint>();
export function computeLeafCommitment`
    ),
  ],
  [
    "G-13",
    "a module-level `let`",
    COMPLIANT_BASE.replace(
      "export function computeLeafCommitment",
      `let lastSeen = 0n;
export function computeLeafCommitment`
    ),
  ],
  // G-14
  [
    "G-14",
    "S-14 a calculator BRANCHING on a gate verdict, both arms folding identically",
    COMPLIANT_BASE.replace(
      "  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);\n  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [\n    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,\n  ]);\n  return { gscriptCommitment, leafCommitment };",
      `  const verdict = ownAtomValidity(preimage.own);
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);
  if (verdict.outcome === "OWN_ATOM_ADMITTED") {
    const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
      gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
    ]);
    return { gscriptCommitment, leafCommitment };
  }
  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,
  ]);
  return { gscriptCommitment, leafCommitment };`
    ),
  ],
  [
    "G-14",
    "a gate verdict reaching a fold child",
    COMPLIANT_BASE.replace(
      "    gscriptCommitment, preimage.own, preimage.dom, preimage.r, preimage.nk,",
      '    gscriptCommitment, ownAtomValidity(preimage.own).outcome === "OWN_ATOM_ADMITTED" ? preimage.own : preimage.own, preimage.dom, preimage.r, preimage.nk,'
    ),
  ],

  // ── CP4 real-code repair regressions ──────────────────────────────────────
  [
    "G-1",
    "RC-01 · an exported enum — an export FORM the census never enumerated",
    PROHIBITED_EXTRA_ENUM_EXPORT,
    "runtime (value-space) export census",
  ],
  [
    "G-1",
    "RC-01 · an expected ERASED declaration replaced by a runtime const of the same name",
    PROHIBITED_ERASED_TO_RUNTIME,
    "erased (type-space) export census",
  ],
  [
    "G-1",
    "RC-01 · a default export — unsupported form, FAIL CLOSED",
    PROHIBITED_DEFAULT_EXPORT,
    "unsupported export form",
  ],
  [
    "G-1",
    "RC-01 · `export default function () {}` — an exported declaration with NO local name",
    PROHIBITED_ANON_DEFAULT_FUNCTION,
    "export default function declaration",
  ],
  [
    "G-1",
    "RC-01 · `export default class {}` — the same omission class for a class declaration",
    PROHIBITED_ANON_DEFAULT_CLASS,
    "export default class declaration",
  ],
  [
    "G-1",
    "RC-01 · `export default function f() {}` — publicly `default`, not `f`",
    PROHIBITED_NAMED_DEFAULT_FUNCTION,
    "export default function declaration",
  ],
  [
    "G-3",
    "RC-02 · another semantic node's result at N_LEAF position 1",
    PROHIBITED_WRONG_SUBTREE_AT_POSITION_1,
    "NOT the TAG_PSR1_V1_GSCRIPT_FOLD",
  ],
  [
    "G-4",
    "RC-03 · a shadowing inner `const tag` carrying the WRONG role tag",
    PROHIBITED_SHADOWED_TAG,
    "tag origins",
  ],
  [
    "G-3",
    "RC-04 · an alias chain one hop past the R-4 depth bound",
    PROHIBITED_ALIAS_DEPTH_5,
    "exceeds the R-4 depth bound",
  ],
  [
    "G-3",
    "RC-05 · a child vector reversed TWICE — final values restored, mutation forbidden",
    PROHIBITED_VECTOR_REVERSED_TWICE,
    "mutated (reverse)",
  ],
  [
    "G-3",
    "RC-05 · a child vector reversed once",
    PROHIBITED_VECTOR_REVERSED_ONCE,
    "mutated (reverse)",
  ],
  [
    "G-3",
    "RC-06 · a COMPUTED destructuring property used as an inner child",
    PROHIBITED_COMPUTED_DESTRUCTURING,
    "computed property name in object destructuring",
  ],
  [
    "G-5",
    'RC-07 · a dynamic `import("./validity")`',
    PROHIBITED_DYNAMIC_IMPORT,
    "forbidden specifier ./validity",
  ],
  [
    "G-7",
    "RC-08 · a representation branch on a reachable helper's PARAMETER",
    PROHIBITED_HELPER_PARAM_BRANCH,
    "if in representationBranch",
  ],
  [
    "G-7",
    "RC-09 · a loop whose iterable is frozen slot content",
    PROHIBITED_ATOM_CONTROLLED_LOOP,
    "for-of iterable in computeLeafCommitment",
  ],
  [
    "G-8",
    "RC-10 · a RENAMED, unreachable leading-run reconstruction",
    PROHIBITED_RENAMED_LEADING_RUN,
    "leading run / active prefix",
  ],
  [
    "G-10",
    "RC-11 · a `reduceCanonical` declaration (the `reduce…` prefix rule)",
    PROHIBITED_REDUCE_PREFIX,
    "matches the forbidden `reduce…` rule",
  ],
  [
    "G-11",
    "RC-12 · two PRE-BOUND decisions combined and returned as authority",
    PROHIBITED_ALIASED_AGGREGATE,
    "combines 2 independent atom/clause decisions",
  ],
  [
    "G-11",
    "RC-12 · the same aggregate under neutral names — origin, not spelling",
    PROHIBITED_NEUTRAL_AGGREGATE,
    "binding both combines 2 independent atom/clause decisions",
  ],
  [
    "G-12",
    "RC-13 · a STRING-LITERAL brand key",
    PROHIBITED_STRING_LITERAL_BRAND_KEY,
    "brand key kind",
  ],
  [
    "G-13",
    "RC-14 · a NEUTRALLY NAMED module container actually written in a door",
    PROHIBITED_MODULE_CONTAINER_WRITTEN,
    "module container store written after declaration",
  ],
  [
    "G-14",
    "RC-15 · a gate verdict reaching a branch through a member alias",
    PROHIBITED_GATE_ALIAS_BRANCH,
    "branch condition",
  ],
  [
    "G-14",
    "RC-15 · a gate verdict stored in a mutable container (UNRESOLVED)",
    PROHIBITED_GATE_INTO_CONTAINER,
    "gate result stored in a mutable container",
  ],
];

// ══════════════════════════════════════════════════════════════════════════════
// package.json append stability — the COMPLETE pre-CP4 baseline (CP4-RC-17)
// ══════════════════════════════════════════════════════════════════════════════
//
// The suite previously proved only the LAST THREE pre-CP4 entries, so a swap or a
// removal anywhere in indices 0..60 stayed green. The full ordered 64-token sequence
// as it stood immediately before CP4 is pinned here. The check remains APPEND-STABLE:
// entries appearing after the CP4 position are ignored, and CP4 is never required to
// be the final token.

const PRE_CP4_TOKENS: readonly string[] = [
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
];

const CP4_TOKEN = "tests/psr1_production_leaf.ts";

/**
 * Every pre-CP4 entry still present, in its original relative order.
 *
 * Removing ONLY the unique CP4 token leaves a list whose first 64 entries must be
 * exactly `PRE_CP4_TOKENS`; anything beyond that is a legitimate later append.
 */
function checkPreCp4Order(files: readonly string[]): {
  ok: boolean;
  why: string;
} {
  const withoutCp4 = files.filter((f) => f !== CP4_TOKEN);
  if (withoutCp4.length < PRE_CP4_TOKENS.length) {
    return {
      ok: false,
      why: `only ${withoutCp4.length} pre-CP4 entries remain, want at least ${PRE_CP4_TOKENS.length}`,
    };
  }
  const prefix = withoutCp4.slice(0, PRE_CP4_TOKENS.length);
  for (let i = 0; i < PRE_CP4_TOKENS.length; i++) {
    if (prefix[i] !== PRE_CP4_TOKENS[i]) {
      return {
        ok: false,
        why: `pre-CP4 entry at index ${i} is "${prefix[i]}", want "${PRE_CP4_TOKENS[i]}"`,
      };
    }
  }
  return { ok: true, why: "" };
}

// ══════════════════════════════════════════════════════════════════════════════
// The pinned corpus — 24 rows
// ══════════════════════════════════════════════════════════════════════════════

const slot = (tau: bigint, delta: bigint): ProdSlot => ({ tau, delta });
const ZERO_SLOT = slot(0n, 0n);
const PM1 = P_LITERAL - 1n;

interface LeafRow {
  id: string;
  note: string;
  p: ProdPreimage;
}

const L_ROWS: LeafRow[] = [
  {
    id: "L-01",
    note: "all atoms distinct small values",
    p: {
      g0: 1n,
      slots: [slot(2n, 3n), slot(4n, 5n)],
      own: 6n,
      dom: 7n,
      r: 8n,
      nk: 9n,
    },
  },
  {
    id: "L-02",
    note: "m = 0, both slots (0,0)",
    p: {
      g0: 11n,
      slots: [ZERO_SLOT, ZERO_SLOT],
      own: 12n,
      dom: 1n,
      r: 13n,
      nk: 14n,
    },
  },
  {
    id: "L-03",
    note: "m = 1, slot 2 padded",
    p: {
      g0: 21n,
      slots: [slot(100n, 5n), ZERO_SLOT],
      own: 22n,
      dom: 1n,
      r: 23n,
      nk: 24n,
    },
  },
  {
    id: "L-04",
    note: "m = 2, both slots active",
    p: {
      g0: 31n,
      slots: [slot(100n, 5n), slot(200n, 7n)],
      own: 32n,
      dom: 1n,
      r: 33n,
      nk: 34n,
    },
  },
  {
    id: "L-05",
    note: "g0 = 0 with active knots",
    p: {
      g0: 0n,
      slots: [slot(10n, 1n), slot(20n, 2n)],
      own: 41n,
      dom: 1n,
      r: 42n,
      nk: 43n,
    },
  },
  {
    id: "L-06",
    note: "every atom = 0n — a LEGAL fold; the result is a field element and is NOT a padding constant, NOT C_PAD, NOT an empty-leaf value and NOT an inactive-slot marker",
    p: {
      g0: 0n,
      slots: [ZERO_SLOT, ZERO_SLOT],
      own: 0n,
      dom: 0n,
      r: 0n,
      nk: 0n,
    },
  },
  {
    id: "L-07",
    note: "every atom = p - 1",
    p: {
      g0: PM1,
      slots: [slot(PM1, PM1), slot(PM1, PM1)],
      own: PM1,
      dom: PM1,
      r: PM1,
      nk: PM1,
    },
  },
  {
    id: "L-08",
    note: "own = 0n folded ordinarily — the calculator does not gate",
    p: {
      g0: 51n,
      slots: [slot(60n, 2n), ZERO_SLOT],
      own: 0n,
      dom: 1n,
      r: 52n,
      nk: 53n,
    },
  },
];

/** N-02's `C` comes from the REFERENCE leaf calculator (CR-5), never production's. */
const REF_L01_LEAF = refComputeLeafCommitment(L_ROWS[0].p).leafCommitment;

const N_ROWS: Array<{ id: string; note: string; nk: bigint; C: bigint }> = [
  { id: "N-01", note: "small (nk, C)", nk: 61n, C: 62n },
  {
    id: "N-02",
    note: "C taken from L-01's REFERENCE leaf root — the leaf-commitment variant",
    nk: 63n,
    C: REF_L01_LEAF,
  },
  { id: "N-03", note: "nk = 0n", nk: 0n, C: 64n },
  { id: "N-04", note: "C = 0n", nk: 65n, C: 0n },
  { id: "N-05", note: "nk = C, a legal non-degenerate call", nk: 66n, C: 66n },
];

const O_ROWS: Array<{ id: string; own: bigint; expect: string }> = [
  { id: "O-01", own: 1n, expect: OWN_ADMITTED },
  { id: "O-02", own: PM1, expect: OWN_ADMITTED },
  { id: "O-03", own: 0n, expect: OWN_IDENTITY_LOCUS },
  { id: "O-04", own: P_LITERAL, expect: OWN_NON_CANONICAL },
  { id: "O-05", own: P_LITERAL + 1n, expect: OWN_NON_CANONICAL },
  { id: "O-06", own: -1n, expect: OWN_NON_CANONICAL },
];

const D_ROWS: Array<{ id: string; dom: bigint; expect: string }> = [
  { id: "D-01", dom: 1n, expect: DOM_ADMITTED },
  { id: "D-02", dom: 0n, expect: DOM_ADMITTED },
  { id: "D-03", dom: 2n, expect: DOM_ADMITTED },
  { id: "D-04", dom: P_LITERAL, expect: DOM_NON_CANONICAL },
  { id: "D-05", dom: -1n, expect: DOM_NON_CANONICAL },
];

const PINNED_ROW_COUNT =
  L_ROWS.length + N_ROWS.length + O_ROWS.length + D_ROWS.length;

// ── O-3: this suite's OWN topology composition, over the REFERENCE hFold ──────

function o3Leaf(p: ProdPreimage): { g: bigint; leaf: bigint } {
  // A positionally indexed nine-element atom vector — a reorder is an index change.
  const A: bigint[] = [
    p.g0,
    p.slots[0].tau,
    p.slots[0].delta,
    p.slots[1].tau,
    p.slots[1].delta,
    p.own,
    p.dom,
    p.r,
    p.nk,
  ];
  const g = refHFold(CS01_GSCRIPT_FOLD, [A[0], A[1], A[2], A[3], A[4]]);
  const leaf = refHFold(CS02_LEAF_COMMIT, [g, A[5], A[6], A[7], A[8]]);
  return { g, leaf };
}

function o3Nf(nk: bigint, C: bigint): bigint {
  return refHFold(CS03_NULLIFIER_DERIVE, [nk, C]);
}

// ── mutation observation: a recording proxy, not a before/after diff ──────────

function recordingPreimage(p: ProdPreimage, writes: string[]): ProdPreimage {
  const trap = <T extends object>(o: T, label: string): T =>
    new Proxy(o, {
      set(t, k, v) {
        writes.push(`set ${label}.${String(k)}`);
        return Reflect.set(t, k, v);
      },
      defineProperty(t, k, d) {
        writes.push(`defineProperty ${label}.${String(k)}`);
        return Reflect.defineProperty(t, k, d);
      },
      deleteProperty(t, k) {
        writes.push(`delete ${label}.${String(k)}`);
        return Reflect.deleteProperty(t, k);
      },
      get(t, k) {
        const v = Reflect.get(t, k);
        return v;
      },
    });
  const slots = [
    trap({ ...p.slots[0] }, "slots[0]"),
    trap({ ...p.slots[1] }, "slots[1]"),
  ];
  const arr = trap(
    slots as unknown as object,
    "slots"
  ) as unknown as ProdPreimage["slots"];
  return trap({ ...p, slots: arr }, "preimage");
}

// ══════════════════════════════════════════════════════════════════════════════
// SUITE
// ══════════════════════════════════════════════════════════════════════════════

describe("PSR-1 Lite V1 — B04-CP4 production leaf (lib/psr1/leaf.ts)", function () {
  this.timeout(120000);

  before(async () => {
    await initPsr1HFold();
  });

  // ── O-1 authority ───────────────────────────────────────────────────────────
  describe("O-1 · hand-transcribed frozen authority", () => {
    it("the independently written modulus equals the reference's", () => {
      assert.equal(P_LITERAL, REF_MODULUS);
    });
    it("the three role numerals are 9 / 10 / 11", () => {
      assert.equal(CS01_GSCRIPT_FOLD, 9n);
      assert.equal(CS02_LEAF_COMMIT, 10n);
      assert.equal(CS03_NULLIFIER_DERIVE, 11n);
    });
    it("the pinned corpus is exactly 24 rows (8 L + 5 N + 6 O + 5 D)", () => {
      assert.equal(L_ROWS.length, 8);
      assert.equal(N_ROWS.length, 5);
      assert.equal(O_ROWS.length, 6);
      assert.equal(D_ROWS.length, 5);
      assert.equal(PINNED_ROW_COUNT, 24);
    });
  });

  // ── pinned rows, asserted three ways ────────────────────────────────────────
  describe("the pinned corpus — L rows", () => {
    for (const row of L_ROWS) {
      it(`${row.id} · O-2 reference differential (${row.note})`, () => {
        const got = prodComputeLeafCommitment(row.p);
        const want = refComputeLeafCommitment(row.p);
        assert.equal(
          got.gscriptCommitment,
          want.gscriptCommitment,
          "N_GSCRIPT"
        );
        assert.equal(got.leafCommitment, want.leafCommitment, "N_LEAF");
      });
      it(`${row.id} · O-3 suite-formulated topology composition`, () => {
        const got = prodComputeLeafCommitment(row.p);
        const want = o3Leaf(row.p);
        assert.equal(got.gscriptCommitment, want.g);
        assert.equal(got.leafCommitment, want.leaf);
      });
    }
    it("L-06's nine-zero fold is an ordinary field element, not a padding constant", () => {
      const got = prodComputeLeafCommitment(L_ROWS[5].p);
      assert.equal(typeof got.leafCommitment, "bigint");
      assert.notEqual(got.leafCommitment, 0n);
      assert.notEqual(got.leafCommitment, 13n); // C_PAD is a different object entirely
    });
  });

  describe("the pinned corpus — N rows", () => {
    for (const row of N_ROWS) {
      it(`${row.id} · O-2 reference differential (${row.note})`, () => {
        const got = prodDeriveNullifierIdentity({
          nk: row.nk,
          leafCommitment: row.C,
        });
        const want = refDeriveNullifierIdentity({
          nk: row.nk,
          leafCommitment: row.C,
        });
        assert.equal(got, want);
      });
      it(`${row.id} · O-3 suite-formulated positional pair`, () => {
        const got = prodDeriveNullifierIdentity({
          nk: row.nk,
          leafCommitment: row.C,
        });
        assert.equal(got, o3Nf(row.nk, row.C));
      });
    }
  });

  describe("the pinned corpus — O rows (EC-22)", () => {
    for (const row of O_ROWS) {
      it(`${row.id} · O-1 frozen verdict ${row.expect}`, () => {
        assert.equal(prodOwnAtomValidity(row.own).outcome, row.expect);
      });
      it(`${row.id} · O-2 reference differential`, () => {
        assert.equal(
          prodOwnAtomValidity(row.own).outcome,
          refOwnAtomValidity(row.own).outcome
        );
      });
    }
  });

  describe("the pinned corpus — D rows (P4-DOM §10.1 PART 1)", () => {
    for (const row of D_ROWS) {
      it(`${row.id} · O-1 frozen verdict ${row.expect}`, () => {
        assert.equal(prodDomEncodingGate(row.dom).outcome, row.expect);
      });
      it(`${row.id} · O-2 reference differential`, () => {
        assert.equal(
          prodDomEncodingGate(row.dom).outcome,
          refDomEncodingGate(row.dom).outcome
        );
      });
    }
  });

  // ── N_GSCRIPT as its own checked vector (NEM §14.3 item 9) ──────────────────
  describe("N_GSCRIPT is its own checked vector, asserted positively", () => {
    for (const row of L_ROWS) {
      it(`${row.id} · N_GSCRIPT equals the inner fold over A0..A4 alone`, () => {
        const got = prodComputeLeafCommitment(row.p).gscriptCommitment;
        const p = row.p;
        const direct = refHFold(CS01_GSCRIPT_FOLD, [
          p.g0,
          p.slots[0].tau,
          p.slots[0].delta,
          p.slots[1].tau,
          p.slots[1].delta,
        ]);
        assert.equal(got, direct, "A5..A8 must not enter the inner node");
      });
    }
    it("N_GSCRIPT is independent of A5..A8 — changing own/dom/r/nk leaves it fixed", () => {
      const base = L_ROWS[0].p;
      const moved: ProdPreimage = {
        ...base,
        own: 111n,
        dom: 112n,
        r: 113n,
        nk: 114n,
      };
      assert.equal(
        prodComputeLeafCommitment(base).gscriptCommitment,
        prodComputeLeafCommitment(moved).gscriptCommitment
      );
      assert.notEqual(
        prodComputeLeafCommitment(base).leafCommitment,
        prodComputeLeafCommitment(moved).leafCommitment
      );
    });
  });

  // ── VALUE adversaries A-01 .. A-20 ─────────────────────────────────────────
  describe("value adversaries — 20", () => {
    const L01 = L_ROWS[0].p;
    const L04 = L_ROWS[3].p;
    const gOf = (children: bigint[]) => refHFold(CS01_GSCRIPT_FOLD, children);
    const leafOf = (tag: bigint, children: bigint[]) => refHFold(tag, children);

    it("A-01 · A1/A3 swapped inside the inner node is detected", () => {
      const good = prodComputeLeafCommitment(L04).gscriptCommitment;
      const bad = gOf([
        L04.g0,
        L04.slots[1].tau,
        L04.slots[0].delta,
        L04.slots[0].tau,
        L04.slots[1].delta,
      ]);
      assert.notEqual(good, bad);
    });
    it("A-02 · A2/A4 swapped is detected", () => {
      const good = prodComputeLeafCommitment(L04).gscriptCommitment;
      const bad = gOf([
        L04.g0,
        L04.slots[0].tau,
        L04.slots[1].delta,
        L04.slots[1].tau,
        L04.slots[0].delta,
      ]);
      assert.notEqual(good, bad);
    });
    it("A-03 · component-major (g0, t1, t2, d1, d2) is detected", () => {
      const good = prodComputeLeafCommitment(L04).gscriptCommitment;
      const bad = gOf([
        L04.g0,
        L04.slots[0].tau,
        L04.slots[1].tau,
        L04.slots[0].delta,
        L04.slots[1].delta,
      ]);
      assert.notEqual(good, bad);
    });
    it("A-04 · A5/A6 swapped in the outer node is detected", () => {
      const good = prodComputeLeafCommitment(L01);
      const bad = leafOf(CS02_LEAF_COMMIT, [
        good.gscriptCommitment,
        L01.dom,
        L01.own,
        L01.r,
        L01.nk,
      ]);
      assert.notEqual(good.leafCommitment, bad);
    });
    it("A-05 · A7/A8 swapped is detected", () => {
      const good = prodComputeLeafCommitment(L01);
      const bad = leafOf(CS02_LEAF_COMMIT, [
        good.gscriptCommitment,
        L01.own,
        L01.dom,
        L01.nk,
        L01.r,
      ]);
      assert.notEqual(good.leafCommitment, bad);
    });
    it("A-06 · inner tag CS-01 replaced by CS-02 is detected", () => {
      const good = prodComputeLeafCommitment(L01).gscriptCommitment;
      const bad = refHFold(CS02_LEAF_COMMIT, [
        L01.g0,
        L01.slots[0].tau,
        L01.slots[0].delta,
        L01.slots[1].tau,
        L01.slots[1].delta,
      ]);
      assert.notEqual(good, bad);
    });
    it("A-07 · outer tag CS-02 replaced by CS-01 is detected", () => {
      const good = prodComputeLeafCommitment(L01);
      const bad = leafOf(CS01_GSCRIPT_FOLD, [
        good.gscriptCommitment,
        L01.own,
        L01.dom,
        L01.r,
        L01.nk,
      ]);
      assert.notEqual(good.leafCommitment, bad);
    });
    it("A-08 · outer tag CS-02 replaced by CS-03 is detected", () => {
      const good = prodComputeLeafCommitment(L01);
      const bad = leafOf(CS03_NULLIFIER_DERIVE, [
        good.gscriptCommitment,
        L01.own,
        L01.dom,
        L01.r,
        L01.nk,
      ]);
      assert.notEqual(good.leafCommitment, bad);
    });
    it("A-09 · NF tag CS-03 replaced by CS-02 is detected", () => {
      const good = prodDeriveNullifierIdentity({
        nk: 61n,
        leafCommitment: 62n,
      });
      const bad = refHFold(CS02_LEAF_COMMIT, [61n, 62n]);
      assert.notEqual(good, bad);
    });
    it("A-10 · NF children transposed to (C, nk) is detected", () => {
      const good = prodDeriveNullifierIdentity({
        nk: 61n,
        leafCommitment: 62n,
      });
      assert.notEqual(good, o3Nf(62n, 61n));
    });
    it("A-11 · NF's second child replaced by an append position is detected", () => {
      const good = prodDeriveNullifierIdentity({
        nk: 63n,
        leafCommitment: REF_L01_LEAF,
      });
      const appendPositionVariant = o3Nf(63n, 0n); // position 0, not the commitment
      assert.notEqual(good, appendPositionVariant);
      assert.equal(good, o3Nf(63n, REF_L01_LEAF));
    });
    it("A-12 · a flat nine-child leaf (t = 11) is REFUSED, not valued", () => {
      const nineChildren = [
        L01.g0,
        L01.slots[0].tau,
        L01.slots[0].delta,
        L01.slots[1].tau,
        L01.slots[1].delta,
        L01.own,
        L01.dom,
        L01.r,
        L01.nk,
      ];
      assert.equal(nineChildren.length, 9);
      assert.equal(nineChildren.length + 2, 11);
      // The CP1 PRODUCTION width whitelist is the subject of this refusal.
      assert.throws(() => prodHFold(CS02_LEAF_COMMIT, nineChildren), /width/i);
      // The reference refusal is kept beside it as a separate oracle check.
      assert.throws(() => refHFold(CS02_LEAF_COMMIT, nineChildren), /width/i);
    });
    it("A-13 · g0 omitted from the inner node (4 children, t = 6) is detected", () => {
      const good = prodComputeLeafCommitment(L01).gscriptCommitment;
      const bad = refHFold(CS01_GSCRIPT_FOLD, [
        L01.slots[0].tau,
        L01.slots[0].delta,
        L01.slots[1].tau,
        L01.slots[1].delta,
      ]);
      assert.notEqual(good, bad);
    });
    it("A-14 · the outer node plus a tenth leaf atom (SIX children, t = 8) is REFUSED", () => {
      const g = prodComputeLeafCommitment(L01).gscriptCommitment;
      const sixChildren = [g, L01.own, L01.dom, L01.r, L01.nk, 999n];
      assert.equal(sixChildren.length, 6);
      assert.equal(sixChildren.length + 2, 8);
      // The CP1 PRODUCTION width whitelist is the subject of this refusal.
      assert.throws(() => prodHFold(CS02_LEAF_COMMIT, sixChildren), /width/i);
      // The reference refusal is kept beside it as a separate oracle check.
      assert.throws(() => refHFold(CS02_LEAF_COMMIT, sixChildren), /width/i);
    });
    it("A-15 · own = 0n must be OWN_IDENTITY_LOCUS and nothing else", () => {
      assert.equal(prodOwnAtomValidity(0n).outcome, OWN_IDENTITY_LOCUS);
      assert.notEqual(prodOwnAtomValidity(0n).outcome, OWN_ADMITTED);
      assert.notEqual(prodOwnAtomValidity(0n).outcome, OWN_NON_CANONICAL);
    });
    it("A-16 · own = p must be OWN_NON_CANONICAL, never the identity locus", () => {
      assert.equal(prodOwnAtomValidity(P_LITERAL).outcome, OWN_NON_CANONICAL);
      assert.notEqual(
        prodOwnAtomValidity(P_LITERAL).outcome,
        OWN_IDENTITY_LOCUS
      );
    });
    it("A-17 · own = p + 1 refuses AND does not behave as own = 1 (paired)", () => {
      assert.equal(
        prodOwnAtomValidity(P_LITERAL + 1n).outcome,
        OWN_NON_CANONICAL
      );
      assert.notEqual(
        prodOwnAtomValidity(P_LITERAL + 1n).outcome,
        prodOwnAtomValidity(1n).outcome
      );
      assert.equal(
        prodOwnAtomValidity(2n * P_LITERAL + 1n).outcome,
        OWN_NON_CANONICAL
      );
    });
    it("A-18 · dom = 2n is ADMITTED — PART 2 must not be fused into PART 1", () => {
      assert.equal(prodDomEncodingGate(2n).outcome, DOM_ADMITTED);
    });
    it("A-19 · dom = 0n is ADMITTED — the zero exclusion is PART 2's, not PART 1's", () => {
      assert.equal(prodDomEncodingGate(0n).outcome, DOM_ADMITTED);
    });
    it("A-20 · dom = p + 1 refuses AND does not behave as dom = 1 (paired)", () => {
      assert.equal(
        prodDomEncodingGate(P_LITERAL + 1n).outcome,
        DOM_NON_CANONICAL
      );
      assert.notEqual(
        prodDomEncodingGate(P_LITERAL + 1n).outcome,
        prodDomEncodingGate(1n).outcome
      );
    });
  });

  // ── refusal independence and never-reduce ──────────────────────────────────
  describe("refusal independence and NEVER REDUCE", () => {
    it("the two own refusals are disjoint over the O rows", () => {
      const canonicalZero = prodOwnAtomValidity(0n).outcome;
      const nonCanonical = prodOwnAtomValidity(P_LITERAL).outcome;
      assert.equal(canonicalZero, OWN_IDENTITY_LOCUS);
      assert.equal(nonCanonical, OWN_NON_CANONICAL);
      assert.notEqual(canonicalZero, nonCanonical);
    });
    it("p, p + 1 and 2p + 1 each refuse at BOTH gates", () => {
      for (const v of [P_LITERAL, P_LITERAL + 1n, 2n * P_LITERAL + 1n]) {
        assert.equal(prodOwnAtomValidity(v).outcome, OWN_NON_CANONICAL);
        assert.equal(prodDomEncodingGate(v).outcome, DOM_NON_CANONICAL);
      }
    });
    it("both gates are TOTAL over negatives and never throw", () => {
      for (const v of [-1n, -P_LITERAL, -(2n * P_LITERAL + 7n)]) {
        assert.equal(prodOwnAtomValidity(v).outcome, OWN_NON_CANONICAL);
        assert.equal(prodDomEncodingGate(v).outcome, DOM_NON_CANONICAL);
      }
    });
    it("no D_V1 membership is performed: 2n admitted, 0n admitted, 1n admitted", () => {
      assert.equal(prodDomEncodingGate(0n).outcome, DOM_ADMITTED);
      assert.equal(prodDomEncodingGate(1n).outcome, DOM_ADMITTED);
      assert.equal(prodDomEncodingGate(2n).outcome, DOM_ADMITTED);
      assert.equal(prodDomEncodingGate(999n).outcome, DOM_ADMITTED);
    });
    it("the calculators do NOT gate: own = 0n folds ordinarily (L-08)", () => {
      const got = prodComputeLeafCommitment(L_ROWS[7].p);
      assert.equal(
        got.leafCommitment,
        refComputeLeafCommitment(L_ROWS[7].p).leafCommitment
      );
    });
    it("out-of-domain calculator input throws from the CP1 kernel, minting no refusal", () => {
      assert.throws(
        () =>
          prodComputeLeafCommitment({
            ...L_ROWS[0].p,
            own: P_LITERAL,
          }),
        (e: Error) => /never reduced|canonical/i.test(e.message)
      );
    });
  });

  // ── purity and mutation, observed by a recording proxy ─────────────────────
  describe("purity and the mutation boundary", () => {
    it("the supplied preimage and its slots receive ZERO writes", () => {
      const writes: string[] = [];
      const guarded = recordingPreimage(L_ROWS[0].p, writes);
      prodComputeLeafCommitment(guarded);
      assert.deepEqual(writes, []);
    });
    it("results are freshly constructed and equal across calls", () => {
      const a = prodComputeLeafCommitment(L_ROWS[0].p);
      const b = prodComputeLeafCommitment(L_ROWS[0].p);
      assert.notEqual(a, b, "distinct objects");
      assert.deepEqual(a, b, "equal values");
    });
    it("gate verdicts are freshly constructed inert records", () => {
      const a = prodOwnAtomValidity(1n);
      const b = prodOwnAtomValidity(1n);
      assert.notEqual(a, b);
      assert.deepEqual(a, b);
      assert.deepEqual(Object.keys(a), ["outcome"]);
    });
    it("determinism holds regardless of call order", () => {
      const first = prodDeriveNullifierIdentity({ nk: 7n, leafCommitment: 8n });
      prodComputeLeafCommitment(L_ROWS[2].p);
      prodOwnAtomValidity(0n);
      const again = prodDeriveNullifierIdentity({ nk: 7n, leafCommitment: 8n });
      assert.equal(first, again);
    });
  });

  // ── no self-oracle ─────────────────────────────────────────────────────────
  describe("oracle discipline (CR-1, CR-5)", () => {
    it("this suite's own imports contain no engine oracle (CR-1)", () => {
      const suiteSrc = fs.readFileSync(SUITE_PATH, "utf8");
      const specs = analyze(suiteSrc, "suite.ts").specifiers;
      for (const forbidden of ["circomlibjs", "../lib/zk_indexer/poseidon"]) {
        assert.ok(
          !specs.includes(forbidden),
          `the suite must not import ${forbidden} as an oracle; specifiers: ${specs.join(
            ","
          )}`
        );
      }
      assert.ok(
        specs.includes("../lib/psr1/leaf"),
        "the suite must import the production subject"
      );
    });
    it("N-02's C came from the REFERENCE calculator, not production's", () => {
      assert.equal(
        REF_L01_LEAF,
        refComputeLeafCommitment(L_ROWS[0].p).leafCommitment
      );
    });
  });

  // ── the thirteen counted structural gates ──────────────────────────────────
  describe("structural gates — 13 counted, G-2 retired", () => {
    it("the counted gate id set is exactly the thirteen of §15.2", () => {
      assert.deepEqual(TOP_LEVEL_GATE_ID_SET, [
        "G-1",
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
        "G-14",
      ]);
      assert.ok(!TOP_LEVEL_GATE_ID_SET.includes("G-2"), "G-2 is retired");
    });

    for (const [id, gate] of COUNTED_GATES) {
      it(`${id} · green on lib/psr1/leaf.ts`, () => {
        const r = gate(LEAF_SOURCE);
        assert.ok(r.ok, `${id} failed: ${r.why}`);
        accountForGate(id);
      });
    }

    it("G-3a · sub-obligation green (inner child origins A0..A4)", () => {
      const r = gateG3a(LEAF_SOURCE);
      assert.ok(r.ok, `G-3a failed: ${r.why}`);
    });
    it("G-3b · sub-obligation green (outer origins: N_GSCRIPT, A5..A8)", () => {
      const r = gateG3b(LEAF_SOURCE);
      assert.ok(r.ok, `G-3b failed: ${r.why}`);
    });

    it("accountForGate recorded each of the 13 exactly once, and no sub-obligation", () => {
      assert.equal(accountedGates.length, 13);
      assert.deepEqual(
        [...accountedGates].sort(),
        [...TOP_LEVEL_GATE_ID_SET].sort()
      );
      assert.ok(!accountedGates.includes("G-3a"));
      assert.ok(!accountedGates.includes("G-3b"));
    });

    it("the resolver reports the real module's construction census", () => {
      const rep = resolveModule(analyze(LEAF_SOURCE));
      assert.equal(
        rep.constructions.length,
        3,
        "three semantic node constructions"
      );
      assert.equal(rep.unreachableFoldCallCount, 0);
    });
  });

  // ── two-way liveness ───────────────────────────────────────────────────────
  describe("two-way liveness controls", () => {
    for (const [label, src] of COMPLIANT_CONTROLS) {
      it(`COMPLIANT · ${label} · trips NO gate`, () => {
        for (const [id, gate] of COUNTED_GATES) {
          const r = gate(src);
          assert.ok(
            r.ok,
            `${id} wrongly tripped on a compliant form: ${r.why}`
          );
        }
      });
    }

    for (const [gateId, label, src, whyIncludes] of PROHIBITED_CONTROLS) {
      it(`PROHIBITED · ${gateId} · ${label} · IS detected`, () => {
        const entry = COUNTED_GATES.find(([id]) => id === gateId);
        assert.ok(entry, `unknown gate ${gateId}`);
        const r = entry![1](src);
        assert.ok(!r.ok, `${gateId} failed to detect: ${label}`);
        // NO ACCIDENTAL GATE SATISFACTION: a control that trips its gate for an
        // unrelated reason proves nothing about the obligation it is named for.
        if (whyIncludes !== undefined) {
          assert.ok(
            r.why.includes(whyIncludes),
            `${gateId} tripped for the WRONG reason on "${label}": expected the ` +
              `reported reason to include "${whyIncludes}", got "${r.why}"`
          );
        }
      });
    }

    it("every counted gate has at least one prohibited control", () => {
      const covered = new Set(PROHIBITED_CONTROLS.map(([g]) => g));
      for (const [id] of COUNTED_GATES) {
        assert.ok(covered.has(id), `gate ${id} has no prohibited control`);
      }
    });
    it("RC-03 · the shadowed wrong tag fails BOTH G-3 and G-4", () => {
      // The lexical repair is what makes this visible at all: keyed by identifier
      // TEXT, the outer (correct) `tag` answered for the inner (wrong) one and every
      // gate stayed green.
      const g3 = gateG3(PROHIBITED_SHADOWED_TAG);
      const g4 = gateG4(PROHIBITED_SHADOWED_TAG);
      assert.ok(!g3.ok, "G-3 must fail on a shadowed wrong role tag");
      assert.ok(!g4.ok, "G-4 must fail on a shadowed wrong role tag");
      assert.ok(g3.why.includes("role tags"), `G-3 reason: ${g3.why}`);
      assert.ok(g4.why.includes("tag origins"), `G-4 reason: ${g4.why}`);
    });
    it("RC-01 · the anonymous default declaration is closed by G-1 ALONE", () => {
      // NO ACCIDENTAL GATE SATISFACTION. Before the census repair this witness passed
      // all thirteen gates, so no other gate can be credited with closing it: G-1 must
      // be the one that trips, and the remaining twelve must still pass.
      for (const [label, src] of [
        ["export default function () {}", PROHIBITED_ANON_DEFAULT_FUNCTION],
        ["export default class {}", PROHIBITED_ANON_DEFAULT_CLASS],
        ["export default function f() {}", PROHIBITED_NAMED_DEFAULT_FUNCTION],
      ] as const) {
        const g1 = gateG1(src);
        assert.ok(!g1.ok, `G-1 must reject \`${label}\``);
        assert.ok(
          g1.why.includes("unsupported export form"),
          `G-1 must reject \`${label}\` as an unsupported export FORM, got: ${g1.why}`
        );
        for (const [id, gate] of COUNTED_GATES) {
          if (id === "G-1") continue;
          assert.ok(
            gate(src).ok,
            `${id} must NOT be what closes \`${label}\` — G-1 owns the export surface`
          );
        }
      }
      // The subject itself keeps its exact ten-name surface.
      assert.ok(gateG1(LEAF_SOURCE).ok, "production must still pass G-1");
    });
    it("G-3's two sub-obligations each have a prohibited control", () => {
      const labels = PROHIBITED_CONTROLS.map(([, l]) => l).join(" | ");
      assert.ok(labels.includes("G-3a:"), "G-3a control present");
      assert.ok(labels.includes("G-3b:"), "G-3b control present");
    });
  });

  // ── package.json append stability ──────────────────────────────────────────
  describe("package.json append stability", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, "..", "package.json"), "utf8")
    ) as { scripts: Record<string, string> };
    const files = (pkg.scripts["test:zk-indexer"].match(/tests\/\S+\.ts/g) ??
      []) as string[];

    it("tests/psr1_production_leaf.ts occurs EXACTLY ONCE", () => {
      assert.equal(
        files.filter((f) => f === "tests/psr1_production_leaf.ts").length,
        1
      );
    });
    it("its zero-based index is EXACTLY 64", () => {
      assert.equal(files.indexOf("tests/psr1_production_leaf.ts"), 64);
    });
    it("the entry at zero-based index 63 is tests/psr1_production_validity.ts", () => {
      assert.equal(files[63], "tests/psr1_production_validity.ts");
    });
    it("the list length is AT LEAST 65 (a lower bound, so CP5/CP6 may append)", () => {
      assert.ok(files.length >= 65, `length ${files.length}`);
    });
    it("the COMPLETE pre-CP4 sequence is preserved in value AND order", () => {
      const r = checkPreCp4Order(files);
      assert.ok(r.ok, r.why);
    });
    it("the order assertion DETECTS a reorder among the EARLY entries", () => {
      // The old assertion compared only a three-token tail, so a swap anywhere in
      // indices 0..60 left it green (CP4-RC-17).
      const swappedEarly = [...files];
      const tmp = swappedEarly[2];
      swappedEarly[2] = swappedEarly[7];
      swappedEarly[7] = tmp;
      const r = checkPreCp4Order(swappedEarly);
      assert.ok(!r.ok, "an early reorder must be detected");
      assert.ok(
        r.why.includes("index 2"),
        `expected the reported reason to name index 2, got "${r.why}"`
      );
    });
    it("the order assertion DETECTS a removal among the EARLY entries", () => {
      const removedEarly = files.filter((_, i) => i !== 5);
      const r = checkPreCp4Order(removedEarly);
      assert.ok(!r.ok, "an early removal must be detected");
    });
    it("the order assertion stays APPEND-STABLE for CP5 / CP6", () => {
      const withLaterAppends = [
        ...files,
        "tests/psr1_production_future_cp5.ts",
        "tests/psr1_production_future_cp6.ts",
      ];
      const r = checkPreCp4Order(withLaterAppends);
      assert.ok(r.ok, r.why);
    });
    it("the order assertion does NOT require CP4 to be the final entry", () => {
      const cp4NotLast = [
        ...files.slice(0, 65),
        "tests/psr1_production_future_cp5.ts",
      ];
      assert.notEqual(cp4NotLast[cp4NotLast.length - 1], PRE_CP4_TOKENS[0]);
      const r = checkPreCp4Order(cp4NotLast);
      assert.ok(r.ok, r.why);
    });
  });
});
