// PSR-1 Lite V1 — Batch 6 (B06) PSR commitment tree, semantic suite.
//
// THE INDEPENDENCE ARCHITECTURE
//
//   P0  parameterized IncrementalMerkleTree, depth 18 + the PSR empty table
//         -> the PSR root by FULL RECOMPUTATION through the legacy poseidonHash door
//   P1  tests/reference/psr1_v1/tree.ts  -> reference frontier over the B01 engine,
//         whose ARK and MDS are REGENERATED from the pinned Grain generator
//   P2  lib/psr1/tree.ts                 -> production frontier over circomlibjs,
//         reached only through lib/psr1/hfold
//
// EVERY RUN RECOMPUTES EVERYTHING. No producer reads an expected value from another
// producer, from the committed corpus, or from any stored table. P0 is independent in
// ALGORITHM (full recomputation versus frontier), in HASH DOOR (poseidonHash directly
// versus hFold) and in authorship; it is NOT independent of P2 in the underlying
// permutation, which is why it is never the sole check on any family — P1's engine has
// independently regenerated parameters, and the Rust producer P3 is compared across the
// process boundary in tests/psr1_tree_rust_parity.ts.
//
// THE COMMITTED CORPUS IS NOT READ IN THIS FILE AT ALL.
//   Contract ordering is live computation, then structural cross-producer agreement,
//   then — only then — comparison against the committed artifact. P3 lives in another
//   process and is reached only by the tri-producer suite, so a comparison made here
//   could run before the agreement that licenses it. The artifact is therefore read,
//   compared and proven non-oracular in tests/psr1_tree_rust_parity.ts, after P1, P2
//   and P3 have agreed. What stays here is the SOURCE half of that obligation: that
//   no producer can reach the artifact, and that the closed B01 emitter was neither
//   reused nor extended to produce it.
//
// SCOPE. Tree membership is a DATA property here. This suite asserts no on-chain
// authorization, no spend eligibility, no root acceptance, no BIND, no nullifier
// ordering, no slot pad and no handler behaviour. It discharges no global hypothesis.

import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";
import * as ts from "typescript";

import { initPsr1HFold } from "../lib/psr1/hfold";
import {
  PSR1_V1_EMPTY_TABLE_LENGTH,
  computePsr1V1EmptyTable,
  psr1V1EmptyRoot,
} from "../lib/psr1/empty_table";
import {
  Psr1V1CommitmentTree,
  Psr1V1TreeRefusal,
  __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix,
  hNode,
  psr1V1AppendIndexAdmissible,
  reconstructRoot,
  verifyMembership,
} from "../lib/psr1/tree";
import {
  PSR1_V1_TREE_CAPACITY,
  PSR1_V1_TREE_DEPTH,
  PSR1_V1_BN254_FR_MODULUS,
  TAG_PSR1_V1_LEAF_COMMIT,
} from "../lib/psr1/constants";

import {
  REFERENCE_EMPTY_CHAIN_LENGTH,
  REFERENCE_TREE_CAPACITY,
  REFERENCE_TREE_DEPTH,
  ReferenceCommitmentTree,
  ReferenceTreeRefusal,
  referenceAdmitsAppendAt,
  referenceEmptyChain,
  referenceNodeHash,
  referenceReconstructRoot,
  referenceVerifyMembership,
  testOnlyFrontierFromRepeatedLeafPrefix,
} from "./reference/psr1_v1/tree";

import { IncrementalMerkleTree } from "../lib/zk_indexer/incremental_tree";
import {
  frBigIntToHex32,
  hexToFrBigInt,
  initPoseidon,
} from "../lib/zk_indexer/poseidon";
import {
  EMPTY_SUBTREES,
  TAG_NODE,
  TREE_DEPTH,
} from "../lib/zk_indexer/constants";

// The production hash module, reached as a module object so the ONE kernel door can
// be counted. lib/psr1/tree.ts calls it as a property of this same cached module, so
// wrapping the property observes the producer's real evaluations and nothing else.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const productionHFoldModule = require("../lib/psr1/hfold");
// eslint-disable-next-line @typescript-eslint/no-var-requires
const referenceHFoldModule = require("./reference/psr1_v1/hfold");

const REPO_ROOT = path.join(__dirname, "..");

// The committed corpus path and the pinned authority stack are deliberately ABSENT
// from this file: the artifact is read and compared only by the tri-producer suite,
// after live P1/P2/P3 agreement, so this suite carries no way to reach it.

// ---------------------------------------------------------------------------
// Shared helpers. None of these is a producer: they derive EXPECTATIONS, and every
// hash they perform goes through P1's kernel, which the contract names as an
// expectation source. No expectation is ever taken from lib/psr1.
// ---------------------------------------------------------------------------

const hex = (x: bigint): string => frBigIntToHex32(x);

const levelStrings = (levels: readonly (bigint | undefined)[]): string[] =>
  levels.map((v) => (v === undefined ? "-" : hex(v)));

/** The frontier occupancy the invariant requires at leaf count `n`. */
function requiredOccupancy(n: number): boolean[] {
  const out: boolean[] = [];
  for (let h = 0; h < PSR1_V1_EMPTY_TABLE_LENGTH; h++) {
    out.push(((n >> h) & 1) === 1);
  }
  return out;
}

function trailingOnes(n: number): number {
  let c = 0;
  while (((n >> c) & 1) === 1) {
    c += 1;
  }
  return c;
}

function popcount(n: number): number {
  let c = 0;
  for (let i = 0; i < 32; i++) {
    if (((n >> i) & 1) === 1) c += 1;
  }
  return c;
}

/**
 * The root of the COMPLETE level-`level` subtree covering leaves
 * `[start, start + 2^level)`, computed by full recomputation over P1's node hash.
 *
 * The range must be fully populated — this is the `sub(h, j)` of the frontier
 * invariant, which is only defined over complete subtrees. Complete subtrees never
 * change once formed, so the memo stays valid as the leaf array grows.
 */
function completeSubtreeRoot(
  leaves: readonly bigint[],
  start: number,
  level: number,
  memo: Map<string, bigint>
): bigint {
  const size = 1 << level;
  expect(
    start + size,
    "sub(h, j) is only defined over a COMPLETE subtree"
  ).to.be.at.most(leaves.length);
  if (level === 0) return leaves[start];
  const key = `${level}:${start}`;
  const hit = memo.get(key);
  if (hit !== undefined) return hit;
  const half = size >> 1;
  const left = completeSubtreeRoot(leaves, start, level - 1, memo);
  const right = completeSubtreeRoot(leaves, start + half, level - 1, memo);
  const value = referenceNodeHash(left, right);
  memo.set(key, value);
  return value;
}

/**
 * Assert the whole 19-level frontier of both TypeScript producers against the
 * invariant, level by level, INCLUDING which levels are undefined.
 */
function assertFrontierInvariant(
  production: Psr1V1CommitmentTree,
  reference: ReferenceCommitmentTree,
  leaves: readonly bigint[],
  memo: Map<string, bigint>,
  label: string
): void {
  const n = leaves.length;
  expect(production.leafCount, `${label}: P2 leaf count`).to.equal(n);
  expect(reference.leafCount, `${label}: P1 leaf count`).to.equal(n);

  const occupancy = requiredOccupancy(n);
  const p2Levels = production.frontierLevels();
  const p1Levels = reference.frontierSnapshot();
  expect(p2Levels.length, `${label}: P2 level count`).to.equal(19);
  expect(p1Levels.length, `${label}: P1 level count`).to.equal(19);

  for (let h = 0; h < PSR1_V1_EMPTY_TABLE_LENGTH; h++) {
    const shouldBeDefined = occupancy[h];
    expect(
      p2Levels[h] !== undefined,
      `${label}: P2 level ${h} definedness`
    ).to.equal(shouldBeDefined);
    expect(
      p1Levels[h] !== null,
      `${label}: P1 level ${h} definedness`
    ).to.equal(shouldBeDefined);
    if (!shouldBeDefined) continue;

    // The LAST COMPLETE level-h subtree carries index (n >> h) - 1.
    const subtreeIndex = (n >> h) - 1;
    const expected = completeSubtreeRoot(
      leaves,
      subtreeIndex * (1 << h),
      h,
      memo
    );
    expect(p2Levels[h], `${label}: P2 level ${h} value`).to.equal(expected);
    expect(p1Levels[h], `${label}: P1 level ${h} value`).to.equal(expected);
  }
}

/**
 * Strip line and block comments, preserving string-literal content and line count.
 *
 * The frozen gates this suite restates — the NEM gate's premises and the reference
 * isolation guard — both mask comments before they look for an import or a path
 * literal, so a restatement that did not would be STRICTER than the premise it
 * claims to be checking and would fail on ordinary prose.
 */
function stripComments(source: string): string {
  let out = "";
  let i = 0;
  let mode = "code";
  while (i < source.length) {
    const c = source[i];
    const next = i + 1 < source.length ? source[i + 1] : "";
    if (mode === "code") {
      if (c === "/" && next === "/") {
        mode = "line";
        i += 2;
        continue;
      }
      if (c === "/" && next === "*") {
        mode = "block";
        i += 2;
        continue;
      }
      if (c === "'") mode = "single";
      else if (c === '"') mode = "double";
      else if (c === "`") mode = "template";
      out += c;
      i += 1;
      continue;
    }
    if (mode === "line") {
      if (c === "\n") {
        mode = "code";
        out += c;
      }
      i += 1;
      continue;
    }
    if (mode === "block") {
      if (c === "*" && next === "/") {
        mode = "code";
        i += 2;
        continue;
      }
      if (c === "\n") out += c;
      i += 1;
      continue;
    }
    if (c === "\\") {
      out += c;
      if (i + 1 < source.length) out += source[i + 1];
      i += 2;
      continue;
    }
    if (
      (mode === "single" && c === "'") ||
      (mode === "double" && c === '"') ||
      (mode === "template" && c === "`")
    ) {
      mode = "code";
    }
    out += c;
    i += 1;
  }
  return out;
}

/** A source's module references, as the TypeScript AST reads them. */
interface ModuleScan {
  /** False when the source has a syntax error; the guards then fail closed. */
  readonly parses: boolean;
  /** Every literal specifier, as its DECODED text, in source order. */
  readonly specifiers: readonly string[];
  /** Whether some specifier is not a literal, or the loader is used indirectly. */
  readonly nonStatic: boolean;
}

/**
 * Whether `id` only NAMES something (a member, a key, a label, a declared binding or
 * a type) rather than reading the value its text spells. `metadata.require`,
 * `{ require: false }` and `interface M { require: boolean }` name a property; none
 * of them is the loader. Any slot not listed here reads a value, so an unlisted slot
 * fails closed.
 */
function namesOnly(id: ts.Identifier): boolean {
  const p = id.parent;
  return (
    // A member or key of an access, an object literal, a class, an interface or
    // type literal, or an enum; or a declared binding, import or type.
    ((ts.isPropertyAccessExpression(p) ||
      ts.isPropertyAssignment(p) ||
      ts.isPropertyDeclaration(p) ||
      ts.isPropertySignature(p) ||
      ts.isMethodDeclaration(p) ||
      ts.isMethodSignature(p) ||
      ts.isGetAccessorDeclaration(p) ||
      ts.isSetAccessorDeclaration(p) ||
      ts.isEnumMember(p) ||
      ts.isVariableDeclaration(p) ||
      ts.isParameter(p) ||
      ts.isBindingElement(p) ||
      ts.isFunctionDeclaration(p) ||
      ts.isFunctionExpression(p) ||
      ts.isClassDeclaration(p) ||
      ts.isClassExpression(p) ||
      ts.isImportClause(p) ||
      ts.isNamespaceImport(p) ||
      ts.isImportSpecifier(p) ||
      ts.isImportEqualsDeclaration(p) ||
      ts.isInterfaceDeclaration(p) ||
      ts.isTypeAliasDeclaration(p) ||
      ts.isTypeParameterDeclaration(p)) &&
      p.name === id) ||
    ((ts.isBindingElement(p) || ts.isImportSpecifier(p)) &&
      p.propertyName === id) ||
    (ts.isQualifiedName(p) && p.right === id) ||
    (ts.isTypeReferenceNode(p) && p.typeName === id) ||
    (ts.isTypeQueryNode(p) && p.exprName === id) ||
    ((ts.isLabeledStatement(p) || ts.isBreakOrContinueStatement(p)) &&
      p.label === id)
  );
}

/** A member access, by dot or by bracket. */
type MemberAccess = ts.PropertyAccessExpression | ts.ElementAccessExpression;

function isMemberAccess(node: ts.Node): node is MemberAccess {
  return (
    ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)
  );
}

/**
 * The member an access names when it is spelled statically (`m.x`, `m["x"]`,
 * ``m[`x`]``, `m[0]`), or null when its key is computed. No key is evaluated.
 */
function memberName(access: MemberAccess): string | null {
  if (ts.isPropertyAccessExpression(access)) return access.name.text;
  let key = access.argumentExpression;
  while (ts.isParenthesizedExpression(key)) key = key.expression;
  return ts.isStringLiteral(key) ||
    ts.isNoSubstitutionTemplateLiteral(key) ||
    ts.isNumericLiteral(key)
    ? key.text
    : null;
}

/**
 * The outermost expression carrying `node`'s value unchanged, through parentheses,
 * type assertions, `!`, `satisfies` and the last operand of a comma list. Its parent
 * is the slot that value fills.
 */
function valueOf(node: ts.Node): ts.Node {
  let value = node;
  for (;;) {
    const p = value.parent;
    if (
      ts.isParenthesizedExpression(p) ||
      ts.isAsExpression(p) ||
      ts.isTypeAssertionExpression(p) ||
      ts.isNonNullExpression(p) ||
      ts.isSatisfiesExpression(p) ||
      (ts.isBinaryExpression(p) &&
        p.operatorToken.kind === ts.SyntaxKind.CommaToken &&
        p.right === value)
    )
      value = p;
    else return value;
  }
}

/** The data fields of a CommonJS module object; every other member reaches its loader. */
const MODULE_DATA = new Set([
  "exports",
  "filename",
  "id",
  "loaded",
  "path",
  "paths",
]);

/** Whether module object `node` is used only to read one of its data fields. */
function readsModuleData(node: ts.Node): boolean {
  const value = valueOf(node);
  const p = value.parent;
  return (
    isMemberAccess(p) &&
    p.expression === value &&
    MODULE_DATA.has(memberName(p) ?? "")
  );
}

/** The CommonJS wrapper's own bindings, which a local declaration can shadow. */
const COMMONJS_NAMES = new Set(["module", "process", "require"]);

/**
 * Whether an identifier in `file` names a LOCAL binding of `require`, `module` or
 * `process` rather than the CommonJS one. This is a lexical scope test, not type
 * analysis. Each local declaration of one of those names binds in one scope: a
 * parameter in its function, a `var` in its function's body, a function or class
 * expression's own name in that expression, a catch variable in its clause, and a
 * `let`, `const`, `using`, class or function declaration in its block, case block or
 * loop head. A top-level declaration (it shares or collides with the wrapper's own
 * binding), an ambient or bodiless one, an import, an enum and a namespace bind no
 * scope here, so a name beside them stays the CommonJS one and fails closed.
 */
function localBindings(file: ts.SourceFile): (id: ts.Identifier) => boolean {
  const scopes = new Map<string, Set<ts.Node>>();
  const bind = (name: ts.BindingName, scope: ts.Node | undefined): void => {
    if (scope === undefined) return;
    if (ts.isIdentifier(name)) {
      if (COMMONJS_NAMES.has(name.text))
        scopes.set(
          name.text,
          (scopes.get(name.text) ?? new Set<ts.Node>()).add(scope)
        );
    } else {
      for (const element of name.elements)
        if (!ts.isOmittedExpression(element)) bind(element.name, scope);
    }
  };
  // The block a declaration statement binds in; none at the top level.
  const blockOf = (statement: ts.Node): ts.Node | undefined => {
    const p = statement.parent;
    if (ts.isBlock(p) || ts.isModuleBlock(p)) return p;
    if (ts.isCaseClause(p) || ts.isDefaultClause(p)) return p.parent;
    return undefined;
  };
  // The function body a `var` binds in; none at the top level.
  const bodyOf = (node: ts.Node): ts.Node | undefined => {
    for (let p = node.parent; !ts.isSourceFile(p); p = p.parent) {
      if (
        ts.isFunctionDeclaration(p) ||
        ts.isFunctionExpression(p) ||
        ts.isArrowFunction(p) ||
        ts.isMethodDeclaration(p) ||
        ts.isConstructorDeclaration(p) ||
        ts.isGetAccessorDeclaration(p) ||
        ts.isSetAccessorDeclaration(p) ||
        ts.isClassStaticBlockDeclaration(p)
      )
        return p.body;
      if (ts.isModuleBlock(p)) return p;
    }
    return undefined;
  };
  const ambient = (node: ts.Declaration): boolean =>
    (ts.getCombinedModifierFlags(node) & ts.ModifierFlags.Ambient) !== 0;
  const visit = (node: ts.Node): void => {
    if (ts.isParameter(node)) bind(node.name, node.parent);
    else if (ts.isVariableDeclaration(node) && !ambient(node)) {
      const list = node.parent;
      if (ts.isCatchClause(list)) bind(node.name, list);
      else if ((list.flags & ts.NodeFlags.BlockScoped) === 0)
        bind(node.name, bodyOf(node));
      else
        bind(
          node.name,
          ts.isVariableStatement(list.parent)
            ? blockOf(list.parent)
            : list.parent
        );
    } else if (
      (ts.isFunctionDeclaration(node) && node.body !== undefined) ||
      (ts.isClassDeclaration(node) && !ambient(node))
    ) {
      if (node.name !== undefined) bind(node.name, blockOf(node));
    } else if (
      (ts.isFunctionExpression(node) || ts.isClassExpression(node)) &&
      node.name !== undefined
    )
      bind(node.name, node);
    ts.forEachChild(node, visit);
  };
  visit(file);
  return (id) => {
    const bound = scopes.get(id.text);
    if (bound === undefined) return false;
    for (let n: ts.Node = id.parent; n !== undefined; n = n.parent)
      if (bound.has(n)) return true;
    return false;
  };
}

/**
 * Whether `node` uses the CommonJS loader in a way the scan does not evaluate. Only
 * the two structural loader holders count, judged by AST ROLE and never by text, and
 * only where `local` says no local declaration shadows the name:
 * - the `require` binding, read other than by calling it directly or by
 *   `require.resolve` / `require["resolve"]` (`const load = require`,
 *   `(0, require)(...)`);
 * - a module object, `module` or `process.mainModule`, used for anything but a
 *   data field: `module.require(...)`, `module["require"](...)`, `module[key]`,
 *   `module.parent.require`, or the object itself aliased, passed or destructured.
 * A property merely NAMED `require`, or a computed member, on any other object
 * (`{ require: false }`, `metadata.require()`, `handler[key]()`) is neither.
 */
function loaderUse(
  node: ts.Node,
  local: (id: ts.Identifier) => boolean
): boolean {
  if (!ts.isIdentifier(node) || namesOnly(node) || local(node)) return false;
  if (node.text === "require")
    return (
      !(ts.isCallExpression(node.parent) && node.parent.expression === node) &&
      !(
        isMemberAccess(node.parent) &&
        node.parent.expression === node &&
        memberName(node.parent) === "resolve"
      )
    );
  if (node.text === "module") return !readsModuleData(node);
  if (node.text === "process") {
    const value = valueOf(node);
    const p = value.parent;
    return (
      isMemberAccess(p) &&
      p.expression === value &&
      memberName(p) === "mainModule" &&
      !readsModuleData(p)
    );
  }
  return false;
}

const moduleScans = new Map<string, ModuleScan>();

/**
 * Every module reference in `source`, read from the TypeScript AST and never from
 * its text: import and export declarations, `import x = require(...)`, `import(...)`
 * types, and `require(...)` and dynamic `import(...)` calls. A static specifier is
 * the literal's DECODED text, so an escaped spelling is classified as what it means,
 * and nothing inside a string, template, regular expression or comment is a
 * reference. A non-literal specifier, or any other use of a loader holder (see
 * `loaderUse`), is NOT evaluated: the scan is marked non-static and the guards reject
 * it. `require.resolve` only locates a path and loads nothing, so it is neither.
 */
function moduleScan(source: string): ModuleScan {
  const known = moduleScans.get(source);
  if (known !== undefined) return known;
  const specifiers: string[] = [];
  let nonStatic = false;
  const take = (specifier: ts.Node | undefined): void => {
    if (
      specifier !== undefined &&
      (ts.isStringLiteral(specifier) ||
        ts.isNoSubstitutionTemplateLiteral(specifier))
    )
      specifiers.push(specifier.text);
    else nonStatic = true;
  };
  const file = ts.createSourceFile(
    "module.ts",
    source,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS
  );
  const local = localBindings(file);
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) take(node.moduleSpecifier);
    else if (ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier !== undefined) take(node.moduleSpecifier);
    } else if (ts.isImportEqualsDeclaration(node)) {
      if (ts.isExternalModuleReference(node.moduleReference))
        take(node.moduleReference.expression);
    } else if (ts.isImportTypeNode(node)) {
      take(
        ts.isLiteralTypeNode(node.argument) ? node.argument.literal : undefined
      );
    } else if (ts.isCallExpression(node)) {
      // import(...), its import.defer(...) phase form, and require(...).
      const callee = node.expression;
      if (
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isMetaProperty(callee) &&
          callee.keywordToken === ts.SyntaxKind.ImportKeyword) ||
        (ts.isIdentifier(callee) && callee.text === "require" && !local(callee))
      )
        take(node.arguments[0]);
    } else if (loaderUse(node, local)) {
      nonStatic = true;
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  const { diagnostics } = ts.transpileModule(source, {
    reportDiagnostics: true,
    compilerOptions: { target: ts.ScriptTarget.ESNext },
  });
  const scan = {
    parses: (diagnostics ?? []).length === 0,
    specifiers,
    nonStatic,
  };
  moduleScans.set(source, scan);
  return scan;
}

// ---------------------------------------------------------------------------
// TEST-LOCAL observation of ACTUAL producer state.
//
// These reach each producer's PRIVATE retained state from the test and nowhere else.
// They add NO production API, no export and no setter: TypeScript `private` is a
// compile-time boundary, so the cast is the whole mechanism and it lives here.
//
// The reason they exist is that a summary a producer computes for itself must never
// stand in for the retained history. A refused append that pushed one extra entry,
// and a door that retained n + 1 entries, BOTH leave a correct-looking leaf count and
// a correct-looking selected witness; only the actual entries separate them.
// ---------------------------------------------------------------------------

interface ProductionInternals {
  readonly history: readonly bigint[];
  readonly levels: readonly bigint[];
  readonly occupied: readonly boolean[];
}

function productionInternals(tree: Psr1V1CommitmentTree): ProductionInternals {
  const inner = tree as unknown as {
    history: bigint[];
    levels: bigint[];
    occupied: boolean[];
  };
  expect(
    Array.isArray(inner.history),
    "P2 must retain an ACTUAL history array"
  ).to.equal(true);
  expect(inner.levels.length, "P2 raw level storage").to.equal(19);
  expect(inner.occupied.length, "P2 raw occupancy storage").to.equal(19);
  return {
    history: inner.history,
    levels: inner.levels,
    occupied: inner.occupied,
  };
}

interface ReferenceInternals {
  readonly leaves: readonly bigint[];
  readonly slots: readonly (bigint | null)[];
}

function referenceInternals(tree: ReferenceCommitmentTree): ReferenceInternals {
  const inner = tree as unknown as {
    leaves: bigint[];
    slots: (bigint | null)[];
  };
  expect(
    Array.isArray(inner.leaves),
    "P1 must retain an ACTUAL leaf row"
  ).to.equal(true);
  expect(inner.slots.length, "P1 raw slot storage").to.equal(19);
  return { leaves: inner.leaves, slots: inner.slots };
}

/** Lossless run-length encoding of an ACTUAL retained history. */
function historyRle(history: readonly bigint[]): string {
  const parts: string[] = [];
  let i = 0;
  while (i < history.length) {
    const value = history[i];
    let run = 1;
    while (i + run < history.length && history[i + run] === value) run += 1;
    parts.push(`${run}*${hex(value)}`);
    i += run;
  }
  return parts.join(",");
}

/**
 * The WHOLE state of P2, from its ACTUAL private storage.
 *
 * Every invariant-bearing field the contract names: all 19 raw level values, all 19
 * occupancy flags, the index, the derived root, the history LENGTH and every history
 * ENTRY. Raw storage is included so a refusal that touched an unoccupied slot is
 * visible even though that slot is semantically undefined.
 */
function productionWholeState(tree: Psr1V1CommitmentTree): string {
  const inner = productionInternals(tree);
  // The single-representation invariant is ASSERTED, never used as a substitute.
  expect(
    inner.history.length,
    "P2 history length must equal the append index"
  ).to.equal(tree.nextAppendIndex);
  return [
    `idx=${tree.nextAppendIndex}`,
    `occ=${inner.occupied.map((b) => (b ? "1" : "0")).join("")}`,
    `raw=${inner.levels.map(hex).join(",")}`,
    `root=${hex(tree.root())}`,
    `hlen=${inner.history.length}`,
    `hrle=${historyRle(inner.history)}`,
  ].join("|");
}

/** The same for P1, over its own retained row and slot array. */
function referenceWholeState(tree: ReferenceCommitmentTree): string {
  const inner = referenceInternals(tree);
  expect(
    inner.leaves.length,
    "P1 retained row length must equal the position count"
  ).to.equal(tree.nextPosition);
  return [
    `idx=${tree.nextPosition}`,
    `occ=${inner.slots.map((v) => (v === null ? "0" : "1")).join("")}`,
    `raw=${inner.slots.map((v) => (v === null ? "-" : hex(v))).join(",")}`,
    `root=${hex(tree.currentRoot())}`,
    `hlen=${inner.leaves.length}`,
    `hrle=${historyRle(inner.leaves)}`,
  ].join("|");
}

/** Count the H_NODE evaluations a producer performs, by wrapping its one kernel. */
function countHNode<T>(
  moduleObject: { hFold: (tag: bigint, kids: readonly bigint[]) => bigint },
  body: () => T
): { value: T; calls: number } {
  const original = moduleObject.hFold;
  let calls = 0;
  moduleObject.hFold = function (tag: bigint, kids: readonly bigint[]): bigint {
    // H_NODE is exactly the two-child call under the node role tag. The CS-02
    // five-child empty-leaf fold is a different width and is not counted.
    if (kids.length === 2 && tag === TAG_NODE) calls += 1;
    return original.call(this, tag, kids);
  };
  try {
    return { value: body(), calls };
  } finally {
    moduleObject.hFold = original;
  }
}

// Deliberately asymmetric leaves: pairwise distinct, non-sequential, spanning the
// small end and the near-modulus end, so no accidental value symmetry can hide a
// child-order defect and a wrong index genuinely changes a reconstruction.
const R_MINUS_1 = PSR1_V1_BN254_FR_MODULUS - 1n;
const ASYMMETRIC: readonly bigint[] = Object.freeze([
  1n,
  R_MINUS_1,
  7919n,
  R_MINUS_1 - 104729n,
  42n,
  1234567890123456789n,
  R_MINUS_1 - 3n,
  999983n,
  2n,
  R_MINUS_1 - 65537n,
  31337n,
  R_MINUS_1 - 1n,
]);

/** `n` asymmetric leaves, extended deterministically when more are needed. */
function asymmetricLeaves(n: number): bigint[] {
  const out: bigint[] = [];
  for (let i = 0; i < n; i++) {
    if (i < ASYMMETRIC.length) {
      out.push(ASYMMETRIC[i]);
    } else {
      out.push((BigInt(i) * 1000003n + 17n) % PSR1_V1_BN254_FR_MODULUS);
    }
  }
  return out;
}

// The boundary leaves. Pairwise distinct, so every carry at the boundary is
// asymmetric and a child-order defect cannot hide there either.
const PREFIX_LEAF = 0x5053523100000006n;
const BOUNDARY_LEAF_A = R_MINUS_1 - 11n;
const BOUNDARY_LEAF_B = 8675309n;
const BOUNDARY_LEAF_C = 0xdeadbeefn;

// The P0 oracle walk is the single most expensive thing in this suite — it
// recomputes the whole tree on every append by design — so ONE walk is performed and
// its roots are captured at every N any family needs.
const ORACLE_TARGETS: readonly number[] = Object.freeze([
  ...Array.from({ length: 65 }, (_, i) => i),
  65,
  127,
  128,
  129,
  255,
  256,
  257,
  511,
  512,
  513,
  1023,
  1024,
  1025,
  2047,
  2048,
  ...Array.from({ length: 12 }, (_, k) => 1 << k),
  ...Array.from({ length: 12 }, (_, k) => (1 << k) - 1),
]);

const oracleRoots = new Map<number, bigint>();
const walkLeaves = asymmetricLeaves(2048);

describe("PSR-1 Lite V1 — B06 PSR commitment tree", () => {
  let psrEmptyTableHex: string[];

  before(async function () {
    this.timeout(1000000);
    await initPsr1HFold();
    await initPoseidon();

    psrEmptyTableHex = computePsr1V1EmptyTable().map(hex);

    // ONE P0 walk. The oracle is constructed at the PSR depth over the PSR empty
    // table, so it is the same tree; it reaches it by full recomputation through the
    // legacy hash door, which is what makes it a second opinion.
    const oracle = new IncrementalMerkleTree({
      depth: PSR1_V1_TREE_DEPTH,
      emptySubtrees: psrEmptyTableHex,
    });
    const wanted = new Set(ORACLE_TARGETS);
    oracleRoots.set(0, hexToFrBigInt(oracle.getRoot()));
    const highest = Math.max(...ORACLE_TARGETS);
    for (let i = 0; i < highest; i++) {
      oracle.append(hex(walkLeaves[i]));
      const n = i + 1;
      if (wanted.has(n)) oracleRoots.set(n, hexToFrBigInt(oracle.getRoot()));
    }
  });

  // =========================================================================
  // T-01 .. T-05 — the empty chain
  // =========================================================================

  describe("T-01 — empty leaf identity", () => {
    it("EMPTY[0] is the CS-02 all-zero fold at t = 7, in both languages", () => {
      const zeros = [0n, 0n, 0n, 0n, 0n];
      const p2 = computePsr1V1EmptyTable()[0];
      const p1 = referenceEmptyChain()[0];

      // Recomputed here through each producer's own kernel, from the role numeral
      // and five zero children — never read back from either table.
      const p2Direct = productionHFoldModule.hFold(
        TAG_PSR1_V1_LEAF_COMMIT,
        zeros
      );
      const p1Direct = referenceHFoldModule.hFold(
        TAG_PSR1_V1_LEAF_COMMIT,
        zeros
      );

      expect(p2).to.equal(p2Direct);
      expect(p1).to.equal(p1Direct);
      expect(p1).to.equal(p2);
    });

    it("it is NOT the note-family empty leaf and NOT a wrong width", () => {
      const table = computePsr1V1EmptyTable();
      // TAG_LEAF = 2 with two zero children is the legacy construction. A PSR table
      // built from it would be a different object entirely.
      const legacyShaped = productionHFoldModule.hFold(2n, [0n, 0n]);
      expect(table[0]).to.not.equal(legacyShaped);
      // A wrong width — the same role tag folded over the wrong child count.
      const wrongWidth = productionHFoldModule.hFold(TAG_PSR1_V1_LEAF_COMMIT, [
        0n,
        0n,
      ]);
      expect(table[0]).to.not.equal(wrongWidth);
      expect(table[0]).to.not.equal(0n);
    });
  });

  describe("T-02 — the empty chain recurrence, STRUCTURAL", () => {
    it("all 19 entries satisfy EMPTY[h+1] = H_NODE(EMPTY[h], EMPTY[h]), entry by entry", () => {
      const p2 = computePsr1V1EmptyTable();
      const p1 = referenceEmptyChain();
      expect(p2.length).to.equal(19);
      expect(p1.length).to.equal(19);

      for (let h = 0; h < 18; h++) {
        expect(p2[h + 1], `P2 entry ${h + 1}`).to.equal(hNode(p2[h], p2[h]));
        expect(p1[h + 1], `P1 entry ${h + 1}`).to.equal(
          referenceNodeHash(p1[h], p1[h])
        );
      }
      // Entry by entry, never by comparing only entry 18.
      for (let h = 0; h < 19; h++) {
        expect(p1[h], `cross-producer entry ${h}`).to.equal(p2[h]);
      }
    });

    it("the levels are 0 .. 18 inclusive and the table length is d + 1", () => {
      expect(PSR1_V1_EMPTY_TABLE_LENGTH).to.equal(19);
      expect(REFERENCE_EMPTY_CHAIN_LENGTH).to.equal(19);
      expect(PSR1_V1_EMPTY_TABLE_LENGTH).to.equal(PSR1_V1_TREE_DEPTH + 1);
      expect(psr1V1EmptyRoot()).to.equal(computePsr1V1EmptyTable()[18]);
    });
  });

  describe("T-03 — any table is a DERIVED CACHE of the recurrence", () => {
    it("the module's table equals the table recomputed here from the recurrence", () => {
      const fromModule = computePsr1V1EmptyTable();
      const seed = referenceHFoldModule.hFold(TAG_PSR1_V1_LEAF_COMMIT, [
        0n,
        0n,
        0n,
        0n,
        0n,
      ]);
      const rebuilt: bigint[] = [seed];
      while (rebuilt.length < 19) {
        const below = rebuilt[rebuilt.length - 1];
        rebuilt.push(referenceNodeHash(below, below));
      }
      expect(fromModule.map(hex)).to.deep.equal(rebuilt.map(hex));
    });

    it("a hand-edited entry FAILS the recurrence — the check is not vacuous", () => {
      const tampered = computePsr1V1EmptyTable().slice();
      tampered[9] = tampered[9] ^ 1n;
      let violations = 0;
      for (let h = 0; h < 18; h++) {
        if (tampered[h + 1] !== hNode(tampered[h], tampered[h]))
          violations += 1;
      }
      expect(
        violations,
        "editing one entry breaks two adjacent links"
      ).to.equal(2);
    });

    it("no literal digest is committed to either production module", () => {
      const sources = [
        fs.readFileSync(
          path.join(REPO_ROOT, "lib/psr1/empty_table.ts"),
          "utf8"
        ),
        fs.readFileSync(path.join(REPO_ROOT, "lib/psr1/tree.ts"), "utf8"),
      ];
      const table = computePsr1V1EmptyTable();
      for (const src of sources) {
        for (const entry of table) {
          expect(
            src,
            "a literal empty-chain digest is forbidden"
          ).to.not.include(hex(entry));
          expect(src).to.not.include(entry.toString(10));
        }
      }
    });
  });

  describe("T-05 — the PSR chain is NOT the legacy note chain", () => {
    it("level 0 differs, the lengths differ, and the roots differ", () => {
      const psr = computePsr1V1EmptyTable();
      expect(hex(psr[0])).to.not.equal(EMPTY_SUBTREES[0]);
      expect(psr.length).to.equal(19);
      expect(EMPTY_SUBTREES.length).to.equal(21);
      expect(hex(psr[18])).to.not.equal(EMPTY_SUBTREES[18]);
      expect(TREE_DEPTH).to.equal(20);
      expect(PSR1_V1_TREE_DEPTH).to.equal(18);
    });

    it("the two tables share NO entry at any position", () => {
      const psr = new Set(computePsr1V1EmptyTable().map(hex));
      for (const legacy of EMPTY_SUBTREES) {
        expect(
          psr.has(legacy),
          `legacy entry ${legacy} must not appear`
        ).to.equal(false);
      }
    });
  });

  // =========================================================================
  // T-06 .. T-15 — append and the frontier
  // =========================================================================

  describe("T-06 — the empty root", () => {
    it("zero insertions gives leafCount 0, index 0 and root EMPTY[18] in P1, P2 and P0", () => {
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      expect(p2.leafCount).to.equal(0);
      expect(p2.nextAppendIndex).to.equal(0);
      expect(p1.leafCount).to.equal(0);
      expect(p1.nextPosition).to.equal(0);

      const emptyRoot = computePsr1V1EmptyTable()[18];
      expect(p2.root()).to.equal(emptyRoot);
      expect(p1.currentRoot()).to.equal(emptyRoot);
      expect(oracleRoots.get(0)).to.equal(emptyRoot);

      for (const level of p2.frontierLevels()) {
        expect(level, "every P2 level starts UNDEFINED").to.equal(undefined);
      }
      for (const level of p1.frontierSnapshot()) {
        expect(level, "every P1 level starts UNDEFINED").to.equal(null);
      }
    });
  });

  describe("T-07 / T-08 / T-09 — one, two and three appends", () => {
    it("places L0, then H_NODE(L0,L1), then L2 beside it — and agrees with P0", () => {
      const leaves = asymmetricLeaves(3);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      const memo = new Map<string, bigint>();

      const rootEmpty = p2.root();

      // T-07
      expect(p2.append(leaves[0])).to.equal(0);
      expect(p1.appendCommitment(leaves[0])).to.equal(0);
      expect(p2.nextAppendIndex).to.equal(1);
      expect(p2.frontierLevels()[0]).to.equal(leaves[0]);
      for (let h = 1; h < 19; h++) {
        expect(p2.frontierLevels()[h], `level ${h}`).to.equal(undefined);
      }
      expect(p2.root()).to.not.equal(rootEmpty);
      expect(p2.root()).to.equal(oracleRoots.get(1));
      expect(p1.currentRoot()).to.equal(p2.root());
      assertFrontierInvariant(p2, p1, leaves.slice(0, 1), memo, "N=1");

      // T-08
      expect(p2.append(leaves[1])).to.equal(1);
      expect(p1.appendCommitment(leaves[1])).to.equal(1);
      expect(p2.frontierLevels()[0]).to.equal(undefined);
      expect(p2.frontierLevels()[1]).to.equal(hNode(leaves[0], leaves[1]));
      expect(p2.root()).to.equal(oracleRoots.get(2));
      expect(p1.currentRoot()).to.equal(p2.root());
      assertFrontierInvariant(p2, p1, leaves.slice(0, 2), memo, "N=2");

      // T-09
      expect(p2.append(leaves[2])).to.equal(2);
      expect(p1.appendCommitment(leaves[2])).to.equal(2);
      expect(p2.frontierLevels()[0]).to.equal(leaves[2]);
      expect(p2.frontierLevels()[1]).to.equal(hNode(leaves[0], leaves[1]));
      expect(p2.frontierLevels()[2]).to.equal(undefined);
      expect(p2.root()).to.equal(oracleRoots.get(3));
      expect(p1.currentRoot()).to.equal(p2.root());
      assertFrontierInvariant(p2, p1, leaves.slice(0, 3), memo, "N=3");
    });
  });

  describe("T-10 — power-of-two boundaries, STRUCTURAL", () => {
    it("every N = 2^k and N = 2^k - 1 for k = 0..11, by REAL appends", function () {
      this.timeout(1000000);
      const targets = new Set<number>();
      for (let k = 0; k <= 11; k++) {
        targets.add(1 << k);
        targets.add((1 << k) - 1);
      }
      const highest = Math.max(...targets);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      const memo = new Map<string, bigint>();

      assertFrontierInvariant(p2, p1, [], memo, "N=0");
      for (let i = 0; i < highest; i++) {
        p2.append(walkLeaves[i]);
        p1.appendCommitment(walkLeaves[i]);
        const n = i + 1;
        if (!targets.has(n)) continue;
        assertFrontierInvariant(p2, p1, walkLeaves.slice(0, n), memo, `N=${n}`);
        if (oracleRoots.has(n)) {
          expect(p2.root(), `N=${n} oracle root`).to.equal(oracleRoots.get(n));
        }
      }
    });

    it("the boundary states 262142, 262143 and 262144 carry the upper-level pattern", function () {
      this.timeout(1000000);
      // bits 1..17 set; bits 0..17 set; bit 18 only — the carry levels a k <= 11
      // sweep can never reach.
      const shapes: Array<[number, number[]]> = [
        [262142, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]],
        [
          262143,
          [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17],
        ],
        [262144, [18]],
      ];
      for (const shape of shapes) {
        const n = shape[0];
        const expectedDefined = new Set(shape[1]);
        const p2 = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
          PREFIX_LEAF,
          n
        );
        const p1 = testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, n);
        const p2Levels = p2.frontierLevels();
        const p1Levels = p1.frontierSnapshot();
        for (let h = 0; h < 19; h++) {
          const want = expectedDefined.has(h);
          expect(p2Levels[h] !== undefined, `N=${n} P2 level ${h}`).to.equal(
            want
          );
          expect(p1Levels[h] !== null, `N=${n} P1 level ${h}`).to.equal(want);
          if (want) {
            expect(p1Levels[h], `N=${n} level ${h} value`).to.equal(
              p2Levels[h]
            );
          }
        }
        // The pinned pattern is exactly what the bit rule itself produces.
        const fromBitRule = Array.from({ length: 19 }, (_, h) =>
          expectedDefined.has(h)
        );
        expect(requiredOccupancy(n), `N=${n} bit rule`).to.deep.equal(
          fromBitRule
        );
      }
    });
  });

  describe("T-11 — asymmetric leaves across producers", () => {
    it("pairwise-distinct, non-sequential, near-modulus and small values agree", () => {
      const leaves = asymmetricLeaves(12);
      expect(new Set(leaves.map(String)).size, "pairwise distinct").to.equal(
        12
      );
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      const memo = new Map<string, bigint>();
      for (let i = 0; i < leaves.length; i++) {
        p2.append(leaves[i]);
        p1.appendCommitment(leaves[i]);
        const n = i + 1;
        assertFrontierInvariant(
          p2,
          p1,
          leaves.slice(0, n),
          memo,
          `asym N=${n}`
        );
        if (oracleRoots.has(n)) {
          expect(p2.root(), `asym N=${n}`).to.equal(oracleRoots.get(n));
        }
      }
      expect(leaves).to.include(
        R_MINUS_1,
        "the near-modulus leaf is exercised"
      );
    });
  });

  describe("T-12 — exact append indices", () => {
    it("append returns 0, 1, 2, ... and leafCount tracks it exactly", () => {
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      const leaves = asymmetricLeaves(40);
      for (let i = 0; i < leaves.length; i++) {
        expect(p2.append(leaves[i]), `P2 index ${i}`).to.equal(i);
        expect(p1.appendCommitment(leaves[i]), `P1 index ${i}`).to.equal(i);
        expect(p2.nextAppendIndex).to.equal(i + 1);
        expect(p2.leafCount).to.equal(p2.nextAppendIndex);
        expect(p1.leafCount).to.equal(i + 1);
        expect(p1.nextPosition).to.equal(p1.leafCount);
      }
    });

    it("the ACTUAL boundary appends return 262142 then 262143 — an 18-bit mask fails here", function () {
      this.timeout(1000000);
      const p2 = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      expect(p2.leafCount).to.equal(262142);
      expect(p2.append(BOUNDARY_LEAF_A)).to.equal(262142);
      expect(p2.leafCount).to.equal(262143);
      expect(p2.append(BOUNDARY_LEAF_B)).to.equal(262143);
      expect(p2.leafCount).to.equal(262144);

      const p1 = testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262142);
      expect(p1.leafCount).to.equal(262142);
      expect(p1.appendCommitment(BOUNDARY_LEAF_A)).to.equal(262142);
      expect(p1.leafCount).to.equal(262143);
      expect(p1.appendCommitment(BOUNDARY_LEAF_B)).to.equal(262143);
      expect(p1.leafCount).to.equal(262144);
    });
  });

  describe("T-13 — the frontier transition sweep, N = 0 .. 1024", () => {
    it("the invariant holds after every single append", function () {
      this.timeout(1000000);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      const memo = new Map<string, bigint>();
      assertFrontierInvariant(p2, p1, [], memo, "sweep N=0");
      for (let i = 0; i < 1024; i++) {
        p2.append(walkLeaves[i]);
        p1.appendCommitment(walkLeaves[i]);
        assertFrontierInvariant(
          p2,
          p1,
          walkLeaves.slice(0, i + 1),
          memo,
          `sweep N=${i + 1}`
        );
      }
    });
  });

  describe("T-14 — exact H_NODE call counts", () => {
    it("append at index N performs exactly trailingOnes(N) evaluations", () => {
      const tree = new Psr1V1CommitmentTree();
      const refTree = new ReferenceCommitmentTree();
      for (let i = 0; i < 64; i++) {
        const p2 = countHNode(productionHFoldModule, () =>
          tree.append(walkLeaves[i])
        );
        const p1 = countHNode(referenceHFoldModule, () =>
          refTree.appendCommitment(walkLeaves[i])
        );
        expect(p2.calls, `P2 carries at index ${i}`).to.equal(trailingOnes(i));
        expect(p1.calls, `P1 carries at index ${i}`).to.equal(trailingOnes(i));
      }
    });

    it("M appends from empty perform exactly M - popcount(M) in total", () => {
      for (const M of [1, 2, 3, 4, 7, 8, 16, 31, 100, 257]) {
        const tree = new Psr1V1CommitmentTree();
        const measured = countHNode(productionHFoldModule, () => {
          for (let i = 0; i < M; i++) tree.append(walkLeaves[i]);
        });
        expect(measured.calls, `M=${M}`).to.equal(M - popcount(M));
      }
    });

    it("root() performs exactly 18 while N < capacity", () => {
      const tree = new Psr1V1CommitmentTree();
      for (const M of [0, 1, 2, 3, 9, 64]) {
        while (tree.leafCount < M) tree.append(walkLeaves[tree.leafCount]);
        const measured = countHNode(productionHFoldModule, () => tree.root());
        expect(measured.calls, `root at N=${M}`).to.equal(18);
      }
    });

    it("the boundary counts: 0 carries at 262142, 18 at 262143, 0 for a full root", function () {
      this.timeout(1000000);
      const tree = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      const a = countHNode(productionHFoldModule, () =>
        tree.append(BOUNDARY_LEAF_A)
      );
      expect(a.calls, "trailingOnes(262142) = 0").to.equal(0);
      expect(trailingOnes(262142)).to.equal(0);

      const b = countHNode(productionHFoldModule, () =>
        tree.append(BOUNDARY_LEAF_B)
      );
      expect(b.calls, "trailingOnes(262143) = 18").to.equal(18);
      expect(trailingOnes(262143)).to.equal(18);

      const full = countHNode(productionHFoldModule, () => tree.root());
      expect(full.calls, "a full root is the zero-hash branch").to.equal(0);

      // The reference agrees on all three counts, through its own kernel.
      const ref = testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262142);
      const refA = countHNode(referenceHFoldModule, () =>
        ref.appendCommitment(BOUNDARY_LEAF_A)
      );
      expect(refA.calls, "P1 carries at 262142").to.equal(0);
      const refB = countHNode(referenceHFoldModule, () =>
        ref.appendCommitment(BOUNDARY_LEAF_B)
      );
      expect(refB.calls, "P1 carries at 262143").to.equal(18);
      const refRoot = countHNode(referenceHFoldModule, () => ref.currentRoot());
      expect(refRoot.calls, "P1 full root").to.equal(0);
    });

    it("witness derivation is NOT part of the append accounting", () => {
      const tree = new Psr1V1CommitmentTree();
      for (let i = 0; i < 9; i++) tree.append(walkLeaves[i]);
      // Taking witnesses changes nothing about the next append's carry count.
      for (let i = 0; i < 9; i++) tree.membershipWitness(i);
      const next = countHNode(productionHFoldModule, () =>
        tree.append(walkLeaves[9])
      );
      expect(next.calls).to.equal(trailingOnes(9));
    });
  });

  describe("T-15 — roots agree with the independent oracle", () => {
    it("at every N in 0..64 and at the pinned larger values", function () {
      this.timeout(1000000);
      const checkpoints = [
        ...Array.from({ length: 65 }, (_, i) => i),
        65,
        127,
        128,
        129,
        255,
        256,
        257,
        511,
        512,
        513,
        1023,
        1024,
        1025,
        2047,
        2048,
      ];
      const wanted = new Set(checkpoints);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      expect(p2.root()).to.equal(oracleRoots.get(0));
      expect(p1.currentRoot()).to.equal(oracleRoots.get(0));

      const highest = Math.max(...checkpoints);
      for (let i = 0; i < highest; i++) {
        p2.append(walkLeaves[i]);
        p1.appendCommitment(walkLeaves[i]);
        const n = i + 1;
        if (!wanted.has(n)) continue;
        const oracle = oracleRoots.get(n);
        expect(oracle, `oracle root for N=${n} must exist`).to.not.equal(
          undefined
        );
        expect(p2.root(), `P2 vs P0 at N=${n}`).to.equal(oracle);
        expect(p1.currentRoot(), `P1 vs P0 at N=${n}`).to.equal(oracle);
      }
    });
  });

  // =========================================================================
  // T-16 .. T-21 — membership
  // =========================================================================

  describe("T-16 / T-17 — reconstruction, left and right", () => {
    it("index 0 is a LEFT child with L1 beside it; index 1 is a RIGHT child with L0", () => {
      const leaves = asymmetricLeaves(2);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      for (const leaf of leaves) {
        p2.append(leaf);
        p1.appendCommitment(leaf);
      }

      const w0 = p2.membershipWitness(0);
      expect(w0.bits[0]).to.equal(0);
      expect(w0.siblings[0]).to.equal(leaves[1]);
      expect(reconstructRoot(leaves[0], 0, w0.siblings)).to.equal(p2.root());

      const w1 = p2.membershipWitness(1);
      expect(w1.bits[0]).to.equal(1);
      expect(w1.siblings[0]).to.equal(leaves[0]);
      expect(reconstructRoot(leaves[1], 1, w1.siblings)).to.equal(p2.root());

      // Swapping the branch at level 0 changes the root for both.
      expect(hNode(leaves[0], leaves[1])).to.not.equal(
        hNode(leaves[1], leaves[0])
      );

      // The reference derives the same siblings from its OWN retained row.
      expect(p1.witnessAt(0).path).to.deep.equal(w0.siblings);
      expect(p1.witnessAt(1).path).to.deep.equal(w1.siblings);
      expect(p1.witnessAt(0).digits).to.deep.equal(w0.bits);
    });

    it("HISTORICAL witnesses survive the frontier levels being overwritten", () => {
      // After enough appends the level-0 and level-1 slots that once held L0/L1 have
      // been cleared and carried away. A witness for index 0 still needs L1, so this
      // is the case the compact frontier alone cannot serve.
      const leaves = asymmetricLeaves(11);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      for (const leaf of leaves) {
        p2.append(leaf);
        p1.appendCommitment(leaf);
      }
      const levels = p2.frontierLevels();
      expect(levels[0], "N=11 leaves level 0 occupied").to.not.equal(undefined);
      expect(levels[2], "the level-2 slot was carried away").to.equal(
        undefined
      );

      for (let i = 0; i < leaves.length; i++) {
        const w2 = p2.membershipWitness(i);
        const w1 = p1.witnessAt(i);
        expect(w2.siblings, `siblings at ${i}`).to.deep.equal(w1.path);
        expect(w2.bits, `bits at ${i}`).to.deep.equal(w1.digits);
        expect(
          verifyMembership(leaves[i], i, w2.siblings, p2.root()),
          `index ${i} verifies`
        ).to.equal(true);
        expect(
          referenceVerifyMembership(leaves[i], i, w1.path, p1.currentRoot()),
          `index ${i} verifies in P1`
        ).to.equal(true);
      }
    });
  });

  describe("T-18 — the path is exactly d, STRUCTURAL", () => {
    it("every witness carries 18 siblings and 18 bits", () => {
      const leaves = asymmetricLeaves(7);
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      for (const leaf of leaves) {
        p2.append(leaf);
        p1.appendCommitment(leaf);
      }
      for (let i = 0; i < leaves.length; i++) {
        const w2 = p2.membershipWitness(i);
        expect(w2.siblings.length).to.equal(18);
        expect(w2.bits.length).to.equal(18);
        const w1 = p1.witnessAt(i);
        expect(w1.path.length).to.equal(18);
        expect(w1.digits.length).to.equal(18);
      }
      expect(PSR1_V1_TREE_DEPTH).to.equal(18);
      expect(REFERENCE_TREE_DEPTH).to.equal(18);
    });

    it("a 17-sibling and a 19-sibling path are BOTH refused with WitnessLengthNotD", () => {
      const leaves = asymmetricLeaves(4);
      const p2 = new Psr1V1CommitmentTree();
      for (const leaf of leaves) p2.append(leaf);
      const full = p2.membershipWitness(1).siblings;
      const short = full.slice(0, 17);
      const long = [...full, full[17]];

      for (const bad of [short, long]) {
        let caught: unknown;
        try {
          reconstructRoot(leaves[1], 1, bad);
        } catch (e) {
          caught = e;
        }
        expect(caught, `length ${bad.length}`).to.be.instanceOf(
          Psr1V1TreeRefusal
        );
        expect((caught as Psr1V1TreeRefusal).refusal).to.equal(
          "WitnessLengthNotD"
        );

        let refCaught: unknown;
        try {
          referenceReconstructRoot(leaves[1], 1, bad);
        } catch (e) {
          refCaught = e;
        }
        expect(refCaught, `P1 length ${bad.length}`).to.be.instanceOf(
          ReferenceTreeRefusal
        );
        expect((refCaught as ReferenceTreeRefusal).reason).to.equal(
          "WitnessLengthNotD"
        );
      }
    });
  });

  describe("T-19 — path direction, N-07", () => {
    it("all four inversions FAIL to reconstruct the root", () => {
      const leaves = asymmetricLeaves(3);
      const p2 = new Psr1V1CommitmentTree();
      for (const leaf of leaves) p2.append(leaf);
      const root = p2.root();
      const table = computePsr1V1EmptyTable();

      // The honest witness for index 1 of a three-leaf tree.
      const w = p2.membershipWitness(1);
      expect(reconstructRoot(leaves[1], 1, w.siblings)).to.equal(root);

      // 1. inverted direction bits — fold each level the other way round.
      let inverted = leaves[1];
      for (let h = 0; h < 18; h++) {
        const bit = (1 >> h) & 1;
        inverted =
          bit === 0
            ? hNode(w.siblings[h], inverted)
            : hNode(inverted, w.siblings[h]);
      }
      expect(inverted, "inverted bits must not reach the root").to.not.equal(
        root
      );

      // 2. MSB-first digit order.
      let msbFirst = leaves[1];
      for (let h = 0; h < 18; h++) {
        const bit = (1 >> (17 - h)) & 1;
        msbFirst =
          bit === 0
            ? hNode(msbFirst, w.siblings[h])
            : hNode(w.siblings[h], msbFirst);
      }
      expect(msbFirst, "MSB-first digits must not reach the root").to.not.equal(
        root
      );

      // 3. root-to-leaf sibling order.
      const reversed = [...w.siblings].reverse();
      expect(reconstructRoot(leaves[1], 1, reversed)).to.not.equal(root);
      // Index 2's level-0 sibling is the empty leaf while its top sibling is
      // EMPTY[17], so reversing genuinely relocates values.
      const w2 = p2.membershipWitness(2);
      expect(w2.siblings[0]).to.equal(table[0]);
      expect(w2.siblings[17]).to.equal(table[17]);
      const reversed2 = [...w2.siblings].reverse();
      expect(reconstructRoot(leaves[2], 2, reversed2)).to.not.equal(root);

      // 4. the length-17 and length-19 cases, refused rather than reconstructed.
      let shortCaught: unknown;
      try {
        reconstructRoot(leaves[1], 1, w.siblings.slice(0, 17));
      } catch (e) {
        shortCaught = e;
      }
      expect((shortCaught as Psr1V1TreeRefusal).refusal).to.equal(
        "WitnessLengthNotD"
      );

      let longCaught: unknown;
      try {
        reconstructRoot(leaves[1], 1, [...w.siblings, table[0]]);
      } catch (e) {
        longCaught = e;
      }
      expect((longCaught as Psr1V1TreeRefusal).refusal).to.equal(
        "WitnessLengthNotD"
      );
    });
  });

  describe("T-20 — no early root match", () => {
    it("exactly 18 evaluations run before the terminal comparison", () => {
      const leaves = asymmetricLeaves(5);
      const p2 = new Psr1V1CommitmentTree();
      for (const leaf of leaves) p2.append(leaf);
      const w = p2.membershipWitness(3);

      const measured = countHNode(productionHFoldModule, () =>
        reconstructRoot(leaves[3], 3, w.siblings)
      );
      expect(measured.calls, "exactly d evaluations").to.equal(18);
      expect(measured.value).to.equal(p2.root());
    });

    it("the REAL verifier REFUSES every intermediate offered as the accepted root", () => {
      // The defect this kills: a suite that only counts reconstructRoot's evaluations
      // passes even when the verification API is bypassed entirely. So the API itself
      // is the thing under test here, with an intermediate handed to it as the root.
      const leaves = asymmetricLeaves(5);
      const index = 3;
      const p2 = new Psr1V1CommitmentTree();
      for (const leaf of leaves) p2.append(leaf);
      const root = p2.root();
      const w = p2.membershipWitness(index);

      // Every intermediate, derived here, level by level.
      const intermediates: bigint[] = [leaves[index]];
      let cur = leaves[index];
      for (let h = 0; h < 18; h++) {
        const bit = (index >> h) & 1;
        cur = bit === 0 ? hNode(cur, w.siblings[h]) : hNode(w.siblings[h], cur);
        intermediates.push(cur);
      }
      expect(intermediates.length).to.equal(19);
      expect(intermediates[18], "the final fold IS the root").to.equal(root);

      // Levels 0..17 are pre-terminal values. The REAL verifier must refuse each,
      // and must still perform exactly d evaluations doing so — no early exit.
      for (let k = 0; k < 18; k++) {
        expect(
          intermediates[k],
          `intermediate ${k} must differ from the root`
        ).to.not.equal(root);
        const measured = countHNode(productionHFoldModule, () =>
          verifyMembership(leaves[index], index, w.siblings, intermediates[k])
        );
        expect(
          measured.value,
          `the real verifier must REFUSE intermediate ${k}`
        ).to.equal(false);
        expect(
          measured.calls,
          `refusing intermediate ${k} still costs exactly d`
        ).to.equal(18);
      }

      // The honest root is accepted, after exactly d evaluations.
      const honest = countHNode(productionHFoldModule, () =>
        verifyMembership(leaves[index], index, w.siblings, root)
      );
      expect(honest.value, "the honest root is accepted").to.equal(true);
      expect(honest.calls).to.equal(18);

      // P1's own verifier, over P1's own witness.
      const p1 = new ReferenceCommitmentTree();
      for (const leaf of leaves) p1.appendCommitment(leaf);
      const w1 = p1.witnessAt(index);
      const root1 = p1.currentRoot();
      let cur1 = leaves[index];
      for (let h = 0; h < 18; h++) {
        const bit = (index >> h) & 1;
        cur1 =
          bit === 0
            ? referenceNodeHash(cur1, w1.path[h])
            : referenceNodeHash(w1.path[h], cur1);
        if (h < 17) {
          expect(
            referenceVerifyMembership(leaves[index], index, w1.path, cur1),
            `P1 must refuse its own intermediate at level ${h}`
          ).to.equal(false);
        }
      }
      expect(cur1).to.equal(root1);
      expect(
        referenceVerifyMembership(leaves[index], index, w1.path, root1),
        "P1 accepts the honest root"
      ).to.equal(true);
    });
  });

  describe("T-21 — the witness is index-bound, ASYMMETRIC VECTORS ONLY", () => {
    it("on asymmetric leaves, reconstructing under the wrong index yields another root", () => {
      const leaves = asymmetricLeaves(8);
      const p2 = new Psr1V1CommitmentTree();
      for (const leaf of leaves) p2.append(leaf);
      const root = p2.root();
      for (let i = 0; i < 8; i++) {
        const w = p2.membershipWitness(i);
        expect(reconstructRoot(leaves[i], i, w.siblings)).to.equal(root);
        for (const j of [(i + 1) % 8, (i + 3) % 8]) {
          if (j === i) continue;
          expect(
            reconstructRoot(leaves[i], j, w.siblings),
            `witness ${i} must not verify at ${j}`
          ).to.not.equal(root);
        }
      }
    });

    it("under symmetric duplicates, byte-identical sibling arrays are CONFORMANT", () => {
      const C = 424242n;
      const p2 = new Psr1V1CommitmentTree();
      const i0 = p2.append(C);
      const i1 = p2.append(C);
      const w0 = p2.membershipWitness(i0);
      const w1 = p2.membershipWitness(i1);
      // The VALUE arrays coincide. That is not a defect, and nothing asserts it away.
      expect(w0.siblings).to.deep.equal(w1.siblings);
      // The POSITIONAL identity is what differs: distinct indices, distinct digits,
      // and each verifies at its OWN position.
      expect(i0).to.not.equal(i1);
      expect(w0.bits).to.not.deep.equal(w1.bits);
      expect(verifyMembership(C, i0, w0.siblings, p2.root())).to.equal(true);
      expect(verifyMembership(C, i1, w1.siblings, p2.root())).to.equal(true);
    });
  });

  // =========================================================================
  // T-22 .. T-28 — capacity and refusal
  // =========================================================================

  describe("T-22 — invalid index", () => {
    it("negative, non-integer, >= leafCount and >= capacity all refuse IndexOutOfRange", () => {
      const p2 = new Psr1V1CommitmentTree();
      p2.append(1n);
      p2.append(2n);
      for (const bad of [-1, 1.5, 2, 5, PSR1_V1_TREE_CAPACITY, 262145]) {
        let caught: unknown;
        try {
          p2.membershipWitness(bad);
        } catch (e) {
          caught = e;
        }
        expect(caught, `index ${bad}`).to.be.instanceOf(Psr1V1TreeRefusal);
        expect((caught as Psr1V1TreeRefusal).refusal, `index ${bad}`).to.equal(
          "IndexOutOfRange"
        );
        // Distinct from TreeFull: this tree is nowhere near full.
        expect((caught as Psr1V1TreeRefusal).refusal).to.not.equal("TreeFull");
      }
    });
  });

  describe("T-23 / T-25 — the capacity admission predicate, V19", () => {
    it("TRUE at 0, 1, 262142, 262143 and FALSE at 262144, 262145 in both languages", () => {
      for (const n of [0, 1, 262142, 262143]) {
        expect(psr1V1AppendIndexAdmissible(n), `P2 admissible(${n})`).to.equal(
          true
        );
        expect(referenceAdmitsAppendAt(n), `P1 admissible(${n})`).to.equal(
          true
        );
      }
      for (const n of [262144, 262145]) {
        expect(psr1V1AppendIndexAdmissible(n), `P2 admissible(${n})`).to.equal(
          false
        );
        expect(referenceAdmitsAppendAt(n), `P1 admissible(${n})`).to.equal(
          false
        );
      }
      expect(PSR1_V1_TREE_CAPACITY).to.equal(262144);
      expect(REFERENCE_TREE_CAPACITY).to.equal(262144);
    });

    it("the predicate is pure and reads the index alone", () => {
      const before = psr1V1AppendIndexAdmissible(262143);
      const tree = new Psr1V1CommitmentTree();
      tree.append(1n);
      tree.append(R_MINUS_1);
      expect(psr1V1AppendIndexAdmissible(262143)).to.equal(before);
      expect(psr1V1AppendIndexAdmissible(262144)).to.equal(false);
    });

    it("the REAL append accepts exactly where the predicate is TRUE, at the boundary", function () {
      this.timeout(1000000);
      const tree = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      expect(psr1V1AppendIndexAdmissible(tree.nextAppendIndex)).to.equal(true);
      tree.append(BOUNDARY_LEAF_A);
      expect(psr1V1AppendIndexAdmissible(tree.nextAppendIndex)).to.equal(true);
      tree.append(BOUNDARY_LEAF_B);
      expect(psr1V1AppendIndexAdmissible(tree.nextAppendIndex)).to.equal(false);

      let caught: unknown;
      try {
        tree.append(BOUNDARY_LEAF_C);
      } catch (e) {
        caught = e;
      }
      expect((caught as Psr1V1TreeRefusal).refusal).to.equal("TreeFull");
    });

    it("262145 is a PREDICATE INPUT ONLY and never a constructed tree", () => {
      expect(psr1V1AppendIndexAdmissible(262145)).to.equal(false);
      let caught: unknown;
      try {
        __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262145);
      } catch (e) {
        caught = e;
      }
      expect(caught).to.be.instanceOf(Psr1V1TreeRefusal);
      expect((caught as Psr1V1TreeRefusal).refusal).to.equal("IndexOutOfRange");

      let refCaught: unknown;
      try {
        testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262145);
      } catch (e) {
        refCaught = e;
      }
      expect(refCaught).to.be.instanceOf(ReferenceTreeRefusal);
    });
  });

  describe("T-24 — append after full, N-13, EXECUTED on the real core", () => {
    it("reaching 262144 runs the ACTUAL carry chain, then refuses repeatably", function () {
      this.timeout(1000000);
      const table = computePsr1V1EmptyTable();
      const tree = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );

      // The derived starting state, asserted BEFORE any append.
      expect(tree.nextAppendIndex).to.equal(262142);
      const doubling: bigint[] = [PREFIX_LEAF];
      while (doubling.length < 19) {
        const below = doubling[doubling.length - 1];
        doubling.push(referenceNodeHash(below, below));
      }
      const startLevels = tree.frontierLevels();
      for (let h = 0; h < 19; h++) {
        const want = h >= 1 && h <= 17;
        expect(startLevels[h] !== undefined, `start level ${h}`).to.equal(want);
        if (want) {
          expect(startLevels[h], `start level ${h} value`).to.equal(
            doubling[h]
          );
        }
      }

      // From 262142: index 262142, zero carries, level 0 takes L_a.
      expect(tree.append(BOUNDARY_LEAF_A)).to.equal(262142);
      const afterA = tree.frontierLevels();
      expect(afterA[0]).to.equal(BOUNDARY_LEAF_A);
      for (let h = 1; h <= 17; h++) {
        expect(afterA[h], `level ${h} unchanged`).to.equal(doubling[h]);
      }
      expect(afterA[18]).to.equal(undefined);

      // From 262143: index 262143, 18 carries, the final carry lands at level 18.
      expect(tree.append(BOUNDARY_LEAF_B)).to.equal(262143);
      const afterB = tree.frontierLevels();
      for (let h = 0; h <= 17; h++) {
        expect(afterB[h], `level ${h} cleared`).to.equal(undefined);
      }
      expect(afterB[18], "the final carry destination").to.not.equal(undefined);

      // The carry chain, derived independently by the test.
      let carried = referenceNodeHash(BOUNDARY_LEAF_A, BOUNDARY_LEAF_B);
      for (let h = 1; h <= 17; h++) {
        carried = referenceNodeHash(doubling[h], carried);
      }
      expect(afterB[18], "the derived level-18 value").to.equal(carried);
      expect(tree.root(), "a full root IS level 18").to.equal(carried);
      expect(tree.leafCount).to.equal(262144);

      // The refusal, twice, with a full state snapshot around each.
      const snapshotCount = tree.leafCount;
      const snapshotRoot = tree.root();
      const snapshotLevels = levelStrings(tree.frontierLevels());
      for (const attempt of [1, 2]) {
        let caught: unknown;
        try {
          tree.append(BOUNDARY_LEAF_C);
        } catch (e) {
          caught = e;
        }
        expect(caught, `attempt ${attempt}`).to.be.instanceOf(
          Psr1V1TreeRefusal
        );
        expect((caught as Psr1V1TreeRefusal).refusal).to.equal("TreeFull");
        expect(tree.leafCount, `attempt ${attempt}`).to.equal(snapshotCount);
        expect(tree.root(), `attempt ${attempt}`).to.equal(snapshotRoot);
        expect(
          levelStrings(tree.frontierLevels()),
          `attempt ${attempt}`
        ).to.deep.equal(snapshotLevels);
      }

      // The empty table is untouched by any of this.
      expect(computePsr1V1EmptyTable().map(hex)).to.deep.equal(table.map(hex));
    });

    it("witnesses on the full boundary state come from the SAME unchanged reader", function () {
      this.timeout(1000000);
      const tree = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      tree.append(BOUNDARY_LEAF_A);
      tree.append(BOUNDARY_LEAF_B);
      const root = tree.root();

      const probes: Array<[number, bigint]> = [
        [7, PREFIX_LEAF],
        [262142, BOUNDARY_LEAF_A],
        [262143, BOUNDARY_LEAF_B],
      ];
      for (const probe of probes) {
        const index = probe[0];
        const leaf = probe[1];
        const w = tree.membershipWitness(index);
        expect(w.siblings.length, `witness ${index}`).to.equal(18);
        expect(w.bits.length).to.equal(18);
        for (let h = 0; h < 18; h++) {
          expect(w.bits[h], `digit ${h} of ${index}`).to.equal(
            (index >> h) & 1
          );
        }
        expect(
          verifyMembership(leaf, index, w.siblings, root),
          `index ${index} verifies against the current root`
        ).to.equal(true);
      }
    });
  });

  describe("T-26 — failure atomicity, including the private history", () => {
    it("each of the four refusals leaves the WHOLE ACTUAL state byte-identical", () => {
      const tree = new Psr1V1CommitmentTree();
      const seeded = walkLeaves.slice(0, 5);
      for (const leaf of seeded) tree.append(leaf);

      // The snapshot is the ACTUAL private state: 19 raw level values, 19 occupancy
      // flags, the index, the root, the history LENGTH and every history ENTRY.
      const before = productionWholeState(tree);
      const beforeHistory = [...productionInternals(tree).history];
      expect(
        beforeHistory,
        "the seeded history is exactly what was appended"
      ).to.deep.equal(seeded);

      expect(() => tree.append(PSR1_V1_BN254_FR_MODULUS)).to.throw(
        Psr1V1TreeRefusal
      );
      expect(productionWholeState(tree), "after NonCanonicalLeaf").to.equal(
        before
      );

      expect(() => tree.membershipWitness(99)).to.throw(Psr1V1TreeRefusal);
      expect(productionWholeState(tree), "after IndexOutOfRange").to.equal(
        before
      );

      expect(() => reconstructRoot(walkLeaves[0], 0, [1n, 2n])).to.throw(
        Psr1V1TreeRefusal
      );
      expect(productionWholeState(tree), "after WitnessLengthNotD").to.equal(
        before
      );

      // The history array itself, entry by entry, is untouched.
      expect([...productionInternals(tree).history]).to.deep.equal(
        beforeHistory
      );

      // P1 carries the same obligation over its own retained row.
      const ref = new ReferenceCommitmentTree();
      for (const leaf of seeded) ref.appendCommitment(leaf);
      const refBefore = referenceWholeState(ref);
      const refHistory = [...referenceInternals(ref).leaves];
      expect(() => ref.appendCommitment(PSR1_V1_BN254_FR_MODULUS)).to.throw(
        ReferenceTreeRefusal
      );
      expect(referenceWholeState(ref), "P1 after NonCanonicalLeaf").to.equal(
        refBefore
      );
      expect([...referenceInternals(ref).leaves]).to.deep.equal(refHistory);
    });

    it("the whole-state comparator is NON-VACUOUS — a doctored snapshot is caught", () => {
      // The comparator must detect each of the four false-greens the review named,
      // so each is applied to a DOCTORED COPY of a real snapshot and shown to differ.
      const tree = new Psr1V1CommitmentTree();
      for (let i = 0; i < 5; i++) tree.append(walkLeaves[i]);
      const honest = productionWholeState(tree);
      const inner = productionInternals(tree);

      // 1. an extra history suffix
      const extra = historyRle([...inner.history, walkLeaves[9]]);
      expect(
        honest.replace(`hrle=${historyRle(inner.history)}`, `hrle=${extra}`),
        "an extra history entry must change the snapshot"
      ).to.not.equal(honest);

      // 2. a changed retained history entry
      const changed = [...inner.history];
      changed[2] = changed[2] + 1n;
      expect(
        historyRle(changed),
        "a changed history entry must change the encoding"
      ).to.not.equal(historyRle(inner.history));

      // 3. a mutated UNOCCUPIED frontier slot
      const rawLevels = inner.levels.map(hex);
      const unoccupied = inner.occupied.indexOf(false);
      expect(
        unoccupied,
        "the fixture has an unoccupied slot"
      ).to.be.greaterThan(-1);
      const mutatedRaw = [...rawLevels];
      mutatedRaw[unoccupied] = hex(12345n);
      expect(
        honest.replace(
          `raw=${rawLevels.join(",")}`,
          `raw=${mutatedRaw.join(",")}`
        ),
        "mutating an unoccupied slot must change the snapshot"
      ).to.not.equal(honest);

      // 4. a refused append that records a history entry — the length moves too
      expect(
        historyRle([...inner.history, walkLeaves[0]]).length,
        "a recorded refusal changes the encoding"
      ).to.not.equal(historyRle(inner.history).length);
    });

    it("the same holds at the capacity boundary, TreeFull included", function () {
      this.timeout(1000000);
      const tree = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      tree.append(BOUNDARY_LEAF_A);
      tree.append(BOUNDARY_LEAF_B);

      // The WHOLE ACTUAL state, raw slots and every history entry included.
      const before = productionWholeState(tree);
      const beforeHistory = productionInternals(tree).history;
      expect(beforeHistory.length, "the actual history length").to.equal(
        262144
      );
      expect(beforeHistory[262142]).to.equal(BOUNDARY_LEAF_A);
      expect(beforeHistory[262143]).to.equal(BOUNDARY_LEAF_B);
      const beforeRle = historyRle(beforeHistory);

      expect(() => tree.append(BOUNDARY_LEAF_C)).to.throw(Psr1V1TreeRefusal);
      expect(productionWholeState(tree), "after TreeFull").to.equal(before);
      expect(() => tree.append(PSR1_V1_BN254_FR_MODULUS)).to.throw(
        Psr1V1TreeRefusal
      );
      expect(productionWholeState(tree), "after NonCanonicalLeaf").to.equal(
        before
      );

      // The refused leaf entered NO position, checked over the ACTUAL array. An
      // extra suffix entry would move both the length and the encoding, which a
      // leaf count and a selected witness would not.
      const afterHistory = productionInternals(tree).history;
      expect(afterHistory.length, "no entry was recorded").to.equal(262144);
      expect(historyRle(afterHistory)).to.equal(beforeRle);
      expect(
        afterHistory.indexOf(BOUNDARY_LEAF_C),
        "the refused leaf appears nowhere"
      ).to.equal(-1);
      expect(historyRle(afterHistory)).to.equal(
        `262142*${hex(PREFIX_LEAF)},1*${hex(BOUNDARY_LEAF_A)},1*${hex(
          BOUNDARY_LEAF_B
        )}`
      );
    });
  });

  describe("T-27 — canonical Fr admission and refusal", () => {
    it("r - 1 is ACCEPTED; r, r + 1 and a >= r value are REFUSED, never reduced", () => {
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      expect(p2.append(R_MINUS_1)).to.equal(0);
      expect(p1.appendCommitment(R_MINUS_1)).to.equal(0);
      expect(p2.frontierLevels()[0]).to.equal(R_MINUS_1);

      const r = PSR1_V1_BN254_FR_MODULUS;
      const overModulus = [r, r + 1n, r + 12345n, 1n << 255n];
      for (const bad of overModulus) {
        let caught: unknown;
        try {
          p2.append(bad);
        } catch (e) {
          caught = e;
        }
        expect(caught, `P2 refuses ${bad}`).to.be.instanceOf(Psr1V1TreeRefusal);
        expect((caught as Psr1V1TreeRefusal).refusal).to.equal(
          "NonCanonicalLeaf"
        );
        expect(() => p1.appendCommitment(bad)).to.throw(ReferenceTreeRefusal);
      }

      // NEVER REDUCED: nothing congruent to a refused value entered the state.
      expect(p2.leafCount).to.equal(1);
      const levels = p2.frontierLevels();
      for (const bad of overModulus) {
        const reduced = bad % r;
        for (const level of levels) {
          if (level !== undefined) expect(level).to.not.equal(reduced);
        }
      }
      // r reduces to 0; a tree that had reduced would show 0 at level 0.
      expect(levels[0]).to.not.equal(0n);
    });
  });

  describe("T-28 — refusal-cause independence and ORDER", () => {
    it("the four causes are distinguishable", () => {
      const tree = new Psr1V1CommitmentTree();
      tree.append(5n);
      const causes = new Set<string>();
      try {
        tree.append(PSR1_V1_BN254_FR_MODULUS);
      } catch (e) {
        causes.add((e as Psr1V1TreeRefusal).refusal);
      }
      try {
        tree.membershipWitness(50);
      } catch (e) {
        causes.add((e as Psr1V1TreeRefusal).refusal);
      }
      try {
        reconstructRoot(5n, 0, []);
      } catch (e) {
        causes.add((e as Psr1V1TreeRefusal).refusal);
      }
      try {
        const full = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
          PREFIX_LEAF,
          262144
        );
        full.append(1n);
      } catch (e) {
        causes.add((e as Psr1V1TreeRefusal).refusal);
      }
      expect(Array.from(causes).sort()).to.deep.equal([
        "IndexOutOfRange",
        "NonCanonicalLeaf",
        "TreeFull",
        "WitnessLengthNotD",
      ]);
    });

    it("canonicality precedes capacity where BOTH genuinely hold at once", function () {
      this.timeout(1000000);
      // On the real full state, a non-canonical leaf violates BOTH rules.
      const full = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262144
      );
      expect(full.nextAppendIndex).to.equal(262144);
      expect(psr1V1AppendIndexAdmissible(full.nextAppendIndex)).to.equal(false);

      let bothCaught: unknown;
      try {
        full.append(PSR1_V1_BN254_FR_MODULUS);
      } catch (e) {
        bothCaught = e;
      }
      expect(
        (bothCaught as Psr1V1TreeRefusal).refusal,
        "canonicality is named first"
      ).to.equal("NonCanonicalLeaf");

      let capacityCaught: unknown;
      try {
        full.append(BOUNDARY_LEAF_C);
      } catch (e) {
        capacityCaught = e;
      }
      expect((capacityCaught as Psr1V1TreeRefusal).refusal).to.equal(
        "TreeFull"
      );

      // The reference pins the same order on the same state.
      const refFull = testOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262144
      );
      let refBoth: unknown;
      try {
        refFull.appendCommitment(PSR1_V1_BN254_FR_MODULUS);
      } catch (e) {
        refBoth = e;
      }
      expect((refBoth as ReferenceTreeRefusal).reason).to.equal(
        "NonCanonicalLeaf"
      );

      let refCapacity: unknown;
      try {
        refFull.appendCommitment(BOUNDARY_LEAF_C);
      } catch (e) {
        refCapacity = e;
      }
      expect((refCapacity as ReferenceTreeRefusal).reason).to.equal("TreeFull");
    });
  });

  // =========================================================================
  // T-29 .. T-31 — duplicates, doors, determinism
  // =========================================================================

  describe("T-29 — duplicate leaf semantics", () => {
    it("both appends SUCCEED at distinct positions and each verifies at its own", () => {
      const C = 0x0123456789abcdefn;
      const p2 = new Psr1V1CommitmentTree();
      const p1 = new ReferenceCommitmentTree();
      const i0 = p2.append(C);
      const i1 = p2.append(C);
      expect(p1.appendCommitment(C)).to.equal(i0);
      expect(p1.appendCommitment(C)).to.equal(i1);
      expect(i0).to.be.lessThan(i1);
      expect(p2.leafCount, "each consumes exactly one position").to.equal(2);

      const w0 = p2.membershipWitness(i0);
      const w1 = p2.membershipWitness(i1);
      for (let h = 0; h < 18; h++) {
        expect(w0.bits[h]).to.equal((i0 >> h) & 1);
        expect(w1.bits[h]).to.equal((i1 >> h) & 1);
      }
      expect(verifyMembership(C, i0, w0.siblings, p2.root())).to.equal(true);
      expect(verifyMembership(C, i1, w1.siblings, p2.root())).to.equal(true);
      expect(p1.currentRoot()).to.equal(p2.root());
    });

    it("no uniqueness rule exists anywhere — many duplicates are ordinary", () => {
      const p2 = new Psr1V1CommitmentTree();
      const C = 77n;
      for (let i = 0; i < 9; i++) {
        expect(p2.append(C)).to.equal(i);
      }
      expect(p2.leafCount).to.equal(9);
      for (let i = 0; i < 9; i++) {
        const w = p2.membershipWitness(i);
        expect(
          verifyMembership(C, i, w.siblings, p2.root()),
          `duplicate at ${i}`
        ).to.equal(true);
      }
    });
  });

  describe("T-30 — there is NO lookup-by-value door", () => {
    it("neither producer exports a by-commitment witness or index door", () => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const production = require("../lib/psr1/tree");
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const reference = require("./reference/psr1_v1/tree");

      const forbidden = [
        "getProofByCommitment",
        "indicesOfCommitment",
        "getIndicesOfCommitment",
        "proofByCommitment",
        "witnessByCommitment",
        "membershipWitnessByCommitment",
        "exportWitnessInputs",
        "findLeaf",
        "indexOfCommitment",
      ];
      for (const moduleObject of [production, reference]) {
        for (const name of Object.keys(moduleObject)) {
          expect(forbidden, `export ${name}`).to.not.include(name);
        }
      }

      const treeMethods = Object.getOwnPropertyNames(
        Psr1V1CommitmentTree.prototype
      );
      const refMethods = Object.getOwnPropertyNames(
        ReferenceCommitmentTree.prototype
      );
      for (const name of [...treeMethods, ...refMethods]) {
        expect(forbidden, `method ${name}`).to.not.include(name);
        expect(
          /by-?commitment|by-?value|by-?leaf-?value/i.test(name),
          `method ${name} must not be a by-value door`
        ).to.equal(false);
      }
    });

    it("a witness is obtainable ONLY through an index the caller already holds", () => {
      const p2 = new Psr1V1CommitmentTree();
      const index = p2.append(31337n);
      expect(typeof index).to.equal("number");
      expect(() => p2.membershipWitness(index)).to.not.throw();
    });
  });

  describe("T-31 — determinism and witness purity", () => {
    it("two independently built instances agree byte for byte", () => {
      const leaves = asymmetricLeaves(13);
      const a = new Psr1V1CommitmentTree();
      const b = new Psr1V1CommitmentTree();
      for (const leaf of leaves) a.append(leaf);
      for (const leaf of leaves) b.append(leaf);
      expect(levelStrings(a.frontierLevels())).to.deep.equal(
        levelStrings(b.frontierLevels())
      );
      expect(hex(a.root())).to.equal(hex(b.root()));
      for (let i = 0; i < leaves.length; i++) {
        expect(a.membershipWitness(i).siblings.map(hex)).to.deep.equal(
          b.membershipWitness(i).siblings.map(hex)
        );
      }
    });

    it("membershipWitness is a PURE read, in any order, any number of times", () => {
      const leaves = asymmetricLeaves(9);
      const tree = new Psr1V1CommitmentTree();
      for (const leaf of leaves) tree.append(leaf);
      const rootBefore = hex(tree.root());
      const levelsBefore = levelStrings(tree.frontierLevels());
      const first = leaves.map((_, i) =>
        tree.membershipWitness(i).siblings.map(hex).join(",")
      );

      const orders = [
        [8, 0, 4, 2, 6, 1, 7, 3, 5],
        [0, 1, 2, 3, 4, 5, 6, 7, 8],
      ];
      for (const order of orders) {
        for (const i of order) {
          expect(
            tree.membershipWitness(i).siblings.map(hex).join(","),
            `witness ${i} is stable`
          ).to.equal(first[i]);
        }
      }

      expect(hex(tree.root())).to.equal(rootBefore);
      expect(levelStrings(tree.frontierLevels())).to.deep.equal(levelsBefore);
      expect(tree.leafCount).to.equal(leaves.length);
    });
  });

  // =========================================================================
  // T-32 .. T-34, T-37 — isolation
  // =========================================================================

  describe("T-32 — the note tree is untouched, card TEST_GATE", () => {
    it("the default construction still yields depth 20 and EMPTY_SUBTREES[20]", () => {
      const legacy = new IncrementalMerkleTree();
      expect(legacy.depth).to.equal(20);
      expect(legacy.getRoot()).to.equal(EMPTY_SUBTREES[20]);
      expect(legacy.getLeafCount()).to.equal(0);
    });

    it("a single-leaf proof still has path_elements = EMPTY_SUBTREES[0..19]", () => {
      const legacy = new IncrementalMerkleTree();
      legacy.append(hex(123456789n));
      const proof = legacy.getProofByLeafIndex(0);
      expect(proof.path_elements_be_hex.length).to.equal(20);
      expect(proof.path_elements_be_hex).to.deep.equal(
        EMPTY_SUBTREES.slice(0, 20)
      );
      expect(proof.path_indices).to.deep.equal(new Array(20).fill(0));
    });

    it("an explicit legacy depth behaves as before, and the errors are unchanged", () => {
      expect(new IncrementalMerkleTree(20).depth).to.equal(20);
      expect(new IncrementalMerkleTree(10).getRoot()).to.equal(
        EMPTY_SUBTREES[10]
      );
      expect(() => new IncrementalMerkleTree(0)).to.throw(
        "IncrementalMerkleTree: depth must be in [1, 30]"
      );
      expect(() => new IncrementalMerkleTree(31)).to.throw(
        "IncrementalMerkleTree: depth must be in [1, 30]"
      );
      expect(() => new IncrementalMerkleTree(25)).to.throw(
        "IncrementalMerkleTree: EMPTY_SUBTREES has no entry for depth 25"
      );
      // The injected form validates against the injected table, same message.
      expect(
        () =>
          new IncrementalMerkleTree({
            depth: 19,
            emptySubtrees: psrEmptyTableHex,
          })
      ).to.throw(
        "IncrementalMerkleTree: EMPTY_SUBTREES has no entry for depth 19"
      );
    });

    it("the note-tree suite carries no PSR dependency", () => {
      // The card requires tests/zk_indexer_tree.ts unchanged and green. That it is
      // not in this batch's authorized set is asserted here as a standing boundary.
      const suite = path.join(REPO_ROOT, "tests", "zk_indexer_tree.ts");
      expect(fs.existsSync(suite)).to.equal(true);
      const source = fs.readFileSync(suite, "utf8");
      expect(source).to.not.include("psr1");
      expect(source).to.not.include("PSR1");
    });
  });

  describe("T-33 — no cross-tree contamination", () => {
    it("lib/psr1/** carries no incremental_tree specifier and no legacy constant", () => {
      const dir = path.join(REPO_ROOT, "lib", "psr1");
      for (const name of fs.readdirSync(dir)) {
        if (!name.endsWith(".ts")) continue;
        const source = fs.readFileSync(path.join(dir, name), "utf8");
        expect(source, `${name} imports the legacy tree`).to.not.include(
          "incremental_tree"
        );
        // Whole-identifier matches only: PSR1_V1_TREE_DEPTH and
        // PSR1_V1_TREE_CAPACITY are B04 numerals this batch is REQUIRED to consume,
        // and they are different identifiers from the legacy TREE_DEPTH.
        expect(
          /\bEMPTY_SUBTREES\b/.test(source),
          `${name} references the legacy empty table`
        ).to.equal(false);
        expect(
          /\bTREE_DEPTH\b/.test(source),
          `${name} references the legacy depth constant`
        ).to.equal(false);
      }
    });

    it("the PSR table and the legacy table share no entry", () => {
      const psr = computePsr1V1EmptyTable().map(hex);
      const legacy = new Set(EMPTY_SUBTREES);
      for (const entry of psr) {
        expect(legacy.has(entry)).to.equal(false);
      }
    });

    it("the legacy module gained no PSR import, constant or fixture reference", () => {
      const source = fs.readFileSync(
        path.join(REPO_ROOT, "lib", "zk_indexer", "incremental_tree.ts"),
        "utf8"
      );
      expect(source).to.not.include("lib/psr1");
      expect(source).to.not.include("psr1_");
      expect(source).to.not.include("tests/fixtures");
      expect(source).to.not.include("PSR1_V1_");
      // Every export it had, it still has.
      const kept = [
        "append",
        "getRoot",
        "getLeafCount",
        "getProofByLeafIndex",
        "getProofByCommitment",
        "exportWitnessInputs",
      ];
      for (const name of kept) {
        expect(source, `export ${name} removed`).to.include(name);
      }
    });
  });

  describe("T-34 — the isolation premises still hold for the new modules", () => {
    // B06 banned fs/path in every lib/psr1 module as a proxy for "no runtime fixture
    // dependency", exact while every module was pure computation. B10 made the proxy
    // stale for exactly two owners (PW-01, the B10 PW-01/PW-02 adjudication record,
    // matching NEM PREMISE-3): F-04 observes manifest and artifact bytes, and F-03
    // owns the prover's toolchain and scratch I/O. The rule is now this CLOSED table.
    // No other module may import the fs/path family, each owner holds exactly its
    // listed specifiers, and an entry its owner stopped using fails as stale. The
    // fixture rule still exempts no one.
    const PSR1_IO_OWNERS: ReadonlyMap<string, readonly string[]> = new Map([
      ["artifact_manifest.ts", ["fs"]],
      ["prover.ts", ["fs", "path"]],
    ]);

    /**
     * The fs/path-family specifiers a source imports, requires or loads, sorted.
     * The specifiers come from the AST; the pattern only classifies decoded text.
     */
    const ioImports = (source: string): string[] =>
      Array.from(
        new Set(
          moduleScan(source).specifiers.filter((s) =>
            /^(?:node:)?(?:fs|path)(?:\/|$)/.test(s)
          )
        )
      ).sort();

    /** Every breach of the owner table across a `file name -> source` map. */
    const ioOwnerViolations = (
      sources: ReadonlyMap<string, string>
    ): string[] => {
      const violations: string[] = [];
      for (const owner of PSR1_IO_OWNERS.keys()) {
        if (!sources.has(owner)) {
          violations.push(`${owner} is a named I/O owner but is absent`);
        }
      }
      for (const [name, source] of sources) {
        // A dependency the AST cannot read is never assumed to be harmless.
        const scan = moduleScan(source);
        if (!scan.parses) violations.push(`${name} does not parse`);
        if (scan.nonStatic) {
          violations.push(`${name} has a non-static module dependency`);
        }
        const allowed = PSR1_IO_OWNERS.get(name) ?? [];
        const actual = ioImports(source);
        for (const specifier of actual) {
          if (!allowed.includes(specifier)) {
            violations.push(`${name} imports ${specifier}`);
          }
        }
        for (const specifier of allowed) {
          if (!actual.includes(specifier)) {
            violations.push(`${name} no longer imports ${specifier}`);
          }
        }
      }
      return violations.sort();
    };

    it("lib/psr1/** imports nothing under tests/ and reads no fixture", () => {
      const dir = path.join(REPO_ROOT, "lib", "psr1");
      const sources = new Map<string, string>();
      for (const name of fs.readdirSync(dir)) {
        if (!name.endsWith(".ts")) continue;
        const source = fs.readFileSync(path.join(dir, name), "utf8");
        expect(source, `${name}`).to.not.include('from "tests/');
        expect(source, `${name}`).to.not.include("tests/reference/psr1_v1");
        expect(source, `${name}`).to.not.include("tests/fixtures/psr1");
        sources.set(name, source);
      }

      expect(ioOwnerViolations(sources)).to.deep.equal([]);
      expect(
        [...sources]
          .filter(([, source]) => ioImports(source).length > 0)
          .map(([name]) => name)
          .sort(),
        "the fs/path owner set is closed"
      ).to.deep.equal(["artifact_manifest.ts", "prover.ts"]);

      // The rule must bite. Each mutant is an in-memory copy of the real tree with
      // one edit; nothing on disk changes.
      const mutant = (
        name: string,
        edit: (source: string) => string
      ): Map<string, string> => {
        const before = sources.get(name);
        expect(before, `${name} exists`).to.be.a("string");
        const after = edit(before as string);
        expect(after, `the ${name} edit is a no-op`).to.not.equal(before);
        return new Map(sources).set(name, after);
      };
      const prepend =
        (line: string) =>
        (source: string): string =>
          `${line}\n${source}`;

      // A third owner, from any non-owner, in bare and node: forms.
      const nonOwners = [...sources.keys()].filter(
        (name) => !PSR1_IO_OWNERS.has(name)
      );
      expect(nonOwners).to.include.members([
        "witness.ts",
        "submission_core.ts",
        "attempt_lifecycle.ts",
        "rng.ts",
        "public_inputs.ts",
      ]);
      for (const name of nonOwners) {
        for (const specifier of ["fs", "node:fs", "path", "node:path"]) {
          expect(
            ioOwnerViolations(
              mutant(name, prepend(`import * as io from "${specifier}";`))
            ),
            `${name} + ${specifier}`
          ).to.deep.equal([`${name} imports ${specifier}`]);
        }
      }
      // Every import form, and a family subpath, reaches the rule.
      const forms: ReadonlyArray<readonly [string, string]> = [
        ['import { readFileSync } from "fs";', "fs"],
        ['const io = require("path");', "path"],
        ['export { join } from "node:path";', "node:path"],
        ['void import("node:fs");', "node:fs"],
        ['import { readFile } from "fs/promises";', "fs/promises"],
        // An escaped specifier is read as what it means, not as it is spelled.
        ['import fs from "node:\\u0066s";', "node:fs"],
        ['import * as p from "node:p\\x61th";', "node:path"],
        [
          'import { readFile } from "node:fs\\u002fpromises";',
          "node:fs/promises",
        ],
        // The forms a text scan could not see.
        ['void import("fs", { with: { type: "json" } });', "fs"],
        ["void import(`path`);", "path"],
        ['void import.defer("node:path");', "node:path"],
        ['import io = require("node:fs");', "node:fs"],
        ['export * from "path";', "path"],
        ['type Io = typeof import("fs");', "fs"],
        // A real load nested inside a path lookup is still a load.
        ['const at = require.resolve("x", require("fs"));', "fs"],
        ['const at = require["resolve"]("x", require("fs"));', "fs"],
        // A local `require` binds only its own scope; beside it, `require` is
        // still the loader.
        ['function g(require: () => void) {}\nconst io = require("fs");', "fs"],
      ];
      for (const [line, specifier] of forms) {
        expect(
          ioOwnerViolations(mutant("witness.ts", prepend(line))),
          line
        ).to.deep.equal([`witness.ts imports ${specifier}`]);
      }
      // A specifier that is not a literal is not evaluated, and fails closed, as
      // does any use of a loader holder: `require` or the module object.
      for (const line of [
        'void import("./" + name);',
        "void import(`./${name}`);",
        "const io = require(target);",
        'const io = require(("fs"));',
        'const io = require(require.resolve("fs"));',
        "const load = require;",
        '(0, require)("fs");',
        'module.require("fs");',
        'module["require"]("node:fs");',
        'module[`require`]("node:path");',
        'module[key]("fs");',
        'module.parent.require("fs");',
        "const { require: load } = module;",
        "{ const require = localLoader; }\nconst load = require;",
      ]) {
        expect(
          ioOwnerViolations(mutant("witness.ts", prepend(line))),
          line
        ).to.deep.equal(["witness.ts has a non-static module dependency"]);
      }
      expect(
        ioOwnerViolations(mutant("witness.ts", prepend("const = ;")))
      ).to.deep.equal(["witness.ts does not parse"]);
      // Text that only looks like a dependency is not one, a path lookup loads
      // nothing, a property merely NAMED `require`, or a computed member, on any
      // other object is not the loader, and neither is a local binding that
      // shadows `require`, `module` or `process`.
      for (const line of [
        "const note = 'import x from \"fs\";';",
        'const note = `import * as io from "node:path"; require("fs")`;',
        'const pattern = /require("fs")/;',
        '// import * as fs from "fs";',
        '/* const io = require("path"); */',
        'const at = require.resolve("snarkjs");',
        "const at = require.resolve(target);",
        'const at = require.resolve.paths("fs");',
        'const at = require.resolve("fs").length;',
        'const at = require["resolve"]("fs");',
        'const at = require[`resolve`]("fs");',
        'const at = require["resolve"].paths("fs");',
        'const at = require[`resolve`].paths("fs");',
        "const metadata = { require: false };",
        "interface Metadata { require: boolean; }",
        "const flag = metadata.require;",
        "class X { require = false; }",
        "type T = { require: string };",
        'plugin.require(); plugin["require"]();',
        "handler[key]();",
        "function f(module: { custom: boolean }) { return module.custom; }",
        "function g(require: () => void) { require(); }",
        "function h(process: { mainModule: unknown }) { return process.mainModule; }",
        "const fn = (module: { require(): void }) => module.require();",
        "{ const require = localLoader; require(); }",
      ]) {
        expect(
          ioOwnerViolations(mutant("witness.ts", prepend(line))),
          line
        ).to.deep.equal([]);
      }
      // An owner widens its family, leaves a stale entry, or vanishes.
      expect(
        ioOwnerViolations(
          mutant(
            "artifact_manifest.ts",
            prepend('import * as path from "path";')
          )
        )
      ).to.deep.equal(["artifact_manifest.ts imports path"]);
      expect(
        ioOwnerViolations(
          mutant("prover.ts", prepend('import { promises } from "node:fs";'))
        )
      ).to.deep.equal(["prover.ts imports node:fs"]);
      expect(
        ioOwnerViolations(
          mutant("prover.ts", (source) =>
            source.replace('import * as path from "path";', "")
          )
        )
      ).to.deep.equal(["prover.ts no longer imports path"]);
      const withoutF04 = new Map(sources);
      withoutF04.delete("artifact_manifest.ts");
      expect(ioOwnerViolations(withoutF04)).to.deep.equal([
        "artifact_manifest.ts is a named I/O owner but is absent",
      ]);
    });

    it("the reference tree imports nothing from lib/psr1 or production encoding", () => {
      // PREMISE-2 and the isolation guard both forbid the IMPORT EDGE, over
      // comment-masked source. Naming the production module in prose — to record
      // that this file was deliberately NOT written like it — is not an edge, and
      // the frozen gates mask it for exactly that reason.
      const source = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "tree.ts"),
        "utf8"
      );
      const edges = moduleScan(source).specifiers;
      expect(
        edges.length,
        "the reference tree must declare imports"
      ).to.be.greaterThan(0);
      for (const edge of edges) {
        expect(
          /lib\/psr1|zk_indexer\/poseidon|zk_indexer\/incremental_tree/.test(
            edge
          ),
          `the reference tree reaches production encoding through ${edge}`
        ).to.equal(false);
      }
      // Nor through a path literal, which is the other way to consume a target.
      const code = stripComments(source);
      expect(code).to.not.include("lib/psr1");
      expect(code).to.not.include("lib/zk_indexer/poseidon");
      expect(code).to.not.include("lib/zk_indexer/incremental_tree");
    });

    it("every module specifier in the new modules is a literal string", () => {
      const files = [
        "lib/psr1/tree.ts",
        "lib/psr1/empty_table.ts",
        "tests/reference/psr1_v1/tree.ts",
      ];
      for (const rel of files) {
        const scan = moduleScan(
          fs.readFileSync(path.join(REPO_ROOT, rel), "utf8")
        );
        // A computed specifier is read from the AST, so neither prose nor a string
        // that merely looks like an import can trip it, and no spelling hides one.
        expect(scan.parses, `${rel} does not parse`).to.equal(true);
        expect(scan.nonStatic, `${rel} computes a module specifier`).to.equal(
          false
        );
        // Every edge that IS present resolves to a literal string.
        const edges = scan.specifiers;
        expect(edges.length, `${rel} must declare imports`).to.be.greaterThan(
          0
        );
        for (const edge of edges) {
          expect(
            edge.length,
            `${rel} has an empty specifier`
          ).to.be.greaterThan(0);
        }
      }
    });
  });

  describe("T-37 — no B07 / B11 / B12 pull-forward", () => {
    it("the three producer sources carry no later-batch symbol", () => {
      const files = [
        "lib/psr1/tree.ts",
        "tests/reference/psr1_v1/tree.ts",
        "programs/shielded_pool_anchor/src/psr1_frontier.rs",
      ];
      const forbidden = [
        "SLOT_PAD",
        "C_PAD",
        "PAD_NULLIFIER",
        "BIND_FOLD",
        "TAG_PSR1_V1_TID",
        "allowed_roots",
        "allowedRoots",
        "root_ring",
        "rootRing",
        "shard_id",
        "shardId",
        "nullifier_marker",
        "MERGE_CAP",
        "ALL_ZERO_INACTIVE",
        "declare_id",
      ];
      for (const rel of files) {
        const source = fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
        for (const symbol of forbidden) {
          expect(source, `${rel} carries ${symbol}`).to.not.include(symbol);
        }
      }
    });

    it("the Rust module is reachable from no instruction handler", () => {
      const handlerDir = path.join(
        REPO_ROOT,
        "programs",
        "shielded_pool_anchor",
        "src",
        "instructions"
      );
      for (const name of fs.readdirSync(handlerDir)) {
        if (!name.endsWith(".rs")) continue;
        const source = fs.readFileSync(path.join(handlerDir, name), "utf8");
        expect(source, `${name} reaches psr1_frontier`).to.not.include(
          "psr1_frontier"
        );
      }
      const lib = fs.readFileSync(
        path.join(
          REPO_ROOT,
          "programs",
          "shielded_pool_anchor",
          "src",
          "lib.rs"
        ),
        "utf8"
      );
      // Declared privately, exactly like the other PSR conformance modules.
      expect(lib).to.include("mod psr1_frontier;");
      expect(lib).to.not.include("pub mod psr1_frontier;");
    });
  });

  // =========================================================================
  // T-38 — the test-only door is test-only and cannot fabricate state
  // =========================================================================

  describe("T-38 — the test-only reachable-state door", () => {
    it("(a) reachability — no module under lib, programs or scripts references it", () => {
      const productionMarker = "__psr1V1TestOnlyFrontierFromRepeatedLeafPrefix";
      const referenceMarker = "testOnlyFrontierFromRepeatedLeafPrefix";
      const definitionSite = path.join(REPO_ROOT, "lib", "psr1", "tree.ts");
      const offenders: string[] = [];

      const walk = (dir: string): void => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const child = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            if (entry.name === "node_modules" || entry.name === "target") {
              continue;
            }
            walk(child);
            continue;
          }
          if (!/\.(ts|rs|js)$/.test(entry.name)) continue;
          // The definition site itself is the one permitted occurrence.
          if (child === definitionSite) continue;
          const source = fs.readFileSync(child, "utf8");
          if (source.includes(productionMarker)) offenders.push(child);
          if (source.includes(referenceMarker)) {
            offenders.push(`${child} (reference door)`);
          }
        }
      };
      for (const root of ["lib", "programs", "scripts"]) {
        walk(path.join(REPO_ROOT, root));
      }
      expect(
        offenders,
        "a test-only door is reached from production"
      ).to.deep.equal([]);
    });

    it("(a) the Rust door is cfg(test) gated and absent from a non-test build", () => {
      const source = fs.readFileSync(
        path.join(
          REPO_ROOT,
          "programs",
          "shielded_pool_anchor",
          "src",
          "psr1_frontier.rs"
        ),
        "utf8"
      );
      const index = source.indexOf(
        "pub(crate) fn test_only_frontier_from_repeated_leaf_prefix"
      );
      expect(index, "the Rust door must exist").to.be.greaterThan(0);
      const preceding = source.slice(Math.max(0, index - 200), index);
      expect(preceding, "the door must be cfg(test) gated").to.include(
        "#[cfg(test)]"
      );
    });

    it("(b) no setter — the door accepts no level, flag, root, index or witness", () => {
      expect(__psr1V1TestOnlyFrontierFromRepeatedLeafPrefix.length).to.equal(2);
      expect(testOnlyFrontierFromRepeatedLeafPrefix.length).to.equal(2);
      // It constructs a fresh instance; it cannot mutate an existing tree.
      const existing = new Psr1V1CommitmentTree();
      existing.append(1n);
      const built = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(9n, 4);
      expect(built).to.not.equal(existing);
      expect(existing.leafCount, "the existing tree is untouched").to.equal(1);
      expect(built.leafCount).to.equal(4);
      // No production door on either producer takes a state value.
      const names = [
        ...Object.getOwnPropertyNames(Psr1V1CommitmentTree.prototype),
        ...Object.getOwnPropertyNames(ReferenceCommitmentTree.prototype),
      ];
      for (const name of names) {
        expect(
          /set(Level|Root|Index|Frontier|Occupancy|History)/i.test(name),
          `method ${name}`
        ).to.equal(false);
      }
    });

    it("(c) coherence — n > capacity, a non-canonical leaf and a non-integer n REFUSE", () => {
      expect(() =>
        __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(1n, 262145)
      ).to.throw(Psr1V1TreeRefusal);
      expect(() =>
        __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(1n, 4.5)
      ).to.throw(Psr1V1TreeRefusal);
      expect(() =>
        __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(1n, -1)
      ).to.throw(Psr1V1TreeRefusal);

      let caught: unknown;
      try {
        __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
          PSR1_V1_BN254_FR_MODULUS,
          4
        );
      } catch (e) {
        caught = e;
      }
      expect((caught as Psr1V1TreeRefusal).refusal).to.equal(
        "NonCanonicalLeaf"
      );

      // The state is DERIVED from (leaf, n), so an incoherent one is not expressible:
      // occupancy always matches the bit rule, whatever n is supplied.
      for (const n of [0, 1, 5, 17, 1023]) {
        const t = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(3n, n);
        const levels = t.frontierLevels();
        for (let h = 0; h < 19; h++) {
          expect(levels[h] !== undefined, `n=${n} level ${h}`).to.equal(
            ((n >> h) & 1) === 1
          );
        }
      }
    });

    it("(d) WHOLE-STATE agreement with ordinary appends, for small n", function () {
      this.timeout(1000000);
      const C = 0x424242424242n;
      const sample = new Set<number>();
      for (let n = 0; n <= 64; n++) sample.add(n);
      for (let k = 0; k <= 10; k++) {
        sample.add(1 << k);
        sample.add((1 << k) - 1);
      }

      const ordered = Array.from(sample).sort((a, b) => a - b);
      for (const n of ordered) {
        const door = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(C, n);
        const walked = new Psr1V1CommitmentTree();
        for (let i = 0; i < n; i++) walked.append(C);

        // all 19 level values AND all 19 occupancy flags
        expect(
          levelStrings(door.frontierLevels()),
          `n=${n} frontier`
        ).to.deep.equal(levelStrings(walked.frontierLevels()));
        // next index / leaf count
        expect(door.nextAppendIndex, `n=${n} index`).to.equal(
          walked.nextAppendIndex
        );
        expect(door.leafCount, `n=${n} count`).to.equal(walked.leafCount);
        // the root
        expect(hex(door.root()), `n=${n} root`).to.equal(hex(walked.root()));
        // The ACTUAL retained history: its length AND every entry, compared entry by
        // entry against the ordinary-append history. A door that retained n + 1
        // entries — by appending EMPTY[0], say — leaves a correct leaf count and
        // correct selected witnesses, so neither of those is used here.
        const doorHistory = productionInternals(door).history;
        const walkedHistory = productionInternals(walked).history;
        expect(doorHistory.length, `n=${n} door history length`).to.equal(n);
        expect(walkedHistory.length, `n=${n} walked history length`).to.equal(
          n
        );
        expect(
          historyRle(doorHistory),
          `n=${n} door vs walked history`
        ).to.equal(historyRle(walkedHistory));
        for (let i = 0; i < n; i++) {
          expect(doorHistory[i], `n=${n} door history[${i}]`).to.equal(C);
          expect(walkedHistory[i], `n=${n} walked history[${i}]`).to.equal(C);
        }
        // And the whole state, raw slots included, is byte-identical.
        expect(productionWholeState(door), `n=${n} P2 whole state`).to.equal(
          productionWholeState(walked)
        );

        // P1 INDEPENDENTLY: its own ordinary-append state and its own door state.
        const refDoor = testOnlyFrontierFromRepeatedLeafPrefix(C, n);
        const refWalked = new ReferenceCommitmentTree();
        for (let i = 0; i < n; i++) refWalked.appendCommitment(C);
        const refDoorRow = referenceInternals(refDoor).leaves;
        const refWalkedRow = referenceInternals(refWalked).leaves;
        expect(refDoorRow.length, `n=${n} P1 door row length`).to.equal(n);
        expect(refWalkedRow.length, `n=${n} P1 walked row length`).to.equal(n);
        for (let i = 0; i < n; i++) {
          expect(refDoorRow[i], `n=${n} P1 door row[${i}]`).to.equal(C);
          expect(refWalkedRow[i], `n=${n} P1 walked row[${i}]`).to.equal(C);
        }
        expect(referenceWholeState(refDoor), `n=${n} P1 whole state`).to.equal(
          referenceWholeState(refWalked)
        );
        expect(hex(refDoor.currentRoot()), `n=${n} P1 root`).to.equal(
          hex(door.root())
        );
      }
    });

    it("(e) no depth door — d stays 18 and the empty table stays the PSR table", () => {
      const door = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(11n, 7);
      expect(door.frontierLevels().length).to.equal(19);
      expect(door.membershipWitness(0).siblings.length).to.equal(18);
      // A tree of 7 copies has empty siblings above level 3, drawn from the PSR table.
      const table = computePsr1V1EmptyTable();
      const w = door.membershipWitness(0);
      expect(w.siblings[3]).to.equal(table[3]);
      expect(w.siblings[17]).to.equal(table[17]);
    });

    it("(f) ONE representation — the same reader serves door and append states", () => {
      const C = 991n;
      const n = 21;
      const door = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(C, n);
      const walked = new Psr1V1CommitmentTree();
      for (let i = 0; i < n; i++) walked.append(C);

      // FIRST the actual arrays, so a door holding n + 1 entries cannot reach the
      // witness comparison below and pass it on a correct-looking prefix.
      const doorHistory = productionInternals(door).history;
      const walkedHistory = productionInternals(walked).history;
      expect(doorHistory.length, "door history length").to.equal(n);
      expect(walkedHistory.length, "walked history length").to.equal(n);
      expect(historyRle(doorHistory)).to.equal(historyRle(walkedHistory));
      expect(productionWholeState(door)).to.equal(productionWholeState(walked));

      // THEN the one reader, on both states, position by position.
      for (let i = 0; i < n; i++) {
        const a = door.membershipWitness(i);
        const b = walked.membershipWitness(i);
        expect(a.siblings.map(hex), `position ${i}`).to.deep.equal(
          b.siblings.map(hex)
        );
        expect(a.bits, `digits ${i}`).to.deep.equal(b.bits);
        expect(hex(a.root)).to.equal(hex(b.root));
      }
      // No producer exposes a compressed-prefix field or a prefix/count pair.
      const sources = [
        fs.readFileSync(path.join(REPO_ROOT, "lib/psr1/tree.ts"), "utf8"),
        fs.readFileSync(
          path.join(REPO_ROOT, "tests/reference/psr1_v1/tree.ts"),
          "utf8"
        ),
        fs.readFileSync(
          path.join(
            REPO_ROOT,
            "programs/shielded_pool_anchor/src/psr1_frontier.rs"
          ),
          "utf8"
        ),
      ];
      const banned = [
        "prefix_count",
        "prefixCount",
        "prefix.count",
        "dual history",
        "alternate history",
        "compressedPrefix",
        "compressed_prefix",
      ];
      for (const source of sources) {
        for (const term of banned) {
          expect(source, `a second history shape named ${term}`).to.not.include(
            term
          );
        }
      }
    });
  });

  // =========================================================================
  // T-35 — the corpus. This is the ONLY place the committed artifact is read,
  // and it runs AFTER every live cross-producer comparison above.
  // =========================================================================

  describe("T-35 — corpus provenance and read direction", () => {
    // THE COMMITTED CORPUS IS NOT READ IN THIS FILE.
    //
    // Contract ordering is live computation, then structural cross-producer
    // agreement, then — only then — comparison against the committed artifact. P3
    // lives in another process and is only reached by tests/psr1_tree_rust_parity.ts,
    // so a corpus comparison made here could run before the tri-producer agreement
    // that licenses it. The comparison, the determinism check and the executable
    // non-oracle proof therefore live in that suite, after agreement has held.
    //
    // What remains here is the half that is about SOURCES rather than values: that no
    // producer can read the artifact at all, and that the closed B01 emitter was
    // neither reused nor extended to produce it.

    it("the corpus comparison is performed by the tri-producer suite, not here", () => {
      const self = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "psr1_tree.ts"),
        "utf8"
      );
      const corpusName = ["tree", "json"].join(".");
      // Precise: no read call in this suite may name the artifact, and no constant
      // may assemble its path. The needle is built at run time so this assertion's
      // own source cannot satisfy the search it performs.
      const readOfCorpus = new RegExp(
        `readFileSync\\s*\\([^)]*${corpusName.replace(".", "\\.")}`
      );
      expect(
        readOfCorpus.test(self),
        "this suite must not read the committed corpus"
      ).to.equal(false);
      expect(
        /const\s+CORPUS_PATH\b/.test(self),
        "this suite must not assemble the corpus path"
      ).to.equal(false);
      expect(
        self
          .split("\n")
          .filter((l) => l.includes(corpusName) && !l.trim().startsWith("//"))
          .length,
        "the artifact is named in this file only in prose"
      ).to.equal(0);
      const parity = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "psr1_tree_rust_parity.ts"),
        "utf8"
      );
      expect(parity, "the tri-producer suite owns the comparison").to.include(
        "after live tri-producer agreement"
      );
      expect(parity).to.include("CORPUS_PATH");
    });

    it("(c) no producer source carries the corpus path or reads a fixture", () => {
      const files = [
        "lib/psr1/tree.ts",
        "lib/psr1/empty_table.ts",
        "tests/reference/psr1_v1/tree.ts",
        "programs/shielded_pool_anchor/src/psr1_frontier.rs",
      ];
      const corpusName = ["tree", "json"].join(".");
      for (const rel of files) {
        const source = fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
        expect(source, `${rel} names the corpus`).to.not.include(corpusName);
        expect(source, `${rel} names the fixture tree`).to.not.include(
          "tests/fixtures"
        );
        expect(source, `${rel} reads a file`).to.not.include("readFileSync");
        expect(source).to.not.include("include_str!");
      }
    });

    it("(f) the closed B01 emitter is not edited, extended or reused", () => {
      const emitter = fs.readFileSync(
        path.join(REPO_ROOT, "tests/reference/psr1_v1/vector_emitter.ts"),
        "utf8"
      );
      const corpusName = ["tree", "json"].join(".");
      expect(emitter).to.not.include(corpusName);
      expect(emitter).to.not.include("CommitmentTree");
      expect(emitter).to.not.include("frontier");

      // Neither B06 suite imports it. The needle is assembled at run time so that
      // this assertion's own source cannot satisfy the search it performs, and so
      // that naming the emitter's path in order to read it is not mistaken for
      // importing it.
      const emitterModule = ["vector", "emitter"].join("_");
      const importEdge = new RegExp(
        `(?:from|require)\\s*\\(?\\s*["'][^"']*${emitterModule}[^"']*["']`
      );
      for (const rel of [
        "tests/psr1_tree.ts",
        "tests/psr1_tree_rust_parity.ts",
      ]) {
        const source = fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
        expect(
          importEdge.test(source),
          `${rel} must not import the closed B01 emitter`
        ).to.equal(false);
      }
    });

    it("the corpus does NOT backfill B03's unrealized candidates", () => {
      const dir = path.join(REPO_ROOT, "tests", "fixtures", "psr1", "v1");
      expect(fs.existsSync(path.join(dir, "negative.json"))).to.equal(false);
      expect(fs.existsSync(path.join(dir, "contract_encoding.json"))).to.equal(
        false
      );
      expect(fs.existsSync(path.join(dir, "README.md"))).to.equal(false);
    });
  });
});
