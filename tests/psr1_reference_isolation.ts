// PSR-1 Lite V1 — the reference-evaluator isolation boundary.
//
// NEM §14.2 requires the reference evaluator to be "explicitly non-production" and
// "NOT one of the artifacts whose correctness it tests". A convention cannot enforce
// that; this suite does, by refusing any actual dependency across the boundary in
// EITHER direction.
//
// If this fails, the conformance architecture has inverted: a production module has
// started taking its values from the thing that is supposed to be checking it, or
// the reference has started taking its values from a conformance target.
//
// WHAT COUNTS AS A VIOLATION
//   A LOAD-BEARING DEPENDENCY: an import, a re-export, a `require`, a dynamic
//   `import()`, or a non-comment path literal naming a forbidden module. A path
//   literal is checked conservatively — it is treated as a potential dependency
//   whether or not this suite can prove it reaches a runtime read.
//
// WHAT DOES NOT
//   PROSE. A comment that names a path — for example `hfold.ts` explaining that the
//   repository's canonical Fr string form matches `lib/zk_indexer/poseidon.ts` — is
//   documentation, not a dependency, and must not fail this guard. Comments are
//   therefore stripped before anything is checked.

import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";

/** Trees that are production or production-adjacent and must stay clean. */
const PRODUCTION_ROOTS = [
  "lib",
  "programs",
  "crates",
  "circuits",
  "scripts",
  "packages",
];

const SKIP_DIRECTORIES = new Set([
  "node_modules",
  "target",
  ".anchor",
  "dist",
  "build",
  "test-ledger",
]);

const SOURCE_EXTENSIONS = new Set([
  ".ts",
  ".js",
  ".mjs",
  ".cjs",
  ".rs",
  ".circom",
  ".sh",
  ".json",
]);

function walk(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (SKIP_DIRECTORIES.has(entry.name)) continue;
      walk(path.join(dir, entry.name), out);
    } else if (entry.isFile()) {
      if (SOURCE_EXTENSIONS.has(path.extname(entry.name)))
        out.push(path.join(dir, entry.name));
    }
  }
  return out;
}

/**
 * Remove comments while preserving string and template literals.
 *
 * This is what separates a dependency from a mention. `//` inside a string (a URL,
 * say) is not a comment; `//` outside one is. Shell files use `#`.
 */
function stripComments(src: string, ext: string): string {
  if (ext === ".json") return src;
  const hashComments = ext === ".sh";
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];

    // string / template literal — copy verbatim, honouring escapes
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

    if (!hashComments && c === "/" && next === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (!hashComments && c === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    if (hashComments && c === "#") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }

    out += c;
    i++;
  }
  return out;
}

/** Module specifiers reached by import / export-from / require / dynamic import. */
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

/** Every string literal in already-comment-stripped code. */
function stringLiterals(code: string): string[] {
  const out: string[] = [];
  const re = /["'`]([^"'`\n]*)["'`]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) out.push(m[1]);
  return out;
}

interface Analyzed {
  file: string;
  /** Import / require / dynamic-import specifiers. */
  specifiers: string[];
  /** Non-comment string literals. */
  literals: string[];
  /** Both, for checks that treat any of them as a potential dependency. */
  references: string[];
}

function analyze(files: string[]): Analyzed[] {
  return files.map((file) => {
    const code = stripComments(
      fs.readFileSync(file, "utf8"),
      path.extname(file)
    );
    const specifiers = moduleSpecifiers(code);
    const literals = stringLiterals(code);
    return {
      file,
      specifiers,
      literals,
      references: [...specifiers, ...literals],
    };
  });
}

function offendingReferences(
  analyzed: Analyzed[],
  refs: (a: Analyzed) => string[],
  forbidden: string[],
  allowed: string[] = []
): string[] {
  const offenders: string[] = [];
  for (const a of analyzed) {
    for (const ref of refs(a)) {
      if (allowed.some((ok) => ref.includes(ok))) continue;
      for (const f of forbidden) {
        if (ref.includes(f)) offenders.push(`${a.file} -> "${ref}"`);
      }
    }
  }
  return offenders;
}

describe("PSR-1 Lite V1 — reference evaluator isolation (B01)", function () {
  this.timeout(120000);

  const productionFiles = PRODUCTION_ROOTS.flatMap((r) => walk(r));
  const analyzedProduction = analyze(productionFiles);
  const referenceFiles = walk("tests/reference");
  const analyzedReference = analyze(referenceFiles);

  /**
   * Production encoding behaviour the reference must never consume. The frozen
   * IDENTITY REGISTRIES are expressly allowed: they carry numerals, not encoding
   * behaviour, and the reference consumes them as inputs.
   */
  const FORBIDDEN_PRODUCTION_ENCODING = [
    "lib/psr1",
    "lib/zk_prover",
    "lib/zk_indexer/poseidon",
    "lib/zk_indexer/incremental_tree",
    "lib/crypto",
  ];
  const ALLOWED_IDENTITY_REGISTRIES = [
    "psr1_identity_registry",
    "domain_tag_registry",
  ];

  it("finds production files to check (the guard is not vacuous)", () => {
    expect(productionFiles.length).to.be.greaterThan(50);
  });

  it("finds reference files to check (the guard is not vacuous)", () => {
    expect(referenceFiles.length).to.be.greaterThan(0);
  });

  // ── production -> reference ─────────────────────────────────────────────────

  it("no production module imports or requires tests/reference/", () => {
    const offenders = offendingReferences(
      analyzedProduction,
      (a) => a.specifiers,
      ["tests/reference", "reference/psr1_v1"]
    );
    expect(
      offenders,
      `production modules importing tests/reference/: ${offenders.join(", ")}`
    ).to.deep.equal([]);
  });

  it("no production module carries a tests/reference/ dependency or path literal", () => {
    const offenders = offendingReferences(
      analyzedProduction,
      (a) => a.references,
      ["tests/reference"]
    );
    expect(
      offenders,
      `production modules referencing tests/reference/: ${offenders.join(", ")}`
    ).to.deep.equal([]);
  });

  it("no production module carries a PSR-1 fixture-corpus dependency or path literal", () => {
    // The corpus is a comparison artifact for tests. A production module reading it
    // would make a test fixture load-bearing at runtime.
    const offenders = offendingReferences(
      analyzedProduction,
      (a) => a.references,
      ["tests/fixtures/psr1"]
    );
    expect(
      offenders,
      `production modules depending on the PSR-1 corpus: ${offenders.join(
        ", "
      )}`
    ).to.deep.equal([]);
  });

  // ── reference -> production (symmetric with the above) ──────────────────────

  it("the reference tree imports no production PSR encoding module", () => {
    const offenders = offendingReferences(
      analyzedReference,
      (a) => a.specifiers,
      FORBIDDEN_PRODUCTION_ENCODING,
      ALLOWED_IDENTITY_REGISTRIES
    );
    expect(
      offenders,
      `reference modules importing production encoding: ${offenders.join(", ")}`
    ).to.deep.equal([]);
  });

  it("the reference tree carries no production-encoding dependency or path literal", () => {
    // Symmetric with the production side: an import is not the only way to consume
    // a conformance target's material — a path literal such as
    // readFileSync("lib/zk_indexer/poseidon.ts") would do it too, so literals are
    // refused here as well.
    const offenders = offendingReferences(
      analyzedReference,
      (a) => a.references,
      FORBIDDEN_PRODUCTION_ENCODING,
      ALLOWED_IDENTITY_REGISTRIES
    );
    expect(
      offenders,
      `reference modules referencing production encoding: ${offenders.join(
        ", "
      )}`
    ).to.deep.equal([]);
  });

  // ── the guard's own correctness ─────────────────────────────────────────────

  it("prose that merely names a production path is not treated as a dependency", () => {
    // Guard the guard. hfold.ts documents the repository's canonical Fr string form
    // by naming lib/zk_indexer/poseidon.ts in a comment; that must remain legal, and
    // the checks above must be passing for the right reason rather than because the
    // mention is absent.
    const raw = fs.readFileSync("tests/reference/psr1_v1/hfold.ts", "utf8");
    expect(raw).to.contain("lib/zk_indexer/poseidon.ts");
    const stripped = stripComments(raw, ".ts");
    expect(stripped).to.not.contain("lib/zk_indexer/poseidon.ts");
  });

  it("a path literal outside a comment IS detected", () => {
    // The complement of the test above: prove the literal path is not being ignored
    // wholesale, so the symmetric checks cannot pass vacuously.
    const sample = 'const p = "lib/zk_indexer/poseidon.ts"; // a comment\n';
    const stripped = stripComments(sample, ".ts");
    expect(stringLiterals(stripped)).to.contain("lib/zk_indexer/poseidon.ts");
    expect(stripped).to.not.contain("a comment");
  });

  it("the reference tree declares itself non-production", () => {
    const readme = fs.readFileSync("tests/reference/psr1_v1/README.md", "utf8");
    expect(readme).to.contain("NOT production code");
    expect(readme).to.contain("NOT an authority");
  });

  it("nothing under tests/reference/ is registered as a mocha suite", () => {
    // package.json's test:zk-indexer is an explicit file list, not a glob. Nothing
    // under tests/reference/ may appear in it.
    const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
    const script: string = pkg.scripts["test:zk-indexer"];
    expect(script).to.not.contain("tests/reference");
  });
});
