// PSR-1 Lite V1 — B10 artifact identity: §34.3 AN-01 … AN-07, manifest consistency,
// §34.8 OW-1 … OW-6 and §34.10's manifest-side retention cases (plan entry F-10).
//
// RUNS WITHOUT KEY MATERIAL. Nothing here reads the ptau, the final zkey, the
// verification key, the R1CS or the wasm. Every recorded-versus-observed comparison runs
// against a few bytes of text written to a private temp directory, which are not, and do
// not imitate, any of those artifacts (VK-08). F-04's availability gate defaults to the
// recorded storage location when no path is given; every call here either passes an
// explicit path or first points HOME at a private temp directory (`withHome`), so the
// operator store is never touched.
//
// OWNER BOUNDARIES ARE TESTED AT THE OWNER. F-04 admits the manifest's SHAPE and refuses
// disagreement with the frozen identities it declares. The NEM release-record VALUE is
// F-05 P-15's (G1), not F-04's, so this suite asserts that F-04 ADMITS any well-formed
// NEM hash and that the value owner's comparison is exact equality against the sealed
// pin, which the trailer hash and a wrong hash both fail. P-GATE itself is not re-run.
//
// CONTINUITY IS PINNED TO THE ACCEPTED LINEAGE. The circuit digest has a code owner
// (F-04) and is compared against it and against the file's own bytes. The R1CS, wasm,
// ptau, zkey and VK digests have no code owner; F-08 is their record. They are pinned
// here to the values the corrected P-GATE PASS (report 4e8595a1…) and the F-07 final
// acceptance (8363ff3e…) authenticated, so a silent edit to F-08 fails this suite.

import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as ts from "typescript";

import {
  PSR1_LITE_V1_AUDIT_STATUS,
  PSR1_LITE_V1_CIRCOMLIB_VERSION,
  PSR1_LITE_V1_CIRCOM_VERSION,
  PSR1_LITE_V1_CIRCUIT_NAME,
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256,
  PSR1_LITE_V1_DEPLOYMENT_SCOPE,
  PSR1_LITE_V1_GENERATOR_TOOL,
  PSR1_LITE_V1_MANIFEST_PATH,
  PSR1_LITE_V1_MANIFEST_SCHEMA_VERSION,
  PSR1_LITE_V1_MIN_PTAU_CAPACITY,
  PSR1_LITE_V1_PROOF_ENCODING,
  PSR1_LITE_V1_R1CS_SHAPE,
  PSR1_LITE_V1_RELATION_IDENTIFIER,
  PSR1_LITE_V1_REQUIRED_ARTIFACTS,
  PSR1_LITE_V1_RETRY_POLICY,
  PSR1_LITE_V1_RUST_MODULE,
  PSR1_LITE_V1_SNARKJS_VERSION,
  PSR1_LITE_V1_TRANSCRIPTION_GENERATOR,
  Psr1ArtifactManifest,
  Psr1ManifestError,
  Psr1ManifestRefusal,
  assertPsr1ActiveProvingKeyUsable,
  assertPsr1ArtifactDigestsPartial,
  assertPsr1FullArtifactSetDigests,
  comparePsr1ArtifactDigestsPartial,
  inspectPsr1ProvingKey,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
  validatePsr1ArtifactManifest,
} from "../lib/psr1/artifact_manifest";
import { PSR1_LITE_V1_PUBLIC_INPUTS_ORDER } from "../lib/zk_prover/public_inputs";
import {
  PSR1_LITE_V1_PUBLIC_INPUT_COUNT,
  PSR1_LITE_V1_VK_IC_LENGTH,
} from "../lib/zk_prover/vk_parser";
import { encodeSnarkjsGroth16Proof } from "../lib/zk_prover/proof_encoder";
import { PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION } from "../lib/psr1/submission_core";
import {
  PSR1_WITNESS_BUILDER_VERSION,
  Psr1TransitionIntent,
  constructNewAttempt,
} from "../lib/psr1/witness";
import { Psr1ProverError, proveNewAttempt } from "../lib/psr1/prover";
import * as PROVER from "../lib/psr1/prover";
import * as LIFECYCLE from "../lib/psr1/attempt_lifecycle";
import * as WITNESS from "../lib/psr1/witness";
import { initPsr1Delivery } from "../lib/psr1/delivery";
import { PSR1_LITE_V1_NEM_SHA256 } from "../lib/zk_indexer/psr1_identity_registry";

const REPO_ROOT = path.resolve(__dirname, "..");
const rel = (...p: string[]): string => path.join(REPO_ROOT, ...p);
const MANIFEST_ABS = rel(PSR1_LITE_V1_MANIFEST_PATH);
const CIRCUIT_ABS = rel(PSR1_LITE_V1_CIRCUIT_SOURCE_PATH);
const F07_ABS = rel(PSR1_LITE_V1_RUST_MODULE);
const F05_ABS = rel("scripts", "psr1_artifact_preflight.ts");
const RUST_NEM_PIN_ABS = rel(
  "programs",
  "shielded_pool_anchor",
  "src",
  "psr1_identity.rs"
);

// ── The accepted lineage, stated HERE ─────────────────────────────────────────

const PINNED_SCHEMA_VERSION = "2";
const PINNED_CIRCUIT_SHA256 =
  "92400e2a9ef1d51cefca231fffa72c46ef541d754f96c2552047dd1b70f38d2b";
/** NEM complete-file SHA-256: the G1 release-record value (P-15/G1 authority). */
const PINNED_NEM_SHA256 =
  "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf";
/** NEM §18 trailer hash: internal version evidence, NOT the release-record value. */
const PINNED_NEM_TRAILER_SHA256 =
  "0246a51b73686e039d8b581e6b4b7f7ac7719346ebf91222bd211225f779bc7d";
const PINNED_R1CS_SHA256 =
  "fc20609551957ce38f8109494ff364b4e86c34170f7e07afa2a66be12a376dd5";
const PINNED_WASM_SHA256 =
  "500e7881ce99c41912b4a6a7cc37dadc599ddaa528b85397dff3158300d89bd6";
const PINNED_PTAU_SHA256 =
  "2e19976a097b760afa6da87f249d58eecc33de9d70b08d3f338f267cd2cff5b7";
const PINNED_ZKEY_SHA256 =
  "7a00019ad39fe2c026b5dec557dfd6193de44b63ae978f8a5d5e865d283a1f3a";
const PINNED_VK_SHA256 =
  "334969957f6a6d19578c0ee0619fa70d88aad6ad2f560737b224035150fdc31e";
const PINNED_PTAU_CAPACITY = 65536;
const PINNED_CONSTRAINTS = 46953;
const PINNED_ORDER = ["BIND"];
const PINNED_RETRY_POLICY = "POLICY_C";
const PINNED_PROOF_ENCODING = "groth16-solana-0.2.0/a-negated/fq2-imag-first";

const BN254_FQ =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;

/** The closed §36 plan's B10 PRODUCTION modules (F-01..F-04, F-11, F-14..F-17). */
const B10_PRODUCTION_MODULES = [
  "lib/psr1/witness.ts",
  "lib/psr1/public_inputs.ts",
  "lib/psr1/prover.ts",
  "lib/psr1/artifact_manifest.ts",
  "lib/psr1/submission_core.ts",
  "lib/psr1/attempt_lifecycle.ts",
  "lib/psr1/rng.ts",
  "lib/zk_prover/vk_parser.ts",
  "lib/zk_prover/public_inputs.ts",
];

/** Every source/test path of the closed eighteen-entry plan (F-12 is two files). */
const B10_PLAN_PATHS = [
  ...B10_PRODUCTION_MODULES,
  "scripts/psr1_artifact_preflight.ts",
  "scripts/generate_rust_vk_psr1_lite_v1.ts",
  PSR1_LITE_V1_RUST_MODULE,
  PSR1_LITE_V1_MANIFEST_PATH,
  "tests/psr1_witness_builder.ts",
  "tests/psr1_artifact_identity.ts",
  "tests/psr1_retry_hybrid.ts",
  "tests/psr1_rng.ts",
  "package.json",
  "package-lock.json",
];

// ── Helpers ───────────────────────────────────────────────────────────────────

function canonicalRaw(): Record<string, any> {
  return JSON.parse(fs.readFileSync(MANIFEST_ABS, "utf8"));
}

function manifestRefusal(fn: () => unknown): Psr1ManifestError {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof Psr1ManifestError) return e;
    throw new Error(
      `expected a Psr1ManifestError, got ${
        e instanceof Error ? `${e.name}: ${e.message}` : String(e)
      }`
    );
  }
  throw new Error("expected a Psr1ManifestError, but the call succeeded");
}

function expectManifestRefusal(
  mutate: (raw: Record<string, any>) => void,
  cause: Psr1ManifestRefusal,
  what: string
): Psr1ManifestError {
  const raw = canonicalRaw();
  mutate(raw);
  const err = manifestRefusal(() => validatePsr1ArtifactManifest(raw));
  expect(err.cause, `${what}: ${err.message}`).to.equal(cause);
  return err;
}

function sha256File(p: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function withTemp<T>(fn: (dir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "psr1-f10-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Run `fn` with HOME set to `home`, restoring the caller's HOME however it exits.
 *
 * F-04 resolves a recorded `~/` through `os.homedir()`, which reads HOME. The redirect
 * is asserted before `fn` runs, so a default lookup can never reach the real store.
 */
function withHome<T>(home: string, fn: () => T): T {
  const saved = process.env.HOME;
  process.env.HOME = home;
  try {
    expect(os.homedir()).to.equal(home);
    return fn();
  } finally {
    if (saved === undefined) delete process.env.HOME;
    else process.env.HOME = saved;
  }
}

/** The recorded `~/` location's path segments beneath the home directory. */
function homeRelativeSegments(recorded: string): string[] {
  expect(recorded.startsWith("~/"), recorded).to.equal(true);
  return recorded.slice(2).split("/");
}

/** A few bytes of text that are not an artifact of any kind. */
function standIn(dir: string, name: string): string {
  const p = path.join(dir, name);
  fs.writeFileSync(p, `unrelated bytes: ${name}\n`, { mode: 0o600 });
  return p;
}

function sourceFile(abs: string): ts.SourceFile {
  return ts.createSourceFile(
    abs,
    fs.readFileSync(abs, "utf8"),
    ts.ScriptTarget.ES2020,
    true
  );
}

function codeOnly(abs: string): string {
  return ts.createPrinter({ removeComments: true }).printFile(sourceFile(abs));
}

function tsFilesUnder(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      if (ent.name === "node_modules" || ent.name.startsWith(".")) continue;
      const p = path.join(d, ent.name);
      if (ent.isDirectory()) walk(p);
      else if (ent.isFile() && p.endsWith(".ts")) out.push(p);
    }
  };
  walk(dir);
  return out.sort();
}

/** Relative import specifiers of a module, resolved to repository paths. */
function relativeImports(abs: string): string[] {
  const out: string[] = [];
  sourceFile(abs).statements.forEach((st) => {
    if (!ts.isImportDeclaration(st) && !ts.isExportDeclaration(st)) return;
    const spec = st.moduleSpecifier;
    if (spec === undefined || !ts.isStringLiteral(spec)) return;
    if (!spec.text.startsWith(".")) return;
    const base = path.resolve(path.dirname(abs), spec.text);
    for (const cand of [`${base}.ts`, path.join(base, "index.ts")])
      if (fs.existsSync(cand)) {
        out.push(cand);
        return;
      }
  });
  return out;
}

function importClosure(abs: string): Set<string> {
  const seen = new Set<string>();
  const stack = [abs];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (seen.has(cur)) continue;
    seen.add(cur);
    relativeImports(cur).forEach((n) => stack.push(n));
  }
  return seen;
}

/** Variable declarations of `name` anywhere in a file. */
function declarationsOf(abs: string, name: string): number {
  let n = 0;
  const visit = (x: ts.Node): void => {
    if (
      ts.isVariableDeclaration(x) &&
      ts.isIdentifier(x.name) &&
      x.name.text === name
    )
      n += 1;
    ts.forEachChild(x, visit);
  };
  visit(sourceFile(abs));
  return n;
}

// Scan tokens ASSEMBLED FROM FRAGMENTS so this file cannot match itself (the same
// device `tests/psr1_nem_gate.ts` and F-05 use).
const REMOVED_PROVE_SCRIPT = "psr1" + "_prove";

/** A SAT intent, for the WG-BIND prover cases. Imported lazily after curve init. */
function satIntent(): Psr1TransitionIntent {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const REF = require("./reference/psr1_v1/relation");
  const w = REF.referenceBuildRelationWitness(
    REF.referenceRelationPlan("SV-01")
  );
  const at = (s: string): bigint =>
    w.leaves[REF.REFERENCE_RELATION_LEAF_ORDER.indexOf(s)];
  return {
    b03: at("B03"),
    b04: at("B04"),
    ownerSecret: w.sk,
    inputs: [],
    outputs: [],
    domainLeg: {
      active: w.effectLeg === 1,
      legDomain: w.legDomain,
      admitted: w.admitted,
      settled: w.settled,
      interfaceId: w.interfaceId,
    },
    wLo: w.wLo,
    wHi: w.wHi,
    b21: w.b21,
    b17: w.b17,
    b18: w.b18,
  };
}

// ─────────────────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B10 artifact identity (F-10)", function () {
  this.timeout(600000);

  let manifest: Psr1ArtifactManifest;

  before(async function () {
    await initPsr1Delivery();
    manifest = loadPsr1ArtifactManifest(MANIFEST_ABS);
  });

  describe("§31 manifest consistency — the canonical F-08", () => {
    it("F-08 loads, and every admitted field is exactly the recorded one", () => {
      const raw = canonicalRaw();
      expect(Object.keys(manifest).sort()).to.deep.equal(
        Object.keys(raw).sort()
      );
      for (const [k, v] of Object.entries(raw))
        expect(
          (manifest as unknown as Record<string, unknown>)[k],
          k
        ).to.deep.equal(v);
      expect(Object.isFrozen(manifest)).to.equal(true);
      expect(validatePsr1ArtifactManifest(raw)).to.deep.equal(manifest);
    });

    it('schema_version remains "2", from its single declaration', () => {
      expect(manifest.schema_version).to.equal(PINNED_SCHEMA_VERSION);
      expect(PSR1_LITE_V1_MANIFEST_SCHEMA_VERSION).to.equal(
        PINNED_SCHEMA_VERSION
      );
      for (const bad of ["1", "3", "2.0"])
        expectManifestRefusal(
          (r) => (r.schema_version = bad),
          "MANIFEST_IDENTITY",
          `schema ${bad}`
        );
      expectManifestRefusal(
        (r) => (r.schema_version = 2),
        "MANIFEST_SHAPE",
        "number"
      );
    });

    it("the frozen identity fields equal their single F-04 owners, and only those", () => {
      const frozen: [string, unknown][] = [
        ["circuit", PSR1_LITE_V1_CIRCUIT_NAME],
        ["relation_identifier", PSR1_LITE_V1_RELATION_IDENTIFIER],
        ["audit_status", PSR1_LITE_V1_AUDIT_STATUS],
        ["deployment_scope", PSR1_LITE_V1_DEPLOYMENT_SCOPE],
        ["circom_version", PSR1_LITE_V1_CIRCOM_VERSION],
        ["circomlib_version", PSR1_LITE_V1_CIRCOMLIB_VERSION],
        ["snarkjs_version", PSR1_LITE_V1_SNARKJS_VERSION],
        ["proof_encoding", PSR1_LITE_V1_PROOF_ENCODING],
        ["retry_policy", PSR1_LITE_V1_RETRY_POLICY],
        ["rust_module", PSR1_LITE_V1_RUST_MODULE],
        ["transcription_generator", PSR1_LITE_V1_TRANSCRIPTION_GENERATOR],
        ["generator_tool", PSR1_LITE_V1_GENERATOR_TOOL],
      ];
      for (const [k, owner] of frozen) {
        expect((manifest as unknown as Record<string, unknown>)[k], k).to.equal(
          owner
        );
        expectManifestRefusal(
          (r) => (r[k] = `${String(owner)}-drift`),
          "MANIFEST_IDENTITY",
          k
        );
      }
      // The promoted-trust labels in particular.
      expectManifestRefusal(
        (r) => (r.audit_status = "audited"),
        "MANIFEST_IDENTITY",
        "audited"
      );
      expectManifestRefusal(
        (r) => (r.deployment_scope = "mainnet"),
        "MANIFEST_IDENTITY",
        "mainnet"
      );
      // Tool pins take no range.
      expectManifestRefusal(
        (r) => (r.snarkjs_version = "^0.7.6"),
        "MANIFEST_IDENTITY",
        "snarkjs range"
      );
      expectManifestRefusal(
        (r) => (r.circom_version = "2.1.7"),
        "MANIFEST_IDENTITY",
        "circom"
      );
      // Descriptive provenance fields are shape-admitted only.
      const raw = canonicalRaw();
      raw.status = "some other operator label";
      expect(validatePsr1ArtifactManifest(raw).status).to.equal(raw.status);
    });

    it("the encoding versions come from the frozen registry", () => {
      expect(manifest.contract_encoding_version_b01).to.equal(1);
      expect(manifest.relation_encoding_version_b02).to.equal(2);
      expectManifestRefusal(
        (r) => (r.contract_encoding_version_b01 = 2),
        "MANIFEST_IDENTITY",
        "b01"
      );
      expectManifestRefusal(
        (r) => (r.relation_encoding_version_b02 = 1),
        "MANIFEST_IDENTITY",
        "b02"
      );
      expectManifestRefusal(
        (r) => (r.relation_encoding_version_b02 = "2"),
        "MANIFEST_SHAPE",
        "b02 string"
      );
    });

    it("every required field is required: a missing one is MANIFEST_SHAPE", () => {
      const keys = Object.keys(canonicalRaw());
      expect(keys).to.not.include("generated_at");
      for (const k of keys)
        expectManifestRefusal(
          (r) => delete r[k],
          "MANIFEST_SHAPE",
          `missing ${k}`
        );
      for (const k of Object.keys(PSR1_LITE_V1_R1CS_SHAPE))
        expectManifestRefusal(
          (r) => delete r.r1cs_shape[k],
          "MANIFEST_SHAPE",
          `missing r1cs_shape.${k}`
        );
    });

    it("an unknown, symbol-keyed or accessor field is refused, never ignored", () => {
      expectManifestRefusal(
        (r) => (r.extra = "x"),
        "MANIFEST_UNKNOWN_KEY",
        "extra"
      );
      expectManifestRefusal(
        (r) => (r.nem_trailer_sha256 = PINNED_NEM_TRAILER_SHA256),
        "MANIFEST_UNKNOWN_KEY",
        "a stale alternate NEM field"
      );
      expectManifestRefusal(
        (r) => (r.r1cs_shape.extra = 1),
        "MANIFEST_UNKNOWN_KEY",
        "nested extra"
      );
      expectManifestRefusal(
        (r) => (r[Symbol("side") as unknown as string] = 1),
        "MANIFEST_UNKNOWN_KEY",
        "symbol"
      );
      expectManifestRefusal(
        (r) => {
          const v = r.retry_policy;
          delete r.retry_policy;
          Object.defineProperty(r, "retry_policy", {
            get: () => v,
            enumerable: true,
          });
        },
        "MANIFEST_UNKNOWN_KEY",
        "accessor"
      );
      expectManifestRefusal(
        (r) => ((r.public_inputs_order as any).extra = "x"),
        "MANIFEST_UNKNOWN_KEY",
        "named prop on the order array"
      );
      expect(() => validatePsr1ArtifactManifest(null)).to.throw(
        Psr1ManifestError
      );
      expect(() => validatePsr1ArtifactManifest([])).to.throw(
        Psr1ManifestError
      );
    });

    it("generated_at is permitted and is excluded from semantic identity", () => {
      const raw = canonicalRaw();
      raw.generated_at = "2026-09-29T00:00:00Z";
      const withStamp = validatePsr1ArtifactManifest(raw);
      expect(withStamp.generated_at).to.equal(raw.generated_at);
      expect(psr1ArtifactIdentityFromManifest(withStamp)).to.deep.equal(
        psr1ArtifactIdentityFromManifest(manifest)
      );
    });

    it("a malformed digest is refused by shape, in every digest field", () => {
      const fields = [
        "nem_hash_sha256",
        "circuit_source_hash_sha256",
        "wasm_hash_sha256",
        "r1cs_hash_sha256",
        "ptau_hash_sha256",
        "proving_key_hash_sha256",
        "verification_key_hash_sha256",
      ];
      for (const f of fields) {
        const good: string = canonicalRaw()[f];
        for (const bad of [
          good.toUpperCase(),
          good.slice(1),
          `${good}0`,
          `${good.slice(1)}g`,
          "",
          `0x${good.slice(2)}`,
        ])
          expectManifestRefusal(
            (r) => (r[f] = bad),
            "MANIFEST_SHAPE",
            `${f}=${bad}`
          );
        expectManifestRefusal(
          (r) => (r[f] = 1),
          "MANIFEST_SHAPE",
          `${f} number`
        );
      }
      expectManifestRefusal(
        (r) =>
          (r.phase2_contribution_hash = r.phase2_contribution_hash.slice(2)),
        "MANIFEST_SHAPE",
        "contribution width"
      );
    });
  });

  describe("NEM release record (G1) — F-04 shape, F-05 value", () => {
    it("the canonical complete-file NEM hash is recorded, and equals every pin", () => {
      expect(manifest.nem_hash_sha256).to.equal(PINNED_NEM_SHA256);
      expect(PSR1_LITE_V1_NEM_SHA256).to.equal(PINNED_NEM_SHA256);
      const rust = fs.readFileSync(RUST_NEM_PIN_ABS, "utf8");
      const rustPins = Array.from(
        rust.matchAll(
          /\bpub\s+const\s+PSR1_LITE_V1_NEM_SHA256\s*:\s*&str\s*=\s*"([^"]*)"\s*;/g
        )
      ).map((m) => m[1]);
      expect(rustPins).to.deep.equal([PINNED_NEM_SHA256]);
      // F-05's sealed value, read from its own source text.
      const f05 = fs.readFileSync(F05_ABS, "utf8");
      const sealed =
        /const NEM_SHA256_CONTRACT: string =\s*"([0-9a-f]{64})"/.exec(f05);
      expect(sealed?.[1]).to.equal(PINNED_NEM_SHA256);
    });

    it("F-04 requires the field and admits it by shape only", () => {
      expectManifestRefusal(
        (r) => delete r.nem_hash_sha256,
        "MANIFEST_SHAPE",
        "missing"
      );
      // A well-formed but wrong value — the trailer hash, or a one-digit change — is
      // ADMITTED by F-04, which verifies shape. Refusing it is not F-04's job.
      for (const wellFormed of [
        PINNED_NEM_TRAILER_SHA256,
        `${PINNED_NEM_SHA256.slice(0, 63)}e`,
        "0".repeat(64),
      ]) {
        const raw = canonicalRaw();
        raw.nem_hash_sha256 = wellFormed;
        expect(validatePsr1ArtifactManifest(raw).nem_hash_sha256).to.equal(
          wellFormed
        );
      }
    });

    it("the value owner accepts only the complete-file hash: never the trailer hash", () => {
      // F-05 P-15 G1 compares the recorded value by EXACT equality against its sealed
      // value, the TypeScript pin and the Rust pin. Its comparator is not exported and
      // P-GATE is not re-run here, so the comparison itself is asserted structurally
      // and the values are asserted directly.
      const sf = sourceFile(F05_ABS);
      const fn = sf.statements.find(
        (s): s is ts.FunctionDeclaration =>
          ts.isFunctionDeclaration(s) &&
          s.name?.text === "nemReleaseRecordProblems"
      );
      expect(fn, "F-05 nemReleaseRecordProblems").to.not.equal(undefined);
      const body = fn!.getText();
      expect(body).to.include("recorded !== sealed");
      expect(body).to.include("recorded !== typescriptPin");
      expect(body).to.include("recorded !== rustPin");
      expect(PINNED_NEM_TRAILER_SHA256).to.not.equal(PINNED_NEM_SHA256);
      expect(PINNED_NEM_TRAILER_SHA256).to.not.equal(PSR1_LITE_V1_NEM_SHA256);
      expect(manifest.nem_hash_sha256).to.not.equal(PINNED_NEM_TRAILER_SHA256);
    });
  });

  describe("artifact digest continuity with the accepted lineage", () => {
    it("the circuit digest is the F-04 constant and the file's own bytes", () => {
      expect(manifest.circuit_source_hash_sha256).to.equal(
        PINNED_CIRCUIT_SHA256
      );
      expect(PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256).to.equal(
        PINNED_CIRCUIT_SHA256
      );
      expect(sha256File(CIRCUIT_ABS)).to.equal(PINNED_CIRCUIT_SHA256);
      expectManifestRefusal(
        (r) => (r.circuit_source_hash_sha256 = "a".repeat(64)),
        "MANIFEST_IDENTITY",
        "another circuit"
      );
    });

    it("R1CS, wasm, ptau, zkey and VK digests are the P-GATE-accepted ones", () => {
      expect(manifest.r1cs_hash_sha256).to.equal(PINNED_R1CS_SHA256);
      expect(manifest.wasm_hash_sha256).to.equal(PINNED_WASM_SHA256);
      expect(manifest.ptau_hash_sha256).to.equal(PINNED_PTAU_SHA256);
      expect(manifest.proving_key_hash_sha256).to.equal(PINNED_ZKEY_SHA256);
      expect(manifest.verification_key_hash_sha256).to.equal(PINNED_VK_SHA256);
      expect(manifest.phase2_contribution_hash).to.match(/^[0-9a-f]{128}$/);
      expect(psr1ArtifactIdentityFromManifest(manifest)).to.deep.equal({
        r1csHashSha256: PINNED_R1CS_SHA256,
        wasmHashSha256: PINNED_WASM_SHA256,
        provingKeyHashSha256: PINNED_ZKEY_SHA256,
        verificationKeyHashSha256: PINNED_VK_SHA256,
        witnessBuilderVersion: PSR1_WITNESS_BUILDER_VERSION,
        manifestSchemaVersion: PINNED_SCHEMA_VERSION,
        snarkjsVersion: PSR1_LITE_V1_SNARKJS_VERSION,
      });
    });

    it("the VK digest and shape agree with the committed F-07 module", () => {
      const f07 = fs.readFileSync(F07_ABS, "utf8");
      const header = /\/\/ VK sha256: ([0-9a-f]{64})/.exec(f07);
      expect(header?.[1]).to.equal(manifest.verification_key_hash_sha256);
      const ic = /static PSR1_LITE_V1_VK_IC: \[\[u8; 64\]; (\d+)\]/.exec(f07);
      expect(Number(ic?.[1])).to.equal(manifest.vk_ic_length);
      expect(/nr_pubinputs: (\d+),/.exec(f07)?.[1]).to.equal(
        String(PSR1_LITE_V1_VK_IC_LENGTH)
      );
      expect(manifest.vk_ic_length).to.equal(PSR1_LITE_V1_VK_IC_LENGTH);
      expect(PSR1_LITE_V1_VK_IC_LENGTH).to.equal(
        PSR1_LITE_V1_PUBLIC_INPUT_COUNT + 1
      );
      expect(PSR1_LITE_V1_PUBLIC_INPUT_COUNT).to.equal(PINNED_ORDER.length);
      expectManifestRefusal(
        (r) => (r.vk_ic_length = 3),
        "MANIFEST_IDENTITY",
        "IC 3"
      );
      expect(f07).to.include("Public input order (locked): [BIND]");
    });

    it("the ptau record is the admitted power-16 dev ptau and its capacity holds", () => {
      expect(manifest.ptau_capacity_class).to.equal(PINNED_PTAU_CAPACITY);
      expect(PSR1_LITE_V1_MIN_PTAU_CAPACITY).to.equal(PINNED_PTAU_CAPACITY);
      expect(
        manifest.ptau_capacity_class >= manifest.r1cs_shape.constraints
      ).to.equal(true);
      expect(manifest.r1cs_shape.constraints).to.equal(PINNED_CONSTRAINTS);
      expect(manifest.ptau_identity).to.include("pot16");
      expect(manifest.ptau_identity).to.include("65536");
      expect(manifest.ptau_identity).to.include("bn128");
      expect(manifest.ptau_source).to.include("DEV-ONLY");
      expect(manifest.ptau_source).to.include("NON-PROMOTABLE");
      expect(manifest.ptau_source).to.include(
        path.basename(manifest.ptau_identity.split(";")[0])
      );
    });

    it("the final zkey path is the §32 store shape keyed by the VK digest", () => {
      // F-08 records the store home-relative (§27.2 ZK-R1, §32). Its absolute form is
      // read through F-04's own resolution, under a private temp HOME holding no key.
      const segments = homeRelativeSegments(
        manifest.proving_key_storage_location
      );
      expect(
        segments.every((s) => s !== "" && s !== "." && s !== ".."),
        "the record stays beneath the home directory"
      ).to.equal(true);
      withTemp((home) =>
        withHome(home, () => {
          const report = inspectPsr1ProvingKey(manifest, undefined);
          const loc = report.location;
          expect(loc).to.equal(path.join(home, ...segments));
          expect(report.present).to.equal(false);
          expect(path.isAbsolute(loc)).to.equal(true);
          expect(path.basename(loc)).to.equal("final.zkey");
          expect(path.basename(path.dirname(loc))).to.equal(
            manifest.verification_key_hash_sha256
          );
          expect(loc).to.include(
            `${path.sep}zk_artifacts${path.sep}psr1_relation_v1${path.sep}devnet-alpha${path.sep}`
          );
        })
      );
      // On this machine the same record resolves under the real home, outside the
      // repository. Lexical only: nothing at that location is opened.
      const store = path.join(os.homedir(), ...segments);
      expect(REPO_ROOT.startsWith(path.dirname(store))).to.equal(false);
      expect(store.startsWith(REPO_ROOT)).to.equal(false);
    });

    it("public-input order, proof encoding, retry policy and descriptor version are single-sourced", () => {
      // OW-2
      expect(manifest.public_inputs_order).to.deep.equal(PINNED_ORDER);
      expect([...PSR1_LITE_V1_PUBLIC_INPUTS_ORDER]).to.deep.equal(PINNED_ORDER);
      expectManifestRefusal(
        (r) => (r.public_inputs_order = ["X"]),
        "MANIFEST_IDENTITY",
        "order X"
      );
      expectManifestRefusal(
        (r) => (r.public_inputs_order = ["BIND", "BIND"]),
        "MANIFEST_SHAPE",
        "order width"
      );
      expectManifestRefusal(
        (r) => (r.public_inputs_order = []),
        "MANIFEST_SHAPE",
        "order empty"
      );
      // Proof encoding: the identifier, and the encoder's actual a-negated /
      // imaginary-first layout on the BN254 generators (a shape-only proof object).
      expect(manifest.proof_encoding).to.equal(PINNED_PROOF_ENCODING);
      const g2x = [
        "10857046999023057135944570762232829481370756359578518086990519993285655852781",
        "11559732032986387107991004021392285783925812861821192530917403151452391805634",
      ];
      const g2y = [
        "8495653923123431417604973247489272438418190587263600148770280649306958101930",
        "4082367875863433681332203403145435568316851327593401208105741076214120093531",
      ];
      const enc = encodeSnarkjsGroth16Proof({
        protocol: "groth16",
        curve: "bn128",
        pi_a: ["1", "2", "1"],
        pi_b: [g2x as [string, string], g2y as [string, string], ["1", "0"]],
        pi_c: ["1", "2", "1"],
      });
      const be = (x: bigint): string => x.toString(16).padStart(64, "0");
      const hex = (b: number[]): string => Buffer.from(b).toString("hex");
      expect([
        enc.proofA.length,
        enc.proofB.length,
        enc.proofC.length,
      ]).to.deep.equal([64, 128, 64]);
      expect(hex(enc.proofA)).to.equal(be(1n) + be(BN254_FQ - 2n)); // a negated
      expect(hex(enc.proofB).slice(0, 64)).to.equal(be(BigInt(g2x[1]))); // imag first
      expect(hex(enc.proofB).slice(64, 128)).to.equal(be(BigInt(g2x[0])));
      expect(hex(enc.proofC)).to.equal(be(1n) + be(2n));
      // Retry policy and descriptor schema version: evidence, never switches.
      expect(manifest.retry_policy).to.equal(PINNED_RETRY_POLICY);
      expectManifestRefusal(
        (r) => (r.retry_policy = "POLICY_B"),
        "MANIFEST_IDENTITY",
        "B"
      );
      expect(manifest.bound_descriptor_schema_version).to.equal(
        PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION
      );
      expectManifestRefusal(
        (r) =>
          (r.bound_descriptor_schema_version =
            PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION + 1),
        "MANIFEST_IDENTITY",
        "descriptor schema"
      );
      // The builder-version equality F-04 cannot assert without importing F-01.
      expect(manifest.witness_builder_version).to.equal(
        PSR1_WITNESS_BUILDER_VERSION
      );
      const raw = canonicalRaw();
      raw.witness_builder_version = "9.9.9";
      expect(
        validatePsr1ArtifactManifest(raw).witness_builder_version
      ).to.equal("9.9.9");
    });
  });

  describe("§34.3 artifact negative", () => {
    it("AN-01 … AN-04 — each runtime digest mismatch is refused, naming both digests", () => {
      withTemp((dir) => {
        const rows: [string, keyof typeof manifest][] = [
          ["r1cs", "r1cs_hash_sha256"],
          ["wasm", "wasm_hash_sha256"],
          ["provingKey", "proving_key_hash_sha256"],
          ["verificationKey", "verification_key_hash_sha256"],
          ["ptau", "ptau_hash_sha256"],
        ];
        for (const [artifact, field] of rows) {
          const p = standIn(dir, `${artifact}.txt`);
          const cmp = comparePsr1ArtifactDigestsPartial(manifest, {
            [artifact]: p,
          });
          expect(cmp).to.have.length(1);
          expect(cmp[0].artifact).to.equal(artifact);
          expect(cmp[0].recorded).to.equal(manifest[field]);
          expect(cmp[0].observed).to.equal(sha256File(p));
          expect(cmp[0].ok).to.equal(false);
          const err = manifestRefusal(() =>
            assertPsr1ArtifactDigestsPartial(manifest, { [artifact]: p })
          );
          expect(err.cause).to.equal("ARTIFACT_DIGEST_MISMATCH");
          expect(err.message).to.include(
            `${artifact}: recorded ${manifest[field]}`
          );
          expect(err.message).to.include(`observed ${sha256File(p)}`);
        }
        // A matching artifact is admitted: the circuit source is the one we can hash.
        const ok = comparePsr1ArtifactDigestsPartial(manifest, {
          circuitSource: CIRCUIT_ABS,
        });
        expect(ok[0].ok).to.equal(true);
        expect(() =>
          assertPsr1ArtifactDigestsPartial(manifest, {
            circuitSource: CIRCUIT_ABS,
          })
        ).to.not.throw();
      });
    });

    it("the complete gate refuses an omitted artifact rather than skipping it", () => {
      expect([...PSR1_LITE_V1_REQUIRED_ARTIFACTS]).to.deep.equal([
        "circuitSource",
        "r1cs",
        "wasm",
        "provingKey",
        "verificationKey",
        "ptau",
      ]);
      const err = manifestRefusal(() =>
        assertPsr1FullArtifactSetDigests(manifest, {
          circuitSource: CIRCUIT_ABS,
        })
      );
      expect(err.cause).to.equal("ARTIFACT_INCOMPLETE");
      for (const missing of [
        "r1cs",
        "wasm",
        "provingKey",
        "verificationKey",
        "ptau",
      ])
        expect(err.message).to.include(missing);
    });

    it("AN-01 … AN-04 at the prover — refused before any witness or proof work", () => {
      withTemp((dir) => {
        const scratch = fs.mkdtempSync(path.join(dir, "scratch-"));
        let err: unknown;
        try {
          proveNewAttempt({
            attempt: constructNewAttempt(satIntent()),
            manifestPath: MANIFEST_ABS,
            artifacts: {
              circuitSource: CIRCUIT_ABS,
              r1cs: standIn(dir, "a.txt"),
              wasm: standIn(dir, "b.txt"),
              provingKey: standIn(dir, "c.txt"),
              verificationKey: standIn(dir, "d.txt"),
            },
            scratchDir: scratch,
          });
        } catch (e: unknown) {
          err = e;
        }
        expect(err).to.be.instanceOf(Psr1ManifestError);
        expect((err as Psr1ManifestError).cause).to.equal(
          "ARTIFACT_DIGEST_MISMATCH"
        );
        expect(fs.readdirSync(scratch)).to.deep.equal([]);
        // The gate precedes the scratch directory, Stage 2 and proving in F-03's body.
        const prove = sourceFile(
          rel("lib", "psr1", "prover.ts")
        ).statements.find(
          (s): s is ts.FunctionDeclaration =>
            ts.isFunctionDeclaration(s) && s.name?.text === "proveNewAttempt"
        )!;
        const text = prove.body!.getText();
        expect(text.indexOf("bindArtifacts(")).to.be.greaterThan(-1);
        expect(text.indexOf("bindArtifacts(")).to.be.lessThan(
          text.indexOf("makeScratch(")
        );
        expect(text.indexOf("makeScratch(")).to.be.lessThan(
          text.indexOf('"calculate"')
        );
      });
    });

    it("AN-05 — a ptau class below the frozen floor or the constraint count is refused", () => {
      for (const cap of [8192, 16384, 32768, PINNED_CONSTRAINTS, 50000])
        expectManifestRefusal(
          (r) => (r.ptau_capacity_class = cap),
          "PTAU_INADEQUATE",
          `capacity ${cap}`
        );
      const raw = canonicalRaw();
      raw.ptau_capacity_class = 131072;
      expect(validatePsr1ArtifactManifest(raw).ptau_capacity_class).to.equal(
        131072
      );
      // The real-artifact capacity check is F-05 P-11, which reads the ptau header;
      // it is not re-run here (no P-GATE in this suite).
    });

    it("AN-06 — an altered frozen field or shape is refused; the manifest is evidence", () => {
      for (const [k, v] of Object.entries(PSR1_LITE_V1_R1CS_SHAPE))
        expectManifestRefusal(
          (r) => (r.r1cs_shape[k] = typeof v === "number" ? v + 1 : `${v}x`),
          "MANIFEST_IDENTITY",
          `r1cs_shape.${k}`
        );
      expectManifestRefusal(
        (r) => (r.circuit_source_hash_sha256 = PINNED_R1CS_SHA256),
        "MANIFEST_IDENTITY",
        "a digest moved into the circuit field"
      );
      // An altered artifact digest that is still well-formed changes the SC-02 identity
      // every core carries, so a core sealed under F-08 no longer matches it.
      const raw = canonicalRaw();
      raw.verification_key_hash_sha256 = "b".repeat(64);
      const altered = psr1ArtifactIdentityFromManifest(
        validatePsr1ArtifactManifest(raw)
      );
      expect(altered).to.not.deep.equal(
        psr1ArtifactIdentityFromManifest(manifest)
      );
    });

    it("AN-07 — a witness built under one identity is never proven under another", () => {
      withTemp((dir) => {
        const scratch = fs.mkdtempSync(path.join(dir, "scratch-"));
        const artifacts = {
          circuitSource: CIRCUIT_ABS,
          r1cs: standIn(dir, "a.txt"),
          wasm: standIn(dir, "b.txt"),
          provingKey: standIn(dir, "c.txt"),
          verificationKey: standIn(dir, "d.txt"),
        };
        const attempt = constructNewAttempt(satIntent());
        const refusalFor = (
          a: unknown,
          manifestPath: string
        ): Psr1ProverError => {
          try {
            proveNewAttempt({
              attempt: a as never,
              manifestPath,
              artifacts,
              scratchDir: scratch,
            });
          } catch (e: unknown) {
            if (e instanceof Psr1ProverError) return e;
            throw e;
          }
          throw new Error("proving was not refused");
        };
        // (a) attempt cites another circuit.
        const otherCircuit = {
          ...attempt,
          circuitSourceHashSha256: "c".repeat(64),
        };
        expect(refusalFor(otherCircuit, MANIFEST_ABS).cause).to.equal(
          "PROVER_ARTIFACT_BINDING"
        );
        // (b) attempt emitted by another builder version.
        const otherBuilder = { ...attempt, witnessBuilderVersion: "0.0.1" };
        const b = refusalFor(otherBuilder, MANIFEST_ABS);
        expect(b.cause).to.equal("PROVER_ARTIFACT_BINDING");
        expect(b.message).to.include("witness_builder_version");
        // (c) the manifest records another builder version (F-04 admits the shape).
        const raw = canonicalRaw();
        raw.witness_builder_version = "9.9.9";
        const mPath = path.join(dir, "variant_manifest.json");
        fs.writeFileSync(mPath, JSON.stringify(raw), { mode: 0o600 });
        const c = refusalFor(attempt, mPath);
        expect(c.cause).to.equal("PROVER_ARTIFACT_BINDING");
        expect(c.message).to.include("9.9.9");
        expect(fs.readdirSync(scratch)).to.deep.equal([]);
      });
    });
  });

  describe("§34.10 manifest-side retention (no key material)", () => {
    it("ZK-T1 — an absent active final zkey fails closed", () => {
      withTemp((dir) => {
        const absent = path.join(dir, "absent.zkey");
        const report = inspectPsr1ProvingKey(manifest, absent);
        expect(report).to.deep.equal({
          retention: "retained-active",
          location: absent,
          present: false,
          digestOk: false,
          usable: false,
        });
        const err = manifestRefusal(() =>
          assertPsr1ActiveProvingKeyUsable(manifest, absent)
        );
        expect(err.cause).to.equal("PROVING_KEY_UNAVAILABLE");
        expect(err.message).to.include("no proving key is present");
      });
    });

    it("ZK-T2 — a final zkey digest mismatch is refused, naming the recorded digest", () => {
      withTemp((dir) => {
        const wrong = standIn(dir, "not-a-key.txt");
        const report = inspectPsr1ProvingKey(manifest, wrong);
        expect(report.present).to.equal(true);
        expect(report.digestOk).to.equal(false);
        expect(report.usable).to.equal(false);
        const err = manifestRefusal(() =>
          assertPsr1ActiveProvingKeyUsable(manifest, wrong)
        );
        expect(err.cause).to.equal("PROVING_KEY_UNAVAILABLE");
        expect(err.message).to.include(PINNED_ZKEY_SHA256);
      });
    });

    it("ZK-T3 — a recorded retirement is a retirement, not a missing key", () => {
      withTemp((dir) => {
        const raw = canonicalRaw();
        raw.proving_key_retention = "retired";
        const retired = validatePsr1ArtifactManifest(raw);
        expect(retired.proving_key_retention).to.equal("retired");
        const report = inspectPsr1ProvingKey(
          retired,
          path.join(dir, "absent.zkey")
        );
        expect(report.retention).to.equal("retired");
        expect(report.location).to.equal(retired.proving_key_storage_location);
        expect(report.usable).to.equal(false);
        const err = manifestRefusal(() =>
          assertPsr1ActiveProvingKeyUsable(
            retired,
            path.join(dir, "absent.zkey")
          )
        );
        expect(err.cause).to.equal("PROVING_KEY_UNAVAILABLE");
        expect(err.message).to.include("retired");
        expect(err.message).to.not.include("no proving key is present");
      });
    });

    it("ZK-T4 — an active VK is never usable while its proving key is unavailable", () => {
      withTemp((dir) => {
        const file = standIn(dir, "gate-logic.txt");
        // In-memory gate-logic variants only; the F-08 path is never written.
        const recordedAs = (digest: string): Psr1ArtifactManifest => {
          const raw = canonicalRaw();
          raw.proving_key_hash_sha256 = digest;
          return validatePsr1ArtifactManifest(raw);
        };
        const matching = recordedAs(sha256File(file));
        expect(inspectPsr1ProvingKey(matching, file).usable).to.equal(true);
        expect(() =>
          assertPsr1ActiveProvingKeyUsable(matching, file)
        ).to.not.throw();
        for (const [what, m, p] of [
          ["absent", matching, path.join(dir, "absent")],
          ["mismatch", recordedAs("d".repeat(64)), file],
          ["a directory", matching, dir],
        ] as const) {
          expect(inspectPsr1ProvingKey(m, p).usable, what).to.equal(false);
          expect(() => assertPsr1ActiveProvingKeyUsable(m, p), what).to.throw(
            Psr1ManifestError,
            /PROVING_KEY_UNAVAILABLE/
          );
        }
      });
    });

    it("ZK-T1…ZK-T4 at the recorded location — ~/ resolves under the home directory", () => {
      // The no-path default P-17 evaluates. HOME is a private temp directory holding a
      // stand-in at F-08's own recorded location; only the digest is a variant, in memory.
      withTemp((home) => {
        const segments = homeRelativeSegments(
          manifest.proving_key_storage_location
        );
        const stored = path.join(home, ...segments);
        fs.mkdirSync(path.dirname(stored), { recursive: true, mode: 0o700 });
        fs.writeFileSync(stored, "unrelated bytes: final.zkey\n", {
          mode: 0o600,
        });
        const raw = canonicalRaw();
        raw.proving_key_hash_sha256 = sha256File(stored);
        const matching = validatePsr1ArtifactManifest(raw);
        expect(matching.proving_key_storage_location).to.equal(
          manifest.proving_key_storage_location
        );
        const retiredRaw = canonicalRaw();
        retiredRaw.proving_key_retention = "retired";
        const retired = validatePsr1ArtifactManifest(retiredRaw);

        withHome(home, () => {
          // Present and digest-matching: usable through the default lookup.
          expect(inspectPsr1ProvingKey(matching, undefined)).to.deep.equal({
            retention: "retained-active",
            location: stored,
            present: true,
            digestOk: true,
            usable: true,
          });
          expect(() =>
            assertPsr1ActiveProvingKeyUsable(matching, undefined)
          ).to.not.throw();

          // Wrong digest: F-08's real digest against the stand-in.
          const wrong = inspectPsr1ProvingKey(manifest, undefined);
          expect(wrong.location).to.equal(stored);
          expect(wrong.present).to.equal(true);
          expect(wrong.digestOk).to.equal(false);
          expect(wrong.usable).to.equal(false);
          const mismatch = manifestRefusal(() =>
            assertPsr1ActiveProvingKeyUsable(manifest, undefined)
          );
          expect(mismatch.cause).to.equal("PROVING_KEY_UNAVAILABLE");
          expect(mismatch.message).to.include(stored);
          expect(mismatch.message).to.include(PINNED_ZKEY_SHA256);

          // An explicit path is inspected verbatim, never replaced by the default.
          const elsewhere = path.join(home, "absent.zkey");
          const explicit = inspectPsr1ProvingKey(matching, elsewhere);
          expect(explicit.location).to.equal(elsewhere);
          expect(explicit.usable).to.equal(false);
          expect(() =>
            assertPsr1ActiveProvingKeyUsable(matching, elsewhere)
          ).to.throw(Psr1ManifestError, /no proving key is present/);

          // A retirement inspects nothing and reports the record as written.
          expect(inspectPsr1ProvingKey(retired, undefined)).to.deep.equal({
            retention: "retired",
            location: retired.proving_key_storage_location,
            present: false,
            digestOk: false,
            usable: false,
          });
          const retirement = manifestRefusal(() =>
            assertPsr1ActiveProvingKeyUsable(retired, undefined)
          );
          expect(retirement.message).to.include("retired");
          expect(retirement.message).to.not.include(
            "no proving key is present"
          );

          // Absent: the default lookup fails closed, naming the resolved path.
          fs.rmSync(stored);
          const absent = manifestRefusal(() =>
            assertPsr1ActiveProvingKeyUsable(matching, undefined)
          );
          expect(absent.cause).to.equal("PROVING_KEY_UNAVAILABLE");
          expect(absent.message).to.include(
            `no proving key is present at ${stored};`
          );
        });
      });
    });

    it("the recorded location fails closed when it cannot be resolved", () => {
      withTemp((dir) => {
        const file = standIn(dir, "gate-logic.txt");
        const variant = (location?: string): Psr1ArtifactManifest => {
          const raw = canonicalRaw();
          raw.proving_key_hash_sha256 = sha256File(file);
          if (location !== undefined)
            raw.proving_key_storage_location = location;
          return validatePsr1ArtifactManifest(raw);
        };
        const matching = variant();
        const retiredRaw = canonicalRaw();
        retiredRaw.proving_key_retention = "retired";
        const retired = validatePsr1ArtifactManifest(retiredRaw);

        // A HOME that is not absolute is refused before any lookup, never resolved
        // under the working directory. The explicit path and a retirement never
        // consult it.
        for (const home of ["", "relative/home"])
          withHome(home, () => {
            const err = manifestRefusal(() =>
              inspectPsr1ProvingKey(matching, undefined)
            );
            expect(err.cause, home).to.equal("PROVING_KEY_UNAVAILABLE");
            expect(err.message, home).to.include("is not an absolute path");
            expect(
              () => assertPsr1ActiveProvingKeyUsable(matching, undefined),
              home
            ).to.throw(Psr1ManifestError, /PROVING_KEY_UNAVAILABLE/);
            expect(inspectPsr1ProvingKey(matching, file).usable, home).to.equal(
              true
            );
            expect(inspectPsr1ProvingKey(retired, undefined).location).to.equal(
              retired.proving_key_storage_location
            );
          });

        // Neither absolute nor `~/`: refused whatever HOME holds, with no `~user`
        // expansion. An explicit path still works.
        withHome(dir, () => {
          for (const recorded of [
            "~",
            "~operator/zk_artifacts/final.zkey",
            "zk_artifacts/final.zkey",
          ]) {
            const m = variant(recorded);
            expect(
              manifestRefusal(() => inspectPsr1ProvingKey(m, undefined)).cause,
              recorded
            ).to.equal("PROVING_KEY_UNAVAILABLE");
            expect(inspectPsr1ProvingKey(m, file).usable, recorded).to.equal(
              true
            );
          }
        });

        // A directory literally named `~` under the working directory is not the
        // recorded location, even holding a digest-matching file.
        const segments = homeRelativeSegments(
          manifest.proving_key_storage_location
        );
        const decoy = path.join(dir, "~", ...segments);
        fs.mkdirSync(path.dirname(decoy), { recursive: true, mode: 0o700 });
        fs.copyFileSync(file, decoy);
        const emptyHome = path.join(dir, "home");
        fs.mkdirSync(emptyHome, { mode: 0o700 });
        const cwd = process.cwd();
        process.chdir(dir);
        try {
          // The decoy is exactly where a literal, working-directory reading looks.
          expect(fs.existsSync(manifest.proving_key_storage_location)).to.equal(
            true
          );
          withHome(emptyHome, () => {
            const report = inspectPsr1ProvingKey(matching, undefined);
            expect(report.location).to.equal(path.join(emptyHome, ...segments));
            expect(report.present).to.equal(false);
            expect(report.usable).to.equal(false);
          });
        } finally {
          process.chdir(cwd);
        }
      });
    });

    it("ZK-T5 — retention state, location and notes are present and consistent", () => {
      expect(manifest.proving_key_retention).to.equal("retained-active");
      expect(manifest.proving_key_storage_location.length).to.be.greaterThan(0);
      expect(manifest.notes).to.include("Retention decision");
      expect(manifest.notes).to.include("retained-active");
      expect(manifest.notes).to.include("ZK-RETAIN");
      expect(manifest.notes).to.include("proving_key_storage_location");
      for (const bad of ["active", "RETAINED-ACTIVE", "discarded"])
        expectManifestRefusal(
          (r) => (r.proving_key_retention = bad),
          "MANIFEST_SHAPE",
          `retention ${bad}`
        );
      expectManifestRefusal(
        (r) => (r.proving_key_storage_location = ""),
        "MANIFEST_SHAPE",
        "empty location"
      );
      expectManifestRefusal(
        (r) => (r.notes = ""),
        "MANIFEST_SHAPE",
        "empty notes"
      );
    });
  });

  describe("§34.8 ownership and plan consistency", () => {
    it("OW-1 — the public-input order has exactly one declaration site", () => {
      const files = [
        ...tsFilesUnder(rel("lib")),
        ...tsFilesUnder(rel("scripts")),
        ...tsFilesUnder(rel("tests")),
      ];
      const sites = files.filter(
        (f) => declarationsOf(f, "PSR1_LITE_V1_PUBLIC_INPUTS_ORDER") > 0
      );
      expect(sites.map((f) => path.relative(REPO_ROOT, f))).to.deep.equal([
        "lib/zk_prover/public_inputs.ts",
      ]);
      const f02 = rel("lib", "psr1", "public_inputs.ts");
      const f02Imports = sourceFile(f02)
        .statements.filter(ts.isImportDeclaration)
        .filter(
          (d) =>
            (d.moduleSpecifier as ts.StringLiteral).text ===
            "../zk_prover/public_inputs"
        )
        .map((d) => d.getText());
      expect(f02Imports.join("\n")).to.include(
        "PSR1_LITE_V1_PUBLIC_INPUTS_ORDER"
      );
      const f02Code = codeOnly(f02);
      expect(/_ORDER\s*=/.test(f02Code), "F-02 declares an order").to.equal(
        false
      );
      expect(
        /\[\s*"BIND"\s*\]/.test(f02Code),
        "F-02 spells the order"
      ).to.equal(false);
    });

    it('OW-2 — the manifest order equals the declared constant, both ["BIND"]', () => {
      expect(manifest.public_inputs_order).to.deep.equal([
        ...PSR1_LITE_V1_PUBLIC_INPUTS_ORDER,
      ]);
      expect(manifest.public_inputs_order).to.deep.equal(PINNED_ORDER);
    });

    it("OW-3 — the lifecycle operations live in F-15, and nowhere else", () => {
      // §19's PSR_REBUILD is realized by F-15 as requestRebuild + promoteReplacement,
      // the realization P-16 accepted; F-15 deliberately does not call F-01/F-03.
      for (const op of [
        "retransmitValidAttempt",
        "refreshOuterEnvelope",
        "requestRebuild",
        "promoteReplacement",
      ])
        expect(typeof (LIFECYCLE as Record<string, unknown>)[op], op).to.equal(
          "function"
        );
      // F-01 legitimately CONSTRUCTS a TID-collision rebuild's new attempt (§22 TC-03),
      // so "rebuild" is not forbidden to it; a retransmission or record surface is.
      const notForBuilder =
        /retransmit|refresh|supersede|promote|reprove|retry|record|reuse/i;
      const notForProver =
        /retransmit|refresh|rebuild|supersede|promote|reprove|retry|record|reuse/i;
      expect(
        Object.keys(WITNESS).filter((k) => notForBuilder.test(k)),
        "F-01 exports a lifecycle operation"
      ).to.deep.equal([]);
      expect(
        Object.keys(PROVER).filter((k) => notForProver.test(k)),
        "F-03 exports a lifecycle operation"
      ).to.deep.equal([]);
      expect(
        Object.keys(PROVER)
          .filter(
            (k) => typeof (PROVER as Record<string, unknown>)[k] === "function"
          )
          .sort()
      ).to.deep.equal(["Psr1ProverError", "proveNewAttempt"]);
      // No generic retry() anywhere on the three surfaces.
      for (const mod of [LIFECYCLE, WITNESS, PROVER])
        expect(
          Object.keys(mod).filter((k) => /^retry$/i.test(k))
        ).to.deep.equal([]);
    });

    it("OW-4 — the dependency direction is one-way", () => {
      const lifecycle = rel("lib", "psr1", "attempt_lifecycle.ts");
      // `artifact_manifest.ts`: PD-03's live SC-01 pin, the one edge the combined-repair
      // boundary authority (F10_OW4_PD03_UPDATE) adds.
      const allowed = [
        "witness.ts",
        "prover.ts",
        "submission_core.ts",
        "artifact_manifest.ts",
      ].map((f) => rel("lib", "psr1", f));
      for (const dep of relativeImports(lifecycle))
        expect(allowed, path.relative(REPO_ROOT, dep)).to.include(dep);
      for (const f of [
        "witness.ts",
        "prover.ts",
        "submission_core.ts",
        "rng.ts",
      ]) {
        const closure = importClosure(rel("lib", "psr1", f));
        expect(
          closure.has(lifecycle),
          `${f} reaches the lifecycle module`
        ).to.equal(false);
      }
      // The prover imports the core module but the core module imports no prover.
      expect(
        importClosure(rel("lib", "psr1", "submission_core.ts")).has(
          rel("lib", "psr1", "prover.ts")
        )
      ).to.equal(false);
    });

    it("OW-5 — rng.ts is the single entropy seam, and no production module reaches a test seam", () => {
      const randomness = [
        /\brandomBytes\b/,
        /\brandomInt\b/,
        /\brandomFill(Sync)?\b/,
        /\brandomUUID\b/,
        /\bgetRandomValues\b/,
        /\bwebcrypto\b/,
        /\bcrypto\.subtle\b/,
        /\bMath\.random\b/,
      ];
      const naming = B10_PRODUCTION_MODULES.filter((m) => {
        const code = codeOnly(rel(m));
        return randomness.some((re) => re.test(code));
      });
      expect(naming).to.deep.equal(["lib/psr1/rng.ts"]);
      const testSeam = tsFilesUnder(rel("lib")).filter((f) =>
        /__psr1TestOnly/.test(codeOnly(f))
      );
      expect(testSeam.map((f) => path.relative(REPO_ROOT, f))).to.deep.equal([
        "lib/psr1/rng.ts",
      ]);
      // In rng.ts the test seam is only DECLARED, never called by production code.
      const rngSf = sourceFile(rel("lib", "psr1", "rng.ts"));
      const calls: string[] = [];
      const visit = (n: ts.Node): void => {
        if (
          ts.isCallExpression(n) &&
          ts.isIdentifier(n.expression) &&
          n.expression.text.startsWith("__psr1TestOnly")
        )
          calls.push(n.expression.text);
        ts.forEachChild(n, visit);
      };
      visit(rngSf);
      expect(calls).to.deep.equal([]);
    });

    it("OW-6 — no B10 source or test references the removed prove script", () => {
      const present = B10_PLAN_PATHS.filter((p) => fs.existsSync(rel(p)));
      expect(present.length).to.be.greaterThan(10);
      // A reference is code or configuration. Removal-context prose in a comment (as
      // in F-03's header, "There is no …") is not one, exactly as the contract's own
      // removal mentions are not (§36.1).
      for (const p of present) {
        const text = p.endsWith(".ts")
          ? codeOnly(rel(p))
          : fs.readFileSync(rel(p), "utf8");
        expect(text.includes(REMOVED_PROVE_SCRIPT), p).to.equal(false);
      }
      expect(
        fs.existsSync(rel("scripts", `${REMOVED_PROVE_SCRIPT}.ts`))
      ).to.equal(false);
      expect(
        Object.keys(PROVER).filter((k) => /reprove/i.test(k))
      ).to.deep.equal([]);
    });
  });
});
