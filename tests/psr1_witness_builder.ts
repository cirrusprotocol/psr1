// PSR-1 Lite V1 — B10 witness builder: §34.1 POS-01/02/11/12, all of §34.2 (WN-01 …
// WN-09), and §34.10's prover-refusal cases (plan entry F-09).
//
// THE BUILDER IS A CONFORMANCE TARGET, CHECKED AGAINST THE B09 CORPUS AND NEVER THE
// SOURCE OF IT (WB-00, NEM §14.1). Every SAT plan is taken from the accepted reference
// producer, turned into the builder's closed intent, and built by the production entry.
// The builder samples its own `e` (RNG-16) and exposes no seam for it, so the
// comparison runs the other way round: the reference producer is re-run with the `e`
// the builder chose, and the two must then agree on all 27 leaves, on `BIND`, and on
// every emitted witness cell (WB-21). The production relation evaluator must also find
// that witness SAT.
//
// NO PROVING, NO CIRCUIT EXECUTION, NO KEY MATERIAL. The §34.10 prover-refusal cases
// are driven through the real `proveNewAttempt`, but every one of them refuses at an
// identity or availability gate BEFORE any scratch directory, witness file or snarkjs
// step exists. The stand-in files those cases hand the prover are a few bytes of text:
// they are not, and do not imitate, an R1CS, a wasm, a proving key or a verification
// key (VK-08).
//
// POS-11 / POS-12 SEAL A CORE WITHOUT A PROOF RUN. The sealed-core cases need a proof
// object that F-14's closed admission accepts, and producing a real one is proving.
// `SHAPE_ONLY_PROOF_JSON` below is built from the BN254 G1/G2 generators: it satisfies
// the Groth16 JSON shape and Fq-range admission and VERIFIES NOTHING. No case here
// claims or checks that it verifies; the sealed core's own content (leaves, `BIND`,
// descriptor, digest) is what POS-11/12 assert.

import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as ts from "typescript";

import * as REF from "./reference/psr1_v1/relation";
import { evaluatePsr1V1Relation } from "../lib/psr1/relation";
import {
  PSR1_CIRCOM_INPUT_KEYS,
  PSR1_PRIVATE_SIGNAL_COUNT,
  PSR1_WITNESS_BUILDER_VERSION,
  Psr1ConstructedAttempt,
  Psr1TransitionIntent,
  Psr1WitnessError,
  Psr1WitnessRefusal,
  constructNewAttempt,
  constructRebuildAfterTidCollision,
} from "../lib/psr1/witness";
import * as WITNESS from "../lib/psr1/witness";
import {
  PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
  PSR1_V1_B02_RELATION_ENCODING_VERSION,
  PSR1_V1_B12_INACTIVE_VALUE,
  PSR1_V1_BIND_PHYSICAL_FR_COUNT,
  PSR1_V1_BIND_PHYSICAL_LEAF_ORDER,
  PSR1_V1_C_PAD,
  PSR1_V1_PAD_NULLIFIER,
  psr1V1B12,
  psr1V1Bind,
} from "../lib/psr1/bind";
import { PSR1_V1_BN254_FR_MODULUS } from "../lib/psr1/constants";
import {
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  initPsr1Delivery,
  psr1V1DecodeE1,
  psr1V1DeliveryEphemeralPublic,
  psr1V1DeliveryOwnFromSecret,
} from "../lib/psr1/delivery";
import {
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256,
  PSR1_LITE_V1_MANIFEST_PATH,
  PSR1_LITE_V1_R1CS_SHAPE,
  Psr1ManifestError,
  assertPsr1ActiveProvingKeyUsable,
  assertPsr1ArtifactDigestsPartial,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
  validatePsr1ArtifactManifest,
} from "../lib/psr1/artifact_manifest";
import {
  PSR1_LITE_V1_PUBLIC_INPUT_NAME,
  psr1V1PublicInputVector,
} from "../lib/psr1/public_inputs";
import { PSR1_LITE_V1_PUBLIC_INPUTS_ORDER } from "../lib/zk_prover/public_inputs";
import {
  Psr1CoreError,
  Psr1SubmissionCore,
  psr1SubmissionCoreDigest,
  psr1V1BindInputFromPhysicalLeaves,
  sealPsr1SubmissionCore,
  serializePsr1SubmissionCore,
} from "../lib/psr1/submission_core";
import { Psr1ProverError, proveNewAttempt } from "../lib/psr1/prover";

const REPO_ROOT = path.resolve(__dirname, "..");
const WITNESS_MODULE = path.join(REPO_ROOT, "lib", "psr1", "witness.ts");
const PROVER_MODULE = path.join(REPO_ROOT, "lib", "psr1", "prover.ts");
const MANIFEST_ABS = path.join(REPO_ROOT, PSR1_LITE_V1_MANIFEST_PATH);
const CIRCUIT_ABS = path.join(REPO_ROOT, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH);

// ── Frozen literals, stated HERE ──────────────────────────────────────────────

const PINNED_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const PINNED_L =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
const PINNED_SAT_VECTORS = 16;
const PINNED_PRIVATE_SIGNALS = 135;
const PINNED_PHYSICAL_LEAVES = 27;
const PINNED_B01 = 1n;
const PINNED_B02 = 2n;
const PINNED_CIRCUIT_SHA256 =
  "92400e2a9ef1d51cefca231fffa72c46ef541d754f96c2552047dd1b70f38d2b";
/** The zkey digest the accepted P-GATE lineage recorded (F-08). */
const PINNED_ZKEY_SHA256 =
  "7a00019ad39fe2c026b5dec557dfd6193de44b63ae978f8a5d5e865d283a1f3a";
const U64_LIMIT = 1n << 64n;

/** The leaves a fresh `e` moves. Everything else is fixed by the intent. */
const E_DEPENDENT_LEAVES = new Set(["B11", "B09#1", "B12#1", "B09#2", "B12#2"]);

/**
 * A Groth16 proof OBJECT of the snarkjs shape, from the BN254 generators. It passes
 * F-14's shape and Fq-range admission and verifies nothing. See the file header.
 */
const BN254_FQ =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
function shapeOnlyProofJson(variant: bigint): Record<string, unknown> {
  const g1y = variant === 0n ? 2n : BN254_FQ - 2n;
  return {
    protocol: "groth16",
    curve: "bn128",
    pi_a: ["1", g1y.toString(), "1"],
    pi_b: [
      [
        "10857046999023057135944570762232829481370756359578518086990519993285655852781",
        "11559732032986387107991004021392285783925812861821192530917403151452391805634",
      ],
      [
        "8495653923123431417604973247489272438418190587263600148770280649306958101930",
        "4082367875863433681332203403145435568316851327593401208105741076214120093531",
      ],
      ["1", "0"],
    ],
    pi_c: ["1", "2", "1"],
  };
}
const SHAPE_ONLY_PROOF_JSON = shapeOnlyProofJson(0n);

// ── Plan -> intent ────────────────────────────────────────────────────────────

const leafAt = (leaves: readonly bigint[], symbol: string): bigint =>
  leaves[PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.indexOf(symbol)];

/**
 * The builder's closed intent for one reference witness. Only intent material is
 * carried: `own`, the output lift `y`, the direction bits, `B01`/`B02`, `e` and every
 * derived leaf are left for the builder to derive.
 */
function intentFromWitness(
  w: REF.ReferenceRelationWitness
): Psr1TransitionIntent {
  return {
    b03: leafAt(w.leaves, "B03"),
    b04: leafAt(w.leaves, "B04"),
    ownerSecret: w.sk,
    inputs: w.inputs.slice(0, w.nInActive).map((s, i) => ({
      g0: s.g0,
      tau1: s.tau1,
      delta1: s.delta1,
      tau2: s.tau2,
      delta2: s.delta2,
      dom: s.dom,
      rNote: s.rNote,
      nk: s.nk,
      leafIndex: s.directions.reduce((acc, bit, h) => acc + (bit << h), 0),
      siblings: s.siblings.slice(),
      shardId: leafAt(w.leaves, `B05a#${i + 1}`),
    })),
    outputs: w.outputs.slice(0, w.nOutPos).map((o) => ({
      g0: o.g0,
      tau1: o.tau1,
      delta1: o.delta1,
      tau2: o.tau2,
      delta2: o.delta2,
      dom: o.dom,
      recipientOwn: o.own,
    })),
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

/** A deep, mutable, plain copy of an intent, for building malformed variants. */
function mutableIntent(i: Psr1TransitionIntent): any {
  return {
    ...i,
    inputs: i.inputs.map((s) => ({ ...s, siblings: s.siblings.slice() })),
    outputs: i.outputs.map((o) => ({ ...o })),
    domainLeg: { ...i.domainLeg },
  };
}

function deepFreeze<T>(v: T): T {
  if (v === null || typeof v !== "object") return v;
  Object.getOwnPropertyNames(v).forEach((k) =>
    deepFreeze((v as Record<string, unknown>)[k])
  );
  return Object.freeze(v);
}

function isDeepFrozen(v: unknown, at = "value"): string | null {
  if (v === null || typeof v !== "object") return null;
  if (!Object.isFrozen(v)) return at;
  for (const k of Object.getOwnPropertyNames(v)) {
    const bad = isDeepFrozen((v as Record<string, unknown>)[k], `${at}.${k}`);
    if (bad !== null) return bad;
  }
  return null;
}

function witnessRefusal(fn: () => unknown): Psr1WitnessError {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof Psr1WitnessError) return e;
    throw new Error(
      `expected a Psr1WitnessError, got ${
        e instanceof Error ? `${e.name}: ${e.message}` : String(e)
      }`
    );
  }
  throw new Error("expected a Psr1WitnessError, but construction succeeded");
}

function expectRefusal(
  fn: () => unknown,
  cause: Psr1WitnessRefusal,
  what: string
): Psr1WitnessError {
  const err = witnessRefusal(fn);
  expect(err.cause, `${what}: ${err.message}`).to.equal(cause);
  expect(err.message.startsWith(`${cause}: `), what).to.equal(true);
  return err;
}

function decimalCell(x: unknown): bigint {
  expect(typeof x).to.equal("string");
  expect(x as string).to.match(/^(0|[1-9][0-9]*)$/);
  const v = BigInt(x as string);
  expect(v < PINNED_R).to.equal(true);
  return v;
}

/** Count the scalar signal cells of an emitted value, independently of F-01. */
function scalarCells(v: unknown): number {
  if (typeof v === "string") return 1;
  if (Array.isArray(v)) {
    let n = 0;
    for (let i = 0; i < v.length; i += 1) n += scalarCells(v[i]);
    return n;
  }
  throw new Error("an emitted cell is neither a string nor an array");
}

function sha256File(p: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

/** Every string-literal cause F-01 raises through `refuse` or `new Psr1WitnessError`. */
function raisedCauses(file: string): Set<string> {
  const sf = ts.createSourceFile(
    file,
    fs.readFileSync(file, "utf8"),
    ts.ScriptTarget.ES2020,
    true
  );
  const out = new Set<string>();
  const visit = (n: ts.Node): void => {
    if (
      (ts.isCallExpression(n) &&
        ts.isIdentifier(n.expression) &&
        n.expression.text === "refuse") ||
      (ts.isNewExpression(n) &&
        ts.isIdentifier(n.expression) &&
        n.expression.text === "Psr1WitnessError")
    ) {
      const first = n.arguments?.[0];
      if (first !== undefined && ts.isStringLiteral(first)) out.add(first.text);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

function sourceFile(file: string): ts.SourceFile {
  return ts.createSourceFile(
    file,
    fs.readFileSync(file, "utf8"),
    ts.ScriptTarget.ES2020,
    true
  );
}

function importSpecifiers(sf: ts.SourceFile): string[] {
  return sf.statements
    .filter(ts.isImportDeclaration)
    .map((d) => (d.moduleSpecifier as ts.StringLiteral).text);
}

function callsIn(node: ts.Node, callee: string): number {
  let n = 0;
  const visit = (x: ts.Node): void => {
    if (
      ts.isCallExpression(x) &&
      ts.isIdentifier(x.expression) &&
      x.expression.text === callee
    )
      n += 1;
    ts.forEachChild(x, visit);
  };
  visit(node);
  return n;
}

function declaredFunction(
  sf: ts.SourceFile,
  name: string
): ts.FunctionDeclaration {
  const f = sf.statements.find(
    (s): s is ts.FunctionDeclaration =>
      ts.isFunctionDeclaration(s) && s.name?.text === name
  );
  if (f === undefined) throw new Error(`${name} not declared`);
  return f;
}

/** A private scratch area for the prover-refusal cases, removed afterwards. */
function withScratch<T>(fn: (dir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "psr1-f09-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * F-01, RUN UNMODIFIED FROM A SCRATCH COPY OF THE REPOSITORY LAYOUT (WN-06, WN-07).
 *
 * B01, B02 and the circuit digest have no input channel (WB-03 … WB-05), and F-01
 * exposes no override for them, by design. So its identity guards are reached the
 * only honest way left: `lib/` and the circuit source are copied byte for byte into a
 * temporary root, `alter` changes exactly one thing IN THE COPY, and the copy's own
 * `constructNewAttempt` runs. The repository and every module this process already
 * loaded are untouched; no production module is replaced, patched or injected.
 */
async function inScratchLayout<T>(
  alter: (root: string) => void,
  fn: (copy: typeof WITNESS) => T
): Promise<T> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "psr1-f09-"));
  try {
    fs.cpSync(path.join(REPO_ROOT, "lib"), path.join(root, "lib"), {
      recursive: true,
    });
    const circuit = path.join(root, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH);
    fs.mkdirSync(path.dirname(circuit), { recursive: true });
    fs.copyFileSync(CIRCUIT_ABS, circuit);
    fs.symlinkSync(
      path.join(REPO_ROOT, "node_modules"),
      path.join(root, "node_modules"),
      "dir"
    );
    alter(root);
    const delivery = await import(
      path.join(root, "lib", "psr1", "delivery.ts")
    );
    await delivery.initPsr1Delivery();
    const copy = await import(path.join(root, "lib", "psr1", "witness.ts"));
    return fn(copy as typeof WITNESS);
  } finally {
    for (const k of Object.keys(require.cache))
      if (k.startsWith(root + path.sep)) delete require.cache[k];
    fs.rmSync(root, { recursive: true, force: true });
  }
}

/** A refusal raised by a scratch copy, whose error class is the copy's own. */
function copyRefusal(
  copy: typeof WITNESS,
  fn: () => unknown
): Psr1WitnessError {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof copy.Psr1WitnessError) return e;
    throw new Error(
      `expected the copy's Psr1WitnessError, got ${
        e instanceof Error ? `${e.name}: ${e.message}` : String(e)
      }`
    );
  }
  throw new Error("expected a refusal, but the copy's construction succeeded");
}

/** Text files that are NOT artifacts: a few bytes whose only role is to exist. */
function standIn(dir: string, name: string, text: string): string {
  const p = path.join(dir, name);
  fs.writeFileSync(p, `${text}\n`, { mode: 0o600 });
  return p;
}

function proverRefusal(fn: () => unknown): Error {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof Error) return e;
    throw new Error(`non-Error thrown: ${String(e)}`);
  }
  throw new Error("expected the prover to refuse, but it returned");
}

// ─────────────────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B10 witness builder (F-09)", function () {
  this.timeout(1800000);

  const plans = REF.REFERENCE_RELATION_SAT_PLANS;
  const witnesses = new Map<string, REF.ReferenceRelationWitness>();
  const intents = new Map<string, Psr1TransitionIntent>();
  const intentOf = (id: string): Psr1TransitionIntent => {
    const i = intents.get(id);
    if (i === undefined) throw new Error(`no intent for ${id}`);
    return i;
  };

  before(async function () {
    await initPsr1Delivery();
    for (const plan of plans) {
      const w = REF.referenceBuildRelationWitness(plan);
      witnesses.set(plan.id, w);
      intents.set(plan.id, intentFromWitness(w));
    }
  });

  describe("identity and frozen shape", () => {
    it("the builder's identities are the frozen ones, from their single owners", () => {
      expect(plans).to.have.length(PINNED_SAT_VECTORS);
      expect(PSR1_PRIVATE_SIGNAL_COUNT).to.equal(PINNED_PRIVATE_SIGNALS);
      expect(PSR1_PRIVATE_SIGNAL_COUNT).to.equal(
        PSR1_LITE_V1_R1CS_SHAPE.private_inputs
      );
      expect(PSR1_V1_BIND_PHYSICAL_FR_COUNT).to.equal(PINNED_PHYSICAL_LEAVES);
      expect(PSR1_V1_B01_CONTRACT_ENCODING_VERSION).to.equal(PINNED_B01);
      expect(PSR1_V1_B02_RELATION_ENCODING_VERSION).to.equal(PINNED_B02);
      expect(PSR1_V1_BN254_FR_MODULUS).to.equal(PINNED_R);
      expect(PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER).to.equal(PINNED_L);
      expect(PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256).to.equal(
        PINNED_CIRCUIT_SHA256
      );
      expect(sha256File(CIRCUIT_ABS)).to.equal(PINNED_CIRCUIT_SHA256);
      // The builder version is a hand-bumped semver string (§17.1).
      expect(PSR1_WITNESS_BUILDER_VERSION).to.match(/^\d+\.\d+\.\d+$/);
      expect(PSR1_WITNESS_BUILDER_VERSION).to.equal(
        loadPsr1ArtifactManifest(MANIFEST_ABS).witness_builder_version
      );
    });

    it("the public/private boundary is exactly [BIND] plus 135 private cells", () => {
      expect(PSR1_CIRCOM_INPUT_KEYS[0]).to.equal(
        PSR1_LITE_V1_PUBLIC_INPUT_NAME
      );
      expect(PSR1_LITE_V1_PUBLIC_INPUT_NAME).to.equal(
        PSR1_LITE_V1_PUBLIC_INPUTS_ORDER[0]
      );
      expect(PSR1_LITE_V1_PUBLIC_INPUTS_ORDER).to.deep.equal(["BIND"]);
      expect(new Set(PSR1_CIRCOM_INPUT_KEYS).size).to.equal(
        PSR1_CIRCOM_INPUT_KEYS.length
      );
      expect(Object.isFrozen(PSR1_CIRCOM_INPUT_KEYS)).to.equal(true);
      // The builder declares no order constant of its own (WB-09).
      const code = fs.readFileSync(WITNESS_MODULE, "utf8");
      expect(/PUBLIC_INPUTS_ORDER\s*[:=]/.test(code)).to.equal(false);
    });
  });

  describe("§34.1 positive", () => {
    it("POS-01 / POS-02 — every B09 SAT vector builds, and its BIND is the frozen producer's", () => {
      for (const plan of plans) {
        const w = witnesses.get(plan.id)!;
        const a = constructNewAttempt(intentOf(plan.id));
        const e = decimalCell(a.circomInput.e);

        // The builder's own statement, recomputed by the frozen BIND producer.
        expect(a.leaves, plan.id).to.have.length(PINNED_PHYSICAL_LEAVES);
        const recomputed = psr1V1Bind(
          psr1V1BindInputFromPhysicalLeaves(a.leaves)
        );
        expect(recomputed.bind, `${plan.id} POS-02`).to.equal(a.bind);
        expect(recomputed.orderedLeaves).to.deep.equal(a.leaves);
        expect(decimalCell(a.circomInput.BIND), plan.id).to.equal(a.bind);

        // The intent fixes every leaf a fresh `e` does not move.
        PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.forEach((symbol, i) => {
          if (!E_DEPENDENT_LEAVES.has(symbol))
            expect(a.leaves[i], `${plan.id} ${symbol}`).to.equal(w.leaves[i]);
        });

        // The independent producer, re-run with the builder's `e`, agrees on all 27
        // leaves and on BIND (WB-21), and the production evaluator finds it SAT.
        const again = REF.referenceBuildRelationWitness({ ...plan, e });
        expect(again.leaves, `${plan.id} leaves`).to.deep.equal(a.leaves);
        expect(again.publicBind, `${plan.id} BIND`).to.equal(a.bind);
        const verdict = evaluatePsr1V1Relation(again as never);
        expect(verdict.satisfied, `${plan.id} SAT`).to.equal(true);
        expect(verdict.bind).to.equal(a.bind);

        // Construction product identity.
        expect(a.witnessBuilderVersion).to.equal(PSR1_WITNESS_BUILDER_VERSION);
        expect(a.circuitSourceHashSha256).to.equal(PINNED_CIRCUIT_SHA256);
        expect(a.ephemeralPublic).to.equal(leafAt(a.leaves, "B11"));
        expect(isDeepFrozen(a, plan.id)).to.equal(null);
      }
    });

    it("canonical witness field mapping: every emitted cell is the reference producer's", () => {
      for (const id of ["SV-01", "SV-03", "SV-12", "SV-13"]) {
        const plan = REF.referenceRelationPlan(id);
        const a = constructNewAttempt(intentOf(id));
        const ci = a.circomInput as Record<string, unknown>;
        const e = decimalCell(ci.e);
        expect(e >= 1n && e <= PINNED_L - 1n, id).to.equal(true);
        const w = REF.referenceBuildRelationWitness({ ...plan, e });

        // Key set and declaration order are exactly the declared signal set.
        expect(Object.keys(ci), id).to.deep.equal([...PSR1_CIRCOM_INPUT_KEYS]);

        // Scalar leaf cells, by symbol.
        const scalar: Record<string, string> = {
          B01: "B01",
          B02: "B02",
          B03: "B03",
          B04: "B04",
          B06: "B06",
          B08: "B08",
          B11: "B11",
          wLo: "B20w_lo",
          wHi: "B20w_hi",
          B21: "B21",
          B14: "B14",
          B13a: "B13a#1",
          B13b: "B13b#1",
          B13c: "B13c#1",
          B16: "B16#1",
          B17: "B17",
          B18: "B18",
        };
        for (const [key, symbol] of Object.entries(scalar))
          expect(decimalCell(ci[key]), `${id} ${key}`).to.equal(
            leafAt(w.leaves, symbol)
          );
        for (const key of ["B05a", "B05b", "B07", "B09", "B12"])
          [1, 2].forEach((slot, j) =>
            expect(
              decimalCell((ci[key] as unknown[])[j]),
              `${id} ${key}[${j}]`
            ).to.equal(leafAt(w.leaves, `${key}#${slot}`))
          );
        expect(decimalCell(ci.B01)).to.equal(PINNED_B01);
        expect(decimalCell(ci.B02)).to.equal(PINNED_B02);

        // Per-slot private cells.
        w.inputs.forEach((slot, i) => {
          const cell = (k: string): unknown => (ci[k] as unknown[])[i];
          expect(decimalCell(cell("inG0"))).to.equal(slot.g0);
          const tau = cell("inTau") as unknown[];
          const delta = cell("inDelta") as unknown[];
          expect([decimalCell(tau[0]), decimalCell(tau[1])]).to.deep.equal([
            slot.tau1,
            slot.tau2,
          ]);
          expect([decimalCell(delta[0]), decimalCell(delta[1])]).to.deep.equal([
            slot.delta1,
            slot.delta2,
          ]);
          expect(decimalCell(cell("inOwn")), `${id} inOwn[${i}]`).to.equal(
            slot.own
          );
          expect(decimalCell(cell("inDom"))).to.equal(slot.dom);
          expect(decimalCell(cell("inRNote"))).to.equal(slot.rNote);
          expect(decimalCell(cell("inNk"))).to.equal(slot.nk);
          expect(
            (cell("inSiblings") as unknown[]).map(decimalCell),
            `${id} inSiblings[${i}]`
          ).to.deep.equal(slot.siblings);
          expect(
            (cell("inDirections") as unknown[]).map((d) =>
              Number(decimalCell(d))
            ),
            `${id} inDirections[${i}]`
          ).to.deep.equal(slot.directions);
        });
        w.outputs.forEach((slot, o) => {
          const cell = (k: string): unknown => (ci[k] as unknown[])[o];
          expect(decimalCell(cell("outG0"))).to.equal(slot.g0);
          expect(decimalCell(cell("outOwn"))).to.equal(slot.own);
          expect(decimalCell(cell("outY")), `${id} outY[${o}]`).to.equal(
            slot.y
          );
          expect(decimalCell(cell("outDom"))).to.equal(slot.dom);
        });
        expect(decimalCell(ci.sk)).to.equal(w.sk);
        expect(decimalCell(ci.e)).to.equal(w.e);

        // Derived, not supplied: `own` from the one secret, `y` from `x`, and `E`
        // through the frozen producer.
        if (plan.nInActive > 0)
          expect(decimalCell((ci.inOwn as unknown[])[0])).to.equal(
            psr1V1DeliveryOwnFromSecret(w.sk)
          );
        if (plan.nOutPos > 0)
          expect(decimalCell((ci.outY as unknown[])[0])).to.equal(
            psr1V1DecodeE1(w.outputs[0].own).y
          );
        expect(a.ephemeralPublic).to.equal(
          psr1V1DeliveryEphemeralPublic(e).value
        );

        // Exactly 135 private cells, counted here independently of F-01.
        let privateCells = 0;
        for (const k of PSR1_CIRCOM_INPUT_KEYS)
          if (k !== PSR1_LITE_V1_PUBLIC_INPUT_NAME)
            privateCells += scalarCells(ci[k]);
        expect(privateCells, id).to.equal(PINNED_PRIVATE_SIGNALS);

        // Inactive slots carry the frozen pads, never invented values (WB-19).
        for (let o = plan.nOutPos; o < 2; o += 1) {
          expect(leafAt(a.leaves, `B09#${o + 1}`)).to.equal(PSR1_V1_C_PAD);
          expect(leafAt(a.leaves, `B12#${o + 1}`)).to.equal(
            PSR1_V1_B12_INACTIVE_VALUE
          );
          expect(a.ciphertexts[o]).to.equal(null);
        }
        for (let i = plan.nInActive; i < 2; i += 1)
          expect(leafAt(a.leaves, `B07#${i + 1}`)).to.equal(
            PSR1_V1_PAD_NULLIFIER
          );
        // Each active slot's six ciphertext components fold to its B12 leaf.
        for (let o = 0; o < plan.nOutPos; o += 1)
          expect(psr1V1B12(o + 1, a.ciphertexts[o]!)).to.equal(
            leafAt(a.leaves, `B12#${o + 1}`)
          );
      }
    });

    it("the only non-determinism is the internal e; nothing else is hidden (WB-21)", () => {
      const intent = intentOf("SV-03");
      const a = constructNewAttempt(intent);
      const b = constructNewAttempt(intent);
      expect(a.circomInput.e).to.not.equal(b.circomInput.e);
      PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.forEach((symbol, i) => {
        if (E_DEPENDENT_LEAVES.has(symbol))
          expect(a.leaves[i], symbol).to.not.equal(b.leaves[i]);
        else expect(a.leaves[i], symbol).to.equal(b.leaves[i]);
      });
      // Every private cell that no e-derivation touches is byte-identical.
      const eFree = PSR1_CIRCOM_INPUT_KEYS.filter(
        (k) => !["BIND", "B11", "B09", "B12", "e"].includes(k)
      );
      for (const k of eFree)
        expect(a.circomInput[k], k).to.deep.equal(b.circomInput[k]);

      // With no active output, only E, BIND and e differ.
      const z1 = constructNewAttempt(intentOf("SV-01"));
      const z2 = constructNewAttempt(intentOf("SV-01"));
      const differing = PSR1_CIRCOM_INPUT_KEYS.filter(
        (k) =>
          JSON.stringify(z1.circomInput[k]) !==
          JSON.stringify(z2.circomInput[k])
      );
      expect(differing.sort()).to.deep.equal(["B11", "BIND", "e"]);

      // Sampling is ONE call to the seam per construction, and build() calls none.
      const sf = sourceFile(WITNESS_MODULE);
      expect(
        callsIn(
          declaredFunction(sf, "constructNewAttempt"),
          "samplePsr1V1EphemeralScalar"
        )
      ).to.equal(1);
      expect(
        callsIn(
          declaredFunction(sf, "constructRebuildAfterTidCollision"),
          "samplePsr1V1FreshEphemeral"
        )
      ).to.equal(1);
      const build = declaredFunction(sf, "build");
      expect(callsIn(build, "samplePsr1V1EphemeralScalar")).to.equal(0);
      expect(callsIn(build, "samplePsr1V1FreshEphemeral")).to.equal(0);
      const code = fs.readFileSync(WITNESS_MODULE, "utf8");
      for (const re of [
        /\brandomBytes\b/,
        /\bMath\.random\b/,
        /\bDate\.now\b/,
        /\bgetRandomValues\b/,
      ])
        expect(re.test(code), re.source).to.equal(false);
    });

    it("the caller's intent is never mutated, and a frozen intent builds unchanged", () => {
      const original = mutableIntent(intentOf("SV-03"));
      const before = JSON.stringify(original, (_k, v) =>
        typeof v === "bigint" ? `${v}n` : v
      );
      constructNewAttempt(original);
      const after = JSON.stringify(original, (_k, v) =>
        typeof v === "bigint" ? `${v}n` : v
      );
      expect(after).to.equal(before);
      const frozen = deepFreeze(mutableIntent(intentOf("SV-03")));
      const a = constructNewAttempt(frozen);
      expect(a.leaves).to.have.length(PINNED_PHYSICAL_LEAVES);
    });

    it("the builder has no retransmission, reuse or lifecycle surface", () => {
      const exported = Object.keys(WITNESS).sort();
      expect(exported).to.deep.equal(
        [
          "PSR1_CIRCOM_INPUT_KEYS",
          "PSR1_PRIVATE_SIGNAL_COUNT",
          "PSR1_WITNESS_BUILDER_VERSION",
          "Psr1WitnessError",
          "constructNewAttempt",
          "constructRebuildAfterTidCollision",
          // PD-04's provenance check, the one export the boundary authority adds.
          "psr1IsConstructedAttempt",
        ].sort()
      );
      expect(constructNewAttempt.length).to.equal(1);
      expect(constructRebuildAfterTidCollision.length).to.equal(2);
      const imports = importSpecifiers(sourceFile(WITNESS_MODULE));
      for (const forbidden of [
        "./attempt_lifecycle",
        "./prover",
        "./submission_core",
      ])
        expect(imports, forbidden).to.not.include(forbidden);
      // A second argument cannot become a provider: it is never consulted.
      const trap = (): never => {
        throw new Error("a caller-supplied provider was consulted");
      };
      const a = (
        constructNewAttempt as (...x: unknown[]) => Psr1ConstructedAttempt
      )(intentOf("SV-01"), trap);
      expect(a.leaves).to.have.length(PINNED_PHYSICAL_LEAVES);
    });

    it("POS-11 — a construction seals a complete core: SC-01 … SC-12 present and non-empty", () => {
      const manifest = loadPsr1ArtifactManifest(MANIFEST_ABS);
      for (const id of ["SV-01", "SV-03"]) {
        const a = constructNewAttempt(intentOf(id));
        const core = sealPsr1SubmissionCore({
          leaves: a.leaves,
          ciphertexts: a.ciphertexts,
          circuitSourceHashSha256: a.circuitSourceHashSha256,
          artifact: psr1ArtifactIdentityFromManifest(manifest),
          proofJson: SHAPE_ONLY_PROOF_JSON,
          expectedBind: a.bind,
        });
        // SC-01
        expect(core.relation.b01).to.equal(PINNED_B01);
        expect(core.relation.b02).to.equal(PINNED_B02);
        expect(core.relation.circuitSourceHashSha256).to.equal(
          PINNED_CIRCUIT_SHA256
        );
        // SC-02 — every artifact identity field present and non-empty.
        const artifact = core.artifact as unknown as Record<string, string>;
        expect(Object.keys(artifact).sort()).to.deep.equal(
          [
            "manifestSchemaVersion",
            "provingKeyHashSha256",
            "r1csHashSha256",
            "snarkjsVersion",
            "verificationKeyHashSha256",
            "wasmHashSha256",
            "witnessBuilderVersion",
          ].sort()
        );
        for (const [k, v] of Object.entries(artifact))
          expect(v.length, k).to.be.greaterThan(0);
        expect(core.artifact.provingKeyHashSha256).to.equal(PINNED_ZKEY_SHA256);
        // SC-03 … SC-08
        expect(core.ephemeralPublic).to.equal(a.ephemeralPublic);
        expect(core.ephemeralPublic > 0n).to.equal(true);
        expect(core.outputCommitments).to.have.length(2);
        expect(core.payloadCommitments).to.have.length(2);
        expect(core.ciphertexts).to.deep.equal(a.ciphertexts);
        expect(core.wLo).to.equal(leafAt(a.leaves, "B20w_lo"));
        expect(core.wHi).to.equal(leafAt(a.leaves, "B20w_hi"));
        expect(core.leaves).to.deep.equal(a.leaves);
        expect(core.bind).to.equal(a.bind);
        // SC-09 — the original proof and its sealed 64/128/64 triple.
        expect(core.proof.encoded.proofA).to.have.length(64);
        expect(core.proof.encoded.proofB).to.have.length(128);
        expect(core.proof.encoded.proofC).to.have.length(64);
        // SC-10 — exactly one normalized public signal, equal to BIND.
        expect(core.publicSignal.order).to.deep.equal(["BIND"]);
        expect(core.publicSignal.decimal).to.deep.equal([a.bind.toString(10)]);
        expect(core.publicSignal).to.deep.equal(
          psr1V1PublicInputVector(a.bind)
        );
        // SC-11 — the descriptor and its digest.
        expect(core.boundDescriptor.digestSha256).to.match(/^[0-9a-f]{64}$/);
        expect(core.boundDescriptor.leaves).to.deep.equal(a.leaves);
        expect(core.boundDescriptor.ephemeralPublic).to.equal(
          a.ephemeralPublic
        );
        // SC-12 — the digest is the digest of the value itself.
        expect(core.coreDigestSha256).to.match(/^[0-9a-f]{64}$/);
        expect(psr1SubmissionCoreDigest(core)).to.equal(core.coreDigestSha256);
        // SC-13 — no secret has anywhere to go.
        const text = serializePsr1SubmissionCore(core).toString("utf8");
        const e = BigInt(a.circomInput.e as string);
        const sk = BigInt(a.circomInput.sk as string);
        for (const secret of [e, ...(sk > 0n ? [sk] : [])])
          for (const form of [
            secret.toString(10),
            secret.toString(16).padStart(64, "0"),
          ])
            expect(text.includes(form), `${id} core carries a secret`).to.equal(
              false
            );
      }
    });

    it("POS-11 negatives — a disagreeing BIND, ciphertext or key is refused at sealing", () => {
      const manifest = loadPsr1ArtifactManifest(MANIFEST_ABS);
      const a = constructNewAttempt(intentOf("SV-03"));
      const base = {
        leaves: a.leaves,
        ciphertexts: a.ciphertexts,
        circuitSourceHashSha256: a.circuitSourceHashSha256,
        artifact: psr1ArtifactIdentityFromManifest(manifest),
        proofJson: SHAPE_ONLY_PROOF_JSON,
        expectedBind: a.bind,
      };
      const coreRefusal = (input: unknown): Psr1CoreError => {
        try {
          sealPsr1SubmissionCore(input as never);
        } catch (e: unknown) {
          if (e instanceof Psr1CoreError) return e;
          throw e;
        }
        throw new Error("sealing succeeded");
      };
      expect(
        coreRefusal({ ...base, expectedBind: a.bind + 1n }).cause
      ).to.equal("CORE_INCONSISTENT");
      const tampered = a.ciphertexts.map((c) =>
        c === null ? null : c.slice()
      );
      tampered[0]![0] = (tampered[0]![0] + 1n) % PINNED_R;
      expect(coreRefusal({ ...base, ciphertexts: tampered }).cause).to.equal(
        "CORE_INCONSISTENT"
      );
      expect(
        coreRefusal({ ...base, e: BigInt(a.circomInput.e as string) }).cause
      ).to.equal("CORE_UNKNOWN_KEY");
      const { expectedBind, ...withoutExpectation } = base;
      void expectedBind;
      expect(sealPsr1SubmissionCore(withoutExpectation).bind).to.equal(a.bind);
    });

    it("POS-12 — the sealed core is deeply frozen and its bytes never change", () => {
      const manifest = loadPsr1ArtifactManifest(MANIFEST_ABS);
      const a = constructNewAttempt(intentOf("SV-03"));
      const core: Psr1SubmissionCore = sealPsr1SubmissionCore({
        leaves: a.leaves,
        ciphertexts: a.ciphertexts,
        circuitSourceHashSha256: a.circuitSourceHashSha256,
        artifact: psr1ArtifactIdentityFromManifest(manifest),
        proofJson: SHAPE_ONLY_PROOF_JSON,
      });
      expect(isDeepFrozen(core, "core")).to.equal(null);
      const bytesBefore = serializePsr1SubmissionCore(core);
      const digestBefore = core.coreDigestSha256;
      const c = core as any;
      const attempts: [string, () => void][] = [
        ["schemaVersion", () => (c.schemaVersion = 2)],
        ["relation", () => (c.relation = {})],
        ["relation.b01", () => (c.relation.b01 = 9n)],
        [
          "artifact.r1csHashSha256",
          () => (c.artifact.r1csHashSha256 = "0".repeat(64)),
        ],
        ["ephemeralPublic", () => (c.ephemeralPublic = 1n)],
        ["nOutPos", () => (c.nOutPos = 0)],
        ["outputCommitments[0]", () => (c.outputCommitments[0] = 1n)],
        ["payloadCommitments.push", () => c.payloadCommitments.push(1n)],
        ["ciphertexts[0][0]", () => (c.ciphertexts[0][0] = 1n)],
        ["wLo", () => (c.wLo = 0n)],
        ["wHi", () => (c.wHi = c.wHi + 1000n)],
        ["leaves[5]", () => (c.leaves[5] = 1n)],
        ["leaves.length", () => (c.leaves.length = 26)],
        ["bind", () => (c.bind = 1n)],
        ["proof.proofJson.pi_a[0]", () => (c.proof.proofJson.pi_a[0] = "3")],
        ["proof.encoded.proofA[0]", () => (c.proof.encoded.proofA[0] = 0xff)],
        ["publicSignal.decimal[0]", () => (c.publicSignal.decimal[0] = "1")],
        ["boundDescriptor.leaves[0]", () => (c.boundDescriptor.leaves[0] = 3n)],
        [
          "boundDescriptor.digestSha256",
          () => (c.boundDescriptor.digestSha256 = "x"),
        ],
        ["coreDigestSha256", () => (c.coreDigestSha256 = "0".repeat(64))],
        ["new field", () => (c.e = 5n)],
        ["delete", () => delete c.proof],
      ];
      for (const [what, attempt] of attempts)
        expect(attempt, what).to.throw(TypeError);
      expect(serializePsr1SubmissionCore(core).equals(bytesBefore)).to.equal(
        true
      );
      expect(core.coreDigestSha256).to.equal(digestBefore);
      expect(psr1SubmissionCoreDigest(core)).to.equal(digestBefore);
    });
  });

  describe("§34.2 witness negative", () => {
    it("WN-01 — a wrong primitive or a dense null is SCHEMA_WRONG_TYPE", () => {
      const cases: [string, (m: any) => void][] = [
        ["b03 number", (m) => (m.b03 = 7)],
        ["b03 string", (m) => (m.b03 = "7")],
        ["b17 null", (m) => (m.b17 = null)],
        ["wLo number", (m) => (m.wLo = 1)],
        ["ownerSecret undefined", (m) => (m.ownerSecret = undefined)],
        ["inputs[0].g0 number", (m) => (m.inputs[0].g0 = 1)],
        ["inputs[0].leafIndex bigint", (m) => (m.inputs[0].leafIndex = 0n)],
        ["inputs[0].leafIndex 1.5", (m) => (m.inputs[0].leafIndex = 1.5)],
        ["inputs[0].siblings[3] null", (m) => (m.inputs[0].siblings[3] = null)],
        [
          "outputs[0].recipientOwn string",
          (m) => (m.outputs[0].recipientOwn = "5"),
        ],
        ["domainLeg.active 1", (m) => (m.domainLeg.active = 1)],
        ["domainLeg null", (m) => (m.domainLeg = null)],
        ["inputs object", (m) => (m.inputs = {})],
        ["inputs[0] array", (m) => (m.inputs[0] = [])],
        ["outputs null", (m) => (m.outputs = null)],
      ];
      for (const [what, mutate] of cases) {
        const m = mutableIntent(intentOf("SV-03"));
        mutate(m);
        expectRefusal(() => constructNewAttempt(m), "SCHEMA_WRONG_TYPE", what);
      }
      for (const whole of [
        null,
        undefined,
        7n,
        "intent",
        [],
        new (class X {})(),
      ])
        expectRefusal(
          () => constructNewAttempt(whole as never),
          "SCHEMA_WRONG_TYPE",
          String(whole)
        );
    });

    it("WN-02 — every missing required cell is SCHEMA_MISSING_CELL, never a default", () => {
      const top = Object.keys(intentOf("SV-03"));
      for (const key of top) {
        const m = mutableIntent(intentOf("SV-03"));
        delete m[key];
        expectRefusal(() => constructNewAttempt(m), "SCHEMA_MISSING_CELL", key);
      }
      for (const key of Object.keys(intentOf("SV-03").inputs[0])) {
        const m = mutableIntent(intentOf("SV-03"));
        delete m.inputs[1][key];
        expectRefusal(
          () => constructNewAttempt(m),
          "SCHEMA_MISSING_CELL",
          `inputs[1].${key}`
        );
      }
      for (const key of Object.keys(intentOf("SV-03").outputs[0])) {
        const m = mutableIntent(intentOf("SV-03"));
        delete m.outputs[0][key];
        expectRefusal(
          () => constructNewAttempt(m),
          "SCHEMA_MISSING_CELL",
          `outputs[0].${key}`
        );
      }
      for (const key of Object.keys(intentOf("SV-03").domainLeg)) {
        const m = mutableIntent(intentOf("SV-03"));
        delete m.domainLeg[key];
        expectRefusal(
          () => constructNewAttempt(m),
          "SCHEMA_MISSING_CELL",
          `domainLeg.${key}`
        );
      }
    });

    it("WN-03 — a hole in a declared-length array is SCHEMA_SPARSE_ARRAY", () => {
      const holes: [string, (m: any) => void][] = [
        ["siblings[5] deleted", (m) => delete m.inputs[0].siblings[5]],
        ["siblings[0] deleted", (m) => delete m.inputs[1].siblings[0]],
        ["siblings[17] deleted", (m) => delete m.inputs[0].siblings[17]],
        [
          "siblings built sparse",
          (m) => {
            const s = new Array(18);
            for (let h = 0; h < 18; h += 1) if (h !== 9) s[h] = 0n;
            m.inputs[0].siblings = s;
          },
        ],
        ["inputs[0] deleted", (m) => delete m.inputs[0]],
        ["outputs[1] deleted", (m) => delete m.outputs[1]],
      ];
      for (const [what, mutate] of holes) {
        const m = mutableIntent(intentOf("SV-03"));
        mutate(m);
        expectRefusal(
          () => constructNewAttempt(m),
          "SCHEMA_SPARSE_ARRAY",
          what
        );
      }
      // A width violation is a different class, and is not reported as a hole.
      for (const [what, mutate] of [
        ["siblings 17", (m: any) => m.inputs[0].siblings.pop()],
        ["siblings 19", (m: any) => m.inputs[0].siblings.push(0n)],
        ["three inputs", (m: any) => m.inputs.push({ ...m.inputs[0] })],
        ["three outputs", (m: any) => m.outputs.push({ ...m.outputs[0] })],
      ] as [string, (m: any) => void][]) {
        const m = mutableIntent(intentOf("SV-03"));
        mutate(m);
        expectRefusal(() => constructNewAttempt(m), "SCHEMA_WRONG_WIDTH", what);
      }
    });

    it("WN-04 — a non-canonical Fr is RANGE_NOT_CANONICAL_FR and is never reduced", () => {
      const bad = [PINNED_R, PINNED_R + 5n, (1n << 256n) - 1n, -1n];
      const sites: [string, (m: any, v: bigint) => void][] = [
        ["b03", (m, v) => (m.b03 = v)],
        ["b17", (m, v) => (m.b17 = v)],
        ["b18", (m, v) => (m.b18 = v)],
        ["b21", (m, v) => (m.b21 = v)],
        ["ownerSecret", (m, v) => (m.ownerSecret = v)],
        ["inputs[0].rNote", (m, v) => (m.inputs[0].rNote = v)],
        ["inputs[1].nk", (m, v) => (m.inputs[1].nk = v)],
        ["inputs[0].dom", (m, v) => (m.inputs[0].dom = v)],
        ["inputs[0].siblings[4]", (m, v) => (m.inputs[0].siblings[4] = v)],
        ["inputs[0].shardId", (m, v) => (m.inputs[0].shardId = v)],
        ["outputs[1].recipientOwn", (m, v) => (m.outputs[1].recipientOwn = v)],
        ["domainLeg.admitted", (m, v) => (m.domainLeg.admitted = v)],
      ];
      for (const [site, set] of sites)
        for (const v of bad) {
          const m = mutableIntent(intentOf("SV-03"));
          set(m, v);
          const err = expectRefusal(
            () => constructNewAttempt(m),
            "RANGE_NOT_CANONICAL_FR",
            `${site}=${v}`
          );
          // The refusal names the path, never the (possibly secret) value.
          if (v > 1000n)
            expect(err.message.includes(v.toString(10))).to.equal(false);
        }
      // Never reduced: r + b17 is not treated as b17.
      const m = mutableIntent(intentOf("SV-03"));
      m.b17 = PINNED_R + intentOf("SV-03").b17;
      expectRefusal(
        () => constructNewAttempt(m),
        "RANGE_NOT_CANONICAL_FR",
        "r+b17"
      );
      // r - 1 at an opaque Fr position is canonical and admitted.
      const top = mutableIntent(intentOf("SV-03"));
      top.b17 = PINNED_R - 1n;
      expect(
        constructNewAttempt(top).leaves[
          PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.indexOf("B17")
        ]
      ).to.equal(PINNED_R - 1n);
    });

    it("WN-05 — an out-of-range u64 atom is RANGE_NOT_U64 and is never wrapped", () => {
      const sites: [string, (m: any, v: bigint) => void][] = [
        ["wLo", (m, v) => (m.wLo = v)],
        ["wHi", (m, v) => (m.wHi = v)],
        ["inputs[0].g0", (m, v) => (m.inputs[0].g0 = v)],
        ["inputs[1].tau2", (m, v) => (m.inputs[1].tau2 = v)],
        ["outputs[0].delta1", (m, v) => (m.outputs[0].delta1 = v)],
      ];
      for (const [site, set] of sites)
        for (const v of [U64_LIMIT, U64_LIMIT + 3n, -1n]) {
          const m = mutableIntent(intentOf("SV-03"));
          set(m, v);
          expectRefusal(
            () => constructNewAttempt(m),
            "RANGE_NOT_U64",
            `${site}=${v}`
          );
        }
      for (const idx of [2 ** 18, -1]) {
        const m = mutableIntent(intentOf("SV-03"));
        m.inputs[0].leafIndex = idx;
        expectRefusal(
          () => constructNewAttempt(m),
          "RANGE_NOT_U64",
          `leafIndex ${idx}`
        );
      }
      // 2^64 - 1 is inside the domain and is admitted, not refused.
      const edge = mutableIntent(intentOf("SV-03"));
      edge.wHi = U64_LIMIT - 1n;
      expect(leafAt(constructNewAttempt(edge).leaves, "B20w_hi")).to.equal(
        U64_LIMIT - 1n
      );
    });

    it("WN-06 — a wrong B01 or B02 is refused as IDENTITY_VERSION_MISMATCH", async () => {
      // The builder EMITS B01/B02 from the frozen registry and never takes them from
      // the caller (WB-03, WB-04): every construction carries the frozen values.
      const a = constructNewAttempt(intentOf("SV-03"));
      expect(leafAt(a.leaves, "B01")).to.equal(PINNED_B01);
      expect(leafAt(a.leaves, "B02")).to.equal(PINNED_B02);

      // The intent is the builder's WHOLE input (WB-API). Presenting a wrong B01 or
      // B02 through it is the only channel the accepted API has, and the closed schema
      // refuses it as an undeclared key (WN-08) before any identity comparison.
      const observed: string[] = [];
      for (const key of ["b01", "b02", "B01", "B02"]) {
        const m = mutableIntent(intentOf("SV-03"));
        m[key] = 3n;
        observed.push(witnessRefusal(() => constructNewAttempt(m)).cause);
      }
      expect(observed).to.deep.equal(repeatCause("SCHEMA_UNKNOWN_KEY", 4));

      // WN-06 requires the builder to REFUSE a wrong B01/B02 with
      // IDENTITY_VERSION_MISMATCH (§34.2; WB-20 lists the class). A class F-01 never
      // raises cannot satisfy WN-06 under any input.
      const raised = raisedCauses(WITNESS_MODULE);
      expect(
        raised.has("IDENTITY_VERSION_MISMATCH"),
        "F-01 declares IDENTITY_VERSION_MISMATCH (witness.ts Psr1WitnessRefusal) but " +
          "has NO raise site for it; B01/B02 are registry constants with no input " +
          "channel, so WN-06 has no reachable trigger in the accepted builder " +
          `(raised classes: ${[...raised].sort().join(", ")})`
      ).to.equal(true);

      // And the refusal is REACHED. F-01 confirms the versions its PRODUCED leaves and
      // cells carry against the registry's bindings, not against the values it handed
      // the BIND producer, so a producer emitting a drifted version is refused. One
      // `bind.ts` version export is drifted in a scratch copy; that copy's unmodified
      // builder must refuse with exactly IDENTITY_VERSION_MISMATCH, for each version.
      // A guard comparing the producer's value with itself would build instead.
      for (const [exported, registry, symbol] of [
        [
          "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
          "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
          "B01",
        ],
        [
          "PSR1_V1_B02_RELATION_ENCODING_VERSION",
          "ID_PSR1_RELATION_ENCODING_VERSION_V1",
          "B02",
        ],
      ] as const) {
        const frozen = `export const ${exported} =\n  ${registry};`;
        const err = await inScratchLayout(
          (root) => {
            const bind = path.join(root, "lib", "psr1", "bind.ts");
            const text = fs.readFileSync(bind, "utf8");
            expect(text.split(frozen).length - 1, frozen).to.equal(1);
            fs.writeFileSync(
              bind,
              text.replace(
                frozen,
                `export const ${exported} =\n  ${registry} + 1n;`
              )
            );
          },
          (copy) =>
            copyRefusal(copy, () => copy.constructNewAttempt(intentOf("SV-03")))
        );
        expect(err.cause, symbol).to.equal("IDENTITY_VERSION_MISMATCH");
        expect(err.message, symbol).to.include(`${symbol} leaf`);
      }
    });

    it("WN-07 — a wrong circuit digest is refused as IDENTITY_CIRCUIT_DIGEST_MISMATCH", async () => {
      const a = constructNewAttempt(intentOf("SV-03"));
      expect(a.circuitSourceHashSha256).to.equal(PINNED_CIRCUIT_SHA256);
      expect(sha256File(CIRCUIT_ABS)).to.equal(PINNED_CIRCUIT_SHA256);

      for (const key of [
        "circuitSourceHashSha256",
        "circuit_source_hash_sha256",
      ]) {
        const m = mutableIntent(intentOf("SV-03"));
        m[key] = "0".repeat(64);
        expectRefusal(() => constructNewAttempt(m), "SCHEMA_UNKNOWN_KEY", key);
      }

      // WB-05: "A builder that cannot confirm the digest REFUSES." F-01 must own a
      // raise site for the WN-07 class; a builder that only records the imported
      // constant, and reads no circuit bytes, never confirms anything.
      const imports = importSpecifiers(sourceFile(WITNESS_MODULE));
      const raised = raisedCauses(WITNESS_MODULE);
      expect(
        raised.has("IDENTITY_CIRCUIT_DIGEST_MISMATCH"),
        "F-01 declares IDENTITY_CIRCUIT_DIGEST_MISMATCH but has NO raise site for it " +
          `and performs no digest confirmation (imports: ${imports.join(
            ", "
          )}); ` +
          "WN-07 has no reachable trigger in the accepted builder. The circuit " +
          "identity is bound downstream by F-03 (PROVER_ARTIFACT_BINDING), which is " +
          "a different owner and a different refusal class"
      ).to.equal(true);

      // And the refusal is REACHED from the bytes. A scratch copy whose circuit source
      // differs by one appended byte must make its unmodified builder refuse with
      // exactly IDENTITY_CIRCUIT_DIGEST_MISMATCH, naming the digest of THOSE bytes;
      // an unaltered copy builds. A guard comparing the constant with itself would
      // build in both.
      const builds = await inScratchLayout(
        () => undefined,
        (copy) =>
          copy.constructNewAttempt(intentOf("SV-03")).circuitSourceHashSha256
      );
      expect(builds).to.equal(PINNED_CIRCUIT_SHA256);
      const alteredDigest = crypto
        .createHash("sha256")
        .update(
          Buffer.concat([fs.readFileSync(CIRCUIT_ABS), Buffer.from("\n")])
        )
        .digest("hex");
      const err = await inScratchLayout(
        (root) =>
          fs.appendFileSync(
            path.join(root, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
            "\n"
          ),
        (copy) =>
          copyRefusal(copy, () => copy.constructNewAttempt(intentOf("SV-03")))
      );
      expect(err.cause).to.equal("IDENTITY_CIRCUIT_DIGEST_MISMATCH");
      expect(err.message).to.include(alteredDigest);
      expect(err.message).to.include(PINNED_CIRCUIT_SHA256);
    });

    it("WN-08 — an undeclared top-level or per-slot key is SCHEMA_UNKNOWN_KEY", () => {
      const cases: [string, (m: any) => void][] = [
        ["top extra", (m) => (m.extra = 1n)],
        ["top own", (m) => (m.own = 1n)],
        [
          "inputs[0].own (derived, not supplied)",
          (m) => (m.inputs[0].own = 1n),
        ],
        [
          "inputs[0].directions (derived)",
          (m) => (m.inputs[0].directions = []),
        ],
        ["inputs[1].extra", (m) => (m.inputs[1].extra = 0n)],
        ["outputs[0].y (derived)", (m) => (m.outputs[0].y = 1n)],
        ["outputs[0].rNote (derived D_o(7))", (m) => (m.outputs[0].rNote = 1n)],
        ["outputs[1].nk (derived D_o(8))", (m) => (m.outputs[1].nk = 1n)],
        ["domainLeg.extra", (m) => (m.domainLeg.extra = 0n)],
        ["symbol key", (m) => (m[Symbol("side")] = 1n)],
        ["siblings named prop", (m) => (m.inputs[0].siblings.extra = 0n)],
        ["siblings '01' index", (m) => (m.inputs[0].siblings["01"] = 0n)],
        ["inputs named prop", (m) => (m.inputs.extra = {})],
        [
          "accessor",
          (m) => {
            const v = m.b17;
            delete m.b17;
            Object.defineProperty(m, "b17", { get: () => v, enumerable: true });
          },
        ],
      ];
      for (const [what, mutate] of cases) {
        const m = mutableIntent(intentOf("SV-03"));
        mutate(m);
        expectRefusal(() => constructNewAttempt(m), "SCHEMA_UNKNOWN_KEY", what);
      }
      // An exotic or class-instance intent is refused as the wrong type, not admitted.
      const proto = Object.create({ inherited: 1n });
      Object.assign(proto, mutableIntent(intentOf("SV-03")));
      expectRefusal(
        () => constructNewAttempt(proto),
        "SCHEMA_WRONG_TYPE",
        "proto"
      );
    });

    it("WN-09 — any key that could carry e, a previous attempt or a provider is refused", () => {
      const forbidden = [
        "e",
        "reuseE",
        "oldE",
        "retrySecret",
        "reuseWitnessRandomness",
        "withEphemeral",
        "seedFrom",
        "fromPreviousAttempt",
        "PSR1_TEST_E",
        "provider",
        "rng",
        "randomBytes",
        "byteSource",
        "entropy",
        "seed",
        "ephemeralScalar",
        "transitionSecret",
        "previousCore",
      ];
      for (const key of forbidden) {
        const top = mutableIntent(intentOf("SV-03"));
        top[key] =
          key === "provider" || key === "randomBytes"
            ? () => Buffer.alloc(32)
            : 1n;
        expectRefusal(
          () => constructNewAttempt(top),
          "SCHEMA_UNKNOWN_KEY",
          key
        );
        for (const where of ["inputs", "outputs"] as const) {
          const slot = mutableIntent(intentOf("SV-03"));
          slot[where][0][key] = 1n;
          expectRefusal(
            () => constructNewAttempt(slot),
            "SCHEMA_UNKNOWN_KEY",
            `${where}[0].${key}`
          );
        }
        const rebuild = mutableIntent(intentOf("SV-03"));
        rebuild[key] = 1n;
        expectRefusal(
          () => constructRebuildAfterTidCollision(rebuild, 1n),
          "SCHEMA_UNKNOWN_KEY",
          `rebuild ${key}`
        );
      }
    });
  });

  describe("§34.10 prover-refusal side (no key material)", () => {
    const setUp = (dir: string, overrides: Record<string, string> = {}) => ({
      circuitSource: CIRCUIT_ABS,
      r1cs: standIn(dir, "unrelated-bytes-1.txt", "not an r1cs"),
      wasm: standIn(dir, "unrelated-bytes-2.txt", "not a wasm"),
      provingKey: standIn(dir, "unrelated-bytes-3.txt", "not a proving key"),
      verificationKey: standIn(dir, "unrelated-bytes-4.txt", "not a vk"),
      ...overrides,
    });
    const noProverScratch = (dir: string): void => {
      expect(
        fs.readdirSync(dir).filter((n) => n.startsWith("psr1-prove-")),
        "a prover scratch directory was created"
      ).to.deep.equal([]);
    };

    it("ZK-T1 — an absent active final zkey fails closed before any proving work", () => {
      withScratch((dir) => {
        const scratch = fs.mkdtempSync(path.join(dir, "s-"));
        const attempt = constructNewAttempt(intentOf("SV-01"));
        const err = proverRefusal(() =>
          proveNewAttempt({
            attempt,
            manifestPath: MANIFEST_ABS,
            artifacts: setUp(dir, {
              provingKey: path.join(dir, "absent.zkey"),
            }),
            scratchDir: scratch,
          })
        );
        expect(err).to.be.instanceOf(Psr1ProverError);
        expect((err as Psr1ProverError).cause).to.equal(
          "PROVER_ARTIFACT_BINDING"
        );
        expect(err.message).to.include("provingKey");
        noProverScratch(scratch);
        expect(fs.readdirSync(scratch)).to.deep.equal([]);
      });
    });

    it("ZK-T2 — a zkey digest mismatch is a typed refusal naming both digests", () => {
      withScratch((dir) => {
        const manifest = loadPsr1ArtifactManifest(MANIFEST_ABS);
        const artifacts = setUp(dir);
        const wrong = sha256File(artifacts.provingKey);

        // The exact F-04 gate the prover runs, over the zkey row: both digests named.
        try {
          assertPsr1ArtifactDigestsPartial(manifest, {
            provingKey: artifacts.provingKey,
          });
          expect.fail("the digest gate admitted a mismatching zkey");
        } catch (e: unknown) {
          expect(e).to.be.instanceOf(Psr1ManifestError);
          expect((e as Psr1ManifestError).cause).to.equal(
            "ARTIFACT_DIGEST_MISMATCH"
          );
          expect((e as Error).message).to.include(
            `recorded ${PINNED_ZKEY_SHA256}`
          );
          expect((e as Error).message).to.include(`observed ${wrong}`);
        }
        // And the availability gate the prover runs last refuses it too (VK-12).
        expect(() =>
          assertPsr1ActiveProvingKeyUsable(manifest, artifacts.provingKey)
        ).to.throw(Psr1ManifestError, /PROVING_KEY_UNAVAILABLE/);

        // Through the prover itself: the digest gate refuses before any scratch, and
        // F-04's refusal propagates UNRELABELLED (F-03 owns no digest class).
        const scratch = fs.mkdtempSync(path.join(dir, "s-"));
        const err = proverRefusal(() =>
          proveNewAttempt({
            attempt: constructNewAttempt(intentOf("SV-01")),
            manifestPath: MANIFEST_ABS,
            artifacts,
            scratchDir: scratch,
          })
        );
        expect(err).to.be.instanceOf(Psr1ManifestError);
        expect((err as Psr1ManifestError).cause).to.equal(
          "ARTIFACT_DIGEST_MISMATCH"
        );
        expect(err.message).to.match(
          /recorded [0-9a-f]{64}, observed [0-9a-f]{64}/
        );
        noProverScratch(scratch);
      });
    });

    it("ZK-T4 — the prover path cannot treat an active VK as usable without its key", () => {
      withScratch((dir) => {
        const raw = JSON.parse(fs.readFileSync(MANIFEST_ABS, "utf8"));
        const retired = validatePsr1ArtifactManifest({
          ...raw,
          proving_key_retention: "retired",
        });
        const active = loadPsr1ArtifactManifest(MANIFEST_ABS);
        for (const [what, m, p] of [
          ["retired", retired, path.join(dir, "absent.zkey")],
          ["active, absent", active, path.join(dir, "absent.zkey")],
          [
            "active, wrong bytes",
            active,
            standIn(dir, "wrong.txt", "not a key"),
          ],
        ] as const)
          expect(() => assertPsr1ActiveProvingKeyUsable(m, p), what).to.throw(
            Psr1ManifestError,
            /PROVING_KEY_UNAVAILABLE/
          );
        // The prover's artifact binding ends in exactly that gate, before any scratch.
        const bind = declaredFunction(
          sourceFile(PROVER_MODULE),
          "bindArtifacts"
        );
        expect(callsIn(bind, "assertPsr1ActiveProvingKeyUsable")).to.equal(1);
        const prove = declaredFunction(
          sourceFile(PROVER_MODULE),
          "proveNewAttempt"
        );
        const body = prove.body!.statements.map((s) => s.getText());
        const bindAt = body.findIndex((t) => t.includes("bindArtifacts("));
        const scratchAt = body.findIndex((t) => t.includes("makeScratch("));
        expect(bindAt).to.be.greaterThan(-1);
        expect(bindAt).to.be.lessThan(scratchAt);
      });
    });

    it("WG-BIND at the prover: an attempt under another identity is refused before work", () => {
      withScratch((dir) => {
        const attempt = constructNewAttempt(intentOf("SV-01"));
        const scratch = fs.mkdtempSync(path.join(dir, "s-"));
        const other = { ...attempt, circuitSourceHashSha256: "0".repeat(64) };
        const err = proverRefusal(() =>
          proveNewAttempt({
            attempt: other as never,
            manifestPath: MANIFEST_ABS,
            artifacts: setUp(dir),
            scratchDir: scratch,
          })
        );
        expect((err as Psr1ProverError).cause).to.equal(
          "PROVER_ARTIFACT_BINDING"
        );
        noProverScratch(scratch);
        // Refusal messages carry no witness content.
        const e = attempt.circomInput.e as string;
        expect(err.message.includes(e)).to.equal(false);
      });
    });
  });
});

function repeatCause(
  cause: Psr1WitnessRefusal,
  n: number
): Psr1WitnessRefusal[] {
  return new Array(n).fill(cause);
}
