// PSR-1 Lite V1 — B10 Policy-C lifecycle: §34.5 RT-01 … RT-32 and §34.7 BD-T1 … BD-T6
// (plan entry F-13).
//
// THREE OPERATIONS, NAMED, AND NO FOURTH (§9.7, §19):
//   TRANSPORT_RETRANSMISSION   the SAME sealed core, replayed; the record advances only
//   OUTER_ENVELOPE_REFRESH     the SAME sealed core under new freshness material, allowed
//                              only when the rebuilt descriptor is byte-equal
//   PSR_REBUILD                a NEW attempt with a fresh `e`, terminate-then-promote
//
// RUNTIME FACTS ARE INJECTED, NOT IMPLEMENTED (RT-NOTE). Observed slots, TID
// consumption, acceptance reports and the transport are host-level fakes of the OUTCOME.
// Nothing here writes a PDA, a Clock check, a verifier call or an instruction
// serializer. The one piece of test infrastructure with behaviour is `RecordStore`, an
// in-memory compare-and-swap map standing in for the wallet's durable store (§32): it
// writes a record only when the stored version is exactly one behind, which is the
// storage half of AT-02 step 2 that F-15 leaves to its caller.
//
// NO PROVING. A sealed core needs a proof object that F-14's closed admission accepts.
// `shapeOnlyProofJson` below is built from the BN254 G1/G2 generators; it passes shape
// and Fq-range admission and verifies nothing. Every case here asserts RETENTION of the
// sealed bytes (§34.6), never verification.
//
// NO RNG PATCHING. Retransmission's "zero RNG / builder / prover invocations" (RT-02 …
// RT-04) is asserted on F-15's import closure, which is how F-15 makes it structurally
// true; the fresh-E guard (RT-16) is driven through F-16's named test-only seam.

import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as ts from "typescript";

import * as REF from "./reference/psr1_v1/relation";
import {
  PSR1_REBUILD_REASONS,
  PSR1_TERMINAL_STATES,
  Psr1AttemptRecord,
  Psr1LifecycleError,
  Psr1RebuildReason,
  Psr1RebuildRequirement,
  Psr1ReplacementResult,
  abandonAttempt,
  createLiveAttemptRecord,
  observeAcceptance,
  observeExpiry,
  observeLateAcceptance,
  observeSiblingAcceptance,
  observeTidCollision,
  promoteReplacement,
  rebuildRequirementForTerminatedAttempt,
  refreshOuterEnvelope,
  requestRebuild,
  retransmitValidAttempt,
} from "../lib/psr1/attempt_lifecycle";
import * as LIFECYCLE from "../lib/psr1/attempt_lifecycle";
import {
  Psr1ArtifactIdentity,
  Psr1BoundMaterialDescriptor,
  Psr1SubmissionCore,
  deserializePsr1SubmissionCore,
  psr1BoundDescriptorsEqual,
  psr1SubmissionCoreDigest,
  psr1V1BindInputFromPhysicalLeaves,
  psr1V1BoundMaterialDescriptor,
  sealPsr1SubmissionCore,
  serializePsr1BoundMaterialDescriptor,
  serializePsr1SubmissionCore,
} from "../lib/psr1/submission_core";
import * as CORE from "../lib/psr1/submission_core";
import {
  Psr1ConstructedAttempt,
  Psr1TransitionIntent,
  constructNewAttempt,
  constructRebuildAfterTidCollision,
} from "../lib/psr1/witness";
import * as WITNESS from "../lib/psr1/witness";
import * as PROVER from "../lib/psr1/prover";
import { proveNewAttempt } from "../lib/psr1/prover";
import {
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_MANIFEST_PATH,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
  validatePsr1ArtifactManifest,
  Psr1ManifestError,
} from "../lib/psr1/artifact_manifest";
import { PSR1_V1_BIND_PHYSICAL_LEAF_ORDER, psr1V1Bind } from "../lib/psr1/bind";
import {
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  initPsr1Delivery,
  psr1V1ConstructorDelivery,
  psr1V1DeliveryEphemeralPublic,
} from "../lib/psr1/delivery";
import { computeLeafCommitment } from "../lib/psr1/leaf";
import { __psr1TestOnlySampleFreshEphemeral } from "../lib/psr1/rng";
import { bigintToHex32BE } from "../lib/zk_prover/public_inputs";

const REPO_ROOT = path.resolve(__dirname, "..");
const rel = (...p: string[]): string => path.join(REPO_ROOT, ...p);
const LIFECYCLE_ABS = rel("lib", "psr1", "attempt_lifecycle.ts");
const WITNESS_ABS = rel("lib", "psr1", "witness.ts");
const RNG_ABS = rel("lib", "psr1", "rng.ts");

// ── Frozen literals, stated HERE ──────────────────────────────────────────────

const PINNED_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const PINNED_L =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
/** §9.10.2: x(1·B) and x((l−1)·B) on Baby Jubjub, the circuit's own BASE. */
const PINNED_X_1B =
  5299619240641551281634865583518297030282874472190772894086521144482721001553n;
const PINNED_X_LM1_B =
  16588623631197723940611540161738978058265489928225261449611683042093087494064n;
const PINNED_REBUILD_REASONS = [
  "EXPIRED",
  "TID_CONSUMED_OR_COLLIDED",
  "BOUND_MUTATION",
  "ARTIFACT_IDENTITY_MISMATCH",
  "ABANDON_AND_RECONSTRUCT",
];
const PINNED_TERMINAL_STATES = [
  "ACCEPTED",
  "EXPIRED",
  "COLLIDED",
  "ABANDONED",
  "SUPERSEDED",
];
const BN254_FQ =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;

// ── Fixtures built in-test from the B09 SAT plans ─────────────────────────────

const leafAt = (leaves: readonly bigint[], symbol: string): bigint =>
  leaves[PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.indexOf(symbol)];
const leafIndex = (symbol: string): number =>
  PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.indexOf(symbol);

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

/** A Groth16 proof OBJECT from the BN254 generators. Verifies nothing (header). */
function shapeOnlyProofJson(variant: number): Record<string, unknown> {
  const y = variant === 0 ? 2n : BN254_FQ - 2n;
  return {
    protocol: "groth16",
    curve: "bn128",
    pi_a: ["1", y.toString(), "1"],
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

// ── The wallet store stand-in ─────────────────────────────────────────────────

class StoreCasConflict extends Error {
  constructor(id: string, stored: number, attempted: number) {
    super(
      `store CAS conflict on ${id}: stored v${stored}, write targeted v${attempted}`
    );
    this.name = "StoreCasConflict";
  }
}

/**
 * The wallet's durable store, reduced to what AT-02 needs: records by attempt id, a
 * CAS write that lands only one version past the stored record, and retained core
 * bytes for audit (AT-07). F-15 is pure over its inputs; this is where "stale" means
 * something.
 */
class RecordStore {
  private readonly records = new Map<string, Psr1AttemptRecord>();
  private readonly coreBytes = new Map<string, Buffer>();

  insert(r: Psr1AttemptRecord, core: Psr1SubmissionCore): void {
    if (this.records.has(r.attemptId)) throw new Error(`${r.attemptId} exists`);
    this.records.set(r.attemptId, r);
    this.coreBytes.set(
      core.coreDigestSha256,
      serializePsr1SubmissionCore(core)
    );
  }

  read(id: string): Psr1AttemptRecord {
    const r = this.records.get(id);
    if (r === undefined) throw new Error(`${id} unknown`);
    return r;
  }

  write(next: Psr1AttemptRecord): void {
    const stored = this.read(next.attemptId);
    if (stored.recordVersion !== next.recordVersion - 1)
      throw new StoreCasConflict(
        next.attemptId,
        stored.recordVersion,
        next.recordVersion
      );
    this.records.set(next.attemptId, next);
  }

  /** AT-02: the old record's CAS write first; the new LIVE record only after it. */
  promote(result: Psr1ReplacementResult, newCore: Psr1SubmissionCore): void {
    this.write(result.supersededRecord);
    this.insert(result.replacement, newCore);
  }

  core(digest: string): Buffer {
    const b = this.coreBytes.get(digest);
    if (b === undefined) throw new Error("core not retained");
    return b;
  }

  liveIds(): string[] {
    return [...this.records.values()]
      .filter((r) => r.lifecycleState === "LIVE")
      .map((r) => r.attemptId)
      .sort();
  }
}

function lifecycleRefusal(fn: () => unknown): Psr1LifecycleError {
  try {
    fn();
  } catch (e: unknown) {
    if (e instanceof Psr1LifecycleError) return e;
    throw new Error(
      `expected a Psr1LifecycleError, got ${
        e instanceof Error ? `${e.name}: ${e.message}` : String(e)
      }`
    );
  }
  throw new Error("expected a lifecycle refusal, but the operation succeeded");
}

function outcomeOf(fn: () => unknown): string {
  try {
    fn();
    return "ACCEPTED_BY_F15";
  } catch (e: unknown) {
    if (e instanceof Psr1LifecycleError)
      return `${e.cause}${e.rebuildReason ? `/${e.rebuildReason}` : ""}`;
    return e instanceof Error
      ? `${e.name}: ${e.message.slice(0, 80)}`
      : String(e);
  }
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

function relativeImports(abs: string): string[] {
  const out: string[] = [];
  sourceFile(abs).statements.forEach((st) => {
    if (!ts.isImportDeclaration(st) && !ts.isExportDeclaration(st)) return;
    const spec = st.moduleSpecifier;
    if (spec === undefined || !ts.isStringLiteral(spec)) return;
    if (!spec.text.startsWith(".")) {
      out.push(`pkg:${spec.text}`);
      return;
    }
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
    if (!cur.startsWith("pkg:"))
      relativeImports(cur).forEach((n) => stack.push(n));
  }
  return seen;
}

function functionNamed(abs: string, name: string): ts.FunctionDeclaration {
  const f = sourceFile(abs).statements.find(
    (s): s is ts.FunctionDeclaration =>
      ts.isFunctionDeclaration(s) && s.name?.text === name
  );
  if (f === undefined) throw new Error(`${name} not declared in ${abs}`);
  return f;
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

function be32(x: bigint): Buffer {
  return Buffer.from(x.toString(16).padStart(64, "0"), "hex");
}

function withTemp<T>(fn: (dir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "psr1-f13-"));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ─────────────────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B10 Policy-C retry / hybrid lifecycle (F-13)", function () {
  this.timeout(1800000);

  let LIVE: Psr1ArtifactIdentity;
  let CIRCUIT: string;
  let baseWitness: REF.ReferenceRelationWitness;
  let intent: Psr1TransitionIntent;
  let seq = 0;
  const newId = (tag: string): string => `attempt-${tag}-${(seq += 1)}`;

  const seal = (
    a: Psr1ConstructedAttempt,
    variant = 0,
    overrides: Record<string, unknown> = {}
  ): Psr1SubmissionCore =>
    sealPsr1SubmissionCore({
      leaves: a.leaves,
      ciphertexts: a.ciphertexts,
      circuitSourceHashSha256: a.circuitSourceHashSha256,
      artifact: LIVE,
      proofJson: shapeOnlyProofJson(variant),
      expectedBind: a.bind,
      ...overrides,
    } as never);

  /** A fresh construction, sealed, recorded LIVE in a fresh store. */
  const liveAttempt = (i: Psr1TransitionIntent = intent) => {
    const attempt = constructNewAttempt(i);
    const core = seal(attempt);
    const record = createLiveAttemptRecord({ attemptId: newId("A"), core });
    const store = new RecordStore();
    store.insert(record, core);
    return { attempt, core, record, store, id: record.attemptId };
  };

  const retransmit = (
    store: RecordStore,
    id: string,
    core: Psr1SubmissionCore,
    slot: bigint,
    expectedVersion = store.read(id).recordVersion,
    currentArtifact: Psr1ArtifactIdentity = LIVE
  ): Psr1AttemptRecord => {
    const next = retransmitValidAttempt({
      record: store.read(id),
      core,
      expectedVersion,
      observedSlot: slot,
      currentArtifact,
      outcome: "TRANSPORT_DROPPED",
    });
    store.write(next);
    return next;
  };

  const refresh = (
    store: RecordStore,
    id: string,
    core: Psr1SubmissionCore,
    leaves: readonly bigint[],
    freshness: string,
    circuit = CIRCUIT
  ) => {
    const result = refreshOuterEnvelope({
      record: store.read(id),
      core,
      expectedVersion: store.read(id).recordVersion,
      observedSlot: core.wLo,
      currentArtifact: LIVE,
      proposedLeaves: leaves,
      proposedCircuitSourceHashSha256: circuit,
      freshnessMaterialId: freshness,
      allRequiredSignaturesPresent: false,
    });
    store.write(result.record);
    return result;
  };

  const withLeaf = (
    leaves: readonly bigint[],
    symbol: string,
    v: bigint
  ): bigint[] => {
    const copy = leaves.slice();
    copy[leafIndex(symbol)] = v;
    return copy;
  };

  before(async function () {
    await initPsr1Delivery();
    const manifest = loadPsr1ArtifactManifest(rel(PSR1_LITE_V1_MANIFEST_PATH));
    LIVE = psr1ArtifactIdentityFromManifest(manifest);
    CIRCUIT = manifest.circuit_source_hash_sha256;
    baseWitness = REF.referenceBuildRelationWitness(
      REF.referenceRelationPlan("SV-03")
    );
    intent = intentFromWitness(baseWitness);
    expect(baseWitness.nInActive).to.equal(2);
    expect(baseWitness.nOutPos).to.equal(2);
  });

  describe("the frozen vocabulary", () => {
    it("five typed rebuild reasons, five terminal states, and no generic retry()", () => {
      expect([...PSR1_REBUILD_REASONS]).to.deep.equal(PINNED_REBUILD_REASONS);
      expect([...PSR1_TERMINAL_STATES]).to.deep.equal(PINNED_TERMINAL_STATES);
      for (const mod of [LIFECYCLE, WITNESS, PROVER, CORE])
        expect(
          Object.keys(mod).filter((k) => /^retry$/i.test(k))
        ).to.deep.equal([]);
      let retryDecls = 0;
      const visit = (n: ts.Node): void => {
        if (
          (ts.isFunctionDeclaration(n) ||
            ts.isMethodDeclaration(n) ||
            ts.isVariableDeclaration(n) ||
            ts.isPropertySignature(n)) &&
          n.name !== undefined &&
          ts.isIdentifier(n.name) &&
          /^retry$/i.test(n.name.text)
        )
          retryDecls += 1;
        ts.forEachChild(n, visit);
      };
      visit(sourceFile(LIFECYCLE_ABS));
      expect(retryDecls).to.equal(0);
      // An untyped or invented reason is refused.
      const { store, id, core } = liveAttempt();
      for (const bad of ["RETRY", "TIMEOUT", "", "expired", undefined])
        expect(
          lifecycleRefusal(() =>
            requestRebuild({
              record: store.read(id),
              core,
              expectedVersion: 1,
              observedSlot: core.wLo,
              reason: bad as never,
            })
          ).cause
        ).to.equal("LIFECYCLE_SCHEMA");
    });
  });

  describe("TRANSPORT_RETRANSMISSION (RT-01 … RT-09, RT-11, RT-12, RT-25, RT-28)", () => {
    it("RT-01 — e is obtained by the constructor, once, and no caller scalar reaches it", () => {
      const a = constructNewAttempt(intent);
      const e = BigInt(a.circomInput.e as string);
      expect(e >= 1n && e <= PINNED_L - 1n).to.equal(true);
      expect(a.ephemeralPublic).to.equal(
        psr1V1DeliveryEphemeralPublic(e).value
      );
      expect(leafAt(a.leaves, "B11")).to.equal(a.ephemeralPublic);
      const imports = sourceFile(WITNESS_ABS)
        .statements.filter(ts.isImportDeclaration)
        .filter((d) => (d.moduleSpecifier as ts.StringLiteral).text === "./rng")
        .map((d) => d.getText())
        .join("\n");
      expect(imports).to.include("samplePsr1V1EphemeralScalar");
      expect(
        callsIn(
          functionNamed(WITNESS_ABS, "constructNewAttempt"),
          "samplePsr1V1EphemeralScalar"
        )
      ).to.equal(1);
      // A caller-chosen scalar has no way in: not as a key, not as an argument.
      const chosen = 42n;
      const withArg = (
        constructNewAttempt as (...x: unknown[]) => Psr1ConstructedAttempt
      )(intent, chosen);
      expect(withArg.ephemeralPublic).to.not.equal(
        psr1V1DeliveryEphemeralPublic(chosen).value
      );
      expect(() =>
        constructNewAttempt({ ...intent, e: chosen } as never)
      ).to.throw(/SCHEMA_UNKNOWN_KEY/);
      const b = constructNewAttempt(intent);
      expect(b.circomInput.e).to.not.equal(a.circomInput.e);
    });

    it("RT-02 / RT-03 / RT-04 — retransmission cannot reach the RNG, the builder or the prover", () => {
      const closure = importClosure(LIFECYCLE_ABS);
      for (const forbidden of [
        rel("lib", "psr1", "rng.ts"),
        rel("lib", "psr1", "witness.ts"),
        rel("lib", "psr1", "prover.ts"),
        "pkg:snarkjs",
        "pkg:child_process",
      ])
        expect(closure.has(forbidden), forbidden).to.equal(false);
      for (const f of closure) {
        if (f.startsWith("pkg:")) continue;
        const code = codeOnly(f);
        for (const re of [
          /\brandomBytes\b/,
          /\bMath\.random\b/,
          /\bgetRandomValues\b/,
        ])
          expect(
            re.test(code),
            `${path.relative(REPO_ROOT, f)} ${re.source}`
          ).to.equal(false);
      }
      // The operation's closed input has no field through which an intent, a scalar,
      // a witness or a prover could be handed to it.
      const { store, id, core } = liveAttempt();
      for (const extra of [
        "intent",
        "e",
        "attempt",
        "witness",
        "prover",
        "provider",
      ])
        expect(
          lifecycleRefusal(() =>
            retransmitValidAttempt({
              record: store.read(id),
              core,
              expectedVersion: 1,
              observedSlot: core.wLo,
              currentArtifact: LIVE,
              outcome: "TRANSPORT_DROPPED",
              [extra]: 1n,
            } as never)
          ).cause,
          extra
        ).to.equal("LIFECYCLE_SCHEMA");
    });

    it("RT-05 … RT-08 — N retransmissions replay the same proof, BIND, E and core bytes", () => {
      const { store, id, core } = liveAttempt();
      const bytes0 = serializePsr1SubmissionCore(core);
      const proof0 = core.proof;
      const encoded0 = [
        ...core.proof.encoded.proofA,
        ...core.proof.encoded.proofB,
        ...core.proof.encoded.proofC,
      ];
      for (let n = 1; n <= 4; n += 1) {
        const r = retransmit(store, id, core, core.wLo + BigInt(n));
        expect(r.transmissionCount).to.equal(n);
        // RT-05: the transmitted proof is the sealed one, same object and bytes.
        expect(core.proof).to.equal(proof0);
        expect([
          ...core.proof.encoded.proofA,
          ...core.proof.encoded.proofB,
          ...core.proof.encoded.proofC,
        ]).to.deep.equal(encoded0);
        // RT-06: BIND recomputed from the 27 sealed leaves equals SC-08, and [BIND].
        const recomputed = psr1V1Bind(
          psr1V1BindInputFromPhysicalLeaves(core.leaves)
        );
        expect(recomputed.bind).to.equal(core.bind);
        expect(core.publicSignal.bindBeHex).to.equal(
          bigintToHex32BE(core.bind)
        );
        expect(core.publicSignal.decimal).to.deep.equal([
          core.bind.toString(10),
        ]);
        // RT-07: E preserved exactly, in all three places it appears.
        expect(core.ephemeralPublic).to.equal(leafAt(core.leaves, "B11"));
        expect(core.boundDescriptor.ephemeralPublic).to.equal(
          core.ephemeralPublic
        );
        // RT-08: every field and every ciphertext, byte-identically.
        expect(serializePsr1SubmissionCore(core).equals(bytes0)).to.equal(true);
      }
      const reopened = deserializePsr1SubmissionCore(bytes0);
      expect(serializePsr1SubmissionCore(reopened).equals(bytes0)).to.equal(
        true
      );
      expect(reopened.coreDigestSha256).to.equal(core.coreDigestSha256);
      expect(reopened.ciphertexts).to.deep.equal(core.ciphertexts);
      expect([
        ...reopened.proof.encoded.proofA,
        ...reopened.proof.encoded.proofB,
        ...reopened.proof.encoded.proofC,
      ]).to.deep.equal(encoded0);
    });

    it("RT-09 — a mutated sealed core is never transmitted", () => {
      const { store, id, core } = liveAttempt();
      const before = serializePsr1SubmissionCore(core);
      // In place: the sealed core is deep-frozen, so every mutation throws.
      const c = core as any;
      expect(() => (c.wHi = c.wHi + 10000n)).to.throw(TypeError);
      expect(() => (c.leaves[leafIndex("B17")] = 1n)).to.throw(TypeError);
      expect(() => (c.proof.encoded.proofA[0] = 0)).to.throw(TypeError);
      expect(serializePsr1SubmissionCore(core).equals(before)).to.equal(true);

      // By copy: the naive "edit the cached attempt and re-send it" (§23) produces an
      // object carrying the ORIGINAL digest strings but different content. Each such
      // copy must be refused, not transmitted.
      const forgedWindow = { ...core, wHi: core.wHi + 10000n };
      const forgedLeaves = {
        ...core,
        leaves: withLeaf(
          core.leaves,
          "B17",
          (core.leaves[leafIndex("B17")] + 1n) % PINNED_R
        ),
      };
      const forgedArtifact = {
        ...core,
        artifact: { ...core.artifact, provingKeyHashSha256: "e".repeat(64) },
      };
      const results: Record<string, string> = {};
      const probes: [string, object, bigint, Psr1ArtifactIdentity][] = [
        [
          "window extended, slot past the sealed wHi",
          forgedWindow,
          core.wHi + 5000n,
          LIVE,
        ],
        ["B17 leaf changed", forgedLeaves, core.wLo, LIVE],
        [
          "artifact field changed to match a different live identity",
          forgedArtifact,
          core.wLo,
          { ...LIVE, provingKeyHashSha256: "e".repeat(64) },
        ],
      ];
      for (const [what, forged, slot, current] of probes) {
        expect(
          psr1SubmissionCoreDigest(forged as Psr1SubmissionCore),
          `${what}: the copy's real digest`
        ).to.not.equal(core.coreDigestSha256);
        results[what] = outcomeOf(() =>
          retransmitValidAttempt({
            record: store.read(id),
            core: forged as Psr1SubmissionCore,
            expectedVersion: store.read(id).recordVersion,
            observedSlot: slot,
            currentArtifact: current,
            outcome: "TRANSPORT_DROPPED",
          })
        );
      }
      const accepted = Object.entries(results).filter(
        ([, o]) => o === "ACCEPTED_BY_F15"
      );
      expect(
        accepted,
        "F-15 transmitted a field-altered copy of a sealed core: it identifies the core " +
          "only by the copy's self-declared coreDigestSha256 and never re-derives it " +
          `(psr1SubmissionCoreDigest), so the partial-mutation path exists. Outcomes: ${JSON.stringify(
            results
          )}`
      ).to.deep.equal([]);
    });

    it("RT-11 — Clock.slot == w_hi is STILL VALID; retransmission is permitted", () => {
      const { store, id, core } = liveAttempt();
      const r = retransmit(store, id, core, core.wHi);
      expect(r.lifecycleState).to.equal("LIVE");
      expect(r.transmissionCount).to.equal(1);
      expect(r.lastSubmissionObservation?.observedSlot).to.equal(core.wHi);
      // And the boundary is not an expiry observation.
      expect(
        lifecycleRefusal(() =>
          observeExpiry({
            record: store.read(id),
            core,
            expectedVersion: store.read(id).recordVersion,
            observedSlot: core.wHi,
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
    });

    it("RT-12 — Clock.slot > w_hi FORBIDS retransmission; the record goes EXPIRED, terminal", () => {
      const { store, id, core } = liveAttempt();
      for (const slot of [core.wHi + 1n, core.wHi + 1000000n]) {
        const err = lifecycleRefusal(() => retransmit(store, id, core, slot));
        expect(err.cause).to.equal("LIFECYCLE_EXPIRED");
        expect(err.rebuildReason).to.equal("EXPIRED");
        expect(store.read(id).recordVersion).to.equal(1);
      }
      const expired = observeExpiry({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wHi + 1n,
      });
      store.write(expired);
      expect(expired.lifecycleState).to.equal("EXPIRED");
      expect(expired.supersession.terminalReason).to.equal("EXPIRED");
      // Terminal for transmission, at any slot, including back inside the window.
      for (const slot of [core.wLo, core.wHi])
        expect(
          lifecycleRefusal(() => retransmit(store, id, core, slot)).cause
        ).to.equal("LIFECYCLE_STATE");
      expect(
        lifecycleRefusal(() => refresh(store, id, core, core.leaves, "fresh-1"))
          .cause
      ).to.equal("LIFECYCLE_STATE");
      expect(core.wHi).to.equal(leafAt(core.leaves, "B20w_hi"));
    });

    it("RT-25 — the original proof survives secret erasure; retransmission needs no secret", () => {
      let attempt: Psr1ConstructedAttempt | undefined =
        constructNewAttempt(intent);
      const e = BigInt(attempt.circomInput.e as string);
      const sk = BigInt(attempt.circomInput.sk as string);
      const delivery = psr1V1ConstructorDelivery({
        transitionSecret: e,
        bind: {
          b01: leafAt(attempt.leaves, "B01"),
          b02: leafAt(attempt.leaves, "B02"),
          b03: intent.b03,
          b04: intent.b04,
        },
        slots: intent.outputs.map((o, i) => ({
          outputSlot: i + 1,
          own: o.recipientOwn,
          plaintext: [o.g0, o.tau1, o.delta1, o.tau2, o.delta2, o.dom] as const,
        })),
      });
      const core = seal(attempt);
      const bytes = serializePsr1SubmissionCore(core);
      // §14.3 erasure: the transient construction product is dropped.
      attempt = undefined;
      expect(attempt).to.equal(undefined);
      const text = bytes.toString("utf8");
      const secrets = [e, sk, ...delivery.slots.map((s) => s.sharedX)];
      for (const s of secrets)
        for (const form of [s.toString(10), s.toString(16).padStart(64, "0")])
          expect(text.includes(form), "a secret in the sealed core").to.equal(
            false
          );
      // Reopen from bytes alone and retransmit.
      const reopened = deserializePsr1SubmissionCore(bytes);
      const record = createLiveAttemptRecord({
        attemptId: newId("E"),
        core: reopened,
      });
      const store = new RecordStore();
      store.insert(record, reopened);
      const r = retransmit(store, record.attemptId, reopened, reopened.wLo);
      expect(r.transmissionCount).to.equal(1);
      expect(reopened.proof.encoded).to.deep.equal(core.proof.encoded);
    });

    it("RT-28 — the core is byte-identical across lifecycle mutation while the record advances", () => {
      const { store, id, core } = liveAttempt();
      const bytes0 = serializePsr1SubmissionCore(core);
      const digest0 = core.coreDigestSha256;
      const N = 6;
      for (let n = 1; n <= N; n += 1)
        retransmit(store, id, core, core.wLo + BigInt(n));
      refresh(store, id, core, core.leaves.slice(), "fresh-A");
      retransmit(store, id, core, core.wHi);
      const r = store.read(id);
      expect(r.transmissionCount).to.equal(N + 1);
      expect(r.recordVersion).to.equal(1 + N + 1 + 1);
      expect(r.transportEnvelopeObservations.refreshCount).to.equal(1);
      expect(serializePsr1SubmissionCore(core).equals(bytes0)).to.equal(true);
      expect(core.coreDigestSha256).to.equal(digest0);
      expect(psr1SubmissionCoreDigest(core)).to.equal(digest0);
      expect(r.coreDigestSha256).to.equal(digest0);
      expect(r.descriptorDigestSha256).to.equal(
        core.boundDescriptor.digestSha256
      );
      // The record holds no cryptographic material (AR-10).
      expect(Object.keys(r).sort()).to.deep.equal(
        [
          "attemptId",
          "coreDigestSha256",
          "descriptorDigestSha256",
          "lastSubmissionObservation",
          "lifecycleState",
          "recordVersion",
          "supersession",
          "transmissionCount",
          "transportEnvelopeObservations",
        ].sort()
      );
    });
  });

  describe("OUTER_ENVELOPE_REFRESH (RT-20 … RT-22, BD-T1)", () => {
    it("RT-20 / BD-T1 — an equal descriptor permits a blockhash-only refresh; the core is carried through", () => {
      const { store, id, core } = liveAttempt();
      const bytes0 = serializePsr1SubmissionCore(core);
      const proposed = psr1V1BoundMaterialDescriptor({
        leaves: core.leaves.slice(),
        circuitSourceHashSha256: CIRCUIT,
      });
      expect(
        psr1BoundDescriptorsEqual(proposed, core.boundDescriptor)
      ).to.equal(true);
      const result = refresh(
        store,
        id,
        core,
        core.leaves.slice(),
        "blockhash-2"
      );
      expect(result.record.recordVersion).to.equal(2);
      expect(result.record.transmissionCount).to.equal(0);
      expect(
        result.record.transportEnvelopeObservations.freshnessMaterialId
      ).to.equal("blockhash-2");
      expect(serializePsr1SubmissionCore(core).equals(bytes0)).to.equal(true);
      // The refresh path, like retransmission, reaches no prover and no RNG.
      const refreshFn = functionNamed(LIFECYCLE_ABS, "refreshOuterEnvelope");
      const ids = new Set<string>();
      const visit = (n: ts.Node): void => {
        if (ts.isIdentifier(n)) ids.add(n.text);
        ts.forEachChild(n, visit);
      };
      visit(refreshFn);
      for (const forbidden of [
        "proveNewAttempt",
        "constructNewAttempt",
        "samplePsr1V1EphemeralScalar",
        "sealPsr1SubmissionCore",
      ])
        expect(ids.has(forbidden), forbidden).to.equal(false);
    });

    it("RT-21 — every refreshed outer message requires every required signer to sign again", () => {
      const { store, id, core } = liveAttempt();
      const first = refresh(
        store,
        id,
        core,
        core.leaves.slice(),
        "blockhash-a"
      );
      expect(first.allRequiredSignersMustReSign).to.equal(true);
      // Signatures reported present for the OLD message do not carry over: the next
      // refresh records the new message's own state as the caller observed it.
      const signed = refreshOuterEnvelope({
        record: store.read(id),
        core,
        expectedVersion: store.read(id).recordVersion,
        observedSlot: core.wLo,
        currentArtifact: LIVE,
        proposedLeaves: core.leaves.slice(),
        proposedCircuitSourceHashSha256: CIRCUIT,
        freshnessMaterialId: "blockhash-a",
        allRequiredSignaturesPresent: true,
      });
      store.write(signed.record);
      expect(signed.allRequiredSignersMustReSign).to.equal(true);
      const second = refresh(
        store,
        id,
        core,
        core.leaves.slice(),
        "blockhash-b"
      );
      expect(second.allRequiredSignersMustReSign).to.equal(true);
      expect(second.record.transportEnvelopeObservations).to.deep.equal({
        freshnessMaterialId: "blockhash-b",
        allRequiredSignaturesPresent: false,
        refreshCount: 3,
      });
      // The obligation is a literal, not a caller option.
      expect(
        lifecycleRefusal(() =>
          refreshOuterEnvelope({
            record: store.read(id),
            core,
            expectedVersion: store.read(id).recordVersion,
            observedSlot: core.wLo,
            currentArtifact: LIVE,
            proposedLeaves: core.leaves.slice(),
            proposedCircuitSourceHashSha256: CIRCUIT,
            freshnessMaterialId: "blockhash-c",
            allRequiredSignaturesPresent: false,
            skipResign: true,
          } as never)
        ).cause
      ).to.equal("LIFECYCLE_SCHEMA");
    });

    it("RT-22 — a refresh that changes a bound account, effect or field is refused by DESCRIPTOR comparison", () => {
      const { store, id, core } = liveAttempt();
      for (const symbol of ["B18", "B17", "B21", "B16#1"]) {
        const v = leafAt(core.leaves, symbol);
        const err = lifecycleRefusal(() =>
          refresh(
            store,
            id,
            core,
            withLeaf(core.leaves, symbol, (v + 1n) % PINNED_R),
            "bh"
          )
        );
        expect(err.cause, symbol).to.equal("LIFECYCLE_BOUND_MUTATION");
        expect(err.rebuildReason, symbol).to.equal("BOUND_MUTATION");
        expect(store.read(id).recordVersion, symbol).to.equal(1);
      }
      // The comparison is F-14's descriptor equality, never serialized bytes.
      const fn = functionNamed(LIFECYCLE_ABS, "refreshOuterEnvelope");
      expect(callsIn(fn, "psr1V1BoundMaterialDescriptor")).to.equal(1);
      expect(callsIn(fn, "psr1BoundDescriptorsEqual")).to.equal(1);
      for (const bytesKey of [
        "instructionBytes",
        "proposedInstructionData",
        "message",
      ])
        expect(
          lifecycleRefusal(() =>
            refreshOuterEnvelope({
              record: store.read(id),
              core,
              expectedVersion: 1,
              observedSlot: core.wLo,
              currentArtifact: LIVE,
              proposedLeaves: core.leaves.slice(),
              proposedCircuitSourceHashSha256: CIRCUIT,
              freshnessMaterialId: "bh",
              allRequiredSignaturesPresent: false,
              [bytesKey]: Buffer.alloc(8),
            } as never)
          ).cause,
          bytesKey
        ).to.equal("LIFECYCLE_SCHEMA");
    });
  });

  describe("PSR_REBUILD (RT-10, RT-13 … RT-19, RT-23, RT-24, RT-26)", () => {
    it("RT-10 — same e with changed bound material is unreachable by every route", () => {
      const { store, id, core, attempt } = liveAttempt();
      const changedB17 = (leafAt(core.leaves, "B17") + 1n) % PINNED_R;
      const changedLeaves = withLeaf(core.leaves, "B17", changedB17);
      const routes: Record<string, string> = {};

      // (1) The builder: e is neither a key nor a parameter (WN-09, RNG-16).
      routes["builder: intent key e"] = outcomeOf(() =>
        constructNewAttempt({
          ...intent,
          e: BigInt(attempt.circomInput.e as string),
        } as never)
      );
      // (2) Refresh with changed material under the same E.
      routes["refresh"] = outcomeOf(() =>
        refresh(store, id, core, changedLeaves, "bh")
      );
      // (3) Promote a replacement core that keeps E but changes material.
      const sameECore = sealPsr1SubmissionCore({
        leaves: changedLeaves,
        ciphertexts: core.ciphertexts,
        circuitSourceHashSha256: CIRCUIT,
        artifact: LIVE,
        proofJson: shapeOnlyProofJson(1),
      });
      expect(sameECore.ephemeralPublic).to.equal(core.ephemeralPublic);
      const req = requestRebuild({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wLo,
        reason: "BOUND_MUTATION",
      });
      store.write(req.record);
      routes["promote same-E core"] = outcomeOf(() =>
        promoteReplacement({
          supersededRecord: store.read(id),
          expectedSupersededVersion: 2,
          requirement: req.requirement,
          newAttemptId: newId("same-e"),
          newCore: sameECore,
        })
      );
      // (4) Retransmit a copy of the sealed core carrying the changed material.
      const other = liveAttempt();
      routes["retransmit a changed copy"] = outcomeOf(() =>
        retransmitValidAttempt({
          record: other.store.read(other.id),
          core: {
            ...other.core,
            leaves: withLeaf(other.core.leaves, "B17", changedB17),
          },
          expectedVersion: 1,
          observedSlot: other.core.wLo,
          currentArtifact: LIVE,
          outcome: "TRANSPORT_DROPPED",
        })
      );
      // (5) Hand the prover a construction product that keeps the old e but carries
      //     the changed material. The attempt admission must refuse it as not being a
      //     witness-builder product; stand-in artifact files are supplied so that any
      //     later refusal is visibly about artifacts, not about the forgery.
      withTemp((dir) => {
        const stand = (n: string): string => {
          const p = path.join(dir, n);
          fs.writeFileSync(p, `unrelated bytes ${n}\n`);
          return p;
        };
        const newBind = psr1V1Bind(
          psr1V1BindInputFromPhysicalLeaves(changedLeaves)
        ).bind;
        const forged = {
          ...attempt,
          leaves: changedLeaves,
          bind: newBind,
          circomInput: {
            ...attempt.circomInput,
            B17: changedB17.toString(10),
            BIND: newBind.toString(10),
          },
        };
        routes["prover: hand-assembled attempt with the old e"] = outcomeOf(
          () =>
            proveNewAttempt({
              attempt: forged as never,
              manifestPath: rel(PSR1_LITE_V1_MANIFEST_PATH),
              artifacts: {
                circuitSource: rel(PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
                r1cs: stand("a"),
                wasm: stand("b"),
                provingKey: stand("c"),
                verificationKey: stand("d"),
              },
              scratchDir: dir,
            })
        );
      });

      expect(routes["builder: intent key e"]).to.match(/SCHEMA_UNKNOWN_KEY/);
      expect(routes["refresh"]).to.equal(
        "LIFECYCLE_BOUND_MUTATION/BOUND_MUTATION"
      );
      expect(routes["promote same-E core"]).to.equal("LIFECYCLE_REPLACEMENT");
      const reachable = Object.entries(routes).filter(
        ([, o]) =>
          o === "ACCEPTED_BY_F15" ||
          /ARTIFACT_DIGEST_MISMATCH|Psr1ManifestError/.test(o)
      );
      expect(
        reachable,
        "same e with changed bound material is REACHABLE: F-15 transmits a changed copy " +
          "of a sealed core (it trusts the copy's self-declared digest), and F-03 admits " +
          "a hand-assembled construction product carrying the old e past its attempt " +
          "admission (the only refusal is the unrelated artifact-digest gate). " +
          `Routes: ${JSON.stringify(routes)}`
      ).to.deep.equal([]);
    });

    it("RT-13 — expiry with the action still desired rebuilds with fresh e; w_hi is never patched", () => {
      const { store, id, core } = liveAttempt();
      const expired = observeExpiry({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wHi + 1n,
      });
      store.write(expired);
      const requirement = rebuildRequirementForTerminatedAttempt({
        record: expired,
        core,
      });
      expect(requirement.reason).to.equal("EXPIRED");
      expect(requirement.requiresFreshEphemeralScalar).to.equal(true);
      expect(requirement.requiresNewAttemptIdentity).to.equal(true);
      expect(requirement.forbiddenEphemeralPublic).to.equal(
        core.ephemeralPublic
      );
      // A NEW window, a NEW construction, a fresh e.
      const renewed = { ...intent, wLo: core.wHi + 1n, wHi: core.wHi + 101n };
      const next = constructNewAttempt(renewed);
      const nextCore = seal(next);
      const result = promoteReplacement({
        supersededRecord: store.read(id),
        expectedSupersededVersion: 2,
        requirement,
        newAttemptId: newId("renewed"),
        newCore: nextCore,
      });
      store.promote(result, nextCore);
      expect(store.liveIds()).to.deep.equal([result.replacement.attemptId]);
      expect(nextCore.ephemeralPublic).to.not.equal(core.ephemeralPublic);
      expect(nextCore.wHi).to.equal(core.wHi + 101n);
      expect(core.wHi).to.equal(leafAt(core.leaves, "B20w_hi"));
      expect(store.read(id).lifecycleState).to.equal("EXPIRED");
      expect(store.read(id).supersession.supersededByAttemptId).to.equal(
        result.replacement.attemptId
      );
      // No F-15 operation accepts a window for an existing core.
      for (const k of Object.keys(LIFECYCLE))
        expect(/patch|extend|window|wHi/i.test(k), k).to.equal(false);
    });

    it("RT-14 — a TID collision terminates the attempt; the same E/TID is never resubmitted", () => {
      const { store, id, core } = liveAttempt();
      const collided = observeTidCollision({
        record: store.read(id),
        expectedVersion: 1,
        observedSlot: core.wLo,
      });
      store.write(collided);
      expect(collided.lifecycleState).to.equal("COLLIDED");
      expect(
        lifecycleRefusal(() => retransmit(store, id, core, core.wLo)).cause
      ).to.equal("LIFECYCLE_STATE");
      const requirement = rebuildRequirementForTerminatedAttempt({
        record: collided,
        core,
      });
      expect(requirement.reason).to.equal("TID_CONSUMED_OR_COLLIDED");
      // A replacement carrying the collided E is refused.
      const sameE = sealPsr1SubmissionCore({
        leaves: core.leaves,
        ciphertexts: core.ciphertexts,
        circuitSourceHashSha256: CIRCUIT,
        artifact: LIVE,
        proofJson: shapeOnlyProofJson(1),
      });
      expect(
        lifecycleRefusal(() =>
          promoteReplacement({
            supersededRecord: store.read(id),
            expectedSupersededVersion: 2,
            requirement,
            newAttemptId: newId("same"),
            newCore: sameE,
          })
        ).cause
      ).to.equal("LIFECYCLE_REPLACEMENT");
      expect(store.liveIds()).to.deep.equal([]);
    });

    it("RT-15 — the TID-collision rebuild derives E through delivery.ts and validates E != collided E", () => {
      const { store, id, core } = liveAttempt();
      const req = requestRebuild({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wLo,
        reason: "TID_CONSUMED_OR_COLLIDED",
      });
      store.write(req.record);
      expect(req.record.lifecycleState).to.equal("COLLIDED");
      const rebuilt = constructRebuildAfterTidCollision(
        intent,
        req.requirement.forbiddenEphemeralPublic
      );
      const e = BigInt(rebuilt.circomInput.e as string);
      expect(rebuilt.ephemeralPublic).to.equal(
        psr1V1DeliveryEphemeralPublic(e).value
      );
      expect(rebuilt.ephemeralPublic).to.not.equal(core.ephemeralPublic);
      const rebuiltCore = seal(rebuilt);
      const result = promoteReplacement({
        supersededRecord: store.read(id),
        expectedSupersededVersion: 2,
        requirement: req.requirement,
        newAttemptId: newId("tid"),
        newCore: rebuiltCore,
      });
      store.promote(result, rebuiltCore);
      expect(store.liveIds()).to.deep.equal([result.replacement.attemptId]);
      // The explicit comparison exists, and E is derived by the frozen producer only.
      expect(
        callsIn(
          functionNamed(WITNESS_ABS, "constructRebuildAfterTidCollision"),
          "samplePsr1V1FreshEphemeral"
        )
      ).to.equal(1);
      const fresh = functionNamed(RNG_ABS, "sampleFreshWithSource").getText();
      expect(fresh).to.include("candidate !== collidedE");
      expect(functionNamed(RNG_ABS, "deriveCandidateE").getText()).to.include(
        "psr1V1DeliveryEphemeralPublic"
      );
    });

    it("RT-16 — the complementary scalar: four assertions, never E(e) == E(l-e)", () => {
      // (a) x((l-e)B) == -x(eB) mod r, and != x(eB), pinned on e = 1 and e = l-1.
      expect(psr1V1DeliveryEphemeralPublic(1n).value).to.equal(PINNED_X_1B);
      expect(psr1V1DeliveryEphemeralPublic(PINNED_L - 1n).value).to.equal(
        PINNED_X_LM1_B
      );
      expect(PINNED_X_LM1_B).to.equal(PINNED_R - PINNED_X_1B);
      for (const e of [1n, 2n, 7n, 123456789n, PINNED_L - 1n]) {
        const x = psr1V1DeliveryEphemeralPublic(e).value;
        const xc = psr1V1DeliveryEphemeralPublic(PINNED_L - e).value;
        expect(xc, `e=${e}`).to.equal((PINNED_R - x) % PINNED_R);
        expect(xc, `e=${e}`).to.not.equal(x);
      }
      expect(PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER).to.equal(PINNED_L);

      const e = 0x1234567890abcdefn;
      const collidedE = psr1V1DeliveryEphemeralPublic(e).value;
      // (b) the complementary scalar is a valid fresh-E candidate the guard accepts.
      let calls = 0;
      const complementary = __psr1TestOnlySampleFreshEphemeral(() => {
        calls += 1;
        return be32(PINNED_L - e);
      }, collidedE);
      expect(complementary.e).to.equal(PINNED_L - e);
      expect(complementary.ephemeralPublic).to.equal(PINNED_R - collidedE);
      expect(calls).to.equal(1);
      // (c) the guard DOES reject E_candidate == E_old (the collided scalar), and
      // (d) the loop terminates, accepting its second candidate.
      const script = [be32(e), be32(e + 1n)];
      let n = 0;
      const recovered = __psr1TestOnlySampleFreshEphemeral(() => {
        const b = script[n];
        n += 1;
        return Buffer.from(b);
      }, collidedE);
      expect(n).to.equal(2);
      expect(recovered.e).to.equal(e + 1n);
      expect(recovered.ephemeralPublic).to.not.equal(collidedE);
    });

    it("RT-17 — any bound-field mutation routes to PSR_REBUILD(BOUND_MUTATION), never an in-place edit", () => {
      const { store, id, core } = liveAttempt();
      const bytes0 = serializePsr1SubmissionCore(core);
      for (const symbol of ["B03", "B04", "B17", "B18", "B21"]) {
        const v = leafAt(core.leaves, symbol);
        const err = lifecycleRefusal(() =>
          refresh(
            store,
            id,
            core,
            withLeaf(core.leaves, symbol, (v + 1n) % PINNED_R),
            "bh"
          )
        );
        expect(err.rebuildReason, symbol).to.equal("BOUND_MUTATION");
      }
      const req = requestRebuild({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wLo,
        reason: "BOUND_MUTATION",
      });
      store.write(req.record);
      expect(req.record.lifecycleState).to.equal("SUPERSEDED");
      expect(req.record.supersession.terminalReason).to.equal("BOUND_MUTATION");
      expect(req.requirement.requiresFreshEphemeralScalar).to.equal(true);
      expect(serializePsr1SubmissionCore(core).equals(bytes0)).to.equal(true);
    });

    it("RT-18 — a B20 window mutation routes to BOUND_MUTATION; w_lo/w_hi are never patched", () => {
      const { store, id, core } = liveAttempt();
      for (const [symbol, delta] of [
        ["B20w_hi", 100n],
        ["B20w_hi", -1n],
        ["B20w_lo", -1n],
        ["B20w_lo", 1n],
      ] as const) {
        const err = lifecycleRefusal(() =>
          refresh(
            store,
            id,
            core,
            withLeaf(core.leaves, symbol, leafAt(core.leaves, symbol) + delta),
            "bh"
          )
        );
        expect(err.rebuildReason, `${symbol}${delta}`).to.equal(
          "BOUND_MUTATION"
        );
      }
      expect(() => ((core as any).wHi = core.wHi + 100n)).to.throw(TypeError);
      expect(() => ((core as any).wLo = 0n)).to.throw(TypeError);
      expect(core.wHi).to.equal(leafAt(core.leaves, "B20w_hi"));
      expect(core.wLo).to.equal(leafAt(core.leaves, "B20w_lo"));
    });

    it("RT-19 — an artifact identity mismatch routes to ARTIFACT_IDENTITY_MISMATCH, per identity", () => {
      const { store, id, core } = liveAttempt();
      const sc02 = Object.keys(LIVE) as (keyof Psr1ArtifactIdentity)[];
      expect(sc02.sort()).to.deep.equal(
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
      for (const field of sc02) {
        const drifted = {
          ...LIVE,
          [field]: /Hash/.test(field) ? "f".repeat(64) : `${LIVE[field]}-rekey`,
        };
        for (const op of ["retransmit", "refresh"]) {
          const err = lifecycleRefusal(() =>
            op === "retransmit"
              ? retransmitValidAttempt({
                  record: store.read(id),
                  core,
                  expectedVersion: 1,
                  observedSlot: core.wLo,
                  currentArtifact: drifted,
                  outcome: "TRANSPORT_DROPPED",
                })
              : refreshOuterEnvelope({
                  record: store.read(id),
                  core,
                  expectedVersion: 1,
                  observedSlot: core.wLo,
                  currentArtifact: drifted,
                  proposedLeaves: core.leaves.slice(),
                  proposedCircuitSourceHashSha256: CIRCUIT,
                  freshnessMaterialId: "bh",
                  allRequiredSignaturesPresent: false,
                })
          );
          expect(err.cause, `${op} ${field}`).to.equal(
            "LIFECYCLE_ARTIFACT_MISMATCH"
          );
          expect(err.rebuildReason, `${op} ${field}`).to.equal(
            "ARTIFACT_IDENTITY_MISMATCH"
          );
        }
      }
      // retry_policy and bound_descriptor_schema_version: a live artifact set that
      // disagrees cannot even be admitted, so no transmission can be authorised by it.
      const raw = JSON.parse(
        fs.readFileSync(rel(PSR1_LITE_V1_MANIFEST_PATH), "utf8")
      );
      for (const [k, v] of [
        ["retry_policy", "POLICY_B"],
        ["bound_descriptor_schema_version", 2],
      ] as const)
        expect(
          () => validatePsr1ArtifactManifest({ ...raw, [k]: v }),
          k
        ).to.throw(Psr1ManifestError, /MANIFEST_IDENTITY/);
      expect(core.boundDescriptor.schemaVersion).to.equal(
        raw.bound_descriptor_schema_version
      );

      // Relation identity (SC-01) is re-checked before every transmission too (SC-15,
      // WG-BIND: "circuit source SHA-256 == 92400e2a…"). A core that cites another
      // circuit, under an otherwise-matching SC-02, must be refused.
      const a = constructNewAttempt(intent);
      const otherRelation = seal(a, 0, {
        circuitSourceHashSha256: "a".repeat(64),
      });
      expect(otherRelation.relation.circuitSourceHashSha256).to.not.equal(
        CIRCUIT
      );
      const rec = createLiveAttemptRecord({
        attemptId: newId("rel"),
        core: otherRelation,
      });
      const relationOutcome = outcomeOf(() =>
        retransmitValidAttempt({
          record: rec,
          core: otherRelation,
          expectedVersion: 1,
          observedSlot: otherRelation.wLo,
          currentArtifact: LIVE,
          outcome: "TRANSPORT_DROPPED",
        })
      );
      expect(
        relationOutcome,
        "F-15 re-checks only the seven SC-02 fields before a transmission; a core " +
          "whose SC-01 relation identity (circuit digest) is not the live one was " +
          "transmitted"
      ).to.equal("LIFECYCLE_ARTIFACT_MISMATCH/ARTIFACT_IDENTITY_MISMATCH");
    });

    it("RT-23 / RT-24 — a fresh-e rebuild keeps the input nullifiers and gives outputs new nk_o", () => {
      const a = constructNewAttempt(intent);
      const b = constructNewAttempt(intent);
      // RT-23: input-derived, not e-derived.
      for (const s of ["B07#1", "B07#2", "B05b#1", "B05b#2"])
        expect(leafAt(b.leaves, s), s).to.equal(leafAt(a.leaves, s));
      // RT-24: each output's nk_o is D_o(8) under the new e, and it is what B09#o binds.
      const nkOf = (x: Psr1ConstructedAttempt) =>
        psr1V1ConstructorDelivery({
          transitionSecret: BigInt(x.circomInput.e as string),
          bind: {
            b01: leafAt(x.leaves, "B01"),
            b02: leafAt(x.leaves, "B02"),
            b03: intent.b03,
            b04: intent.b04,
          },
          slots: intent.outputs.map((o, i) => ({
            outputSlot: i + 1,
            own: o.recipientOwn,
            plaintext: [
              o.g0,
              o.tau1,
              o.delta1,
              o.tau2,
              o.delta2,
              o.dom,
            ] as const,
          })),
        }).slots;
      const na = nkOf(a);
      const nb = nkOf(b);
      intent.outputs.forEach((o, i) => {
        expect(nb[i].nk, `nk_${i + 1}`).to.not.equal(na[i].nk);
        for (const [x, d] of [
          [a, na[i]],
          [b, nb[i]],
        ] as const)
          expect(
            computeLeafCommitment({
              g0: o.g0,
              slots: [
                { tau: o.tau1, delta: o.delta1 },
                { tau: o.tau2, delta: o.delta2 },
              ],
              own: o.recipientOwn,
              dom: o.dom,
              r: d.r,
              nk: d.nk,
            }).leafCommitment
          ).to.equal(leafAt(x.leaves, `B09#${i + 1}`));
      });
    });

    it("RT-26 — re-proving the same witness is a different instance and never a retransmission", () => {
      const { store, id, core, attempt } = liveAttempt();
      const reproved = seal(attempt, 1);
      expect(reproved.bind).to.equal(core.bind);
      expect(reproved.coreDigestSha256).to.not.equal(core.coreDigestSha256);
      expect(reproved.proof.encoded).to.not.deep.equal(core.proof.encoded);
      expect(
        lifecycleRefusal(() => retransmit(store, id, reproved, core.wLo)).cause
      ).to.equal("LIFECYCLE_CORE_MISMATCH");
      const req = requestRebuild({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wLo,
        reason: "ABANDON_AND_RECONSTRUCT",
      });
      store.write(req.record);
      expect(
        lifecycleRefusal(() =>
          promoteReplacement({
            supersededRecord: store.read(id),
            expectedSupersededVersion: 2,
            requirement: req.requirement,
            newAttemptId: newId("reproved"),
            newCore: reproved,
          })
        ).cause
      ).to.equal("LIFECYCLE_REPLACEMENT");
      expect(
        Object.keys(PROVER).filter((k) => /reprove|retransmit/i.test(k))
      ).to.deep.equal([]);
    });
  });

  describe("reconciliation and atomicity (RT-27, RT-29 … RT-32)", () => {
    it("RT-27 — once ACCEPTED, the attempt's core is never transmitted again", () => {
      const { store, id, core } = liveAttempt();
      const stale = store.read(id);
      const accepted = observeAcceptance({
        record: stale,
        expectedVersion: 1,
        observedSlot: core.wLo,
      });
      store.write(accepted);
      expect(accepted.lifecycleState).to.equal("ACCEPTED");
      expect(accepted.supersession.terminalReason).to.equal("ACCEPTED_ONCHAIN");
      // Against the current record: terminal.
      expect(
        lifecycleRefusal(() => retransmit(store, id, core, core.wLo)).cause
      ).to.equal("LIFECYCLE_STATE");
      expect(
        lifecycleRefusal(() =>
          refresh(store, id, core, core.leaves.slice(), "bh")
        ).cause
      ).to.equal("LIFECYCLE_STATE");
      // A stale reader still holding the LIVE snapshot presents its old version.
      expect(
        lifecycleRefusal(() =>
          retransmitValidAttempt({
            record: store.read(id),
            core,
            expectedVersion: stale.recordVersion,
            observedSlot: core.wLo,
            currentArtifact: LIVE,
            outcome: "TRANSPORT_DROPPED",
          })
        ).cause
      ).to.equal("LIFECYCLE_STALE_VERSION");
      // Nothing is rebuilt after acceptance.
      expect(
        lifecycleRefusal(() =>
          requestRebuild({
            record: store.read(id),
            core,
            expectedVersion: 2,
            observedSlot: core.wLo,
            reason: "EXPIRED",
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
      expect(
        lifecycleRefusal(() =>
          rebuildRequirementForTerminatedAttempt({
            record: store.read(id),
            core,
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
    });

    it("RT-27 — a sibling live record for the same spend moves to SUPERSEDED (RC-02)", () => {
      // A (chain root) is terminated and replaced by B; A's earlier transmission then
      // lands on chain. RC-02: "any sibling live record for the same spend moves to
      // SUPERSEDED (terminal), under AT-02's CAS discipline."
      const { store, id: a, core: coreA } = liveAttempt();
      const req = requestRebuild({
        record: store.read(a),
        core: coreA,
        expectedVersion: 1,
        observedSlot: coreA.wLo,
        reason: "ABANDON_AND_RECONSTRUCT",
      });
      store.write(req.record);
      const coreB = seal(constructNewAttempt(intent));
      const promoted = promoteReplacement({
        supersededRecord: store.read(a),
        expectedSupersededVersion: 2,
        requirement: req.requirement,
        newAttemptId: newId("B"),
        newCore: coreB,
      });
      store.promote(promoted, coreB);
      const b = promoted.replacement.attemptId;
      // observeAcceptance, the LIVE path, does not record A's acceptance on a terminal
      // record; R-1's observeLateAcceptance does, tip first (see the R-1 cases below).
      const acceptA = outcomeOf(() =>
        observeAcceptance({
          record: store.read(a),
          expectedVersion: 3,
          observedSlot: coreA.wLo,
        })
      );
      expect(acceptA).to.equal("LIFECYCLE_STATE");
      // F-15's REBUILD transitions from LIVE to SUPERSEDED each carry one of the five
      // closed §19.3 reasons. None of them is "a sibling was accepted"; the two that
      // yield SUPERSEDED name a different cause.
      const supersedingReasons = (
        PSR1_REBUILD_REASONS as readonly Psr1RebuildReason[]
      ).filter(
        (reason) =>
          requestRebuild({
            record: store.read(b),
            core: coreB,
            expectedVersion: 1,
            observedSlot: coreB.wLo,
            reason,
          }).record.lifecycleState === "SUPERSEDED"
      );
      expect(supersedingReasons).to.deep.equal([
        "BOUND_MUTATION",
        "ARTIFACT_IDENTITY_MISMATCH",
      ]);
      // AQ-01 (owner authority d4b7c7c1): neither is truthful, and neither is used.
      // A sibling's acceptance is a RECONCILIATION, recorded with the terminal cause
      // SIBLING_ACCEPTED, which is not — and does not become — a rebuild reason.
      expect([...PSR1_REBUILD_REASONS]).to.deep.equal(PINNED_REBUILD_REASONS);
      const bLive = store.read(b);
      const aBefore = store.read(a);
      const reconcile = (expectedVersion: number): Psr1AttemptRecord =>
        observeSiblingAcceptance({
          record: store.read(b),
          expectedVersion,
          acceptedRecord: store.read(a),
          intermediateRecords: [],
        });
      // CAS: a stale expectation is refused, and nothing is mutated.
      expect(lifecycleRefusal(() => reconcile(2)).cause).to.equal(
        "LIFECYCLE_STALE_VERSION"
      );
      expect(store.read(b)).to.equal(bLive);
      expect(Object.isFrozen(bLive)).to.equal(true);
      // No fresh e and no rebuild: the closed input has no field for a scalar, a core,
      // an intent or a rebuild reason.
      for (const extra of ["e", "core", "intent", "reason"])
        expect(
          lifecycleRefusal(() =>
            observeSiblingAcceptance({
              record: bLive,
              expectedVersion: 1,
              acceptedRecord: aBefore,
              intermediateRecords: [],
              [extra]: 1n,
            } as never)
          ).cause,
          extra
        ).to.equal("LIFECYCLE_SCHEMA");
      // The live sibling moves to SUPERSEDED under its own CAS token; only its state,
      // its terminal cause and its version change. Its core (and so its E) is the same,
      // and supersededByAttemptId gains no false link to the accepted attempt.
      const superseded = reconcile(1);
      expect(superseded.lifecycleState).to.equal("SUPERSEDED");
      expect(superseded.supersession.terminalReason).to.equal(
        "SIBLING_ACCEPTED"
      );
      expect(PSR1_REBUILD_REASONS).to.not.include(
        superseded.supersession.terminalReason as Psr1RebuildReason
      );
      expect(superseded).to.deep.equal({
        ...bLive,
        lifecycleState: "SUPERSEDED",
        supersession: {
          ...bLive.supersession,
          terminalReason: "SIBLING_ACCEPTED",
        },
        recordVersion: bLive.recordVersion + 1,
      });
      expect(superseded.supersession.supersededByAttemptId).to.equal(null);
      expect(superseded.supersession.supersedesAttemptId).to.equal(a);
      store.write(superseded);
      expect(() => store.write(superseded)).to.throw(StoreCasConflict);
      // The accepted attempt's record is untouched, and no record of the spend is LIVE.
      expect(store.read(a)).to.equal(aBefore);
      expect(store.liveIds()).to.deep.equal([]);
      // RT-27: the stale live core is never transmitted again.
      expect(
        lifecycleRefusal(() => retransmit(store, b, coreB, coreB.wLo)).cause
      ).to.equal("LIFECYCLE_STATE");
      // Nothing is rebuilt after the spend is accepted: no requirement is derived,
      // and even a requirement computed on the stale LIVE snapshot cannot promote.
      expect(
        lifecycleRefusal(() =>
          rebuildRequirementForTerminatedAttempt({
            record: store.read(b),
            core: coreB,
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
      const staleRequirement = requestRebuild({
        record: bLive,
        core: coreB,
        expectedVersion: 1,
        observedSlot: coreB.wLo,
        reason: "ABANDON_AND_RECONSTRUCT",
      }).requirement;
      expect(
        lifecycleRefusal(() =>
          promoteReplacement({
            supersededRecord: store.read(b),
            expectedSupersededVersion: 2,
            requirement: staleRequirement,
            newAttemptId: newId("C"),
            newCore: seal(constructNewAttempt(intent)),
          })
        ).cause
      ).to.equal("LIFECYCLE_REPLACEMENT");
      expect(store.liveIds()).to.deep.equal([]);
    });

    it("RT-29 — a stale record version is refused, never retried in place and never forced", () => {
      const { store, id, core } = liveAttempt();
      retransmit(store, id, core, core.wLo);
      retransmit(store, id, core, core.wLo + 1n);
      const current = store.read(id);
      expect(current.recordVersion).to.equal(3);
      for (const stale of [1, 2, 4]) {
        const err = lifecycleRefusal(() =>
          retransmitValidAttempt({
            record: current,
            core,
            expectedVersion: stale,
            observedSlot: core.wLo,
            currentArtifact: LIVE,
            outcome: "TRANSPORT_DROPPED",
          })
        );
        expect(err.cause, `v${stale}`).to.equal("LIFECYCLE_STALE_VERSION");
        expect(store.read(id)).to.equal(current);
      }
      // The same stale write, repeated, is refused again: there is no retry-in-place.
      expect(
        lifecycleRefusal(() =>
          requestRebuild({
            record: current,
            core,
            expectedVersion: 1,
            observedSlot: core.wLo,
            reason: "EXPIRED",
          })
        ).cause
      ).to.equal("LIFECYCLE_STALE_VERSION");
      // And the store refuses a write that skips or repeats a version.
      const next = retransmitValidAttempt({
        record: current,
        core,
        expectedVersion: 3,
        observedSlot: core.wLo,
        currentArtifact: LIVE,
        outcome: "TRANSPORT_DROPPED",
      });
      store.write(next);
      expect(() => store.write(next)).to.throw(StoreCasConflict);
      expect(Object.isFrozen(current)).to.equal(true);
    });

    it("RT-30 — concurrent rebuild callers produce at most one LIVE replacement", () => {
      const { store, id, core } = liveAttempt();
      const observe = () => expect(store.liveIds().length).to.be.at.most(1);
      const readByX = store.read(id);
      const readByY = store.read(id);
      const coreX = seal(constructNewAttempt(intent));
      const coreY = seal(constructNewAttempt(intent));
      observe();
      // X terminates first.
      const reqX = requestRebuild({
        record: store.read(id),
        core,
        expectedVersion: readByX.recordVersion,
        observedSlot: core.wLo,
        reason: "ABANDON_AND_RECONSTRUCT",
      });
      store.write(reqX.record);
      observe();
      expect(store.liveIds()).to.deep.equal([]);
      // Y, presenting what it read, is refused by F-15 against the current record.
      expect(
        lifecycleRefusal(() =>
          requestRebuild({
            record: store.read(id),
            core,
            expectedVersion: readByY.recordVersion,
            observedSlot: core.wLo,
            reason: "ABANDON_AND_RECONSTRUCT",
          })
        ).cause
      ).to.equal("LIFECYCLE_STALE_VERSION");
      // Y, computing on its stale snapshot, cannot land the write in the store.
      const yOnSnapshot = requestRebuild({
        record: readByY,
        core,
        expectedVersion: readByY.recordVersion,
        observedSlot: core.wLo,
        reason: "ABANDON_AND_RECONSTRUCT",
      });
      expect(() => store.write(yOnSnapshot.record)).to.throw(StoreCasConflict);
      observe();
      // X promotes; Y's promotion, on either version, is refused.
      const px = promoteReplacement({
        supersededRecord: store.read(id),
        expectedSupersededVersion: 2,
        requirement: reqX.requirement,
        newAttemptId: newId("X"),
        newCore: coreX,
      });
      store.promote(px, coreX);
      observe();
      for (const v of [2, 3])
        expect(
          lifecycleRefusal(() =>
            promoteReplacement({
              supersededRecord: store.read(id),
              expectedSupersededVersion: v,
              requirement: yOnSnapshot.requirement,
              newAttemptId: newId("Y"),
              newCore: coreY,
            })
          ).cause,
          `Y at v${v}`
        ).to.be.oneOf(["LIFECYCLE_STALE_VERSION", "LIFECYCLE_REPLACEMENT"]);
      expect(store.liveIds()).to.deep.equal([px.replacement.attemptId]);
      // Y's core was never recorded, so it was never transmittable.
      expect(() => store.core(coreY.coreDigestSha256)).to.throw(/not retained/);
    });

    it("RT-31 — an acceptance racing a rebuild wins; the replacement is discarded unsubmitted", () => {
      const { store, id, core } = liveAttempt();
      const snapshot = store.read(id);
      const replacement = seal(constructNewAttempt(intent));
      // The rebuild computes its termination on the snapshot…
      const req = requestRebuild({
        record: snapshot,
        core,
        expectedVersion: 1,
        observedSlot: core.wLo,
        reason: "ABANDON_AND_RECONSTRUCT",
      });
      // …but the acceptance observation lands first.
      store.write(
        observeAcceptance({
          record: snapshot,
          expectedVersion: 1,
          observedSlot: core.wLo,
        })
      );
      expect(() => store.write(req.record)).to.throw(StoreCasConflict);
      const err = lifecycleRefusal(() =>
        promoteReplacement({
          supersededRecord: store.read(id),
          expectedSupersededVersion: 2,
          requirement: req.requirement,
          newAttemptId: newId("late"),
          newCore: replacement,
        })
      );
      expect(err.cause).to.equal("LIFECYCLE_REPLACEMENT");
      expect(store.read(id).lifecycleState).to.equal("ACCEPTED");
      expect(store.liveIds()).to.deep.equal([]);
      // And with the acceptance first, the rebuild never even obtains a requirement.
      const second = liveAttempt();
      second.store.write(
        observeAcceptance({
          record: second.store.read(second.id),
          expectedVersion: 1,
          observedSlot: second.core.wLo,
        })
      );
      expect(
        lifecycleRefusal(() =>
          requestRebuild({
            record: second.store.read(second.id),
            core: second.core,
            expectedVersion: 2,
            observedSlot: second.core.wLo,
            reason: "ABANDON_AND_RECONSTRUCT",
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
    });

    it("RT-32 — supersession ends authority but preserves the old core and its typed reason", () => {
      const { store, id, core } = liveAttempt();
      const req = requestRebuild({
        record: store.read(id),
        core,
        expectedVersion: 1,
        observedSlot: core.wLo,
        reason: "BOUND_MUTATION",
      });
      store.write(req.record);
      const nextCore = seal(
        constructNewAttempt({ ...intent, b18: (intent.b18 + 1n) % PINNED_R })
      );
      const result = promoteReplacement({
        supersededRecord: store.read(id),
        expectedSupersededVersion: 2,
        requirement: req.requirement,
        newAttemptId: newId("next"),
        newCore: nextCore,
      });
      store.promote(result, nextCore);
      const old = store.read(id);
      expect(old.lifecycleState).to.equal("SUPERSEDED");
      expect(old.supersession.terminalReason).to.equal("BOUND_MUTATION");
      expect(old.supersession.supersededByAttemptId).to.equal(
        result.replacement.attemptId
      );
      expect(result.replacement.supersession.supersedesAttemptId).to.equal(id);
      expect(
        lifecycleRefusal(() => retransmit(store, id, core, core.wLo)).cause
      ).to.equal("LIFECYCLE_STATE");
      // The old core is retrievable and authenticates against the record.
      const retained = deserializePsr1SubmissionCore(
        store.core(old.coreDigestSha256)
      );
      expect(retained.coreDigestSha256).to.equal(old.coreDigestSha256);
      expect(retained.boundDescriptor.digestSha256).to.equal(
        old.descriptorDigestSha256
      );
      // It cannot be superseded twice.
      expect(
        lifecycleRefusal(() =>
          rebuildRequirementForTerminatedAttempt({ record: old, core })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
      // Abandonment is also terminal and also keeps its reason.
      const other = liveAttempt();
      const abandoned = abandonAttempt({
        record: other.store.read(other.id),
        expectedVersion: 1,
        observedSlot: other.core.wLo,
      });
      expect(abandoned.lifecycleState).to.equal("ABANDONED");
      expect(abandoned.supersession.terminalReason).to.equal(
        "ABANDON_AND_RECONSTRUCT"
      );
    });
  });

  // R-1 (owner authority for B10 R-1 late acceptance, 4cdfe134): an
  // authoritative on-chain acceptance wins over a local terminal state. The chain's
  // current tip is retired first (observeSiblingAcceptance, which now also takes a
  // terminal tip that could still be rebuilt), then the accepted attempt itself is
  // recorded ACCEPTED (observeLateAcceptance). Each is one CAS write to one record.
  describe("R-1 late on-chain acceptance of an already-terminal attempt", () => {
    type R1Node = { readonly id: string; readonly core: Psr1SubmissionCore };

    /** `length` attempts in one chain; all but the last terminated and replaced. */
    const chainOf = (length: number) => {
      const first = liveAttempt();
      const store = first.store;
      const nodes: R1Node[] = [{ id: first.id, core: first.core }];
      const held = new Map<string, Psr1RebuildRequirement>();
      while (nodes.length < length) {
        const prev = nodes[nodes.length - 1];
        const req = requestRebuild({
          record: store.read(prev.id),
          core: prev.core,
          expectedVersion: store.read(prev.id).recordVersion,
          observedSlot: prev.core.wLo,
          reason: "ABANDON_AND_RECONSTRUCT",
        });
        store.write(req.record);
        held.set(prev.id, req.requirement);
        const core = seal(constructNewAttempt(intent));
        const promoted = promoteReplacement({
          supersededRecord: store.read(prev.id),
          expectedSupersededVersion: store.read(prev.id).recordVersion,
          requirement: req.requirement,
          newAttemptId: newId("R1"),
          newCore: core,
        });
        store.promote(promoted, core);
        nodes.push({ id: promoted.replacement.attemptId, core });
      }
      return { store, nodes, held };
    };

    /** A LIVE tip's terminalization; returns the requirement it hands out, if any. */
    const requested =
      (reason: Psr1RebuildReason) =>
      (store: RecordStore, n: R1Node): Psr1RebuildRequirement => {
        const req = requestRebuild({
          record: store.read(n.id),
          core: n.core,
          expectedVersion: store.read(n.id).recordVersion,
          observedSlot: n.core.wLo,
          reason,
        });
        store.write(req.record);
        return req.requirement;
      };
    /** Every way F-15 leaves a tip terminal yet still rebuild-eligible. */
    const TERMINAL_TIPS: readonly [
      string,
      (store: RecordStore, n: R1Node) => Psr1RebuildRequirement | null
    ][] = [
      [
        "EXPIRED by observeExpiry",
        (store, n) => {
          store.write(
            observeExpiry({
              record: store.read(n.id),
              core: n.core,
              expectedVersion: store.read(n.id).recordVersion,
              observedSlot: n.core.wHi + 1n,
            })
          );
          return null;
        },
      ],
      [
        "COLLIDED by observeTidCollision",
        (store, n) => {
          store.write(
            observeTidCollision({
              record: store.read(n.id),
              expectedVersion: store.read(n.id).recordVersion,
              observedSlot: n.core.wLo,
            })
          );
          return null;
        },
      ],
      [
        "ABANDONED by abandonAttempt",
        (store, n) => {
          store.write(
            abandonAttempt({
              record: store.read(n.id),
              expectedVersion: store.read(n.id).recordVersion,
              observedSlot: n.core.wLo,
            })
          );
          return null;
        },
      ],
      ["EXPIRED by requestRebuild, unpromoted", requested("EXPIRED")],
      [
        "SUPERSEDED/BOUND_MUTATION by requestRebuild, unpromoted",
        requested("BOUND_MUTATION"),
      ],
      [
        "SUPERSEDED/ARTIFACT_IDENTITY_MISMATCH by requestRebuild, unpromoted",
        requested("ARTIFACT_IDENTITY_MISMATCH"),
      ],
    ];

    /** The requirement a caller could hold for `n`: handed out, or derived now. */
    const holdRequirement = (
      store: RecordStore,
      n: R1Node,
      handedOut: Psr1RebuildRequirement | null
    ): Psr1RebuildRequirement =>
      handedOut ??
      rebuildRequirementForTerminatedAttempt({
        record: store.read(n.id),
        core: n.core,
      });

    /** Every F-15 path to a rebuild of `n`, against its current record. */
    const rebuildPaths = (
      store: RecordStore,
      n: R1Node,
      requirement: Psr1RebuildRequirement | null,
      spare: Psr1SubmissionCore
    ): string[] => {
      const r = store.read(n.id);
      return [
        outcomeOf(() =>
          requestRebuild({
            record: r,
            core: n.core,
            expectedVersion: r.recordVersion,
            observedSlot: n.core.wLo,
            reason: "ABANDON_AND_RECONSTRUCT",
          })
        ),
        outcomeOf(() =>
          rebuildRequirementForTerminatedAttempt({ record: r, core: n.core })
        ),
        requirement === null
          ? "NO_REQUIREMENT_HELD"
          : outcomeOf(() =>
              promoteReplacement({
                supersededRecord: r,
                expectedSupersededVersion: r.recordVersion,
                requirement,
                newAttemptId: newId("probe"),
                newCore: spare,
              })
            ),
      ];
    };

    /** The spend is closed: nothing LIVE, and no record of the chain can be rebuilt. */
    const expectClosed = (
      store: RecordStore,
      nodes: readonly R1Node[],
      held: ReadonlyMap<string, Psr1RebuildRequirement>,
      spare: Psr1SubmissionCore,
      what: string
    ): void => {
      expect(store.liveIds(), `${what}: LIVE records`).to.deep.equal([]);
      for (const n of nodes)
        expect(
          rebuildPaths(store, n, held.get(n.id) ?? null, spare),
          `${what}: ${n.id}`
        ).to.not.include("ACCEPTED_BY_F15");
    };

    /** Retire the chain's current tip; the accepted attempt is the chain's root. */
    const retireTip = (
      store: RecordStore,
      nodes: readonly R1Node[],
      expectedVersion = store.read(nodes[nodes.length - 1].id).recordVersion
    ): Psr1AttemptRecord =>
      observeSiblingAcceptance({
        record: store.read(nodes[nodes.length - 1].id),
        expectedVersion,
        acceptedRecord: store.read(nodes[0].id),
        intermediateRecords: nodes.slice(1, -1).map((n) => store.read(n.id)),
      });

    /** Record the root's late on-chain acceptance, with the chain down to its tip. */
    const lateAccept = (
      store: RecordStore,
      nodes: readonly R1Node[],
      expectedVersion = store.read(nodes[0].id).recordVersion
    ): Psr1AttemptRecord =>
      observeLateAcceptance({
        record: store.read(nodes[0].id),
        expectedVersion,
        observedSlot: nodes[0].core.wLo,
        descendantRecords: nodes.slice(1).map((n) => store.read(n.id)),
      });

    it("R1-02 — a terminal attempt with no successor lands late: ACCEPTED, and it can no longer be rebuilt", () => {
      const spare = seal(constructNewAttempt(intent));
      for (const [how, terminalize] of TERMINAL_TIPS) {
        const { store, nodes } = chainOf(1);
        const a = nodes[0];
        const requirement = holdRequirement(store, a, terminalize(store, a));
        // Before R-1 the spend is still rebuildable, and the LIVE path refuses.
        expect(rebuildPaths(store, a, requirement, spare), how).to.include(
          "ACCEPTED_BY_F15"
        );
        const before = store.read(a.id);
        expect(
          outcomeOf(() =>
            observeAcceptance({
              record: before,
              expectedVersion: before.recordVersion,
              observedSlot: a.core.wLo,
            })
          ),
          how
        ).to.equal("LIFECYCLE_STATE");
        // A replacement already prepared against the terminal record.
        const prepared = promoteReplacement({
          supersededRecord: before,
          expectedSupersededVersion: before.recordVersion,
          requirement,
          newAttemptId: newId("prepared"),
          newCore: spare,
        });
        expect(
          lifecycleRefusal(() =>
            lateAccept(store, nodes, before.recordVersion - 1)
          ).cause,
          how
        ).to.equal("LIFECYCLE_STALE_VERSION");
        expect(store.read(a.id), how).to.equal(before);
        const accepted = lateAccept(store, nodes);
        store.write(accepted);
        expect(accepted, how).to.deep.equal({
          ...before,
          lifecycleState: "ACCEPTED",
          lastSubmissionObservation: {
            outcome: "ONCHAIN_ACCEPTED",
            observedSlot: a.core.wLo,
          },
          supersession: {
            supersedesAttemptId: before.supersession.supersedesAttemptId,
            supersededByAttemptId: before.supersession.supersededByAttemptId,
            terminalReason: "ACCEPTED_ONCHAIN",
          },
          recordVersion: before.recordVersion + 1,
        });
        expect(Object.isFrozen(accepted), how).to.equal(true);
        expect(() => store.promote(prepared, spare), how).to.throw(
          StoreCasConflict
        );
        expect(rebuildPaths(store, a, requirement, spare), how).to.deep.equal([
          "LIFECYCLE_STATE",
          "LIFECYCLE_STATE",
          "LIFECYCLE_REPLACEMENT",
        ]);
        expect(store.liveIds(), how).to.deep.equal([]);
      }
    });

    it("R1-03 — a LIVE tip is retired first; A is then accepted and keeps its link to B", () => {
      const spare = seal(constructNewAttempt(intent));
      const { store, nodes, held } = chainOf(2);
      const [a, b] = nodes;
      const bLive = store.read(b.id);
      expect(rebuildPaths(store, b, null, spare)[0]).to.equal(
        "ACCEPTED_BY_F15"
      );
      held.set(
        b.id,
        requestRebuild({
          record: bLive,
          core: b.core,
          expectedVersion: bLive.recordVersion,
          observedSlot: b.core.wLo,
          reason: "ABANDON_AND_RECONSTRUCT",
        }).requirement
      );
      const retired = retireTip(store, nodes);
      store.write(retired);
      expect(retired.lifecycleState).to.equal("SUPERSEDED");
      expect(retired.supersession.terminalReason).to.equal("SIBLING_ACCEPTED");
      expect(rebuildPaths(store, b, held.get(b.id)!, spare)).to.deep.equal([
        "LIFECYCLE_STATE",
        "LIFECYCLE_STATE",
        "LIFECYCLE_REPLACEMENT",
      ]);
      const aBefore = store.read(a.id);
      const accepted = lateAccept(store, nodes);
      store.write(accepted);
      expect(accepted.lifecycleState).to.equal("ACCEPTED");
      expect(accepted.supersession).to.deep.equal({
        supersedesAttemptId: aBefore.supersession.supersedesAttemptId,
        supersededByAttemptId: b.id,
        terminalReason: "ACCEPTED_ONCHAIN",
      });
      expect(store.read(b.id)).to.equal(retired);
      expectClosed(store, nodes, held, spare, "R1-03");
    });

    it("R1-04 / R1-06 — a terminal tip that could still be rebuilt is retired first; intermediates never change", () => {
      const spare = seal(constructNewAttempt(intent));
      for (const length of [2, 3])
        for (const [how, terminalize] of TERMINAL_TIPS) {
          const what = `${length} attempts, tip ${how}`;
          const { store, nodes, held } = chainOf(length);
          const tip = nodes[nodes.length - 1];
          held.set(
            tip.id,
            holdRequirement(store, tip, terminalize(store, tip))
          );
          expect(
            rebuildPaths(store, tip, held.get(tip.id)!, spare),
            what
          ).to.include("ACCEPTED_BY_F15");
          const intermediates = nodes.slice(1, -1).map((n) => store.read(n.id));
          const tipBefore = store.read(tip.id);
          expect(
            lifecycleRefusal(() =>
              retireTip(store, nodes, tipBefore.recordVersion - 1)
            ).cause,
            what
          ).to.equal("LIFECYCLE_STALE_VERSION");
          expect(store.read(tip.id), what).to.equal(tipBefore);
          const retired = retireTip(store, nodes);
          store.write(retired);
          // Record-only: state, cause and version; the last observation is kept.
          expect(retired, what).to.deep.equal({
            ...tipBefore,
            lifecycleState: "SUPERSEDED",
            supersession: {
              ...tipBefore.supersession,
              terminalReason: "SIBLING_ACCEPTED",
            },
            recordVersion: tipBefore.recordVersion + 1,
          });
          expect(
            rebuildPaths(store, tip, held.get(tip.id)!, spare),
            what
          ).to.deep.equal([
            "LIFECYCLE_STATE",
            "LIFECYCLE_STATE",
            "LIFECYCLE_REPLACEMENT",
          ]);
          store.write(lateAccept(store, nodes));
          expect(store.read(nodes[0].id).lifecycleState, what).to.equal(
            "ACCEPTED"
          );
          intermediates.forEach((r) =>
            expect(store.read(r.attemptId), what).to.equal(r)
          );
          expectClosed(store, nodes, held, spare, what);
        }
    });

    it("R1-05 — a LIVE tip behind a terminal intermediate: the intermediate is never rewritten", () => {
      const spare = seal(constructNewAttempt(intent));
      const { store, nodes, held } = chainOf(3);
      const [a, b, c] = nodes;
      const bBefore = store.read(b.id);
      store.write(retireTip(store, nodes));
      expect(store.read(c.id).supersession.terminalReason).to.equal(
        "SIBLING_ACCEPTED"
      );
      store.write(lateAccept(store, nodes));
      expect(store.read(a.id).lifecycleState).to.equal("ACCEPTED");
      expect(store.read(a.id).supersession.supersededByAttemptId).to.equal(
        b.id
      );
      expect(store.read(b.id)).to.equal(bBefore);
      expectClosed(store, nodes, held, spare, "R1-05");
    });

    it("R1-07 — duplicate and contradictory observations are stable refusals, never rewrites", () => {
      const spare = seal(constructNewAttempt(intent));
      const { store, nodes, held } = chainOf(2);
      store.write(retireTip(store, nodes));
      store.write(lateAccept(store, nodes));
      const a = store.read(nodes[0].id);
      const b = store.read(nodes[1].id);
      // Duplicates: the accepted record and the retired tip are never rewritten.
      expect(lifecycleRefusal(() => lateAccept(store, nodes)).cause).to.equal(
        "LIFECYCLE_STATE"
      );
      expect(
        lifecycleRefusal(() =>
          observeAcceptance({
            record: a,
            expectedVersion: a.recordVersion,
            observedSlot: nodes[0].core.wLo,
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
      expect(lifecycleRefusal(() => retireTip(store, nodes)).cause).to.equal(
        "LIFECYCLE_STATE"
      );
      // Contradiction: the retired tip claims the acceptance too.
      expect(
        lifecycleRefusal(() =>
          observeLateAcceptance({
            record: b,
            expectedVersion: b.recordVersion,
            observedSlot: nodes[1].core.wLo,
            descendantRecords: [],
          })
        ).cause
      ).to.equal("LIFECYCLE_STATE");
      expect(store.read(nodes[0].id)).to.equal(a);
      expect(store.read(nodes[1].id)).to.equal(b);
      expectClosed(store, nodes, held, spare, "duplicates");

      // Contradiction: the tip itself was accepted while LIVE; the root then claims it.
      const second = chainOf(2);
      const tip = second.store.read(second.nodes[1].id);
      second.store.write(
        observeAcceptance({
          record: tip,
          expectedVersion: tip.recordVersion,
          observedSlot: second.nodes[1].core.wLo,
        })
      );
      const root = second.store.read(second.nodes[0].id);
      expect(
        lifecycleRefusal(() => lateAccept(second.store, second.nodes)).cause
      ).to.equal("LIFECYCLE_STATE");
      expect(second.store.read(second.nodes[0].id)).to.equal(root);
      expectClosed(
        second.store,
        second.nodes,
        second.held,
        spare,
        "accepted tip"
      );

      // R1-X1 (authority residual, not adjudicated): a claim against an intermediate
      // whose ancestor is already accepted. Whatever F-15 does, no rebuild reopens.
      const third = chainOf(3);
      third.store.write(retireTip(third.store, third.nodes));
      third.store.write(lateAccept(third.store, third.nodes));
      const mid = third.store.read(third.nodes[1].id);
      const claim = outcomeOf(() =>
        third.store.write(
          observeLateAcceptance({
            record: mid,
            expectedVersion: mid.recordVersion,
            observedSlot: third.nodes[1].core.wLo,
            descendantRecords: [third.store.read(third.nodes[2].id)],
          })
        )
      );
      expect(claim, "R1-X1 is not adjudicated").to.be.oneOf([
        "ACCEPTED_BY_F15",
        "LIFECYCLE_STATE",
      ]);
      expectClosed(third.store, third.nodes, third.held, spare, "R1-X1");
    });

    it("ORDER — the late acceptance is refused while the tip can still be rebuilt, and succeeds once it is retired", () => {
      const spare = seal(constructNewAttempt(intent));
      const tips: readonly [
        string,
        (
          | ((store: RecordStore, n: R1Node) => Psr1RebuildRequirement | null)
          | null
        )
      ][] = [["LIVE tip", null], ...TERMINAL_TIPS];
      for (const [how, terminalize] of tips) {
        const { store, nodes } = chainOf(2);
        const [a, b] = nodes;
        if (terminalize !== null) terminalize(store, b);
        const aBefore = store.read(a.id);
        const refused = lifecycleRefusal(() => lateAccept(store, nodes));
        expect(refused.cause, how).to.equal("LIFECYCLE_STATE");
        expect(refused.rebuildReason, how).to.equal(null);
        expect(store.read(a.id), how).to.equal(aBefore);
        // ...and at that moment B could still be rebuilt, which is why A must wait.
        expect(rebuildPaths(store, b, null, spare), how).to.include(
          "ACCEPTED_BY_F15"
        );
        store.write(retireTip(store, nodes));
        const accepted = lateAccept(
          store,
          nodes,
          store.read(a.id).recordVersion
        );
        expect(accepted.lifecycleState, how).to.equal("ACCEPTED");
        expect(accepted.recordVersion, how).to.equal(aBefore.recordVersion + 1);
      }
      // The chain down to the tip must be handed whole and in order.
      const { store, nodes } = chainOf(3);
      store.write(retireTip(store, nodes));
      const [a, b, c] = nodes.map((n) => store.read(n.id));
      for (const [what, descendantRecords] of [
        ["no descendants although A has a successor", []],
        ["the last record given is not the tip", [b]],
        ["the first record given is not A's successor", [c]],
        ["an attempt named twice", [b, c, c]],
      ] as const)
        expect(
          lifecycleRefusal(() =>
            observeLateAcceptance({
              record: a,
              expectedVersion: a.recordVersion,
              observedSlot: nodes[0].core.wLo,
              descendantRecords:
                descendantRecords as readonly Psr1AttemptRecord[],
            })
          ).cause,
          what
        ).to.equal("LIFECYCLE_REPLACEMENT");
      expect(store.read(nodes[0].id)).to.equal(a);
    });

    it("RACE — a rebuild prepared before the tip was retired cannot land; nothing is rebuildable after", () => {
      const spare = seal(constructNewAttempt(intent));
      // LIVE tip: a rebuild's termination and replacement are computed on B's snapshot.
      {
        const { store, nodes, held } = chainOf(2);
        const b = nodes[1];
        const snapshot = store.read(b.id);
        const req = requestRebuild({
          record: snapshot,
          core: b.core,
          expectedVersion: snapshot.recordVersion,
          observedSlot: b.core.wLo,
          reason: "ABANDON_AND_RECONSTRUCT",
        });
        held.set(b.id, req.requirement);
        store.write(retireTip(store, nodes));
        expect(() => store.write(req.record)).to.throw(StoreCasConflict);
        store.write(lateAccept(store, nodes));
        expectClosed(store, nodes, held, spare, "LIVE tip race");
      }
      // Terminal tip: a promotion is prepared against B's terminal record.
      {
        const { store, nodes, held } = chainOf(2);
        const b = nodes[1];
        const requirement = holdRequirement(
          store,
          b,
          TERMINAL_TIPS[2][1](store, b)
        );
        held.set(b.id, requirement);
        const prepared = promoteReplacement({
          supersededRecord: store.read(b.id),
          expectedSupersededVersion: store.read(b.id).recordVersion,
          requirement,
          newAttemptId: newId("prepared"),
          newCore: spare,
        });
        store.write(retireTip(store, nodes));
        expect(() => store.promote(prepared, spare)).to.throw(StoreCasConflict);
        expect(store.liveIds()).to.deep.equal([]);
        store.write(lateAccept(store, nodes));
        expectClosed(store, nodes, held, spare, "terminal tip race");
      }
    });
  });

  describe("§34.7 bound descriptor and the B12 boundary (BD-T2 … BD-T6)", () => {
    it("BD-T2 — any single change to a descriptor component is detected and never refreshed", () => {
      const { store, id, core } = liveAttempt();
      const outcomes: Record<string, string> = {};
      for (const symbol of PSR1_V1_BIND_PHYSICAL_LEAF_ORDER) {
        const v = leafAt(core.leaves, symbol);
        const changed = withLeaf(core.leaves, symbol, v === 0n ? 1n : v - 1n);
        // Either F-14 refuses the changed leaf vector outright (a count, pad or
        // version leaf the frozen producer rejects), or it admits it and the digest
        // moves. Both route away from a refresh; neither may leave the digest equal.
        let admitted: Psr1BoundMaterialDescriptor | undefined;
        try {
          admitted = psr1V1BoundMaterialDescriptor({
            leaves: changed,
            circuitSourceHashSha256: CIRCUIT,
          });
        } catch {
          admitted = undefined;
        }
        if (admitted !== undefined)
          expect(admitted.digestSha256, `${symbol} digest`).to.not.equal(
            core.boundDescriptor.digestSha256
          );
        outcomes[symbol] = outcomeOf(() =>
          refresh(store, id, core, changed, "bh")
        );
        expect(outcomes[symbol], symbol).to.not.equal("ACCEPTED_BY_F15");
        if (outcomes[symbol].startsWith("LIFECYCLE_"))
          expect(outcomes[symbol], symbol).to.equal(
            "LIFECYCLE_BOUND_MUTATION/BOUND_MUTATION"
          );
      }
      // BD-03: the relation identity (circuit digest) is a descriptor component.
      expect(
        outcomeOf(() =>
          refresh(store, id, core, core.leaves.slice(), "bh", "a".repeat(64))
        )
      ).to.equal("LIFECYCLE_BOUND_MUTATION/BOUND_MUTATION");
      expect(store.read(id).recordVersion).to.equal(1);
    });

    it("BD-T3 — the canonical serialization is deterministic and order-stable", () => {
      const { core } = liveAttempt();
      const a = serializePsr1BoundMaterialDescriptor(core.boundDescriptor);
      const b = serializePsr1BoundMaterialDescriptor(core.boundDescriptor);
      expect(a.equals(b)).to.equal(true);
      const rebuilt = psr1V1BoundMaterialDescriptor({
        leaves: [...core.leaves],
        circuitSourceHashSha256: CIRCUIT,
      });
      expect(serializePsr1BoundMaterialDescriptor(rebuilt).equals(a)).to.equal(
        true
      );
      const reopened = deserializePsr1SubmissionCore(
        serializePsr1SubmissionCore(core)
      );
      expect(
        serializePsr1BoundMaterialDescriptor(reopened.boundDescriptor).equals(a)
      ).to.equal(true);
      const text = a.toString("utf8");
      expect(
        text.startsWith(
          '{"descriptor":{"kind":"PSR1_BOUND_MATERIAL_DESCRIPTOR"'
        )
      ).to.equal(true);
      for (const k of [
        "schemaVersion",
        "leaves",
        "wLo",
        "wHi",
        "relation",
        "b17",
        "b18",
        "ephemeralPublic",
      ])
        expect(text.indexOf(`"${k}"`), k).to.be.greaterThan(-1);
      expect(/generated|timestamp|Date/i.test(text)).to.equal(false);
    });

    it("BD-T4 — descriptor equality is total and exact, with no special case", () => {
      const { core } = liveAttempt();
      const d = core.boundDescriptor;
      const same = psr1V1BoundMaterialDescriptor({
        leaves: core.leaves.slice(),
        circuitSourceHashSha256: CIRCUIT,
      });
      expect(psr1BoundDescriptorsEqual(d, d)).to.equal(true);
      expect(psr1BoundDescriptorsEqual(d, same)).to.equal(true);
      expect(psr1BoundDescriptorsEqual(same, d)).to.equal(true);
      // A single-unit change anywhere, and a different digest string over equal
      // fields, are both unequal: equality is byte equality of the whole encoding.
      const tweaked = psr1V1BoundMaterialDescriptor({
        leaves: withLeaf(
          core.leaves,
          "B18",
          (leafAt(core.leaves, "B18") + 1n) % PINNED_R
        ),
        circuitSourceHashSha256: CIRCUIT,
      });
      expect(psr1BoundDescriptorsEqual(d, tweaked)).to.equal(false);
      const relabelled = {
        ...d,
        digestSha256: "0".repeat(64),
      } as Psr1BoundMaterialDescriptor;
      expect(psr1BoundDescriptorsEqual(d, relabelled)).to.equal(false);
      expect(psr1BoundDescriptorsEqual(d, same)).to.equal(
        serializePsr1BoundMaterialDescriptor(d).equals(
          serializePsr1BoundMaterialDescriptor(same)
        )
      );
    });

    it("BD-T5 — equal descriptors imply equal BIND across the B09 SAT corpus", () => {
      const rows = REF.REFERENCE_RELATION_SAT_PLANS.map((plan) => {
        const w = REF.referenceBuildRelationWitness(plan);
        const d = psr1V1BoundMaterialDescriptor({
          leaves: w.leaves,
          circuitSourceHashSha256: CIRCUIT,
        });
        const bind = psr1V1Bind(
          psr1V1BindInputFromPhysicalLeaves(w.leaves)
        ).bind;
        expect(bind, plan.id).to.equal(w.publicBind);
        return { id: plan.id, d, bind };
      });
      for (const x of rows)
        for (const y of rows) {
          const equal = psr1BoundDescriptorsEqual(x.d, y.d);
          if (equal) expect(x.bind, `${x.id}~${y.id}`).to.equal(y.bind);
          if (x.id === y.id) expect(equal).to.equal(true);
        }
      // The corpus vectors are distinct statements, and their descriptors say so.
      expect(new Set(rows.map((r) => r.d.digestSha256)).size).to.equal(
        rows.length
      );
    });

    it("BD-T6 — no B12 instruction schema exists anywhere in B10", () => {
      // Tokens assembled from fragments so this file does not match itself.
      const forbidden = [
        new RegExp("@solana/" + "web3"),
        new RegExp("@coral-xyz/" + "anchor"),
        new RegExp("@project-serum/" + "anchor"),
        new RegExp("\\bTransaction" + "Instruction\\b"),
        new RegExp("\\bAccount" + "Meta\\b"),
        new RegExp("\\bBorsh" + "Coder\\b"),
        new RegExp("\\bdiscrimi" + "nator\\b", "i"),
        new RegExp("\\bVersioned" + "Transaction\\b"),
        new RegExp("\\bnew\\s+Trans" + "action\\s*\\("),
      ];
      const b10Sources = [
        "lib/psr1/witness.ts",
        "lib/psr1/public_inputs.ts",
        "lib/psr1/prover.ts",
        "lib/psr1/artifact_manifest.ts",
        "lib/psr1/submission_core.ts",
        "lib/psr1/attempt_lifecycle.ts",
        "lib/psr1/rng.ts",
        "tests/psr1_witness_builder.ts",
        "tests/psr1_artifact_identity.ts",
        "tests/psr1_retry_hybrid.ts",
        "tests/psr1_rng.ts",
      ].filter((p) => fs.existsSync(rel(p)));
      for (const p of b10Sources) {
        const code = codeOnly(rel(p));
        for (const re of forbidden)
          expect(re.test(code), `${p} ${re.source}`).to.equal(false);
      }
      // The descriptor names itself, and is not an instruction or a message.
      const { core } = liveAttempt();
      const bytes = serializePsr1BoundMaterialDescriptor(
        core.boundDescriptor
      ).toString("utf8");
      expect(bytes).to.include('"kind":"PSR1_BOUND_MATERIAL_DESCRIPTOR"');
      expect(
        /instruction|accountMeta|programId|signature/i.test(bytes)
      ).to.equal(false);
    });
  });
});
