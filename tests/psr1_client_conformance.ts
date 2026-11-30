// PSR-1 Lite V1 — B13 client-protocol conformance: the deterministic, proof-free CI tier.
//
// Authority: the B13 client-conformance implementation contract V2
// (SHA-256 2c375923…2060), §7.9, §10.9, §11 and §12.1–§12.3.
//
// THE RUST SIDE IS EXECUTED, NOT RESTATED. The host carrier `b13_client_parity`, appended to
// `psr1_transition.rs`, is spawned exactly twice per run: once with the complete VALID
// envelope of INPUTS — every parity case below consumes its outcomes — and once with a
// DOCTORED copy carrying one `expect=` field, which the carrier must refuse (CC-02). Both
// captures are judged by the anchored whole-stdout recognizers of §12.3; nothing is trimmed,
// normalized or searched for as a substring, and every outcome value is checked against a
// closed per-kind grammar before it is used. In-memory mutants (AC-15, AC05-e) are compared
// against the outcomes of the single valid run; their inputs ride in that same envelope.
//
// No proving key, no SBF artifact and no network is used. Cores are sealed with a
// shape-only Groth16 object (the B10 retry-suite pattern), which verifies nothing.
//
// Optional durable evidence: with B13_EVIDENCE_DIR set, each child's raw stdout, stderr,
// status and envelope are written to a fresh per-run directory as soon as the child
// returns, before any assertion; recognizer verdicts are written separately afterwards.
// Without the variable nothing is written and nothing else changes.

import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { spawnSync } from "child_process";
import * as ts from "typescript";
import { PublicKey } from "@solana/web3.js";

import * as REF from "./reference/psr1_v1/relation";
import {
  CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  PSR1_V1_BN254_FR_MODULUS,
  PSR1_V1_SEL_ACCOUNT_SET,
  TAG_PSR1_RELATION_EFFECT_COMMIT,
  TAG_PSR1_V1_TID,
} from "../lib/psr1/constants";
import { hFold, initPsr1HFold } from "../lib/psr1/hfold";
import {
  initPsr1Delivery,
  psr1V1DeliveryOwnFromSecret,
  psr1V1RecipientRecover,
} from "../lib/psr1/delivery";
import {
  computeLeafCommitment,
  deriveNullifierIdentity,
} from "../lib/psr1/leaf";
import { Psr1V1CommitmentTree } from "../lib/psr1/tree";
import { evaluatePsr1V1Relation } from "../lib/psr1/relation";
import { sealPsr1SubmissionCore } from "../lib/psr1/submission_core";
import type {
  Psr1ArtifactIdentity,
  Psr1SubmissionCore,
} from "../lib/psr1/submission_core";
import {
  constructNewAttempt,
  constructRebuildAfterTidCollision,
} from "../lib/psr1/witness";
import type { Psr1ConstructedAttempt } from "../lib/psr1/witness";
import {
  PSR1_LITE_V1_MANIFEST_PATH,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
} from "../lib/psr1/artifact_manifest";
import {
  Psr1LifecycleError,
  abandonAttempt,
  createLiveAttemptRecord,
  observeAcceptance,
  observeExpiry,
  observeLateAcceptance,
  observeSiblingAcceptance,
  observeTidCollision,
  promoteReplacement,
  rebuildRequirementForTerminatedAttempt,
  requestRebuild,
  retransmitValidAttempt,
} from "../lib/psr1/attempt_lifecycle";
import { BN254_FQ_MODULUS_DEC } from "../lib/zk_prover/proof_encoder";
import {
  PSR1_V1_B03_DOMAIN,
  Psr1V1Deployment,
  psr1V1B03,
  psr1V1B04,
  psr1V1Deployment,
  psr1V1DomainRegistrationAddress,
  psr1V1KeyHalves,
  psr1V1NullifierMarkerAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
  psr1V1VerifierConfigAddress,
} from "../lib/psr1/deployment";
import {
  Psr1TransitionIntentRefusal,
  Psr1V1ProgramSideContext,
  assertPsr1V1PresubmissionBind,
  psr1V1AssembleTransitionIntent,
  psr1V1Domain1InterfaceIdentity,
  psr1V1EffectMaterial,
  psr1V1ProgramSideStatement,
} from "../lib/psr1/transition_intent";
import type { Psr1V1AssembledIntent } from "../lib/psr1/transition_intent";
import {
  Psr1CompressionRefusal,
  psr1V1CompressG1,
  psr1V1CompressG2,
  psr1V1CompressProof,
} from "../lib/psr1/proof_compression";
import {
  PSR1_V1_IX_TRANSITION,
  Psr1InstructionRefusal,
  Psr1V1TransitionAccounts,
  Psr1V1TransitionArgs,
  buildPsr1V1InitDomainInstruction,
  buildPsr1V1InitShardInstruction,
  buildPsr1V1SetDomainActiveInstruction,
  buildPsr1V1TransitionInstruction,
  decodePsr1V1TransitionData,
  encodePsr1V1TransitionData,
  psr1V1TransitionAccountMetas,
  psr1V1TransitionArgsFromCore,
} from "../lib/psr1/instruction";
import {
  Psr1AccountDecodeRefusal,
  Psr1AccountSnapshot,
  classifyPsr1V1PublicationAccount,
  decodePsr1V1DomainRegistration,
  decodePsr1V1NullifierMarker,
  decodePsr1V1PublicationRecord,
  decodePsr1V1ShardFrontier,
  decodePsr1V1TransitionAcceptedEvent,
  decodePsr1V1VerifierConfigHead,
} from "../lib/psr1/accounts";
import {
  Psr1HistoryRefusal,
  Psr1ObservedInstruction,
  Psr1ObservedTransaction,
  psr1V1MembershipPath,
  psr1V1ReplayShard,
  psr1V1SelectRetainedRoot,
  psr1V1TransitionInvocations,
} from "../lib/psr1/history";
import type { Psr1V1TransitionInvocation } from "../lib/psr1/history";
import {
  Psr1RecipientRefusal,
  psr1V1RecipientScan,
} from "../lib/psr1/recipient";
import type { Psr1V1RecoveredOpening } from "../lib/psr1/recipient";
import {
  Psr1ReplacementGateRefusal,
  Psr1ZirAccountObservation,
  Psr1ZirDecision,
  Psr1ZirSlotObservation,
  psr1V1ZeroInputReplacementGate,
} from "../lib/psr1/replacement_gate";

// ── Constants ─────────────────────────────────────────────────────────────────

const REPO_ROOT = path.resolve(__dirname, "..");
const rel = (...p: string[]): string => path.join(REPO_ROOT, ...p);
const IDL = JSON.parse(
  fs.readFileSync(rel("idl", "shielded_pool_anchor.json"), "utf8")
);
const PROGRAM_ID = new PublicKey(IDL.address);
const R = PSR1_V1_BN254_FR_MODULUS;
const Q = BigInt(BN254_FQ_MODULUS_DEC);
const U64_MAX = (1n << 64n) - 1n;
const U256_MAX = (1n << 256n) - 1n;

const B12C_B03 =
  "19e7b5de0b33b1915e94d20a59e823d1a5728d6ee99405931777154e516d7d9f";
const B12C_B16 =
  "142f3ec5ff4cfa6b552aec091602632796c60f41b11ea4d61d64071b23abcd2e";
const B18_INACTIVE =
  "04adecfc728a06ff255576db9cb66228efbd8d896c48a97411c05d237ccb01a3";

const TRANSITION_RS = rel(
  "programs",
  "shielded_pool_anchor",
  "src",
  "instructions",
  "psr1_transition.rs"
);
const VK_RS = rel(
  "programs",
  "shielded_pool_anchor",
  "src",
  "zk_vk_psr1_lite_v1.rs"
);
const FLOW_RS = rel(
  "programs",
  "shielded_pool_anchor",
  "tests",
  "litesvm_psr1_client_flow.rs"
);

/** §12.3.1: the host carrier's complete test path — the `--exact` argument AND identity. */
const P_H =
  "instructions::psr1_transition::b13_client_parity::emit_b13_client_parity";
const HOST_ARGV: readonly string[] = Object.freeze([
  "test",
  "-p",
  "shielded_pool_anchor",
  "--lib",
  P_H,
  "--",
  "--exact",
  "--nocapture",
  "--test-threads=1",
]);
const HOST_VARIABLE = "PSR1_B13_CLIENT_CASES_V1";
const HOST_BEGIN = "<<<PSR1_B13_CLIENT_V1_BEGIN>>>";
const HOST_END = "<<<PSR1_B13_CLIENT_V1_END>>>";
const FLOW_BEGIN = "<<<PSR1_B13_FLOW_V1_BEGIN>>>";
const FLOW_END = "<<<PSR1_B13_FLOW_V1_END>>>";
const DOCTORED_CAUSE = "PSR1_B13_CLIENT_MALFORMED_ENVELOPE: E05_UNKNOWN_FIELD";

// ── Small helpers ─────────────────────────────────────────────────────────────

const hex32 = (x: bigint): string => x.toString(16).padStart(64, "0");
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const keyHex = (k: PublicKey): string => hexOf(k.toBytes());
const sha256Hex = (b: Buffer | string): string =>
  crypto.createHash("sha256").update(b).digest("hex");
const be32 = (v: bigint): Buffer =>
  Buffer.from(v.toString(16).padStart(64, "0"), "hex");

/**
 * Strict hex: lowercase, even length, nothing else. `Buffer.from(h, "hex")` alone stops
 * silently at the first invalid pair and drops an odd trailing digit, so a malformed
 * value would decode to the bytes of its valid prefix; this refuses it instead.
 */
function fromHex(h: string): Uint8Array {
  if (typeof h !== "string" || !/^(?:[0-9a-f]{2})*$/.test(h))
    throw new Error("fromHex: not lowercase, even-length hex");
  return Uint8Array.from(Buffer.from(h, "hex"));
}

/** A canonical Fr derived from a label: SHA-256 with byte 0 masked below 2^253. */
function frOf(label: string): bigint {
  const d = crypto.createHash("sha256").update(label).digest();
  d[0] &= 0x1f;
  return BigInt("0x" + d.toString("hex"));
}

function bytesOf(label: string, n: number): Buffer {
  const out: Buffer[] = [];
  for (let i = 0; out.length * 32 < n; i += 1)
    out.push(crypto.createHash("sha256").update(`${label}:${i}`).digest());
  return Buffer.concat(out).subarray(0, n);
}

const actor = (label: string): PublicKey =>
  new PublicKey(bytesOf(`b13-actor:${label}`, 32));

function flipBit(k: PublicKey): PublicKey {
  const b = Uint8Array.from(k.toBytes());
  b[31] ^= 0x01;
  return new PublicKey(b);
}

/** Run `fn`, require a refusal of exactly `type`, and return it. */
function refusalOf<T extends Error>(
  fn: () => unknown,
  type: abstract new (...args: never[]) => T
): T {
  let thrown: unknown = undefined;
  let returned = false;
  try {
    fn();
    returned = true;
  } catch (e: unknown) {
    thrown = e;
  }
  expect(returned, "expected a refusal; the call returned").to.equal(false);
  expect(thrown, "the refusal type").to.be.instanceOf(type);
  return thrown as T;
}

/** The cause of a typed refusal, or a marker naming what happened instead. */
function causeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (e: unknown) {
    const cause = (e as { cause?: unknown }).cause;
    return typeof cause === "string" ? cause : `UNTYPED:${String(e)}`;
  }
  return "RETURNED";
}

/** A Groth16 proof OBJECT from the BN254 generators; it verifies nothing (B10 F-13 pattern). */
function shapeOnlyProofJson(variant: number): Record<string, unknown> {
  const y = variant === 0 ? 2n : Q - 2n;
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

// ── Durable capture evidence (only with B13_EVIDENCE_DIR) ─────────────────────

let evidenceRunDir: string | null | undefined = undefined;

/** One fresh directory per suite run; an existing one is never reused or overwritten. */
function evidenceRun(): string | null {
  if (evidenceRunDir !== undefined) return evidenceRunDir;
  const root = process.env.B13_EVIDENCE_DIR;
  if (root === undefined || root === "") return (evidenceRunDir = null);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const dir = path.join(
    path.resolve(root),
    `cc-run-${stamp}-pid${process.pid}`
  );
  if (fs.existsSync(dir))
    throw new Error(`evidence run directory already exists: ${dir}`);
  fs.mkdirSync(dir, { recursive: true });
  return (evidenceRunDir = dir);
}

function writeEvidence(name: string, data: string | Buffer): void {
  const dir = evidenceRun();
  if (dir === null) return;
  fs.writeFileSync(path.join(dir, name), data, { flag: "wx" });
}

const json = (v: unknown): string => JSON.stringify(v, null, 2) + "\n";

// ── §12.3 — carrier capture and the anchored recognizers ──────────────────────

interface Capture {
  readonly argv: readonly string[];
  readonly variable: string;
  readonly status: number | null;
  readonly signal: string | null;
  readonly spawnError: string | null;
  readonly stdout: Buffer;
  readonly stderr: Buffer;
}

/** §12.3.1 item 2: no shell, FORCE_COLOR removed, the carrier variable set to the bytes. */
function runCarrier(
  argv: readonly string[],
  variable: string,
  envelope: string
): Capture {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.FORCE_COLOR;
  env[variable] = envelope;
  const r = spawnSync("cargo", argv.slice(), {
    cwd: REPO_ROOT,
    env,
    shell: false,
    windowsHide: true,
    timeout: 30 * 60 * 1000,
    killSignal: "SIGKILL",
    maxBuffer: 256 * 1024 * 1024,
  });
  const err = r.error as NodeJS.ErrnoException | undefined;
  return {
    argv,
    variable,
    status: r.status,
    signal: r.signal,
    spawnError: err === undefined ? null : String(err.code ?? err.message),
    stdout: r.stdout ?? Buffer.alloc(0),
    stderr: r.stderr ?? Buffer.alloc(0),
  };
}

/** Raw capture first — before any recognizer or assertion can throw. */
function saveCapture(name: string, c: Capture, envelope: string): void {
  writeEvidence(`${name}.envelope`, envelope);
  writeEvidence(`${name}.stdout`, c.stdout);
  writeEvidence(`${name}.stderr`, c.stderr);
  writeEvidence(
    `${name}.capture.json`,
    json({
      capturedAt: new Date().toISOString(),
      command: ["cargo", ...c.argv],
      cwd: REPO_ROOT,
      envSet: [c.variable],
      envRemoved: ["FORCE_COLOR"],
      status: c.status,
      signal: c.signal,
      spawnError: c.spawnError,
      envelope: {
        bytes: Buffer.byteLength(envelope),
        sha256: sha256Hex(envelope),
        lines: envelope.split("\n").length,
      },
      stdout: { bytes: c.stdout.length, sha256: sha256Hex(c.stdout) },
      stderr: { bytes: c.stderr.length, sha256: sha256Hex(c.stderr) },
    })
  );
}

function saveVerdict(name: string, verdict: unknown): void {
  writeEvidence(`${name}.verdict.json`, json(verdict));
}

// Both variants carry `code` ("ACCEPTED" on success): this tsconfig is not strict, so a
// `false` discriminant does not narrow and the code must be readable on the union.
type Outer =
  | {
      readonly ok: true;
      readonly code: "ACCEPTED";
      readonly frame: string[];
      readonly filtered: string;
      readonly seconds: string;
    }
  | { readonly ok: false; readonly code: string };

const SUMMARY_OK =
  /^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; (0|[1-9][0-9]*) filtered out; finished in ([0-9]+\.[0-9]{2})s$/;
const SUMMARY_FAILED =
  /^test result: FAILED\. 0 passed; 1 failed; 0 ignored; 0 measured; (0|[1-9][0-9]*) filtered out; finished in [0-9]+\.[0-9]{2}s$/;

function printableAscii(b: Buffer): boolean {
  for (const x of b) if (x !== 0x0a && (x < 0x20 || x > 0x7e)) return false;
  return true;
}

function occurrences(hay: string, needle: string): number {
  let n = 0;
  for (
    let at = hay.indexOf(needle);
    at !== -1;
    at = hay.indexOf(needle, at + 1)
  )
    n += 1;
  return n;
}

/** §12.3.2 — the only accepted successful form, checked in order. */
function recognizeSuccess(c: Capture, testPath: string): Outer {
  const fail = (code: string): Outer => ({ ok: false, code });
  if (c.spawnError !== null || c.signal !== null) return fail("H01_CAPTURE");
  if (c.status !== 0) return fail("H01_EXIT");
  if (!printableAscii(c.stdout)) return fail("H02_BYTES");
  const out = c.stdout.toString("latin1");
  const s = out.split("\n");
  if (s.length < 3 || s[0] !== "" || s[1] !== "running 1 test")
    return fail("H03_HEAD");
  if (s[2] !== `test ${testPath} ... `) return fail("H05_IDENTITY");
  if (
    occurrences(out, HOST_BEGIN) !== 1 ||
    occurrences(out, HOST_END) !== 1 ||
    out.includes(FLOW_BEGIN) ||
    out.includes(FLOW_END)
  )
    return fail("H06_SENTINELS");
  if (s[3] !== HOST_BEGIN) return fail("H07_FRAME_START");
  const k = s.indexOf(HOST_END);
  if (k < 5) return fail("H08_FRAME");
  const frame = s.slice(4, k);
  if (frame.some((line) => line === "")) return fail("H08_FRAME");
  if (s[k + 1] !== "ok") return fail("H09_STATUS");
  if (s[k + 2] !== "") return fail("H10_SUMMARY");
  const m = SUMMARY_OK.exec(s[k + 3] ?? "");
  if (m === null) return fail("H10_SUMMARY");
  if (s[k + 4] !== "" || s[k + 5] !== "" || s.length !== k + 6)
    return fail("H11_TAIL");
  return { ok: true, code: "ACCEPTED", frame, filtered: m[1], seconds: m[2] };
}

/** §12.3.5 — the refusal form of the single doctored invocation. */
function recognizeRefusal(c: Capture, testPath: string): string {
  if (c.spawnError !== null || c.signal !== null) return "R01_CAPTURE";
  if (c.status !== 101) return "R01_EXIT";
  if (!printableAscii(c.stdout)) return "R02_BYTES";
  const s = c.stdout.toString("latin1").split("\n");
  const head = [
    "",
    "running 1 test",
    `test ${testPath} ... FAILED`,
    "",
    "failures:",
    "",
    "failures:",
    `    ${testPath}`,
    "",
  ];
  if (
    s.length !== 12 ||
    head.some((line, i) => s[i] !== line) ||
    !SUMMARY_FAILED.test(s[9]) ||
    s[10] !== "" ||
    s[11] !== ""
  )
    return "R02_STDOUT";
  const err = c.stderr.toString("latin1").split("\n");
  const panics = err
    .map((line, i) => ({ line, i }))
    .filter(
      ({ line }) =>
        line.startsWith("thread '") && line.includes("' panicked at ")
    );
  if (panics.length !== 1) return "R03_PANIC_COUNT";
  const { line, i } = panics[0];
  if (
    !line.startsWith(`thread '${testPath}' panicked at `) ||
    !line.endsWith(":")
  )
    return "R03_PANIC_IDENTITY";
  if (err[i + 1] !== DOCTORED_CAUSE) return "R03_CAUSE";
  for (const stream of [c.stdout, c.stderr]) {
    const text = stream.toString("latin1");
    for (const sentinel of [HOST_BEGIN, HOST_END, FLOW_BEGIN, FLOW_END])
      if (text.includes(sentinel)) return "R04_SENTINEL";
  }
  return "ACCEPTED";
}

// ── The host envelope (INPUTS only) — the closed input table of §10.9 ────────

/** The closed INPUT field set per kind, in order; PROV_ENCODE / METAS by their `ix`. */
const HOST_INPUT_FIELDS: ReadonlyMap<string, readonly string[]> = new Map([
  ["DEPLOY", []],
  ["TID", ["b03", "e"]],
  ["PDA_RECORD", ["program", "tid"]],
  ["PDA_MARKER", ["program", "nf"]],
  ["PDA_FRONTIER", ["program", "shard"]],
  ["PDA_REGISTRATION", ["program"]],
  ["FRONTIER_MATCH", ["program", "address", "frontier"]],
  ["B16", []],
  ["B18", ["reserve", "depositor", "recipient"]],
  ["B17", ["b16", "b18", "a", "s"]],
  [
    "ASSEMBLE",
    [
      "chain_id",
      "e",
      "w_lo",
      "w_hi",
      "dest",
      "src1",
      "src2",
      "inputs",
      "outputs",
      "effect",
    ],
  ],
  ["ADMIT", ["a", "b", "c"]],
  ["VERIFY", ["a", "b", "c", "bind"]],
  ["IX_DECODE", ["data"]],
  [
    "IX_ENCODE",
    [
      "proof_a",
      "proof_b",
      "proof_c",
      "e",
      "w_lo",
      "w_hi",
      "admit",
      "settle",
      "inputs",
      "outputs",
    ],
  ],
  ["PROV_ENCODE:init_shard", ["ix", "shard"]],
  ["PROV_ENCODE:init_domain", ["ix"]],
  ["PROV_ENCODE:set_domain_active", ["ix", "active"]],
  [
    "METAS:transition",
    [
      "ix",
      "payer",
      "config",
      "dest",
      "src1",
      "src2",
      "nf1",
      "nf2",
      "record",
      "registration",
      "depositor",
      "recipient",
      "system",
    ],
  ],
  ["METAS:init_shard", ["ix", "admin", "config", "frontier", "system"]],
  ["METAS:init_domain", ["ix", "admin", "config", "registration", "system"]],
  ["METAS:set_domain_active", ["ix", "admin", "config", "registration"]],
  ["SER_RECORD", ["e", "payloads"]],
  ["SER_FRONTIER", ["program", "shard", "batches"]],
  ["SER_REGISTRATION", ["bump", "active", "liability"]],
  ["SER_MARKER", []],
  ["SER_EVENT", ["dest", "first", "count", "post_root", "admit", "settle"]],
]);

/**
 * Judge one envelope line against the closed input table: the kind is declared and the
 * field NAMES, in order, are exactly that kind's declared inputs. Anything else — an
 * undeclared field such as `expect=`, a missing or duplicated field — is not an input line.
 */
function inputLineVerdict(line: string): string {
  const parts = line.split("|");
  if (parts.length < 2 || parts[1] === "") return "NO_ID";
  const keys: string[] = [];
  const values = new Map<string, string>();
  for (const p of parts.slice(2)) {
    const at = p.indexOf("=");
    if (at < 1) return "BARE_FIELD";
    const k = p.slice(0, at);
    if (values.has(k)) return "DUPLICATE_FIELD";
    values.set(k, p.slice(at + 1));
    keys.push(k);
  }
  const kind = parts[0];
  const declared = HOST_INPUT_FIELDS.get(
    kind === "PROV_ENCODE" || kind === "METAS"
      ? `${kind}:${values.get("ix") ?? ""}`
      : kind
  );
  if (declared === undefined) return "UNDECLARED_KIND";
  if (keys.join(",") !== declared.join(",")) return "UNDECLARED_FIELD_SET";
  return "OK";
}

class HostEnvelope {
  readonly lines: string[] = [];
  /** id → kind, in envelope order. */
  readonly kinds = new Map<string, string>();

  add(
    kind: string,
    id: string,
    fields: readonly [string, string][] = []
  ): void {
    if (this.kinds.has(id)) throw new Error(`duplicate host case id ${id}`);
    const line = [kind, id, ...fields.map(([k, v]) => `${k}=${v}`)].join("|");
    const verdict = inputLineVerdict(line);
    if (verdict !== "OK")
      throw new Error(`host case ${id} is not an input line: ${verdict}`);
    this.kinds.set(id, kind);
    this.lines.push(line);
  }

  text(): string {
    return this.lines.join("\n");
  }
}

// ── The closed OUTPUT grammar (field names AND value representations) ─────────

type Check = (v: string) => boolean;

const isHex =
  (bytes: number): Check =>
  (v) =>
    new RegExp(`^[0-9a-f]{${2 * bytes}}$`).test(v);
const isBytes: Check = (v) => /^(?:[0-9a-f]{2})+$/.test(v);
const isDec =
  (max: bigint): Check =>
  (v) =>
    /^(0|[1-9][0-9]*)$/.test(v) && BigInt(v) <= max;
const isBit: Check = (v) => v === "0" || v === "1";
const listOf = (
  v: string,
  sep: string,
  item: Check,
  count?: number
): boolean => {
  const parts = v.split(sep);
  return (count === undefined || parts.length === count) && parts.every(item);
};
const H32 = isHex(32);
const U8 = isDec(255n);
const U32 = isDec(4294967295n);
const U64 = isDec(U64_MAX);
const pair = (v: string, left: Check, right: Check): boolean => {
  const at = v.indexOf(":");
  return at >= 0 && left(v.slice(0, at)) && right(v.slice(at + 1));
};
/** IX_DECODE carries any Borsh-valid count: no bound here, only representation. */
const isInputs: Check = (v) =>
  v === "-" || listOf(v, ";", (i) => pair(i, U8, H32));
const isOutputs: Check = (v) =>
  v === "-" ||
  listOf(v, ";", (o) => pair(o, H32, (p) => listOf(p, ",", H32, 6)));
const isLeaves: Check = (v) => listOf(v, ",", H32, 27);
const isMetas: Check = (v) =>
  listOf(v, ",", (m) => /^[0-9a-f]{64}\/[01][01]$/.test(m));
const ERR_CAUSE = /^[A-Za-z][A-Za-z0-9_]*(\([A-Za-z0-9_]*\))?$/;

const ADDRESS: [string, Check][] = [
  ["address", H32],
  ["bump", U8],
];
const HOST_OUTPUT_GRAMMAR: ReadonlyMap<string, readonly [string, Check][]> =
  new Map([
    [
      "DEPLOY",
      [
        ["program", H32],
        ["config", H32],
        ["b03", H32],
      ],
    ],
    ["TID", [["tid", H32]]],
    ["PDA_RECORD", ADDRESS],
    ["PDA_MARKER", ADDRESS],
    ["PDA_FRONTIER", ADDRESS],
    ["PDA_REGISTRATION", ADDRESS],
    ["FRONTIER_MATCH", [["matches", isBit]]],
    ["B16", [["b16", H32]]],
    ["B18", [["b18", H32]]],
    ["B17", [["b17", H32]]],
    [
      "ASSEMBLE",
      [
        ["bind", H32],
        ["b17", H32],
        ["b18", H32],
        ["leaves", isLeaves],
      ],
    ],
    [
      "ADMIT",
      [
        ["a_dec", isHex(64)],
        ["b_dec", isHex(128)],
        ["c_dec", isHex(64)],
      ],
    ],
    [
      "VERIFY",
      [
        ["admitted", (v) => v === "1"],
        ["verified", isBit],
      ],
    ],
    ["VERIFY:not-admitted", [["admitted", (v) => v === "0"]]],
    [
      "IX_DECODE",
      [
        ["proof_a", isHex(32)],
        ["proof_b", isHex(64)],
        ["proof_c", isHex(32)],
        ["e", H32],
        ["w_lo", U64],
        ["w_hi", U64],
        ["admit", U64],
        ["settle", U64],
        ["inputs", isInputs],
        ["outputs", isOutputs],
        ["consumed", U64],
      ],
    ],
    ["IX_ENCODE", [["data", isBytes]]],
    ["PROV_ENCODE", [["data", isBytes]]],
    ["METAS", [["metas", isMetas]]],
    ["SER_RECORD", [["bytes", isBytes]]],
    [
      "SER_FRONTIER",
      [
        ["bytes", isBytes],
        ["pushes", U32],
      ],
    ],
    ["SER_REGISTRATION", [["bytes", isBytes]]],
    ["SER_MARKER", [["bytes", isBytes]]],
    ["SER_EVENT", [["bytes", isBytes]]],
  ]);

interface Outcome {
  readonly ok: boolean;
  readonly kv: ReadonlyMap<string, string>;
  readonly cause: string;
}

type Content =
  | {
      readonly ok: true;
      readonly code: "ACCEPTED";
      readonly outcomes: Map<string, Outcome>;
    }
  | { readonly ok: false; readonly code: string };

/**
 * §12.3.4 on the frame lines only: the envelope digest, exactly one outcome per case in
 * envelope order, and every line under the closed grammar — field names AND the complete
 * textual value. Representation only: a value at or above r stays admissible here
 * (IX_DECODE carries what Anchor deserialization carries); semantics are the cases'.
 */
function hostContent(
  frame: readonly string[],
  envelope: string,
  kinds: ReadonlyMap<string, string>
): Content {
  const fail = (code: string): Content => ({ ok: false, code });
  const order = [...kinds.keys()];
  if (
    frame[0] !== `ENVELOPE|sha256=${sha256Hex(envelope)}|cases=${order.length}`
  )
    return fail("C1_ENVELOPE");
  if (frame.length !== order.length + 1) return fail("C2_OUTCOME_COUNT");
  const outcomes = new Map<string, Outcome>();
  for (let n = 1; n < frame.length; n += 1) {
    const parts = frame[n].split("|");
    const id = parts[0];
    const kind = kinds.get(id);
    if (kind === undefined) return fail("C2_UNKNOWN_ID");
    if (outcomes.has(id)) return fail("C2_DUPLICATE_ID");
    if (id !== order[n - 1]) return fail("C2_ORDER");
    if (parts[1] === "ERR") {
      if (parts.length !== 3 || !ERR_CAUSE.test(parts[2]))
        return fail("C3_CASE_LINE");
      outcomes.set(id, { ok: false, kv: new Map(), cause: parts[2] });
      continue;
    }
    if (parts[1] !== "OK" || parts.length < 3) return fail("C3_CASE_LINE");
    const kv = new Map<string, string>();
    for (const p of parts.slice(2)) {
      const at = p.indexOf("=");
      if (at < 1 || kv.has(p.slice(0, at))) return fail("C3_CASE_LINE");
      kv.set(p.slice(0, at), p.slice(at + 1));
    }
    const grammar = HOST_OUTPUT_GRAMMAR.get(
      kind === "VERIFY" && kv.get("admitted") === "0"
        ? "VERIFY:not-admitted"
        : kind
    );
    if (
      grammar === undefined ||
      [...kv.keys()].join(",") !== grammar.map(([k]) => k).join(",")
    )
      return fail("C3_CASE_LINE");
    for (const [k, check] of grammar)
      if (!check(kv.get(k) as string)) return fail("C4_VALUE");
    outcomes.set(id, { ok: true, kv, cause: "" });
  }
  return { ok: true, code: "ACCEPTED", outcomes };
}

// ── Inputs parsed from committed Rust sources (validated before any use) ──────

/** One `const NAME: &str = "<hex>";` declaration, exactly once, of exactly `bytes` bytes. */
function rustHexConst(src: string, name: string, bytes: number): Uint8Array {
  const found = [
    ...src.matchAll(new RegExp(`\\bconst ${name}: &str = "([^"]*)";`, "g")),
  ];
  if (found.length !== 1)
    throw new Error(`${name}: expected exactly one declaration`);
  if (!isHex(bytes)(found[0][1]))
    throw new Error(`${name}: not exactly ${bytes} bytes of lowercase hex`);
  return fromHex(found[0][1]);
}

type Nested = number | Nested[];

const vkError = (why: string): Error => new Error(`VK parse: ${why}`);

/**
 * Parse one Rust array literal of decimal byte literals starting at `at`: `[`, elements
 * (a byte literal 0..255 without suffix, or a nested array) separated by commas, an
 * optional trailing comma, `]`. Anything else — a type annotation, a hex or suffixed
 * literal, a value above 255, a missing bracket — is refused; nothing is coerced.
 */
function parseRustByteArray(
  text: string,
  at: number
): { readonly value: Nested[]; readonly end: number } {
  let i = at;
  const skip = (): void => {
    while (i < text.length && /\s/.test(text[i])) i += 1;
  };
  const array = (): Nested[] => {
    skip();
    if (text[i] !== "[") throw vkError(`expected '[' at offset ${i}`);
    i += 1;
    const out: Nested[] = [];
    for (;;) {
      skip();
      if (text[i] === "]") {
        i += 1;
        return out;
      }
      if (text[i] === "[") out.push(array());
      else {
        const m = /^(0|[1-9][0-9]{0,2})(?![0-9A-Za-z_.])/.exec(
          text.slice(i, i + 5)
        );
        if (m === null)
          throw vkError(`expected a decimal byte literal at offset ${i}`);
        if (Number(m[1]) > 255)
          throw vkError(`a byte literal above 255 at offset ${i}`);
        out.push(Number(m[1]));
        i += m[1].length;
      }
      skip();
      if (text[i] === ",") i += 1;
      else if (text[i] !== "]")
        throw vkError(`expected ',' or ']' at offset ${i}`);
    }
  };
  const value = array();
  return { value, end: i };
}

/** The initializer after `declaration` (exactly once in the code), ended by `terminator`. */
function vkInitializer(
  code: string,
  declaration: string,
  terminator: string
): Nested[] {
  const first = code.indexOf(declaration);
  if (first < 0) throw vkError(`${declaration} is absent`);
  if (code.indexOf(declaration, first + 1) >= 0)
    throw vkError(`${declaration} occurs more than once`);
  const { value, end } = parseRustByteArray(code, first + declaration.length);
  if (!code.slice(end).trimStart().startsWith(terminator))
    throw vkError(`${declaration} is not followed by '${terminator}'`);
  return value;
}

function flatBytes(v: Nested, width: number, what: string): Uint8Array {
  if (
    !Array.isArray(v) ||
    v.length !== width ||
    v.some((x) => typeof x !== "number")
  )
    throw vkError(`${what} is not exactly ${width} byte literals`);
  return Uint8Array.from(v as number[]);
}

interface Vk {
  readonly alpha: Uint8Array;
  readonly beta: Uint8Array;
  readonly gamma: Uint8Array;
  readonly delta: Uint8Array;
  readonly ic0: Uint8Array;
  readonly ic1: Uint8Array;
}

/** The committed F-07 VK points, each validated for count and width before any use. */
function parseVk(src: string): Vk {
  const code = src.replace(/\/\/[^\n]*/g, "");
  const ic = vkInitializer(
    code,
    "static PSR1_LITE_V1_VK_IC: [[u8; 64]; 2] =",
    ";"
  );
  if (ic.length !== 2) throw vkError("IC is not exactly two points");
  return {
    alpha: flatBytes(vkInitializer(code, "vk_alpha_g1:", ","), 64, "alpha"),
    beta: flatBytes(vkInitializer(code, "vk_beta_g2:", ","), 128, "beta"),
    gamma: flatBytes(vkInitializer(code, "vk_gamme_g2:", ","), 128, "gamma"),
    delta: flatBytes(vkInitializer(code, "vk_delta_g2:", ","), 128, "delta"),
    ic0: flatBytes(ic[0], 64, "IC[0]"),
    ic1: flatBytes(ic[1], 64, "IC[1]"),
  };
}

// ── Test-side curve helpers (INPUT construction only, §8.3) ───────────────────

const qNeg = (v: bigint): bigint => (v === 0n ? 0n : Q - v);
const be = (b: Uint8Array, at: number): bigint =>
  BigInt("0x" + hexOf(b.subarray(at, at + 32)));

function negG1(p: Uint8Array): Uint8Array {
  if (p.every((x) => x === 0)) return Uint8Array.from(p);
  return Uint8Array.from(
    Buffer.concat([Buffer.from(p.subarray(0, 32)), be32(qNeg(be(p, 32)))])
  );
}

function negG2(p: Uint8Array): Uint8Array {
  if (p.every((x) => x === 0)) return Uint8Array.from(p);
  return Uint8Array.from(
    Buffer.concat([
      Buffer.from(p.subarray(0, 64)),
      be32(qNeg(be(p, 64))),
      be32(qNeg(be(p, 96))),
    ])
  );
}

/** `y^2 = x^3 + 3 (mod q)` with both coordinates below q. */
function onCurveG1(p: Uint8Array): boolean {
  const x = be(p, 0);
  const y = be(p, 32);
  return x < Q && y < Q && (y * y) % Q === (((x * x) % Q) * x + 3n) % Q;
}

function modPow(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n;
  let x = b % m;
  for (let k = e; k > 0n; k >>= 1n) {
    if (k & 1n) r = (r * x) % m;
    x = (x * x) % m;
  }
  return r;
}

/** The smallest x >= 1 with x^3 + 3 a non-residue mod q: no G1 point has it. */
function offCurveX(): bigint {
  for (let x = 1n; ; x += 1n)
    if (modPow((x * x * x + 3n) % Q, (Q - 1n) / 2n, Q) === Q - 1n) return x;
}

const withFlag = (b: Uint8Array, flag: number): string => {
  const c = Buffer.from(b);
  c[0] |= flag;
  return c.toString("hex");
};

/** AC15-a (ii): K with the sign flag dropped — a wrapper, no file edited. */
const kWithoutSignFlag = (compressed: Uint8Array): string => {
  const c = Buffer.from(compressed);
  c[0] &= 0x7f;
  return c.toString("hex");
};

// ── Observation builders ──────────────────────────────────────────────────────

interface TopIx {
  readonly program: PublicKey;
  readonly keys: readonly PublicKey[];
  readonly data: Uint8Array;
  readonly inner?: readonly TopIx[];
}

/** A ledger observation whose key list is the ordered union of the instructions' keys. */
function observed(
  slot: bigint,
  blockIndex: number,
  succeeded: boolean,
  label: string,
  ixs: readonly TopIx[]
): Psr1ObservedTransaction {
  const keys: string[] = [];
  const indexOf = (k: PublicKey): number => {
    const h = keyHex(k);
    if (!keys.includes(h)) keys.push(h);
    return keys.indexOf(h);
  };
  const compile = (ix: TopIx): Psr1ObservedInstruction => ({
    programIdIndex: indexOf(ix.program),
    accounts: ix.keys.map(indexOf),
    data: Uint8Array.from(ix.data),
  });
  const instructions = ixs.map(compile);
  const innerInstructions = ixs
    .map((ix, top) => ({
      topLevelIndex: top,
      instructions: (ix.inner ?? []).map(compile),
    }))
    .filter((e) => e.instructions.length > 0);
  return {
    signature: Uint8Array.from(bytesOf(`sig:${label}`, 64)),
    slot,
    blockIndex,
    succeeded,
    accountKeys: keys.map(fromHex),
    instructions,
    innerInstructions,
  };
}

/** A synthetic, canonical transition's args (placeholder proof bytes). */
function synthArgs(
  label: string,
  nIn: number,
  nOut: number,
  admit: bigint,
  settle: bigint,
  commitments?: readonly bigint[]
): Psr1V1TransitionArgs {
  return {
    proofA: bytesOf(`${label}:a`, 32),
    proofB: bytesOf(`${label}:b`, 64),
    proofC: bytesOf(`${label}:c`, 32),
    ephemeralPublic: frOf(`${label}:E`),
    wLo: 100n,
    wHi: 200n,
    admitLamports: admit,
    settleLamports: settle,
    inputs: Array.from({ length: nIn }, (_, i) => ({
      rootIndex: i + 1,
      nullifier: frOf(`${label}:nf:${i}`),
    })),
    outputs: Array.from({ length: nOut }, (_, o) => ({
      commitment: commitments?.[o] ?? frOf(`${label}:c:${o}`),
      payload: Array.from({ length: 6 }, (_, k) =>
        frOf(`${label}:p:${o}:${k}`)
      ),
    })),
  };
}

const inputsText = (a: Psr1V1TransitionArgs): string =>
  a.inputs.length === 0
    ? "-"
    : a.inputs.map((i) => `${i.rootIndex}:${hex32(i.nullifier)}`).join(";");
const outputsText = (a: Psr1V1TransitionArgs): string =>
  a.outputs.length === 0
    ? "-"
    : a.outputs
        .map((o) => `${hex32(o.commitment)}:${o.payload.map(hex32).join(",")}`)
        .join(";");

/** Every transported field of `a`, as the host carrier writes it. */
function ixFields(a: Psr1V1TransitionArgs): [string, string][] {
  return [
    ["proof_a", hexOf(a.proofA)],
    ["proof_b", hexOf(a.proofB)],
    ["proof_c", hexOf(a.proofC)],
    ["e", hex32(a.ephemeralPublic)],
    ["w_lo", a.wLo.toString()],
    ["w_hi", a.wHi.toString()],
    ["admit", a.admitLamports.toString()],
    ["settle", a.settleLamports.toString()],
    ["inputs", inputsText(a)],
    ["outputs", outputsText(a)],
  ];
}
const decodedFields = (a: Psr1V1TransitionArgs): Record<string, string> =>
  Object.fromEntries(ixFields(a));

/** AC05-e mutant: an encoder writing `w_lo` and `w_hi` swapped (a wrapper). */
const encodeWithWindowSwapped = (a: Psr1V1TransitionArgs): Buffer =>
  encodePsr1V1TransitionData({ ...a, wLo: a.wHi, wHi: a.wLo });
/** AC15-a (i) mutant: an encoder writing `admit` and `settle` swapped (a wrapper). */
const encodeWithAmountsSwapped = (a: Psr1V1TransitionArgs): Buffer =>
  encodePsr1V1TransitionData({
    ...a,
    admitLamports: a.settleLamports,
    settleLamports: a.admitLamports,
  });

/** B18's frozen chain over account half-pairs, seeded with `seed` (the mutant knob). */
function b18Chain(
  halves: readonly (readonly [bigint, bigint])[],
  seed: bigint
) {
  let acc = hFold(TAG_PSR1_RELATION_EFFECT_COMMIT, [
    PSR1_V1_SEL_ACCOUNT_SET,
    seed,
    0n,
  ]);
  for (const [hi, lo] of halves) {
    acc = hFold(TAG_PSR1_RELATION_EFFECT_COMMIT, [
      PSR1_V1_SEL_ACCOUNT_SET,
      acc,
      hi,
    ]);
    acc = hFold(TAG_PSR1_RELATION_EFFECT_COMMIT, [
      PSR1_V1_SEL_ACCOUNT_SET,
      acc,
      lo,
    ]);
  }
  return acc;
}

/** The METAS fields for a transition's TS-derived accounts. */
function metasFields(
  dep: Psr1V1Deployment,
  a: Psr1V1TransitionArgs,
  acc: Psr1V1TransitionAccounts
): [string, string][] {
  const opt = (k: PublicKey | null): string => (k === null ? "-" : keyHex(k));
  const src = (i: number): PublicKey | null =>
    i < acc.sourceShardIds.length
      ? psr1V1ShardFrontierAddress(dep.programId, acc.sourceShardIds[i]).address
      : null;
  const nf = (i: number): PublicKey | null =>
    i < a.inputs.length
      ? psr1V1NullifierMarkerAddress(dep.programId, a.inputs[i].nullifier)
          .address
      : null;
  const act = a.admitLamports > 0n || a.settleLamports > 0n;
  return [
    ["ix", "transition"],
    ["payer", keyHex(acc.payer)],
    ["config", keyHex(dep.configAddress)],
    [
      "dest",
      keyHex(
        psr1V1ShardFrontierAddress(dep.programId, acc.destinationShardId)
          .address
      ),
    ],
    ["src1", opt(src(0))],
    ["src2", opt(src(1))],
    ["nf1", opt(nf(0))],
    ["nf2", opt(nf(1))],
    [
      "record",
      keyHex(
        psr1V1PublicationRecordAddress(
          dep.programId,
          psr1V1TransitionId(dep.b03, a.ephemeralPublic)
        ).address
      ),
    ],
    ["registration", act ? keyHex(dep.registrationAddress) : "-"],
    ["depositor", opt(acc.depositor)],
    ["recipient", opt(acc.recipient)],
    ["system", "00".repeat(32)],
  ];
}

const metasText = (
  metas: readonly {
    pubkey: PublicKey;
    isWritable: boolean;
    isSigner: boolean;
  }[]
): string =>
  metas
    .map(
      (m) => `${keyHex(m.pubkey)}/${m.isWritable ? 1 : 0}${m.isSigner ? 1 : 0}`
    )
    .join(",");

function snapshot(
  address: PublicKey | Uint8Array,
  data: Uint8Array,
  owner: PublicKey | Uint8Array = PROGRAM_ID,
  lamports = 1_000_000n
): Psr1AccountSnapshot {
  const bytes = (k: PublicKey | Uint8Array): Uint8Array =>
    k instanceof PublicKey ? k.toBytes() : Uint8Array.from(k);
  return {
    address: bytes(address),
    owner: bytes(owner),
    lamports,
    executable: false,
    data: Uint8Array.from(data),
  };
}

/** A VerifierConfig image per the IDL layout: chain_id @104, paused @112. */
function configImage(chainId: bigint, paused: number): Uint8Array {
  const d = Buffer.alloc(160);
  Buffer.from("b067f8248aa7b0dc", "hex").copy(d, 0);
  d.writeBigUInt64LE(chainId, 104);
  d[112] = paused;
  return Uint8Array.from(d);
}

// ── AC-16 / AC-18 static helpers ──────────────────────────────────────────────

/** Rust source with comments, string and char literals blanked (offsets preserved). */
function stripRust(src: string): string {
  let out = "";
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const d = src[i + 1];
    if (c === "/" && d === "/") {
      while (i < src.length && src[i] !== "\n") {
        out += " ";
        i += 1;
      }
      continue;
    }
    if (c === "/" && d === "*") {
      let depth = 0;
      do {
        if (src[i] === "/" && src[i + 1] === "*") {
          depth += 1;
          out += "  ";
          i += 2;
        } else if (src[i] === "*" && src[i + 1] === "/") {
          depth -= 1;
          out += "  ";
          i += 2;
        } else {
          out += src[i] === "\n" ? "\n" : " ";
          i += 1;
        }
      } while (depth > 0 && i < src.length);
      continue;
    }
    if (c === '"') {
      out += '"';
      i += 1;
      while (i < src.length && src[i] !== '"') {
        if (src[i] === "\\") {
          out += "  ";
          i += 2;
        } else {
          out += src[i] === "\n" ? "\n" : " ";
          i += 1;
        }
      }
      out += '"';
      i += 1;
      continue;
    }
    if (c === "'") {
      const m =
        /^'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.))'/.exec(
          src.slice(i, i + 12)
        );
      if (m !== null) {
        out += "'" + " ".repeat(m[0].length - 2) + "'";
        i += m[0].length;
        continue;
      }
    }
    out += c;
    i += 1;
  }
  return out;
}

function braceDepth(code: string, from: number, to: number): number {
  let d = 0;
  for (let i = from; i < to; i += 1)
    if (code[i] === "{") d += 1;
    else if (code[i] === "}") d -= 1;
  return d;
}

function blockClose(code: string, open: number): number {
  let d = 0;
  for (let i = open; i < code.length; i += 1)
    if (code[i] === "{") d += 1;
    else if (code[i] === "}") {
      d -= 1;
      if (d === 0) return i;
    }
  return -1;
}

/**
 * STATIC: the named Rust test exists at its full path — a lib path resolves through the
 * module file and its nested `mod` blocks to exactly one `#[test] fn`; a flow path is
 * exactly one crate-root `#[test] #[ignore] fn` of the integration target.
 */
function rustTestDeclared(kind: "lib" | "flow", testPath: string): boolean {
  if (kind === "flow") {
    if (!fs.existsSync(FLOW_RS)) return false;
    const code = stripRust(fs.readFileSync(FLOW_RS, "utf8"));
    const re = new RegExp(
      `#\\[test\\]\\s*#\\[ignore\\]\\s*fn\\s+${testPath}\\s*\\(\\s*\\)`,
      "g"
    );
    return (
      [...code.matchAll(re)].filter(
        (m) => braceDepth(code, 0, m.index as number) === 0
      ).length === 1
    );
  }
  const segs = testPath.split("::");
  const fn = segs.pop() as string;
  let file: string | null = null;
  let k = segs.length;
  for (; k >= 1; k -= 1) {
    const candidate =
      path.join(
        rel("programs", "shielded_pool_anchor", "src"),
        ...segs.slice(0, k)
      ) + ".rs";
    if (fs.existsSync(candidate)) {
      file = candidate;
      break;
    }
  }
  if (file === null) return false;
  const code = stripRust(fs.readFileSync(file, "utf8"));
  let lo = 0;
  let hi = code.length;
  for (const m of segs.slice(k)) {
    const hits = [
      ...code.slice(lo, hi).matchAll(new RegExp(`\\bmod\\s+${m}\\s*\\{`, "g")),
    ]
      .map((x) => lo + (x.index as number))
      .filter((at) => braceDepth(code, lo, at) === 0);
    if (hits.length !== 1) return false;
    const open = code.indexOf("{", hits[0]);
    lo = open + 1;
    hi = blockClose(code, open);
  }
  const re = new RegExp(
    `#\\[test\\]\\s*(?:#\\[[^\\]]*\\]\\s*)*fn\\s+${fn}\\s*\\(\\s*\\)`,
    "g"
  );
  return (
    [...code.slice(lo, hi).matchAll(re)]
      .map((x) => lo + (x.index as number))
      .filter((at) => braceDepth(code, lo, at) === 0).length === 1
  );
}

/** STATIC: every array literal of string literals (or top-level string consts) in a suite. */
function suiteArgvs(file: string): string[][] {
  const sf = ts.createSourceFile(
    file,
    fs.readFileSync(rel(file), "utf8"),
    ts.ScriptTarget.Latest,
    true
  );
  const consts = new Map<string, string>();
  for (const st of sf.statements)
    if (ts.isVariableStatement(st))
      for (const d of st.declarationList.declarations)
        if (
          ts.isIdentifier(d.name) &&
          d.initializer !== undefined &&
          ts.isStringLiteral(d.initializer)
        )
          consts.set(d.name.text, d.initializer.text);
  const out: string[][] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isArrayLiteralExpression(n) && n.elements.length > 0) {
      const items = n.elements.map((e) =>
        ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)
          ? e.text
          : ts.isIdentifier(e) && consts.has(e.text)
          ? (consts.get(e.text) as string)
          : null
      );
      if (items.every((x) => x !== null)) out.push(items as string[]);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

function itTitles(file: string): string[] {
  const sf = ts.createSourceFile(
    file,
    fs.readFileSync(rel(file), "utf8"),
    ts.ScriptTarget.Latest,
    true
  );
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (
      ts.isCallExpression(n) &&
      ts.isIdentifier(n.expression) &&
      n.expression.text === "it" &&
      n.arguments.length > 0 &&
      (ts.isStringLiteral(n.arguments[0]) ||
        ts.isNoSubstitutionTemplateLiteral(n.arguments[0]))
    )
      out.push((n.arguments[0] as ts.StringLiteral).text);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** Code with block and line comments removed (for the "outside comments" guards). */
const withoutComments = (src: string): string =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

// ── The suite ─────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B13 client-protocol conformance (CI tier)", function () {
  this.timeout(3600000);

  // §10.1 actors: public keys only (nothing is signed in the CI tier).
  const ADMIN = actor("admin");
  const C_KEY = actor("C");
  const P_C = actor("P_C");
  const P_R = actor("P_R");
  const R_SOL = actor("R_SOL");
  const SK_R = 1302000001n;
  const SK_C = 1302000002n;

  const env = new HostEnvelope();
  let VALID_ENVELOPE = "";
  let VALID: Capture;
  let VALID_OUTER: Outer = { ok: false, code: "NOT_RUN" };
  let VALID_CONTENT: Content = { ok: false, code: "NOT_RUN" };
  let OUT = new Map<string, Outcome>();

  let LIVE: Psr1ArtifactIdentity;
  let DEP_A: Psr1V1Deployment;
  let DEP_B: Psr1V1Deployment;
  let B16 = 0n;
  let OWN_R = 0n;
  let VK: Vk;
  let FX: Record<"A" | "B" | "C" | "CA" | "CB" | "CC" | "BIND", Uint8Array>;
  let ADMIT_ROWS: [string, Uint8Array, Uint8Array, Uint8Array][] = [];

  let depositIntent: Psr1V1AssembledIntent;
  let depositCore: Psr1SubmissionCore;
  let settleCore: Psr1SubmissionCore;
  let reshapeCore: Psr1SubmissionCore;
  let replacementCore: Psr1SubmissionCore;
  let rOpening: Psr1V1RecoveredOpening;
  let noteRoot = 0n;
  let noteRoot2 = 0n;
  let depositArgs: Psr1V1TransitionArgs;
  let settleArgs: Psr1V1TransitionArgs;
  let reshapeArgs: Psr1V1TransitionArgs;
  let argsM3: Psr1V1TransitionArgs;
  let depositCtx: Psr1V1ProgramSideContext;
  let settleCtx: Psr1V1ProgramSideContext;
  let reshapeCtx: Psr1V1ProgramSideContext;
  let ctxM1: Psr1V1ProgramSideContext;
  let ctxM2: Psr1V1ProgramSideContext;
  let ctxM4: Psr1V1ProgramSideContext;
  let SHAPES: [string, Psr1V1TransitionArgs][] = [];
  let SEMANTIC_DATA: Buffer = Buffer.alloc(0);
  let otherE = 0n;

  const seal = (a: Psr1ConstructedAttempt, variant = 0): Psr1SubmissionCore =>
    sealPsr1SubmissionCore({
      leaves: a.leaves,
      ciphertexts: a.ciphertexts,
      circuitSourceHashSha256: a.circuitSourceHashSha256,
      artifact: LIVE,
      proofJson: shapeOnlyProofJson(variant),
      expectedBind: a.bind,
    });

  const outcome = (id: string): Outcome => {
    const o = OUT.get(id);
    expect(
      o,
      `no host outcome for ${id} (valid run: ${
        VALID_OUTER.ok ? "outer ok" : VALID_OUTER.code
      }, content: ${VALID_CONTENT.ok ? "ok" : VALID_CONTENT.code})`
    ).to.not.equal(undefined);
    return o as Outcome;
  };
  const field = (id: string, key: string): string => {
    const o = outcome(id);
    expect(o.ok, `${id}: expected OK, got ERR|${o.cause}`).to.equal(true);
    const v = o.kv.get(key);
    expect(v, `${id}: no ${key}`).to.not.equal(undefined);
    return v as string;
  };
  const refusedBy = (id: string): string => {
    const o = outcome(id);
    expect(o.ok, `${id}: expected a Rust refusal`).to.equal(false);
    return o.cause;
  };
  const leavesOf = (id: string): string[] => field(id, "leaves").split(",");

  const ring = (entries: Record<number, bigint>): bigint[] =>
    Array.from({ length: 32 }, (_, k) => entries[k] ?? 0n);

  const assembleCase = (
    id: string,
    args: Psr1V1TransitionArgs,
    ctx: Psr1V1ProgramSideContext
  ): void => {
    const src = (i: number): string =>
      i < ctx.sources.length
        ? `${ctx.sources[i].shardId}:${hex32(
            ctx.sources[i].ringEntries[args.inputs[i].rootIndex]
          )}`
        : "-";
    const d = ctx.domain;
    env.add("ASSEMBLE", id, [
      ["chain_id", ctx.chainId.toString()],
      ["e", hex32(args.ephemeralPublic)],
      ["w_lo", args.wLo.toString()],
      ["w_hi", args.wHi.toString()],
      ["dest", ctx.destinationShardId.toString()],
      ["src1", src(0)],
      ["src2", src(1)],
      ["inputs", inputsText(args)],
      ["outputs", outputsText(args)],
      [
        "effect",
        d === null
          ? "-"
          : [
              keyHex(ctx.deployment.registrationAddress),
              d.depositor === null ? "-" : hexOf(d.depositor),
              d.recipient === null ? "-" : hexOf(d.recipient),
              args.admitLamports.toString(),
              args.settleLamports.toString(),
            ].join(":"),
      ],
    ]);
  };

  // AC-05c: n_in ∈ {0, 1, 2} × {inactive, admit-only, settle-only, both} = 12 patterns.
  type Effect = "none" | "admit" | "settle" | "both";
  const EFFECTS: readonly Effect[] = ["none", "admit", "settle", "both"];
  const matrixCase = (
    nIn: number,
    eff: Effect
  ): [string, Psr1V1TransitionArgs, Psr1V1TransitionAccounts] => {
    const admit = eff === "admit" || eff === "both" ? 7n + BigInt(nIn) : 0n;
    const settle = eff === "settle" || eff === "both" ? 11n + BigInt(nIn) : 0n;
    return [
      `n${nIn}-${eff}`,
      synthArgs(`ac05c:n${nIn}:${eff}`, nIn, 1, admit, settle),
      {
        payer: P_C,
        destinationShardId: 1n,
        sourceShardIds: [2n, 3n].slice(0, nIn),
        depositor: admit > 0n ? C_KEY : null,
        recipient: settle > 0n ? R_SOL : null,
      },
    ];
  };
  const metaCases = (): [
    string,
    Psr1V1TransitionArgs,
    Psr1V1TransitionAccounts
  ][] => [
    ...[0, 1, 2].flatMap((n) => EFFECTS.map((e) => matrixCase(n, e))),
    [
      "core-deposit",
      depositArgs,
      {
        payer: P_C,
        destinationShardId: 1n,
        sourceShardIds: [],
        depositor: C_KEY,
        recipient: null,
      },
    ],
    [
      "core-settle",
      settleArgs,
      {
        payer: P_R,
        destinationShardId: 1n,
        sourceShardIds: [1n],
        depositor: null,
        recipient: R_SOL,
      },
    ],
    [
      "core-reshape",
      reshapeArgs,
      {
        payer: P_R,
        destinationShardId: 1n,
        sourceShardIds: [1n],
        depositor: null,
        recipient: null,
      },
    ],
  ];

  // AC-11 / AC-12 synthetic histories.
  const commit = (label: string): bigint => frOf(`commit:${label}`);
  const AC11_C = ["a", "b", "c", "d", "x", "y"].map((l) => commit(`ac11:${l}`));
  const AC12_BATCHES: Record<string, bigint[][]> = {
    e0: [[]],
    e1: [[commit("ac12:e1")]],
    e2: [[commit("ac12:e2:0"), commit("ac12:e2:1")]],
    e32: Array.from({ length: 32 }, (_, b) => [commit(`ac12:run:${b}`)]),
    e33: Array.from({ length: 33 }, (_, b) => [commit(`ac12:run:${b}`)]),
  };
  const otherProgram = actor("other-program");

  before(async function () {
    await initPsr1HFold();
    await initPsr1Delivery();
    LIVE = psr1ArtifactIdentityFromManifest(
      loadPsr1ArtifactManifest(rel(PSR1_LITE_V1_MANIFEST_PATH))
    );
    DEP_A = psr1V1Deployment(PROGRAM_ID);
    DEP_B = psr1V1Deployment(flipBit(PROGRAM_ID));
    B16 = psr1V1Domain1InterfaceIdentity();
    OWN_R = psr1V1DeliveryOwnFromSecret(SK_R);

    // Inputs parsed from committed sources, every count and width validated first.
    const transitionSrc = fs.readFileSync(TRANSITION_RS, "utf8");
    FX = {
      A: rustHexConst(transitionSrc, "FX04_A", 64),
      B: rustHexConst(transitionSrc, "FX04_B", 128),
      C: rustHexConst(transitionSrc, "FX04_C", 64),
      CA: rustHexConst(transitionSrc, "FX04_CA", 32),
      CB: rustHexConst(transitionSrc, "FX04_CB", 64),
      CC: rustHexConst(transitionSrc, "FX04_CC", 32),
      BIND: rustHexConst(transitionSrc, "FX04_BIND", 32),
    };
    VK = parseVk(fs.readFileSync(VK_RS, "utf8"));
    const O1 = new Uint8Array(64);
    const O2 = new Uint8Array(128);
    // Positive admission rows (a ∈ G1, b ∈ G2, c ∈ G1); every point is FX-04's, a
    // committed VK point, a TS negation of one, or an identity.
    ADMIT_ROWS = [
      ["fx04", FX.A, FX.B, FX.C],
      ["vk1", VK.alpha, VK.beta, VK.ic0],
      ["vk2", VK.ic1, VK.gamma, negG1(VK.alpha)],
      ["vk3", negG1(VK.ic0), VK.delta, negG1(VK.ic1)],
      ["vk4", O1, negG2(VK.beta), O1],
      ["vk5", negG1(FX.A), negG2(VK.gamma), negG1(FX.C)],
      ["vk6", FX.A, negG2(VK.delta), FX.C],
      ["vk7", FX.C, O2, negG1(FX.A)],
      ["vk8", VK.alpha, negG2(FX.B), VK.ic1],
    ];

    // ── The AC-06 statements: deposit, (1,1) settle, pure reshape ───────────
    depositIntent = psr1V1AssembleTransitionIntent({
      deployment: DEP_A,
      chainId: 1n,
      destinationShardId: 1n,
      ownerSecret: 0n,
      inputs: [],
      outputs: [
        {
          recipientOwn: OWN_R,
          g0: 1_000_000n,
          tau1: 5_000n,
          delta1: 2_000_000n,
          tau2: 0n,
          delta2: 0n,
        },
      ],
      effect: {
        admit: { lamports: 3_000_000n, depositor: C_KEY.toBytes() },
        settle: null,
      },
      wLo: 100n,
      wHi: 1_000n,
    });
    depositCore = seal(constructNewAttempt(depositIntent.intent));
    depositArgs = psr1V1TransitionArgsFromCore(depositCore, [], 3_000_000n, 0n);
    replacementCore = seal(constructNewAttempt(depositIntent.intent), 1);

    // R's opening of the deposit note, through the delivery producer (sk_R only).
    const ct0 = depositCore.ciphertexts[0] as readonly bigint[];
    const rec = psr1V1RecipientRecover({
      recipientSecret: SK_R,
      context: {
        ephemeralPublic: depositCore.ephemeralPublic,
        outputSlot: 1,
        b01: ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
        b02: ID_PSR1_RELATION_ENCODING_VERSION_V1,
        b03: DEP_A.b03,
        b04: psr1V1B04(1n),
      },
      payload: ct0 as never,
    });
    const [g0, tau1, delta1, tau2, delta2, dom] = rec.plaintext;
    const commitment = computeLeafCommitment({
      g0,
      slots: [
        { tau: tau1, delta: delta1 },
        { tau: tau2, delta: delta2 },
      ],
      own: rec.own,
      dom,
      r: rec.r,
      nk: rec.nk,
    }).leafCommitment;
    if (commitment !== depositCore.outputCommitments[0])
      throw new Error("R's opening does not reproduce the deposit commitment");
    rOpening = {
      outputSlot: 1,
      commitment,
      g0,
      tau1,
      delta1,
      tau2,
      delta2,
      dom,
      own: rec.own,
      rNote: rec.r,
      nk: rec.nk,
      nullifier: deriveNullifierIdentity({
        nk: rec.nk,
        leafCommitment: commitment,
      }),
    };
    const tree = new Psr1V1CommitmentTree();
    tree.append(commitment);
    noteRoot = tree.root();
    const witness = tree.membershipWitness(0);
    tree.append(commit("ac06:second"));
    noteRoot2 = tree.root();
    const spend = {
      opening: rOpening,
      leafIndex: 0,
      siblings: witness.siblings,
      shardId: 1n,
    };

    const settleIntent = psr1V1AssembleTransitionIntent({
      deployment: DEP_A,
      chainId: 1n,
      destinationShardId: 1n,
      ownerSecret: SK_R,
      inputs: [spend],
      outputs: [
        {
          recipientOwn: OWN_R,
          g0: 1_000_000n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
        },
      ],
      effect: {
        admit: null,
        settle: { lamports: 2_000_000n, recipient: R_SOL.toBytes() },
      },
      wLo: 6_000n,
      wHi: 8_000n,
    });
    settleCore = seal(constructNewAttempt(settleIntent.intent));
    settleArgs = psr1V1TransitionArgsFromCore(settleCore, [0], 0n, 2_000_000n);

    const reshapeIntent = psr1V1AssembleTransitionIntent({
      deployment: DEP_A,
      chainId: 1n,
      destinationShardId: 1n,
      ownerSecret: SK_R,
      inputs: [spend],
      outputs: [
        {
          recipientOwn: OWN_R,
          g0: 3_000_000n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
        },
      ],
      effect: { admit: null, settle: null },
      wLo: 6_000n,
      wHi: 8_000n,
    });
    reshapeCore = seal(constructNewAttempt(reshapeIntent.intent));
    reshapeArgs = psr1V1TransitionArgsFromCore(reshapeCore, [0], 0n, 0n);

    depositCtx = {
      deployment: DEP_A,
      chainId: 1n,
      destinationShardId: 1n,
      sources: [],
      domain: {
        interfaceIdentity: B16,
        depositor: C_KEY.toBytes(),
        recipient: null,
      },
    };
    settleCtx = {
      deployment: DEP_A,
      chainId: 1n,
      destinationShardId: 1n,
      sources: [
        {
          shardId: 1n,
          ringEntries: ring({ 0: noteRoot, 1: noteRoot2, 3: noteRoot }),
        },
      ],
      domain: {
        interfaceIdentity: B16,
        depositor: null,
        recipient: R_SOL.toBytes(),
      },
    };
    reshapeCtx = { ...settleCtx, domain: null };
    ctxM1 = {
      ...settleCtx,
      domain: {
        interfaceIdentity: B16,
        depositor: null,
        recipient: P_R.toBytes(),
      },
    };
    ctxM2 = { ...settleCtx, destinationShardId: 2n };
    argsM3 = {
      ...settleArgs,
      inputs: [{ ...settleArgs.inputs[0], rootIndex: 1 }],
    };
    ctxM4 = { ...settleCtx, chainId: 2n };

    // ── Host cases (INPUTS ONLY) ──────────────────────────────────────────────
    const program = keyHex(PROGRAM_ID);
    env.add("DEPLOY", "deploy");

    // AC02-a
    const tidEs = [
      1n,
      2n,
      R - 1n,
      frOf("ac02:random-looking"),
      depositCore.ephemeralPublic,
      1n << 252n,
    ];
    tidEs.forEach((e, i) =>
      env.add("TID", `tid${i}`, [
        ["b03", B12C_B03],
        ["e", hex32(e)],
      ])
    );
    env.add("TID", "tid-b03-r", [
      ["b03", hex32(R)],
      ["e", hex32(1n)],
    ]);
    env.add("TID", "tid-e-r", [
      ["b03", B12C_B03],
      ["e", hex32(R)],
    ]);

    // AC02-b
    [tidEs[0], tidEs[3], tidEs[4]]
      .map((e) => psr1V1TransitionId(DEP_A.b03, e))
      .forEach((t, i) =>
        env.add("PDA_RECORD", `rec${i}`, [
          ["program", program],
          ["tid", hex32(t)],
        ])
      );
    [1n, frOf("ac02:nf"), R - 1n].forEach((n, i) =>
      env.add("PDA_MARKER", `mk${i}`, [
        ["program", program],
        ["nf", hex32(n)],
      ])
    );
    env.add("PDA_MARKER", "mk-pad", [
      ["program", program],
      ["nf", hex32(CONST_PSR1_V1_SLOT_PAD_NULLIFIER)],
    ]);
    env.add("PDA_MARKER", "mk-r", [
      ["program", program],
      ["nf", hex32(R)],
    ]);
    [1n, 2n, U64_MAX].forEach((s, i) =>
      env.add("PDA_FRONTIER", `fr${i}`, [
        ["program", program],
        ["shard", s.toString()],
      ])
    );
    env.add("PDA_FRONTIER", "fr-zero", [
      ["program", program],
      ["shard", "0"],
    ]);
    env.add("PDA_REGISTRATION", "reg", [["program", program]]);

    // AC02-c — shard 7's initial frontier; the FRONTIER_MATCH bytes are asserted to be
    // byte-identical to Rust's own serialization of it.
    env.add("SER_FRONTIER", "ac02c-init", [
      ["program", program],
      ["shard", "7"],
      ["batches", "-"],
    ]);
    const f7 = psr1V1ShardFrontierAddress(PROGRAM_ID, 7n);
    const initImage = Buffer.alloc(1654);
    Buffer.from("01f746bf3f88d0af", "hex").copy(initImage, 0);
    initImage.writeBigUInt64LE(7n, 8);
    initImage[16] = f7.bump;
    env.add("FRONTIER_MATCH", "ac02c-match", [
      ["program", program],
      ["address", keyHex(f7.address)],
      ["frontier", initImage.toString("hex")],
    ]);
    env.add("FRONTIER_MATCH", "ac02c-flip", [
      ["program", program],
      ["address", keyHex(flipBit(f7.address))],
      ["frontier", initImage.toString("hex")],
    ]);

    // AC03-a / AC03-b
    env.add("B16", "b16");
    const legs: [string, PublicKey | null, PublicKey | null, bigint, bigint][] =
      [
        ["admit", C_KEY, null, 3_000_000n, 0n],
        ["settle", null, R_SOL, 0n, 2_000_000n],
        ["both", C_KEY, R_SOL, 7n, 8n],
        ["alias", C_KEY, C_KEY, 5n, 6n],
      ];
    for (const [name, dep, rcp, a, s] of legs) {
      env.add("B18", `b18-${name}`, [
        ["reserve", keyHex(DEP_A.registrationAddress)],
        ["depositor", dep === null ? "-" : keyHex(dep)],
        ["recipient", rcp === null ? "-" : keyHex(rcp)],
      ]);
      const material = psr1V1EffectMaterial(DEP_A, {
        admit: dep === null ? null : { lamports: a, depositor: dep.toBytes() },
        settle: rcp === null ? null : { lamports: s, recipient: rcp.toBytes() },
      });
      env.add("B17", `b17-${name}`, [
        ["b16", hex32(B16)],
        ["b18", hex32(material.b18)],
        ["a", a.toString()],
        ["s", s.toString()],
      ]);
    }
    env.add("B17", "b17-inactive", [
      ["b16", hex32(0n)],
      ["b18", B18_INACTIVE],
      ["a", "0"],
      ["s", "0"],
    ]);
    env.add("ASSEMBLE", "ac03-inactive", [
      ["chain_id", "1"],
      ["e", hex32(1n)],
      ["w_lo", "1"],
      ["w_hi", "2"],
      ["dest", "1"],
      ["src1", "-"],
      ["src2", "-"],
      ["inputs", "-"],
      ["outputs", "-"],
      ["effect", "-"],
    ]);

    // AC04 — positive admission rows, non-canonical encodings, the bit-7 flip.
    for (const [name, a, b, c] of ADMIT_ROWS)
      env.add("ADMIT", `adm-${name}`, [
        ["a", hexOf(psr1V1CompressG1(a))],
        ["b", hexOf(psr1V1CompressG2(b))],
        ["c", hexOf(psr1V1CompressG1(c))],
      ]);
    const kA = psr1V1CompressG1(FX.A);
    const kB = psr1V1CompressG2(FX.B);
    const kC = psr1V1CompressG1(FX.C);
    const x = offCurveX();
    const nonCanonA: [string, string][] = [
      ["a40", withFlag(kA, 0x40)],
      ["a40zero", "40" + "00".repeat(31)],
      ["ac0", withFlag(kA, 0xc0)],
      ["ac0zero", "c0" + "00".repeat(31)],
      ["aq", be32(Q).toString("hex")],
      ["aq1", be32(Q + 1n).toString("hex")],
      ["aoff", be32(x).toString("hex")],
    ];
    for (const [name, a] of nonCanonA)
      env.add("ADMIT", `nc-${name}`, [
        ["a", a],
        ["b", hexOf(kB)],
        ["c", hexOf(kC)],
      ]);
    const nonCanonB: [string, string][] = [
      ["b40", withFlag(kB, 0x40)],
      ["b40zero", "40" + "00".repeat(63)],
      ["bc0", withFlag(kB, 0xc0)],
      ["bq", be32(Q).toString("hex") + hexOf(kB.subarray(32, 64))],
    ];
    for (const [name, b] of nonCanonB)
      env.add("ADMIT", `nc-${name}`, [
        ["a", hexOf(kA)],
        ["b", b],
        ["c", hexOf(kC)],
      ]);
    env.add("ADMIT", "nc-c40", [
      ["a", hexOf(kA)],
      ["b", hexOf(kB)],
      ["c", withFlag(kC, 0x40)],
    ]);
    const flippedA = Buffer.from(kA);
    flippedA[0] ^= 0x80;
    env.add("ADMIT", "ac04c-adm", [
      ["a", flippedA.toString("hex")],
      ["b", hexOf(kB)],
      ["c", hexOf(kC)],
    ]);
    env.add("VERIFY", "ac04c-ver", [
      ["a", flippedA.toString("hex")],
      ["b", hexOf(kB)],
      ["c", hexOf(kC)],
      ["bind", hexOf(FX.BIND)],
    ]);
    env.add("VERIFY", "ac04d-ver", [
      ["a", hexOf(FX.CA)],
      ["b", hexOf(FX.CB)],
      ["c", hexOf(FX.CC)],
      ["bind", hexOf(FX.BIND)],
    ]);
    // AC15-a (ii): the sign-flag-dropping K's bytes, as an input.
    env.add("ADMIT", "ac15-noflag", [
      ["a", kWithoutSignFlag(kA)],
      ["b", kWithoutSignFlag(kB)],
      ["c", kWithoutSignFlag(kC)],
    ]);

    // AC05-a / AC05-b / AC05-e / AC15-a (i)
    SHAPES = [
      ["s01a", synthArgs("ac05:01a", 0, 1, 3_000_000n, 0n)],
      ["s11s", settleArgs],
      ["s22", synthArgs("ac05:22", 2, 2, 7n, 8n)],
      ["s00", synthArgs("ac05:00", 0, 0, 0n, 0n)],
    ];
    for (const [name, a] of SHAPES) {
      env.add("IX_DECODE", `dec-${name}`, [
        ["data", encodePsr1V1TransitionData(a).toString("hex")],
      ]);
      env.add("IX_ENCODE", `enc-${name}`, ixFields(a));
    }
    const d22 = encodePsr1V1TransitionData(SHAPES[2][1]);
    for (const extra of [1, 7, 100])
      env.add("IX_DECODE", `trail-${extra}`, [
        [
          "data",
          Buffer.concat([d22, bytesOf(`trail${extra}`, extra)]).toString("hex"),
        ],
      ]);
    env.add("IX_DECODE", "short-1", [
      ["data", d22.subarray(0, d22.length - 1).toString("hex")],
    ]);
    env.add("IX_DECODE", "dec-wswap", [
      ["data", encodeWithWindowSwapped(SHAPES[2][1]).toString("hex")],
    ]);
    // The decoder's boundary: unreduced field values and Borsh counts above two.
    const u64le = (v: bigint): Buffer => {
      const b = Buffer.alloc(8);
      b.writeBigUInt64LE(v);
      return b;
    };
    const u32le = (v: number): Buffer => {
      const b = Buffer.alloc(4);
      b.writeUInt32LE(v);
      return b;
    };
    const semanticOutputs: bigint[][] = [
      [R, R + 1n, U256_MAX, 0n, 1n, 2n, 3n],
      [U256_MAX, 4n, 5n, 6n, 7n, 8n, R],
      [frOf("sem:c2"), 9n, 10n, 11n, 12n, 13n, 14n],
    ];
    SEMANTIC_DATA = Buffer.concat([
      Buffer.from(PSR1_V1_IX_TRANSITION, "hex"),
      bytesOf("sem:a", 32),
      bytesOf("sem:b", 64),
      bytesOf("sem:c", 32),
      be32(R),
      u64le(5n),
      u64le(U64_MAX),
      u64le(0n),
      u64le(U64_MAX),
      u32le(3),
      Buffer.from([0]),
      be32(R),
      Buffer.from([200]),
      be32(U256_MAX),
      Buffer.from([255]),
      be32(5n),
      u32le(3),
      ...semanticOutputs.flatMap((o) => o.map(be32)),
    ]);
    env.add("IX_DECODE", "dec-semantic", [
      ["data", SEMANTIC_DATA.toString("hex")],
    ]);

    // AC05-c — the presence matrix and the three core-derived argument sets.
    for (const [name, a, acc] of metaCases())
      env.add("METAS", `metas-${name}`, metasFields(DEP_A, a, acc));

    // AC05-d — provisioning.
    env.add("PROV_ENCODE", "prov-shard1", [
      ["ix", "init_shard"],
      ["shard", "1"],
    ]);
    env.add("PROV_ENCODE", "prov-shardmax", [
      ["ix", "init_shard"],
      ["shard", U64_MAX.toString()],
    ]);
    env.add("PROV_ENCODE", "prov-domain", [["ix", "init_domain"]]);
    env.add("PROV_ENCODE", "prov-active1", [
      ["ix", "set_domain_active"],
      ["active", "1"],
    ]);
    env.add("PROV_ENCODE", "prov-active0", [
      ["ix", "set_domain_active"],
      ["active", "0"],
    ]);
    env.add("METAS", "metas-init-shard", [
      ["ix", "init_shard"],
      ["admin", keyHex(ADMIN)],
      ["config", keyHex(DEP_A.configAddress)],
      ["frontier", keyHex(psr1V1ShardFrontierAddress(PROGRAM_ID, 1n).address)],
      ["system", "00".repeat(32)],
    ]);
    env.add("METAS", "metas-init-domain", [
      ["ix", "init_domain"],
      ["admin", keyHex(ADMIN)],
      ["config", keyHex(DEP_A.configAddress)],
      ["registration", keyHex(DEP_A.registrationAddress)],
      ["system", "00".repeat(32)],
    ]);
    env.add("METAS", "metas-set-active", [
      ["ix", "set_domain_active"],
      ["admin", keyHex(ADMIN)],
      ["config", keyHex(DEP_A.configAddress)],
      ["registration", keyHex(DEP_A.registrationAddress)],
    ]);

    // AC06-a / AC06-b
    assembleCase("asm-deposit", depositArgs, depositCtx);
    assembleCase("asm-settle", settleArgs, settleCtx);
    assembleCase("asm-reshape", reshapeArgs, reshapeCtx);
    assembleCase("asm-m1", settleArgs, ctxM1);
    assembleCase("asm-m2", settleArgs, ctxM2);
    assembleCase("asm-m3", argsM3, settleCtx);
    assembleCase("asm-m4", settleArgs, ctxM4);

    // AC07-a — serializers.
    const e7 = frOf("ac07:E");
    const pay = (label: string): string =>
      Array.from({ length: 6 }, (_, k) => hex32(frOf(`${label}:${k}`))).join(
        ","
      );
    env.add("SER_RECORD", "rec-n0", [
      ["e", hex32(e7)],
      ["payloads", "-"],
    ]);
    env.add("SER_RECORD", "rec-n1", [
      ["e", hex32(e7)],
      ["payloads", pay("ac07:p1")],
    ]);
    env.add("SER_RECORD", "rec-n2", [
      ["e", hex32(e7)],
      ["payloads", `${pay("ac07:p1")};${pay("ac07:p2")}`],
    ]);
    const regBump = psr1V1DomainRegistrationAddress(PROGRAM_ID).bump;
    for (const [name, active, liability] of [
      ["a0", 1, 0n],
      ["amax", 1, U64_MAX],
      ["i0", 0, 0n],
      ["imax", 0, U64_MAX],
    ] as [string, number, bigint][])
      env.add("SER_REGISTRATION", `reg-${name}`, [
        ["bump", regBump.toString()],
        ["active", active.toString()],
        ["liability", liability.toString()],
      ]);
    env.add("SER_MARKER", "marker");
    env.add("SER_EVENT", "ev-root", [
      ["dest", "1"],
      ["first", "0"],
      ["count", "1"],
      ["post_root", hex32(noteRoot)],
      ["admit", "3000000"],
      ["settle", "0"],
    ]);
    env.add("SER_EVENT", "ev-none", [
      ["dest", "2"],
      ["first", "4"],
      ["count", "0"],
      ["post_root", "-"],
      ["admit", "0"],
      ["settle", "9"],
    ]);

    // AC08-a / AC13 — records at the deposit core's TID: matching, conflicting, other E.
    env.add("SER_RECORD", "ac13-match", [
      ["e", hex32(depositCore.ephemeralPublic)],
      ["payloads", ct0.map(hex32).join(",")],
    ]);
    env.add("SER_RECORD", "ac13-conflict", [
      ["e", hex32(depositCore.ephemeralPublic)],
      [
        "payloads",
        ct0.map((v, k) => hex32(k === 0 ? (v + 1n) % R : v)).join(","),
      ],
    ]);
    otherE =
      depositCore.ephemeralPublic + 1n < R
        ? depositCore.ephemeralPublic + 1n
        : depositCore.ephemeralPublic - 1n;
    env.add("SER_RECORD", "ac13-otherE", [
      ["e", hex32(otherE)],
      ["payloads", ct0.map(hex32).join(",")],
    ]);

    // AC11-a — shard 3 batches: [a] ; [b, c] ; [] ; [d].
    const [ca, cb, cc, cd] = AC11_C;
    env.add("SER_FRONTIER", "ac11-frontier", [
      ["program", program],
      ["shard", "3"],
      ["batches", `${hex32(ca)};${hex32(cb)},${hex32(cc)};;${hex32(cd)}`],
    ]);

    // AC12-a — shard 5 patterns.
    for (const [name, batches] of Object.entries(AC12_BATCHES))
      env.add("SER_FRONTIER", `ac12-${name}`, [
        ["program", program],
        ["shard", "5"],
        ["batches", batches.map((b) => b.map(hex32).join(",")).join(";")],
      ]);

    // AC12-b — the bound value: root index 0 vs 1 (two values), and 3 (index 0's value).
    assembleCase("ac12-v0", settleArgs, settleCtx);
    assembleCase("ac12-v1", argsM3, settleCtx);
    assembleCase(
      "ac12-v3",
      { ...settleArgs, inputs: [{ ...settleArgs.inputs[0], rootIndex: 3 }] },
      settleCtx
    );

    // ── The single VALID host invocation ─────────────────────────────────────
    VALID_ENVELOPE = env.text();
    VALID = runCarrier(HOST_ARGV, HOST_VARIABLE, VALID_ENVELOPE);
    saveCapture("CC-01_valid_host", VALID, VALID_ENVELOPE);
    VALID_OUTER = recognizeSuccess(VALID, P_H);
    VALID_CONTENT = VALID_OUTER.ok
      ? hostContent(VALID_OUTER.frame, VALID_ENVELOPE, env.kinds)
      : { ok: false, code: "OUTER_REJECTED" };
    saveVerdict("CC-01_valid_host", {
      recognizer: "§12.3.2",
      outer: VALID_OUTER.ok ? "ACCEPTED" : VALID_OUTER.code,
      filteredOut: VALID_OUTER.ok ? VALID_OUTER.filtered : null,
      seconds: VALID_OUTER.ok ? VALID_OUTER.seconds : null,
      frameLines: VALID_OUTER.ok ? VALID_OUTER.frame.length : null,
      content: VALID_CONTENT.ok ? "ACCEPTED" : VALID_CONTENT.code,
      cases: env.kinds.size,
    });
    if (VALID_CONTENT.ok) OUT = VALID_CONTENT.outcomes;
  });

  // ── Shared gate helpers ────────────────────────────────────────────────────

  const ACC = (
    address: Uint8Array,
    state: Extract<Psr1ZirAccountObservation, { kind: "ACCOUNT" }>["state"],
    commitment: "processed" | "confirmed" | "finalized" = "finalized",
    contextSlot = 2_000n
  ): Psr1ZirAccountObservation => ({
    kind: "ACCOUNT",
    commitment,
    contextSlot,
    address,
    state,
  });
  const SLOT = (
    slot: bigint,
    commitment: "processed" | "confirmed" | "finalized" = "finalized"
  ): Psr1ZirSlotObservation => ({ kind: "SLOT", commitment, slot });
  const recordState = (id: string) =>
    ({
      exists: true,
      owner: PROGRAM_ID.toBytes(),
      lamports: 2_000_000n,
      executable: false,
      data: fromHex(field(id, "bytes")),
    } as const);
  const expectedA = (): Uint8Array =>
    psr1V1PublicationRecordAddress(
      PROGRAM_ID,
      psr1V1TransitionId(DEP_A.b03, depositCore.ephemeralPublic)
    ).address.toBytes();
  const gate = (
    core: Psr1SubmissionCore,
    finalizedSlot: Psr1ZirSlotObservation,
    publicationAccount: Psr1ZirAccountObservation,
    programId: Uint8Array = PROGRAM_ID.toBytes()
  ): Psr1ZirDecision =>
    psr1V1ZeroInputReplacementGate({
      core,
      programId,
      finalizedSlot,
      publicationAccount,
    });
  const reasonsOf = (d: Psr1ZirDecision): readonly string[] =>
    d.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" ? d.reasons : [];

  // ── CC — the two carrier invocations and their recognizers ─────────────────

  it("CC-01 — the valid host invocation is the exact intended test, executed, with one complete frame", () => {
    expect(VALID.argv).to.deep.equal(HOST_ARGV);
    expect(VALID.spawnError).to.equal(null);
    expect(VALID.signal).to.equal(null);
    expect(VALID.status).to.equal(0);
    expect(VALID_OUTER.ok, VALID_OUTER.ok ? "" : VALID_OUTER.code).to.equal(
      true
    );
    expect(
      VALID_CONTENT.ok,
      VALID_CONTENT.ok ? "" : VALID_CONTENT.code
    ).to.equal(true);
    if (!VALID_OUTER.ok) return;
    expect(VALID_OUTER.frame.length).to.equal(env.kinds.size + 1);
    expect(OUT.size).to.equal(env.kinds.size);

    // §12.3.7 non-vacuity on in-memory transformations of the captured valid output.
    const out = VALID.stdout.toString("latin1");
    const as = (stdout: string, status = 0): Capture => ({
      ...VALID,
      status,
      stdout: Buffer.from(stdout, "latin1"),
    });
    const prefix = `test ${P_H} ... `;
    const lines = out.split("\n");
    const beginAt = out.indexOf(`\n${HOST_BEGIN}`);
    const endAt = out.indexOf(HOST_END);
    const block = out.slice(beginAt + 1, endAt + HOST_END.length + 1);
    const outerForms: [string, Capture][] = [
      [
        "a",
        as(
          "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 362 filtered out; finished in 0.00s\n\n"
        ),
      ],
      ["b", as(out.slice(0, beginAt) + out.slice(endAt + HOST_END.length + 1))],
      ["c", as(out.replace(prefix, `test ${P_H}_other ... `))],
      [
        "d",
        as(out.replace(`${prefix}\n${HOST_BEGIN}`, `${prefix}${HOST_BEGIN}`)),
      ],
      ["e", as(out.replace(`${prefix}\n`, `${prefix}\ntest ${P_H} ... ok\n`))],
      ["f", as(out.replace(`${HOST_END}\n`, ""))],
      ["g", as(out.replace(block, block + block))],
      ["k", as(out.replace(`${HOST_END}\nok\n`, `${HOST_END}\nFAILED\n`), 101)],
    ];
    const contentForms: [string, string][] = [
      [
        "h",
        out.replace(
          /sha256=([0-9a-f])/,
          (_m, d: string) => `sha256=${d === "0" ? "1" : "0"}`
        ),
      ],
      ["i", lines.filter((_, i) => i !== 5).join("\n")],
      ["j", [...lines.slice(0, 5), lines[5], ...lines.slice(5)].join("\n")],
    ];

    // Malformed VALUES (CR-11): the outer form is untouched, the closed grammar refuses.
    const lineOf = (id: string): string => {
      const l = lines.find((x) => x.startsWith(`${id}|`));
      expect(l, `${id} has an outcome line`).to.not.equal(undefined);
      return l as string;
    };
    const withLine = (id: string, edit: (l: string) => string): string => {
      const original = lineOf(id);
      const changed = edit(original);
      expect(changed, `${id}: the mutation changes the line`).to.not.equal(
        original
      );
      return out.replace(`\n${original}\n`, `\n${changed}\n`);
    };
    const valueForms: [string, string, string][] = [
      ["marker bytes + zz", withLine("marker", (l) => l + "zz"), "C4_VALUE"],
      [
        "marker bytes + 1 digit",
        withLine("marker", (l) => l + "0"),
        "C4_VALUE",
      ],
      [
        "b03 one digit short",
        withLine("deploy", (l) => l.slice(0, -1)),
        "C4_VALUE",
      ],
      [
        "upper-case hex",
        withLine("b16", (l) =>
          l.replace(/=([0-9a-f]+)$/, (_m, h: string) => `=${h.toUpperCase()}`)
        ),
        "C4_VALUE",
      ],
      [
        "bump with a leading zero",
        withLine("reg", (l) => l.replace(/\|bump=(\d+)$/, "|bump=0$1")),
        "C4_VALUE",
      ],
      [
        "bump 256",
        withLine("reg", (l) => l.replace(/\|bump=\d+$/, "|bump=256")),
        "C4_VALUE",
      ],
      [
        "matches=2",
        withLine("ac02c-match", (l) => l.replace("matches=1", "matches=2")),
        "C4_VALUE",
      ],
      [
        "26 leaves",
        withLine("asm-settle", (l) =>
          l.replace(/\|leaves=[0-9a-f]{64},/, "|leaves=")
        ),
        "C4_VALUE",
      ],
      [
        "a meta flag 2",
        withLine("metas-n0-none", (l) => l.replace(/\/1([01])/, "/2$1")),
        "C4_VALUE",
      ],
      [
        "root index 256",
        withLine("dec-s11s", (l) => l.replace(/\|inputs=\d+:/, "|inputs=256:")),
        "C4_VALUE",
      ],
      [
        "five payload components",
        withLine("dec-s01a", (l) =>
          l.replace(/,[0-9a-f]{64}\|consumed=/, "|consumed=")
        ),
        "C4_VALUE",
      ],
      [
        "u64 overflow",
        withLine("dec-s22", (l) =>
          l.replace(/\|w_lo=\d+/, "|w_lo=18446744073709551616")
        ),
        "C4_VALUE",
      ],
      [
        "VERIFY admitted=1 without verified",
        withLine("ac04d-ver", (l) => l.replace("|verified=1", "")),
        "C3_CASE_LINE",
      ],
      [
        "ERR cause with a space",
        withLine("mk-pad", (l) =>
          l.replace("|ERR|PadNullifierKey", "|ERR|Pad NullifierKey")
        ),
        "C3_CASE_LINE",
      ],
    ];

    // Verdicts are computed and recorded before anything is asserted.
    const verdicts: Record<string, string> = {};
    for (const [name, capture] of outerForms) {
      const v = recognizeSuccess(capture, P_H);
      verdicts[`NV-${name}`] = v.ok ? "ACCEPTED" : v.code;
    }
    const contentVerdict = (stdout: string): [string, string] => {
      const v = recognizeSuccess(as(stdout), P_H);
      if (!v.ok) return [v.code, "NOT_REACHED"];
      const cnt = hostContent(v.frame, VALID_ENVELOPE, env.kinds);
      return ["ACCEPTED", cnt.ok ? "ACCEPTED" : cnt.code];
    };
    for (const [name, stdout] of contentForms)
      verdicts[`NV-${name}`] = contentVerdict(stdout).join(" / ");
    for (const [name, stdout] of valueForms)
      verdicts[`VALUE ${name}`] = contentVerdict(stdout).join(" / ");
    saveVerdict("CC-01_nonvacuity", verdicts);

    for (const [name] of outerForms)
      expect(verdicts[`NV-${name}`], `NV-(${name}) by §12.3.2`).to.not.equal(
        "ACCEPTED"
      );
    // (b) is the exact contiguous inert form, never an off-by-one slice (FCR Q1).
    expect(outerForms[1][1].stdout.toString("latin1")).to.include(
      `\n${prefix}ok\n\ntest result: ok.`
    );
    for (const [name] of contentForms) {
      const [outer, content] = verdicts[`NV-${name}`].split(" / ");
      expect(outer, `NV-(${name}) passes §12.3.2`).to.equal("ACCEPTED");
      expect(content, `NV-(${name}) by §12.3.4`).to.not.equal("ACCEPTED");
    }
    for (const [name, , code] of valueForms)
      expect(verdicts[`VALUE ${name}`], name).to.equal(`ACCEPTED / ${code}`);

    // Strict hex at the point of use: the lenient decoder would hide the suffix.
    const markerHex = field("marker", "bytes");
    expect(Buffer.from(markerHex + "zz", "hex").toString("hex")).to.equal(
      markerHex
    );
    expect(Buffer.from(markerHex + "0", "hex").toString("hex")).to.equal(
      markerHex
    );
    expect(() => fromHex(markerHex + "zz")).to.throw(/fromHex/);
    expect(() => fromHex(markerHex + "0")).to.throw(/fromHex/);
    expect(hexOf(fromHex(markerHex))).to.equal(markerHex);
  });

  it("CC-02 — every valid field is a declared input; the doctored envelope is refused with E05", () => {
    // The closed input table, exactly, line by line — `outputs` included where declared.
    const lines = VALID_ENVELOPE.split("\n");
    expect(lines.length).to.equal(env.kinds.size);
    for (const line of lines)
      expect(inputLineVerdict(line), line.slice(0, 60)).to.equal("OK");
    const withOutputs = lines.filter((l) => l.includes("|outputs="));
    expect(withOutputs.map((l) => l.split("|")[0]).sort()).to.include.members([
      "ASSEMBLE",
      "IX_ENCODE",
    ]);
    for (const l of withOutputs) expect(inputLineVerdict(l)).to.equal("OK");
    // Undeclared expectation-shaped fields are not input lines, on any kind.
    const asm = lines.find((l) => l.startsWith("ASSEMBLE|")) as string;
    const enc = lines.find((l) => l.startsWith("IX_ENCODE|")) as string;
    expect(inputLineVerdict(`${lines[0]}|expect=00`)).to.equal(
      "UNDECLARED_FIELD_SET"
    );
    expect(inputLineVerdict(`${asm}|want=1`)).to.equal("UNDECLARED_FIELD_SET");
    expect(inputLineVerdict(`${enc}|result=00`)).to.equal(
      "UNDECLARED_FIELD_SET"
    );
    expect(inputLineVerdict(`${enc}|outputs=-`)).to.equal("DUPLICATE_FIELD");
    expect(
      inputLineVerdict(asm.replace(/\|outputs=[^|]*/, "|output=-"))
    ).to.equal("UNDECLARED_FIELD_SET");

    const doctored = [`${lines[0]}|expect=00`, ...lines.slice(1)].join("\n");
    const d = runCarrier(HOST_ARGV, HOST_VARIABLE, doctored);
    saveCapture("CC-02_doctored_host", d, doctored);
    const verdict = recognizeRefusal(d, P_H);
    const asSuccess = recognizeSuccess(d, P_H);
    const validAsRefusal = recognizeRefusal(VALID, P_H);
    saveVerdict("CC-02_doctored_host", {
      recognizer: "§12.3.5",
      verdict,
      doctoredBySuccessRecognizer: asSuccess.ok ? "ACCEPTED" : asSuccess.code,
      validByRefusalRecognizer: validAsRefusal,
    });
    expect(d.argv).to.deep.equal(HOST_ARGV);
    expect(verdict).to.equal("ACCEPTED");
    expect(asSuccess.ok, "a refused run never satisfies §12.3.2").to.equal(
      false
    );
    expect(
      validAsRefusal,
      "a successful run never satisfies §12.3.5"
    ).to.not.equal("ACCEPTED");
  });

  // ── AC-01 ──────────────────────────────────────────────────────────────────

  it("AC01-a — B03, B04 and the config PDA: TS = compiled Rust = B12C", () => {
    expect(field("deploy", "program")).to.equal(keyHex(PROGRAM_ID));
    expect(field("deploy", "config")).to.equal(keyHex(DEP_A.configAddress));
    expect(field("deploy", "b03")).to.equal(B12C_B03);
    expect(hex32(psr1V1B03(PROGRAM_ID, DEP_A.configAddress))).to.equal(
      B12C_B03
    );
    expect(hex32(DEP_A.b03)).to.equal(field("deploy", "b03"));
    expect(Buffer.byteLength(PSR1_V1_B03_DOMAIN, "ascii")).to.equal(46);
    expect(keyHex(psr1V1VerifierConfigAddress(PROGRAM_ID).address)).to.equal(
      field("deploy", "config")
    );
    expect(psr1V1B04(1n)).to.equal(1n);
    expect(psr1V1B04(U64_MAX)).to.equal(U64_MAX);
    expect(causeOf(() => psr1V1B04(U64_MAX + 1n))).to.equal("U64_RANGE");
  });

  it("AC01-b — one flipped bit of the program id or the config address changes B03", () => {
    const rust = field("deploy", "b03");
    expect(
      hex32(psr1V1B03(flipBit(PROGRAM_ID), DEP_A.configAddress))
    ).to.not.equal(rust);
    expect(
      hex32(psr1V1B03(PROGRAM_ID, flipBit(DEP_A.configAddress)))
    ).to.not.equal(rust);
    expect(hex32(DEP_B.b03)).to.not.equal(rust);
  });

  // ── AC-02 ──────────────────────────────────────────────────────────────────

  const tidEsOf = (): bigint[] => [
    1n,
    2n,
    R - 1n,
    frOf("ac02:random-looking"),
    depositCore.ephemeralPublic,
    1n << 252n,
  ];

  it("AC02-a — TID: TS equals Rust psr1_transition_id; non-canonical children refused by both", () => {
    tidEsOf().forEach((e, i) =>
      expect(hex32(psr1V1TransitionId(DEP_A.b03, e)), `E #${i}`).to.equal(
        field(`tid${i}`, "tid")
      )
    );
    expect(causeOf(() => psr1V1TransitionId(R, 1n))).to.equal(
      "NON_CANONICAL_FR"
    );
    expect(causeOf(() => psr1V1TransitionId(DEP_A.b03, R))).to.equal(
      "NON_CANONICAL_FR"
    );
    expect(refusedBy("tid-b03-r")).to.equal("Psr1InternalInvariant");
    expect(refusedBy("tid-e-r")).to.equal("Psr1NonCanonicalEphemeral");
  });

  it("AC02-b — record, marker, frontier, registration and config addresses and bumps agree", () => {
    const es = tidEsOf();
    [es[0], es[3], es[4]]
      .map((e) => psr1V1TransitionId(DEP_A.b03, e))
      .forEach((t, i) => {
        const a = psr1V1PublicationRecordAddress(PROGRAM_ID, t);
        expect(keyHex(a.address)).to.equal(field(`rec${i}`, "address"));
        expect(a.bump.toString()).to.equal(field(`rec${i}`, "bump"));
      });
    [1n, frOf("ac02:nf"), R - 1n].forEach((n, i) => {
      const a = psr1V1NullifierMarkerAddress(PROGRAM_ID, n);
      expect(keyHex(a.address)).to.equal(field(`mk${i}`, "address"));
      expect(a.bump.toString()).to.equal(field(`mk${i}`, "bump"));
    });
    // The pad value deployment.ts refuses privately is the registry's pad nullifier.
    expect(CONST_PSR1_V1_SLOT_PAD_NULLIFIER).to.equal(14n);
    expect(
      causeOf(() => psr1V1NullifierMarkerAddress(PROGRAM_ID, 14n))
    ).to.equal("PAD_NULLIFIER_KEY");
    expect(refusedBy("mk-pad")).to.equal("PadNullifierKey");
    expect(causeOf(() => psr1V1NullifierMarkerAddress(PROGRAM_ID, R))).to.equal(
      "NON_CANONICAL_FR"
    );
    expect(refusedBy("mk-r")).to.equal("NonCanonicalKey");
    [1n, 2n, U64_MAX].forEach((s, i) => {
      const a = psr1V1ShardFrontierAddress(PROGRAM_ID, s);
      expect(keyHex(a.address)).to.equal(field(`fr${i}`, "address"));
      expect(a.bump.toString()).to.equal(field(`fr${i}`, "bump"));
    });
    expect(causeOf(() => psr1V1ShardFrontierAddress(PROGRAM_ID, 0n))).to.equal(
      "SHARD_ID_ZERO"
    );
    expect(refusedBy("fr-zero")).to.equal("ShardIdZero");
    const reg = psr1V1DomainRegistrationAddress(PROGRAM_ID);
    expect(keyHex(reg.address)).to.equal(field("reg", "address"));
    expect(reg.bump.toString()).to.equal(field("reg", "bump"));
    expect(keyHex(DEP_A.registrationAddress)).to.equal(field("reg", "address"));
    expect(keyHex(DEP_A.configAddress)).to.equal(field("deploy", "config"));
  });

  it("AC02-c — Rust matches_address accepts the TS-derived frontier address, not a flipped one", () => {
    const f7 = psr1V1ShardFrontierAddress(PROGRAM_ID, 7n);
    const image = Buffer.alloc(1654);
    Buffer.from("01f746bf3f88d0af", "hex").copy(image, 0);
    image.writeBigUInt64LE(7n, 8);
    image[16] = f7.bump;
    // The FRONTIER_MATCH input bytes ARE Rust's own serialization of that frontier.
    expect(image.toString("hex")).to.equal(field("ac02c-init", "bytes"));
    expect(field("ac02c-init", "pushes")).to.equal("0");
    expect(field("ac02c-match", "matches")).to.equal("1");
    expect(field("ac02c-flip", "matches")).to.equal("0");
  });

  it("AC02-d — non-vacuity: a TID mutant with tag 14, or with its children swapped, differs from Rust", () => {
    expect(TAG_PSR1_V1_TID).to.equal(15n);
    tidEsOf()
      .slice(0, 5)
      .forEach((e, i) => {
        const rust = field(`tid${i}`, "tid");
        expect(hex32(hFold(14n, [DEP_A.b03, e]))).to.not.equal(rust);
        expect(hex32(hFold(TAG_PSR1_V1_TID, [e, DEP_A.b03]))).to.not.equal(
          rust
        );
        expect(hex32(hFold(TAG_PSR1_V1_TID, [DEP_A.b03, e]))).to.equal(rust);
      });
  });

  // ── AC-03 ──────────────────────────────────────────────────────────────────

  it("AC03-a — B16: the TS recipe equals the compiled Rust constant and B12C", () => {
    expect(hex32(B16)).to.equal(B12C_B16);
    expect(field("b16", "b16")).to.equal(B12C_B16);
  });

  it("AC03-b — B18 and B17 agree for inactive, admit-only, settle-only, both and an alias", () => {
    const inactive = psr1V1EffectMaterial(DEP_A, { admit: null, settle: null });
    expect(hex32(inactive.b18)).to.equal(B18_INACTIVE);
    expect(field("ac03-inactive", "b18")).to.equal(B18_INACTIVE);
    expect(field("ac03-inactive", "b17")).to.equal(hex32(inactive.b17));
    expect(field("b17-inactive", "b17")).to.equal(hex32(inactive.b17));
    expect(inactive.declaredAccounts).to.deep.equal([]);
    const plans: [
      string,
      bigint,
      PublicKey | null,
      bigint,
      PublicKey | null
    ][] = [
      ["admit", 3_000_000n, C_KEY, 0n, null],
      ["settle", 0n, null, 2_000_000n, R_SOL],
      ["both", 7n, C_KEY, 8n, R_SOL],
      ["alias", 5n, C_KEY, 6n, C_KEY],
    ];
    for (const [name, a, dep, s, rcp] of plans) {
      const m = psr1V1EffectMaterial(DEP_A, {
        admit: dep === null ? null : { lamports: a, depositor: dep.toBytes() },
        settle: rcp === null ? null : { lamports: s, recipient: rcp.toBytes() },
      });
      expect(hex32(m.b18), name).to.equal(field(`b18-${name}`, "b18"));
      expect(hex32(m.b17), name).to.equal(field(`b17-${name}`, "b17"));
      expect(m.legIntent).to.deep.equal({
        active: true,
        legDomain: 1n,
        admitted: a,
        settled: s,
        interfaceId: B16,
      });
      expect(m.declaredAccounts.map(hexOf)).to.deep.equal([
        keyHex(DEP_A.registrationAddress),
        dep === null ? "00".repeat(32) : keyHex(dep),
        rcp === null ? "00".repeat(32) : keyHex(rcp),
      ]);
    }
  });

  const bothHalves = (): (readonly [bigint, bigint])[] => [
    psr1V1KeyHalves(DEP_A.registrationAddress),
    psr1V1KeyHalves(C_KEY),
    psr1V1KeyHalves(R_SOL),
  ];

  it("AC03-c — non-vacuity: a legacy-seeded B18 and an account-order swap each differ from Rust", () => {
    const rust = field("b18-both", "b18");
    // The harness is faithful: seeded with the ACCOUNT count it reproduces Rust.
    expect(hex32(b18Chain(bothHalves(), 3n))).to.equal(rust);
    // Mutant: seeded with the legacy HALF count.
    expect(hex32(b18Chain(bothHalves(), 6n))).to.not.equal(rust);
    // Mutant: depositor and recipient swapped in the declared order.
    const swapped = psr1V1EffectMaterial(DEP_A, {
      admit: { lamports: 7n, depositor: R_SOL.toBytes() },
      settle: { lamports: 8n, recipient: C_KEY.toBytes() },
    });
    expect(hex32(swapped.b18)).to.not.equal(rust);
  });

  // ── AC-04 ──────────────────────────────────────────────────────────────────

  it("AC04-a — Rust admission of TS-compressed points decodes exactly the original points", () => {
    // The VK extraction (CR-9): the pinned initializers, validated, are real G1 points.
    expect(
      [VK.alpha, VK.ic0, VK.ic1, VK.beta, VK.gamma, VK.delta].map(
        (p) => p.length
      )
    ).to.deep.equal([64, 64, 64, 128, 128, 128]);
    for (const p of [VK.alpha, VK.ic0, VK.ic1, FX.A, FX.C])
      expect(onCurveG1(p), hexOf(p.subarray(0, 4))).to.equal(true);
    const vkSrc = fs.readFileSync(VK_RS, "utf8");
    expect(parseVk(vkSrc)).to.deep.equal(VK);
    // The defective selection — the first '[' after the IC name — is the TYPE, refused.
    const typeAt = vkSrc.indexOf("[", vkSrc.indexOf("PSR1_LITE_V1_VK_IC:"));
    expect(vkSrc.slice(typeAt, typeAt + 13)).to.equal("[[u8; 64]; 2]");
    expect(() => parseRustByteArray(vkSrc, typeAt)).to.throw(/VK parse/);
    const alphaAt = vkSrc.indexOf("vk_alpha_g1: [");
    const alphaEnd = vkSrc.indexOf("],", alphaAt);
    const malformed: [string, string][] = [
      [
        "a truncated alpha",
        vkSrc.slice(0, alphaAt) +
          vkSrc.slice(alphaAt, alphaEnd).replace(/\d+,\s*$/, "") +
          vkSrc.slice(alphaEnd),
      ],
      ["a byte above 255", vkSrc.replace("5, 56, 189,", "256, 56, 189,")],
      ["a hex literal", vkSrc.replace("5, 56, 189,", "0x05, 56, 189,")],
      ["a suffixed literal", vkSrc.replace("5, 56, 189,", "5u8, 56, 189,")],
      [
        "a duplicated field",
        vkSrc.replace("    vk_ic: &", "    vk_beta_g2: [1],\n    vk_ic: &"),
      ],
      ["a missing field", vkSrc.replace("vk_gamme_g2:", "vk_gamma_g2:")],
      [
        "a one-point IC",
        vkSrc.replace(/\s*\/\/ IC\[1\]: BIND\s*\[[^\]]*\],/, ""),
      ],
    ];
    for (const [what, src] of malformed) {
      expect(src, what).to.not.equal(vkSrc);
      expect(() => parseVk(src), what).to.throw(/VK parse/);
    }

    for (const [name, a, b, c] of ADMIT_ROWS) {
      expect(field(`adm-${name}`, "a_dec"), name).to.equal(hexOf(a));
      expect(field(`adm-${name}`, "b_dec"), name).to.equal(hexOf(b));
      expect(field(`adm-${name}`, "c_dec"), name).to.equal(hexOf(c));
    }
    // Both identities are covered, and decode to all zero.
    expect(ADMIT_ROWS.some(([, a]) => a.every((v) => v === 0))).to.equal(true);
    expect(ADMIT_ROWS.some(([, , b]) => b.every((v) => v === 0))).to.equal(
      true
    );
  });

  it("AC04-b — non-canonical encodings are refused by Rust; TS K refuses >= q and never emits bit 6", () => {
    for (const name of [
      "a40",
      "a40zero",
      "ac0",
      "ac0zero",
      "aq",
      "aq1",
      "aoff",
      "b40",
      "b40zero",
      "bc0",
      "bq",
      "c40",
    ])
      expect(refusedBy(`nc-${name}`), name).to.equal("InvalidProof");
    const withCoord = (p: Uint8Array, at: number, v: bigint): Uint8Array => {
      const c = Buffer.from(p);
      be32(v).copy(c, at);
      return Uint8Array.from(c);
    };
    expect(causeOf(() => psr1V1CompressG1(withCoord(FX.A, 0, Q)))).to.equal(
      "COORDINATE_NOT_CANONICAL"
    );
    expect(causeOf(() => psr1V1CompressG1(withCoord(FX.A, 32, Q)))).to.equal(
      "COORDINATE_NOT_CANONICAL"
    );
    for (const at of [0, 32, 64, 96])
      expect(
        causeOf(() => psr1V1CompressG2(withCoord(FX.B, at, Q))),
        `G2 @${at}`
      ).to.equal("COORDINATE_NOT_CANONICAL");
    expect(causeOf(() => psr1V1CompressG1(new Uint8Array(63)))).to.equal(
      "POINT_LENGTH"
    );
    expect(causeOf(() => psr1V1CompressG2(new Uint8Array(127)))).to.equal(
      "POINT_LENGTH"
    );
    const outputs = [
      ...ADMIT_ROWS.flatMap(([, a, b, c]) => [
        psr1V1CompressG1(a),
        psr1V1CompressG2(b),
        psr1V1CompressG1(c),
      ]),
      ...Object.values(psr1V1CompressProof(depositCore.proof.encoded)),
    ];
    for (const out of outputs)
      expect(out[0] & 0x40, "K never writes bit 6").to.equal(0);

    // CR-2: the encoded triple's number[] bytes are ADMITTED, never coerced.
    const enc = depositCore.proof.encoded;
    const sparse = enc.proofA.slice();
    delete (sparse as number[])[5];
    const bad: [string, Record<string, unknown>][] = [
      [
        "64 x 256 (would wrap to the identity)",
        { proofA: new Array(64).fill(256) },
      ],
      ["a sparse element", { proofA: sparse }],
      ["a non-integer element", { proofA: [1.5, ...enc.proofA.slice(1)] }],
      ["a negative element", { proofC: [-1, ...enc.proofC.slice(1)] }],
      ["a string element", { proofB: ["1", ...enc.proofB.slice(1)] }],
      ["63 elements", { proofA: enc.proofA.slice(1) }],
      ["129 elements", { proofB: [...enc.proofB, 0] }],
      ["not an array", { proofC: Buffer.from(enc.proofC) }],
    ];
    for (const [what, patch] of bad) {
      const r = refusalOf(
        () => psr1V1CompressProof({ ...enc, ...patch } as never),
        Psr1CompressionRefusal
      );
      expect(r.cause, what).to.equal("POINT_LENGTH");
    }
    // Control: the well-formed triple compresses exactly as the per-point K does.
    const k = psr1V1CompressProof(enc);
    expect(hexOf(k.proofA)).to.equal(
      hexOf(psr1V1CompressG1(Uint8Array.from(enc.proofA)))
    );
    expect(hexOf(k.proofB)).to.equal(
      hexOf(psr1V1CompressG2(Uint8Array.from(enc.proofB)))
    );
    expect(hexOf(k.proofC)).to.equal(
      hexOf(psr1V1CompressG1(Uint8Array.from(enc.proofC)))
    );
  });

  it("AC04-c — bit 7 flipped on canonical A is admitted as −A and then fails verification", () => {
    expect(field("ac04c-adm", "a_dec")).to.equal(hexOf(negG1(FX.A)));
    expect(field("ac04c-adm", "b_dec")).to.equal(hexOf(FX.B));
    expect(field("ac04c-adm", "c_dec")).to.equal(hexOf(FX.C));
    expect(field("ac04c-ver", "admitted")).to.equal("1");
    expect(field("ac04c-ver", "verified")).to.equal("0");
  });

  it("AC04-d — TS K of the FX-04 triple is the committed compressed bytes, and they verify", () => {
    expect(hexOf(psr1V1CompressG1(FX.A))).to.equal(hexOf(FX.CA));
    expect(hexOf(psr1V1CompressG2(FX.B))).to.equal(hexOf(FX.CB));
    expect(hexOf(psr1V1CompressG1(FX.C))).to.equal(hexOf(FX.CC));
    expect(field("ac04d-ver", "admitted")).to.equal("1");
    expect(field("ac04d-ver", "verified")).to.equal("1");
  });

  // ── AC-05 ──────────────────────────────────────────────────────────────────

  it("AC05-a — TS-encoded data decodes identically in Rust, and Rust-encoded data in TS", () => {
    for (const [name, a] of SHAPES) {
      const data = encodePsr1V1TransitionData(a);
      expect(data.length, name).to.equal(
        208 + 33 * a.inputs.length + 224 * a.outputs.length
      );
      const want = decodedFields(a);
      for (const [k, v] of Object.entries(want))
        expect(field(`dec-${name}`, k), `${name}.${k}`).to.equal(v);
      expect(field(`dec-${name}`, "consumed")).to.equal(data.length.toString());
      expect(field(`enc-${name}`, "data"), name).to.equal(data.toString("hex"));
      const back = decodePsr1V1TransitionData(
        fromHex(field(`enc-${name}`, "data"))
      );
      expect(decodedFields(back.args)).to.deep.equal(want);
      expect(back.trailingBytes).to.equal(0);
    }
    // The core mapping, and CR-4: the root-index COUNT is checked before the bound.
    expect(settleArgs.inputs.map((i) => i.nullifier)).to.deep.equal([
      rOpening.nullifier,
    ]);
    expect(settleArgs.admitLamports).to.equal(0n);
    expect(settleArgs.settleLamports).to.equal(2_000_000n);
    for (const indices of [[], [0, 0], [0, 0, 0]])
      expect(
        causeOf(() =>
          psr1V1TransitionArgsFromCore(settleCore, indices, 0n, 2_000_000n)
        ),
        `${indices.length} indices`
      ).to.equal("ROOT_INDEX_COUNT");
    expect(
      causeOf(() =>
        psr1V1TransitionArgsFromCore(depositCore, [0], 3_000_000n, 0n)
      )
    ).to.equal("ROOT_INDEX_COUNT");
    expect(
      causeOf(() => psr1V1TransitionArgsFromCore(settleCore, [0], 0n, 1n))
    ).to.equal("CORE_AMOUNT_MISMATCH");
    expect(
      causeOf(() =>
        psr1V1TransitionArgsFromCore(settleCore, [256], 0n, 2_000_000n)
      )
    ).to.equal("FIELD_RANGE");
    expect(
      causeOf(() =>
        psr1V1TransitionArgsFromCore(settleCore, "x" as never, 0n, 2_000_000n)
      )
    ).to.equal("SHAPE_OUT_OF_RANGE");
    const sparse: number[] = [];
    sparse.length = 1;
    expect(
      causeOf(() =>
        psr1V1TransitionArgsFromCore(settleCore, sparse, 0n, 2_000_000n)
      )
    ).to.equal("SHAPE_OUT_OF_RANGE");
  });

  it("AC05-b — trailing bytes are ignored identically; one short is refused; the decoder admits no semantics", () => {
    const a22 = SHAPES[2][1];
    const d22 = encodePsr1V1TransitionData(a22);
    const want = decodedFields(a22);
    for (const extra of [1, 7, 100]) {
      for (const [k, v] of Object.entries(want))
        expect(field(`trail-${extra}`, k)).to.equal(v);
      expect(field(`trail-${extra}`, "consumed")).to.equal(
        d22.length.toString()
      );
      const ts2 = decodePsr1V1TransitionData(
        Buffer.concat([d22, bytesOf(`trail${extra}`, extra)])
      );
      expect(ts2.consumedBytes).to.equal(d22.length);
      expect(ts2.trailingBytes).to.equal(extra);
      expect(decodedFields(ts2.args)).to.deep.equal(want);
    }
    expect(refusedBy("short-1")).to.equal("InstructionDidNotDeserialize");
    expect(
      causeOf(() => decodePsr1V1TransitionData(d22.subarray(0, d22.length - 1)))
    ).to.equal("DATA_TOO_SHORT");
    expect(
      causeOf(() =>
        decodePsr1V1TransitionData(
          Buffer.concat([Buffer.alloc(8), d22.subarray(8)])
        )
      )
    ).to.equal("DISCRIMINATOR_MISMATCH");

    // CR-13: like Anchor's `deserialize`, the decoder reads unreduced 32-byte fields
    // (r, r + 1, 2^256 − 1) and Borsh counts of three, carrying every value as read.
    const ts3 = decodePsr1V1TransitionData(SEMANTIC_DATA);
    expect(ts3.consumedBytes).to.equal(SEMANTIC_DATA.length);
    expect(ts3.trailingBytes).to.equal(0);
    expect(ts3.args.ephemeralPublic).to.equal(R);
    expect(
      ts3.args.inputs.map((i) => [i.rootIndex, i.nullifier])
    ).to.deep.equal([
      [0, R],
      [200, U256_MAX],
      [255, 5n],
    ]);
    expect(ts3.args.outputs.length).to.equal(3);
    expect(ts3.args.outputs[0].commitment).to.equal(R);
    expect(ts3.args.outputs[0].payload.slice(0, 2)).to.deep.equal([
      R + 1n,
      U256_MAX,
    ]);
    expect(ts3.args.outputs[1].commitment).to.equal(U256_MAX);
    for (const [k, v] of Object.entries(decodedFields(ts3.args)))
      expect(field("dec-semantic", k), `semantic.${k}`).to.equal(v);
    expect(field("dec-semantic", "consumed")).to.equal(
      SEMANTIC_DATA.length.toString()
    );
    // …while the ENCODER keeps every restriction (a canonical base, then one fault each).
    const base = synthArgs("ac05b:base", 2, 2, 1n, 1n);
    expect(encodePsr1V1TransitionData(base).length).to.equal(208 + 66 + 448);
    const encodeCause = (patch: Partial<Psr1V1TransitionArgs>): string =>
      refusalOf(
        () => encodePsr1V1TransitionData({ ...base, ...patch }),
        Psr1InstructionRefusal
      ).cause;
    const in0 = base.inputs[0];
    const out0 = base.outputs[0];
    expect(encodeCause({ inputs: [...base.inputs, in0] })).to.equal(
      "SHAPE_OUT_OF_RANGE"
    );
    expect(encodeCause({ outputs: [...base.outputs, out0] })).to.equal(
      "SHAPE_OUT_OF_RANGE"
    );
    expect(encodeCause({ ephemeralPublic: R })).to.equal("NON_CANONICAL_FR");
    expect(encodeCause({ inputs: [{ ...in0, nullifier: U256_MAX }] })).to.equal(
      "NON_CANONICAL_FR"
    );
    expect(encodeCause({ outputs: [{ ...out0, commitment: R }] })).to.equal(
      "NON_CANONICAL_FR"
    );
    expect(
      encodeCause({
        outputs: [{ ...out0, payload: [R, ...out0.payload.slice(1)] }],
      })
    ).to.equal("NON_CANONICAL_FR");
    expect(encodeCause({ inputs: [{ ...in0, rootIndex: 256 }] })).to.equal(
      "FIELD_RANGE"
    );
    expect(encodeCause({ wLo: 1n << 64n })).to.equal("FIELD_RANGE");
    expect(encodeCause({ proofA: Buffer.alloc(31) })).to.equal("FIELD_RANGE");
    expect(
      encodeCause({ outputs: [{ ...out0, payload: out0.payload.slice(1) }] })
    ).to.equal("FIELD_RANGE");
  });

  it("AC05-c — TS metas equal Rust to_account_metas for every presence combination", () => {
    // IDL order and flags (B12C §14.2): payer w+s, config r, dest w, src1/src2 r,
    // nf1/nf2 w, record w, registration w, depositor w+s, recipient w, System r.
    const FLAGS: [boolean, boolean][] = [
      [true, true],
      [false, false],
      [true, false],
      [false, false],
      [false, false],
      [true, false],
      [true, false],
      [true, false],
      [true, false],
      [true, true],
      [true, false],
      [false, false],
    ];
    const cases = metaCases();
    expect(cases.length).to.equal(15);
    const patterns = new Set<string>();
    for (const [name, a, acc] of cases) {
      const metas = psr1V1TransitionAccountMetas(DEP_A, a, acc);
      expect(metas.length).to.equal(12);
      expect(metasText(metas), name).to.equal(field(`metas-${name}`, "metas"));
      const nIn = a.inputs.length;
      const admit = a.admitLamports > 0n;
      const settle = a.settleLamports > 0n;
      const present = [
        true,
        true,
        true,
        nIn >= 1,
        nIn === 2,
        nIn >= 1,
        nIn === 2,
        true,
        admit || settle,
        admit,
        settle,
        true,
      ];
      patterns.add(present.map(Number).join(""));
      metas.forEach((m, i) => {
        if (present[i])
          expect(
            [m.pubkey.equals(PROGRAM_ID), m.isWritable, m.isSigner],
            `${name}[${i}] present`
          ).to.deep.equal([false, ...FLAGS[i]]);
        else
          expect(
            [m.pubkey.equals(PROGRAM_ID), m.isWritable, m.isSigner],
            `${name}[${i}] absent = program id, read-only, non-signer`
          ).to.deep.equal([true, false, false]);
      });
    }
    // n_in ∈ {0, 1, 2} × {inactive, admit, settle, both}: twelve distinct patterns.
    expect(patterns.size).to.equal(12);
    // CR-4: the source COUNT is checked before the bound, for a one-input args.
    const acc = {
      payer: P_R,
      destinationShardId: 1n,
      depositor: null,
      recipient: R_SOL,
    };
    for (const ids of [[], [1n, 2n], [1n, 2n, 3n]])
      expect(
        causeOf(() =>
          psr1V1TransitionAccountMetas(DEP_A, settleArgs, {
            ...acc,
            sourceShardIds: ids,
          })
        ),
        `${ids.length} sources`
      ).to.equal("ACCOUNT_PRESENCE");
    expect(
      causeOf(() =>
        psr1V1TransitionAccountMetas(DEP_A, settleArgs, {
          ...acc,
          sourceShardIds: [1n],
          depositor: C_KEY,
        })
      )
    ).to.equal("ACCOUNT_PRESENCE");
    expect(
      causeOf(() =>
        psr1V1TransitionAccountMetas(DEP_A, settleArgs, {
          ...acc,
          sourceShardIds: [1n],
          recipient: null,
        })
      )
    ).to.equal("ACCOUNT_PRESENCE");
  });

  it("AC05-d — provisioning data and metas agree with Rust", () => {
    const shard1 = buildPsr1V1InitShardInstruction(DEP_A, ADMIN, 1n);
    expect(hexOf(shard1.data)).to.equal(field("prov-shard1", "data"));
    expect(
      hexOf(buildPsr1V1InitShardInstruction(DEP_A, ADMIN, U64_MAX).data)
    ).to.equal(field("prov-shardmax", "data"));
    const domain = buildPsr1V1InitDomainInstruction(DEP_A, ADMIN);
    expect(hexOf(domain.data)).to.equal(field("prov-domain", "data"));
    const on = buildPsr1V1SetDomainActiveInstruction(DEP_A, ADMIN, true);
    expect(hexOf(on.data)).to.equal(field("prov-active1", "data"));
    expect(
      hexOf(buildPsr1V1SetDomainActiveInstruction(DEP_A, ADMIN, false).data)
    ).to.equal(field("prov-active0", "data"));
    expect(metasText(shard1.keys)).to.equal(field("metas-init-shard", "metas"));
    expect(metasText(domain.keys)).to.equal(
      field("metas-init-domain", "metas")
    );
    expect(metasText(on.keys)).to.equal(field("metas-set-active", "metas"));
    expect(
      causeOf(() =>
        buildPsr1V1SetDomainActiveInstruction(DEP_A, ADMIN, 1 as never)
      )
    ).to.equal("FIELD_RANGE");
  });

  it("AC05-e — non-vacuity: an encoder that swaps w_lo and w_hi is caught by the Rust decode comparison", () => {
    const a = SHAPES[2][1];
    expect(a.wLo).to.not.equal(a.wHi);
    const want = decodedFields(a);
    // Control: the real encoder's bytes decode in Rust to exactly the arguments.
    for (const [k, v] of Object.entries(want))
      expect(field("dec-s22", k), k).to.equal(v);
    // Mutant: its bytes decode in Rust to a different window — the comparison fails.
    expect(encodeWithWindowSwapped(a).toString("hex")).to.not.equal(
      encodePsr1V1TransitionData(a).toString("hex")
    );
    const differing = Object.entries(want)
      .filter(([k, v]) => field("dec-wswap", k) !== v)
      .map(([k]) => k);
    expect(differing).to.deep.equal(["w_lo", "w_hi"]);
    expect(field("dec-wswap", "w_lo")).to.equal(a.wHi.toString());
    expect(field("dec-wswap", "w_hi")).to.equal(a.wLo.toString());
  });

  // ── AC-06 ──────────────────────────────────────────────────────────────────

  it("AC06-a — the program-side statement equals the core and Rust ASSEMBLE for deposit, settle and reshape", () => {
    const rows: [
      string,
      Psr1SubmissionCore,
      Psr1V1TransitionArgs,
      Psr1V1ProgramSideContext
    ][] = [
      ["asm-deposit", depositCore, depositArgs, depositCtx],
      ["asm-settle", settleCore, settleArgs, settleCtx],
      ["asm-reshape", reshapeCore, reshapeArgs, reshapeCtx],
    ];
    for (const [id, core, args, ctx] of rows) {
      const st = psr1V1ProgramSideStatement(args, ctx);
      expect(st.leaves, id).to.deep.equal(core.leaves);
      expect(st.bind, id).to.equal(core.bind);
      assertPsr1V1PresubmissionBind(core, st);
      expect(leavesOf(id), id).to.deep.equal(core.leaves.map(hex32));
      expect(field(id, "bind"), id).to.equal(hex32(core.bind));
      expect(field(id, "b17"), id).to.equal(hex32(st.b17));
      expect(field(id, "b18"), id).to.equal(hex32(st.b18));
    }
  });

  it("AC06-b — wrong recipient, shard, root value, chain and deployment are each caught before signing", () => {
    const base = psr1V1ProgramSideStatement(settleArgs, settleCtx);
    assertPsr1V1PresubmissionBind(settleCore, base);
    const mismatch = (
      args: Psr1V1TransitionArgs,
      ctx: Psr1V1ProgramSideContext
    ): Psr1TransitionIntentRefusal =>
      refusalOf(
        () =>
          assertPsr1V1PresubmissionBind(
            settleCore,
            psr1V1ProgramSideStatement(args, ctx)
          ),
        Psr1TransitionIntentRefusal
      );
    const mutations: [
      string,
      Psr1V1TransitionArgs,
      Psr1V1ProgramSideContext,
      number
    ][] = [
      ["asm-m1", settleArgs, ctxM1, 25],
      ["asm-m2", settleArgs, ctxM2, 19],
      ["asm-m3", argsM3, settleCtx, 6],
      ["asm-m4", settleArgs, ctxM4, 3],
    ];
    for (const [id, args, ctx, leaf] of mutations) {
      const r = mismatch(args, ctx);
      expect(r.cause, id).to.equal("PRESUBMISSION_BIND_MISMATCH");
      expect(r.leafIndex, id).to.equal(leaf);
      const ts2 = psr1V1ProgramSideStatement(args, ctx);
      expect(field(id, "bind"), id).to.not.equal(hex32(settleCore.bind));
      expect(leavesOf(id), id).to.deep.equal(ts2.leaves.map(hex32));
      expect(field(id, "bind"), id).to.equal(hex32(ts2.bind));
    }
    expect(
      psr1V1ProgramSideStatement(settleArgs, ctxM1).leaves[26]
    ).to.not.equal(base.leaves[26]);
    // M5 — the wrong deployment, which the Rust grammar does not carry.
    expect(field("asm-settle", "bind")).to.equal(hex32(settleCore.bind));
    expect(leavesOf("asm-settle")[2]).to.equal(field("deploy", "b03"));
    const ctxM5 = { ...settleCtx, deployment: DEP_B };
    const m5 = psr1V1ProgramSideStatement(settleArgs, ctxM5);
    expect(hex32(m5.leaves[2])).to.not.equal(leavesOf("asm-settle")[2]);
    expect(m5.leaves[2]).to.equal(DEP_B.b03);
    expect(m5.leaves[25]).to.not.equal(base.leaves[25]);
    expect(m5.leaves[26]).to.not.equal(base.leaves[26]);
    expect(m5.bind).to.not.equal(settleCore.bind);
    const r5 = mismatch(settleArgs, ctxM5);
    expect(r5.cause).to.equal("PRESUBMISSION_BIND_MISMATCH");
    expect(r5.leafIndex).to.equal(2);

    // CR-5: malformed deployment KEY VALUES are SCHEMA_WRONG_TYPE, never a TypeError.
    let toBytesCalls = 0;
    const throwing = {
      toBytes: () => {
        toBytesCalls += 1;
        throw new Error("boom");
      },
    };
    const short = { toBytes: () => new Uint8Array(31) };
    for (const key of ["programId", "configAddress", "registrationAddress"])
      for (const [what, value] of [
        ["null", null],
        ["a plain object", {}],
        ["a throwing toBytes", throwing],
        ["a 31-byte toBytes", short],
      ] as [string, unknown][]) {
        const bad = { ...DEP_A, [key]: value } as unknown as Psr1V1Deployment;
        const r = refusalOf(
          () =>
            psr1V1ProgramSideStatement(settleArgs, {
              ...settleCtx,
              deployment: bad,
            }),
          Psr1TransitionIntentRefusal
        );
        expect(r.cause, `${key}: ${what}`).to.equal("SCHEMA_WRONG_TYPE");
        expect(r.message).to.not.include("boom");
      }
    expect(toBytesCalls).to.equal(3);
    // A deployment whose fields were not derived from its own program id is refused.
    const mixed = { ...DEP_A, registrationAddress: DEP_B.registrationAddress };
    expect(
      causeOf(() =>
        psr1V1ProgramSideStatement(settleArgs, {
          ...settleCtx,
          deployment: mixed,
        })
      )
    ).to.equal("SCHEMA_WRONG_TYPE");

    // IR-02: the `toBytes` LOOKUP is inside the typed admission. A throwing accessor on each
    // key field is SCHEMA_WRONG_TYPE with a value-free message at every entry point that
    // admits a deployment, and the accessor is read exactly once.
    const depositInput = (
      deployment: Psr1V1Deployment
    ): Parameters<typeof psr1V1AssembleTransitionIntent>[0] => ({
      deployment,
      chainId: 1n,
      destinationShardId: 1n,
      ownerSecret: 0n,
      inputs: [],
      outputs: [
        {
          recipientOwn: OWN_R,
          g0: 1_000_000n,
          tau1: 5_000n,
          delta1: 2_000_000n,
          tau2: 0n,
          delta2: 0n,
        },
      ],
      effect: {
        admit: { lamports: 3_000_000n, depositor: C_KEY.toBytes() },
        settle: null,
      },
      wLo: 100n,
      wHi: 1_000n,
    });
    const genuine = psr1V1AssembleTransitionIntent(depositInput(DEP_A));
    expect(genuine).to.deep.equal(depositIntent);
    const entryPoints: [string, string, (dep: Psr1V1Deployment) => unknown][] =
      [
        [
          "assemble",
          "deployment",
          (dep) => psr1V1AssembleTransitionIntent(depositInput(dep)),
        ],
        [
          "effect material",
          "deployment",
          (dep) => psr1V1EffectMaterial(dep, { admit: null, settle: null }),
        ],
        [
          "program-side statement",
          "context.deployment",
          (dep) =>
            psr1V1ProgramSideStatement(settleArgs, {
              ...settleCtx,
              deployment: dep,
            }),
        ],
      ];
    for (const key of ["programId", "configAddress", "registrationAddress"])
      for (const [entry, what, call] of entryPoints) {
        let reads = 0;
        const accessor = {
          get toBytes(): unknown {
            reads += 1;
            throw new Error("accessor sentinel");
          },
        };
        const r = refusalOf(
          () =>
            call({ ...DEP_A, [key]: accessor } as unknown as Psr1V1Deployment),
          Psr1TransitionIntentRefusal
        );
        expect(r.cause, `${entry} ${key}`).to.equal("SCHEMA_WRONG_TYPE");
        expect(r.message, `${entry} ${key}`).to.equal(
          `SCHEMA_WRONG_TYPE: ${what}.${key} is not a 32-byte public key`
        );
        expect(reads, `${entry} ${key}: one lookup`).to.equal(1);
      }

    // Positive controls: a genuine key VALUE is read through one lookup and one call bound
    // to the key object, and assembles exactly as the genuine deployment does.
    interface KeyProbe {
      lookups: number;
      calls: number;
      receivers: unknown[];
    }
    const probeKey = (key: PublicKey): [object, KeyProbe] => {
      const seen: KeyProbe = { lookups: 0, calls: 0, receivers: [] };
      const probe = {
        get toBytes(): unknown {
          seen.lookups += 1;
          return function (this: unknown): Uint8Array {
            seen.calls += 1;
            seen.receivers.push(this);
            return Uint8Array.from(key.toBytes());
          };
        },
      };
      return [probe, seen];
    };
    for (const key of ["configAddress", "registrationAddress"] as const) {
      const [probe, seen] = probeKey(DEP_A[key]);
      expect(
        psr1V1AssembleTransitionIntent(
          depositInput({
            ...DEP_A,
            [key]: probe,
          } as unknown as Psr1V1Deployment)
        ),
        key
      ).to.deep.equal(genuine);
      expect([seen.lookups, seen.calls], key).to.deep.equal([1, 1]);
      expect(seen.receivers[0] === probe, `${key} receiver`).to.equal(true);
    }
    // The program id is also re-derived by the deployment module through its own PublicKey
    // calls; admission adds exactly one lookup and one bound call to those.
    const countedProgramId = (): [PublicKey, KeyProbe] => {
      const pk = new PublicKey(PROGRAM_ID.toBytes());
      const seen: KeyProbe = { lookups: 0, calls: 0, receivers: [] };
      Object.defineProperty(pk, "toBytes", {
        get(): unknown {
          seen.lookups += 1;
          return function (this: unknown): Uint8Array {
            seen.calls += 1;
            seen.receivers.push(this);
            return PublicKey.prototype.toBytes.call(this as PublicKey);
          };
        },
      });
      return [pk, seen];
    };
    const [derivedOnlyKey, derivedOnly] = countedProgramId();
    psr1V1Deployment(derivedOnlyKey);
    const [admittedKey, admitted] = countedProgramId();
    expect(
      psr1V1AssembleTransitionIntent(
        depositInput({ ...DEP_A, programId: admittedKey })
      )
    ).to.deep.equal(genuine);
    expect([admitted.lookups, admitted.calls]).to.deep.equal([
      derivedOnly.lookups + 1,
      derivedOnly.calls + 1,
    ]);
    expect(admitted.receivers.every((r) => r === admittedKey)).to.equal(true);
  });

  // ── AC-07 ──────────────────────────────────────────────────────────────────

  const recordAddress7 = (): PublicKey =>
    psr1V1PublicationRecordAddress(
      PROGRAM_ID,
      psr1V1TransitionId(DEP_A.b03, frOf("ac07:E"))
    ).address;

  it("AC07-a — Rust-serialized record, frontier, registration, marker and event decode in TS to their inputs", () => {
    const p = (label: string): bigint[] =>
      Array.from({ length: 6 }, (_, k) => frOf(`${label}:${k}`));
    const recs: [string, bigint[][]][] = [
      ["rec-n0", []],
      ["rec-n1", [p("ac07:p1")]],
      ["rec-n2", [p("ac07:p1"), p("ac07:p2")]],
    ];
    for (const [id, payloads] of recs) {
      const bytes = fromHex(field(id, "bytes"));
      expect(bytes.length).to.equal(52 + 192 * payloads.length);
      const d = decodePsr1V1PublicationRecord(
        PROGRAM_ID,
        snapshot(recordAddress7(), bytes)
      );
      expect(d.version).to.equal(ID_PSR1_RELATION_ENCODING_VERSION_V1);
      expect(d.ephemeralPublic).to.equal(frOf("ac07:E"));
      expect(d.payloads).to.deep.equal(payloads);
    }
    for (const name of ["e0", "e1", "e2", "e33"]) {
      const f = decodePsr1V1ShardFrontier(
        PROGRAM_ID,
        snapshot(
          psr1V1ShardFrontierAddress(PROGRAM_ID, 5n).address,
          fromHex(field(`ac12-${name}`, "bytes"))
        )
      );
      const tree = new Psr1V1CommitmentTree();
      const roots: bigint[] = [];
      for (const b of AC12_BATCHES[name]) {
        b.forEach((c) => tree.append(c));
        if (b.length > 0) roots.push(tree.root());
      }
      expect(f.shardId).to.equal(5n);
      expect(f.bump).to.equal(psr1V1ShardFrontierAddress(PROGRAM_ID, 5n).bump);
      expect(f.nextAppendIndex).to.equal(tree.nextAppendIndex);
      expect(f.levels).to.deep.equal(tree.frontierLevels().map((l) => l ?? 0n));
      expect(f.ringNext).to.equal(roots.length % 32);
      for (let k = 0; k < 32; k += 1)
        expect(
          f.ringEntries[(f.ringNext - 1 - k + 64) % 32],
          `${name} ring ${k}`
        ).to.equal(k < roots.length ? roots[roots.length - 1 - k] : 0n);
    }
    const regAddr = DEP_A.registrationAddress;
    for (const [name, active, liability] of [
      ["a0", true, 0n],
      ["amax", true, U64_MAX],
      ["i0", false, 0n],
      ["imax", false, U64_MAX],
    ] as [string, boolean, bigint][]) {
      const d = decodePsr1V1DomainRegistration(
        PROGRAM_ID,
        snapshot(regAddr, fromHex(field(`reg-${name}`, "bytes")))
      );
      expect(d).to.deep.equal({
        domainId: 1n,
        interfaceIdentity: B16,
        active,
        liability,
        bump: psr1V1DomainRegistrationAddress(PROGRAM_ID).bump,
      });
    }
    const marker = fromHex(field("marker", "bytes"));
    expect(marker.length).to.equal(8);
    expect(
      decodePsr1V1NullifierMarker(PROGRAM_ID, snapshot(PROGRAM_ID, marker))
    ).to.equal(true);
    expect(
      decodePsr1V1TransitionAcceptedEvent(fromHex(field("ev-root", "bytes")))
    ).to.deep.equal({
      destinationShardId: 1n,
      firstLeafIndex: 0,
      insertedCount: 1,
      postRoot: noteRoot,
      admitLamports: 3_000_000n,
      settleLamports: 0n,
    });
    expect(
      decodePsr1V1TransitionAcceptedEvent(fromHex(field("ev-none", "bytes")))
    ).to.deep.equal({
      destinationShardId: 2n,
      firstLeafIndex: 4,
      insertedCount: 0,
      postRoot: null,
      admitLamports: 0n,
      settleLamports: 9n,
    });
  });

  it("AC07-b — wrong discriminator, owner, length, bool, version, field and lamports are refused", () => {
    const decodeCause = (fn: () => unknown): string =>
      refusalOf(fn, Psr1AccountDecodeRefusal).cause;
    const edit = (
      bytes: Uint8Array,
      f: (b: Buffer) => Buffer | undefined
    ): Uint8Array => {
      const b = Buffer.from(bytes);
      const replaced = f(b);
      return Uint8Array.from(replaced === undefined ? b : replaced);
    };
    const flipDisc = (b: Buffer): undefined => {
      b[0] ^= 1;
      return undefined;
    };
    const plusOne = (b: Buffer): Buffer => Buffer.concat([b, Buffer.alloc(1)]);
    const minusOne = (b: Buffer): Buffer => b.subarray(0, b.length - 1);

    // The record.
    const addr = recordAddress7();
    const rec = fromHex(field("rec-n1", "bytes"));
    const record = (
      data: Uint8Array,
      owner: PublicKey | Uint8Array = PROGRAM_ID
    ) =>
      decodeCause(() =>
        decodePsr1V1PublicationRecord(PROGRAM_ID, snapshot(addr, data, owner))
      );
    expect(record(edit(rec, flipDisc))).to.equal("WRONG_DISCRIMINATOR");
    expect(record(rec, new Uint8Array(32))).to.equal("WRONG_OWNER");
    expect(record(edit(rec, plusOne))).to.equal("WRONG_LENGTH");
    expect(record(edit(rec, minusOne))).to.equal("WRONG_LENGTH");
    expect(record(edit(rec, (b) => void b.writeBigUInt64LE(3n, 8)))).to.equal(
      "VERSION_MISMATCH"
    );
    expect(record(edit(rec, (b) => void be32(R).copy(b, 52)))).to.equal(
      "NON_CANONICAL_FIELD"
    );
    expect(record(edit(rec, (b) => void b.writeUInt32LE(3, 48)))).to.equal(
      "PAYLOAD_COUNT"
    );

    // The frontier.
    const fAddr = psr1V1ShardFrontierAddress(PROGRAM_ID, 5n).address;
    const fr = fromHex(field("ac12-e2", "bytes"));
    const frontier = (
      data: Uint8Array,
      owner: PublicKey | Uint8Array = PROGRAM_ID
    ) =>
      decodeCause(() =>
        decodePsr1V1ShardFrontier(PROGRAM_ID, snapshot(fAddr, data, owner))
      );
    expect(frontier(edit(fr, flipDisc))).to.equal("WRONG_DISCRIMINATOR");
    expect(frontier(fr, otherProgram)).to.equal("WRONG_OWNER");
    expect(frontier(edit(fr, plusOne))).to.equal("WRONG_LENGTH");
    expect(frontier(edit(fr, minusOne))).to.equal("WRONG_LENGTH");
    expect(
      frontier(edit(fr, (b) => void be32(R).copy(b, 21 + 32 * 19)))
    ).to.equal("NON_CANONICAL_FIELD");

    // The registration.
    const rg = fromHex(field("reg-a0", "bytes"));
    const registration = (data: Uint8Array) =>
      decodeCause(() =>
        decodePsr1V1DomainRegistration(
          PROGRAM_ID,
          snapshot(DEP_A.registrationAddress, data)
        )
      );
    expect(registration(edit(rg, flipDisc))).to.equal("WRONG_DISCRIMINATOR");
    expect(registration(edit(rg, plusOne))).to.equal("WRONG_LENGTH");
    expect(registration(edit(rg, minusOne))).to.equal("WRONG_LENGTH");
    expect(registration(edit(rg, (b) => void (b[48] = 2)))).to.equal(
      "INVALID_BOOL"
    );
    expect(registration(edit(rg, (b) => void be32(R).copy(b, 16)))).to.equal(
      "NON_CANONICAL_FIELD"
    );

    // The marker.
    const mk = fromHex(field("marker", "bytes"));
    const marker = (data: Uint8Array) =>
      decodeCause(() =>
        decodePsr1V1NullifierMarker(PROGRAM_ID, snapshot(PROGRAM_ID, data))
      );
    expect(marker(edit(mk, flipDisc))).to.equal("WRONG_DISCRIMINATOR");
    expect(marker(edit(mk, plusOne))).to.equal("WRONG_LENGTH");
    expect(marker(edit(mk, minusOne))).to.equal("WRONG_LENGTH");

    // The event.
    const ev = fromHex(field("ev-root", "bytes"));
    const event = (data: Uint8Array) =>
      decodeCause(() => decodePsr1V1TransitionAcceptedEvent(data));
    expect(event(edit(ev, flipDisc))).to.equal("WRONG_DISCRIMINATOR");
    expect(event(edit(ev, plusOne))).to.equal("WRONG_LENGTH");
    expect(event(edit(ev, minusOne))).to.equal("WRONG_LENGTH");
    expect(event(edit(ev, (b) => void (b[21] = 2)))).to.equal("INVALID_BOOL");
    expect(event(edit(ev, (b) => void be32(R).copy(b, 22)))).to.equal(
      "NON_CANONICAL_FIELD"
    );

    // The config head.
    expect(
      decodeCause(() =>
        decodePsr1V1VerifierConfigHead(
          PROGRAM_ID,
          snapshot(DEP_A.configAddress, configImage(1n, 2))
        )
      )
    ).to.equal("INVALID_BOOL");

    // CR-3: lamports are validated centrally — a u64, never clamped or coerced.
    const withLamports = (l: unknown): Psr1AccountSnapshot => ({
      ...snapshot(addr, rec),
      lamports: l as bigint,
    });
    const prefund = (l: unknown): Psr1AccountSnapshot => ({
      ...withLamports(l),
      owner: new Uint8Array(32),
      data: new Uint8Array(0),
    });
    for (const [what, l] of [
      ["-1", -1n],
      ["2^64", 1n << 64n],
      ["a number", 5],
    ] as [string, unknown][]) {
      expect(
        decodeCause(() =>
          decodePsr1V1PublicationRecord(PROGRAM_ID, withLamports(l))
        ),
        what
      ).to.equal("NON_CANONICAL_FIELD");
      expect(
        decodeCause(() =>
          classifyPsr1V1PublicationAccount(PROGRAM_ID, prefund(l))
        ),
        `prefund ${what}`
      ).to.equal("NON_CANONICAL_FIELD");
    }
    expect(
      decodePsr1V1PublicationRecord(PROGRAM_ID, withLamports(U64_MAX)).version
    ).to.equal(ID_PSR1_RELATION_ENCODING_VERSION_V1);
    expect(
      classifyPsr1V1PublicationAccount(PROGRAM_ID, prefund(0n))
    ).to.deep.equal({ kind: "SYSTEM_PREFUND", lamports: 0n });
    expect(
      classifyPsr1V1PublicationAccount(PROGRAM_ID, prefund(U64_MAX))
    ).to.deep.equal({ kind: "SYSTEM_PREFUND", lamports: U64_MAX });
    expect(
      decodePsr1V1PublicationRecord(PROGRAM_ID, withLamports(0n)).version
    ).to.equal(ID_PSR1_RELATION_ENCODING_VERSION_V1);

    // IR-01: the snapshot is CLOSED and admitted once. The review's changing-lamports
    // getter is refused before it is ever read, on the decoder and the classification path.
    let reads = 0;
    const changing = {
      address: new Uint8Array(32),
      owner: new Uint8Array(32),
      executable: false,
      data: new Uint8Array(),
      get lamports(): bigint {
        reads += 1;
        return reads <= 3 ? 1n : -1n;
      },
    };
    expect(
      decodeCause(() => classifyPsr1V1PublicationAccount(PROGRAM_ID, changing))
    ).to.equal("NON_CANONICAL_FIELD");
    expect(
      decodeCause(() => decodePsr1V1PublicationRecord(PROGRAM_ID, changing))
    ).to.equal("NON_CANONICAL_FIELD");
    expect(reads).to.equal(0);

    // A missing, inherited-only or accessor-backed field is refused with that field's
    // cause; no accessor is invoked.
    const valid = (): Psr1AccountSnapshot => snapshot(addr, rec);
    const paths: [string, (s: Psr1AccountSnapshot) => unknown][] = [
      ["decode", (s) => decodePsr1V1PublicationRecord(PROGRAM_ID, s)],
      ["classify", (s) => classifyPsr1V1PublicationAccount(PROGRAM_ID, s)],
    ];
    let accessorReads = 0;
    for (const [field, cause] of [
      ["address", "WRONG_ADDRESS"],
      ["owner", "WRONG_OWNER"],
      ["lamports", "NON_CANONICAL_FIELD"],
      ["executable", "INVALID_BOOL"],
      ["data", "WRONG_LENGTH"],
    ] as [keyof Psr1AccountSnapshot, string][]) {
      const { [field]: value, ...rest } = valid();
      const inherited = Object.assign(Object.create({ [field]: value }), rest);
      const accessor: Record<string, unknown> = { ...rest };
      Object.defineProperty(accessor, field, {
        enumerable: true,
        get: () => {
          accessorReads += 1;
          return value;
        },
      });
      for (const [shape, s] of [
        ["missing", rest],
        ["inherited", inherited],
        ["accessor", accessor],
      ] as [string, unknown][])
        for (const [p, run] of paths)
          expect(
            decodeCause(() => run(s as Psr1AccountSnapshot)),
            `${p} ${shape} ${field}`
          ).to.equal(cause);
    }
    expect(accessorReads).to.equal(0);

    // Any own key beyond the five — a witness, a symbol, a non-enumerable key — is refused,
    // by every decoder that admits a snapshot and by classification.
    const decoders: [
      string,
      Psr1AccountSnapshot,
      (s: Psr1AccountSnapshot) => unknown
    ][] = [
      ["record", valid(), (s) => decodePsr1V1PublicationRecord(PROGRAM_ID, s)],
      [
        "classify",
        valid(),
        (s) => classifyPsr1V1PublicationAccount(PROGRAM_ID, s),
      ],
      [
        "frontier",
        snapshot(fAddr, fr),
        (s) => decodePsr1V1ShardFrontier(PROGRAM_ID, s),
      ],
      [
        "registration",
        snapshot(DEP_A.registrationAddress, rg),
        (s) => decodePsr1V1DomainRegistration(PROGRAM_ID, s),
      ],
      [
        "marker",
        snapshot(PROGRAM_ID, mk),
        (s) => decodePsr1V1NullifierMarker(PROGRAM_ID, s),
      ],
      [
        "config",
        snapshot(DEP_A.configAddress, configImage(7n, 1)),
        (s) => decodePsr1V1VerifierConfigHead(PROGRAM_ID, s),
      ],
    ];
    for (const [name, s, run] of decoders) {
      run(s);
      for (const [what, extended] of [
        ["a witness key", { ...s, witness: 1n }],
        ["a symbol key", { ...s, [Symbol("extra")]: 1 }],
        [
          "a non-enumerable key",
          Object.defineProperty({ ...s }, "secret", { value: 1n }),
        ],
      ] as [string, Psr1AccountSnapshot][])
        expect(
          decodeCause(() => run(extended)),
          `${name}: ${what}`
        ).to.equal("NON_CANONICAL_FIELD");
    }

    // No caller hook runs: own iterator, copy methods and `length` on the byte views are never
    // invoked, a proxied snapshot is inspected once and never read through `get`, and the
    // results equal the plain snapshot's.
    const plainRecord = decodePsr1V1PublicationRecord(PROGRAM_ID, valid());
    let hookCalls = 0;
    const hooked = valid();
    for (const view of [hooked.address, hooked.owner, hooked.data]) {
      for (const name of [
        Symbol.iterator,
        "subarray",
        "slice",
        "every",
        "values",
        "forEach",
      ] as (string | symbol)[])
        Object.defineProperty(view, name, {
          value: () => {
            hookCalls += 1;
            throw new Error("hook sentinel");
          },
        });
      Object.defineProperty(view, "length", {
        get: () => {
          hookCalls += 1;
          return 0;
        },
      });
    }
    expect(decodePsr1V1PublicationRecord(PROGRAM_ID, hooked)).to.deep.equal(
      plainRecord
    );
    expect(classifyPsr1V1PublicationAccount(PROGRAM_ID, hooked)).to.deep.equal({
      kind: "RECORD",
      record: plainRecord,
    });
    expect(hookCalls).to.equal(0);
    const traps = { get: 0, has: 0, ownKeys: 0, getOwnPropertyDescriptor: 0 };
    const proxied = new Proxy(valid(), {
      get: (t, k, r) => {
        traps.get += 1;
        return Reflect.get(t, k, r);
      },
      has: (t, k) => {
        traps.has += 1;
        return Reflect.has(t, k);
      },
      ownKeys: (t) => {
        traps.ownKeys += 1;
        return Reflect.ownKeys(t);
      },
      getOwnPropertyDescriptor: (t, k) => {
        traps.getOwnPropertyDescriptor += 1;
        return Reflect.getOwnPropertyDescriptor(t, k);
      },
    });
    expect(decodePsr1V1PublicationRecord(PROGRAM_ID, proxied)).to.deep.equal(
      plainRecord
    );
    expect(traps).to.deep.equal({
      get: 0,
      has: 0,
      ownKeys: 1,
      getOwnPropertyDescriptor: 5,
    });
    const uninspectable = new Proxy(valid(), {
      ownKeys: () => {
        throw new Error("trap sentinel");
      },
    });
    const ri = refusalOf(
      () => decodePsr1V1PublicationRecord(PROGRAM_ID, uninspectable),
      Psr1AccountDecodeRefusal
    );
    expect(ri.cause).to.equal("WRONG_ADDRESS");
    expect(ri.message).to.not.include("sentinel");

    // Ordinary Uint8Array and Buffer views decode and classify through the same admission.
    const asBuffers = (s: Psr1AccountSnapshot): Psr1AccountSnapshot => ({
      ...s,
      address: Buffer.from(s.address),
      owner: Buffer.from(s.owner),
      data: Buffer.from(s.data),
    });
    for (const [name, s, run] of decoders)
      expect(run(asBuffers(s)), `${name} from Buffers`).to.deep.equal(run(s));
    expect(classifyPsr1V1PublicationAccount(PROGRAM_ID, null)).to.deep.equal({
      kind: "ABSENT",
    });
    expect(
      classifyPsr1V1PublicationAccount(PROGRAM_ID, asBuffers(prefund(5n)))
    ).to.deep.equal({ kind: "SYSTEM_PREFUND", lamports: 5n });
    for (const [detail, s] of [
      ["EXECUTABLE", { ...valid(), executable: true }],
      ["SYSTEM_OWNED_WITH_DATA", { ...prefund(5n), data: new Uint8Array(1) }],
      ["FOREIGN_OWNER", snapshot(addr, rec, otherProgram)],
      ["PROGRAM_OWNED_MALFORMED", snapshot(addr, edit(rec, flipDisc))],
    ] as [string, Psr1AccountSnapshot][])
      expect(
        classifyPsr1V1PublicationAccount(PROGRAM_ID, s),
        detail
      ).to.deep.equal({ kind: "ANOMALOUS", detail });
    expect(
      classifyPsr1V1PublicationAccount(PROGRAM_ID, asBuffers(valid()))
    ).to.deep.equal({ kind: "RECORD", record: plainRecord });

    // F-01 (focused recheck): a byte view is admitted only when its INTRINSIC element type
    // is Uint8Array, as the %TypedArray%.prototype[Symbol.toStringTag] getter reports it.
    // Any other typed array is refused with its field's cause however its prototype,
    // constructor or tag is disguised, and no element is ever narrowed into a byte. First
    // the review's exact reproduction: a Uint16Array owner of 256s on the Uint8Array
    // prototype is WRONG_OWNER, never the SYSTEM_PREFUND its narrowed zeros would make it.
    const outcomeOf = (fn: () => unknown): unknown => {
      try {
        return { returned: fn() };
      } catch (e: unknown) {
        return e instanceof Psr1AccountDecodeRefusal
          ? { refused: e.cause }
          : { raw: String(e) };
      }
    };
    const intrinsicTag = (v: unknown): unknown =>
      Object.getOwnPropertyDescriptor(
        Object.getPrototypeOf(Uint8Array.prototype),
        Symbol.toStringTag
      )?.get?.call(v);
    const reviewProgram = new PublicKey(new Uint8Array(32).fill(1));
    const forgedOwner = new Uint16Array(32).fill(256);
    Object.setPrototypeOf(forgedOwner, Uint8Array.prototype);
    expect(forgedOwner instanceof Uint8Array).to.equal(true);
    expect(forgedOwner[0]).to.equal(256);
    expect(intrinsicTag(forgedOwner)).to.equal("Uint16Array");
    const reproduction = {
      address: new Uint8Array(32),
      owner: forgedOwner,
      lamports: 7n,
      executable: false,
      data: new Uint8Array(),
    } as unknown as Psr1AccountSnapshot;
    expect(
      outcomeOf(() =>
        classifyPsr1V1PublicationAccount(reviewProgram, reproduction)
      )
    ).to.deep.equal({ refused: "WRONG_OWNER" });
    expect(
      outcomeOf(() =>
        decodePsr1V1PublicationRecord(reviewProgram, reproduction)
      )
    ).to.deep.equal({ refused: "WRONG_OWNER" });

    // The disguises: on the Uint8Array prototype, with a spoofed own Symbol.toStringTag as
    // well, or on the Buffer prototype. Each fools instanceof and constructor, the spoofed
    // tag also Object.prototype.toString; only the intrinsic getter tells the element type.
    const disguises: [string, (v: object) => object, unknown, string][] = [
      [
        "the Uint8Array prototype",
        (v) => Object.setPrototypeOf(v, Uint8Array.prototype),
        Uint8Array,
        "[object Uint16Array]",
      ],
      [
        "a spoofed Symbol.toStringTag",
        (v) =>
          Object.defineProperty(
            Object.setPrototypeOf(v, Uint8Array.prototype),
            Symbol.toStringTag,
            { value: "Uint8Array" }
          ),
        Uint8Array,
        "[object Uint8Array]",
      ],
      [
        "the Buffer prototype",
        (v) => Object.setPrototypeOf(v, Buffer.prototype),
        Buffer,
        "[object Uint16Array]",
      ],
    ];
    for (const [how, disguise, constructor, tag] of disguises) {
      const v = disguise(new Uint16Array(4));
      expect(v instanceof Uint8Array, how).to.equal(true);
      expect((v as { constructor: unknown }).constructor, how).to.equal(
        constructor
      );
      expect(Object.prototype.toString.call(v), how).to.equal(tag);
      expect(intrinsicTag(v), how).to.equal("Uint16Array");
    }
    const fieldCause: [keyof Psr1AccountSnapshot, string][] = [
      ["address", "WRONG_ADDRESS"],
      ["owner", "WRONG_OWNER"],
      ["data", "WRONG_LENGTH"],
    ];
    const replaced = (
      s: Psr1AccountSnapshot,
      f: keyof Psr1AccountSnapshot,
      v: unknown
    ): Psr1AccountSnapshot => ({ ...s, [f]: v } as Psr1AccountSnapshot);

    // Every other element type, all elements zero — each fits a byte, so no narrowing
    // reveals it — in each byte field of a System-owned zero-data snapshot.
    const otherViews: { new (n: number): object; readonly name: string }[] = [
      Uint8ClampedArray,
      Int8Array,
      Uint16Array,
      Int16Array,
      Uint32Array,
      Int32Array,
      Float32Array,
      Float64Array,
      BigInt64Array,
      BigUint64Array,
    ];
    for (const T of otherViews)
      for (const [how, disguise] of disguises)
        for (const [f, cause] of fieldCause) {
          const s = replaced(
            prefund(7n),
            f,
            disguise(new T(f === "data" ? 0 : 32))
          );
          for (const [p, run] of paths)
            expect(
              outcomeOf(() => run(s)),
              `${p}: ${T.name} ${f} on ${how}`
            ).to.deep.equal({ refused: cause });
        }

    // The genuine bytes themselves in another view — exactly, or each plus 256 so that
    // narrowing would restore them — in each byte field of the valid record snapshot.
    const byteViews: {
      new (values: number[]): ArrayLike<number> & object;
      readonly name: string;
    }[] = [
      Uint8ClampedArray,
      Uint16Array,
      Int16Array,
      Uint32Array,
      Int32Array,
      Float32Array,
      Float64Array,
    ];
    for (const [delta, views] of [
      [0, byteViews],
      [256, byteViews.filter((T) => T !== Uint8ClampedArray)],
    ] as [number, typeof byteViews][])
      for (const T of views)
        for (const [how, disguise] of disguises)
          for (const [f, cause] of fieldCause) {
            const bytes = valid()[f] as Uint8Array;
            const values = Array.from(bytes, (b) => b + delta);
            const v = new T(values);
            expect(Array.from(v), `${T.name} ${f} + ${delta}`).to.deep.equal(
              values
            );
            const s = replaced(valid(), f, disguise(v));
            for (const [p, run] of paths)
              expect(
                outcomeOf(() => run(s)),
                `${p}: ${T.name} ${f} + ${delta} on ${how}`
              ).to.deep.equal({ refused: cause });
          }

    // A proxied genuine view is not a typed array: refused with its field's cause before
    // any of its traps runs.
    let viewTraps = 0;
    const proxiedView = (bytes: Uint8Array): Uint8Array =>
      new Proxy(Uint8Array.from(bytes), {
        get: (t, k) => {
          viewTraps += 1;
          return Reflect.get(t, k);
        },
        has: (t, k) => {
          viewTraps += 1;
          return Reflect.has(t, k);
        },
        getPrototypeOf: (t) => {
          viewTraps += 1;
          return Reflect.getPrototypeOf(t);
        },
        ownKeys: (t) => {
          viewTraps += 1;
          return Reflect.ownKeys(t);
        },
        getOwnPropertyDescriptor: (t, k) => {
          viewTraps += 1;
          return Reflect.getOwnPropertyDescriptor(t, k);
        },
      });
    for (const [f, cause] of fieldCause) {
      const s = replaced(valid(), f, proxiedView(valid()[f] as Uint8Array));
      for (const [p, run] of paths)
        expect(
          outcomeOf(() => run(s)),
          `${p}: proxied ${f}`
        ).to.deep.equal({
          refused: cause,
        });
    }
    expect(viewTraps).to.equal(0);

    // Not a typed array at all, whatever its prototype: refused with the field's cause.
    const notViews: [string, (n: number) => unknown][] = [
      [
        "an object on the Uint8Array prototype",
        () => Object.create(Uint8Array.prototype),
      ],
      [
        "a DataView on the Uint8Array prototype",
        (n) =>
          Object.setPrototypeOf(
            new DataView(new ArrayBuffer(n)),
            Uint8Array.prototype
          ),
      ],
      ["an ArrayBuffer", (n) => new ArrayBuffer(n)],
      ["a plain array", (n) => new Array<number>(n).fill(0)],
    ];
    for (const [what, make] of notViews)
      for (const [f, cause] of fieldCause) {
        const s = replaced(prefund(7n), f, make(f === "data" ? 0 : 32));
        for (const [p, run] of paths)
          expect(
            outcomeOf(() => run(s)),
            `${p}: ${what} as ${f}`
          ).to.deep.equal({ refused: cause });
      }

    // Genuine byte views stay admitted with unchanged results: an offset window into a
    // larger buffer, a Uint8Array subclass, pooled and allocated Buffers, and a Uint8Array
    // whose own tag and constructor claim another type — claims that are never read.
    let claimReads = 0;
    class ByteView extends Uint8Array {}
    const genuine: [string, (b: Uint8Array) => Uint8Array][] = [
      [
        "an offset window",
        (b) => {
          const w = new Uint8Array(b.length + 16);
          w.set(b, 8);
          return w.subarray(8, 8 + b.length);
        },
      ],
      ["a Uint8Array subclass", (b) => ByteView.from(b)],
      ["a pooled Buffer", (b) => Buffer.from(b)],
      [
        "an allocated Buffer",
        (b) => {
          const x = Buffer.alloc(b.length);
          x.set(b);
          return x;
        },
      ],
      [
        "a Uint8Array claiming another type",
        (b) => {
          const v = Uint8Array.from(b);
          Object.defineProperty(v, Symbol.toStringTag, {
            get: () => {
              claimReads += 1;
              return "Uint16Array";
            },
          });
          Object.defineProperty(v, "constructor", {
            get: () => {
              claimReads += 1;
              return Uint16Array;
            },
          });
          return v;
        },
      ],
    ];
    for (const [form, make] of genuine) {
      expect(intrinsicTag(make(new Uint8Array(1))), form).to.equal(
        "Uint8Array"
      );
      const viewsOf = (s: Psr1AccountSnapshot): Psr1AccountSnapshot => ({
        ...s,
        address: make(s.address),
        owner: make(s.owner),
        data: make(s.data),
      });
      for (const [name, s, run] of decoders)
        expect(run(viewsOf(s)), `${name} from ${form}`).to.deep.equal(run(s));
      expect(
        classifyPsr1V1PublicationAccount(PROGRAM_ID, viewsOf(prefund(5n))),
        `prefund from ${form}`
      ).to.deep.equal({ kind: "SYSTEM_PREFUND", lamports: 5n });
    }
    expect(claimReads).to.equal(0);
  });

  it("AC07-c — STATIC: the VerifierConfig head offsets 104 and 112 are the IDL types layout", () => {
    const t = IDL.types.find(
      (x: { name: string }) => x.name === "VerifierConfig"
    );
    const sizes: Record<string, number> = {
      pubkey: 32,
      u64: 8,
      bool: 1,
      u8: 1,
    };
    let at = 8;
    const offsets: Record<string, number> = {};
    for (const f of t.type.fields as { name: string; type: unknown }[]) {
      if (typeof f.type !== "string") break;
      offsets[f.name] = at;
      at += sizes[f.type];
    }
    expect(offsets.chain_id).to.equal(104);
    expect(offsets.paused).to.equal(112);
    const img = configImage(0x0102030405060708n, 1);
    expect(
      decodePsr1V1VerifierConfigHead(
        PROGRAM_ID,
        snapshot(DEP_A.configAddress, img)
      )
    ).to.deep.equal({ chainId: 0x0102030405060708n, paused: true });
  });

  // ── AC-08 ──────────────────────────────────────────────────────────────────

  const ac08Invocation = (): Psr1V1TransitionInvocation => {
    const ix = buildPsr1V1TransitionInstruction(DEP_A, depositArgs, {
      payer: P_C,
      destinationShardId: 1n,
      sourceShardIds: [],
      depositor: C_KEY,
      recipient: null,
    });
    const invocations = psr1V1TransitionInvocations(PROGRAM_ID.toBytes(), [
      observed(500n, 0, true, "ac08", [
        {
          program: ix.programId,
          keys: ix.keys.map((k) => k.pubkey),
          data: ix.data,
        },
      ]),
    ]);
    expect(invocations.length).to.equal(1);
    return invocations[0];
  };
  const ac08Input = (secret: bigint) => ({
    recipientSecret: secret,
    programId: PROGRAM_ID.toBytes(),
    configAccount: snapshot(DEP_A.configAddress, configImage(1n, 0)),
    transition: ac08Invocation(),
    publicationRecordAccount: snapshot(
      expectedA(),
      fromHex(field("ac13-match", "bytes"))
    ),
  });

  it("AC08-a — the recipient recovers its note from public bytes and its secret alone", () => {
    const r = psr1V1RecipientScan(ac08Input(SK_R));
    expect(r.owned.length).to.equal(1);
    const o = r.owned[0];
    expect(o.outputSlot).to.equal(1);
    expect(o.commitment).to.equal(depositCore.outputCommitments[0]);
    expect([o.g0, o.tau1, o.delta1, o.tau2, o.delta2, o.dom]).to.deep.equal([
      1_000_000n,
      5_000n,
      2_000_000n,
      0n,
      0n,
      1n,
    ]);
    expect(o.own).to.equal(OWN_R);
    expect(o.nullifier).to.equal(
      deriveNullifierIdentity({ nk: o.nk, leafCommitment: o.commitment })
    );
    // The same opening the settle statement spends (computed in `before`).
    expect(o).to.deep.equal(rOpening);
  });

  it("AC08-b — C's secret owns nothing; tampering, a wrong address and every smuggled field are refused", () => {
    expect(psr1V1RecipientScan(ac08Input(SK_C)).owned).to.deep.equal([]);
    const scanCause = (input: unknown): string =>
      refusalOf(() => psr1V1RecipientScan(input as never), Psr1RecipientRefusal)
        .cause;
    const good = ac08Input(SK_R);
    // Tamper payload component 0 by +1 mod r: still canonical, no longer consistent.
    const tampered = Buffer.from(good.publicationRecordAccount.data);
    const c0 = BigInt("0x" + tampered.subarray(52, 84).toString("hex"));
    be32((c0 + 1n) % R).copy(tampered, 52);
    expect(
      scanCause({
        ...good,
        publicationRecordAccount: {
          ...good.publicationRecordAccount,
          data: Uint8Array.from(tampered),
        },
      })
    ).to.equal("RECORD_TRANSITION_INCONSISTENT");
    expect(
      scanCause({
        ...good,
        publicationRecordAccount: {
          ...good.publicationRecordAccount,
          address: flipBit(new PublicKey(expectedA())).toBytes(),
        },
      })
    ).to.equal("RECORD_ADDRESS_MISMATCH");
    expect(scanCause({ ...good, recipientSecret: 0n })).to.equal(
      "SECRET_RANGE"
    );
    expect(
      scanCause({
        ...good,
        configAccount: snapshot(PROGRAM_ID, configImage(1n, 0)),
      })
    ).to.equal("CONFIG_ACCOUNT_INVALID");
    for (const key of [
      "plaintext",
      "e",
      "ephemeralSecret",
      "opening",
      "openings",
      "witness",
      "siblings",
      "path",
      "membership",
      "rNote",
      "nk",
    ])
      expect(scanCause({ ...good, [key]: 1n }), key).to.equal(
        "SCHEMA_UNKNOWN_KEY"
      );

    // CR-6: closed at every level — nested smuggling refused before any computation.
    const inv = good.transition;
    expect(scanCause({ ...good, transition: { ...inv, witness: 1 } })).to.equal(
      "SCHEMA_UNKNOWN_KEY"
    );
    expect(
      scanCause({
        ...good,
        transition: { ...inv, args: { ...inv.args, opening: {} } },
      })
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    expect(
      scanCause({
        ...good,
        transition: {
          ...inv,
          args: {
            ...inv.args,
            outputs: [{ ...inv.args.outputs[0], plaintext: [] }],
          },
        },
      })
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    expect(
      scanCause({
        ...good,
        transition: {
          ...inv,
          args: {
            ...inv.args,
            inputs: [{ rootIndex: 0, nullifier: 5n, nk: 1n }],
          },
        },
      })
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    expect(
      scanCause({
        ...good,
        configAccount: { ...good.configAccount, witness: 1 },
      })
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    const named = [...inv.accounts] as Uint8Array[] & { extra?: number };
    named.extra = 1;
    expect(
      scanCause({ ...good, transition: { ...inv, accounts: named } })
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    // Accessors and supplied iterators are refused WITHOUT being invoked.
    let calls = 0;
    const withGetter: Record<string, unknown> = { ...good };
    delete withGetter.recipientSecret;
    Object.defineProperty(withGetter, "recipientSecret", {
      enumerable: true,
      get: () => {
        calls += 1;
        return SK_R;
      },
    });
    expect(scanCause(withGetter)).to.equal("SCHEMA_UNKNOWN_KEY");
    const accessorArray = [...inv.accounts];
    Object.defineProperty(accessorArray, "0", {
      enumerable: true,
      get: () => {
        calls += 1;
        return inv.accounts[0];
      },
    });
    expect(
      scanCause({ ...good, transition: { ...inv, accounts: accessorArray } })
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    const iterated = PROGRAM_ID.toBytes();
    Object.defineProperty(iterated, Symbol.iterator, {
      get: () => {
        calls += 1;
        return function* () {
          yield 1;
        };
      },
    });
    expect(scanCause({ ...good, programId: iterated })).to.equal(
      "SCHEMA_UNKNOWN_KEY"
    );
    const lengthy = PROGRAM_ID.toBytes();
    Object.defineProperty(lengthy, "length", {
      get: () => {
        calls += 1;
        return 32;
      },
    });
    expect(scanCause({ ...good, programId: lengthy })).to.equal(
      "SCHEMA_UNKNOWN_KEY"
    );
    expect(calls, "no getter or iterator was invoked").to.equal(0);
    // Controls: an ordinary Uint8Array and a Buffer are accepted and left unchanged.
    const asU8 = Uint8Array.from(PROGRAM_ID.toBytes());
    const asBuf = Buffer.from(PROGRAM_ID.toBytes());
    const viaU8 = psr1V1RecipientScan({ ...good, programId: asU8 });
    const viaBuf = psr1V1RecipientScan({ ...good, programId: asBuf });
    expect(viaU8.owned.length).to.equal(1);
    expect(viaU8.owned).to.deep.equal(viaBuf.owned);
    expect([asU8.length, hexOf(asU8)]).to.deep.equal([32, keyHex(PROGRAM_ID)]);
    expect([asBuf.length, asBuf.toString("hex")]).to.deep.equal([
      32,
      keyHex(PROGRAM_ID),
    ]);
  });

  // ── AC-10 ──────────────────────────────────────────────────────────────────

  it("AC10-a — the production evaluator: N1 fails only P-61, N2 only P-59, S2 is satisfied", () => {
    const secret = REF.REFERENCE_RELATION_RECIPIENT_SECRETS[0];
    const input = {
      g0: 1_000_000n,
      tau1: 5_000n,
      delta1: 2_000_000n,
      tau2: 0n,
      delta2: 0n,
    };
    const plan = (
      id: string,
      out: typeof input,
      settled: bigint,
      wLo: bigint,
      wHi: bigint
    ): REF.ReferenceRelationPlan => ({
      id,
      nInActive: 1,
      nOutPos: 1,
      inputs: [input],
      outputs: [{ ...out, recipientSecret: secret }],
      admitted: 0n,
      settled,
      interfaceId: REF.REFERENCE_RELATION_INTERFACE_ID,
      wLo,
      wHi,
      b21: 1n,
    });
    const verdict = (p: REF.ReferenceRelationPlan) =>
      evaluatePsr1V1Relation(REF.referenceBuildRelationWitness(p) as never);
    const n1 = verdict(
      plan(
        "B13-N1",
        { g0: 0n, tau1: 5_000n, delta1: 2_000_000n, tau2: 0n, delta2: 0n },
        1_000_000n,
        2_000n,
        3_000n
      )
    );
    const n2 = verdict(
      plan(
        "B13-N2",
        {
          g0: 1_000_000n,
          tau1: 4_000n,
          delta1: 2_000_000n,
          tau2: 0n,
          delta2: 0n,
        },
        0n,
        2_000n,
        3_000n
      )
    );
    const s2 = verdict(
      plan(
        "B13-S2",
        { g0: 1_000_000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
        2_000_000n,
        6_000n,
        8_000n
      )
    );
    for (const v of [n1, n2, s2]) expect(v.schemaRefusal).to.equal(null);
    expect(n1.failed).to.deep.equal(["P-61"]);
    expect(n2.failed).to.deep.equal(["P-59"]);
    expect(s2.satisfied).to.equal(true);
    expect(s2.failed).to.deep.equal([]);
  });

  // ── AC-11 ──────────────────────────────────────────────────────────────────

  const frontierSnapshot = (
    shard: bigint,
    id: string,
    contextSlot: bigint
  ) => ({
    ...snapshot(
      psr1V1ShardFrontierAddress(PROGRAM_ID, shard).address,
      fromHex(field(id, "bytes"))
    ),
    contextSlot,
  });
  const transitionIx = (
    label: string,
    shard: bigint,
    commitments: bigint[],
    trailing = 0
  ): TopIx => {
    const a = synthArgs(
      `ac11:${label}`,
      0,
      commitments.length,
      0n,
      0n,
      commitments
    );
    const ix = buildPsr1V1TransitionInstruction(DEP_A, a, {
      payer: P_C,
      destinationShardId: shard,
      sourceShardIds: [],
      depositor: null,
      recipient: null,
    });
    return {
      program: ix.programId,
      keys: ix.keys.map((k) => k.pubkey),
      data: Buffer.concat([ix.data, bytesOf(`ac11:${label}:tail`, trailing)]),
    };
  };
  const ac11Txs = (
    opts: { trailing?: number; reorderOutputs?: boolean } = {}
  ): Psr1ObservedTransaction[] => {
    const [ca, cb, cc, cd, cx, cy] = AC11_C;
    const provision = buildPsr1V1InitShardInstruction(DEP_A, ADMIN, 3n);
    const irrelevant: TopIx = {
      program: otherProgram,
      keys: [P_C],
      data: Uint8Array.from([1, 2, 3]),
    };
    const inner = transitionIx(
      "inner",
      3n,
      opts.reorderOutputs ? [cc, cb] : [cb, cc]
    );
    return [
      observed(10n, 0, true, "t0", [
        {
          program: provision.programId,
          keys: provision.keys.map((k) => k.pubkey),
          data: provision.data,
        },
        irrelevant,
      ]),
      observed(11n, 0, true, "t1", [transitionIx("t1", 3n, [ca])]),
      observed(11n, 1, false, "t2", [transitionIx("t2", 3n, [cx])]),
      observed(12n, 0, true, "t3", [{ ...irrelevant, inner: [inner] }]),
      observed(13n, 0, true, "t4", [transitionIx("t4", 3n, [])]),
      observed(14n, 0, true, "t5", [transitionIx("t5", 4n, [cy])]),
      observed(15n, 0, true, "t6", [
        transitionIx("t6", 3n, [cd], opts.trailing ?? 0),
      ]),
    ];
  };
  const ac11Replay = (txs: Psr1ObservedTransaction[]) =>
    psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 3n,
      transactions: txs,
      frontier: frontierSnapshot(3n, "ac11-frontier", 15n),
    });
  const historyCause = (fn: () => unknown): string =>
    refusalOf(fn, Psr1HistoryRefusal).cause;

  it("AC11-a — replay over interleaved, failed, provisioning and CPI history is deterministic and authenticated", () => {
    const txs = ac11Txs();
    const invs = psr1V1TransitionInvocations(PROGRAM_ID.toBytes(), txs);
    expect(
      invs.map((i) => [i.slot, i.topLevelIndex, i.innerIndex])
    ).to.deep.equal([
      [11n, 0, null],
      [12n, 0, 0],
      [13n, 0, null],
      [14n, 0, null],
      [15n, 0, null],
    ]);
    const r1 = ac11Replay(txs);
    const r2 = ac11Replay(ac11Txs());
    expect(r1.insertions.map((i) => [i.leafIndex, i.commitment])).to.deep.equal(
      AC11_C.slice(0, 4).map((c, i) => [i, c])
    );
    expect(r1.batches.map((b) => b.insertedCount)).to.deep.equal([1, 2, 0, 1]);
    expect(r1.batches[2].postRoot).to.equal(null);
    expect(r1.batches.map((b) => b.postRoot)).to.deep.equal(
      r2.batches.map((b) => b.postRoot)
    );
    expect(r1.insertions.some((i) => i.commitment === AC11_C[4])).to.equal(
      false
    );
    expect(field("ac11-frontier", "pushes")).to.equal("3");
    expect(r1.insertions[1].innerIndex).to.equal(0);
  });

  it("AC11-b — missing, reordered, duplicated, fabricated, failed and event-only evidence never pass", () => {
    const txs = ac11Txs();
    const cause = (t: Psr1ObservedTransaction[]): string =>
      historyCause(() => ac11Replay(t));
    expect(cause(txs.filter((_, i) => i !== 3))).to.equal(
      "INSERTION_COUNT_MISMATCH"
    );
    expect(cause([txs[0], txs[3], txs[1], txs[2], ...txs.slice(4)])).to.equal(
      "ORDER_NOT_LEDGER_ORDER"
    );
    expect(
      cause(txs.map((t, i) => (i === 2 ? { ...t, blockIndex: 0 } : t)))
    ).to.equal("ORDER_AMBIGUOUS");
    expect(cause(ac11Txs({ reorderOutputs: true }))).to.equal("RING_MISMATCH");
    expect(cause([...txs, { ...txs[1], slot: 16n }])).to.equal(
      "DUPLICATE_TRANSACTION"
    );
    const fabricated = observed(16n, 0, true, "fabricated", [
      transitionIx("fabricated", 3n, [commit("ac11:fabricated")]),
    ]);
    expect(cause([...txs, fabricated])).to.equal("INSERTION_COUNT_MISMATCH");
    // The failed transaction contributes nothing; marked successful it would.
    expect(
      cause(txs.map((t, i) => (i === 2 ? { ...t, succeeded: true } : t)))
    ).to.equal("INSERTION_COUNT_MISMATCH");
    // Event-only evidence has no place in an observation: a logs field is refused.
    expect(
      cause(
        txs.map((t, i) =>
          i === 1 ? ({ ...t, logs: ["Program data: x"] } as never) : t
        )
      )
    ).to.equal("OBSERVATION_SCHEMA");
  });

  it("AC11-c — trailing instruction bytes replay identically; undecodable data in a success is malformed", () => {
    const plain = ac11Replay(ac11Txs());
    const trailing = ac11Replay(ac11Txs({ trailing: 7 }));
    expect(trailing.insertions.map((i) => i.commitment)).to.deep.equal(
      plain.insertions.map((i) => i.commitment)
    );
    expect(trailing.batches.map((b) => b.postRoot)).to.deep.equal(
      plain.batches.map((b) => b.postRoot)
    );
    const txs = ac11Txs();
    const truncated = {
      ...txs[1],
      instructions: [
        {
          ...txs[1].instructions[0],
          data: txs[1].instructions[0].data.subarray(0, 100),
        },
      ],
    };
    expect(
      historyCause(() => ac11Replay([txs[0], truncated, ...txs.slice(2)]))
    ).to.equal("MALFORMED_TRANSITION_DATA");
  });

  // ── AC-12 ──────────────────────────────────────────────────────────────────

  const shardTxs = (shard: bigint, batches: readonly bigint[][]) =>
    batches.map((batch, b) =>
      observed(10n + BigInt(b), 0, true, `shard${shard}:${b}`, [
        transitionIx(`shard${shard}:batch${b}`, shard, [...batch]),
      ])
    );
  const ac12Replay = (name: string) =>
    psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 5n,
      transactions: shardTxs(5n, AC12_BATCHES[name]),
      frontier: frontierSnapshot(5n, `ac12-${name}`, 1_000n),
    });

  it("AC12-a — one push per non-empty batch; TS predicts ring.next and entries; 31 survive, the 32nd evicts", () => {
    const expectedPushes: Record<string, number> = {
      e0: 0,
      e1: 1,
      e2: 1,
      e32: 32,
      e33: 33,
    };
    for (const [name, pushes] of Object.entries(expectedPushes)) {
      expect(field(`ac12-${name}`, "pushes"), name).to.equal(pushes.toString());
      const r = ac12Replay(name);
      expect(r.batches.filter((b) => b.postRoot !== null).length).to.equal(
        pushes
      );
      expect(r.frontier.ringNext).to.equal(pushes % 32);
    }
    const e32 = ac12Replay("e32");
    const first = e32.batches[0].postRoot as bigint;
    expect(e32.frontier.ringEntries).to.include(first);
    expect(ac12Replay("e33").frontier.ringEntries).to.not.include(first);
    expect(
      ac12Replay("e0").frontier.ringEntries.every((e) => e === 0n)
    ).to.equal(true);
  });

  it("AC12-b — membership against an older and the latest retained root; the bound value is the root, not the index", () => {
    const r = ac12Replay("e32");
    const older = psr1V1MembershipPath(r, r.frontier, 0, 0);
    expect(older.root).to.equal(r.batches[0].postRoot);
    expect(older.siblings.length).to.equal(18);
    const latest = psr1V1MembershipPath(r, r.frontier, 31, 31);
    expect(latest.root).to.equal(r.batches[31].postRoot);
    expect(
      historyCause(() => psr1V1MembershipPath(r, r.frontier, 1, 0))
    ).to.equal("LEAF_NOT_IN_PREFIX");
    expect(
      historyCause(() => psr1V1SelectRetainedRoot(r, r.frontier, 32))
    ).to.equal("ROOT_INDEX_OUT_OF_RANGE");
    const e2 = ac12Replay("e2");
    expect(
      historyCause(() => psr1V1SelectRetainedRoot(e2, e2.frontier, 1))
    ).to.equal("ROOT_NOT_RETAINED");
    expect(
      historyCause(() => psr1V1SelectRetainedRoot(e2, r.frontier, 0))
    ).to.equal("FRONTIER_SNAPSHOT_INVALID");
    // After the 32nd further push, no ring position selects the first root any more.
    const e33 = ac12Replay("e33");
    const evicted = e33.batches[0].postRoot as bigint;
    for (let k = 0; k < 32; k += 1)
      expect(psr1V1SelectRetainedRoot(e33, e33.frontier, k)).to.not.equal(
        evicted
      );
    // The selected VALUE is bound: two values, two BINDs; the same value at another
    // index, the same BIND — in Rust ASSEMBLE and in the TS statement alike.
    expect(field("ac12-v0", "bind")).to.not.equal(field("ac12-v1", "bind"));
    expect(field("ac12-v3", "bind")).to.equal(field("ac12-v0", "bind"));
    const at0 = psr1V1ProgramSideStatement(settleArgs, settleCtx);
    const at3 = psr1V1ProgramSideStatement(
      { ...settleArgs, inputs: [{ ...settleArgs.inputs[0], rootIndex: 3 }] },
      settleCtx
    );
    expect(at3.leaves).to.deep.equal(at0.leaves);
    expect(hex32(at0.bind)).to.equal(field("ac12-v0", "bind"));
    expect(hex32(psr1V1ProgramSideStatement(argsM3, settleCtx).bind)).to.equal(
      field("ac12-v1", "bind")
    );
    expect(
      causeOf(() =>
        psr1V1ProgramSideStatement(
          {
            ...settleArgs,
            inputs: [{ ...settleArgs.inputs[0], rootIndex: 2 }],
          },
          settleCtx
        )
      )
    ).to.equal("ROOT_NOT_RETAINED");
    expect(
      causeOf(() =>
        psr1V1ProgramSideStatement(
          {
            ...settleArgs,
            inputs: [{ ...settleArgs.inputs[0], rootIndex: 32 }],
          },
          settleCtx
        )
      )
    ).to.equal("ROOT_INDEX_OUT_OF_RANGE");
  });

  // ── AC-13 ──────────────────────────────────────────────────────────────────

  const lifecycleCause = (fn: () => unknown): string =>
    refusalOf(fn, Psr1LifecycleError).cause;

  it("AC13-a — ZI-R decisions and their lifecycle consequences (deployment A throughout)", () => {
    const wHi = depositCore.wHi;
    const absent = ACC(expectedA(), { exists: false });
    // ZR-03
    expect(reasonsOf(gate(depositCore, SLOT(wHi), absent))).to.deep.equal([
      "WINDOW_NOT_CLOSED",
    ]);
    expect(
      reasonsOf(
        gate(
          depositCore,
          SLOT(wHi + 1n),
          ACC(expectedA(), recordState("ac13-match"), "confirmed")
        )
      )
    ).to.deep.equal(["PUBLICATION_NOT_FINALIZED"]);
    expect(
      reasonsOf(gate(depositCore, SLOT(wHi + 1n), { kind: "UNAVAILABLE" }))
    ).to.deep.equal(["PUBLICATION_OBSERVATION_UNAVAILABLE"]);

    // ZR-04 — accepted: the lifecycle records it, and no replacement is promotable.
    const zr04 = gate(
      depositCore,
      SLOT(wHi + 1n),
      ACC(expectedA(), recordState("ac13-match"))
    );
    expect(zr04.decision).to.equal("ORIGINAL_ACCEPTED");
    expect(hexOf(zr04.expectedAddress)).to.equal(hexOf(expectedA()));
    expect(zr04.tid).to.equal(
      psr1V1TransitionId(DEP_A.b03, depositCore.ephemeralPublic)
    );
    const live = createLiveAttemptRecord({
      attemptId: "zr04-original",
      core: depositCore,
    });
    const accepted = observeAcceptance({
      record: live,
      expectedVersion: live.recordVersion,
      observedSlot: wHi + 1n,
    });
    expect(accepted.lifecycleState).to.equal("ACCEPTED");
    expect(
      lifecycleCause(() =>
        promoteReplacement({
          supersededRecord: accepted,
          expectedSupersededVersion: accepted.recordVersion,
          requirement: {
            reason: "EXPIRED",
            supersedesAttemptId: accepted.attemptId,
            supersededCoreDigestSha256: accepted.coreDigestSha256,
            forbiddenEphemeralPublic: depositCore.ephemeralPublic,
            requiresFreshEphemeralScalar: true,
            requiresNewAttemptIdentity: true,
          },
          newAttemptId: "zr04-replacement",
          newCore: replacementCore,
        })
      )
    ).to.equal("LIFECYCLE_REPLACEMENT");
    expect(
      lifecycleCause(() =>
        requestRebuild({
          record: accepted,
          core: depositCore,
          expectedVersion: accepted.recordVersion,
          observedSlot: wHi + 1n,
          reason: "EXPIRED",
        })
      )
    ).to.equal("LIFECYCLE_STATE");

    // ZR-05 — abandoned, replacement constructed but unpromoted, then the original lands.
    const o5 = createLiveAttemptRecord({
      attemptId: "zr05-original",
      core: depositCore,
    });
    const abandoned = abandonAttempt({
      record: o5,
      expectedVersion: o5.recordVersion,
      observedSlot: depositCore.wLo,
    });
    const req5 = rebuildRequirementForTerminatedAttempt({
      record: abandoned,
      core: depositCore,
    });
    expect(
      gate(
        depositCore,
        SLOT(wHi + 1n),
        ACC(expectedA(), recordState("ac13-match"))
      ).decision
    ).to.equal("ORIGINAL_ACCEPTED");
    const late = observeLateAcceptance({
      record: abandoned,
      expectedVersion: abandoned.recordVersion,
      observedSlot: wHi + 1n,
      descendantRecords: [],
    });
    expect(late.lifecycleState).to.equal("ACCEPTED");
    // The in-flight replacement is discarded unsubmitted: its promotion is refused.
    expect(
      lifecycleCause(() =>
        promoteReplacement({
          supersededRecord: late,
          expectedSupersededVersion: late.recordVersion,
          requirement: req5,
          newAttemptId: "zr05-replacement",
          newCore: replacementCore,
        })
      )
    ).to.equal("LIFECYCLE_REPLACEMENT");
    expect(
      lifecycleCause(() =>
        rebuildRequirementForTerminatedAttempt({
          record: late,
          core: depositCore,
        })
      )
    ).to.equal("LIFECYCLE_STATE");
    //   …and with the replacement promoted before the gate: tip first (R-1).
    const o5b = createLiveAttemptRecord({
      attemptId: "zr05b-original",
      core: depositCore,
    });
    const ab = abandonAttempt({
      record: o5b,
      expectedVersion: o5b.recordVersion,
      observedSlot: depositCore.wLo,
    });
    const promoted = promoteReplacement({
      supersededRecord: ab,
      expectedSupersededVersion: ab.recordVersion,
      requirement: rebuildRequirementForTerminatedAttempt({
        record: ab,
        core: depositCore,
      }),
      newAttemptId: "zr05b-replacement",
      newCore: replacementCore,
    });
    expect(promoted.replacement.lifecycleState).to.equal("LIVE");
    const retired = observeSiblingAcceptance({
      record: promoted.replacement,
      expectedVersion: promoted.replacement.recordVersion,
      acceptedRecord: promoted.supersededRecord,
      intermediateRecords: [],
    });
    expect(retired.lifecycleState).to.equal("SUPERSEDED");
    const lateB = observeLateAcceptance({
      record: promoted.supersededRecord,
      expectedVersion: promoted.supersededRecord.recordVersion,
      observedSlot: wHi + 1n,
      descendantRecords: [retired],
    });
    expect(lateB.lifecycleState).to.equal("ACCEPTED");
    expect(
      lifecycleCause(() =>
        retransmitValidAttempt({
          record: retired,
          core: replacementCore,
          expectedVersion: retired.recordVersion,
          observedSlot: replacementCore.wLo,
          currentArtifact: LIVE,
          outcome: "TRANSPORT_DROPPED",
        })
      )
    ).to.equal("LIFECYCLE_STATE");

    // ZR-06 — a local EXPIRED label at w_lo resolves nothing.
    const o6 = createLiveAttemptRecord({
      attemptId: "zr06-original",
      core: depositCore,
    });
    const r6 = requestRebuild({
      record: o6,
      core: depositCore,
      expectedVersion: o6.recordVersion,
      observedSlot: depositCore.wLo,
      reason: "EXPIRED",
    });
    expect(r6.record.lifecycleState).to.equal("EXPIRED");
    expect(
      reasonsOf(
        gate(
          depositCore,
          SLOT(depositCore.wLo),
          ACC(expectedA(), { exists: false }, "finalized", depositCore.wLo)
        )
      )
    ).to.deep.equal(["WINDOW_NOT_CLOSED"]);

    // Expiry with finalized evidence permits, and the F-15 path to a fresh replacement.
    const zr07 = gate(
      depositCore,
      SLOT(wHi + 1n),
      ACC(expectedA(), { exists: false }, "finalized", wHi + 1n)
    );
    expect(zr07.decision).to.equal("EXPIRED_ABSENT_REPLACEMENT_PERMITTED");
    const o7 = createLiveAttemptRecord({
      attemptId: "zr07-original",
      core: depositCore,
    });
    const expired = observeExpiry({
      record: o7,
      core: depositCore,
      expectedVersion: o7.recordVersion,
      observedSlot: wHi + 1n,
    });
    expect(
      promoteReplacement({
        supersededRecord: expired,
        expectedSupersededVersion: expired.recordVersion,
        requirement: rebuildRequirementForTerminatedAttempt({
          record: expired,
          core: depositCore,
        }),
        newAttemptId: "zr07-replacement",
        newCore: replacementCore,
      }).replacement.lifecycleState
    ).to.equal("LIVE");

    // ZR-08 — same E, other payloads: collided, and the collision rebuild path.
    expect(
      gate(
        depositCore,
        SLOT(wHi + 1n),
        ACC(expectedA(), recordState("ac13-conflict"))
      ).decision
    ).to.equal("COLLIDED_REPLACEMENT_PERMITTED");
    const o8 = createLiveAttemptRecord({
      attemptId: "zr08-original",
      core: depositCore,
    });
    const collided = observeTidCollision({
      record: o8,
      expectedVersion: o8.recordVersion,
      observedSlot: wHi,
    });
    const rebuilt = seal(
      constructRebuildAfterTidCollision(
        depositIntent.intent,
        depositCore.ephemeralPublic
      )
    );
    expect(rebuilt.ephemeralPublic).to.not.equal(depositCore.ephemeralPublic);
    expect(
      promoteReplacement({
        supersededRecord: collided,
        expectedSupersededVersion: collided.recordVersion,
        requirement: rebuildRequirementForTerminatedAttempt({
          record: collided,
          core: depositCore,
        }),
        newAttemptId: "zr08-replacement",
        newCore: rebuilt,
      }).replacement.lifecycleState
    ).to.equal("LIVE");

    // ZR-09 — a System-owned zero-data prefund is ABSENT.
    const prefund = (contextSlot: bigint) =>
      ACC(
        expectedA(),
        {
          exists: true,
          owner: new Uint8Array(32),
          lamports: 5_000n,
          executable: false,
          data: new Uint8Array(0),
        },
        "finalized",
        contextSlot
      );
    expect(
      gate(depositCore, SLOT(wHi + 1n), prefund(wHi + 1n)).decision
    ).to.equal("EXPIRED_ABSENT_REPLACEMENT_PERMITTED");
    expect(reasonsOf(gate(depositCore, SLOT(wHi), prefund(wHi)))).to.deep.equal(
      ["WINDOW_NOT_CLOSED"]
    );
    // ZR-10 — B06 = 1 is outside the rule.
    expect(gate(settleCore, SLOT(wHi + 1n), absent).decision).to.equal(
      "NOT_ZERO_INPUT"
    );
    // Expiry evidence newer than the account context is not enough.
    expect(
      reasonsOf(
        gate(
          depositCore,
          SLOT(wHi + 5n),
          ACC(expectedA(), { exists: false }, "finalized", wHi + 4n)
        )
      )
    ).to.deep.equal(["ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE"]);
  });

  it("AC13-b — wrong address, non-finalized, stale, unavailable and anomalous observations stay UNRESOLVED", () => {
    const wHi = depositCore.wHi;
    const s = SLOT(wHi + 1n);
    const ctx = wHi + 1n;
    const addressB = psr1V1PublicationRecordAddress(
      DEP_B.programId,
      psr1V1TransitionId(DEP_B.b03, depositCore.ephemeralPublic)
    ).address.toBytes();
    const exists = (
      owner: Uint8Array,
      data: Uint8Array,
      executable = false
    ) => ({ exists: true as const, owner, lamports: 1n, executable, data });
    const rows: [
      string,
      Psr1ZirSlotObservation,
      Psr1ZirAccountObservation,
      string[]
    ][] = [
      [
        "wrong address",
        s,
        ACC(addressB, { exists: false }, "finalized", ctx),
        ["PUBLICATION_ADDRESS_MISMATCH"],
      ],
      [
        "non-finalized",
        s,
        ACC(expectedA(), { exists: false }, "processed", ctx),
        ["PUBLICATION_NOT_FINALIZED"],
      ],
      [
        "wrong address and confirmed",
        s,
        ACC(addressB, { exists: false }, "confirmed", ctx),
        ["PUBLICATION_ADDRESS_MISMATCH", "PUBLICATION_NOT_FINALIZED"],
      ],
      [
        "stale context",
        s,
        ACC(expectedA(), { exists: false }, "finalized", ctx - 1n),
        ["ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE"],
      ],
      [
        "slot unavailable",
        { kind: "UNAVAILABLE" },
        ACC(expectedA(), { exists: false }, "finalized", ctx),
        ["SLOT_OBSERVATION_UNAVAILABLE"],
      ],
      [
        "slot not finalized",
        SLOT(wHi + 1n, "confirmed"),
        ACC(expectedA(), { exists: false }, "finalized", ctx),
        ["SLOT_NOT_FINALIZED"],
      ],
      [
        "every G6 reason",
        SLOT(wHi, "confirmed"),
        ACC(expectedA(), { exists: false }, "finalized", wHi - 1n),
        [
          "SLOT_NOT_FINALIZED",
          "WINDOW_NOT_CLOSED",
          "ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE",
        ],
      ],
      [
        "program-owned malformed",
        s,
        ACC(
          expectedA(),
          exists(PROGRAM_ID.toBytes(), Uint8Array.from([1, 2, 3]))
        ),
        ["PUBLICATION_STATE_ANOMALOUS"],
      ],
      [
        "foreign owner",
        s,
        ACC(expectedA(), exists(otherProgram.toBytes(), new Uint8Array(0))),
        ["PUBLICATION_STATE_ANOMALOUS"],
      ],
      [
        "System-owned with data",
        s,
        ACC(expectedA(), exists(new Uint8Array(32), Uint8Array.from([0]))),
        ["PUBLICATION_STATE_ANOMALOUS"],
      ],
      [
        "executable",
        s,
        ACC(
          expectedA(),
          exists(
            PROGRAM_ID.toBytes(),
            fromHex(field("ac13-match", "bytes")),
            true
          )
        ),
        ["PUBLICATION_STATE_ANOMALOUS"],
      ],
      [
        "a record with another E",
        s,
        ACC(expectedA(), recordState("ac13-otherE")),
        ["PUBLICATION_STATE_ANOMALOUS"],
      ],
    ];
    for (const [what, slot, acct, reasons] of rows) {
      const d = gate(depositCore, slot, acct);
      expect(d.decision, what).to.equal("UNRESOLVED_REPLACEMENT_FORBIDDEN");
      expect(reasonsOf(d), what).to.deep.equal(reasons);
    }
  });

  it("AC13-c — inauthentic cores, unknown keys and the wrong deployment are refused before any decision", () => {
    const wHi = depositCore.wHi;
    const gateCause = (fn: () => unknown): string =>
      refusalOf(fn, Psr1ReplacementGateRefusal).cause;
    const expiredAbsent = ACC(
      expectedA(),
      { exists: false },
      "finalized",
      wHi + 1n
    );
    const changed = {
      ...depositCore,
      leaves: depositCore.leaves.map((l, i) => (i === 19 ? 2n : l)),
    };
    expect(
      gateCause(() => gate(changed as never, SLOT(wHi + 1n), expiredAbsent))
    ).to.equal("CORE_NOT_AUTHENTIC");
    expect(
      gateCause(() =>
        psr1V1ZeroInputReplacementGate({
          core: depositCore,
          programId: PROGRAM_ID.toBytes(),
          finalizedSlot: SLOT(wHi + 1n),
          publicationAccount: { kind: "UNAVAILABLE" },
          activeInputCount: 0,
        } as never)
      )
    ).to.equal("SCHEMA_UNKNOWN_KEY");
    // R-01 regression: deployment B with B's own derived address would satisfy G6.
    const addressB = psr1V1PublicationRecordAddress(
      DEP_B.programId,
      psr1V1TransitionId(DEP_B.b03, depositCore.ephemeralPublic)
    ).address.toBytes();
    const asB = ACC(addressB, { exists: false }, "finalized", wHi + 1n);
    expect(
      gateCause(() =>
        gate(depositCore, SLOT(wHi + 1n), asB, DEP_B.programId.toBytes())
      )
    ).to.equal("DEPLOYMENT_MISMATCH");
    // …and it precedes NOT_ZERO_INPUT as well.
    expect(
      gateCause(() =>
        gate(settleCore, SLOT(wHi + 1n), asB, DEP_B.programId.toBytes())
      )
    ).to.equal("DEPLOYMENT_MISMATCH");
    // Positive controls with deployment A.
    expect(gate(depositCore, SLOT(wHi + 1n), expiredAbsent).decision).to.equal(
      "EXPIRED_ABSENT_REPLACEMENT_PERMITTED"
    );
    expect(
      gate(
        depositCore,
        SLOT(wHi + 1n),
        ACC(expectedA(), recordState("ac13-match"))
      ).decision
    ).to.equal("ORIGINAL_ACCEPTED");
  });

  // ── AC-15 ──────────────────────────────────────────────────────────────────

  it("AC15-a — mutants: swapped admit/settle, K without the sign flag, the legacy B18 seed — each fails parity", () => {
    // (i) The amounts-swapping encoder against Rust's encoding of the same arguments.
    const a = SHAPES[2][1];
    expect(a.admitLamports).to.not.equal(a.settleLamports);
    expect(encodePsr1V1TransitionData(a).toString("hex")).to.equal(
      field("enc-s22", "data")
    );
    expect(encodeWithAmountsSwapped(a).toString("hex")).to.not.equal(
      field("enc-s22", "data")
    );
    // (ii) K without the sign flag: Rust admits each flagged point as its NEGATION.
    let flagged = 0;
    const points: [
      string,
      Uint8Array,
      Uint8Array,
      (p: Uint8Array) => Uint8Array
    ][] = [
      ["a_dec", FX.A, psr1V1CompressG1(FX.A), negG1],
      ["b_dec", FX.B, psr1V1CompressG2(FX.B), negG2],
      ["c_dec", FX.C, psr1V1CompressG1(FX.C), negG1],
    ];
    for (const [key, p, k, neg] of points) {
      const decoded = field("ac15-noflag", key);
      if ((k[0] & 0x80) !== 0) {
        flagged += 1;
        expect(decoded, key).to.equal(hexOf(neg(p)));
        expect(decoded, key).to.not.equal(hexOf(p));
      } else expect(decoded, key).to.equal(hexOf(p));
    }
    expect(
      flagged,
      "at least one FX-04 point carries the sign flag"
    ).to.be.greaterThan(0);
    // (iii) The legacy B18 seed (half count) against Rust's B18; the faithful seed agrees.
    expect(hex32(b18Chain(bothHalves(), 6n))).to.not.equal(
      field("b18-both", "b18")
    );
    expect(hex32(b18Chain(bothHalves(), 3n))).to.equal(
      field("b18-both", "b18")
    );
  });

  // ── AC-16 ──────────────────────────────────────────────────────────────────

  /** §7.0's closed import table, transcribed: "*" where §7.0 enumerates no symbols. */
  const IMPORT_TABLE: Readonly<
    Record<
      string,
      {
        readonly runtime: Record<string, readonly string[] | "*">;
        readonly types: Record<string, readonly string[] | "*">;
      }
    >
  > = {
    "deployment.ts": {
      runtime: {
        "@solana/web3.js": ["PublicKey"],
        crypto: ["createHash"],
        "./constants": ["TAG_PSR1_V1_TID"],
        "./fr": [
          "isCanonicalFr",
          "frFromU64",
          "frFromBytes32BE",
          "frToBytes32BE",
        ],
        "./hfold": ["hFold"],
      },
      types: {},
    },
    "transition_intent.ts": {
      runtime: {
        crypto: ["createHash"],
        "./bind": [
          "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
          "PSR1_V1_B02_RELATION_ENCODING_VERSION",
          "PSR1_V1_B12_INACTIVE_VALUE",
          "PSR1_V1_C_PAD",
          "PSR1_V1_PAD_NULLIFIER",
          "Psr1V1BindInput",
          "psr1V1B12",
          "psr1V1B17",
          "psr1V1B18",
          "psr1V1Bind",
        ],
        "./fr": ["isCanonicalFr", "frFromU64", "frFromBytes32BE"],
        "./deployment": "*",
        "./delivery": ["psr1V1DeliveryOwnFromSecret"],
      },
      types: {
        "./witness": "*",
        "./submission_core": "*",
        "./instruction": "*",
        "./accounts": "*",
        "./recipient": "*",
        "@solana/web3.js": "*",
      },
    },
    "proof_compression.ts": {
      runtime: { "../zk_prover/proof_encoder": ["BN254_FQ_MODULUS_DEC"] },
      types: { "../zk_prover/proof_encoder": ["EncodedGroth16Proof"] },
    },
    "instruction.ts": {
      runtime: {
        "@solana/web3.js": [
          "PublicKey",
          "TransactionInstruction",
          "ComputeBudgetProgram",
        ],
        "./deployment": "*",
        "./proof_compression": "*",
        "./fr": ["isCanonicalFr", "frFromBytes32BE", "frToBytes32BE"],
        "./submission_core": ["psr1V1BindInputFromPhysicalLeaves"],
      },
      types: { "./submission_core": "*", "@solana/web3.js": ["AccountMeta"] },
    },
    "accounts.ts": {
      runtime: {
        "./fr": ["isCanonicalFr", "frFromBytes32BE"],
        "./constants": [
          "PSR1_V1_N_OUT",
          "ID_PSR1_RELATION_ENCODING_VERSION_V1",
        ],
      },
      types: { "@solana/web3.js": ["PublicKey"] },
    },
    "history.ts": {
      runtime: {
        "@solana/web3.js": ["PublicKey"],
        "./instruction": "*",
        "./accounts": "*",
        "./deployment": "*",
        "./tree": ["Psr1V1CommitmentTree", "verifyMembership"],
        "./fr": ["isCanonicalFr"],
      },
      types: {},
    },
    "recipient.ts": {
      runtime: {
        "@solana/web3.js": ["PublicKey"],
        "./delivery": ["psr1V1RecipientRecover", "psr1V1DeliveryOwnFromSecret"],
        "./leaf": ["computeLeafCommitment", "deriveNullifierIdentity"],
        "./constants": [
          "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
          "ID_PSR1_RELATION_ENCODING_VERSION_V1",
        ],
        "./deployment": "*",
        "./accounts": "*",
      },
      types: { "./history": "*", "./instruction": "*" },
    },
    "replacement_gate.ts": {
      runtime: {
        "@solana/web3.js": ["PublicKey"],
        "./submission_core": [
          "serializePsr1SubmissionCore",
          "deserializePsr1SubmissionCore",
          "psr1V1BindInputFromPhysicalLeaves",
        ],
        "./deployment": "*",
        "./accounts": "*",
      },
      types: { "./submission_core": "*" },
    },
  };

  function importsOf(src: string): {
    runtime: Map<string, Set<string>>;
    types: Map<string, Set<string>>;
    other: string[];
  } {
    const sf = ts.createSourceFile(
      "m.ts",
      src,
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS
    );
    const runtime = new Map<string, Set<string>>();
    const types = new Map<string, Set<string>>();
    const other: string[] = [];
    const add = (
      m: Map<string, Set<string>>,
      spec: string,
      names: string[]
    ) => {
      const s = m.get(spec) ?? new Set<string>();
      names.forEach((n) => s.add(n));
      m.set(spec, s);
    };
    const visit = (n: ts.Node): void => {
      if (ts.isImportDeclaration(n)) {
        const clause = n.importClause;
        const bindings = clause?.namedBindings;
        if (
          !ts.isStringLiteral(n.moduleSpecifier) ||
          clause === undefined ||
          clause.name !== undefined ||
          bindings === undefined ||
          !ts.isNamedImports(bindings)
        )
          other.push("a non-literal, default, namespace or bare import");
        else if (bindings.elements.some((e) => e.isTypeOnly))
          other.push(`an inline type import from ${n.moduleSpecifier.text}`);
        else
          add(
            clause.isTypeOnly ? types : runtime,
            n.moduleSpecifier.text,
            bindings.elements.map((e) => (e.propertyName ?? e.name).text)
          );
      } else if (ts.isExportDeclaration(n) && n.moduleSpecifier !== undefined)
        other.push("a re-export");
      else if (ts.isImportEqualsDeclaration(n)) other.push("an import-equals");
      else if (
        ts.isCallExpression(n) &&
        (n.expression.kind === ts.SyntaxKind.ImportKeyword ||
          (ts.isIdentifier(n.expression) && n.expression.text === "require"))
      )
        other.push("a dynamic load");
      else if (ts.isImportTypeNode(n)) other.push("an import type node");
      ts.forEachChild(n, visit);
    };
    visit(sf);
    return { runtime, types, other };
  }

  const NEW_FILES = [
    "lib/psr1/deployment.ts",
    "lib/psr1/transition_intent.ts",
    "lib/psr1/proof_compression.ts",
    "lib/psr1/instruction.ts",
    "lib/psr1/accounts.ts",
    "lib/psr1/history.ts",
    "lib/psr1/recipient.ts",
    "lib/psr1/replacement_gate.ts",
    "tests/psr1_client_conformance.ts",
    "tests/psr1_client_flow.ts",
    "programs/shielded_pool_anchor/tests/litesvm_psr1_client_flow.rs",
  ];
  const FLOW_SUITE = "tests/psr1_client_flow.ts";
  const FLOW_SCRIPT =
    "mocha -r ts-node/register --extensions ts -t 1000000 tests/psr1_client_flow.ts";

  it("AC16-a — the eight modules import exactly the §7.0 table; registration and file-name guards hold", () => {
    const IO = [
      "fs",
      "node:fs",
      "path",
      "node:path",
      "os",
      "child_process",
      "net",
      "http",
      "https",
      "http2",
      "dgram",
      "dns",
      "tls",
      "worker_threads",
      "module",
      "readline",
      "cluster",
      "vm",
      "inspector",
    ];
    const compare = (
      file: string,
      kind: string,
      actual: Map<string, Set<string>>,
      want: Record<string, readonly string[] | "*">
    ) => {
      expect(
        [...actual.keys()].sort(),
        `${file} ${kind} specifiers`
      ).to.deep.equal(Object.keys(want).sort());
      for (const [spec, names] of Object.entries(want)) {
        const got = [...(actual.get(spec) ?? new Set<string>())].sort();
        if (names === "*")
          expect(got.length, `${file} ${kind} ${spec}`).to.be.greaterThan(0);
        else
          expect(got, `${file} ${kind} ${spec}`).to.deep.equal(
            [...names].sort()
          );
      }
    };
    for (const [file, want] of Object.entries(IMPORT_TABLE)) {
      const src = fs.readFileSync(rel("lib", "psr1", file), "utf8");
      const got = importsOf(src);
      expect(got.other, file).to.deep.equal([]);
      compare(file, "runtime", got.runtime, want.runtime);
      compare(file, "type-only", got.types, want.types);
      for (const spec of [...got.runtime.keys(), ...got.types.keys()])
        expect(IO, `${file} imports ${spec}`).to.not.include(spec);
      const code = withoutComments(src);
      for (const re of [
        /\bprocess\.env\b/,
        /\brequire\s*\(/,
        /\bimport\s*\(/,
        /__psr1TestOnly/,
        /\brandomBytes\b/,
        /Math\.random/,
        /\bgetRandomValues\b/,
        /incremental_tree/,
        /\bTREE_DEPTH\b/,
        /\bEMPTY_SUBTREES\b/,
        /tests\//,
        /fixtures\//,
      ])
        expect(re.test(code), `${file} carries ${re.source}`).to.equal(false);
    }
    for (const p of NEW_FILES)
      expect(/delivery/i.test(path.basename(p)), p).to.equal(false);
    // The local suite (#10) is written after this file in the §6.1 sequence; until then
    // this case fails here, by design, rather than skipping the check.
    for (const p of ["tests/psr1_client_conformance.ts", FLOW_SUITE]) {
      expect(fs.existsSync(rel(p)), `${p} exists`).to.equal(true);
      const code = withoutComments(fs.readFileSync(rel(p), "utf8"));
      expect(code.includes(["PSR1", "RELATION", "V1"].join("_")), p).to.equal(
        false
      );
    }
    const pkg = JSON.parse(fs.readFileSync(rel("package.json"), "utf8"));
    const tokens: string[] = pkg.scripts["test:zk-indexer"]
      .split(/\s+/)
      .filter((t: string) => t.endsWith(".ts"));
    expect(tokens.length).to.equal(85);
    expect(tokens.indexOf("tests/psr1_client_conformance.ts")).to.equal(84);
    expect(
      tokens.filter((t) => t === "tests/psr1_client_conformance.ts").length
    ).to.equal(1);
    expect(tokens).to.not.include(FLOW_SUITE);
    expect(pkg.scripts["test:psr1-client-flow"]).to.equal(FLOW_SCRIPT);
  });

  // ── AC-18 ──────────────────────────────────────────────────────────────────

  type Target = "reference" | "TS" | "Rust" | "circuit/runtime";
  type Kind = "lib" | "flow";
  interface RustExecution {
    /** The exact command, written out in full. */
    readonly cargo: string;
    readonly kind: Kind;
    /** The full Rust test path (module path for lib; the crate-root name for flow). */
    readonly testPath: string;
    /** The `it` (in the row's suite) whose run spawns or consumes this command. */
    readonly invokingCase: string;
    /** What the Rust run contributes to THIS row. */
    readonly role:
      | "PRODUCER: Rust computes the object; the suite compares it with TS"
      | "SERIALIZER ONLY: Rust serializes account bytes; TS decodes / replays / recovers / decides"
      | "RUNTIME: the SBF program executes TS-signed bytes in LiteSVM";
  }
  interface Row {
    readonly object: string;
    readonly target: Target;
    readonly tier: "CI" | "LOCAL" | "STATIC";
    readonly entry: string | null;
    readonly suite: string | null;
    readonly caseId: string | null;
    readonly rust: RustExecution | null;
    readonly note?: string;
  }
  const SELF = "tests/psr1_client_conformance.ts";
  const ZK = "npm run test:zk-indexer";
  const LOCAL_ENTRY = "npm run test:psr1-client-flow";
  const libCommand = (testPath: string): string =>
    `cargo test -p shielded_pool_anchor --lib ${testPath} -- --exact --nocapture --test-threads=1`;
  const FLOW_TEST = "b13_flow_carrier_execute_transcript";
  const FLOW_COMMAND = `cargo test -p shielded_pool_anchor --test litesvm_psr1_client_flow -- --ignored --exact ${FLOW_TEST} --nocapture --test-threads=1`;
  const argvOf = (kind: Kind, testPath: string): string[] =>
    kind === "lib"
      ? [
          "test",
          "-p",
          "shielded_pool_anchor",
          "--lib",
          testPath,
          "--",
          "--exact",
          "--nocapture",
          "--test-threads=1",
        ]
      : [
          "test",
          "-p",
          "shielded_pool_anchor",
          "--test",
          "litesvm_psr1_client_flow",
          "--",
          "--ignored",
          "--exact",
          testPath,
          "--nocapture",
          "--test-threads=1",
        ];

  const ci = (
    object: string,
    target: Target,
    suite: string,
    caseId: string,
    rust: RustExecution | null = null
  ): Row => ({
    object,
    target,
    tier: "CI",
    entry: ZK,
    suite,
    caseId,
    rust,
  });
  const PRODUCER =
    "PRODUCER: Rust computes the object; the suite compares it with TS" as const;
  const SERIALIZER =
    "SERIALIZER ONLY: Rust serializes account bytes; TS decodes / replays / recovers / decides" as const;
  const libRust = (
    testPath: string,
    invokingCase: string,
    role: RustExecution["role"] = PRODUCER
  ): RustExecution => ({
    cargo: libCommand(testPath),
    kind: "lib",
    testPath,
    invokingCase,
    role,
  });
  const HOST = (role: RustExecution["role"] = PRODUCER): RustExecution =>
    libRust(P_H, "CC-01", role);
  const host = (
    object: string,
    caseId: string,
    role: RustExecution["role"] = PRODUCER
  ): Row => ci(object, "Rust", SELF, caseId, HOST(role));
  const local = (object: string, caseId: string): Row => ({
    object,
    target: "circuit/runtime",
    tier: "LOCAL",
    entry: LOCAL_ENTRY,
    suite: FLOW_SUITE,
    caseId,
    rust: {
      cargo: FLOW_COMMAND,
      kind: "flow",
      testPath: FLOW_TEST,
      invokingCase: caseId,
      role: "RUNTIME: the SBF program executes TS-signed bytes in LiteSVM",
    },
  });
  const none = (object: string, target: Target, note: string): Row => ({
    object,
    target,
    tier: "STATIC",
    entry: null,
    suite: null,
    caseId: null,
    rust: null,
    note,
  });

  const HFOLD = "tests/psr1_hfold_rust_parity.ts";
  const HFOLD_RUST = libRust(
    "psr1_hfold::parity_transport::emit_parity_results",
    "gate 12: all three live producers agree, and the fixture is a separate anchor"
  );
  const LEAF = "tests/psr1_contract_rust_parity.ts";
  const T20 =
    "T20 — the pure leaf calculator returns exactly two values, and no verdict";
  const T21 =
    "T21 — structural traces and behavioural observation agree across producers";
  const T23 =
    "T23 — the nullifier identity over the ORIGINAL opening's nk and C";
  const leafRust = (caseId: string) =>
    libRust("psr1_leaf::parity_transport::emit_contract_results", caseId);
  const TREE = "tests/psr1_tree_rust_parity.ts";
  const treeRust = (caseId: string) =>
    libRust("psr1_frontier::parity_transport::emit_parity_results", caseId);
  const BINDP = "tests/psr1_relation_bind_rust_parity.ts";
  const bindRust = (caseId: string) =>
    libRust("psr1_bind::parity_transport::emit_parity_results", caseId);
  const BIND = "tests/psr1_relation_bind.ts";
  const CIRCUIT = "tests/psr1_circuit_extraction.ts";
  const RELATION = "tests/psr1_relation_v1.ts";
  const CHILD_ORDER =
    "the circuit's N1..N6 children are the frozen child order, by position";
  const NO_REF =
    "V2 §1.3 / AC-18: B13 defines no reference producer for client objects";

  const MAPPING: readonly Row[] = [
    // A1 §14.1 — H_FOLD
    ci(
      "H_FOLD",
      "reference",
      HFOLD,
      "gate 10: the B01 reference and Rust agree on all 52 positive cases"
    ),
    ci(
      "H_FOLD",
      "TS",
      HFOLD,
      "gate 12: all three live producers agree, and the fixture is a separate anchor"
    ),
    ci(
      "H_FOLD",
      "Rust",
      HFOLD,
      "gate 12: all three live producers agree, and the fixture is a separate anchor",
      HFOLD_RUST
    ),
    ci(
      "H_FOLD",
      "circuit/runtime",
      CIRCUIT,
      "all six BIND arities and widths match the descriptor"
    ),
    local("H_FOLD", "F-02"),
    // N_GSCRIPT / COMMIT / NF
    ci("N_GSCRIPT", "reference", LEAF, T21),
    ci("N_GSCRIPT", "TS", LEAF, T21),
    ci("N_GSCRIPT", "Rust", LEAF, T21, leafRust(T21)),
    ci(
      "N_GSCRIPT",
      "circuit/runtime",
      CIRCUIT,
      "N_GSCRIPT carries atoms A0..A4 at their frozen positions"
    ),
    ci("COMMIT", "reference", LEAF, T20),
    ci("COMMIT", "TS", LEAF, T20),
    ci("COMMIT", "Rust", LEAF, T20, leafRust(T20)),
    ci(
      "COMMIT",
      "circuit/runtime",
      CIRCUIT,
      "both leaf node arities are 6 (t = 7) — N_GSCRIPT and N_LEAF"
    ),
    local("COMMIT", "F-04"),
    ci("NF", "reference", LEAF, T23),
    ci("NF", "TS", LEAF, T23),
    ci("NF", "Rust", LEAF, T23, leafRust(T23)),
    ci(
      "NF",
      "circuit/runtime",
      CIRCUIT,
      "NF children are (nk, C) in that order"
    ),
    local("NF", "F-08"),
    // TID (A1: reference "—", circuit "n/a"; the runtime leg is the record at the TS PDA)
    none("TID", "reference", "A1 §14.1: TID has no reference producer ('—')"),
    ci("TID", "TS", SELF, "AC02-a"),
    host("TID", "AC02-a"),
    local("TID", "F-02"),
    // B17 / B12 / B18 / BIND nodes
    ci(
      "B17",
      "reference",
      BIND,
      "material is OPAQUE but LIVE — it changes B17, and its order matters"
    ),
    ci("B17", "TS", SELF, "AC03-b"),
    host("B17", "AC03-b"),
    ci("B17", "circuit/runtime", RELATION, CHILD_ORDER),
    local("B17", "F-08"),
    ci(
      "B12",
      "reference",
      BIND,
      "B12_o at BOTH o = 1 and o = 2, producers agreeing"
    ),
    ci("B12", "TS", SELF, "AC06-a"),
    host("B12", "AC06-a"),
    ci(
      "B12",
      "Rust",
      BINDP,
      "o = 1 and o = 2 agree across P1/P2/P3",
      bindRust("o = 1 and o = 2 agree across P1/P2/P3")
    ),
    ci("B12", "circuit/runtime", CIRCUIT, "B12 is arity 8 (t = 9)"),
    local("B12", "F-02"),
    ci(
      "B18",
      "reference",
      BIND,
      "ORDERING is load-bearing — swapping two accounts changes B18"
    ),
    ci("B18", "TS", SELF, "AC03-b"),
    host("B18", "AC03-b"),
    ci(
      "B18",
      "Rust",
      BINDP,
      "every accepted declared set agrees across P1/P2/P3, range boundaries included",
      bindRust(
        "every accepted declared set agrees across P1/P2/P3, range boundaries included"
      )
    ),
    ci(
      "B18",
      "circuit/runtime",
      CIRCUIT,
      "B17 and B18 enter this circuit as opaque leaves, so RS-03 is NOT in scope here"
    ),
    local("B18", "F-08"),
    ci(
      "BIND nodes",
      "reference",
      BIND,
      "N1..N5 AND N6 each agree across producers, at three count profiles"
    ),
    ci("BIND nodes", "TS", SELF, "AC06-a"),
    host("BIND nodes", "AC06-a"),
    ci(
      "BIND nodes",
      "Rust",
      BINDP,
      "Rust's OWN emitted descriptor equals both TS renderings",
      bindRust("Rust's OWN emitted descriptor equals both TS renderings")
    ),
    ci("BIND nodes", "circuit/runtime", RELATION, CHILD_ORDER),
    local("BIND nodes", "F-02"),
    // Empty table / Merkle root
    ci(
      "empty table",
      "reference",
      "tests/psr1_tree.ts",
      "all 19 entries satisfy EMPTY[h+1] = H_NODE(EMPTY[h], EMPTY[h]), entry by entry"
    ),
    ci(
      "empty table",
      "TS",
      TREE,
      "element by element, never by comparing only entry 18"
    ),
    ci(
      "empty table",
      "Rust",
      TREE,
      "element by element, never by comparing only entry 18",
      treeRust("element by element, never by comparing only entry 18")
    ),
    none("empty table", "circuit/runtime", "A1 §14.1: n/a for the circuit"),
    ci(
      "Merkle root",
      "reference",
      TREE,
      "witnesses agree sibling by sibling and bit by bit across all three"
    ),
    ci(
      "Merkle root",
      "TS",
      TREE,
      "witnesses agree sibling by sibling and bit by bit across all three"
    ),
    ci(
      "Merkle root",
      "Rust",
      TREE,
      "witnesses agree sibling by sibling and bit by bit across all three",
      treeRust(
        "witnesses agree sibling by sibling and bit by bit across all three"
      )
    ),
    ci(
      "Merkle root",
      "circuit/runtime",
      RELATION,
      "the nullifier is derived from the SAME C proved in the tree"
    ),
    local("Merkle root", "F-05"),
    // B13 client objects (no reference producer exists for any of them)
    ...[
      "B03",
      "B16",
      "PDAs",
      "compression",
      "instruction",
      "account decoders",
      "replay",
      "recovery",
      "gate",
    ].map((o) => none(o, "reference", NO_REF)),
    ci("B03", "TS", SELF, "AC01-a"),
    host("B03", "AC01-a"),
    local("B03", "F-01"),
    ci("B16", "TS", SELF, "AC03-a"),
    host("B16", "AC03-a"),
    local("B16", "F-02"),
    ci("PDAs", "TS", SELF, "AC02-b"),
    host("PDAs", "AC02-b"),
    local("PDAs", "F-02"),
    ci("compression", "TS", SELF, "AC04-a"),
    host("compression", "AC04-a"),
    local("compression", "F-07"),
    ci("instruction", "TS", SELF, "AC05-a"),
    host("instruction", "AC05-a"),
    local("instruction", "F-01"),
    ci("account decoders", "TS", SELF, "AC07-a"),
    host("account decoders", "AC07-a", SERIALIZER),
    local("account decoders", "F-01"),
    ci("replay", "TS", SELF, "AC11-a"),
    host("replay", "AC11-a", SERIALIZER),
    local("replay", "F-05"),
    ci("recovery", "TS", SELF, "AC08-a"),
    host("recovery", "AC08-a", SERIALIZER),
    local("recovery", "F-04"),
    ci("gate", "TS", SELF, "AC13-a"),
    host("gate", "AC13-a", SERIALIZER),
    local("gate", "F-09"),
    // The NEM-GATE corpus (DF-03) and the identified static properties.
    ci(
      "NEM-GATE",
      "TS",
      "tests/psr1_nem_gate.ts",
      "twelve comparators, each naming exactly one OWNED item"
    ),
    ci(
      "NEM-GATE",
      "TS",
      "tests/psr1_nem_gate.ts",
      "no DEFERRED subject remains, and both former ones are ACTIVE"
    ),
    none(
      "AC-07c layout offsets",
      "Rust",
      "STATIC: AC07-c reads the IDL types layout; no execution credit"
    ),
    none(
      "AC-17 artifact identity",
      "circuit/runtime",
      "STATIC: §13.1 build and IDL digests; no execution credit"
    ),
    none("AC-18 mapping", "TS", "STATIC: this table; no execution credit"),
  ];

  it("AC18-a — every A1 and B13 object × target maps to evidence rows, validated per tier (static only)", () => {
    const pkg = JSON.parse(fs.readFileSync(rel("package.json"), "utf8"));
    const zk: string[] = pkg.scripts["test:zk-indexer"]
      .split(/\s+/)
      .filter((t: string) => t.endsWith(".ts"));
    const objects = [
      "H_FOLD",
      "N_GSCRIPT",
      "COMMIT",
      "NF",
      "TID",
      "B17",
      "B12",
      "B18",
      "BIND nodes",
      "empty table",
      "Merkle root",
      "B03",
      "B16",
      "PDAs",
      "compression",
      "instruction",
      "account decoders",
      "replay",
      "recovery",
      "gate",
    ];
    for (const object of objects)
      for (const target of ["reference", "TS", "Rust", "circuit/runtime"])
        expect(
          MAPPING.some((r) => r.object === object && r.target === target),
          `${object} × ${target}`
        ).to.equal(true);
    const titles = new Map<string, string[]>();
    const titlesOf = (f: string): string[] => {
      if (!titles.has(f)) titles.set(f, itTitles(f));
      return titles.get(f) as string[];
    };
    const named = (f: string, caseId: string): boolean =>
      titlesOf(f).some((t) => t === caseId || t.startsWith(`${caseId} — `));
    for (const r of MAPPING) {
      const what = `${r.object} × ${r.target} (${r.tier}, ${r.caseId ?? "-"})`;
      if (r.tier === "STATIC") {
        expect([r.entry, r.suite, r.caseId, r.rust], what).to.deep.equal([
          null,
          null,
          null,
          null,
        ]);
        expect(r.note, what).to.match(/^(A1 §14\.1|V2 §1\.3|STATIC)/);
        continue;
      }
      const suite = r.suite as string;
      expect(fs.existsSync(rel(suite)), `${what}: ${suite} exists`).to.equal(
        true
      );
      if (r.tier === "CI") {
        expect(r.entry, what).to.equal(ZK);
        expect(
          zk.filter((t) => t === suite).length,
          `${what}: registered once`
        ).to.equal(1);
      } else {
        expect(r.entry, what).to.equal(LOCAL_ENTRY);
        expect(suite, what).to.equal(FLOW_SUITE);
        expect(pkg.scripts["test:psr1-client-flow"], what).to.equal(
          FLOW_SCRIPT
        );
        expect(zk, what).to.not.include(FLOW_SUITE);
        expect(/^F-(0[0-9]|1[01])$/.test(r.caseId as string), what).to.equal(
          true
        );
      }
      expect(
        named(suite, r.caseId as string),
        `${what}: no it titled ${r.caseId}`
      ).to.equal(true);

      // Rows claiming Rust execution carry the exact command and the full test path.
      const claimsRust = r.target === "Rust" || r.tier === "LOCAL";
      expect(
        r.rust !== null,
        `${what}: Rust execution ${claimsRust ? "required" : "not claimed"}`
      ).to.equal(claimsRust);
      if (r.rust === null) continue;
      const x = r.rust;
      const argv = argvOf(x.kind, x.testPath);
      expect(x.cargo, `${what}: the exact command`).to.equal(
        ["cargo", ...argv].join(" ")
      );
      expect(x.kind === "flow", what).to.equal(r.tier === "LOCAL");
      if (x.kind === "flow") expect(x.cargo, what).to.equal(FLOW_COMMAND);
      expect(
        rustTestDeclared(x.kind, x.testPath),
        `${what}: #[test] ${x.testPath} is declared`
      ).to.equal(true);
      expect(
        suiteArgvs(suite).some((a) => a.join("\u0000") === argv.join("\u0000")),
        `${what}: ${suite} holds exactly this argv`
      ).to.equal(true);
      expect(
        /\bspawnSync\(\s*"cargo"/.test(fs.readFileSync(rel(suite), "utf8")),
        `${what}: ${suite} spawns cargo`
      ).to.equal(true);
      expect(
        named(suite, x.invokingCase),
        `${what}: invoking case ${x.invokingCase}`
      ).to.equal(true);
      if (x.role === SERIALIZER)
        expect([r.target, suite, x.testPath], what).to.deep.equal([
          "Rust",
          SELF,
          P_H,
        ]);
    }
    // Non-vacuity of the static checks themselves.
    expect(rustTestDeclared("lib", P_H)).to.equal(true);
    expect(rustTestDeclared("lib", `${P_H}_missing`)).to.equal(false);
    expect(
      rustTestDeclared(
        "lib",
        "instructions::psr1_transition::b13_client_parity::b13_client_transport_refuses_malformed_envelopes"
      )
    ).to.equal(true);
    expect(
      rustTestDeclared(
        "lib",
        "instructions::psr1_transition::emit_b13_client_parity"
      )
    ).to.equal(false);
    expect(rustTestDeclared("flow", FLOW_TEST)).to.equal(true);
    expect(rustTestDeclared("flow", "b13_flow_carrier_self_check")).to.equal(
      true
    );
    expect(rustTestDeclared("flow", "b13_no_such_test")).to.equal(false);
    expect(
      suiteArgvs(SELF).some((a) => a.join(" ") === HOST_ARGV.join(" "))
    ).to.equal(true);
    // NEM-GATE reports zero DEFERRED subjects.
    expect(fs.readFileSync(rel("tests/psr1_nem_gate.ts"), "utf8")).to.include(
      "const PINNED_DEFERRED_SUBJECTS: readonly string[] = [];"
    );
    // Exactly the 39 named CI cases, in order, one `it` each.
    const ids = [
      "CC-01",
      "CC-02",
      "AC01-a",
      "AC01-b",
      "AC02-a",
      "AC02-b",
      "AC02-c",
      "AC02-d",
      "AC03-a",
      "AC03-b",
      "AC03-c",
      "AC04-a",
      "AC04-b",
      "AC04-c",
      "AC04-d",
      "AC05-a",
      "AC05-b",
      "AC05-c",
      "AC05-d",
      "AC05-e",
      "AC06-a",
      "AC06-b",
      "AC07-a",
      "AC07-b",
      "AC07-c",
      "AC08-a",
      "AC08-b",
      "AC10-a",
      "AC11-a",
      "AC11-b",
      "AC11-c",
      "AC12-a",
      "AC12-b",
      "AC13-a",
      "AC13-b",
      "AC13-c",
      "AC15-a",
      "AC16-a",
      "AC18-a",
    ];
    const mine = titlesOf(SELF);
    expect(mine.length).to.equal(39);
    mine.forEach((t, i) =>
      expect(t.startsWith(`${ids[i]} — `), t).to.equal(true)
    );
  });
});
