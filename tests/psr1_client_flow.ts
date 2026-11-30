// PSR-1 Lite V1 — B13 client flow: the mandatory local real-proof tier.
//
// Authority: the B13 client-conformance implementation contract V2
// (SHA-256 2c375923…2060), §7.10, §10, §11.3 (F-00…F-11), §12.2 and §12.3.
//
// The deposit → observation → recipient recovery → later spend flow of §10.3, end to end:
// every PSR transaction is built, proved, compressed, encoded and SIGNED here in
// TypeScript, and executed from exactly those bytes by the LiteSVM carrier
// `b13_flow_carrier_execute_transcript` (#11). The carrier is invoked three times —
// I1 (genesis … ZR-02) inside F-01, I2 (I1 + N3 … OBS-b) inside F-07 and I3 (I2 + D3-old …
// D4b) inside F-09 — each re-executing the complete transcript from a fresh genesis; every
// capture is judged by the anchored §12.3.2 recognizer and the §12.3.4 frame checks, and
// F-11 requires every step already returned to come back byte-identical.
//
// Proving uses the retained B10 artifacts (§12.2): the final zkey at the manifest's
// recorded `~/…` location (HOME unchanged), the verification key and wasm beside it, the
// committed circuit source, and the R1CS named by B13_LOCAL_R1CS_PATH. A missing or
// digest-mismatching artifact FAILS F-00; nothing is skipped. Six proofs (D1, S2, D3, D3′,
// D4a, D4b) are generated and verified by the prover; N1 and N2 are refused at witness
// generation. Transient witness files live only inside the prover's own scratch
// directory, which it removes; this suite never writes a key or a witness anywhere.
//
// Implementation choices I-1…I-3 (result record §4.3): the invocation placement above;
// an observation-only step PRE-N3 immediately before N3; transaction-level failures
// (`tx=…`) never reach history, instruction-level failures (`ix=…`) reach it as failed.

import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawnSync } from "child_process";
import { TextDecoder } from "util";
import {
  Keypair,
  PublicKey,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";

import {
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  PSR1_V1_BN254_FR_MODULUS,
} from "../lib/psr1/constants";
import { initPsr1HFold } from "../lib/psr1/hfold";
import {
  initPsr1Delivery,
  psr1V1DeliveryOwnFromSecret,
  psr1V1RecipientDerive,
} from "../lib/psr1/delivery";
import { Psr1V1CommitmentTree } from "../lib/psr1/tree";
import { evaluatePsr1V1Relation } from "../lib/psr1/relation";
import type { Psr1V1RelationWitness } from "../lib/psr1/relation";
import type { Psr1SubmissionCore } from "../lib/psr1/submission_core";
import { constructNewAttempt } from "../lib/psr1/witness";
import type {
  Psr1ConstructedAttempt,
  Psr1TransitionIntent,
} from "../lib/psr1/witness";
import { Psr1ProverError, proveNewAttempt } from "../lib/psr1/prover";
import {
  PSR1_LITE_V1_CIRCUIT_NAME,
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_MANIFEST_PATH,
  inspectPsr1ProvingKey,
  loadPsr1ArtifactManifest,
  sha256OfFile,
} from "../lib/psr1/artifact_manifest";
import type { Psr1ArtifactManifest } from "../lib/psr1/artifact_manifest";
import {
  createLiveAttemptRecord,
  observeExpiry,
  promoteReplacement,
  rebuildRequirementForTerminatedAttempt,
} from "../lib/psr1/attempt_lifecycle";
import {
  Psr1V1Deployment,
  psr1V1Deployment,
  psr1V1DomainRegistrationAddress,
  psr1V1NullifierMarkerAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
} from "../lib/psr1/deployment";
import {
  Psr1V1ProgramSideContext,
  assertPsr1V1PresubmissionBind,
  psr1V1AssembleTransitionIntent,
  psr1V1Domain1InterfaceIdentity,
  psr1V1ProgramSideStatement,
} from "../lib/psr1/transition_intent";
import type { Psr1V1SpendInput } from "../lib/psr1/transition_intent";
import { psr1V1CompressProof } from "../lib/psr1/proof_compression";
import {
  Psr1V1TransitionAccounts,
  Psr1V1TransitionArgs,
  buildPsr1V1InitDomainInstruction,
  buildPsr1V1InitShardInstruction,
  buildPsr1V1TransitionInstruction,
  encodePsr1V1TransitionData,
  psr1V1ComputeUnitLimitInstruction,
  psr1V1TransitionArgsFromCore,
} from "../lib/psr1/instruction";
import {
  Psr1AccountDecodeRefusal,
  Psr1AccountSnapshot,
  decodePsr1V1DomainRegistration,
  decodePsr1V1NullifierMarker,
  decodePsr1V1PublicationRecord,
  decodePsr1V1ShardFrontier,
  decodePsr1V1TransitionAcceptedEvent,
  decodePsr1V1VerifierConfigHead,
} from "../lib/psr1/accounts";
import type { Psr1V1TransitionAcceptedEvent } from "../lib/psr1/accounts";
import {
  Psr1ObservedInstruction,
  Psr1ObservedTransaction,
  psr1V1MembershipPath,
  psr1V1ReplayShard,
  psr1V1TransitionInvocations,
} from "../lib/psr1/history";
import type {
  Psr1V1ShardReplay,
  Psr1V1TransitionInvocation,
} from "../lib/psr1/history";
import {
  Psr1RecipientRefusal,
  psr1V1RecipientScan,
} from "../lib/psr1/recipient";
import type { Psr1V1RecoveredOpening } from "../lib/psr1/recipient";
import {
  Psr1ZirAccountObservation,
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

/** §11.3 F-00 pins: the fresh `.so` (§13.1) and the committed artifact manifest. */
const SO_PATH = rel("target", "deploy", "shielded_pool_anchor.so");
const SO_SHA256 =
  "79c77afeec6a5a14401e43acdf6a748fa259c0d6bd653c06ca0bbe5b9920b0d3";
const MANIFEST_SHA256 =
  "fde638784728413fdcfbbd6ae6f144e4ff8facb188e0870203806c638e845cd2";
const R1CS_VARIABLE = "B13_LOCAL_R1CS_PATH";

/** §12.3.1: the flow carrier's test path — the `--exact` argument AND identity. */
const P_F = "b13_flow_carrier_execute_transcript";
const FLOW_ARGV: readonly string[] = Object.freeze([
  "test",
  "-p",
  "shielded_pool_anchor",
  "--test",
  "litesvm_psr1_client_flow",
  "--",
  "--ignored",
  "--exact",
  P_F,
  "--nocapture",
  "--test-threads=1",
]);
const FLOW_VARIABLE = "PSR1_B13_FLOW_CASES_V1";
const FLOW_BEGIN = "<<<PSR1_B13_FLOW_V1_BEGIN>>>";
const FLOW_END = "<<<PSR1_B13_FLOW_V1_END>>>";
const HOST_BEGIN = "<<<PSR1_B13_CLIENT_V1_BEGIN>>>";
const HOST_END = "<<<PSR1_B13_CLIENT_V1_END>>>";
const PACKET_LIMIT = 1232;
const AIRDROP = 10_000_000_000n;
const CHAIN_ID = 1n;

// §10.1 actors: test fixtures with no value.
const seeded = (b: number): Keypair =>
  Keypair.fromSeed(new Uint8Array(32).fill(b));
const ADMIN = seeded(0xa1);
const C = seeded(0xc2);
const P_C = seeded(0xc1);
const P_R = seeded(0xd1);
const R_SOL = seeded(0xd2);
const SK_R = 1302000001n;
const SK_C = 1302000002n;

// ── Small helpers ─────────────────────────────────────────────────────────────

const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const keyHex = (k: PublicKey): string => hexOf(k.toBytes());
const sha256Hex = (b: Buffer | string): string =>
  crypto.createHash("sha256").update(b).digest("hex");
const json = (v: unknown): string =>
  JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? x.toString() : x), 2) +
  "\n";

/** Strict hex: lowercase, even length, nothing else (never `Buffer`'s lenient decode). */
function fromHex(h: string): Uint8Array {
  if (typeof h !== "string" || !/^(?:[0-9a-f]{2})*$/.test(h))
    throw new Error("fromHex: not lowercase, even-length hex");
  return Uint8Array.from(Buffer.from(h, "hex"));
}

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

// ── Durable capture evidence (only with B13_EVIDENCE_DIR) ─────────────────────

let evidenceRunDir: string | null | undefined = undefined;

function evidenceRun(): string | null {
  if (evidenceRunDir !== undefined) return evidenceRunDir;
  const root = process.env.B13_EVIDENCE_DIR;
  if (root === undefined || root === "") return (evidenceRunDir = null);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const dir = path.join(
    path.resolve(root),
    `flow-run-${stamp}-pid${process.pid}`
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

// ── §12.3 — carrier capture and the anchored recognizer ───────────────────────

interface Capture {
  readonly argv: readonly string[];
  readonly status: number | null;
  readonly signal: string | null;
  readonly spawnError: string | null;
  readonly stdout: Buffer;
  readonly stderr: Buffer;
}

function runCarrier(envelope: string): Capture {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.FORCE_COLOR;
  env[FLOW_VARIABLE] = envelope;
  const r = spawnSync("cargo", FLOW_ARGV.slice(), {
    cwd: REPO_ROOT,
    env,
    shell: false,
    windowsHide: true,
    timeout: 60 * 60 * 1000,
    killSignal: "SIGKILL",
    maxBuffer: 256 * 1024 * 1024,
  });
  const err = r.error as NodeJS.ErrnoException | undefined;
  return {
    argv: FLOW_ARGV,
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
      envSet: [FLOW_VARIABLE],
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

const saveVerdict = (name: string, verdict: unknown): void =>
  writeEvidence(`${name}.verdict.json`, json(verdict));

// `code` is readable on both variants (this tsconfig is not strict).
type Outer =
  | {
      readonly ok: true;
      readonly code: "ACCEPTED";
      readonly frame: string[];
      readonly seconds: string;
    }
  | { readonly ok: false; readonly code: string };

const SUMMARY_OK =
  /^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in ([0-9]+\.[0-9]{2})s$/;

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

/** §12.3.2 for the flow carrier: `<F>` is exactly 1 (the target's other test). */
function recognizeSuccess(c: Capture): Outer {
  const fail = (code: string): Outer => ({ ok: false, code });
  if (c.spawnError !== null || c.signal !== null) return fail("H01_CAPTURE");
  if (c.status !== 0) return fail("H01_EXIT");
  if (!printableAscii(c.stdout)) return fail("H02_BYTES");
  const out = c.stdout.toString("latin1");
  const s = out.split("\n");
  if (s.length < 3 || s[0] !== "" || s[1] !== "running 1 test")
    return fail("H03_HEAD");
  if (s[2] !== `test ${P_F} ... `) return fail("H05_IDENTITY");
  if (
    occurrences(out, FLOW_BEGIN) !== 1 ||
    occurrences(out, FLOW_END) !== 1 ||
    out.includes(HOST_BEGIN) ||
    out.includes(HOST_END)
  )
    return fail("H06_SENTINELS");
  if (s[3] !== FLOW_BEGIN) return fail("H07_FRAME_START");
  const k = s.indexOf(FLOW_END);
  if (k < 5) return fail("H08_FRAME");
  const frame = s.slice(4, k);
  if (frame.some((line) => line === "")) return fail("H08_FRAME");
  if (s[k + 1] !== "ok") return fail("H09_STATUS");
  if (s[k + 2] !== "") return fail("H10_SUMMARY");
  const m = SUMMARY_OK.exec(s[k + 3] ?? "");
  if (m === null) return fail("H10_SUMMARY");
  if (s[k + 4] !== "" || s[k + 5] !== "" || s.length !== k + 6)
    return fail("H11_TAIL");
  return { ok: true, code: "ACCEPTED", frame, seconds: m[1] };
}

// ── The flow envelope ─────────────────────────────────────────────────────────

interface Step {
  readonly kind: "TX" | "OBS";
  readonly id: string;
  readonly slot: bigint;
  /** TX only: the complete serialized transaction, and the transaction itself. */
  readonly tx: VersionedTransaction | null;
  readonly wire: Buffer | null;
  readonly observe: readonly PublicKey[];
}

const GENESIS_LINE = `GENESIS|admin_seed=${"a1".repeat(
  32
)}|chain_id=${CHAIN_ID}|airdrops=${[ADMIN, C, P_C, P_R]
  .map((k) => `${keyHex(k.publicKey)}:${AIRDROP}`)
  .join(";")}`;

function envelopeOf(steps: readonly Step[]): string {
  const lines = ["B13FLOW|v=1", GENESIS_LINE];
  for (const s of steps) {
    const observe = s.observe.map(keyHex).join(",");
    lines.push(
      s.kind === "TX"
        ? `TX|${s.id}|slot=${s.slot}|wire=${hexOf(
            s.wire as Buffer
          )}|observe=${observe}`
        : `OBS|${s.id}|slot=${s.slot}|observe=${observe}`
    );
  }
  return lines.join("\n");
}

/** §10.12: a v0 message, no lookups, blockhash SHA-256("b13-flow-blockhash:" + id). */
function signedTx(
  id: string,
  payer: Keypair,
  signers: readonly Keypair[],
  instructions: readonly TransactionInstruction[]
): { readonly tx: VersionedTransaction; readonly wire: Buffer } {
  const blockhash = new PublicKey(
    crypto.createHash("sha256").update(`b13-flow-blockhash:${id}`).digest()
  ).toBase58();
  const message = new TransactionMessage({
    payerKey: payer.publicKey,
    recentBlockhash: blockhash,
    instructions: instructions.slice(),
  }).compileToV0Message([]);
  const tx = new VersionedTransaction(message);
  tx.sign(signers.slice());
  return { tx, wire: Buffer.from(tx.serialize()) };
}

const txStep = (
  id: string,
  slot: bigint,
  built: { readonly tx: VersionedTransaction; readonly wire: Buffer },
  observe: readonly PublicKey[]
): Step => ({ kind: "TX", id, slot, tx: built.tx, wire: built.wire, observe });
const obsStep = (
  id: string,
  slot: bigint,
  observe: readonly PublicKey[]
): Step => ({ kind: "OBS", id, slot, tx: null, wire: null, observe });

/** The IX lines the carrier must report for the bytes this suite submitted. */
function expectedIxLines(id: string, tx: VersionedTransaction): string[] {
  const m = tx.message;
  const keys = m.staticAccountKeys;
  const h = m.header;
  const signed = h.numRequiredSignatures;
  const writable = (i: number): boolean =>
    i < signed
      ? i < signed - h.numReadonlySignedAccounts
      : i < keys.length - h.numReadonlyUnsignedAccounts;
  return m.compiledInstructions.map(
    (ix, t) =>
      `IX|${id}|${t}|program=${keyHex(
        keys[ix.programIdIndex]
      )}|accounts=${ix.accountKeyIndexes
        .map(
          (a) =>
            `${keyHex(keys[a])}/w${writable(a) ? 1 : 0}s${a < signed ? 1 : 0}`
        )
        .join(",")}|data=${hexOf(ix.data)}`
  );
}

// ── §12.3.4 for the flow carrier: the closed frame grammar ───────────────────

interface Account {
  readonly owner: Uint8Array;
  readonly lamports: bigint;
  readonly executable: boolean;
  readonly data: Uint8Array;
}

interface StepResult {
  readonly id: string;
  readonly slot: bigint;
  readonly status: "OK" | "ERR" | "OBSERVED";
  readonly err: string | null;
  readonly fee: bigint | null;
  readonly cu: bigint | null;
  readonly sig: string | null;
  /** Every frame line of this step, in order (F-11 compares them byte for byte). */
  readonly lines: readonly string[];
  readonly ix: readonly string[];
  readonly inner: readonly {
    readonly top: number;
    readonly k: number;
    readonly program: string;
    readonly accounts: readonly string[];
    readonly data: string;
  }[];
  readonly logs: readonly string[];
  readonly accounts: ReadonlyMap<string, Account | null>;
}

interface Frame {
  readonly genesisLine: string;
  readonly rent: Readonly<Record<string, bigint>>;
  readonly steps: ReadonlyMap<string, StepResult>;
}

type Content =
  | { readonly ok: true; readonly code: "ACCEPTED"; readonly frame: Frame }
  | { readonly ok: false; readonly code: string };

const H32 = /^[0-9a-f]{64}$/;
const HEX = /^(?:[0-9a-f]{2})*$/;
const DEC = /^(0|[1-9][0-9]*)$/;
const U64_MAX = (1n << 64n) - 1n;
const U32_MAX = 4294967295n;
/** A canonical decimal no greater than `max`, checked before any Number conversion. */
const isDecAtMost = (v: string, max: bigint): boolean =>
  DEC.test(v) && v.length <= max.toString().length && BigInt(v) <= max;
const isU64 = (v: string): boolean => isDecAtMost(v, U64_MAX);
const BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const UTF8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Canonical base64 only: the alphabet and padding of `BASE64`, AND the bytes must
 * re-encode to exactly the same text (non-zero padding bits are refused, never
 * normalized). Returns null for anything else.
 */
function canonicalBase64(b64: string): Buffer | null {
  if (!BASE64.test(b64)) return null;
  const bytes = Buffer.from(b64, "base64");
  return bytes.toString("base64") === b64 ? bytes : null;
}

const BASE64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * TEST INPUT ONLY: the same bytes as a padded canonical `b64`, re-spelled with a non-zero
 * unused padding bit (a decoder that normalizes would not notice). Null without padding.
 */
function nonCanonicalBase64(b64: string): string | null {
  const pad = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0;
  if (pad === 0) return null;
  const at = b64.length - pad - 1;
  const v = BASE64_ALPHABET.indexOf(b64[at]);
  return b64.slice(0, at) + BASE64_ALPHABET[v | 1] + b64.slice(at + 1);
}

/** Strict UTF-8: invalid sequences are refused, and the text must re-encode exactly. */
function strictUtf8(bytes: Buffer): string | null {
  let text: string;
  try {
    text = UTF8.decode(bytes);
  } catch {
    return null;
  }
  return Buffer.from(text, "utf8").equals(bytes) ? text : null;
}
const ERR_CANONICAL =
  /^(?:ix=(0|[1-9][0-9]*):(?:custom=(0|[1-9][0-9]*)|[^|]+)|tx=[^|]+)$/;

/** Parse `k=v` fields at fixed positions; null unless the names are exactly `names`. */
function fields(
  parts: readonly string[],
  names: readonly string[]
): Record<string, string> | null {
  if (parts.length !== names.length) return null;
  const out: Record<string, string> = {};
  for (let i = 0; i < names.length; i += 1) {
    const p = parts[i];
    const at = p.indexOf("=");
    if (at < 0 || p.slice(0, at) !== names[i]) return null;
    out[names[i]] = p.slice(at + 1);
  }
  return out;
}

/**
 * §12.3.4 items 1–3 (item 4 is F-11's): the envelope digest and line count, the GENESIS
 * line, then for every envelope step, in order, exactly one STEP line of its kind's
 * variant, the IX lines of the submitted bytes (TX), INNER and LOG lines (TX only), and
 * exactly one ACCT line per observed address in list order. Every value is checked for
 * its complete representation; nothing else may appear.
 */
function flowContent(
  frame: readonly string[],
  envelope: string,
  steps: readonly Step[]
): Content {
  const fail = (code: string): Content => ({ ok: false, code });
  if (
    frame[0] !==
    `ENVELOPE|sha256=${sha256Hex(envelope)}|lines=${
      envelope.split("\n").length
    }`
  )
    return fail("C1_ENVELOPE");
  const g = frame[1]?.split("|") ?? [];
  const gen =
    g[0] === "GENESIS"
      ? fields(g.slice(1), [
          "program",
          "config",
          "rent0",
          "rent8",
          "rent58",
          "rent244",
          "rent436",
          "rent1654",
        ])
      : null;
  if (
    gen === null ||
    !H32.test(gen.program) ||
    !H32.test(gen.config) ||
    !Object.entries(gen)
      .filter(([k]) => k.startsWith("rent"))
      .every(([, v]) => isU64(v))
  )
    return fail("C3_GENESIS");
  const rent: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(gen))
    if (k.startsWith("rent")) rent[k] = BigInt(v);

  const results = new Map<string, StepResult>();
  let n = 2;
  for (const step of steps) {
    const stepLines: string[] = [];
    const take = (): string | undefined => {
      const line = frame[n];
      if (line !== undefined) stepLines.push(line);
      n += 1;
      return line;
    };
    const head = take()?.split("|") ?? [];
    if (head[0] !== "STEP" || head[1] !== step.id) return fail("C2_STEP_ORDER");
    let status: StepResult["status"];
    let err: string | null = null;
    let fee: bigint | null = null;
    let cu: bigint | null = null;
    let sig: string | null = null;
    if (step.kind === "OBS") {
      const f = fields(head.slice(2), ["slot", "status"]);
      if (
        f === null ||
        f.slot !== step.slot.toString() ||
        f.status !== "OBSERVED"
      )
        return fail("C2_STEP_VARIANT");
      status = "OBSERVED";
    } else {
      const ok = fields(head.slice(2), ["slot", "status", "fee", "cu", "sig"]);
      const bad = fields(head.slice(2), [
        "slot",
        "status",
        "err",
        "fee",
        "cu",
        "sig",
      ]);
      const f = ok ?? bad;
      if (
        f === null ||
        f.slot !== step.slot.toString() ||
        (ok !== null && ok.status !== "OK") ||
        (bad !== null && (bad.status !== "ERR" || !ERR_CANONICAL.test(bad.err)))
      )
        return fail("C2_STEP_VARIANT");
      if (!isU64(f.fee) || !isU64(f.cu) || !/^[0-9a-f]{128}$/.test(f.sig))
        return fail("C4_VALUE");
      // The signature is the first one carried in the submitted wire bytes.
      if (f.sig !== hexOf((step.tx as VersionedTransaction).signatures[0]))
        return fail("C4_SIGNATURE");
      status = ok !== null ? "OK" : "ERR";
      err = bad !== null ? bad.err : null;
      fee = BigInt(f.fee);
      cu = BigInt(f.cu);
      sig = f.sig;
    }
    const ix: string[] = [];
    const inner: StepResult["inner"][number][] = [];
    const logs: string[] = [];
    if (step.kind === "TX") {
      // One IX line per top-level instruction — exactly the submitted bytes.
      for (const want of expectedIxLines(
        step.id,
        step.tx as VersionedTransaction
      )) {
        const line = take();
        if (line !== want) return fail("C3_IX");
        ix.push(line);
      }
      // INNER: `t` is a top-level index of THIS message, groups ascend by `t`, and
      // within a group `k` runs 0, 1, 2, … without a gap or repeat; `stack` is a u32.
      // Every index is bounds-checked as text before it is converted.
      while ((frame[n] ?? "").startsWith(`INNER|${step.id}|`)) {
        const p = (take() as string).split("|");
        const f = fields(p.slice(4), ["stack", "program", "accounts", "data"]);
        if (
          f === null ||
          !isDecAtMost(p[2], BigInt(ix.length - 1)) ||
          !isDecAtMost(p[3], U32_MAX) ||
          !isDecAtMost(f.stack, U32_MAX) ||
          !H32.test(f.program) ||
          !(
            f.accounts === "" || f.accounts.split(",").every((a) => H32.test(a))
          ) ||
          !HEX.test(f.data)
        )
          return fail("C3_INNER");
        const top = Number(p[2]);
        const k = Number(p[3]);
        const last = inner[inner.length - 1];
        if (last !== undefined && top < last.top) return fail("C3_INNER");
        if (k !== (last !== undefined && last.top === top ? last.k + 1 : 0))
          return fail("C3_INNER");
        inner.push({
          top,
          k,
          program: f.program,
          accounts: f.accounts === "" ? [] : f.accounts.split(","),
          data: f.data,
        });
      }
      // LOG: indices 0, 1, 2, …; canonical base64 of valid UTF-8 only.
      while ((frame[n] ?? "").startsWith(`LOG|${step.id}|`)) {
        const p = (take() as string).split("|");
        if (p.length !== 4 || p[2] !== logs.length.toString())
          return fail("C3_LOG");
        const bytes = canonicalBase64(p[3]);
        const text = bytes === null ? null : strictUtf8(bytes);
        if (text === null) return fail("C3_LOG");
        logs.push(text);
      }
    }
    const accounts = new Map<string, Account | null>();
    for (const address of step.observe) {
      const p = take()?.split("|") ?? [];
      if (p[0] !== "ACCT" || p[1] !== step.id || p[2] !== keyHex(address))
        return fail("C3_ACCT");
      const absent = fields(p.slice(3), ["exists"]);
      const present = fields(p.slice(3), [
        "exists",
        "owner",
        "lamports",
        "executable",
        "data",
      ]);
      if (absent !== null && absent.exists === "0") {
        accounts.set(p[2], null);
        continue;
      }
      if (
        present === null ||
        present.exists !== "1" ||
        !H32.test(present.owner) ||
        !isU64(present.lamports) ||
        !/^[01]$/.test(present.executable) ||
        !HEX.test(present.data)
      )
        return fail("C3_ACCT");
      accounts.set(p[2], {
        owner: fromHex(present.owner),
        lamports: BigInt(present.lamports),
        executable: present.executable === "1",
        data: fromHex(present.data),
      });
    }
    results.set(step.id, {
      id: step.id,
      slot: step.slot,
      status,
      err,
      fee,
      cu,
      sig,
      lines: stepLines,
      ix,
      inner,
      logs,
      accounts,
    });
  }
  if (n !== frame.length) return fail("C2_EXTRA_LINES");
  return {
    ok: true,
    code: "ACCEPTED",
    frame: { genesisLine: frame[1], rent, steps: results },
  };
}

interface FrameMutation {
  readonly name: string;
  readonly stdout: string;
  readonly expected: string;
}

/**
 * In-memory INNER / LOG malformations of a captured carrier stdout, each leaving the
 * §12.3.2 form intact so that §12.3.4 alone must refuse it (F-11). A mutation the capture
 * cannot host (no padded LOG payload, say) is simply not produced; F-11 requires all.
 */
function frameParserMutations(out: string): FrameMutation[] {
  const lines = out.split("\n");
  const res: FrameMutation[] = [];
  const add = (
    name: string,
    i: number,
    replacement: readonly string[],
    expected: string
  ): void => {
    const changed = [
      ...lines.slice(0, i),
      ...replacement,
      ...lines.slice(i + 1),
    ];
    res.push({ name, stdout: changed.join("\n"), expected });
  };
  const edit = (line: string, changes: Record<number, string>): string => {
    const parts = line.split("|");
    for (const [i, v] of Object.entries(changes)) parts[Number(i)] = v;
    return parts.join("|");
  };
  // Two consecutive INNER lines of one step and one top-level group — preferably a group
  // that can also host the order violation (t ≥ 1, or a later top-level index exists).
  const ixCountOf = (id: string): number =>
    lines.filter((l) => l.startsWith(`IX|${id}|`)).length;
  const pairs = lines
    .map((l, i) => ({ a: l.split("|"), b: (lines[i + 1] ?? "").split("|"), i }))
    .filter(
      ({ a, b }) =>
        a[0] === "INNER" && b[0] === "INNER" && a[1] === b[1] && a[2] === b[2]
    );
  const orderable = pairs.find(
    ({ a }) => Number(a[2]) >= 1 || Number(a[2]) + 1 < ixCountOf(a[1])
  );
  const pair = (orderable ?? pairs[0])?.i ?? -1;
  if (pair >= 0) {
    const p = lines[pair].split("|");
    const ixCount = ixCountOf(p[1]);
    const t = Number(p[2]);
    add(
      "INNER t out of range",
      pair,
      [edit(lines[pair], { 2: String(ixCount) })],
      "C3_INNER"
    );
    add(
      "INNER t with a leading zero",
      pair,
      [edit(lines[pair], { 2: `0${p[2]}` })],
      "C3_INNER"
    );
    add(
      "INNER k beyond u32",
      pair,
      [edit(lines[pair], { 3: "99999999999999999999" })],
      "C3_INNER"
    );
    add(
      "INNER stack beyond u32",
      pair,
      [edit(lines[pair], { 4: "stack=4294967296" })],
      "C3_INNER"
    );
    add("INNER k duplicated", pair, [lines[pair], lines[pair]], "C3_INNER");
    add("INNER k gap", pair, [], "C3_INNER");
    if (t >= 1)
      add(
        "INNER groups out of order",
        pair + 1,
        [edit(lines[pair + 1], { 2: String(t - 1), 3: "0" })],
        "C3_INNER"
      );
    else if (t + 1 < ixCount)
      add(
        "INNER groups out of order",
        pair,
        [edit(lines[pair], { 2: String(t + 1), 3: "0" })],
        "C3_INNER"
      );
  }
  const padded = lines.findIndex(
    (l) => l.startsWith("LOG|") && nonCanonicalBase64(l.split("|")[3]) !== null
  );
  if (padded >= 0)
    add(
      "LOG non-canonical base64 (same bytes)",
      padded,
      [
        edit(lines[padded], {
          3: nonCanonicalBase64(lines[padded].split("|")[3]) as string,
        }),
      ],
      "C3_LOG"
    );
  const firstLog = lines.findIndex((l) => l.startsWith("LOG|"));
  if (firstLog >= 0) {
    add(
      "LOG invalid UTF-8",
      firstLog,
      [
        edit(lines[firstLog], {
          3: Buffer.from([0xff, 0xfe]).toString("base64"),
        }),
      ],
      "C3_LOG"
    );
    add(
      "LOG index gap",
      firstLog,
      [
        edit(lines[firstLog], {
          2: String(Number(lines[firstLog].split("|")[2]) + 1),
        }),
      ],
      "C3_LOG"
    );
  }
  return res;
}

const FRAME_PARSER_MUTATIONS: readonly string[] = [
  "INNER t out of range",
  "INNER t with a leading zero",
  "INNER k beyond u32",
  "INNER stack beyond u32",
  "INNER k duplicated",
  "INNER k gap",
  "INNER groups out of order",
  "LOG non-canonical base64 (same bytes)",
  "LOG invalid UTF-8",
  "LOG index gap",
];

// ── Observations rebuilt from the carrier's frame ─────────────────────────────

/**
 * History observations (I-3): a step that landed — status OK, or an instruction-level
 * failure — becomes one observed transaction built from its IX / INNER lines; a
 * transaction-level refusal (`tx=…`) never reached the ledger and is not supplied.
 */
function observationsOf(
  frame: Frame,
  steps: readonly Step[]
): Psr1ObservedTransaction[] {
  const out: Psr1ObservedTransaction[] = [];
  const perSlot = new Map<string, number>();
  for (const step of steps) {
    if (step.kind !== "TX") continue;
    const r = frame.steps.get(step.id) as StepResult;
    if (r.status === "ERR" && !(r.err as string).startsWith("ix=")) continue;
    const keys: string[] = [];
    const indexOf = (h: string): number => {
      if (!keys.includes(h)) keys.push(h);
      return keys.indexOf(h);
    };
    const instructions: Psr1ObservedInstruction[] = r.ix.map((line) => {
      const p = line.split("|");
      const program = p[3].slice("program=".length);
      const accounts = p[4].slice("accounts=".length);
      return {
        programIdIndex: indexOf(program),
        accounts:
          accounts === ""
            ? []
            : accounts.split(",").map((a) => indexOf(a.split("/")[0])),
        data: fromHex(p[5].slice("data=".length)),
      };
    });
    const tops = [...new Set(r.inner.map((x) => x.top))];
    const innerInstructions = tops.map((top) => ({
      topLevelIndex: top,
      instructions: r.inner
        .filter((x) => x.top === top)
        .map((x) => ({
          programIdIndex: indexOf(x.program),
          accounts: x.accounts.map(indexOf),
          data: fromHex(x.data),
        })),
    }));
    const slotKey = step.slot.toString();
    const blockIndex = perSlot.get(slotKey) ?? 0;
    perSlot.set(slotKey, blockIndex + 1);
    out.push({
      signature: fromHex(r.sig as string),
      slot: step.slot,
      blockIndex,
      succeeded: r.status === "OK",
      accountKeys: keys.map(fromHex),
      instructions,
      innerInstructions,
    });
  }
  return out;
}

function accountOf(
  frame: Frame,
  stepId: string,
  address: PublicKey
): Account | null {
  const step = frame.steps.get(stepId);
  if (step === undefined) throw new Error(`no step ${stepId}`);
  const key = keyHex(address);
  if (!step.accounts.has(key))
    throw new Error(`step ${stepId} did not observe ${key}`);
  return step.accounts.get(key) as Account | null;
}

function snapshotOf(
  frame: Frame,
  stepId: string,
  address: PublicKey
): Psr1AccountSnapshot {
  const a = accountOf(frame, stepId, address);
  if (a === null) throw new Error(`${keyHex(address)} absent at ${stepId}`);
  return {
    address: address.toBytes(),
    owner: Uint8Array.from(a.owner),
    lamports: a.lamports,
    executable: a.executable,
    data: Uint8Array.from(a.data),
  };
}

const lamportsAt = (
  frame: Frame,
  stepId: string,
  address: PublicKey
): bigint => {
  const a = accountOf(frame, stepId, address);
  return a === null ? 0n : a.lamports;
};

/** Anchor's event discriminator: `SHA-256("event:Psr1TransitionAccepted")[0..8]`. */
const ACCEPTED_EVENT_DISCRIMINATOR = crypto
  .createHash("sha256")
  .update("event:Psr1TransitionAccepted")
  .digest()
  .subarray(0, 8);

/**
 * Every `Psr1TransitionAccepted` event in a step's logs. A `Program data:` payload must be
 * canonical base64 (else this throws). A payload bearing the event's discriminator is
 * decoded strictly — a malformed one throws, even beside a valid one; a well-formed
 * payload with any other discriminator is an unrelated event and is ignored.
 */
function eventsOf(step: StepResult): Psr1V1TransitionAcceptedEvent[] {
  const out: Psr1V1TransitionAcceptedEvent[] = [];
  for (const line of step.logs) {
    if (!line.startsWith("Program data: ")) continue;
    const payload = line.slice("Program data: ".length);
    const bytes = canonicalBase64(payload);
    if (bytes === null)
      throw new Error(
        `${step.id}: a Program data payload is not canonical base64`
      );
    if (
      bytes.length >= 8 &&
      bytes.subarray(0, 8).equals(ACCEPTED_EVENT_DISCRIMINATOR)
    )
      out.push(decodePsr1V1TransitionAcceptedEvent(Uint8Array.from(bytes)));
  }
  return out;
}

// ── The relation evaluated on a CONSTRUCTED attempt (F-06) ────────────────────

/**
 * The production evaluator's witness for an attempt this suite constructed, read from the
 * construction product's own circom input; each active output's `r` and `nk` come from the
 * delivery producer under the recipient's secret (every flow output belongs to R).
 */
function relationWitnessOf(
  a: Psr1ConstructedAttempt,
  recipientSecret: bigint
): Psr1V1RelationWitness {
  const ci = a.circomInput as unknown as Record<string, unknown>;
  const big = (v: unknown): bigint => BigInt(v as string);
  const row = (k: string): unknown[] => ci[k] as unknown[];
  const cell = (k: string, i: number, j?: number): bigint =>
    big(j === undefined ? row(k)[i] : (row(k)[i] as unknown[])[j]);
  const context = {
    b01: big(ci.B01),
    b02: big(ci.B02),
    b03: big(ci.B03),
    b04: big(ci.B04),
  };
  const e = big(ci.B11);
  const nOutPos = Number(big(ci.B08));
  return {
    publicBind: a.bind,
    leaves: a.leaves,
    nInActive: Number(big(ci.B06)),
    nOutPos,
    effectLeg: Number(big(ci.B14)),
    admitted: big(ci.B13b),
    settled: big(ci.B13c),
    interfaceId: big(ci.B16),
    legDomain: big(ci.B13a),
    wLo: big(ci.wLo),
    wHi: big(ci.wHi),
    b21: big(ci.B21),
    b17: big(ci.B17),
    b18: big(ci.B18),
    sk: big(ci.sk),
    e: big(ci.e),
    inputs: [0, 1].map((i) => ({
      g0: cell("inG0", i),
      tau1: cell("inTau", i, 0),
      delta1: cell("inDelta", i, 0),
      tau2: cell("inTau", i, 1),
      delta2: cell("inDelta", i, 1),
      own: cell("inOwn", i),
      dom: cell("inDom", i),
      rNote: cell("inRNote", i),
      nk: cell("inNk", i),
      siblings: (row("inSiblings")[i] as unknown[]).map(big),
      directions: (row("inDirections")[i] as unknown[]).map((d) =>
        Number(big(d))
      ),
    })),
    outputs: [0, 1].map((o) => {
      const derived =
        o < nOutPos
          ? psr1V1RecipientDerive({
              recipientSecret,
              context: { ephemeralPublic: e, outputSlot: o + 1, ...context },
            })
          : { r: 0n, nk: 0n };
      return {
        slotLabel: o + 1,
        g0: cell("outG0", o),
        tau1: cell("outTau", o, 0),
        delta1: cell("outDelta", o, 0),
        tau2: cell("outTau", o, 1),
        delta2: cell("outDelta", o, 1),
        own: cell("outOwn", o),
        y: cell("outY", o),
        dom: cell("outDom", o),
        rNote: derived.r,
        nk: derived.nk,
        ephemeralPublic: e,
        context,
      };
    }),
  };
}

// ── The suite ─────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B13 client flow (local real-proof tier)", function () {
  this.timeout(4 * 60 * 60 * 1000);

  let DEP: Psr1V1Deployment;
  let B16 = 0n;
  let OWN_R = 0n;
  let MANIFEST: Psr1ArtifactManifest;
  let ARTIFACTS: {
    circuitSource: string;
    r1cs: string;
    wasm: string;
    provingKey: string;
    verificationKey: string;
  };
  let SCRATCH = "";
  const proofs: { label: string; seconds: number; coreDigest: string }[] = [];
  const refusals: { label: string; cause: string }[] = [];
  const presubmission = new Map<string, boolean>();
  const allWires = new Map<string, number>();

  const address = {
    config: (): PublicKey => DEP.configAddress,
    registration: (): PublicKey => DEP.registrationAddress,
    frontier: (shard: bigint): PublicKey =>
      psr1V1ShardFrontierAddress(PROGRAM_ID, shard).address,
    record: (e: bigint): PublicKey =>
      psr1V1PublicationRecordAddress(PROGRAM_ID, psr1V1TransitionId(DEP.b03, e))
        .address,
    marker: (nf: bigint): PublicKey =>
      psr1V1NullifierMarkerAddress(PROGRAM_ID, nf).address,
  };

  /** Prove one attempt with the bound artifacts; the prover's scratch must be gone after. */
  const prove = (label: string, attempt: Psr1ConstructedAttempt) => {
    const t0 = Date.now();
    const core = proveNewAttempt({
      attempt,
      manifestPath: rel(PSR1_LITE_V1_MANIFEST_PATH),
      artifacts: ARTIFACTS,
      scratchDir: SCRATCH,
    });
    expect(fs.readdirSync(SCRATCH), `${label}: prover cleanup`).to.deep.equal(
      []
    );
    proofs.push({
      label,
      seconds: (Date.now() - t0) / 1000,
      coreDigest: core.coreDigestSha256,
    });
    return core;
  };

  // The three cumulative transcripts and their recognized frames.
  const I1: Step[] = [];
  const I2: Step[] = [];
  const I3: Step[] = [];
  const frames: Record<"I1" | "I2" | "I3", Frame | null> = {
    I1: null,
    I2: null,
    I3: null,
  };
  const captures: Partial<Record<"I1" | "I2" | "I3", Capture>> = {};
  const envelopes: Partial<Record<"I1" | "I2" | "I3", string>> = {};

  /** One carrier invocation: capture saved first, then §12.3.2, then §12.3.4. */
  const invoke = (name: "I1" | "I2" | "I3", steps: readonly Step[]): Frame => {
    const envelope = envelopeOf(steps);
    expect(Buffer.byteLength(envelope)).to.be.at.most(120_000);
    expect(steps.length).to.be.at.most(64);
    const c = runCarrier(envelope);
    saveCapture(`${name}_flow`, c, envelope);
    captures[name] = c;
    envelopes[name] = envelope;
    const outer = recognizeSuccess(c);
    const content = outer.ok
      ? flowContent(outer.frame, envelope, steps)
      : ({ ok: false, code: "OUTER_REJECTED" } as Content);
    saveVerdict(`${name}_flow`, {
      recognizer: "§12.3.2 (filtered out exactly 1)",
      outer: outer.code,
      seconds: outer.ok ? outer.seconds : null,
      frameLines: outer.ok ? outer.frame.length : null,
      content: content.code,
      steps: steps.length,
    });
    expect(c.spawnError, `${name}: spawn`).to.equal(null);
    expect(c.signal, `${name}: signal`).to.equal(null);
    expect(outer.code, `${name}: §12.3.2`).to.equal("ACCEPTED");
    expect(content.code, `${name}: §12.3.4`).to.equal("ACCEPTED");
    const frame = (content as Extract<Content, { ok: true }>).frame;
    frames[name] = frame;
    return frame;
  };
  const frameOf = (name: "I1" | "I2" | "I3"): Frame => {
    const f = frames[name];
    expect(f, `${name} was not recognized`).to.not.equal(null);
    return f as Frame;
  };
  const stepOf = (name: "I1" | "I2" | "I3", id: string): StepResult => {
    const s = frameOf(name).steps.get(id);
    expect(s, `${name} has no step ${id}`).to.not.equal(undefined);
    return s as StepResult;
  };

  /** A PSR transition step: CU limit + `psr1_transition`, pre-submission BIND asserted. */
  const transitionTx = (
    id: string,
    core: Psr1SubmissionCore,
    args: Psr1V1TransitionArgs,
    accounts: Psr1V1TransitionAccounts,
    ctx: Psr1V1ProgramSideContext,
    payer: Keypair,
    signers: readonly Keypair[],
    checkBind = true
  ) => {
    if (checkBind) {
      assertPsr1V1PresubmissionBind(
        core,
        psr1V1ProgramSideStatement(args, ctx)
      );
      presubmission.set(id, true);
    }
    const built = signedTx(id, payer, signers, [
      psr1V1ComputeUnitLimitInstruction(),
      buildPsr1V1TransitionInstruction(DEP, args, accounts),
    ]);
    allWires.set(id, built.wire.length);
    return built;
  };

  /**
   * The publication record a step observed at `PDA(["psr_pub", TID(B03, E)])` for
   * `core`: program-owned, rent-exempt, exactly `52 + 192·n` bytes, and decoding to the
   * V1 relation version, the core's E and its sealed ciphertexts, slot by slot.
   */
  const expectRecordOf = (
    f: Frame,
    stepId: string,
    core: Psr1SubmissionCore
  ): void => {
    const what = `${stepId}: record of E ${core.ephemeralPublic
      .toString(16)
      .slice(0, 8)}…`;
    const rec = snapshotOf(f, stepId, address.record(core.ephemeralPublic));
    expect(hexOf(rec.owner), what).to.equal(keyHex(PROGRAM_ID));
    expect(rec.executable, what).to.equal(false);
    expect(rec.data.length, what).to.equal(52 + 192 * core.nOutPos);
    expect(rec.lamports, what).to.equal(f.rent.rent244);
    const d = decodePsr1V1PublicationRecord(PROGRAM_ID, rec);
    expect(d.version, what).to.equal(ID_PSR1_RELATION_ENCODING_VERSION_V1);
    expect(d.ephemeralPublic, what).to.equal(core.ephemeralPublic);
    expect(d.payloads.length, what).to.equal(core.nOutPos);
    expect(d.payloads, what).to.deep.equal(
      core.ciphertexts.slice(0, core.nOutPos)
    );
  };

  // ── Flow state shared across the cases ─────────────────────────────────────
  let d1Core: Psr1SubmissionCore;
  let d1Attempt: Psr1ConstructedAttempt;
  let d1Args: Psr1V1TransitionArgs;
  let d1Commitment = 0n;
  let rOpening: Psr1V1RecoveredOpening;
  let replay1: Psr1V1ShardReplay;
  let spend: Psr1V1SpendInput;
  let s2Attempt: Psr1ConstructedAttempt;
  let s2Core: Psr1SubmissionCore;
  let s2Args: Psr1V1TransitionArgs;
  let d3Intent: Psr1TransitionIntent;
  let d3Attempt: Psr1ConstructedAttempt;
  let d3Core: Psr1SubmissionCore;
  let d3pCore: Psr1SubmissionCore;
  let d4aCore: Psr1SubmissionCore;
  let d4bCore: Psr1SubmissionCore;
  let n6E = 0n;

  const ring = (entries: readonly bigint[]): bigint[] => entries.slice();

  const depositIntent = (
    shard: bigint,
    lamports: bigint,
    output: {
      g0: bigint;
      tau1: bigint;
      delta1: bigint;
      tau2: bigint;
      delta2: bigint;
    },
    wLo: bigint,
    wHi: bigint
  ) =>
    psr1V1AssembleTransitionIntent({
      deployment: DEP,
      chainId: CHAIN_ID,
      destinationShardId: shard,
      ownerSecret: 0n,
      inputs: [],
      outputs: [{ recipientOwn: OWN_R, ...output }],
      effect: {
        admit: { lamports, depositor: C.publicKey.toBytes() },
        settle: null,
      },
      wLo,
      wHi,
    });
  const depositCtx = (shard: bigint): Psr1V1ProgramSideContext => ({
    deployment: DEP,
    chainId: CHAIN_ID,
    destinationShardId: shard,
    sources: [],
    domain: {
      interfaceIdentity: B16,
      depositor: C.publicKey.toBytes(),
      recipient: null,
    },
  });
  const depositAccounts = (shard: bigint): Psr1V1TransitionAccounts => ({
    payer: P_C.publicKey,
    destinationShardId: shard,
    sourceShardIds: [],
    depositor: C.publicKey,
    recipient: null,
  });
  const NO_KNOTS = { tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n };

  before(async function () {
    await initPsr1HFold();
    await initPsr1Delivery();
    DEP = psr1V1Deployment(PROGRAM_ID);
    B16 = psr1V1Domain1InterfaceIdentity();
    OWN_R = psr1V1DeliveryOwnFromSecret(SK_R);
    // §12.2: a fresh 0700 base under the OS temp directory; the prover creates and
    // removes its own private directory inside it on every call.
    SCRATCH = fs.mkdtempSync(path.join(os.tmpdir(), "b13-flow-"));
    fs.chmodSync(SCRATCH, 0o700);
  });

  after(function () {
    // Non-recursive on purpose: anything the prover left behind makes this throw.
    if (SCRATCH !== "" && fs.existsSync(SCRATCH)) fs.rmdirSync(SCRATCH);
  });

  // ── F-00 ───────────────────────────────────────────────────────────────────

  it("F-00 — preconditions: artifacts resolvable and digest-bound, the .so and manifest pinned", () => {
    const so = fs.existsSync(SO_PATH) ? sha256OfFile(SO_PATH) : "ABSENT";
    expect(so, "the .so digest (§13.1)").to.equal(SO_SHA256);
    const manifestPath = rel(PSR1_LITE_V1_MANIFEST_PATH);
    expect(sha256OfFile(manifestPath), "the manifest digest").to.equal(
      MANIFEST_SHA256
    );
    MANIFEST = loadPsr1ArtifactManifest(manifestPath);
    // The zkey through F-04's own default resolution (HOME unchanged).
    const key = inspectPsr1ProvingKey(MANIFEST, undefined);
    expect(key.retention).to.equal("retained-active");
    expect(key.present, `proving key at ${key.location}`).to.equal(true);
    expect(key.digestOk, "proving key digest").to.equal(true);
    expect(key.usable).to.equal(true);
    const store = path.dirname(key.location);
    const r1cs = process.env[R1CS_VARIABLE];
    expect(r1cs, `${R1CS_VARIABLE} is set`).to.be.a("string");
    expect(
      path.isAbsolute(r1cs as string),
      `${R1CS_VARIABLE} is absolute`
    ).to.equal(true);
    ARTIFACTS = {
      circuitSource: rel(PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
      r1cs: r1cs as string,
      wasm: path.join(
        store,
        `${PSR1_LITE_V1_CIRCUIT_NAME}_js`,
        `${PSR1_LITE_V1_CIRCUIT_NAME}.wasm`
      ),
      provingKey: key.location,
      verificationKey: path.join(store, "verification_key.json"),
    };
    const pinned: [string, string, string][] = [
      [
        "circuitSource",
        ARTIFACTS.circuitSource,
        MANIFEST.circuit_source_hash_sha256,
      ],
      ["r1cs", ARTIFACTS.r1cs, MANIFEST.r1cs_hash_sha256],
      ["wasm", ARTIFACTS.wasm, MANIFEST.wasm_hash_sha256],
      ["provingKey", ARTIFACTS.provingKey, MANIFEST.proving_key_hash_sha256],
      [
        "verificationKey",
        ARTIFACTS.verificationKey,
        MANIFEST.verification_key_hash_sha256,
      ],
    ];
    for (const [what, p, digest] of pinned) {
      expect(fs.existsSync(p), `${what} resolvable at ${p}`).to.equal(true);
      expect(sha256OfFile(p), `${what} digest`).to.equal(digest);
    }
    expect(MANIFEST.r1cs_hash_sha256.startsWith("fc206095")).to.equal(true);
    // The carrier source and the scratch base exist; nothing has run yet.
    expect(
      fs.existsSync(
        rel(
          "programs",
          "shielded_pool_anchor",
          "tests",
          "litesvm_psr1_client_flow.rs"
        )
      )
    ).to.equal(true);
    expect(fs.statSync(SCRATCH).mode & 0o777).to.equal(0o700);
    expect(fs.readdirSync(SCRATCH)).to.deep.equal([]);
  });

  // ── F-01 ───────────────────────────────────────────────────────────────────

  it("F-01 — genesis and TS-signed provisioning (I1: P1–P3, D1, ZR-01, ZR-02)", () => {
    // D1: (0,1), shard 1, A = 3,000,000 from C, output to own_R, window [100, 1,000].
    const d1Intent = depositIntent(
      1n,
      3_000_000n,
      {
        g0: 1_000_000n,
        tau1: 5_000n,
        delta1: 2_000_000n,
        tau2: 0n,
        delta2: 0n,
      },
      100n,
      1_000n
    );
    d1Attempt = constructNewAttempt(d1Intent.intent);
    d1Core = prove("D1", d1Attempt);
    d1Args = psr1V1TransitionArgsFromCore(d1Core, [], 3_000_000n, 0n);
    d1Commitment = d1Core.outputCommitments[0];
    const d1Observe = [
      address.config(),
      address.registration(),
      address.frontier(1n),
      address.frontier(2n),
      address.record(d1Core.ephemeralPublic),
      C.publicKey,
      P_C.publicKey,
    ];
    const d1 = transitionTx(
      "D1",
      d1Core,
      d1Args,
      depositAccounts(1n),
      depositCtx(1n),
      P_C,
      [P_C, C]
    );
    // ZR-02: D1's instruction in a refreshed envelope, re-signed by P_C and C.
    const zr02 = transitionTx(
      "ZR-02",
      d1Core,
      d1Args,
      depositAccounts(1n),
      depositCtx(1n),
      P_C,
      [P_C, C]
    );
    const provision = (id: string, ix: TransactionInstruction) => {
      const built = signedTx(id, ADMIN, [ADMIN], [ix]);
      allWires.set(id, built.wire.length);
      return built;
    };
    I1.push(
      txStep(
        "P1",
        10n,
        provision(
          "P1",
          buildPsr1V1InitShardInstruction(DEP, ADMIN.publicKey, 1n)
        ),
        [address.frontier(1n), address.config()]
      ),
      txStep(
        "P2",
        10n,
        provision(
          "P2",
          buildPsr1V1InitShardInstruction(DEP, ADMIN.publicKey, 2n)
        ),
        [address.frontier(2n)]
      ),
      txStep(
        "P3",
        10n,
        provision("P3", buildPsr1V1InitDomainInstruction(DEP, ADMIN.publicKey)),
        [address.registration()]
      ),
      txStep("D1", 500n, d1, d1Observe),
      // ZR-01: the exact D1 wire bytes again.
      txStep("ZR-01", 510n, d1, d1Observe),
      txStep("ZR-02", 520n, zr02, d1Observe)
    );
    const f = invoke("I1", I1);

    // Genesis: the IDL program and its config PDA; provisioning succeeded and decodes.
    expect(f.genesisLine.split("|").slice(1, 3)).to.deep.equal([
      `program=${keyHex(PROGRAM_ID)}`,
      `config=${keyHex(DEP.configAddress)}`,
    ]);
    for (const id of ["P1", "P2", "P3"])
      expect(stepOf("I1", id).status, id).to.equal("OK");
    expect(
      decodePsr1V1VerifierConfigHead(
        PROGRAM_ID,
        snapshotOf(f, "P1", address.config())
      )
    ).to.deep.equal({ chainId: CHAIN_ID, paused: false });
    for (const [id, shard] of [
      ["P1", 1n],
      ["P2", 2n],
    ] as [string, bigint][]) {
      const fr = decodePsr1V1ShardFrontier(
        PROGRAM_ID,
        snapshotOf(f, id, address.frontier(shard))
      );
      expect([
        fr.shardId,
        fr.bump,
        fr.nextAppendIndex,
        fr.ringNext,
      ]).to.deep.equal([
        shard,
        psr1V1ShardFrontierAddress(PROGRAM_ID, shard).bump,
        0,
        0,
      ]);
      expect(fr.ringEntries.every((e) => e === 0n)).to.equal(true);
      expect(snapshotOf(f, id, address.frontier(shard)).data.length).to.equal(
        1654
      );
    }
    const reg = snapshotOf(f, "P3", address.registration());
    expect(reg.data.length).to.equal(58);
    expect(reg.lamports).to.equal(f.rent.rent58);
    expect(decodePsr1V1DomainRegistration(PROGRAM_ID, reg)).to.deep.equal({
      domainId: 1n,
      interfaceIdentity: B16,
      active: true,
      liability: 0n,
      bump: psr1V1DomainRegistrationAddress(PROGRAM_ID).bump,
    });
    // Every step of I1 carried the bytes this suite signed (§12.3.4 checked the IX lines).
    expect([...f.steps.keys()]).to.deep.equal(I1.map((s) => s.id));
  });

  // ── F-02 ───────────────────────────────────────────────────────────────────

  it("F-02 — D1 executes from the TS bytes; record at the TS PDA; post-state §10.4", () => {
    const f = frameOf("I1");
    const step = stepOf("I1", "D1");
    expect(step.status, step.err ?? "").to.equal("OK");
    expect(presubmission.get("D1"), "BIND asserted before signing").to.equal(
      true
    );
    // The runtime accepted the TS-compressed proof and TS-encoded data it was given.
    const data = encodePsr1V1TransitionData(d1Args);
    expect(step.ix[1].endsWith(`|data=${data.toString("hex")}`)).to.equal(true);
    const k = psr1V1CompressProof(d1Core.proof.encoded);
    expect(data.subarray(8, 136).toString("hex")).to.equal(
      hexOf(Buffer.concat([k.proofA, k.proofB, k.proofC]))
    );
    // The program-side statement from the ACTUAL accounts equals the sealed core.
    const cfg = decodePsr1V1VerifierConfigHead(
      PROGRAM_ID,
      snapshotOf(f, "D1", address.config())
    );
    const regD = decodePsr1V1DomainRegistration(
      PROGRAM_ID,
      snapshotOf(f, "D1", address.registration())
    );
    const actual = psr1V1ProgramSideStatement(d1Args, {
      ...depositCtx(1n),
      chainId: cfg.chainId,
      domain: {
        interfaceIdentity: regD.interfaceIdentity,
        depositor: C.publicKey.toBytes(),
        recipient: null,
      },
    });
    assertPsr1V1PresubmissionBind(d1Core, actual);
    // The record sits at PDA(["psr_pub", TID(B03, E)]) and carries D1's ciphertext.
    const recAddr = address.record(d1Core.ephemeralPublic);
    const rec = snapshotOf(f, "D1", recAddr);
    expect(hexOf(rec.owner)).to.equal(keyHex(PROGRAM_ID));
    expect(rec.data.length).to.equal(244);
    expect(rec.lamports).to.equal(f.rent.rent244);
    const decoded = decodePsr1V1PublicationRecord(PROGRAM_ID, rec);
    expect(decoded.version).to.equal(ID_PSR1_RELATION_ENCODING_VERSION_V1);
    expect(decoded.ephemeralPublic).to.equal(d1Core.ephemeralPublic);
    expect(decoded.payloads).to.deep.equal([d1Core.ciphertexts[0]]);
    // Shard 2 is untouched by D1.
    expect(accountOf(f, "D1", address.frontier(2n))).to.deep.equal(
      accountOf(f, "P2", address.frontier(2n))
    );
    // Liability and the reserve, shard 1, balances.
    const reg = snapshotOf(f, "D1", address.registration());
    expect(decodePsr1V1DomainRegistration(PROGRAM_ID, reg).liability).to.equal(
      3_000_000n
    );
    expect(reg.lamports - f.rent.rent58).to.equal(3_000_000n);
    const tree = new Psr1V1CommitmentTree();
    tree.append(d1Commitment);
    const rootD1 = tree.root();
    const fr = decodePsr1V1ShardFrontier(
      PROGRAM_ID,
      snapshotOf(f, "D1", address.frontier(1n))
    );
    expect([fr.nextAppendIndex, fr.ringNext, fr.ringEntries[0]]).to.deep.equal([
      1,
      1,
      rootD1,
    ]);
    expect(lamportsAt(f, "D1", C.publicKey)).to.equal(AIRDROP - 3_000_000n);
    expect(lamportsAt(f, "D1", P_C.publicKey)).to.equal(
      AIRDROP - (step.fee as bigint) - f.rent.rent244
    );
    // The adopted event, only in this successful step.
    const d1Event = {
      destinationShardId: 1n,
      firstLeafIndex: 0,
      insertedCount: 1,
      postRoot: rootD1,
      admitLamports: 3_000_000n,
      settleLamports: 0n,
    };
    expect(eventsOf(step)).to.deep.equal([d1Event]);

    // Event handling, in memory on D1's actual event bytes: a well-formed unrelated
    // event is ignored; a malformed accepted event fails alone and beside a valid one;
    // a non-canonical payload fails.
    const dataLines = step.logs.filter((l) => l.startsWith("Program data: "));
    expect(dataLines.length).to.equal(1);
    const target = canonicalBase64(
      dataLines[0].slice("Program data: ".length)
    ) as Buffer;
    expect(target.subarray(0, 8).equals(ACCEPTED_EVENT_DISCRIMINATOR)).to.equal(
      true
    );
    const dataLine = (b: Buffer): string =>
      `Program data: ${b.toString("base64")}`;
    const withLogs = (logs: string[]): StepResult => ({ ...step, logs });
    const unrelated = Buffer.concat([
      crypto
        .createHash("sha256")
        .update("event:B13UnrelatedEvent")
        .digest()
        .subarray(0, 8),
      Buffer.from([1, 2, 3]),
    ]);
    expect(
      eventsOf(withLogs([dataLine(unrelated), dataLines[0], "Program log: x"]))
    ).to.deep.equal([d1Event]);
    expect(eventsOf(withLogs([dataLine(unrelated)]))).to.deep.equal([]);
    const truncated = target.subarray(0, target.length - 1);
    const badTag = Buffer.from(target);
    badTag[21] = 2;
    const malformed: [string, string[], string][] = [
      ["truncated, alone", [dataLine(truncated)], "WRONG_LENGTH"],
      [
        "truncated, beside a valid one",
        [dataLines[0], dataLine(truncated)],
        "WRONG_LENGTH",
      ],
      [
        "option tag 2, beside a valid one",
        [dataLine(badTag), dataLines[0]],
        "INVALID_BOOL",
      ],
    ];
    for (const [what, logs, cause] of malformed)
      expect(
        refusalOf(() => eventsOf(withLogs(logs)), Psr1AccountDecodeRefusal)
          .cause,
        what
      ).to.equal(cause);
    const respelled = nonCanonicalBase64(target.toString("base64"));
    expect(respelled, "the event payload is padded").to.not.equal(null);
    expect(Buffer.from(respelled as string, "base64").equals(target)).to.equal(
      true
    );
    expect(() =>
      eventsOf(withLogs([`Program data: ${respelled as string}`]))
    ).to.throw(/not canonical base64/);
  });

  // ── F-03 ───────────────────────────────────────────────────────────────────

  it("F-03 — ZR-01 is AlreadyProcessed; ZR-02 is refused 6070 and C is unchanged", () => {
    const f = frameOf("I1");
    const zr01 = stepOf("I1", "ZR-01");
    expect([zr01.status, zr01.err, zr01.fee]).to.deep.equal([
      "ERR",
      "tx=AlreadyProcessed",
      0n,
    ]);
    expect(zr01.sig).to.equal(stepOf("I1", "D1").sig);
    const zr02 = stepOf("I1", "ZR-02");
    expect([zr02.status, zr02.err]).to.deep.equal(["ERR", "ix=1:custom=6070"]);
    expect(zr02.sig).to.not.equal(stepOf("I1", "D1").sig);
    for (const id of ["ZR-01", "ZR-02"]) {
      expect(lamportsAt(f, id, C.publicKey), `${id}: C`).to.equal(
        lamportsAt(f, "D1", C.publicKey)
      );
      // D1's record, the reserve and both frontiers: owner, lamports, flag and bytes
      // exactly as D1 left them.
      for (const k of [
        address.record(d1Core.ephemeralPublic),
        address.registration(),
        address.frontier(1n),
        address.frontier(2n),
      ]) {
        const a = accountOf(f, id, k);
        expect(a, `${id}: ${keyHex(k)} exists`).to.not.equal(null);
        expect(a, `${id}: ${keyHex(k)}`).to.deep.equal(accountOf(f, "D1", k));
      }
      expect(eventsOf(stepOf("I1", id))).to.deep.equal([]);
    }
    // P_C per B12C §17 RULE 3: unchanged, or less exactly the reported fee.
    const before01 = lamportsAt(f, "D1", P_C.publicKey);
    expect(lamportsAt(f, "ZR-01", P_C.publicKey)).to.equal(before01);
    const delta02 = before01 - lamportsAt(f, "ZR-02", P_C.publicKey);
    expect([0n, zr02.fee]).to.deep.include(delta02);
  });

  // ── F-04 ───────────────────────────────────────────────────────────────────

  const invocationOf = (
    name: "I1" | "I2" | "I3",
    steps: readonly Step[],
    id: string
  ): Psr1V1TransitionInvocation => {
    const sig = stepOf(name, id).sig as string;
    const found = psr1V1TransitionInvocations(
      PROGRAM_ID.toBytes(),
      observationsOf(frameOf(name), steps)
    ).filter((i) => hexOf(i.signature) === sig);
    expect(found.length, `${id} invocation`).to.equal(1);
    return found[0];
  };
  const scan = (
    secret: bigint,
    name: "I1" | "I2" | "I3",
    steps: readonly Step[],
    id: string,
    e: bigint
  ) => ({
    recipientSecret: secret,
    programId: PROGRAM_ID.toBytes(),
    configAccount: snapshotOf(frameOf(name), id, address.config()),
    transition: invocationOf(name, steps, id),
    publicationRecordAccount: snapshotOf(frameOf(name), id, address.record(e)),
  });

  it("F-04 — recipient recovery from actual bytes: R owns D1 slot 1, C owns nothing", () => {
    const input = scan(SK_R, "I1", I1, "D1", d1Core.ephemeralPublic);
    const owned = psr1V1RecipientScan(input).owned;
    expect(owned.length).to.equal(1);
    rOpening = owned[0];
    expect(rOpening.outputSlot).to.equal(1);
    expect(rOpening.commitment).to.equal(d1Commitment);
    expect([
      rOpening.g0,
      rOpening.tau1,
      rOpening.delta1,
      rOpening.tau2,
      rOpening.delta2,
      rOpening.dom,
      rOpening.own,
    ]).to.deep.equal([1_000_000n, 5_000n, 2_000_000n, 0n, 0n, 1n, OWN_R]);
    expect(
      psr1V1RecipientScan(scan(SK_C, "I1", I1, "D1", d1Core.ephemeralPublic))
        .owned
    ).to.deep.equal([]);
    // The recipient phase receives public bytes and sk_R only: nothing else enters.
    for (const key of ["plaintext", "e", "opening", "witness", "nk"])
      expect(
        refusalOf(
          () => psr1V1RecipientScan({ ...input, [key]: 1n } as never),
          Psr1RecipientRefusal
        ).cause,
        key
      ).to.equal("SCHEMA_UNKNOWN_KEY");
  });

  // ── F-05 ───────────────────────────────────────────────────────────────────

  it("F-05 — replay of the carrier's history and membership of D1's note (root index 0)", () => {
    const f = frameOf("I1");
    const txs = observationsOf(f, I1);
    // ZR-01 never landed (tx-level); ZR-02 landed and failed (I-3).
    expect(txs.map((t) => [t.slot, t.blockIndex, t.succeeded])).to.deep.equal([
      [10n, 0, true],
      [10n, 1, true],
      [10n, 2, true],
      [500n, 0, true],
      [520n, 0, false],
    ]);
    replay1 = psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 1n,
      transactions: txs,
      frontier: {
        ...snapshotOf(f, "ZR-02", address.frontier(1n)),
        contextSlot: 520n,
      },
    });
    expect(
      replay1.insertions.map((i) => [i.leafIndex, i.commitment])
    ).to.deep.equal([[0, d1Commitment]]);
    expect(replay1.batches.length).to.equal(1);
    const path0 = psr1V1MembershipPath(replay1, replay1.frontier, 0, 0);
    expect(path0.root).to.equal(replay1.frontier.ringEntries[0]);
    expect(path0.siblings.length).to.equal(18);
    spend = {
      opening: rOpening,
      leafIndex: path0.leafIndex,
      siblings: path0.siblings,
      shardId: 1n,
    };
    // Shard 2: provisioned, nothing written — against its latest observation (ZR-02,
    // slot 520), the same context as every transaction supplied.
    const replay2 = psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 2n,
      transactions: txs,
      frontier: {
        ...snapshotOf(f, "ZR-02", address.frontier(2n)),
        contextSlot: 520n,
      },
    });
    expect(replay2.insertions).to.deep.equal([]);
    expect(replay2.batches).to.deep.equal([]);
    expect(replay2.frontier.nextAppendIndex).to.equal(0);
  });

  // ── F-06 ───────────────────────────────────────────────────────────────────

  const spendIntent = (
    output: {
      g0: bigint;
      tau1: bigint;
      delta1: bigint;
      tau2: bigint;
      delta2: bigint;
    },
    settle: bigint,
    wLo: bigint,
    wHi: bigint
  ) =>
    psr1V1AssembleTransitionIntent({
      deployment: DEP,
      chainId: CHAIN_ID,
      destinationShardId: 1n,
      ownerSecret: SK_R,
      inputs: [spend],
      outputs: [{ recipientOwn: OWN_R, ...output }],
      effect: {
        admit: null,
        settle:
          settle > 0n
            ? { lamports: settle, recipient: R_SOL.publicKey.toBytes() }
            : null,
      },
      wLo,
      wHi,
    });

  it("F-06 — N1 and N2: the client relation fails P-61 / P-59 and witness generation refuses both", () => {
    const n1 = constructNewAttempt(
      spendIntent(
        { g0: 0n, tau1: 5_000n, delta1: 2_000_000n, tau2: 0n, delta2: 0n },
        1_000_000n,
        2_000n,
        3_000n
      ).intent
    );
    const n2 = constructNewAttempt(
      spendIntent(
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
      ).intent
    );
    // S2 is constructed here too: the satisfied control for the same evaluation path.
    s2Attempt = constructNewAttempt(
      spendIntent({ g0: 1_000_000n, ...NO_KNOTS }, 2_000_000n, 6_000n, 8_000n)
        .intent
    );
    const verdict = (a: Psr1ConstructedAttempt) =>
      evaluatePsr1V1Relation(relationWitnessOf(a, SK_R));
    for (const [what, a] of [
      ["D1", d1Attempt],
      ["S2", s2Attempt],
    ] as [string, Psr1ConstructedAttempt][]) {
      const v = verdict(a);
      expect(v.schemaRefusal, what).to.equal(null);
      expect(v.failed, what).to.deep.equal([]);
      expect(v.satisfied, what).to.equal(true);
    }
    const v1 = verdict(n1);
    const v2 = verdict(n2);
    expect([v1.schemaRefusal, v2.schemaRefusal]).to.deep.equal([null, null]);
    expect(v1.failed).to.deep.equal(["P-61"]);
    expect(v2.failed).to.deep.equal(["P-59"]);
    // Witness generation refuses each; no transaction exists for either.
    for (const [label, a] of [
      ["N1", n1],
      ["N2", n2],
    ] as [string, Psr1ConstructedAttempt][]) {
      const r = refusalOf(
        () =>
          proveNewAttempt({
            attempt: a,
            manifestPath: rel(PSR1_LITE_V1_MANIFEST_PATH),
            artifacts: ARTIFACTS,
            scratchDir: SCRATCH,
          }),
        Psr1ProverError
      );
      expect(r.cause, label).to.equal("PROVER_WITNESS_GENERATION");
      expect(fs.readdirSync(SCRATCH), `${label}: prover cleanup`).to.deep.equal(
        []
      );
      refusals.push({ label, cause: r.cause });
    }
    expect(I2.length).to.equal(0);
  });

  // ── F-07 ───────────────────────────────────────────────────────────────────

  it("F-07 — N3, N8, N4…N7 refused at their layers before S2, with isolation (I2)", () => {
    const f1 = frameOf("I1");
    s2Core = prove("S2", s2Attempt);
    s2Args = psr1V1TransitionArgsFromCore(s2Core, [0], 0n, 2_000_000n);
    const cfg = decodePsr1V1VerifierConfigHead(
      PROGRAM_ID,
      snapshotOf(f1, "ZR-02", address.config())
    );
    const regD = decodePsr1V1DomainRegistration(
      PROGRAM_ID,
      snapshotOf(f1, "ZR-02", address.registration())
    );
    const frontier1 = decodePsr1V1ShardFrontier(
      PROGRAM_ID,
      snapshotOf(f1, "ZR-02", address.frontier(1n))
    );
    const s2Ctx: Psr1V1ProgramSideContext = {
      deployment: DEP,
      chainId: cfg.chainId,
      destinationShardId: 1n,
      sources: [{ shardId: 1n, ringEntries: ring(frontier1.ringEntries) }],
      domain: {
        interfaceIdentity: regD.interfaceIdentity,
        depositor: null,
        recipient: R_SOL.publicKey.toBytes(),
      },
    };
    const s2Accounts: Psr1V1TransitionAccounts = {
      payer: P_R.publicKey,
      destinationShardId: 1n,
      sourceShardIds: [1n],
      depositor: null,
      recipient: R_SOL.publicKey,
    };
    const tx = (id: string, args: Psr1V1TransitionArgs, checkBind = false) =>
      transitionTx(id, s2Core, args, s2Accounts, s2Ctx, P_R, [P_R], checkBind);
    const s2Record = address.record(s2Core.ephemeralPublic);
    const s2Marker = address.marker(s2Args.inputs[0].nullifier);
    // N6's E′ and its re-derived record address, fixed before any observation list.
    n6E =
      s2Args.ephemeralPublic + 1n < R
        ? s2Args.ephemeralPublic + 1n
        : s2Args.ephemeralPublic - 1n;
    const n6Record = address.record(n6E);
    // Observed at PRE-N3 and at every negative (so N6's E′ record is seen both
    // immediately before N6, at N5, and after it, at N6).
    const isolation = [
      s2Record,
      s2Marker,
      n6Record,
      R_SOL.publicKey,
      P_R.publicKey,
      address.registration(),
      address.frontier(1n),
      address.frontier(2n),
    ];
    const plusOne = (v: bigint): bigint => (v + 1n) % R;
    const out0 = s2Args.outputs[0];
    const proofA = Buffer.from(s2Args.proofA);
    proofA[0] |= 0x40;
    // D3: (0,1), shard 2, A = 1,000,000, window [6,300, 6,400]; constructed now so that
    // OBS-a / OBS-b observe its record address; proved in F-09.
    d3Intent = depositIntent(
      2n,
      1_000_000n,
      { g0: 1_000_000n, ...NO_KNOTS },
      6_300n,
      6_400n
    ).intent;
    d3Attempt = constructNewAttempt(d3Intent);
    const d3Record = address.record(d3Attempt.ephemeralPublic);

    I2.push(
      ...I1,
      // I-2: the precondition observation immediately before N3.
      obsStep("PRE-N3", 5_500n, isolation),
      txStep("N3", 5_500n, tx("N3", s2Args), isolation),
      txStep("N8", 5_510n, tx("N8", { ...s2Args, proofA }), isolation),
      txStep(
        "N4",
        6_100n,
        tx("N4", {
          ...s2Args,
          outputs: [{ ...out0, commitment: plusOne(out0.commitment) }],
        }),
        isolation
      ),
      txStep(
        "N5",
        6_110n,
        tx("N5", {
          ...s2Args,
          outputs: [
            {
              ...out0,
              payload: [plusOne(out0.payload[0]), ...out0.payload.slice(1)],
            },
          ],
        }),
        isolation
      ),
      txStep(
        "N6",
        6_120n,
        tx("N6", { ...s2Args, ephemeralPublic: n6E }),
        isolation
      ),
      txStep(
        "N7",
        6_130n,
        tx("N7", {
          ...s2Args,
          inputs: [{ ...s2Args.inputs[0], rootIndex: 5 }],
        }),
        isolation
      ),
      txStep("S2", 6_200n, tx("S2", s2Args, true), [
        ...isolation,
        address.config(),
      ]),
      obsStep("OBS-a", 6_350n, [d3Record]),
      obsStep("OBS-b", 6_500n, [d3Record])
    );
    const f = invoke("I2", I2);

    // Precondition, observed immediately before N3: nothing of S2 (or of N6's E′)
    // exists yet, and the reserve and both frontiers are as I1 left them at ZR-02.
    for (const k of [s2Record, s2Marker, n6Record, R_SOL.publicKey])
      expect(accountOf(f, "PRE-N3", k), keyHex(k)).to.equal(null);
    const unchanged = [
      address.registration(),
      address.frontier(1n),
      address.frontier(2n),
    ];
    for (const k of unchanged) {
      expect(
        accountOf(f, "PRE-N3", k),
        `PRE-N3: ${keyHex(k)} exists`
      ).to.not.equal(null);
      expect(accountOf(f, "PRE-N3", k), `PRE-N3: ${keyHex(k)}`).to.deep.equal(
        accountOf(f, "ZR-02", k)
      );
    }
    const expected: [string, string][] = [
      ["N3", "ix=1:custom=6054"],
      ["N8", "ix=1:custom=6035"],
      ["N4", "ix=1:custom=6035"],
      ["N5", "ix=1:custom=6035"],
      ["N6", "ix=1:custom=6035"],
      ["N7", "ix=1:custom=6067"],
    ];
    let prev = "PRE-N3";
    for (const [id, err] of expected) {
      const s = stepOf("I2", id);
      expect([s.status, s.err], id).to.deep.equal(["ERR", err]);
      // Isolation: S2's record and marker and N6's E′ record absent, R_SOL
      // nonexistent, the reserve and both frontiers unchanged; the payer per RULE 3.
      for (const k of [s2Record, s2Marker, n6Record, R_SOL.publicKey])
        expect(accountOf(f, id, k), `${id}: ${keyHex(k)}`).to.equal(null);
      for (const k of unchanged)
        expect(accountOf(f, id, k), `${id}: ${keyHex(k)}`).to.deep.equal(
          accountOf(f, prev, k)
        );
      const paid =
        lamportsAt(f, prev, P_R.publicKey) - lamportsAt(f, id, P_R.publicKey);
      expect([0n, s.fee], `${id}: payer`).to.deep.include(paid);
      expect(eventsOf(s), id).to.deep.equal([]);
      prev = id;
    }
    // N6's E′ record: absent immediately before N6 (N5's observation) and after it.
    expect(accountOf(f, "N5", n6Record), "before N6").to.equal(null);
    expect(accountOf(f, "N6", n6Record), "after N6").to.equal(null);
    expect(n6Record.equals(s2Record)).to.equal(false);
    // N3 and N8 are distinct envelopes from S2's accepting one.
    expect(
      new Set(["N3", "N8", "S2"].map((id) => stepOf("I2", id).sig)).size
    ).to.equal(3);
  });

  // ── F-08 ───────────────────────────────────────────────────────────────────

  it("F-08 — S2 accepted with change; post-state §10.4; R recovers the change (leaf 1)", () => {
    const f = frameOf("I2");
    const s = stepOf("I2", "S2");
    expect(s.status, s.err ?? "").to.equal("OK");
    expect(presubmission.get("S2"), "BIND asserted before signing").to.equal(
      true
    );
    const s2Record = address.record(s2Core.ephemeralPublic);
    const nf = s2Args.inputs[0].nullifier;
    expect(nf).to.equal(rOpening.nullifier);
    const rec = snapshotOf(f, "S2", s2Record);
    expect([rec.data.length, rec.lamports]).to.deep.equal([
      244,
      f.rent.rent244,
    ]);
    expectRecordOf(f, "S2", s2Core);
    const marker = snapshotOf(f, "S2", address.marker(nf));
    expect([marker.data.length, marker.lamports]).to.deep.equal([
      8,
      f.rent.rent8,
    ]);
    expect(decodePsr1V1NullifierMarker(PROGRAM_ID, marker)).to.equal(true);
    const reg = snapshotOf(f, "S2", address.registration());
    expect(decodePsr1V1DomainRegistration(PROGRAM_ID, reg).liability).to.equal(
      1_000_000n
    );
    expect(reg.lamports - f.rent.rent58).to.equal(1_000_000n);
    const tree = new Psr1V1CommitmentTree();
    tree.append(d1Commitment);
    tree.append(s2Core.outputCommitments[0]);
    const rootS2 = tree.root();
    const fr = decodePsr1V1ShardFrontier(
      PROGRAM_ID,
      snapshotOf(f, "S2", address.frontier(1n))
    );
    expect([fr.nextAppendIndex, fr.ringNext, fr.ringEntries[1]]).to.deep.equal([
      2,
      2,
      rootS2,
    ]);
    const rsol = lamportsAt(f, "S2", R_SOL.publicKey);
    expect(rsol).to.equal(2_000_000n);
    expect(rsol >= f.rent.rent0).to.equal(true);
    expect(
      lamportsAt(f, "N7", P_R.publicKey) - lamportsAt(f, "S2", P_R.publicKey)
    ).to.equal((s.fee as bigint) + f.rent.rent244 + f.rent.rent8);
    expect(eventsOf(s)).to.deep.equal([
      {
        destinationShardId: 1n,
        firstLeafIndex: 1,
        insertedCount: 1,
        postRoot: rootS2,
        admitLamports: 0n,
        settleLamports: 2_000_000n,
      },
    ]);
    // R owns S2's change, at leaf 1 of shard 1 by replay of the actual history.
    const owned = psr1V1RecipientScan(
      scan(SK_R, "I2", I2, "S2", s2Core.ephemeralPublic)
    ).owned;
    expect(owned.map((o) => [o.outputSlot, o.commitment, o.g0])).to.deep.equal([
      [1, s2Core.outputCommitments[0], 1_000_000n],
    ]);
    const replay = psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 1n,
      transactions: observationsOf(f, I2),
      frontier: {
        ...snapshotOf(f, "S2", address.frontier(1n)),
        contextSlot: 6_200n,
      },
    });
    const change = replay.insertions.find(
      (i) => i.commitment === owned[0].commitment
    );
    expect(change?.leafIndex).to.equal(1);
    expect(replay.insertions.length).to.equal(2);
  });

  // ── F-09 ───────────────────────────────────────────────────────────────────

  it("F-09 — ZR-07: the gate is UNRESOLVED at 6,350 and PERMITTED at 6,500; D3′ replaces D3 (I3)", () => {
    const f2 = frameOf("I2");
    d3Core = prove("D3", d3Attempt);
    const d3Record = address.record(d3Core.ephemeralPublic);
    // OBS-a / OBS-b: exactly one OBSERVED line and one ACCT line each.
    const gateAt = (id: string) => {
      const s = stepOf("I2", id);
      expect([
        s.status,
        s.err,
        s.fee,
        s.cu,
        s.sig,
        s.ix.length,
        s.logs.length,
      ]).to.deep.equal(["OBSERVED", null, null, null, null, 0, 0]);
      expect(s.lines.length).to.equal(2);
      expect(s.accounts.size).to.equal(1);
      const a = accountOf(f2, id, d3Record);
      const state: Extract<
        Psr1ZirAccountObservation,
        { kind: "ACCOUNT" }
      >["state"] =
        a === null
          ? { exists: false }
          : {
              exists: true,
              owner: a.owner,
              lamports: a.lamports,
              executable: a.executable,
              data: a.data,
            };
      // LiteSVM has no commitment levels: finality is modeled (§10.11).
      return psr1V1ZeroInputReplacementGate({
        core: d3Core,
        programId: PROGRAM_ID.toBytes(),
        finalizedSlot: { kind: "SLOT", commitment: "finalized", slot: s.slot },
        publicationAccount: {
          kind: "ACCOUNT",
          commitment: "finalized",
          contextSlot: s.slot,
          address: d3Record.toBytes(),
          state,
        },
      });
    };
    const a = gateAt("OBS-a");
    expect(a.decision).to.equal("UNRESOLVED_REPLACEMENT_FORBIDDEN");
    expect(
      a.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" ? a.reasons : []
    ).to.deep.equal(["WINDOW_NOT_CLOSED"]);
    expect(gateAt("OBS-b").decision).to.equal(
      "EXPIRED_ABSENT_REPLACEMENT_PERMITTED"
    );

    // The F-15 path: expiry observed, the requirement, a fresh replacement, promoted.
    const live = createLiveAttemptRecord({
      attemptId: "b13-flow-D3",
      core: d3Core,
    });
    const expired = observeExpiry({
      record: live,
      core: d3Core,
      expectedVersion: live.recordVersion,
      observedSlot: 6_500n,
    });
    const requirement = rebuildRequirementForTerminatedAttempt({
      record: expired,
      core: d3Core,
    });
    // D3′: the same deposit intent with its own window [6,500, 6,700] and a fresh `e`.
    const d3pAttempt = constructNewAttempt(
      depositIntent(
        2n,
        1_000_000n,
        { g0: 1_000_000n, ...NO_KNOTS },
        6_500n,
        6_700n
      ).intent
    );
    d3pCore = prove("D3-prime", d3pAttempt);
    expect(d3pCore.ephemeralPublic).to.not.equal(d3Core.ephemeralPublic);
    const promoted = promoteReplacement({
      supersededRecord: expired,
      expectedSupersededVersion: expired.recordVersion,
      requirement,
      newAttemptId: "b13-flow-D3-prime",
      newCore: d3pCore,
    });
    expect(promoted.replacement.lifecycleState).to.equal("LIVE");
    // D4a / D4b: two independent constructions of one zero-input intent.
    const d4Intent = depositIntent(
      2n,
      1_000_000n,
      { g0: 1_000_000n, ...NO_KNOTS },
      6_600n,
      6_800n
    ).intent;
    d4aCore = prove("D4a", constructNewAttempt(d4Intent));
    d4bCore = prove("D4b", constructNewAttempt(d4Intent));
    expect(d4aCore.ephemeralPublic).to.not.equal(d4bCore.ephemeralPublic);

    const deposit = (id: string, core: Psr1SubmissionCore) =>
      transitionTx(
        id,
        core,
        psr1V1TransitionArgsFromCore(core, [], 1_000_000n, 0n),
        depositAccounts(2n),
        depositCtx(2n),
        P_C,
        [P_C, C]
      );
    const d3pRecord = address.record(d3pCore.ephemeralPublic);
    const d4aRecord = address.record(d4aCore.ephemeralPublic);
    const d4bRecord = address.record(d4bCore.ephemeralPublic);
    const common = [
      address.registration(),
      address.frontier(2n),
      C.publicKey,
      address.config(),
    ];
    I3.push(
      ...I2,
      txStep("D3-old", 6_550n, deposit("D3-old", d3Core), [
        d3Record,
        ...common,
      ]),
      txStep("D3-prime", 6_560n, deposit("D3-prime", d3pCore), [
        d3pRecord,
        d3Record,
        ...common,
      ]),
      txStep("D4a", 6_610n, deposit("D4a", d4aCore), [d4aRecord, ...common]),
      txStep("D4b", 6_620n, deposit("D4b", d4bCore), [
        d4bRecord,
        d4aRecord,
        ...common,
      ])
    );
    const f = invoke("I3", I3);
    const old = stepOf("I3", "D3-old");
    expect([old.status, old.err]).to.deep.equal(["ERR", "ix=1:custom=6055"]);
    expect(accountOf(f, "D3-old", d3Record)).to.equal(null);
    const prime = stepOf("I3", "D3-prime");
    expect(prime.status, prime.err ?? "").to.equal("OK");
    // Exactly one of TID(D3) / TID(D3′) has a record, and D3′'s is the right one.
    expect([
      accountOf(f, "D3-prime", d3Record) === null,
      accountOf(f, "D3-prime", d3pRecord) === null,
    ]).to.deep.equal([true, false]);
    expectRecordOf(f, "D3-prime", d3pCore);
    const reg = snapshotOf(f, "D3-prime", address.registration());
    expect(decodePsr1V1DomainRegistration(PROGRAM_ID, reg).liability).to.equal(
      2_000_000n
    );
    expect(reg.lamports - f.rent.rent58).to.equal(2_000_000n);
    const fr2 = decodePsr1V1ShardFrontier(
      PROGRAM_ID,
      snapshotOf(f, "D3-prime", address.frontier(2n))
    );
    expect([fr2.nextAppendIndex, fr2.ringNext]).to.deep.equal([1, 1]);
    expect(
      lamportsAt(f, "D3-old", C.publicKey) -
        lamportsAt(f, "D3-prime", C.publicKey)
    ).to.equal(1_000_000n);
    expect(lamportsAt(f, "D3-old", C.publicKey)).to.equal(
      lamportsAt(f, "ZR-02", C.publicKey)
    );
  });

  // ── F-10 ───────────────────────────────────────────────────────────────────

  it("F-10 — ZR-03h: D4a and D4b are both accepted — the documented double execution", () => {
    const f = frameOf("I3");
    for (const id of ["D4a", "D4b"])
      expect(stepOf("I3", id).status, stepOf("I3", id).err ?? id).to.equal(
        "OK"
      );
    // Two records, each at its own TID's PDA, each carrying its own E and ciphertext.
    expectRecordOf(f, "D4a", d4aCore);
    expectRecordOf(f, "D4b", d4aCore);
    expectRecordOf(f, "D4b", d4bCore);
    const reg = snapshotOf(f, "D4b", address.registration());
    expect(decodePsr1V1DomainRegistration(PROGRAM_ID, reg).liability).to.equal(
      4_000_000n
    );
    expect(reg.lamports - f.rent.rent58).to.equal(4_000_000n);
    expect(
      lamportsAt(f, "D3-prime", C.publicKey) - lamportsAt(f, "D4b", C.publicKey)
    ).to.equal(2_000_000n);
    // Shard 2: three insertions, three roots, replayed from the actual history.
    const replay = psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 2n,
      transactions: observationsOf(f, I3),
      frontier: {
        ...snapshotOf(f, "D4b", address.frontier(2n)),
        contextSlot: 6_620n,
      },
    });
    expect(replay.insertions.map((i) => i.commitment)).to.deep.equal([
      d3pCore.outputCommitments[0],
      d4aCore.outputCommitments[0],
      d4bCore.outputCommitments[0],
    ]);
    expect([
      replay.frontier.nextAppendIndex,
      replay.frontier.ringNext,
    ]).to.deep.equal([3, 3]);
    // R owns both deposits' outputs.
    for (const [id, core] of [
      ["D4a", d4aCore],
      ["D4b", d4bCore],
    ] as [string, Psr1SubmissionCore][])
      expect(
        psr1V1RecipientScan(scan(SK_R, "I3", I3, id, core.ephemeralPublic))
          .owned.length,
        id
      ).to.equal(1);
  });

  // ── F-11 ───────────────────────────────────────────────────────────────────

  it("F-11 — cross-invocation determinism, every transaction ≤ 1,232 bytes, flow-recognizer non-vacuity", () => {
    const [f1, f2, f3] = [frameOf("I1"), frameOf("I2"), frameOf("I3")];
    expect(f2.genesisLine).to.equal(f1.genesisLine);
    expect(f3.genesisLine).to.equal(f1.genesisLine);
    for (const s of I1) {
      expect(f2.steps.get(s.id)?.lines, `I2 ${s.id}`).to.deep.equal(
        f1.steps.get(s.id)?.lines
      );
      expect(f3.steps.get(s.id)?.lines, `I3 ${s.id}`).to.deep.equal(
        f1.steps.get(s.id)?.lines
      );
    }
    for (const s of I2)
      expect(f3.steps.get(s.id)?.lines, `I3 ${s.id}`).to.deep.equal(
        f2.steps.get(s.id)?.lines
      );
    // Every transaction this suite signed, measured on the TS side (§10.12).
    expect(allWires.size).to.equal(
      I3.filter((s) => s.kind === "TX").length - 1
    );
    for (const s of I3.filter((x) => x.kind === "TX"))
      expect((s.wire as Buffer).length, s.id).to.be.at.most(PACKET_LIMIT);
    for (const s of I3.filter((x) => x.kind === "TX"))
      expect((s.tx as VersionedTransaction).message.version, s.id).to.equal(0);
    for (const s of I3.filter((x) => x.kind === "TX"))
      expect(
        (s.tx as VersionedTransaction).message.addressTableLookups.length,
        s.id
      ).to.equal(0);

    // §12.3.7 non-vacuity with the flow recognizer on the I1 capture.
    const c = captures.I1 as Capture;
    const envelope = envelopes.I1 as string;
    const out = c.stdout.toString("latin1");
    const as = (stdout: string, status = 0): Capture => ({
      ...c,
      status,
      stdout: Buffer.from(stdout, "latin1"),
    });
    const prefix = `test ${P_F} ... `;
    const lines = out.split("\n");
    const beginAt = out.indexOf(`\n${FLOW_BEGIN}`);
    const endAt = out.indexOf(FLOW_END);
    const block = out.slice(beginAt + 1, endAt + FLOW_END.length + 1);
    const stepAt = lines.findIndex((l) => l.startsWith("STEP|"));
    const outerForms: [string, Capture][] = [
      [
        "a",
        as(
          "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.00s\n\n"
        ),
      ],
      ["b", as(out.slice(0, beginAt) + out.slice(endAt + FLOW_END.length + 1))],
      ["c", as(out.replace(prefix, `test ${P_F}_other ... `))],
      [
        "d",
        as(out.replace(`${prefix}\n${FLOW_BEGIN}`, `${prefix}${FLOW_BEGIN}`)),
      ],
      ["e", as(out.replace(`${prefix}\n`, `${prefix}\ntest ${P_F} ... ok\n`))],
      ["f", as(out.replace(`${FLOW_END}\n`, ""))],
      ["g", as(out.replace(block, block + block))],
      ["k", as(out.replace(`${FLOW_END}\nok\n`, `${FLOW_END}\nFAILED\n`), 101)],
    ];
    const contentForms: [string, string][] = [
      [
        "h",
        out.replace(
          /sha256=([0-9a-f])/,
          (_m, d: string) => `sha256=${d === "0" ? "1" : "0"}`
        ),
      ],
      ["i", lines.filter((_, i) => i !== stepAt).join("\n")],
      [
        "j",
        [...lines.slice(0, stepAt), lines[stepAt], ...lines.slice(stepAt)].join(
          "\n"
        ),
      ],
    ];
    const verdicts: Record<string, string> = {};
    for (const [name, capture] of outerForms)
      verdicts[`NV-${name}`] = recognizeSuccess(capture).code;
    const contentVerdict = (stdout: string): string => {
      const v = recognizeSuccess(as(stdout));
      return v.ok
        ? `ACCEPTED / ${flowContent(v.frame, envelope, I1).code}`
        : `${v.code} / NOT_REACHED`;
    };
    for (const [name, stdout] of contentForms)
      verdicts[`NV-${name}`] = contentVerdict(stdout);
    // Strict INNER / LOG parsing: every malformation passes §12.3.2 and is refused by
    // §12.3.4 with its own code.
    const mutations = frameParserMutations(out);
    for (const m of mutations)
      verdicts[`PARSER ${m.name}`] = contentVerdict(m.stdout);
    saveVerdict("F-11_nonvacuity", verdicts);
    expect(mutations.map((m) => m.name)).to.deep.equal([
      ...FRAME_PARSER_MUTATIONS,
    ]);
    for (const m of mutations)
      expect(verdicts[`PARSER ${m.name}`], m.name).to.equal(
        `ACCEPTED / ${m.expected}`
      );
    writeEvidence(
      "flow-summary.json",
      json({
        proofs,
        refusals,
        invocations: 3,
        wireBytes: Object.fromEntries(allWires),
      })
    );
    for (const [name] of outerForms)
      expect(verdicts[`NV-${name}`], `NV-(${name}) by §12.3.2`).to.not.equal(
        "ACCEPTED"
      );
    expect(outerForms[1][1].stdout.toString("latin1")).to.include(
      `\n${prefix}ok\n\ntest result: ok.`
    );
    for (const [name] of contentForms) {
      const [outer, content] = verdicts[`NV-${name}`].split(" / ");
      expect(outer, `NV-(${name}) passes §12.3.2`).to.equal("ACCEPTED");
      expect(content, `NV-(${name}) by §12.3.4`).to.not.equal("ACCEPTED");
    }
    // The run's totals: three invocations, six verified proofs, two refusals.
    expect(proofs.map((p) => p.label)).to.deep.equal([
      "D1",
      "S2",
      "D3",
      "D3-prime",
      "D4a",
      "D4b",
    ]);
    expect(refusals).to.deep.equal([
      { label: "N1", cause: "PROVER_WITNESS_GENERATION" },
      { label: "N2", cause: "PROVER_WITNESS_GENERATION" },
    ]);
  });
});
