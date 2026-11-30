// PSR-1 Lite V1 — B14 local-validator end-to-end rehearsal (#2, the runner).
//
// Authority: the B14 local-validator implementation contract V7
// (SHA-256 afafd1a4…6264), adopted and sealed by the V7 owner adoption and seal record
// (SHA-256 bf7defb1…ad59). Sections cited as §n are V7's.
//
// Local tier only: started by `bash scripts/run_all_tests.sh --psr1-e2e` against one fresh
// loopback solana-test-validator that loads the reviewed program at genesis. It is not part
// of test:zk-indexer. Every RPC request of this process and of every recipient-only process
// passes one observation point, the tap (§8.2); every message is signed by signTx; every
// journal transmission goes through the journal of scripts/ops/psr1_lite_v1_submission.ts.
//
// Evidence is written only when PSR1_B14_EVIDENCE_DIR is set, into a fresh run directory
// with exclusive-create writes (the B13 evidenceRun/writeEvidence pattern).

import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawn } from "child_process";
import {
  AddressLookupTableAccount,
  AddressLookupTableProgram,
  Connection,
  Keypair,
  MessageV0,
  PublicKey,
  SystemInstruction,
  SystemProgram,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import { BN, BorshInstructionCoder, utils } from "@anchor-lang/core";

import {
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  PSR1_V1_BN254_FR_MODULUS,
} from "../lib/psr1/constants";
import { initPsr1HFold } from "../lib/psr1/hfold";
import {
  initPsr1Delivery,
  psr1V1DeliveryOwnFromSecret,
} from "../lib/psr1/delivery";
import { constructNewAttempt } from "../lib/psr1/witness";
import type { Psr1ConstructedAttempt } from "../lib/psr1/witness";
import { proveNewAttempt } from "../lib/psr1/prover";
import {
  PSR1_LITE_V1_CIRCUIT_NAME,
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_MANIFEST_PATH,
  comparePsr1ArtifactDigestsPartial,
  inspectPsr1ProvingKey,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
  sha256OfFile,
} from "../lib/psr1/artifact_manifest";
import type { Psr1ArtifactManifest } from "../lib/psr1/artifact_manifest";
import type {
  Psr1ArtifactIdentity,
  Psr1SubmissionCore,
} from "../lib/psr1/submission_core";
import { deserializePsr1SubmissionCore } from "../lib/psr1/submission_core";
import {
  psr1V1AssembleTransitionIntent,
  psr1V1Domain1InterfaceIdentity,
} from "../lib/psr1/transition_intent";
import type { Psr1V1TransitionIntentInput } from "../lib/psr1/transition_intent";
import {
  buildPsr1V1InitDomainInstruction,
  buildPsr1V1InitShardInstruction,
  buildPsr1V1TransitionInstruction,
  decodePsr1V1TransitionData,
  encodePsr1V1TransitionData,
  psr1V1ComputeUnitLimitInstruction,
  psr1V1TransitionArgsFromCore,
} from "../lib/psr1/instruction";
import type {
  Psr1V1TransitionAccounts,
  Psr1V1TransitionArgs,
} from "../lib/psr1/instruction";
import {
  psr1V1Deployment,
  psr1V1NullifierMarkerAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
  psr1V1VerifierConfigAddress,
} from "../lib/psr1/deployment";
import type { Psr1V1Deployment } from "../lib/psr1/deployment";
import {
  decodePsr1V1DomainRegistration,
  decodePsr1V1NullifierMarker,
  decodePsr1V1PublicationRecord,
  decodePsr1V1ShardFrontier,
  decodePsr1V1VerifierConfigHead,
} from "../lib/psr1/accounts";
import type { Psr1AccountSnapshot } from "../lib/psr1/accounts";
import {
  Psr1HistoryRefusal,
  psr1V1MembershipPath,
  psr1V1ReplayShard,
} from "../lib/psr1/history";
import type { Psr1ObservedTransaction } from "../lib/psr1/history";
import { psr1V1RecipientScan } from "../lib/psr1/recipient";
import { psr1V1ZeroInputReplacementGate } from "../lib/psr1/replacement_gate";
import { Psr1V1CommitmentTree } from "../lib/psr1/tree";
import {
  PSR1_V1_PACKET_DATA_SIZE,
  PSR1_V1_WITNESS_OPTIONAL,
  PSR1_V1_WITNESS_SPECS,
  Psr1SubmissionRefusal,
  psr1V1AssertCluster,
  psr1V1BindCluster,
  psr1V1BoundaryWitnessCounts,
  psr1V1CallLog,
  psr1V1ClassifyEnvelope,
  psr1V1DecodeAcceptedEvents,
  psr1V1FetchAccountSnapshot,
  psr1V1FetchTransactionOutcome,
  psr1V1IngressLog,
  psr1V1JsonOf,
  psr1V1ObserveShard,
  psr1V1OpenJournal,
  psr1V1ReadBlockHeight,
  psr1V1ReadLatestBlockhash,
  psr1V1ReadRentMinimum,
  psr1V1ReadSlot,
  psr1V1SafeU53,
  psr1V1Simulate,
  psr1V1WitnessEvents,
} from "../scripts/ops/psr1_lite_v1_submission";
import type {
  Psr1V1ClusterBinding,
  Psr1V1Journal,
  Psr1V1TransactionRead,
  Psr1V1TransitionInputs,
} from "../scripts/ops/psr1_lite_v1_submission";

// ── Constants and fixtures (§7.1) ─────────────────────────────────────────────

const REPO_ROOT = path.resolve(__dirname, "..");
const rel = (...p: string[]): string => path.join(REPO_ROOT, ...p);
const IDL = JSON.parse(
  fs.readFileSync(rel("idl", "shielded_pool_anchor.json"), "utf8")
);
const PROGRAM_ID = new PublicKey(IDL.address);
const R = PSR1_V1_BN254_FR_MODULUS;
const bs58 = utils.bytes.bs58;

const RPC_URL = process.env.PSR1_B14_RPC_URL ?? "";
const SO_PATH = rel("target", "deploy", "shielded_pool_anchor.so");
const SO_SHA256 =
  "79c77afeec6a5a14401e43acdf6a748fa259c0d6bd653c06ca0bbe5b9920b0d3";
const SO_BYTES = 669464;
const IDL_SHA256 =
  "d36f1e61992230f9eda5ee33e85f51d276b50e2dda005fbeb34aa0af5fdb7b7c";
const MANIFEST_SHA256 =
  "fde638784728413fdcfbbd6ae6f144e4ff8facb188e0870203806c638e845cd2";
const MOCK_MARKER = rel(
  "target",
  "deploy",
  ".shielded_pool_anchor_mock_verifier_local_test_only"
);
const UPGRADEABLE_LOADER = new PublicKey(
  "BPFLoaderUpgradeab1e11111111111111111111111"
);
const LOADER_V2 = new PublicKey("BPFLoader2111111111111111111111111111111111");
const ALT_PROGRAM = AddressLookupTableProgram.programId;
const SYSTEM = SystemProgram.programId;
const COMPUTE_BUDGET = new PublicKey(
  "ComputeBudget111111111111111111111111111111"
);
const U64_MAX = (1n << 64n) - 1n;
const AIRDROP = 10_000_000_000;
const CHAIN_ID = 1n;
const OK_6055 = '{"InstructionError":[1,{"Custom":6055}]}';
const OK_6054 = '{"InstructionError":[1,{"Custom":6054}]}';
const OK_6035 = '{"InstructionError":[1,{"Custom":6035}]}';
const OK_6070 = '{"InstructionError":[1,{"Custom":6070}]}';
const SC15_REKEYED_VK = crypto
  .createHash("sha256")
  .update("b14-sc15-rekeyed-vk", "ascii")
  .digest("hex");

/**
 * Window offsets (slots). Test-construction parameters, repairable only under RD-3 (§14.2):
 * a change must keep every stated relation and is recorded in the result record.
 */
const OFFSETS = Object.freeze({
  D1_WINDOW: 150n,
  S2_LO: 10n,
  S2_HI: 310n,
  SPEND_WINDOW: 300n,
  D5_WINDOW: 300n,
  D6_WINDOW: 400n,
  D3_WINDOW: 60n,
  D3P_LO: 61n,
  D3P_HI: 661n,
});

const seeded = (b: number): Keypair =>
  Keypair.fromSeed(new Uint8Array(32).fill(b));
const ADMIN = seeded(0xa1);
const C = seeded(0xc2);
const P_C = seeded(0xc1);
const P_R = seeded(0xd1);
const R_SOL = seeded(0xd2);
const R2_SOL = seeded(0xd3);
const SK_R = 1302000001n;
const SK_C = 1302000002n;
const KEYSTORE = new Map<string, Keypair>(
  [ADMIN, C, P_C, P_R].map((k) => [k.publicKey.toBase58(), k])
);

// ── Small helpers ─────────────────────────────────────────────────────────────

const sha256Hex = (b: Uint8Array | string): string =>
  crypto.createHash("sha256").update(b).digest("hex");
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const fromHex = (h: string): Uint8Array => {
  if (typeof h !== "string" || !/^(?:[0-9a-f]{2})*$/.test(h))
    throw new Error("not lowercase hex");
  return Uint8Array.from(Buffer.from(h, "hex"));
};
const b58 = (b: Uint8Array | PublicKey): string =>
  b instanceof PublicKey ? b.toBase58() : bs58.encode(Buffer.from(b));
const json = (v: unknown): string =>
  JSON.stringify(
    v,
    (_k, x) =>
      typeof x === "bigint"
        ? x.toString()
        : x instanceof Uint8Array
        ? hexOf(x)
        : x,
    2
  ) + "\n";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** A deterministic, key-sorted JSON form for deep comparisons. */
function canon(v: unknown): string {
  const norm = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(norm);
    if (x !== null && typeof x === "object") {
      const o = x as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(o).sort()) out[k] = norm(o[k]);
      return out;
    }
    if (typeof x === "number" || typeof x === "bigint") return String(x);
    return x;
  };
  return JSON.stringify(norm(v));
}
/** Decrement a canonical decimal string (instrumentation for F-2; no number conversion). */
function decDecrement(s: string): string {
  if (!/^(0|[1-9][0-9]*)$/.test(s) || s === "0")
    throw new Error(`decDecrement(${s})`);
  const d = s.split("").map(Number);
  let i = d.length - 1;
  while (d[i] === 0) {
    d[i] = 9;
    i -= 1;
  }
  d[i] -= 1;
  const out = d.join("").replace(/^0+(?=\d)/, "");
  return out;
}
function transitionEOf(tx: VersionedTransaction): string | null {
  for (const ix of tx.message.compiledInstructions) {
    const prog = tx.message.staticAccountKeys[ix.programIdIndex];
    if (prog === undefined || !prog.equals(PROGRAM_ID)) continue;
    try {
      return decodePsr1V1TransitionData(
        ix.data
      ).args.ephemeralPublic.toString();
    } catch {
      return null;
    }
  }
  return null;
}

// ── Evidence (PSR1_B14_EVIDENCE_DIR) ──────────────────────────────────────────

let evidenceRunDir: string | null | undefined = undefined;
function evidenceRun(): string | null {
  if (evidenceRunDir !== undefined) return evidenceRunDir;
  const root = process.env.PSR1_B14_EVIDENCE_DIR;
  if (root === undefined || root === "") return (evidenceRunDir = null);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const dir = path.join(
    path.resolve(root),
    `e2e-run-${stamp}-pid${process.pid}`
  );
  if (fs.existsSync(dir))
    throw new Error(`evidence run directory already exists: ${dir}`);
  fs.mkdirSync(dir, { recursive: true });
  return (evidenceRunDir = dir);
}
function writeEvidence(name: string, data: string | Buffer): void {
  const dir = evidenceRun();
  if (dir === null) return;
  const p = path.join(dir, name);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, data, { flag: "wx" });
}

/** The runner's single ordering counter, shared by the tap, sign log, provider and IPC logs. */
let RSEQ = 0;
const EVLOG: { seq: number; type: string; data: unknown }[] = [];
const evlog = (type: string, data: unknown): void => {
  EVLOG.push({ seq: ++RSEQ, type, data });
};
const CHECKS: Record<string, { pass: boolean; notes: unknown }> = {};
const check = (id: string, pass: boolean, notes: unknown): void => {
  CHECKS[id] = { pass, notes };
  evlog("CHECK", { id, pass });
  if (!pass)
    throw new Error(
      `${id} failed: ${
        typeof notes === "string"
          ? notes
          : JSON.stringify(notes, (_k, v) =>
              typeof v === "bigint" ? v.toString() : v
            )
      }`
    );
};

// ── The tap (§8.2) ────────────────────────────────────────────────────────────

type FaultAction =
  | "DROPPED_BEFORE_FORWARD"
  | "RESPONSE_LOST_AFTER_FORWARD"
  | "ERROR_INJECTED"
  | "RESPONSE_REWRITTEN";

interface TapEntry {
  seq: number;
  index: number;
  origin: string;
  method: string;
  params: unknown[];
  requestBody: string;
  action: string;
  fault: string | null;
  upstreamStatus: number | null;
  upstreamBody: string | null;
  clientStatus: number | null;
  clientBody: string | null;
  rewrittenBody: string | null;
  error: string | null;
  label: string | null;
  send: null | {
    wireHex: string;
    wireLength: number;
    wireSha256: string;
    messageSha256: string;
    firstSignature: string;
    E: string | null;
  };
}

interface Fault {
  id: string;
  method: string;
  action: FaultAction;
  match?: (e: TapEntry) => boolean;
  rewrite?: (body: string, e: TapEntry) => string;
  scopeRunId: string | null;
  fired: number;
}

const TAP_FAILURES: string[] = [];

/**
 * Local clock marks per tap entry: a side log, so the tap entries themselves are unchanged.
 * `startUs` is taken when the entry is appended and `endUs` when the upstream reply has been
 * read (null when nothing was forwarded). Monotonic microseconds of this process; the wall
 * clock is kept beside them. These are this machine's clock readings, not RPC values.
 */
const TAP_TIMES: {
  index: number;
  seq: number;
  method: string;
  startUs: number;
  endUs: number | null;
  startUtcMs: number;
}[] = [];
const nowUs = (): number => Number(process.hrtime.bigint() / 1000n);

class Tap {
  readonly entries: TapEntry[] = [];
  readonly faults: Fault[] = [];
  private once: Fault[] = [];
  private scoped: Fault[] = [];
  nextSendLabel: string | null = null;
  lastFinalizedSlotText = new Map<string, string>();

  arm(f: Omit<Fault, "fired" | "scopeRunId">): Fault {
    const fault: Fault = { ...f, scopeRunId: null, fired: 0 };
    this.once.push(fault);
    this.faults.push(fault);
    return fault;
  }

  armFor(runId: string, f: Omit<Fault, "fired" | "scopeRunId">): Fault {
    const fault: Fault = { ...f, scopeRunId: runId, fired: 0 };
    this.scoped.push(fault);
    this.faults.push(fault);
    return fault;
  }

  disarmScoped(runId: string): Fault[] {
    const mine = this.scoped.filter((f) => f.scopeRunId === runId);
    this.scoped = this.scoped.filter((f) => f.scopeRunId !== runId);
    return mine;
  }

  /** A fault still armed, or a scoped fault that never fired, fails the run. */
  checkpoint(where: string): void {
    if (this.once.length > 0)
      throw new Error(
        `${where}: faults still armed: ${this.once.map((f) => f.id).join(",")}`
      );
    const silent = this.faults.filter(
      (f) => f.scopeRunId !== null && f.fired === 0
    );
    if (silent.length > 0)
      throw new Error(
        `${where}: scoped faults never fired: ${silent
          .map((f) => f.id)
          .join(",")}`
      );
  }

  readonly fetch = async (
    url: string,
    init?: { body?: unknown },
    origin = "RUNNER"
  ): Promise<Response> => {
    const requestBody = String(init?.body ?? "");
    let parsed: {
      method?: unknown;
      params?: unknown;
      id?: unknown;
      jsonrpc?: unknown;
    };
    try {
      parsed = JSON.parse(requestBody);
    } catch {
      TAP_FAILURES.push("unparsable request body");
      throw new Error("tap: unparsable JSON-RPC body");
    }
    if (Array.isArray(parsed)) {
      TAP_FAILURES.push("batch request body");
      throw new Error("tap: batch JSON-RPC body");
    }
    const entry: TapEntry = {
      seq: ++RSEQ,
      index: this.entries.length,
      origin,
      method: String(parsed.method),
      params: Array.isArray(parsed.params) ? (parsed.params as unknown[]) : [],
      requestBody,
      action: "FORWARDED",
      fault: null,
      upstreamStatus: null,
      upstreamBody: null,
      clientStatus: null,
      clientBody: null,
      rewrittenBody: null,
      error: null,
      label: null,
      send: null,
    };
    this.entries.push(entry);
    const mark = {
      index: entry.index,
      seq: entry.seq,
      method: entry.method,
      startUs: nowUs(),
      endUs: null as number | null,
      startUtcMs: Date.now(),
    };
    TAP_TIMES.push(mark);
    if (entry.method === "sendTransaction") {
      const wire = Buffer.from(String(entry.params[0]), "base64");
      let messageSha256 = "";
      let firstSignature = "";
      let E: string | null = null;
      try {
        const tx = VersionedTransaction.deserialize(wire);
        messageSha256 = sha256Hex(tx.message.serialize());
        firstSignature = b58(tx.signatures[0]);
        E = transitionEOf(tx);
      } catch (e: unknown) {
        messageSha256 = `UNDECODABLE:${(e as Error).message}`;
      }
      entry.send = {
        wireHex: wire.toString("hex"),
        wireLength: wire.length,
        wireSha256: sha256Hex(wire),
        messageSha256,
        firstSignature,
        E,
      };
      entry.label = this.nextSendLabel;
      this.nextSendLabel = null;
    }
    const scopedRun = origin.startsWith("RRP:") ? origin.slice(4) : null;
    let fault: Fault | undefined = this.scoped.find(
      (f) =>
        f.scopeRunId === scopedRun &&
        f.method === entry.method &&
        (f.match === undefined || f.match(entry))
    );
    if (fault === undefined) {
      const i = this.once.findIndex(
        (f) =>
          f.method === entry.method && (f.match === undefined || f.match(entry))
      );
      if (i >= 0) {
        fault = this.once[i];
        this.once.splice(i, 1);
      }
    }
    if (fault !== undefined) {
      fault.fired += 1;
      entry.fault = fault.id;
      entry.action = fault.action;
    }
    if (entry.action === "DROPPED_BEFORE_FORWARD") {
      entry.error = "dropped before forward";
      throw new Error("tap: request dropped before forwarding");
    }
    if (entry.action === "ERROR_INJECTED") {
      const body = JSON.stringify({
        jsonrpc: "2.0",
        error: { code: -32000, message: "B14 tap: injected error" },
        id: parsed.id,
      });
      entry.clientStatus = 200;
      entry.clientBody = body;
      return new Response(body, { status: 200 });
    }
    // The one call of the global fetch in this file.
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: requestBody,
    });
    const text = await res.text();
    mark.endUs = nowUs();
    entry.upstreamStatus = res.status;
    entry.upstreamBody = text;
    if (entry.action === "RESPONSE_LOST_AFTER_FORWARD") {
      let result: unknown = undefined;
      try {
        result = JSON.parse(text).result;
      } catch {
        /* recorded below */
      }
      if (entry.send === null || result !== entry.send.firstSignature)
        TAP_FAILURES.push(
          `RESPONSE_LOST_AFTER_FORWARD at ${entry.seq}: upstream result is not the wire's first signature`
        );
      entry.error = "response lost after forward";
      throw new Error("tap: response lost after forwarding");
    }
    let body = text;
    if (
      entry.action === "RESPONSE_REWRITTEN" &&
      fault !== undefined &&
      fault.rewrite !== undefined
    ) {
      body = fault.rewrite(text, entry);
      entry.rewrittenBody = body;
    }
    // AR-10 at delivery: the exact body about to reach web3.js or the RRP relay.
    const violations = ar10Violations(entry.method, body);
    if (violations.length > 0) {
      entry.error = `AR-10: ${violations.join("; ")}`;
      TAP_FAILURES.push(`AR-10 at ${entry.seq}: ${violations.join("; ")}`);
      throw new Error(
        `tap: AR-10 refused the response (${violations.join("; ")})`
      );
    }
    if (entry.method === "getSlot") {
      const cfg = entry.params[0] as { commitment?: string } | undefined;
      const m = /"result":(\d+)/.exec(body);
      if (cfg?.commitment === "finalized" && m !== null)
        this.lastFinalizedSlotText.set(origin, m[1]);
    }
    entry.clientStatus = res.status;
    entry.clientBody = body;
    return new Response(body, { status: res.status });
  };
}

/**
 * AR-10 for one response body: base64 account data and every base58 string the adapters and
 * PV-1 decode must re-encode to itself. A JSON-RPC error or a null result has nothing to check.
 */
function ar10Violations(method: string, bodyText: string): string[] {
  const out: string[] = [];
  let body: any;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return ["unparsable response body"];
  }
  if (body === null || typeof body !== "object" || body.error !== undefined)
    return out;
  const res = body.result;
  if (res === null || res === undefined) return out;
  const b58ok = (s: unknown): boolean => {
    if (typeof s !== "string") return false;
    try {
      return bs58.encode(Buffer.from(bs58.decode(s))) === s;
    } catch {
      return false;
    }
  };
  const b64ok = (s: unknown): boolean =>
    typeof s === "string" && Buffer.from(s, "base64").toString("base64") === s;
  switch (method) {
    case "getAccountInfo":
      if (res.value !== null && res.value !== undefined) {
        const d = res.value.data;
        if (!(Array.isArray(d) && d[1] === "base64" && b64ok(d[0])))
          out.push("account data is not canonical base64");
        if (!b58ok(res.value.owner)) out.push("owner is not canonical base58");
      }
      break;
    case "getTransaction": {
      const ixs = [
        ...res.transaction.message.instructions,
        ...(res.meta?.innerInstructions ?? []).flatMap(
          (g: any) => g.instructions
        ),
      ];
      if (ixs.some((ix: any) => !b58ok(ix.data)))
        out.push("instruction data is not canonical base58");
      if (res.transaction.signatures.some((s: unknown) => !b58ok(s)))
        out.push("a signature is not canonical base58");
      const keys = [
        ...res.transaction.message.accountKeys,
        ...(res.meta?.loadedAddresses?.writable ?? []),
        ...(res.meta?.loadedAddresses?.readonly ?? []),
      ];
      if (keys.some((k: unknown) => !b58ok(k)))
        out.push("a key is not canonical base58");
      break;
    }
    case "getBlock":
      if (
        Array.isArray(res.signatures) &&
        res.signatures.some((s: unknown) => !b58ok(s))
      )
        out.push("a block signature is not canonical base58");
      break;
    case "getSignaturesForAddress":
      if (Array.isArray(res) && res.some((x: any) => !b58ok(x.signature)))
        out.push("a listed signature is not canonical base58");
      break;
    default:
      break;
  }
  return out;
}

/** The aggregate AR-10 audit over every delivered body (a supplement to the per-response check). */
function ar10RawBoundary(): string[] {
  const f: string[] = [];
  for (const t of tap.entries) {
    if (t.clientBody === null) continue;
    for (const v of ar10Violations(t.method, String(t.clientBody)))
      f.push(`AR-10 at ${t.seq} (${t.method}): ${v}`);
  }
  return f;
}

/** Replace the single match of `re` (group 1 kept, group 2 replaced). */
function replaceOnce(
  body: string,
  re: RegExp,
  value: string,
  what: string
): string {
  const g = new RegExp(re.source, "g");
  const all = body.match(g);
  if (all === null || all.length !== 1)
    throw new Error(
      `tap rewrite ${what}: ${all === null ? 0 : all.length} matches`
    );
  return body.replace(re, (_m, a: string) => `${a}${value}`);
}
const rwContextSlot = (v: string) => (b: string) =>
  replaceOnce(b, /("context":\{[^{}]*"slot":)(\d+)/, v, "context.slot");
const rwResultNumber = (v: string) => (b: string) =>
  replaceOnce(b, /("result":)(\d+)/, v, "result");
const rwLamports = (v: string) => (b: string) =>
  replaceOnce(b, /("lamports":)(\d+)/, v, "lamports");
const rwFee = (v: string) => (b: string) =>
  replaceOnce(b, /("fee":)(\d+)/, v, "fee");

// ── Run state ─────────────────────────────────────────────────────────────────

const tap = new Tap();
let RPC: Connection;

// ── The sign log (§8.2) ───────────────────────────────────────────────────────

interface SignEntry {
  seq: number;
  tapIndex: number;
  label: string;
  messageSha256: string;
  signers: string[];
  E: string | null;
}
const SIGN_LOG: SignEntry[] = [];

/** The runner's only signing function, and the journal's `sign` callback. */
function signTx(tx: VersionedTransaction, label: string): void {
  const n = tx.message.header.numRequiredSignatures;
  const required = tx.message.staticAccountKeys.slice(0, n);
  const signers = required.map((k) => {
    const s = KEYSTORE.get(k.toBase58());
    if (s === undefined)
      throw new Error(
        `signTx(${label}): no key for required signer ${k.toBase58()}`
      );
    return s;
  });
  tx.sign(signers);
  SIGN_LOG.push({
    seq: ++RSEQ,
    tapIndex: tap.entries.length,
    label,
    messageSha256: sha256Hex(tx.message.serialize()),
    signers: required.map((k) => k.toBase58()),
    E: transitionEOf(tx),
  });
}

// ── The live artifact identity provider (§6.5) ────────────────────────────────

interface ProviderEntry {
  seq: number;
  tapIndex: number;
  manifestSha256: string;
  identity: Psr1ArtifactIdentity;
  rows: unknown;
  faulted: boolean;
}
const PROVIDER_LOG: ProviderEntry[] = [];
let PROVIDER_FAULT_ARMED = false;
let FIVE: {
  circuitSource: string;
  r1cs: string;
  wasm: string;
  provingKey: string;
  verificationKey: string;
};

/**
 * F-04 only, on every call: load and validate the manifest from disk, compare exactly the five
 * transmission artifacts, project SC-02. `manifestSha256` is the SHA-256 of the canonical JSON
 * of the manifest object this call loaded (R-4 allows no file read beyond the two F-04 calls).
 */
function liveArtifact(): Psr1ArtifactIdentity {
  const manifest = loadPsr1ArtifactManifest(rel(PSR1_LITE_V1_MANIFEST_PATH));
  const rows = comparePsr1ArtifactDigestsPartial(manifest, FIVE);
  if (rows.length !== 5 || rows.some((r) => !r.ok)) {
    const e = new Error(
      `ARTIFACT_DIGEST_MISMATCH: ${JSON.stringify(rows)}`
    ) as Error & { cause: string };
    e.cause = "ARTIFACT_DIGEST_MISMATCH";
    PROVIDER_LOG.push({
      seq: ++RSEQ,
      tapIndex: tap.entries.length,
      manifestSha256: sha256Hex(canon(manifest)),
      identity: psr1ArtifactIdentityFromManifest(manifest),
      rows,
      faulted: false,
    });
    throw e;
  }
  let identity = psr1ArtifactIdentityFromManifest(manifest);
  let faulted = false;
  if (PROVIDER_FAULT_ARMED) {
    PROVIDER_FAULT_ARMED = false;
    faulted = true;
    identity = Object.freeze({
      ...identity,
      verificationKeyHashSha256: SC15_REKEYED_VK,
    });
  }
  PROVIDER_LOG.push({
    seq: ++RSEQ,
    tapIndex: tap.entries.length,
    manifestSha256: sha256Hex(canon(manifest)),
    identity,
    rows,
    faulted,
  });
  return identity;
}

// ── Intervals around every call into #1 (§6.9.2) ─────────────────────────────

interface Interval {
  label: string;
  tapStart: number;
  tapEnd: number;
  callStart: number;
  callEnd: number;
  ingStart: number;
  ingEnd: number;
  witStart: number;
  witEnd: number;
  evStart: number;
  evEnd: number;
  signStart: number;
  signEnd: number;
  provStart: number;
  provEnd: number;
  error: string | null;
  cause: string | null;
}
const INTERVALS: Interval[] = [];
let JOURNAL: Psr1V1Journal | null = null;
const jEvents = () => (JOURNAL === null ? [] : JOURNAL.events());

async function via<T>(label: string, fn: () => Promise<T>): Promise<T> {
  const iv: Interval = {
    label,
    tapStart: tap.entries.length,
    tapEnd: -1,
    callStart: psr1V1CallLog().length,
    callEnd: -1,
    ingStart: psr1V1IngressLog().length,
    ingEnd: -1,
    witStart: psr1V1WitnessEvents().length,
    witEnd: -1,
    evStart: jEvents().length,
    evEnd: -1,
    signStart: SIGN_LOG.length,
    signEnd: -1,
    provStart: PROVIDER_LOG.length,
    provEnd: -1,
    error: null,
    cause: null,
  };
  const close = () => {
    iv.tapEnd = tap.entries.length;
    iv.callEnd = psr1V1CallLog().length;
    iv.ingEnd = psr1V1IngressLog().length;
    iv.witEnd = psr1V1WitnessEvents().length;
    iv.evEnd = jEvents().length;
    iv.signEnd = SIGN_LOG.length;
    iv.provEnd = PROVIDER_LOG.length;
    INTERVALS.push(iv);
  };
  try {
    const r = await fn();
    close();
    return r;
  } catch (e: unknown) {
    iv.error = (e as Error).message;
    iv.cause =
      (e as { cause?: unknown }).cause === undefined
        ? null
        : String((e as { cause?: unknown }).cause);
    close();
    throw e;
  }
}

/** A refusal expected from #1: returns the interval and the refusal. */
async function refusedVia(
  label: string,
  fn: () => Promise<unknown>
): Promise<{ iv: Interval; cause: string; message: string }> {
  try {
    await via(label, fn);
  } catch (e: unknown) {
    return {
      iv: INTERVALS[INTERVALS.length - 1],
      cause: String((e as { cause?: unknown }).cause),
      message: (e as Error).message,
    };
  }
  throw new Error(`${label}: expected a refusal, the call returned`);
}
const lastInterval = (): Interval => INTERVALS[INTERVALS.length - 1];
const tapIn = (iv: Interval, origin = "RUNNER"): TapEntry[] =>
  tap.entries.slice(iv.tapStart, iv.tapEnd).filter((e) => e.origin === origin);

// ── #1 readers through intervals ──────────────────────────────────────────────

let binding: Psr1V1ClusterBinding;
const slotOf = (c: "processed" | "finalized") =>
  via(`slot:${c}`, () => psr1V1ReadSlot(RPC, c));
/**
 * #1's snapshot reader. With `minCtx`, #1 sends it as the request's `minContextSlot` and this reader
 * refuses a returned context below it, for an absent account as for a present one (§7.4); nothing is
 * retried. An absent or malformed context never reaches the comparison: web3.js requires a numeric
 * `context.slot` and #1's I-CTX ingress refuses any value that is not a safe unsigned integer.
 */
const snapOf = (
  addr: PublicKey,
  minCtx: bigint | null = null,
  c: "processed" | "finalized" = "finalized"
) =>
  via(`snapshot:${addr.toBase58()}:${c}`, async () => {
    const r = await psr1V1FetchAccountSnapshot(RPC, binding, addr, minCtx, c);
    if (minCtx !== null && r.contextSlot < minCtx)
      throw new Error(
        `snapshot ${addr.toBase58()}: context slot ${
          r.contextSlot
        } is below minContextSlot ${minCtx}`
      );
    return r;
  });
const outcomeOf = (sig: string) =>
  via(`outcome:${sig}`, () => psr1V1FetchTransactionOutcome(RPC, binding, sig));

/** Balances at `c`; `minCtx` bounds the read at a transaction's slot for §7.4 post snapshots. */
async function lamportsOf(
  keys: readonly PublicKey[],
  c: "processed" | "finalized" = "finalized",
  minCtx: bigint | null = null
): Promise<Map<string, bigint>> {
  const m = new Map<string, bigint>();
  for (const k of keys) {
    const r = await snapOf(k, minCtx, c);
    m.set(k.toBase58(), r.snapshot === null ? 0n : r.snapshot.lamports);
  }
  return m;
}

/**
 * §10 wall clock, per awaited signature: this machine's monotonic clock at the first forwarded
 * send of the signature (the tap's side log) and at the status polls that first reported it
 * `confirmed` (or already `finalized`) and `finalized`. These are poll observations with the
 * stated period, so each duration is an upper bound on the true one. Nothing here is an RPC
 * number: only the status strings are read.
 */
const STATUS_POLL_MS = 500;
const SEND_TIMINGS: {
  label: string;
  signature: string;
  sendTap: number | null;
  sendMethod: string | null;
  sendStartUs: number | null;
  awaitStartUs: number;
  confirmedObservedUs: number | null;
  confirmedObservedAs: string | null;
  finalizedObservedUs: number;
  sendToConfirmedMs: number | null;
  sendToFinalizedMs: number | null;
  polls: number;
  pollPeriodMs: number;
}[] = [];
/** The first tap entry that carried `sig` to the node: a send, or the airdrop that returned it. */
function firstForwardedTapOf(sig: string): TapEntry | null {
  for (const e of tap.entries) {
    if (e.upstreamStatus === null) continue;
    if (e.send !== null && e.send.firstSignature === sig) return e;
    if (
      e.method === "requestAirdrop" &&
      e.clientBody !== null &&
      e.clientBody.includes(`"result":"${sig}"`)
    )
      return e;
  }
  return null;
}

/** Await `finalized` for a signature (runner status reads: only strings and null are read). */
async function awaitFinalized(
  sig: string,
  what: string,
  timeoutMs = 180_000
): Promise<void> {
  const t0 = Date.now();
  const awaitStartUs = nowUs();
  let polls = 0;
  let confirmedObservedUs: number | null = null;
  let confirmedObservedAs: string | null = null;
  for (;;) {
    const r = await RPC.getSignatureStatuses([sig], {
      searchTransactionHistory: true,
    });
    const seenUs = nowUs();
    polls += 1;
    const s = r.value[0];
    const status = s === null ? null : s.confirmationStatus ?? null;
    if (
      confirmedObservedUs === null &&
      (status === "confirmed" || status === "finalized")
    ) {
      confirmedObservedUs = seenUs;
      confirmedObservedAs = status;
    }
    if (status === "finalized") {
      const sent = firstForwardedTapOf(sig);
      const sendStartUs = sent === null ? null : TAP_TIMES[sent.index].startUs;
      SEND_TIMINGS.push({
        label: what,
        signature: sig,
        sendTap: sent === null ? null : sent.index,
        sendMethod: sent === null ? null : sent.method,
        sendStartUs,
        awaitStartUs,
        confirmedObservedUs,
        confirmedObservedAs,
        finalizedObservedUs: seenUs,
        sendToConfirmedMs:
          sendStartUs === null || confirmedObservedUs === null
            ? null
            : (confirmedObservedUs - sendStartUs) / 1000,
        sendToFinalizedMs:
          sendStartUs === null ? null : (seenUs - sendStartUs) / 1000,
        polls,
        pollPeriodMs: STATUS_POLL_MS,
      });
      return;
    }
    if (Date.now() - t0 > timeoutMs)
      throw new Error(`${what}: ${sig} not finalized after ${timeoutMs} ms`);
    await sleep(STATUS_POLL_MS);
  }
}
async function waitForSlot(
  target: bigint,
  c: "processed" | "finalized",
  what: string,
  timeoutMs = 600_000
): Promise<bigint> {
  const t0 = Date.now();
  for (;;) {
    const s = await slotOf(c);
    if (s >= target) return s;
    if (Date.now() - t0 > timeoutMs)
      throw new Error(`${what}: ${c} slot ${s} did not reach ${target}`);
    await sleep(800);
  }
}

// ── Accounting (§7.4): only #1 readers' outputs ──────────────────────────────

const RENT = new Map<number, bigint>();
const rent = (n: number): bigint => {
  const v = RENT.get(n);
  if (v === undefined) throw new Error(`rent(${n}) was not read`);
  return v;
};

class BalanceMismatch extends Error {
  readonly cause = "BALANCE_MISMATCH";
}

/**
 * Every equation must hold on the meta pre/post balances AND on snapshot balances taken
 * immediately before and after. `expected` maps base58 keys to signed deltas.
 */
function accounting(
  label: string,
  out: Psr1V1TransactionRead,
  pre: Map<string, bigint>,
  post: Map<string, bigint>,
  expected: Map<string, bigint>
): void {
  evlog("ACCOUNTING_BEGIN", { label, signature: out.signature });
  const keys = [
    ...out.staticKeys,
    ...out.loadedWritable,
    ...out.loadedReadonly,
  ].map((k) => b58(k));
  const rows: unknown[] = [];
  for (const [k, d] of expected) {
    const i = keys.indexOf(k);
    const meta = i < 0 ? 0n : out.postBalances[i] - out.preBalances[i];
    const snap = (post.get(k) ?? 0n) - (pre.get(k) ?? 0n);
    rows.push({
      key: k,
      expected: d.toString(),
      meta: meta.toString(),
      snapshot: snap.toString(),
    });
    if (meta !== d || snap !== d) {
      evlog("ACCOUNTING_RESULT", { label, rows, verdict: "BALANCE_MISMATCH" });
      throw new BalanceMismatch(
        `BALANCE_MISMATCH ${label}: ${k} expected ${d} meta ${meta} snapshot ${snap}`
      );
    }
  }
  evlog("ACCOUNTING_RESULT", { label, rows, verdict: "OK" });
}

// ── §7.4 for RT-3 as amended by V7-IR01-1: causal observation pairs ───────────
// E1′'s pre snapshots are read immediately before step 6. After step 7 the runner awaits E1′
// finalized, reads its finalized outcome, and reads its post snapshots with minContextSlot at
// its slot, all before RT3-CTL is sent. RT3-CTL's own pair is read around its own send in the
// same way. Every observation is one output of #1's snapshot reader, kept with the tap entry
// that carried it: the request's verbatim commitment and minContextSlot, the context the node
// returned (I-CTX) and the account (I-LAMP). Nothing is sampled, no pair is chosen afterwards,
// and no snapshot is derived from transaction meta or from an assumed landing slot.

interface Observation {
  readonly key: string;
  readonly phase: string;
  readonly tapIndex: number;
  readonly requestedCommitment: string | null;
  readonly requestedMinContextSlot: string | null;
  readonly contextSlot: bigint;
  readonly snapshot: Psr1AccountSnapshot | null;
}
type Observations = Map<string, Observation>;

/** One finalized snapshot read per key, each bound to the single tap entry that carried it. */
async function observeFinalized(
  keys: readonly PublicKey[],
  phase: string,
  minCtx: bigint | null
): Promise<Observations> {
  const m: Observations = new Map();
  for (const k of keys) {
    const id = k.toBase58();
    const tapIndex = tap.entries.length;
    const r = await snapOf(k, minCtx);
    const e = tap.entries[tapIndex];
    if (
      tap.entries.length !== tapIndex + 1 ||
      e.method !== "getAccountInfo" ||
      e.action !== "FORWARDED" ||
      e.params[0] !== id
    )
      throw new Error(
        `${phase}: the read of ${id} is not one forwarded getAccountInfo`
      );
    const cfg = (e.params[1] ?? {}) as {
      commitment?: unknown;
      minContextSlot?: unknown;
    };
    m.set(id, {
      key: id,
      phase,
      tapIndex,
      requestedCommitment:
        typeof cfg.commitment === "string" ? cfg.commitment : null,
      requestedMinContextSlot:
        cfg.minContextSlot === undefined ? null : String(cfg.minContextSlot),
      contextSlot: r.contextSlot,
      snapshot: r.snapshot,
    });
  }
  return m;
}
const obsLamports = (m: Observations): Map<string, bigint> =>
  new Map(
    [...m].map(([k, o]): [string, bigint] => [
      k,
      o.snapshot === null ? 0n : o.snapshot.lamports,
    ])
  );
const obsRow = (o: Observation) => ({
  key: o.key,
  phase: o.phase,
  tapIndex: o.tapIndex,
  requestedCommitment: o.requestedCommitment,
  requestedMinContextSlot: o.requestedMinContextSlot,
  contextSlot: o.contextSlot,
  present: o.snapshot !== null,
  lamports: o.snapshot === null ? null : o.snapshot.lamports,
  dataLength: o.snapshot === null ? null : o.snapshot.data.length,
  dataSha256: o.snapshot === null ? null : sha256Hex(o.snapshot.data),
});
const obsRows = (m: Observations) => [...m.values()].map(obsRow);
const obsTaps = (m: Observations): number[] =>
  [...m.values()].map((o) => o.tapIndex);
const obsEvery = (m: Observations, p: (o: Observation) => boolean): boolean =>
  m.size > 0 && [...m.values()].every(p);
const obsSame = (a: Observation, b: Observation): boolean =>
  psr1V1JsonOf(a.snapshot) === psr1V1JsonOf(b.snapshot);
/** Tap entries in `[from, to]` that reached the node and can change state. */
const forwardedSendsIn = (from: number, to: number): number[] =>
  tap.entries
    .slice(from, to + 1)
    .filter(
      (e) =>
        (e.method === "sendTransaction" || e.method === "requestAirdrop") &&
        e.upstreamStatus !== null
    )
    .map((e) => e.index);

/** One finalized readback of `sig`, bound to the single tap entry that carried it. */
async function outcomeWithTap(
  sig: string
): Promise<{ tapIndex: number; out: Psr1V1TransactionRead }> {
  const tapIndex = tap.entries.length;
  const out = await outcomeOf(sig);
  const e = tap.entries[tapIndex];
  if (
    out === null ||
    tap.entries.length !== tapIndex + 1 ||
    e.method !== "getTransaction" ||
    e.action !== "FORWARDED" ||
    e.params[0] !== sig ||
    (e.params[1] as { commitment?: unknown } | undefined)?.commitment !==
      "finalized"
  )
    throw new Error(
      `outcome ${sig}: not one forwarded finalized getTransaction with a result`
    );
  return { tapIndex, out: out as Psr1V1TransactionRead };
}

// ── V7-NETNS-1 venue observations made by this runner itself (§5.3 as amended) ──
// The dedicated namespace N1, its topology, the validator's three service sockets and every
// recipient's namespaces are read from /proc by this process. Environment values from the
// session worker only name what to look at; each named fact is observed independently here.

const B14_PORTS = [8899, 8900, 9900];
const ZERO128 = "0".repeat(32);

function readProc(p: string): string | null {
  try {
    return fs.readFileSync(p, "utf8");
  } catch {
    return null;
  }
}
function linkOf(p: string): string | null {
  try {
    return fs.readlinkSync(p);
  } catch {
    return null;
  }
}
function procField(pid: number | "self", key: string): string | null {
  const st = readProc(`/proc/${pid}/status`);
  if (st === null) return null;
  const m = new RegExp(`^${key}:\\s*(.*)$`, "m").exec(st);
  return m === null ? null : m[1].trim();
}
interface TcpRow {
  raw: string;
  addr: string;
  port: number;
  state: string;
  inode: string;
}
function tcpRows(text: string): TcpRow[] {
  return text
    .split("\n")
    .slice(1)
    .map((l) => l.trim().split(/\s+/))
    .filter((f) => f.length >= 10)
    .map((f) => {
      const i = f[1].lastIndexOf(":");
      return {
        raw: f.join(" "),
        addr: f[1].slice(0, i),
        port: parseInt(f[1].slice(i + 1), 16),
        state: f[3],
        inode: f[9],
      };
    });
}
function socketInodes(pid: number): Set<string> | null {
  let fds: string[];
  try {
    fds = fs.readdirSync(`/proc/${pid}/fd`);
  } catch {
    return null;
  }
  const out = new Set<string>();
  for (const fd of fds) {
    const l = linkOf(`/proc/${pid}/fd/${fd}`);
    if (l !== null && l.startsWith("socket:[") && l.endsWith("]"))
      out.add(l.slice(8, -1));
  }
  return out;
}
/** Holders of each inode among readable processes; unreadable processes are counted as unknown. */
function inodeHolders(inodes: Set<string>): {
  holders: Record<string, number[]>;
  unreadable: number;
} {
  const holders: Record<string, number[]> = {};
  for (const i of inodes) holders[i] = [];
  let unreadable = 0;
  for (const name of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(name)) continue;
    let fds: string[];
    try {
      fds = fs.readdirSync(`/proc/${name}/fd`);
    } catch {
      unreadable++;
      continue;
    }
    for (const fd of fds) {
      const l = linkOf(`/proc/${name}/fd/${fd}`);
      if (l === null || !l.startsWith("socket:[")) continue;
      const ino = l.slice(8, -1);
      if (ino in holders && !holders[ino].includes(Number(name)))
        holders[ino].push(Number(name));
    }
  }
  return { holders, unreadable };
}
/**
 * N1 topology from namespace-relative /proc views: only lo, loopback addresses, no usable route.
 * Without an argument the views are this process's own; with one, the raw texts another
 * observer captured are judged by the same predicates. A missing text is a violation.
 */
function topologyViolations(given?: Record<string, unknown>): {
  violations: string[];
  views: Record<string, string | null>;
} {
  const views: Record<string, string | null> = {};
  for (const k of ["dev", "if_inet6", "route", "ipv6_route", "fib_trie"]) {
    const t = given === undefined ? readProc(`/proc/self/net/${k}`) : given[k];
    views[k] = typeof t === "string" ? t : null;
  }
  const v: string[] = [];
  for (const [k, t] of Object.entries(views))
    if (t === null) v.push(`net/${k} unreadable`);
  if (v.length > 0) return { violations: v, views };
  const devs = views
    .dev!.split("\n")
    .slice(2)
    .filter((l) => l.includes(":"))
    .map((l) => l.split(":")[0].trim())
    .sort();
  if (JSON.stringify(devs) !== JSON.stringify(["lo"]))
    v.push(`interfaces ${JSON.stringify(devs)}`);
  for (const l of views.if_inet6!.split("\n").filter((x) => x.trim() !== "")) {
    const f = l.trim().split(/\s+/);
    if (f.length !== 6 || f[5] !== "lo" || f[0] !== ZERO128.slice(0, -1) + "1")
      v.push(`if_inet6 ${l}`);
  }
  for (const l of views
    .route!.split("\n")
    .slice(1)
    .filter((x) => x.trim() !== "")) {
    const f = l.trim().split(/\s+/);
    if (f[0] !== "lo" || f[1] === "00000000") v.push(`IPv4 main route ${l}`);
  }
  for (const l of views
    .ipv6_route!.split("\n")
    .filter((x) => x.trim() !== "")) {
    const f = l.trim().split(/\s+/);
    if (f.length !== 10) v.push(`malformed ipv6_route ${l}`);
    else if (f[9] !== "lo") v.push(`IPv6 route not on lo ${l}`);
    else if (f[4] !== ZERO128) v.push(`IPv6 next hop ${l}`);
    else if (
      f[0] === ZERO128 &&
      f[1] === "00" &&
      (parseInt(f[8], 16) & 0x0200) === 0
    )
      v.push(`IPv6 non-reject default ${l}`);
  }
  const local4 = new Set<string>();
  let last: string | null = null;
  for (const l of views.fib_trie!.split("\n")) {
    const m = /^\s*[|+]-- (\d+\.\d+\.\d+\.\d+)/.exec(l);
    if (m !== null) {
      last = m[1];
      continue;
    }
    if (last !== null && /^\s*\/32 host LOCAL\s*$/.test(l)) local4.add(last);
  }
  if (
    !local4.has("127.0.0.1") ||
    [...local4].some((a) => !a.startsWith("127."))
  )
    v.push(`local IPv4 ${JSON.stringify([...local4])}`);
  return { violations: v, views };
}
/** E-01's own check of the adopted §5.3: N1 identity, N0 ancestry, topology, validator, three ports. */
function e01Venue(): {
  ok: boolean;
  failed: string[];
  record: Record<string, unknown>;
} {
  const env = process.env;
  const own = {
    net: linkOf("/proc/self/ns/net"),
    user: linkOf("/proc/self/ns/user"),
    pid: linkOf("/proc/self/ns/pid"),
    mnt: linkOf("/proc/self/ns/mnt"),
  };
  const carriers = {
    n0Net: env.PSR1_B14_N0_NET ?? null,
    supervisorPid: Number(env.PSR1_B14_SUPERVISOR_PID),
    workerPid: Number(env.PSR1_B14_WORKER_PID),
    validatorPid: Number(env.PSR1_B14_VALIDATOR_PID),
    validatorArgv: env.PSR1_B14_VALIDATOR_ARGV ?? null,
    venueDir: env.PSR1_B14_VENUE_DIR ?? null,
  };
  const chain: {
    pid: number;
    name: string | null;
    net: string | null;
    user: string | null;
  }[] = [];
  const seen = new Set<number>();
  for (
    let pid = process.pid;
    pid > 0 && !seen.has(pid) && chain.length < 40;

  ) {
    seen.add(pid);
    chain.push({
      pid,
      name: procField(pid, "Name"),
      net: linkOf(`/proc/${pid}/ns/net`),
      user: linkOf(`/proc/${pid}/ns/user`),
    });
    const pp = procField(pid, "PPid");
    if (pp === null) break;
    pid = Number(pp);
  }
  const wi = chain.findIndex((c) => c.pid === carriers.workerPid);
  const worker = wi >= 0 ? chain[wi] : null;
  const supervisor = wi >= 0 && wi + 1 < chain.length ? chain[wi + 1] : null;
  const topo = topologyViolations();
  const vpid = carriers.validatorPid;
  let expectedArgv: unknown = null;
  try {
    expectedArgv = JSON.parse(carriers.validatorArgv ?? "null");
  } catch {
    expectedArgv = null;
  }
  const vcmd = readProc(`/proc/${vpid}/cmdline`);
  const validator = {
    pid: vpid,
    net: linkOf(`/proc/${vpid}/ns/net`),
    ppid: procField(vpid, "PPid"),
    exe: linkOf(`/proc/${vpid}/exe`),
    cmdline: vcmd === null ? null : vcmd.split("\0").slice(0, -1),
  };
  const tcp = readProc("/proc/self/net/tcp");
  const tcp6 = readProc("/proc/self/net/tcp6");
  const rows4 = tcp === null ? [] : tcpRows(tcp);
  const rows6 = tcp6 === null ? [] : tcpRows(tcp6);
  const vinodes = socketInodes(vpid);
  const listening = new Set<string>();
  for (const p of B14_PORTS)
    for (const r of [...rows4, ...rows6])
      if (r.state === "0A" && r.port === p) listening.add(r.inode);
  const { holders, unreadable } = inodeHolders(listening);
  const ports: Record<string, unknown> = {};
  const portOk: boolean[] = [];
  for (const p of B14_PORTS) {
    const l4 = rows4.filter((r) => r.state === "0A" && r.port === p);
    const l6 = rows6.filter((r) => r.state === "0A" && r.port === p);
    const c = {
      ipv4ListenerPresent: l4.length >= 1,
      ipv4AddressesPermitted: l4.every(
        (r) => r.addr === "00000000" || r.addr === "0100007F"
      ),
      noIpv6Listener: l6.length === 0,
      inodesInValidatorFds:
        vinodes !== null && [...l4, ...l6].every((r) => vinodes.has(r.inode)),
      holdersExclusivelyValidator: [...l4, ...l6].every(
        (r) => JSON.stringify(holders[r.inode]) === JSON.stringify([vpid])
      ),
    };
    portOk.push(Object.values(c).every(Boolean));
    ports[String(p)] = {
      checks: c,
      rows: l4.map((r) => r.raw),
      actualAddresses: l4.map((r) =>
        r.addr === "00000000"
          ? "0.0.0.0 (IPv4 wildcard; not a literal loopback bind)"
          : r.addr === "0100007F"
          ? "127.0.0.1 (IPv4 literal loopback)"
          : `OTHER ${r.addr}`
      ),
      ipv6Rows: l6.map((r) => r.raw),
      holders: Object.fromEntries(
        [...l4, ...l6].map((r) => [r.inode, holders[r.inode]])
      ),
    };
  }
  // N0's namespace links are not readable from N1: inspecting a process in a parent user
  // namespace needs CAP_SYS_PTRACE there, which this runner does not have and must not gain.
  // That observation is recorded as unknown, never as a pass. N0 is corroborated instead
  // through the supervisor's durably flushed pre-loopback identity record, cross-checked
  // against what this runner itself observes in N1.
  let idRecord: any = null;
  let idRecordFile: string | null = null;
  try {
    const names = fs
      .readdirSync(carriers.venueDir ?? "")
      .filter((n) => /^\d+_pre_loopback_identities\.json$/.test(n));
    if (names.length === 1) {
      idRecordFile = names[0];
      idRecord = JSON.parse(
        fs.readFileSync(path.join(carriers.venueDir ?? "", names[0]), "utf8")
      );
    }
  } catch {
    idRecord = null;
  }
  const n0Record = {
    file: idRecordFile,
    allOk: idRecord?.all_ok ?? null,
    workerPid: idRecord?.worker_self_report?.pid ?? null,
    workerNet: idRecord?.supervisor_observed_worker?.namespace_ids?.net ?? null,
    supervisorPid: idRecord?.supervisor?.pid ?? null,
    n0Net: idRecord?.supervisor?.namespace_ids?.net ?? null,
  };
  const checks: Record<string, boolean> = {
    rpcUrlExact: RPC_URL === "http://127.0.0.1:8899",
    ownNamespacesReadable: Object.values(own).every((x) => x !== null),
    workerIsAncestor: worker !== null,
    ancestorsUpToWorkerShareN1:
      wi >= 0 &&
      chain
        .slice(0, wi + 1)
        .every((c) => c.net === own.net && c.user === own.user),
    supervisorIsWorkerParent:
      supervisor !== null && supervisor.pid === carriers.supervisorPid,
    identityRecordFlushedAllOk: n0Record.allOk === true,
    identityRecordWorkerIsOwnAncestor:
      worker !== null && n0Record.workerPid === worker.pid,
    identityRecordWorkerNetIsOwnN1:
      n0Record.workerNet !== null && n0Record.workerNet === own.net,
    identityRecordSupervisorIsWorkerParent:
      supervisor !== null && n0Record.supervisorPid === supervisor.pid,
    identityRecordN0DiffersFromN1:
      n0Record.n0Net !== null &&
      n0Record.n0Net !== own.net &&
      n0Record.n0Net === carriers.n0Net,
    n1DiffersFromN0:
      own.net !== null && carriers.n0Net !== null && own.net !== carriers.n0Net,
    topologyOnlyLoopback: topo.violations.length === 0,
    validatorInN1: validator.net !== null && validator.net === own.net,
    validatorChildOfWorker: validator.ppid === String(carriers.workerPid),
    validatorArgvExact:
      validator.cmdline !== null &&
      JSON.stringify(validator.cmdline) === JSON.stringify(expectedArgv),
    validatorExeIsTestValidator:
      validator.exe !== null &&
      path.basename(validator.exe) === "solana-test-validator",
    servicePortsContained: portOk.every(Boolean),
  };
  const failed = Object.entries(checks)
    .filter(([, v]) => !v)
    .map(([k]) => k);
  return {
    ok: failed.length === 0,
    failed,
    record: {
      own,
      carriers,
      chain,
      worker,
      supervisor,
      supervisorNetFromN1:
        supervisor?.net ??
        "UNKNOWN: not readable from N1 (parent user namespace)",
      n0IdentityRecord: n0Record,
      topology: topo,
      validator,
      ports,
      holderScanUnreadableProcesses: unreadable,
      checks,
    },
  };
}
// ── E-01's fresh venue observations (V7-NETNS-1 §5 B and C) ───────────────────
// This runner has one child-process call site, the recipient launcher (R-4), so it cannot run
// a netlink tool itself, and it cannot read N0 from N1. It writes one request file, naming its
// pid and a nonce, into the venue directory. The session worker answers with fresh raw captures
// taken in N1 and the supervisor with its own taken from N0; the supervisor writes both into
// one durable record. Every predicate below is evaluated here from those raw fields. No verdict
// of the worker or of the supervisor is read, and a missing or denied observation is never a
// pass: it leaves its predicate unestablished and E-01 fails.

const E01_WAIT_MS = 60_000;
const REJECT_ROUTE_TYPES = ["unreachable", "prohibit", "blackhole", "throw"];
const IP_TOOL = "/usr/bin/ip";
const SS_TOOL = "/usr/bin/ss";

function jsonArrayOf(text: unknown): any[] | null {
  if (typeof text !== "string") return null;
  try {
    const v = text.trim() === "" ? [] : JSON.parse(text);
    return Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}
const sameArgv = (rec: any, argv: string[]): boolean =>
  JSON.stringify(rec?.argv) === JSON.stringify(argv);
/** A loopback or multicast destination, by its text: 127/8, ::1, 224/4 or ff00::/8. */
function loopbackOrMulticast(dst: unknown): boolean {
  if (typeof dst !== "string") return false;
  const a = dst.split("/")[0];
  return (
    a === "::1" ||
    /^ff[0-9a-f]{2}:/i.test(a) ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a) ||
    /^(22[4-9]|23\d)\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a)
  );
}
/**
 * The netlink side of §5.3, from the worker's raw command records: only the UP loopback link,
 * 127.0.0.1 and no non-loopback address, and in every routing table of both families no
 * default route, no next hop and no destination outside loopback and multicast.
 */
function netlinkViolations(cap: any): string[] {
  const v: string[] = [];
  const want: Record<string, string[]> = {
    links: [IP_TOOL, "-j", "link", "show"],
    addresses: [IP_TOOL, "-j", "address", "show"],
    routes4: [IP_TOOL, "-j", "-4", "route", "show", "table", "all"],
    routes6: [IP_TOOL, "-j", "-6", "route", "show", "table", "all"],
  };
  const parsed: Record<string, any[]> = {};
  for (const [k, argv] of Object.entries(want)) {
    const r = cap?.netlink_records?.[k];
    const rows =
      r?.exit_status === 0 && sameArgv(r, argv) ? jsonArrayOf(r.stdout) : null;
    if (rows === null) v.push(`netlink ${k} not established`);
    parsed[k] = rows ?? [];
  }
  if (v.length > 0) return v;
  if (parsed.links.length !== 1 || parsed.links[0].ifname !== "lo")
    v.push(`links ${JSON.stringify(parsed.links.map((l) => l.ifname))}`);
  for (const l of parsed.links) {
    const flags: unknown[] = Array.isArray(l.flags) ? l.flags : [];
    if (!flags.includes("UP")) v.push(`link ${l.ifname} is not UP`);
    if (!flags.includes("LOOPBACK") || l.link_type !== "loopback")
      v.push(`link ${l.ifname} is not a loopback link`);
  }
  let has127 = false;
  for (const a of parsed.addresses) {
    if (a.ifname !== "lo") v.push(`address entry on ${a.ifname}`);
    for (const i of Array.isArray(a.addr_info) ? a.addr_info : []) {
      const local: unknown = i.local;
      if (
        !(
          typeof local === "string" &&
          (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(local) || local === "::1")
        )
      )
        v.push(`non-loopback address ${String(local)}`);
      if (local === "127.0.0.1") has127 = true;
    }
  }
  if (!has127) v.push("127.0.0.1 absent");
  for (const [fam, routes] of [
    ["inet", parsed.routes4],
    ["inet6", parsed.routes6],
  ] as const)
    for (const r of routes) {
      if (REJECT_ROUTE_TYPES.includes(r.type)) continue;
      if (r.dev !== "lo") v.push(`${fam} route not on lo: ${String(r.dst)}`);
      for (const key of ["gateway", "via", "nexthops", "encap", "newdst"])
        if (key in r) v.push(`${fam} route to ${String(r.dst)} has ${key}`);
      if (r.dst === "default" || !loopbackOrMulticast(r.dst))
        v.push(`${fam} route to ${String(r.dst)}`);
    }
  const wantLookups = [
    [IP_TOOL, "-j", "route", "get", "192.0.2.1"],
    [IP_TOOL, "-j", "-6", "route", "get", "2001:db8::1"],
  ];
  const lookups: unknown = cap?.route_lookups;
  if (!Array.isArray(lookups) || lookups.length !== wantLookups.length)
    v.push("route lookups not established");
  else
    lookups.forEach((r: any, i: number) => {
      const unreachable =
        sameArgv(r, wantLookups[i]) &&
        typeof r.exit_status === "number" &&
        r.exit_status !== 0 &&
        typeof r.stdout === "string" &&
        ["", "[]"].includes(r.stdout.trim()) &&
        typeof r.stderr === "string" &&
        (r.stderr.includes("Network is unreachable") ||
          r.stderr.includes("No route to host"));
      if (!unreachable) v.push(`route lookup ${i} is not unreachable`);
    });
  return v;
}
const listenInodes = (text: unknown, port: number): string[] | null =>
  typeof text !== "string"
    ? null
    : tcpRows(text)
        .filter((r) => r.state === "0A" && r.port === port)
        .map((r) => r.inode)
        .sort();

async function e01VenueObservation(): Promise<{
  ok: boolean;
  failed: string[];
  record: Record<string, unknown>;
}> {
  const env = process.env;
  const venueDir = env.PSR1_B14_VENUE_DIR ?? "";
  const workerPid = Number(env.PSR1_B14_WORKER_PID);
  const supervisorPid = Number(env.PSR1_B14_SUPERVISOR_PID);
  const vpid = Number(env.PSR1_B14_VALIDATOR_PID);
  const own = {
    net: linkOf("/proc/self/ns/net"),
    user: linkOf("/proc/self/ns/user"),
  };
  const nonce = crypto.randomBytes(16).toString("hex");
  const requestFile = `e01_request_pid${process.pid}.json`;
  const requestedUtc = new Date().toISOString();
  let record: any = null;
  let recordFile: string | null = null;
  let requestError: string | null = null;
  try {
    const fd = fs.openSync(path.join(venueDir, requestFile), "wx");
    fs.writeSync(fd, json({ pid: process.pid, nonce, utc: requestedUtc }));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    const t0 = Date.now();
    while (record === null && Date.now() - t0 < E01_WAIT_MS) {
      await sleep(200);
      const names = fs
        .readdirSync(venueDir)
        .filter((n) => /^\d+_e01_venue_observation\.json$/.test(n));
      if (names.length !== 1) continue;
      try {
        record = JSON.parse(
          fs.readFileSync(path.join(venueDir, names[0]), "utf8")
        );
        recordFile = names[0];
      } catch {
        record = null; // the supervisor is still writing it
      }
    }
  } catch (e: unknown) {
    requestError = (e as Error).message;
  }
  const we: any = record?.worker_event ?? null;
  const cap: any = we?.capture ?? null;
  const sup: any = record?.supervisor ?? null;
  // What this runner observes itself: the listeners' socket inodes and the validator's sockets.
  const ownTcp = readProc("/proc/self/net/tcp");
  const ownTcp6 = readProc("/proc/self/net/tcp6");
  const ownListen: Record<string, string[] | null> = {};
  for (const p of B14_PORTS) {
    const a = listenInodes(ownTcp, p);
    const b = listenInodes(ownTcp6, p);
    ownListen[String(p)] =
      a === null || b === null ? null : [...a, ...b].sort();
  }
  const ownVinodes = socketInodes(vpid);
  const listenSet = new Set<string>(
    Object.values(ownListen).flatMap((x) => x ?? [])
  );
  const sameListeners = (t4: unknown, t6: unknown): boolean =>
    B14_PORTS.every((p) => {
      const a = listenInodes(t4, p);
      const b = listenInodes(t6, p);
      const mine = ownListen[String(p)];
      return (
        a !== null &&
        b !== null &&
        mine !== null &&
        mine.length >= 1 &&
        JSON.stringify([...a, ...b].sort()) === JSON.stringify(mine)
      );
    });
  const ssEstablished = (ss: any, inN0: boolean): boolean =>
    B14_PORTS.every((p) => {
      const r = ss?.[String(p)];
      if (
        !(
          r?.exit_status === 0 &&
          sameArgv(r, [SS_TOOL, "-H", "-ltnpe", `( sport = :${p} )`]) &&
          typeof r.stdout === "string"
        )
      )
        return false;
      const lines: string[] = r.stdout
        .split("\n")
        .filter((l: string) => l.trim() !== "");
      if (inN0) return lines.length === 0;
      const mine = ownListen[String(p)];
      return (
        mine !== null &&
        lines.length === mine.length &&
        lines.every(
          (l) =>
            l.includes(`pid=${vpid},`) &&
            mine.some((i) => l.split(/\s+/).includes(`ino:${i}`))
        )
      );
    });
  const n0Rows =
    typeof sup?.n0_tcp_raw === "string" && typeof sup?.n0_tcp6_raw === "string"
      ? [...tcpRows(sup.n0_tcp_raw), ...tcpRows(sup.n0_tcp6_raw)]
      : null;
  const n0Addresses =
    sup?.n0_addresses_record?.exit_status === 0 &&
    sameArgv(sup.n0_addresses_record, [IP_TOOL, "-j", "address", "show"])
      ? jsonArrayOf(sup.n0_addresses_record.stdout)
      : null;
  const n0Targets: string[] | null =
    n0Addresses === null
      ? null
      : n0Addresses.flatMap((a) =>
          (Array.isArray(a.addr_info) ? a.addr_info : [])
            .filter((i: any) => i.family === "inet")
            .map((i: any) => String(i.local))
        );
  const attempts: any[] | null = Array.isArray(sup?.n0_connection_attempts)
    ? sup.n0_connection_attempts
    : null;
  const refusedAll =
    n0Targets !== null &&
    attempts !== null &&
    n0Targets.includes("127.0.0.1") &&
    attempts.length === n0Targets.length * B14_PORTS.length &&
    n0Targets.every((a) =>
      B14_PORTS.every(
        (p) =>
          attempts.filter(
            (x) =>
              Array.isArray(x.target) &&
              x.target[0] === a &&
              x.target[1] === p &&
              x.errno_name === "ECONNREFUSED" &&
              x.classification === "REFUSED" &&
              x.peer === undefined
          ).length === 1
      )
    );
  // §9.5: the feature status the worker captured in N1 before this suite started.
  let feature: any = null;
  let featureFile: string | null = null;
  try {
    const names = fs
      .readdirSync(venueDir)
      .filter((n) => /^\d+_feature_status\.json$/.test(n));
    if (names.length === 1) {
      featureFile = names[0];
      feature = JSON.parse(
        fs.readFileSync(path.join(venueDir, names[0]), "utf8")
      );
    }
  } catch {
    feature = null;
  }
  const frec: any = feature?.worker_event?.record ?? null;
  const nl = cap === null ? ["no worker capture"] : netlinkViolations(cap);
  const procWorker = topologyViolations(cap?.proc_views ?? {});
  const procSupervisor = topologyViolations(sup?.n1_proc_views ?? {});
  const checks: Record<string, boolean> = {
    requestWritten: requestError === null,
    recordReceived: record !== null,
    recordAnswersThisRequest:
      record?.request?.file === requestFile &&
      Array.isArray(record?.request?.files) &&
      record.request.files.length === 1 &&
      record?.request?.json?.nonce === nonce &&
      record?.request?.json?.pid === process.pid &&
      we?.request?.json?.nonce === nonce,
    workerCaptureComplete: cap !== null && cap.error === null,
    workerCaptureTakenInOwnN1:
      own.net !== null &&
      we?.namespace_ids?.net === own.net &&
      we?.worker_pid === workerPid,
    netlinkOnlyUpLoopbackNoUsableRoute: nl.length === 0,
    workerProcViewsOnlyLoopback: procWorker.violations.length === 0,
    supervisorObservationComplete: sup !== null && sup.error === null,
    supervisorIsInN0:
      sup?.pid === supervisorPid &&
      typeof sup?.namespace_ids?.net === "string" &&
      sup.namespace_ids.net === (env.PSR1_B14_N0_NET ?? null) &&
      sup.namespace_ids.net !== own.net,
    supervisorObservesWorkerInOwnN1:
      own.net !== null &&
      sup?.observed_worker?.pid === workerPid &&
      sup?.observed_worker?.namespace_ids?.net === own.net,
    supervisorObservesThisRunnerInOwnN1:
      own.net !== null &&
      own.user !== null &&
      sup?.observed_runner?.pid === process.pid &&
      sup?.observed_runner?.namespace_ids?.net === own.net &&
      sup?.observed_runner?.namespace_ids?.user === own.user,
    supervisorProcViewsOfN1OnlyLoopback: procSupervisor.violations.length === 0,
    n1ListenersInWorkerViewAreOwnObserved: sameListeners(
      cap?.tcp_raw,
      cap?.tcp6_raw
    ),
    n1ListenersInSupervisorViewAreOwnObserved: sameListeners(
      sup?.n1_tcp_raw,
      sup?.n1_tcp6_raw
    ),
    n1SsRowsAreTheValidatorsListeners: ssEstablished(cap?.ss, false),
    validatorSocketsHoldTheListeners:
      ownVinodes !== null &&
      listenSet.size >= B14_PORTS.length &&
      [...listenSet].every((i) => ownVinodes.has(i)) &&
      [...listenSet].every((i) => i in (sup?.validator_socket_inodes ?? {})),
    n0TablesLackTheValidatorSockets:
      n0Rows !== null &&
      ownVinodes !== null &&
      listenSet.size > 0 &&
      !n0Rows.some((r) => listenSet.has(r.inode) || ownVinodes.has(r.inode)),
    n0HasNoListenerOnTheServicePorts:
      n0Rows !== null &&
      !n0Rows.some((r) => r.state === "0A" && B14_PORTS.includes(r.port)),
    n0SsShowsNoServiceListener: ssEstablished(sup?.n0_ss, true),
    n0ConnectionsAllRefused: refusedAll,
    featureStatusCapturedInN1:
      frec !== null &&
      sameArgv(frec, [
        "solana",
        "feature",
        "status",
        "--url",
        "http://127.0.0.1:8899",
      ]) &&
      frec.exit_status === 0 &&
      typeof frec.stdout === "string" &&
      frec.stdout.trim() !== "" &&
      own.net !== null &&
      feature?.worker_event?.namespace_ids?.net === own.net &&
      feature?.worker_event?.pid === workerPid,
  };
  const failed = Object.entries(checks)
    .filter(([, v]) => !v)
    .map(([k]) => k);
  return {
    ok: failed.length === 0,
    failed,
    record: {
      requestFile,
      nonce,
      requestedUtc,
      requestError,
      recordFile,
      own,
      ownListenerInodes: ownListen,
      netlinkViolations: nl,
      workerProcViewViolations: procWorker.violations,
      supervisorProcViewViolations: procSupervisor.violations,
      n0Ipv4TargetCount: n0Targets === null ? null : n0Targets.length,
      n0ConnectionAttemptCount: attempts === null ? null : attempts.length,
      supervisorNamespacesReadDirectlyFromN1:
        "UNKNOWN: not readable from N1; N0's identity is the supervisor's own record",
      featureStatus: {
        file: featureFile,
        exitStatus: frec === null ? null : frec.exit_status,
        stdoutBytes:
          typeof frec?.stdout === "string"
            ? Buffer.byteLength(frec.stdout)
            : null,
        stdoutSha256:
          typeof frec?.stdout === "string" ? sha256Hex(frec.stdout) : null,
      },
      checks,
    },
  };
}
/** A spawned recipient's actual namespaces, read before INIT; "unavailable" if it already exited. */
function observeChildNamespaces(
  pid: number | undefined
): Record<string, unknown> {
  const runner = {
    net: linkOf("/proc/self/ns/net"),
    user: linkOf("/proc/self/ns/user"),
  };
  if (pid === undefined)
    return {
      available: false,
      reason: "no pid",
      runner,
      inRunnerNamespaces: false,
    };
  const child = {
    net: linkOf(`/proc/${pid}/ns/net`),
    user: linkOf(`/proc/${pid}/ns/user`),
    ppid: procField(pid, "PPid"),
  };
  const available = child.net !== null && child.user !== null;
  return {
    pid,
    observedUtc: new Date().toISOString(),
    runner,
    child,
    available,
    inRunnerNamespaces:
      available &&
      child.net === runner.net &&
      child.user === runner.user &&
      child.ppid === String(process.pid),
    reason: available
      ? null
      : "unavailable: the process could not be inspected (it may already have exited)",
  };
}

// ── The recipient-only process launcher and relay (§6.8.2) ────────────────────

const RRP_BOOT = "require(process.argv[1]).psr1V1RecipientChildMain()";

interface IpcEntry {
  seq: number;
  dir: "P2C" | "C2P";
  kind: string;
  sha256: string;
  message: Record<string, unknown>;
}
interface RrpRecord {
  runId: string;
  label: string;
  argv: string[];
  env: Record<string, string>;
  modulePath: string;
  sentInit: boolean;
  pid: number | null;
  nsObservation: Record<string, unknown> | null;
  launchError: string | null;
  exitCode: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  ipc: IpcEntry[];
  tapStart: number;
  tapEnd: number;
  cls: string;
  terminal: Record<string, unknown> | null;
  resultJson: string | null;
  resultSha256: string | null;
}
const RRPS: RrpRecord[] = [];

function classifyRrp(r: RrpRecord): string {
  if (r.pid === null) return "LAUNCH_FAILED";
  const fromChild = r.ipc.filter((m) => m.dir === "C2P");
  const ready = fromChild.some((m) => m.kind === "READY");
  if (!ready) {
    if (
      fromChild.length === 0 &&
      r.exitCode !== null &&
      r.exitCode !== 0 &&
      /code: '([A-Z_]+)'/.test(r.stderr)
    )
      return "STARTUP_FAILED/BOOT_LOAD";
    if (
      fromChild.length === 1 &&
      fromChild[0].kind === "FAILURE" &&
      fromChild[0].message.stage === "INIT_BACKEND"
    )
      return "STARTUP_FAILED/INIT_BACKEND";
    if (
      fromChild.length === 1 &&
      fromChild[0].kind === "FAILURE" &&
      fromChild[0].message.stage === "INIT_MESSAGE"
    )
      return "STARTUP_FAILED/INIT_MESSAGE";
    return "STARTUP_FAILED/OTHER";
  }
  if (r.ipc.some((m) => m.dir === "P2C" && m.kind === "RPC_FAIL"))
    return "TRANSPORT_FAILURE";
  const terminals = fromChild.filter((m) =>
    ["RESULT", "REFUSAL", "FAILURE"].includes(m.kind)
  );
  if (
    terminals.length !== 1 ||
    terminals[0].kind === "FAILURE" ||
    r.exitCode !== 0
  )
    return "INTERNAL_FAILURE";
  return terminals[0].kind === "REFUSAL"
    ? "PROTOCOL_REFUSAL"
    : "PROTOCOL_RESULT";
}

/** One fresh recipient-only process per recovery; the runner issues no RPC of its own meanwhile. */
function runRecipientProcess(
  runId: string,
  recipientSecret: bigint,
  opts: { modulePath?: string; sendInit?: boolean } = {}
): Promise<RrpRecord> {
  const modulePath =
    opts.modulePath ??
    path.join(REPO_ROOT, "scripts", "ops", "psr1_lite_v1_submission.ts");
  const sendInit = opts.sendInit !== false;
  const argv = ["-r", "ts-node/register", "-e", RRP_BOOT, modulePath];
  const env = { PATH: String(process.env.PATH) };
  const rec: RrpRecord = {
    runId,
    label: runId,
    argv,
    env,
    modulePath,
    sentInit: sendInit,
    pid: null,
    nsObservation: null,
    launchError: null,
    exitCode: null,
    signal: null,
    stdout: "",
    stderr: "",
    ipc: [],
    tapStart: tap.entries.length,
    tapEnd: -1,
    cls: "",
    terminal: null,
    resultJson: null,
    resultSha256: null,
  };
  const log = (dir: "P2C" | "C2P", m: Record<string, unknown>) =>
    rec.ipc.push({
      seq: ++RSEQ,
      dir,
      kind: String(m.kind),
      sha256: sha256Hex(JSON.stringify(m)),
      message: m,
    });
  return new Promise<RrpRecord>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rec.tapEnd = tap.entries.length;
      rec.cls = classifyRrp(rec);
      const term = rec.ipc.filter(
        (m) =>
          m.dir === "C2P" && ["RESULT", "REFUSAL", "FAILURE"].includes(m.kind)
      );
      rec.terminal = term.length === 1 ? term[0].message : null;
      if (rec.terminal !== null && rec.terminal.kind === "RESULT") {
        rec.resultJson = String(rec.terminal.json);
        rec.resultSha256 = sha256Hex(rec.resultJson);
      }
      RRPS.push(rec);
      resolve(rec);
    };
    const child = spawn(process.execPath, argv, {
      cwd: REPO_ROOT,
      env,
      stdio: ["ignore", "pipe", "pipe", "ipc"],
      serialization: "json",
    });
    const timer = setTimeout(() => {
      rec.launchError =
        rec.launchError ?? "runner timeout (600 s): child killed";
      try {
        child.kill("SIGKILL");
      } catch {
        /* already gone */
      }
    }, 600_000);
    rec.pid = child.pid ?? null;
    child.on("error", (e) => {
      rec.launchError = e.message;
      if (child.pid === undefined) finish();
    });
    child.stdout?.on("data", (d) => (rec.stdout += d.toString()));
    child.stderr?.on("data", (d) => (rec.stderr += d.toString()));
    child.on("message", (raw: unknown) => {
      const m = raw as Record<string, unknown>;
      log("C2P", m);
      if (m.kind !== "RPC") return;
      const n = m.n;
      tap
        .fetch(RPC_URL, { body: m.body }, `RRP:${runId}`)
        .then(async (res) => {
          const body = await res.text();
          const reply = { kind: "RPC_REPLY", n, status: res.status, body };
          log("P2C", reply);
          child.send(reply);
        })
        .catch(() => {
          const reply = { kind: "RPC_FAIL", n };
          log("P2C", reply);
          child.send(reply);
        });
    });
    child.on("close", (code, signal) => {
      rec.exitCode = code;
      rec.signal = signal;
      finish();
    });
    // V7-NETNS-1 §5.3 (adopted): the recipient's actual namespaces are read from /proc before
    // INIT. Nothing is added to its inputs or to the IPC protocol. RRP-SF (no INIT) keeps what
    // was observable, or "unavailable" if it had already exited.
    rec.nsObservation = observeChildNamespaces(child.pid);
    if (
      sendInit &&
      child.pid !== undefined &&
      rec.nsObservation.inRunnerNamespaces !== true
    ) {
      rec.launchError = `recipient namespaces not established before INIT: ${JSON.stringify(
        rec.nsObservation
      )}`;
      try {
        child.kill("SIGKILL");
      } catch {
        /* already gone */
      }
    } else if (sendInit && child.pid !== undefined) {
      const init = {
        kind: "INIT",
        runId,
        genesisHash: binding.genesisHash,
        programId: PROGRAM_ID.toBase58(),
        recipientSecret: recipientSecret.toString(),
      };
      log("P2C", init);
      child.send(init);
    }
  });
}

/** CH-1…CH-4 for one recovery RRP; returns failures. */
function channelAudit(r: RrpRecord, expectSecret: bigint): string[] {
  const f: string[] = [];
  const p2c = r.ipc.filter((m) => m.dir === "P2C");
  const c2p = r.ipc.filter((m) => m.dir === "C2P");
  // CH-1
  if (p2c.length === 0 || p2c[0].kind !== "INIT")
    f.push("CH-1: first parent message is not INIT");
  else {
    const init = p2c[0].message;
    if (
      Object.keys(init).sort().join(",") !==
      "genesisHash,kind,programId,recipientSecret,runId"
    )
      f.push("CH-1: INIT keys");
    if (
      init.genesisHash !== binding.genesisHash ||
      init.programId !== PROGRAM_ID.toBase58()
    )
      f.push("CH-1: INIT binding");
    if (init.recipientSecret !== expectSecret.toString())
      f.push("CH-1: INIT secret");
  }
  if (p2c.slice(1).some((m) => m.kind !== "RPC_REPLY" && m.kind !== "RPC_FAIL"))
    f.push("CH-1: other parent message");
  const readyAt = c2p.findIndex((m) => m.kind === "READY");
  if (readyAt !== 0) f.push("CH-1: READY is not the first child message");
  else if (c2p[0].message.runId !== r.runId) f.push("CH-1: READY runId");
  if (c2p.filter((m) => m.kind === "READY").length !== 1)
    f.push("CH-1: READY count");
  const terms = c2p.filter((m) =>
    ["RESULT", "REFUSAL", "FAILURE"].includes(m.kind)
  );
  if (terms.length !== 1 || c2p[c2p.length - 1] !== terms[0])
    f.push("CH-1: terminal message");
  if (c2p.slice(1, -1).some((m) => m.kind !== "RPC"))
    f.push("CH-1: non-RPC child message");
  // CH-2
  const rpcs = c2p.filter((m) => m.kind === "RPC");
  const mine = tap.entries
    .slice(r.tapStart, r.tapEnd)
    .filter((e) => e.origin === `RRP:${r.runId}`);
  if (rpcs.length !== mine.length)
    f.push(`CH-2: ${rpcs.length} RPC messages vs ${mine.length} tap entries`);
  rpcs.forEach((m, i) => {
    const e = mine[i];
    if (e === undefined) return;
    if (m.message.body !== e.requestBody) f.push(`CH-2: body ${i}`);
    const reply = p2c.find(
      (x) => x.message.n === m.message.n && x.kind === "RPC_REPLY"
    );
    if (reply !== undefined && reply.message.body !== e.clientBody)
      f.push(`CH-2: reply ${i}`);
  });
  // CH-3
  const allowed = new Set([
    "getGenesisHash",
    "getSlot",
    "getSignaturesForAddress",
    "getTransaction",
    "getBlock",
    "getAccountInfo",
  ]);
  if (mine.some((e) => !allowed.has(e.method)))
    f.push("CH-3: method outside the allowed set");
  if (
    tap.entries
      .slice(r.tapStart, r.tapEnd)
      .some((e) => e.origin !== `RRP:${r.runId}`)
  )
    f.push("CH-3: another origin inside the interval");
  // CH-4
  if (
    JSON.stringify(r.argv) !==
    JSON.stringify([
      "-r",
      "ts-node/register",
      "-e",
      RRP_BOOT,
      path.join(REPO_ROOT, "scripts", "ops", "psr1_lite_v1_submission.ts"),
    ])
  )
    f.push("CH-4: argv");
  if (Object.keys(r.env).join(",") !== "PATH") f.push("CH-4: env");
  if (r.exitCode !== 0) f.push(`CH-4: exit ${r.exitCode}`);
  return f;
}

// ── PV-1 (raw tap responses to the scan input) ────────────────────────────────

function rrpEntries(r: RrpRecord): TapEntry[] {
  return tap.entries
    .slice(r.tapStart, r.tapEnd)
    .filter((e) => e.origin === `RRP:${r.runId}`);
}
const resultOf = (e: TapEntry): any => JSON.parse(String(e.clientBody)).result;
function strictBase64(s: string): Uint8Array {
  const b = Buffer.from(s, "base64");
  if (b.toString("base64") !== s) throw new Error("PV-1: non-canonical base64");
  return Uint8Array.from(b);
}

/** PV-1: re-derive one owned note's scan input and invocation from the RRP's raw replies. */
function pv1(r: RrpRecord, owned: any): { failures: string[]; typed: any } {
  const f: string[] = [];
  const entries = rrpEntries(r);
  const sig = b58(fromHex(owned.invocation.signature));
  const txE = entries.filter(
    (e) => e.method === "getTransaction" && e.params[0] === sig
  );
  if (txE.length === 0)
    return { failures: ["PV-1: no getTransaction entry"], typed: null };
  const raw = resultOf(txE[txE.length - 1]);
  const keys: string[] = [
    ...raw.transaction.message.accountKeys,
    ...raw.meta.loadedAddresses.writable,
    ...raw.meta.loadedAddresses.readonly,
  ];
  const top =
    raw.transaction.message.instructions[owned.invocation.topLevelIndex];
  if (keys[top.programIdIndex] !== PROGRAM_ID.toBase58())
    f.push("PV-1: program index");
  const accounts = (top.accounts as number[]).map((i) => keys[i]);
  const decoded = decodePsr1V1TransitionData(
    Uint8Array.from(bs58.decode(top.data))
  );
  const blockE = entries.filter(
    (e) => e.method === "getBlock" && String(e.params[0]) === String(raw.slot)
  );
  let blockIndex = -1;
  if (blockE.length === 0) f.push("PV-1: no signatures-form getBlock entry");
  else {
    const sigs: string[] = resultOf(blockE[blockE.length - 1]).signatures;
    const hits = sigs
      .map((s, i) => (s === raw.transaction.signatures[0] ? i : -1))
      .filter((i) => i >= 0);
    if (hits.length !== 1)
      f.push(`PV-1: signature occurs ${hits.length} times in the block`);
    else blockIndex = hits[0];
  }
  const dep = psr1V1Deployment(PROGRAM_ID);
  const recAddr = psr1V1PublicationRecordAddress(
    PROGRAM_ID,
    psr1V1TransitionId(dep.b03, decoded.args.ephemeralPublic)
  ).address.toBase58();
  const cfgAddr = psr1V1VerifierConfigAddress(PROGRAM_ID).address.toBase58();
  const acct = (addr: string) => {
    const es = entries.filter(
      (e) => e.method === "getAccountInfo" && e.params[0] === addr
    );
    if (es.length === 0) {
      f.push(`PV-1: no getAccountInfo for ${addr}`);
      return null;
    }
    const v = resultOf(es[es.length - 1]).value;
    return {
      address: hexOf(new PublicKey(addr).toBytes()),
      owner: hexOf(new PublicKey(v.owner).toBytes()),
      lamports: String(v.lamports),
      executable: v.executable,
      data: hexOf(strictBase64(v.data[0])),
    };
  };
  const expected = {
    programId: hexOf(PROGRAM_ID.toBytes()),
    configAccount: acct(cfgAddr),
    transition: {
      signature: hexOf(bs58.decode(raw.transaction.signatures[0])),
      slot: String(raw.slot),
      blockIndex,
      topLevelIndex: owned.invocation.topLevelIndex,
      innerIndex: null,
      accounts: accounts.map((k) => hexOf(new PublicKey(k).toBytes())),
      args: JSON.parse(psr1V1JsonOf(decoded.args)),
    },
    publicationRecordAccount: acct(recAddr),
  };
  if (canon(expected) !== canon(owned.scanInput))
    f.push("PV-1: re-derived scan input differs from the RESULT's");
  const inv = {
    signature: expected.transition.signature,
    slot: expected.transition.slot,
    blockIndex,
    topLevelIndex: owned.invocation.topLevelIndex,
  };
  if (canon(inv) !== canon(owned.invocation))
    f.push("PV-1: invocation differs");
  // The typed form for PV-2: bytes from the raw replies; integers from the RESULT's
  // admitted decimal strings (equal to the raw text, checked above).
  const snap = (j: any): Psr1AccountSnapshot => ({
    address: fromHex(j.address),
    owner: fromHex(j.owner),
    lamports: BigInt(j.lamports),
    executable: j.executable,
    data: fromHex(j.data),
  });
  const typed =
    expected.configAccount === null ||
    expected.publicationRecordAccount === null
      ? null
      : {
          programId: PROGRAM_ID.toBytes(),
          configAccount: snap(owned.scanInput.configAccount),
          transition: {
            signature: fromHex(expected.transition.signature),
            slot: BigInt(owned.scanInput.transition.slot),
            blockIndex,
            topLevelIndex: owned.invocation.topLevelIndex,
            innerIndex: null,
            accounts: expected.transition.accounts.map(fromHex),
            args: decoded.args,
          },
          publicationRecordAccount: snap(
            owned.scanInput.publicationRecordAccount
          ),
        };
  return { failures: f, typed };
}

/**
 * A JSON-RPC integer that PV-1's independent decoder consumes. It must be a JavaScript `number`
 * that is a nonnegative safe integer; numeric strings, negative, fractional or non-finite values
 * and anything at or above 2^53 are refused. The value is what JSON.parse produced: this check
 * does not recover the original token, and a token at or above 2^53 may already have been
 * rounded, which is why such values are refused rather than used.
 */
function rawIndex(v: unknown, what: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0)
    throw new Error(
      `PV-1 replay: ${what} is not a nonnegative safe-integer number`
    );
  return v;
}

/** One raw bounded-pass `getTransaction` result as an observed transaction (PV-1's own decoder). */
function pv1TxFromRaw(raw: any, blockIndex: number): Psr1ObservedTransaction {
  const keys: string[] = [
    ...raw.transaction.message.accountKeys,
    ...raw.meta.loadedAddresses.writable,
    ...raw.meta.loadedAddresses.readonly,
  ];
  const ixOf = (ix: any, what: string) => ({
    programIdIndex: rawIndex(ix.programIdIndex, `${what}.programIdIndex`),
    accounts: (ix.accounts as unknown[]).map((a, k) =>
      rawIndex(a, `${what}.accounts[${k}]`)
    ),
    data: Uint8Array.from(bs58.decode(ix.data)),
  });
  return {
    signature: Uint8Array.from(bs58.decode(raw.transaction.signatures[0])),
    slot: BigInt(rawIndex(raw.slot, "transaction slot")),
    blockIndex,
    succeeded: raw.meta.err === null,
    accountKeys: keys.map((k) => new PublicKey(k).toBytes()),
    instructions: (raw.transaction.message.instructions as any[]).map((ix, j) =>
      ixOf(ix, `instructions[${j}]`)
    ),
    innerInstructions: (raw.meta.innerInstructions as any[]).map((g, i) => ({
      topLevelIndex: rawIndex(g.index, `innerInstructions[${i}].index`),
      instructions: (g.instructions as any[]).map((ix, m) =>
        ixOf(ix, `innerInstructions[${i}][${m}]`)
      ),
    })),
  };
}

/**
 * PV-1's independent replay of shard 1 from this RRP's own bounded-pass replies: its frontier(1)
 * read after Q3, then the transactions and signatures-form blocks fetched after that read.
 * Every structure is local to this call; nothing is shared between RRP runs.
 */
function pv1Replay(r: RrpRecord): { replay: any | null; failures: string[] } {
  const e = rrpEntries(r);
  const slotsAt = e
    .map((x, i) => (x.method === "getSlot" ? i : -1))
    .filter((i) => i >= 0);
  if (slotsAt.length < 2)
    return { replay: null, failures: ["PV-1 replay: no Q3"] };
  const afterQ3 = e.slice(slotsAt[1] + 1);
  const frAddr = psr1V1ShardFrontierAddress(PROGRAM_ID, 1n).address.toBase58();
  const fe = afterQ3.find(
    (x) => x.method === "getAccountInfo" && x.params[0] === frAddr
  );
  if (fe === undefined)
    return { replay: null, failures: ["PV-1 replay: no frontier(1) read"] };
  try {
    const fb = JSON.parse(String(fe.clientBody)).result;
    const v = fb.value;
    if (
      typeof v.executable !== "boolean" ||
      typeof v.owner !== "string" ||
      !Array.isArray(v.data) ||
      v.data[1] !== "base64"
    )
      throw new Error("frontier value shape");
    const frontier = {
      address: new PublicKey(frAddr).toBytes(),
      owner: new PublicKey(v.owner).toBytes(),
      lamports: BigInt(rawIndex(v.lamports, "frontier lamports")),
      executable: v.executable,
      data: strictBase64(v.data[0]),
      contextSlot: BigInt(rawIndex(fb.context.slot, "frontier context slot")),
    };
    const bounded = afterQ3.slice(afterQ3.indexOf(fe) + 1);
    // This call's own block map, filled only from this RRP's bounded-pass block replies.
    const blocks = new Map<number, string[]>();
    for (const x of bounded) {
      if (x.method !== "getBlock") continue;
      const sigs = resultOf(x).signatures;
      if (
        !Array.isArray(sigs) ||
        sigs.some((s: unknown) => typeof s !== "string")
      )
        throw new Error("block signatures shape");
      blocks.set(rawIndex(x.params[0], "getBlock slot parameter"), sigs);
    }
    const seen = new Set<string>();
    const txs: Psr1ObservedTransaction[] = [];
    for (const x of bounded) {
      if (x.method !== "getTransaction") continue;
      const raw = resultOf(x);
      if (raw === null) throw new Error("a bounded-pass transaction is null");
      const sig = raw.transaction.signatures[0];
      if (typeof sig !== "string")
        throw new Error("PV-1 replay: signature shape");
      if (seen.has(sig)) continue;
      seen.add(sig);
      const sigs = blocks.get(rawIndex(raw.slot, "transaction slot"));
      if (sigs === undefined)
        throw new Error(`no block reply for the slot of ${sig}`);
      const hits = sigs
        .map((s, i) => (s === sig ? i : -1))
        .filter((i) => i >= 0);
      if (hits.length !== 1)
        throw new Error(`${sig} occurs ${hits.length} times in its block`);
      txs.push(pv1TxFromRaw(raw, hits[0]));
    }
    const ordered = txs
      .filter((t) => t.slot <= frontier.contextSlot)
      .sort((a, b) =>
        a.slot < b.slot ? -1 : a.slot > b.slot ? 1 : a.blockIndex - b.blockIndex
      );
    const replay = psr1V1ReplayShard({
      programId: PROGRAM_ID.toBytes(),
      shardId: 1n,
      transactions: ordered,
      frontier,
    });
    return { replay, failures: [] };
  } catch (err: unknown) {
    return {
      replay: null,
      failures: [`PV-1 replay refused: ${(err as Error).message}`],
    };
  }
}

/** PV-2: the scan re-run in the runner on the PV-1 input equals the RRP's opening. */
function pv2(typed: any, owned: any): string[] {
  const scan = psr1V1RecipientScan({ recipientSecret: SK_R, ...typed });
  const mine = scan.owned.find(
    (o) => o.outputSlot === owned.opening.outputSlot
  );
  if (mine === undefined)
    return ["PV-2: the runner's scan does not own that slot"];
  return canon(JSON.parse(psr1V1JsonOf(mine))) === canon(owned.opening)
    ? []
    : ["PV-2: opening differs"];
}

// ── buildS2 (§7.2): R's spend input from an RRP RESULT string only ────────────

interface RIntent {
  label: string;
  settle: bigint;
  recipient: PublicKey | null;
  admit: bigint;
  depositor: PublicKey | null;
  change: bigint | null;
  window:
    | { kind: "TAU1"; lo: bigint; hi: bigint }
    | { kind: "ABS"; wLo: bigint; wHi: bigint };
}
interface BuiltSpend {
  input: Psr1V1TransitionIntentInput;
  rootIndex: number;
  root: bigint;
  leafIndex: number;
  nullifier: bigint;
  rNote: bigint;
  tau1: bigint;
}

function buildS2(resultJson: string, r: RIntent): BuiltSpend {
  const res = JSON.parse(resultJson);
  const notes = (res.owned as any[]).filter((o) => o.shardId === "1");
  if (notes.length === 0) {
    const e = new Error("NO_RECOVERED_NOTE") as Error & { cause: string };
    e.cause = "NO_RECOVERED_NOTE";
    throw e;
  }
  const note = notes.reduce((a, b) => (b.leafIndex > a.leafIndex ? b : a));
  const o = note.opening;
  const opening = {
    outputSlot: o.outputSlot,
    commitment: BigInt(o.commitment),
    g0: BigInt(o.g0),
    tau1: BigInt(o.tau1),
    delta1: BigInt(o.delta1),
    tau2: BigInt(o.tau2),
    delta2: BigInt(o.delta2),
    dom: BigInt(o.dom),
    own: BigInt(o.own),
    rNote: BigInt(o.rNote),
    nk: BigInt(o.nk),
    nullifier: BigInt(o.nullifier),
  };
  const programId = new PublicKey(fromHex(note.scanInput.programId));
  const cfg = note.scanInput.configAccount;
  const chainId = decodePsr1V1VerifierConfigHead(programId, {
    address: fromHex(cfg.address),
    owner: fromHex(cfg.owner),
    lamports: BigInt(cfg.lamports),
    executable: cfg.executable,
    data: fromHex(cfg.data),
  }).chainId;
  const [wLo, wHi] =
    r.window.kind === "TAU1"
      ? [opening.tau1 + r.window.lo, opening.tau1 + r.window.hi]
      : [r.window.wLo, r.window.wHi];
  const ownR = psr1V1DeliveryOwnFromSecret(SK_R);
  const input: Psr1V1TransitionIntentInput = {
    deployment: psr1V1Deployment(programId),
    chainId,
    destinationShardId: 1n,
    ownerSecret: SK_R,
    inputs: [
      {
        opening,
        leafIndex: note.leafIndex,
        siblings: (note.siblings as string[]).map((s) => BigInt(s)),
        shardId: BigInt(note.shardId),
      },
    ],
    outputs:
      r.change === null
        ? []
        : [
            {
              recipientOwn: ownR,
              g0: r.change,
              tau1: 0n,
              delta1: 0n,
              tau2: 0n,
              delta2: 0n,
            },
          ],
    effect: {
      admit:
        r.admit > 0n
          ? {
              lamports: r.admit,
              depositor: (r.depositor as PublicKey).toBytes(),
            }
          : null,
      settle:
        r.settle > 0n
          ? {
              lamports: r.settle,
              recipient: (r.recipient as PublicKey).toBytes(),
            }
          : null,
    },
    wLo,
    wHi,
  };
  return {
    input,
    rootIndex: note.rootIndex,
    root: BigInt(note.root),
    leafIndex: note.leafIndex,
    nullifier: opening.nullifier,
    rNote: opening.rNote,
    tau1: opening.tau1,
  };
}

// ── Transaction builders for the labeled controls ─────────────────────────────

let ALT: PublicKey;
let ALT_ADDRESSES: PublicKey[] = [];
const altAccount = (): AddressLookupTableAccount =>
  new AddressLookupTableAccount({
    key: ALT,
    state: {
      deactivationSlot: U64_MAX,
      lastExtendedSlot: 0,
      lastExtendedSlotStartIndex: 0,
      authority: ADMIN.publicKey,
      addresses: ALT_ADDRESSES,
    },
  });

function reblock(wire: Uint8Array, blockhash: string): VersionedTransaction {
  const old = VersionedTransaction.deserialize(wire);
  const m = old.message as MessageV0;
  return new VersionedTransaction(
    new MessageV0({
      header: m.header,
      staticAccountKeys: m.staticAccountKeys,
      recentBlockhash: blockhash,
      compiledInstructions: m.compiledInstructions,
      addressTableLookups: m.addressTableLookups,
    })
  );
}

function psrTx(
  payer: PublicKey,
  args: Psr1V1TransitionArgs,
  accounts: Psr1V1TransitionAccounts,
  blockhash: string,
  lookups = true
): VersionedTransaction {
  const DEP = psr1V1Deployment(PROGRAM_ID);
  return new VersionedTransaction(
    new TransactionMessage({
      payerKey: payer,
      recentBlockhash: blockhash,
      instructions: [
        psr1V1ComputeUnitLimitInstruction(),
        buildPsr1V1TransitionInstruction(DEP, args, accounts),
      ],
    }).compileToV0Message(lookups ? [altAccount()] : [])
  );
}

/** Send a labeled control through the tapped Connection (the only sends outside the journal). */
const CONTROL_SENDS: {
  label: string;
  tapIndex: number;
  signature: string | null;
  error: string | null;
}[] = [];
async function sendControl(
  label: string,
  wire: Uint8Array,
  skipPreflight: boolean
): Promise<{ signature: string | null; error: string | null }> {
  tap.nextSendLabel = label;
  const tapIndex = tap.entries.length;
  try {
    const signature = await RPC.sendRawTransaction(Buffer.from(wire), {
      skipPreflight,
      preflightCommitment: "processed",
      maxRetries: 0,
    });
    CONTROL_SENDS.push({ label, tapIndex, signature, error: null });
    return { signature, error: null };
  } catch (e: unknown) {
    const error = (e as Error).message;
    CONTROL_SENDS.push({ label, tapIndex, signature: null, error });
    return { signature: null, error };
  } finally {
    tap.nextSendLabel = null;
  }
}

// ── Static policy (R-4, CH-5): a conservative scoped guard ────────────────────

function countOf(src: string, re: RegExp): number {
  return (src.match(new RegExp(re.source, "g")) ?? []).length;
}
function staticPolicy(): { pass: boolean; rows: unknown[] } {
  const one = fs.readFileSync(
    rel("scripts", "ops", "psr1_lite_v1_submission.ts"),
    "utf8"
  );
  const two = fs.readFileSync(__filename, "utf8");
  const NEWCONN = new RegExp("new " + "Connection\\(");
  const GFETCH = new RegExp("(?<![.\\w])" + "fetch\\(");
  const SIGN = new RegExp("\\." + "sign\\(");
  const SPAWN = new RegExp("(?<![.\\w])" + "spawn\\(");
  const RECOVER = "psr1V1Recover" + "RecipientNotes";
  const CHILD = "psr1V1Recipient" + "ChildMain";
  const rows: {
    id: string;
    observed: unknown;
    expected: unknown;
    pass: boolean;
  }[] = [];
  const add = (id: string, observed: unknown, expected: unknown) =>
    rows.push({
      id,
      observed,
      expected,
      pass: JSON.stringify(observed) === JSON.stringify(expected),
    });
  // #2. Row labels omit the opening parenthesis so that they never match the patterns they count.
  add("#2 new Connection", countOf(two, NEWCONN), 1);
  add("#2 global fetch", countOf(two, GFETCH), 1);
  add("#2 .sign", countOf(two, SIGN), 1);
  add("#2 spawn", countOf(two, SPAWN), 1);
  // Patterns are assembled from pieces so that this policy's own source never matches itself.
  add(
    "#2 child_process import is { spawn } only",
    countOf(two, new RegExp('import \\{ spawn \\} from "child' + '_process"')),
    1
  );
  add(
    "#2 child_process references",
    countOf(two, new RegExp('"child' + '_process"')),
    1
  );
  add(
    "#2 forbidden imports",
    countOf(two, /from "(?:http|https|net|tweetnacl|@noble\/[^"]*)"/),
    0
  );
  add(
    "#2 references to the recovery function",
    countOf(two, new RegExp(RECOVER)),
    0
  );
  add(
    "#2 references to the RRP entry (only in RRP_BOOT)",
    countOf(two, new RegExp(CHILD)),
    1
  );
  add("#2 RRP_BOOT names the entry", RRP_BOOT.includes(CHILD), true);
  // #1
  add("#1 new Connection", countOf(one, NEWCONN), 1);
  add("#1 global fetch", countOf(one, GFETCH), 0);
  add("#1 .sign", countOf(one, SIGN), 0);
  add("#1 Keypair", countOf(one, /Keypair/), 0);
  add("#1 sendRawTransaction(", countOf(one, /sendRawTransaction\(/), 1);
  add("#1 initPsr1Delivery() calls", countOf(one, /initPsr1Delivery\(\)/), 1);
  add("#1 imports under tests/", countOf(one, /from "[^"]*tests\//), 0);
  add(
    "#1 network or process modules",
    countOf(
      one,
      /from "(?:fs|path|os|child_process|worker_threads|net|http|https)"/
    ),
    0
  );
  add("#1 process.env", countOf(one, /process\.env/), 0);
  add(
    "#1 dynamic import or require",
    countOf(one, /\bimport\(|\brequire\(/),
    0
  );
  add(
    "#1 witness/prover/bind modules",
    countOf(one, /lib\/psr1\/(?:witness|prover|bind)"/),
    0
  );
  const recoverCalls = [
    ...one.matchAll(new RegExp(RECOVER + "\\(\\{", "g")),
  ].map((m) => m.index as number);
  const childStart = one.indexOf("export function " + CHILD);
  add(
    "#1 recovery called only inside the RRP entry",
    recoverCalls.length === 1 && recoverCalls[0] > childStart,
    true
  );
  const transmitStart = one.indexOf("private async transmit(");
  const opsStart = one.indexOf("// ── Operations", transmitStart);
  const sendAt = one.search(/sendRawTransaction\(/);
  add(
    "#1 the send site lies inside transmit",
    sendAt > transmitStart && sendAt < opsStart,
    true
  );
  const t = one.slice(transmitStart, opsStart);
  add(
    "#1 transmit: liveArtifact, processed slot and dry run before the send; T7 after",
    [
      t.indexOf("this.liveArtifact()") > 0 &&
        t.indexOf("this.liveArtifact()") <
          t.indexOf('rpcSlot(this.connection, "processed")'),
      t.indexOf("retransmitValidAttempt(t5)") <
        t.indexOf("sendRawTransaction("),
      t.indexOf("retransmitValidAttempt(t7)") >
        t.indexOf("sendRawTransaction("),
    ].every(Boolean),
    true
  );
  const init = one.indexOf("initPsr1Delivery()");
  const listener = one.indexOf('process.on("message"');
  add(
    "#1 listener registered before initialization, both inside the RRP entry",
    listener > childStart && init > listener,
    true
  );
  // provider file reads (#2): only the two F-04 calls inside liveArtifact
  const prov = two.slice(
    two.indexOf("function liveArtifact("),
    two.indexOf("// ── Intervals around every call")
  );
  add(
    "#2 provider reads only through F-04",
    countOf(prov, /readFileSync|readSync|openSync|sha256OfFile/),
    0
  );
  return { pass: rows.every((r) => r.pass), rows };
}

// ── The suite ─────────────────────────────────────────────────────────────────

let FIRST_FAILURE: string | null = null;
function step(name: string, fn: () => Promise<void>): void {
  it(name, async function () {
    if (FIRST_FAILURE !== null)
      throw new Error(`NOT_RUN_AFTER_EARLIER_FAILURE (${FIRST_FAILURE})`);
    try {
      await fn();
    } catch (e: unknown) {
      FIRST_FAILURE = `${name}: ${(e as Error).message}`.slice(0, 500);
      evlog("STEP_FAILED", {
        name,
        error: (e as Error).message,
        stack: (e as Error).stack,
      });
      throw e;
    }
  });
}

describe("PSR-1 Lite V1 — B14 local-validator end-to-end rehearsal", function () {
  this.timeout(4 * 60 * 60 * 1000);

  let DEP: Psr1V1Deployment;
  let OWN_R = 0n;
  let MANIFEST: Psr1ArtifactManifest;
  let SCRATCH = "";
  const T0 = Date.now();
  const PROOFS: { label: string; seconds: number; coreDigest: string }[] = [];
  const MEAS: Record<string, unknown>[] = [];
  const TIMING: Record<string, unknown> = {};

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

  const prove = (
    label: string,
    attempt: Psr1ConstructedAttempt
  ): Psr1SubmissionCore => {
    const t0 = Date.now();
    const core = proveNewAttempt({
      attempt,
      manifestPath: rel(PSR1_LITE_V1_MANIFEST_PATH),
      artifacts: FIVE,
      scratchDir: SCRATCH,
    });
    expect(fs.readdirSync(SCRATCH), `${label}: prover cleanup`).to.deep.equal(
      []
    );
    PROOFS.push({
      label,
      seconds: (Date.now() - t0) / 1000,
      coreDigest: core.coreDigestSha256,
    });
    return core;
  };

  const NO_KNOTS = { tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n };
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
    }).intent;
  const depositInputs = (
    shard: bigint,
    lamports: bigint
  ): Psr1V1TransitionInputs => ({
    accounts: {
      payer: P_C.publicKey,
      destinationShardId: shard,
      sourceShardIds: [],
      depositor: C.publicKey,
      recipient: null,
    },
    rootIndices: [],
    admitLamports: lamports,
    settleLamports: 0n,
    lookupTable: ALT,
  });

  /** §9.2: one lookup against the canonical table; the resolution in table-index order. */
  const lookupCheck = (
    label: string,
    out: Psr1V1TransactionRead,
    writable: PublicKey[],
    readonly: PublicKey[]
  ): string[] => {
    const f: string[] = [];
    const tx = VersionedTransaction.deserialize(
      Buffer.concat([
        Buffer.from([out.signatures.length]),
        ...out.signatures.map((s) => Buffer.from(bs58.decode(s))),
        Buffer.from(out.messageBytes),
      ])
    );
    const l = tx.message.addressTableLookups;
    if (l.length !== 1 || !l[0].accountKey.equals(ALT))
      f.push(`${label}: not exactly one lookup against the canonical table`);
    const w =
      l[0]?.writableIndexes.map((i) => ALT_ADDRESSES[i].toBase58()) ?? [];
    const r =
      l[0]?.readonlyIndexes.map((i) => ALT_ADDRESSES[i].toBase58()) ?? [];
    if (
      canon([...w].sort()) !== canon(writable.map((k) => k.toBase58()).sort())
    )
      f.push(`${label}: writable resolution ${w}`);
    if (
      canon([...r].sort()) !== canon(readonly.map((k) => k.toBase58()).sort())
    )
      f.push(`${label}: readonly resolution ${r}`);
    if (canon(out.loadedWritable.map((k) => b58(k))) !== canon(w))
      f.push(`${label}: loadedAddresses.writable differs`);
    if (canon(out.loadedReadonly.map((k) => b58(k))) !== canon(r))
      f.push(`${label}: loadedAddresses.readonly differs`);
    const stat = out.staticKeys.map((k) => b58(k));
    for (const k of [PROGRAM_ID, COMPUTE_BUDGET])
      if (!stat.includes(k.toBase58()))
        f.push(`${label}: ${k.toBase58()} not static`);
    return f;
  };

  /** §9.3: inner instructions are System at stack height 2; the multiset as stated. */
  const innerMultiset = (out: Psr1V1TransactionRead): string[] => {
    const keys = [
      ...out.staticKeys,
      ...out.loadedWritable,
      ...out.loadedReadonly,
    ].map((k) => new PublicKey(k));
    const items: string[] = [];
    for (const e of out.innerInstructions ?? [])
      for (const x of e.instructions) {
        if (!keys[x.programIdIndex].equals(SYSTEM) || x.stackHeight !== 2) {
          items.push(
            `NON_SYSTEM_OR_DEPTH:${keys[x.programIdIndex].toBase58()}:${
              x.stackHeight
            }`
          );
          continue;
        }
        const ix = new TransactionInstruction({
          programId: SYSTEM,
          keys: x.accounts.map((i) => ({
            pubkey: keys[i],
            isSigner: false,
            isWritable: false,
          })),
          data: Buffer.from(x.data),
        });
        const t = SystemInstruction.decodeInstructionType(ix);
        if (t === "Transfer") {
          const d = SystemInstruction.decodeTransfer(ix);
          items.push(
            `Transfer(${d.fromPubkey.toBase58()}->${d.toPubkey.toBase58()},${
              d.lamports
            })`
          );
        } else if (t === "Create") {
          const d = SystemInstruction.decodeCreateAccount(ix);
          items.push(
            `CreateAccount(${d.fromPubkey.toBase58()}->${d.newAccountPubkey.toBase58()},${
              d.lamports
            },${d.space},${d.programId.toBase58()})`
          );
        } else items.push(`Other:${t}`);
      }
    return items.sort();
  };

  /**
   * §9.4: the executed inner instructions as one normalized multiset. An element is the
   * top-level index, the program, the System instruction type, its account roles, and its
   * amount and size. The type and the roles come from the existing decoder; the amount and the
   * size are read from the instruction bytes at u64 width, never through a Number.
   */
  const executedInnerNormalized = (out: Psr1V1TransactionRead): string[] => {
    const keys = [
      ...out.staticKeys,
      ...out.loadedWritable,
      ...out.loadedReadonly,
    ].map((k) => new PublicKey(k));
    const items: string[] = [];
    for (const e of out.innerInstructions ?? [])
      for (const x of e.instructions) {
        const programId = keys[x.programIdIndex];
        if (!programId.equals(SYSTEM)) {
          items.push(`${e.index}|${programId.toBase58()}|NOT_SYSTEM`);
          continue;
        }
        const data = Buffer.from(x.data);
        const ix = new TransactionInstruction({
          programId: SYSTEM,
          keys: x.accounts.map((i) => ({
            pubkey: keys[i],
            isSigner: false,
            isWritable: false,
          })),
          data,
        });
        const t = SystemInstruction.decodeInstructionType(ix);
        if (t === "Transfer" && data.length === 12) {
          const d = SystemInstruction.decodeTransfer(ix);
          items.push(
            `${
              e.index
            }|${SYSTEM.toBase58()}|transfer|source=${d.fromPubkey.toBase58()},destination=${d.toPubkey.toBase58()}|lamports=${data.readBigUInt64LE(
              4
            )}|space=-`
          );
        } else if (t === "Create" && data.length === 52) {
          const d = SystemInstruction.decodeCreateAccount(ix);
          items.push(
            `${
              e.index
            }|${SYSTEM.toBase58()}|createAccount|source=${d.fromPubkey.toBase58()},newAccount=${d.newAccountPubkey.toBase58()},owner=${d.programId.toBase58()}|lamports=${data.readBigUInt64LE(
              4
            )}|space=${data.readBigUInt64LE(12)}`
          );
        } else items.push(`${e.index}|${SYSTEM.toBase58()}|OTHER:${t}`);
      }
    return items.sort();
  };
  /**
   * The simulated side: #1's admitted simulation output as the journal's SIMULATED event
   * carries it. Its amounts and sizes are the values the ingress admitted (I-SIM), in decimal.
   */
  const simulatedInnerNormalized = (data: any): string[] | null => {
    const inner: unknown = data?.innerInstructions;
    if (!Array.isArray(inner)) return null;
    const items: string[] = [];
    for (const e of inner)
      for (const x of e.instructions)
        items.push(
          `${e.index}|${x.programId}|${x.type}|${x.accountKeys.join(
            ","
          )}|lamports=${x.lamports ?? "-"}|space=${x.space ?? "-"}`
        );
    return items.sort();
  };
  /**
   * §9.4 and §10 for a `simulateFirst` transaction (D1, S2): simulated `err` and inner
   * multiset against the executed ones, and the fee estimate read for exactly the sent message
   * before its first forwarded send. Logs and compute units are kept beside them and are not
   * compared.
   */
  const simulationVsExecution = (
    label: string,
    attemptId: string,
    out: Psr1V1TransactionRead,
    wire: Uint8Array,
    sig: string
  ): {
    failures: string[];
    record: Record<string, unknown>;
    feeForMessage: string | null;
    simulatedUnits: string | null;
  } => {
    const f: string[] = [];
    const events = (JOURNAL as Psr1V1Journal)
      .events()
      .filter((e) => e.type === "SIMULATED" && e.data.attemptId === attemptId);
    const data: any = events.length === 1 ? events[0].data : null;
    const simulated = simulatedInnerNormalized(data);
    const executed = executedInnerNormalized(out);
    if (data === null) f.push(`${label}: ${events.length} SIMULATED events`);
    else {
      if (data.errJson !== "null" || data.errJson !== out.errJson)
        f.push(
          `${label}: simulated err ${data.errJson}, executed ${out.errJson}`
        );
      if (
        simulated === null ||
        executed.length === 0 ||
        canon(simulated) !== canon(executed)
      )
        f.push(`${label}: simulated inner multiset differs from the executed`);
    }
    const message = VersionedTransaction.deserialize(wire).message.serialize();
    const messageBase64 = Buffer.from(message).toString("base64");
    const feeTaps = tap.entries.filter(
      (e) =>
        e.method === "getFeeForMessage" &&
        e.origin === "RUNNER" &&
        e.action === "FORWARDED" &&
        e.params[0] === messageBase64
    );
    const sent = firstForwardedTapOf(sig);
    const feeTap = feeTaps.length === 1 ? feeTaps[0] : null;
    const next = (n: number): string | null =>
      feeTap === null ? null : tap.entries[feeTap.index + n]?.method ?? null;
    const fee = {
      estimateTap: feeTap === null ? null : feeTap.index,
      firstForwardedSendTap: sent === null ? null : sent.index,
      feeForMessage: data === null ? null : data.feeForMessage ?? null,
      metaFee: out.fee,
      checks: {
        oneEstimateForTheSentMessage: feeTaps.length === 1,
        estimateBeforeTheFirstForwardedSend:
          feeTap !== null && sent !== null && feeTap.index < sent.index,
        eventNamesTheSentMessage:
          data !== null && data.feeMessageSha256 === sha256Hex(message),
        estimateAdmitted:
          data !== null && typeof data.feeForMessage === "string",
        payerReadThenSimulationFollow:
          next(1) === "getAccountInfo" && next(2) === "simulateTransaction",
      },
    };
    for (const [k, v] of Object.entries(fee.checks))
      if (!v) f.push(`${label}: fee estimate: ${k}`);
    return {
      failures: f,
      record: {
        label,
        attemptId,
        signature: sig,
        simulatedErr: data === null ? null : data.errJson,
        executedErr: out.errJson,
        simulatedInner: simulated,
        executedInner: executed,
        innerMultisetsEqual:
          simulated !== null && canon(simulated) === canon(executed),
        simulatedUnits: data === null ? null : data.unitsConsumed,
        executedUnits: out.computeUnitsConsumed,
        simulatedLogs: data === null ? null : data.logs,
        executedLogs: out.logMessages,
        notCompared: ["logs", "compute units"],
        fee,
      },
      feeForMessage: fee.feeForMessage,
      simulatedUnits: data === null ? null : data.unitsConsumed ?? null,
    };
  };

  /** §9.4 readback integrity against the sent wire. */
  const readbackCheck = (
    label: string,
    out: Psr1V1TransactionRead,
    wire: Uint8Array
  ): string[] => {
    const f: string[] = [];
    const sent = VersionedTransaction.deserialize(wire);
    if (hexOf(out.messageBytes) !== hexOf(sent.message.serialize()))
      f.push(`${label}: message re-serialization differs`);
    if (canon(out.signatures) !== canon(sent.signatures.map((s) => b58(s))))
      f.push(`${label}: signatures differ`);
    if (out.version !== "0") f.push(`${label}: version ${out.version}`);
    if (out.recentBlockhash !== sent.message.recentBlockhash)
      f.push(`${label}: recentBlockhash differs`);
    return f;
  };

  /**
   * §7.4 ALT-04, "every record": every publication-record PDA and every nullifier-marker PDA
   * that a PSR transaction of this run names, whether or not it was sent or landed. They come
   * from the decoded transition of every tap send, from the sign log, and from the unsent
   * candidates D5′ and D6′. An address with no account is part of the inventory too.
   */
  const recordInventory = (): {
    kind: string;
    source: string;
    key: PublicKey;
  }[] => {
    const out = new Map<
      string,
      { kind: string; source: string; key: PublicKey }
    >();
    const add = (kind: string, source: string, key: PublicKey) => {
      if (!out.has(key.toBase58()))
        out.set(key.toBase58(), { kind, source, key });
    };
    for (const t of tap.entries) {
      if (t.send === null) continue;
      let tx: VersionedTransaction;
      try {
        tx = VersionedTransaction.deserialize(fromHex(t.send.wireHex));
      } catch {
        continue;
      }
      for (const ix of tx.message.compiledInstructions) {
        const prog = tx.message.staticAccountKeys[ix.programIdIndex];
        if (prog === undefined || !prog.equals(PROGRAM_ID)) continue;
        try {
          const args = decodePsr1V1TransitionData(ix.data).args;
          add(
            "publication record",
            `tap ${t.index}`,
            address.record(args.ephemeralPublic)
          );
          for (const i of args.inputs)
            add(
              "nullifier marker",
              `tap ${t.index}`,
              address.marker(i.nullifier)
            );
        } catch {
          continue;
        }
      }
    }
    for (const s of SIGN_LOG)
      if (s.E !== null)
        add(
          "publication record",
          `sign log ${s.seq}`,
          address.record(BigInt(s.E))
        );
    for (const [name, e] of [
      ["D5′", rt3.d5p],
      ["D6′", rt3.d6p],
    ] as const)
      if (typeof e === "bigint")
        add(
          "publication record",
          `unsent candidate ${name}`,
          address.record(e)
        );
    return [...out.values()];
  };

  const sentWireOf = (sig: string): Uint8Array => {
    const e = tap.entries.filter(
      (x) =>
        x.send !== null &&
        x.send.firstSignature === sig &&
        x.action === "FORWARDED"
    );
    const any =
      e.length > 0
        ? e
        : tap.entries.filter(
            (x) => x.send !== null && x.send.firstSignature === sig
          );
    if (any.length === 0) throw new Error(`no tap send for ${sig}`);
    return fromHex(any[any.length - 1].send!.wireHex);
  };
  const LANDED: { label: string; signature: string; kind: string }[] = [];
  const measure = (
    label: string,
    out: Psr1V1TransactionRead | null,
    wire: Uint8Array,
    extra: Record<string, unknown> = {}
  ) => {
    const tx = VersionedTransaction.deserialize(wire);
    MEAS.push({
      label,
      wireLength: wire.length,
      messageLength: tx.message.serialize().length,
      signatures: tx.signatures.length,
      lookups: tx.message.addressTableLookups.length,
      lookupWritable: tx.message.addressTableLookups.reduce(
        (a, l) => a + l.writableIndexes.length,
        0
      ),
      lookupReadonly: tx.message.addressTableLookups.reduce(
        (a, l) => a + l.readonlyIndexes.length,
        0
      ),
      fee: out === null ? null : out.fee.toString(),
      computeUnitsConsumed:
        out === null || out.computeUnitsConsumed === null
          ? null
          : out.computeUnitsConsumed.toString(),
      err: out === null ? null : out.errJson,
      ...extra,
    });
  };
  const zeroLookupLength = (wire: Uint8Array): number => {
    const tx = VersionedTransaction.deserialize(wire);
    const msg = TransactionMessage.decompile(tx.message, {
      addressLookupTableAccounts: [altAccount()],
    });
    const v = new VersionedTransaction(msg.compileToV0Message([]));
    return v.serialize().length;
  };

  // Shared flow state.
  let d1Core: Psr1SubmissionCore;
  let d1Wire: Uint8Array;
  let d1Sig = "";
  let d1Out: Psr1V1TransactionRead;
  let d1PrePost: { pre: Map<string, bigint>; post: Map<string, bigint> };
  let rcv1: RrpRecord;
  let rcvW2: RrpRecord;
  let rcv2: RrpRecord;
  let s2: BuiltSpend;
  let s2Core: Psr1SubmissionCore;
  let s2Transition: Psr1V1TransitionInputs;
  let s2Args: Psr1V1TransitionArgs;
  let s2Sig = "";
  let n3Out: Psr1V1TransactionRead;
  let NB2: Record<string, unknown> = {};
  const NB_RRPS: Record<string, RrpRecord> = {};
  let rt3: Record<string, unknown> = {};
  const FCTL: Record<string, unknown> = {};
  let RT2_STEP5: unknown[] = [];

  before(async function () {
    // V7-NETNS-1: this process (the actual runner, not the npx launcher) names its pid to the N0
    // supervisor, which then observes its namespaces and ancestry itself. Nothing else is claimed.
    const venueDir = process.env.PSR1_B14_VENUE_DIR;
    if (venueDir !== undefined && venueDir !== "") {
      const fd = fs.openSync(
        path.join(venueDir, `runner_self_report_pid${process.pid}.json`),
        "wx"
      );
      fs.writeSync(
        fd,
        json({
          pid: process.pid,
          ppid: process.ppid,
          utc: new Date().toISOString(),
        })
      );
      fs.fsyncSync(fd);
      fs.closeSync(fd);
    }
    await initPsr1HFold();
    await initPsr1Delivery();
    DEP = psr1V1Deployment(PROGRAM_ID);
    OWN_R = psr1V1DeliveryOwnFromSecret(SK_R);
    SCRATCH = fs.mkdtempSync(path.join(os.tmpdir(), "b14-prove-"));
    fs.chmodSync(SCRATCH, 0o700);
    evidenceRun();
  });

  after(function () {
    // The scratch cleanup must never prevent the evidence writes: its failure is recorded
    // and rethrown only after every evidence file below has been written.
    let cleanupError: Error | null = null;
    try {
      if (SCRATCH !== "" && fs.existsSync(SCRATCH)) fs.rmdirSync(SCRATCH);
    } catch (e: unknown) {
      cleanupError = e as Error;
      evlog("SCRATCH_CLEANUP_FAILED", {
        scratch: SCRATCH,
        error: cleanupError.message,
      });
    }
    const dir = evidenceRun();
    if (dir === null) {
      if (cleanupError !== null) throw cleanupError;
      return;
    }
    try {
      writeAllEvidence();
    } finally {
      if (cleanupError !== null)
        writeEvidence("scratch_cleanup_error.txt", `${cleanupError.message}\n`);
    }
    if (cleanupError !== null) throw cleanupError;
  });

  function writeAllEvidence(): void {
    writeEvidence("tap_log.json", json(tap.entries));
    writeEvidence("tap_times.json", json(TAP_TIMES));
    writeEvidence("send_timings.json", json(SEND_TIMINGS));
    writeEvidence(
      "tap_faults.json",
      json(
        tap.faults.map((f) => ({
          id: f.id,
          method: f.method,
          action: f.action,
          scopeRunId: f.scopeRunId,
          fired: f.fired,
        }))
      )
    );
    writeEvidence("sign_log.json", json(SIGN_LOG));
    writeEvidence("provider_log.json", json(PROVIDER_LOG));
    writeEvidence("intervals.json", json(INTERVALS));
    writeEvidence("runner_call_log.json", json(psr1V1CallLog()));
    writeEvidence("runner_ingress_log.json", json(psr1V1IngressLog()));
    writeEvidence("runner_witness_events.json", json(psr1V1WitnessEvents()));
    writeEvidence(
      "runner_witness_counts.json",
      json(psr1V1BoundaryWitnessCounts())
    );
    writeEvidence("control_sends.json", json(CONTROL_SENDS));
    writeEvidence("proofs.json", json(PROOFS));
    writeEvidence("evlog.json", json(EVLOG));
    writeEvidence("checks.json", json(CHECKS));
    writeEvidence("landed.json", json(LANDED));
    writeEvidence("timing.json", json(TIMING));
    writeEvidence("first_failure.txt", `${FIRST_FAILURE ?? "NONE"}\n`);
    if (JOURNAL !== null) {
      writeEvidence("journal_events.json", json(JOURNAL.events()));
      writeEvidence("journal_snapshot.json", json(JOURNAL.snapshot()));
    }
    for (const r of RRPS) {
      writeEvidence(
        `rrp/${r.runId}/record.json`,
        json({ ...r, ipc: undefined, stdout: undefined, stderr: undefined })
      );
      writeEvidence(`rrp/${r.runId}/ipc_log.json`, json(r.ipc));
      writeEvidence(`rrp/${r.runId}/stdout.txt`, r.stdout);
      writeEvidence(`rrp/${r.runId}/stderr.txt`, r.stderr);
    }
  }

  // ── E-00 / AC-01 ──────────────────────────────────────────────────────────

  step(
    "E-00 — entry: the reviewed .so, the §4.3 pins, the five proving artifacts",
    async () => {
      expect(RPC_URL, "PSR1_B14_RPC_URL").to.match(
        /^http:\/\/127\.0\.0\.1:[0-9]+$/
      );
      const so = fs.readFileSync(SO_PATH);
      expect(sha256Hex(so), ".so digest").to.equal(SO_SHA256);
      expect(so.length).to.equal(SO_BYTES);
      expect(fs.existsSync(MOCK_MARKER), "mock marker absent").to.equal(false);
      expect(sha256OfFile(rel("idl", "shielded_pool_anchor.json"))).to.equal(
        IDL_SHA256
      );
      expect(sha256OfFile(rel(PSR1_LITE_V1_MANIFEST_PATH))).to.equal(
        MANIFEST_SHA256
      );
      MANIFEST = loadPsr1ArtifactManifest(rel(PSR1_LITE_V1_MANIFEST_PATH));
      const key = inspectPsr1ProvingKey(MANIFEST, undefined);
      expect([
        key.retention,
        key.present,
        key.digestOk,
        key.usable,
      ]).to.deep.equal(["retained-active", true, true, true]);
      const r1cs = process.env.B13_LOCAL_R1CS_PATH;
      expect(r1cs, "B13_LOCAL_R1CS_PATH").to.be.a("string");
      expect(path.isAbsolute(String(r1cs))).to.equal(true);
      const store = path.dirname(key.location);
      FIVE = {
        circuitSource: rel(PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
        r1cs: String(r1cs),
        wasm: path.join(
          store,
          `${PSR1_LITE_V1_CIRCUIT_NAME}_js`,
          `${PSR1_LITE_V1_CIRCUIT_NAME}.wasm`
        ),
        provingKey: key.location,
        verificationKey: path.join(store, "verification_key.json"),
      };
      const rows = comparePsr1ArtifactDigestsPartial(MANIFEST, FIVE);
      expect(rows.length).to.equal(5);
      for (const r of rows) expect(r.ok, `${r.artifact} digest`).to.equal(true);
      const full: [string, string][] = [
        [
          // V7 §4.4: the circuit is named only through the manifest constant.
          PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
          "92400e2a9ef1d51cefca231fffa72c46ef541d754f96c2552047dd1b70f38d2b",
        ],
        [
          "programs/shielded_pool_anchor/src/zk_vk_psr1_lite_v1.rs",
          "8363ff3e8121ed72519d4f9f11c6a5ddfdca1946e381fc2c8251ea920d74b982",
        ],
        [
          "tests/fixtures/zk/psr1_lite_v1/artifact_manifest.json",
          MANIFEST_SHA256,
        ],
        [
          "Cargo.toml",
          "1884bf224025dbd9ce2c510d43916cad96724efcc4c471edaec1c95f3a32e2de",
        ],
        [
          "Cargo.lock",
          "cc1828831aeb7592cd3a15ec8244eb28aeff23053e4139f4bcebdce11684c71a",
        ],
        [
          "programs/shielded_pool_anchor/Cargo.toml",
          "24b1ebd2f1d0f3714bc6464e0efb851a3d9f206ef51cdd428b346d6b52eb7441",
        ],
        [
          "Anchor.toml",
          "ab0efb035990efda4e4ecf779620cd8b54aad8a261a65e13674174528f88eea3",
        ],
        [
          "rust-toolchain.toml",
          "72659cbb160b72a6a69202329be51728d0dd1d2acd3e234928cb369786b0a760",
        ],
        [
          "package-lock.json",
          "0e6306c9e2ba69ae237a329730e855b2ac50fda4646de0a6cdc4f791c98b1eaf",
        ],
        [
          ".github/workflows/ci.yml",
          "3b3e126241e8166377d620f12cc3e880039e167360ade457e170337ed8284d57",
        ],
        [
          "lib/psr1/attempt_lifecycle.ts",
          "d9cc0714a280d4dd47c3649c2c4bad79f44ef44c1f76bb792ed8040a81ac72e0",
        ],
        [
          "lib/psr1/witness.ts",
          "6ec6f1bbeb8ec285f0937ef5a25e5f231f69c0de5d5a775f51efd37f81246f2d",
        ],
        [
          "lib/psr1/prover.ts",
          "fa0fbd71c593a69b33b80f7f358ee0e75737e60ccdb632e7e2972283b4ca2e9c",
        ],
        [
          "lib/psr1/submission_core.ts",
          "ed3f1f0344e62ab93a124b6dbf085cafe0b0def573550d562c6098c0121b35b8",
        ],
        [
          "lib/psr1/bind.ts",
          "2ee1977c97d23556bfdd1959556cd1288663a04d6998821a4cf97fc06bf1b50c",
        ],
        [
          "lib/psr1/delivery.ts",
          "fcd8b8a0839ccaf64dc6a1ca7f5ed16291c25641dee937462149449bcd8f91a8",
        ],
        [
          "lib/psr1/tree.ts",
          "0cf44eae5f1c37b650aac84c3b9f0a7c561e87d098a2b5039589538a0176b030",
        ],
        [
          "lib/psr1/artifact_manifest.ts",
          "4334a205537a0e99ccc712ba8619705c0b7611d7dc1c544d6a9382fe1b6881c4",
        ],
        [
          "programs/shielded_pool_anchor/src/psr1_state.rs",
          "66ff7887afd02d5fe3e2b80cea2589882a69131a24b98ba30e0a6ebed11e744e",
        ],
        [
          "programs/shielded_pool_anchor/src/zk_verifier.rs",
          "1dea8d7c21c92b308f7be391e8dcb56b8b2f1985abb230d17b75874f74dd23ef",
        ],
        [
          "programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs",
          "01850f4855476036dfe27c2f6e5d0809d67190b37c29c4e7bc909d8fedcfe153",
        ],
        ["idl/shielded_pool_anchor.json", IDL_SHA256],
      ];
      const prefixes: [string, string][] = [
        ["lib/psr1/accounts.ts", "ea78a0c2"],
        ["lib/psr1/transition_intent.ts", "983029f5"],
        ["lib/psr1/replacement_gate.ts", "1619cf56"],
        ["lib/psr1/history.ts", "0114d9bb"],
        ["lib/psr1/recipient.ts", "4500f7cd"],
        ["lib/psr1/instruction.ts", "c44c93d1"],
        ["lib/psr1/deployment.ts", "f7b52b80"],
        ["lib/psr1/proof_compression.ts", "74c29e49"],
        ["tests/psr1_client_flow.ts", "1a1e8469"],
        ["scripts/ops/check_hard_freeze_diff.sh", "08c8bdea"],
        ["scripts/ops/check_deploy_artifact_not_mock.sh", "9ce461e8"],
      ];
      const pins: unknown[] = [];
      for (const [p, h] of full) {
        const got = sha256OfFile(rel(p));
        pins.push({ path: p, kind: "FULL", expected: h, observed: got });
        expect(got, p).to.equal(h);
      }
      for (const [p, h] of prefixes) {
        const got = sha256OfFile(rel(p));
        pins.push({ path: p, kind: "V7_PREFIX", expected: h, observed: got });
        expect(got.startsWith(h), p).to.equal(true);
      }
      writeEvidence(
        "E-00.json",
        json({
          so: { sha256: SO_SHA256, bytes: so.length },
          artifacts: FIVE,
          rows,
          pins,
          key: { location: key.location, retention: key.retention },
        })
      );
      CHECKS["AC-01(suite)"] = {
        pass: true,
        notes: "E-00 in-suite entry checks",
      };
    }
  );

  // ── E-01 / AC-02 ──────────────────────────────────────────────────────────

  step(
    "E-01 — session: loopback, validator identity, program bytes, fresh ledger, journal",
    async () => {
      // V7-NETNS-1 §5.3 (adopted): the loopback client URL, N1 separation and topology, and the
      // validator's three contained service sockets, each observed by this runner itself. The
      // actual bind address is recorded as observed; a wildcard is never relabeled as loopback.
      expect(RPC_URL, "PSR1_B14_RPC_URL").to.equal("http://127.0.0.1:8899");
      const venue = e01Venue();
      writeEvidence("E-01_venue.json", json(venue));
      // The remaining §5.3 observations (UP, every routing table through netlink, the N0 socket
      // and connection observations), taken afresh during E-01 and judged by this runner.
      const fresh = await e01VenueObservation();
      writeEvidence("E-01_venue_observation.json", json(fresh.record));
      expect(venue.failed, "E-01 venue predicates").to.deep.equal([]);
      expect(
        fresh.failed,
        "E-01 fresh venue observation predicates"
      ).to.deep.equal([]);
      RPC = new Connection(RPC_URL, {
        commitment: "confirmed",
        fetch: tap.fetch as never,
        disableRetryOnRateLimit: true,
      });
      const version = await RPC.getVersion();
      expect(version["solana-core"]).to.equal("3.1.13");
      binding = await via("bind", () => psr1V1BindCluster(RPC, PROGRAM_ID));
      const prog = await snapOf(PROGRAM_ID);
      const ps = prog.snapshot as Psr1AccountSnapshot;
      expect(ps.executable).to.equal(true);
      const owner = new PublicKey(ps.owner);
      let link: Record<string, unknown>;
      if (owner.equals(UPGRADEABLE_LOADER)) {
        expect(ps.data.length, "Program state length").to.equal(36);
        expect(Buffer.from(ps.data).readUInt32LE(0), "Program tag").to.equal(2);
        const pd = new PublicKey(ps.data.subarray(4, 36));
        const pdr = await snapOf(pd);
        const pds = pdr.snapshot as Psr1AccountSnapshot;
        expect(
          new PublicKey(pds.owner).equals(UPGRADEABLE_LOADER),
          "ProgramData owner"
        ).to.equal(true);
        expect(pds.data.length).to.be.at.least(45 + SO_BYTES);
        const d = Buffer.from(pds.data);
        expect(d.readUInt32LE(0), "ProgramData tag").to.equal(3);
        const opt = d[12];
        expect([0, 1]).to.include(opt);
        const payload = d.subarray(45, 45 + SO_BYTES);
        expect(
          sha256Hex(payload),
          "linked ProgramData payload digest"
        ).to.equal(SO_SHA256);
        expect(
          d.subarray(45 + SO_BYTES).every((b) => b === 0),
          "zero tail"
        ).to.equal(true);
        link = {
          loader: "upgradeable",
          programData: pd.toBase58(),
          slotLE: d.subarray(4, 12).toString("hex"),
          authorityOption: opt,
          authority: opt === 1 ? b58(d.subarray(13, 45)) : null,
          payloadSha256: sha256Hex(payload),
          tailLength: d.length - 45 - SO_BYTES,
        };
      } else if (owner.equals(LOADER_V2)) {
        expect(sha256Hex(ps.data)).to.equal(SO_SHA256);
        link = { loader: "v2" };
      } else
        throw new Error(
          `STOP: program owner ${owner.toBase58()} is neither loader of §5.3`
        );
      JOURNAL = await via("open-journal", () =>
        psr1V1OpenJournal({
          connection: RPC,
          binding,
          liveArtifact,
          sign: signTx,
        })
      );
      for (const n of [0, 8, 52, 58, 244, 436, 1654, 56 + 32 * 5])
        RENT.set(
          n,
          await via(`rent:${n}`, () => psr1V1ReadRentMinimum(RPC, n))
        );
      const airdrops: string[] = [];
      for (const k of [ADMIN, C, P_C, P_R])
        airdrops.push(await RPC.requestAirdrop(k.publicKey, AIRDROP));
      for (const s of airdrops) await awaitFinalized(s, "FUNDING");
      TIMING.sessionStart = new Date().toISOString();
      writeEvidence(
        "E-01.json",
        json({
          rpcUrl: RPC_URL,
          venueChecks: venue.record.checks,
          venueObservationChecks: fresh.record.checks,
          featureStatus: fresh.record.featureStatus,
          venuePorts: venue.record.ports,
          version,
          genesisHash: binding.genesisHash,
          programOwner: owner.toBase58(),
          link,
          rent: [...RENT].map(([n, v]) => ({ n, lamports: v.toString() })),
          airdrops,
        })
      );
      CHECKS["AC-02"] = {
        pass: true,
        notes: {
          link,
          venueChecks: venue.record.checks,
          venueObservationChecks: fresh.record.checks,
        },
      };
    }
  );

  // ── E-02 / AC-03 ──────────────────────────────────────────────────────────

  step(
    "E-02 — provisioning P-01…P-04 and the canonical ALT (ALT-01…03)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const coder = new BorshInstructionCoder(IDL);
      const p01 = new TransactionInstruction({
        programId: PROGRAM_ID,
        keys: [
          { pubkey: ADMIN.publicKey, isSigner: true, isWritable: true },
          { pubkey: DEP.configAddress, isSigner: false, isWritable: true },
          { pubkey: SYSTEM, isSigner: false, isWritable: false },
        ],
        data: coder.encode("initialize_config", {
          attester_pubkey: ADMIN.publicKey,
          verifier_pubkeys: [ADMIN.publicKey],
          threshold: 1,
          chain_id: new BN(1),
        }),
      });
      const ops: [string, TransactionInstruction][] = [
        ["P-01", p01],
        ["P-02", buildPsr1V1InitShardInstruction(DEP, ADMIN.publicKey, 1n)],
        ["P-03", buildPsr1V1InitShardInstruction(DEP, ADMIN.publicKey, 2n)],
        ["P-04", buildPsr1V1InitDomainInstruction(DEP, ADMIN.publicKey)],
      ];
      // §7.4: each readback below is bounded at the finalized slot of the one transaction that
      // writes that account (config: P-01; frontier(1): P-02; frontier(2): P-03; registration: P-04;
      // the table: ALT-02, its last writer).
      const landedSlot = new Map<string, bigint>();
      const slotAt = (label: string): bigint => {
        const s = landedSlot.get(label);
        if (s === undefined) throw new Error(`no finalized slot for ${label}`);
        return s;
      };
      for (const [label, ix] of ops) {
        const r = await via(label, () =>
          j.submitOperator({
            label,
            instructions: [ix],
            payer: ADMIN.publicKey,
            lookupTable: null,
            preflight: true,
          })
        );
        expect(r.outcome, `${label}: ${r.error}`).to.equal(
          "TRANSPORT_ACCEPTED"
        );
        await awaitFinalized(r.signature, label);
        const out = (await outcomeOf(r.signature)) as Psr1V1TransactionRead;
        expect(out.errJson, label).to.equal("null");
        landedSlot.set(label, out.slot);
        LANDED.push({ label, signature: r.signature, kind: "OPERATOR" });
        measure(label, out, sentWireOf(r.signature));
      }
      const cfg = decodePsr1V1VerifierConfigHead(
        PROGRAM_ID,
        (await snapOf(address.config(), slotAt("P-01")))
          .snapshot as Psr1AccountSnapshot
      );
      expect(cfg).to.deep.equal({ chainId: CHAIN_ID, paused: false });
      for (const [shard, writer] of [
        [1n, "P-02"],
        [2n, "P-03"],
      ] as [bigint, string][]) {
        const fr = decodePsr1V1ShardFrontier(
          PROGRAM_ID,
          (await snapOf(address.frontier(shard), slotAt(writer)))
            .snapshot as Psr1AccountSnapshot
        );
        expect([
          fr.shardId,
          fr.nextAppendIndex,
          fr.ringNext,
          fr.ringEntries.every((e) => e === 0n),
        ]).to.deep.equal([shard, 0, 0, true]);
      }
      const reg = decodePsr1V1DomainRegistration(
        PROGRAM_ID,
        (await snapOf(address.registration(), slotAt("P-04")))
          .snapshot as Psr1AccountSnapshot
      );
      expect(reg.liability).to.equal(0n);
      // ALT-01: create at a recent finalized slot; ALT-02: extend with the pinned five.
      const recent = await slotOf("finalized");
      const [create, altKey] = AddressLookupTableProgram.createLookupTable({
        authority: ADMIN.publicKey,
        payer: ADMIN.publicKey,
        recentSlot: recent,
      });
      ALT = altKey;
      const pinned = [
        DEP.configAddress,
        SYSTEM,
        DEP.registrationAddress,
        address.frontier(1n),
        address.frontier(2n),
      ];
      const extend = AddressLookupTableProgram.extendLookupTable({
        lookupTable: ALT,
        authority: ADMIN.publicKey,
        payer: ADMIN.publicKey,
        addresses: pinned,
      });
      for (const [label, ix] of [
        ["ALT-01", create],
        ["ALT-02", extend],
      ] as [string, TransactionInstruction][]) {
        const r = await via(label, () =>
          j.submitOperator({
            label,
            instructions: [ix],
            payer: ADMIN.publicKey,
            lookupTable: null,
            preflight: true,
          })
        );
        expect(r.outcome, `${label}: ${r.error}`).to.equal(
          "TRANSPORT_ACCEPTED"
        );
        await awaitFinalized(r.signature, label);
        const out = (await outcomeOf(r.signature)) as Psr1V1TransactionRead;
        expect(out.errJson, label).to.equal("null");
        landedSlot.set(label, out.slot);
        LANDED.push({ label, signature: r.signature, kind: "OPERATOR" });
        measure(label, out, sentWireOf(r.signature));
      }
      // ALT-03: warm-up against the exactly decoded lastExtendedSlot; finalized membership.
      const a = (await snapOf(ALT, slotAt("ALT-02")))
        .snapshot as Psr1AccountSnapshot;
      const d = Buffer.from(a.data);
      expect(new PublicKey(a.owner).equals(ALT_PROGRAM)).to.equal(true);
      expect(d.length).to.equal(56 + 32 * 5);
      expect(d.readUInt32LE(0)).to.equal(1);
      expect(d.readBigUInt64LE(4), "not deactivated").to.equal(U64_MAX);
      expect(d[21], "authority present").to.equal(1);
      expect(
        new PublicKey(d.subarray(22, 54)).equals(ADMIN.publicKey)
      ).to.equal(true);
      const lastExtendedSlot = d.readBigUInt64LE(12);
      ALT_ADDRESSES = [];
      for (let at = 56; at < d.length; at += 32)
        ALT_ADDRESSES.push(new PublicKey(d.subarray(at, at + 32)));
      expect(ALT_ADDRESSES.map((k) => k.toBase58())).to.deep.equal(
        pinned.map((k) => k.toBase58())
      );
      const warm = await waitForSlot(
        lastExtendedSlot + 1n,
        "processed",
        "ALT warm-up"
      );
      TIMING.altWarmup = {
        lastExtendedSlot: lastExtendedSlot.toString(),
        processedAtUse: warm.toString(),
      };
      writeEvidence(
        "E-02.json",
        json({
          alt: ALT.toBase58(),
          altHex: d.toString("hex"),
          lastExtendedSlot,
          warm,
          pinned: pinned.map((k) => k.toBase58()),
        })
      );
      CHECKS["AC-03"] = {
        pass: true,
        notes: {
          alt: ALT.toBase58(),
          lastExtendedSlot: lastExtendedSlot.toString(),
          warm: warm.toString(),
        },
      };
    }
  );

  // ── E-11 / AC-12: transport controls (any time after B-01) ────────────────

  step("E-11 — transport controls T-1, T-2, T-3a, T-3b", async () => {
    const adminPre = (await snapOf(ADMIN.publicKey)).snapshot!.lamports;
    const selfTransfer = (bh: string) =>
      new VersionedTransaction(
        new TransactionMessage({
          payerKey: ADMIN.publicKey,
          recentBlockhash: bh,
          instructions: [
            SystemProgram.transfer({
              fromPubkey: ADMIN.publicKey,
              toPubkey: ADMIN.publicKey,
              lamports: 1,
            }),
          ],
        }).compileToV0Message()
      );
    const results: Record<string, unknown> = {};
    // T-1: fabricated blockhash.
    const t1 = selfTransfer(
      b58(crypto.createHash("sha256").update("b14-fabricated").digest())
    );
    signTx(t1, "T-1");
    const r1 = await sendControl("T-1", t1.serialize(), false);
    expect(r1.signature, "T-1 rejected").to.equal(null);
    // T-2: one byte of signature 0 flipped.
    const bh = await via("T-2:blockhash", () => psr1V1ReadLatestBlockhash(RPC));
    const t2 = selfTransfer(bh.blockhash);
    signTx(t2, "T-2");
    const w2 = Buffer.from(t2.serialize());
    w2[1] ^= 0x01;
    const r2 = await sendControl("T-2", w2, false);
    expect(r2.signature, "T-2 rejected").to.equal(null);
    // T-3a / T-3b: exactly 1,233 and 1,232 serialized bytes.
    const sized = (target: number, b: string): VersionedTransaction => {
      let dataLen = 1100;
      for (let i = 0; i < 12; i += 1) {
        const ix = new TransactionInstruction({
          programId: SYSTEM,
          keys: [{ pubkey: ADMIN.publicKey, isSigner: true, isWritable: true }],
          data: Buffer.alloc(dataLen, 0xff),
        });
        const tx = new VersionedTransaction(
          new TransactionMessage({
            payerKey: ADMIN.publicKey,
            recentBlockhash: b,
            instructions: [ix],
          }).compileToV0Message()
        );
        const len = tx.serialize().length;
        if (len === target) return tx;
        dataLen += target - len;
      }
      throw new Error(`could not size a transaction to ${target}`);
    };
    const t3a = sized(1233, bh.blockhash);
    signTx(t3a, "T-3a");
    const w3a = t3a.serialize();
    expect(w3a.length).to.equal(1233);
    expect(t3a.message.serialize().length).to.be.at.most(1232);
    const r3a = await sendControl("T-3a", w3a, false);
    expect(r3a.signature, "T-3a rejected before forwarding").to.equal(null);
    const t3b = sized(1232, bh.blockhash);
    signTx(t3b, "T-3b");
    const w3b = t3b.serialize();
    expect(w3b.length).to.equal(1232);
    const r3b = await sendControl("T-3b", w3b, true);
    expect(r3b.signature, `T-3b accepted for transport: ${r3b.error}`).to.be.a(
      "string"
    );
    await awaitFinalized(r3b.signature as string, "T-3b");
    const o3b = (await outcomeOf(
      r3b.signature as string
    )) as Psr1V1TransactionRead;
    expect(o3b.errJson, "T-3b fails at execution").to.not.equal("null");
    LANDED.push({
      label: "T-3b",
      signature: r3b.signature as string,
      kind: "CONTROL",
    });
    measure("T-3b", o3b, w3b);
    // No status for T-1, T-2, T-3a; ADMIN pays T-3b's fee only.
    const sigs = [
      b58(t1.signatures[0]),
      b58(VersionedTransaction.deserialize(w2).signatures[0]),
      b58(t3a.signatures[0]),
    ];
    const st = await RPC.getSignatureStatuses(sigs, {
      searchTransactionHistory: true,
    });
    expect(
      st.value.every((s) => s === null),
      "T-1, T-2, T-3a have no status"
    ).to.equal(true);
    const adminPost = (await snapOf(ADMIN.publicKey, o3b.slot)).snapshot!
      .lamports;
    accounting(
      "T-3b",
      o3b,
      new Map([[ADMIN.publicKey.toBase58(), adminPre]]),
      new Map([[ADMIN.publicKey.toBase58(), adminPost]]),
      new Map([[ADMIN.publicKey.toBase58(), -o3b.fee]])
    );
    results["T-1"] = r1.error;
    results["T-2"] = r2.error;
    results["T-3a"] = r3a.error;
    results["T-3b"] = {
      signature: r3b.signature,
      err: o3b.errJson,
      fee: o3b.fee.toString(),
    };
    writeEvidence("E-11.json", json(results));
    CHECKS["AC-12"] = { pass: true, notes: results };
  });

  // ── E-03 / AC-04 + AC-24: D1 with SC15-CTL ────────────────────────────────

  step(
    "E-03 — D1: SC15-CTL refuses at T5 with zero sends; envelope 0 then lands (AC-04, AC-24)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const now = await slotOf("processed");
      const wLo = now;
      const wHi = now + OFFSETS.D1_WINDOW;
      const intent = depositIntent(
        1n,
        3_000_000n,
        {
          g0: 1_000_000n,
          tau1: wHi + 1n,
          delta1: 2_000_000n,
          tau2: 0n,
          delta2: 0n,
        },
        wLo,
        wHi
      );
      const attempt = constructNewAttempt(intent);
      d1Core = prove("D1", attempt);
      TIMING.D1 = {
        now: now.toString(),
        wLo: wLo.toString(),
        wHi: wHi.toString(),
      };
      const transition = depositInputs(1n, 3_000_000n);
      const balPre = await lamportsOf(
        [C.publicKey, P_C.publicKey],
        "processed"
      );
      // (a) SC15-CTL
      PROVIDER_FAULT_ARMED = true;
      const a = await refusedVia("D1(a) SC15-CTL submitNew", () =>
        j.submitNew({
          intentId: "D1",
          core: d1Core,
          transition,
          simulateFirst: true,
          preflight: true,
        })
      );
      expect(PROVIDER_FAULT_ARMED, "the provider fault fired").to.equal(false);
      const iv = a.iv;
      const entries = tapIn(iv);
      const evs = j.events().slice(iv.evStart, iv.evEnd);
      const sim = entries.find((e) => e.method === "simulateTransaction");
      const simErr =
        sim === undefined
          ? "absent"
          : JSON.stringify(JSON.parse(String(sim.clientBody)).result.value.err);
      const last = evs[evs.length - 1];
      const lastTap = entries[entries.length - 1];
      const sP = psr1V1IngressLog()
        .slice(iv.ingStart, iv.ingEnd)
        .filter((r) => r.ingressId === "I-SLOT-P")
        .pop();
      const providerCalls = PROVIDER_LOG.slice(iv.provStart, iv.provEnd);
      const sc = {
        "SC-1":
          sim !== undefined &&
          simErr === "null" &&
          entries.findIndex((e) => e.method === "simulateTransaction") <
            entries.findIndex((e) => e.method === "getSignatureStatuses"),
        "SC-2":
          a.cause === "LIFECYCLE_ARTIFACT_MISMATCH" &&
          /verificationKeyHashSha256/.test(a.message) &&
          last.type === "TRANSMISSION_REFUSED" &&
          last.data.attemptId === "D1-a" &&
          last.data.step === "T5" &&
          last.data.cause === "LIFECYCLE_ARTIFACT_MISMATCH" &&
          last.data.reason === "ARTIFACT_IDENTITY_MISMATCH" &&
          providerCalls.filter((p) => p.faulted).length === 1 &&
          lastTap.method === "getSlot" &&
          (lastTap.params[0] as { commitment?: string })?.commitment ===
            "processed" &&
          sP !== undefined &&
          BigInt(sP.raw) >= wLo &&
          BigInt(sP.raw) <= wHi,
        "SC-3":
          !entries.some((e) => e.method === "sendTransaction") &&
          !evs.some((e) => e.type === "SENT"),
        "SC-4": (() => {
          const r = j.publishedRecord("D1", "D1-a");
          return (
            r !== null &&
            r.lifecycleState === "LIVE" &&
            r.recordVersion === 1 &&
            r.transmissionCount === 0 &&
            r.lastSubmissionObservation === null
          );
        })(),
      } as Record<string, boolean>;
      const env0 = j.envelope("D1", "D1-a", 0)!;
      d1Wire = env0.wire;
      d1Sig = env0.firstSignature;
      const st = await RPC.getSignatureStatuses([d1Sig], {
        searchTransactionHistory: true,
      });
      const balMid = await lamportsOf(
        [C.publicKey, P_C.publicKey],
        "processed"
      );
      sc["SC-5"] =
        st.value[0] === null && canon([...balPre]) === canon([...balMid]);
      const signedA = SIGN_LOG.slice(iv.signStart, iv.signEnd);
      // (b) envelope 0 is D1's first transmission.
      const pre = await lamportsOf([
        C.publicKey,
        P_C.publicKey,
        address.registration(),
      ]);
      const signBefore = SIGN_LOG.length;
      const b = await via("D1(b) retransmitIdentical", () =>
        j.retransmitIdentical({
          intentId: "D1",
          attemptId: "D1-a",
          envelopeIndex: 0,
          preflight: true,
        })
      );
      const ivb = lastInterval();
      const sends = tapIn(ivb).filter((e) => e.method === "sendTransaction");
      const provB = PROVIDER_LOG.slice(ivb.provStart, ivb.provEnd);
      const rec = j.publishedRecord("D1", "D1-a")!;
      sc["SC-6"] =
        b.send.outcome === "TRANSPORT_ACCEPTED" &&
        sends.length === 1 &&
        sends[0].send!.wireSha256 === env0.wireSha256 &&
        signedA.length === 1 &&
        signedA[0].messageSha256 === sends[0].send!.messageSha256 &&
        SIGN_LOG.length === signBefore &&
        provB.length === 1 &&
        !provB[0].faulted &&
        rec.recordVersion === 2 &&
        rec.transmissionCount === 1;
      await awaitFinalized(d1Sig, "D1");
      d1Out = (await outcomeOf(d1Sig)) as Psr1V1TransactionRead;
      const post = await lamportsOf(
        [C.publicKey, P_C.publicKey, address.registration()],
        "finalized",
        d1Out.slot
      );
      d1PrePost = { pre, post };
      expect(d1Out.errJson, "D1 succeeds").to.equal("null");
      sc["SC-6"] = sc["SC-6"] && d1Out.errJson === "null";
      const rc = await via("D1 reconcile", () =>
        j.reconcile({ intentId: "D1" })
      );
      expect(rc.decision).to.equal("ORIGINAL_ACCEPTED");
      expect(j.chainState("D1")!.closure).to.equal("C-ACC");
      LANDED.push({ label: "D1", signature: d1Sig, kind: "JOURNAL" });
      check("AC-24", Object.values(sc).every(Boolean), sc);
      // §7.4 D1
      const f: string[] = [];
      if (d1Out.slot < wLo || d1Out.slot > wHi)
        f.push("slot outside [wLo, wHi]");
      const regS = (await snapOf(address.registration(), d1Out.slot))
        .snapshot as Psr1AccountSnapshot;
      const reg = decodePsr1V1DomainRegistration(PROGRAM_ID, regS);
      if (
        reg.liability !== 3_000_000n ||
        regS.lamports - rent(58) !== 3_000_000n
      )
        f.push("liability");
      const fr = decodePsr1V1ShardFrontier(
        PROGRAM_ID,
        (await snapOf(address.frontier(1n), d1Out.slot))
          .snapshot as Psr1AccountSnapshot
      );
      const tree = new Psr1V1CommitmentTree();
      tree.append(d1Core.outputCommitments[0]);
      if (
        fr.nextAppendIndex !== 1 ||
        fr.ringNext !== 1 ||
        fr.ringEntries[0] !== tree.root()
      )
        f.push("frontier(1)");
      const recS = (
        await snapOf(address.record(d1Core.ephemeralPublic), d1Out.slot)
      ).snapshot as Psr1AccountSnapshot;
      const recD = decodePsr1V1PublicationRecord(PROGRAM_ID, recS);
      if (
        !new PublicKey(recS.owner).equals(PROGRAM_ID) ||
        recS.data.length !== 244 ||
        recS.lamports !== rent(244)
      )
        f.push("record shape");
      if (
        recD.version !== ID_PSR1_RELATION_ENCODING_VERSION_V1 ||
        recD.ephemeralPublic !== d1Core.ephemeralPublic ||
        canon(recD.payloads) !== canon([d1Core.ciphertexts[0]])
      )
        f.push("record content");
      accounting(
        "D1",
        d1Out,
        pre,
        post,
        new Map([
          [C.publicKey.toBase58(), -3_000_000n],
          [P_C.publicKey.toBase58(), -(d1Out.fee + rent(244))],
        ])
      );
      f.push(
        ...lookupCheck(
          "D1",
          d1Out,
          [address.frontier(1n), address.registration()],
          [address.config(), SYSTEM]
        )
      );
      const inner = innerMultiset(d1Out);
      const expInner = [
        `CreateAccount(${P_C.publicKey.toBase58()}->${address
          .record(d1Core.ephemeralPublic)
          .toBase58()},${rent(244)},244,${PROGRAM_ID.toBase58()})`,
        `Transfer(${C.publicKey.toBase58()}->${address
          .registration()
          .toBase58()},3000000)`,
      ].sort();
      if (canon(inner) !== canon(expInner)) f.push(`inner ${inner}`);
      f.push(...readbackCheck("D1", d1Out, d1Wire));
      const events = psr1V1DecodeAcceptedEvents(d1Out.logMessages);
      if (
        canon(JSON.parse(psr1V1JsonOf(events))) !==
        canon([
          {
            destinationShardId: "1",
            firstLeafIndex: 0,
            insertedCount: 1,
            postRoot: tree.root().toString(),
            admitLamports: "3000000",
            settleLamports: "0",
          },
        ])
      )
        f.push("event");
      // §9.4: simulation against execution; §10: the fee estimate read in (a), before (b) sent.
      const sx = simulationVsExecution("D1", "D1-a", d1Out, d1Wire, d1Sig);
      f.push(...sx.failures);
      writeEvidence("E-03_simulation.json", json(sx.record));
      measure("D1", d1Out, d1Wire, {
        zeroLookupWireLength: zeroLookupLength(d1Wire),
        feeForMessage: sx.feeForMessage,
        simulatedUnits: sx.simulatedUnits,
      });
      check("AC-04", f.length === 0, f);
    }
  );

  // ── E-04 / AC-05: D1 duplicates ───────────────────────────────────────────

  step(
    "E-04 — D1-DUP (no second execution) and D1-RFR (6070, fee only)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const r1 = await refusedVia("D1-DUP retransmitIdentical", () =>
        j.retransmitIdentical({
          intentId: "D1",
          attemptId: "D1-a",
          envelopeIndex: 0,
        })
      );
      if (r1.cause !== "NOT_LIVE_TIP" || tapIn(r1.iv).length !== 0)
        f.push(`retransmitIdentical refusal ${r1.cause}`);
      const watch = [
        C.publicKey,
        P_C.publicKey,
        address.registration(),
        address.frontier(1n),
        address.record(d1Core.ephemeralPublic),
      ];
      const before = await lamportsOf(watch);
      const pre = await sendControl("D1-DUP-PRE", d1Wire, false);
      const skip = await sendControl("D1-DUP-SKIP", d1Wire, true);
      const again = (await outcomeOf(d1Sig)) as Psr1V1TransactionRead;
      if (again.slot !== d1Out.slot) f.push("D1's status slot changed");
      for (const s of [pre, skip])
        if (s.signature !== null && s.signature !== d1Sig)
          f.push("DUP signature");
      const dupCls = [
        psr1V1ClassifyEnvelope(d1Wire, d1Wire),
        Buffer.from(d1Wire).equals(Buffer.from(sentWireOf(d1Sig)))
          ? "IDENTICAL"
          : "DIFFERENT",
      ];
      if (dupCls.some((c) => c !== "IDENTICAL")) f.push("DUP class");
      const r2 = await refusedVia("D1-RFR refresh", () =>
        j.refresh({ intentId: "D1" })
      );
      if (r2.cause !== "NOT_LIVE_TIP" || tapIn(r2.iv).length !== 0)
        f.push(`refresh refusal ${r2.cause}`);
      const bh = await via("D1-RFR blockhash", () =>
        psr1V1ReadLatestBlockhash(RPC)
      );
      const rfr = reblock(d1Wire, bh.blockhash);
      signTx(rfr, "D1-RFR");
      const rfrWire = rfr.serialize();
      const cls = psr1V1ClassifyEnvelope(d1Wire, rfrWire);
      const indep = (() => {
        const a = VersionedTransaction.deserialize(d1Wire).message;
        const b = VersionedTransaction.deserialize(rfrWire).message;
        return (
          a.recentBlockhash !== b.recentBlockhash &&
          hexOf(
            new MessageV0({
              ...(a as MessageV0),
              recentBlockhash: b.recentBlockhash,
            } as never).serialize()
          ) === hexOf(b.serialize())
        );
      })();
      if (cls !== "REFRESH" || !indep)
        f.push(`D1-RFR class ${cls} independent ${indep}`);
      const preR = await lamportsOf([C.publicKey, P_C.publicKey]);
      const s = await sendControl("D1-RFR", rfrWire, true);
      expect(s.signature, `D1-RFR transport: ${s.error}`).to.be.a("string");
      await awaitFinalized(s.signature as string, "D1-RFR");
      const o = (await outcomeOf(
        s.signature as string
      )) as Psr1V1TransactionRead;
      if (o.errJson !== OK_6070) f.push(`D1-RFR err ${o.errJson}`);
      const postR = await lamportsOf(
        [C.publicKey, P_C.publicKey],
        "finalized",
        o.slot
      );
      accounting(
        "D1-RFR",
        o,
        preR,
        postR,
        new Map([
          [C.publicKey.toBase58(), 0n],
          [P_C.publicKey.toBase58(), -o.fee],
        ])
      );
      const after = await lamportsOf(watch, "finalized", o.slot);
      for (const k of [
        C.publicKey,
        address.registration(),
        address.frontier(1n),
        address.record(d1Core.ephemeralPublic),
      ])
        if (after.get(k.toBase58()) !== before.get(k.toBase58()))
          f.push(`${k.toBase58()} changed`);
      f.push(...readbackCheck("D1-RFR", o, rfrWire));
      LANDED.push({
        label: "D1-RFR",
        signature: s.signature as string,
        kind: "CONTROL",
      });
      measure("D1-RFR", o, rfrWire);
      writeEvidence(
        "E-04.json",
        json({
          dupPre: pre,
          dupSkip: skip,
          rfr: { signature: s.signature, err: o.errJson, class: cls },
        })
      );
      check("AC-05", f.length === 0, f);
    }
  );

  // ── E-05 / AC-06 (recovery) and the NB controls (§6.9.4) ──────────────────

  step(
    "E-05 — recipient recovery: RCV-1, sk_C, RRP-SF, RCV-W1, RCV-W2; NB-1a/b; NB-2a/b",
    async () => {
      // RCV-1, the unmodified control.
      rcv1 = await runRecipientProcess("RCV-1", SK_R);
      const skc = await runRecipientProcess("RCV-SKC", SK_C);
      // RRP-SF: a missing module path in a fresh mkdtemp directory; no INIT.
      const sfDir = fs.mkdtempSync(path.join(os.tmpdir(), "b14-rrp-sf-"));
      const sfPath = path.join(sfDir, "absent-recipient-entry.ts");
      const sf = await runRecipientProcess("RRP-SF", SK_R, {
        modulePath: sfPath,
        sendInit: false,
      });
      fs.rmdirSync(sfDir);
      // RCV-W1: every getTransaction for D1's signature → result null.
      tap.armFor("RCV-W1", {
        id: "RCV-W1",
        method: "getTransaction",
        action: "RESPONSE_REWRITTEN",
        match: (e) => e.params[0] === d1Sig,
        rewrite: (body) => {
          const o = JSON.parse(body);
          if (o.result === null || o.result === undefined)
            throw new Error("RCV-W1: upstream result already null");
          return JSON.stringify({ jsonrpc: o.jsonrpc, result: null, id: o.id });
        },
      });
      const w1 = await runRecipientProcess("RCV-W1", SK_R);
      tap.disarmScoped("RCV-W1");
      // RCV-W2: output 1's payload component 0 → (c + 1) mod r in the tx and the record.
      const d1Tx = VersionedTransaction.deserialize(d1Wire);
      const d1Ix = d1Tx.message.compiledInstructions.find((ix) =>
        d1Tx.message.staticAccountKeys[ix.programIdIndex].equals(PROGRAM_ID)
      )!;
      const oldData = bs58.encode(Buffer.from(d1Ix.data));
      const dec = decodePsr1V1TransitionData(d1Ix.data).args;
      const shifted = {
        ...dec,
        outputs: [
          {
            ...dec.outputs[0],
            payload: [
              (dec.outputs[0].payload[0] + 1n) % R,
              ...dec.outputs[0].payload.slice(1),
            ],
          },
        ],
      };
      const newData = bs58.encode(encodePsr1V1TransitionData(shifted));
      const recAddr = address.record(d1Core.ephemeralPublic).toBase58();
      tap.armFor("RCV-W2", {
        id: "RCV-W2-tx",
        method: "getTransaction",
        action: "RESPONSE_REWRITTEN",
        match: (e) => e.params[0] === d1Sig,
        rewrite: (b) =>
          replaceOnce(
            b,
            new RegExp(`("data":")(${oldData})(?=")`),
            newData,
            "D1 instruction data"
          ),
      });
      tap.armFor("RCV-W2", {
        id: "RCV-W2-record",
        method: "getAccountInfo",
        action: "RESPONSE_REWRITTEN",
        match: (e) => e.params[0] === recAddr,
        rewrite: (b) => {
          const m = /"data":\["([A-Za-z0-9+/=]*)","base64"\]/.exec(b);
          if (m === null) throw new Error("RCV-W2: record data not found");
          const bytes = Buffer.from(m[1], "base64");
          const c = BigInt("0x" + bytes.subarray(52, 84).toString("hex"));
          const nc = ((c + 1n) % R).toString(16).padStart(64, "0");
          Buffer.from(nc, "hex").copy(bytes, 52);
          return replaceOnce(
            b,
            /("data":\[")([A-Za-z0-9+/=]*)(?=","base64"\])/,
            bytes.toString("base64"),
            "record data"
          );
        },
      });
      rcvW2 = await runRecipientProcess("RCV-W2", SK_R);
      tap.disarmScoped("RCV-W2");
      // NB-1a / NB-1b: the Q4 frontier(1) read, lamports := 2^53 / 2^53 − 1.
      const fr1 = address.frontier(1n).toBase58();
      for (const [id, v] of [
        ["NB-1a", "9007199254740992"],
        ["NB-1b", "9007199254740991"],
      ] as [string, string][]) {
        tap.armFor(id, {
          id,
          method: "getAccountInfo",
          action: "RESPONSE_REWRITTEN",
          match: (e) => e.params[0] === fr1,
          rewrite: rwLamports(v),
        });
        NB_RRPS[id] = await runRecipientProcess(id, SK_R);
        tap.disarmScoped(id);
      }
      tap.checkpoint("E-05 RRPs");
      // NB-2a / NB-2b: re-reads of D1's outcome; accounting with D1's snapshots.
      for (const [id, v] of [
        ["NB-2a", "9007199254740992"],
        ["NB-2b", "9007199254740991"],
      ] as [string, string][]) {
        tap.arm({
          id,
          method: "getTransaction",
          action: "RESPONSE_REWRITTEN",
          match: (e) => e.params[0] === d1Sig,
          rewrite: rwFee(v),
        });
        const accBefore = EVLOG.filter(
          (e) => e.type === "ACCOUNTING_BEGIN"
        ).length;
        let readCause: string | null = null;
        let accCause: string | null = null;
        let out: Psr1V1TransactionRead | null = null;
        try {
          out = await via(id, () =>
            psr1V1FetchTransactionOutcome(RPC, binding, d1Sig)
          );
        } catch (e: unknown) {
          readCause = `${String((e as { cause?: unknown }).cause)}:${
            (e as Error).message
          }`;
        }
        if (out !== null) {
          try {
            accounting(
              id,
              out,
              d1PrePost.pre,
              d1PrePost.post,
              new Map([[P_C.publicKey.toBase58(), -(out.fee + rent(244))]])
            );
            accCause = "OK";
          } catch (e: unknown) {
            accCause = String((e as { cause?: unknown }).cause);
          }
        }
        NB2[id] = {
          readCause,
          accCause,
          accountingBegun:
            EVLOG.filter((e) => e.type === "ACCOUNTING_BEGIN").length -
            accBefore,
          interval: INTERVALS.length - 1,
          fee: out === null ? null : out.fee.toString(),
        };
      }
      tap.checkpoint("E-05 NB-2");
      // ── assertions ──
      const f: string[] = [];
      for (const r of [
        rcv1,
        skc,
        w1,
        rcvW2,
        NB_RRPS["NB-1a"],
        NB_RRPS["NB-1b"],
      ])
        f.push(
          ...channelAudit(r, r.runId === "RCV-SKC" ? SK_C : SK_R).map(
            (x) => `${r.runId} ${x}`
          )
        );
      const want: Record<string, string> = {
        "RCV-1": "PROTOCOL_RESULT",
        "RCV-SKC": "PROTOCOL_RESULT",
        "RCV-W1": "PROTOCOL_REFUSAL",
        "RCV-W2": "PROTOCOL_RESULT",
        "NB-1a": "PROTOCOL_REFUSAL",
        "NB-1b": "PROTOCOL_RESULT",
      };
      for (const r of [
        rcv1,
        skc,
        w1,
        rcvW2,
        NB_RRPS["NB-1a"],
        NB_RRPS["NB-1b"],
      ])
        if (r.cls !== want[r.runId])
          f.push(
            `${r.runId} class ${r.cls} (${
              r.terminal === null
                ? r.stderr.slice(-400)
                : JSON.stringify(r.terminal).slice(0, 400)
            })`
          );
      // RCV-1: R owns exactly D1 slot 1; leaf 0, root index 0; PV-1, PV-2; passes and cutoffs.
      const res1 =
        rcv1.resultJson === null ? null : JSON.parse(rcv1.resultJson);
      if (res1 !== null) {
        if (res1.owned.length !== 1) f.push(`RCV-1 owns ${res1.owned.length}`);
        else {
          const o = res1.owned[0];
          if (
            o.opening.outputSlot !== 1 ||
            o.leafIndex !== 0 ||
            o.rootIndex !== 0 ||
            o.shardId !== "1"
          )
            f.push("RCV-1 note position");
          if (o.opening.commitment !== d1Core.outputCommitments[0].toString())
            f.push("RCV-1 commitment");
          const p = pv1(rcv1, o);
          f.push(...p.failures);
          if (p.typed !== null) f.push(...pv2(p.typed, o));
          evlog("PV-1/PV-2", { runId: "RCV-1", failures: p.failures });
        }
        f.push(...passesCheck(rcv1, res1));
      } else f.push("RCV-1 returned no RESULT");
      const resC = skc.resultJson === null ? null : JSON.parse(skc.resultJson);
      if (resC === null || resC.owned.length !== 0)
        f.push("sk_C owns something or returned no RESULT");
      // RRP-SF
      const sfOk =
        sf.cls === "STARTUP_FAILED/BOOT_LOAD" &&
        /MODULE_NOT_FOUND/.test(sf.stderr) &&
        sf.stderr.includes(sfPath) &&
        !sf.ipc.some((m) => m.dir === "C2P") &&
        tap.entries.filter((e) => e.origin === "RRP:RRP-SF").length === 0 &&
        sf.exitCode !== 0 &&
        sf.exitCode !== null;
      if (!sfOk)
        f.push(
          `RRP-SF class ${sf.cls} exit ${sf.exitCode} stderr ${sf.stderr.slice(
            0,
            300
          )}`
        );
      // RCV-W1 (W1-1…W1-5)
      f.push(...w1Checks(w1));
      // RCV-W2 (delivery rule)
      f.push(...w2Checks(rcvW2));
      // NB-1a / NB-1b
      f.push(...nb1Checks());
      // NB-2a / NB-2b
      const n2a = NB2["NB-2a"] as any;
      const n2b = NB2["NB-2b"] as any;
      if (
        !(
          n2a.readCause !== null &&
          /^UNSAFE_INTEGER:.*I-TX-FEE/.test(n2a.readCause) &&
          n2a.accountingBegun === 0
        )
      )
        f.push(`NB-2a ${JSON.stringify(n2a)}`);
      if (
        !(
          n2b.readCause === null &&
          n2b.fee === "9007199254740991" &&
          n2b.accCause === "BALANCE_MISMATCH"
        )
      )
        f.push(`NB-2b ${JSON.stringify(n2b)}`);
      const nbIng = (iv: number) =>
        psr1V1IngressLog()
          .slice(INTERVALS[iv].ingStart, INTERVALS[iv].ingEnd)
          .filter((r) => r.ingressId === "I-TX-FEE");
      const a2 = nbIng(n2a.interval);
      const b2 = nbIng(n2b.interval);
      if (
        !(
          a2.length === 1 &&
          a2[0].verdict === "REFUSED" &&
          a2[0].raw === "9007199254740992"
        )
      )
        f.push("NB-2a ingress record");
      if (
        !(
          b2.length === 1 &&
          b2[0].verdict === "ADMITTED" &&
          b2[0].raw === "9007199254740991"
        )
      )
        f.push("NB-2b ingress record");
      writeEvidence(
        "E-05.json",
        json({
          classes: RRPS.map((r) => ({
            runId: r.runId,
            cls: r.cls,
            exit: r.exitCode,
          })),
          NB2,
        })
      );
      check("AC-06", f.length === 0, f);
    }
  );

  /** AC-06(2): the query order and cutoffs, from a RESULT RRP's own tap entries. */
  function passesCheck(r: RrpRecord, res: any): string[] {
    const f: string[] = [];
    const e = rrpEntries(r);
    const slotsAt = e
      .map((x, i) => (x.method === "getSlot" ? i : -1))
      .filter((i) => i >= 0);
    if (e[0]?.method !== "getGenesisHash")
      f.push(`${r.runId}: Q0 is not first`);
    if (slotsAt.length < 2 || slotsAt[0] !== 1)
      f.push(`${r.runId}: Q1 position`);
    const cD = String(resultOf(e[slotsAt[0]]));
    const sFr = String(resultOf(e[slotsAt[1]]));
    const disc = e.slice(slotsAt[0] + 1, slotsAt[1]);
    if (
      disc.some(
        (x) =>
          !["getSignaturesForAddress", "getTransaction", "getBlock"].includes(
            x.method
          )
      )
    )
      f.push(`${r.runId}: discovery pass methods`);
    if (e.slice(0, slotsAt[1]).some((x) => x.method === "getAccountInfo"))
      f.push(`${r.runId}: getAccountInfo before discovery ended`);
    for (const x of disc.filter((x) => x.method === "getSignaturesForAddress"))
      if (String((x.params[1] as any).minContextSlot) !== cD)
        f.push(`${r.runId}: discovery minContextSlot`);
    for (const x of disc.filter((x) => x.method === "getBlock")) {
      const cfg = x.params[1] as any;
      if (
        canon(cfg) !==
        canon({
          commitment: "finalized",
          transactionDetails: "signatures",
          rewards: false,
        })
      )
        f.push(`${r.runId}: getBlock params ${JSON.stringify(cfg)}`);
    }
    if (res.passes.discovery.cutoff !== cD)
      f.push(`${r.runId}: RESULT discovery cutoff`);
    const after = e.slice(slotsAt[1] + 1);
    // Frontier reads are identified by position (after Q3, before the first bounded history
    // request), not by their minContextSlot value: on a fast validator s_fr can equal c_F, and
    // the later record/config reads then carry the same value.
    const firstBounded = after.findIndex(
      (x) => x.method === "getSignaturesForAddress"
    );
    const frontierZone =
      firstBounded < 0 ? after : after.slice(0, firstBounded);
    const frontierReads = frontierZone.filter(
      (x) => x.method === "getAccountInfo"
    );
    if (
      frontierReads.length !== res.passes.frontiers.length ||
      frontierZone.some((x) => x.method !== "getAccountInfo")
    )
      f.push(`${r.runId}: frontier reads`);
    if (
      !frontierReads.every(
        (x) => String((x.params[1] as any).minContextSlot) === sFr
      )
    )
      f.push(`${r.runId}: frontier minContextSlot`);
    const recordConfigReads =
      firstBounded < 0
        ? []
        : after
            .slice(firstBounded)
            .filter((x) => x.method === "getAccountInfo");
    res.passes.frontiers.forEach((p: any, i: number) => {
      const fe = frontierReads[i];
      if (fe === undefined) return;
      const cF = /"context":\{[^{}]*"slot":(\d+)/.exec(
        String(fe.clientBody)
      )?.[1];
      if (p.minContextSlot !== sFr || p.contextSlot !== cF)
        f.push(`${r.runId}: RESULT frontier context`);
      const bounded = after.filter(
        (x) => x.method === "getSignaturesForAddress"
      );
      if (
        !bounded.every(
          (x) => String((x.params[1] as any).minContextSlot) === cF
        )
      )
        f.push(`${r.runId}: bounded minContextSlot`);
      if (res.passes.bounded[i].cutoff !== cF)
        f.push(`${r.runId}: RESULT bounded cutoff`);
      if (
        recordConfigReads.length === 0 ||
        !recordConfigReads.every(
          (x) => String((x.params[1] as any).minContextSlot) === cF
        )
      )
        f.push(`${r.runId}: record/config minContextSlot`);
    });
    return f;
  }

  function w1Checks(w1: RrpRecord): string[] {
    const f: string[] = [];
    const e = rrpEntries(w1);
    const t = e.filter(
      (x) => x.method === "getTransaction" && x.params[0] === d1Sig
    );
    if (t.length !== 1) return [`W1-2: ${t.length} requests for D1`];
    const tt = t[0];
    const up = JSON.parse(String(tt.upstreamBody));
    if (
      !(
        tt.action === "RESPONSE_REWRITTEN" &&
        tt.upstreamStatus === 200 &&
        up.result !== null &&
        JSON.parse(String(tt.clientBody)).result === null
      )
    )
      f.push("W1-1");
    if (e[e.length - 1] !== tt)
      f.push("W1-2: t is not the interval's last entry");
    const sfa = e.filter((x) => x.method === "getSignaturesForAddress");
    if (
      !(
        e[0].method === "getGenesisHash" &&
        e[1].method === "getSlot" &&
        sfa.length > 0 &&
        e.indexOf(sfa[0]) < e.indexOf(tt) &&
        (resultOf(sfa[0]) as any[]).some((s) => s.signature === d1Sig)
      )
    )
      f.push("W1-2: order before t");
    if (w1.ipc.some((m) => m.kind === "RPC_FAIL")) f.push("W1-3: RPC_FAIL");
    if (
      e.some(
        (x) =>
          x !== tt &&
          !(
            x.action === "FORWARDED" &&
            x.upstreamStatus === 200 &&
            JSON.parse(String(x.clientBody)).result !== undefined
          )
      )
    )
      f.push("W1-3: other entry not forwarded");
    const c2p = w1.ipc.filter((m) => m.dir === "C2P");
    const replyIdx = w1.ipc.findIndex(
      (m) => m.kind === "RPC_REPLY" && m.message.body === tt.clientBody
    );
    const nextChild = w1.ipc.slice(replyIdx + 1).find((m) => m.dir === "C2P");
    const k = e.indexOf(tt) + 1;
    const term = c2p[c2p.length - 1];
    const logs =
      term.kind === "REFUSAL"
        ? JSON.parse(String(term.message.json)).logs
        : null;
    if (
      !(
        nextChild !== undefined &&
        nextChild.kind === "REFUSAL" &&
        nextChild.message.cause === "HISTORY_INCOMPLETE" &&
        String(nextChild.message.detail).includes(d1Sig) &&
        String(nextChild.message.detail).includes(`ordinal=${k}`) &&
        logs !== null &&
        logs.callLog[logs.callLog.length - 1].ordinal === k &&
        logs.callLog[logs.callLog.length - 1].method === "getTransaction" &&
        !logs.ingressLog.some((r: any) => r.ordinal === k) &&
        !Object.keys(logs.witnessCounts).some((x) => x.startsWith("CS-INV|"))
      )
    )
      f.push(`W1-4 ${JSON.stringify(nextChild?.message).slice(0, 300)}`);
    const r1e = rrpEntries(rcv1).filter(
      (x) => x.method === "getTransaction" && x.params[0] === d1Sig
    );
    if (
      !(
        r1e.length > 0 &&
        r1e[0].action === "FORWARDED" &&
        JSON.parse(String(r1e[0].clientBody)).result !== null &&
        !rcv1.ipc.some((m) => m.kind === "RPC_FAIL") &&
        rcv1.cls === "PROTOCOL_RESULT"
      )
    )
      f.push("W1-5");
    return f;
  }

  function w2Checks(w2: RrpRecord): string[] {
    const f: string[] = [];
    if (w2.cls !== "PROTOCOL_RESULT") return [`RCV-W2 class ${w2.cls}`];
    const res = JSON.parse(String(w2.resultJson));
    if (res.owned.length !== 0) f.push("RCV-W2 returned an owned note");
    const rep = res.replays.find((x: any) => x.shardId === "1");
    if (
      rep === undefined ||
      rep.insertions[0]?.commitment !== d1Core.outputCommitments[0].toString()
    )
      f.push("RCV-W2 replay leaf 0");
    if (
      !Object.keys(res.logs.witnessCounts).some((x) => x.startsWith("CS-SCAN|"))
    )
      f.push("RCV-W2 CS-SCAN did not run");
    if (w2.ipc.some((m) => m.kind === "RPC_FAIL"))
      f.push("RCV-W2 RPC_FAIL in interval");
    const recAddr = address.record(d1Core.ephemeralPublic).toBase58();
    const recE = rrpEntries(w2).filter(
      (x) => x.method === "getAccountInfo" && x.params[0] === recAddr
    );
    const deliv = recE.find(
      (x) => x.action === "RESPONSE_REWRITTEN" && x.fault === "RCV-W2-record"
    );
    const replyIdx =
      deliv === undefined
        ? -1
        : w2.ipc.findIndex(
            (m) => m.kind === "RPC_REPLY" && m.message.body === deliv.clientBody
          );
    const resultIdx = w2.ipc.findIndex((m) => m.kind === "RESULT");
    if (
      !(
        deliv !== undefined &&
        deliv.clientBody === deliv.rewrittenBody &&
        replyIdx >= 0 &&
        replyIdx < resultIdx
      )
    )
      f.push("RCV-W2 delivery rule");
    const fired = tap.faults
      .filter((x) => x.scopeRunId === "RCV-W2")
      .map((x) => x.fired);
    if (fired.some((n) => n < 1)) f.push("RCV-W2 a fault never fired");
    return f;
  }

  function nb1Checks(): string[] {
    const f: string[] = [];
    const a = NB_RRPS["NB-1a"];
    const b = NB_RRPS["NB-1b"];
    if (
      a.terminal?.kind !== "REFUSAL" ||
      a.terminal?.cause !== "UNSAFE_INTEGER"
    )
      f.push(`NB-1a terminal ${JSON.stringify(a.terminal).slice(0, 200)}`);
    else {
      const logs = JSON.parse(String(a.terminal.json)).logs;
      const last = logs.ingressLog[logs.ingressLog.length - 1];
      if (
        !(
          last.ingressId === "I-LAMP" &&
          last.verdict === "REFUSED" &&
          last.raw === "9007199254740992"
        )
      )
        f.push("NB-1a ingress");
      const lastSeq = last.seq;
      if (
        logs.witnessEvents.some(
          (w: any) =>
            w.seq > lastSeq &&
            (w.callSiteId === "CS-DEC" || w.callSiteId === "CS-REPLAY")
        )
      )
        f.push("NB-1a CS-DEC/CS-REPLAY after the read");
      const ea = rrpEntries(a);
      if (ea[ea.length - 1].fault !== "NB-1a") f.push("NB-1a later request");
    }
    if (b.cls !== "PROTOCOL_RESULT") f.push(`NB-1b class ${b.cls}`);
    else {
      const res = JSON.parse(String(b.resultJson));
      const ing = res.logs.ingressLog.filter(
        (r: any) => r.ingressId === "I-LAMP" && r.raw === "9007199254740991"
      );
      if (!(ing.length === 1 && ing[0].verdict === "ADMITTED"))
        f.push("NB-1b ingress");
      const fr = res.frontiers.find(
        (x: any) => x.address === hexOf(address.frontier(1n).toBytes())
      );
      if (fr === undefined || fr.snapshot.lamports !== "9007199254740991")
        f.push("NB-1b frontier lamports in RESULT");
      if (
        !(
          res.owned.length === 1 &&
          res.owned[0].opening.commitment ===
            d1Core.outputCommitments[0].toString()
        )
      )
        f.push("NB-1b recovery");
      const after = res.logs.witnessEvents.filter(
        (w: any) => w.seq > ing[0]?.seq
      );
      if (
        !after.some((w: any) => w.callSiteId === "CS-DEC") ||
        !after.some((w: any) => w.callSiteId === "CS-REPLAY")
      )
        f.push("NB-1b CS-DEC/CS-REPLAY after the read");
    }
    return f;
  }

  // ── S2-PROVE, N3, N4 (E-07, E-08) ─────────────────────────────────────────

  step(
    "S2-PROVE — buildS2 over the RCV-1 RESULT; BS-1, BS-2; PV-3; PV-4; prove",
    async () => {
      const f: string[] = [];
      const rIntent: RIntent = {
        label: "S2",
        settle: 2_000_000n,
        recipient: R_SOL.publicKey,
        admit: 0n,
        depositor: null,
        change: 1_000_000n,
        window: { kind: "TAU1", lo: OFFSETS.S2_LO, hi: OFFSETS.S2_HI },
      };
      const resultJson = String(rcv1.resultJson);
      s2 = buildS2(resultJson, rIntent);
      const s2InputSha = sha256Hex(psr1V1JsonOf(s2.input));
      evlog("S2_INPUT", {
        resultSha256: sha256Hex(resultJson),
        ipcResultSha256: rcv1.resultSha256,
        s2InputSha256: s2InputSha,
      });
      if (sha256Hex(resultJson) !== rcv1.resultSha256)
        f.push("buildS2 argument digest");
      // BS-1
      let bs1 = "RETURNED";
      try {
        buildS2(String(rcvW2.resultJson), rIntent);
      } catch (e: unknown) {
        bs1 = String((e as { cause?: unknown }).cause);
      }
      if (bs1 !== "NO_RECOVERED_NOTE") f.push(`BS-1 ${bs1}`);
      // BS-2
      const doctored = JSON.parse(resultJson);
      const rn = BigInt(doctored.owned[0].opening.rNote);
      doctored.owned[0].opening.rNote = ((rn + 1n) % R).toString();
      let bs2 = "REFUSED";
      try {
        const out = buildS2(JSON.stringify(doctored), rIntent);
        bs2 =
          out.input.inputs[0].opening.rNote === (rn + 1n) % R
            ? "REFLECTED"
            : "UNMODIFIED";
      } catch {
        bs2 = "REFUSED";
      }
      if (bs2 === "UNMODIFIED") f.push("BS-2 returned the unmodified input");
      // PV-3
      const res = JSON.parse(resultJson);
      const o = res.owned[0];
      const p = pv1(rcv1, o);
      const pr = pv1Replay(rcv1);
      let pvSiblings: string[] | null = null;
      if (pr.replay !== null) {
        const path_ = psr1V1MembershipPath(
          pr.replay,
          pr.replay.frontier,
          o.leafIndex,
          o.rootIndex
        );
        pvSiblings = path_.siblings.map((s) => s.toString());
        if (path_.root.toString() !== o.root)
          f.push("PV-3: re-derived root differs");
      } else f.push(...pr.failures);
      const fr = (await snapOf(address.frontier(1n)))
        .snapshot as Psr1AccountSnapshot;
      const frD = decodePsr1V1ShardFrontier(PROGRAM_ID, fr);
      const sp = s2.input.inputs[0];
      const pv3 =
        canon(JSON.parse(psr1V1JsonOf(sp.opening))) === canon(o.opening) &&
        sp.leafIndex === o.leafIndex &&
        s2.rootIndex === o.rootIndex &&
        s2.root.toString() === o.root &&
        canon(sp.siblings.map(String)) === canon(o.siblings) &&
        pvSiblings !== null &&
        canon(pvSiblings) === canon(o.siblings) &&
        sp.opening.nullifier.toString() === o.opening.nullifier &&
        frD.ringEntries[s2.rootIndex] === s2.root &&
        p.failures.length === 0;
      if (!pv3) f.push("PV-3");
      evlog("PV-3", { pass: pv3 });
      // PV-4, last: after the RESULT and the S2 input are retained with their digests.
      const pv4 =
        BigInt(o.opening.g0) === 1_000_000n &&
        BigInt(o.opening.tau1) ===
          BigInt(TIMING.D1 && (TIMING.D1 as any).wHi) + 1n &&
        BigInt(o.opening.delta1) === 2_000_000n &&
        BigInt(o.opening.tau2) === 0n &&
        BigInt(o.opening.delta2) === 0n &&
        BigInt(o.opening.dom) === 1n &&
        BigInt(o.opening.own) === OWN_R &&
        o.opening.commitment === d1Core.outputCommitments[0].toString();
      evlog("PV-4", {
        pass: pv4,
        afterSeq: EVLOG.filter((x) => x.type === "S2_INPUT").map((x) => x.seq),
      });
      if (!pv4) f.push("PV-4");
      // Prove S2.
      const assembled = psr1V1AssembleTransitionIntent(s2.input);
      s2Core = prove("S2", constructNewAttempt(assembled.intent));
      s2Transition = {
        accounts: {
          payer: P_R.publicKey,
          destinationShardId: 1n,
          sourceShardIds: [...assembled.sourceShardIds],
          depositor: null,
          recipient: R_SOL.publicKey,
        },
        rootIndices: [s2.rootIndex],
        admitLamports: 0n,
        settleLamports: 2_000_000n,
        lookupTable: ALT,
      };
      s2Args = psr1V1TransitionArgsFromCore(
        s2Core,
        [s2.rootIndex],
        0n,
        2_000_000n
      );
      TIMING.S2 = { wLo: s2Core.wLo.toString(), wHi: s2Core.wHi.toString() };
      writeEvidence("S2-PROVE.json", json({ bs1, bs2, pv3, pv4, s2InputSha }));
      check("AC-10(build)", f.length === 0, f);
    }
  );

  const isolationKeys = () => [
    address.record(s2Core.ephemeralPublic),
    address.marker(s2Args.inputs[0].nullifier),
    R_SOL.publicKey,
  ];
  /**
   * The §7.3 isolation set at finalized. `minCtx` is null before a negative (pre snapshots) and the
   * finalized slot of the negative's own landed transaction after it (§7.4).
   */
  const isolationState = async (minCtx: bigint | null) => {
    const out: Record<string, unknown> = {};
    for (const k of isolationKeys())
      out[k.toBase58()] =
        (await snapOf(k, minCtx)).snapshot === null ? "ABSENT" : "PRESENT";
    for (const k of [
      address.registration(),
      address.frontier(1n),
      address.frontier(2n),
    ]) {
      const s = (await snapOf(k, minCtx)).snapshot as Psr1AccountSnapshot;
      out[k.toBase58()] = `${s.lamports}:${hexOf(s.data)}`;
    }
    return out;
  };

  step(
    "E-07 — N3: preflight rejection, then the identical bytes land before w_lo with 6054 (AC-08)",
    async () => {
      const f: string[] = [];
      const bh = await via("N3 blockhash", () =>
        psr1V1ReadLatestBlockhash(RPC)
      );
      const tx = psrTx(
        P_R.publicKey,
        s2Args,
        s2Transition.accounts,
        bh.blockhash
      );
      signTx(tx, "N3");
      const wire = tx.serialize();
      const iso0 = await isolationState(null);
      const payer0 = (await snapOf(P_R.publicKey, null, "processed")).snapshot!
        .lamports;
      const pre = await sendControl("N3-PRE", wire, false);
      if (!(pre.signature === null && /6054|0x17a6/.test(String(pre.error))))
        f.push(`N3-PRE ${pre.error}`);
      const st = await RPC.getSignatureStatuses([b58(tx.signatures[0])], {
        searchTransactionHistory: true,
      });
      const payer1 = (await snapOf(P_R.publicKey, null, "processed")).snapshot!
        .lamports;
      if (st.value[0] !== null || payer0 !== payer1)
        f.push("N3-PRE status or payer");
      const preF = await lamportsOf([P_R.publicKey]);
      const skip = await sendControl("N3-SKIP", wire, true);
      expect(skip.signature, `N3-SKIP transport: ${skip.error}`).to.be.a(
        "string"
      );
      await awaitFinalized(skip.signature as string, "N3-SKIP");
      n3Out = (await outcomeOf(
        skip.signature as string
      )) as Psr1V1TransactionRead;
      const n3Entries = tap.entries.filter(
        (e) => e.label === "N3-PRE" || e.label === "N3-SKIP"
      );
      if (
        n3Entries.length !== 2 ||
        n3Entries[0].send!.wireSha256 !== n3Entries[1].send!.wireSha256
      )
        f.push("N3 wires differ");
      if (n3Out.errJson !== OK_6054) f.push(`N3-SKIP err ${n3Out.errJson}`);
      if (!(n3Out.slot < s2Core.wLo))
        f.push(`N3-SKIP slot ${n3Out.slot} not < w_lo ${s2Core.wLo}`);
      TIMING.N3 = { slot: n3Out.slot.toString(), s2wLo: s2Core.wLo.toString() };
      const postF = await lamportsOf([P_R.publicKey], "finalized", n3Out.slot);
      accounting(
        "N3-SKIP",
        n3Out,
        preF,
        postF,
        new Map([[P_R.publicKey.toBase58(), -n3Out.fee]])
      );
      // N3-PRE landed nothing; the post read follows N3-SKIP, the only landed N3 transaction.
      const iso1 = await isolationState(n3Out.slot);
      if (canon(iso0) !== canon(iso1)) f.push("N3 isolation changed");
      f.push(...readbackCheck("N3-SKIP", n3Out, wire));
      LANDED.push({
        label: "N3-SKIP",
        signature: skip.signature as string,
        kind: "CONTROL",
      });
      measure("N3-SKIP", n3Out, wire);
      writeEvidence(
        "E-07.json",
        json({
          pre,
          skip,
          err: n3Out.errJson,
          slot: n3Out.slot,
          wLo: s2Core.wLo,
          iso0,
          iso1,
        })
      );
      check("AC-08", f.length === 0, f);
    }
  );

  step(
    "E-08 — N4: commitment + 1 after w_lo; 6035; isolation unchanged (AC-09)",
    async () => {
      const f: string[] = [];
      await waitForSlot(s2Core.wLo, "processed", "N4 w_lo");
      const out0 = s2Args.outputs[0];
      const n4Args = {
        ...s2Args,
        outputs: [{ ...out0, commitment: (out0.commitment + 1n) % R }],
      };
      const bh = await via("N4 blockhash", () =>
        psr1V1ReadLatestBlockhash(RPC)
      );
      const tx = psrTx(
        P_R.publicKey,
        n4Args,
        s2Transition.accounts,
        bh.blockhash
      );
      signTx(tx, "N4");
      const wire = tx.serialize();
      const iso0 = await isolationState(null);
      const pre = await lamportsOf([P_R.publicKey]);
      const s = await sendControl("N4", wire, true);
      expect(s.signature, `N4 transport: ${s.error}`).to.be.a("string");
      await awaitFinalized(s.signature as string, "N4");
      const o = (await outcomeOf(
        s.signature as string
      )) as Psr1V1TransactionRead;
      if (o.errJson !== OK_6035) f.push(`N4 err ${o.errJson}`);
      const post = await lamportsOf([P_R.publicKey], "finalized", o.slot);
      accounting(
        "N4",
        o,
        pre,
        post,
        new Map([[P_R.publicKey.toBase58(), -o.fee]])
      );
      const iso1 = await isolationState(o.slot);
      if (canon(iso0) !== canon(iso1)) f.push("N4 isolation changed");
      f.push(...readbackCheck("N4", o, wire));
      LANDED.push({
        label: "N4",
        signature: s.signature as string,
        kind: "CONTROL",
      });
      measure("N4", o, wire);
      check("AC-09", f.length === 0, f);
    }
  );

  // ── E-09 / AC-10: S2 and RCV-2 ────────────────────────────────────────────

  step(
    "E-09 — S2 accepted with change; RCV-2 recovers the change at leaf 1 (AC-10)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const watch = [R_SOL.publicKey, P_R.publicKey, address.registration()];
      const pre = await lamportsOf(watch);
      const r = await via("S2 submitNew", () =>
        j.submitNew({
          intentId: "S2",
          core: s2Core,
          transition: s2Transition,
          simulateFirst: true,
          preflight: true,
        })
      );
      expect(r.send.outcome, `S2: ${r.send.error}`).to.equal(
        "TRANSPORT_ACCEPTED"
      );
      s2Sig = r.signature;
      await awaitFinalized(s2Sig, "S2");
      const o = (await outcomeOf(s2Sig)) as Psr1V1TransactionRead;
      const post = await lamportsOf(watch, "finalized", o.slot);
      expect(o.errJson, "S2 succeeds").to.equal("null");
      const rc = await via("S2 reconcile", () =>
        j.reconcile({ intentId: "S2" })
      );
      if (rc.decision !== "ACCEPTED") f.push(`S2 reconcile ${rc.decision}`);
      if (o.slot < s2Core.wLo || o.slot > s2Core.wHi)
        f.push("S2 slot outside window");
      const nf = s2Args.inputs[0].nullifier;
      if (nf !== s2.nullifier) f.push("S2 nullifier is not the recovered one");
      const regS = (await snapOf(address.registration(), o.slot))
        .snapshot as Psr1AccountSnapshot;
      if (
        decodePsr1V1DomainRegistration(PROGRAM_ID, regS).liability !==
          1_000_000n ||
        regS.lamports - rent(58) !== 1_000_000n
      )
        f.push("liability");
      const mk = (await snapOf(address.marker(nf), o.slot)).snapshot;
      if (
        mk === null ||
        mk.data.length !== 8 ||
        mk.lamports !== rent(8) ||
        decodePsr1V1NullifierMarker(PROGRAM_ID, mk) !== true
      )
        f.push("marker");
      const rec = (await snapOf(address.record(s2Core.ephemeralPublic), o.slot))
        .snapshot;
      if (rec === null || rec.data.length !== 244) f.push("record");
      const tree = new Psr1V1CommitmentTree();
      tree.append(d1Core.outputCommitments[0]);
      tree.append(s2Core.outputCommitments[0]);
      const fr = decodePsr1V1ShardFrontier(
        PROGRAM_ID,
        (await snapOf(address.frontier(1n), o.slot))
          .snapshot as Psr1AccountSnapshot
      );
      if (fr.nextAppendIndex !== 2 || fr.ringEntries[1] !== tree.root())
        f.push("frontier(1)");
      const rsol = post.get(R_SOL.publicKey.toBase58())!;
      if (rsol < rent(0)) f.push("R_SOL below rent(0)");
      accounting(
        "S2",
        o,
        pre,
        post,
        new Map([
          [R_SOL.publicKey.toBase58(), 2_000_000n],
          [P_R.publicKey.toBase58(), -(o.fee + rent(244) + rent(8))],
        ])
      );
      f.push(
        ...lookupCheck(
          "S2",
          o,
          [address.frontier(1n), address.registration()],
          [address.config(), SYSTEM]
        )
      );
      const inner = innerMultiset(o);
      const exp = [
        `CreateAccount(${P_R.publicKey.toBase58()}->${address
          .marker(nf)
          .toBase58()},${rent(8)},8,${PROGRAM_ID.toBase58()})`,
        `CreateAccount(${P_R.publicKey.toBase58()}->${address
          .record(s2Core.ephemeralPublic)
          .toBase58()},${rent(244)},244,${PROGRAM_ID.toBase58()})`,
      ].sort();
      if (canon(inner) !== canon(exp)) f.push(`inner ${inner}`);
      const wire = sentWireOf(s2Sig);
      f.push(...readbackCheck("S2", o, wire));
      const ev = JSON.parse(
        psr1V1JsonOf(psr1V1DecodeAcceptedEvents(o.logMessages))
      );
      if (
        canon(ev) !==
        canon([
          {
            destinationShardId: "1",
            firstLeafIndex: 1,
            insertedCount: 1,
            postRoot: tree.root().toString(),
            admitLamports: "0",
            settleLamports: "2000000",
          },
        ])
      )
        f.push("event");
      // §9.4: simulation against execution (err and the inner multiset, amounts and sizes
      // included); §10: the fee estimate read before the send.
      const sx = simulationVsExecution("S2", "S2-a", o, wire, s2Sig);
      f.push(...sx.failures);
      writeEvidence("E-09_simulation.json", json(sx.record));
      LANDED.push({ label: "S2", signature: s2Sig, kind: "JOURNAL" });
      measure("S2", o, wire, {
        zeroLookupWireLength: zeroLookupLength(wire),
        feeForMessage: sx.feeForMessage,
        simulatedUnits: sx.simulatedUnits,
      });
      // RCV-2
      rcv2 = await runRecipientProcess("RCV-2", SK_R);
      f.push(...channelAudit(rcv2, SK_R).map((x) => `RCV-2 ${x}`));
      if (rcv2.cls !== "PROTOCOL_RESULT") f.push(`RCV-2 class ${rcv2.cls}`);
      else {
        const res = JSON.parse(String(rcv2.resultJson));
        const change = res.owned.find(
          (x: any) =>
            x.opening.commitment === s2Core.outputCommitments[0].toString()
        );
        if (
          change === undefined ||
          change.leafIndex !== 1 ||
          change.shardId !== "1" ||
          change.rootIndex !== 1
        )
          f.push("RCV-2 change position");
        else {
          const p = pv1(rcv2, change);
          f.push(...p.failures.map((x) => `RCV-2 ${x}`));
          if (p.typed !== null)
            f.push(...pv2(p.typed, change).map((x) => `RCV-2 ${x}`));
        }
        f.push(...passesCheck(rcv2, res));
      }
      check("AC-10", f.length === 0, f);
    }
  );

  // ── E-06 / AC-07: replay and §9.3 non-vacuity ─────────────────────────────

  step(
    "E-06 — shard-1 replay from finalized history; §9.3 truncation and swap refuse (AC-07)",
    async () => {
      const f: string[] = [];
      const obs = await via("E-06 observe shard 1", () =>
        psr1V1ObserveShard(RPC, binding, 1n)
      );
      if (
        canon(obs.replay.insertions.map((i) => i.commitment.toString())) !==
        canon([
          d1Core.outputCommitments[0].toString(),
          s2Core.outputCommitments[0].toString(),
        ])
      )
        f.push("insertions");
      const txs = obs.history.transactions;
      const lay = obs.history.layout;
      const frontier = { ...obs.frontier, contextSlot: obs.contextSlot };
      const truncated = txs.map((t, i) => ({
        ...t,
        accountKeys: t.accountKeys.slice(0, lay[i].staticCount),
      }));
      const swapped = txs.map((t, i) => {
        const s = lay[i].staticCount;
        const w = t.accountKeys.slice(s, s + lay[i].loadedWritableCount);
        const r = t.accountKeys.slice(s + lay[i].loadedWritableCount);
        return {
          ...t,
          accountKeys: [...t.accountKeys.slice(0, s), ...r, ...w],
        };
      });
      const causeOf = (txsX: Psr1ObservedTransaction[]) => {
        try {
          psr1V1ReplayShard({
            programId: PROGRAM_ID.toBytes(),
            shardId: 1n,
            transactions: txsX,
            frontier,
          });
          return "RETURNED";
        } catch (e: unknown) {
          return e instanceof Psr1HistoryRefusal
            ? e.cause
            : `OTHER:${(e as Error).message}`;
        }
      };
      const tc = causeOf(truncated);
      const sc = causeOf(swapped);
      if (tc !== "OBSERVATION_SCHEMA") f.push(`truncation ${tc}`);
      if (sc !== "INSERTION_COUNT_MISMATCH" && sc !== "RING_MISMATCH")
        f.push(`swap ${sc}`);
      const fsigs = await RPC.getSignaturesForAddress(
        address.frontier(1n),
        {},
        "finalized"
      );
      const observation = {
        frontierListsAltLoadedTransitions: [d1Sig, s2Sig].map((s) =>
          fsigs.some((x) => x.signature === s)
        ),
      };
      writeEvidence(
        "E-06.json",
        json({
          truncation: tc,
          swap: sc,
          blockIndex: txs.map((t) => [t.slot, t.blockIndex]),
          observation,
        })
      );
      check("AC-07", f.length === 0, { f, observation });
    }
  );

  // ── V-1, V-2 (E-16, E-17) from the RCV-2 RESULT ───────────────────────────

  step(
    "E-16 — V-1 rent state: 400,000 < rent(0) to never-funded R2_SOL fails at runtime (AC-17)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      expect(400_000n < rent(0), "precondition 400,000 < rent(0)").to.equal(
        true
      );
      const now = await slotOf("processed");
      const b = buildS2(String(rcv2.resultJson), {
        label: "V-1",
        settle: 400_000n,
        recipient: R2_SOL.publicKey,
        admit: 0n,
        depositor: null,
        change: 600_000n,
        window: { kind: "ABS", wLo: now, wHi: now + OFFSETS.SPEND_WINDOW },
      });
      const asm = psr1V1AssembleTransitionIntent(b.input);
      const core = prove("V-1", constructNewAttempt(asm.intent));
      const transition: Psr1V1TransitionInputs = {
        accounts: {
          payer: P_R.publicKey,
          destinationShardId: 1n,
          sourceShardIds: [...asm.sourceShardIds],
          depositor: null,
          recipient: R2_SOL.publicKey,
        },
        rootIndices: [b.rootIndex],
        admitLamports: 0n,
        settleLamports: 400_000n,
        lookupTable: ALT,
      };
      const regBefore = (await snapOf(address.registration()))
        .snapshot as Psr1AccountSnapshot;
      const frBefore = (await snapOf(address.frontier(1n)))
        .snapshot as Psr1AccountSnapshot;
      const pre = await lamportsOf([P_R.publicKey]);
      const r = await via("V-1 submitNew", () =>
        j.submitNew({
          intentId: "V1",
          core,
          transition,
          simulateFirst: false,
          preflight: false,
        })
      );
      expect(r.send.outcome, `V-1 transport: ${r.send.error}`).to.equal(
        "TRANSPORT_ACCEPTED"
      );
      await awaitFinalized(r.signature, "V-1");
      const o = (await outcomeOf(r.signature)) as Psr1V1TransactionRead;
      const post = await lamportsOf([P_R.publicKey], "finalized", o.slot);
      if (o.errJson === "null") throw new Error("STOP: V-1 accepted");
      accounting(
        "V-1",
        o,
        pre,
        post,
        new Map([[P_R.publicKey.toBase58(), -o.fee]])
      );
      // §7.4/§9.6 post state, each bounded at V-1's own finalized slot.
      if ((await snapOf(R2_SOL.publicKey, o.slot)).snapshot !== null)
        f.push("R2_SOL exists");
      if ((await snapOf(address.marker(b.nullifier), o.slot)).snapshot !== null)
        f.push("change-NF marker exists");
      if (
        (await snapOf(address.record(core.ephemeralPublic), o.slot))
          .snapshot !== null
      )
        f.push("V-1 record exists");
      const regAfter = (await snapOf(address.registration(), o.slot))
        .snapshot as Psr1AccountSnapshot;
      const frAfter = (await snapOf(address.frontier(1n), o.slot))
        .snapshot as Psr1AccountSnapshot;
      if (
        canon(JSON.parse(psr1V1JsonOf(regBefore))) !==
        canon(JSON.parse(psr1V1JsonOf(regAfter)))
      )
        f.push("registration changed");
      if (
        canon(JSON.parse(psr1V1JsonOf(frBefore))) !==
        canon(JSON.parse(psr1V1JsonOf(frAfter)))
      )
        f.push("frontier(1) changed");
      await via("V-1 abandon", () => j.abandon({ intentId: "V1" }));
      LANDED.push({ label: "V-1", signature: r.signature, kind: "JOURNAL" });
      measure("V-1", o, sentWireOf(r.signature));
      writeEvidence("E-16.json", json({ err: o.errJson, fee: o.fee }));
      check("AC-17", f.length === 0, { f, err: o.errJson });
    }
  );

  step(
    "E-17 — V-2: consume the change, admit 100,000, settle 1,100,000 to recipient = payer (AC-18)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const now = await slotOf("processed");
      const b = buildS2(String(rcv2.resultJson), {
        label: "V-2",
        settle: 1_100_000n,
        recipient: P_R.publicKey,
        admit: 100_000n,
        depositor: C.publicKey,
        change: null,
        window: { kind: "ABS", wLo: now, wHi: now + OFFSETS.SPEND_WINDOW },
      });
      const asm = psr1V1AssembleTransitionIntent(b.input);
      const core = prove("V-2", constructNewAttempt(asm.intent));
      const transition: Psr1V1TransitionInputs = {
        accounts: {
          payer: P_R.publicKey,
          destinationShardId: 1n,
          sourceShardIds: [...asm.sourceShardIds],
          depositor: C.publicKey,
          recipient: P_R.publicKey,
        },
        rootIndices: [b.rootIndex],
        admitLamports: 100_000n,
        settleLamports: 1_100_000n,
        lookupTable: ALT,
      };
      const frBefore = (await snapOf(address.frontier(1n)))
        .snapshot as Psr1AccountSnapshot;
      const pre = await lamportsOf([P_R.publicKey, C.publicKey]);
      const r = await via("V-2 submitNew", () =>
        j.submitNew({
          intentId: "V2",
          core,
          transition,
          simulateFirst: false,
          preflight: true,
        })
      );
      expect(r.send.outcome, `V-2: ${r.send.error}`).to.equal(
        "TRANSPORT_ACCEPTED"
      );
      await awaitFinalized(r.signature, "V-2");
      const o = (await outcomeOf(r.signature)) as Psr1V1TransactionRead;
      const post = await lamportsOf(
        [P_R.publicKey, C.publicKey],
        "finalized",
        o.slot
      );
      if (o.errJson !== "null") f.push(`V-2 err ${o.errJson}`);
      accounting(
        "V-2",
        o,
        pre,
        post,
        new Map([
          [C.publicKey.toBase58(), -100_000n],
          [P_R.publicKey.toBase58(), 1_100_000n - o.fee - rent(52) - rent(8)],
        ])
      );
      const regS = (await snapOf(address.registration(), o.slot))
        .snapshot as Psr1AccountSnapshot;
      if (
        decodePsr1V1DomainRegistration(PROGRAM_ID, regS).liability !== 0n ||
        regS.lamports - rent(58) !== 0n
      )
        f.push("liability not 0");
      const mk = (await snapOf(address.marker(b.nullifier), o.slot)).snapshot;
      if (mk === null || mk.data.length !== 8) f.push("change-NF marker");
      const rec = (await snapOf(address.record(core.ephemeralPublic), o.slot))
        .snapshot;
      if (rec === null || rec.data.length !== 52)
        f.push(`V-2 record ${rec === null ? "absent" : rec.data.length}`);
      const frAfter = (await snapOf(address.frontier(1n), o.slot))
        .snapshot as Psr1AccountSnapshot;
      if (hexOf(frBefore.data) !== hexOf(frAfter.data))
        f.push("frontier(1) changed");
      if (o.logMessages.some((l) => /UnbalancedInstruction/.test(l)))
        f.push("UnbalancedInstruction");
      const rc = await via("V-2 reconcile", () =>
        j.reconcile({ intentId: "V2" })
      );
      if (rc.decision !== "ACCEPTED") f.push(`V-2 reconcile ${rc.decision}`);
      LANDED.push({ label: "V-2", signature: r.signature, kind: "JOURNAL" });
      measure("V-2", o, sentWireOf(r.signature));
      check("AC-18", f.length === 0, f);
    }
  );

  // ── RT-1, RT-2, RT-3 (E-12, E-13, E-14), with the §8.3 assertions ─────────

  /** §8.3 for a request that was refused or decided UNRESOLVED / ORIGINAL_ACCEPTED. */
  const noPermission = (
    iv: Interval,
    candidateE: bigint,
    tipVersionBefore: number,
    tipVersionAfter: number,
    accepted = false
  ): string[] => {
    const f: string[] = [];
    const methods = tapIn(iv).map((e) => e.method);
    if (
      methods.some(
        (m) => !["getGenesisHash", "getSlot", "getAccountInfo"].includes(m)
      )
    )
      f.push(`methods ${methods}`);
    if (iv.signEnd !== iv.signStart) f.push("sign log not empty");
    const evs = (JOURNAL as Psr1V1Journal)
      .events()
      .slice(iv.evStart, iv.evEnd)
      .map((e) => e.type);
    const four = [
      "REPLACEMENT_REQUESTED",
      "CLUSTER_ASSERTED",
      "ZIR_OBSERVED",
      "GATE_DECIDED",
    ];
    const okEvents = accepted
      ? canon(evs) === canon([...four, "F15_OBSERVE_ACCEPTANCE"])
      : canon(evs) === canon(four) ||
        (evs.length === 1 && evs[0] === "REFUSED");
    if (!okEvents) f.push(`events ${evs}`);
    if (tipVersionAfter !== tipVersionBefore + (accepted ? 1 : 0))
      f.push(`tip version ${tipVersionBefore}→${tipVersionAfter}`);
    const e = candidateE.toString();
    if (
      SIGN_LOG.some((s) => s.E === e) ||
      tap.entries.some((t) => t.send !== null && t.send.E === e)
    )
      f.push("candidate E appears");
    return f;
  };
  const gateDecisions: { label: string; input: unknown; decision: unknown }[] =
    [];
  const lastGate = (iv: Interval) => {
    const evs = (JOURNAL as Psr1V1Journal).events().slice(iv.evStart, iv.evEnd);
    const zir =
      evs.find((e) => e.type === "ZIR_OBSERVED") ??
      evs.find((e) => e.type === "REFUSED");
    const dec = evs.find((e) => e.type === "GATE_DECIDED");
    return {
      input: zir === undefined ? null : (zir.data.gateInput as any),
      decision: dec === undefined ? null : dec.data,
    };
  };

  step(
    "E-12 — RT-1: first response lost after forwarding; the early request is UNRESOLVED (AC-13)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const s0 = await slotOf("processed");
      const d5 = prove(
        "D5",
        constructNewAttempt(
          depositIntent(
            2n,
            1_000_000n,
            { g0: 1_000_000n, ...NO_KNOTS },
            s0,
            s0 + OFFSETS.D5_WINDOW
          )
        )
      );
      const d5p = prove(
        "D5-prime",
        constructNewAttempt(
          depositIntent(
            2n,
            1_000_000n,
            { g0: 1_000_000n, ...NO_KNOTS },
            s0,
            s0 + OFFSETS.D5_WINDOW
          )
        )
      );
      expect(d5.ephemeralPublic).to.not.equal(d5p.ephemeralPublic);
      const watch = [C.publicKey, address.registration()];
      const pre = await lamportsOf(watch);
      tap.arm({
        id: "RT-1 LOST",
        method: "sendTransaction",
        action: "RESPONSE_LOST_AFTER_FORWARD",
      });
      const r2 = await via("RT-1 step 2", () =>
        j.submitNew({
          intentId: "RT1",
          core: d5,
          transition: depositInputs(2n, 1_000_000n),
          preflight: true,
        })
      );
      const iv2 = lastInterval();
      const e1 = j.envelope("RT1", "RT1-a", 0)!;
      const sends2 = tapIn(iv2).filter((e) => e.method === "sendTransaction");
      if (
        !(
          r2.send.outcome === "RPC_ERROR" &&
          sends2.length === 1 &&
          sends2[0].action === "RESPONSE_LOST_AFTER_FORWARD" &&
          JSON.parse(String(sends2[0].upstreamBody)).result ===
            e1.firstSignature
        )
      )
        f.push("step 2");
      if (j.publishedRecord("RT1", "RT1-a")!.recordVersion !== 2)
        f.push("step 2 version");
      const st3 = await RPC.getSignatureStatuses([e1.firstSignature]);
      const step3 =
        st3.value[0] === null ? null : st3.value[0].confirmationStatus;
      const v4 = j.publishedRecord("RT1", "RT1-a")!.recordVersion;
      const q4 = await via("RT-1 step 4", () =>
        j.requestZeroInputReplacement({
          intentId: "RT1",
          candidate: { attemptId: "RT1-b", core: d5p },
        })
      );
      const iv4 = lastInterval();
      const g4 = lastGate(iv4);
      gateDecisions.push({ label: "RT-1 step 4", ...g4 });
      if (
        !(
          q4.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" &&
          canon(q4.reasons) === canon(["WINDOW_NOT_CLOSED"])
        )
      )
        f.push(`step 4 ${q4.decision} ${q4.reasons}`);
      if (g4.input?.publicationAccount?.state?.exists !== false)
        f.push("step 4: a finalized record was observed (TRACE, RD-3)");
      else if (
        !(
          BigInt(g4.input.publicationAccount.contextSlot) >=
            BigInt(g4.input.finalizedSlot.slot) &&
          BigInt(g4.input.finalizedSlot.slot) <= d5.wHi
        )
      )
        f.push("step 4 slots");
      f.push(
        ...noPermission(
          iv4,
          d5p.ephemeralPublic,
          v4,
          j.publishedRecord("RT1", "RT1-a")!.recordVersion
        ).map((x) => `§8.3 ${x}`)
      );
      const signBefore = SIGN_LOG.length;
      await via("RT-1 step 5", () =>
        j.retransmitIdentical({
          intentId: "RT1",
          attemptId: "RT1-a",
          envelopeIndex: 0,
        })
      );
      const iv5 = lastInterval();
      const s5 = tapIn(iv5).filter((e) => e.method === "sendTransaction");
      if (
        !(
          s5.length === 1 &&
          s5[0].action === "FORWARDED" &&
          psr1V1ClassifyEnvelope(e1.wire, fromHex(s5[0].send!.wireHex)) ===
            "IDENTICAL" &&
          SIGN_LOG.length === signBefore
        )
      )
        f.push("step 5");
      await awaitFinalized(e1.firstSignature, "RT-1 E1");
      const q6 = await via("RT-1 step 6", () =>
        j.reconcile({ intentId: "RT1" })
      );
      if (
        q6.decision !== "ORIGINAL_ACCEPTED" ||
        j.chainState("RT1")!.closure !== "C-ACC"
      )
        f.push("step 6");
      gateDecisions.push({ label: "RT-1 step 6", ...lastGate(lastInterval()) });
      const o = (await outcomeOf(e1.firstSignature)) as Psr1V1TransactionRead;
      const post = await lamportsOf(watch, "finalized", o.slot);
      accounting(
        "RT-1",
        o,
        pre,
        post,
        new Map([
          [C.publicKey.toBase58(), -1_000_000n],
          [address.registration().toBase58(), 1_000_000n],
        ])
      );
      const sendsAll = tap.entries
        .slice(iv2.tapStart, iv5.tapEnd)
        .filter((e) => e.method === "sendTransaction" && e.origin === "RUNNER");
      if (
        canon(sendsAll.map((e) => [e.send!.firstSignature, e.action])) !==
        canon([
          [e1.firstSignature, "RESPONSE_LOST_AFTER_FORWARD"],
          [e1.firstSignature, "FORWARDED"],
        ])
      )
        f.push("interval sends");
      // §8.4: D5's record exists; read bounded at E1's finalized slot (§7.4).
      if (
        (await snapOf(address.record(d5.ephemeralPublic), o.slot)).snapshot ===
        null
      )
        f.push("D5 record absent");
      LANDED.push({
        label: "RT-1 E1",
        signature: e1.firstSignature,
        kind: "JOURNAL",
      });
      measure("RT-1 E1", o, e1.wire);
      rt3.d5p = d5p.ephemeralPublic;
      writeEvidence("E-12.json", json({ step3, q4, q6 }));
      check("AC-13", f.length === 0, f);
    }
  );

  step(
    "E-13 — RT-2: dropped, blockhash expired, still UNRESOLVED; the bypass is closed; refresh lands (AC-14)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const s0 = await slotOf("processed");
      const d6 = prove(
        "D6",
        constructNewAttempt(
          depositIntent(
            2n,
            1_000_000n,
            { g0: 1_000_000n, ...NO_KNOTS },
            s0,
            s0 + OFFSETS.D6_WINDOW
          )
        )
      );
      const d6p = prove(
        "D6-prime",
        constructNewAttempt(
          depositIntent(
            2n,
            1_000_000n,
            { g0: 1_000_000n, ...NO_KNOTS },
            s0,
            s0 + OFFSETS.D6_WINDOW
          )
        )
      );
      const watch = [C.publicKey, address.registration()];
      const pre = await lamportsOf(watch);
      tap.arm({
        id: "RT-2 DROPPED",
        method: "sendTransaction",
        action: "DROPPED_BEFORE_FORWARD",
      });
      const r1 = await via("RT-2 step 1", () =>
        j.submitNew({
          intentId: "RT2",
          core: d6,
          transition: depositInputs(2n, 1_000_000n),
          preflight: true,
        })
      );
      const iv1 = lastInterval();
      const e1 = j.envelope("RT2", "RT2-a", 0)!;
      if (
        !(
          r1.send.outcome === "RPC_ERROR" &&
          tapIn(iv1)
            .filter((e) => e.method === "sendTransaction")
            .every(
              (e) =>
                e.action === "DROPPED_BEFORE_FORWARD" && e.upstreamBody === null
            )
        )
      )
        f.push("step 1");
      // step 2: block-height expiry
      const t0 = Date.now();
      let bh = 0n;
      for (;;) {
        bh = await via("RT-2 block height", () =>
          psr1V1ReadBlockHeight(RPC, "confirmed")
        );
        if (bh > e1.lastValidBlockHeight) break;
        await sleep(1000);
      }
      const valid = await RPC.isBlockhashValid(e1.recentBlockhash, {
        commitment: "confirmed",
      });
      if (valid.value !== false) f.push("step 2 isBlockhashValid");
      TIMING.RT2 = {
        lastValidBlockHeight: e1.lastValidBlockHeight.toString(),
        observedBlockHeight: bh.toString(),
        elapsedMs: Date.now() - t0,
      };
      // step 3
      const r3 = await via("RT-2 step 3", () =>
        j.retransmitIdentical({
          intentId: "RT2",
          attemptId: "RT2-a",
          envelopeIndex: 0,
        })
      );
      const iv3 = lastInterval();
      const s3 = tapIn(iv3).filter((e) => e.method === "sendTransaction");
      if (
        !(
          s3.length === 1 &&
          s3[0].action === "FORWARDED" &&
          psr1V1ClassifyEnvelope(e1.wire, fromHex(s3[0].send!.wireHex)) ===
            "IDENTICAL" &&
          r3.send.outcome !== "TRANSPORT_ACCEPTED"
        )
      )
        f.push(`step 3 ${r3.send.outcome} ${r3.send.error}`);
      // step 4
      const v4 = j.publishedRecord("RT2", "RT2-a")!.recordVersion;
      const q4 = await via("RT-2 step 4", () =>
        j.requestZeroInputReplacement({
          intentId: "RT2",
          candidate: { attemptId: "RT2-b", core: d6p },
        })
      );
      const iv4 = lastInterval();
      const g4 = lastGate(iv4);
      gateDecisions.push({ label: "RT-2 step 4", ...g4 });
      if (
        !(
          q4.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" &&
          canon(q4.reasons) === canon(["WINDOW_NOT_CLOSED"]) &&
          BigInt(g4.input.finalizedSlot.slot) <= d6.wHi
        )
      )
        f.push(`step 4 ${q4.decision}`);
      f.push(
        ...noPermission(
          iv4,
          d6p.ephemeralPublic,
          v4,
          j.publishedRecord("RT2", "RT2-a")!.recordVersion
        ).map((x) => `§8.3 ${x}`)
      );
      // step 5: the bypass is closed
      RT2_STEP5 = [];
      for (const [label, call, want] of [
        [
          "submitNew RT2-new",
          () =>
            j.submitNew({
              intentId: "RT2-new",
              core: d6p,
              transition: depositInputs(2n, 1_000_000n),
            }),
          "ZERO_INPUT_CHAIN_UNRESOLVED",
        ],
        [
          "submitNew RT2",
          () =>
            j.submitNew({
              intentId: "RT2",
              core: d6p,
              transition: depositInputs(2n, 1_000_000n),
            }),
          "INTENT_ALREADY_HAS_CHAIN",
        ],
        [
          "abandon RT2",
          () => j.abandon({ intentId: "RT2" }),
          "ZERO_INPUT_CHAIN_UNRESOLVED",
        ],
      ] as [string, () => Promise<unknown>, string][]) {
        const vb = j.publishedRecord("RT2", "RT2-a")!.recordVersion;
        const r = await refusedVia(`RT-2 step 5 ${label}`, call);
        const ok =
          r.cause === want &&
          r.iv.tapEnd === r.iv.tapStart &&
          r.iv.signEnd === r.iv.signStart &&
          j.publishedRecord("RT2", "RT2-a")!.recordVersion === vb;
        RT2_STEP5.push({ label, cause: r.cause, ok });
        if (!ok) f.push(`step 5 ${label} ${r.cause}`);
      }
      // step 6: refresh
      const r6 = await via("RT-2 step 6", () => j.refresh({ intentId: "RT2" }));
      const iv6 = lastInterval();
      const s6 = tapIn(iv6).filter((e) => e.method === "sendTransaction");
      const e2 = j.envelope("RT2", "RT2-a", 1)!;
      if (
        !(
          s6.length === 1 &&
          psr1V1ClassifyEnvelope(e1.wire, e2.wire) === "REFRESH" &&
          psr1V1ClassifyEnvelope(e1.wire, fromHex(s6[0].send!.wireHex)) ===
            "REFRESH" &&
          iv6.signEnd - iv6.signStart === 1
        )
      )
        f.push("step 6");
      await awaitFinalized(r6.signature, "RT-2 E2");
      const o = (await outcomeOf(r6.signature)) as Psr1V1TransactionRead;
      if (o.errJson !== "null" || o.slot < d6.wLo || o.slot > d6.wHi)
        f.push("E2 landing");
      // step 7
      const q7 = await via("RT-2 step 7", () =>
        j.reconcile({ intentId: "RT2" })
      );
      gateDecisions.push({ label: "RT-2 step 7", ...lastGate(lastInterval()) });
      if (q7.decision !== "ORIGINAL_ACCEPTED") f.push("step 7");
      const post = await lamportsOf(watch, "finalized", o.slot);
      accounting(
        "RT-2",
        o,
        pre,
        post,
        new Map([
          [C.publicKey.toBase58(), -1_000_000n],
          [address.registration().toBase58(), 1_000_000n],
        ])
      );
      const sendsAll = tap.entries
        .slice(iv1.tapStart, iv6.tapEnd)
        .filter((e) => e.method === "sendTransaction" && e.origin === "RUNNER");
      if (
        canon(sendsAll.map((e) => e.send!.firstSignature)) !==
        canon([e1.firstSignature, e1.firstSignature, e2.firstSignature])
      )
        f.push("interval sends");
      const signs = SIGN_LOG.filter(
        (s) =>
          s.E === d6.ephemeralPublic.toString() ||
          s.E === d6p.ephemeralPublic.toString()
      );
      if (
        signs.length !== 2 ||
        signs.some((s) => s.E !== d6.ephemeralPublic.toString())
      )
        f.push("sign log");
      // §8.5: D6's record exists; read bounded at E2's finalized slot (E1 never landed; §7.4).
      if (
        (await snapOf(address.record(d6.ephemeralPublic), o.slot)).snapshot ===
        null
      )
        f.push("D6 record absent");
      LANDED.push({
        label: "RT-2 E2",
        signature: r6.signature,
        kind: "JOURNAL",
      });
      measure("RT-2 E2", o, e2.wire);
      rt3.d6p = d6p.ephemeralPublic;
      check("AC-14", f.length === 0, f);
    }
  );

  step(
    "E-14 — RT-3: the gate permits a replacement; F-1…F-5; RT3-CTL lands 6055 (AC-15)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const s0 = await slotOf("processed");
      const d3 = prove(
        "D3",
        constructNewAttempt(
          depositIntent(
            2n,
            1_000_000n,
            { g0: 1_000_000n, ...NO_KNOTS },
            s0,
            s0 + OFFSETS.D3_WINDOW
          )
        )
      );
      const d3p = prove(
        "D3-prime",
        constructNewAttempt(
          depositIntent(
            2n,
            1_000_000n,
            { g0: 1_000_000n, ...NO_KNOTS },
            s0 + OFFSETS.D3P_LO,
            s0 + OFFSETS.D3P_HI
          )
        )
      );
      TIMING.RT3 = { s0: s0.toString(), wHiD3: d3.wHi.toString() };
      const watch = [C.publicKey, P_C.publicKey, address.registration()];
      const pre = await lamportsOf(watch);
      // step 2
      tap.arm({
        id: "RT-3 DROPPED",
        method: "sendTransaction",
        action: "DROPPED_BEFORE_FORWARD",
      });
      const r2 = await via("RT-3 step 2", () =>
        j.submitNew({
          intentId: "RT3",
          core: d3,
          transition: depositInputs(2n, 1_000_000n),
          preflight: true,
        })
      );
      const e1 = j.envelope("RT3", "RT3-a", 0)!;
      const rec2 = j.publishedRecord("RT3", "RT3-a")!;
      if (
        !(
          r2.send.outcome === "RPC_ERROR" &&
          rec2.recordVersion === 2 &&
          rec2.transmissionCount === 1 &&
          rec2.lifecycleState === "LIVE"
        )
      )
        f.push("step 2");
      // step 3
      const q3 = await via("RT-3 step 3", () =>
        j.requestZeroInputReplacement({
          intentId: "RT3",
          candidate: { attemptId: "RT3-b", core: d3p },
        })
      );
      const iv3 = lastInterval();
      const g3 = lastGate(iv3);
      gateDecisions.push({ label: "RT-3 step 3", ...g3 });
      if (
        !(
          q3.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" &&
          canon(q3.reasons) === canon(["WINDOW_NOT_CLOSED"]) &&
          BigInt(g3.input.finalizedSlot.slot) <= d3.wHi
        )
      )
        f.push(`step 3 ${q3.decision} s_f1 ${g3.input?.finalizedSlot?.slot}`);
      f.push(
        ...noPermission(
          iv3,
          d3p.ephemeralPublic,
          2,
          j.publishedRecord("RT3", "RT3-a")!.recordVersion
        ).map((x) => `§8.3 step 3 ${x}`)
      );
      // step 4
      await waitForSlot(d3.wHi + 1n, "finalized", "RT-3 window closure");
      const bh4 = await via("RT-3 step 4 block height", () =>
        psr1V1ReadBlockHeight(RPC, "confirmed")
      );
      TIMING.RT3 = {
        ...(TIMING.RT3 as object),
        step4BlockHeight: bh4.toString(),
        e1LastValidBlockHeight: e1.lastValidBlockHeight.toString(),
      };
      // step 5: F-1…F-5
      const fctl = async (
        id: string,
        arm: () => void,
        wantReasons: string[] | null,
        wantCause: string | null
      ) => {
        arm();
        const vb = j.publishedRecord("RT3", "RT3-a")!.recordVersion;
        let decision: any = null;
        let cause: string | null = null;
        try {
          decision = await via(`RT-3 ${id}`, () =>
            j.requestZeroInputReplacement({
              intentId: "RT3",
              candidate: { attemptId: "RT3-b", core: d3p },
            })
          );
        } catch (e: unknown) {
          cause = String((e as { cause?: unknown }).cause);
        }
        const iv = lastInterval();
        const g = lastGate(iv);
        gateDecisions.push({ label: `RT-3 ${id}`, ...g });
        const nf = noPermission(
          iv,
          d3p.ephemeralPublic,
          vb,
          j.publishedRecord("RT3", "RT3-a")!.recordVersion
        );
        const ok =
          (wantCause !== null
            ? cause === wantCause
            : decision?.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" &&
              canon(decision.reasons) === canon(wantReasons)) &&
          nf.length === 0;
        FCTL[id] = {
          decision,
          cause,
          gate: g,
          nf,
          ok,
          iv: INTERVALS.length - 1,
        };
        if (!ok) f.push(`${id} ${JSON.stringify(decision)} ${cause} ${nf}`);
      };
      await fctl(
        "F-1",
        () =>
          tap.arm({
            id: "F-1",
            method: "getAccountInfo",
            action: "ERROR_INJECTED",
          }),
        ["PUBLICATION_OBSERVATION_UNAVAILABLE"],
        null
      );
      await fctl(
        "F-2",
        () =>
          tap.arm({
            id: "F-2",
            method: "getAccountInfo",
            action: "RESPONSE_REWRITTEN",
            rewrite: (b) =>
              rwContextSlot(
                decDecrement(String(tap.lastFinalizedSlotText.get("RUNNER")))
              )(b),
          }),
        ["ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE"],
        null
      );
      await fctl(
        "F-3",
        () =>
          tap.arm({
            id: "F-3",
            method: "getGenesisHash",
            action: "RESPONSE_REWRITTEN",
            rewrite: (b) =>
              b.replace(
                /("result":")([1-9A-HJ-NP-Za-km-z]+)(?=")/,
                (_m, a) =>
                  `${a}${b58(
                    crypto
                      .createHash("sha256")
                      .update("b14-other-cluster")
                      .digest()
                  )}`
              ),
          }),
        null,
        "CLUSTER_MISMATCH"
      );
      await fctl(
        "F-4",
        () =>
          tap.arm({
            id: "F-4",
            method: "getSlot",
            action: "RESPONSE_REWRITTEN",
            match: (e) => (e.params[0] as any)?.commitment === "finalized",
            rewrite: rwResultNumber("9007199254740992"),
          }),
        ["PUBLICATION_OBSERVATION_UNAVAILABLE"],
        null
      );
      await fctl(
        "F-5",
        () =>
          tap.arm({
            id: "F-5",
            method: "getSlot",
            action: "RESPONSE_REWRITTEN",
            match: (e) => (e.params[0] as any)?.commitment === "finalized",
            rewrite: rwResultNumber("9007199254740991"),
          }),
        ["PUBLICATION_OBSERVATION_UNAVAILABLE"],
        null
      );
      tap.checkpoint("RT-3 step 5");
      // F-3: no further call after getGenesisHash; F-4: I-SLOT-F refused, no getAccountInfo; F-5: admitted, issued.
      const f3 = INTERVALS[(FCTL["F-3"] as any).iv];
      if (
        tapIn(f3)
          .map((e) => e.method)
          .join(",") !== "getGenesisHash"
      )
        f.push("F-3 further calls");
      const f4 = INTERVALS[(FCTL["F-4"] as any).iv];
      const f4ing = psr1V1IngressLog().slice(f4.ingStart, f4.ingEnd);
      if (
        !(
          f4ing.some(
            (r) =>
              r.ingressId === "I-SLOT-F" &&
              r.verdict === "REFUSED" &&
              r.raw === "9007199254740992"
          ) &&
          !tapIn(f4).some((e) => e.method === "getAccountInfo") &&
          (FCTL["F-4"] as any).gate.input?.finalizedSlot?.kind === "UNAVAILABLE"
        )
      )
        f.push("F-4 evidence");
      const f5 = INTERVALS[(FCTL["F-5"] as any).iv];
      const f5ing = psr1V1IngressLog().slice(f5.ingStart, f5.ingEnd);
      const f5acc = tapIn(f5).find((e) => e.method === "getAccountInfo");
      if (
        !(
          f5ing.some(
            (r) =>
              r.ingressId === "I-SLOT-F" &&
              r.verdict === "ADMITTED" &&
              r.raw === "9007199254740991"
          ) &&
          f5acc !== undefined &&
          String((f5acc.params[1] as any).minContextSlot) ===
            "9007199254740991" &&
          (FCTL["F-5"] as any).gate.input?.finalizedSlot?.slot ===
            "9007199254740991"
        )
      )
        f.push("F-5 evidence");
      // V7-IR01-1: E1′'s required pre snapshots (A), immediately before step 6.
      const recD3p = address.record(d3p.ephemeralPublic);
      const recD3 = address.record(d3.ephemeralPublic);
      const fr2 = address.frontier(2n);
      const watch14 = [
        C.publicKey,
        P_C.publicKey,
        address.registration(),
        fr2,
        recD3p,
        recD3,
      ];
      const obsA = await observeFinalized(
        watch14,
        "A: E1′ pre, immediately before step 6",
        null
      );
      // step 6: the permitted request
      const q6 = await via("RT-3 step 6", () =>
        j.requestZeroInputReplacement({
          intentId: "RT3",
          candidate: { attemptId: "RT3-b", core: d3p },
        })
      );
      const iv6 = lastInterval();
      const g6 = lastGate(iv6);
      gateDecisions.push({ label: "RT-3 step 6", ...g6 });
      if (
        q6.decision !== "EXPIRED_ABSENT_REPLACEMENT_PERMITTED" ||
        q6.sent === null
      )
        f.push(`step 6 ${q6.decision}`);
      const ms = tapIn(iv6).map((e) =>
        e.method === "getSlot"
          ? `getSlot:${(e.params[0] as any)?.commitment}`
          : e.method
      );
      const lbIdx = ms.indexOf("getLatestBlockhash");
      const sendIdx = ms.indexOf("sendTransaction");
      if (
        !(
          ms[0] === "getGenesisHash" &&
          ms[1] === "getSlot:finalized" &&
          ms[2] === "getAccountInfo" &&
          lbIdx > 2 &&
          ms
            .slice(3, lbIdx)
            .every(
              (m) => m === "getSlot:finalized" || m === "getAccountInfo"
            ) &&
          sendIdx === lbIdx + 2 &&
          ms[lbIdx + 1] === "getSlot:processed" &&
          sendIdx === ms.length - 1
        )
      )
        f.push(`step 6 order ${ms}`);
      const evs6 = j
        .events()
        .slice(iv6.evStart, iv6.evEnd)
        .map((e) => e.type);
      if (
        canon(evs6.slice(-6)) !==
        canon([
          "GATE_DECIDED",
          "F15_OBSERVE_EXPIRY",
          "F15_PROMOTE",
          "COMPILED",
          "SIGNED",
          "SENT",
        ])
      )
        f.push(`step 6 events ${evs6}`);
      const gd = j
        .events()
        .slice(iv6.evStart, iv6.evEnd)
        .find((e) => e.type === "GATE_DECIDED")!;
      const firstLb =
        iv6.tapStart +
        tapIn(iv6).findIndex((e) => e.method === "getLatestBlockhash");
      if (!(gd.seq > 0 && firstLb > iv6.tapStart))
        f.push("GATE_DECIDED before getLatestBlockhash");
      const cE = d3p.ephemeralPublic.toString();
      if (
        SIGN_LOG.filter((s) => s.E === cE).length !== 1 ||
        tap.entries.filter((t) => t.send?.E === cE).length !== 1
      )
        f.push("candidate sign/send count");
      const candSend = tap.entries.find((t) => t.send?.E === cE)!;
      if (
        psr1V1ClassifyEnvelope(e1.wire, fromHex(candSend.send!.wireHex)) !==
        "REBUILD"
      )
        f.push("candidate class");
      if (
        !(
          BigInt(g6.input.finalizedSlot.slot) > d3.wHi &&
          g6.input.publicationAccount.state.exists === false &&
          BigInt(g6.input.publicationAccount.contextSlot) >=
            BigInt(g6.input.finalizedSlot.slot)
        )
      )
        f.push("step 6 gate input");
      const vD3 = j.publishedRecord("RT3", "RT3-a")!;
      const vD3p = j.publishedRecord("RT3", "RT3-b")!;
      if (
        !(
          vD3.recordVersion === 4 &&
          vD3.lifecycleState === "EXPIRED" &&
          vD3.supersession.supersededByAttemptId === "RT3-b" &&
          vD3p.recordVersion === 2
        )
      )
        f.push(
          `F-15 versions D3 v${vD3.recordVersion} ${vD3.lifecycleState} D3′ v${vD3p.recordVersion}`
        );
      // step 7
      const r7 = await refusedVia("RT-3 step 7", () =>
        j.retransmitIdentical({
          intentId: "RT3",
          attemptId: "RT3-a",
          envelopeIndex: 0,
        })
      );
      if (
        r7.cause !== "NOT_LIVE_TIP" ||
        tapIn(r7.iv).some((e) => e.method === "sendTransaction")
      )
        f.push("step 7");
      // step 8 as amended by V7-IR01-1: RT3-CTL goes out after step 7 and after E1′ is
      // finalized and its post snapshots have been obtained. The record below is written
      // whatever happens next, so a refusal keeps its observations.
      const kC = C.publicKey.toBase58();
      const kP = P_C.publicKey.toBase58();
      const kReg = address.registration().toBase58();
      const kFr2 = fr2.toBase58();
      const kRecD3p = recD3p.toBase58();
      const kRecD3 = recD3.toBase58();
      const e1pSendTap = candSend.index;
      const metaDeltas = (out: Psr1V1TransactionRead, keys: string[]) => {
        const all = [
          ...out.staticKeys,
          ...out.loadedWritable,
          ...out.loadedReadonly,
        ].map((k) => b58(k));
        return keys.map((k) => {
          const i = all.indexOf(k);
          return {
            key: k,
            inTransaction: i >= 0,
            pre: i < 0 ? null : out.preBalances[i],
            post: i < 0 ? null : out.postBalances[i],
            delta: i < 0 ? null : out.postBalances[i] - out.preBalances[i],
          };
        });
      };
      const pairRows = (pre: Observations, post: Observations) =>
        [...post.keys()]
          .filter((k) => pre.has(k))
          .map((k) => ({
            key: k,
            pre: obsRow(pre.get(k)!),
            post: obsRow(post.get(k)!),
            snapshotDelta: obsLamports(post).get(k)! - obsLamports(pre).get(k)!,
          }));
      const failed = (o: Record<string, boolean>): string[] =>
        Object.entries(o)
          .filter(([, v]) => !v)
          .map(([k]) => k);
      const ev14: Record<string, unknown> = {
        arrangement:
          "V7-IR01-1 causal pairs: A before step 6; B after E1′ finalized, minContextSlot = s_E; P before the RT3-CTL send, minContextSlot = s_E; D after RT3-CTL finalized, minContextSlot = s_CTL",
        observations: { A: obsRows(obsA) },
        accounting: { "RT-3 E1′": "NOT_REACHED", "RT3-CTL": "NOT_REACHED" },
        rt3CtlSent: false,
        verdict: "UNESTABLISHED",
      };
      try {
        // E1′ finalized, then its finalized outcome, then its bounded post snapshots (B).
        await awaitFinalized(q6.sent!.signature, "RT-3 E1′");
        const { tapIndex: e1pOutcomeTap, out: o } = await outcomeWithTap(
          q6.sent!.signature
        );
        const sE = o.slot;
        const obsB = await observeFinalized(
          watch14,
          "B: E1′ post, after E1′ finalized and before RT3-CTL exists",
          sE
        );
        const firstA = Math.min(...obsTaps(obsA));
        const lastA = Math.max(...obsTaps(obsA));
        const firstB = Math.min(...obsTaps(obsB));
        const lastB = Math.max(...obsTaps(obsB));
        ev14.observations = { A: obsRows(obsA), B: obsRows(obsB) };
        ev14.transactions = {
          "RT-3 E1′": {
            signature: q6.sent!.signature,
            sendTap: e1pSendTap,
            outcomeTap: e1pOutcomeTap,
            slot: sE,
            err: o.errJson,
            fee: o.fee,
            meta: metaDeltas(o, [kC, kP, kReg, kFr2, kRecD3p, kRecD3]),
          },
        };
        ev14.pairs = { "RT-3 E1′": pairRows(obsA, obsB) };
        // The pair A → B belongs to E1′ alone: A was read before E1′ was sent, B was read
        // after its finalized outcome at a context bounded by its slot, and RT3-CTL has not
        // been sent yet.
        const orderE = {
          preRequestsFinalized: obsEvery(
            obsA,
            (x) => x.requestedCommitment === "finalized"
          ),
          preReadsBeforeTheSend: lastA < e1pSendTap,
          outcomeAfterTheSend: e1pSendTap < e1pOutcomeTap,
          postReadsAfterTheOutcome: firstB > e1pOutcomeTap,
          preContextsBelowTheSlot: obsEvery(obsA, (x) => x.contextSlot < sE),
          postRequestsBoundedAtTheSlot: obsEvery(
            obsB,
            (x) =>
              x.requestedCommitment === "finalized" &&
              x.requestedMinContextSlot === sE.toString()
          ),
          postContextsAtOrAboveTheSlot: obsEvery(
            obsB,
            (x) => x.contextSlot >= sE
          ),
          onlyThisSendInsideThePair:
            canon(forwardedSendsIn(firstA, lastB)) === canon([e1pSendTap]),
          noControlSendYet: !CONTROL_SENDS.some((c) => c.tapIndex > firstA),
        };
        const fE = failed(orderE).map((x) => `E1′ pair: ${x}`);
        if (o.errJson !== "null") fE.push(`E1′ err ${o.errJson}`);
        // E1′ (D3′ accepted): its §7.4 equations on its own meta and on its own pair.
        if (fE.length === 0) {
          accounting(
            "RT-3 E1′",
            o,
            obsLamports(obsA),
            obsLamports(obsB),
            new Map([
              [kC, -1_000_000n],
              [kReg, 1_000_000n],
              [kP, -(o.fee + rent(244))],
            ])
          );
          (ev14.accounting as Record<string, string>)["RT-3 E1′"] = "OK";
        }
        // §8.6 state relations of the replacement, on the same pair.
        const relations: Record<string, unknown> = {};
        const regPre = obsA.get(kReg)!.snapshot;
        const regPost = obsB.get(kReg)!.snapshot;
        if (regPre === null || regPost === null) fE.push("registration absent");
        else {
          const l0 = decodePsr1V1DomainRegistration(
            PROGRAM_ID,
            regPre
          ).liability;
          const l1 = decodePsr1V1DomainRegistration(
            PROGRAM_ID,
            regPost
          ).liability;
          relations.liability = { before: l0, after: l1 };
          if (
            l1 - l0 !== 1_000_000n ||
            regPre.lamports - rent(58) !== l0 ||
            regPost.lamports - rent(58) !== l1
          )
            fE.push(`liability ${l0} → ${l1}`);
        }
        const frPre = obsA.get(kFr2)!.snapshot;
        const frPost = obsB.get(kFr2)!.snapshot;
        if (frPre === null || frPost === null) fE.push("frontier(2) absent");
        else {
          const n0 = decodePsr1V1ShardFrontier(
            PROGRAM_ID,
            frPre
          ).nextAppendIndex;
          const n1 = decodePsr1V1ShardFrontier(
            PROGRAM_ID,
            frPost
          ).nextAppendIndex;
          relations.frontier2NextAppendIndex = { before: n0, after: n1 };
          if (n1 !== n0 + 1) fE.push(`frontier(2) next ${n0} → ${n1}`);
        }
        const recPre = obsA.get(kRecD3p)!.snapshot;
        const recPost = obsB.get(kRecD3p)!.snapshot;
        relations.d3PrimeRecord = {
          before: recPre === null ? "ABSENT" : "PRESENT",
          after: recPost === null ? "ABSENT" : "PRESENT",
        };
        if (
          recPre !== null ||
          recPost === null ||
          !new PublicKey(recPost.owner).equals(PROGRAM_ID) ||
          recPost.data.length !== 244 ||
          recPost.lamports !== rent(244)
        )
          fE.push("D3′ record across E1′");
        relations.d3Record = {
          before: obsA.get(kRecD3)!.snapshot === null ? "ABSENT" : "PRESENT",
          after: obsB.get(kRecD3)!.snapshot === null ? "ABSENT" : "PRESENT",
        };
        if (
          obsA.get(kRecD3)!.snapshot !== null ||
          obsB.get(kRecD3)!.snapshot !== null
        )
          fE.push("a D3 record was observed");
        ev14.stateRelations = relations;
        ev14.replacement = {
          orderChecks: orderE,
          failures: fE,
          establishedBeforeTheControlSend: fE.length === 0,
        };
        // Nothing of E1′ may be left open when RT3-CTL is sent (V7-IR01-1).
        if (fE.length > 0)
          check("AC-15", false, {
            stage: "E1′ equations and state relations, before RT3-CTL",
            failures: [...f, ...fE],
          });

        // RT3-CTL's own pre snapshots of C and P_C (P), read now: E1′ is finalized and its
        // post snapshots are in hand, so these hold E1′'s effect and nothing of RT3-CTL.
        const obsP = await observeFinalized(
          [C.publicKey, P_C.publicKey],
          "P: RT3-CTL pre, before its send",
          sE
        );
        // The original step-8 precondition, measured after those observations and
        // immediately before the send. A failure is RD-3: nothing waits for the blockhash,
        // and the control is never refreshed.
        const validTap = tap.entries.length;
        const valid = await RPC.isBlockhashValid(e1.recentBlockhash, {
          commitment: "confirmed",
        });
        const bh8 = await via("RT3-CTL block height", () =>
          psr1V1ReadBlockHeight(RPC, "confirmed")
        );
        ev14.precondition = {
          e1RecentBlockhash: e1.recentBlockhash,
          isBlockhashValidTap: validTap,
          isBlockhashValid: valid.value,
          blockHeightTap: validTap + 1,
          confirmedBlockHeight: bh8,
          e1LastValidBlockHeight: e1.lastValidBlockHeight,
          holds: valid.value === true && bh8 <= e1.lastValidBlockHeight,
        };
        if (!(valid.value === true && bh8 <= e1.lastValidBlockHeight))
          throw new Error(
            `RD-3: RT3-CTL precondition failed (valid ${valid.value}, height ${bh8} vs ${e1.lastValidBlockHeight})`
          );
        const ctl = await sendControl("RT3-CTL", e1.wire, true);
        ev14.rt3CtlSent = true;
        expect(ctl.signature, `RT3-CTL transport: ${ctl.error}`).to.be.a(
          "string"
        );
        const ctlSendTap = CONTROL_SENDS[CONTROL_SENDS.length - 1].tapIndex;
        // RT3-CTL's result (step 8, third column): a finalized readback, then its bounded
        // post snapshots (D).
        await awaitFinalized(ctl.signature as string, "RT3-CTL");
        const { tapIndex: ctlOutcomeTap, out: oc } = await outcomeWithTap(
          ctl.signature as string
        );
        const sC = oc.slot;
        const obsD = await observeFinalized(
          watch14,
          "D: RT3-CTL post, after RT3-CTL finalized",
          sC
        );
        if (!(oc.errJson === OK_6055 && sC > d3.wHi))
          f.push(`RT3-CTL ${oc.errJson} slot ${sC}`);
        const firstP = Math.min(...obsTaps(obsP));
        const lastP = Math.max(...obsTaps(obsP));
        const firstD = Math.min(...obsTaps(obsD));
        const lastD = Math.max(...obsTaps(obsD));
        const ctlEntry = tap.entries[ctlSendTap];
        const dropped = tap.entries.filter((e) => e.fault === "RT-3 DROPPED");
        const mark = (i: number) => TAP_TIMES[i];
        const orderC = {
          e1pOutcomePrecedesTheSend: e1pOutcomeTap < ctlSendTap,
          e1pPostReadsPrecedeTheSend: lastB < ctlSendTap,
          preReadsAfterE1pPostReads: firstP > lastB,
          preRequestsBoundedAtE1pSlot: obsEvery(
            obsP,
            (x) =>
              x.requestedCommitment === "finalized" &&
              x.requestedMinContextSlot === sE.toString()
          ),
          preContextsAtOrAboveE1pSlot: obsEvery(
            obsP,
            (x) => x.contextSlot >= sE
          ),
          preEqualsE1pPost: [kC, kP].every((k) =>
            obsSame(obsB.get(k)!, obsP.get(k)!)
          ),
          preconditionAfterThePreReads: validTap > lastP,
          preconditionImmediatelyBeforeTheSend:
            ctlSendTap === validTap + 2 &&
            tap.entries[validTap].method === "isBlockhashValid" &&
            tap.entries[validTap + 1].method === "getBlockHeight",
          sendForwardedWithSkipPreflight:
            ctlEntry.method === "sendTransaction" &&
            ctlEntry.action === "FORWARDED" &&
            ctlEntry.label === "RT3-CTL" &&
            (ctlEntry.params[1] as { skipPreflight?: unknown } | undefined)
              ?.skipPreflight === true,
          sendIsTheRetainedE1Bytes:
            ctlEntry.send !== null &&
            ctlEntry.send.wireSha256 === sha256Hex(e1.wire) &&
            ctlEntry.send.firstSignature === ctl.signature &&
            dropped.length === 1 &&
            dropped[0].send !== null &&
            dropped[0].send.wireSha256 === ctlEntry.send.wireSha256,
          outcomeAfterTheSend: ctlSendTap < ctlOutcomeTap,
          postReadsAfterTheOutcome: firstD > ctlOutcomeTap,
          preContextsBelowTheSlot: obsEvery(obsP, (x) => x.contextSlot < sC),
          postRequestsBoundedAtTheSlot: obsEvery(
            obsD,
            (x) =>
              x.requestedCommitment === "finalized" &&
              x.requestedMinContextSlot === sC.toString()
          ),
          postContextsAtOrAboveTheSlot: obsEvery(
            obsD,
            (x) => x.contextSlot >= sC
          ),
          onlyThisSendInsideThePair:
            canon(forwardedSendsIn(firstP, lastD)) === canon([ctlSendTap]),
        };
        const fC = failed(orderC).map((x) => `RT3-CTL pair: ${x}`);
        ev14.observations = {
          A: obsRows(obsA),
          B: obsRows(obsB),
          P: obsRows(obsP),
          D: obsRows(obsD),
        };
        ev14.transactions = {
          ...(ev14.transactions as object),
          "RT3-CTL": {
            signature: ctl.signature,
            sendTap: ctlSendTap,
            outcomeTap: ctlOutcomeTap,
            slot: sC,
            err: oc.errJson,
            fee: oc.fee,
            wHiD3: d3.wHi,
            wireSha256:
              ctlEntry.send === null ? null : ctlEntry.send.wireSha256,
            retainedE1WireSha256: sha256Hex(e1.wire),
            droppedOriginalTaps: dropped.map((e) => e.index),
            meta: metaDeltas(oc, [kC, kP, kReg, kFr2, kRecD3p, kRecD3]),
          },
        };
        ev14.pairs = {
          "RT-3 E1′": pairRows(obsA, obsB),
          "RT3-CTL": pairRows(obsP, obsD),
        };
        ev14.order = {
          firstATap: firstA,
          lastATap: lastA,
          e1pSendTap,
          step7: { tapStart: r7.iv.tapStart, tapEnd: r7.iv.tapEnd },
          e1pOutcomeTap,
          firstBTap: firstB,
          lastBTap: lastB,
          firstPTap: firstP,
          lastPTap: lastP,
          isBlockhashValidTap: validTap,
          blockHeightTap: validTap + 1,
          ctlSendTap,
          ctlOutcomeTap,
          firstDTap: firstD,
          lastDTap: lastD,
          forwardedSendsFromAToD: forwardedSendsIn(firstA, lastD),
          e1pSendStartUs: mark(e1pSendTap).startUs,
          ctlSendStartUs: mark(ctlSendTap).startUs,
          microsecondsBetweenSendStarts:
            mark(ctlSendTap).startUs - mark(e1pSendTap).startUs,
        };
        ev14.control = { orderChecks: orderC, failures: fC };
        f.push(...fC);
        // RT3-CTL: P_C −fee only and C unchanged, on its own meta and on its own pair.
        if (fC.length === 0) {
          accounting(
            "RT3-CTL",
            oc,
            obsLamports(obsP),
            obsLamports(obsD),
            new Map([
              [kC, 0n],
              [kP, -oc.fee],
            ])
          );
          (ev14.accounting as Record<string, string>)["RT3-CTL"] = "OK";
        }
        // Across the refused control nothing of the replacement moves: registration,
        // frontier(2) and the D3′ record are byte-identical, and there is still no D3 record.
        for (const k of [kReg, kFr2, kRecD3p])
          if (!obsSame(obsB.get(k)!, obsD.get(k)!))
            f.push(`${k} changed across RT3-CTL`);
        if (
          obsD.get(kRecD3p)!.snapshot === null ||
          obsD.get(kRecD3)!.snapshot !== null
        )
          f.push("records");
        // C −1,000,000 once for this intent: from before step 2 to after RT3-CTL.
        if (obsLamports(obsD).get(kC)! - pre.get(kC)! !== -1_000_000n)
          f.push("C −1,000,000 once");
        LANDED.push({
          label: "RT3-CTL",
          signature: ctl.signature as string,
          kind: "CONTROL",
        });
        measure("RT3-CTL", oc, e1.wire);
        // step 9 as amended: reconcile("RT3"); E1′ finalization was awaited in step 8.
        const q9 = await via("RT-3 step 9", () =>
          j.reconcile({ intentId: "RT3" })
        );
        const iv9 = lastInterval();
        gateDecisions.push({ label: "RT-3 step 9", ...lastGate(iv9) });
        const final = j.publishedRecord("RT3", "RT3-b")!;
        if (
          !(
            q9.decision === "ORIGINAL_ACCEPTED" &&
            final.recordVersion === 3 &&
            final.lifecycleState === "ACCEPTED" &&
            j.chainState("RT3")!.closure === "C-ACC" &&
            iv9.tapStart > ctlSendTap
          )
        )
          f.push("step 9");
        (ev14.order as Record<string, unknown>).step9 = {
          tapStart: iv9.tapStart,
          tapEnd: iv9.tapEnd,
        };
        LANDED.push({
          label: "RT-3 E1′",
          signature: q6.sent!.signature,
          kind: "JOURNAL",
        });
        measure("RT-3 E1′", o, sentWireOf(q6.sent!.signature));
        TIMING.RT3 = {
          ...(TIMING.RT3 as object),
          step8BlockHeight: bh8.toString(),
          slotE1p: sE.toString(),
          slotRt3Ctl: sC.toString(),
          microsecondsBetweenSendStarts:
            mark(ctlSendTap).startUs - mark(e1pSendTap).startUs,
        };
        ev14.failures = [...f];
        ev14.verdict = f.length === 0 ? "ESTABLISHED" : "UNESTABLISHED";
        evlog("RT3_CAUSAL_OBSERVATIONS", {
          slotE1p: sE.toString(),
          slotCtl: sC.toString(),
          e1pPostReadsPrecedeTheControlSend: lastB < ctlSendTap,
          verdict: ev14.verdict,
        });
        writeEvidence("E-14.json", json({ FCTL, q3, q6, q9 }));
        check("AC-15", f.length === 0, f);
      } finally {
        writeEvidence("E-14_observations.json", json(ev14));
      }
    }
  );

  step("E-15 — fault and identity refusals (AC-16)", async () => {
    const j = JOURNAL as Psr1V1Journal;
    const f: string[] = [];
    for (const id of ["F-1", "F-2", "F-3", "F-4", "F-5"])
      if (!(FCTL[id] as any)?.ok) f.push(`${id} not ok`);
    if (!(RT2_STEP5 as any[]).every((x) => x.ok) || RT2_STEP5.length !== 3)
      f.push("RT-2 step 5");
    const cases: [string, () => Promise<unknown>, string][] = [
      [
        "requestZeroInputReplacement S2",
        () => j.requestZeroInputReplacement({ intentId: "S2" }),
        "NOT_ZERO_INPUT",
      ],
      [
        "requestZeroInputReplacement unknown",
        () => j.requestZeroInputReplacement({ intentId: "unknown" }),
        "ORIGINAL_NOT_IDENTIFIED",
      ],
      [
        "retransmitIdentical unknown",
        () =>
          j.retransmitIdentical({
            intentId: "unknown",
            attemptId: "x",
            envelopeIndex: 0,
          }),
        "ORIGINAL_NOT_IDENTIFIED",
      ],
      [
        "second psr1V1OpenJournal",
        () =>
          psr1V1OpenJournal({
            connection: RPC,
            binding,
            liveArtifact,
            sign: signTx,
          }),
        "JOURNAL_ALREADY_OPEN",
      ],
    ];
    const rows: unknown[] = [];
    for (const [label, call, want] of cases) {
      const r = await refusedVia(label, call);
      const ok =
        r.cause === want &&
        r.iv.tapEnd === r.iv.tapStart &&
        r.iv.signEnd === r.iv.signStart;
      rows.push({ label, cause: r.cause, ok });
      if (!ok) f.push(`${label} ${r.cause}`);
    }
    writeEvidence("E-15.json", json({ rows, RT2_STEP5, F: Object.keys(FCTL) }));
    check("AC-16", f.length === 0, f);
  });

  // ── E-21 / AC-25: ALT-04 and ALT-05 ───────────────────────────────────────

  step(
    "E-21 — ALT-04 deactivation; ALT-PROBE resolves in the cooldown and refuses 6055 (AC-25)",
    async () => {
      const j = JOURNAL as Psr1V1Journal;
      const f: string[] = [];
      const a0 = (await snapOf(ALT)).snapshot as Psr1AccountSnapshot;
      const psr = [
        address.config(),
        address.registration(),
        address.frontier(1n),
        address.frontier(2n),
      ];
      const p0: string[] = [];
      for (const k of psr) p0.push(psr1V1JsonOf((await snapOf(k)).snapshot));
      // §7.4 ALT-04: every record byte-identical before and after, and ADMIN −fee on its own
      // meta and on its own snapshot pair. ADMIN's pre snapshot is the last read before the
      // submission.
      const inventory = recordInventory();
      const invKeys = inventory.map((x) => x.key);
      const inv0 = await observeFinalized(invKeys, "ALT-04 records pre", null);
      const adminPre = await observeFinalized(
        [ADMIN.publicKey],
        "ALT-04 ADMIN pre, immediately before the submission",
        null
      );
      const r = await via("ALT-04", () =>
        j.submitOperator({
          label: "ALT-04",
          instructions: [
            AddressLookupTableProgram.deactivateLookupTable({
              lookupTable: ALT,
              authority: ADMIN.publicKey,
            }),
          ],
          payer: ADMIN.publicKey,
          lookupTable: null,
          preflight: true,
        })
      );
      expect(r.outcome, `ALT-04: ${r.error}`).to.equal("TRANSPORT_ACCEPTED");
      await awaitFinalized(r.signature, "ALT-04");
      const o4 = (await outcomeOf(r.signature)) as Psr1V1TransactionRead;
      if (o4.errJson !== "null") f.push(`ALT-04 err ${o4.errJson}`);
      const sD = o4.slot;
      const a1 = (await snapOf(ALT, sD)).snapshot as Psr1AccountSnapshot;
      const d0 = Buffer.from(a0.data);
      const d1 = Buffer.from(a1.data);
      if (
        !new PublicKey(a1.owner).equals(ALT_PROGRAM) ||
        d1.length !== 56 + 32 * 5 ||
        d1.readUInt32LE(0) !== 1
      )
        f.push("ALT-04 shape");
      const deact = d1.readBigUInt64LE(4);
      if (deact === U64_MAX || deact !== sD)
        f.push(`IA-8: deactivationSlot ${deact} vs s_d ${sD}`);
      if (a1.lamports !== a0.lamports) f.push("ALT lamports changed");
      if (
        !(
          d0.subarray(0, 4).equals(d1.subarray(0, 4)) &&
          d0.subarray(12).equals(d1.subarray(12))
        )
      )
        f.push("ALT bytes outside [4,12) changed");
      for (let i = 0; i < psr.length; i += 1)
        if (psr1V1JsonOf((await snapOf(psr[i], sD)).snapshot) !== p0[i])
          f.push(`PSR account ${psr[i].toBase58()} changed`);
      const adminPost = await observeFinalized(
        [ADMIN.publicKey],
        "ALT-04 ADMIN post, after ALT-04 finalized",
        sD
      );
      const alt04Send = firstForwardedTapOf(r.signature);
      const adminPair = {
        preRequestFinalized: obsEvery(
          adminPre,
          (x) => x.requestedCommitment === "finalized"
        ),
        preContextBelowTheSlot: obsEvery(adminPre, (x) => x.contextSlot < sD),
        postRequestBoundedAtTheSlot: obsEvery(
          adminPost,
          (x) =>
            x.requestedCommitment === "finalized" &&
            x.requestedMinContextSlot === sD.toString()
        ),
        postContextAtOrAboveTheSlot: obsEvery(
          adminPost,
          (x) => x.contextSlot >= sD
        ),
        onlyThisSendInsideThePair:
          alt04Send !== null &&
          canon(
            forwardedSendsIn(obsTaps(adminPre)[0], obsTaps(adminPost)[0])
          ) === canon([alt04Send.index]),
      };
      const adminPairFailed = Object.entries(adminPair)
        .filter(([, v]) => !v)
        .map(([k]) => `ALT-04 ADMIN pair: ${k}`);
      f.push(...adminPairFailed);
      if (adminPairFailed.length === 0)
        accounting(
          "ALT-04",
          o4,
          obsLamports(adminPre),
          obsLamports(adminPost),
          new Map([[ADMIN.publicKey.toBase58(), -o4.fee]])
        );
      const inv1 = await observeFinalized(invKeys, "ALT-04 records post", sD);
      const invRows = inventory.map((x) => {
        const k = x.key.toBase58();
        return {
          kind: x.kind,
          source: x.source,
          before: obsRow(inv0.get(k)!),
          after: obsRow(inv1.get(k)!),
          identical: obsSame(inv0.get(k)!, inv1.get(k)!),
        };
      });
      for (const row of invRows)
        if (!row.identical)
          f.push(`${row.kind} ${row.before.key} changed across ALT-04`);
      if (!invRows.some((row) => row.before.present))
        f.push("ALT-04 record inventory holds no existing record");
      LANDED.push({
        label: "ALT-04",
        signature: r.signature,
        kind: "OPERATOR",
      });
      measure("ALT-04", o4, sentWireOf(r.signature));
      // ALT-05
      const bh = await via("ALT-PROBE blockhash", () =>
        psr1V1ReadLatestBlockhash(RPC)
      );
      const probe = reblock(d1Wire, bh.blockhash);
      signTx(probe, "ALT-PROBE");
      const wire = probe.serialize();
      if (psr1V1ClassifyEnvelope(d1Wire, wire) !== "REFRESH")
        f.push("ALT-PROBE class");
      const sQ = await slotOf("processed");
      if (!(sD < sQ && sQ < sD + 512n))
        throw new Error(
          `RD-3: ALT-05 precondition s_d ${sD} < s_q ${sQ} < s_d + 512`
        );
      const sim = await via("ALT-PROBE simulate", () =>
        psr1V1Simulate(RPC, probe)
      );
      if (sim.errJson !== OK_6055)
        f.push(`ALT-PROBE simulation err ${sim.errJson}`);
      const pre = await lamportsOf([P_C.publicKey, C.publicKey]);
      const watch = [
        address.record(d1Core.ephemeralPublic),
        address.registration(),
        address.frontier(1n),
      ];
      const w0: string[] = [];
      for (const k of watch) w0.push(psr1V1JsonOf((await snapOf(k)).snapshot));
      const s = await sendControl("ALT-PROBE", wire, true);
      if (s.signature === null) f.push(`ALT-PROBE transport ${s.error}`);
      else {
        await awaitFinalized(s.signature, "ALT-PROBE");
        const o = (await outcomeOf(s.signature)) as Psr1V1TransactionRead;
        if (o.errJson !== OK_6055) f.push(`ALT-PROBE landed err ${o.errJson}`);
        if (!(sD < o.slot && o.slot < sD + 512n))
          f.push(`ALT-PROBE s_land ${o.slot}`);
        if (
          canon(o.loadedWritable.map((k) => b58(k))) !==
            canon(d1Out.loadedWritable.map((k) => b58(k))) ||
          canon(o.loadedReadonly.map((k) => b58(k))) !==
            canon(d1Out.loadedReadonly.map((k) => b58(k)))
        )
          f.push("ALT-PROBE loaded addresses");
        f.push(...readbackCheck("ALT-PROBE", o, wire));
        const post = await lamportsOf(
          [P_C.publicKey, C.publicKey],
          "finalized",
          o.slot
        );
        accounting(
          "ALT-PROBE",
          o,
          pre,
          post,
          new Map([
            [P_C.publicKey.toBase58(), -o.fee],
            [C.publicKey.toBase58(), 0n],
          ])
        );
        for (let i = 0; i < watch.length; i += 1)
          if (psr1V1JsonOf((await snapOf(watch[i], o.slot)).snapshot) !== w0[i])
            f.push(`${watch[i].toBase58()} changed`);
        LANDED.push({
          label: "ALT-PROBE",
          signature: s.signature,
          kind: "CONTROL",
        });
        measure("ALT-PROBE", o, wire);
        TIMING.ALT = {
          sD: sD.toString(),
          sQ: sQ.toString(),
          sLand: o.slot.toString(),
        };
      }
      writeEvidence(
        "E-21.json",
        json({
          a0: hexOf(a0.data),
          a1: hexOf(a1.data),
          sD,
          sQ,
          sim: sim.errJson,
          probe: s,
          alt04: {
            fee: o4.fee,
            adminPre: obsRows(adminPre),
            adminPost: obsRows(adminPost),
            adminPair,
            records: invRows,
          },
        })
      );
      check("AC-25", f.length === 0, f);
    }
  );

  // ── FIN: E-20 / AC-21, E-10 / AC-11, E-19 / AC-20, E-18 / AC-19 ───────────

  step(
    "E-20 — FIN: replays of shards 1 and 2 from genesis; reconciliation R-1…R-4 (AC-21)",
    async () => {
      const f: string[] = [];
      const o1 = await via("FIN shard 1", () =>
        psr1V1ObserveShard(RPC, binding, 1n)
      );
      const o2 = await via("FIN shard 2", () =>
        psr1V1ObserveShard(RPC, binding, 2n)
      );
      const ins1 = o1.replay.insertions.map((i) =>
        i.ephemeralPublic.toString()
      );
      if (
        canon(o1.replay.insertions.map((i) => i.commitment.toString())) !==
        canon([
          d1Core.outputCommitments[0].toString(),
          s2Core.outputCommitments[0].toString(),
        ])
      )
        f.push(`shard 1 insertions ${ins1}`);
      const recE = (sig: string) =>
        tap.entries.find((t) => t.send?.firstSignature === sig)?.send?.E ??
        null;
      const lbl = (l: string) =>
        recE(LANDED.find((x) => x.label === l)!.signature);
      const want2 = [lbl("RT-1 E1"), lbl("RT-2 E2"), lbl("RT-3 E1′")];
      if (
        canon(o2.replay.insertions.map((i) => i.ephemeralPublic.toString())) !==
        canon(want2)
      )
        f.push(`shard 2 insertions`);
      // R-1
      const signed = new Set(SIGN_LOG.map((s) => s.messageSha256));
      const sends = tap.entries.filter((t) => t.method === "sendTransaction");
      if (sends.some((t) => !signed.has(t.send!.messageSha256))) f.push("R-1");
      // R-2
      const sentSigs = new Set(sends.map((t) => t.send!.firstSignature));
      const airdropSigs = new Set(
        tap.entries
          .filter((t) => t.method === "requestAirdrop" && t.clientBody !== null)
          .map((t) => String(JSON.parse(String(t.clientBody)).result))
      );
      const addresses: PublicKey[] = [
        PROGRAM_ID,
        ADMIN.publicKey,
        C.publicKey,
        P_C.publicKey,
        P_R.publicKey,
        R_SOL.publicKey,
        R2_SOL.publicKey,
      ];
      for (const t of sends) {
        if (t.send!.E === null) continue;
        addresses.push(address.record(BigInt(t.send!.E)));
      }
      addresses.push(address.marker(s2Args.inputs[0].nullifier));
      const r2rows: unknown[] = [];
      const listAll = async (k: PublicKey) => {
        const out: string[] = [];
        let before: string | undefined = undefined;
        for (;;) {
          const page = await RPC.getSignaturesForAddress(
            k,
            before === undefined ? { limit: 1000 } : { before, limit: 1000 },
            "finalized"
          );
          if (page.length === 0) break;
          out.push(...page.map((p) => p.signature));
          before = page[page.length - 1].signature;
        }
        return out;
      };
      for (const k of addresses) {
        const sigs = await listAll(k);
        const stray = sigs.filter(
          (s) => !sentSigs.has(s) && !airdropSigs.has(s)
        );
        r2rows.push({ address: k.toBase58(), count: sigs.length, stray });
        if (stray.length > 0) f.push(`R-2 ${k.toBase58()} ${stray}`);
      }
      for (const e of [rt3.d5p as bigint, rt3.d6p as bigint]) {
        const sigs = await listAll(address.record(e));
        r2rows.push({
          address: address.record(e).toBase58(),
          candidate: true,
          count: sigs.length,
        });
        if (sigs.length !== 0) f.push("R-2 candidate record PDA not empty");
      }
      // R-3
      const sentEvents = (JOURNAL as Psr1V1Journal)
        .events()
        .filter((e) => e.type === "SENT");
      const journalSends = sends.filter((t) => t.label === null);
      if (
        journalSends.length !== sentEvents.length ||
        journalSends.some(
          (t, i) => t.send!.wireSha256 !== sentEvents[i].data.wireSha256
        )
      )
        f.push(
          `R-3 journal sends ${journalSends.length} vs SENT ${sentEvents.length}`
        );
      const labels = sends
        .filter((t) => t.label !== null)
        .map((t) => t.label as string)
        .sort();
      const wantLabels = [
        "ALT-PROBE",
        "D1-DUP-PRE",
        "D1-DUP-SKIP",
        "D1-RFR",
        "N3-PRE",
        "N3-SKIP",
        "N4",
        "RT3-CTL",
        "T-1",
        "T-2",
        "T-3a",
        "T-3b",
      ].sort();
      if (canon(labels) !== canon(wantLabels))
        f.push(`R-3 labeled controls ${labels}`);
      if (
        tap.entries.some(
          (t) =>
            t.origin.startsWith("RRP:") &&
            [
              "sendTransaction",
              "simulateTransaction",
              "requestAirdrop",
            ].includes(t.method)
        )
      )
        f.push("CH-3 RRP send/simulate/airdrop");
      // R-4 and its V6 additions; SC-7
      const pol = staticPolicy();
      if (!pol.pass)
        f.push(`R-4 ${JSON.stringify(pol.rows.filter((r: any) => !r.pass))}`);
      const sc7: string[] = [];
      for (const ev of sentEvents.filter(
        (e) => e.data.attemptId !== undefined
      )) {
        const t = sends.find(
          (x) =>
            x.send!.wireSha256 === ev.data.wireSha256 &&
            x.label === null &&
            !sc7.includes(String(x.seq))
        );
        if (t === undefined) {
          f.push("SC-7 send not found");
          continue;
        }
        sc7.push(String(t.seq));
        const iv = INTERVALS.find(
          (v) => v.tapStart <= t.index && t.index < v.tapEnd
        )!;
        const provs = PROVIDER_LOG.slice(iv.provStart, iv.provEnd).filter(
          (p) => p.tapIndex <= t.index
        );
        const prevTap = tap.entries[t.index - 1];
        if (
          provs.length === 0 ||
          !(
            prevTap.method === "getSlot" &&
            (prevTap.params[0] as any)?.commitment === "processed"
          ) ||
          provs[provs.length - 1].tapIndex !== t.index - 1
        )
          f.push(`SC-7 ${ev.data.attemptId}`);
      }
      if (TAP_FAILURES.length > 0) f.push(`tap failures ${TAP_FAILURES}`);
      tap.checkpoint("FIN");
      writeEvidence(
        "E-20.json",
        json({
          r2rows,
          labels,
          policy: pol.rows,
          shard1: o1.replay.insertions.length,
          shard2: o2.replay.insertions.length,
        })
      );
      check("AC-21", f.length === 0, f);
    }
  );

  step(
    "E-10 — readback integrity over every landed transaction (AC-11)",
    async () => {
      const f: string[] = [];
      for (const l of LANDED) {
        const o = (await outcomeOf(l.signature)) as Psr1V1TransactionRead;
        f.push(...readbackCheck(l.label, o, sentWireOf(l.signature)));
      }
      check("AC-11", f.length === 0, { f, count: LANDED.length });
    }
  );

  step(
    "E-19 — numeric ingress IN-1…IN-4, call sites, AR-3 controls (AC-20)",
    async () => {
      const f: string[] = [];
      // AR-10: enforced per response in the tap before delivery; this audit re-checks every body.
      f.push(...ar10RawBoundary());
      // (c) unit controls
      if (psr1V1SafeU53(9007199254740991) !== 9007199254740991n)
        f.push("SafeU53 max");
      for (const x of [2 ** 53, 2 ** 53 + 2, -1, 1.5, NaN, Infinity, "1", 1n]) {
        try {
          psr1V1SafeU53(x);
          f.push(`SafeU53 accepted ${String(x)}`);
        } catch (e: unknown) {
          if (
            !(
              e instanceof Psr1SubmissionRefusal && e.cause === "UNSAFE_INTEGER"
            )
          )
            f.push(`SafeU53 ${String(x)} unrelated error`);
        }
      }
      // Sources: the runner's logs mapped through intervals, and each RRP's own logs.
      type Src = {
        name: string;
        calls: any[];
        ingress: any[];
        witnessEvents: any[];
        counts: Record<string, number>;
        taps: TapEntry[][];
      };
      const srcs: Src[] = [];
      const calls = psr1V1CallLog();
      const ing = psr1V1IngressLog();
      const tapByOrdinal = new Map<number, TapEntry>();
      for (const iv of INTERVALS) {
        const cs = calls.slice(iv.callStart, iv.callEnd);
        const ts = tapIn(iv);
        if (cs.length !== ts.length) {
          f.push(
            `IN-1 ${iv.label}: ${cs.length} calls vs ${ts.length} tap entries`
          );
          continue;
        }
        cs.forEach((c, i) => {
          if (c.method !== ts[i].method)
            f.push(`IN-1 ${iv.label}: method ${c.method} vs ${ts[i].method}`);
          tapByOrdinal.set(c.ordinal, ts[i]);
        });
      }
      srcs.push({
        name: "RUNNER",
        calls: [...calls],
        ingress: [...ing],
        witnessEvents: [...psr1V1WitnessEvents()],
        counts: { ...psr1V1BoundaryWitnessCounts() },
        taps: [],
      });
      const rrpTap: Map<string, Map<number, TapEntry>> = new Map();
      for (const r of RRPS) {
        const t = r.terminal;
        if (t === null || t.json === undefined) continue;
        const logs = JSON.parse(String(t.json)).logs;
        const es = rrpEntries(r);
        const m = new Map<number, TapEntry>();
        (logs.callLog as any[]).forEach((c, i) => {
          if (es[i] === undefined || es[i].method !== c.method)
            f.push(`IN-1 ${r.runId}: call ${c.ordinal}`);
          else m.set(c.ordinal, es[i]);
        });
        if ((logs.callLog as any[]).length !== es.length)
          f.push(
            `IN-1 ${r.runId}: ${logs.callLog.length} calls vs ${es.length} entries`
          );
        rrpTap.set(r.runId, m);
        srcs.push({
          name: r.runId,
          calls: logs.callLog,
          ingress: logs.ingressLog,
          witnessEvents: logs.witnessEvents,
          counts: logs.witnessCounts,
          taps: [],
        });
      }
      const getPath = (result: any, p: string): unknown => {
        if (p === "result") return result;
        let cur = result;
        for (const part of p.split(/\.|(?=\[)/)) {
          if (cur === null || cur === undefined) return undefined;
          const m = /^\[(\d+)\]$/.exec(part);
          cur = m !== null ? cur[Number(m[1])] : cur[part];
        }
        return cur;
      };
      const listed = (
        method: string,
        result: any,
        params: unknown[]
      ): string[] => {
        const out: string[] = [];
        if (result === null || result === undefined) return out;
        switch (method) {
          case "getSlot":
          case "getBlockHeight":
          case "getMinimumBalanceForRentExemption":
            out.push("result");
            break;
          case "getAccountInfo":
            out.push("context.slot");
            if (result.value !== null) out.push("value.lamports");
            break;
          case "getLatestBlockhash":
            out.push("value.lastValidBlockHeight");
            break;
          case "getFeeForMessage":
            if (result.value !== null) out.push("value");
            break;
          case "getTransaction":
            out.push("slot");
            result.transaction.message.instructions.forEach(
              (ix: any, j: number) => {
                out.push(
                  `transaction.message.instructions[${j}].programIdIndex`
                );
                ix.accounts.forEach((_a: any, k: number) =>
                  out.push(
                    `transaction.message.instructions[${j}].accounts[${k}]`
                  )
                );
              }
            );
            (result.meta.innerInstructions ?? []).forEach(
              (e: any, i: number) => {
                out.push(`meta.innerInstructions[${i}].index`);
                e.instructions.forEach((x: any, m: number) => {
                  const p = `meta.innerInstructions[${i}].instructions[${m}]`;
                  out.push(`${p}.programIdIndex`);
                  x.accounts.forEach((_a: any, k: number) =>
                    out.push(`${p}.accounts[${k}]`)
                  );
                  if (x.stackHeight !== undefined && x.stackHeight !== null)
                    out.push(`${p}.stackHeight`);
                });
              }
            );
            out.push("meta.fee");
            result.meta.preBalances.forEach((_b: any, i: number) =>
              out.push(`meta.preBalances[${i}]`)
            );
            result.meta.postBalances.forEach((_b: any, i: number) =>
              out.push(`meta.postBalances[${i}]`)
            );
            if (result.meta.computeUnitsConsumed !== undefined)
              out.push("meta.computeUnitsConsumed");
            break;
          case "simulateTransaction":
            if (result.value.unitsConsumed !== undefined)
              out.push("value.unitsConsumed");
            (result.value.innerInstructions ?? []).forEach(
              (e: any, i: number) => {
                out.push(`value.innerInstructions[${i}].index`);
                e.instructions.forEach((x: any, m: number) => {
                  const p = `value.innerInstructions[${i}].instructions[${m}]`;
                  if (typeof x.programIdIndex === "number")
                    out.push(`${p}.programIdIndex`);
                  if (
                    Array.isArray(x.accounts) &&
                    x.accounts.every((a: any) => typeof a === "number")
                  )
                    x.accounts.forEach((_a: any, k: number) =>
                      out.push(`${p}.accounts[${k}]`)
                    );
                  // The node returns System inner instructions parsed: their amounts are
                  // the numeric fields #1 admits for the §9.4 comparison (I-SIM).
                  for (const k of ["lamports", "space"])
                    if (x.parsed?.info?.[k] !== undefined)
                      out.push(`${p}.parsed.info.${k}`);
                });
              }
            );
            break;
          default:
            break;
        }
        void params;
        return out;
      };
      const allIds = new Set<string>();
      const refusedByControl: string[] = [];
      for (const s of srcs) {
        const map =
          s.name === "RUNNER"
            ? tapByOrdinal
            : (rrpTap.get(s.name) as Map<number, TapEntry>);
        // IN-1
        for (const rec of s.ingress) {
          const t = map.get(rec.ordinal);
          if (t === undefined) {
            f.push(`IN-1 ${s.name}: ordinal ${rec.ordinal} unmapped`);
            continue;
          }
          const p = getPath(
            JSON.parse(String(t.clientBody)).result,
            rec.fieldPath
          );
          if (rec.rawType !== typeof p || rec.raw !== String(p))
            f.push(`IN-1 ${s.name}: ${rec.ingressId} ${rec.fieldPath}`);
          if (rec.verdict === "ADMITTED") allIds.add(rec.ingressId);
          if (rec.rawType !== "number")
            f.push(`IN-4 ${s.name}: rawType ${rec.rawType}`);
        }
        // IN-2
        const byOrd = new Map<number, any[]>();
        for (const rec of s.ingress)
          byOrd.set(rec.ordinal, [...(byOrd.get(rec.ordinal) ?? []), rec]);
        for (const [ord, t] of map) {
          if (t.clientBody === null) continue;
          let body: any;
          try {
            body = JSON.parse(String(t.clientBody));
          } catch {
            continue;
          }
          if (body.error !== undefined) continue;
          const paths = listed(t.method, body.result, t.params);
          const recs = byOrd.get(ord) ?? [];
          const refusedAt = recs.findIndex((r) => r.verdict === "REFUSED");
          if (refusedAt >= 0) {
            if (refusedAt !== recs.length - 1)
              f.push(`IN-3 ${s.name}: records after a refusal at ${ord}`);
            const seen = new Set(recs.map((r) => r.fieldPath));
            if (seen.size !== recs.length)
              f.push(`IN-2 ${s.name}: duplicate record at ${ord}`);
            continue;
          }
          for (const p of paths)
            if (recs.filter((r) => r.fieldPath === p).length !== 1)
              f.push(`IN-2 ${s.name}: ${t.method} ${p} at ${ord}`);
        }
        // IN-3: every record of call k after that call and before call k+1 and its witnesses
        const callSeq = new Map<number, number>();
        s.calls.forEach((c: any) => callSeq.set(c.ordinal, c.seq));
        for (const rec of s.ingress) {
          const nextCall = callSeq.get(rec.ordinal + 1);
          if (
            !(rec.seq > (callSeq.get(rec.ordinal) ?? Infinity)) ||
            (nextCall !== undefined && rec.seq > nextCall)
          )
            f.push(`IN-3 ${s.name}: record order ${rec.ingressId}`);
          if (
            s.witnessEvents.some(
              (w: any) => w.ordinal === rec.ordinal && w.seq < rec.seq
            )
          )
            f.push(`IN-3 ${s.name}: witness before record`);
          if (rec.verdict === "REFUSED")
            refusedByControl.push(`${s.name}:${rec.ingressId}:${rec.raw}`);
        }
      }
      // IN-4
      const ids = [
        "I-SLOT-F",
        "I-SLOT-P",
        "I-CTX",
        "I-LAMP",
        "I-TX-SLOT",
        "I-TX-IX",
        "I-TX-INNER",
        "I-TX-FEE",
        "I-TX-BAL",
        "I-TX-CU",
        "I-LVBH",
        "I-BH",
        "I-RENT",
        "I-FEEMSG",
        "I-SIM",
      ];
      for (const id of ids)
        if (!allIds.has(id)) f.push(`IN-4: ${id} never ADMITTED`);
      const f4i = INTERVALS[(FCTL["F-4"] as any).iv];
      const runnerRefused = ing.filter((r) => r.verdict === "REFUSED");
      for (const r of runnerRefused) {
        const iv = INTERVALS.find(
          (v) => v.ingStart <= ing.indexOf(r) && ing.indexOf(r) < v.ingEnd
        )!;
        if (!(iv === f4i || iv.label === "NB-2a"))
          f.push(`IN-4: refusal outside a named control (${iv.label})`);
      }
      for (const r of RRPS) {
        const t = r.terminal;
        if (t === null || t.json === undefined) continue;
        const logs = JSON.parse(String(t.json)).logs;
        if (
          logs.ingressLog.some((x: any) => x.verdict === "REFUSED") &&
          r.runId !== "NB-1a"
        )
          f.push(`IN-4: refusal in ${r.runId}`);
      }
      // (b) call sites: every pair counted at least once over the runner and every RRP
      const total: Record<string, number> = {};
      for (const s of srcs)
        for (const [k, n] of Object.entries(s.counts))
          total[k] = (total[k] ?? 0) + Number(n);
      const missing: string[] = [];
      for (const [cs, spec] of Object.entries(PSR1_V1_WITNESS_SPECS))
        for (const p of Object.keys(spec)) {
          const k = `${cs}|${p}`;
          if (PSR1_V1_WITNESS_OPTIONAL.includes(k)) continue;
          if (!(total[k] >= 1)) missing.push(k);
        }
      if (missing.length > 0) f.push(`AC-20(b) missing ${missing}`);
      // (d) the adjacent pairs and (e) Class B kept exact
      if (!(FCTL["F-4"] as any)?.ok || !(FCTL["F-5"] as any)?.ok)
        f.push("F-4/F-5");
      const altWarm = TIMING.altWarmup as any;
      if (
        altWarm === undefined ||
        BigInt(altWarm.processedAtUse) <= BigInt(altWarm.lastExtendedSlot)
      )
        f.push("ALT warm-up");
      writeEvidence(
        "E-19.json",
        json({ total, missing, refusedByControl, idsAdmitted: [...allIds] })
      );
      check("AC-20", f.length === 0, f);
    }
  );

  step(
    "E-18 — measurements; every PSR transaction ≤ 1,232 (AC-19, suite part)",
    async () => {
      const f: string[] = [];
      for (const m of MEAS)
        if (
          Number(m.wireLength) > PSR1_V1_PACKET_DATA_SIZE &&
          m.label !== "T-3a"
        )
          f.push(`${m.label} ${m.wireLength}`);
      const rents = [...RENT].map(([n, v]) => ({
        bytes: n,
        lamports: v.toString(),
      }));
      // §10 wall clock: every landed transaction has its send-to-confirmed and
      // send-to-finalized observations.
      for (const l of LANDED)
        if (
          !SEND_TIMINGS.some(
            (t) =>
              t.signature === l.signature &&
              t.sendToConfirmedMs !== null &&
              t.sendToFinalizedMs !== null
          )
        )
          f.push(`no send timing for ${l.label}`);
      // §10 fees: D1 and S2 carry the estimate read before their first send.
      for (const label of ["D1", "S2"])
        if (
          typeof MEAS.find((m) => m.label === label)?.feeForMessage !== "string"
        )
          f.push(`no pre-send fee estimate for ${label}`);
      const wall = {
        wholeRunSeconds: (Date.now() - T0) / 1000,
        proofs: PROOFS,
        sendTimings: SEND_TIMINGS,
      };
      const meas = {
        run: evidenceRun(),
        measurements: MEAS,
        rent: rents,
        wallClock: wall,
        timing: TIMING,
        offsets: Object.fromEntries(
          Object.entries(OFFSETS).map(([k, v]) => [k, v.toString()])
        ),
      };
      const lines: string[] = [];
      lines.push(
        "| Transaction | Wire bytes | Message bytes | Signatures | Lookups (w/r) | Zero-lookup bytes | Fee | Fee estimate before the send | CU consumed | Simulated CU | err |"
      );
      lines.push("|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---|");
      for (const m of MEAS)
        lines.push(
          `| ${m.label} | ${m.wireLength} | ${m.messageLength} | ${
            m.signatures
          } | ${m.lookups} (${m.lookupWritable}/${m.lookupReadonly}) | ${
            m.zeroLookupWireLength ?? "—"
          } | ${m.fee ?? "—"} | ${m.feeForMessage ?? "—"} | ${
            m.computeUnitsConsumed ?? "—"
          } | ${m.simulatedUnits ?? "—"} | ${m.err ?? "—"} |`
        );
      lines.push("");
      lines.push(
        "| Awaited signature | Send to confirmed, ms | Send to finalized, ms | Status polls |"
      );
      lines.push("|---|---:|---:|---:|");
      const ms = (v: number | null): string =>
        v === null ? "—" : v.toFixed(1);
      for (const t of SEND_TIMINGS)
        lines.push(
          `| ${t.label} | ${ms(t.sendToConfirmedMs)} | ${ms(
            t.sendToFinalizedMs
          )} | ${t.polls} |`
        );
      lines.push("");
      lines.push(
        `Send timings run from this machine's clock at the first forwarded send to the status poll that first reported the level (poll period ${STATUS_POLL_MS} ms); each is an upper bound, and a level first seen as already finalized bounds both.`
      );
      lines.push("");
      lines.push("| Rent: bytes | lamports |");
      lines.push("|---:|---:|");
      for (const r of rents) lines.push(`| ${r.bytes} | ${r.lamports} |`);
      lines.push("");
      lines.push("| Proof | seconds |");
      lines.push("|---|---:|");
      for (const p of PROOFS)
        lines.push(`| ${p.label} | ${p.seconds.toFixed(3)} |`);
      lines.push("");
      lines.push(
        `Whole run (this machine): ${wall.wholeRunSeconds.toFixed(
          1
        )} s. Priority fee: zero by construction. Compute-unit limit requested: 1,400,000.`
      );
      const md = lines.join("\n") + "\n";
      writeEvidence("measurements.json", json(meas));
      writeEvidence("measurements.md", md);
      writeEvidence("gate_decisions.json", json(gateDecisions));
      // Offline re-evaluation of every retained gate decision.
      const reeval: unknown[] = [];
      for (const g of gateDecisions) {
        const inp: any = g.input;
        if (inp === null || g.decision === null) continue;
        const core = deserializePsr1SubmissionCore(
          Buffer.from(inp.coreHex, "hex")
        );
        const fs_ =
          inp.finalizedSlot.kind === "SLOT"
            ? {
                kind: "SLOT",
                commitment: inp.finalizedSlot.commitment,
                slot: BigInt(inp.finalizedSlot.slot),
              }
            : { kind: "UNAVAILABLE" };
        const pa = inp.publicationAccount;
        const pub =
          pa.kind === "ACCOUNT"
            ? {
                kind: "ACCOUNT",
                commitment: pa.commitment,
                contextSlot: BigInt(pa.contextSlot),
                address: fromHex(pa.address),
                state: pa.state.exists
                  ? {
                      exists: true,
                      owner: fromHex(pa.state.owner),
                      lamports: BigInt(pa.state.lamports),
                      executable: pa.state.executable,
                      data: fromHex(pa.state.data),
                    }
                  : { exists: false },
              }
            : { kind: "UNAVAILABLE" };
        const d = psr1V1ZeroInputReplacementGate({
          core,
          programId: fromHex(inp.programId),
          finalizedSlot: fs_ as never,
          publicationAccount: pub as never,
        });
        const same =
          d.decision === (g.decision as any).decision &&
          canon(
            d.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" ? d.reasons : []
          ) === canon((g.decision as any).reasons);
        reeval.push({ label: g.label, decision: d.decision, same });
        if (!same) f.push(`offline re-evaluation ${g.label}`);
      }
      writeEvidence("gate_reevaluation.json", json(reeval));
      check("AC-19(suite)", f.length === 0, f);
    }
  );
});
