// PSR-1 Lite V1 — B14 submission and recovery boundary (#1).
//
// Authority: the B14 local-validator implementation contract V7
// (SHA-256 afafd1a4…6264), adopted and sealed by the V7 owner adoption and seal record
// (SHA-256 bf7defb1…ad59). Sections cited as §n are V7's.
//
// This module is the RPC-to-JavaScript boundary of the B14 rehearsal:
//
// - cluster binding (§6.3) and the per-method RPC adapters with the numeric ingress (§6.9.2);
// - the structural call-site witness for every B10–B13 call with an RPC-derived argument (§6.9.3);
// - finalized observation and history acquisition (§6.4);
// - the module-owned, in-memory attempt journal with the ZI-R gate placement and the
//   existing-core rule T1–T7 before and after its single send site (§6.5–§6.7);
// - recipient recovery and the entry point of the recipient-only process (§6.8).
//
// Module rules (§6.1): it imports only @solana/web3.js, @anchor-lang/core (for
// utils.bytes.bs58), the named lib/psr1 modules and the single named import initPsr1Delivery.
// It creates no network transport except the RRP's relay-backed Connection, holds no keys,
// never signs, and issues RPC calls one at a time. SHA-256 is implemented locally below
// because no hashing module is on the import list.

import {
  AddressLookupTableAccount,
  Connection,
  PublicKey,
  SendTransactionError,
  TransactionInstruction,
  TransactionMessage,
  VersionedMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import { utils } from "@anchor-lang/core";

import { psr1V1ZeroInputReplacementGate } from "../../lib/psr1/replacement_gate";
import type {
  Psr1ZirAccountObservation,
  Psr1ZirDecision,
  Psr1ZirGateInput,
  Psr1ZirSlotObservation,
} from "../../lib/psr1/replacement_gate";
import {
  abandonAttempt,
  createLiveAttemptRecord,
  observeAcceptance,
  observeExpiry,
  observeTidCollision,
  promoteReplacement,
  rebuildRequirementForTerminatedAttempt,
  refreshOuterEnvelope,
  retransmitValidAttempt,
} from "../../lib/psr1/attempt_lifecycle";
import type {
  Psr1AttemptRecord,
  Psr1SubmissionOutcome,
} from "../../lib/psr1/attempt_lifecycle";
import {
  Psr1DeploymentRefusal,
  psr1V1Deployment,
  psr1V1DomainRegistrationAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
  psr1V1VerifierConfigAddress,
} from "../../lib/psr1/deployment";
import type { Psr1V1Deployment } from "../../lib/psr1/deployment";
import {
  PSR1_V1_IX_TRANSITION,
  Psr1InstructionRefusal,
  buildPsr1V1TransitionInstruction,
  decodePsr1V1TransitionData,
  psr1V1ComputeUnitLimitInstruction,
  psr1V1TransitionArgsFromCore,
} from "../../lib/psr1/instruction";
import type {
  Psr1V1TransitionAccounts,
  Psr1V1TransitionArgs,
} from "../../lib/psr1/instruction";
import {
  assertPsr1V1PresubmissionBind,
  psr1V1ProgramSideStatement,
} from "../../lib/psr1/transition_intent";
import {
  Psr1HistoryRefusal,
  psr1V1MembershipPath,
  psr1V1ReplayShard,
  psr1V1TransitionInvocations,
} from "../../lib/psr1/history";
import type {
  Psr1ObservedTransaction,
  Psr1V1ShardReplay,
  Psr1V1TransitionInvocation,
} from "../../lib/psr1/history";
import {
  Psr1RecipientRefusal,
  psr1V1RecipientScan,
} from "../../lib/psr1/recipient";
import type { Psr1V1RecoveredOpening } from "../../lib/psr1/recipient";
import {
  Psr1AccountDecodeRefusal,
  decodePsr1V1DomainRegistration,
  decodePsr1V1ShardFrontier,
  decodePsr1V1TransitionAcceptedEvent,
  decodePsr1V1VerifierConfigHead,
} from "../../lib/psr1/accounts";
import type {
  Psr1AccountSnapshot,
  Psr1V1DecodedFrontier,
  Psr1V1TransitionAcceptedEvent,
} from "../../lib/psr1/accounts";
import {
  psr1V1BindInputFromPhysicalLeaves,
  serializePsr1SubmissionCore,
} from "../../lib/psr1/submission_core";
import type {
  Psr1ArtifactIdentity,
  Psr1SubmissionCore,
} from "../../lib/psr1/submission_core";
import type { Psr1V1TreeRefusal } from "../../lib/psr1/tree";
import { initPsr1Delivery } from "../../lib/psr1/delivery";

const bs58 = utils.bytes.bs58;

// ── Constants ─────────────────────────────────────────────────────────────────

/** §6.8.2 step 5: a reserved name that never resolves; nothing contacts it. */
export const PSR1_V1_RRP_RELAY_ENDPOINT = "http://psr1-rrp.invalid/";
/** Solana's packet limit (B12C §20.5). */
export const PSR1_V1_PACKET_DATA_SIZE = 1232;

const KEY_BYTES = 32;
const DESTINATION_ACCOUNT = 2;
const RING_LEN = 32;

// ── Refusals ─────────────────────────────────────────────────────────────────

/** Every refusal #1 raises. `cause` is a closed upper-case code. */
export class Psr1SubmissionRefusal extends Error {
  readonly cause: string;
  readonly detail: string;

  constructor(cause: string, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1SubmissionRefusal";
    this.cause = cause;
    this.detail = detail;
    Object.setPrototypeOf(this, Psr1SubmissionRefusal.prototype);
  }
}

/** §6.8.2 step 5: the relay's rejection — an `Error`, so web3.js propagates it. */
export class Psr1RrpRelayError extends Error {
  constructor(detail: string) {
    super(`RRP_RELAY: ${detail}`);
    this.name = "Psr1RrpRelayError";
    Object.setPrototypeOf(this, Psr1RrpRelayError.prototype);
  }
}

function refuse(cause: string, detail: string): never {
  throw new Psr1SubmissionRefusal(cause, detail);
}

function causeOf(e: unknown): string {
  if (e !== null && typeof e === "object") {
    const c = (e as { cause?: unknown }).cause;
    if (typeof c === "string") return c;
    const n = (e as { name?: unknown }).name;
    if (typeof n === "string") return n;
  }
  return "UNKNOWN";
}

function messageOf(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ── SHA-256 (FIPS 180-4), local: no hashing module is on §6.1's import list ──────

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** SHA-256 of `bytes`, as lowercase hex. */
export function psr1V1Sha256Hex(bytes: Uint8Array): string {
  const len = bytes.length;
  const padded = new Uint8Array(((len + 9 + 63) >>> 6) << 6);
  padded.set(bytes);
  padded[len] = 0x80;
  const bitLen = BigInt(len) * 8n;
  for (let i = 0; i < 8; i += 1)
    padded[padded.length - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < padded.length; off += 64) {
    for (let t = 0; t < 16; t += 1)
      w[t] =
        (padded[off + 4 * t] << 24) |
        (padded[off + 4 * t + 1] << 16) |
        (padded[off + 4 * t + 2] << 8) |
        padded[off + 4 * t + 3];
    for (let t = 16; t < 64; t += 1) {
      const s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
      const s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }
    let a = h[0],
      b = h[1],
      c = h[2],
      d = h[3],
      e = h[4],
      f = h[5],
      g = h[6],
      k = h[7];
    for (let t = 0; t < 64; t += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (k + s1 + ch + SHA256_K[t] + w[t]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) >>> 0;
      k = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + k) >>> 0;
  }
  let out = "";
  for (let i = 0; i < 8; i += 1) out += h[i].toString(16).padStart(8, "0");
  return out;
}

// ── Bytes (AR-2, AR-10) ───────────────────────────────────────────────────────

const TYPED_ARRAY_NAME = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag
)?.get;
const TYPED_ARRAY_LENGTH = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  "length"
)?.get;

function isIntrinsicUint8Array(v: unknown): boolean {
  try {
    return (
      TYPED_ARRAY_NAME !== undefined &&
      TYPED_ARRAY_NAME.call(v) === "Uint8Array"
    );
  } catch {
    return false;
  }
}

/** AR-2: a fresh `Uint8Array`, filled by indexed copy from an intrinsic `Uint8Array` view. */
function copyBytes(v: unknown, what: string): Uint8Array {
  if (!isIntrinsicUint8Array(v) || TYPED_ARRAY_LENGTH === undefined)
    refuse("ADAPTER_INVARIANT", `${what} is not a Uint8Array view`);
  const src = v as Uint8Array;
  const n = TYPED_ARRAY_LENGTH.call(src) as number;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 1) out[i] = src[i];
  return out;
}

function keyCopy(k: PublicKey): Uint8Array {
  return copyBytes(k.toBytes(), "public key");
}

/** AR-10: base58 through utils.bytes.bs58, accepted only if it re-encodes to itself. */
function fromBase58(s: unknown, what: string): Uint8Array {
  if (typeof s !== "string")
    refuse("ADAPTER_INVARIANT", `${what} is not a string`);
  let decoded: Uint8Array;
  try {
    decoded = bs58.decode(s as string);
  } catch {
    refuse("ADAPTER_INVARIANT", `${what} is not base58`);
  }
  const out = copyBytes(decoded, what);
  if (bs58.encode(Buffer.from(out)) !== s)
    refuse("ADAPTER_INVARIANT", `${what} is not canonical base58`);
  return out;
}

/** AR-10: base64 with `Buffer.from(s, "base64")`, accepted only if it re-encodes to `s`. */
function fromBase64(s: unknown, what: string): Uint8Array {
  if (typeof s !== "string")
    refuse("ADAPTER_INVARIANT", `${what} is not a string`);
  const b = Buffer.from(s as string, "base64");
  if (b.toString("base64") !== s)
    refuse("ADAPTER_INVARIANT", `${what} is not canonical base64`);
  return copyBytes(b, what);
}

const toBase58 = (b: Uint8Array): string => bs58.encode(Buffer.from(b));
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * A fresh, frozen deep copy built from own data properties only (AR-1, AR-2): plain objects
 * become `Object.prototype` literals, arrays plain arrays, byte views fresh `Uint8Array`s.
 * A `PublicKey` (always `binding.programId` or a key the caller supplied) is kept as is.
 * Accessors, symbols and other prototypes are refused, so no getter is ever invoked.
 */
function fresh<T>(v: T, what = "value"): T {
  if (v === null || typeof v !== "object") return v;
  if (v instanceof PublicKey) return v;
  if (isIntrinsicUint8Array(v)) return copyBytes(v, what) as unknown as T;
  if (Array.isArray(v)) {
    const out = (v as unknown[]).map((x, i) => fresh(x, `${what}[${i}]`));
    return Object.freeze(out) as unknown as T;
  }
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null)
    refuse("ADAPTER_INVARIANT", `${what} is not a plain object`);
  const out: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(v as object)) {
    if (typeof key === "symbol")
      refuse("ADAPTER_INVARIANT", `${what} carries a symbol key`);
    const d = Object.getOwnPropertyDescriptor(v as object, key);
    if (d === undefined || !("value" in d))
      refuse("ADAPTER_INVARIANT", `${what}.${key} is not a data property`);
    out[key] = fresh(d.value, `${what}.${key}`);
  }
  return Object.freeze(out) as unknown as T;
}

/**
 * The JSON form of an RRP message or record (§6.8.2 step 7): bigints as decimal strings,
 * bytes as lowercase hex, numbers as safe integers, public keys as base58.
 */
export function psr1V1JsonOf(v: unknown): string {
  return JSON.stringify(v, function (this: unknown, key: string, x: unknown) {
    const own = (this as Record<string, unknown>)[key];
    if (typeof own === "bigint") return own.toString();
    if (isIntrinsicUint8Array(own)) return hexOf(own as Uint8Array);
    if (own instanceof PublicKey) return own.toBase58();
    if (typeof own === "number" && !Number.isSafeInteger(own))
      refuse("ADAPTER_INVARIANT", `${key} is not a safe integer`);
    return x;
  });
}

// ── The event sequence, the call log and the ingress (§6.9.2) ─────────────────

export interface Psr1V1CallLogEntry {
  readonly kind: "RPC_CALL";
  readonly seq: number;
  readonly ordinal: number;
  readonly method: string;
}

export interface Psr1V1IngressRecord {
  readonly seq: number;
  readonly ordinal: number;
  readonly ingressId: string;
  readonly fieldPath: string;
  readonly raw: string;
  readonly rawType: string;
  readonly verdict: "ADMITTED" | "REFUSED";
}

export interface Psr1V1WitnessEvent {
  readonly seq: number;
  readonly ordinal: number;
  readonly callSiteId: string;
}

let SEQ = 0;
let ORDINAL = 0;
let CURRENT_ORDINAL = 0;
let IN_FLIGHT = false;
const CALL_LOG: Psr1V1CallLogEntry[] = [];
const INGRESS_LOG: Psr1V1IngressRecord[] = [];
const WITNESS_EVENTS: Psr1V1WitnessEvent[] = [];
const WITNESS_COUNTS = new Map<string, number>();

export const psr1V1CallLog = (): readonly Psr1V1CallLogEntry[] =>
  Object.freeze(CALL_LOG.slice());
export const psr1V1IngressLog = (): readonly Psr1V1IngressRecord[] =>
  Object.freeze(INGRESS_LOG.slice());
export const psr1V1WitnessEvents = (): readonly Psr1V1WitnessEvent[] =>
  Object.freeze(WITNESS_EVENTS.slice());
/** `{ "<callSiteId>|<fieldPath>": count }`. */
export function psr1V1BoundaryWitnessCounts(): Readonly<
  Record<string, number>
> {
  const out: Record<string, number> = {};
  for (const [k, n] of WITNESS_COUNTS) out[k] = n;
  return Object.freeze(out);
}

/** The single helper every RPC call goes through: one at a time, logged first. */
async function rpc<T>(method: string, call: () => Promise<T>): Promise<T> {
  if (IN_FLIGHT)
    refuse(
      "ADAPTER_INVARIANT",
      `a second RPC call (${method}) while one is in flight`
    );
  IN_FLIGHT = true;
  ORDINAL += 1;
  CURRENT_ORDINAL = ORDINAL;
  CALL_LOG.push(
    Object.freeze({
      kind: "RPC_CALL" as const,
      seq: ++SEQ,
      ordinal: ORDINAL,
      method,
    })
  );
  try {
    return await call();
  } finally {
    IN_FLIGHT = false;
  }
}

/**
 * AR-3: integral, `0 ≤ x ≤ 2^53 − 1`, and a JavaScript `number`. Anything else — a value at or
 * above `2^53`, negative, fractional, `NaN`, infinite, a string or a bigint — is refused.
 */
export function psr1V1SafeU53(x: unknown): bigint {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0)
    refuse(
      "UNSAFE_INTEGER",
      `not an admissible unsigned integer: ${String(x)}`
    );
  return BigInt(x);
}

/**
 * The ingress (§6.9.2): `psr1V1SafeU53` on the raw value with no step in between, then the
 * record, then the value in the consumer's schema type. A refusal throws `UNSAFE_INTEGER`.
 */
export function psr1V1RpcInteger(
  ingressId: string,
  fieldPath: string,
  raw: unknown,
  target: "bigint" | "number"
): bigint | number {
  let verdict: "ADMITTED" | "REFUSED" = "ADMITTED";
  try {
    psr1V1SafeU53(raw);
  } catch {
    verdict = "REFUSED";
  }
  INGRESS_LOG.push(
    Object.freeze({
      seq: ++SEQ,
      ordinal: CURRENT_ORDINAL,
      ingressId,
      fieldPath,
      raw: String(raw),
      rawType: typeof raw,
      verdict,
    })
  );
  if (verdict === "REFUSED")
    refuse(
      "UNSAFE_INTEGER",
      `${ingressId} ${fieldPath} refused raw ${String(raw)}`
    );
  return target === "bigint" ? BigInt(raw as number) : (raw as number);
}

const big = (id: string, path: string, raw: unknown): bigint =>
  psr1V1RpcInteger(id, path, raw, "bigint") as bigint;
const num = (id: string, path: string, raw: unknown): number =>
  psr1V1RpcInteger(id, path, raw, "number") as number;

// ── The structural witness (§6.9.3) ──────────────────────────────────────────

type Kind =
  | "bigint"
  | "number"
  | "boolean"
  | "string"
  | "null"
  | "bytes"
  | "pubkey"
  | "opaque";
type WitnessSpec = Readonly<Record<string, readonly Kind[]>>;

const SNAP = (p: string): Record<string, Kind[]> => ({
  [`${p}.address`]: ["bytes"],
  [`${p}.owner`]: ["bytes"],
  [`${p}.lamports`]: ["bigint"],
  [`${p}.executable`]: ["boolean"],
  [`${p}.data`]: ["bytes"],
});
const TXS = (p: string): Record<string, Kind[]> => ({
  [`${p}[*].signature`]: ["bytes"],
  [`${p}[*].slot`]: ["bigint"],
  [`${p}[*].blockIndex`]: ["number"],
  [`${p}[*].succeeded`]: ["boolean"],
  [`${p}[*].accountKeys[*]`]: ["bytes"],
  [`${p}[*].instructions[*].programIdIndex`]: ["number"],
  [`${p}[*].instructions[*].accounts[*]`]: ["number"],
  [`${p}[*].instructions[*].data`]: ["bytes"],
  [`${p}[*].innerInstructions[*].topLevelIndex`]: ["number"],
  [`${p}[*].innerInstructions[*].instructions[*].programIdIndex`]: ["number"],
  [`${p}[*].innerInstructions[*].instructions[*].accounts[*]`]: ["number"],
  [`${p}[*].innerInstructions[*].instructions[*].data`]: ["bytes"],
});
const DECODED_FRONTIER = (p: string): Record<string, Kind[]> => ({
  [`${p}.shardId`]: ["bigint"],
  [`${p}.bump`]: ["number"],
  [`${p}.nextAppendIndex`]: ["number"],
  [`${p}.levels[*]`]: ["bigint"],
  [`${p}.ringEntries[*]`]: ["bigint"],
  [`${p}.ringNext`]: ["number"],
});
const INVOCATION = (p: string): Record<string, Kind[]> => ({
  [`${p}.signature`]: ["bytes"],
  [`${p}.slot`]: ["bigint"],
  [`${p}.blockIndex`]: ["number"],
  [`${p}.topLevelIndex`]: ["number"],
  [`${p}.innerIndex`]: ["number", "null"],
  [`${p}.accounts[*]`]: ["bytes"],
  [`${p}.args.proofA`]: ["bytes"],
  [`${p}.args.proofB`]: ["bytes"],
  [`${p}.args.proofC`]: ["bytes"],
  [`${p}.args.ephemeralPublic`]: ["bigint"],
  [`${p}.args.wLo`]: ["bigint"],
  [`${p}.args.wHi`]: ["bigint"],
  [`${p}.args.admitLamports`]: ["bigint"],
  [`${p}.args.settleLamports`]: ["bigint"],
  [`${p}.args.inputs[*].rootIndex`]: ["number"],
  [`${p}.args.inputs[*].nullifier`]: ["bigint"],
  [`${p}.args.outputs[*].commitment`]: ["bigint"],
  [`${p}.args.outputs[*].payload[*]`]: ["bigint"],
});

/** The witnessed fields of every call site (§6.9.3), with their declared primitive types. */
export const PSR1_V1_WITNESS_SPECS: Readonly<Record<string, WitnessSpec>> =
  Object.freeze({
    "CS-GATE": {
      core: ["opaque"],
      programId: ["bytes"],
      "finalizedSlot.kind": ["string"],
      "finalizedSlot.commitment": ["string"],
      "finalizedSlot.slot": ["bigint"],
      "publicationAccount.kind": ["string"],
      "publicationAccount.commitment": ["string"],
      "publicationAccount.contextSlot": ["bigint"],
      "publicationAccount.address": ["bytes"],
      "publicationAccount.state.exists": ["boolean"],
      "publicationAccount.state.owner": ["bytes"],
      "publicationAccount.state.lamports": ["bigint"],
      "publicationAccount.state.executable": ["boolean"],
      "publicationAccount.state.data": ["bytes"],
    },
    "CS-INV": { programId: ["bytes"], ...TXS("transactions") },
    "CS-REPLAY": {
      programId: ["bytes"],
      shardId: ["bigint"],
      ...TXS("transactions"),
      ...SNAP("frontier"),
      "frontier.contextSlot": ["bigint"],
    },
    "CS-SCAN": {
      recipientSecret: ["bigint"],
      programId: ["bytes"],
      ...SNAP("configAccount"),
      ...INVOCATION("transition"),
      ...SNAP("publicationRecordAccount"),
    },
    "CS-TID": { b03: ["bigint"], ephemeralPublic: ["bigint"] },
    "CS-RECADDR": { programId: ["pubkey"], tid: ["bigint"] },
    "CS-PATH": {
      "replay.programId": ["bytes"],
      "replay.shardId": ["bigint"],
      "replay.contextSlot": ["bigint"],
      "replay.insertions[*].leafIndex": ["number"],
      "replay.insertions[*].signature": ["bytes"],
      "replay.insertions[*].slot": ["bigint"],
      "replay.insertions[*].blockIndex": ["number"],
      "replay.insertions[*].topLevelIndex": ["number"],
      "replay.insertions[*].innerIndex": ["number", "null"],
      "replay.insertions[*].outputPosition": ["number"],
      "replay.insertions[*].commitment": ["bigint"],
      "replay.insertions[*].ephemeralPublic": ["bigint"],
      "replay.batches[*].signature": ["bytes"],
      "replay.batches[*].topLevelIndex": ["number"],
      "replay.batches[*].innerIndex": ["number", "null"],
      "replay.batches[*].firstLeafIndex": ["number"],
      "replay.batches[*].insertedCount": ["number"],
      "replay.batches[*].postRoot": ["bigint", "null"],
      ...DECODED_FRONTIER("replay.frontier"),
      ...DECODED_FRONTIER("frontier"),
      leafIndex: ["number"],
      rootIndex: ["number"],
    },
    "CS-DEC": { programId: ["pubkey"], ...SNAP("snapshot") },
    "CS-EVT": { eventData: ["bytes"] },
    "CS-CTX": {
      args: ["opaque"],
      "ctx.deployment": ["opaque"],
      "ctx.chainId": ["bigint"],
      "ctx.destinationShardId": ["bigint"],
      "ctx.sources[*].shardId": ["bigint"],
      "ctx.sources[*].ringEntries[*]": ["bigint"],
      "ctx.domain": ["null"],
      "ctx.domain.interfaceIdentity": ["bigint"],
      "ctx.domain.depositor": ["bytes", "null"],
      "ctx.domain.recipient": ["bytes", "null"],
      core: ["opaque"],
      "statement.leaves[*]": ["bigint"],
      "statement.bind": ["bigint"],
      "statement.b17": ["bigint"],
      "statement.b18": ["bigint"],
    },
    "CS-F15": {
      record: ["opaque"],
      core: ["opaque"],
      expectedVersion: ["number"],
      observedSlot: ["bigint"],
      currentArtifact: ["opaque"],
      outcome: ["string"],
      "proposedLeaves[*]": ["bigint"],
      proposedCircuitSourceHashSha256: ["string"],
      freshnessMaterialId: ["string"],
      allRequiredSignaturesPresent: ["boolean"],
    },
  });

/** Paths a run may legitimately never visit (a null that no B14 transition produces). */
export const PSR1_V1_WITNESS_OPTIONAL: readonly string[] = Object.freeze([
  "CS-CTX|ctx.domain",
]);

function kindOf(v: unknown): Kind | "object" | "array" | "invalid" {
  if (v === null) return "null";
  switch (typeof v) {
    case "bigint":
      return "bigint";
    case "number":
      return "number";
    case "boolean":
      return "boolean";
    case "string":
      return "string";
    case "object":
      break;
    default:
      return "invalid";
  }
  if (isIntrinsicUint8Array(v))
    return Object.getPrototypeOf(v) === Uint8Array.prototype
      ? "bytes"
      : "invalid";
  if (v instanceof PublicKey)
    return Object.getPrototypeOf(v) === PublicKey.prototype
      ? "pubkey"
      : "invalid";
  if (Array.isArray(v))
    return Object.getPrototypeOf(v) === Array.prototype ? "array" : "invalid";
  return Object.getPrototypeOf(v) === Object.prototype ? "object" : "invalid";
}

/**
 * Walk one call site's argument (§6.9.3): plain objects with own data properties only,
 * byte fields as genuine `Uint8Array.prototype` views (never `Buffer`), and every leaf of
 * the primitive type its call site declares. A violation throws `ADAPTER_INVARIANT`; nothing
 * is claimed about where a value came from.
 */
function witness(callSiteId: string, value: unknown): void {
  const spec = PSR1_V1_WITNESS_SPECS[callSiteId];
  if (spec === undefined)
    refuse("ADAPTER_INVARIANT", `unknown call site ${callSiteId}`);
  const visits: string[] = [];
  const walk = (v: unknown, path: string): void => {
    const declared = path === "" ? undefined : spec[path];
    if (declared !== undefined && declared.includes("opaque")) {
      if (v === null || typeof v !== "object")
        refuse(
          "ADAPTER_INVARIANT",
          `${callSiteId} ${path}: opaque value missing`
        );
      visits.push(path);
      return;
    }
    const k = kindOf(v);
    if (k === "invalid")
      refuse(
        "ADAPTER_INVARIANT",
        `${callSiteId} ${path}: not a plain value (AR-1/AR-2)`
      );
    if (k === "object") {
      for (const key of Reflect.ownKeys(v as object)) {
        if (typeof key === "symbol")
          refuse("ADAPTER_INVARIANT", `${callSiteId} ${path}: symbol key`);
        const d = Object.getOwnPropertyDescriptor(v as object, key);
        if (d === undefined || !("value" in d))
          refuse("ADAPTER_INVARIANT", `${callSiteId} ${path}.${key}: accessor`);
        walk(d.value, path === "" ? key : `${path}.${key}`);
      }
      return;
    }
    if (k === "array") {
      const arr = v as unknown[];
      for (const key of Reflect.ownKeys(arr)) {
        if (key === "length") continue;
        const i = typeof key === "string" ? Number(key) : NaN;
        if (
          !Number.isInteger(i) ||
          i < 0 ||
          i >= arr.length ||
          String(i) !== key
        )
          refuse("ADAPTER_INVARIANT", `${callSiteId} ${path}: non-element key`);
        const d = Object.getOwnPropertyDescriptor(arr, key);
        if (d === undefined || !("value" in d))
          refuse("ADAPTER_INVARIANT", `${callSiteId} ${path}[${i}]: accessor`);
      }
      for (let i = 0; i < arr.length; i += 1)
        if (!Object.prototype.hasOwnProperty.call(arr, i))
          refuse("ADAPTER_INVARIANT", `${callSiteId} ${path}: hole`);
      arr.forEach((x) => walk(x, `${path}[*]`));
      return;
    }
    if (declared === undefined || !declared.includes(k as Kind))
      refuse(
        "ADAPTER_INVARIANT",
        `${callSiteId} ${path}: ${k} is not the declared ${
          declared === undefined ? "(undeclared)" : declared.join("|")
        }`
      );
    visits.push(path);
  };
  walk(value, "");
  WITNESS_EVENTS.push(
    Object.freeze({ seq: ++SEQ, ordinal: CURRENT_ORDINAL, callSiteId })
  );
  for (const p of visits) {
    const key = `${callSiteId}|${p}`;
    WITNESS_COUNTS.set(key, (WITNESS_COUNTS.get(key) ?? 0) + 1);
  }
}

// ── Adapters: one per RPC method (§6.9.2) ─────────────────────────────────────

type Commitment = "processed" | "confirmed" | "finalized";

async function rpcGenesisHash(connection: Connection): Promise<string> {
  const h = await rpc("getGenesisHash", () => connection.getGenesisHash());
  if (typeof h !== "string")
    refuse("ADAPTER_INVARIANT", "genesis hash is not a string");
  fromBase58(h, "genesis hash");
  return h;
}

/** `getSlot`: I-SLOT-F at finalized, I-SLOT-P at processed. */
async function rpcSlot(
  connection: Connection,
  commitment: "processed" | "finalized"
): Promise<bigint> {
  const r = await rpc("getSlot", () => connection.getSlot({ commitment }));
  return big(commitment === "finalized" ? "I-SLOT-F" : "I-SLOT-P", "result", r);
}

export interface Psr1V1AccountRead {
  readonly contextSlot: bigint;
  readonly snapshot: Psr1AccountSnapshot | null;
}

/** `getAccountInfo`: I-CTX, then I-LAMP, before anything else is read (AR-6, AR-7). */
async function rpcAccount(
  connection: Connection,
  address: PublicKey,
  commitment: Commitment,
  minContextSlot: bigint | null
): Promise<Psr1V1AccountRead> {
  const config =
    minContextSlot === null
      ? { commitment }
      : { commitment, minContextSlot: Number(minContextSlot) };
  const r = await rpc("getAccountInfo", () =>
    connection.getAccountInfoAndContext(address, config)
  );
  const contextSlot = big("I-CTX", "context.slot", r.context.slot);
  if (r.value === null) return Object.freeze({ contextSlot, snapshot: null });
  const lamports = big("I-LAMP", "value.lamports", r.value.lamports);
  if (typeof r.value.executable !== "boolean")
    refuse("ACCOUNT_SCHEMA", "executable is not a boolean (AR-7)");
  return Object.freeze({
    contextSlot,
    snapshot: Object.freeze({
      address: keyCopy(address),
      owner: keyCopy(r.value.owner),
      lamports,
      executable: r.value.executable,
      data: copyBytes(r.value.data, "account data"),
    }),
  });
}

/** `getSignaturesForAddress`: only the signature strings are read. */
async function rpcSignaturesPage(
  connection: Connection,
  address: PublicKey,
  before: string | undefined,
  minContextSlot: bigint
): Promise<readonly string[]> {
  const opts =
    before === undefined
      ? { limit: 1000, minContextSlot: Number(minContextSlot) }
      : { before, limit: 1000, minContextSlot: Number(minContextSlot) };
  const r = await rpc("getSignaturesForAddress", () =>
    connection.getSignaturesForAddress(address, opts, "finalized")
  );
  return Object.freeze(
    r.map((e, i) => {
      fromBase58(e.signature, `signature page[${i}]`);
      return e.signature;
    })
  );
}

export interface Psr1V1ObservedInnerInstruction {
  readonly programIdIndex: number;
  readonly accounts: readonly number[];
  readonly data: Uint8Array;
  readonly stackHeight: number | null;
}

export interface Psr1V1TransactionRead {
  readonly signature: string;
  readonly slot: bigint;
  readonly errJson: string;
  readonly succeeded: boolean;
  readonly fee: bigint;
  readonly preBalances: readonly bigint[];
  readonly postBalances: readonly bigint[];
  readonly computeUnitsConsumed: bigint | null;
  readonly version: string;
  readonly signatures: readonly string[];
  readonly recentBlockhash: string;
  readonly messageBytes: Uint8Array;
  readonly staticKeys: readonly Uint8Array[];
  readonly loadedWritable: readonly Uint8Array[];
  readonly loadedReadonly: readonly Uint8Array[];
  readonly instructions: readonly {
    readonly programIdIndex: number;
    readonly accounts: readonly number[];
    readonly data: Uint8Array;
  }[];
  readonly innerInstructions:
    | null
    | readonly {
        readonly index: number;
        readonly instructions: readonly Psr1V1ObservedInnerInstruction[];
      }[];
  readonly logMessages: readonly string[];
}

/**
 * `getTransaction` at finalized with v0 support. The ingress runs on receipt in this
 * order: I-TX-SLOT, I-TX-IX, I-TX-INNER, I-TX-FEE, I-TX-BAL, I-TX-CU; nothing else is read
 * before. A `null` result is returned as `null` and has no map-listed field.
 */
async function rpcTransaction(
  connection: Connection,
  signature: string
): Promise<Psr1V1TransactionRead | null> {
  const r = await rpc("getTransaction", () =>
    connection.getTransaction(signature, {
      commitment: "finalized",
      maxSupportedTransactionVersion: 0,
    })
  );
  if (r === null) return null;
  const slot = big("I-TX-SLOT", "slot", r.slot);
  const msg = r.transaction.message;
  const top = msg.compiledInstructions.map((ix, j) => ({
    programIdIndex: num(
      "I-TX-IX",
      `transaction.message.instructions[${j}].programIdIndex`,
      ix.programIdIndex
    ),
    accounts: ix.accountKeyIndexes.map((a, k) =>
      num("I-TX-IX", `transaction.message.instructions[${j}].accounts[${k}]`, a)
    ),
    data: copyBytes(ix.data, `instructions[${j}].data`),
  }));
  const meta = r.meta;
  if (meta === null)
    refuse("ADAPTER_INVARIANT", `transaction ${signature} has no meta`);
  let inner: Psr1V1TransactionRead["innerInstructions"] = null;
  if (meta.innerInstructions !== null && meta.innerInstructions !== undefined)
    inner = meta.innerInstructions.map((e, i) => {
      const index = num(
        "I-TX-INNER",
        `meta.innerInstructions[${i}].index`,
        e.index
      );
      const instructions = e.instructions.map((x, m) => {
        const p = `meta.innerInstructions[${i}].instructions[${m}]`;
        const programIdIndex = num(
          "I-TX-INNER",
          `${p}.programIdIndex`,
          x.programIdIndex
        );
        const accounts = x.accounts.map((a, k) =>
          num("I-TX-INNER", `${p}.accounts[${k}]`, a)
        );
        const sh = (x as unknown as Record<string, unknown>).stackHeight;
        const stackHeight =
          sh === undefined || sh === null
            ? null
            : num("I-TX-INNER", `${p}.stackHeight`, sh);
        return Object.freeze({
          programIdIndex,
          accounts: Object.freeze(accounts),
          data: fromBase58(x.data, `${p}.data`),
          stackHeight,
        });
      });
      return Object.freeze({
        index,
        instructions: Object.freeze(instructions),
      });
    });
  const fee = big("I-TX-FEE", "meta.fee", meta.fee);
  const preBalances = meta.preBalances.map((b, i) =>
    big("I-TX-BAL", `meta.preBalances[${i}]`, b)
  );
  const postBalances = meta.postBalances.map((b, i) =>
    big("I-TX-BAL", `meta.postBalances[${i}]`, b)
  );
  const computeUnitsConsumed =
    meta.computeUnitsConsumed === undefined
      ? null
      : big("I-TX-CU", "meta.computeUnitsConsumed", meta.computeUnitsConsumed);
  const loaded = meta.loadedAddresses ?? { writable: [], readonly: [] };
  const signatures = r.transaction.signatures.map((s, i) => {
    fromBase58(s, `signatures[${i}]`);
    return s;
  });
  return Object.freeze({
    signature,
    slot,
    errJson: JSON.stringify(meta.err),
    succeeded: meta.err === null,
    fee,
    preBalances: Object.freeze(preBalances),
    postBalances: Object.freeze(postBalances),
    computeUnitsConsumed,
    version: String(r.version),
    signatures: Object.freeze(signatures),
    recentBlockhash: msg.recentBlockhash,
    messageBytes: copyBytes(msg.serialize(), "message"),
    staticKeys: Object.freeze(msg.staticAccountKeys.map(keyCopy)),
    loadedWritable: Object.freeze(loaded.writable.map(keyCopy)),
    loadedReadonly: Object.freeze(loaded.readonly.map(keyCopy)),
    instructions: Object.freeze(
      top.map((t) =>
        Object.freeze({ ...t, accounts: Object.freeze(t.accounts) })
      )
    ),
    innerInstructions: inner === null ? null : Object.freeze(inner),
    logMessages: Object.freeze((meta.logMessages ?? []).slice()),
  });
}

/** `getBlockSignatures` (raw `getBlock`, signatures form, §6.4 step 3): only `signatures`. */
async function rpcBlockSignatures(
  connection: Connection,
  slot: bigint
): Promise<readonly string[]> {
  const r = await rpc("getBlock", () =>
    connection.getBlockSignatures(Number(slot), "finalized")
  );
  return Object.freeze(
    r.signatures.map((s, i) => {
      if (typeof s !== "string")
        refuse("ADAPTER_INVARIANT", `block signature ${i}`);
      return s;
    })
  );
}

/** `getLatestBlockhash` (confirmed, §9.1): I-LVBH. */
async function rpcLatestBlockhash(connection: Connection): Promise<{
  readonly blockhash: string;
  readonly lastValidBlockHeight: bigint;
}> {
  const r = await rpc("getLatestBlockhash", () =>
    connection.getLatestBlockhash({ commitment: "confirmed" })
  );
  const lastValidBlockHeight = big(
    "I-LVBH",
    "value.lastValidBlockHeight",
    r.lastValidBlockHeight
  );
  fromBase58(r.blockhash, "blockhash");
  return Object.freeze({ blockhash: r.blockhash, lastValidBlockHeight });
}

/** `getSignatureStatuses`: only whether each status is `null` is read. */
async function rpcStatusesNull(
  connection: Connection,
  signatures: readonly string[]
): Promise<readonly boolean[]> {
  const r = await rpc("getSignatureStatuses", () =>
    connection.getSignatureStatuses(signatures.slice(), {
      searchTransactionHistory: true,
    })
  );
  return Object.freeze(r.value.map((s) => s === null));
}

export interface Psr1V1SendResult {
  readonly outcome: Psr1SubmissionOutcome;
  readonly signature: string | null;
  readonly error: string | null;
}

// ── Readers exported for #2 (§6.9.2 "#2's numeric reads") ─────────────────────

/** A processed or finalized slot, admitted by the ingress (I-SLOT-P / I-SLOT-F). */
export const psr1V1ReadSlot = (
  connection: Connection,
  commitment: "processed" | "finalized"
): Promise<bigint> => rpcSlot(connection, commitment);

/** `getBlockHeight` reader: I-BH. */
export async function psr1V1ReadBlockHeight(
  connection: Connection,
  commitment: Commitment
): Promise<bigint> {
  const r = await rpc("getBlockHeight", () =>
    connection.getBlockHeight({ commitment })
  );
  return big("I-BH", "result", r);
}

/** `getLatestBlockhash` reader: I-LVBH. */
export const psr1V1ReadLatestBlockhash = (connection: Connection) =>
  rpcLatestBlockhash(connection);

/** `getMinimumBalanceForRentExemption` reader: I-RENT. */
export async function psr1V1ReadRentMinimum(
  connection: Connection,
  n: number
): Promise<bigint> {
  const r = await rpc("getMinimumBalanceForRentExemption", () =>
    connection.getMinimumBalanceForRentExemption(n, "finalized")
  );
  return big("I-RENT", "result", r);
}

/** `getFeeForMessage` reader: I-FEEMSG. */
export async function psr1V1ReadFeeForMessage(
  connection: Connection,
  message: VersionedMessage
): Promise<bigint | null> {
  const r = await rpc("getFeeForMessage", () =>
    connection.getFeeForMessage(message, "processed")
  );
  return r.value === null ? null : big("I-FEEMSG", "value", r.value);
}

export interface Psr1V1SimulationRead {
  readonly errJson: string;
  readonly unitsConsumed: bigint | null;
  readonly logs: readonly string[];
  readonly innerInstructions: readonly {
    readonly index: number;
    readonly instructions: readonly {
      readonly programId: string;
      readonly type: string | null;
      readonly accountKeys: readonly string[];
      readonly lamports: bigint | null;
      readonly space: bigint | null;
      readonly parsedJson: string | null;
    }[];
  }[];
}

/**
 * `simulateTransaction` reader (§9.4): I-SIM. Inner instructions arrive parsed. The program,
 * the type and the account keys are strings. A parsed instruction's amounts (`info.lamports`,
 * `info.space`) are JSON numbers: each one present passes the ingress (AR-3) before anything
 * else reads it, and is exposed exact. No other numeric `info` field is read.
 */
export async function psr1V1Simulate(
  connection: Connection,
  tx: VersionedTransaction
): Promise<Psr1V1SimulationRead> {
  const r = await rpc("simulateTransaction", () =>
    connection.simulateTransaction(tx, {
      sigVerify: true,
      replaceRecentBlockhash: false,
      commitment: "processed",
      innerInstructions: true,
    })
  );
  const v = r.value;
  const unitsConsumed =
    v.unitsConsumed === undefined
      ? null
      : big("I-SIM", "value.unitsConsumed", v.unitsConsumed);
  const inner = (v.innerInstructions ?? []).map((e, i) => {
    const index = num("I-SIM", `value.innerInstructions[${i}].index`, e.index);
    const instructions = e.instructions.map((x, m) => {
      const raw = x as unknown as Record<string, unknown>;
      const p = `value.innerInstructions[${i}].instructions[${m}]`;
      if (raw.programIdIndex !== undefined)
        num("I-SIM", `${p}.programIdIndex`, raw.programIdIndex);
      if (
        Array.isArray(raw.accounts) &&
        raw.accounts.every((a) => typeof a === "number")
      )
        (raw.accounts as unknown[]).forEach((a, k) =>
          num("I-SIM", `${p}.accounts[${k}]`, a)
        );
      const parsed = raw.parsed as Record<string, unknown> | undefined;
      const info = parsed?.info as Record<string, unknown> | undefined;
      const lamports =
        info !== undefined && info.lamports !== undefined
          ? big("I-SIM", `${p}.parsed.info.lamports`, info.lamports)
          : null;
      const space =
        info !== undefined && info.space !== undefined
          ? big("I-SIM", `${p}.parsed.info.space`, info.space)
          : null;
      const programId = (raw.programId as PublicKey).toBase58();
      const keyNames = ["source", "destination", "newAccount", "owner"];
      const accountKeys =
        info !== undefined
          ? keyNames
              .filter((k) => typeof info[k] === "string")
              .map((k) => `${k}=${info[k]}`)
          : Array.isArray(raw.accounts)
          ? (raw.accounts as unknown[]).map((a) => String(a))
          : [];
      return Object.freeze({
        programId,
        type:
          parsed !== undefined && typeof parsed.type === "string"
            ? parsed.type
            : null,
        accountKeys: Object.freeze(accountKeys),
        lamports,
        space,
        parsedJson: parsed === undefined ? null : JSON.stringify(parsed),
      });
    });
    return Object.freeze({ index, instructions: Object.freeze(instructions) });
  });
  return Object.freeze({
    errJson: JSON.stringify(v.err),
    unitsConsumed,
    logs: Object.freeze((v.logs ?? []).slice()),
    innerInstructions: Object.freeze(inner),
  });
}

// ── Cluster binding (§6.3) ───────────────────────────────────────────────────

export interface Psr1V1ClusterBinding {
  readonly genesisHash: string;
  readonly programId: PublicKey;
}

/** Read the genesis hash and require the program account executable at finalized. */
export async function psr1V1BindCluster(
  connection: Connection,
  programId: PublicKey
): Promise<Psr1V1ClusterBinding> {
  const genesisHash = await rpcGenesisHash(connection);
  const program = await rpcAccount(connection, programId, "finalized", null);
  if (program.snapshot === null || program.snapshot.executable !== true)
    refuse(
      "PROGRAM_NOT_EXECUTABLE",
      "the program account is not executable at finalized"
    );
  return Object.freeze({
    genesisHash,
    programId: new PublicKey(keyCopy(programId)),
  });
}

/** Re-read the genesis hash; a difference refuses `CLUSTER_MISMATCH` before any other read. */
export async function psr1V1AssertCluster(
  connection: Connection,
  binding: Psr1V1ClusterBinding
): Promise<void> {
  const h = await rpcGenesisHash(connection);
  if (h !== binding.genesisHash)
    refuse("CLUSTER_MISMATCH", `genesis hash ${h} differs from the binding`);
}

// ── Observation and acquisition (§6.4) ───────────────────────────────────────

export interface Psr1V1ZirInputs {
  readonly expectedAddress: PublicKey;
  readonly finalizedSlot: Psr1ZirSlotObservation;
  readonly publicationAccount: Psr1ZirAccountObservation;
}

/** The ZI-R gate inputs (§6.4); internal to the journal, exported for AC-20 unit controls. */
export async function psr1V1ObserveZirInputs(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  core: Psr1SubmissionCore
): Promise<Psr1V1ZirInputs> {
  await psr1V1AssertCluster(connection, binding);
  return observeZirAfterCluster(connection, binding, core);
}

async function observeZirAfterCluster(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  core: Psr1SubmissionCore
): Promise<Psr1V1ZirInputs> {
  // Every argument here is L: binding.programId and the journal-held core's E (§6.9.3).
  const expected = psr1V1PublicationRecordAddress(
    binding.programId,
    psr1V1TransitionId(
      psr1V1Deployment(binding.programId).b03,
      core.ephemeralPublic
    )
  ).address;
  let sF: bigint;
  try {
    sF = await rpcSlot(connection, "finalized");
  } catch (e: unknown) {
    if (e instanceof Psr1SubmissionRefusal && e.cause === "ADAPTER_INVARIANT")
      throw e;
    return Object.freeze({
      expectedAddress: expected,
      finalizedSlot: Object.freeze({ kind: "UNAVAILABLE" as const }),
      publicationAccount: Object.freeze({ kind: "UNAVAILABLE" as const }),
    });
  }
  const finalizedSlot = Object.freeze({
    kind: "SLOT" as const,
    commitment: "finalized" as const,
    slot: sF,
  });
  let publicationAccount: Psr1ZirAccountObservation;
  try {
    const r = await rpcAccount(connection, expected, "finalized", sF);
    publicationAccount = Object.freeze({
      kind: "ACCOUNT" as const,
      commitment: "finalized" as const,
      contextSlot: r.contextSlot,
      address: keyCopy(expected),
      state:
        r.snapshot === null
          ? Object.freeze({ exists: false as const })
          : Object.freeze({
              exists: true as const,
              owner: r.snapshot.owner,
              lamports: r.snapshot.lamports,
              executable: r.snapshot.executable,
              data: r.snapshot.data,
            }),
    });
  } catch (e: unknown) {
    if (e instanceof Psr1SubmissionRefusal && e.cause === "ADAPTER_INVARIANT")
      throw e;
    publicationAccount = Object.freeze({ kind: "UNAVAILABLE" as const });
  }
  return Object.freeze({
    expectedAddress: expected,
    finalizedSlot,
    publicationAccount,
  });
}

/** Account snapshot at `commitment` (finalized by default), AR-1…AR-7. */
export async function psr1V1FetchAccountSnapshot(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  address: PublicKey,
  minContextSlot: bigint | null,
  commitment: Commitment = "finalized"
): Promise<Psr1V1AccountRead> {
  void binding;
  return rpcAccount(connection, address, commitment, minContextSlot);
}

/** One finalized `getTransaction`, every Class N field through the ingress (§6.4). */
export async function psr1V1FetchTransactionOutcome(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  signature: string
): Promise<Psr1V1TransactionRead | null> {
  void binding;
  return rpcTransaction(connection, signature);
}

/** Whether each signature has no status, history searched (§9.4 pre-send checks). */
export const psr1V1ReadStatusesNull = (
  connection: Connection,
  signatures: readonly string[]
): Promise<readonly boolean[]> => rpcStatusesNull(connection, signatures);

export interface Psr1V1HistoryLayout {
  readonly signature: string;
  readonly staticCount: number;
  readonly loadedWritableCount: number;
  readonly loadedReadonlyCount: number;
}

export interface Psr1V1History {
  readonly cutoffSlot: bigint;
  readonly signatures: readonly string[];
  readonly transactions: readonly Psr1ObservedTransaction[];
  readonly layout: readonly Psr1V1HistoryLayout[];
}

/** §6.4 steps 1–5, after the caller's cluster assertion. */
async function fetchProgramHistory(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  cutoffSlot: bigint
): Promise<Psr1V1History> {
  // Step 1: every page, until an empty one.
  const listed: string[] = [];
  let before: string | undefined = undefined;
  for (;;) {
    const page = await rpcSignaturesPage(
      connection,
      binding.programId,
      before,
      cutoffSlot
    );
    if (page.length === 0) break;
    listed.push(...page);
    before = page[page.length - 1];
  }
  // Step 2: each transaction, finalized, v0.
  const reads: Psr1V1TransactionRead[] = [];
  for (const sig of listed) {
    const ordinalBefore = ORDINAL + 1;
    const t = await rpcTransaction(connection, sig);
    if (t === null)
      refuse(
        "HISTORY_INCOMPLETE",
        `getTransaction ordinal=${ordinalBefore} signature=${sig} returned null`
      );
    if (t.innerInstructions === null)
      refuse(
        "HISTORY_INCOMPLETE",
        `getTransaction ordinal=${ordinalBefore} signature=${sig} has no inner instructions`
      );
    reads.push(t);
  }
  // Step 3: block positions from the signatures-only block lookup, per distinct slot.
  const slots = Array.from(new Set(reads.map((t) => t.slot))).sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0
  );
  const position = new Map<string, number>();
  for (const s of slots) {
    let sigs: readonly string[];
    try {
      sigs = await rpcBlockSignatures(connection, s);
    } catch (e: unknown) {
      if (e instanceof Psr1SubmissionRefusal && e.cause === "ADAPTER_INVARIANT")
        throw e;
      refuse(
        "HISTORY_INCOMPLETE",
        `slot=${s} BLOCK_UNAVAILABLE ${messageOf(e)}`
      );
    }
    for (const t of reads.filter((x) => x.slot === s)) {
      const sigma = t.signatures[0];
      const hits: number[] = [];
      sigs.forEach((x, i) => {
        if (x === sigma) hits.push(i);
      });
      if (hits.length === 0)
        refuse(
          "HISTORY_INCOMPLETE",
          `slot=${s} signature=${sigma} NOT_IN_BLOCK`
        );
      if (hits.length > 1)
        refuse(
          "HISTORY_INCOMPLETE",
          `slot=${s} signature=${sigma} DUPLICATE_IN_BLOCK`
        );
      position.set(sigma, hits[0]);
    }
  }
  // Steps 4–5: records, the cutoff filter, ledger order (slot, blockIndex).
  const kept = reads
    .filter((t) => t.slot <= cutoffSlot)
    .map((t) => ({ t, blockIndex: position.get(t.signatures[0]) as number }))
    .sort((a, b) =>
      a.t.slot < b.t.slot
        ? -1
        : a.t.slot > b.t.slot
        ? 1
        : a.blockIndex - b.blockIndex
    );
  const transactions = kept.map(({ t, blockIndex }) =>
    Object.freeze({
      signature: fromBase58(t.signatures[0], "first signature"),
      slot: t.slot,
      blockIndex,
      succeeded: t.succeeded,
      accountKeys: Object.freeze(
        [...t.staticKeys, ...t.loadedWritable, ...t.loadedReadonly].map((k) =>
          copyBytes(k, "key")
        )
      ),
      instructions: Object.freeze(
        t.instructions.map((ix) =>
          Object.freeze({
            programIdIndex: ix.programIdIndex,
            accounts: Object.freeze(ix.accounts.slice()),
            data: copyBytes(ix.data, "data"),
          })
        )
      ),
      innerInstructions: Object.freeze(
        (t.innerInstructions ?? []).map((e) =>
          Object.freeze({
            topLevelIndex: e.index,
            instructions: Object.freeze(
              e.instructions.map((x) =>
                Object.freeze({
                  programIdIndex: x.programIdIndex,
                  accounts: Object.freeze(x.accounts.slice()),
                  data: copyBytes(x.data, "inner data"),
                })
              )
            ),
          })
        )
      ),
    })
  );
  const layout = kept.map(({ t }) =>
    Object.freeze({
      signature: t.signatures[0],
      staticCount: t.staticKeys.length,
      loadedWritableCount: t.loadedWritable.length,
      loadedReadonlyCount: t.loadedReadonly.length,
    })
  );
  return Object.freeze({
    cutoffSlot,
    signatures: Object.freeze(listed.slice()),
    transactions: Object.freeze(transactions),
    layout: Object.freeze(layout),
  });
}

/** §6.4 program history; begins with the cluster assertion (§6.3). */
export async function psr1V1FetchProgramHistory(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  cutoffSlot: bigint
): Promise<Psr1V1History> {
  await psr1V1AssertCluster(connection, binding);
  return fetchProgramHistory(connection, binding, cutoffSlot);
}

/** CS-INV. */
function invocationsOf(
  binding: Psr1V1ClusterBinding,
  transactions: readonly Psr1ObservedTransaction[]
): readonly Psr1V1TransitionInvocation[] {
  const arg = Object.freeze({
    programId: keyCopy(binding.programId),
    transactions: fresh(transactions, "transactions"),
  });
  witness("CS-INV", arg);
  return fresh(
    psr1V1TransitionInvocations(arg.programId, arg.transactions),
    "invocations"
  );
}

/** CS-DEC. */
function decodeWith<T>(
  binding: Psr1V1ClusterBinding,
  decoder: (programId: PublicKey, snapshot: Psr1AccountSnapshot) => T,
  snapshot: Psr1AccountSnapshot
): T {
  const arg = Object.freeze({
    programId: binding.programId,
    snapshot: fresh(snapshot, "snapshot"),
  });
  witness("CS-DEC", arg);
  return fresh(decoder(arg.programId, arg.snapshot), "decoded");
}

/** CS-REPLAY. */
function replayOf(
  binding: Psr1V1ClusterBinding,
  shardId: bigint,
  transactions: readonly Psr1ObservedTransaction[],
  frontier: Psr1AccountSnapshot,
  contextSlot: bigint
): Psr1V1ShardReplay {
  const arg = Object.freeze({
    programId: keyCopy(binding.programId),
    shardId,
    transactions: fresh(transactions, "transactions"),
    frontier: Object.freeze({ ...fresh(frontier, "frontier"), contextSlot }),
  });
  witness("CS-REPLAY", arg);
  return fresh(psr1V1ReplayShard(arg), "replay");
}

export interface Psr1V1ShardObservation {
  readonly shardId: bigint;
  readonly frontierAddress: PublicKey;
  readonly frontier: Psr1AccountSnapshot;
  readonly contextSlot: bigint;
  readonly decoded: Psr1V1DecodedFrontier;
  readonly history: Psr1V1History;
  readonly replay: Psr1V1ShardReplay;
}

/**
 * A finalized replay of one shard from genesis (FIN, E-06): the frontier first at a fresh
 * finalized slot, then the bounded history at its context, then CS-REPLAY.
 */
export async function psr1V1ObserveShard(
  connection: Connection,
  binding: Psr1V1ClusterBinding,
  shardId: bigint
): Promise<Psr1V1ShardObservation> {
  await psr1V1AssertCluster(connection, binding);
  const frontierAddress = psr1V1ShardFrontierAddress(
    binding.programId,
    shardId
  ).address;
  const sF = await rpcSlot(connection, "finalized");
  const read = await rpcAccount(connection, frontierAddress, "finalized", sF);
  if (read.snapshot === null)
    refuse("FRONTIER_UNAVAILABLE", `shard ${shardId} has no frontier`);
  const decoded = decodeWith(binding, decodePsr1V1ShardFrontier, read.snapshot);
  const history = await fetchProgramHistory(
    connection,
    binding,
    read.contextSlot
  );
  const replay = replayOf(
    binding,
    decoded.shardId,
    history.transactions,
    read.snapshot,
    read.contextSlot
  );
  return Object.freeze({
    shardId: decoded.shardId,
    frontierAddress,
    frontier: read.snapshot,
    contextSlot: read.contextSlot,
    decoded,
    history,
    replay,
  });
}

/** CS-EVT: `Program data:` lines of a transaction's logs, decoded per AR-10 (corroboration). */
export function psr1V1DecodeAcceptedEvents(
  logMessages: readonly string[]
): readonly Psr1V1TransitionAcceptedEvent[] {
  const out: Psr1V1TransitionAcceptedEvent[] = [];
  for (const line of logMessages) {
    if (!line.startsWith("Program data: ")) continue;
    const eventData = fromBase64(line.slice("Program data: ".length), "event");
    const arg = Object.freeze({ eventData });
    witness("CS-EVT", arg);
    try {
      out.push(
        fresh(decodePsr1V1TransitionAcceptedEvent(arg.eventData), "event")
      );
    } catch (e: unknown) {
      if (
        e instanceof Psr1AccountDecodeRefusal &&
        e.cause === "WRONG_DISCRIMINATOR"
      )
        continue;
      throw e;
    }
  }
  return Object.freeze(out);
}

// ── Envelope classification (§6.7) ───────────────────────────────────────────

export type Psr1V1EnvelopeClass =
  | "IDENTICAL"
  | "REFRESH"
  | "REBUILD"
  | "MUTATION";

function transitionEOf(tx: VersionedTransaction): bigint | null {
  const m = tx.message;
  for (const ix of m.compiledInstructions) {
    const d = Buffer.from(ix.data);
    if (
      d.length >= 8 &&
      d.subarray(0, 8).toString("hex") === PSR1_V1_IX_TRANSITION
    ) {
      try {
        return decodePsr1V1TransitionData(ix.data).args.ephemeralPublic;
      } catch {
        return null;
      }
    }
  }
  return null;
}

/** Pure: the class of `other` against `reference`, from the wires alone. */
export function psr1V1ClassifyEnvelope(
  reference: Uint8Array,
  other: Uint8Array
): Psr1V1EnvelopeClass {
  if (sameBytes(reference, other)) return "IDENTICAL";
  const a = VersionedTransaction.deserialize(reference);
  const b = VersionedTransaction.deserialize(other);
  const ma = a.message;
  const mb = b.message;
  const sameInstructions =
    ma.compiledInstructions.length === mb.compiledInstructions.length &&
    ma.compiledInstructions.every((x, i) => {
      const y = mb.compiledInstructions[i];
      return (
        x.programIdIndex === y.programIdIndex &&
        x.accountKeyIndexes.length === y.accountKeyIndexes.length &&
        x.accountKeyIndexes.every((k, j) => k === y.accountKeyIndexes[j]) &&
        sameBytes(x.data, y.data)
      );
    });
  const sameLookups =
    ma.addressTableLookups.length === mb.addressTableLookups.length &&
    ma.addressTableLookups.every((x, i) => {
      const y = mb.addressTableLookups[i];
      return (
        x.accountKey.equals(y.accountKey) &&
        x.writableIndexes.length === y.writableIndexes.length &&
        x.writableIndexes.every((k, j) => k === y.writableIndexes[j]) &&
        x.readonlyIndexes.length === y.readonlyIndexes.length &&
        x.readonlyIndexes.every((k, j) => k === y.readonlyIndexes[j])
      );
    });
  const sameHeader =
    ma.version === mb.version &&
    ma.header.numRequiredSignatures === mb.header.numRequiredSignatures &&
    ma.header.numReadonlySignedAccounts ===
      mb.header.numReadonlySignedAccounts &&
    ma.header.numReadonlyUnsignedAccounts ===
      mb.header.numReadonlyUnsignedAccounts;
  const sameKeys =
    ma.staticAccountKeys.length === mb.staticAccountKeys.length &&
    ma.staticAccountKeys.every((k, i) => k.equals(mb.staticAccountKeys[i]));
  if (
    sameHeader &&
    sameKeys &&
    sameInstructions &&
    sameLookups &&
    ma.recentBlockhash !== mb.recentBlockhash
  )
    return "REFRESH";
  const ea = transitionEOf(a);
  const eb = transitionEOf(b);
  if (ea !== null && eb !== null && ea !== eb) return "REBUILD";
  return "MUTATION";
}

// ── The attempt journal (§6.5–§6.7) ──────────────────────────────────────────

export type Psr1V1Sign = (tx: VersionedTransaction, label: string) => void;
export type Psr1V1LiveArtifact = () => Psr1ArtifactIdentity;

export interface Psr1V1TransitionInputs {
  readonly accounts: Psr1V1TransitionAccounts;
  readonly rootIndices: readonly number[];
  readonly admitLamports: bigint;
  readonly settleLamports: bigint;
  readonly lookupTable: PublicKey;
}

export interface Psr1V1JournalEvent {
  readonly seq: number;
  readonly type: string;
  readonly data: Readonly<Record<string, unknown>>;
}

interface Envelope {
  readonly index: number;
  readonly wire: Uint8Array;
  readonly wireSha256: string;
  readonly messageSha256: string;
  readonly firstSignature: string;
  readonly recentBlockhash: string;
  readonly lastValidBlockHeight: bigint;
  readonly cls: Psr1V1EnvelopeClass;
  readonly transmissions: {
    readonly skipPreflight: boolean;
    readonly outcome: Psr1SubmissionOutcome;
    readonly error: string | null;
    readonly observedSlot: string;
  }[];
}

interface Attempt {
  readonly attemptId: string;
  readonly core: Psr1SubmissionCore;
  readonly coreHex: string;
  record: Psr1AttemptRecord;
  readonly transition: Psr1V1TransitionInputs;
  readonly envelopes: Envelope[];
}

interface Chain {
  readonly intentId: string;
  readonly zeroInput: boolean;
  state: "OPEN" | "CLOSED";
  closure: string | null;
  readonly attempts: Attempt[];
  lastGate: { readonly attemptId: string; readonly decision: string } | null;
}

interface OperatorSend {
  readonly label: string;
  readonly wire: Uint8Array;
  readonly wireSha256: string;
  readonly messageSha256: string;
  readonly firstSignature: string;
  readonly recentBlockhash: string;
  readonly lastValidBlockHeight: bigint;
  readonly outcome: Psr1SubmissionOutcome;
  readonly error: string | null;
}

const OPEN_JOURNALS = new Set<string>();

const isZeroInput = (core: Psr1SubmissionCore): boolean =>
  psr1V1BindInputFromPhysicalLeaves(core.leaves).nInActive === 0;

function gateInputJson(
  input: Psr1ZirGateInput,
  coreHex: string
): Record<string, unknown> {
  const pa = input.publicationAccount;
  return {
    coreHex,
    programId: hexOf(input.programId),
    finalizedSlot:
      input.finalizedSlot.kind === "SLOT"
        ? {
            kind: "SLOT",
            commitment: input.finalizedSlot.commitment,
            slot: input.finalizedSlot.slot.toString(),
          }
        : { kind: "UNAVAILABLE" },
    publicationAccount:
      pa.kind === "ACCOUNT"
        ? {
            kind: "ACCOUNT",
            commitment: pa.commitment,
            contextSlot: pa.contextSlot.toString(),
            address: hexOf(pa.address),
            state: pa.state.exists
              ? {
                  exists: true,
                  owner: hexOf(pa.state.owner),
                  lamports: pa.state.lamports.toString(),
                  executable: pa.state.executable,
                  data: hexOf(pa.state.data),
                }
              : { exists: false },
          }
        : { kind: "UNAVAILABLE" },
  };
}

function decisionJson(d: Psr1ZirDecision): Record<string, unknown> {
  return {
    decision: d.decision,
    reasons:
      d.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN"
        ? d.reasons.slice()
        : [],
    tid: d.tid.toString(),
    expectedAddress: hexOf(d.expectedAddress),
  };
}

/** The journal (§6.5). Opened by `psr1V1OpenJournal`; owned by the opening process. */
export class Psr1V1Journal {
  private readonly connection: Connection;
  private readonly binding: Psr1V1ClusterBinding;
  private readonly liveArtifact: Psr1V1LiveArtifact;
  private readonly signCallback: Psr1V1Sign;
  private readonly deployment: Psr1V1Deployment;
  private readonly chains = new Map<string, Chain>();
  private readonly operators: OperatorSend[] = [];
  private readonly log: Psr1V1JournalEvent[] = [];

  /** @internal — only `psr1V1OpenJournal` constructs a journal. */
  constructor(
    token: symbol,
    connection: Connection,
    binding: Psr1V1ClusterBinding,
    liveArtifact: Psr1V1LiveArtifact,
    sign: Psr1V1Sign
  ) {
    if (token !== JOURNAL_TOKEN)
      refuse("JOURNAL_CONSTRUCTION", "use psr1V1OpenJournal");
    this.connection = connection;
    this.binding = binding;
    this.liveArtifact = liveArtifact;
    this.signCallback = sign;
    this.deployment = psr1V1Deployment(binding.programId);
  }

  // ── Event log ──

  private event(type: string, data: Record<string, unknown> = {}): void {
    this.log.push(
      Object.freeze({ seq: ++SEQ, type, data: Object.freeze(data) })
    );
  }

  private refused(
    operation: string,
    intentId: string | null,
    cause: string,
    detail: string
  ): never {
    this.event("REFUSED", { operation, intentId, cause, detail });
    refuse(cause, detail);
  }

  /** The append-only event log. */
  events(): readonly Psr1V1JournalEvent[] {
    return Object.freeze(this.log.slice());
  }

  // ── Small helpers ──

  private chainOf(operation: string, intentId: unknown): Chain {
    const c =
      typeof intentId === "string" ? this.chains.get(intentId) : undefined;
    if (c === undefined)
      this.refused(
        operation,
        typeof intentId === "string" ? intentId : null,
        "ORIGINAL_NOT_IDENTIFIED",
        `the journal holds no intent ${String(intentId)}`
      );
    return c;
  }

  private tipOf(chain: Chain): Attempt {
    return chain.attempts[chain.attempts.length - 1];
  }

  private anyOpenZeroInputChain(): boolean {
    for (const c of this.chains.values())
      if (c.zeroInput && c.state === "OPEN") return true;
    return false;
  }

  /** Finalized `ctx` for BIND (§6.6), plus the canonical table, all at one finalized slot. */
  private async readContext(
    core: Psr1SubmissionCore,
    transition: Psr1V1TransitionInputs
  ): Promise<{
    readonly args: Psr1V1TransitionArgs;
    readonly alt: AddressLookupTableAccount;
    readonly statementLeaves: readonly bigint[];
    readonly ctxSummary: Record<string, unknown>;
  }> {
    const args = psr1V1TransitionArgsFromCore(
      core,
      transition.rootIndices.slice(),
      transition.admitLamports,
      transition.settleLamports
    );
    const acc = transition.accounts;
    const sF = await rpcSlot(this.connection, "finalized");
    const read = async (
      address: PublicKey,
      what: string
    ): Promise<Psr1AccountSnapshot> => {
      const r = await rpcAccount(this.connection, address, "finalized", sF);
      if (r.snapshot === null)
        refuse("CONTEXT_UNAVAILABLE", `${what} is absent at finalized`);
      return r.snapshot;
    };
    const config = decodeWith(
      this.binding,
      decodePsr1V1VerifierConfigHead,
      await read(
        psr1V1VerifierConfigAddress(this.binding.programId).address,
        "config"
      )
    );
    const destination = decodeWith(
      this.binding,
      decodePsr1V1ShardFrontier,
      await read(
        psr1V1ShardFrontierAddress(
          this.binding.programId,
          acc.destinationShardId
        ).address,
        "destination frontier"
      )
    );
    const sources: { shardId: bigint; ringEntries: readonly bigint[] }[] = [];
    for (const id of acc.sourceShardIds) {
      const f = decodeWith(
        this.binding,
        decodePsr1V1ShardFrontier,
        await read(
          psr1V1ShardFrontierAddress(this.binding.programId, id).address,
          `source frontier ${id}`
        )
      );
      sources.push({ shardId: f.shardId, ringEntries: f.ringEntries });
    }
    const effect =
      transition.admitLamports > 0n || transition.settleLamports > 0n;
    let domain: null | {
      interfaceIdentity: bigint;
      depositor: Uint8Array | null;
      recipient: Uint8Array | null;
    } = null;
    if (effect) {
      const reg = decodeWith(
        this.binding,
        decodePsr1V1DomainRegistration,
        await read(
          psr1V1DomainRegistrationAddress(this.binding.programId).address,
          "registration"
        )
      );
      domain = {
        interfaceIdentity: reg.interfaceIdentity,
        depositor: acc.depositor === null ? null : keyCopy(acc.depositor),
        recipient: acc.recipient === null ? null : keyCopy(acc.recipient),
      };
    }
    const altRead = await read(
      transition.lookupTable,
      "the canonical lookup table"
    );
    const alt = lookupTableOf(transition.lookupTable, altRead);
    const ctx = fresh({
      chainId: config.chainId,
      destinationShardId: destination.shardId,
      sources,
      domain,
    });
    const ctxArg = Object.freeze({
      args,
      ctx: Object.freeze({ deployment: this.deployment, ...ctx }),
    });
    witness("CS-CTX", ctxArg);
    const statement = psr1V1ProgramSideStatement(ctxArg.args, ctxArg.ctx);
    const bindArg = Object.freeze({
      core,
      statement: fresh(statement, "statement"),
    });
    witness("CS-CTX", bindArg);
    assertPsr1V1PresubmissionBind(bindArg.core, bindArg.statement);
    return {
      args,
      alt,
      statementLeaves: bindArg.statement.leaves,
      ctxSummary: {
        finalizedSlot: sF.toString(),
        chainId: config.chainId.toString(),
        destinationShardId: destination.shardId.toString(),
        sources: sources.map((s) => s.shardId.toString()),
        domain:
          domain === null
            ? null
            : { interfaceIdentity: domain.interfaceIdentity.toString() },
        statementLeaves: statement.leaves.map((l) => l.toString()),
        bind: statement.bind.toString(),
        presubmissionBind: "ASSERTED",
      },
    };
  }

  /** Compile, sign through the caller, check the message is unchanged and the size. */
  private compileAndSign(
    label: string,
    payer: PublicKey,
    instructions: readonly TransactionInstruction[],
    alt: AddressLookupTableAccount | null,
    blockhash: string,
    reference: Uint8Array | null,
    required: Psr1V1EnvelopeClass | null,
    ctxSummary: Record<string, unknown> | null
  ): {
    tx: VersionedTransaction;
    wire: Uint8Array;
    messageBytes: Uint8Array;
    cls: Psr1V1EnvelopeClass;
  } {
    const message = new TransactionMessage({
      payerKey: payer,
      recentBlockhash: blockhash,
      instructions: instructions.slice(),
    }).compileToV0Message(alt === null ? [] : [alt]);
    const tx = new VersionedTransaction(message);
    const before = copyBytes(tx.message.serialize(), "message");
    let cls: Psr1V1EnvelopeClass = "IDENTICAL";
    if (reference !== null && required !== null) {
      cls = psr1V1ClassifyEnvelope(reference, tx.serialize());
      if (cls !== required)
        refuse(
          required === "REFRESH" ? "NOT_A_REFRESH" : "NOT_A_REBUILD",
          `${label}: the compiled message classifies ${cls}`
        );
    }
    this.event("COMPILED", {
      label,
      messageSha256: psr1V1Sha256Hex(before),
      recentBlockhash: blockhash,
      lookups: tx.message.addressTableLookups.length,
      class: reference === null ? null : cls,
      ctx: ctxSummary,
    });
    this.signCallback(tx, label);
    const after = copyBytes(tx.message.serialize(), "message");
    if (!sameBytes(before, after))
      refuse(
        "MESSAGE_CHANGED_BY_SIGNER",
        `${label}: the signer changed the message`
      );
    const wire = copyBytes(tx.serialize(), "wire");
    if (wire.length > PSR1_V1_PACKET_DATA_SIZE)
      refuse(
        "OVERSIZE",
        `${label}: ${wire.length} bytes exceeds ${PSR1_V1_PACKET_DATA_SIZE}`
      );
    this.event("SIGNED", {
      label,
      wireSha256: psr1V1Sha256Hex(wire),
      messageSha256: psr1V1Sha256Hex(after),
      firstSignature: toBase58(tx.signatures[0]),
      wireLength: wire.length,
    });
    return { tx, wire, messageBytes: after, cls };
  }

  private newEnvelope(
    attempt: Attempt,
    built: {
      tx: VersionedTransaction;
      wire: Uint8Array;
      messageBytes: Uint8Array;
      cls: Psr1V1EnvelopeClass;
    },
    bh: { blockhash: string; lastValidBlockHeight: bigint }
  ): Envelope {
    const env: Envelope = {
      index: attempt.envelopes.length,
      wire: built.wire,
      wireSha256: psr1V1Sha256Hex(built.wire),
      messageSha256: psr1V1Sha256Hex(built.messageBytes),
      firstSignature: toBase58(built.tx.signatures[0]),
      recentBlockhash: bh.blockhash,
      lastValidBlockHeight: bh.lastValidBlockHeight,
      cls: built.cls,
      transmissions: [],
    };
    attempt.envelopes.push(env);
    return env;
  }

  /**
   * The single send site (§6.1). For an attempt it runs the existing-core rule T1–T5 before
   * the send and the T7 commit after it (§6.6); for an operator transaction only the
   * operator precondition, checked by the caller.
   */
  private async transmit(
    target:
      | { kind: "ATTEMPT"; chain: Chain; attempt: Attempt; envelope: Envelope }
      | { kind: "OPERATOR"; label: string; wire: Uint8Array },
    skipPreflight: boolean
  ): Promise<Psr1V1SendResult> {
    let checked: {
      attempt: Attempt;
      envelope: Envelope;
      R: Psr1AttemptRecord;
      sP: bigint;
      artifact: Psr1ArtifactIdentity;
    } | null = null;
    if (target.kind === "ATTEMPT") {
      const { attempt, envelope } = target;
      const core = attempt.core;
      const tRefuse = (
        step: string,
        cause: string,
        detail: string,
        reason: string | null = null
      ): never => {
        this.event("TRANSMISSION_REFUSED", {
          attemptId: attempt.attemptId,
          envelopeIndex: envelope.index,
          step,
          cause,
          reason,
          detail,
        });
        refuse(cause, `${step}: ${detail}`);
      };
      // T1 — the live identity, authenticated now by the caller's provider.
      let artifact: Psr1ArtifactIdentity;
      try {
        artifact = this.liveArtifact();
      } catch (e: unknown) {
        return tRefuse("T1", causeOf(e), messageOf(e));
      }
      // T2 — a fresh processed slot, the last RPC request before the send.
      let sP: bigint;
      try {
        sP = await rpcSlot(this.connection, "processed");
      } catch (e: unknown) {
        if (e instanceof Psr1SubmissionRefusal && e.cause === "UNSAFE_INTEGER")
          return tRefuse("T2", "UNSAFE_INTEGER", e.detail);
        return tRefuse("T2", "SLOT_UNAVAILABLE", messageOf(e));
      }
      // T3 — the sealed window.
      if (sP < core.wLo || sP > core.wHi)
        return tRefuse(
          "T3",
          "OUTSIDE_WINDOW",
          `s_p=${sP} outside [${core.wLo}, ${core.wHi}]`
        );
      // T4 — the journal's published record and its sealed core.
      const R = attempt.record;
      // T5 — the F-15 dry run; its result is discarded.
      const t5 = Object.freeze({
        record: R,
        core,
        expectedVersion: R.recordVersion,
        observedSlot: sP,
        currentArtifact: artifact,
        outcome: "TRANSPORT_ACCEPTED" as Psr1SubmissionOutcome,
      });
      witness("CS-F15", t5);
      try {
        retransmitValidAttempt(t5);
      } catch (e: unknown) {
        // F-15's typed rebuild reason (e.g. ARTIFACT_IDENTITY_MISMATCH), read, not changed.
        const rr =
          e !== null && typeof e === "object"
            ? (e as { rebuildReason?: unknown }).rebuildReason
            : undefined;
        return tRefuse(
          "T5",
          causeOf(e),
          messageOf(e),
          typeof rr === "string" ? rr : null
        );
      }
      checked = { attempt, envelope, R, sP, artifact };
    }
    // T6 — the one sendRawTransaction call site of this module.
    const wire = target.kind === "ATTEMPT" ? target.envelope.wire : target.wire;
    let sent: Psr1V1SendResult;
    try {
      const sig = await rpc("sendTransaction", () =>
        this.connection.sendRawTransaction(Buffer.from(wire), {
          skipPreflight,
          preflightCommitment: "processed",
          maxRetries: 0,
        })
      );
      sent = Object.freeze({
        outcome: "TRANSPORT_ACCEPTED" as const,
        signature: sig,
        error: null,
      });
    } catch (e: unknown) {
      if (e instanceof Psr1SubmissionRefusal) throw e;
      sent = Object.freeze({
        outcome:
          e instanceof SendTransactionError
            ? ("SIMULATION_FAILED" as const)
            : ("RPC_ERROR" as const),
        signature: null,
        error: messageOf(e),
      });
    }
    if (checked === null) return sent;
    const { attempt, envelope, R, sP, artifact } = checked;
    const core = attempt.core;
    envelope.transmissions.push(
      Object.freeze({
        skipPreflight,
        outcome: sent.outcome,
        error: sent.error,
        observedSlot: sP.toString(),
      })
    );
    // T7 — commit with T5's arguments, only the observed outcome differs.
    const t7 = Object.freeze({
      record: R,
      core,
      expectedVersion: R.recordVersion,
      observedSlot: sP,
      currentArtifact: artifact,
      outcome: sent.outcome,
    });
    witness("CS-F15", t7);
    try {
      attempt.record = retransmitValidAttempt(t7);
    } catch (e: unknown) {
      this.event("SENT", {
        attemptId: attempt.attemptId,
        envelopeIndex: envelope.index,
        wireSha256: envelope.wireSha256,
        outcome: sent.outcome,
        error: sent.error,
        sP: sP.toString(),
        commit: "FAILED",
      });
      this.event("JOURNAL_INVARIANT", {
        attemptId: attempt.attemptId,
        detail: messageOf(e),
      });
      refuse(
        "JOURNAL_INVARIANT",
        `T7 commit failed after the send: ${messageOf(e)}`
      );
    }
    this.event("SENT", {
      attemptId: attempt.attemptId,
      envelopeIndex: envelope.index,
      wireSha256: envelope.wireSha256,
      firstSignature: envelope.firstSignature,
      outcome: sent.outcome,
      error: sent.error,
      sP: sP.toString(),
      t1: "LIVE_ARTIFACT_READ",
      t5: "PASSED",
      committedVersion: attempt.record.recordVersion,
      transmissionCount: attempt.record.transmissionCount,
    });
    return sent;
  }

  // ── Operations (§6.6) ──

  /** An operator transaction (provisioning, ALT): no core, no T1–T5, no F-15 record. */
  async submitOperator(input: {
    readonly label: string;
    readonly instructions: readonly TransactionInstruction[];
    readonly payer: PublicKey;
    readonly lookupTable: PublicKey | null;
    readonly preflight: boolean;
  }): Promise<{
    readonly signature: string;
    readonly wireSha256: string;
    readonly outcome: Psr1SubmissionOutcome;
    readonly error: string | null;
  }> {
    for (const ix of input.instructions) {
      const d = Buffer.from(ix.data);
      if (
        ix.programId.equals(this.binding.programId) &&
        d.length >= 8 &&
        d.subarray(0, 8).toString("hex") === PSR1_V1_IX_TRANSITION
      )
        this.refused(
          "submitOperator",
          null,
          "PSR_TRANSITION_NOT_OPERATOR",
          `${input.label} carries psr1_transition`
        );
    }
    await psr1V1AssertCluster(this.connection, this.binding);
    let alt: AddressLookupTableAccount | null = null;
    if (input.lookupTable !== null) {
      const sF = await rpcSlot(this.connection, "finalized");
      const r = await rpcAccount(
        this.connection,
        input.lookupTable,
        "finalized",
        sF
      );
      if (r.snapshot === null)
        refuse("CONTEXT_UNAVAILABLE", "the lookup table is absent");
      alt = lookupTableOf(input.lookupTable, r.snapshot);
    }
    const bh = await rpcLatestBlockhash(this.connection);
    const built = this.compileAndSign(
      input.label,
      input.payer,
      input.instructions,
      alt,
      bh.blockhash,
      null,
      null,
      null
    );
    const sent = await this.transmit(
      { kind: "OPERATOR", label: input.label, wire: built.wire },
      !input.preflight
    );
    const rec: OperatorSend = Object.freeze({
      label: input.label,
      wire: built.wire,
      wireSha256: psr1V1Sha256Hex(built.wire),
      messageSha256: psr1V1Sha256Hex(built.messageBytes),
      firstSignature: toBase58(built.tx.signatures[0]),
      recentBlockhash: bh.blockhash,
      lastValidBlockHeight: bh.lastValidBlockHeight,
      outcome: sent.outcome,
      error: sent.error,
    });
    this.operators.push(rec);
    this.event("SENT", {
      operator: input.label,
      wireSha256: rec.wireSha256,
      firstSignature: rec.firstSignature,
      outcome: sent.outcome,
      error: sent.error,
    });
    return Object.freeze({
      signature: rec.firstSignature,
      wireSha256: rec.wireSha256,
      outcome: sent.outcome,
      error: sent.error,
    });
  }

  /** A first submission (§6.6): v1, finalized ctx, BIND, compile, sign, [simulate], T1–T7. */
  async submitNew(input: {
    readonly intentId: string;
    readonly core: Psr1SubmissionCore;
    readonly transition: Psr1V1TransitionInputs;
    readonly preflight?: boolean;
    readonly simulateFirst?: boolean;
  }): Promise<{
    readonly attemptId: string;
    readonly signature: string;
    readonly send: Psr1V1SendResult;
    readonly simulation: Psr1V1SimulationRead | null;
  }> {
    const intentId = input.intentId;
    if (typeof intentId !== "string" || intentId === "")
      this.refused(
        "submitNew",
        null,
        "SCHEMA",
        "intentId must be a non-empty string"
      );
    if (this.chains.has(intentId))
      this.refused(
        "submitNew",
        intentId,
        "INTENT_ALREADY_HAS_CHAIN",
        `${intentId} already has a chain`
      );
    const zeroInput = isZeroInput(input.core);
    if (zeroInput && this.anyOpenZeroInputChain())
      this.refused(
        "submitNew",
        intentId,
        "ZERO_INPUT_CHAIN_UNRESOLVED",
        "a zero-input chain in this journal is still OPEN"
      );
    await psr1V1AssertCluster(this.connection, this.binding);
    const attemptId = `${intentId}-a`;
    const record = createLiveAttemptRecord({ attemptId, core: input.core });
    const attempt: Attempt = {
      attemptId,
      core: input.core,
      coreHex: serializePsr1SubmissionCore(input.core).toString("hex"),
      record,
      transition: fresh(input.transition, "transition"),
      envelopes: [],
    };
    const chain: Chain = {
      intentId,
      zeroInput,
      state: "OPEN",
      closure: null,
      attempts: [attempt],
      lastGate: null,
    };
    this.chains.set(intentId, chain);
    this.event("SUBMIT_NEW", {
      intentId,
      attemptId,
      zeroInput,
      coreDigestSha256: input.core.coreDigestSha256,
    });
    this.event("F15_CREATE", { attemptId, version: record.recordVersion });
    return this.firstEnvelopeAndSend(
      chain,
      attempt,
      input.preflight !== false,
      input.simulateFirst === true,
      null
    );
  }

  private async firstEnvelopeAndSend(
    chain: Chain,
    attempt: Attempt,
    preflight: boolean,
    simulateFirst: boolean,
    rebuildOf: Envelope | null
  ): Promise<{
    readonly attemptId: string;
    readonly signature: string;
    readonly send: Psr1V1SendResult;
    readonly simulation: Psr1V1SimulationRead | null;
  }> {
    const ctx = await this.readContext(attempt.core, attempt.transition);
    const instructions = [
      psr1V1ComputeUnitLimitInstruction(),
      buildPsr1V1TransitionInstruction(
        this.deployment,
        ctx.args,
        attempt.transition.accounts
      ),
    ];
    const bh = await rpcLatestBlockhash(this.connection);
    const built = this.compileAndSign(
      `${attempt.attemptId}#${attempt.envelopes.length}`,
      attempt.transition.accounts.payer,
      instructions,
      ctx.alt,
      bh.blockhash,
      rebuildOf === null ? null : rebuildOf.wire,
      rebuildOf === null ? null : "REBUILD",
      {
        ...ctx.ctxSummary,
        lastValidBlockHeight: bh.lastValidBlockHeight.toString(),
      }
    );
    const env = this.newEnvelope(attempt, built, bh);
    let simulation: Psr1V1SimulationRead | null = null;
    if (simulateFirst) {
      const payer = attempt.transition.accounts.payer;
      // §10: the fee estimate for the message of exactly the retained wire that `transmit`
      // sends (`env.wire`), read before those bytes are ever sent (I-FEEMSG). It is the first
      // read of this branch, so §9.4's payer reading stays immediately before the simulation
      // and T2's read stays the last one before the send. A replacement never enters here.
      const sentMessage = VersionedTransaction.deserialize(env.wire).message;
      if (
        !sameBytes(
          copyBytes(sentMessage.serialize(), "message"),
          built.messageBytes
        )
      )
        refuse(
          "ENVELOPE_INTEGRITY",
          `${attempt.attemptId}: the retained wire does not carry the signed message`
        );
      const feeForMessage = await psr1V1ReadFeeForMessage(
        this.connection,
        sentMessage
      );
      const pre = await rpcAccount(this.connection, payer, "processed", null);
      simulation = await psr1V1Simulate(this.connection, built.tx);
      const statusNull = await rpcStatusesNull(this.connection, [
        env.firstSignature,
      ]);
      const post = await rpcAccount(this.connection, payer, "processed", null);
      const payerUnchanged =
        pre.snapshot !== null &&
        post.snapshot !== null &&
        pre.snapshot.lamports === post.snapshot.lamports;
      this.event("SIMULATED", {
        attemptId: attempt.attemptId,
        errJson: simulation.errJson,
        unitsConsumed:
          simulation.unitsConsumed === null
            ? null
            : simulation.unitsConsumed.toString(),
        statusNull: statusNull[0],
        payerUnchanged,
        payerLamports:
          pre.snapshot === null ? null : pre.snapshot.lamports.toString(),
        feeForMessage: feeForMessage === null ? null : feeForMessage.toString(),
        feeMessageSha256: psr1V1Sha256Hex(built.messageBytes),
        // §9.4: the admitted simulation output, kept whole for the comparison with the
        // execution. Amounts and sizes are the ingress-admitted values, in decimal.
        innerInstructions: Object.freeze(
          simulation.innerInstructions.map((e) =>
            Object.freeze({
              index: e.index,
              instructions: Object.freeze(
                e.instructions.map((x) =>
                  Object.freeze({
                    programId: x.programId,
                    type: x.type,
                    accountKeys: Object.freeze(x.accountKeys.slice()),
                    lamports:
                      x.lamports === null ? null : x.lamports.toString(),
                    space: x.space === null ? null : x.space.toString(),
                    parsedJson: x.parsedJson,
                  })
                )
              ),
            })
          )
        ),
        logs: Object.freeze(simulation.logs.slice()),
      });
      if (simulation.errJson !== "null")
        refuse(
          "SIMULATION_FAILED",
          `${attempt.attemptId}: simulated err ${simulation.errJson}`
        );
      if (statusNull[0] !== true || !payerUnchanged)
        refuse(
          "PRESEND_CHECK_FAILED",
          `${attempt.attemptId}: status null ${statusNull[0]}, payer unchanged ${payerUnchanged}`
        );
    }
    const send = await this.transmit(
      { kind: "ATTEMPT", chain, attempt, envelope: env },
      !preflight
    );
    return Object.freeze({
      attemptId: attempt.attemptId,
      signature: env.firstSignature,
      send,
      simulation,
    });
  }

  /** TR-01 (§6.6): the retained bytes of the LIVE tip, after T1–T5. No caller bytes. */
  async retransmitIdentical(input: {
    readonly intentId: string;
    readonly attemptId: string;
    readonly envelopeIndex: number;
    readonly preflight?: boolean;
  }): Promise<{ readonly signature: string; readonly send: Psr1V1SendResult }> {
    const chain = this.chainOf("retransmitIdentical", input.intentId);
    const tip = this.tipOf(chain);
    if (
      tip.attemptId !== input.attemptId ||
      tip.record.lifecycleState !== "LIVE"
    )
      this.refused(
        "retransmitIdentical",
        chain.intentId,
        "NOT_LIVE_TIP",
        `${input.attemptId} is not the LIVE tip`
      );
    const env = tip.envelopes[input.envelopeIndex];
    if (env === undefined)
      this.refused(
        "retransmitIdentical",
        chain.intentId,
        "NO_SUCH_ENVELOPE",
        `envelope ${input.envelopeIndex}`
      );
    if (psr1V1Sha256Hex(env.wire) !== env.wireSha256)
      this.refused(
        "retransmitIdentical",
        chain.intentId,
        "ENVELOPE_INTEGRITY",
        "the retained wire does not hash to its record"
      );
    await psr1V1AssertCluster(this.connection, this.binding);
    this.event("RETRANSMIT_IDENTICAL", {
      attemptId: tip.attemptId,
      envelopeIndex: env.index,
    });
    const send = await this.transmit(
      { kind: "ATTEMPT", chain, attempt: tip, envelope: env },
      input.preflight === false
    );
    return Object.freeze({ signature: env.firstSignature, send });
  }

  /** TR-02 (§6.6): refreshOuterEnvelope, then a REFRESH-class envelope, signed and sent. */
  async refresh(input: {
    readonly intentId: string;
    readonly preflight?: boolean;
  }): Promise<{ readonly signature: string; readonly send: Psr1V1SendResult }> {
    const chain = this.chainOf("refresh", input.intentId);
    const tip = this.tipOf(chain);
    if (tip.record.lifecycleState !== "LIVE")
      this.refused(
        "refresh",
        chain.intentId,
        "NOT_LIVE_TIP",
        `${tip.attemptId} is ${tip.record.lifecycleState}`
      );
    if (tip.envelopes.length === 0)
      this.refused(
        "refresh",
        chain.intentId,
        "NO_SUCH_ENVELOPE",
        "the tip has no envelope 0"
      );
    await psr1V1AssertCluster(this.connection, this.binding);
    const ctx = await this.readContext(tip.core, tip.transition);
    const proposedLeaves = ctx.statementLeaves;
    let artifact: Psr1ArtifactIdentity;
    try {
      artifact = this.liveArtifact();
    } catch (e: unknown) {
      this.refused("refresh", chain.intentId, causeOf(e), messageOf(e));
    }
    let sP: bigint;
    try {
      sP = await rpcSlot(this.connection, "processed");
    } catch (e: unknown) {
      this.refused(
        "refresh",
        chain.intentId,
        e instanceof Psr1SubmissionRefusal && e.cause === "UNSAFE_INTEGER"
          ? "UNSAFE_INTEGER"
          : "SLOT_UNAVAILABLE",
        messageOf(e)
      );
    }
    const fArg = Object.freeze({
      record: tip.record,
      core: tip.core,
      expectedVersion: tip.record.recordVersion,
      observedSlot: sP,
      currentArtifact: artifact,
      proposedLeaves: Object.freeze(proposedLeaves.slice()),
      proposedCircuitSourceHashSha256:
        tip.core.relation.circuitSourceHashSha256,
      freshnessMaterialId: `${tip.attemptId}#${tip.envelopes.length}`,
      allRequiredSignaturesPresent: true,
    });
    witness("CS-F15", fArg);
    try {
      tip.record = refreshOuterEnvelope(fArg).record;
    } catch (e: unknown) {
      this.refused("refresh", chain.intentId, causeOf(e), messageOf(e));
    }
    this.event("F15_REFRESH", {
      attemptId: tip.attemptId,
      version: tip.record.recordVersion,
      sP: sP.toString(),
    });
    const instructions = [
      psr1V1ComputeUnitLimitInstruction(),
      buildPsr1V1TransitionInstruction(
        this.deployment,
        ctx.args,
        tip.transition.accounts
      ),
    ];
    const bh = await rpcLatestBlockhash(this.connection);
    const built = this.compileAndSign(
      `${tip.attemptId}#${tip.envelopes.length}`,
      tip.transition.accounts.payer,
      instructions,
      ctx.alt,
      bh.blockhash,
      tip.envelopes[0].wire,
      "REFRESH",
      {
        ...ctx.ctxSummary,
        lastValidBlockHeight: bh.lastValidBlockHeight.toString(),
      }
    );
    const env = this.newEnvelope(tip, built, bh);
    const send = await this.transmit(
      { kind: "ATTEMPT", chain, attempt: tip, envelope: env },
      input.preflight === false
    );
    return Object.freeze({ signature: env.firstSignature, send });
  }

  /** The gate on the journal-held tip core (§6.6 steps 1–3). Returns the input and decision. */
  private async gateOnTip(
    chain: Chain,
    buffered: Psr1V1JournalEvent[]
  ): Promise<{
    readonly decision: Psr1ZirDecision;
    readonly sF: bigint | null;
    readonly input: Psr1ZirGateInput;
  }> {
    const tip = this.tipOf(chain);
    const push = (type: string, data: Record<string, unknown>) =>
      buffered.push(
        Object.freeze({ seq: ++SEQ, type, data: Object.freeze(data) })
      );
    await psr1V1AssertCluster(this.connection, this.binding);
    push("CLUSTER_ASSERTED", { genesisHash: this.binding.genesisHash });
    const obs = await observeZirAfterCluster(
      this.connection,
      this.binding,
      tip.core
    );
    const input: Psr1ZirGateInput = Object.freeze({
      core: tip.core,
      programId: keyCopy(this.binding.programId),
      finalizedSlot: obs.finalizedSlot,
      publicationAccount: obs.publicationAccount,
    });
    push("ZIR_OBSERVED", {
      attemptId: tip.attemptId,
      gateInput: gateInputJson(input, tip.coreHex),
    });
    witness("CS-GATE", input);
    const decision = psr1V1ZeroInputReplacementGate(input);
    push("GATE_DECIDED", {
      attemptId: tip.attemptId,
      ...decisionJson(decision),
    });
    chain.lastGate = Object.freeze({
      attemptId: tip.attemptId,
      decision: decision.decision,
    });
    return {
      decision,
      sF: obs.finalizedSlot.kind === "SLOT" ? obs.finalizedSlot.slot : null,
      input,
    };
  }

  /** The gated zero-input replacement (§6.6): the gate exactly once, first. */
  async requestZeroInputReplacement(input: {
    readonly intentId: string;
    readonly candidate?: {
      readonly attemptId: string;
      readonly core: Psr1SubmissionCore;
    };
    readonly candidateTransition?: Psr1V1TransitionInputs;
  }): Promise<{
    readonly decision: string;
    readonly reasons: readonly string[];
    readonly sent: {
      readonly signature: string;
      readonly send: Psr1V1SendResult;
    } | null;
  }> {
    const chain = this.chainOf("requestZeroInputReplacement", input.intentId);
    const tip = this.tipOf(chain);
    if (!isZeroInput(tip.core))
      this.refused(
        "requestZeroInputReplacement",
        chain.intentId,
        "NOT_ZERO_INPUT",
        "the chain's tip spends a note"
      );
    if (chain.state !== "OPEN")
      this.refused(
        "requestZeroInputReplacement",
        chain.intentId,
        "CHAIN_CLOSED",
        `the chain is closed (${chain.closure})`
      );
    const live = tip.record.lifecycleState === "LIVE";
    if (!live && tip.record.supersession.supersededByAttemptId !== null)
      this.refused(
        "requestZeroInputReplacement",
        chain.intentId,
        "TIP_HAS_SUCCESSOR",
        "the tip already has a successor"
      );
    const cand = input.candidate;
    if (
      cand === undefined ||
      typeof cand.attemptId !== "string" ||
      cand.core === undefined ||
      !isZeroInput(cand.core)
    )
      this.refused(
        "requestZeroInputReplacement",
        chain.intentId,
        "CANDIDATE_INVALID",
        "the candidate must be a zero-input sealed core with an attempt id"
      );
    if (chain.attempts.some((a) => a.attemptId === cand.attemptId))
      this.refused(
        "requestZeroInputReplacement",
        chain.intentId,
        "CANDIDATE_INVALID",
        "the candidate id is already used"
      );
    const buffered: Psr1V1JournalEvent[] = [
      Object.freeze({
        seq: ++SEQ,
        type: "REPLACEMENT_REQUESTED",
        data: Object.freeze({
          intentId: chain.intentId,
          tipAttemptId: tip.attemptId,
          candidateAttemptId: cand.attemptId,
        }),
      }),
    ];
    let gate: Awaited<ReturnType<Psr1V1Journal["gateOnTip"]>>;
    try {
      gate = await this.gateOnTip(chain, buffered);
    } catch (e: unknown) {
      const zir = buffered.find((x) => x.type === "ZIR_OBSERVED");
      this.event("REFUSED", {
        operation: "requestZeroInputReplacement",
        intentId: chain.intentId,
        cause: causeOf(e),
        detail: messageOf(e),
        gateInput: zir === undefined ? null : zir.data.gateInput,
      });
      throw e;
    }
    this.log.push(...buffered);
    const d = gate.decision;
    const reasons =
      d.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN"
        ? d.reasons.slice()
        : [];
    if (
      d.decision === "UNRESOLVED_REPLACEMENT_FORBIDDEN" ||
      d.decision === "NOT_ZERO_INPUT"
    )
      return Object.freeze({ decision: d.decision, reasons, sent: null });
    if (d.decision === "ORIGINAL_ACCEPTED") {
      await this.acceptTip(chain, tip, gate.sF as bigint);
      return Object.freeze({ decision: d.decision, reasons, sent: null });
    }
    // EXPIRED_ABSENT_REPLACEMENT_PERMITTED or COLLIDED_REPLACEMENT_PERMITTED.
    const sF = gate.sF as bigint;
    if (live) {
      const oArg = Object.freeze({
        record: tip.record,
        core: tip.core,
        expectedVersion: tip.record.recordVersion,
        observedSlot: sF,
      });
      witness("CS-F15", oArg);
      if (d.decision === "EXPIRED_ABSENT_REPLACEMENT_PERMITTED") {
        tip.record = observeExpiry(oArg);
        this.event("F15_OBSERVE_EXPIRY", {
          attemptId: tip.attemptId,
          version: tip.record.recordVersion,
          observedSlot: sF.toString(),
        });
      } else {
        const cArg = Object.freeze({
          record: tip.record,
          expectedVersion: tip.record.recordVersion,
          observedSlot: sF,
        });
        witness("CS-F15", cArg);
        tip.record = observeTidCollision(cArg);
        this.event("F15_OBSERVE_TID_COLLISION", {
          attemptId: tip.attemptId,
          version: tip.record.recordVersion,
          observedSlot: sF.toString(),
        });
      }
    }
    const requirement = rebuildRequirementForTerminatedAttempt({
      record: tip.record,
      core: tip.core,
    });
    const promoted = promoteReplacement({
      supersededRecord: tip.record,
      expectedSupersededVersion: tip.record.recordVersion,
      requirement,
      newAttemptId: cand.attemptId,
      newCore: cand.core,
    });
    tip.record = promoted.supersededRecord;
    const candidate: Attempt = {
      attemptId: cand.attemptId,
      core: cand.core,
      coreHex: serializePsr1SubmissionCore(cand.core).toString("hex"),
      record: promoted.replacement,
      transition: fresh(
        input.candidateTransition ?? tip.transition,
        "candidateTransition"
      ),
      envelopes: [],
    };
    chain.attempts.push(candidate);
    this.event("F15_PROMOTE", {
      superseded: tip.attemptId,
      supersededVersion: tip.record.recordVersion,
      replacement: candidate.attemptId,
      replacementVersion: candidate.record.recordVersion,
      reason: requirement.reason,
    });
    const r = await this.firstEnvelopeAndSend(
      chain,
      candidate,
      true,
      false,
      tip.envelopes[0] ?? null
    );
    return Object.freeze({
      decision: d.decision,
      reasons,
      sent: Object.freeze({ signature: r.signature, send: r.send }),
    });
  }

  private async acceptTip(
    chain: Chain,
    tip: Attempt,
    sF: bigint
  ): Promise<void> {
    if (tip.record.lifecycleState !== "LIVE")
      refuse(
        "LATE_ACCEPTANCE_UNSUPPORTED",
        `${tip.attemptId} is ${tip.record.lifecycleState}; the V2-B13 §9.8 R-1 path is not exercised by B14`
      );
    const oArg = Object.freeze({
      record: tip.record,
      expectedVersion: tip.record.recordVersion,
      observedSlot: sF,
    });
    witness("CS-F15", oArg);
    tip.record = observeAcceptance(oArg);
    chain.state = "CLOSED";
    chain.closure = chain.zeroInput ? "C-ACC" : "ACCEPTED";
    // The closure is recorded on this event: §8.3 requires the events to end with it.
    this.event("F15_OBSERVE_ACCEPTANCE", {
      attemptId: tip.attemptId,
      version: tip.record.recordVersion,
      observedSlot: sF.toString(),
      chainClosure: chain.closure,
    });
  }

  /** Acceptance reconciliation (§6.6). */
  async reconcile(input: {
    readonly intentId: string;
  }): Promise<{ readonly decision: string; readonly closed: boolean }> {
    const chain = this.chainOf("reconcile", input.intentId);
    const tip = this.tipOf(chain);
    if (chain.state !== "OPEN")
      return Object.freeze({ decision: "ALREADY_CLOSED", closed: true });
    this.event("RECONCILE_REQUESTED", {
      intentId: chain.intentId,
      tipAttemptId: tip.attemptId,
    });
    if (chain.zeroInput) {
      const buffered: Psr1V1JournalEvent[] = [];
      const gate = await this.gateOnTip(chain, buffered);
      this.log.push(...buffered);
      if (gate.decision.decision === "ORIGINAL_ACCEPTED") {
        await this.acceptTip(chain, tip, gate.sF as bigint);
        return Object.freeze({ decision: "ORIGINAL_ACCEPTED", closed: true });
      }
      return Object.freeze({ decision: gate.decision.decision, closed: false });
    }
    await psr1V1AssertCluster(this.connection, this.binding);
    const sF = await rpcSlot(this.connection, "finalized");
    let landed = false;
    for (const env of tip.envelopes) {
      const t = await rpcTransaction(this.connection, env.firstSignature);
      if (t !== null && t.succeeded) landed = true;
    }
    if (!landed) {
      this.event("RECONCILED", { intentId: chain.intentId, landed: false });
      return Object.freeze({ decision: "NOT_ACCEPTED", closed: false });
    }
    const recordAddress = psr1V1PublicationRecordAddress(
      this.binding.programId,
      psr1V1TransitionId(this.deployment.b03, tip.core.ephemeralPublic)
    ).address;
    const rec = await rpcAccount(
      this.connection,
      recordAddress,
      "finalized",
      sF
    );
    if (rec.snapshot === null) {
      this.event("RECONCILED", {
        intentId: chain.intentId,
        landed: true,
        record: false,
      });
      return Object.freeze({ decision: "RECORD_ABSENT", closed: false });
    }
    await this.acceptTip(chain, tip, sF);
    return Object.freeze({ decision: "ACCEPTED", closed: true });
  }

  /** C-EXP (§6.5): only after a matching gate decision on the current tip. */
  async closeExpired(input: { readonly intentId: string }): Promise<void> {
    await this.closeAfterGate(
      "closeExpired",
      input.intentId,
      "EXPIRED_ABSENT_REPLACEMENT_PERMITTED",
      "C-EXP"
    );
  }

  /** C-COL (§6.5). */
  async closeCollided(input: { readonly intentId: string }): Promise<void> {
    await this.closeAfterGate(
      "closeCollided",
      input.intentId,
      "COLLIDED_REPLACEMENT_PERMITTED",
      "C-COL"
    );
  }

  private async closeAfterGate(
    op: string,
    intentId: string,
    required: string,
    closure: string
  ): Promise<void> {
    const chain = this.chainOf(op, intentId);
    const tip = this.tipOf(chain);
    if (
      chain.lastGate === null ||
      chain.lastGate.attemptId !== tip.attemptId ||
      chain.lastGate.decision !== required
    )
      this.refused(
        op,
        chain.intentId,
        "GATE_DECISION_REQUIRED",
        `the last gate decision on the tip is not ${required}`
      );
    if (tip.record.lifecycleState === "LIVE") {
      await psr1V1AssertCluster(this.connection, this.binding);
      const sF = await rpcSlot(this.connection, "finalized");
      // §6.9.3: each branch witnesses exactly the argument object it passes.
      if (closure === "C-EXP") {
        const oArg = Object.freeze({
          record: tip.record,
          core: tip.core,
          expectedVersion: tip.record.recordVersion,
          observedSlot: sF,
        });
        witness("CS-F15", oArg);
        tip.record = observeExpiry(oArg);
      } else {
        const tArg = Object.freeze({
          record: tip.record,
          expectedVersion: tip.record.recordVersion,
          observedSlot: sF,
        });
        witness("CS-F15", tArg);
        tip.record = observeTidCollision(tArg);
      }
    }
    chain.state = "CLOSED";
    chain.closure = closure;
    this.event("CHAIN_CLOSED", { intentId: chain.intentId, closure });
  }

  /** C-UNSENT (§6.5): the tip was never signed. */
  async discardUnsent(input: { readonly intentId: string }): Promise<void> {
    const chain = this.chainOf("discardUnsent", input.intentId);
    const tip = this.tipOf(chain);
    if (tip.envelopes.length !== 0)
      this.refused(
        "discardUnsent",
        chain.intentId,
        "TIP_HAS_ENVELOPE",
        "the tip was signed"
      );
    chain.state = "CLOSED";
    chain.closure = "C-UNSENT";
    this.event("CHAIN_CLOSED", {
      intentId: chain.intentId,
      closure: "C-UNSENT",
    });
  }

  /** Abandon: refused on an OPEN zero-input chain with an envelope; a spend chain closes. */
  async abandon(input: { readonly intentId: string }): Promise<void> {
    const chain = this.chainOf("abandon", input.intentId);
    const tip = this.tipOf(chain);
    if (chain.zeroInput && chain.state === "OPEN" && tip.envelopes.length > 0)
      this.refused(
        "abandon",
        chain.intentId,
        "ZERO_INPUT_CHAIN_UNRESOLVED",
        "an OPEN zero-input chain with an envelope cannot be abandoned"
      );
    if (chain.state !== "OPEN")
      this.refused(
        "abandon",
        chain.intentId,
        "CHAIN_CLOSED",
        `the chain is closed (${chain.closure})`
      );
    await psr1V1AssertCluster(this.connection, this.binding);
    const sF = await rpcSlot(this.connection, "finalized");
    if (tip.record.lifecycleState === "LIVE") {
      const oArg = Object.freeze({
        record: tip.record,
        expectedVersion: tip.record.recordVersion,
        observedSlot: sF,
      });
      witness("CS-F15", oArg);
      tip.record = abandonAttempt(oArg);
      this.event("F15_ABANDON", {
        attemptId: tip.attemptId,
        version: tip.record.recordVersion,
        observedSlot: sF.toString(),
      });
    }
    chain.state = "CLOSED";
    chain.closure = "ABANDONED";
    this.event("CHAIN_CLOSED", {
      intentId: chain.intentId,
      closure: "ABANDONED",
    });
  }

  /** A read-only, JSON-ready copy of the journal state. */
  snapshot(): Record<string, unknown> {
    const chains = [...this.chains.values()].map((c) => ({
      intentId: c.intentId,
      zeroInput: c.zeroInput,
      state: c.state,
      closure: c.closure,
      lastGate: c.lastGate,
      attempts: c.attempts.map((a) => ({
        attemptId: a.attemptId,
        coreDigestSha256: a.core.coreDigestSha256,
        ephemeralPublic: a.core.ephemeralPublic.toString(),
        wLo: a.core.wLo.toString(),
        wHi: a.core.wHi.toString(),
        coreHex: a.coreHex,
        record: JSON.parse(psr1V1JsonOf(a.record)),
        envelopes: a.envelopes.map((e) => ({
          index: e.index,
          wireHex: hexOf(e.wire),
          wireSha256: e.wireSha256,
          messageSha256: e.messageSha256,
          firstSignature: e.firstSignature,
          recentBlockhash: e.recentBlockhash,
          lastValidBlockHeight: e.lastValidBlockHeight.toString(),
          class: e.cls,
          transmissions: e.transmissions.slice(),
        })),
      })),
    }));
    const operators = this.operators.map((o) => ({
      label: o.label,
      wireHex: hexOf(o.wire),
      wireSha256: o.wireSha256,
      messageSha256: o.messageSha256,
      firstSignature: o.firstSignature,
      recentBlockhash: o.recentBlockhash,
      lastValidBlockHeight: o.lastValidBlockHeight.toString(),
      outcome: o.outcome,
      error: o.error,
    }));
    return JSON.parse(
      psr1V1JsonOf({
        genesisHash: this.binding.genesisHash,
        programId: this.binding.programId.toBase58(),
        chains,
        operators,
      })
    );
  }

  /** The published F-15 record of an attempt (for #2's assertions). */
  publishedRecord(
    intentId: string,
    attemptId: string
  ): Psr1AttemptRecord | null {
    const c = this.chains.get(intentId);
    const a = c?.attempts.find((x) => x.attemptId === attemptId);
    return a === undefined ? null : a.record;
  }

  /** An envelope's retained wire (a fresh copy) and identities. */
  envelope(
    intentId: string,
    attemptId: string,
    index: number
  ): {
    readonly wire: Uint8Array;
    readonly wireSha256: string;
    readonly firstSignature: string;
    readonly recentBlockhash: string;
    readonly lastValidBlockHeight: bigint;
  } | null {
    const c = this.chains.get(intentId);
    const a = c?.attempts.find((x) => x.attemptId === attemptId);
    const e = a?.envelopes[index];
    return e === undefined
      ? null
      : Object.freeze({
          wire: copyBytes(e.wire, "wire"),
          wireSha256: e.wireSha256,
          firstSignature: e.firstSignature,
          recentBlockhash: e.recentBlockhash,
          lastValidBlockHeight: e.lastValidBlockHeight,
        });
  }

  /** The chain state of an intent. */
  chainState(intentId: string): {
    readonly state: string;
    readonly closure: string | null;
    readonly attempts: readonly string[];
  } | null {
    const c = this.chains.get(intentId);
    return c === undefined
      ? null
      : Object.freeze({
          state: c.state,
          closure: c.closure,
          attempts: Object.freeze(c.attempts.map((a) => a.attemptId)),
        });
  }
}

const JOURNAL_TOKEN = Symbol("psr1V1Journal");

/**
 * Open the journal (§6.5): at most one per `(genesisHash, programId)` in a process, and
 * only on a fresh ledger — at finalized, no config PDA and no program signature.
 */
export async function psr1V1OpenJournal(input: {
  readonly connection: Connection;
  readonly binding: Psr1V1ClusterBinding;
  readonly liveArtifact: Psr1V1LiveArtifact;
  readonly sign: Psr1V1Sign;
}): Promise<Psr1V1Journal> {
  const key = `${
    input.binding.genesisHash
  }|${input.binding.programId.toBase58()}`;
  if (OPEN_JOURNALS.has(key))
    refuse(
      "JOURNAL_ALREADY_OPEN",
      "a journal for this binding is already open in this process"
    );
  await psr1V1AssertCluster(input.connection, input.binding);
  const sF = await rpcSlot(input.connection, "finalized");
  const config = await rpcAccount(
    input.connection,
    psr1V1VerifierConfigAddress(input.binding.programId).address,
    "finalized",
    sF
  );
  const page = await rpcSignaturesPage(
    input.connection,
    input.binding.programId,
    undefined,
    sF
  );
  if (config.snapshot !== null || page.length !== 0)
    refuse(
      "JOURNAL_LEDGER_NOT_FRESH",
      `config present ${config.snapshot !== null}, program signatures ${
        page.length
      }`
    );
  OPEN_JOURNALS.add(key);
  return new Psr1V1Journal(
    JOURNAL_TOKEN,
    input.connection,
    input.binding,
    input.liveArtifact,
    input.sign
  );
}

/**
 * The canonical table for compilation, decoded exactly from its account bytes (Class B):
 * the addresses from byte 56. The numeric state fields are not used by the compiler and are
 * never taken from web3.js's `nu64` decoding (§6.9.1).
 */
function lookupTableOf(
  key: PublicKey,
  snapshot: Psr1AccountSnapshot
): AddressLookupTableAccount {
  const data = snapshot.data;
  if (data.length < 56 || (data.length - 56) % 32 !== 0)
    refuse(
      "CONTEXT_UNAVAILABLE",
      "the lookup table data has an invalid length"
    );
  const addresses: PublicKey[] = [];
  for (let at = 56; at < data.length; at += 32)
    addresses.push(new PublicKey(data.subarray(at, at + 32)));
  let deactivationSlot = 0n;
  for (let i = 0; i < 8; i += 1)
    deactivationSlot |= BigInt(data[4 + i]) << BigInt(8 * i);
  return new AddressLookupTableAccount({
    key,
    state: {
      deactivationSlot,
      lastExtendedSlot: 0,
      lastExtendedSlotStartIndex: 0,
      authority: undefined,
      addresses,
    },
  });
}

// ── Recipient recovery (§6.8.1) ──────────────────────────────────────────────

export interface Psr1V1RecoveredNote {
  readonly opening: Psr1V1RecoveredOpening;
  readonly shardId: bigint;
  readonly leafIndex: number;
  readonly rootIndex: number;
  readonly root: bigint;
  readonly siblings: readonly bigint[];
  readonly invocation: {
    readonly signature: Uint8Array;
    readonly slot: bigint;
    readonly blockIndex: number;
    readonly topLevelIndex: number;
  };
  readonly scanInput: Record<string, unknown>;
}

export interface Psr1V1Recovery {
  readonly owned: readonly Psr1V1RecoveredNote[];
  readonly replays: readonly Psr1V1ShardReplay[];
  readonly frontiers: readonly {
    readonly address: Uint8Array;
    readonly snapshot: Psr1AccountSnapshot;
    readonly contextSlot: bigint;
  }[];
  readonly passes: {
    readonly discovery: {
      readonly cutoff: bigint;
      readonly signatures: readonly string[];
    };
    readonly frontiers: readonly {
      readonly address: Uint8Array;
      readonly minContextSlot: bigint;
      readonly contextSlot: bigint;
    }[];
    readonly bounded: readonly {
      readonly address: Uint8Array;
      readonly cutoff: bigint;
      readonly signatures: readonly string[];
    }[];
  };
}

/**
 * Recover every note the secret owns from public data (§6.8.1, Q0–L4). Exactly three
 * inputs; no shard list. Called only inside `psr1V1RecipientChildMain` (CH-5).
 */
export async function psr1V1RecoverRecipientNotes(input: {
  readonly connection: Connection;
  readonly binding: Psr1V1ClusterBinding;
  readonly recipientSecret: bigint;
}): Promise<Psr1V1Recovery> {
  const keys = Object.keys(input).sort();
  if (keys.join(",") !== "binding,connection,recipientSecret")
    refuse(
      "SCHEMA",
      "recovery takes exactly { connection, binding, recipientSecret }"
    );
  const { connection, binding, recipientSecret } = input;
  const programId = binding.programId;
  const b03 = psr1V1Deployment(programId).b03;
  const configAddress = psr1V1VerifierConfigAddress(programId).address;

  // Q0
  await psr1V1AssertCluster(connection, binding);
  // Q1
  const cD = await rpcSlot(connection, "finalized");
  // Q2 (discovery pass) and L1
  const hD = await fetchProgramHistory(connection, binding, cD);
  const discovered: PublicKey[] = [];
  for (const inv of invocationsOf(binding, hD.transactions)) {
    const dest = new PublicKey(inv.accounts[DESTINATION_ACCOUNT]);
    if (!discovered.some((k) => k.equals(dest))) discovered.push(dest);
  }
  // Q3
  const sFr = await rpcSlot(connection, "finalized");
  // Q4
  const frontiers: {
    address: PublicKey;
    snapshot: Psr1AccountSnapshot;
    contextSlot: bigint;
    shardId: bigint;
    decoded: Psr1V1DecodedFrontier;
  }[] = [];
  for (const f of discovered) {
    const r = await rpcAccount(connection, f, "finalized", sFr);
    if (r.snapshot === null)
      refuse("FRONTIER_UNAVAILABLE", `frontier ${f.toBase58()} is absent`);
    const decoded = decodeWith(binding, decodePsr1V1ShardFrontier, r.snapshot);
    frontiers.push({
      address: f,
      snapshot: r.snapshot,
      contextSlot: r.contextSlot,
      shardId: decoded.shardId,
      decoded,
    });
  }
  const owned: Psr1V1RecoveredNote[] = [];
  const replays: Psr1V1ShardReplay[] = [];
  const bounded: {
    address: Uint8Array;
    cutoff: bigint;
    signatures: readonly string[];
  }[] = [];
  for (const f of frontiers) {
    // Q5 and L2
    const hF = await fetchProgramHistory(connection, binding, f.contextSlot);
    bounded.push({
      address: keyCopy(f.address),
      cutoff: f.contextSlot,
      signatures: hF.signatures,
    });
    const invF = invocationsOf(binding, hF.transactions).filter((inv) =>
      sameBytes(inv.accounts[DESTINATION_ACCOUNT], f.address.toBytes())
    );
    const replay = replayOf(
      binding,
      f.shardId,
      hF.transactions,
      f.snapshot,
      f.contextSlot
    );
    replays.push(replay);
    // Q6, L3, L4
    for (const inv of invF) {
      const tidArg = Object.freeze({
        b03,
        ephemeralPublic: inv.args.ephemeralPublic,
      });
      witness("CS-TID", tidArg);
      const tid = psr1V1TransitionId(tidArg.b03, tidArg.ephemeralPublic);
      const recArg = Object.freeze({ programId, tid });
      witness("CS-RECADDR", recArg);
      const recordAddress = psr1V1PublicationRecordAddress(
        recArg.programId,
        recArg.tid
      ).address;
      const rec = await rpcAccount(
        connection,
        recordAddress,
        "finalized",
        f.contextSlot
      );
      const cfg = await rpcAccount(
        connection,
        configAddress,
        "finalized",
        f.contextSlot
      );
      if (rec.snapshot === null)
        refuse(
          "RECORD_UNAVAILABLE",
          `the record of ${toBase58(inv.signature)} is absent at ${
            f.contextSlot
          }`
        );
      if (cfg.snapshot === null)
        refuse("CONFIG_UNAVAILABLE", "the config account is absent");
      const scanInput = Object.freeze({
        programId: keyCopy(programId),
        configAccount: fresh(cfg.snapshot, "configAccount"),
        transition: fresh(inv, "transition"),
        publicationRecordAccount: fresh(
          rec.snapshot,
          "publicationRecordAccount"
        ),
      });
      const scanArg = Object.freeze({ recipientSecret, ...scanInput });
      witness("CS-SCAN", scanArg);
      const scan = psr1V1RecipientScan(scanArg);
      for (const opening of scan.owned) {
        const leaf = replay.insertions.find(
          (i) =>
            sameBytes(i.signature, inv.signature) &&
            i.topLevelIndex === inv.topLevelIndex &&
            i.innerIndex === inv.innerIndex &&
            i.outputPosition === opening.outputSlot - 1
        );
        if (leaf === undefined)
          refuse("LEAF_NOT_FOUND", "the owned output has no replay insertion");
        const rootIndex = (replay.frontier.ringNext + RING_LEN - 1) % RING_LEN;
        const pathArg = Object.freeze({
          replay,
          frontier: replay.frontier,
          leafIndex: leaf.leafIndex,
          rootIndex,
        });
        witness("CS-PATH", pathArg);
        const path = psr1V1MembershipPath(
          pathArg.replay,
          pathArg.frontier,
          pathArg.leafIndex,
          pathArg.rootIndex
        );
        owned.push(
          Object.freeze({
            opening: fresh(opening, "opening"),
            shardId: f.shardId,
            leafIndex: path.leafIndex,
            rootIndex: path.rootIndex,
            root: path.root,
            siblings: Object.freeze(path.siblings.slice()),
            invocation: Object.freeze({
              signature: copyBytes(inv.signature, "signature"),
              slot: inv.slot,
              blockIndex: inv.blockIndex,
              topLevelIndex: inv.topLevelIndex,
            }),
            scanInput,
          })
        );
      }
    }
  }
  return Object.freeze({
    owned: Object.freeze(owned),
    replays: Object.freeze(replays),
    frontiers: Object.freeze(
      frontiers.map((f) =>
        Object.freeze({
          address: keyCopy(f.address),
          snapshot: f.snapshot,
          contextSlot: f.contextSlot,
        })
      )
    ),
    passes: Object.freeze({
      discovery: Object.freeze({ cutoff: cD, signatures: hD.signatures }),
      frontiers: Object.freeze(
        frontiers.map((f) =>
          Object.freeze({
            address: keyCopy(f.address),
            minContextSlot: sFr,
            contextSlot: f.contextSlot,
          })
        )
      ),
      bounded: Object.freeze(bounded),
    }),
  });
}

// ── The recipient-only process (§6.8.2) ──────────────────────────────────────

const RRP_REFUSAL_CLASSES: readonly (abstract new (
  ...args: never[]
) => Error)[] = [
  Psr1SubmissionRefusal,
  Psr1HistoryRefusal,
  Psr1RecipientRefusal,
  Psr1AccountDecodeRefusal,
  Psr1DeploymentRefusal,
  Psr1InstructionRefusal,
];
// Psr1V1TreeRefusal is imported for its type only (§6.1 "tree, for types only"); an
// instance therefore classifies as FAILURE, which can only fail the run (§6.8.2 step 7).
export type Psr1V1RrpTreeRefusalType = Psr1V1TreeRefusal;

function rrpLogs(): Record<string, unknown> {
  return {
    callLog: CALL_LOG.slice(),
    ingressLog: INGRESS_LOG.slice(),
    witnessEvents: WITNESS_EVENTS.slice(),
    witnessCounts: psr1V1BoundaryWitnessCounts(),
  };
}

/**
 * The RRP entry point, booted by `RRP_BOOT`. Steps 0–7 of §6.8.2: the listener first and
 * synchronously; the backend initialized once; INIT admitted; READY; the relay transport;
 * one recovery call; exactly one terminal message. Holds no key and sends nothing.
 */
export function psr1V1RecipientChildMain(): Promise<void> {
  // Step 1 — the one listener, before any await. It only queues.
  const queue: unknown[] = [];
  let waiting: ((m: unknown) => void) | null = null;
  process.on("message", (m: unknown) => {
    if (waiting !== null) {
      const w = waiting;
      waiting = null;
      w(m);
    } else queue.push(m);
  });
  const next = (): Promise<unknown> =>
    queue.length > 0
      ? Promise.resolve(queue.shift())
      : new Promise<unknown>((resolve) => {
          waiting = resolve;
        });
  const send = (m: Record<string, unknown>): void => {
    (process.send as (m: unknown) => boolean)(m);
  };
  const finish = (code: number): void => {
    process.exitCode = code;
    process.disconnect();
  };
  return (async () => {
    // Step 2 — crypto initialization, the only call of initPsr1Delivery in #1.
    try {
      await initPsr1Delivery();
    } catch (e: unknown) {
      send({
        kind: "FAILURE",
        runId: null,
        stage: "INIT_BACKEND",
        detail: messageOf(e),
      });
      finish(1);
      return;
    }
    // Step 3 — admit INIT.
    const init = (await next()) as Record<string, unknown>;
    let runId: string;
    let binding: Psr1V1ClusterBinding;
    let recipientSecret: bigint;
    try {
      if (
        init === null ||
        typeof init !== "object" ||
        Object.getPrototypeOf(init) !== Object.prototype
      )
        throw new Error("INIT is not a plain object");
      const k = Object.keys(init).sort().join(",");
      if (k !== "genesisHash,kind,programId,recipientSecret,runId")
        throw new Error(`INIT keys ${k}`);
      if (init.kind !== "INIT" || typeof init.runId !== "string")
        throw new Error("INIT kind or runId");
      if (
        typeof init.genesisHash !== "string" ||
        typeof init.programId !== "string"
      )
        throw new Error("INIT binding");
      if (
        typeof init.recipientSecret !== "string" ||
        !/^(0|[1-9][0-9]*)$/.test(init.recipientSecret)
      )
        throw new Error("INIT secret");
      fromBase58(init.genesisHash, "INIT genesisHash");
      runId = init.runId;
      binding = Object.freeze({
        genesisHash: init.genesisHash,
        programId: new PublicKey(fromBase58(init.programId, "INIT programId")),
      });
      recipientSecret = BigInt(init.recipientSecret);
    } catch (e: unknown) {
      send({
        kind: "FAILURE",
        runId: null,
        stage: "INIT_MESSAGE",
        detail: messageOf(e),
      });
      finish(1);
      return;
    }
    // Step 4 — READY, exactly once, before any RPC.
    send({ kind: "READY", runId });
    // Step 5 — the relay transport: one Connection, no network.
    let n = 0;
    const relay = async (
      _url: string,
      init2?: { body?: unknown }
    ): Promise<Response> => {
      n += 1;
      const mine = n;
      send({ kind: "RPC", n: mine, body: init2?.body });
      const reply = (await next()) as Record<string, unknown>;
      if (
        reply !== null &&
        typeof reply === "object" &&
        reply.n === mine &&
        reply.kind === "RPC_REPLY"
      )
        return new Response(reply.body as string, {
          status: reply.status as number,
        });
      if (
        reply !== null &&
        typeof reply === "object" &&
        reply.n === mine &&
        reply.kind === "RPC_FAIL"
      )
        throw new Psr1RrpRelayError(`request ${mine} failed in the parent`);
      throw new Psr1RrpRelayError(
        `unexpected relay message for request ${mine}`
      );
    };
    const connection = new Connection(PSR1_V1_RRP_RELAY_ENDPOINT, {
      commitment: "finalized",
      fetch: relay as never,
      disableRetryOnRateLimit: true,
    });
    // Steps 6–7 — one recovery call, exactly one terminal message.
    try {
      const result = await psr1V1RecoverRecipientNotes({
        connection,
        binding,
        recipientSecret,
      });
      send({
        kind: "RESULT",
        runId,
        json: psr1V1JsonOf({ ...result, logs: rrpLogs() }),
      });
      finish(0);
    } catch (e: unknown) {
      if (RRP_REFUSAL_CLASSES.some((C) => e instanceof C)) {
        send({
          kind: "REFUSAL",
          runId,
          cause: causeOf(e),
          detail: e instanceof Psr1SubmissionRefusal ? e.detail : messageOf(e),
          json: psr1V1JsonOf({ logs: rrpLogs() }),
        });
        finish(0);
      } else {
        send({
          kind: "FAILURE",
          runId,
          stage: "INTERNAL",
          detail: messageOf(e),
          json: psr1V1JsonOf({ logs: rrpLogs() }),
        });
        finish(1);
      }
    }
  })();
}
