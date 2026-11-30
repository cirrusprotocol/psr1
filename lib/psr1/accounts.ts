// PSR-1 Lite V1 — B13 account and event decoders.
//
// Byte-exact readers for the PSR state a client observes: the publication record, the
// shard frontier, the domain-1 registration, the nullifier marker, the head of the
// VerifierConfig, and the `Psr1TransitionAccepted` event. The layouts are the program's
// Anchor serializations (B11 `psr1_state.rs`, B12 `psr1_domain_state.rs`, the IDL types);
// the conformance suite decodes bytes the Rust serializers produced (AC-07).
//
// REJECT, NEVER REPAIR. A wrong owner, discriminator, length, bool byte, version, an
// out-of-domain lamport count or a non-canonical field element is refused with a typed,
// value-free cause. Nothing is truncated, padded, clamped or reduced to make bytes decode.
// An account snapshot is CLOSED and admitted once, without invoking any caller getter,
// iterator or method; decoding and classification read only the admitted copy.
//
// EVENTS ARE NOT DURABLE SUCCESS. The event decoder exists for the adopted AC-07
// obligation only; history replay never consumes events (B12 §22.1).

import {
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  PSR1_V1_N_OUT,
} from "./constants";
import { isCanonicalFr, frFromBytes32BE } from "./fr";
import type { PublicKey } from "@solana/web3.js";

// ── Discriminators ────────────────────────────────────────────────────────────

const DISC_FRONTIER = "01f746bf3f88d0af";
const DISC_REGISTRATION = "a53eafe47ba6da3a";
const DISC_MARKER = "a2e9de8c06f40163";
const DISC_VERIFIER_CONFIG = "b067f8248aa7b0dc";
/** `SHA-256("account:Psr1PublicationRecord")[0..8]`; absent from the IDL accounts list. */
const DISC_RECORD = "d9113f645a3a8977";
const DISC_EVENT_ACCEPTED = "4dbec1203b28bd51";

const KEY_BYTES = 32;
const U64_LIMIT = 1n << 64n;
const RING_LEN = 32;
const LEVEL_COUNT = 19;
const PAYLOAD_COMPONENTS = 6;
const FRONTIER_LEN = 8 + 8 + 1 + 4 + 32 * LEVEL_COUNT + 32 * RING_LEN + 1;
const REGISTRATION_LEN = 8 + 8 + 32 + 1 + 8 + 1;
const RECORD_HEADER_LEN = 8 + 8 + 32 + 4;
const RECORD_PAYLOAD_LEN = 32 * PAYLOAD_COMPONENTS;
const CONFIG_CHAIN_ID_AT = 8 + 32 + 32 + 32;
const CONFIG_PAUSED_AT = CONFIG_CHAIN_ID_AT + 8;
const CONFIG_HEAD_LEN = CONFIG_PAUSED_AT + 1;

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1AccountDecodeRefusalCause =
  | "WRONG_OWNER"
  | "WRONG_DISCRIMINATOR"
  | "WRONG_LENGTH"
  | "INVALID_BOOL"
  | "VERSION_MISMATCH"
  | "NON_CANONICAL_FIELD"
  | "PAYLOAD_COUNT"
  | "WRONG_ADDRESS";

export class Psr1AccountDecodeRefusal extends Error {
  readonly cause: Psr1AccountDecodeRefusalCause;

  constructor(cause: Psr1AccountDecodeRefusalCause, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1AccountDecodeRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1AccountDecodeRefusal.prototype);
  }
}

function refuse(cause: Psr1AccountDecodeRefusalCause, detail: string): never {
  throw new Psr1AccountDecodeRefusal(cause, detail);
}

// ── The observed account ──────────────────────────────────────────────────────

/** One observed account, as public bytes. CLOSED. */
export interface Psr1AccountSnapshot {
  readonly address: Uint8Array;
  readonly owner: Uint8Array;
  readonly lamports: bigint;
  readonly executable: boolean;
  readonly data: Uint8Array;
}

const SNAPSHOT_KEYS: readonly string[] = Object.freeze([
  "address",
  "owner",
  "lamports",
  "executable",
  "data",
]);

/**
 * The intrinsic `%TypedArray%.prototype.length` getter. Called directly on a candidate it
 * reports the view's real element count and throws for anything that is not a typed
 * array; an own `length` or iterator property on the candidate cannot reach it.
 */
const TYPED_ARRAY_LENGTH = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  "length"
)?.get;

/**
 * The intrinsic `%TypedArray%.prototype[Symbol.toStringTag]` getter. Called directly on a
 * candidate it returns the element type recorded in the view's internal slot when it was
 * created — "Uint8Array" for a `Uint8Array` or `Buffer`, "Uint16Array" for a `Uint16Array`
 * — and `undefined` for anything that is not a typed array. A replaced prototype or
 * constructor, or an own or inherited `Symbol.toStringTag`, cannot change what it reports.
 */
const TYPED_ARRAY_NAME = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag
)?.get;

/**
 * An independent copy of a byte view — a `Uint8Array`, a `Buffer` included — or `null` for
 * anything else. The view's element type must be `Uint8Array` as the intrinsic name getter
 * reports it, so another typed array is refused however its prototype or tag is disguised
 * and no element is ever narrowed into a byte. Its real length comes from the intrinsic
 * typed-array getter and its bytes are read by index: no supplied iterator, `length`,
 * `subarray` or other method is invoked.
 */
function copyBytes(v: unknown): Uint8Array | null {
  try {
    if (
      TYPED_ARRAY_NAME === undefined ||
      TYPED_ARRAY_LENGTH === undefined ||
      TYPED_ARRAY_NAME.call(v) !== "Uint8Array" ||
      !(v instanceof Uint8Array)
    )
      return null;
    const length = TYPED_ARRAY_LENGTH.call(v) as number;
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i += 1) out[i] = v[i];
    return out;
  } catch {
    return null;
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** The program id's 32 bytes; anything else is not a program owner to compare with. */
function programKey(programId: PublicKey): Uint8Array {
  const bytes =
    programId !== null &&
    typeof programId === "object" &&
    typeof programId.toBytes === "function"
      ? programId.toBytes()
      : null;
  if (!(bytes instanceof Uint8Array) || bytes.length !== KEY_BYTES)
    refuse("WRONG_OWNER", "the program id is not a 32-byte key");
  return bytes;
}

/**
 * Admit a snapshot, for every decoder and for classification. CLOSED: exactly the five
 * declared fields, each an own data property. Its keys and property descriptors are read
 * once — no getter is invoked — and the captured values are validated and returned as an
 * independent frozen copy; the caller's object is never read again. A field that is
 * missing, inherited or accessor-backed is refused like an ill-typed one, in the order
 * address, owner, lamports, executable, data: a 32-byte address and owner, lamports a
 * u64 (`0 <= lamports < 2^64`, never clamped or coerced), a boolean executable flag and a
 * byte-string data field. Any other own key, string or symbol, is NON_CANONICAL_FIELD.
 */
function admitSnapshot(
  account: Psr1AccountSnapshot,
  what: string
): Psr1AccountSnapshot {
  if (account === null || typeof account !== "object")
    refuse("WRONG_ADDRESS", `${what}: no account snapshot was supplied`);
  const fields = new Map<string, unknown>();
  let undeclared = false;
  try {
    for (const key of Reflect.ownKeys(account)) {
      if (typeof key === "symbol" || !SNAPSHOT_KEYS.includes(key)) {
        undeclared = true;
        continue;
      }
      const d = Object.getOwnPropertyDescriptor(account, key);
      if (d !== undefined && "value" in d) fields.set(key, d.value);
    }
  } catch {
    refuse(
      "WRONG_ADDRESS",
      `${what}: the account snapshot cannot be inspected`
    );
  }
  const address = copyBytes(fields.get("address"));
  if (address === null || address.length !== KEY_BYTES)
    refuse("WRONG_ADDRESS", `${what}: the address is not a 32-byte key`);
  const owner = copyBytes(fields.get("owner"));
  if (owner === null || owner.length !== KEY_BYTES)
    refuse("WRONG_OWNER", `${what}: the owner is not a 32-byte key`);
  const lamports = fields.get("lamports");
  if (typeof lamports !== "bigint" || lamports < 0n || lamports >= U64_LIMIT)
    refuse("NON_CANONICAL_FIELD", `${what}: the lamports are not a u64`);
  const executable = fields.get("executable");
  if (typeof executable !== "boolean")
    refuse("INVALID_BOOL", `${what}: the executable flag is not a boolean`);
  const data = copyBytes(fields.get("data"));
  if (data === null)
    refuse("WRONG_LENGTH", `${what}: the data is not a byte string`);
  if (undeclared)
    refuse(
      "NON_CANONICAL_FIELD",
      `${what}: the snapshot carries an undeclared field`
    );
  return Object.freeze({ address, owner, lamports, executable, data });
}

function requireOwner(
  programId: PublicKey,
  account: Psr1AccountSnapshot,
  what: string
): Uint8Array {
  const snapshot = admitSnapshot(account, what);
  if (!sameBytes(snapshot.owner, programKey(programId)))
    refuse("WRONG_OWNER", `${what} is not owned by the program`);
  return snapshot.data;
}

function requireDiscriminator(
  data: Uint8Array,
  disc: string,
  what: string
): void {
  if (data.length < 8)
    refuse("WRONG_LENGTH", `${what} is shorter than its discriminator`);
  if (Buffer.from(data.subarray(0, 8)).toString("hex") !== disc)
    refuse("WRONG_DISCRIMINATOR", `${what} carries a different discriminator`);
}

function u64LE(data: Uint8Array, at: number): bigint {
  return Buffer.from(data.subarray(at, at + 8)).readBigUInt64LE(0);
}

function u32LE(data: Uint8Array, at: number): number {
  return Buffer.from(data.subarray(at, at + 4)).readUInt32LE(0);
}

function bool(data: Uint8Array, at: number, what: string): boolean {
  const b = data[at];
  if (b !== 0 && b !== 1) refuse("INVALID_BOOL", `${what} is not 0 or 1`);
  return b === 1;
}

/** A 32-byte big-endian field that must be a canonical Fr. */
function fr(data: Uint8Array, at: number, what: string): bigint {
  const bytes = data.subarray(at, at + 32);
  const raw = BigInt("0x" + Buffer.from(bytes).toString("hex"));
  if (!isCanonicalFr(raw))
    refuse("NON_CANONICAL_FIELD", `${what} is not a canonical Fr`);
  return frFromBytes32BE(bytes);
}

// ── Publication record ────────────────────────────────────────────────────────

export interface Psr1V1DecodedRecord {
  readonly version: bigint;
  readonly ephemeralPublic: bigint;
  readonly payloads: readonly (readonly bigint[])[];
}

/** `disc ‖ version u64 ‖ E 32 ‖ u32 n ‖ n × 6 × 32`, exactly `52 + 192·n` bytes, `n ≤ 2`. */
export function decodePsr1V1PublicationRecord(
  programId: PublicKey,
  account: Psr1AccountSnapshot
): Psr1V1DecodedRecord {
  const snapshot = admitSnapshot(account, "the publication record");
  return recordOf(programKey(programId), snapshot);
}

/** The record decoder proper, on an ADMITTED snapshot and the program's key bytes. */
function recordOf(
  program: Uint8Array,
  snapshot: Psr1AccountSnapshot
): Psr1V1DecodedRecord {
  if (!sameBytes(snapshot.owner, program))
    refuse("WRONG_OWNER", "the publication record is not owned by the program");
  const data = snapshot.data;
  requireDiscriminator(data, DISC_RECORD, "the publication record");
  if (data.length < RECORD_HEADER_LEN)
    refuse("WRONG_LENGTH", "the publication record is shorter than its header");
  const version = u64LE(data, 8);
  if (version !== ID_PSR1_RELATION_ENCODING_VERSION_V1)
    refuse("VERSION_MISMATCH", "the record's relation version is not V1");
  const ephemeralPublic = fr(data, 16, "the record's E");
  const n = u32LE(data, 48);
  if (n > PSR1_V1_N_OUT)
    refuse("PAYLOAD_COUNT", "the record carries more payloads than N_OUT");
  if (data.length !== RECORD_HEADER_LEN + RECORD_PAYLOAD_LEN * n)
    refuse(
      "WRONG_LENGTH",
      "the record length is not exactly its header plus its payloads"
    );
  const payloads: (readonly bigint[])[] = [];
  for (let o = 0; o < n; o += 1) {
    const components: bigint[] = [];
    for (let k = 0; k < PAYLOAD_COMPONENTS; k += 1)
      components.push(
        fr(
          data,
          RECORD_HEADER_LEN + RECORD_PAYLOAD_LEN * o + 32 * k,
          `record payload ${o + 1} component ${k}`
        )
      );
    payloads.push(Object.freeze(components));
  }
  return Object.freeze({
    version,
    ephemeralPublic,
    payloads: Object.freeze(payloads),
  });
}

// ── Shard frontier ────────────────────────────────────────────────────────────

export interface Psr1V1DecodedFrontier {
  readonly shardId: bigint;
  readonly bump: number;
  readonly nextAppendIndex: number;
  /** 19 levels. */
  readonly levels: readonly bigint[];
  /** 32 ring entries; `0n` = never written. */
  readonly ringEntries: readonly bigint[];
  /** 0..31. */
  readonly ringNext: number;
}

/** `disc ‖ shard_id u64 ‖ bump u8 ‖ next u32 ‖ 19×32 levels ‖ 32×32 ring ‖ ring.next u8`. */
export function decodePsr1V1ShardFrontier(
  programId: PublicKey,
  account: Psr1AccountSnapshot
): Psr1V1DecodedFrontier {
  const data = requireOwner(programId, account, "the shard frontier");
  requireDiscriminator(data, DISC_FRONTIER, "the shard frontier");
  if (data.length !== FRONTIER_LEN)
    refuse("WRONG_LENGTH", `a shard frontier is exactly ${FRONTIER_LEN} bytes`);
  const levels: bigint[] = [];
  for (let h = 0; h < LEVEL_COUNT; h += 1)
    levels.push(fr(data, 21 + 32 * h, `frontier level ${h}`));
  const ringAt = 21 + 32 * LEVEL_COUNT;
  const ringEntries: bigint[] = [];
  for (let k = 0; k < RING_LEN; k += 1)
    ringEntries.push(fr(data, ringAt + 32 * k, `ring entry ${k}`));
  const ringNext = data[ringAt + 32 * RING_LEN];
  if (ringNext >= RING_LEN)
    refuse("NON_CANONICAL_FIELD", "the ring cursor is out of range");
  return Object.freeze({
    shardId: u64LE(data, 8),
    bump: data[16],
    nextAppendIndex: u32LE(data, 17),
    levels: Object.freeze(levels),
    ringEntries: Object.freeze(ringEntries),
    ringNext,
  });
}

// ── Domain registration ───────────────────────────────────────────────────────

export interface Psr1V1DecodedRegistration {
  readonly domainId: bigint;
  readonly interfaceIdentity: bigint;
  readonly active: boolean;
  readonly liability: bigint;
  readonly bump: number;
}

/** `disc ‖ domain_id u64 ‖ interface 32 ‖ active u8 ‖ liability u64 ‖ bump u8`, 58 bytes. */
export function decodePsr1V1DomainRegistration(
  programId: PublicKey,
  account: Psr1AccountSnapshot
): Psr1V1DecodedRegistration {
  const data = requireOwner(programId, account, "the domain registration");
  requireDiscriminator(data, DISC_REGISTRATION, "the domain registration");
  if (data.length !== REGISTRATION_LEN)
    refuse(
      "WRONG_LENGTH",
      `a domain registration is exactly ${REGISTRATION_LEN} bytes`
    );
  return Object.freeze({
    domainId: u64LE(data, 8),
    interfaceIdentity: fr(data, 16, "the interface identity"),
    active: bool(data, 48, "the registration's active flag"),
    liability: u64LE(data, 49),
    bump: data[57],
  });
}

// ── Nullifier marker ──────────────────────────────────────────────────────────

/** A marker is exactly its 8 discriminator bytes; its existence is the replay fact. */
export function decodePsr1V1NullifierMarker(
  programId: PublicKey,
  account: Psr1AccountSnapshot
): true {
  const data = requireOwner(programId, account, "the nullifier marker");
  requireDiscriminator(data, DISC_MARKER, "the nullifier marker");
  if (data.length !== 8)
    refuse("WRONG_LENGTH", "a nullifier marker is exactly 8 bytes");
  return true;
}

// ── VerifierConfig head ───────────────────────────────────────────────────────

export interface Psr1V1ConfigHead {
  readonly chainId: bigint;
  readonly paused: boolean;
}

/** `disc ‖ admin 32 ‖ attester 32 ‖ root_submitter 32 ‖ chain_id u64 @104 ‖ paused u8 @112 ‖ …`. */
export function decodePsr1V1VerifierConfigHead(
  programId: PublicKey,
  account: Psr1AccountSnapshot
): Psr1V1ConfigHead {
  const data = requireOwner(programId, account, "the verifier config");
  requireDiscriminator(data, DISC_VERIFIER_CONFIG, "the verifier config");
  if (data.length < CONFIG_HEAD_LEN)
    refuse("WRONG_LENGTH", "the verifier config is shorter than its head");
  return Object.freeze({
    chainId: u64LE(data, CONFIG_CHAIN_ID_AT),
    paused: bool(data, CONFIG_PAUSED_AT, "the paused flag"),
  });
}

// ── The adopted event ─────────────────────────────────────────────────────────

export interface Psr1V1TransitionAcceptedEvent {
  readonly destinationShardId: bigint;
  readonly firstLeafIndex: number;
  readonly insertedCount: number;
  readonly postRoot: bigint | null;
  readonly admitLamports: bigint;
  readonly settleLamports: bigint;
}

/** `disc ‖ shard u64 ‖ first u32 ‖ count u8 ‖ Option<[u8;32]> ‖ admit u64 ‖ settle u64`. */
export function decodePsr1V1TransitionAcceptedEvent(
  eventData: Uint8Array
): Psr1V1TransitionAcceptedEvent {
  if (!(eventData instanceof Uint8Array))
    refuse("WRONG_LENGTH", "the event data is not a byte string");
  requireDiscriminator(eventData, DISC_EVENT_ACCEPTED, "the event");
  if (eventData.length < 22)
    refuse("WRONG_LENGTH", "the event is shorter than its fixed prefix");
  const tag = eventData[21];
  if (tag !== 0 && tag !== 1)
    refuse("INVALID_BOOL", "the post-root option tag is not 0 or 1");
  const rootLen = tag === 1 ? 32 : 0;
  if (eventData.length !== 22 + rootLen + 16)
    refuse("WRONG_LENGTH", "the event length does not match its option tag");
  return Object.freeze({
    destinationShardId: u64LE(eventData, 8),
    firstLeafIndex: u32LE(eventData, 16),
    insertedCount: eventData[20],
    postRoot: tag === 1 ? fr(eventData, 22, "the post root") : null,
    admitLamports: u64LE(eventData, 22 + rootLen),
    settleLamports: u64LE(eventData, 30 + rootLen),
  });
}

// ── Publication-account classification (the gate's input) ───────────────────

export type Psr1V1PublicationAccountClass =
  | { readonly kind: "ABSENT" }
  | { readonly kind: "SYSTEM_PREFUND"; readonly lamports: bigint }
  | { readonly kind: "RECORD"; readonly record: Psr1V1DecodedRecord }
  | {
      readonly kind: "ANOMALOUS";
      readonly detail:
        | "PROGRAM_OWNED_MALFORMED"
        | "FOREIGN_OWNER"
        | "SYSTEM_OWNED_WITH_DATA"
        | "EXECUTABLE";
    };

const SYSTEM_PROGRAM = new Uint8Array(KEY_BYTES);

/**
 * Classify the account observed at a publication-record address. No account is ABSENT; a
 * System-owned zero-data account is a prefund the writer would convert; a valid
 * program-owned record decodes; everything else is ANOMALOUS. Nothing is inferred from
 * mere presence. A snapshot that is not closed and well-typed (including lamports outside
 * the u64 domain) is refused before any classification, and only the admitted snapshot is
 * classified and decoded.
 */
export function classifyPsr1V1PublicationAccount(
  programId: PublicKey,
  account: Psr1AccountSnapshot | null
): Psr1V1PublicationAccountClass {
  const program = programKey(programId);
  if (account === null) return Object.freeze({ kind: "ABSENT" });
  const snapshot = admitSnapshot(account, "the publication account");
  if (snapshot.executable)
    return Object.freeze({ kind: "ANOMALOUS", detail: "EXECUTABLE" });
  if (sameBytes(snapshot.owner, SYSTEM_PROGRAM)) {
    if (snapshot.data.length !== 0)
      return Object.freeze({
        kind: "ANOMALOUS",
        detail: "SYSTEM_OWNED_WITH_DATA",
      });
    return Object.freeze({
      kind: "SYSTEM_PREFUND",
      lamports: snapshot.lamports,
    });
  }
  if (!sameBytes(snapshot.owner, program))
    return Object.freeze({ kind: "ANOMALOUS", detail: "FOREIGN_OWNER" });
  try {
    return Object.freeze({
      kind: "RECORD",
      record: recordOf(program, snapshot),
    });
  } catch (e: unknown) {
    if (e instanceof Psr1AccountDecodeRefusal)
      return Object.freeze({
        kind: "ANOMALOUS",
        detail: "PROGRAM_OWNED_MALFORMED",
      });
    throw e;
  }
}
