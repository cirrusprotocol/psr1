// PSR-1 Lite V1 — B13 recipient recovery from public bytes.
//
// A recipient holding ONLY its PSR secret scans one successful `psr1_transition`
// invocation (from `history.ts`, i.e. from public transaction bytes) and the actual
// publication-record account at `PDA(["psr_pub", TID(B03, E)])`, and recovers every output
// slot it owns. It composes the frozen producers and adds nothing to them:
//
//   B03 from the program id, B04 from the actual VerifierConfig bytes, TID from (B03, E);
//   per slot o:  psr1V1RecipientRecover -> plaintext, own, r, nk
//                computeLeafCommitment over the recovered atoms
//                OWNED iff the result equals the slot's transported commitment (D-EXACT)
//                NF = deriveNullifierIdentity(nk, C)
//
// A slot the recipient does not own is skipped silently; that is not an error.
//
// THE INPUT IS CLOSED AT EVERY LEVEL, AND CONSTRUCTOR MATERIAL HAS NOWHERE TO GO. The
// schema admits the recipient secret, the program id, two account snapshots and one
// invocation — nothing else. Every object, array and byte string is admitted through its
// own keys and copied WITHOUT invoking a getter or an iterator: an undeclared, symbol or
// accessor key (`e`, `plaintext`, `opening`, `witness`, `siblings`, `rNote`, `nk`, …), at any
// depth, is SCHEMA_UNKNOWN_KEY, and the whole input is snapshotted before any delivery or
// cryptographic call. Leaf positions are not recipient outputs: they come from
// `history.ts` by invocation identity and output position.

import { PublicKey } from "@solana/web3.js";

import {
  psr1V1RecipientRecover,
  psr1V1DeliveryOwnFromSecret,
} from "./delivery";
import { computeLeafCommitment, deriveNullifierIdentity } from "./leaf";
import {
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
} from "./constants";
import {
  psr1V1B04,
  psr1V1Deployment,
  psr1V1PublicationRecordAddress,
  psr1V1TransitionId,
  psr1V1VerifierConfigAddress,
} from "./deployment";
import {
  Psr1AccountDecodeRefusal,
  Psr1AccountSnapshot,
  decodePsr1V1PublicationRecord,
  decodePsr1V1VerifierConfigHead,
} from "./accounts";
import type { Psr1V1TransitionInvocation } from "./history";
import type { Psr1V1TransitionArgs } from "./instruction";

const KEY_BYTES = 32;
const SIGNATURE_BYTES = 64;
const U64_LIMIT = 1n << 64n;
const N_IN_MAX = 2;
const N_OUT_MAX = 2;
const PAYLOAD_COMPONENTS = 6;
const TRANSITION_ACCOUNTS = 12;

/**
 * The intrinsic `%TypedArray%.prototype.length` getter. Called directly on a candidate it
 * reports the view's real element count and throws for anything that is not a typed
 * array; an own `length` or iterator property on the candidate cannot reach it.
 */
const TYPED_ARRAY_LENGTH = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  "length"
)?.get;

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1RecipientRefusalCause =
  | "SCHEMA_UNKNOWN_KEY"
  | "SCHEMA_MISSING_KEY"
  | "SCHEMA_WRONG_TYPE"
  | "SECRET_RANGE"
  | "CONFIG_ACCOUNT_INVALID"
  | "RECORD_ADDRESS_MISMATCH"
  | "RECORD_INVALID"
  | "RECORD_TRANSITION_INCONSISTENT";

export class Psr1RecipientRefusal extends Error {
  readonly cause: Psr1RecipientRefusalCause;

  constructor(cause: Psr1RecipientRefusalCause, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1RecipientRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1RecipientRefusal.prototype);
  }
}

function refuse(cause: Psr1RecipientRefusalCause, detail: string): never {
  throw new Psr1RecipientRefusal(cause, detail);
}

// ── Types ─────────────────────────────────────────────────────────────────────

/** CLOSED; unknown key → SCHEMA_UNKNOWN_KEY. */
export interface Psr1V1RecipientScanInput {
  /** The recipient's PSR secret — the only private input. */
  readonly recipientSecret: bigint;
  /** Protocol-public deployment configuration. */
  readonly programId: Uint8Array;
  /** The actual VerifierConfig bytes (the B04 source). */
  readonly configAccount: Psr1AccountSnapshot;
  /** One successful invocation, from `history.ts`. */
  readonly transition: Psr1V1TransitionInvocation;
  /** The actual bytes at `PDA(["psr_pub", TID(B03, E)])`. */
  readonly publicationRecordAccount: Psr1AccountSnapshot;
}

export interface Psr1V1RecoveredOpening {
  /** 1-based. */
  readonly outputSlot: number;
  readonly commitment: bigint;
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly dom: bigint;
  readonly own: bigint;
  readonly rNote: bigint;
  readonly nk: bigint;
  readonly nullifier: bigint;
}

export interface Psr1V1RecipientScanResult {
  readonly owned: readonly Psr1V1RecoveredOpening[];
}

// ── Closed, snapshotting admission ────────────────────────────────────────────

/**
 * A closed plain object, read once through its own property descriptors: an undeclared,
 * symbol or accessor key is SCHEMA_UNKNOWN_KEY and no getter is ever invoked.
 */
function admitClosed(
  value: unknown,
  keys: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a plain object`);
  const snapshot: Record<string, unknown> = Object.create(null);
  for (const key of Reflect.ownKeys(value as object)) {
    if (typeof key === "symbol" || !keys.includes(key))
      refuse("SCHEMA_UNKNOWN_KEY", `${what} carries an undeclared key`);
    const d = Object.getOwnPropertyDescriptor(value as object, key);
    if (d === undefined || !("value" in d))
      refuse("SCHEMA_UNKNOWN_KEY", `${what}.${key} must be a data property`);
    snapshot[key] = d.value;
  }
  for (const key of keys)
    if (!Object.prototype.hasOwnProperty.call(snapshot, key))
      refuse("SCHEMA_MISSING_KEY", `${what}.${key} is required`);
  return snapshot;
}

/**
 * A dense plain array of at most `max` entries, read once through its own property
 * descriptors. Its own keys must be exactly `length` and the canonical indices
 * `"0" .. "n-1"`: a symbol key, a named property, a non-canonical index spelling or an
 * accessor is SCHEMA_UNKNOWN_KEY, a hole is SCHEMA_WRONG_TYPE, and no getter is invoked.
 */
function admitArray(v: unknown, max: number, what: string): unknown[] {
  if (!Array.isArray(v) || Object.getPrototypeOf(v) !== Array.prototype)
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a plain array`);
  const width = v.length;
  if (width > max)
    refuse("SCHEMA_WRONG_TYPE", `${what} carries more than ${max} entries`);
  const out: unknown[] = new Array(width);
  const seen: boolean[] = new Array(width).fill(false);
  for (const key of Reflect.ownKeys(v)) {
    if (typeof key === "symbol")
      refuse("SCHEMA_UNKNOWN_KEY", `${what} carries a symbol key`);
    if (key === "length") continue;
    const index = Number(key);
    if (
      !Number.isInteger(index) ||
      index < 0 ||
      index >= width ||
      key !== String(index)
    )
      refuse("SCHEMA_UNKNOWN_KEY", `${what} carries a named property`);
    const d = Object.getOwnPropertyDescriptor(v, key);
    if (d === undefined || !("value" in d))
      refuse("SCHEMA_UNKNOWN_KEY", `${what}[${index}] must be a data property`);
    out[index] = d.value;
    seen[index] = true;
  }
  for (let i = 0; i < width; i += 1)
    if (!seen[i]) refuse("SCHEMA_WRONG_TYPE", `${what} has a hole`);
  return out;
}

/**
 * A byte string: a `Uint8Array` (a `Buffer` included) of exactly `width` bytes when a
 * width is declared, returned as an independent copy. Its real element count comes from
 * the intrinsic typed-array getter; every own key must be a canonical element index, so a
 * symbol, named or accessor property — an own iterator or `length` included — is
 * SCHEMA_UNKNOWN_KEY before anything overridable is read. Bytes are copied by index,
 * never through a supplied iterator; nothing is coerced, padded or truncated.
 */
function admitBytes(
  v: unknown,
  width: number | null,
  what: string
): Uint8Array {
  if (!(v instanceof Uint8Array) || TYPED_ARRAY_LENGTH === undefined)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not a byte string`);
  let length: number;
  try {
    length = TYPED_ARRAY_LENGTH.call(v) as number;
  } catch {
    refuse("SCHEMA_WRONG_TYPE", `${what} is not a byte string`);
  }
  for (const key of Reflect.ownKeys(v)) {
    if (typeof key === "symbol")
      refuse("SCHEMA_UNKNOWN_KEY", `${what} carries a symbol key`);
    const index = Number(key);
    if (
      !Number.isInteger(index) ||
      index < 0 ||
      index >= length ||
      key !== String(index)
    )
      refuse("SCHEMA_UNKNOWN_KEY", `${what} carries a named property`);
  }
  if (width !== null && length !== width)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not exactly ${width} bytes`);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) out[i] = v[i];
  return out;
}

function admitBigint(v: unknown, what: string): bigint {
  if (typeof v !== "bigint")
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a bigint`);
  return v;
}

function admitU64(v: unknown, what: string): bigint {
  const n = admitBigint(v, what);
  if (n < 0n || n >= U64_LIMIT)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not a u64`);
  return n;
}

function admitIndex(v: unknown, max: number, what: string): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not an index`);
  return v;
}

const SNAPSHOT_KEYS: readonly string[] = Object.freeze([
  "address",
  "owner",
  "lamports",
  "executable",
  "data",
]);

/** A closed account snapshot, copied; byte-level validation is the decoder's. */
function admitSnapshot(v: unknown, what: string): Psr1AccountSnapshot {
  const s = admitClosed(v, SNAPSHOT_KEYS, what);
  if (typeof s.executable !== "boolean")
    refuse("SCHEMA_WRONG_TYPE", `${what}.executable must be a boolean`);
  return Object.freeze({
    address: admitBytes(s.address, KEY_BYTES, `${what}.address`),
    owner: admitBytes(s.owner, KEY_BYTES, `${what}.owner`),
    lamports: admitBigint(s.lamports, `${what}.lamports`),
    executable: s.executable,
    data: admitBytes(s.data, null, `${what}.data`),
  });
}

const INVOCATION_KEYS: readonly string[] = Object.freeze([
  "signature",
  "slot",
  "blockIndex",
  "topLevelIndex",
  "innerIndex",
  "accounts",
  "args",
]);

const ARGS_KEYS: readonly string[] = Object.freeze([
  "proofA",
  "proofB",
  "proofC",
  "ephemeralPublic",
  "wLo",
  "wHi",
  "admitLamports",
  "settleLamports",
  "inputs",
  "outputs",
]);

/** The complete argument structure, closed and snapshotted at every level. */
function admitArgs(v: unknown, what: string): Psr1V1TransitionArgs {
  const a = admitClosed(v, ARGS_KEYS, what);
  const inputs = admitArray(a.inputs, N_IN_MAX, `${what}.inputs`).map(
    (entry, i) => {
      const e = admitClosed(
        entry,
        ["rootIndex", "nullifier"],
        `${what}.inputs[${i}]`
      );
      return Object.freeze({
        rootIndex: admitIndex(
          e.rootIndex,
          255,
          `${what}.inputs[${i}].rootIndex`
        ),
        nullifier: admitBigint(e.nullifier, `${what}.inputs[${i}].nullifier`),
      });
    }
  );
  const outputs = admitArray(a.outputs, N_OUT_MAX, `${what}.outputs`).map(
    (entry, o) => {
      const e = admitClosed(
        entry,
        ["commitment", "payload"],
        `${what}.outputs[${o}]`
      );
      const payload = admitArray(
        e.payload,
        PAYLOAD_COMPONENTS,
        `${what}.outputs[${o}].payload`
      );
      if (payload.length !== PAYLOAD_COMPONENTS)
        refuse(
          "SCHEMA_WRONG_TYPE",
          `${what}.outputs[${o}].payload is not 6 wide`
        );
      return Object.freeze({
        commitment: admitBigint(
          e.commitment,
          `${what}.outputs[${o}].commitment`
        ),
        payload: Object.freeze(
          payload.map((c, k) =>
            admitBigint(c, `${what}.outputs[${o}].payload[${k}]`)
          )
        ),
      });
    }
  );
  return Object.freeze({
    proofA: Buffer.from(admitBytes(a.proofA, 32, `${what}.proofA`)),
    proofB: Buffer.from(admitBytes(a.proofB, 64, `${what}.proofB`)),
    proofC: Buffer.from(admitBytes(a.proofC, 32, `${what}.proofC`)),
    ephemeralPublic: admitBigint(a.ephemeralPublic, `${what}.ephemeralPublic`),
    wLo: admitU64(a.wLo, `${what}.wLo`),
    wHi: admitU64(a.wHi, `${what}.wHi`),
    admitLamports: admitU64(a.admitLamports, `${what}.admitLamports`),
    settleLamports: admitU64(a.settleLamports, `${what}.settleLamports`),
    inputs: Object.freeze(inputs),
    outputs: Object.freeze(outputs),
  });
}

/** The invocation, closed and snapshotted at every level. */
function admitInvocation(v: unknown): Psr1V1TransitionInvocation {
  const inv = admitClosed(v, INVOCATION_KEYS, "transition");
  const accounts = admitArray(
    inv.accounts,
    TRANSITION_ACCOUNTS,
    "transition.accounts"
  );
  if (accounts.length !== TRANSITION_ACCOUNTS)
    refuse("SCHEMA_WRONG_TYPE", "transition.accounts is not 12 keys");
  return Object.freeze({
    signature: admitBytes(
      inv.signature,
      SIGNATURE_BYTES,
      "transition.signature"
    ),
    slot: admitU64(inv.slot, "transition.slot"),
    blockIndex: admitIndex(
      inv.blockIndex,
      Number.MAX_SAFE_INTEGER,
      "transition.blockIndex"
    ),
    topLevelIndex: admitIndex(
      inv.topLevelIndex,
      Number.MAX_SAFE_INTEGER,
      "transition.topLevelIndex"
    ),
    innerIndex:
      inv.innerIndex === null
        ? null
        : admitIndex(
            inv.innerIndex,
            Number.MAX_SAFE_INTEGER,
            "transition.innerIndex"
          ),
    accounts: Object.freeze(
      accounts.map((k, i) =>
        admitBytes(k, KEY_BYTES, `transition.accounts[${i}]`)
      )
    ),
    args: admitArgs(inv.args, "transition.args"),
  });
}

/**
 * The secret's range is the delivery producer's: `1 <= sk <= l - 1`, checked BEFORE any
 * use and never reduced. The backend is probed first with the base scalar 1, whose
 * failure (an uninitialized backend) propagates unchanged; after that, a refusal for the
 * supplied secret can only be the frozen scalar gate's, and is SECRET_RANGE.
 */
function admitSecret(sk: bigint): bigint {
  psr1V1DeliveryOwnFromSecret(1n);
  try {
    psr1V1DeliveryOwnFromSecret(sk);
  } catch {
    refuse("SECRET_RANGE", "the recipient secret is not a delivery scalar");
  }
  return sk;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.from(a).equals(Buffer.from(b));
}

// ── The scan ──────────────────────────────────────────────────────────────────

/** Recover every output slot of one successful transition the secret owns. */
export function psr1V1RecipientScan(
  input: Psr1V1RecipientScanInput
): Psr1V1RecipientScanResult {
  // The whole input, at every level, is admitted and snapshotted FIRST — before any
  // delivery, curve or hash call.
  const raw = admitClosed(
    input,
    [
      "recipientSecret",
      "programId",
      "configAccount",
      "transition",
      "publicationRecordAccount",
    ],
    "scan input"
  );
  const secret = admitBigint(raw.recipientSecret, "recipientSecret");
  const programBytes = admitBytes(raw.programId, KEY_BYTES, "programId");
  const configAccount = admitSnapshot(raw.configAccount, "configAccount");
  const recordAccount = admitSnapshot(
    raw.publicationRecordAccount,
    "publicationRecordAccount"
  );
  const transition = admitInvocation(raw.transition);
  const recipientSecret = admitSecret(secret);

  const programId = new PublicKey(programBytes);
  const deployment = psr1V1Deployment(programId);

  // B04 from the actual config bytes, at the config PDA.
  let chainId: bigint;
  try {
    chainId = decodePsr1V1VerifierConfigHead(programId, configAccount).chainId;
  } catch (e: unknown) {
    if (e instanceof Psr1AccountDecodeRefusal)
      refuse("CONFIG_ACCOUNT_INVALID", "the config account does not decode");
    throw e;
  }
  if (
    !sameBytes(
      configAccount.address,
      psr1V1VerifierConfigAddress(programId).address.toBytes()
    )
  )
    refuse(
      "CONFIG_ACCOUNT_INVALID",
      "the config account is not at the config PDA"
    );
  const b03 = deployment.b03;
  const b04 = psr1V1B04(chainId);

  // The record at PDA(TID(B03, E)), consistent with the invocation.
  const args = transition.args;
  const tid = psr1V1TransitionId(b03, args.ephemeralPublic);
  if (
    !sameBytes(
      recordAccount.address,
      psr1V1PublicationRecordAddress(programId, tid).address.toBytes()
    )
  )
    refuse(
      "RECORD_ADDRESS_MISMATCH",
      "the record account is not at the transition's TID address"
    );
  let record;
  try {
    record = decodePsr1V1PublicationRecord(programId, recordAccount);
  } catch (e: unknown) {
    if (e instanceof Psr1AccountDecodeRefusal)
      refuse("RECORD_INVALID", "the publication record does not decode");
    throw e;
  }
  if (record.version !== ID_PSR1_RELATION_ENCODING_VERSION_V1)
    refuse("RECORD_INVALID", "the record's relation version is not V1");
  const outputs = args.outputs;
  if (
    record.ephemeralPublic !== args.ephemeralPublic ||
    record.payloads.length !== outputs.length ||
    record.payloads.some(
      (p, o) =>
        p.length !== outputs[o].payload.length ||
        p.some((c, k) => c !== outputs[o].payload[k])
    )
  )
    refuse(
      "RECORD_TRANSITION_INCONSISTENT",
      "the record's E or payloads differ from the transition's"
    );

  // D-EXACT per slot.
  const owned: Psr1V1RecoveredOpening[] = [];
  for (let o = 1; o <= outputs.length; o += 1) {
    const p = record.payloads[o - 1];
    const recovered = psr1V1RecipientRecover({
      recipientSecret,
      context: {
        ephemeralPublic: args.ephemeralPublic,
        outputSlot: o,
        b01: ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
        b02: record.version,
        b03,
        b04,
      },
      payload: [p[0], p[1], p[2], p[3], p[4], p[5]],
    });
    const [g0, tau1, delta1, tau2, delta2, dom] = recovered.plaintext;
    const leafCommitment = computeLeafCommitment({
      g0,
      slots: [
        { tau: tau1, delta: delta1 },
        { tau: tau2, delta: delta2 },
      ],
      own: recovered.own,
      dom,
      r: recovered.r,
      nk: recovered.nk,
    }).leafCommitment;
    if (leafCommitment !== outputs[o - 1].commitment) continue;
    owned.push(
      Object.freeze({
        outputSlot: o,
        commitment: leafCommitment,
        g0,
        tau1,
        delta1,
        tau2,
        delta2,
        dom,
        own: recovered.own,
        rNote: recovered.r,
        nk: recovered.nk,
        nullifier: deriveNullifierIdentity({
          nk: recovered.nk,
          leafCommitment,
        }),
      })
    );
  }
  return Object.freeze({ owned: Object.freeze(owned) });
}
