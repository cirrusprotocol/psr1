// PSR-1 Lite V1 — B13 ZI-R: the zero-input replacement decision gate.
//
// For an ORIGINAL zero-input attempt O (sealed core with B06 = 0) that may have
// been signed and transmitted, a replacement is safe only when O can no longer
// execute and has not executed (expiry), or when O's TID was consumed by another
// transition (collision). When O executed, no replacement may be issued.
// Anything else is UNRESOLVED (B13 contract §9).
//
//   G0   re-admit the core through the closed core admission; a refusal or a
//        digest mismatch is CORE_NOT_AUTHENTIC (no decision)
//   G0b  B03 of the supplied program id differs from the core's own B03 leaf:
//        DEPLOYMENT_MISMATCH (no decision) — before EVERY decision
//   G1   B06 > 0: NOT_ZERO_INPUT (outside this rule; never a permission)
//   G2   the publication observation is not usable: UNRESOLVED
//   G3   a matching record: ORIGINAL_ACCEPTED
//   G4   a conflicting record (same E, other payloads):
//        COLLIDED_REPLACEMENT_PERMITTED
//   G5   anything anomalous: UNRESOLVED
//   G6   absent, a FINALIZED slot past w_hi, and the absence observed at a
//        context slot at or after it: EXPIRED_ABSENT_REPLACEMENT_PERMITTED;
//        otherwise UNRESOLVED with every applicable reason
//
// FINALIZED WINDOW EXPIRY, NEVER A PROXY. Once a finalized slot exceeds w_hi,
// the program refuses O in every envelope forever (P1.8). A timeout, an expired
// latest blockhash, a missing RPC response or a local EXPIRED label is not an
// input here and cannot resolve anything.
//
// DECISION ONLY. The gate is pure: it mutates nothing, authenticates no RPC
// observation and does not make an unsafe bypass impossible. Calling it before
// promotion, signing and transmission of any replacement, and acquiring
// finalized observations from the right cluster, is B14's obligation (§9.9).
//
// It initializes nothing: an uninitialized H_FOLD kernel fails with the
// kernel's own error, which propagates unchanged.

import { PublicKey } from "@solana/web3.js";

import {
  serializePsr1SubmissionCore,
  deserializePsr1SubmissionCore,
  psr1V1BindInputFromPhysicalLeaves,
} from "./submission_core";
import type { Psr1SubmissionCore } from "./submission_core";
import {
  psr1V1Deployment,
  psr1V1PublicationRecordAddress,
  psr1V1TransitionId,
} from "./deployment";
import {
  Psr1AccountSnapshot,
  classifyPsr1V1PublicationAccount,
} from "./accounts";

const KEY_BYTES = 32;
const U64_LIMIT = 1n << 64n;

const TYPED_ARRAY_LENGTH = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  "length"
)?.get;

// ── Refusals ────────────────────────────────────────────────────────────────

export type Psr1ReplacementGateRefusalCause =
  | "SCHEMA_UNKNOWN_KEY"
  | "SCHEMA_MISSING_KEY"
  | "SCHEMA_WRONG_TYPE"
  | "CORE_NOT_AUTHENTIC"
  | "DEPLOYMENT_MISMATCH";

// A refusal is never a decision: its receiver has no replacement permission.
export class Psr1ReplacementGateRefusal extends Error {
  readonly cause: Psr1ReplacementGateRefusalCause;

  constructor(cause: Psr1ReplacementGateRefusalCause, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1ReplacementGateRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1ReplacementGateRefusal.prototype);
  }
}

function refuse(cause: Psr1ReplacementGateRefusalCause, detail: string): never {
  throw new Psr1ReplacementGateRefusal(cause, detail);
}

// ── Typed inputs (§9.4) ─────────────────────────────────────────────────────

export type Psr1ZirCommitment = "processed" | "confirmed" | "finalized";

export type Psr1ZirSlotObservation =
  | { readonly kind: "UNAVAILABLE" }
  | {
      readonly kind: "SLOT";
      readonly commitment: Psr1ZirCommitment;
      readonly slot: bigint;
    };

export type Psr1ZirAccountObservation =
  | { readonly kind: "UNAVAILABLE" }
  | {
      readonly kind: "ACCOUNT";
      readonly commitment: Psr1ZirCommitment;
      readonly contextSlot: bigint;
      // The address the observation is OF.
      readonly address: Uint8Array;
      readonly state:
        | { readonly exists: false }
        | {
            readonly exists: true;
            readonly owner: Uint8Array;
            readonly lamports: bigint;
            readonly executable: boolean;
            readonly data: Uint8Array;
          };
    };

// CLOSED: there is no input for a count, a lifecycle record, a rebuild reason
// or a caller verdict; any such key is SCHEMA_UNKNOWN_KEY.
export interface Psr1ZirGateInput {
  // The ORIGINAL attempt's sealed core.
  readonly core: Psr1SubmissionCore;
  // 32 bytes: the deployment identity.
  readonly programId: Uint8Array;
  readonly finalizedSlot: Psr1ZirSlotObservation;
  readonly publicationAccount: Psr1ZirAccountObservation;
}

export type Psr1ZirUnresolvedReason =
  | "PUBLICATION_OBSERVATION_UNAVAILABLE"
  | "PUBLICATION_ADDRESS_MISMATCH"
  | "PUBLICATION_NOT_FINALIZED"
  | "PUBLICATION_STATE_ANOMALOUS"
  | "SLOT_OBSERVATION_UNAVAILABLE"
  | "SLOT_NOT_FINALIZED"
  | "WINDOW_NOT_CLOSED"
  | "ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE";

// Every decision carries the audit pair.
interface Psr1ZirAudit {
  // TID(B03, E) of the authenticated core.
  readonly tid: bigint;
  // PDA(["psr_pub", TID]) under the matched deployment.
  readonly expectedAddress: Uint8Array;
}

export type Psr1ZirDecision =
  | (Psr1ZirAudit & { readonly decision: "NOT_ZERO_INPUT" })
  | (Psr1ZirAudit & { readonly decision: "ORIGINAL_ACCEPTED" })
  | (Psr1ZirAudit & {
      readonly decision: "COLLIDED_REPLACEMENT_PERMITTED";
    })
  | (Psr1ZirAudit & {
      readonly decision: "EXPIRED_ABSENT_REPLACEMENT_PERMITTED";
    })
  | (Psr1ZirAudit & {
      readonly decision: "UNRESOLVED_REPLACEMENT_FORBIDDEN";
      readonly reasons: readonly Psr1ZirUnresolvedReason[];
    });

// ── Closed, snapshotting admission ──────────────────────────────────────────

/**
 * A closed plain object, read once through its own property descriptors. An
 * undeclared, symbol or accessor key is SCHEMA_UNKNOWN_KEY, a declared key that
 * is absent is SCHEMA_MISSING_KEY, and no getter is ever invoked.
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
      refuse("SCHEMA_UNKNOWN_KEY", `${what}.${key} is not a data property`);
    snapshot[key] = d.value;
  }
  for (const key of keys)
    if (!Object.prototype.hasOwnProperty.call(snapshot, key))
      refuse("SCHEMA_MISSING_KEY", `${what}.${key} is required`);
  return snapshot;
}

/**
 * One discriminant field, read through its own descriptor before the variant's
 * closed key set is applied. An accessor is SCHEMA_UNKNOWN_KEY.
 */
function discriminant(value: unknown, key: string, what: string): unknown {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a plain object`);
  const d = Object.getOwnPropertyDescriptor(value, key);
  if (d === undefined)
    refuse("SCHEMA_MISSING_KEY", `${what}.${key} is required`);
  if (!("value" in d))
    refuse("SCHEMA_UNKNOWN_KEY", `${what}.${key} is not a data property`);
  return d.value;
}

/**
 * A byte string, copied by index. Its real length comes from the intrinsic
 * typed-array getter, and every own key must be a canonical element index, so
 * an own iterator, `length` or other property is SCHEMA_UNKNOWN_KEY before
 * anything overridable is read. Nothing is coerced, padded or truncated.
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
    const index = typeof key === "string" ? Number(key) : NaN;
    if (
      typeof key !== "string" ||
      !Number.isInteger(index) ||
      index < 0 ||
      index >= length ||
      key !== String(index)
    )
      refuse("SCHEMA_UNKNOWN_KEY", `${what} carries a non-element key`);
  }
  if (width !== null && length !== width)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not exactly ${width} bytes`);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) out[i] = v[i];
  return out;
}

function admitU64(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v >= U64_LIMIT)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not a u64`);
  return v;
}

function admitCommitment(v: unknown, what: string): Psr1ZirCommitment {
  if (v !== "processed" && v !== "confirmed" && v !== "finalized")
    refuse("SCHEMA_WRONG_TYPE", `${what} is not a commitment level`);
  return v;
}

function admitSlotObservation(v: unknown): Psr1ZirSlotObservation {
  const what = "finalizedSlot";
  const kind = discriminant(v, "kind", what);
  if (kind === "UNAVAILABLE") {
    admitClosed(v, ["kind"], what);
    return Object.freeze({ kind: "UNAVAILABLE" });
  }
  if (kind !== "SLOT")
    refuse("SCHEMA_WRONG_TYPE", `${what}.kind is not a declared kind`);
  const s = admitClosed(v, ["kind", "commitment", "slot"], what);
  return Object.freeze({
    kind: "SLOT",
    commitment: admitCommitment(s.commitment, `${what}.commitment`),
    slot: admitU64(s.slot, `${what}.slot`),
  });
}

type Psr1ZirAccountState = Extract<
  Psr1ZirAccountObservation,
  { kind: "ACCOUNT" }
>["state"];

function admitAccountState(v: unknown): Psr1ZirAccountState {
  const what = "publicationAccount.state";
  const exists = discriminant(v, "exists", what);
  if (exists === false) {
    admitClosed(v, ["exists"], what);
    return Object.freeze({ exists: false });
  }
  if (exists !== true)
    refuse("SCHEMA_WRONG_TYPE", `${what}.exists is not a boolean`);
  const s = admitClosed(
    v,
    ["exists", "owner", "lamports", "executable", "data"],
    what
  );
  if (typeof s.executable !== "boolean")
    refuse("SCHEMA_WRONG_TYPE", `${what}.executable is not a boolean`);
  return Object.freeze({
    exists: true,
    owner: admitBytes(s.owner, KEY_BYTES, `${what}.owner`),
    lamports: admitU64(s.lamports, `${what}.lamports`),
    executable: s.executable,
    data: admitBytes(s.data, null, `${what}.data`),
  });
}

function admitAccountObservation(v: unknown): Psr1ZirAccountObservation {
  const what = "publicationAccount";
  const kind = discriminant(v, "kind", what);
  if (kind === "UNAVAILABLE") {
    admitClosed(v, ["kind"], what);
    return Object.freeze({ kind: "UNAVAILABLE" });
  }
  if (kind !== "ACCOUNT")
    refuse("SCHEMA_WRONG_TYPE", `${what}.kind is not a declared kind`);
  const a = admitClosed(
    v,
    ["kind", "commitment", "contextSlot", "address", "state"],
    what
  );
  return Object.freeze({
    kind: "ACCOUNT",
    commitment: admitCommitment(a.commitment, `${what}.commitment`),
    contextSlot: admitU64(a.contextSlot, `${what}.contextSlot`),
    address: admitBytes(a.address, KEY_BYTES, `${what}.address`),
    state: admitAccountState(a.state),
  });
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.from(a).equals(Buffer.from(b));
}

// ── G0: core authentication ─────────────────────────────────────────────────

/**
 * Re-admit the core through the existing closed admission, which recomputes
 * BIND from the 27 leaves and the digest from the canonical serialization, and
 * require the re-admitted digest to equal the digest the supplied core carries
 * (read through its own descriptor). Every later step reads ONLY the
 * re-admitted core, never the caller's object.
 *
 * The H_FOLD kernel is probed first with a fixed canonical TID fold. Its only
 * possible failure is an uninitialized kernel, a programming error that
 * propagates unchanged; so any refusal that remains while re-admitting is a
 * refusal of the presented core, and is CORE_NOT_AUTHENTIC.
 */
function authenticateCore(core: unknown): Psr1SubmissionCore {
  if (core === null || typeof core !== "object" || Array.isArray(core))
    refuse("SCHEMA_WRONG_TYPE", "core must be a sealed core object");
  psr1V1TransitionId(1n, 1n);
  const claimed = Object.getOwnPropertyDescriptor(core, "coreDigestSha256");
  if (claimed === undefined || !("value" in claimed))
    refuse("CORE_NOT_AUTHENTIC", "the core carries no recorded digest");
  let readmitted: Psr1SubmissionCore;
  try {
    readmitted = deserializePsr1SubmissionCore(
      serializePsr1SubmissionCore(core as Psr1SubmissionCore)
    );
  } catch {
    refuse("CORE_NOT_AUTHENTIC", "the core does not re-admit");
  }
  if (readmitted.coreDigestSha256 !== claimed.value)
    refuse("CORE_NOT_AUTHENTIC", "the re-admitted digest differs");
  return readmitted;
}

// ── The gate ────────────────────────────────────────────────────────────────

// The closed reason set, in the order a decision reports them.
const REASON_ORDER: readonly Psr1ZirUnresolvedReason[] = Object.freeze([
  "PUBLICATION_OBSERVATION_UNAVAILABLE",
  "PUBLICATION_ADDRESS_MISMATCH",
  "PUBLICATION_NOT_FINALIZED",
  "PUBLICATION_STATE_ANOMALOUS",
  "SLOT_OBSERVATION_UNAVAILABLE",
  "SLOT_NOT_FINALIZED",
  "WINDOW_NOT_CLOSED",
  "ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE",
]);

/**
 * ZI-R in the exact §9.7 precedence. A refusal is thrown and is never a
 * decision; a decision is returned with its audit pair.
 */
export function psr1V1ZeroInputReplacementGate(
  input: Psr1ZirGateInput
): Psr1ZirDecision {
  const raw = admitClosed(
    input,
    ["core", "programId", "finalizedSlot", "publicationAccount"],
    "gate input"
  );
  const programBytes = admitBytes(raw.programId, KEY_BYTES, "programId");
  const slotObservation = admitSlotObservation(raw.finalizedSlot);
  const accountObservation = admitAccountObservation(raw.publicationAccount);

  // G0 — authenticate the core.
  const core = authenticateCore(raw.core);

  // G0b — the supplied deployment must be the one the statement was proven
  // for. It does not authenticate an observation or its cluster (B14).
  const leaf = psr1V1BindInputFromPhysicalLeaves(core.leaves);
  const coreB03 = leaf.b03;
  const deployment = psr1V1Deployment(new PublicKey(programBytes));
  if (deployment.b03 !== coreB03)
    refuse(
      "DEPLOYMENT_MISMATCH",
      "the program id's B03 is not the core's B03 leaf"
    );

  // The expected identity, from the authenticated and matched values only.
  const tid = psr1V1TransitionId(coreB03, core.ephemeralPublic);
  const expectedAddress = Uint8Array.from(
    psr1V1PublicationRecordAddress(deployment.programId, tid).address.toBytes()
  );
  const decide = (
    decision: Exclude<
      Psr1ZirDecision["decision"],
      "UNRESOLVED_REPLACEMENT_FORBIDDEN"
    >
  ): Psr1ZirDecision =>
    Object.freeze({
      tid,
      expectedAddress: Uint8Array.from(expectedAddress),
      decision,
    });
  const unresolved = (
    reasons: readonly Psr1ZirUnresolvedReason[]
  ): Psr1ZirDecision =>
    Object.freeze({
      tid,
      expectedAddress: Uint8Array.from(expectedAddress),
      decision: "UNRESOLVED_REPLACEMENT_FORBIDDEN",
      reasons: Object.freeze(REASON_ORDER.filter((r) => reasons.includes(r))),
    });

  // G1 — outside this rule: the existing lifecycle governs.
  if (leaf.nInActive > 0) return decide("NOT_ZERO_INPUT");

  // G2 — usable only when OF the expected address, at finalized.
  if (accountObservation.kind !== "ACCOUNT")
    return unresolved(["PUBLICATION_OBSERVATION_UNAVAILABLE"]);
  const g2: Psr1ZirUnresolvedReason[] = [];
  if (!sameBytes(accountObservation.address, expectedAddress))
    g2.push("PUBLICATION_ADDRESS_MISMATCH");
  if (accountObservation.commitment !== "finalized")
    g2.push("PUBLICATION_NOT_FINALIZED");
  if (g2.length > 0) return unresolved(g2);

  // Classify the usable observation. A collision is never inferred from the
  // mere presence of an account.
  const state = accountObservation.state;
  const snapshot: Psr1AccountSnapshot | null = state.exists
    ? Object.freeze({
        address: accountObservation.address,
        owner: state.owner,
        lamports: state.lamports,
        executable: state.executable,
        data: state.data,
      })
    : null;
  const found = classifyPsr1V1PublicationAccount(
    deployment.programId,
    snapshot
  );

  if (found.kind === "RECORD") {
    const record = found.record;
    // A record with another E at O's address needs a TID hash collision.
    if (record.ephemeralPublic !== core.ephemeralPublic)
      return unresolved(["PUBLICATION_STATE_ANOMALOUS"]);
    const matching =
      record.payloads.length === core.nOutPos &&
      record.payloads.every((p, o) => {
        const sealed = core.ciphertexts[o];
        return (
          sealed !== null &&
          p.length === sealed.length &&
          p.every((c, k) => c === sealed[k])
        );
      });
    // G3 / G4.
    return decide(
      matching ? "ORIGINAL_ACCEPTED" : "COLLIDED_REPLACEMENT_PERMITTED"
    );
  }

  // G5.
  if (found.kind === "ANOMALOUS")
    return unresolved(["PUBLICATION_STATE_ANOMALOUS"]);

  // G6 — ABSENT (no account, or a System-owned zero-data prefund the writer
  // would convert): finalized window-expiry evidence, every reason reported.
  const g6: Psr1ZirUnresolvedReason[] = [];
  if (slotObservation.kind !== "SLOT") {
    g6.push("SLOT_OBSERVATION_UNAVAILABLE");
  } else {
    if (slotObservation.commitment !== "finalized")
      g6.push("SLOT_NOT_FINALIZED");
    if (slotObservation.slot <= core.wHi) g6.push("WINDOW_NOT_CLOSED");
    if (accountObservation.contextSlot < slotObservation.slot)
      g6.push("ACCOUNT_CONTEXT_BEFORE_EXPIRY_EVIDENCE");
  }
  if (g6.length > 0) return unresolved(g6);
  return decide("EXPIRED_ABSENT_REPLACEMENT_PERMITTED");
}
