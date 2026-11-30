// PSR-1 Lite V1 — B10 attempt lifecycle: Policy C, and nothing else.
//
// THIS MODULE OWNS THE MUTABLE HALF OF HIGH-01's SPLIT, AND ONLY THAT.
//   `Psr1SubmissionCore` (F-14) is immutable for life and holds every cryptographic
//   and package identity. `Psr1AttemptRecord` here is the ONLY mutable durable
//   object in Policy C: it REFERENCES the core by digest and never embeds it, never
//   copies a proof, a BIND, a leaf, a ciphertext or any secret out of it, and never
//   rewrites it. Advancing a counter or a state is a RECORD write, and the core's
//   bytes are untouched by every operation below.
//
// THREE OPERATIONS, NAMED, AND NO FOURTH.
//   TRANSPORT_RETRANSMISSION   `retransmitValidAttempt`
//   OUTER_ENVELOPE_REFRESH     `refreshOuterEnvelope`
//   PSR_REBUILD                `requestRebuild` + `promoteReplacement`
//
//   THERE IS NO `retry()`. A generic call that silently chose between cached reuse
//   and construction would defeat the terminology freeze and make the difference
//   between "we resent bytes" and "we spent a new `e`" invisible at the call site.
//   Every call site here names which operation it performs.
//
// WHAT THIS MODULE DOES NOT DO, STRUCTURALLY RATHER THAN BY PROMISE.
//   It imports no RNG, no witness builder and no prover — not even for a rebuild.
//   The contract's LC-01 would PERMIT this module to call `constructNewAttempt` and
//   `proveNewAttempt` for a rebuild; it is deliberately narrower. `requestRebuild`
//   terminalizes the old attempt and returns a typed REQUIREMENT; the caller does
//   the construction and the proving through F-01 and F-03, and hands the resulting
//   sealed core back to `promoteReplacement`. The consequence is that "zero RNG
//   calls, zero witness-builder calls, zero prover calls on a retransmission" is a
//   property of the import graph rather than something a test must instrument.
//
//   It builds no Solana instruction, serializes no transaction, chooses no account
//   meta and signs nothing. Where a refreshed message needs signatures it RECORDS
//   that every required signer must sign again; producing that signature is B12's.
//
//   It contains NO TIMING CONSTANT. Whether an envelope needs refreshing is decided
//   by the caller from real cluster validity data, never from a hard-coded lifetime.
//
// THE ONE-WAY STATE MACHINE.
//   LIVE is the only non-terminal state. ACCEPTED, EXPIRED, COLLIDED, ABANDONED and
//   SUPERSEDED are terminal FOR TRANSMISSION — audit and history, including the
//   immutable core, may persist indefinitely. No terminal state returns to LIVE by
//   any operation here. `EXPIRED` in particular can never become LIVE again, because
//   no future slot brings an unchanged interval back around the clock.
//
// EVERY WRITE IS A CAS WRITE.
//   Each mutation presents the `recordVersion` it read. A stale expectation is a
//   TYPED REFUSAL WITH NO MUTATION — not a retry-in-place, not a forced write. The
//   caller must re-read and re-decide. Every accepted mutation returns a FRESH,
//   deep-frozen record with the version incremented exactly once; the input record
//   object is never modified.
//
// DESCRIPTOR EQUALITY IS F-14's, NOT THIS MODULE'S.
//   A caller may not assert that PSR-bound material is unchanged. For an envelope
//   refresh the caller supplies the PROPOSED submission's 27 leaves, this module
//   rebuilds the descriptor through F-14's `psr1V1BoundMaterialDescriptor` — the one
//   canonical builder — and compares it against the SEALED core's own descriptor by
//   F-14's `psr1BoundDescriptorsEqual`. No descriptor schema is recreated here, and
//   no caller-constructed descriptor object is accepted as evidence.
//
// THE SECRET BOUNDARY.
//   The record carries no `e`, no `sk`, no witness, no WTNS, no `r_o`, no `nk_o`, no
//   plaintext opening and no ciphertext. It carries an opaque attempt id, two
//   digests, a state, two counters, two closed observation records, a supersession
//   link and a version. A record leak therefore discloses lifecycle telemetry, not
//   key material — though it remains wallet-private, because correlating attempts is
//   itself a privacy loss.
//
//   THE REBUILD REQUIREMENT CARRIES ONLY PUBLIC MATERIAL. It names the old attempt,
//   the old core digest and the old PUBLIC `E` — the consumed or collided value the
//   fresh-E guard must compare against. The old secret scalar never crosses this
//   boundary, and there is no field that could hold it.
//
// SAME `e` WITH CHANGED MATERIAL IS STRUCTURALLY UNREACHABLE HERE. This module never
// accepts a scalar, a witness or a core it did not receive already sealed, and the
// only way to obtain a new LIVE record is to promote a DIFFERENT sealed core whose
// `E` and whose digest both differ from the superseded one.
//
// A CORE IS IDENTIFIED BY ITS CONTENT, NEVER BY THE DIGEST IT CARRIES (PD-02).
//   `coreDigestSha256` is a claim a core object makes about itself, and a copy edited
//   after sealing keeps the original string. Every operation that consumes a core
//   therefore re-derives its identity through F-14 — the content digest of the
//   presented object AND F-14's own re-sealing round trip — before any field of it
//   is read, and then reads only the RE-ADMITTED core. A forged window, leaf or
//   artifact block is refused before it can reach an expiry, artifact, refresh or
//   rebuild decision.
//
// SC-01 IS RE-CHECKED AGAINST THE LIVE PIN BEFORE EVERY TRANSMISSION (PD-03, SC-15).
//   Beside the seven SC-02 fields the caller reports, the sealed circuit digest must
//   equal F-04's `PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256` — imported here and nowhere
//   duplicated, and the only symbol this module takes from F-04. F-04's import
//   closure reaches no RNG, builder or prover, so the property above still holds.
//
// ACCEPTANCE OF A SIBLING IS A RECONCILIATION, NOT A REBUILD (RC-02, AQ-01).
//   `observeSiblingAcceptance` retires the current tip of the same replacement chain —
//   a LIVE record, or a terminal one that could still be rebuilt — as `SUPERSEDED`
//   with the terminal cause `SIBLING_ACCEPTED`. It is a record-only observation like
//   `observeAcceptance`, not a fourth operation: it rebuilds, transmits, constructs
//   and proves nothing, and `SIBLING_ACCEPTED` is not one of the five rebuild reasons.
//
// A LATE ON-CHAIN ACCEPTANCE WINS OVER A LOCAL TERMINAL STATE, TIP FIRST (R-1).
//   An attempt marked terminal locally whose earlier submission then lands on chain
//   is recorded `ACCEPTED` by `observeLateAcceptance`, with its replacement links
//   kept as history. It refuses while any later attempt of the chain could still be
//   rebuilt, so the chain's tip is retired first and no window opens in which the
//   spend is both accepted and rebuildable. `observeAcceptance` stays the LIVE path.

import { PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256 } from "./artifact_manifest";
import {
  Psr1ArtifactIdentity,
  Psr1CoreError,
  Psr1SubmissionCore,
  deserializePsr1SubmissionCore,
  psr1BoundDescriptorsEqual,
  psr1SubmissionCoreDigest,
  psr1V1BoundMaterialDescriptor,
  serializePsr1SubmissionCore,
} from "./submission_core";

// ── States (§12.1) ────────────────────────────────────────────────────────────

/** The six lifecycle states. `LIVE` is the only non-terminal one. */
export type Psr1LifecycleState =
  | "LIVE"
  | "ACCEPTED"
  | "EXPIRED"
  | "COLLIDED"
  | "ABANDONED"
  | "SUPERSEDED";

/** Terminal for TRANSMISSION. Record-keeping continues indefinitely. */
export const PSR1_TERMINAL_STATES: readonly Psr1LifecycleState[] =
  Object.freeze(["ACCEPTED", "EXPIRED", "COLLIDED", "ABANDONED", "SUPERSEDED"]);

export function psr1IsTerminalState(state: Psr1LifecycleState): boolean {
  return PSR1_TERMINAL_STATES.includes(state);
}

// ── Typed rebuild reasons — the CLOSED set (§19.3) ────────────────────────────

/**
 * Exactly five. A condition fitting none of them is not a licence to invent a
 * sixth; it is a contract question.
 */
export type Psr1RebuildReason =
  | "EXPIRED"
  | "TID_CONSUMED_OR_COLLIDED"
  | "BOUND_MUTATION"
  | "ARTIFACT_IDENTITY_MISMATCH"
  | "ABANDON_AND_RECONSTRUCT";

export const PSR1_REBUILD_REASONS: readonly Psr1RebuildReason[] = Object.freeze(
  [
    "EXPIRED",
    "TID_CONSUMED_OR_COLLIDED",
    "BOUND_MUTATION",
    "ARTIFACT_IDENTITY_MISMATCH",
    "ABANDON_AND_RECONSTRUCT",
  ]
);

/**
 * Why a record became terminal. The five rebuild reasons, plus acceptance — which
 * is terminal but is NOT a rebuild reason, because nothing is rebuilt after it — and
 * the acceptance of a SIBLING attempt for the same spend (RC-02), which retires a
 * still-live record as `SUPERSEDED` and is not a rebuild reason either.
 */
export type Psr1TerminalReason =
  | Psr1RebuildReason
  | "ACCEPTED_ONCHAIN"
  | "SIBLING_ACCEPTED";

/** The terminal state each rebuild reason dictates (AT-02 step 1). */
const TERMINAL_STATE_FOR_REASON: Readonly<
  Record<Psr1RebuildReason, Psr1LifecycleState>
> = Object.freeze({
  EXPIRED: "EXPIRED",
  TID_CONSUMED_OR_COLLIDED: "COLLIDED",
  BOUND_MUTATION: "SUPERSEDED",
  ARTIFACT_IDENTITY_MISMATCH: "SUPERSEDED",
  ABANDON_AND_RECONSTRUCT: "ABANDONED",
});

// ── Observations (AR-06, AR-07) ───────────────────────────────────────────────

/** The closed set of submission outcomes a wallet can observe. */
export type Psr1SubmissionOutcome =
  | "TRANSPORT_ACCEPTED"
  | "TRANSPORT_DROPPED"
  | "RPC_ERROR"
  | "SIMULATION_FAILED"
  | "ONCHAIN_ACCEPTED"
  | "TID_CONSUMED"
  | "EXPIRY_OBSERVED";

const SUBMISSION_OUTCOMES: readonly Psr1SubmissionOutcome[] = Object.freeze([
  "TRANSPORT_ACCEPTED",
  "TRANSPORT_DROPPED",
  "RPC_ERROR",
  "SIMULATION_FAILED",
  "ONCHAIN_ACCEPTED",
  "TID_CONSUMED",
  "EXPIRY_OBSERVED",
]);

/** AR-06. Operational only; never a PSR input, and never free text. */
export interface Psr1SubmissionObservation {
  readonly outcome: Psr1SubmissionOutcome;
  readonly observedSlot: bigint;
}

/**
 * AR-07. The outer envelope as OBSERVED. Carries no PSR-bound value: the freshness
 * material is identified opaquely, because a blockhash is transport state and
 * nothing here may depend on its content.
 */
export interface Psr1EnvelopeObservations {
  readonly freshnessMaterialId: string | null;
  readonly allRequiredSignaturesPresent: boolean;
  readonly refreshCount: number;
}

/** AR-08. Termination ends authority; it does not delete evidence. */
export interface Psr1Supersession {
  readonly supersedesAttemptId: string | null;
  readonly supersededByAttemptId: string | null;
  readonly terminalReason: Psr1TerminalReason | null;
}

// ── The mutable record (AR-01..AR-09) ─────────────────────────────────────────

/**
 * The ONLY mutable durable object in Policy C.
 *
 * It holds NO cryptographic material. Operations that need the statement take the
 * immutable core as a separate argument and verify it against `coreDigestSha256`,
 * so the record can be persisted, logged to a wallet's own store and read back
 * without ever carrying a proof, a leaf or a ciphertext.
 */
export interface Psr1AttemptRecord {
  /** AR-01. Opaque, host-generated, never derived from `e`, `E`, `BIND` or `TID`. */
  readonly attemptId: string;
  /** AR-02. Binds the record to exactly one immutable core. */
  readonly coreDigestSha256: string;
  /** AR-03. Copied from the core for cheap comparison without deserializing it. */
  readonly descriptorDigestSha256: string;
  /** AR-04. Mutable, monotonic toward terminal. */
  readonly lifecycleState: Psr1LifecycleState;
  /** AR-05. Monotonically non-decreasing. */
  readonly transmissionCount: number;
  /** AR-06. */
  readonly lastSubmissionObservation: Psr1SubmissionObservation | null;
  /** AR-07. */
  readonly transportEnvelopeObservations: Psr1EnvelopeObservations;
  /** AR-08. */
  readonly supersession: Psr1Supersession;
  /** AR-09. The monotonic CAS token. */
  readonly recordVersion: number;
}

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1LifecycleRefusal =
  /** Structured caller input was not admissible. */
  | "LIFECYCLE_SCHEMA"
  /** The presented `recordVersion` is no longer current. */
  | "LIFECYCLE_STALE_VERSION"
  /** The operation is not permitted from the record's current state. */
  | "LIFECYCLE_STATE"
  /** The supplied core is not the one this record references. */
  | "LIFECYCLE_CORE_MISMATCH"
  /** `Clock.slot > w_hi` for the sealed window. */
  | "LIFECYCLE_EXPIRED"
  /** The proposed submission changes PSR-bound material. */
  | "LIFECYCLE_BOUND_MUTATION"
  /** Live artifact identity no longer matches the sealed core. */
  | "LIFECYCLE_ARTIFACT_MISMATCH"
  /** A replacement promotion violated the atomic replacement invariant. */
  | "LIFECYCLE_REPLACEMENT";

/**
 * A refusal that names its class and, where the caller's next step is a rebuild,
 * the TYPED reason to pass to `requestRebuild`. It never carries a secret: the
 * record holds none, and no core field beyond public digests is quoted.
 */
export class Psr1LifecycleError extends Error {
  readonly cause: Psr1LifecycleRefusal;
  readonly rebuildReason: Psr1RebuildReason | null;

  constructor(
    cause: Psr1LifecycleRefusal,
    detail: string,
    rebuildReason: Psr1RebuildReason | null = null
  ) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1LifecycleError";
    this.cause = cause;
    this.rebuildReason = rebuildReason;
    Object.setPrototypeOf(this, Psr1LifecycleError.prototype);
  }
}

function refuse(
  cause: Psr1LifecycleRefusal,
  detail: string,
  rebuildReason: Psr1RebuildReason | null = null
): never {
  throw new Psr1LifecycleError(cause, detail, rebuildReason);
}

// ── Closed, snapshotting admission ────────────────────────────────────────────
//
// The discipline F-04, F-14 and F-03 apply, for the same reason: validating a
// caller's object and then reading it again is a read-order hazard. Each own
// property is inspected once through its descriptor and copied into a fresh
// null-prototype record; the caller's object is never read again.

function admitClosedSnapshot(
  value: unknown,
  allowed: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("LIFECYCLE_SCHEMA", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse(
      "LIFECYCLE_SCHEMA",
      `${what} must be a plain object; an exotic or class prototype is refused`
    );
  const snapshot: Record<string, unknown> = Object.create(null);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "LIFECYCLE_SCHEMA",
        `${what} carries a symbol-keyed property; the lifecycle API is closed`
      );
    if (!allowed.includes(key as string))
      refuse(
        "LIFECYCLE_SCHEMA",
        `${what}.${String(
          key
        )} is not a declared field; the lifecycle API is ` +
          `closed, so no scalar, witness or proof material can enter through it`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "LIFECYCLE_SCHEMA",
        `${what}.${String(
          key
        )} must be an own data property; an accessor is refused`
      );
    snapshot[key as string] = descriptor.value;
  }
  return snapshot;
}

function admitString(v: unknown, what: string, maxLength = 256): string {
  if (typeof v !== "string" || v.length === 0 || v.length > maxLength)
    refuse(
      "LIFECYCLE_SCHEMA",
      `${what} must be a non-empty string of at most ${maxLength} characters`
    );
  return v;
}

function admitSlot(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v >= 1n << 64n)
    refuse("LIFECYCLE_SCHEMA", `${what} must be a u64 slot number`);
  return v;
}

function admitVersion(v: unknown, what: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 1)
    refuse("LIFECYCLE_SCHEMA", `${what} must be a positive safe integer`);
  return v;
}

function admitBoolean(v: unknown, what: string): boolean {
  if (typeof v !== "boolean")
    refuse("LIFECYCLE_SCHEMA", `${what} must be a boolean`);
  return v;
}

function admitOutcome(v: unknown, what: string): Psr1SubmissionOutcome {
  if (
    typeof v !== "string" ||
    !SUBMISSION_OUTCOMES.includes(v as Psr1SubmissionOutcome)
  )
    refuse(
      "LIFECYCLE_SCHEMA",
      `${what} must be one of the ${SUBMISSION_OUTCOMES.length} declared submission ` +
        `outcomes; free text is not an observation`
    );
  return v as Psr1SubmissionOutcome;
}

function admitRebuildReason(v: unknown, what: string): Psr1RebuildReason {
  if (
    typeof v !== "string" ||
    !PSR1_REBUILD_REASONS.includes(v as Psr1RebuildReason)
  )
    refuse(
      "LIFECYCLE_SCHEMA",
      `${what} must be one of the ${PSR1_REBUILD_REASONS.length} typed rebuild ` +
        `reasons; an untyped, inferred or defaulted reason is a contract violation`
    );
  return v as Psr1RebuildReason;
}

/** Recursive `Object.freeze`, the convention the accepted modules already use. */
function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== "object") return value;
  const names = Object.getOwnPropertyNames(value);
  for (let i = 0; i < names.length; i += 1)
    deepFreeze((value as Record<string, unknown>)[names[i]]);
  return Object.freeze(value);
}

// ── Guards shared by the operations ───────────────────────────────────────────

/** Admit a record the caller round-tripped through its own store. */
function admitRecord(value: unknown, what: string): Psr1AttemptRecord {
  if (value === null || typeof value !== "object")
    refuse("LIFECYCLE_SCHEMA", `${what} must be an attempt record`);
  const r = value as Psr1AttemptRecord;
  if (
    typeof r.attemptId !== "string" ||
    typeof r.coreDigestSha256 !== "string" ||
    typeof r.descriptorDigestSha256 !== "string" ||
    typeof r.lifecycleState !== "string" ||
    typeof r.transmissionCount !== "number" ||
    typeof r.recordVersion !== "number"
  )
    refuse("LIFECYCLE_SCHEMA", `${what} is not shaped like an attempt record`);
  return r;
}

/** AT-04 — a stale writer is REFUSED, never merged and never forced. */
function requireVersion(
  record: Psr1AttemptRecord,
  expectedVersion: number,
  operation: string
): void {
  if (record.recordVersion !== expectedVersion)
    refuse(
      "LIFECYCLE_STALE_VERSION",
      `${operation} presented record version ${expectedVersion} but the record is ` +
        `at ${record.recordVersion}; re-read the record and re-decide rather than ` +
        `re-applying the same intended mutation`
    );
}

function requireLive(record: Psr1AttemptRecord, operation: string): void {
  if (record.lifecycleState !== "LIVE")
    refuse(
      "LIFECYCLE_STATE",
      `${operation} is not permitted from ${record.lifecycleState}; a terminal ` +
        `record has no authority to put its core on the wire, and no operation ` +
        `returns it to LIVE`
    );
}

/**
 * PD-02 — re-derive a presented core's identity from its CONTENT, through F-14.
 *
 * Two F-14 derivations must both equal `expectedDigest`: `psr1SubmissionCoreDigest`
 * over every field the presented object carries, derived fields such as `wHi`
 * included; and F-14's persistence round trip, which re-seals the core from its
 * sealed inputs, rebuilds every derived field and authenticates the recorded digest.
 * The RE-ADMITTED core is returned, and callers read only that one.
 */
function admitAuthenticCore(
  presented: Psr1SubmissionCore,
  expectedDigest: string,
  operation: string
): Psr1SubmissionCore {
  let contentDigest: string;
  let readmitted: Psr1SubmissionCore;
  try {
    contentDigest = psr1SubmissionCoreDigest(presented);
    readmitted = deserializePsr1SubmissionCore(
      serializePsr1SubmissionCore(presented)
    );
  } catch (e: unknown) {
    if (e instanceof Psr1CoreError)
      refuse(
        "LIFECYCLE_CORE_MISMATCH",
        `${operation} was given a core that does not re-admit as a sealed core ` +
          `(${e.cause})`
      );
    refuse(
      "LIFECYCLE_SCHEMA",
      `${operation} requires the sealed submission core; the presented value is ` +
        `not shaped like one`
    );
  }
  if (
    contentDigest !== expectedDigest ||
    readmitted.coreDigestSha256 !== expectedDigest
  )
    refuse(
      "LIFECYCLE_CORE_MISMATCH",
      `${operation} was given a core whose content does not hash to the digest it ` +
        `must carry; a copy edited after sealing keeps the digest string, not the ` +
        `content`
    );
  return readmitted;
}

/**
 * The record and the core must be the same attempt, judged by the core's content.
 * Returns the re-admitted core; the presented object is not read again.
 */
function requireCore(
  record: Psr1AttemptRecord,
  presented: unknown,
  operation: string
): Psr1SubmissionCore {
  const core = presented as Psr1SubmissionCore;
  if (
    typeof core !== "object" ||
    core === null ||
    typeof core.coreDigestSha256 !== "string"
  )
    refuse(
      "LIFECYCLE_SCHEMA",
      `${operation} requires the sealed submission core`
    );
  if (core.coreDigestSha256 !== record.coreDigestSha256)
    refuse(
      "LIFECYCLE_CORE_MISMATCH",
      `${operation} was given a core whose digest is not the one this record ` +
        `references`
    );
  const authentic = admitAuthenticCore(
    core,
    record.coreDigestSha256,
    operation
  );
  if (authentic.boundDescriptor.digestSha256 !== record.descriptorDigestSha256)
    refuse(
      "LIFECYCLE_CORE_MISMATCH",
      `${operation} was given a core whose descriptor digest is not the one this ` +
        `record references`
    );
  return authentic;
}

/**
 * §21 — the inclusive window, evaluated against the SEALED `B20`.
 *
 * `Clock.slot == w_hi` is STILL VALID. `Clock.slot > w_hi` is permanently outside
 * the admissible interval, because no future slot brings an unchanged interval back
 * around the clock.
 *
 * Only the wallet-side decision lives here. The program's own
 * `w_lo <= Clock.slot <= w_hi` assertion before any mutation is B12's, and this
 * module does not anticipate it.
 */
function requireUnexpired(
  core: Psr1SubmissionCore,
  observedSlot: bigint,
  operation: string
): void {
  if (observedSlot > core.wHi)
    refuse(
      "LIFECYCLE_EXPIRED",
      `${operation} refused: the observed slot is past the sealed inclusive window ` +
        `end, and the window is immutable`,
      "EXPIRED"
    );
}

/**
 * SC-15 — artifact identity is re-checked before EVERY transmission, not once at
 * construction, because a core can outlive a re-key.
 *
 * The seven SC-02 fields are compared with the live identity the caller reports.
 * SC-01's circuit digest is compared with the live canonical pin, F-04's
 * `PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256`; no caller supplies it. (B01 and B02, the rest
 * of SC-01, are already enforced when F-14 re-admits the core.)
 *
 * A mismatch never re-proves and never silently upgrades the core: Policy-C
 * retransmission replays the ORIGINAL proof, so a core that needs a new proof needs
 * a new attempt.
 */
function requireArtifactIdentity(
  core: Psr1SubmissionCore,
  current: Psr1ArtifactIdentity,
  operation: string
): void {
  const sealed = core.artifact;
  const fields: readonly (keyof Psr1ArtifactIdentity)[] = [
    "r1csHashSha256",
    "wasmHashSha256",
    "provingKeyHashSha256",
    "verificationKeyHashSha256",
    "witnessBuilderVersion",
    "manifestSchemaVersion",
    "snarkjsVersion",
  ];
  for (let i = 0; i < fields.length; i += 1) {
    const key = fields[i];
    if (typeof current[key] !== "string")
      refuse(
        "LIFECYCLE_SCHEMA",
        `${operation} requires the live artifact identity field ${String(key)}`
      );
    if (current[key] !== sealed[key])
      refuse(
        "LIFECYCLE_ARTIFACT_MISMATCH",
        `${operation} refused: the live ${String(
          key
        )} is not the one sealed into ` +
          `this attempt; the original proof is not re-provable under a different ` +
          `artifact identity`,
        "ARTIFACT_IDENTITY_MISMATCH"
      );
  }
  if (
    core.relation.circuitSourceHashSha256 !== PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256
  )
    refuse(
      "LIFECYCLE_ARTIFACT_MISMATCH",
      `${operation} refused: the circuit sealed into this attempt is not the live ` +
        `circuit identity; the original proof is not re-provable under a different ` +
        `relation identity`,
      "ARTIFACT_IDENTITY_MISMATCH"
    );
}

// ── Record construction ───────────────────────────────────────────────────────

const CREATE_KEYS: readonly string[] = Object.freeze(["attemptId", "core"]);

/**
 * AR-01 — the attempt id is OPERATIONAL ONLY and must not be a PSR value.
 *
 * Using `E`, `BIND`, `TID` or a core digest as the identifier would leak exactly the
 * correlation the identifier exists to avoid. Derivation cannot be proved from a
 * string, but equality with the attempt's own public values can be, and is.
 */
function requireNonPsrAttemptId(
  attemptId: string,
  core: Psr1SubmissionCore
): void {
  const lowered = attemptId.toLowerCase();
  const forbidden: readonly string[] = [
    core.coreDigestSha256,
    core.boundDescriptor.digestSha256,
    core.ephemeralPublic.toString(10),
    core.ephemeralPublic.toString(16),
    core.bind.toString(10),
    core.bind.toString(16),
    core.publicSignal.bindBeHex,
  ];
  for (let i = 0; i < forbidden.length; i += 1)
    if (lowered === forbidden[i].toLowerCase())
      refuse(
        "LIFECYCLE_SCHEMA",
        "the attempt id must be an opaque operational identifier and must not be " +
          "a PSR value such as E, BIND or a core digest"
      );
}

/** Open a LIVE record for a freshly sealed core. Version starts at 1. */
export function createLiveAttemptRecord(input: {
  readonly attemptId: string;
  readonly core: Psr1SubmissionCore;
}): Psr1AttemptRecord {
  const raw = admitClosedSnapshot(
    input,
    CREATE_KEYS,
    "createLiveAttemptRecord"
  );
  const attemptId = admitString(raw.attemptId, "attemptId");
  const presented = raw.core as Psr1SubmissionCore;
  if (
    presented === null ||
    typeof presented !== "object" ||
    typeof presented.coreDigestSha256 !== "string"
  )
    refuse(
      "LIFECYCLE_SCHEMA",
      "createLiveAttemptRecord requires a sealed core"
    );
  // The record is bound to the digest the core's CONTENT has, not the one it claims.
  const core = admitAuthenticCore(
    presented,
    presented.coreDigestSha256,
    "createLiveAttemptRecord"
  );
  requireNonPsrAttemptId(attemptId, core);

  return deepFreeze({
    attemptId,
    coreDigestSha256: core.coreDigestSha256,
    descriptorDigestSha256: core.boundDescriptor.digestSha256,
    lifecycleState: "LIVE" as Psr1LifecycleState,
    transmissionCount: 0,
    lastSubmissionObservation: null,
    transportEnvelopeObservations: {
      freshnessMaterialId: null,
      allRequiredSignaturesPresent: false,
      refreshCount: 0,
    },
    supersession: {
      supersedesAttemptId: null,
      supersededByAttemptId: null,
      terminalReason: null,
    },
    recordVersion: 1,
  });
}

/** Build the next record snapshot. The input is never modified. */
function nextRecord(
  base: Psr1AttemptRecord,
  changes: {
    readonly lifecycleState?: Psr1LifecycleState;
    readonly transmissionCount?: number;
    readonly lastSubmissionObservation?: Psr1SubmissionObservation | null;
    readonly transportEnvelopeObservations?: Psr1EnvelopeObservations;
    readonly supersession?: Psr1Supersession;
  }
): Psr1AttemptRecord {
  const transmissionCount = changes.transmissionCount ?? base.transmissionCount;
  if (transmissionCount < base.transmissionCount)
    refuse(
      "LIFECYCLE_STATE",
      "the transmission count is monotonically non-decreasing and was not advanced"
    );
  return deepFreeze({
    attemptId: base.attemptId,
    coreDigestSha256: base.coreDigestSha256,
    descriptorDigestSha256: base.descriptorDigestSha256,
    lifecycleState: changes.lifecycleState ?? base.lifecycleState,
    transmissionCount,
    lastSubmissionObservation:
      changes.lastSubmissionObservation !== undefined
        ? changes.lastSubmissionObservation
        : base.lastSubmissionObservation,
    transportEnvelopeObservations:
      changes.transportEnvelopeObservations ??
      base.transportEnvelopeObservations,
    supersession: changes.supersession ?? base.supersession,
    recordVersion: base.recordVersion + 1,
  });
}

// ── TRANSPORT_RETRANSMISSION ──────────────────────────────────────────────────

const RETRANSMIT_KEYS: readonly string[] = Object.freeze([
  "record",
  "core",
  "expectedVersion",
  "observedSlot",
  "currentArtifact",
  "outcome",
]);

/**
 * Transmit the EXISTING immutable core unchanged.
 *
 * It constructs nothing. It invokes no RNG, no witness builder and no prover —
 * none of them is imported by this module. It replays the core the caller already
 * holds and advances the record ONLY: the transmission count, the observation and
 * the version, under a CAS write. The core's bytes are untouched, which is what
 * makes `core_digest_sha256` constant across any number of transmissions.
 *
 * Preconditions, all refused rather than repaired: the record is LIVE, the core is
 * the one it references, the observed slot is inside the sealed inclusive window,
 * and the live artifact identity is the one sealed into the attempt.
 */
export function retransmitValidAttempt(input: {
  readonly record: Psr1AttemptRecord;
  readonly core: Psr1SubmissionCore;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
  readonly currentArtifact: Psr1ArtifactIdentity;
  readonly outcome: Psr1SubmissionOutcome;
}): Psr1AttemptRecord {
  const raw = admitClosedSnapshot(
    input,
    RETRANSMIT_KEYS,
    "retransmitValidAttempt"
  );
  const record = admitRecord(raw.record, "retransmitValidAttempt.record");
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const observedSlot = admitSlot(raw.observedSlot, "observedSlot");
  const outcome = admitOutcome(raw.outcome, "outcome");

  requireVersion(record, expectedVersion, "retransmitValidAttempt");
  requireLive(record, "retransmitValidAttempt");
  const core = requireCore(record, raw.core, "retransmitValidAttempt");
  requireUnexpired(core, observedSlot, "retransmitValidAttempt");
  requireArtifactIdentity(
    core,
    raw.currentArtifact as Psr1ArtifactIdentity,
    "retransmitValidAttempt"
  );

  return nextRecord(record, {
    transmissionCount: record.transmissionCount + 1,
    lastSubmissionObservation: { outcome, observedSlot },
  });
}

// ── OUTER_ENVELOPE_REFRESH ────────────────────────────────────────────────────

const REFRESH_KEYS: readonly string[] = Object.freeze([
  "record",
  "core",
  "expectedVersion",
  "observedSlot",
  "currentArtifact",
  "proposedLeaves",
  "proposedCircuitSourceHashSha256",
  "freshnessMaterialId",
  "allRequiredSignaturesPresent",
]);

/** What an accepted refresh obliges the caller to do next. */
export interface Psr1EnvelopeRefreshResult {
  readonly record: Psr1AttemptRecord;
  /**
   * §9.9.4 — changing the freshness material changes the Solana message, so every
   * previously produced signature is invalid for it and ALL REQUIRED SIGNERS MUST
   * SIGN AGAIN. This module records that obligation; it does not construct,
   * serialize or sign anything, and it never claims the refresh removed signing.
   */
  readonly allRequiredSignersMustReSign: true;
}

/**
 * Replace ONLY the outer transport envelope, carrying the immutable core through
 * unchanged.
 *
 * TR-04 — THE CHECK IS A DESCRIPTOR COMPARISON, AND IT IS MECHANICAL. The caller
 * supplies the PROPOSED submission's 27 physical leaves; this module rebuilds the
 * descriptor through F-14's single canonical builder and compares it against the
 * SEALED core's descriptor by F-14's deterministic equality. Equality permits the
 * refresh; any difference is a PSR-bound mutation and routes to
 * `PSR_REBUILD(BOUND_MUTATION)`. There is no partial path and no in-place edit.
 *
 * IT DOES NOT COMPARE SERIALIZED B12 INSTRUCTION BYTES, and B10 has no canonical
 * source for them.
 *
 * Invokes no RNG, no witness builder and no prover.
 */
export function refreshOuterEnvelope(input: {
  readonly record: Psr1AttemptRecord;
  readonly core: Psr1SubmissionCore;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
  readonly currentArtifact: Psr1ArtifactIdentity;
  readonly proposedLeaves: readonly bigint[];
  readonly proposedCircuitSourceHashSha256: string;
  readonly freshnessMaterialId: string;
  readonly allRequiredSignaturesPresent: boolean;
}): Psr1EnvelopeRefreshResult {
  const raw = admitClosedSnapshot(input, REFRESH_KEYS, "refreshOuterEnvelope");
  const record = admitRecord(raw.record, "refreshOuterEnvelope.record");
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const observedSlot = admitSlot(raw.observedSlot, "observedSlot");
  const freshnessMaterialId = admitString(
    raw.freshnessMaterialId,
    "freshnessMaterialId"
  );
  const allRequiredSignaturesPresent = admitBoolean(
    raw.allRequiredSignaturesPresent,
    "allRequiredSignaturesPresent"
  );

  requireVersion(record, expectedVersion, "refreshOuterEnvelope");
  requireLive(record, "refreshOuterEnvelope");
  const core = requireCore(record, raw.core, "refreshOuterEnvelope");
  requireUnexpired(core, observedSlot, "refreshOuterEnvelope");
  requireArtifactIdentity(
    core,
    raw.currentArtifact as Psr1ArtifactIdentity,
    "refreshOuterEnvelope"
  );

  // The proposed descriptor is REBUILT by F-14, never accepted from the caller.
  const proposed = psr1V1BoundMaterialDescriptor({
    leaves: raw.proposedLeaves as readonly bigint[],
    circuitSourceHashSha256: admitString(
      raw.proposedCircuitSourceHashSha256,
      "proposedCircuitSourceHashSha256",
      64
    ),
  });
  if (!psr1BoundDescriptorsEqual(proposed, core.boundDescriptor))
    refuse(
      "LIFECYCLE_BOUND_MUTATION",
      "the proposed submission changes PSR-bound material, so this is not an " +
        "envelope refresh; it routes to a rebuild",
      "BOUND_MUTATION"
    );

  return Object.freeze({
    record: nextRecord(record, {
      transportEnvelopeObservations: {
        freshnessMaterialId,
        allRequiredSignaturesPresent,
        refreshCount: record.transportEnvelopeObservations.refreshCount + 1,
      },
    }),
    allRequiredSignersMustReSign: true as const,
  });
}

// ── Terminal observations ─────────────────────────────────────────────────────

const OBSERVE_KEYS: readonly string[] = Object.freeze([
  "record",
  "expectedVersion",
  "observedSlot",
]);

function terminalize(
  input: unknown,
  what: string,
  state: Psr1LifecycleState,
  reason: Psr1TerminalReason,
  outcome: Psr1SubmissionOutcome
): Psr1AttemptRecord {
  const raw = admitClosedSnapshot(input, OBSERVE_KEYS, what);
  const record = admitRecord(raw.record, `${what}.record`);
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const observedSlot = admitSlot(raw.observedSlot, "observedSlot");
  requireVersion(record, expectedVersion, what);
  requireLive(record, what);
  return nextRecord(record, {
    lifecycleState: state,
    lastSubmissionObservation: { outcome, observedSlot },
    supersession: {
      supersedesAttemptId: record.supersession.supersedesAttemptId,
      supersededByAttemptId: record.supersession.supersededByAttemptId,
      terminalReason: reason,
    },
  });
}

/** This attempt was accepted on chain. Terminal, and authoritative over a rebuild. */
export function observeAcceptance(input: {
  readonly record: Psr1AttemptRecord;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
}): Psr1AttemptRecord {
  return terminalize(
    input,
    "observeAcceptance",
    "ACCEPTED",
    "ACCEPTED_ONCHAIN",
    "ONCHAIN_ACCEPTED"
  );
}

/** A consumed or colliding TID / `E` identity was observed. Terminal (§22 TC-01). */
export function observeTidCollision(input: {
  readonly record: Psr1AttemptRecord;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
}): Psr1AttemptRecord {
  return terminalize(
    input,
    "observeTidCollision",
    "COLLIDED",
    "TID_CONSUMED_OR_COLLIDED",
    "TID_CONSUMED"
  );
}

/** An explicit abandon-and-reconstruct action. Terminal. */
export function abandonAttempt(input: {
  readonly record: Psr1AttemptRecord;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
}): Psr1AttemptRecord {
  return terminalize(
    input,
    "abandonAttempt",
    "ABANDONED",
    "ABANDON_AND_RECONSTRUCT",
    "TRANSPORT_DROPPED"
  );
}

const EXPIRY_KEYS: readonly string[] = Object.freeze([
  "record",
  "core",
  "expectedVersion",
  "observedSlot",
]);

/**
 * `Clock.slot > w_hi` was observed. Terminal, permanently.
 *
 * The window is read from the SEALED `B20`, never patched and never extended: the
 * core has no mutator that could change it.
 */
export function observeExpiry(input: {
  readonly record: Psr1AttemptRecord;
  readonly core: Psr1SubmissionCore;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
}): Psr1AttemptRecord {
  const raw = admitClosedSnapshot(input, EXPIRY_KEYS, "observeExpiry");
  const record = admitRecord(raw.record, "observeExpiry.record");
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const observedSlot = admitSlot(raw.observedSlot, "observedSlot");
  requireVersion(record, expectedVersion, "observeExpiry");
  requireLive(record, "observeExpiry");
  const core = requireCore(record, raw.core, "observeExpiry");
  if (observedSlot <= core.wHi)
    refuse(
      "LIFECYCLE_STATE",
      "observeExpiry refused: the observed slot is still inside the sealed " +
        "inclusive window, and the boundary slot is still valid"
    );
  return nextRecord(record, {
    lifecycleState: "EXPIRED",
    lastSubmissionObservation: {
      outcome: "EXPIRY_OBSERVED",
      observedSlot,
    },
    supersession: {
      supersedesAttemptId: record.supersession.supersedesAttemptId,
      supersededByAttemptId: record.supersession.supersededByAttemptId,
      terminalReason: "EXPIRED",
    },
  });
}

const SIBLING_KEYS: readonly string[] = Object.freeze([
  "record",
  "expectedVersion",
  "acceptedRecord",
  "intermediateRecords",
]);

/**
 * R-1 — a terminal record that is its chain's tip and could still be rebuilt: no
 * successor, and terminated for one of the five rebuild reasons. These are exactly
 * the terminal records `rebuildRequirementForTerminatedAttempt` would still issue a
 * requirement for.
 */
function isRebuildEligibleTerminalTip(record: Psr1AttemptRecord): boolean {
  return (
    psr1IsTerminalState(record.lifecycleState) &&
    record.lifecycleState !== "ACCEPTED" &&
    record.supersession.supersededByAttemptId === null &&
    PSR1_REBUILD_REASONS.includes(
      record.supersession.terminalReason as Psr1RebuildReason
    )
  );
}

/**
 * RC-02 — a sibling attempt for the same spend was accepted on chain, so this
 * record — the chain's current tip — is retired: `→ SUPERSEDED`, terminal cause
 * `SIBLING_ACCEPTED`.
 *
 * THE TARGET IS THE TIP WHILE IT COULD STILL BE REBUILT (AQ-01, widened by R-1). A
 * LIVE record, or a terminal tip that `isRebuildEligibleTerminalTip` admits. An
 * accepted record, one already retired this way, and any record with a successor are
 * refused, so a repeated observation never rewrites or re-versions anything.
 *
 * A RECONCILIATION, NOT A REBUILD (AQ-01). No rebuild reason, no requirement, no
 * fresh `e`, no new attempt and no transmission: it writes THIS record only, under
 * its CAS token, and changes exactly its state, its terminal cause and its version.
 * `supersededByAttemptId` is left as it is: it is the rebuild replacement relation,
 * and pointing it at the accepted sibling — usually this record's own predecessor —
 * would be false and cyclic. The last observation is left as it is too, because this
 * attempt is not the one that was accepted.
 *
 * "SAME SPEND" IS THE AT-01 REPLACEMENT CHAIN, PROVEN FROM AR-08 LINKS rather than
 * asserted. The caller hands the accepted attempt's record and, in chain order, the
 * records between it and this one; every adjacent pair must name each other. The tip
 * has no successor, so the accepted attempt is an ancestor and every record before
 * this one is terminal. The accepted record is only read: whether it reached
 * `ACCEPTED` itself or is an already-terminal attempt whose earlier transmission
 * landed late, nothing here rewrites it; the late case is `observeLateAcceptance`'s,
 * and runs after this one (R-1).
 */
export function observeSiblingAcceptance(input: {
  readonly record: Psr1AttemptRecord;
  readonly expectedVersion: number;
  readonly acceptedRecord: Psr1AttemptRecord;
  readonly intermediateRecords: readonly Psr1AttemptRecord[];
}): Psr1AttemptRecord {
  const raw = admitClosedSnapshot(
    input,
    SIBLING_KEYS,
    "observeSiblingAcceptance"
  );
  const record = admitRecord(raw.record, "observeSiblingAcceptance.record");
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const chain: Psr1AttemptRecord[] = [
    admitRecord(raw.acceptedRecord, "observeSiblingAcceptance.acceptedRecord"),
  ];
  if (!Array.isArray(raw.intermediateRecords))
    refuse(
      "LIFECYCLE_SCHEMA",
      "intermediateRecords must be an array of attempt records, empty when the " +
        "accepted attempt is this record's direct predecessor"
    );
  const between = raw.intermediateRecords as unknown[];
  for (let i = 0; i < between.length; i += 1)
    chain.push(
      admitRecord(
        between[i],
        `observeSiblingAcceptance.intermediateRecords[${i}]`
      )
    );
  chain.push(record);

  requireVersion(record, expectedVersion, "observeSiblingAcceptance");
  if (
    record.supersession.supersededByAttemptId !== null ||
    (record.lifecycleState !== "LIVE" && !isRebuildEligibleTerminalTip(record))
  )
    refuse(
      "LIFECYCLE_STATE",
      `observeSiblingAcceptance is not permitted from ${record.lifecycleState}: ` +
        `it retires the chain's current tip while that tip could still be rebuilt, ` +
        `and an accepted record, one already retired by a sibling's acceptance, or ` +
        `one that already has a successor is not a target`
    );

  const seen = new Set<string>();
  for (let i = 0; i < chain.length; i += 1) {
    if (seen.has(chain[i].attemptId))
      refuse(
        "LIFECYCLE_REPLACEMENT",
        "the records given name the same attempt twice; a replacement chain does " +
          "not revisit an attempt"
      );
    seen.add(chain[i].attemptId);
  }
  for (let i = 0; i + 1 < chain.length; i += 1) {
    const earlier = chain[i];
    const later = chain[i + 1];
    if (!psr1IsTerminalState(earlier.lifecycleState))
      refuse(
        "LIFECYCLE_STATE",
        "every attempt before the tip of its chain is terminal; a LIVE attempt " +
          "that was accepted records that through observeAcceptance"
      );
    if (
      earlier.supersession.supersededByAttemptId !== later.attemptId ||
      later.supersession.supersedesAttemptId !== earlier.attemptId
    )
      refuse(
        "LIFECYCLE_REPLACEMENT",
        "the records given are not one replacement chain: an adjacent pair does " +
          "not name each other through supersededByAttemptId / supersedesAttemptId"
      );
  }

  return nextRecord(record, {
    lifecycleState: "SUPERSEDED",
    supersession: {
      supersedesAttemptId: record.supersession.supersedesAttemptId,
      supersededByAttemptId: record.supersession.supersededByAttemptId,
      terminalReason: "SIBLING_ACCEPTED",
    },
  });
}

const LATE_ACCEPTANCE_KEYS: readonly string[] = Object.freeze([
  "record",
  "expectedVersion",
  "observedSlot",
  "descendantRecords",
]);

/**
 * R-1 — this attempt's earlier submission was accepted on chain AFTER its record
 * became terminal locally. The record converges to the on-chain fact:
 * `→ ACCEPTED`, terminal cause `ACCEPTED_ONCHAIN`, observation `ONCHAIN_ACCEPTED`.
 *
 * RECORD-ONLY. No core, scalar, requirement, construction, proof or transmission;
 * nothing becomes LIVE. It writes THIS record only, under its CAS token, and changes
 * exactly what `observeAcceptance` changes for a LIVE record: the state, the last
 * observation, the terminal cause and the version. Both replacement links are kept:
 * the chain existed locally even though this attempt is the one that landed.
 *
 * TIP FIRST. While any later attempt of the chain could still be rebuilt, this is
 * refused. If the record has a successor, the caller hands the records from that
 * successor to the current tip, in chain order; every adjacent pair must name each
 * other, and the tip must already be `SUPERSEDED` / `SIBLING_ACCEPTED` — the state
 * `observeSiblingAcceptance` leaves it in, which nothing can undo. With no successor
 * the record is its own tip, and this write is what closes the chain.
 *
 * NOT FOR: a LIVE record (`observeAcceptance`), an already `ACCEPTED` record (a
 * duplicate is refused, never rewritten), or a record retired because another attempt
 * of its chain was accepted (a contradictory claim is refused, not adjudicated). The
 * acceptance itself is the same authoritative external fact `observeAcceptance`
 * relies on; nothing here infers it.
 */
export function observeLateAcceptance(input: {
  readonly record: Psr1AttemptRecord;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
  readonly descendantRecords: readonly Psr1AttemptRecord[];
}): Psr1AttemptRecord {
  const raw = admitClosedSnapshot(
    input,
    LATE_ACCEPTANCE_KEYS,
    "observeLateAcceptance"
  );
  const record = admitRecord(raw.record, "observeLateAcceptance.record");
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const observedSlot = admitSlot(raw.observedSlot, "observedSlot");
  if (!Array.isArray(raw.descendantRecords))
    refuse(
      "LIFECYCLE_SCHEMA",
      "descendantRecords must be an array of attempt records, empty when this " +
        "record has no successor"
    );
  const given = raw.descendantRecords as unknown[];
  const descendants: Psr1AttemptRecord[] = [];
  for (let i = 0; i < given.length; i += 1)
    descendants.push(
      admitRecord(given[i], `observeLateAcceptance.descendantRecords[${i}]`)
    );

  requireVersion(record, expectedVersion, "observeLateAcceptance");
  if (record.lifecycleState === "LIVE")
    refuse(
      "LIFECYCLE_STATE",
      "observeLateAcceptance is for an attempt that is already terminal; a LIVE " +
        "attempt records its acceptance through observeAcceptance"
    );
  if (record.lifecycleState === "ACCEPTED")
    refuse(
      "LIFECYCLE_STATE",
      "this attempt is already recorded as accepted on chain; a repeated " +
        "observation does not rewrite it"
    );
  if (record.supersession.terminalReason === "SIBLING_ACCEPTED")
    refuse(
      "LIFECYCLE_STATE",
      "this attempt was retired because another attempt of its chain was accepted; " +
        "a second acceptance claim for the same spend contradicts that and is not " +
        "adjudicated here"
    );

  // TIP FIRST: the chain from this record to its current tip must already be closed.
  if (record.supersession.supersededByAttemptId === null) {
    if (descendants.length !== 0)
      refuse(
        "LIFECYCLE_REPLACEMENT",
        "this attempt has no successor, so no descendant records belong to it"
      );
  } else {
    if (descendants.length === 0)
      refuse(
        "LIFECYCLE_REPLACEMENT",
        "this attempt has a successor; the records from it to the current tip of " +
          "the chain are required"
      );
    const chain = [record, ...descendants];
    const seen = new Set<string>();
    for (let i = 0; i < chain.length; i += 1) {
      if (seen.has(chain[i].attemptId))
        refuse(
          "LIFECYCLE_REPLACEMENT",
          "the records given name the same attempt twice; a replacement chain " +
            "does not revisit an attempt"
        );
      seen.add(chain[i].attemptId);
    }
    for (let i = 0; i + 1 < chain.length; i += 1) {
      const earlier = chain[i];
      const later = chain[i + 1];
      if (
        earlier.supersession.supersededByAttemptId !== later.attemptId ||
        later.supersession.supersedesAttemptId !== earlier.attemptId
      )
        refuse(
          "LIFECYCLE_REPLACEMENT",
          "the records given are not one replacement chain: an adjacent pair " +
            "does not name each other through supersededByAttemptId / " +
            "supersedesAttemptId"
        );
      if (!psr1IsTerminalState(earlier.lifecycleState))
        refuse(
          "LIFECYCLE_STATE",
          "every attempt before the tip of its chain is terminal"
        );
    }
    const tip = chain[chain.length - 1];
    if (tip.supersession.supersededByAttemptId !== null)
      refuse(
        "LIFECYCLE_REPLACEMENT",
        "the last record given is not the current tip of the chain; it has a " +
          "successor"
      );
    if (
      tip.lifecycleState !== "SUPERSEDED" ||
      tip.supersession.terminalReason !== "SIBLING_ACCEPTED"
    )
      refuse(
        "LIFECYCLE_STATE",
        `the chain's current tip is ${tip.lifecycleState} and could still be ` +
          `rebuilt or was itself accepted; retire it through ` +
          `observeSiblingAcceptance first, so the spend is never accepted and ` +
          `rebuildable at once`
      );
  }

  return nextRecord(record, {
    lifecycleState: "ACCEPTED",
    lastSubmissionObservation: { outcome: "ONCHAIN_ACCEPTED", observedSlot },
    supersession: {
      supersedesAttemptId: record.supersession.supersedesAttemptId,
      supersededByAttemptId: record.supersession.supersededByAttemptId,
      terminalReason: "ACCEPTED_ONCHAIN",
    },
  });
}

// ── PSR_REBUILD ───────────────────────────────────────────────────────────────

/**
 * What the caller must do to replace a terminated attempt.
 *
 * IT CARRIES ONLY PUBLIC MATERIAL. `forbiddenEphemeralPublic` is the old `E` — the
 * consumed or collided PUBLIC value the fresh-E guard compares a candidate against
 * (§9.10.4, §22 TC-03). The old secret scalar is not here and has no field to be in.
 *
 * A rebuild takes the INTENT and nothing else from the old attempt. There is no
 * field for an old core, an old witness or an old scalar, so "rebuild from the
 * cached core" — the tempting wrong shape Policy C creates — is unreachable.
 */
export interface Psr1RebuildRequirement {
  readonly reason: Psr1RebuildReason;
  readonly supersedesAttemptId: string;
  readonly supersededCoreDigestSha256: string;
  readonly forbiddenEphemeralPublic: bigint;
  readonly requiresFreshEphemeralScalar: true;
  readonly requiresNewAttemptIdentity: true;
}

export interface Psr1RebuildRequest {
  /** The old record, now terminal. */
  readonly record: Psr1AttemptRecord;
  readonly requirement: Psr1RebuildRequirement;
}

const REBUILD_KEYS: readonly string[] = Object.freeze([
  "record",
  "core",
  "expectedVersion",
  "observedSlot",
  "reason",
]);

/**
 * AT-02 step 1 — terminate the old attempt's live authority FIRST, and state what a
 * replacement must be.
 *
 * This module does not construct or prove the replacement: it samples no scalar,
 * builds no witness and invokes no prover, because it imports none of them. The
 * caller performs a NEW F-01 construction with a fresh `e` and an F-03 proof, then
 * brings the sealed core back to `promoteReplacement`.
 *
 * If this succeeds and the promotion later fails, the outcome is a terminated old
 * attempt and NO live attempt. That is safe: the intent is simply not submitted and
 * the caller may rebuild again. The reverse order would transiently permit two live
 * attempts and is forbidden.
 */
export function requestRebuild(input: {
  readonly record: Psr1AttemptRecord;
  readonly core: Psr1SubmissionCore;
  readonly expectedVersion: number;
  readonly observedSlot: bigint;
  readonly reason: Psr1RebuildReason;
}): Psr1RebuildRequest {
  const raw = admitClosedSnapshot(input, REBUILD_KEYS, "requestRebuild");
  const record = admitRecord(raw.record, "requestRebuild.record");
  const expectedVersion = admitVersion(raw.expectedVersion, "expectedVersion");
  const observedSlot = admitSlot(raw.observedSlot, "observedSlot");
  const reason = admitRebuildReason(raw.reason, "reason");

  requireVersion(record, expectedVersion, "requestRebuild");
  const core = requireCore(record, raw.core, "requestRebuild");

  // AT-06 — acceptance is authoritative over a rebuild. An accepted attempt is
  // never rebuilt away.
  if (record.lifecycleState === "ACCEPTED")
    refuse(
      "LIFECYCLE_STATE",
      "requestRebuild refused: this attempt was accepted on chain, and the " +
        "accepted attempt wins over an in-flight replacement"
    );
  requireLive(record, "requestRebuild");

  const terminalState = TERMINAL_STATE_FOR_REASON[reason];
  const outcome: Psr1SubmissionOutcome =
    reason === "EXPIRED"
      ? "EXPIRY_OBSERVED"
      : reason === "TID_CONSUMED_OR_COLLIDED"
      ? "TID_CONSUMED"
      : "TRANSPORT_DROPPED";

  return Object.freeze({
    record: nextRecord(record, {
      lifecycleState: terminalState,
      lastSubmissionObservation: { outcome, observedSlot },
      supersession: {
        supersedesAttemptId: record.supersession.supersedesAttemptId,
        supersededByAttemptId: null,
        terminalReason: reason,
      },
    }),
    requirement: deepFreeze({
      reason,
      supersedesAttemptId: record.attemptId,
      supersededCoreDigestSha256: record.coreDigestSha256,
      forbiddenEphemeralPublic: core.ephemeralPublic,
      requiresFreshEphemeralScalar: true as const,
      requiresNewAttemptIdentity: true as const,
    }),
  });
}

const REQUIREMENT_KEYS: readonly string[] = Object.freeze(["record", "core"]);

/**
 * Derive the rebuild requirement for an attempt that is ALREADY terminal.
 *
 * There are two ways an attempt stops being live. `requestRebuild` terminates it and
 * states the requirement in one step. But an attempt can also be terminalized by an
 * OBSERVATION — a TID collision, an expiry, an explicit abandon — and the caller may
 * only afterwards decide it still wants the economic intent. Without this, such a
 * record could never be replaced, because `requestRebuild` refuses a non-LIVE record
 * and `promoteReplacement` requires a requirement.
 *
 * IT MUTATES NOTHING and therefore takes no CAS token: the record is already
 * terminal, its typed reason is already recorded, and this only reads them. The
 * reason comes from the RECORD, not from the caller, so a terminal attempt cannot be
 * re-labelled with a different rebuild reason on the way out.
 *
 * An ACCEPTED attempt has no requirement: nothing is rebuilt after acceptance.
 */
export function rebuildRequirementForTerminatedAttempt(input: {
  readonly record: Psr1AttemptRecord;
  readonly core: Psr1SubmissionCore;
}): Psr1RebuildRequirement {
  const raw = admitClosedSnapshot(
    input,
    REQUIREMENT_KEYS,
    "rebuildRequirementForTerminatedAttempt"
  );
  const record = admitRecord(
    raw.record,
    "rebuildRequirementForTerminatedAttempt.record"
  );
  const core = requireCore(
    record,
    raw.core,
    "rebuildRequirementForTerminatedAttempt"
  );

  if (record.lifecycleState === "LIVE")
    refuse(
      "LIFECYCLE_STATE",
      "this attempt is still LIVE; use requestRebuild, which terminates its " +
        "authority first and returns the requirement in one step"
    );
  if (record.lifecycleState === "ACCEPTED")
    refuse(
      "LIFECYCLE_STATE",
      "this attempt was accepted on chain; nothing is rebuilt after acceptance"
    );

  // A superseded attempt has already issued its one replacement. Returning another
  // requirement here would hand back a value `promoteReplacement` is guaranteed to
  // reject at its back-link guard, so the refusal is raised at derivation instead of
  // deferred to a later, more confusing failure. The promotion guard is unchanged
  // and remains the authority on single-use replacement.
  if (record.supersession.supersededByAttemptId !== null)
    refuse(
      "LIFECYCLE_STATE",
      "this attempt has already been superseded; its replacement exists and no " +
        "further rebuild requirement can be derived"
    );

  const reason = record.supersession.terminalReason;
  if (
    reason === null ||
    reason === "ACCEPTED_ONCHAIN" ||
    !PSR1_REBUILD_REASONS.includes(reason as Psr1RebuildReason)
  )
    refuse(
      "LIFECYCLE_STATE",
      "this attempt carries no typed rebuild reason, so no replacement requirement " +
        "can be derived from it"
    );

  return deepFreeze({
    reason: reason as Psr1RebuildReason,
    supersedesAttemptId: record.attemptId,
    supersededCoreDigestSha256: record.coreDigestSha256,
    forbiddenEphemeralPublic: core.ephemeralPublic,
    requiresFreshEphemeralScalar: true as const,
    requiresNewAttemptIdentity: true as const,
  });
}

const PROMOTE_KEYS: readonly string[] = Object.freeze([
  "supersededRecord",
  "expectedSupersededVersion",
  "requirement",
  "newAttemptId",
  "newCore",
]);

/** Both sides of the replacement link, after AT-02 completes. */
export interface Psr1ReplacementResult {
  /** The old record, terminal, now naming its replacement (AT-07). */
  readonly supersededRecord: Psr1AttemptRecord;
  /** The new LIVE record. */
  readonly replacement: Psr1AttemptRecord;
}

/**
 * AT-02 step 3 — promote a replacement, and ONLY after the old authority is
 * terminal.
 *
 * AT-01 is what this enforces: for one replacement chain, at most one record may be
 * LIVE at any instant, as observed by any reader. A promotion against a still-LIVE
 * predecessor is refused, and so is a promotion against an ACCEPTED one (AT-06 —
 * the accepted attempt wins and the in-flight replacement is discarded unsubmitted)
 * or against one retired because a sibling for the same spend was accepted.
 *
 * The replacement must be a genuinely different attempt: a different opaque id, a
 * different core digest, and a different PUBLIC `E`. The last of these is defence in
 * depth over F-16's bounded fresh-E guard, using only public material — two attempts
 * sharing an `E` would share a TID, which is precisely what a rebuild exists to
 * avoid.
 */
export function promoteReplacement(input: {
  readonly supersededRecord: Psr1AttemptRecord;
  readonly expectedSupersededVersion: number;
  readonly requirement: Psr1RebuildRequirement;
  readonly newAttemptId: string;
  readonly newCore: Psr1SubmissionCore;
}): Psr1ReplacementResult {
  const raw = admitClosedSnapshot(input, PROMOTE_KEYS, "promoteReplacement");
  const superseded = admitRecord(
    raw.supersededRecord,
    "promoteReplacement.supersededRecord"
  );
  const expectedVersion = admitVersion(
    raw.expectedSupersededVersion,
    "expectedSupersededVersion"
  );
  const newAttemptId = admitString(raw.newAttemptId, "newAttemptId");
  const presentedNewCore = raw.newCore as Psr1SubmissionCore;
  const requirement = raw.requirement as Psr1RebuildRequirement;

  if (
    requirement === null ||
    typeof requirement !== "object" ||
    typeof requirement.supersedesAttemptId !== "string" ||
    typeof requirement.supersededCoreDigestSha256 !== "string" ||
    typeof requirement.forbiddenEphemeralPublic !== "bigint"
  )
    refuse(
      "LIFECYCLE_SCHEMA",
      "promoteReplacement requires the rebuild requirement returned by requestRebuild"
    );
  if (
    presentedNewCore === null ||
    typeof presentedNewCore !== "object" ||
    typeof presentedNewCore.coreDigestSha256 !== "string"
  )
    refuse(
      "LIFECYCLE_SCHEMA",
      "promoteReplacement requires the new sealed core"
    );

  requireVersion(superseded, expectedVersion, "promoteReplacement");

  if (requirement.supersedesAttemptId !== superseded.attemptId)
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the rebuild requirement does not belong to this superseded attempt"
    );
  if (requirement.supersededCoreDigestSha256 !== superseded.coreDigestSha256)
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the rebuild requirement does not belong to this superseded core"
    );

  if (superseded.lifecycleState === "ACCEPTED")
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the superseded attempt was accepted on chain; the accepted attempt wins and " +
        "the replacement is discarded unsubmitted"
    );
  // AQ-01 T-6 — nothing is rebuilt after a spend is accepted, and that includes the
  // spend's other attempts.
  if (superseded.supersession.terminalReason === "SIBLING_ACCEPTED")
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the superseded attempt was retired because a sibling attempt for the same " +
        "spend was accepted on chain; nothing is rebuilt after a spend is accepted"
    );
  if (!psr1IsTerminalState(superseded.lifecycleState))
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the old attempt is not terminal yet; a replacement may not become LIVE " +
        "while its predecessor still holds live submission authority"
    );
  if (superseded.supersession.supersededByAttemptId !== null)
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "this attempt has already been superseded; a chain may not fork into two " +
        "wallet-authorized replacements"
    );

  if (newAttemptId === superseded.attemptId)
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the replacement must carry a new attempt identity; ids may not alias"
    );
  // PD-02 — the new record is bound to the digest the new core's CONTENT has.
  const newCore = admitAuthenticCore(
    presentedNewCore,
    presentedNewCore.coreDigestSha256,
    "promoteReplacement"
  );
  if (newCore.coreDigestSha256 === superseded.coreDigestSha256)
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the replacement presents the superseded core; a rebuild is a NEW attempt, " +
        "not the old one resubmitted"
    );
  if (newCore.ephemeralPublic === requirement.forbiddenEphemeralPublic)
    refuse(
      "LIFECYCLE_REPLACEMENT",
      "the replacement carries the superseded attempt's E; a rebuild takes a fresh " +
        "scalar, and two attempts sharing an E would share a TID"
    );
  requireNonPsrAttemptId(newAttemptId, newCore);

  const replacement = deepFreeze({
    attemptId: newAttemptId,
    coreDigestSha256: newCore.coreDigestSha256,
    descriptorDigestSha256: newCore.boundDescriptor.digestSha256,
    lifecycleState: "LIVE" as Psr1LifecycleState,
    transmissionCount: 0,
    lastSubmissionObservation: null,
    transportEnvelopeObservations: {
      freshnessMaterialId: null,
      allRequiredSignaturesPresent: false,
      refreshCount: 0,
    },
    supersession: {
      supersedesAttemptId: superseded.attemptId,
      supersededByAttemptId: null,
      terminalReason: null,
    },
    recordVersion: 1,
  });

  // AT-07 — supersession preserves history. The old record keeps its terminal
  // state and its typed reason, and gains the back-link; terminating authority and
  // deleting evidence are different acts, and only the first is required.
  const linked = nextRecord(superseded, {
    supersession: {
      supersedesAttemptId: superseded.supersession.supersedesAttemptId,
      supersededByAttemptId: newAttemptId,
      terminalReason: superseded.supersession.terminalReason,
    },
  });

  return Object.freeze({ supersededRecord: linked, replacement });
}
