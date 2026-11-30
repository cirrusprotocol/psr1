// PSR-1 Lite V1 — B10 immutable submission core and bound-material descriptor.
//
// TWO TYPES, ONE OF WHICH NEVER CHANGES.
//
//   `Psr1SubmissionCore`             this module. Immutable for life (SC-00).
//   `Psr1BoundMaterialDescriptor`    this module. Immutable, canonical, comparable.
//   `Psr1AttemptRecord`              `lib/psr1/attempt_lifecycle.ts`. The ONLY
//                                    mutable durable object in Policy C.
//
// The core holds only immutable cryptographic and package identity. It contains no
// lifecycle state, no counter, no timestamp and no observation: those live in the
// record, which REFERENCES the core by digest and never embeds a mutable copy of it.
//
// ONE TRUTH PER VALUE, AND THE 27 LEAVES ARE IT.
//   The core is sealed from the 27 physical BIND leaves and NOTHING that duplicates
//   them. `BIND` is not accepted as an input to be trusted: it is RECOMPUTED here by
//   the frozen producer `psr1V1Bind`, and a caller-supplied expectation is admitted
//   only as a cross-check to be satisfied, never as the value to record. `E`, the
//   `B20` endpoints, `B17`, `B18`, the `B09#o` commitments, the `B12#o` payload
//   commitments and the output count are all READ OUT of the leaf vector at their
//   frozen positions rather than carried a second time. There is therefore no way to
//   construct a core whose descriptor describes one statement while its public
//   signal describes another.
//   The one value that is not a leaf — the six `c_{o,k}` per active output slot — is
//   cross-checked by folding it through the frozen `psr1V1B12` producer and
//   requiring the result to equal that slot's `B12#o` leaf.
//   NO SECOND BIND IMPLEMENTATION EXISTS HERE. The leaves are re-associated into the
//   producer's own input shape and the producer is called; the producer's returned
//   `orderedLeaves` are then required to be element-wise equal to the leaves that
//   went in, so the re-association is self-verifying rather than assumed.
//
// ONE PROOF AT CONSTRUCTION, FROZEN BYTES FOR LIFE.
//   Sealing accepts exactly ONE external proof representation — the snarkjs
//   `proof.json` object — and DERIVES the 64/128/64 encoded triple from it through
//   the repository's single encoder. A caller may not supply encoded bytes, so the
//   two views can never describe different proofs at construction.
//   The DERIVED TRIPLE IS THEN SEALED: it enters the core digest preimage and the
//   persistence document, and a reopened core must re-derive byte-for-byte the same
//   triple from its own stored `proof.json` or be refused. A persisted core can
//   outlive the host that wrote it, and Policy-C retransmission must replay the
//   ORIGINAL bytes rather than whatever a later encoder would produce — so encoder
//   drift becomes a loud refusal instead of a silently different transmission.
//
// ADMISSION TAKES A SNAPSHOT, AND EVERY LATER READ IS FROM THE SNAPSHOT.
//   Validating a caller's object and then reading it again is a read-order hazard:
//   an accessor or a proxying `get` can answer one value while being inspected and a
//   different one when the field is finally used, and a caller can mutate a plain
//   object between the two reads. So admission inspects each own property ONCE,
//   through its property descriptor, and builds a fresh plain value from the
//   descriptors' `value` fields. Nothing downstream ever reads the caller's object
//   again. This is a structural rule, not proxy detection, and it costs one copy.
//
// PURE DATA. No lifecycle, no I/O, no RNG, no clock, no network, no snarkjs
// invocation. This module is imported BY the prover (which seals a core) and BY the
// lifecycle (which reads one and compares descriptors); it imports neither, so the
// dependency direction stays one-way and the prover never gains a lifecycle surface
// (§36 F-14, PV-18, LC-01).
//
// THE DESCRIPTOR IS NOT A B12 INSTRUCTION. It is an abstract, B10-owned identity of
// the PSR-bound semantic content of an attempt, derived only from values B09 and B10
// already own. It is not Solana instruction serialization, not a transaction
// message, not an account ordering, not a discriminator, not an Anchor struct, and
// not byte-equal to any future instruction. B12 keeps final serialization ownership
// (BD-10, §11.3, §11.4).
//
// NO SECRET IS RETAINED, BY CONSTRUCTION RATHER THAN BY SEARCH. The core's field set
// is CLOSED and every field has a closed type: 27 field elements, six field elements
// per active slot, two u64 endpoints, seven identity strings, a closed-shape proof
// and three digests. `e`, `x(S_o)`, the `D_o(k)` values, the witness and the `.wtns`
// have nowhere to go, and the input schema is CLOSED AND ENFORCED — an undeclared
// own key, a symbol key, an accessor in place of a data field, a non-canonical index
// spelling or a stray property on an input array is REFUSED, not quietly dropped
// (SC-13).

import * as crypto from "crypto";

import {
  EncodedGroth16Proof,
  decimalStringToBigIntStrict,
  encodeSnarkjsGroth16Proof,
} from "../zk_prover/proof_encoder";
import type { ZkProofJson } from "../zk_prover/fixture";
import {
  PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
  PSR1_V1_B02_RELATION_ENCODING_VERSION,
  PSR1_V1_BIND_PHYSICAL_FR_COUNT,
  PSR1_V1_BIND_PHYSICAL_LEAF_ORDER,
  PSR1_V1_B12_INACTIVE_VALUE,
  PSR1_V1_C_PAD,
  PSR1_V1_N_IN,
  Psr1V1BindInput,
  psr1V1B12,
  psr1V1Bind,
} from "./bind";
import { PSR1_V1_N_OUT } from "./constants";
import { PSR1_V1_DELIVERY_PAYLOAD_SELECTORS } from "./delivery";
import { assertCanonicalFr } from "./fr";
import {
  Psr1NormalizedPublicInputs,
  psr1V1PublicInputVector,
} from "./public_inputs";

// ── Schema versions ───────────────────────────────────────────────────────────

/**
 * BD-06. A descriptor schema version, so a future descriptor change is DETECTABLE
 * against an artifact set rather than silent. It is recorded in the manifest and
 * re-checked on the transmission path; nothing reads it to CHOOSE behaviour.
 */
export const PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION = 1;

/** The core's own serialization schema version, carried for the same reason. */
export const PSR1_SUBMISSION_CORE_SCHEMA_VERSION = 1;

/** Ciphertext components per active output slot: `k` in {0,1,2,3,4,6}; `k = 5` does not exist. */
export const PSR1_CIPHERTEXT_COMPONENT_COUNT =
  PSR1_V1_DELIVERY_PAYLOAD_SELECTORS.length;

/** The frozen encoded-proof widths (§30). */
export const PSR1_PROOF_A_BYTES = 64;
export const PSR1_PROOF_B_BYTES = 128;
export const PSR1_PROOF_C_BYTES = 64;

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1CoreRefusal =
  /** A field was absent, of the wrong type, or of the wrong width. */
  | "CORE_SHAPE"
  /** A field element was not a canonical Fr, or a u64 was out of range. */
  | "CORE_DOMAIN"
  /** An undeclared key, a symbol key, an accessor or a non-canonical index. */
  | "CORE_UNKNOWN_KEY"
  /** Two values that the frozen encoding ties together disagreed. */
  | "CORE_INCONSISTENT"
  /** A serialized core failed to authenticate against its recorded digest or bytes. */
  | "CORE_DIGEST_MISMATCH";

export class Psr1CoreError extends Error {
  readonly cause: Psr1CoreRefusal;

  constructor(cause: Psr1CoreRefusal, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1CoreError";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1CoreError.prototype);
  }
}

function refuse(cause: Psr1CoreRefusal, detail: string): never {
  throw new Psr1CoreError(cause, detail);
}

// ── Leaf addressing, from the frozen order ────────────────────────────────────
//
// Built once from `PSR1_V1_BIND_PHYSICAL_LEAF_ORDER`. No position is written as a
// numeric literal anywhere in this module, so a future reordering of the frozen
// symbol list moves every read at once instead of leaving a stale index behind.

const LEAF_INDEX: ReadonlyMap<string, number> = new Map(
  PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.map((symbol, i) => [symbol, i])
);

function leafPosition(symbol: string): number {
  const at = LEAF_INDEX.get(symbol);
  if (at === undefined)
    refuse(
      "CORE_SHAPE",
      `${symbol} is not a declared physical BIND leaf symbol`
    );
  return at;
}

function leafOf(leaves: readonly bigint[], symbol: string): bigint {
  return leaves[leafPosition(symbol)];
}

// ── Identity records ──────────────────────────────────────────────────────────

/** SC-01 / BD-03. The one relation identity an attempt is bound to. */
export interface Psr1RelationIdentity {
  /** `B01` — the contract encoding version, read from its leaf. */
  readonly b01: bigint;
  /** `B02` — the relation encoding version, read from its leaf. */
  readonly b02: bigint;
  /** SHA-256 of `circuits/PSR1_RELATION_V1.circom`, 64 lowercase hex. */
  readonly circuitSourceHashSha256: string;
}

/**
 * SC-02. The artifact and package identity re-checked before EVERY transmission.
 *
 * A core can outlive a re-key, so this is a per-transmission check and not a
 * per-construction one (SC-15).
 */
export interface Psr1ArtifactIdentity {
  readonly r1csHashSha256: string;
  readonly wasmHashSha256: string;
  readonly provingKeyHashSha256: string;
  readonly verificationKeyHashSha256: string;
  readonly witnessBuilderVersion: string;
  readonly manifestSchemaVersion: string;
  readonly snarkjsVersion: string;
}

/**
 * SC-09. The ORIGINAL proof: the snarkjs object and the encoded triple derived from
 * it at sealing time, both frozen for the life of the attempt.
 *
 * `proofJson` is the admitted proof in CANONICAL DECIMAL form: the same integers the
 * prover produced, re-rendered without leading zeros. The repository's strict
 * decimal parser accepts `"007"` as well as `"7"`, so echoing the supplied text
 * would let one proof carry two encodings and one attempt carry two digests.
 * Canonicalizing changes no coordinate and no verification outcome.
 */
export interface Psr1SealedProof {
  readonly proofJson: ZkProofJson;
  /** The 64 / 128 / 64 encoded triple (§30), derived once and then SEALED. */
  readonly encoded: EncodedGroth16Proof;
}

// ── The bound-material descriptor ─────────────────────────────────────────────

/**
 * BD-00..BD-09. The canonical, abstract identity of an attempt's PSR-bound content.
 *
 * ITS PURPOSE IS EXACTLY ONE QUESTION: does a proposed outer-envelope refresh change
 * any PSR-bound material? Equal descriptor, no; different descriptor, yes, and the
 * refresh routes to `PSR_REBUILD(BOUND_MUTATION)`.
 *
 * BD-04 IS WHY THIS WORKS WITHOUT ANY B12 SCHEMA. B09 already takes `B17` and `B18`
 * as OPAQUE Fr input signals, so a change to a bound account or effect moves those
 * values, hence a leaf, hence the descriptor, hence `BIND`. Detection is complete at
 * the semantic level without B10 knowing a single byte of the future instruction.
 *
 * BD-09 SUFFICIENCY. `leaves` carries all 27 physical leaves and `BIND` is a pure
 * function of exactly those leaves, so descriptor equality implies `BIND` equality.
 * That is a property of the frozen BIND topology, not a new claim.
 */
export interface Psr1BoundMaterialDescriptor {
  readonly schemaVersion: number;
  /** BD-01 — the 27 physical BIND leaves, in `PSR1_V1_BIND_PHYSICAL_LEAF_ORDER`. */
  readonly leaves: readonly bigint[];
  /** BD-02 — the two ordered `u64` window endpoints, both inclusive. */
  readonly wLo: bigint;
  readonly wHi: bigint;
  /** BD-03 — relation / version identity. */
  readonly relation: Psr1RelationIdentity;
  /** BD-04 — the effect and account-set leaves, taken as opaque Fr. */
  readonly b17: bigint;
  readonly b18: bigint;
  /** BD-05 — `E = B11`, carried explicitly because it is the TID preimage child. */
  readonly ephemeralPublic: bigint;
  /** BD-08 — the comparison key: SHA-256 over the canonical serialization. */
  readonly digestSha256: string;
}

// ── The immutable core ────────────────────────────────────────────────────────

/** SC-01..SC-12. Every field is fixed at creation; the type exposes no mutator. */
export interface Psr1SubmissionCore {
  readonly schemaVersion: number;
  /** SC-01. */
  readonly relation: Psr1RelationIdentity;
  /** SC-02. */
  readonly artifact: Psr1ArtifactIdentity;
  /** SC-03 — `E`, the public ephemeral value and the attempt's identity. */
  readonly ephemeralPublic: bigint;
  /** The positive output count, read from the `B08` leaf. */
  readonly nOutPos: number;
  /** SC-04 — `B09#o` per slot; inactive slots carry `C_PAD`, sealed as such. */
  readonly outputCommitments: readonly bigint[];
  /** SC-05 — `B12#o` per slot; inactive slots carry the literal zero. */
  readonly payloadCommitments: readonly bigint[];
  /** SC-05 — the six `c_{o,k}` per ACTIVE slot; `null` at an inactive slot. */
  readonly ciphertexts: readonly (readonly bigint[] | null)[];
  /** SC-06 — `B20`, both `u64` endpoints, evaluated directly by §21. */
  readonly wLo: bigint;
  readonly wHi: bigint;
  /** SC-07 — all 27 physical BIND leaves; `BIND` is recomputed from these. */
  readonly leaves: readonly bigint[];
  /** SC-08 — the statement, as recomputed by the frozen producer. */
  readonly bind: bigint;
  /** SC-09 — the ORIGINAL proof and its sealed encoded bytes. */
  readonly proof: Psr1SealedProof;
  /** SC-10 — the normalized public signal, exactly one element. */
  readonly publicSignal: Psr1NormalizedPublicInputs;
  /** SC-11 — the bound-material descriptor and its digest. */
  readonly boundDescriptor: Psr1BoundMaterialDescriptor;
  /** SC-12 — SHA-256 over the canonical serialization of everything above. */
  readonly coreDigestSha256: string;
}

// ── Admission primitives ──────────────────────────────────────────────────────

const U64_LIMIT = 1n << 64n;
const HEX64 = /^[0-9a-f]{64}$/;
const DECIMAL = /^[0-9]+$/;

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * A CLOSED plain-object schema, enforced rather than described — and SNAPSHOTTED.
 *
 * The prototype must be `Object.prototype` or `null`, so a class instance or an
 * object carrying inherited behaviour is refused. All own keys are inspected with
 * `Reflect.ownKeys`, not `Object.keys`, so a symbol-keyed side channel cannot pass
 * unseen. Every declared field must be an own DATA property: an accessor is refused,
 * because a getter can answer differently on a second read.
 *
 * The RETURN VALUE IS A FRESH NULL-PROTOTYPE RECORD built from the descriptors'
 * `value` fields. The caller's object is never read again, so a later mutation, a
 * getter installed afterwards, or an exotic object whose reads differ from its
 * descriptors cannot change what was admitted.
 */
function admitClosedObject(
  value: unknown,
  allowed: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("CORE_SHAPE", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse(
      "CORE_SHAPE",
      `${what} must be a plain object; an exotic or class prototype is refused`
    );

  const snapshot: Record<string, unknown> = Object.create(null);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "CORE_UNKNOWN_KEY",
        `${what} carries a symbol-keyed property; the schema is closed and admits ` +
          `only the declared string keys`
      );
    if (!allowed.includes(key))
      refuse(
        "CORE_UNKNOWN_KEY",
        `${what}.${key} is not a declared field; the input schema is closed, so ` +
          `ephemeral or secret-equivalent material has nowhere to enter`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "CORE_UNKNOWN_KEY",
        `${what}.${key} must be an own data property; an accessor is refused`
      );
    snapshot[key] = descriptor.value;
  }
  return snapshot;
}

/**
 * A dense array of exactly `width` entries, with NO HOLES AND NO EXTRA PROPERTIES —
 * and, like the object admitter, SNAPSHOTTED.
 *
 * `Array.prototype.every`, `forEach` and `map` all SKIP holes, so a length check
 * plus any of them would admit a sparse array — the exact class of B09's accepted
 * HIGH-01 remediation. Presence is checked per index through its descriptor, and
 * every traversal in this module runs over an indexed `for` loop rather than a
 * hole-skipping iterator.
 *
 * An array is also an object, so it can carry named or symbol properties beside its
 * elements. Copying only the numeric indices would silently DROP such a field rather
 * than refuse it, so the own keys must be exactly the canonical index spellings plus
 * `length`. CANONICAL SPELLING IS PART OF THE CHECK: `"01"`, `"1.0"`, `"+1"`, `" 1"`
 * and `"-0"` all coerce to an in-range integer, so a numeric-coercion test alone
 * would admit them as if they were elements; `key === String(index)` is what makes
 * the admitted key set exactly `"0" .. "width-1"`.
 */
function admitDenseArray(
  value: unknown,
  width: number,
  what: string
): unknown[] {
  if (!Array.isArray(value))
    refuse(
      "CORE_SHAPE",
      `${what} must be an array of exactly ${width} entries`
    );
  if (Object.getPrototypeOf(value) !== Array.prototype)
    refuse(
      "CORE_SHAPE",
      `${what} must be a plain array; a subclassed or exotic array is refused`
    );
  if (value.length !== width)
    refuse(
      "CORE_SHAPE",
      `${what} must have exactly ${width} entries, got ${value.length}`
    );

  const snapshot: unknown[] = new Array(width);
  const seen: boolean[] = new Array(width).fill(false);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "CORE_UNKNOWN_KEY",
        `${what} carries a symbol-keyed property beside its elements`
      );
    if (key === "length") continue;
    const index = Number(key);
    if (
      !Number.isInteger(index) ||
      index < 0 ||
      index >= width ||
      key !== String(index)
    )
      refuse(
        "CORE_UNKNOWN_KEY",
        `${what}.${key} is not a canonical element index; a named property on an ` +
          `admitted array is refused rather than dropped`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "CORE_UNKNOWN_KEY",
        `${what}[${index}] must be an own data property; an accessor is refused`
      );
    snapshot[index] = descriptor.value;
    seen[index] = true;
  }
  for (let i = 0; i < width; i += 1)
    if (!seen[i])
      refuse(
        "CORE_SHAPE",
        `${what} has a hole at index ${i}; sparse arrays are refused`
      );
  return snapshot;
}

function admitFr(x: unknown, what: string): bigint {
  if (typeof x !== "bigint") refuse("CORE_DOMAIN", `${what} must be a bigint`);
  try {
    return assertCanonicalFr(x, what);
  } catch {
    return refuse(
      "CORE_DOMAIN",
      `${what} is not a canonical Fr; a value >= r is refused and never reduced`
    );
  }
}

function admitU64(x: bigint, what: string): bigint {
  if (x < 0n || x >= U64_LIMIT)
    refuse(
      "CORE_DOMAIN",
      `${what} is outside the u64 domain and is never wrapped`
    );
  return x;
}

function admitDigestHex(x: unknown, what: string): string {
  if (typeof x !== "string" || !HEX64.test(x))
    refuse("CORE_SHAPE", `${what} must be 64 lowercase hex characters`);
  return x;
}

function admitLabel(x: unknown, what: string): string {
  if (typeof x !== "string" || x.length === 0 || x.length > 128)
    refuse(
      "CORE_SHAPE",
      `${what} must be a non-empty string of at most 128 characters`
    );
  return x;
}

/** Recursive `Object.freeze`, the convention `lib/psr1/delivery.ts` already uses. */
function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== "object") return value;
  const names = Object.getOwnPropertyNames(value);
  for (let i = 0; i < names.length; i += 1)
    deepFreeze((value as Record<string, unknown>)[names[i]]);
  return Object.freeze(value);
}

// ── Canonical serialization ───────────────────────────────────────────────────
//
// BD-07 / SC-14. ONE canonical encoding, written by explicit construction rather
// than by a generic serializer: a fixed field order, canonical 64-char lowercase
// big-endian hex for every Fr, canonical lowercase hex for the sealed proof bytes,
// canonical decimal for each u64 endpoint and each proof coordinate, plain integers
// for counts, and an explicit schema version. NO TIMESTAMP, no float, no locale
// dependence and no lifecycle field appears anywhere inside it.
//
// INJECTIVE OVER THE ADMITTED DOMAIN. Every component has already passed admission,
// so each is a canonical fixed-form string or a bounded integer; the encoding is a
// concatenation of self-delimiting JSON values in a fixed order, and no two distinct
// admitted cores can produce the same text.

function frHex(x: bigint): string {
  return x.toString(16).padStart(64, "0");
}

/** JSON string literal for an already-admitted canonical token. */
function q(token: string): string {
  return JSON.stringify(token);
}

function frArrayJson(xs: readonly bigint[]): string {
  const parts: string[] = [];
  for (let i = 0; i < xs.length; i += 1) parts.push(q(frHex(xs[i])));
  return `[${parts.join(",")}]`;
}

function bytesHex(bytes: readonly number[]): string {
  return Buffer.from(bytes).toString("hex");
}

function relationJson(id: Psr1RelationIdentity): string {
  return (
    `{"b01":${q(frHex(id.b01))},` +
    `"b02":${q(frHex(id.b02))},` +
    `"circuitSourceHashSha256":${q(id.circuitSourceHashSha256)}}`
  );
}

function artifactJson(id: Psr1ArtifactIdentity): string {
  return (
    `{"r1csHashSha256":${q(id.r1csHashSha256)},` +
    `"wasmHashSha256":${q(id.wasmHashSha256)},` +
    `"provingKeyHashSha256":${q(id.provingKeyHashSha256)},` +
    `"verificationKeyHashSha256":${q(id.verificationKeyHashSha256)},` +
    `"witnessBuilderVersion":${q(id.witnessBuilderVersion)},` +
    `"manifestSchemaVersion":${q(id.manifestSchemaVersion)},` +
    `"snarkjsVersion":${q(id.snarkjsVersion)}}`
  );
}

/**
 * The proof, rendered from its CLOSED admitted shape.
 *
 * Only the five snarkjs Groth16 fields exist here, each a canonical decimal string,
 * so there is no generic-object path through which an `undefined`, a sparse hole, a
 * function, a symbol, a bigint, a non-finite number, an exotic object or a cycle
 * could reach the digest preimage.
 */
function proofJsonCanonical(proof: ZkProofJson): string {
  const a = proof.pi_a;
  const b = proof.pi_b;
  const c = proof.pi_c;
  return (
    `{"protocol":"groth16","curve":"bn128",` +
    `"pi_a":[${q(a[0])},${q(a[1])},${q(a[2])}],` +
    `"pi_b":[[${q(b[0][0])},${q(b[0][1])}],` +
    `[${q(b[1][0])},${q(b[1][1])}],` +
    `[${q(b[2][0])},${q(b[2][1])}]],` +
    `"pi_c":[${q(c[0])},${q(c[1])},${q(c[2])}]}`
  );
}

/**
 * The SEALED encoded triple, carried in its own right.
 *
 * It is derived from the coordinates above at construction, but it is recorded
 * rather than recomputed on every read: these are the exact bytes Policy-C
 * retransmission replays, and freezing them is what makes a later encoder change a
 * detectable refusal instead of a silently different transmission.
 */
function proofEncodedJson(encoded: EncodedGroth16Proof): string {
  return (
    `{"proofA":${q(bytesHex(encoded.proofA))},` +
    `"proofB":${q(bytesHex(encoded.proofB))},` +
    `"proofC":${q(bytesHex(encoded.proofC))}}`
  );
}

function descriptorPreimageJson(
  d: Omit<Psr1BoundMaterialDescriptor, "digestSha256">
): string {
  return (
    `{"kind":"PSR1_BOUND_MATERIAL_DESCRIPTOR",` +
    `"schemaVersion":${d.schemaVersion},` +
    `"leaves":${frArrayJson(d.leaves)},` +
    `"wLo":${q(d.wLo.toString(10))},` +
    `"wHi":${q(d.wHi.toString(10))},` +
    `"relation":${relationJson(d.relation)},` +
    `"b17":${q(frHex(d.b17))},` +
    `"b18":${q(frHex(d.b18))},` +
    `"ephemeralPublic":${q(frHex(d.ephemeralPublic))}}`
  );
}

/**
 * The descriptor's canonical bytes. Two descriptors are EQUAL exactly when these
 * bytes are equal: a total, pure comparison with no tolerance, no normalization pass
 * and no field-by-field special case (BD-08).
 */
export function serializePsr1BoundMaterialDescriptor(
  descriptor: Psr1BoundMaterialDescriptor
): Buffer {
  return Buffer.from(
    `{"descriptor":${descriptorPreimageJson(descriptor)},` +
      `"digestSha256":${q(descriptor.digestSha256)}}`,
    "utf8"
  );
}

function ciphertextsJson(slots: readonly (readonly bigint[] | null)[]): string {
  const parts: string[] = [];
  for (let o = 0; o < slots.length; o += 1) {
    const slot = slots[o];
    parts.push(slot === null ? "null" : frArrayJson(slot));
  }
  return `[${parts.join(",")}]`;
}

function corePreimageJson(
  core: Omit<Psr1SubmissionCore, "coreDigestSha256">
): string {
  return (
    `{"kind":"PSR1_SUBMISSION_CORE",` +
    `"schemaVersion":${core.schemaVersion},` +
    `"relation":${relationJson(core.relation)},` +
    `"artifact":${artifactJson(core.artifact)},` +
    `"ephemeralPublic":${q(frHex(core.ephemeralPublic))},` +
    `"nOutPos":${core.nOutPos},` +
    `"outputCommitments":${frArrayJson(core.outputCommitments)},` +
    `"payloadCommitments":${frArrayJson(core.payloadCommitments)},` +
    `"ciphertexts":${ciphertextsJson(core.ciphertexts)},` +
    `"wLo":${q(core.wLo.toString(10))},` +
    `"wHi":${q(core.wHi.toString(10))},` +
    `"leaves":${frArrayJson(core.leaves)},` +
    `"bind":${q(frHex(core.bind))},` +
    `"proof":${proofJsonCanonical(core.proof.proofJson)},` +
    `"proofEncoded":${proofEncodedJson(core.proof.encoded)},` +
    `"publicSignal":[${q(core.publicSignal.bindBeHex)}],` +
    `"boundDescriptor":${descriptorPreimageJson(core.boundDescriptor)},` +
    `"boundDescriptorDigestSha256":${q(core.boundDescriptor.digestSha256)}}`
  );
}

// ── Proof admission ───────────────────────────────────────────────────────────

function admitDecimalCoordinate(value: unknown, what: string): string {
  if (typeof value !== "string" || !DECIMAL.test(value))
    refuse("CORE_SHAPE", `${what} must be a non-empty decimal string`);
  // Canonical decimal: re-rendered from the parsed integer, so "007" and "7" become
  // one token and one proof can never carry two encodings.
  return decimalStringToBigIntStrict(value).toString(10);
}

function admitG1(value: unknown, what: string): [string, string, string] {
  const arr = admitDenseArray(value, 3, what);
  return [
    admitDecimalCoordinate(arr[0], `${what}[0]`),
    admitDecimalCoordinate(arr[1], `${what}[1]`),
    admitDecimalCoordinate(arr[2], `${what}[2]`),
  ];
}

function admitFp2(value: unknown, what: string): [string, string] {
  const arr = admitDenseArray(value, 2, what);
  return [
    admitDecimalCoordinate(arr[0], `${what}[0]`),
    admitDecimalCoordinate(arr[1], `${what}[1]`),
  ];
}

function admitG2(
  value: unknown,
  what: string
): [[string, string], [string, string], [string, string]] {
  const arr = admitDenseArray(value, 3, what);
  return [
    admitFp2(arr[0], `${what}[0]`),
    admitFp2(arr[1], `${what}[1]`),
    admitFp2(arr[2], `${what}[2]`),
  ];
}

/** Admit the closed snarkjs Groth16 proof shape and canonicalize its coordinates. */
function admitProofJson(value: unknown): ZkProofJson {
  const obj = admitClosedObject(
    value,
    ["protocol", "curve", "pi_a", "pi_b", "pi_c"],
    "proof"
  );
  if (obj.protocol !== "groth16")
    refuse("CORE_SHAPE", 'proof.protocol must be "groth16"');
  if (obj.curve !== "bn128")
    refuse("CORE_SHAPE", 'proof.curve must be "bn128"');
  return {
    pi_a: admitG1(obj.pi_a, "proof.pi_a"),
    pi_b: admitG2(obj.pi_b, "proof.pi_b"),
    pi_c: admitG1(obj.pi_c, "proof.pi_c"),
    protocol: "groth16",
    curve: "bn128",
  };
}

/**
 * Derive the encoded triple through the repository's SINGLE Groth16 proof encoder,
 * which independently re-validates the protocol, the curve, the affine `z`
 * coordinates, the decimal encoding and BN254 `Fq` membership.
 */
function deriveEncodedProof(proofJson: ZkProofJson): EncodedGroth16Proof {
  let encoded: EncodedGroth16Proof;
  try {
    encoded = encodeSnarkjsGroth16Proof(proofJson);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    refuse(
      "CORE_SHAPE",
      `the proof was refused by the canonical encoder: ${msg}`
    );
  }
  if (
    encoded.proofA.length !== PSR1_PROOF_A_BYTES ||
    encoded.proofB.length !== PSR1_PROOF_B_BYTES ||
    encoded.proofC.length !== PSR1_PROOF_C_BYTES
  )
    refuse(
      "CORE_SHAPE",
      `the derived proof encoding is not the ${PSR1_PROOF_A_BYTES} / ` +
        `${PSR1_PROOF_B_BYTES} / ${PSR1_PROOF_C_BYTES} byte triple (§30)`
    );
  return {
    proofA: encoded.proofA.slice(),
    proofB: encoded.proofB.slice(),
    proofC: encoded.proofC.slice(),
  };
}

// ── Leaf re-association ───────────────────────────────────────────────────────

/**
 * Re-associate the 27 physical leaves into the frozen BIND producer's input shape.
 *
 * THIS IS NOT A SECOND BIND IMPLEMENTATION. It computes nothing and folds nothing:
 * it reads each leaf at its declared symbol and hands the result to `psr1V1Bind`,
 * whose returned `orderedLeaves` are then required to equal the input element-wise.
 * A wrong association therefore fails loudly instead of producing a plausible digest.
 *
 * The three active counts are the `B06`, `B08` and `B14` leaves; `admitSlotShape`
 * inside the producer refuses a count outside its envelope, an interleaved pad, a
 * promoted `C_PAD` and a non-zero inactive `B12`.
 */
export function psr1V1BindInputFromPhysicalLeaves(
  leaves: readonly bigint[]
): Psr1V1BindInput {
  const countOf = (symbol: string, bound: number): number => {
    const raw = leafOf(leaves, symbol);
    if (raw < 0n || raw > BigInt(bound))
      refuse(
        "CORE_DOMAIN",
        `the ${symbol} leaf is outside its declared active-count envelope 0..${bound}`
      );
    return Number(raw);
  };

  return {
    b01: leafOf(leaves, "B01"),
    b02: leafOf(leaves, "B02"),
    b03: leafOf(leaves, "B03"),
    b04: leafOf(leaves, "B04"),
    nInActive: countOf("B06", PSR1_V1_N_IN),
    nOutPos: countOf("B08", PSR1_V1_N_OUT),
    b11: leafOf(leaves, "B11"),
    nDomainActive: countOf("B14", 1),
    b17: leafOf(leaves, "B17"),
    b18: leafOf(leaves, "B18"),
    wLo: leafOf(leaves, "B20w_lo"),
    wHi: leafOf(leaves, "B20w_hi"),
    b21: leafOf(leaves, "B21"),
    inputs: [
      {
        b05a: leafOf(leaves, "B05a#1"),
        b05b: leafOf(leaves, "B05b#1"),
        b07: leafOf(leaves, "B07#1"),
      },
      {
        b05a: leafOf(leaves, "B05a#2"),
        b05b: leafOf(leaves, "B05b#2"),
        b07: leafOf(leaves, "B07#2"),
      },
    ],
    outputs: [
      { b09: leafOf(leaves, "B09#1"), b12: leafOf(leaves, "B12#1") },
      { b09: leafOf(leaves, "B09#2"), b12: leafOf(leaves, "B12#2") },
    ],
    legs: [
      {
        b13a: leafOf(leaves, "B13a#1"),
        b13b: leafOf(leaves, "B13b#1"),
        b13c: leafOf(leaves, "B13c#1"),
        b16: leafOf(leaves, "B16#1"),
      },
    ],
  };
}

// ── The one semantic-leaf admission, shared by sealing and the descriptor ─────

/** Everything the frozen leaf vector determines, derived exactly once. */
interface AdmittedLeafSemantics {
  readonly leaves: readonly bigint[];
  readonly bind: bigint;
  readonly relation: Psr1RelationIdentity;
  readonly ephemeralPublic: bigint;
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly nOutPos: number;
  readonly outputCommitments: readonly bigint[];
  readonly payloadCommitments: readonly bigint[];
}

/**
 * Admit the 27 leaves, recompute `BIND` through the frozen producer, and read out
 * every value the leaf vector already determines.
 *
 * SEALING AND DESCRIPTOR CONSTRUCTION BOTH GO THROUGH HERE, so a proposed descriptor
 * built by the lifecycle for a TR-04 comparison is derived by exactly the same rules
 * as the sealed one. A second mapping would be a second truth.
 */
function admitLeafSemantics(
  rawLeaves: unknown,
  rawCircuitDigest: unknown,
  what: string
): AdmittedLeafSemantics {
  const dense = admitDenseArray(
    rawLeaves,
    PSR1_V1_BIND_PHYSICAL_FR_COUNT,
    `${what}.leaves`
  );
  const leaves: bigint[] = [];
  for (let i = 0; i < dense.length; i += 1)
    leaves.push(
      admitFr(
        dense[i],
        `${what}.leaves[${i}] (${PSR1_V1_BIND_PHYSICAL_LEAF_ORDER[i]})`
      )
    );

  const evaluation = psr1V1Bind(psr1V1BindInputFromPhysicalLeaves(leaves));
  if (evaluation.orderedLeaves.length !== leaves.length)
    refuse(
      "CORE_INCONSISTENT",
      "the BIND producer returned a different number of physical leaves"
    );
  for (let i = 0; i < leaves.length; i += 1)
    if (evaluation.orderedLeaves[i] !== leaves[i])
      refuse(
        "CORE_INCONSISTENT",
        `leaf re-association disagrees with the frozen producer at position ${i} ` +
          `(${PSR1_V1_BIND_PHYSICAL_LEAF_ORDER[i]})`
      );

  const b01 = leafOf(leaves, "B01");
  const b02 = leafOf(leaves, "B02");
  if (b01 !== PSR1_V1_B01_CONTRACT_ENCODING_VERSION)
    refuse(
      "CORE_INCONSISTENT",
      "the B01 leaf does not equal the frozen contract encoding version"
    );
  if (b02 !== PSR1_V1_B02_RELATION_ENCODING_VERSION)
    refuse(
      "CORE_INCONSISTENT",
      "the B02 leaf does not equal the frozen relation encoding version"
    );

  const wLo = admitU64(leafOf(leaves, "B20w_lo"), `${what} B20w_lo`);
  const wHi = admitU64(leafOf(leaves, "B20w_hi"), `${what} B20w_hi`);
  if (wLo > wHi)
    refuse(
      "CORE_DOMAIN",
      "the B20 window endpoints are ordered; w_lo must not exceed w_hi"
    );

  const outputCommitments: bigint[] = [];
  const payloadCommitments: bigint[] = [];
  for (let o = 1; o <= PSR1_V1_N_OUT; o += 1) {
    outputCommitments.push(leafOf(leaves, `B09#${o}`));
    payloadCommitments.push(leafOf(leaves, `B12#${o}`));
  }

  return {
    leaves,
    bind: evaluation.bind,
    relation: {
      b01,
      b02,
      circuitSourceHashSha256: admitDigestHex(
        rawCircuitDigest,
        `${what}.circuitSourceHashSha256`
      ),
    },
    ephemeralPublic: leafOf(leaves, "B11"),
    wLo,
    wHi,
    nOutPos: Number(leafOf(leaves, "B08")),
    outputCommitments,
    payloadCommitments,
  };
}

function buildBoundDescriptor(
  semantics: AdmittedLeafSemantics
): Psr1BoundMaterialDescriptor {
  const partial = {
    schemaVersion: PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION,
    leaves: semantics.leaves,
    wLo: semantics.wLo,
    wHi: semantics.wHi,
    relation: semantics.relation,
    b17: leafOf(semantics.leaves, "B17"),
    b18: leafOf(semantics.leaves, "B18"),
    ephemeralPublic: semantics.ephemeralPublic,
  };
  return deepFreeze({
    ...partial,
    digestSha256: sha256Hex(descriptorPreimageJson(partial)),
  });
}

/**
 * THE one F-14-owned way to build or admit a bound-material descriptor.
 *
 * The lifecycle calls this for its TR-04 comparison: it hands over the PROPOSED
 * submission's 27 leaves and the circuit digest, and receives a descriptor derived
 * by the same rules the sealed one was. It therefore never constructs a descriptor
 * by hand, never duplicates the leaf mapping, never trusts a caller-assembled
 * object — and never has to learn anything about B12 instruction serialization,
 * because nothing here is an instruction.
 *
 * `B17`, `B18`, `E`, the `B20` endpoints and `B01`/`B02` are READ OUT of the leaves
 * exactly as sealing reads them; none of them is accepted independently.
 */
export function psr1V1BoundMaterialDescriptor(input: {
  readonly leaves: readonly bigint[];
  readonly circuitSourceHashSha256: string;
}): Psr1BoundMaterialDescriptor {
  const raw = admitClosedObject(
    input,
    ["leaves", "circuitSourceHashSha256"],
    "descriptor"
  );
  return buildBoundDescriptor(
    admitLeafSemantics(raw.leaves, raw.circuitSourceHashSha256, "descriptor")
  );
}

// ── Construction ──────────────────────────────────────────────────────────────

/**
 * What the prover hands over at sealing time (PV-15).
 *
 * THE SCHEMA IS CLOSED AND ENFORCED. An undeclared key, a symbol key or an accessor
 * is refused, not ignored, so a caller cannot smuggle `e`, a shared secret, a
 * witness or an old core through an extra field and discover later that it was
 * silently dropped — or worse, retained.
 *
 * THERE IS NO ENCODED-PROOF INPUT. The triple is derived here from `proofJson` and
 * then sealed; accepting bytes from the caller would reintroduce the possibility of
 * a core holding two representations of different proofs.
 */
export interface Psr1SubmissionCoreInput {
  /** The 27 physical BIND leaves, in `PSR1_V1_BIND_PHYSICAL_LEAF_ORDER`. */
  readonly leaves: readonly bigint[];
  /** The six `c_{o,k}` per active output slot; `null` at an inactive slot. */
  readonly ciphertexts: readonly (readonly bigint[] | null)[];
  /** SHA-256 of the frozen circuit source. */
  readonly circuitSourceHashSha256: string;
  /** SC-02 artifact and package identity. */
  readonly artifact: Psr1ArtifactIdentity;
  /** The snarkjs `proof.json` object — the ONE authoritative proof representation. */
  readonly proofJson: unknown;
  /**
   * The `BIND` the witness builder computed, admitted as a CROSS-CHECK only. The
   * sealed value is always the one this module recomputes from the leaves; supplying
   * a disagreeing expectation is a refusal, never an override.
   */
  readonly expectedBind?: bigint;
}

const CORE_INPUT_KEYS: readonly string[] = Object.freeze([
  "leaves",
  "ciphertexts",
  "circuitSourceHashSha256",
  "artifact",
  "proofJson",
  "expectedBind",
]);

const ARTIFACT_KEYS: readonly string[] = Object.freeze([
  "r1csHashSha256",
  "wasmHashSha256",
  "provingKeyHashSha256",
  "verificationKeyHashSha256",
  "witnessBuilderVersion",
  "manifestSchemaVersion",
  "snarkjsVersion",
]);

function admitArtifactIdentity(value: unknown): Psr1ArtifactIdentity {
  const id = admitClosedObject(value, ARTIFACT_KEYS, "artifact");
  return {
    r1csHashSha256: admitDigestHex(
      id.r1csHashSha256,
      "artifact.r1csHashSha256"
    ),
    wasmHashSha256: admitDigestHex(
      id.wasmHashSha256,
      "artifact.wasmHashSha256"
    ),
    provingKeyHashSha256: admitDigestHex(
      id.provingKeyHashSha256,
      "artifact.provingKeyHashSha256"
    ),
    verificationKeyHashSha256: admitDigestHex(
      id.verificationKeyHashSha256,
      "artifact.verificationKeyHashSha256"
    ),
    witnessBuilderVersion: admitLabel(
      id.witnessBuilderVersion,
      "artifact.witnessBuilderVersion"
    ),
    manifestSchemaVersion: admitLabel(
      id.manifestSchemaVersion,
      "artifact.manifestSchemaVersion"
    ),
    snarkjsVersion: admitLabel(id.snarkjsVersion, "artifact.snarkjsVersion"),
  };
}

/** Admit the six `c_{o,k}` per slot and tie each active slot to its `B12#o` leaf. */
function admitCiphertexts(
  raw: unknown,
  semantics: AdmittedLeafSemantics
): (readonly bigint[] | null)[] {
  const slots = admitDenseArray(raw, PSR1_V1_N_OUT, "core.ciphertexts");
  const ciphertexts: (readonly bigint[] | null)[] = [];
  for (let o = 0; o < PSR1_V1_N_OUT; o += 1) {
    const slot = slots[o];
    if (o >= semantics.nOutPos) {
      if (slot !== null)
        refuse(
          "CORE_SHAPE",
          `core.ciphertexts[${o}] must be null at an inactive output slot`
        );
      if (semantics.outputCommitments[o] !== PSR1_V1_C_PAD)
        refuse(
          "CORE_INCONSISTENT",
          `the B09#${o + 1} leaf must be C_PAD at an inactive output slot`
        );
      if (semantics.payloadCommitments[o] !== PSR1_V1_B12_INACTIVE_VALUE)
        refuse(
          "CORE_INCONSISTENT",
          `the B12#${o + 1} leaf must be the literal zero at an inactive slot`
        );
      ciphertexts.push(null);
      continue;
    }
    const dense = admitDenseArray(
      slot,
      PSR1_CIPHERTEXT_COMPONENT_COUNT,
      `core.ciphertexts[${o}]`
    );
    const components: bigint[] = [];
    for (let k = 0; k < dense.length; k += 1)
      components.push(
        admitFr(
          dense[k],
          `core.ciphertexts[${o}][k=${PSR1_V1_DELIVERY_PAYLOAD_SELECTORS[k]}]`
        )
      );
    if (psr1V1B12(o + 1, components) !== semantics.payloadCommitments[o])
      refuse(
        "CORE_INCONSISTENT",
        `the sealed ciphertext components for output slot ${
          o + 1
        } do not fold to ` +
          `the B12#${o + 1} leaf under the frozen payload-commitment producer`
      );
    ciphertexts.push(components);
  }
  return ciphertexts;
}

/**
 * Seal one immutable core. THE LAST STEP BEFORE SECRET ERASURE (PV-15, §14.3).
 *
 * Sealing is atomic: the whole value is admitted and cross-checked, then deep-frozen
 * as one object. There is no supported operation, method, setter, builder, patch,
 * merge or serialization round trip that changes any part of it afterwards.
 */
export function sealPsr1SubmissionCore(
  input: Psr1SubmissionCoreInput
): Psr1SubmissionCore {
  const raw = admitClosedObject(input, CORE_INPUT_KEYS, "core");

  const semantics = admitLeafSemantics(
    raw.leaves,
    raw.circuitSourceHashSha256,
    "core"
  );

  if (raw.expectedBind !== undefined) {
    const expected = admitFr(raw.expectedBind, "core.expectedBind");
    if (expected !== semantics.bind)
      refuse(
        "CORE_INCONSISTENT",
        "the supplied BIND does not equal the BIND recomputed from the 27 leaves; " +
          "the recomputation is authoritative and a disagreement is never overridden"
      );
  }

  const proofJson = admitProofJson(raw.proofJson);
  const proof: Psr1SealedProof = {
    proofJson,
    encoded: deriveEncodedProof(proofJson),
  };

  const withoutDigest: Omit<Psr1SubmissionCore, "coreDigestSha256"> = {
    schemaVersion: PSR1_SUBMISSION_CORE_SCHEMA_VERSION,
    relation: semantics.relation,
    artifact: admitArtifactIdentity(raw.artifact),
    ephemeralPublic: semantics.ephemeralPublic,
    nOutPos: semantics.nOutPos,
    outputCommitments: semantics.outputCommitments,
    payloadCommitments: semantics.payloadCommitments,
    ciphertexts: admitCiphertexts(raw.ciphertexts, semantics),
    wLo: semantics.wLo,
    wHi: semantics.wHi,
    leaves: semantics.leaves,
    bind: semantics.bind,
    proof,
    publicSignal: psr1V1PublicInputVector(semantics.bind),
    boundDescriptor: buildBoundDescriptor(semantics),
  };

  return deepFreeze({
    ...withoutDigest,
    coreDigestSha256: sha256Hex(corePreimageJson(withoutDigest)),
  });
}

// ── Identity, serialization and equality ──────────────────────────────────────

/** SC-12 recomputed from the value itself, for an independent check. */
export function psr1SubmissionCoreDigest(core: Psr1SubmissionCore): string {
  const { coreDigestSha256, ...rest } = core;
  void coreDigestSha256;
  return sha256Hex(corePreimageJson(rest));
}

/** BD-08 — descriptor equality is byte equality of the canonical serialization. */
export function psr1BoundDescriptorsEqual(
  a: Psr1BoundMaterialDescriptor,
  b: Psr1BoundMaterialDescriptor
): boolean {
  return serializePsr1BoundMaterialDescriptor(a).equals(
    serializePsr1BoundMaterialDescriptor(b)
  );
}

/**
 * SC-14 — the core's one canonical transport/persistence encoding.
 *
 * The bytes carry the sealed input a core is rebuilt from — the leaves, the
 * ciphertexts, the circuit digest, the artifact identity and the one proof — PLUS
 * the sealed encoded triple and the recorded `coreDigestSha256`. Everything else in
 * the core is derived from those, so serializing it would create a second copy of a
 * value that already has one truth; the encoded triple is the deliberate exception,
 * because it is the byte identity retransmission must replay.
 */
export function serializePsr1SubmissionCore(core: Psr1SubmissionCore): Buffer {
  return Buffer.from(
    `{"kind":"PSR1_SUBMISSION_CORE_DOCUMENT",` +
      `"schemaVersion":${core.schemaVersion},` +
      `"leaves":${frArrayJson(core.leaves)},` +
      `"ciphertexts":${ciphertextsJson(core.ciphertexts)},` +
      `"circuitSourceHashSha256":${q(core.relation.circuitSourceHashSha256)},` +
      `"artifact":${artifactJson(core.artifact)},` +
      `"proofJson":${proofJsonCanonical(core.proof.proofJson)},` +
      `"proofEncoded":${proofEncodedJson(core.proof.encoded)},` +
      `"coreDigestSha256":${q(core.coreDigestSha256)}}`,
    "utf8"
  );
}

function admitSealedBytes(
  value: unknown,
  width: number,
  what: string
): number[] {
  if (
    typeof value !== "string" ||
    !new RegExp(`^[0-9a-f]{${width * 2}}$`).test(value)
  )
    refuse(
      "CORE_SHAPE",
      `${what} must be exactly ${width} bytes as lowercase hex`
    );
  return Array.from(Buffer.from(value, "hex"));
}

function sameBytes(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Re-admit a serialized core and authenticate it against its own recorded identity.
 *
 * The document is parsed, re-sealed through the SAME admission and recomputation
 * path — so `BIND`, the descriptor and every derived field are rebuilt rather than
 * trusted — and then three things must hold: the STORED encoded proof bytes must
 * equal the bytes independently re-derived from the stored canonical `proof.json`,
 * the recomputed digest must equal the recorded one, and the result must
 * re-serialize to the identical bytes.
 *
 * THE ENCODED-BYTES CHECK IS THE ONE THAT SURVIVES TIME. A persisted core outlives
 * the build that wrote it; if the shared encoder ever changes behaviour, this
 * refusal fires instead of a retransmission quietly carrying different bytes than
 * the attempt was sealed with.
 */
export function deserializePsr1SubmissionCore(
  bytes: Buffer | string
): Psr1SubmissionCore {
  const text = typeof bytes === "string" ? bytes : bytes.toString("utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    refuse("CORE_SHAPE", "the serialized core is not valid JSON");
  }
  const doc = admitClosedObject(
    parsed,
    [
      "kind",
      "schemaVersion",
      "leaves",
      "ciphertexts",
      "circuitSourceHashSha256",
      "artifact",
      "proofJson",
      "proofEncoded",
      "coreDigestSha256",
    ],
    "serialized core"
  );
  if (doc.kind !== "PSR1_SUBMISSION_CORE_DOCUMENT")
    refuse("CORE_SHAPE", "the serialized core carries the wrong document kind");
  if (doc.schemaVersion !== PSR1_SUBMISSION_CORE_SCHEMA_VERSION)
    refuse(
      "CORE_SHAPE",
      `the serialized core declares schema version ${String(
        doc.schemaVersion
      )}, ` +
        `and this build seals version ${PSR1_SUBMISSION_CORE_SCHEMA_VERSION}`
    );

  const hexLeaves = admitDenseArray(
    doc.leaves,
    PSR1_V1_BIND_PHYSICAL_FR_COUNT,
    "serialized core.leaves"
  );
  const leaves: bigint[] = [];
  for (let i = 0; i < hexLeaves.length; i += 1)
    leaves.push(
      BigInt(
        "0x" + admitDigestHex(hexLeaves[i], `serialized core.leaves[${i}]`)
      )
    );

  const rawSlots = admitDenseArray(
    doc.ciphertexts,
    PSR1_V1_N_OUT,
    "serialized core.ciphertexts"
  );
  const ciphertexts: (bigint[] | null)[] = [];
  for (let o = 0; o < rawSlots.length; o += 1) {
    const slot = rawSlots[o];
    if (slot === null) {
      ciphertexts.push(null);
      continue;
    }
    const hexes = admitDenseArray(
      slot,
      PSR1_CIPHERTEXT_COMPONENT_COUNT,
      `serialized core.ciphertexts[${o}]`
    );
    const components: bigint[] = [];
    for (let k = 0; k < hexes.length; k += 1)
      components.push(
        BigInt(
          "0x" +
            admitDigestHex(hexes[k], `serialized core.ciphertexts[${o}][${k}]`)
        )
      );
    ciphertexts.push(components);
  }

  const storedEncoded = admitClosedObject(
    doc.proofEncoded,
    ["proofA", "proofB", "proofC"],
    "serialized core.proofEncoded"
  );
  const storedA = admitSealedBytes(
    storedEncoded.proofA,
    PSR1_PROOF_A_BYTES,
    "serialized core.proofEncoded.proofA"
  );
  const storedB = admitSealedBytes(
    storedEncoded.proofB,
    PSR1_PROOF_B_BYTES,
    "serialized core.proofEncoded.proofB"
  );
  const storedC = admitSealedBytes(
    storedEncoded.proofC,
    PSR1_PROOF_C_BYTES,
    "serialized core.proofEncoded.proofC"
  );

  const core = sealPsr1SubmissionCore({
    leaves,
    ciphertexts,
    circuitSourceHashSha256: admitDigestHex(
      doc.circuitSourceHashSha256,
      "serialized core.circuitSourceHashSha256"
    ),
    artifact: admitArtifactIdentity(doc.artifact),
    proofJson: doc.proofJson,
  });

  if (
    !sameBytes(core.proof.encoded.proofA, storedA) ||
    !sameBytes(core.proof.encoded.proofB, storedB) ||
    !sameBytes(core.proof.encoded.proofC, storedC)
  )
    refuse(
      "CORE_DIGEST_MISMATCH",
      "the encoded proof bytes re-derived from the stored proof.json do not equal " +
        "the bytes this core was sealed with; the sealed bytes are the ones " +
        "retransmission replays, so this disagreement is refused rather than resolved"
    );

  if (
    core.coreDigestSha256 !==
    admitDigestHex(doc.coreDigestSha256, "serialized core.coreDigestSha256")
  )
    refuse(
      "CORE_DIGEST_MISMATCH",
      "the reopened core does not authenticate against its recorded digest"
    );

  if (!serializePsr1SubmissionCore(core).equals(Buffer.from(text, "utf8")))
    refuse(
      "CORE_DIGEST_MISMATCH",
      "the reopened core does not re-serialize to the bytes it was read from"
    );

  return core;
}
