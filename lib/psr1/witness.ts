// PSR-1 Lite V1 — B10 witness builder: the construction and admission layer.
//
// THE WITNESS BUILDER IMPLEMENTS NO SEMANTIC RELATION (WB-00).
//   It may not evaluate predicates, decide satisfiability, re-derive a leaf
//   commitment rule, or re-implement any B03..B09 semantics. Where it needs a
//   derived value it CALLS the frozen producer — `lib/psr1/{leaf,bind,delivery,
//   tree}.ts` — and a second implementation of any frozen rule inside this file
//   would be a contract violation. It is a CONFORMANCE TARGET, checked AGAINST the
//   B09 corpus and never the source of it; NEM §14.1 forbids the inversion in which
//   the witness builder becomes the de facto encoding authority.
//
//   IT DOES NOT DECIDE SATISFIABILITY EITHER. Nothing here calls the relation
//   evaluator, and nothing here enforces a relation PREDICATE. Building a witness
//   and judging one are different jobs: this module arranges the caller's intent
//   into the canonical witness language and emits it faithfully, and the relation —
//   in the evaluator under test, and in the circuit at proving time — is what
//   refuses a witness that does not satisfy it.
//
// THE CONSTRUCTOR OWNS `e`. THE CALLER DOES NOT SUPPLY IT.
//   `constructNewAttempt(intent)` obtains `e` INTERNALLY from `lib/psr1/rng.ts` and
//   exposes NO provider parameter, no seed, no reuse flag and no escape hatch. The
//   intent schema is CLOSED, so a key named `e`, `reuseE`, `oldE`, `retrySecret`,
//   `reuseWitnessRandomness` or any RNG-provider key is a `SCHEMA_UNKNOWN_KEY`
//   refusal rather than a silently ignored field (§14.1, RNG-13, RNG-16, WN-09).
//
//   THERE IS NO RETRANSMISSION MODE, no old-witness mutation mode and no rebuild
//   seeded from a cached core. Policy C keeps an old core around by design, which
//   makes "rebuild from the cached core" the tempting wrong shape; a rebuild takes
//   the INTENT and nothing else from the old attempt. Retransmission must not invoke
//   this module AT ALL — not in a fast path, not to revalidate, not to recompute
//   `BIND` for comparison (WB-API, PC-02, §34.5 RT-03).
//
// ONE TRUTH PER VALUE, HERE TOO.
//   `own` is DERIVED from the one owner secret, not supplied beside it. The output
//   lift `y_o` is DERIVED from the recipient's encoded `x` through the frozen
//   decoder. The 18 direction bits are DERIVED from the leaf index, exactly as
//   `reconstructRoot` derives them — that producer deliberately refuses to take
//   caller-supplied bits, so a witness whose stored bits disagreed with its index
//   could not smuggle a different path through it. `r_o` and `nk_o` come only from
//   the frozen delivery producer, because they are `D_o(7)` and `D_o(8)` and are
//   never sampled. `BIND` comes only from `psr1V1Bind`.
//
// SLOT ORDER IS ARRANGED, AND SAID SO OUT LOUD.
//   The relation requires the active input prefix to be in STRICTLY ASCENDING
//   nullifier order. This builder places the active slots in that order, exactly as
//   the accepted reference producer does and for the same stated reason. That is
//   canonical ARRANGEMENT of the caller's set, not a semantic decision: which
//   openings are spent is the caller's, the order they occupy is the encoding's.
//
// REJECT, NEVER REPAIR. Schema admission runs FIRST and arithmetic second, so a
// schema refusal is reported as a schema refusal and never as a semantic failure. An
// out-of-range `Fr` is refused, never reduced (WB-10, WB-11, WB-18). No value the
// caller supplies is silently substituted: where the relation constrains a value
// this module does not own, the value is emitted as given and the relation refuses
// it, rather than being quietly replaced by one that would pass.
//
// TWO REFUSAL TAXONOMIES, AND THE DIFFERENCE IS DELIBERATE.
//   `Psr1WitnessError` carries the CLOSED WB-20 set, and it is closed for the
//   refusals THIS MODULE raises: schema, width, sparsity, range and identity.
//   The frozen producers this module calls raise their OWN typed refusals —
//   `Psr1V1BindRefusal`, `Psr1V1TreeRefusal` and the delivery/leaf admission errors
//   — and those PROPAGATE UNCHANGED. Re-labelling them would destroy the refusal
//   identity the repository depends on: "no curve solution at this x" is not a
//   non-canonical `Fr`, and reporting it as one would be a false verdict about which
//   producer refused and why. A canonical `Fr` is not necessarily a valid encoded
//   recipient point, and that distinction is exactly what the decoder owns.
//   Every such message was checked to be VALUE-FREE: no producer refusal prints a
//   scalar, `nk`, `rNote`, `e` or any witness content, so propagation leaks nothing
//   (RNG-08, WB-20).
//
// THE RESULT IS TRANSIENT, AND IT HOLDS SECRETS.
//   The circom input JSON necessarily contains `sk` and `e`, because they are two of
//   the 135 private signals. That object is Stage-2 input and nothing else: it is
//   never persisted, never logged, never attached to a diagnostic, and never sealed
//   into the immutable core, whose closed schema has no field that could hold it
//   (SC-13, RNG-22, §32).
//
//   IT IS RETURNED DEEP-FROZEN. SC-00's immutability governs the CORE, not this
//   transient construction, and the contract does not legislate the constructed
//   attempt's mutability. Freezing is chosen because the witness input, the leaves
//   and the ciphertext evidence must not be able to drift apart between construction
//   and proving — a post-construction edit to one of them would make the proof and
//   the sealed evidence describe different transitions. F-14's closed admission
//   independently re-admits and re-derives everything it seals, so neither half
//   relies on the other.
//
// THE BUILDER CONFIRMS THE IDENTITY IT EMITS; IT DOES NOT MERELY RECORD IT.
//   WB-05: the circuit digest is CONFIRMED against the frozen source bytes before `e`
//   is sampled. Those bytes are read and hashed by F-04's `sha256OfFile`, the one
//   I/O owner for artifact digests — this module imports no `fs` and no `path` (NEM
//   PREMISE-3) — at F-04's repository-relative `PSR1_LITE_V1_CIRCUIT_SOURCE_PATH`,
//   anchored on THIS module's own location and on nothing a caller, the working
//   directory or the environment can choose. The observed digest is computed from
//   the bytes, never from the constant it is compared with.
//
//   WB-03 / WB-04: after construction, `B01` and `B02` are read back out of the
//   PRODUCED material — the 27 BIND leaves and the emitted circom cells — and compared
//   with the registry's own bindings, which `./constants` re-exports. They are not
//   compared with the values this module handed the BIND producer, because that would
//   be a constant compared with itself. Either mismatch is an IDENTITY_* refusal and
//   nothing is returned.
//
// PROVENANCE IS OBJECT IDENTITY, AND IT STAYS HERE.
//   Every attempt `build` RETURNS is remembered in a module-private `WeakSet`, after
//   every check above has passed. `psr1IsConstructedAttempt` answers membership and
//   is the only thing exported about it. A clone, a spread copy or a hand-assembled
//   object carrying every field of a genuine attempt is not a member, so F-03 can
//   refuse it before any proving work (PD-04). The set itself is never exported.

import {
  PSR1_V1_BIND_PHYSICAL_FR_COUNT,
  PSR1_V1_BIND_PHYSICAL_LEAF_ORDER,
  PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
  PSR1_V1_B02_RELATION_ENCODING_VERSION,
  PSR1_V1_B12_INACTIVE_VALUE,
  PSR1_V1_C_PAD,
  PSR1_V1_N_IN,
  PSR1_V1_PAD_NULLIFIER,
  Psr1V1BindInput,
  psr1V1B12,
  psr1V1Bind,
} from "./bind";
import {
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  PSR1_V1_N_OUT,
  PSR1_V1_TREE_DEPTH,
} from "./constants";
import {
  Psr1V1DeliveryPayload,
  psr1V1ConstructorDelivery,
  psr1V1DecodeE1,
  psr1V1DeliveryEphemeralPublic,
  psr1V1DeliveryOwnFromSecret,
} from "./delivery";
import { assertCanonicalFr } from "./fr";
import { computeLeafCommitment, deriveNullifierIdentity } from "./leaf";
import {
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256,
  sha256OfFile,
} from "./artifact_manifest";
import { PSR1_LITE_V1_PUBLIC_INPUT_NAME } from "./public_inputs";
import {
  Psr1FreshEphemeral,
  samplePsr1V1EphemeralScalar,
  samplePsr1V1FreshEphemeral,
} from "./rng";
import { reconstructRoot } from "./tree";

/**
 * The emitted input-JSON shape's version (§17.1).
 *
 * A SEMANTIC VERSION BUMPED BY HAND whenever the builder's emitted shape changes. It
 * is mechanical, not semantic: it identifies the producer, not the relation. The
 * manifest records it and the preflight asserts the two agree.
 */
export const PSR1_WITNESS_BUILDER_VERSION = "1.0.0";

/** The number of private signals B09 declares. Emitted exactly, never approximately. */
export const PSR1_PRIVATE_SIGNAL_COUNT = 135;

/** The circom main-component signal names, in declaration order. */
export const PSR1_CIRCOM_INPUT_KEYS: readonly string[] = Object.freeze([
  "BIND",
  "B01",
  "B02",
  "B03",
  "B04",
  "B06",
  "B05a",
  "B05b",
  "B07",
  "B08",
  "B09",
  "B12",
  "B11",
  "wLo",
  "wHi",
  "B21",
  "B14",
  "B13a",
  "B13b",
  "B13c",
  "B16",
  "B17",
  "B18",
  "inG0",
  "inTau",
  "inDelta",
  "inOwn",
  "inDom",
  "inRNote",
  "inNk",
  "inSiblings",
  "inDirections",
  "outG0",
  "outTau",
  "outDelta",
  "outOwn",
  "outY",
  "outDom",
  "sk",
  "e",
]);

// ── Refusals — the closed set this module raises (WB-20) ─────────────────────

export type Psr1WitnessRefusal =
  | "SCHEMA_UNKNOWN_KEY"
  | "SCHEMA_MISSING_CELL"
  | "SCHEMA_SPARSE_ARRAY"
  | "SCHEMA_WRONG_TYPE"
  | "SCHEMA_WRONG_WIDTH"
  | "RANGE_NOT_CANONICAL_FR"
  | "RANGE_NOT_U64"
  | "IDENTITY_CIRCUIT_DIGEST_MISMATCH"
  | "IDENTITY_VERSION_MISMATCH";

/**
 * A refusal that names its CLASS and the offending path, never a repaired value and
 * never a secret (WB-13, WB-20, RNG-08).
 */
export class Psr1WitnessError extends Error {
  readonly cause: Psr1WitnessRefusal;

  constructor(cause: Psr1WitnessRefusal, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1WitnessError";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1WitnessError.prototype);
  }
}

function refuse(cause: Psr1WitnessRefusal, detail: string): never {
  throw new Psr1WitnessError(cause, detail);
}

// ── Closed, snapshotting admission ────────────────────────────────────────────
//
// The same discipline the sealed core and the manifest apply, for the same reason:
// this entry point takes caller data, and validating an object then reading it again
// is a read-order hazard. Every structured value is inspected once through its
// descriptors and copied; the caller's object is never read again.

function admitClosedObject(
  value: unknown,
  allowed: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse(
      "SCHEMA_WRONG_TYPE",
      `${what} must be a plain object; an exotic or class prototype is refused`
    );

  const snapshot: Record<string, unknown> = Object.create(null);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "SCHEMA_UNKNOWN_KEY",
        `${what} carries a symbol-keyed property; the witness language is closed`
      );
    if (!allowed.includes(key as string))
      refuse(
        "SCHEMA_UNKNOWN_KEY",
        `${what}.${String(key)} is not a declared intent field; the witness ` +
          `language is closed, so a caller-supplied scalar, provider or previous ` +
          `attempt has nowhere to enter`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "SCHEMA_UNKNOWN_KEY",
        `${what}.${String(
          key
        )} must be an own data property; an accessor is refused`
      );
    snapshot[key as string] = descriptor.value;
  }
  return snapshot;
}

/**
 * A dense array, snapshotted. A HOLE IS A `SCHEMA_SPARSE_ARRAY` REFUSAL, checked per
 * index rather than by an iterator: `every`, `forEach` and `map` all SKIP holes, so
 * a length check plus any of them is exactly the defect B09's accepted HIGH-01
 * remediation fixed, and it must not reappear at the construction layer (WB-15).
 */
function admitDenseArray(
  value: unknown,
  width: number,
  what: string
): unknown[] {
  if (!Array.isArray(value))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be an array`);
  if (Object.getPrototypeOf(value) !== Array.prototype)
    refuse(
      "SCHEMA_WRONG_TYPE",
      `${what} must be a plain array; a subclassed or exotic array is refused`
    );
  if (value.length !== width)
    refuse(
      "SCHEMA_WRONG_WIDTH",
      `${what} must have exactly ${width} entries, got ${value.length}`
    );

  const snapshot: unknown[] = new Array(width);
  const seen: boolean[] = new Array(width).fill(false);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "SCHEMA_UNKNOWN_KEY",
        `${what} carries a symbol-keyed property beside its elements`
      );
    if (key === "length") continue;
    const index = Number(key);
    if (
      !Number.isSafeInteger(index) ||
      index < 0 ||
      index >= width ||
      (key as string) !== String(index)
    )
      refuse(
        "SCHEMA_UNKNOWN_KEY",
        `${what}.${String(
          key
        )} is not a canonical element index; a named property ` +
          `on an admitted array is refused rather than dropped`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "SCHEMA_UNKNOWN_KEY",
        `${what}[${index}] must be an own data property; an accessor is refused`
      );
    snapshot[index] = descriptor.value;
    seen[index] = true;
  }
  for (let i = 0; i < width; i += 1)
    if (!seen[i])
      refuse(
        "SCHEMA_SPARSE_ARRAY",
        `${what} has a hole at index ${i}; a declared-length array must be dense`
      );
  return snapshot;
}

/** An array whose length is bounded but not fixed, snapshotted the same way. */
function admitBoundedArray(
  value: unknown,
  maxWidth: number,
  what: string
): unknown[] {
  if (!Array.isArray(value))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be an array`);
  if (value.length > maxWidth)
    refuse(
      "SCHEMA_WRONG_WIDTH",
      `${what} may carry at most ${maxWidth} entries, got ${value.length}`
    );
  return admitDenseArray(value, value.length, what);
}

function admitFr(value: unknown, what: string): bigint {
  if (typeof value !== "bigint")
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a bigint field element`);
  try {
    return assertCanonicalFr(value, what);
  } catch {
    return refuse(
      "RANGE_NOT_CANONICAL_FR",
      `${what} is not a canonical Fr; a value >= r is refused and never reduced`
    );
  }
}

const U64_LIMIT = 1n << 64n;

function admitU64(value: unknown, what: string): bigint {
  if (typeof value !== "bigint")
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a bigint u64 value`);
  if (value < 0n || value >= U64_LIMIT)
    refuse(
      "RANGE_NOT_U64",
      `${what} is outside the u64 domain and is never wrapped`
    );
  return value;
}

function admitBoolean(value: unknown, what: string): boolean {
  if (typeof value !== "boolean")
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a boolean`);
  return value;
}

function admitLeafIndex(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a safe integer leaf index`);
  if (value < 0 || value >= 2 ** PSR1_V1_TREE_DEPTH)
    refuse(
      "RANGE_NOT_U64",
      `${what} is outside the depth-${PSR1_V1_TREE_DEPTH} tree's index domain`
    );
  return value;
}

// ── The intent (WB-01) ────────────────────────────────────────────────────────

/**
 * One consumed opening, as the caller holds it.
 *
 * `own` is ABSENT BY DESIGN: atom A5 is the owner's public encoding, and the
 * transition has exactly ONE owner secret, so `own` is derived from it rather than
 * supplied beside it. The 18 direction bits are absent for the same reason — they
 * are a function of `leafIndex`, and the frozen `reconstructRoot` derives them from
 * it precisely so that stored bits cannot disagree with the index.
 */
export interface Psr1ConsumedSlotIntent {
  /** Atom A0. */
  readonly g0: bigint;
  /** Atoms A1..A4, the two knots. */
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  /** Atom A6. */
  readonly dom: bigint;
  /** Atom A7 — the note randomness this opening was minted with. */
  readonly rNote: bigint;
  /** Atom A8 — the nullifier key this opening was minted with. */
  readonly nk: bigint;
  /** The commitment's position in the depth-18 tree. */
  readonly leafIndex: number;
  /** The 18 membership siblings, leaf to root. */
  readonly siblings: readonly bigint[];
  /** `B05a#i` — the shard identity this opening is proved against. */
  readonly shardId: bigint;
}

const CONSUMED_SLOT_KEYS: readonly string[] = Object.freeze([
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
  "dom",
  "rNote",
  "nk",
  "leafIndex",
  "siblings",
  "shardId",
]);

/**
 * One delivered output, as the caller intends it.
 *
 * `y` is ABSENT BY DESIGN: the recipient's lift is a function of the encoded `x`
 * through the frozen decoder, and carrying both would be two truths for one point.
 * `rNote` and `nk` are absent too — they are `D_o(7)` and `D_o(8)`, DERIVED, never
 * sampled, and any code that sampled them independently would contradict the frozen
 * delivery closure.
 */
export interface Psr1DeliveredSlotIntent {
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly dom: bigint;
  /** `P_o`'s encoded x-coordinate. The lift is decoded from it. */
  readonly recipientOwn: bigint;
}

const DELIVERED_SLOT_KEYS: readonly string[] = Object.freeze([
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
  "dom",
  "recipientOwn",
]);

/** The single domain leg's material. Its active count is `B14`. */
export interface Psr1DomainLegIntent {
  readonly active: boolean;
  /** `B13a#1`. */
  readonly legDomain: bigint;
  /** `B13b#1` — gross admission `A`. */
  readonly admitted: bigint;
  /** `B13c#1` — gross settlement `S_eff`. */
  readonly settled: bigint;
  /** `B16#1` — the interface identity. */
  readonly interfaceId: bigint;
}

const DOMAIN_LEG_KEYS: readonly string[] = Object.freeze([
  "active",
  "legDomain",
  "admitted",
  "settled",
  "interfaceId",
]);

/**
 * The authoritative transition inputs (WB-01).
 *
 * `e` IS NOT AN INPUT and no RNG provider is an input. `B01` and `B02` are not
 * inputs either: they are EMITTED from the frozen registry, never chosen (WB-03,
 * WB-04).
 */
export interface Psr1TransitionIntent {
  /** `B03`, `B04` — the frozen context leaves. */
  readonly b03: bigint;
  readonly b04: bigint;
  /**
   * The ONE owner spending secret.
   *
   * THE RELATION requires `sk = 0` exactly when `B06 = 0`, and requires a valid
   * group scalar otherwise. This builder does not enforce that predicate — WB-00
   * forbids it from evaluating one, and the WB-20 refusal set has no class for it —
   * so the supplied value is emitted faithfully and an intent that violates the rule
   * produces an UNSAT witness rather than a silently repaired one. With at least one
   * active input the value additionally passes through the frozen scalar gate in
   * `psr1V1DeliveryOwnFromSecret`, whose own refusal propagates.
   */
  readonly ownerSecret: bigint;
  /** The active consumed openings, at most `N_IN`. */
  readonly inputs: readonly Psr1ConsumedSlotIntent[];
  /** The positive delivered outputs, at most `N_OUT`. */
  readonly outputs: readonly Psr1DeliveredSlotIntent[];
  readonly domainLeg: Psr1DomainLegIntent;
  /** `B20` — the inclusive validity window. */
  readonly wLo: bigint;
  readonly wHi: bigint;
  /** `B21` — the destination shard. */
  readonly b21: bigint;
  /** `B17` / `B18` — opaque canonical `Fr` effect and account-set material. */
  readonly b17: bigint;
  readonly b18: bigint;
}

const INTENT_KEYS: readonly string[] = Object.freeze([
  "b03",
  "b04",
  "ownerSecret",
  "inputs",
  "outputs",
  "domainLeg",
  "wLo",
  "wHi",
  "b21",
  "b17",
  "b18",
]);

// ── The result ────────────────────────────────────────────────────────────────

/** The circom input JSON: every value a decimal string, as the calculator expects. */
export type Psr1CircomInput = Record<string, unknown>;

/**
 * One constructed attempt, ready for Stage 2.
 *
 * TRANSIENT. `circomInput` contains `sk` and `e` because they are private signals of
 * the relation. Consume it, generate the witness, and drop it: it is never persisted,
 * never logged and never sealed into a core.
 */
export interface Psr1ConstructedAttempt {
  /** Stage-2 input. Carries secrets; see above. */
  readonly circomInput: Psr1CircomInput;
  /** The 27 physical BIND leaves, in the frozen order — the core's single truth. */
  readonly leaves: readonly bigint[];
  /** `BIND`, as computed by the frozen producer. */
  readonly bind: bigint;
  /** `E = B11`. */
  readonly ephemeralPublic: bigint;
  /** The six `c_{o,k}` per active output slot; `null` at an inactive slot. */
  readonly ciphertexts: readonly (readonly bigint[] | null)[];
  /** The circuit identity this witness was built against. */
  readonly circuitSourceHashSha256: string;
  /** The builder that emitted it. */
  readonly witnessBuilderVersion: string;
}

// ── Construction ──────────────────────────────────────────────────────────────

function decimal(x: bigint): string {
  return x.toString(10);
}

function zeros(n: number): bigint[] {
  return new Array(n).fill(0n);
}

/** The 18 LSB-first direction bits of a leaf index, derived exactly as the tree does. */
function directionsOf(leafIndex: number): number[] {
  const bits: number[] = new Array(PSR1_V1_TREE_DEPTH);
  for (let h = 0; h < PSR1_V1_TREE_DEPTH; h += 1)
    bits[h] = (leafIndex >> h) & 1;
  return bits;
}

/**
 * Count the EXPANDED scalar cells of an emitted value.
 *
 * It walks the object graph the builder actually produced rather than consulting a
 * second table of nested widths — a layout table would be a second truth that could
 * agree with itself while disagreeing with the emission, which is precisely the
 * drift this guard exists to catch.
 *
 * A decimal string IS one signal cell; an array contributes the sum of its elements.
 * Arrays are walked by explicit numeric index and every index must be present, so
 * the count can never be quietly reduced by a hole the way a sparse-skipping
 * iterator would reduce it. Anything that is neither is refused rather than counted
 * as zero.
 */
function countScalarCells(value: unknown, path: string): number {
  if (typeof value === "string") {
    if (!/^[0-9]+$/.test(value))
      refuse(
        "SCHEMA_WRONG_TYPE",
        `${path} is not an emitted decimal-string signal cell`
      );
    return 1;
  }
  if (Array.isArray(value)) {
    let total = 0;
    for (let i = 0; i < value.length; i += 1) {
      if (!Object.prototype.hasOwnProperty.call(value, i))
        refuse(
          "SCHEMA_SPARSE_ARRAY",
          `${path}[${i}] is a hole in an emitted signal array`
        );
      total += countScalarCells(value[i], `${path}[${i}]`);
    }
    return total;
  }
  refuse(
    "SCHEMA_WRONG_TYPE",
    `${path} is neither a decimal-string signal cell nor an array of them`
  );
}

/** Recursive `Object.freeze`, the convention `lib/psr1/delivery.ts` already uses. */
function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== "object") return value;
  const names = Object.getOwnPropertyNames(value);
  for (let i = 0; i < names.length; i += 1)
    deepFreeze((value as Record<string, unknown>)[names[i]]);
  return Object.freeze(value);
}

interface AdmittedConsumedSlot {
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly dom: bigint;
  readonly rNote: bigint;
  readonly nk: bigint;
  readonly leafIndex: number;
  readonly siblings: readonly bigint[];
  readonly shardId: bigint;
}

interface BuiltConsumedSlot extends AdmittedConsumedSlot {
  readonly own: bigint;
  readonly commitment: bigint;
  readonly nullifier: bigint;
  readonly root: bigint;
}

function admitConsumedSlot(value: unknown, at: number): AdmittedConsumedSlot {
  const what = `intent.inputs[${at}]`;
  const raw = admitClosedObject(value, CONSUMED_SLOT_KEYS, what);
  for (let i = 0; i < CONSUMED_SLOT_KEYS.length; i += 1)
    if (!Object.prototype.hasOwnProperty.call(raw, CONSUMED_SLOT_KEYS[i]))
      refuse(
        "SCHEMA_MISSING_CELL",
        `${what}.${CONSUMED_SLOT_KEYS[i]} is required and has no default`
      );

  const siblingsRaw = admitDenseArray(
    raw.siblings,
    PSR1_V1_TREE_DEPTH,
    `${what}.siblings`
  );
  const siblings: bigint[] = [];
  for (let h = 0; h < siblingsRaw.length; h += 1)
    siblings.push(admitFr(siblingsRaw[h], `${what}.siblings[${h}]`));

  return {
    g0: admitU64(raw.g0, `${what}.g0`),
    tau1: admitU64(raw.tau1, `${what}.tau1`),
    delta1: admitU64(raw.delta1, `${what}.delta1`),
    tau2: admitU64(raw.tau2, `${what}.tau2`),
    delta2: admitU64(raw.delta2, `${what}.delta2`),
    dom: admitFr(raw.dom, `${what}.dom`),
    rNote: admitFr(raw.rNote, `${what}.rNote`),
    nk: admitFr(raw.nk, `${what}.nk`),
    leafIndex: admitLeafIndex(raw.leafIndex, `${what}.leafIndex`),
    siblings,
    shardId: admitFr(raw.shardId, `${what}.shardId`),
  };
}

interface AdmittedDeliveredSlot {
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly dom: bigint;
  readonly recipientOwn: bigint;
}

function admitDeliveredSlot(value: unknown, at: number): AdmittedDeliveredSlot {
  const what = `intent.outputs[${at}]`;
  const raw = admitClosedObject(value, DELIVERED_SLOT_KEYS, what);
  for (let i = 0; i < DELIVERED_SLOT_KEYS.length; i += 1)
    if (!Object.prototype.hasOwnProperty.call(raw, DELIVERED_SLOT_KEYS[i]))
      refuse(
        "SCHEMA_MISSING_CELL",
        `${what}.${DELIVERED_SLOT_KEYS[i]} is required and has no default`
      );
  return {
    g0: admitU64(raw.g0, `${what}.g0`),
    tau1: admitU64(raw.tau1, `${what}.tau1`),
    delta1: admitU64(raw.delta1, `${what}.delta1`),
    tau2: admitU64(raw.tau2, `${what}.tau2`),
    delta2: admitU64(raw.delta2, `${what}.delta2`),
    dom: admitFr(raw.dom, `${what}.dom`),
    recipientOwn: admitFr(raw.recipientOwn, `${what}.recipientOwn`),
  };
}

interface AdmittedIntent {
  readonly b03: bigint;
  readonly b04: bigint;
  readonly ownerSecret: bigint;
  readonly inputs: readonly AdmittedConsumedSlot[];
  readonly outputs: readonly AdmittedDeliveredSlot[];
  readonly domainLeg: {
    readonly active: boolean;
    readonly legDomain: bigint;
    readonly admitted: bigint;
    readonly settled: bigint;
    readonly interfaceId: bigint;
  };
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly b21: bigint;
  readonly b17: bigint;
  readonly b18: bigint;
}

/** Schema admission FIRST, arithmetic second (WB-10). */
function admitIntent(value: unknown): AdmittedIntent {
  const raw = admitClosedObject(value, INTENT_KEYS, "intent");
  for (let i = 0; i < INTENT_KEYS.length; i += 1)
    if (!Object.prototype.hasOwnProperty.call(raw, INTENT_KEYS[i]))
      refuse(
        "SCHEMA_MISSING_CELL",
        `intent.${INTENT_KEYS[i]} is required and has no default`
      );

  const inputsRaw = admitBoundedArray(
    raw.inputs,
    PSR1_V1_N_IN,
    "intent.inputs"
  );
  const inputs: AdmittedConsumedSlot[] = [];
  for (let i = 0; i < inputsRaw.length; i += 1)
    inputs.push(admitConsumedSlot(inputsRaw[i], i));

  const outputsRaw = admitBoundedArray(
    raw.outputs,
    PSR1_V1_N_OUT,
    "intent.outputs"
  );
  const outputs: AdmittedDeliveredSlot[] = [];
  for (let o = 0; o < outputsRaw.length; o += 1)
    outputs.push(admitDeliveredSlot(outputsRaw[o], o));

  const legRaw = admitClosedObject(
    raw.domainLeg,
    DOMAIN_LEG_KEYS,
    "intent.domainLeg"
  );
  for (let i = 0; i < DOMAIN_LEG_KEYS.length; i += 1)
    if (!Object.prototype.hasOwnProperty.call(legRaw, DOMAIN_LEG_KEYS[i]))
      refuse(
        "SCHEMA_MISSING_CELL",
        `intent.domainLeg.${DOMAIN_LEG_KEYS[i]} is required and has no default`
      );

  return {
    b03: admitFr(raw.b03, "intent.b03"),
    b04: admitFr(raw.b04, "intent.b04"),
    ownerSecret: admitFr(raw.ownerSecret, "intent.ownerSecret"),
    inputs,
    outputs,
    domainLeg: {
      active: admitBoolean(legRaw.active, "intent.domainLeg.active"),
      legDomain: admitFr(legRaw.legDomain, "intent.domainLeg.legDomain"),
      admitted: admitFr(legRaw.admitted, "intent.domainLeg.admitted"),
      settled: admitFr(legRaw.settled, "intent.domainLeg.settled"),
      interfaceId: admitFr(legRaw.interfaceId, "intent.domainLeg.interfaceId"),
    },
    wLo: admitU64(raw.wLo, "intent.wLo"),
    wHi: admitU64(raw.wHi, "intent.wHi"),
    b21: admitFr(raw.b21, "intent.b21"),
    b17: admitFr(raw.b17, "intent.b17"),
    b18: admitFr(raw.b18, "intent.b18"),
  };
}

// ── Identity confirmation (WB-03, WB-04, WB-05) ──────────────────────────────

/**
 * The frozen circuit source, located from this module: `lib/psr1/` is two levels
 * below the repository root that `PSR1_LITE_V1_CIRCUIT_SOURCE_PATH` is relative to.
 * There is exactly one candidate path and no search, fallback or override.
 */
const CIRCUIT_SOURCE_LOCATION = `${__dirname}/../../${PSR1_LITE_V1_CIRCUIT_SOURCE_PATH}`;

/**
 * WB-05 — "a builder that cannot confirm the digest REFUSES".
 *
 * The digest is OBSERVED from the source bytes by F-04's `sha256OfFile` and compared
 * with the accepted identity. A source that cannot be read is refused by F-04's own
 * typed refusal, which propagates unchanged, as every owner's refusal does here.
 */
function confirmCircuitSourceIdentity(): void {
  const observed = sha256OfFile(CIRCUIT_SOURCE_LOCATION);
  if (observed !== PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256)
    refuse(
      "IDENTITY_CIRCUIT_DIGEST_MISMATCH",
      `the circuit source at ${PSR1_LITE_V1_CIRCUIT_SOURCE_PATH} hashes to ${observed}, ` +
        `and the accepted circuit identity is ${PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256}; ` +
        `the builder does not emit a witness it cannot attribute to that circuit`
    );
}

/**
 * WB-03 / WB-04 — the version leaves the attempt actually CARRIES, read back from the
 * produced leaves and emitted cells, against the registry's bindings.
 */
function confirmVersionIdentity(
  leaves: readonly bigint[],
  circomInput: Psr1CircomInput
): void {
  const checks: readonly [string, unknown, bigint][] = [
    ["B01", circomInput.B01, ID_PSR1_CONTRACT_ENCODING_VERSION_V1],
    ["B02", circomInput.B02, ID_PSR1_RELATION_ENCODING_VERSION_V1],
  ];
  for (let i = 0; i < checks.length; i += 1) {
    const [symbol, cell, sealed] = checks[i];
    const leaf = leaves[PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.indexOf(symbol)];
    if (leaf !== sealed || cell !== decimal(sealed))
      refuse(
        "IDENTITY_VERSION_MISMATCH",
        `the constructed attempt carries ${symbol} leaf ${leaf} and cell ${cell}, ` +
          `and the sealed registry identity is ${sealed}`
      );
  }
}

// ── Construction provenance (PD-04) ───────────────────────────────────────────

/**
 * Every attempt `build` has returned in this process, by object identity.
 * Module-private: only `build` adds to it, and only after every check has passed.
 */
const CONSTRUCTED_ATTEMPTS = new WeakSet<object>();

/**
 * Whether `candidate` is an attempt this process's builder constructed — the very
 * object, not one equal to it. A clone, a spread copy, an object with copied fields
 * or a hand-assembled lookalike is not. F-03 asks this of the object its caller
 * handed it before any artifact or proving work.
 */
export function psr1IsConstructedAttempt(
  candidate: unknown
): candidate is Psr1ConstructedAttempt {
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    CONSTRUCTED_ATTEMPTS.has(candidate)
  );
}

/**
 * Build one attempt from an admitted intent and an already-sampled `e`.
 *
 * `e` reaches this function ONLY from `lib/psr1/rng.ts`, through the two exported
 * constructors below. It is not a parameter of any exported entry point.
 */
function build(
  intent: AdmittedIntent,
  e: bigint,
  ephemeralPublic: bigint
): Psr1ConstructedAttempt {
  const nInActive = intent.inputs.length;
  const nOutPos = intent.outputs.length;

  // ── consumed openings ─────────────────────────────────────────────────────
  // `own` is the ONE owner's public encoding, derived from the one secret. With no
  // active input there is no slot that carries it — every input slot is a pad whose
  // `inOwn` cell is the frozen zero — so it is not derived at all, and the owner
  // secret is neither consulted nor substituted here.
  const built: BuiltConsumedSlot[] = [];
  if (nInActive > 0) {
    const own = psr1V1DeliveryOwnFromSecret(intent.ownerSecret);
    for (let i = 0; i < nInActive; i += 1) {
      const slot = intent.inputs[i];
      const fold = computeLeafCommitment({
        g0: slot.g0,
        slots: [
          { tau: slot.tau1, delta: slot.delta1 },
          { tau: slot.tau2, delta: slot.delta2 },
        ],
        own,
        dom: slot.dom,
        r: slot.rNote,
        nk: slot.nk,
      });
      built.push({
        ...slot,
        own,
        commitment: fold.leafCommitment,
        nullifier: deriveNullifierIdentity({
          nk: slot.nk,
          leafCommitment: fold.leafCommitment,
        }),
        root: reconstructRoot(
          fold.leafCommitment,
          slot.leafIndex,
          slot.siblings
        ),
      });
    }
  }

  // Canonical ARRANGEMENT: the relation requires the active prefix in strictly
  // ascending nullifier order, so the active slots are placed in it.
  built.sort((x, y) =>
    x.nullifier < y.nullifier ? -1 : x.nullifier > y.nullifier ? 1 : 0
  );

  // ── delivered outputs ─────────────────────────────────────────────────────
  const bindContext = {
    b01: PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
    b02: PSR1_V1_B02_RELATION_ENCODING_VERSION,
    b03: intent.b03,
    b04: intent.b04,
  };

  const outputCommitments: bigint[] = [];
  const payloadCommitments: bigint[] = [];
  const ciphertexts: (readonly bigint[] | null)[] = [];
  const outLift: bigint[] = [];

  if (nOutPos > 0) {
    const slots = [];
    for (let o = 0; o < nOutPos; o += 1) {
      const out = intent.outputs[o];
      // The plaintext, in selector order 0,1,2,3,4,6. `k = 5` does not exist.
      const plaintext: Psr1V1DeliveryPayload = [
        out.g0,
        out.tau1,
        out.delta1,
        out.tau2,
        out.delta2,
        out.dom,
      ];
      slots.push({ outputSlot: o + 1, own: out.recipientOwn, plaintext });
    }
    const delivery = psr1V1ConstructorDelivery({
      transitionSecret: e,
      bind: bindContext,
      slots,
    });

    for (let o = 0; o < nOutPos; o += 1) {
      const out = intent.outputs[o];
      const d = delivery.slots[o];
      const fold = computeLeafCommitment({
        g0: out.g0,
        slots: [
          { tau: out.tau1, delta: out.delta1 },
          { tau: out.tau2, delta: out.delta2 },
        ],
        own: out.recipientOwn,
        dom: out.dom,
        r: d.r,
        nk: d.nk,
      });
      outputCommitments.push(fold.leafCommitment);
      payloadCommitments.push(psr1V1B12(o + 1, d.payload));
      ciphertexts.push(d.payload.slice());
      outLift.push(psr1V1DecodeE1(out.recipientOwn).y);
    }
  }

  // Inactive output slots carry the frozen pads, emitted from the registry.
  for (let o = nOutPos; o < PSR1_V1_N_OUT; o += 1) {
    outputCommitments.push(PSR1_V1_C_PAD);
    payloadCommitments.push(PSR1_V1_B12_INACTIVE_VALUE);
    ciphertexts.push(null);
    outLift.push(0n);
  }

  // ── the statement ─────────────────────────────────────────────────────────
  const leg = intent.domainLeg;
  const bindInputs = [];
  for (let i = 0; i < PSR1_V1_N_IN; i += 1)
    bindInputs.push(
      i < nInActive
        ? {
            b05a: built[i].shardId,
            b05b: built[i].root,
            b07: built[i].nullifier,
          }
        : { b05a: 0n, b05b: 0n, b07: PSR1_V1_PAD_NULLIFIER }
    );
  const bindOutputs = [];
  for (let o = 0; o < PSR1_V1_N_OUT; o += 1)
    bindOutputs.push({ b09: outputCommitments[o], b12: payloadCommitments[o] });

  const bindInput: Psr1V1BindInput = {
    b01: bindContext.b01,
    b02: bindContext.b02,
    b03: intent.b03,
    b04: intent.b04,
    nInActive,
    nOutPos,
    b11: ephemeralPublic,
    nDomainActive: leg.active ? 1 : 0,
    b17: intent.b17,
    b18: intent.b18,
    wLo: intent.wLo,
    wHi: intent.wHi,
    b21: intent.b21,
    inputs: bindInputs,
    outputs: bindOutputs,
    legs: [
      {
        b13a: leg.legDomain,
        b13b: leg.admitted,
        b13c: leg.settled,
        b16: leg.interfaceId,
      },
    ],
  };

  const evaluation = psr1V1Bind(bindInput);
  const leaves = evaluation.orderedLeaves;
  if (leaves.length !== PSR1_V1_BIND_PHYSICAL_FR_COUNT)
    refuse(
      "SCHEMA_WRONG_WIDTH",
      `the BIND producer assembled ${leaves.length} physical leaves, expected ` +
        `${PSR1_V1_BIND_PHYSICAL_FR_COUNT}`
    );

  // ── the circom input ──────────────────────────────────────────────────────
  const inG0: string[] = [];
  const inTau: string[][] = [];
  const inDelta: string[][] = [];
  const inOwn: string[] = [];
  const inDom: string[] = [];
  const inRNote: string[] = [];
  const inNk: string[] = [];
  const inSiblings: string[][] = [];
  const inDirections: string[][] = [];

  for (let i = 0; i < PSR1_V1_N_IN; i += 1) {
    const slot = i < nInActive ? built[i] : null;
    inG0.push(decimal(slot ? slot.g0 : 0n));
    inTau.push([
      decimal(slot ? slot.tau1 : 0n),
      decimal(slot ? slot.tau2 : 0n),
    ]);
    inDelta.push([
      decimal(slot ? slot.delta1 : 0n),
      decimal(slot ? slot.delta2 : 0n),
    ]);
    inOwn.push(decimal(slot ? slot.own : 0n));
    inDom.push(decimal(slot ? slot.dom : 0n));
    inRNote.push(decimal(slot ? slot.rNote : 0n));
    inNk.push(decimal(slot ? slot.nk : 0n));
    const siblings = slot ? slot.siblings : zeros(PSR1_V1_TREE_DEPTH);
    const sibStrings: string[] = [];
    for (let h = 0; h < siblings.length; h += 1)
      sibStrings.push(decimal(siblings[h]));
    inSiblings.push(sibStrings);
    const bits = slot
      ? directionsOf(slot.leafIndex)
      : new Array(PSR1_V1_TREE_DEPTH).fill(0);
    const bitStrings: string[] = [];
    for (let h = 0; h < bits.length; h += 1)
      bitStrings.push(decimal(BigInt(bits[h])));
    inDirections.push(bitStrings);
  }

  const outG0: string[] = [];
  const outTau: string[][] = [];
  const outDelta: string[][] = [];
  const outOwn: string[] = [];
  const outY: string[] = [];
  const outDom: string[] = [];

  for (let o = 0; o < PSR1_V1_N_OUT; o += 1) {
    const slot = o < nOutPos ? intent.outputs[o] : null;
    outG0.push(decimal(slot ? slot.g0 : 0n));
    outTau.push([
      decimal(slot ? slot.tau1 : 0n),
      decimal(slot ? slot.tau2 : 0n),
    ]);
    outDelta.push([
      decimal(slot ? slot.delta1 : 0n),
      decimal(slot ? slot.delta2 : 0n),
    ]);
    outOwn.push(decimal(slot ? slot.recipientOwn : 0n));
    outY.push(decimal(slot ? outLift[o] : 0n));
    outDom.push(decimal(slot ? slot.dom : 0n));
  }

  const leafAt = (symbol: string): string =>
    decimal(leaves[PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.indexOf(symbol)]);

  const circomInput: Psr1CircomInput = {
    BIND: decimal(evaluation.bind),
    B01: leafAt("B01"),
    B02: leafAt("B02"),
    B03: leafAt("B03"),
    B04: leafAt("B04"),
    B06: leafAt("B06"),
    B05a: [leafAt("B05a#1"), leafAt("B05a#2")],
    B05b: [leafAt("B05b#1"), leafAt("B05b#2")],
    B07: [leafAt("B07#1"), leafAt("B07#2")],
    B08: leafAt("B08"),
    B09: [leafAt("B09#1"), leafAt("B09#2")],
    B12: [leafAt("B12#1"), leafAt("B12#2")],
    B11: leafAt("B11"),
    wLo: leafAt("B20w_lo"),
    wHi: leafAt("B20w_hi"),
    B21: leafAt("B21"),
    B14: leafAt("B14"),
    B13a: leafAt("B13a#1"),
    B13b: leafAt("B13b#1"),
    B13c: leafAt("B13c#1"),
    B16: leafAt("B16#1"),
    B17: leafAt("B17"),
    B18: leafAt("B18"),
    inG0,
    inTau,
    inDelta,
    inOwn,
    inDom,
    inRNote,
    inNk,
    inSiblings,
    inDirections,
    outG0,
    outTau,
    outDelta,
    outOwn,
    outY,
    outDom,
    sk: decimal(intent.ownerSecret),
    e: decimal(e),
  };

  // The emitted key set is exactly the declared signal set: no undeclared cell is
  // emitted, and no declared cell is omitted (WB-07).
  const emitted = Object.keys(circomInput);
  if (emitted.length !== PSR1_CIRCOM_INPUT_KEYS.length)
    refuse(
      "SCHEMA_WRONG_WIDTH",
      `the emitted input carries ${emitted.length} keys, expected ` +
        `${PSR1_CIRCOM_INPUT_KEYS.length}`
    );
  for (let i = 0; i < PSR1_CIRCOM_INPUT_KEYS.length; i += 1)
    if (
      !Object.prototype.hasOwnProperty.call(
        circomInput,
        PSR1_CIRCOM_INPUT_KEYS[i]
      )
    )
      refuse(
        "SCHEMA_MISSING_CELL",
        `the emitted input is missing the declared signal ` +
          `${PSR1_CIRCOM_INPUT_KEYS[i]}`
      );

  // WB-07 drift guard: the EXPANDED private cell count, measured on the emission.
  //
  // The key check above proves the declared key SET is exactly right; it proves
  // nothing about the nested widths those keys expand to, and a wrong width inside
  // `inSiblings` or `outTau` would pass it untouched. This counts the scalar cells
  // the builder actually emitted and requires exactly the 135 private signals B09
  // declares.
  //
  // The sole public signal is excluded BY KEY IDENTITY, taken from the single
  // declared public-input name — not by subtracting one from a total, which would
  // be an unexplained literal that happened to work.
  let privateCells = 0;
  for (let i = 0; i < PSR1_CIRCOM_INPUT_KEYS.length; i += 1) {
    const key = PSR1_CIRCOM_INPUT_KEYS[i];
    if (key === PSR1_LITE_V1_PUBLIC_INPUT_NAME) continue;
    privateCells += countScalarCells(circomInput[key], key);
  }
  if (privateCells !== PSR1_PRIVATE_SIGNAL_COUNT)
    refuse(
      "SCHEMA_WRONG_WIDTH",
      `the emitted input expands to ${privateCells} private signal cells, expected ` +
        `${PSR1_PRIVATE_SIGNAL_COUNT}`
    );

  // WB-03 / WB-04, on what was actually produced, before anything is returned.
  confirmVersionIdentity(leaves, circomInput);

  const attempt = deepFreeze({
    circomInput,
    leaves,
    bind: evaluation.bind,
    ephemeralPublic,
    ciphertexts,
    circuitSourceHashSha256: PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256,
    witnessBuilderVersion: PSR1_WITNESS_BUILDER_VERSION,
  }) as Psr1ConstructedAttempt;
  CONSTRUCTED_ATTEMPTS.add(attempt);
  return attempt;
}

/**
 * WB-API — THE construction entry point.
 *
 * `intent` is the whole input. There is no provider parameter, no seed, no `e`, no
 * reuse flag and no previous attempt: the constructor samples `e` itself from the
 * single entropy seam, and every forbidden key is refused by the closed schema
 * rather than ignored.
 */
export function constructNewAttempt(
  intent: Psr1TransitionIntent
): Psr1ConstructedAttempt {
  const admitted = admitIntent(intent);
  confirmCircuitSourceIdentity();
  const e = samplePsr1V1EphemeralScalar();
  return build(admitted, e, psr1V1DeliveryEphemeralPublic(e).value);
}

/**
 * TID-collision recovery construction (§22 TC-03, §9.10.4).
 *
 * Samples a fresh `e` through the same seam, derives `E_candidate` through the
 * frozen delivery producer, and requires `E_candidate != collidedE` under the
 * bounded resample rule before any construction happens. The guard is retained as
 * defence in depth against an RNG or cached-state failure returning the same scalar
 * — NOT against a complementary-scalar alias, which cannot collapse `E` in the
 * twisted Edwards coordinate this relation binds.
 *
 * `collidedE` is the PUBLIC observed value. No old secret scalar is accepted here.
 */
export function constructRebuildAfterTidCollision(
  intent: Psr1TransitionIntent,
  collidedE: bigint
): Psr1ConstructedAttempt {
  const admitted = admitIntent(intent);
  confirmCircuitSourceIdentity();
  const fresh: Psr1FreshEphemeral = samplePsr1V1FreshEphemeral(collidedE);
  return build(admitted, fresh.e, fresh.ephemeralPublic);
}
