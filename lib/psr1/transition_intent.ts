// PSR-1 Lite V1 — B13 transition intent, domain-1 effect material and the program-side
// BIND recomputation.
//
// Three jobs, all pure:
//
//   1. domain-1 effect material — B16, B18 over the declared accounts, B17 over the
//      amounts, and the domain-leg intent — exactly as the writer recomputes them
//      (B12 contract §11);
//   2. the assembly of a complete `Psr1TransitionIntent` for any supported shape, ready
//      for the existing `constructNewAttempt`. This module never samples `e`, never
//      constructs and never proves;
//   3. the PROGRAM-SIDE statement: the 27 leaves and BIND recomputed from the instruction
//      arguments and the values the program reads from accounts (`psr1_assemble`, B12 N-03),
//      so a client detects a context mismatch before it signs.
//
// THE FOURTH REVIEWED BIND CONSUMER. This module takes exactly ten symbols from ./bind
// (T-20): the two version identities, the three slot pads, the input type and the four
// producers. It declares no copy of the physical leaf-order table and no second fold: the
// leaves it compares are the frozen producer's `orderedLeaves`.
//
// REJECT, NEVER REPAIR. Every input object is a CLOSED, snapshotted schema; an unknown key,
// a missing key, a wrong type (a malformed key object included), an out-of-range shape or
// count, a presence mismatch or an owner-secret mismatch is refused with a typed,
// value-free cause. The frozen producers' own refusals (BIND, delivery, delivery-backend
// initialization) propagate unchanged, as in the witness builder.

import { createHash } from "crypto";

import {
  PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
  PSR1_V1_B02_RELATION_ENCODING_VERSION,
  PSR1_V1_B12_INACTIVE_VALUE,
  PSR1_V1_C_PAD,
  PSR1_V1_PAD_NULLIFIER,
  Psr1V1BindInput,
  psr1V1B12,
  psr1V1B17,
  psr1V1B18,
  psr1V1Bind,
} from "./bind";
import { isCanonicalFr, frFromU64, frFromBytes32BE } from "./fr";
import {
  PSR1_V1_NATIVE_SOL_DOMAIN_ID,
  Psr1DeploymentRefusal,
  Psr1V1Deployment,
  psr1V1Deployment,
  psr1V1KeyHalves,
} from "./deployment";
import { psr1V1DeliveryOwnFromSecret } from "./delivery";
import type {
  Psr1ConsumedSlotIntent,
  Psr1DeliveredSlotIntent,
  Psr1DomainLegIntent,
  Psr1TransitionIntent,
} from "./witness";
import type { Psr1SubmissionCore } from "./submission_core";
import type { Psr1V1TransitionArgs } from "./instruction";
import type {
  Psr1V1DecodedFrontier,
  Psr1V1DecodedRegistration,
} from "./accounts";
import type { Psr1V1RecoveredOpening } from "./recipient";
import type { PublicKey } from "@solana/web3.js";

/** The ASCII domain of B16 for domain 1 (62 bytes). */
export const PSR1_V1_B16_DOMAIN =
  "cirrus:psr1-lite-v1:b16:native-sol-lamport-direct-interface:v1";

const U64_LIMIT = 1n << 64n;
const N_IN_MAX = 2;
const N_OUT_MAX = 2;
const TREE_LEVELS = 18;
const TREE_INDEX_LIMIT = 2 ** TREE_LEVELS;
const RING_LEN = 32;
const PAYLOAD_COMPONENTS = 6;
const KEY_BYTES = 32;
const PHYSICAL_LEAVES = 27;
const ZERO_KEY = new Uint8Array(KEY_BYTES);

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

export type Psr1TransitionIntentRefusalCause =
  | "SCHEMA_UNKNOWN_KEY"
  | "SCHEMA_MISSING_KEY"
  | "SCHEMA_WRONG_TYPE"
  | "SHAPE_OUT_OF_RANGE"
  | "EFFECT_PRESENCE"
  | "OWNER_SECRET_MISMATCH"
  | "ROOT_INDEX_OUT_OF_RANGE"
  | "ROOT_NOT_RETAINED"
  | "PRESUBMISSION_BIND_MISMATCH";

export class Psr1TransitionIntentRefusal extends Error {
  readonly cause: Psr1TransitionIntentRefusalCause;
  /** For `PRESUBMISSION_BIND_MISMATCH`: the first differing physical leaf index. */
  readonly leafIndex: number | null;

  constructor(
    cause: Psr1TransitionIntentRefusalCause,
    detail: string,
    leafIndex: number | null = null
  ) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1TransitionIntentRefusal";
    this.cause = cause;
    this.leafIndex = leafIndex;
    Object.setPrototypeOf(this, Psr1TransitionIntentRefusal.prototype);
  }
}

function refuse(
  cause: Psr1TransitionIntentRefusalCause,
  detail: string
): never {
  throw new Psr1TransitionIntentRefusal(cause, detail);
}

// ── Closed, snapshotting admission ────────────────────────────────────────────

/**
 * A closed plain object, inspected once through its own property descriptors. A
 * symbol key, an accessor or an undeclared key is SCHEMA_UNKNOWN_KEY; a declared key that
 * is absent is SCHEMA_MISSING_KEY. The caller's object is never read again.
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

/** A dense array, read once per index; longer than `max` is SHAPE_OUT_OF_RANGE. */
function admitArray(v: unknown, max: number, what: string): unknown[] {
  if (!Array.isArray(v))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be an array`);
  if (v.length > max)
    refuse("SHAPE_OUT_OF_RANGE", `${what} carries more than ${max} entries`);
  const out: unknown[] = [];
  for (let i = 0; i < v.length; i += 1) {
    if (!Object.prototype.hasOwnProperty.call(v, i))
      refuse("SCHEMA_WRONG_TYPE", `${what} has a hole at index ${i}`);
    out.push(v[i]);
  }
  return out;
}

function admitFr(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || !isCanonicalFr(v))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a canonical Fr`);
  return v;
}

function admitU64(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v >= U64_LIMIT)
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a u64`);
  return frFromU64(v);
}

function admitShardId(v: unknown, what: string): bigint {
  const id = admitU64(v, what);
  if (id === 0n) refuse("SCHEMA_WRONG_TYPE", `${what} must be a nonzero shard`);
  return id;
}

function admitKeyBytes(v: unknown, what: string): Uint8Array {
  if (!(v instanceof Uint8Array) || v.length !== KEY_BYTES)
    refuse("SCHEMA_WRONG_TYPE", `${what} must be a 32-byte key`);
  return Uint8Array.from(v);
}

/**
 * A public-key VALUE: an object whose `toBytes()` returns exactly 32 bytes. Inside one
 * narrow guard the `toBytes` property is read once, checked to be callable and invoked
 * once with the object as its receiver, and the returned bytes are validated and copied —
 * their length read through the intrinsic typed-array getter, the bytes by index. Whatever
 * any step does — a throwing accessor or method, a non-function, anything but 32 bytes —
 * the field is refused as SCHEMA_WRONG_TYPE, with a value-free message, before any address
 * is derived or compared. Returns the copied bytes for comparison.
 */
function admitPublicKey(v: unknown, what: string): Uint8Array {
  let bytes: Uint8Array | null = null;
  if (v !== null && typeof v === "object") {
    try {
      const toBytes: unknown = (v as { toBytes?: unknown }).toBytes;
      if (typeof toBytes === "function") {
        const returned: unknown = Reflect.apply(toBytes, v, []);
        if (
          returned instanceof Uint8Array &&
          TYPED_ARRAY_LENGTH !== undefined &&
          TYPED_ARRAY_LENGTH.call(returned) === KEY_BYTES
        ) {
          const copy = new Uint8Array(KEY_BYTES);
          for (let i = 0; i < KEY_BYTES; i += 1) copy[i] = returned[i];
          bytes = copy;
        }
      }
    } catch {
      bytes = null;
    }
  }
  if (bytes === null)
    refuse("SCHEMA_WRONG_TYPE", `${what} is not a 32-byte public key`);
  return bytes;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.from(a).equals(Buffer.from(b));
}

/**
 * The deployment object, authenticated by re-deriving it from its own program id: a
 * deployment whose config, B03 or registration was not derived from that id is refused.
 * Every key field is admitted as a 32-byte public key first; a program id the deployment
 * module does not accept as a key is the same SCHEMA_WRONG_TYPE refusal.
 */
function admitDeployment(v: unknown, what: string): Psr1V1Deployment {
  const d = admitClosed(
    v,
    ["programId", "configAddress", "b03", "registrationAddress"],
    what
  );
  admitPublicKey(d.programId, `${what}.programId`);
  const config = admitPublicKey(d.configAddress, `${what}.configAddress`);
  const registration = admitPublicKey(
    d.registrationAddress,
    `${what}.registrationAddress`
  );
  const b03 = admitFr(d.b03, `${what}.b03`);
  let derived: Psr1V1Deployment;
  try {
    derived = psr1V1Deployment(d.programId as PublicKey);
  } catch (e: unknown) {
    if (e instanceof Psr1DeploymentRefusal && e.cause === "KEY_LENGTH")
      refuse("SCHEMA_WRONG_TYPE", `${what}.programId is not a public key`);
    throw e;
  }
  if (
    b03 !== derived.b03 ||
    !sameBytes(config, derived.configAddress.toBytes()) ||
    !sameBytes(registration, derived.registrationAddress.toBytes())
  )
    refuse("SCHEMA_WRONG_TYPE", `${what} is not the deployment of its program`);
  return derived;
}

// ── B16 and the effect material ───────────────────────────────────────────────

/** `B16 = SHA-256(ASCII(B16_DOMAIN))` with byte 0 masked by `0x1f`. */
export function psr1V1Domain1InterfaceIdentity(): bigint {
  const digest = createHash("sha256")
    .update(Buffer.from(PSR1_V1_B16_DOMAIN, "ascii"))
    .digest();
  digest[0] &= 0x1f;
  return frFromBytes32BE(digest);
}

export interface Psr1V1EffectPlan {
  /** `A > 0`, funded by `depositor`. */
  readonly admit: null | {
    readonly lamports: bigint;
    readonly depositor: Uint8Array;
  };
  /** `S > 0`, credited to `recipient`. */
  readonly settle: null | {
    readonly lamports: bigint;
    readonly recipient: Uint8Array;
  };
}

export interface Psr1V1EffectMaterial {
  readonly active: boolean;
  /** The `B16#1` leaf: B16 when active, 0 when inactive. */
  readonly b16: bigint;
  readonly b17: bigint;
  readonly b18: bigint;
  readonly legIntent: Psr1DomainLegIntent;
  /** `[reserve, depositor | zero, recipient | zero]` when active, `[]` when inactive. */
  readonly declaredAccounts: readonly Uint8Array[];
}

interface AdmittedPlan {
  readonly admit: {
    readonly lamports: bigint;
    readonly key: Uint8Array;
  } | null;
  readonly settle: {
    readonly lamports: bigint;
    readonly key: Uint8Array;
  } | null;
}

function admitAmount(v: unknown, what: string): bigint {
  const amount = admitU64(v, what);
  if (amount === 0n)
    refuse(
      "EFFECT_PRESENCE",
      `${what} must be positive when the leg is present`
    );
  return amount;
}

function admitPlan(v: unknown): AdmittedPlan {
  const plan = admitClosed(v, ["admit", "settle"], "effect");
  let admit: AdmittedPlan["admit"] = null;
  if (plan.admit !== null) {
    const a = admitClosed(
      plan.admit,
      ["lamports", "depositor"],
      "effect.admit"
    );
    admit = {
      lamports: admitAmount(a.lamports, "effect.admit.lamports"),
      key: admitKeyBytes(a.depositor, "effect.admit.depositor"),
    };
  }
  let settle: AdmittedPlan["settle"] = null;
  if (plan.settle !== null) {
    const s = admitClosed(
      plan.settle,
      ["lamports", "recipient"],
      "effect.settle"
    );
    settle = {
      lamports: admitAmount(s.lamports, "effect.settle.lamports"),
      key: admitKeyBytes(s.recipient, "effect.settle.recipient"),
    };
  }
  return { admit, settle };
}

/** B18 over `[reserve, depositor | zero, recipient | zero]`, then B17 over the amounts. */
function activeMaterial(
  reserve: PublicKey,
  depositor: Uint8Array | null,
  recipient: Uint8Array | null,
  interfaceIdentity: bigint,
  admitted: bigint,
  settled: bigint
): { readonly b17: bigint; readonly b18: bigint } {
  const b18 = psr1V1B18(
    [
      psr1V1KeyHalves(reserve),
      psr1V1KeyHalves(depositor ?? ZERO_KEY),
      psr1V1KeyHalves(recipient ?? ZERO_KEY),
    ],
    []
  );
  const b17 = psr1V1B17([
    interfaceIdentity,
    b18,
    frFromU64(admitted),
    frFromU64(settled),
  ]);
  return { b17, b18 };
}

/** The no-effect values: `B18 = B18([], [])`, `B17 = B17([0, B18, 0, 0])`. */
function inactiveMaterial(): { readonly b17: bigint; readonly b18: bigint } {
  const b18 = psr1V1B18([], []);
  return { b17: psr1V1B17([0n, b18, 0n, 0n]), b18 };
}

function materialOf(
  deployment: Psr1V1Deployment,
  plan: AdmittedPlan
): Psr1V1EffectMaterial {
  if (plan.admit === null && plan.settle === null) {
    const { b17, b18 } = inactiveMaterial();
    return Object.freeze({
      active: false,
      b16: 0n,
      b17,
      b18,
      legIntent: Object.freeze({
        active: false,
        legDomain: 0n,
        admitted: 0n,
        settled: 0n,
        interfaceId: 0n,
      }),
      declaredAccounts: Object.freeze([]),
    });
  }
  const b16 = psr1V1Domain1InterfaceIdentity();
  const admitted = plan.admit?.lamports ?? 0n;
  const settled = plan.settle?.lamports ?? 0n;
  const depositor = plan.admit?.key ?? null;
  const recipient = plan.settle?.key ?? null;
  const { b17, b18 } = activeMaterial(
    deployment.registrationAddress,
    depositor,
    recipient,
    b16,
    admitted,
    settled
  );
  return Object.freeze({
    active: true,
    b16,
    b17,
    b18,
    legIntent: Object.freeze({
      active: true,
      legDomain: PSR1_V1_NATIVE_SOL_DOMAIN_ID,
      admitted,
      settled,
      interfaceId: b16,
    }),
    declaredAccounts: Object.freeze([
      Uint8Array.from(deployment.registrationAddress.toBytes()),
      Uint8Array.from(depositor ?? ZERO_KEY),
      Uint8Array.from(recipient ?? ZERO_KEY),
    ]),
  });
}

/** Domain-1 effect material for a plan, over the deployment's reserve (B12 §11). */
export function psr1V1EffectMaterial(
  deployment: Psr1V1Deployment,
  plan: Psr1V1EffectPlan
): Psr1V1EffectMaterial {
  return materialOf(admitDeployment(deployment, "deployment"), admitPlan(plan));
}

// ── The intent ────────────────────────────────────────────────────────────────

export interface Psr1V1SpendInput {
  /** The recovered opening (recipient-scan shape). */
  readonly opening: Psr1V1RecoveredOpening;
  readonly leafIndex: number;
  /** The 18 membership siblings, leaf to root. */
  readonly siblings: readonly bigint[];
  readonly shardId: bigint;
}

/** One delivered output; `dom` is fixed to 1 (`D_V1 = {1}`). */
export interface Psr1V1DeliveredOutput {
  readonly recipientOwn: bigint;
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
}

/** CLOSED. */
export interface Psr1V1TransitionIntentInput {
  readonly deployment: Psr1V1Deployment;
  readonly chainId: bigint;
  readonly destinationShardId: bigint;
  /** MUST be 0 when `inputs` is empty. */
  readonly ownerSecret: bigint;
  /** 0..2 consumed notes. */
  readonly inputs: readonly Psr1V1SpendInput[];
  /** 0..2 delivered outputs. */
  readonly outputs: readonly Psr1V1DeliveredOutput[];
  readonly effect: Psr1V1EffectPlan;
  readonly wLo: bigint;
  readonly wHi: bigint;
}

export interface Psr1V1AssembledIntent {
  /** Ready for `constructNewAttempt`. */
  readonly intent: Psr1TransitionIntent;
  readonly effect: Psr1V1EffectMaterial;
  /** One per input, in the order the builder places the inputs (ascending NF). */
  readonly sourceShardIds: readonly bigint[];
}

const INTENT_INPUT_KEYS: readonly string[] = Object.freeze([
  "deployment",
  "chainId",
  "destinationShardId",
  "ownerSecret",
  "inputs",
  "outputs",
  "effect",
  "wLo",
  "wHi",
]);

const SPEND_KEYS: readonly string[] = Object.freeze([
  "opening",
  "leafIndex",
  "siblings",
  "shardId",
]);

const OPENING_KEYS: readonly string[] = Object.freeze([
  "outputSlot",
  "commitment",
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
  "dom",
  "own",
  "rNote",
  "nk",
  "nullifier",
]);

const OUTPUT_KEYS: readonly string[] = Object.freeze([
  "recipientOwn",
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
]);

interface AdmittedSpend {
  readonly slot: Psr1ConsumedSlotIntent;
  readonly own: bigint;
  readonly nullifier: bigint;
  readonly shardId: bigint;
}

function admitSpend(v: unknown, at: number): AdmittedSpend {
  const what = `inputs[${at}]`;
  const spend = admitClosed(v, SPEND_KEYS, what);
  const o = admitClosed(spend.opening, OPENING_KEYS, `${what}.opening`);
  const slot = o.outputSlot;
  if (
    typeof slot !== "number" ||
    !Number.isInteger(slot) ||
    slot < 1 ||
    slot > N_OUT_MAX
  )
    refuse("SCHEMA_WRONG_TYPE", `${what}.opening.outputSlot is not 1 or 2`);
  admitFr(o.commitment, `${what}.opening.commitment`);
  const leafIndex = spend.leafIndex;
  if (
    typeof leafIndex !== "number" ||
    !Number.isSafeInteger(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= TREE_INDEX_LIMIT
  )
    refuse("SCHEMA_WRONG_TYPE", `${what}.leafIndex is not a tree index`);
  const siblings = admitArray(spend.siblings, TREE_LEVELS, `${what}.siblings`);
  if (siblings.length !== TREE_LEVELS)
    refuse("SCHEMA_WRONG_TYPE", `${what}.siblings must carry ${TREE_LEVELS}`);
  const shardId = admitShardId(spend.shardId, `${what}.shardId`);
  return {
    slot: Object.freeze({
      g0: admitU64(o.g0, `${what}.opening.g0`),
      tau1: admitU64(o.tau1, `${what}.opening.tau1`),
      delta1: admitU64(o.delta1, `${what}.opening.delta1`),
      tau2: admitU64(o.tau2, `${what}.opening.tau2`),
      delta2: admitU64(o.delta2, `${what}.opening.delta2`),
      dom: admitFr(o.dom, `${what}.opening.dom`),
      rNote: admitFr(o.rNote, `${what}.opening.rNote`),
      nk: admitFr(o.nk, `${what}.opening.nk`),
      leafIndex,
      siblings: Object.freeze(
        siblings.map((s, h) => admitFr(s, `${what}.siblings[${h}]`))
      ),
      shardId,
    }),
    own: admitFr(o.own, `${what}.opening.own`),
    nullifier: admitFr(o.nullifier, `${what}.opening.nullifier`),
    shardId,
  };
}

function admitOutput(v: unknown, at: number): Psr1DeliveredSlotIntent {
  const what = `outputs[${at}]`;
  const o = admitClosed(v, OUTPUT_KEYS, what);
  return Object.freeze({
    g0: admitU64(o.g0, `${what}.g0`),
    tau1: admitU64(o.tau1, `${what}.tau1`),
    delta1: admitU64(o.delta1, `${what}.delta1`),
    tau2: admitU64(o.tau2, `${what}.tau2`),
    delta2: admitU64(o.delta2, `${what}.delta2`),
    dom: PSR1_V1_NATIVE_SOL_DOMAIN_ID,
    recipientOwn: admitFr(o.recipientOwn, `${what}.recipientOwn`),
  });
}

/**
 * Assemble a complete intent. With no input the owner secret must be 0 — the relation
 * requires `sk = 0` when `B06 = 0`, and no ownership witness exists for a zero-input
 * deposit. With inputs, `Pub(ownerSecret)` must equal every opening's `own`.
 */
export function psr1V1AssembleTransitionIntent(
  input: Psr1V1TransitionIntentInput
): Psr1V1AssembledIntent {
  const raw = admitClosed(input, INTENT_INPUT_KEYS, "intent input");
  const deployment = admitDeployment(raw.deployment, "deployment");
  const chainId = admitU64(raw.chainId, "chainId");
  const destination = admitShardId(
    raw.destinationShardId,
    "destinationShardId"
  );
  const ownerSecret = admitFr(raw.ownerSecret, "ownerSecret");
  const spends = admitArray(raw.inputs, N_IN_MAX, "inputs").map(admitSpend);
  const outputs = admitArray(raw.outputs, N_OUT_MAX, "outputs").map(
    admitOutput
  );
  const plan = admitPlan(raw.effect);
  const wLo = admitU64(raw.wLo, "wLo");
  const wHi = admitU64(raw.wHi, "wHi");

  if (spends.length === 0) {
    if (ownerSecret !== 0n)
      refuse(
        "OWNER_SECRET_MISMATCH",
        "a zero-input transition carries owner secret 0"
      );
  } else {
    // The frozen scalar gate inside the delivery producer refuses an invalid secret
    // (and an uninitialized backend) with its own value-free error, which propagates.
    const own = psr1V1DeliveryOwnFromSecret(ownerSecret);
    if (spends.some((s) => s.own !== own))
      refuse(
        "OWNER_SECRET_MISMATCH",
        "the owner secret does not own every consumed opening"
      );
  }

  const effect = materialOf(deployment, plan);
  const intent: Psr1TransitionIntent = Object.freeze({
    b03: deployment.b03,
    b04: chainId,
    ownerSecret,
    inputs: Object.freeze(spends.map((s) => s.slot)),
    outputs: Object.freeze(outputs),
    domainLeg: effect.legIntent,
    wLo,
    wHi,
    b21: destination,
    b17: effect.b17,
    b18: effect.b18,
  });

  // The builder places the active inputs in strictly ascending NF order (its canonical
  // arrangement); the source shards are reported in that same order.
  const arranged = spends
    .map((s, i) => ({ nullifier: s.nullifier, shardId: s.shardId, i }))
    .sort((x, y) =>
      x.nullifier < y.nullifier ? -1 : x.nullifier > y.nullifier ? 1 : x.i - y.i
    );

  return Object.freeze({
    intent,
    effect,
    sourceShardIds: Object.freeze(arranged.map((a) => a.shardId)),
  });
}

// ── The program-side statement (B12 N-03) ─────────────────────────────────────

/** The values the PROGRAM reads from accounts. */
export interface Psr1V1ProgramSideContext {
  readonly deployment: Psr1V1Deployment;
  /** The decoded VerifierConfig `chain_id`. */
  readonly chainId: bigint;
  /** The decoded destination frontier's `shard_id`. */
  readonly destinationShardId: bigint;
  /** The decoded source frontiers, one per input. */
  readonly sources: readonly {
    readonly shardId: Psr1V1DecodedFrontier["shardId"];
    readonly ringEntries: Psr1V1DecodedFrontier["ringEntries"];
  }[];
  /** The decoded registration's identity and the depositor / recipient keys passed. */
  readonly domain: null | {
    readonly interfaceIdentity: Psr1V1DecodedRegistration["interfaceIdentity"];
    readonly depositor: Uint8Array | null;
    readonly recipient: Uint8Array | null;
  };
}

export interface Psr1V1ProgramSideStatement {
  readonly leaves: readonly bigint[];
  readonly bind: bigint;
  readonly b17: bigint;
  readonly b18: bigint;
}

interface AdmittedArgs {
  readonly ephemeralPublic: bigint;
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly admit: bigint;
  readonly settle: bigint;
  readonly inputs: readonly {
    readonly rootIndex: number;
    readonly nullifier: bigint;
  }[];
  readonly outputs: readonly {
    readonly commitment: bigint;
    readonly payload: readonly bigint[];
  }[];
}

function argsField(v: unknown, what: string): Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v))
    refuse("SCHEMA_WRONG_TYPE", `${what} must be an object`);
  return v as Record<string, unknown>;
}

function admitTransitionArgs(v: unknown): AdmittedArgs {
  const a = argsField(v, "args");
  const inputs = admitArray(a.inputs, N_IN_MAX, "args.inputs").map((e, i) => {
    const input = argsField(e, `args.inputs[${i}]`);
    const r = input.rootIndex;
    if (typeof r !== "number" || !Number.isInteger(r) || r < 0)
      refuse(
        "SCHEMA_WRONG_TYPE",
        `args.inputs[${i}].rootIndex is not an index`
      );
    return {
      rootIndex: r,
      nullifier: admitFr(input.nullifier, `args.inputs[${i}].nullifier`),
    };
  });
  const outputs = admitArray(a.outputs, N_OUT_MAX, "args.outputs").map(
    (e, o) => {
      const out = argsField(e, `args.outputs[${o}]`);
      const payload = admitArray(
        out.payload,
        PAYLOAD_COMPONENTS,
        `args.outputs[${o}].payload`
      );
      if (payload.length !== PAYLOAD_COMPONENTS)
        refuse("SCHEMA_WRONG_TYPE", `args.outputs[${o}].payload is not 6 wide`);
      return {
        commitment: admitFr(out.commitment, `args.outputs[${o}].commitment`),
        payload: payload.map((c, k) =>
          admitFr(c, `args.outputs[${o}].payload[${k}]`)
        ),
      };
    }
  );
  return {
    ephemeralPublic: admitFr(a.ephemeralPublic, "args.ephemeralPublic"),
    wLo: admitU64(a.wLo, "args.wLo"),
    wHi: admitU64(a.wHi, "args.wHi"),
    admit: admitU64(a.admitLamports, "args.admitLamports"),
    settle: admitU64(a.settleLamports, "args.settleLamports"),
    inputs,
    outputs,
  };
}

function nullableKey(v: unknown, what: string): Uint8Array | null {
  return v === null ? null : admitKeyBytes(v, what);
}

/**
 * The 27 leaves and BIND the program would recompute (`psr1_assemble`) from these
 * arguments and these account reads. `root_index` is a SELECTOR: the selected ring value
 * enters B05b, never the index.
 */
export function psr1V1ProgramSideStatement(
  args: Psr1V1TransitionArgs,
  ctx: Psr1V1ProgramSideContext
): Psr1V1ProgramSideStatement {
  const a = admitTransitionArgs(args);
  const c = admitClosed(
    ctx,
    ["deployment", "chainId", "destinationShardId", "sources", "domain"],
    "context"
  );
  const deployment = admitDeployment(c.deployment, "context.deployment");
  const chainId = admitU64(c.chainId, "context.chainId");
  const destination = admitShardId(
    c.destinationShardId,
    "context.destinationShardId"
  );
  const sources = admitArray(c.sources, N_IN_MAX, "context.sources");
  if (sources.length !== a.inputs.length)
    refuse(
      "SHAPE_OUT_OF_RANGE",
      "context.sources must carry one source per input"
    );

  const act = a.admit > 0n || a.settle > 0n;
  const domain =
    c.domain === null
      ? null
      : admitClosed(
          c.domain,
          ["interfaceIdentity", "depositor", "recipient"],
          "context.domain"
        );
  if ((domain !== null) !== act)
    refuse(
      "EFFECT_PRESENCE",
      "the registration is read iff an effect leg exists"
    );

  const inputSlots = [];
  for (let i = 0; i < N_IN_MAX; i += 1) {
    if (i >= a.inputs.length) {
      inputSlots.push({ b05a: 0n, b05b: 0n, b07: PSR1_V1_PAD_NULLIFIER });
      continue;
    }
    const s = admitClosed(
      sources[i],
      ["shardId", "ringEntries"],
      `context.sources[${i}]`
    );
    const shard = admitShardId(s.shardId, `context.sources[${i}].shardId`);
    const ring = admitArray(
      s.ringEntries,
      RING_LEN,
      `context.sources[${i}].ringEntries`
    );
    if (ring.length !== RING_LEN)
      refuse("SCHEMA_WRONG_TYPE", `context.sources[${i}] ring is not 32 wide`);
    const index = a.inputs[i].rootIndex;
    if (index >= RING_LEN)
      refuse("ROOT_INDEX_OUT_OF_RANGE", `input ${i + 1}: root index is >= 32`);
    const root = admitFr(ring[index], `context.sources[${i}] ring entry`);
    if (root === 0n)
      refuse(
        "ROOT_NOT_RETAINED",
        `input ${i + 1}: the selected entry is empty`
      );
    inputSlots.push({ b05a: shard, b05b: root, b07: a.inputs[i].nullifier });
  }

  const outputSlots = [];
  for (let o = 0; o < N_OUT_MAX; o += 1)
    outputSlots.push(
      o < a.outputs.length
        ? {
            b09: a.outputs[o].commitment,
            b12: psr1V1B12(o + 1, a.outputs[o].payload),
          }
        : { b09: PSR1_V1_C_PAD, b12: PSR1_V1_B12_INACTIVE_VALUE }
    );

  let material: { readonly b17: bigint; readonly b18: bigint };
  let leg: {
    readonly b13a: bigint;
    readonly b13b: bigint;
    readonly b13c: bigint;
    readonly b16: bigint;
  };
  if (domain === null) {
    material = inactiveMaterial();
    leg = { b13a: 0n, b13b: 0n, b13c: 0n, b16: 0n };
  } else {
    const interfaceIdentity = admitFr(
      domain.interfaceIdentity,
      "context.domain.interfaceIdentity"
    );
    const depositor = nullableKey(domain.depositor, "context.domain.depositor");
    const recipient = nullableKey(domain.recipient, "context.domain.recipient");
    if ((depositor !== null) !== a.admit > 0n)
      refuse("EFFECT_PRESENCE", "a depositor is passed iff A > 0");
    if ((recipient !== null) !== a.settle > 0n)
      refuse("EFFECT_PRESENCE", "a recipient is passed iff S > 0");
    material = activeMaterial(
      deployment.registrationAddress,
      depositor,
      recipient,
      interfaceIdentity,
      a.admit,
      a.settle
    );
    leg = {
      b13a: PSR1_V1_NATIVE_SOL_DOMAIN_ID,
      b13b: a.admit,
      b13c: a.settle,
      b16: interfaceIdentity,
    };
  }

  const bindInput: Psr1V1BindInput = {
    b01: PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
    b02: PSR1_V1_B02_RELATION_ENCODING_VERSION,
    b03: deployment.b03,
    b04: chainId,
    nInActive: a.inputs.length,
    nOutPos: a.outputs.length,
    b11: a.ephemeralPublic,
    nDomainActive: act ? 1 : 0,
    b17: material.b17,
    b18: material.b18,
    wLo: a.wLo,
    wHi: a.wHi,
    b21: destination,
    inputs: inputSlots,
    outputs: outputSlots,
    legs: [leg],
  };
  const evaluation = psr1V1Bind(bindInput);
  return Object.freeze({
    leaves: Object.freeze(evaluation.orderedLeaves.slice()),
    bind: evaluation.bind,
    b17: material.b17,
    b18: material.b18,
  });
}

/**
 * Compare the program-side statement with the sealed core, leaf by leaf and then BIND. A
 * difference is `PRESUBMISSION_BIND_MISMATCH` naming the first differing PHYSICAL leaf
 * index (0–26); no leaf value is quoted.
 */
export function assertPsr1V1PresubmissionBind(
  core: Psr1SubmissionCore,
  statement: Psr1V1ProgramSideStatement
): void {
  if (
    core === null ||
    typeof core !== "object" ||
    !Array.isArray(core.leaves) ||
    core.leaves.length !== PHYSICAL_LEAVES
  )
    refuse("SCHEMA_WRONG_TYPE", "the core must carry 27 physical leaves");
  if (
    statement === null ||
    typeof statement !== "object" ||
    !Array.isArray(statement.leaves) ||
    statement.leaves.length !== PHYSICAL_LEAVES
  )
    refuse("SCHEMA_WRONG_TYPE", "the statement must carry 27 physical leaves");
  for (let i = 0; i < PHYSICAL_LEAVES; i += 1)
    if (core.leaves[i] !== statement.leaves[i])
      throw new Psr1TransitionIntentRefusal(
        "PRESUBMISSION_BIND_MISMATCH",
        `the program-side statement differs from the sealed core first at ` +
          `physical leaf ${i}`,
        i
      );
  if (core.bind !== statement.bind)
    throw new Psr1TransitionIntentRefusal(
      "PRESUBMISSION_BIND_MISMATCH",
      "the program-side BIND differs from the sealed core's BIND",
      null
    );
}
