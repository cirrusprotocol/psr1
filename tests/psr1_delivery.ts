// PSR-1 Lite V1 — B08 delivery derivation half: reference <-> production conformance.
//
// Two independent producers evaluate the same frozen inputs and are compared against
// EACH OTHER and against locally stated frozen literals.
//
//   P1  tests/reference/psr1_v1/delivery.ts  — its own Baby Jubjub field, group,
//       square-root and DECODE_E1 mathematics, reusing only the already-independent
//       reference H_FOLD kernel.
//   P2  lib/psr1/delivery.ts                 — the production module, which wraps the
//       installed curve library behind its own PSR gates.
//
// ORACLE MODEL. Neither producer reads the other's output as its own expectation, and
// NEITHER EVER READS THE CORPUS. Every run recomputes everything. The committed corpus
// is opened once, only after every live cross-producer comparison has already agreed,
// and it is compared against BOTH producers' independent regeneration. It is a
// COMPARISON ARTIFACT and never a source.
//
// WHAT THE FINITE VECTORS HERE DO AND DO NOT ESTABLISH. Observed agreement and
// observed distinctness hold FOR THE ENUMERATED WITNESSES ONLY. Nothing in this file
// proves PRF independence, collision impossibility, or that different transcripts must
// yield different outputs. Those are computational assumptions, not test results.
//
// A direct call to the installed curve library would be a THIRD CALL PATH into the
// implementation P2 already wraps, not a third independent mathematics, so this suite
// does not make one and does not count one as independent evidence.

import { expect } from "chai";
import * as fs from "fs";
import * as path from "path";

import * as REF from "./reference/psr1_v1/delivery";
import * as PROD from "../lib/psr1/delivery";
import { computeLeafCommitment } from "../lib/psr1/leaf";
import { psr1V1B12 } from "../lib/psr1/bind";
import { TAG_PSR1_V1_OUTPUT_DERIVE } from "../lib/zk_indexer/psr1_identity_registry";

// `require` because prettier 2.x ships no type declarations and `@types/prettier` is
// not a dependency here; this is the repository's own idiom for untyped modules.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const prettier = require("prettier");

const REPO_ROOT = path.resolve(__dirname, "..");
const CORPUS_PATH = path.join(
  REPO_ROOT,
  "tests",
  "fixtures",
  "psr1",
  "v1",
  "delivery.json"
);
const PRODUCTION_MODULE = path.join(REPO_ROOT, "lib", "psr1", "delivery.ts");
const REFERENCE_MODULE = path.join(
  REPO_ROOT,
  "tests",
  "reference",
  "psr1_v1",
  "delivery.ts"
);

// ── Frozen literals, stated HERE and imported from NEITHER producer ───────────
//
// A comparison whose two sides both come from the things being compared proves only
// self-consistency. Everything below is transcribed from the frozen record.

/** Baby Jubjub COORDINATE field = BN254 scalar field. */
const PINNED_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
/** Baby Jubjub SCALAR field order. */
const PINNED_L =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;
/** Full curve order. */
const PINNED_N =
  21888242871839275222246405745257275088614511777268538073601725287587578984328n;
/**
 * The BN254 BASE field. A THIRD VALUE, stated ONLY so it can be asserted distinct
 * from the coordinate field. Delivery never uses it.
 */
const PINNED_BN254_BASE_FIELD_P =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const PINNED_COFACTOR = 8n;
const PINNED_A = 168700n;
const PINNED_D = 168696n;

const PINNED_BASE_X =
  5299619240641551281634865583518297030282874472190772894086521144482721001553n;
const PINNED_BASE_Y =
  16950150798460657717958625567821834550301663161624707787222815936182638968203n;
/** The FULL-ORDER generator, pinned so it can be proven NOT to be the delivery base. */
const PINNED_GENERATOR_X =
  995203441582195749578291179787384436505546430278305826713579947235728471134n;
const PINNED_GENERATOR_Y =
  5472060717959818805561601436314318772137091100104008585924551046643952123905n;

/** `CS-08 = TAG_PSR1_V1_OUTPUT_DERIVE`, already allocated. B08 allocates no numeral. */
const PINNED_CS08 = 16n;
const PINNED_B01 = 1n;
const PINNED_B02 = 2n;

const PINNED_GOVERNED_SELECTORS = [0, 1, 2, 3, 4, 6, 7, 8];
const PINNED_PAYLOAD_SELECTORS = [0, 1, 2, 3, 4, 6];
const PINNED_SELECTOR_OWN_ABSENT = 5;
const PINNED_SELECTOR_R = 7;
const PINNED_SELECTOR_NK = 8;

/** The `D_o(k)` transcript shape. */
const PINNED_EXTERNAL_ARITY = 9;
const PINNED_CHILD_COUNT = 8;
const PINNED_NATURAL_WIDTH = 10;
const PINNED_ARITY_BOUND = 12;
const PINNED_PAYLOAD_CARDINALITY = 6;
const PINNED_OPENING_ATOM_COUNT = 9;

/** The three pinned NEM-stack SHAs the corpus convention carries. */
const NEM_STACK = {
  normativeEncodingManifestSha256:
    "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf",
  correctedNemApplicationSha256:
    "9d142e519b655db0a85b4ed61531d89373f761ca1faaa988dcef248b19c07e4a",
  p4DomExactPredicateRepairSha256:
    "36f93d6d4666f773bfe5e80f8527922955fa5bca5dafd58ecbe12b5bf8ba9a8c",
};

/**
 * The authenticated delivery-closure complete-file SHA-256.
 *
 * BOUNDED VERIFICATION POLICY, not protocol semantics: pinning it keeps a vector from
 * being read against the wrong delivery contract. It is a contract-level format
 * choice, not an upstream-prescribed JSON spelling.
 */
const DELIVERY_CLOSURE_SHA256 =
  "780b2d2a611b046322d9a95a6a2d960fe97ec404ec1f8ccb80b20c18689625f1";

/** The literal role marker the corpus must carry. */
const CORPUS_ROLE_MARKER = "COMPARISON_ARTIFACT_NOT_A_SOURCE";

// ── Local independent arithmetic, used to REVALIDATE the negative vectors ─────
//
// The reviewed probe values x = 1 and x = 2 are not copied on trust. The few lines
// below recompute their curve arithmetic from the frozen parameters, independently of
// both producers, so each negative case is established here rather than assumed.

function localMod(v: bigint): bigint {
  const m = v % PINNED_R;
  return m < 0n ? m + PINNED_R : m;
}

function localModPow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let b = localMod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % PINNED_R;
    b = (b * b) % PINNED_R;
    e >>= 1n;
  }
  return result;
}

/** `0` for zero, `1` for a nonzero square, `-1` for a nonsquare. */
function localLegendre(v: bigint): number {
  const x = localMod(v);
  if (x === 0n) return 0;
  return localModPow(x, (PINNED_R - 1n) / 2n) === 1n ? 1 : -1;
}

/** The `y^2` an encoded `x` implies, computed without forming a quotient first. */
function localY2(x: bigint): { num: bigint; den: bigint; y2: bigint } {
  const x2 = (x * x) % PINNED_R;
  const num = localMod(1n - PINNED_A * x2);
  const den = localMod(1n - PINNED_D * x2);
  expect(den, "the denominator must be nonzero for a canonical x").to.not.equal(
    0n
  );
  return { num, den, y2: (num * localModPow(den, PINNED_R - 2n)) % PINNED_R };
}

// ── Encoding helpers for corpus rows ─────────────────────────────────────────
//
// Fr values are rendered as 32-byte big-endian hex; SCALARS are rendered as decimal.
// The two renderings differ on purpose: a scalar is not a field element, and a corpus
// reader should never have to guess which domain a row's value came from.

function hex32(v: bigint): string {
  if (typeof v !== "bigint" || v < 0n || v >= PINNED_R)
    throw new Error("hex32: value is not a canonical Fr");
  return v.toString(16).padStart(64, "0");
}

function scalarDec(v: bigint): string {
  if (typeof v !== "bigint" || v < 1n || v > PINNED_L - 1n)
    throw new Error("scalarDec: value is not a scalar in [1, l-1]");
  return v.toString(10);
}

// ── The two producers behind one adapter ─────────────────────────────────────

interface Point {
  readonly x: bigint;
  readonly y: bigint;
}

interface Ctx {
  readonly ephemeralPublic: bigint;
  readonly outputSlot: number;
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

type Payload = readonly [bigint, bigint, bigint, bigint, bigint, bigint];

interface SlotSpec {
  readonly outputSlot: number;
  readonly own: bigint;
  readonly plaintext: Payload;
}

interface Producer {
  readonly name: string;
  decodeE1(x: bigint): Point;
  ownFromSecret(sk: bigint): bigint;
  ephemeralPublic(e: bigint): { readonly point: Point; readonly value: bigint };
  constructorSharedPoint(e: bigint, own: bigint): Point;
  recipientSharedPoint(sk: bigint, ephemeralPublic: bigint): Point;
  transcript(sharedX: bigint, ctx: Ctx, k: number): readonly bigint[];
  mask(sharedX: bigint, ctx: Ctx, k: number): bigint;
  encrypt(m: Payload, sharedX: bigint, ctx: Ctx): Payload;
  decrypt(c: Payload, sharedX: bigint, ctx: Ctx): Payload;
  derive(sk: bigint, ctx: Ctx): { readonly r: bigint; readonly nk: bigint };
  recover(
    sk: bigint,
    ctx: Ctx,
    payload: Payload
  ): {
    readonly plaintext: Payload;
    readonly own: bigint;
    readonly r: bigint;
    readonly nk: bigint;
  };
  constructorDelivery(
    e: bigint,
    bind: { b01: bigint; b02: bigint; b03: bigint; b04: bigint },
    slots: readonly SlotSpec[]
  ): {
    readonly ephemeralPoint: Point;
    readonly ephemeralPublic: bigint;
    readonly slots: readonly {
      readonly outputSlot: number;
      readonly sharedPoint: Point;
      readonly sharedX: bigint;
      readonly payload: Payload;
      readonly r: bigint;
      readonly nk: bigint;
    }[];
  };
  readonly governedSelectors: readonly number[];
  readonly payloadSelectors: readonly number[];
  readonly basePoint: Point;
  readonly subgroupOrder: bigint;
  readonly curveOrder: bigint;
  readonly cofactor: bigint;
  readonly paramA: bigint;
  readonly paramD: bigint;
}

const P1: Producer = {
  name: "P1_REFERENCE",
  decodeE1: (x) => REF.referenceDecodeE1(x),
  ownFromSecret: (sk) => REF.referenceOwnFromSecret(sk),
  ephemeralPublic: (e) => REF.referenceEphemeralPublic(e),
  constructorSharedPoint: (e, own) =>
    REF.referenceConstructorSharedPoint(e, own),
  recipientSharedPoint: (sk, ep) => REF.referenceRecipientSharedPoint(sk, ep),
  transcript: (s, ctx, k) => REF.referenceDeliveryTranscript(s, ctx, k),
  mask: (s, ctx, k) => REF.referenceDeliveryMask(s, ctx, k),
  encrypt: (m, s, ctx) =>
    REF.referenceEncryptPayload(m as REF.ReferenceDeliveryPayload, s, ctx),
  decrypt: (c, s, ctx) =>
    REF.referenceDecryptPayload(c as REF.ReferenceDeliveryPayload, s, ctx),
  derive: (sk, ctx) =>
    REF.referenceRecipientDerive({ recipientSecret: sk, context: ctx }),
  recover: (sk, ctx, payload) =>
    REF.referenceRecipientRecover({
      recipientSecret: sk,
      context: ctx,
      payload: payload as REF.ReferenceDeliveryPayload,
    }),
  constructorDelivery: (e, bind, slots) =>
    REF.referenceConstructorDelivery({
      transitionSecret: e,
      bind,
      slots: slots as readonly REF.ReferenceConstructorSlotInput[],
    }),
  governedSelectors: REF.REFERENCE_GOVERNED_SELECTORS,
  payloadSelectors: REF.REFERENCE_PAYLOAD_SELECTORS,
  basePoint: REF.REFERENCE_BASE_POINT,
  subgroupOrder: REF.REFERENCE_SUBGROUP_ORDER,
  curveOrder: REF.REFERENCE_FULL_CURVE_ORDER,
  cofactor: REF.REFERENCE_COFACTOR,
  paramA: REF.REFERENCE_EDWARDS_A,
  paramD: REF.REFERENCE_EDWARDS_D,
};

const P2: Producer = {
  name: "P2_PRODUCTION",
  decodeE1: (x) => PROD.psr1V1DecodeE1(x),
  ownFromSecret: (sk) => PROD.psr1V1DeliveryOwnFromSecret(sk),
  ephemeralPublic: (e) => PROD.psr1V1DeliveryEphemeralPublic(e),
  constructorSharedPoint: (e, own) =>
    PROD.psr1V1DeliveryConstructorSharedPoint(e, own),
  recipientSharedPoint: (sk, ep) =>
    PROD.psr1V1DeliveryRecipientSharedPoint(sk, ep),
  transcript: (s, ctx, k) => PROD.psr1V1DeliveryTranscript(s, ctx, k),
  mask: (s, ctx, k) => PROD.psr1V1DeliveryMask(s, ctx, k),
  encrypt: (m, s, ctx) =>
    PROD.psr1V1DeliveryEncrypt(m as PROD.Psr1V1DeliveryPayload, s, ctx),
  decrypt: (c, s, ctx) =>
    PROD.psr1V1DeliveryDecrypt(c as PROD.Psr1V1DeliveryPayload, s, ctx),
  derive: (sk, ctx) =>
    PROD.psr1V1RecipientDerive({ recipientSecret: sk, context: ctx }),
  recover: (sk, ctx, payload) =>
    PROD.psr1V1RecipientRecover({
      recipientSecret: sk,
      context: ctx,
      payload: payload as PROD.Psr1V1DeliveryPayload,
    }),
  constructorDelivery: (e, bind, slots) =>
    PROD.psr1V1ConstructorDelivery({
      transitionSecret: e,
      bind,
      slots: slots as readonly PROD.Psr1V1ConstructorSlotInput[],
    }),
  governedSelectors: PROD.PSR1_V1_DELIVERY_GOVERNED_SELECTORS,
  payloadSelectors: PROD.PSR1_V1_DELIVERY_PAYLOAD_SELECTORS,
  basePoint: PROD.PSR1_V1_BABYJUBJUB_BASE_POINT,
  subgroupOrder: PROD.PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  curveOrder: PROD.PSR1_V1_BABYJUBJUB_CURVE_ORDER,
  cofactor: PROD.PSR1_V1_BABYJUBJUB_COFACTOR,
  paramA: PROD.PSR1_V1_BABYJUBJUB_A,
  paramD: PROD.PSR1_V1_BABYJUBJUB_D,
};

const PRODUCERS: readonly Producer[] = [P1, P2];

// ── The deterministic corpus inputs ──────────────────────────────────────────
//
// FIXED INPUTS ONLY — no runtime randomness anywhere. These are the frozen-domain
// arguments each producer is handed; none of them is an expected value.

const BIND = REF.REFERENCE_CORPUS_BIND;
const PT1 = REF.REFERENCE_CORPUS_PLAINTEXT_SLOT1 as Payload;
const PT2 = REF.REFERENCE_CORPUS_PLAINTEXT_SLOT2 as Payload;

interface TransitionSpec {
  readonly label: string;
  readonly note: string;
  readonly e: bigint;
  readonly slots: readonly {
    readonly outputSlot: number;
    readonly sk: bigint;
    readonly plaintext: Payload;
  }[];
}

const TRANSITIONS: readonly TransitionSpec[] = [
  {
    label: "T1-two-recipients",
    note: "ordinary transition; two distinct recipients share one e and one E",
    e: REF.REFERENCE_CORPUS_E,
    slots: [
      { outputSlot: 1, sk: REF.REFERENCE_CORPUS_SK1, plaintext: PT1 },
      { outputSlot: 2, sk: REF.REFERENCE_CORPUS_SK2, plaintext: PT2 },
    ],
  },
  {
    label: "T2-changed-E",
    note: "same recipients and slots under a DIFFERENT transition scalar",
    e: REF.REFERENCE_CORPUS_E_ALT,
    slots: [
      { outputSlot: 1, sk: REF.REFERENCE_CORPUS_SK1, plaintext: PT1 },
      { outputSlot: 2, sk: REF.REFERENCE_CORPUS_SK2, plaintext: PT2 },
    ],
  },
  {
    label: "T3-same-recipient-both-slots",
    note: "the disclosed frozen case: own_1 = own_2, so x(S) is identical and ALL slot separation comes from o",
    e: REF.REFERENCE_CORPUS_E,
    slots: [
      { outputSlot: 1, sk: REF.REFERENCE_CORPUS_SK1, plaintext: PT1 },
      { outputSlot: 2, sk: REF.REFERENCE_CORPUS_SK1, plaintext: PT2 },
    ],
  },
  {
    label: "T4-scalar-domain-edges",
    note: "recipient secrets at both ends of the scalar domain [1, l-1]",
    e: REF.REFERENCE_CORPUS_E,
    slots: [
      { outputSlot: 1, sk: REF.REFERENCE_CORPUS_SK_MIN, plaintext: PT1 },
      { outputSlot: 2, sk: REF.REFERENCE_CORPUS_SK_MAX, plaintext: PT2 },
    ],
  },
];

// ── Computation, per producer ────────────────────────────────────────────────

interface ComputedSlot {
  readonly outputSlot: number;
  readonly sk: bigint;
  readonly own: bigint;
  readonly ctx: Ctx;
  readonly constructorShared: Point;
  readonly recipientShared: Point;
  readonly masks: ReadonlyMap<number, bigint>;
  readonly plaintext: Payload;
  readonly payload: Payload;
  readonly recovered: {
    readonly plaintext: Payload;
    readonly own: bigint;
    readonly r: bigint;
    readonly nk: bigint;
  };
  readonly r: bigint;
  readonly nk: bigint;
}

interface ComputedTransition {
  readonly label: string;
  readonly note: string;
  readonly e: bigint;
  readonly ephemeralPoint: Point;
  readonly ephemeralPublic: bigint;
  readonly slots: readonly ComputedSlot[];
}

function computeTransition(
  P: Producer,
  spec: TransitionSpec
): ComputedTransition {
  const ephemeral = P.ephemeralPublic(spec.e);

  const slots = spec.slots.map((s): ComputedSlot => {
    const own = P.ownFromSecret(s.sk);
    const ctx: Ctx = {
      ephemeralPublic: ephemeral.value,
      outputSlot: s.outputSlot,
      b01: BIND.b01,
      b02: BIND.b02,
      b03: BIND.b03,
      b04: BIND.b04,
    };
    const constructorShared = P.constructorSharedPoint(spec.e, own);
    const recipientShared = P.recipientSharedPoint(s.sk, ephemeral.value);

    const masks = new Map<number, bigint>();
    for (const k of PINNED_GOVERNED_SELECTORS)
      masks.set(k, P.mask(constructorShared.x, ctx, k));

    const payload = P.encrypt(s.plaintext, constructorShared.x, ctx);
    const recovered = P.recover(s.sk, ctx, payload);

    return {
      outputSlot: s.outputSlot,
      sk: s.sk,
      own,
      ctx,
      constructorShared,
      recipientShared,
      masks,
      plaintext: s.plaintext,
      payload,
      recovered,
      r: masks.get(PINNED_SELECTOR_R) as bigint,
      nk: masks.get(PINNED_SELECTOR_NK) as bigint,
    };
  });

  return {
    label: spec.label,
    note: spec.note,
    e: spec.e,
    ephemeralPoint: ephemeral.point,
    ephemeralPublic: ephemeral.value,
    slots,
  };
}

/** Every transition, computed once per producer. Populated in the root `before`. */
const COMPUTED = new Map<string, readonly ComputedTransition[]>();

function computedFor(P: Producer): readonly ComputedTransition[] {
  const c = COMPUTED.get(P.name);
  if (c === undefined) throw new Error(`no computation recorded for ${P.name}`);
  return c;
}

/** The nine-atom opening a recovered delivery implies, in the frozen leaf order. */
function openingFrom(slot: ComputedSlot) {
  const m = slot.recovered.plaintext;
  return {
    g0: m[0],
    slots: [
      { tau: m[1], delta: m[2] },
      { tau: m[3], delta: m[4] },
    ] as [{ tau: bigint; delta: bigint }, { tau: bigint; delta: bigint }],
    own: slot.recovered.own,
    dom: m[5],
    r: slot.recovered.r,
    nk: slot.recovered.nk,
  };
}

/** `COMMIT(theta)` for a recovered opening, through the predecessor calculator. */
function commitmentOf(slot: ComputedSlot): bigint {
  return computeLeafCommitment(openingFrom(slot)).leafCommitment;
}

// ── Corpus emission — from EITHER producer, byte-identically ─────────────────
//
// The builder is parameterized over the producer, so the same bytes must fall out of
// P1 and P2 independently. That is what makes the retained corpus a comparison
// artifact rather than one producer's opinion.

function buildCorpus(P: Producer) {
  const ts = computedFor(P);
  const t1 = ts[0];
  const t2 = ts[1];
  const t3 = ts[2];
  const t4 = ts[3];

  const d01Rows = ts.flatMap((t) =>
    t.slots.map((s) => ({
      transition: t.label,
      outputSlot: s.outputSlot,
      recipientSecret: scalarDec(s.sk),
      transitionSecret: scalarDec(t.e),
      own: hex32(s.own),
      ephemeralPublic: hex32(t.ephemeralPublic),
      constructorSharedX: hex32(s.constructorShared.x),
      constructorSharedY: hex32(s.constructorShared.y),
      recipientSharedX: hex32(s.recipientShared.x),
      recipientSharedY: hex32(s.recipientShared.y),
      fullPointAgreement:
        s.constructorShared.x === s.recipientShared.x &&
        s.constructorShared.y === s.recipientShared.y,
    }))
  );

  const d02Rows = ts.flatMap((t) =>
    t.slots.map((s) => ({
      transition: t.label,
      outputSlot: s.outputSlot,
      sharedX: hex32(s.constructorShared.x),
      transcriptAtSelectorZero: P.transcript(
        s.constructorShared.x,
        s.ctx,
        0
      ).map(hex32),
      masks: PINNED_GOVERNED_SELECTORS.map((k) => ({
        selector: k,
        mask: hex32(s.masks.get(k) as bigint),
      })),
      r: hex32(s.r),
      nk: hex32(s.nk),
    }))
  );

  const d03Rows = ts.flatMap((t) =>
    t.slots.map((s) => ({
      transition: t.label,
      outputSlot: s.outputSlot,
      plaintext: s.plaintext.map(hex32),
      ciphertext: s.payload.map(hex32),
      recovered: s.recovered.plaintext.map(hex32),
      recoveredOwn: hex32(s.recovered.own),
      recoveredR: hex32(s.recovered.r),
      recoveredNk: hex32(s.recovered.nk),
      leafCommitment: hex32(commitmentOf(s)),
      gscriptCommitment: hex32(
        computeLeafCommitment(openingFrom(s)).gscriptCommitment
      ),
      payloadCommitmentB12: hex32(
        psr1V1B12(
          s.outputSlot,
          s.payload.map((v) => v)
        )
      ),
    }))
  );

  // Finite, explicitly enumerated witnesses. Each records a comparison that was
  // actually observed; none of them is a universal claim.
  const d04Rows = [
    {
      witness: "same-E-same-owner-different-o",
      left: hex32(t3.slots[0].masks.get(0) as bigint),
      right: hex32(t3.slots[1].masks.get(0) as bigint),
      observedEqual: false,
    },
    {
      witness: "same-o-different-k",
      left: hex32(t1.slots[0].masks.get(0) as bigint),
      right: hex32(t1.slots[0].masks.get(1) as bigint),
      observedEqual: false,
    },
    {
      witness: "changed-E-same-slot-same-selector",
      left: hex32(t1.slots[0].masks.get(0) as bigint),
      right: hex32(t2.slots[0].masks.get(0) as bigint),
      observedEqual: false,
    },
    {
      witness: "identical-transcript-repeated",
      left: hex32(t1.slots[0].masks.get(0) as bigint),
      right: hex32(P.mask(t1.slots[0].constructorShared.x, t1.slots[0].ctx, 0)),
      observedEqual: true,
    },
    {
      witness: "same-recipient-both-slots-shared-x-identical",
      left: hex32(t3.slots[0].constructorShared.x),
      right: hex32(t3.slots[1].constructorShared.x),
      observedEqual: true,
    },
  ];

  const d05Rows = PINNED_GOVERNED_SELECTORS.map((k) => ({
    selector: k,
    role:
      k === PINNED_SELECTOR_R
        ? "r"
        : k === PINNED_SELECTOR_NK
        ? "nk"
        : "transported",
    mask: hex32(t1.slots[0].masks.get(k) as bigint),
  }));

  return {
    artifactClass: "PSR1_LITE_V1_B08_DELIVERY",
    batch: "B08",
    role: CORPUS_ROLE_MARKER,
    semanticProducer: "P1_REFERENCE_AND_P2_PRODUCTION_INDEPENDENTLY_AGREED",
    nemStack: NEM_STACK,
    deliveryAuthority: {
      deliveryAndNullifierJointClosureSha256: DELIVERY_CLOSURE_SHA256,
    },
    shape: {
      governedSelectors: PINNED_GOVERNED_SELECTORS,
      payloadSelectors: PINNED_PAYLOAD_SELECTORS,
      absentSelector: PINNED_SELECTOR_OWN_ABSENT,
      externalArity: PINNED_EXTERNAL_ARITY,
      childCount: PINNED_CHILD_COUNT,
      naturalWidth: PINNED_NATURAL_WIDTH,
      arityBound: PINNED_ARITY_BOUND,
      payloadCardinality: PINNED_PAYLOAD_CARDINALITY,
      openingAtomCount: PINNED_OPENING_ATOM_COUNT,
      outputSlotIndexBase: "ONE_BASED",
      outputSlotValues: [1, 2],
      selectorIndexBase: "ZERO_BASED",
      transcriptPositions: [
        "CS-08",
        "k",
        "x(S_o)",
        "E",
        "o",
        "B01",
        "B02",
        "B03",
        "B04",
      ],
      frModulus: PINNED_R.toString(10),
      subgroupOrder: PINNED_L.toString(10),
      curveOrder: PINNED_N.toString(10),
      cofactor: Number(PINNED_COFACTOR),
      edwardsA: PINNED_A.toString(10),
      edwardsD: PINNED_D.toString(10),
      basePointX: hex32(PINNED_BASE_X),
      basePointY: hex32(PINNED_BASE_Y),
    },
    transitions: ts.map((t) => ({
      label: t.label,
      note: t.note,
      transitionSecret: scalarDec(t.e),
      ephemeralPublic: hex32(t.ephemeralPublic),
      ephemeralPointY: hex32(t.ephemeralPoint.y),
    })),
    d01Rows,
    d02Rows,
    d03Rows,
    d04Rows,
    d05Rows,
    scalarDomainEdges: {
      minimum: scalarDec(REF.REFERENCE_CORPUS_SK_MIN),
      maximum: scalarDec(REF.REFERENCE_CORPUS_SK_MAX),
    },
    negativeDecodeVectors: [
      { encodedX: hex32(1n), category: "NO_CURVE_SOLUTION" },
      { encodedX: hex32(2n), category: "CURVE_SOLVABLE_NO_SUBGROUP_CANDIDATE" },
      { encodedX: hex32(0n), category: "IDENTITY" },
    ],
    t4Label: t4.label,
  };
}

// Prettier resolves no config for this path, so the API with an explicit parser and
// the CLI agree by construction, and it emits exactly one trailing newline.
const serialize = (value: unknown): string =>
  prettier.format(JSON.stringify(value, null, 2), { parser: "json" });

// ── The corpus door — shut until the live gate has passed ────────────────────

let corpusReads = 0;
let corpusGatePassed = false;

function readCorpus(at: string): string {
  if (!corpusGatePassed)
    throw new Error(
      "corpus read before complete live producer agreement: the gate has not " +
        "granted authorization"
    );
  corpusReads += 1;
  return fs.readFileSync(at, "utf8");
}

// ── Source-guard plumbing ────────────────────────────────────────────────────
//
// Comments are stripped before anything is checked, because a comment that NAMES a
// forbidden construct is prose, not a dependency. Every guard below states its exact
// scope and what it does not establish.

function stripComments(src: string): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];
    if (c === '"' || c === "'" || c === "`") {
      const quote = c;
      out += c;
      i++;
      while (i < n) {
        if (src[i] === "\\") {
          out += src[i] + (src[i + 1] ?? "");
          i += 2;
          continue;
        }
        out += src[i];
        if (src[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (c === "/" && next === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

let productionCode = "";
let referenceCode = "";

// ══════════════════════════════════════════════════════════════════════════════

describe("PSR-1 Lite V1 — B08 delivery derivation half", function () {
  this.timeout(600000);

  before(async function () {
    this.timeout(600000);
    await PROD.initPsr1Delivery();
    for (const P of PRODUCERS)
      COMPUTED.set(
        P.name,
        TRANSITIONS.map((spec) => computeTransition(P, spec))
      );
    productionCode = stripComments(fs.readFileSync(PRODUCTION_MODULE, "utf8"));
    referenceCode = stripComments(fs.readFileSync(REFERENCE_MODULE, "utf8"));
  });

  // ── A — authority, domains and frozen constants ────────────────────────────

  describe("A — authority, field/group domains and frozen constants", () => {
    it("both producers carry the frozen curve parameters", () => {
      for (const P of PRODUCERS) {
        expect(P.subgroupOrder, `${P.name} l`).to.equal(PINNED_L);
        expect(P.curveOrder, `${P.name} n`).to.equal(PINNED_N);
        expect(P.cofactor, `${P.name} h`).to.equal(PINNED_COFACTOR);
        expect(P.paramA, `${P.name} a`).to.equal(PINNED_A);
        expect(P.paramD, `${P.name} d`).to.equal(PINNED_D);
        expect(P.basePoint.x, `${P.name} B.x`).to.equal(PINNED_BASE_X);
        expect(P.basePoint.y, `${P.name} B.y`).to.equal(PINNED_BASE_Y);
      }
    });

    it("the three moduli are distinct, and l < r", () => {
      // Conflating any two of these is the exact error the frozen record warns about.
      expect(PINNED_L).to.not.equal(PINNED_R);
      expect(PINNED_R).to.not.equal(PINNED_BN254_BASE_FIELD_P);
      expect(PINNED_L).to.not.equal(PINNED_BN254_BASE_FIELD_P);
      expect(PINNED_L < PINNED_R).to.equal(true);
      expect(PINNED_N).to.equal(PINNED_COFACTOR * PINNED_L);
    });

    it("B is on the curve and has order exactly l", () => {
      const B = REF.REFERENCE_BASE_POINT;
      expect(REF.referenceIsOnCurve(B), "B on curve").to.equal(true);
      expect(
        REF.referenceIsIdentity(REF.referenceScalarMultiply(B, PINNED_L)),
        "l*B is the identity"
      ).to.equal(true);
      expect(
        REF.referenceIsIdentity(
          REF.referenceScalarMultiply(B, PINNED_L / 2n + 1n)
        ),
        "B has no smaller obvious order"
      ).to.equal(false);
    });

    it("B = 8*G, and the full-order generator is NOT the delivery base point", () => {
      const G = REF.REFERENCE_FULL_ORDER_GENERATOR;
      expect(G.x).to.equal(PINNED_GENERATOR_X);
      expect(G.y).to.equal(PINNED_GENERATOR_Y);
      const eightG = REF.referenceScalarMultiply(G, PINNED_COFACTOR);
      expect(eightG.x, "8*G.x").to.equal(PINNED_BASE_X);
      expect(eightG.y, "8*G.y").to.equal(PINNED_BASE_Y);
      for (const P of PRODUCERS) {
        expect(P.basePoint.x, `${P.name} must not use G`).to.not.equal(
          PINNED_GENERATOR_X
        );
      }
      // G itself is NOT in the prime-order subgroup, which is why it cannot stand in.
      expect(REF.referenceIsInPrimeOrderSubgroup(G)).to.equal(false);
    });

    it("CS-08 comes from the frozen registry; B08 allocates no numeral", () => {
      expect(TAG_PSR1_V1_OUTPUT_DERIVE, "registry CS-08").to.equal(PINNED_CS08);
      expect(REF.REFERENCE_CS08_TAG, "P1 CS-08").to.equal(PINNED_CS08);
      for (const P of PRODUCERS) {
        const t = P.transcript(1n, sampleCtx(), 0);
        expect(t[0], `${P.name} transcript position 0`).to.equal(PINNED_CS08);
      }
    });

    it("the governed selector set is exactly {0,1,2,3,4,6,7,8} and omits 5", () => {
      for (const P of PRODUCERS) {
        expect([...P.governedSelectors], P.name).to.deep.equal(
          PINNED_GOVERNED_SELECTORS
        );
        expect([...P.payloadSelectors], P.name).to.deep.equal(
          PINNED_PAYLOAD_SELECTORS
        );
        expect(
          P.governedSelectors.includes(PINNED_SELECTOR_OWN_ABSENT),
          `${P.name} must not govern k = 5`
        ).to.equal(false);
      }
      expect(PINNED_GOVERNED_SELECTORS).to.have.lengthOf(8);
      expect(PINNED_PAYLOAD_SELECTORS).to.have.lengthOf(
        PINNED_PAYLOAD_CARDINALITY
      );
    });

    it("the transcript shape is arity 9 / 8 children / t = 10, inside the bound 12", () => {
      for (const P of PRODUCERS) {
        const t = P.transcript(1n, sampleCtx(), 0);
        expect(t, `${P.name} external arity`).to.have.lengthOf(
          PINNED_EXTERNAL_ARITY
        );
        expect(t.length - 1, `${P.name} child count`).to.equal(
          PINNED_CHILD_COUNT
        );
        expect(t.length - 1 + 2, `${P.name} natural width`).to.equal(
          PINNED_NATURAL_WIDTH
        );
        expect(PINNED_NATURAL_WIDTH).to.be.at.most(PINNED_ARITY_BOUND);
      }
    });

    it("the scalar gate admits [1, l-1] and refuses everything outside it", () => {
      for (const P of PRODUCERS) {
        expect(() => P.ownFromSecret(1n), `${P.name} sk = 1`).to.not.throw();
        expect(
          () => P.ownFromSecret(PINNED_L - 1n),
          `${P.name} sk = l-1`
        ).to.not.throw();
        for (const bad of [0n, -1n, PINNED_L, PINNED_L + 1n])
          expect(
            () => P.ownFromSecret(bad),
            `${P.name} must refuse scalar ${bad}`
          ).to.throw();
      }
    });

    it("scalar validity is NOT Fr validity: l is a canonical Fr and an invalid scalar", () => {
      // l < r, so l is a perfectly canonical field element. It is still out of the
      // scalar domain, and reducing it modulo l would silently turn it into zero.
      expect(PINNED_L < PINNED_R).to.equal(true);
      for (const P of PRODUCERS) {
        expect(() => P.ownFromSecret(PINNED_L)).to.throw();
        // The same numeral is accepted where an Fr is expected.
        expect(() => P.transcript(PINNED_L, sampleCtx(), 0)).to.not.throw();
      }
    });
  });

  // ── B — DECODE_E1, H1 and H2 ───────────────────────────────────────────────

  describe("B — DECODE_E1, with the H1 and H2 guards", () => {
    it("decodes a genuine key and round-trips its x-coordinate", () => {
      for (const P of PRODUCERS) {
        for (const t of computedFor(P))
          for (const s of t.slots) {
            const pt = P.decodeE1(s.own);
            expect(pt.x, `${P.name} decode(own).x`).to.equal(s.own);
            expect(
              REF.referenceIsOnCurve(pt),
              `${P.name} decoded point on curve`
            ).to.equal(true);
            expect(
              REF.referenceIsInPrimeOrderSubgroup(pt),
              `${P.name} decoded point in subgroup`
            ).to.equal(true);
          }
      }
    });

    it("both producers decode every corpus key to the SAME point", () => {
      const ref = computedFor(P1);
      const prod = computedFor(P2);
      for (let i = 0; i < ref.length; i++)
        for (let j = 0; j < ref[i].slots.length; j++) {
          const a = P1.decodeE1(ref[i].slots[j].own);
          const b = P2.decodeE1(prod[i].slots[j].own);
          expect(a.x).to.equal(b.x);
          expect(a.y).to.equal(b.y);
        }
    });

    it("a noncanonical x is REFUSED and never reduced", () => {
      for (const P of PRODUCERS)
        for (const bad of [PINNED_R, PINNED_R + 1n, 2n * PINNED_R + 1n, -1n])
          expect(
            () => P.decodeE1(bad),
            `${P.name} must refuse noncanonical ${bad}`
          ).to.throw();
    });

    it("H2 — x = 1 has NO curve solution, revalidated here before use", () => {
      // Independently established: y^2 is a quadratic NONRESIDUE, so no y exists.
      const { y2 } = localY2(1n);
      expect(localLegendre(y2), "x = 1 must be a nonresidue").to.equal(-1);
      for (const P of PRODUCERS)
        expect(() => P.decodeE1(1n), P.name).to.throw(/no curve solution/i);
    });

    it("H2 — x = 2 IS curve-solvable yet has NO subgroup candidate", () => {
      // Independently established: y^2 is a RESIDUE, so a curve point exists. The
      // rejection therefore cannot be coming from the square-root step, which is
      // exactly what makes the subgroup test load-bearing.
      const { y2 } = localY2(2n);
      expect(localLegendre(y2), "x = 2 must be a residue").to.equal(1);
      for (const P of PRODUCERS)
        expect(() => P.decodeE1(2n), P.name).to.throw(/subgroup/i);
    });

    it("curve solvability does NOT imply subgroup membership", () => {
      // The general statement behind the x = 2 witness: a square root exists and both
      // candidate points sit on the curve, yet neither is in the prime-order subgroup.
      const { y2 } = localY2(2n);
      const root = REF.referenceSquareRoot(y2);
      expect(root, "a root exists").to.not.equal(null);
      const y = root as bigint;
      const candidates = [
        { x: 2n, y },
        { x: 2n, y: localMod(-y) },
      ];
      for (const c of candidates) {
        expect(REF.referenceIsOnCurve(c), "candidate is on the curve").to.equal(
          true
        );
        expect(
          REF.referenceIsInPrimeOrderSubgroup(c),
          "candidate is NOT in the subgroup"
        ).to.equal(false);
      }
    });

    it("H2 — the identity is in the subgroup and is STILL refused as a key", () => {
      // Derived from the E1 rule rather than assumed: x = 0 gives y^2 = 1, whose roots
      // are +/-1. (0, 1) is the identity and IS a subgroup member; (0, -1) is not.
      // So the subgroup test alone would accept here, and the separate nonidentity
      // check is what rejects.
      const { num, den, y2 } = localY2(0n);
      expect(num).to.equal(1n);
      expect(den).to.equal(1n);
      expect(y2).to.equal(1n);
      const identity = { x: 0n, y: 1n };
      const other = { x: 0n, y: localMod(-1n) };
      expect(REF.referenceIsInPrimeOrderSubgroup(identity)).to.equal(true);
      expect(REF.referenceIsInPrimeOrderSubgroup(other)).to.equal(false);
      for (const P of PRODUCERS)
        expect(() => P.decodeE1(0n), P.name).to.throw(/identity/i);
    });

    it("the three rejection categories are DISTINCT, not one collapsed error", () => {
      for (const P of PRODUCERS) {
        const messages = [1n, 2n, 0n].map((x) => {
          try {
            P.decodeE1(x);
            return "ACCEPTED";
          } catch (err) {
            return (err as Error).message;
          }
        });
        expect(
          new Set(messages).size,
          `${P.name} distinct categories`
        ).to.equal(3);
        expect(messages).to.not.include("ACCEPTED");
      }
    });

    it("H1 — residuosity is decided correctly, so a nonsquare never reaches sqrt", () => {
      // The ordinary path must DECIDE residuosity rather than discover it by trying a
      // root. This checks the production predicate against independent arithmetic on
      // every negative and positive x the suite uses.
      for (const x of [1n, 2n, 0n, 5n]) {
        const { y2 } = localY2(x);
        expect(
          PROD.psr1V1DeliveryIsQuadraticResidue(y2),
          `production residuosity at x = ${x}`
        ).to.equal(localLegendre(y2) >= 0);
      }
      // The nonresidue is then rejected DETERMINISTICALLY, by the decidable predicate
      // above rather than by anything observed about how long a backend runs.
      //
      // WALL-CLOCK DURATION IS NOT A CONFORMANCE PREDICATE. Whether an unguarded
      // square-root backend terminates on a nonsquare is an implementation
      // observation, recorded out of repository as diagnostic evidence only. The
      // semantic predicate is residuosity, which is decidable, and the ordering guard
      // below proves the gate precedes the root call.
      expect(() => P2.decodeE1(1n)).to.throw(/no curve solution/i);
      expect(() => P1.decodeE1(1n)).to.throw(/no curve solution/i);
    });

    it("a returned square root is verified by substitution", () => {
      const { y2 } = localY2(5n);
      const root = REF.referenceSquareRoot(y2) as bigint;
      expect((root * root) % PINNED_R).to.equal(y2);
      expect(REF.referenceSquareRoot(localY2(1n).y2), "nonresidue").to.equal(
        null
      );
      expect(REF.referenceSquareRoot(0n), "zero handled explicitly").to.equal(
        0n
      );
    });

    it("the denominator can never vanish for a canonical x, and is gated anyway", () => {
      // `1/d` is a nonresidue in F_r, so `1 - d*x^2 = 0` has no solution. The gate is
      // fail-closed rather than load-bearing, and adds no rejection case.
      const dInverse = localModPow(PINNED_D, PINNED_R - 2n);
      expect(
        localLegendre(dInverse),
        "1/d must be a nonresidue for the gate to be unreachable"
      ).to.equal(-1);
    });
  });

  // ── C — D-01: DH agreement ─────────────────────────────────────────────────

  describe("D-01 — constructor / recipient key agreement", () => {
    it("constructor and recipient reach the SAME FULL POINT, not merely the same x", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            expect(
              s.constructorShared.x,
              `${P.name} ${t.label} slot ${s.outputSlot} x`
            ).to.equal(s.recipientShared.x);
            expect(
              s.constructorShared.y,
              `${P.name} ${t.label} slot ${s.outputSlot} y`
            ).to.equal(s.recipientShared.y);
          }
    });

    it("the shared point is a nonidentity prime-order point", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            expect(REF.referenceIsOnCurve(s.constructorShared)).to.equal(true);
            expect(
              REF.referenceIsInPrimeOrderSubgroup(s.constructorShared)
            ).to.equal(true);
            expect(REF.referenceIsIdentity(s.constructorShared)).to.equal(
              false
            );
          }
    });

    it("the two producers agree on E, own and x(S) for every vector", () => {
      const ref = computedFor(P1);
      const prod = computedFor(P2);
      expect(ref.length).to.equal(prod.length);
      for (let i = 0; i < ref.length; i++) {
        expect(ref[i].ephemeralPublic, `${ref[i].label} E`).to.equal(
          prod[i].ephemeralPublic
        );
        expect(ref[i].ephemeralPoint.y, `${ref[i].label} E_pt.y`).to.equal(
          prod[i].ephemeralPoint.y
        );
        for (let j = 0; j < ref[i].slots.length; j++) {
          expect(ref[i].slots[j].own).to.equal(prod[i].slots[j].own);
          expect(ref[i].slots[j].constructorShared.x).to.equal(
            prod[i].slots[j].constructorShared.x
          );
          expect(ref[i].slots[j].constructorShared.y).to.equal(
            prod[i].slots[j].constructorShared.y
          );
        }
      }
    });

    it("agreement holds at BOTH ends of the scalar domain", () => {
      for (const P of PRODUCERS) {
        const edge = computedFor(P).find(
          (t) => t.label === "T4-scalar-domain-edges"
        ) as ComputedTransition;
        expect(edge.slots[0].sk).to.equal(1n);
        expect(edge.slots[1].sk).to.equal(PINNED_L - 1n);
        for (const s of edge.slots) {
          expect(s.constructorShared.x).to.equal(s.recipientShared.x);
          expect(s.constructorShared.y).to.equal(s.recipientShared.y);
        }
      }
    });

    it("downstream derivations agree wherever the shared point agrees", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            for (const k of PINNED_GOVERNED_SELECTORS)
              expect(
                P.mask(s.recipientShared.x, s.ctx, k),
                `${P.name} ${t.label} slot ${s.outputSlot} k=${k}`
              ).to.equal(s.masks.get(k));
    });

    it("ONE transition scalar serves BOTH output slots, producing ONE E", () => {
      for (const P of PRODUCERS) {
        const built = P.constructorDelivery(
          REF.REFERENCE_CORPUS_E,
          BIND,
          computedFor(P)[0].slots.map((s) => ({
            outputSlot: s.outputSlot,
            own: s.own,
            plaintext: s.plaintext,
          }))
        );
        expect(built.slots).to.have.lengthOf(2);
        const es = new Set(built.slots.map(() => built.ephemeralPublic));
        expect(es.size, "exactly one E across both slots").to.equal(1);
        expect(built.ephemeralPublic).to.equal(
          computedFor(P)[0].ephemeralPublic
        );
      }
    });

    it("a duplicated output slot is refused rather than silently overwritten", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        expect(() =>
          P.constructorDelivery(REF.REFERENCE_CORPUS_E, BIND, [
            { outputSlot: 1, own: s.own, plaintext: s.plaintext },
            { outputSlot: 1, own: s.own, plaintext: s.plaintext },
          ])
        ).to.throw();
      }
    });
  });

  // ── D — D-02: the complete derivation transcript ───────────────────────────

  describe("D-02 — the complete derivation transcript", () => {
    it("every position of the transcript is exactly as frozen, for both slots", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            for (const k of PINNED_GOVERNED_SELECTORS) {
              const expected = [
                PINNED_CS08,
                BigInt(k),
                s.constructorShared.x,
                t.ephemeralPublic,
                BigInt(s.outputSlot),
                BIND.b01,
                BIND.b02,
                BIND.b03,
                BIND.b04,
              ];
              expect(
                [...P.transcript(s.constructorShared.x, s.ctx, k)],
                `${P.name} ${t.label} slot ${s.outputSlot} k=${k}`
              ).to.deep.equal(expected);
            }
    });

    it("covers both slot numerals and all eight selectors", () => {
      const seenSlots = new Set<number>();
      const seenSelectors = new Set<number>();
      for (const t of computedFor(P1))
        for (const s of t.slots) {
          seenSlots.add(s.outputSlot);
          for (const k of s.masks.keys()) seenSelectors.add(k);
        }
      expect([...seenSlots].sort()).to.deep.equal([1, 2]);
      expect([...seenSelectors].sort((a, b) => a - b)).to.deep.equal(
        PINNED_GOVERNED_SELECTORS
      );
    });

    it("the slot numeral is ONE-BASED, and an array offset is never hashed", () => {
      for (const P of PRODUCERS) {
        const t = computedFor(P)[0];
        // Slot 1 lives at array offset 0. Position 4 must carry 1, not 0.
        expect(
          P.transcript(t.slots[0].constructorShared.x, t.slots[0].ctx, 0)[4]
        ).to.equal(1n);
        expect(
          P.transcript(t.slots[1].constructorShared.x, t.slots[1].ctx, 0)[4]
        ).to.equal(2n);
        // A zero-based slot is outside the envelope and is refused outright.
        expect(() =>
          P.mask(
            t.slots[0].constructorShared.x,
            { ...t.slots[0].ctx, outputSlot: 0 },
            0
          )
        ).to.throw();
        expect(() =>
          P.mask(
            t.slots[0].constructorShared.x,
            { ...t.slots[0].ctx, outputSlot: 3 },
            0
          )
        ).to.throw();
      }
    });

    it("r_o = D_o(7) and nk_o = D_o(8), and Derive returns exactly those two", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            const derived = P.derive(s.sk, s.ctx);
            expect(Object.keys(derived).sort()).to.deep.equal(["nk", "r"]);
            expect(derived.r, "r = D(7)").to.equal(
              s.masks.get(PINNED_SELECTOR_R)
            );
            expect(derived.nk, "nk = D(8)").to.equal(
              s.masks.get(PINNED_SELECTOR_NK)
            );
          }
    });

    it("selector 5 has NO derivation role and is refused, never normalized", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        expect(() => P.mask(s.constructorShared.x, s.ctx, 5)).to.throw(/own/i);
        for (const bad of [-1, 9, 1.5, 100])
          expect(() => P.mask(s.constructorShared.x, s.ctx, bad)).to.throw();
      }
    });

    it("both producers compute identical masks at every selector and slot", () => {
      const ref = computedFor(P1);
      const prod = computedFor(P2);
      for (let i = 0; i < ref.length; i++)
        for (let j = 0; j < ref[i].slots.length; j++)
          for (const k of PINNED_GOVERNED_SELECTORS)
            expect(
              ref[i].slots[j].masks.get(k),
              `${ref[i].label} slot ${ref[i].slots[j].outputSlot} k=${k}`
            ).to.equal(prod[i].slots[j].masks.get(k));
    });

    it("every derived value is a canonical Fr and is never treated as a scalar", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            for (const k of PINNED_GOVERNED_SELECTORS) {
              const v = s.masks.get(k) as bigint;
              expect(v >= 0n && v < PINNED_R, `k=${k} canonical`).to.equal(
                true
              );
            }
    });

    it("a zero D value would be legitimate: D is not gated by scalar validity", () => {
      // Scalar zero is invalid for e and sk. That rule belongs to the OTHER domain and
      // must not leak into the derivation output, so no producer rejects on D = 0.
      // No corpus row happens to be zero; what is asserted is that the derivation path
      // contains no zero-output rejection at all.
      expect(productionCode).to.not.match(/D_?o?\s*===\s*0n\s*\)\s*throw/);
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            expect(() =>
              P.mask(s.constructorShared.x, s.ctx, 0)
            ).to.not.throw();
    });
  });

  // ── E — D-03: the delivery round trip ──────────────────────────────────────

  describe("D-03 — delivery round trip and same-slot correspondence", () => {
    it("DEC(ENC(m)) = m for all six components, at both slots", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            expect(s.payload).to.have.lengthOf(PINNED_PAYLOAD_CARDINALITY);
            expect(
              [...s.recovered.plaintext],
              `${P.name} ${t.label} slot ${s.outputSlot}`
            ).to.deep.equal([...s.plaintext]);
          }
    });

    it("component k is masked by D(k) and by no other value", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            PINNED_PAYLOAD_SELECTORS.forEach((k, i) => {
              const expected =
                (s.plaintext[i] + (s.masks.get(k) as bigint)) % PINNED_R;
              expect(
                s.payload[i],
                `${P.name} ${t.label} slot ${s.outputSlot} component ${k}`
              ).to.equal(expected);
            });
    });

    it("modular subtraction is canonicalized and never goes negative", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        // A ciphertext strictly below its mask forces the wrap-around branch.
        const forced = [0n, 0n, 0n, 0n, 0n, 0n] as Payload;
        const out = P.decrypt(forced, s.constructorShared.x, s.ctx);
        out.forEach((v, i) => {
          expect(v >= 0n && v < PINNED_R, `component ${i} canonical`).to.equal(
            true
          );
          const k = PINNED_PAYLOAD_SELECTORS[i];
          expect(v).to.equal(
            (PINNED_R - (s.masks.get(k) as bigint)) % PINNED_R
          );
        });
      }
    });

    it("the reconstructed NINE-atom opening commits to the same-slot C_o", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            const opening = openingFrom(s);
            // Six transported atoms, own reconstructed as Pub(sk), r and nk derived.
            expect(
              1 + 4 + 1 + 1 + 1 + 1,
              "nine atoms under the current encoding"
            ).to.equal(PINNED_OPENING_ATOM_COUNT);
            expect(opening.own, "own = Pub(sk_o)").to.equal(s.own);
            const direct = computeLeafCommitment({
              g0: s.plaintext[0],
              slots: [
                { tau: s.plaintext[1], delta: s.plaintext[2] },
                { tau: s.plaintext[3], delta: s.plaintext[4] },
              ],
              own: s.own,
              dom: s.plaintext[5],
              r: s.r,
              nk: s.nk,
            }).leafCommitment;
            expect(
              commitmentOf(s),
              `${P.name} ${t.label} slot ${s.outputSlot}`
            ).to.equal(direct);
          }
    });

    it("both producers reach the same ciphertext, opening and commitment", () => {
      const ref = computedFor(P1);
      const prod = computedFor(P2);
      for (let i = 0; i < ref.length; i++)
        for (let j = 0; j < ref[i].slots.length; j++) {
          expect([...ref[i].slots[j].payload]).to.deep.equal([
            ...prod[i].slots[j].payload,
          ]);
          expect(ref[i].slots[j].recovered.own).to.equal(
            prod[i].slots[j].recovered.own
          );
          expect(commitmentOf(ref[i].slots[j])).to.equal(
            commitmentOf(prod[i].slots[j])
          );
        }
    });

    it("the six ciphertext components are committed by the SAME-SLOT B12", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            const same = psr1V1B12(
              s.outputSlot,
              s.payload.map((v) => v)
            );
            const wrongSlot = psr1V1B12(
              s.outputSlot === 1 ? 2 : 1,
              s.payload.map((v) => v)
            );
            expect(same, "same-slot B12 is well defined").to.be.a("bigint");
            expect(
              same,
              "the payload commitment is slot-specific"
            ).to.not.equal(wrongSlot);
          }
    });

    it("WRONG-SLOT NEGATIVE — recovering under the other slot does not open", () => {
      for (const P of PRODUCERS) {
        const t = computedFor(P)[0];
        const slot1 = t.slots[0];
        const slot2 = t.slots[1];
        // Slot 1's ciphertext, recovered against slot 2's context, must not yield
        // slot 1's plaintext: the slot numeral is inside the derivation transcript.
        const crossed = P.recover(slot1.sk, slot2.ctx, slot1.payload);
        expect([...crossed.plaintext]).to.not.deep.equal([...slot1.plaintext]);
        expect(commitmentOf(slot1)).to.not.equal(commitmentOf(slot2));
      }
    });

    it("a payload of the wrong width is refused; there is no length field", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        for (const bad of [
          [] as unknown as Payload,
          s.payload.slice(0, 5) as unknown as Payload,
          [...s.payload, 0n] as unknown as Payload,
        ])
          expect(() => P.recover(s.sk, s.ctx, bad)).to.throw();
      }
    });

    it("a malformed ciphertext component is refused, never reduced", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const bad = [...s.payload] as bigint[];
        bad[2] = PINNED_R;
        expect(() =>
          P.recover(s.sk, s.ctx, bad as unknown as Payload)
        ).to.throw();
      }
    });
  });

  // ── F — D-04: D-MASK-ONCE derivation-side evidence ─────────────────────────

  describe("D-04 — D-MASK-ONCE derivation-side evidence (finite witnesses only)", () => {
    it("same E, same owner, different o: the transcripts differ at position 4", () => {
      for (const P of PRODUCERS) {
        const t = computedFor(P).find(
          (x) => x.label === "T3-same-recipient-both-slots"
        ) as ComputedTransition;
        const a = P.transcript(
          t.slots[0].constructorShared.x,
          t.slots[0].ctx,
          0
        );
        const b = P.transcript(
          t.slots[1].constructorShared.x,
          t.slots[1].ctx,
          0
        );
        expect(a[4]).to.not.equal(b[4]);
        // Every OTHER position is identical here — this is the disclosed frozen case
        // where all slot separation comes from o and from nothing else.
        for (const pos of [0, 1, 2, 3, 5, 6, 7, 8])
          expect(a[pos], `position ${pos}`).to.equal(b[pos]);
      }
    });

    it("the disclosed case really does share x(S) across both slots", () => {
      for (const P of PRODUCERS) {
        const t = computedFor(P).find(
          (x) => x.label === "T3-same-recipient-both-slots"
        ) as ComputedTransition;
        expect(t.slots[0].own).to.equal(t.slots[1].own);
        expect(t.slots[0].constructorShared.x).to.equal(
          t.slots[1].constructorShared.x
        );
        expect(t.slots[0].constructorShared.y).to.equal(
          t.slots[1].constructorShared.y
        );
      }
    });

    it("same o, different k: the transcripts differ at position 1", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const a = P.transcript(s.constructorShared.x, s.ctx, 0);
        const b = P.transcript(s.constructorShared.x, s.ctx, 1);
        expect(a[1]).to.not.equal(b[1]);
        for (const pos of [0, 2, 3, 4, 5, 6, 7, 8])
          expect(a[pos], `position ${pos}`).to.equal(b[pos]);
      }
    });

    it("a changed E moves position 3 and nothing else structural", () => {
      for (const P of PRODUCERS) {
        const ts = computedFor(P);
        const t1 = ts[0];
        const t2 = ts[1];
        expect(t1.ephemeralPublic).to.not.equal(t2.ephemeralPublic);
        const a = P.transcript(
          t1.slots[0].constructorShared.x,
          t1.slots[0].ctx,
          0
        );
        const b = P.transcript(
          t2.slots[0].constructorShared.x,
          t2.slots[0].ctx,
          0
        );
        expect(a[3], "position 3 carries E").to.not.equal(b[3]);
        for (const pos of [0, 1, 4, 5, 6, 7, 8])
          expect(a[pos], `position ${pos}`).to.equal(b[pos]);
      }
    });

    it("an identical transcript reproduces an IDENTICAL mask — the derivation is pure", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        for (const k of PINNED_GOVERNED_SELECTORS) {
          const first = P.mask(s.constructorShared.x, s.ctx, k);
          const second = P.mask(s.constructorShared.x, s.ctx, k);
          expect(first).to.equal(second);
          expect(first).to.equal(s.masks.get(k));
        }
      }
    });

    it("FINITE observed distinctness for the enumerated witnesses ONLY", () => {
      // These are observations about specific outputs. They are NOT a theorem that
      // different transcripts must produce different masks; output separation is a
      // computational assumption, and no collision-impossibility claim is made here.
      for (const P of PRODUCERS) {
        const ts = computedFor(P);
        const t1 = ts[0];
        const t2 = ts[1];
        const t3 = ts[2];
        expect(t3.slots[0].masks.get(0)).to.not.equal(t3.slots[1].masks.get(0));
        expect(t1.slots[0].masks.get(0)).to.not.equal(t1.slots[0].masks.get(1));
        expect(t1.slots[0].masks.get(0)).to.not.equal(t2.slots[0].masks.get(0));
      }
    });

    it("B08 holds NO reuse registry and NO state: the boundary is stated, not simulated", () => {
      // The accepted-transition single-use mechanism belongs to a later batch. A test
      // asserting a runtime mechanism that does not yet exist would be unfirable, so
      // what is checked here is the ABSENCE of any such state in this batch.
      // SCOPE: MODULE-LEVEL declarations in lib/psr1/delivery.ts, comment-stripped.
      // A collection declared INSIDE a function is ordinary local working memory — the
      // duplicate-slot check in the constructor entry point is one — and is not state
      // that survives a call. What would constitute a reuse registry is a module-level
      // collection that accumulates across calls, and there is none.
      expect(
        productionCode,
        "no module-level collection may accumulate across calls"
      ).to.not.match(
        /^(?:export\s+)?(?:const|let|var)\s+\w+[^=\n]*=\s*new\s+(?:Map|Set|WeakMap|WeakSet)\b/m
      );
      expect(productionCode).to.not.match(
        /\bseenE\b|\breuseRegistry\b|\busedEphemeral\b/
      );
      // Calling the same derivation twice with identical inputs succeeds both times:
      // nothing is consumed, marked or exhausted.
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        expect(() => P.derive(s.sk, s.ctx)).to.not.throw();
        expect(() => P.derive(s.sk, s.ctx)).to.not.throw();
      }
    });
  });

  // ── G — D-05: selector separation evidence ─────────────────────────────────

  describe("D-05 — selector separation evidence across all eight selectors", () => {
    it("all eight governed selectors are exercised", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        for (const k of PINNED_GOVERNED_SELECTORS)
          expect(s.masks.has(k), `selector ${k} exercised`).to.equal(true);
        expect(s.masks.size).to.equal(8);
      }
    });

    it("the selector to component mapping is exact", () => {
      // 0 = g0, 1 = tau_1, 2 = delta_1, 3 = tau_2, 4 = delta_2, 6 = dom.
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        PINNED_PAYLOAD_SELECTORS.forEach((k, i) => {
          const recoveredComponent = s.recovered.plaintext[i];
          expect(recoveredComponent).to.equal(s.plaintext[i]);
          expect(
            (s.payload[i] - (s.masks.get(k) as bigint) + PINNED_R) % PINNED_R
          ).to.equal(recoveredComponent);
        });
        expect(s.masks.get(PINNED_SELECTOR_R)).to.equal(s.r);
        expect(s.masks.get(PINNED_SELECTOR_NK)).to.equal(s.nk);
      }
    });

    it("FINITE separation: the eight observed masks are pairwise distinct here", () => {
      // Observed distinctness for THESE eight outputs. It is compatibility evidence,
      // not proof of PRF independence and not a collision-impossibility claim.
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const values = PINNED_GOVERNED_SELECTORS.map((k) => s.masks.get(k));
        expect(new Set(values.map(String)).size, P.name).to.equal(8);
      }
    });

    it("r and nk are derived, canonical Fr, and NOT transported", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            expect(s.payload).to.have.lengthOf(PINNED_PAYLOAD_CARDINALITY);
            expect([...s.payload]).to.not.include(s.r);
            expect([...s.payload]).to.not.include(s.nk);
            expect([...s.payload]).to.not.include(s.own);
            expect(s.r >= 0n && s.r < PINNED_R).to.equal(true);
            expect(s.nk >= 0n && s.nk < PINNED_R).to.equal(true);
          }
    });
  });

  // ── H — the six Family-D riders ────────────────────────────────────────────

  describe("D-COMPLETE — the whole opening, nk included", () => {
    it("recovery yields all nine atoms, not merely the six transported ones", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots) {
            expect(s.recovered.plaintext).to.have.lengthOf(6);
            expect(s.recovered.own, "own reconstructed locally").to.equal(
              s.own
            );
            expect(s.recovered.r, "r derived").to.equal(s.r);
            expect(s.recovered.nk, "nk derived").to.equal(s.nk);
          }
    });

    it("withholding ANY required piece breaks the exact commitment correspondence", () => {
      // The named attack is "deliver everything but nk": the note becomes visible and
      // unspendable. Each omission below stands in for one withheld piece.
      const P = P1;
      const s = computedFor(P)[0].slots[0];
      const good = commitmentOf(s);
      const base = {
        g0: s.plaintext[0],
        slots: [
          { tau: s.plaintext[1], delta: s.plaintext[2] },
          { tau: s.plaintext[3], delta: s.plaintext[4] },
        ] as [{ tau: bigint; delta: bigint }, { tau: bigint; delta: bigint }],
        own: s.own,
        dom: s.plaintext[5],
        r: s.r,
        nk: s.nk,
      };
      expect(computeLeafCommitment(base).leafCommitment).to.equal(good);

      const withheld = [
        { ...base, nk: 0n },
        { ...base, r: 0n },
        { ...base, own: REF.referenceOwnFromSecret(REF.REFERENCE_CORPUS_SK2) },
        { ...base, g0: 0n },
        { ...base, dom: 0n },
        {
          ...base,
          slots: [{ tau: 0n, delta: base.slots[0].delta }, base.slots[1]] as [
            { tau: bigint; delta: bigint },
            { tau: bigint; delta: bigint }
          ],
        },
      ];
      for (const w of withheld)
        expect(
          computeLeafCommitment(w).leafCommitment,
          "an incomplete opening must not match C_o"
        ).to.not.equal(good);
    });

    it("six transported plus own, r and nk is NINE physical atoms", () => {
      expect(
        PINNED_PAYLOAD_CARDINALITY + 3,
        "six transported + own + r + nk"
      ).to.equal(PINNED_OPENING_ATOM_COUNT);
      // Kept distinct from the higher-level five-component tuple terminology: this is
      // the PHYSICAL atom count under the current encoding, not that tuple's arity.
    });
  });

  describe("D-CLOSED — no post-acceptance input is admissible", () => {
    it("recovery depends only on sk, bound public context and the payload", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const plain = P.recover(s.sk, s.ctx, s.payload);
        expect([...plain.plaintext]).to.deep.equal([...s.plaintext]);
      }
    });

    it("the API schema admits no coordinator secret, later message or callback", () => {
      // Authority's own failing case is "the coordinator will send the opening after
      // acceptance". This tests the actual schema: extra fields are not read, so no
      // post-acceptance parameter can influence the result.
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const baseline = P.recover(s.sk, s.ctx, s.payload);
        const pollutedCtx = {
          ...s.ctx,
          coordinatorSecret: 42n,
          postAcceptanceMessage: 7n,
          callback: () => 0n,
          sharedPoint: { x: 1n, y: 1n },
          constructorEphemeralScalar: REF.REFERENCE_CORPUS_E,
        } as unknown as Ctx;
        const polluted = P.recover(s.sk, pollutedCtx, s.payload);
        expect([...polluted.plaintext]).to.deep.equal([...baseline.plaintext]);
        expect(polluted.r).to.equal(baseline.r);
        expect(polluted.nk).to.equal(baseline.nk);
      }
    });

    it("the declared recipient input carries exactly two semantic members", () => {
      // SCOPE: the interface declarations in lib/psr1/delivery.ts only. This shows the
      // declared schema, and does not prove anything about other modules.
      const decl = interfaceBody(productionCode, "Psr1V1RecipientInput");
      const fields = fieldNames(decl);
      expect(fields.sort()).to.deep.equal(["context", "recipientSecret"]);
      const recoverDecl = interfaceBody(
        productionCode,
        "Psr1V1RecipientRecoverInput"
      );
      expect(fieldNames(recoverDecl).sort()).to.deep.equal(["payload"]);
    });

    it("the public context is closed: exactly E, o and B01-B04", () => {
      const decl = interfaceBody(productionCode, "Psr1V1DeliveryPublicContext");
      expect(fieldNames(decl).sort()).to.deep.equal([
        "b01",
        "b02",
        "b03",
        "b04",
        "ephemeralPublic",
        "outputSlot",
      ]);
    });
  });

  describe("D-EXACT — same-slot correspondence, not economic equivalence", () => {
    it("the opening matches the commitment bound AT THAT SLOT", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            expect(commitmentOf(s)).to.equal(
              computeLeafCommitment(openingFrom(s)).leafCommitment
            );
    });

    it("an economically identical output at the OTHER slot does not discharge it", () => {
      // Two slots carrying the SAME plaintext still commit differently, because r and
      // nk are slot-separated. Economic equality is not correspondence.
      for (const P of PRODUCERS) {
        const t = computedFor(P).find(
          (x) => x.label === "T3-same-recipient-both-slots"
        ) as ComputedTransition;
        const a = t.slots[0];
        const b = t.slots[1];
        const economicallyEqual = {
          g0: a.plaintext[0],
          slots: [
            { tau: a.plaintext[1], delta: a.plaintext[2] },
            { tau: a.plaintext[3], delta: a.plaintext[4] },
          ] as [{ tau: bigint; delta: bigint }, { tau: bigint; delta: bigint }],
          own: a.own,
          dom: a.plaintext[5],
          r: b.r,
          nk: b.nk,
        };
        expect(
          computeLeafCommitment(economicallyEqual).leafCommitment
        ).to.not.equal(commitmentOf(a));
      }
    });

    it("C_o is never an input to the derivation transcript", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const c = commitmentOf(s);
        const transcript = P.transcript(s.constructorShared.x, s.ctx, 0);
        expect([...transcript]).to.not.include(c);
        expect(transcript).to.have.lengthOf(PINNED_EXTERNAL_ARITY);
      }
    });
  });

  describe("D-NOSIG — signer status is not an input and not a substitute", () => {
    it("CONSERVATIVE POLICY GUARD — no signature field in the delivery input schema", () => {
      // SCOPE: the exported interface DECLARATIONS in lib/psr1/delivery.ts and
      // tests/reference/psr1_v1/delivery.ts, comment-stripped.
      // PROVES: neither declared delivery input carries a signer, signature or AUTH
      //   member, so signer status cannot be passed to this computation.
      // DOES NOT PROVE: that no signature bytes exist anywhere in PSR-1, that other
      //   modules are signature-free, or that every predicate is independent of every
      //   public field. A mention in prose is not a dependency and is not checked.
      const shapes = [
        "Psr1V1RecipientInput",
        "Psr1V1RecipientRecoverInput",
        "Psr1V1DeliveryPublicContext",
        "Psr1V1DeliveryBindContext",
        "Psr1V1ConstructorSlotInput",
        "Psr1V1ConstructorTransitionInput",
      ];
      for (const shape of shapes) {
        const fields = fieldNames(interfaceBody(productionCode, shape));
        for (const f of fields)
          expect(
            /sig|signer|auth|attest|witness/i.test(f),
            `${shape}.${f} must not be signature material`
          ).to.equal(false);
      }
    });

    it("the SAME algorithm serves ordinary, self-change and non-signing recipients", () => {
      // The three cases are run through one function reference, so no signer-dependent
      // branch could select a different procedure for any of them.
      const recover = PROD.psr1V1RecipientRecover;
      const ts = computedFor(P2);
      const ordinary = ts[0].slots[0];
      const selfChange = ts[2].slots[1]; // same owner at both slots
      const nonSigning = ts[3].slots[0]; // domain-edge recipient, no signer role
      for (const s of [ordinary, selfChange, nonSigning]) {
        const out = recover({
          recipientSecret: s.sk,
          context: s.ctx as PROD.Psr1V1DeliveryPublicContext,
          payload: s.payload as PROD.Psr1V1DeliveryPayload,
        });
        expect([...out.plaintext]).to.deep.equal([...s.plaintext]);
      }
    });

    it("a comment naming a signature is prose, and does not fail this guard", () => {
      // Guard the guard: the checks above run on comment-stripped source, so the word
      // appearing in documentation cannot be mistaken for a dependency.
      const sample = stripComments(
        "// a signature comment\nexport interface X { readonly a: bigint; }\n"
      );
      expect(sample).to.not.contain("signature");
      expect(fieldNames(interfaceBody(sample, "X"))).to.deep.equal(["a"]);
    });
  });

  describe("D-BOUND — the exact provenance inventory", () => {
    it("every semantic input is accounted for in the frozen inventory", () => {
      // sk_o          the explicitly allowed owner-held secret, intentionally NOT
      //               public and NOT BIND-bound
      // E             BIND field B11
      // B01-B04       the exact bound BIND identity fields
      // o             the structural same-slot association
      // six c_{o,k}   jointly committed by the same-slot B12
      // CS-08, selector meanings, curve parameters   frozen public constants
      // own, S, x(S), D, r, nk                       derived from the above
      const s = computedFor(P2)[0].slots[0];
      const inputs = Object.keys(s.ctx).sort();
      expect(inputs).to.deep.equal([
        "b01",
        "b02",
        "b03",
        "b04",
        "ephemeralPublic",
        "outputSlot",
      ]);
      // The secret is a separate argument and is NOT part of the bound context.
      expect(inputs).to.not.include("recipientSecret");
    });

    it("a nondegenerate mutation of ANY bound field changes the derivation", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const baseline = P.mask(s.constructorShared.x, s.ctx, 0);
        const mutations: Ctx[] = [
          { ...s.ctx, b01: s.ctx.b01 + 1n },
          { ...s.ctx, b02: s.ctx.b02 + 1n },
          { ...s.ctx, b03: s.ctx.b03 + 1n },
          { ...s.ctx, b04: s.ctx.b04 + 1n },
          { ...s.ctx, outputSlot: 2 },
        ];
        for (const m of mutations)
          expect(
            P.mask(s.constructorShared.x, m, 0),
            "a bound-field mutation must be visible in the derivation"
          ).to.not.equal(baseline);
      }
    });

    it("tampering with a payload component corrupts exactly that component", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const tampered = [...s.payload] as bigint[];
        tampered[3] = (tampered[3] + 1n) % PINNED_R;
        const out = P.recover(s.sk, s.ctx, tampered as unknown as Payload);
        expect(out.plaintext[3]).to.not.equal(s.plaintext[3]);
        for (const i of [0, 1, 2, 4, 5])
          expect(out.plaintext[i], `component ${i} untouched`).to.equal(
            s.plaintext[i]
          );
        // The raw mask is deliberately unauthenticated in isolation: B08 supplies no
        // ciphertext authentication, and detection is the downstream path's job.
        expect(commitmentOf(s)).to.not.equal(
          computeLeafCommitment({
            g0: out.plaintext[0],
            slots: [
              { tau: out.plaintext[1], delta: out.plaintext[2] },
              { tau: out.plaintext[3], delta: out.plaintext[4] },
            ],
            own: out.own,
            dom: out.plaintext[5],
            r: out.r,
            nk: out.nk,
          }).leafCommitment
        );
      }
    });

    it("sk is the owner-held secret and is NOT part of the bound public context", () => {
      // Stated explicitly because the opposite claim would be an overclaim: sk is
      // intentionally neither public nor BIND-bound, and the plaintext is not directly
      // bound merely because C_o is.
      const decl = interfaceBody(productionCode, "Psr1V1DeliveryPublicContext");
      expect(fieldNames(decl)).to.not.include("recipientSecret");
      expect(fieldNames(decl)).to.not.include("sk");
    });

    it("no MAC, AEAD, tag or nonce is present in the payload", () => {
      for (const P of PRODUCERS)
        for (const t of computedFor(P))
          for (const s of t.slots)
            expect(s.payload).to.have.lengthOf(PINNED_PAYLOAD_CARDINALITY);
      expect(productionCode).to.not.match(
        /\b(hmac|aead|gcm|poly1305|chacha)\b/i
      );
      expect(referenceCode).to.not.match(
        /\b(hmac|aead|gcm|poly1305|chacha)\b/i
      );
    });
  });

  describe("D-UNIFORM — one fixed algorithm across every vector", () => {
    it("a single function reference serves all transitions, slots and recipients", () => {
      // One captured reference, applied everywhere. There is no per-transition
      // dispatch that could substitute a different procedure for a chosen transaction.
      const derive = PROD.psr1V1RecipientDerive;
      for (const t of computedFor(P2))
        for (const s of t.slots) {
          const out = derive({
            recipientSecret: s.sk,
            context: s.ctx as PROD.Psr1V1DeliveryPublicContext,
          });
          expect(out.r).to.equal(s.r);
          expect(out.nk).to.equal(s.nk);
        }
    });

    it("no per-transition table, secret advice or transaction-keyed lookup exists", () => {
      // SCOPE: lib/psr1/delivery.ts and tests/reference/psr1_v1/delivery.ts,
      // comment-stripped.
      // PROVES: neither module declares a lookup table or embedded secret material
      //   selected by transition identity.
      // DOES NOT PROVE: a completeness result over all possible programs. Finite
      //   execution is supporting evidence, not a universal proof.
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.match(
          /\bTRANSITION_TABLE\b|\bSECRET_TABLE\b|\bADVICE\b/
        );
        expect(code).to.not.match(/\bRecord\s*<\s*string\s*,\s*bigint\s*>/);
      }
    });

    it("ordinary algorithmic branches are NOT violations", () => {
      // Scalar-bit processing, square-root control flow, subgroup checks, slot logic
      // and error rejection are explicitly allowed. This records that the branches the
      // module does contain are of those kinds, by exercising each of them.
      expect(() => P2.decodeE1(1n)).to.throw(); // residuosity branch
      expect(() => P2.decodeE1(2n)).to.throw(); // subgroup branch
      expect(() => P2.decodeE1(0n)).to.throw(); // identity branch
      expect(() => P2.ownFromSecret(0n)).to.throw(); // validation branch
      const s = computedFor(P2)[0].slots[0];
      expect(() => P2.mask(s.constructorShared.x, s.ctx, 0)).to.not.throw();
    });
  });

  // ── I — the failure taxonomy ───────────────────────────────────────────────

  describe("failure taxonomy — every rejection is explicit and decidable", () => {
    it("each named category fails deterministically in BOTH producers", () => {
      for (const P of PRODUCERS) {
        const s = computedFor(P)[0].slots[0];
        const cases: [string, () => unknown][] = [
          ["noncanonical Fr", () => P.decodeE1(PINNED_R)],
          ["scalar out of range", () => P.ownFromSecret(PINNED_L)],
          ["no curve solution", () => P.decodeE1(1n)],
          ["no subgroup candidate", () => P.decodeE1(2n)],
          ["identity", () => P.decodeE1(0n)],
          [
            "invalid slot",
            () => P.mask(s.constructorShared.x, { ...s.ctx, outputSlot: 0 }, 0),
          ],
          ["invalid selector", () => P.mask(s.constructorShared.x, s.ctx, 5)],
          [
            "payload length mismatch",
            () => P.recover(s.sk, s.ctx, [0n, 0n] as unknown as Payload),
          ],
          [
            "malformed ciphertext Fr",
            () =>
              P.recover(s.sk, s.ctx, [
                PINNED_R,
                0n,
                0n,
                0n,
                0n,
                0n,
              ] as unknown as Payload),
          ],
        ];
        for (const [label, fn] of cases) {
          expect(fn, `${P.name}: ${label}`).to.throw();
          // Deterministic: the same input fails the same way twice.
          let first = "";
          let second = "";
          try {
            fn();
          } catch (e) {
            first = (e as Error).message;
          }
          try {
            fn();
          } catch (e) {
            second = (e as Error).message;
          }
          expect(first, `${P.name}: ${label} is deterministic`).to.equal(
            second
          );
        }
      }
    });

    it("the multiple-subgroup-candidate branch refuses rather than choosing", () => {
      // Uniqueness makes this unreachable for well-formed input, so it is checked as a
      // SOURCE property: the branch exists and throws instead of selecting a winner.
      expect(productionCode).to.match(/inSubgroup\.length\s*>\s*1/);
      expect(referenceCode).to.match(/inSubgroup\.length\s*>\s*1/);
      expect(productionCode).to.not.match(
        /inSubgroup\s*\[\s*0\s*\]\s*;?\s*return/
      );
    });
  });

  // ── J — bounded source guards ──────────────────────────────────────────────

  describe("source guards — bounded, scoped, and explicit about their limits", () => {
    it("the two producers do not import each other", () => {
      // SCOPE: the two delivery modules only. PROVES: no import, require, dynamic
      // import or path literal crosses between them. DOES NOT PROVE: mathematical
      // independence by itself — that comes from the distinct implementations.
      expect(productionCode).to.not.contain("reference/psr1_v1");
      expect(productionCode).to.not.contain("tests/reference");
      expect(referenceCode).to.not.contain("lib/psr1/delivery");
      expect(referenceCode).to.not.match(/from\s*["'`][^"'`]*lib\/psr1/);
    });

    it("the reference uses NO shared curve library, so the mathematics is independent", () => {
      // SCOPE: tests/reference/psr1_v1/delivery.ts. PROVES: the reference does not
      // reach for the library production wraps, so the two group/decode computations
      // are genuinely distinct implementations rather than one call path twice.
      expect(referenceCode).to.not.contain("circomlibjs");
      expect(referenceCode).to.not.contain("ffjavascript");
      // And it really does carry its own group mathematics.
      for (const fn of [
        "referenceSquareRoot",
        "referenceAddPoints",
        "referenceScalarMultiply",
        "referenceIsInPrimeOrderSubgroup",
        "referenceLegendreSymbol",
        "referenceFieldInverse",
      ])
        expect(referenceCode, `${fn} must be implemented locally`).to.contain(
          `function ${fn}`
        );
    });

    it("neither producer uses a y-plus-sign decoder in an executable position", () => {
      // SCOPE: the two delivery modules, comment-stripped. PROVES: no call to the
      // packed-point codec. DOES NOT PROVE: anything about other modules.
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.match(/\bunpackPoint\s*\(/);
        expect(code).to.not.match(/\bpackPoint\s*\(/);
        expect(code).to.not.match(/\bsignBit\b|\bsetSign\b/);
      }
    });

    it("neither producer uses the (r+1)/4 square-root shortcut", () => {
      // SCOPE: the two delivery modules, comment-stripped. r mod 4 = 1, so that
      // exponent is not a square root on this field. PROVES: the literal shortcut
      // shape is absent. DOES NOT PROVE: general correctness of the chosen algorithm,
      // which the substitution check at run time covers instead.
      expect((PINNED_R + 1n) % 4n).to.not.equal(0n);
      expect(PINNED_R % 4n).to.equal(1n);
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.match(/\+\s*1n\s*\)\s*\/\s*4n/);
        expect(code).to.not.match(/>>\s*2n/);
      }
    });

    it("residuosity is decided BEFORE the square root is reached in the source", () => {
      // SCOPE: the DECODE_E1 body in each module. PROVES: the residuosity call site
      // precedes the square-root call site textually. DOES NOT PROVE: reachability
      // analysis of every path — the run-time negatives above cover behaviour.
      const prodBody = functionBody(productionCode, "psr1V1DecodeE1");
      const refBody = functionBody(referenceCode, "referenceDecodeE1");
      expect(prodBody.indexOf("QuadraticResidue")).to.be.greaterThan(-1);
      expect(prodBody.indexOf("QuadraticResidue")).to.be.lessThan(
        prodBody.indexOf("sqrt")
      );
      expect(refBody.indexOf("QuadraticResidue")).to.be.greaterThan(-1);
      expect(refBody.indexOf("QuadraticResidue")).to.be.lessThan(
        refBody.indexOf("referenceSquareRoot")
      );
    });

    it("the denominator gate precedes the inversion in the source", () => {
      const prodBody = functionBody(productionCode, "psr1V1DecodeE1");
      const refBody = functionBody(referenceCode, "referenceDecodeE1");
      expect(prodBody.indexOf("den === 0n")).to.be.lessThan(
        prodBody.indexOf("F.div")
      );
      expect(refBody.indexOf("den === 0n")).to.be.lessThan(
        refBody.indexOf("referenceFieldInverse(den)")
      );
    });

    it("neither producer allocates a domain tag or an identity numeral", () => {
      // SCOPE: the two delivery modules. PROVES: no local TAG_/ID_ constant is
      // declared; CS-08 is consumed from the frozen registry instead.
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.match(
          /^\s*(export\s+)?const\s+TAG_\w+\s*=\s*\d+n/m
        );
        expect(code).to.not.match(/^\s*(export\s+)?const\s+ID_\w+\s*=\s*\d+n/m);
      }
      expect(productionCode).to.contain("TAG_PSR1_V1_OUTPUT_DERIVE");
      expect(referenceCode).to.contain("TAG_PSR1_V1_OUTPUT_DERIVE");
    });

    it("neither producer calls Poseidon directly — H_FOLD is the only kernel", () => {
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.match(/\bposeidon\w*\s*\(/i);
        expect(code).to.not.contain("buildPoseidon");
      }
      expect(productionCode).to.match(/\bhFold\s*\(/);
      expect(referenceCode).to.match(/\bhFold\s*\(/);
    });

    it("neither producer reads the corpus at run time", () => {
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.contain("delivery.json");
        expect(code).to.not.contain("readFileSync");
      }
    });
  });

  // ── K — scope and batch-boundary guards ────────────────────────────────────

  describe("scope — the B09+ boundary and the path budget", () => {
    it("no B09, B10, B11 or B12 material is pulled forward", () => {
      // SCOPE: the two delivery modules. PROVES: no circuit, prover, key, TID or
      // publication-state construct appears. DOES NOT PROVE: anything about the wider
      // repository, which legitimately contains such code for other batches.
      for (const code of [productionCode, referenceCode]) {
        expect(code).to.not.match(/\.circom\b/);
        expect(code).to.not.match(/\bcircuits?\//);
        expect(code).to.not.match(/\bprograms\/|\bcrates\//);
        expect(code).to.not.match(/\bverifyingKey\b|\bvkey\b|\bprover\b/i);
        expect(code).to.not.match(/\bVALID_OWN\b/);
        expect(code).to.not.match(/\bTID\b|psr_pub/);
      }
    });

    it("the B08 delivery artifacts occupy EXACTLY the four authorized repo paths", () => {
      // SCOPE: a repository scan for delivery-named source artifacts, excluding
      // dependency and build trees. PROVES: no fifth delivery module, Rust leg,
      // circuit leg or stray emitter was introduced. DOES NOT PROVE: that unrelated
      // files elsewhere were left untouched — that is the changed-path census's job.
      const found: string[] = [];
      const skip = new Set([
        "node_modules",
        "target",
        ".git",
        ".anchor",
        "dist",
        "build",
        "test-ledger",
      ]);
      const walk = (dir: string) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            if (skip.has(entry.name)) continue;
            walk(path.join(dir, entry.name));
          } else if (/delivery/i.test(entry.name)) {
            found.push(path.relative(REPO_ROOT, path.join(dir, entry.name)));
          }
        }
      };
      walk(REPO_ROOT);
      expect(found.sort()).to.deep.equal([
        "lib/psr1/delivery.ts",
        "tests/fixtures/psr1/v1/delivery.json",
        "tests/psr1_delivery.ts",
        "tests/reference/psr1_v1/delivery.ts",
      ]);
    });

    it("no Rust or circuit delivery leg exists", () => {
      const skip = new Set(["node_modules", "target", ".git"]);
      const offenders: string[] = [];
      const walk = (dir: string) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            if (skip.has(entry.name)) continue;
            walk(path.join(dir, entry.name));
          } else if (
            /delivery/i.test(entry.name) &&
            /\.(rs|circom)$/.test(entry.name)
          ) {
            offenders.push(path.join(dir, entry.name));
          }
        }
      };
      walk(REPO_ROOT);
      expect(offenders).to.deep.equal([]);
    });

    it("the NEM-GATE ownership pins are untouched by this batch", () => {
      // Read-only. B08 introduces no NEM ownership row and edits no gate.
      const gate = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "psr1_nem_gate.ts"),
        "utf8"
      );
      expect(gate).to.contain("PINNED_OWNED_ITEMS");
      expect(gate).to.contain("PINNED_NOT_OWNED_ITEMS: readonly number[] = []");
      expect(gate).to.not.contain("psr1_delivery");
    });

    it("no new dependency was introduced", () => {
      const pkg = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8")
      );
      const deps = Object.keys({
        ...(pkg.dependencies ?? {}),
        ...(pkg.devDependencies ?? {}),
      });
      for (const forbidden of ["noble", "elliptic", "sqrt", "babyjubjub"])
        expect(
          deps.some((d) => d.toLowerCase().includes(forbidden)),
          `no ${forbidden} dependency`
        ).to.equal(false);
      // The delivery suite is registered on the established chain.
      expect(pkg.scripts["test:zk-indexer"]).to.contain(
        "tests/psr1_delivery.ts"
      );
    });
  });

  // ── L — the corpus drift anchor ────────────────────────────────────────────

  describe("corpus — deterministic, non-authoritative, drift-detecting", () => {
    let emittedFromReference = "";
    let emittedFromProduction = "";

    before(function () {
      this.timeout(600000);
      // THE GATE. Every live cross-producer comparison above has already agreed.
      // Only now may the committed corpus be opened.
      emittedFromReference = serialize(buildCorpus(P1));
      emittedFromProduction = serialize(buildCorpus(P2));
      corpusGatePassed = true;
      if (process.env.PSR1_B08_EMIT_CORPUS === "1") {
        fs.mkdirSync(path.dirname(CORPUS_PATH), { recursive: true });
        fs.writeFileSync(CORPUS_PATH, emittedFromReference);
      }
    });

    after(() => {
      corpusGatePassed = false;
    });

    it("BOTH producers independently emit byte-identical corpus bytes", () => {
      // This is what makes the retained file a comparison artifact rather than one
      // producer's opinion: neither was treated as authoritative for having been
      // written first.
      expect(emittedFromProduction).to.equal(emittedFromReference);
    });

    it("emission is DETERMINISTIC — re-emitting yields the same bytes", () => {
      expect(serialize(buildCorpus(P1))).to.equal(emittedFromReference);
      expect(serialize(buildCorpus(P2))).to.equal(emittedFromProduction);
    });

    it("it carries no timestamp, run id or machine metadata", () => {
      for (const forbidden of ["timestamp", "generatedat", "runid", "hostname"])
        expect(emittedFromReference.toLowerCase()).to.not.include(forbidden);
    });

    it("it declares itself a COMPARISON ARTIFACT and pins its authority stack", () => {
      const parsed = JSON.parse(emittedFromReference);
      expect(parsed.artifactClass).to.equal("PSR1_LITE_V1_B08_DELIVERY");
      expect(parsed.batch).to.equal("B08");
      expect(parsed.role).to.equal(CORPUS_ROLE_MARKER);
      expect(parsed.semanticProducer).to.equal(
        "P1_REFERENCE_AND_P2_PRODUCTION_INDEPENDENTLY_AGREED"
      );
      expect(parsed.nemStack).to.deep.equal(NEM_STACK);
      expect(
        parsed.deliveryAuthority.deliveryAndNullifierJointClosureSha256
      ).to.equal(DELIVERY_CLOSURE_SHA256);
      for (const family of [
        "d01Rows",
        "d02Rows",
        "d03Rows",
        "d04Rows",
        "d05Rows",
      ]) {
        expect(parsed, `${family} missing`).to.have.property(family);
        expect(parsed[family].length, `${family} empty`).to.be.greaterThan(0);
      }
      expect(parsed.shape.governedSelectors).to.deep.equal(
        PINNED_GOVERNED_SELECTORS
      );
      expect(parsed.shape.outputSlotIndexBase).to.equal("ONE_BASED");
    });

    it("the committed corpus matches BOTH producers, read ONLY after the gate", () => {
      expect(corpusGatePassed, "the door opens only after the gate").to.equal(
        true
      );
      const committed = readCorpus(CORPUS_PATH);
      expect(corpusReads).to.be.greaterThan(0);
      expect(committed, "committed corpus drift vs P1").to.equal(
        emittedFromReference
      );
      expect(committed, "committed corpus drift vs P2").to.equal(
        emittedFromProduction
      );
    });

    it("the corpus is consulted in exactly ONE place and never bypassed", () => {
      expect(
        corpusReads,
        "exactly one corpus read in the whole suite"
      ).to.equal(1);
      const self = fs.readFileSync(__filename, "utf8");
      const direct = (self.match(/readFileSync\(\s*CORPUS_PATH/g) ?? []).length;
      expect(direct, "no direct read bypasses the gated door").to.equal(0);
    });

    it("no expected value was established by reading the corpus", () => {
      // The builders take a producer and nothing else: they call no file reader and
      // consult no committed bytes, so the oracle cannot close on itself.
      const self = fs.readFileSync(__filename, "utf8");
      const builder = self.slice(
        self.indexOf("function buildCorpus"),
        self.indexOf("const serialize =")
      );
      expect(builder.length).to.be.greaterThan(0);
      expect(builder, "the builder must not read any file").to.not.include(
        "readFileSync"
      );
      expect(builder, "the builder must not read the corpus").to.not.include(
        "readCorpus"
      );
    });
  });
});

// ── Small helpers used by the guards above ───────────────────────────────────

/** A context with placeholder values, for shape-only assertions. */
function sampleCtx(): Ctx {
  return {
    ephemeralPublic: 1n,
    outputSlot: 1,
    b01: PINNED_B01,
    b02: PINNED_B02,
    b03: 3n,
    b04: 4n,
  };
}

/** The body text of `interface <name> { ... }` in already-comment-stripped source. */
function interfaceBody(code: string, name: string): string {
  const marker = `interface ${name}`;
  const at = code.indexOf(marker);
  if (at < 0) throw new Error(`interfaceBody: ${name} not found`);
  const open = code.indexOf("{", at);
  const close = code.indexOf("}", open);
  return code.slice(open + 1, close);
}

/** Declared member names of an interface body, ignoring inherited members. */
function fieldNames(body: string): string[] {
  const names: string[] = [];
  const re = /(?:readonly\s+)?(\w+)\s*[?]?\s*:/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) names.push(m[1]);
  return names;
}

/** The text of one exported function, for ordering guards. */
function functionBody(code: string, name: string): string {
  const at = code.indexOf(`function ${name}`);
  if (at < 0) throw new Error(`functionBody: ${name} not found`);
  const next = code.indexOf("\nexport ", at + 1);
  return code.slice(at, next < 0 ? code.length : next);
}
