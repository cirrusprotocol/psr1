// PSR-1 Lite V1 — the production delivery derivation half (B08).
//
// The recipient-facing half of the delivery construction: Baby Jubjub key agreement,
// the CS-08 derivation transcript, the six-component additive mask, and the
// constructor / recipient roles that sit on top of them.
//
// THIS MODULE WRAPS A CURVE LIBRARY; IT DOES NOT DELEGATE PROTOCOL SEMANTICS TO ONE.
//   `circomlibjs` supplies field and point arithmetic. Every PSR rule around that
//   arithmetic is owned here: the scalar-range gate, the canonical-x gate, the exact
//   DECODE_E1 ordering, the residuosity precheck, square-root verification, the
//   subgroup test by the literal subgroup order, and the separate nonidentity check.
//   A library predicate is never taken as a PSR predicate — notably `inSubgroup`,
//   which accepts the identity and so cannot serve as a key check.
//
// THREE DOMAINS, NEVER INTERCHANGED.
//   r  the Baby Jubjub COORDINATE field, which is also the BN254 scalar field. Every
//      coordinate, E, own, x(S), D_o(k), r_o and nk_o lives here.
//   l  the Baby Jubjub SCALAR field order, l < r. Only `e` and `sk` live here.
//   The BN254 BASE field p is a third value and is not part of delivery at all.
//
//   Because l < r, every valid scalar embeds in one Fr while the converse fails. The
//   scalar range is therefore checked explicitly and is NEVER obtained by reduction:
//   an out-of-domain secret is refused, not wrapped into a different one.
//
// x-ONLY E1 DECODING.
//   A key is one canonical x. Recovering its point means solving the curve equation
//   and then SELECTING by subgroup membership — not reading a stored sign bit. The
//   library's `unpackPoint` decodes little-endian y plus an x sign bit; that is a
//   different function and is not used here, in any form.
//
// THE MASK IS NOT AUTHENTICATED BY ITSELF, AND THAT IS THE FROZEN DESIGN.
//   `c = m + D` is malleable in isolation. No MAC, AEAD, tag or nonce is added here,
//   and this module makes no ciphertext-authentication claim. Non-malleability comes
//   from the downstream commitment and acceptance path, which is not this module's.
//
// D-MASK-ONCE: DERIVATION SIDE ONLY.
//   Identical inputs reproduce an identical mask, because the derivation is a pure
//   function. This module keeps NO reuse registry and NO state, and enforces nothing
//   about whether an ephemeral value is reused across accepted transitions; that
//   runtime mechanism belongs to a later batch and is not simulated here.

import {
  PSR1_V1_BN254_FR_MODULUS,
  PSR1_V1_N_OUT,
  TAG_PSR1_V1_OUTPUT_DERIVE,
} from "./constants";
import { assertCanonicalFr, frFromU64 } from "./fr";
import { hFold, initPsr1HFold } from "./hfold";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { buildBabyjub } = require("circomlibjs");

// ── Frozen curve parameters ───────────────────────────────────────────────────

const R = PSR1_V1_BN254_FR_MODULUS;

/** The Baby Jubjub scalar field order `l`. Group scalars live in `[1, l-1]`. */
export const PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

/** The full curve order `n = h * l`. */
export const PSR1_V1_BABYJUBJUB_CURVE_ORDER =
  21888242871839275222246405745257275088614511777268538073601725287587578984328n;

/** The cofactor `h = n / l`. */
export const PSR1_V1_BABYJUBJUB_COFACTOR = 8n;

/** Twisted Edwards parameters `a*x^2 + y^2 = 1 + d*x^2*y^2`. */
export const PSR1_V1_BABYJUBJUB_A = 168700n;
export const PSR1_V1_BABYJUBJUB_D = 168696n;

/** One Baby Jubjub point as two canonical Fr coordinates. */
export interface Psr1V1DeliveryPoint {
  readonly x: bigint;
  readonly y: bigint;
}

/** The group identity `(0, 1)`. A legitimate group element, never a valid key. */
export const PSR1_V1_BABYJUBJUB_IDENTITY: Psr1V1DeliveryPoint = Object.freeze({
  x: 0n,
  y: 1n,
});

/**
 * The PRIME-ORDER base point `B = 8*G`, of order `l`.
 *
 * Delivery uses THIS point. The library's full-order `Generator` is not a substitute
 * and is never read by this module.
 */
export const PSR1_V1_BABYJUBJUB_BASE_POINT: Psr1V1DeliveryPoint = Object.freeze(
  {
    x: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
    y: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
  }
);

// ── Selectors ─────────────────────────────────────────────────────────────────
//
// The selector is the frozen 0-BASED canonical atom index. Selector separation
// happens INSIDE the CS-08 transcript at position 1: no selector has a tag of its
// own, and this module allocates no numeral of any kind.

/** The eight governed selectors. */
export const PSR1_V1_DELIVERY_GOVERNED_SELECTORS: readonly number[] =
  Object.freeze([0, 1, 2, 3, 4, 6, 7, 8]);

/** The six TRANSPORTED selectors, in payload order. */
export const PSR1_V1_DELIVERY_PAYLOAD_SELECTORS: readonly number[] =
  Object.freeze([0, 1, 2, 3, 4, 6]);

/** `own` — owner-held, neither derived nor transported. */
export const PSR1_V1_DELIVERY_SELECTOR_OWN_ABSENT = 5;
/** `r_o := D_o(7)`. */
export const PSR1_V1_DELIVERY_SELECTOR_R = 7;
/** `nk_o := D_o(8)`. */
export const PSR1_V1_DELIVERY_SELECTOR_NK = 8;

/** Six canonical components in selector order `0,1,2,3,4,6`. There is no length field. */
export type Psr1V1DeliveryPayload = readonly [
  bigint,
  bigint,
  bigint,
  bigint,
  bigint,
  bigint
];

// ── The library singleton ─────────────────────────────────────────────────────

let _babyjub: any = null;
let _F: any = null;

/**
 * Prepare the curve backend and the H_FOLD primitive. Idempotent, and must be awaited
 * once per process before any other call here.
 *
 * The library's own parameters are checked against the frozen constants at build
 * time. A backend that disagrees about the curve is a configuration failure, and is
 * refused rather than silently used.
 */
export async function initPsr1Delivery(): Promise<void> {
  await initPsr1HFold();
  if (_babyjub !== null) return;
  const bj = await buildBabyjub();
  const F = bj.F;

  const mismatch = (what: string, got: bigint, want: bigint): never => {
    throw new Error(
      `initPsr1Delivery: curve backend ${what} is ${got}, expected the frozen ${want}`
    );
  };

  if (F.toObject(F.e(0n)) !== 0n)
    throw new Error(
      "initPsr1Delivery: curve backend field encoding is unusable"
    );
  if (bj.p !== R) mismatch("coordinate field order", bj.p, R);
  if (bj.subOrder !== PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER)
    mismatch("subgroup order", bj.subOrder, PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER);
  if (bj.order !== PSR1_V1_BABYJUBJUB_CURVE_ORDER)
    mismatch("curve order", bj.order, PSR1_V1_BABYJUBJUB_CURVE_ORDER);
  if (F.toObject(bj.A) !== PSR1_V1_BABYJUBJUB_A)
    mismatch("parameter a", F.toObject(bj.A), PSR1_V1_BABYJUBJUB_A);
  if (F.toObject(bj.D) !== PSR1_V1_BABYJUBJUB_D)
    mismatch("parameter d", F.toObject(bj.D), PSR1_V1_BABYJUBJUB_D);
  if (
    F.toObject(bj.Base8[0]) !== PSR1_V1_BABYJUBJUB_BASE_POINT.x ||
    F.toObject(bj.Base8[1]) !== PSR1_V1_BABYJUBJUB_BASE_POINT.y
  )
    throw new Error(
      "initPsr1Delivery: curve backend prime-order base point disagrees with the frozen B"
    );

  _babyjub = bj;
  _F = F;
}

function backend(): any {
  if (_babyjub === null)
    throw new Error("psr1 delivery: call initPsr1Delivery() first");
  return _babyjub;
}

function toPoint(raw: any): Psr1V1DeliveryPoint {
  return { x: _F.toObject(raw[0]), y: _F.toObject(raw[1]) };
}

function fromPoint(p: Psr1V1DeliveryPoint): any {
  return [_F.e(p.x), _F.e(p.y)];
}

// ── Gates ─────────────────────────────────────────────────────────────────────

/**
 * Admit one group scalar in `[1, l-1]`, or refuse.
 *
 * The range is checked on the value AS SUPPLIED, BEFORE it is handed to any library
 * routine that might reduce or normalize it. `s % l` is never used as an acceptance
 * step: it would turn an out-of-domain secret into a different in-domain one.
 *
 * This is NOT the canonical-Fr gate, and the two must not be confused: `l < r`, so a
 * value can be a perfectly canonical Fr and still be an invalid scalar.
 */
export function assertPsr1V1DeliveryScalar(v: bigint, what: string): bigint {
  if (typeof v !== "bigint")
    throw new Error(`${what}: expected a bigint group scalar`);
  if (v < 1n)
    throw new Error(
      `${what}: scalar must satisfy 1 <= s <= l-1; zero and negatives are refused`
    );
  if (v > PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER - 1n)
    throw new Error(
      `${what}: scalar >= l is REFUSED and is never reduced modulo l`
    );
  return v;
}

/**
 * Admit the ONE-BASED protocol output slot numeral.
 *
 * Internal arrays may be zero-based, but the numeral that reaches a transcript is
 * converted from the protocol slot first. Hashing an array offset as though it were
 * the slot would be non-conformant even though both are small integers.
 */
export function assertPsr1V1DeliveryOutputSlot(o: number): number {
  if (!Number.isInteger(o))
    throw new Error(
      "assertPsr1V1DeliveryOutputSlot: slot index must be an integer"
    );
  if (o < 1 || o > PSR1_V1_N_OUT)
    throw new Error(
      `assertPsr1V1DeliveryOutputSlot: output slot ${o} is outside the V1 one-based envelope {1..${PSR1_V1_N_OUT}}`
    );
  return o;
}

/** Admit one of the eight governed selectors. `k = 5` is refused, never normalized. */
export function assertPsr1V1DeliverySelector(k: number): number {
  if (!Number.isInteger(k))
    throw new Error(
      "assertPsr1V1DeliverySelector: selector must be an integer"
    );
  if (k === PSR1_V1_DELIVERY_SELECTOR_OWN_ABSENT)
    throw new Error(
      "assertPsr1V1DeliverySelector: k = 5 (own) is owner-held and has no derivation role"
    );
  if (!PSR1_V1_DELIVERY_GOVERNED_SELECTORS.includes(k))
    throw new Error(
      `assertPsr1V1DeliverySelector: selector ${k} is not one of the governed selectors`
    );
  return k;
}

// ── Field helpers over the wrapped backend ────────────────────────────────────

function frMod(v: bigint): bigint {
  const m = v % R;
  return m < 0n ? m + R : m;
}

/**
 * `true` iff `v` is a square in `F_r`, by the Euler criterion. Zero IS a square.
 *
 * This is the DECIDABLE predicate that keeps the square-root backend off nonsquare
 * input. It is evaluated through modular exponentiation only, and never by trying a
 * root and seeing what happens.
 */
export function psr1V1DeliveryIsQuadraticResidue(v: bigint): boolean {
  const F = _F;
  if (F === null)
    throw new Error("psr1 delivery: call initPsr1Delivery() first");
  const x = frMod(v);
  if (x === 0n) return true;
  return F.toObject(F.exp(F.e(x), (R - 1n) / 2n)) === 1n;
}

// ── DECODE_E1 ─────────────────────────────────────────────────────────────────

/**
 * `DECODE_E1(x)` — recover the unique prime-order, nonidentity point whose
 * x-coordinate is the canonical field element `x`, or refuse.
 *
 * The step order is load-bearing:
 *
 *   canonical x  ->  num and den WITHOUT forming a quotient  ->  den == 0 gate  ->
 *   only then the quotient  ->  y2 == 0 handled  ->  residuosity  ->  refuse a
 *   nonresidue WITHOUT entering the sqrt backend  ->  square root  ->  verify the
 *   root  ->  both candidates  ->  subgroup by the literal l  ->  exactly one  ->
 *   nonidentity.
 *
 * The denominator gate is unreachable for a canonical `x`, because `1/d` is a
 * nonresidue in `F_r` and `1 - d*x^2` therefore does not vanish. It is a fail-closed
 * guard, not a new rejection case: it is tested rather than assumed at runtime.
 *
 * The residuosity precheck is not an optimization. The installed square-root backend
 * is not known to reject a nonsquare safely, so the ordinary path must decide
 * residuosity first and refuse without calling it.
 */
export function psr1V1DecodeE1(x: bigint): Psr1V1DeliveryPoint {
  const bj = backend();
  const F = _F;

  // 1. Canonical integer x, refused before any normalization could repair it.
  assertCanonicalFr(x, "psr1V1DecodeE1: encoded x");

  // 2. num and den, with NO quotient formed yet.
  const x2 = (x * x) % R;
  const num = frMod(1n - PSR1_V1_BABYJUBJUB_A * x2);
  const den = frMod(1n - PSR1_V1_BABYJUBJUB_D * x2);

  // 3. The zero-denominator gate comes BEFORE any inversion or division.
  if (den === 0n)
    throw new Error(
      "psr1V1DecodeE1: curve denominator is zero; refused before inversion"
    );

  // 4. Only now is the quotient formed.
  // The annotation is load-bearing: values crossing the untyped library boundary are
  // `any`, and TypeScript gives `any * any` the type `number`, which would silently
  // drop these operations out of bigint arithmetic.
  const y2: bigint = F.toObject(F.div(F.e(num), F.e(den)));

  // 5/6/7. Residuosity decides BEFORE any root is attempted; y2 == 0 is explicit.
  if (y2 !== 0n && !psr1V1DeliveryIsQuadraticResidue(y2))
    throw new Error(
      "psr1V1DecodeE1: no curve solution at this x (y^2 is a quadratic nonresidue)"
    );

  // 8. A general correct square root. `r mod 4 = 1`, so the (r+1)/4 shortcut is NOT
  // a square root on this field and is not used anywhere in this module.
  const rootRaw = y2 === 0n ? F.e(0n) : F.sqrt(F.e(y2));
  if (rootRaw === null || rootRaw === undefined)
    throw new Error(
      "psr1V1DecodeE1: no curve solution at this x (no square root exists)"
    );
  const root: bigint = F.toObject(rootRaw);

  // 9. Verify the returned root by substitution rather than trusting the backend.
  if ((root * root) % R !== y2)
    throw new Error("psr1V1DecodeE1: square root failed verification");

  // 10. Both coordinate candidates, with +y == -y collapsed when y == 0.
  const negated = frMod(-root);
  const candidates: Psr1V1DeliveryPoint[] =
    root === negated
      ? [{ x, y: root }]
      : [
          { x, y: root },
          { x, y: negated },
        ];

  // 11/12. ACTUAL subgroup membership, by multiplying by the LITERAL integer l. The
  // library's own `inSubgroup` is deliberately not used: it accepts the identity, so
  // it answers a different question from the one a key check must ask.
  const inSubgroup = candidates.filter((p) => {
    const raw = bj.mulPointEscalar(
      fromPoint(p),
      PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER
    );
    const lp = toPoint(raw);
    return (
      lp.x === PSR1_V1_BABYJUBJUB_IDENTITY.x &&
      lp.y === PSR1_V1_BABYJUBJUB_IDENTITY.y
    );
  });

  if (inSubgroup.length === 0)
    throw new Error(
      "psr1V1DecodeE1: x is curve-solvable but no candidate lies in the prime-order subgroup"
    );
  if (inSubgroup.length > 1)
    throw new Error(
      "psr1V1DecodeE1: multiple distinct subgroup candidates; refused rather than selecting one"
    );

  // 13. Nonidentity is a SEPARATE obligation from subgroup membership.
  const point = inSubgroup[0];
  if (
    point.x === PSR1_V1_BABYJUBJUB_IDENTITY.x &&
    point.y === PSR1_V1_BABYJUBJUB_IDENTITY.y
  )
    throw new Error(
      "psr1V1DecodeE1: the identity is not a valid PSR-1 public key"
    );

  // 14. The unique valid point.
  return { x: point.x, y: point.y };
}

// ── Delivery context ──────────────────────────────────────────────────────────

/**
 * The CLOSED transition-dependent public context.
 *
 * Exactly `E`, `o`, `B01`, `B02`, `B03`, `B04` — ONE FIELD PER SEMANTIC VALUE. There
 * is no parallel mutable context record, so a value cannot be supplied twice through
 * two independently changeable routes even if the two copies happen to agree.
 *
 * `B01`-`B04` ARRIVE ALREADY CANONICAL. This module derives no deployment identity
 * and no chain id, and offers no entry point turning a key, a string or bytes into
 * one of them: those reductions are downstream gates and are unspecified here.
 */
export interface Psr1V1DeliveryPublicContext {
  readonly ephemeralPublic: bigint;
  readonly outputSlot: number;
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

/** The already-canonical BIND identity fields, consumed and never derived. */
export interface Psr1V1DeliveryBindContext {
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

function admitContext(ctx: Psr1V1DeliveryPublicContext): void {
  assertCanonicalFr(ctx.ephemeralPublic, "psr1 delivery: E");
  assertPsr1V1DeliveryOutputSlot(ctx.outputSlot);
  assertCanonicalFr(ctx.b01, "psr1 delivery: B01");
  assertCanonicalFr(ctx.b02, "psr1 delivery: B02");
  assertCanonicalFr(ctx.b03, "psr1 delivery: B03");
  assertCanonicalFr(ctx.b04, "psr1 delivery: B04");
}

function admitPayload(
  values: Psr1V1DeliveryPayload,
  what: string
): Psr1V1DeliveryPayload {
  if (!Array.isArray(values) || values.length !== 6)
    throw new Error(
      `${what}: expected exactly six components in selector order 0,1,2,3,4,6`
    );
  values.forEach((v, i) =>
    assertCanonicalFr(
      v,
      `${what}: component ${PSR1_V1_DELIVERY_PAYLOAD_SELECTORS[i]}`
    )
  );
  return values;
}

// ── Shared secret ─────────────────────────────────────────────────────────────

/** `Pub(sk) = x(sk * B)` — the recipient's own encoding, recomputable from `sk` alone. */
export function psr1V1DeliveryOwnFromSecret(sk: bigint): bigint {
  const bj = backend();
  assertPsr1V1DeliveryScalar(sk, "psr1 delivery: sk");
  return toPoint(
    bj.mulPointEscalar(fromPoint(PSR1_V1_BABYJUBJUB_BASE_POINT), sk)
  ).x;
}

/**
 * `E_pt := e * B` and `E := x(E_pt)`.
 *
 * The constructor COMPUTES `E` from `e`. An unrelated caller-selected `E` is not
 * accepted here, because `E`'s validity is established by this construction.
 */
export function psr1V1DeliveryEphemeralPublic(e: bigint): {
  readonly point: Psr1V1DeliveryPoint;
  readonly value: bigint;
} {
  const bj = backend();
  assertPsr1V1DeliveryScalar(e, "psr1 delivery: e");
  const point = toPoint(
    bj.mulPointEscalar(fromPoint(PSR1_V1_BABYJUBJUB_BASE_POINT), e)
  );
  return { point, value: point.x };
}

/** Constructor side: `P_o := DECODE_E1(own_o)`, then `S_o := e * P_o`. */
export function psr1V1DeliveryConstructorSharedPoint(
  e: bigint,
  own: bigint
): Psr1V1DeliveryPoint {
  const bj = backend();
  assertPsr1V1DeliveryScalar(e, "psr1 delivery: e");
  return toPoint(bj.mulPointEscalar(fromPoint(psr1V1DecodeE1(own)), e));
}

/**
 * Recipient side: `Q := DECODE_E1(E)`, then `S_o := sk_o * Q`.
 *
 * The recipient needs no constructor `e`, and no externally supplied shared secret is
 * accepted: `S_o` is always recomputed from material the recipient already holds.
 */
export function psr1V1DeliveryRecipientSharedPoint(
  sk: bigint,
  ephemeralPublic: bigint
): Psr1V1DeliveryPoint {
  const bj = backend();
  assertPsr1V1DeliveryScalar(sk, "psr1 delivery: sk");
  return toPoint(
    bj.mulPointEscalar(fromPoint(psr1V1DecodeE1(ephemeralPublic)), sk)
  );
}

// ── The D transcript ──────────────────────────────────────────────────────────

/**
 * The nine external H_FOLD inputs of `D_o(k)`, in frozen order.
 *
 * Position 0 is the CS-08 role tag; positions 1..8 are the eight children. The slot
 * numeral is converted from the one-based protocol slot to Fr HERE, so no internal
 * array offset can reach the fold.
 */
export function psr1V1DeliveryTranscript(
  sharedX: bigint,
  ctx: Psr1V1DeliveryPublicContext,
  k: number
): readonly bigint[] {
  admitContext(ctx);
  assertPsr1V1DeliverySelector(k);
  assertCanonicalFr(sharedX, "psr1 delivery: x(S_o)");
  return Object.freeze([
    TAG_PSR1_V1_OUTPUT_DERIVE, // 0
    frFromU64(BigInt(k)), // 1
    sharedX, // 2
    ctx.ephemeralPublic, // 3
    frFromU64(BigInt(ctx.outputSlot)), // 4
    ctx.b01, // 5
    ctx.b02, // 6
    ctx.b03, // 7
    ctx.b04, // 8
  ]);
}

/**
 * `D_o(k) = H_FOLD(CS-08, k, x(S_o), E, o, B01, B02, B03, B04)`.
 *
 * Eight children, natural width `t = 10`, evaluated through the one production H_FOLD
 * kernel — there is no direct Poseidon call here.
 *
 * The output is one canonical Fr and is NOT a group scalar: it is never reduced
 * modulo `l` and never multiplied into the group. A zero output is a legitimate value
 * and is not rejected; scalar-zero invalidity belongs to the other domain.
 */
export function psr1V1DeliveryMask(
  sharedX: bigint,
  ctx: Psr1V1DeliveryPublicContext,
  k: number
): bigint {
  const transcript = psr1V1DeliveryTranscript(sharedX, ctx, k);
  return hFold(transcript[0], transcript.slice(1));
}

// ── ENC / DEC ─────────────────────────────────────────────────────────────────

/** `c_{o,k} := m_{o,k} + D_o(k)  (mod r)`. Component `k` is masked by `D_o(k)` alone. */
export function psr1V1DeliveryEncrypt(
  plaintext: Psr1V1DeliveryPayload,
  sharedX: bigint,
  ctx: Psr1V1DeliveryPublicContext
): Psr1V1DeliveryPayload {
  admitPayload(plaintext, "psr1 delivery ENC plaintext");
  return PSR1_V1_DELIVERY_PAYLOAD_SELECTORS.map((k, i) =>
    frMod(plaintext[i] + psr1V1DeliveryMask(sharedX, ctx, k))
  ) as unknown as Psr1V1DeliveryPayload;
}

/** `m_{o,k} := c_{o,k} - D_o(k)  (mod r)`, canonicalized so the result is never negative. */
export function psr1V1DeliveryDecrypt(
  ciphertext: Psr1V1DeliveryPayload,
  sharedX: bigint,
  ctx: Psr1V1DeliveryPublicContext
): Psr1V1DeliveryPayload {
  admitPayload(ciphertext, "psr1 delivery DEC ciphertext");
  return PSR1_V1_DELIVERY_PAYLOAD_SELECTORS.map((k, i) =>
    frMod(ciphertext[i] - psr1V1DeliveryMask(sharedX, ctx, k))
  ) as unknown as Psr1V1DeliveryPayload;
}

// ── Recipient roles ───────────────────────────────────────────────────────────

/**
 * Recipient input: exactly the owner-held secret and the closed bound context.
 *
 * There is deliberately NO field for a BIND root, `C_o`, a signature, a signer set,
 * an AUTH set, the constructor's `e`, a caller-supplied shared point, a callback or
 * any post-acceptance message. Recovery cannot be completed by later advice, because
 * the schema admits no place to put it.
 */
export interface Psr1V1RecipientInput {
  readonly recipientSecret: bigint;
  readonly context: Psr1V1DeliveryPublicContext;
}

export interface Psr1V1RecipientDeriveResult {
  readonly r: bigint;
  readonly nk: bigint;
}

/**
 * Recipient `Derive` — returns exactly `(r_o, nk_o) = (D_o(7), D_o(8))`.
 *
 * Both are canonical Fr, deterministic, never transported and never group scalars.
 * No alternate derivation for either exists in this module.
 */
export function psr1V1RecipientDerive(
  input: Psr1V1RecipientInput
): Psr1V1RecipientDeriveResult {
  admitContext(input.context);
  const shared = psr1V1DeliveryRecipientSharedPoint(
    input.recipientSecret,
    input.context.ephemeralPublic
  );
  return {
    r: psr1V1DeliveryMask(shared.x, input.context, PSR1_V1_DELIVERY_SELECTOR_R),
    nk: psr1V1DeliveryMask(
      shared.x,
      input.context,
      PSR1_V1_DELIVERY_SELECTOR_NK
    ),
  };
}

export interface Psr1V1RecipientRecoverInput extends Psr1V1RecipientInput {
  readonly payload: Psr1V1DeliveryPayload;
}

/**
 * The recovered opening material under the frozen nine-atom model: six transported
 * atoms, `own` reconstructed locally as `Pub(sk_o)`, and the two derived atoms.
 */
export interface Psr1V1RecipientRecoverResult {
  readonly plaintext: Psr1V1DeliveryPayload;
  readonly own: bigint;
  readonly r: bigint;
  readonly nk: bigint;
}

/**
 * Recipient `Recover`.
 *
 * Mask recovery is kept distinct from the final same-slot commitment correspondence.
 * This returns opening material; comparing `COMMIT(theta)` against the exact `C_o` is
 * the caller's step, and `C_o` never becomes an input to `D_o`.
 */
export function psr1V1RecipientRecover(
  input: Psr1V1RecipientRecoverInput
): Psr1V1RecipientRecoverResult {
  admitContext(input.context);
  admitPayload(input.payload, "psr1 delivery Recover payload");
  const shared = psr1V1DeliveryRecipientSharedPoint(
    input.recipientSecret,
    input.context.ephemeralPublic
  );
  return {
    plaintext: psr1V1DeliveryDecrypt(input.payload, shared.x, input.context),
    own: psr1V1DeliveryOwnFromSecret(input.recipientSecret),
    r: psr1V1DeliveryMask(shared.x, input.context, PSR1_V1_DELIVERY_SELECTOR_R),
    nk: psr1V1DeliveryMask(
      shared.x,
      input.context,
      PSR1_V1_DELIVERY_SELECTOR_NK
    ),
  };
}

// ── Constructor role ──────────────────────────────────────────────────────────

export interface Psr1V1ConstructorSlotInput {
  readonly outputSlot: number;
  readonly own: bigint;
  readonly plaintext: Psr1V1DeliveryPayload;
}

/**
 * One transition's constructor input.
 *
 * `e` belongs to the TRANSITION, not to a slot: both positive output slots share it
 * and therefore share `E`. A per-slot ephemeral scalar is not expressible here.
 */
export interface Psr1V1ConstructorTransitionInput {
  readonly transitionSecret: bigint;
  readonly bind: Psr1V1DeliveryBindContext;
  readonly slots: readonly Psr1V1ConstructorSlotInput[];
}

export interface Psr1V1ConstructorSlotDelivery {
  readonly outputSlot: number;
  readonly sharedPoint: Psr1V1DeliveryPoint;
  readonly sharedX: bigint;
  readonly payload: Psr1V1DeliveryPayload;
  readonly r: bigint;
  readonly nk: bigint;
}

export interface Psr1V1ConstructorTransitionDelivery {
  readonly ephemeralPoint: Psr1V1DeliveryPoint;
  readonly ephemeralPublic: bigint;
  readonly slots: readonly Psr1V1ConstructorSlotDelivery[];
}

/**
 * Constructor delivery for one transition, computed WITHOUT any recipient secret.
 *
 * Each slot's `own` must pass the operational decode before it is used, so a
 * malformed recipient encoding is refused here rather than carried forward.
 */
export function psr1V1ConstructorDelivery(
  input: Psr1V1ConstructorTransitionInput
): Psr1V1ConstructorTransitionDelivery {
  const ephemeral = psr1V1DeliveryEphemeralPublic(input.transitionSecret);
  if (input.slots.length === 0)
    throw new Error(
      "psr1V1ConstructorDelivery: a transition needs at least one positive output slot"
    );

  const seen = new Set<number>();
  const slots = input.slots.map((slot) => {
    assertPsr1V1DeliveryOutputSlot(slot.outputSlot);
    if (seen.has(slot.outputSlot))
      throw new Error(
        `psr1V1ConstructorDelivery: output slot ${slot.outputSlot} appears twice`
      );
    seen.add(slot.outputSlot);

    const ctx: Psr1V1DeliveryPublicContext = {
      ephemeralPublic: ephemeral.value,
      outputSlot: slot.outputSlot,
      b01: input.bind.b01,
      b02: input.bind.b02,
      b03: input.bind.b03,
      b04: input.bind.b04,
    };
    const shared = psr1V1DeliveryConstructorSharedPoint(
      input.transitionSecret,
      slot.own
    );
    return {
      outputSlot: slot.outputSlot,
      sharedPoint: shared,
      sharedX: shared.x,
      payload: psr1V1DeliveryEncrypt(slot.plaintext, shared.x, ctx),
      r: psr1V1DeliveryMask(shared.x, ctx, PSR1_V1_DELIVERY_SELECTOR_R),
      nk: psr1V1DeliveryMask(shared.x, ctx, PSR1_V1_DELIVERY_SELECTOR_NK),
    };
  });

  return {
    ephemeralPoint: ephemeral.point,
    ephemeralPublic: ephemeral.value,
    slots,
  };
}
