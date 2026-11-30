// PSR-1 Lite V1 — the reference delivery derivation half (B08).
//
// NON-PRODUCTION. See ./README.md. This module is a conformance producer, never an
// authority: if it and the frozen record disagree, this file is what gets corrected.
//
// INDEPENDENT GROUP MATHEMATICS IS THE POINT OF THIS FILE.
//   Every Baby Jubjub operation the delivery half needs — modular inverse, Legendre
//   symbol, square root, the twisted-Edwards addition law, scalar multiplication, the
//   subgroup test and DECODE_E1 — is implemented here from the frozen curve
//   parameters. Nothing here calls circomlibjs, and nothing here calls the production
//   delivery module. Production may wrap an installed curve library; this producer
//   deliberately does not, so the two arrive at each value by different routes.
//
//   The already-independent reference H_FOLD in ./hfold is reused. Reimplementing an
//   independent kernel a second time would add no independence.
//
// THREE MODULI, NEVER INTERCHANGED.
//   r  the Baby Jubjub COORDINATE field, which is also the BN254 scalar field.
//   l  the Baby Jubjub SCALAR field order, l < r.  A group scalar lives here.
//   The BN254 BASE field p is a third value; it is not used by delivery at all and is
//   named nowhere in this module, so it cannot be reached for by accident.
//
//   Coordinates, E, own, x(S), every D_o(k), r_o and nk_o are canonical Fr.
//   e and sk are scalars in [1, l-1]. The two domains never cross: a scalar is never
//   folded, and a D value is never multiplied into the group.
//
// x-ONLY E1 DECODING IS NOT y-PLUS-SIGN DECODING.
//   PSR-1 encodes a key as one canonical x. Recovering the point means solving the
//   curve equation for y and then SELECTING by subgroup membership — not reading a
//   stored sign bit. A library "unpack" that decodes y plus a sign bit implements a
//   different function and is not used here.
//
// RESIDUOSITY IS DECIDED BEFORE ANY SQUARE ROOT IS ATTEMPTED, and the returned root is
// verified by substitution. Curve solvability, subgroup membership and nonidentity are
// three SEPARATE questions, asked in that order and answered separately.

import { assertCanonicalFr, frToHex32, hFold, BN254_FR_MODULUS } from "./hfold";
import { TAG_PSR1_V1_OUTPUT_DERIVE } from "../../../lib/zk_indexer/psr1_identity_registry";

// ── Frozen domain constants ───────────────────────────────────────────────────

/** The Baby Jubjub coordinate field order, reused from the reference kernel. */
export const REFERENCE_FR_MODULUS = BN254_FR_MODULUS;

/** The Baby Jubjub scalar field order `l`. Strictly smaller than `r`. */
export const REFERENCE_SUBGROUP_ORDER =
  2736030358979909402780800718157159386076813972158567259200215660948447373041n;

/** The full curve order `n = h * l`. */
export const REFERENCE_FULL_CURVE_ORDER =
  21888242871839275222246405745257275088614511777268538073601725287587578984328n;

/** The cofactor `h = n / l`. */
export const REFERENCE_COFACTOR = 8n;

/** Twisted Edwards `a*x^2 + y^2 = 1 + d*x^2*y^2`. */
export const REFERENCE_EDWARDS_A = 168700n;
export const REFERENCE_EDWARDS_D = 168696n;

export interface ReferencePoint {
  readonly x: bigint;
  readonly y: bigint;
}

/** The group identity `(0, 1)`. */
export const REFERENCE_IDENTITY: ReferencePoint = Object.freeze({
  x: 0n,
  y: 1n,
});

/** The PRIME-ORDER base point `B = 8*G`, of order `l`. Delivery uses this one. */
export const REFERENCE_BASE_POINT: ReferencePoint = Object.freeze({
  x: 5299619240641551281634865583518297030282874472190772894086521144482721001553n,
  y: 16950150798460657717958625567821834550301663161624707787222815936182638968203n,
});

/**
 * The FULL-ORDER generator `G`, recorded so that a test can prove it is NOT the base
 * point delivery uses. It is never multiplied by anything in this module.
 */
export const REFERENCE_FULL_ORDER_GENERATOR: ReferencePoint = Object.freeze({
  x: 995203441582195749578291179787384436505546430278305826713579947235728471134n,
  y: 5472060717959818805561601436314318772137091100104008585924551046643952123905n,
});

/** `CS-08`, consumed from the frozen registry. This module allocates no numeral. */
export const REFERENCE_CS08_TAG = TAG_PSR1_V1_OUTPUT_DERIVE;

const R = REFERENCE_FR_MODULUS;
const L = REFERENCE_SUBGROUP_ORDER;

// ── Selectors ─────────────────────────────────────────────────────────────────
//
// The selector is the frozen 0-BASED canonical atom index. Separation between
// selectors happens INSIDE the CS-08 transcript at position 1; no selector carries a
// tag of its own, and this module allocates none.

/** The eight governed selectors. `k = 5` (`own`) is absent and is not a derivation. */
export const REFERENCE_GOVERNED_SELECTORS: readonly number[] = Object.freeze([
  0, 1, 2, 3, 4, 6, 7, 8,
]);

/** The six TRANSPORTED selectors, in payload order. */
export const REFERENCE_PAYLOAD_SELECTORS: readonly number[] = Object.freeze([
  0, 1, 2, 3, 4, 6,
]);

/** `own` — owner-held, neither derived nor transported. */
export const REFERENCE_SELECTOR_OWN_ABSENT = 5;
/** `r_o := D_o(7)`. */
export const REFERENCE_SELECTOR_R = 7;
/** `nk_o := D_o(8)`. */
export const REFERENCE_SELECTOR_NK = 8;

/** Six canonical ciphertext or plaintext components, in selector order 0,1,2,3,4,6. */
export type ReferenceDeliveryPayload = readonly [
  bigint,
  bigint,
  bigint,
  bigint,
  bigint,
  bigint
];

// ── Modular helpers ───────────────────────────────────────────────────────────

function mod(v: bigint): bigint {
  const m = v % R;
  return m < 0n ? m + R : m;
}

/** Modular exponentiation over `F_r`. Deterministic, square-and-multiply. */
export function referenceModPow(base: bigint, exponent: bigint): bigint {
  if (exponent < 0n)
    throw new Error("referenceModPow: negative exponent is not supported");
  let result = 1n;
  let b = mod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % R;
    b = (b * b) % R;
    e >>= 1n;
  }
  return result;
}

/** `x^{-1}` in `F_r` by Fermat. Zero has no inverse and is refused, never returned. */
export function referenceFieldInverse(x: bigint): bigint {
  const v = mod(x);
  if (v === 0n)
    throw new Error(
      "referenceFieldInverse: zero has no multiplicative inverse"
    );
  return referenceModPow(v, R - 2n);
}

/** The Legendre symbol: `0` for zero, `1` for a nonzero square, `-1` for a nonsquare. */
export function referenceLegendreSymbol(x: bigint): number {
  const v = mod(x);
  if (v === 0n) return 0;
  const s = referenceModPow(v, (R - 1n) / 2n);
  if (s === 1n) return 1;
  if (s === R - 1n) return -1;
  throw new Error(
    "referenceLegendreSymbol: Euler criterion produced neither 1 nor -1"
  );
}

/** `true` iff `x` is a square in `F_r`. Zero IS a square, and is reported as one. */
export function referenceIsQuadraticResidue(x: bigint): boolean {
  return referenceLegendreSymbol(x) >= 0;
}

/**
 * A general correct square root in `F_r` by Tonelli-Shanks, returning `null` for a
 * nonresidue rather than a wrong value.
 *
 * `r mod 4 = 1`, so the `(r+1)/4` shortcut is NOT a square root on this field and is
 * not used. The returned root is verified by substitution before it is handed back,
 * so a defect in this routine cannot propagate silently into a decoded point.
 */
export function referenceSquareRoot(n: bigint): bigint | null {
  const v = mod(n);
  if (v === 0n) return 0n;
  if (referenceLegendreSymbol(v) !== 1) return null;

  // r - 1 = q * 2^s with q odd.
  let q = R - 1n;
  let s = 0n;
  while (q % 2n === 0n) {
    q /= 2n;
    s += 1n;
  }

  // The smallest nonresidue, found deterministically by ascent.
  let z = 2n;
  while (referenceLegendreSymbol(z) !== -1) z += 1n;

  let m = s;
  let c = referenceModPow(z, q);
  let t = referenceModPow(v, q);
  let root = referenceModPow(v, (q + 1n) / 2n);

  while (t !== 1n) {
    let i = 0n;
    let t2 = t;
    while (t2 !== 1n) {
      t2 = (t2 * t2) % R;
      i += 1n;
      if (i === m)
        throw new Error(
          "referenceSquareRoot: Tonelli-Shanks failed to converge"
        );
    }
    const b = referenceModPow(c, 1n << (m - i - 1n));
    m = i;
    c = (b * b) % R;
    t = (t * c) % R;
    root = (root * b) % R;
  }

  if ((root * root) % R !== v)
    throw new Error("referenceSquareRoot: computed root fails verification");
  return root;
}

// ── Group operations ──────────────────────────────────────────────────────────

/** `a*x^2 + y^2 == 1 + d*x^2*y^2` over `F_r`. */
export function referenceIsOnCurve(p: ReferencePoint): boolean {
  const x2 = (p.x * p.x) % R;
  const y2 = (p.y * p.y) % R;
  const lhs = mod(REFERENCE_EDWARDS_A * x2 + y2);
  const rhs = mod(1n + ((REFERENCE_EDWARDS_D * x2) % R) * y2);
  return lhs === rhs;
}

export function referencePointsEqual(
  p: ReferencePoint,
  q: ReferencePoint
): boolean {
  return p.x === q.x && p.y === q.y;
}

export function referenceIsIdentity(p: ReferencePoint): boolean {
  return referencePointsEqual(p, REFERENCE_IDENTITY);
}

/** The complete twisted-Edwards addition law. It needs no special doubling case. */
export function referenceAddPoints(
  p: ReferencePoint,
  q: ReferencePoint
): ReferencePoint {
  const x1x2 = (p.x * q.x) % R;
  const y1y2 = (p.y * q.y) % R;
  const dxy = (((REFERENCE_EDWARDS_D * x1x2) % R) * y1y2) % R;

  const xNum = mod(p.x * q.y + p.y * q.x);
  const yNum = mod(y1y2 - ((REFERENCE_EDWARDS_A * x1x2) % R));

  return {
    x: (xNum * referenceFieldInverse(mod(1n + dxy))) % R,
    y: (yNum * referenceFieldInverse(mod(1n - dxy))) % R,
  };
}

/**
 * `k * P` by double-and-add over the bits of `k`.
 *
 * `k` is used AS THE LITERAL INTEGER GIVEN. It is never reduced modulo `l` first —
 * the subgroup test below depends on multiplying by `l` itself, and `l mod l = 0`
 * would make that test vacuous.
 */
export function referenceScalarMultiply(
  p: ReferencePoint,
  k: bigint
): ReferencePoint {
  if (k < 0n)
    throw new Error("referenceScalarMultiply: negative multiplier is refused");
  let acc = REFERENCE_IDENTITY;
  let addend = p;
  let e = k;
  while (e > 0n) {
    if (e & 1n) acc = referenceAddPoints(acc, addend);
    addend = referenceAddPoints(addend, addend);
    e >>= 1n;
  }
  return acc;
}

/**
 * ACTUAL prime-order subgroup membership: `l * P == (0, 1)`, with `l` the literal
 * integer. Being on the curve does not imply this, and this does not imply that `P`
 * is a valid key — the identity satisfies it and is still forbidden.
 */
export function referenceIsInPrimeOrderSubgroup(p: ReferencePoint): boolean {
  if (!referenceIsOnCurve(p)) return false;
  return referenceIsIdentity(referenceScalarMultiply(p, L));
}

// ── Canonical and scalar gates ────────────────────────────────────────────────

/**
 * Admit one group scalar in `[1, l-1]`, or refuse.
 *
 * The range is checked on the value AS SUPPLIED, before it could reach any routine
 * that might reduce it. A value at or above `l` is REFUSED, never taken modulo `l`:
 * reduction would silently accept an out-of-domain secret as a different one.
 *
 * This is NOT the canonical-Fr gate. `l < r`, so every valid scalar is a canonical
 * Fr while the converse fails, and the two questions have different answers.
 */
export function referenceAssertScalar(v: bigint, what: string): bigint {
  if (typeof v !== "bigint")
    throw new Error(`${what}: expected a bigint group scalar`);
  if (v < 1n)
    throw new Error(
      `${what}: scalar must satisfy 1 <= s <= l-1; zero and negatives are refused`
    );
  if (v > L - 1n)
    throw new Error(
      `${what}: scalar >= l is REFUSED and is never reduced modulo l`
    );
  return v;
}

/** Embed a u64 as the Fr of the SAME INTEGER VALUE. */
export function referenceFrFromU64(v: bigint): bigint {
  if (typeof v !== "bigint")
    throw new Error("referenceFrFromU64: expected a bigint u64 value");
  if (v < 0n || v >= 1n << 64n)
    throw new Error("referenceFrFromU64: value is outside the u64 domain");
  return v;
}

/**
 * Admit the ONE-BASED protocol output slot numeral.
 *
 * The V1 envelope has exactly two positive output slots. Internal array offsets may
 * be zero-based, but the numeral that reaches a transcript is converted first: an
 * array offset must never be hashed as if it were the protocol slot.
 */
export function referenceAssertOutputSlot(o: number): number {
  if (!Number.isInteger(o))
    throw new Error("referenceAssertOutputSlot: slot index must be an integer");
  if (o !== 1 && o !== 2)
    throw new Error(
      `referenceAssertOutputSlot: output slot ${o} is outside the V1 one-based envelope {1, 2}`
    );
  return o;
}

/** Admit one of the eight governed selectors. `k = 5` is refused, never normalized. */
export function referenceAssertSelector(k: number): number {
  if (!Number.isInteger(k))
    throw new Error("referenceAssertSelector: selector must be an integer");
  if (k === REFERENCE_SELECTOR_OWN_ABSENT)
    throw new Error(
      "referenceAssertSelector: k = 5 (own) is owner-held and has no derivation role"
    );
  if (!REFERENCE_GOVERNED_SELECTORS.includes(k))
    throw new Error(
      `referenceAssertSelector: selector ${k} is not one of the governed selectors`
    );
  return k;
}

// ── DECODE_E1 ─────────────────────────────────────────────────────────────────

/**
 * `DECODE_E1(x)` — recover the unique prime-order, nonidentity point whose
 * x-coordinate is the canonical field element `x`, or refuse.
 *
 * The step order is load-bearing and is followed exactly:
 *
 *   canonical x  ->  num and den WITHOUT a quotient  ->  den == 0 gate  ->  only then
 *   the quotient  ->  y2 == 0 handled  ->  residuosity  ->  refuse a nonresidue
 *   WITHOUT attempting a root  ->  general square root  ->  verify the root  ->
 *   both candidates  ->  subgroup test by literal l  ->  exactly one  ->  nonidentity.
 *
 * The denominator gate is unreachable for a canonical `x` — `1/d` is a nonresidue in
 * `F_r`, so `1 - d*x^2` does not vanish — and is present as a fail-closed guard
 * rather than as trust in that analysis at runtime. It adds no rejection case.
 */
export function referenceDecodeE1(x: bigint): ReferencePoint {
  // 1. Canonical integer x, refused before anything could normalize it.
  assertCanonicalFr(x, "referenceDecodeE1: encoded x");

  // 2. num and den, with NO quotient formed yet.
  const x2 = (x * x) % R;
  const num = mod(1n - REFERENCE_EDWARDS_A * x2);
  const den = mod(1n - REFERENCE_EDWARDS_D * x2);

  // 3. The zero-denominator gate comes BEFORE any inversion.
  if (den === 0n)
    throw new Error(
      "referenceDecodeE1: curve denominator is zero; refused before inversion"
    );

  // 4. Only now is the quotient formed.
  const y2 = (num * referenceFieldInverse(den)) % R;

  // 5/6/7. Residuosity decides BEFORE any root is attempted. A nonresidue means the
  // curve has no solution at this x, and is refused without entering a root routine.
  if (y2 === 0n) {
    // y = 0 is the single-candidate case; it is carried through the same path below.
  } else if (!referenceIsQuadraticResidue(y2)) {
    throw new Error(
      "referenceDecodeE1: no curve solution at this x (y^2 is a quadratic nonresidue)"
    );
  }

  // 8. A general correct square root.
  const root = referenceSquareRoot(y2);
  if (root === null)
    throw new Error(
      "referenceDecodeE1: no curve solution at this x (no square root exists)"
    );

  // 9. Verify the returned root by substitution rather than trusting it.
  if ((root * root) % R !== y2)
    throw new Error("referenceDecodeE1: square root failed verification");

  // 10. Both coordinate candidates, with +y == -y collapsed when y == 0.
  const negated = mod(-root);
  const candidates: ReferencePoint[] =
    root === negated
      ? [{ x, y: root }]
      : [
          { x, y: root },
          { x, y: negated },
        ];

  // 11/12. Actual subgroup membership, by the literal integer l, and exactly one.
  const inSubgroup = candidates.filter(referenceIsInPrimeOrderSubgroup);
  if (inSubgroup.length === 0)
    throw new Error(
      "referenceDecodeE1: x is curve-solvable but no candidate lies in the prime-order subgroup"
    );
  if (inSubgroup.length > 1)
    throw new Error(
      "referenceDecodeE1: multiple distinct subgroup candidates; refused rather than selecting one"
    );

  // 13. Nonidentity is a SEPARATE obligation: the identity is a legitimate subgroup
  // element and is still forbidden as a PSR-1 public key.
  const point = inSubgroup[0];
  if (referenceIsIdentity(point))
    throw new Error(
      "referenceDecodeE1: the identity is not a valid PSR-1 public key"
    );

  // 14. The unique valid point.
  return { x: point.x, y: point.y };
}

// ── Delivery context ──────────────────────────────────────────────────────────

/**
 * The CLOSED transition-dependent public context.
 *
 * Exactly `E`, `o`, `B01`, `B02`, `B03`, `B04` — one field per semantic value, so no
 * value can be supplied twice through two independently mutable routes.
 *
 * `B01`-`B04` ARRIVE ALREADY CANONICAL. This module derives no deployment identity
 * and no chain id, and offers no entry point that turns a key, a string or bytes into
 * one of them.
 */
export interface ReferenceDeliveryContext {
  readonly ephemeralPublic: bigint;
  readonly outputSlot: number;
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

function admitContext(ctx: ReferenceDeliveryContext): void {
  assertCanonicalFr(ctx.ephemeralPublic, "reference delivery: E");
  referenceAssertOutputSlot(ctx.outputSlot);
  assertCanonicalFr(ctx.b01, "reference delivery: B01");
  assertCanonicalFr(ctx.b02, "reference delivery: B02");
  assertCanonicalFr(ctx.b03, "reference delivery: B03");
  assertCanonicalFr(ctx.b04, "reference delivery: B04");
}

// ── Shared secret ─────────────────────────────────────────────────────────────

/** `Pub(sk) = x(sk * B)` — the recipient's own encoding, recomputable from `sk`. */
export function referenceOwnFromSecret(sk: bigint): bigint {
  referenceAssertScalar(sk, "reference delivery: sk");
  return referenceScalarMultiply(REFERENCE_BASE_POINT, sk).x;
}

/** `E_pt := e * B` and `E := x(E_pt)`. The constructor COMPUTES E; it never picks it. */
export function referenceEphemeralPublic(e: bigint): {
  readonly point: ReferencePoint;
  readonly value: bigint;
} {
  referenceAssertScalar(e, "reference delivery: e");
  const point = referenceScalarMultiply(REFERENCE_BASE_POINT, e);
  return { point, value: point.x };
}

/** Constructor side: `P_o := DECODE_E1(own_o)`, then `S_o := e * P_o`. */
export function referenceConstructorSharedPoint(
  e: bigint,
  own: bigint
): ReferencePoint {
  referenceAssertScalar(e, "reference delivery: e");
  return referenceScalarMultiply(referenceDecodeE1(own), e);
}

/** Recipient side: `Q := DECODE_E1(E)`, then `S_o := sk_o * Q`. No `e` is needed. */
export function referenceRecipientSharedPoint(
  sk: bigint,
  ephemeralPublic: bigint
): ReferencePoint {
  referenceAssertScalar(sk, "reference delivery: sk");
  return referenceScalarMultiply(referenceDecodeE1(ephemeralPublic), sk);
}

// ── The D transcript ──────────────────────────────────────────────────────────

/**
 * The nine external H_FOLD inputs of `D_o(k)`, in frozen order.
 *
 * Position 0 is the CS-08 role tag; positions 1..8 are the eight children. The slot
 * numeral is converted to Fr HERE, from the one-based protocol numeral, so no array
 * offset can reach the fold.
 */
export function referenceDeliveryTranscript(
  sharedX: bigint,
  ctx: ReferenceDeliveryContext,
  k: number
): readonly bigint[] {
  admitContext(ctx);
  referenceAssertSelector(k);
  assertCanonicalFr(sharedX, "reference delivery: x(S_o)");
  return Object.freeze([
    REFERENCE_CS08_TAG, // 0
    referenceFrFromU64(BigInt(k)), // 1
    sharedX, // 2
    ctx.ephemeralPublic, // 3
    referenceFrFromU64(BigInt(ctx.outputSlot)), // 4
    ctx.b01, // 5
    ctx.b02, // 6
    ctx.b03, // 7
    ctx.b04, // 8
  ]);
}

/**
 * `D_o(k) = H_FOLD(CS-08, k, x(S_o), E, o, B01, B02, B03, B04)`.
 *
 * Eight children, natural width `t = 10`. The output is one canonical Fr and is NOT a
 * group scalar: it is never reduced modulo `l` and never multiplied into the group. A
 * zero output is legitimate and is not rejected — scalar-zero invalidity is a
 * different domain's rule.
 */
export function referenceDeliveryMask(
  sharedX: bigint,
  ctx: ReferenceDeliveryContext,
  k: number
): bigint {
  const transcript = referenceDeliveryTranscript(sharedX, ctx, k);
  return hFold(transcript[0], transcript.slice(1));
}

// ── ENC / DEC ─────────────────────────────────────────────────────────────────

function admitPayload(
  values: ReferenceDeliveryPayload,
  what: string
): ReferenceDeliveryPayload {
  if (!Array.isArray(values) || values.length !== 6)
    throw new Error(
      `${what}: expected exactly six components in selector order 0,1,2,3,4,6`
    );
  values.forEach((v, i) =>
    assertCanonicalFr(v, `${what}: component ${REFERENCE_PAYLOAD_SELECTORS[i]}`)
  );
  return values;
}

/** `c_{o,k} := m_{o,k} + D_o(k)  (mod r)` for the six transported selectors. */
export function referenceEncryptPayload(
  plaintext: ReferenceDeliveryPayload,
  sharedX: bigint,
  ctx: ReferenceDeliveryContext
): ReferenceDeliveryPayload {
  admitPayload(plaintext, "reference ENC plaintext");
  return REFERENCE_PAYLOAD_SELECTORS.map((k, i) =>
    mod(plaintext[i] + referenceDeliveryMask(sharedX, ctx, k))
  ) as unknown as ReferenceDeliveryPayload;
}

/** `m_{o,k} := c_{o,k} - D_o(k)  (mod r)`, canonicalized so the result never goes negative. */
export function referenceDecryptPayload(
  ciphertext: ReferenceDeliveryPayload,
  sharedX: bigint,
  ctx: ReferenceDeliveryContext
): ReferenceDeliveryPayload {
  admitPayload(ciphertext, "reference DEC ciphertext");
  return REFERENCE_PAYLOAD_SELECTORS.map((k, i) =>
    mod(ciphertext[i] - referenceDeliveryMask(sharedX, ctx, k))
  ) as unknown as ReferenceDeliveryPayload;
}

// ── Recipient roles ───────────────────────────────────────────────────────────

/**
 * Recipient input. Exactly the owner-held secret and the closed bound context.
 *
 * There is deliberately no field for a BIND root, `C_o`, a signature, the
 * constructor's `e`, a caller-supplied shared secret, a callback or any
 * post-acceptance message: recovery must not be completable by later advice.
 */
export interface ReferenceRecipientInput {
  readonly recipientSecret: bigint;
  readonly context: ReferenceDeliveryContext;
}

export interface ReferenceRecipientDeriveResult {
  readonly r: bigint;
  readonly nk: bigint;
}

/** Recipient `Derive` — returns exactly `(r_o, nk_o) = (D_o(7), D_o(8))`. No payload needed. */
export function referenceRecipientDerive(
  input: ReferenceRecipientInput
): ReferenceRecipientDeriveResult {
  admitContext(input.context);
  const shared = referenceRecipientSharedPoint(
    input.recipientSecret,
    input.context.ephemeralPublic
  );
  return {
    r: referenceDeliveryMask(shared.x, input.context, REFERENCE_SELECTOR_R),
    nk: referenceDeliveryMask(shared.x, input.context, REFERENCE_SELECTOR_NK),
  };
}

export interface ReferenceRecipientRecoverInput
  extends ReferenceRecipientInput {
  readonly payload: ReferenceDeliveryPayload;
}

/**
 * The complete recovered opening under the frozen nine-atom model: six transported
 * atoms, `own` reconstructed locally as `Pub(sk_o)`, and the two derived atoms.
 */
export interface ReferenceRecipientRecoverResult {
  readonly plaintext: ReferenceDeliveryPayload;
  readonly own: bigint;
  readonly r: bigint;
  readonly nk: bigint;
}

/**
 * Recipient `Recover`.
 *
 * Mask recovery is kept distinct from the final same-slot commitment correspondence:
 * this returns the opening material, and comparing `COMMIT(theta)` against the exact
 * `C_o` is the caller's step. `C_o` never becomes an input to `D_o`.
 */
export function referenceRecipientRecover(
  input: ReferenceRecipientRecoverInput
): ReferenceRecipientRecoverResult {
  admitContext(input.context);
  admitPayload(input.payload, "reference Recover payload");
  const shared = referenceRecipientSharedPoint(
    input.recipientSecret,
    input.context.ephemeralPublic
  );
  return {
    plaintext: referenceDecryptPayload(input.payload, shared.x, input.context),
    own: referenceOwnFromSecret(input.recipientSecret),
    r: referenceDeliveryMask(shared.x, input.context, REFERENCE_SELECTOR_R),
    nk: referenceDeliveryMask(shared.x, input.context, REFERENCE_SELECTOR_NK),
  };
}

// ── Constructor role ──────────────────────────────────────────────────────────

/** The already-canonical BIND identity fields, consumed and never derived. */
export interface ReferenceDeliveryBindContext {
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

export interface ReferenceConstructorSlotInput {
  readonly outputSlot: number;
  readonly own: bigint;
  readonly plaintext: ReferenceDeliveryPayload;
}

/**
 * One transition's constructor input. `e` belongs to the TRANSITION, not to a slot:
 * both positive output slots share it, and therefore share `E`.
 */
export interface ReferenceConstructorTransitionInput {
  readonly transitionSecret: bigint;
  readonly bind: ReferenceDeliveryBindContext;
  readonly slots: readonly ReferenceConstructorSlotInput[];
}

export interface ReferenceConstructorSlotDelivery {
  readonly outputSlot: number;
  readonly sharedPoint: ReferencePoint;
  readonly sharedX: bigint;
  readonly payload: ReferenceDeliveryPayload;
  readonly r: bigint;
  readonly nk: bigint;
}

export interface ReferenceConstructorTransitionDelivery {
  readonly ephemeralPoint: ReferencePoint;
  readonly ephemeralPublic: bigint;
  readonly slots: readonly ReferenceConstructorSlotDelivery[];
}

/**
 * Constructor delivery for one transition, computed WITHOUT any recipient secret.
 *
 * One `e` produces one `E`, and every active slot is derived under it. A per-slot `e`
 * is not expressible through this entry point.
 */
export function referenceConstructorDelivery(
  input: ReferenceConstructorTransitionInput
): ReferenceConstructorTransitionDelivery {
  const ephemeral = referenceEphemeralPublic(input.transitionSecret);
  if (input.slots.length === 0)
    throw new Error(
      "referenceConstructorDelivery: a transition needs at least one positive output slot"
    );

  const seen = new Set<number>();
  const slots = input.slots.map((slot) => {
    referenceAssertOutputSlot(slot.outputSlot);
    if (seen.has(slot.outputSlot))
      throw new Error(
        `referenceConstructorDelivery: output slot ${slot.outputSlot} appears twice`
      );
    seen.add(slot.outputSlot);

    const ctx: ReferenceDeliveryContext = {
      ephemeralPublic: ephemeral.value,
      outputSlot: slot.outputSlot,
      b01: input.bind.b01,
      b02: input.bind.b02,
      b03: input.bind.b03,
      b04: input.bind.b04,
    };
    const shared = referenceConstructorSharedPoint(
      input.transitionSecret,
      slot.own
    );
    return {
      outputSlot: slot.outputSlot,
      sharedPoint: shared,
      sharedX: shared.x,
      payload: referenceEncryptPayload(slot.plaintext, shared.x, ctx),
      r: referenceDeliveryMask(shared.x, ctx, REFERENCE_SELECTOR_R),
      nk: referenceDeliveryMask(shared.x, ctx, REFERENCE_SELECTOR_NK),
    };
  });

  return {
    ephemeralPoint: ephemeral.point,
    ephemeralPublic: ephemeral.value,
    slots,
  };
}

// ── Deterministic corpus inputs ───────────────────────────────────────────────
//
// FIXED INPUTS ONLY. Nothing below is an expected value and nothing is sampled at
// run time: these are the frozen-domain arguments both producers are handed, so that
// each can compute the answers independently. Every scalar is a literal in [1, l-1]
// and every field element a literal canonical Fr.

/** `B01` and `B02` are the frozen registry version identities. */
export const REFERENCE_CORPUS_B01 = 1n;
export const REFERENCE_CORPUS_B02 = 2n;

/**
 * `B03` / `B04` are supplied as ALREADY-CANONICAL Fr. They are arbitrary fixed
 * deployment and replay-domain identities for comparison purposes; B08 derives
 * neither of them from any native object.
 */
export const REFERENCE_CORPUS_B03 =
  3141592653589793238462643383279502884197169399375105820974944592307816406286n;
export const REFERENCE_CORPUS_B04 =
  2718281828459045235360287471352662497757247093699959574966967627724076630353n;

export const REFERENCE_CORPUS_BIND: ReferenceDeliveryBindContext =
  Object.freeze({
    b01: REFERENCE_CORPUS_B01,
    b02: REFERENCE_CORPUS_B02,
    b03: REFERENCE_CORPUS_B03,
    b04: REFERENCE_CORPUS_B04,
  });

/** The transition ephemeral scalar. ONE per transition, shared by both slots. */
export const REFERENCE_CORPUS_E = 1234567890123456789012345678901234567890n;

/** A second transition's `e`, used to witness a CHANGED `E`. */
export const REFERENCE_CORPUS_E_ALT = 9090909090909090909090909090909090909091n;

/** Recipient secrets. `sk` values are scalars, never field elements. */
export const REFERENCE_CORPUS_SK1 = 9876543210987654321098765432109876543210n;
export const REFERENCE_CORPUS_SK2 = 5555555555555555555555555555555555555557n;

/** Domain-edge scalars, exercising both ends of `[1, l-1]`. */
export const REFERENCE_CORPUS_SK_MIN = 1n;
export const REFERENCE_CORPUS_SK_MAX = REFERENCE_SUBGROUP_ORDER - 1n;

/**
 * Slot plaintexts in selector order `0,1,2,3,4,6` — `g0, tau_1, delta_1, tau_2,
 * delta_2, dom`.
 *
 * Slot 2 deliberately carries `g0 = 0`. A future-only positive output has `g0 = 0`
 * and retains its full, ordinary delivery obligation; zero here is an atom value, not
 * a signal that the slot is inactive.
 */
export const REFERENCE_CORPUS_PLAINTEXT_SLOT1: ReferenceDeliveryPayload =
  Object.freeze([
    1000n,
    1700000000n,
    250n,
    1800000000n,
    750n,
    1n,
  ]) as ReferenceDeliveryPayload;

export const REFERENCE_CORPUS_PLAINTEXT_SLOT2: ReferenceDeliveryPayload =
  Object.freeze([
    0n,
    1900000000n,
    4242n,
    2000000000n,
    99n,
    1n,
  ]) as ReferenceDeliveryPayload;

/** Hex rendering for corpus rows, reusing the reference kernel's canonical form. */
export const referenceFrHex = frToHex32;
