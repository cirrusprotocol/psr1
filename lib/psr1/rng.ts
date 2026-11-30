// PSR-1 Lite V1 — B10 production randomness seam.
//
// THE SINGLE ENTROPY SEAM. Every B10 production path that needs the transition
// ephemeral scalar `e` draws it here, and no other B10 module calls a randomness
// API. One seam is what makes the posture assertion mechanical rather than a
// convention (B10 contract RNG-02, §34.8 OW-5, §33 P-18).
//
// FAIL CLOSED. There is no degraded mode, no best-effort path, no development
// fallback and no warning-and-continue. A construction that cannot obtain secure
// entropy does not happen (RNG-04, RNG-05).
//
// REJECT, NEVER REDUCE. `% l` is forbidden in every form — plain reduction, an
// offset modulus, Barrett, Montgomery, a wide-draw-and-reduce construction, or a
// library helper that reduces internally. A candidate at or above `l` is DISCARDED
// and the next draw is independent (RNG-10). This is the same discipline
// `assertPsr1V1DeliveryScalar` already applies at the scalar gate and `lib/psr1/fr.ts`
// at the Fr boundary, applied here to SAMPLING.
//
// A DRAW IS NOT A PROVIDER VERDICT. The provider's job is to return exactly 32
// bytes; deciding whether those bytes encode an admissible scalar is the FROZEN
// CANDIDATE PROCEDURE's job, and the two are never conflated. A correctly sized
// all-zero response is a perfectly ordinary draw: it masks and parses to candidate
// `x = 0`, which step 5 REJECTS and redraws. Only a throw, a non-buffer value, or a
// wrong-length buffer is a provider failure (RNG-04, RNG-09, RNG-11, §34.9 RN-7).
//
// ONE NUMERAL, ONE DECLARATION SITE. `l` is IMPORTED from `lib/psr1/delivery.ts`
// and is never transcribed here; the candidate width is DERIVED from that same
// imported numeral and asserted at module load (RNG-09b, RNG-12). A future `l`
// therefore cannot leave a stale width behind.
//
// NO SECRET IN DIAGNOSTICS. No error, message, typed field, log line, metric or
// stack trace carries the sampled scalar, a rejected candidate, the draw contents,
// or any value from which one could be recovered (RNG-08).
//
// WHAT IS NOT CLAIMED. No guarantee of GC-time zeroization. A `bigint` is immutable
// and cannot be overwritten in place, engines copy and relocate values, and a value
// may persist in a heap snapshot or in swap. What IS required and IS done: no
// deliberate persistence, no logging, prompt unreachability, and reliable overwrite
// of the mutable byte buffers this module owns, on every exit from the iteration
// that produced them — including the refusing ones (RNG-23, RNG-23a, RNG-24).

import { randomBytes } from "crypto";

import {
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  psr1V1DeliveryEphemeralPublic,
} from "./delivery";

// ── Frozen production constants ───────────────────────────────────────────────
//
// None of these is configurable, an environment variable, a parameter of any
// production entry point, tunable at build time, or left to the implementer. They
// are DEFENSIVE bounds, not distribution parameters, and must not be tuned to trade
// correctness for latency (RNG-07, RNG-14).

/** The subgroup order `l`, imported. A second literal here is a contract violation. */
const L = PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER;

/**
 * The candidate width, in bits. `bit_length(l)`, and asserted to be exactly that at
 * module load (RNG-12). A raw 256-bit candidate is FORBIDDEN: rejection sampling is
 * unbiased at any width, but at 256 bits the sampler rejects about 97.64% of draws
 * and needs about 42.32 in expectation, which makes every small exhaustion bound an
 * availability hazard. At 251 bits it accepts about 75.61% and needs about 1.32.
 */
export const PSR1_E_CANDIDATE_BITS = 251;

/** Bytes requested from the provider per draw. Exactly 32, never fewer, never more. */
export const PSR1_E_CANDIDATE_BYTES = 32;

/**
 * The defensive ceiling on REJECTED draws inside one scalar sampling.
 *
 * With the frozen 251-bit width the per-draw rejection probability is
 * `r = (2^251 - l + 1)/2^251 ~= 0.24387778073580613`, so the probability that all
 * 64 independent draws reject is `r^64 ~= 6.012056e-40`, between `2^-131` and
 * `2^-130`. Reaching the bound is not a tuning question: it indicates a broken or
 * stuck provider, which is exactly what a typed refusal should surface.
 */
export const MAX_E_SAMPLING_DRAWS = 64;

/**
 * The defensive ceiling on fresh-E attempts during TID-collision recovery.
 *
 * The scalar -> E map is injective on the prime-order subgroup, so exactly one
 * scalar in `[1, l-1]` yields a given `E_old` and the per-attempt collision
 * probability is `1/(l-1) ~= 2^-250.6`. Eight consecutive collisions have
 * probability `1/(l-1)^8 ~= 2^-2004.8`, which is cryptographically negligible —
 * nonzero, but far below every threshold in this protocol.
 */
export const MAX_FRESH_E_RESAMPLES = 8;

/**
 * The most-significant-byte mask, DERIVED rather than written as a magic number.
 *
 * `(1 << (PSR1_E_CANDIDATE_BITS - 248)) - 1 = 0x07`: the low-bit mask for the
 * big-endian most-significant byte of a 32-byte candidate narrowed to exactly 251
 * bits.
 */
export const PSR1_E_CANDIDATE_MSB_MASK =
  (1 << (PSR1_E_CANDIDATE_BITS - 8 * (PSR1_E_CANDIDATE_BYTES - 1))) - 1;

/** `bit_length(x)` for a positive `bigint`, by the width of its binary expansion. */
function bitLength(x: bigint): number {
  if (x <= 0n) throw new Error("psr1 rng: bit length is defined on positives");
  return x.toString(2).length;
}

// RNG-09b / RNG-12. A disagreement between the declared width and the imported
// numeral is a LOAD-TIME failure, not a runtime rejection: a stale width would
// silently change the acceptance rate without changing any visible rule.
if (bitLength(L) !== PSR1_E_CANDIDATE_BITS)
  throw new Error(
    `psr1 rng: PSR1_E_CANDIDATE_BITS (${PSR1_E_CANDIDATE_BITS}) must equal ` +
      `bit_length(PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER) (${bitLength(L)})`
  );

if (PSR1_E_CANDIDATE_MSB_MASK !== 0x07)
  throw new Error(
    "psr1 rng: the derived most-significant-byte mask must be 0x07 at 251 bits"
  );

// ── Typed refusal family ──────────────────────────────────────────────────────

/**
 * The five refusal classes (RNG-06). "The RNG broke" and "the scalar domain
 * rejected a draw" need different operational responses, so they are different
 * classes rather than one opaque failure.
 */
export type Psr1RngErrorCode =
  /** The approved provider is absent or unusable in this runtime. */
  | "PSR1_RNG_PROVIDER_UNAVAILABLE"
  /** The provider threw, or returned a non-buffer or wrong-length value. */
  | "PSR1_RNG_PROVIDER_FAILURE"
  /** A candidate scalar could not be produced. */
  | "PSR1_RNG_SCALAR_GENERATION_FAILURE"
  /** `MAX_E_SAMPLING_DRAWS` rejected draws were taken. */
  | "PSR1_RNG_DEFENSIVE_EXHAUSTION"
  /** Fresh-E recovery could not obtain `E_candidate != E_old` within its bound. */
  | "PSR1_RNG_FRESH_E_EXHAUSTION";

/**
 * A refusal that names its CLASS and its non-secret context, and never a value.
 *
 * The message is built from frozen constants and structural facts only. No sampled
 * scalar, no rejected candidate, no draw content and no value derived from one ever
 * reaches it (RNG-08).
 */
export class Psr1RngError extends Error {
  readonly code: Psr1RngErrorCode;

  constructor(code: Psr1RngErrorCode, detail: string) {
    super(`${code}: ${detail}`);
    this.name = "Psr1RngError";
    this.code = code;
    Object.setPrototypeOf(this, Psr1RngError.prototype);
  }
}

// ── The provider seam ─────────────────────────────────────────────────────────

/**
 * A raw byte source. The PRODUCTION default is the approved OS-backed CSPRNG and
 * nothing else; a deterministic double of this shape is reachable ONLY from the
 * named test-only export below (RNG-15, RNG-17).
 */
export type Psr1RandomByteSource = (size: number) => Buffer;

/**
 * The approved production provider: `node:crypto` `randomBytes`.
 *
 * Derived from project convention, not invented — `lib/crypto.ts` and
 * `scripts/ops/generate_note_secret.ts` already draw canonical secrets exactly this
 * way. No environment variable, config file, CLI flag, debug mode or `NODE_ENV`
 * value is consulted anywhere in this module (RNG-19, RNG-20).
 */
function productionByteSource(size: number): Buffer {
  if (typeof randomBytes !== "function")
    throw new Psr1RngError(
      "PSR1_RNG_PROVIDER_UNAVAILABLE",
      "the approved OS-backed CSPRNG is not present in this runtime"
    );
  return randomBytes(size);
}

/**
 * Draw exactly `PSR1_E_CANDIDATE_BYTES` from a source, or refuse.
 *
 * THE THREE PROVIDER FAILURES, AND ONLY THESE THREE: the source threw, it returned
 * something that is not a byte buffer, or it returned the wrong number of bytes. A
 * short or long buffer is never topped up from a second call, never truncated into a
 * candidate, and never retried silently (RNG-04, RNG-09 step 1).
 *
 * THE BYTES' VALUE IS NOT JUDGED HERE. Every correctly sized response — including an
 * all-zero one — is handed to the frozen candidate procedure, which alone decides
 * admission.
 *
 * A wrong-length buffer IS this module's to wipe once it has been handed over, so it
 * is overwritten before the refusal propagates. A `Uint8Array` is wrapped over the
 * SAME memory rather than copied, so the overwrite reaches the real bytes and no
 * second unwiped copy is created.
 */
function drawBytes(source: Psr1RandomByteSource): Buffer {
  let drawn: unknown;
  try {
    drawn = source(PSR1_E_CANDIDATE_BYTES);
  } catch (e: unknown) {
    if (e instanceof Psr1RngError) throw e;
    throw new Psr1RngError(
      "PSR1_RNG_PROVIDER_FAILURE",
      "the entropy provider threw; no fallback source is consulted"
    );
  }

  if (!Buffer.isBuffer(drawn) && !(drawn instanceof Uint8Array))
    throw new Psr1RngError(
      "PSR1_RNG_PROVIDER_FAILURE",
      "the entropy provider returned a non-buffer value"
    );

  const bytes = Buffer.isBuffer(drawn)
    ? drawn
    : Buffer.from(drawn.buffer, drawn.byteOffset, drawn.byteLength);

  if (bytes.length !== PSR1_E_CANDIDATE_BYTES) {
    const observed = bytes.length;
    bytes.fill(0);
    throw new Psr1RngError(
      "PSR1_RNG_PROVIDER_FAILURE",
      `the entropy provider returned ${observed} bytes where exactly ` +
        `${PSR1_E_CANDIDATE_BYTES} were requested; a short or long read is never ` +
        `topped up or truncated into a candidate`
    );
  }

  return bytes;
}

// ── The frozen candidate procedure (RNG-09) ───────────────────────────────────

/**
 * One draw: 32 provider bytes, BIG-ENDIAN, masked to exactly 251 bits, then the two
 * — and only two — accept/reject tests. `null` means REJECTED; the caller redraws.
 *
 * Step order is frozen and no step is optional or reorderable. There is no third
 * condition, no repair step, no clamping, no incrementing of a zero and no fixing up
 * of an out-of-range value. A rejected candidate is DISCARDED and the next draw is
 * independent.
 *
 * THE MASK IS NOT A REDUCTION. It selects a uniform 251-bit string BEFORE any domain
 * test, so every image has exactly `2^5 = 32` preimages among the uniform `2^256`
 * byte strings and the masked candidate is exactly uniform on `[0, 2^251)`. It never
 * maps an out-of-domain value onto an in-domain one: candidates in `[l, 2^251)` are
 * REJECTED and redrawn, never folded into range (RNG-10).
 *
 * The owned 32-byte buffer is overwritten before this function returns, on EVERY
 * path including the rejecting ones (RNG-23a).
 */
function drawCandidate(source: Psr1RandomByteSource): bigint | null {
  const bytes = drawBytes(source);
  try {
    // Step 2 and step 3: big-endian, byte 0 is most significant, masked there.
    bytes[0] &= PSR1_E_CANDIDATE_MSB_MASK;

    // Step 4: the masked bytes as a non-negative integer.
    const x = BigInt("0x" + bytes.toString("hex"));

    // Steps 5 and 6 — the only accept/reject tests.
    if (x === 0n) return null;
    if (x >= L) return null;

    // Step 7. By construction `1 <= x <= l-1`.
    return x;
  } finally {
    bytes.fill(0);
  }
}

/**
 * The sampler: draw until a candidate is admitted, bounded exactly.
 *
 * THE EXACT STOPPING RULE. A valid candidate arriving ON draw `MAX_E_SAMPLING_DRAWS`
 * is ACCEPTED normally — the bound is a ceiling on draws taken, not a margin below
 * it. After exactly `MAX_E_SAMPLING_DRAWS` REJECTED draws the sampler stops and
 * fails closed; it never requests draw `MAX_E_SAMPLING_DRAWS + 1` (RNG-07).
 */
function sampleWithSource(source: Psr1RandomByteSource): bigint {
  for (let draw = 1; draw <= MAX_E_SAMPLING_DRAWS; draw += 1) {
    const candidate = drawCandidate(source);
    if (candidate !== null) return candidate;
  }
  throw new Psr1RngError(
    "PSR1_RNG_DEFENSIVE_EXHAUSTION",
    `no candidate was admitted within the frozen bound of ` +
      `${MAX_E_SAMPLING_DRAWS} draws; this indicates a broken or stuck entropy ` +
      `provider and there is no fallback`
  );
}

/**
 * Derive the candidate `E = x(e*B)` through the FROZEN delivery producer.
 *
 * Never a second scalar-multiplication implementation, and never a second base point
 * (§5.3, RNG-14, TC-03).
 */
function deriveCandidateE(e: bigint): bigint {
  try {
    return psr1V1DeliveryEphemeralPublic(e).value;
  } catch {
    throw new Psr1RngError(
      "PSR1_RNG_SCALAR_GENERATION_FAILURE",
      "the frozen delivery producer refused to derive E for an admitted scalar"
    );
  }
}

/** An admitted fresh scalar together with the `E` it derives. */
export interface Psr1FreshEphemeral {
  readonly e: bigint;
  readonly ephemeralPublic: bigint;
}

/**
 * Sample `e` for a fresh-E recovery, bounded separately from the inner sampler.
 *
 * One ATTEMPT is: obtain one successfully sampled valid scalar, derive its
 * `E_candidate`, and compare against `collidedE`. On equality the attempt is
 * discarded and another fresh scalar is sampled. After exactly
 * `MAX_FRESH_E_RESAMPLES` equal results the recovery fails closed and attempt
 * `MAX_FRESH_E_RESAMPLES + 1` is never performed.
 *
 * Worst-case provider draws on this path are therefore exactly bounded at
 * `MAX_FRESH_E_RESAMPLES * MAX_E_SAMPLING_DRAWS = 512`. There is no unbounded path
 * anywhere in this module.
 */
function sampleFreshWithSource(
  source: Psr1RandomByteSource,
  collidedE: bigint
): Psr1FreshEphemeral {
  if (typeof collidedE !== "bigint")
    throw new Psr1RngError(
      "PSR1_RNG_SCALAR_GENERATION_FAILURE",
      "fresh-E recovery requires the collided E as a bigint"
    );

  for (let attempt = 1; attempt <= MAX_FRESH_E_RESAMPLES; attempt += 1) {
    const e = sampleWithSource(source);
    const candidate = deriveCandidateE(e);
    // Defence in depth. The scalar -> E map is injective on the prime-order
    // subgroup, so this comparison does not defend against a complementary-scalar
    // alias — which cannot collapse E in the twisted Edwards coordinate PSR-1 binds.
    // It defends against an RNG or cached-state failure returning the SAME scalar.
    if (candidate !== collidedE)
      return Object.freeze({ e, ephemeralPublic: candidate });
  }

  throw new Psr1RngError(
    "PSR1_RNG_FRESH_E_EXHAUSTION",
    `no candidate distinct from the collided E was obtained within the frozen ` +
      `bound of ${MAX_FRESH_E_RESAMPLES} attempts; this indicates a broken or ` +
      `stuck entropy provider and there is no fallback`
  );
}

// ── Production entries ────────────────────────────────────────────────────────

/**
 * THE production entry that draws entropy. It takes NO provider parameter, no
 * options object, no seed and no caller-supplied scalar: `e` belongs to the
 * constructor, and no production caller may select it (RNG-13, RNG-16, §14.1).
 */
export function samplePsr1V1EphemeralScalar(): bigint {
  return sampleWithSource(productionByteSource);
}

/**
 * The TID-collision recovery entry. Samples through the same production seam and
 * enforces `E_candidate != collidedE` under the `MAX_FRESH_E_RESAMPLES` bound.
 *
 * `collidedE` is a PUBLIC observed value — the consumed/colliding `E` — and is never
 * an old secret scalar routed back into construction.
 */
export function samplePsr1V1FreshEphemeral(
  collidedE: bigint
): Psr1FreshEphemeral {
  return sampleFreshWithSource(productionByteSource, collidedE);
}

// ── Test-only seam ────────────────────────────────────────────────────────────
//
// RNG-15 .. RNG-21a. Injection is reachable ONLY from the named exports below. There
// is no registry, no global override, no monkey-patchable module singleton and no
// "current provider" mutable binding; the production entries above cannot reach a
// deterministic source by any argument, flag or environment variable.
//
// ISOLATION IS MECHANICAL, NOT A CONVENTION. No production module imports a
// `__psr1TestOnly*` export, and none of them is re-exported through any production
// barrel or public surface. `tests/psr1_artifact_identity.ts` (OW-5) asserts both
// halves by scanning the B10 production sources, so a future import would fail a
// test rather than pass review unnoticed.
//
// The double feeds RNG-09 STEP 1 ONLY. Steps 2-7, the domain tests, both bounds and
// the fresh-E comparison all run UNCHANGED, so a test vector exercises the real
// sampler rather than bypassing it.

/** TEST ONLY. Run the frozen sampler against an injected byte source. */
export function __psr1TestOnlySampleEphemeralScalar(
  source: Psr1RandomByteSource
): bigint {
  if (typeof source !== "function")
    throw new Psr1RngError(
      "PSR1_RNG_PROVIDER_UNAVAILABLE",
      "the injected test byte source is not callable"
    );
  return sampleWithSource(source);
}

/** TEST ONLY. Run the frozen fresh-E recovery against an injected byte source. */
export function __psr1TestOnlySampleFreshEphemeral(
  source: Psr1RandomByteSource,
  collidedE: bigint
): Psr1FreshEphemeral {
  if (typeof source !== "function")
    throw new Psr1RngError(
      "PSR1_RNG_PROVIDER_UNAVAILABLE",
      "the injected test byte source is not callable"
    );
  return sampleFreshWithSource(source, collidedE);
}

/** TEST ONLY. The approved production source, so a test can assert it IS the default. */
export function __psr1TestOnlyProductionByteSource(): Psr1RandomByteSource {
  return productionByteSource;
}

/** TEST ONLY. One draw of the frozen candidate procedure; `null` means rejected. */
export function __psr1TestOnlyDrawCandidate(
  source: Psr1RandomByteSource
): bigint | null {
  return drawCandidate(source);
}
