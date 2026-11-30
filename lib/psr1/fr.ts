// PSR-1 Lite V1 — Layer-A canonical Fr admission and boundary codec.
//
// B04-CP1. Six public exports, nothing else.
//
// NEVER REDUCE.
//   No export here reduces modulo p, and no export returns a "repaired" value.
//   p, p + 1 and 2p + 1 each REFUSE; p + 1 never behaves as 1. Silent reduction
//   would give one element two encodings and destroy the one-content-one-encoding
//   property that every PSR-1 Lite V1 digest depends on.
//
// SERIALIZATION IS A BOUNDARY RULE, NOT PART OF THE PERMUTATION.
//   A 31- or 33-byte encoding is a validity failure — never left-padded, never
//   truncated.
//
// THESE FAILURES MINT NO REFUSAL IDENTITY.
//   A non-canonical bigint reaching a Layer-A arithmetic call is API MISUSE: it
//   throws, it has no clause meaning, and it carries no error ABI. The named
//   semantic gates that return inert verdicts over the same domain —
//   OWN_NON_CANONICAL, OWN_IDENTITY_LOCUS, DOM_NON_CANONICAL — are later-batch leaf
//   semantics and are NOT implemented here.

import { PSR1_V1_BN254_FR_MODULUS } from "./constants";

const P = PSR1_V1_BN254_FR_MODULUS;

// Embedding domains. u64 and u128 both fit strictly inside Fr (2^64 < 2^128 < p),
// so the embedding is by INTEGER VALUE and is injective.
const U64_LIMIT = 1n << 64n;
const U128_LIMIT = 1n << 128n;

/**
 * Admit one canonical Fr, or refuse. Returns `x` UNCHANGED on success.
 *
 * Refuses `x < 0n` and `x >= p`. A value at or above the modulus is rejected and is
 * never reduced. The non-bigint check is the same API-misuse class: without it a
 * relational comparison against a non-bigint would silently answer `false` and let a
 * foreign value through as if it were canonical.
 */
export function assertCanonicalFr(x: bigint, what: string): bigint {
  if (typeof x !== "bigint")
    throw new Error(`${what}: expected a bigint field element`);
  if (x < 0n) throw new Error(`${what}: negative value is not a canonical Fr`);
  if (x >= P)
    throw new Error(
      `${what}: value >= p is REJECTED and is never reduced (non-canonical Fr)`
    );
  return x;
}

/** Total predicate: `true` iff `0 <= x < p`. Never throws, for any input. */
export function isCanonicalFr(x: bigint): boolean {
  return typeof x === "bigint" && x >= 0n && x < P;
}

/**
 * Embed a u64 as the Fr element of the SAME INTEGER VALUE.
 *
 * Refuses a negative value and anything at or above 2^64; the argument is a u64, and
 * a value outside that domain is an API failure rather than something to wrap.
 */
export function frFromU64(v: bigint): bigint {
  if (typeof v !== "bigint")
    throw new Error("frFromU64: expected a bigint u64 value");
  if (v < 0n) throw new Error("frFromU64: negative value is not a u64");
  if (v >= U64_LIMIT)
    throw new Error(
      "frFromU64: value >= 2^64 is not a u64 and is never wrapped"
    );
  return v;
}

/** Embed a u128 as the Fr element of the SAME INTEGER VALUE. See `frFromU64`. */
export function frFromU128(v: bigint): bigint {
  if (typeof v !== "bigint")
    throw new Error("frFromU128: expected a bigint u128 value");
  if (v < 0n) throw new Error("frFromU128: negative value is not a u128");
  if (v >= U128_LIMIT)
    throw new Error(
      "frFromU128: value >= 2^128 is not a u128 and is never wrapped"
    );
  return v;
}

/**
 * Decode a 32-byte big-endian encoding of one canonical Fr.
 *
 * Exactly 32 bytes, no more and no fewer; a decoded integer at or above `p` is
 * refused and never reduced.
 */
export function frFromBytes32BE(bytes: Buffer | Uint8Array): bigint {
  if (bytes.length !== 32)
    throw new Error(
      `frFromBytes32BE: expected exactly 32 bytes, got ${bytes.length}`
    );
  const hex = Buffer.from(bytes).toString("hex");
  return assertCanonicalFr(BigInt("0x" + hex), "frFromBytes32BE");
}

/** Encode one canonical Fr as exactly 32 bytes, big-endian. */
export function frToBytes32BE(x: bigint): Buffer {
  assertCanonicalFr(x, "frToBytes32BE");
  return Buffer.from(x.toString(16).padStart(64, "0"), "hex");
}
