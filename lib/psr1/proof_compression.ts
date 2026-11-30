// PSR-1 Lite V1 — B13 proof-point compression: the canonical recompressor K.
//
// The TypeScript half of the program's PT admission (B12 canonicality amendment §5.1–5.2,
// `zk_verifier.rs` K_G1 / K_G2). It compresses the sealed B10 encoded triple — A already
// negated, Fq2 imaginary-first, 32-byte big-endian coordinates, 64 / 128 / 64 bytes — into
// the 32 / 64 / 32 bytes `psr1_transition` transports.
//
//   G1  identity (all zero)  -> 32 zero bytes
//       otherwise            -> x_BE, bit 7 of byte 0 set iff y > q - y
//   G2  identity (all zero)  -> 64 zero bytes
//       layout x.c1 ‖ x.c0 ‖ y.c1 ‖ y.c0 -> x.c1 ‖ x.c0, bit 7 of byte 0 set iff y is
//       negative under the Fq2 order (c1 decides unless it is zero, then c0)
//
// K NEVER WRITES BIT 6 (0x40), NEVER REDUCES AND NEVER REPAIRS: a coordinate at or above q
// is refused. There is deliberately no decompressor here — point admission is the
// program's (PT phase), and the conformance suite checks it against the Rust admission.
//
// THE ENCODED TRIPLE IS `number[]`, SO ITS BYTES ARE ADMITTED, NOT COERCED. Each element
// is read once, from an own index, and must be an integer in 0..255 before it is copied;
// a typed-array conversion would silently wrap 256 to 0 and could turn garbage into the
// identity. A triple that is not exactly 64 / 128 / 64 bytes is refused as POINT_LENGTH.

import { BN254_FQ_MODULUS_DEC } from "../zk_prover/proof_encoder";
import type { EncodedGroth16Proof } from "../zk_prover/proof_encoder";

const Q = BigInt(BN254_FQ_MODULUS_DEC);
const SIGN_FLAG = 0x80;

export class Psr1CompressionRefusal extends Error {
  readonly cause: "POINT_LENGTH" | "COORDINATE_NOT_CANONICAL";

  constructor(
    cause: "POINT_LENGTH" | "COORDINATE_NOT_CANONICAL",
    detail: string
  ) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1CompressionRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1CompressionRefusal.prototype);
  }
}

function coordinate(bytes: Uint8Array, at: number): bigint {
  const v = BigInt(
    "0x" + Buffer.from(bytes.subarray(at, at + 32)).toString("hex")
  );
  if (v >= Q)
    throw new Psr1CompressionRefusal(
      "COORDINATE_NOT_CANONICAL",
      "a point coordinate is at or above q; it is refused, never reduced"
    );
  return v;
}

function neg(v: bigint): bigint {
  return v === 0n ? 0n : Q - v;
}

function admitPoint(point: Uint8Array, width: number, what: string): void {
  if (!(point instanceof Uint8Array) || point.length !== width)
    throw new Psr1CompressionRefusal(
      "POINT_LENGTH",
      `${what} must be exactly ${width} bytes`
    );
}

/**
 * Admit one `number[]` coordinate block as exactly `width` bytes: a dense array whose
 * every element is an own integer in 0..255. Each element is validated and copied once;
 * nothing is wrapped, truncated or defaulted.
 */
function admitByteArray(
  value: readonly number[],
  width: number,
  what: string
): Uint8Array {
  if (!Array.isArray(value) || value.length !== width)
    throw new Psr1CompressionRefusal(
      "POINT_LENGTH",
      `${what} must be exactly ${width} bytes`
    );
  const out = new Uint8Array(width);
  for (let i = 0; i < width; i += 1) {
    if (!Object.prototype.hasOwnProperty.call(value, i))
      throw new Psr1CompressionRefusal(
        "POINT_LENGTH",
        `${what} has a missing element; it is not ${width} bytes`
      );
    const b = value[i];
    if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255)
      throw new Psr1CompressionRefusal(
        "POINT_LENGTH",
        `${what} has an element that is not a byte; it is not ${width} bytes`
      );
    out[i] = b;
  }
  return out;
}

function allZero(point: Uint8Array): boolean {
  return point.every((b) => b === 0);
}

/** K_G1: 64 → 32 bytes. */
export function psr1V1CompressG1(point: Uint8Array): Buffer {
  admitPoint(point, 64, "a G1 point");
  if (allZero(point)) return Buffer.alloc(32);
  coordinate(point, 0);
  const y = coordinate(point, 32);
  const out = Buffer.from(point.subarray(0, 32));
  if (y > neg(y)) out[0] |= SIGN_FLAG;
  return out;
}

/** K_G2: 128 → 64 bytes, imaginary component first. */
export function psr1V1CompressG2(point: Uint8Array): Buffer {
  admitPoint(point, 128, "a G2 point");
  if (allZero(point)) return Buffer.alloc(64);
  coordinate(point, 0);
  coordinate(point, 32);
  const y1 = coordinate(point, 64);
  const y0 = coordinate(point, 96);
  const negative = y1 !== 0n ? y1 > neg(y1) : y0 > neg(y0);
  const out = Buffer.from(point.subarray(0, 64));
  if (negative) out[0] |= SIGN_FLAG;
  return out;
}

export interface Psr1V1CompressedProof {
  readonly proofA: Buffer;
  readonly proofB: Buffer;
  readonly proofC: Buffer;
}

/** Compress the sealed encoded triple exactly as the program will recompress it. */
export function psr1V1CompressProof(
  encoded: EncodedGroth16Proof
): Psr1V1CompressedProof {
  return Object.freeze({
    proofA: psr1V1CompressG1(admitByteArray(encoded.proofA, 64, "proofA")),
    proofB: psr1V1CompressG2(admitByteArray(encoded.proofB, 128, "proofB")),
    proofC: psr1V1CompressG1(admitByteArray(encoded.proofC, 64, "proofC")),
  });
}
