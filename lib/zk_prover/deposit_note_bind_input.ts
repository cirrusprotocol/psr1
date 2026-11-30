// DEPOSIT_NOTE_BIND_V1 witness and circom input construction.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.3, §2.5 — implementation unit S12, finding A1-R1.
//
// The relation is:
//
//   PRIVATE  note_secret
//   PUBLIC   [commitment, denomination]          (order locked)
//   CONSTRAINT
//            commitment === Poseidon_BN254X5(TAG_LEAF = 2, note_secret, denomination)
//
// This module builds the circom input and the exact 32-byte public-input
// encodings the on-chain verifier consumes. It performs no proving, no file
// I/O, no RPC and no key handling.
//
// VALUE BINDING ONLY. A DEPOSIT_NOTE_BIND_V1 proof authorises nothing: it does
// not identify a depositor, bind a recipient or a pool, reserve a leaf index,
// or make a deposit valid on its own. The deposit instruction still transfers
// the full denomination unconditionally.

import { initPoseidon } from "../zk_indexer/poseidon";
import { computeNoteCommitment } from "./witness";
import { DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER } from "./public_inputs";

// ── Constants ─────────────────────────────────────────────────────────────────

// Mirrors ALLOWED_BUCKET_AMOUNTS in programs/shielded_pool_anchor/src/constants.rs.
// deposit_note rejects any denomination outside this set BEFORE verification,
// so a proof over an unsupported denomination can never be admitted anyway.
export const ALLOWED_BUCKET_AMOUNTS: readonly bigint[] = [
  1_000n,
  100_000_000n,
  1_000_000_000n,
  10_000_000_000n,
  100_000_000_000n,
];

export const DEPOSIT_NOTE_BIND_V1_RELATION_ID = "DEPOSIT_NOTE_BIND_V1";

// BN254 Fr modulus (decimal), for the canonicality gate on `note_secret`.
const BN254_FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const U64_MAX = 2n ** 64n - 1n;
const HEX64_RE = /^[0-9a-f]{64}$/;

// ── Interfaces ────────────────────────────────────────────────────────────────

export interface DepositNoteBindV1Params {
  /** Note secret. Private input; never a public input and never logged. */
  secret: bigint;
  /** Denomination in lamports. Public input, encoded 24 zero bytes ‖ 8 BE bytes. */
  denomination: bigint;
}

/** circom input.json for DEPOSIT_NOTE_BIND_V1. All values decimal strings. */
export interface DepositNoteBindV1CircomInput {
  commitment: string;
  denomination: string;
  note_secret: string;
}

export interface DepositNoteBindV1PublicInputBytes {
  /** 32-byte big-endian commitment, exactly the deposit_note argument. */
  commitment: Uint8Array;
  /** 32-byte big-endian denomination: 24 zero bytes ‖ 8 BE bytes. */
  denomination: Uint8Array;
}

// ── Primitives ────────────────────────────────────────────────────────────────

/**
 * Encode a u64 as a 32-byte big-endian field element: 24 zero bytes followed by
 * the 8-byte big-endian value.
 *
 * Byte-identical to the on-chain `u64_to_be_bytes32` encoding used by
 * deposit_note when it assembles the DEPOSIT_NOTE_BIND_V1 public inputs.
 * tests/zk_deposit_note_bind_parity.ts pins that equality across every
 * supported bucket plus 0 and u64::MAX.
 */
export function encodeU64ToBytes32BE(value: bigint): Uint8Array {
  if (typeof value !== "bigint") {
    throw new Error(
      `encodeU64ToBytes32BE: value must be a bigint, got ${typeof value}`
    );
  }
  if (value < 0n || value > U64_MAX) {
    throw new Error(
      `encodeU64ToBytes32BE: value must be in [0, 2^64 - 1], got ${value}`
    );
  }
  const out = new Uint8Array(32);
  let v = value;
  for (let i = 31; i >= 24; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** Convert 64-char lowercase BE hex to 32 bytes. */
export function hex32ToBytesBE(hex: string, label = "hex"): Uint8Array {
  if (!HEX64_RE.test(hex)) {
    throw new Error(
      `hex32ToBytesBE: ${label} must be 64 lowercase hex chars, got ${JSON.stringify(
        hex
      )}`
    );
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// ── Validation ────────────────────────────────────────────────────────────────

function validateSecret(secret: bigint): void {
  if (typeof secret !== "bigint") {
    throw new Error(
      `buildDepositNoteBindV1CircomInput: secret must be a bigint, got ${typeof secret}`
    );
  }
  if (secret < 0n) {
    throw new Error(
      "buildDepositNoteBindV1CircomInput: secret must be non-negative"
    );
  }
  if (secret >= BN254_FR_MODULUS) {
    // A non-canonical secret has no unique field representation, so the
    // commitment the prover computes and the one the depositor publishes can
    // disagree. Reject rather than silently reduce.
    throw new Error(
      "buildDepositNoteBindV1CircomInput: secret must be a canonical BN254 Fr element"
    );
  }
}

function validateDenomination(denomination: bigint): void {
  if (typeof denomination !== "bigint") {
    throw new Error(
      `buildDepositNoteBindV1CircomInput: denomination must be a bigint, got ${typeof denomination}`
    );
  }
  if (!ALLOWED_BUCKET_AMOUNTS.includes(denomination)) {
    throw new Error(
      `buildDepositNoteBindV1CircomInput: denomination ${denomination} is not an ` +
        `allowed bucket amount (${ALLOWED_BUCKET_AMOUNTS.join(", ")})`
    );
  }
}

// ── Builders ──────────────────────────────────────────────────────────────────

/**
 * Compute the DEPOSIT_NOTE_BIND_V1 commitment for a (secret, denomination) pair.
 *
 * Delegates to witness.ts::computeNoteCommitment — the SAME generic note
 * commitment formula WITHDRAW_SOL_V1 and PRIVATE_CLAIM_V1 already use. The
 * formula is deliberately unchanged by this milestone; a second implementation
 * here would be a divergence risk, not a safety net.
 *
 * `initPoseidon()` must have been awaited first.
 */
export function computeDepositNoteBindV1Commitment(
  params: DepositNoteBindV1Params
): string {
  validateSecret(params.secret);
  validateDenomination(params.denomination);
  return computeNoteCommitment(params.secret, params.denomination);
}

/**
 * Build the circom input.json object for DEPOSIT_NOTE_BIND_V1.
 *
 * Returns exactly three decimal-string fields: `commitment` and `denomination`
 * (public, in the locked order) and `note_secret` (private). No other field may
 * be added — the relation is value binding only.
 */
export function buildDepositNoteBindV1CircomInput(
  params: DepositNoteBindV1Params
): DepositNoteBindV1CircomInput {
  const commitmentHex = computeDepositNoteBindV1Commitment(params);
  return {
    commitment: BigInt("0x" + commitmentHex).toString(10),
    denomination: params.denomination.toString(10),
    note_secret: params.secret.toString(10),
  };
}

/**
 * Build the same input, awaiting Poseidon initialization first.
 */
export async function buildDepositNoteBindV1CircomInputAsync(
  params: DepositNoteBindV1Params
): Promise<DepositNoteBindV1CircomInput> {
  await initPoseidon();
  return buildDepositNoteBindV1CircomInput(params);
}

/**
 * Build the two 32-byte public inputs the on-chain verifier consumes, in the
 * locked DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER.
 *
 * `commitmentBeHex` is passed through unchanged and unreinterpreted: it is the
 * literal deposit_note argument.
 */
export function buildDepositNoteBindV1PublicInputBytes(input: {
  commitmentBeHex: string;
  denomination: bigint;
}): DepositNoteBindV1PublicInputBytes {
  return {
    commitment: hex32ToBytesBE(input.commitmentBeHex, "commitmentBeHex"),
    denomination: encodeU64ToBytes32BE(input.denomination),
  };
}

/**
 * Public inputs as an ordered array, matching the snarkjs public.json order and
 * the on-chain `[[u8; 32]; 2]` argument order.
 */
export function depositNoteBindV1PublicInputsOrdered(input: {
  commitmentBeHex: string;
  denomination: bigint;
}): Uint8Array[] {
  const bytes = buildDepositNoteBindV1PublicInputBytes(input);
  const ordered = DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER.map((name) => {
    switch (name) {
      case "commitment":
        return bytes.commitment;
      case "denomination":
        return bytes.denomination;
      default:
        // Unreachable while the order constant stays frozen; kept so a future
        // edit to the order constant fails loudly instead of silently dropping
        // or reordering a public input.
        throw new Error(
          `depositNoteBindV1PublicInputsOrdered: unknown public input ${String(
            name
          )}`
        );
    }
  });
  if (ordered.length !== 2) {
    throw new Error(
      `depositNoteBindV1PublicInputsOrdered: expected 2 public inputs, got ${ordered.length}`
    );
  }
  return ordered;
}
