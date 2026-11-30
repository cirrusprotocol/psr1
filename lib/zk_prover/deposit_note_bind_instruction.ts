// Pure helpers for constructing the S12 `deposit_note` Anchor instruction data
// and TransactionInstruction. No filesystem, network, RPC, keypairs, or Anchor
// provider.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.5 — implementation unit S12.
//
// ── One atomic instruction ───────────────────────────────────────────────────
//
// A deposit is ONE `deposit_note` instruction carrying the proof and both public
// inputs. Splitting verification and admission across two or more top-level
// instructions is NOT authorised, in the same transaction or across transactions
// (S12_DEPOSIT_ATOMICITY: SINGLE_INSTRUCTION_REQUIRED). This module therefore
// exposes no "verify" instruction, no authorisation-record instruction, and no
// multi-instruction builder.
//
// ── Discriminator ────────────────────────────────────────────────────────────
//
// The instruction keeps the name `deposit_note` and changes its argument list,
// so the Anchor discriminator is UNCHANGED (it derives from the name, not the
// arguments). An outdated client sending the old 48-byte payload reaches the
// deserializer with too few bytes and fails closed; it cannot be silently
// interpreted as a valid unbound deposit.

import {
  PublicKey,
  SystemProgram,
  TransactionInstruction,
} from "@solana/web3.js";

// Anchor discriminator: sha256("global:deposit_note")[0..8]. Unchanged by S12.
export const DEPOSIT_NOTE_INSTRUCTION_DISCRIMINATOR: Buffer = Buffer.from([
  0x4b, 0xd4, 0x60, 0xb9, 0xb2, 0xa7, 0x1d, 0x39,
]);

/** Exact byte length of the S12 deposit_note instruction data. */
export const DEPOSIT_NOTE_INSTRUCTION_DATA_LEN = 8 + 64 + 128 + 64 + 32 + 8; // 304

/** Byte length of the pre-S12 (unbound) deposit_note payload, for fail-closed tests. */
export const LEGACY_UNBOUND_DEPOSIT_NOTE_DATA_LEN = 8 + 32 + 8; // 48

export interface DepositNoteInstructionDataInput {
  proofA: Uint8Array;
  proofB: Uint8Array;
  proofC: Uint8Array;
  commitmentBeHex: string;
  denomination: bigint;
}

export interface DepositNoteInstructionAccounts {
  programId: PublicKey;
  depositor: PublicKey;
  poolState: PublicKey;
  config: PublicKey;
  noteTreeState: PublicKey;
  systemProgram?: PublicKey;
}

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const U64_MAX = 2n ** 64n - 1n;

function validateProofPart(
  value: unknown,
  expectedLen: number,
  label: string
): Uint8Array {
  if (!(value instanceof Uint8Array) && !(value instanceof Buffer)) {
    throw new Error(
      `buildDepositNoteInstructionData: ${label} must be a Uint8Array or Buffer, got ${typeof value}`
    );
  }
  const bytes = value as Uint8Array;
  if (bytes.length !== expectedLen) {
    throw new Error(
      `buildDepositNoteInstructionData: ${label} must be exactly ${expectedLen} bytes, got ${bytes.length}`
    );
  }
  return bytes;
}

function validateHex64(value: string, label: string): void {
  if (!HEX64_RE.test(value)) {
    throw new Error(
      `buildDepositNoteInstructionData: ${label} must be exactly 64 hex chars, got ${JSON.stringify(
        value
      )}`
    );
  }
}

function validateU64(value: unknown, label: string): void {
  if (typeof value !== "bigint") {
    throw new Error(
      `buildDepositNoteInstructionData: ${label} must be a bigint, got ${typeof value}`
    );
  }
  if (value < 0n || value > U64_MAX) {
    throw new Error(
      `buildDepositNoteInstructionData: ${label} must be in [0, 2^64 - 1], got ${value}`
    );
  }
}

function validatePublicKey(value: unknown, label: string): void {
  if (!(value instanceof PublicKey)) {
    throw new Error(
      `buildDepositNoteInstruction: ${label} must be a PublicKey, got ${typeof value}`
    );
  }
}

/**
 * Build the exact 304-byte Anchor instruction data buffer for `deposit_note`.
 *
 * Layout (bytes):
 *   [0,   8)  discriminator
 *   [8,  72)  proof_a        (64)
 *   [72, 200) proof_b        (128)
 *   [200,264) proof_c        (64)
 *   [264,296) commitment     (32, big-endian, passed through unchanged)
 *   [296,304) denomination   (8, u64 little-endian — Borsh scalar encoding)
 *
 * Note the deliberate asymmetry in the last two fields: `commitment` is a
 * `[u8; 32]` Anchor argument and is therefore transmitted big-endian exactly as
 * the caller holds it, while `denomination` is a `u64` Anchor argument and is
 * therefore Borsh little-endian. The BIG-ENDIAN 32-byte denomination the
 * circuit sees is derived on-chain from that u64 — it is not what travels in the
 * instruction data. Confusing the two is the most likely way to build a proof
 * that cannot verify.
 */
export function buildDepositNoteInstructionData(
  input: DepositNoteInstructionDataInput
): Buffer {
  const proofA = validateProofPart(input.proofA, 64, "proofA");
  const proofB = validateProofPart(input.proofB, 128, "proofB");
  const proofC = validateProofPart(input.proofC, 64, "proofC");
  validateHex64(input.commitmentBeHex, "commitmentBeHex");
  validateU64(input.denomination, "denomination");

  const commitment = Buffer.from(input.commitmentBeHex.toLowerCase(), "hex");
  if (commitment.length !== 32) {
    throw new Error(
      `buildDepositNoteInstructionData: commitment decoded to ${commitment.length} bytes`
    );
  }

  const denomination = Buffer.alloc(8);
  denomination.writeBigUInt64LE(input.denomination);

  const data = Buffer.concat([
    DEPOSIT_NOTE_INSTRUCTION_DISCRIMINATOR,
    Buffer.from(proofA),
    Buffer.from(proofB),
    Buffer.from(proofC),
    commitment,
    denomination,
  ]);

  if (data.length !== DEPOSIT_NOTE_INSTRUCTION_DATA_LEN) {
    throw new Error(
      `buildDepositNoteInstructionData: internal length ${data.length} !== ${DEPOSIT_NOTE_INSTRUCTION_DATA_LEN}`
    );
  }
  return data;
}

/**
 * Build the `deposit_note` TransactionInstruction.
 *
 * The account list is UNCHANGED at five accounts: both public inputs travel in
 * instruction data and the verifying key is a compile-time static, so the proof
 * needs no account of its own.
 */
export function buildDepositNoteInstruction(
  input: DepositNoteInstructionAccounts & { data: Uint8Array | Buffer }
): TransactionInstruction {
  const { programId, depositor, poolState, config, noteTreeState, data } =
    input;
  const systemProgram = input.systemProgram ?? SystemProgram.programId;

  validatePublicKey(programId, "programId");
  validatePublicKey(depositor, "depositor");
  validatePublicKey(poolState, "poolState");
  validatePublicKey(config, "config");
  validatePublicKey(noteTreeState, "noteTreeState");
  validatePublicKey(systemProgram, "systemProgram");

  if (!(data instanceof Buffer) && !(data instanceof Uint8Array)) {
    throw new Error(
      `buildDepositNoteInstruction: data must be a Buffer or Uint8Array, got ${typeof data}`
    );
  }
  if (data.length !== DEPOSIT_NOTE_INSTRUCTION_DATA_LEN) {
    throw new Error(
      `buildDepositNoteInstruction: data must be exactly ${DEPOSIT_NOTE_INSTRUCTION_DATA_LEN} bytes, got ${data.length}`
    );
  }

  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: depositor, isSigner: true, isWritable: true },
      { pubkey: poolState, isSigner: false, isWritable: true },
      { pubkey: config, isSigner: false, isWritable: false },
      { pubkey: noteTreeState, isSigner: false, isWritable: true },
      { pubkey: systemProgram, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(data),
  });
}
