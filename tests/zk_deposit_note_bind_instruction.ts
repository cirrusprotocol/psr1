// The three new `deposit_note` proof arguments and their exact encoding.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.5, §2.9, §4.2.2 entry 3 — implementation unit S12.
//
// MANDATORY security suite. `deposit_note` is REPLACED IN PLACE: it keeps its
// name (so the Anchor discriminator is unchanged) and gains three proof
// arguments. A client that builds the payload wrongly either fails closed or,
// worse under a sloppy encoder, submits a proof over public inputs the program
// never checked. These tests pin the byte layout.

import { expect } from "chai";
import { PublicKey, SystemProgram } from "@solana/web3.js";
import * as crypto from "crypto";
import {
  DEPOSIT_NOTE_INSTRUCTION_DATA_LEN,
  DEPOSIT_NOTE_INSTRUCTION_DISCRIMINATOR,
  LEGACY_UNBOUND_DEPOSIT_NOTE_DATA_LEN,
  buildDepositNoteInstruction,
  buildDepositNoteInstructionData,
} from "../lib/zk_prover/deposit_note_bind_instruction";
import { encodeU64ToBytes32BE } from "../lib/zk_prover/deposit_note_bind_input";

const C_CANON =
  "1272545a5658b4e1f669d69a87f12d86afbd467c07566b43a1aa57c9142987d4";
const D_1_SOL = 1_000_000_000n;

const PROOF_A = new Uint8Array(64).fill(0xa1);
const PROOF_B = new Uint8Array(128).fill(0xb2);
const PROOF_C = new Uint8Array(64).fill(0xc3);

function goodData(): Buffer {
  return buildDepositNoteInstructionData({
    proofA: PROOF_A,
    proofB: PROOF_B,
    proofC: PROOF_C,
    commitmentBeHex: C_CANON,
    denomination: D_1_SOL,
  });
}

const KEYS = {
  programId: new PublicKey("E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq"),
  depositor: new PublicKey("11111111111111111111111111111112"),
  poolState: new PublicKey("HcAkT4obzEEaHyevyVvmU7drEtSUg1m4XxF1VTWGoCdm"),
  config: new PublicKey("6DUXKzex1nLyFSvAfRRneaukfH1YXrQQ6t58vcYZpHJu"),
  noteTreeState: new PublicKey("F5FBHZGdiVxgm335m9VrqNBvM4Zd4N5QBs9AgYMKNAbb"),
};

describe("zk_deposit_note_bind_instruction: S12 deposit_note payload", function () {
  // ── discriminator ──────────────────────────────────────────────────────────

  describe("discriminator", function () {
    // The Anchor discriminator derives from the instruction NAME, not the
    // argument list. `deposit_note` keeps its name, so this value is UNCHANGED
    // by S12 — which is exactly what makes an outdated client fail closed
    // rather than be reinterpreted as a valid unbound deposit.
    it("is sha256('global:deposit_note')[0..8]", () => {
      const expected = crypto
        .createHash("sha256")
        .update("global:deposit_note")
        .digest()
        .subarray(0, 8);
      expect(Buffer.from(DEPOSIT_NOTE_INSTRUCTION_DISCRIMINATOR)).to.deep.equal(
        Buffer.from(expected)
      );
    });

    it("is 8 bytes", () => {
      expect(DEPOSIT_NOTE_INSTRUCTION_DISCRIMINATOR).to.have.length(8);
    });
  });

  // ── data layout ────────────────────────────────────────────────────────────

  describe("data layout", function () {
    it("is exactly 304 bytes", () => {
      expect(DEPOSIT_NOTE_INSTRUCTION_DATA_LEN).to.equal(304);
      expect(goodData()).to.have.length(304);
      expect(8 + 64 + 128 + 64 + 32 + 8).to.equal(304);
    });

    it("lays out disc | proof_a | proof_b | proof_c | commitment | denomination", () => {
      const d = goodData();
      expect(d.subarray(0, 8)).to.deep.equal(
        Buffer.from(DEPOSIT_NOTE_INSTRUCTION_DISCRIMINATOR)
      );
      expect(d.subarray(8, 72)).to.deep.equal(Buffer.from(PROOF_A));
      expect(d.subarray(72, 200)).to.deep.equal(Buffer.from(PROOF_B));
      expect(d.subarray(200, 264)).to.deep.equal(Buffer.from(PROOF_C));
      expect(d.subarray(264, 296).toString("hex")).to.equal(C_CANON);
      expect(d.readBigUInt64LE(296)).to.equal(D_1_SOL);
    });

    // The deliberate asymmetry: `commitment` is a [u8; 32] Anchor argument and
    // travels big-endian exactly as held; `denomination` is a u64 Anchor
    // argument and is therefore Borsh LITTLE-endian. The BIG-endian 32-byte
    // denomination the circuit sees is derived on-chain from that u64.
    // Confusing the two is the likeliest way to build an unverifiable proof.
    it("transmits denomination little-endian, NOT as the circuit's 32-byte BE input", () => {
      const d = goodData();
      const le = Buffer.alloc(8);
      le.writeBigUInt64LE(D_1_SOL);
      expect(d.subarray(296, 304)).to.deep.equal(le);

      const circuitInput = Buffer.from(encodeU64ToBytes32BE(D_1_SOL));
      expect(d.subarray(296, 304)).to.not.deep.equal(circuitInput.subarray(24));
      // ...because one is LE and the other BE.
      expect(Buffer.from(d.subarray(296, 304)).reverse()).to.deep.equal(
        circuitInput.subarray(24)
      );
    });

    it("transmits the commitment big-endian, unchanged", () => {
      const d = goodData();
      expect(d.subarray(264, 296)).to.deep.equal(Buffer.from(C_CANON, "hex"));
    });

    it("records the pre-S12 payload length for fail-closed reasoning", () => {
      expect(LEGACY_UNBOUND_DEPOSIT_NOTE_DATA_LEN).to.equal(48);
      expect(LEGACY_UNBOUND_DEPOSIT_NOTE_DATA_LEN).to.be.lessThan(
        DEPOSIT_NOTE_INSTRUCTION_DATA_LEN
      );
    });

    it("stays far inside the 1232-byte transaction limit", () => {
      expect(DEPOSIT_NOTE_INSTRUCTION_DATA_LEN).to.be.lessThan(1232);
    });
  });

  // ── argument validation ────────────────────────────────────────────────────

  describe("validation", function () {
    it("rejects proof parts of the wrong length", () => {
      const cases: Array<[string, Record<string, Uint8Array>]> = [
        ["proofA", { proofA: new Uint8Array(63) }],
        ["proofA", { proofA: new Uint8Array(65) }],
        ["proofB", { proofB: new Uint8Array(127) }],
        ["proofB", { proofB: new Uint8Array(64) }],
        ["proofC", { proofC: new Uint8Array(32) }],
      ];
      for (const [label, override] of cases) {
        expect(() =>
          buildDepositNoteInstructionData({
            proofA: PROOF_A,
            proofB: PROOF_B,
            proofC: PROOF_C,
            commitmentBeHex: C_CANON,
            denomination: D_1_SOL,
            ...override,
          })
        ).to.throw(new RegExp(label));
      }
    });

    it("rejects a malformed commitment", () => {
      for (const bad of [
        "",
        "00",
        C_CANON.slice(0, 63),
        C_CANON + "0",
        "zz".repeat(32),
      ]) {
        expect(() =>
          buildDepositNoteInstructionData({
            proofA: PROOF_A,
            proofB: PROOF_B,
            proofC: PROOF_C,
            commitmentBeHex: bad,
            denomination: D_1_SOL,
          })
        ).to.throw(/64 hex chars/);
      }
    });

    it("rejects a denomination outside the u64 range", () => {
      for (const bad of [-1n, 2n ** 64n]) {
        expect(() =>
          buildDepositNoteInstructionData({
            proofA: PROOF_A,
            proofB: PROOF_B,
            proofC: PROOF_C,
            commitmentBeHex: C_CANON,
            denomination: bad,
          })
        ).to.throw(/\[0, 2\^64 - 1\]/);
      }
    });

    it("rejects a non-bigint denomination", () => {
      expect(() =>
        buildDepositNoteInstructionData({
          proofA: PROOF_A,
          proofB: PROOF_B,
          proofC: PROOF_C,
          commitmentBeHex: C_CANON,
          denomination: 1000 as unknown as bigint,
        })
      ).to.throw(/must be a bigint/);
    });

    it("accepts uppercase hex and normalizes it", () => {
      const d = buildDepositNoteInstructionData({
        proofA: PROOF_A,
        proofB: PROOF_B,
        proofC: PROOF_C,
        commitmentBeHex: C_CANON.toUpperCase(),
        denomination: D_1_SOL,
      });
      expect(d.subarray(264, 296).toString("hex")).to.equal(C_CANON);
    });
  });

  // ── account list ───────────────────────────────────────────────────────────

  describe("account list", function () {
    // UNCHANGED at five accounts: both public inputs are instruction data and
    // the VK is a compile-time static, so the proof requires no account.
    it("is exactly five accounts in the declared order", () => {
      const ix = buildDepositNoteInstruction({ ...KEYS, data: goodData() });
      expect(ix.keys).to.have.length(5);
      expect(ix.keys.map((k) => k.pubkey.toBase58())).to.deep.equal([
        KEYS.depositor.toBase58(),
        KEYS.poolState.toBase58(),
        KEYS.config.toBase58(),
        KEYS.noteTreeState.toBase58(),
        SystemProgram.programId.toBase58(),
      ]);
    });

    it("marks signer and writability correctly", () => {
      const ix = buildDepositNoteInstruction({ ...KEYS, data: goodData() });
      expect(ix.keys.map((k) => [k.isSigner, k.isWritable])).to.deep.equal([
        [true, true], // depositor
        [false, true], // pool_state
        [false, false], // config — read-only
        [false, true], // note_tree_state — the append target
        [false, false], // system_program
      ]);
    });

    it("carries the data verbatim and targets the given program", () => {
      const data = goodData();
      const ix = buildDepositNoteInstruction({ ...KEYS, data });
      expect(ix.programId.toBase58()).to.equal(KEYS.programId.toBase58());
      expect(ix.data).to.deep.equal(data);
    });

    it("refuses data of the wrong length", () => {
      expect(() =>
        buildDepositNoteInstruction({ ...KEYS, data: Buffer.alloc(48) })
      ).to.throw(/exactly 304 bytes/);
      expect(() =>
        buildDepositNoteInstruction({ ...KEYS, data: Buffer.alloc(303) })
      ).to.throw(/exactly 304 bytes/);
    });

    it("refuses a non-PublicKey account", () => {
      expect(() =>
        buildDepositNoteInstruction({
          ...KEYS,
          noteTreeState: "not-a-key" as unknown as PublicKey,
          data: goodData(),
        })
      ).to.throw(/noteTreeState/);
    });

    it("defaults system_program when omitted", () => {
      const ix = buildDepositNoteInstruction({ ...KEYS, data: goodData() });
      expect(ix.keys[4].pubkey.toBase58()).to.equal(
        SystemProgram.programId.toBase58()
      );
    });
  });

  // ── single-instruction shape ───────────────────────────────────────────────

  describe("single-instruction admission", function () {
    // S12_DEPOSIT_ATOMICITY: SINGLE_INSTRUCTION_REQUIRED. The module must expose
    // no separate "verify" step and no multi-instruction builder — splitting
    // admission across instructions is not authorised, and no cross-instruction
    // authorisation mechanism is designed or permitted.
    it("exports no split-deposit or standalone-verify builder", async () => {
      const mod = await import(
        "../lib/zk_prover/deposit_note_bind_instruction"
      );
      const names = Object.keys(mod).map((n) => n.toLowerCase());
      for (const forbidden of [
        "verify",
        "authorize",
        "authorise",
        "capability",
        "prepare",
        "stage",
      ]) {
        expect(
          names.some((n) => n.includes(forbidden)),
          `module must not export a "${forbidden}" builder`
        ).to.equal(false);
      }
    });

    it("one call produces one complete instruction", () => {
      const ix = buildDepositNoteInstruction({ ...KEYS, data: goodData() });
      expect(ix.data).to.have.length(DEPOSIT_NOTE_INSTRUCTION_DATA_LEN);
      expect(ix.keys).to.have.length(5);
    });
  });
});
