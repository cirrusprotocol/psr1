// Witness and circom-input construction for DEPOSIT_NOTE_BIND_V1.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §4.2.2 entry 1 — implementation unit S12.
//
// MANDATORY security suite. A wrong input shape silently yields an unverifiable
// or, worse, a MIS-BOUND deposit proof: the whole point of A1-R1 is that the
// commitment and the denomination the prover commits to are the same pair the
// on-chain instruction admits and pays. These tests pin that construction.
//
// No proving, no filesystem, no network.

import { expect } from "chai";
import { initPoseidon } from "../lib/zk_indexer/poseidon";
import {
  ALLOWED_BUCKET_AMOUNTS,
  DEPOSIT_NOTE_BIND_V1_RELATION_ID,
  buildDepositNoteBindV1CircomInput,
  buildDepositNoteBindV1CircomInputAsync,
  buildDepositNoteBindV1PublicInputBytes,
  computeDepositNoteBindV1Commitment,
  depositNoteBindV1PublicInputsOrdered,
  encodeU64ToBytes32BE,
  hex32ToBytesBE,
} from "../lib/zk_prover/deposit_note_bind_input";
import { computeNoteCommitment } from "../lib/zk_prover/witness";

const TEST_SECRET = 12345n;
const D_1_SOL = 1_000_000_000n;

// Poseidon(TAG_LEAF=2, 12345, 1_000_000_000) — the canonical devnet leaf.
const C_CANON =
  "1272545a5658b4e1f669d69a87f12d86afbd467c07566b43a1aa57c9142987d4";

// Poseidon(TAG_LEAF=2, 12345, 100_000_000_000) — the cross-value attack witness
// the controlling architecture report computed.
const C_100_SOL =
  "0f0d083d1f0398e0237c54aa0da05b251f82d58a07cfd89c29ed0f67f3ea368a";

describe("zk_deposit_note_bind_input: DEPOSIT_NOTE_BIND_V1 witness construction", function () {
  before(async function () {
    await initPoseidon();
  });

  // ── relation identity ──────────────────────────────────────────────────────

  describe("relation identity", function () {
    it("RELATION_ID is exactly DEPOSIT_NOTE_BIND_V1", () => {
      expect(DEPOSIT_NOTE_BIND_V1_RELATION_ID).to.equal("DEPOSIT_NOTE_BIND_V1");
    });

    it("mirrors the on-chain ALLOWED_BUCKET_AMOUNTS set", () => {
      expect(ALLOWED_BUCKET_AMOUNTS).to.deep.equal([
        1_000n,
        100_000_000n,
        1_000_000_000n,
        10_000_000_000n,
        100_000_000_000n,
      ]);
    });
  });

  // ── commitment computation ─────────────────────────────────────────────────

  describe("commitment", function () {
    it("reproduces the canonical devnet leaf", () => {
      expect(
        computeDepositNoteBindV1Commitment({
          secret: TEST_SECRET,
          denomination: D_1_SOL,
        })
      ).to.equal(C_CANON);
    });

    // The formula must be the SAME generic note commitment WITHDRAW_SOL_V1 and
    // PRIVATE_CLAIM_V1 already use. A second implementation would be a
    // divergence risk, not a safety net.
    it("delegates to the shared computeNoteCommitment, not a reimplementation", () => {
      for (const d of ALLOWED_BUCKET_AMOUNTS) {
        expect(
          computeDepositNoteBindV1Commitment({
            secret: TEST_SECRET,
            denomination: d,
          })
        ).to.equal(computeNoteCommitment(TEST_SECRET, d));
      }
    });

    // THE A1-R1 property: the same secret under different denominations must
    // give different commitments. If it did not, a note funded at one value
    // could open at another.
    it("binds the denomination — one secret gives five distinct commitments", () => {
      const seen = new Set(
        ALLOWED_BUCKET_AMOUNTS.map((d) =>
          computeDepositNoteBindV1Commitment({
            secret: TEST_SECRET,
            denomination: d,
          })
        )
      );
      expect(seen.size).to.equal(ALLOWED_BUCKET_AMOUNTS.length);
    });

    it("computes the documented cross-value attack witness", () => {
      expect(
        computeDepositNoteBindV1Commitment({
          secret: TEST_SECRET,
          denomination: 100_000_000_000n,
        })
      ).to.equal(C_100_SOL);
    });

    it("different secrets at one denomination give different commitments", () => {
      const a = computeDepositNoteBindV1Commitment({
        secret: 777n,
        denomination: D_1_SOL,
      });
      const b = computeDepositNoteBindV1Commitment({
        secret: 778n,
        denomination: D_1_SOL,
      });
      expect(a).to.not.equal(b);
    });
  });

  // ── denomination validation ────────────────────────────────────────────────

  describe("denomination validation", function () {
    it("rejects a denomination outside the bucket set", () => {
      for (const bad of [0n, 1n, 999n, 1_001n, 500_000_000n, 2n ** 63n]) {
        expect(() =>
          buildDepositNoteBindV1CircomInput({
            secret: TEST_SECRET,
            denomination: bad,
          })
        ).to.throw(/not an allowed bucket amount/);
      }
    });

    it("accepts every bucket amount", () => {
      for (const d of ALLOWED_BUCKET_AMOUNTS) {
        expect(() =>
          buildDepositNoteBindV1CircomInput({
            secret: TEST_SECRET,
            denomination: d,
          })
        ).to.not.throw();
      }
    });

    it("rejects a non-bigint denomination", () => {
      expect(() =>
        buildDepositNoteBindV1CircomInput({
          secret: TEST_SECRET,
          denomination: 1_000_000_000 as unknown as bigint,
        })
      ).to.throw(/must be a bigint/);
    });
  });

  // ── secret validation ──────────────────────────────────────────────────────

  describe("secret validation", function () {
    it("rejects a negative secret", () => {
      expect(() =>
        buildDepositNoteBindV1CircomInput({
          secret: -1n,
          denomination: D_1_SOL,
        })
      ).to.throw(/non-negative/);
    });

    // A non-canonical secret has no unique field representation, so the
    // commitment the prover computes and the one the depositor publishes can
    // disagree. Reject rather than silently reduce.
    it("rejects a secret at or above the BN254 Fr modulus", () => {
      const MODULUS =
        21888242871839275222246405745257275088548364400416034343698204186575808495617n;
      for (const bad of [MODULUS, MODULUS + 1n, 2n ** 255n]) {
        expect(() =>
          buildDepositNoteBindV1CircomInput({
            secret: bad,
            denomination: D_1_SOL,
          })
        ).to.throw(/canonical BN254 Fr/);
      }
    });

    it("accepts the largest canonical secret", () => {
      const MAX =
        21888242871839275222246405745257275088548364400416034343698204186575808495616n;
      expect(() =>
        buildDepositNoteBindV1CircomInput({
          secret: MAX,
          denomination: D_1_SOL,
        })
      ).to.not.throw();
    });
  });

  // ── circom input shape ─────────────────────────────────────────────────────

  describe("circom input", function () {
    it("has exactly the three relation signals and nothing else", () => {
      const input = buildDepositNoteBindV1CircomInput({
        secret: TEST_SECRET,
        denomination: D_1_SOL,
      });
      // Exactly three keys. The relation is VALUE BINDING ONLY: no recipient,
      // pool, leaf index, nonce, chain id or intent hash may appear here.
      expect(Object.keys(input).sort()).to.deep.equal([
        "commitment",
        "denomination",
        "note_secret",
      ]);
    });

    it("emits decimal strings, as circom requires", () => {
      const input = buildDepositNoteBindV1CircomInput({
        secret: TEST_SECRET,
        denomination: D_1_SOL,
      });
      for (const v of Object.values(input)) {
        expect(v).to.match(/^[0-9]+$/);
      }
      expect(input.note_secret).to.equal("12345");
      expect(input.denomination).to.equal("1000000000");
      expect(input.commitment).to.equal(BigInt("0x" + C_CANON).toString(10));
    });

    it("the async builder agrees with the sync builder", async () => {
      const a = await buildDepositNoteBindV1CircomInputAsync({
        secret: TEST_SECRET,
        denomination: D_1_SOL,
      });
      const b = buildDepositNoteBindV1CircomInput({
        secret: TEST_SECRET,
        denomination: D_1_SOL,
      });
      expect(a).to.deep.equal(b);
    });
  });

  // ── u64 -> 32-byte BE encoding ─────────────────────────────────────────────

  describe("denomination encoding", function () {
    it("is 24 zero bytes followed by 8 big-endian bytes", () => {
      const e = encodeU64ToBytes32BE(D_1_SOL);
      expect(e).to.have.length(32);
      expect([...e.slice(0, 24)].every((b) => b === 0)).to.equal(true);
      const be = Buffer.alloc(8);
      be.writeBigUInt64BE(D_1_SOL);
      expect(Buffer.from(e.slice(24))).to.deep.equal(be);
    });

    it("encodes 0 as all zero bytes", () => {
      expect([...encodeU64ToBytes32BE(0n)].every((b) => b === 0)).to.equal(
        true
      );
    });

    it("encodes u64::MAX as 24 zeros then eight 0xff", () => {
      const e = encodeU64ToBytes32BE(2n ** 64n - 1n);
      expect([...e.slice(0, 24)].every((b) => b === 0)).to.equal(true);
      expect([...e.slice(24)].every((b) => b === 0xff)).to.equal(true);
    });

    it("rejects values outside the u64 range", () => {
      expect(() => encodeU64ToBytes32BE(-1n)).to.throw(/\[0, 2\^64 - 1\]/);
      expect(() => encodeU64ToBytes32BE(2n ** 64n)).to.throw(
        /\[0, 2\^64 - 1\]/
      );
    });

    // A collision here would let a proof for one bucket satisfy a deposit of
    // another — exactly the A1-R1 hole, reintroduced at the encoding layer.
    it("never collides across the supported buckets", () => {
      const seen = new Set(
        ALLOWED_BUCKET_AMOUNTS.map((d) =>
          Buffer.from(encodeU64ToBytes32BE(d)).toString("hex")
        )
      );
      expect(seen.size).to.equal(ALLOWED_BUCKET_AMOUNTS.length);
    });
  });

  // ── hex helpers ────────────────────────────────────────────────────────────

  describe("hex32ToBytesBE", function () {
    it("round-trips the canonical commitment", () => {
      expect(Buffer.from(hex32ToBytesBE(C_CANON)).toString("hex")).to.equal(
        C_CANON
      );
    });

    it("rejects malformed hex", () => {
      for (const bad of [
        "",
        "00",
        C_CANON.slice(0, 63),
        C_CANON + "0",
        C_CANON.toUpperCase(),
        "zz".repeat(32),
      ]) {
        expect(() => hex32ToBytesBE(bad)).to.throw(/64 lowercase hex chars/);
      }
    });
  });

  // ── public input assembly ──────────────────────────────────────────────────

  describe("public inputs", function () {
    it("produces exactly two 32-byte inputs, commitment first", () => {
      const ordered = depositNoteBindV1PublicInputsOrdered({
        commitmentBeHex: C_CANON,
        denomination: D_1_SOL,
      });
      expect(ordered).to.have.length(2);
      expect(ordered[0]).to.have.length(32);
      expect(ordered[1]).to.have.length(32);
      expect(Buffer.from(ordered[0]).toString("hex")).to.equal(C_CANON);
      expect(Buffer.from(ordered[1])).to.deep.equal(
        Buffer.from(encodeU64ToBytes32BE(D_1_SOL))
      );
    });

    it("passes the commitment through unchanged and unreinterpreted", () => {
      const bytes = buildDepositNoteBindV1PublicInputBytes({
        commitmentBeHex: C_100_SOL,
        denomination: 100_000_000_000n,
      });
      expect(Buffer.from(bytes.commitment).toString("hex")).to.equal(C_100_SOL);
    });

    // Order matters: swapping the two public inputs would make every proof fail
    // to verify, or — under a mismatched verifier — bind the wrong value.
    it("commitment and denomination are not interchangeable", () => {
      const ordered = depositNoteBindV1PublicInputsOrdered({
        commitmentBeHex: C_CANON,
        denomination: D_1_SOL,
      });
      expect(Buffer.from(ordered[0]).toString("hex")).to.not.equal(
        Buffer.from(ordered[1]).toString("hex")
      );
    });
  });
});
