// G26 — TS-versus-Rust public-input encoding parity for DEPOSIT_NOTE_BIND_V1.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §7 gate G26, §4.2.2 entry 4 — implementation unit S12.
//
// MANDATORY security suite. The prover computes `[commitment, denomination]` in
// TypeScript; the program recomputes the denomination half in Rust from the u64
// instruction argument. If those two encodings ever diverge, every honest proof
// fails to verify — and, under a careless "fix", a proof bound to one value
// could be checked against another. That is the A1-R1 hole reintroduced at the
// encoding layer.
//
// This suite pins the equality across all five supported buckets plus the two
// boundary values 0 and u64::MAX, by reading the RUST source as the reference
// rather than restating it.

import { expect } from "chai";
import * as fs from "fs";
import { initPoseidon } from "../lib/zk_indexer/poseidon";
import {
  ALLOWED_BUCKET_AMOUNTS,
  computeDepositNoteBindV1Commitment,
  encodeU64ToBytes32BE,
} from "../lib/zk_prover/deposit_note_bind_input";
import { DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER } from "../lib/zk_prover/public_inputs";
import { DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT } from "../lib/zk_prover/vk_parser";
import { computeNoteCommitment } from "../lib/zk_prover/witness";

const DEPOSIT_NOTE_RS =
  "programs/shielded_pool_anchor/src/instructions/deposit_note.rs";
const ZK_VERIFIER_RS = "programs/shielded_pool_anchor/src/zk_verifier.rs";
const CONSTANTS_RS = "programs/shielded_pool_anchor/src/constants.rs";

/**
 * Reference implementation of the Rust `u64_to_be_bytes32`, transcribed from
 * `deposit_note.rs`:
 *
 *     let mut b = [0u8; 32];
 *     b[24..].copy_from_slice(&v.to_be_bytes());
 *
 * Kept separate from the library function on purpose: a parity test that called
 * the same function twice would prove nothing.
 */
function rustReferenceU64ToBe32(v: bigint): Buffer {
  const b = Buffer.alloc(32);
  b.writeBigUInt64BE(v, 24);
  return b;
}

/** Every value the contract requires this parity to hold for. */
const PARITY_VALUES: bigint[] = [
  ...ALLOWED_BUCKET_AMOUNTS,
  0n,
  2n ** 64n - 1n, // u64::MAX
];

describe("zk_deposit_note_bind_parity: TS/Rust public-input parity (G26)", function () {
  before(async function () {
    await initPoseidon();
  });

  // ── the encoding itself ────────────────────────────────────────────────────

  describe("denomination encoding", function () {
    it("matches the Rust reference for all five buckets plus 0 and u64::MAX", () => {
      expect(PARITY_VALUES).to.have.length(7);
      for (const v of PARITY_VALUES) {
        expect(
          Buffer.from(encodeU64ToBytes32BE(v)),
          `denomination ${v}`
        ).to.deep.equal(rustReferenceU64ToBe32(v));
      }
    });

    it("is 24 zero bytes then 8 big-endian bytes, for every value", () => {
      for (const v of PARITY_VALUES) {
        const e = encodeU64ToBytes32BE(v);
        expect(e).to.have.length(32);
        expect(
          [...e.slice(0, 24)].every((b) => b === 0),
          `high 24 bytes must be zero for ${v}`
        ).to.equal(true);
        expect(Buffer.from(e.slice(24)).readBigUInt64BE(0)).to.equal(v);
      }
    });

    // Big-endian, not little-endian. A LE slip would still round-trip through a
    // LE decoder, so assert the byte order directly on an asymmetric value.
    it("is big-endian, provably", () => {
      const e = encodeU64ToBytes32BE(0x0102030405060708n);
      expect(Buffer.from(e.slice(24)).toString("hex")).to.equal(
        "0102030405060708"
      );
      expect(Buffer.from(e.slice(24)).toString("hex")).to.not.equal(
        "0807060504030201"
      );
    });

    it("no two parity values collide", () => {
      const seen = new Set(
        PARITY_VALUES.map((v) =>
          Buffer.from(encodeU64ToBytes32BE(v)).toString("hex")
        )
      );
      expect(seen.size).to.equal(PARITY_VALUES.length);
    });
  });

  // ── the Rust source is what it claims to be ────────────────────────────────

  describe("Rust source agreement", function () {
    it("deposit_note.rs encodes with b[24..] and to_be_bytes", () => {
      const rs = fs.readFileSync(DEPOSIT_NOTE_RS, "utf8");
      expect(rs).to.include("fn u64_to_be_bytes32(v: u64) -> [u8; 32]");
      expect(rs).to.include("b[24..].copy_from_slice(&v.to_be_bytes());");
      // A little-endian encoder must never appear on this path.
      expect(rs).to.not.include("to_le_bytes()) ;");
      expect(rs).to.not.match(
        /b\[24\.\.\]\.copy_from_slice\(&v\.to_le_bytes\(\)\)/
      );
    });

    it("deposit_note.rs builds the public inputs in the locked order", () => {
      const rs = fs.readFileSync(DEPOSIT_NOTE_RS, "utf8");
      expect(rs).to.include("[commitment, u64_to_be_bytes32(denomination)]");
      // commitment first, denomination second — matching public.json order.
      expect(DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER).to.deep.equal([
        "commitment",
        "denomination",
      ]);
    });

    it("zk_verifier.rs pins the same arity the TS side pins", () => {
      const rs = fs.readFileSync(ZK_VERIFIER_RS, "utf8");
      expect(rs).to.include(
        "pub const DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT: usize = 2;"
      );
      expect(DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT).to.equal(2);
      expect(DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER).to.have.length(2);
    });

    it("the TS bucket set mirrors ALLOWED_BUCKET_AMOUNTS in constants.rs", () => {
      const rs = fs.readFileSync(CONSTANTS_RS, "utf8");
      const block = rs.slice(
        rs.indexOf("ALLOWED_BUCKET_AMOUNTS"),
        rs.indexOf("SUPPORTED_CIRCUIT_VERSION")
      );
      const rustValues = (block.match(/^\s+([\d_]+),$/gm) || []).map((l) =>
        BigInt(l.trim().replace(/[,_]/g, ""))
      );
      expect(rustValues).to.deep.equal([...ALLOWED_BUCKET_AMOUNTS]);
    });
  });

  // ── commitment parity against the frozen leaf formula ──────────────────────

  describe("commitment parity", function () {
    // The note commitment formula is deliberately UNCHANGED by S12. The bind
    // relation must compute the very same leaf WITHDRAW_SOL_V1 proves membership
    // of, or a bound deposit would admit a leaf no withdrawal could ever open.
    it("agrees with the shared computeNoteCommitment on every bucket", () => {
      for (const d of ALLOWED_BUCKET_AMOUNTS) {
        expect(
          computeDepositNoteBindV1Commitment({
            secret: 12345n,
            denomination: d,
          })
        ).to.equal(computeNoteCommitment(12345n, d));
      }
    });

    it("reproduces the canonical devnet leaf and the cross-value witness", () => {
      expect(
        computeDepositNoteBindV1Commitment({
          secret: 12345n,
          denomination: 1_000_000_000n,
        })
      ).to.equal(
        "1272545a5658b4e1f669d69a87f12d86afbd467c07566b43a1aa57c9142987d4"
      );
      expect(
        computeDepositNoteBindV1Commitment({
          secret: 12345n,
          denomination: 100_000_000_000n,
        })
      ).to.equal(
        "0f0d083d1f0398e0237c54aa0da05b251f82d58a07cfd89c29ed0f67f3ea368a"
      );
    });

    it("every commitment is 64 lowercase hex chars", () => {
      for (const d of ALLOWED_BUCKET_AMOUNTS) {
        expect(
          computeDepositNoteBindV1Commitment({ secret: 999n, denomination: d })
        ).to.match(/^[0-9a-f]{64}$/);
      }
    });
  });

  // ── the full public-input pair ─────────────────────────────────────────────

  describe("full public-input pair", function () {
    it("matches the Rust pair byte for byte across every bucket", () => {
      for (const d of ALLOWED_BUCKET_AMOUNTS) {
        const commitment = computeDepositNoteBindV1Commitment({
          secret: 12345n,
          denomination: d,
        });

        // What TypeScript hands the prover.
        const tsPair = [
          Buffer.from(commitment, "hex"),
          Buffer.from(encodeU64ToBytes32BE(d)),
        ];

        // What Rust hands the verifier: the commitment argument verbatim, plus
        // u64_to_be_bytes32(denomination).
        const rustPair = [
          Buffer.from(commitment, "hex"),
          rustReferenceU64ToBe32(d),
        ];

        expect(tsPair[0], `commitment for ${d}`).to.deep.equal(rustPair[0]);
        expect(tsPair[1], `denomination for ${d}`).to.deep.equal(rustPair[1]);
      }
    });

    it("a one-bucket shift breaks the pair, as it must", () => {
      const c = computeDepositNoteBindV1Commitment({
        secret: 12345n,
        denomination: 1_000n,
      });
      const honest = Buffer.concat([
        Buffer.from(c, "hex"),
        Buffer.from(encodeU64ToBytes32BE(1_000n)),
      ]);
      const shifted = Buffer.concat([
        Buffer.from(c, "hex"),
        Buffer.from(encodeU64ToBytes32BE(1_000_000_000n)),
      ]);
      expect(honest).to.not.deep.equal(shifted);
    });
  });
});
