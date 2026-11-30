// Artifact and manifest identity for DEPOSIT_NOTE_BIND_V1.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.7, §4.2.2 entry 2 — implementation unit S12.
//
// MANDATORY security suite. This relation gates deposit solvency, so its
// provenance record must be exact: the circuit hash, the R1CS arity, the VK-hash
// coherence between the manifest and the generated Rust module, and — above all
// — the NON-PRODUCTION trusted-setup classification.
//
// A structurally valid manifest is NOT a trusted-setup quality claim. The devnet
// artifacts come from ONE local Phase 2 contribution: a party retaining that
// toxic waste can forge deposit-binding proofs and restore A1-R1 in full.

import { expect } from "chai";
import * as fs from "fs";
import {
  DEPOSIT_NOTE_BIND_V1_MANIFEST_PATH,
  DEPOSIT_NOTE_BIND_V1_PROVING_KEY_DISTRIBUTION,
  DEPOSIT_NOTE_BIND_V1_RUST_MODULE,
  NON_PRODUCTION_PHASE2_CEREMONY_TYPE,
  assertDepositNoteBindV1Manifest,
  renderDepositNoteBindV1RustVkModule,
  validateDepositNoteBindV1Manifest,
} from "../lib/zk_prover/deposit_note_bind_artifacts";
import {
  DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT,
  DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH,
  EncodedGroth16VerifyingKey,
} from "../lib/zk_prover/vk_parser";

const CIRCUIT_PATH = "circuits/DEPOSIT_NOTE_BIND_V1.circom";

function loadManifest(): Record<string, unknown> {
  return JSON.parse(
    fs.readFileSync(DEPOSIT_NOTE_BIND_V1_MANIFEST_PATH, "utf8")
  );
}

/** A structurally well-formed encoded VK, for renderer tests only. */
function synthEncodedVk(): EncodedGroth16VerifyingKey {
  return {
    nrPubinputs: DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH,
    vkAlphaG1: new Array(64).fill(1),
    vkBetaG2: new Array(128).fill(2),
    vkGammeG2: new Array(128).fill(3),
    vkDeltaG2: new Array(128).fill(4),
    vkIc: [new Array(64).fill(5), new Array(64).fill(6), new Array(64).fill(7)],
  };
}

const SHA256_ZERO = "0".repeat(64);

describe("zk_deposit_note_bind_artifacts: relation provenance", function () {
  // ── the committed manifest ─────────────────────────────────────────────────

  describe("committed artifact manifest", function () {
    it("exists and is valid", () => {
      expect(fs.existsSync(DEPOSIT_NOTE_BIND_V1_MANIFEST_PATH)).to.equal(true);
      expect(validateDepositNoteBindV1Manifest(loadManifest())).to.deep.equal(
        []
      );
    });

    it("is schema_version 2 for the DEPOSIT_NOTE_BIND_V1 circuit", () => {
      const m = loadManifest();
      expect(m.schema_version).to.equal("2");
      expect(m.circuit).to.equal("DEPOSIT_NOTE_BIND_V1");
    });

    // The arity IS the relation's identity here. A manifest claiming 3 public
    // inputs would describe a different relation entirely.
    it("records r1cs_shape.public_inputs == 2 and one private input", () => {
      const shape = loadManifest().r1cs_shape as Record<string, unknown>;
      expect(shape.public_inputs).to.equal(
        DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT
      );
      expect(shape.public_inputs).to.equal(2);
      expect(shape.private_inputs).to.equal(1);
      expect(shape.curve).to.equal("bn-128");
    });

    it("records the locked public input order", () => {
      expect(loadManifest().public_inputs_order).to.deep.equal([
        "commitment",
        "denomination",
      ]);
    });

    it("fits inside the reused 2^13 Phase 1 capacity", () => {
      const shape = loadManifest().r1cs_shape as Record<string, number>;
      expect(shape.constraints).to.be.greaterThan(0);
      expect(shape.constraints).to.be.at.most(8192);
    });

    it("points at the generator and the module it produces", () => {
      const m = loadManifest();
      expect(m.rust_module).to.equal(DEPOSIT_NOTE_BIND_V1_RUST_MODULE);
      expect(m.transcription_generator).to.equal(
        "scripts/generate_rust_vk_deposit_note_bind_v1.ts"
      );
    });
  });

  // ── the non-production classification — the disclosure that must not drift ──

  describe("trusted-setup classification", function () {
    it("is explicitly devnet-only and not audited", () => {
      const m = loadManifest();
      expect(m.deployment_scope).to.equal("devnet-only");
      expect(m.audit_status).to.equal("not-audited");
    });

    it("records the single local Phase 2 contribution, not a ceremony", () => {
      const m = loadManifest();
      expect(m.phase2_ceremony_type).to.equal(
        NON_PRODUCTION_PHASE2_CEREMONY_TYPE
      );
      expect(m.phase2_ceremony_type).to.equal("single-local-dev-contribution");
      expect(m.phase2_contribution_count).to.equal(1);
    });

    it("records that snarkjs zkey verify was actually run", () => {
      expect(loadManifest().zkey_verify_result).to.equal("ok");
    });

    it("carries no production or promotion claim in its notes", () => {
      const notes = String(loadManifest().notes).toLowerCase();
      expect(notes).to.include("not");
      for (const forbidden of [
        "production-ready",
        "audited and",
        "mainnet-ready",
        "promotable to production",
      ]) {
        expect(notes).to.not.include(forbidden);
      }
    });

    // Phase 1 is REUSED from the published, Blake2b-verified Hermez ptau. That
    // is strictly better than a locally generated one for a solvency-gating
    // relation, and it is why alpha/beta/gamma coincide with WITHDRAW_SOL_V1.
    it("reuses the published Phase 1 ptau, recording both digests", () => {
      const m = loadManifest();
      expect(m.ptau_hash_sha256).to.equal(
        "95751b5207f20aa822f01109902315c01c15250303feacea2b8aa7dc9fdfeefd"
      );
      expect(String(m.ptau_hash_blake2b512)).to.match(/^[0-9a-f]{128}$/);
      expect(String(m.ptau_source).toLowerCase()).to.include(
        "powersoftau28_hez_final_13"
      );
    });

    // Publishing the proving key is deliberate: every depositor needs it, so an
    // out-of-band channel would become a registration list linking funding
    // identities to artifact requests. A zkey proves true statements, not false
    // ones, so publishing it does not weaken Groth16 soundness.
    it("declares the proving key as openly published", () => {
      expect(loadManifest().proving_key_distribution).to.equal(
        DEPOSIT_NOTE_BIND_V1_PROVING_KEY_DISTRIBUTION
      );
      expect(loadManifest().proving_key_distribution).to.equal("public");
    });
  });

  // ── hash coherence with the generated Rust module ──────────────────────────

  describe("VK-hash coherence", function () {
    it("the Rust module header records the manifest's VK hash", () => {
      const vkHash = String(loadManifest().verification_key_hash_sha256);
      const rs = fs.readFileSync(DEPOSIT_NOTE_BIND_V1_RUST_MODULE, "utf8");
      expect(rs).to.include(`VK sha256: ${vkHash}`);
    });

    it("the Rust module declares the arity the manifest claims", () => {
      const rs = fs.readFileSync(DEPOSIT_NOTE_BIND_V1_RUST_MODULE, "utf8");
      expect(rs).to.include("nr_pubinputs: 3");
      expect(rs).to.include("[[u8; 64]; 3]");
      expect(rs).to.include("[commitment, denomination]");
    });

    it("the Rust module carries the non-production disclosure", () => {
      const rs = fs.readFileSync(DEPOSIT_NOTE_BIND_V1_RUST_MODULE, "utf8");
      expect(rs).to.include("NON-PRODUCTION");
      expect(rs).to.include("devnet-only");
      expect(rs).to.include("not-audited");
      expect(rs).to.include("multi-contributor");
      expect(rs).to.include("Phase 2 ceremony defined by the contract");
    });

    it("the Rust module names its own generator", () => {
      const rs = fs.readFileSync(DEPOSIT_NOTE_BIND_V1_RUST_MODULE, "utf8");
      expect(rs).to.include("scripts/generate_rust_vk_deposit_note_bind_v1.ts");
    });
  });

  // ── circuit source ─────────────────────────────────────────────────────────

  describe("circuit source", function () {
    it("declares exactly the two locked public inputs", () => {
      const src = fs.readFileSync(CIRCUIT_PATH, "utf8");
      expect(src).to.include(
        "component main {public [commitment, denomination]}"
      );
    });

    it("contains one Poseidon(3) and no Merkle or range machinery", () => {
      const src = fs.readFileSync(CIRCUIT_PATH, "utf8");
      expect(
        src.match(/component\s+\w+\s*=\s*Poseidon\(3\)/g) || []
      ).to.have.length(1);
      expect(src).to.not.include("MerkleProofVerifier");
      expect(src).to.not.include("Num2Bits");
      expect(src).to.not.include("LessThan");
    });

    it("uses TAG_LEAF = 2 in Poseidon position 0, unchanged from the shared leaf", () => {
      const src = fs.readFileSync(CIRCUIT_PATH, "utf8");
      expect(src).to.include("commitment_hasher.inputs[0] <== 2;");
    });
  });

  // ── manifest validator ─────────────────────────────────────────────────────

  describe("validator rejects malformed manifests", function () {
    const base = () => loadManifest();

    it("rejects a production ceremony claim", () => {
      const m = base();
      m.phase2_ceremony_type = "multi-contributor-ceremony";
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /phase2_ceremony_type/
      );
    });

    it("rejects a mainnet deployment scope", () => {
      const m = base();
      m.deployment_scope = "mainnet";
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /deployment_scope/
      );
    });

    it("rejects an audited claim", () => {
      const m = base();
      m.audit_status = "audited";
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /audit_status/
      );
    });

    it("rejects a wrong public input arity", () => {
      const m = base();
      (m.r1cs_shape as Record<string, unknown>).public_inputs = 3;
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /public_inputs/
      );
    });

    it("rejects a reordered public input order", () => {
      const m = base();
      m.public_inputs_order = ["denomination", "commitment"];
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /public_inputs_order/
      );
    });

    it("rejects an unverified zkey", () => {
      const m = base();
      m.zkey_verify_result = "not-run";
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /zkey_verify_result/
      );
    });

    it("rejects more than one Phase 2 contribution being claimed", () => {
      const m = base();
      m.phase2_contribution_count = 3;
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(
        /phase2_contribution_count/
      );
    });

    it("rejects a constraint count beyond the reused ptau capacity", () => {
      const m = base();
      (m.r1cs_shape as Record<string, unknown>).constraints = 8193;
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(/8192/);
    });

    it("rejects a malformed hash", () => {
      const m = base();
      m.verification_key_hash_sha256 = "not-a-hash";
      expect(validateDepositNoteBindV1Manifest(m).join()).to.match(/64-char/);
    });

    it("the throwing wrapper reports every defect at once", () => {
      const m = base();
      m.deployment_scope = "mainnet";
      m.audit_status = "audited";
      expect(() => assertDepositNoteBindV1Manifest(m)).to.throw(
        /audit_status[\s\S]*deployment_scope/
      );
    });

    it("rejects a non-object", () => {
      for (const bad of [null, [], "x", 3]) {
        expect(
          validateDepositNoteBindV1Manifest(bad)
        ).to.have.length.greaterThan(0);
      }
    });
  });

  // ── Rust module renderer ───────────────────────────────────────────────────

  describe("renderer", function () {
    it("emits the arity-3 IC array and the locked order", () => {
      const rs = renderDepositNoteBindV1RustVkModule(
        synthEncodedVk(),
        SHA256_ZERO
      );
      expect(rs).to.include("static DEPOSIT_NOTE_BIND_V1_VK_IC: [[u8; 64]; 3]");
      expect(rs).to.include("// IC[0]: constant term");
      expect(rs).to.include("// IC[1]: commitment");
      expect(rs).to.include("// IC[2]: denomination");
      expect(rs).to.include("nr_pubinputs: 3,");
    });

    it("uses the crate's intentional vk_gamme_g2 typo", () => {
      const rs = renderDepositNoteBindV1RustVkModule(
        synthEncodedVk(),
        SHA256_ZERO
      );
      expect(rs).to.include("vk_gamme_g2:");
      expect(rs).to.not.include("vk_gamma_g2:");
    });

    it("refuses a VK of the wrong arity", () => {
      const vk = synthEncodedVk();
      vk.vkIc.push(new Array(64).fill(8));
      expect(() =>
        renderDepositNoteBindV1RustVkModule(vk, SHA256_ZERO)
      ).to.throw(/vkIc.length/);
    });

    it("refuses a malformed source hash", () => {
      expect(() =>
        renderDepositNoteBindV1RustVkModule(synthEncodedVk(), "abc")
      ).to.throw(/64 lowercase hex/);
    });

    it("refuses a point of the wrong byte length", () => {
      const vk = synthEncodedVk();
      vk.vkAlphaG1 = new Array(63).fill(1);
      expect(() =>
        renderDepositNoteBindV1RustVkModule(vk, SHA256_ZERO)
      ).to.throw(/vkAlphaG1/);
    });
  });
});
