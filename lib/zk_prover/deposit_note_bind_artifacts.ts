// DEPOSIT_NOTE_BIND_V1 artifact identity and Rust verifying-key transcription.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.7 — implementation unit S12.
//
// Two responsibilities, both shape/provenance only:
//
//   1. Validate the schema-v2 artifact manifest for the relation, including the
//      fields the contract adds on top of the two existing manifests:
//      ptau_hash_blake2b512, r1cs_hash_sha256, r1cs_shape, phase2_ceremony_type,
//      phase2_contribution_count, zkey_verify_result, circuit_wasm_hash_sha256,
//      proving_key_distribution, and public_inputs_order.
//   2. Render the auto-generated Rust Groth16Verifyingkey module consumed by
//      zk_verifier::verify_deposit_note_bind_v1_proof.
//
// NOTHING here verifies cryptographic validity, and a passing manifest is not a
// trusted-setup quality claim. The devnet artifacts come from ONE local Phase 2
// contribution: a party retaining that toxic waste can forge deposit-binding
// proofs. Production promotion requires the separately governed multi-contributor
// Phase 2 ceremony (contract §2.7) and is not part of this milestone.

import {
  DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT,
  DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH,
  EncodedGroth16VerifyingKey,
} from "./vk_parser";
import { DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER } from "./public_inputs";

// ── Pinned classification values ──────────────────────────────────────────────

export const DEPOSIT_NOTE_BIND_V1_RUST_MODULE =
  "programs/shielded_pool_anchor/src/zk_vk_deposit_note_bind_v1.rs";

export const DEPOSIT_NOTE_BIND_V1_MANIFEST_PATH =
  "tests/fixtures/zk/deposit_note_bind_v1/artifact_manifest.json";

/** The ONLY Phase 2 ceremony classification this milestone may carry. */
export const NON_PRODUCTION_PHASE2_CEREMONY_TYPE =
  "single-local-dev-contribution";

/** Published openly on purpose — see the note in validateManifest below. */
export const DEPOSIT_NOTE_BIND_V1_PROVING_KEY_DISTRIBUTION = "public";

const SHA256_RE = /^[0-9a-f]{64}$/;
const BLAKE2B512_RE = /^[0-9a-f]{128}$/;

// ── Manifest interface ────────────────────────────────────────────────────────

export interface DepositNoteBindV1R1csShape {
  public_inputs: number;
  private_inputs: number;
  constraints: number;
  wires: number;
  labels: number;
  curve: string;
}

export interface DepositNoteBindV1ArtifactManifest {
  schema_version: "2";
  circuit: "DEPOSIT_NOTE_BIND_V1";
  status: string;
  audit_status: string;
  deployment_scope: string;
  notes: string;
  ptau_source: string;
  ptau_hash_sha256: string;
  ptau_hash_blake2b512: string;
  circuit_source_hash_sha256: string;
  circuit_wasm_hash_sha256: string;
  r1cs_hash_sha256: string;
  r1cs_shape: DepositNoteBindV1R1csShape;
  phase2_ceremony_type: string;
  phase2_contribution_count: number;
  phase2_contribution_hash: string;
  zkey_verify_result: string;
  proving_key_hash_sha256: string;
  proving_key_distribution: string;
  verification_key_hash_sha256: string;
  canonical_proof_fixture_hash_sha256: string;
  public_inputs_order: string[];
  rust_module: string;
  transcription_generator: string;
  generated_at: string;
  generator_tool: string;
}

// ── Manifest validation ───────────────────────────────────────────────────────

function requireString(
  obj: Record<string, unknown>,
  key: string,
  errors: string[]
): string | null {
  const v = obj[key];
  if (typeof v !== "string" || v.length === 0) {
    errors.push(
      `${key}: expected a non-empty string, got ${JSON.stringify(v)}`
    );
    return null;
  }
  return v;
}

function requireHash(
  obj: Record<string, unknown>,
  key: string,
  re: RegExp,
  bits: string,
  errors: string[]
): void {
  const v = requireString(obj, key, errors);
  if (v !== null && !re.test(v)) {
    errors.push(
      `${key}: expected ${bits} lowercase hex, got ${JSON.stringify(v)}`
    );
  }
}

/**
 * Validate a parsed DEPOSIT_NOTE_BIND_V1 artifact manifest.
 *
 * Returns the list of defects; an empty list means the manifest is well formed.
 * Never throws on manifest content — the caller decides how to report.
 *
 * Enforced security-relevant invariants:
 * - `r1cs_shape.public_inputs === 2` and `public_inputs_order` is exactly the
 *   locked `["commitment","denomination"]`. A manifest that claims a different
 *   arity or order describes a different relation.
 * - The non-production Phase 2 classification is present and unmodified. This
 *   milestone may not carry a production ceremony claim.
 * - `zkey_verify_result` records that `snarkjs zkey verify` was actually run.
 */
export function validateDepositNoteBindV1Manifest(manifest: unknown): string[] {
  const errors: string[] = [];
  if (
    typeof manifest !== "object" ||
    manifest === null ||
    Array.isArray(manifest)
  ) {
    return [`manifest: expected an object, got ${JSON.stringify(manifest)}`];
  }
  const m = manifest as Record<string, unknown>;

  if (m["schema_version"] !== "2") {
    errors.push(
      `schema_version: expected "2", got ${JSON.stringify(m["schema_version"])}`
    );
  }
  if (m["circuit"] !== "DEPOSIT_NOTE_BIND_V1") {
    errors.push(
      `circuit: expected "DEPOSIT_NOTE_BIND_V1", got ${JSON.stringify(
        m["circuit"]
      )}`
    );
  }

  for (const key of [
    "status",
    "notes",
    "ptau_source",
    "generated_at",
    "generator_tool",
  ]) {
    requireString(m, key, errors);
  }

  // ── Non-production classification — mandatory, exact ────────────────────────
  if (m["audit_status"] !== "not-audited") {
    errors.push(
      `audit_status: expected "not-audited", got ${JSON.stringify(
        m["audit_status"]
      )}`
    );
  }
  if (m["deployment_scope"] !== "devnet-only") {
    errors.push(
      `deployment_scope: expected "devnet-only", got ${JSON.stringify(
        m["deployment_scope"]
      )}`
    );
  }
  if (m["phase2_ceremony_type"] !== NON_PRODUCTION_PHASE2_CEREMONY_TYPE) {
    errors.push(
      `phase2_ceremony_type: expected ${JSON.stringify(
        NON_PRODUCTION_PHASE2_CEREMONY_TYPE
      )}, got ${JSON.stringify(m["phase2_ceremony_type"])}`
    );
  }
  if (m["phase2_contribution_count"] !== 1) {
    errors.push(
      `phase2_contribution_count: expected 1 for the local dev ceremony, got ${JSON.stringify(
        m["phase2_contribution_count"]
      )}`
    );
  }
  if (m["zkey_verify_result"] !== "ok") {
    errors.push(
      `zkey_verify_result: expected "ok" (snarkjs zkey verify must have been run and ` +
        `recorded), got ${JSON.stringify(m["zkey_verify_result"])}`
    );
  }

  // ── Proving-key distribution ────────────────────────────────────────────────
  // Deliberately public: every depositor needs the wasm and zkey, so an
  // out-of-band channel would become a registration list linking funding
  // identities to artifact requests. Publishing a zkey does not weaken Groth16
  // soundness — a proving key proves true statements, not false ones.
  if (
    m["proving_key_distribution"] !==
    DEPOSIT_NOTE_BIND_V1_PROVING_KEY_DISTRIBUTION
  ) {
    errors.push(
      `proving_key_distribution: expected ${JSON.stringify(
        DEPOSIT_NOTE_BIND_V1_PROVING_KEY_DISTRIBUTION
      )}, got ${JSON.stringify(m["proving_key_distribution"])}`
    );
  }

  // ── Hashes ─────────────────────────────────────────────────────────────────
  for (const key of [
    "ptau_hash_sha256",
    "circuit_source_hash_sha256",
    "circuit_wasm_hash_sha256",
    "r1cs_hash_sha256",
    "proving_key_hash_sha256",
    "verification_key_hash_sha256",
    "canonical_proof_fixture_hash_sha256",
  ]) {
    requireHash(m, key, SHA256_RE, "64-char", errors);
  }
  requireHash(m, "ptau_hash_blake2b512", BLAKE2B512_RE, "128-char", errors);
  if (typeof m["phase2_contribution_hash"] !== "string") {
    errors.push("phase2_contribution_hash: expected a string");
  }

  // ── R1CS shape ─────────────────────────────────────────────────────────────
  const shape = m["r1cs_shape"];
  if (typeof shape !== "object" || shape === null || Array.isArray(shape)) {
    errors.push("r1cs_shape: expected an object");
  } else {
    const s = shape as Record<string, unknown>;
    if (s["public_inputs"] !== DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT) {
      errors.push(
        `r1cs_shape.public_inputs: expected ${DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT}, ` +
          `got ${JSON.stringify(s["public_inputs"])}`
      );
    }
    if (s["private_inputs"] !== 1) {
      errors.push(
        `r1cs_shape.private_inputs: expected 1 (note_secret), got ${JSON.stringify(
          s["private_inputs"]
        )}`
      );
    }
    for (const key of ["constraints", "wires", "labels"]) {
      const v = s[key];
      if (typeof v !== "number" || !Number.isInteger(v) || v <= 0) {
        errors.push(
          `r1cs_shape.${key}: expected a positive integer, got ${JSON.stringify(
            v
          )}`
        );
      }
    }
    // Phase 1 reuse of powersOfTau28_hez_final_13 caps the relation at 2^13.
    const constraints = s["constraints"];
    if (typeof constraints === "number" && constraints > 8192) {
      errors.push(
        `r1cs_shape.constraints: ${constraints} exceeds the 2^13 = 8192 capacity of the ` +
          `reused Phase 1 ptau`
      );
    }
    if (s["curve"] !== "bn-128") {
      errors.push(
        `r1cs_shape.curve: expected "bn-128", got ${JSON.stringify(s["curve"])}`
      );
    }
  }

  // ── Public input order — locked ────────────────────────────────────────────
  const order = m["public_inputs_order"];
  const expected =
    DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER as readonly string[];
  if (
    !Array.isArray(order) ||
    order.length !== expected.length ||
    order.some((v, i) => v !== expected[i])
  ) {
    errors.push(
      `public_inputs_order: expected ${JSON.stringify(
        expected
      )}, got ${JSON.stringify(order)}`
    );
  }

  // ── Provenance pointers ────────────────────────────────────────────────────
  if (m["rust_module"] !== DEPOSIT_NOTE_BIND_V1_RUST_MODULE) {
    errors.push(
      `rust_module: expected ${JSON.stringify(
        DEPOSIT_NOTE_BIND_V1_RUST_MODULE
      )}, got ` + `${JSON.stringify(m["rust_module"])}`
    );
  }
  if (
    m["transcription_generator"] !==
    "scripts/generate_rust_vk_deposit_note_bind_v1.ts"
  ) {
    errors.push(
      `transcription_generator: expected "scripts/generate_rust_vk_deposit_note_bind_v1.ts", ` +
        `got ${JSON.stringify(m["transcription_generator"])}`
    );
  }

  return errors;
}

/** Throwing wrapper around validateDepositNoteBindV1Manifest. */
export function assertDepositNoteBindV1Manifest(
  manifest: unknown
): DepositNoteBindV1ArtifactManifest {
  const errors = validateDepositNoteBindV1Manifest(manifest);
  if (errors.length > 0) {
    throw new Error(
      `DEPOSIT_NOTE_BIND_V1 artifact manifest is invalid:\n  - ${errors.join(
        "\n  - "
      )}`
    );
  }
  return manifest as DepositNoteBindV1ArtifactManifest;
}

// ── Rust module rendering ─────────────────────────────────────────────────────

function fmtBytes(bytes: number[], indent: string): string {
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 12) {
    lines.push(
      `${indent}    ` +
        bytes
          .slice(i, i + 12)
          .map((b) => {
            if (!Number.isInteger(b) || b < 0 || b > 255) {
              throw new Error(`byte out of range: ${b}`);
            }
            return String(b);
          })
          .join(", ") +
        ","
    );
  }
  return lines.join("\n");
}

function rustArrayLiteral(bytes: number[], indent: string): string {
  return `[\n${fmtBytes(bytes, indent)}\n${indent}]`;
}

function assertByteArray(
  bytes: number[],
  expected: number,
  label: string
): void {
  if (!Array.isArray(bytes) || bytes.length !== expected) {
    throw new Error(
      `${label}: expected ${expected} bytes, got ${
        Array.isArray(bytes) ? bytes.length : typeof bytes
      }`
    );
  }
}

/**
 * Render the auto-generated Rust verifying-key module for DEPOSIT_NOTE_BIND_V1.
 *
 * The emitted module is a compile-time static consumed by
 * zk_verifier::verify_deposit_note_bind_v1_proof. There is no VK registry, no
 * runtime dispatch, and no VK argument at any call site: rotation requires a
 * program upgrade. See contract §2.8.
 */
export function renderDepositNoteBindV1RustVkModule(
  vk: EncodedGroth16VerifyingKey,
  sourceVkSha256: string
): string {
  if (!SHA256_RE.test(sourceVkSha256)) {
    throw new Error(
      `sourceVkSha256 must be 64 lowercase hex chars, got ${JSON.stringify(
        sourceVkSha256
      )}`
    );
  }
  if (vk.nrPubinputs !== DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH) {
    throw new Error(
      `nrPubinputs: expected ${DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH}, got ${vk.nrPubinputs}`
    );
  }
  if (vk.vkIc.length !== DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH) {
    throw new Error(
      `vkIc.length: expected ${DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH}, got ${vk.vkIc.length}`
    );
  }
  assertByteArray(vk.vkAlphaG1, 64, "vkAlphaG1");
  assertByteArray(vk.vkBetaG2, 128, "vkBetaG2");
  assertByteArray(vk.vkGammeG2, 128, "vkGammeG2");
  assertByteArray(vk.vkDeltaG2, 128, "vkDeltaG2");
  vk.vkIc.forEach((entry, i) => assertByteArray(entry, 64, `vkIc[${i}]`));

  const icLabels = [
    "constant term",
    ...DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUTS_ORDER,
  ];
  const icEntries = vk.vkIc
    .map(
      (icBytes, i) =>
        `    // IC[${i}]: ${icLabels[i]}\n` +
        `    ${rustArrayLiteral(icBytes, "    ")},`
    )
    .join("\n");

  return `// AUTO-GENERATED by scripts/generate_rust_vk_deposit_note_bind_v1.ts.
//
// Circuit: DEPOSIT_NOTE_BIND_V1 — mandatory deposit value-binding relation
// (implementation unit S12, finding A1-R1).
// Source: verification_key.json (never committed; exported outside the repo).
// VK sha256: ${sourceVkSha256}
// Must match tests/fixtures/zk/deposit_note_bind_v1/artifact_manifest.json
// verification_key_hash_sha256.
//
// Status: MANDATORY. Consumed by zk_verifier::verify_deposit_note_bind_v1_proof,
// which verifies Groth16 proofs over exactly [commitment, denomination]. Every
// successful deposit_note verifies against THIS key. There is no legacy bypass,
// no runtime disable flag, no VK registry and no VK argument at any call site:
// rotation requires a program upgrade.
//
// TRUSTED SETUP: NON-PRODUCTION. This key comes from a single local Phase 2
// contribution with entropy from /dev/urandom that was never printed, stored or
// retained. It carries NO trusted-setup quality claim. A party retaining that
// Phase 2 toxic waste can forge deposit-binding proofs and thereby restore the
// A1-R1 hole in full. No hash, manifest, transcript or reproducible build can
// demonstrate destruction of that randomness.
//
// Deployment scope: devnet-only.
// Audit status:     not-audited.
// Promotion to production requires the separately governed multi-contributor
// Phase 2 ceremony defined by the contract (§2.7) — at least three independently
// controlled contributions, a public verifiable random beacon as the final
// contribution, a published re-verifiable transcript, \`snarkjs zkey verify\`
// executed by a party other than the coordinator, and independent re-export and
// byte-comparison of this module by a party other than its generator.
// Do not use on mainnet or in any environment where real funds are at risk.
//
// Field name note: vk_gamme_g2 (two m's) is an intentional typo present in the
// groth16-solana 0.2.0 crate. It must be spelled exactly this way.
//
// Do not manually edit these values. Regenerate this file from a re-verified
// verification_key.json if the circuit, setup, or artifact manifest changes.
// nr_pubinputs = 3 = IC.length = nPublic(2) + constant_term(1).
// Public input order (locked): [commitment, denomination].
//
// Do not reuse this constant for other circuits; every circuit has its own VK.

use groth16_solana::groth16::Groth16Verifyingkey;

// Consumed by zk_verifier::verify_deposit_note_bind_v1_proof. Never shared with
// or reused by any other circuit.
static DEPOSIT_NOTE_BIND_V1_VK_IC: [[u8; 64]; ${DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH}] = [
${icEntries}
];

pub(crate) static DEPOSIT_NOTE_BIND_V1_VK: Groth16Verifyingkey<'static> = Groth16Verifyingkey {
    nr_pubinputs: ${vk.nrPubinputs},
    vk_alpha_g1: ${rustArrayLiteral(vk.vkAlphaG1, "")},
    vk_beta_g2: ${rustArrayLiteral(vk.vkBetaG2, "")},
    vk_gamme_g2: ${rustArrayLiteral(vk.vkGammeG2, "")},
    vk_delta_g2: ${rustArrayLiteral(vk.vkDeltaG2, "")},
    vk_ic: &DEPOSIT_NOTE_BIND_V1_VK_IC,
};

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT in zk_verifier.rs.
    const DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT: usize = ${DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT};

    #[test]
    fn vk_nr_pubinputs_is_three() {
        assert_eq!(DEPOSIT_NOTE_BIND_V1_VK.nr_pubinputs, ${DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH});
    }

    #[test]
    fn vk_ic_length_is_three() {
        assert_eq!(DEPOSIT_NOTE_BIND_V1_VK.vk_ic.len(), ${DEPOSIT_NOTE_BIND_V1_VK_IC_LENGTH});
    }

    #[test]
    fn vk_ic_length_is_public_input_count_plus_one() {
        assert_eq!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_ic.len(),
            DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT + 1
        );
        assert_eq!(
            DEPOSIT_NOTE_BIND_V1_VK.nr_pubinputs as usize,
            DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT + 1
        );
    }
}
`;
}
