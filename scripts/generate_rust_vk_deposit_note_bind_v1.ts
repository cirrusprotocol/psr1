#!/usr/bin/env ts-node
// Generates programs/shielded_pool_anchor/src/zk_vk_deposit_note_bind_v1.rs from
// a snarkjs verification_key.json that lives outside the repository.
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.7, §2.8 — implementation unit S12.
//
// Usage:
//   npx ts-node --project tsconfig.json \
//     scripts/generate_rust_vk_deposit_note_bind_v1.ts \
//     <vk-path> <expected-sha256> <output-rs-path>
//
// The script:
//   1. Reads and SHA-256-hashes the input VK JSON file.
//   2. Fails hard if the hash does not match <expected-sha256>.
//   3. Enforces the DEPOSIT_NOTE_BIND_V1 locked shape (groth16 / bn128 /
//      nPublic = 2 / IC.length = 3) via the relation-specific encoder in
//      lib/zk_prover/vk_parser.ts, so a WITHDRAW_SOL_V1 or PRIVATE_CLAIM_V1 key
//      (nPublic 3, IC 4) is rejected rather than transcribed into the deposit
//      verifier.
//   4. Writes a self-contained candidate .rs constants module — nothing else.
//
// The raw verification_key.json is never copied into the repository.
//
// DEPOSIT_NOTE_BIND_V1 only. The WITHDRAW_SOL_V1 generator
// (scripts/generate_rust_vk.ts) and the PRIVATE_CLAIM_V1 generator
// (scripts/generate_rust_vk_private_claim_v1.ts) are frozen and are neither
// reused nor modified.
//
// TRUSTED SETUP: the devnet key this transcribes comes from a single local
// Phase 2 contribution and is NON-PRODUCTION. It bears no trusted-setup quality
// claim and is not promotable. See docs/DEPOSIT_NOTE_BIND_V1.md.

import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { encodeDepositNoteBindV1VerificationKey } from "../lib/zk_prover/vk_parser";
import { renderDepositNoteBindV1RustVkModule } from "../lib/zk_prover/deposit_note_bind_artifacts";

// ── CLI args ──────────────────────────────────────────────────────────────────

const [, , vkPath, expectedSha256, outputPath] = process.argv;

if (!vkPath || !expectedSha256 || !outputPath) {
  process.stderr.write(
    "Usage: generate_rust_vk_deposit_note_bind_v1.ts <vk-path> <expected-sha256> <output-rs-path>\n"
  );
  process.exit(1);
}

// ── Read + hash gate ──────────────────────────────────────────────────────────

let vkRaw: Buffer;
try {
  vkRaw = fs.readFileSync(vkPath);
} catch (e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  process.stderr.write(`ERROR: cannot read VK file ${vkPath}: ${msg}\n`);
  process.exit(1);
}

const actualSha256 = crypto.createHash("sha256").update(vkRaw).digest("hex");
if (!/^[0-9a-f]{64}$/.test(expectedSha256)) {
  process.stderr.write(
    `ERROR: <expected-sha256> must be 64 lowercase hex chars, got ${JSON.stringify(
      expectedSha256
    )}\n`
  );
  process.exit(1);
}
if (actualSha256 !== expectedSha256) {
  process.stderr.write(
    `ERROR: VK sha256 mismatch\n  expected ${expectedSha256}\n  actual   ${actualSha256}\n`
  );
  process.exit(1);
}

process.stdout.write(`VK_HASH_MATCH: ${actualSha256}\n`);

// ── Parse, gate, encode, render ───────────────────────────────────────────────

let rs: string;
try {
  const parsed: unknown = JSON.parse(vkRaw.toString("utf8"));
  const encoded = encodeDepositNoteBindV1VerificationKey(parsed);
  rs = renderDepositNoteBindV1RustVkModule(encoded, actualSha256);
  process.stdout.write(
    `SHAPE: nr_pubinputs=${encoded.nrPubinputs} vk_ic.length=${encoded.vkIc.length} ` +
      `alpha_g1.len=${encoded.vkAlphaG1.length} beta_g2.len=${encoded.vkBetaG2.length} ` +
      `gamme_g2.len=${encoded.vkGammeG2.length} delta_g2.len=${encoded.vkDeltaG2.length}\n`
  );
} catch (e: unknown) {
  const msg = e instanceof Error ? e.message : String(e);
  process.stderr.write(`ERROR: ${msg}\n`);
  process.exit(1);
}

// ── Write output ──────────────────────────────────────────────────────────────

const outputDir = path.dirname(outputPath);
if (!fs.existsSync(outputDir)) {
  process.stderr.write(
    `ERROR: output directory does not exist: ${outputDir}\n`
  );
  process.exit(1);
}

fs.writeFileSync(outputPath, rs, "utf8");
process.stdout.write(`WRITTEN: ${outputPath} (${rs.length} bytes)\n`);
process.stdout.write(
  "NOTE: NON-PRODUCTION devnet key — single local Phase 2 contribution; no " +
    "trusted-setup quality claim; not promotable to mainnet. Production requires " +
    "the separately governed multi-contributor Phase 2 ceremony (contract §2.7).\n"
);
