#!/usr/bin/env ts-node
// PSR-1 Lite V1 — B10 Rust VK constants generator (F-06).
//
// Turns an ALREADY-EXPORTED snarkjs verification_key.json into the text of the Rust
// constants module F-07, `programs/shielded_pool_anchor/src/zk_vk_psr1_lite_v1.rs`,
// which B12 will consume and B10 wires to nothing (§28 VK-10, §36 F-06 / F-07).
//
// Usage:
//   npx ts-node --project tsconfig.json scripts/generate_rust_vk_psr1_lite_v1.ts \
//     <vk-path> <expected-sha256> <output-rs-path>
//
// TRANSCRIPTION ONLY. This file runs no trusted setup, contributes to no zkey, exports
// no key, generates and verifies no proof, reads no ptau, draws no randomness and starts
// no subprocess. The VK it reads exists only as the export of a real final zkey (VK-01,
// VK-08); nothing here fabricates, pads, truncates or repairs one.
//
// A PSR-SPECIFIC WRAPPER OF THE PRIVATE_CLAIM_V1 PATTERN (§35). The invocation shape is
// copied from `scripts/generate_rust_vk_private_claim_v1.ts`, and the rendered module
// follows `zk_vk_private_claim_v1.rs` exactly (VK-10): the same `Groth16Verifyingkey`
// struct literal, the same separate `static` IC table, the same sixteen-bytes-per-line
// decimal byte literals, the same header discipline and the same in-module tests. Only
// the names, the public-input count, the IC length and the IC labels are PSR-specific.
// The §36 plan gives F-06 ONE file and no `lib/` companion, so the encode and render
// steps that `private_claim_vk_generator.ts` keeps in `lib/` live here.
//
// NO SECOND AUTHORITY. Every rule this file applies has an owner, and is imported:
//   - the shape gate — protocol "groth16", curve exactly "bn128", nPublic = 1,
//     IC.length = 2 — is F-04's `assertPsr1VkShape`, reading F-11's two PSR constants;
//   - point shape, affine z, strict decimal parsing, BN254 Fq membership and the byte
//     layout are F-11's `encodeSnarkjsG1Point` / `encodeSnarkjsG2Point` (§35 REUSE_AS_IS);
//   - the IC labels are F-17's `PSR1_LITE_V1_PUBLIC_INPUTS_ORDER`;
//   - the module path, this generator's path, the manifest path, the circuit and
//     relation names and the two trust-posture labels are F-04's.
// Each owner keeps its own curve spelling: snarkjs and F-04 say "bn128", and that is
// the only spelling admitted. The R1CS header's "bn-128" and the prose "BN254" are
// neither accepted here nor normalized into it.
//
// EVERY TRANSFORMATION IS INHERITED, AND THERE ARE ONLY THESE (§28 VK-05, §30):
//   decimal string        -> 32-byte big-endian (`bigintToBytes32BE`, through F-11)
//   G1 [x, y, "1"]        -> x_BE || y_BE, NOT negated (only proof_a is negated)
//   G2 [[x.c0, x.c1], [y.c0, y.c1], ["1", "0"]]
//                         -> x.c1 || x.c0 || y.c1 || y.c0 (snarkjs is real-first;
//                            EIP-197 and groth16-solana are imaginary-first)
//   projective z other than "1" / ["1", "0"] -> REFUSED, never normalized
//   nr_pubinputs          =  IC.length = nPublic + 1 (the precedent's convention)
// No precomputation, no reduction, no negation and no reordering of IC. On-curve and
// subgroup membership are not checked: F-11 states that it does not check them, and no
// clause assigns them to F-06.
//
// IC INDEX MAPPING (locked; snarkjs IC[i] corresponds to public.json[i-1]):
//   IC[0] = constant term
//   IC[1] = BIND, the single public signal (§29)
// The labels are taken from the order constant, never retyped here.
//
// OUTPUT PLACEMENT IS DECIDED ON THE REAL TARGET, NOT THE SPELLING — the lesson F-05's
// P-13 closed. Inside this repository the generator writes exactly one location, F-04's
// `PSR1_LITE_V1_RUST_MODULE` (the F-07 path), and only when that path is named
// directly: §32 and the closed §36 plan leave no other generated file in committed
// space. Everywhere else the canonical destination must lie outside the repository. An
// output path that is itself a symbolic link is refused whatever it points at, a
// dangling one included, so an external-looking name can never create F-07 through a
// link. The output directory must already exist, as in the precedent; nothing is
// created on the way to it.
//
// WRITE DISCIPLINE. Nothing is written until the VK has passed the hash gate, the shape
// gate and the encoding and the module is fully rendered. The text then goes to an
// exclusive temporary file beside the target, is flushed, and is read back and compared
// with the rendered bytes while the previous destination is still in place. Only then is
// it renamed over the target: the rename is the commit point and the last step that can
// fail, so a failed run leaves the previous destination byte-for-byte as it was (or no
// destination at all) and never a truncated module, and a hard-linked destination is
// replaced rather than written through. A failed run exits non-zero and never prints
// WRITTEN, so stale bytes are never reported as a result. This is not a defence against
// concurrent hostile mutation of the directory between the check and the rename, and
// none is claimed.
//
// DETERMINISM. The module text is a pure function of the VK's bytes — through their
// SHA-256 and the encoded points — and of the imported constants. No timestamp, no path,
// no environment value and no object-iteration order reaches it.

import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";

import {
  PSR1_LITE_V1_AUDIT_STATUS,
  PSR1_LITE_V1_CIRCUIT_NAME,
  PSR1_LITE_V1_DEPLOYMENT_SCOPE,
  PSR1_LITE_V1_MANIFEST_PATH,
  PSR1_LITE_V1_RELATION_IDENTIFIER,
  PSR1_LITE_V1_RUST_MODULE,
  PSR1_LITE_V1_TRANSCRIPTION_GENERATOR,
  assertPsr1VkShape,
} from "../lib/psr1/artifact_manifest";
import { PSR1_LITE_V1_PUBLIC_INPUTS_ORDER } from "../lib/zk_prover/public_inputs";
import {
  EncodedGroth16VerifyingKey,
  PSR1_LITE_V1_PUBLIC_INPUT_COUNT,
  PSR1_LITE_V1_VK_IC_LENGTH,
  encodeSnarkjsG1Point,
  encodeSnarkjsG2Point,
} from "../lib/zk_prover/vk_parser";

// ── Constants ─────────────────────────────────────────────────────────────────

const USAGE =
  "Usage: generate_rust_vk_psr1_lite_v1.ts <vk-path> <expected-sha256> <output-rs-path>\n";

/** A SHA-256 digest as the manifest records it: 64 lowercase hex characters. */
const SHA256_HEX = /^[0-9a-f]{64}$/;

/** IC[0] is the Groth16 constant term; IC[i >= 1] follow the locked order. */
const IC_LABELS: readonly string[] = Object.freeze([
  "constant term",
  ...PSR1_LITE_V1_PUBLIC_INPUTS_ORDER,
]);

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function sha256Hex(bytes: Buffer | Uint8Array): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

// ── Encoding ──────────────────────────────────────────────────────────────────

/**
 * Validate and encode a parsed PSR1_LITE_V1 verification key.
 *
 * Gate order, as in the precedent:
 *   1. F-04's PSR-1 shape gate (groth16 / bn128 / nPublic = 1 / IC.length = 2). A VK of
 *      any other shape is refused here and is never transcribed.
 *   2. Point encoding through F-11's shared byte discipline, which refuses a malformed
 *      point, a projective z, a non-decimal coordinate or one outside BN254 Fq.
 *
 * Each rendered field is read ONCE, and every encoded point comes from that one read.
 * The IC count is re-asserted on the ENCODED result by the renderer, so no later read of
 * the input can turn an admitted two-entry IC into a different rendered one.
 */
export function encodePsr1LiteV1VerificationKey(
  vk: unknown
): EncodedGroth16VerifyingKey {
  assertPsr1VkShape(vk);

  const obj = vk as Record<string, unknown>;
  const alpha = obj["vk_alpha_1"];
  const beta = obj["vk_beta_2"];
  const gamma = obj["vk_gamma_2"];
  const delta = obj["vk_delta_2"];
  const ic = obj["IC"];
  if (!Array.isArray(ic))
    throw new Error(`vk.IC: expected an array, got ${JSON.stringify(ic)}`);

  return {
    nrPubinputs: PSR1_LITE_V1_VK_IC_LENGTH,
    vkAlphaG1: encodeSnarkjsG1Point(alpha, "vk.vk_alpha_1"),
    vkBetaG2: encodeSnarkjsG2Point(beta, "vk.vk_beta_2"),
    vkGammeG2: encodeSnarkjsG2Point(gamma, "vk.vk_gamma_2"),
    vkDeltaG2: encodeSnarkjsG2Point(delta, "vk.vk_delta_2"),
    vkIc: ic.map((item: unknown, i: number) =>
      encodeSnarkjsG1Point(item, `vk.IC[${i}]`)
    ),
  };
}

// ── Rust module rendering ─────────────────────────────────────────────────────

function fmtBytes(bytes: readonly number[], indent: string): string {
  // Multi-line Rust byte array literal, 16 bytes per line (the withdraw and
  // private_claim generators' formatting convention).
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.slice(i, i + 16);
    lines.push(indent + "    " + chunk.map((b) => String(b)).join(", ") + ",");
  }
  return lines.join("\n");
}

function rustArrayLiteral(bytes: readonly number[], indent: string): string {
  return `[\n${fmtBytes(bytes, indent)}\n${indent}]`;
}

function assertByteArray(
  bytes: unknown,
  expectedLength: number,
  label: string
): void {
  if (!Array.isArray(bytes) || bytes.length !== expectedLength)
    throw new Error(
      `${label}: expected ${expectedLength} bytes, got ${
        Array.isArray(bytes) ? bytes.length : typeof bytes
      }`
    );
  for (let i = 0; i < bytes.length; i += 1) {
    const b: unknown = bytes[i];
    if (typeof b !== "number" || !Number.isInteger(b) || b < 0 || b > 255)
      throw new Error(`${label}[${i}]: not a byte: ${JSON.stringify(b)}`);
  }
}

/**
 * Render the Rust constants module for a validated, encoded PSR1_LITE_V1 VK.
 *
 * `sourceVkSha256` must be the (already gate-checked) lowercase SHA-256 of the raw
 * verification_key.json. The rendered text is the ONLY artifact this generator
 * produces; the raw VK is never copied.
 */
export function renderPsr1LiteV1RustVkModule(
  vk: EncodedGroth16VerifyingKey,
  sourceVkSha256: string
): string {
  if (!SHA256_HEX.test(sourceVkSha256))
    throw new Error(
      `sourceVkSha256 must be 64 lowercase hex chars, got ` +
        `${JSON.stringify(sourceVkSha256)}`
    );
  if (IC_LABELS.length !== PSR1_LITE_V1_VK_IC_LENGTH)
    throw new Error(
      `internal: ${IC_LABELS.length} IC labels from the locked order, but ` +
        `PSR1_LITE_V1_VK_IC_LENGTH is ${PSR1_LITE_V1_VK_IC_LENGTH}`
    );
  if (vk.nrPubinputs !== PSR1_LITE_V1_VK_IC_LENGTH)
    throw new Error(
      `nrPubinputs: expected ${PSR1_LITE_V1_VK_IC_LENGTH}, got ${vk.nrPubinputs}`
    );
  if (!Array.isArray(vk.vkIc) || vk.vkIc.length !== PSR1_LITE_V1_VK_IC_LENGTH)
    throw new Error(
      `vkIc.length: expected ${PSR1_LITE_V1_VK_IC_LENGTH}, got ${
        Array.isArray(vk.vkIc) ? vk.vkIc.length : typeof vk.vkIc
      }`
    );
  assertByteArray(vk.vkAlphaG1, 64, "vkAlphaG1");
  assertByteArray(vk.vkBetaG2, 128, "vkBetaG2");
  assertByteArray(vk.vkGammeG2, 128, "vkGammeG2");
  assertByteArray(vk.vkDeltaG2, 128, "vkDeltaG2");
  for (let i = 0; i < vk.vkIc.length; i += 1)
    assertByteArray(vk.vkIc[i], 64, `vkIc[${i}]`);

  const icLength = PSR1_LITE_V1_VK_IC_LENGTH;
  const publicInputCount = PSR1_LITE_V1_PUBLIC_INPUT_COUNT;
  const order = PSR1_LITE_V1_PUBLIC_INPUTS_ORDER.join(", ");
  const icEntries = vk.vkIc
    .map(
      (icBytes, i) =>
        `    // IC[${i}]: ${IC_LABELS[i]}\n` +
        `    ${rustArrayLiteral(icBytes, "    ")},`
    )
    .join("\n");

  return `// AUTO-GENERATED by ${PSR1_LITE_V1_TRANSCRIPTION_GENERATOR}.
//
// Circuit: ${PSR1_LITE_V1_CIRCUIT_NAME} (relation ${PSR1_LITE_V1_RELATION_IDENTIFIER}) — B10
// representation, wired to nothing.
// Source: verification_key.json exported from the final zkey (never committed;
// retained OUTSIDE the repository with the proving artifacts per the B10 retention
// policy).
// VK sha256: ${sourceVkSha256}
// Must match ${PSR1_LITE_V1_MANIFEST_PATH}
// verification_key_hash_sha256.
//
// Status: NOT INTEGRATED. B10 generates this module and wires it to nothing: there is
// no PSR entry in zk_verifier.rs, and the on-chain verification that will consume
// PSR1_LITE_V1_VK is B12's. The source key comes from a single-contributor Phase 2,
// an explicit non-production posture — NOT a production trusted setup, not
// promotable, and not a mainnet key.
// A valid proof is not privacy.
//
// Deployment scope: ${PSR1_LITE_V1_DEPLOYMENT_SCOPE}.
// Audit status:     ${PSR1_LITE_V1_AUDIT_STATUS}.
// Do not use on mainnet or in any environment where real funds are at risk.
//
// Field name note: vk_gamme_g2 (two m's) is an intentional typo present in the
// groth16-solana 0.2.0 crate. It must be spelled exactly this way.
//
// Do not manually edit these values. Regenerate this file from a re-verified
// verification_key.json if the circuit, setup, or artifact manifest changes.
// nr_pubinputs = ${icLength} = IC.length = nPublic(${publicInputCount}) + constant_term(1).
// Public input order (locked): [${order}].
//
// VK rotation requires regeneration plus a program upgrade.
// Do not reuse this constant for other circuits; every circuit has its own VK.

use groth16_solana::groth16::Groth16Verifyingkey;

// Wired to nothing in B10; the B12 verifier entry will consume it. Never shared with
// or reused by any other circuit.
static PSR1_LITE_V1_VK_IC: [[u8; 64]; ${icLength}] = [
${icEntries}
];

pub(crate) static PSR1_LITE_V1_VK: Groth16Verifyingkey<'static> = Groth16Verifyingkey {
    nr_pubinputs: ${vk.nrPubinputs},
    vk_alpha_g1: ${rustArrayLiteral(vk.vkAlphaG1, "")},
    vk_beta_g2: ${rustArrayLiteral(vk.vkBetaG2, "")},
    vk_gamme_g2: ${rustArrayLiteral(vk.vkGammeG2, "")},
    vk_delta_g2: ${rustArrayLiteral(vk.vkDeltaG2, "")},
    vk_ic: &PSR1_LITE_V1_VK_IC,
};

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors PSR1_LITE_V1_PUBLIC_INPUT_COUNT in lib/zk_prover/vk_parser.ts (the B09
    // circuit declares exactly one public input, BIND).
    const PSR1_LITE_V1_PUBLIC_INPUT_COUNT: usize = ${publicInputCount};

    #[test]
    fn vk_nr_pubinputs_is_${icLength}() {
        assert_eq!(PSR1_LITE_V1_VK.nr_pubinputs, ${icLength});
    }

    #[test]
    fn vk_ic_length_is_${icLength}() {
        assert_eq!(PSR1_LITE_V1_VK.vk_ic.len(), ${icLength});
    }

    #[test]
    fn vk_ic_length_is_public_input_count_plus_one() {
        assert_eq!(
            PSR1_LITE_V1_VK.vk_ic.len(),
            PSR1_LITE_V1_PUBLIC_INPUT_COUNT + 1
        );
        assert_eq!(
            PSR1_LITE_V1_VK.nr_pubinputs as usize,
            PSR1_LITE_V1_PUBLIC_INPUT_COUNT + 1
        );
    }
}
`;
}

// ── Output placement ──────────────────────────────────────────────────────────

interface AdmittedOutput {
  /** The real location the module will occupy: canonical directory + file name. */
  readonly canonical: string;
  /** True only for F-04's `PSR1_LITE_V1_RUST_MODULE` inside this repository. */
  readonly isRustModule: boolean;
}

/**
 * Decide, before anything is read or written, where the module would really land.
 *
 * The final component is judged with `lstat`, so a link — dangling or not — is refused
 * as itself rather than followed. The directory is judged by its `realpath`, so a
 * linked ancestor cannot carry a write into the repository under an external name.
 */
function admitOutputPath(
  requested: string,
  repoRoot: string,
  vkPath: string
): AdmittedOutput {
  const absolute = path.resolve(requested);
  const base = path.basename(absolute);
  if (base.length === 0 || path.dirname(absolute) === absolute)
    throw new Error(`the output path names no file: ${requested}`);

  let existing: fs.Stats | undefined;
  try {
    existing = fs.lstatSync(absolute);
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT")
      throw new Error(
        `cannot inspect the output path ${absolute}: ${errText(e)}`
      );
  }
  if (existing !== undefined && existing.isSymbolicLink())
    throw new Error(
      `the output path is a symbolic link and is refused whatever it points at: ` +
        `${absolute}`
    );
  if (existing !== undefined && !existing.isFile())
    throw new Error(
      `the output path exists and is not a regular file: ${absolute}`
    );

  const lexicalDirectory = path.dirname(absolute);
  let directory: string;
  try {
    directory = fs.realpathSync(lexicalDirectory);
  } catch (e: unknown) {
    throw new Error(
      `output directory does not exist: ${lexicalDirectory} (${errText(e)})`
    );
  }
  if (!fs.statSync(directory).isDirectory())
    throw new Error(`the output directory is not a directory: ${directory}`);
  const canonical = path.join(directory, base);

  let root: string;
  try {
    root = fs.realpathSync(repoRoot);
  } catch (e: unknown) {
    throw new Error(`the repository root does not resolve: ${errText(e)}`);
  }
  const inside = canonical === root || canonical.startsWith(root + path.sep);
  if (inside) {
    const rustModule = path.join(root, PSR1_LITE_V1_RUST_MODULE);
    if (canonical !== rustModule)
      throw new Error(
        `the output's canonical location ${canonical} is inside the repository but ` +
          `is not ${PSR1_LITE_V1_RUST_MODULE}, the one generated file the B10 plan ` +
          `places in committed space`
      );
    if (absolute !== canonical)
      throw new Error(
        `the output reaches ${PSR1_LITE_V1_RUST_MODULE} through a link ` +
          `(${absolute} -> ${canonical}); the module is written only when named directly`
      );
  }

  let vkCanonical: string | undefined;
  try {
    vkCanonical = fs.realpathSync(vkPath);
  } catch {
    // An unreadable VK is refused when it is read; there is nothing to compare here.
  }
  if (vkCanonical !== undefined && vkCanonical === canonical)
    throw new Error(
      `the output path is the verification key being transcribed: ${canonical}`
    );

  return { canonical, isRustModule: inside };
}

/**
 * Replace `target` with `bytes`, or leave it exactly as it was.
 *
 * The temporary file is opened exclusively (`wx`), so a pre-existing file or link at
 * that name is an error rather than something written through, and only a temporary
 * file this call created is ever removed. Every check runs on the temporary file BEFORE
 * the rename, so the rename is the commit point: a temporary file that cannot be read
 * back as exactly `bytes` — a restrictive umask leaves it unreadable, for one — fails
 * the run with the destination untouched.
 */
function writeAtomically(target: string, bytes: Buffer): void {
  const temp = path.join(
    path.dirname(target),
    `.${path.basename(target)}.${process.pid}.tmp`
  );
  let fd: number | undefined;
  let created = false;
  try {
    fd = fs.openSync(temp, "wx");
    created = true;
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    const intact =
      fs.lstatSync(temp).isFile() && fs.readFileSync(temp).equals(bytes);
    if (!intact)
      throw new Error(
        `${temp} does not hold the rendered module; ${target} is unchanged`
      );
    fs.renameSync(temp, target);
    created = false;
  } finally {
    if (fd !== undefined)
      try {
        fs.closeSync(fd);
      } catch {
        // Already failing; the original error is the one reported.
      }
    if (created)
      try {
        fs.unlinkSync(temp);
      } catch {
        // Already failing; the original error is the one reported.
      }
  }
}

// ── CLI ───────────────────────────────────────────────────────────────────────

function main(argv: readonly string[]): number {
  if (argv.length !== 3 || argv.some((a) => a.length === 0)) {
    process.stderr.write(USAGE);
    return 1;
  }
  const [vkPath, expectedSha256, outputPath] = argv;
  if (!SHA256_HEX.test(expectedSha256)) {
    process.stderr.write(
      `ERROR: <expected-sha256> must be 64 lowercase hex chars, got ` +
        `${JSON.stringify(expectedSha256)}\n`
    );
    return 1;
  }

  // ── Placement, decided before the VK is read ────────────────────────────────
  // This file lives in scripts/, so the repository root is its parent directory.
  let target: AdmittedOutput;
  try {
    target = admitOutputPath(outputPath, path.resolve(__dirname, ".."), vkPath);
  } catch (e: unknown) {
    process.stderr.write(`ERROR: ${errText(e)}\n`);
    return 1;
  }

  // ── Read + hash gate ────────────────────────────────────────────────────────
  let vkRaw: Buffer;
  try {
    vkRaw = fs.readFileSync(vkPath);
  } catch (e: unknown) {
    process.stderr.write(
      `ERROR: cannot read VK file ${vkPath}: ${errText(e)}\n`
    );
    return 1;
  }
  const actualSha256 = sha256Hex(vkRaw);
  if (actualSha256 !== expectedSha256) {
    process.stderr.write(
      `ERROR: VK sha256 mismatch\n  expected ${expectedSha256}\n  actual   ${actualSha256}\n`
    );
    return 1;
  }
  process.stdout.write(`VK_HASH_MATCH: ${actualSha256}\n`);

  // ── Parse, gate, encode, render ─────────────────────────────────────────────
  let rs: string;
  try {
    const parsed: unknown = JSON.parse(vkRaw.toString("utf8"));
    const encoded = encodePsr1LiteV1VerificationKey(parsed);
    rs = renderPsr1LiteV1RustVkModule(encoded, actualSha256);
    process.stdout.write(
      `SHAPE: nr_pubinputs=${encoded.nrPubinputs} vk_ic.length=${encoded.vkIc.length} ` +
        `alpha_g1.len=${encoded.vkAlphaG1.length} beta_g2.len=${encoded.vkBetaG2.length} ` +
        `gamme_g2.len=${encoded.vkGammeG2.length} delta_g2.len=${encoded.vkDeltaG2.length}\n`
    );
  } catch (e: unknown) {
    process.stderr.write(`ERROR: ${errText(e)}\n`);
    return 1;
  }

  // ── Write: confirmed on the temporary file, committed by the rename ─────────
  const expected = Buffer.from(rs, "utf8");
  try {
    writeAtomically(target.canonical, expected);
  } catch (e: unknown) {
    process.stderr.write(`ERROR: ${errText(e)}\n`);
    return 1;
  }

  process.stdout.write(
    `WRITTEN: ${target.canonical} (${expected.length} bytes, sha256 ` +
      `${sha256Hex(expected)}; ${
        target.isRustModule
          ? PSR1_LITE_V1_RUST_MODULE
          : "outside the repository"
      })\n`
  );
  process.stdout.write(
    "NOTE: B10 module, wired to nothing; B12 consumes it. Single-contributor " +
      "Phase 2 — not a production trusted setup; not promotable to mainnet.\n"
  );
  return 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
