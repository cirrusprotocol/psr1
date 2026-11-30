//! LiteSVM integration test: mandatory DEPOSIT_NOTE_BIND_V1 deposit binding.
//!
//! Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//!            (revision 3) §2, §7 (gates G14–G24), §9 (OIM-1) — unit S12.
//!
//! Covers, against the REAL non-mock SBF artifact:
//!
//!   G14  valid bind proof accepted; leaf appended; B += D; total_deposits += D
//!   G15  wrong denomination rejected              (the core A1-R1 gate)
//!   G16  modified commitment rejected
//!   G17  malformed proof rejected
//!   G18  wrong relation / wrong VK rejected
//!   G19  cross-value attack rejected
//!   G20  every failure leaves no residue
//!   G21  pre-verifier rejections fire before verification
//!   G22  deposit -> canonical admission -> real WITHDRAW_SOL_V1 withdrawal
//!   G23  replay / duplicate-commitment semantics
//!   G24  no mock-verifier branch in the deposit path
//!   OIM-1 single-instruction compute-budget go/no-go measurement
//!
//! These tests are `#[ignore]` because they need a prebuilt BPF artifact:
//!
//!   anchor build
//!   cargo test -p shielded_pool_anchor --test litesvm_deposit_note_bind \
//!       -- --ignored --nocapture

use litesvm::LiteSVM;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::{AccountMeta, Address, Instruction, Message, Signature, Transaction};

// ── DEPOSIT_NOTE_BIND_V1 proofs (real, generated from the committed circuit) ──
// Encoding: proof_a = G1(x_BE‖neg_y_BE), proof_b = G2(xc1‖xc0‖yc1‖yc0 each BE),
//           proof_c = G1(x_BE‖y_BE). Produced by proof_encoder.ts.
//
// Groth16 proving is randomized, so CI asserts ACCEPTANCE, never byte-equality
// against a regenerated proof. All three come from the PUBLIC test secret 12345
// and never from a value that will hold funds.
// --- canonical_1e9 ---
const CANON_PROOF_A: [u8; 64] = [
    0x0a, 0x2c, 0x91, 0x44, 0xe4, 0x21, 0xf4, 0x40, 0x05, 0xf1, 0xfe, 0x89,
    0x7e, 0x1f, 0xbe, 0x5c, 0xe8, 0xc8, 0x81, 0x04, 0xdf, 0x1e, 0x64, 0xcd,
    0xc0, 0x7e, 0x6d, 0x9d, 0xc9, 0x63, 0x33, 0x32, 0x29, 0x14, 0x75, 0x99,
    0x4e, 0xee, 0xdc, 0xb9, 0x92, 0xa9, 0x4c, 0xca, 0x8d, 0xd7, 0x3c, 0x12,
    0xc8, 0x8d, 0xd2, 0x95, 0xc8, 0x0c, 0x66, 0x9d, 0x87, 0xa2, 0x8c, 0x09,
    0xd1, 0x13, 0x55, 0xd5,
];
const CANON_PROOF_B: [u8; 128] = [
    0x02, 0xa9, 0xcd, 0x8a, 0xb3, 0x95, 0x9c, 0x1b, 0x2a, 0x64, 0x8e, 0x3f,
    0xee, 0xbb, 0x5f, 0x9f, 0x92, 0xed, 0x80, 0xb7, 0x74, 0x3e, 0xd3, 0x1f,
    0x66, 0x78, 0x07, 0xe5, 0xda, 0x8b, 0x77, 0xab, 0x0b, 0xd4, 0xcb, 0x76,
    0x65, 0x95, 0xf5, 0x90, 0xbf, 0xe5, 0xe8, 0x05, 0x5b, 0x48, 0x47, 0x84,
    0x72, 0xa1, 0x60, 0x1f, 0x3f, 0x1e, 0xe9, 0x77, 0x1f, 0xe0, 0x9c, 0x1a,
    0x6d, 0x3d, 0x4b, 0x3e, 0x11, 0xc5, 0xcd, 0x94, 0x2e, 0x51, 0x81, 0xfa,
    0x6d, 0x52, 0x1d, 0x5d, 0xf1, 0x54, 0x78, 0x79, 0x18, 0xe4, 0x8c, 0xd6,
    0x0c, 0x53, 0x63, 0x5f, 0xd6, 0x9f, 0xe5, 0x71, 0x58, 0x03, 0xb5, 0x76,
    0x1a, 0xe4, 0xe2, 0xff, 0x71, 0xe3, 0xa6, 0x3d, 0x68, 0xc7, 0xfa, 0xb8,
    0x59, 0xa3, 0xd1, 0x4c, 0xbb, 0xe8, 0x77, 0x26, 0xc9, 0x10, 0x91, 0xe0,
    0x0b, 0xbd, 0xe2, 0xfd, 0x27, 0xa0, 0xbe, 0xba,
];
const CANON_PROOF_C: [u8; 64] = [
    0x20, 0x5e, 0x34, 0x4d, 0x1b, 0x28, 0x56, 0x2f, 0x34, 0x11, 0xc1, 0xa1,
    0x98, 0x0b, 0xde, 0x52, 0xa2, 0x9e, 0x6a, 0x7d, 0xc4, 0x2d, 0xd2, 0x5a,
    0xf8, 0x8f, 0x92, 0xd6, 0x51, 0x86, 0xeb, 0x60, 0x09, 0x38, 0x2b, 0x9d,
    0x14, 0xfd, 0x32, 0x6a, 0x71, 0x0a, 0x5f, 0x7d, 0xb8, 0x0a, 0x02, 0xb1,
    0xfe, 0xb4, 0x68, 0x8a, 0x4c, 0x58, 0xc8, 0xcf, 0x15, 0x2a, 0xab, 0x06,
    0x6b, 0x18, 0x1c, 0x08,
];

// --- bucket_1000 ---
const D1K_PROOF_A: [u8; 64] = [
    0x25, 0x93, 0xe4, 0x5a, 0x4b, 0x91, 0xe0, 0x94, 0x65, 0x4b, 0xf7, 0xaf,
    0x7a, 0xc4, 0x9a, 0xa4, 0x56, 0xca, 0x73, 0x90, 0x2d, 0x11, 0x10, 0x23,
    0x44, 0x3e, 0xaf, 0x70, 0xb8, 0xc8, 0xd8, 0x08, 0x2b, 0x7d, 0x21, 0xbf,
    0x03, 0xb4, 0x02, 0xa9, 0x68, 0x41, 0x4e, 0x77, 0xcb, 0xa6, 0x83, 0xc8,
    0x84, 0xfe, 0xf8, 0x54, 0xa7, 0x65, 0x98, 0x2c, 0x44, 0xdf, 0x90, 0xe4,
    0xe6, 0xeb, 0x57, 0x19,
];
const D1K_PROOF_B: [u8; 128] = [
    0x08, 0x44, 0x0e, 0x29, 0x5d, 0x29, 0x5a, 0x92, 0xce, 0x73, 0xa9, 0x39,
    0xa3, 0xbc, 0xdb, 0xfc, 0xa1, 0x77, 0xa6, 0xe3, 0x03, 0x4a, 0x7a, 0xcd,
    0xa5, 0x49, 0xc6, 0x5b, 0x3e, 0x19, 0x26, 0x4b, 0x10, 0xad, 0x2b, 0xd5,
    0x47, 0x79, 0x64, 0x75, 0x57, 0x6f, 0xe6, 0xe5, 0xca, 0x06, 0x6b, 0x86,
    0x0f, 0x7c, 0x52, 0x20, 0xf6, 0x86, 0xce, 0x7f, 0xad, 0x0a, 0x65, 0x48,
    0x06, 0x76, 0x4e, 0x86, 0x2a, 0xe4, 0x57, 0xcc, 0x99, 0xd6, 0xda, 0x75,
    0x6d, 0x05, 0xdd, 0xe1, 0xd6, 0x6e, 0xe8, 0x64, 0x6e, 0x37, 0x64, 0x09,
    0xab, 0x2d, 0xb9, 0x76, 0xf9, 0x89, 0x9e, 0xb6, 0x10, 0xb9, 0xeb, 0x73,
    0x26, 0xf2, 0xfd, 0x1a, 0x3b, 0xf5, 0x73, 0x6c, 0xc6, 0x00, 0x51, 0xdc,
    0x8a, 0x37, 0x54, 0xc4, 0x7c, 0x30, 0xe5, 0xe6, 0x14, 0xb2, 0x5d, 0x37,
    0x72, 0xfe, 0xc4, 0x23, 0x1e, 0xea, 0xd9, 0x57,
];
const D1K_PROOF_C: [u8; 64] = [
    0x1e, 0xc7, 0x7b, 0xd5, 0x9c, 0x7a, 0x22, 0xd1, 0xfe, 0xe2, 0xd0, 0xc2,
    0x08, 0x4d, 0x29, 0xce, 0x4f, 0xec, 0xa2, 0x9c, 0x74, 0x0e, 0x6f, 0xe4,
    0x37, 0xc0, 0x9b, 0x04, 0x26, 0x7a, 0x1a, 0x5a, 0x21, 0x61, 0xe4, 0x3a,
    0x88, 0x89, 0x45, 0x56, 0x20, 0x69, 0x0c, 0x27, 0x49, 0xcc, 0xaf, 0x11,
    0x36, 0x2b, 0x3c, 0xe1, 0x68, 0x3f, 0x67, 0x33, 0xb9, 0x3c, 0x17, 0x44,
    0xa7, 0x25, 0xf3, 0xbc,
];

// --- bucket_100e9 ---
const D100E9_PROOF_A: [u8; 64] = [
    0x1e, 0x9d, 0x93, 0xc6, 0x44, 0x1c, 0xc8, 0xe2, 0x9b, 0x76, 0x9d, 0xe5,
    0x76, 0x5a, 0x4d, 0xbb, 0xbb, 0x44, 0xb1, 0x7e, 0xbf, 0xa7, 0x13, 0x5d,
    0x2a, 0x13, 0x89, 0x22, 0x1c, 0x1b, 0x6e, 0xdc, 0x1d, 0x0b, 0x85, 0x4d,
    0x7d, 0x91, 0x6c, 0x9e, 0xa8, 0xa5, 0xfa, 0xda, 0x82, 0x15, 0x41, 0x2e,
    0xbf, 0x20, 0x53, 0x8d, 0x07, 0x50, 0x4d, 0xc7, 0x84, 0x87, 0x4e, 0x19,
    0xac, 0xc2, 0x0d, 0x4e,
];
const D100E9_PROOF_B: [u8; 128] = [
    0x19, 0xc7, 0xbc, 0x4b, 0x76, 0x3a, 0x5d, 0x8f, 0x09, 0x61, 0x17, 0xdf,
    0x9c, 0xa6, 0xbf, 0x48, 0x65, 0xdc, 0xa3, 0x7a, 0xd3, 0xe8, 0xbf, 0x4c,
    0xec, 0x1d, 0xd5, 0x26, 0xab, 0xe9, 0x9e, 0xe2, 0x20, 0x4c, 0x36, 0xdc,
    0x50, 0x28, 0x7e, 0x1a, 0xf9, 0xd6, 0xac, 0xdb, 0x8a, 0x26, 0x47, 0x07,
    0x09, 0xec, 0x6e, 0x4e, 0x71, 0x81, 0x33, 0x0a, 0x0f, 0x9c, 0xfb, 0x0f,
    0x0d, 0x4d, 0x53, 0x25, 0x25, 0x97, 0x89, 0x58, 0x66, 0x2f, 0xc7, 0x73,
    0x4b, 0x76, 0xb4, 0xca, 0x27, 0x64, 0x4e, 0x9e, 0xd5, 0xfc, 0xf5, 0x9c,
    0x87, 0xb0, 0x1a, 0xa8, 0xfe, 0x78, 0xf4, 0x24, 0x21, 0x01, 0x5f, 0xf9,
    0x0c, 0x3e, 0x12, 0xe1, 0xc7, 0xf6, 0x92, 0x88, 0x27, 0x8e, 0x09, 0xeb,
    0x13, 0x96, 0x5e, 0x01, 0x04, 0xa5, 0xa6, 0x81, 0xe1, 0x8d, 0x97, 0x7d,
    0x4d, 0x2e, 0x73, 0x4f, 0x7f, 0x4e, 0x0f, 0x03,
];
const D100E9_PROOF_C: [u8; 64] = [
    0x11, 0x3a, 0x7e, 0x7d, 0xb3, 0x72, 0xe2, 0x7d, 0x2c, 0xba, 0xab, 0x35,
    0x71, 0xe3, 0x1a, 0x20, 0xa0, 0x72, 0xad, 0xa9, 0x16, 0x56, 0xa0, 0x3c,
    0xbe, 0x51, 0x6c, 0x87, 0xdf, 0xd7, 0x4d, 0x96, 0x19, 0xf6, 0x54, 0x77,
    0xc9, 0x69, 0x5f, 0xc0, 0x5c, 0xca, 0x77, 0x7b, 0x28, 0x1a, 0x92, 0x9a,
    0xc7, 0x88, 0x65, 0xcd, 0x31, 0x77, 0xb9, 0x84, 0x53, 0x10, 0xc3, 0xb5,
    0xee, 0x2c, 0xb3, 0x80,
];

const CLAIM_PROOF_A: [u8; 64] = [
    0x03, 0x6c, 0x50, 0xae, 0x57, 0xd1, 0x32, 0xfd, 0x26, 0xc3, 0xd1, 0x3b, 0xbf, 0x14, 0xb5,
    0x6a, 0x3c, 0xe8, 0x89, 0x89, 0x26, 0x42, 0x99, 0xf2, 0xfc, 0x90, 0xb3, 0x1e, 0x55, 0x21,
    0x84, 0x46, 0x07, 0xed, 0xbe, 0x28, 0xc7, 0xcf, 0xdb, 0x79, 0xce, 0x22, 0x15, 0x7b, 0xd8,
    0x8a, 0x94, 0x22, 0x0d, 0xe3, 0xb8, 0x26, 0x93, 0x9e, 0xbd, 0x80, 0xe4, 0x55, 0x1f, 0x8f,
    0xa1, 0xf5, 0xc3, 0x41,
];

const CLAIM_PROOF_B: [u8; 128] = [
    0x20, 0x1a, 0x2d, 0x47, 0x37, 0xc9, 0x13, 0x07, 0x60, 0x31, 0x2b, 0xde, 0xd7, 0x67, 0xf8,
    0x9d, 0xeb, 0xd4, 0x70, 0x14, 0x88, 0xc2, 0x16, 0x5e, 0xa3, 0xd8, 0x9e, 0xfe, 0x07, 0x93,
    0x9b, 0xae, 0x1d, 0x81, 0x6c, 0x2a, 0xdb, 0xbb, 0x67, 0x98, 0x81, 0x8e, 0x49, 0x21, 0xa8,
    0x01, 0x81, 0xf2, 0x2b, 0x97, 0x04, 0x0b, 0xa4, 0xd2, 0x9a, 0x91, 0xa2, 0x30, 0xe2, 0xd7,
    0x0f, 0x24, 0xb3, 0x01, 0x1a, 0xba, 0x58, 0x57, 0xb2, 0x69, 0x57, 0x6a, 0x32, 0x87, 0x23,
    0x69, 0xa7, 0xcc, 0xd2, 0xf3, 0x7a, 0xe5, 0x26, 0xc1, 0x0f, 0x6e, 0x61, 0x79, 0x09, 0xfa,
    0x27, 0xce, 0xc5, 0x3e, 0x81, 0x9a, 0x20, 0x5d, 0xeb, 0x59, 0x30, 0xc6, 0xb6, 0x8a, 0x80,
    0x71, 0xcf, 0xf7, 0xb5, 0xe8, 0x34, 0x17, 0x51, 0x03, 0x72, 0x8b, 0xb8, 0xcd, 0xe0, 0x1c,
    0x5f, 0x5a, 0xa5, 0x38, 0xd0, 0x77, 0x35, 0x77,
];

const CLAIM_PROOF_C: [u8; 64] = [
    0x02, 0xc9, 0x4c, 0xd7, 0x18, 0xa5, 0xba, 0x20, 0x8a, 0xc5, 0x34, 0x76, 0xc4, 0x08, 0x74,
    0xfc, 0x60, 0xd6, 0xb0, 0x9d, 0x60, 0x39, 0x77, 0xc2, 0x8a, 0x1d, 0x21, 0xa3, 0x3f, 0xc2,
    0xa6, 0x41, 0x20, 0x10, 0x2e, 0x02, 0x75, 0xa7, 0x93, 0xbc, 0x2d, 0x25, 0x47, 0x6e, 0x5a,
    0x9d, 0x50, 0x4f, 0x8d, 0x8e, 0x1b, 0x18, 0xd4, 0xf0, 0xaf, 0x58, 0x96, 0x25, 0x0b, 0x8c,
    0x3c, 0x4e, 0xf8, 0x32,
];

// ── Public inputs (big-endian) and the opaque commitment argument ─────────────

// ── WITHDRAW_SOL_V1 proof, for the G18 wrong-relation gate and the G22 e2e ───
// The canonical devnet proof (TEST_SECRET = 12345, denomination = 1 SOL).
const W_PROOF_A: [u8; 64] = [
    0x11, 0xf3, 0xd8, 0x6e, 0x5d, 0xd5, 0xcf, 0xbd, 0xd9, 0xaf, 0xe8, 0x71, 0x0c, 0x7e, 0x47,
    0x74, 0xf6, 0x1e, 0xad, 0x7a, 0xa3, 0x2d, 0xf1, 0xe1, 0x0b, 0x5f, 0x90, 0xce, 0xeb, 0x12,
    0x81, 0xa8, 0x18, 0x91, 0xa4, 0x96, 0x3d, 0x25, 0x37, 0xf5, 0x96, 0x71, 0xc6, 0xb3, 0xaa,
    0x50, 0xa5, 0xcd, 0x0b, 0x77, 0x51, 0x1d, 0x52, 0xca, 0xc2, 0x8f, 0x32, 0x57, 0x0c, 0xe0,
    0x10, 0xcb, 0x77, 0xa4,
];

const W_PROOF_B: [u8; 128] = [
    0x10, 0xcb, 0x11, 0xcc, 0x4d, 0xfc, 0x54, 0xe6, 0x84, 0x9c, 0x8c, 0x00, 0x09, 0x83, 0x12,
    0x27, 0x32, 0xdf, 0xf2, 0x29, 0xf0, 0xc9, 0xe0, 0x4f, 0x29, 0x46, 0xc7, 0x17, 0x92, 0x18,
    0x53, 0x85, 0x22, 0x2c, 0x2c, 0xd4, 0xf6, 0x80, 0xbf, 0x7b, 0xc6, 0x7c, 0x1d, 0x4f, 0xdb,
    0x97, 0x5a, 0x8f, 0x02, 0x4a, 0x4e, 0x68, 0xa1, 0x4d, 0xbd, 0x00, 0xf3, 0xb2, 0x0f, 0x11,
    0x34, 0x78, 0x62, 0x9b, 0x29, 0x2c, 0x92, 0x02, 0x54, 0xc6, 0xbf, 0xfa, 0x33, 0xe6, 0xd3,
    0x76, 0xb1, 0xbd, 0x03, 0x02, 0x93, 0x3d, 0xf8, 0x46, 0xa0, 0x0e, 0x24, 0x87, 0x79, 0x60,
    0x34, 0x73, 0x7a, 0x16, 0x6e, 0x94, 0x21, 0x67, 0x90, 0x68, 0x4f, 0x9f, 0x9f, 0xdb, 0xce,
    0x13, 0x99, 0x9c, 0x06, 0xe9, 0xb2, 0x25, 0x35, 0x65, 0x09, 0x28, 0xbc, 0x84, 0xe9, 0xbb,
    0xc5, 0xb4, 0x75, 0xe9, 0xe0, 0x27, 0xb6, 0x17,
];

const W_PROOF_C: [u8; 64] = [
    0x29, 0x41, 0x8e, 0x2a, 0x1d, 0xd2, 0x57, 0xea, 0xc1, 0xb7, 0x00, 0x82, 0x9a, 0x34, 0x10,
    0xc1, 0xe9, 0x4c, 0x32, 0x54, 0xd0, 0xbd, 0xf0, 0xb8, 0x48, 0xa9, 0xaa, 0xd2, 0xf1, 0x32,
    0x97, 0xd3, 0x1c, 0xc2, 0x1c, 0x91, 0x7e, 0x90, 0x08, 0x10, 0x0b, 0x5a, 0xb3, 0x1c, 0x4a,
    0xaf, 0xa6, 0xb4, 0x12, 0xdb, 0xad, 0x71, 0x80, 0x5b, 0xae, 0x28, 0x0a, 0x50, 0x78, 0x3c,
    0x3d, 0xda, 0x27, 0x74,
];

// ── Commitments (Poseidon(TAG_LEAF=2, secret, denomination)) ─────────────────

/// C(12345, 1_000_000_000) — the canonical devnet leaf. Appending it at index 0
/// reproduces the root the committed WITHDRAW_SOL_V1 proof was generated for.
const C_CANON: [u8; 32] = [
    0x12, 0x72, 0x54, 0x5a, 0x56, 0x58, 0xb4, 0xe1, 0xf6, 0x69, 0xd6, 0x9a, 0x87, 0xf1, 0x2d,
    0x86, 0xaf, 0xbd, 0x46, 0x7c, 0x07, 0x56, 0x6b, 0x43, 0xa1, 0xaa, 0x57, 0xc9, 0x14, 0x29,
    0x87, 0xd4,
];

/// C(12345, 1_000).
const C_1K: [u8; 32] = [
    0x2f, 0xfd, 0x94, 0xbd, 0x0d, 0xb3, 0x69, 0x19, 0xe5, 0x1c, 0x04, 0x11, 0x7d, 0x2a, 0x1d,
    0x55, 0xe7, 0xee, 0x74, 0x41, 0x6b, 0x67, 0x0d, 0x76, 0x7a, 0xad, 0x2b, 0xe0, 0x4b, 0xe9,
    0x38, 0xaa,
];

/// C(12345, 100_000_000_000) — the G19 cross-value attack commitment. This is
/// the exact witness the controlling architecture report computed: it opens to
/// 100 SOL, and the attack is to insert it while paying only 1 000 lamports.
const C_100E9: [u8; 32] = [
    0x0f, 0x0d, 0x08, 0x3d, 0x1f, 0x03, 0x98, 0xe0, 0x23, 0x7c, 0x54, 0xaa, 0x0d, 0xa0, 0x5b,
    0x25, 0x1f, 0x82, 0xd5, 0x8a, 0x07, 0xcf, 0xd8, 0x9c, 0x29, 0xed, 0x0f, 0x67, 0xf3, 0xea,
    0x36, 0x8a,
];

/// The root of the depth-20 tree holding C_CANON at index 0 — the public input
/// of the committed WITHDRAW_SOL_V1 proof (contract F17).
const CANONICAL_ROOT: [u8; 32] = [
    0x01, 0x94, 0x84, 0xfc, 0x7e, 0x68, 0x25, 0x7f, 0x3b, 0xbf, 0xbd, 0x27, 0x7b, 0xea, 0xbb,
    0x5a, 0x60, 0x82, 0xbc, 0x0d, 0xd6, 0xf9, 0x61, 0x54, 0xbd, 0xeb, 0xde, 0x0b, 0x81, 0xb7,
    0x2f, 0x38,
];

const NULLIFIER_HASH: [u8; 32] = [
    0x27, 0xcb, 0x78, 0xd0, 0x54, 0x1f, 0x39, 0x12, 0xc8, 0x64, 0x5b, 0xd6, 0x0a, 0xcb, 0xe7,
    0xa7, 0x20, 0x52, 0x25, 0xe0, 0xe6, 0xf5, 0x5a, 0x17, 0xf4, 0x84, 0x3a, 0xc7, 0x19, 0xe3,
    0xea, 0xfe,
];

// ── Account addresses (program id = declare_id!) ──────────────────────────────
const PROGRAM_ID: [u8; 32] = [
    0xc2, 0x37, 0x59, 0xbe, 0x31, 0xac, 0xe7, 0xbc, 0xda, 0xe3, 0xfb, 0x83, 0x53, 0xdf, 0x50,
    0xb4, 0x89, 0x98, 0x1d, 0xf0, 0xfa, 0xb6, 0xf5, 0x52, 0xa7, 0x10, 0x87, 0x15, 0x99, 0x0c,
    0xa0, 0x58,
];

const POOL_STATE_PDA: [u8; 32] = [
    0xf6, 0xbd, 0x57, 0xae, 0xf0, 0x32, 0xa0, 0x6e, 0x9f, 0x61, 0x4b, 0x8f, 0x05, 0xa0, 0x73,
    0x1d, 0x5d, 0x71, 0xb7, 0x51, 0xd4, 0xed, 0x5e, 0xab, 0xe8, 0xa3, 0xfb, 0xe7, 0xc4, 0x00,
    0x13, 0xa0,
];

const CONFIG_PDA: [u8; 32] = [
    0x4d, 0x7c, 0x86, 0x4a, 0x26, 0x58, 0xb9, 0xf4, 0x30, 0x6f, 0x1d, 0xbb, 0x79, 0xca, 0x72,
    0x88, 0xe2, 0x46, 0x1b, 0x8e, 0x2d, 0x0c, 0x89, 0x40, 0xa9, 0x5a, 0x6e, 0x2e, 0x63, 0x32,
    0x3e, 0x46,
];

// seeds = [b"note_tree"], bump = 255 -> F5FBHZGdiVxgm335m9VrqNBvM4Zd4N5QBs9AgYMKNAbb
const NOTE_TREE_PDA: [u8; 32] = [
    0xd1, 0x19, 0xf8, 0x77, 0x3e, 0x38, 0xf4, 0x64, 0x19, 0x92, 0x10, 0x92, 0x31, 0x26, 0xaf,
    0xad, 0xde, 0xef, 0x33, 0xe3, 0x50, 0xa7, 0x2c, 0xa0, 0x01, 0x44, 0x58, 0x8c, 0x8e, 0x14,
    0xbb, 0x42,
];

const RELAYER: [u8; 32] = [
    0x5d, 0x2c, 0x09, 0x0e, 0xd5, 0xcd, 0xb7, 0xfe, 0x80, 0xbd, 0x29, 0xc0, 0x8c, 0x92, 0x8b,
    0x10, 0xe1, 0x6d, 0xe1, 0xac, 0xe2, 0x7f, 0x22, 0xe2, 0x19, 0xdd, 0xc4, 0xfc, 0xf7, 0x40,
    0xcc, 0xe5,
];

const RECIPIENT: [u8; 32] = [
    0xd6, 0xe7, 0x9d, 0x45, 0xa5, 0x82, 0xad, 0x49, 0x2c, 0x5b, 0x5d, 0x80, 0xaa, 0x0f, 0x55,
    0xbf, 0x7d, 0x98, 0xc7, 0xb2, 0x49, 0x26, 0x55, 0x19, 0xe1, 0x99, 0x89, 0xd7, 0x51, 0xac,
    0x24, 0x60,
];

const NULLIFIER_MARKER_PDA: [u8; 32] = [
    0x12, 0xd6, 0x45, 0x83, 0x46, 0x33, 0xf9, 0xf1, 0xda, 0x61, 0x78, 0xfe, 0x2e, 0x37, 0x81,
    0x12, 0x4e, 0xc5, 0x95, 0xe4, 0x02, 0x99, 0x62, 0x95, 0x33, 0xe6, 0x05, 0xf0, 0x25, 0xaa,
    0xe1, 0xbb,
];

const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];

const COMPUTE_BUDGET_PROGRAM_ID: [u8; 32] = [
    0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32, 0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b,
    0xe7, 0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b, 0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00,
    0x00, 0x00,
];

// ── Anchor discriminators (SHA256("global:<name>")[0..8]) ────────────────────
const DISC_INIT_POOL: [u8; 8] = [0x5f, 0xb4, 0x0a, 0xac, 0x54, 0xae, 0xe8, 0x28];
const DISC_INIT_CONFIG: [u8; 8] = [0xd0, 0x7f, 0x15, 0x01, 0xc2, 0xbe, 0xc4, 0x46];
const DISC_INIT_NOTE_TREE: [u8; 8] = [0x96, 0xe8, 0xe1, 0x0a, 0xf2, 0xdb, 0x4b, 0x11];
const DISC_DEPOSIT_NOTE: [u8; 8] = [0x4b, 0xd4, 0x60, 0xb9, 0xb2, 0xa7, 0x1d, 0x39];
const DISC_WITHDRAW_ZK: [u8; 8] = [0xc8, 0x9d, 0x25, 0x36, 0x3c, 0x6a, 0x81, 0xcc];
const DISC_ADD_ROOT: [u8; 8] = [0xc5, 0x0a, 0x27, 0x4d, 0x75, 0x57, 0xe4, 0xe9];

// ── Denominations ────────────────────────────────────────────────────────────
const D_CANON: u64 = 1_000_000_000;
const D_1K: u64 = 1_000;
const D_100E9: u64 = 100_000_000_000;

const FEE: u64 = 10_000_000;
const EXPIRY_SLOT: u64 = 500_000;
const CIRCUIT_VERSION: u64 = 1;
const CHAIN_ID: u64 = 1;

// ── PoolState / NoteTreeState byte offsets ───────────────────────────────────
const POOL_TOTAL_DEPOSITS: usize = 40;
const POOL_NOTE_BACKED: usize = 57;
const POOL_LEN: usize = 65;

const TREE_LEAF_COUNT: usize = 8;
const TREE_FRONTIER: usize = 24;
const TREE_RING: usize = 664;
const TREE_RING_INDEX: usize = 1688;
const TREE_CURRENT_ROOT: usize = 1689;
const TREE_LEN: usize = 1721;

fn load_program() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target/deploy/shielded_pool_anchor.so"
    ))
    .expect("shielded_pool_anchor.so not found — run `anchor build` first")
}

fn send_tx(svm: &mut LiteSVM, ixs: &[Instruction], payer: &Address) {
    let mut msg = Message::new(ixs, Some(payer));
    msg.recent_blockhash = svm.latest_blockhash();
    let n = msg.header.num_required_signatures as usize;
    svm.send_transaction(Transaction {
        signatures: vec![Signature::default(); n],
        message: msg,
    })
    .unwrap_or_else(|e| panic!("setup tx failed: {:?}", e.err));
}

/// Full setup: program, pool, config, canonical note tree. Deliberately NO
/// `add_allowed_root` anywhere — the canonical root path must stand on its own.
fn setup() -> (LiteSVM, Address) {
    let program = load_program();
    let mut svm = LiteSVM::new().with_sigverify(false);
    svm.add_program(Address::from(PROGRAM_ID), &program)
        .expect("failed to load shielded_pool_anchor program");

    let admin = Keypair::new();
    let pk = admin.pubkey();
    svm.airdrop(&pk, 1_000_000_000_000).unwrap();
    svm.airdrop(&Address::from(RELAYER), 100_000_000_000).unwrap();
    svm.airdrop(&Address::from(RECIPIENT), 1_000_000).unwrap();

    // initialize_pool
    send_tx(
        &mut svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(pk, true),
                AccountMeta::new(Address::from(POOL_STATE_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data: DISC_INIT_POOL.to_vec(),
        }],
        &pk,
    );

    // initialize_config
    {
        let mut data = DISC_INIT_CONFIG.to_vec();
        data.extend_from_slice(pk.as_ref());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(pk.as_ref());
        data.push(1u8);
        data.extend_from_slice(&CHAIN_ID.to_le_bytes());
        send_tx(
            &mut svm,
            &[Instruction {
                program_id: Address::from(PROGRAM_ID),
                accounts: vec![
                    AccountMeta::new(pk, true),
                    AccountMeta::new(Address::from(CONFIG_PDA), false),
                    AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
                ],
                data,
            }],
            &pk,
        );
    }

    // init_note_tree
    send_tx(
        &mut svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(pk, true),
                AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
                AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data: DISC_INIT_NOTE_TREE.to_vec(),
        }],
        &pk,
    );

    (svm, pk)
}

/// Build the 304-byte deposit_note instruction data.
fn deposit_note_data(
    proof_a: &[u8; 64],
    proof_b: &[u8; 128],
    proof_c: &[u8; 64],
    commitment: &[u8; 32],
    denomination: u64,
) -> Vec<u8> {
    let mut data = DISC_DEPOSIT_NOTE.to_vec();
    data.extend_from_slice(proof_a);
    data.extend_from_slice(proof_b);
    data.extend_from_slice(proof_c);
    data.extend_from_slice(commitment);
    data.extend_from_slice(&denomination.to_le_bytes());
    assert_eq!(data.len(), 304, "deposit_note data must be 304 bytes");
    data
}

/// The five-account deposit_note instruction. The account list is UNCHANGED by
/// S12: both public inputs are instruction data and the VK is a compile-time
/// static, so the proof needs no account of its own.
fn deposit_note_ix(depositor: &Address, data: Vec<u8>) -> Instruction {
    Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(*depositor, true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    }
}

fn compute_budget_ix(limit: u32) -> Instruction {
    let mut data = vec![0x02];
    data.extend_from_slice(&limit.to_le_bytes());
    Instruction {
        program_id: Address::from(COMPUTE_BUDGET_PROGRAM_ID),
        accounts: vec![],
        data,
    }
}

// ── Exact Anchor error codes (declaration order in errors.rs, base 6000) ────
//
// Mandatory negative gates assert the EXACT code. A predicate that accepts any
// "Custom(..)" error passes when the rejection moves to the wrong boundary —
// e.g. a wrong-denomination proof rejected by the denomination whitelist rather
// than by the verifier would still look green while proving nothing about the
// binding. That is the S12-F-03 false-green class.
const ERR_NULLIFIER_ALREADY_USED: u32 = 6007;
const ERR_INVALID_COMMITMENT: u32 = 6027;
const ERR_NON_CANONICAL_COMMITMENT: u32 = 6028;
const ERR_INVALID_DENOMINATION: u32 = 6029;
const ERR_INVALID_PROOF: u32 = 6035;
/// Anchor FRAMEWORK error `InstructionDidNotDeserialize` — not a member of this
/// program's `ShieldedPoolError` enum, which starts at 6000. The pre-S12 48-byte
/// payload carries the SAME discriminator (it derives from the instruction name,
/// unchanged by S12), so it reaches the argument deserializer and fails there.
/// Value confirmed empirically against the real SBF artifact, not assumed.
const ERR_INSTRUCTION_DID_NOT_DESERIALIZE: u32 = 102;

/// Everything a failed deposit hands back: the error string, its decoded Anchor
/// code, and the transaction's log stream.
struct DepositFailure {
    err: String,
    code: u32,
    logs: Vec<String>,
}

impl DepositFailure {
    /// True when the failed transaction emitted any Anchor event.
    ///
    /// `emit!` serializes through a `Program data:` log line, so its absence is
    /// what proves the event stream is unchanged by a rejected deposit.
    fn emitted_any_event(&self) -> bool {
        self.logs.iter().any(|l| l.starts_with("Program data:"))
    }
}

/// Extract the numeric Anchor code from a LiteSVM `InstructionError` debug string.
fn parse_custom_code(err: &str) -> u32 {
    let marker = "Custom(";
    let start = err
        .find(marker)
        .unwrap_or_else(|| panic!("no Custom(..) code in error: {}", err))
        + marker.len();
    let end = start
        + err[start..]
            .find(')')
            .unwrap_or_else(|| panic!("unterminated Custom( in error: {}", err));
    err[start..end]
        .parse()
        .unwrap_or_else(|_| panic!("unparsable Custom code in error: {}", err))
}

fn try_deposit(
    svm: &mut LiteSVM,
    depositor: &Address,
    data: Vec<u8>,
) -> Result<u64, DepositFailure> {
    let ix = deposit_note_ix(depositor, data);
    let mut msg = Message::new(&[compute_budget_ix(1_400_000), ix], Some(depositor));
    msg.recent_blockhash = svm.latest_blockhash();
    let n = msg.header.num_required_signatures as usize;
    let tx = Transaction {
        signatures: vec![Signature::default(); n],
        message: msg,
    };
    match svm.send_transaction(tx) {
        Ok(meta) => Ok(meta.compute_units_consumed),
        Err(e) => {
            let err = format!("{:?}", e.err);
            Err(DepositFailure {
                code: parse_custom_code(&err),
                err,
                logs: e.meta.logs.clone(),
            })
        }
    }
}

/// Assert a deposit fails with an EXACT code and emits no event.
///
/// The event assertion is the G20 residue property the old `Residue` struct
/// could not express: a rejected deposit must leave the event stream untouched,
/// not merely the account state.
fn expect_deposit_rejected(
    svm: &mut LiteSVM,
    depositor: &Address,
    data: Vec<u8>,
    expected_code: u32,
    what: &str,
) {
    let f = try_deposit(svm, depositor, data)
        .err()
        .unwrap_or_else(|| panic!("{}: deposit must be rejected but it succeeded", what));
    assert_eq!(
        f.code, expected_code,
        "{}: expected Anchor code {}, got {} ({})",
        what, expected_code, f.code, f.err
    );
    assert!(
        !f.emitted_any_event(),
        "{}: a rejected deposit must emit no event, saw logs {:?}",
        what,
        f.logs
    );
}

fn good_deposit(svm: &mut LiteSVM, depositor: &Address) -> u64 {
    try_deposit(
        svm,
        depositor,
        deposit_note_data(&CANON_PROOF_A, &CANON_PROOF_B, &CANON_PROOF_C, &C_CANON, D_CANON),
    )
    .unwrap_or_else(|f| panic!("canonical bind proof must be accepted: {}", f.err))
}

// ── State readers ────────────────────────────────────────────────────────────

fn pool_bytes(svm: &LiteSVM) -> Vec<u8> {
    svm.get_account(&Address::from(POOL_STATE_PDA))
        .expect("pool_state account")
        .data
}

fn tree_bytes(svm: &LiteSVM) -> Vec<u8> {
    svm.get_account(&Address::from(NOTE_TREE_PDA))
        .expect("note_tree account")
        .data
}

fn pool_lamports(svm: &LiteSVM) -> u64 {
    svm.get_account(&Address::from(POOL_STATE_PDA))
        .expect("pool_state account")
        .lamports
}

fn u64_at(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

fn root_at(data: &[u8], off: usize) -> [u8; 32] {
    data[off..off + 32].try_into().unwrap()
}

/// Everything a failing deposit must leave untouched.
#[derive(Debug, PartialEq, Eq)]
struct Residue {
    pool_lamports: u64,
    total_deposits: u64,
    note_backed: u64,
    leaf_count: u64,
    current_root: [u8; 32],
    ring: Vec<u8>,
    ring_index: u8,
    frontier: Vec<u8>,
}

fn residue(svm: &LiteSVM) -> Residue {
    let p = pool_bytes(svm);
    let t = tree_bytes(svm);
    Residue {
        pool_lamports: pool_lamports(svm),
        total_deposits: u64_at(&p, POOL_TOTAL_DEPOSITS),
        note_backed: u64_at(&p, POOL_NOTE_BACKED),
        leaf_count: u64_at(&t, TREE_LEAF_COUNT),
        current_root: root_at(&t, TREE_CURRENT_ROOT),
        ring: t[TREE_RING..TREE_RING_INDEX].to_vec(),
        ring_index: t[TREE_RING_INDEX],
        frontier: t[TREE_FRONTIER..TREE_RING].to_vec(),
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// G14 — a valid bind proof is accepted and performs the whole transition
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g14_valid_bind_proof_admits_the_note_and_moves_all_state() {
    let (mut svm, admin) = setup();

    let before = residue(&svm);
    assert_eq!(before.leaf_count, 0);
    assert_eq!(before.note_backed, 0);
    assert_eq!(before.ring_index, 0);
    assert!(
        before.ring.iter().all(|b| *b == 0),
        "a fresh tree must have an all-zero ring"
    );

    good_deposit(&mut svm, &admin);

    let after = residue(&svm);
    assert_eq!(after.leaf_count, 1, "leaf appended");
    assert_eq!(after.total_deposits, D_CANON, "total_deposits += D");
    assert_eq!(after.note_backed, D_CANON, "B += D");
    assert_eq!(
        after.pool_lamports,
        before.pool_lamports + D_CANON,
        "exactly D lamports transferred"
    );
    assert_eq!(after.ring_index, 1, "ring index advanced");

    // The on-chain root must equal the root the committed WITHDRAW_SOL_V1 proof
    // was generated against. This is the strongest single statement that the
    // sol_poseidon branch agrees with the circuit and the indexer.
    assert_eq!(
        after.current_root, CANONICAL_ROOT,
        "on-chain current_root must equal the canonical devnet root"
    );
    assert_eq!(
        root_at(&tree_bytes(&svm), TREE_RING),
        CANONICAL_ROOT,
        "recent_roots[0] must hold the new canonical root"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G15 — WRONG DENOMINATION REJECTED. The core A1-R1 gate.
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g15_wrong_denomination_is_rejected() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // A genuine proof for [C(12345, 1_000), 1_000] submitted with the public
    // denomination 1_000_000_000. Both denominations are whitelisted, so the
    // cheap policy check passes and the rejection comes from the verifier.
    // EXACT code. Both denominations are whitelisted, so the cheap policy check
    // passes and the rejection must come from the VERIFIER. Accepting any custom
    // error here would let a denomination-whitelist rejection masquerade as proof
    // binding — which would prove nothing about A1-R1.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(&D1K_PROOF_A, &D1K_PROOF_B, &D1K_PROOF_C, &C_1K, D_CANON),
        ERR_INVALID_PROOF,
        "G15 wrong denomination",
    );

    assert_eq!(residue(&svm), before, "G20: no residue after G15");
}

// ══════════════════════════════════════════════════════════════════════════════
// G16 — a modified commitment is rejected
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g16_modified_commitment_is_rejected() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // Flip one byte low in the commitment so the value stays a canonical Fr
    // element and the rejection therefore comes from the verifier rather than
    // from the cheap canonicality check.
    let mut tampered = C_CANON;
    tampered[31] ^= 0x01;

    // EXACT code. The tampered value is still a canonical Fr element, so the
    // cheap canonicality check passes and the rejection must come from the
    // verifier — not from the range check.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(
            &CANON_PROOF_A,
            &CANON_PROOF_B,
            &CANON_PROOF_C,
            &tampered,
            D_CANON,
        ),
        ERR_INVALID_PROOF,
        "G16 modified commitment",
    );

    assert_eq!(residue(&svm), before, "G20: no residue after G16");
}

// ══════════════════════════════════════════════════════════════════════════════
// G17 — malformed proofs are rejected
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g17_malformed_proofs_are_rejected() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // Every proof-shaped variant asserts the EXACT verifier code AND that the
    // failed transaction emitted no Anchor event. A generic `.is_err()` would
    // pass if the rejection moved to a different boundary, and would never
    // establish G20's required unchanged event stream.

    // 1. all-zero proof
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(&[0u8; 64], &[0u8; 128], &[0u8; 64], &C_CANON, D_CANON),
        ERR_INVALID_PROOF,
        "G17 all-zero proof",
    );

    // 2. non-curve proof_a (all 0xff is not a valid Fq pair)
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(&[0xffu8; 64], &CANON_PROOF_B, &CANON_PROOF_C, &C_CANON, D_CANON),
        ERR_INVALID_PROOF,
        "G17 non-curve proof_a",
    );

    // 3. tampered proof_b
    let mut bad_b = CANON_PROOF_B;
    bad_b[0] ^= 0xff;
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(&CANON_PROOF_A, &bad_b, &CANON_PROOF_C, &C_CANON, D_CANON),
        ERR_INVALID_PROOF,
        "G17 tampered proof_b",
    );

    // 4. tampered proof_c
    let mut bad_c = CANON_PROOF_C;
    bad_c[63] ^= 0x01;
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(&CANON_PROOF_A, &CANON_PROOF_B, &bad_c, &C_CANON, D_CANON),
        ERR_INVALID_PROOF,
        "G17 tampered proof_c",
    );

    // 5. TRUNCATED instruction data — the pre-S12 48-byte unbound payload.
    //    This is the outdated-client case: the discriminator still matches
    //    (it derives from the instruction NAME, which is unchanged), so the
    //    call reaches the deserializer with too few bytes and must FAIL CLOSED
    //    rather than being interpreted as a valid unbound deposit.
    //
    //    Its code differs from the others on purpose: this one never reaches the
    //    verifier at all. Asserting it exactly is what proves the payload is
    //    rejected at DESERIALIZATION, not silently reinterpreted.
    let mut legacy = DISC_DEPOSIT_NOTE.to_vec();
    legacy.extend_from_slice(&C_CANON);
    legacy.extend_from_slice(&D_CANON.to_le_bytes());
    assert_eq!(legacy.len(), 48, "pre-S12 payload is 48 bytes");
    expect_deposit_rejected(
        &mut svm,
        &admin,
        legacy,
        ERR_INSTRUCTION_DID_NOT_DESERIALIZE,
        "G17 legacy 48-byte unbound payload",
    );

    assert_eq!(residue(&svm), before, "G20: no residue after any G17 case");
}

// ══════════════════════════════════════════════════════════════════════════════
// G18 — a proof for a DIFFERENT RELATION is rejected
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g18_wrong_relation_proofs_are_rejected() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // Both relation variants assert the EXACT verifier code and no event. These
    // are GENUINE proofs for other relations, so a generic predicate could not
    // distinguish "rejected by the deposit VK" from "rejected by something else
    // entirely" — which is the whole claim this gate makes.

    // A genuine WITHDRAW_SOL_V1 proof submitted as a deposit-binding proof.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(&W_PROOF_A, &W_PROOF_B, &W_PROOF_C, &C_CANON, D_CANON),
        ERR_INVALID_PROOF,
        "G18 WITHDRAW_SOL_V1 proof under the deposit VK",
    );

    // A genuine PRIVATE_CLAIM_V1 proof submitted as a deposit-binding proof.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(
            &CLAIM_PROOF_A,
            &CLAIM_PROOF_B,
            &CLAIM_PROOF_C,
            &C_CANON,
            D_CANON,
        ),
        ERR_INVALID_PROOF,
        "G18 PRIVATE_CLAIM_V1 proof under the deposit VK",
    );

    assert_eq!(residue(&svm), before, "G20: no residue after G18");
}

// ══════════════════════════════════════════════════════════════════════════════
// G19 — THE CROSS-VALUE ATTACK. Pay 1 000, insert a note worth 100 SOL.
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g19_cross_value_attack_is_rejected() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // The exact witness from the controlling architecture report:
    // C(12345, 100_000_000_000) deposited while paying only D = 1 000.
    // The attacker's best available proof is the genuine one for the 100 SOL
    // pair; it cannot satisfy the public input [C, 1_000].
    // EXACT code. Both 1 000 and 100 000 000 000 are whitelisted denominations,
    // so the attack reaches the verifier and MUST be stopped there. This is the
    // single most important assertion in the suite: a permissive predicate here
    // would pass even if the rejection came from an unrelated check.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(
            &D100E9_PROOF_A,
            &D100E9_PROOF_B,
            &D100E9_PROOF_C,
            &C_100E9,
            D_1K,
        ),
        ERR_INVALID_PROOF,
        "G19 cross-value attack",
    );

    // No lamports moved, no leaf appended, and B, the ring, the root, the
    // frontier and leaf_count are all unchanged.
    assert_eq!(residue(&svm), before, "G20: the attack must leave no residue");
    assert_eq!(residue(&svm).note_backed, 0);
    assert_eq!(residue(&svm).leaf_count, 0);
}

// ══════════════════════════════════════════════════════════════════════════════
// G21 — pre-verifier rejections fire BEFORE verification
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g21_pre_verifier_rejections() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // Every case below asserts the EXACT pre-verifier code. A generic `.is_err()`
    // cannot establish that the rejection happened BEFORE verification — which is
    // the whole property G21 exists to prove. If any of these ever started
    // returning InvalidProof (6035) instead, the cheap-rejection ordering that
    // keeps a malformed call from consuming the pairing budget would have
    // regressed, and a generic predicate would hide it.

    // Zero commitment -> InvalidCommitment, before the verifier.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(
            &CANON_PROOF_A,
            &CANON_PROOF_B,
            &CANON_PROOF_C,
            &[0u8; 32],
            D_CANON,
        ),
        ERR_INVALID_COMMITMENT,
        "G21 zero commitment",
    );

    // Non-canonical commitment (>= the BN254 Fr modulus) -> NonCanonicalCommitment.
    expect_deposit_rejected(
        &mut svm,
        &admin,
        deposit_note_data(
            &CANON_PROOF_A,
            &CANON_PROOF_B,
            &CANON_PROOF_C,
            &[0xffu8; 32],
            D_CANON,
        ),
        ERR_NON_CANONICAL_COMMITMENT,
        "G21 non-canonical commitment",
    );

    // Unsupported denomination -> InvalidDenomination. Note the commitment and
    // proof are the genuine canonical pair, so nothing but the denomination
    // whitelist can be doing the rejecting.
    for bad in [0u64, 1, 999, 1_001, 500_000_000, u64::MAX] {
        expect_deposit_rejected(
            &mut svm,
            &admin,
            deposit_note_data(
                &CANON_PROOF_A,
                &CANON_PROOF_B,
                &CANON_PROOF_C,
                &C_CANON,
                bad,
            ),
            ERR_INVALID_DENOMINATION,
            &format!("G21 denomination {}", bad),
        );
    }

    assert_eq!(residue(&svm), before, "G20: no residue after any G21 case");
}

// ══════════════════════════════════════════════════════════════════════════════
// G22 — deposit -> canonical admission -> real WITHDRAW_SOL_V1 withdrawal
//        with NO add_allowed_root anywhere in the setup.
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g22_deposit_then_real_withdraw_end_to_end() {
    let (mut svm, admin) = setup();

    good_deposit(&mut svm, &admin);

    // The pool must hold enough spendable lamports for the withdrawal on top of
    // its own rent reserve. The deposit funded exactly D; top up the rent floor.
    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();

    let pool_before = pool_lamports(&svm);
    let recipient_before = svm.get_account(&Address::from(RECIPIENT)).unwrap().lamports;
    let relayer_before = svm.get_account(&Address::from(RELAYER)).unwrap().lamports;
    let b_before = u64_at(&pool_bytes(&svm), POOL_NOTE_BACKED);
    assert_eq!(b_before, D_CANON);

    let mut data = DISC_WITHDRAW_ZK.to_vec();
    data.extend_from_slice(&W_PROOF_A);
    data.extend_from_slice(&W_PROOF_B);
    data.extend_from_slice(&W_PROOF_C);
    data.extend_from_slice(&CANONICAL_ROOT);
    data.extend_from_slice(&NULLIFIER_HASH);
    data.extend_from_slice(&D_CANON.to_le_bytes());
    data.extend_from_slice(&FEE.to_le_bytes());
    data.extend_from_slice(&EXPIRY_SLOT.to_le_bytes());
    data.extend_from_slice(&CIRCUIT_VERSION.to_le_bytes());

    let withdraw_ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(Address::from(RELAYER), true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(NULLIFIER_MARKER_PDA), false),
            AccountMeta::new(Address::from(RECIPIENT), false),
            // S12: the seventh account — the canonical root source.
            AccountMeta::new_readonly(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };

    let relayer_addr = Address::from(RELAYER);
    let mut msg = Message::new(
        &[compute_budget_ix(1_400_000), withdraw_ix],
        Some(&relayer_addr),
    );
    msg.recent_blockhash = svm.latest_blockhash();
    let n = msg.header.num_required_signatures as usize;
    let meta = svm
        .send_transaction(Transaction {
            signatures: vec![Signature::default(); n],
            message: msg,
        })
        .expect("withdraw_zk must succeed against the canonical program-computed root");

    println!("G22 withdraw_zk CU consumed: {}", meta.compute_units_consumed);

    let net = D_CANON - FEE;
    assert_eq!(pool_lamports(&svm), pool_before - D_CANON, "pool -D");
    assert_eq!(
        svm.get_account(&Address::from(RECIPIENT)).unwrap().lamports,
        recipient_before + net,
        "recipient +(D-fee)"
    );
    assert!(
        svm.get_account(&Address::from(RELAYER)).unwrap().lamports > relayer_before - 100_000_000,
        "relayer credited the fee (minus tx and marker rent costs)"
    );

    // B decremented by exactly D.
    assert_eq!(
        u64_at(&pool_bytes(&svm), POOL_NOTE_BACKED),
        0,
        "B -= D on a successful ZK withdrawal"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G5 / A1 regression — an attacker root admitted through add_allowed_root is
// NOT accepted by withdraw_zk. The severed chain, asserted directly.
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn a1_regression_add_allowed_root_no_longer_authorizes_withdraw_zk() {
    let (mut svm, admin) = setup();

    good_deposit(&mut svm, &admin);
    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();

    // The attacker's root is accepted by add_allowed_root — that instruction is
    // deliberately unchanged and still works.
    let attacker_root = [0x11u8; 32];
    {
        let mut data = DISC_ADD_ROOT.to_vec();
        data.extend_from_slice(&attacker_root);
        send_tx(
            &mut svm,
            &[Instruction {
                program_id: Address::from(PROGRAM_ID),
                accounts: vec![
                    AccountMeta::new_readonly(admin, true),
                    AccountMeta::new(Address::from(CONFIG_PDA), false),
                ],
                data,
            }],
            &admin,
        );
    }

    let pool_before = pool_lamports(&svm);

    // ...but withdraw_zk does not consult allowed_roots any more.
    let mut data = DISC_WITHDRAW_ZK.to_vec();
    data.extend_from_slice(&W_PROOF_A);
    data.extend_from_slice(&W_PROOF_B);
    data.extend_from_slice(&W_PROOF_C);
    data.extend_from_slice(&attacker_root);
    data.extend_from_slice(&NULLIFIER_HASH);
    data.extend_from_slice(&D_CANON.to_le_bytes());
    data.extend_from_slice(&FEE.to_le_bytes());
    data.extend_from_slice(&EXPIRY_SLOT.to_le_bytes());
    data.extend_from_slice(&CIRCUIT_VERSION.to_le_bytes());

    let ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(Address::from(RELAYER), true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(NULLIFIER_MARKER_PDA), false),
            AccountMeta::new(Address::from(RECIPIENT), false),
            AccountMeta::new_readonly(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };

    let relayer_addr = Address::from(RELAYER);
    let mut msg = Message::new(&[compute_budget_ix(1_400_000), ix], Some(&relayer_addr));
    msg.recent_blockhash = svm.latest_blockhash();
    let n = msg.header.num_required_signatures as usize;
    let res = svm.send_transaction(Transaction {
        signatures: vec![Signature::default(); n],
        message: msg,
    });

    assert!(
        res.is_err(),
        "an operator-submitted root must NOT authorize a ZK withdrawal after S12"
    );
    assert_eq!(
        pool_lamports(&svm),
        pool_before,
        "no lamports may move on the rejected path"
    );
    assert!(
        svm.get_account(&Address::from(NULLIFIER_MARKER_PDA))
            .map(|a| a.data.is_empty())
            .unwrap_or(true),
        "the nullifier must not be consumed on the rejected path"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G23 — replay / duplicate-commitment semantics (pins F29, changes nothing)
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g23_replayed_proof_requires_a_second_full_payment_and_over_reserves() {
    let (mut svm, admin) = setup();

    good_deposit(&mut svm, &admin);
    let after_first = residue(&svm);

    // Replaying the SAME valid proof for the SAME [C, D] pair succeeds — the
    // relation is a pure predicate over its own public inputs — but the deposit
    // still transfers the full denomination again.
    good_deposit(&mut svm, &admin);
    let after_second = residue(&svm);

    assert_eq!(after_second.leaf_count, 2, "a duplicate leaf is inserted");
    assert_eq!(
        after_second.pool_lamports,
        after_first.pool_lamports + D_CANON,
        "the replayer pays D again — the proof is not a substitute for payment"
    );
    assert_eq!(
        after_second.note_backed,
        2 * D_CANON,
        "B over-reserves by D for the unspendable duplicate: the SAFE direction"
    );
    assert_ne!(
        after_second.current_root, after_first.current_root,
        "the duplicate still advances the canonical root"
    );
    assert_eq!(after_second.ring_index, 2);

    // ── The half the contract actually cares about ──────────────────────────
    //
    // Stopping at B = 2D proves only that a duplicate was admitted. The pinned
    // property (F29, contract §2.6) is what happens NEXT: the two leaves share
    // one nullifier, so exactly ONE withdrawal can ever succeed, and B is left
    // permanently over-reserved by D for the unspendable duplicate.

    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();

    // The root after the FIRST deposit is the canonical single-leaf root, and it
    // is still inside the 32-entry window, so the committed WITHDRAW_SOL_V1 proof
    // verifies against it.
    let withdraw = |svm: &LiteSVM| -> Transaction {
        let mut data = DISC_WITHDRAW_ZK.to_vec();
        data.extend_from_slice(&W_PROOF_A);
        data.extend_from_slice(&W_PROOF_B);
        data.extend_from_slice(&W_PROOF_C);
        data.extend_from_slice(&CANONICAL_ROOT);
        data.extend_from_slice(&NULLIFIER_HASH);
        data.extend_from_slice(&D_CANON.to_le_bytes());
        data.extend_from_slice(&FEE.to_le_bytes());
        data.extend_from_slice(&EXPIRY_SLOT.to_le_bytes());
        data.extend_from_slice(&CIRCUIT_VERSION.to_le_bytes());

        let ix = Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(Address::from(RELAYER), true),
                AccountMeta::new(Address::from(POOL_STATE_PDA), false),
                AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
                AccountMeta::new(Address::from(NULLIFIER_MARKER_PDA), false),
                AccountMeta::new(Address::from(RECIPIENT), false),
                AccountMeta::new_readonly(Address::from(NOTE_TREE_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data,
        };
        let relayer = Address::from(RELAYER);
        let mut msg = Message::new(&[compute_budget_ix(1_400_000), ix], Some(&relayer));
        msg.recent_blockhash = svm.latest_blockhash();
        let n = msg.header.num_required_signatures as usize;
        Transaction {
            signatures: vec![Signature::default(); n],
            message: msg,
        }
    };

    // FIRST withdrawal succeeds and consumes the shared nullifier.
    let tx = withdraw(&svm);
    svm.send_transaction(tx)
        .expect("the first withdrawal against the duplicated note must succeed");

    let after_withdraw = residue(&svm);
    assert_eq!(
        after_withdraw.note_backed,
        D_CANON,
        "B -= D on the successful redemption, leaving exactly one duplicate's worth"
    );

    // SECOND withdrawal — the duplicate leaf — is refused by the shared nullifier.
    let tx = withdraw(&svm);
    let err = svm
        .send_transaction(tx)
        .err()
        .expect("the duplicate must not be redeemable");
    let code = parse_custom_code(&format!("{:?}", err.err));
    assert_eq!(
        code, ERR_NULLIFIER_ALREADY_USED,
        "the second withdrawal must fail with NullifierAlreadyUsed, got {}",
        code
    );

    // ── The conservative over-reservation, stated exactly ───────────────────
    //
    // B is D, but nothing is redeemable any more: the only remaining leaf is the
    // duplicate, whose nullifier is spent. B therefore exceeds true liability by
    // exactly D, permanently, and that surplus stays committee-unavailable.
    // Over-reservation is the SAFE direction and must not be "corrected".
    let final_state = residue(&svm);
    assert_eq!(
        final_state.note_backed, D_CANON,
        "B remains over-reserved by D after the duplicate is proven unspendable"
    );
    assert_eq!(
        final_state.leaf_count, 2,
        "both leaves remain in the tree; the duplicate is unspendable, not removed"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// Ring behaviour — 32-entry window and eviction (G6)
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn ring_window_wraps_at_32_and_evicts_the_oldest_root() {
    let (mut svm, admin) = setup();

    good_deposit(&mut svm, &admin);
    let first_root = residue(&svm).current_root;
    assert_eq!(first_root, CANONICAL_ROOT);

    // 32 further deposits push the first root out of the 32-entry window.
    for _ in 0..32 {
        good_deposit(&mut svm, &admin);
    }

    let t = tree_bytes(&svm);
    assert_eq!(u64_at(&t, TREE_LEAF_COUNT), 33);
    assert_eq!(t[TREE_RING_INDEX], 1, "index wrapped modulo 32");

    let ring_holds_first = (0..32).any(|i| {
        let off = TREE_RING + i * 32;
        t[off..off + 32] == first_root[..]
    });
    assert!(
        !ring_holds_first,
        "after 32 further deposits the first root must have been evicted"
    );

    // The newest root is still present.
    let newest = root_at(&t, TREE_CURRENT_ROOT);
    let ring_holds_newest = (0..32).any(|i| {
        let off = TREE_RING + i * 32;
        t[off..off + 32] == newest[..]
    });
    assert!(ring_holds_newest, "the newest root must be inside the window");
}

// ══════════════════════════════════════════════════════════════════════════════
// G24 — the deposit path carries no mock-verifier branch
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g24_deposit_path_has_no_mock_verifier_branch() {
    // The whole-artifact guard is scripts/ops/check_deploy_artifact_not_mock.sh,
    // which CI runs on the freshly built .so. This test pins the deposit-path
    // half of the claim directly against the same artifact: a mock build would
    // carry the sentinel string, and a mock deposit path would additionally
    // accept the all-zero proof exercised in g17.
    let program = load_program();
    let haystack = String::from_utf8_lossy(&program);
    assert!(
        !haystack.contains("MOCK VERIFIER ENABLED — deposit"),
        "the deposit path must never carry a mock-verifier branch"
    );

    // And, behaviourally: an all-zero proof is rejected, which a mock deposit
    // branch keyed on a fixture would not do.
    let (mut svm, admin) = setup();
    assert!(
        try_deposit(
            &mut svm,
            &admin,
            deposit_note_data(&[0u8; 64], &[0u8; 128], &[0u8; 64], &C_CANON, D_CANON)
        )
        .is_err(),
        "deposit verification must be real Groth16, not a fixture match"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// OIM-1 — SINGLE-INSTRUCTION COMPUTE BUDGET GO / NO-GO MEASUREMENT
// ══════════════════════════════════════════════════════════════════════════════

/// Measure the COMPLETE single-instruction S12 deposit path on the real non-mock
/// SBF artifact: DEPOSIT_NOTE_BIND_V1 Groth16 verification, plus the canonical
/// depth-20 append and root computation (20 Poseidon(3) syscalls), plus the pool
/// transfer CPI, plus the `B` update, plus the event.
///
/// PASS: the single instruction fits a supported Solana compute budget.
/// FAIL: S12 implementation and activation STOP; the operation is NOT split, and
///       a separate architecture review is required (contract §9).
///
/// The figure is MEASURED here and nowhere invented. No CU number may be written
/// into any derived document — including docs/ZK_REAL_PROOF_CU_BENCHMARK.md —
/// before this test has produced it.
#[test]
#[ignore]
fn oim1_single_instruction_deposit_compute_budget_measurement() {
    let (mut svm, admin) = setup();

    // First deposit into an empty tree: leaf_index 0 is the all-left path, which
    // performs the full 20 Poseidon(3) syscalls like every other index.
    let cu_first = good_deposit(&mut svm, &admin);

    // A later deposit exercises right-child levels, which read the stored
    // frontier instead of the empty-subtree constants. Cost must be constant.
    let cu_second = good_deposit(&mut svm, &admin);

    println!("OIM1_MEASURED_CU_FIRST_DEPOSIT: {}", cu_first);
    println!("OIM1_MEASURED_CU_SECOND_DEPOSIT: {}", cu_second);
    println!(
        "OIM1_MEASURED_CU_MAX: {}",
        std::cmp::max(cu_first, cu_second)
    );

    // The default per-instruction budget without an explicit SetComputeUnitLimit
    // is 200 000 CU; the maximum a transaction may request is 1 400 000.
    const DEFAULT_BUDGET: u64 = 200_000;
    const MAX_BUDGET: u64 = 1_400_000;

    let worst = std::cmp::max(cu_first, cu_second);
    assert!(
        worst < MAX_BUDGET,
        "OIM1: FAIL — the single-instruction deposit path consumed {} CU, which does \
         not fit any supported Solana compute budget (max {}). STOP S12 activation \
         and escalate to a separate architecture review. Do NOT split the operation.",
        worst,
        MAX_BUDGET
    );

    println!(
        "OIM1_FITS_DEFAULT_200K: {}",
        if worst < DEFAULT_BUDGET { "YES" } else { "NO — clients must set an explicit SetComputeUnitLimit" }
    );
    println!("OIM1_RESULT: PASS");

    // Cost must not depend on the leaf index: the append is a constant 20
    // syscalls regardless of position. A large divergence would mean the
    // frontier walk had become data-dependent.
    let delta = cu_first.abs_diff(cu_second);
    assert!(
        delta < 5_000,
        "deposit CU must be essentially constant across leaf indices, saw {} vs {}",
        cu_first,
        cu_second
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// The G19 pairing: the SAME commitment, with the CORRECT denomination, is
// admitted. This is what makes G19 a binding test rather than a blanket reject.
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn same_commitment_with_the_correct_denomination_is_admitted() {
    let (mut svm, admin) = setup();
    let before = residue(&svm);

    // C_100E9 is the exact commitment G19 tries to smuggle in for 1 000 lamports.
    // Presented honestly — with its true denomination, and paid in full — it is
    // admitted. The only remaining behaviour for a depositor is the honest one.
    try_deposit(
        &mut svm,
        &admin,
        deposit_note_data(
            &D100E9_PROOF_A,
            &D100E9_PROOF_B,
            &D100E9_PROOF_C,
            &C_100E9,
            D_100E9,
        ),
    )
    .unwrap_or_else(|f| panic!("the honest 100 SOL deposit must be admitted: {}", f.err));

    let after = residue(&svm);
    assert_eq!(after.leaf_count, 1);
    assert_eq!(after.note_backed, D_100E9, "B += the true denomination");
    assert_eq!(
        after.pool_lamports,
        before.pool_lamports + D_100E9,
        "the depositor paid the full 100 SOL"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// On-chain account layout — the sizes the migration and the clients depend on
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn account_layouts_have_the_expected_s12_sizes() {
    let (svm, _admin) = setup();

    assert_eq!(
        pool_bytes(&svm).len(),
        POOL_LEN,
        "PoolState must be 65 bytes after S12 (57 + note_backed_lamports)"
    );
    assert_eq!(
        tree_bytes(&svm).len(),
        TREE_LEN,
        "NoteTreeState must be 1721 bytes after S12"
    );

    // The field offsets this suite reads must land inside the account.
    assert!(POOL_NOTE_BACKED + 8 <= POOL_LEN);
    assert_eq!(TREE_CURRENT_ROOT + 32, TREE_LEN, "current_root is the final field");
}
