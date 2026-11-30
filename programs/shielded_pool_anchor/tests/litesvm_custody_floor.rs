//! LiteSVM integration test: the conservative note-backing floor `B`.
//!
//! Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//!            (revision 3) §3, §5, §7 (gates G9–G12, G25) — unit S12.
//!
//! Covers, against the REAL non-mock SBF artifact:
//!
//!   G9   the committee cannot cross the floor
//!   G10  surplus above the floor is still committee-custodied
//!   G11  the floor is released when a note is redeemed through withdraw_zk
//!   G25  private_claim leaves B UNCHANGED — conservative over-reservation
//!   G12  real legacy-account injection and end-to-end paused migration
//!
//! `B` is a CONSERVATIVE FLOOR, never exact liability. These tests assert that
//! reading of it directly, including the case where `B` deliberately exceeds
//! redeemable liability and the surplus becomes permanently committee-unavailable.
//!
//!   anchor build
//!   cargo test -p shielded_pool_anchor --test litesvm_custody_floor \
//!       -- --ignored --nocapture

use litesvm::LiteSVM;

// The authoritative empty-subtree table, taken from the program itself rather
// than retyped here. Its 21 VALUES are independently proven correct by
// `note_tree::tests::empty_subtrees_match_pinned_derivation`, which re-derives
// every entry from `empty[0] = Poseidon(2,0,0)` and
// `empty[i+1] = Poseidon(3, empty[i], empty[i])`. What THIS gate proves is the
// SERIALIZATION: that a real on-chain 24 -> 1721 migration wrote all 20 frontier
// entries, at the right offsets, in the right order. A truncated copy, an
// off-by-one, or a wrong offset is caught here; a wrong constant is caught there.
use shielded_pool_anchor::note_tree::EMPTY_SUBTREES;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::{AccountMeta, Address, Instruction, Message, Signature, Transaction};

use shielded_pool_interface::WithdrawalIntentV1;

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


// ── WITHDRAW_SOL_V1 canonical devnet proof (for the G11 redemption) ──────────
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

const C_CANON: [u8; 32] = [
    0x12, 0x72, 0x54, 0x5a, 0x56, 0x58, 0xb4, 0xe1, 0xf6, 0x69, 0xd6, 0x9a, 0x87, 0xf1, 0x2d,
    0x86, 0xaf, 0xbd, 0x46, 0x7c, 0x07, 0x56, 0x6b, 0x43, 0xa1, 0xaa, 0x57, 0xc9, 0x14, 0x29,
    0x87, 0xd4,
];
const CANONICAL_ROOT: [u8; 32] = [
    0x01, 0x94, 0x84, 0xfc, 0x7e, 0x68, 0x25, 0x7f, 0x3b, 0xbf, 0xbd, 0x27, 0x7b, 0xea, 0xbb,
    0x5a, 0x60, 0x82, 0xbc, 0x0d, 0xd6, 0xf9, 0x61, 0x54, 0xbd, 0xeb, 0xde, 0x0b, 0x81, 0xb7,
    0x2f, 0x38,
];
const ZK_NULLIFIER_HASH: [u8; 32] = [
    0x27, 0xcb, 0x78, 0xd0, 0x54, 0x1f, 0x39, 0x12, 0xc8, 0x64, 0x5b, 0xd6, 0x0a, 0xcb, 0xe7,
    0xa7, 0x20, 0x52, 0x25, 0xe0, 0xe6, 0xf5, 0x5a, 0x17, 0xf4, 0x84, 0x3a, 0xc7, 0x19, 0xe3,
    0xea, 0xfe,
];

// ── Addresses ────────────────────────────────────────────────────────────────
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
const ZK_NULLIFIER_MARKER_PDA: [u8; 32] = [
    0x12, 0xd6, 0x45, 0x83, 0x46, 0x33, 0xf9, 0xf1, 0xda, 0x61, 0x78, 0xfe, 0x2e, 0x37, 0x81,
    0x12, 0x4e, 0xc5, 0x95, 0xe4, 0x02, 0x99, 0x62, 0x95, 0x33, 0xe6, 0x05, 0xf0, 0x25, 0xaa,
    0xe1, 0xbb,
];
const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
const INSTRUCTIONS_SYSVAR: [u8; 32] = [
    0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2,
    0xc0, 0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75, 0xa5, 0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00,
    0x00, 0x00,
];
const COMPUTE_BUDGET_PROGRAM_ID: [u8; 32] = [
    0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32, 0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b,
    0xe7, 0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b, 0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00,
    0x00, 0x00,
];

// ── PRIVATE_CLAIM_V1 real proof (for G25) ────────────────────────────────────
// Lifted verbatim from litesvm_private_claim_real_proof.rs, which is NOT
// modified by S12 and must stay green. The synthetic note it claims is
// unrelated to the canonical deposit; what matters here is only that a
// SUCCESSFUL private_claim leaves `B` untouched.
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
// Root of the single-leaf depth-20 note tree containing the synthetic note.
const CLAIM_ROOT: [u8; 32] = [
    0x24, 0x1d, 0x3e, 0xe8, 0xcd, 0xde, 0xaa, 0xfe, 0xa4, 0x77, 0xcb, 0x5a, 0xc4, 0x39, 0x7c,
    0x6c, 0x28, 0x86, 0xf4, 0x11, 0x36, 0x68, 0x24, 0xba, 0x85, 0x53, 0x7e, 0x6c, 0x85, 0xa8,
    0x0e, 0xc5,
];

// GLOBAL_NULLIFIER_V1 = Poseidon(TAG_NULLIFIER, secret) for the synthetic note.
const CLAIM_NULLIFIER: [u8; 32] = [
    0x18, 0xac, 0xc8, 0xbc, 0x20, 0xc4, 0xb6, 0x67, 0x79, 0x54, 0x98, 0xb0, 0xad, 0xf4, 0xce,
    0x53, 0xe9, 0xaf, 0x09, 0xf1, 0x0e, 0x84, 0x3b, 0xf7, 0x80, 0x55, 0x29, 0x2b, 0x75, 0x2f,
    0xc0, 0xf8,
];

// Poseidon(DOMAIN_CLAIM_INTENT_V1, claim_action_context_hash,
//          claim_context_commitment) for the context constants above.
const CLAIM_INTENT_HASH: [u8; 32] = [
    0x11, 0xf4, 0x08, 0x45, 0xf8, 0xf8, 0x84, 0x8c, 0x07, 0xa2, 0x16, 0xe2, 0x45, 0xd8, 0xb1,
    0xb7, 0xbe, 0xfa, 0x9c, 0x00, 0xd3, 0x2c, 0x86, 0xc8, 0x55, 0xb7, 0x76, 0xa0, 0xda, 0xff,
    0x1e, 0xc9,
];

// Opaque instruction argument (NOT a Groth16 public input): the in-circuit
// Poseidon(DOMAIN_CLAIM_CONTEXT_V1, 0x0d…, 0x0e…, 0x0f…, 0x10…) — the locked
// Stage 1B parity value.
const CLAIM_CONTEXT_COMMITMENT: [u8; 32] = [
    0x2f, 0xa9, 0xd6, 0xc1, 0x2a, 0x84, 0xa4, 0xb5, 0x2f, 0xfc, 0xb6, 0x99, 0x5e, 0x4a, 0xd3,
    0x66, 0x7d, 0xb3, 0xfc, 0x4b, 0x17, 0x4f, 0x9f, 0xe0, 0xcf, 0xcb, 0x6b, 0x3a, 0xc4, 0x46,
    0x30, 0x00,
];

// PDA for seeds=[b"nullifier", CLAIM_NULLIFIER] under PROGRAM_ID.
const CLAIM_NULLIFIER_MARKER_PDA: [u8; 32] = [
    0x42, 0xf3, 0xe6, 0x61, 0x23, 0x0f, 0xf0, 0xfb, 0xbb, 0x16, 0xaf, 0x6f, 0x48, 0x43, 0x65,
    0x1b, 0x02, 0x4d, 0xd4, 0x73, 0xf5, 0x1b, 0x42, 0x7f, 0x74, 0x62, 0x3f, 0x95, 0x2b, 0xc1,
    0x3f, 0xa8,
];


// ── Anchor discriminators ────────────────────────────────────────────────────
const DISC_INIT_POOL: [u8; 8] = [0x5f, 0xb4, 0x0a, 0xac, 0x54, 0xae, 0xe8, 0x28];
const DISC_INIT_CONFIG: [u8; 8] = [0xd0, 0x7f, 0x15, 0x01, 0xc2, 0xbe, 0xc4, 0x46];
const DISC_INIT_NOTE_TREE: [u8; 8] = [0x96, 0xe8, 0xe1, 0x0a, 0xf2, 0xdb, 0x4b, 0x11];
const DISC_DEPOSIT_NOTE: [u8; 8] = [0x4b, 0xd4, 0x60, 0xb9, 0xb2, 0xa7, 0x1d, 0x39];
const DISC_WITHDRAW_ZK: [u8; 8] = [0xc8, 0x9d, 0x25, 0x36, 0x3c, 0x6a, 0x81, 0xcc];
const DISC_WITHDRAW: [u8; 8] = [0xb7, 0x12, 0x46, 0x9c, 0x94, 0x6d, 0xa1, 0x22];
const DISC_DEPOSIT: [u8; 8] = [0xf2, 0x23, 0xc6, 0x89, 0x52, 0xe1, 0xf2, 0xb6];
const DISC_ADD_ROOT: [u8; 8] = [0xc5, 0x0a, 0x27, 0x4d, 0x75, 0x57, 0xe4, 0xe9];
const DISC_PRIVATE_CLAIM: [u8; 8] = [0x75, 0xd5, 0x17, 0x22, 0xaa, 0xf0, 0x12, 0x50];
const DISC_MIGRATE_NOTE_TREE: [u8; 8] = [0x2a, 0xee, 0xf7, 0xd1, 0x78, 0x04, 0x42, 0x00];
const DISC_UPDATE_CONFIG: [u8; 8] = [0x74, 0xf2, 0x5a, 0xdb, 0xba, 0xa2, 0xb1, 0x0c];

const D_CANON: u64 = 1_000_000_000;
const FEE: u64 = 10_000_000;
const EXPIRY_SLOT: u64 = 500_000;
const CIRCUIT_VERSION: u64 = 1;
const CHAIN_ID: u64 = 1;

const CLAIM_EXPIRY_SLOT: u64 = 500_000;
const CLAIM_CIRCUIT_VERSION: u64 = 1;
const CLAIM_SUBMITTER: [u8; 32] = [0x0c; 32];

const POOL_TOTAL_DEPOSITS: usize = 40;
const POOL_NOTE_BACKED: usize = 57;
const POOL_LEN: usize = 65;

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

fn try_tx(svm: &mut LiteSVM, ixs: &[Instruction], payer: &Address) -> Result<(), String> {
    let mut msg = Message::new(ixs, Some(payer));
    msg.recent_blockhash = svm.latest_blockhash();
    let n = msg.header.num_required_signatures as usize;
    svm.send_transaction(Transaction {
        signatures: vec![Signature::default(); n],
        message: msg,
    })
    .map(|_| ())
    .map_err(|e| format!("{:?}", e.err))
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

fn anchor_pubkey(bytes: [u8; 32]) -> anchor_lang::prelude::Pubkey {
    anchor_lang::prelude::Pubkey::new_from_array(bytes)
}

fn nullifier_marker_pda(nullifier: &[u8; 32]) -> Address {
    let (pda, _bump) = Address::find_program_address(
        &[b"nullifier", nullifier.as_ref()],
        &Address::from(PROGRAM_ID),
    );
    pda
}

/// Borsh-serialize a `WithdrawIntent` exactly as the program's argument list
/// expects it.
fn serialize_intent(intent: &WithdrawalIntentV1) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&intent.commitment);
    d.extend_from_slice(&intent.nullifier);
    d.extend_from_slice(intent.recipient.as_ref());
    d.extend_from_slice(&intent.amount.to_le_bytes());
    d.extend_from_slice(&intent.fee.to_le_bytes());
    d.extend_from_slice(intent.relayer.as_ref());
    d.extend_from_slice(&intent.chain_id.to_le_bytes());
    d.extend_from_slice(&intent.nonce.to_le_bytes());
    d.extend_from_slice(&intent.audit_hash);
    d.push(intent.policy_id);
    d.extend_from_slice(&intent.merkle_root);
    d
}

fn make_intent(
    amount: u64,
    nonce: u64,
    nullifier: [u8; 32],
    merkle_root: [u8; 32],
) -> WithdrawalIntentV1 {
    WithdrawalIntentV1 {
        commitment: [0x21u8; 32],
        nullifier,
        recipient: anchor_pubkey(RECIPIENT),
        amount,
        fee: FEE,
        relayer: anchor_pubkey(RELAYER),
        chain_id: CHAIN_ID,
        nonce,
        audit_hash: [0x22u8; 32],
        policy_id: 1,
        merkle_root,
    }
}

// ── Anchor error codes (declaration order in errors.rs, base 6000) ──────────
const ERR_INSUFFICIENT_POOL_BALANCE: u32 = 6006;
const ERR_ATTESTATION_FAILED: u32 = 6012;
const ERR_CUSTODY_FLOOR_VIOLATION: u32 = 6047;
// Migration / pause guards (G12). Exact codes, so a guard test cannot pass on an
// unrelated rejection.
const ERR_PAUSED: u32 = 6000;
const ERR_UNAUTHORIZED_ADMIN: u32 = 6013;
const ERR_ALREADY_MIGRATED: u32 = 6024;
const ERR_NOT_PAUSED: u32 = 6049;

/// Send a non-ZK committee `withdraw` of `amount` and return the Anchor error
/// code the program stopped at.
///
/// ## Why this harness sends NO attestation instruction
///
/// LiteSVM 0.10 loads the Ed25519 precompile only when its non-default
/// `precompiles` cargo feature is enabled. Enabling it would require editing
/// `programs/shielded_pool_anchor/Cargo.toml`, which is a FROZEN path (contract
/// F15) and is NOT in the S12 authorized path table, so this suite must not
/// touch it. Without the precompile, any transaction carrying a real
/// Ed25519SigVerify instruction fails at `InvalidProgramForExecution` before
/// the program runs at all.
///
/// This is not a weakening of the gate, because of the ORDER of checks in
/// `instructions::withdraw`:
///
///   withdraw.rs:137   the custody-floor `require!`   <-- runs FIRST
///   withdraw.rs:169   attestation verification       <-- runs AFTER
///
/// So the returned code says exactly which gate the call reached:
///
///   6047 CustodyFloorViolation  the floor BLOCKED this amount
///   6012 AttestationFailed      the floor ALLOWED it, and only the (absent)
///                               committee signature stopped it
///
/// The security-critical direction — a floor that fails to block — is therefore
/// fully covered here, in the automatic tier. The completion of a fully
/// attested committee withdrawal is validator-backed and belongs to
/// `tests/withdraw.ts` (contract §4.2.3 manual tier, gate G13).
fn withdraw_gate(svm: &mut LiteSVM, amount: u64, nonce: u64, nullifier: [u8; 32]) -> u32 {
    withdraw_gate_with_root(svm, amount, nonce, nullifier, [0u8; 32])
}

/// As `withdraw_gate`, but presenting an explicit `merkle_root`.
///
/// The non-ZK `withdraw` path still checks `intent.merkle_root` against
/// `config.allowed_roots` whenever that set is non-empty (withdraw.rs:77-82),
/// and that check runs BEFORE the custody floor. S12 deliberately did NOT remove
/// the allowlist from this path — only from `withdraw_zk` — so any test that has
/// called `add_allowed_root` must present an allowlisted root here to reach the
/// floor gate at all.
fn withdraw_gate_with_root(
    svm: &mut LiteSVM,
    amount: u64,
    nonce: u64,
    nullifier: [u8; 32],
    merkle_root: [u8; 32],
) -> u32 {
    let intent = make_intent(amount, nonce, nullifier, merkle_root);
    let marker_pda = nullifier_marker_pda(&nullifier);

    let mut data = DISC_WITHDRAW.to_vec();
    data.extend_from_slice(&serialize_intent(&intent));
    data.extend_from_slice(&EXPIRY_SLOT.to_le_bytes());

    let withdraw_ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(Address::from(RELAYER), true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(marker_pda, false),
            AccountMeta::new(Address::from(RECIPIENT), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            AccountMeta::new_readonly(Address::from(INSTRUCTIONS_SYSVAR), false),
        ],
        data,
    };

    let relayer_addr = Address::from(RELAYER);
    let err = try_tx(svm, &[withdraw_ix], &relayer_addr)
        .expect_err("an unattested withdraw can never succeed");

    parse_custom_code(&err)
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

// ── Setup ────────────────────────────────────────────────────────────────────

struct Ctx {
    svm: LiteSVM,
    admin: Address,
}

fn setup() -> Ctx {
    let program = load_program();
    let mut svm = LiteSVM::new().with_sigverify(false);
    svm.add_program(Address::from(PROGRAM_ID), &program)
        .expect("failed to load shielded_pool_anchor program");

    let admin = Keypair::new().pubkey();
    svm.airdrop(&admin, 1_000_000_000_000).unwrap();
    svm.airdrop(&Address::from(RELAYER), 100_000_000_000).unwrap();
    svm.airdrop(&Address::from(RECIPIENT), 1_000_000).unwrap();
    svm.airdrop(&Address::from(CLAIM_SUBMITTER), 100_000_000_000)
        .unwrap();

    send_tx(
        &mut svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(admin, true),
                AccountMeta::new(Address::from(POOL_STATE_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data: DISC_INIT_POOL.to_vec(),
        }],
        &admin,
    );

    let mut config_data = DISC_INIT_CONFIG.to_vec();
    config_data.extend_from_slice(admin.as_ref());
    config_data.extend_from_slice(&1u32.to_le_bytes());
    config_data.extend_from_slice(admin.as_ref());
    config_data.push(1u8);
    config_data.extend_from_slice(&CHAIN_ID.to_le_bytes());
    send_tx(
        &mut svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(admin, true),
                AccountMeta::new(Address::from(CONFIG_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data: config_data,
        }],
        &admin,
    );

    send_tx(
        &mut svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(admin, true),
                AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
                AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data: DISC_INIT_NOTE_TREE.to_vec(),
        }],
        &admin,
    );

    Ctx { svm, admin }
}

/// Set `config.paused` via update_verifier_config.
fn pause(ctx: &mut Ctx, paused: bool) {
    let admin = ctx.admin;
    let mut data = DISC_UPDATE_CONFIG.to_vec();
    data.push(1u8);
    data.extend_from_slice(&1u32.to_le_bytes());
    data.extend_from_slice(admin.as_ref());
    data.push(u8::from(paused));
    send_tx(
        &mut ctx.svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new(admin, true),
                AccountMeta::new(Address::from(CONFIG_PDA), false),
            ],
            data,
        }],
        &admin,
    );
}

fn deposit_canonical_note(ctx: &mut Ctx) {
    let admin = ctx.admin;
    let mut data = DISC_DEPOSIT_NOTE.to_vec();
    data.extend_from_slice(&CANON_PROOF_A);
    data.extend_from_slice(&CANON_PROOF_B);
    data.extend_from_slice(&CANON_PROOF_C);
    data.extend_from_slice(&C_CANON);
    data.extend_from_slice(&D_CANON.to_le_bytes());

    let ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(admin, true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };
    send_tx(&mut ctx.svm, &[compute_budget_ix(400_000), ix], &admin);
}

/// Plain (non-note) deposit: adds committee-custodied surplus, `B` unchanged.
fn plain_deposit(ctx: &mut Ctx, amount: u64) {
    let admin = ctx.admin;
    let mut data = DISC_DEPOSIT.to_vec();
    data.extend_from_slice(&amount.to_le_bytes());
    send_tx(
        &mut ctx.svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            // `Deposit` takes exactly three accounts: depositor, pool_state,
            // system_program. It has no config account — passing one shifts the
            // list and Anchor rejects the config PDA as a non-executable
            // program (error 3009).
            accounts: vec![
                AccountMeta::new(admin, true),
                AccountMeta::new(Address::from(POOL_STATE_PDA), false),
                AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
            ],
            data,
        }],
        &admin,
    );
}

fn pool_data(svm: &LiteSVM) -> Vec<u8> {
    svm.get_account(&Address::from(POOL_STATE_PDA))
        .expect("pool_state")
        .data
}

fn pool_lamports(svm: &LiteSVM) -> u64 {
    svm.get_account(&Address::from(POOL_STATE_PDA))
        .expect("pool_state")
        .lamports
}

/// Read a little-endian u64 at a byte offset.
fn u64_at(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

fn backing_floor(svm: &LiteSVM) -> u64 {
    let d = pool_data(svm);
    u64::from_le_bytes(d[POOL_NOTE_BACKED..POOL_NOTE_BACKED + 8].try_into().unwrap())
}

fn total_deposits(svm: &LiteSVM) -> u64 {
    let d = pool_data(svm);
    u64::from_le_bytes(
        d[POOL_TOTAL_DEPOSITS..POOL_TOTAL_DEPOSITS + 8]
            .try_into()
            .unwrap(),
    )
}

/// Lamports the committee could spend if there were no floor: everything above
/// the pool account's own rent-exempt reserve.
fn pool_spendable(svm: &LiteSVM) -> u64 {
    let rent_min = svm.minimum_balance_for_rent_exemption(POOL_LEN);
    pool_lamports(svm).saturating_sub(rent_min)
}

// ══════════════════════════════════════════════════════════════════════════════
// G9 — the committee CANNOT cross the floor
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g9_committee_cannot_withdraw_across_the_note_backing_floor() {
    let mut ctx = setup();
    deposit_canonical_note(&mut ctx);

    assert_eq!(backing_floor(&ctx.svm), D_CANON, "B == 1 SOL after one deposit");

    let spendable = pool_spendable(&ctx.svm);
    assert!(spendable >= D_CANON);

    let pool_before = pool_lamports(&ctx.svm);
    let recipient_before = ctx
        .svm
        .get_account(&Address::from(RECIPIENT))
        .unwrap()
        .lamports;

    // Draining the ENTIRE spendable balance would leave the outstanding note
    // unbacked. The floor must block it.
    let code = withdraw_gate(&mut ctx.svm, spendable, 1, [0x31u8; 32]);
    assert_eq!(
        code, ERR_CUSTODY_FLOOR_VIOLATION,
        "a full drain must be stopped by the custody floor, got code {}",
        code
    );

    assert_eq!(pool_lamports(&ctx.svm), pool_before, "no lamports may move");
    assert_eq!(
        ctx.svm
            .get_account(&Address::from(RECIPIENT))
            .unwrap()
            .lamports,
        recipient_before,
        "the recipient must not be credited"
    );
    assert_eq!(
        backing_floor(&ctx.svm),
        D_CANON,
        "B unchanged by a failed withdraw"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G10 — surplus ABOVE the floor is still committee-custodied
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g10_surplus_above_the_floor_still_passes_the_custody_gate() {
    let mut ctx = setup();
    deposit_canonical_note(&mut ctx);

    // Plain (non-note-backed) liquidity — correctly committee custody.
    plain_deposit(&mut ctx, 5_000_000_000);
    assert_eq!(
        backing_floor(&ctx.svm),
        D_CANON,
        "a plain deposit must NOT raise B"
    );

    let spendable = pool_spendable(&ctx.svm);
    let surplus = spendable - D_CANON;
    assert!(surplus > FEE);

    // Withdrawing exactly the surplus passes the floor gate: the call proceeds
    // past it and is stopped only by the absent committee attestation.
    let code = withdraw_gate(&mut ctx.svm, surplus, 2, [0x32u8; 32]);
    assert_eq!(
        code, ERR_ATTESTATION_FAILED,
        "the surplus must clear the custody floor and reach attestation, got code {}",
        code
    );

    assert_eq!(
        backing_floor(&ctx.svm),
        D_CANON,
        "a rejected withdrawal must not change B"
    );
}

// The boundary, pinned exactly: surplus passes the floor gate, surplus + 1 does
// not. Two different error codes on two amounts one lamport apart is a sharper
// statement than "some smaller amount works".
#[test]
#[ignore]
fn g9_boundary_is_exactly_spendable_minus_b() {
    let mut ctx = setup();
    deposit_canonical_note(&mut ctx);
    plain_deposit(&mut ctx, 5_000_000_000);

    let spendable = pool_spendable(&ctx.svm);
    let surplus = spendable - D_CANON;

    assert_eq!(
        withdraw_gate(&mut ctx.svm, surplus + 1, 3, [0x33u8; 32]),
        ERR_CUSTODY_FLOOR_VIOLATION,
        "surplus + 1 must be blocked by the floor"
    );
    assert_eq!(
        withdraw_gate(&mut ctx.svm, surplus, 4, [0x34u8; 32]),
        ERR_ATTESTATION_FAILED,
        "exactly the surplus must clear the floor"
    );
}

// With no notes outstanding the floor binds nothing, so the entire spendable
// balance clears the gate. This is the control case that proves the floor is
// what blocks in G9, not some unrelated balance check.
#[test]
#[ignore]
fn g10_with_no_notes_outstanding_the_floor_binds_nothing() {
    let mut ctx = setup();
    plain_deposit(&mut ctx, 5_000_000_000);
    assert_eq!(backing_floor(&ctx.svm), 0, "no notes, no floor");

    let spendable = pool_spendable(&ctx.svm);
    assert_eq!(
        withdraw_gate(&mut ctx.svm, spendable, 7, [0x37u8; 32]),
        ERR_ATTESTATION_FAILED,
        "with B == 0 the whole spendable balance clears the custody floor"
    );

    // And one lamport beyond the spendable balance is stopped by the ordinary
    // balance check, not by the floor — the two gates stay distinguishable.
    assert_eq!(
        withdraw_gate(&mut ctx.svm, spendable + 1, 8, [0x38u8; 32]),
        ERR_INSUFFICIENT_POOL_BALANCE,
        "beyond the spendable balance the ordinary balance check fires"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G11 — the floor is RELEASED when the note is redeemed
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g11_floor_is_released_after_redemption_through_withdraw_zk() {
    let mut ctx = setup();
    deposit_canonical_note(&mut ctx);
    ctx.svm
        .airdrop(&Address::from(POOL_STATE_PDA), 5_000_000_000)
        .unwrap();

    assert_eq!(backing_floor(&ctx.svm), D_CANON);

    // Before redemption, a full drain is blocked by the floor.
    let spendable_before = pool_spendable(&ctx.svm);
    assert_eq!(
        withdraw_gate(&mut ctx.svm, spendable_before, 9, [0x39u8; 32]),
        ERR_CUSTODY_FLOOR_VIOLATION
    );

    // Redeem the note through the canonical ZK path.
    let mut data = DISC_WITHDRAW_ZK.to_vec();
    data.extend_from_slice(&W_PROOF_A);
    data.extend_from_slice(&W_PROOF_B);
    data.extend_from_slice(&W_PROOF_C);
    data.extend_from_slice(&CANONICAL_ROOT);
    data.extend_from_slice(&ZK_NULLIFIER_HASH);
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
            AccountMeta::new(Address::from(ZK_NULLIFIER_MARKER_PDA), false),
            AccountMeta::new(Address::from(RECIPIENT), false),
            AccountMeta::new_readonly(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };
    let relayer_addr = Address::from(RELAYER);
    try_tx(&mut ctx.svm, &[compute_budget_ix(400_000), ix], &relayer_addr)
        .expect("canonical ZK redemption must succeed");

    assert_eq!(backing_floor(&ctx.svm), 0, "B returns to 0 after redemption");

    // With B back at zero the same drain now clears the floor.
    let spendable_after = pool_spendable(&ctx.svm);
    assert_eq!(
        withdraw_gate(&mut ctx.svm, spendable_after, 10, [0x3au8; 32]),
        ERR_ATTESTATION_FAILED,
        "with B == 0 the full spendable balance clears the custody floor"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G25 — private_claim leaves B UNCHANGED (conservative over-reservation)
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g25_private_claim_does_not_decrement_the_backing_floor() {
    let mut ctx = setup();
    deposit_canonical_note(&mut ctx);

    // private_claim still gates its claim_root on config.allowed_roots (F19):
    // that path is deliberately unchanged by S12 because it moves no lamports.
    let admin = ctx.admin;
    let mut root_data = DISC_ADD_ROOT.to_vec();
    root_data.extend_from_slice(&CLAIM_ROOT);
    send_tx(
        &mut ctx.svm,
        &[Instruction {
            program_id: Address::from(PROGRAM_ID),
            accounts: vec![
                AccountMeta::new_readonly(admin, true),
                AccountMeta::new(Address::from(CONFIG_PDA), false),
            ],
            data: root_data,
        }],
        &admin,
    );

    let b_before = backing_floor(&ctx.svm);
    let deposits_before = total_deposits(&ctx.svm);
    let pool_before = pool_lamports(&ctx.svm);
    assert_eq!(b_before, D_CANON);

    let mut data = DISC_PRIVATE_CLAIM.to_vec();
    data.extend_from_slice(&CLAIM_PROOF_A);
    data.extend_from_slice(&CLAIM_PROOF_B);
    data.extend_from_slice(&CLAIM_PROOF_C);
    data.extend_from_slice(&CLAIM_ROOT);
    data.extend_from_slice(&CLAIM_NULLIFIER);
    data.extend_from_slice(&CLAIM_INTENT_HASH);
    data.extend_from_slice(&CLAIM_CONTEXT_COMMITMENT);
    data.extend_from_slice(&CLAIM_EXPIRY_SLOT.to_le_bytes());
    data.extend_from_slice(&CLAIM_CIRCUIT_VERSION.to_le_bytes());

    let submitter = Address::from(CLAIM_SUBMITTER);
    let claim_ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(submitter, true),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(CLAIM_NULLIFIER_MARKER_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };

    try_tx(
        &mut ctx.svm,
        &[compute_budget_ix(400_000), claim_ix],
        &submitter,
    )
    .expect("the real PRIVATE_CLAIM_V1 proof must be accepted");

    assert_eq!(
        backing_floor(&ctx.svm),
        b_before,
        "private_claim must NOT decrement B — the handler authenticates no amount, \
         so inferring one from caller input would open a new hole"
    );
    assert_eq!(total_deposits(&ctx.svm), deposits_before);
    assert_eq!(pool_lamports(&ctx.svm), pool_before, "a claim moves nothing");

    // The nullifier really was consumed, so this is a genuine extinguishment.
    let marker = ctx
        .svm
        .get_account(&Address::from(CLAIM_NULLIFIER_MARKER_PDA))
        .expect("claim nullifier marker must exist");
    assert!(!marker.data.is_empty(), "the marker must have been created");

    // And the reserved lamports remain committee-unavailable afterwards: `B`
    // now exceeds redeemable liability, and that surplus stays locked. This is
    // the intentional conservative over-reservation of contract §3.3.
    // CLAIM_ROOT is in config.allowed_roots (added above for the claim), so it
    // is what this probe must present to get past the non-ZK withdraw allowlist
    // check and actually reach the custody floor.
    let spendable = pool_spendable(&ctx.svm);
    assert_eq!(
        withdraw_gate_with_root(&mut ctx.svm, spendable, 11, [0x3bu8; 32], CLAIM_ROOT),
        ERR_CUSTODY_FLOOR_VIOLATION,
        "after a sacrificial claim the over-reserved surplus stays locked"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G12 — REAL legacy-account injection and end-to-end paused migration
// ══════════════════════════════════════════════════════════════════════════════
//
// Contract §7 assigns this gate to THIS file specifically, because host byte
// tests cannot prove live account resize, rent top-up, authorization, paused
// sequencing, or on-chain serialization. Everything below therefore injects a
// REAL pre-S12 serialized account and runs the REAL instruction against the
// real SBF artifact.
//
// Exact numeric Anchor error codes are asserted throughout — a bare "some
// custom error" predicate would pass for an unrelated rejection and would not
// establish the guard it claims to.

const DISC_MIGRATE_POOL: [u8; 8] = [0x37, 0xaa, 0xab, 0x7b, 0xd2, 0x45, 0x27, 0xac];

// Anchor discriminator sha256("account:PoolState")[0..8] and
// sha256("account:NoteTreeState")[0..8], read back from the live accounts rather
// than hard-coded, so a discriminator change cannot silently pass these tests.

/// Pre-S12 `PoolState` byte length.
const PRE_S12_POOL_LEN: usize = 57;
/// Pre-S12 `NoteTreeState` byte length.
const PRE_S12_NOTE_TREE_LEN: usize = 24;

const POOL_AUTHORITY_OFF: usize = 8;
const POOL_TOTAL_WITHDRAWALS: usize = 48;
const POOL_BUMP_OFF: usize = 56;

const TREE_TREE_DEPTH_OFF: usize = 16;
const TREE_BUMP_OFF: usize = 17;
const TREE_FRONTIER_OFF: usize = 24;
const TREE_RING_OFF: usize = 664;
const TREE_RING_INDEX_OFF: usize = 1688;
const TREE_CURRENT_ROOT_OFF: usize = 1689;
const CURRENT_NOTE_TREE_LEN: usize = 1721;

/// EMPTY_SUBTREES[0] = Poseidon(TAG_LEAF = 2, 0, 0).
const EMPTY_SUBTREE_0: [u8; 32] = [
    0x1d, 0x42, 0x67, 0xad, 0x68, 0xf7, 0x4b, 0x8a, 0xb9, 0x5b, 0x6f, 0x80, 0xc2, 0xde, 0x89,
    0x82, 0x27, 0xe7, 0xf3, 0x3a, 0xd5, 0xd3, 0x63, 0x4a, 0x64, 0x4d, 0x07, 0x73, 0xd4, 0xea,
    0x85, 0xb8,
];

/// EMPTY_SUBTREES[20] — the root of the empty depth-20 tree.
const EMPTY_TREE_ROOT: [u8; 32] = [
    0x08, 0x30, 0x9c, 0xca, 0xfe, 0x9e, 0x33, 0x1e, 0x3f, 0xc3, 0x26, 0xa3, 0x8f, 0xd7, 0x3b,
    0x32, 0x81, 0x4d, 0x59, 0x31, 0x4d, 0xde, 0x4a, 0x71, 0xed, 0x62, 0x9b, 0xd5, 0xe9, 0x06,
    0x7a, 0x25,
];

fn migrate_note_tree_ix(admin: Address) -> Instruction {
    Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(admin, true),
            AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data: DISC_MIGRATE_NOTE_TREE.to_vec(),
    }
}

/// `migrate_pool(authority)` — Borsh arg is a 32-byte Pubkey.
fn migrate_pool_ix(admin: Address, authority: Address) -> Instruction {
    let mut data = DISC_MIGRATE_POOL.to_vec();
    data.extend_from_slice(authority.as_ref());
    Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(admin, true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    }
}

/// Overwrite the live pool account with a REAL 57-byte pre-S12 `PoolState`.
///
/// The discriminator, authority and bump are carried over from the live account
/// so the PDA and Anchor account checks remain genuine; only the layout is wound
/// back. Lamports are reduced to the 57-byte rent minimum so the migration must
/// actually perform its rent top-up rather than coasting on an over-funded
/// account.
fn inject_pre_s12_pool(svm: &mut LiteSVM, total_deposits: u64, total_withdrawals: u64) {
    let addr = Address::from(POOL_STATE_PDA);
    let mut acct = svm.get_account(&addr).expect("pool_state must exist");
    let current = acct.data.clone();
    assert_eq!(
        current.len(),
        POOL_LEN,
        "setup must produce the current 65-byte pool before winding it back"
    );

    let mut legacy = vec![0u8; PRE_S12_POOL_LEN];
    legacy[0..8].copy_from_slice(&current[0..8]); // real discriminator
    legacy[POOL_AUTHORITY_OFF..40].copy_from_slice(&current[POOL_AUTHORITY_OFF..40]);
    legacy[40..48].copy_from_slice(&total_deposits.to_le_bytes());
    legacy[POOL_TOTAL_WITHDRAWALS..56].copy_from_slice(&total_withdrawals.to_le_bytes());
    legacy[POOL_BUMP_OFF] = current[POOL_BUMP_OFF]; // real bump

    acct.data = legacy;
    acct.lamports = svm.minimum_balance_for_rent_exemption(PRE_S12_POOL_LEN);
    svm.set_account(addr, acct).expect("inject pre-S12 pool");
}

/// Overwrite the live note tree with a REAL 24-byte pre-S12 `NoteTreeState`
/// carrying a NONZERO `leaf_count`, so the reset is observable.
fn inject_pre_s12_note_tree(svm: &mut LiteSVM, leaf_count: u64) {
    let addr = Address::from(NOTE_TREE_PDA);
    let mut acct = svm.get_account(&addr).expect("note_tree must exist");
    let current = acct.data.clone();
    assert_eq!(
        current.len(),
        CURRENT_NOTE_TREE_LEN,
        "setup must produce the current 1721-byte tree before winding it back"
    );

    let mut legacy = vec![0u8; PRE_S12_NOTE_TREE_LEN];
    legacy[0..8].copy_from_slice(&current[0..8]); // real discriminator
    legacy[8..16].copy_from_slice(&leaf_count.to_le_bytes());
    legacy[TREE_TREE_DEPTH_OFF] = current[TREE_TREE_DEPTH_OFF]; // real depth (20)
    legacy[TREE_BUMP_OFF] = current[TREE_BUMP_OFF]; // real bump

    acct.data = legacy;
    acct.lamports = svm.minimum_balance_for_rent_exemption(PRE_S12_NOTE_TREE_LEN);
    svm.set_account(addr, acct).expect("inject pre-S12 note tree");
}

fn tree_bytes(svm: &LiteSVM) -> Vec<u8> {
    svm.get_account(&Address::from(NOTE_TREE_PDA))
        .expect("note_tree")
        .data
}

/// Compare the whole migrated 640-byte frontier against `EMPTY_SUBTREES[0..20]`.
///
/// Returns the index of the first mismatching entry, or `None` when all 20 are
/// correct. Returning the index rather than asserting inline lets the corruption
/// regression below prove this check actually discriminates.
fn first_frontier_mismatch(tree: &[u8]) -> Option<usize> {
    (0..NOTE_TREE_DEPTH_USIZE).find(|&i| {
        let off = TREE_FRONTIER_OFF + i * 32;
        tree[off..off + 32] != EMPTY_SUBTREES[i][..]
    })
}

/// Assert every one of the 20 frontier entries equals its empty-subtree value.
fn assert_frontier_fully_initialized(tree: &[u8]) {
    // The frontier occupies exactly the 640 bytes between the prefix and the ring.
    assert_eq!(
        TREE_RING_OFF - TREE_FRONTIER_OFF,
        NOTE_TREE_DEPTH_USIZE * 32,
        "frontier region must be exactly 20 * 32 = 640 bytes"
    );

    if let Some(i) = first_frontier_mismatch(tree) {
        let off = TREE_FRONTIER_OFF + i * 32;
        panic!(
            "frontier[{}] (bytes {}..{}) != EMPTY_SUBTREES[{}]\n  actual:   {:02x?}\n  expected: {:02x?}",
            i,
            off,
            off + 32,
            i,
            &tree[off..off + 32],
            &EMPTY_SUBTREES[i][..]
        );
    }

    // Belt and braces: the entries must also be pairwise distinct, so a bulk
    // fill with one repeated value cannot satisfy the loop above.
    for i in 0..NOTE_TREE_DEPTH_USIZE {
        for j in (i + 1)..NOTE_TREE_DEPTH_USIZE {
            let a = TREE_FRONTIER_OFF + i * 32;
            let b = TREE_FRONTIER_OFF + j * 32;
            assert_ne!(
                tree[a..a + 32],
                tree[b..b + 32],
                "frontier[{}] and frontier[{}] must differ",
                i,
                j
            );
        }
    }
}

/// Number of frontier levels. Mirrors `state::NOTE_TREE_DEPTH`.
const NOTE_TREE_DEPTH_USIZE: usize = 20;

// ── G12.1 — the mandatory real legacy migration, end to end, under pause ────

#[test]
#[ignore]
fn g12_real_legacy_injection_paired_migration_under_pause() {
    let mut ctx = setup();

    // Real pre-S12 accounts, with values that must survive (pool) or be reset
    // (tree) so the transition is observable rather than vacuous.
    const LEGACY_DEPOSITS: u64 = 7_000_000_000;
    const LEGACY_WITHDRAWALS: u64 = 3_000_000_000;
    const LEGACY_LEAF_COUNT: u64 = 17;

    inject_pre_s12_pool(&mut ctx.svm, LEGACY_DEPOSITS, LEGACY_WITHDRAWALS);
    inject_pre_s12_note_tree(&mut ctx.svm, LEGACY_LEAF_COUNT);

    // Preconditions: both accounts really are at the pre-S12 lengths.
    assert_eq!(pool_data(&ctx.svm).len(), PRE_S12_POOL_LEN);
    assert_eq!(tree_bytes(&ctx.svm).len(), PRE_S12_NOTE_TREE_LEN);

    let admin = ctx.admin;

    // ── Both migrations REJECT while unpaused, with the exact code ───────────
    //
    // This is the S12-F-01 regression: before the repair, migrate_pool had no
    // pause check at all and this call succeeded, zeroing B while the canonical
    // epoch was still live.
    let err = try_tx(&mut ctx.svm, &[migrate_pool_ix(admin, admin)], &admin)
        .expect_err("unpaused migrate_pool must be rejected");
    assert_eq!(
        parse_custom_code(&err),
        ERR_NOT_PAUSED,
        "unpaused migrate_pool must fail with NotPaused, got {}",
        err
    );

    let err = try_tx(&mut ctx.svm, &[migrate_note_tree_ix(admin)], &admin)
        .expect_err("unpaused migrate_note_tree must be rejected");
    assert_eq!(parse_custom_code(&err), ERR_NOT_PAUSED);

    // No state moved on either rejected path.
    assert_eq!(pool_data(&ctx.svm).len(), PRE_S12_POOL_LEN);
    assert_eq!(tree_bytes(&ctx.svm).len(), PRE_S12_NOTE_TREE_LEN);

    // ── Pause, then migrate in the PINNED order: tree, then pool ─────────────
    pause(&mut ctx, true);

    try_tx(&mut ctx.svm, &[migrate_note_tree_ix(admin)], &admin)
        .expect("paused migrate_note_tree must succeed on a real 24-byte tree");

    let t = tree_bytes(&ctx.svm);
    assert_eq!(t.len(), CURRENT_NOTE_TREE_LEN, "tree resized 24 -> 1721");
    assert_eq!(
        u64_at(&t, 8),
        0,
        "the canonical epoch is RESET: leaf_count must be 0, not {}",
        LEGACY_LEAF_COUNT
    );
    assert_eq!(t[TREE_TREE_DEPTH_OFF], 20, "tree_depth preserved");
    assert!(
        t[18..24].iter().all(|b| *b == 0),
        "padding must be zeroed"
    );
    // The COMPLETE 640-byte frontier, entry by entry. Checking only entry 0 left
    // 608 bytes unverified: any or all of entries 1..19 could have been
    // mis-serialized and the gate would still have passed.
    assert_frontier_fully_initialized(&t);
    assert!(
        t[TREE_RING_OFF..TREE_RING_INDEX_OFF].iter().all(|b| *b == 0),
        "the root ring must be zeroed by the reset"
    );
    assert_eq!(t[TREE_RING_INDEX_OFF], 0, "ring index reset");
    assert_eq!(
        &t[TREE_CURRENT_ROOT_OFF..TREE_CURRENT_ROOT_OFF + 32],
        &EMPTY_TREE_ROOT[..],
        "current_root must be EMPTY_SUBTREES[20]"
    );

    // Now the pool, in the same paused window.
    let pool_before = pool_data(&ctx.svm);
    try_tx(&mut ctx.svm, &[migrate_pool_ix(admin, admin)], &admin)
        .expect("paused migrate_pool must succeed on a real 57-byte pool");

    let p = pool_data(&ctx.svm);
    assert_eq!(p.len(), POOL_LEN, "pool resized 57 -> 65");
    assert_eq!(
        &p[0..PRE_S12_POOL_LEN],
        &pool_before[0..PRE_S12_POOL_LEN],
        "the pre-S12 prefix must be preserved BYTE FOR BYTE"
    );
    assert_eq!(
        u64_at(&p, POOL_TOTAL_DEPOSITS),
        LEGACY_DEPOSITS,
        "total_deposits survives the resize"
    );
    assert_eq!(
        u64_at(&p, POOL_TOTAL_WITHDRAWALS),
        LEGACY_WITHDRAWALS,
        "total_withdrawals survives the resize"
    );
    assert_eq!(
        backing_floor(&ctx.svm),
        0,
        "note_backed_lamports must be initialized to 0"
    );

    // ── The contracted joint postcondition ──────────────────────────────────
    //
    // B = 0 is sound ONLY because the canonical epoch is simultaneously empty.
    // Asserting both together is what proves the zero write cannot have omitted
    // a post-reset canonical liability.
    assert_eq!(u64_at(&tree_bytes(&ctx.svm), 8), 0, "leaf_count == 0");
    assert_eq!(backing_floor(&ctx.svm), 0, "B == 0");

    // Both accounts are rent-exempt at their new sizes after the top-ups.
    let pool_lamports_after = pool_lamports(&ctx.svm);
    assert!(
        pool_lamports_after >= ctx.svm.minimum_balance_for_rent_exemption(POOL_LEN),
        "pool must be rent-exempt at 65 bytes after the migration top-up"
    );
    let tree_lamports = ctx
        .svm
        .get_account(&Address::from(NOTE_TREE_PDA))
        .unwrap()
        .lamports;
    assert!(
        tree_lamports >= ctx.svm.minimum_balance_for_rent_exemption(CURRENT_NOTE_TREE_LEN),
        "note tree must be rent-exempt at 1721 bytes after the migration top-up"
    );
}

// ── G12.2 — idempotence on the REAL migrated accounts, exact codes ──────────

#[test]
#[ignore]
fn g12_both_migrations_are_idempotence_guarded_after_a_real_migration() {
    let mut ctx = setup();
    inject_pre_s12_pool(&mut ctx.svm, 1_000, 2_000);
    inject_pre_s12_note_tree(&mut ctx.svm, 5);
    pause(&mut ctx, true);
    let admin = ctx.admin;

    try_tx(&mut ctx.svm, &[migrate_note_tree_ix(admin)], &admin).expect("tree migration");
    try_tx(&mut ctx.svm, &[migrate_pool_ix(admin, admin)], &admin).expect("pool migration");

    // Re-running either must report AlreadyMigrated, by exact code — not merely
    // "some error" — so a different rejection cannot masquerade as idempotence.
    let err = try_tx(&mut ctx.svm, &[migrate_note_tree_ix(admin)], &admin)
        .expect_err("second tree migration must be refused");
    assert_eq!(parse_custom_code(&err), ERR_ALREADY_MIGRATED);

    let err = try_tx(&mut ctx.svm, &[migrate_pool_ix(admin, admin)], &admin)
        .expect_err("second pool migration must be refused");
    assert_eq!(parse_custom_code(&err), ERR_ALREADY_MIGRATED);

    // A refused re-run changes nothing.
    assert_eq!(pool_data(&ctx.svm).len(), POOL_LEN);
    assert_eq!(tree_bytes(&ctx.svm).len(), CURRENT_NOTE_TREE_LEN);
    assert_eq!(backing_floor(&ctx.svm), 0);
}

// ── G12.3 — authorization holds on the real legacy accounts ────────────────

#[test]
#[ignore]
fn g12_non_admin_cannot_migrate_real_legacy_accounts() {
    let mut ctx = setup();
    inject_pre_s12_pool(&mut ctx.svm, 1_000, 2_000);
    inject_pre_s12_note_tree(&mut ctx.svm, 5);
    pause(&mut ctx, true);

    let intruder = Address::from(RELAYER);

    let err = try_tx(&mut ctx.svm, &[migrate_pool_ix(intruder, intruder)], &intruder)
        .expect_err("non-admin migrate_pool must be refused");
    assert_eq!(parse_custom_code(&err), ERR_UNAUTHORIZED_ADMIN);

    let err = try_tx(&mut ctx.svm, &[migrate_note_tree_ix(intruder)], &intruder)
        .expect_err("non-admin migrate_note_tree must be refused");
    assert_eq!(parse_custom_code(&err), ERR_UNAUTHORIZED_ADMIN);

    // Still at the pre-S12 layouts: nothing was migrated by an unauthorized call.
    assert_eq!(pool_data(&ctx.svm).len(), PRE_S12_POOL_LEN);
    assert_eq!(tree_bytes(&ctx.svm).len(), PRE_S12_NOTE_TREE_LEN);
}

// ── G12.4 — the pause window admits no deposit and no ZK withdrawal ────────

#[test]
#[ignore]
fn g12_no_deposit_can_occur_inside_the_paused_migration_window() {
    let mut ctx = setup();
    pause(&mut ctx, true);
    let admin = ctx.admin;

    let mut data = DISC_DEPOSIT_NOTE.to_vec();
    data.extend_from_slice(&CANON_PROOF_A);
    data.extend_from_slice(&CANON_PROOF_B);
    data.extend_from_slice(&CANON_PROOF_C);
    data.extend_from_slice(&C_CANON);
    data.extend_from_slice(&D_CANON.to_le_bytes());

    let deposit_ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(admin, true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };

    let err = try_tx(
        &mut ctx.svm,
        &[compute_budget_ix(400_000), deposit_ix],
        &admin,
    )
    .expect_err("no deposit may be admitted while paused");
    assert_eq!(
        parse_custom_code(&err),
        ERR_PAUSED,
        "expected Paused, got {}",
        err
    );

    assert_eq!(backing_floor(&ctx.svm), 0, "B stays 0 through the window");
}

#[test]
#[ignore]
fn g12_no_zk_withdrawal_can_occur_inside_the_paused_migration_window() {
    let mut ctx = setup();
    deposit_canonical_note(&mut ctx);
    ctx.svm
        .airdrop(&Address::from(POOL_STATE_PDA), 5_000_000_000)
        .unwrap();
    pause(&mut ctx, true);

    let mut data = DISC_WITHDRAW_ZK.to_vec();
    data.extend_from_slice(&W_PROOF_A);
    data.extend_from_slice(&W_PROOF_B);
    data.extend_from_slice(&W_PROOF_C);
    data.extend_from_slice(&CANONICAL_ROOT);
    data.extend_from_slice(&ZK_NULLIFIER_HASH);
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
            AccountMeta::new(Address::from(ZK_NULLIFIER_MARKER_PDA), false),
            AccountMeta::new(Address::from(RECIPIENT), false),
            AccountMeta::new_readonly(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };
    let relayer_addr = Address::from(RELAYER);
    let err = try_tx(&mut ctx.svm, &[compute_budget_ix(400_000), ix], &relayer_addr)
        .expect_err("no ZK withdrawal may settle while paused");
    assert_eq!(parse_custom_code(&err), ERR_PAUSED);
    assert_eq!(
        backing_floor(&ctx.svm),
        D_CANON,
        "B unchanged by the rejected withdrawal"
    );
}

// ── G12.5 — the frontier check actually discriminates ───────────────────────
//
// S12-F-02 residual: the previous gate asserted only frontier[0], so 608 of the
// 640 frontier bytes were unverified. These tests prove the replacement check
// would REJECT a corruption in a later entry — otherwise "all 20 verified" would
// be an unfalsifiable claim.

#[test]
#[ignore]
fn g12_frontier_check_detects_corruption_in_a_later_entry() {
    let mut ctx = setup();
    inject_pre_s12_pool(&mut ctx.svm, 1_000, 2_000);
    inject_pre_s12_note_tree(&mut ctx.svm, 5);
    pause(&mut ctx, true);
    let admin = ctx.admin;

    try_tx(&mut ctx.svm, &[migrate_note_tree_ix(admin)], &admin)
        .expect("real 24 -> 1721 migration");

    // The genuine migration passes the full check.
    let good = tree_bytes(&ctx.svm);
    assert_eq!(
        first_frontier_mismatch(&good),
        None,
        "a genuine migration must initialize every frontier entry"
    );

    // Corrupt the LAST entry — the one furthest from the old frontier[0]-only
    // assertion, and the one a truncated copy would most plausibly miss.
    let addr = Address::from(NOTE_TREE_PDA);
    let mut acct = ctx.svm.get_account(&addr).expect("note_tree");
    let last = TREE_FRONTIER_OFF + 19 * 32;
    acct.data[last] ^= 0xff;
    ctx.svm.set_account(addr, acct).expect("corrupt frontier[19]");

    let corrupted = tree_bytes(&ctx.svm);
    assert_eq!(
        first_frontier_mismatch(&corrupted),
        Some(19),
        "a corrupted frontier[19] must be detected"
    );

    // And the old single-entry assertion would NOT have caught it — which is
    // precisely why the check had to be widened.
    assert_eq!(
        &corrupted[TREE_FRONTIER_OFF..TREE_FRONTIER_OFF + 32],
        &EMPTY_SUBTREES[0][..],
        "frontier[0] is still correct, so a frontier[0]-only gate stays green"
    );
}

#[test]
#[ignore]
fn g12_frontier_check_detects_corruption_at_every_level() {
    let mut ctx = setup();
    inject_pre_s12_pool(&mut ctx.svm, 1_000, 2_000);
    inject_pre_s12_note_tree(&mut ctx.svm, 5);
    pause(&mut ctx, true);
    let admin = ctx.admin;
    try_tx(&mut ctx.svm, &[migrate_note_tree_ix(admin)], &admin)
        .expect("real migration");

    let base = tree_bytes(&ctx.svm);
    assert_eq!(first_frontier_mismatch(&base), None);

    // Every one of the 20 levels is genuinely covered, not just the endpoints.
    for i in 0..NOTE_TREE_DEPTH_USIZE {
        let mut mutated = base.clone();
        mutated[TREE_FRONTIER_OFF + i * 32 + 31] ^= 0x01;
        assert_eq!(
            first_frontier_mismatch(&mutated),
            Some(i),
            "corruption at frontier[{}] must be detected",
            i
        );
    }
}
