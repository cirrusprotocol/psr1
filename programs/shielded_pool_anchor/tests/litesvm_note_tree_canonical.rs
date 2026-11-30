//! LiteSVM integration test: the program-maintained canonical note tree.
//!
//! Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//!            (revision 3) §1, §7 (gates G3–G6) — implementation unit S12.
//!
//! Covers, against the REAL non-mock SBF artifact:
//!
//!   G3  canonical-root conformance ON THE SOLANA TARGET — one bound deposit
//!       must reproduce the exact root the committed WITHDRAW_SOL_V1 proof was
//!       generated for, proving the `sol_poseidon` branch agrees with both the
//!       circom circuit and the TypeScript indexer
//!   G4  end to end with NO `add_allowed_root` anywhere in the setup
//!   G5  A1 regression — an operator-submitted root does not authorize a
//!       value-moving ZK withdrawal
//!   G6  32-entry root ring: a root still inside the window is accepted, an
//!       evicted one is rejected
//!
//!   anchor build
//!   cargo test -p shielded_pool_anchor --test litesvm_note_tree_canonical \
//!       -- --ignored --nocapture

use litesvm::LiteSVM;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::{AccountMeta, Address, Instruction, Message, Signature, Transaction};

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


// ── WITHDRAW_SOL_V1 canonical devnet proof ───────────────────────────────────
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

/// C(12345, 1_000_000_000) — the canonical devnet leaf.
const C_CANON: [u8; 32] = [
    0x12, 0x72, 0x54, 0x5a, 0x56, 0x58, 0xb4, 0xe1, 0xf6, 0x69, 0xd6, 0x9a, 0x87, 0xf1, 0x2d,
    0x86, 0xaf, 0xbd, 0x46, 0x7c, 0x07, 0x56, 0x6b, 0x43, 0xa1, 0xaa, 0x57, 0xc9, 0x14, 0x29,
    0x87, 0xd4,
];

/// The root of the depth-20 tree holding C_CANON at index 0 (contract F17).
/// Independently pinned by lib/zk_indexer and by circuits/WITHDRAW_SOL_V1.circom.
const CANONICAL_ROOT: [u8; 32] = [
    0x01, 0x94, 0x84, 0xfc, 0x7e, 0x68, 0x25, 0x7f, 0x3b, 0xbf, 0xbd, 0x27, 0x7b, 0xea, 0xbb,
    0x5a, 0x60, 0x82, 0xbc, 0x0d, 0xd6, 0xf9, 0x61, 0x54, 0xbd, 0xeb, 0xde, 0x0b, 0x81, 0xb7,
    0x2f, 0x38,
];

/// EMPTY_SUBTREES[20] — the root of the empty depth-20 tree.
const EMPTY_TREE_ROOT: [u8; 32] = [
    0x08, 0x30, 0x9c, 0xca, 0xfe, 0x9e, 0x33, 0x1e, 0x3f, 0xc3, 0x26, 0xa3, 0x8f, 0xd7, 0x3b,
    0x32, 0x81, 0x4d, 0x59, 0x31, 0x4d, 0xde, 0x4a, 0x71, 0xed, 0x62, 0x9b, 0xd5, 0xe9, 0x06,
    0x7a, 0x25,
];

const NULLIFIER_HASH: [u8; 32] = [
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

// ── Anchor discriminators ────────────────────────────────────────────────────
const DISC_INIT_POOL: [u8; 8] = [0x5f, 0xb4, 0x0a, 0xac, 0x54, 0xae, 0xe8, 0x28];
const DISC_INIT_CONFIG: [u8; 8] = [0xd0, 0x7f, 0x15, 0x01, 0xc2, 0xbe, 0xc4, 0x46];
const DISC_INIT_NOTE_TREE: [u8; 8] = [0x96, 0xe8, 0xe1, 0x0a, 0xf2, 0xdb, 0x4b, 0x11];
const DISC_DEPOSIT_NOTE: [u8; 8] = [0x4b, 0xd4, 0x60, 0xb9, 0xb2, 0xa7, 0x1d, 0x39];
const DISC_WITHDRAW_ZK: [u8; 8] = [0xc8, 0x9d, 0x25, 0x36, 0x3c, 0x6a, 0x81, 0xcc];
const DISC_ADD_ROOT: [u8; 8] = [0xc5, 0x0a, 0x27, 0x4d, 0x75, 0x57, 0xe4, 0xe9];

const ERR_NOTE_TREE_ROOT_UNKNOWN: u32 = 6045;

const D_CANON: u64 = 1_000_000_000;
const FEE: u64 = 10_000_000;
const EXPIRY_SLOT: u64 = 500_000;
const CIRCUIT_VERSION: u64 = 1;
const CHAIN_ID: u64 = 1;

const ROOT_WINDOW: usize = 32;

// ── NoteTreeState byte offsets ───────────────────────────────────────────────
const TREE_LEAF_COUNT: usize = 8;
const TREE_TREE_DEPTH: usize = 16;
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

fn compute_budget_ix(limit: u32) -> Instruction {
    let mut data = vec![0x02];
    data.extend_from_slice(&limit.to_le_bytes());
    Instruction {
        program_id: Address::from(COMPUTE_BUDGET_PROGRAM_ID),
        accounts: vec![],
        data,
    }
}

/// Setup with NO `add_allowed_root` anywhere — that is the point of G4.
fn setup() -> (LiteSVM, Address) {
    let program = load_program();
    let mut svm = LiteSVM::new().with_sigverify(false);
    svm.add_program(Address::from(PROGRAM_ID), &program)
        .expect("failed to load shielded_pool_anchor program");

    let admin = Keypair::new().pubkey();
    svm.airdrop(&admin, 1_000_000_000_000).unwrap();
    svm.airdrop(&Address::from(RELAYER), 100_000_000_000).unwrap();
    svm.airdrop(&Address::from(RECIPIENT), 1_000_000).unwrap();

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

    (svm, admin)
}

fn deposit_canonical(svm: &mut LiteSVM, admin: &Address) {
    let mut data = DISC_DEPOSIT_NOTE.to_vec();
    data.extend_from_slice(&CANON_PROOF_A);
    data.extend_from_slice(&CANON_PROOF_B);
    data.extend_from_slice(&CANON_PROOF_C);
    data.extend_from_slice(&C_CANON);
    data.extend_from_slice(&D_CANON.to_le_bytes());

    let ix = Instruction {
        program_id: Address::from(PROGRAM_ID),
        accounts: vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new(Address::from(POOL_STATE_PDA), false),
            AccountMeta::new_readonly(Address::from(CONFIG_PDA), false),
            AccountMeta::new(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };
    send_tx(svm, &[compute_budget_ix(400_000), ix], admin);
}

fn tree_bytes(svm: &LiteSVM) -> Vec<u8> {
    svm.get_account(&Address::from(NOTE_TREE_PDA))
        .expect("note_tree")
        .data
}

fn pool_lamports(svm: &LiteSVM) -> u64 {
    svm.get_account(&Address::from(POOL_STATE_PDA))
        .expect("pool_state")
        .lamports
}

fn u64_at(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

fn root_at(d: &[u8], off: usize) -> [u8; 32] {
    d[off..off + 32].try_into().unwrap()
}

fn ring_contains(d: &[u8], root: &[u8; 32]) -> bool {
    (0..ROOT_WINDOW).any(|i| {
        let off = TREE_RING + i * 32;
        &d[off..off + 32] == &root[..]
    })
}

/// Attempt a ZK withdrawal against `root`.
fn try_withdraw_zk(svm: &mut LiteSVM, root: [u8; 32]) -> Result<(), String> {
    let mut data = DISC_WITHDRAW_ZK.to_vec();
    data.extend_from_slice(&W_PROOF_A);
    data.extend_from_slice(&W_PROOF_B);
    data.extend_from_slice(&W_PROOF_C);
    data.extend_from_slice(&root);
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
            // The seventh account: the canonical root source.
            AccountMeta::new_readonly(Address::from(NOTE_TREE_PDA), false),
            AccountMeta::new_readonly(Address::from(SYSTEM_PROGRAM_ID), false),
        ],
        data,
    };
    let relayer = Address::from(RELAYER);
    try_tx(svm, &[compute_budget_ix(400_000), ix], &relayer)
}

// ══════════════════════════════════════════════════════════════════════════════
// G3 — canonical-root conformance ON THE SOLANA TARGET
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g3_one_bound_deposit_reproduces_the_canonical_root_on_chain() {
    let (mut svm, admin) = setup();

    // A freshly initialized tree is empty and its root is EMPTY_SUBTREES[20].
    let before = tree_bytes(&svm);
    assert_eq!(before.len(), TREE_LEN, "NoteTreeState must be 1721 bytes");
    assert_eq!(u64_at(&before, TREE_LEAF_COUNT), 0);
    assert_eq!(before[TREE_TREE_DEPTH], 20);
    assert_eq!(
        root_at(&before, TREE_CURRENT_ROOT),
        EMPTY_TREE_ROOT,
        "a fresh tree's current_root must be EMPTY_SUBTREES[20]"
    );

    deposit_canonical(&mut svm, &admin);

    // THE conformance assertion: the root the SBF program computed with
    // sol_poseidon must equal, byte for byte, the root the circom circuit and
    // the TypeScript indexer independently produce for the same single leaf.
    let after = tree_bytes(&svm);
    assert_eq!(
        root_at(&after, TREE_CURRENT_ROOT),
        CANONICAL_ROOT,
        "on-chain current_root must equal the canonical devnet root — a mismatch \
         means the sol_poseidon branch disagrees with the circuit or the indexer"
    );
    assert_eq!(u64_at(&after, TREE_LEAF_COUNT), 1);
    assert_eq!(after[TREE_RING_INDEX], 1);
    assert_eq!(root_at(&after, TREE_RING), CANONICAL_ROOT);

    // The frontier's level-0 entry is the leaf itself for an index-0 append.
    assert_eq!(
        root_at(&after, TREE_FRONTIER),
        C_CANON,
        "filled_subtrees[0] must hold the leaf after an index-0 append"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G4 — end to end with NO add_allowed_root anywhere in the setup
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g4_canonical_withdrawal_succeeds_without_any_root_submission() {
    let (mut svm, admin) = setup();
    deposit_canonical(&mut svm, &admin);
    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();

    // config.allowed_roots is EMPTY — no operator ever submitted anything.
    try_withdraw_zk(&mut svm, CANONICAL_ROOT)
        .expect("a canonical program-computed root must authorize the withdrawal on its own");
}

// ══════════════════════════════════════════════════════════════════════════════
// G5 — A1 REGRESSION: an operator-submitted root authorizes nothing
// ══════════════════════════════════════════════════════════════════════════════

#[test]
#[ignore]
fn g5_operator_submitted_root_does_not_authorize_a_zk_withdrawal() {
    let (mut svm, admin) = setup();
    deposit_canonical(&mut svm, &admin);
    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();

    // The attacker root is still accepted by add_allowed_root — that instruction
    // keeps its definition and stays relevant to private_claim and the non-ZK
    // withdraw path. What it has lost is value-moving ZK-root authority.
    let attacker_root = [0x11u8; 32];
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

    let pool_before = pool_lamports(&svm);

    let err = try_withdraw_zk(&mut svm, attacker_root)
        .expect_err("an operator-submitted root must NOT authorize a ZK withdrawal");
    assert_eq!(
        parse_custom_code(&err),
        ERR_NOTE_TREE_ROOT_UNKNOWN,
        "expected NoteTreeRootUnknown"
    );

    assert_eq!(pool_lamports(&svm), pool_before, "pool lamports unchanged");
    assert!(
        svm.get_account(&Address::from(NULLIFIER_MARKER_PDA))
            .map(|a| a.data.is_empty())
            .unwrap_or(true),
        "the nullifier must not be consumed on the rejected path"
    );
    assert!(
        !ring_contains(&tree_bytes(&svm), &attacker_root),
        "an operator root must never enter the canonical ring"
    );
}

// The empty tree admits nothing: before any deposit there is no canonical root,
// so even the genuinely canonical root is rejected.
#[test]
#[ignore]
fn g5_empty_tree_authorizes_no_withdrawal_at_all() {
    let (mut svm, _admin) = setup();
    svm.airdrop(&Address::from(POOL_STATE_PDA), 2_000_000_000).unwrap();

    assert!(
        try_withdraw_zk(&mut svm, CANONICAL_ROOT).is_err(),
        "a tree with no deposits must authorize nothing"
    );
    // The all-zero ring must not be satisfiable by a zero root either.
    assert!(
        try_withdraw_zk(&mut svm, [0u8; 32]).is_err(),
        "the zero root must never be accepted"
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// G6 — the 32-entry root ring
// ══════════════════════════════════════════════════════════════════════════════

// A root still inside the window is accepted after the window has filled but
// before it wraps past that entry.
#[test]
#[ignore]
fn g6_root_still_inside_the_window_is_accepted() {
    let (mut svm, admin) = setup();

    deposit_canonical(&mut svm, &admin);
    assert_eq!(root_at(&tree_bytes(&svm), TREE_CURRENT_ROOT), CANONICAL_ROOT);

    // 31 further deposits exactly fill the 32-entry window; the first root sits
    // at ring slot 0 and has not yet been overwritten.
    for _ in 0..31 {
        deposit_canonical(&mut svm, &admin);
    }
    let d = tree_bytes(&svm);
    assert_eq!(u64_at(&d, TREE_LEAF_COUNT), 32);
    assert_eq!(d[TREE_RING_INDEX], 0, "the ring index wrapped to 0");
    assert!(
        ring_contains(&d, &CANONICAL_ROOT),
        "the first root must still be inside the window"
    );

    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();
    try_withdraw_zk(&mut svm, CANONICAL_ROOT)
        .expect("a root still inside the 32-entry window must be accepted");
}

// One more deposit evicts it, and the same proof is then refused.
#[test]
#[ignore]
fn g6_evicted_root_is_rejected() {
    let (mut svm, admin) = setup();

    deposit_canonical(&mut svm, &admin);
    // 32 further deposits push the first root out of the window.
    for _ in 0..32 {
        deposit_canonical(&mut svm, &admin);
    }

    let d = tree_bytes(&svm);
    assert_eq!(u64_at(&d, TREE_LEAF_COUNT), 33);
    assert_eq!(d[TREE_RING_INDEX], 1, "the ring index wrapped past slot 0");
    assert!(
        !ring_contains(&d, &CANONICAL_ROOT),
        "after 32 further deposits the first root must have been evicted"
    );
    // The newest root is of course still present.
    assert!(ring_contains(&d, &root_at(&d, TREE_CURRENT_ROOT)));

    svm.airdrop(&Address::from(POOL_STATE_PDA), 10_000_000).unwrap();
    let err = try_withdraw_zk(&mut svm, CANONICAL_ROOT)
        .expect_err("an evicted root must be rejected");
    assert_eq!(
        parse_custom_code(&err),
        ERR_NOTE_TREE_ROOT_UNKNOWN,
        "expected NoteTreeRootUnknown for an evicted root"
    );
}

// Every deposit writes a distinct root and advances the ring by exactly one.
#[test]
#[ignore]
fn g6_ring_advances_by_one_per_deposit_with_distinct_roots() {
    let (mut svm, admin) = setup();

    let mut seen: Vec<[u8; 32]> = Vec::new();
    for i in 0..8u64 {
        deposit_canonical(&mut svm, &admin);
        let d = tree_bytes(&svm);
        assert_eq!(u64_at(&d, TREE_LEAF_COUNT), i + 1);
        assert_eq!(d[TREE_RING_INDEX] as u64, (i + 1) % ROOT_WINDOW as u64);

        let root = root_at(&d, TREE_CURRENT_ROOT);
        assert!(!seen.contains(&root), "root repeated at deposit {}", i);
        assert_eq!(
            root_at(&d, TREE_RING + (i as usize) * 32),
            root,
            "the new root must land in ring slot {}",
            i
        );
        seen.push(root);
    }
}
