//! Program-maintained canonical note Merkle tree — the ONLY on-chain Merkle
//! construction in this program.
//!
//! Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//!            (revision 3) §1.3 — implementation unit S12, finding A1.
//!
//! ## What this module exists to remove
//!
//! Before S12 the program held no on-chain artefact of deposited-note contents,
//! and `withdraw_zk` accepted any root a signature authority had inserted into
//! `config.allowed_roots`. That made the root submitter a solvency authority:
//!
//!   attacker-chosen unfunded commitment → attacker-built depth-20 tree
//!     → add_allowed_root → valid Groth16 membership proof → pool withdrawal
//!
//! After S12 a root is accepted by `withdraw_zk` only if the program itself
//! computed it here, by the canonical node hash, over exactly the commitment
//! sequence `deposit_note` admitted. `append_leaf` is the sole writer of
//! canonical roots.
//!
//! ## Construction (must not drift)
//!
//!   leaf     = Poseidon(TAG_LEAF = 2, secret, denomination)   — computed off-chain,
//!              proven at admission by DEPOSIT_NOTE_BIND_V1
//!   node     = Poseidon(TAG_NODE = 3, left, right)
//!   empty[0] = Poseidon(TAG_LEAF = 2, 0, 0)
//!   empty[i+1] = Poseidon(TAG_NODE = 3, empty[i], empty[i])
//!
//! These must match, byte for byte:
//!   - circuits/WITHDRAW_SOL_V1.circom (MerkleProofVerifier, TAG_NODE in slot 0)
//!   - lib/zk_indexer/incremental_tree.ts
//!   - lib/zk_indexer/constants.ts EMPTY_SUBTREES
//!
//! The tree is ONE shared, denomination-agnostic depth-20 tree. Denomination-
//! separated trees are rejected and frozen out by the contract: a Merkle tree
//! authenticates set membership, and the denomination is a property of the
//! leaf's preimage, which WITHDRAW_SOL_V1 already reads from the opening. A
//! 1-SOL-backed and a 100-SOL-backed note coexist safely precisely because each
//! leaf's funded denomination was proven at admission.

use anchor_lang::prelude::*;
use solana_poseidon::{hashv, Endianness, Parameters};

use crate::errors::ShieldedPoolError;

/// Poseidon domain tag for an interior node, in input position 0.
/// Registered hash-frozen in `domain_tags.rs`; restated here as the literal the
/// hash actually consumes so this file is readable on its own.
const TAG_NODE: u8 = 3;

/// Depth of the canonical tree. Mirrors `state::NOTE_TREE_DEPTH` and
/// `TREE_DEPTH` in lib/zk_indexer/constants.ts.
pub const NOTE_TREE_DEPTH_USIZE: usize = 20;

/// Empty-subtree constants, byte-for-byte the 21 values pinned in
/// lib/zk_indexer/constants.ts:39–61.
///
/// `EMPTY_SUBTREES[i]` is the root of a fully empty subtree of height `i`;
/// `EMPTY_SUBTREES[20]` is therefore the root of the empty depth-20 tree and is
/// what `init_note_tree` and `migrate_note_tree` write as `current_root`.
///
/// The `empty_subtrees_match_pinned_derivation` test below re-derives all 21
/// from the two-line recurrence, so a transcription error cannot survive.
pub const EMPTY_SUBTREES: [[u8; 32]; NOTE_TREE_DEPTH_USIZE + 1] = [
    // empty[0] = 1d4267ad68f74b8ab95b6f80c2de898227e7f33ad5d3634a644d0773d4ea85b8
    [
        0x1d, 0x42, 0x67, 0xad, 0x68, 0xf7, 0x4b, 0x8a, 0xb9, 0x5b, 0x6f, 0x80,
        0xc2, 0xde, 0x89, 0x82, 0x27, 0xe7, 0xf3, 0x3a, 0xd5, 0xd3, 0x63, 0x4a,
        0x64, 0x4d, 0x07, 0x73, 0xd4, 0xea, 0x85, 0xb8,
    ],
    // empty[1] = 0992cf5b16b0e0abbed3ca9d67c877911bc1d668a40daa0c9a227a2744e23a71
    [
        0x09, 0x92, 0xcf, 0x5b, 0x16, 0xb0, 0xe0, 0xab, 0xbe, 0xd3, 0xca, 0x9d,
        0x67, 0xc8, 0x77, 0x91, 0x1b, 0xc1, 0xd6, 0x68, 0xa4, 0x0d, 0xaa, 0x0c,
        0x9a, 0x22, 0x7a, 0x27, 0x44, 0xe2, 0x3a, 0x71,
    ],
    // empty[2] = 023f015257fd50dd8990fd7c3aacd4403ac394373642052619a73137470b2a79
    [
        0x02, 0x3f, 0x01, 0x52, 0x57, 0xfd, 0x50, 0xdd, 0x89, 0x90, 0xfd, 0x7c,
        0x3a, 0xac, 0xd4, 0x40, 0x3a, 0xc3, 0x94, 0x37, 0x36, 0x42, 0x05, 0x26,
        0x19, 0xa7, 0x31, 0x37, 0x47, 0x0b, 0x2a, 0x79,
    ],
    // empty[3] = 2d5e38e9120d2ef38e951a8a36ce6450f7fe618546d8ab2be07dbffd660fe8bc
    [
        0x2d, 0x5e, 0x38, 0xe9, 0x12, 0x0d, 0x2e, 0xf3, 0x8e, 0x95, 0x1a, 0x8a,
        0x36, 0xce, 0x64, 0x50, 0xf7, 0xfe, 0x61, 0x85, 0x46, 0xd8, 0xab, 0x2b,
        0xe0, 0x7d, 0xbf, 0xfd, 0x66, 0x0f, 0xe8, 0xbc,
    ],
    // empty[4] = 290d854557737ea3f121437df00e52c1a67ce30d118ab5890651fa18c0a0890b
    [
        0x29, 0x0d, 0x85, 0x45, 0x57, 0x73, 0x7e, 0xa3, 0xf1, 0x21, 0x43, 0x7d,
        0xf0, 0x0e, 0x52, 0xc1, 0xa6, 0x7c, 0xe3, 0x0d, 0x11, 0x8a, 0xb5, 0x89,
        0x06, 0x51, 0xfa, 0x18, 0xc0, 0xa0, 0x89, 0x0b,
    ],
    // empty[5] = 03dc88cd1058d04c761c7e4c1cab7d451688c154097f5ed066f3db09d58d2e47
    [
        0x03, 0xdc, 0x88, 0xcd, 0x10, 0x58, 0xd0, 0x4c, 0x76, 0x1c, 0x7e, 0x4c,
        0x1c, 0xab, 0x7d, 0x45, 0x16, 0x88, 0xc1, 0x54, 0x09, 0x7f, 0x5e, 0xd0,
        0x66, 0xf3, 0xdb, 0x09, 0xd5, 0x8d, 0x2e, 0x47,
    ],
    // empty[6] = 02474eb3a83f2c47287be0ccd86ac43d88d73b96f2947f342060116ba50c5905
    [
        0x02, 0x47, 0x4e, 0xb3, 0xa8, 0x3f, 0x2c, 0x47, 0x28, 0x7b, 0xe0, 0xcc,
        0xd8, 0x6a, 0xc4, 0x3d, 0x88, 0xd7, 0x3b, 0x96, 0xf2, 0x94, 0x7f, 0x34,
        0x20, 0x60, 0x11, 0x6b, 0xa5, 0x0c, 0x59, 0x05,
    ],
    // empty[7] = 18fb3eb8f39670023190f47871853faadae9b2182ea3d1fe8f1d981ff4bf0417
    [
        0x18, 0xfb, 0x3e, 0xb8, 0xf3, 0x96, 0x70, 0x02, 0x31, 0x90, 0xf4, 0x78,
        0x71, 0x85, 0x3f, 0xaa, 0xda, 0xe9, 0xb2, 0x18, 0x2e, 0xa3, 0xd1, 0xfe,
        0x8f, 0x1d, 0x98, 0x1f, 0xf4, 0xbf, 0x04, 0x17,
    ],
    // empty[8] = 1fe786b1d76c76d05d6da433a7cdd77728de22db93d3a03c2236d512898d8a08
    [
        0x1f, 0xe7, 0x86, 0xb1, 0xd7, 0x6c, 0x76, 0xd0, 0x5d, 0x6d, 0xa4, 0x33,
        0xa7, 0xcd, 0xd7, 0x77, 0x28, 0xde, 0x22, 0xdb, 0x93, 0xd3, 0xa0, 0x3c,
        0x22, 0x36, 0xd5, 0x12, 0x89, 0x8d, 0x8a, 0x08,
    ],
    // empty[9] = 2ca3f32cc782ef235fd5c9704aed06fa8eb81701dcab8306bc7736aeead3e92d
    [
        0x2c, 0xa3, 0xf3, 0x2c, 0xc7, 0x82, 0xef, 0x23, 0x5f, 0xd5, 0xc9, 0x70,
        0x4a, 0xed, 0x06, 0xfa, 0x8e, 0xb8, 0x17, 0x01, 0xdc, 0xab, 0x83, 0x06,
        0xbc, 0x77, 0x36, 0xae, 0xea, 0xd3, 0xe9, 0x2d,
    ],
    // empty[10] = 1fd7c325062276a502c64b04a1dc02e1198c7171fc310185f60310ccc6c10a27
    [
        0x1f, 0xd7, 0xc3, 0x25, 0x06, 0x22, 0x76, 0xa5, 0x02, 0xc6, 0x4b, 0x04,
        0xa1, 0xdc, 0x02, 0xe1, 0x19, 0x8c, 0x71, 0x71, 0xfc, 0x31, 0x01, 0x85,
        0xf6, 0x03, 0x10, 0xcc, 0xc6, 0xc1, 0x0a, 0x27,
    ],
    // empty[11] = 139a296007daef6257443923edc4e0cc58ab370ade6015d94ec126974016e31e
    [
        0x13, 0x9a, 0x29, 0x60, 0x07, 0xda, 0xef, 0x62, 0x57, 0x44, 0x39, 0x23,
        0xed, 0xc4, 0xe0, 0xcc, 0x58, 0xab, 0x37, 0x0a, 0xde, 0x60, 0x15, 0xd9,
        0x4e, 0xc1, 0x26, 0x97, 0x40, 0x16, 0xe3, 0x1e,
    ],
    // empty[12] = 158604be5bcb944257fbec1794634f802f56e4ef2b43ef57fd2cc25822dd08c7
    [
        0x15, 0x86, 0x04, 0xbe, 0x5b, 0xcb, 0x94, 0x42, 0x57, 0xfb, 0xec, 0x17,
        0x94, 0x63, 0x4f, 0x80, 0x2f, 0x56, 0xe4, 0xef, 0x2b, 0x43, 0xef, 0x57,
        0xfd, 0x2c, 0xc2, 0x58, 0x22, 0xdd, 0x08, 0xc7,
    ],
    // empty[13] = 29c2a2c0fd787a4267d47b024a8e6bde0de507ffad314ebc2c9eca8f42c85c8f
    [
        0x29, 0xc2, 0xa2, 0xc0, 0xfd, 0x78, 0x7a, 0x42, 0x67, 0xd4, 0x7b, 0x02,
        0x4a, 0x8e, 0x6b, 0xde, 0x0d, 0xe5, 0x07, 0xff, 0xad, 0x31, 0x4e, 0xbc,
        0x2c, 0x9e, 0xca, 0x8f, 0x42, 0xc8, 0x5c, 0x8f,
    ],
    // empty[14] = 0380839370918a85254803e0e9abd67d36409afcbadc4e324a345a3d98109d63
    [
        0x03, 0x80, 0x83, 0x93, 0x70, 0x91, 0x8a, 0x85, 0x25, 0x48, 0x03, 0xe0,
        0xe9, 0xab, 0xd6, 0x7d, 0x36, 0x40, 0x9a, 0xfc, 0xba, 0xdc, 0x4e, 0x32,
        0x4a, 0x34, 0x5a, 0x3d, 0x98, 0x10, 0x9d, 0x63,
    ],
    // empty[15] = 045509be3d67ebbad7d9f0ed4406609498debf0f1ca38e796f160bc27b7aa6d3
    [
        0x04, 0x55, 0x09, 0xbe, 0x3d, 0x67, 0xeb, 0xba, 0xd7, 0xd9, 0xf0, 0xed,
        0x44, 0x06, 0x60, 0x94, 0x98, 0xde, 0xbf, 0x0f, 0x1c, 0xa3, 0x8e, 0x79,
        0x6f, 0x16, 0x0b, 0xc2, 0x7b, 0x7a, 0xa6, 0xd3,
    ],
    // empty[16] = 289e4224b277a1917e08400b0506f25b1d709da496f8e4c0f87c96477c350175
    [
        0x28, 0x9e, 0x42, 0x24, 0xb2, 0x77, 0xa1, 0x91, 0x7e, 0x08, 0x40, 0x0b,
        0x05, 0x06, 0xf2, 0x5b, 0x1d, 0x70, 0x9d, 0xa4, 0x96, 0xf8, 0xe4, 0xc0,
        0xf8, 0x7c, 0x96, 0x47, 0x7c, 0x35, 0x01, 0x75,
    ],
    // empty[17] = 19048373df023b78a36b93df51c7316638369527052dfa890c7af6407bc9c16b
    [
        0x19, 0x04, 0x83, 0x73, 0xdf, 0x02, 0x3b, 0x78, 0xa3, 0x6b, 0x93, 0xdf,
        0x51, 0xc7, 0x31, 0x66, 0x38, 0x36, 0x95, 0x27, 0x05, 0x2d, 0xfa, 0x89,
        0x0c, 0x7a, 0xf6, 0x40, 0x7b, 0xc9, 0xc1, 0x6b,
    ],
    // empty[18] = 06d5ed2f90075a10ff9886120f4083f6002313af63543139dbc33febdc05f291
    [
        0x06, 0xd5, 0xed, 0x2f, 0x90, 0x07, 0x5a, 0x10, 0xff, 0x98, 0x86, 0x12,
        0x0f, 0x40, 0x83, 0xf6, 0x00, 0x23, 0x13, 0xaf, 0x63, 0x54, 0x31, 0x39,
        0xdb, 0xc3, 0x3f, 0xeb, 0xdc, 0x05, 0xf2, 0x91,
    ],
    // empty[19] = 2df2f48347eab992aa0b453828340992b87fb5c2b6f2a192fd3b42f05b0f9548
    [
        0x2d, 0xf2, 0xf4, 0x83, 0x47, 0xea, 0xb9, 0x92, 0xaa, 0x0b, 0x45, 0x38,
        0x28, 0x34, 0x09, 0x92, 0xb8, 0x7f, 0xb5, 0xc2, 0xb6, 0xf2, 0xa1, 0x92,
        0xfd, 0x3b, 0x42, 0xf0, 0x5b, 0x0f, 0x95, 0x48,
    ],
    // empty[20] = 08309ccafe9e331e3fc326a38fd73b32814d59314dde4a71ed629bd5e9067a25
    [
        0x08, 0x30, 0x9c, 0xca, 0xfe, 0x9e, 0x33, 0x1e, 0x3f, 0xc3, 0x26, 0xa3,
        0x8f, 0xd7, 0x3b, 0x32, 0x81, 0x4d, 0x59, 0x31, 0x4d, 0xde, 0x4a, 0x71,
        0xed, 0x62, 0x9b, 0xd5, 0xe9, 0x06, 0x7a, 0x25,
    ],];

/// Hash one interior node: `Poseidon(TAG_NODE = 3, left, right)`.
///
/// Arity 3 with the domain tag in position 0, matching the circuit and the
/// indexer. Costs one Poseidon syscall (61 * 3^2 + 542 = 1091 CU).
fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32]> {
    let tag = tag_field_element(TAG_NODE);
    let out = hashv(
        Parameters::Bn254X5,
        Endianness::BigEndian,
        &[&tag, left.as_ref(), right.as_ref()],
    )
    .map_err(|_| error!(ShieldedPoolError::HashComputationFailed))?;
    Ok(out.to_bytes())
}

/// Encode a small domain tag as a 32-byte big-endian field element.
fn tag_field_element(tag: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = tag;
    b
}

/// Standard incremental Merkle append.
///
/// Inserts `leaf` at `leaf_index` into the depth-20 tree whose frontier is
/// `filled_subtrees`, updates the frontier in place, and returns the new root.
///
/// Performs exactly `NOTE_TREE_DEPTH_USIZE` Poseidon syscalls — one per level —
/// regardless of the leaf index, so the cost of a deposit is constant.
///
/// ## The frontier invariant
///
/// `filled_subtrees[i]` holds the hash of the most recent *complete* subtree of
/// height `i` whose sibling is still outstanding. Walking up from the leaf:
///
///   - if the current node is a LEFT child (bit `i` of `leaf_index` is 0), its
///     right sibling does not exist yet, so it hashes against `EMPTY_SUBTREES[i]`
///     and becomes the new `filled_subtrees[i]`;
///   - if it is a RIGHT child (bit is 1), its left sibling is exactly the
///     previously stored `filled_subtrees[i]`, which is consumed and left
///     unchanged.
///
/// left/right selection is by the leaf-index bit, matching `path_indices` in
/// circuits/WITHDRAW_SOL_V1.circom:96–130 and the indexer's path construction:
/// `path_indices[i] = 0` means the current node is the LEFT child at level `i`.
///
/// Returns `TreeFull` if `leaf_index` is outside the depth-20 capacity, so a
/// caller cannot silently wrap and overwrite an existing leaf.
pub fn append_leaf(
    filled_subtrees: &mut [[u8; 32]; NOTE_TREE_DEPTH_USIZE],
    leaf_index: u64,
    leaf: [u8; 32],
) -> Result<[u8; 32]> {
    let capacity: u64 = 1u64 << NOTE_TREE_DEPTH_USIZE;
    require!(leaf_index < capacity, ShieldedPoolError::TreeFull);

    let mut current = leaf;
    let mut index = leaf_index;

    for level in 0..NOTE_TREE_DEPTH_USIZE {
        if index & 1 == 0 {
            // LEFT child: the right sibling is still empty at this level.
            filled_subtrees[level] = current;
            current = hash_node(&current, &EMPTY_SUBTREES[level])?;
        } else {
            // RIGHT child: the left sibling is the stored frontier entry.
            current = hash_node(&filled_subtrees[level], &current)?;
        }
        index >>= 1;
    }

    Ok(current)
}

/// The frontier a freshly initialized (or freshly reset) tree starts from.
pub fn initial_filled_subtrees() -> [[u8; 32]; NOTE_TREE_DEPTH_USIZE] {
    let mut out = [[0u8; 32]; NOTE_TREE_DEPTH_USIZE];
    out[..NOTE_TREE_DEPTH_USIZE].copy_from_slice(&EMPTY_SUBTREES[..NOTE_TREE_DEPTH_USIZE]);
    out
}

/// The root of the empty depth-20 tree.
pub fn empty_tree_root() -> [u8; 32] {
    EMPTY_SUBTREES[NOTE_TREE_DEPTH_USIZE]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical devnet proof fixture: a single-leaf depth-20 tree with
    /// TEST_SECRET = 12345 and denomination = 1_000_000_000 at leaf_index 0.
    /// Pinned by tests/fixtures/zk/withdraw_sol_v1/public_test_vector.json.
    const CANONICAL_LEAF: [u8; 32] = [
        0x12, 0x72, 0x54, 0x5a, 0x56, 0x58, 0xb4, 0xe1, 0xf6, 0x69, 0xd6, 0x9a, 0x87, 0xf1, 0x2d,
        0x86, 0xaf, 0xbd, 0x46, 0x7c, 0x07, 0x56, 0x6b, 0x43, 0xa1, 0xaa, 0x57, 0xc9, 0x14, 0x29,
        0x87, 0xd4,
    ];

    const CANONICAL_ROOT: [u8; 32] = [
        0x01, 0x94, 0x84, 0xfc, 0x7e, 0x68, 0x25, 0x7f, 0x3b, 0xbf, 0xbd, 0x27, 0x7b, 0xea, 0xbb,
        0x5a, 0x60, 0x82, 0xbc, 0x0d, 0xd6, 0xf9, 0x61, 0x54, 0xbd, 0xeb, 0xde, 0x0b, 0x81, 0xb7,
        0x2f, 0x38,
    ];

    // G2 — every pinned empty-subtree constant is re-derived from the two-line
    // recurrence, so a transcription error in the table cannot survive.
    #[test]
    fn empty_subtrees_match_pinned_derivation() {
        // empty[0] = Poseidon(TAG_LEAF = 2, 0, 0)
        let tag_leaf = tag_field_element(2);
        let zero = [0u8; 32];
        let e0 = hashv(
            Parameters::Bn254X5,
            Endianness::BigEndian,
            &[&tag_leaf, &zero, &zero],
        )
        .expect("poseidon")
        .to_bytes();
        assert_eq!(e0, EMPTY_SUBTREES[0], "EMPTY_SUBTREES[0] mismatch");

        // empty[i+1] = Poseidon(TAG_NODE = 3, empty[i], empty[i])
        let mut prev = e0;
        for i in 0..NOTE_TREE_DEPTH_USIZE {
            let next = hash_node(&prev, &prev).expect("poseidon");
            assert_eq!(
                next,
                EMPTY_SUBTREES[i + 1],
                "EMPTY_SUBTREES[{}] mismatch",
                i + 1
            );
            prev = next;
        }
    }

    // G1 — canonical-root conformance on the host. Appending the canonical
    // devnet leaf at index 0 to the empty depth-20 frontier must reproduce the
    // root the committed WITHDRAW_SOL_V1 proof was generated against. This is
    // the single strongest statement that the on-chain construction agrees with
    // the circuit and the indexer.
    #[test]
    fn append_canonical_leaf_at_index_zero_yields_canonical_root() {
        let mut frontier = initial_filled_subtrees();
        let root = append_leaf(&mut frontier, 0, CANONICAL_LEAF).expect("append");
        assert_eq!(root, CANONICAL_ROOT);
    }

    // The empty tree root is EMPTY_SUBTREES[20], and it is NOT what a one-leaf
    // tree produces — a reset epoch is distinguishable from a populated one.
    #[test]
    fn empty_tree_root_is_top_empty_subtree_and_differs_from_one_leaf_root() {
        assert_eq!(empty_tree_root(), EMPTY_SUBTREES[NOTE_TREE_DEPTH_USIZE]);
        assert_ne!(empty_tree_root(), CANONICAL_ROOT);
    }

    // The frontier a fresh tree starts from is exactly EMPTY_SUBTREES[0..20] —
    // the top constant is the root, never a frontier entry.
    #[test]
    fn initial_frontier_is_the_first_twenty_empty_subtrees() {
        let frontier = initial_filled_subtrees();
        for i in 0..NOTE_TREE_DEPTH_USIZE {
            assert_eq!(frontier[i], EMPTY_SUBTREES[i], "frontier[{}]", i);
        }
    }

    // Appending distinct leaves must advance the root every time: a repeated
    // root would mean an append silently did nothing.
    #[test]
    fn sequential_appends_produce_distinct_roots() {
        let mut frontier = initial_filled_subtrees();
        let mut seen: Vec<[u8; 32]> = Vec::new();
        for i in 0u64..8 {
            let mut leaf = CANONICAL_LEAF;
            leaf[31] = leaf[31].wrapping_add(i as u8);
            leaf[0] = 0x01; // keep the value comfortably canonical
            let root = append_leaf(&mut frontier, i, leaf).expect("append");
            assert!(!seen.contains(&root), "root repeated at index {}", i);
            seen.push(root);
        }
    }

    // Two appends of the SAME leaf value at different indices still advance the
    // root. This pins the duplicate-commitment policy (contract §2.6, F29): the
    // tree is not corrupted by a duplicate, it simply carries two identical
    // leaves.
    #[test]
    fn duplicate_leaf_at_next_index_still_advances_the_root() {
        let mut frontier = initial_filled_subtrees();
        let first = append_leaf(&mut frontier, 0, CANONICAL_LEAF).expect("append");
        let second = append_leaf(&mut frontier, 1, CANONICAL_LEAF).expect("append");
        assert_ne!(first, second);
    }

    // Right-child appends consume the stored frontier entry rather than an
    // empty subtree: index 1 must depend on the leaf previously placed at
    // index 0.
    #[test]
    fn right_child_append_depends_on_the_stored_left_sibling() {
        let mut a = initial_filled_subtrees();
        let mut b = initial_filled_subtrees();

        let mut other = CANONICAL_LEAF;
        other[31] ^= 0x0f;

        append_leaf(&mut a, 0, CANONICAL_LEAF).expect("append");
        append_leaf(&mut b, 0, other).expect("append");

        let ra = append_leaf(&mut a, 1, CANONICAL_LEAF).expect("append");
        let rb = append_leaf(&mut b, 1, CANONICAL_LEAF).expect("append");
        assert_ne!(
            ra, rb,
            "index-1 root must depend on the leaf stored at index 0"
        );
    }

    // Capacity is enforced, so a caller cannot wrap around and overwrite.
    #[test]
    fn append_beyond_capacity_is_rejected() {
        let mut frontier = initial_filled_subtrees();
        let capacity: u64 = 1u64 << NOTE_TREE_DEPTH_USIZE;
        assert!(append_leaf(&mut frontier, capacity, CANONICAL_LEAF).is_err());
        assert!(append_leaf(&mut frontier, u64::MAX, CANONICAL_LEAF).is_err());
    }

    // The domain tag encoding is a 32-byte big-endian field element, so
    // TAG_NODE = 3 is 31 zero bytes followed by 0x03. A little-endian slip here
    // would silently produce a different tree from the circuit's.
    #[test]
    fn tag_field_element_is_big_endian() {
        let t = tag_field_element(TAG_NODE);
        assert_eq!(t[31], 3);
        assert!(t[..31].iter().all(|b| *b == 0));
    }
}
