//! PSR-1 Lite V1 program storage + PDA layer (B11).
//!
//! THE STORAGE SURFACE, AND NOTHING ELSE. Three Anchor account layouts, one
//! embedded ring and one derived key:
//!
//! ```text
//!   Psr1ShardFrontier      [b"psr_frontier",  BE32(shard_id)]   one per shard; stores its bump
//!     └ Psr1RootRing       embedded: the shard's program-written retained roots
//!   Psr1NullifierMarker    [b"psr_nullifier", NF]               one per consumed PSR nullifier
//!   Psr1PublicationRecord  [b"psr_pub",       TID]              one per accepted transition
//!   TID = H_FOLD(TAG_PSR1_V1_TID = 15, B03, E)                  derived, never stored
//! ```
//!
//! Authority: the B11 storage and PDA implementation contract (sha256
//! 96c64f2cfad757675e4fb62dbb3b4e44fb692b26c7a5e6b89fee132318b17ac4), reviewed by
//! its contract review record. OP-10 was selected by the owner
//! as contract §5.4: the TID transcript is exactly `[15, B03, E]` at `t = 4`.
//!
//! NOT REACHABLE FROM ANY INSTRUCTION HANDLER. This module declares no `Accounts`
//! struct, no instruction, no CPI, no event and no verifier call; nothing in
//! `instructions/` names it, so no type here reaches the IDL. The canonical writer
//! that creates and mutates these accounts is B12, and it consumes them only
//! through the doors below.
//!
//! PERMANENCE. None of the three accounts is ever closed, drained, reallocated,
//! reassigned, reset or reinitialized. A reopened marker would be a double spend, a
//! reopened record a TID / `E` reuse, a reopened frontier position reuse. The
//! initialized account IS the tombstone, so no type here has a destructive door.
//!
//! REPLAY STATE IS COMMITTED, INITIALIZED PROGRAM STATE (review LOW-01). A
//! system-owned, zero-data, lamport-funded address at a canonical PSR PDA is NOT
//! consumed replay state (IA §H, IC-08). Nothing here — and nothing that consumes
//! these types — may refuse an address merely because it holds lamports: markers
//! and records are created through Anchor `init`, whose prefund path tops up,
//! allocates and assigns. An already-initialized account fails that path closed.
//!
//! KEYS. Every PDA key is ONE canonical Fr in 32 big-endian bytes. A key at or
//! above `r` is refused, never reduced: a reduced alias would name a second
//! account for one value. The seed prefixes live ONLY in the interface crate;
//! this module writes no seed literal.
//!
//! BUMPS. Every PSR account exists only at its canonical bump. No door here takes
//! a bump; the frontier's stored bump is derived by `Psr1ShardFrontier::initial`
//! itself and never changes.
#![allow(dead_code)]

use anchor_lang::prelude::*;
use shielded_pool_interface::{
    psr1_nullifier_marker_pda, psr1_publication_record_pda, psr1_shard_frontier_pda,
    psr1_shard_seed_key, PSR1_SHARD_FRONTIER_SEED,
};

use crate::constants::is_canonical_fr;
use crate::psr1_bind::PSR1_V1_B12_COMPONENT_INDICES;
use crate::psr1_fr::{fr_from_u64, fr_to_bytes32_be};
use crate::psr1_frontier::{
    append_index_admissible, h_node, psr1_v1_empty_table, Psr1FrontierError,
    PSR1_V1_EMPTY_TABLE_LEN, PSR1_V1_TREE_CAPACITY, PSR1_V1_TREE_DEPTH,
};
use crate::psr1_hfold::{h_fold, u64_to_be32, Psr1HFoldError};
use crate::psr1_identity::{
    CONST_PSR1_V1_SLOT_PAD_COMMITMENT, CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
    ID_PSR1_RELATION_ENCODING_VERSION_V1, TAG_PSR1_V1_TID,
};
use crate::psr1_validity::output_class::PSR1_V1_N_OUT;
use crate::state::DISCRIMINATOR_SIZE;

// EVERY OTHER VALUE IS IMPORTED. The tree depth, capacity and level count come from
// the B06 frontier; the role tag, padding constants and relation version from the
// identity registry; the payload component indices from B07; `N_OUT` from the
// validity module; the discriminator width from `state`. B11 declares exactly one
// numeral of its own, below.

/// A-05: retained roots per shard. Deployment-only — enters no relation, VK or
/// leaf (EC-24). Selected by the B11 contract from the repository's frozen window
/// precedent (`NOTE_TREE_ROOT_WINDOW`). THE ONLY NUMERAL B11 DECLARES.
pub(crate) const PSR1_V1_ROOT_RING_LEN: usize = 32;

/// Transported components per positive output slot: the B12 component indices
/// `0, 1, 2, 3, 4, 6`. `k = 5` does not exist. Derived, not a new numeral.
pub(crate) const PSR1_V1_PAYLOAD_COMPONENT_COUNT: usize = PSR1_V1_B12_COMPONENT_INDICES.len();

/// One positive output slot's transported payload: `c_{o,k}` in selector order.
pub(crate) type Psr1V1DeliveryPayload = [[u8; 32]; PSR1_V1_PAYLOAD_COMPONENT_COUNT];

// ---------------------------------------------------------------------------
// Refusal identity — one cause per rule, never fused
// ---------------------------------------------------------------------------

/// B11 storage refusals. Implementation refusal identities in the B02/B05/B06
/// style; B12 maps them to program errors. None is a protocol verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Psr1StorageError {
    /// Shard id 0 is reserved as "no root domain" (RC R-2) and has no frontier.
    ShardIdZero,
    /// A nullifier or TID key at or above `r`. Never reduced.
    NonCanonicalKey,
    /// The slot-padding nullifier never keys a marker (NEM §9.1).
    PadNullifierKey,
    /// The TID child B03 at or above `r`.
    NonCanonicalDeploymentIdentity,
    /// `E` (leaf B11) at or above `r`.
    NonCanonicalEphemeral,
    /// A commitment at or above `r`.
    NonCanonicalLeaf,
    /// The slot-padding commitment is never inserted (NEM §9.1, IA §N).
    PadCommitmentLeaf,
    /// `n > 2^18 - next_append_index`. Refused before any mutation.
    CapacityExceeded,
    /// More payloads than `N_OUT` positive output slots.
    PayloadCountExceeded,
    /// A transported payload component at or above `r`.
    NonCanonicalPayload,
    /// Stored state that breaks a storage invariant.
    Invariant(Psr1StorageInvariant),
    /// A refusal of the one H_FOLD kernel, carried through unchanged.
    HFold(Psr1HFoldError),
    /// A refusal of the B06 node door, carried through unchanged.
    Frontier(Psr1FrontierError),
}

impl From<Psr1HFoldError> for Psr1StorageError {
    fn from(e: Psr1HFoldError) -> Self {
        Psr1StorageError::HFold(e)
    }
}

impl From<Psr1FrontierError> for Psr1StorageError {
    fn from(e: Psr1FrontierError) -> Self {
        Psr1StorageError::Frontier(e)
    }
}

/// The storage invariant a stored frontier violates. Each has its own cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Psr1StorageInvariant {
    ShardIdZero,
    BumpNotCanonical,
    IndexAboveCapacity,
    RingCursorOutOfRange,
    LevelNotCanonical,
    UnoccupiedLevelNotZero,
    RingEntryNotCanonical,
    RingNotEmptyBeforeFirstAppend,
    RingHeadIsNotFrontierRoot,
}

fn invariant<T>(i: Psr1StorageInvariant) -> std::result::Result<T, Psr1StorageError> {
    Err(Psr1StorageError::Invariant(i))
}

/// The slot-padding nullifier as the Fr it is at an inactive BIND input slot.
fn pad_nullifier_key() -> [u8; 32] {
    fr_to_bytes32_be(&fr_from_u64(CONST_PSR1_V1_SLOT_PAD_NULLIFIER))
}

/// The slot-padding commitment as the Fr it is at an inactive BIND output slot.
fn pad_commitment_leaf() -> [u8; 32] {
    fr_to_bytes32_be(&fr_from_u64(CONST_PSR1_V1_SLOT_PAD_COMMITMENT))
}

// ---------------------------------------------------------------------------
// Validated PDA derivation
//
// The interface crate holds the ONE raw derivation of each class; these wrappers
// are the program's validation boundary in front of it. B12 must apply the same
// admission before any derivation that can persist (contract C-2).
// ---------------------------------------------------------------------------

/// The frontier PDA of shard `shard_id` and its canonical bump.
pub(crate) fn psr1_shard_frontier_address(
    program_id: &Pubkey,
    shard_id: u64,
) -> std::result::Result<(Pubkey, u8), Psr1StorageError> {
    if shard_id == 0 {
        return Err(Psr1StorageError::ShardIdZero);
    }
    Ok(psr1_shard_frontier_pda(program_id, shard_id))
}

/// Admission of a nullifier as a marker key: canonical, and never the padding
/// constant. Refusal order is pinned: canonicality first.
pub(crate) fn psr1_nullifier_key_admissible(
    nullifier: &[u8; 32],
) -> std::result::Result<(), Psr1StorageError> {
    if !is_canonical_fr(nullifier) {
        return Err(Psr1StorageError::NonCanonicalKey);
    }
    if *nullifier == pad_nullifier_key() {
        return Err(Psr1StorageError::PadNullifierKey);
    }
    Ok(())
}

/// The marker PDA of an admitted nullifier and its canonical bump.
pub(crate) fn psr1_nullifier_marker_address(
    program_id: &Pubkey,
    nullifier: &[u8; 32],
) -> std::result::Result<(Pubkey, u8), Psr1StorageError> {
    psr1_nullifier_key_admissible(nullifier)?;
    Ok(psr1_nullifier_marker_pda(program_id, nullifier))
}

/// The publication-record PDA of a canonical TID and its canonical bump.
pub(crate) fn psr1_publication_record_address(
    program_id: &Pubkey,
    tid: &[u8; 32],
) -> std::result::Result<(Pubkey, u8), Psr1StorageError> {
    if !is_canonical_fr(tid) {
        return Err(Psr1StorageError::NonCanonicalKey);
    }
    Ok(psr1_publication_record_pda(program_id, tid))
}

// ---------------------------------------------------------------------------
// TID — OP-10, as selected by the owner (contract §5.4)
// ---------------------------------------------------------------------------

/// `TID = H_FOLD(TAG_PSR1_V1_TID, B03, E)`.
///
/// The transcript is EXACTLY `[tag, B03, E]`, in that order, at state width
/// `t = 4`. Nothing else enters it: no B02, BIND, shard, payer, relation version,
/// effect or slot. Both children must be canonical Fr and are refused otherwise;
/// the output is required canonical and is used directly as the 32-byte
/// big-endian `psr_pub` seed key. B03's concrete value is B12's to define — this
/// function only fixes its role.
pub(crate) fn psr1_v1_tid(
    b03: &[u8; 32],
    ephemeral_public: &[u8; 32],
) -> std::result::Result<[u8; 32], Psr1StorageError> {
    if !is_canonical_fr(b03) {
        return Err(Psr1StorageError::NonCanonicalDeploymentIdentity);
    }
    if !is_canonical_fr(ephemeral_public) {
        return Err(Psr1StorageError::NonCanonicalEphemeral);
    }
    let tag = u64_to_be32(TAG_PSR1_V1_TID);
    let tid = h_fold(&tag, &[b03, ephemeral_public])?;
    if !is_canonical_fr(&tid) {
        return Err(Psr1StorageError::NonCanonicalKey);
    }
    Ok(tid)
}

// ---------------------------------------------------------------------------
// The root ring — embedded in the shard frontier, never its own account
// ---------------------------------------------------------------------------

/// A shard's retained roots: program-written, append-only, bounded.
///
/// An entry is either all-zero ("never written") or a root the program computed
/// after an insertion batch. Zero is never admitted, so an unwritten slot can never
/// satisfy membership. Nothing outside this module can write an entry.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Psr1RootRing {
    entries: [[u8; 32]; PSR1_V1_ROOT_RING_LEN],
    next: u8,
}

impl Psr1RootRing {
    fn empty() -> Self {
        Psr1RootRing {
            entries: [[0u8; 32]; PSR1_V1_ROOT_RING_LEN],
            next: 0,
        }
    }

    /// The next write slot, or `None` for a stored cursor out of range.
    fn cursor(&self) -> Option<usize> {
        let at = self.next as usize;
        if at < PSR1_V1_ROOT_RING_LEN {
            Some(at)
        } else {
            None
        }
    }

    /// Overwrite the oldest slot. Only `append_positive_outputs` calls this, after
    /// the cursor was admitted.
    fn push(&mut self, root: [u8; 32]) {
        let at = self.next as usize;
        self.entries[at] = root;
        self.next = ((at + 1) % PSR1_V1_ROOT_RING_LEN) as u8;
    }

    /// `root != 0` and `root` is a retained entry.
    pub(crate) fn admits(&self, root: &[u8; 32]) -> bool {
        *root != [0u8; 32] && self.entries.iter().any(|e| e == root)
    }

    /// The most recently pushed root, if any push happened.
    pub(crate) fn latest(&self) -> Option<[u8; 32]> {
        let at = self.cursor()?;
        let last = self.entries[(at + PSR1_V1_ROOT_RING_LEN - 1) % PSR1_V1_ROOT_RING_LEN];
        if last == [0u8; 32] {
            None
        } else {
            Some(last)
        }
    }

    pub(crate) fn entries(&self) -> &[[u8; 32]; PSR1_V1_ROOT_RING_LEN] {
        &self.entries
    }

    pub(crate) fn next(&self) -> u8 {
        self.next
    }
}

// ---------------------------------------------------------------------------
// Psr1ShardFrontier — per-shard storage and lock domain
// ---------------------------------------------------------------------------

/// One PSR commitment shard: the B06 frontier at `d = 18` plus its root ring.
///
/// `levels` mirrors the accepted B06 frontier invariant over levels `0 ..= 18`:
/// level `h` is occupied exactly when bit `h` of `next_append_index` is set, and an
/// unoccupied level is all-zero. Occupancy is DERIVED, never stored. Level 18 is
/// written only by the final append and holds the full tree's root.
///
/// Fields are module-private: only `initial` creates a state and only
/// `append_positive_outputs` changes one.
#[account]
pub struct Psr1ShardFrontier {
    shard_id: u64,
    bump: u8,
    next_append_index: u32,
    levels: [[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
    ring: Psr1RootRing,
}

impl Psr1ShardFrontier {
    pub const LEN: usize = DISCRIMINATOR_SIZE
        + 8 // shard_id
        + 1 // bump
        + 4 // next_append_index
        + (32 * PSR1_V1_EMPTY_TABLE_LEN) // levels        608
        + (32 * PSR1_V1_ROOT_RING_LEN) //   ring.entries 1024
        + 1; // ring.next

    /// The empty shard. TAKES NO BUMP: it derives the canonical one itself.
    ///
    /// The ring starts empty. The empty-tree root is never pushed, so a shard that
    /// has accepted no insertion admits no root at all.
    pub(crate) fn initial(
        program_id: &Pubkey,
        shard_id: u64,
    ) -> std::result::Result<Self, Psr1StorageError> {
        let (_, bump) = psr1_shard_frontier_address(program_id, shard_id)?;
        Ok(Psr1ShardFrontier {
            shard_id,
            bump,
            next_append_index: 0,
            levels: [[0u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
            ring: Psr1RootRing::empty(),
        })
    }

    pub(crate) fn shard_id(&self) -> u64 {
        self.shard_id
    }

    pub(crate) fn bump(&self) -> u8 {
        self.bump
    }

    pub(crate) fn next_append_index(&self) -> u32 {
        self.next_append_index
    }

    pub(crate) fn levels(&self) -> &[[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN] {
        &self.levels
    }

    pub(crate) fn ring(&self) -> &Psr1RootRing {
        &self.ring
    }

    /// The frontier occupancy rule: level `h` is occupied iff bit `h` of the index.
    pub(crate) fn level_occupied(&self, h: usize) -> bool {
        h < PSR1_V1_EMPTY_TABLE_LEN && (self.next_append_index >> h) & 1 == 1
    }

    /// The EC-26 derived capacity guard: `n <= 2^18 - next_append_index`.
    ///
    /// Expressed through B06's ONE capacity predicate, applied to the last position
    /// the batch would occupy. `n = 0` is admitted at every index, a full shard
    /// included: an empty batch inserts nothing (review LOW-02).
    pub(crate) fn capacity_admits(&self, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let last = self.next_append_index as u64 + n as u64 - 1;
        match u32::try_from(last) {
            Ok(last) => append_index_admissible(last),
            Err(_) => false,
        }
    }

    /// `root != 0` and `root` is one of this shard's retained roots.
    pub(crate) fn ring_admits(&self, root: &[u8; 32]) -> bool {
        self.ring.admits(root)
    }

    /// The root after the latest insertion batch, if the shard holds any leaf.
    pub(crate) fn latest_root(&self) -> Option<[u8; 32]> {
        self.ring.latest()
    }

    /// Re-derive this frontier's address from its OWN stored shard id and bump —
    /// the check an account supplied for shard `B21` / `B05a` must pass. It does
    /// not prove the stored bump canonical; `check_invariants` does.
    pub(crate) fn matches_address(&self, program_id: &Pubkey, address: &Pubkey) -> bool {
        if self.shard_id == 0 {
            return false;
        }
        let key = psr1_shard_seed_key(self.shard_id);
        match Pubkey::create_program_address(
            &[PSR1_SHARD_FRONTIER_SEED, &key, &[self.bump]],
            program_id,
        ) {
            Ok(derived) => derived == *address,
            Err(_) => false,
        }
    }

    /// Append one batch of positive-output commitments, in slot order.
    ///
    /// ALL-OR-NOTHING AND CAPACITY-FIRST:
    ///   A  admission over the WHOLE batch before any write, in pinned order —
    ///      stored structure, then per commitment canonicality and the
    ///      slot-padding refusal, then capacity;
    ///   B  the new levels and the post-batch root are computed into LOCALS;
    ///   C  only then are they committed, and EXACTLY ONE root — the post-batch
    ///      root — is pushed.
    ///
    /// A refusal at any point leaves every byte unchanged. An empty batch is a
    /// byte-identical no-op at any index, a full shard included, and pushes
    /// nothing (review LOW-02). At full capacity every non-empty batch is refused.
    pub(crate) fn append_positive_outputs(
        &mut self,
        commitments: &[[u8; 32]],
    ) -> std::result::Result<Option<[u8; 32]>, Psr1StorageError> {
        // ---- A: admission ---------------------------------------------------
        self.check_structure()?;
        let pad = pad_commitment_leaf();
        for c in commitments {
            if !is_canonical_fr(c) {
                return Err(Psr1StorageError::NonCanonicalLeaf);
            }
            if *c == pad {
                return Err(Psr1StorageError::PadCommitmentLeaf);
            }
        }
        if !self.capacity_admits(commitments.len()) {
            return Err(Psr1StorageError::CapacityExceeded);
        }
        if commitments.is_empty() {
            return Ok(None);
        }

        // ---- B: compute into locals -------------------------------------------
        // The B06 carry chain over the TRAILING ONES of each assigned index, with
        // every consumed level cleared. Capacity admission bounds each index below
        // 2^18, so the carry never passes level 18.
        let mut levels = self.levels;
        let mut index = self.next_append_index;
        for c in commitments {
            let mut cur = *c;
            let mut h: usize = 0;
            while (index >> h) & 1 == 1 {
                cur = h_node(&levels[h], &cur)?;
                levels[h] = [0u8; 32];
                h += 1;
            }
            levels[h] = cur;
            index += 1;
        }
        let root = frontier_root(&levels, index)?;

        // ---- C: commit --------------------------------------------------------
        self.levels = levels;
        self.next_append_index = index;
        self.ring.push(root);
        Ok(Some(root))
    }

    /// Structural admission of stored state: what `append_positive_outputs` needs
    /// before it may index anything.
    fn check_structure(&self) -> std::result::Result<(), Psr1StorageError> {
        if self.shard_id == 0 {
            return invariant(Psr1StorageInvariant::ShardIdZero);
        }
        if self.next_append_index > PSR1_V1_TREE_CAPACITY {
            return invariant(Psr1StorageInvariant::IndexAboveCapacity);
        }
        if self.ring.cursor().is_none() {
            return invariant(Psr1StorageInvariant::RingCursorOutOfRange);
        }
        Ok(())
    }

    /// Every storage invariant of a stored frontier, each with its own cause.
    ///
    /// Order: structure; canonical bump; levels canonical and zero where
    /// unoccupied; ring entries canonical; the ring empty before the first append,
    /// otherwise its newest entry equal to the frontier root.
    pub(crate) fn check_invariants(
        &self,
        program_id: &Pubkey,
    ) -> std::result::Result<(), Psr1StorageError> {
        self.check_structure()?;
        let (_, canonical) = psr1_shard_frontier_pda(program_id, self.shard_id);
        if self.bump != canonical {
            return invariant(Psr1StorageInvariant::BumpNotCanonical);
        }
        for (h, level) in self.levels.iter().enumerate() {
            if !is_canonical_fr(level) {
                return invariant(Psr1StorageInvariant::LevelNotCanonical);
            }
            if !self.level_occupied(h) && *level != [0u8; 32] {
                return invariant(Psr1StorageInvariant::UnoccupiedLevelNotZero);
            }
        }
        if self.ring.entries.iter().any(|e| !is_canonical_fr(e)) {
            return invariant(Psr1StorageInvariant::RingEntryNotCanonical);
        }
        if self.next_append_index == 0 {
            if self.ring != Psr1RootRing::empty() {
                return invariant(Psr1StorageInvariant::RingNotEmptyBeforeFirstAppend);
            }
        } else if self.ring.latest() != Some(frontier_root(&self.levels, self.next_append_index)?) {
            return invariant(Psr1StorageInvariant::RingHeadIsNotFrontierRoot);
        }
        Ok(())
    }
}

/// The root of a frontier holding `n` leaves — B06's `root()` rule over the
/// account representation. A full tree's root is the level-18 value the final
/// carry landed on; otherwise exactly `PSR1_V1_TREE_DEPTH` node evaluations fold
/// the occupied levels with the derived empty chain.
fn frontier_root(
    levels: &[[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
    n: u32,
) -> std::result::Result<[u8; 32], Psr1StorageError> {
    if n == PSR1_V1_TREE_CAPACITY {
        return Ok(levels[PSR1_V1_TREE_DEPTH]);
    }
    let empty = psr1_v1_empty_table()?;
    let mut cur = empty[0];
    for h in 0..PSR1_V1_TREE_DEPTH {
        cur = if (n >> h) & 1 == 1 {
            h_node(&levels[h], &cur)?
        } else {
            h_node(&cur, &empty[h])?
        };
    }
    Ok(cur)
}

// ---------------------------------------------------------------------------
// Psr1NullifierMarker — per consumed PSR nullifier
// ---------------------------------------------------------------------------

/// The spend marker of one PSR nullifier, at `[b"psr_nullifier", NF]`.
///
/// NO FIELDS. Its committed existence at the canonical address is the whole
/// replay fact: there is no `used` flag for an `init_if_needed` writer to read,
/// and no TID, slot or shard that would link a spend to the transition that
/// created the spent leaf (IA §I.3).
#[account]
pub struct Psr1NullifierMarker {}

impl Psr1NullifierMarker {
    pub const LEN: usize = DISCRIMINATOR_SIZE;
}

// ---------------------------------------------------------------------------
// Psr1PublicationRecord — per accepted transition
// ---------------------------------------------------------------------------

/// The replay record and the on-chain delivery material of one accepted
/// transition, at `[b"psr_pub", TID]`.
///
/// `relation_encoding_version` is the B02 the transition was accepted under: one
/// replay namespace spans every relation version (IA §G.5), so the address does
/// not determine it, and the recipient's mask derivation takes it as a child.
/// `ephemeral_public` is the PUBLIC `E`; the secret scalar has no field. `payloads`
/// holds one entry per positive output slot, in slot order, each in selector order
/// `0, 1, 2, 3, 4, 6`. Immutable after creation.
#[account]
pub struct Psr1PublicationRecord {
    relation_encoding_version: u64,
    ephemeral_public: [u8; 32],
    payloads: Vec<[[u8; 32]; PSR1_V1_PAYLOAD_COMPONENT_COUNT]>,
}

impl Psr1PublicationRecord {
    /// Discriminator, version, `E` and the payload vector's length prefix.
    pub const HEADER_LEN: usize = DISCRIMINATOR_SIZE + 8 + 32 + 4;

    /// One positive slot's transported components.
    pub const PAYLOAD_LEN: usize = 32 * PSR1_V1_PAYLOAD_COMPONENT_COUNT;

    /// The exact allocation for `n` positive outputs; `None` beyond `N_OUT`.
    pub(crate) fn len_for(n: usize) -> Option<usize> {
        if n > PSR1_V1_N_OUT {
            None
        } else {
            Some(Self::HEADER_LEN + n * Self::PAYLOAD_LEN)
        }
    }

    /// A V1 record. Refusal order is pinned: payload count, then `E`, then every
    /// component. The version is the imported V1 relation identity, never an
    /// argument.
    pub(crate) fn v1(
        ephemeral_public: &[u8; 32],
        payloads: &[Psr1V1DeliveryPayload],
    ) -> std::result::Result<Self, Psr1StorageError> {
        if payloads.len() > PSR1_V1_N_OUT {
            return Err(Psr1StorageError::PayloadCountExceeded);
        }
        if !is_canonical_fr(ephemeral_public) {
            return Err(Psr1StorageError::NonCanonicalEphemeral);
        }
        for payload in payloads {
            if payload.iter().any(|c| !is_canonical_fr(c)) {
                return Err(Psr1StorageError::NonCanonicalPayload);
            }
        }
        Ok(Psr1PublicationRecord {
            relation_encoding_version: ID_PSR1_RELATION_ENCODING_VERSION_V1,
            ephemeral_public: *ephemeral_public,
            payloads: payloads.to_vec(),
        })
    }

    /// The exact allocation this record needs.
    pub(crate) fn space(&self) -> Option<usize> {
        Self::len_for(self.payloads.len())
    }

    pub(crate) fn relation_encoding_version(&self) -> u64 {
        self.relation_encoding_version
    }

    pub(crate) fn ephemeral_public(&self) -> &[u8; 32] {
        &self.ephemeral_public
    }

    pub(crate) fn payloads(&self) -> &[Psr1V1DeliveryPayload] {
        &self.payloads
    }
}

// ===========================================================================
// Tests — cargo only, no validator. Test ids follow the B11 contract §11.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::BN254_FR_MODULUS;
    use crate::psr1_frontier::{reconstruct_root, Psr1V1Frontier};
    use crate::psr1_hfold::state_width_for_children;
    use crate::psr1_identity::TAG_PSR1_V1_NULLIFIER_DERIVE;
    use crate::state::{NoteTreeState, NullifierMarker, PoolState, VerifierConfig};
    use shielded_pool_interface::{PSR1_NULLIFIER_MARKER_SEED, PSR1_PUBLICATION_RECORD_SEED};
    use std::path::{Path, PathBuf};

    // ── Fixtures ────────────────────────────────────────────────────────────

    fn pid() -> Pubkey {
        crate::ID
    }

    /// A deterministic canonical leaf: byte 0 is zero, so the value is below `r`.
    fn leaf(i: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[1..9].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
        b[24..32].copy_from_slice(&(i + 1).to_be_bytes());
        b
    }

    /// `a + k` over 256-bit big-endian integers, wrapping.
    fn add_small(a: &[u8; 32], k: u8) -> [u8; 32] {
        let mut out = *a;
        let mut carry = k as u16;
        for byte in out.iter_mut().rev() {
            let s = *byte as u16 + carry;
            *byte = (s & 0xff) as u8;
            carry = s >> 8;
            if carry == 0 {
                break;
            }
        }
        out
    }

    fn ser<T: AccountSerialize>(t: &T) -> Vec<u8> {
        let mut v = Vec::new();
        t.try_serialize(&mut v).unwrap();
        v
    }

    fn appended(n: u64) -> Psr1ShardFrontier {
        let mut f = Psr1ShardFrontier::initial(&pid(), 9).unwrap();
        for i in 0..n {
            f.append_positive_outputs(&[leaf(i)]).unwrap();
        }
        f
    }

    /// The state `n` appends of one leaf `l` leave, built ALGEBRAICALLY from the
    /// doubling chain and the occupancy rule — not through B06's test door.
    fn uniform_state(l: &[u8; 32], n: u32) -> Psr1ShardFrontier {
        let mut doubled = [[0u8; 32]; PSR1_V1_EMPTY_TABLE_LEN];
        doubled[0] = *l;
        for h in 0..PSR1_V1_EMPTY_TABLE_LEN - 1 {
            doubled[h + 1] = h_node(&doubled[h], &doubled[h]).unwrap();
        }
        let mut f = Psr1ShardFrontier::initial(&pid(), 4).unwrap();
        for h in 0..PSR1_V1_EMPTY_TABLE_LEN {
            if (n >> h) & 1 == 1 {
                f.levels[h] = doubled[h];
            }
        }
        f.next_append_index = n;
        if n > 0 {
            let r = frontier_root(&f.levels, n).unwrap();
            f.ring.push(r);
        }
        f
    }

    fn doubled_chain(l: &[u8; 32]) -> [[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN] {
        let mut d = [[0u8; 32]; PSR1_V1_EMPTY_TABLE_LEN];
        d[0] = *l;
        for h in 0..PSR1_V1_EMPTY_TABLE_LEN - 1 {
            d[h + 1] = h_node(&d[h], &d[h]).unwrap();
        }
        d
    }

    // ── Source reading (ISO / CL / NS / ST-14 scans) ───────────────────────

    fn crate_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    fn read(rel: &str) -> String {
        std::fs::read_to_string(crate_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                rust_files(&p, out);
            } else if p.extension().map(|e| e == "rs").unwrap_or(false) {
                out.push(p);
            }
        }
        out.sort();
    }

    /// Rust source with comments removed; string, byte-string and raw-string
    /// literals kept as code. Char literals and lifetimes are told apart so a
    /// quote inside `'"'` cannot open a string.
    fn code_only(src: &str) -> String {
        let s: Vec<char> = src.chars().collect();
        let n = s.len();
        let mut out = String::with_capacity(n);
        let mut i = 0;
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        while i < n {
            let c = s[i];
            let next = if i + 1 < n { s[i + 1] } else { '\0' };
            if c == '/' && next == '/' {
                while i < n && s[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if c == '/' && next == '*' {
                let mut depth = 1;
                i += 2;
                while i < n && depth > 0 {
                    if s[i] == '/' && i + 1 < n && s[i + 1] == '*' {
                        depth += 1;
                        i += 2;
                    } else if s[i] == '*' && i + 1 < n && s[i + 1] == '/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
                continue;
            }
            // raw string: r"..", r#".."#, br".." — `r` not ending an identifier
            if c == 'r' && (i == 0 || !ident(s[i - 1]) || (s[i - 1] == 'b' && (i < 2 || !ident(s[i - 2])))) {
                let mut j = i + 1;
                let mut hashes = 0;
                while j < n && s[j] == '#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && s[j] == '"' {
                    let start = i;
                    j += 1;
                    loop {
                        if j >= n {
                            break;
                        }
                        if s[j] == '"' {
                            let mut k = 0;
                            while k < hashes && j + 1 + k < n && s[j + 1 + k] == '#' {
                                k += 1;
                            }
                            if k == hashes {
                                j += 1 + hashes;
                                break;
                            }
                        }
                        j += 1;
                    }
                    out.extend(&s[start..j.min(n)]);
                    i = j;
                    continue;
                }
            }
            if c == '"' {
                out.push(c);
                i += 1;
                while i < n {
                    if s[i] == '\\' && i + 1 < n {
                        out.push(s[i]);
                        out.push(s[i + 1]);
                        i += 2;
                        continue;
                    }
                    out.push(s[i]);
                    i += 1;
                    if s[i - 1] == '"' {
                        break;
                    }
                }
                continue;
            }
            if c == '\'' {
                if next == '\\' {
                    // `'\n'`, `'\''`, `'\u{..}'`: the escaped character is never the
                    // closing quote, so the search starts after it.
                    let mut j = i + 3;
                    while j < n && s[j] != '\'' {
                        j += 1;
                    }
                    out.extend(&s[i..(j + 1).min(n)]);
                    i = j + 1;
                    continue;
                }
                if i + 2 < n && s[i + 2] == '\'' {
                    out.extend(&s[i..i + 3]);
                    i += 3;
                    continue;
                }
            }
            out.push(c);
            i += 1;
        }
        out
    }

    /// `tok` occurs in `code` with identifier boundaries wherever `tok` begins or
    /// ends with an identifier character.
    fn has_token(code: &str, tok: &str) -> bool {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let first = tok.chars().next().unwrap();
        let last = tok.chars().last().unwrap();
        let mut from = 0;
        while let Some(at) = code[from..].find(tok) {
            let start = from + at;
            let end = start + tok.len();
            let before = code[..start].chars().last();
            let after = code[end..].chars().next();
            let left_ok = !ident(first) || before.map(|c| !ident(c)).unwrap_or(true);
            let right_ok = !ident(last) || after.map(|c| !ident(c)).unwrap_or(true);
            if left_ok && right_ok {
                return true;
            }
            from = start + tok.len().max(1);
        }
        false
    }

    /// The production part of this file: everything before the test module.
    fn production_code() -> String {
        let src = read("src/psr1_state.rs");
        let marker = "#[cfg(test)]\nmod tests {";
        assert_eq!(src.matches(marker).count(), 1, "exactly one test-module marker");
        code_only(&src[..src.find(marker).unwrap()])
    }

    /// The parameter-and-return text of every `fn` signature in `code`.
    fn fn_signatures(code: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(at) = code[from..].find("fn ") {
            let start = from + at;
            from = start + 3;
            if start > 0 {
                let prev = code[..start].chars().last().unwrap();
                if prev.is_alphanumeric() || prev == '_' {
                    continue;
                }
            }
            let rest = &code[start + 3..];
            let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            let end = rest.find(['{', ';']).unwrap_or(rest.len());
            let sig = &rest[..end];
            let params = sig.find('(').map(|p| sig[p..].to_string()).unwrap_or_default();
            out.push((name, params));
        }
        out
    }

    #[test]
    fn scanner_controls_are_non_vacuous() {
        // A token in code is seen; the same token in a comment is not.
        assert!(has_token(&code_only("fn a() { close(); }"), "close"));
        assert!(!has_token(&code_only("fn a() {} // close\n/* close */"), "close"));
        assert!(!has_token(&code_only("fn enclosed() {}"), "close"));
        // A string is code; a char literal does not open a string.
        assert!(has_token(&code_only("let q = '\"'; let s = \"lamports\";"), "lamports"));
        assert!(has_token(&code_only("let s = r#\"realloc\"#;"), "realloc"));
        // A lifetime is not a char literal.
        assert!(has_token(&code_only("struct A<'info> { x: Context<'info> }"), "Context<"));
        // Regression: an escaped-quote char literal `'\''`, packed against `'"'`.
        // Closing the first literal at its ESCAPED quote would desynchronize the
        // lexer, open a string at the `"` char, close it at the next string's
        // opening quote, and read that string's `//` as a comment — hiding the
        // real call after it. The later token must stay visible, and a real
        // trailing comment must still be stripped.
        let escaped = code_only("let a = ['\\'','\"']; let u = \"a//b\"; close(); // realloc");
        assert!(has_token(&escaped, "close"), "code after an escaped-quote char literal was hidden");
        assert!(!has_token(&escaped, "realloc"), "a real trailing comment survived");
        // Numeral tokens respect boundaries.
        assert!(has_token("x = 15;", "15"));
        assert!(!has_token("x = 0x15; y = 150;", "15"));
        // Signature extraction sees a bump parameter.
        let sigs = fn_signatures("fn f(a: u8, bump: u8) -> u8 { a }");
        assert!(has_token(&sigs[0].1, "bump"));
    }

    // ── PDA — derivation and bumps ──────────────────────────────────────────

    fn sample_keys() -> Vec<[u8; 32]> {
        vec![[0u8; 32], leaf(0), leaf(1), leaf(77), [0x07u8; 32]]
    }

    #[test]
    fn pda_01_derivation_is_deterministic() {
        for k in sample_keys() {
            assert_eq!(
                psr1_nullifier_marker_address(&pid(), &k).unwrap(),
                psr1_nullifier_marker_address(&pid(), &k).unwrap()
            );
            assert_eq!(
                psr1_publication_record_address(&pid(), &k).unwrap(),
                psr1_publication_record_address(&pid(), &k).unwrap()
            );
        }
        for id in [1u64, 2, 9, u64::MAX] {
            assert_eq!(
                psr1_shard_frontier_address(&pid(), id).unwrap(),
                psr1_shard_frontier_address(&pid(), id).unwrap()
            );
        }
    }

    #[test]
    fn pda_02_bump_is_the_canonical_bump() {
        for k in sample_keys() {
            let (a, b) = psr1_nullifier_marker_address(&pid(), &k).unwrap();
            assert_eq!((a, b), Pubkey::find_program_address(&[PSR1_NULLIFIER_MARKER_SEED, &k], &pid()));
            assert_eq!(Pubkey::create_program_address(&[PSR1_NULLIFIER_MARKER_SEED, &k, &[b]], &pid()).unwrap(), a);
            let (a, b) = psr1_publication_record_address(&pid(), &k).unwrap();
            assert_eq!((a, b), Pubkey::find_program_address(&[PSR1_PUBLICATION_RECORD_SEED, &k], &pid()));
            assert_eq!(Pubkey::create_program_address(&[PSR1_PUBLICATION_RECORD_SEED, &k, &[b]], &pid()).unwrap(), a);
        }
        for id in [1u64, 3, 1 << 40] {
            let key = psr1_shard_seed_key(id);
            let (a, b) = psr1_shard_frontier_address(&pid(), id).unwrap();
            assert_eq!((a, b), Pubkey::find_program_address(&[PSR1_SHARD_FRONTIER_SEED, &key], &pid()));
            assert_eq!(Pubkey::create_program_address(&[PSR1_SHARD_FRONTIER_SEED, &key, &[b]], &pid()).unwrap(), a);
        }
    }

    #[test]
    fn pda_03_alternate_bumps_are_other_addresses_and_no_door_takes_a_bump() {
        let mut alternates_seen = 0;
        let classes: Vec<(&[u8], [u8; 32], (Pubkey, u8))> = vec![
            (PSR1_NULLIFIER_MARKER_SEED, leaf(5), psr1_nullifier_marker_address(&pid(), &leaf(5)).unwrap()),
            (PSR1_PUBLICATION_RECORD_SEED, leaf(6), psr1_publication_record_address(&pid(), &leaf(6)).unwrap()),
            (PSR1_SHARD_FRONTIER_SEED, psr1_shard_seed_key(2), psr1_shard_frontier_address(&pid(), 2).unwrap()),
        ];
        for (seed, key, (canonical_addr, canonical_bump)) in classes {
            for b in 0..=255u8 {
                if let Ok(addr) = Pubkey::create_program_address(&[seed, &key, &[b]], &pid()) {
                    if b == canonical_bump {
                        assert_eq!(addr, canonical_addr);
                    } else {
                        assert_ne!(addr, canonical_addr, "alternate bump {b} aliased the canonical address");
                        assert!(b < canonical_bump, "canonical is the highest valid bump");
                        alternates_seen += 1;
                    }
                }
            }
        }
        assert!(alternates_seen > 0, "the enumeration must reach at least one alternate bump");

        // The frontier stores the canonical bump, derived by `initial` itself.
        let f = Psr1ShardFrontier::initial(&pid(), 2).unwrap();
        assert_eq!(f.bump(), psr1_shard_frontier_address(&pid(), 2).unwrap().1);

        // No door takes a bump: neither this module's production code nor the
        // interface PDA helpers.
        let pda_code = code_only(&read("../../crates/shielded-pool-interface/src/pda.rs"));
        for (label, code) in [("psr1_state.rs", production_code()), ("pda.rs", pda_code)] {
            for (name, params) in fn_signatures(&code) {
                assert!(!has_token(&params, "bump"), "{label}: fn {name} takes or returns a named bump");
            }
        }
    }

    #[test]
    fn pda_04_program_wrappers_equal_the_interface_derivation() {
        for k in sample_keys() {
            let lit_nf = Pubkey::find_program_address(&["psr_nullifier".as_bytes(), &k], &pid());
            assert_eq!(psr1_nullifier_marker_address(&pid(), &k).unwrap(), psr1_nullifier_marker_pda(&pid(), &k));
            assert_eq!(psr1_nullifier_marker_pda(&pid(), &k), lit_nf);
            let lit_pub = Pubkey::find_program_address(&["psr_pub".as_bytes(), &k], &pid());
            assert_eq!(psr1_publication_record_address(&pid(), &k).unwrap(), psr1_publication_record_pda(&pid(), &k));
            assert_eq!(psr1_publication_record_pda(&pid(), &k), lit_pub);
        }
        for id in [1u64, 12, u64::MAX] {
            let lit = Pubkey::find_program_address(&["psr_frontier".as_bytes(), &psr1_shard_seed_key(id)], &pid());
            assert_eq!(psr1_shard_frontier_address(&pid(), id).unwrap(), psr1_shard_frontier_pda(&pid(), id));
            assert_eq!(psr1_shard_frontier_pda(&pid(), id), lit);
        }
    }

    #[test]
    fn pda_05_seeds_are_pinned_and_declared_once_in_the_interface_crate() {
        assert_eq!(PSR1_SHARD_FRONTIER_SEED, "psr_frontier".as_bytes());
        assert_eq!(PSR1_NULLIFIER_MARKER_SEED, "psr_nullifier".as_bytes());
        assert_eq!(PSR1_PUBLICATION_RECORD_SEED, "psr_pub".as_bytes());
        let lib = code_only(&read("../../crates/shielded-pool-interface/src/lib.rs"));
        for name in ["PSR1_SHARD_FRONTIER_SEED", "PSR1_NULLIFIER_MARKER_SEED", "PSR1_PUBLICATION_RECORD_SEED"] {
            assert_eq!(lib.matches(&format!("pub const {name}: &[u8] =")).count(), 1, "{name}");
        }
    }

    #[test]
    fn pda_06_shard_key_is_the_bind_leaf_bytes() {
        for id in [1u64, 2, 255, 256, 1 << 32, u64::MAX] {
            assert_eq!(psr1_shard_seed_key(id), fr_to_bytes32_be(&fr_from_u64(id)));
            assert_eq!(psr1_shard_seed_key(id), u64_to_be32(id));
        }
    }

    #[test]
    fn pda_07_invalid_keys_are_refused_and_never_reduced() {
        let r = BN254_FR_MODULUS;
        assert_eq!(psr1_shard_frontier_address(&pid(), 0), Err(Psr1StorageError::ShardIdZero));
        assert_eq!(Psr1ShardFrontier::initial(&pid(), 0).err(), Some(Psr1StorageError::ShardIdZero));
        for bad in [r, add_small(&r, 1), [0xffu8; 32]] {
            assert_eq!(psr1_nullifier_marker_address(&pid(), &bad), Err(Psr1StorageError::NonCanonicalKey));
            assert_eq!(psr1_publication_record_address(&pid(), &bad), Err(Psr1StorageError::NonCanonicalKey));
        }
        assert_eq!(psr1_nullifier_marker_address(&pid(), &pad_nullifier_key()), Err(Psr1StorageError::PadNullifierKey));
        assert_eq!(pad_nullifier_key(), u64_to_be32(CONST_PSR1_V1_SLOT_PAD_NULLIFIER));
        // `NF + r` is a different byte string for the same residue: refused, not
        // mapped onto `NF`'s account.
        let small = u64_to_be32(5);
        let alias = add_small(&r, 5);
        assert!(psr1_nullifier_marker_address(&pid(), &small).is_ok());
        assert_eq!(psr1_nullifier_marker_address(&pid(), &alias), Err(Psr1StorageError::NonCanonicalKey));
        assert_eq!(psr1_publication_record_address(&pid(), &alias), Err(Psr1StorageError::NonCanonicalKey));
        // The field's largest element is admitted.
        let mut r_minus_1 = r;
        r_minus_1[31] -= 1;
        assert!(psr1_nullifier_marker_address(&pid(), &r_minus_1).is_ok());
    }

    #[test]
    fn pda_08_distinct_keys_give_distinct_addresses() {
        let mut seen = std::collections::BTreeSet::new();
        let base = leaf(41);
        assert_eq!(base[0], 0);
        let mut keys = vec![base, add_small(&base, 1)];
        // Every flip lands in bytes 1..=31 (bit <= 247), so byte 0 stays zero and
        // each key stays below `r`, whose leading byte is 0x30. Bit 0 is not used:
        // the base ends in 0x2a, so flipping bit 0 would equal `base + 1`.
        for bit in [1usize, 7, 100, 200, 240] {
            let mut k = base;
            k[31 - bit / 8] ^= 1 << (bit % 8);
            keys.push(k);
        }
        // The fixture keys are pairwise distinct, so any repeated address below is a
        // derivation collision rather than a repeated input.
        let distinct: std::collections::BTreeSet<[u8; 32]> = keys.iter().copied().collect();
        assert_eq!(distinct.len(), keys.len(), "fixture keys must be pairwise distinct");
        for k in &keys {
            assert!(is_canonical_fr(k), "fixture key must be canonical");
            assert!(seen.insert(psr1_nullifier_marker_address(&pid(), k).unwrap().0));
            assert!(seen.insert(psr1_publication_record_address(&pid(), k).unwrap().0));
        }
        for id in 1..=64u64 {
            assert!(seen.insert(psr1_shard_frontier_address(&pid(), id).unwrap().0));
        }
    }

    #[test]
    fn pda_09_seed_lengths_fit_the_runtime_limits() {
        use solana_program::pubkey::{MAX_SEEDS, MAX_SEED_LEN};
        let key = psr1_shard_seed_key(1);
        for seed in [PSR1_SHARD_FRONTIER_SEED, PSR1_NULLIFIER_MARKER_SEED, PSR1_PUBLICATION_RECORD_SEED] {
            assert!(seed.len() <= MAX_SEED_LEN);
            // prefix + key + the bump appended for signing
            let tuple: [&[u8]; 3] = [seed, &key, &[255]];
            assert!(tuple.len() <= MAX_SEEDS);
            assert!(tuple.iter().all(|s| s.len() <= MAX_SEED_LEN));
        }
        assert_eq!(key.len(), MAX_SEED_LEN);
    }

    // ── ST — layout, serialization, storage transitions ─────────────────────

    #[test]
    fn st_01_len_equals_serialized_length() {
        let f = appended(3);
        assert_eq!(Psr1ShardFrontier::LEN, 1654);
        assert_eq!(ser(&f).len(), Psr1ShardFrontier::LEN);
        assert_eq!(Psr1NullifierMarker::LEN, 8);
        assert_eq!(ser(&Psr1NullifierMarker {}).len(), Psr1NullifierMarker::LEN);
        let p = [leaf(1); PSR1_V1_PAYLOAD_COMPONENT_COUNT];
        for (n, expect) in [(0usize, 52usize), (1, 244), (2, 436)] {
            let rec = Psr1PublicationRecord::v1(&leaf(9), &vec![p; n]).unwrap();
            assert_eq!(Psr1PublicationRecord::len_for(n), Some(expect));
            assert_eq!(ser(&rec).len(), expect);
            assert_eq!(rec.space(), Some(expect));
        }
    }

    #[test]
    fn st_02_discriminators_are_pinned_and_pairwise_distinct() {
        assert_eq!(Psr1ShardFrontier::DISCRIMINATOR, &[0x01, 0xf7, 0x46, 0xbf, 0x3f, 0x88, 0xd0, 0xaf]);
        assert_eq!(Psr1NullifierMarker::DISCRIMINATOR, &[0xa2, 0xe9, 0xde, 0x8c, 0x06, 0xf4, 0x01, 0x63]);
        assert_eq!(Psr1PublicationRecord::DISCRIMINATOR, &[0xd9, 0x11, 0x3f, 0x64, 0x5a, 0x3a, 0x89, 0x77]);
        let all: Vec<&[u8]> = vec![
            Psr1ShardFrontier::DISCRIMINATOR,
            Psr1NullifierMarker::DISCRIMINATOR,
            Psr1PublicationRecord::DISCRIMINATOR,
            PoolState::DISCRIMINATOR,
            NullifierMarker::DISCRIMINATOR,
            NoteTreeState::DISCRIMINATOR,
            VerifierConfig::DISCRIMINATOR,
        ];
        let distinct: std::collections::BTreeSet<&[u8]> = all.iter().copied().collect();
        assert_eq!(distinct.len(), all.len());
    }

    #[test]
    fn st_03_frontier_byte_offsets_are_pinned() {
        let mut f = Psr1ShardFrontier::initial(&pid(), 0x0102_0304_0506_0708).unwrap();
        f.next_append_index = 0x0a0b_0c0d;
        f.levels[0] = [0x11; 32];
        f.levels[18] = [0x12; 32];
        f.ring.entries[0] = [0x21; 32];
        f.ring.entries[31] = [0x22; 32];
        f.ring.next = 0x17;
        let b = ser(&f);
        assert_eq!(&b[0..8], Psr1ShardFrontier::DISCRIMINATOR);
        assert_eq!(&b[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(b[16], f.bump);
        assert_eq!(&b[17..21], &0x0a0b_0c0du32.to_le_bytes());
        assert_eq!(&b[21..53], &[0x11; 32]);
        assert_eq!(&b[21 + 18 * 32..21 + 19 * 32], &[0x12; 32]);
        assert_eq!(&b[629..661], &[0x21; 32]);
        assert_eq!(&b[629 + 31 * 32..1653], &[0x22; 32]);
        assert_eq!(b[1653], 0x17);
    }

    #[test]
    fn st_04_round_trip_and_truncation() {
        let f = appended(5);
        let b = ser(&f);
        let back = Psr1ShardFrontier::try_deserialize(&mut b.as_slice()).unwrap();
        assert_eq!(ser(&back), b);
        assert!(Psr1ShardFrontier::try_deserialize(&mut &b[..b.len() - 1]).is_err());
        let rec = Psr1PublicationRecord::v1(&leaf(2), &[[leaf(3); PSR1_V1_PAYLOAD_COMPONENT_COUNT]]).unwrap();
        let rb = ser(&rec);
        let back = Psr1PublicationRecord::try_deserialize(&mut rb.as_slice()).unwrap();
        assert_eq!(ser(&back), rb);
        assert!(Psr1PublicationRecord::try_deserialize(&mut &rb[..rb.len() - 1]).is_err());
        let mb = ser(&Psr1NullifierMarker {});
        assert!(Psr1NullifierMarker::try_deserialize(&mut mb.as_slice()).is_ok());
        assert!(Psr1NullifierMarker::try_deserialize(&mut &mb[..7]).is_err());
    }

    #[test]
    fn st_05_record_length_is_exact_and_bounded() {
        assert_eq!(Psr1PublicationRecord::len_for(3), None);
        assert_eq!(Psr1PublicationRecord::len_for(PSR1_V1_N_OUT + 1), None);
        let p = [leaf(4); PSR1_V1_PAYLOAD_COMPONENT_COUNT];
        assert_eq!(Psr1PublicationRecord::v1(&leaf(1), &[p, p, p]).err(), Some(Psr1StorageError::PayloadCountExceeded));
        for n in 0..=PSR1_V1_N_OUT {
            let rec = Psr1PublicationRecord::v1(&leaf(1), &vec![p; n]).unwrap();
            assert_eq!(Some(ser(&rec).len()), Psr1PublicationRecord::len_for(n));
        }
    }

    #[test]
    fn st_06_initial_state_bytes() {
        let f = Psr1ShardFrontier::initial(&pid(), 5).unwrap();
        let b = ser(&f);
        assert_eq!(&b[8..16], &5u64.to_le_bytes());
        assert_eq!(b[16], psr1_shard_frontier_address(&pid(), 5).unwrap().1);
        assert!(b[17..].iter().all(|x| *x == 0), "index, levels, ring and cursor all zero");
        assert_eq!(f.latest_root(), None);
        f.check_invariants(&pid()).unwrap();
    }

    #[test]
    fn st_07_account_frontier_equals_the_b06_frontier() {
        let mut single = Psr1ShardFrontier::initial(&pid(), 3).unwrap();
        let mut batched = Psr1ShardFrontier::initial(&pid(), 3).unwrap();
        let mut b06 = Psr1V1Frontier::new().unwrap();
        for i in 0..70u64 {
            let l = leaf(i);
            b06.append(&l).unwrap();
            let pushed = single.append_positive_outputs(&[l]).unwrap().unwrap();
            let (levels, occupied) = b06.frontier_levels();
            assert_eq!(single.levels, levels, "levels at n = {}", i + 1);
            for h in 0..PSR1_V1_EMPTY_TABLE_LEN {
                assert_eq!(single.level_occupied(h), occupied[h]);
            }
            assert_eq!(single.next_append_index(), b06.next_append_index());
            let root = b06.root().unwrap();
            assert_eq!(pushed, root);
            assert_eq!(single.latest_root(), Some(root));
            single.check_invariants(&pid()).unwrap();
            if i % 2 == 1 {
                let r = batched.append_positive_outputs(&[leaf(i - 1), l]).unwrap().unwrap();
                assert_eq!(r, root);
                assert_eq!(batched.levels, levels);
                assert_eq!(batched.next_append_index(), b06.next_append_index());
                batched.check_invariants(&pid()).unwrap();
            }
        }
    }

    #[test]
    fn st_08_one_push_per_non_empty_batch_and_empty_is_a_no_op() {
        let mut a = appended(4);
        let mut b = appended(4);
        let ra1 = a.append_positive_outputs(&[leaf(100)]).unwrap().unwrap();
        let ra2 = a.append_positive_outputs(&[leaf(101)]).unwrap().unwrap();
        let rb = b.append_positive_outputs(&[leaf(100), leaf(101)]).unwrap().unwrap();
        assert_eq!(rb, ra2);
        assert!(b.ring_admits(&ra2));
        assert!(!b.ring_admits(&ra1), "the intermediate root is never published");
        assert_eq!(a.ring.next, 6);
        assert_eq!(b.ring.next, 5);
        let before = ser(&b);
        assert_eq!(b.append_positive_outputs(&[]), Ok(None));
        assert_eq!(ser(&b), before);
    }

    #[test]
    fn st_09_capacity_boundaries() {
        let l = leaf(7);
        let d = doubled_chain(&l);
        let empty = psr1_v1_empty_table().unwrap();

        // n = 262143: cross-check the constructed state's root with B06's own
        // terminal reconstruction of the leaf at index 262142.
        let mut f = uniform_state(&l, PSR1_V1_TREE_CAPACITY - 1);
        f.check_invariants(&pid()).unwrap();
        let mut siblings = [[0u8; 32]; PSR1_V1_TREE_DEPTH];
        siblings[0] = empty[0];
        siblings[1..].copy_from_slice(&d[1..PSR1_V1_TREE_DEPTH]);
        assert_eq!(
            f.latest_root(),
            Some(reconstruct_root(&l, PSR1_V1_TREE_CAPACITY - 2, &siblings).unwrap())
        );
        assert!(f.capacity_admits(1));
        assert!(!f.capacity_admits(2));
        let before = ser(&f);
        assert_eq!(f.append_positive_outputs(&[l, l]), Err(Psr1StorageError::CapacityExceeded));
        assert_eq!(ser(&f), before);

        // The final append carries through levels 0..17 into level 18.
        let root = f.append_positive_outputs(&[l]).unwrap().unwrap();
        assert_eq!(f.next_append_index(), PSR1_V1_TREE_CAPACITY);
        assert_eq!(root, d[PSR1_V1_TREE_DEPTH]);
        assert_eq!(f.levels[PSR1_V1_TREE_DEPTH], d[PSR1_V1_TREE_DEPTH]);
        assert!(f.levels[..PSR1_V1_TREE_DEPTH].iter().all(|x| *x == [0u8; 32]));
        f.check_invariants(&pid()).unwrap();

        // Full: every non-empty batch is refused, the empty batch is a
        // byte-identical no-op (review LOW-02), and the final root stays admitted.
        assert!(f.capacity_admits(0));
        assert!(!f.capacity_admits(1));
        let full = ser(&f);
        assert_eq!(f.append_positive_outputs(&[l]), Err(Psr1StorageError::CapacityExceeded));
        assert_eq!(ser(&f), full);
        assert_eq!(f.append_positive_outputs(&[]), Ok(None));
        assert_eq!(ser(&f), full);
        assert!(f.ring_admits(&root));

        // n = 262142: two fit, three do not.
        let g = uniform_state(&l, PSR1_V1_TREE_CAPACITY - 2);
        g.check_invariants(&pid()).unwrap();
        assert!(g.capacity_admits(2));
        assert!(!g.capacity_admits(3));
    }

    #[test]
    fn st_10_any_refusal_in_a_batch_changes_no_byte() {
        let r = BN254_FR_MODULUS;
        let mut f = appended(6);
        let before = ser(&f);
        assert_eq!(f.append_positive_outputs(&[leaf(50), r]), Err(Psr1StorageError::NonCanonicalLeaf));
        assert_eq!(ser(&f), before);
        assert_eq!(f.append_positive_outputs(&[r, leaf(50)]), Err(Psr1StorageError::NonCanonicalLeaf));
        assert_eq!(ser(&f), before);
        let pad = u64_to_be32(CONST_PSR1_V1_SLOT_PAD_COMMITMENT);
        assert_eq!(pad, pad_commitment_leaf());
        assert_eq!(f.append_positive_outputs(&[leaf(50), pad]), Err(Psr1StorageError::PadCommitmentLeaf));
        assert_eq!(ser(&f), before);
        // A corrupt stored cursor is refused before anything is indexed.
        f.ring.next = PSR1_V1_ROOT_RING_LEN as u8;
        let corrupt = ser(&f);
        assert_eq!(
            f.append_positive_outputs(&[leaf(50)]),
            Err(Psr1StorageError::Invariant(Psr1StorageInvariant::RingCursorOutOfRange))
        );
        assert_eq!(ser(&f), corrupt);
    }

    #[test]
    fn st_11_ring_retention_and_eviction() {
        let initial = Psr1ShardFrontier::initial(&pid(), 1).unwrap();
        let empty_root = frontier_root(&initial.levels, 0).unwrap();
        assert!(!initial.ring_admits(&[0u8; 32]));
        assert!(!initial.ring_admits(&empty_root), "the empty-tree root is never admitted");

        let mut f = Psr1ShardFrontier::initial(&pid(), 1).unwrap();
        let mut roots = Vec::new();
        for i in 0..5u64 {
            roots.push(f.append_positive_outputs(&[leaf(i)]).unwrap().unwrap());
        }
        assert!(!f.ring_admits(&[0u8; 32]), "unwritten slots admit nothing");
        for i in 5..(PSR1_V1_ROOT_RING_LEN as u64 + 1) {
            roots.push(f.append_positive_outputs(&[leaf(i)]).unwrap().unwrap());
        }
        assert_eq!(roots.len(), PSR1_V1_ROOT_RING_LEN + 1);
        assert!(!f.ring_admits(&roots[0]), "the oldest root is evicted by the 33rd push");
        for r in &roots[1..] {
            assert!(f.ring_admits(r));
        }
        assert_eq!(f.latest_root(), roots.last().copied());
        f.check_invariants(&pid()).unwrap();
    }

    #[test]
    fn st_12_each_invariant_has_its_own_cause() {
        use Psr1StorageInvariant as I;
        let r = BN254_FR_MODULUS;
        let good = appended(5); // n = 0b101: levels 0 and 2 occupied, level 1 not
        good.check_invariants(&pid()).unwrap();
        let expect = |f: &Psr1ShardFrontier, i: I| {
            assert_eq!(f.check_invariants(&pid()), Err(Psr1StorageError::Invariant(i)));
        };

        let mut f = good.clone();
        f.shard_id = 0;
        expect(&f, I::ShardIdZero);
        let mut f = good.clone();
        f.bump = f.bump.wrapping_sub(1);
        expect(&f, I::BumpNotCanonical);
        let mut f = good.clone();
        f.next_append_index = PSR1_V1_TREE_CAPACITY + 1;
        expect(&f, I::IndexAboveCapacity);
        let mut f = good.clone();
        f.ring.next = PSR1_V1_ROOT_RING_LEN as u8;
        expect(&f, I::RingCursorOutOfRange);
        let mut f = good.clone();
        f.levels[0] = r;
        expect(&f, I::LevelNotCanonical);
        let mut f = good.clone();
        f.levels[1] = leaf(1);
        expect(&f, I::UnoccupiedLevelNotZero);
        let mut f = good.clone();
        f.ring.entries[20] = r;
        expect(&f, I::RingEntryNotCanonical);
        let mut f = good.clone();
        f.levels[2] = leaf(99);
        expect(&f, I::RingHeadIsNotFrontierRoot);
        let mut f = Psr1ShardFrontier::initial(&pid(), 5).unwrap();
        f.ring.entries[3] = leaf(1);
        expect(&f, I::RingNotEmptyBeforeFirstAppend);
    }

    #[test]
    fn st_13_publication_record_construction() {
        let r = BN254_FR_MODULUS;
        let e = leaf(11);
        let p0: Psr1V1DeliveryPayload = core::array::from_fn(|k| leaf(20 + k as u64));
        let p1: Psr1V1DeliveryPayload = core::array::from_fn(|k| leaf(40 + k as u64));

        let empty = Psr1PublicationRecord::v1(&e, &[]).unwrap();
        assert_eq!(empty.relation_encoding_version(), ID_PSR1_RELATION_ENCODING_VERSION_V1);
        assert_eq!(empty.relation_encoding_version(), 2);
        assert!(empty.payloads().is_empty(), "the uniform record exists for zero positive outputs");

        let rec = Psr1PublicationRecord::v1(&e, &[p0, p1]).unwrap();
        assert_eq!(rec.ephemeral_public(), &e);
        assert_eq!(rec.payloads(), &[p0, p1]);
        let b = ser(&rec);
        assert_eq!(&b[8..16], &2u64.to_le_bytes());
        assert_eq!(&b[16..48], &e);
        assert_eq!(&b[48..52], &2u32.to_le_bytes());
        assert_eq!(&b[52..84], &p0[0]);
        assert_eq!(&b[52 + 5 * 32..52 + 6 * 32], &p0[5]);
        assert_eq!(&b[244..276], &p1[0]);

        assert_eq!(Psr1PublicationRecord::v1(&r, &[p0]).err(), Some(Psr1StorageError::NonCanonicalEphemeral));
        let mut bad = p1;
        bad[3] = r;
        assert_eq!(Psr1PublicationRecord::v1(&e, &[p0, bad]).err(), Some(Psr1StorageError::NonCanonicalPayload));
        // Pinned order: the count is refused before E.
        assert_eq!(Psr1PublicationRecord::v1(&r, &[p0, p0, p0]).err(), Some(Psr1StorageError::PayloadCountExceeded));
    }

    #[test]
    fn st_14_no_protocol_numeral_is_redeclared() {
        let code = production_code();
        for import in [
            "PSR1_V1_B12_COMPONENT_INDICES",
            "PSR1_V1_N_OUT",
            "PSR1_V1_EMPTY_TABLE_LEN",
            "PSR1_V1_TREE_CAPACITY",
            "PSR1_V1_TREE_DEPTH",
            "TAG_PSR1_V1_TID",
            "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
            "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
            "ID_PSR1_RELATION_ENCODING_VERSION_V1",
            "DISCRIMINATOR_SIZE",
        ] {
            assert!(has_token(&code, import), "{import} must be imported and used");
        }
        for numeral in ["2", "6", "11", "13", "14", "15", "18", "19", "24", "262144", "262_144", "262143"] {
            assert!(!has_token(&code, numeral), "production code restates the numeral {numeral}");
        }
        // Exactly one `const` has a bare-literal value, and it is the ring length.
        let mut literal_consts = Vec::new();
        let mut from = 0;
        while let Some(at) = code[from..].find("const ") {
            let start = from + at;
            from = start + 6;
            if let (Some(eq), Some(semi)) = (code[start..].find('='), code[start..].find(';')) {
                if eq < semi {
                    let rhs = code[start + eq + 1..start + semi].trim();
                    if !rhs.is_empty() && rhs.chars().all(|c| c.is_ascii_digit() || c == '_') {
                        literal_consts.push(code[start..start + eq].to_string());
                    }
                }
            }
        }
        assert_eq!(literal_consts.len(), 1, "{literal_consts:?}");
        assert!(literal_consts[0].contains("PSR1_V1_ROOT_RING_LEN"));
    }

    #[test]
    fn st_15_field_sets_are_exactly_the_contract_layouts() {
        // Exhaustive destructuring: adding any field — a secret, a flag, a
        // lineage link — stops this test from compiling.
        let f = appended(1);
        let Psr1ShardFrontier { shard_id: _, bump: _, next_append_index: _, levels: _, ring } = f;
        let Psr1RootRing { entries: _, next: _ } = ring;
        let Psr1PublicationRecord { relation_encoding_version: _, ephemeral_public: _, payloads: _ } =
            Psr1PublicationRecord::v1(&leaf(1), &[]).unwrap();
        let Psr1NullifierMarker {} = Psr1NullifierMarker {};
    }

    // ── NS — namespace ──────────────────────────────────────────────────────

    /// Seed prefixes in use outside PSR: every `seeds = [b"…"` literal in the
    /// handlers and every seed constant of the interface crate.
    fn legacy_prefixes() -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        let mut files = Vec::new();
        rust_files(&crate_dir().join("src/instructions"), &mut files);
        for f in files {
            let code = code_only(&std::fs::read_to_string(&f).unwrap());
            let mut from = 0;
            while let Some(at) = code[from..].find("seeds") {
                let start = from + at;
                from = start + 5;
                let window: String = code[start..].chars().take(80).collect();
                if let Some(b) = window.find("b\"") {
                    let rest = &window[b + 2..];
                    if let Some(q) = rest.find('"') {
                        out.insert(rest[..q].to_string());
                    }
                }
            }
        }
        let lib = code_only(&read("../../crates/shielded-pool-interface/src/lib.rs"));
        for line in lib.lines() {
            if line.contains(": &[u8] = b\"") {
                let v = line.split("b\"").nth(1).unwrap().split('"').next().unwrap().to_string();
                if !v.starts_with("psr_") {
                    out.insert(v);
                }
            }
        }
        out
    }

    fn prefix_free(a: &[u8], b: &[u8]) -> bool {
        !a.starts_with(b) && !b.starts_with(a)
    }

    #[test]
    fn ns_01_psr_prefixes_are_prefix_free_against_every_seed() {
        let legacy = legacy_prefixes();
        for expected in ["pool_state", "verifier_config", "nullifier", "note_tree", "nullifier_set"] {
            assert!(legacy.contains(expected), "discovery missed {expected}: {legacy:?}");
        }
        let psr = [PSR1_SHARD_FRONTIER_SEED, PSR1_NULLIFIER_MARKER_SEED, PSR1_PUBLICATION_RECORD_SEED];
        for (i, a) in psr.iter().enumerate() {
            for b in psr.iter().skip(i + 1) {
                assert!(prefix_free(a, b));
            }
            for l in &legacy {
                assert!(prefix_free(a, l.as_bytes()), "{l}");
            }
        }
        // Non-vacuity: the check does catch a prefix pair.
        assert!(!prefix_free("psr_pub".as_bytes(), "psr_publication".as_bytes()));
    }

    #[test]
    fn ns_02_psr_and_legacy_markers_never_share_an_address() {
        for k in sample_keys() {
            let legacy = Pubkey::find_program_address(&[b"nullifier", &k], &pid()).0;
            assert_ne!(psr1_nullifier_marker_address(&pid(), &k).unwrap().0, legacy);
            assert_ne!(psr1_publication_record_address(&pid(), &k).unwrap().0, legacy);
        }
    }

    #[test]
    fn ns_03_to_05_seed_tuples_are_exactly_prefix_plus_key() {
        let nf = leaf(8);
        let tid = psr1_v1_tid(&leaf(1), &leaf(2)).unwrap();
        assert_eq!(
            psr1_nullifier_marker_address(&pid(), &nf).unwrap(),
            Pubkey::find_program_address(&[PSR1_NULLIFIER_MARKER_SEED, &nf], &pid())
        );
        assert_eq!(
            psr1_publication_record_address(&pid(), &tid).unwrap(),
            Pubkey::find_program_address(&[PSR1_PUBLICATION_RECORD_SEED, &tid], &pid())
        );
        assert_eq!(
            psr1_shard_frontier_address(&pid(), 6).unwrap(),
            Pubkey::find_program_address(&[PSR1_SHARD_FRONTIER_SEED, &psr1_shard_seed_key(6)], &pid())
        );
        // A shard- or version-qualified variant would be a different account; no
        // door builds one.
        let qualified = Pubkey::find_program_address(&[PSR1_NULLIFIER_MARKER_SEED, &psr1_shard_seed_key(1), &nf], &pid());
        assert_ne!(qualified.0, psr1_nullifier_marker_address(&pid(), &nf).unwrap().0);
    }

    #[test]
    fn ns_06_07_marker_is_global_and_record_is_deployment_scoped() {
        // The marker door takes the nullifier and nothing else, so the same NF
        // names one marker whichever shard, version or payer is involved.
        let nf = leaf(30);
        let a = psr1_nullifier_marker_address(&pid(), &nf).unwrap();
        let mut f1 = Psr1ShardFrontier::initial(&pid(), 1).unwrap();
        let mut f2 = Psr1ShardFrontier::initial(&pid(), 2).unwrap();
        f1.append_positive_outputs(&[leaf(1)]).unwrap();
        f2.append_positive_outputs(&[leaf(1)]).unwrap();
        assert_eq!(a, psr1_nullifier_marker_address(&pid(), &nf).unwrap());
        // B03 enters TID, so another deployment's record is another account.
        let e = leaf(31);
        let t1 = psr1_v1_tid(&leaf(100), &e).unwrap();
        let t2 = psr1_v1_tid(&leaf(101), &e).unwrap();
        assert_ne!(
            psr1_publication_record_address(&pid(), &t1).unwrap().0,
            psr1_publication_record_address(&pid(), &t2).unwrap().0
        );
    }

    #[test]
    fn ns_08_no_type_deserializes_from_another_types_bytes() {
        let frontier = ser(&appended(2));
        let marker = ser(&Psr1NullifierMarker {});
        let record = ser(&Psr1PublicationRecord::v1(&leaf(1), &[]).unwrap());
        let legacy_marker = ser(&NullifierMarker { used: true });
        let pool = ser(&PoolState {
            authority: Pubkey::default(),
            total_deposits: 0,
            total_withdrawals: 0,
            bump: 0,
            note_backed_lamports: 0,
        });
        let tree = ser(&NoteTreeState {
            leaf_count: 0,
            tree_depth: 0,
            bump: 0,
            padding: [0; 6],
            filled_subtrees: Default::default(),
            recent_roots: [[0; 32]; crate::state::NOTE_TREE_ROOT_WINDOW],
            recent_roots_index: 0,
            current_root: [0; 32],
        });
        let config = ser(&VerifierConfig {
            admin_authority: Pubkey::default(),
            attester_pubkey: Pubkey::default(),
            root_submitter_authority: Pubkey::default(),
            chain_id: 0,
            paused: false,
            threshold: 0,
            verifier_pubkeys: vec![],
            allowed_roots: vec![],
            bump: 0,
        });
        assert!(Psr1ShardFrontier::try_deserialize(&mut frontier.as_slice()).is_ok());
        assert!(Psr1NullifierMarker::try_deserialize(&mut marker.as_slice()).is_ok());
        assert!(Psr1PublicationRecord::try_deserialize(&mut record.as_slice()).is_ok());
        for other in [&marker, &record, &legacy_marker, &pool, &tree, &config] {
            assert!(Psr1ShardFrontier::try_deserialize(&mut other.as_slice()).is_err());
        }
        for other in [&frontier, &record, &legacy_marker, &pool, &tree, &config] {
            assert!(Psr1NullifierMarker::try_deserialize(&mut other.as_slice()).is_err());
        }
        for other in [&frontier, &marker, &legacy_marker, &pool, &tree, &config] {
            assert!(Psr1PublicationRecord::try_deserialize(&mut other.as_slice()).is_err());
        }
        // And the legacy marker type cannot be read from a PSR marker.
        assert!(NullifierMarker::try_deserialize(&mut marker.as_slice()).is_err());
    }

    // ── TID — V12, Rust leg (OP-10 as selected by the owner) ────────────────

    #[test]
    fn tid_01_transcript_is_exactly_tag_b03_e_at_width_four() {
        assert_eq!(TAG_PSR1_V1_TID, 15);
        assert_eq!(state_width_for_children(2), Ok(4));
        let (b03, e) = (leaf(1), leaf(2));
        let tag = u64_to_be32(TAG_PSR1_V1_TID);
        assert_eq!(psr1_v1_tid(&b03, &e).unwrap(), h_fold(&tag, &[&b03, &e]).unwrap());
    }

    #[test]
    fn tid_02_child_order_matters() {
        let (a, b) = (leaf(3), leaf(4));
        assert_ne!(psr1_v1_tid(&a, &b).unwrap(), psr1_v1_tid(&b, &a).unwrap());
    }

    #[test]
    fn tid_03_domain_separated_from_the_other_width_four_calls() {
        let (a, b) = (leaf(5), leaf(6));
        let tid = psr1_v1_tid(&a, &b).unwrap();
        assert_ne!(tid, h_node(&a, &b).unwrap(), "H_NODE, tag 3");
        let nf_form = h_fold(&u64_to_be32(TAG_PSR1_V1_NULLIFIER_DERIVE), &[&a, &b]).unwrap();
        assert_ne!(tid, nf_form, "NF form, tag 11");
    }

    #[test]
    fn tid_04_children_must_be_canonical() {
        let r = BN254_FR_MODULUS;
        for bad in [r, add_small(&r, 1), [0xff; 32]] {
            assert_eq!(psr1_v1_tid(&bad, &leaf(1)), Err(Psr1StorageError::NonCanonicalDeploymentIdentity));
            assert_eq!(psr1_v1_tid(&leaf(1), &bad), Err(Psr1StorageError::NonCanonicalEphemeral));
        }
        // B03 is checked first.
        assert_eq!(psr1_v1_tid(&r, &r), Err(Psr1StorageError::NonCanonicalDeploymentIdentity));
    }

    #[test]
    fn tid_05_output_is_canonical_and_keys_the_record_directly() {
        for i in 0..16u64 {
            let tid = psr1_v1_tid(&leaf(i), &leaf(i + 50)).unwrap();
            assert!(is_canonical_fr(&tid));
            assert_eq!(
                psr1_publication_record_address(&pid(), &tid).unwrap(),
                Pubkey::find_program_address(&[PSR1_PUBLICATION_RECORD_SEED, &tid], &pid())
            );
        }
    }

    #[test]
    fn tid_06_changing_either_child_changes_tid() {
        let (b03, e) = (leaf(7), leaf(8));
        let t = psr1_v1_tid(&b03, &e).unwrap();
        assert_ne!(t, psr1_v1_tid(&add_small(&b03, 1), &e).unwrap());
        assert_ne!(t, psr1_v1_tid(&b03, &add_small(&e, 1)).unwrap());
    }

    #[test]
    fn tid_07_tag_is_imported_never_restated() {
        let code = production_code();
        assert!(has_token(&code, "TAG_PSR1_V1_TID"));
        assert!(!has_token(&code, "15"));
    }

    // ── CL — close / reopen, structurally ───────────────────────────────────

    const PSR_TYPES: [&str; 4] = [
        "Psr1ShardFrontier",
        "Psr1RootRing",
        "Psr1NullifierMarker",
        "Psr1PublicationRecord",
    ];

    fn src_files() -> Vec<PathBuf> {
        let mut files = Vec::new();
        rust_files(&crate_dir().join("src"), &mut files);
        files
    }

    #[test]
    fn cl_01_02_no_close_realloc_or_lamport_path_touches_psr_state() {
        for f in src_files() {
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            // This file is judged by its production part: its tests name the
            // forbidden tokens as data.
            let code = if name == "psr1_state.rs" {
                production_code()
            } else {
                code_only(&std::fs::read_to_string(&f).unwrap())
            };
            if PSR_TYPES.iter().any(|t| has_token(&code, t)) {
                for forbidden in ["close", "realloc", "resize"] {
                    assert!(!has_token(&code, forbidden), "{} carries {forbidden}", f.display());
                }
            }
        }
        assert!(!has_token(&production_code(), "lamports"));
    }

    #[test]
    fn cl_03_no_destructive_door_exists() {
        let code = production_code();
        let names: Vec<String> = fn_signatures(&code).into_iter().map(|(n, _)| n).collect();
        for n in &names {
            assert!(
                !["close", "reset", "clear", "reinit", "reinitialize", "drain"].contains(&n.as_str())
                    && !n.starts_with("set_"),
                "destructive door {n}"
            );
        }
        // The frontier changes only through `initial` (create) and the append.
        assert!(names.contains(&"initial".to_string()));
        assert!(names.contains(&"append_positive_outputs".to_string()));
        // The only `&mut self` doors are the ring's private push and the append.
        let mut_self: Vec<String> = fn_signatures(&code)
            .into_iter()
            .filter(|(_, p)| p.contains("&mut self"))
            .map(|(n, _)| n)
            .collect();
        assert_eq!(mut_self, vec!["push".to_string(), "append_positive_outputs".to_string()]);
    }

    #[test]
    fn cl_04_state_is_monotone() {
        let mut f = Psr1ShardFrontier::initial(&pid(), 8).unwrap();
        let (shard, bump) = (f.shard_id(), f.bump());
        let mut i = 0u64;
        for size in [1usize, 2, 0, 1, 2, 2, 0, 1, 2, 1] {
            let before_index = f.next_append_index();
            let before_ring = f.ring;
            let batch: Vec<[u8; 32]> = (0..size).map(|k| leaf(i + k as u64)).collect();
            i += size as u64;
            let pushed = f.append_positive_outputs(&batch).unwrap();
            assert_eq!(f.next_append_index(), before_index + size as u32);
            assert_eq!((f.shard_id(), f.bump()), (shard, bump));
            for slot in 0..PSR1_V1_ROOT_RING_LEN {
                let changed = f.ring.entries[slot] != before_ring.entries[slot];
                assert!(!changed || (pushed.is_some() && slot == before_ring.next as usize));
            }
            assert_eq!(pushed.is_some(), size > 0);
        }
    }

    #[test]
    fn cl_05_a_reopen_would_be_a_reset_never_an_equivalent_state() {
        let initial = ser(&Psr1ShardFrontier::initial(&pid(), 8).unwrap());
        let mut f = Psr1ShardFrontier::initial(&pid(), 8).unwrap();
        for i in 0..4u64 {
            f.append_positive_outputs(&[leaf(i)]).unwrap();
            assert_ne!(ser(&f), initial);
        }
        // The marker has no fields and the record no "unused" state: committed
        // existence is the only replay fact either type can express.
        assert_eq!(ser(&Psr1NullifierMarker {}), Psr1NullifierMarker::DISCRIMINATOR.to_vec());
        assert_eq!(
            Psr1PublicationRecord::v1(&leaf(1), &[]).unwrap().relation_encoding_version(),
            ID_PSR1_RELATION_ENCODING_VERSION_V1
        );
    }

    // ── ISO — the B11 / B12 boundary ────────────────────────────────────────

    #[test]
    fn iso_01_module_is_private_and_outside_the_program() {
        let lib = code_only(&read("src/lib.rs"));
        assert_eq!(lib.lines().filter(|l| l.trim() == "mod psr1_state;").count(), 1);
        assert!(!lib.contains("pub mod psr1_state"));
        assert!(!lib.contains("pub(crate) mod psr1_state"));
        assert!(lib.find("mod psr1_state;").unwrap() < lib.find("#[program]").unwrap());
    }

    #[test]
    fn iso_02_the_instruction_set_is_exactly_b11_plus_b12() {
        let lib = code_only(&read("src/lib.rs"));
        let program = &lib[lib.find("#[program]").unwrap()..];
        let names: Vec<String> = fn_signatures(program).into_iter().map(|(n, _)| n).collect();
        let b12 = ["psr1_init_shard", "psr1_init_domain", "psr1_set_domain_active", "psr1_transition"];
        let mut expected: Vec<&str> = vec![
            "initialize_pool",
            "initialize_config",
            "update_verifier_config",
            "withdraw",
            "add_allowed_root",
            "remove_allowed_root",
            "set_root_submitter_authority",
            "migrate_pool",
            "migrate_config",
            "migrate_note_tree",
            "deposit",
            "init_note_tree",
            "deposit_note",
            "withdraw_zk",
            "private_claim",
        ];
        expected.extend(b12);
        assert_eq!(names, expected);
        // The four B12 entries are the only `psr1` names in the program section.
        let psr1_names: Vec<&str> = names.iter().map(|n| n.as_str()).filter(|n| n.contains("psr1")).collect();
        assert_eq!(psr1_names, b12);
        // Non-vacuity: a planted fifth `psr1` entry would be seen.
        let planted = format!("{program} pub fn psr1_extra(ctx: Context<X>) -> Result<()> {{ Ok(()) }}");
        assert_eq!(fn_signatures(&planted).into_iter().filter(|(n, _)| n.contains("psr1")).count(), 5);
    }

    #[test]
    fn iso_03_only_b12_surfaces_reach_psr_state() {
        const B11_NEEDLES: [&str; 12] = [
            "psr1_state",
            "Psr1ShardFrontier",
            "Psr1RootRing",
            "Psr1NullifierMarker",
            "Psr1PublicationRecord",
            "PSR1_SHARD_FRONTIER_SEED",
            "PSR1_NULLIFIER_MARKER_SEED",
            "PSR1_PUBLICATION_RECORD_SEED",
            "psr1_shard_frontier_pda",
            "psr1_nullifier_marker_pda",
            "psr1_publication_record_pda",
            "psr1_shard_seed_key",
        ];
        const B12_DOMAIN_NEEDLES: [&str; 5] = [
            "psr1_domain_state",
            "Psr1DomainRegistration",
            "PSR1_DOMAIN_REGISTRATION_SEED",
            "psr1_domain_seed_key",
            "psr1_domain_registration_pda",
        ];
        // (file, needle) -> how many hits are allowed; `None` = any number.
        fn allowance(file: &str, needle: &str) -> Option<Option<usize>> {
            match (file, needle) {
                ("psr1_state.rs", n) if B11_NEEDLES.contains(&n) => Some(None),
                ("psr1_domain_state.rs", n) if B12_DOMAIN_NEEDLES.contains(&n) => Some(None),
                ("lib.rs", "psr1_state") | ("lib.rs", "psr1_domain_state") => Some(Some(1)),
                (
                    "psr1_transition.rs",
                    "psr1_state"
                    | "Psr1ShardFrontier"
                    | "Psr1NullifierMarker"
                    | "Psr1PublicationRecord"
                    | "PSR1_NULLIFIER_MARKER_SEED"
                    | "PSR1_PUBLICATION_RECORD_SEED"
                    | "psr1_domain_state"
                    | "Psr1DomainRegistration",
                ) => Some(None),
                (
                    "psr1_init_shard.rs",
                    "psr1_state" | "Psr1ShardFrontier" | "PSR1_SHARD_FRONTIER_SEED" | "psr1_shard_seed_key",
                ) => Some(None),
                (
                    "psr1_domain_registry.rs",
                    "psr1_domain_state"
                    | "Psr1DomainRegistration"
                    | "PSR1_DOMAIN_REGISTRATION_SEED"
                    | "psr1_domain_seed_key",
                ) => Some(None),
                _ => None,
            }
        }
        // A hit is an IDENTIFIER occurrence: `Psr1NullifierMarkerAddressMismatch` is an
        // error variant, not a reach into `Psr1NullifierMarker`.
        fn token_hits(code: &str, tok: &str) -> usize {
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            code.match_indices(tok)
                .filter(|(at, _)| {
                    let before = code[..*at].chars().last();
                    let after = code[at + tok.len()..].chars().next();
                    before.map(|c| !ident(c)).unwrap_or(true) && after.map(|c| !ident(c)).unwrap_or(true)
                })
                .count()
        }
        fn violations(file: &str, code: &str) -> Vec<String> {
            let mut out = Vec::new();
            for n in B11_NEEDLES.iter().chain(B12_DOMAIN_NEEDLES.iter()) {
                let hits = token_hits(code, n);
                let ok = match allowance(file, n) {
                    None => hits == 0,
                    Some(None) => true,
                    Some(Some(exact)) => hits == exact,
                };
                if !ok {
                    out.push(format!("{file} reaches {n} ({hits} hits)"));
                }
            }
            out
        }
        for f in src_files() {
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            // This file is judged by its production part: its tests name the needles as data.
            let code = if name == "psr1_state.rs" {
                production_code()
            } else {
                code_only(&std::fs::read_to_string(&f).unwrap())
            };
            let v = violations(&name, &code);
            assert!(v.is_empty(), "{}: {v:?}", f.display());
        }
        // The raw helpers and the ring type appear in no file but psr1_state.rs.
        for raw in ["psr1_shard_frontier_pda", "psr1_nullifier_marker_pda", "psr1_publication_record_pda", "Psr1RootRing"] {
            for f in src_files() {
                let name = f.file_name().unwrap().to_string_lossy().to_string();
                if name != "psr1_state.rs" {
                    let code = code_only(&std::fs::read_to_string(&f).unwrap());
                    assert_eq!(token_hits(&code, raw), 0, "{name} names {raw}");
                }
            }
        }
        // Non-vacuity: a planted legacy-handler hit, an unlisted B12 needle and a second
        // lib.rs declaration are each refused.
        assert!(!violations("withdraw.rs", "use crate::psr1_state::Psr1ShardFrontier;").is_empty());
        assert!(!violations("psr1_transition.rs", "use shielded_pool_interface::psr1_shard_seed_key;").is_empty());
        assert!(!violations("psr1_init_shard.rs", "use crate::psr1_domain_state::Psr1DomainRegistration;").is_empty());
        assert!(!violations("lib.rs", "mod psr1_state; mod psr1_domain_state; mod psr1_state;").is_empty());
        assert!(violations("psr1_transition.rs", "use crate::psr1_state::Psr1PublicationRecord;").is_empty());
        assert!(violations("errors.rs", "Psr1NullifierMarkerAddressMismatch, Psr1DomainRegistrationNonconforming").is_empty());
        assert!(!violations("errors.rs", "x: Psr1NullifierMarker").is_empty());
    }

    #[test]
    fn iso_04_production_code_carries_no_b12_surface() {
        let code = production_code();
        for tok in [
            "#[derive(Accounts)]",
            "Context<",
            "#[program]",
            "AccountInfo",
            "remaining_accounts",
            "invoke",
            "invoke_signed",
            "system_program",
            "Clock",
            "Sysvar",
            "lamports",
            "msg!",
            "emit!",
            "#[event]",
            "close",
            "realloc",
            "init_if_needed",
            "zk_verifier",
            "zk_vk_psr1_lite_v1",
            "psr1_v1_bind",
            "psr1_v1_b12",
        ] {
            assert!(!has_token(&code, tok), "production code carries {tok}");
            // Non-vacuity: the same token in a control body is detected.
            assert!(has_token(&format!("fn x() {{ {tok} }}"), tok));
        }
        // The B06 test door is never reached, in production or in tests.
        let door = concat!("test_only_frontier_", "from_repeated_leaf_prefix");
        assert!(!read("src/psr1_state.rs").contains(door));
    }

    #[test]
    fn iso_05_the_program_writes_no_psr_seed_literal() {
        let needle = concat!("b", "\"", "psr_");
        let mut files = src_files();
        rust_files(&crate_dir().join("tests"), &mut files);
        for f in files {
            let code = code_only(&std::fs::read_to_string(&f).unwrap());
            assert!(!code.contains(needle), "{} declares a PSR seed literal", f.display());
        }
    }

    #[test]
    fn iso_06_the_psr_vk_is_wired_only_through_zk_verifier() {
        fn token_count(code: &str, tok: &str) -> usize {
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            code.match_indices(tok)
                .filter(|(at, _)| {
                    let before = code[..*at].chars().last();
                    let after = code[at + tok.len()..].chars().next();
                    before.map(|c| !ident(c)).unwrap_or(true) && after.map(|c| !ident(c)).unwrap_or(true)
                })
                .count()
        }
        let lib = code_only(&read("src/lib.rs"));
        assert_eq!(lib.lines().filter(|l| l.trim() == "mod zk_vk_psr1_lite_v1;").count(), 1);
        assert!(!lib.contains("pub mod zk_vk_psr1_lite_v1"));
        assert!(!lib.contains("pub(crate) mod zk_vk_psr1_lite_v1"));
        let verifier = code_only(&read("src/zk_verifier.rs"));
        assert_eq!(token_count(&verifier, "PSR1_LITE_V1_VK"), 1, "one reference, through an import alias");
        for f in src_files() {
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            if ["zk_verifier.rs", "lib.rs", "zk_vk_psr1_lite_v1.rs"].contains(&name.as_str()) {
                continue;
            }
            // This file is judged by its production part: its tests name the module as data.
            let code = if name == "psr1_state.rs" {
                production_code()
            } else {
                code_only(&std::fs::read_to_string(&f).unwrap())
            };
            assert!(!code.contains("zk_vk_psr1_lite_v1"), "{name} names the PSR VK module");
        }
        // Non-vacuity: a second reference and a stripped comment are told apart.
        assert_eq!(token_count("a PSR1_LITE_V1_VK b PSR1_LITE_V1_VK_IC", "PSR1_LITE_V1_VK"), 1);
        assert_eq!(token_count(&code_only("// PSR1_LITE_V1_VK\nx"), "PSR1_LITE_V1_VK"), 0);
    }
}
