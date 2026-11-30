//! PSR-1 Lite V1 commitment tree — Rust conformance target (B06).
//!
//! Pure in-memory append math and membership derivation at `d = 18`. This module
//! declares NO PSR resource, schedule, validity, leaf, nullifier, BIND, TID,
//! delivery or relation semantics, and is NOT REACHABLE FROM ANY INSTRUCTION
//! HANDLER — the same discipline as `crate::psr1_hfold`, `crate::psr1_fr` and
//! `crate::domain_tags`. Every item is `pub(crate)`.
//!
//! IT IS NOT ON-CHAIN STATE. Nothing here is an Anchor account layout, a serialized
//! form, an emitted event or a writer semantic. Holding a membership witness confers
//! no spend authorization and no claim that any root is accepted by any program;
//! root acceptance, the retained-root ring and the canonical writer belong to later
//! batches.
//!
//! THE NODE FUNCTION AND THE EMPTY CHAIN
//!
//! ```text
//!   H_NODE(l, r)  = H_FOLD( TAG_NODE = 3 , l , r )          t = 4, tag at input 0
//!   EMPTY[0]      = H_FOLD( CS-02 = 10 , 0 , 0 , 0 , 0 , 0 ) t = 7, five zero children
//!   EMPTY[h + 1]  = H_NODE( EMPTY[h] , EMPTY[h] )            h = 0 .. 17
//! ```
//!
//! Children are ORDERED and are NEVER SORTED. No literal digest is written down
//! anywhere in this file: the recurrence is the definition, and every entry is
//! derived from it at run time through `crate::psr1_hfold` — the one Rust H_FOLD
//! door. B06 allocates no new identity numeral and introduces no new Poseidon width.
//!
//! CLAIM BOUNDARY. `cargo test` exercises `solana_poseidon`'s HOST arm. The BPF
//! syscall arm is a different implementation, first reachable under a validator at a
//! later batch, exactly as recorded for B02.
#![allow(dead_code)]

use crate::domain_tags::TAG_NODE;
use crate::psr1_hfold::{h_fold, u64_to_be32, Psr1HFoldError};
use crate::psr1_identity::TAG_PSR1_V1_LEAF_COMMIT;

/// Depth in HASH STEPS. A membership path carries exactly this many siblings.
pub(crate) const PSR1_V1_TREE_DEPTH: usize = 18;

/// `2 ** 18`. The last valid insertion position is `PSR1_V1_TREE_CAPACITY - 1`.
pub(crate) const PSR1_V1_TREE_CAPACITY: u32 = 262_144;

/// Levels `0 ..= 18`: one more than the depth, so a full tree has a root slot.
pub(crate) const PSR1_V1_EMPTY_TABLE_LEN: usize = 19;

// ROLE TAGS ARE CONSUMED FROM THE REGISTRIES, NEVER RE-DECLARED.
//
// `TAG_NODE` is the EXISTING shared note-family node role and comes from
// `crate::domain_tags`, the crate's domain-tag registry. `TAG_PSR1_V1_LEAF_COMMIT`
// is CS-02 and comes from `crate::psr1_identity`, the contract-scoped identity
// registry. B06 allocates no new identity value, and it deliberately does not
// create a second executable declaration site for either one: a local literal
// would be a value that could silently drift from the registry every other
// consumer in this crate already reads.

/// The zero-child count of the CS-02 all-zero preimage at its ORDINARY width.
const EMPTY_LEAF_ZERO_CHILDREN: usize = 5;

// ---------------------------------------------------------------------------
// Refusal identity — four causes, never fused
//
// Every refusal names its OWN cause, and the ORDER is pinned: CANONICALITY BEFORE
// CAPACITY, so two independent implementers emit the same cause for an input that
// violates both. No B06 case violates both; the pin exists so that none can.
//
// These are implementation refusal identities in the B02/B05 style. They are NOT
// protocol verdicts, they name no clause, and no verdict name is invented here.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Psr1FrontierError {
    /// A leaf at or above `r`. REJECTED, and never reduced.
    NonCanonicalLeaf,
    /// `next_append_index == 262144`. Refused BEFORE any mutation.
    TreeFull,
    /// A position outside `0 .. 262143`, or one this tree does not hold.
    IndexOutOfRange,
    /// A membership path whose length is not exactly `PSR1_V1_TREE_DEPTH`.
    WitnessLengthNotD { got: usize },
    /// A refusal raised by the one H_FOLD kernel, carried through unchanged.
    HFold(Psr1HFoldError),
}

impl From<Psr1HFoldError> for Psr1FrontierError {
    fn from(e: Psr1HFoldError) -> Self {
        Psr1FrontierError::HFold(e)
    }
}

// ---------------------------------------------------------------------------
// Test-only H_NODE accounting
//
// `#[cfg(test)]` in its entirety: a non-test build contains neither the counter nor
// the increment, so this cannot affect a program binary. It exists because the exact
// evaluation counts are a CHECKABLE OBLIGATION — a full-recomputation implementation
// masquerading as a frontier cannot meet `M - popcount(M)`, and a dropped final
// carry cannot meet 18 at the boundary.
// ---------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    static H_NODE_CALLS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn h_node_calls() -> u64 {
    H_NODE_CALLS.with(|c| c.get())
}

#[cfg(test)]
pub(crate) fn reset_h_node_calls() {
    H_NODE_CALLS.with(|c| c.set(0));
}

#[cfg(test)]
fn note_h_node_call() {
    H_NODE_CALLS.with(|c| c.set(c.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
fn note_h_node_call() {}

// ---------------------------------------------------------------------------
// The node function, the empty chain and the capacity predicate
// ---------------------------------------------------------------------------

/// `H_NODE(left, right)` — ordered children, tag at external input 0, NO SORTING.
///
/// Swapping the arguments is a different node and yields a different digest, which
/// is precisely what the witness direction convention rests on.
pub(crate) fn h_node(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], Psr1FrontierError> {
    note_h_node_call();
    let tag = u64_to_be32(TAG_NODE);
    Ok(h_fold(&tag, &[left, right])?)
}

/// The nineteen empty-chain entries, derived from the recurrence.
///
/// Level 0 is the CS-02 all-zero preimage digest at its ORDINARY width — five zero
/// children give the natural `t = 7`, and those zeros are ordinary Fr values, not
/// padding. Levels 1..=18 double. Nothing is written down and nothing is injectable.
///
/// This is the note-family chain's OPPOSITE NUMBER, not a copy of it: the note chain
/// is `TAG_LEAF`-rooted with 21 entries over levels 0..=20. They are different
/// objects and no value crosses between them.
pub(crate) fn psr1_v1_empty_table() -> Result<[[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN], Psr1FrontierError>
{
    let mut table = [[0u8; 32]; PSR1_V1_EMPTY_TABLE_LEN];

    let leaf_tag = u64_to_be32(TAG_PSR1_V1_LEAF_COMMIT);
    let zero = [0u8; 32];
    let zero_children: [&[u8; 32]; EMPTY_LEAF_ZERO_CHILDREN] = [&zero; EMPTY_LEAF_ZERO_CHILDREN];
    table[0] = h_fold(&leaf_tag, &zero_children)?;

    for h in 0..PSR1_V1_EMPTY_TABLE_LEN - 1 {
        table[h + 1] = h_node(&table[h], &table[h])?;
    }
    Ok(table)
}

/// THE ONE capacity predicate: `next_append_index < 262144`.
///
/// A function of the append index ALONE — it reads no leaf, no level, no root and no
/// history. There is no second stopping condition and no second capacity constant
/// anywhere in this module.
pub(crate) fn append_index_admissible(next_append_index: u32) -> bool {
    next_append_index < PSR1_V1_TREE_CAPACITY
}

// ---------------------------------------------------------------------------
// The append history — EXACTLY ONE REPRESENTATION
// ---------------------------------------------------------------------------

/// The leaves this tree admitted, in position order.
///
/// A frontier keeps ONE digest per completed subtree, and those digests are not
/// invertible: after appending distinct `L0` and `L1`, level 1 holds `H_NODE(L0, L1)`
/// and neither leaf survives in any of the 19 slots. A witness for index 0 needs
/// `L1`, so `membership_witness(&self, ..)` cannot be served from the compact
/// frontier alone, in any language. This is where the missing data comes from.
///
/// ```text
/// appended.len() == next_append_index          IN EVERY REACHABLE STATE
/// appended[i]    == the leaf admitted at index i,  for every i < next_append_index
/// ```
///
/// THERE IS EXACTLY ONE HISTORY REPRESENTATION IN THIS CRATE. No compressed prefix,
/// no prefix/count pair, no second field, no alternate index-to-leaf mapping and no
/// second reader. A SUCCESSFUL append pushes exactly one leaf, after both admission
/// checks pass; a REFUSED append pushes nothing and leaves every byte identical.
///
/// It is in-memory conformance state for the lifetime of one tree instance. It is
/// NOT an account layout, NOT on-chain storage, NOT public handler data, and it is
/// never serialized, persisted or emitted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Psr1V1AppendHistory {
    appended: Vec<[u8; 32]>,
}

impl Psr1V1AppendHistory {
    fn new() -> Self {
        Psr1V1AppendHistory {
            appended: Vec::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.appended.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.appended.is_empty()
    }

    /// The leaf admitted at `index`, or `None` when no such position is held.
    pub(crate) fn leaf_at(&self, index: usize) -> Option<[u8; 32]> {
        self.appended.get(index).copied()
    }

    /// One push per SUCCESSFUL append. The only mutation this type has.
    fn record(&mut self, leaf: [u8; 32]) {
        self.appended.push(leaf);
    }
}

// ---------------------------------------------------------------------------
// The witness
// ---------------------------------------------------------------------------

/// An index-bound witness of exactly `PSR1_V1_TREE_DEPTH` levels.
///
/// `siblings` runs LEAF-TO-ROOT; `siblings[0]` is the leaf-level sibling. `bits` runs
/// LSB-FIRST from the leaf, `bits[h] = (leaf_index >> h) & 1`, with 0 meaning the
/// current node is the LEFT child. No level index is carried: an exact `d`-length
/// path is required instead of a level binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Psr1V1MembershipWitness {
    pub(crate) leaf_index: u32,
    pub(crate) siblings: [[u8; 32]; PSR1_V1_TREE_DEPTH],
    pub(crate) bits: [u8; PSR1_V1_TREE_DEPTH],
    pub(crate) root: [u8; 32],
}

/// The terminal 18-step reconstruction.
///
/// The digits come from `leaf_index` and from nothing else, so a witness carrying
/// bits that disagree with its index cannot steer this fold. There is NO early exit
/// and no intermediate comparison: the caller compares once, after exactly
/// `PSR1_V1_TREE_DEPTH` iterations have run.
pub(crate) fn reconstruct_root(
    commitment: &[u8; 32],
    leaf_index: u32,
    siblings: &[[u8; 32]],
) -> Result<[u8; 32], Psr1FrontierError> {
    if leaf_index >= PSR1_V1_TREE_CAPACITY {
        return Err(Psr1FrontierError::IndexOutOfRange);
    }
    if siblings.len() != PSR1_V1_TREE_DEPTH {
        return Err(Psr1FrontierError::WitnessLengthNotD {
            got: siblings.len(),
        });
    }
    if !crate::constants::is_canonical_fr(commitment) {
        return Err(Psr1FrontierError::NonCanonicalLeaf);
    }

    let mut cur = *commitment;
    for (h, sibling) in siblings.iter().enumerate() {
        let bit = (leaf_index >> h) & 1;
        cur = if bit == 0 {
            h_node(&cur, sibling)?
        } else {
            h_node(sibling, &cur)?
        };
    }
    Ok(cur)
}

/// Reconstruct, then compare ONCE, terminally.
pub(crate) fn verify_membership(
    commitment: &[u8; 32],
    leaf_index: u32,
    siblings: &[[u8; 32]],
    accepted_root: &[u8; 32],
) -> Result<bool, Psr1FrontierError> {
    Ok(&reconstruct_root(commitment, leaf_index, siblings)? == accepted_root)
}

// ---------------------------------------------------------------------------
// The frontier
// ---------------------------------------------------------------------------

/// The PSR commitment tree at the frozen depth.
///
/// THE FRONTIER INVARIANT, for every reachable `n = next_append_index` and every
/// level `h` in `0..=18`:
///
/// ```text
/// occupied[h] == true   <=>   ((n >> h) & 1) == 1
/// and when occupied, levels[h] is the root of the LAST COMPLETE level-h subtree.
/// ```
///
/// Level 18 exists so the final append has a destination and the full tree has a
/// root; it is occupied only when the tree is full.
///
/// NO CONSTRUCTION DOORS. `new()` takes nothing. There is no depth argument, no
/// injectable empty table, no injectable node hash, no root setter, no level setter,
/// no occupancy setter, no index setter, no alternate-depth entry point and no
/// second capacity constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Psr1V1Frontier {
    levels: [[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
    occupied: [bool; PSR1_V1_EMPTY_TABLE_LEN],
    next_append_index: u32,
    history: Psr1V1AppendHistory,
    /// The empty chain this instance DERIVED at construction, from the recurrence.
    ///
    /// A per-instance cache of a normative recurrence — not a stored authority and
    /// not injectable: the constructor accepts no table and there is no setter. It
    /// lives here so `root()` performs its exact 18 evaluations instead of
    /// re-deriving the chain, and the invariant of §5.5 is explicitly agnostic about
    /// memoization.
    empty_table: [[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
}

impl Psr1V1Frontier {
    /// A fresh, empty tree. TAKES NOTHING.
    pub(crate) fn new() -> Result<Self, Psr1FrontierError> {
        Ok(Psr1V1Frontier {
            levels: [[0u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
            occupied: [false; PSR1_V1_EMPTY_TABLE_LEN],
            next_append_index: 0,
            history: Psr1V1AppendHistory::new(),
            empty_table: psr1_v1_empty_table()?,
        })
    }

    /// Successful appends so far. Equals the leaf count. Range `0 ..= 262144`.
    pub(crate) fn next_append_index(&self) -> u32 {
        self.next_append_index
    }

    /// Identical to `next_append_index`: one position per successful append.
    pub(crate) fn leaf_count(&self) -> u32 {
        self.next_append_index
    }

    /// The 19 levels with their occupancy, for invariant checking.
    ///
    /// An OBSERVATION door, not a setter: the caller receives copies, and the level
    /// values stay independently observable so the history can never be compared in
    /// their place.
    pub(crate) fn frontier_levels(
        &self,
    ) -> ([[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN], [bool; PSR1_V1_EMPTY_TABLE_LEN]) {
        (self.levels, self.occupied)
    }

    /// Read-only access to the ONE history, for the boundary harness and witnesses.
    pub(crate) fn history(&self) -> &Psr1V1AppendHistory {
        &self.history
    }

    /// The empty chain this instance derived. A copy; there is no setter.
    pub(crate) fn empty_table(&self) -> [[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN] {
        self.empty_table
    }

    /// The root, DERIVED on demand — never stored by `append`.
    ///
    /// Exactly `PSR1_V1_TREE_DEPTH` evaluations when the tree is not full, and
    /// exactly ZERO when it is: a full tree's root is the level-18 value the final
    /// carry landed on, and folding empty siblings over it would be both wrong and a
    /// nineteenth level.
    pub(crate) fn root(&self) -> Result<[u8; 32], Psr1FrontierError> {
        if self.next_append_index == PSR1_V1_TREE_CAPACITY {
            return Ok(self.levels[PSR1_V1_TREE_DEPTH]);
        }

        let mut cur = self.empty_table[0];
        for h in 0..PSR1_V1_TREE_DEPTH {
            cur = if self.occupied[h] {
                h_node(&self.levels[h], &cur)?
            } else {
                h_node(&cur, &self.empty_table[h])?
            };
        }
        Ok(cur)
    }

    /// Append one commitment; return the position it was assigned.
    ///
    /// ADMISSION, both checks BEFORE any mutation, in the pinned order:
    ///   A1 canonical Fr  else `NonCanonicalLeaf`;  A2 capacity  else `TreeFull`.
    ///
    /// A refused append mutates NOTHING — not a level, not an occupancy flag, not
    /// the index, and not one byte of history. B06 imposes no other admission rule:
    /// duplicate values are ordinary and `EMPTY[0]` is not specially refused.
    pub(crate) fn append(&mut self, leaf: &[u8; 32]) -> Result<u32, Psr1FrontierError> {
        // ---- STEP A: admission, canonicality first --------------------------
        if !crate::constants::is_canonical_fr(leaf) {
            return Err(Psr1FrontierError::NonCanonicalLeaf);
        }
        if !append_index_admissible(self.next_append_index) {
            return Err(Psr1FrontierError::TreeFull);
        }

        // ---- STEP B: the position this call owns ----------------------------
        let assigned_index = self.next_append_index;

        // ---- STEP C: the carry chain ----------------------------------------
        // The loop runs over the TRAILING ONES of the assigned index: exactly the
        // levels holding a complete subtree that this leaf closes into a larger one.
        // Each carried level is cleared as it is consumed. Admission has already
        // succeeded and the loop is total, so it can never partially commit.
        let mut cur = *leaf;
        let mut h: usize = 0;
        while (assigned_index >> h) & 1 == 1 {
            cur = h_node(&self.levels[h], &cur)?;
            self.occupied[h] = false;
            self.levels[h] = [0u8; 32];
            h += 1;
        }
        self.levels[h] = cur;
        self.occupied[h] = true;

        // ---- STEP D: the index, and the ONE history push ---------------------
        self.next_append_index = assigned_index + 1;
        self.history.record(*leaf);

        // ---- STEP E ----------------------------------------------------------
        Ok(assigned_index)
    }

    /// The witness for a position this tree holds. INDEX-BOUND, always.
    ///
    /// There is NO door that takes a commitment VALUE and answers with a witness, an
    /// index, or a list of indices. Duplicate values are permitted and membership is
    /// position-specific, so a by-value door would silently pick one of several
    /// equally valid positions; the caller already holds the index, because `append`
    /// returns it.
    ///
    /// A PURE read. No level, occupancy flag, index, root or history entry is
    /// mutated, and repeated calls in any order return identical results. Every
    /// sibling is derived HERE, from this producer's OWN retained history and its own
    /// kernel, plus its own empty table for subtrees that do not exist yet. No
    /// fixture, no TypeScript value, no other producer's result and no expected path
    /// is read. This is the SAME AND ONLY reader for every state, however built.
    pub(crate) fn membership_witness(
        &self,
        leaf_index: u32,
    ) -> Result<Psr1V1MembershipWitness, Psr1FrontierError> {
        if leaf_index >= PSR1_V1_TREE_CAPACITY || leaf_index >= self.next_append_index {
            return Err(Psr1FrontierError::IndexOutOfRange);
        }

        let mut siblings = [[0u8; 32]; PSR1_V1_TREE_DEPTH];
        let mut bits = [0u8; PSR1_V1_TREE_DEPTH];
        for h in 0..PSR1_V1_TREE_DEPTH {
            bits[h] = ((leaf_index >> h) & 1) as u8;
            let sibling_start = ((leaf_index >> h) ^ 1) << h;
            siblings[h] = self.subtree_root(sibling_start as usize, h)?;
        }

        Ok(Psr1V1MembershipWitness {
            leaf_index,
            siblings,
            bits,
            root: self.root()?,
        })
    }

    /// The root of the complete level-`level` subtree beginning at `start`.
    ///
    /// Three cases, in order:
    ///   1. the range begins beyond every appended leaf   -> the empty-chain entry;
    ///   2. the range is fully populated by ONE repeated value -> the doubling chain;
    ///   3. otherwise                                     -> split and recurse.
    ///
    /// Case 2 is a pure evaluation shortcut, never a second representation: it reads
    /// the same `history.appended`, and returns exactly what case 3 returns for the
    /// same range. Comparing 32-byte values is cheap while hashing a 2^17-leaf range
    /// is 131071 permutations, which is what makes the capacity boundary reachable.
    fn subtree_root(&self, start: usize, level: usize) -> Result<[u8; 32], Psr1FrontierError> {
        let held = self.history.len();
        if start >= held {
            return Ok(self.empty_table[level]);
        }

        let size: usize = 1usize << level;
        if start + size <= held {
            let first = self.history.appended[start];
            if self.history.appended[start..start + size]
                .iter()
                .all(|v| *v == first)
            {
                return self.uniform_subtree_root(&first, level);
            }
        }

        if level == 0 {
            return Ok(self.history.appended[start]);
        }

        let half = size >> 1;
        let left = self.subtree_root(start, level - 1)?;
        let right = self.subtree_root(start + half, level - 1)?;
        h_node(&left, &right)
    }

    /// The root of a complete level-`level` subtree whose every leaf is `value`.
    fn uniform_subtree_root(
        &self,
        value: &[u8; 32],
        level: usize,
    ) -> Result<[u8; 32], Psr1FrontierError> {
        let mut cur = *value;
        for _ in 0..level {
            cur = h_node(&cur, &cur)?;
        }
        Ok(cur)
    }
}

// ===========================================================================
// THE TEST-ONLY REACHABLE-STATE DOOR
//
// `#[cfg(test)]` in its entirety, so it is GENUINELY ABSENT from every non-test
// build and from any program binary. It exists so the REAL append core can be run
// at the capacity boundary without 262142 actual appends, which no reference engine
// could evaluate in reasonable time.
//
// "RepeatedLeafPrefix" names the door's INPUT SHAPE — a prefix of `n` copies of one
// leaf. It is NOT a history representation, NOT a type, NOT a stored field and NOT a
// second interpretation of history. The state it produces uses the ordinary history
// exclusively, and `membership_witness` serves it through the SAME unchanged reader.
// ===========================================================================

/// Construct the state that `n` ordinary successful appends of `leaf` would leave.
///
/// IT TAKES exactly `(leaf, n)`. It DERIVES the level values by doubling and the
/// occupancy from the frontier bit rule ITSELF. It accepts no caller-supplied level
/// value, occupancy flag, root, index or witness, so AN INCOHERENT STATE IS NOT
/// EXPRESSIBLE — there is no parameter through which to fabricate one.
///
/// IT REFUSES `n > 262144` and a non-canonical leaf.
/// IT IS NOT a setter: it returns a FRESH tree and can mutate no existing one.
/// IT IS NOT an alternate depth: `d` stays 18 and the empty table stays the PSR one.
/// IT IS NOT an alternate append: `append`, `root`, `membership_witness` and the
/// capacity predicate on the result are the ACTUAL implementations, unchanged.
///
/// WHY THE CONSTRUCTED STATE IS THE REACHABLE STATE, for GENERAL `n`:
///   * FRONTIER — a tree of `n` copies of `leaf` has, at every level `h`, complete
///     subtrees whose root is `S[h]` by the doubling recurrence; the frontier bit
///     rule then fixes which levels are defined and what each holds. A proof for
///     arbitrary `n`, not a sample.
///   * HISTORY — the reachable history after `n` successful appends of `leaf` is
///     exactly `n` copies of `leaf`, by the recording rule of one push per success.
///     The door writes exactly that, directly: no append executes and nothing is
///     hashed, so the append call counts stay uncontaminated.
#[cfg(test)]
pub(crate) fn test_only_frontier_from_repeated_leaf_prefix(
    leaf: &[u8; 32],
    n: u32,
) -> Result<Psr1V1Frontier, Psr1FrontierError> {
    if !crate::constants::is_canonical_fr(leaf) {
        return Err(Psr1FrontierError::NonCanonicalLeaf);
    }
    if n > PSR1_V1_TREE_CAPACITY {
        return Err(Psr1FrontierError::IndexOutOfRange);
    }

    let mut tree = Psr1V1Frontier::new()?;

    // Complete level-h subtree roots of a range holding only `leaf`, by doubling.
    // 18 evaluations regardless of n.
    let mut doubled = [[0u8; 32]; PSR1_V1_EMPTY_TABLE_LEN];
    doubled[0] = *leaf;
    for h in 0..PSR1_V1_EMPTY_TABLE_LEN - 1 {
        doubled[h + 1] = h_node(&doubled[h], &doubled[h])?;
    }

    for h in 0..PSR1_V1_EMPTY_TABLE_LEN {
        let defined = (n >> h) & 1 == 1;
        tree.occupied[h] = defined;
        tree.levels[h] = if defined { doubled[h] } else { [0u8; 32] };
    }
    tree.next_append_index = n;

    // The ORDINARY history — the one and only representation. `n` copies of the
    // caller's OWN submitted prefix leaf, written directly.
    tree.history.appended = vec![*leaf; n as usize];

    Ok(tree)
}

// ===========================================================================
// TEST-ONLY PARITY TRANSPORT
//
// Everything below is `#[cfg(test)]`. INPUTS IN, ACTUAL RESULTS OUT: the envelope
// carries leaf values, indices and counts and NOTHING ELSE. No expected root, no
// expected sibling array, no expected carry count and no expected refusal ever
// enters this process.
// ===========================================================================

#[cfg(test)]
pub(crate) mod parity_transport {
    use super::*;

    pub(crate) const CARRIER: &str = "PSR1_TREE_CASES_V1";
    pub(crate) const BEGIN_SENTINEL: &str = "<<<PSR1_TREE_V1_BEGIN>>>";
    pub(crate) const END_SENTINEL: &str = "<<<PSR1_TREE_V1_END>>>";

    pub(crate) const MAX_ENVELOPE_BYTES: usize = 262_144;
    pub(crate) const MAX_CASES: usize = 256;

    fn to_hex64(b: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for byte in b.iter() {
            s.push_str(&format!("{:02x}", byte));
        }
        s
    }

    fn from_hex64(s: &str) -> Option<[u8; 32]> {
        if s.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            let byte = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
            out[i] = byte;
        }
        Some(out)
    }

    fn parse_leaves(field: &str) -> Option<Vec<[u8; 32]>> {
        if field.is_empty() {
            return Some(Vec::new());
        }
        field.split(',').map(from_hex64).collect()
    }

    fn cause_code(e: &Psr1FrontierError) -> String {
        match e {
            Psr1FrontierError::NonCanonicalLeaf => "NonCanonicalLeaf".to_string(),
            Psr1FrontierError::TreeFull => "TreeFull".to_string(),
            Psr1FrontierError::IndexOutOfRange => "IndexOutOfRange".to_string(),
            Psr1FrontierError::WitnessLengthNotD { got } => {
                format!("WitnessLengthNotD/{}", got)
            }
            Psr1FrontierError::HFold(_) => "HFold".to_string(),
        }
    }

    /// The 19-character occupancy string, level 0 leftmost.
    fn occupancy_string(occ: &[bool; PSR1_V1_EMPTY_TABLE_LEN]) -> String {
        occ.iter().map(|b| if *b { '1' } else { '0' }).collect()
    }

    /// The DEFINED level values only, level order, comma separated.
    fn defined_levels_string(
        levels: &[[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN],
        occ: &[bool; PSR1_V1_EMPTY_TABLE_LEN],
    ) -> String {
        let mut parts: Vec<String> = Vec::new();
        for h in 0..PSR1_V1_EMPTY_TABLE_LEN {
            if occ[h] {
                parts.push(to_hex64(&levels[h]));
            }
        }
        parts.join(",")
    }

    /// EVERY slot's raw storage, level order, occupied or not.
    ///
    /// Unoccupied slots are semantically UNDEFINED, so this is not protocol state; it
    /// is the evidence that a refused append mutated no byte of the array, including
    /// the slots whose contents the invariant does not constrain.
    fn raw_levels_string(levels: &[[u8; 32]; PSR1_V1_EMPTY_TABLE_LEN]) -> String {
        levels
            .iter()
            .map(to_hex64)
            .collect::<Vec<String>>()
            .join(",")
    }

    /// The ACTUAL retained history, losslessly run-length encoded.
    ///
    /// `count*valuehex` segments in position order. This is a TRANSPORT ENCODING of
    /// the one history representation — the same kind of thing hex is for a level
    /// value — and NOT a second stored representation: it is derived on demand from
    /// `history.appended`, nothing holds it, and no reader consults it.
    ///
    /// It is LOSSLESS. An EXTRA entry, a MISSING entry, or a CHANGED entry at any
    /// position each change this string, which is exactly why the length alone is not
    /// emitted in its place.
    fn history_rle(history: &Psr1V1AppendHistory) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut i: usize = 0;
        while i < history.len() {
            let value = match history.leaf_at(i) {
                Some(v) => v,
                None => break,
            };
            let mut run: usize = 1;
            while i + run < history.len() && history.leaf_at(i + run) == Some(value) {
                run += 1;
            }
            parts.push(format!("{}*{}", run, to_hex64(&value)));
            i += run;
        }
        parts.join(",")
    }

    /// The cross-producer SEMANTIC state, as keyed fields.
    ///
    /// Keyed rather than positional so a field can be added without silently
    /// re-indexing every comparison on the other side of the boundary.
    fn state_fields(tree: &Psr1V1Frontier) -> Result<String, Psr1FrontierError> {
        let (levels, occ) = tree.frontier_levels();
        Ok(format!(
            "idx={}|occ={}|lvl={}|root={}|hlen={}|hrle={}",
            tree.next_append_index(),
            occupancy_string(&occ),
            defined_levels_string(&levels, &occ),
            to_hex64(&tree.root()?),
            tree.history().len(),
            history_rle(tree.history())
        ))
    }

    /// The WHOLE-STATE snapshot used for within-producer atomicity.
    ///
    /// The semantic state plus the raw storage of every slot. A refusal that mutated
    /// an unoccupied slot, or that pushed a history entry, changes this string.
    fn full_snapshot(tree: &Psr1V1Frontier) -> Result<String, Psr1FrontierError> {
        let (levels, _occ) = tree.frontier_levels();
        Ok(format!(
            "{}|raw={}",
            state_fields(tree)?,
            raw_levels_string(&levels)
        ))
    }

    /// Evaluate one case. Every value emitted is this process's OWN result.
    pub(crate) fn evaluate_case(line: &str) -> String {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 2 {
            return "ERR|MALFORMED".to_string();
        }
        let op = f[1];

        match op {
            // The 19 empty-chain entries, derived here.
            "EMPTY" => match psr1_v1_empty_table() {
                Ok(t) => {
                    let entries: Vec<String> = t.iter().map(to_hex64).collect();
                    format!("OK|table={}", entries.join(","))
                }
                Err(e) => format!("ERR|{}", cause_code(&e)),
            },

            // Build by ORDINARY appends; emit the whole state plus call counts.
            "TREE" => {
                let leaves = match f.get(2).and_then(|s| parse_leaves(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let mut tree = match Psr1V1Frontier::new() {
                    Ok(t) => t,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                reset_h_node_calls();
                let mut indices: Vec<String> = Vec::new();
                for leaf in &leaves {
                    match tree.append(leaf) {
                        Ok(i) => indices.push(i.to_string()),
                        Err(e) => return format!("ERR|{}", cause_code(&e)),
                    }
                }
                let append_calls = h_node_calls();
                reset_h_node_calls();
                let state = match state_fields(&tree) {
                    Ok(s) => s,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                let root_calls = h_node_calls();
                format!(
                    "OK|{}|indices={}|acalls={}|rcalls={}",
                    state,
                    indices.join(","),
                    append_calls,
                    root_calls
                )
            }

            // A witness over an append-built tree.
            "WIT" => {
                let leaves = match f.get(2).and_then(|s| parse_leaves(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let index: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(i) => i,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let mut tree = match Psr1V1Frontier::new() {
                    Ok(t) => t,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                for leaf in &leaves {
                    if let Err(e) = tree.append(leaf) {
                        return format!("ERR|{}", cause_code(&e));
                    }
                }
                match tree.membership_witness(index) {
                    Ok(w) => {
                        let sibs: Vec<String> = w.siblings.iter().map(to_hex64).collect();
                        let bits: String =
                            w.bits.iter().map(|b| if *b == 1 { '1' } else { '0' }).collect();
                        format!(
                            "OK|sibs={}|bits={}|root={}",
                            sibs.join(","),
                            bits,
                            to_hex64(&w.root)
                        )
                    }
                    Err(e) => format!("ERR|{}", cause_code(&e)),
                }
            },

            // The derived repeated-leaf-prefix state, before any append.
            "DOOR" => {
                let leaf = match f.get(2).and_then(|s| from_hex64(s)) {
                    Some(l) => l,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let n: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                match test_only_frontier_from_repeated_leaf_prefix(&leaf, n) {
                    Ok(tree) => match state_fields(&tree) {
                        Ok(s) => format!("OK|{}", s),
                        Err(e) => format!("ERR|{}", cause_code(&e)),
                    },
                    Err(e) => format!("ERR|{}", cause_code(&e)),
                }
            }

            // The §9.2 capacity-boundary scenario, run on the ACTUAL append core.
            "BND" => {
                let c = match f.get(2).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let n: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let la = match f.get(4).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let lb = match f.get(5).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let lc = match f.get(6).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                match boundary_scenario(&c, n, &la, &lb, &lc) {
                    Ok(s) => format!("OK|{}", s),
                    Err(e) => format!("ERR|{}", cause_code(&e)),
                }
            }

            // A witness taken on the boundary state, through the SAME reader.
            "BNDWIT" => {
                let c = match f.get(2).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let n: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let la = match f.get(4).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let lb = match f.get(5).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let index: u32 = match f.get(6).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let mut tree = match test_only_frontier_from_repeated_leaf_prefix(&c, n) {
                    Ok(t) => t,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                if let Err(e) = tree.append(&la) {
                    return format!("ERR|{}", cause_code(&e));
                }
                if let Err(e) = tree.append(&lb) {
                    return format!("ERR|{}", cause_code(&e));
                }
                match tree.membership_witness(index) {
                    Ok(w) => {
                        let sibs: Vec<String> = w.siblings.iter().map(to_hex64).collect();
                        let bits: String =
                            w.bits.iter().map(|b| if *b == 1 { '1' } else { '0' }).collect();
                        format!(
                            "OK|sibs={}|bits={}|root={}",
                            sibs.join(","),
                            bits,
                            to_hex64(&w.root)
                        )
                    }
                    Err(e) => format!("ERR|{}", cause_code(&e)),
                }
            }

            // The capacity predicate at an exact numeral.
            "ADM" => match f.get(2).and_then(|s| s.parse::<u32>().ok()) {
                Some(n) => format!(
                    "OK|admissible={}",
                    if append_index_admissible(n) { 1 } else { 0 }
                ),
                None => "ERR|MALFORMED".to_string(),
            },

            // Reconstruction from SEMANTIC INPUTS ONLY.
            //
            // The request carries the append sequence, the index and the NAME of a
            // direction probe. It carries NO path: this process builds its own tree,
            // derives its OWN witness through its own reader, applies the named
            // mutation to its own path, and reports what its own reconstruction
            // produced and whether that matched its own root. No sibling array, no
            // expected root and no expected verdict crosses the boundary.
            "RECONP" => {
                let leaves = match f.get(2).and_then(|s| parse_leaves(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let index: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let probe = match f.get(4) {
                    Some(v) => *v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                match reconstruction_probe(&leaves, index, probe) {
                    Ok(s) => s,
                    Err(e) => format!("ERR|{}", cause_code(&e)),
                }
            }

            // Verification through the REAL verifier, against an accepted root this
            // process derives ITSELF from its own honest reconstruction.
            //
            // `atlevel` in 0..=17 selects the intermediate value after that many folds;
            // 18 selects the honest final root. The request supplies only the level
            // NUMBER, never a value, so an early-accepting verifier cannot be hidden by
            // the caller handing over a root that happens to match.
            "VERIFY" => {
                let leaves = match f.get(2).and_then(|s| parse_leaves(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let index: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let at_level: usize = match f.get(4).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                match verification_probe(&leaves, index, at_level) {
                    Ok(s) => s,
                    Err(e) => format!("ERR|{}", cause_code(&e)),
                }
            }

            // An append that is expected to refuse; the state after it is emitted so
            // failure atomicity is checkable across the process boundary.
            "REFUSE" => {
                let leaves = match f.get(2).and_then(|s| parse_leaves(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let bad = match f.get(3).and_then(|s| from_hex64(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let mut tree = match Psr1V1Frontier::new() {
                    Ok(t) => t,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                for leaf in &leaves {
                    if let Err(e) = tree.append(leaf) {
                        return format!("ERR|{}", cause_code(&e));
                    }
                }
                // The WHOLE state before and after, raw slots and actual history
                // included, so a refusal that pushed an entry or touched an
                // unoccupied slot is visible across the boundary.
                let before = match full_snapshot(&tree) {
                    Ok(s) => s,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                let cause = match tree.append(&bad) {
                    Ok(i) => format!("ACCEPTED/{}", i),
                    Err(e) => cause_code(&e),
                };
                let after = match full_snapshot(&tree) {
                    Ok(s) => s,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                format!(
                    "OK|cause={}|{}|atomic={}",
                    cause,
                    before,
                    if before == after { "UNCHANGED" } else { "MUTATED" }
                )
            }

            // A witness request expected to refuse with IndexOutOfRange.
            "WITFAIL" => {
                let leaves = match f.get(2).and_then(|s| parse_leaves(s)) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let index: u32 = match f.get(3).and_then(|s| s.parse().ok()) {
                    Some(v) => v,
                    None => return "ERR|MALFORMED".to_string(),
                };
                let mut tree = match Psr1V1Frontier::new() {
                    Ok(t) => t,
                    Err(e) => return format!("ERR|{}", cause_code(&e)),
                };
                for leaf in &leaves {
                    if let Err(e) = tree.append(leaf) {
                        return format!("ERR|{}", cause_code(&e));
                    }
                }
                match tree.membership_witness(index) {
                    Ok(_) => "OK|cause=ACCEPTED".to_string(),
                    Err(e) => format!("OK|cause={}", cause_code(&e)),
                }
            }

            // The frozen shape numerals, as this crate declares them.
            "SHAPE" => format!(
                "OK|depth={}|capacity={}|tablelen={}",
                PSR1_V1_TREE_DEPTH, PSR1_V1_TREE_CAPACITY, PSR1_V1_EMPTY_TABLE_LEN
            ),

            _ => "ERR|UNKNOWN_OP".to_string(),
        }
    }

    /// Build the tree, derive our OWN witness, apply a NAMED direction probe.
    ///
    /// Returns `root=<value>|matches=<0|1>` where `matches` says whether OUR
    /// reconstruction reached OUR OWN root. A conforming implementation matches only
    /// for the honest probe.
    fn reconstruction_probe(
        leaves: &[[u8; 32]],
        index: u32,
        probe: &str,
    ) -> Result<String, Psr1FrontierError> {
        let mut tree = Psr1V1Frontier::new()?;
        for leaf in leaves {
            tree.append(leaf)?;
        }
        let root = tree.root()?;
        let leaf = match tree.history().leaf_at(index as usize) {
            Some(v) => v,
            None => return Err(Psr1FrontierError::IndexOutOfRange),
        };
        // OUR witness, from OUR reader. Nothing here came from another producer.
        let witness = tree.membership_witness(index)?;
        let own: Vec<[u8; 32]> = witness.siblings.to_vec();

        match probe {
            // The conforming path, through the real reconstruction door.
            "NONE" => {
                let got = reconstruct_root(&leaf, index, &own)?;
                Ok(format!(
                    "OK|root={}|matches={}",
                    to_hex64(&got),
                    if got == root { 1 } else { 0 }
                ))
            }
            // Root-to-leaf sibling order instead of leaf-to-root.
            "REVERSE" => {
                let mut reversed = own.clone();
                reversed.reverse();
                let got = reconstruct_root(&leaf, index, &reversed)?;
                Ok(format!(
                    "OK|root={}|matches={}",
                    to_hex64(&got),
                    if got == root { 1 } else { 0 }
                ))
            }
            // A wrong index against our own path.
            "WRONGINDEX" => {
                let other = if index == 0 { 1 } else { index - 1 };
                if other >= tree.leaf_count() {
                    return Err(Psr1FrontierError::IndexOutOfRange);
                }
                let got = reconstruct_root(&leaf, other, &own)?;
                Ok(format!(
                    "OK|root={}|matches={}",
                    to_hex64(&got),
                    if got == root { 1 } else { 0 }
                ))
            }
            // The two forbidden lengths must REFUSE, never pad and never truncate.
            "SHORT" => match reconstruct_root(&leaf, index, &own[..own.len() - 1]) {
                Ok(_) => Ok("OK|root=ACCEPTED|matches=1".to_string()),
                Err(e) => Ok(format!("OK|refused={}", cause_code(&e))),
            },
            "LONG" => {
                let mut longer = own.clone();
                longer.push(own[own.len() - 1]);
                match reconstruct_root(&leaf, index, &longer) {
                    Ok(_) => Ok("OK|root=ACCEPTED|matches=1".to_string()),
                    Err(e) => Ok(format!("OK|refused={}", cause_code(&e))),
                }
            }
            // Non-conforming folds, evaluated locally BECAUSE the real door refuses to
            // express them: the door derives its digits from the index, so an inverted
            // or MSB-first interpretation has no parameter to travel through. These
            // exist only to show they do NOT reach the root.
            "INVERTBITS" => {
                let mut cur = leaf;
                for (h, sibling) in own.iter().enumerate() {
                    let bit = (index >> h) & 1;
                    cur = if bit == 0 {
                        h_node(sibling, &cur)?
                    } else {
                        h_node(&cur, sibling)?
                    };
                }
                Ok(format!(
                    "OK|root={}|matches={}",
                    to_hex64(&cur),
                    if cur == root { 1 } else { 0 }
                ))
            }
            "MSBFIRST" => {
                let mut cur = leaf;
                for (h, sibling) in own.iter().enumerate() {
                    let bit = (index >> (PSR1_V1_TREE_DEPTH - 1 - h)) & 1;
                    cur = if bit == 0 {
                        h_node(&cur, sibling)?
                    } else {
                        h_node(sibling, &cur)?
                    };
                }
                Ok(format!(
                    "OK|root={}|matches={}",
                    to_hex64(&cur),
                    if cur == root { 1 } else { 0 }
                ))
            }
            _ => Ok("ERR|UNKNOWN_PROBE".to_string()),
        }
    }

    /// Exercise the REAL verifier against an accepted root we derive ourselves.
    ///
    /// `at_level < 18` walks our own honest fold that many steps and offers the
    /// INTERMEDIATE value as the accepted root; a conforming verifier refuses it.
    /// `at_level == 18` offers the honest final root, which must be accepted. The
    /// evaluation count is reported so an early-exiting verifier is visible too.
    fn verification_probe(
        leaves: &[[u8; 32]],
        index: u32,
        at_level: usize,
    ) -> Result<String, Psr1FrontierError> {
        let mut tree = Psr1V1Frontier::new()?;
        for leaf in leaves {
            tree.append(leaf)?;
        }
        let leaf = match tree.history().leaf_at(index as usize) {
            Some(v) => v,
            None => return Err(Psr1FrontierError::IndexOutOfRange),
        };
        let witness = tree.membership_witness(index)?;
        let own: Vec<[u8; 32]> = witness.siblings.to_vec();

        // Our own fold, step by step, so we can name an intermediate ourselves.
        let mut cur = leaf;
        let mut offered = tree.root()?;
        if at_level == 0 {
            offered = leaf;
        }
        for (h, sibling) in own.iter().enumerate() {
            let bit = (index >> h) & 1;
            cur = if bit == 0 {
                h_node(&cur, sibling)?
            } else {
                h_node(sibling, &cur)?
            };
            if h + 1 == at_level {
                offered = cur;
            }
        }

        reset_h_node_calls();
        let accepted = verify_membership(&leaf, index, &own, &offered)?;
        let calls = h_node_calls();
        Ok(format!(
            "OK|accepted={}|calls={}|offeredisroot={}",
            if accepted { 1 } else { 0 },
            calls,
            if offered == tree.root()? { 1 } else { 0 }
        ))
    }

    /// The three coherent boundary states and the repeatable full-tree refusal.
    ///
    /// Every value returned is produced HERE by the ACTUAL append core. The caller
    /// supplies `(C, n, L_a, L_b, L_c)` and nothing else.
    fn boundary_scenario(
        c: &[u8; 32],
        n: u32,
        la: &[u8; 32],
        lb: &[u8; 32],
        lc: &[u8; 32],
    ) -> Result<String, Psr1FrontierError> {
        let mut tree = test_only_frontier_from_repeated_leaf_prefix(c, n)?;
        let start = state_fields(&tree)?;

        // Every prefix entry is the submitted leaf, CHECKED rather than assumed, over
        // the actual retained history.
        let prefix_uniform =
            (0..tree.history().len()).all(|i| tree.history().leaf_at(i) == Some(*c));

        reset_h_node_calls();
        let index_a = tree.append(la)?;
        let carries_a = h_node_calls();
        let after_a = state_fields(&tree)?;

        reset_h_node_calls();
        let index_b = tree.append(lb)?;
        let carries_b = h_node_calls();
        let (levels_full, _occ_full) = tree.frontier_levels();
        reset_h_node_calls();
        // This call is made for its COUNT, which must be zero on a full tree; the
        // root VALUE is reported by the state block below, from its own call.
        let _ = tree.root()?;
        let full_root_calls = h_node_calls();
        let after_b = state_fields(&tree)?;
        // The WHOLE-STATE reference for the three atomicity comparisons below.
        let full_before_refusals = full_snapshot(&tree)?;
        let level_18 = to_hex64(&levels_full[PSR1_V1_TREE_DEPTH]);

        // Two refusals on the full tree, each followed by a WHOLE-STATE snapshot.
        let refuse_1 = match tree.append(lc) {
            Ok(i) => format!("ACCEPTED/{}", i),
            Err(e) => cause_code(&e),
        };
        let snapshot_1 = full_snapshot(&tree)?;
        let refuse_2 = match tree.append(lc) {
            Ok(i) => format!("ACCEPTED/{}", i),
            Err(e) => cause_code(&e),
        };
        let snapshot_2 = full_snapshot(&tree)?;

        // A non-canonical leaf on the SAME full state must still name canonicality,
        // proving the pinned order where both conditions genuinely hold at once.
        let non_canonical = crate::constants::BN254_FR_MODULUS;
        let both_violated = match tree.append(&non_canonical) {
            Ok(i) => format!("ACCEPTED/{}", i),
            Err(e) => cause_code(&e),
        };
        let snapshot_3 = full_snapshot(&tree)?;

        // The history tail, read back from the ONE representation.
        let held = tree.history().len();
        let tail_a = if held >= 2 {
            tree.history()
                .leaf_at(held - 2)
                .map(|v| to_hex64(&v))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let tail_b = if held >= 1 {
            tree.history()
                .leaf_at(held - 1)
                .map(|v| to_hex64(&v))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let lc_absent = (0..held).all(|i| tree.history().leaf_at(i) != Some(*lc));

        // Keyed and phase-prefixed. The three state blocks are already keyed, so they
        // are re-emitted with a phase prefix applied to each of their keys.
        let prefixed = |phase: &str, block: &str| -> String {
            block
                .split('|')
                .map(|kv| format!("{}.{}", phase, kv))
                .collect::<Vec<String>>()
                .join("|")
        };

        Ok(format!(
            "{}|prefixuniform={}|a.index={}|a.carries={}|{}|b.index={}|b.carries={}|{}|\
             b.level18={}|b.rootcalls={}|r1.cause={}|r1.atomic={}|r2.cause={}|\
             r2.atomic={}|nc.cause={}|nc.atomic={}|tail.a={}|tail.b={}|lc={}",
            prefixed("start", &start),
            if prefix_uniform { "UNIFORM" } else { "MIXED" },
            index_a,
            carries_a,
            prefixed("a", &after_a),
            index_b,
            carries_b,
            prefixed("b", &after_b),
            level_18,
            full_root_calls,
            refuse_1,
            if snapshot_1 == full_before_refusals {
                "UNCHANGED"
            } else {
                "MUTATED"
            },
            refuse_2,
            if snapshot_2 == full_before_refusals {
                "UNCHANGED"
            } else {
                "MUTATED"
            },
            both_violated,
            if snapshot_3 == full_before_refusals {
                "UNCHANGED"
            } else {
                "MUTATED"
            },
            tail_a,
            tail_b,
            if lc_absent { "ABSENT" } else { "PRESENT" },
        ))
    }

    /// The emitter. Reads the envelope, evaluates every case, frames the results.
    #[test]
    fn emit_parity_results() {
        let raw = match std::env::var(CARRIER) {
            Err(std::env::VarError::NotPresent) => return,
            Err(std::env::VarError::NotUnicode(_)) => {
                panic!("PSR1_TREE_MALFORMED_ENVELOPE: E00_ENVELOPE_NOT_UNICODE")
            }
            Ok(s) => s,
        };

        if raw.len() > MAX_ENVELOPE_BYTES {
            panic!("PSR1_TREE_MALFORMED_ENVELOPE: E02_ENVELOPE_TOO_LARGE");
        }
        let lines: Vec<&str> = raw.split('\n').collect();
        if lines.iter().any(|l| l.is_empty()) {
            panic!("PSR1_TREE_MALFORMED_ENVELOPE: E14_EMPTY_LINE");
        }
        if lines.len() > MAX_CASES {
            panic!("PSR1_TREE_MALFORMED_ENVELOPE: E03_TOO_MANY_CASES");
        }

        // Every case is evaluated before the frame opens, so an abort emits no
        // BEGIN token at all and a partial frame can never be parsed as complete.
        let outcomes: Vec<(String, String)> = lines
            .iter()
            .map(|l| {
                let id = l.split('|').next().unwrap_or("").to_string();
                (id, evaluate_case(l))
            })
            .collect();

        println!("{}", BEGIN_SENTINEL);
        for (id, outcome) in &outcomes {
            println!("{}|{}", id, outcome);
        }
        println!("{}", END_SENTINEL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(v: u64) -> [u8; 32] {
        u64_to_be32(v)
    }

    #[test]
    fn empty_chain_satisfies_its_recurrence() {
        let table = psr1_v1_empty_table().expect("empty table");
        assert_eq!(table.len(), PSR1_V1_EMPTY_TABLE_LEN);
        for h in 0..PSR1_V1_EMPTY_TABLE_LEN - 1 {
            assert_eq!(
                table[h + 1],
                h_node(&table[h], &table[h]).expect("doubling"),
                "entry {} must be the doubling of entry {}",
                h + 1,
                h
            );
        }
        // The PSR level-0 entry is the CS-02 all-zero fold, not a note-family leaf.
        let expected_zero = h_fold(
            &u64_to_be32(TAG_PSR1_V1_LEAF_COMMIT),
            &[&[0u8; 32]; EMPTY_LEAF_ZERO_CHILDREN],
        )
        .expect("cs-02 fold");
        assert_eq!(table[0], expected_zero);
    }

    #[test]
    fn empty_tree_root_is_the_top_empty_entry() {
        let table = psr1_v1_empty_table().expect("empty table");
        let tree = Psr1V1Frontier::new().expect("tree");
        assert_eq!(tree.leaf_count(), 0);
        assert_eq!(tree.next_append_index(), 0);
        assert_eq!(tree.root().expect("root"), table[PSR1_V1_EMPTY_TABLE_LEN - 1]);
        assert_eq!(tree.history().len(), 0);
    }

    #[test]
    fn append_places_leaves_by_the_bit_rule() {
        let mut tree = Psr1V1Frontier::new().expect("tree");
        let l0 = leaf(11);
        let l1 = leaf(22);
        let l2 = leaf(33);

        assert_eq!(tree.append(&l0).expect("a0"), 0);
        let (levels, occ) = tree.frontier_levels();
        assert!(occ[0] && levels[0] == l0);
        assert!(occ.iter().skip(1).all(|o| !*o));

        assert_eq!(tree.append(&l1).expect("a1"), 1);
        let (levels, occ) = tree.frontier_levels();
        assert!(!occ[0]);
        assert!(occ[1] && levels[1] == h_node(&l0, &l1).expect("n01"));

        assert_eq!(tree.append(&l2).expect("a2"), 2);
        let (levels, occ) = tree.frontier_levels();
        assert!(occ[0] && levels[0] == l2);
        assert!(occ[1] && levels[1] == h_node(&l0, &l1).expect("n01"));
        assert!(!occ[2]);

        assert_eq!(tree.history().len(), 3);
        assert_eq!(tree.history().leaf_at(2), Some(l2));
    }

    #[test]
    fn refusals_are_distinguishable_and_atomic() {
        let mut tree = Psr1V1Frontier::new().expect("tree");
        tree.append(&leaf(7)).expect("seed");
        let before = tree.clone();

        let non_canonical = crate::constants::BN254_FR_MODULUS;
        assert_eq!(
            tree.append(&non_canonical),
            Err(Psr1FrontierError::NonCanonicalLeaf)
        );
        assert_eq!(tree, before, "a refusal records nothing");

        assert_eq!(
            tree.membership_witness(9),
            Err(Psr1FrontierError::IndexOutOfRange)
        );
        assert_eq!(
            reconstruct_root(&leaf(1), 0, &[[0u8; 32]; 17]),
            Err(Psr1FrontierError::WitnessLengthNotD { got: 17 })
        );
        assert_eq!(tree, before);
    }

    #[test]
    fn witness_reconstructs_the_current_root() {
        let mut tree = Psr1V1Frontier::new().expect("tree");
        for v in 1..=5u64 {
            tree.append(&leaf(v * 101)).expect("append");
        }
        let root = tree.root().expect("root");
        for i in 0..5u32 {
            let w = tree.membership_witness(i).expect("witness");
            assert_eq!(w.siblings.len(), PSR1_V1_TREE_DEPTH);
            assert_eq!(w.bits.len(), PSR1_V1_TREE_DEPTH);
            assert_eq!(w.root, root);
            let leaf_i = tree.history().leaf_at(i as usize).expect("leaf");
            assert_eq!(
                reconstruct_root(&leaf_i, i, &w.siblings).expect("reconstruct"),
                root
            );
        }
    }

    #[test]
    fn the_test_door_agrees_with_ordinary_appends() {
        let c = leaf(0x5150);
        for n in [0u32, 1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 32, 63, 64] {
            let door = test_only_frontier_from_repeated_leaf_prefix(&c, n).expect("door");
            let mut walked = Psr1V1Frontier::new().expect("tree");
            for _ in 0..n {
                walked.append(&c).expect("append");
            }
            assert_eq!(door.frontier_levels(), walked.frontier_levels(), "n={}", n);
            assert_eq!(door.next_append_index(), walked.next_append_index());
            assert_eq!(door.root().expect("d"), walked.root().expect("w"), "n={}", n);
            assert_eq!(door.history().len(), walked.history().len());
            for i in 0..n as usize {
                assert_eq!(door.history().leaf_at(i), walked.history().leaf_at(i));
            }
        }
    }

    #[test]
    fn the_capacity_boundary_runs_on_the_real_core() {
        let c = leaf(0xC0FFEE);
        let la = leaf(0xAAAA);
        let lb = leaf(0xBBBB);
        let lc = leaf(0xCCCC);

        let mut tree =
            test_only_frontier_from_repeated_leaf_prefix(&c, PSR1_V1_TREE_CAPACITY - 2)
                .expect("door");
        assert_eq!(tree.next_append_index(), 262_142);
        assert_eq!(tree.history().len(), 262_142);

        reset_h_node_calls();
        assert_eq!(tree.append(&la).expect("append a"), 262_142);
        assert_eq!(h_node_calls(), 0, "trailing ones of 262142 is 0");

        reset_h_node_calls();
        assert_eq!(tree.append(&lb).expect("append b"), 262_143);
        assert_eq!(h_node_calls(), 18, "trailing ones of 262143 is 18");

        let (levels, occ) = tree.frontier_levels();
        assert!(occ[PSR1_V1_TREE_DEPTH], "the final carry lands at level 18");
        assert!(occ.iter().take(PSR1_V1_TREE_DEPTH).all(|o| !*o));

        reset_h_node_calls();
        let full_root = tree.root().expect("full root");
        assert_eq!(h_node_calls(), 0, "a full root is the zero-hash branch");
        assert_eq!(full_root, levels[PSR1_V1_TREE_DEPTH]);

        let before = tree.clone();
        assert_eq!(tree.append(&lc), Err(Psr1FrontierError::TreeFull));
        assert_eq!(tree, before, "a refused append records nothing");
        assert_eq!(tree.append(&lc), Err(Psr1FrontierError::TreeFull));
        assert_eq!(tree, before, "the refusal is repeatable");

        // Canonicality precedes capacity, proven where both genuinely hold.
        assert_eq!(
            tree.append(&crate::constants::BN254_FR_MODULUS),
            Err(Psr1FrontierError::NonCanonicalLeaf)
        );
        assert_eq!(tree, before);

        assert_eq!(tree.history().len(), 262_144);
        assert_eq!(tree.history().leaf_at(262_142), Some(la));
        assert_eq!(tree.history().leaf_at(262_143), Some(lb));
    }

    #[test]
    fn role_tags_come_from_the_registries_and_carry_the_frozen_values() {
        // The bindings this module hashes through are the registry's own, so a drift
        // in either registry is a compile-time or value-level failure here rather
        // than a silent divergence between two declaration sites.
        assert_eq!(TAG_NODE, 3, "TAG_NODE is the shared note-family node role");
        assert_eq!(TAG_NODE, crate::domain_tags::TAG_NODE);
        assert_eq!(
            TAG_PSR1_V1_LEAF_COMMIT, 10,
            "TAG_PSR1_V1_LEAF_COMMIT is CS-02"
        );
        assert_eq!(
            TAG_PSR1_V1_LEAF_COMMIT,
            crate::psr1_identity::TAG_PSR1_V1_LEAF_COMMIT
        );

        // And the hashing actually reaches them: the level-0 entry equals the CS-02
        // all-zero fold taken through the registry binding directly.
        let table = psr1_v1_empty_table().expect("empty table");
        let direct = h_fold(
            &u64_to_be32(crate::psr1_identity::TAG_PSR1_V1_LEAF_COMMIT),
            &[&[0u8; 32]; EMPTY_LEAF_ZERO_CHILDREN],
        )
        .expect("cs-02 fold");
        assert_eq!(table[0], direct);
        let doubled = h_fold(
            &u64_to_be32(crate::domain_tags::TAG_NODE),
            &[&table[0], &table[0]],
        )
        .expect("node fold");
        assert_eq!(table[1], doubled);
    }

    #[test]
    fn the_admission_predicate_is_exact_at_its_numerals() {
        assert!(append_index_admissible(0));
        assert!(append_index_admissible(1));
        assert!(append_index_admissible(262_142));
        assert!(append_index_admissible(262_143));
        assert!(!append_index_admissible(262_144));
        assert!(!append_index_admissible(262_145));
    }
}
