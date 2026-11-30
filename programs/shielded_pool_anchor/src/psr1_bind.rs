//! PSR-1 Lite V1 relation / BIND encoding half — Rust layer A (B07).
//!
//! P3: the Rust conformance target for the six-node BIND fold. A PURE CALCULATOR,
//! carrying no account type, no PDA seed, no state and no verifier. Since B12 the
//! canonical writer `psr1_transition` reaches it to recompute BIND on-chain from
//! already-gated leaves. It is ONE OF THREE INDEPENDENT RECOMPUTATIONS of the frozen
//! record and is never the source of another producer's expectation.
//!
//! THE SIX-NODE FOLD, depth 2, strictly bottom-up:
//!
//! ```text
//!   N1 IDENTITY = H_FOLD( 17, B01, B02, B03, B04 )
//!   N2 INPUTS   = H_FOLD( 18, B06, B05a1, B05b1, B071, B05a2, B05b2, B072 )
//!   N3 OUTPUTS  = H_FOLD( 19, B08, B091, B121, B092, B122 )
//!   N4 CONTEXT  = H_FOLD( 20, B11, w_lo, w_hi, B21 )
//!   N5 EFFECTS  = H_FOLD( 21, B14, B13a1, B13b1, B13c1, B161, B17, B18 )
//!   N6 ROOT     = H_FOLD( 22, N1, N2, N3, N4, N5 )   =:  BIND(tau)
//! ```
//!
//! N4 IS THE ARITY-5 CONTEXT FORM. The older arity-4 shape — tag, B11, B20, B21 —
//! is SUPERSEDED: B20 expands into TWO Fr, `w_lo` and `w_hi`, at fixed child
//! positions 2 and 3, and they are NOT interchangeable. 26 LOGICAL FIELDS, 27
//! PHYSICAL Fr, and 27 MUST NOT BE REVERTED TO 26.
//!
//! A FLAT NODE, A BINARY TREE, A PER-SLOT SUBTREE, A RE-ASSOCIATED FOLD and ANY
//! DYNAMIC SHAPE ARE FORBIDDEN. There is NO BRANCH ON ANY ACTIVE COUNT: the counts
//! B06, B08 and B14 are LEAVES, so the tree is identical for (0,0,0) and (2,2,1).
//!
//! INDEPENDENCE OF FORMULATION. The two TypeScript producers assemble their leaves
//! as a symbol-keyed environment and as a positional array respectively, and
//! evaluate through a generic table walker and through explicit per-node functions.
//! This module does neither: it materializes ONE fixed `[[u8; 32]; 27]` in raw
//! big-endian bytes and folds CONTIGUOUS INDEX RANGES of it, so the 27-leaf
//! partition is a property of the code rather than a claim about it.
//!
//! WHAT THIS MODULE IS NOT. No circuit, no witness builder, no proving or
//! verifying artifact, no account, no PDA, no handler, no on-chain recomputation,
//! no tree insertion, no frontier mutation, no capacity guard, no delivery
//! derivation, no mask, no TID and no TID digest.
//!
//! IT NEVER INSPECTS A COMMIT(theta) PREIMAGE, A KNOT, A SCHEDULE OR AN INSERTION
//! REQUEST. A BIND producer is handed ENCODED canonical Fr. The COMMIT(theta) /
//! knot separation is carried by the existing contract-half comparator and is not
//! reproduced here; physical insertion is a later batch's act and is neither
//! performed nor simulated.

use crate::psr1_fr::{assert_canonical_fr, fr_from_u64, fr_to_bytes32_be};
use crate::psr1_hfold::{h_fold, Psr1HFoldError, PSR1_V1_REQUIRED_WIDTHS};
use crate::psr1_identity::{
    CONST_PSR1_V1_SLOT_PAD_COMMITMENT, CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
    ID_PSR1_CONTRACT_ENCODING_VERSION_V1, ID_PSR1_RELATION_ENCODING_VERSION_V1,
    TAG_PSR1_RELATION_BIND_FOLD_CONTEXT, TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
    TAG_PSR1_RELATION_BIND_FOLD_IDENTITY, TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
    TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS, TAG_PSR1_RELATION_BIND_FOLD_ROOT,
    TAG_PSR1_RELATION_EFFECT_COMMIT, TAG_PSR1_RELATION_PAYLOAD_COMMIT,
};
use crate::psr1_validity::{output_class::PSR1_V1_N_OUT, PSR1_V1_D_V1};

// EVERY VALUE ABOVE IS IMPORTED, NEVER RE-TRANSCRIBED.
//
//   * the twelve role / version / slot-padding numerals come from the frozen
//     identity registry;
//   * `PSR1_V1_N_OUT` and `PSR1_V1_D_V1` already have declaration sites in
//     `psr1_validity`, so this module consumes them rather than restating them —
//     `D_V1` in particular is `C6`'s authority and `{1}` is written down once in
//     this crate, not twice;
//   * CANONICALITY has exactly one definition — `constants::BN254_FR_MODULUS`
//     behind `psr1_fr::assert_canonical_fr` — and none is introduced here.
//
// B07 allocates no numeral and declares no second literal for one. The ONLY
// constants declared locally are the two relation parameters that have no other
// declaration site anywhere: `PSR1_V1_N_IN` and `PSR1_V1_N_DOMAIN`.

/// `N_IN = 2`. Declared here because no other module declares it.
pub(crate) const PSR1_V1_N_IN: usize = 2;

/// `N_DOMAIN = 1`. Declared here because no other module declares it.
pub(crate) const PSR1_V1_N_DOMAIN: usize = 1;

/// The count of NAMED BIND FIELDS. This is NEVER the physical width.
pub(crate) const PSR1_V1_BIND_LOGICAL_FIELD_COUNT: usize = 26;

/// The count of ENCODED FIELD ELEMENTS. `26 + w_B11 = 27`.
///
/// 27 IS THE FINAL ACCEPTED PHYSICAL CONTRACT AND MUST NOT BE REVERTED TO 26.
pub(crate) const PSR1_V1_BIND_PHYSICAL_FR_COUNT: usize = 27;

/// `w_B11`. `B11` is EXACTLY `E` — one canonical Fr.
pub(crate) const PSR1_V1_W_B11: usize = 1;

/// The 18 encoded field GROUPS, and their V1 instance count.
pub(crate) const PSR1_V1_BIND_ENCODED_FIELD_GROUPS: usize = 18;
pub(crate) const PSR1_V1_BIND_GROUP_INSTANCES: usize = 22;

/// Arity INCLUDING the position-0 role tag may never exceed this at any node.
pub(crate) const PSR1_V1_BIND_ARITY_BOUND: usize = 12;

/// The six `B12` component indices. `k = 5` DOES NOT EXIST in the transcript.
pub(crate) const PSR1_V1_B12_COMPONENT_INDICES: [usize; 6] = [0, 1, 2, 3, 4, 6];

/// EC-18 component selectors — a namespace DISJOINT from the D1 role numerals.
///
/// `17` and `18` coincide numerically with the N1 and N2 role tags. That is TYPED
/// REUSE, not collision: a selector lives at external preimage index 1 of an RS-03
/// call and a role tag at external preimage index 0 of a BIND node. Neither may
/// stand in for the other. They consume NO registry numeral, which is why they are
/// declared here rather than imported.
pub(crate) const PSR1_V1_SEL_EFFECT_COMMIT: u64 = 17;
pub(crate) const PSR1_V1_SEL_ACCOUNT_SET: u64 = 18;

/// The 27 physical leaf symbols in frozen bottom-up positional order.
pub(crate) const PSR1_V1_BIND_PHYSICAL_LEAF_ORDER: [&str; PSR1_V1_BIND_PHYSICAL_FR_COUNT] = [
    "B01", "B02", "B03", "B04", "B06", "B05a#1", "B05b#1", "B07#1", "B05a#2", "B05b#2", "B07#2",
    "B08", "B09#1", "B12#1", "B09#2", "B12#2", "B11", "B20w_lo", "B20w_hi", "B21", "B14",
    "B13a#1", "B13b#1", "B13c#1", "B16#1", "B17", "B18",
];

/// The contiguous leaf range each FIELD node folds, in evaluation order.
///
/// This is the whole topology of the lower level. `N1` is `[0,4)`, `N2` is `[4,11)`
/// and so on: the ranges TILE `0..27` exactly once with no gap and no overlap,
/// which is what makes the 26/27 accounting and the child ordering one fact rather
/// than two independently maintained ones.
const PSR1_V1_BIND_NODE_RANGES: [(usize, usize); 5] =
    [(0, 4), (4, 11), (11, 16), (16, 20), (20, 27)];

/// The five FIELD-node role tags, aligned with `PSR1_V1_BIND_NODE_RANGES`.
const PSR1_V1_BIND_NODE_TAGS: [u64; 5] = [
    TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
    TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
    TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
    TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
    TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
];

/// Refusal causes, kept distinguishable.
///
/// DELIBERATELY ABSENT, AND NOT TO BE ADDED: any cause claiming to detect a
/// slot-padding constant INSIDE a COMMIT(theta) preimage, an inactive knot
/// represented by a slot-padding constant, or a physical insertion / mutation
/// request. This module receives none of those objects, so such a cause could
/// never fire for its own reason — it would be an unfirable claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Psr1BindError {
    NonCanonicalFr,
    WidthNotWhitelisted,
    U64Range,
    U128Range,
    BindArityBoundExceeded,
    BindSelectorMismatch,
    BindSelectorAtPositionZero,
    PadNullifierAsActive,
    NonCanonicalSlotShape,
    P2ActivePrefixNotStrictlyAscending,
    ActiveCountOutOfRange,
    DomainIdNotAdmitted,
}

impl Psr1BindError {
    /// The wire-stable cause code. Identical spelling to both TypeScript
    /// producers, so a tri-producer comparison is over ONE vocabulary.
    pub(crate) fn cause_code(self) -> &'static str {
        match self {
            Psr1BindError::NonCanonicalFr => "NON_CANONICAL_FR",
            Psr1BindError::WidthNotWhitelisted => "WIDTH_NOT_WHITELISTED",
            Psr1BindError::U64Range => "U64_RANGE",
            Psr1BindError::U128Range => "U128_RANGE",
            Psr1BindError::BindArityBoundExceeded => "BIND_ARITY_BOUND_EXCEEDED",
            Psr1BindError::BindSelectorMismatch => "BIND_SELECTOR_MISMATCH",
            Psr1BindError::BindSelectorAtPositionZero => "BIND_SELECTOR_AT_POSITION_ZERO",
            Psr1BindError::PadNullifierAsActive => "PAD_NULLIFIER_AS_ACTIVE",
            Psr1BindError::NonCanonicalSlotShape => "NON_CANONICAL_SLOT_SHAPE",
            Psr1BindError::P2ActivePrefixNotStrictlyAscending => {
                "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
            }
            Psr1BindError::ActiveCountOutOfRange => "ACTIVE_COUNT_OUT_OF_RANGE",
            Psr1BindError::DomainIdNotAdmitted => "DOMAIN_ID_NOT_ADMITTED",
        }
    }
}

fn map_hfold(e: Psr1HFoldError) -> Psr1BindError {
    match e {
        Psr1HFoldError::NonCanonicalInput { .. } => Psr1BindError::NonCanonicalFr,
        Psr1HFoldError::WidthNotWhitelisted { .. } => Psr1BindError::WidthNotWhitelisted,
        Psr1HFoldError::PoseidonError => Psr1BindError::NonCanonicalFr,
    }
}

/// Encode a `u64` as one canonical Fr in 32 big-endian bytes.
fn u64_leaf(v: u64) -> [u8; 32] {
    fr_to_bytes32_be(&fr_from_u64(v))
}

/// Admit one encoded value as a canonical Fr, through the crate's EXISTING door.
///
/// `psr1_fr::assert_canonical_fr` delegates to `constants::is_canonical_fr`, which
/// is the single modulus comparison in this crate. Nothing here re-implements the
/// modulus or restates it.
fn admit_canonical(b: &[u8; 32]) -> Result<(), Psr1BindError> {
    assert_canonical_fr(b)
        .map(|_| ())
        .map_err(|_| Psr1BindError::NonCanonicalFr)
}

/// Admit one 16-byte account-key half presented as 32 big-endian bytes.
///
/// A 16-byte half embedded big-endian has SIXTEEN LEADING ZERO BYTES. That check is
/// the u128 domain, expressed in the representation this module actually holds, and
/// IT IS NOT SUBSUMED BY CANONICALITY: every value in `[2^128, r)` is a perfectly
/// canonical Fr and is NOT a 16-byte half. Accepting one would admit an
/// "account-key half" that is not a half at all.
///
/// The implication runs the OTHER way and is why no separate canonicality call is
/// needed here: sixteen leading zero bytes gives `x < 2^128 < r`, so an admitted
/// half is canonical by construction.
fn admit_u128_half(b: &[u8; 32]) -> Result<(), Psr1BindError> {
    if b[0..16] != [0u8; 16] {
        return Err(Psr1BindError::U128Range);
    }
    Ok(())
}

/// One guarded fold.
///
/// CHECK ORDER IS PINNED: ARITY, then WIDTH, then CANONICALITY.
///
/// Arity is checked FIRST so an over-arity call is refused for ITS OWN cause. It
/// has to be first to be reachable at all: `t = arity + 1` and the width whitelist
/// caps at 10, so every call breaking the bound of 12 also leaves the whitelist,
/// and checking width first would make `BindArityBoundExceeded` dead code. Width
/// before canonicality is `h_fold`'s own pinned order and is inherited unchanged.
fn guarded_fold(tag: u64, children: &[[u8; 32]]) -> Result<[u8; 32], Psr1BindError> {
    if children.len() + 1 > PSR1_V1_BIND_ARITY_BOUND {
        return Err(Psr1BindError::BindArityBoundExceeded);
    }
    let t = children.len() + 2;
    if !PSR1_V1_REQUIRED_WIDTHS.contains(&t) {
        return Err(Psr1BindError::WidthNotWhitelisted);
    }
    let tag_bytes = u64_leaf(tag);
    let refs: Vec<&[u8; 32]> = children.iter().collect();
    h_fold(&tag_bytes, &refs).map_err(map_hfold)
}

/// One input slot: `B05a`, `B05b`, `B07`, in frozen within-tuple order.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Psr1BindInputSlot {
    pub(crate) b05a: [u8; 32],
    pub(crate) b05b: [u8; 32],
    pub(crate) b07: [u8; 32],
}

/// One output slot: `B09`, `B12`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Psr1BindOutputSlot {
    pub(crate) b09: [u8; 32],
    pub(crate) b12: [u8; 32],
}

/// One A/S leg: `B13a`, `B13b`, `B13c`, `B16`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Psr1BindDomainLeg {
    pub(crate) b13a: [u8; 32],
    pub(crate) b13b: [u8; 32],
    pub(crate) b13c: [u8; 32],
    pub(crate) b16: [u8; 32],
}

/// Everything this module is handed. EVERY FIELD ARRIVES ALREADY ENCODED.
///
/// `b03`, `b04`, `b11`, `b16`, `b18` and the `w_lo` / `w_hi` pair ARRIVE REDUCED.
/// This module consumes them and MUST NOT choose a reduction from any native
/// object: those reductions are downstream gates and are UNSPECIFIED at this
/// baseline. There is deliberately NO entry point here taking a key, a pubkey, an
/// account or a struct for any of them and returning an Fr.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Psr1BindInput {
    pub(crate) b01: [u8; 32],
    pub(crate) b02: [u8; 32],
    pub(crate) b03: [u8; 32],
    pub(crate) b04: [u8; 32],
    pub(crate) n_in_active: usize,
    pub(crate) n_out_pos: usize,
    pub(crate) b11: [u8; 32],
    pub(crate) n_domain_active: usize,
    pub(crate) b17: [u8; 32],
    pub(crate) b18: [u8; 32],
    pub(crate) w_lo: [u8; 32],
    pub(crate) w_hi: [u8; 32],
    pub(crate) b21: [u8; 32],
    pub(crate) inputs: [Psr1BindInputSlot; PSR1_V1_N_IN],
    pub(crate) outputs: [Psr1BindOutputSlot; PSR1_V1_N_OUT],
    pub(crate) legs: [Psr1BindDomainLeg; PSR1_V1_N_DOMAIN],
}

/// The six node values and the 27 leaves that produced them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Psr1BindEvaluation {
    pub(crate) nodes: [[u8; 32]; 6],
    pub(crate) bind: [u8; 32],
    pub(crate) leaves: [[u8; 32]; PSR1_V1_BIND_PHYSICAL_FR_COUNT],
}

/// Is this 32-byte big-endian value the `u64` numeral `v`?
fn eq_u64(b: &[u8; 32], v: u64) -> bool {
    *b == u64_leaf(v)
}

/// Admit the slot shape — the BIND-VISIBLE half of the padding negative, and ONLY
/// that half.
///
/// Every check reads something this module is ACTUALLY HANDED: an encoded leaf at a
/// fixed child position, or an active count. Nothing here reads a COMMIT(theta)
/// preimage, a knot, a schedule or an insertion request, because none of those is
/// an input to a BIND producer, and a check that cannot observe its subject is not
/// a check.
fn admit_slot_shape(input: &Psr1BindInput) -> Result<(), Psr1BindError> {
    if input.n_in_active > PSR1_V1_N_IN
        || input.n_out_pos > PSR1_V1_N_OUT
        || input.n_domain_active > PSR1_V1_N_DOMAIN
    {
        return Err(Psr1BindError::ActiveCountOutOfRange);
    }

    // INPUT slots. The positive prefix is 1..n_in_active; padding is the SUFFIX.
    for (i, slot) in input.inputs.iter().enumerate() {
        let is_active = i < input.n_in_active;
        let is_pad = eq_u64(&slot.b07, CONST_PSR1_V1_SLOT_PAD_NULLIFIER);
        if is_active && is_pad {
            return Err(Psr1BindError::PadNullifierAsActive);
        }
        if !is_active && !is_pad {
            // A non-padding nullifier at an inactive position is an ACTIVE SLOT
            // AFTER A PADDED SLOT, or padding interleaved into the prefix. Either
            // way the suffix shape is broken.
            return Err(Psr1BindError::NonCanonicalSlotShape);
        }
    }

    // OUTPUT slots.
    for (o, slot) in input.outputs.iter().enumerate() {
        let is_active = o < input.n_out_pos;
        let is_cpad = eq_u64(&slot.b09, CONST_PSR1_V1_SLOT_PAD_COMMITMENT);
        if is_active && is_cpad {
            // C_PAD promoted into the positive prefix.
            return Err(Psr1BindError::NonCanonicalSlotShape);
        }
        if !is_active && (!is_cpad || slot.b12 != [0u8; 32]) {
            return Err(Psr1BindError::NonCanonicalSlotShape);
        }
    }

    // A/S legs. Membership runs against `psr1_validity`'s OWN `D_V1` — the same
    // authority `C6` uses — never a local copy of `{1}`.
    for (d, leg) in input.legs.iter().enumerate() {
        let is_active = d < input.n_domain_active;
        let admitted = PSR1_V1_D_V1.iter().any(|v| eq_u64(&leg.b13a, *v));
        if is_active && !admitted {
            return Err(Psr1BindError::DomainIdNotAdmitted);
        }
        if !is_active && leg.b13a != [0u8; 32] {
            return Err(Psr1BindError::DomainIdNotAdmitted);
        }
    }
    Ok(())
}

/// Materialize the 27 physical leaves in frozen bottom-up positional order.
fn assemble_leaves(
    input: &Psr1BindInput,
) -> Result<[[u8; 32]; PSR1_V1_BIND_PHYSICAL_FR_COUNT], Psr1BindError> {
    let n_in = u64::try_from(input.n_in_active).map_err(|_| Psr1BindError::U64Range)?;
    let n_out = u64::try_from(input.n_out_pos).map_err(|_| Psr1BindError::U64Range)?;
    let n_dom = u64::try_from(input.n_domain_active).map_err(|_| Psr1BindError::U64Range)?;

    Ok([
        // N1 IDENTITY, leaves 0..4
        input.b01,
        input.b02,
        input.b03,
        input.b04,
        // N2 INPUTS, leaves 4..11 — the ACTIVE-COUNT field comes FIRST
        u64_leaf(n_in),
        input.inputs[0].b05a,
        input.inputs[0].b05b,
        input.inputs[0].b07,
        input.inputs[1].b05a,
        input.inputs[1].b05b,
        input.inputs[1].b07,
        // N3 OUTPUTS, leaves 11..16
        u64_leaf(n_out),
        input.outputs[0].b09,
        input.outputs[0].b12,
        input.outputs[1].b09,
        input.outputs[1].b12,
        // N4 CONTEXT, leaves 16..20 — w_lo THEN w_hi, never interchangeable
        input.b11,
        input.w_lo,
        input.w_hi,
        input.b21,
        // N5 EFFECTS, leaves 20..27 — B17 then B18 follow the leg tuple
        u64_leaf(n_dom),
        input.legs[0].b13a,
        input.legs[0].b13b,
        input.legs[0].b13c,
        input.legs[0].b16,
        input.b17,
        input.b18,
    ])
}

/// `BIND(tau) := N6 = H_FOLD(ROOT, N1, N2, N3, N4, N5)`.
///
/// STRICTLY BOTTOM-UP: `N1..N5` are INDEPENDENT and `N6` is evaluated LAST. All six
/// node values are returned, because a topology defect that cancels at the root is
/// invisible to a root-only comparison.
///
/// THERE IS NO BRANCH ON ANY ACTIVE COUNT below this line: the same six folds run
/// for `(0,0,0)` and for `(2,2,1)`.
///
/// Leaf canonicality is enforced by `h_fold` on every one of the 27 leaves, since
/// every leaf enters exactly one fold.
pub(crate) fn psr1_v1_bind(input: &Psr1BindInput) -> Result<Psr1BindEvaluation, Psr1BindError> {
    admit_slot_shape(input)?;
    let leaves = assemble_leaves(input)?;

    let mut nodes = [[0u8; 32]; 6];
    for (n, (lo, hi)) in PSR1_V1_BIND_NODE_RANGES.iter().enumerate() {
        nodes[n] = guarded_fold(PSR1_V1_BIND_NODE_TAGS[n], &leaves[*lo..*hi])?;
    }
    let sub = [nodes[0], nodes[1], nodes[2], nodes[3], nodes[4]];
    nodes[5] = guarded_fold(TAG_PSR1_RELATION_BIND_FOLD_ROOT, &sub)?;

    Ok(Psr1BindEvaluation {
        nodes,
        bind: nodes[5],
        leaves,
    })
}

/// `B12_o := H_FOLD(RS-04, o, c_{o,0..4}, c_{o,6})` — arity 8, `t = 9`, one Fr.
///
/// `o` is the ONE-BASED output slot index at external preimage index 1, BEFORE the
/// components. The transcript SKIPS `k = 5`: six components, not seven. The mask
/// relation belongs to a later batch; every `c_{o,k}` arrives already encoded.
pub(crate) fn psr1_v1_b12(
    slot_index: u64,
    components: &[[u8; 32]],
) -> Result<[u8; 32], Psr1BindError> {
    if slot_index < 1 {
        return Err(Psr1BindError::ActiveCountOutOfRange);
    }
    if components.len() != PSR1_V1_B12_COMPONENT_INDICES.len() {
        return Err(Psr1BindError::NonCanonicalSlotShape);
    }
    let mut children: Vec<[u8; 32]> = Vec::with_capacity(components.len() + 1);
    children.push(u64_leaf(slot_index));
    children.extend_from_slice(components);
    guarded_fold(TAG_PSR1_RELATION_PAYLOAD_COMMIT, &children)
}

/// `B17 := H_FOLD(RS-03, SEL_EFFECT_COMMIT, <measured-effect material>)`.
///
/// THE MATERIAL IS PROGRAM-SIDE AND OPAQUE. Only the TYPED CALL SHAPE is
/// implemented — role tag at position 0, selector at external index 1, material
/// from index 2, arity bounded. NO SCHEMA IS INFERRED AND NONE MAY BE ADDED.
pub(crate) fn psr1_v1_b17(
    selector: u64,
    material: &[[u8; 32]],
) -> Result<[u8; 32], Psr1BindError> {
    if selector != PSR1_V1_SEL_EFFECT_COMMIT {
        return Err(Psr1BindError::BindSelectorMismatch);
    }
    let mut children: Vec<[u8; 32]> = Vec::with_capacity(material.len() + 1);
    children.push(u64_leaf(selector));
    children.extend_from_slice(material);
    guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &children)
}

/// Admit one declared fee slot: a `u64` presented as 32 big-endian bytes, so its
/// TWENTY-FOUR LEADING BYTES ARE ZERO. Like the u128 half rule, this is narrower than
/// canonicality and implies it (`x < 2^64 < r`).
fn admit_u64_slot(b: &[u8; 32]) -> Result<(), Psr1BindError> {
    if b[0..24] != [0u8; 24] {
        return Err(Psr1BindError::U64Range);
    }
    Ok(())
}

/// `B18` — the account-set CHAINING fold over the REGISTRATION-DECLARED set, exactly as
/// RC §11.3 fixes it.
///
/// ```text
///   acc_0 = H_FOLD( RS-03, SEL_ACCOUNT_SET, len_fr, 0 )     len_fr = the DECLARED ACCOUNT COUNT
///   then, for each declared account in declared order:
///           acc = H_FOLD( RS-03, SEL_ACCOUNT_SET, acc, key_hi )
///           acc = H_FOLD( RS-03, SEL_ACCOUNT_SET, acc, key_lo )
///   then, for each declared fee slot in declared order:
///           acc = H_FOLD( RS-03, SEL_ACCOUNT_SET, acc, fee )
///   B18   = acc
/// ```
///
/// THE SEED IS THE ACCOUNT COUNT, NOT THE HALF COUNT. Each account contributes its two
/// u128 halves `[key_hi, key_lo]`, so a flattened half list seeded with its own length
/// is a different chain for every nonempty set; the two agree only at the empty point,
/// whose value is unchanged. Fee slots fold after every account.
///
/// FOUR external Fr per call including the role tag, so `t = 5` at every step. A flat
/// fold, a differently seeded chain or a dropped `len_fr` seed are each
/// non-conformant.
///
/// ORDERING IS REGISTRATION-DECLARED, NEVER transaction account-meta order.
///
/// CHECK ORDER IS PINNED: the selector; every half as a u128 (hi then lo, accounts in
/// order); every fee slot as a u64; the count as a u64. Everything is admitted BEFORE
/// ANY FOLDING, so a malformed set is refused for its embedding rule rather than
/// half-consumed by the chain. This module still takes no key: the halves arrive
/// already embedded.
pub(crate) fn psr1_v1_b18(
    selector: u64,
    declared_account_key_halves: &[[[u8; 32]; 2]],
    declared_fee_slots: &[[u8; 32]],
) -> Result<[u8; 32], Psr1BindError> {
    if selector != PSR1_V1_SEL_ACCOUNT_SET {
        return Err(Psr1BindError::BindSelectorMismatch);
    }
    for account in declared_account_key_halves {
        admit_u128_half(&account[0])?;
        admit_u128_half(&account[1])?;
    }
    for fee in declared_fee_slots {
        admit_u64_slot(fee)?;
    }
    let len =
        u64::try_from(declared_account_key_halves.len()).map_err(|_| Psr1BindError::U64Range)?;
    let sel = u64_leaf(selector);

    let mut acc = guarded_fold(
        TAG_PSR1_RELATION_EFFECT_COMMIT,
        &[sel, u64_leaf(len), [0u8; 32]],
    )?;
    for account in declared_account_key_halves {
        acc = guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, acc, account[0]])?;
        acc = guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, acc, account[1]])?;
    }
    for fee in declared_fee_slots {
        acc = guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, acc, *fee])?;
    }
    Ok(acc)
}

/// An RS-03 call presenting a component selector at external preimage index 0,
/// where ONLY the role tag may sit.
///
/// Exposed so the negative is exercisable as a REFUSAL rather than a value
/// comparison: the two selectors coincide numerically with two role tags, so a
/// value comparison alone could not tell the collapse from a legitimate call.
pub(crate) fn psr1_v1_rs03_with_selector_at_position_zero(
    selector: u64,
    rest: &[[u8; 32]],
) -> Result<[u8; 32], Psr1BindError> {
    if selector == PSR1_V1_SEL_EFFECT_COMMIT || selector == PSR1_V1_SEL_ACCOUNT_SET {
        return Err(Psr1BindError::BindSelectorAtPositionZero);
    }
    guarded_fold(selector, rest)
}

/// The outcome of the active-prefix nullifier comparator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Psr1NullifierOrder {
    pub(crate) holds: bool,
    pub(crate) comparisons: usize,
    pub(crate) vacuous: bool,
}

/// For `i in 1 .. n_in_active - 1`: `NF_i < NF_{i+1}`. STRICT.
///
/// INPUT SHAPE — THE FIXED `N_IN` SLOT VECTOR, NOT AN ACTIVE-PREFIX VECTOR. The
/// array type pins the length, so `n_in_active = 2` ALWAYS performs EXACTLY ONE
/// comparison and a missing element can never manufacture vacuity.
///
/// CANONICALITY COVERS THE WHOLE SLOT VECTOR, AND IT IS CHECKED FIRST.
///   This function never folds, so nothing else would ever admit its inputs — the
///   canonicality gate has to be here or it does not happen at all. It covers the
///   PADDING SUFFIX too: an inactive slot is still an ENCODED Fr AT A FIXED BIND
///   POSITION, and being exempt from the ORDERING does not make it exempt from
///   being a field element. Without this, a slot carrying `r` itself would sail
///   through at `n_in_active = 1` — not the padding constant, so no pad refusal,
///   and no pair to compare — and report success on a non-canonical encoding.
///   Only the ORDERING and the active-nullifier prohibition are prefix-restricted.
///
/// ACTIVE PREFIX ONLY — the padding suffix is EXEMPT FROM THE ORDERING. The order
/// is INTEGER ORDER on the canonical Fr value in `[0, r)`, EQUIVALENTLY big-endian
/// lexicographic on the 32-byte encoding — which is exactly what `[u8; 32]`'s
/// derived `Ord` gives, and is NOT little-endian byte order.
///
/// CLASS RELATION_PREDICATE — proved, never published. NOT an encoded BIND field.
pub(crate) fn psr1_v1_nullifier_prefix_strictly_ascending(
    slot_nullifiers: &[[u8; 32]; PSR1_V1_N_IN],
    n_in_active: usize,
) -> Result<Psr1NullifierOrder, Psr1BindError> {
    if n_in_active > PSR1_V1_N_IN {
        return Err(Psr1BindError::ActiveCountOutOfRange);
    }

    // EVERY slot, active or padded, before any prefix logic.
    for nf in slot_nullifiers.iter() {
        admit_canonical(nf)?;
    }

    let mut comparisons = 0usize;
    for i in 0..n_in_active {
        if eq_u64(&slot_nullifiers[i], CONST_PSR1_V1_SLOT_PAD_NULLIFIER) {
            return Err(Psr1BindError::PadNullifierAsActive);
        }
        if i + 1 < n_in_active {
            comparisons += 1;
            if slot_nullifiers[i] >= slot_nullifiers[i + 1] {
                return Err(Psr1BindError::P2ActivePrefixNotStrictlyAscending);
            }
        }
    }
    Ok(Psr1NullifierOrder {
        holds: true,
        comparisons,
        vacuous: comparisons == 0,
    })
}

/// The structural descriptor, as a DETERMINISTIC STRING.
///
/// A string rather than a serialized object because this crate has no JSON
/// dependency and B07 adds none: the manifest is not a B07 path. The TypeScript
/// parity suite renders its own two descriptors into this same grammar, so the
/// comparison is over one canonical form.
///
/// GRAMMAR, per node, `|`-separated:
///   `node/role-numeral/childCount/arity/t/kind:child1,child2,...`
/// followed by a trailing summary field.
///
/// IT CARRIES NO VALUE AND NO ACTIVE COUNT — the counts are LEAVES, never shape
/// selectors, so this string is IDENTICAL for `(0,0,0)` and `(2,2,1)`.
pub(crate) fn psr1_v1_bind_descriptor() -> String {
    let names = &PSR1_V1_BIND_PHYSICAL_LEAF_ORDER;
    let node_ids = ["N1", "N2", "N3", "N4", "N5"];
    let mut out = String::new();
    for (n, (lo, hi)) in PSR1_V1_BIND_NODE_RANGES.iter().enumerate() {
        let children: Vec<&str> = names[*lo..*hi].to_vec();
        out.push_str(&format!(
            "{}/{}/{}/{}/{}/FIELD:{}|",
            node_ids[n],
            PSR1_V1_BIND_NODE_TAGS[n],
            children.len(),
            children.len() + 1,
            children.len() + 2,
            children.join(",")
        ));
    }
    out.push_str(&format!(
        "N6/{}/5/6/7/SUBTREE:N1,N2,N3,N4,N5|",
        TAG_PSR1_RELATION_BIND_FOLD_ROOT
    ));
    out.push_str(&format!(
        "nodes=6,roles=6,depth=2,root=N6,logical={},physical={},arityBound={}",
        PSR1_V1_BIND_LOGICAL_FIELD_COUNT,
        PSR1_V1_BIND_PHYSICAL_FR_COUNT,
        PSR1_V1_BIND_ARITY_BOUND
    ));
    out
}

/// The two frozen version identifiers, re-exported for the conformance vectors.
pub(crate) const PSR1_V1_B01_CONTRACT_ENCODING_VERSION: u64 = ID_PSR1_CONTRACT_ENCODING_VERSION_V1;
pub(crate) const PSR1_V1_B02_RELATION_ENCODING_VERSION: u64 = ID_PSR1_RELATION_ENCODING_VERSION_V1;

// ===========================================================================
// TEST-ONLY PARITY TRANSPORT
//
// Everything below is `#[cfg(test)]`. INPUTS IN, ACTUAL RESULTS OUT: the envelope
// carries leaf values, counts, selectors and material and NOTHING ELSE. No
// expected node value, no expected B12 / B17 / B18, no expected descriptor and no
// expected refusal ever enters this process. What comes back is what THIS crate
// computed, and it is compared against independently recomputed observations on
// the TypeScript side.
//
// THE TRANSPORT VALIDATES NOTHING SEMANTIC. `from_hex64` checks hex shape and
// length only — it applies no range gate — so a value at or above r reaches the
// producer and the PRODUCER's own admission is what refuses it. A transport that
// pre-screened inputs would be hiding the very gate the parity suite is testing.
// ===========================================================================

#[cfg(test)]
pub(crate) mod parity_transport {
    use super::*;

    pub(crate) const CARRIER: &str = "PSR1_BIND_CASES_V1";
    pub(crate) const BEGIN_SENTINEL: &str = "<<<PSR1_BIND_V1_BEGIN>>>";
    pub(crate) const END_SENTINEL: &str = "<<<PSR1_BIND_V1_END>>>";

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
            out[i] = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
        }
        Some(out)
    }

    fn parse_vec(field: &str) -> Option<Vec<[u8; 32]>> {
        if field.is_empty() {
            return Some(Vec::new());
        }
        field.split(',').map(from_hex64).collect()
    }

    fn hex_list(v: &[[u8; 32]]) -> String {
        v.iter().map(to_hex64).collect::<Vec<String>>().join(",")
    }

    /// Evaluate ONE case line. A semantic refusal IS a result and is reported as
    /// one; only a malformed envelope aborts.
    pub(crate) fn evaluate_case(line: &str) -> String {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 2 {
            return "ERR|E10_MALFORMED_CASE".to_string();
        }
        match f[1] {
            "DESC" => format!("OK|desc={}", psr1_v1_bind_descriptor()),

            "BIND" => {
                // 3 counts + 24 encoded values. B06 / B08 / B14 are DERIVED here
                // from the counts, never transmitted.
                if f.len() != 2 + 3 + 24 {
                    return "ERR|E11_BIND_ARITY".to_string();
                }
                let n: Vec<usize> = match f[2..5].iter().map(|s| s.parse::<usize>().ok()).collect() {
                    Some(v) => v,
                    None => return "ERR|E12_BAD_COUNT".to_string(),
                };
                let v: Vec<[u8; 32]> = match f[5..].iter().map(|s| from_hex64(s)).collect() {
                    Some(v) => v,
                    None => return "ERR|E13_BAD_HEX".to_string(),
                };
                let input = Psr1BindInput {
                    b01: v[0],
                    b02: v[1],
                    b03: v[2],
                    b04: v[3],
                    n_in_active: n[0],
                    n_out_pos: n[1],
                    b11: v[4],
                    n_domain_active: n[2],
                    b17: v[5],
                    b18: v[6],
                    w_lo: v[7],
                    w_hi: v[8],
                    b21: v[9],
                    inputs: [
                        Psr1BindInputSlot {
                            b05a: v[10],
                            b05b: v[11],
                            b07: v[12],
                        },
                        Psr1BindInputSlot {
                            b05a: v[13],
                            b05b: v[14],
                            b07: v[15],
                        },
                    ],
                    outputs: [
                        Psr1BindOutputSlot {
                            b09: v[16],
                            b12: v[17],
                        },
                        Psr1BindOutputSlot {
                            b09: v[18],
                            b12: v[19],
                        },
                    ],
                    legs: [Psr1BindDomainLeg {
                        b13a: v[20],
                        b13b: v[21],
                        b13c: v[22],
                        b16: v[23],
                    }],
                };
                match psr1_v1_bind(&input) {
                    Err(e) => format!("ERR|{}", e.cause_code()),
                    Ok(ev) => format!(
                        "OK|n1={}|n2={}|n3={}|n4={}|n5={}|n6={}|bind={}|leaves={}|desc={}",
                        to_hex64(&ev.nodes[0]),
                        to_hex64(&ev.nodes[1]),
                        to_hex64(&ev.nodes[2]),
                        to_hex64(&ev.nodes[3]),
                        to_hex64(&ev.nodes[4]),
                        to_hex64(&ev.nodes[5]),
                        to_hex64(&ev.bind),
                        hex_list(&ev.leaves),
                        psr1_v1_bind_descriptor()
                    ),
                }
            }

            "B12" => {
                if f.len() != 4 {
                    return "ERR|E14_B12_ARITY".to_string();
                }
                let slot = match f[2].parse::<u64>() {
                    Ok(s) => s,
                    Err(_) => return "ERR|E12_BAD_COUNT".to_string(),
                };
                let comps = match parse_vec(f[3]) {
                    Some(c) => c,
                    None => return "ERR|E13_BAD_HEX".to_string(),
                };
                match psr1_v1_b12(slot, &comps) {
                    Err(e) => format!("ERR|{}", e.cause_code()),
                    Ok(x) => format!("OK|b12={}", to_hex64(&x)),
                }
            }

            "B17" | "SEL0" => {
                if f.len() != 4 {
                    return "ERR|E15_RS03_ARITY".to_string();
                }
                let sel = match f[2].parse::<u64>() {
                    Ok(s) => s,
                    Err(_) => return "ERR|E12_BAD_COUNT".to_string(),
                };
                let material = match parse_vec(f[3]) {
                    Some(m) => m,
                    None => return "ERR|E13_BAD_HEX".to_string(),
                };
                let (label, outcome) = match f[1] {
                    "B17" => ("b17", psr1_v1_b17(sel, &material)),
                    _ => (
                        "sel0",
                        psr1_v1_rs03_with_selector_at_position_zero(sel, &material),
                    ),
                };
                match outcome {
                    Err(e) => format!("ERR|{}", e.cause_code()),
                    Ok(x) => format!("OK|{}={}", label, to_hex64(&x)),
                }
            }

            // B18 carries FIVE fields: the selector, the declared accounts' halves as one
            // flat `hi,lo,hi,lo,...` list, and the declared fee slots. The transport only
            // pairs the halves; an unpaired list is malformed, never padded or truncated.
            "B18" => {
                if f.len() != 5 {
                    return "ERR|E18_B18_ARITY".to_string();
                }
                let sel = match f[2].parse::<u64>() {
                    Ok(s) => s,
                    Err(_) => return "ERR|E12_BAD_COUNT".to_string(),
                };
                let halves = match parse_vec(f[3]) {
                    Some(h) => h,
                    None => return "ERR|E13_BAD_HEX".to_string(),
                };
                let fees = match parse_vec(f[4]) {
                    Some(v) => v,
                    None => return "ERR|E13_BAD_HEX".to_string(),
                };
                if halves.len() % 2 != 0 {
                    return "ERR|E19_B18_UNPAIRED_HALVES".to_string();
                }
                let accounts: Vec<[[u8; 32]; 2]> =
                    halves.chunks(2).map(|pair| [pair[0], pair[1]]).collect();
                match psr1_v1_b18(sel, &accounts, &fees) {
                    Err(e) => format!("ERR|{}", e.cause_code()),
                    Ok(x) => format!("OK|b18={}", to_hex64(&x)),
                }
            }

            "P2" => {
                if f.len() != 4 {
                    return "ERR|E16_P2_ARITY".to_string();
                }
                let n_active = match f[2].parse::<usize>() {
                    Ok(s) => s,
                    Err(_) => return "ERR|E12_BAD_COUNT".to_string(),
                };
                let nfs = match parse_vec(f[3]) {
                    Some(v) => v,
                    None => return "ERR|E13_BAD_HEX".to_string(),
                };
                // THE FIXED SLOT VECTOR. A short vector is refused HERE rather
                // than truncated, for the same reason both TypeScript producers
                // refuse it: truncating would let n_in_active = 2 with one
                // supplied nullifier report zero comparisons and VACUOUSLY TRUE.
                //
                // NOTHING ELSE IS SCREENED. The slot values go through UNVALIDATED,
                // so the producer's own canonicality gate is what refuses a value
                // at or above r — which is precisely what this carrier exists to
                // exercise.
                if nfs.len() != PSR1_V1_N_IN {
                    return format!("ERR|{}", Psr1BindError::NonCanonicalSlotShape.cause_code());
                }
                let fixed: [[u8; 32]; PSR1_V1_N_IN] = [nfs[0], nfs[1]];
                match psr1_v1_nullifier_prefix_strictly_ascending(&fixed, n_active) {
                    Err(e) => format!("ERR|{}", e.cause_code()),
                    Ok(o) => format!(
                        "OK|holds={}|cmp={}|vac={}",
                        u8::from(o.holds),
                        o.comparisons,
                        u8::from(o.vacuous)
                    ),
                }
            }

            _ => "ERR|E17_UNKNOWN_KIND".to_string(),
        }
    }

    /// The emitter. Reads the envelope, evaluates every case, frames the results.
    ///
    /// Every case is evaluated BEFORE the frame opens, so an abort emits no BEGIN
    /// token at all and a partial frame can never be parsed as complete.
    #[test]
    fn emit_parity_results() {
        let raw = match std::env::var(CARRIER) {
            Err(std::env::VarError::NotPresent) => return,
            Err(std::env::VarError::NotUnicode(_)) => {
                panic!("PSR1_BIND_MALFORMED_ENVELOPE: E00_ENVELOPE_NOT_UNICODE")
            }
            Ok(s) => s,
        };
        if raw.len() > MAX_ENVELOPE_BYTES {
            panic!("PSR1_BIND_MALFORMED_ENVELOPE: E02_ENVELOPE_TOO_LARGE");
        }
        let lines: Vec<&str> = raw.split('\n').collect();
        if lines.iter().any(|l| l.is_empty()) {
            panic!("PSR1_BIND_MALFORMED_ENVELOPE: E14_EMPTY_LINE");
        }
        if lines.len() > MAX_CASES {
            panic!("PSR1_BIND_MALFORMED_ENVELOPE: E03_TOO_MANY_CASES");
        }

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

    /// The frozen accounting, asserted in-crate so a `cargo test` alone catches a
    /// regression without the TypeScript harness.
    #[test]
    fn frozen_counts_and_ranges() {
        assert_eq!(PSR1_V1_BIND_LOGICAL_FIELD_COUNT, 26);
        assert_eq!(PSR1_V1_BIND_PHYSICAL_FR_COUNT, 27);
        assert_eq!(
            PSR1_V1_BIND_PHYSICAL_FR_COUNT,
            PSR1_V1_BIND_LOGICAL_FIELD_COUNT + PSR1_V1_W_B11
        );
        assert_eq!(PSR1_V1_N_IN, 2);
        assert_eq!(PSR1_V1_N_OUT, 2);
        assert_eq!(PSR1_V1_N_DOMAIN, 1);
        assert_eq!(
            PSR1_V1_BIND_LOGICAL_FIELD_COUNT,
            12 + 3 * PSR1_V1_N_IN + 2 * PSR1_V1_N_OUT + 4 * PSR1_V1_N_DOMAIN
        );
        assert_eq!(PSR1_V1_BIND_ENCODED_FIELD_GROUPS, 18);
        assert_eq!(PSR1_V1_BIND_GROUP_INSTANCES, 22);
        assert_eq!(PSR1_V1_B01_CONTRACT_ENCODING_VERSION, 1);
        assert_eq!(PSR1_V1_B02_RELATION_ENCODING_VERSION, 2);
        assert_eq!(PSR1_V1_B12_COMPONENT_INDICES, [0, 1, 2, 3, 4, 6]);

        // The five FIELD-node ranges TILE 0..27 exactly once, in order.
        let mut cursor = 0usize;
        for (lo, hi) in PSR1_V1_BIND_NODE_RANGES.iter() {
            assert_eq!(*lo, cursor, "node ranges must be contiguous");
            assert!(hi > lo, "node ranges must be non-empty");
            cursor = *hi;
        }
        assert_eq!(cursor, PSR1_V1_BIND_PHYSICAL_FR_COUNT);
        assert_eq!(PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.len(), cursor);

        // Every node width is inside the frozen whitelist, and the arity bound
        // holds with real headroom.
        for (lo, hi) in PSR1_V1_BIND_NODE_RANGES.iter() {
            let children = hi - lo;
            assert!(PSR1_V1_REQUIRED_WIDTHS.contains(&(children + 2)));
            assert!(children + 1 <= PSR1_V1_BIND_ARITY_BOUND);
        }
    }

    /// The six role tags are DISTINCT, and the two component selectors live in a
    /// separate namespace that must never be merged with them.
    #[test]
    fn role_tags_are_distinct_and_selectors_are_separate() {
        let tags = [
            TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
            TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
            TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
            TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
            TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
            TAG_PSR1_RELATION_BIND_FOLD_ROOT,
        ];
        for i in 0..tags.len() {
            for j in (i + 1)..tags.len() {
                assert_ne!(tags[i], tags[j], "two BIND nodes share a role tag");
            }
        }
        assert_ne!(PSR1_V1_SEL_EFFECT_COMMIT, PSR1_V1_SEL_ACCOUNT_SET);
    }

    /// A 16-byte half is admitted; a canonical Fr at or above 2^128 is NOT.
    #[test]
    fn u128_domain_is_narrower_than_canonicality() {
        let mut max_half = [0u8; 32];
        for b in max_half.iter_mut().skip(16) {
            *b = 0xff;
        }
        assert!(admit_u128_half(&max_half).is_ok());

        // 2^128 exactly: one bit above the domain, still far below r.
        let mut just_over = [0u8; 32];
        just_over[15] = 0x01;
        assert_eq!(admit_u128_half(&just_over), Err(Psr1BindError::U128Range));
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[just_over, [0u8; 32]]], &[]),
            Err(Psr1BindError::U128Range)
        );
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[[0u8; 32], just_over]], &[]),
            Err(Psr1BindError::U128Range)
        );
    }

    /// The comparator admits ONLY canonical slots — ACTIVE AND PADDED ALIKE — and
    /// proves that before any padding or ordering logic runs.
    ///
    /// The regression that motivates it: `r` itself at an ACTIVE slot with
    /// `n_in_active = 1`. It is not the padding constant, so no pad refusal fires,
    /// and there is no second active slot to compare against, so the ordering loop
    /// never runs. Without an explicit canonicality gate the function reports
    /// SUCCESS on a non-canonical encoding.
    #[test]
    fn nullifier_comparator_admits_only_canonical_slots() {
        let r = crate::constants::BN254_FR_MODULUS; // exactly r: the first non-canonical value
        let pad = u64_leaf(CONST_PSR1_V1_SLOT_PAD_NULLIFIER);
        let five = u64_leaf(5);
        let nine = u64_leaf(9);

        // (1) ACTIVE slot carrying r, n_in_active = 1 — the failing class.
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[r, pad], 1),
            Err(Psr1BindError::NonCanonicalFr)
        );

        // (2) INACTIVE slot carrying r. Exempt from the ORDERING, NOT from being a
        //     field element at a fixed BIND position.
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[five, r], 1),
            Err(Psr1BindError::NonCanonicalFr)
        );

        // (3) The canonical shape that motivated (1) still SUCCEEDS, vacuously.
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[five, pad], 1),
            Ok(Psr1NullifierOrder {
                holds: true,
                comparisons: 0,
                vacuous: true
            })
        );

        // (4) A canonical ascending pair at n_in_active = 2 performs EXACTLY ONE
        //     comparison and is NEVER vacuous.
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[five, nine], 2),
            Ok(Psr1NullifierOrder {
                holds: true,
                comparisons: 1,
                vacuous: false
            })
        );

        // And the frozen negatives still refuse for their own causes.
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[five, five], 2),
            Err(Psr1BindError::P2ActivePrefixNotStrictlyAscending)
        );
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[nine, five], 2),
            Err(Psr1BindError::P2ActivePrefixNotStrictlyAscending)
        );
        assert_eq!(
            psr1_v1_nullifier_prefix_strictly_ascending(&[pad, nine], 2),
            Err(Psr1BindError::PadNullifierAsActive)
        );
    }

    // ── B12: RC §11.3 B18 correction (BX, Rust leg) ──────────────────────────

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    /// The pre-correction chain: seeded with the number of HALVES. Kept only as the
    /// counterexample the corrected producer must differ from.
    fn legacy_half_count_chain(halves: &[[u8; 32]]) -> [u8; 32] {
        let sel = u64_leaf(PSR1_V1_SEL_ACCOUNT_SET);
        let mut acc = guarded_fold(
            TAG_PSR1_RELATION_EFFECT_COMMIT,
            &[sel, u64_leaf(halves.len() as u64), [0u8; 32]],
        )
        .unwrap();
        for x in halves {
            acc = guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, acc, *x]).unwrap();
        }
        acc
    }

    #[test]
    fn bx_01_empty_set_value_is_unchanged() {
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[], &[]).unwrap(),
            hex32("04adecfc728a06ff255576db9cb66228efbd8d896c48a97411c05d237ccb01a3")
        );
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[], &[]).unwrap(),
            legacy_half_count_chain(&[])
        );
    }

    #[test]
    fn bx_03_the_seed_is_the_account_count() {
        let (h, l) = (u64_leaf(0x5001), u64_leaf(0x5002));
        let corrected = psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[h, l]], &[]).unwrap();
        assert_eq!(
            corrected,
            hex32("2fc8d93d4685662b16cd72e9575c3e9c9df67e274fdd1f85e6f07bed14019ee0")
        );
        let legacy = legacy_half_count_chain(&[h, l]);
        assert_eq!(
            legacy,
            hex32("1c870dab2584775e0829974731b4f09abb516555f92ac8d7a9e76b88887383aa")
        );
        assert_ne!(corrected, legacy);
        // the corrected chain is seeded with 1 and folds hi then lo
        let sel = u64_leaf(PSR1_V1_SEL_ACCOUNT_SET);
        let mut acc =
            guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, u64_leaf(1), [0u8; 32]]).unwrap();
        acc = guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, acc, h]).unwrap();
        acc = guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, acc, l]).unwrap();
        assert_eq!(corrected, acc);
        // three declared accounts seed with 3, never 6
        let three = [[h, l], [u64_leaf(0x5003), u64_leaf(0x5004)], [u64_leaf(0x5005), u64_leaf(0x5006)]];
        let flat: Vec<[u8; 32]> = three.iter().flat_map(|a| a.iter().copied()).collect();
        assert_ne!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &three, &[]).unwrap(),
            legacy_half_count_chain(&flat)
        );
    }

    #[test]
    fn bx_04_declared_order_matters() {
        let a = [u64_leaf(0x5001), u64_leaf(0x5002)];
        let b = [u64_leaf(0x5003), u64_leaf(0x5004)];
        let c = [u64_leaf(0x5005), u64_leaf(0x5006)];
        assert_ne!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[a, b, c], &[]).unwrap(),
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[b, a, c], &[]).unwrap()
        );
        // hi and lo are ordered within an account too
        assert_ne!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[a[0], a[1]]], &[]).unwrap(),
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[a[1], a[0]]], &[]).unwrap()
        );
    }

    #[test]
    fn bx_05_fee_slots_fold_after_every_account() {
        let a = [u64_leaf(0x5001), u64_leaf(0x5002)];
        let fee = u64_leaf(7);
        let with_fee = psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[a], &[fee]).unwrap();
        let without = psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[a], &[]).unwrap();
        assert_ne!(with_fee, without);
        let sel = u64_leaf(PSR1_V1_SEL_ACCOUNT_SET);
        assert_eq!(
            with_fee,
            guarded_fold(TAG_PSR1_RELATION_EFFECT_COMMIT, &[sel, without, fee]).unwrap()
        );
        assert_ne!(
            with_fee,
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[a], &[u64_leaf(8)]).unwrap()
        );
        // a fee slot does not count as an account
        assert_ne!(
            with_fee,
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[a, [fee, [0u8; 32]]], &[]).unwrap()
        );
    }

    #[test]
    fn bx_06_range_refusals_precede_folding_in_pinned_order() {
        let mut over_128 = [0u8; 32];
        over_128[15] = 0x01;
        let mut over_64 = [0u8; 32];
        over_64[23] = 0x01;
        let ok = u64_leaf(1);
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[over_128, ok]], &[]),
            Err(Psr1BindError::U128Range)
        );
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[ok, ok]], &[over_64]),
            Err(Psr1BindError::U64Range)
        );
        // a u64-range fee with a u128-range half: the half is refused first
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[ok, over_128]], &[over_64]),
            Err(Psr1BindError::U128Range)
        );
        // 2^64 - 1 is a valid fee, 2^128 - 1 a valid half
        let mut max_64 = [0u8; 32];
        for b in max_64.iter_mut().skip(24) {
            *b = 0xff;
        }
        let mut max_128 = [0u8; 32];
        for b in max_128.iter_mut().skip(16) {
            *b = 0xff;
        }
        assert!(psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[[max_128, max_128]], &[max_64]).is_ok());
    }

    #[test]
    fn bx_07_selector_is_checked_first() {
        let mut over_128 = [0u8; 32];
        over_128[0] = 0x01;
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_EFFECT_COMMIT, &[[over_128, over_128]], &[]),
            Err(Psr1BindError::BindSelectorMismatch)
        );
        assert_eq!(
            psr1_v1_b18(PSR1_V1_SEL_EFFECT_COMMIT, &[], &[]),
            Err(Psr1BindError::BindSelectorMismatch)
        );
    }

    #[test]
    fn bx_transport_pairs_halves_and_refuses_an_unpaired_list() {
        let h = |v: u64| {
            let b = u64_leaf(v);
            let mut s = String::new();
            for byte in b.iter() {
                s.push_str(&format!("{:02x}", byte));
            }
            s
        };
        let ok = parity_transport::evaluate_case(&format!("X|B18|18|{},{}|", h(0x5001), h(0x5002)));
        assert_eq!(
            ok,
            "OK|b18=2fc8d93d4685662b16cd72e9575c3e9c9df67e274fdd1f85e6f07bed14019ee0"
        );
        let unpaired = parity_transport::evaluate_case(&format!("X|B18|18|{}|", h(0x5001)));
        assert_eq!(unpaired, "ERR|E19_B18_UNPAIRED_HALVES");
        let four_fields = parity_transport::evaluate_case(&format!("X|B18|18|{}", h(0x5001)));
        assert_eq!(four_fields, "ERR|E18_B18_ARITY");
        // the B17 / SEL0 grammar is unchanged: four fields
        assert_eq!(
            parity_transport::evaluate_case(&format!("X|B17|17|{}|", h(1))),
            "ERR|E15_RS03_ARITY"
        );
    }
}
