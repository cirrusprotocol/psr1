//! PSR-1 Lite V1 identity registry: contract-scoped and relation-scoped.
//!
//! Single Rust-side list of the nine CONTRACT-SCOPED symbolic roles frozen by
//! the PSR-1 Lite V1 Normative Encoding Manifest (NEM) §8.2, and of the nine
//! RELATION-SCOPED roles frozen by NEM §8.5 as closed by relation parameter
//! closure (RS-02 ×6) and the delivery/nullifier joint closure (RS-04),
//! together with the production numeral allocated to each at D1.
//!
//! NEM (sole normative encoding authority for PSR-1 Lite V1):
//!   sha256 6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf
//!
//! This module is IDENTITY ONLY. It declares no hash construction, no fold, no
//! predicate and no runtime behaviour: PSR-1 Lite has no implementation in this
//! repository and this allocation does not create one. Constants-and-tests only,
//! nothing here is reachable from any instruction handler (same discipline as
//! `crate::domain_tags`).
//!
//! TypeScript mirror: `lib/zk_indexer/psr1_identity_registry.ts` (same NEM role
//! ids, names, namespaces and values; pinned by `tests/psr1_identity_registry.ts`,
//! which also reads this file directly, and by the tests below).
//!
//! ── Two numeric namespaces, kept separate (NEM §8.2, §10, §16.3) ─────────────
//!
//! `DomainTagNumeralSpace` — the numeral space already occupied by the adapter
//!   layer's position-0 Poseidon domain tags 1..=8 (`crate::domain_tags`). Eight
//!   of the nine roles allocate here, and the NEM requires each to be unique from
//!   every sibling role AND from the existing tags 1..=8. Six of them are
//!   position-0 Poseidon domain tags; two are RESERVED SLOT-PADDING CONSTANTS —
//!   reserved numerals in the same uniqueness namespace that are NOT position-0
//!   tags and are therefore NOT registered in `DOMAIN_TAG_REGISTRY`.
//!
//! `ContractEncodingVersionNamespace` — a separate version-identity namespace
//!   established by the contract-scoped allocation (NEM §10.2: the repository had
//!   none). CS-09 is a VERSION IDENTIFIER, not a Poseidon domain tag; the NEM
//!   requires it be unique from every other version identifier, and does NOT place
//!   it in the domain-tag numeral space. It therefore consumes no domain tag.
//!
//! `RelationEncodingVersionNamespace` — the relation axis of the same
//!   version-identity concept, established by the relation-scoped allocation.
//!   RS-01 is the B02 relation-encoding/VK version identity and is likewise NOT a
//!   Poseidon domain tag. The two version axes are NAMED SEPARATELY but share ONE
//!   uniqueness scope: NEM §8.2's CS-09 row requires the contract identifier be
//!   unique from "every other version identifier, in particular
//!   ID_PSR1_RELATION_ENCODING_VERSION_*". That is why RS-01 is 2 and not 1.
//!
//! Cross-axis version uniqueness is a CHECK AT ALLOCATION TIME, not a counter
//! rewrite. `NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION` keeps its axis-local
//! invariant, max(allocated contract-axis version ids) + 1 = 2; a future contract
//! allocation must consult the union of both axes and skip the occupied 2 to the
//! next legal numeral, 3. No relation-axis next counter is declared: none is
//! required, and inventing one would assert a carrier choice no authority makes.
//!
//! Allocation rule: numerals are allocated once, in frozen CS-01..CS-09 order,
//! from the next unused value in the role's own namespace. They are never reused
//! and never renumbered — a renumbered identity is a different leaf family, not
//! an edit (NEM §17). `crate::domain_tags::NEXT_AVAILABLE_DOMAIN_TAG` is advanced
//! past the ENTIRE contract-scoped block (NEM §16.3).
//!
//! RELATION-SCOPED roles (NEM §8.5) are now allocated. Their precondition —
//! relation parameter closure, which fixes `(N_IN, N_OUT, N_DOMAIN) = (2, 2, 1)`
//! and therefore the six-node BIND fold topology that determines RS-02's
//! cardinality — is satisfied. `PSR1_LITE_V1_RELATION_SCOPED_REGISTRY` holds the
//! nine roles in frozen RS register order: RS-01, RS-02-01…RS-02-06 in BIND
//! topology order N1…N6, RS-03, RS-04. The sub-block was EXTENDED, never
//! renumbered: no contract-scoped numeral moved.

// Identity-only module: consumed by the tests below and by the TypeScript mirror
// test, not by any handler (same pattern as `crate::domain_tags`).
#![allow(dead_code)]

// ── D2 product parameter closure, recorded with the identity it versions ───────
// PSR1_LITE_D2_CLOSED_K2. The contract-encoding version identity CS-09 is the
// identity of EXACTLY this leaf family; a different K is a different leaf family
// requiring a distinct contract-encoding version identity (NEM §7.5, §10.1).
pub const PSR1_LITE_V1_K: u64 = 2;
pub const PSR1_LITE_V1_GSCRIPT_ATOM_COUNT: usize = 5; // 2K + 1
pub const PSR1_LITE_V1_LEAF_ATOM_COUNT: usize = 9; // 2K + 5

/// SHA-256 of the frozen NEM these numerals are meaningful relative to.
pub const PSR1_LITE_V1_NEM_SHA256: &str =
    "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf";

// ── Contract-scoped numerals (NEM §8.2) ───────────────────────────────────────
// Allocated at D1 in frozen CS order from NEXT_AVAILABLE_DOMAIN_TAG = 9.
// Six position-0 Poseidon domain tag roles:
pub const TAG_PSR1_V1_GSCRIPT_FOLD: u64 = 9; // CS-01
pub const TAG_PSR1_V1_LEAF_COMMIT: u64 = 10; // CS-02
pub const TAG_PSR1_V1_NULLIFIER_DERIVE: u64 = 11; // CS-03
pub const TAG_PSR1_V1_DOM_ID: u64 = 12; // CS-04
pub const TAG_PSR1_V1_TID: u64 = 15; // CS-07
pub const TAG_PSR1_V1_OUTPUT_DERIVE: u64 = 16; // CS-08

// Two reserved slot-padding constants. Reserved in the SAME uniqueness namespace
// as the domain tags (NEM §8.2 requires uniqueness from the existing tags 1..=8
// and from every sibling role) but NOT position-0 tags: they are the canonical
// constants carried at inactive BIND input/output slots.
pub const CONST_PSR1_V1_SLOT_PAD_COMMITMENT: u64 = 13; // CS-05, the architecture's C_PAD
pub const CONST_PSR1_V1_SLOT_PAD_NULLIFIER: u64 = 14; // CS-06

// One contract-encoding version identifier, in its own version-identity
// namespace. First identity on the contract axis.
pub const ID_PSR1_CONTRACT_ENCODING_VERSION_V1: u64 = 1; // CS-09

/// Smallest unused value on the contract-encoding version axis. Pinned by tests
/// to max(allocated contract-axis version ids) + 1.
pub const NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION: u64 = 2;

// ── Relation-scoped numerals (NEM §8.5) ───────────────────────────────────────
// Allocated at relation-scoped D1 in frozen RS register order. The six RS-02
// roles run in BIND fold topology order N1..N6, which is the positional child
// order of N6; RS-03 then RS-04 follow, as the frozen register table orders them.
//
// One relation-encoding version identifier, in the relation version-identity
// namespace. NOT a Poseidon domain tag and NOT drawn from the tag space: it is 2
// because contract version identity 1 already occupies the shared version-identity
// uniqueness scope (NEM §8.2, CS-09 row).
pub const ID_PSR1_RELATION_ENCODING_VERSION_V1: u64 = 2; // RS-01

// Eight position-0 Poseidon domain tag roles, contiguous from the pre-allocation
// NEXT_AVAILABLE_DOMAIN_TAG = 17. Six BIND fold nodes, then the effect commit and
// payload commit roles.
pub const TAG_PSR1_RELATION_BIND_FOLD_IDENTITY: u64 = 17; // RS-02-01, node N1
pub const TAG_PSR1_RELATION_BIND_FOLD_INPUTS: u64 = 18; // RS-02-02, node N2
pub const TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS: u64 = 19; // RS-02-03, node N3
pub const TAG_PSR1_RELATION_BIND_FOLD_CONTEXT: u64 = 20; // RS-02-04, node N4
pub const TAG_PSR1_RELATION_BIND_FOLD_EFFECTS: u64 = 21; // RS-02-05, node N5
pub const TAG_PSR1_RELATION_BIND_FOLD_ROOT: u64 = 22; // RS-02-06, node N6 = BIND
pub const TAG_PSR1_RELATION_EFFECT_COMMIT: u64 = 23; // RS-03, B17 and B18
pub const TAG_PSR1_RELATION_PAYLOAD_COMMIT: u64 = 24; // RS-04, B12

/// Which numeric namespace a role's numeral is allocated from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Psr1Namespace {
    /// Shared with the adapter layer's position-0 Poseidon domain tags 1..=8.
    DomainTagNumeralSpace,
    /// Version-identity namespace, contract axis. Established by the
    /// contract-scoped allocation.
    ContractEncodingVersionNamespace,
    /// Version-identity namespace, relation axis. Established by the
    /// relation-scoped allocation. Shares ONE uniqueness scope with the contract
    /// axis (NEM §8.2, CS-09 row) while staying a separately named axis.
    RelationEncodingVersionNamespace,
}

/// What kind of object the numeral names. Distinct from the namespace: two of the
/// reserved constants share the domain-tag numeral space without being tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Psr1RoleClass {
    /// Position-0 Poseidon domain-separation tag.
    PoseidonDomainTag,
    /// Reserved canonical constant at an inactive transition slot. Never a tag.
    ReservedSlotPaddingConstant,
    /// Contract-encoding version identity. Never a tag.
    ContractEncodingVersionIdentifier,
    /// Relation-encoding version identity, BIND field B02. Never a tag.
    RelationEncodingVersionIdentifier,
}

/// One frozen PSR-1 Lite V1 identity role and the numeral allocated to it.
#[derive(Debug, Clone, Copy)]
pub struct Psr1IdentityEntry {
    /// NEM role id, e.g. "CS-01" or "RS-02-01". Fixes the frozen allocation order.
    pub nem_role: &'static str,
    /// Symbolic role name exactly as frozen by the NEM.
    pub name: &'static str,
    pub value: u64,
    pub namespace: Psr1Namespace,
    pub class: Psr1RoleClass,
    /// The exact collision the role prevents (NEM §8.2, abbreviated).
    pub role: &'static str,
}

/// The nine contract-scoped roles, in frozen NEM order CS-01 .. CS-09.
pub const PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY: [Psr1IdentityEntry; 9] = [
    Psr1IdentityEntry {
        nem_role: "CS-01",
        name: "TAG_PSR1_V1_GSCRIPT_FOLD",
        value: TAG_PSR1_V1_GSCRIPT_FOLD,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "schedule (Gscript) fold node; separates a schedule subtree root from a leaf commitment",
    },
    Psr1IdentityEntry {
        nem_role: "CS-02",
        name: "TAG_PSR1_V1_LEAF_COMMIT",
        value: TAG_PSR1_V1_LEAF_COMMIT,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "leaf commitment root; separates COMMIT(theta) from note leaves (TAG_LEAF) and tree nodes (TAG_NODE)",
    },
    Psr1IdentityEntry {
        nem_role: "CS-03",
        name: "TAG_PSR1_V1_NULLIFIER_DERIVE",
        value: TAG_PSR1_V1_NULLIFIER_DERIVE,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "PSR nullifier derivation; separates it from GLOBAL_NULLIFIER_V1 (TAG_NULLIFIER)",
    },
    Psr1IdentityEntry {
        nem_role: "CS-04",
        name: "TAG_PSR1_V1_DOM_ID",
        value: TAG_PSR1_V1_DOM_ID,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "PSR asset/backing-domain identity namespace; prevents cross-primitive domain confusion",
    },
    Psr1IdentityEntry {
        nem_role: "CS-05",
        name: "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
        value: CONST_PSR1_V1_SLOT_PAD_COMMITMENT,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::ReservedSlotPaddingConstant,
        role: "C_PAD: canonical constant at an inactive OUTPUT slot; must never be mistaken for a live commitment",
    },
    Psr1IdentityEntry {
        nem_role: "CS-06",
        name: "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
        value: CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::ReservedSlotPaddingConstant,
        role: "canonical constant at an inactive INPUT slot; PROHIBITED as an active nullifier",
    },
    Psr1IdentityEntry {
        nem_role: "CS-07",
        name: "TAG_PSR1_V1_TID",
        value: TAG_PSR1_V1_TID,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "transition replay identity; one stable deployment-scoped replay namespace, never re-versioned",
    },
    Psr1IdentityEntry {
        nem_role: "CS-08",
        name: "TAG_PSR1_V1_OUTPUT_DERIVE",
        value: TAG_PSR1_V1_OUTPUT_DERIVE,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "ctx derivation-separation tag for per-output (r_o, nk_o); MUST be distinct from TAG_PSR1_V1_TID",
    },
    Psr1IdentityEntry {
        nem_role: "CS-09",
        name: "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
        value: ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
        namespace: Psr1Namespace::ContractEncodingVersionNamespace,
        class: Psr1RoleClass::ContractEncodingVersionIdentifier,
        role: "BIND field B01: contract-encoding version identity; prevents a V1 leaf being read under another K, atom order or fold topology",
    },
];

/// The nine relation-scoped roles, in frozen NEM §8.5 register order: RS-01,
/// RS-02-01..RS-02-06 (BIND fold topology order N1..N6), RS-03, RS-04.
///
/// Allocated once relation parameter closure fixed `(N_IN, N_OUT, N_DOMAIN)` and
/// therefore the BIND fold topology that determines RS-02's cardinality. Nothing
/// here is ever renumbered: a later relation-encoding version EXTENDS the block.
pub const PSR1_LITE_V1_RELATION_SCOPED_REGISTRY: [Psr1IdentityEntry; 9] = [
    Psr1IdentityEntry {
        nem_role: "RS-01",
        name: "ID_PSR1_RELATION_ENCODING_VERSION_V1",
        value: ID_PSR1_RELATION_ENCODING_VERSION_V1,
        namespace: Psr1Namespace::RelationEncodingVersionNamespace,
        class: Psr1RoleClass::RelationEncodingVersionIdentifier,
        role: "BIND field B02: relation-encoding version identity; selects the verifying key and closes cross-relation replay",
    },
    Psr1IdentityEntry {
        nem_role: "RS-02-01",
        name: "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
        value: TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "BIND fold node N1 (IDENTITY); prevents an identity digest being presented as another subtree, as COMMIT(theta), or as a TID",
    },
    Psr1IdentityEntry {
        nem_role: "RS-02-02",
        name: "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
        value: TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "BIND fold node N2 (INPUTS); prevents an input digest being presented as the effects digest — the two nodes have identical arity",
    },
    Psr1IdentityEntry {
        nem_role: "RS-02-03",
        name: "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
        value: TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "BIND fold node N3 (OUTPUTS); prevents an output digest being presented as the BIND root or as a leaf commitment — all three share an arity",
    },
    Psr1IdentityEntry {
        nem_role: "RS-02-04",
        name: "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
        value: TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "BIND fold node N4 (CONTEXT); prevents a context digest being presented as an identity or output digest",
    },
    Psr1IdentityEntry {
        nem_role: "RS-02-05",
        name: "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
        value: TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "BIND fold node N5 (EFFECTS); prevents an effect digest being presented as an input digest, which would let measured backing be read as consumed material",
    },
    Psr1IdentityEntry {
        nem_role: "RS-02-06",
        name: "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
        value: TAG_PSR1_RELATION_BIND_FOLD_ROOT,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "BIND fold node N6 (ROOT), which is BIND itself; prevents a BIND root being presented as a subtree digest, a leaf commitment, or a TID",
    },
    Psr1IdentityEntry {
        nem_role: "RS-03",
        name: "TAG_PSR1_RELATION_EFFECT_COMMIT",
        value: TAG_PSR1_RELATION_EFFECT_COMMIT,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "recomputed measured-effect (B17) and account-set (B18) commitments, separated from each other by a component selector at a later preimage position",
    },
    Psr1IdentityEntry {
        nem_role: "RS-04",
        name: "TAG_PSR1_RELATION_PAYLOAD_COMMIT",
        value: TAG_PSR1_RELATION_PAYLOAD_COMMIT,
        namespace: Psr1Namespace::DomainTagNumeralSpace,
        class: Psr1RoleClass::PoseidonDomainTag,
        role: "per-output delivery payload commitment (B12); distinct from RS-03 effects and from the CS-02 leaf commitment",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    // The adapter-layer registry this allocation must stay disjoint from. Only
    // the tests read it, so the import lives here rather than at module scope.
    use crate::domain_tags::DOMAIN_TAG_REGISTRY;

    // Pre-allocation state of the shared numeral space, recorded so the block's
    // start is pinned rather than inferred.
    const PRE_ALLOCATION_NEXT_AVAILABLE_DOMAIN_TAG: u64 = 9;

    fn domain_tag_space_values() -> Vec<u64> {
        PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
            .iter()
            .filter(|e| e.namespace == Psr1Namespace::DomainTagNumeralSpace)
            .map(|e| e.value)
            .collect()
    }

    // Every PSR-1 numeral drawn from the shared tag space, contract- and
    // relation-scoped. This is the set the shared next-available counter spans.
    fn all_psr1_domain_tag_space_values() -> Vec<u64> {
        PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
            .iter()
            .chain(PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.iter())
            .filter(|e| e.namespace == Psr1Namespace::DomainTagNumeralSpace)
            .map(|e| e.value)
            .collect()
    }

    // Every allocated version identifier, both axes. NEM §8.2's CS-09 row makes
    // this ONE uniqueness scope even though the axes are named separately.
    fn all_version_identifier_values() -> Vec<u64> {
        PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
            .iter()
            .chain(PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.iter())
            .filter(|e| {
                e.namespace == Psr1Namespace::ContractEncodingVersionNamespace
                    || e.namespace == Psr1Namespace::RelationEncodingVersionNamespace
            })
            .map(|e| e.value)
            .collect()
    }

    // Smallest positive numeral no version identifier on EITHER axis occupies.
    // This is the allocation-time check the axis-local counters do not perform.
    fn next_legal_version_numeral() -> u64 {
        let occupied = all_version_identifier_values();
        (1u64..).find(|c| !occupied.contains(c)).unwrap()
    }

    // 1. The contract-scoped role count and class breakdown are exactly the frozen
    //    NEM cardinality: 9 roles = 6 Poseidon tags + 2 reserved constants + 1
    //    version identifier. A tenth role, or a reclassified one, fails here.
    #[test]
    fn contract_scoped_role_count_matches_frozen_nem() {
        assert_eq!(PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.len(), 9);
        let count = |class| {
            PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
                .iter()
                .filter(|e| e.class == class)
                .count()
        };
        assert_eq!(count(Psr1RoleClass::PoseidonDomainTag), 6);
        assert_eq!(count(Psr1RoleClass::ReservedSlotPaddingConstant), 2);
        assert_eq!(count(Psr1RoleClass::ContractEncodingVersionIdentifier), 1);
    }

    // 2. Exact NEM role -> name -> value pins in frozen CS order. These numerals
    //    are identity-frozen; renumbering any of them is a new leaf family, not an
    //    edit, and must fail loudly.
    #[test]
    fn registry_pins_exact_frozen_roles_and_values() {
        let expected: [(&str, &str, u64); 9] = [
            ("CS-01", "TAG_PSR1_V1_GSCRIPT_FOLD", 9),
            ("CS-02", "TAG_PSR1_V1_LEAF_COMMIT", 10),
            ("CS-03", "TAG_PSR1_V1_NULLIFIER_DERIVE", 11),
            ("CS-04", "TAG_PSR1_V1_DOM_ID", 12),
            ("CS-05", "CONST_PSR1_V1_SLOT_PAD_COMMITMENT", 13),
            ("CS-06", "CONST_PSR1_V1_SLOT_PAD_NULLIFIER", 14),
            ("CS-07", "TAG_PSR1_V1_TID", 15),
            ("CS-08", "TAG_PSR1_V1_OUTPUT_DERIVE", 16),
            ("CS-09", "ID_PSR1_CONTRACT_ENCODING_VERSION_V1", 1),
        ];
        assert_eq!(PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.len(), expected.len());
        for (entry, (nem_role, name, value)) in
            PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.iter().zip(expected.iter())
        {
            assert_eq!(&entry.nem_role, nem_role, "frozen CS ordering changed");
            assert_eq!(&entry.name, name, "{nem_role} role name changed");
            assert_eq!(
                &entry.value, value,
                "{name} renumbered — identity-frozen value"
            );
        }
    }

    // 3. Uniqueness INSIDE each numeric namespace. The two namespaces are counted
    //    separately on purpose: CS-09 = 1 is not a collision with TAG_NULLIFIER = 1
    //    because it is not in the domain-tag numeral space at all.
    #[test]
    fn values_are_unique_within_each_namespace() {
        for ns in [
            Psr1Namespace::DomainTagNumeralSpace,
            Psr1Namespace::ContractEncodingVersionNamespace,
        ] {
            let values: Vec<u64> = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
                .iter()
                .filter(|e| e.namespace == ns)
                .map(|e| e.value)
                .collect();
            for i in 0..values.len() {
                for j in (i + 1)..values.len() {
                    assert_ne!(values[i], values[j], "{ns:?} collision at {}", values[i]);
                }
            }
        }
    }

    // 4. No PSR-1 numeral collides with an existing adapter-layer domain tag, and
    //    no existing tag was consumed. This is the NEM's "MUST_BE_UNIQUE_FROM ...
    //    existing 1..=8" requirement, checked against the live registry rather than
    //    a hardcoded list.
    #[test]
    fn domain_tag_numeral_space_is_disjoint_from_existing_tags() {
        let existing: Vec<u64> = DOMAIN_TAG_REGISTRY
            .iter()
            .map(|(_, value, _, _)| *value)
            .collect();
        for value in domain_tag_space_values() {
            assert!(
                !existing.contains(&value),
                "PSR-1 numeral {value} collides with an existing domain tag"
            );
        }
    }

    // 5. The contract-scoped block occupies a contiguous run starting at the
    //    pre-allocation next-available value, in frozen CS order. Contiguity is
    //    what makes "the counter advanced past the ENTIRE block" checkable.
    #[test]
    fn domain_tag_space_block_is_contiguous_from_pre_allocation_next_available() {
        let values = domain_tag_space_values();
        assert_eq!(values.len(), 8);
        for (offset, value) in values.iter().enumerate() {
            assert_eq!(
                *value,
                PRE_ALLOCATION_NEXT_AVAILABLE_DOMAIN_TAG + offset as u64,
                "contract-scoped block is not contiguous in frozen CS order"
            );
        }
    }

    // 6. The reserved slot-padding constants are NOT position-0 tags and are
    //    therefore absent from DOMAIN_TAG_REGISTRY, while still occupying their
    //    reserved numerals. Registering one as a tag would overload a numeral
    //    across two semantically distinct frozen roles.
    #[test]
    fn reserved_constants_are_not_registered_as_position_zero_tags() {
        for entry in PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
            .iter()
            .filter(|e| e.class == Psr1RoleClass::ReservedSlotPaddingConstant)
        {
            assert!(
                !DOMAIN_TAG_REGISTRY
                    .iter()
                    .any(|(_, value, _, _)| *value == entry.value),
                "{} is a reserved constant, not a position-0 domain tag",
                entry.name
            );
        }
    }

    // 7. The version identifier lives in its own namespace and consumes no domain
    //    tag; the contract axis holds exactly one identity and its next-available
    //    value is max + 1.
    #[test]
    fn contract_encoding_version_identity_is_separately_namespaced() {
        let version_ids: Vec<&Psr1IdentityEntry> = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
            .iter()
            .filter(|e| e.namespace == Psr1Namespace::ContractEncodingVersionNamespace)
            .collect();
        assert_eq!(version_ids.len(), 1);
        assert_eq!(version_ids[0].nem_role, "CS-09");
        assert_eq!(
            version_ids[0].class,
            Psr1RoleClass::ContractEncodingVersionIdentifier
        );
        assert_eq!(version_ids[0].value, ID_PSR1_CONTRACT_ENCODING_VERSION_V1);
        let max = version_ids.iter().map(|e| e.value).max().unwrap();
        assert_eq!(NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION, max + 1);
    }

    // 8. K = 2 metadata is exact and is associated with the contract-encoding
    //    version identity this allocation establishes. A different K is a
    //    different leaf family and a different version identity.
    #[test]
    fn k2_metadata_is_exact() {
        assert_eq!(PSR1_LITE_V1_K, 2);
        assert_eq!(
            PSR1_LITE_V1_GSCRIPT_ATOM_COUNT,
            (2 * PSR1_LITE_V1_K + 1) as usize
        );
        assert_eq!(
            PSR1_LITE_V1_LEAF_ATOM_COUNT,
            (2 * PSR1_LITE_V1_K + 5) as usize
        );
        assert_eq!(PSR1_LITE_V1_GSCRIPT_ATOM_COUNT, 5);
        assert_eq!(PSR1_LITE_V1_LEAF_ATOM_COUNT, 9);
        assert_eq!(PSR1_LITE_V1_NEM_SHA256.len(), 64);
    }

    // 9. The relation-scoped role count and class breakdown are exactly the frozen
    //    NEM §8.5 cardinality as closed by relation parameter closure and the
    //    delivery/nullifier joint closure: 9 roles = 8 Poseidon tags + 1 relation
    //    version identifier. A tenth role, or a reclassified one, fails here.
    //
    //    This REPLACES the pre-D1 guard that pinned the registry empty. That guard
    //    existed only because RS-02's cardinality was a function of unselected
    //    arities; the arities are now closed, so the guard's sole precondition is
    //    satisfied and it is superseded by these positive assertions.
    #[test]
    fn relation_scoped_role_count_matches_frozen_nem() {
        assert_eq!(PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.len(), 9);
        let count = |class| {
            PSR1_LITE_V1_RELATION_SCOPED_REGISTRY
                .iter()
                .filter(|e| e.class == class)
                .count()
        };
        assert_eq!(count(Psr1RoleClass::PoseidonDomainTag), 8);
        assert_eq!(count(Psr1RoleClass::RelationEncodingVersionIdentifier), 1);
        assert_eq!(count(Psr1RoleClass::ReservedSlotPaddingConstant), 0);
    }

    // 10. Exact NEM role -> name -> value pins in frozen RS register order: RS-01,
    //     then the six RS-02 roles in BIND fold topology order N1..N6, then RS-03,
    //     then RS-04. These numerals are identity-frozen exactly as the CS block's
    //     are; renumbering any of them is a different relation encoding.
    #[test]
    fn relation_registry_pins_exact_frozen_roles_and_values() {
        let expected: [(&str, &str, u64); 9] = [
            ("RS-01", "ID_PSR1_RELATION_ENCODING_VERSION_V1", 2),
            ("RS-02-01", "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY", 17),
            ("RS-02-02", "TAG_PSR1_RELATION_BIND_FOLD_INPUTS", 18),
            ("RS-02-03", "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS", 19),
            ("RS-02-04", "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT", 20),
            ("RS-02-05", "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS", 21),
            ("RS-02-06", "TAG_PSR1_RELATION_BIND_FOLD_ROOT", 22),
            ("RS-03", "TAG_PSR1_RELATION_EFFECT_COMMIT", 23),
            ("RS-04", "TAG_PSR1_RELATION_PAYLOAD_COMMIT", 24),
        ];
        assert_eq!(PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.len(), expected.len());
        for (entry, (nem_role, name, value)) in
            PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.iter().zip(expected.iter())
        {
            assert_eq!(&entry.nem_role, nem_role, "frozen RS ordering changed");
            assert_eq!(&entry.name, name, "{nem_role} role name changed");
            assert_eq!(
                &entry.value, value,
                "{name} renumbered — identity-frozen value"
            );
        }
    }

    // 11. The eight relation tag-space roles occupy a contiguous run from the
    //     pre-allocation next-available value 17, in frozen RS order, and none
    //     collides with a contract-scoped role or an existing adapter tag.
    #[test]
    fn relation_tag_space_block_is_contiguous_and_disjoint() {
        const PRE_ALLOCATION_NEXT_AVAILABLE_RELATION_TAG: u64 = 17;
        let relation_tags: Vec<u64> = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY
            .iter()
            .filter(|e| e.namespace == Psr1Namespace::DomainTagNumeralSpace)
            .map(|e| e.value)
            .collect();
        assert_eq!(relation_tags.len(), 8);
        for (offset, value) in relation_tags.iter().enumerate() {
            assert_eq!(
                *value,
                PRE_ALLOCATION_NEXT_AVAILABLE_RELATION_TAG + offset as u64,
                "relation-scoped block is not contiguous in frozen RS order"
            );
        }

        let earlier: Vec<u64> = DOMAIN_TAG_REGISTRY
            .iter()
            .map(|(_, value, _, _)| *value)
            .chain(domain_tag_space_values())
            .collect();
        for value in &relation_tags {
            assert!(
                !earlier.contains(value),
                "relation numeral {value} collides with an earlier shared-space value"
            );
        }
    }

    // 12. The shared tag numeral space holds no duplicate across ALL registries
    //     that draw from it: adapter tags, the contract block, the relation block.
    #[test]
    fn shared_tag_numeral_space_has_no_duplicates() {
        let mut values: Vec<u64> = DOMAIN_TAG_REGISTRY
            .iter()
            .map(|(_, value, _, _)| *value)
            .chain(all_psr1_domain_tag_space_values())
            .collect();
        assert_eq!(values.len(), 24);
        values.sort_unstable();
        for window in values.windows(2) {
            assert_ne!(
                window[0], window[1],
                "shared tag numeral space collision at {}",
                window[0]
            );
        }
        assert_eq!(*values.first().unwrap(), 1);
        assert_eq!(*values.last().unwrap(), 24);
    }

    // 13. The relation-encoding version identity lives on its own named axis, is
    //     never a Poseidon domain tag, and consumes no domain tag.
    #[test]
    fn relation_encoding_version_identity_is_separately_namespaced() {
        let version_ids: Vec<&Psr1IdentityEntry> = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY
            .iter()
            .filter(|e| e.namespace == Psr1Namespace::RelationEncodingVersionNamespace)
            .collect();
        assert_eq!(version_ids.len(), 1);
        assert_eq!(version_ids[0].nem_role, "RS-01");
        assert_eq!(
            version_ids[0].class,
            Psr1RoleClass::RelationEncodingVersionIdentifier
        );
        assert_eq!(version_ids[0].value, ID_PSR1_RELATION_ENCODING_VERSION_V1);
        assert!(
            !all_psr1_domain_tag_space_values()
                .contains(&ID_PSR1_RELATION_ENCODING_VERSION_V1),
            "the relation version identity must consume no domain tag"
        );
    }

    // 14. Cross-axis version-identifier uniqueness (NEM §8.2, CS-09 row: unique
    //     from "every other version identifier, in particular
    //     ID_PSR1_RELATION_ENCODING_VERSION_*"). Contract 1 and relation 2 are
    //     permanently pinned and no future version identity may reuse either.
    #[test]
    fn version_identifiers_are_unique_across_both_axes() {
        let values = all_version_identifier_values();
        assert_eq!(values.len(), 2);
        assert!(values.contains(&ID_PSR1_CONTRACT_ENCODING_VERSION_V1));
        assert!(values.contains(&ID_PSR1_RELATION_ENCODING_VERSION_V1));
        assert_ne!(
            ID_PSR1_CONTRACT_ENCODING_VERSION_V1, ID_PSR1_RELATION_ENCODING_VERSION_V1,
            "contract and relation version identifiers share one uniqueness scope"
        );
        assert_eq!(ID_PSR1_CONTRACT_ENCODING_VERSION_V1, 1);
        assert_eq!(ID_PSR1_RELATION_ENCODING_VERSION_V1, 2);
    }

    // 15. The axis-local counter and the globally legal next numeral are DIFFERENT
    //     quantities, and the difference is now observable.
    //
    //     NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION keeps its published axis-local
    //     invariant, max(contract-axis ids) + 1 = 2. It is NOT advanced merely
    //     because the relation axis now owns 2. But 2 is occupied in the shared
    //     version-identity uniqueness scope, so a future version allocation on
    //     EITHER axis must run the cross-axis check and skip to the next legal
    //     numeral, 3. No relation-axis next counter is declared at all.
    #[test]
    fn version_counter_is_axis_local_while_legal_next_is_cross_axis() {
        let contract_axis_max = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY
            .iter()
            .filter(|e| e.namespace == Psr1Namespace::ContractEncodingVersionNamespace)
            .map(|e| e.value)
            .max()
            .unwrap();
        assert_eq!(NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION, contract_axis_max + 1);
        assert_eq!(NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION, 2);

        // The axis-local candidate is no longer legal: relation V1 owns it.
        assert!(
            all_version_identifier_values()
                .contains(&NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION),
            "the axis-local candidate must be checked against the union at use"
        );
        assert_eq!(next_legal_version_numeral(), 3);
    }
}
