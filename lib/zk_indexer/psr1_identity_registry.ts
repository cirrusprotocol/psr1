// PSR-1 Lite V1 identity registry: contract-scoped and relation-scoped.
//
// Single TypeScript-side list of the nine CONTRACT-SCOPED symbolic roles frozen
// by the PSR-1 Lite V1 Normative Encoding Manifest (NEM) §8.2, and of the nine
// RELATION-SCOPED roles frozen by NEM §8.5 as closed by relation parameter
// closure (RS-02 ×6) and the delivery/nullifier joint closure (RS-04), together
// with the production numeral allocated to each at D1.
//
// NEM (sole normative encoding authority for PSR-1 Lite V1):
//   sha256 6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf
//
// This module is IDENTITY ONLY. It declares no hash construction, no fold, no
// predicate and no runtime behaviour: PSR-1 Lite has no implementation in this
// repository and this allocation does not create one. Values are declared here
// rather than in ./constants because no PSR-1 witness or indexer code consumes
// them (the same reason TAG_NULLIFIER/TAG_LEAF/TAG_NODE are declared directly in
// the Rust mirror).
//
// Rust mirror: programs/shielded_pool_anchor/src/psr1_identity.rs (must list the
// same NEM role ids, names, namespaces and values; pinned by
// tests/psr1_identity_registry.ts, which reads the Rust file directly).
//
// ── Two numeric namespaces, kept separate (NEM §8.2, §10, §16.3) ──────────────
//
// DOMAIN_TAG_NUMERAL_SPACE — the numeral space already occupied by the adapter
//   layer's position-0 Poseidon domain tags 1..8 (./domain_tag_registry). Eight
//   of the nine roles allocate here, and the NEM requires each to be unique from
//   every sibling role AND from the existing tags 1..8. Six of them are position-0
//   Poseidon domain tags; two are RESERVED SLOT-PADDING CONSTANTS — reserved
//   numerals in the same uniqueness namespace that are NOT position-0 tags and are
//   therefore NOT registered in DOMAIN_TAG_REGISTRY.
//
// CONTRACT_ENCODING_VERSION_NAMESPACE — a separate version-identity namespace
//   established by the contract-scoped allocation (NEM §10.2: the repository had
//   none). CS-09 is a VERSION IDENTIFIER, not a Poseidon domain tag; the NEM
//   requires it be unique from every other version identifier, and does NOT place
//   it in the domain-tag numeral space. It therefore consumes no domain tag.
//
// RELATION_ENCODING_VERSION_NAMESPACE — the relation axis of the same
//   version-identity concept, established by the relation-scoped allocation.
//   RS-01 is the B02 relation-encoding/VK version identity and is likewise NOT a
//   Poseidon domain tag. The two version axes are NAMED SEPARATELY but share ONE
//   uniqueness scope: NEM §8.2's CS-09 row requires the contract identifier be
//   unique from "every other version identifier, in particular
//   ID_PSR1_RELATION_ENCODING_VERSION_*". That is why RS-01 is 2 and not 1.
//
// Cross-axis version uniqueness is a CHECK AT ALLOCATION TIME, not a counter
// rewrite. NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION keeps its axis-local
// invariant, max(allocated contract-axis version ids) + 1 = 2; a future contract
// allocation must consult the union of both axes and skip the occupied 2 to the
// next legal numeral, 3. No relation-axis next counter is declared: none is
// required, and inventing one would assert a carrier choice no authority makes.
//
// Allocation rule: numerals are allocated once, in frozen CS-01..CS-09 order,
// from the next unused value in the role's own namespace. They are never reused
// and never renumbered — a renumbered identity is a different leaf family, not an
// edit (NEM §17). NEXT_AVAILABLE_DOMAIN_TAG is advanced past the ENTIRE
// contract-scoped block (NEM §16.3).
//
// RELATION-SCOPED roles (NEM §8.5) are now allocated. Their precondition —
// relation parameter closure, which fixes (N_IN, N_OUT, N_DOMAIN) = (2, 2, 1) and
// therefore the six-node BIND fold topology that determines RS-02's cardinality —
// is satisfied. PSR1_LITE_V1_RELATION_SCOPED_REGISTRY holds the nine roles in
// frozen RS register order: RS-01, RS-02-01…RS-02-06 in BIND topology order
// N1…N6, RS-03, RS-04. The sub-block was EXTENDED, never renumbered: no
// contract-scoped numeral moved.

// ── D2 product parameter closure, recorded with the identity it versions ───────
// PSR1_LITE_D2_CLOSED_K2. The contract-encoding version identity CS-09 is the
// identity of EXACTLY this leaf family; a different K is a different leaf family
// requiring a distinct contract-encoding version identity (NEM §7.5, §10.1).
export const PSR1_LITE_V1_K = 2n;
export const PSR1_LITE_V1_GSCRIPT_ATOM_COUNT = 5; // 2K + 1
export const PSR1_LITE_V1_LEAF_ATOM_COUNT = 9; // 2K + 5

// SHA-256 of the frozen NEM these numerals are meaningful relative to.
export const PSR1_LITE_V1_NEM_SHA256 =
  "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf";

// ── Contract-scoped numerals (NEM §8.2) ───────────────────────────────────────
// Allocated at D1 in frozen CS order from NEXT_AVAILABLE_DOMAIN_TAG = 9.
// Six position-0 Poseidon domain tag roles:
export const TAG_PSR1_V1_GSCRIPT_FOLD = 9n; // CS-01
export const TAG_PSR1_V1_LEAF_COMMIT = 10n; // CS-02
export const TAG_PSR1_V1_NULLIFIER_DERIVE = 11n; // CS-03
export const TAG_PSR1_V1_DOM_ID = 12n; // CS-04
export const TAG_PSR1_V1_TID = 15n; // CS-07
export const TAG_PSR1_V1_OUTPUT_DERIVE = 16n; // CS-08

// Two reserved slot-padding constants. Reserved in the SAME uniqueness namespace
// as the domain tags (NEM §8.2 requires uniqueness from the existing tags 1..8
// and from every sibling role) but NOT position-0 tags: they are the canonical
// constants carried at inactive BIND input/output slots.
export const CONST_PSR1_V1_SLOT_PAD_COMMITMENT = 13n; // CS-05, the architecture's C_PAD
export const CONST_PSR1_V1_SLOT_PAD_NULLIFIER = 14n; // CS-06

// One contract-encoding version identifier, in its own version-identity
// namespace. First identity on the contract axis.
export const ID_PSR1_CONTRACT_ENCODING_VERSION_V1 = 1n; // CS-09

// Smallest unused value on the contract-encoding version axis. Pinned by tests to
// max(allocated contract-axis version ids) + 1.
export const NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION = 2n;

// ── Relation-scoped numerals (NEM §8.5) ───────────────────────────────────────
// Allocated at relation-scoped D1 in frozen RS register order. The six RS-02
// roles run in BIND fold topology order N1..N6, which is the positional child
// order of N6; RS-03 then RS-04 follow, as the frozen register table orders them.
//
// One relation-encoding version identifier, in the relation version-identity
// namespace. NOT a Poseidon domain tag and NOT drawn from the tag space: it is 2
// because contract version identity 1 already occupies the shared version-identity
// uniqueness scope (NEM §8.2, CS-09 row).
export const ID_PSR1_RELATION_ENCODING_VERSION_V1 = 2n; // RS-01

// Eight position-0 Poseidon domain tag roles, contiguous from the pre-allocation
// NEXT_AVAILABLE_DOMAIN_TAG = 17. Six BIND fold nodes, then the effect commit and
// payload commit roles.
export const TAG_PSR1_RELATION_BIND_FOLD_IDENTITY = 17n; // RS-02-01, node N1
export const TAG_PSR1_RELATION_BIND_FOLD_INPUTS = 18n; // RS-02-02, node N2
export const TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS = 19n; // RS-02-03, node N3
export const TAG_PSR1_RELATION_BIND_FOLD_CONTEXT = 20n; // RS-02-04, node N4
export const TAG_PSR1_RELATION_BIND_FOLD_EFFECTS = 21n; // RS-02-05, node N5
export const TAG_PSR1_RELATION_BIND_FOLD_ROOT = 22n; // RS-02-06, node N6 = BIND
export const TAG_PSR1_RELATION_EFFECT_COMMIT = 23n; // RS-03, B17 and B18
export const TAG_PSR1_RELATION_PAYLOAD_COMMIT = 24n; // RS-04, B12

// Which numeric namespace a role's numeral is allocated from.
export type Psr1Namespace =
  // Shared with the adapter layer's position-0 Poseidon domain tags 1..8.
  | "DOMAIN_TAG_NUMERAL_SPACE"
  // Version-identity namespace, contract axis.
  | "CONTRACT_ENCODING_VERSION_NAMESPACE"
  // Version-identity namespace, relation axis. Shares ONE uniqueness scope with
  // the contract axis (NEM §8.2, CS-09 row) while staying a separately named axis.
  | "RELATION_ENCODING_VERSION_NAMESPACE";

// What kind of object the numeral names. Distinct from the namespace: the two
// reserved constants share the domain-tag numeral space without being tags.
export type Psr1RoleClass =
  // Position-0 Poseidon domain-separation tag.
  | "POSEIDON_DOMAIN_TAG"
  // Reserved canonical constant at an inactive transition slot. Never a tag.
  | "RESERVED_SLOT_PADDING_CONSTANT"
  // Contract-encoding version identity. Never a tag.
  | "CONTRACT_ENCODING_VERSION_IDENTIFIER"
  // Relation-encoding version identity, BIND field B02. Never a tag.
  | "RELATION_ENCODING_VERSION_IDENTIFIER";

// One frozen PSR-1 Lite V1 identity role and the numeral allocated to it.
export interface Psr1IdentityEntry {
  // NEM role id, e.g. "CS-01" or "RS-02-01". Fixes the frozen allocation order.
  readonly nemRole: string;
  // Symbolic role name exactly as frozen by the NEM.
  readonly name: string;
  readonly value: bigint;
  readonly namespace: Psr1Namespace;
  readonly class: Psr1RoleClass;
  // The exact collision the role prevents (NEM §8.2, abbreviated).
  readonly role: string;
}

// The nine contract-scoped roles, in frozen NEM order CS-01 .. CS-09.
export const PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY: readonly Psr1IdentityEntry[] =
  [
    {
      nemRole: "CS-01",
      name: "TAG_PSR1_V1_GSCRIPT_FOLD",
      value: TAG_PSR1_V1_GSCRIPT_FOLD,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "schedule (Gscript) fold node; separates a schedule subtree root from a leaf commitment",
    },
    {
      nemRole: "CS-02",
      name: "TAG_PSR1_V1_LEAF_COMMIT",
      value: TAG_PSR1_V1_LEAF_COMMIT,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "leaf commitment root; separates COMMIT(theta) from note leaves (TAG_LEAF) and tree nodes (TAG_NODE)",
    },
    {
      nemRole: "CS-03",
      name: "TAG_PSR1_V1_NULLIFIER_DERIVE",
      value: TAG_PSR1_V1_NULLIFIER_DERIVE,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "PSR nullifier derivation; separates it from GLOBAL_NULLIFIER_V1 (TAG_NULLIFIER)",
    },
    {
      nemRole: "CS-04",
      name: "TAG_PSR1_V1_DOM_ID",
      value: TAG_PSR1_V1_DOM_ID,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "PSR asset/backing-domain identity namespace; prevents cross-primitive domain confusion",
    },
    {
      nemRole: "CS-05",
      name: "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
      value: CONST_PSR1_V1_SLOT_PAD_COMMITMENT,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "RESERVED_SLOT_PADDING_CONSTANT",
      role: "C_PAD: canonical constant at an inactive OUTPUT slot; must never be mistaken for a live commitment",
    },
    {
      nemRole: "CS-06",
      name: "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
      value: CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "RESERVED_SLOT_PADDING_CONSTANT",
      role: "canonical constant at an inactive INPUT slot; PROHIBITED as an active nullifier",
    },
    {
      nemRole: "CS-07",
      name: "TAG_PSR1_V1_TID",
      value: TAG_PSR1_V1_TID,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "transition replay identity; one stable deployment-scoped replay namespace, never re-versioned",
    },
    {
      nemRole: "CS-08",
      name: "TAG_PSR1_V1_OUTPUT_DERIVE",
      value: TAG_PSR1_V1_OUTPUT_DERIVE,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "ctx derivation-separation tag for per-output (r_o, nk_o); MUST be distinct from TAG_PSR1_V1_TID",
    },
    {
      nemRole: "CS-09",
      name: "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
      value: ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
      namespace: "CONTRACT_ENCODING_VERSION_NAMESPACE",
      class: "CONTRACT_ENCODING_VERSION_IDENTIFIER",
      role: "BIND field B01: contract-encoding version identity; prevents a V1 leaf being read under another K, atom order or fold topology",
    },
  ];

// The nine relation-scoped roles, in frozen NEM §8.5 register order: RS-01,
// RS-02-01..RS-02-06 (BIND fold topology order N1..N6), RS-03, RS-04.
//
// Allocated once relation parameter closure fixed (N_IN, N_OUT, N_DOMAIN) and
// therefore the BIND fold topology that determines RS-02's cardinality. Nothing
// here is ever renumbered: a later relation-encoding version EXTENDS the block.
export const PSR1_LITE_V1_RELATION_SCOPED_REGISTRY: readonly Psr1IdentityEntry[] =
  [
    {
      nemRole: "RS-01",
      name: "ID_PSR1_RELATION_ENCODING_VERSION_V1",
      value: ID_PSR1_RELATION_ENCODING_VERSION_V1,
      namespace: "RELATION_ENCODING_VERSION_NAMESPACE",
      class: "RELATION_ENCODING_VERSION_IDENTIFIER",
      role: "BIND field B02: relation-encoding version identity; selects the verifying key and closes cross-relation replay",
    },
    {
      nemRole: "RS-02-01",
      name: "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
      value: TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "BIND fold node N1 (IDENTITY); prevents an identity digest being presented as another subtree, as COMMIT(theta), or as a TID",
    },
    {
      nemRole: "RS-02-02",
      name: "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
      value: TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "BIND fold node N2 (INPUTS); prevents an input digest being presented as the effects digest — the two nodes have identical arity",
    },
    {
      nemRole: "RS-02-03",
      name: "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
      value: TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "BIND fold node N3 (OUTPUTS); prevents an output digest being presented as the BIND root or as a leaf commitment — all three share an arity",
    },
    {
      nemRole: "RS-02-04",
      name: "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
      value: TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "BIND fold node N4 (CONTEXT); prevents a context digest being presented as an identity or output digest",
    },
    {
      nemRole: "RS-02-05",
      name: "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
      value: TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "BIND fold node N5 (EFFECTS); prevents an effect digest being presented as an input digest, which would let measured backing be read as consumed material",
    },
    {
      nemRole: "RS-02-06",
      name: "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
      value: TAG_PSR1_RELATION_BIND_FOLD_ROOT,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "BIND fold node N6 (ROOT), which is BIND itself; prevents a BIND root being presented as a subtree digest, a leaf commitment, or a TID",
    },
    {
      nemRole: "RS-03",
      name: "TAG_PSR1_RELATION_EFFECT_COMMIT",
      value: TAG_PSR1_RELATION_EFFECT_COMMIT,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "recomputed measured-effect (B17) and account-set (B18) commitments, separated from each other by a component selector at a later preimage position",
    },
    {
      nemRole: "RS-04",
      name: "TAG_PSR1_RELATION_PAYLOAD_COMMIT",
      value: TAG_PSR1_RELATION_PAYLOAD_COMMIT,
      namespace: "DOMAIN_TAG_NUMERAL_SPACE",
      class: "POSEIDON_DOMAIN_TAG",
      role: "per-output delivery payload commitment (B12); distinct from RS-03 effects and from the CS-02 leaf commitment",
    },
  ];
