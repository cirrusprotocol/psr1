# PSR-1 Lite V1 — D1 contract-scoped numeric identity allocation

> Identity allocation only. **No PSR-1 runtime implementation exists in this
> repository and none was created by this change.** No circuit, no handler, no
> verifying key, no proof, no vector, no deployment. Devnet-alpha repository,
> unaudited; nothing here is a mainnet or production claim.

---

## What this record is

The first production identity allocation for PSR-1 Lite V1. It binds the nine
**contract-scoped** symbolic roles frozen by the PSR-1 Lite V1 Normative
Encoding Manifest (NEM) §8.2 to production numerals in this repository, in both
language registries, as one atomic change.

The numerals below are meaningful **only** relative to that frozen manifest:

```text
NEM_SHA256  6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf
```

The manifest itself is not part of this repository. It is the sole normative
encoding authority for PSR-1 Lite V1; the registries here are conformance
targets, never tie-breakers.

---

## Two numeric namespaces

The nine roles do **not** all consume the same numeric namespace. The split is
the manifest's, not an implementation convenience.

| Namespace | Members | Uniqueness scope | Carrier |
|---|---|---|---|
| `DOMAIN_TAG_NUMERAL_SPACE` | CS-01 … CS-08 | pairwise, **and** disjoint from the existing adapter tags `1`–`8` | PSR-1 identity registries; numerals drawn from `NEXT_AVAILABLE_DOMAIN_TAG` |
| `CONTRACT_ENCODING_VERSION_NAMESPACE` | CS-09 | every other version identifier (contract and relation axes) | version-identity registry established by this change |

`CS-09` is a **version identifier, not a Poseidon domain tag**, and the manifest
requires it be unique from other version identifiers only — not from the domain
tags. It therefore consumes no domain tag, and `CS-09 = 1` is not a collision
with `TAG_NULLIFIER = 1`: the two values live in different namespaces. The
repository had no version-identity registry before this change; establishing one
is D1 work the manifest assigns to the allocation task (NEM §10.2, §16.3).

Two of the eight `DOMAIN_TAG_NUMERAL_SPACE` members — `CS-05` and `CS-06` — are
**reserved slot-padding constants**, not position-0 tags. They occupy reserved
numerals in the shared uniqueness space (the manifest requires them distinct
from the existing tags `1`–`8` and from every sibling role) but are deliberately
**not** registered in `DOMAIN_TAG_REGISTRY`, which is defined as the list of
position-0 Poseidon tags in use. Listing one there would overload a single
numeral across two semantically distinct frozen roles.

---

## The allocation

Pre-allocation: adapter tags `1`–`8` allocated, `NEXT_AVAILABLE_DOMAIN_TAG = 9`.
Allocation proceeds in frozen `CS-01 … CS-09` order; no existing value was
renumbered or reused.

| NEM role | Role name | Class | Namespace | Value |
|---|---|---|---|---:|
| CS-01 | `TAG_PSR1_V1_GSCRIPT_FOLD` | Poseidon domain tag | domain-tag space | `9` |
| CS-02 | `TAG_PSR1_V1_LEAF_COMMIT` | Poseidon domain tag | domain-tag space | `10` |
| CS-03 | `TAG_PSR1_V1_NULLIFIER_DERIVE` | Poseidon domain tag | domain-tag space | `11` |
| CS-04 | `TAG_PSR1_V1_DOM_ID` | Poseidon domain tag | domain-tag space | `12` |
| CS-05 | `CONST_PSR1_V1_SLOT_PAD_COMMITMENT` | reserved slot-padding constant | domain-tag space | `13` |
| CS-06 | `CONST_PSR1_V1_SLOT_PAD_NULLIFIER` | reserved slot-padding constant | domain-tag space | `14` |
| CS-07 | `TAG_PSR1_V1_TID` | Poseidon domain tag | domain-tag space | `15` |
| CS-08 | `TAG_PSR1_V1_OUTPUT_DERIVE` | Poseidon domain tag | domain-tag space | `16` |
| CS-09 | `ID_PSR1_CONTRACT_ENCODING_VERSION_V1` | contract-encoding version identifier | version-identity space | `1` |

Post-allocation counters:

```text
NEXT_AVAILABLE_DOMAIN_TAG                    9  ->  17
NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION     -  ->   2   (namespace established here)
```

Registries (same role ids, names, namespaces, classes and values on both sides):

- Rust: [`programs/shielded_pool_anchor/src/psr1_identity.rs`](../programs/shielded_pool_anchor/src/psr1_identity.rs)
- TypeScript: [`lib/zk_indexer/psr1_identity_registry.ts`](../lib/zk_indexer/psr1_identity_registry.ts)

Parity is mechanical, not conventional: `tests/psr1_identity_registry.ts` reads
the Rust module from source and compares every numeral, role id, name, namespace
and class against the TypeScript export.

---

## What is bound to `CS-09`

The contract-encoding version identity is the identity of exactly one leaf
family. The D2 product parameter closure `PSR1_LITE_D2_CLOSED_K2` is recorded
alongside it in both registries and pinned by tests:

```text
K                   2
GSCRIPT_ATOM_COUNT  5    (2K + 1)
LEAF_ATOM_COUNT     9    (2K + 5)
```

A different `K` is a different leaf family requiring a distinct contract-encoding
version identity — never a reinterpretation of a V1 leaf.

---

## Relation-scoped roles — allocated later, in their own block

At the time of this contract-scoped allocation the relation-scoped roles held
**no** numeral, because `RS-02`'s cardinality is the BIND fold tree's node count,
a function of `N_IN` / `N_OUT` / `N_DOMAIN` — none of which was selected. That
precondition was later satisfied by relation parameter closure, and the
relation-scoped block was **extended** onto the end of the shared numeral space,
never renumbered. No contract-scoped numeral moved.

| NEM role | Role | Namespace | Value |
|---|---|---|---:|
| RS-01 | `ID_PSR1_RELATION_ENCODING_VERSION_V1` | relation version-identity space | `2` |
| RS-02-01 | `TAG_PSR1_RELATION_BIND_FOLD_IDENTITY` | domain-tag space | `17` |
| RS-02-02 | `TAG_PSR1_RELATION_BIND_FOLD_INPUTS` | domain-tag space | `18` |
| RS-02-03 | `TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS` | domain-tag space | `19` |
| RS-02-04 | `TAG_PSR1_RELATION_BIND_FOLD_CONTEXT` | domain-tag space | `20` |
| RS-02-05 | `TAG_PSR1_RELATION_BIND_FOLD_EFFECTS` | domain-tag space | `21` |
| RS-02-06 | `TAG_PSR1_RELATION_BIND_FOLD_ROOT` | domain-tag space | `22` |
| RS-03 | `TAG_PSR1_RELATION_EFFECT_COMMIT` | domain-tag space | `23` |
| RS-04 | `TAG_PSR1_RELATION_PAYLOAD_COMMIT` | domain-tag space | `24` |

```text
NEXT_AVAILABLE_DOMAIN_TAG                   17  ->  25
NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION     2  ->   2   (unchanged)
```

`RS-01` is a **version identifier, not a Poseidon domain tag**, so it consumes no
domain tag. It is `2` rather than `1` because the manifest requires every version
identifier to be unique from every other one — contract version identity `1`
already occupies that shared uniqueness scope.

**The contract-axis counter is deliberately left at 2.** Its published invariant
is axis-local: `max(allocated contract-axis version ids) + 1`. It is not rewritten
merely because the relation axis now owns `2`. What changes is that a future
version allocation on **either** axis must check the union of both axes and skip
the occupied `2`; the next legally allocatable version numeral is therefore `3`.
No `NEXT_AVAILABLE_RELATION_ENCODING_VERSION` constant exists — none is required,
and inventing one would assert a carrier choice no authority makes.

`N_IN`, `N_OUT` and `N_DOMAIN` are still **not** declared in this repository:
identity plumbing is not a relation implementation.

Objects requiring no numeral at all, recorded so they are not allocated by
mistake: the schedule-padding pair `(0, 0)` (a frozen literal), the canonical
nullifier total order (a comparator rule), and the deployment/config identity,
chain/replay id, registered interface identity and program id (deployment,
chain and registration artifacts).

---

## Scope of the change

Touched: the two PSR-1 identity registries (new), the shared-counter value and
its invariant in the adapter registries, the registry tests, this document, and
the `NEXT_AVAILABLE_DOMAIN_TAG` pin in the `PRIVATE_CLAIM_V1` promotion
preflight (re-pinned from `9` to `17`; that guard exists to force exactly this
re-review, and the answer is that an identity-only reserved block changes no
adapter, no artifact and no promotion scope — `PRIVATE_CLAIM_V1` keeps tags
`6`/`7`/`8` unrenumbered).

Untouched: every hash construction, `zk_hash.rs`, circuits, verifying keys,
proving material, instruction handlers, transition/program logic, tree and
frontier logic, deliverability, backing, deployment scripts, program ids, and
every existing tag value.

`docs/PRIVATE_CLAIM_V1_M2_COMPLETION_SUMMARY.md` still records
`NEXT_AVAILABLE_DOMAIN_TAG = 9`. That is left as written: it is a point-in-time
record of M2 completion, not a live invariant.
