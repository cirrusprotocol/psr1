// PSR-1 Lite V1 identity allocation, contract-scoped and relation-scoped:
// uniqueness, namespace and exact Rust/TypeScript parity tests.
//
// The numerals checked here are meaningful ONLY relative to the frozen Normative
// Encoding Manifest whose sha256 is pinned below. No hashing is performed and no
// PSR-1 behaviour exists to test: this file checks IDENTITY ONLY — which role
// owns which numeral, in which namespace, and that the two language registries
// agree exactly.
//
// Parity is mechanical rather than by convention: the Rust mirror is read from
// source and compared entry by entry, the same technique
// tests/zk_private_claim_vk_generator.ts uses for the committed VK module.

import * as fs from "fs";
import { expect } from "chai";
import {
  PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY,
  PSR1_LITE_V1_RELATION_SCOPED_REGISTRY,
  PSR1_LITE_V1_K,
  PSR1_LITE_V1_GSCRIPT_ATOM_COUNT,
  PSR1_LITE_V1_LEAF_ATOM_COUNT,
  PSR1_LITE_V1_NEM_SHA256,
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION,
} from "../lib/zk_indexer/psr1_identity_registry";
import {
  DOMAIN_TAG_REGISTRY,
  NEXT_AVAILABLE_DOMAIN_TAG,
} from "../lib/zk_indexer/domain_tag_registry";

const RUST_IDENTITY_PATH = "programs/shielded_pool_anchor/src/psr1_identity.rs";
const RUST_DOMAIN_TAGS_PATH =
  "programs/shielded_pool_anchor/src/domain_tags.rs";
const TS_IDENTITY_PATH = "lib/zk_indexer/psr1_identity_registry.ts";

// The frozen NEM these numerals are allocated against.
const NEM_SHA256 =
  "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf";

// Pre-allocation state of the shared numeral space, recorded so the block's start
// is pinned rather than inferred.
const PRE_ALLOCATION_NEXT_AVAILABLE_DOMAIN_TAG = 9n;

// Parse `pub const NAME: <ty> = <value>;` out of a Rust source file.
function rustConsts(path: string, ty: string): Map<string, bigint> {
  const src = fs.readFileSync(path, "utf8");
  const re = new RegExp(`^pub const (\\w+): ${ty} = (\\d+);`, "gm");
  const out = new Map<string, bigint>();
  for (const m of src.matchAll(re)) out.set(m[1], BigInt(m[2]));
  return out;
}

// Strip comments so runtime-code guards inspect CODE only. Identity names and the
// prose that explains what a domain tag separates are not runtime constructions.
function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/^[ \t]*\/\/.*$/gm, "")
    .replace(/[ \t]+\/\/.*$/gm, "");
}

const domainTagSpace = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.filter(
  (e) => e.namespace === "DOMAIN_TAG_NUMERAL_SPACE"
);
const versionSpace = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.filter(
  (e) => e.namespace === "CONTRACT_ENCODING_VERSION_NAMESPACE"
);

// Pre-allocation state of the shared numeral space at the relation-scoped D1,
// recorded so that block's start is pinned rather than inferred.
const PRE_ALLOCATION_NEXT_AVAILABLE_RELATION_TAG = 17n;

const relationTagSpace = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.filter(
  (e) => e.namespace === "DOMAIN_TAG_NUMERAL_SPACE"
);
const relationVersionSpace = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.filter(
  (e) => e.namespace === "RELATION_ENCODING_VERSION_NAMESPACE"
);

// Every PSR-1 numeral drawn from the shared tag space, both scopes. This is the
// set the shared next-available counter spans.
const allPsr1TagSpace = [...domainTagSpace, ...relationTagSpace];

// Every allocated version identifier, both axes. NEM §8.2's CS-09 row makes this
// ONE uniqueness scope even though the axes are named separately.
const allVersionIdentifiers = [...versionSpace, ...relationVersionSpace];

// Smallest positive numeral no version identifier on EITHER axis occupies. This
// is the allocation-time check the axis-local counters do not perform.
function nextLegalVersionNumeral(): bigint {
  const occupied = new Set(allVersionIdentifiers.map((e) => String(e.value)));
  for (let c = 1n; ; c++) if (!occupied.has(String(c))) return c;
}

// The already-authorized RB-09 component-selector literals. They live in the
// component-selector namespace at a LATER preimage position, never at position 0,
// so their numerals are deliberately allowed to coincide with role tags.
const SEL_EFFECT_COMMIT = 17n;
const SEL_ACCOUNT_SET = 18n;

describe("psr1_identity_registry: PSR-1 Lite V1 identity allocation", function () {
  // ── Frozen NEM cardinality ──────────────────────────────────────────────────

  // 1. The contract-scoped role count and class breakdown are exactly the frozen
  //    NEM cardinality: 9 roles = 6 Poseidon tags + 2 reserved constants + 1
  //    version identifier. A tenth role, or a reclassified one, fails here.
  it("contract-scoped role count matches the frozen NEM", () => {
    expect(PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.length).to.equal(9);
    const byClass = (c: string) =>
      PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.filter((e) => e.class === c)
        .length;
    expect(byClass("POSEIDON_DOMAIN_TAG")).to.equal(6);
    expect(byClass("RESERVED_SLOT_PADDING_CONSTANT")).to.equal(2);
    expect(byClass("CONTRACT_ENCODING_VERSION_IDENTIFIER")).to.equal(1);
  });

  // 2. Exact NEM role -> name -> value pins in frozen CS order. These numerals are
  //    identity-frozen; renumbering any of them is a new leaf family, not an edit,
  //    and must fail loudly.
  it("registry pins the exact frozen roles and values in CS order", () => {
    const expected: ReadonlyArray<readonly [string, string, bigint]> = [
      ["CS-01", "TAG_PSR1_V1_GSCRIPT_FOLD", 9n],
      ["CS-02", "TAG_PSR1_V1_LEAF_COMMIT", 10n],
      ["CS-03", "TAG_PSR1_V1_NULLIFIER_DERIVE", 11n],
      ["CS-04", "TAG_PSR1_V1_DOM_ID", 12n],
      ["CS-05", "CONST_PSR1_V1_SLOT_PAD_COMMITMENT", 13n],
      ["CS-06", "CONST_PSR1_V1_SLOT_PAD_NULLIFIER", 14n],
      ["CS-07", "TAG_PSR1_V1_TID", 15n],
      ["CS-08", "TAG_PSR1_V1_OUTPUT_DERIVE", 16n],
      ["CS-09", "ID_PSR1_CONTRACT_ENCODING_VERSION_V1", 1n],
    ];
    expect(PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.length).to.equal(
      expected.length
    );
    for (let i = 0; i < expected.length; i++) {
      const entry = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY[i];
      expect(entry.nemRole, "frozen CS ordering changed").to.equal(
        expected[i][0]
      );
      expect(entry.name, `${expected[i][0]} role name changed`).to.equal(
        expected[i][1]
      );
      expect(
        entry.value,
        `${expected[i][1]} renumbered — identity-frozen value`
      ).to.equal(expected[i][2]);
    }
  });

  // 3. The allocation is stated against one manifest hash. A numeric mapping with
  //    no manifest is not an allocation.
  it("records the frozen NEM sha256", () => {
    expect(PSR1_LITE_V1_NEM_SHA256).to.equal(NEM_SHA256);
    expect(PSR1_LITE_V1_NEM_SHA256).to.match(/^[0-9a-f]{64}$/);
  });

  // ── Namespaces and uniqueness ───────────────────────────────────────────────

  // 4. Uniqueness INSIDE each numeric namespace. The two namespaces are counted
  //    separately on purpose: CS-09 = 1 is not a collision with TAG_NULLIFIER = 1
  //    because it is not in the domain-tag numeral space at all.
  it("values are unique within each numeric namespace", () => {
    for (const group of [domainTagSpace, versionSpace]) {
      const values = group.map((e) => e.value);
      expect(new Set(values.map(String)).size).to.equal(values.length);
    }
  });

  // 5. No PSR-1 numeral collides with an existing adapter-layer domain tag, and no
  //    existing tag was consumed or renumbered. This is the NEM's
  //    "MUST_BE_UNIQUE_FROM ... existing 1..8", checked against the live registry.
  it("PSR-1 domain-tag-space numerals are disjoint from the existing tags", () => {
    const existing = new Set(DOMAIN_TAG_REGISTRY.map((e) => String(e.value)));
    expect(existing.size).to.equal(8);
    for (const entry of domainTagSpace) {
      expect(
        existing.has(String(entry.value)),
        `${entry.name} collides with an existing domain tag`
      ).to.be.false;
    }
  });

  // 6. The contract-scoped block occupies a contiguous run starting at the
  //    pre-allocation next-available value, in frozen CS order. Contiguity is what
  //    makes "the counter advanced past the ENTIRE block" checkable.
  it("the domain-tag-space block is contiguous from the pre-allocation next-available tag", () => {
    expect(domainTagSpace.length).to.equal(8);
    domainTagSpace.forEach((entry, offset) => {
      expect(
        entry.value,
        "contract-scoped block is not contiguous in frozen CS order"
      ).to.equal(PRE_ALLOCATION_NEXT_AVAILABLE_DOMAIN_TAG + BigInt(offset));
    });
  });

  // 7. The counter is advanced past the ENTIRE contract-scoped block and never
  //    regresses into it, in both languages. The exact current value is pinned by
  //    test 15, which spans every block drawing from the shared space; this test
  //    keeps the contract block's own protection independent of later blocks.
  it("NEXT_AVAILABLE_DOMAIN_TAG is advanced past the entire contract-scoped block", () => {
    const max = domainTagSpace.reduce(
      (m, e) => (e.value > m ? e.value : m),
      0n
    );
    expect(max).to.equal(16n);
    expect(NEXT_AVAILABLE_DOMAIN_TAG > max).to.be.true;
    const rust = rustConsts(RUST_DOMAIN_TAGS_PATH, "u64");
    expect(rust.get("NEXT_AVAILABLE_DOMAIN_TAG")).to.equal(
      NEXT_AVAILABLE_DOMAIN_TAG
    );
  });

  // 8. The reserved slot-padding constants are NOT position-0 tags and are
  //    therefore absent from DOMAIN_TAG_REGISTRY, while still occupying their
  //    reserved numerals. Registering one as a tag would overload a numeral across
  //    two semantically distinct frozen roles.
  it("reserved slot-padding constants are not registered as position-0 tags", () => {
    const tagValues = new Set(DOMAIN_TAG_REGISTRY.map((e) => String(e.value)));
    const reserved = PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.filter(
      (e) => e.class === "RESERVED_SLOT_PADDING_CONSTANT"
    );
    expect(reserved.length).to.equal(2);
    for (const entry of reserved) {
      expect(
        tagValues.has(String(entry.value)),
        `${entry.name} is a reserved constant, not a position-0 domain tag`
      ).to.be.false;
    }
  });

  // 9. The version identifier lives in its own namespace and consumes no domain
  //    tag; the contract axis holds exactly one identity and next-available is
  //    max + 1.
  it("the contract-encoding version identity is separately namespaced", () => {
    expect(versionSpace.length).to.equal(1);
    expect(versionSpace[0].nemRole).to.equal("CS-09");
    expect(versionSpace[0].class).to.equal(
      "CONTRACT_ENCODING_VERSION_IDENTIFIER"
    );
    expect(versionSpace[0].value).to.equal(
      ID_PSR1_CONTRACT_ENCODING_VERSION_V1
    );
    expect(NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION).to.equal(
      versionSpace[0].value + 1n
    );
  });

  // ── D2 closure metadata ─────────────────────────────────────────────────────

  // 10. K = 2 metadata is exact and associated with the contract-encoding version
  //     identity this allocation establishes. A different K is a different leaf
  //     family and a different version identity.
  it("K = 2 metadata is exact", () => {
    expect(PSR1_LITE_V1_K).to.equal(2n);
    expect(BigInt(PSR1_LITE_V1_GSCRIPT_ATOM_COUNT)).to.equal(
      2n * PSR1_LITE_V1_K + 1n
    );
    expect(BigInt(PSR1_LITE_V1_LEAF_ATOM_COUNT)).to.equal(
      2n * PSR1_LITE_V1_K + 5n
    );
    expect(PSR1_LITE_V1_GSCRIPT_ATOM_COUNT).to.equal(5);
    expect(PSR1_LITE_V1_LEAF_ATOM_COUNT).to.equal(9);
  });

  // ── Relation-scoped D1 allocation ───────────────────────────────────────────

  // 11. REPLACES the pre-D1 guard that pinned PSR1_LITE_V1_RELATION_SCOPED_REGISTRY
  //     empty and forbade any constant named ID_PSR1_RELATION_ENCODING_VERSION /
  //     TAG_PSR1_RELATION_BIND_FOLD / TAG_PSR1_RELATION_EFFECT_COMMIT. That guard's
  //     sole precondition was relation parameter closure — RS-02's cardinality is
  //     the BIND fold tree's node count, a function of N_IN / N_OUT / N_DOMAIN.
  //     Those arities are now closed at (2, 2, 1), so the guard is superseded by
  //     positive assertions on the accepted allocation. The absence guard it
  //     carried for arity selection is preserved in test 16.
  it("relation-scoped role count matches the frozen NEM", () => {
    expect(PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.length).to.equal(9);
    const byClass = (c: string) =>
      PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.filter((e) => e.class === c).length;
    expect(byClass("POSEIDON_DOMAIN_TAG")).to.equal(8);
    expect(byClass("RELATION_ENCODING_VERSION_IDENTIFIER")).to.equal(1);
    expect(byClass("RESERVED_SLOT_PADDING_CONSTANT")).to.equal(0);
  });

  // 12. Exact NEM role -> name -> value pins in frozen RS register order: RS-01,
  //     then the six RS-02 roles in BIND fold topology order N1..N6, then RS-03,
  //     then RS-04. These numerals are identity-frozen exactly as the CS block's
  //     are; renumbering any of them is a different relation encoding.
  it("relation registry pins the exact frozen roles and values in RS order", () => {
    const expected: ReadonlyArray<readonly [string, string, bigint]> = [
      ["RS-01", "ID_PSR1_RELATION_ENCODING_VERSION_V1", 2n],
      ["RS-02-01", "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY", 17n],
      ["RS-02-02", "TAG_PSR1_RELATION_BIND_FOLD_INPUTS", 18n],
      ["RS-02-03", "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS", 19n],
      ["RS-02-04", "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT", 20n],
      ["RS-02-05", "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS", 21n],
      ["RS-02-06", "TAG_PSR1_RELATION_BIND_FOLD_ROOT", 22n],
      ["RS-03", "TAG_PSR1_RELATION_EFFECT_COMMIT", 23n],
      ["RS-04", "TAG_PSR1_RELATION_PAYLOAD_COMMIT", 24n],
    ];
    expect(PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.length).to.equal(
      expected.length
    );
    for (let i = 0; i < expected.length; i++) {
      const entry = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY[i];
      expect(entry.nemRole, "frozen RS ordering changed").to.equal(
        expected[i][0]
      );
      expect(entry.name, `${expected[i][0]} role name changed`).to.equal(
        expected[i][1]
      );
      expect(
        entry.value,
        `${expected[i][1]} renumbered — identity-frozen value`
      ).to.equal(expected[i][2]);
    }
  });

  // 13. The eight relation tag-space roles occupy a contiguous run from the
  //     pre-allocation next-available value 17, in frozen RS order.
  it("the relation tag-space block is contiguous from the pre-allocation next-available tag", () => {
    expect(relationTagSpace.length).to.equal(8);
    relationTagSpace.forEach((entry, offset) => {
      expect(
        entry.value,
        "relation-scoped block is not contiguous in frozen RS order"
      ).to.equal(PRE_ALLOCATION_NEXT_AVAILABLE_RELATION_TAG + BigInt(offset));
    });
  });

  // 14. The shared tag numeral space holds no duplicate across ALL registries that
  //     draw from it: adapter tags, the contract block, the relation block. Values
  //     1..16 are unchanged and the space is occupied contiguously through 24.
  it("the shared tag numeral space has no duplicates and 1..16 are unchanged", () => {
    const shared = [
      ...DOMAIN_TAG_REGISTRY.map((e) => e.value),
      ...allPsr1TagSpace.map((e) => e.value),
    ];
    expect(shared.length).to.equal(24);
    expect(new Set(shared.map(String)).size).to.equal(24);
    const sorted = [...shared].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (let i = 0; i < 24; i++) {
      expect(sorted[i], "shared tag space is not contiguous 1..24").to.equal(
        BigInt(i + 1)
      );
    }
    // The pre-existing 1..16 partition is byte-for-byte what it was.
    expect(DOMAIN_TAG_REGISTRY.map((e) => e.value)).to.deep.equal([
      1n,
      2n,
      3n,
      4n,
      5n,
      6n,
      7n,
      8n,
    ]);
    expect(domainTagSpace.map((e) => e.value)).to.deep.equal([
      9n,
      10n,
      11n,
      12n,
      13n,
      14n,
      15n,
      16n,
    ]);
  });

  // 15. NEXT_AVAILABLE_DOMAIN_TAG is advanced past the entire relation block, in
  //     both languages, and remains max(shared space) + 1.
  it("NEXT_AVAILABLE_DOMAIN_TAG is 25 in both languages", () => {
    const max = allPsr1TagSpace
      .map((e) => e.value)
      .concat(DOMAIN_TAG_REGISTRY.map((e) => e.value))
      .reduce((m, v) => (v > m ? v : m), 0n);
    expect(NEXT_AVAILABLE_DOMAIN_TAG).to.equal(max + 1n);
    expect(NEXT_AVAILABLE_DOMAIN_TAG).to.equal(25n);
    const rust = rustConsts(RUST_DOMAIN_TAGS_PATH, "u64");
    expect(rust.get("NEXT_AVAILABLE_DOMAIN_TAG")).to.equal(
      NEXT_AVAILABLE_DOMAIN_TAG
    );
  });

  // 16. The relation ARITIES remain unselected in the repository. This is the part
  //     of the retired pre-D1 guard that is still meaningful: the arities are
  //     closed in the external relation parameter closure, but no N_IN / N_OUT /
  //     N_DOMAIN constant is declared here, because identity plumbing is not a
  //     relation implementation.
  it("relation arities remain undeclared in both mirrors", () => {
    const declared = [
      ...rustConsts(RUST_IDENTITY_PATH, "u64").keys(),
      ...PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.map((e) => e.name),
      ...PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.map((e) => e.name),
    ];
    for (const name of declared) {
      expect(
        /(^|_)N_(IN|OUT|DOMAIN)(_|$)/.test(name),
        `${name} declares a relation arity, which this turn does not integrate`
      ).to.be.false;
    }
  });

  // ── Version identity: two named axes, one uniqueness scope ──────────────────

  // 17. The relation-encoding version identity lives on its own named axis, is
  //     never a Poseidon domain tag, and consumes no domain tag.
  it("the relation-encoding version identity is separately namespaced", () => {
    expect(relationVersionSpace.length).to.equal(1);
    expect(relationVersionSpace[0].nemRole).to.equal("RS-01");
    expect(relationVersionSpace[0].class).to.equal(
      "RELATION_ENCODING_VERSION_IDENTIFIER"
    );
    expect(relationVersionSpace[0].value).to.equal(
      ID_PSR1_RELATION_ENCODING_VERSION_V1
    );
    expect(
      allPsr1TagSpace.some(
        (e) => e.value === ID_PSR1_RELATION_ENCODING_VERSION_V1
      ),
      "the relation version identity must consume no domain tag"
    ).to.be.false;
  });

  // 18. Cross-axis version-identifier uniqueness (NEM §8.2, CS-09 row: unique from
  //     "every other version identifier, in particular
  //     ID_PSR1_RELATION_ENCODING_VERSION_*"). Contract 1 and relation 2 are
  //     permanently pinned and no future version identity may reuse either.
  it("version identifiers are unique across both axes", () => {
    expect(allVersionIdentifiers.length).to.equal(2);
    const values = allVersionIdentifiers.map((e) => e.value);
    expect(new Set(values.map(String)).size).to.equal(2);
    expect(ID_PSR1_CONTRACT_ENCODING_VERSION_V1).to.equal(1n);
    expect(ID_PSR1_RELATION_ENCODING_VERSION_V1).to.equal(2n);
    expect(ID_PSR1_CONTRACT_ENCODING_VERSION_V1).to.not.equal(
      ID_PSR1_RELATION_ENCODING_VERSION_V1
    );
  });

  // 19. The axis-local counter and the globally legal next numeral are DIFFERENT
  //     quantities, and the difference is now observable.
  //
  //     NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION keeps its published axis-local
  //     invariant, max(contract-axis ids) + 1 = 2. It is deliberately NOT advanced
  //     merely because the relation axis now owns 2. But 2 IS occupied in the
  //     shared version-identity uniqueness scope, so a future version allocation
  //     on either axis must run the cross-axis check and skip to the next legal
  //     numeral, 3. No relation-axis next counter is declared at all: none is
  //     required, and inventing one would assert a carrier choice no authority
  //     makes.
  it("the version counter is axis-local while the legal next numeral is cross-axis", () => {
    const contractAxisMax = versionSpace
      .map((e) => e.value)
      .reduce((m, v) => (v > m ? v : m), 0n);
    expect(NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION).to.equal(
      contractAxisMax + 1n
    );
    expect(NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION).to.equal(2n);

    // The axis-local candidate is no longer legal: relation V1 owns it.
    expect(
      allVersionIdentifiers.some(
        (e) => e.value === NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION
      ),
      "the axis-local candidate must be checked against the union at use"
    ).to.be.true;
    expect(nextLegalVersionNumeral()).to.equal(3n);

    // No concrete relation-axis next counter exists, in either mirror.
    expect(
      rustConsts(RUST_IDENTITY_PATH, "u64").has(
        "NEXT_AVAILABLE_RELATION_ENCODING_VERSION"
      ),
      "no relation-axis next counter is required or established"
    ).to.be.false;
    expect(fs.readFileSync(TS_IDENTITY_PATH, "utf8")).to.not.contain(
      "NEXT_AVAILABLE_RELATION_ENCODING_VERSION"
    );
  });

  // ── Selector / tag typed numeric reuse ──────────────────────────────────────

  // 20. Selector literals 17/18 and role tags 17/18 coexist on purpose. The
  //     effective NEM authorizes this expressly: a role tag is H_FOLD external
  //     input position 0, a component selector is a LATER preimage position, and
  //     the two live in disjoint typed namespaces. Uniqueness is validated PER
  //     TYPED NAMESPACE — a global integer-uniqueness test would wrongly reject
  //     this authorized reuse, so no such test exists here.
  it("selector and tag numerals may coincide across typed namespaces", () => {
    const identityTag = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.find(
      (e) => e.nemRole === "RS-02-01"
    );
    const inputsTag = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.find(
      (e) => e.nemRole === "RS-02-02"
    );
    expect(identityTag?.value).to.equal(SEL_EFFECT_COMMIT);
    expect(inputsTag?.value).to.equal(SEL_ACCOUNT_SET);
    expect(SEL_EFFECT_COMMIT).to.not.equal(SEL_ACCOUNT_SET);

    // The call that CARRIES a selector is tagged RS-03 = 23, never 17 or 18, so
    // no single call ever contains the same numeral in both roles.
    const effectCommit = PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.find(
      (e) => e.nemRole === "RS-03"
    );
    expect(effectCommit?.value).to.equal(23n);
    expect(effectCommit?.value).to.not.equal(SEL_EFFECT_COMMIT);
    expect(effectCommit?.value).to.not.equal(SEL_ACCOUNT_SET);

    // Selectors are not identities: neither appears in any identity registry as a
    // selector, and no registry entry claims the selector namespace.
    for (const entry of [
      ...PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY,
      ...PSR1_LITE_V1_RELATION_SCOPED_REGISTRY,
    ]) {
      expect(entry.namespace).to.be.oneOf([
        "DOMAIN_TAG_NUMERAL_SPACE",
        "CONTRACT_ENCODING_VERSION_NAMESPACE",
        "RELATION_ENCODING_VERSION_NAMESPACE",
      ]);
    }
  });

  // 21. Cross-namespace numeral coincidences are enumerated rather than forbidden.
  //     Each is legal because the occupants live in disjoint typed namespaces.
  it("cross-namespace numeral coincidences are exactly the authorized ones", () => {
    const tagValues = new Set(
      [
        ...DOMAIN_TAG_REGISTRY.map((e) => e.value),
        ...allPsr1TagSpace.map((e) => e.value),
      ].map(String)
    );
    // contract version 1 coincides with TAG_NULLIFIER = 1 — different namespaces.
    expect(tagValues.has(String(ID_PSR1_CONTRACT_ENCODING_VERSION_V1))).to.be
      .true;
    // relation version 2 coincides with TAG_LEAF = 2 — different namespaces.
    expect(tagValues.has(String(ID_PSR1_RELATION_ENCODING_VERSION_V1))).to.be
      .true;
    // Neither version identity is IN the tag space, which is what actually matters.
    for (const v of allVersionIdentifiers) {
      expect(v.namespace).to.not.equal("DOMAIN_TAG_NUMERAL_SPACE");
    }
  });

  // ── Rust / TypeScript parity ────────────────────────────────────────────────

  // 12. Every numeral declared in the Rust mirror equals the TypeScript export of
  //     the same name, and the two sets are identical — no numeral exists on one
  //     side only.
  it("Rust and TypeScript numerals agree exactly", () => {
    const rust = rustConsts(RUST_IDENTITY_PATH, "u64");
    const ts = new Map<string, bigint>([
      ...PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY.map(
        (e) => [e.name, e.value] as [string, bigint]
      ),
      ...PSR1_LITE_V1_RELATION_SCOPED_REGISTRY.map(
        (e) => [e.name, e.value] as [string, bigint]
      ),
      ["PSR1_LITE_V1_K", PSR1_LITE_V1_K],
      [
        "NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION",
        NEXT_AVAILABLE_CONTRACT_ENCODING_VERSION,
      ],
    ]);
    expect([...rust.keys()].sort()).to.deep.equal([...ts.keys()].sort());
    for (const [name, value] of ts) {
      expect(
        rust.get(name),
        `${name} differs between Rust and TypeScript`
      ).to.equal(value);
    }
  });

  // 13. The Rust mirror lists the same eighteen roles — nine contract-scoped in
  //     frozen CS order, then nine relation-scoped in frozen RS order — with the
  //     same names, namespaces and classes.
  it("Rust and TypeScript registry entries agree in order, namespace and class", () => {
    const src = fs.readFileSync(RUST_IDENTITY_PATH, "utf8");
    const entryRe =
      /nem_role: "((?:CS|RS)-[\d-]+)",\s*\n\s*name: "(\w+)",\s*\n\s*value: \w+,\s*\n\s*namespace: Psr1Namespace::(\w+),\s*\n\s*class: Psr1RoleClass::(\w+),/g;
    const rustEntries = [...src.matchAll(entryRe)].map((m) => ({
      nemRole: m[1],
      name: m[2],
      namespace: m[3],
      class: m[4],
    }));
    expect(rustEntries.length).to.equal(18);

    const rustNamespace: Record<string, string> = {
      DomainTagNumeralSpace: "DOMAIN_TAG_NUMERAL_SPACE",
      ContractEncodingVersionNamespace: "CONTRACT_ENCODING_VERSION_NAMESPACE",
      RelationEncodingVersionNamespace: "RELATION_ENCODING_VERSION_NAMESPACE",
    };
    const rustClass: Record<string, string> = {
      PoseidonDomainTag: "POSEIDON_DOMAIN_TAG",
      ReservedSlotPaddingConstant: "RESERVED_SLOT_PADDING_CONSTANT",
      ContractEncodingVersionIdentifier: "CONTRACT_ENCODING_VERSION_IDENTIFIER",
      RelationEncodingVersionIdentifier: "RELATION_ENCODING_VERSION_IDENTIFIER",
    };

    const tsEntries = [
      ...PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY,
      ...PSR1_LITE_V1_RELATION_SCOPED_REGISTRY,
    ];
    expect(tsEntries.length).to.equal(rustEntries.length);
    rustEntries.forEach((rustEntry, i) => {
      const tsEntry = tsEntries[i];
      expect(rustEntry.nemRole).to.equal(tsEntry.nemRole);
      expect(rustEntry.name).to.equal(tsEntry.name);
      expect(rustNamespace[rustEntry.namespace]).to.equal(tsEntry.namespace);
      expect(rustClass[rustEntry.class]).to.equal(tsEntry.class);
    });
  });

  // 14. The Rust mirror pins the same manifest hash and the same K = 2 metadata.
  it("Rust and TypeScript pin the same NEM hash and K = 2 metadata", () => {
    const src = fs.readFileSync(RUST_IDENTITY_PATH, "utf8");
    expect(src).to.contain(`"${NEM_SHA256}"`);
    const usize = rustConsts(RUST_IDENTITY_PATH, "usize");
    expect(usize.get("PSR1_LITE_V1_GSCRIPT_ATOM_COUNT")).to.equal(
      BigInt(PSR1_LITE_V1_GSCRIPT_ATOM_COUNT)
    );
    expect(usize.get("PSR1_LITE_V1_LEAF_ATOM_COUNT")).to.equal(
      BigInt(PSR1_LITE_V1_LEAF_ATOM_COUNT)
    );
  });

  // ── No PSR-1 runtime implementation ─────────────────────────────────────────

  // 15. This allocation is identity only: neither mirror may contain an executable
  //     hashing or fold construction. The guard inspects CODE with comments
  //     stripped and matches call / module-path / import syntax, so the identity
  //     names this schema requires — POSEIDON_DOMAIN_TAG, PoseidonDomainTag, the
  //     symbolic TAG_* declarations — and the prose describing Poseidon domain
  //     separation are correctly NOT runtime signals.
  it("neither mirror contains PSR-1 runtime implementation", () => {
    const runtimeSignals: ReadonlyArray<readonly [string, RegExp]> = [
      ["poseidon hash invocation", /\bposeidon\w*\s*\(/i],
      ["poseidon module path", /\bposeidon\s*::/i],
      ["hashv invocation", /\bhashv\s*\(/],
      ["poseidon import", /^[ \t]*(use|import)\b.*\bposeidon\b/im],
    ];
    for (const path of [RUST_IDENTITY_PATH, TS_IDENTITY_PATH]) {
      const code = stripComments(fs.readFileSync(path, "utf8"));
      for (const [label, re] of runtimeSignals) {
        expect(re.test(code), `${path} must not contain a ${label}`).to.be
          .false;
      }
    }

    // The Rust mirror declares no function outside its #[cfg(test)] module: no
    // fold, no derivation, no runtime helper — only constants and data.
    const nonTest = stripComments(
      fs.readFileSync(RUST_IDENTITY_PATH, "utf8").split("#[cfg(test)]")[0]
    );
    expect(
      /\bfn\s+\w+/.test(nonTest),
      "the PSR-1 identity module declares a function outside its tests"
    ).to.be.false;
  });
});
