/**
 * IC-02 — CIRCUIT LITERAL AND TOPOLOGY EXTRACTION GATE.
 *
 * This suite discharges IA §20 IC-02 and NEM §14.4:
 *
 *   "COMPLETE MECHANICAL CIRCUIT LITERAL AND TOPOLOGY EXTRACTION ... It MUST cover
 *    EVERY manifest-controlled literal and EVERY manifest-controlled topology element:
 *    both tag roles, both node arities, every child position, all nine atom indices,
 *    both padding constants, both version identifiers, and the C1-C6 bound constants."
 *
 * and the execution plan's §10.3 relation extension: all six BIND tags, all six
 * arities, both selectors and their index-1 positions, and d = 18.
 *
 * WHAT THIS SUITE IS
 * ------------------
 * A SOURCE EXTRACTION / CONSISTENCY gate, and nothing else. It reads the circuit
 * source as TEXT, extracts the frozen literals and the fold topology structurally,
 * and compares them against INDEPENDENT authorities. It computes no hash, evaluates
 * no predicate, builds no witness and decides no semantics. If this file ever starts
 * reasoning about what a value MEANS, it has left its layer.
 *
 * WHY THE DIRECTION MATTERS
 * -------------------------
 * The circuit source is the ACTUAL. The expectation always comes from somewhere the
 * circuit cannot reach:
 *
 *   lib/zk_indexer/psr1_identity_registry.ts   role numerals, padding constants,
 *                                              both version identifiers, atom counts
 *   lib/zk_indexer/constants.ts                TAG_NODE, the pre-existing shared role
 *   lib/psr1/constants.ts                      d, V_MAX, T_SCHED_MAX, D_V1, selectors
 *   lib/psr1/bind.ts  psr1V1BindDescriptor()   the six-node BIND topology
 *
 * Nothing below derives an expected value from the circuit and then compares it to
 * the circuit. Where no in-repo carrier exists for a frozen fact — the leaf fold's
 * atom order — the expectation is a DECLARED PIN in this file, each carrying the
 * frozen clause it transcribes. A declared pin is independent of the circuit; a value
 * scraped from the circuit is not.
 *
 * END-TO-END PROOF FAILURE AFTER DRIFT IS EXPLICITLY NOT AN ADEQUATE SOURCE-PARITY
 * GUARD (NEM §14.4). That is why this gate exists at source level and runs without a
 * prover, a key or a validator.
 *
 * VENUE
 * -----
 * NEM §14.4 words the obligation "inside NEM-GATE". This suite is the dedicated owner
 * instead, and `tests/psr1_nem_gate.ts` retains its layer boundary and delegates here
 * by name. The delegation is asserted in both directions: §7 below proves NEM-GATE is
 * still not a circuit parser, and NEM-GATE proves this file is the named owner.
 */

import { expect } from "chai";
import * as fs from "fs";
import * as path from "path";

import {
  TAG_PSR1_V1_GSCRIPT_FOLD,
  TAG_PSR1_V1_LEAF_COMMIT,
  TAG_PSR1_V1_NULLIFIER_DERIVE,
  TAG_PSR1_V1_OUTPUT_DERIVE,
  TAG_PSR1_RELATION_PAYLOAD_COMMIT,
  CONST_PSR1_V1_SLOT_PAD_COMMITMENT,
  CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  PSR1_LITE_V1_GSCRIPT_ATOM_COUNT,
  PSR1_LITE_V1_LEAF_ATOM_COUNT,
} from "../lib/zk_indexer/psr1_identity_registry";
import { TAG_NODE } from "../lib/zk_indexer/constants";
import {
  PSR1_V1_TREE_DEPTH,
  PSR1_V1_V_MAX,
  PSR1_V1_T_SCHED_MAX,
  PSR1_V1_D_V1,
  PSR1_V1_SEL_EFFECT_COMMIT,
  PSR1_V1_SEL_ACCOUNT_SET,
} from "../lib/psr1/constants";
import { psr1V1BindDescriptor } from "../lib/psr1/bind";

const REPO_ROOT = path.resolve(__dirname, "..");
const CIRCUIT_PATH = path.join(
  REPO_ROOT,
  "circuits",
  "PSR1_RELATION_V1.circom"
);
const NEM_GATE_PATH = path.join(REPO_ROOT, "tests", "psr1_nem_gate.ts");

/**
 * Remove `//` and block comments.
 *
 * This is the difference between a literal the circuit ENFORCES and a number that
 * merely appears in prose next to it. Every extraction below runs on stripped source,
 * so a tag documented in a comment can never satisfy a check the constraint does not.
 */
function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|[^:])\/\/[^\n]*/g, "$1");
}

const RAW = fs.readFileSync(CIRCUIT_PATH, "utf8");
const SRC = stripComments(RAW);

// ── extractors — text in, structure out, no interpretation ───────────────────

/** `component X = PsrHFold(n);` and `X[i] = PsrHFold(n);` → base name → n. */
function extractFoldChildCounts(src: string): Map<string, number> {
  const out = new Map<string, number>();
  const re =
    /(?:component\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s*=\s*PsrHFold\(\s*(\d+)\s*\)\s*;/g;
  for (const m of src.matchAll(re)) {
    const name = m[1];
    const n = Number(m[2]);
    const prior = out.get(name);
    expect(
      prior === undefined || prior === n,
      `${name} is instantiated with two different child counts (${String(
        prior
      )} and ${n})`
    ).to.equal(true);
    out.set(name, n);
  }
  return out;
}

/** `X.tag <== N;` and `X[i].tag <== N;` → base name → set of literal tags. */
function extractTags(src: string): Map<string, Set<bigint>> {
  const out = new Map<string, Set<bigint>>();
  const re = /([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\.tag\s*<==\s*(\d+)\s*;/g;
  for (const m of src.matchAll(re)) {
    const set = out.get(m[1]) ?? new Set<bigint>();
    set.add(BigInt(m[2]));
    out.set(m[1], set);
  }
  return out;
}

/** `X.children[i] <== SIGNAL;` → base name → (i → right-hand side, verbatim). */
function extractChildren(src: string): Map<string, Map<number, string>> {
  const out = new Map<string, Map<number, string>>();
  const re =
    /([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\.children\[\s*(\d+)\s*\]\s*<==\s*([^;]+);/g;
  for (const m of src.matchAll(re)) {
    const slots = out.get(m[1]) ?? new Map<number, string>();
    slots.set(Number(m[2]), m[3].trim().replace(/\s+/g, " "));
    out.set(m[1], slots);
  }
  return out;
}

const CHILD_COUNTS = extractFoldChildCounts(SRC);
const TAGS = extractTags(SRC);
const CHILDREN = extractChildren(SRC);

/**
 * The circuit's `PsrHFold(n)` takes `n` CHILDREN and places the role tag at external
 * index 0, so the manifest's arity is `n + 1` and the Poseidon state width `t` is
 * `n + 2`. Stated once; every arity assertion below goes through it.
 */
const arityOf = (childCount: number): number => childCount + 1;
const widthOf = (childCount: number): number => childCount + 2;

// ── declared pins — frozen facts with no in-repo carrier ─────────────────────

/**
 * NEM §5.3, the exact 0-based atom order:
 *   A0 g0 · A1 tau_1 · A2 delta_1 · A3 tau_2 · A4 delta_2 · A5 own · A6 dom · A7 r · A8 nk
 *
 * NEM §7.2/§7.3, the typed leaf fold — two nodes, two node roles, depth 2, bottom-up:
 *   N_GSCRIPT = H_FOLD(CS-01, A0, A1, A2, A3, A4)
 *   N_LEAF    = H_FOLD(CS-02, N_GSCRIPT, A5, A6, A7, A8)
 *
 * The circuit names its signals, so the pin is (atom, circuit signal) by position.
 * "A FLAT NODE, A BINARY TREE, A PER-KNOT NODE, A RE-ASSOCIATED FOLD OR ANY
 * 'same value under some argument' TREE IS FORBIDDEN."
 */
const GSCRIPT_ATOMS: ReadonlyArray<readonly [string, string]> = [
  ["A0 g0", "g0"],
  ["A1 tau_1", "tau[0]"],
  ["A2 delta_1", "delta[0]"],
  ["A3 tau_2", "tau[1]"],
  ["A4 delta_2", "delta[1]"],
];

const LEAF_ATOMS: ReadonlyArray<readonly [string, string]> = [
  ["N_GSCRIPT subtree", "gs"],
  ["A5 own", "own"],
  ["A6 dom", "dom"],
  ["A7 r", "rNote"],
  ["A8 nk", "nk"],
];

/**
 * EC-15's positional child order, expressed in the circuit's own signal names.
 *
 * The ORDER and the COUNT are NOT pinned here — they come from
 * `psr1V1BindDescriptor()`. This table only translates a descriptor child name into
 * the signal the circuit uses for it, so a renamed signal is visible and a REORDERED
 * child is caught by the descriptor rather than by this table.
 */
const BIND_CHILD_SIGNAL: Readonly<Record<string, string>> = Object.freeze({
  B01: "B01",
  B02: "B02",
  B03: "B03",
  B04: "B04",
  B06: "B06",
  "B05a#1": "B05a[0]",
  "B05b#1": "B05b[0]",
  "B07#1": "B07[0]",
  "B05a#2": "B05a[1]",
  "B05b#2": "B05b[1]",
  "B07#2": "B07[1]",
  B08: "B08",
  "B09#1": "B09[0]",
  "B12#1": "B12[0]",
  "B09#2": "B09[1]",
  "B12#2": "B12[1]",
  B11: "B11",
  B20w_lo: "wLo",
  B20w_hi: "wHi",
  B21: "B21",
  B14: "B14",
  "B13a#1": "B13a",
  "B13b#1": "B13b",
  "B13c#1": "B13c",
  "B16#1": "B16",
  B17: "B17",
  B18: "B18",
  N1: "n1.out",
  N2: "n2.out",
  N3: "n3.out",
  N4: "n4.out",
  N5: "n5.out",
});

/** Descriptor node name → the circuit component that realizes it. */
const BIND_NODE_COMPONENT: Readonly<Record<string, string>> = Object.freeze({
  N1: "n1",
  N2: "n2",
  N3: "n3",
  N4: "n4",
  N5: "n5",
  N6: "n6",
});

describe("PSR1_RELATION_V1 — IC-02 circuit literal and topology extraction", () => {
  describe("0 — the gate itself is wired to the real source", () => {
    it("the circuit source exists, is non-trivial and is the committed file", () => {
      expect(fs.existsSync(CIRCUIT_PATH), "circuit source present").to.equal(
        true
      );
      expect(RAW.length, "circuit source is non-trivial").to.be.greaterThan(
        10000
      );
      expect(RAW).to.contain("pragma circom");
    });

    it("comment stripping removes prose without removing constraints", () => {
      // A tag that appears ONLY in a comment must not survive into SRC, or every
      // extraction below could be satisfied by documentation.
      expect(RAW).to.contain("//");
      expect(SRC).to.not.contain("A FLAT NODE");
      expect(SRC).to.contain("<==");
      expect(SRC).to.contain("===");
    });

    it("every fold instantiation was extracted", () => {
      // 13 instantiations; the 14th `PsrHFold(` occurrence is the template header.
      const occurrences = (SRC.match(/PsrHFold\(/g) ?? []).length;
      const instantiations = (SRC.match(/=\s*PsrHFold\(\s*\d+\s*\)\s*;/g) ?? [])
        .length;
      expect(
        occurrences - instantiations,
        "only the template declaration"
      ).to.equal(1);
      expect(CHILD_COUNTS.size, "distinct fold components").to.equal(13);
    });
  });

  // ── 1. TAG ROLES ───────────────────────────────────────────────────────────
  describe("1 — tag roles ARE the frozen registry numerals", () => {
    /**
     * Every `.tag <== N` site in the circuit, against the independent registry.
     * The table is exhaustive by construction: §1's last case proves no tag site
     * exists that this table does not name.
     */
    const EXPECTED_TAGS: ReadonlyArray<readonly [string, bigint, string]> = [
      ["gsFold", TAG_PSR1_V1_GSCRIPT_FOLD, "CS-01 N_GSCRIPT"],
      ["cFold", TAG_PSR1_V1_LEAF_COMMIT, "CS-02 N_LEAF = COMMIT(theta)"],
      ["emptyFold", TAG_PSR1_V1_LEAF_COMMIT, "CS-02 EMPTY_PSR1_V1[0]"],
      ["node", TAG_NODE, "the pre-existing shared H_NODE role"],
      ["inNf", TAG_PSR1_V1_NULLIFIER_DERIVE, "CS-03 NF"],
      ["f", TAG_PSR1_V1_OUTPUT_DERIVE, "CS-08 D_o(k)"],
      ["payload", TAG_PSR1_RELATION_PAYLOAD_COMMIT, "RS-04 B12"],
    ];

    EXPECTED_TAGS.forEach(([component, expected, role]) => {
      it(`${component}.tag is ${expected} — ${role}`, () => {
        const found = TAGS.get(component);
        expect(found, `${component} has a tag site`).to.not.equal(undefined);
        expect(
          [...found!],
          `${component} carries exactly one literal tag`
        ).to.deep.equal([expected]);
      });
    });

    it("all six BIND fold tags ARE the frozen relation-scoped numerals", () => {
      const descriptor = psr1V1BindDescriptor();
      expect(descriptor.nodes.length, "six nodes").to.equal(6);
      descriptor.nodes.forEach((node) => {
        const component = BIND_NODE_COMPONENT[node.node];
        expect(component, `${node.node} maps to a component`).to.be.a("string");
        const found = TAGS.get(component);
        expect(found, `${component} has a tag site`).to.not.equal(undefined);
        expect(
          [...found!].map((t) => t.toString()),
          `${node.node} (${node.role}) tag`
        ).to.deep.equal([node.numeral]);
      });
    });

    it("NO tag site exists that this suite does not cover", () => {
      const covered = new Set<string>([
        ...EXPECTED_TAGS.map(([c]) => c),
        ...Object.values(BIND_NODE_COMPONENT),
      ]);
      const uncovered = [...TAGS.keys()].filter((k) => !covered.has(k));
      expect(
        uncovered,
        `uncovered tag sites: ${uncovered.join(", ")}`
      ).to.deep.equal([]);
      expect(TAGS.size, "distinct tagged components").to.equal(covered.size);
    });

    it("the circuit introduces no role numeral outside the frozen allocation", () => {
      // Contract-scoped 9..16 and relation-scoped 17..24 are the whole allocation.
      const all = new Set<bigint>();
      for (const set of TAGS.values()) for (const t of set) all.add(t);
      for (const tag of all) {
        const inContract = tag >= 9n && tag <= 16n;
        const inRelation = tag >= 17n && tag <= 24n;
        const shared = tag === TAG_NODE;
        expect(
          inContract || inRelation || shared,
          `tag ${tag} is outside the frozen allocation`
        ).to.equal(true);
      }
    });
  });

  // ── 2. NODE ARITIES ────────────────────────────────────────────────────────
  describe("2 — node arities", () => {
    it("both leaf node arities are 6 (t = 7) — N_GSCRIPT and N_LEAF", () => {
      for (const component of ["gsFold", "cFold"]) {
        const n = CHILD_COUNTS.get(component);
        expect(n, `${component} instantiated`).to.not.equal(undefined);
        expect(arityOf(n!), `${component} arity`).to.equal(6);
        expect(widthOf(n!), `${component} state width t`).to.equal(7);
      }
    });

    it("the empty-leaf fold matches the leaf fold exactly", () => {
      expect(CHILD_COUNTS.get("emptyFold")).to.equal(CHILD_COUNTS.get("cFold"));
    });

    it("H_NODE and NF are arity 3 (t = 4)", () => {
      for (const component of ["node", "inNf"]) {
        const n = CHILD_COUNTS.get(component)!;
        expect(arityOf(n), `${component} arity`).to.equal(3);
        expect(widthOf(n), `${component} t`).to.equal(4);
      }
    });

    it("the delivery derivation is arity 9 (t = 10)", () => {
      const n = CHILD_COUNTS.get("f")!;
      expect(arityOf(n)).to.equal(9);
      expect(widthOf(n)).to.equal(10);
    });

    it("B12 is arity 8 (t = 9)", () => {
      const n = CHILD_COUNTS.get("payload")!;
      expect(arityOf(n)).to.equal(8);
      expect(widthOf(n)).to.equal(9);
    });

    it("all six BIND arities and widths match the descriptor", () => {
      psr1V1BindDescriptor().nodes.forEach((node) => {
        const n = CHILD_COUNTS.get(BIND_NODE_COMPONENT[node.node])!;
        expect(n, `${node.node} child count`).to.equal(node.childCount);
        expect(arityOf(n), `${node.node} arity`).to.equal(node.arity);
        expect(widthOf(n), `${node.node} t`).to.equal(node.t);
      });
    });

    it("no fold exceeds the frozen arity bound", () => {
      for (const [component, n] of CHILD_COUNTS)
        expect(arityOf(n), `${component} arity within bound 12`).to.be.at.most(
          12
        );
    });
  });

  // ── 3 + 4. CHILD POSITIONS AND THE NINE ATOM INDICES ───────────────────────
  describe("3/4 — child positions and the nine atom indices", () => {
    it("N_GSCRIPT carries atoms A0..A4 at their frozen positions", () => {
      const slots = CHILDREN.get("gsFold")!;
      expect(slots.size, "five children").to.equal(
        PSR1_LITE_V1_GSCRIPT_ATOM_COUNT
      );
      GSCRIPT_ATOMS.forEach(([atom, signal], index) => {
        expect(slots.get(index), `${atom} at position ${index}`).to.equal(
          signal
        );
      });
    });

    it("N_LEAF carries the Gscript subtree at 0 and atoms A5..A8 after it", () => {
      const slots = CHILDREN.get("cFold")!;
      expect(slots.size, "five children").to.equal(5);
      LEAF_ATOMS.forEach(([atom, signal], index) => {
        expect(slots.get(index), `${atom} at position ${index}`).to.equal(
          signal
        );
      });
    });

    it("the nine atoms appear exactly once each across the two leaf nodes", () => {
      const placed = [
        ...GSCRIPT_ATOMS.map(([atom]) => atom),
        ...LEAF_ATOMS.map(([atom]) => atom),
      ].filter((atom) => atom !== "N_GSCRIPT subtree");
      expect(placed.length, "nine atoms").to.equal(
        PSR1_LITE_V1_LEAF_ATOM_COUNT
      );
      expect(new Set(placed).size, "no atom placed twice").to.equal(
        PSR1_LITE_V1_LEAF_ATOM_COUNT
      );
    });

    it("the Gscript root enters as ONE child, never flattened into the outer node", () => {
      const leaf = CHILDREN.get("cFold")!;
      expect(leaf.get(0), "position 0 is the Gscript subtree").to.equal("gs");
      // If the five raw atoms had been flattened in, the outer node would carry them.
      for (const [, signal] of GSCRIPT_ATOMS)
        expect(
          [...leaf.values()],
          `${signal} must not appear in the outer node`
        ).to.not.contain(signal);
    });

    it("the empty leaf is the all-zero preimage under the same role", () => {
      const slots = CHILDREN.get("emptyFold")!;
      expect(slots.size).to.equal(5);
      for (let i = 0; i < 5; i++)
        expect(slots.get(i), `empty child ${i}`).to.equal("0");
    });

    it("H_NODE children are (left, right) in that order", () => {
      const slots = CHILDREN.get("node")!;
      expect(slots.get(0)).to.equal("left[h]");
      expect(slots.get(1)).to.equal("right[h]");
    });

    it("NF children are (nk, C) in that order", () => {
      const slots = CHILDREN.get("inNf")!;
      expect(slots.get(0)).to.equal("inNk[i]");
      expect(slots.get(1)).to.equal("inCommit[i].commitment");
    });

    it("the delivery derivation child order is frozen", () => {
      const slots = CHILDREN.get("f")!;
      const expected = [
        "k",
        "sharedX",
        "ephemeralPublic",
        "slot",
        "b01",
        "b02",
        "b03",
        "b04",
      ];
      expect(slots.size, "eight children").to.equal(expected.length);
      expected.forEach((signal, index) =>
        expect(slots.get(index), `D_o child ${index}`).to.equal(signal)
      );
    });

    it("B12 places the one-based slot index at position 0, components after it", () => {
      const slots = CHILDREN.get("payload")!;
      expect(slots.get(0), "the literal slot index, one-based").to.equal(
        "o + 1"
      );
      // The six components are loop-placed at 1..6; assert the generator, not a
      // per-index literal that does not exist in the source.
      expect(SRC).to.contain("payload[o].children[c + 1] <== cipher[o][c];");
      expect(SRC).to.match(/for\s*\(\s*var\s+c\s*=\s*0\s*;\s*c\s*<\s*6\s*;/);
    });

    it("every BIND child sits at its frozen position, by descriptor order", () => {
      psr1V1BindDescriptor().nodes.forEach((node) => {
        const slots = CHILDREN.get(BIND_NODE_COMPONENT[node.node])!;
        expect(slots.size, `${node.node} child count`).to.equal(
          node.children.length
        );
        node.children.forEach((child) => {
          const signal = BIND_CHILD_SIGNAL[child.name];
          expect(signal, `${child.name} has a signal mapping`).to.be.a(
            "string"
          );
          // The descriptor indexes the PREIMAGE (tag at 0, children from 1); the
          // circuit's `children[]` array is 0-based. The offset IS the position-0
          // tag rule, so it is applied explicitly rather than absorbed silently.
          expect(
            child.externalIndex,
            `${child.name} is never at the tag slot`
          ).to.be.greaterThan(0);
          const circuitIndex = child.externalIndex - 1;
          expect(
            slots.get(circuitIndex),
            `${node.node} preimage index ${child.externalIndex} must be ${child.name}`
          ).to.equal(signal);
        });
      });
    });

    it("the position-0 tag rule holds for every fold", () => {
      // The tag is never a child: children are 0-based and the tag sits at external
      // index 0 of the PREIMAGE, ahead of them all.
      psr1V1BindDescriptor().nodes.forEach((node) =>
        expect(node.tagExternalIndex, `${node.node} tag index`).to.equal(0)
      );
      for (const [component, slots] of CHILDREN) {
        const n = CHILD_COUNTS.get(component);
        if (n === undefined) continue;
        for (const index of slots.keys())
          expect(index, `${component} child index within range`).to.be.lessThan(
            n
          );
      }
    });
  });

  // ── 5. PADDING CONSTANTS ───────────────────────────────────────────────────
  describe("5 — both padding constants", () => {
    it("the inactive OUTPUT slot carries C_PAD from the registry", () => {
      expect(SRC).to.contain(
        `(B09[o] - ${CONST_PSR1_V1_SLOT_PAD_COMMITMENT}) === 0`
      );
    });

    it("the inactive INPUT slot carries PAD_NULLIFIER from the registry", () => {
      expect(SRC).to.contain(
        `(B07[i] - ${CONST_PSR1_V1_SLOT_PAD_NULLIFIER}) === 0`
      );
    });

    it("the two padding constants are distinct and are not role tags", () => {
      expect(CONST_PSR1_V1_SLOT_PAD_COMMITMENT).to.not.equal(
        CONST_PSR1_V1_SLOT_PAD_NULLIFIER
      );
      const tags = new Set<bigint>();
      for (const set of TAGS.values()) for (const t of set) tags.add(t);
      expect(
        tags.has(CONST_PSR1_V1_SLOT_PAD_COMMITMENT),
        "C_PAD is not used as a fold tag"
      ).to.equal(false);
      expect(
        tags.has(CONST_PSR1_V1_SLOT_PAD_NULLIFIER),
        "PAD_NULLIFIER is not used as a fold tag"
      ).to.equal(false);
    });

    it("the inactive B12 slot is the literal zero", () => {
      expect(SRC).to.contain("(1 - p[o]) * B12[o] === 0");
    });
  });

  // ── 6. VERSION IDENTIFIERS ─────────────────────────────────────────────────
  describe("6 — both version identifiers", () => {
    it("B01 is the frozen contract-encoding version", () => {
      expect(SRC).to.contain(
        `B01 === ${ID_PSR1_CONTRACT_ENCODING_VERSION_V1};`
      );
    });

    it("B02 is the frozen relation-encoding version", () => {
      expect(SRC).to.contain(
        `B02 === ${ID_PSR1_RELATION_ENCODING_VERSION_V1};`
      );
    });

    it("both version literals are enforced, not merely carried", () => {
      // `===` is a constraint; `<==` alone would only assign. Both must be `===`.
      expect(SRC).to.match(/B01\s*===\s*\d+\s*;/);
      expect(SRC).to.match(/B02\s*===\s*\d+\s*;/);
    });
  });

  // ── 7. C1-C6 BOUND CONSTANTS ───────────────────────────────────────────────
  describe("7 — the C1-C6 bound constants", () => {
    /**
     * `V_MAX` and `T_SCHED_MAX` are both `2^64 - 1`, and the circuit enforces them
     * as the u64 EMBEDDING — a 64-bit range — not as a literal comparison against
     * the numeral. The extraction therefore checks the bit width, and separately
     * checks that the width really is the one the frozen numeral implies.
     */
    it("V_MAX and T_SCHED_MAX are both the u64 bound", () => {
      expect(PSR1_V1_V_MAX).to.equal(PSR1_V1_T_SCHED_MAX);
      expect(PSR1_V1_V_MAX).to.equal(2n ** 64n - 1n);
    });

    it("C5 range-checks the terminal face at exactly that width", () => {
      const bits = PSR1_V1_V_MAX.toString(2).length;
      expect(bits, "V_MAX is a 64-bit bound").to.equal(64);
      expect(SRC).to.contain("component vRange = RangeBits(64);");
      expect(SRC).to.contain("vRange.v <== v;");
    });

    it("C2 and C4 compare knot times at exactly that width", () => {
      const bits = PSR1_V1_T_SCHED_MAX.toString(2).length;
      expect(bits).to.equal(64);
      expect(SRC).to.contain("component afterT = LessThan(64);");
      expect(SRC).to.contain("component ascending = LessThan(64);");
    });

    it("no schedule comparator is instantiated at a narrower width", () => {
      const widths = [...SRC.matchAll(/LessThan\(\s*(\d+)\s*\)/g)].map((m) =>
        Number(m[1])
      );
      expect(widths.length, "comparator sites exist").to.be.greaterThan(0);
      for (const w of widths)
        expect(w, "no comparator narrower than the u64 bound").to.be.at.least(
          64
        );
    });

    it("C6 is exact finite-set membership over D_V1, not a range", () => {
      expect(PSR1_V1_D_V1, "D_V1 is the single domain {1}").to.deep.equal([1n]);
      expect(SRC).to.contain(`(dom - ${PSR1_V1_D_V1[0]})`);
      expect(SRC).to.contain("domOff === 0;");
    });

    it("C3 pins the padded slot to the literal (0, 0) pair", () => {
      expect(SRC).to.contain("suffixActive === 0;");
      expect(SRC).to.contain("padTau === 0;");
      expect(SRC).to.contain("padTau0 === 0;");
    });

    it("C1 refuses a positive delta at a zero timestamp", () => {
      expect(SRC).to.contain("zeroTauPositive[j] === 0;");
    });
  });

  // ── 8. MERKLE DEPTH ────────────────────────────────────────────────────────
  describe("8 — d = 18", () => {
    it("the membership template is declared at the frozen depth", () => {
      const d = PSR1_V1_TREE_DEPTH;
      expect(d, "frozen depth").to.equal(18);
      expect(SRC).to.contain(`template MerklePath18() {`);
      expect(SRC).to.contain(`signal input siblings[${d}];`);
      expect(SRC).to.contain(`signal input directions[${d}];`);
      expect(SRC).to.contain(`component node[${d}];`);
      expect(SRC).to.contain(`signal cur[${d + 1}];`);
      expect(SRC).to.contain(`root <== cur[${d}];`);
    });

    it("every path loop runs exactly d times", () => {
      const d = PSR1_V1_TREE_DEPTH;
      const loops = [
        ...SRC.matchAll(/for\s*\(\s*var\s+h\s*=\s*0\s*;\s*h\s*<\s*(\d+)\s*;/g),
      ].map((m) => Number(m[1]));
      expect(loops.length, "path loops exist").to.be.greaterThan(0);
      for (const bound of loops)
        expect(bound, "path loop bound is d").to.equal(d);
    });

    it("no other depth appears in a path-shaped declaration", () => {
      const d = PSR1_V1_TREE_DEPTH;
      const declared = [
        ...SRC.matchAll(/(?:siblings|directions)\[\s*(\d+)\s*\]/g),
      ].map((m) => Number(m[1]));
      expect(declared.length).to.be.greaterThan(0);
      for (const n of declared)
        expect(n, "every path array is d-length").to.equal(d);
    });
  });

  // ── 9. SELECTORS — applicability, recorded not assumed ─────────────────────
  describe("9 — the two selectors at external index 1", () => {
    it("SEL_EFFECT_COMMIT and SEL_ACCOUNT_SET are frozen and distinct", () => {
      expect(PSR1_V1_SEL_EFFECT_COMMIT).to.equal(17n);
      expect(PSR1_V1_SEL_ACCOUNT_SET).to.equal(18n);
      expect(PSR1_V1_SEL_EFFECT_COMMIT).to.not.equal(PSR1_V1_SEL_ACCOUNT_SET);
    });

    it("B17 and B18 enter this circuit as opaque leaves, so RS-03 is NOT in scope here", () => {
      // The execution plan's §10.3 selector clause is conditional: "both selectors
      // and their index-1 positions" apply "if any program-side extractor coverage
      // is claimed". In THIS circuit B17/B18 are inputs, never folds, so RS-03 (23)
      // has no site to extract. The selector chaining fold is program-side and is
      // B11/B12 work. This case records that fact so a later batch cannot mistake
      // absence-by-design for missing coverage.
      const tags = new Set<bigint>();
      for (const set of TAGS.values()) for (const t of set) tags.add(t);
      expect(tags.has(23n), "RS-03 has no fold site in this circuit").to.equal(
        false
      );
      const descriptor = psr1V1BindDescriptor();
      const effects = descriptor.nodes.find((n) => n.node === "N5")!;
      const names = effects.children.map((c) => c.name);
      expect(names, "B17 is an N5 child").to.contain("B17");
      expect(names, "B18 is an N5 child").to.contain("B18");
      for (const child of effects.children)
        expect(child.kind, `${child.name} enters as a FIELD`).to.equal("FIELD");
    });
  });

  // ── 10. VENUE — this suite is the named IC-02 owner ────────────────────────
  describe("10 — venue: NEM-GATE delegates here and remains no circuit parser", () => {
    it("NEM-GATE does not itself reach circuit source", () => {
      const gate = fs.readFileSync(NEM_GATE_PATH, "utf8");
      // Assembled at runtime so this assertion cannot match its own text.
      const forbidden = ["." + "circom", "circuits" + "/"];
      const stripped = stripComments(gate);
      for (const token of forbidden)
        expect(
          stripped.includes(token),
          `NEM-GATE must not reach ${token}`
        ).to.equal(false);
    });

    it("NEM-GATE names this file as the IC-02 owner", () => {
      const gate = fs.readFileSync(NEM_GATE_PATH, "utf8");
      expect(gate, "the delegation is recorded in NEM-GATE").to.contain(
        "psr1_circuit_extraction"
      );
    });

    it("no unrelated suite acquires a dependency on the PSR-1 circuit", () => {
      // The layer boundary is only worth asserting if it is enforced against the
      // WHOLE suite directory. Any test naming the PSR-1 circuit is, in effect, a
      // second extractor; the census below keeps that set closed and reviewed.
      //
      //   psr1_circuit_extraction.ts  this file — the IC-02 owner
      //   psr1_relation_v1.ts         B09's relation suite, which asserts a handful
      //                               of circuit facts alongside its semantics
      //   psr1_nem_gate.ts            names it ONLY to delegate; §10 above proves
      //                               the gate itself reaches no circuit source
      const AUTHORIZED = [
        "psr1_circuit_extraction.ts",
        "psr1_relation_v1.ts",
        "psr1_nem_gate.ts",
      ].sort();

      const testsDir = path.join(REPO_ROOT, "tests");
      const referencing = fs
        .readdirSync(testsDir)
        .filter((name) => name.endsWith(".ts"))
        .filter((name) =>
          stripComments(
            fs.readFileSync(path.join(testsDir, name), "utf8")
          ).includes("PSR1_RELATION_V1")
        )
        .sort();

      expect(
        referencing,
        "a suite outside the authorized set now depends on the PSR-1 circuit"
      ).to.deep.equal(AUTHORIZED);
    });
  });
});
