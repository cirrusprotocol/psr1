// PSR-1 Lite V1 — Batch 3 CHECKPOINT 3: the pure deterministic leaf calculator.
//
// SCOPE. This suite exercises the frozen two-node leaf fold through the single
// calculator door and nothing else. There is no normalization to test here, no
// C1-C6 validity, no E01 encoding gate, no COMMIT eligibility, no nullifier, no
// consumed-opening integration, no membership, no tree insertion, no proof and
// no on-chain behaviour. It is a decision basis, not the final B03 corpus, and
// it closes no parent B03 blocker. No fixture is created and none is modified.
//
// THE ORACLE IS MATERIALLY INDEPENDENT, AND THERE IS EXACTLY ONE OF IT.
//
//   THE CP3 ORACLE — circomlibjs 0.1.7, in process. It is PRODUCER 2 of the
//   accepted B02 independence architecture: an independently written Poseidon
//   whose ARK and MDS tables are STORED IN THE PACKAGE, not regenerated from the
//   pinned Grain generator that `hfold.ts` uses. It is driven here exactly as
//   `tests/psr1_hfold_profile.ts` and `tests/psr1_hfold_rust_parity.ts` already
//   drive it, and — decisively — THE TWO-STAGE COMPOSITION IS FORMULATED BY THIS
//   SUITE ITSELF, from LITERAL tag numerals 9 and 10:
//
//       oracleFold(tag, children) = F.toObject(poseidon([tag, ...children]))
//       expectedGscript = oracleFold(9n,  [g0, tau1, delta1, tau2, delta2])
//       expectedLeaf    = oracleFold(10n, [expectedGscript, own, dom, r, nk])
//
//   The PRIMITIVE and the COMPOSITION are therefore both formulated independently
//   of checkpoint 3. The oracle NEVER calls `computeLeafCommitment` and NEVER
//   calls `hFold` to obtain an expected root; this suite does not import `hFold`
//   at all. Rows are owned here as FLAT NINE-ATOM TUPLES in A0..A8 order and are
//   read by index, where the door takes a NESTED record — a different formulation
//   of the same frozen atom order, so agreement is evidence rather than a shared
//   transcription.
//
//   NOT AN ORACLE — the committed B01 corpus, `tests/fixtures/psr1/v1/hfold_vectors.json`.
//   Its `expected` fields are emitted by `vector_emitter.ts` THROUGH THE SAME
//   `hFold` checkpoint 3 reuses, so it is NOT an independent CP3 producer and is
//   never described as one here. IT IS READ AT EXACTLY TWO PLACES, AND NEITHER
//   SUPPLIES AN EXPECTED CP3 ROOT:
//
//       T-04  uses its DIGEST VALUES as PRE-CP3 PRIMITIVE DRIFT ANCHORS. That
//             detects drift in the primitive BENEATH the calculator, and it is
//             not independent evidence for the calculator itself.
//       T-05  reads its METADATA ONLY — the `t` field of every row — to confirm
//             that NO t=11 ROW EXISTS. No digest is compared there.
//
//   `vector_emitter.ts` is neither used nor modified, and no fixture is created
//   or modified.
//
// SENSITIVITY OBLIGATIONS ARE DETERMINISTIC OBSERVED SENSITIVITY OVER PINNED
// VECTORS, never a theorem of collision-freedom. Nothing below is, or may be
// read as, a proof of collision resistance.
//
// CHECKPOINT 1 AND CHECKPOINT 2 ARE TEST-SUBJECT / SETUP PRODUCERS ONLY (T-17).
// Checkpoint 1 CONSTRUCTS a test subject; checkpoint 2 SUPPLIES ITS OWN C1-C6
// VERDICT AS TEST SETUP for that subject, and T-17 does assert
// `failedClauses = []` for one row — that assertion is checkpoint 2's own verdict
// about that row, and it is setup, not a CP3 claim. Neither checkpoint is CP3
// AUTHORITY, neither is THE CP3 ORACLE, neither supplies an EXPECTED COMMITMENT
// ROOT, and neither establishes PROTOCOL COMMIT ELIGIBILITY. A second row makes
// the boundary explicit: a subject that FAILS C1-C6 still computes ordinary inert
// roots, because the calculator gates nothing.

import * as fs from "fs";
import { expect } from "chai";
import * as leafCommitmentModule from "./reference/psr1_v1/leaf_commitment";
import {
  LeafCommitmentPreimageK2,
  LeafCommitmentResult,
  computeLeafCommitment,
} from "./reference/psr1_v1/leaf_commitment";
import { PSR1_V1_REQUIRED_WIDTHS } from "./reference/psr1_v1/hfold_params";
import { constructSuccessorSchedule } from "./reference/psr1_v1/successor_normalization";
import { evaluateCandidateClauseValidity } from "./reference/psr1_v1/clause_validity";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { buildPoseidon } = require("circomlibjs");

const MODULE_PATH = "tests/reference/psr1_v1/leaf_commitment.ts";
const VECTORS_PATH = "tests/fixtures/psr1/v1/hfold_vectors.json";

/** BN254 Fr. Written out here independently, then asserted against the profile. */
const ORACLE_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** The frozen width whitelist, written out independently (remediation §5). */
const ORACLE_REQUIRED_WIDTHS: readonly number[] = [4, 5, 6, 7, 9, 10];

/** The frozen role numerals, written out independently: CS-01 and CS-02. */
const ORACLE_TAG_GSCRIPT = 9n;
const ORACLE_TAG_LEAF = 10n;

// ── Rows: FLAT nine-atom tuples in the frozen A0..A8 order ─────────────────────
//
// A0 g0 · A1 tau_1 · A2 delta_1 · A3 tau_2 · A4 delta_2 · A5 own · A6 dom ·
// A7 r · A8 nk. Deliberately a different carrier from the door's nested record.

type AtomRow = readonly [
  bigint,
  bigint,
  bigint,
  bigint,
  bigint,
  bigint,
  bigint,
  bigint,
  bigint
];

/** The frozen atom names, in slot-major order, for readable failure messages. */
const ATOM_NAMES: readonly string[] = [
  "A0 g0",
  "A1 tau_1",
  "A2 delta_1",
  "A3 tau_2",
  "A4 delta_2",
  "A5 own",
  "A6 dom",
  "A7 r",
  "A8 nk",
];

/** The four atoms folded by the OUTER node only. */
const OUTER_ATOM_INDICES: readonly number[] = [5, 6, 7, 8];

/** The five atoms folded by the INNER (Gscript) node. */
const GSCRIPT_ATOM_INDICES: readonly number[] = [0, 1, 2, 3, 4];

/** m = 0: both slots are the literal padding pair (0, 0). */
const ROW_M0: AtomRow = [1000n, 0n, 0n, 0n, 0n, 11n, 1n, 22n, 33n];

/** m = 1: one active knot, one padding slot. */
const ROW_M1: AtomRow = [1000n, 7n, 5n, 0n, 0n, 11n, 1n, 22n, 33n];

/** m = 2: both slots active. */
const ROW_M2: AtomRow = [1000n, 7n, 5n, 9n, 6n, 11n, 1n, 22n, 33n];

/** The (1,2,3,4,5) schedule row — pairwise distinct atoms, A0..A8 = 1..9. */
const ROW_SCHEDULE: AtomRow = [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n];

/** Every atom 0 — the low canonical-Fr boundary. */
const ROW_ZERO: AtomRow = [0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n];

/** Every atom r - 1 — the high canonical-Fr boundary. */
const ROW_MAX: AtomRow = [
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
  ORACLE_R - 1n,
];

const PINNED_ROWS: ReadonlyArray<{ id: string; row: AtomRow }> = [
  { id: "m=0 all-padding", row: ROW_M0 },
  { id: "m=1", row: ROW_M1 },
  { id: "m=2", row: ROW_M2 },
  { id: "schedule (1,2,3,4,5)", row: ROW_SCHEDULE },
  { id: "all-zero atoms", row: ROW_ZERO },
  { id: "all-(r-1) atoms", row: ROW_MAX },
];

// ── Carrier adapter: flat row -> the door's nested preimage ────────────────────

/**
 * Build the door's input from a flat row. This is a CARRIER TRANSLATION and never
 * an expectation: it computes nothing and calls nothing.
 */
function toPreimage(row: AtomRow): LeafCommitmentPreimageK2 {
  return {
    g0: row[0],
    slots: [
      { tau: row[1], delta: row[2] },
      { tau: row[3], delta: row[4] },
    ],
    own: row[5],
    dom: row[6],
    r: row[7],
    nk: row[8],
  };
}

function withAtom(row: AtomRow, index: number, value: bigint): AtomRow {
  const next = row.slice() as bigint[];
  next[index] = value;
  return next as unknown as AtomRow;
}

function swapAtoms(row: AtomRow, i: number, j: number): AtomRow {
  const next = row.slice() as bigint[];
  const held = next[i];
  next[i] = next[j];
  next[j] = held;
  return next as unknown as AtomRow;
}

function hex32(x: bigint): string {
  return x.toString(16).padStart(64, "0");
}

// ── THE CP3 ORACLE ────────────────────────────────────────────────────────────

let poseidon: any;
let F: any;

/**
 * The independent primitive: circomlibjs 0.1.7, driven exactly as H_FOLD
 * specifies. `initState` omitted => capacity zero; `nOut` omitted => the single
 * output `state[0]`; the tag is an ordinary external input at position 0.
 */
function oracleFold(tag: bigint, children: readonly bigint[]): bigint {
  return F.toObject(poseidon([tag, ...children])) as bigint;
}

/**
 * One CP3 node, with its frozen shape asserted rather than assumed: five
 * children, six external inputs including the tag, and therefore
 * `t = children + 2 = 7`.
 */
function oracleCp3Node(tag: bigint, children: readonly bigint[]): bigint {
  expect(children.length, "CP3 node child count").to.equal(5);
  expect(children.length + 1, "CP3 node external inputs incl. tag").to.equal(6);
  expect(children.length + 2, "CP3 node state width t").to.equal(7);
  return oracleFold(tag, children);
}

interface OracleRoots {
  readonly gscript: bigint;
  readonly leaf: bigint;
}

/**
 * The two-stage composition, formulated HERE from the flat row and literal tags.
 * Stage 1 folds A0..A4; stage 2 folds THAT SCALAR followed by A5..A8.
 */
function oracleRoots(
  row: AtomRow,
  gscriptTag: bigint = ORACLE_TAG_GSCRIPT,
  leafTag: bigint = ORACLE_TAG_LEAF
): OracleRoots {
  const gscript = oracleCp3Node(gscriptTag, [
    row[0],
    row[1],
    row[2],
    row[3],
    row[4],
  ]);
  const leaf = oracleCp3Node(leafTag, [
    gscript,
    row[5],
    row[6],
    row[7],
    row[8],
  ]);
  return { gscript, leaf };
}

// ── Source inspection helpers ─────────────────────────────────────────────────

/**
 * Strip comments while preserving string and template literals — the same
 * distinction `tests/psr1_reference_isolation.ts` draws, formulated separately
 * here: a path or a word NAMED IN PROSE is documentation, not a dependency and
 * not a surface.
 */
function stripComments(src: string): string {
  let out = "";
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const next = src[i + 1];
    if (c === '"' || c === "'" || c === "`") {
      const quote = c;
      out += c;
      i++;
      while (i < n) {
        if (src[i] === "\\") {
          out += src[i] + (src[i + 1] ?? "");
          i += 2;
          continue;
        }
        out += src[i];
        if (src[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (c === "/" && next === "/") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/** Module specifiers reached by import / export-from / require / dynamic import. */
function moduleSpecifiers(code: string): string[] {
  const specifiers: string[] = [];
  const patterns = [
    /\bimport\s+[^;]*?\bfrom\s*["'`]([^"'`]+)["'`]/g,
    /\bimport\s*["'`]([^"'`]+)["'`]/g,
    /\bexport\s+[^;]*?\bfrom\s*["'`]([^"'`]+)["'`]/g,
    /\brequire\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g,
    /\bimport\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g,
  ];
  for (const re of patterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) specifiers.push(m[1]);
  }
  return specifiers;
}

describe("PSR-1 Lite V1 — B03 checkpoint 3: pure deterministic leaf commitment", function () {
  this.timeout(300000);

  let strippedSource: string;
  let committedVectors: any;

  before(async () => {
    poseidon = await buildPoseidon();
    F = poseidon.F;
    strippedSource = stripComments(fs.readFileSync(MODULE_PATH, "utf8"));
    committedVectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
  });

  // ── The oracle's own footing ────────────────────────────────────────────────

  describe("oracle footing", () => {
    it("the independently written modulus matches circomlibjs' field", () => {
      expect(F.p.toString(10)).to.equal(ORACLE_R.toString(10));
    });

    it("the independently written width whitelist matches the frozen profile", () => {
      expect(Array.from(PSR1_V1_REQUIRED_WIDTHS)).to.deep.equal(
        Array.from(ORACLE_REQUIRED_WIDTHS)
      );
    });

    it("this suite never imports the reused primitive", () => {
      // The oracle must not be able to reach `hFold`, even accidentally. The
      // suite's own specifiers are checked, not merely asserted in prose.
      const own = moduleSpecifiers(
        stripComments(fs.readFileSync("tests/psr1_leaf_commitment.ts", "utf8"))
      );
      expect(own).to.not.include("./reference/psr1_v1/hfold");
    });
  });

  // ── T-01 · T-02 — determinism and fresh-object equivalence ──────────────────

  describe("T-01 determinism", () => {
    it("the same input object twice yields identical values in both fields", () => {
      for (const { id, row } of PINNED_ROWS) {
        const preimage = toPreimage(row);
        const first = computeLeafCommitment(preimage);
        const second = computeLeafCommitment(preimage);
        expect(second.gscriptCommitment, `${id} gscript`).to.equal(
          first.gscriptCommitment
        );
        expect(second.leafCommitment, `${id} leaf`).to.equal(
          first.leafCommitment
        );
      }
    });

    it("no state is retained across interleaved calls to different rows", () => {
      const a1 = computeLeafCommitment(toPreimage(ROW_M2));
      computeLeafCommitment(toPreimage(ROW_MAX));
      computeLeafCommitment(toPreimage(ROW_ZERO));
      const a2 = computeLeafCommitment(toPreimage(ROW_M2));
      expect(a2.gscriptCommitment).to.equal(a1.gscriptCommitment);
      expect(a2.leafCommitment).to.equal(a1.leafCommitment);
    });
  });

  describe("T-02 fresh equivalent inputs", () => {
    it("fresh input objects carrying identical atoms yield identical values", () => {
      for (const { id, row } of PINNED_ROWS) {
        const first = computeLeafCommitment(toPreimage(row));
        // A second, structurally identical preimage built from scratch — new
        // objects, new slot records, no shared reference with the first.
        const second = computeLeafCommitment(toPreimage(row));
        expect(second.gscriptCommitment, `${id} gscript`).to.equal(
          first.gscriptCommitment
        );
        expect(second.leafCommitment, `${id} leaf`).to.equal(
          first.leafCommitment
        );
      }
    });
  });

  // ── T-03 — exact independent two-stage oracle equality ──────────────────────

  describe("T-03 independent two-stage oracle equality", () => {
    for (const { id, row } of PINNED_ROWS) {
      it(`matches the independent oracle in BOTH fields — ${id}`, () => {
        const actual = computeLeafCommitment(toPreimage(row));
        const expected = oracleRoots(row);
        expect(hex32(actual.gscriptCommitment), `${id} gscript`).to.equal(
          hex32(expected.gscript)
        );
        expect(hex32(actual.leafCommitment), `${id} leaf`).to.equal(
          hex32(expected.leaf)
        );
      });
    }

    it("the outer node's position-1 child IS the Gscript root, observed", () => {
      // Positive structural evidence, not an output-comparison topology proof:
      // the oracle's stage 2 is fed the stage-1 SCALAR, and the door agrees.
      const row = ROW_SCHEDULE;
      const actual = computeLeafCommitment(toPreimage(row));
      const stage1 = oracleCp3Node(ORACLE_TAG_GSCRIPT, [
        row[0],
        row[1],
        row[2],
        row[3],
        row[4],
      ]);
      const stage2 = oracleCp3Node(ORACLE_TAG_LEAF, [
        stage1,
        row[5],
        row[6],
        row[7],
        row[8],
      ]);
      expect(hex32(actual.gscriptCommitment)).to.equal(hex32(stage1));
      expect(hex32(actual.leafCommitment)).to.equal(hex32(stage2));
    });
  });

  // ── T-04 — the committed corpus's DIGEST VALUES as DRIFT ANCHORS ────────────
  //
  // This is the ONLY place the corpus's `expected` digests are compared. T-05
  // also reads the corpus, but its METADATA ONLY. Neither use supplies an
  // expected CP3 root, and neither makes the corpus an independent CP3 oracle.

  describe("T-04 PRE-CP3 PRIMITIVE DRIFT ANCHOR (NOT an oracle)", () => {
    function committedRow(id: string): any {
      const found = committedVectors.positive.find((v: any) => v.id === id);
      expect(found, `committed row ${id}`).to.not.equal(undefined);
      return found;
    }

    it("the schedule row's gscriptCommitment equals committed P-03/CS-01", () => {
      // NOT INDEPENDENT EVIDENCE. This row's `expected` was emitted through the
      // same `hFold` checkpoint 3 reuses, so agreement here detects drift in the
      // primitive BENEATH the calculator and nothing more. T-03 is the oracle.
      const cs01 = committedRow("P-03/CS-01");
      expect(cs01.t, "P-03/CS-01 width").to.equal(7);
      expect(cs01.roleTag, "P-03/CS-01 role tag").to.equal("9");
      expect(cs01.externalInputs.length, "P-03/CS-01 external inputs").to.equal(
        6
      );
      const actual = computeLeafCommitment(toPreimage(ROW_SCHEDULE));
      expect(hex32(actual.gscriptCommitment)).to.equal(cs01.expected);
    });

    it("P-03/CS-02 is hFold(10,[1..5]) — five children at t=7, NOT a flat leaf", () => {
      // The LR-03 correction, pinned so it cannot silently return: this row omits
      // A5..A8 entirely and is therefore not comparable to a leaf commitment.
      const cs02 = committedRow("P-03/CS-02");
      expect(cs02.t, "P-03/CS-02 width").to.equal(7);
      expect(cs02.roleTag, "P-03/CS-02 role tag").to.equal("10");
      expect(cs02.externalInputs.length, "P-03/CS-02 external inputs").to.equal(
        6
      );
      const actual = computeLeafCommitment(toPreimage(ROW_SCHEDULE));
      expect(
        hex32(actual.leafCommitment),
        "a leaf commitment is NOT hFold(10,[1..5])"
      ).to.not.equal(cs02.expected);
    });
  });

  // ── T-05 — no silent flattening ─────────────────────────────────────────────

  describe("T-05 flattening is excluded structurally", () => {
    it("a flat nine-child leaf needs t=11, which is not an accepted width", () => {
      // tag + 9 children = 10 external inputs => t = 11. The accepted profile has
      // no such width, no parameter set and no corpus row, so the flat
      // construction is NOT COMPUTABLE under it — excluded structurally rather
      // than detected by comparison.
      //
      // CORPUS USE HERE IS METADATA ONLY: the rows' `t` fields are inspected to
      // confirm the ABSENCE of a t=11 row. No `expected` digest is read and
      // nothing is compared against one, so this read supplies no CP3 root and
      // is not a drift anchor — T-04 is the only place digest values are used.
      expect(9 + 2, "flat nine-child state width").to.equal(11);
      expect(Array.from(PSR1_V1_REQUIRED_WIDTHS)).to.not.include(11);
      const t11Rows = [
        ...committedVectors.positive,
        ...committedVectors.negative,
      ].filter((v: any) => v.t === 11);
      expect(t11Rows, "corpus rows at t=11").to.deep.equal([]);
    });

    it("every checkpoint 3 node is five children at t=7, both nodes", () => {
      const preimage = toPreimage(ROW_SCHEDULE);
      expect(preimage.slots.length, "K").to.equal(2);
      // 1 + 2*K = 5 inner children; 1 subtree root + 4 outer atoms = 5 outer.
      expect(1 + 2 * preimage.slots.length, "inner children").to.equal(5);
      expect(1 + OUTER_ATOM_INDICES.length, "outer children").to.equal(5);
      // oracleCp3Node asserts the width on every single oracle call below.
      oracleRoots(ROW_SCHEDULE);
    });

    it("the ORACLE's flat nine-child value differs from the nested leaf", () => {
      // An oracle-side probe only: the flat composition is computed by the
      // independent library, never by the reference profile, and is shown to be a
      // different value. No production constant or width is changed.
      const row = ROW_SCHEDULE;
      const flat = oracleFold(ORACLE_TAG_LEAF, [
        row[0],
        row[1],
        row[2],
        row[3],
        row[4],
        row[5],
        row[6],
        row[7],
        row[8],
      ]);
      const actual = computeLeafCommitment(toPreimage(row));
      expect(hex32(actual.leafCommitment)).to.not.equal(hex32(flat));
    });
  });

  // ── T-06 — Gscript child-order sensitivity ──────────────────────────────────

  describe("T-06 Gscript ordering sensitivity", () => {
    const base = ROW_SCHEDULE; // pairwise distinct atoms
    const cases: ReadonlyArray<{ id: string; row: AtomRow }> = [
      {
        id: "swap slot1 with slot2",
        row: swapAtoms(swapAtoms(base, 1, 3), 2, 4),
      },
      { id: "swap tau_1 with delta_1", row: swapAtoms(base, 1, 2) },
      { id: "swap tau_2 with delta_2", row: swapAtoms(base, 3, 4) },
      { id: "swap g0 with tau_1", row: swapAtoms(base, 0, 1) },
    ];

    for (const { id, row } of cases) {
      it(`both fields are observed to change — ${id}`, () => {
        const original = computeLeafCommitment(toPreimage(base));
        const permuted = computeLeafCommitment(toPreimage(row));
        expect(hex32(permuted.gscriptCommitment), `${id} gscript`).to.not.equal(
          hex32(original.gscriptCommitment)
        );
        expect(hex32(permuted.leafCommitment), `${id} leaf`).to.not.equal(
          hex32(original.leafCommitment)
        );
        // and the independent oracle agrees on the permuted value too
        expect(hex32(permuted.gscriptCommitment)).to.equal(
          hex32(oracleRoots(row).gscript)
        );
        expect(hex32(permuted.leafCommitment)).to.equal(
          hex32(oracleRoots(row).leaf)
        );
      });
    }
  });

  // ── T-07 — outer child-order / topology sensitivity ─────────────────────────

  describe("T-07 outer child-ordering sensitivity", () => {
    const base = ROW_SCHEDULE;
    const cases: ReadonlyArray<{ id: string; row: AtomRow }> = [
      { id: "swap own with dom", row: swapAtoms(base, 5, 6) },
      { id: "swap dom with r", row: swapAtoms(base, 6, 7) },
      { id: "swap r with nk", row: swapAtoms(base, 7, 8) },
    ];

    for (const { id, row } of cases) {
      it(`leaf changes AND gscript stays bit-identical — ${id}`, () => {
        const original = computeLeafCommitment(toPreimage(base));
        const permuted = computeLeafCommitment(toPreimage(row));
        expect(hex32(permuted.leafCommitment), `${id} leaf`).to.not.equal(
          hex32(original.leafCommitment)
        );
        // The POSITIVE equality claim: A5..A8 never enter the inner node.
        expect(hex32(permuted.gscriptCommitment), `${id} gscript`).to.equal(
          hex32(original.gscriptCommitment)
        );
      });
    }
  });

  // ── T-08 — the per-atom mutation matrix, A0..A8 ─────────────────────────────

  describe("T-08 per-atom sensitivity matrix over one pinned base row", () => {
    const base = ROW_SCHEDULE;
    const MUTANT = 424242n;

    for (const index of GSCRIPT_ATOM_INDICES) {
      it(`${ATOM_NAMES[index]} changes BOTH fields`, () => {
        const original = computeLeafCommitment(toPreimage(base));
        const mutated = computeLeafCommitment(
          toPreimage(withAtom(base, index, MUTANT))
        );
        expect(
          hex32(mutated.gscriptCommitment),
          `${ATOM_NAMES[index]} gscript`
        ).to.not.equal(hex32(original.gscriptCommitment));
        expect(
          hex32(mutated.leafCommitment),
          `${ATOM_NAMES[index]} leaf`
        ).to.not.equal(hex32(original.leafCommitment));
      });
    }

    for (const index of OUTER_ATOM_INDICES) {
      it(`${ATOM_NAMES[index]} changes leaf ONLY, gscript bit-identical`, () => {
        const original = computeLeafCommitment(toPreimage(base));
        const mutated = computeLeafCommitment(
          toPreimage(withAtom(base, index, MUTANT))
        );
        expect(
          hex32(mutated.leafCommitment),
          `${ATOM_NAMES[index]} leaf`
        ).to.not.equal(hex32(original.leafCommitment));
        expect(
          hex32(mutated.gscriptCommitment),
          `${ATOM_NAMES[index]} gscript`
        ).to.equal(hex32(original.gscriptCommitment));
      });
    }

    it("every one of the nine atoms is load-bearing for the leaf root", () => {
      // The structural summary of the two-stage split, stated over pinned
      // vectors as OBSERVED SENSITIVITY. It is NOT a collision-resistance claim.
      const original = computeLeafCommitment(toPreimage(base));
      const observed = new Set<string>();
      for (let index = 0; index < 9; index++) {
        const mutated = computeLeafCommitment(
          toPreimage(withAtom(base, index, MUTANT))
        );
        expect(
          hex32(mutated.leafCommitment),
          `${ATOM_NAMES[index]} is not load-bearing`
        ).to.not.equal(hex32(original.leafCommitment));
        observed.add(hex32(mutated.leafCommitment));
      }
      expect(observed.size, "nine distinct observed leaf roots").to.equal(9);
    });
  });

  // ── T-09 — tag sensitivity, ORACLE PROBES ONLY ──────────────────────────────

  describe("T-09 tag sensitivity via oracle probes only", () => {
    // NO PRODUCTION CONSTANT IS CHANGED. The probe tags live here, in the test,
    // and the identity registry is neither edited nor re-tagged.
    const base = ROW_SCHEDULE;

    it("the composition under (9,10) reproduces checkpoint 3", () => {
      const actual = computeLeafCommitment(toPreimage(base));
      const probe = oracleRoots(base, 9n, 10n);
      expect(hex32(actual.gscriptCommitment)).to.equal(hex32(probe.gscript));
      expect(hex32(actual.leafCommitment)).to.equal(hex32(probe.leaf));
    });

    const wrongTagPairs: ReadonlyArray<[bigint, bigint]> = [
      [10n, 9n],
      [9n, 9n],
      [10n, 10n],
      [8n, 11n],
    ];

    for (const [gscriptTag, leafTag] of wrongTagPairs) {
      it(`the composition under (${gscriptTag},${leafTag}) does NOT reproduce it`, () => {
        const actual = computeLeafCommitment(toPreimage(base));
        const probe = oracleRoots(base, gscriptTag, leafTag);
        expect(hex32(probe.leaf), "leaf under wrong tags").to.not.equal(
          hex32(actual.leafCommitment)
        );
      });
    }

    it("a wrong INNER tag also moves the Gscript root", () => {
      const actual = computeLeafCommitment(toPreimage(base));
      for (const gscriptTag of [10n, 8n, 11n]) {
        const probe = oracleRoots(base, gscriptTag, 10n);
        expect(hex32(probe.gscript), `inner tag ${gscriptTag}`).to.not.equal(
          hex32(actual.gscriptCommitment)
        );
      }
    });
  });

  // ── T-10 — the K = 2 schedule face ──────────────────────────────────────────

  describe("T-10 K=2 schedule representation", () => {
    it("the preimage type admits exactly two slots", () => {
      for (const { id, row } of PINNED_ROWS) {
        expect(toPreimage(row).slots.length, `${id} slot count`).to.equal(2);
      }
    });

    it("the m=0 all-padding shape is a valid preimage and matches the oracle", () => {
      const actual = computeLeafCommitment(toPreimage(ROW_M0));
      const expected = oracleRoots(ROW_M0);
      expect(hex32(actual.gscriptCommitment)).to.equal(hex32(expected.gscript));
      expect(hex32(actual.leafCommitment)).to.equal(hex32(expected.leaf));
    });

    it("m=0, m=1 and m=2 fold through the same two nodes at the same widths", () => {
      // NEM §7.4: no shape branch and no `m` leak. The three rows differ only in
      // their atom VALUES; every one of them takes exactly two t=7 folds, which
      // `oracleCp3Node` asserts on each call.
      const roots = [ROW_M0, ROW_M1, ROW_M2].map((row) => ({
        actual: computeLeafCommitment(toPreimage(row)),
        expected: oracleRoots(row),
      }));
      for (const { actual, expected } of roots) {
        expect(hex32(actual.gscriptCommitment)).to.equal(
          hex32(expected.gscript)
        );
        expect(hex32(actual.leafCommitment)).to.equal(hex32(expected.leaf));
      }
      // The padded shape is not a special case: it produces an ordinary root.
      const distinct = new Set(
        roots.map((x) => hex32(x.actual.leafCommitment))
      );
      expect(distinct.size, "three distinct leaf roots").to.equal(3);
    });

    it("no `m` and no `t` is read: the preimage carries neither", () => {
      const preimage: any = toPreimage(ROW_M1);
      expect(Object.keys(preimage).sort()).to.deep.equal([
        "dom",
        "g0",
        "nk",
        "own",
        "r",
        "slots",
      ]);
    });
  });

  // ── T-11 · T-12 — the canonical-Fr call contract boundary ───────────────────

  describe("T-11 boundary atoms admitted by the H_FOLD input contract", () => {
    it("every atom 0 computes and matches the oracle", () => {
      const actual = computeLeafCommitment(toPreimage(ROW_ZERO));
      const expected = oracleRoots(ROW_ZERO);
      expect(hex32(actual.gscriptCommitment)).to.equal(hex32(expected.gscript));
      expect(hex32(actual.leafCommitment)).to.equal(hex32(expected.leaf));
    });

    it("every atom r-1 computes and matches the oracle", () => {
      const actual = computeLeafCommitment(toPreimage(ROW_MAX));
      const expected = oracleRoots(ROW_MAX);
      expect(hex32(actual.gscriptCommitment)).to.equal(hex32(expected.gscript));
      expect(hex32(actual.leafCommitment)).to.equal(hex32(expected.leaf));
    });

    it("r-1 is admitted at every single atom position", () => {
      for (let index = 0; index < 9; index++) {
        const row = withAtom(ROW_SCHEDULE, index, ORACLE_R - 1n);
        const actual = computeLeafCommitment(toPreimage(row));
        const expected = oracleRoots(row);
        expect(hex32(actual.leafCommitment), ATOM_NAMES[index]).to.equal(
          hex32(expected.leaf)
        );
      }
    });
  });

  describe("T-12 out-of-domain input throws from the H_FOLD contract", () => {
    it("an atom equal to r is REJECTED and never reduced", () => {
      for (let index = 0; index < 9; index++) {
        const row = withAtom(ROW_SCHEDULE, index, ORACLE_R);
        expect(
          () => computeLeafCommitment(toPreimage(row)),
          ATOM_NAMES[index]
        ).to.throw(/value >= r is REJECTED and is never reduced/);
      }
    });

    it("a negative atom is REJECTED", () => {
      for (let index = 0; index < 9; index++) {
        const row = withAtom(ROW_SCHEDULE, index, -1n);
        expect(
          () => computeLeafCommitment(toPreimage(row)),
          ATOM_NAMES[index]
        ).to.throw(/negative value is not a canonical Fr/);
      }
    });

    it("checkpoint 3 defines no catch, no result variant and no refusal code", () => {
      // An arithmetic precondition failure is API MISUSE, not a semantic refusal:
      // it carries no clause meaning and gets no identifier here.
      expect(strippedSource).to.not.match(/\btry\b/);
      expect(strippedSource).to.not.match(/\bcatch\b/);
      expect(strippedSource).to.not.match(/\bthrow\b/);
      expect(strippedSource.toLowerCase()).to.not.contain("outcome");
    });
  });

  // ── T-13 · T-14 — caller input and result independence ──────────────────────

  describe("T-13 no caller mutation", () => {
    it("a deep-frozen preimage computes, and every field survives byte-identical", () => {
      const row = ROW_M2;
      const preimage = toPreimage(row);
      Object.freeze(preimage.slots[0]);
      Object.freeze(preimage.slots[1]);
      Object.freeze(preimage.slots);
      Object.freeze(preimage);

      const before = [
        preimage.g0,
        preimage.slots[0].tau,
        preimage.slots[0].delta,
        preimage.slots[1].tau,
        preimage.slots[1].delta,
        preimage.own,
        preimage.dom,
        preimage.r,
        preimage.nk,
      ];

      const actual = computeLeafCommitment(preimage);
      expect(hex32(actual.leafCommitment)).to.equal(
        hex32(oracleRoots(row).leaf)
      );

      const after = [
        preimage.g0,
        preimage.slots[0].tau,
        preimage.slots[0].delta,
        preimage.slots[1].tau,
        preimage.slots[1].delta,
        preimage.own,
        preimage.dom,
        preimage.r,
        preimage.nk,
      ];
      expect(after).to.deep.equal(before);
      expect(after).to.deep.equal(Array.from(row));
      expect(preimage.slots.length, "no slot appended").to.equal(2);
    });
  });

  describe("T-14 result independence", () => {
    it("two calls return distinct objects", () => {
      const preimage = toPreimage(ROW_M2);
      const first = computeLeafCommitment(preimage);
      const second = computeLeafCommitment(preimage);
      expect(first).to.not.equal(second);
      expect(first.leafCommitment).to.equal(second.leafCommitment);
    });

    it("mutating a returned object does not affect a later call", () => {
      const preimage = toPreimage(ROW_M2);
      const first: any = computeLeafCommitment(preimage);
      const pristine = hex32(first.leafCommitment);
      first.leafCommitment = 1n;
      first.gscriptCommitment = 2n;
      const second = computeLeafCommitment(preimage);
      expect(hex32(second.leafCommitment)).to.equal(pristine);
    });
  });

  // ── T-15 — no checkpoint 1 and no checkpoint 2 dependency ───────────────────

  describe("T-15 the calculator calls neither checkpoint 1 nor checkpoint 2", () => {
    it("the stripped source names no checkpoint 1 or checkpoint 2 module", () => {
      expect(strippedSource).to.not.contain("successor_normalization");
      expect(strippedSource).to.not.contain("clause_validity");
      expect(strippedSource).to.not.contain("constructSuccessorSchedule");
      expect(strippedSource).to.not.contain("evaluateCandidateClauseValidity");
    });

    it("the import set is exactly { ./hfold , the identity registry }", () => {
      const specifiers = moduleSpecifiers(strippedSource);
      expect(specifiers.slice().sort()).to.deep.equal([
        "../../../lib/zk_indexer/psr1_identity_registry",
        "./hfold",
      ]);
    });

    it("no dynamic import, require or re-export exists", () => {
      expect(strippedSource).to.not.match(/\brequire\s*\(/);
      expect(strippedSource).to.not.match(/\bimport\s*\(/);
      expect(strippedSource).to.not.match(/\bexport\s+\*/);
      expect(strippedSource).to.not.match(/\bexport\s*\{/);
    });

    it("no checkpoint 1 or checkpoint 2 numeral is imported", () => {
      // Checkpoint 2's precedent of importing V_MAX and K is deliberately not
      // followed: checkpoint 3 bounds nothing, so it needs no bound.
      for (const numeral of [
        "PSR1_V1_V_MAX",
        "PSR1_V1_K",
        "PSR1_V1_T_SCHED_MAX",
        "PSR1_V1_D_V1",
      ]) {
        expect(strippedSource, numeral).to.not.contain(numeral);
      }
    });
  });

  // ── T-16 — no validity, eligibility or COMMIT surface ───────────────────────

  describe("T-16 the result carries no aggregate validity or eligibility state", () => {
    it("the result's own keys are exactly the two roots", () => {
      const actual: LeafCommitmentResult = computeLeafCommitment(
        toPreimage(ROW_M2)
      );
      expect(Object.keys(actual)).to.deep.equal([
        "gscriptCommitment",
        "leafCommitment",
      ]);
    });

    it("the source carries no eligibility, refusal, publication or NF surface", () => {
      const lowered = strippedSource.toLowerCase();
      for (const forbidden of [
        "isvalid",
        "valid",
        "eligib",
        "refusal",
        "publish",
        "publication",
        "insert",
        "nullifier",
        "commiteligible",
        "status",
        "provenance",
        "membership",
        "n_out_pos",
      ]) {
        expect(lowered, `forbidden surface: ${forbidden}`).to.not.contain(
          forbidden
        );
      }
    });

    it("both result fields are plain bigints and nothing else", () => {
      const actual: any = computeLeafCommitment(toPreimage(ROW_M2));
      expect(typeof actual.gscriptCommitment).to.equal("bigint");
      expect(typeof actual.leafCommitment).to.equal("bigint");
    });

    it("exactly one runtime export and exactly three exported types", () => {
      // The measured public surface, read from the real module rather than
      // asserted in prose.
      expect(Object.keys(leafCommitmentModule)).to.deep.equal([
        "computeLeafCommitment",
      ]);
      const exportedFunctions =
        strippedSource.match(/export function (\w+)/g) ?? [];
      const exportedInterfaces =
        strippedSource.match(/export interface (\w+)/g) ?? [];
      expect(exportedFunctions).to.deep.equal([
        "export function computeLeafCommitment",
      ]);
      expect(exportedInterfaces).to.deep.equal([
        "export interface PreimageKnotSlot",
        "export interface LeafCommitmentPreimageK2",
        "export interface LeafCommitmentResult",
      ]);
      expect(strippedSource).to.not.match(/\bexport\s+const\b/);
      expect(strippedSource).to.not.match(/\bexport\s+type\b/);
    });

    it("exactly one module-private helper exists and it is not exported", () => {
      const allFunctions = strippedSource.match(/function (\w+)/g) ?? [];
      expect(allFunctions).to.deep.equal([
        "function foldGscriptNode",
        "function computeLeafCommitment",
      ]);
      expect((leafCommitmentModule as any).foldGscriptNode).to.equal(undefined);
    });

    it("the reused primitive is not re-exported and no second one is written", () => {
      expect(strippedSource).to.not.contain("permute");
      expect(strippedSource).to.not.contain("roundConstants");
      expect(strippedSource).to.not.contain("mds");
      expect(strippedSource).to.not.contain("generateWidthParameters");
      // hFold is CALLED exactly twice, and never re-exported.
      const calls = strippedSource.match(/hFold\(/g) ?? [];
      expect(calls.length, "hFold call sites").to.equal(2);
      expect((leafCommitmentModule as any).hFold).to.equal(undefined);
      expect((leafCommitmentModule as any).TAG_PSR1_V1_GSCRIPT_FOLD).to.equal(
        undefined
      );
      expect((leafCommitmentModule as any).TAG_PSR1_V1_LEAF_COMMIT).to.equal(
        undefined
      );
    });
  });

  // ── T-17 — integration evidence, explicitly classified ──────────────────────

  describe("T-17 checkpoint 1 / checkpoint 2 as SUBJECT PRODUCERS only", () => {
    it("a CP1 canonical schedule and an all-true CP2 subject feed the calculator", () => {
      // CLASSIFICATION, EXPLICIT: checkpoint 1 and checkpoint 2 appear here as
      // TEST-SUBJECT / SETUP PRODUCERS and nothing else. Checkpoint 1 CONSTRUCTS
      // the subject; checkpoint 2 SUPPLIES ITS OWN C1-C6 VERDICT AS SETUP for it,
      // and the `failedClauses = []` assertion below is exactly that — checkpoint
      // 2's own verdict about this one row. Neither checkpoint is CHECKPOINT 3
      // AUTHORITY, neither is THIS SUITE'S ORACLE, neither supplies an EXPECTED
      // COMMITMENT ROOT, and neither establishes PROTOCOL COMMIT ELIGIBILITY —
      // the expected roots below still come from the independent circomlibjs
      // composition, and checkpoint 3 gates nothing on any of it.
      const slotContext = 100n;
      const schedule = constructSuccessorSchedule(
        1000n,
        [
          { tau: 150n, delta: 5n },
          { tau: 150n, delta: 7n },
          { tau: 200n, delta: 9n },
          { tau: 50n, delta: 3n },
        ],
        slotContext
      );
      expect(schedule.outcome).to.equal("SUCCESS_CANONICAL_K2");
      if (schedule.outcome !== "SUCCESS_CANONICAL_K2") return;

      const domain = 1n; // D_V1 = {1}
      const verdicts = evaluateCandidateClauseValidity({
        g0: schedule.g0Prime,
        slots: schedule.slots,
        t: slotContext,
        dom: domain,
      });
      expect(verdicts.failedClauses, "all six clauses hold").to.deep.equal([]);

      // own / dom / r / nk are THIS SUITE's own literals: no checkpoint derives
      // them, and checkpoint 3 validates none of them.
      const row: AtomRow = [
        schedule.g0Prime,
        schedule.slots[0].tau,
        schedule.slots[0].delta,
        schedule.slots[1].tau,
        schedule.slots[1].delta,
        12345n,
        domain,
        6789n,
        4242n,
      ];

      const actual = computeLeafCommitment(toPreimage(row));
      const expected = oracleRoots(row);
      expect(hex32(actual.gscriptCommitment)).to.equal(hex32(expected.gscript));
      expect(hex32(actual.leafCommitment)).to.equal(hex32(expected.leaf));
    });

    it("a CP2 subject that FAILS clauses still computes: no gate is implied", () => {
      // The pure-calculator boundary, observed. A calculated value from a failing
      // opening IS NOT a PSR-1 Lite V1 commitment (NEM §4.3 E08-5) — the later
      // COMMIT flow must establish E01 and C1-C6 before any protocol use — and
      // checkpoint 3 neither performs that gate nor claims to have passed it.
      const failing = {
        g0: 1000n,
        slots: [
          { tau: 50n, delta: 5n },
          { tau: 0n, delta: 0n },
        ] as readonly [
          { tau: bigint; delta: bigint },
          { tau: bigint; delta: bigint }
        ],
        t: 100n,
        dom: 999n,
      };
      const verdicts = evaluateCandidateClauseValidity(failing);
      expect(
        verdicts.failedClauses.length,
        "the subject is invalid"
      ).to.be.greaterThan(0);

      const row: AtomRow = [
        failing.g0,
        failing.slots[0].tau,
        failing.slots[0].delta,
        failing.slots[1].tau,
        failing.slots[1].delta,
        12345n,
        failing.dom,
        6789n,
        4242n,
      ];
      const actual = computeLeafCommitment(toPreimage(row));
      const expected = oracleRoots(row);
      expect(hex32(actual.leafCommitment)).to.equal(hex32(expected.leaf));
      expect(Object.keys(actual)).to.deep.equal([
        "gscriptCommitment",
        "leafCommitment",
      ]);
    });
  });
});
