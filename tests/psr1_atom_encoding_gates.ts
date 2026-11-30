// PSR-1 Lite V1 — Batch 3 CHECKPOINT 6: the STAGE-3 atom-level encoding and
// validity gate pair.
//
// SCOPE. This suite exercises exactly two frozen gates — B03 execution plan
// §4.1 ROW 10 (the atom-level `own` gate, EC-22) and §4.1 ROW 11 PART 1 (the
// canonical domain-id encoding gate, P4-DOM §10.1 PART 1) — and nothing else.
// There is no terminal value here, no output classification, no `n_out_pos`, no
// insertion counting, no normalization, no leaf commitment, no nullifier, no
// COMMIT eligibility, no membership, no tree insertion, no transition flow, no
// proof and no on-chain behaviour. It is a decision basis, not the final B03
// corpus, and it closes no parent B03 blocker:
// NOT_APPLICABLE_TO_CHECKPOINT_6. No fixture is created and none is modified.
//
// ROWS 3 AND 9 REMAIN OPEN. Row 3 (terminal value) and row 9 (output
// classification / `n_out_pos` / insertion counting) are B03's own
// responsibilities and are NOT implemented by this checkpoint. The B03 gap set
// goes from { 3, 9, 10, 11-PART-1 } to { 3, 9 }; B03 is therefore NOT closed
// here, and this suite asserts that absence rather than any weakened form of it.
//
// THE ORACLE IS THE FROZEN TEXT, HAND-TRANSCRIBED — THE DOOR IS NEVER CONSULTED.
//
//   Every expected verdict below is a STRING LITERAL written into this file at
//   definition time from EC-22, A11 §6.2 and P4-DOM §10.1 PART 1. No expected
//   outcome is obtained by calling `ownAtomValidity` or `domEncodingGate`, and
//   no expectation is computed from the module's own comparison.
//
//   The modulus is written out INDEPENDENTLY here as `ORACLE_R` and is then
//   asserted equal to the B01 constant the module imports, so a drift in either
//   is caught rather than shared.
//
//   The range test is re-expressed in a DIFFERENT FORMULATION from the door: the
//   module asks `value < 0n || value >= r` (an exclusive refusal test), while
//   `oracleIsCanonicalFr` asks `value >= 0n && value <= r - 1n` (an inclusive
//   admission test). The two agree on every pinned row or a test fails.
//
//   NOTHING IS REIMPLEMENTED. There is no H_FOLD here, no Poseidon, no `N_t`, no
//   leaf commitment and NO SECOND C1-C6 EVALUATOR.
//
// CHECKPOINT 2 IS A TEST-SUBJECT PRODUCER, NEVER THE ORACLE.
//   T-04 and T-05 need a real `C6` verdict to exhibit the frozen PART 1 / PART 2
//   separation, so `evaluateCandidateClauseValidity` is called to OBSERVE C6.
//   Its answers are not authority: the expected values are independent literals
//   derived by reading the frozen text — `C6(0) = false` by the ZERO EXCLUSION,
//   which is unconditional, and `C6(2) = false` because `D_V1 = { 1 }` is a
//   frozen singleton tested by EXACT FINITE-SET MEMBERSHIP and 2 is not 1. The
//   claim under test is a CP6 claim (PART 1 admits where PART 2 rejects), not
//   the C1-C6 claim checkpoint 2 itself establishes.
//
// DETERMINISM. No `Math.random`, no crypto randomness, no `Date.now`, no
// process time, no environment seed and no generator is used or seeded anywhere
// in this file. Every input is a literal in this source, so every failure is
// reproducible from the test name and the row id alone.
//
// THE SOURCE-TEXT CHECKS ARE BOUNDED POLICY GUARDS, NOT UNIVERSAL PROOFS.
//   Needles and regexes live HERE, in the suite. The scanned region is the
//   MODULE file, which this file's text cannot enter — so no guard can match its
//   own assertion. Each guard first runs a POSITIVE CONTROL, so none can pass
//   vacuously on a misread or empty file. What they cannot do is prove that no
//   semantically equivalent computation exists by other means, and none of them
//   is offered as such. Every value-level claim is decided against a hand-pinned
//   literal instead.

import * as fs from "fs";
import { expect } from "chai";
import * as atomEncodingGatesModule from "./reference/psr1_v1/atom_encoding_gates";
import {
  ownAtomValidity,
  domEncodingGate,
  OwnAtomGateResult,
  DomEncodingGateResult,
} from "./reference/psr1_v1/atom_encoding_gates";
import { BN254_FR_MODULUS } from "./reference/psr1_v1/hfold_params";
import { evaluateCandidateClauseValidity } from "./reference/psr1_v1/clause_validity";

const MODULE_PATH = "tests/reference/psr1_v1/atom_encoding_gates.ts";
const SUITE_PATH = "tests/psr1_atom_encoding_gates.ts";
const README_PATH = "tests/reference/psr1_v1/README.md";

// ── The independent oracle footing ────────────────────────────────────────────

/** BN254's Fr modulus, written out here independently of the module. */
const ORACLE_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** The three `own` arms and the two `dom` arms, as frozen literals. */
const OWN_ADMITTED = "OWN_ATOM_ADMITTED";
const OWN_NON_CANONICAL = "OWN_NON_CANONICAL";
const OWN_IDENTITY_LOCUS = "OWN_IDENTITY_LOCUS";
const DOM_ADMITTED = "DOM_ENCODING_ADMITTED";
const DOM_NON_CANONICAL = "DOM_NON_CANONICAL";

/**
 * Canonicality, expressed INCLUSIVELY — deliberately a different formulation
 * from the door's exclusive refusal test. It is a transcription of the frozen
 * rule, never a call to the subject.
 */
function oracleIsCanonicalFr(value: bigint): boolean {
  return value >= 0n && value <= ORACLE_R - 1n;
}

/** EC-22, re-expressed independently: canonicality first, then identity locus. */
function oracleOwnOutcome(own: bigint): string {
  if (!oracleIsCanonicalFr(own)) return OWN_NON_CANONICAL;
  return own === 0n ? OWN_IDENTITY_LOCUS : OWN_ADMITTED;
}

/** P4-DOM PART 1, re-expressed independently: canonicality and nothing else. */
function oracleDomOutcome(dom: bigint): string {
  return oracleIsCanonicalFr(dom) ? DOM_ADMITTED : DOM_NON_CANONICAL;
}

// ── Checkpoint 2 as a TEST-SUBJECT PRODUCER (never the oracle) ────────────────

/**
 * Observe checkpoint 2's `C6` for one `dom`.
 *
 * Only `dom` varies; the surrounding face is a fixed well-formed shape so that
 * the observation is unambiguous. `C6` reads `dom` alone, so no other field can
 * influence it. NO SECOND EVALUATOR IS WRITTEN HERE — this calls the accepted
 * checkpoint 2 door and reads one field of its result.
 */
function observeCheckpoint2C6(dom: bigint): boolean {
  return evaluateCandidateClauseValidity({
    g0: 10n,
    slots: [
      { tau: 5n, delta: 3n },
      { tau: 0n, delta: 0n },
    ],
    t: 1n,
    dom,
  }).clauses.C6;
}

// ── Bounded source inspection ─────────────────────────────────────────────────
//
// `stripComments`, `moduleSpecifiers` and `uniqueSorted` are the repository's
// established test-side extraction pattern, reused verbatim. No second general
// JavaScript parser is written here.

/** Remove comments while preserving string/template literals verbatim. */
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

/** Every module specifier the code actually references. */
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

function uniqueSorted(values: readonly string[]): string[] {
  return Array.from(new Set(values)).sort();
}

/**
 * SG-1's forbidden needles — DEFERRED CURVE ARITHMETIC ONLY.
 *
 * Every entry is a deferred-curve constant, a helper CALL form, or a deferred
 * arithmetic API name. There is deliberately NO single-character needle and no
 * generic word: a bare letter would occur inside required identifiers such as
 * `ownAtomValidity` and refuse conforming source. The Baby-Jubjub MODULE leg is
 * carried by SG-4's exact import set, which admits only `./hfold_params`.
 */
const SG1_DEFERRED_CURVE_NEEDLES: readonly string[] = [
  "168700",
  "168696",
  "subOrder",
  "sqrt(",
  "mulPointEscalar",
  "inSubgroup",
  "Scalar.",
];

/** SG-2's declared-head parse. The alternation bar is a REAL regex bar. */
const SG2_DECL_RE =
  /\bexport\s+(?:type|interface)\s+([A-Za-z_$][A-Za-z0-9_$]*)/g;

/** SG-3's provenance-brand needles — RV-02 DATA_PREDICATES_ONLY. */
const SG3_BRAND_NEEDLES: readonly string[] = [
  "Symbol(",
  "WeakSet",
  "WeakMap",
  "__brand",
];

/** SG-5's frozen row-9 output-class identifiers. */
const SG5_OUTPUT_CLASS_NEEDLES: readonly string[] = [
  "SEMANTIC_LIVE_OUTPUT",
  "ALL_ZERO_INACTIVE_FACE",
  "OUT_PREFIX_VIOLATION",
];

// ── T-08's fixed input matrix — every arm hand-pinned, no randomness ──────────

interface MatrixRow {
  readonly id: string;
  readonly value: bigint;
  readonly own: string;
  readonly dom: string;
}

/**
 * The frozen matrix: six BOUNDARY rows and nine INTERIOR rows, applied to both
 * doors. Each expected arm is a literal transcribed from the frozen rules, not
 * computed here and never obtained from the subject.
 *
 * THIS IS NOT EXHAUSTIVE COVERAGE OF `bigint`, and it is not offered as such.
 * It is a finite pinned matrix.
 */
const T08_MATRIX: readonly MatrixRow[] = [
  {
    id: "B1 -1",
    value: -1n,
    own: OWN_NON_CANONICAL,
    dom: DOM_NON_CANONICAL,
  },
  {
    id: "B2 0",
    value: 0n,
    own: OWN_IDENTITY_LOCUS,
    dom: DOM_ADMITTED,
  },
  {
    id: "B3 1",
    value: 1n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "B4 r-1",
    value: ORACLE_R - 1n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "B5 r",
    value: ORACLE_R,
    own: OWN_NON_CANONICAL,
    dom: DOM_NON_CANONICAL,
  },
  {
    id: "B6 r+1",
    value: ORACLE_R + 1n,
    own: OWN_NON_CANONICAL,
    dom: DOM_NON_CANONICAL,
  },
  {
    id: "I1 2",
    value: 2n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I2 3",
    value: 3n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I3 1000003",
    value: 1000003n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I4 2^63",
    value: 2n ** 63n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I5 2^64",
    value: 2n ** 64n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I6 2^64-1",
    value: 2n ** 64n - 1n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I7 (r-1)/2",
    value: (ORACLE_R - 1n) / 2n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I8 r-2",
    value: ORACLE_R - 2n,
    own: OWN_ADMITTED,
    dom: DOM_ADMITTED,
  },
  {
    id: "I9 2r+1",
    value: 2n * ORACLE_R + 1n,
    own: OWN_NON_CANONICAL,
    dom: DOM_NON_CANONICAL,
  },
];

describe("PSR-1 Lite V1 — B03 checkpoint 6: STAGE-3 atom encoding gates", function () {
  this.timeout(120000);

  let strippedModuleSource = "";
  let readmeText = "";

  before(() => {
    strippedModuleSource = stripComments(fs.readFileSync(MODULE_PATH, "utf8"));
    readmeText = fs.readFileSync(README_PATH, "utf8");
  });

  describe("oracle footing", () => {
    it("the independently written modulus equals the B01 constant", () => {
      expect(ORACLE_R).to.equal(BN254_FR_MODULUS);
    });

    it("the inclusive oracle formulation is not the door's formulation", () => {
      // A sanity check on the oracle itself, decided by inspection: r - 1 is the
      // largest canonical value and r is the smallest non-canonical one.
      expect(oracleIsCanonicalFr(ORACLE_R - 1n)).to.equal(true);
      expect(oracleIsCanonicalFr(ORACLE_R)).to.equal(false);
      expect(oracleIsCanonicalFr(-1n)).to.equal(false);
    });
  });

  // ── T-01 ────────────────────────────────────────────────────────────────────

  describe("T-01 the `own` gate yields the frozen verdict on every pinned row", () => {
    const rows: readonly (readonly [string, bigint, string])[] = [
      ["-1", -1n, OWN_NON_CANONICAL],
      ["0", 0n, OWN_IDENTITY_LOCUS],
      ["1", 1n, OWN_ADMITTED],
      ["r-1", ORACLE_R - 1n, OWN_ADMITTED],
      ["r", ORACLE_R, OWN_NON_CANONICAL],
      ["r+1", ORACLE_R + 1n, OWN_NON_CANONICAL],
    ];

    for (const [label, value, expected] of rows) {
      it(`own = ${label} -> ${expected}`, () => {
        expect(ownAtomValidity(value)).to.deep.equal({ outcome: expected });
      });
    }
  });

  // ── T-02 ────────────────────────────────────────────────────────────────────

  describe("T-02 the domain encoding gate yields the frozen verdict on every pinned row", () => {
    const rows: readonly (readonly [string, bigint, string])[] = [
      ["-1", -1n, DOM_NON_CANONICAL],
      ["0", 0n, DOM_ADMITTED],
      ["1", 1n, DOM_ADMITTED],
      ["2", 2n, DOM_ADMITTED],
      ["r-1", ORACLE_R - 1n, DOM_ADMITTED],
      ["r", ORACLE_R, DOM_NON_CANONICAL],
    ];

    for (const [label, value, expected] of rows) {
      it(`dom = ${label} -> ${expected}`, () => {
        expect(domEncodingGate(value)).to.deep.equal({ outcome: expected });
      });
    }
  });

  // ── T-03 ────────────────────────────────────────────────────────────────────

  describe("T-03 the two `own` refusals are never fused", () => {
    it("each refusal is independently reachable", () => {
      expect(ownAtomValidity(-1n).outcome).to.equal(OWN_NON_CANONICAL);
      expect(ownAtomValidity(ORACLE_R).outcome).to.equal(OWN_NON_CANONICAL);
      expect(ownAtomValidity(0n).outcome).to.equal(OWN_IDENTITY_LOCUS);
    });

    it("the identity locus is NOT reported as non-canonical", () => {
      // 0 IS a canonical field element. Reporting it as non-canonical would fuse
      // two distinct frozen reasons into one.
      expect(oracleIsCanonicalFr(0n)).to.equal(true);
      expect(ownAtomValidity(0n).outcome).to.not.equal(OWN_NON_CANONICAL);
    });

    it("a non-canonical value is NOT reported as the identity locus", () => {
      for (const value of [-1n, ORACLE_R, ORACLE_R + 1n, 2n * ORACLE_R + 1n]) {
        expect(ownAtomValidity(value).outcome).to.not.equal(OWN_IDENTITY_LOCUS);
      }
    });

    it("no input in the matrix yields both reasons", () => {
      // The two conditions are disjoint by construction, so across the whole
      // pinned matrix exactly one arm is reported for each row.
      for (const row of T08_MATRIX) {
        const outcome = ownAtomValidity(row.value).outcome;
        const matches = [
          OWN_ADMITTED,
          OWN_NON_CANONICAL,
          OWN_IDENTITY_LOCUS,
        ].filter((arm) => arm === outcome);
        expect(matches, row.id).to.have.lengthOf(1);
      }
    });
  });

  // ── T-04 ────────────────────────────────────────────────────────────────────

  describe("T-04 the three-way split at 0", () => {
    // Three DIFFERENT frozen clauses give three DIFFERENT answers to the numeral
    // 0. Each expectation below is an independent literal:
    //   P4-DOM PART 1  0 is a canonical encoding          -> ADMITTED
    //   EC-22          0 is the identity locus, rejected  -> OWN_IDENTITY_LOCUS
    //   ZERO EXCLUSION C6(0) = FALSE, unconditionally     -> false

    it("domEncodingGate(0) admits the encoding", () => {
      expect(domEncodingGate(0n)).to.deep.equal({ outcome: DOM_ADMITTED });
    });

    it("ownAtomValidity(0) reports the identity locus", () => {
      expect(ownAtomValidity(0n)).to.deep.equal({
        outcome: OWN_IDENTITY_LOCUS,
      });
    });

    it("checkpoint 2's C6(0) is false", () => {
      expect(observeCheckpoint2C6(0n)).to.equal(false);
    });

    it("the three decisions are genuinely distinct", () => {
      // If any two of these had been fused, one of the three would change.
      expect(domEncodingGate(0n).outcome).to.equal(DOM_ADMITTED);
      expect(ownAtomValidity(0n).outcome).to.equal(OWN_IDENTITY_LOCUS);
      expect(observeCheckpoint2C6(0n)).to.equal(false);
    });
  });

  // ── T-05 ────────────────────────────────────────────────────────────────────

  describe("T-05 the canonical wrong-domain split at 2", () => {
    // The second, independent split: a value that is a perfectly canonical
    // encoding but is not a member of the frozen singleton D_V1 = { 1 }.
    // PART 1 admits it; PART 2 rejects it. Encoding validity is NOT membership.

    it("domEncodingGate(2) admits the encoding", () => {
      expect(domEncodingGate(2n)).to.deep.equal({ outcome: DOM_ADMITTED });
    });

    it("checkpoint 2's C6(2) is false", () => {
      expect(observeCheckpoint2C6(2n)).to.equal(false);
    });

    it("C6 admits the sole frozen member, so the split is not vacuous", () => {
      // Without this control the split could be explained by C6 rejecting
      // everything. D_V1 = { 1 }, so 1 is the one value C6 admits.
      expect(observeCheckpoint2C6(1n)).to.equal(true);
      expect(domEncodingGate(1n).outcome).to.equal(DOM_ADMITTED);
    });

    it("the encoding gate never performs finite-set membership", () => {
      // Every canonical value is admitted, member or not.
      for (const value of [0n, 1n, 2n, 3n, 1000003n, ORACLE_R - 1n]) {
        expect(domEncodingGate(value).outcome, `dom = ${value}`).to.equal(
          DOM_ADMITTED
        );
      }
    });
  });

  // ── T-06 ────────────────────────────────────────────────────────────────────

  describe("T-06 NEVER REDUCE", () => {
    const overflowing: readonly (readonly [string, bigint])[] = [
      ["r", ORACLE_R],
      ["r+1", ORACLE_R + 1n],
      ["2r+1", 2n * ORACLE_R + 1n],
    ];

    for (const [label, value] of overflowing) {
      it(`own = ${label} refuses rather than reducing`, () => {
        expect(ownAtomValidity(value).outcome).to.equal(OWN_NON_CANONICAL);
      });

      it(`dom = ${label} refuses rather than reducing`, () => {
        expect(domEncodingGate(value).outcome).to.equal(DOM_NON_CANONICAL);
      });
    }

    it("r+1 does not behave as 1, and 2r+1 does not behave as 1", () => {
      // The decisive witness: under reduction all three would collapse onto 1.
      expect(ownAtomValidity(1n).outcome).to.equal(OWN_ADMITTED);
      expect(ownAtomValidity(ORACLE_R + 1n).outcome).to.not.equal(
        ownAtomValidity(1n).outcome
      );
      expect(ownAtomValidity(2n * ORACLE_R + 1n).outcome).to.not.equal(
        ownAtomValidity(1n).outcome
      );
      expect(domEncodingGate(ORACLE_R + 1n).outcome).to.not.equal(
        domEncodingGate(1n).outcome
      );
    });

    it("no result carries a field element to have been reduced", () => {
      for (const row of T08_MATRIX) {
        const own: Record<string, unknown> = ownAtomValidity(row.value);
        const dom: Record<string, unknown> = domEncodingGate(row.value);
        expect(Object.keys(own), row.id).to.deep.equal(["outcome"]);
        expect(Object.keys(dom), row.id).to.deep.equal(["outcome"]);
      }
    });
  });

  // ── T-07 (SG-1) ─────────────────────────────────────────────────────────────

  describe("T-07 curve membership is absent — bounded policy guard SG-1", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expect(strippedModuleSource.length).to.be.greaterThan(0);
      expect(strippedModuleSource).to.contain("ownAtomValidity");
      expect(strippedModuleSource).to.contain("domEncodingGate");
    });

    it("no deferred curve constant, helper call or arithmetic API occurs", () => {
      // BOUNDED. This is a finite needle list over one file. It does not prove
      // that no mathematically equivalent computation could be written; the
      // (V2)/(V3)/(V4) deferral to B08/B09 is an authority fact, not a fact this
      // guard establishes.
      for (const needle of SG1_DEFERRED_CURVE_NEEDLES) {
        expect(strippedModuleSource, needle).to.not.contain(needle);
      }
    });

    it("no needle can false-match a required checkpoint 6 identifier", () => {
      // The guard would be worthless — and would refuse conforming source — if a
      // needle were a substring of a name the module MUST contain.
      const required = [
        "ownAtomValidity",
        "domEncodingGate",
        "OwnAtomGateResult",
        "DomEncodingGateResult",
        "BN254_FR_MODULUS",
        OWN_ADMITTED,
        OWN_NON_CANONICAL,
        OWN_IDENTITY_LOCUS,
        DOM_ADMITTED,
        DOM_NON_CANONICAL,
      ];
      for (const needle of SG1_DEFERRED_CURVE_NEEDLES) {
        expect(needle.length, needle).to.be.greaterThan(1);
        for (const name of required) {
          expect(name.includes(needle), `${needle} in ${name}`).to.equal(false);
        }
      }
    });
  });

  // ── T-08 ────────────────────────────────────────────────────────────────────

  describe("T-08 totality, purity, determinism and refusal-as-data over the fixed matrix", () => {
    it("the matrix is fixed, non-empty and covers both boundaries and interior", () => {
      expect(T08_MATRIX.length).to.equal(15);
      expect(T08_MATRIX.filter((r) => r.id.startsWith("B")).length).to.equal(6);
      expect(T08_MATRIX.filter((r) => r.id.startsWith("I")).length).to.equal(9);
    });

    for (const row of T08_MATRIX) {
      it(`row ${row.id}: own -> ${row.own}, dom -> ${row.dom}`, () => {
        const value = row.value;

        // Totality and refusal-as-data: neither door throws, and each returns an
        // inert record whose single field is a string.
        const own1 = ownAtomValidity(value);
        const dom1 = domEncodingGate(value);
        expect(typeof own1.outcome).to.equal("string");
        expect(typeof dom1.outcome).to.equal("string");

        // The hand-pinned arm, and the independent formulation, must agree.
        expect(own1.outcome).to.equal(row.own);
        expect(dom1.outcome).to.equal(row.dom);
        expect(oracleOwnOutcome(value)).to.equal(row.own);
        expect(oracleDomOutcome(value)).to.equal(row.dom);

        // Determinism: a second call agrees with the first.
        const own2 = ownAtomValidity(value);
        const dom2 = domEncodingGate(value);
        expect(own2).to.deep.equal(own1);
        expect(dom2).to.deep.equal(dom1);

        // Freshness: the result is built per call, so no cached singleton can
        // smuggle state between callers.
        expect(own2).to.not.equal(own1);
        expect(dom2).to.not.equal(dom1);

        // Caller non-mutation: the input is a primitive and is unchanged.
        expect(value).to.equal(row.value);
      });
    }

    it("does NOT claim exhaustive coverage of bigint", () => {
      // Stated as an assertion so the limitation cannot be quietly dropped: the
      // matrix is finite, and 15 rows is not a proof over an infinite domain.
      expect(T08_MATRIX.length).to.be.lessThan(16);
    });
  });

  // ── T-09a ───────────────────────────────────────────────────────────────────

  describe("T-09a the runtime function export surface is exactly two doors", () => {
    it("the module's runtime keys are exactly the two doors", () => {
      const keys = Object.keys(atomEncodingGatesModule).sort();
      expect(keys).to.deep.equal(["domEncodingGate", "ownAtomValidity"]);
    });

    it("both runtime keys are functions", () => {
      expect(typeof atomEncodingGatesModule.ownAtomValidity).to.equal(
        "function"
      );
      expect(typeof atomEncodingGatesModule.domEncodingGate).to.equal(
        "function"
      );
    });
  });

  // ── T-09b (SG-2) ────────────────────────────────────────────────────────────

  describe("T-09b the static type export surface is exactly two types — SG-2", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expect(strippedModuleSource.length).to.be.greaterThan(0);
      expect(strippedModuleSource).to.contain("ownAtomValidity");
      expect(strippedModuleSource).to.contain("domEncodingGate");
    });

    it("the declared type/interface heads are exactly the two result types", () => {
      // A PARSE PRODUCING A SET, not a token ban. `Object.keys` cannot see type
      // exports at all and is deliberately not used here.
      const declared: string[] = [];
      const re = new RegExp(SG2_DECL_RE.source, "g");
      let match: RegExpExecArray | null;
      while ((match = re.exec(strippedModuleSource)) !== null) {
        declared.push(match[1]);
      }
      expect(uniqueSorted(declared)).to.deep.equal([
        "DomEncodingGateResult",
        "OwnAtomGateResult",
      ]);
    });

    it("the parse uses real alternation, so it can match either head form", () => {
      // Guards the exact defect of an escaped bar, which would match the literal
      // text `type|interface` and silently extract nothing.
      const re = new RegExp(SG2_DECL_RE.source, "g");
      const probe = "export type A = 1;\nexport interface B { x: 1 }\n";
      expect(uniqueSorted(probe.match(re) ?? []).length).to.equal(2);
    });

    it("both types are load-bearing at compile time", () => {
      // If either type export were removed the annotations below stop compiling,
      // so ts-node fails before any assertion runs.
      const ownWitness: OwnAtomGateResult = ownAtomValidity(1n);
      const domWitness: DomEncodingGateResult = domEncodingGate(1n);
      expect(ownWitness.outcome).to.equal(OWN_ADMITTED);
      expect(domWitness.outcome).to.equal(DOM_ADMITTED);
    });
  });

  // ── T-09c (SG-3) ────────────────────────────────────────────────────────────

  describe("T-09c DATA_PREDICATES_ONLY — SG-3", () => {
    it("positive control: the scanned region is the module and is non-empty", () => {
      expect(strippedModuleSource.length).to.be.greaterThan(0);
      expect(strippedModuleSource).to.contain("ownAtomValidity");
      expect(strippedModuleSource).to.contain("domEncodingGate");
    });

    it("the module constructs no provenance brand or capability token", () => {
      // RV-02: COMMIT_ORIGIN_REQUIREMENT is DATA_PREDICATES_ONLY. Provenance is
      // the pipeline's responsibility, never a payload brand.
      for (const needle of SG3_BRAND_NEEDLES) {
        expect(strippedModuleSource, needle).to.not.contain(needle);
      }
    });

    it("every verdict is plain inert data", () => {
      for (const row of T08_MATRIX) {
        const own = ownAtomValidity(row.value);
        expect(Object.getPrototypeOf(own), row.id).to.equal(Object.prototype);
        expect(Object.getOwnPropertySymbols(own), row.id).to.deep.equal([]);
      }
    });
  });

  // ── T-10 (SG-4) ─────────────────────────────────────────────────────────────

  describe("T-10 the module's import set is exactly { ./hfold_params } — SG-4", () => {
    it("positive control: the extracted specifier set is non-empty", () => {
      expect(strippedModuleSource.length).to.be.greaterThan(0);
      expect(strippedModuleSource).to.contain("ownAtomValidity");
      expect(strippedModuleSource).to.contain("domEncodingGate");
      const specifiers = moduleSpecifiers(strippedModuleSource);
      expect(specifiers.length).to.be.greaterThan(0);
    });

    it("the structurally extracted specifier set is exactly one B01 module", () => {
      // The extractor returns PARSED SPECIFIER STRINGS. `Object.keys(module)` is
      // not used here — it proves exports, never imports.
      const specifiers = uniqueSorted(moduleSpecifiers(strippedModuleSource));
      expect(specifiers).to.deep.equal(["./hfold_params"]);
    });

    it("the only named specifier taken from it is the frozen modulus", () => {
      const clause =
        /\bimport\s*\{([^}]*)\}\s*from\s*["'`]\.\/hfold_params["'`]/.exec(
          strippedModuleSource
        );
      expect(clause, "the hfold_params import clause").to.not.equal(null);
      const named = uniqueSorted(
        (clause as RegExpExecArray)[1]
          .split(",")
          .map((s) => s.trim().replace(/\s+as\s+[\s\S]*$/, ""))
          .filter((s) => s.length > 0)
      );
      expect(named).to.deep.equal(["BN254_FR_MODULUS"]);
    });

    it("the modulus is not re-declared in the module", () => {
      // One frozen constant, one declaration site in the reference tree.
      expect(strippedModuleSource).to.not.contain(String(ORACLE_R));
    });
  });

  // ── T-11 ────────────────────────────────────────────────────────────────────

  describe("T-11 the STAGE-3 gate order is not inverted", () => {
    it("the module imports no checkpoint, so it cannot host a pipeline", () => {
      const specifiers = uniqueSorted(moduleSpecifiers(strippedModuleSource));
      for (const checkpoint of [
        "./successor_normalization",
        "./clause_validity",
        "./leaf_commitment",
        "./consumed_successor_stages",
        "./nullifier_identity",
        "./hfold",
      ]) {
        expect(specifiers, checkpoint).to.not.contain(checkpoint);
      }
    });

    it("the encoding gate is prior and separate to C6, not merged into it", () => {
      // P4-DOM §10.2: PART 1 is "prior and separate". The value-level proof is
      // that the two disagree — at 0 and at 2 — which a merged gate could not do.
      expect(domEncodingGate(0n).outcome).to.equal(DOM_ADMITTED);
      expect(observeCheckpoint2C6(0n)).to.equal(false);
      expect(domEncodingGate(2n).outcome).to.equal(DOM_ADMITTED);
      expect(observeCheckpoint2C6(2n)).to.equal(false);
    });

    it("the own gate and the dom gate are not one gate", () => {
      // At 0 they disagree, so neither can be the other.
      expect(ownAtomValidity(0n).outcome).to.equal(OWN_IDENTITY_LOCUS);
      expect(domEncodingGate(0n).outcome).to.equal(DOM_ADMITTED);
    });
  });

  // ── T-12 (SG-5) ─────────────────────────────────────────────────────────────

  describe("T-12 rows 3 and 9 are not absorbed by checkpoint 6", () => {
    it("the exact runtime export set proves no row-3 or row-9 door exists", () => {
      // COMPLETE, not a token guard: the runtime surface is exactly two keys, so
      // a terminal-value door or an output-classification door cannot be hiding
      // behind another name.
      const keys = Object.keys(atomEncodingGatesModule).sort();
      expect(keys).to.deep.equal(["domEncodingGate", "ownAtomValidity"]);
      expect(keys.length).to.equal(2);
    });

    it("no frozen output-class identifier appears in the module — SG-5", () => {
      expect(strippedModuleSource.length).to.be.greaterThan(0);
      expect(strippedModuleSource).to.contain("ownAtomValidity");
      expect(strippedModuleSource).to.contain("domEncodingGate");
      for (const needle of SG5_OUTPUT_CLASS_NEEDLES) {
        expect(strippedModuleSource, needle).to.not.contain(needle);
      }
    });
  });

  // ── T-13 ────────────────────────────────────────────────────────────────────

  describe("T-13 parent B03 blocker accounting", () => {
    it("this suite records NOT_APPLICABLE_TO_CHECKPOINT_6", () => {
      // A POSITIVE containment check on this file, which is self-reference safe:
      // it asserts the token is PRESENT, exactly as checkpoints 4 and 5 do.
      const raw = fs.readFileSync(SUITE_PATH, "utf8");
      expect(raw).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_6");
    });

    it("the README records checkpoint 6 as closing rows 10 and 11 PART 1 only", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      expect(flowed).to.contain("row 10");
      expect(flowed).to.contain("row 11 PART 1");
      expect(flowed).to.contain("row 11 PART 2 remains checkpoint 2's");
    });

    it("the README records rows 3 and 9 as still open", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      expect(flowed).to.contain("row 3 (terminal value) and row 9");
      expect(flowed).to.contain("remain OPEN B03 responsibilities");
    });

    it("the README states B03 is not closed by checkpoint 6", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      expect(flowed).to.contain("B03 is NOT closed by this checkpoint");
      expect(flowed).to.contain("no parent B03 blocker is closed by it");
    });

    it("the README never claims a B03 blocker is closed", () => {
      const occurrences = readmeText.split("CLOSED_FOR_B03").length - 1;
      expect(occurrences).to.be.greaterThan(0);
      const negated = (readmeText.match(/never `CLOSED_FOR_B03`/g) ?? [])
        .length;
      expect(negated).to.equal(occurrences);
    });

    it("the README records the checkpoint 6 exclusions", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      for (const phrase of [
        "DATA_PREDICATES_ONLY",
        "no curve arithmetic",
        "no u64 range gate",
        "mutates no state",
        "inserts no tree leaf",
      ]) {
        expect(flowed, phrase).to.contain(phrase);
      }
    });
  });
});
