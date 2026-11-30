// PSR-1 Lite V1 — Batch 3 CHECKPOINT 2: the C1-C6 validity evaluator.
//
// SCOPE. This suite exercises the six frozen clauses C1-C6 (NEM §4.1) through
// the single validity door and nothing else. There is no normalization to test
// here, no commitment, no COMMIT eligibility, no nullifier, no consumed-opening
// integration, no membership, no proof, no on-chain behaviour and no fixture. It
// is a decision basis, not the final B03 corpus, and it closes no parent B03
// blocker.
//
// THE ORACLE IS INDEPENDENT BY CONSTRUCTION. This suite OWNS its input rows as
// literals and derives every expectation from a DIFFERENT formulation of the
// same frozen text: rows are `[tau, delta]` TUPLES here (the door takes
// records), `m` is derived with `findIndex` over the leading positive run (the
// door counts with a while loop), C1 and C3 read prefix/suffix ARRAY SLICES (the
// door indexes), C2 is checked by pairwise reduction across the active slice,
// C5 sums that slice with `reduce` (the door accumulates in a loop), and C6 is
// checked by `ORACLE_D_V1.includes(dom)` — membership, not equality. The oracle
// never calls the door, never calls a module-private helper, consumes no emitted
// fixture, scanner output or producer-generated expectation, and is not an alias
// of the implementation. Agreement between the two formulations is therefore
// evidence rather than a shared transcription.
//
// EVERY ROW IS ALSO PINNED BY A HAND-DERIVED SIX-CHARACTER VERDICT LITERAL, in
// the frozen order C1..C6, because a correlated transcription would be most
// dangerous exactly at the boundaries.
//
// The only material shared with the implementation is what the frozen authority
// pins for both: the input row values, the numerals V_MAX, T_SCHED_MAX, D_V1 and
// K — written out again below and asserted against the modules' own — and
// ordinary integer arithmetic.
//
// ONE test touches checkpoint 1, and it uses `constructSuccessorSchedule` as a
// SUBJECT PRODUCER, never as this suite's oracle: it pins the §5 boundary that a
// STEP-1 pass does not imply a C5 pass.

import { expect } from "chai";
import {
  PSR1_V1_K,
  PSR1_V1_V_MAX,
  constructSuccessorSchedule,
} from "./reference/psr1_v1/successor_normalization";
import * as validityModule from "./reference/psr1_v1/clause_validity";
import {
  CandidateKnotSlot,
  CandidateOpeningK2,
  ClauseId,
  ClauseValidityResult,
  PSR1_V1_D_V1,
  PSR1_V1_T_SCHED_MAX,
  evaluateCandidateClauseValidity,
} from "./reference/psr1_v1/clause_validity";

// ── Authority numerals, written independently ──────────────────────────────────

/** 2^64 - 1, from corrected NEM §6.2 (A-T3) / EC-01. Written out, not imported. */
const ORACLE_V_MAX = 18446744073709551615n;

/** 2^64 - 1, from EC-03/04 (OP-02 CLOSED). Written out, not imported. */
const ORACLE_T_SCHED_MAX = 18446744073709551615n;

/** D_V1 = { 1 } — EC-05/06 (OP-03 CLOSED). DOMAIN_ID 1 = NATIVE_SOL_LAMPORT_V1. */
const ORACLE_D_V1: readonly bigint[] = [1n];

/** The frozen canonical schedule width, NEM §6.1 STEPS 6-7 / D2 §4. */
const ORACLE_K = 2;

/** The frozen reporting order, written out again rather than imported. */
const ORACLE_CLAUSE_ORDER: readonly ClauseId[] = [
  "C1",
  "C2",
  "C3",
  "C4",
  "C5",
  "C6",
];

// ── The independent oracle ─────────────────────────────────────────────────────

type Row = readonly [bigint, bigint];

interface OracleVerdicts {
  readonly C1: boolean;
  readonly C2: boolean;
  readonly C3: boolean;
  readonly C4: boolean;
  readonly C5: boolean;
  readonly C6: boolean;
}

interface OracleResult {
  readonly m: number;
  readonly verdicts: OracleVerdicts;
  readonly failedClauses: readonly ClauseId[];
}

/**
 * `m` — the length of the leading run of positive deltas, located by scanning
 * for the FIRST non-positive delta instead of counting the positive ones.
 */
function oracleActiveRunLength(rows: readonly Row[]): number {
  const firstInactive = rows.findIndex((row) => !(row[1] > 0n));
  return firstInactive === -1 ? rows.length : firstInactive;
}

/**
 * A second, deliberately different reading of C1-C6 over `(g0, rows, t, dom)`.
 *
 * Slice the rows at the derived `m` into an active prefix and a suffix; test C1
 * over the prefix plus a whole-row scan for a positive delta at `tau = 0`; walk
 * C2 as a pairwise reduction seeded with `t`; test C3 over the suffix slice; C4
 * over the prefix; sum C5 over the prefix with `reduce`; and decide C6 by set
 * membership.
 */
function oracleEvaluate(
  g0: bigint,
  rows: readonly Row[],
  t: bigint,
  dom: bigint
): OracleResult {
  expect(rows.length, "the oracle subject is exactly K wide").to.equal(
    ORACLE_K
  );

  const m = oracleActiveRunLength(rows);
  const active = rows.slice(0, m);
  const suffix = rows.slice(m);

  const C1 =
    active.every((row) => row[1] > 0n) &&
    !rows.some((row) => row[1] > 0n && row[0] === 0n);

  let ascends = true;
  active.reduce((previous, row) => {
    if (!(row[0] > previous)) ascends = false;
    return row[0];
  }, t);
  const C2 = ascends && active.every((row) => row[0] <= ORACLE_T_SCHED_MAX);

  const C3 =
    suffix.every((row) => row[0] === 0n && row[1] === 0n) &&
    !suffix.some((row) => row[1] > 0n);

  const C4 = active.every((row) => row[0] > t);

  const C5 =
    g0 >= 0n && active.reduce((sum, row) => sum + row[1], g0) <= ORACLE_V_MAX;

  const C6 = ORACLE_D_V1.includes(dom);

  const verdicts: OracleVerdicts = { C1, C2, C3, C4, C5, C6 };
  return {
    m,
    verdicts,
    failedClauses: ORACLE_CLAUSE_ORDER.filter((id) => !verdicts[id]),
  };
}

// ── Suite-owned corpus ─────────────────────────────────────────────────────────

interface Case {
  readonly id: string;
  readonly why: string;
  readonly g0: bigint;
  readonly rows: readonly [Row, Row];
  readonly t: bigint;
  readonly dom: bigint;
  /** Hand-derived C1..C6, in the frozen order. "T" = pass, "F" = fail. */
  readonly expected: string;
  /** Hand-derived value of the frozen leading-run derivation. */
  readonly expectedM: number;
}

const V = 18446744073709551615n;

const CASES: readonly Case[] = [
  // ── all-six-PASS baselines, one per admitted m ────────────────────────────
  {
    id: "pass/m=1",
    why: "one active future knot, literal padding behind it",
    g0: 10n,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 1,
  },
  {
    id: "pass/m=2",
    why: "both slots active and strictly ascending; empty suffix",
    g0: 10n,
    rows: [
      [5n, 1n],
      [9n, 2n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 2,
  },
  {
    id: "pass/m=0 all padding",
    why: "the all-padding face: C2 and C4 vacuous, C5 sums nothing",
    g0: 10n,
    rows: [
      [0n, 0n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 0,
  },

  // ── C1: direct failure evidence; no alone-fail witness exists ─────────────
  {
    id: "C1/active (0, delta>0)",
    why: "RV-02 §6 authority row: (0, δ) with δ > 0 must be rejected by C1",
    g0: 10n,
    rows: [
      [0n, 5n],
      [0n, 0n],
    ],
    t: 10n,
    dom: 1n,
    // tau_1 = 0 is neither > t nor > t as an active knot, so C2 and C4 must
    // co-fail; C1 is still reported in its own right.
    expected: "FFTFTT",
    expectedM: 1,
  },
  {
    id: "C1/suffix (0, delta>0)",
    why: "the same NEM §13 disjunct in the suffix, where C3 co-fails instead",
    g0: 10n,
    rows: [
      [0n, 0n],
      [0n, 5n],
    ],
    t: 1n,
    dom: 1n,
    expected: "FTFTTT",
    expectedM: 0,
  },

  // ── C2: alone-fail witnesses and the exact ordering/time boundaries ───────
  {
    id: "C2/descending active prefix",
    why: "the definition's C2 alone-fail witness: strict ascent violated",
    g0: 10n,
    rows: [
      [3000n, 7n],
      [2000n, 4n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TFTTTT",
    expectedM: 2,
  },
  {
    id: "C2/equal active timestamps",
    why: "tau_1 = tau_2 is not strict ascent; both are still future",
    g0: 10n,
    rows: [
      [3000n, 7n],
      [3000n, 4n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TFTTTT",
    expectedM: 2,
  },
  {
    id: "C2/tau_1 = t (lower bound, exclusive)",
    why: "the bound is STRICT: tau_1 = t fails, and is mature, so C4 co-fails",
    g0: 10n,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 5n,
    dom: 1n,
    expected: "TFTFTT",
    expectedM: 1,
  },
  {
    id: "C2/tau_1 = t + 1 (the first admissible timestamp)",
    why: "the complement of the row above: one unit later and all six pass",
    g0: 10n,
    rows: [
      [6n, 1n],
      [0n, 0n],
    ],
    t: 5n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 1,
  },
  {
    id: "C2/tau_2 = T_SCHED_MAX (upper bound, inclusive)",
    why: "the upper bound is inclusive, so the extreme timestamp passes",
    g0: 10n,
    rows: [
      [5n, 1n],
      [V, 2n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 2,
  },
  {
    id: "C2/tau_2 = T_SCHED_MAX + 1",
    why: "one past the inclusive bound: C2 alone fails, ascent still holds",
    g0: 10n,
    rows: [
      [5n, 1n],
      [V + 1n, 2n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TFTTTT",
    expectedM: 2,
  },

  // ── C3: alone-fail witnesses ──────────────────────────────────────────────
  {
    id: "C3/active knot in the suffix",
    why: "the definition's C3 alone-fail witness (NEM §6.4 active-in-suffix)",
    g0: 10n,
    rows: [
      [0n, 0n],
      [2000n, 5n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTFTTT",
    expectedM: 0,
  },
  {
    id: "C3/suffix slot is not exactly (0,0)",
    why: "(5, 0) is inactive but is not the frozen literal padding pair",
    g0: 10n,
    rows: [
      [5n, 0n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTFTTT",
    expectedM: 0,
  },

  // ── C5: exact terminal-face boundary, and its index set ───────────────────
  {
    id: "C5/terminal total = V_MAX with m = 0",
    why: "g0 alone at the bound: the inclusive edge passes",
    g0: V,
    rows: [
      [0n, 0n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 0,
  },
  {
    id: "C5/terminal total = V_MAX through an active delta",
    why: "(V_MAX - 1) + 1 = V_MAX: the sum reaches the edge and still passes",
    g0: V - 1n,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 1,
  },
  {
    id: "C5/terminal total = V_MAX + 1",
    why: "the definition's C5 alone-fail witness: one past the bound",
    g0: V,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTFT",
    expectedM: 1,
  },
  {
    id: "C5/zero face",
    why: "g0 = 0 with no active knot: v = 0 is admissible",
    g0: 0n,
    rows: [
      [0n, 0n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTTTTT",
    expectedM: 0,
  },
  {
    id: "C5/sums j <= m, never j <= K",
    why: "a V_MAX-sized delta parked in the SUFFIX must not enter v; C3 reports it",
    g0: 10n,
    rows: [
      [0n, 0n],
      [5n, V],
    ],
    t: 1n,
    dom: 1n,
    expected: "TTFTTT",
    expectedM: 0,
  },

  // ── C6: exact domain neighbours ───────────────────────────────────────────
  {
    id: "C6/dom = 0",
    why: "0 is not a member of D_V1; C6(0) is false unconditionally",
    g0: 10n,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 0n,
    expected: "TTTTTF",
    expectedM: 1,
  },
  {
    id: "C6/dom = 2 (nearest non-member above)",
    why: "the definition's C6 alone-fail witness",
    g0: 10n,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 1n,
    dom: 2n,
    expected: "TTTTTF",
    expectedM: 1,
  },
  {
    id: "C6/dom = u64::MAX",
    why: "membership is exact, not a width or range test",
    g0: 10n,
    rows: [
      [5n, 1n],
      [0n, 0n],
    ],
    t: 1n,
    dom: V,
    expected: "TTTTTF",
    expectedM: 1,
  },
];

/**
 * A C6-only probe: every clause but C6 passes on it, so flipping `dom` moves C6
 * and nothing else. Used by the D_V1 freeze regression, which needs to observe
 * C6 before and after an attempted mutation of the exported authority set. It is
 * deliberately separate from `CASES` so no pinned corpus row is disturbed.
 */
const DOMAIN_PROBE: {
  readonly g0: bigint;
  readonly rows: readonly [Row, Row];
  readonly t: bigint;
} = {
  g0: 10n,
  rows: [
    [5n, 1n],
    [0n, 0n],
  ],
  t: 1n,
};

// ── Helpers that build subjects, never expectations ────────────────────────────

function toCandidate(testCase: {
  readonly g0: bigint;
  readonly rows: readonly [Row, Row];
  readonly t: bigint;
  readonly dom: bigint;
}): CandidateOpeningK2 {
  const slot = (row: Row): CandidateKnotSlot => ({
    tau: row[0],
    delta: row[1],
  });
  return {
    g0: testCase.g0,
    slots: [slot(testCase.rows[0]), slot(testCase.rows[1])],
    t: testCase.t,
    dom: testCase.dom,
  };
}

function verdictString(result: ClauseValidityResult): string {
  return ORACLE_CLAUSE_ORDER.map((id) => (result.clauses[id] ? "T" : "F")).join(
    ""
  );
}

function oracleVerdictString(result: OracleResult): string {
  return ORACLE_CLAUSE_ORDER.map((id) =>
    result.verdicts[id] ? "T" : "F"
  ).join("");
}

function clone(candidate: CandidateOpeningK2): CandidateOpeningK2 {
  return {
    g0: candidate.g0,
    slots: [
      { tau: candidate.slots[0].tau, delta: candidate.slots[0].delta },
      { tau: candidate.slots[1].tau, delta: candidate.slots[1].delta },
    ],
    t: candidate.t,
    dom: candidate.dom,
  };
}

// ── The suite ──────────────────────────────────────────────────────────────────

describe("PSR-1 Lite V1 — B03 checkpoint 2: C1-C6 validity", function () {
  this.timeout(120000);

  describe("authority numerals and the public surface", () => {
    it("the module's numerals equal the independently written ones", () => {
      expect(PSR1_V1_T_SCHED_MAX).to.equal(ORACLE_T_SCHED_MAX);
      expect(Array.from(PSR1_V1_D_V1)).to.deep.equal(Array.from(ORACLE_D_V1));
      // V_MAX and K are imported from checkpoint 1 and NOT re-exported here, so
      // one frozen constant keeps one declaration site in the reference tree.
      expect(PSR1_V1_V_MAX).to.equal(ORACLE_V_MAX);
      expect(PSR1_V1_K).to.equal(ORACLE_K);
    });

    it("D_V1 is frozen at RUNTIME, and no mutation of it can move C6", () => {
      // `as const` is a TYPE-level readonly and leaves the array writable, so a
      // consumer could assign into the exported authority set and change what C6
      // accepts on every later call. The frozen set must be frozen in JavaScript
      // too, and this asserts the runtime fact rather than the TypeScript one.
      expect(Object.isFrozen(PSR1_V1_D_V1)).to.equal(true);

      const beforeMember = evaluateCandidateClauseValidity(
        toCandidate({ ...DOMAIN_PROBE, dom: 1n })
      ).clauses.C6;
      const beforeNonMember = evaluateCandidateClauseValidity(
        toCandidate({ ...DOMAIN_PROBE, dom: 2n })
      ).clauses.C6;
      expect(beforeMember).to.equal(true);
      expect(beforeNonMember).to.equal(false);

      // Attempt the exact escalation the freeze exists to stop. A frozen array
      // rejects this silently in sloppy mode and throws in strict mode; either
      // way the authority set must be unchanged afterwards.
      const escalation = PSR1_V1_D_V1 as unknown as bigint[];
      try {
        escalation[0] = 2n;
      } catch {
        // strict-mode TypeError: the write was refused, which is the point.
      }
      try {
        escalation.push(2n);
      } catch {
        // likewise for extension.
      }

      expect(Array.from(PSR1_V1_D_V1)).to.deep.equal([1n]);
      expect(PSR1_V1_D_V1.length).to.equal(1);
      expect(
        evaluateCandidateClauseValidity(
          toCandidate({ ...DOMAIN_PROBE, dom: 1n })
        ).clauses.C6,
        "C6(1) after the mutation attempt"
      ).to.equal(beforeMember);
      expect(
        evaluateCandidateClauseValidity(
          toCandidate({ ...DOMAIN_PROBE, dom: 2n })
        ).clauses.C6,
        "C6(2) after the mutation attempt"
      ).to.equal(beforeNonMember);
    });

    it("exposes exactly one public semantic door and two inert numerals", () => {
      expect(Object.keys(validityModule).sort()).to.deep.equal([
        "PSR1_V1_D_V1",
        "PSR1_V1_T_SCHED_MAX",
        "evaluateCandidateClauseValidity",
      ]);
      expect(typeof evaluateCandidateClauseValidity).to.equal("function");
    });

    it("re-exports no checkpoint 1 door and no normalization entry", () => {
      const surface = Object.keys(validityModule);
      expect(surface).to.not.contain("constructSuccessorSchedule");
      expect(surface).to.not.contain("PSR1_V1_V_MAX");
      expect(surface).to.not.contain("PSR1_V1_K");
    });

    it("returns no aggregate validity boolean", () => {
      // Deliberate: an `isValid` field would be read as the COMMIT-eligibility
      // signal this checkpoint must not provide.
      const result = evaluateCandidateClauseValidity(toCandidate(CASES[0]));
      expect(Object.keys(result).sort()).to.deep.equal([
        "clauses",
        "failedClauses",
        "m",
      ]);
      expect(result).to.not.have.property("valid");
      expect(result).to.not.have.property("isValid");
      expect(result).to.not.have.property("outcome");
    });
  });

  describe("the derived m", () => {
    it("is the leading run of positive deltas, at m = 0, 1 and 2", () => {
      const observed = CASES.map(
        (testCase) => evaluateCandidateClauseValidity(toCandidate(testCase)).m
      );
      CASES.forEach((testCase, index) => {
        expect(observed[index], `m for ${testCase.id}`).to.equal(
          testCase.expectedM
        );
        expect(observed[index], `oracle m for ${testCase.id}`).to.equal(
          oracleActiveRunLength(testCase.rows)
        );
      });
      expect(new Set(observed)).to.deep.equal(new Set([0, 1, 2]));
    });

    it("stops at the first non-positive delta even when a later slot is active", () => {
      // The run is a PREFIX, not a count: [(0,0), (2000,5)] has m = 0, and the
      // trailing active knot is C3's business, not a reason to re-derive m.
      const result = evaluateCandidateClauseValidity(
        toCandidate({
          g0: 10n,
          rows: [
            [0n, 0n],
            [2000n, 5n],
          ],
          t: 1n,
          dom: 1n,
        })
      );
      expect(result.m).to.equal(0);
      expect(result.clauses.C3).to.equal(false);
    });
  });

  describe("clause verdicts against hand-derived literals and the oracle", () => {
    for (const testCase of CASES) {
      it(`${testCase.id} — ${testCase.why}`, () => {
        const candidate = toCandidate(testCase);
        const result = evaluateCandidateClauseValidity(candidate);
        const oracle = oracleEvaluate(
          testCase.g0,
          testCase.rows,
          testCase.t,
          testCase.dom
        );

        expect(testCase.expected.length).to.equal(6);
        expect(
          verdictString(result),
          "implementation vs hand-derived"
        ).to.equal(testCase.expected);
        expect(oracleVerdictString(oracle), "oracle vs hand-derived").to.equal(
          testCase.expected
        );
        expect(result.m, "implementation vs oracle m").to.equal(oracle.m);
        expect(result.failedClauses).to.deep.equal(oracle.failedClauses);
      });
    }

    it("always reports all six clauses, never a first-failure code", () => {
      for (const testCase of CASES) {
        const result = evaluateCandidateClauseValidity(toCandidate(testCase));
        expect(Object.keys(result.clauses).sort()).to.deep.equal([
          "C1",
          "C2",
          "C3",
          "C4",
          "C5",
          "C6",
        ]);
        for (const id of ORACLE_CLAUSE_ORDER) {
          expect(typeof result.clauses[id], `${testCase.id}/${id}`).to.equal(
            "boolean"
          );
        }
      }
    });

    it("orders failedClauses C1..C6 and lists exactly the false verdicts", () => {
      for (const testCase of CASES) {
        const result = evaluateCandidateClauseValidity(toCandidate(testCase));
        const expectedFailures = ORACLE_CLAUSE_ORDER.filter(
          (id, index) => testCase.expected[index] === "F"
        );
        expect(result.failedClauses, testCase.id).to.deep.equal(
          expectedFailures
        );
      }
    });
  });

  describe("non-fusion: one mutation flips exactly one clause", () => {
    const BASELINE = CASES[0];

    function flipped(
      mutation: Partial<{
        g0: bigint;
        rows: readonly [Row, Row];
        t: bigint;
        dom: bigint;
      }>
    ): readonly ClauseId[] {
      const before = evaluateCandidateClauseValidity(toCandidate(BASELINE));
      const after = evaluateCandidateClauseValidity(
        toCandidate({
          g0: mutation.g0 === undefined ? BASELINE.g0 : mutation.g0,
          rows: mutation.rows === undefined ? BASELINE.rows : mutation.rows,
          t: mutation.t === undefined ? BASELINE.t : mutation.t,
          dom: mutation.dom === undefined ? BASELINE.dom : mutation.dom,
        })
      );
      expect(verdictString(before)).to.equal("TTTTTT");
      return ORACLE_CLAUSE_ORDER.filter(
        (id) => before.clauses[id] !== after.clauses[id]
      );
    }

    it("C2 alone flips on a descending active prefix", () => {
      expect(
        flipped({
          rows: [
            [3000n, 7n],
            [2000n, 4n],
          ],
        })
      ).to.deep.equal(["C2"]);
    });

    it("C3 alone flips on an active knot in the suffix", () => {
      expect(
        flipped({
          rows: [
            [0n, 0n],
            [2000n, 5n],
          ],
        })
      ).to.deep.equal(["C3"]);
    });

    it("C5 alone flips when the terminal face crosses V_MAX", () => {
      expect(flipped({ g0: V })).to.deep.equal(["C5"]);
    });

    it("C6 alone flips on the nearest non-member domain", () => {
      expect(flipped({ dom: 2n })).to.deep.equal(["C6"]);
    });

    it("C1 and C4 are reported in their own right despite necessary co-failure", () => {
      // No C1-alone and no C4-alone witness EXISTS — that is a property of the
      // frozen clause text, not a fusion. What must hold, and does, is that each
      // is named separately and the clauses that stay satisfied stay reported
      // true.
      const activeZeroTau = evaluateCandidateClauseValidity(
        toCandidate(CASES[3])
      );
      expect(activeZeroTau.clauses.C1).to.equal(false);
      expect(activeZeroTau.clauses.C4).to.equal(false);
      expect(activeZeroTau.failedClauses).to.deep.equal(["C1", "C2", "C4"]);
      expect(activeZeroTau.clauses.C3).to.equal(true);
      expect(activeZeroTau.clauses.C5).to.equal(true);
      expect(activeZeroTau.clauses.C6).to.equal(true);

      const suffixZeroTau = evaluateCandidateClauseValidity(
        toCandidate(CASES[4])
      );
      expect(suffixZeroTau.clauses.C1).to.equal(false);
      expect(suffixZeroTau.failedClauses).to.deep.equal(["C1", "C3"]);
      expect(suffixZeroTau.clauses.C2).to.equal(true);
      expect(suffixZeroTau.clauses.C4).to.equal(true);
    });

    it("C2 fails while C4 passes, which is what proves they are two tests", () => {
      // C2 => C4 over the admitted active ordering subject, so C4 can never fail
      // while C2 holds. The converse is what is available, and it is asserted:
      // descending future timestamps break C2 with every active knot still > t.
      const descending = evaluateCandidateClauseValidity(toCandidate(CASES[5]));
      expect(descending.clauses.C2).to.equal(false);
      expect(descending.clauses.C4).to.equal(true);
      expect(descending.failedClauses).to.deep.equal(["C2"]);
    });
  });

  describe("the checkpoint 1 boundary", () => {
    it("a STEP-1 PASS does not imply a C5 PASS", () => {
      // The ONE test that touches checkpoint 1, and it uses the construction
      // door as a SUBJECT PRODUCER, never as this suite's oracle. STEP 1 folds
      // only the MATURE contributions (tau <= t); the single contribution here
      // is future, so g0' = V_MAX and STEP 1 passes. C5's terminal face is a
      // DIFFERENT, disjoint sum — g0 + the ACTIVE FUTURE deltas — and it is
      // V_MAX + 1.
      const produced = constructSuccessorSchedule(
        V,
        [{ tau: 5n, delta: 1n }],
        1n
      );
      expect(produced.outcome).to.equal("SUCCESS_CANONICAL_K2");
      if (produced.outcome !== "SUCCESS_CANONICAL_K2") return;
      expect(produced.g0Prime).to.equal(V);

      const result = evaluateCandidateClauseValidity({
        g0: produced.g0Prime,
        slots: produced.slots,
        t: 1n,
        dom: 1n,
      });
      expect(verdictString(result)).to.equal("TTTTFT");
      expect(result.failedClauses).to.deep.equal(["C5"]);
    });
  });

  describe("purity, totality and determinism", () => {
    it("mutates no caller input", () => {
      for (const testCase of CASES) {
        const candidate = toCandidate(testCase);
        const before = clone(candidate);
        evaluateCandidateClauseValidity(candidate);
        expect(candidate, testCase.id).to.deep.equal(before);
      }
    });

    it("returns freshly constructed data on every call", () => {
      const candidate = toCandidate(CASES[0]);
      const first = evaluateCandidateClauseValidity(candidate);
      const second = evaluateCandidateClauseValidity(candidate);
      expect(first).to.deep.equal(second);
      expect(first).to.not.equal(second);
      expect(first.clauses).to.not.equal(second.clauses);
      expect(first.failedClauses).to.not.equal(second.failedClauses);
    });

    it("never throws on a semantically invalid candidate — refusal is data", () => {
      for (const testCase of CASES) {
        expect(
          () => evaluateCandidateClauseValidity(toCandidate(testCase)),
          testCase.id
        ).to.not.throw();
      }
    });
  });

  describe("bounded exhaustive agreement with the independent oracle", () => {
    const TAUS = [0n, 1n, 2n, 3n];
    const DELTAS = [0n, 1n, 2n];
    const TS = [0n, 1n, 2n];
    const G0S = [0n, 1n];
    const DOMS = [0n, 1n, 2n];

    it("agrees on every verdict, m and failedClauses over the bounded grid", () => {
      let examined = 0;
      let allSix = 0;
      const aloneFailCounts: Record<ClauseId, number> = {
        C1: 0,
        C2: 0,
        C3: 0,
        C4: 0,
        C5: 0,
        C6: 0,
      };

      for (const tauA of TAUS) {
        for (const deltaA of DELTAS) {
          for (const tauB of TAUS) {
            for (const deltaB of DELTAS) {
              const rows: readonly [Row, Row] = [
                [tauA, deltaA],
                [tauB, deltaB],
              ];
              for (const t of TS) {
                for (const g0 of G0S) {
                  for (const dom of DOMS) {
                    const result = evaluateCandidateClauseValidity(
                      toCandidate({ g0, rows, t, dom })
                    );
                    const oracle = oracleEvaluate(g0, rows, t, dom);
                    const label = `g0=${g0} rows=${JSON.stringify(
                      rows.map((r) => [String(r[0]), String(r[1])])
                    )} t=${t} dom=${dom}`;
                    expect(verdictString(result), label).to.equal(
                      oracleVerdictString(oracle)
                    );
                    expect(result.m, label).to.equal(oracle.m);
                    expect(result.failedClauses, label).to.deep.equal(
                      oracle.failedClauses
                    );

                    examined += 1;
                    if (result.failedClauses.length === 0) allSix += 1;
                    if (result.failedClauses.length === 1)
                      aloneFailCounts[result.failedClauses[0]] += 1;
                  }
                }
              }
            }
          }
        }
      }

      // The grid is not vacuous.
      expect(examined).to.equal(
        TAUS.length *
          DELTAS.length *
          TAUS.length *
          DELTAS.length *
          TS.length *
          G0S.length *
          DOMS.length
      );
      expect(allSix).to.be.greaterThan(0);

      // C2, C3 and C6 are separable and DO fail alone on this grid.
      expect(aloneFailCounts.C2).to.be.greaterThan(0);
      expect(aloneFailCounts.C3).to.be.greaterThan(0);
      expect(aloneFailCounts.C6).to.be.greaterThan(0);

      // C1 and C4 never do — the bounded complement of the accepted proof that
      // no such witness exists. This is non-separability of the frozen text, and
      // the assertions above have already shown both clauses are still reported
      // individually.
      expect(aloneFailCounts.C1).to.equal(0);
      expect(aloneFailCounts.C4).to.equal(0);
    });
  });
});
