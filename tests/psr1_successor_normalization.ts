// PSR-1 Lite V1 — Batch 3 CHECKPOINT 1: the proposed-successor construction door.
//
// SCOPE. This suite exercises the frozen normalization relation N_t (NEM §6.1,
// STEPS 1-7) through the single construction door and nothing else. There is no
// consumed-opening door to test, no C1-C6 validity, no digest, no commitment, no
// nullifier, no membership, no proof, no on-chain behaviour and no fixture. It is
// a decision basis, not the final B03 corpus.
//
// THE ORACLE IS INDEPENDENT BY CONSTRUCTION. This suite OWNS its input rows as
// literals and derives every expectation from a DIFFERENT formulation of the frozen
// authority: rows are `[tau, delta]` TUPLES here (the door takes records), mature
// and future are separated by partition, future knots are coalesced through a
// `Map<tau, delta>` (the door uses a linear accumulation over fresh groups),
// capacity is evaluated on the number of surviving MAP KEYS, and the K = 2 output
// is built literally. The oracle never calls the door, never calls an
// implementation-private helper, consumes no emitted fixture or producer-generated
// expectation, and is not an alias of the implementation. Agreement between the two
// formulations is therefore evidence rather than a shared transcription.
//
// The only material shared with the implementation is what the frozen authority
// pins for both: the input row values, the numerals V_MAX and K — written out again
// below and asserted against the module's own — and ordinary integer arithmetic.
// The boundary rows are additionally pinned by hand-derived literals, because a
// correlated transcription would be most dangerous exactly there.

import { expect } from "chai";
import {
  PSR1_V1_K,
  PSR1_V1_V_MAX,
  SuccessorContribution,
  SuccessorScheduleResult,
  constructSuccessorSchedule,
} from "./reference/psr1_v1/successor_normalization";

// ── Authority numerals, written independently ──────────────────────────────────

/** 2^64 - 1, from corrected NEM §6.2 (A-T3). Written out here, not imported. */
const ORACLE_V_MAX = 18446744073709551615n;

/** The frozen canonical schedule width, NEM §6.1 STEPS 6-7. */
const ORACLE_K = 2;

// ── The independent oracle ─────────────────────────────────────────────────────

type Row = readonly [bigint, bigint];
type OracleSlot = readonly [bigint, bigint];

type OracleResult =
  | {
      outcome: "SUCCESS_CANONICAL_K2";
      g0Prime: bigint;
      slots: readonly [OracleSlot, OracleSlot];
    }
  | { outcome: "N_T_STEP1_WRAP" }
  | { outcome: "N_T_STEP6_MERGE_CAP" };

/**
 * A second, deliberately different reading of STEPS 1-7 over `(g0, rows, t)`.
 *
 * Partition at `tau <= t`; wide-sum the mature deltas and check the total; group the
 * retained future rows in a Map keyed by timestamp; drop zero-valued entries; sort
 * the surviving KEYS ascending; evaluate capacity on the number of surviving keys;
 * build the literal K = 2 output, padding with (0, 0).
 */
function oracleNormalize(
  g0: bigint,
  rows: readonly Row[],
  t: bigint
): OracleResult {
  // STEP 1 — mature partition and wide-checked fold.
  const mature = rows.filter((row) => row[0] <= t);
  let g0Prime = g0;
  for (const row of mature) g0Prime += row[1];
  if (g0Prime > ORACLE_V_MAX) return { outcome: "N_T_STEP1_WRAP" };

  // STEP 2 — future retention: strictly greater than t, positive delta.
  const future = rows.filter((row) => row[0] > t && row[1] > 0n);

  // STEP 3 — coalescing, by keyed accumulation.
  const grouped = new Map<bigint, bigint>();
  for (const row of future) {
    const running = grouped.get(row[0]);
    grouped.set(row[0], running === undefined ? row[1] : running + row[1]);
  }

  // STEP 4 — zero elimination.
  for (const key of Array.from(grouped.keys())) {
    if (grouped.get(key) === 0n) grouped.delete(key);
  }

  // STEP 5 — sort the surviving keys ascending.
  const keys = Array.from(grouped.keys()).sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0
  );

  // STEP 6 — capacity on the number of surviving keys, never on rows.length.
  if (keys.length > ORACLE_K) return { outcome: "N_T_STEP6_MERGE_CAP" };

  // STEP 7 — literal K = 2 output with (0, 0) padding.
  const slots: OracleSlot[] = keys.map(
    (key) => [key, grouped.get(key)!] as OracleSlot
  );
  while (slots.length < ORACLE_K) slots.push([0n, 0n] as OracleSlot);
  return {
    outcome: "SUCCESS_CANONICAL_K2",
    g0Prime,
    slots: [slots[0], slots[1]],
  };
}

// ── Suite-owned corpus ─────────────────────────────────────────────────────────

interface Case {
  readonly id: string;
  readonly why: string;
  readonly g0: bigint;
  readonly t: bigint;
  readonly rows: readonly Row[];
}

const T = 1000n;

const CORPUS: readonly Case[] = [
  // B01 — the maturity boundary. tau = t is MATURE; tau = t + 1 is future.
  { id: "B01a", why: "tau == t is mature", g0: 5n, t: T, rows: [[1000n, 7n]] },
  {
    id: "B01b",
    why: "tau == t + 1 is future",
    g0: 5n,
    t: T,
    rows: [[1001n, 7n]],
  },
  {
    id: "B01c",
    why: "one of each, same delta",
    g0: 5n,
    t: T,
    rows: [
      [1000n, 7n],
      [1001n, 7n],
    ],
  },

  // B02 — zero contributions.
  {
    id: "B02a",
    why: "future zero delta is eliminated",
    g0: 4n,
    t: T,
    rows: [
      [2000n, 0n],
      [3000n, 9n],
    ],
  },
  {
    id: "B02b",
    why: "mature zero delta folds as a zero increment",
    g0: 4n,
    t: T,
    rows: [[900n, 0n]],
  },

  // B03 — equal-timestamp coalescing.
  {
    id: "B03a",
    why: "two contributions at one tau",
    g0: 0n,
    t: T,
    rows: [
      [2000n, 3n],
      [2000n, 4n],
    ],
  },
  {
    id: "B03b",
    why: "three contributions at one tau",
    g0: 0n,
    t: T,
    rows: [
      [2000n, 3n],
      [2000n, 4n],
      [2000n, 5n],
    ],
  },

  // B04 — unsorted input becomes canonically ascending.
  {
    id: "B04",
    why: "descending input sorts ascending",
    g0: 0n,
    t: T,
    rows: [
      [5000n, 1n],
      [2000n, 2n],
    ],
  },

  // B05 — padding.
  { id: "B05a", why: "m' = 0 from an empty sequence", g0: 12n, t: T, rows: [] },
  {
    id: "B05b",
    why: "m' = 0 from all-mature input",
    g0: 12n,
    t: T,
    rows: [
      [10n, 1n],
      [1000n, 2n],
    ],
  },
  {
    id: "B05c",
    why: "m' = 1 pads one slot",
    g0: 12n,
    t: T,
    rows: [[4000n, 8n]],
  },

  // B06 / B08 — the two sides of the capacity test, one atom apart.
  {
    id: "B06",
    why: "m' = 2 exactly, passes",
    g0: 0n,
    t: T,
    rows: [
      [2000n, 300n],
      [4000n, 11n],
    ],
  },
  {
    id: "B08a",
    why: "m' = 3 distinct positive future knots",
    g0: 0n,
    t: T,
    rows: [
      [2000n, 300n],
      [3000n, 700n],
      [4000n, 11n],
    ],
  },
  {
    id: "B08b",
    why: "RV-02 §10's own three-survivor row",
    g0: 0n,
    t: T,
    rows: [
      [2000n, 1n],
      [3000n, 2n],
      [4000n, 3n],
    ],
  },

  // B07 — capacity is not raw length.
  {
    id: "B07a",
    why: "raw length 3 coalescing to m' = 2",
    g0: 0n,
    t: T,
    rows: [
      [2000n, 300n],
      [4000n, 11n],
      [2000n, 700n],
    ],
  },
  {
    id: "B07b",
    why: "raw length 5 coalescing to m' = 2",
    g0: 1n,
    t: T,
    rows: [
      [4000n, 1n],
      [2000n, 2n],
      [4000n, 3n],
      [2000n, 4n],
      [900n, 5n],
    ],
  },
  {
    id: "B07c",
    why: "raw length 4 with zeros and mature rows, m' = 1",
    g0: 1n,
    t: T,
    rows: [
      [3000n, 0n],
      [500n, 6n],
      [7000n, 2n],
      [1000n, 1n],
    ],
  },

  // B09 — the STEP-1 wide check, at and either side of the bound.
  {
    id: "B09a",
    why: "mature fold exactly V_MAX",
    g0: ORACLE_V_MAX - 1n,
    t: T,
    rows: [[1000n, 1n]],
  },
  {
    id: "B09b",
    why: "mature fold one above V_MAX",
    g0: ORACLE_V_MAX - 1n,
    t: T,
    rows: [[1000n, 2n]],
  },
  {
    id: "B09c",
    why: "the same excess is future, so STEP 1 folds nothing",
    g0: ORACLE_V_MAX - 1n,
    t: T,
    rows: [[1001n, 2n]],
  },
  {
    id: "B09d",
    why: "two mature rows summing past V_MAX",
    g0: 0n,
    t: T,
    rows: [
      [10n, ORACLE_V_MAX],
      [20n, 1n],
    ],
  },

  // B10 — precedence: wraps at STEP 1 AND would exceed capacity at STEP 6.
  {
    id: "B10",
    why: "STEP 1 refuses before STEP 6 is reached",
    g0: ORACLE_V_MAX,
    t: T,
    rows: [
      [500n, 1n],
      [2000n, 1n],
      [3000n, 2n],
      [4000n, 3n],
    ],
  },
];

function toContributions(rows: readonly Row[]): SuccessorContribution[] {
  return rows.map((row) => ({ tau: row[0], delta: row[1] }));
}

function run(testCase: Case): SuccessorScheduleResult {
  return constructSuccessorSchedule(
    testCase.g0,
    toContributions(testCase.rows),
    testCase.t
  );
}

/** Compare a door result against an oracle result without sharing a representation. */
function expectAgreement(
  actual: SuccessorScheduleResult,
  expected: OracleResult
): void {
  expect(actual.outcome).to.equal(expected.outcome);
  if (expected.outcome !== "SUCCESS_CANONICAL_K2") return;
  if (actual.outcome !== "SUCCESS_CANONICAL_K2") return;
  expect(actual.g0Prime.toString()).to.equal(expected.g0Prime.toString());
  expect(actual.slots.length).to.equal(ORACLE_K);
  for (let i = 0; i < ORACLE_K; i++) {
    expect(actual.slots[i].tau.toString()).to.equal(
      expected.slots[i][0].toString()
    );
    expect(actual.slots[i].delta.toString()).to.equal(
      expected.slots[i][1].toString()
    );
  }
}

/** Assert a canonical success against hand-derived literals. */
function expectCanonical(
  actual: SuccessorScheduleResult,
  g0Prime: bigint,
  slot1: OracleSlot,
  slot2: OracleSlot
): void {
  expect(actual.outcome).to.equal("SUCCESS_CANONICAL_K2");
  if (actual.outcome !== "SUCCESS_CANONICAL_K2") return;
  expect(actual.g0Prime).to.equal(g0Prime);
  expect(actual.slots.length).to.equal(2);
  expect(actual.slots[0].tau).to.equal(slot1[0]);
  expect(actual.slots[0].delta).to.equal(slot1[1]);
  expect(actual.slots[1].tau).to.equal(slot2[0]);
  expect(actual.slots[1].delta).to.equal(slot2[1]);
}

describe("PSR-1 Lite V1 — proposed-successor construction normalization (B03 CP1)", function () {
  this.timeout(120000);

  // ── the numerals both sides are entitled to share ────────────────────────────

  it("the module's V_MAX and K equal the independently written authority numerals", () => {
    expect(PSR1_V1_V_MAX).to.equal(ORACLE_V_MAX);
    expect(PSR1_V1_V_MAX).to.equal(2n ** 64n - 1n);
    expect(PSR1_V1_K).to.equal(ORACLE_K);
    expect(PSR1_V1_K).to.equal(2);
  });

  // ── door versus independent oracle, row by row ───────────────────────────────

  describe("agreement with the independent oracle", () => {
    for (const testCase of CORPUS) {
      it(`${testCase.id} — ${testCase.why}`, () => {
        expectAgreement(
          run(testCase),
          oracleNormalize(testCase.g0, testCase.rows, testCase.t)
        );
      });
    }
  });

  // ── the primary demonstration, pinned by hand-derived literals ───────────────

  describe("primary demonstration — coalescing precedes capacity", () => {
    it("ACCEPT: t = 1000, g0 = 0, (2000,300) (4000,11) (2000,700) -> (0, (2000,1000), (4000,11))", () => {
      const result = constructSuccessorSchedule(
        0n,
        toContributions([
          [2000n, 300n],
          [4000n, 11n],
          [2000n, 700n],
        ]),
        1000n
      );
      expectCanonical(result, 0n, [2000n, 1000n], [4000n, 11n]);
    });

    it("REFUSE near-neighbour: the third contribution leaves tau = 2000 -> MERGE-CAP", () => {
      // Raw length is 3 on both sides of this pair and they differ in exactly one
      // atom — whether the third contribution shares tau = 2000 — so raw length
      // cannot be the capacity subject.
      const result = constructSuccessorSchedule(
        0n,
        toContributions([
          [2000n, 300n],
          [3000n, 700n],
          [4000n, 11n],
        ]),
        1000n
      );
      expect(result.outcome).to.equal("N_T_STEP6_MERGE_CAP");
    });
  });

  // ── hand-derived boundary literals ───────────────────────────────────────────
  //
  // Every expectation in this table is written out BY HAND from the frozen steps,
  // not produced by the oracle above. These are the places where a correlated
  // transcription would be most dangerous, so agreement with the oracle is not
  // allowed to be the only evidence for them.

  interface PinnedCase {
    readonly name: string;
    readonly g0: bigint;
    readonly t: bigint;
    readonly rows: readonly Row[];
    readonly g0Prime?: bigint;
    readonly slots?: readonly [OracleSlot, OracleSlot];
    readonly refusal?: "N_T_STEP1_WRAP" | "N_T_STEP6_MERGE_CAP";
  }

  const PINNED: readonly PinnedCase[] = [
    {
      name: "tau == t is mature and folds into g0'",
      g0: 5n,
      t: 1000n,
      rows: [[1000n, 7n]],
      g0Prime: 12n,
      slots: [
        [0n, 0n],
        [0n, 0n],
      ],
    },
    {
      name: "tau == t + 1 is future and survives as a knot",
      g0: 5n,
      t: 1000n,
      rows: [[1001n, 7n]],
      g0Prime: 5n,
      slots: [
        [1001n, 7n],
        [0n, 0n],
      ],
    },
    {
      name: "an empty sequence yields g0 and two literal (0,0) slots",
      g0: 12n,
      t: 1000n,
      rows: [],
      g0Prime: 12n,
      slots: [
        [0n, 0n],
        [0n, 0n],
      ],
    },
    {
      name: "one surviving knot pads exactly one literal (0,0) slot",
      g0: 12n,
      t: 1000n,
      rows: [[4000n, 8n]],
      g0Prime: 12n,
      slots: [
        [4000n, 8n],
        [0n, 0n],
      ],
    },
    {
      name: "equal timestamps coalesce by exact addition before capacity",
      g0: 0n,
      t: 1000n,
      rows: [
        [2000n, 3n],
        [2000n, 4n],
      ],
      g0Prime: 0n,
      slots: [
        [2000n, 7n],
        [0n, 0n],
      ],
    },
    {
      name: "a future zero delta is eliminated, not emitted",
      g0: 4n,
      t: 1000n,
      rows: [
        [2000n, 0n],
        [3000n, 9n],
      ],
      g0Prime: 4n,
      slots: [
        [3000n, 9n],
        [0n, 0n],
      ],
    },
    {
      name: "a mature zero delta folds as a zero increment",
      g0: 4n,
      t: 1000n,
      rows: [[900n, 0n]],
      g0Prime: 4n,
      slots: [
        [0n, 0n],
        [0n, 0n],
      ],
    },
    {
      name: "descending input is emitted strictly ascending",
      g0: 0n,
      t: 1000n,
      rows: [
        [5000n, 1n],
        [2000n, 2n],
      ],
      g0Prime: 0n,
      slots: [
        [2000n, 2n],
        [5000n, 1n],
      ],
    },
    {
      name: "STEP 1 accepts a mature fold landing exactly on V_MAX",
      g0: ORACLE_V_MAX - 1n,
      t: 1000n,
      rows: [[1000n, 1n]],
      g0Prime: ORACLE_V_MAX,
      slots: [
        [0n, 0n],
        [0n, 0n],
      ],
    },
    {
      name: "STEP 1 refuses a mature fold one above V_MAX",
      g0: ORACLE_V_MAX - 1n,
      t: 1000n,
      rows: [[1000n, 2n]],
      refusal: "N_T_STEP1_WRAP",
    },
    {
      name: "the same excess placed one slot in the future never reaches STEP 1's check",
      g0: ORACLE_V_MAX - 1n,
      t: 1000n,
      rows: [[1001n, 2n]],
      g0Prime: ORACLE_V_MAX - 1n,
      slots: [
        [1001n, 2n],
        [0n, 0n],
      ],
    },
    {
      name: "STEP 1 refuses before STEP 6 when a candidate would fail both",
      g0: ORACLE_V_MAX,
      t: 1000n,
      rows: [
        [500n, 1n],
        [2000n, 1n],
        [3000n, 2n],
        [4000n, 3n],
      ],
      refusal: "N_T_STEP1_WRAP",
    },
    {
      name: "dropping only the wrapping mature row exposes the STEP-6 refusal underneath",
      g0: ORACLE_V_MAX,
      t: 1000n,
      rows: [
        [2000n, 1n],
        [3000n, 2n],
        [4000n, 3n],
      ],
      refusal: "N_T_STEP6_MERGE_CAP",
    },
  ];

  describe("frozen boundaries, pinned by hand", () => {
    for (const pinned of PINNED) {
      it(pinned.name, () => {
        const result = constructSuccessorSchedule(
          pinned.g0,
          toContributions(pinned.rows),
          pinned.t
        );
        if (pinned.refusal !== undefined) {
          expect(result.outcome).to.equal(pinned.refusal);
          return;
        }
        expect(pinned.g0Prime).to.not.equal(undefined);
        expect(pinned.slots).to.not.equal(undefined);
        expectCanonical(
          result,
          pinned.g0Prime!,
          pinned.slots![0],
          pinned.slots![1]
        );
      });
    }
  });

  // ── properties of the door itself ────────────────────────────────────────────

  describe("door properties", () => {
    it("every corpus row returns one of exactly three inert outcomes", () => {
      const seen = new Set<string>();
      for (const testCase of CORPUS) {
        const result = run(testCase);
        expect(result).to.be.an("object");
        seen.add(result.outcome);
        expect([
          "SUCCESS_CANONICAL_K2",
          "N_T_STEP1_WRAP",
          "N_T_STEP6_MERGE_CAP",
        ]).to.include(result.outcome);
      }
      // All three are genuinely reachable through this one door.
      expect(Array.from(seen).sort()).to.deep.equal([
        "N_T_STEP1_WRAP",
        "N_T_STEP6_MERGE_CAP",
        "SUCCESS_CANONICAL_K2",
      ]);
    });

    it("a semantic refusal is data, never a throw, a null or a numeric sentinel", () => {
      const wrap = constructSuccessorSchedule(
        ORACLE_V_MAX,
        toContributions([[10n, 1n]]),
        1000n
      );
      const cap = constructSuccessorSchedule(
        0n,
        toContributions([
          [2000n, 1n],
          [3000n, 1n],
          [4000n, 1n],
        ]),
        1000n
      );
      for (const result of [wrap, cap]) {
        expect(result).to.not.equal(null);
        expect(result).to.not.equal(undefined);
        expect(result).to.be.an("object");
        expect(result).to.not.have.property("g0Prime");
        expect(result).to.not.have.property("slots");
      }
      expect(wrap.outcome).to.equal("N_T_STEP1_WRAP");
      expect(cap.outcome).to.equal("N_T_STEP6_MERGE_CAP");
    });

    it("the input sequence is read but never mutated", () => {
      const contributions = [
        Object.freeze({ tau: 2000n, delta: 300n }),
        Object.freeze({ tau: 2000n, delta: 700n }),
      ];
      Object.freeze(contributions);
      const result = constructSuccessorSchedule(0n, contributions, 1000n);
      expect(result.outcome).to.equal("SUCCESS_CANONICAL_K2");
      expect(contributions.length).to.equal(2);
      expect(contributions[0].delta).to.equal(300n);
      expect(contributions[1].delta).to.equal(700n);
    });

    it("the door is deterministic and pure across repeated calls", () => {
      const rows: readonly Row[] = [
        [2000n, 300n],
        [4000n, 11n],
        [2000n, 700n],
      ];
      const first = constructSuccessorSchedule(
        0n,
        toContributions(rows),
        1000n
      );
      const second = constructSuccessorSchedule(
        0n,
        toContributions(rows),
        1000n
      );
      expectAgreement(second, oracleNormalize(0n, rows, 1000n));
      expect(
        JSON.stringify(first, (_k, v) =>
          typeof v === "bigint" ? v.toString() : v
        )
      ).to.equal(
        JSON.stringify(second, (_k, v) =>
          typeof v === "bigint" ? v.toString() : v
        )
      );
    });

    it("no two-element input can reach STEP 6 (RV-02 §10, exercised as a bounded property)", () => {
      // The excluded consumed domain is exactly K = 2 wide. This is a property of
      // two-element inputs to the ONE door, not a second entry point: retention,
      // coalescing and zero elimination can only preserve or reduce cardinality, so
      // m' <= 2 always holds and MERGE-CAP is unreachable from two contributions.
      const taus = [0n, 1000n, 1001n, 2000n];
      const deltas = [0n, 1n, 5n];
      for (const tauA of taus) {
        for (const tauB of taus) {
          for (const deltaA of deltas) {
            for (const deltaB of deltas) {
              const result = constructSuccessorSchedule(
                7n,
                toContributions([
                  [tauA, deltaA],
                  [tauB, deltaB],
                ]),
                1000n
              );
              expect(result.outcome).to.not.equal("N_T_STEP6_MERGE_CAP");
              expectAgreement(
                result,
                oracleNormalize(
                  7n,
                  [
                    [tauA, deltaA],
                    [tauB, deltaB],
                  ],
                  1000n
                )
              );
            }
          }
        }
      }
    });
  });
});
