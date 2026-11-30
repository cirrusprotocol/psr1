// PSR-1 Lite V1 — Batch 3 CHECKPOINT 4: the consumed -> successor stage boundary.
//
// SCOPE. This suite proves the COMPOSITION boundary — Batch-3 execution plan §4.1
// item 13, the EB-2 stage ordering made executable (NEM §12.2) — and never
// re-litigates checkpoint 1's STEPS 1-7. What it decides is order, gating, call
// counts, argument identity, the absence of any consumed -> successor value flow, the
// result shape, purity and the neutrality of the data carriers. There is no C1-C6
// verdict, no commitment, no NF, no membership, no proof, no on-chain behaviour and
// no fixture here.
//
// THE ORACLE IS INDEPENDENT BY CONSTRUCTION, AND IT IS PER-STAGE. Checkpoint 4 owns
// no value-level transformation, so the independent expectation is applied to each
// STAGE RESULT, and the composition itself is asserted structurally by the tests
// rather than reproduced by a second composer. This suite OWNS its input rows as
// literals and derives every stage expectation from a DIFFERENT formulation of the
// frozen steps: rows are `[tau, delta]` TUPLES here (the doors take records), mature
// and future are separated by partition, future knots are coalesced through a
// `Map<tau, delta>` (checkpoint 1 uses a linear accumulation over fresh groups),
// capacity is evaluated on the number of surviving MAP KEYS, and the K = 2 output is
// built literally. The oracle never calls `normalizeConsumedThenConstructSuccessor`,
// never calls `constructSuccessorSchedule`, never calls a module-private helper, and
// consumes no emitted fixture or producer-generated expectation. THE PRODUCER IS
// NEVER ITS OWN ORACLE. The oracle is bounded to the two stage results checkpoint 4
// needs and is not a second production implementation.
//
// The only material shared with the implementations is what the frozen authority
// pins for both: the input row values, the numerals V_MAX and K — written out again
// below, never imported — and ordinary integer arithmetic. The boundary rows are
// additionally pinned by hand-derived literals, because a correlated transcription
// would be most dangerous exactly there.
//
// HOW THE CHECKPOINT-1 BOUNDARY IS OBSERVED. Several cases need to know what actually
// reached checkpoint 1 and how often. They wrap checkpoint 1's own module export for
// the duration of one call and restore it immediately, so the arguments are read at
// the real call boundary rather than inferred from the result. The wrapper always
// delegates to the original, adds no behaviour, and is never installed while an
// expectation is computed.
//
// NO PARENT B03 BLOCKER IS CLOSED BY THIS CHECKPOINT. Where a family's premise is
// simply absent here, the status is `NOT_APPLICABLE_TO_CHECKPOINT_4`.

import * as fs from "fs";
import { expect } from "chai";
import * as consumedSuccessorModule from "./reference/psr1_v1/consumed_successor_stages";
import {
  ConsumedKnotSlot,
  ConsumedOpeningK2,
  ConsumedSuccessorStageResult,
  ProposedSuccessorConstruction,
  normalizeConsumedThenConstructSuccessor,
} from "./reference/psr1_v1/consumed_successor_stages";
import {
  SuccessorContribution,
  SuccessorScheduleResult,
} from "./reference/psr1_v1/successor_normalization";

const MODULE_PATH = "tests/reference/psr1_v1/consumed_successor_stages.ts";
const SUITE_PATH = "tests/psr1_consumed_successor_stages.ts";
const README_PATH = "tests/reference/psr1_v1/README.md";

// ── Authority numerals, written independently ──────────────────────────────────

/** 2^64 - 1, from corrected NEM §6.2 (A-T3). Written out here, not imported. */
const ORACLE_V_MAX = 18446744073709551615n;

/** The frozen canonical schedule width, NEM §6.1 STEPS 6-7. */
const ORACLE_K = 2;

// ── The independent per-stage oracle ───────────────────────────────────────────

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
 * A second, deliberately different reading of the frozen STEPS 1-7 over
 * `(g0, rows, t)`, used to derive the expectation for ONE stage result.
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

// ── Suite-owned carriers ───────────────────────────────────────────────────────

type ConsumedRows = readonly [Row, Row];

function toConsumed(g0: bigint, rows: ConsumedRows): ConsumedOpeningK2 {
  return {
    g0,
    slots: [
      { tau: rows[0][0], delta: rows[0][1] },
      { tau: rows[1][0], delta: rows[1][1] },
    ],
  };
}

function toSuccessor(
  g0: bigint,
  rows: readonly Row[]
): ProposedSuccessorConstruction {
  return {
    g0,
    contributions: rows.map((row) => ({ tau: row[0], delta: row[1] })),
  };
}

const bigintSafe = (value: unknown): string =>
  JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v));

// ── Checkpoint-1 call-boundary observation ─────────────────────────────────────

// eslint-disable-next-line @typescript-eslint/no-var-requires
const checkpoint1Module = require("./reference/psr1_v1/successor_normalization");

interface ObservedCall {
  readonly g0: bigint;
  readonly contributions: readonly SuccessorContribution[];
  readonly t: bigint;
}

/**
 * Run `body` with checkpoint 1's public door wrapped, and return every call that
 * actually crossed the boundary, in order. The wrapper delegates to the original and
 * adds nothing; the original is restored even if `body` throws.
 */
function observingCheckpoint1<T>(body: () => T): {
  value: T;
  calls: readonly ObservedCall[];
} {
  const original = checkpoint1Module.constructSuccessorSchedule;
  const calls: ObservedCall[] = [];
  checkpoint1Module.constructSuccessorSchedule = function (
    g0: bigint,
    contributions: readonly SuccessorContribution[],
    t: bigint
  ) {
    calls.push({ g0, contributions, t });
    return original(g0, contributions, t);
  };
  try {
    return { value: body(), calls };
  } finally {
    checkpoint1Module.constructSuccessorSchedule = original;
  }
}

// ── Comparison helpers ─────────────────────────────────────────────────────────

/** Compare ONE stage result against the independent oracle, sharing no representation. */
function expectStageAgreement(
  actual: SuccessorScheduleResult,
  expected: OracleResult,
  label: string
): void {
  expect(actual.outcome, `${label} outcome`).to.equal(expected.outcome);
  if (expected.outcome !== "SUCCESS_CANONICAL_K2") return;
  if (actual.outcome !== "SUCCESS_CANONICAL_K2") return;
  expect(actual.g0Prime.toString(), `${label} g0Prime`).to.equal(
    expected.g0Prime.toString()
  );
  expect(actual.slots.length, `${label} width`).to.equal(ORACLE_K);
  for (let i = 0; i < ORACLE_K; i++) {
    expect(actual.slots[i].tau.toString(), `${label} slot ${i} tau`).to.equal(
      expected.slots[i][0].toString()
    );
    expect(
      actual.slots[i].delta.toString(),
      `${label} slot ${i} delta`
    ).to.equal(expected.slots[i][1].toString());
  }
}

/**
 * Assert the whole composition: the arm is exactly the one the CONSUMED stage's
 * independent expectation implies, the refusal arm carries no `successorStage` key at
 * all, and each present stage agrees with its own independent expectation.
 */
function expectComposition(
  actual: ConsumedSuccessorStageResult,
  expectedConsumed: OracleResult,
  expectedSuccessor: OracleResult,
  label: string
): void {
  if (expectedConsumed.outcome !== "SUCCESS_CANONICAL_K2") {
    expect(actual.outcome, `${label} arm`).to.equal("CONSUMED_STAGE_REFUSED");
    expect(Object.keys(actual).sort(), `${label} keys`).to.deep.equal([
      "consumedStage",
      "outcome",
    ]);
    expect(
      "successorStage" in actual,
      `${label} successorStage present`
    ).to.equal(false);
    if (actual.outcome !== "CONSUMED_STAGE_REFUSED") return;
    expectStageAgreement(
      actual.consumedStage,
      expectedConsumed,
      `${label} stage 2`
    );
    return;
  }
  expect(actual.outcome, `${label} arm`).to.equal("BOTH_STAGES_EVALUATED");
  expect(Object.keys(actual).sort(), `${label} keys`).to.deep.equal([
    "consumedStage",
    "outcome",
    "successorStage",
  ]);
  if (actual.outcome !== "BOTH_STAGES_EVALUATED") return;
  expectStageAgreement(
    actual.consumedStage,
    expectedConsumed,
    `${label} stage 2`
  );
  expectStageAgreement(
    actual.successorStage,
    expectedSuccessor,
    `${label} stage 3`
  );
}

/** Assert one canonical stage schedule against hand-derived literals. */
function expectCanonicalStage(
  actual: SuccessorScheduleResult,
  g0Prime: bigint,
  slot1: OracleSlot,
  slot2: OracleSlot,
  label: string
): void {
  expect(actual.outcome, `${label} outcome`).to.equal("SUCCESS_CANONICAL_K2");
  if (actual.outcome !== "SUCCESS_CANONICAL_K2") return;
  expect(actual.g0Prime, `${label} g0Prime`).to.equal(g0Prime);
  expect(actual.slots.length, `${label} width`).to.equal(2);
  expect(actual.slots[0].tau, `${label} slot 0 tau`).to.equal(slot1[0]);
  expect(actual.slots[0].delta, `${label} slot 0 delta`).to.equal(slot1[1]);
  expect(actual.slots[1].tau, `${label} slot 1 tau`).to.equal(slot2[0]);
  expect(actual.slots[1].delta, `${label} slot 1 delta`).to.equal(slot2[1]);
}

// ── Source-text helpers (T-03, T-15) ───────────────────────────────────────────

/** Remove comments while preserving string and template literals. */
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

function countMatches(code: string, re: RegExp): number {
  return (code.match(re) ?? []).length;
}

// ── Suite-owned corpus ─────────────────────────────────────────────────────────

const T = 1000n;

/** A consumed opening that passes STAGE 2 with one active future knot. */
const CONSUMED_ACTIVE: ConsumedRows = [
  [2000n, 7n],
  [0n, 0n],
];

/** A consumed opening that refuses at STAGE 2: the mature fold leaves [0, V_MAX]. */
const CONSUMED_WRAPS: ConsumedRows = [
  [10n, 1n],
  [20n, 0n],
];
const CONSUMED_WRAPS_G0 = ORACLE_V_MAX;

interface CompositionCase {
  readonly id: string;
  readonly why: string;
  readonly consumedG0: bigint;
  readonly consumedRows: ConsumedRows;
  readonly successorG0: bigint;
  readonly successorRows: readonly Row[];
}

const CORPUS: readonly CompositionCase[] = [
  {
    id: "C01",
    why: "both stages evaluate: one active consumed knot, one future contribution",
    consumedG0: 5n,
    consumedRows: CONSUMED_ACTIVE,
    successorG0: 1n,
    successorRows: [[3000n, 9n]],
  },
  {
    id: "C02",
    why: "consumed all-mature folds to g0'; successor coalesces at one tau",
    consumedG0: 4n,
    consumedRows: [
      [900n, 3n],
      [1000n, 2n],
    ],
    successorG0: 0n,
    successorRows: [
      [2000n, 300n],
      [2000n, 700n],
    ],
  },
  {
    id: "C03",
    why: "canonical STEP-7 output reproduces the required (0,0) padding shape on both stages",
    consumedG0: 12n,
    consumedRows: [
      [0n, 0n],
      [0n, 0n],
    ],
    successorG0: 12n,
    successorRows: [],
  },
  {
    id: "C04",
    why: "consumed equal-tau slots coalesce; successor refuses at STEP 6",
    consumedG0: 0n,
    consumedRows: [
      [2000n, 3n],
      [2000n, 4n],
    ],
    successorG0: 0n,
    successorRows: [
      [2000n, 1n],
      [3000n, 2n],
      [4000n, 3n],
    ],
  },
  {
    id: "C05",
    why: "consumed descending slots emit ascending; successor is future-only",
    consumedG0: 0n,
    consumedRows: [
      [5000n, 1n],
      [2000n, 2n],
    ],
    successorG0: 0n,
    successorRows: [[7000n, 4n]],
  },
  {
    id: "C06",
    why: "consumed mature fold lands exactly on V_MAX and passes",
    consumedG0: ORACLE_V_MAX - 1n,
    consumedRows: [
      [1000n, 1n],
      [0n, 0n],
    ],
    successorG0: 2n,
    successorRows: [[4000n, 8n]],
  },
  {
    id: "C07",
    why: "consumed refuses at STEP 1; the successor would have succeeded",
    consumedG0: CONSUMED_WRAPS_G0,
    consumedRows: CONSUMED_WRAPS,
    successorG0: 0n,
    successorRows: [[3000n, 1n]],
  },
  {
    id: "C08",
    why: "consumed refuses at STEP 1; the successor would ALSO have refused",
    consumedG0: CONSUMED_WRAPS_G0,
    consumedRows: CONSUMED_WRAPS,
    successorG0: 0n,
    successorRows: [
      [2000n, 1n],
      [3000n, 2n],
      [4000n, 3n],
    ],
  },
  {
    id: "C09",
    why: "consumed refuses; the successor stage's own wrap never happens either",
    consumedG0: CONSUMED_WRAPS_G0,
    consumedRows: CONSUMED_WRAPS,
    successorG0: ORACLE_V_MAX,
    successorRows: [[10n, 1n]],
  },
  {
    id: "C10",
    why: "successor zero delta is eliminated while the consumed side is untouched",
    consumedG0: 3n,
    consumedRows: [
      [1001n, 6n],
      [0n, 0n],
    ],
    successorG0: 4n,
    successorRows: [
      [2000n, 0n],
      [3000n, 9n],
    ],
  },
];

function runCase(testCase: CompositionCase): ConsumedSuccessorStageResult {
  return normalizeConsumedThenConstructSuccessor(
    toConsumed(testCase.consumedG0, testCase.consumedRows),
    toSuccessor(testCase.successorG0, testCase.successorRows),
    T
  );
}

function expectedConsumedOf(testCase: CompositionCase): OracleResult {
  return oracleNormalize(testCase.consumedG0, testCase.consumedRows, T);
}

function expectedSuccessorOf(testCase: CompositionCase): OracleResult {
  return oracleNormalize(testCase.successorG0, testCase.successorRows, T);
}

describe("PSR-1 Lite V1 — B03 checkpoint 4: consumed -> successor stage boundary", function () {
  this.timeout(300000);

  let strippedModuleSource: string;
  let strippedSuiteSource: string;
  let readmeText: string;

  before(() => {
    strippedModuleSource = stripComments(fs.readFileSync(MODULE_PATH, "utf8"));
    strippedSuiteSource = stripComments(fs.readFileSync(SUITE_PATH, "utf8"));
    readmeText = fs.readFileSync(README_PATH, "utf8");
  });

  // ── the numerals both sides are entitled to share ────────────────────────────

  it("the independently written authority numerals are the frozen ones", () => {
    expect(ORACLE_V_MAX).to.equal(2n ** 64n - 1n);
    expect(ORACLE_K).to.equal(2);
  });

  // ── the corpus, stage by independently derived stage ─────────────────────────

  describe("composition agreement with the independent per-stage oracle", () => {
    for (const testCase of CORPUS) {
      it(`${testCase.id} — ${testCase.why}`, () => {
        expectComposition(
          runCase(testCase),
          expectedConsumedOf(testCase),
          expectedSuccessorOf(testCase),
          testCase.id
        );
      });
    }
  });

  // ── T-01 — STAGE 2 runs first, and its refusal is a structural gate ──────────

  describe("T-01 stage 2 runs first and gates stage 3", () => {
    it("a STAGE-2 refusal yields CONSUMED_STAGE_REFUSED with NO successorStage key", () => {
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(CONSUMED_WRAPS_G0, CONSUMED_WRAPS),
        toSuccessor(0n, [[3000n, 1n]]),
        T
      );
      expect(result.outcome).to.equal("CONSUMED_STAGE_REFUSED");
      // Structural absence, checked three ways: the key is not present, it is not an
      // own property, and it is not an enumerated key. `undefined` would NOT pass.
      expect("successorStage" in result).to.equal(false);
      expect(
        Object.prototype.hasOwnProperty.call(result, "successorStage")
      ).to.equal(false);
      expect(Object.keys(result)).to.deep.equal(["outcome", "consumedStage"]);
    });

    it("the successorStage absence does not depend on what the successor would have done", () => {
      // The same consumed refusal, against a successor that would succeed, one that
      // would hit MERGE-CAP, and one that would wrap. STAGE 3 is unreachable in all
      // three, so all three results are indistinguishable.
      const refusing = toConsumed(CONSUMED_WRAPS_G0, CONSUMED_WRAPS);
      const results = [
        toSuccessor(0n, [[3000n, 1n]]),
        toSuccessor(0n, [
          [2000n, 1n],
          [3000n, 2n],
          [4000n, 3n],
        ]),
        toSuccessor(ORACLE_V_MAX, [[10n, 1n]]),
      ].map((successor) =>
        normalizeConsumedThenConstructSuccessor(refusing, successor, T)
      );
      for (const result of results) {
        expect(result.outcome).to.equal("CONSUMED_STAGE_REFUSED");
        expect("successorStage" in result).to.equal(false);
      }
      expect(bigintSafe(results[1])).to.equal(bigintSafe(results[0]));
      expect(bigintSafe(results[2])).to.equal(bigintSafe(results[0]));
    });

    it("the consumed refusal identity is checkpoint 1's own, forwarded verbatim", () => {
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(CONSUMED_WRAPS_G0, CONSUMED_WRAPS),
        toSuccessor(0n, []),
        T
      );
      if (result.outcome !== "CONSUMED_STAGE_REFUSED") throw new Error("arm");
      expect(result.consumedStage.outcome).to.equal("N_T_STEP1_WRAP");
      expect(Object.keys(result.consumedStage)).to.deep.equal(["outcome"]);
    });
  });

  // ── T-02 — exact checkpoint-1 call counts, per arm ───────────────────────────

  describe("T-02 checkpoint 1 is called exactly once, then exactly twice", () => {
    it("the refusal path crosses the checkpoint-1 boundary exactly ONCE", () => {
      const { value, calls } = observingCheckpoint1(() =>
        normalizeConsumedThenConstructSuccessor(
          toConsumed(CONSUMED_WRAPS_G0, CONSUMED_WRAPS),
          toSuccessor(0n, [[3000n, 1n]]),
          T
        )
      );
      expect(value.outcome).to.equal("CONSUMED_STAGE_REFUSED");
      expect(calls.length).to.equal(1);
      // The one call is the CONSUMED stage: exactly K = 2 slots, consumed g0, same t.
      expect(calls[0].g0).to.equal(CONSUMED_WRAPS_G0);
      expect(calls[0].contributions.length).to.equal(2);
      expect(calls[0].t).to.equal(T);
    });

    it("the both-stages path crosses it exactly TWICE, consumed first", () => {
      const consumed = toConsumed(5n, CONSUMED_ACTIVE);
      const successor = toSuccessor(1n, [[3000n, 9n]]);
      const { value, calls } = observingCheckpoint1(() =>
        normalizeConsumedThenConstructSuccessor(consumed, successor, T)
      );
      expect(value.outcome).to.equal("BOTH_STAGES_EVALUATED");
      expect(calls.length).to.equal(2);
      // Call 1 is the consumed subject; call 2 is the successor subject. The ORDER is
      // read at the real boundary, not inferred from the result.
      expect(calls[0].g0).to.equal(consumed.g0);
      expect(calls[1].g0).to.equal(successor.g0);
      expect(calls[0].g0).to.not.equal(calls[1].g0);
    });

    it("no third, hidden or repeated checkpoint-1 call exists on either arm", () => {
      for (const testCase of CORPUS) {
        const { value, calls } = observingCheckpoint1(() => runCase(testCase));
        const expected = value.outcome === "CONSUMED_STAGE_REFUSED" ? 1 : 2;
        expect(calls.length, `${testCase.id} call count`).to.equal(expected);
      }
    });
  });

  // ── T-03 — no second normalization implementation ────────────────────────────

  describe("T-03 no second normalization kernel", () => {
    // SCOPE OF THIS CHECK. This is a CONSERVATIVE SOURCE-TEXT POLICY SCAN over the
    // checkpoint-4 module with comments stripped, NOT a completeness proof: it cannot
    // establish that no normalization step could ever be expressed in some form it
    // does not look for. Its value is that the specific machinery of STEPS 1-7 —
    // sorting, coalescing, zero elimination, padding, the capacity test and any V_MAX
    // bound — is textually absent, and that checkpoint 1 is reached at exactly two
    // call sites. The runtime call-boundary evidence in T-02 and T-06 is what
    // actually decides reuse; this scan complements it.

    it("the module contains no normalization collection machinery", () => {
      expect(strippedModuleSource).to.not.match(/\.sort\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bsort\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bfor\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bwhile\s*\(/);
      expect(strippedModuleSource).to.not.match(/\.push\s*\(/);
      expect(strippedModuleSource).to.not.match(/\.filter\s*\(/);
      expect(strippedModuleSource).to.not.match(/\.map\s*\(/);
      expect(strippedModuleSource).to.not.match(/\breduce\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bnew\s+Map\b/);
    });

    it("the module expresses no capacity test, no V_MAX bound and no ordering comparison", () => {
      // No relational operator of any kind occurs in the checkpoint-4 source, so no
      // threshold, bound or ordering test can be expressed there at all. Equality on
      // the arm discriminator is not a relational comparison.
      expect(strippedModuleSource).to.not.contain("<");
      expect(strippedModuleSource).to.not.contain(">");
      expect(strippedModuleSource).to.not.contain("V_MAX");
      expect(strippedModuleSource).to.not.contain("PSR1_V1_K");
      expect(strippedModuleSource).to.not.contain("0n");
    });

    it("checkpoint 1 is reached at exactly two call sites", () => {
      expect(
        countMatches(strippedModuleSource, /constructSuccessorSchedule\s*\(/g)
      ).to.equal(2);
      expect(
        moduleSpecifiers(strippedModuleSource).filter((s) =>
          s.includes("successor_normalization")
        ).length
      ).to.equal(1);
    });

    it("the module declares no function other than the single door", () => {
      const declared = strippedModuleSource.match(/function (\w+)/g) ?? [];
      expect(declared).to.deep.equal([
        "function normalizeConsumedThenConstructSuccessor",
      ]);
    });
  });

  // ── T-04 — consumed-stage STEP 6 is structurally unreachable ─────────────────

  describe("T-04 consumed-stage MERGE-CAP unreachability", () => {
    // THE CLAIM IS RV-02 §10's CLOSED-FORM ARGUMENT, NOT THIS GRID. On an exactly-K=2
    // consumed input, STEP 2 retention cannot increase cardinality, and STEP 3
    // coalescing and STEP 4 zero elimination can only reduce it; therefore m' <= 2
    // always, and STEP 6's `m' > K = 2` can never hold. The grid below is FINITE
    // POSITIVE EVIDENCE for that argument over the admitted domain — it is not the
    // proof, and it asserts nothing about malformed JavaScript inputs outside the
    // admitted domain, which remain API misuse with no semantic refusal identifier.
    // Checkpoint 1's wider return union is deliberately NOT re-typed away.

    it("no admitted exactly-K=2 consumed input reaches STEP 6", () => {
      const taus = [0n, 999n, 1000n, 1001n, 2000n];
      const deltas = [0n, 1n, 5n];
      let exercised = 0;
      for (const tauA of taus) {
        for (const tauB of taus) {
          for (const deltaA of deltas) {
            for (const deltaB of deltas) {
              const rows: ConsumedRows = [
                [tauA, deltaA],
                [tauB, deltaB],
              ];
              const result = normalizeConsumedThenConstructSuccessor(
                toConsumed(7n, rows),
                toSuccessor(0n, []),
                T
              );
              const label = `(${tauA},${deltaA})(${tauB},${deltaB})`;
              const stage =
                result.outcome === "CONSUMED_STAGE_REFUSED"
                  ? result.consumedStage
                  : result.consumedStage;
              expect(stage.outcome, label).to.not.equal("N_T_STEP6_MERGE_CAP");
              expectStageAgreement(
                stage,
                oracleNormalize(7n, rows, T),
                `T-04 ${label}`
              );
              exercised++;
            }
          }
        }
      }
      // The grid is non-vacuous and covers padding, equal-tau, all-mature and
      // all-future rows.
      expect(exercised).to.equal(225);
    });

    it("the same three-knot shape DOES reach STEP 6 on the successor stage", () => {
      // The complement: STEP 6 is genuinely reachable through the very same
      // checkpoint-1 implementation, so the consumed-stage result above is a property
      // of the exactly-K=2 width and not of a dead code path.
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(5n, CONSUMED_ACTIVE),
        toSuccessor(0n, [
          [2000n, 1n],
          [3000n, 2n],
          [4000n, 3n],
        ]),
        T
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expect(result.successorStage.outcome).to.equal("N_T_STEP6_MERGE_CAP");
    });
  });

  // ── T-05 — successor-stage MERGE-CAP: coalescing precedes capacity ───────────

  describe("T-05 successor-stage capacity after coalescing", () => {
    const passingConsumed = toConsumed(5n, CONSUMED_ACTIVE);

    it("REFUSE: t = 1000, (2000,1) (3000,2) (4000,3) -> N_T_STEP6_MERGE_CAP", () => {
      const result = normalizeConsumedThenConstructSuccessor(
        passingConsumed,
        toSuccessor(0n, [
          [2000n, 1n],
          [3000n, 2n],
          [4000n, 3n],
        ]),
        1000n
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expect(result.successorStage.outcome).to.equal("N_T_STEP6_MERGE_CAP");
    });

    it("ACCEPT near neighbour: (2000,300) (4000,11) (2000,700) -> (0, (2000,1000), (4000,11))", () => {
      // Raw length is 3 on both sides of this pair and they differ in exactly one
      // atom — whether the third contribution shares tau = 2000 — so raw length
      // cannot be the capacity subject. m' is the count of SURVIVING knots.
      const result = normalizeConsumedThenConstructSuccessor(
        passingConsumed,
        toSuccessor(0n, [
          [2000n, 300n],
          [4000n, 11n],
          [2000n, 700n],
        ]),
        1000n
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expectCanonicalStage(
        result.successorStage,
        0n,
        [2000n, 1000n],
        [4000n, 11n],
        "T-05 successor"
      );
    });

    it("a successor MERGE-CAP does not disturb the consumed stage's own result", () => {
      const refused = normalizeConsumedThenConstructSuccessor(
        passingConsumed,
        toSuccessor(0n, [
          [2000n, 1n],
          [3000n, 2n],
          [4000n, 3n],
        ]),
        1000n
      );
      const accepted = normalizeConsumedThenConstructSuccessor(
        passingConsumed,
        toSuccessor(0n, [[3000n, 9n]]),
        1000n
      );
      if (refused.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      if (accepted.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expect(bigintSafe(refused.consumedStage)).to.equal(
        bigintSafe(accepted.consumedStage)
      );
    });
  });

  // ── T-06 — successor contributions reach checkpoint 1 unchanged ──────────────

  describe("T-06 successor contributions are forwarded unchanged", () => {
    it("the array reaching checkpoint 1 is the CALLER'S OWN array, by identity", () => {
      const contributions: readonly SuccessorContribution[] = [
        { tau: 5000n, delta: 1n },
        { tau: 2000n, delta: 2n },
        { tau: 5000n, delta: 3n },
      ];
      const successor: ProposedSuccessorConstruction = {
        g0: 1n,
        contributions,
      };
      const { calls } = observingCheckpoint1(() =>
        normalizeConsumedThenConstructSuccessor(
          toConsumed(5n, CONSUMED_ACTIVE),
          successor,
          T
        )
      );
      expect(calls.length).to.equal(2);
      // Same reference — no copy, no rebuild, no re-wrap.
      expect(calls[1].contributions).to.equal(contributions);
      expect(calls[1].g0).to.equal(1n);
      expect(calls[1].t).to.equal(T);
    });

    it("order, length and elements are identical at the checkpoint-1 boundary", () => {
      // Deliberately UNSORTED and duplicated: if checkpoint 4 sorted, coalesced,
      // filtered, capped, padded, appended or prepended, this row would change shape
      // before it arrived.
      const rows: readonly Row[] = [
        [5000n, 1n],
        [2000n, 2n],
        [5000n, 3n],
        [3000n, 0n],
      ];
      const successor = toSuccessor(1n, rows);
      const { calls } = observingCheckpoint1(() =>
        normalizeConsumedThenConstructSuccessor(
          toConsumed(5n, CONSUMED_ACTIVE),
          successor,
          T
        )
      );
      const arrived = calls[1].contributions;
      expect(arrived.length).to.equal(rows.length);
      for (let i = 0; i < rows.length; i++) {
        expect(arrived[i].tau, `row ${i} tau`).to.equal(rows[i][0]);
        expect(arrived[i].delta, `row ${i} delta`).to.equal(rows[i][1]);
      }
      // And the caller's array is the identical object afterwards.
      expect(successor.contributions).to.equal(arrived);
    });

    it("the consumed stage receives exactly K = 2 slots, forwarded as themselves", () => {
      const consumed = toConsumed(5n, [
        [5000n, 1n],
        [2000n, 2n],
      ]);
      const { calls } = observingCheckpoint1(() =>
        normalizeConsumedThenConstructSuccessor(
          consumed,
          toSuccessor(0n, []),
          T
        )
      );
      const arrived = calls[0].contributions;
      expect(arrived.length).to.equal(2);
      // Descending on arrival: checkpoint 4 did not pre-sort, filter, coalesce, pad,
      // repair or re-timestamp the slots. The slot OBJECTS are the caller's own.
      expect(arrived[0]).to.equal(consumed.slots[0]);
      expect(arrived[1]).to.equal(consumed.slots[1]);
      expect(arrived[0].tau).to.equal(5000n);
      expect(arrived[1].tau).to.equal(2000n);
    });
  });

  // ── T-07 — the partial-consume face ──────────────────────────────────────────

  describe("T-07 partial-consume face", () => {
    it("an active consumed knot with a non-empty contribution list evaluates both stages", () => {
      const testCase: CompositionCase = {
        id: "T-07",
        why: "partial consume",
        consumedG0: 5n,
        consumedRows: [
          [2000n, 7n],
          [4000n, 3n],
        ],
        successorG0: 2n,
        successorRows: [
          [3000n, 4n],
          [6000n, 5n],
        ],
      };
      const result = runCase(testCase);
      expectComposition(
        result,
        expectedConsumedOf(testCase),
        expectedSuccessorOf(testCase),
        "T-07"
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      // Two independently derived schedules, and they are genuinely different objects
      // carrying different values — no stage is a copy of the other.
      expectCanonicalStage(
        result.consumedStage,
        5n,
        [2000n, 7n],
        [4000n, 3n],
        "T-07 consumed"
      );
      expectCanonicalStage(
        result.successorStage,
        2n,
        [3000n, 4n],
        [6000n, 5n],
        "T-07 successor"
      );
      // NO "partial consume" class is assigned: the result says which stages ran and
      // nothing about what kind of consumption this was.
      expect(Object.keys(result).sort()).to.deep.equal([
        "consumedStage",
        "outcome",
        "successorStage",
      ]);
    });
  });

  // ── T-08 — the full-consume face ─────────────────────────────────────────────

  describe("T-08 full-consume face", () => {
    it("contributions = [] with successor.g0 = 0 yields the canonical all-zero schedule", () => {
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(5n, [
          [900n, 3n],
          [1000n, 2n],
        ]),
        toSuccessor(0n, []),
        T
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expectCanonicalStage(
        result.successorStage,
        0n,
        [0n, 0n],
        [0n, 0n],
        "T-08 successor"
      );
      // REPRESENTABLE, NOT CLASSIFIED. ALL_ZERO_INACTIVE (EC-14) is deferred: no
      // class, count, eligibility or zero-face field appears anywhere on the result.
      for (const forbidden of [
        "class",
        "zeroFace",
        "allZero",
        "inactive",
        "nOutPos",
        "n_out_pos",
        "count",
        "eligible",
        "commitEligible",
        "valid",
      ]) {
        expect(result, `result.${forbidden}`).to.not.have.property(forbidden);
        expect(
          result.successorStage,
          `successorStage.${forbidden}`
        ).to.not.have.property(forbidden);
      }
    });

    it("a future-only successor schedule is representable and equally unclassified", () => {
      // g0' = 0 with positive future knots. LIVE_FUTURE_ONLY (EC-13, V05) is deferred.
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(5n, CONSUMED_ACTIVE),
        toSuccessor(0n, [
          [3000n, 4n],
          [6000n, 5n],
        ]),
        T
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expectCanonicalStage(
        result.successorStage,
        0n,
        [3000n, 4n],
        [6000n, 5n],
        "T-08 future-only"
      );
      expect(Object.keys(result.successorStage).sort()).to.deep.equal([
        "g0Prime",
        "outcome",
        "slots",
      ]);
    });

    it("canonical STEP-7 output reproduces the required (0,0) padding shape on both stages", () => {
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(12n, [
          [0n, 0n],
          [0n, 0n],
        ]),
        toSuccessor(12n, []),
        T
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expectCanonicalStage(
        result.consumedStage,
        12n,
        [0n, 0n],
        [0n, 0n],
        "T-08 consumed padding"
      );
      expectCanonicalStage(
        result.successorStage,
        12n,
        [0n, 0n],
        [0n, 0n],
        "T-08 successor padding"
      );
    });
  });

  // ── T-09 — no value crosses the stage boundary ───────────────────────────────

  describe("T-09 no consumed -> successor value flow", () => {
    it("varying the successor changes ONLY successorStage", () => {
      const consumed = toConsumed(5n, CONSUMED_ACTIVE);
      const successors = [
        toSuccessor(1n, [[3000n, 9n]]),
        toSuccessor(77n, [
          [4000n, 1n],
          [4000n, 2n],
        ]),
        toSuccessor(0n, []),
        toSuccessor(0n, [
          [2000n, 1n],
          [3000n, 2n],
          [4000n, 3n],
        ]),
      ];
      const results = successors.map((successor) =>
        normalizeConsumedThenConstructSuccessor(consumed, successor, T)
      );
      const consumedStages = results.map((r) => bigintSafe(r.consumedStage));
      const successorStages = results.map((r) =>
        r.outcome === "BOTH_STAGES_EVALUATED"
          ? bigintSafe(r.successorStage)
          : "ABSENT"
      );
      // The consumed stage is invariant under every successor change ...
      for (const stage of consumedStages)
        expect(stage).to.equal(consumedStages[0]);
      // ... and the successor stage actually varied, so the check is not vacuous.
      expect(new Set(successorStages).size).to.equal(successors.length);
    });

    it("varying the consumed opening changes ONLY consumedStage", () => {
      const successor = toSuccessor(1n, [[3000n, 9n]]);
      const consumeds: readonly ConsumedRows[] = [
        [
          [2000n, 7n],
          [0n, 0n],
        ],
        [
          [4000n, 11n],
          [6000n, 13n],
        ],
        [
          [900n, 3n],
          [1000n, 2n],
        ],
      ];
      const results = consumeds.map((rows) =>
        normalizeConsumedThenConstructSuccessor(
          toConsumed(5n, rows),
          successor,
          T
        )
      );
      const successorStages = results.map((r) =>
        r.outcome === "BOTH_STAGES_EVALUATED"
          ? bigintSafe(r.successorStage)
          : "ABSENT"
      );
      const consumedStages = results.map((r) => bigintSafe(r.consumedStage));
      // The successor stage is invariant under every consumed change ...
      for (const stage of successorStages)
        expect(stage).to.equal(successorStages[0]);
      expect(successorStages[0]).to.not.equal("ABSENT");
      // ... and the consumed stage actually varied.
      expect(new Set(consumedStages).size).to.equal(consumeds.length);
    });

    it("the successor stage's arguments contain no consumed value", () => {
      // Read at the real boundary: the STAGE-3 call carries the caller's own g0 and
      // the caller's own array, and neither the consumed g0 nor the consumed stage's
      // g0' nor any consumed slot appears among them.
      const consumed = toConsumed(5n, [
        [2000n, 7n],
        [4000n, 3n],
      ]);
      const successor = toSuccessor(1n, [[3000n, 9n]]);
      const { value, calls } = observingCheckpoint1(() =>
        normalizeConsumedThenConstructSuccessor(consumed, successor, T)
      );
      if (value.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expect(calls[1].g0).to.equal(successor.g0);
      expect(calls[1].contributions).to.equal(successor.contributions);
      const consumedValues = new Set([
        consumed.g0.toString(),
        value.consumedStage.g0Prime.toString(),
        consumed.slots[0].tau.toString(),
        consumed.slots[0].delta.toString(),
        consumed.slots[1].tau.toString(),
        consumed.slots[1].delta.toString(),
      ]);
      // 5, 7, 3, 2000, 4000 are all absent from the successor call's arguments.
      expect(consumedValues.has(calls[1].g0.toString())).to.equal(false);
      for (const contribution of calls[1].contributions) {
        expect(consumedValues.has(contribution.tau.toString())).to.equal(false);
        expect(consumedValues.has(contribution.delta.toString())).to.equal(
          false
        );
      }
    });
  });

  // ── T-10 — the canonical consumed schedule is a fixed point ──────────────────

  describe("T-10 consumed-stage fixed point (E08-2)", () => {
    it("re-presenting the canonical consumedStage at the same t reproduces it exactly", () => {
      const rows: readonly ConsumedRows[] = [
        [
          [2000n, 7n],
          [0n, 0n],
        ],
        [
          [5000n, 1n],
          [2000n, 2n],
        ],
        [
          [2000n, 3n],
          [2000n, 4n],
        ],
        [
          [900n, 3n],
          [1000n, 2n],
        ],
      ];
      for (const consumedRows of rows) {
        const first = normalizeConsumedThenConstructSuccessor(
          toConsumed(5n, consumedRows),
          toSuccessor(0n, []),
          T
        );
        if (first.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
        const schedule = first.consumedStage;
        // Feed the canonical schedule back in as a consumed opening: g0' plus its own
        // two slots. The EXPECTATION is derived independently by the oracle, not by
        // the producer.
        const reReadRows: ConsumedRows = [
          [schedule.slots[0].tau, schedule.slots[0].delta],
          [schedule.slots[1].tau, schedule.slots[1].delta],
        ];
        const second = normalizeConsumedThenConstructSuccessor(
          toConsumed(schedule.g0Prime, reReadRows),
          toSuccessor(0n, []),
          T
        );
        if (second.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
        expectStageAgreement(
          second.consumedStage,
          oracleNormalize(schedule.g0Prime, reReadRows, T),
          "T-10 independent"
        );
        // And it is the same schedule it started from.
        expect(bigintSafe(second.consumedStage)).to.equal(bigintSafe(schedule));
      }
    });
  });

  // ── T-11 — determinism and freshness ─────────────────────────────────────────

  describe("T-11 determinism and fresh results", () => {
    it("repeated calls on the SAME input objects are deep-equal", () => {
      for (const testCase of CORPUS) {
        const consumed = toConsumed(testCase.consumedG0, testCase.consumedRows);
        const successor = toSuccessor(
          testCase.successorG0,
          testCase.successorRows
        );
        const first = normalizeConsumedThenConstructSuccessor(
          consumed,
          successor,
          T
        );
        const second = normalizeConsumedThenConstructSuccessor(
          consumed,
          successor,
          T
        );
        expect(bigintSafe(second), `${testCase.id}`).to.equal(
          bigintSafe(first)
        );
        // Freshly constructed each time — never a shared or cached object.
        expect(second, `${testCase.id} result identity`).to.not.equal(first);
        expect(
          second.consumedStage,
          `${testCase.id} stage identity`
        ).to.not.equal(first.consumedStage);
      }
    });

    it("calls on FRESHLY CONSTRUCTED equivalent inputs are deep-equal", () => {
      for (const testCase of CORPUS) {
        const first = runCase(testCase);
        const second = runCase(testCase);
        expect(bigintSafe(second), `${testCase.id}`).to.equal(
          bigintSafe(first)
        );
        expect(second, `${testCase.id} result identity`).to.not.equal(first);
      }
    });
  });

  // ── T-12 — no caller mutation ────────────────────────────────────────────────

  describe("T-12 the caller's objects are never mutated", () => {
    it("deep-frozen inputs are accepted and come back unchanged", () => {
      const slotA = Object.freeze({ tau: 5000n, delta: 1n });
      const slotB = Object.freeze({ tau: 2000n, delta: 2n });
      const slots = Object.freeze([slotA, slotB]) as readonly [
        ConsumedKnotSlot,
        ConsumedKnotSlot
      ];
      const consumed: ConsumedOpeningK2 = Object.freeze({ g0: 5n, slots });
      const contributionRows = [
        Object.freeze({ tau: 4000n, delta: 300n }),
        Object.freeze({ tau: 4000n, delta: 700n }),
        Object.freeze({ tau: 900n, delta: 1n }),
      ];
      const contributions = Object.freeze(contributionRows);
      const successor: ProposedSuccessorConstruction = Object.freeze({
        g0: 1n,
        contributions,
      });

      const result = normalizeConsumedThenConstructSuccessor(
        consumed,
        successor,
        T
      );
      expect(result.outcome).to.equal("BOTH_STAGES_EVALUATED");

      // Consumed side untouched, in DECLARED order — not sorted in place.
      expect(consumed.slots.length).to.equal(2);
      expect(consumed.slots[0]).to.equal(slotA);
      expect(consumed.slots[1]).to.equal(slotB);
      expect(consumed.slots[0].tau).to.equal(5000n);
      expect(consumed.slots[1].tau).to.equal(2000n);
      // Successor side untouched: same array, same length, same order, same deltas —
      // no coalescing, no zero drop, no sort was applied to the caller's data.
      expect(successor.contributions).to.equal(contributions);
      expect(contributions.length).to.equal(3);
      expect(contributions[0].delta).to.equal(300n);
      expect(contributions[1].delta).to.equal(700n);
      expect(contributions[2].tau).to.equal(900n);
    });
  });

  // ── T-13 — no hidden module state ────────────────────────────────────────────

  describe("T-13 no hidden module state", () => {
    it("interleaved distinct calls equal the same calls made in isolation", () => {
      const isolated = CORPUS.map((testCase) => bigintSafe(runCase(testCase)));
      // Interleave: forwards, then backwards, then forwards again, so any counter,
      // cache, memo or lazy initializer would have to survive a changed call order.
      const forwards = CORPUS.map((testCase) => bigintSafe(runCase(testCase)));
      const backwards = CORPUS.slice()
        .reverse()
        .map((testCase) => bigintSafe(runCase(testCase)))
        .reverse();
      const again = CORPUS.map((testCase) => bigintSafe(runCase(testCase)));
      for (let i = 0; i < CORPUS.length; i++) {
        expect(forwards[i], `${CORPUS[i].id} forwards`).to.equal(isolated[i]);
        expect(backwards[i], `${CORPUS[i].id} backwards`).to.equal(isolated[i]);
        expect(again[i], `${CORPUS[i].id} again`).to.equal(isolated[i]);
      }
    });
  });

  // ── T-14 — the public surface and the neutrality of the carriers ─────────────

  describe("T-14 surface and DATA_PREDICATES_ONLY", () => {
    it("exactly one runtime export, and it is the single semantic door", () => {
      expect(Object.keys(consumedSuccessorModule)).to.deep.equal([
        "normalizeConsumedThenConstructSuccessor",
      ]);
      expect(typeof normalizeConsumedThenConstructSuccessor).to.equal(
        "function"
      );
    });

    it("exactly three exported interfaces and one exported type alias", () => {
      const exportedFunctions =
        strippedModuleSource.match(/export function (\w+)/g) ?? [];
      const exportedInterfaces =
        strippedModuleSource.match(/export interface (\w+)/g) ?? [];
      const exportedTypes =
        strippedModuleSource.match(/export type (\w+)/g) ?? [];
      expect(exportedFunctions).to.deep.equal([
        "export function normalizeConsumedThenConstructSuccessor",
      ]);
      expect(exportedInterfaces).to.deep.equal([
        "export interface ConsumedKnotSlot",
        "export interface ConsumedOpeningK2",
        "export interface ProposedSuccessorConstruction",
      ]);
      expect(exportedTypes).to.deep.equal([
        "export type ConsumedSuccessorStageResult",
      ]);
      expect(strippedModuleSource).to.not.match(/\bexport\s+const\b/);
    });

    it("checkpoint 1's door and numerals are used, never re-exported", () => {
      const surface = Object.keys(consumedSuccessorModule);
      expect(surface).to.not.contain("constructSuccessorSchedule");
      expect(surface).to.not.contain("PSR1_V1_V_MAX");
      expect(surface).to.not.contain("PSR1_V1_K");
      expect(strippedModuleSource).to.not.match(/\bexport\s+\{/);
      expect(strippedModuleSource).to.not.match(/\bexport\s+\*/);
    });

    it("no brand, Symbol, WeakSet, registry, capability or provenance token exists", () => {
      for (const forbidden of [
        "Symbol",
        "WeakSet",
        "WeakMap",
        "Registry",
        "registry",
        "capability",
        "Capability",
        "brand",
        "Brand",
        "__proto__",
        "defineProperty",
        "Verified",
        "Authenticated",
        "Proven",
        "ValidOpening",
        "evidence",
        "token",
      ]) {
        expect(
          strippedModuleSource,
          `module source contains ${forbidden}`
        ).to.not.contain(forbidden);
      }
    });

    it("every input and output field is a plain bigint or a plain object", () => {
      const consumed = toConsumed(5n, CONSUMED_ACTIVE);
      const successor = toSuccessor(1n, [[3000n, 9n]]);
      expect(Object.keys(consumed).sort()).to.deep.equal(["g0", "slots"]);
      expect(Object.keys(consumed.slots[0]).sort()).to.deep.equal([
        "delta",
        "tau",
      ]);
      expect(Object.keys(successor).sort()).to.deep.equal([
        "contributions",
        "g0",
      ]);
      const result = normalizeConsumedThenConstructSuccessor(
        consumed,
        successor,
        T
      );
      if (result.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expect(typeof result.outcome).to.equal("string");
      expect(typeof result.consumedStage.g0Prime).to.equal("bigint");
      expect(typeof result.consumedStage.slots[0].tau).to.equal("bigint");
      // No Symbol-keyed property is smuggled onto any result object.
      expect(Object.getOwnPropertySymbols(result).length).to.equal(0);
      expect(
        Object.getOwnPropertySymbols(result.consumedStage).length
      ).to.equal(0);
      expect(
        Object.getOwnPropertySymbols(result.successorStage).length
      ).to.equal(0);
    });

    it("no `t` authentication and no provenance validation is performed", () => {
      // `t` is the inert bigint value already positioned by the pipeline. Two
      // different values of t simply produce two different maturity partitions; no
      // value of t is refused, admitted, registered or checked as a credential.
      const consumed = toConsumed(5n, [
        [2000n, 7n],
        [0n, 0n],
      ]);
      const successor = toSuccessor(0n, []);
      const early = normalizeConsumedThenConstructSuccessor(
        consumed,
        successor,
        1000n
      );
      const late = normalizeConsumedThenConstructSuccessor(
        consumed,
        successor,
        3000n
      );
      if (early.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      if (late.outcome !== "BOTH_STAGES_EVALUATED") throw new Error("arm");
      expectCanonicalStage(
        early.consumedStage,
        5n,
        [2000n, 7n],
        [0n, 0n],
        "T-14 t=1000"
      );
      expectCanonicalStage(
        late.consumedStage,
        12n,
        [0n, 0n],
        [0n, 0n],
        "T-14 t=3000"
      );
    });
  });

  // ── T-15 — checkpoints 2 and 3 are absent ────────────────────────────────────

  describe("T-15 checkpoint 2 and checkpoint 3 are neither imported nor called", () => {
    it("the module imports checkpoint 1 only", () => {
      const specifiers = moduleSpecifiers(strippedModuleSource);
      expect(specifiers).to.deep.equal(["./successor_normalization"]);
      expect(specifiers).to.not.contain("./clause_validity");
      expect(specifiers).to.not.contain("./leaf_commitment");
      expect(specifiers).to.not.contain("./hfold");
      expect(specifiers).to.not.contain("./hfold_params");
    });

    it("no checkpoint 2 or checkpoint 3 callable is named anywhere in the module", () => {
      for (const forbidden of [
        "evaluateCandidateClauseValidity",
        "computeLeafCommitment",
        "clause_validity",
        "leaf_commitment",
        "hFold",
        "hfold",
        "Poseidon",
        "poseidon",
      ]) {
        expect(
          strippedModuleSource,
          `module source names ${forbidden}`
        ).to.not.contain(forbidden);
      }
    });

    it("this suite does not import checkpoint 2 or checkpoint 3 either", () => {
      const own = moduleSpecifiers(strippedSuiteSource);
      expect(own).to.not.contain("./reference/psr1_v1/clause_validity");
      expect(own).to.not.contain("./reference/psr1_v1/leaf_commitment");
      expect(own).to.not.contain("./reference/psr1_v1/hfold");
      expect(own).to.not.contain("circomlibjs");
    });

    it("no clause verdict and no commitment appears on any result", () => {
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(5n, CONSUMED_ACTIVE),
        toSuccessor(1n, [[3000n, 9n]]),
        T
      );
      for (const forbidden of [
        "clauses",
        "failedClauses",
        "C1",
        "C6",
        "m",
        "leafCommitment",
        "gscriptCommitment",
        "nf",
        "NF",
        "nullifier",
      ]) {
        expect(result, `result.${forbidden}`).to.not.have.property(forbidden);
      }
      expect(Object.keys(result).sort()).to.deep.equal([
        "consumedStage",
        "outcome",
        "successorStage",
      ]);
    });
  });

  // ── T-16 — transit confers no status ─────────────────────────────────────────

  describe("T-16 non-upgrade: transiting checkpoint 4 confers nothing", () => {
    it("an opening that would fail C1-C6 transits and gains no validity field", () => {
      // A NON-CANONICAL consumed face by construction, stated here without calling
      // checkpoint 2: a zero slot precedes a positive slot, so the derived leading run
      // m = 0 while slot 2 carries delta > 0 — exactly the shape C1/C3 exist to
      // reject. Checkpoint 4 gates nothing of the kind, so it transits normally.
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(5n, [
          [0n, 0n],
          [2000n, 5n],
        ]),
        toSuccessor(1n, [[3000n, 9n]]),
        T
      );
      expect(result.outcome).to.equal("BOTH_STAGES_EVALUATED");
      for (const forbidden of [
        "valid",
        "isValid",
        "eligible",
        "commitEligible",
        "openingVerified",
        "authenticated",
        "proven",
        "publishable",
        "insertable",
      ]) {
        expect(result, `result.${forbidden}`).to.not.have.property(forbidden);
      }
      expect(Object.keys(result).sort()).to.deep.equal([
        "consumedStage",
        "outcome",
        "successorStage",
      ]);
    });

    it("an opening whose E01 atoms would fail canonicality transits identically", () => {
      // The E01 gate's subjects — the 32-byte decode, the u64 range discipline, `own`
      // in the image of Pub (OP-05) and the `D` enumeration (OP-03) — are not inputs
      // to checkpoint 4 at all. An opening whose `dom` lay outside D_V1 = {1} and
      // whose `own` lay outside the image of Pub is therefore INDISTINGUISHABLE here
      // from one whose atoms are canonical: checkpoint 4 has no premise to fail on,
      // and manufactures no status by transiting.
      const rows: ConsumedRows = [
        [2000n, 7n],
        [0n, 0n],
      ];
      const result = normalizeConsumedThenConstructSuccessor(
        toConsumed(5n, rows),
        toSuccessor(1n, [[3000n, 9n]]),
        T
      );
      expectStageAgreement(
        result.consumedStage,
        oracleNormalize(5n, rows, T),
        "T-16 E01"
      );
      for (const forbidden of ["e01", "E01", "own", "dom", "r", "nk"]) {
        expect(result, `result.${forbidden}`).to.not.have.property(forbidden);
      }
      // COMPUTE != ELIGIBILITY: nothing on this result may be read as COMMIT
      // authority, and the module says so in its own text.
      expect(strippedModuleSource).to.not.contain("COMMIT_ELIGIBLE");
    });
  });

  // ── T-17 — no parent B03 blocker is overclaimed ──────────────────────────────

  describe("T-17 parent B03 blocker accounting", () => {
    it("this suite records NOT_APPLICABLE_TO_CHECKPOINT_4", () => {
      expect(strippedSuiteSource.length).to.be.greaterThan(0);
      const raw = fs.readFileSync(SUITE_PATH, "utf8");
      expect(raw).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_4");
    });

    it("the README records NOT_APPLICABLE_TO_CHECKPOINT_4 for checkpoint 4", () => {
      expect(readmeText).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_4");
      // Line-normalized: the prose is hard-wrapped, so the sentence spans a newline.
      const flowed = readmeText.replace(/\s+/g, " ");
      expect(flowed).to.contain("no parent B03 blocker is closed by it");
      expect(flowed).to.contain(
        "executable EB-2 order/gating boundary".replace(/\s+/g, " ")
      );
    });

    it("the README never claims a B03 blocker is closed", () => {
      // Every occurrence of the closure label in the README is a NEGATED one. A bare
      // claim of closure would fail this.
      const occurrences = readmeText.split("CLOSED_FOR_B03").length - 1;
      expect(occurrences).to.be.greaterThan(0);
      const negated = (readmeText.match(/never `CLOSED_FOR_B03`/g) ?? [])
        .length;
      expect(negated).to.equal(occurrences);
    });
  });
});
