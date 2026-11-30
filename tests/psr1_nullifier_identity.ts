// PSR-1 Lite V1 — Batch 3 CHECKPOINT 5: the STAGE-1 nullifier identity kernel.
//
// SCOPE. This suite exercises the frozen derivation `NF = H_FOLD(CS-03, nk, C)`
// through the single calculator door and nothing else. There is no normalization
// to test here, no C1-C6 validity, no E01 encoding gate, no COMMIT eligibility,
// no keyspace state, no marker, no single-use enforcement, no active-nullifier
// ordering, no membership, no tree insertion, no transition flow, no proof and
// no on-chain behaviour. It is a decision basis, not the final B03 corpus, and
// it closes no parent B03 blocker: NOT_APPLICABLE_TO_CHECKPOINT_5. No fixture is
// created and none is modified.
//
// IDENTITY IS NOT STATE. The value under test is the protocol-wide PSR nullifier
// IDENTITY — one canonical, program-scoped, shard-independent BN254 Fr (EC-21).
// That is asserted here at full strength. Every question about MUTABLE KEYSPACE
// STATE — unused, spent, unique in state, marker created, single use enforced,
// writer authorized — is a different question this checkpoint does not answer,
// and the tests below assert its ABSENCE rather than any weakened form of it.
//
// THE ORACLE IS MATERIALLY INDEPENDENT, AND THERE IS EXACTLY ONE OF IT.
//
//   THE CP5 ORACLE — circomlibjs 0.1.7, in process. It is PRODUCER 2 of the
//   accepted B02 independence architecture: an independently written Poseidon
//   whose ARK and MDS tables are STORED IN THE PACKAGE, not regenerated from the
//   pinned Grain generator that `hfold.ts` uses. It is driven here exactly as
//   `tests/psr1_hfold_profile.ts`, `tests/psr1_hfold_rust_parity.ts` and
//   `tests/psr1_leaf_commitment.ts` already drive it, and — decisively — THE
//   COMPOSITION IS FORMULATED BY THIS SUITE ITSELF, from the LITERAL numeral 11:
//
//       oracleFold(tag, children) = F.toObject(poseidon([tag, ...children]))
//       expectedNf                = oracleFold(11n, [nk, C])   // 3 inputs -> t = 4
//
//   The PRIMITIVE and the COMPOSITION are therefore both formulated independently
//   of checkpoint 5. The oracle NEVER calls `deriveNullifierIdentity` and NEVER
//   calls the shared fold to obtain an expected value; this suite does not import
//   the shared fold at all. The module reads the numeral from the merged D1
//   registry while this suite writes it literally, so a wrong-numeral regression
//   is CAUGHT rather than shared. IT IS ALSO NOT A SECOND LOCAL H_FOLD: nothing
//   here reimplements rounds, constants, an MDS matrix or a permutation.
//
//   NOT AN ORACLE — the committed B01 corpus,
//   `tests/fixtures/psr1/v1/hfold_vectors.json`. Its `expected` fields are
//   emitted by `vector_emitter.ts` THROUGH THE SAME shared fold checkpoint 5
//   reuses, so it is NOT an independent CP5 producer and is never described as
//   one here. T-05 uses it as a PRE-CP5 PRIMITIVE DRIFT ANCHOR only.
//
// CHECKPOINT 1 AND CHECKPOINT 3 ARE SUBJECT PRODUCERS, NEVER AUTHORITY.
//   T-07 needs a real `N_t` image and two real leaf commitments to exhibit the
//   frozen STAGE-1-before-STAGE-2 order; T-08 needs one leaf commitment folded
//   from a hand-derived row. Checkpoint 1 and checkpoint 3 build those SUBJECTS.
//   Neither supplies an expected NF, neither is consulted as a verdict, and
//   neither is a CP5 production dependency. Every expected value in this file
//   comes from circomlibjs at the literal numeral 11.
//
// CHECKPOINT 2 IS NOT USED AT ALL — not by the module, not by this suite.
//   T-08 shows that a pure NF derivation confers no C1-C6 validity. It does so
//   with ONE suite-owned hand-derived row whose failure is decidable by reading
//   it: `dom = 7n` against the frozen singleton `D_V1 = { 1 }` makes C6 false by
//   EXACT FINITE-SET MEMBERSHIP, so the C1-C6 conjunction is false. No verdict is
//   consulted, `evaluateCandidateClauseValidity` is never imported or called, and
//   NO SECOND C1-C6 EVALUATOR IS WRITTEN HERE. T-13 proves that absence from the
//   import set rather than from a substring, so the check cannot defeat itself.

import * as fs from "fs";
import { expect } from "chai";
import * as nullifierIdentityModule from "./reference/psr1_v1/nullifier_identity";
import {
  NullifierIdentityPreimage,
  deriveNullifierIdentity,
} from "./reference/psr1_v1/nullifier_identity";
import { constructSuccessorSchedule } from "./reference/psr1_v1/successor_normalization";
import { computeLeafCommitment } from "./reference/psr1_v1/leaf_commitment";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { buildPoseidon } = require("circomlibjs");

const MODULE_PATH = "tests/reference/psr1_v1/nullifier_identity.ts";
const SUITE_PATH = "tests/psr1_nullifier_identity.ts";
const README_PATH = "tests/reference/psr1_v1/README.md";
const VECTORS_PATH = "tests/fixtures/psr1/v1/hfold_vectors.json";

/** BN254 Fr. Written out here independently of the module and the primitive. */
const ORACLE_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/**
 * CS-03, written LITERALLY. The module imports the numeral from the D1 registry;
 * this suite never does. Agreement is therefore evidence, not a shared read.
 */
const ORACLE_TAG_NF = 11n;

/** The three other role numerals used only as domain-separation probes. */
const ORACLE_TAG_GLOBAL_NULLIFIER_ADAPTER = 1n; // TAG_NULLIFIER, GLOBAL_NULLIFIER_V1
const ORACLE_TAG_GSCRIPT = 9n; // CS-01
const ORACLE_TAG_LEAF = 10n; // CS-02

/** CS-06, the slot pad numeral. RECORDED here, never given a special case. */
const ORACLE_SLOT_PAD_NULLIFIER = 14n;

/** The frozen shape of the CP5 fold, written out independently. */
const NF_CHILD_COUNT = 2;
const NF_EXTERNAL_INPUTS = 3;
const NF_STATE_WIDTH = 4;

/** The deliberate NEGATIVE fold variants. None may appear in the CP5 module. */
const HFOLD_VARIANT_NAMES: readonly string[] = [
  "hFoldAtWidth",
  "hFoldWithTagAt",
  "hFoldWithCapacity",
  "hFoldSqueeze",
  "hFoldIterative",
  "hFoldUnderTransposedMds",
  "hFoldUnderNonZeroCapacity",
];

// ── Rows: pinned (nk, C) pairs, owned by this suite ────────────────────────────
//
// A FLAT TUPLE carrier, deliberately different from the door's named record, so
// agreement is a different formulation of the same frozen order rather than a
// shared transcription.

type NfRow = readonly [bigint, bigint]; // [nk, C]

const ROW_SMALL: NfRow = [1n, 2n];
const ROW_ZERO: NfRow = [0n, 0n];
const ROW_ZERO_NK: NfRow = [0n, 7n];
const ROW_ZERO_C: NfRow = [7n, 0n];
const ROW_ONE: NfRow = [1n, 1n];
const ROW_MAX: NfRow = [ORACLE_R - 1n, ORACLE_R - 1n];
const ROW_MIXED_MAX: NfRow = [ORACLE_R - 1n, 1n];
const ROW_TYPICAL: NfRow = [
  12345678901234567890n,
  9876543210987654321098765432109876543210n,
];

const ALL_ROWS: readonly { readonly id: string; readonly row: NfRow }[] = [
  { id: "small [1,2]", row: ROW_SMALL },
  { id: "both zero", row: ROW_ZERO },
  { id: "zero nk", row: ROW_ZERO_NK },
  { id: "zero C", row: ROW_ZERO_C },
  { id: "both one", row: ROW_ONE },
  { id: "both r-1", row: ROW_MAX },
  { id: "r-1 and 1", row: ROW_MIXED_MAX },
  { id: "typical", row: ROW_TYPICAL },
];

function toPreimage(row: NfRow): NullifierIdentityPreimage {
  return { nk: row[0], leafCommitment: row[1] };
}

function hex32(x: bigint): string {
  return x.toString(16).padStart(64, "0");
}

// ── THE CP5 ORACLE ────────────────────────────────────────────────────────────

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
 * The one CP5 node, with its frozen shape asserted rather than assumed: two
 * children, three external inputs including the tag, and therefore
 * `t = children + 2 = 4`.
 */
function oracleNf(nk: bigint, c: bigint): bigint {
  const children = [nk, c];
  expect(children.length, "NF child count").to.equal(NF_CHILD_COUNT);
  expect(children.length + 1, "NF external inputs incl. tag").to.equal(
    NF_EXTERNAL_INPUTS
  );
  expect(children.length + 2, "NF state width t").to.equal(NF_STATE_WIDTH);
  return oracleFold(ORACLE_TAG_NF, children);
}

// ── Bounded source inspection ─────────────────────────────────────────────────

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

// ── T-08's ONE hand-derived row, owned by this suite ──────────────────────────
//
// WHY IT FAILS C1-C6, BY INSPECTION AND WITHOUT AN EVALUATOR:
//   C6 is `dom in D_V1`, and D_V1 = { 1 } is a frozen SINGLETON tested by EXACT
//   FINITE-SET MEMBERSHIP (EC-05/06, OP-03 CLOSED). This row supplies dom = 7n.
//   7 is not 1, so C6 is FALSE, so the C1-C6 conjunction is FALSE.
//
// That is the whole derivation: one literal is not another. No arithmetic, no
// schedule walk, no clause engine, and NO SECOND EVALUATOR.
//
// The row is further chosen so that ONLY C6 fails, which is what makes it a
// genuine alone-fail witness. With m = 1 (the single leading delta > 0):
//   C1 holds — delta_1 = 3 > 0, and no delta > 0 sits at a tau = 0 slot;
//   C2 holds — t = 1 < tau_1 = 5 <= T_SCHED_MAX;
//   C3 holds — slot 2 is exactly (0, 0);
//   C4 holds — tau_1 = 5 > t = 1, so no active knot is mature;
//   C5 holds — 0 <= g0 = 10, and v = 10 + 3 = 13 <= V_MAX = 2^64 - 1.
// Those five facts are DOCUMENTED SHAPE, not a re-derivation this file performs.
//
// C6 is used deliberately: it is one of the four clauses admitting a genuine
// alone-fail witness. C1 and C4 admit none — C2 implies C4, and C1's reachable
// disjunct forces a C2/C4 or C3 co-failure — so a "C1 alone fails" row could not
// be written honestly, and none is claimed.

/** D_V1 = { 1 }, the frozen singleton, written out independently. */
const ORACLE_D_V1_SOLE_MEMBER = 1n;

const HAND_DERIVED_C6_FAILING_ROW = {
  g0: 10n, // A0
  tau1: 5n, // A1
  delta1: 3n, // A2
  tau2: 0n, // A3
  delta2: 0n, // A4
  own: 1n, // A5
  dom: 7n, // A6  <- 7 is not in D_V1 = { 1 }: C6 is FALSE
  r: 1n, // A7
  nk: 3n, // A8
  t: 1n, // slot context, not a leaf atom
} as const;

describe("PSR-1 Lite V1 — B03 checkpoint 5: STAGE-1 nullifier identity", function () {
  this.timeout(120000);

  let strippedModuleSource = "";
  let strippedSuiteSource = "";
  let readmeText = "";
  let committedVectors: any;

  before(async () => {
    poseidon = await buildPoseidon();
    F = poseidon.F;
    strippedModuleSource = stripComments(fs.readFileSync(MODULE_PATH, "utf8"));
    strippedSuiteSource = stripComments(fs.readFileSync(SUITE_PATH, "utf8"));
    readmeText = fs.readFileSync(README_PATH, "utf8");
    committedVectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
  });

  describe("oracle footing", () => {
    it("the independently written modulus matches circomlibjs' field", () => {
      expect(F.toObject(F.e(-1)) + 1n).to.equal(ORACLE_R);
    });

    it("the oracle never routes through the producer or the shared fold", () => {
      const specifiers = uniqueSorted(moduleSpecifiers(strippedSuiteSource));
      expect(specifiers).to.not.contain("./reference/psr1_v1/hfold");
      expect(specifiers).to.not.contain("./reference/psr1_v1/hfold_params");
    });
  });

  // ── T-01 — the exact frozen formula ─────────────────────────────────────────

  describe("T-01 NF = H_FOLD(CS-03, nk, C) over pinned pairs", () => {
    it("every pinned pair matches the independent oracle", () => {
      for (const { id, row } of ALL_ROWS) {
        const actual = deriveNullifierIdentity(toPreimage(row));
        expect(hex32(actual), `NF for ${id}`).to.equal(
          hex32(oracleNf(row[0], row[1]))
        );
      }
    });

    it("the boundary values 0, 1 and r-1 are admitted and hash", () => {
      for (const boundary of [0n, 1n, ORACLE_R - 1n]) {
        const asNk = deriveNullifierIdentity({
          nk: boundary,
          leafCommitment: 5n,
        });
        const asC = deriveNullifierIdentity({
          nk: 5n,
          leafCommitment: boundary,
        });
        expect(hex32(asNk), `boundary nk ${boundary}`).to.equal(
          hex32(oracleNf(boundary, 5n))
        );
        expect(hex32(asC), `boundary C ${boundary}`).to.equal(
          hex32(oracleNf(5n, boundary))
        );
      }
    });

    it("every result is one canonical Fr in [0, r)", () => {
      for (const { id, row } of ALL_ROWS) {
        const actual = deriveNullifierIdentity(toPreimage(row));
        expect(typeof actual, `type for ${id}`).to.equal("bigint");
        expect(actual >= 0n, `lower bound for ${id}`).to.equal(true);
        expect(actual < ORACLE_R, `upper bound for ${id}`).to.equal(true);
      }
    });
  });

  // ── T-02 — arity and width ──────────────────────────────────────────────────

  describe("T-02 arity 3 external inputs, state width t = 4", () => {
    it("the frozen shape is two children, three external inputs, t = 4", () => {
      expect(NF_CHILD_COUNT).to.equal(2);
      expect(NF_CHILD_COUNT + 1).to.equal(NF_EXTERNAL_INPUTS);
      expect(NF_CHILD_COUNT + 2).to.equal(NF_STATE_WIDTH);
      expect(NF_STATE_WIDTH).to.equal(4);
    });

    it("the committed B01 row for CS-03 is at t = 4 with rp = 56", () => {
      const row = committedVectors.positive.find(
        (v: any) => v.id === "P-01/t4"
      );
      expect(row, "committed row P-01/t4").to.not.equal(undefined);
      expect(row.t, "P-01/t4 width").to.equal(4);
      expect(row.rp, "P-01/t4 partial rounds").to.equal(56);
      expect(row.roleTag, "P-01/t4 role tag").to.equal("11");
      expect(row.externalInputs.length, "P-01/t4 external inputs").to.equal(3);
    });

    it("no widened, squeezed, iterative or transposed variant is named", () => {
      for (const variant of HFOLD_VARIANT_NAMES) {
        expect(strippedModuleSource, variant).to.not.contain(variant);
      }
    });

    it("a three-external-input fold is not a four-external-input fold", () => {
      // Width is load-bearing: the same children at a wider arity is a different
      // value, so a silently padded call could not pass T-01.
      const widened = oracleFold(ORACLE_TAG_NF, [
        ROW_SMALL[0],
        ROW_SMALL[1],
        0n,
      ]);
      expect(hex32(widened)).to.not.equal(
        hex32(deriveNullifierIdentity(toPreimage(ROW_SMALL)))
      );
    });
  });

  // ── T-03 — the registry numeral is the one that is consumed ─────────────────

  describe("T-03 the door consumes the registry numeral CS-03 = 11", () => {
    it("the module imports the tag and never transcribes a literal 11", () => {
      expect(strippedModuleSource).to.contain("TAG_PSR1_V1_NULLIFIER_DERIVE");
      expect(strippedModuleSource).to.not.match(/\b11n\b/);
    });

    it("the door's value equals the oracle driven at the literal 11n", () => {
      // The module reads the numeral from the registry; this suite writes it out.
      // A wrong-numeral regression is therefore caught rather than shared.
      const actual = deriveNullifierIdentity(toPreimage(ROW_TYPICAL));
      expect(hex32(actual)).to.equal(
        hex32(oracleFold(11n, [ROW_TYPICAL[0], ROW_TYPICAL[1]]))
      );
    });
  });

  // ── T-04 — domain separation ────────────────────────────────────────────────

  describe("T-04 CS-03 separates NF from the other role numerals", () => {
    it("NF differs from the same children under tags 1, 9 and 10", () => {
      // CS-03's registry role is literally "PSR nullifier derivation; separates it
      // from GLOBAL_NULLIFIER_V1 (TAG_NULLIFIER)". Tag 1 IS that distinct adapter.
      const [nk, c] = ROW_TYPICAL;
      const nf = deriveNullifierIdentity(toPreimage(ROW_TYPICAL));
      const probes: readonly [string, bigint][] = [
        [
          "TAG_NULLIFIER = 1 (GLOBAL_NULLIFIER_V1)",
          ORACLE_TAG_GLOBAL_NULLIFIER_ADAPTER,
        ],
        ["CS-01 = 9", ORACLE_TAG_GSCRIPT],
        ["CS-02 = 10", ORACLE_TAG_LEAF],
      ];
      for (const [label, tag] of probes) {
        expect(
          hex32(nf),
          `NF must differ from a fold under ${label}`
        ).to.not.equal(hex32(oracleFold(tag, [nk, c])));
      }
    });

    it("the adapter object GLOBAL_NULLIFIER_V1 is not named by the module", () => {
      expect(strippedModuleSource).to.not.contain("GLOBAL_NULLIFIER_V1");
      expect(strippedModuleSource).to.not.contain("TAG_NULLIFIER");
    });
  });

  // ── T-05 — PRE-CP5 PRIMITIVE DRIFT ANCHOR (NOT an oracle) ───────────────────

  describe("T-05 PRE-CP5 PRIMITIVE DRIFT ANCHOR (NOT an oracle)", () => {
    it("the committed P-01/t4 digest still reproduces through the door", () => {
      // NOT INDEPENDENT EVIDENCE. This row's `expected` was emitted through the
      // same shared fold checkpoint 5 reuses, so agreement detects drift in the
      // primitive BENEATH the calculator and nothing more. T-01/T-03 are the oracle.
      //
      // The row is hFold(11, [1, 2]) — which is exactly NF at nk = 1, C = 2.
      const row = committedVectors.positive.find(
        (v: any) => v.id === "P-01/t4"
      );
      expect(row.roleTagName, "P-01/t4 role").to.equal("CS-03");
      expect(row.externalInputs[1]).to.equal(hex32(1n));
      expect(row.externalInputs[2]).to.equal(hex32(2n));
      const actual = deriveNullifierIdentity({ nk: 1n, leafCommitment: 2n });
      expect(hex32(actual)).to.equal(row.expected);
    });
  });

  // ── T-06 — argument-position sensitivity ────────────────────────────────────

  describe("T-06 the child order is nk THEN C, and it is load-bearing", () => {
    it("for nk != C, NF(nk, C) differs from NF(C, nk)", () => {
      // A transposed preimage is the highest-value silent regression: both fields
      // are bare bigints, so nothing but order distinguishes them.
      for (const { id, row } of ALL_ROWS) {
        if (row[0] === row[1]) continue;
        const straight = deriveNullifierIdentity(toPreimage(row));
        const swapped = deriveNullifierIdentity({
          nk: row[1],
          leafCommitment: row[0],
        });
        expect(
          hex32(straight),
          `transposition must change NF for ${id}`
        ).to.not.equal(hex32(swapped));
      }
    });

    it("the swapped value is exactly the oracle's swapped fold", () => {
      const [nk, c] = ROW_TYPICAL;
      const swapped = deriveNullifierIdentity({ nk: c, leafCommitment: nk });
      expect(hex32(swapped)).to.equal(hex32(oracleNf(c, nk)));
    });
  });

  // ── T-07 — STAGE 1 before STAGE 2 ───────────────────────────────────────────

  describe("T-07 NF uses the ORIGINAL opening, never the N_t image", () => {
    // The frozen order is STAGE 1 < EB-2 < STAGE 2 (NEM §12.2, EC-21, EC-28,
    // RV-02 §9.1). Checkpoint 1 and checkpoint 3 appear here ONLY as subject
    // producers: checkpoint 1 produces the real N_t image, checkpoint 3 folds each
    // side's atoms into a commitment. Both expected NF values below come from the
    // independent oracle, never from either checkpoint.

    const OWN = 1n;
    const DOM = 1n;
    const RAND = 4242n;
    const NK = 777n;
    const SLOT_T = 4n;

    // An opening whose schedule REALLY changes: the knot at tau = 2 is mature at
    // t = 4, so N_t folds it into g0 and the active prefix shifts.
    const ORIGINAL = {
      g0: 10n,
      tau1: 2n,
      delta1: 5n,
      tau2: 9n,
      delta2: 7n,
    } as const;

    function leafOf(
      g0: bigint,
      tau1: bigint,
      delta1: bigint,
      tau2: bigint,
      delta2: bigint
    ): bigint {
      return computeLeafCommitment({
        g0,
        slots: [
          { tau: tau1, delta: delta1 },
          { tau: tau2, delta: delta2 },
        ],
        own: OWN,
        dom: DOM,
        r: RAND,
        nk: NK,
      }).leafCommitment;
    }

    it("the chosen opening's N_t genuinely changes the schedule", () => {
      const image = constructSuccessorSchedule(
        ORIGINAL.g0,
        [
          { tau: ORIGINAL.tau1, delta: ORIGINAL.delta1 },
          { tau: ORIGINAL.tau2, delta: ORIGINAL.delta2 },
        ],
        SLOT_T
      );
      expect(image.outcome).to.equal("SUCCESS_CANONICAL_K2");
      if (image.outcome !== "SUCCESS_CANONICAL_K2") return;
      // Without a real change the test would be vacuous, so assert the change.
      const changed =
        image.g0Prime !== ORIGINAL.g0 ||
        image.slots[0].tau !== ORIGINAL.tau1 ||
        image.slots[0].delta !== ORIGINAL.delta1 ||
        image.slots[1].tau !== ORIGINAL.tau2 ||
        image.slots[1].delta !== ORIGINAL.delta2;
      expect(changed, "N_t must actually change this schedule").to.equal(true);
    });

    it("NF over the ORIGINAL opening differs from NF over the N_t image", () => {
      const image = constructSuccessorSchedule(
        ORIGINAL.g0,
        [
          { tau: ORIGINAL.tau1, delta: ORIGINAL.delta1 },
          { tau: ORIGINAL.tau2, delta: ORIGINAL.delta2 },
        ],
        SLOT_T
      );
      expect(image.outcome).to.equal("SUCCESS_CANONICAL_K2");
      if (image.outcome !== "SUCCESS_CANONICAL_K2") return;

      const cOriginal = leafOf(
        ORIGINAL.g0,
        ORIGINAL.tau1,
        ORIGINAL.delta1,
        ORIGINAL.tau2,
        ORIGINAL.delta2
      );
      const cImage = leafOf(
        image.g0Prime,
        image.slots[0].tau,
        image.slots[0].delta,
        image.slots[1].tau,
        image.slots[1].delta
      );
      expect(hex32(cOriginal), "the two commitments must differ").to.not.equal(
        hex32(cImage)
      );

      const nfOriginal = deriveNullifierIdentity({
        nk: NK,
        leafCommitment: cOriginal,
      });
      const nfImage = deriveNullifierIdentity({
        nk: NK,
        leafCommitment: cImage,
      });
      expect(
        hex32(nfOriginal),
        "NF must distinguish the two stages"
      ).to.not.equal(hex32(nfImage));
    });

    it("the ORIGINAL-side value is the one the door reproduces", () => {
      const cOriginal = leafOf(
        ORIGINAL.g0,
        ORIGINAL.tau1,
        ORIGINAL.delta1,
        ORIGINAL.tau2,
        ORIGINAL.delta2
      );
      const nfOriginal = deriveNullifierIdentity({
        nk: NK,
        leafCommitment: cOriginal,
      });
      // The expectation is the INDEPENDENT oracle, not checkpoint 1 or 3.
      expect(hex32(nfOriginal)).to.equal(hex32(oracleNf(NK, cOriginal)));
    });

    it("the module itself composes no stage: it never names either checkpoint", () => {
      // The order is a property of the CALLER's stage sequence, tested positively
      // above. The door hosts no pipeline, so it cannot invert the order itself.
      expect(strippedModuleSource).to.not.contain("successor_normalization");
      expect(strippedModuleSource).to.not.contain("leaf_commitment");
      expect(strippedModuleSource).to.not.contain("constructSuccessorSchedule");
      expect(strippedModuleSource).to.not.contain("computeLeafCommitment");
    });
  });

  // ── T-08 — no status upgrade, without checkpoint 2 ──────────────────────────

  describe("T-08 NF confers no C1-C6 validity, provenance or status", () => {
    it("the hand-derived row fails C6 by finite-set membership alone", () => {
      // The ENTIRE determination: D_V1 = { 1 } is a frozen singleton and this row
      // supplies dom = 7n. One literal is not another, so C6 is false and the
      // C1-C6 conjunction is false. No evaluator is called and none is written.
      expect(HAND_DERIVED_C6_FAILING_ROW.dom).to.not.equal(
        ORACLE_D_V1_SOLE_MEMBER
      );
    });

    it("a C1-C6-failing opening still derives an ordinary inert NF", () => {
      const row = HAND_DERIVED_C6_FAILING_ROW;
      // Checkpoint 3 is a SCALAR PRODUCER here and nothing else: it folds the nine
      // supplied atoms into C. It asserts nothing about the row's validity.
      const c = computeLeafCommitment({
        g0: row.g0,
        slots: [
          { tau: row.tau1, delta: row.delta1 },
          { tau: row.tau2, delta: row.delta2 },
        ],
        own: row.own,
        dom: row.dom,
        r: row.r,
        nk: row.nk,
      }).leafCommitment;

      const nf = deriveNullifierIdentity({ nk: row.nk, leafCommitment: c });

      // It is a value, and exactly the value the independent oracle predicts.
      expect(typeof nf).to.equal("bigint");
      expect(hex32(nf)).to.equal(hex32(oracleNf(row.nk, c)));
      expect(nf >= 0n && nf < ORACLE_R).to.equal(true);
    });

    it("the result is a bare bigint carrying no status of any kind", () => {
      const nf = deriveNullifierIdentity(toPreimage(ROW_TYPICAL));
      expect(typeof nf).to.equal("bigint");
      expect(typeof nf).to.not.equal("object");
      // A primitive has no own enumerable properties to carry a verdict on.
      expect(Object.keys(Object(nf))).to.deep.equal([]);
      for (const forbidden of [
        "verified",
        "eligible",
        "commitEligible",
        "spent",
        "nullified",
        "inserted",
        "insertable",
        "publishable",
        "valid",
        "validTransition",
        "used",
        "unused",
        "consumed",
        "accepted",
        "authenticated",
        "proven",
        "markerCreated",
      ]) {
        expect((nf as any)[forbidden], forbidden).to.equal(undefined);
      }
    });

    it("no status, eligibility or keyspace identifier appears in the module", () => {
      for (const forbidden of [
        "eligible",
        "commitEligible",
        "COMMIT_ELIGIBLE",
        "insertable",
        "publishable",
        "validTransition",
        "spent",
        "nullified",
        "markerCreated",
        "keyspace",
        "unusedness",
        "singleUse",
      ]) {
        expect(strippedModuleSource, forbidden).to.not.contain(forbidden);
      }
    });
  });

  // ── T-09 — the pad numeral gets no special case ─────────────────────────────

  describe("T-09 CONST_PSR1_V1_SLOT_PAD_NULLIFIER = 14 is recorded, not enforced", () => {
    it("14n folds like any other field element", () => {
      const asNk = deriveNullifierIdentity({
        nk: ORACLE_SLOT_PAD_NULLIFIER,
        leafCommitment: 99n,
      });
      expect(hex32(asNk)).to.equal(
        hex32(oracleNf(ORACLE_SLOT_PAD_NULLIFIER, 99n))
      );

      const asC = deriveNullifierIdentity({
        nk: 99n,
        leafCommitment: ORACLE_SLOT_PAD_NULLIFIER,
      });
      expect(hex32(asC)).to.equal(
        hex32(oracleNf(99n, ORACLE_SLOT_PAD_NULLIFIER))
      );
    });

    it("the module contains no special case for the pad numeral", () => {
      expect(strippedModuleSource).to.not.match(/\b14n\b/);
      expect(strippedModuleSource).to.not.contain(
        "CONST_PSR1_V1_SLOT_PAD_NULLIFIER"
      );
    });
  });

  // ── T-10 — determinism, non-mutation, no hidden state ───────────────────────

  describe("T-10 determinism and non-mutation — NO freshness claim", () => {
    // RESULT_OBJECT_FRESHNESS is NOT_APPLICABLE: the result is a bare `bigint`, a
    // primitive with no object identity. "A freshly allocated result" is not a
    // well-formed property of this return type, and an assertion written over it
    // would silently test nothing. Value equality is what applies, and it is what
    // is tested here. No wrapper exists to make freshness testable.

    it("repeated calls on equal inputs agree by value", () => {
      for (const { id, row } of ALL_ROWS) {
        const first = deriveNullifierIdentity(toPreimage(row));
        const second = deriveNullifierIdentity(toPreimage(row));
        const third = deriveNullifierIdentity(toPreimage(row));
        expect(first, `determinism for ${id}`).to.equal(second);
        expect(second, `determinism for ${id}`).to.equal(third);
      }
    });

    it("two structurally equal but distinct input records agree", () => {
      const a: NullifierIdentityPreimage = { nk: 5n, leafCommitment: 6n };
      const b: NullifierIdentityPreimage = { nk: 5n, leafCommitment: 6n };
      expect(a).to.not.equal(b); // distinct objects
      expect(deriveNullifierIdentity(a)).to.equal(deriveNullifierIdentity(b));
    });

    it("the caller's input record is not mutated, and deep-frozen input works", () => {
      const preimage = Object.freeze({
        nk: 123n,
        leafCommitment: 456n,
      }) as NullifierIdentityPreimage;
      const before = {
        nk: preimage.nk,
        leafCommitment: preimage.leafCommitment,
      };
      const value = deriveNullifierIdentity(preimage);
      expect(preimage.nk).to.equal(before.nk);
      expect(preimage.leafCommitment).to.equal(before.leafCommitment);
      expect(Object.keys(preimage)).to.deep.equal(["nk", "leafCommitment"]);
      expect(hex32(value)).to.equal(
        hex32(oracleNf(before.nk, before.leafCommitment))
      );
    });

    it("interleaved distinct calls equal isolated ones — no memo or counter", () => {
      const isolated = ALL_ROWS.map(({ row }) =>
        deriveNullifierIdentity(toPreimage(row))
      );
      const interleaved: bigint[] = [];
      for (let pass = 0; pass < 3; pass++) {
        ALL_ROWS.forEach(({ row }, i) => {
          const v = deriveNullifierIdentity(toPreimage(row));
          if (pass === 2) interleaved[i] = v;
          // A neighbouring call between repeats would perturb any hidden state.
          deriveNullifierIdentity(toPreimage(ROW_MIXED_MAX));
        });
      }
      expect(interleaved).to.deep.equal(isolated);
    });

    it("the module holds no mutable module-level state", () => {
      expect(strippedModuleSource).to.not.match(/^\s*let\s/m);
      expect(strippedModuleSource).to.not.match(/^\s*var\s/m);
      expect(strippedModuleSource).to.not.contain("Map(");
      expect(strippedModuleSource).to.not.contain("Set(");
      expect(strippedModuleSource).to.not.contain("cache");
      expect(strippedModuleSource).to.not.contain("memo");
    });
  });

  // ── T-11 — surface and DATA_PREDICATES_ONLY ─────────────────────────────────

  describe("T-11 the exported surface and DATA_PREDICATES_ONLY", () => {
    it("there is exactly one runtime export", () => {
      const runtimeExports = Object.keys(nullifierIdentityModule).sort();
      expect(runtimeExports).to.deep.equal(["deriveNullifierIdentity"]);
      expect(typeof nullifierIdentityModule.deriveNullifierIdentity).to.equal(
        "function"
      );
    });

    it("the door takes one record argument", () => {
      expect(nullifierIdentityModule.deriveNullifierIdentity.length).to.equal(
        1
      );
    });

    it("no brand, Symbol, WeakSet, capability or provenance machinery exists", () => {
      // Narrowly about RUNTIME provenance/evidence and capability machinery. The
      // module's static identity-registry import is REQUIRED by T-13 and is not a
      // machine of that kind, so the word `registry` is deliberately NOT banned.
      for (const forbidden of [
        "Symbol",
        "WeakSet",
        "WeakMap",
        "brand",
        "__brand",
        "capability",
        "provenance",
        "evidence",
      ]) {
        expect(strippedModuleSource, forbidden).to.not.contain(forbidden);
      }
    });

    it("no schedule-K, slot-array, or N_IN coupling", () => {
      // K != N_IN != N_OUT is preserved by construction. What is forbidden is
      // COUPLING the two semantic children to the schedule width K or to the
      // transition fan-in N_IN — NOT the existence of a two-child NF preimage,
      // which is exactly what EC-21 freezes. The door reads two named field
      // elements and takes no slot array, so the schedule width never enters.
      expect(strippedModuleSource).to.not.contain("PSR1_V1_K");
      expect(strippedModuleSource).to.not.contain("slot");
      expect(strippedModuleSource).to.not.contain("Slot");
    });

    it("no dynamic import, require or re-export exists", () => {
      expect(strippedModuleSource).to.not.match(/\brequire\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bimport\s*\(/);
      expect(strippedModuleSource).to.not.match(/\bexport\s+\*/);
      expect(strippedModuleSource).to.not.match(/\bexport\s*\{/);
    });
  });

  // ── T-12 — the canonicality guard is the primitive's own ────────────────────

  describe("T-12 out-of-domain input throws from the H_FOLD contract", () => {
    it("a negative nk or C throws the primitive's own assertion", () => {
      expect(() =>
        deriveNullifierIdentity({ nk: -1n, leafCommitment: 1n })
      ).to.throw(/hFold: child 0: negative value is not a canonical Fr/);
      expect(() =>
        deriveNullifierIdentity({ nk: 1n, leafCommitment: -1n })
      ).to.throw(/hFold: child 1: negative value is not a canonical Fr/);
    });

    it("a value >= r is REJECTED and never reduced", () => {
      expect(() =>
        deriveNullifierIdentity({ nk: ORACLE_R, leafCommitment: 1n })
      ).to.throw(/hFold: child 0: value >= r is REJECTED/);
      expect(() =>
        deriveNullifierIdentity({ nk: 1n, leafCommitment: ORACLE_R })
      ).to.throw(/hFold: child 1: value >= r is REJECTED/);
    });

    it("a non-bigint is API misuse and throws from the same assertion", () => {
      expect(() =>
        deriveNullifierIdentity({
          nk: 1 as unknown as bigint,
          leafCommitment: 1n,
        })
      ).to.throw(/hFold: child 0: expected a bigint field element/);
    });

    it("checkpoint 5 mints no refusal identity and imports no E01 authority", () => {
      // A non-canonical input is an ARITHMETIC precondition failure, not a
      // semantic verdict. There is no result union, no outcome field, no error
      // object and no E01 import.
      expect(strippedModuleSource).to.not.contain("outcome");
      expect(strippedModuleSource).to.not.contain("ATOM_NON_CANONICAL");
      expect(strippedModuleSource).to.not.contain("E01");
      expect(strippedModuleSource).to.not.match(/\bthrow\b/);
      expect(strippedModuleSource).to.not.match(/\bcatch\b/);
      expect(strippedModuleSource).to.not.match(/\btry\b/);
    });
  });

  // ── T-13 — carrier separation ───────────────────────────────────────────────

  describe("T-13 the module imports no prior checkpoint", () => {
    // A finite, decidable check over one file's import set — NOT a completeness
    // proof. RV-02 §9.2: a successor has no nullifier, so no path may derive NF
    // from a successor construction.

    it("the module's import set is exactly { ./hfold , the identity registry }", () => {
      const specifiers = uniqueSorted(moduleSpecifiers(strippedModuleSource));
      expect(specifiers).to.deep.equal([
        "../../../lib/zk_indexer/psr1_identity_registry",
        "./hfold",
      ]);
    });

    it("the module names no checkpoint 1, 2, 3 or 4 module", () => {
      for (const name of [
        "successor_normalization",
        "clause_validity",
        "leaf_commitment",
        "consumed_successor_stages",
        "evaluateCandidateClauseValidity",
        "normalizeConsumedThenConstructSuccessor",
      ]) {
        expect(strippedModuleSource, name).to.not.contain(name);
      }
    });

    it("this suite imports checkpoint 2 nowhere — proven from the import set", () => {
      // Checked as a SPECIFIER, not as a substring: the substring occurs in this
      // very assertion, so a substring check would defeat itself.
      const specifiers = uniqueSorted(moduleSpecifiers(strippedSuiteSource));
      expect(specifiers).to.deep.equal([
        "./reference/psr1_v1/leaf_commitment",
        "./reference/psr1_v1/nullifier_identity",
        "./reference/psr1_v1/successor_normalization",
        "chai",
        "circomlibjs",
        "fs",
      ]);
      expect(specifiers).to.not.contain("./reference/psr1_v1/clause_validity");
      expect(specifiers).to.not.contain(
        "./reference/psr1_v1/consumed_successor_stages"
      );
    });
  });

  // ── T-14 — parent B03 blocker accounting ────────────────────────────────────

  describe("T-14 parent B03 blocker accounting", () => {
    it("this suite records NOT_APPLICABLE_TO_CHECKPOINT_5", () => {
      const raw = fs.readFileSync(SUITE_PATH, "utf8");
      expect(raw).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_5");
    });

    it("the README records NOT_APPLICABLE_TO_CHECKPOINT_5 for checkpoint 5", () => {
      expect(readmeText).to.contain("NOT_APPLICABLE_TO_CHECKPOINT_5");
      const flowed = readmeText.replace(/\s+/g, " ");
      expect(flowed).to.contain("no parent B03 blocker is closed by it");
      expect(flowed).to.contain("protocol-wide PSR nullifier identity");
    });

    it("the README never claims a B03 blocker is closed", () => {
      const occurrences = readmeText.split("CLOSED_FOR_B03").length - 1;
      expect(occurrences).to.be.greaterThan(0);
      const negated = (readmeText.match(/never `CLOSED_FOR_B03`/g) ?? [])
        .length;
      expect(negated).to.equal(occurrences);
    });

    it("the README separates the identity from mutable keyspace state", () => {
      const flowed = readmeText.replace(/\s+/g, " ");
      for (const phrase of [
        "does not read keyspace state",
        "does not prove unusedness",
        "does not enforce single use",
        "does not create a nullifier marker",
      ]) {
        expect(flowed, phrase).to.contain(phrase);
      }
    });
  });

  // ── T-15 — one hFold call, no duplicated H_FOLD machinery ───────────────────

  describe("T-15 shared-fold reuse POLICY GUARD (not a universal proof)", () => {
    // BOUNDED ON PURPOSE. This is a finite, decidable check over one file's
    // source text. It cannot prove that no semantically equivalent hash exists
    // anywhere, and it is not offered as such — exactly as T-13's import check is
    // bounded. What it decides is the DECLARED MODULE SHAPE, which is what
    // NO_DUPLICATE_HFOLD asserts. It requires no unrelated syntax property: no
    // ban on array literals, no line-count ceiling, no general style rule.

    it("there is exactly ONE semantic hFold call site", () => {
      const calls = strippedModuleSource.match(/\bhFold\s*\(/g) ?? [];
      expect(calls.length, "hFold call sites").to.equal(1);
    });

    it("the shared primitive is imported exactly once, from ./hfold", () => {
      const imports =
        strippedModuleSource.match(
          /\bimport\s*\{[^}]*\bhFold\b[^}]*\}\s*from\s*["']\.\/hfold["']/g
        ) ?? [];
      expect(imports.length, "shared hFold imports").to.equal(1);
    });

    it("no fold VARIANT is called", () => {
      for (const variant of HFOLD_VARIANT_NAMES) {
        const re = new RegExp("\\b" + variant + "\\s*\\(", "g");
        expect(
          (strippedModuleSource.match(re) ?? []).length,
          `${variant} call sites`
        ).to.equal(0);
      }
    });

    it("no local H_FOLD or Poseidon machinery is duplicated", () => {
      // Conservative source-text exclusion of KNOWN duplicated-primitive
      // machinery, and nothing else.
      for (const marker of [
        "permute",
        "generateWidthParameters",
        "hfold_params",
        "PSR1_V1_RF",
        "PSR1_V1_ALPHA",
        "circomlibjs",
        "poseidon",
        "Poseidon",
        "ark",
        "ARK",
        "mds",
        "MDS",
        "roundConstant",
        "sbox",
        "stateWidthForChildren",
      ]) {
        expect(strippedModuleSource, marker).to.not.contain(marker);
      }
    });

    it("the module contains no round loop", () => {
      // The conservative form of "no for-loop over rounds". It excludes a
      // STRAIGHTFORWARD local round-loop implementation and complements the
      // known-marker exclusions above; it is NOT a universal proof that no
      // equivalent permutation could be encoded some other way. It is also not a
      // general prohibition on iteration elsewhere in the repository.
      expect(strippedModuleSource).to.not.match(/\bfor\s*\(/);
    });

    it("the door's body is the single shared call and nothing else", () => {
      // A positive complement to the exclusions above: the one call site really is
      // the whole derivation, so there is no second path to a digest.
      const body = strippedModuleSource.slice(
        strippedModuleSource.indexOf("export function deriveNullifierIdentity")
      );
      expect(body).to.contain("return hFold(TAG_PSR1_V1_NULLIFIER_DERIVE, [");
      expect((body.match(/\breturn\b/g) ?? []).length).to.equal(1);
    });

    it("this suite's oracle section is a direct circomlibjs composition", () => {
      // TWO BOUNDED CHECKS, and neither is a universal proof.
      //
      // (1) STRUCTURAL — the suite reaches for neither the shared primitive nor
      //     its parameter machinery, and does import the independent producer.
      const specifiers = uniqueSorted(moduleSpecifiers(strippedSuiteSource));
      expect(specifiers, "the oracle producer").to.contain("circomlibjs");
      expect(specifiers).to.not.contain("./reference/psr1_v1/hfold");
      expect(specifiers).to.not.contain("./reference/psr1_v1/hfold_params");

      // (2) SOURCE POLICY, SCOPED TO THE ORACLE SECTION ONLY — the slice running
      //     from `oracleFold` to the start of the source-inspection helpers, so
      //     the check never searches its own assertion literals.
      const oracleStart = strippedSuiteSource.indexOf("function oracleFold");
      const oracleEnd = strippedSuiteSource.indexOf("function stripComments");
      expect(oracleStart, "oracle section start").to.be.greaterThan(-1);
      expect(oracleEnd, "oracle section end").to.be.greaterThan(oracleStart);
      const oracleSection = strippedSuiteSource.slice(oracleStart, oracleEnd);

      // The accepted composition, asserted as it is actually written.
      expect(oracleSection).to.contain(
        "F.toObject(poseidon([tag, ...children]))"
      );
      expect(oracleSection).to.contain("oracleFold(ORACLE_TAG_NF, children)");

      // No local round or permutation machinery inside that section, and no
      // reach-through to the shared fold.
      for (const marker of [
        "permute",
        "hFold",
        "ARK",
        "MDS",
        "roundConstant",
        "sbox",
      ]) {
        expect(oracleSection, marker).to.not.contain(marker);
      }
      expect(oracleSection).to.not.match(/\bfor\s*\(/);

      // WHAT THIS DECIDES: the ACTUAL CP5 oracle section is a direct circomlibjs
      // composition and contains no second local H_FOLD implementation. WHAT IT
      // DOES NOT DECIDE: that arbitrary future TypeScript could never encode an
      // equivalent permutation some other way. It is a bounded policy guard.
    });
  });
});
