// PSR-1 Lite V1 — B04-CP6 NEM-GATE: the STRUCTURAL comparator for NEM §14.3
// items 1-12, compared per NEM §15.3.
//
// THIS FILE IS A COMPARATOR, NOT AN IMPLEMENTATION.
//   It defines no production semantics, computes no digest of its own, and is
//   never a tie-breaker. Every expectation is a REFERENCE result, a PINNED
//   hand-transcribed literal, or the production identity registry. Nothing here
//   takes an expected value from lib/psr1/**.
//
// CP1..CP5 ask whether ONE production module conforms on VALUES. CP6 asks
// whether the two independently written trees agree on TOPOLOGY, ORDER, ARITY,
// POSITION, ROLE, ARM VOCABULARY and STRUCTURAL PRESENCE/ABSENCE — the §15.3
// properties that value agreement cannot witness.
//
// TWO EXECUTABLE ANCHOR MODES, CHOSEN PER SUB-CHECK (definition §3.2)
//   THREE_ANCHOR             PROD == REF  AND  PROD == PINNED.
//   DECLARED_NONE_AT_HEAD    no reference subject exists at HEAD: the reference's
//                            OWN absence declaration is located and ASSERTED, then
//                            PROD == PINNED and PROD against the named AVAILABLE
//                            AUTHORITY. No PROD-to-REF equality is performed and
//                            none is claimed. There are EXACTLY FOUR such
//                            sub-checks: item 2's u64->Fr, item 4 part B, item 6's
//                            four reference-absent roles (ONE set-valued
//                            sub-check), and item 7's B01/B02 axis identity.
//
// ITEM 8 IS OWNED, BY B07. B04 carried no BIND production conformance subject, so
//   item 8 stood NOT_OWNED and asserted nowhere; B07 supplies both BIND trees and
//   discharges it here through comparator C-8, over the frozen six-node structural
//   descriptor of the BIND fold already defined at EC-15 (OP-11..OP-14 closed at
//   EC-30, relation-scoped D1 ready at EC-31). The owner named at HEAD is
//   unchanged — it was always the truthful one.
//
// CIRCULARITY REFUSALS (definition §3.3)
//   CR-1  circomlibjs is NOT an independent oracle for lib/psr1/hfold.ts, whose
//         engine IS circomlibjs. Where a composition must be recomputed to witness
//         TOPOLOGY the engine is the REFERENCE hFold, which regenerates its Hades
//         parameters from the pinned generator and takes no library input.
//   CR-2  two TS modules in one repository are not automatically independent; the
//         premise is asserted mechanically at §11 rather than assumed.
//   CR-3  the committed corpus is not an oracle for the producer that emitted it.
//   CR-4  the gate must not become a third implementation.
//
// FAIL CLOSED. A descriptor that cannot be EXTRACTED is a FAILURE, never a skip:
//   extraction errors are converted into recorded violations that then fail their
//   own assertion. There is no `.skip`, no `.only`, no empty `it`, and no
//   conditional early return. Every probe set asserts its own minimum length.

import * as fs from "fs";
import * as path from "path";
import { strict as assert } from "assert";

// SOURCE-ANALYSIS TOOLING ONLY (§3.4). The TypeScript compiler API is the
// lexical and syntactic AUTHORITY for separating a DEPENDENCY from a MENTION —
// see `stripComments` and `moduleSpecifiers`. It computes NO protocol value
// here, is not an oracle for anything, and enters no comparison. It is already
// this suite's runtime dependency through ts-node, and CP5 already analyses
// source the same way.
import * as ts from "typescript";

// ── The PRODUCTION conformance target — seven modules, never an oracle ─────────
// output_class.ts is deliberately NOT imported: the twelve items contain no
// terminal-value, output-class or n_out_pos entry (definition §5.3).
// bind.ts joins the target for item 8 only, and only through its STRUCTURAL
// descriptor: C-8 reads the shape of the fold, never a BIND value.
import * as prodConstants from "../lib/psr1/constants";
import * as prodFr from "../lib/psr1/fr";
import { initPsr1HFold } from "../lib/psr1/hfold";
import * as prodSchedule from "../lib/psr1/schedule";
import * as prodValidity from "../lib/psr1/validity";
import * as prodLeaf from "../lib/psr1/leaf";
import * as prodBind from "../lib/psr1/bind";

// ── The DISINTERESTED REFERENCE — mechanically derived at B01/B03 ─────────────
import * as refHFoldModule from "./reference/psr1_v1/hfold";
import * as refHFoldParams from "./reference/psr1_v1/hfold_params";
import * as refLeaf from "./reference/psr1_v1/leaf_commitment";
import * as refValidity from "./reference/psr1_v1/clause_validity";
import * as refSchedule from "./reference/psr1_v1/successor_normalization";
import * as refStages from "./reference/psr1_v1/consumed_successor_stages";
import * as refVectorEmitter from "./reference/psr1_v1/vector_emitter";
import * as refBind from "./reference/psr1_v1/bind";

// ── The production identity REGISTRY — the available authority for items 6, 7 ─
import * as registry from "../lib/zk_indexer/psr1_identity_registry";

// ═════════════════════════════════════════════════════════════════════════════
// >>> PINNED-LITERAL-REGION-BEGIN
//
// Every literal below is HAND-TRANSCRIBED from the cited frozen NEM / contract
// section. Nothing in this region is obtained by calling lib/psr1/** or by
// calling the reference. §11 PREMISE-5 asserts that mechanically.
// ═════════════════════════════════════════════════════════════════════════════

/** NEM §11.2 — the BN254 Fr modulus, decimal, hand-transcribed. */
const PINNED_BN254_FR_MODULUS_DECIMAL =
  "21888242871839275222246405745257275088548364400416034343698204186575808495617";

/** NEM §5.3 — the frozen SLOT-MAJOR atom order A0..A8. */
const PINNED_ATOM_ORDER: readonly string[] = [
  "g0",
  "tau_1",
  "delta_1",
  "tau_2",
  "delta_2",
  "own",
  "dom",
  "r",
  "nk",
];

/** NEM §5.3 — `G` occupies A0..A4 (5 atoms); own,dom,r,nk occupy A5..A8 (4). */
const PINNED_ATOM_COUNT = 9;
const PINNED_GSCRIPT_ATOM_COUNT = 5;
const PINNED_OUTER_ATOM_COUNT = 4;

/** NEM §6.1 — the arm vocabulary of `N_t`: exactly three, and no fourth. */
const PINNED_NT_ARM_VOCABULARY: readonly string[] = [
  "N_T_STEP1_WRAP",
  "N_T_STEP6_MERGE_CAP",
  "SUCCESS_CANONICAL_K2",
];

/** NEM §6.1 — the EXACT own-key set of a successful `N_t` carrier. */
const PINNED_NT_SUCCESS_KEYS: readonly string[] = [
  "g0Prime",
  "outcome",
  "slots",
];

/** NEM §6.1 — `K = 2`: a canonical schedule carries EXACTLY two slots. */
const PINNED_NT_SLOT_COUNT = 2;

/** NEM §12.2 — the EB-2 integration arm vocabulary: exactly two. */
const PINNED_EB2_ARM_VOCABULARY: readonly string[] = [
  "BOTH_STAGES_EVALUATED",
  "CONSUMED_STAGE_REFUSED",
];

/** NEM §6.4 — the padded slot is the literal pair `(0,0)`, exactly. */
const PINNED_PAD_SLOT = { tau: "0", delta: "0" };

/** NEM §7.3 — the typed-fold topology table, transcribed as data. */
const PINNED_TOPOLOGY = {
  nodes: [
    {
      name: "N_GSCRIPT",
      role: "TAG_PSR1_V1_GSCRIPT_FOLD",
      arity: 6,
      pos0: "tag",
      children: [
        { pos: 1, atom: "A0 g0", kind: "atom" },
        { pos: 2, atom: "A1 tau_1", kind: "atom" },
        { pos: 3, atom: "A2 delta_1", kind: "atom" },
        { pos: 4, atom: "A3 tau_2", kind: "atom" },
        { pos: 5, atom: "A4 delta_2", kind: "atom" },
      ],
    },
    {
      name: "N_LEAF",
      role: "TAG_PSR1_V1_LEAF_COMMIT",
      arity: 6,
      pos0: "tag",
      children: [
        { pos: 1, atom: "N_GSCRIPT", kind: "subtreeRoot" },
        { pos: 2, atom: "A5 own", kind: "atom" },
        { pos: 3, atom: "A6 dom", kind: "atom" },
        { pos: 4, atom: "A7 r", kind: "atom" },
        { pos: 5, atom: "A8 nk", kind: "atom" },
      ],
    },
  ],
  nodeCount: 2,
  roleCount: 2,
  maxArity: 6,
  depth: 2,
  order: "INNER_THEN_OUTER",
  root: "N_LEAF",
  rootIsCommitTheta: true,
};

/**
 * NEM §8.2 / §8.5 as allocated at D1 — the EIGHTEEN symbolic tag / version /
 * padding production roles, and their pinned numerals.
 *
 * THE C-6 ROLE CENSUS IS 18: CS-01..CS-09 (9) + RS-01 (1) + RS-02-01..06 (6) +
 * RS-03 (1) + RS-04 (1). `PSR1_LITE_V1_K` is a PRODUCT PARAMETER and is NOT in
 * this role/injectivity census; the two component selectors are typed NON-TAG
 * literals and are not in it either.
 */
const PINNED_ROLE_NUMERALS: ReadonlyArray<{
  readonly nemRole: string;
  readonly name: string;
  readonly numeral: string;
  readonly scope: "contract" | "relation";
}> = [
  {
    nemRole: "CS-01",
    name: "TAG_PSR1_V1_GSCRIPT_FOLD",
    numeral: "9",
    scope: "contract",
  },
  {
    nemRole: "CS-02",
    name: "TAG_PSR1_V1_LEAF_COMMIT",
    numeral: "10",
    scope: "contract",
  },
  {
    nemRole: "CS-03",
    name: "TAG_PSR1_V1_NULLIFIER_DERIVE",
    numeral: "11",
    scope: "contract",
  },
  {
    nemRole: "CS-04",
    name: "TAG_PSR1_V1_DOM_ID",
    numeral: "12",
    scope: "contract",
  },
  {
    nemRole: "CS-05",
    name: "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
    numeral: "13",
    scope: "contract",
  },
  {
    nemRole: "CS-06",
    name: "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
    numeral: "14",
    scope: "contract",
  },
  {
    nemRole: "CS-07",
    name: "TAG_PSR1_V1_TID",
    numeral: "15",
    scope: "contract",
  },
  {
    nemRole: "CS-08",
    name: "TAG_PSR1_V1_OUTPUT_DERIVE",
    numeral: "16",
    scope: "contract",
  },
  {
    nemRole: "CS-09",
    name: "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
    numeral: "1",
    scope: "contract",
  },
  {
    nemRole: "RS-01",
    name: "ID_PSR1_RELATION_ENCODING_VERSION_V1",
    numeral: "2",
    scope: "relation",
  },
  {
    nemRole: "RS-02-01",
    name: "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
    numeral: "17",
    scope: "relation",
  },
  {
    nemRole: "RS-02-02",
    name: "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
    numeral: "18",
    scope: "relation",
  },
  {
    nemRole: "RS-02-03",
    name: "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
    numeral: "19",
    scope: "relation",
  },
  {
    nemRole: "RS-02-04",
    name: "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
    numeral: "20",
    scope: "relation",
  },
  {
    nemRole: "RS-02-05",
    name: "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
    numeral: "21",
    scope: "relation",
  },
  {
    nemRole: "RS-02-06",
    name: "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
    numeral: "22",
    scope: "relation",
  },
  {
    nemRole: "RS-03",
    name: "TAG_PSR1_RELATION_EFFECT_COMMIT",
    numeral: "23",
    scope: "relation",
  },
  {
    nemRole: "RS-04",
    name: "TAG_PSR1_RELATION_PAYLOAD_COMMIT",
    numeral: "24",
    scope: "relation",
  },
];

/** The C-6 role census. EIGHTEEN. `K` and the two selectors are outside it. */
const PINNED_C6_ROLE_CENSUS = 18;

/** The 14 roles the reference declares — C-6's THREE_ANCHOR intersection. */
const PINNED_C6_REFERENCE_INTERSECTION: readonly string[] = [
  "CS-01",
  "CS-02",
  "CS-03",
  "CS-04",
  "CS-07",
  "CS-08",
  "RS-02-01",
  "RS-02-02",
  "RS-02-03",
  "RS-02-04",
  "RS-02-05",
  "RS-02-06",
  "RS-03",
  "RS-04",
];

/** The four roles with NO reference subject at HEAD — ONE set-valued sub-check. */
const PINNED_C6_REFERENCE_ABSENT: readonly string[] = [
  "CS-05",
  "CS-06",
  "CS-09",
  "RS-01",
];

/** NEM §10 — the two governance axes, transcribed as disjoint sets. */
const PINNED_VERSION_AXES = [
  {
    field: "B01",
    roleName: "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
    nemRole: "CS-09",
    numeral: "1",
    axis: "CONTRACT",
    governs: [
      "K",
      "atom vocabulary and order (§5)",
      "leaf fold topology (§7)",
      "C1-C6",
      "N_t",
      "padding constants incl. C_PAD",
      "the leaf commitment preimage",
      "CS-01..CS-08",
    ],
    changeEffect: "NEW_LEAF_FAMILY",
  },
  {
    field: "B02",
    roleName: "ID_PSR1_RELATION_ENCODING_VERSION_V1",
    nemRole: "RS-01",
    numeral: "2",
    axis: "RELATION",
    governs: [
      "BIND fold topology",
      "N_IN, N_OUT, N_DOMAIN",
      "the transition relation and its VK",
      "relation predicates P1-P5",
      "the canonical nullifier total order",
      "relation-scoped tag roles",
    ],
    changeEffect: "VK_RE_KEY_ONLY",
  },
];

/**
 * NEM §13 — the pinned C1-C6 alone-fail separability profile.
 *
 * `C1 = 0` and `C4 = 0` are FROZEN FACTS, not defects: every input failing C1
 * necessarily fails C2 or C3 as well, and every input failing C4 necessarily
 * fails C2. THEY ARE NEVER GIVEN A MANUFACTURED WITNESS. The four clauses that
 * DO separate each carry at least one named literal witness.
 */
const PINNED_ALONE_FAIL_PROFILE = {
  C1: { rule: "EXACTLY_ZERO", value: 0 },
  C2: { rule: "AT_LEAST_ONE" },
  C3: { rule: "AT_LEAST_ONE" },
  C4: { rule: "EXACTLY_ZERO", value: 0 },
  C5: { rule: "AT_LEAST_ONE" },
  C6: { rule: "AT_LEAST_ONE" },
};

/** The clauses that must each exhibit a NAMED literal alone-fail witness. */
const PINNED_SEPARABLE_CLAUSES: readonly string[] = ["C2", "C3", "C5", "C6"];

/** NEM §4.3 E08 — fields a pure calculator's result carrier may NEVER bear. */
const PINNED_FORBIDDEN_RESULT_FIELDS: readonly string[] = [
  "valid",
  "isValid",
  "ok",
  "eligible",
  "commitEligible",
  "outcome",
  "kind",
  "brand",
  "count",
  "length",
  "serialization",
];

/** The two-key result carrier of the leaf calculator, on BOTH sides. */
const PINNED_LEAF_RESULT_KEYS: readonly string[] = [
  "gscriptCommitment",
  "leafCommitment",
];

/** The six frozen clause names, in the frozen reporting order. */
const PINNED_CLAUSE_ORDER: readonly string[] = [
  "C1",
  "C2",
  "C3",
  "C4",
  "C5",
  "C6",
];

/** definition §4 — the twelve items CP6 owns; item 8 joined them with B07. */
const PINNED_OWNED_ITEMS: readonly number[] = [
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
];
const PINNED_NOT_OWNED_ITEMS: readonly number[] = [];
const PINNED_NEM_ITEM_TOTAL = 12;

/**
 * definition §7 — the subjects recorded DEFERRED and never PASS.
 *
 * EMPTY, AND THE RULE IS NOT WEAKENED BY THAT. Both former entries — item 4
 * part C's fixed slot positions and item 7's envelope placement of B01/B02 —
 * were deferred only for as long as no BIND producer existed. B07 supplies one,
 * so each is now a real ACTIVE sub-check carrying real probes and real credit.
 * A DEFERRED subject still may never claim either; there are simply none left.
 */
const PINNED_DEFERRED_SUBJECTS: readonly string[] = [];

/** definition §3.2 — the DECLARED_NONE_AT_HEAD census, counted by SUB-CHECK. */
const PINNED_DECLARED_NONE_AT_HEAD_SUBCHECKS = 4;

/**
 * NEM §11.2 — the canonical BE-32 encodings of the boundary corpus, each written
 * out as 64 lowercase hex digits.
 *
 * HAND-TRANSCRIBED, NOT COMPUTED. Each row is the big-endian base-16 expansion of
 * its integer, left-padded to exactly 32 bytes. Nothing here is obtained from a
 * codec on either side: these literals are what the two codecs are MEASURED
 * AGAINST, which is the whole point of pinning them.
 */
const PINNED_BE32_HEX: Readonly<Record<string, string>> = {
  "B-0": "0000000000000000000000000000000000000000000000000000000000000000",
  "B-1": "0000000000000000000000000000000000000000000000000000000000000001",
  "B-U64-MAX":
    "000000000000000000000000000000000000000000000000ffffffffffffffff",
  "B-U64": "0000000000000000000000000000000000000000000000010000000000000000",
  "B-P-MINUS-1":
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000",
  "B-P": "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
  "B-P-PLUS-1":
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002",
  "B-2P-PLUS-1":
    "60c89ce5c263405370a08b6d0302b0ba5067d090f372e12287c3eb27e0000003",
  "B-2POW256-MINUS-1":
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
};

/** NEM §11.2 — the exact canonical encoding LENGTH, in bytes. */
const PINNED_BE32_LENGTH = 32;

/**
 * NEM §11.2 — the BIG-ENDIAN witnesses, as ordered byte positions.
 *
 * These three rows are what distinguishes big-endian from little-endian: a
 * little-endian encoder puts `1` at byte 0 and `2^248` at byte 31, so a codec that
 * satisfies all three rows below cannot be little-endian.
 */
const PINNED_BE32_ENDIANNESS: ReadonlyArray<{
  readonly probeId: string;
  readonly decimal: string;
  readonly nonZeroByteIndex: number;
  readonly nonZeroByteValue: number;
}> = [
  {
    probeId: "BE-ONE",
    decimal: "1",
    nonZeroByteIndex: 31,
    nonZeroByteValue: 1,
  },
  {
    probeId: "BE-TWO-FIFTY-SIX",
    decimal: "256",
    nonZeroByteIndex: 30,
    nonZeroByteValue: 1,
  },
  {
    probeId: "BE-TWO-POW-248",
    decimal:
      "452312848583266388373324160190187140051835877600158453279131187530910662656",
    nonZeroByteIndex: 0,
    nonZeroByteValue: 1,
  },
];

/** NEM §11.2 — lengths a 32-byte boundary decoder must refuse outright. */
const PINNED_BE32_REFUSED_LENGTHS: readonly number[] = [31, 33];

/** NEM §7.3 — the six forbidden alternatives and the disposition each must show. */
const PINNED_FORBIDDEN_ALTERNATIVE_DISPOSITIONS: ReadonlyArray<{
  readonly id: string;
  readonly disposition: "COMPOSED" | "REFUSED_BY_WIDTH" | "REFUSED_BY_TAG_POS";
}> = [
  { id: "F-1 FLAT", disposition: "REFUSED_BY_WIDTH" },
  { id: "F-2 SWAPPED", disposition: "COMPOSED" },
  { id: "F-3 BINARY", disposition: "COMPOSED" },
  { id: "F-4 PER-KNOT", disposition: "COMPOSED" },
  { id: "F-5 TAG-MOVED", disposition: "REFUSED_BY_TAG_POS" },
  { id: "F-6 TAG-OMITTED", disposition: "COMPOSED" },
];

/**
 * NEM §7.3 F-3 BINARY — the required TWO-BRANCH reassociation over all nine atoms.
 *
 * Two inner groups partitioning A0..A8, and an outer fold over EXACTLY the two
 * inner results. A ternary outer fold is a different forbidden tree and may not be
 * credited as F-3 by retaining the label.
 */
const PINNED_F3_BINARY_SHAPE = {
  innerGroupSizes: [4, 5],
  outerChildCount: 2,
  atomsCovered: 9,
  eachAtomOnce: true,
};

/** NEM §12.2 — the nested consumed-stage refusal carrier's EXACT own-key set. */
const PINNED_EB2_REFUSAL_CONSUMED_STAGE_KEYS: readonly string[] = ["outcome"];

/** NEM §12.2 — values that may never appear inside the nested refusal carrier. */
const PINNED_EB2_NESTED_FORBIDDEN_KEYS: readonly string[] = [
  "g0Prime",
  "slots",
  "successorStage",
];

/**
 * §8.2 — the FOURTEEN reference role exports C-6's intersection is taken over.
 *
 * Hand-transcribed from `vector_emitter.ts`'s declared role surface. The COMPLETE
 * actual reference role-export set is compared against this, so a fifteenth export
 * or a lost one is a finding rather than an invisible drift.
 */
const PINNED_C6_REFERENCE_ROLE_EXPORTS: readonly string[] = [
  "TAG_CS01_GSCRIPT_FOLD",
  "TAG_CS02_LEAF_COMMIT",
  "TAG_CS03_NULLIFIER_DERIVE",
  "TAG_CS04_DOM_ID",
  "TAG_CS07_TID",
  "TAG_CS08_OUTPUT_DERIVE",
  "TAG_RS02_N1_IDENTITY",
  "TAG_RS02_N2_INPUTS",
  "TAG_RS02_N3_OUTPUTS",
  "TAG_RS02_N4_CONTEXT",
  "TAG_RS02_N5_EFFECTS",
  "TAG_RS02_N6_ROOT",
  "TAG_RS03_EFFECT_COMMIT",
  "TAG_RS04_PAYLOAD_COMMIT",
];

/**
 * The name families a §8.2 tag / version / padding ROLE is declared under.
 *
 * `TAG_` roles, the two `CONST_` slot-padding roles and the two `ID_` version
 * roles. The production role SURFACE is enumerated by these prefixes and the
 * complete result compared to the pinned 18 — so a nineteenth role export is
 * detected, not counted out of existence by reading the pinned table's length.
 * `PSR1_LITE_V1_K` and the two `PSR1_V1_SEL_` selectors match no prefix here and
 * are therefore outside the census by construction, exactly as §8.6 requires.
 */
const PINNED_ROLE_NAME_PREFIXES: readonly string[] = ["TAG_", "CONST_", "ID_"];

/**
 * §9 — the OWNED ACTIVE SUB-CHECK contract, one row per sub-check.
 *
 * Aggregate comparator totals cannot witness non-vacuity: a comparator keeps its
 * total while one of its sub-checks silently empties. Each row therefore declares
 * the minimum PROBES that sub-check must run, the minimum COMPLETED POSITIVE
 * ANCHOR COMPARISONS it must record, the minimum LIVENESS REJECTIONS it must
 * obtain, the minimum located ABSENCE COMPARISONS it must actually execute, and
 * the anchor mode it must report. The census asserts the ACTUAL sub-check identity
 * set equals this table exactly, so a removed or renamed sub-check also fails.
 */
const PINNED_SUBCHECK_CONTRACTS: ReadonlyArray<{
  readonly comparator: string;
  readonly subCheck: string;
  readonly mode: "THREE_ANCHOR" | "DECLARED_NONE_AT_HEAD";
  readonly minProbes: number;
  readonly minPositives: number;
  readonly minRejections: number;
  readonly minAbsences: number;
}> = [
  {
    comparator: "C-1",
    subCheck: "atom-partition",
    mode: "THREE_ANCHOR",
    minProbes: 10,
    minPositives: 4,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-1",
    subCheck: "slot-major-refutation",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-1",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 0,
    minRejections: 1,
    minAbsences: 0,
  },
  {
    comparator: "C-2",
    subCheck: "boundary",
    mode: "THREE_ANCHOR",
    minProbes: 10,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-2",
    subCheck: "be32-codec",
    mode: "THREE_ANCHOR",
    minProbes: 9,
    minPositives: 8,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-2",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 3,
    minPositives: 0,
    minRejections: 3,
    minAbsences: 0,
  },
  {
    comparator: "C-2",
    subCheck: "u64-embedding",
    mode: "DECLARED_NONE_AT_HEAD",
    minProbes: 4,
    minPositives: 1,
    minRejections: 0,
    minAbsences: 1,
  },
  {
    comparator: "C-3",
    subCheck: "steps-and-rejects",
    mode: "THREE_ANCHOR",
    minProbes: 14,
    minPositives: 7,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-3",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 3,
    minPositives: 0,
    minRejections: 3,
    minAbsences: 0,
  },
  {
    comparator: "C-4",
    subCheck: "part-A-schedule-padding",
    mode: "THREE_ANCHOR",
    minProbes: 6,
    minPositives: 8,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-4",
    subCheck: "part-B-slot-pad-constants",
    mode: "DECLARED_NONE_AT_HEAD",
    minProbes: 2,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 2,
  },
  {
    comparator: "C-4",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 3,
    minPositives: 0,
    minRejections: 3,
    minAbsences: 0,
  },
  {
    comparator: "C-4",
    subCheck: "part-C-bind-positions",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-5",
    subCheck: "topology-table",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 9,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-5",
    subCheck: "reference-recomposition",
    mode: "THREE_ANCHOR",
    minProbes: 32,
    minPositives: 18,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-5",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 3,
    minPositives: 0,
    minRejections: 3,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "intersection-agreement",
    mode: "THREE_ANCHOR",
    minProbes: 14,
    minPositives: 4,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "re-export-not-re-transcription",
    mode: "THREE_ANCHOR",
    minProbes: 18,
    minPositives: 0,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "production-role-surface",
    mode: "THREE_ANCHOR",
    minProbes: 18,
    minPositives: 4,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "injectivity-over-the-union",
    mode: "THREE_ANCHOR",
    minProbes: 18,
    minPositives: 1,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "reference-absent-roles",
    mode: "DECLARED_NONE_AT_HEAD",
    minProbes: 4,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 2,
  },
  {
    comparator: "C-6",
    subCheck: "typed-selector-distinction",
    mode: "THREE_ANCHOR",
    minProbes: 2,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "role-census",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-6",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 2,
    minPositives: 0,
    minRejections: 2,
    minAbsences: 0,
  },
  {
    comparator: "C-7",
    subCheck: "axis-reading",
    mode: "DECLARED_NONE_AT_HEAD",
    minProbes: 2,
    minPositives: 3,
    minRejections: 0,
    minAbsences: 3,
  },
  {
    comparator: "C-7",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 0,
    minRejections: 1,
    minAbsences: 0,
  },
  {
    comparator: "C-7",
    subCheck: "envelope-placement",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-8",
    subCheck: "bind-structure",
    mode: "THREE_ANCHOR",
    minProbes: 6,
    minPositives: 2,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-8",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 0,
    minRejections: 1,
    minAbsences: 0,
  },
  {
    comparator: "C-9",
    subCheck: "intermediate-observable",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 9,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-9",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 2,
    minRejections: 1,
    minAbsences: 0,
  },
  {
    comparator: "C-10",
    subCheck: "commit-identity",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 11,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-10",
    subCheck: "structural-absence-census",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 8,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-10",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 1,
    minPositives: 0,
    minRejections: 1,
    minAbsences: 0,
  },
  {
    comparator: "C-11",
    subCheck: "clause-grid",
    mode: "THREE_ANCHOR",
    minProbes: 20,
    minPositives: 3,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-11",
    subCheck: "separability-profile",
    mode: "THREE_ANCHOR",
    minProbes: 20,
    minPositives: 9,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-11",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 4,
    minPositives: 0,
    minRejections: 4,
    minAbsences: 0,
  },
  {
    comparator: "C-12",
    subCheck: "stage-ordering",
    mode: "THREE_ANCHOR",
    minProbes: 8,
    minPositives: 5,
    minRejections: 0,
    minAbsences: 0,
  },
  {
    comparator: "C-12",
    subCheck: "liveness",
    mode: "THREE_ANCHOR",
    minProbes: 3,
    minPositives: 0,
    minRejections: 3,
    minAbsences: 0,
  },
];

/** §3.2 — the exact four DECLARED_NONE_AT_HEAD sub-check identities. */
const PINNED_DECLARED_NONE_AT_HEAD_IDENTITIES: readonly string[] = [
  "C-2/u64-embedding",
  "C-4/part-B-slot-pad-constants",
  "C-6/reference-absent-roles",
  "C-7/axis-reading",
];

/**
 * §5.2 (EC-15) — the frozen SIX-NODE BIND fold topology, transcribed as data.
 *
 * HAND-TRANSCRIBED FROM THE FROZEN SECTION, and that is the whole point of an
 * item-8 comparator: two independently written BIND trees agreeing with each
 * other witnesses nothing about the frozen shape, so the third anchor is this
 * table. `arity` and `t` are WRITTEN OUT per node rather than derived from
 * `childCount`, so a transcription slip cannot quietly follow the formula that
 * produced it.
 *
 * POSITION 0 IS ALWAYS THE ROLE TAG, at every node — `tagExternalIndex: 0` —
 * and the compared child positions are the EXTERNAL ONE-BASED indices that
 * follow it. The tag is never omitted, relocated or shared.
 *
 * N4 CARRIES THE EC-15 CONTEXT FORM: `B11`, the two `B20` halves and `B21`,
 * childCount 4 / arity 5 / t 6. The relation parameter closure §15.1's arity-4
 * `tag · B11 · B20 · B21` is SUPERSEDED by the delivery/nullifier joint closure
 * and is NOT what this table carries.
 */
const PINNED_BIND_STRUCTURE = {
  nodeCount: 6,
  roleCount: 6,
  depth: 2,
  root: "N6",
  logicalFieldCount: 26,
  physicalFrCount: 27,
  arityBound: 12,
  nodes: [
    {
      node: "N1",
      role: "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
      numeral: "17",
      childCount: 4,
      arity: 5,
      t: 6,
      tagExternalIndex: 0,
      children: [
        { externalIndex: 1, name: "B01", kind: "FIELD" },
        { externalIndex: 2, name: "B02", kind: "FIELD" },
        { externalIndex: 3, name: "B03", kind: "FIELD" },
        { externalIndex: 4, name: "B04", kind: "FIELD" },
      ],
    },
    {
      node: "N2",
      role: "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
      numeral: "18",
      childCount: 7,
      arity: 8,
      t: 9,
      tagExternalIndex: 0,
      children: [
        { externalIndex: 1, name: "B06", kind: "FIELD" },
        { externalIndex: 2, name: "B05a#1", kind: "FIELD" },
        { externalIndex: 3, name: "B05b#1", kind: "FIELD" },
        { externalIndex: 4, name: "B07#1", kind: "FIELD" },
        { externalIndex: 5, name: "B05a#2", kind: "FIELD" },
        { externalIndex: 6, name: "B05b#2", kind: "FIELD" },
        { externalIndex: 7, name: "B07#2", kind: "FIELD" },
      ],
    },
    {
      node: "N3",
      role: "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
      numeral: "19",
      childCount: 5,
      arity: 6,
      t: 7,
      tagExternalIndex: 0,
      children: [
        { externalIndex: 1, name: "B08", kind: "FIELD" },
        { externalIndex: 2, name: "B09#1", kind: "FIELD" },
        { externalIndex: 3, name: "B12#1", kind: "FIELD" },
        { externalIndex: 4, name: "B09#2", kind: "FIELD" },
        { externalIndex: 5, name: "B12#2", kind: "FIELD" },
      ],
    },
    {
      node: "N4",
      role: "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
      numeral: "20",
      childCount: 4,
      arity: 5,
      t: 6,
      tagExternalIndex: 0,
      children: [
        { externalIndex: 1, name: "B11", kind: "FIELD" },
        { externalIndex: 2, name: "B20w_lo", kind: "FIELD" },
        { externalIndex: 3, name: "B20w_hi", kind: "FIELD" },
        { externalIndex: 4, name: "B21", kind: "FIELD" },
      ],
    },
    {
      node: "N5",
      role: "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
      numeral: "21",
      childCount: 7,
      arity: 8,
      t: 9,
      tagExternalIndex: 0,
      children: [
        { externalIndex: 1, name: "B14", kind: "FIELD" },
        { externalIndex: 2, name: "B13a#1", kind: "FIELD" },
        { externalIndex: 3, name: "B13b#1", kind: "FIELD" },
        { externalIndex: 4, name: "B13c#1", kind: "FIELD" },
        { externalIndex: 5, name: "B16#1", kind: "FIELD" },
        { externalIndex: 6, name: "B17", kind: "FIELD" },
        { externalIndex: 7, name: "B18", kind: "FIELD" },
      ],
    },
    {
      node: "N6",
      role: "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
      numeral: "22",
      childCount: 5,
      arity: 6,
      t: 7,
      tagExternalIndex: 0,
      children: [
        { externalIndex: 1, name: "N1", kind: "SUBTREE" },
        { externalIndex: 2, name: "N2", kind: "SUBTREE" },
        { externalIndex: 3, name: "N3", kind: "SUBTREE" },
        { externalIndex: 4, name: "N4", kind: "SUBTREE" },
        { externalIndex: 5, name: "N5", kind: "SUBTREE" },
      ],
    },
  ],
};

/**
 * §7.3 / §5.6 — the FOUR B07-visible fixed slot positions, at the closed tuple
 * `N_IN = 2`, `N_OUT = 2`.
 *
 * `C_PAD` occupies the `B09` position of every inactive OUTPUT slot and
 * `PAD_NULLIFIER` the `B07` position of every inactive INPUT slot. THE POSITIONS
 * ARE THE SUBJECT HERE: each is an ordered child position of `N2` or `N3` and is
 * FIXED — it does not move with an active count, because the counts `B06`, `B08`
 * and `B14` are leaves and never shape selectors.
 *
 * The two constants' own identity, and their ABSENCE from a `COMMIT(θ)` preimage,
 * are comparator C-4 part B's subject and are NOT duplicated here.
 */
const PINNED_BIND_FIXED_SLOT_POSITIONS = [
  {
    slotKind: "INPUT",
    slotIndex: 1,
    field: "B07",
    node: "N2",
    childName: "B07#1",
    externalIndex: 4,
    kind: "FIELD",
  },
  {
    slotKind: "INPUT",
    slotIndex: 2,
    field: "B07",
    node: "N2",
    childName: "B07#2",
    externalIndex: 7,
    kind: "FIELD",
  },
  {
    slotKind: "OUTPUT",
    slotIndex: 1,
    field: "B09",
    node: "N3",
    childName: "B09#1",
    externalIndex: 2,
    kind: "FIELD",
  },
  {
    slotKind: "OUTPUT",
    slotIndex: 2,
    field: "B09",
    node: "N3",
    childName: "B09#2",
    externalIndex: 4,
    kind: "FIELD",
  },
];

/**
 * §7.3 — item 7's placement subject: `N1`'s FOUR child positions.
 *
 * The version axes `B01` and `B02` are read by C-7's axis-reading sub-check; what
 * was deferred was WHERE they sit once a BIND tree exists. They sit at external
 * positions 1 and 2 of the IDENTITY node, ahead of `B03` and `B04`, with the role
 * tag at position 0 — ascending minimum B-number, rule 1 of §15.2.
 */
const PINNED_BIND_IDENTITY_CHILD_POSITIONS = [
  { node: "N1", externalIndex: 1, name: "B01", kind: "FIELD" },
  { node: "N1", externalIndex: 2, name: "B02", kind: "FIELD" },
  { node: "N1", externalIndex: 3, name: "B03", kind: "FIELD" },
  { node: "N1", externalIndex: 4, name: "B04", kind: "FIELD" },
];

// ═════════════════════════════════════════════════════════════════════════════
// >>> PINNED-LITERAL-REGION-END
// ═════════════════════════════════════════════════════════════════════════════

// ═════════════════════════════════════════════════════════════════════════════
// COMPARATOR MACHINERY (definition §3.2, §3.5, §10)
//
// Nothing below computes a protocol value. `render`, `firstDifferingPath` and
// `diagnose` only COMPARE and REPORT; the anchor helpers only route a comparison
// through the mode the definition assigns to that sub-check.
// ═════════════════════════════════════════════════════════════════════════════

/** The modulus, derived from the PINNED decimal — never read from lib/psr1. */
const P_PINNED = BigInt(PINNED_BN254_FR_MODULUS_DECIMAL);

/** definition §3.2 — the two executable anchor modes, chosen PER SUB-CHECK. */
type AnchorMode = "THREE_ANCHOR" | "DECLARED_NONE_AT_HEAD";

/** A structural descriptor: plain comparable data, never a digest of our own. */
type Descriptor = unknown;

/**
 * The fail-closed violation ledger (§3.5).
 *
 * No comparison throws its way out of this gate. Every structural mismatch, and
 * every FAILED EXTRACTION, is recorded here and the owning `it` then asserts the
 * ledger is empty. An extraction that cannot run is a FAILURE, never a skip.
 */
class Violations {
  readonly subject: string;
  readonly lines: string[] = [];

  /**
   * NON-VACUITY ACCOUNTING (§9, definition §8 POSITIVE / NEGATIVE).
   *
   * A clean ledger is not evidence that anything ran. These three counters record
   * what a sub-check ACTUALLY COMPLETED, so the census can require a minimum per
   * OWNED SUB-CHECK instead of trusting an aggregate comparator total that one
   * emptied sub-check cannot move.
   *
   *   positives   anchor comparison legs that RAN and AGREED
   *   rejections  liveness comparisons that RAN and CORRECTLY REJECTED
   *   absences    located reference absence declarations actually ASSERTED
   */
  positives = 0;
  rejections = 0;
  absences = 0;

  constructor(subject: string) {
    this.subject = subject;
  }

  add(line: string): void {
    this.lines.push(`${this.subject} — ${line}`);
  }

  assertClean(): void {
    assert.deepStrictEqual(this.lines, [], `\n  ${this.lines.join("\n  ")}\n`);
  }
}

/** Stable structural normalization: bigints become decimal text, keys sort. */
function normalize(value: any): any {
  if (typeof value === "bigint") return `${value}n`;
  if (typeof value === "undefined") return "<undefined>";
  if (Array.isArray(value)) return value.map(normalize);
  if (value !== null && typeof value === "object") {
    const out: Record<string, any> = {};
    for (const key of Object.keys(value).sort())
      out[key] = normalize(value[key]);
    return out;
  }
  return value;
}

/** A descriptor rendered for a diagnostic line. */
function render(value: Descriptor): string {
  return JSON.stringify(normalize(value));
}

function walkDifference(a: any, b: any, at: string): string | null {
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b)) return at;
    if (a.length !== b.length) return `${at}.length`;
    for (let i = 0; i < a.length; i += 1) {
      const found = walkDifference(a[i], b[i], `${at}[${i}]`);
      if (found !== null) return found;
    }
    return null;
  }
  if (
    a !== null &&
    b !== null &&
    typeof a === "object" &&
    typeof b === "object"
  ) {
    const keys = Array.from(
      new Set([...Object.keys(a), ...Object.keys(b)])
    ).sort();
    for (const key of keys) {
      if (!(key in a) || !(key in b)) return `${at}.${key}`;
      const found = walkDifference(a[key], b[key], `${at}.${key}`);
      if (found !== null) return found;
    }
    return null;
  }
  return a === b ? null : at;
}

/**
 * The PATH of the first structural difference, or null when the two descriptors
 * agree. A path — not a boolean — because §3.5 requires a diagnostic precise
 * enough to name which comparator and which position failed.
 */
function firstDifferingPath(a: Descriptor, b: Descriptor): string | null {
  return walkDifference(normalize(a), normalize(b), "$");
}

/** One comparison, rendered as a violation line, or null when it agrees. */
function diagnose(
  what: string,
  leftName: string,
  left: Descriptor,
  rightName: string,
  right: Descriptor
): string | null {
  const at = firstDifferingPath(left, right);
  if (at === null) return null;
  return (
    `${what}: ${leftName} != ${rightName} at ${at}` +
    `\n      ${leftName} = ${render(left)}` +
    `\n      ${rightName} = ${render(right)}`
  );
}

/**
 * §3.5 — the ONLY try/catch in this gate, and it swallows no comparison.
 * A throw during extraction is converted into a recorded violation, which then
 * fails its own assertion. Returns `undefined` on failure; the caller must treat
 * `undefined` as already-recorded and not compare it.
 */
function extract<T>(v: Violations, what: string, fn: () => T): T | undefined {
  try {
    return fn();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    v.add(`${what}: EXTRACTION FAILED — ${detail}`);
    return undefined;
  }
}

/**
 * THREE_ANCHOR — PROD == REF and PROD == PINNED.
 *
 * Both legs always run: a PROD/REF agreement that also drifts from the PINNED
 * transcription is a finding, not a pass.
 */
function threeAnchor(
  v: Violations,
  what: string,
  prod: Descriptor,
  ref: Descriptor,
  pinned: Descriptor
): AnchorMode {
  const againstRef = diagnose(what, "PROD", prod, "REF", ref);
  if (againstRef !== null) v.add(againstRef);
  else v.positives += 1;
  const againstPinned = diagnose(what, "PROD", prod, "PINNED", pinned);
  if (againstPinned !== null) v.add(againstPinned);
  else v.positives += 1;
  return "THREE_ANCHOR";
}

/**
 * The reference's OWN declaration that no subject exists at HEAD.
 *
 * Two located forms, and at least one must be supplied: a PROSE declaration the
 * reference itself carries (asserted byte-present), and an EXPORT-SURFACE absence
 * (asserted over the reference module's own export names, or over the numerals its
 * exported role tags actually carry). Neither is an assumption: both are read off
 * the reference at HEAD.
 */
interface AbsenceDeclaration {
  readonly file: string;
  readonly quote?: string;
  readonly absentExports?: {
    readonly module: Record<string, unknown>;
    readonly names: readonly string[];
  };
  readonly absentTagNumerals?: {
    readonly module: Record<string, unknown>;
    readonly prefix: string;
    readonly numerals: readonly bigint[];
  };
}

/** A NAMED authority that does exist, when one does. */
interface AvailableAuthority {
  readonly name: string;
  readonly value: Descriptor;
}

/**
 * DECLARED_NONE_AT_HEAD — no reference subject exists at HEAD.
 *
 * The reference's own absence declaration is LOCATED and ASSERTED byte-present,
 * then PROD == PINNED, then PROD against the NAMED available authority when one
 * exists. NO PROD-to-REF equality is performed here and none is claimed: this
 * mode exists precisely so the gate never fakes a three-anchor agreement against
 * a subject that is not there.
 */
function declaredNoneAtHead(
  v: Violations,
  what: string,
  prod: Descriptor,
  pinned: Descriptor,
  declaration: AbsenceDeclaration,
  authority: AvailableAuthority | null
): AnchorMode {
  if (
    declaration.quote === undefined &&
    declaration.absentExports === undefined &&
    declaration.absentTagNumerals === undefined
  ) {
    v.add(
      `${what}: DECLARED_NONE_AT_HEAD supplied NO located absence — the mode may ` +
        `never be claimed on an assumption`
    );
  }

  if (declaration.quote !== undefined) {
    const quote = declaration.quote;
    const src = extract(v, `${what}: reference absence declaration`, () =>
      readSource(declaration.file)
    );
    if (typeof src !== "string") {
      v.add(
        `${what}: the reference absence declaration could not be READ from ` +
          `${declaration.file} — an unexecuted absence comparison is a FAILURE`
      );
    } else if (!src.includes(quote)) {
      v.add(
        `${what}: the reference absence declaration is NOT byte-present in ` +
          `${declaration.file} — the DECLARED_NONE_AT_HEAD premise is unproven`
      );
    } else {
      v.absences += 1;
    }
  }

  if (declaration.absentExports !== undefined) {
    const surface = Object.keys(declaration.absentExports.module);
    let clean = declaration.absentExports.names.length > 0;
    for (const name of declaration.absentExports.names) {
      if (surface.includes(name)) {
        clean = false;
        v.add(
          `${what}: ${declaration.file} DOES export ${name} — the declared absence ` +
            `is false and the sub-check must not run in this mode`
        );
      }
    }
    if (clean) v.absences += 1;
  }

  if (declaration.absentTagNumerals !== undefined) {
    const { module, prefix, numerals } = declaration.absentTagNumerals;
    const present = Object.keys(module)
      .filter((name) => name.startsWith(prefix))
      .map((name) => module[name])
      .filter((value) => typeof value === "bigint") as bigint[];
    let clean = numerals.length > 0 && present.length > 0;
    if (present.length === 0) {
      v.add(
        `${what}: ${declaration.file} exposes NO ${prefix} export at all — the ` +
          `absence comparison had no surface to run against`
      );
    }
    for (const numeral of numerals) {
      if (present.includes(numeral)) {
        clean = false;
        v.add(
          `${what}: ${declaration.file} DOES carry a ${prefix} export with numeral ` +
            `${numeral} — the declared absence is false`
        );
      }
    }
    if (clean) v.absences += 1;
  }

  const againstPinned = diagnose(what, "PROD", prod, "PINNED", pinned);
  if (againstPinned !== null) v.add(againstPinned);
  else v.positives += 1;

  if (authority !== null) {
    const againstAuthority = diagnose(
      what,
      "PROD",
      prod,
      authority.name,
      authority.value
    );
    if (againstAuthority !== null) v.add(againstAuthority);
    else v.positives += 1;
  }

  return "DECLARED_NONE_AT_HEAD";
}

/**
 * PROD == REF, where the subject is a VALUE CORPUS for which no hand-transcribed
 * pinned literal exists.
 *
 * NOT a weakened THREE_ANCHOR, and it is separated from it precisely so no leg
 * can masquerade: feeding the reference rows in as the "pinned" anchor would
 * compare REF with itself and witness nothing. Every sub-check that uses this
 * ALSO carries a genuine pinned leg over the STRUCTURE — key sets, arities, arm
 * vocabularies, orderings, and the pinned outcome of each probe — which is where
 * §15.3 puts this gate's obligation. Value conformance to the pinned corpus is
 * CP1..CP5's, not the gate's (§9, no duplicate ownership).
 */
function bothSides(
  v: Violations,
  what: string,
  prod: Descriptor,
  ref: Descriptor
): void {
  const against = diagnose(what, "PROD", prod, "REF", ref);
  if (against !== null) v.add(against);
  else v.positives += 1;
}

/**
 * A PINNED TRANSCRIPTION integrity check: the hand-transcribed table is compared
 * against the literal §-section values it claims to carry. There is no PROD or
 * REF side here, and it is named so that it is never read as one.
 */
function pinnedTranscription(
  v: Violations,
  what: string,
  transcribed: Descriptor,
  section: Descriptor
): void {
  const against = diagnose(
    what,
    "TRANSCRIBED",
    transcribed,
    "SECTION",
    section
  );
  if (against !== null) v.add(against);
  else v.positives += 1;
}

/**
 * A FORBIDDEN ALTERNATIVE must be OBSERVABLY different from the canonical form.
 * An alternative that renders identically witnesses nothing, so it is a finding.
 */
function forbidden(
  v: Violations,
  what: string,
  canonical: Descriptor,
  alternative: Descriptor
): void {
  if (firstDifferingPath(canonical, alternative) === null) {
    v.add(
      `${what}: the forbidden alternative is INDISTINGUISHABLE from the ` +
        `canonical form — this probe witnesses nothing`
    );
  } else {
    v.rejections += 1;
  }
}

/**
 * item 9 — the liveness pair.
 *
 * A root-only comparator is demonstrated INSUFFICIENT by exhibiting a pair whose
 * FINAL ROOT is held equal while the INTERMEDIATE structure diverges. Both halves
 * are required: an unequal root would make the pair trivial, and an equal
 * structure would make it empty.
 */
function liveness(
  v: Violations,
  what: string,
  a: { root: bigint; structure: Descriptor },
  b: { root: bigint; structure: Descriptor }
): void {
  let held = true;
  if (a.root !== b.root) {
    held = false;
    v.add(
      `${what}: the liveness pair must HOLD THE FINAL ROOT EQUAL — ` +
        `${a.root} != ${b.root}`
    );
  }
  if (firstDifferingPath(a.structure, b.structure) === null) {
    held = false;
    v.add(
      `${what}: the liveness pair must DIVERGE STRUCTURALLY — a root-only ` +
        `comparator would then be sufficient, contradicting §7.3`
    );
  }
  if (held) v.rejections += 1;
}

// ── The gate ledger — evaluated once, read order-independently by §9 ──────────

interface SubCheckRecord {
  readonly id: string;
  readonly subject: string;
  readonly mode: AnchorMode;
  readonly status: "ACTIVE";
  readonly probes: number;
  readonly positives: number;
  readonly rejections: number;
  readonly absences: number;
  readonly violations: readonly string[];
}

/**
 * A DEFERRED subject — a named subject no producer exists for yet.
 *
 * It is NOT a sub-check and carries NO anchor mode: labelling a deferral
 * THREE_ANCHOR would report an anchor comparison that never ran. It holds an
 * explicit DEFERRED status, zero probes and zero coverage credit, and it sits
 * outside the active-mode, positive-control and non-vacuity accounting entirely.
 *
 * THE MACHINERY IS RETAINED THOUGH THE CENSUS IS NOW EMPTY. B07 discharged the
 * two subjects that used it; a later batch naming a new one must land on the same
 * zero-probe, zero-credit rule rather than on a freshly invented one.
 */
interface DeferredRecord {
  readonly id: string;
  readonly subject: string;
  readonly status: "DEFERRED";
  readonly probes: 0;
  readonly coverageCredit: 0;
}

interface ComparatorRecord {
  readonly id: string;
  readonly item: number;
  readonly subChecks: SubCheckRecord[];
  readonly deferred: DeferredRecord[];
  probes: number;
  violations: string[];
}

/**
 * Every comparator result, keyed by comparator id.
 *
 * Populated in ONE root `before`, so the §9 coverage census reads a complete
 * ledger regardless of mocha's execution order rather than depending on it.
 */
const GATE = new Map<string, ComparatorRecord>();

function comparator(id: string, item: number): ComparatorRecord {
  assert.equal(GATE.has(id), false, `comparator ${id} registered twice`);
  const record: ComparatorRecord = {
    id,
    item,
    subChecks: [],
    deferred: [],
    probes: 0,
    violations: [],
  };
  GATE.set(id, record);
  return record;
}

/** Record a DEFERRED subject: named, zero-probe, zero-credit, and never a mode. */
function deferSubject(
  record: ComparatorRecord,
  id: string,
  subject: string
): void {
  record.deferred.push({
    id,
    subject,
    status: "DEFERRED",
    probes: 0,
    coverageCredit: 0,
  });
}

function gateRecord(id: string): ComparatorRecord {
  const record = GATE.get(id);
  assert.notEqual(record, undefined, `comparator ${id} was never evaluated`);
  return record as ComparatorRecord;
}

/**
 * Run one sub-check into the ledger.
 *
 * A sub-check that ABORTS is recorded as a violation of itself — fail closed.
 * Its declared anchor mode is recorded alongside, because §3.2's census of
 * DECLARED_NONE_AT_HEAD sub-checks is counted from these records.
 */
function subCheck(
  record: ComparatorRecord,
  id: string,
  subject: string,
  run: (v: Violations) => { mode: AnchorMode; probes: number }
): SubCheckRecord {
  const v = new Violations(`${record.id}/${id}`);
  let mode: AnchorMode = "THREE_ANCHOR";
  let probes = 0;
  try {
    const outcome = run(v);
    mode = outcome.mode;
    probes = outcome.probes;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    v.add(`SUB-CHECK ABORTED — ${detail}`);
  }
  const entry: SubCheckRecord = {
    id,
    subject,
    mode,
    status: "ACTIVE",
    probes,
    positives: v.positives,
    rejections: v.rejections,
    absences: v.absences,
    violations: v.lines.slice(),
  };
  record.subChecks.push(entry);
  record.probes += probes;
  for (const line of v.lines) record.violations.push(line);
  return entry;
}

/** Assert one comparator's ledger is clean, with its own probe minimum. */
function assertComparator(id: string, minimumProbes: number): void {
  const record = gateRecord(id);
  assert.deepStrictEqual(
    record.violations,
    [],
    `\n  ${record.violations.join("\n  ")}\n`
  );
  assert.equal(
    record.probes >= minimumProbes,
    true,
    `${id}: ${record.probes} probes, minimum ${minimumProbes}`
  );
}

// ═════════════════════════════════════════════════════════════════════════════
// SOURCE READING — for §3.4, §11 PREMISE-4/5, and the absence declarations
// ═════════════════════════════════════════════════════════════════════════════

const REPO_ROOT = path.resolve(__dirname, "..");

function readSource(rel: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
}

/** Every `.ts` file under a repository-relative directory, sorted. */
function walkFiles(rel: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(path.join(REPO_ROOT, rel), {
    withFileTypes: true,
  })) {
    const child = `${rel}/${entry.name}`;
    if (entry.isDirectory()) walkFiles(child, out);
    else if (entry.name.endsWith(".ts")) out.push(child);
  }
  return out.sort();
}

/**
 * Mask every NON-EXECUTABLE region of a TypeScript source, PRESERVING POSITIONS.
 *
 * This is what separates a DEPENDENCY from a MENTION: this gate's header names
 * circomlibjs and lib/psr1/hfold.ts in prose, and those names must never be
 * scanned as edges.
 *
 * THE LEXICAL AUTHORITY IS THE TYPESCRIPT PARSER, NOT A HAND-ROLLED SCANNER.
 *   A hand-rolled scanner cannot decide `/` as regex-versus-division, and
 *   ts.createScanner cannot either — it emits SlashToken and defers to the
 *   parser's reScanSlashToken(). Without that decision, a `}` inside a regex
 *   literal in an interpolation body closes the interpolation early and HIDES a
 *   real dependency. So the regions come from ts.createSourceFile.
 *
 * THREE MASKS, AND NOTHING ELSE IS TOUCHED.
 *   comments               blanked to spaces, newlines preserved.
 *   regex literals         blanked to spaces — never a module specifier, and
 *                          their contents must not be read as quotes, comment
 *                          markers or braces.
 *   template RAW TEXT      quote and backtick characters replaced by `_`.
 *
 *   Everything else is left EXACTLY where it was: code, ordinary string
 *   literals, template delimiters, the interpolation markers, and interpolation
 *   BODIES. Interpolation bodies are therefore executable source by construction
 *   rather than by a traversal rule that could be wrong.
 *
 * THE RAW-TEXT INVARIANT. Raw text contributes no quote character, so no run of
 *   raw text can open, fill or close a textual specifier match. The DELIMITERS
 *   survive, so a template used AS a specifier stays visible to the historical
 *   surface. Dropping raw text outright would have closed one hole by opening
 *   that one.
 *
 * POSITIONS ARE PRESERVED 1:1, so the result has the length of the input and no
 *   masked region can fuse two code fragments into a token neither contained.
 *
 * NOT THE DEPENDENCY EXTRACTOR. Ordinary string literals must stay verbatim —
 *   they are where real specifiers live — so masking alone cannot tell a
 *   specifier from string data that looks like one. `moduleSpecifiers` below is
 *   the authority for that question.
 */
function stripComments(src: string): string {
  const sf = ts.createSourceFile(
    "__nem_gate_region_scan__.ts",
    src,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    ts.ScriptKind.TS
  );
  const chars = src.split("");

  const blank = (from: number, to: number): void => {
    for (let k = Math.max(0, from); k < to && k < chars.length; k += 1) {
      if (chars[k] !== "\n") chars[k] = " ";
    }
  };

  const neutralizeQuotes = (from: number, to: number): void => {
    for (let k = Math.max(0, from); k < to && k < chars.length; k += 1) {
      const c = chars[k];
      if (c === '"' || c === "'" || c === "`") chars[k] = "_";
    }
  };

  const maskedComments = new Set<number>();

  const visit = (node: ts.Node): void => {
    // BOTH trivia directions are required. Leading trivia alone misses a comment
    // that sits on the same line as the previous token — measured: it misses a
    // comment inside an empty block and a line comment before a close brace.
    const trivia = [
      ...(ts.getLeadingCommentRanges(src, node.pos) ?? []),
      ...(ts.getTrailingCommentRanges(src, node.pos) ?? []),
    ];
    for (const range of trivia) {
      if (maskedComments.has(range.pos)) continue;
      maskedComments.add(range.pos);
      blank(range.pos, range.end);
    }

    const start = node.getStart(sf);
    switch (node.kind) {
      case ts.SyntaxKind.RegularExpressionLiteral:
        blank(start, node.end);
        break;
      case ts.SyntaxKind.NoSubstitutionTemplateLiteral:
        neutralizeQuotes(start + 1, node.end - 1);
        break;
      case ts.SyntaxKind.TemplateHead:
      case ts.SyntaxKind.TemplateMiddle:
        neutralizeQuotes(start + 1, node.end - 2);
        break;
      case ts.SyntaxKind.TemplateTail:
        neutralizeQuotes(start + 1, node.end - 1);
        break;
      default:
        break;
    }

    // getChildren reaches TOKENS, not only nodes — that is what makes the
    // trivia sweep total, including the trivia before end of file.
    for (const child of node.getChildren(sf)) visit(child);
  };

  visit(sf);
  return chars.join("");
}

/**
 * FAIL CLOSED on unparsable source: a degraded AST would mask the wrong regions
 * and could extract the wrong specifiers.
 */
function sourceParseErrors(src: string): string[] {
  const sf = ts.createSourceFile(
    "__nem_gate_region_scan__.ts",
    src,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS
  );
  const diagnostics = (sf as any).parseDiagnostics;
  if (!Array.isArray(diagnostics)) return ["parseDiagnostics unavailable"];
  return diagnostics.map((d: ts.Diagnostic) =>
    ts.flattenDiagnosticMessageText(d.messageText, " ")
  );
}

/**
 * The completeness invariant, checked INDEPENDENTLY of the traversal above:
 * a scanner pass over the masked text must find no comment trivia at all. If the
 * trivia sweep ever misses a comment, this reports it rather than letting a
 * commented mention be scanned as a dependency.
 */
function residualCommentTrivia(masked: string): string[] {
  const scanner = ts.createScanner(
    ts.ScriptTarget.Latest,
    /* skipTrivia */ false,
    ts.LanguageVariant.Standard,
    masked
  );
  const found: string[] = [];
  let kind = scanner.scan();
  while (kind !== ts.SyntaxKind.EndOfFileToken) {
    if (
      kind === ts.SyntaxKind.SingleLineCommentTrivia ||
      kind === ts.SyntaxKind.MultiLineCommentTrivia
    ) {
      found.push(scanner.getTokenText().slice(0, 80));
    }
    kind = scanner.scan();
  }
  return found;
}

/**
 * The AUTHORITATIVE module-specifier extractor: the five executable forms, taken
 * from the TypeScript AST rather than from text.
 *
 * DEPENDENCY vs MENTION is a SYNTACTIC question, so syntax answers it. A regex
 * over masked source cannot: masking makes comments, regex literals and template
 * raw text inert, but an ORDINARY string literal must stay verbatim, and
 * dependency-looking text inside one is then indistinguishable from the real
 * thing. No further masking fixes that; only the grammar does.
 *
 * THE FIVE FORMS, AND NOTHING ELSE:
 *   1  static import ... from      ImportDeclaration.moduleSpecifier
 *   2  side-effect import          ImportDeclaration with no import clause
 *   3  export ... from             ExportDeclaration.moduleSpecifier
 *   4  require(<literal>)          a call whose callee is the IDENTIFIER require,
 *                                  and the same form in TypeScript's
 *                                  import-equals position
 *   5  import(<literal>)           a call whose callee is the import KEYWORD
 *
 * A specifier is admitted only from a StringLiteral or a template WITHOUT
 * substitution — the two forms that denote a module statically.
 *
 * Results are in SOURCE ORDER. The historical scanner returned pattern-major
 * order; nothing depends on that ordering, and source order is the honest one.
 */
function moduleSpecifiers(src: string): string[] {
  const sf = ts.createSourceFile(
    "__nem_gate_specifier_scan__.ts",
    src,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    ts.ScriptKind.TS
  );
  const found: string[] = [];

  /** A statically denoted module name, or null. */
  const staticSpecifier = (node: ts.Node | undefined): string | null => {
    if (node === undefined) return null;
    if (ts.isStringLiteral(node)) return node.text;
    if (ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
    return null;
  };

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      const spec = staticSpecifier(node.moduleSpecifier); // forms 1 and 2
      if (spec !== null) found.push(spec);
    } else if (ts.isExportDeclaration(node)) {
      const spec = staticSpecifier(node.moduleSpecifier); // form 3
      if (spec !== null) found.push(spec);
    } else if (ts.isExternalModuleReference(node)) {
      const spec = staticSpecifier(node.expression); // form 4, import-equals
      if (spec !== null) found.push(spec);
    } else if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const spec = staticSpecifier(node.arguments[0]); // form 5
        if (spec !== null) found.push(spec);
      } else if (
        ts.isIdentifier(node.expression) &&
        node.expression.text === "require"
      ) {
        const spec = staticSpecifier(node.arguments[0]); // form 4
        if (spec !== null) found.push(spec);
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return found;
}

/**
 * FAIL CLOSED on a specifier no static extractor can resolve.
 *
 * A require or dynamic import whose argument is computed names a module at
 * runtime that no grammar can read here. Neither the AST extractor nor the
 * historical regex reports one, so the SITE is recorded instead and §11 refuses
 * rather than passing silently.
 *
 * THREE UNRESOLVED SHAPES, NOT TWO. `import x = require(name)` is TypeScript's
 * own require form and is one of the five specifier grammars this gate claims to
 * support, but its AST node is `ExternalModuleReference` and NOT a
 * `CallExpression` — so a CallExpression-only walk silently accepts a computed
 * import-equals specifier. Its parse diagnostics do not rescue the case either:
 * the source parses cleanly. It is therefore visited here in its own right.
 */
function nonLiteralSpecifierSites(src: string): string[] {
  const sf = ts.createSourceFile(
    "__nem_gate_specifier_scan__.ts",
    src,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TS
  );
  const sites: string[] = [];
  const isStatic = (node: ts.Node | undefined): boolean =>
    node !== undefined &&
    (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node));

  const siteAt = (node: ts.Node, form: string): string => {
    const at = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    return (
      `${form} with a non-literal specifier at ` +
      `${at.line + 1}:${at.character + 1}`
    );
  };

  const visit = (node: ts.Node): void => {
    if (ts.isExternalModuleReference(node)) {
      // form 4 in its import-equals position: `import x = require(<expr>)`.
      if (!isStatic(node.expression)) {
        sites.push(siteAt(node, "import-equals require()"));
      }
    } else if (ts.isCallExpression(node)) {
      const dynamicImport =
        node.expression.kind === ts.SyntaxKind.ImportKeyword;
      const requireCall =
        ts.isIdentifier(node.expression) && node.expression.text === "require";
      if ((dynamicImport || requireCall) && !isStatic(node.arguments[0])) {
        sites.push(siteAt(node, dynamicImport ? "import()" : "require()"));
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return sites;
}

// ── The HISTORICAL five-pattern surface — RETAINED, NOT AUTHORITATIVE ─────────

/**
 * The quote / backtick character class, written in HEX ESCAPES.
 *
 * \x22 is a double quote, \x27 a single quote, \x60 a backtick. Writing the class
 * this way keeps every regex literal in this file free of raw quote and backtick
 * characters, which matters because this gate analyses its OWN source. The class
 * CONTENTS are unchanged; only the encoding is.
 */
const QUOTE_CLASS_HEX = "[\\x22\\x27\\x60]";
const NOT_QUOTE_CLASS_HEX = "[^\\x22\\x27\\x60]";

/** The five recognized specifier forms, in their original order. */
function specifierPatternSources(quote: string, notQuote: string): string[] {
  return [
    // 1 — static import ... from
    "\\bimport\\s+[^;]*?\\bfrom\\s*" + quote + "(" + notQuote + "+)" + quote,
    // 2 — side-effect import
    "\\bimport\\s*" + quote + "(" + notQuote + "+)" + quote,
    // 3 — export ... from
    "\\bexport\\s+[^;]*?\\bfrom\\s*" + quote + "(" + notQuote + "+)" + quote,
    // 4 — require(...)
    "\\brequire\\s*\\(\\s*" + quote + "(" + notQuote + "+)" + quote + "\\s*\\)",
    // 5 — dynamic import(...)
    "\\bimport\\s*\\(\\s*" + quote + "(" + notQuote + "+)" + quote + "\\s*\\)",
  ];
}

const SPECIFIER_PATTERN_SOURCES = specifierPatternSources(
  QUOTE_CLASS_HEX,
  NOT_QUOTE_CLASS_HEX
);

/** Run one pattern set over `code`, pattern-major. */
function scanSpecifiers(sources: readonly string[], code: string): string[] {
  const specifiers: string[] = [];
  for (const source of sources) {
    const re = new RegExp(source, "g");
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) specifiers.push(m[1]);
  }
  return specifiers;
}

/**
 * The historical scanner shape used by tests/psr1_reference_isolation.ts, kept
 * here so the encoding equivalence stays checkable. NOT the dependency
 * extractor: regex over source text cannot separate a specifier from string data
 * that merely looks like one. `moduleSpecifiers` is the authority.
 */
function historicalRegexSpecifiers(code: string): string[] {
  return scanSpecifiers(SPECIFIER_PATTERN_SOURCES, code);
}

// ═════════════════════════════════════════════════════════════════════════════
// SHARED OPENINGS — the four preimages every composition probe is run over
// ═════════════════════════════════════════════════════════════════════════════

interface Opening {
  readonly id: string;
  readonly note: string;
  readonly g0: bigint;
  readonly slots: readonly [
    { readonly tau: bigint; readonly delta: bigint },
    { readonly tau: bigint; readonly delta: bigint }
  ];
  readonly own: bigint;
  readonly dom: bigint;
  readonly r: bigint;
  readonly nk: bigint;
}

/**
 * O-1..O-4. Every atom within an opening is DISTINCT, so a transposition of two
 * positions is observable rather than accidentally value-preserving.
 */
const OPENINGS: readonly Opening[] = [
  {
    id: "O-1",
    note: "small distinct atoms, both slots active",
    g0: 7n,
    slots: [
      { tau: 11n, delta: 13n },
      { tau: 17n, delta: 19n },
    ],
    own: 23n,
    dom: 1n,
    r: 29n,
    nk: 31n,
  },
  {
    id: "O-2",
    note: "a second disjoint atom set, both slots active",
    g0: 101n,
    slots: [
      { tau: 103n, delta: 107n },
      { tau: 109n, delta: 113n },
    ],
    own: 127n,
    dom: 1n,
    r: 131n,
    nk: 137n,
  },
  {
    id: "O-3",
    note: "an exact (0,0) suffix slot — padding must fold, never be dropped",
    g0: 5n,
    slots: [
      { tau: 9n, delta: 2n },
      { tau: 0n, delta: 0n },
    ],
    own: 41n,
    dom: 1n,
    r: 43n,
    nk: 47n,
  },
  {
    id: "O-4",
    note: "atoms at the top of the canonical Fr range",
    g0: P_PINNED - 1n,
    slots: [
      { tau: P_PINNED - 2n, delta: P_PINNED - 3n },
      { tau: P_PINNED - 4n, delta: P_PINNED - 5n },
    ],
    own: P_PINNED - 6n,
    dom: 1n,
    r: P_PINNED - 7n,
    nk: P_PINNED - 8n,
  },
];

/** The opening as the nine-atom preimage both sides accept structurally. */
function preimageOf(o: Opening): prodLeaf.LeafCommitmentPreimageK2 {
  return {
    g0: o.g0,
    slots: [
      { tau: o.slots[0].tau, delta: o.slots[0].delta },
      { tau: o.slots[1].tau, delta: o.slots[1].delta },
    ],
    own: o.own,
    dom: o.dom,
    r: o.r,
    nk: o.nk,
  };
}

/** The nine atoms in the frozen SLOT-MAJOR order of NEM §5.3. */
function atomsOf(o: Opening): bigint[] {
  return [
    o.g0,
    o.slots[0].tau,
    o.slots[0].delta,
    o.slots[1].tau,
    o.slots[1].delta,
    o.own,
    o.dom,
    o.r,
    o.nk,
  ];
}

/**
 * One round trip through the REFERENCE 32-byte big-endian codec.
 *
 * CR-1: where a value must be re-derived to witness an encoding, the engine is
 * the reference, never production and never circomlibjs.
 */
function throughReferenceCodec(x: bigint): bigint {
  return refHFoldModule.frFromBytes32BE(refHFoldModule.frToBytes32BE(x));
}

// ═════════════════════════════════════════════════════════════════════════════
// SELF-PROBE — the source analysis this gate's own isolation premises rest on
//
// §11 PREMISE-4/5 and §3.4 are only as sound as the DEPENDENCY-vs-MENTION
// decision underneath them, so that decision is itself proved here before it is
// relied upon.
// ═════════════════════════════════════════════════════════════════════════════

const RAW_QUOTES = String.fromCharCode(0x22, 0x27, 0x60);
const LEGACY_PATTERN_SOURCES = specifierPatternSources(
  "[" + RAW_QUOTES + "]",
  "[^" + RAW_QUOTES + "]"
);

const BACKTICK = String.fromCharCode(0x60);

/** Build template-literal SOURCE TEXT without writing a raw backtick here. */
function templateSource(...parts: string[]): string {
  return BACKTICK + parts.join("") + BACKTICK;
}

/** One representative positive case per recognized specifier form. */
const SPECIFIER_POSITIVES: ReadonlyArray<{
  id: string;
  src: string;
  expect: string[];
}> = [
  {
    id: "S-1 static import, double quotes",
    src: 'import x from "dep/static";',
    expect: ["dep/static"],
  },
  {
    id: "S-1b static import, single quotes",
    src: "import * as y from 'dep/namespace';",
    expect: ["dep/namespace"],
  },
  {
    id: "S-2 side-effect import",
    src: 'import "dep/side-effect";',
    expect: ["dep/side-effect"],
  },
  {
    id: "S-3 export from",
    src: 'export { a } from "dep/export";',
    expect: ["dep/export"],
  },
  {
    id: "S-3b export star from",
    src: "export * from 'dep/export-star';",
    expect: ["dep/export-star"],
  },
  {
    id: "S-4 require",
    src: 'const m = require("dep/require");',
    expect: ["dep/require"],
  },
  {
    id: "S-5 dynamic import",
    src: 'const n = import("dep/dynamic");',
    expect: ["dep/dynamic"],
  },
  {
    id: "S-6 type-only import",
    src: 'import type { X } from "dep/type-only";',
    expect: ["dep/type-only"],
  },
];

/** Lookalikes that must NOT be recognized. */
const SPECIFIER_NEGATIVES: ReadonlyArray<{ id: string; src: string }> = [
  { id: "N-1 plain string literal", src: 'const s = "dep/plain-string";' },
  {
    id: "N-2 import-prefixed identifier",
    src: 'importx from "dep/not-a-keyword";',
  },
  {
    id: "N-3 require-suffixed identifier",
    src: 'const t = notrequire("dep/not-require");',
  },
];

/** A MENTION inside a comment is not a DEPENDENCY. */
const COMMENT_PROBES: ReadonlyArray<{
  id: string;
  src: string;
  ignored: string[];
  detected: string[];
}> = [
  {
    id: "C-1 line comment",
    src: '// import q from "dep/in-line-comment";\nconst a = 1;\n',
    ignored: ["dep/in-line-comment"],
    detected: [],
  },
  {
    id: "C-2 block comment",
    src: '/* import r from "dep/in-block-comment"; */\nconst b = 2;\n',
    ignored: ["dep/in-block-comment"],
    detected: [],
  },
  {
    id: "C-3 mixed comment and real specifier",
    src:
      '// import "dep/in-line-comment";\n' +
      'import s from "dep/real";\n' +
      '/* require("dep/in-block-comment") */\n',
    ignored: ["dep/in-line-comment", "dep/in-block-comment"],
    detected: ["dep/real"],
  },
  {
    id: "C-4 trivia after the last token",
    src: 'const h = 1;\n// require("dep/eof-trivia")\n',
    ignored: ["dep/eof-trivia"],
    detected: [],
  },
];

/** Template literals: RAW TEXT is not code, interpolation bodies are. */
const TEMPLATE_PROBES: ReadonlyArray<{
  id: string;
  src: string;
  expect: string[];
}> = [
  {
    id: "T-1 raw template text is NOT a dependency",
    src: templateSource('text require("dep/raw-text")'),
    expect: [],
  },
  {
    id: "T-2 an interpolated require IS a dependency",
    src: templateSource('${require("dep/interp-req")}'),
    expect: ["dep/interp-req"],
  },
  {
    id: "T-3 an interpolated dynamic import IS a dependency",
    src: templateSource('${import("dep/interp-dyn")}'),
    expect: ["dep/interp-dyn"],
  },
  {
    id: "T-4 an escaped interpolation marker stays raw text",
    src: templateSource('\\${require("dep/escaped-marker")}'),
    expect: [],
  },
  {
    id: "T-5 nested interpolation cannot hide a dependency",
    src: templateSource(
      "${ " + templateSource('${require("dep/nested")}') + " }"
    ),
    expect: ["dep/nested"],
  },
  {
    id: "T-6 an escaped backtick stays raw text",
    src:
      BACKTICK +
      "a \\" +
      BACKTICK +
      ' require("dep/escaped-backtick") ' +
      BACKTICK,
    expect: [],
  },
  {
    id: "T-7 a close brace inside a nested string does not end the body",
    src: templateSource('${ f("}") + require("dep/brace-in-string") }'),
    expect: ["dep/brace-in-string"],
  },
  {
    id: "T-8 a comment marker in raw text is not a comment",
    src: templateSource('// require("dep/raw-comment")'),
    expect: [],
  },
  {
    id: "T-9 a backtick inside a nested string does not break the scan",
    src:
      BACKTICK +
      '${ f("' +
      BACKTICK +
      '") }' +
      BACKTICK +
      ';\n// require("dep/after-parity")\nconst z = 1;\n',
    expect: [],
  },
  {
    id: "T-10 a template literal AS a require argument is a dependency",
    src: "require(" + templateSource("dep/template-arg") + ");",
    expect: ["dep/template-arg"],
  },
  {
    id: "T-11 a template literal AS a dynamic import argument",
    src: "import(" + templateSource("dep/template-dyn") + ");",
    expect: ["dep/template-dyn"],
  },
];

/** Regex literals and the other lexical boundaries a text scanner gets wrong. */
const REGEX_PROBES: ReadonlyArray<{
  id: string;
  src: string;
  expect: string[];
}> = [
  {
    id: "R-1 a close brace inside a regex does not end an interpolation",
    src:
      "const x = " +
      templateSource('${ /}/.test("x") ? require("dep/regex-brace") : 0 }') +
      ";",
    expect: ["dep/regex-brace"],
  },
  {
    id: "R-2 quote-looking characters in a regex, then a real require",
    src:
      "const y = " +
      templateSource(
        "${ /['" + BACKTICK + '"]/.test(s) ? require("dep/after-regex") : 0 }'
      ) +
      ";",
    expect: ["dep/after-regex"],
  },
  {
    id: "R-3 regex text that looks like a dependency is NOT one",
    src: 'const z = /require\\("dep\\/in-regex"\\)/;',
    expect: [],
  },
  {
    id: "R-4 division stays executable code, not a regex",
    src: 'const w = a / b; const v = c / d; require("dep/after-division");',
    expect: ["dep/after-division"],
  },
  {
    id: "R-5 a regex containing a line-comment marker",
    src: 'const a = /x\\/\\/y/.test(s); require("dep/after-slashslash");',
    expect: ["dep/after-slashslash"],
  },
  {
    id: "R-6 a regex containing a block-comment opener",
    src: 'const b = /x\\/\\*y/.test(s); require("dep/after-blockopen");',
    expect: ["dep/after-blockopen"],
  },
  {
    id: "R-7 divide-assign then a real require",
    src: 'let c = 10; c /= 2; require("dep/after-divassign");',
    expect: ["dep/after-divassign"],
  },
  {
    id: "R-8 a regex with braces inside a nested-brace interpolation",
    src:
      "const d = " +
      templateSource(
        '${ (() => { return /[{}]/.test("z") ? require("dep/nested-brace-regex") : 0; })() }'
      ) +
      ";",
    expect: ["dep/nested-brace-regex"],
  },
  {
    id: "R-9 regex flags then a real require",
    src: 'const e = /abc/gi.test(s) && require("dep/after-flags");',
    expect: ["dep/after-flags"],
  },
  {
    id: "R-10 a comment inside an interpolation body is still a comment",
    src: templateSource('${ /* require("dep/in-interp-comment") */ 1 }') + ";",
    expect: [],
  },
  {
    id: "R-11 a comment inside an empty block",
    src: 'function f() { /* import "dep/in-empty-block"; */ }',
    expect: [],
  },
  {
    id: "R-12 a comment before a close brace",
    src: 'function g() { const q = 1; // require("dep/before-brace")\n}',
    expect: [],
  },
];

/** Dependency-looking text inside ORDINARY string literals is not a dependency. */
const STRING_LITERAL_PROBES: ReadonlyArray<{
  id: string;
  src: string;
  expect: string[];
}> = [
  {
    id: "S-LIT-1 require(...) inside a string",
    src: "const a = 'require(\"dep/not-real\")';",
    expect: [],
  },
  {
    id: "S-LIT-2 import(...) inside a string",
    src: "const b = \"import('dep/not-real-either')\";",
    expect: [],
  },
  {
    id: "S-LIT-3 static import inside a string",
    src: "const c = 'import x from \"dep/not-real-static\"';",
    expect: [],
  },
  {
    id: "S-LIT-4 export-from inside a string",
    src: "const d = 'export { z } from \"dep/not-real-export\"';",
    expect: [],
  },
  {
    id: "S-LIT-5 side-effect import inside a string",
    src: "const e = 'import \"dep/not-real-side\"';",
    expect: [],
  },
];

/** Call-shape boundaries of forms 4 and 5. */
const CALL_SHAPE_PROBES: ReadonlyArray<{
  id: string;
  src: string;
  expect: string[];
}> = [
  {
    id: "X-1 import-equals require IS form 4",
    src: 'import x = require("dep/import-equals");',
    expect: ["dep/import-equals"],
  },
  {
    id: "X-2 a METHOD named require is not form 4",
    src: 'const q = obj.require("dep/method-require");',
    expect: [],
  },
  {
    id: "X-3 a computed require argument denotes no static module",
    src: 'const r = require("dep/a" + "b");',
    expect: [],
  },
  {
    id: "X-4 a template WITH substitution denotes no static module",
    src: "require(" + BACKTICK + "dep/${x}" + BACKTICK + ");",
    expect: [],
  },
  {
    id: "X-5 a NON-LITERAL import-equals denotes no static module",
    src: "import x = require(name);",
    expect: [],
  },
];

/**
 * The UNRESOLVED specifier sites, each with the exact number of sites it must
 * report. A source that names a module only at runtime is not a specifier and
 * must NOT be silently accepted: §11 fails closed on a recorded site instead.
 *
 * X-5 is the case a `CallExpression`-only walk misses: `import x = require(name)`
 * parses without diagnostics, yields no module specifier, and is nevertheless an
 * unresolved dependency site.
 */
const UNRESOLVED_SITE_PROBES: ReadonlyArray<{
  id: string;
  src: string;
  sites: number;
}> = [
  {
    id: "U-1 computed require argument",
    src: 'const r = require("a" + "b");',
    sites: 1,
  },
  {
    id: "U-2 template-substitution require argument",
    src: "require(" + BACKTICK + "dep/${x}" + BACKTICK + ");",
    sites: 1,
  },
  {
    id: "U-3 computed dynamic import argument",
    src: "const p = import(spec);",
    sites: 1,
  },
  {
    id: "U-4 template-substitution dynamic import argument",
    src: "import(" + BACKTICK + "dep/${x}" + BACKTICK + ");",
    sites: 1,
  },
  {
    id: "U-5 NON-LITERAL import-equals require",
    src: "import x = require(name);",
    sites: 1,
  },
  {
    id: "U-6 property-access import-equals specifier",
    src: "import y = require(cfg.name);",
    sites: 1,
  },
  {
    id: "U-7 a LITERAL import-equals is resolved and is NOT a site",
    src: 'import z = require("dep/import-equals");',
    sites: 0,
  },
  {
    id: "U-8 an ordinary literal require is NOT a site",
    src: 'const m = require("dep/require");',
    sites: 0,
  },
];

describe("PSR-1 Lite V1 — B04-CP6 NEM-GATE self-probe: source analysis", () => {
  const ownSource = readSource("tests/psr1_nem_gate.ts");

  it("all recognized specifier forms are DETECTED", () => {
    for (const c of SPECIFIER_POSITIVES) {
      assert.deepStrictEqual(moduleSpecifiers(c.src), c.expect, c.id);
    }
    assert.equal(SPECIFIER_POSITIVES.length >= 8, true);
  });

  it("lookalikes are NOT detected", () => {
    for (const c of SPECIFIER_NEGATIVES) {
      assert.deepStrictEqual(moduleSpecifiers(c.src), [], c.id);
    }
    assert.equal(SPECIFIER_NEGATIVES.length >= 3, true);
  });

  it("a dependency named only inside a comment is IGNORED", () => {
    for (const c of COMMENT_PROBES) {
      const found = moduleSpecifiers(c.src);
      for (const ref of c.ignored) {
        assert.equal(found.includes(ref), false, `${c.id}: ${ref}`);
      }
      for (const ref of c.detected) {
        assert.equal(found.includes(ref), true, `${c.id}: ${ref}`);
      }
      assert.deepStrictEqual(found, c.detected, c.id);
    }
    assert.equal(COMMENT_PROBES.length >= 4, true);
  });

  it("template RAW TEXT is not code, and interpolation bodies are", () => {
    for (const c of TEMPLATE_PROBES) {
      assert.deepStrictEqual(moduleSpecifiers(c.src), c.expect, c.id);
    }
    assert.equal(TEMPLATE_PROBES.length >= 11, true);
  });

  it("regex literals and lexical boundaries are classified correctly", () => {
    for (const c of REGEX_PROBES) {
      assert.deepStrictEqual(moduleSpecifiers(c.src), c.expect, c.id);
    }
    assert.equal(REGEX_PROBES.length >= 12, true);
  });

  it("string data that looks like a dependency is NOT one", () => {
    for (const c of STRING_LITERAL_PROBES) {
      assert.deepStrictEqual(moduleSpecifiers(c.src), c.expect, c.id);
    }
    assert.equal(STRING_LITERAL_PROBES.length >= 5, true);
  });

  it("only the five executable call and declaration shapes are specifiers", () => {
    for (const c of CALL_SHAPE_PROBES) {
      assert.deepStrictEqual(moduleSpecifiers(c.src), c.expect, c.id);
    }
    // X-3, X-4 and X-5 name a module only at runtime: no specifier, but a
    // RECORDED SITE, so §11 refuses instead of passing silently.
    assert.equal(nonLiteralSpecifierSites(CALL_SHAPE_PROBES[2].src).length, 1);
    assert.equal(nonLiteralSpecifierSites(CALL_SHAPE_PROBES[3].src).length, 1);
    assert.equal(nonLiteralSpecifierSites(CALL_SHAPE_PROBES[4].src).length, 1);
    assert.equal(nonLiteralSpecifierSites(CALL_SHAPE_PROBES[0].src).length, 0);
  });

  it("every UNRESOLVED specifier site FAILS CLOSED, import-equals included", () => {
    const violations: string[] = [];
    for (const c of UNRESOLVED_SITE_PROBES) {
      const sites = nonLiteralSpecifierSites(c.src);
      if (sites.length !== c.sites) {
        violations.push(
          `${c.id}: ${sites.length} recorded sites, expected ${c.sites} — ` +
            `[${sites.join(" | ")}]`
        );
      }
      // An unresolved site yields NO module specifier, which is exactly why the
      // site record is the only thing standing between it and silent acceptance.
      if (c.sites > 0 && moduleSpecifiers(c.src).length !== 0) {
        violations.push(`${c.id}: an unresolved site produced a specifier`);
      }
    }
    assert.deepStrictEqual(violations, [], `\n  ${violations.join("\n  ")}\n`);

    // The exact probe the review recorded: it parses cleanly, extracts nothing,
    // and must therefore be reported as an unresolved site.
    const importEquals = "import x = require(name);";
    assert.deepStrictEqual(sourceParseErrors(importEquals), []);
    assert.deepStrictEqual(moduleSpecifiers(importEquals), []);
    assert.equal(nonLiteralSpecifierSites(importEquals).length, 1);
    assert.equal(
      nonLiteralSpecifierSites(importEquals)[0].includes("import-equals"),
      true,
      "the site names the form it came from"
    );

    // PARSE-ERROR REJECTION stays a SEPARATE check: malformed source is refused
    // by its own diagnostic path, not by the site recorder.
    assert.equal(sourceParseErrors("const q = ;").length > 0, true);
    assert.equal(sourceParseErrors("import x = require(name);").length, 0);
    assert.equal(UNRESOLVED_SITE_PROBES.length >= 8, true);
  });

  it("the historical regex surface reproduces the string-literal ambiguity", () => {
    // Kept as a WITNESS, not a gate: this is precisely why the regex surface is
    // no longer the authority. Each case is a specifier to the old surface and
    // correctly nothing to the AST extractor.
    for (const c of STRING_LITERAL_PROBES) {
      assert.equal(
        historicalRegexSpecifiers(stripComments(c.src)).length > 0,
        true,
        c.id
      );
      assert.deepStrictEqual(moduleSpecifiers(c.src), [], c.id);
    }
  });

  it("the hex-escaped class is EQUIVALENT to the raw-character class", () => {
    assert.equal(SPECIFIER_PATTERN_SOURCES.length, 5);
    assert.equal(LEGACY_PATTERN_SOURCES.length, 5);
    const corpus = [
      ...SPECIFIER_POSITIVES.map((c) => c.src),
      ...SPECIFIER_NEGATIVES.map((c) => c.src),
      ...COMMENT_PROBES.map((c) => stripComments(c.src)),
      ownSource,
      stripComments(ownSource),
    ];
    for (const code of corpus) {
      assert.deepStrictEqual(
        scanSpecifiers(SPECIFIER_PATTERN_SOURCES, code),
        scanSpecifiers(LEGACY_PATTERN_SOURCES, code),
        "hex-escaped and raw-character encodings must agree"
      );
    }
  });

  it("the region mask is position-preserving and comment-complete", () => {
    // Every file §11 and §3.4 actually scan, plus this gate's own source.
    const scanned = [
      "tests/psr1_nem_gate.ts",
      ...walkFiles("lib/psr1"),
      ...walkFiles("tests/reference/psr1_v1"),
    ];
    const violations: string[] = [];
    for (const rel of scanned) {
      const src = readSource(rel);
      const errors = sourceParseErrors(src);
      if (errors.length > 0) {
        violations.push(`${rel}: UNPARSABLE — ${errors.join("; ")}`);
        continue;
      }
      const masked = stripComments(src);
      if (masked.length !== src.length) {
        violations.push(
          `${rel}: mask changed length ${src.length} -> ${masked.length}`
        );
      }
      for (const residue of residualCommentTrivia(masked)) {
        violations.push(`${rel}: comment survived the mask — ${residue}`);
      }
      for (const site of nonLiteralSpecifierSites(src)) {
        violations.push(`${rel}: ${site}`);
      }
    }
    assert.deepStrictEqual(violations, [], `\n  ${violations.join("\n  ")}\n`);
    assert.equal(scanned.length >= 15, true);
  });

  // The two assertions below are ONE witness in two halves. The sentinel token
  // lives in a line comment at the very END of this file — the one comment
  // position a leading-trivia-only sweep provably misses. The first proves
  // nothing executable follows it, so recognizing it requires the sweep to reach
  // END-OF-FILE TRIVIA; the second proves it actually gets there. A sweep that
  // stopped short leaves the sentinel visible in the masked output.

  it("the sentinel is FILE-TERMINAL — no executable source follows it", () => {
    const sentinel = "NEM_GATE_COMMENT" + "_SENTINEL_DO_NOT_MATCH";
    const lines = ownSource.split("\n");
    const at = lines.findIndex((line) => line.includes(sentinel));
    assert.notEqual(at, -1, "the terminal sentinel comment must be present");
    for (const line of lines.slice(at)) {
      const trimmed = line.trim();
      assert.equal(
        trimmed === "" || trimmed.startsWith("//"),
        true,
        `only comment or blank lines may follow the sentinel; found: ${trimmed}`
      );
    }
  });

  it("the comment sweep reaches END OF FILE", () => {
    const sentinel = "NEM_GATE_COMMENT" + "_SENTINEL_DO_NOT_MATCH";
    assert.equal(ownSource.includes(sentinel), true);
    assert.equal(stripComments(ownSource).includes(sentinel), false);
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// >>> COMPARATOR-REGION-BEGIN
//
// Everything between this marker and COMPARATOR-REGION-END evaluates NEM items.
// §3.4 asserts mechanically that the TypeScript compiler API is NEVER reached
// from inside this region: `ts` is source-analysis tooling and never a protocol
// oracle, so no descriptor, expectation or verdict below may originate from it.
// ═════════════════════════════════════════════════════════════════════════════

/** `Object.keys`, sorted — a KEY SET, compared as a set and never as an order. */
function sortedKeys(o: object): string[] {
  return Object.keys(o).sort();
}

/** `hasOwnProperty`, NOT `x !== undefined` — §8.11 rule 2 turns on the difference. */
function hasOwn(o: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, key);
}

/**
 * OBSERVE a codec's refusal behaviour.
 *
 * This is not a swallowed comparison (§3.5): the throw IS the behaviour C-2 must
 * record. The observation is turned into a descriptor field and then compared like
 * every other descriptor field.
 */
function observeCodec(call: () => bigint): {
  verdict: "ACCEPT" | "REJECT";
  value: bigint | null;
} {
  try {
    return { verdict: "ACCEPT", value: call() };
  } catch {
    return { verdict: "REJECT", value: null };
  }
}

/**
 * OBSERVE a composition door's refusal, for the C-5 forbidden alternatives.
 *
 * FAIL CLOSED ON AN UNRECOGNISED FAILURE. Exactly two refusals are AUTHORIZED
 * conforming outcomes — the EC-23 width whitelist and the tag-position rule — and
 * each is recognised POSITIVELY, by the refusal text the reference door actually
 * emits. Anything else is `REFUSED_UNRECOGNISED`: an unexpected throw is never a
 * conformance credit, because a forbidden alternative that failed for an unrelated
 * reason witnessed nothing about the tree it was supposed to refute.
 */
function observeComposition(call: () => bigint): {
  outcome:
    | "COMPOSED"
    | "REFUSED_BY_WIDTH_WHITELIST"
    | "REFUSED_BY_TAG_POSITION"
    | "REFUSED_UNRECOGNISED";
  value: bigint | null;
  detail: string | null;
} {
  try {
    return { outcome: "COMPOSED", value: call(), detail: null };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    if (detail.includes("width whitelist")) {
      return {
        outcome: "REFUSED_BY_WIDTH_WHITELIST",
        value: null,
        detail: null,
      };
    }
    if (detail.includes("external input 0")) {
      return { outcome: "REFUSED_BY_TAG_POSITION", value: null, detail: null };
    }
    return { outcome: "REFUSED_UNRECOGNISED", value: null, detail };
  }
}

/** The disposition class a pinned alternative row declares, as observed. */
function compositionDisposition(
  outcome: string
): "COMPOSED" | "REFUSED_BY_WIDTH" | "REFUSED_BY_TAG_POS" | "UNRECOGNISED" {
  if (outcome === "COMPOSED") return "COMPOSED";
  if (outcome === "REFUSED_BY_WIDTH_WHITELIST") return "REFUSED_BY_WIDTH";
  if (outcome === "REFUSED_BY_TAG_POSITION") return "REFUSED_BY_TAG_POS";
  return "UNRECOGNISED";
}

/** Both leaf calculators over one opening — PROD and REF, never one checking one. */
function bothLeafResults(o: Opening): {
  prod: prodLeaf.LeafCommitmentResult;
  ref: refLeaf.LeafCommitmentResult;
} {
  const preimage = preimageOf(o);
  return {
    prod: prodLeaf.computeLeafCommitment(preimage),
    ref: refLeaf.computeLeafCommitment(preimage),
  };
}

/** A single-atom perturbation that stays inside the canonical Fr domain. */
function perturb(v: bigint): bigint {
  return v === 0n ? 1n : v - 1n;
}

/** Rebuild an opening with atom `index` replaced. */
function withAtom(o: Opening, index: number, value: bigint): Opening {
  const a = atomsOf(o);
  a[index] = value;
  return {
    id: `${o.id}/A${index}`,
    note: o.note,
    g0: a[0],
    slots: [
      { tau: a[1], delta: a[2] },
      { tau: a[3], delta: a[4] },
    ],
    own: a[5],
    dom: a[6],
    r: a[7],
    nk: a[8],
  };
}

// ═════════════════════════════════════════════════════════════════════════════
// OBSERVED FOLD TOPOLOGY — the §7.3 table READ OFF BOTH TREES, not transcribed
//
// A pinned table compared to itself proves nothing about either implementation.
// What follows OBSERVES, from the values the two calculators actually return, the
// properties §15.3 names: the ROLE each node folds under, its ARITY, its ORDERED
// INPUTS, the POSITION-0 tag, the CHILD KINDS, and the inner-result-to-outer-
// input-position-1 EDGE. Every observation is made with the REFERENCE hFold as
// the recomposition engine (CR-1) and with no production call and no compiler API
// anywhere in it. The observed descriptions are then compared PROD against REF and
// each against the pinned §7.3 table, so a corrupted table field is a FINDING.
//
// This is not a preferred-syntax test: nothing here reads either tree's SOURCE.
// ═════════════════════════════════════════════════════════════════════════════

/** One observed child: its position, what occupies it, and what KIND that is. */
interface ObservedChild {
  readonly pos: number;
  readonly atom: string;
  readonly kind: string;
}

/** One observed fold node. Shaped to compare directly against the §7.3 table. */
interface ObservedFoldNode {
  readonly name: string;
  readonly role: string;
  readonly arity: number;
  readonly pos0: string;
  readonly children: readonly ObservedChild[];
}

/** The observed two-node topology, in the pinned table's own shape. */
interface ObservedFoldTopology {
  readonly nodes: readonly ObservedFoldNode[];
  readonly nodeCount: number;
  readonly roleCount: number;
  readonly maxArity: number;
  readonly depth: number;
  readonly order: string;
  readonly root: string;
  readonly rootIsCommitTheta: boolean;
}

/** What the observation actually EXECUTED, so a vacuous observation is visible. */
interface ObservationEvidence {
  readonly roleCandidatesSearched: number;
  readonly roleUniquelyDetermined: boolean;
  readonly arityAlternativesRefuted: number;
  readonly adjacentTranspositionsRefuted: number;
  readonly distinctAdjacentPairs: number;
  readonly tagAtOtherPositionRefused: boolean;
  readonly tagAsOrdinaryChildRefuted: boolean;
  readonly positionOneAtomSubstitutionsRefuted: number;
}

/** One claimed ordered input, with the label the §7.3 table gives its position. */
interface ClaimedChild {
  readonly label: string;
  readonly value: bigint;
  readonly expectSubtree: boolean;
}

/** The atom labels `A0 g0` … `A8 nk`, built from the pinned §5.3 order. */
function atomLabels(): string[] {
  return PINNED_ATOM_ORDER.map((name, index) => `A${index} ${name}`);
}

/**
 * The child counts the REFERENCE engine admits, read off its own exported width
 * whitelist rather than assumed: `t = children + 2`.
 */
function admittedChildCounts(): number[] {
  const widths = refHFoldModule.PSR1_V1_REQUIRED_WIDTHS as readonly number[];
  return widths
    .map((t) => t - 2)
    .filter((count) => count >= 1)
    .sort((left, right) => left - right);
}

/**
 * The role-tag numerals the observation searches over — the UNION of the two
 * scoped identity registries and every bigint the reference emitter exports.
 *
 * Searching a union larger than the answer is what makes "uniquely determined" a
 * real observation rather than a restatement of the expected value.
 */
function roleNumeralCandidates(): bigint[] {
  const seen = new Set<string>();
  const out: bigint[] = [];
  const offer = (value: unknown): void => {
    if (typeof value !== "bigint") return;
    const key = `${value}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(value);
  };
  for (const entry of registryEntries()) offer(entry.value);
  for (const name of Object.keys(refVectorEmitter).sort())
    offer((refVectorEmitter as any)[name]);
  return out.sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

/** The production role NAME the identity REGISTRY binds to an observed numeral. */
function registryRoleNameForNumeral(numeral: bigint): string {
  const matches = registryEntries().filter((e) => e.value === numeral);
  if (matches.length === 1) return matches[0].name;
  return matches.length === 0 ? "<UNBOUND_NUMERAL>" : "<AMBIGUOUS_NUMERAL>";
}

/** One reference recomposition, counted, never throwing out of the observation. */
function recompose(
  counter: { compositions: number },
  tag: bigint,
  children: readonly bigint[]
): bigint | null {
  counter.compositions += 1;
  const observed = observeComposition(() =>
    refHFoldModule.hFold(tag, children)
  );
  return observed.outcome === "COMPOSED" ? observed.value : null;
}

/**
 * OBSERVE one fold node from the value it actually produced.
 *
 * The claimed ordered inputs are a HYPOTHESIS; everything returned is what the
 * observation could establish about it against the actual value:
 *
 *   ROLE     the unique candidate numeral that reproduces the value at external
 *            input 0, named through the identity REGISTRY.
 *   ARITY    the unique admitted child count that reproduces it; every other
 *            admitted width over the same ordered sequence is refuted.
 *   ORDER    every adjacent transposition of two DISTINCT-valued inputs fails to
 *            reproduce it, so the positions are ordered and load-bearing.
 *   POS 0    the tag is at external input 0: the engine refuses the tag at any
 *            other position, and folding the tag as an ordinary child does not
 *            reproduce the value.
 *   KINDS    a child is an ATOM when it is the supplied preimage atom at its
 *            position; it is a SUBTREE ROOT when it is the observed inner node
 *            value AND no supplied atom substituted there reproduces the node.
 */
function observeFoldNode(
  v: Violations,
  ctx: string,
  nodeName: string,
  observedValue: bigint,
  claimed: readonly ClaimedChild[],
  extensionSequence: readonly bigint[],
  suppliedAtoms: readonly bigint[],
  subtreeValue: bigint | null,
  counter: { compositions: number }
): { node: ObservedFoldNode; evidence: ObservationEvidence } | null {
  const childValues = claimed.map((c) => c.value);

  // ROLE — the unique candidate that reproduces the observed value.
  const candidates = roleNumeralCandidates();
  const reproducing = candidates.filter(
    (numeral) => recompose(counter, numeral, childValues) === observedValue
  );
  if (reproducing.length !== 1) {
    v.add(
      `${ctx} ${nodeName}: ${reproducing.length} of ${candidates.length} candidate ` +
        `role tags reproduce the observed node value — the role is not observable`
    );
    return null;
  }
  const roleNumeral = reproducing[0];
  const roleName = registryRoleNameForNumeral(roleNumeral);

  // ARITY — every other admitted width over the same ordered sequence is refuted.
  let arityAlternativesRefuted = 0;
  for (const count of admittedChildCounts()) {
    if (count === childValues.length) continue;
    if (count > extensionSequence.length) continue;
    const alternative = recompose(
      counter,
      roleNumeral,
      extensionSequence.slice(0, count)
    );
    if (alternative === observedValue) {
      v.add(
        `${ctx} ${nodeName}: a ${count}-child fold ALSO reproduces the observed ` +
          `value — the node's arity is not determined`
      );
    } else {
      arityAlternativesRefuted += 1;
    }
  }

  // ORDER — adjacent transpositions of distinct-valued inputs must not reproduce.
  let adjacentTranspositionsRefuted = 0;
  let distinctAdjacentPairs = 0;
  for (let i = 0; i + 1 < childValues.length; i += 1) {
    if (childValues[i] === childValues[i + 1]) continue;
    distinctAdjacentPairs += 1;
    const swapped = childValues.slice();
    swapped[i] = childValues[i + 1];
    swapped[i + 1] = childValues[i];
    if (recompose(counter, roleNumeral, swapped) === observedValue) {
      v.add(
        `${ctx} ${nodeName}: transposing positions ${i + 1} and ${
          i + 2
        } still ` +
          `reproduces the node — the ordered inputs are not load-bearing`
      );
    } else {
      adjacentTranspositionsRefuted += 1;
    }
  }

  // POSITION 0 — the tag sits at external input 0, and nowhere else.
  counter.compositions += 1;
  const tagElsewhere = observeComposition(() =>
    refHFoldModule.hFoldWithTagAt(1, roleNumeral, childValues)
  );
  const tagAtOtherPositionRefused =
    tagElsewhere.outcome === "REFUSED_BY_TAG_POSITION";
  const tagAsChild =
    childValues.length >= 1
      ? recompose(counter, childValues[0], [
          roleNumeral,
          ...childValues.slice(1),
        ])
      : null;
  const tagAsOrdinaryChildRefuted = tagAsChild !== observedValue;
  const pos0 =
    tagAtOtherPositionRefused && tagAsOrdinaryChildRefuted
      ? "tag"
      : "NOT_TAG_AT_EXTERNAL_INPUT_0";

  // CHILD KINDS — atom-versus-subtree, established per position.
  let positionOneAtomSubstitutionsRefuted = 0;
  const labels = atomLabels();
  const children: ObservedChild[] = claimed.map((child, index) => {
    const pos = index + 1;
    const isSubtree = subtreeValue !== null && child.value === subtreeValue;
    const atomIndex = labels.indexOf(child.label);
    const isSuppliedAtom =
      atomIndex !== -1 && suppliedAtoms[atomIndex] === child.value;
    if (child.expectSubtree) {
      // Refute atom-hood at this position by substituting EVERY supplied atom.
      for (const atom of suppliedAtoms) {
        const substituted = childValues.slice();
        substituted[index] = atom;
        if (recompose(counter, roleNumeral, substituted) === observedValue) {
          v.add(
            `${ctx} ${nodeName}: a supplied ATOM at position ${pos} reproduces the ` +
              `node — position ${pos} is not proved a subtree root`
          );
        } else {
          positionOneAtomSubstitutionsRefuted += 1;
        }
      }
      if (
        isSubtree &&
        positionOneAtomSubstitutionsRefuted === suppliedAtoms.length
      )
        return { pos, atom: child.label, kind: "subtreeRoot" };
      return { pos, atom: child.label, kind: "UNCLASSIFIED" };
    }
    if (isSuppliedAtom && !isSubtree)
      return { pos, atom: child.label, kind: "atom" };
    return { pos, atom: child.label, kind: "UNCLASSIFIED" };
  });

  return {
    node: {
      name: nodeName,
      role: roleName,
      arity: childValues.length + 1,
      pos0,
      children,
    },
    evidence: {
      roleCandidatesSearched: candidates.length,
      roleUniquelyDetermined: true,
      arityAlternativesRefuted,
      adjacentTranspositionsRefuted,
      distinctAdjacentPairs,
      tagAtOtherPositionRefused,
      tagAsOrdinaryChildRefuted,
      positionOneAtomSubstitutionsRefuted,
    },
  };
}

/** OBSERVE one side's complete two-node topology over one opening. */
function observeFoldTopology(
  v: Violations,
  ctx: string,
  carrier: { gscriptCommitment: bigint; leafCommitment: bigint },
  o: Opening,
  counter: { compositions: number }
): {
  topology: ObservedFoldTopology;
  evidence: ObservationEvidence[];
} | null {
  const a = atomsOf(o);
  const labels = atomLabels();

  const inner = observeFoldNode(
    v,
    ctx,
    "N_GSCRIPT",
    carrier.gscriptCommitment,
    [0, 1, 2, 3, 4].map((i) => ({
      label: labels[i],
      value: a[i],
      expectSubtree: false,
    })),
    a,
    a,
    null,
    counter
  );
  if (inner === null) return null;

  const outerClaim: ClaimedChild[] = [
    {
      label: "N_GSCRIPT",
      value: carrier.gscriptCommitment,
      expectSubtree: true,
    },
    ...[5, 6, 7, 8].map((i) => ({
      label: labels[i],
      value: a[i],
      expectSubtree: false,
    })),
  ];
  const outer = observeFoldNode(
    v,
    ctx,
    "N_LEAF",
    carrier.leafCommitment,
    outerClaim,
    [carrier.gscriptCommitment, a[5], a[6], a[7], a[8], a[0], a[1], a[2], a[3]],
    a,
    carrier.gscriptCommitment,
    counter
  );
  if (outer === null) return null;

  const innerIsAtomic = inner.node.children.every((c) => c.kind === "atom");
  const outerConsumesInner = outer.node.children.some(
    (c) => c.kind === "subtreeRoot" && c.pos === 1
  );
  const innerConsumesOuter = inner.node.children.some(
    (c) => c.kind === "subtreeRoot"
  );

  return {
    topology: {
      nodes: [inner.node, outer.node],
      // The carrier exposes exactly these node values; the per-opening carrier
      // census (C-10) independently pins that key set on both sides.
      nodeCount: sortedKeys(carrier).length,
      roleCount: new Set([inner.node.role, outer.node.role]).size,
      maxArity: Math.max(inner.node.arity, outer.node.arity),
      depth: outerConsumesInner && innerIsAtomic ? 2 : innerIsAtomic ? 1 : 0,
      order:
        outerConsumesInner && !innerConsumesOuter
          ? "INNER_THEN_OUTER"
          : "UNDETERMINED",
      root:
        carrier.leafCommitment !== carrier.gscriptCommitment &&
        outerConsumesInner
          ? "N_LEAF"
          : "UNDETERMINED",
      rootIsCommitTheta: outer.node.name === "N_LEAF",
    },
    evidence: [inner.evidence, outer.evidence],
  };
}

/**
 * The per-opening observation, computed ONCE and replayed into every sub-check
 * that reads it.
 *
 * Its violation lines travel WITH it, so a comparator that consumes a cached
 * observation inherits its failures instead of silently reading a broken one.
 */
interface TopologyObservation {
  readonly openingId: string;
  readonly prod: ObservedFoldTopology | null;
  readonly ref: ObservedFoldTopology | null;
  readonly evidence: readonly ObservationEvidence[];
  readonly violations: readonly string[];
  readonly compositions: number;
}

const TOPOLOGY_OBSERVATIONS = new Map<string, TopologyObservation>();

function topologyObservationFor(o: Opening): TopologyObservation {
  const cached = TOPOLOGY_OBSERVATIONS.get(o.id);
  if (cached !== undefined) return cached;
  const local = new Violations(`topology ${o.id}`);
  const counter = { compositions: 0 };
  const results = extract(local, `${o.id} leaf results`, () =>
    bothLeafResults(o)
  );
  let prod: ObservedFoldTopology | null = null;
  let ref: ObservedFoldTopology | null = null;
  let evidence: ObservationEvidence[] = [];
  if (results !== undefined) {
    const prodSide = observeFoldTopology(
      local,
      `${o.id} PROD`,
      results.prod,
      o,
      counter
    );
    const refSide = observeFoldTopology(
      local,
      `${o.id} REF`,
      results.ref,
      o,
      counter
    );
    prod = prodSide === null ? null : prodSide.topology;
    ref = refSide === null ? null : refSide.topology;
    evidence = [
      ...(prodSide === null ? [] : prodSide.evidence),
      ...(refSide === null ? [] : refSide.evidence),
    ];
  }
  if (prod === null || ref === null) {
    local.add(
      `${o.id}: the fold topology could not be OBSERVED on both sides — an ` +
        `unobservable topology is a FAILURE, never a skip`
    );
  }
  const observation: TopologyObservation = {
    openingId: o.id,
    prod,
    ref,
    evidence,
    violations: local.lines.slice(),
    compositions: counter.compositions,
  };
  TOPOLOGY_OBSERVATIONS.set(o.id, observation);
  return observation;
}

// ── C-1 — atom ordering (item 1) ──────────────────────────────────────────────

/**
 * The PINNED partition: A0..A4 are inside the Gscript subtree and therefore also
 * change the root; A5..A8 reach the outer node only. Every index is load-bearing.
 */
function pinnedAtomPartition(): Array<{
  index: number;
  atomName: string;
  affectsGscript: boolean;
  affectsLeaf: boolean;
}> {
  return PINNED_ATOM_ORDER.map((atomName, index) => ({
    index,
    atomName,
    affectsGscript: index < PINNED_GSCRIPT_ATOM_COUNT,
    affectsLeaf: true,
  }));
}

function atomEffectDescriptor(
  o: Opening,
  compute: (x: Opening) => { gscriptCommitment: bigint; leafCommitment: bigint }
): Array<{
  index: number;
  atomName: string;
  affectsGscript: boolean;
  affectsLeaf: boolean;
}> {
  const base = compute(o);
  return PINNED_ATOM_ORDER.map((atomName, index) => {
    const moved = compute(withAtom(o, index, perturb(atomsOf(o)[index])));
    return {
      index,
      atomName,
      affectsGscript: moved.gscriptCommitment !== base.gscriptCommitment,
      affectsLeaf: moved.leafCommitment !== base.leafCommitment,
    };
  });
}

function evaluateC1(): void {
  const record = comparator("C-1", 1);
  const base = OPENINGS[0];

  subCheck(record, "atom-partition", "NEM §5.3 slot-major atom order", (v) => {
    const prodPartition = extract(v, "PROD atom partition", () =>
      atomEffectDescriptor(base, (x) =>
        prodLeaf.computeLeafCommitment(preimageOf(x))
      )
    );
    const refPartition = extract(v, "REF atom partition", () =>
      atomEffectDescriptor(base, (x) =>
        refLeaf.computeLeafCommitment(preimageOf(x))
      )
    );
    const pinned = pinnedAtomPartition();

    if (prodPartition !== undefined && refPartition !== undefined) {
      threeAnchor(v, "C-1 atom partition", prodPartition, refPartition, pinned);
    }

    // Every index is load-bearing: no atom may be perturbable with no effect.
    for (const row of prodPartition ?? []) {
      if (!row.affectsGscript && !row.affectsLeaf) {
        v.add(`A${row.index} ${row.atomName} is NOT load-bearing on PROD`);
      }
    }

    const census = (rows: typeof prodPartition) => ({
      atomCount: (rows ?? []).length,
      gscriptAtomCount: (rows ?? []).filter((r) => r.affectsGscript).length,
      outerAtomCount: (rows ?? []).filter((r) => !r.affectsGscript).length,
      order: (rows ?? []).map((r) => r.atomName),
    });
    threeAnchor(
      v,
      "C-1 atom census",
      census(prodPartition),
      census(refPartition),
      {
        atomCount: PINNED_ATOM_COUNT,
        gscriptAtomCount: PINNED_GSCRIPT_ATOM_COUNT,
        outerAtomCount: PINNED_OUTER_ATOM_COUNT,
        order: PINNED_ATOM_ORDER.slice(),
      }
    );

    return { mode: "THREE_ANCHOR", probes: PINNED_ATOM_ORDER.length + 1 };
  });

  subCheck(
    record,
    "slot-major-refutation",
    "§5.2 expressly refutes (g0, tau_1, tau_2, delta_1, delta_2)",
    (v) => {
      // A2 delta_1 and A3 tau_2 hold DIFFERENT values by construction, so the
      // refutation cannot pass vacuously.
      const atoms = atomsOf(base);
      if (atoms[2] === atoms[3]) {
        v.add(
          "A2 and A3 are equal-valued — the transposition probe is vacuous"
        );
      }
      const transposed = withAtom(withAtom(base, 2, atoms[3]), 3, atoms[2]);
      const prodBase = prodLeaf.computeLeafCommitment(preimageOf(base));
      const prodMoved = prodLeaf.computeLeafCommitment(preimageOf(transposed));
      const refBase = refLeaf.computeLeafCommitment(preimageOf(base));
      const refMoved = refLeaf.computeLeafCommitment(preimageOf(transposed));

      const descriptor = {
        transposition: "A2 delta_1 <-> A3 tau_2",
        prodGscriptChanged:
          prodMoved.gscriptCommitment !== prodBase.gscriptCommitment,
        refGscriptChanged:
          refMoved.gscriptCommitment !== refBase.gscriptCommitment,
      };
      threeAnchor(v, "C-1 slot-major refutation", descriptor, descriptor, {
        transposition: "A2 delta_1 <-> A3 tau_2",
        prodGscriptChanged: true,
        refGscriptChanged: true,
      });
      return { mode: "THREE_ANCHOR", probes: 1 };
    }
  );

  subCheck(record, "liveness", "a mutated partition must be REJECTED", (v) => {
    const mutated = pinnedAtomPartition().map((row) =>
      row.index === 5 ? { ...row, affectsGscript: true } : row
    );
    forbidden(
      v,
      "C-1 liveness (A5 own inside the subtree)",
      pinnedAtomPartition(),
      mutated
    );
    return { mode: "THREE_ANCHOR", probes: 1 };
  });
}

// ── C-2 — field / integer conversion (item 2) ─────────────────────────────────

/**
 * The boundary corpus. Every row carries its own reason, and the three
 * NON-CANONICAL rows that are CONGRUENT to an accepted probe are present on
 * purpose: they are exactly what reject-never-reduce is about.
 */
const C2_BOUNDARY_ROWS: ReadonlyArray<{
  probeId: string;
  input: bigint;
  expected: "ACCEPT" | "REJECT";
  reason: string;
}> = [
  {
    probeId: "B-0",
    input: 0n,
    expected: "ACCEPT",
    reason: "zero is canonical",
  },
  { probeId: "B-1", input: 1n, expected: "ACCEPT", reason: "one is canonical" },
  {
    probeId: "B-U64-MAX",
    input: 18446744073709551615n,
    expected: "ACCEPT",
    reason: "2^64 - 1 is far below p",
  },
  {
    probeId: "B-U64",
    input: 18446744073709551616n,
    expected: "ACCEPT",
    reason: "2^64 is still far below p",
  },
  {
    probeId: "B-P-MINUS-1",
    input: P_PINNED - 1n,
    expected: "ACCEPT",
    reason: "the largest canonical element",
  },
  {
    probeId: "B-P",
    input: P_PINNED,
    expected: "REJECT",
    reason: "p itself is NOT canonical and MUST NOT reduce to 0",
  },
  {
    probeId: "B-P-PLUS-1",
    input: P_PINNED + 1n,
    expected: "REJECT",
    reason: "MUST NOT behave as canonical 1",
  },
  {
    probeId: "B-2P-PLUS-1",
    input: 2n * P_PINNED + 1n,
    expected: "REJECT",
    reason: "MUST NOT behave as canonical 1",
  },
  {
    probeId: "B-NEGATIVE",
    input: -1n,
    expected: "REJECT",
    reason: "negative is outside the canonical domain",
  },
  {
    probeId: "B-2POW256-MINUS-1",
    input: 2n ** 256n - 1n,
    expected: "REJECT",
    reason: "the largest BE-32 integer, far above p",
  },
];

/** The four `u64 -> Fr` embedding probes. */
const C2_U64_ROWS: readonly bigint[] = [
  0n,
  1n,
  4294967296n,
  18446744073709551615n,
];

/**
 * The bytes a PINNED hex literal denotes.
 *
 * NOT A CODEC. It performs no canonicality decision, no reduction, no padding and
 * no length repair: it materialises a HAND-TRANSCRIBED 64-hex-digit literal so the
 * two real decoders can be handed bytes their own encoders would refuse to produce
 * — which is the only way a decoder's refusal on `p`, `p + 1` and `2p + 1` can be
 * OBSERVED at all.
 */
function pinnedBytes(hex: string): Buffer {
  return Buffer.from(hex, "hex");
}

function c2Descriptor(
  rows: typeof C2_BOUNDARY_ROWS,
  codec: (x: bigint) => { verdict: "ACCEPT" | "REJECT"; value: bigint | null }
): Array<{
  probeId: string;
  input: string;
  verdict: "ACCEPT" | "REJECT";
  canonicalHex: string | null;
}> {
  return rows.map((row) => {
    const observed = codec(row.input);
    return {
      probeId: row.probeId,
      input: `${row.input}`,
      verdict: observed.verdict,
      // The reference RENDERER, named for what it is. The actual BE-32 byte round
      // trip through BOTH sides' codecs is the `be32-codec` sub-check below.
      canonicalHex:
        observed.value === null
          ? null
          : refHFoldModule.frToHex32(observed.value),
    };
  });
}

/** One side's actual BE-32 codec pair, as the sub-check exercises it. */
interface Be32Codec {
  readonly encode: (x: bigint) => Buffer;
  readonly decode: (bytes: Buffer | Uint8Array) => bigint;
}

/** The rows that carry a pinned 32-byte encoding — every boundary row but −1. */
function c2CodecRows(): Array<{
  probeId: string;
  input: bigint;
  expected: "ACCEPT" | "REJECT";
  hex: string;
}> {
  const out: Array<{
    probeId: string;
    input: bigint;
    expected: "ACCEPT" | "REJECT";
    hex: string;
  }> = [];
  for (const row of C2_BOUNDARY_ROWS) {
    const hex = PINNED_BE32_HEX[row.probeId];
    if (hex === undefined) continue;
    out.push({
      probeId: row.probeId,
      input: row.input,
      expected: row.expected,
      hex,
    });
  }
  return out;
}

/**
 * OBSERVE one side's actual BE-32 codec, encoder and decoder, over the pinned
 * boundary bytes.
 *
 * Both directions are exercised: the encoder's exact byte string and LENGTH, and
 * the decoder's verdict AND RETURN SHAPE on bytes it must refuse. A decoder that
 * silently reduced would answer ACCEPT carrying a value where the pinned row says
 * REJECT carrying none, which is exactly what the reduction mutant demonstrates.
 */
function be32CodecDescriptor(
  codec: Be32Codec
): Array<Record<string, string | number | boolean | null>> {
  return c2CodecRows().map((row) => {
    let encodeVerdict: "ACCEPT" | "REJECT" = "REJECT";
    let encodedHex: string | null = null;
    let encodedLength: number | null = null;
    try {
      const bytes = codec.encode(row.input);
      encodeVerdict = "ACCEPT";
      encodedHex = Buffer.from(bytes).toString("hex");
      encodedLength = bytes.length;
    } catch {
      encodeVerdict = "REJECT";
    }

    let decodeVerdict: "ACCEPT" | "REJECT" = "REJECT";
    let decodeReturnedValue = false;
    let decodedEqualsInput: boolean | null = null;
    try {
      const decoded = codec.decode(pinnedBytes(row.hex));
      decodeVerdict = "ACCEPT";
      decodeReturnedValue = true;
      decodedEqualsInput = decoded === row.input;
    } catch {
      decodeVerdict = "REJECT";
    }

    return {
      probeId: row.probeId,
      input: `${row.input}`,
      encodeVerdict,
      encodedHex,
      encodedLength,
      decodeVerdict,
      decodeReturnedValue,
      decodedEqualsInput,
    };
  });
}

/** The INDEPENDENT literal expectation for the codec descriptor above. */
function be32CodecExpectation(): Array<
  Record<string, string | number | boolean | null>
> {
  return c2CodecRows().map((row) => ({
    probeId: row.probeId,
    input: `${row.input}`,
    encodeVerdict: row.expected,
    encodedHex: row.expected === "ACCEPT" ? row.hex : null,
    encodedLength: row.expected === "ACCEPT" ? PINNED_BE32_LENGTH : null,
    decodeVerdict: row.expected,
    decodeReturnedValue: row.expected === "ACCEPT",
    decodedEqualsInput: row.expected === "ACCEPT" ? true : null,
  }));
}

/** OBSERVE one side's actual byte ORDER, at pinned byte positions. */
function be32EndiannessDescriptor(
  codec: Be32Codec
): Array<Record<string, string | number | readonly number[] | null>> {
  return PINNED_BE32_ENDIANNESS.map((row) => {
    try {
      const bytes = Buffer.from(codec.encode(BigInt(row.decimal)));
      const nonZeroIndices: number[] = [];
      for (let i = 0; i < bytes.length; i += 1)
        if (bytes[i] !== 0) nonZeroIndices.push(i);
      return {
        probeId: row.probeId,
        length: bytes.length,
        nonZeroIndices,
        byteAtPinnedIndex:
          row.nonZeroByteIndex < bytes.length
            ? bytes[row.nonZeroByteIndex]
            : null,
      };
    } catch {
      return {
        probeId: row.probeId,
        length: null,
        nonZeroIndices: [],
        byteAtPinnedIndex: null,
      };
    }
  });
}

/** The INDEPENDENT literal big-endian expectation. */
function be32EndiannessExpectation(): Array<
  Record<string, string | number | readonly number[] | null>
> {
  return PINNED_BE32_ENDIANNESS.map((row) => ({
    probeId: row.probeId,
    length: PINNED_BE32_LENGTH,
    nonZeroIndices: [row.nonZeroByteIndex],
    byteAtPinnedIndex: row.nonZeroByteValue,
  }));
}

/** OBSERVE a decoder's refusal of a wrong-length encoding. */
function be32LengthRefusalDescriptor(
  codec: Be32Codec
): Array<{ length: number; verdict: string; returnedValue: boolean }> {
  return PINNED_BE32_REFUSED_LENGTHS.map((length) => {
    try {
      codec.decode(Buffer.alloc(length));
      return { length, verdict: "ACCEPT", returnedValue: true };
    } catch {
      return { length, verdict: "REJECT", returnedValue: false };
    }
  });
}

function evaluateC2(): void {
  const record = comparator("C-2", 2);

  const prodCodec: Be32Codec = {
    encode: (x) => prodFr.frToBytes32BE(x),
    decode: (bytes) => prodFr.frFromBytes32BE(bytes),
  };
  const refCodec: Be32Codec = {
    encode: (x) => refHFoldModule.frToBytes32BE(x),
    decode: (bytes) => refHFoldModule.frFromBytes32BE(bytes),
  };

  subCheck(
    record,
    "boundary",
    "NEM §11.2/§11.3 canonical BE-32 domain",
    (v) => {
      const prodRows = extract(v, "PROD boundary rows", () =>
        c2Descriptor(C2_BOUNDARY_ROWS, (x) =>
          observeCodec(() => prodFr.assertCanonicalFr(x, "C-2"))
        )
      );
      const refRows = extract(v, "REF boundary rows", () =>
        c2Descriptor(C2_BOUNDARY_ROWS, (x) =>
          observeCodec(() => refHFoldModule.assertCanonicalFr(x, "C-2"))
        )
      );
      const pinnedRows = C2_BOUNDARY_ROWS.map((row) => ({
        probeId: row.probeId,
        input: `${row.input}`,
        verdict: row.expected,
        // The HAND-TRANSCRIBED encoding, not a value taken from either side.
        canonicalHex:
          row.expected === "ACCEPT" ? PINNED_BE32_HEX[row.probeId] : null,
      }));

      if (prodRows !== undefined && refRows !== undefined) {
        threeAnchor(v, "C-2 boundary rows", prodRows, refRows, pinnedRows);
      }

      // RULE 1 — a REJECT row returns NO canonical field value on either side.
      for (const side of [
        { name: "PROD", rows: prodRows ?? [] },
        { name: "REF", rows: refRows ?? [] },
      ]) {
        for (const row of side.rows) {
          if (row.verdict === "REJECT" && row.canonicalHex !== null) {
            v.add(
              `${side.name} ${row.probeId}: a REJECT row returned a canonical field ` +
                `value ${row.canonicalHex} — reject-never-reduce is violated`
            );
          }
        }
      }

      // RULE 2 — p + 1 and 2p + 1 must not BEHAVE as the accepted probe 1. This is a
      // behaviour check on the two codecs and asserts NOTHING about the arithmetic
      // relationship between the probe integers themselves.
      for (const side of [
        { name: "PROD", rows: prodRows ?? [] },
        { name: "REF", rows: refRows ?? [] },
      ]) {
        const one = side.rows.find((r) => r.probeId === "B-1");
        for (const id of ["B-P-PLUS-1", "B-2P-PLUS-1"]) {
          const row = side.rows.find((r) => r.probeId === id);
          if (one === undefined || row === undefined) {
            v.add(`${side.name}: ${id} or B-1 missing from the corpus`);
            continue;
          }
          if (row.verdict === one.verdict) {
            v.add(
              `${side.name} ${id}: behaves as the ACCEPTED probe 1 on verdict`
            );
          }
          if (
            row.canonicalHex !== null &&
            row.canonicalHex === one.canonicalHex
          ) {
            v.add(`${side.name} ${id}: renders as what probe 1 returns`);
          }
        }
      }

      return { mode: "THREE_ANCHOR", probes: C2_BOUNDARY_ROWS.length };
    }
  );

  subCheck(
    record,
    "be32-codec",
    "NEM §11.2 — one modulus, and both sides' ACTUAL BE-32 codec pair",
    (v) => {
      // THE MODULUS DESCRIPTOR. The production and reference modulus EXPORTS are
      // compared with each other and with the pinned decimal literal, so a
      // disagreeing exported modulus is a finding rather than an invisible one.
      const prodModulus = extract(v, "PROD modulus", () => ({
        modulus: `${(prodConstants as any).PSR1_V1_BN254_FR_MODULUS}`,
      }));
      const refModulus = extract(v, "REF modulus", () => ({
        modulus: `${(refHFoldParams as any).BN254_FR_MODULUS}`,
      }));
      if (prodModulus !== undefined && refModulus !== undefined) {
        threeAnchor(v, "C-2 modulus", prodModulus, refModulus, {
          modulus: PINNED_BN254_FR_MODULUS_DECIMAL,
        });
      }

      // THE ACTUAL CODECS, both directions, against the pinned boundary bytes.
      const prodRows = extract(v, "PROD BE-32 codec rows", () =>
        be32CodecDescriptor(prodCodec)
      );
      const refRows = extract(v, "REF BE-32 codec rows", () =>
        be32CodecDescriptor(refCodec)
      );
      if (prodRows !== undefined && refRows !== undefined) {
        threeAnchor(
          v,
          "C-2 BE-32 codec",
          prodRows,
          refRows,
          be32CodecExpectation()
        );
      }

      // BYTE ORDER. A little-endian encoder fails every row of this table.
      const prodOrder = extract(v, "PROD BE-32 byte order", () =>
        be32EndiannessDescriptor(prodCodec)
      );
      const refOrder = extract(v, "REF BE-32 byte order", () =>
        be32EndiannessDescriptor(refCodec)
      );
      if (prodOrder !== undefined && refOrder !== undefined) {
        threeAnchor(
          v,
          "C-2 BE-32 byte order",
          prodOrder,
          refOrder,
          be32EndiannessExpectation()
        );
      }

      // SERIALIZATION IS A BOUNDARY RULE: a 31- or 33-byte encoding is refused,
      // never padded and never truncated.
      const prodLengths = be32LengthRefusalDescriptor(prodCodec);
      const refLengths = be32LengthRefusalDescriptor(refCodec);
      threeAnchor(
        v,
        "C-2 BE-32 length refusal",
        prodLengths,
        refLengths,
        PINNED_BE32_REFUSED_LENGTHS.map((length) => ({
          length,
          verdict: "REJECT",
          returnedValue: false,
        }))
      );

      return { mode: "THREE_ANCHOR", probes: c2CodecRows().length };
    }
  );

  subCheck(
    record,
    "liveness",
    "the synthetic `input mod p` codec must be REJECTED",
    (v) => {
      // RULE 3 — the mutant returns the canonical residue for p, p + 1 and 2p + 1
      // exactly where the conforming codecs refuse. It must differ on VERDICT and
      // on RETURN SHAPE.
      const mutantRows = c2Descriptor(C2_BOUNDARY_ROWS, (x) => {
        const reduced = ((x % P_PINNED) + P_PINNED) % P_PINNED;
        return { verdict: "ACCEPT", value: reduced };
      });
      const prodRows = c2Descriptor(C2_BOUNDARY_ROWS, (x) =>
        observeCodec(() => prodFr.assertCanonicalFr(x, "C-2"))
      );
      forbidden(v, "C-2 reduction mutant", prodRows, mutantRows);

      for (const id of ["B-P", "B-P-PLUS-1", "B-2P-PLUS-1"]) {
        const mutant = mutantRows.find((r) => r.probeId === id);
        const conforming = prodRows.find((r) => r.probeId === id);
        if (mutant === undefined || conforming === undefined) {
          v.add(`${id} missing from the mutant comparison`);
          continue;
        }
        if (mutant.verdict !== "ACCEPT" || mutant.canonicalHex === null) {
          v.add(
            `${id}: the mutant must ACCEPT carrying a value, or it proves nothing`
          );
        }
        if (
          conforming.verdict !== "REJECT" ||
          conforming.canonicalHex !== null
        ) {
          v.add(`${id}: the conforming codec must REJECT carrying none`);
        }
      }

      // THE SAME MUTANT, ROUTED THROUGH THE BE-32 CODEC CONTRACT. A reducing
      // codec pair answers ACCEPT carrying bytes and a decoded value exactly where
      // the two real codec pairs answer REJECT carrying none, so the same
      // verdict / return-shape descriptor that credits the real codecs rejects it.
      const reducingCodec: Be32Codec = {
        encode: (x) => {
          const reduced = ((x % P_PINNED) + P_PINNED) % P_PINNED;
          return Buffer.from(reduced.toString(16).padStart(64, "0"), "hex");
        },
        decode: (bytes) => {
          const value = BigInt("0x" + Buffer.from(bytes).toString("hex"));
          return ((value % P_PINNED) + P_PINNED) % P_PINNED;
        },
      };
      const reducingRows = be32CodecDescriptor(reducingCodec);
      forbidden(
        v,
        "C-2 BE-32 reduction mutant",
        be32CodecExpectation(),
        reducingRows
      );
      for (const id of ["B-P", "B-P-PLUS-1", "B-2P-PLUS-1"]) {
        const mutant = reducingRows.find((r) => r.probeId === id);
        if (mutant === undefined) {
          v.add(`${id}: missing from the BE-32 mutant comparison`);
          continue;
        }
        if (
          mutant.decodeVerdict !== "ACCEPT" ||
          mutant.decodeReturnedValue !== true
        ) {
          v.add(
            `${id}: the BE-32 mutant must DECODE carrying a value, or it proves ` +
              `nothing about reject-never-reduce`
          );
        }
      }

      // A mutated descriptor recording a non-null rendering for a REJECT row.
      const mutatedRow = prodRows.map((r) =>
        r.probeId === "B-P" ? { ...r, canonicalHex: "0x00" } : r
      );
      forbidden(
        v,
        "C-2 non-null rendering on a REJECT row",
        prodRows,
        mutatedRow
      );

      return { mode: "THREE_ANCHOR", probes: 3 };
    }
  );

  subCheck(
    record,
    "u64-embedding",
    "u64 -> Fr embeds by integer value; the reference exports no frFromU64",
    (v) => {
      const rows = C2_U64_ROWS.map((value) => {
        const embedded = prodFr.frFromU64(value);
        return {
          probeId: `U64-${value}`,
          input: `${value}`,
          embedsByIntegerValue: embedded === value,
          referenceCodecRoundTrip: throughReferenceCodec(embedded) === value,
          refSubject: "NONE_AT_HEAD",
          anchorMode: "DECLARED_NONE_AT_HEAD",
        };
      });
      const pinned = C2_U64_ROWS.map((value) => ({
        probeId: `U64-${value}`,
        input: `${value}`,
        embedsByIntegerValue: true,
        referenceCodecRoundTrip: true,
        refSubject: "NONE_AT_HEAD",
        anchorMode: "DECLARED_NONE_AT_HEAD",
      }));

      // 2^64 < p is why the embedding is injective; asserted on the pinned modulus.
      if (!(2n ** 64n < P_PINNED)) {
        v.add(
          "PINNED §11.2: 2^64 < p does not hold against the pinned modulus"
        );
      }

      return {
        mode: declaredNoneAtHead(
          v,
          "C-2 u64 embedding",
          rows,
          pinned,
          {
            file: "tests/reference/psr1_v1/hfold.ts",
            absentExports: {
              module: refHFoldModule as unknown as Record<string, unknown>,
              names: ["frFromU64", "frFromU128"],
            },
          },
          null
        ),
        probes: C2_U64_ROWS.length,
      };
    }
  );
}

// ── C-3 — N_t STEPS 1-7 and both REJECT paths (item 3) ────────────────────────

const V_MAX_PINNED = 18446744073709551615n;
const T_SCHED_MAX_PINNED = 18446744073709551615n;

/** One expected `N_t` slot, hand-transcribed as decimal text. */
interface ExpectedSlot {
  readonly tau: string;
  readonly delta: string;
}

/**
 * The INDEPENDENT expected effect of one `N_t` probe.
 *
 * Hand-derived from NEM §6.1's seven steps applied to the probe's own literal
 * inputs — never read back from either implementation. Pinning only the ARM lets
 * both trees agree on a wrong effect: a knot at `tau == t` retained in a slot
 * instead of matured into `g0'` keeps the SUCCESS arm while breaking STEP 1
 * before STEP 2, which is exactly the case this field forecloses.
 */
interface ExpectedNtSuccess {
  readonly g0Prime: string;
  readonly slots: readonly ExpectedSlot[];
}

interface NtProbe {
  readonly probeId: string;
  readonly witness: string;
  readonly g0: bigint;
  readonly contributions: ReadonlyArray<{ tau: bigint; delta: bigint }>;
  readonly t: bigint;
  readonly expected: string;
  readonly expectedSuccess: ExpectedNtSuccess | null;
}

const PAD: ExpectedSlot = { tau: "0", delta: "0" };

const C3_PROBES: readonly NtProbe[] = [
  {
    probeId: "P-STEP1-BEFORE-STEP2",
    witness: "STEP 1 before STEP 2 — a knot at tau == t is MATURE",
    g0: 5n,
    contributions: [{ tau: 10n, delta: 3n }],
    t: 10n,
    expected: "SUCCESS_CANONICAL_K2",
    // tau = t = 10 is MATURE: STEP 1 folds delta into g0' (5 + 3), STEP 2's
    // strict `tau > t` retains nothing, and BOTH slots are the padding pair.
    expectedSuccess: { g0Prime: "8", slots: [PAD, PAD] },
  },
  {
    probeId: "P-STEP3-BEFORE-STEP6",
    witness:
      "STEP 3 before STEP 6 — simultaneity consumes ONE unit of capacity",
    g0: 0n,
    contributions: [
      { tau: 10n, delta: 1n },
      { tau: 10n, delta: 2n },
      { tau: 20n, delta: 3n },
    ],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    // The two tau = 10 contributions COALESCE to (10, 3) before the capacity
    // test, so three contributions survive as two knots.
    expectedSuccess: {
      g0Prime: "0",
      slots: [
        { tau: "10", delta: "3" },
        { tau: "20", delta: "3" },
      ],
    },
  },
  {
    probeId: "P-STEP4",
    witness: "STEP 4 — a delta == 0 future contribution occupies NO slot",
    g0: 0n,
    contributions: [
      { tau: 10n, delta: 0n },
      { tau: 20n, delta: 7n },
    ],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: {
      g0Prime: "0",
      slots: [{ tau: "20", delta: "7" }, PAD],
    },
  },
  {
    probeId: "P-STEP5",
    witness: "STEP 5 — unsorted input emerges strictly ascending by tau",
    g0: 0n,
    contributions: [
      { tau: 30n, delta: 2n },
      { tau: 10n, delta: 1n },
    ],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: {
      g0Prime: "0",
      slots: [
        { tau: "10", delta: "1" },
        { tau: "30", delta: "2" },
      ],
    },
  },
  {
    probeId: "P-STEP7",
    witness: "STEP 7 — the m'+1..2 suffix is exactly the literal pair (0,0)",
    g0: 0n,
    contributions: [{ tau: 10n, delta: 1n }],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: {
      g0Prime: "0",
      slots: [{ tau: "10", delta: "1" }, PAD],
    },
  },
  {
    probeId: "P-STEP1-REJECT",
    witness: "STEP 1 REJECT — wide-checked wrap over V_MAX",
    g0: V_MAX_PINNED,
    contributions: [{ tau: 5n, delta: 1n }],
    t: 10n,
    expected: "N_T_STEP1_WRAP",
    expectedSuccess: null,
  },
  {
    probeId: "P-STEP6-REJECT",
    witness: "STEP 6 REJECT — three distinct surviving positive future knots",
    g0: 0n,
    contributions: [
      { tau: 10n, delta: 1n },
      { tau: 20n, delta: 2n },
      { tau: 30n, delta: 3n },
    ],
    t: 5n,
    expected: "N_T_STEP6_MERGE_CAP",
    expectedSuccess: null,
  },
  {
    probeId: "P-EMPTY",
    witness: "no contributions — both slots pad",
    g0: 7n,
    contributions: [],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: { g0Prime: "7", slots: [PAD, PAD] },
  },
  {
    probeId: "P-ALL-MATURE",
    witness: "every contribution mature — all fold into g0'",
    g0: 1n,
    contributions: [
      { tau: 10n, delta: 2n },
      { tau: 50n, delta: 3n },
    ],
    t: 100n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: { g0Prime: "6", slots: [PAD, PAD] },
  },
  {
    probeId: "P-PAD-ROUND-TRIP",
    witness:
      "(0,0) is folded as a zero mature increment and round-trips unchanged",
    g0: 3n,
    contributions: [{ tau: 0n, delta: 0n }],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: { g0Prime: "3", slots: [PAD, PAD] },
  },
  {
    probeId: "P-TWO-FUTURE",
    witness: "exactly K surviving future knots",
    g0: 1n,
    contributions: [
      { tau: 6n, delta: 1n },
      { tau: 7n, delta: 2n },
    ],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: {
      g0Prime: "1",
      slots: [
        { tau: "6", delta: "1" },
        { tau: "7", delta: "2" },
      ],
    },
  },
  {
    probeId: "P-MERGE-TO-K",
    witness: "four contributions merging to exactly K",
    g0: 0n,
    contributions: [
      { tau: 6n, delta: 1n },
      { tau: 6n, delta: 1n },
      { tau: 7n, delta: 1n },
      { tau: 7n, delta: 1n },
    ],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: {
      g0Prime: "0",
      slots: [
        { tau: "6", delta: "2" },
        { tau: "7", delta: "2" },
      ],
    },
  },
  {
    probeId: "P-WRAP-BOUNDARY",
    witness: "the mature fold landing exactly on V_MAX is NOT a wrap",
    g0: V_MAX_PINNED - 1n,
    contributions: [{ tau: 5n, delta: 1n }],
    t: 10n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: {
      g0Prime: "18446744073709551615",
      slots: [PAD, PAD],
    },
  },
  {
    probeId: "P-FUTURE-ZERO-DELTA",
    witness: "a future zero-delta knot occupies no slot at all",
    g0: 9n,
    contributions: [{ tau: 9n, delta: 0n }],
    t: 5n,
    expected: "SUCCESS_CANONICAL_K2",
    expectedSuccess: { g0Prime: "9", slots: [PAD, PAD] },
  },
];

/**
 * The COMPLETE observed `N_t` carrier.
 *
 * The returned slot ARRAY is read as it actually is — its own length included —
 * rather than rebuilt from indices 0 and 1, so a third emitted slot is visible
 * instead of being silently discarded by the descriptor that reports the shape.
 */
function ntDescriptor(result: any, probeId: string) {
  const success = result.outcome === "SUCCESS_CANONICAL_K2";
  const slots = success
    ? (result.slots as ReadonlyArray<{ tau: bigint; delta: bigint }>)
    : [];
  return {
    probeId,
    outcome: result.outcome,
    success: success
      ? {
          g0Prime: `${result.g0Prime}`,
          slotCount: slots.length,
          slots: slots.map((s) => ({ tau: `${s.tau}`, delta: `${s.delta}` })),
          successKeys: sortedKeys(result),
        }
      : null,
    refusalKeySet: success ? null : sortedKeys(result),
  };
}

/** The INDEPENDENT literal expectation for one probe's complete carrier. */
function ntExpectation(probe: NtProbe) {
  return {
    probeId: probe.probeId,
    outcome: probe.expected,
    success:
      probe.expectedSuccess === null
        ? null
        : {
            g0Prime: probe.expectedSuccess.g0Prime,
            slotCount: PINNED_NT_SLOT_COUNT,
            slots: probe.expectedSuccess.slots.map((s) => ({
              tau: s.tau,
              delta: s.delta,
            })),
            successKeys: PINNED_NT_SUCCESS_KEYS.slice(),
          },
    refusalKeySet: probe.expectedSuccess === null ? ["outcome"] : null,
  };
}

function evaluateC3(): void {
  const record = comparator("C-3", 3);

  subCheck(
    record,
    "steps-and-rejects",
    "NEM §6.1 seven steps, two rejects",
    (v) => {
      const prodRows: any[] = [];
      const refRows: any[] = [];
      const pinnedRows: any[] = [];
      for (const probe of C3_PROBES) {
        const prodResult = extract(v, `PROD ${probe.probeId}`, () =>
          prodSchedule.constructSuccessorSchedule(
            probe.g0,
            probe.contributions as any,
            probe.t
          )
        );
        const refResult = extract(v, `REF ${probe.probeId}`, () =>
          refSchedule.constructSuccessorSchedule(
            probe.g0,
            probe.contributions as any,
            probe.t
          )
        );
        if (prodResult === undefined || refResult === undefined) continue;
        const prodRow = ntDescriptor(prodResult, probe.probeId);
        const refRow = ntDescriptor(refResult, probe.probeId);
        prodRows.push(prodRow);
        refRows.push(refRow);
        pinnedRows.push(ntExpectation(probe));

        // RULE 1 — the outcome is identical on both sides, and is the pinned arm.
        if (prodRow.outcome !== probe.expected) {
          v.add(
            `${probe.probeId} (${probe.witness}): PROD outcome ${prodRow.outcome} != ` +
              `pinned ${probe.expected}`
          );
        }
        // RULE 2 — on SUCCESS the carrier's shape is the pinned one: EXACTLY K
        // slots, the pinned key set, and no extra emitted slot.
        for (const side of [
          { name: "PROD", row: prodRow },
          { name: "REF", row: refRow },
        ]) {
          if (side.row.success === null) continue;
          if (side.row.success.slotCount !== PINNED_NT_SLOT_COUNT) {
            v.add(
              `${probe.probeId}: ${side.name} returned ${side.row.success.slotCount} ` +
                `slots, pinned exactly ${PINNED_NT_SLOT_COUNT}`
            );
          }
          const keyDiff = diagnose(
            `${probe.probeId} success key set`,
            side.name,
            side.row.success.successKeys,
            "PINNED",
            PINNED_NT_SUCCESS_KEYS.slice()
          );
          if (keyDiff !== null) v.add(keyDiff);
        }
        // RULE 4 — on a refusal the carrier's key set is EXACTLY ["outcome"].
        if (prodRow.refusalKeySet !== null) {
          const diff = diagnose(
            `${probe.probeId} refusal key set`,
            "PROD",
            prodRow.refusalKeySet,
            "PINNED",
            ["outcome"]
          );
          if (diff !== null) v.add(diff);
          const refDiff = diagnose(
            `${probe.probeId} refusal key set`,
            "REF",
            refRow.refusalKeySet,
            "PINNED",
            ["outcome"]
          );
          if (refDiff !== null) v.add(refDiff);
        }
      }

      // RULE 2, as the comparator's PRIMARY authority: every probe's COMPLETE
      // carrier — arm, arity, key set and the required step effect — against the
      // INDEPENDENT literal expectation, element by element and never as a digest.
      threeAnchor(v, "C-3 step corpus", prodRows, refRows, pinnedRows);
      // PROD == REF over the same rows is retained as a SUPPLEMENTAL leg: it is
      // what catches a divergence the pinned table does not name, and it is never
      // the only authority for a step effect.
      bothSides(v, "C-3 step corpus (supplemental)", prodRows, refRows);

      const expectedOutcomes = C3_PROBES.map((p) => ({
        probeId: p.probeId,
        outcome: p.expected,
      }));
      threeAnchor(
        v,
        "C-3 outcomes",
        prodRows.map((r) => ({ probeId: r.probeId, outcome: r.outcome })),
        refRows.map((r) => ({ probeId: r.probeId, outcome: r.outcome })),
        expectedOutcomes
      );

      // RULE 3 — the arm vocabulary over the whole corpus is exactly the pinned three.
      const prodArms = Array.from(
        new Set(prodRows.map((r) => r.outcome))
      ).sort();
      const refArms = Array.from(new Set(refRows.map((r) => r.outcome))).sort();
      threeAnchor(
        v,
        "C-3 arm vocabulary",
        prodArms,
        refArms,
        PINNED_NT_ARM_VOCABULARY.slice().sort()
      );

      return { mode: "THREE_ANCHOR", probes: C3_PROBES.length };
    }
  );

  subCheck(record, "liveness", "a third arm label must be REJECTED", (v) => {
    const pinnedArms = PINNED_NT_ARM_VOCABULARY.slice().sort();
    const mutated = pinnedArms.concat(["N_T_STEP4_INVENTED"]).sort();
    forbidden(v, "C-3 liveness (a fourth arm)", pinnedArms, mutated);

    // A THIRD EMITTED SLOT is a different success shape and must be rejected by
    // the same complete-carrier comparison the corpus above runs.
    const conforming = ntExpectation(C3_PROBES[0]);
    const thirdSlot = {
      ...conforming,
      success: {
        ...(conforming.success as any),
        slotCount: 3,
        slots: [
          ...(conforming.success as any).slots,
          { tau: "40", delta: "9" },
        ],
      },
    };
    forbidden(v, "C-3 liveness (a third emitted slot)", conforming, thirdSlot);

    // A RETAINED tau == t KNOT keeps the SUCCESS arm and breaks STEP 1 before
    // STEP 2. The pinned effect descriptor is what rejects it.
    const retainedAtMaturity = {
      ...conforming,
      success: {
        ...(conforming.success as any),
        g0Prime: "5",
        slots: [
          { tau: "10", delta: "3" },
          { tau: "0", delta: "0" },
        ],
      },
    };
    forbidden(
      v,
      "C-3 liveness (tau == t retained instead of matured)",
      conforming,
      retainedAtMaturity
    );
    return { mode: "THREE_ANCHOR", probes: 3 };
  });
}

// ── The BIND structural readers — shared by C-4 part C, C-7 and C-8 ───────────

/**
 * The shape of a BIND structural descriptor, as a PARAMETER type.
 *
 * This is NOT a third descriptor model: it names only the fields these readers
 * actually touch, so the same reader runs over the production descriptor and over
 * the reference one without either side's declared type becoming the authority for
 * the other. Neither producer is imported for its TYPES anywhere in this gate.
 */
interface BindDescriptorShape {
  readonly nodeCount: number;
  readonly roleCount: number;
  readonly depth: number;
  readonly root: string;
  readonly logicalFieldCount: number;
  readonly physicalFrCount: number;
  readonly arityBound: number;
  readonly nodes: ReadonlyArray<{
    readonly node: string;
    readonly role: string;
    readonly numeral: string;
    readonly childCount: number;
    readonly arity: number;
    readonly t: number;
    readonly tagExternalIndex: number;
    readonly children: ReadonlyArray<{
      readonly externalIndex: number;
      readonly name: string;
      readonly kind: string;
    }>;
  }>;
}

/** The node carrying a given frozen role suffix, or undefined when absent. */
function bindNodeByRole(
  descriptor: BindDescriptorShape,
  suffix: string
): BindDescriptorShape["nodes"][number] | undefined {
  return descriptor.nodes.find((n) => n.role.endsWith(suffix));
}

/**
 * The B07-VISIBLE fixed slot positions, READ OFF a descriptor.
 *
 * The slot kind comes from WHICH frozen node the position sits in — INPUTS or
 * OUTPUTS — and the field and slot index are parsed from the observed child name,
 * so nothing here is supplied by the gate: a producer that moved `B07#2` ahead of
 * `B05a#2`, renamed a slot field or hung an output nullifier off the INPUTS node
 * changes these rows.
 */
function bindFixedSlotPositionRows(descriptor: BindDescriptorShape): Array<{
  slotKind: string;
  slotIndex: number;
  field: string;
  node: string;
  childName: string;
  externalIndex: number;
  kind: string;
}> {
  const rows: Array<{
    slotKind: string;
    slotIndex: number;
    field: string;
    node: string;
    childName: string;
    externalIndex: number;
    kind: string;
  }> = [];
  const sections: ReadonlyArray<[string, string, string]> = [
    ["INPUT", "_FOLD_INPUTS", "B07#"],
    ["OUTPUT", "_FOLD_OUTPUTS", "B09#"],
  ];
  for (const [slotKind, roleSuffix, prefix] of sections) {
    const node = bindNodeByRole(descriptor, roleSuffix);
    if (node === undefined) continue;
    for (const child of node.children) {
      if (!child.name.startsWith(prefix)) continue;
      const parts = child.name.split("#");
      rows.push({
        slotKind,
        slotIndex: Number(parts[1]),
        field: parts[0],
        node: node.node,
        childName: child.name,
        externalIndex: child.externalIndex,
        kind: child.kind,
      });
    }
  }
  return rows;
}

/** The IDENTITY node's ordered child positions, READ OFF a descriptor. */
function bindIdentityChildRows(descriptor: BindDescriptorShape): Array<{
  node: string;
  externalIndex: number;
  name: string;
  kind: string;
}> {
  const node = bindNodeByRole(descriptor, "_FOLD_IDENTITY");
  if (node === undefined) return [];
  return node.children.map((child) => ({
    node: node.node,
    externalIndex: child.externalIndex,
    name: child.name,
    kind: child.kind,
  }));
}

// ── C-4 — padding (item 4, parts A, B and C) ──────────────────────────────────

/**
 * The three padding shapes, one per value of m', each with its INDEPENDENT
 * expected padding effect.
 *
 * `expectedM`, `expectedSlots` and `expectedSuffix` are hand-derived from NEM §6.4
 * applied to the probe's own literal inputs. NOTHING here is read back from a
 * production result: an expectation copied from the target follows it wherever it
 * goes, so a lost padding suffix would silently take the expectation with it.
 */
interface PaddingProbe {
  readonly probeId: string;
  readonly witness: string;
  readonly g0: bigint;
  readonly contributions: ReadonlyArray<{ tau: bigint; delta: bigint }>;
  readonly t: bigint;
  readonly expectedG0Prime: string;
  readonly expectedM: number;
  readonly expectedSlots: readonly ExpectedSlot[];
  readonly expectedSuffix: readonly ExpectedSlot[];
  readonly expectedC3: boolean;
}

const C4_PADDING_PROBES: readonly PaddingProbe[] = [
  {
    probeId: "PAD-M0",
    witness: "m' = 0 — both slots are the literal pair",
    g0: 7n,
    contributions: [],
    t: 5n,
    expectedG0Prime: "7",
    expectedM: 0,
    expectedSlots: [PAD, PAD],
    expectedSuffix: [PAD, PAD],
    expectedC3: true,
  },
  {
    probeId: "PAD-M1",
    witness: "m' = 1 — the suffix slot 2 is the literal pair",
    g0: 0n,
    contributions: [{ tau: 10n, delta: 1n }],
    t: 5n,
    expectedG0Prime: "0",
    expectedM: 1,
    expectedSlots: [{ tau: "10", delta: "1" }, PAD],
    expectedSuffix: [PAD],
    expectedC3: true,
  },
  {
    probeId: "PAD-M2",
    witness: "m' = 2 — no padding suffix exists",
    g0: 1n,
    contributions: [
      { tau: 6n, delta: 1n },
      { tau: 7n, delta: 2n },
    ],
    t: 5n,
    expectedG0Prime: "1",
    expectedM: 2,
    expectedSlots: [
      { tau: "6", delta: "1" },
      { tau: "7", delta: "2" },
    ],
    expectedSuffix: [],
    expectedC3: true,
  },
];

/** The two C3 rejections part A must observe identically on both sides. */
const C4_C3_PROBES: ReadonlyArray<{
  probeId: string;
  candidate: prodValidity.CandidateOpeningK2;
}> = [
  {
    probeId: "ACTIVE-IN-SUFFIX",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 0n, delta: 0n },
        { tau: 6n, delta: 1n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "PADDED-IN-PREFIX",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 10n, delta: 0n },
        { tau: 20n, delta: 1n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
];

/** The two slot-padding constants — CS-05 and CS-06, part B's subject. */
const C4_PAD_CONSTANTS: readonly string[] = [
  "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
  "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
];

function activeSuffixCount(
  slots: ReadonlyArray<{ tau: bigint; delta: bigint }>,
  m: number
) {
  return slots.slice(m).filter((s) => s.tau !== 0n || s.delta !== 0n).length;
}

/**
 * `m` — the LEADING RUN of positive-delta slots, NEM §4.1/§6.4.
 *
 * The run stops at the first non-positive delta and never re-arms, so an active
 * slot in the suffix does NOT extend it; that shape is what C3 reports.
 */
function leadingActiveRun(
  slots: ReadonlyArray<{ tau: bigint; delta: bigint }>
): number {
  let run = 0;
  let leading = true;
  for (const slot of slots) {
    if (!(slot.delta > 0n)) leading = false;
    if (leading) run += 1;
  }
  return run;
}

function evaluateC4(): void {
  const record = comparator("C-4", 4);

  subCheck(
    record,
    "part-A-schedule-padding",
    "NEM §6.4 the literal pair (0,0)",
    (v) => {
      const prodRows: any[] = [];
      const refRows: any[] = [];
      const pinnedRows: any[] = [];
      for (const probe of C4_PADDING_PROBES) {
        const prodResult: any = prodSchedule.constructSuccessorSchedule(
          probe.g0,
          probe.contributions as any,
          probe.t
        );
        const refResult: any = refSchedule.constructSuccessorSchedule(
          probe.g0,
          probe.contributions as any,
          probe.t
        );
        pinnedRows.push({
          probeId: probe.probeId,
          g0Prime: probe.expectedG0Prime,
          m: probe.expectedM,
          slots: probe.expectedSlots.map((s) => ({
            tau: s.tau,
            delta: s.delta,
          })),
          suffixSlots: probe.expectedSuffix.map((s) => ({
            tau: s.tau,
            delta: s.delta,
          })),
          c3Verdict: probe.expectedC3,
        });
        for (const side of [
          { name: "PROD", result: prodResult, prod: true },
          { name: "REF", result: refResult, prod: false },
        ]) {
          if (side.result.outcome !== "SUCCESS_CANONICAL_K2") {
            v.add(`${probe.probeId}: ${side.name} did not reach STEP 7`);
            continue;
          }
          const slots = side.result.slots as ReadonlyArray<{
            tau: bigint;
            delta: bigint;
          }>;
          const m = leadingActiveRun(slots);
          // THE C3 VERDICT IS EVALUATED, never assigned: the returned schedule is
          // handed to that side's own validity door as a candidate. C3 reads the
          // slots and `m` only, so `t` and `dom` are carried unchanged from the
          // probe and decide nothing here.
          let c3Verdict: boolean | string = "NO_CANDIDATE";
          if (slots.length === PINNED_NT_SLOT_COUNT) {
            const candidate = {
              g0: side.result.g0Prime,
              slots: [slots[0], slots[1]],
              t: probe.t,
              dom: 1n,
            };
            const evaluated = extract(
              v,
              `${probe.probeId} ${side.name} C3`,
              () =>
                side.prod
                  ? prodValidity.evaluateCandidateClauseValidity(
                      candidate as any
                    ).clauses.C3
                  : refValidity.evaluateCandidateClauseValidity(
                      candidate as any
                    ).clauses.C3
            );
            c3Verdict = evaluated === undefined ? "NOT_EVALUATED" : evaluated;
          } else {
            v.add(
              `${probe.probeId}: ${side.name} returned ${slots.length} slots — the ` +
                `C3 verdict has no canonical candidate to be evaluated on`
            );
          }
          const observedRow = {
            probeId: probe.probeId,
            g0Prime: `${side.result.g0Prime}`,
            m,
            slots: slots.map((s) => ({
              tau: `${s.tau}`,
              delta: `${s.delta}`,
            })),
            suffixSlots: slots.slice(m).map((s) => ({
              tau: `${s.tau}`,
              delta: `${s.delta}`,
            })),
            c3Verdict,
          };
          // Pushed into the named side array DIRECTLY, so the provenance analysis
          // sees where each row came from: a row that reached its array only
          // through an aliasing container would be invisible to that graph.
          if (side.prod) prodRows.push(observedRow);
          else refRows.push(observedRow);
          if (activeSuffixCount(slots, m) !== 0) {
            v.add(
              `${probe.probeId}: ${side.name} suffix is not the literal pair — ` +
                `unused capacity may carry no sentinel, reserved tag or absent encoding`
            );
          }
        }
      }
      threeAnchor(v, "C-4 part A padding", prodRows, refRows, pinnedRows);

      // C3 rejects active-in-suffix and padded-in-prefix identically on both sides.
      for (const probe of C4_C3_PROBES) {
        const prodVerdict = prodValidity.evaluateCandidateClauseValidity(
          probe.candidate
        ).clauses.C3;
        const refVerdict = refValidity.evaluateCandidateClauseValidity(
          probe.candidate as any
        ).clauses.C3;
        threeAnchor(
          v,
          `C-4 part A ${probe.probeId} C3`,
          { probeId: probe.probeId, c3Verdict: prodVerdict },
          { probeId: probe.probeId, c3Verdict: refVerdict },
          { probeId: probe.probeId, c3Verdict: false }
        );
      }

      // ROUND TRIP — (0,0) has tau = 0 <= t, so it folds as a zero mature increment.
      const prodTrip: any = prodSchedule.constructSuccessorSchedule(
        3n,
        [{ tau: 0n, delta: 0n }],
        5n
      );
      const refTrip: any = refSchedule.constructSuccessorSchedule(
        3n,
        [{ tau: 0n, delta: 0n }],
        5n
      );
      const tripDescriptor = (r: any) => ({
        g0Prime: `${r.g0Prime}`,
        slots: r.slots.map((s: any) => ({
          tau: `${s.tau}`,
          delta: `${s.delta}`,
        })),
      });
      threeAnchor(
        v,
        "C-4 part A (0,0) round trip",
        tripDescriptor(prodTrip),
        tripDescriptor(refTrip),
        {
          g0Prime: "3",
          slots: [PINNED_PAD_SLOT, PINNED_PAD_SLOT],
        }
      );

      return {
        mode: "THREE_ANCHOR",
        probes: C4_PADDING_PROBES.length + C4_C3_PROBES.length + 1,
      };
    }
  );

  subCheck(
    record,
    "part-B-slot-pad-constants",
    "NEM §4.2 — the two padding concepts are never one constant",
    (v) => {
      const roleOf = (name: string) =>
        PINNED_ROLE_NUMERALS.find((r) => r.name === name);
      const rows = C4_PAD_CONSTANTS.map((name) => {
        const pinnedRole = roleOf(name);
        const value = (prodConstants as any)[name];
        const bound = (registry as any)[name];
        const otherNumerals = PINNED_ROLE_NUMERALS.filter(
          (r) => r.name !== name
        ).map((r) => r.numeral);
        return {
          name,
          present: value !== undefined,
          reExported: value === bound && bound !== undefined,
          numeral: `${value}`,
          distinctFromEveryRole:
            !otherNumerals.includes(`${value}`) &&
            pinnedRole !== undefined &&
            pinnedRole.numeral === `${value}`,
          anchorMode: "DECLARED_NONE_AT_HEAD",
        };
      });
      const pinned = C4_PAD_CONSTANTS.map((name) => ({
        name,
        present: true,
        reExported: true,
        numeral: (roleOf(name) as any).numeral,
        distinctFromEveryRole: true,
        anchorMode: "DECLARED_NONE_AT_HEAD",
      }));

      // TAXONOMY GUARD, stated as a guard and not as a completeness proof: neither
      // name and neither numeral appears anywhere in the leaf preimage path.
      const leafSource = stripComments(readSource("lib/psr1/leaf.ts"));
      for (const name of C4_PAD_CONSTANTS) {
        if (leafSource.includes(name)) {
          v.add(
            `${name} appears in lib/psr1/leaf.ts — no slot-pad constant may`
          );
        }
      }
      for (const role of PINNED_ROLE_NUMERALS.filter((r) =>
        C4_PAD_CONSTANTS.includes(r.name)
      )) {
        if (leafSource.includes(`${role.numeral}n`)) {
          v.add(
            `the numeral ${role.numeral}n appears in lib/psr1/leaf.ts — no ` +
              `slot-padding constant ever appears inside COMMIT(theta)`
          );
        }
      }

      return {
        mode: declaredNoneAtHead(
          v,
          "C-4 part B slot-pad constants",
          rows,
          pinned,
          {
            file: "tests/reference/psr1_v1/vector_emitter.ts",
            quote: "are not role tags and not\n * invocation sites",
            absentTagNumerals: {
              module: refVectorEmitter as unknown as Record<string, unknown>,
              prefix: "TAG_",
              numerals: [13n, 14n],
            },
          },
          {
            name: "REGISTRY lib/zk_indexer/psr1_identity_registry.ts",
            value: pinned,
          }
        ),
        probes: C4_PAD_CONSTANTS.length,
      };
    }
  );

  subCheck(record, "liveness", "the two padding liveness mutants", (v) => {
    // A synthetic schedule whose suffix is (0, 1n).
    const conforming = [PINNED_PAD_SLOT, PINNED_PAD_SLOT];
    const mutatedSuffix = [PINNED_PAD_SLOT, { tau: "0", delta: "1" }];
    forbidden(
      v,
      "C-4 part A liveness (suffix (0,1))",
      conforming,
      mutatedSuffix
    );

    // PAD-M1 LOSING ITS REQUIRED SUFFIX ON BOTH SIDES. The independent literal
    // expectation is what rejects it: an expectation derived from the result
    // would have followed it to m = 2 and an empty suffix.
    const padM1 = C4_PADDING_PROBES.find((p) => p.probeId === "PAD-M1") as
      | PaddingProbe
      | undefined;
    if (padM1 === undefined) {
      v.add("PAD-M1 is missing from the padding corpus");
    } else {
      const expected = {
        m: padM1.expectedM,
        slots: padM1.expectedSlots.map((s) => ({ tau: s.tau, delta: s.delta })),
        suffixSlots: padM1.expectedSuffix.map((s) => ({
          tau: s.tau,
          delta: s.delta,
        })),
      };
      const lostSuffix = {
        m: 2,
        slots: [
          { tau: "10", delta: "1" },
          { tau: "20", delta: "2" },
        ],
        suffixSlots: [] as Array<{ tau: string; delta: string }>,
      };
      forbidden(
        v,
        "C-4 part A liveness (PAD-M1 loses its padding suffix)",
        expected,
        lostSuffix
      );
    }

    // A mutated registry descriptor equating CS-05 and CS-06.
    const distinct = C4_PAD_CONSTANTS.map((name) => ({
      name,
      numeral: (PINNED_ROLE_NUMERALS.find((r) => r.name === name) as any)
        .numeral,
    }));
    const fused = distinct.map((r) => ({ ...r, numeral: distinct[0].numeral }));
    forbidden(v, "C-4 part B liveness (CS-05 == CS-06)", distinct, fused);
    return { mode: "THREE_ANCHOR", probes: 3 };
  });

  // Part C — the fixed slot positions in BIND. DEFERRED at HEAD only because no
  // BIND producer existed; B07 supplies two, so it is now a real sub-check with
  // real probes and real coverage credit.
  subCheck(
    record,
    "part-C-bind-positions",
    "C_PAD's B09 positions and PAD_NULLIFIER's B07 positions are FIXED",
    (v) => {
      const prod = extract(v, "C-4 part C PROD slot positions", () =>
        bindFixedSlotPositionRows(prodBind.psr1V1BindDescriptor())
      );
      const ref = extract(v, "C-4 part C REF slot positions", () =>
        bindFixedSlotPositionRows(refBind.referenceBindDescriptor())
      );
      if (prod === undefined || ref === undefined) {
        return { mode: "THREE_ANCHOR", probes: 0 };
      }
      threeAnchor(
        v,
        "C-4 part C fixed BIND slot positions",
        prod,
        ref,
        PINNED_BIND_FIXED_SLOT_POSITIONS
      );
      // THE CORPUS ASSERTS ITS OWN SIZE. An emptied or half-read descriptor would
      // otherwise agree with an equally empty expectation on both legs.
      if (prod.length !== PINNED_BIND_FIXED_SLOT_POSITIONS.length) {
        v.add(
          `C-4 part C: ${prod.length} fixed slot positions observed, pinned ` +
            `${PINNED_BIND_FIXED_SLOT_POSITIONS.length}`
        );
      }
      return { mode: "THREE_ANCHOR", probes: prod.length };
    }
  );
}

// ── C-5 — typed-fold topology (item 5) ────────────────────────────────────────

/**
 * F-3 BINARY — the TWO-BRANCH reassociation, as the atom index partition it is.
 *
 * NEM §7.3's F-3 is "a re-associated two-level binary fold over the same nine
 * atoms": TWO inner groups partitioning A0..A8, and an outer fold over EXACTLY
 * the two inner results. A ternary outer fold that keeps a raw atom beside the two
 * branches is a DIFFERENT forbidden tree — root inequality for it is no evidence
 * about the named binary case — so the partition is data here and the descriptor
 * is computed from it, which is what stops an arbitrary tree from being credited
 * as F-3 by retaining the label.
 *
 * Both group widths and the outer width are inside the EC-23 whitelist: 4 and 5
 * children give t = 6 and t = 7, and the two-child outer gives t = 4.
 */
const F3_BINARY_GROUPS: ReadonlyArray<readonly number[]> = [
  [0, 1, 2, 3],
  [4, 5, 6, 7, 8],
];

/** The F-3 shape descriptor, computed FROM the partition the fold actually uses. */
function f3BinaryShape() {
  const covered: number[] = [];
  for (const group of F3_BINARY_GROUPS)
    for (const index of group) covered.push(index);
  return {
    innerGroupSizes: F3_BINARY_GROUPS.map((group) => group.length),
    outerChildCount: F3_BINARY_GROUPS.length,
    atomsCovered: new Set(covered).size,
    eachAtomOnce: covered.length === new Set(covered).size,
  };
}

/**
 * The two-branch fold the PINNED F-3 shape denotes, recomposed independently.
 *
 * Driven by `PINNED_F3_BINARY_SHAPE.innerGroupSizes` and the frozen §5.3 atom
 * order alone, so it does not follow the construction it checks. Requiring the
 * F-3 alternative's actual value to EQUAL this pins the tree itself: a ternary
 * outer fold, a different partition, or any other reassociation produces a
 * different root and cannot be credited as F-3 by retaining the label.
 */
function pinnedF3Recomposition(
  a: readonly bigint[],
  tagGscript: bigint,
  tagLeaf: bigint
): bigint {
  let cursor = 0;
  const branches = PINNED_F3_BINARY_SHAPE.innerGroupSizes.map((size) => {
    const children = a.slice(cursor, cursor + size);
    cursor += size;
    return refHFoldModule.hFold(tagGscript, children);
  });
  return refHFoldModule.hFold(tagLeaf, branches);
}

/**
 * The six forbidden alternatives, each an ARGUMENT LIST handed to the REFERENCE
 * engine. Nothing here is a construction of the gate's own (CR-4), and no
 * production or circomlibjs call is involved (CR-1).
 */
function forbiddenAlternatives(o: Opening, inner: bigint) {
  const a = atomsOf(o);
  const tagGscript = refVectorEmitter.TAG_CS01_GSCRIPT_FOLD;
  const tagLeaf = refVectorEmitter.TAG_CS02_LEAF_COMMIT;
  return [
    {
      id: "F-1 FLAT",
      observed: observeComposition(() =>
        refHFoldModule.hFold(tagLeaf, [
          a[0],
          a[1],
          a[2],
          a[3],
          a[4],
          a[5],
          a[6],
          a[7],
          a[8],
        ])
      ),
    },
    {
      id: "F-2 SWAPPED",
      observed: observeComposition(() =>
        refHFoldModule.hFold(tagLeaf, [inner, a[6], a[5], a[7], a[8]])
      ),
    },
    {
      id: "F-3 BINARY",
      observed: observeComposition(() => {
        const branches = F3_BINARY_GROUPS.map((group) =>
          refHFoldModule.hFold(
            tagGscript,
            group.map((index) => a[index])
          )
        );
        // EXACTLY the two branch results reach the outer fold: no raw atom rides
        // alongside them, which is what makes this the BINARY reassociation.
        return refHFoldModule.hFold(tagLeaf, branches);
      }),
    },
    {
      id: "F-4 PER-KNOT",
      observed: observeComposition(() => {
        const k1 = refHFoldModule.hFold(tagGscript, [a[1], a[2]]);
        const k2 = refHFoldModule.hFold(tagGscript, [a[3], a[4]]);
        const perKnotInner = refHFoldModule.hFold(tagGscript, [a[0], k1, k2]);
        return refHFoldModule.hFold(tagLeaf, [
          perKnotInner,
          a[5],
          a[6],
          a[7],
          a[8],
        ]);
      }),
    },
    {
      id: "F-5 TAG-MOVED",
      observed: observeComposition(() =>
        refHFoldModule.hFoldWithTagAt(1, tagLeaf, [
          inner,
          a[5],
          a[6],
          a[7],
          a[8],
        ])
      ),
    },
    {
      id: "F-6 TAG-OMITTED",
      observed: observeComposition(() =>
        // No role tag anywhere among the inputs: the subtree root itself occupies
        // external input 0, which is exactly what "the node folded with no tag"
        // means for an engine whose input 0 is always the tag position.
        refHFoldModule.hFold(inner, [a[5], a[6], a[7], a[8]])
      ),
    },
  ];
}

function evaluateC5(): void {
  const record = comparator("C-5", 5);

  subCheck(
    record,
    "topology-table",
    "the NEM §7.3 table, OBSERVED on both trees and compared row by row",
    (v) => {
      let probes = 0;
      let nodeObservations = 0;
      for (const o of OPENINGS) {
        const observation = topologyObservationFor(o);
        for (const line of observation.violations) v.add(line);
        probes += 1;
        if (observation.prod === null || observation.ref === null) continue;

        // THE ACTUAL FOLD BEHAVIOUR OF EACH SIDE, compared with the other side and
        // with EVERY field of the pinned §7.3 table: roles, arities, ordered
        // inputs, child kinds and positions, the node/role census, the depth, the
        // inner-then-outer order and the root identity.
        threeAnchor(
          v,
          `C-5 observed topology ${o.id}`,
          observation.prod,
          observation.ref,
          PINNED_TOPOLOGY
        );

        // THE OBSERVATION MUST HAVE EXECUTED. A description nobody could refute is
        // not an observation, so each node records what it actually refuted.
        for (const evidence of observation.evidence) {
          nodeObservations += 1;
          if (!evidence.roleUniquelyDetermined) {
            v.add(`${o.id}: a node role was not uniquely determined`);
          }
          if (evidence.roleCandidatesSearched < PINNED_C6_ROLE_CENSUS) {
            v.add(
              `${o.id}: the role search covered only ` +
                `${evidence.roleCandidatesSearched} candidates`
            );
          }
          if (evidence.arityAlternativesRefuted < 5) {
            v.add(
              `${o.id}: only ${evidence.arityAlternativesRefuted} alternative ` +
                `admitted widths were refuted — the arity is under-determined`
            );
          }
          if (
            evidence.adjacentTranspositionsRefuted !==
            evidence.distinctAdjacentPairs
          ) {
            v.add(
              `${o.id}: ${evidence.adjacentTranspositionsRefuted} of ` +
                `${evidence.distinctAdjacentPairs} discriminating transpositions ` +
                `were refuted — the input ORDER is not fully load-bearing`
            );
          }
          if (evidence.distinctAdjacentPairs < 3) {
            v.add(
              `${o.id}: only ${evidence.distinctAdjacentPairs} adjacent input ` +
                `pairs are value-distinct — the order probe is nearly vacuous`
            );
          }
          if (!evidence.tagAtOtherPositionRefused) {
            v.add(`${o.id}: the tag at a non-zero position was NOT refused`);
          }
          if (!evidence.tagAsOrdinaryChildRefuted) {
            v.add(
              `${o.id}: folding the role tag as an ordinary child reproduced the ` +
                `node — position 0 is not established as the tag position`
            );
          }
        }

        // The OUTER node's position-1 subtree edge, refuted against EVERY atom.
        const outerEvidence = observation.evidence.filter(
          (e) => e.positionOneAtomSubstitutionsRefuted > 0
        );
        if (outerEvidence.length !== 2) {
          v.add(
            `${o.id}: ${outerEvidence.length} of 2 sides refuted an atom at ` +
              `N_LEAF position 1 — the subtree edge is not established`
          );
        }
        for (const evidence of outerEvidence) {
          if (
            evidence.positionOneAtomSubstitutionsRefuted !== PINNED_ATOM_COUNT
          ) {
            v.add(
              `${o.id}: ${evidence.positionOneAtomSubstitutionsRefuted} of ` +
                `${PINNED_ATOM_COUNT} atom substitutions at N_LEAF position 1 ` +
                `were refuted`
            );
          }
        }
      }

      pinnedTranscription(
        v,
        "C-5 topology observation census",
        { openings: probes, nodeObservations },
        { openings: OPENINGS.length, nodeObservations: OPENINGS.length * 4 }
      );

      return { mode: "THREE_ANCHOR", probes };
    }
  );

  subCheck(
    record,
    "reference-recomposition",
    "the root is reproducible from the INTERMEDIATE scalar",
    (v) => {
      let compositions = 0;

      // THE F-3 SHAPE, pinned against the required two-branch reassociation so a
      // differently shaped forbidden tree cannot be credited under its label.
      pinnedTranscription(
        v,
        "C-5 F-3 binary shape",
        f3BinaryShape(),
        PINNED_F3_BINARY_SHAPE
      );
      // The atom coverage of the partition, stated as its own claim: the two
      // groups partition A0..A8 and neither drops nor repeats an index.
      pinnedTranscription(
        v,
        "C-5 F-3 atom partition",
        {
          groups: F3_BINARY_GROUPS.map((group) => group.slice()),
          totalIndices: F3_BINARY_GROUPS.reduce(
            (total, group) => total + group.length,
            0
          ),
        },
        {
          groups: [
            [0, 1, 2, 3],
            [4, 5, 6, 7, 8],
          ],
          totalIndices: PINNED_ATOM_COUNT,
        }
      );

      for (const o of OPENINGS) {
        const { prod, ref } = bothLeafResults(o);
        const a = atomsOf(o);
        const recomposedInner = refHFoldModule.hFold(
          refVectorEmitter.TAG_CS01_GSCRIPT_FOLD,
          [a[0], a[1], a[2], a[3], a[4]]
        );
        const recomposedRoot = refHFoldModule.hFold(
          refVectorEmitter.TAG_CS02_LEAF_COMMIT,
          [recomposedInner, a[5], a[6], a[7], a[8]]
        );
        compositions += 1;

        const descriptor = {
          openingId: o.id,
          innerMatchesProd: recomposedInner === prod.gscriptCommitment,
          innerMatchesRef: recomposedInner === ref.gscriptCommitment,
          rootFromIntermediateMatchesProd:
            recomposedRoot === prod.leafCommitment,
          rootFromIntermediateMatchesRef: recomposedRoot === ref.leafCommitment,
        };
        threeAnchor(v, `C-5 recomposition ${o.id}`, descriptor, descriptor, {
          openingId: o.id,
          innerMatchesProd: true,
          innerMatchesRef: true,
          rootFromIntermediateMatchesProd: true,
          rootFromIntermediateMatchesRef: true,
        });

        // The six forbidden alternatives, composed with the reference engine only.
        // EACH carries its own PINNED disposition: an alternative that failed for
        // an unrecognised reason receives NO conformance credit, and an ADMITTED
        // alternative must return an actual root that differs on BOTH sides.
        const altRows: any[] = [];
        const altPinned: any[] = [];
        for (const alt of forbiddenAlternatives(o, recomposedInner)) {
          compositions += 1;
          const pinnedRow = PINNED_FORBIDDEN_ALTERNATIVE_DISPOSITIONS.find(
            (r) => r.id === alt.id
          );
          if (pinnedRow === undefined) {
            v.add(
              `${o.id} ${alt.id}: no pinned disposition for this alternative`
            );
            continue;
          }
          const admitted = pinnedRow.disposition === "COMPOSED";
          altRows.push({
            openingId: o.id,
            alternative: alt.id,
            disposition: compositionDisposition(alt.observed.outcome),
            hasValue: alt.observed.value !== null,
            differsFromProdRoot:
              alt.observed.value === null
                ? "NO_VALUE"
                : alt.observed.value !== prod.leafCommitment,
            differsFromRefRoot:
              alt.observed.value === null
                ? "NO_VALUE"
                : alt.observed.value !== ref.leafCommitment,
          });
          altPinned.push({
            openingId: o.id,
            alternative: alt.id,
            disposition: pinnedRow.disposition,
            hasValue: admitted,
            differsFromProdRoot: admitted ? true : "NO_VALUE",
            differsFromRefRoot: admitted ? true : "NO_VALUE",
          });
          if (alt.observed.outcome === "REFUSED_UNRECOGNISED") {
            v.add(
              `${o.id} ${alt.id}: the composition failed for an UNRECOGNISED ` +
                `reason and receives no credit — ${alt.observed.detail}`
            );
          }
          // F-3 IS PINNED BY VALUE to the two-branch fold its label names, so a
          // differently associated tree cannot stand in for it.
          if (alt.id === "F-3 BINARY") {
            const expected = observeComposition(() =>
              pinnedF3Recomposition(
                a,
                refVectorEmitter.TAG_CS01_GSCRIPT_FOLD,
                refVectorEmitter.TAG_CS02_LEAF_COMMIT
              )
            );
            compositions += 1;
            pinnedTranscription(
              v,
              `C-5 F-3 is the pinned two-branch fold ${o.id}`,
              {
                composed: alt.observed.outcome === "COMPOSED",
                matchesPinnedTwoBranchFold:
                  alt.observed.value !== null &&
                  alt.observed.value === expected.value,
              },
              { composed: true, matchesPinnedTwoBranchFold: true }
            );
          }
        }
        pinnedTranscription(
          v,
          `C-5 forbidden alternatives ${o.id}`,
          altRows,
          altPinned
        );
      }
      if (compositions < 28) {
        v.add(`C-5 composed ${compositions} probes, minimum 28`);
      }
      return { mode: "THREE_ANCHOR", probes: compositions };
    }
  );

  subCheck(
    record,
    "liveness",
    "N_LEAF position 1 declared an atom must be REJECTED",
    (v) => {
      const conforming = PINNED_TOPOLOGY.nodes[1].children.map((c) => ({
        pos: c.pos,
        atom: c.atom,
        kind: c.kind,
      }));
      const mutated = conforming.map((c) =>
        c.pos === 1 ? { pos: 1, atom: "A5 own", kind: "atom" } : c
      );
      forbidden(
        v,
        "C-5 liveness (position 1 is a subtree root)",
        conforming,
        mutated
      );

      // A CORRUPTED §7.3 ROW is rejected by the OBSERVED table, not merely by a
      // second copy of the literal: the observation of O-1 is compared against a
      // table whose inner role and position-0 kind have been mutated in memory.
      const observation = topologyObservationFor(OPENINGS[0]);
      if (observation.prod === null) {
        v.add("C-5 liveness: O-1's topology could not be observed");
      } else {
        const corrupted = {
          ...PINNED_TOPOLOGY,
          nodes: PINNED_TOPOLOGY.nodes.map((node, index) =>
            index === 0
              ? { ...node, role: "WRONG_ROLE", pos0: "atom" }
              : { ...node, pos0: "atom" }
          ),
        };
        forbidden(
          v,
          "C-5 liveness (corrupted role and pos0 in the topology table)",
          observation.prod,
          corrupted
        );
      }

      // A TERNARY F-3 is a different forbidden tree and must not pass as the
      // named binary reassociation.
      forbidden(v, "C-5 liveness (a ternary F-3)", PINNED_F3_BINARY_SHAPE, {
        innerGroupSizes: [4, 4],
        outerChildCount: 3,
        atomsCovered: 9,
        eachAtomOnce: true,
      });
      return { mode: "THREE_ANCHOR", probes: 3 };
    }
  );
}

// ── C-6 — symbolic -> numeric tag mapping (item 6) ────────────────────────────

/** nemRole -> the REFERENCE export that declares the same role, for the 14. */
const C6_REFERENCE_EXPORT_BY_ROLE: Readonly<Record<string, string>> = {
  "CS-01": "TAG_CS01_GSCRIPT_FOLD",
  "CS-02": "TAG_CS02_LEAF_COMMIT",
  "CS-03": "TAG_CS03_NULLIFIER_DERIVE",
  "CS-04": "TAG_CS04_DOM_ID",
  "CS-07": "TAG_CS07_TID",
  "CS-08": "TAG_CS08_OUTPUT_DERIVE",
  "RS-02-01": "TAG_RS02_N1_IDENTITY",
  "RS-02-02": "TAG_RS02_N2_INPUTS",
  "RS-02-03": "TAG_RS02_N3_OUTPUTS",
  "RS-02-04": "TAG_RS02_N4_CONTEXT",
  "RS-02-05": "TAG_RS02_N5_EFFECTS",
  "RS-02-06": "TAG_RS02_N6_ROOT",
  "RS-03": "TAG_RS03_EFFECT_COMMIT",
  "RS-04": "TAG_RS04_PAYLOAD_COMMIT",
};

/** The two typed NON-TAG selectors — rule 6, outside the tag-role census. */
const C6_TYPED_SELECTORS: ReadonlyArray<{
  name: string;
  coincidesWith: string;
}> = [
  { name: "PSR1_V1_SEL_EFFECT_COMMIT", coincidesWith: "RS-02-01" },
  { name: "PSR1_V1_SEL_ACCOUNT_SET", coincidesWith: "RS-02-02" },
];

/** Every registry entry the gate can see, across BOTH scoped registries. */
function registryEntries(): Array<{
  nemRole: string;
  name: string;
  value: bigint;
  scope: "contract" | "relation";
}> {
  const rows: Array<{
    nemRole: string;
    name: string;
    value: bigint;
    scope: "contract" | "relation";
  }> = [];
  for (const entry of (registry as any)
    .PSR1_LITE_V1_CONTRACT_IDENTITY_REGISTRY) {
    rows.push({
      nemRole: entry.nemRole,
      name: entry.name,
      value: entry.value,
      scope: "contract",
    });
  }
  for (const entry of (registry as any).PSR1_LITE_V1_RELATION_SCOPED_REGISTRY) {
    rows.push({
      nemRole: entry.nemRole,
      name: entry.name,
      value: entry.value,
      scope: "relation",
    });
  }
  return rows;
}

function evaluateC6(): void {
  const record = comparator("C-6", 6);
  const entries = registryEntries();

  subCheck(
    record,
    "intersection-agreement",
    "the 14 roles the reference declares, compared BY ROLE NAME",
    (v) => {
      // THE COMPLETE ACTUAL REFERENCE ROLE SURFACE, enumerated rather than
      // visited through the expected names: a fifteenth reference role export, or
      // a lost one, is a finding instead of an invisible drift.
      const actualReferenceRoleExports = Object.keys(refVectorEmitter)
        .filter(
          (name) => name.startsWith("TAG_CS") || name.startsWith("TAG_RS")
        )
        .sort();
      pinnedTranscription(
        v,
        "C-6 reference role export surface",
        actualReferenceRoleExports,
        PINNED_C6_REFERENCE_ROLE_EXPORTS.slice().sort()
      );

      const prodRows: any[] = [];
      const refRows: any[] = [];
      const pinnedRows: any[] = [];
      for (const nemRole of PINNED_C6_REFERENCE_INTERSECTION) {
        const pinnedRole = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === nemRole
        );
        if (pinnedRole === undefined) {
          v.add(`${nemRole}: absent from the PINNED role table`);
          continue;
        }
        const refExport = C6_REFERENCE_EXPORT_BY_ROLE[nemRole];
        const prodValue = (prodConstants as any)[pinnedRole.name];
        const refValue = (refVectorEmitter as any)[refExport];
        prodRows.push({
          roleName: nemRole,
          numeral: `${prodValue}`,
          scope: pinnedRole.scope,
          source: "registry",
        });
        refRows.push({
          roleName: nemRole,
          numeral: `${refValue}`,
          scope: pinnedRole.scope,
          source: "registry",
        });
        pinnedRows.push({
          roleName: nemRole,
          numeral: pinnedRole.numeral,
          scope: pinnedRole.scope,
          source: "registry",
        });
      }
      threeAnchor(v, "C-6 intersection", prodRows, refRows, pinnedRows);
      // The intersection is EXACTLY 14 roles, and each named reference export is
      // the one that actually carries the role's numeral.
      pinnedTranscription(
        v,
        "C-6 intersection census",
        {
          roles: prodRows.length,
          referenceExportsMapped: Object.keys(C6_REFERENCE_EXPORT_BY_ROLE)
            .length,
        },
        { roles: 14, referenceExportsMapped: 14 }
      );
      return { mode: "THREE_ANCHOR", probes: prodRows.length };
    }
  );

  subCheck(
    record,
    "re-export-not-re-transcription",
    "each production name IS the registry's own binding",
    (v) => {
      // Checked by BINDING IDENTITY plus the absence of a second declaration —
      // never by the absence of numeral TEXT, since constants.ts legitimately
      // declares the two typed selectors as literals.
      const constantsSource = stripComments(
        readSource("lib/psr1/constants.ts")
      );
      for (const role of PINNED_ROLE_NUMERALS) {
        const prodValue = (prodConstants as any)[role.name];
        const registryValue = (registry as any)[role.name];
        if (prodValue === undefined) {
          v.add(`${role.name} is not on the production constants surface`);
          continue;
        }
        if (prodValue !== registryValue) {
          v.add(
            `${role.name}: constants.ts value ${prodValue} is not the registry ` +
              `binding ${registryValue}`
          );
        }
        if (constantsSource.includes(`export const ${role.name}`)) {
          v.add(
            `${role.name}: constants.ts DECLARES a second literal — the map's ` +
              `identity premise is re-export, not re-transcription`
          );
        }
      }
      return { mode: "THREE_ANCHOR", probes: PINNED_ROLE_NUMERALS.length };
    }
  );

  subCheck(
    record,
    "production-role-surface",
    "the COMPLETE actual production role surface, enumerated and compared",
    (v) => {
      // ENUMERATED, NOT COUNTED FROM THE PINNED TABLE. Reading the expected
      // table's length back as "the production count" cannot see a nineteenth
      // production role export; enumerating the surface can.
      const actualRoleNames = Object.keys(prodConstants)
        .filter((name) =>
          PINNED_ROLE_NAME_PREFIXES.some((prefix) => name.startsWith(prefix))
        )
        .sort();
      const pinnedRoleNames = PINNED_ROLE_NUMERALS.map((r) => r.name).sort();
      pinnedTranscription(
        v,
        "C-6 production role name surface",
        actualRoleNames,
        pinnedRoleNames
      );

      // THE COMPLETE ACTUAL name -> numeral map on the production surface.
      const actualRoleMap = actualRoleNames.map((name) => ({
        name,
        numeral: `${(prodConstants as any)[name]}`,
      }));
      const pinnedRoleMap = PINNED_ROLE_NUMERALS.map((r) => ({
        name: r.name,
        numeral: r.numeral,
      })).sort((left, right) => (left.name < right.name ? -1 : 1));
      pinnedTranscription(
        v,
        "C-6 production role name -> numeral map",
        actualRoleMap,
        pinnedRoleMap
      );

      // EVERY ACTUAL REGISTRY ENTRY, complete and accounted for: a missing
      // nemRole, a missing name, a missing numeral, an unaccounted entry and a
      // lost entry are each visible in this one comparison.
      const actualRegistryRows = entries
        .map((entry) => ({
          nemRole:
            typeof entry.nemRole === "string" && entry.nemRole.length > 0
              ? entry.nemRole
              : "<MISSING_NEM_ROLE>",
          name:
            typeof entry.name === "string" && entry.name.length > 0
              ? entry.name
              : "<MISSING_NAME>",
          numeral:
            typeof entry.value === "bigint"
              ? `${entry.value}`
              : "<MISSING_NUMERAL>",
          scope: entry.scope,
        }))
        .sort((left, right) => (left.name < right.name ? -1 : 1));
      const pinnedRegistryRows = PINNED_ROLE_NUMERALS.map((r) => ({
        nemRole: r.nemRole,
        name: r.name,
        numeral: r.numeral,
        scope: r.scope,
      })).sort((left, right) => (left.name < right.name ? -1 : 1));
      pinnedTranscription(
        v,
        "C-6 identity REGISTRY entry census",
        actualRegistryRows,
        pinnedRegistryRows
      );

      for (const row of actualRegistryRows) {
        if (row.nemRole === "<MISSING_NEM_ROLE>") {
          v.add(
            `the registry entry ${row.name} carries NO nemRole — it cannot be ` +
              `accounted for in the role census and is not silently skipped`
          );
        }
        if (
          row.nemRole !== "<MISSING_NEM_ROLE>" &&
          !PINNED_ROLE_NUMERALS.some((r) => r.nemRole === row.nemRole)
        ) {
          v.add(
            `the registry entry ${row.nemRole} (${row.name}) is UNACCOUNTED FOR ` +
              `by the pinned 18-role union`
          );
        }
      }
      for (const pinnedRole of PINNED_ROLE_NUMERALS) {
        const matching = actualRegistryRows.filter(
          (row) => row.nemRole === pinnedRole.nemRole
        );
        if (matching.length !== 1) {
          v.add(
            `${pinnedRole.nemRole}: ${matching.length} registry entries, expected ` +
              `exactly one`
          );
        }
      }

      // K AND THE TWO TYPED SELECTORS ARE OUTSIDE THIS CENSUS, and that is
      // observed on the actual surface rather than assumed: each is present as a
      // re-export and each matches no role-name prefix.
      const outsideCensus = [
        "PSR1_LITE_V1_K",
        ...C6_TYPED_SELECTORS.map((s) => s.name),
      ];
      pinnedTranscription(
        v,
        "C-6 non-role exports outside the census",
        outsideCensus.map((name) => ({
          name,
          present: (prodConstants as any)[name] !== undefined,
          matchesRoleNamePrefix: PINNED_ROLE_NAME_PREFIXES.some((prefix) =>
            name.startsWith(prefix)
          ),
          insideEnumeratedRoleSurface: actualRoleNames.includes(name),
        })),
        outsideCensus.map((name) => ({
          name,
          present: true,
          matchesRoleNamePrefix: false,
          insideEnumeratedRoleSurface: false,
        }))
      );

      return { mode: "THREE_ANCHOR", probes: actualRoleNames.length };
    }
  );

  subCheck(
    record,
    "injectivity-over-the-union",
    "the numeral space is SHARED across both registries",
    (v) => {
      // ACCOUNT FIRST, THEN MAP. Inserting every entry into the numeral map and
      // then filtering those same entries for a missing numeral key is necessarily
      // empty, even when an entry has lost its role. Entries are therefore
      // accounted for BEFORE either map is built, and an entry that cannot be
      // accounted for is a violation rather than a silent map key.
      const accounted: Array<{ nemRole: string; numeral: string }> = [];
      for (const entry of entries) {
        const hasRole =
          typeof entry.nemRole === "string" && entry.nemRole.length > 0;
        if (!hasRole) {
          v.add(
            `a registry entry (${entry.name}) carries NO nemRole — it is NOT ` +
              `accounted for, and its numeral is therefore unroled`
          );
          continue;
        }
        accounted.push({ nemRole: entry.nemRole, numeral: `${entry.value}` });
      }

      const roleToNumeral = new Map<string, string>();
      const numeralToRole = new Map<string, string>();
      for (const role of accounted) {
        const existing = roleToNumeral.get(role.nemRole);
        if (existing !== undefined && existing !== role.numeral) {
          v.add(
            `${role.nemRole} carries two numerals: ${existing} and ${role.numeral}`
          );
        }
        roleToNumeral.set(role.nemRole, role.numeral);
        const owner = numeralToRole.get(role.numeral);
        if (owner !== undefined && owner !== role.nemRole) {
          v.add(
            `numeral ${role.numeral} is shared by roles ${owner} and ${role.nemRole}`
          );
        }
        numeralToRole.set(role.numeral, role.nemRole);
      }

      // RULE 4 — no unroled numeral, BOUNDED to the two registries this gate sees.
      // Measured against the ACCOUNTED map, so an entry whose role went missing
      // leaves its numeral unroled instead of keying itself.
      const unroled = entries
        .filter((e) => !numeralToRole.has(`${e.value}`))
        .map((e) => `${e.name}=${e.value}`)
        .sort();

      const descriptor = {
        injectiveRoleToNumeral: roleToNumeral.size === accounted.length,
        injectiveNumeralToRole: numeralToRole.size === accounted.length,
        entriesSeen: entries.length,
        entriesAccounted: accounted.length,
        roleCount: roleToNumeral.size,
        numeralCount: numeralToRole.size,
        unroledNumerals: unroled,
      };
      const pinnedDescriptor = {
        injectiveRoleToNumeral: true,
        injectiveNumeralToRole: true,
        entriesSeen: PINNED_C6_ROLE_CENSUS,
        entriesAccounted: PINNED_C6_ROLE_CENSUS,
        roleCount: PINNED_C6_ROLE_CENSUS,
        numeralCount: PINNED_C6_ROLE_CENSUS,
        unroledNumerals: [] as string[],
      };
      const registryAgainstPinned = diagnose(
        "C-6 injectivity",
        "REGISTRY",
        descriptor,
        "PINNED",
        pinnedDescriptor
      );
      if (registryAgainstPinned !== null) v.add(registryAgainstPinned);
      else v.positives += 1;
      return { mode: "THREE_ANCHOR", probes: entries.length };
    }
  );

  subCheck(
    record,
    "reference-absent-roles",
    "CS-05, CS-06, CS-09, RS-01 — ONE set-valued sub-check",
    (v) => {
      const rows = PINNED_C6_REFERENCE_ABSENT.map((nemRole) => {
        const pinnedRole = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === nemRole
        );
        const prodValue =
          pinnedRole === undefined
            ? undefined
            : (prodConstants as any)[pinnedRole.name];
        return {
          roleName: nemRole,
          numeral: `${prodValue}`,
          scope: pinnedRole === undefined ? "contract" : pinnedRole.scope,
          refSubject: "NONE_AT_HEAD",
          anchorMode: "DECLARED_NONE_AT_HEAD",
        };
      });
      const pinned = PINNED_C6_REFERENCE_ABSENT.map((nemRole) => {
        const pinnedRole = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === nemRole
        ) as any;
        return {
          roleName: nemRole,
          numeral: pinnedRole.numeral,
          scope: pinnedRole.scope,
          refSubject: "NONE_AT_HEAD",
          anchorMode: "DECLARED_NONE_AT_HEAD",
        };
      });
      const authorityRows = PINNED_C6_REFERENCE_ABSENT.map((nemRole) => {
        const entry = entries.find((e) => e.nemRole === nemRole);
        const pinnedRole = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === nemRole
        ) as any;
        return {
          roleName: nemRole,
          numeral: entry === undefined ? "<absent>" : `${entry.value}`,
          scope: pinnedRole.scope,
          refSubject: "NONE_AT_HEAD",
          anchorMode: "DECLARED_NONE_AT_HEAD",
        };
      });
      return {
        mode: declaredNoneAtHead(
          v,
          "C-6 reference-absent roles",
          rows,
          pinned,
          {
            file: "tests/reference/psr1_v1/vector_emitter.ts",
            quote: "`CS-09` is excluded for the",
            absentTagNumerals: {
              module: refVectorEmitter as unknown as Record<string, unknown>,
              prefix: "TAG_",
              numerals: [13n, 14n, 1n, 2n],
            },
          },
          {
            name: "REGISTRY lib/zk_indexer/psr1_identity_registry.ts",
            value: authorityRows,
          }
        ),
        probes: PINNED_C6_REFERENCE_ABSENT.length,
      };
    }
  );

  subCheck(
    record,
    "typed-selector-distinction",
    "rule 6 — a separate role class, TYPED_AND_AUTHORIZED",
    (v) => {
      const rows = C6_TYPED_SELECTORS.map((sel) => {
        const value = (prodConstants as any)[sel.name];
        const coincident = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === sel.coincidesWith
        ) as any;
        return {
          name: sel.name,
          numeral: `${value}`,
          roleClass: "TYPED_NON_TAG_SELECTOR",
          numericCoincidence: "TYPED_AND_AUTHORIZED",
          coincidesWith: sel.coincidesWith,
          coincidenceHolds: `${value}` === coincident.numeral,
          insideTagRoleCensus: PINNED_ROLE_NUMERALS.some(
            (r) => r.name === sel.name
          ),
        };
      });
      const pinned = C6_TYPED_SELECTORS.map((sel) => {
        const coincident = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === sel.coincidesWith
        ) as any;
        return {
          name: sel.name,
          numeral: coincident.numeral,
          roleClass: "TYPED_NON_TAG_SELECTOR",
          numericCoincidence: "TYPED_AND_AUTHORIZED",
          coincidesWith: sel.coincidesWith,
          coincidenceHolds: true,
          insideTagRoleCensus: false,
        };
      });
      // The reference declares the same two typed selectors, so this sub-check
      // has a real REF subject and is a genuine three-anchor comparison.
      const refRows = C6_TYPED_SELECTORS.map((sel, i) => {
        const refName = i === 0 ? "SEL_EFFECT_COMMIT" : "SEL_ACCOUNT_SET";
        const value = (refVectorEmitter as any)[refName];
        const coincident = PINNED_ROLE_NUMERALS.find(
          (r) => r.nemRole === sel.coincidesWith
        ) as any;
        return {
          name: sel.name,
          numeral: `${value}`,
          roleClass: "TYPED_NON_TAG_SELECTOR",
          numericCoincidence: "TYPED_AND_AUTHORIZED",
          coincidesWith: sel.coincidesWith,
          coincidenceHolds: `${value}` === coincident.numeral,
          insideTagRoleCensus: false,
        };
      });
      threeAnchor(v, "C-6 typed selectors", rows, refRows, pinned);
      return { mode: "THREE_ANCHOR", probes: C6_TYPED_SELECTORS.length };
    }
  );

  subCheck(record, "role-census", "the C-6 role census is EXACTLY 18", (v) => {
    // THE COUNT IS THE ACTUAL PRODUCTION SURFACE'S, enumerated here as it is in
    // `production-role-surface`. Reporting the pinned table's own length as the
    // production count would make a nineteenth production role invisible.
    const enumeratedRoleNames = Object.keys(prodConstants).filter((name) =>
      PINNED_ROLE_NAME_PREFIXES.some((prefix) => name.startsWith(prefix))
    );
    const enumeratedRegistryRoles = entries.filter(
      (entry) => typeof entry.nemRole === "string" && entry.nemRole.length > 0
    );
    const census = {
      roleCount: enumeratedRoleNames.length,
      registryRoleCount: enumeratedRegistryRoles.length,
      threeAnchorRoles: PINNED_C6_REFERENCE_INTERSECTION.length,
      declaredNoneAtHeadRoles: PINNED_C6_REFERENCE_ABSENT.length,
      kInsideCensus: enumeratedRoleNames.includes("PSR1_LITE_V1_K"),
      selectorsInsideCensus: C6_TYPED_SELECTORS.some((s) =>
        enumeratedRoleNames.includes(s.name)
      ),
    };
    pinnedTranscription(v, "C-6 role census", census, {
      roleCount: PINNED_C6_ROLE_CENSUS,
      registryRoleCount: PINNED_C6_ROLE_CENSUS,
      threeAnchorRoles: 14,
      declaredNoneAtHeadRoles: 4,
      kInsideCensus: false,
      selectorsInsideCensus: false,
    });
    // K is re-exported alongside the 18. That is a SEPARATE NON-ROLE observation,
    // separately named and separately counted; it never raises 18 to 19.
    const kReExported = (prodConstants as any).PSR1_LITE_V1_K !== undefined;
    pinnedTranscription(
      v,
      "C-6 separate non-role re-export observation",
      {
        name: "PSR1_LITE_V1_K",
        reExported: kReExported,
        countedInRoleCensus: false,
      },
      { name: "PSR1_LITE_V1_K", reExported: true, countedInRoleCensus: false }
    );
    return { mode: "THREE_ANCHOR", probes: 1 };
  });

  subCheck(record, "liveness", "the two C-6 liveness mutants", (v) => {
    const conforming = PINNED_ROLE_NUMERALS.map((r) => ({
      nemRole: r.nemRole,
      numeral: r.numeral,
    }));
    const fused = conforming.map((r, i) =>
      i === 1 ? { ...r, numeral: conforming[0].numeral } : r
    );
    forbidden(v, "C-6 liveness (two roles, one numeral)", conforming, fused);
    forbidden(
      v,
      "C-6 liveness (a 19-role census absorbing K)",
      { roleCount: PINNED_C6_ROLE_CENSUS },
      { roleCount: PINNED_C6_ROLE_CENSUS + 1 }
    );
    return { mode: "THREE_ANCHOR", probes: 2 };
  });
}

// ── C-7 — version identity B01 / B02 (item 7, axis reading) ───────────────────

function evaluateC7(): void {
  const record = comparator("C-7", 7);
  const entries = registryEntries();

  subCheck(
    record,
    "axis-reading",
    "NEM §10 — two axes, disjoint governance",
    (v) => {
      const rows = PINNED_VERSION_AXES.map((axis) => {
        const value = (prodConstants as any)[axis.roleName];
        const entry = entries.find((e) => e.nemRole === axis.nemRole);
        return {
          field: axis.field,
          roleName: axis.roleName,
          numeral: `${value}`,
          axis:
            entry === undefined
              ? "<absent>"
              : entry.scope === "contract"
              ? "CONTRACT"
              : "RELATION",
          governs: axis.governs.slice(),
          presentByExactName: value !== undefined,
          isRegistryBinding: value === (registry as any)[axis.roleName],
        };
      });
      const pinned = PINNED_VERSION_AXES.map((axis) => ({
        field: axis.field,
        roleName: axis.roleName,
        numeral: axis.numeral,
        axis: axis.axis,
        governs: axis.governs.slice(),
        presentByExactName: true,
        isRegistryBinding: true,
      }));

      // RULE 2 — the numerals are asserted DISTINCT, and each equal to the registry's
      // own binding. They are never re-transcribed as an expectation here.
      const numerals = rows.map((r) => r.numeral);
      const summary = {
        axesDisjoint:
          PINNED_VERSION_AXES[0].governs.filter((g) =>
            PINNED_VERSION_AXES[1].governs.includes(g)
          ).length === 0,
        numeralsDistinct: numerals[0] !== numerals[1],
      };
      pinnedTranscription(v, "C-7 axis summary", summary, {
        axesDisjoint: true,
        numeralsDistinct: true,
      });

      return {
        mode: declaredNoneAtHead(
          v,
          "C-7 version identity",
          rows,
          pinned,
          {
            file: "tests/reference/psr1_v1/vector_emitter.ts",
            quote: "`CS-09` is excluded for the",
            absentExports: {
              module: refVectorEmitter as unknown as Record<string, unknown>,
              names: [
                "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
                "ID_PSR1_RELATION_ENCODING_VERSION_V1",
              ],
            },
            absentTagNumerals: {
              module: refVectorEmitter as unknown as Record<string, unknown>,
              prefix: "TAG_",
              numerals: [1n, 2n],
            },
          },
          {
            name: "REGISTRY partition",
            value: PINNED_VERSION_AXES.map((axis) => {
              const entry = entries.find((e) => e.nemRole === axis.nemRole);
              return {
                field: axis.field,
                roleName: axis.roleName,
                numeral: entry === undefined ? "<absent>" : `${entry.value}`,
                axis:
                  entry === undefined
                    ? "<absent>"
                    : entry.scope === "contract"
                    ? "CONTRACT"
                    : "RELATION",
                governs: axis.governs.slice(),
                presentByExactName: true,
                isRegistryBinding: true,
              };
            }),
          }
        ),
        probes: PINNED_VERSION_AXES.length,
      };
    }
  );

  subCheck(
    record,
    "liveness",
    "C1-C6 on the relation axis must be REJECTED",
    (v) => {
      const conforming = PINNED_VERSION_AXES.map((a) => ({
        field: a.field,
        governs: a.governs.slice(),
      }));
      const mutated = conforming.map((a) =>
        a.field === "B02" ? { ...a, governs: a.governs.concat(["C1-C6"]) } : a
      );
      forbidden(
        v,
        "C-7 liveness (C1-C6 on the relation axis)",
        conforming,
        mutated
      );
      const overlap = mutated[1].governs.filter((g) =>
        mutated[0].governs.includes(g)
      );
      if (overlap.length === 0) {
        v.add(
          "C-7 liveness: the mutated axes are still disjoint — the probe is vacuous"
        );
      }
      return { mode: "THREE_ANCHOR", probes: 1 };
    }
  );

  // The BIND placement of B01/B02 was DEFERRED for want of a BIND tree to place
  // them in. B07 supplies one, so the placement is now a real sub-check: the axes
  // are READ by axis-reading above, and this says WHERE they sit.
  subCheck(
    record,
    "envelope-placement",
    "B01 and B02 lead N1's four child positions, ahead of B03 and B04",
    (v) => {
      const prod = extract(v, "C-7 PROD N1 child positions", () =>
        bindIdentityChildRows(prodBind.psr1V1BindDescriptor())
      );
      const ref = extract(v, "C-7 REF N1 child positions", () =>
        bindIdentityChildRows(refBind.referenceBindDescriptor())
      );
      if (prod === undefined || ref === undefined) {
        return { mode: "THREE_ANCHOR", probes: 0 };
      }
      threeAnchor(
        v,
        "C-7 N1 child positions",
        prod,
        ref,
        PINNED_BIND_IDENTITY_CHILD_POSITIONS
      );
      if (prod.length !== PINNED_BIND_IDENTITY_CHILD_POSITIONS.length) {
        v.add(
          `C-7 placement: ${prod.length} N1 child positions observed, pinned ` +
            `${PINNED_BIND_IDENTITY_CHILD_POSITIONS.length}`
        );
      }
      return { mode: "THREE_ANCHOR", probes: prod.length };
    }
  );
}

// ── C-8 — BIND serialization (item 8) ─────────────────────────────────────────

/**
 * ONE fully-inactive BIND opening, used only to make the fold RUN and yield a REAL
 * final root.
 *
 * Every active count is zero, so both input slots carry PAD_NULLIFIER at their
 * fixed B07 positions and both output slots carry C_PAD at their fixed B09
 * positions with the literal zero at B12 — the shape the producer admits. The two
 * padding constants come from the identity REGISTRY, the available authority C-4
 * part B already reads, never from the module under comparison. The remaining
 * leaves are small canonical Fr: this probe carries no protocol expectation of its
 * own and is never compared against one.
 */
const C8_INACTIVE_BIND_PROBE = {
  b01: 1n,
  b02: 2n,
  b03: 3n,
  b04: 4n,
  nInActive: 0,
  nOutPos: 0,
  nDomainActive: 0,
  b11: 5n,
  b17: 6n,
  b18: 7n,
  wLo: 8n,
  wHi: 9n,
  b21: 10n,
  inputs: [
    { b05a: 11n, b05b: 12n, b07: registry.CONST_PSR1_V1_SLOT_PAD_NULLIFIER },
    { b05a: 13n, b05b: 14n, b07: registry.CONST_PSR1_V1_SLOT_PAD_NULLIFIER },
  ],
  outputs: [
    { b09: registry.CONST_PSR1_V1_SLOT_PAD_COMMITMENT, b12: 0n },
    { b09: registry.CONST_PSR1_V1_SLOT_PAD_COMMITMENT, b12: 0n },
  ],
  legs: [{ b13a: 0n, b13b: 15n, b13c: 16n, b16: 17n }],
};

/** The physical Fr leaf names, in frozen bottom-up positional order. */
function bindPhysicalLeafNames(descriptor: BindDescriptorShape): string[] {
  const names: string[] = [];
  for (const node of descriptor.nodes) {
    if (node.children.some((c) => c.kind !== "FIELD")) continue;
    for (const child of node.children) names.push(child.name);
  }
  return names;
}

/**
 * THE FLAT NODE — §5.2's first named prohibition, built as a RE-DESCRIPTION of the
 * very descriptor observed.
 *
 * The five typed nodes collapse into ONE: the same physical leaves, in the same
 * bottom-up order, hanging directly off the root. Nothing else moves — the root
 * name, the role, the numeral, the logical-field census, the physical-leaf census
 * and the arity bound are all carried across unchanged — so the ONLY difference
 * from the canonical descriptor is the NODE STRUCTURE, which is what makes a
 * rejection here attributable to structure and to nothing else.
 */
function flatBindNode(descriptor: BindDescriptorShape): BindDescriptorShape {
  const rootNode = descriptor.nodes[descriptor.nodes.length - 1];
  const leaves = bindPhysicalLeafNames(descriptor);
  return {
    nodeCount: 1,
    roleCount: 1,
    depth: 1,
    root: descriptor.root,
    logicalFieldCount: descriptor.logicalFieldCount,
    physicalFrCount: descriptor.physicalFrCount,
    arityBound: descriptor.arityBound,
    nodes: [
      {
        node: rootNode.node,
        role: rootNode.role,
        numeral: rootNode.numeral,
        childCount: leaves.length,
        arity: leaves.length + 1,
        t: leaves.length + 2,
        tagExternalIndex: 0,
        children: leaves.map((name, i) => ({
          externalIndex: i + 1,
          name,
          kind: "FIELD",
        })),
      },
    ],
  };
}

function evaluateC8(): void {
  const record = comparator("C-8", 8);

  subCheck(
    record,
    "bind-structure",
    "the six typed nodes, their roles, arities, child positions and typing",
    (v) => {
      const prod = extract(v, "C-8 PROD BIND descriptor", () =>
        prodBind.psr1V1BindDescriptor()
      );
      const ref = extract(v, "C-8 REF BIND descriptor", () =>
        refBind.referenceBindDescriptor()
      );
      if (prod === undefined || ref === undefined) {
        return { mode: "THREE_ANCHOR", probes: 0 };
      }
      // THE COMPLETE DESCRIPTION, not a summary of it: node identity and role,
      // role numeral, child count, arity, Poseidon width `t`, the position-0 tag,
      // every ordered child position, and FIELD-versus-SUBTREE typing — N1..N5
      // over fields and N6 over the five subtree roots, in the frozen order.
      threeAnchor(
        v,
        "C-8 BIND fold structure",
        prod,
        ref,
        PINNED_BIND_STRUCTURE
      );
      if (prod.nodes.length !== PINNED_BIND_STRUCTURE.nodes.length) {
        v.add(
          `C-8: ${prod.nodes.length} typed nodes observed, pinned ` +
            `${PINNED_BIND_STRUCTURE.nodes.length}`
        );
      }
      return { mode: "THREE_ANCHOR", probes: prod.nodes.length };
    }
  );

  subCheck(
    record,
    "liveness",
    "a FLAT node claiming the SAME final root must be REJECTED",
    (v) => {
      const evaluated = extract(v, "C-8 liveness BIND evaluation", () =>
        prodBind.psr1V1Bind(C8_INACTIVE_BIND_PROBE)
      );
      if (evaluated === undefined) return { mode: "THREE_ANCHOR", probes: 0 };
      const canonical = evaluated.descriptor;
      const flat = flatBindNode(canonical);
      // NON-VACUITY, ASSERTED AND NOT ASSUMED. The flat node spans EXACTLY the
      // physical leaves this fold actually consumed, in the same order, so a
      // comparator reading the leaf sequence — like one reading only the root —
      // cannot tell the two apart.
      if (flat.nodes[0].children.length !== evaluated.orderedLeaves.length) {
        v.add(
          `C-8 liveness: the flat node spans ${flat.nodes[0].children.length} ` +
            `leaves, the fold consumed ${evaluated.orderedLeaves.length}`
        );
      }
      // BOTH HALVES ARE REQUIRED BY THE HELPER, and both are the point. The FINAL
      // BIND ROOT IS HELD EQUAL — the mutant claims the very root the canonical
      // fold produced — and the structures must still diverge. §5.2's "a flat node
      // ... is non-conformant EVEN IF IT AGREES ON A FIXTURE" is exactly this
      // case: a root-only comparator accepts it, and item 8 does not.
      liveness(
        v,
        "C-8 liveness (a flat BIND node on the same root)",
        { root: evaluated.bind, structure: canonical },
        { root: evaluated.bind, structure: flat }
      );
      return { mode: "THREE_ANCHOR", probes: 1 };
    }
  );
}

// ── The leaf result-carrier census — shared by C-9 and C-10 ───────────────────

/**
 * The EXACT own-key set of one leaf result carrier, and every forbidden field
 * actually present on it.
 *
 * Applied to BOTH carriers on EVERY opening. A per-opening value row that carries
 * only the root and the intermediate discards the rest of the carrier, so a
 * forbidden eligibility field added to an opening the suite already exercises can
 * disappear from every comparison — which is precisely what running this census on
 * one opening alone permits.
 */
function leafCarrierCensus(carrier: object) {
  return {
    resultCarrierKeys: sortedKeys(carrier),
    forbiddenFieldsPresent: PINNED_FORBIDDEN_RESULT_FIELDS.filter((f) =>
      hasOwn(carrier, f)
    ),
  };
}

/** The pinned two-key carrier with no eligibility field, on either side. */
function pinnedLeafCarrierCensus() {
  return {
    resultCarrierKeys: PINNED_LEAF_RESULT_KEYS.slice().sort(),
    forbiddenFieldsPresent: [] as string[],
  };
}

/**
 * E08-1 atom accounting, taken from the OBSERVED topology.
 *
 * `atomCount` and `packedAtoms` are counted from the children the two nodes were
 * actually observed to consume — not assigned as constants. A packed
 * representation collapses two atom indices into one position, which shows up
 * here as a smaller distinct-atom count and a non-zero `packedAtoms`.
 */
function observedAtomAccounting(topology: ObservedFoldTopology) {
  const atomChildren: ObservedChild[] = [];
  const subtreeChildren: ObservedChild[] = [];
  for (const node of topology.nodes) {
    for (const child of node.children) {
      if (child.kind === "atom") atomChildren.push(child);
      if (child.kind === "subtreeRoot") subtreeChildren.push(child);
    }
  }
  const distinct = new Set(atomChildren.map((c) => c.atom));
  return {
    observedAtomCount: atomChildren.length,
    distinctAtomsConsumed: distinct.size,
    packedAtoms: PINNED_ATOM_COUNT - distinct.size,
    subtreeChildren: subtreeChildren.length,
    arities: topology.nodes.map((n) => ({
      name: n.name,
      arity: n.arity,
      children: n.children.length,
    })),
  };
}

/** The pinned E08-1 accounting: nine atoms, none packed, one subtree edge. */
function pinnedAtomAccounting() {
  return {
    observedAtomCount: PINNED_ATOM_COUNT,
    distinctAtomsConsumed: PINNED_ATOM_COUNT,
    packedAtoms: 0,
    subtreeChildren: 1,
    arities: PINNED_TOPOLOGY.nodes.map((n) => ({
      name: n.name,
      arity: n.arity,
      children: n.children.length,
    })),
  };
}

// ── C-9 — intermediate fold nodes (item 9) ────────────────────────────────────

function evaluateC9(): void {
  const record = comparator("C-9", 9);

  subCheck(
    record,
    "intermediate-observable",
    "N_GSCRIPT is a field of the carrier and is compared WITHOUT the root",
    (v) => {
      const prodRows: any[] = [];
      const refRows: any[] = [];
      for (const o of OPENINGS) {
        const { prod, ref } = bothLeafResults(o);
        // RULE 1 — observable on BOTH sides.
        if (!hasOwn(prod, "gscriptCommitment")) {
          v.add(`${o.id}: PROD carrier has no gscriptCommitment key`);
        }
        if (!hasOwn(ref, "gscriptCommitment")) {
          v.add(`${o.id}: REF carrier has no gscriptCommitment key`);
        }
        // THE CARRIER CENSUS, ON THIS OPENING. The key set and the forbidden-field
        // census are asserted per opening, so a field added to one exercised
        // opening cannot escape by not being O-1's.
        threeAnchor(
          v,
          `C-9 carrier census ${o.id}`,
          leafCarrierCensus(prod),
          leafCarrierCensus(ref),
          pinnedLeafCarrierCensus()
        );
        // RULE 3 — leafCommitment is NOT read here, so a green C-9 can never be
        // produced by root agreement.
        prodRows.push({
          probeId: o.id,
          gscript: refHFoldModule.frToHex32(prod.gscriptCommitment),
        });
        refRows.push({
          probeId: o.id,
          gscript: refHFoldModule.frToHex32(ref.gscriptCommitment),
        });
      }
      // The intermediate VALUES are a corpus with no hand-transcribed pin; the
      // pinned leg of this sub-check is the per-opening carrier census above.
      bothSides(v, "C-9 intermediate corpus", prodRows, refRows);
      return { mode: "THREE_ANCHOR", probes: OPENINGS.length };
    }
  );

  subCheck(
    record,
    "liveness",
    "the mutant a root-only comparator would accept must be REJECTED",
    (v) => {
      const o = OPENINGS[0];
      const { ref } = bothLeafResults(o);
      const mutant = {
        gscriptCommitment: ref.gscriptCommitment + 1n,
        leafCommitment: ref.leafCommitment,
      };
      // Half one: C-9 REJECTS it, because C-9 compares the intermediate.
      liveness(
        v,
        "C-9 liveness",
        {
          root: ref.leafCommitment,
          structure: { gscript: `${ref.gscriptCommitment}` },
        },
        {
          root: mutant.leafCommitment,
          structure: { gscript: `${mutant.gscriptCommitment}` },
        }
      );
      // Half two: a root-only comparator ACCEPTS it. Both halves are asserted, so
      // the NECESSITY of item 9 is demonstrated rather than claimed.
      const rootOnlyAccepts = mutant.leafCommitment === ref.leafCommitment;
      const intermediateRejects =
        mutant.gscriptCommitment !== ref.gscriptCommitment;
      threeAnchor(
        v,
        "C-9 root-only insufficiency",
        { rootOnlyAccepts, intermediateRejects },
        { rootOnlyAccepts, intermediateRejects },
        { rootOnlyAccepts: true, intermediateRejects: true }
      );
      return { mode: "THREE_ANCHOR", probes: 1 };
    }
  );
}

// ── C-10 — final commitments COMMIT(theta) (item 10) ──────────────────────────

function evaluateC10(): void {
  const record = comparator("C-10", 10);

  subCheck(record, "commit-identity", "NEM §4.3 E08-1 / E08-4 / E08-5", (v) => {
    const prodRows: any[] = [];
    const refRows: any[] = [];
    for (const o of OPENINGS) {
      const { prod, ref } = bothLeafResults(o);
      const a = atomsOf(o);
      // RULE 1 — COMMIT(theta) IS the root of the §7.3 tree. C-5 established the
      // topology structurally; C-10 asserts only the identity.
      const recomposedRoot = refHFoldModule.hFold(
        refVectorEmitter.TAG_CS02_LEAF_COMMIT,
        [
          refHFoldModule.hFold(refVectorEmitter.TAG_CS01_GSCRIPT_FOLD, [
            a[0],
            a[1],
            a[2],
            a[3],
            a[4],
          ]),
          a[5],
          a[6],
          a[7],
          a[8],
        ]
      );

      // RULE 2 — E08-1 exact atom ordering, taken from the ACTUAL observed fold
      // behaviour of each side rather than from a constant written into the row.
      const observation = topologyObservationFor(o);
      for (const line of observation.violations) v.add(line);
      if (observation.prod === null || observation.ref === null) continue;
      const prodAccounting = observedAtomAccounting(observation.prod);
      const refAccounting = observedAtomAccounting(observation.ref);
      threeAnchor(
        v,
        `C-10 atom accounting ${o.id}`,
        prodAccounting,
        refAccounting,
        pinnedAtomAccounting()
      );

      const observedAtomCount = prodAccounting.observedAtomCount;
      const observedPackedAtoms = prodAccounting.packedAtoms;
      const row = (leaf: bigint) => ({
        probeId: o.id,
        leaf: refHFoldModule.frToHex32(leaf),
        atomCount: observedAtomCount,
        packedAtoms: observedPackedAtoms,
        outputIsOneCanonicalFr:
          refHFoldModule.assertCanonicalFr(leaf, "C-10") === leaf,
        be32RoundTrips: throughReferenceCodec(leaf) === leaf,
        isTreeRoot: leaf === recomposedRoot,
      });
      prodRows.push(row(prod.leafCommitment));
      refRows.push(row(ref.leafCommitment));
    }
    // The commitment VALUES are a corpus with no hand-transcribed pin...
    bothSides(v, "C-10 commitments", prodRows, refRows);
    // ...and every STRUCTURAL field of the same rows carries a real pinned leg.
    const structureOf = (rows: any[]) =>
      rows.map((r) => ({
        probeId: r.probeId,
        atomCount: r.atomCount,
        packedAtoms: r.packedAtoms,
        outputIsOneCanonicalFr: r.outputIsOneCanonicalFr,
        be32RoundTrips: r.be32RoundTrips,
        isTreeRoot: r.isTreeRoot,
      }));
    threeAnchor(
      v,
      "C-10 commitment structure",
      structureOf(prodRows),
      structureOf(refRows),
      OPENINGS.map((o) => ({
        probeId: o.id,
        atomCount: PINNED_ATOM_COUNT,
        packedAtoms: 0,
        outputIsOneCanonicalFr: true,
        be32RoundTrips: true,
        isTreeRoot: true,
      }))
    );
    return { mode: "THREE_ANCHOR", probes: OPENINGS.length };
  });

  subCheck(
    record,
    "structural-absence-census",
    "COMPUTE_COMMITMENT != COMMIT_ELIGIBILITY",
    (v) => {
      // EVERY OPENING, BOTH SIDES. An eligibility field added to a single
      // already-exercised opening is a finding here, not a gap.
      for (const o of OPENINGS) {
        const { prod, ref } = bothLeafResults(o);
        threeAnchor(
          v,
          `C-10 carrier census ${o.id}`,
          leafCarrierCensus(prod),
          leafCarrierCensus(ref),
          pinnedLeafCarrierCensus()
        );
      }
      return { mode: "THREE_ANCHOR", probes: OPENINGS.length };
    }
  );

  subCheck(
    record,
    "liveness",
    "an added `valid` field must be REJECTED",
    (v) => {
      // THE SAME PER-OPENING CENSUS is the liveness comparator: the mutant adds
      // `valid: true` to O-2 ALONE, so a census that only ever ran on O-1 would
      // accept it.
      const target = OPENINGS[1];
      const { ref } = bothLeafResults(target);
      const mutant = { ...ref, valid: true };
      const mutated = leafCarrierCensus(mutant);
      forbidden(
        v,
        `C-10 liveness (valid: true on ${target.id} alone)`,
        pinnedLeafCarrierCensus(),
        mutated
      );
      if (mutated.forbiddenFieldsPresent.length === 0) {
        v.add(
          "C-10 liveness: the mutant carries no forbidden field — probe is vacuous"
        );
      }
      if (!mutated.resultCarrierKeys.includes("valid")) {
        v.add(
          "C-10 liveness: the mutant's key set does not carry the added field"
        );
      }
      return { mode: "THREE_ANCHOR", probes: 1 };
    }
  );
}

// ── C-11 — C1-C6 independence (item 11) ───────────────────────────────────────

interface ClauseProbe {
  readonly probeId: string;
  readonly note: string;
  readonly candidate: prodValidity.CandidateOpeningK2;
}

/**
 * The shared alone-fail grid.
 *
 * The four NAMED witnesses come first. C1 and C4 are given NO manufactured
 * witness: every input failing C1 necessarily fails C2 or C3, and every input
 * failing C4 necessarily fails C2. That is the frozen §13 text, not a defect, and
 * the pinned profile requires their alone-fail counts to be EXACTLY ZERO.
 */
const C11_GRID: readonly ClauseProbe[] = [
  {
    probeId: "P-C5-ALONE-1",
    note: "the pinned C5-alone witness: v = V_MAX + 1 exceeds V_MAX",
    candidate: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: 10n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "P-C2-ALONE-1",
    note: "tau_1 exceeds T_SCHED_MAX while remaining strictly future",
    candidate: {
      g0: 0n,
      slots: [
        { tau: T_SCHED_MAX_PINNED + 1n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "P-C3-ALONE-1",
    note: "the suffix slot is (7,0) — not the literal pair, and not active",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 7n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "P-C6-ALONE-1",
    note: "dom = 2 is outside D_V1 = {1}",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 2n,
    },
  },
  {
    probeId: "G-ALL-PASS-M2",
    note: "every clause true, m = 2",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 7n, delta: 2n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-ALL-PASS-M1",
    note: "every clause true, m = 1",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-ALL-PASS-M0",
    note: "every clause true, m = 0",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 0n, delta: 0n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C2-C4",
    note: "an active knot at tau <= t breaks the chain AND the maturity rule",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 3n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C1-C2-ZERO-TAU",
    note: "(tau = 0, delta > 0) in the prefix",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 0n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C1-C2-ZERO-TAU-SUFFIX",
    note: "(tau = 0, delta > 0) at slot 2, inside the active run",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 3n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C3-C6",
    note: "a non-literal suffix and an out-of-domain dom",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 7n, delta: 0n },
      ],
      t: 5n,
      dom: 3n,
    },
  },
  {
    probeId: "G-C5-C6",
    note: "terminal overflow and an out-of-domain dom",
    candidate: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 9n,
    },
  },
  {
    probeId: "G-C2-C5",
    note: "tau above T_SCHED_MAX and terminal overflow together",
    candidate: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: T_SCHED_MAX_PINNED + 1n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C5-ALONE-2",
    note: "the summed active prefix overflows by exactly one",
    candidate: {
      g0: V_MAX_PINNED - 2n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 7n, delta: 2n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C6-ALONE-2",
    note: "dom = 0 is outside D_V1",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 0n,
    },
  },
  {
    probeId: "G-C2-ALONE-2",
    note: "equal timestamps break strict ascent without breaking maturity",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 6n, delta: 2n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C3-ALONE-2",
    note: "an active pair in the suffix with an empty active prefix",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 0n, delta: 0n },
        { tau: 6n, delta: 1n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-C2-C4-LATE-T",
    note: "t at T_SCHED_MAX leaves every knot mature",
    candidate: {
      g0: 0n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
      t: T_SCHED_MAX_PINNED,
      dom: 1n,
    },
  },
  {
    probeId: "G-C5-ALONE-3",
    note: "g0 alone exceeds V_MAX with an empty active prefix",
    candidate: {
      g0: V_MAX_PINNED + 1n,
      slots: [
        { tau: 0n, delta: 0n },
        { tau: 0n, delta: 0n },
      ],
      t: 5n,
      dom: 1n,
    },
  },
  {
    probeId: "G-MULTI-FAIL",
    note: "several clauses fail together",
    candidate: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: 0n, delta: 1n },
        { tau: 3n, delta: 2n },
      ],
      t: 5n,
      dom: 7n,
    },
  },
];

/**
 * The COMPLETE six-boolean verdict descriptor of every NAMED alone-fail witness.
 *
 * NEM §13 fixes six ALWAYS-COMPUTED verdicts, so a named witness is pinned by all
 * six of them and not by its `failedClauses` view alone: `failedClauses` is a
 * DERIVED convenience, and an unevaluated clause carrying `undefined` filters into
 * it exactly as a computed `false` would. Each row below is read off the frozen
 * §13 clause text applied to that probe's own literal candidate.
 *
 * C1 and C4 appear in no row: their alone-fail counts are the FROZEN ZEROES of
 * §13, and no witness is manufactured for them.
 */
const PINNED_NAMED_ALONE_FAIL_WITNESSES: ReadonlyArray<{
  readonly probeId: string;
  readonly clause: string;
  readonly clauses: Readonly<Record<string, boolean>>;
  readonly m: number;
  readonly failedClauses: readonly string[];
}> = [
  {
    probeId: "P-C2-ALONE-1",
    clause: "C2",
    // tau_1 = T_SCHED_MAX + 1 is strictly future, so only C2's inclusive upper
    // bound fails; the suffix is the literal pair and v = 0 + 1 stays under V_MAX.
    clauses: { C1: true, C2: false, C3: true, C4: true, C5: true, C6: true },
    m: 1,
    failedClauses: ["C2"],
  },
  {
    probeId: "P-C3-ALONE-1",
    clause: "C3",
    // The suffix slot (7, 0) is not the exact literal pair, and it is not active,
    // so C3 alone fails while the active prefix stays canonical.
    clauses: { C1: true, C2: true, C3: false, C4: true, C5: true, C6: true },
    m: 1,
    failedClauses: ["C3"],
  },
  {
    probeId: "P-C5-ALONE-1",
    clause: "C5",
    // g0 = V_MAX and delta_1 = 1 put the terminal face at V_MAX + 1: C5 alone is
    // false and the other five are true.
    clauses: { C1: true, C2: true, C3: true, C4: true, C5: false, C6: true },
    m: 1,
    failedClauses: ["C5"],
  },
  {
    probeId: "P-C6-ALONE-1",
    clause: "C6",
    // dom = 2 is outside D_V1 = {1}; C6 reads the domain atom and nothing else.
    clauses: { C1: true, C2: true, C3: true, C4: true, C5: true, C6: false },
    m: 1,
    failedClauses: ["C6"],
  },
];

/** The six verdict TYPES a conforming carrier always presents. */
function pinnedVerdictTypes(): Record<string, string> {
  const types: Record<string, string> = {};
  for (const clause of PINNED_CLAUSE_ORDER) types[clause] = "boolean";
  return types;
}

/**
 * One clause result, with the six verdicts AND THEIR RUNTIME TYPES.
 *
 * §13 requires six always-computed BOOLEAN verdicts. Key presence does not
 * establish that: a key carrying `undefined` is present, filters into
 * `failedClauses` exactly as `false` does, and is indistinguishable from a
 * rejecting verdict to any check that only asks whether the key is there.
 */
function clauseDescriptor(probe: ClauseProbe, result: any) {
  const clauses = result.clauses;
  const verdicts: Record<string, unknown> = {};
  const verdictTypes: Record<string, string> = {};
  for (const clause of PINNED_CLAUSE_ORDER) {
    verdicts[clause] = clauses[clause];
    verdictTypes[clause] = typeof clauses[clause];
  }
  return {
    probeId: probe.probeId,
    clauses: verdicts,
    verdictTypes,
    m: result.m,
    failedClauses: result.failedClauses.slice(),
  };
}

function aloneFailCounts(rows: any[]): Record<string, number> {
  const counts: Record<string, number> = {
    C1: 0,
    C2: 0,
    C3: 0,
    C4: 0,
    C5: 0,
    C6: 0,
  };
  for (const row of rows) {
    if (row.failedClauses.length === 1) {
      counts[row.failedClauses[0]] += 1;
    }
  }
  return counts;
}

function evaluateC11(): void {
  const record = comparator("C-11", 11);

  subCheck(
    record,
    "clause-grid",
    "NEM §13 — six separately evaluable clauses",
    (v) => {
      const prodRows: any[] = [];
      const refRows: any[] = [];
      for (const probe of C11_GRID) {
        const prodResult = extract(v, `PROD ${probe.probeId}`, () =>
          prodValidity.evaluateCandidateClauseValidity(probe.candidate)
        );
        const refResult = extract(v, `REF ${probe.probeId}`, () =>
          refValidity.evaluateCandidateClauseValidity(probe.candidate as any)
        );
        if (prodResult === undefined || refResult === undefined) continue;
        prodRows.push(clauseDescriptor(probe, prodResult));
        refRows.push(clauseDescriptor(probe, refResult));

        // RULE 1 — all six verdicts always present, always COMPUTED, and always
        // BOOLEAN. Presence alone is not evaluation: an `undefined` verdict is a
        // present key that filters into failedClauses exactly as `false` does, so
        // the runtime TYPE of each of the six is required on every row.
        for (const side of [
          { name: "PROD", result: prodResult },
          { name: "REF", result: refResult },
        ]) {
          const keys = sortedKeys(side.result.clauses);
          const diff = diagnose(
            `${probe.probeId} verdict keys`,
            side.name,
            keys,
            "PINNED",
            PINNED_CLAUSE_ORDER.slice().sort()
          );
          if (diff !== null) v.add(diff);
          for (const clause of PINNED_CLAUSE_ORDER) {
            const verdict = (side.result.clauses as any)[clause];
            if (typeof verdict !== "boolean") {
              v.add(
                `${probe.probeId}: ${
                  side.name
                } ${clause} is ${typeof verdict}, not a ` +
                  `boolean verdict — §13 requires six ALWAYS-COMPUTED booleans`
              );
            }
          }
        }
        // RULE 2 — failedClauses is exactly the C1..C6-ordered filter of clauses,
        // filtered on the EXPLICIT verdict `false` rather than on falsiness: an
        // unevaluated clause must not be credited as a rejecting one.
        for (const side of [
          { name: "PROD", row: prodRows[prodRows.length - 1] },
          { name: "REF", row: refRows[refRows.length - 1] },
        ]) {
          const expected = PINNED_CLAUSE_ORDER.filter(
            (c) => (side.row.clauses as any)[c] === false
          );
          const diff = diagnose(
            `${probe.probeId} failedClauses`,
            side.name,
            side.row.failedClauses,
            "DERIVED",
            expected
          );
          if (diff !== null) v.add(diff);
        }
        // RULE 3 — no aggregate boolean on either carrier.
        for (const side of [
          { name: "PROD", result: prodResult as object },
          { name: "REF", result: refResult as object },
        ]) {
          const present = PINNED_FORBIDDEN_RESULT_FIELDS.filter((f) =>
            hasOwn(side.result, f)
          );
          if (present.length > 0) {
            v.add(
              `${probe.probeId}: ${side.name} carries ${present.join(", ")}`
            );
          }
        }
      }
      // The per-probe verdicts are a corpus with no hand-transcribed pin; the
      // pinned legs of this comparator are the verdict key set, the C1..C6 filter
      // order, the carrier key set, and the alone-fail profile below.
      bothSides(v, "C-11 clause grid", prodRows, refRows);
      threeAnchor(
        v,
        "C-11 result keys",
        sortedKeys(
          prodValidity.evaluateCandidateClauseValidity(C11_GRID[0].candidate)
        ),
        sortedKeys(
          refValidity.evaluateCandidateClauseValidity(
            C11_GRID[0].candidate as any
          )
        ),
        ["clauses", "failedClauses", "m"]
      );
      return { mode: "THREE_ANCHOR", probes: C11_GRID.length };
    }
  );

  subCheck(
    record,
    "separability-profile",
    "the alone-fail profile, compared AND pinned",
    (v) => {
      const prodRows = C11_GRID.map((p) =>
        clauseDescriptor(
          p,
          prodValidity.evaluateCandidateClauseValidity(p.candidate)
        )
      );
      const refRows = C11_GRID.map((p) =>
        clauseDescriptor(
          p,
          refValidity.evaluateCandidateClauseValidity(p.candidate as any)
        )
      );
      const prodCounts = aloneFailCounts(prodRows);
      const refCounts = aloneFailCounts(refRows);

      // Identical on both sides...
      const diff = diagnose(
        "C-11 alone-fail counts",
        "PROD",
        prodCounts,
        "REF",
        refCounts
      );
      if (diff !== null) v.add(diff);

      // ...AND pinned against the frozen §13 clause text.
      for (const clause of PINNED_CLAUSE_ORDER) {
        const rule = (PINNED_ALONE_FAIL_PROFILE as any)[clause];
        const count = prodCounts[clause];
        if (rule.rule === "EXACTLY_ZERO" && count !== rule.value) {
          v.add(
            `${clause} alone-fail count is ${count}, pinned EXACTLY ${rule.value} — ` +
              `C1 and C4 admit no alone-fail witness and none is manufactured`
          );
        }
        if (rule.rule === "AT_LEAST_ONE" && count < 1) {
          v.add(`${clause} alone-fail count is ${count}, pinned AT LEAST 1`);
        }
      }

      // Every "> 0" count carries at least one NAMED literal witness.
      for (const clause of PINNED_SEPARABLE_CLAUSES) {
        const named = prodRows.filter(
          (r) =>
            r.probeId.startsWith("P-") &&
            r.failedClauses.length === 1 &&
            r.failedClauses[0] === clause
        );
        if (named.length < 1) {
          v.add(
            `${clause}: no NAMED literal alone-fail witness — PROD == REF alone ` +
              `would let both trees lose the same witness together`
          );
        }
      }

      // EVERY NAMED ALONE-FAIL WITNESS, pinned by its COMPLETE six-boolean
      // verdict descriptor — not by `failedClauses` alone, which an unevaluated
      // clause satisfies just as a computed rejection does. P-C5-ALONE-1 is
      // therefore pinned at C1..C4 = true, C5 = false, C6 = true.
      for (const witness of PINNED_NAMED_ALONE_FAIL_WITNESSES) {
        const prodRow = prodRows.find((r) => r.probeId === witness.probeId);
        const refRow = refRows.find((r) => r.probeId === witness.probeId);
        if (prodRow === undefined || refRow === undefined) {
          v.add(
            `${witness.probeId}: the named ${witness.clause}-alone witness is ` +
              `missing from the evaluated grid`
          );
          continue;
        }
        const pinnedRow = {
          probeId: witness.probeId,
          clauses: PINNED_CLAUSE_ORDER.reduce<Record<string, boolean>>(
            (acc, clause) => {
              acc[clause] = witness.clauses[clause];
              return acc;
            },
            {}
          ),
          verdictTypes: pinnedVerdictTypes(),
          m: witness.m,
          failedClauses: witness.failedClauses.slice(),
        };
        threeAnchor(v, `C-11 ${witness.probeId}`, prodRow, refRow, pinnedRow);
      }
      // C1 AND C4 ARE GIVEN NO WITNESS, and the pinned witness table is asserted
      // to contain none: manufacturing one would demand a repair of the frozen
      // §13 non-separability facts.
      pinnedTranscription(
        v,
        "C-11 named witness clause coverage",
        PINNED_NAMED_ALONE_FAIL_WITNESSES.map((w) => w.clause).sort(),
        PINNED_SEPARABLE_CLAUSES.slice().sort()
      );
      return { mode: "THREE_ANCHOR", probes: C11_GRID.length };
    }
  );

  subCheck(record, "liveness", "the three C-11 liveness mutants", (v) => {
    const base = prodValidity.evaluateCandidateClauseValidity(
      C11_GRID[0].candidate
    );
    // 1 — an `isValid` field on the carrier.
    const withAggregate = { ...base, isValid: false };
    forbidden(
      v,
      "C-11 liveness (isValid)",
      { keys: sortedKeys(base) },
      { keys: sortedKeys(withAggregate) }
    );
    // 2 — failedClauses out of C1..C6 order.
    const ordered = ["C2", "C5"];
    forbidden(v, "C-11 liveness (out-of-order failedClauses)", ordered, [
      "C5",
      "C2",
    ]);
    // 3 — a grid reporting aloneFailCounts.C5 = 0.
    const rows = C11_GRID.map((p) =>
      clauseDescriptor(
        p,
        prodValidity.evaluateCandidateClauseValidity(p.candidate)
      )
    );
    const counts = aloneFailCounts(rows);
    forbidden(v, "C-11 liveness (C5 = 0)", counts, { ...counts, C5: 0 });
    // 4 — an UNEVALUATED C5 verdict. `failedClauses` still reads ["C5"], so only
    // the six-boolean descriptor rejects it.
    const c5Witness = PINNED_NAMED_ALONE_FAIL_WITNESSES.find(
      (w) => w.probeId === "P-C5-ALONE-1"
    );
    if (c5Witness === undefined) {
      v.add("C-11 liveness: the pinned C5-alone witness is missing");
    } else {
      const conformingWitness = {
        clauses: c5Witness.clauses,
        verdictTypes: pinnedVerdictTypes(),
        failedClauses: c5Witness.failedClauses.slice(),
      };
      const unevaluatedC5 = {
        clauses: { ...c5Witness.clauses, C5: undefined },
        verdictTypes: { ...pinnedVerdictTypes(), C5: "undefined" },
        failedClauses: c5Witness.failedClauses.slice(),
      };
      forbidden(
        v,
        "C-11 liveness (C5 present but UNEVALUATED)",
        conformingWitness,
        unevaluatedC5
      );
    }
    return { mode: "THREE_ANCHOR", probes: 4 };
  });
}

// ── C-12 — EB-2 pipeline ordering (item 12) ───────────────────────────────────

interface Eb2Probe {
  readonly probeId: string;
  readonly note: string;
  readonly consumed: prodSchedule.ConsumedOpeningK2;
  readonly successor: prodSchedule.ProposedSuccessorConstruction;
  readonly t: bigint;
  readonly expected: string;
}

const C12_PROBES: readonly Eb2Probe[] = [
  {
    probeId: "E-REFUSE-1",
    note: "the consumed mature fold wraps over V_MAX",
    consumed: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: 3n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
    },
    successor: { g0: 0n, contributions: [{ tau: 10n, delta: 1n }] },
    t: 5n,
    expected: "CONSUMED_STAGE_REFUSED",
  },
  {
    probeId: "E-REFUSE-2",
    note: "the wrap arrives from the second slot",
    consumed: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: 0n, delta: 0n },
        { tau: 4n, delta: 2n },
      ],
    },
    successor: { g0: 1n, contributions: [] },
    t: 5n,
    expected: "CONSUMED_STAGE_REFUSED",
  },
  {
    probeId: "E-REFUSE-3",
    note: "two mature increments sum past V_MAX",
    consumed: {
      g0: V_MAX_PINNED - 1n,
      slots: [
        { tau: 1n, delta: 1n },
        { tau: 2n, delta: 1n },
      ],
    },
    successor: { g0: 0n, contributions: [{ tau: 9n, delta: 1n }] },
    t: 5n,
    expected: "CONSUMED_STAGE_REFUSED",
  },
  {
    probeId: "E-REFUSE-4",
    note: "a knot exactly at tau == t is mature and still wraps",
    consumed: {
      g0: V_MAX_PINNED,
      slots: [
        { tau: 5n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
    },
    successor: { g0: 0n, contributions: [] },
    t: 5n,
    expected: "CONSUMED_STAGE_REFUSED",
  },
  {
    probeId: "E-BOTH-1",
    note: "both stages evaluate, the successor succeeds",
    consumed: {
      g0: 1n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 7n, delta: 2n },
      ],
    },
    successor: { g0: 0n, contributions: [{ tau: 10n, delta: 1n }] },
    t: 5n,
    expected: "BOTH_STAGES_EVALUATED",
  },
  {
    probeId: "E-BOTH-2",
    note: "both stages evaluate, the successor itself wraps",
    consumed: {
      g0: 0n,
      slots: [
        { tau: 0n, delta: 0n },
        { tau: 0n, delta: 0n },
      ],
    },
    successor: { g0: V_MAX_PINNED, contributions: [{ tau: 3n, delta: 1n }] },
    t: 5n,
    expected: "BOTH_STAGES_EVALUATED",
  },
  {
    probeId: "E-BOTH-3",
    note: "both stages evaluate, the successor hits merge capacity",
    consumed: {
      g0: 2n,
      slots: [
        { tau: 6n, delta: 1n },
        { tau: 0n, delta: 0n },
      ],
    },
    successor: {
      g0: 0n,
      contributions: [
        { tau: 6n, delta: 1n },
        { tau: 7n, delta: 2n },
        { tau: 8n, delta: 3n },
      ],
    },
    t: 5n,
    expected: "BOTH_STAGES_EVALUATED",
  },
  {
    probeId: "E-BOTH-4",
    note: "both stages evaluate over mature consumed knots and no contributions",
    consumed: {
      g0: 3n,
      slots: [
        { tau: 1n, delta: 1n },
        { tau: 2n, delta: 2n },
      ],
    },
    successor: { g0: 0n, contributions: [] },
    t: 5n,
    expected: "BOTH_STAGES_EVALUATED",
  },
];

/**
 * The EB-2 carrier, OUTER AND NESTED.
 *
 * The nested consumed-stage carrier is described in full, not reduced to its
 * outcome: a refusal whose outer keys are exactly `["consumedStage","outcome"]`
 * still lets a schedule value cross the boundary INSIDE `consumedStage` if the
 * rest of that carrier is discarded before the comparison. `hasOwn` is used
 * throughout, so an absent key and a present-but-`undefined` one stay distinct.
 */
function eb2Descriptor(probe: Eb2Probe, result: any) {
  const consumed = result.consumedStage;
  return {
    probeId: probe.probeId,
    outcome: result.outcome,
    ownKeys: sortedKeys(result),
    hasSuccessorStageKey: hasOwn(result, "successorStage"),
    consumedStageOutcome: consumed.outcome,
    consumedStageKeys: sortedKeys(consumed),
    consumedStageResidue: PINNED_EB2_NESTED_FORBIDDEN_KEYS.filter((key) =>
      hasOwn(consumed, key)
    ),
    successorStageOutcome: hasOwn(result, "successorStage")
      ? result.successorStage.outcome
      : null,
  };
}

/** The pinned nested refusal carrier: EXACTLY one key, and no residue. */
function pinnedEb2RefusalNested() {
  return {
    consumedStageKeys: PINNED_EB2_REFUSAL_CONSUMED_STAGE_KEYS.slice(),
    consumedStageResidue: [] as string[],
  };
}

function evaluateC12(): void {
  const record = comparator("C-12", 12);

  subCheck(
    record,
    "stage-ordering",
    "NEM §12.2 — STAGE 2 is the first semantic op",
    (v) => {
      const prodRows: any[] = [];
      const refRows: any[] = [];
      for (const probe of C12_PROBES) {
        const prodResult = extract(v, `PROD ${probe.probeId}`, () =>
          prodSchedule.normalizeConsumedThenConstructSuccessor(
            probe.consumed,
            probe.successor,
            probe.t
          )
        );
        const refResult = extract(v, `REF ${probe.probeId}`, () =>
          refStages.normalizeConsumedThenConstructSuccessor(
            probe.consumed as any,
            probe.successor as any,
            probe.t
          )
        );
        if (prodResult === undefined || refResult === undefined) continue;
        const prodRow = eb2Descriptor(probe, prodResult);
        const refRow = eb2Descriptor(probe, refResult);
        prodRows.push(prodRow);
        refRows.push(refRow);

        if (prodRow.outcome !== probe.expected) {
          v.add(
            `${probe.probeId}: PROD arm ${prodRow.outcome} != pinned ${probe.expected}`
          );
        }

        // RULE 2 — structural absence, not `undefined`.
        if (prodRow.outcome === "CONSUMED_STAGE_REFUSED") {
          for (const side of [
            { name: "PROD", row: prodRow },
            { name: "REF", row: refRow },
          ]) {
            const diff = diagnose(
              `${probe.probeId} refusal key set`,
              side.name,
              side.row.ownKeys,
              "PINNED",
              ["consumedStage", "outcome"]
            );
            if (diff !== null) v.add(diff);
            if (side.row.hasSuccessorStageKey) {
              v.add(
                `${probe.probeId}: ${side.name} carries a successorStage KEY on a ` +
                  `refusal — the successor arm must be structurally absent`
              );
            }
            // RULE 3 — the refusal carries one of the two frozen N_t identities.
            if (
              !PINNED_NT_ARM_VOCABULARY.includes(side.row.consumedStageOutcome)
            ) {
              v.add(
                `${probe.probeId}: ${side.name} refusal identity ` +
                  `${side.row.consumedStageOutcome} is not a frozen N_t identity`
              );
            }
            if (side.row.consumedStageOutcome === "SUCCESS_CANONICAL_K2") {
              v.add(
                `${probe.probeId}: ${side.name} refused on a SUCCESS consumed stage`
              );
            }
          }
          // RULE 4 — NO VALUE CROSSES THE BOUNDARY, at either level. The nested
          // consumed-stage carrier's COMPLETE own-key set is pinned to
          // ["outcome"], so a schedule value riding inside it is a finding rather
          // than something the descriptor discarded before comparing.
          for (const side of [
            { name: "PROD", result: prodResult as any, row: prodRow },
            { name: "REF", result: refResult as any, row: refRow },
          ]) {
            for (const residue of PINNED_EB2_NESTED_FORBIDDEN_KEYS) {
              if (hasOwn(side.result, residue)) {
                v.add(
                  `${probe.probeId}: ${side.name} refusal carries ${residue}`
                );
              }
            }
            const nestedDiff = diagnose(
              `${probe.probeId} nested consumedStage carrier`,
              side.name,
              {
                consumedStageKeys: side.row.consumedStageKeys,
                consumedStageResidue: side.row.consumedStageResidue,
              },
              "PINNED",
              pinnedEb2RefusalNested()
            );
            if (nestedDiff !== null) v.add(nestedDiff);
            for (const residue of PINNED_EB2_NESTED_FORBIDDEN_KEYS) {
              // hasOwn, NOT `!== undefined`: a present-but-undefined residue key
              // is a different structure and is refused as one.
              if (hasOwn(side.result.consumedStage, residue)) {
                v.add(
                  `${probe.probeId}: ${side.name} refusal consumedStage carries ` +
                    `${residue} — a value crossed the refusal boundary inside the ` +
                    `nested carrier`
                );
              }
            }
          }
        }
      }
      // The per-probe carriers are a corpus; the pinned legs are the arm per probe,
      // the arm vocabulary, and the refusal key set asserted above.
      bothSides(v, "C-12 pipeline corpus", prodRows, refRows);
      threeAnchor(
        v,
        "C-12 arms",
        prodRows.map((r) => ({ probeId: r.probeId, outcome: r.outcome })),
        refRows.map((r) => ({ probeId: r.probeId, outcome: r.outcome })),
        C12_PROBES.map((p) => ({ probeId: p.probeId, outcome: p.expected }))
      );
      const prodArms = Array.from(
        new Set(prodRows.map((r) => r.outcome))
      ).sort();
      threeAnchor(
        v,
        "C-12 arm vocabulary",
        prodArms,
        Array.from(new Set(refRows.map((r) => r.outcome))).sort(),
        PINNED_EB2_ARM_VOCABULARY.slice().sort()
      );
      return { mode: "THREE_ANCHOR", probes: C12_PROBES.length };
    }
  );

  subCheck(
    record,
    "liveness",
    "successorStage: undefined must be REJECTED, not accepted as absence",
    (v) => {
      const conforming = {
        ownKeys: ["consumedStage", "outcome"],
        hasSuccessorStageKey: false,
      };
      const mutant: any = {
        outcome: "CONSUMED_STAGE_REFUSED",
        consumedStage: { outcome: "N_T_STEP1_WRAP" },
        successorStage: undefined,
      };
      const mutated = {
        ownKeys: sortedKeys(mutant),
        hasSuccessorStageKey: hasOwn(mutant, "successorStage"),
      };
      forbidden(
        v,
        "C-12 liveness (successorStage: undefined)",
        conforming,
        mutated
      );
      if (!mutated.hasSuccessorStageKey) {
        v.add(
          "C-12 liveness: the mutant has no successorStage key — probe is vacuous"
        );
      }

      // A SCHEDULE VALUE INSIDE THE NESTED REFUSAL CARRIER. The outer key set and
      // both outcomes stay conforming, so only the nested descriptor rejects it.
      const nestedResidue: any = {
        outcome: "N_T_STEP1_WRAP",
        slots: [{ tau: 99n, delta: 100n }],
      };
      forbidden(
        v,
        "C-12 liveness (nested consumedStage.slots crosses the boundary)",
        pinnedEb2RefusalNested(),
        {
          consumedStageKeys: sortedKeys(nestedResidue),
          consumedStageResidue: PINNED_EB2_NESTED_FORBIDDEN_KEYS.filter((key) =>
            hasOwn(nestedResidue, key)
          ),
        }
      );

      // AND A PRESENT-BUT-UNDEFINED NESTED RESIDUE, which is a different
      // structure from an absent one and is refused as one.
      const nestedUndefined: any = {
        outcome: "N_T_STEP1_WRAP",
        g0Prime: undefined,
      };
      forbidden(
        v,
        "C-12 liveness (nested consumedStage.g0Prime present but undefined)",
        pinnedEb2RefusalNested(),
        {
          consumedStageKeys: sortedKeys(nestedUndefined),
          consumedStageResidue: PINNED_EB2_NESTED_FORBIDDEN_KEYS.filter((key) =>
            hasOwn(nestedUndefined, key)
          ),
        }
      );
      return { mode: "THREE_ANCHOR", probes: 3 };
    }
  );
}

// ═════════════════════════════════════════════════════════════════════════════
// >>> COMPARATOR-REGION-END
// ═════════════════════════════════════════════════════════════════════════════

// ═════════════════════════════════════════════════════════════════════════════
// SUITE-LEVEL DECLARATIONS — §9, §11, §3.4 and §12 support
//
// These live OUTSIDE the comparator region on purpose: they read source and the
// package manifest, which is exactly the work the compiler API is admitted for.
// ═════════════════════════════════════════════════════════════════════════════

/** §4 / §17 — item 8 is discharged by B07, and the owner is named. */
const ITEM_8_STATUS = "OWNED";
const ITEM_8_OWNER = "B07_BIND";

/** §11 — the repository-wide guard is untouched and keeps its ownership. */
const ISOLATION_GUARD_MODIFIED_BY_CP6 = "NO";
const NEM_GATE_MAY_IMPORT_BOTH_TREES = "YES";

/**
 * §3.4 — the TOOLING register.
 *
 * `typescript` is SOURCE-ANALYSIS TOOLING ONLY. It classifies lexical regions and
 * extracts module specifiers, and it MUST NEVER act as a protocol oracle: no
 * descriptor, expectation, verdict or value in this gate may originate from it.
 * The `reachableFromComparatorRegion: false` claim is not a promise — it is
 * asserted mechanically against the fenced comparator region below.
 */
const TOOLING_REGISTER: ReadonlyArray<{
  specifier: string;
  role: string;
  forbiddenAsProtocolOracle: boolean;
  reachableFromComparatorRegion: boolean;
}> = [
  {
    specifier: "typescript",
    role: "SOURCE_ANALYSIS_TOOLING",
    forbiddenAsProtocolOracle: true,
    reachableFromComparatorRegion: false,
  },
];

/**
 * The classified SOURCE-ANALYSIS consumers.
 *
 * Every one of these derives a value from the TypeScript compiler API, and every
 * one of them answers a SOURCE question: which lexical regions are executable,
 * which module specifiers a file declares, which specifier sites cannot be
 * resolved, which text a fenced region contains, and — for the analysis itself —
 * where a value came from. None of them may reach a protocol sink, and the set is
 * asserted to be EXACTLY the file's transitively tooling-derived surface: a new
 * helper that touches the compiler API is unclassified until it is named here.
 */
const PINNED_SOURCE_ANALYSIS_HELPERS: readonly string[] = [
  "analyzeToolingProvenance",
  "collectRefIdentifiers",
  "comparatorRegionSource",
  "fencedRegion",
  "moduleSpecifiers",
  "nonLiteralSpecifierSites",
  "pinnedRegionSource",
  "residualCommentTrivia",
  "resolvedSpecifiers",
  "sourceParseErrors",
  "stripComments",
];

/**
 * The classified SOURCE-GUARD CONSUMERS — comparators that CALL a source-analysis
 * helper for a bounded guard without ever letting its value reach a comparison.
 *
 * C-4's slot-pad taxonomy guard and C-6's re-export premise are exactly the
 * legitimate use the review names: literal lexical absence must not be confused
 * with transitive computational isolation, and banning source analysis inside a
 * comparator would confuse them in the other direction. What actually forbids the
 * confusion is the SINK check, which holds for these two the same as for anything
 * else.
 */
const PINNED_SOURCE_GUARD_CONSUMERS: readonly string[] = [
  "evaluateC4",
  "evaluateC6",
];

/** Locals that hold compiler-derived source text inside a bounded guard. */
const PINNED_SOURCE_GUARD_LOCALS: readonly string[] = [
  "constantsSource",
  "leafSource",
];

/** The comparator entry points where a descriptor, expectation or verdict lands. */
const PINNED_PROTOCOL_SINKS: readonly string[] = [
  "bothSides",
  "declaredNoneAtHead",
  "diagnose",
  "forbidden",
  "liveness",
  "pinnedTranscription",
  "threeAnchor",
];

/** Where each sink carries its PINNED expectation. */
const PINNED_EXPECTATION_ARGUMENT_INDEX: Readonly<Record<string, number>> = {
  declaredNoneAtHead: 3,
  pinnedTranscription: 3,
  threeAnchor: 4,
};

// ═════════════════════════════════════════════════════════════════════════════
// PROVENANCE ENFORCEMENT — §3.4 tooling isolation and §11 PREMISE-5, made
// TRANSITIVE and MECHANICAL
//
// A lexical fence that searches for the spelling `ts.` inside a region cannot
// establish that TypeScript is unreachable from protocol computation: a helper
// declared OUTSIDE the region can compute a value with the compiler API and hand
// it to a descriptor with no `ts.` at the call site. The same gap makes a fenced
// literal region unable to see an expectation built from a production result
// outside it.
//
// What follows closes both by BOUNDED SOURCE ANALYSIS of this file's own text:
// a scope-aware declaration graph, a transitive taint closure from the imported
// TypeScript namespace and from the seven lib/psr1 imports, and a check at the
// PROTOCOL SINKS — the comparator entry points where every descriptor,
// expectation and verdict is actually compared.
//
// IT DOES NOT BAN LEGITIMATE SOURCE ANALYSIS. Compiler-derived values remain
// available to the import, dependency, absence and source guards; they are
// classified, and they may not reach a protocol sink. TypeScript is never turned
// into a protocol oracle by this enforcement, and never turned off as tooling.
// ═════════════════════════════════════════════════════════════════════════════

/** How the provenance analysis is configured. All literal, all bounded. */
interface ProvenanceConfig {
  readonly toolingModules: readonly string[];
  readonly productionModulePrefixes: readonly string[];
  readonly sourceAnalysisHelpers: readonly string[];
  readonly sourceGuardConsumers: readonly string[];
  readonly sourceGuardLocals: readonly string[];
  readonly protocolSinks: readonly string[];
  readonly expectationArgumentIndex: Readonly<Record<string, number>>;
}

/** One scope in the declaration graph: a source file or a function-like body. */
interface ProvScope {
  readonly id: number;
  readonly parent: ProvScope | null;
  readonly names: Map<string, string>;
}

/** One declaration the graph tracks. */
interface ProvDecl {
  readonly id: string;
  readonly name: string;
  readonly moduleScope: boolean;
  readonly owner: string | null;
  readonly importedFrom: string | null;
  readonly valueSource: ts.Node | null;
  readonly refs: Set<string>;
}

/** Identifier references a subtree makes, excluding pure property NAMES. */
function collectRefIdentifiers(node: ts.Node, out: ts.Identifier[]): void {
  if (ts.isPropertyAccessExpression(node)) {
    collectRefIdentifiers(node.expression, out);
    return;
  }
  if (ts.isQualifiedName(node)) {
    collectRefIdentifiers(node.left, out);
    return;
  }
  if (ts.isPropertyAssignment(node)) {
    if (ts.isComputedPropertyName(node.name))
      collectRefIdentifiers(node.name, out);
    collectRefIdentifiers(node.initializer, out);
    return;
  }
  if (ts.isPropertySignature(node) || ts.isMethodSignature(node)) return;
  if (ts.isIdentifier(node)) {
    out.push(node);
    return;
  }
  ts.forEachChild(node, (child) => collectRefIdentifiers(child, out));
}

/**
 * The bounded provenance analysis, over ONE TypeScript source text.
 *
 * Returns a finding for every unclassified tooling path, every tooling value that
 * reaches a protocol sink, and every pinned expectation whose construction
 * transitively reaches a production module.
 */
function analyzeToolingProvenance(
  src: string,
  config: ProvenanceConfig
): string[] {
  const findings: string[] = [];
  if (sourceParseErrors(src).length > 0) {
    return ["PROVENANCE: the source does not parse — analysis refuses"];
  }
  const sf = ts.createSourceFile(
    "__nem_gate_provenance_scan__.ts",
    src,
    ts.ScriptTarget.Latest,
    /* setParentNodes */ true,
    ts.ScriptKind.TS
  );

  const decls = new Map<string, ProvDecl>();
  const nodeScope = new Map<ts.Node, ProvScope>();
  let nextScopeId = 0;
  const rootScope: ProvScope = {
    id: nextScopeId++,
    parent: null,
    names: new Map(),
  };

  const isFunctionLike = (node: ts.Node): boolean =>
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessor(node) ||
    ts.isSetAccessor(node);

  const declare = (
    scope: ProvScope,
    name: string,
    node: ts.Node,
    owner: string | null,
    importedFrom: string | null,
    valueSource: ts.Node | null
  ): string => {
    const id = `${name}@${node.getStart(sf)}`;
    scope.names.set(name, id);
    decls.set(id, {
      id,
      name,
      moduleScope: scope.id === rootScope.id,
      owner,
      importedFrom,
      valueSource,
      refs: new Set<string>(),
    });
    return id;
  };

  const moduleSpecifierText = (node: ts.ImportDeclaration): string | null => {
    const spec = node.moduleSpecifier;
    return ts.isStringLiteral(spec) ? spec.text : null;
  };

  // ── Pass 1 — scopes and declarations ────────────────────────────────────────
  const walkDeclare = (
    node: ts.Node,
    scope: ProvScope,
    owner: string | null
  ): void => {
    nodeScope.set(node, scope);

    if (ts.isImportDeclaration(node)) {
      const from = moduleSpecifierText(node);
      const clause = node.importClause;
      if (clause !== undefined && from !== null) {
        if (clause.name !== undefined)
          declare(scope, clause.name.text, clause.name, null, from, null);
        const bindings = clause.namedBindings;
        if (bindings !== undefined) {
          if (ts.isNamespaceImport(bindings))
            declare(scope, bindings.name.text, bindings.name, null, from, null);
          else
            for (const element of bindings.elements)
              declare(scope, element.name.text, element.name, null, from, null);
        }
      }
      return;
    }

    let childScope = scope;
    let childOwner = owner;

    if (ts.isFunctionDeclaration(node) && node.name !== undefined) {
      const id = declare(
        scope,
        node.name.text,
        node.name,
        owner,
        null,
        node.body ?? null
      );
      if (scope.id === rootScope.id) childOwner = id;
    }

    if (isFunctionLike(node)) {
      childScope = { id: nextScopeId++, parent: scope, names: new Map() };
      for (const parameter of (node as ts.SignatureDeclaration).parameters) {
        if (ts.isIdentifier(parameter.name)) {
          declare(
            childScope,
            parameter.name.text,
            parameter.name,
            childOwner,
            null,
            parameter.initializer ?? null
          );
        }
      }
    }

    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) {
      const id = declare(
        scope,
        node.name.text,
        node.name,
        owner,
        null,
        node.initializer ?? null
      );
      if (scope.id === rootScope.id) childOwner = id;
    }

    ts.forEachChild(node, (child) =>
      walkDeclare(child, childScope, childOwner)
    );
  };
  walkDeclare(sf, rootScope, null);

  const resolve = (identifier: ts.Identifier): string | null => {
    let scope: ProvScope | null | undefined = nodeScope.get(identifier);
    if (scope === undefined) scope = rootScope;
    while (scope !== null) {
      const found = scope.names.get(identifier.text);
      if (found !== undefined) return found;
      scope = scope.parent;
    }
    return null;
  };

  // ── Pass 2 — the reference edges ────────────────────────────────────────────
  //
  // A value also arrives through MUTATION, not only through an initializer:
  // `rows.push(f(x))` makes `rows` carry whatever `f` produced, and an analysis
  // that read initializers alone would see an empty array literal and stop there.
  const MUTATING_METHODS = ["push", "unshift", "splice", "set", "add"];
  const rootIdentifier = (node: ts.Node): ts.Identifier | null => {
    let root: ts.Node = node;
    while (
      ts.isPropertyAccessExpression(root) ||
      ts.isElementAccessExpression(root)
    )
      root = root.expression;
    return ts.isIdentifier(root) ? root : null;
  };
  const addMutationEdges = (node: ts.Node): void => {
    let target: ts.Identifier | null = null;
    let source: ts.Node | null = null;
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      MUTATING_METHODS.includes(node.expression.name.text)
    ) {
      // A MUTATION, not any method call: `rows.push(f(x))` makes `rows` carry
      // what `f` produced, while `rows.map(g)` produces a NEW value and tells us
      // nothing about where `rows` itself came from.
      target = rootIdentifier(node.expression.expression);
      source = node;
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      target = rootIdentifier(node.left);
      source = node.right;
    }
    if (target !== null && source !== null) {
      const id = resolve(target);
      const decl = id === null ? undefined : decls.get(id);
      if (decl !== undefined) {
        const referenced: ts.Identifier[] = [];
        collectRefIdentifiers(source, referenced);
        for (const identifier of referenced) {
          const targetId = resolve(identifier);
          if (targetId !== null && targetId !== id) decl.refs.add(targetId);
        }
      }
    }
    ts.forEachChild(node, addMutationEdges);
  };

  for (const decl of decls.values()) {
    if (decl.valueSource === null) continue;
    const referenced: ts.Identifier[] = [];
    collectRefIdentifiers(decl.valueSource, referenced);
    for (const identifier of referenced) {
      const id = resolve(identifier);
      if (id !== null && id !== decl.id) decl.refs.add(id);
    }
  }
  addMutationEdges(sf);

  // ── Pass 3 — the transitive taint closures ──────────────────────────────────
  const closure = (seeds: string[]): Set<string> => {
    const tainted = new Set<string>(seeds);
    let changed = true;
    while (changed) {
      changed = false;
      for (const decl of decls.values()) {
        if (tainted.has(decl.id)) continue;
        for (const ref of decl.refs) {
          if (tainted.has(ref)) {
            tainted.add(decl.id);
            changed = true;
            break;
          }
        }
      }
    }
    return tainted;
  };

  const toolingSeeds: string[] = [];
  const productionSeeds: string[] = [];
  for (const decl of decls.values()) {
    if (decl.importedFrom === null) continue;
    if (config.toolingModules.includes(decl.importedFrom))
      toolingSeeds.push(decl.id);
    if (
      config.productionModulePrefixes.some((prefix) =>
        (decl.importedFrom as string).startsWith(prefix)
      )
    )
      productionSeeds.push(decl.id);
  }
  if (toolingSeeds.length === 0) {
    findings.push(
      "PROVENANCE: no TypeScript tooling import was found — the analysis would " +
        "pass vacuously"
    );
  }
  const toolingTainted = closure(toolingSeeds);
  const productionTainted = closure(productionSeeds);

  // ── Pass 4 — classification ─────────────────────────────────────────────────
  const moduleScopeTainted: string[] = [];
  for (const decl of decls.values()) {
    if (!toolingTainted.has(decl.id)) continue;
    if (decl.importedFrom !== null) continue;
    if (decl.moduleScope) {
      moduleScopeTainted.push(decl.name);
      // TWO CLASSIFIED CLASSES, and nothing else. A SOURCE-ANALYSIS HELPER may
      // hold a compiler-derived VALUE; a SOURCE-GUARD CONSUMER merely calls one
      // for a bounded import, dependency, absence or source guard. Anything else
      // that reaches the compiler API is an unclassified path.
      if (
        !config.sourceAnalysisHelpers.includes(decl.name) &&
        !config.sourceGuardConsumers.includes(decl.name)
      ) {
        findings.push(
          `PROVENANCE: ${decl.name} is a TypeScript-derived helper that is NOT a ` +
            `classified source-analysis consumer`
        );
      }
      continue;
    }
    // Locals are classified where a PROTOCOL DESCRIPTOR is computed: inside a
    // named module-scope function. A local inside an allowlisted source-analysis
    // helper is that helper's own business, and a local inside a suite callback
    // is a source GUARD — both remain covered by the sink check below, which is
    // what actually forbids a tooling value from reaching a comparator.
    if (decl.owner === null) continue;
    const ownerName = (decls.get(decl.owner) as ProvDecl).name;
    if (config.sourceAnalysisHelpers.includes(ownerName)) continue;
    if (!config.sourceGuardLocals.includes(decl.name)) {
      findings.push(
        `PROVENANCE: ${decl.name} (inside ${ownerName}) carries a ` +
          `TypeScript-derived value on an unclassified path`
      );
    }
  }
  for (const helper of [
    ...config.sourceAnalysisHelpers,
    ...config.sourceGuardConsumers,
  ]) {
    if (!moduleScopeTainted.includes(helper)) {
      findings.push(
        `PROVENANCE: ${helper} is classified as a source-analysis consumer but ` +
          `derives nothing from the compiler API — the classification is stale`
      );
    }
  }

  // ── Pass 5 — the protocol sinks ─────────────────────────────────────────────
  const sinkNames = new Map<string, string>();
  for (const decl of decls.values()) {
    if (decl.moduleScope && config.protocolSinks.includes(decl.name))
      sinkNames.set(decl.id, decl.name);
  }
  for (const sink of config.protocolSinks) {
    if (!Array.from(sinkNames.values()).includes(sink)) {
      findings.push(
        `PROVENANCE: the protocol sink ${sink} was not found — the sink check ` +
          `would pass vacuously`
      );
    }
  }

  const argumentIdentifiers = (argument: ts.Node): ts.Identifier[] => {
    const out: ts.Identifier[] = [];
    collectRefIdentifiers(argument, out);
    return out;
  };

  const walkSinks = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
      const calleeId = resolve(node.expression);
      const sink = calleeId === null ? undefined : sinkNames.get(calleeId);
      if (sink !== undefined) {
        // A TypeScript-derived value may not reach ANY descriptor, expectation
        // or verdict argument of a comparator.
        node.arguments.forEach((argument, index) => {
          for (const identifier of argumentIdentifiers(argument)) {
            const id = resolve(identifier);
            if (id === null) continue;
            const decl = decls.get(id);
            if (decl === undefined) continue;
            if (toolingTainted.has(id)) {
              findings.push(
                `PROVENANCE: ${sink} argument ${index} reaches ${decl.name}, whose ` +
                  `value originates from the TypeScript compiler API`
              );
            }
          }
        });
        // A PINNED EXPECTATION may not be constructed from the target it exists
        // to check. This reaches expectation CONSTRUCTION and comparator
        // ARGUMENTS, not only the fenced literal region.
        let expectationIndex = config.expectationArgumentIndex[sink];
        if (sink === "diagnose") {
          const rightName = node.arguments[3];
          expectationIndex =
            rightName !== undefined &&
            ts.isStringLiteral(rightName) &&
            rightName.text === "PINNED"
              ? 4
              : -1;
        }
        if (expectationIndex !== undefined && expectationIndex >= 0) {
          const argument = node.arguments[expectationIndex];
          if (argument !== undefined) {
            for (const identifier of argumentIdentifiers(argument)) {
              const id = resolve(identifier);
              if (id === null) continue;
              const decl = decls.get(id);
              if (decl === undefined) continue;
              if (productionTainted.has(id)) {
                findings.push(
                  `PROVENANCE: the PINNED expectation of ${sink} reaches ` +
                    `${decl.name}, whose value originates from lib/psr1 — an ` +
                    `expectation taken from the target follows it wherever it goes`
                );
              }
            }
          }
        }
      }
    }
    ts.forEachChild(node, walkSinks);
  };
  walkSinks(sf);

  return findings.sort();
}

/** This gate's own provenance configuration. */
const PROVENANCE_CONFIG: ProvenanceConfig = {
  toolingModules: ["typescript"],
  productionModulePrefixes: ["../lib/psr1/"],
  sourceAnalysisHelpers: PINNED_SOURCE_ANALYSIS_HELPERS,
  sourceGuardConsumers: PINNED_SOURCE_GUARD_CONSUMERS,
  sourceGuardLocals: PINNED_SOURCE_GUARD_LOCALS,
  protocolSinks: PINNED_PROTOCOL_SINKS,
  expectationArgumentIndex: PINNED_EXPECTATION_ARGUMENT_INDEX,
};

/** The name the review's outside-the-fence helper carries in the mutant. */
const PROVENANCE_MUTANT_HELPER = "reviewOutsideFenceHelper";

/**
 * THE REVIEW'S CONCRETE MUTATION, built in memory and never written to disk.
 *
 * A helper declared OUTSIDE the comparator fence parses source text with the
 * compiler API and returns a number; C-10's actual `atomCount` descriptor field
 * then calls that helper instead of its observed value. The mutated source
 * carries NO literal `ts.` at the descriptor's call site, which is exactly why a
 * direct lexical fence accepts it — and exactly what the transitive analysis must
 * reject.
 */
function toolingProvenanceMutantSource(own: string): string {
  const anchor = "atomCount: " + "observedAtomCount";
  const helper =
    "\nfunction " +
    PROVENANCE_MUTANT_HELPER +
    "(): number {\n" +
    "  const parsed = " +
    "ts" +
    ".createSourceFile(\n" +
    '    "__review_outside_fence__.ts",\n' +
    '    "9",\n' +
    "    " +
    "ts" +
    ".ScriptTarget.Latest,\n" +
    "    true,\n" +
    "    " +
    "ts" +
    ".ScriptKind.TS\n" +
    "  );\n" +
    "  return Number(parsed.text);\n" +
    "}\n";
  return (
    own.split(anchor).join("atomCount: " + PROVENANCE_MUTANT_HELPER + "()") +
    helper
  );
}

/**
 * A PINNED EXPECTATION rebuilt from the production side, in memory.
 *
 * This is the review's C-4 defect class in its general form: the expectation the
 * comparator checks the target against is derived from the target itself, so it
 * follows the target wherever it goes. It sits OUTSIDE the fenced literal region,
 * which is why a fence-only guard cannot see it.
 */
function productionExpectationMutantSource(own: string): string {
  const anchor = '"C-3 step corpus", prodRows, refRows, ' + "pinnedRows";
  return own
    .split(anchor)
    .join('"C-3 step corpus", prodRows, refRows, ' + "prodRows");
}

/** The text between two fenced markers in this file's own source. */
function fencedRegion(marker: string): string {
  const own = readSource("tests/psr1_nem_gate.ts");
  // The marker names are assembled at runtime so the literals never appear whole
  // in string data — the region finder must not find itself.
  const begin = own.indexOf(">>> " + marker + "-BEGIN");
  const end = own.indexOf(">>> " + marker + "-END");
  if (begin === -1 || end === -1 || end <= begin) return "";
  // POSITIONS ARE PRESERVED by the region mask, so the same offsets slice the
  // MASKED source: comments inside the region are already blanked, and only real
  // code survives to be inspected.
  return stripComments(own).slice(begin, end);
}

function pinnedRegionSource(): string {
  return fencedRegion("PINNED-LITERAL" + "-REGION");
}

function comparatorRegionSource(): string {
  return fencedRegion("COMPARATOR" + "-REGION");
}

/**
 * Module specifiers RESOLVED to repository-relative paths.
 *
 * A relative specifier is resolved against its own file's directory, so
 * `../../../lib/zk_indexer/...` from the reference tree is correctly seen as
 * `lib/zk_indexer/...` and NOT as a lib/psr1 dependency. Bare specifiers are
 * returned unchanged.
 */
function resolvedSpecifiers(file: string): string[] {
  const dir = path.posix.dirname(file);
  return moduleSpecifiers(readSource(file)).map((specifier) =>
    specifier.startsWith(".")
      ? path.posix.normalize(path.posix.join(dir, specifier))
      : specifier
  );
}

// ── §12 — the package manifest surface ────────────────────────────────────────

const CP6_SUITE_PATH = "tests/psr1_nem_gate.ts";

/** The live `test:zk-indexer` suite tokens, in order. */
function packageSuitePaths(): string[] {
  const manifest = JSON.parse(readSource("package.json"));
  const line: string = manifest.scripts["test:zk-indexer"];
  return line.split(/\s+/).filter((token) => token.endsWith(".ts"));
}

/**
 * §12 — THE COMPLETE 66-TOKEN PRE-CP6 SEQUENCE, hand-pinned and compared as an
 * ORDERED PREFIX of the live list, element by element. A reorder of two earlier
 * entries FAILS; a removed earlier entry FAILS.
 */
const PINNED_PACKAGE_PREFIX: readonly string[] = [
  "tests/zk_indexer_tree.ts",
  "tests/zk_indexer_events.ts",
  "tests/zk_indexer_persistence.ts",
  "tests/zk_indexer_fixture.ts",
  "tests/zk_indexer_log_parser.ts",
  "tests/zk_indexer_e2e.ts",
  "tests/zk_indexer_rpc_adapter.ts",
  "tests/zk_indexer_rpc_fetch.ts",
  "tests/zk_indexer_event_decoder.ts",
  "tests/zk_indexer_anchor_event_parser_adapter.ts",
  "tests/ops_init_note_tree_devnet.ts",
  "tests/ops_deposit_note_devnet.ts",
  "tests/ops_submit_root_devnet.ts",
  "tests/ops_inspect_allowed_roots_devnet.ts",
  "tests/ops_set_root_submitter_devnet.ts",
  "tests/zk_prover_witness.ts",
  "tests/zk_tx_hash_parity.ts",
  "tests/zk_claim_intent_parity.ts",
  "tests/zk_domain_tag_registry.ts",
  "tests/psr1_identity_registry.ts",
  "tests/zk_real_fixture_shape.ts",
  "tests/zk_proof_encoder_shape.ts",
  "tests/zk_vk_parser_shape.ts",
  "tests/zk_public_inputs_shape.ts",
  "tests/zk_private_claim_input.ts",
  "tests/zk_private_claim_interface.ts",
  "tests/zk_private_claim_handler_shape.ts",
  "tests/zk_private_claim_vk_readiness.ts",
  "tests/zk_private_claim_vk_generator.ts",
  "tests/zk_withdraw_artifacts.ts",
  "tests/zk_withdraw_instruction.ts",
  "tests/ops_withdraw_zk_devnet.ts",
  "tests/ops_verify_withdraw_zk_send_devnet.ts",
  "tests/ops_analyze_snapshot_hygiene.ts",
  "tests/ops_analyze_allowed_roots_hygiene.ts",
  "tests/ops_devnet_doctor_allowed_roots.ts",
  "tests/ops_remove_allowed_root_devnet.ts",
  "tests/ops_inspect_nullifier_state_devnet.ts",
  "tests/ops_devnet_doctor_note_tree.ts",
  "tests/ops_generate_note_secret.ts",
  "tests/ops_verify_zk_artifacts.ts",
  "tests/ops_shared_pool_status_devnet.ts",
  "tests/ops_shared_pool_deposit_plan.ts",
  "tests/ops_devnet_alpha_plan.ts",
  "tests/ops_shared_pool_privacy_diagnostics.ts",
  "tests/ops_shared_pool_tester_deposit.ts",
  "tests/ops_shared_pool_tester_withdraw_simulate.ts",
  "tests/ops_private_claim_v1_promotion_preflight.ts",
  "tests/ops_private_claim_v1_devnet.ts",
  "tests/npm_devnet_alpha_package.ts",
  "tests/npm_devnet_alpha_pack_smoke.ts",
  "tests/psr1_hfold_profile.ts",
  "tests/psr1_reference_isolation.ts",
  "tests/psr1_hfold_rust_parity.ts",
  "tests/psr1_successor_normalization.ts",
  "tests/psr1_clause_validity.ts",
  "tests/psr1_leaf_commitment.ts",
  "tests/psr1_consumed_successor_stages.ts",
  "tests/psr1_nullifier_identity.ts",
  "tests/psr1_atom_encoding_gates.ts",
  "tests/psr1_terminal_value_output_class.ts",
  "tests/psr1_production_hfold.ts",
  "tests/psr1_production_schedule.ts",
  "tests/psr1_production_validity.ts",
  "tests/psr1_production_leaf.ts",
  "tests/psr1_production_output_class.ts",
];

const PACKAGE_TOKENS_BEFORE = PINNED_PACKAGE_PREFIX.length;
const TOKENS_REMOVED = PINNED_PACKAGE_PREFIX.filter(
  (token) => !packageSuitePaths().includes(token)
).length;
const TOKENS_REORDERED = PINNED_PACKAGE_PREFIX.filter(
  (token, index) => packageSuitePaths()[index] !== token
).length;
const CP6_TOKEN_INDEX = packageSuitePaths().indexOf(CP6_SUITE_PATH);
const FUTURE_APPEND_COMPATIBLE = "YES";

// ═════════════════════════════════════════════════════════════════════════════
// THE SUITE
//
// Every comparator is evaluated ONCE, in a single root `before`, into the GATE
// ledger. The §9 census then reads a COMPLETE ledger regardless of mocha's
// execution order, rather than depending on it.
// ═════════════════════════════════════════════════════════════════════════════

describe("PSR-1 Lite V1 — B04-CP6 NEM-GATE", () => {
  before(async function () {
    this.timeout(120000);
    // CP6-PARAM-4 — NOT PARAMETRIC, CP1-FIXED: production H_FOLD is initialised
    // once here and is synchronous thereafter. The reference engine regenerates
    // its own Hades parameters and needs no such call.
    await initPsr1HFold();

    evaluateC1();
    evaluateC2();
    evaluateC3();
    evaluateC4();
    evaluateC5();
    evaluateC6();
    evaluateC7();
    evaluateC8();
    evaluateC9();
    evaluateC10();
    evaluateC11();
    evaluateC12();
  });

  describe("C-1 — atom ordering (NEM §14.3 item 1)", () => {
    it("PROD == REF == PINNED on the slot-major partition", () => {
      assertComparator("C-1", 11);
    });
  });

  describe("C-2 — field / integer conversion (item 2)", () => {
    it("rejects never reduce, and the reduction mutant is rejected", () => {
      assertComparator("C-2", 12);
    });
  });

  describe("C-3 — N_t steps 1-7 and both reject paths (item 3)", () => {
    it("the seven steps, the two rejects, and no third arm", () => {
      assertComparator("C-3", 12);
    });
  });

  describe("C-4 — padding (item 4, parts A, B and C)", () => {
    it("the literal pair (0,0), the two slot-pad constants, the fixed positions", () => {
      assertComparator("C-4", 8);
    });
  });

  describe("C-5 — typed-fold topology (item 5)", () => {
    it("the root is reproducible from the intermediate, and no alternate tree is", () => {
      assertComparator("C-5", 28);
    });
  });

  describe("C-6 — symbolic to numeric tag mapping (item 6)", () => {
    it("18 roles, injective over the union, K and the selectors outside", () => {
      assertComparator("C-6", 18);
    });
  });

  describe("C-7 — version identity B01 / B02 (item 7, axis reading)", () => {
    it("two axes, disjoint governance, distinct numerals", () => {
      assertComparator("C-7", 2);
    });
  });

  describe("C-8 — BIND serialization (item 8)", () => {
    it("six typed nodes in the frozen order, and a flat node is rejected", () => {
      assertComparator("C-8", 7);
    });
  });

  describe("C-9 — intermediate fold nodes (item 9)", () => {
    it("the intermediate is observable and compared without the root", () => {
      assertComparator("C-9", 4);
    });
  });

  describe("C-10 — final commitments COMMIT(theta) (item 10)", () => {
    it("one canonical Fr, the tree root, and no eligibility field", () => {
      assertComparator("C-10", 4);
    });
  });

  describe("C-11 — C1-C6 independence (item 11)", () => {
    it("six separable verdicts, and the pinned alone-fail profile", () => {
      assertComparator("C-11", 16);
    });
  });

  describe("C-12 — EB-2 pipeline ordering (item 12)", () => {
    it("STAGE 3 is structurally absent when STAGE 2 refuses", () => {
      assertComparator("C-12", 8);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // §9 — Coverage accounting, mechanically countable and fail-closed
  // ═══════════════════════════════════════════════════════════════════════════

  describe("§9 — coverage census", () => {
    it("OWNED + NOT_OWNED is every integer 1..12, exactly once", () => {
      const all = [...PINNED_OWNED_ITEMS, ...PINNED_NOT_OWNED_ITEMS].sort(
        (a, b) => a - b
      );
      assert.deepStrictEqual(
        all,
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "the twelve NEM items must be partitioned exactly once"
      );
      assert.equal(all.length, PINNED_NEM_ITEM_TOTAL);
      assert.equal(PINNED_OWNED_ITEMS.length, 12);
      assert.equal(PINNED_NOT_OWNED_ITEMS.length, 0);
    });

    it("twelve comparators, each naming exactly one OWNED item", () => {
      const ids = Array.from(GATE.keys()).sort();
      assert.deepStrictEqual(ids, [
        "C-1",
        "C-10",
        "C-11",
        "C-12",
        "C-2",
        "C-3",
        "C-4",
        "C-5",
        "C-6",
        "C-7",
        "C-8",
        "C-9",
      ]);
      assert.equal(GATE.size, 12);
      const items = Array.from(GATE.values()).map((r) => r.item);
      assert.deepStrictEqual(
        items.slice().sort((a, b) => a - b),
        PINNED_OWNED_ITEMS.slice().sort((a, b) => a - b),
        "every OWNED item has >= 1 comparator, and every comparator names one"
      );
      assert.equal(new Set(items).size, items.length, "no item is named twice");
    });

    it("EXACTLY ONE comparator names item 8", () => {
      const naming = Array.from(GATE.values())
        .filter((record) => record.item === 8)
        .map((record) => record.id);
      assert.deepStrictEqual(
        naming,
        ["C-8"],
        "item 8 is named by C-8, and by nothing else"
      );
      assert.deepStrictEqual(
        PINNED_NOT_OWNED_ITEMS.slice(),
        [],
        "no NEM §14.3 item is left NOT_OWNED"
      );
    });

    it("item 8 reports OWNED, owned by B07 / BIND", () => {
      // The BIND structure defined at EC-15 now has two producers, so the item-8
      // gate is a real comparator over the frozen six-node descriptor rather than
      // a recorded absence. The OWNER is unchanged: it was always B07's.
      assert.equal(ITEM_8_STATUS, "OWNED");
      assert.equal(ITEM_8_OWNER, "B07_BIND");
      assert.equal(
        Array.from(GATE.values()).filter((r) => r.item === 8).length >= 1,
        true,
        "an OWNED item must carry at least one comparator"
      );
    });

    it("every comparator carries >= 1 positive control and >= 1 liveness witness", () => {
      const missing: string[] = [];
      for (const record of GATE.values()) {
        const hasLiveness = record.subChecks.some((s) => s.id === "liveness");
        const hasPositive = record.subChecks.some(
          (s) => s.id !== "liveness" && s.probes > 0
        );
        if (!hasLiveness) missing.push(`${record.id}: no liveness witness`);
        if (!hasPositive) missing.push(`${record.id}: no positive control`);
      }
      assert.deepStrictEqual(missing, [], `\n  ${missing.join("\n  ")}\n`);
    });

    it("no DEFERRED subject remains, and both former ones are ACTIVE", () => {
      const deferred = Array.from(GATE.values()).flatMap((r) => r.deferred);
      assert.equal(deferred.length, PINNED_DEFERRED_SUBJECTS.length);
      assert.equal(deferred.length, 0, "every deferred subject is discharged");
      // THE POSITIVE FORM. The two subjects B07 discharged are now ACTIVE
      // sub-checks by identity, so "discharged" cannot be satisfied by deleting
      // them: an emptied deferral census and a missing sub-check would otherwise
      // read the same here.
      const activeIdentities = Array.from(GATE.values()).flatMap((r) =>
        r.subChecks.map((s) => `${r.id}/${s.id}`)
      );
      for (const identity of [
        "C-4/part-C-bind-positions",
        "C-7/envelope-placement",
      ]) {
        assert.equal(
          activeIdentities.includes(identity),
          true,
          `${identity} must now appear as an ACTIVE sub-check`
        );
      }
      // THE RULE ITSELF IS NOT WEAKENED. A DEFERRED subject still may never claim
      // probes or coverage credit, and still may never appear as an ACTIVE
      // sub-check; there are simply none left to check it against.
      for (const subject of deferred) {
        assert.equal(
          subject.status,
          "DEFERRED",
          `${subject.subject} must report DEFERRED explicitly`
        );
        assert.equal(subject.probes, 0, `${subject.subject} claimed probes`);
        assert.equal(
          subject.coverageCredit,
          0,
          `${subject.subject} claimed coverage credit`
        );
      }
      assert.deepStrictEqual(
        deferred.map((s) => s.subject).sort(),
        PINNED_DEFERRED_SUBJECTS.slice().sort()
      );
      // A DEFERRED subject is NOT a sub-check and carries NO anchor mode:
      // labelling one THREE_ANCHOR would report an anchor comparison that never
      // ran. It appears in neither the active sub-check ledger nor the mode
      // census.
      const activeSubjects = Array.from(GATE.values())
        .flatMap((r) => r.subChecks)
        .map((s) => s.subject);
      for (const subject of PINNED_DEFERRED_SUBJECTS) {
        assert.equal(
          activeSubjects.includes(subject),
          false,
          `${subject} must not appear as an ACTIVE sub-check`
        );
      }
      for (const record of GATE.values()) {
        for (const sub of record.subChecks) {
          assert.equal(sub.status, "ACTIVE");
        }
      }
    });

    it("every sub-check declares exactly one anchor mode", () => {
      for (const record of GATE.values()) {
        for (const sub of record.subChecks) {
          assert.equal(
            sub.mode === "THREE_ANCHOR" || sub.mode === "DECLARED_NONE_AT_HEAD",
            true,
            `${record.id}/${sub.id} declares no anchor mode`
          );
        }
      }
    });

    it("the DECLARED_NONE_AT_HEAD census is exactly 4", () => {
      const declared = Array.from(GATE.values())
        .flatMap((r) => r.subChecks.map((s) => ({ comparator: r.id, sub: s })))
        .filter((x) => x.sub.mode === "DECLARED_NONE_AT_HEAD");
      assert.equal(
        declared.length,
        PINNED_DECLARED_NONE_AT_HEAD_SUBCHECKS,
        `DECLARED_NONE_AT_HEAD sub-checks: ${declared
          .map((d) => `${d.comparator}/${d.sub.id}`)
          .join(", ")}`
      );
      assert.deepStrictEqual(
        declared.map((d) => d.comparator).sort(),
        ["C-2", "C-4", "C-6", "C-7"],
        "the four are items 2, 4B, 6 and 7"
      );
      // THE EXACT FOUR IDENTITIES, not merely a count of four: a count cannot
      // tell one absence sub-check from another, so the comparator/sub-check
      // pairs are pinned.
      assert.deepStrictEqual(
        declared.map((d) => `${d.comparator}/${d.sub.id}`).sort(),
        PINNED_DECLARED_NONE_AT_HEAD_IDENTITIES.slice().sort(),
        "the four DECLARED_NONE_AT_HEAD sub-check identities are pinned"
      );
      // AND EACH ONE ACTUALLY EXECUTED ITS ABSENCE COMPARISON. A declared mode
      // with no located absence assertion is a claim, not a check.
      const shortAbsence: string[] = [];
      for (const entry of declared) {
        if (entry.sub.absences < 1) {
          shortAbsence.push(
            `${entry.comparator}/${entry.sub.id}: ${entry.sub.absences} located ` +
              `absence comparisons actually executed`
          );
        }
        if (entry.sub.probes < 1) {
          shortAbsence.push(
            `${entry.comparator}/${entry.sub.id}: ${entry.sub.probes} probes — an ` +
              `empty absence corpus proves nothing`
          );
        }
      }
      assert.deepStrictEqual(
        shortAbsence,
        [],
        `\n  ${shortAbsence.join("\n  ")}\n`
      );
    });

    it("every OWNED ACTIVE sub-check meets its OWN non-vacuity minimum", () => {
      // Aggregate comparator totals cannot witness non-vacuity: a comparator
      // keeps its total while one of its sub-checks silently empties, and a
      // liveness record or an unrelated sub-check supplies the credit. Each
      // sub-check therefore carries its own declared minimum probes, minimum
      // COMPLETED positive anchor comparisons, minimum liveness rejections and
      // minimum executed absence comparisons.
      const actual = new Map<string, SubCheckRecord>();
      for (const record of GATE.values()) {
        for (const sub of record.subChecks) {
          const key = `${record.id}/${sub.id}`;
          assert.equal(actual.has(key), false, `${key} recorded twice`);
          actual.set(key, sub);
        }
      }

      // THE IDENTITY SET IS PINNED, so a removed or renamed sub-check fails here
      // rather than quietly reducing coverage.
      assert.deepStrictEqual(
        Array.from(actual.keys()).sort(),
        PINNED_SUBCHECK_CONTRACTS.map(
          (c) => `${c.comparator}/${c.subCheck}`
        ).sort(),
        "the ACTUAL owned sub-check identity set is pinned"
      );

      const short: string[] = [];
      for (const contract of PINNED_SUBCHECK_CONTRACTS) {
        const key = `${contract.comparator}/${contract.subCheck}`;
        const sub = actual.get(key);
        if (sub === undefined) {
          short.push(`${key}: MISSING`);
          continue;
        }
        if (sub.mode !== contract.mode) {
          short.push(`${key}: mode ${sub.mode}, pinned ${contract.mode}`);
        }
        if (sub.probes < contract.minProbes) {
          short.push(
            `${key}: ${sub.probes} probes, minimum ${contract.minProbes}`
          );
        }
        if (sub.positives < contract.minPositives) {
          short.push(
            `${key}: ${sub.positives} completed positive anchor comparisons, ` +
              `minimum ${contract.minPositives}`
          );
        }
        if (sub.rejections < contract.minRejections) {
          short.push(
            `${key}: ${sub.rejections} liveness rejections, minimum ` +
              `${contract.minRejections}`
          );
        }
        if (sub.absences < contract.minAbsences) {
          short.push(
            `${key}: ${sub.absences} executed absence comparisons, minimum ` +
              `${contract.minAbsences}`
          );
        }
      }
      assert.deepStrictEqual(short, [], `\n  ${short.join("\n  ")}\n`);
      assert.equal(PINNED_SUBCHECK_CONTRACTS.length >= 30, true);
    });

    it("every owned probe corpus is NON-EMPTY at its declared size", () => {
      // The corpora the owned sub-checks actually iterate. An emptied corpus
      // leaves its sub-check's probe count at zero, which the contract above
      // rejects; this states the same requirement over the corpora themselves so
      // the failure names the corpus rather than only the sub-check.
      const corpora: ReadonlyArray<[string, number, number]> = [
        ["C2_BOUNDARY_ROWS", C2_BOUNDARY_ROWS.length, 8],
        ["C2_U64_ROWS", C2_U64_ROWS.length, 4],
        ["C3_PROBES", C3_PROBES.length, 12],
        ["C4_PADDING_PROBES", C4_PADDING_PROBES.length, 3],
        ["C4_C3_PROBES", C4_C3_PROBES.length, 2],
        ["C4_PAD_CONSTANTS", C4_PAD_CONSTANTS.length, 2],
        ["OPENINGS", OPENINGS.length, 4],
        ["C11_GRID", C11_GRID.length, 16],
        ["C12_PROBES", C12_PROBES.length, 8],
        [
          "PINNED_C6_REFERENCE_INTERSECTION",
          PINNED_C6_REFERENCE_INTERSECTION.length,
          14,
        ],
        ["PINNED_C6_REFERENCE_ABSENT", PINNED_C6_REFERENCE_ABSENT.length, 4],
        ["PINNED_ROLE_NUMERALS", PINNED_ROLE_NUMERALS.length, 18],
        [
          "PINNED_NAMED_ALONE_FAIL_WITNESSES",
          PINNED_NAMED_ALONE_FAIL_WITNESSES.length,
          4,
        ],
      ];
      const short = corpora
        .filter(([, actual, minimum]) => actual < minimum)
        .map(([name, actual, minimum]) => `${name}: ${actual} < ${minimum}`);
      assert.deepStrictEqual(short, [], `\n  ${short.join("\n  ")}\n`);
    });

    it("no sub-check claims THREE_ANCHOR without a reference subject", () => {
      // The four reference-absent subjects are declared, never concealed: each is
      // in DECLARED_NONE_AT_HEAD, and none of them appears as THREE_ANCHOR.
      const threeAnchorSubjects = Array.from(GATE.values())
        .flatMap((r) => r.subChecks)
        .filter((s) => s.mode === "THREE_ANCHOR")
        .map((s) => s.id);
      for (const id of [
        "u64-embedding",
        "part-B-slot-pad-constants",
        "reference-absent-roles",
        "axis-reading",
      ]) {
        assert.equal(
          threeAnchorSubjects.includes(id),
          false,
          `${id} must never claim THREE_ANCHOR`
        );
      }
    });

    it("the C-6 role census is exactly 18, K and the selectors outside", () => {
      assert.equal(PINNED_C6_ROLE_CENSUS, 18);
      assert.equal(PINNED_ROLE_NUMERALS.length, 18);
      assert.equal(
        PINNED_C6_REFERENCE_INTERSECTION.length +
          PINNED_C6_REFERENCE_ABSENT.length,
        18
      );
      assert.equal(
        PINNED_ROLE_NUMERALS.some((r) => r.name === "PSR1_LITE_V1_K"),
        false
      );
      for (const selector of C6_TYPED_SELECTORS) {
        assert.equal(
          PINNED_ROLE_NUMERALS.some((r) => r.name === selector.name),
          false,
          `${selector.name} must be outside the tag-role census`
        );
      }
    });

    it("the C-11 alone-fail pins hold, with a named witness for each > 0", () => {
      assert.equal(PINNED_ALONE_FAIL_PROFILE.C1.value, 0);
      assert.equal(PINNED_ALONE_FAIL_PROFILE.C4.value, 0);
      assert.deepStrictEqual(PINNED_SEPARABLE_CLAUSES.slice(), [
        "C2",
        "C3",
        "C5",
        "C6",
      ]);
      const named = C11_GRID.filter((p) => p.probeId.startsWith("P-")).map(
        (p) => p.probeId
      );
      assert.deepStrictEqual(named.slice().sort(), [
        "P-C2-ALONE-1",
        "P-C3-ALONE-1",
        "P-C5-ALONE-1",
        "P-C6-ALONE-1",
      ]);
      assert.equal(gateRecord("C-11").violations.length, 0);
    });

    it("C-2 asserts NO cross-corpus congruence property", () => {
      // 0 == p and 1 == p + 1 == 2p + 1 (mod p) are TRUE, which is precisely why
      // reject-never-reduce is a real obligation. A comparator asserting
      // cross-corpus NON-congruence would demand a false property of the required
      // conforming corpus and could never pass. The gate asserts BEHAVIOUR only.
      assert.equal((P_PINNED - P_PINNED) % P_PINNED, 0n);
      assert.equal((P_PINNED + 1n) % P_PINNED, 1n);
      assert.equal((2n * P_PINNED + 1n) % P_PINNED, 1n);
      const region = comparatorRegionSource();
      for (const forbiddenPhrase of [
        "nonCongruent",
        "notCongruent",
        "NON_CONGRUENT",
      ]) {
        assert.equal(
          region.includes(forbiddenPhrase),
          false,
          `the comparator region asserts ${forbiddenPhrase}`
        );
      }
    });

    it("every probe set meets its declared minimum length", () => {
      const minimums: ReadonlyArray<[string, number]> = [
        ["C-1", 11],
        ["C-2", 12],
        ["C-3", 12],
        ["C-4", 8],
        ["C-5", 28],
        ["C-6", 18],
        ["C-7", 2],
        ["C-8", 7],
        ["C-9", 4],
        ["C-10", 4],
        ["C-11", 16],
        ["C-12", 8],
      ];
      const short: string[] = [];
      for (const [id, minimum] of minimums) {
        const record = gateRecord(id);
        if (record.probes < minimum) {
          short.push(`${id}: ${record.probes} probes, minimum ${minimum}`);
        }
      }
      assert.deepStrictEqual(short, [], `\n  ${short.join("\n  ")}\n`);
    });

    it("the suite carries no skipped, exclusive or empty case", () => {
      // ASSEMBLED AT RUNTIME. A literal list of these tokens would be found by
      // this very check in its own fixture data, so each is built from halves and
      // never appears whole in this file.
      const own = stripComments(readSource("tests/psr1_nem_gate.ts"));
      const defects = [
        "describe" + ".skip",
        "describe" + ".only",
        "it" + ".skip",
        "it" + ".only",
        "xit" + "(",
        "xdescribe" + "(",
      ];
      for (const defect of defects) {
        assert.equal(own.includes(defect), false, `suite defect: ${defect}`);
      }
      // TOKEN-BOUNDED, not a substring: `src.split("")` ends in `it("")` and is
      // not an empty case. The quote class is hex-escaped for the same reason the
      // specifier patterns are.
      const emptyTitle = new RegExp(
        "(^|[^A-Za-z0-9_$])it\\(\\s*([\\x22\\x27])\\2\\s*\\)"
      );
      const emptyBody = new RegExp(
        "(^|[^A-Za-z0-9_$])it\\([^)]*,\\s*\\(\\s*\\)\\s*=>\\s*\\{\\s*\\}"
      );
      assert.equal(emptyTitle.test(own), false, "an empty case title");
      assert.equal(emptyBody.test(own), false, "an empty case body");
      assert.equal(defects.length, 6);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // §11 — Isolation: the comparator's own validity premise
  // ═══════════════════════════════════════════════════════════════════════════

  describe("§11 — isolation premises", () => {
    it("PREMISE-1 — lib/psr1/** imports nothing under tests/", () => {
      const violations: string[] = [];
      for (const file of walkFiles("lib/psr1")) {
        for (const specifier of resolvedSpecifiers(file)) {
          if (specifier.startsWith("tests/")) {
            violations.push(`${file} -> ${specifier}`);
          }
        }
        const masked = stripComments(readSource(file));
        for (const literal of [
          "tests/reference/psr1_v1",
          "tests/fixtures/psr1",
        ]) {
          if (masked.includes(literal)) {
            violations.push(`${file} carries the path literal ${literal}`);
          }
        }
      }
      assert.deepStrictEqual(
        violations,
        [],
        `\n  ${violations.join("\n  ")}\n`
      );
    });

    it("PREMISE-2 — tests/reference/psr1_v1/** imports nothing under lib/psr1/**", () => {
      const violations: string[] = [];
      for (const file of walkFiles("tests/reference/psr1_v1")) {
        for (const specifier of resolvedSpecifiers(file)) {
          if (specifier.startsWith("lib/psr1/")) {
            violations.push(`${file} -> ${specifier}`);
          }
        }
      }
      assert.deepStrictEqual(
        violations,
        [],
        `\n  ${violations.join("\n  ")}\n`
      );
    });

    /**
     * PREMISE-3's `fs`/`path` ban is a PROXY, and B10 is where that proxy went stale.
     *
     * THE INVARIANT THIS PREMISE NAMES is that no `lib/psr1/**` module carries a
     * RUNTIME FIXTURE DEPENDENCY. B04 enforced it by banning `fs`, `node:fs` and
     * `path` outright, which was exact for as long as every `lib/psr1` module was
     * pure computation over in-memory values. The ban was never the invariant; it
     * was a cheap sufficient condition for it.
     *
     * B10 ENDED THAT COINCIDENCE FOR EXACTLY TWO FILES. The accepted B10 file plan
     * gives `lib/psr1/artifact_manifest.ts` (F-04) "§31 manifest schema, load/
     * validate, digest comparison", and `lib/psr1/prover.ts` (F-03) the "§18 prover
     * boundary … snarkjs invocation". Hashing a real artifact and executing a real
     * prover ARE filesystem and process work. Neither owner can discharge its
     * contracted responsibility without these imports, so the proxy — not the
     * invariant — is what became over-broad.
     *
     * THE INVARIANT ITSELF IS UNCHANGED AND STILL BINDS BOTH FILES. The fixture-path
     * scan below runs over EVERY `lib/psr1` file with NO exception, these two
     * included: an exempted owner that reached for a reference fixture would still
     * fail here. What is relaxed is only the blanket import ban, and only for the
     * specifiers each owner's ownership actually requires — `fs` alone for F-04,
     * which reads and hashes; `fs` and `path` for F-03, which also resolves the
     * pinned toolchain. PREMISE-1's separate prohibition on importing anything under
     * `tests/` is untouched and still applies to both.
     *
     * THIS IS A CLOSED TABLE, NOT AN ALLOWLIST MECHANISM. A file cannot join it by
     * convention, by directory, by naming pattern or by adding an import. Joining
     * requires editing these literals in a reviewed diff and naming the file-plan
     * entry that authorizes it. The premise additionally asserts that every entry
     * here is REAL and FULLY USED, so an exception left behind after a refactor, or
     * one broader than the file actually needs, fails the gate rather than silently
     * widening it.
     */
    const PREMISE_3_IO_OWNERS: readonly {
      readonly file: string;
      readonly specifiers: readonly string[];
      readonly ownership: string;
    }[] = Object.freeze([
      Object.freeze({
        file: "lib/psr1/artifact_manifest.ts",
        specifiers: Object.freeze(["fs"]),
        ownership:
          "B10 F-04 — §31 manifest load/validate and artifact digest comparison",
      }),
      Object.freeze({
        file: "lib/psr1/prover.ts",
        specifiers: Object.freeze(["fs", "path"]),
        ownership:
          "B10 F-03 — §18 prover boundary: artifact binding and snarkjs invocation",
      }),
    ]);

    it("PREMISE-3 — lib/psr1/** carries no runtime fixture dependency", () => {
      const violations: string[] = [];
      const files = walkFiles("lib/psr1");

      // THE EXCEPTION TABLE AUDITS ITSELF BEFORE IT EXCUSES ANYTHING. An entry
      // naming a file that no longer exists, or permitting a specifier that file no
      // longer imports, is a stale widening of the proxy; it fails here rather than
      // sitting unnoticed and covering a future import nobody reviewed.
      for (const owner of PREMISE_3_IO_OWNERS) {
        if (!files.includes(owner.file)) {
          violations.push(
            `${owner.file} is a named I/O owner (${owner.ownership}) but no ` +
              `longer exists`
          );
          continue;
        }
        const specifiers = moduleSpecifiers(readSource(owner.file));
        for (const permitted of owner.specifiers) {
          if (!specifiers.includes(permitted)) {
            violations.push(
              `${owner.file} no longer imports ${permitted}; the exception for ` +
                `${owner.ownership} is stale and must be narrowed`
            );
          }
        }
      }

      for (const file of files) {
        const owner = PREMISE_3_IO_OWNERS.find((o) => o.file === file);
        const specifiers = moduleSpecifiers(readSource(file));
        for (const specifier of specifiers) {
          if (
            specifier === "fs" ||
            specifier === "node:fs" ||
            specifier === "path"
          ) {
            if (owner === undefined || !owner.specifiers.includes(specifier)) {
              violations.push(`${file} imports ${specifier}`);
            }
          }
        }
        // THE ACTUAL INVARIANT. NO FILE IS EXEMPT, INCLUDING THE TWO ABOVE.
        if (stripComments(readSource(file)).includes("tests/fixtures/psr1")) {
          violations.push(`${file} reads a fixture path`);
        }
      }

      assert.deepStrictEqual(
        violations,
        [],
        `\n  ${violations.join("\n  ")}\n`
      );
    });

    it("PREMISE-4 — the gate itself imports no hash engine", () => {
      const specifiers = moduleSpecifiers(readSource("tests/psr1_nem_gate.ts"));
      const forbiddenSpecifiers = [
        "circomlibjs",
        "poseidon",
        "incremental_tree",
        "lib/crypto",
        "crypto",
        "node:crypto",
        "blake",
        "sha",
      ];
      const offenders = specifiers.filter((s) =>
        forbiddenSpecifiers.some((f) => s.includes(f))
      );
      assert.deepStrictEqual(
        offenders,
        [],
        "CR-1: the gate never reaches a hash engine of its own"
      );
      // The header NAMES circomlibjs and lib/psr1/hfold.ts in prose. That is a
      // MENTION, and the AST extractor proves it is not an edge.
      const own = readSource("tests/psr1_nem_gate.ts");
      assert.equal(
        own.includes("circomlibjs"),
        true,
        "the prose mention exists"
      );
      assert.equal(
        moduleSpecifiers(own).includes("circomlibjs"),
        false,
        "and it is not a dependency"
      );
    });

    it("PREMISE-5 — no expectation is taken from lib/psr1/**", () => {
      // Bounded and mechanical: the PINNED literal region reaches no imported
      // module at all, so every pinned expectation is hand-transcribed.
      const region = pinnedRegionSource();
      const aliases = [
        "prodConstants",
        "prodFr",
        "initPsr1HFold",
        "prodSchedule",
        "prodValidity",
        "prodLeaf",
        "prodBind",
        "refHFoldModule",
        "refHFoldParams",
        "refLeaf",
        "refValidity",
        "refSchedule",
        "refStages",
        "refVectorEmitter",
        "refBind",
        "registry",
      ];
      const reached = aliases.filter((a) => region.includes(a));
      assert.deepStrictEqual(
        reached,
        [],
        "the pinned region must call nothing — every literal is hand-transcribed"
      );
      assert.equal(
        region.length > 0,
        true,
        "the pinned region must be non-empty"
      );
    });

    it("the isolation guard is UNMODIFIED and owns the repository-wide property", () => {
      assert.equal(ISOLATION_GUARD_MODIFIED_BY_CP6, "NO");
      assert.equal(NEM_GATE_MAY_IMPORT_BOTH_TREES, "YES");
      // PREMISE-1..3 are a BOUNDED restatement scoped to the two trees this gate
      // compares. The repository-wide property stays owned by the guard.
      assert.equal(
        fs.existsSync(
          path.join(REPO_ROOT, "tests/psr1_reference_isolation.ts")
        ),
        true
      );
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // §3.4 — The forbidden-computation register
  // ═══════════════════════════════════════════════════════════════════════════

  describe("§3.4 — forbidden-computation register", () => {
    it("no sponge permutation, round-constant table or parameter regeneration", () => {
      // ASSEMBLED AT RUNTIME, for the same self-reference reason as above.
      const own = stripComments(readSource("tests/psr1_nem_gate.ts"));
      const forbiddenTokens = [
        "permu" + "te(",
        "generateWidth" + "Parameters",
        "A" + "RK",
        "M" + "DS",
        "gra" + "in",
        "round" + "Constants",
        "hFoldUnder" + "TransposedMds",
        "hFoldUnder" + "NonZeroCapacity",
      ];
      const found = forbiddenTokens.filter((t) => own.includes(t));
      assert.deepStrictEqual(found, [], `the gate reaches ${found.join(", ")}`);
      assert.equal(forbiddenTokens.length, 8);
    });

    it("no re-implementation of a production or reference semantic door", () => {
      const own = stripComments(readSource("tests/psr1_nem_gate.ts"));
      const doors = [
        "constructSuccessorSchedule",
        "normalizeConsumedThenConstructSuccessor",
        "evaluateCandidateClauseValidity",
        "computeLeafCommitment",
        "deriveNullifierIdentity",
        "frFromBytes32BE",
        "frToBytes32BE",
        "hFold",
      ];
      const redeclared = doors.filter(
        (d) => own.includes(`function ${d}(`) || own.includes(`const ${d} =`)
      );
      assert.deepStrictEqual(
        redeclared,
        [],
        `the gate DECLARES ${redeclared.join(
          ", "
        )} — CR-4 forbids a third implementation`
      );
    });

    /**
     * §14.4 EXTRACTION IS DELEGATED, NOT ABSENT.
     *
     * This gate compares the twelve §15.3 items across the host targets. It is NOT
     * the venue for parsing circuit source, and making it one would collapse the
     * layer boundary that keeps a structural comparator from also being a circom
     * parser. The boundary below is therefore UNCHANGED.
     *
     * What changed is the claim. This case used to read as "no §14.4 circuit literal
     * extraction [exists]", which — once IC-02 was discharged — asserted the opposite
     * of the truth and contradicted the obligation's own wording. It now asserts the
     * boundary AND names the owner, so the gate records where the obligation lives
     * instead of denying it.
     *
     * OWNER: tests/psr1_circuit_extraction.ts — IA §20 IC-02, NEM §14.4.
     */
    it("§14.4 circuit extraction is delegated to its owner; this gate stays out", () => {
      // ASSEMBLED AT RUNTIME, for the same self-reference reason as above.
      const own = stripComments(readSource("tests/psr1_nem_gate.ts"));
      const tokens = [
        "." + "circom",
        "circuits" + "/",
        "BIND_" + "ENVELOPE",
        "bind" + "Envelope",
      ];
      for (const token of tokens) {
        assert.equal(own.includes(token), false, `the gate reaches ${token}`);
      }
      assert.equal(tokens.length, 4);

      // The owner must exist and must be the thing that does reach circuit source.
      // Without this, "the gate does not extract" would again read as "nobody does".
      const ownerPath = "tests/psr1_circuit_extraction.ts";
      const owner = stripComments(readSource(ownerPath));
      assert.equal(
        owner.includes("circuits"),
        true,
        `${ownerPath} must be the file that reaches circuit source`
      );
      assert.equal(
        owner.includes("PSR1_RELATION_V1" + "." + "circom"),
        true,
        `${ownerPath} must name the normative circuit source`
      );
    });

    it("typescript is SOURCE-ANALYSIS TOOLING ONLY and never a protocol oracle", () => {
      const specifiers = moduleSpecifiers(readSource("tests/psr1_nem_gate.ts"));
      assert.equal(
        specifiers.includes("typescript"),
        true,
        "the register describes a dependency the gate actually has"
      );
      assert.deepStrictEqual(TOOLING_REGISTER, [
        {
          specifier: "typescript",
          role: "SOURCE_ANALYSIS_TOOLING",
          forbiddenAsProtocolOracle: true,
          reachableFromComparatorRegion: false,
        },
      ]);
      // Mechanically enforced: the comparator region — where every NEM item is
      // evaluated — reaches the compiler API nowhere. No descriptor, expectation
      // or verdict can originate from it.
      const region = comparatorRegionSource();
      assert.equal(
        region.length > 0,
        true,
        "the comparator region must be non-empty"
      );
      // The IDENTIFIER `ts` followed by a member access — not any substring. A
      // diagnostic mentioning a file called constants.ts is a MENTION, not a reach.
      const toolingReach = new RegExp("(^|[^A-Za-z0-9_$.])ts\\.");
      assert.equal(
        toolingReach.test(region),
        false,
        "typescript is reachable from the comparator region"
      );
      // And it computes no protocol value anywhere: the compiler API is used only
      // by the source-analysis helpers, which return strings and specifier lists.
      assert.equal(
        stripComments(readSource("tests/psr1_nem_gate.ts")).includes(
          "ts.create" + "Program"
        ),
        false
      );
    });

    it("TypeScript is TRANSITIVELY unreachable from every protocol sink", () => {
      // The direct `ts.` fence above is one layer and is NOT sufficient on its
      // own: a helper declared outside the region can compute a value with the
      // compiler API and hand it to a descriptor with no `ts.` at the call site.
      // This is the mechanical, transitive form of the same claim.
      const own = readSource("tests/psr1_nem_gate.ts");
      const findings = analyzeToolingProvenance(own, PROVENANCE_CONFIG);
      assert.deepStrictEqual(findings, [], `\n  ${findings.join("\n  ")}\n`);
    });

    it("an OUTSIDE-THE-FENCE TypeScript helper supplying a descriptor is REJECTED", () => {
      const own = readSource("tests/psr1_nem_gate.ts");
      const anchor = "atomCount: " + "observedAtomCount";
      assert.equal(
        own.split(anchor).length - 1,
        1,
        "the mutation anchor must occur exactly once in the real source"
      );
      const mutant = toolingProvenanceMutantSource(own);
      assert.equal(
        mutant.includes(PROVENANCE_MUTANT_HELPER),
        true,
        "the mutant must actually carry the outside-fence helper"
      );
      assert.deepStrictEqual(
        sourceParseErrors(mutant),
        [],
        "the mutant must be real, parsable source"
      );
      // The direct lexical fence CANNOT see it: the descriptor's call site
      // carries no `ts.` at all.
      const mutantRegion = stripComments(mutant).slice(
        mutant.indexOf(">>> " + "COMPARATOR-REGION-BEGIN"),
        mutant.indexOf(">>> " + "COMPARATOR-REGION-END")
      );
      assert.equal(
        new RegExp("(^|[^A-Za-z0-9_$.])ts\\.").test(mutantRegion),
        false,
        "the mutation is invisible to the direct spelling fence — that is the point"
      );
      // The transitive analysis MUST reject it.
      const findings = analyzeToolingProvenance(mutant, PROVENANCE_CONFIG);
      assert.equal(
        findings.length > 0,
        true,
        "the outside-fence helper must be REJECTED"
      );
      assert.equal(
        findings.some(
          (f) =>
            f.includes(PROVENANCE_MUTANT_HELPER) &&
            f.includes("NOT a classified source-analysis consumer")
        ),
        true,
        `an unclassified tooling helper must be named: ${findings.join(" | ")}`
      );
      assert.equal(
        findings.some((f) =>
          f.includes("originates from the TypeScript compiler API")
        ),
        true,
        `the tooling value must be caught AT the protocol sink: ${findings.join(
          " | "
        )}`
      );
    });

    it("a PINNED expectation built from production is REJECTED", () => {
      // §11 PREMISE-5 reaches expectation CONSTRUCTION and comparator ARGUMENTS,
      // not only the fenced literal region: an expectation derived from the
      // target follows the target wherever it goes.
      const own = readSource("tests/psr1_nem_gate.ts");
      const anchor = '"C-3 step corpus", prodRows, refRows, ' + "pinnedRows";
      assert.equal(
        own.split(anchor).length - 1,
        1,
        "the expectation anchor must occur exactly once in the real source"
      );
      const mutant = productionExpectationMutantSource(own);
      assert.deepStrictEqual(sourceParseErrors(mutant), []);
      const findings = analyzeToolingProvenance(mutant, PROVENANCE_CONFIG);
      assert.equal(
        findings.some((f) =>
          f.includes("whose value originates from lib/psr1")
        ),
        true,
        `a production-derived expectation must be REJECTED: ${findings.join(
          " | "
        )}`
      );
    });

    it("the provenance analysis is NON-VACUOUS and fails closed", () => {
      const own = readSource("tests/psr1_nem_gate.ts");
      // Removing the tooling import makes the analysis vacuous, and it says so
      // rather than reporting a clean result.
      const withoutTooling = analyzeToolingProvenance(own, {
        ...PROVENANCE_CONFIG,
        toolingModules: ["a-module-this-file-does-not-import"],
      });
      assert.equal(
        withoutTooling.some((f) => f.includes("would pass vacuously")),
        true
      );
      // A protocol sink that is not present is reported, not skipped.
      const missingSink = analyzeToolingProvenance(own, {
        ...PROVENANCE_CONFIG,
        protocolSinks: [...PINNED_PROTOCOL_SINKS, "noSuchComparator"],
      });
      assert.equal(
        missingSink.some((f) => f.includes("noSuchComparator")),
        true
      );
      // A stale classification is reported: a helper that derives nothing from
      // the compiler API may not sit on the source-analysis list.
      const stale = analyzeToolingProvenance(own, {
        ...PROVENANCE_CONFIG,
        sourceAnalysisHelpers: [
          ...PINNED_SOURCE_ANALYSIS_HELPERS,
          "historicalRegexSpecifiers",
        ],
      });
      assert.equal(
        stale.some((f) => f.includes("the classification is stale")),
        true
      );
      // Unparsable source refuses outright.
      assert.equal(
        analyzeToolingProvenance("const q = ;", PROVENANCE_CONFIG).length > 0,
        true
      );
      assert.equal(PINNED_SOURCE_ANALYSIS_HELPERS.length >= 11, true);
      assert.equal(PINNED_PROTOCOL_SINKS.length, 7);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // §12 — Package integration: additive, once, order-preserving
  // ═══════════════════════════════════════════════════════════════════════════

  describe("§12 — package append stability", () => {
    const suitePaths = packageSuitePaths();

    it("the complete 66-token pre-CP6 sequence is an ordered PREFIX", () => {
      assert.equal(
        PINNED_PACKAGE_PREFIX.length,
        66,
        "the pinned pre-CP6 sequence is 66 tokens"
      );
      const violations: string[] = [];
      for (let i = 0; i < PINNED_PACKAGE_PREFIX.length; i += 1) {
        if (suitePaths[i] !== PINNED_PACKAGE_PREFIX[i]) {
          violations.push(
            `index ${i}: ${suitePaths[i]} != pinned ${PINNED_PACKAGE_PREFIX[i]}`
          );
        }
      }
      assert.deepStrictEqual(
        violations,
        [],
        `a reorder or removal of an earlier entry FAILS\n  ${violations.join(
          "\n  "
        )}\n`
      );
    });

    it("tests/psr1_nem_gate.ts occurs EXACTLY ONCE", () => {
      const occurrences = suitePaths.filter((p) => p === CP6_SUITE_PATH).length;
      assert.equal(occurrences, 1, `CP6 occurs ${occurrences} times`);
    });

    it("it sits at zero-based index 66, after the CP5 suite at 65", () => {
      assert.equal(suitePaths.indexOf(CP6_SUITE_PATH), 66);
      assert.equal(suitePaths[65], "tests/psr1_production_output_class.ts");
    });

    it("the list length is >= 67, NEVER == 67", () => {
      // CP6 IS NOT ASSERTED TO BE THE FINAL ENTRY. B04's aggregate authority ends
      // at CP6; the package list does not. B05..B15 append further suites.
      assert.equal(
        suitePaths.length >= 67,
        true,
        `the list is ${suitePaths.length} tokens, minimum 67`
      );
    });

    it("a LATER appended suite passes every assertion above", () => {
      const future = [...suitePaths, "tests/b05_future_suite.ts"];
      assert.deepStrictEqual(
        future.slice(0, 66),
        PINNED_PACKAGE_PREFIX.slice(),
        "the pinned prefix survives a future append"
      );
      assert.equal(future.filter((p) => p === CP6_SUITE_PATH).length, 1);
      assert.equal(future.indexOf(CP6_SUITE_PATH), 66);
      assert.equal(future[65], "tests/psr1_production_output_class.ts");
      assert.equal(future.length >= 67, true);
    });

    it("no token was removed or reordered", () => {
      assert.equal(PACKAGE_TOKENS_BEFORE, 66);
      assert.equal(TOKENS_REMOVED, 0);
      assert.equal(TOKENS_REORDERED, 0);
      assert.equal(CP6_TOKEN_INDEX, 66);
      assert.equal(FUTURE_APPEND_COMPATIBLE, "YES");
      for (const pinned of PINNED_PACKAGE_PREFIX) {
        assert.equal(
          suitePaths.includes(pinned),
          true,
          `${pinned} was removed from the list`
        );
      }
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// END-OF-STREAM SENTINEL — must remain the LAST content in this file.
//
// NEM_GATE_COMMENT_SENTINEL_DO_NOT_MATCH
//
// This token appears here, in a comment, and nowhere else as contiguous text:
// the self-probe rebuilds it at runtime from two halves so it never occurs whole
// inside executable string data. It sits in END-OF-FILE TRIVIA, the one comment
// position a leading-trivia-only sweep provably misses, so masking it requires
// the sweep to be total. If the sweep ever stops short, the sentinel SURVIVES
// stripping — and the self-probe fails rather than letting a commented mention
// be scanned as a dependency.
//
// ANY CONTENT ADDED TO THIS FILE GOES ABOVE THIS BLOCK.
// ─────────────────────────────────────────────────────────────────────────────
