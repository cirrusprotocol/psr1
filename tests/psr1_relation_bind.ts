// PSR-1 Lite V1 — B07 relation / BIND encoding half: reference <-> TS conformance.
//
// Families T-01..T-17, T-19, T-20 and T-21 of the B07 contract, over the two
// TypeScript producers. T-18 (LIVE Rust tri-producer parity) is a separate suite.
//
// H-12 INDEPENDENCE. Every run recomputes everything. P1 and P2 are compared
// against EACH OTHER and against locally stated frozen literals; neither reads the
// other's output as its own expectation, and NEITHER EVER READS THE CORPUS. The
// corpus is written by P1 alone and is a COMPARISON ARTIFACT, never a source.
//
// ROOT EQUALITY ALONE IS NEVER AN ACCEPTED PASS. Every family that touches the fold
// compares the STRUCTURAL DESCRIPTOR element by element as well as the six node
// values, because a topology defect that cancels at the root is invisible to a
// root-only comparison.

import { expect } from "chai";
import * as fs from "fs";
import * as path from "path";
import * as ts from "typescript";

import * as REF from "./reference/psr1_v1/bind";
import { hFold as referenceHFold } from "./reference/psr1_v1/hfold";
import * as PROD from "../lib/psr1/bind";
import { initPsr1HFold } from "../lib/psr1/hfold";
import {
  PSR1_V1_N_OUT as AUTHORITY_N_OUT,
  PSR1_V1_SEL_EFFECT_COMMIT as AUTHORITY_SEL_EFFECT_COMMIT,
  PSR1_V1_SEL_ACCOUNT_SET as AUTHORITY_SEL_ACCOUNT_SET,
} from "../lib/psr1/constants";

// P2 IMPORTS those three rather than re-exporting them — one declaration site per
// numeral — so the suite reads them from the SAME authority P2 reads, not from P2.
// Reaching for `PROD.PSR1_V1_N_OUT` would silently be `undefined`, and an assertion
// against `undefined` proves nothing.

const REPO_ROOT = path.resolve(__dirname, "..");
const CORPUS_PATH = path.join(
  REPO_ROOT,
  "tests",
  "fixtures",
  "psr1",
  "v1",
  "relation_bind.json"
);

/** The three pinned stack SHAs, carried into the corpus. */
const NEM_STACK = {
  normativeEncodingManifestSha256:
    "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf",
  correctedNemApplicationSha256:
    "9d142e519b655db0a85b4ed61531d89373f761ca1faaa988dcef248b19c07e4a",
  p4DomExactPredicateRepairSha256:
    "36f93d6d4666f773bfe5e80f8527922955fa5bca5dafd58ecbe12b5bf8ba9a8c",
};

// ── The corpus door — shut until the live gate has passed ─────────────────────
//
// B06's discipline, kept exactly: the committed corpus may not be read until every
// live cross-producer comparison has already succeeded. A corpus consulted before
// the gate could silently become the oracle.

let corpusReads = 0;
let corpusGatePassed = false;

function readCorpus(at: string): string {
  if (!corpusGatePassed)
    throw new Error(
      "corpus read before complete live producer agreement: the gate has not " +
        "granted authorization"
    );
  corpusReads += 1;
  return fs.readFileSync(at, "utf8");
}

// ── Frozen literals, stated HERE and not imported from either producer ────────
//
// A comparison in which both sides come from the things being compared proves only
// self-consistency. These are transcribed from the frozen record.

const PINNED_LOGICAL = 26;
const PINNED_PHYSICAL = 27;
const PINNED_W_B11 = 1;
const PINNED_ARITY_BOUND = 12;
const PINNED_C_PAD = 13n;
const PINNED_PAD_NULLIFIER = 14n;
const PINNED_SEL_EFFECT_COMMIT = 17n;
const PINNED_SEL_ACCOUNT_SET = 18n;
const PINNED_B01 = 1n;
const PINNED_B02 = 2n;
const P = BigInt(
  "21888242871839275222246405745257275088548364400416034343698204186575808495617"
);

/** node -> (role numeral, children in frozen order), transcribed from the record. */
const PINNED_TOPOLOGY: ReadonlyArray<{
  node: string;
  numeral: bigint;
  t: number;
  kind: string;
  children: readonly string[];
}> = [
  {
    node: "N1",
    numeral: 17n,
    t: 6,
    kind: "FIELD",
    children: ["B01", "B02", "B03", "B04"],
  },
  {
    node: "N2",
    numeral: 18n,
    t: 9,
    kind: "FIELD",
    children: ["B06", "B05a#1", "B05b#1", "B07#1", "B05a#2", "B05b#2", "B07#2"],
  },
  {
    node: "N3",
    numeral: 19n,
    t: 7,
    kind: "FIELD",
    children: ["B08", "B09#1", "B12#1", "B09#2", "B12#2"],
  },
  {
    node: "N4",
    numeral: 20n,
    t: 6,
    kind: "FIELD",
    children: ["B11", "B20w_lo", "B20w_hi", "B21"],
  },
  {
    node: "N5",
    numeral: 21n,
    t: 9,
    kind: "FIELD",
    children: ["B14", "B13a#1", "B13b#1", "B13c#1", "B16#1", "B17", "B18"],
  },
  {
    node: "N6",
    numeral: 22n,
    t: 7,
    kind: "SUBTREE",
    children: ["N1", "N2", "N3", "N4", "N5"],
  },
];

/** The 27 physical leaf symbols, derived from the pinned topology's FIELD nodes. */
const PINNED_LEAF_ORDER: readonly string[] = PINNED_TOPOLOGY.filter(
  (n) => n.kind === "FIELD"
).flatMap((n) => n.children as string[]);

/** The 26 LOGICAL field names. B20 is the one field with two physical elements. */
const PINNED_LOGICAL_FIELDS: readonly string[] = [
  "B01",
  "B02",
  "B03",
  "B04",
  "B06",
  "B08",
  "B11",
  "B14",
  "B17",
  "B18",
  "B20",
  "B21",
  "B05a#1",
  "B05b#1",
  "B07#1",
  "B05a#2",
  "B05b#2",
  "B07#2",
  "B09#1",
  "B12#1",
  "B09#2",
  "B12#2",
  "B13a#1",
  "B13b#1",
  "B13c#1",
  "B16#1",
];

/**
 * The contiguous leaf range each FIELD node consumes, from the frozen order.
 *
 * Used to RECONSTRUCT each node's real child vector from an evaluation's own
 * `orderedLeaves`, so a tag-substitution probe runs against the ACTUAL node call
 * shape — the node's own children, its own arity, its own width — with the role tag
 * as the ONLY thing that changes.
 */
const FIELD_NODE_RANGES: ReadonlyArray<readonly [string, number, number]> = [
  ["N1", 0, 4],
  ["N2", 4, 11],
  ["N3", 11, 16],
  ["N4", 16, 20],
  ["N5", 20, 27],
];

/** Every node's real child vector: leaves for N1..N5, the five node values for N6. */
function nodeChildVectors(p1: any): Record<string, bigint[]> {
  const out: Record<string, bigint[]> = {};
  for (const [node, lo, hi] of FIELD_NODE_RANGES)
    out[node] = p1.orderedLeaves.slice(lo, hi);
  out.N6 = ["N1", "N2", "N3", "N4", "N5"].map((n) => p1.nodes[n]);
  return out;
}

/**
 * The AUTHORIZED export surface of each B07 module.
 *
 * Stated HERE, independently, and NOT read back from the module under test — a
 * census compared against itself can never detect an addition. Only the EXPORTED
 * surface is pinned; private helpers are deliberately not listed, because what the
 * contract prohibits is a prohibited BEHAVIOUR reaching the public surface, not a
 * name appearing inside a module.
 */
const PINNED_P1_EXPORTS: readonly string[] = [
  "REFERENCE_B01_VERSION",
  "REFERENCE_B02_VERSION",
  "REFERENCE_B12_COMPONENT_INDICES",
  "REFERENCE_B12_INACTIVE",
  "REFERENCE_BIND_ARITY_BOUND",
  "REFERENCE_BIND_ENCODED_FIELD_GROUPS",
  "REFERENCE_BIND_GROUP_INSTANCES",
  "REFERENCE_BIND_LOGICAL_FIELD_COUNT",
  "REFERENCE_BIND_NODES",
  "REFERENCE_BIND_PHYSICAL_FR_COUNT",
  "REFERENCE_C_PAD",
  "REFERENCE_D_V1",
  "REFERENCE_LOGICAL_FIELD_MAP",
  "REFERENCE_N_DOMAIN",
  "REFERENCE_N_IN",
  "REFERENCE_N_OUT",
  "REFERENCE_PAD_NULLIFIER",
  "REFERENCE_PHYSICAL_LEAF_ORDER",
  "REFERENCE_SEL_ACCOUNT_SET",
  "REFERENCE_SEL_EFFECT_COMMIT",
  "REFERENCE_W_B11",
  "referenceAccepted",
  "referenceB12",
  "referenceB17",
  "referenceB18",
  "referenceBindDescriptor",
  "referenceBindHex",
  "referenceEvaluateBind",
  "referenceFrFromU128",
  "referenceFrFromU64",
  "referenceP2",
  "referenceRefused",
  "referenceRs03WithSelectorAtPositionZero",
];

const PINNED_P2_EXPORTS: readonly string[] = [
  "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
  "PSR1_V1_B02_RELATION_ENCODING_VERSION",
  "PSR1_V1_B12_COMPONENT_INDICES",
  "PSR1_V1_B12_INACTIVE_VALUE",
  "PSR1_V1_BIND_ARITY_BOUND",
  "PSR1_V1_BIND_ENCODED_FIELD_GROUPS",
  "PSR1_V1_BIND_GROUP_INSTANCES",
  "PSR1_V1_BIND_LOGICAL_FIELD_COUNT",
  "PSR1_V1_BIND_PHYSICAL_FR_COUNT",
  "PSR1_V1_BIND_PHYSICAL_LEAF_ORDER",
  "PSR1_V1_C_PAD",
  "PSR1_V1_N_DOMAIN",
  "PSR1_V1_N_IN",
  "PSR1_V1_PAD_NULLIFIER",
  "PSR1_V1_W_B11",
  "Psr1V1BindRefusal",
  "psr1V1B12",
  "psr1V1B17",
  "psr1V1B18",
  "psr1V1Bind",
  "psr1V1BindDescriptor",
  "psr1V1BindNodeContext",
  "psr1V1BindNodeEffects",
  "psr1V1BindNodeIdentity",
  "psr1V1BindNodeInputs",
  "psr1V1BindNodeOutputs",
  "psr1V1BindNodeRoot",
  "psr1V1NullifierPrefixStrictlyAscending",
  "psr1V1Rs03WithSelectorAtPositionZero",
];

const leafIndex = (symbol: string): number => {
  const i = PINNED_LEAF_ORDER.indexOf(symbol);
  expect(i, `unknown leaf symbol ${symbol}`).to.be.greaterThan(-1);
  return i;
};

const hex = (x: bigint): string => x.toString(16).padStart(64, "0");

// ── Normalized outcomes, so the two producers compare on one vocabulary ───────
//
// P1 returns a RESULT VALUE and P2 THROWS a typed refusal. That divergence is
// deliberate — it is one of the ways the two formulations differ — so the suite
// normalizes rather than requiring them to agree on control flow.

type Outcome =
  | { readonly ok: true; readonly value: any }
  | { readonly ok: false; readonly cause: string };

function fromReference<T>(r: REF.ReferenceResult<T>): Outcome {
  return REF.referenceAccepted(r)
    ? { ok: true, value: r.value }
    : { ok: false, cause: (r as REF.ReferenceRefused).cause };
}

function fromProduction(run: () => any): Outcome {
  try {
    return { ok: true, value: run() };
  } catch (err: any) {
    if (err instanceof PROD.Psr1V1BindRefusal)
      return { ok: false, cause: err.refusal };
    throw err;
  }
}

/** Render either producer's descriptor into ONE canonical grammar. */
function renderDescriptor(d: any): string {
  let out = "";
  for (const n of d.nodes) {
    out +=
      `${n.node}/${n.numeral}/${n.childCount}/${n.arity}/${n.t}/` +
      `${n.children[0].kind}:${n.children.map((c: any) => c.name).join(",")}|`;
  }
  out +=
    `nodes=${d.nodeCount},roles=${d.roleCount},depth=${d.depth},` +
    `root=${d.root},logical=${d.logicalFieldCount},` +
    `physical=${d.physicalFrCount},arityBound=${d.arityBound}`;
  return out;
}

// ── Deterministic inputs. No timestamp, no randomness, no run id ──────────────

/**
 * One BIND input at the given active counts.
 *
 * The values are ordinary distinct canonical Fr, chosen to be UNREMARKABLE: none is
 * 0, C_PAD or PAD_NULLIFIER, so a producer that substituted a literal anywhere
 * would be visible. The two active nullifiers ascend, so P2 holds.
 */
function mkInput(
  nIn: number,
  nOut: number,
  nDom: number,
  over: Record<string, any> = {}
): any {
  return {
    b01: PINNED_B01,
    b02: PINNED_B02,
    b03: 0x1001n,
    b04: 0x1002n,
    nInActive: nIn,
    nOutPos: nOut,
    b11: 0x1003n,
    nDomainActive: nDom,
    b17: 0x1004n,
    b18: 0x1005n,
    wLo: 0x1006n,
    wHi: 0x1007n,
    b21: 0x1008n,
    inputs: [
      {
        b05a: 0x2001n,
        b05b: 0x2002n,
        b07: nIn >= 1 ? 0x2003n : PINNED_PAD_NULLIFIER,
      },
      {
        b05a: 0x2004n,
        b05b: 0x2005n,
        b07: nIn >= 2 ? 0x2006n : PINNED_PAD_NULLIFIER,
      },
    ],
    outputs: [
      {
        b09: nOut >= 1 ? 0x3001n : PINNED_C_PAD,
        b12: nOut >= 1 ? 0x3002n : 0n,
      },
      {
        b09: nOut >= 2 ? 0x3003n : PINNED_C_PAD,
        b12: nOut >= 2 ? 0x3004n : 0n,
      },
    ],
    legs: [
      { b13a: nDom >= 1 ? 1n : 0n, b13b: 0x4001n, b13c: 0x4002n, b16: 0x4003n },
    ],
    ...over,
  };
}

/** Evaluate one input on BOTH producers and require them to agree completely. */
function bothBind(input: any, what: string): any {
  const a = fromReference(REF.referenceEvaluateBind(input));
  const b = fromProduction(() => PROD.psr1V1Bind(input));
  expect(a.ok, `${what}: P1 ok=${a.ok} but P2 ok=${b.ok}`).to.equal(b.ok);
  if (!a.ok) {
    expect((a as any).cause, `${what}: refusal cause disagreement`).to.equal(
      (b as any).cause
    );
    return { ok: false, cause: (a as any).cause };
  }
  const p1 = (a as any).value;
  const p2 = (b as any).value;
  for (const n of ["N1", "N2", "N3", "N4", "N5", "N6"]) {
    expect(hex(p1.nodes[n]), `${what}: ${n} disagreement`).to.equal(
      hex(p2[n.toLowerCase()])
    );
  }
  expect(
    p1.orderedLeaves.map(hex),
    `${what}: physical leaf disagreement`
  ).to.deep.equal(p2.orderedLeaves.map(hex));
  expect(
    renderDescriptor(p1.descriptor),
    `${what}: structural descriptor disagreement`
  ).to.equal(renderDescriptor(p2.descriptor));
  return { ok: true, p1, p2 };
}

function mustBind(input: any, what: string): any {
  const r = bothBind(input, what);
  expect(r.ok, `${what}: unexpectedly refused (${r.cause})`).to.equal(true);
  return r;
}

function mustRefuse(input: any, cause: string, what: string): void {
  const r = bothBind(input, what);
  expect(r.ok, `${what}: unexpectedly accepted`).to.equal(false);
  expect(r.cause, `${what}: wrong refusal cause`).to.equal(cause);
}

// ── Corpus emission — P1 ONLY ────────────────────────────────────────────────

// THE EMITTED BYTES MUST BE BOTH DETERMINISTIC AND PRETTIER-CLEAN. The contract's
// narrow formatting check names relation_bind.json explicitly, and T-19 compares the
// committed corpus against a fresh regeneration BYTE-IDENTICALLY. Those two hold
// together only if the serializer emits exactly what Prettier would.
//
// `JSON.stringify(v, null, 2)` expands EVERY array; Prettier collapses a short
// all-numeric one onto a single line. The two disagreed on `componentIndices` and
// nowhere else. Rather than imitate Prettier's heuristic — which would drift the
// moment a future row carried another short numeric array — the emitter runs the
// SAME formatter the check runs. Whitespace only: the parsed object, its key order
// and every value are unchanged, and the formatting is idempotent.
//
// `require` because prettier 2.x ships no type declarations and `@types/prettier` is
// not a dependency here; this is the repository's own idiom for untyped modules,
// already used in psr1_contract_rust_parity.ts and psr1_hfold_rust_parity.ts.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const prettier = require("prettier");

// Prettier resolves NO config for this path (`resolveConfig.sync` returns null), so
// the API with an explicit parser and the CLI agree by construction. It also emits
// exactly one trailing newline, so the explicit "\n" is no longer needed.
const serialize = (value: unknown): string =>
  prettier.format(JSON.stringify(value, null, 2), { parser: "json" });

let emitted = "";

/**
 * Build the corpus from P1 ALONE.
 *
 * It calls no production entry point, reads no committed file and consults no other
 * producer's result. The annotations it writes are DOCUMENTATION METADATA and are
 * never read back as an expectation. They record that a leaf was supplied to the
 * GENERIC CALCULATOR as a candidate value; they assert nothing about relation
 * satisfiability or protocol acceptance, and they never claim that a closed
 * protocol value is open. T-21 part A's executable pass-through is the actual
 * proof of the calculator's behaviour.
 */
function buildCorpusFromP1() {
  const ref = (input: any) => {
    const r = REF.referenceEvaluateBind(input);
    expect(
      REF.referenceAccepted(r),
      "corpus row must be accepted by P1"
    ).to.equal(true);
    return (r as any).value;
  };
  const refusal = (input: any) => {
    const r = REF.referenceEvaluateBind(input);
    expect(
      REF.referenceRefused(r),
      "corpus negative must be refused by P1"
    ).to.equal(true);
    return (r as any).cause;
  };
  const nodeRow = (e: any) => ({
    n1: hex(e.nodes.N1),
    n2: hex(e.nodes.N2),
    n3: hex(e.nodes.N3),
    n4: hex(e.nodes.N4),
    n5: hex(e.nodes.N5),
    n6: hex(e.nodes.N6),
    bind: hex(e.bind),
    leaves: e.orderedLeaves.map(hex),
  });

  // V13 — every intermediate node a checked vector, at three count profiles.
  const v13Rows = [
    { profile: "2,2,1", ...nodeRow(ref(mkInput(2, 2, 1))) },
    { profile: "1,1,1", ...nodeRow(ref(mkInput(1, 1, 1))) },
    {
      profile: "0,0,0",
      ...nodeRow(ref(mkInput(0, 0, 0))),
      calculatorCandidateFields: {
        "B05a#1": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
        "B05b#1": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
        "B05a#2": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
        "B05b#2": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
        "B13b#1": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
        "B13c#1": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
        "B16#1": "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE",
      },
    },
  ];

  // V14 — B17 across the legal material lengths. Content is NOT frozen.
  const v14Rows = [1, 2, 3, 4, 6, 7].map((len) => {
    const material = Array.from({ length: len }, (_, i) => BigInt(0x900 + i));
    const r = REF.referenceB17(material);
    expect(REF.referenceAccepted(r), `V14 len ${len}`).to.equal(true);
    return {
      materialLength: len,
      t: len + 3,
      arity: len + 2,
      selector: PINNED_SEL_EFFECT_COMMIT.toString(),
      material: material.map(hex),
      b17: hex((r as any).value),
      materialContent: "MATERIAL_CONTENT_NOT_FROZEN",
    };
  });

  // V15 — B18 chaining fold over a DECLARED account set (RC §11.3): the len = 0 edge,
  // one account, three accounts, the same three with two swapped, and three accounts
  // with one fee slot. `accountCount` counts declared ACCOUNTS, each a [hi, lo] pair.
  const v15A1: readonly [bigint, bigint] = [0x5001n, 0x5002n];
  const v15A2: readonly [bigint, bigint] = [0x5003n, 0x5004n];
  const v15A3: readonly [bigint, bigint] = [0x5005n, 0x5006n];
  const v15Cases: ReadonlyArray<{
    accounts: ReadonlyArray<readonly [bigint, bigint]>;
    feeSlots: readonly bigint[];
  }> = [
    { accounts: [], feeSlots: [] },
    { accounts: [v15A1], feeSlots: [] },
    { accounts: [v15A1, v15A2, v15A3], feeSlots: [] },
    { accounts: [v15A2, v15A1, v15A3], feeSlots: [] },
    { accounts: [v15A1, v15A2, v15A3], feeSlots: [0x7001n] },
  ];
  const v15Rows = v15Cases.map(({ accounts, feeSlots }) => {
    const r = REF.referenceB18(accounts, feeSlots);
    expect(REF.referenceAccepted(r), "V15").to.equal(true);
    return {
      accountCount: accounts.length,
      halves: accounts.map(([hi, lo]) => [hex(hi), hex(lo)]),
      feeSlots: feeSlots.map(hex),
      t: 5,
      externalInputsPerCall: 4,
      b18: hex((r as any).value),
    };
  });

  // V16 — B12 at BOTH o = 1 and o = 2, plus the inactive literal zero.
  const components = [0x6001n, 0x6002n, 0x6003n, 0x6004n, 0x6005n, 0x6006n];
  const v16Rows = [1, 2].map((o) => {
    const r = REF.referenceB12(o, components);
    expect(REF.referenceAccepted(r), `V16 o=${o}`).to.equal(true);
    return {
      slotIndex: o,
      componentIndices: [0, 1, 2, 3, 4, 6],
      components: components.map(hex),
      t: 9,
      arity: 8,
      b12: hex((r as any).value),
      inactiveSlotValue: hex(REF.REFERENCE_B12_INACTIVE),
    };
  });

  // V20 — the P2 comparator over the fixed slot vector.
  const v20Rows = [
    { nInActive: 2, slots: [0x2003n, 0x2006n] },
    { nInActive: 1, slots: [0x2003n, PINNED_PAD_NULLIFIER] },
    { nInActive: 0, slots: [PINNED_PAD_NULLIFIER, PINNED_PAD_NULLIFIER] },
  ].map((c) => {
    const r = REF.referenceP2(c.slots, c.nInActive);
    expect(REF.referenceAccepted(r), "V20").to.equal(true);
    const v = (r as any).value;
    return {
      nInActive: c.nInActive,
      slots: c.slots.map(hex),
      comparisons: v.comparisons,
      vacuous: v.vacuous,
      holds: v.holds,
    };
  });

  const n03Rows = [
    {
      case: "SEL_ACCOUNT_SET where SEL_EFFECT_COMMIT is required",
      refusal: (REF.referenceB17([0x901n], PINNED_SEL_ACCOUNT_SET) as any)
        .cause,
    },
    {
      case: "SEL_EFFECT_COMMIT where SEL_ACCOUNT_SET is required",
      refusal: (
        REF.referenceB18(
          [[0x5001n, 0x5002n]],
          [],
          PINNED_SEL_EFFECT_COMMIT
        ) as any
      ).cause,
    },
    {
      case: "a component selector at external preimage index 0",
      refusal: (
        REF.referenceRs03WithSelectorAtPositionZero(PINNED_SEL_EFFECT_COMMIT, [
          0x1n,
          0x2n,
        ]) as any
      ).cause,
    },
  ];

  const conforming = ref(mkInput(2, 2, 1));
  const n04Rows = [
    {
      case: "B02 != RS-01",
      conformingN1: hex(conforming.nodes.N1),
      mutatedN1: hex(ref(mkInput(2, 2, 1, { b02: 0x99n })).nodes.N1),
    },
    {
      case: "B01 != CS-09",
      conformingN1: hex(conforming.nodes.N1),
      mutatedN1: hex(ref(mkInput(2, 2, 1, { b01: 0x99n })).nodes.N1),
    },
  ];

  // N-05 — sibling role-tag substitution at each node's REAL child vector.
  const childVectors = (() => {
    const out: Record<string, bigint[]> = {};
    for (const [node, lo, hi] of FIELD_NODE_RANGES)
      out[node] = conforming.orderedLeaves.slice(lo, hi);
    out.N6 = ["N1", "N2", "N3", "N4", "N5"].map((n) => conforming.nodes[n]);
    return out;
  })();
  const n05Rows = PINNED_TOPOLOGY.map((spec) => ({
    node: spec.node,
    roleNumeral: spec.numeral.toString(),
    conformingDigest: hex(conforming.nodes[spec.node]),
    siblingSubstitutions: PINNED_TOPOLOGY.filter(
      (s) => s.numeral !== spec.numeral
    ).map((s) => ({
      substitutedNumeral: s.numeral.toString(),
      digest: hex(referenceHFold(s.numeral, childVectors[spec.node])),
    })),
  }));

  const n06Rows = [
    {
      case: "B20 w_lo and w_hi swapped",
      conformingN4: hex(conforming.nodes.N4),
      conformingRoot: hex(conforming.bind),
      mutatedN4: hex(
        ref(mkInput(2, 2, 1, { wLo: 0x1007n, wHi: 0x1006n })).nodes.N4
      ),
      mutatedRoot: hex(
        ref(mkInput(2, 2, 1, { wLo: 0x1007n, wHi: 0x1006n })).bind
      ),
    },
  ];

  const n08Rows = [
    {
      case: "C_PAD promoted into the positive prefix",
      refusal: refusal(
        mkInput(2, 2, 1, {
          outputs: [
            { b09: PINNED_C_PAD, b12: 0x3002n },
            { b09: 0x3003n, b12: 0x3004n },
          ],
        })
      ),
    },
    {
      case: "PAD_NULLIFIER inside the active input prefix",
      refusal: refusal(
        mkInput(2, 2, 1, {
          inputs: [
            { b05a: 0x2001n, b05b: 0x2002n, b07: PINNED_PAD_NULLIFIER },
            { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
          ],
        })
      ),
    },
    {
      case: "inactive output slot B12 is not the literal zero",
      refusal: refusal(
        mkInput(1, 1, 1, {
          outputs: [
            { b09: 0x3001n, b12: 0x3002n },
            { b09: PINNED_C_PAD, b12: 0x7n },
          ],
        })
      ),
    },
    {
      case: "an active slot after a padded slot",
      refusal: refusal(
        mkInput(1, 1, 1, {
          inputs: [
            { b05a: 0x2001n, b05b: 0x2002n, b07: 0x2003n },
            { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
          ],
        })
      ),
    },
  ];

  const n10Rows = [
    {
      case: "NF_1 == NF_2 (STRICT, not non-strict)",
      slots: [hex(0x2003n), hex(0x2003n)],
      refusal: (REF.referenceP2([0x2003n, 0x2003n], 2) as any).cause,
    },
  ];

  const n11Rows = [
    {
      case: "NF_1 > NF_2",
      slots: [hex(0x2006n), hex(0x2003n)],
      refusal: (REF.referenceP2([0x2006n, 0x2003n], 2) as any).cause,
    },
    {
      case: "sorted under little-endian bytes, UNSORTED under the frozen comparator",
      slots: [hex(0x0100n), hex(0x0001n)],
      refusal: (REF.referenceP2([0x0100n, 0x0001n], 2) as any).cause,
    },
  ];

  return {
    artifactClass: "PSR1_LITE_V1_B07_RELATION_BIND",
    batch: "B07",
    role: "COMPARISON_ARTIFACT_NOT_A_SOURCE",
    semanticProducer: "P1_REFERENCE_ONLY",
    nemStack: NEM_STACK,
    shape: {
      descriptor: renderDescriptor(REF.referenceBindDescriptor()),
      logicalFieldCount: REF.REFERENCE_BIND_LOGICAL_FIELD_COUNT,
      physicalFrCount: REF.REFERENCE_BIND_PHYSICAL_FR_COUNT,
      wB11: REF.REFERENCE_W_B11,
      nIn: REF.REFERENCE_N_IN,
      nOut: REF.REFERENCE_N_OUT,
      nDomain: REF.REFERENCE_N_DOMAIN,
    },
    v13Rows,
    v14Rows,
    v15Rows,
    v16Rows,
    v20Rows,
    n03Rows,
    n04Rows,
    n05Rows,
    n06Rows,
    n08Rows,
    n10Rows,
    n11Rows,
  };
}

describe("PSR-1 Lite V1 — B07 relation / BIND encoding half", function () {
  this.timeout(600000);

  before(async function () {
    await initPsr1HFold();
  });

  // ── T-01 ───────────────────────────────────────────────────────────────────
  describe("T-01 — field inventory census", () => {
    it("26 logical fields, each mapped to exactly one (node, child position)", () => {
      expect(PINNED_LOGICAL_FIELDS.length).to.equal(PINNED_LOGICAL);
      expect(12 + 3 * 2 + 2 * 2 + 4 * 1).to.equal(PINNED_LOGICAL);

      const seen = new Map<string, string>();
      for (const node of PINNED_TOPOLOGY.filter((n) => n.kind === "FIELD")) {
        node.children.forEach((child, i) => {
          expect(seen.has(child), `${child} appears twice`).to.equal(false);
          seen.set(child, `${node.node}@${i + 1}`);
        });
      }
      expect(seen.size, "physical leaf count").to.equal(PINNED_PHYSICAL);

      const accounted = PINNED_LOGICAL_FIELDS.flatMap((f) =>
        f === "B20" ? ["B20w_lo", "B20w_hi"] : [f]
      );
      expect(accounted.slice().sort()).to.deep.equal(
        Array.from(seen.keys()).sort()
      );
    });

    it("both producers agree with the census, element by element", () => {
      expect(REF.REFERENCE_PHYSICAL_LEAF_ORDER.slice()).to.deep.equal(
        PINNED_LEAF_ORDER.slice()
      );
      expect(PROD.PSR1_V1_BIND_PHYSICAL_LEAF_ORDER.slice()).to.deep.equal(
        PINNED_LEAF_ORDER.slice()
      );
      expect(Object.keys(REF.REFERENCE_LOGICAL_FIELD_MAP).length).to.equal(
        PINNED_LOGICAL
      );
    });

    it("a dropped or duplicated field is detected (liveness)", () => {
      const dropped = PINNED_LEAF_ORDER.filter((s) => s !== "B21");
      expect(dropped.length).to.not.equal(PINNED_PHYSICAL);
      const duplicated = PINNED_LEAF_ORDER.map((s) =>
        s === "B09#2" ? "B09#1" : s
      );
      expect(new Set(duplicated).size).to.be.lessThan(PINNED_PHYSICAL);
    });
  });

  // ── T-02 ───────────────────────────────────────────────────────────────────
  describe("T-02 — node topology, arity and width", () => {
    it("six nodes, six roles, depth 2, arities 5,8,6,5,8,6 and widths 6,9,7,6,9,7", () => {
      for (const d of [
        REF.referenceBindDescriptor(),
        PROD.psr1V1BindDescriptor(),
      ]) {
        expect(d.nodeCount).to.equal(6);
        expect(d.roleCount).to.equal(6);
        expect(d.depth).to.equal(2);
        expect(d.root).to.equal("N6");
        expect(d.arityBound).to.equal(PINNED_ARITY_BOUND);
        expect(d.nodes.map((n: any) => n.arity)).to.deep.equal([
          5, 8, 6, 5, 8, 6,
        ]);
        expect(d.nodes.map((n: any) => n.t)).to.deep.equal([6, 9, 7, 6, 9, 7]);
        for (const n of d.nodes) {
          expect(n.t, `${n.node} width`).to.equal(n.childCount + 2);
          expect([4, 5, 6, 7, 9, 10]).to.include(n.t);
          expect(n.arity).to.be.at.most(PINNED_ARITY_BOUND);
        }
        expect(Math.max(...d.nodes.map((n: any) => n.arity))).to.equal(8);
        expect(PINNED_ARITY_BOUND - 8, "min headroom").to.equal(4);
      }
    });

    it("N4 CONTEXT is the arity-5 form, NOT the superseded arity-4 shape", () => {
      for (const d of [
        REF.referenceBindDescriptor(),
        PROD.psr1V1BindDescriptor(),
      ]) {
        const n4 = d.nodes.find((n: any) => n.node === "N4");
        expect(n4.childCount, "the arity-4 CONTEXT is SUPERSEDED").to.equal(4);
        expect(n4.arity).to.equal(5);
        expect(n4.children.map((c: any) => c.name)).to.deep.equal([
          "B11",
          "B20w_lo",
          "B20w_hi",
          "B21",
        ]);
      }
    });
  });

  // ── T-03 ───────────────────────────────────────────────────────────────────
  describe("T-03 — child order is positional and frozen", () => {
    it("each node's child list equals the frozen order, asserted by position", () => {
      for (const d of [
        REF.referenceBindDescriptor(),
        PROD.psr1V1BindDescriptor(),
      ]) {
        d.nodes.forEach((n: any, i: number) => {
          const pinned = PINNED_TOPOLOGY[i];
          expect(n.node).to.equal(pinned.node);
          expect(n.numeral).to.equal(pinned.numeral.toString());
          n.children.forEach((c: any, j: number) => {
            expect(c.externalIndex, `${n.node} child slot`).to.equal(j + 1);
            expect(c.name, `${n.node} position ${j + 1}`).to.equal(
              pinned.children[j]
            );
            expect(c.kind).to.equal(pinned.kind);
          });
        });
      }
    });

    it("the count field comes FIRST in every slot-bearing section (RULE 2)", () => {
      const first = (node: string) =>
        PINNED_TOPOLOGY.find((n) => n.node === node)!.children[0];
      expect(first("N2")).to.equal("B06");
      expect(first("N3")).to.equal("B08");
      expect(first("N5")).to.equal("B14");
    });

    it("sections ascend by minimum B-number, and B17 then B18 follow the leg (RULES 1, 5)", () => {
      expect(PINNED_TOPOLOGY.slice(0, 5).map((n) => n.node)).to.deep.equal([
        "N1",
        "N2",
        "N3",
        "N4",
        "N5",
      ]);
      const n5 = PINNED_TOPOLOGY.find((n) => n.node === "N5")!.children;
      expect(n5.indexOf("B17")).to.be.lessThan(n5.indexOf("B18"));
      expect(n5.indexOf("B16#1")).to.be.lessThan(n5.indexOf("B17"));
    });

    it("a permuted child order is detected STRUCTURALLY (liveness)", () => {
      const honest = renderDescriptor(REF.referenceBindDescriptor());
      const permuted = honest.replace(
        "FIELD:B11,B20w_lo,B20w_hi,B21",
        "FIELD:B11,B20w_hi,B20w_lo,B21"
      );
      expect(permuted, "the mutant must differ").to.not.equal(honest);
    });
  });

  // ── T-04 ───────────────────────────────────────────────────────────────────
  describe("T-04 — role tag at position 0, and registry provenance", () => {
    it("tags 17..22 sit at external input 0 of N1..N6, six distinct roles", () => {
      for (const d of [
        REF.referenceBindDescriptor(),
        PROD.psr1V1BindDescriptor(),
      ]) {
        expect(d.nodes.map((n: any) => n.numeral)).to.deep.equal([
          "17",
          "18",
          "19",
          "20",
          "21",
          "22",
        ]);
        for (const n of d.nodes) expect(n.tagExternalIndex).to.equal(0);
        expect(new Set(d.nodes.map((n: any) => n.numeral)).size).to.equal(6);
      }
    });

    it("provenance — each producer binds its numerals to its ALLOWED authority", () => {
      const p1 = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "bind.ts"),
        "utf8"
      );
      const p2 = fs.readFileSync(
        path.join(REPO_ROOT, "lib", "psr1", "bind.ts"),
        "utf8"
      );
      expect(
        p1,
        "P1 must bind numerals to the frozen identity registry"
      ).to.include('from "../../../lib/zk_indexer/psr1_identity_registry"');
      expect(
        p2,
        "P2 must bind numerals to the Layer A constants module"
      ).to.include('from "./constants"');
    });

    it("no duplicate role-literal table is introduced in either B07 module", () => {
      const strip = (s: string) =>
        s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
      for (const [label, file] of [
        [
          "P1",
          path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "bind.ts"),
        ],
        ["P2", path.join(REPO_ROOT, "lib", "psr1", "bind.ts")],
      ] as const) {
        const src = strip(fs.readFileSync(file, "utf8"));
        for (const name of [
          "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
          "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
          "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
          "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
          "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
          "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
          "TAG_PSR1_RELATION_EFFECT_COMMIT",
          "TAG_PSR1_RELATION_PAYLOAD_COMMIT",
          "CONST_PSR1_V1_SLOT_PAD_COMMITMENT",
          "CONST_PSR1_V1_SLOT_PAD_NULLIFIER",
          "ID_PSR1_CONTRACT_ENCODING_VERSION_V1",
          "ID_PSR1_RELATION_ENCODING_VERSION_V1",
        ]) {
          const redeclared = new RegExp(
            `(const|let|var)\\s+${name}\\s*[:=]`
          ).test(src);
          expect(redeclared, `${label} re-declares ${name}`).to.equal(false);
          expect(
            new RegExp(`${name}_NUMERAL`).test(src),
            `${label} aliases ${name}`
          ).to.equal(false);
        }
      }
    });

    it("P1 adds NO production behavioural dependency — the exception is numerals only", () => {
      const src = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "bind.ts"),
        "utf8"
      );
      const specifiers = Array.from(
        src.matchAll(/from\s+"([^"]+)"/g),
        (m) => m[1]
      );
      for (const s of specifiers.filter((x) => x.includes(".."))) {
        expect(
          s,
          `P1's only permitted lib/ dependency is the numeral registry, saw ${s}`
        ).to.equal("../../../lib/zk_indexer/psr1_identity_registry");
      }
      for (const forbidden of [
        "lib/psr1",
        "programs/",
        "circuits/",
        "scripts/",
        "packages/",
        "crates/",
      ])
        expect(
          specifiers.some((s) => s.includes(forbidden)),
          `P1 imports ${forbidden}`
        ).to.equal(false);
    });

    it("the provenance guards are NON-VACUOUS (liveness)", () => {
      const strip = (s: string) =>
        s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
      const injected = strip(
        "const TAG_PSR1_RELATION_BIND_FOLD_ROOT = 22n;\n// a comment"
      );
      expect(
        /(const|let|var)\s+TAG_PSR1_RELATION_BIND_FOLD_ROOT\s*[:=]/.test(
          injected
        ),
        "an injected second literal must be caught"
      ).to.equal(true);
      const injectedImport = ['import { x } from "../../../lib/psr1/bind";'];
      expect(
        injectedImport.some((s) => s.includes("lib/psr1")),
        "an injected production import must be caught"
      ).to.equal(true);
    });

    it("the two component selectors are a SEPARATE namespace, not registry numerals", () => {
      expect(REF.REFERENCE_SEL_EFFECT_COMMIT).to.equal(
        PINNED_SEL_EFFECT_COMMIT
      );
      expect(REF.REFERENCE_SEL_ACCOUNT_SET).to.equal(PINNED_SEL_ACCOUNT_SET);
      expect(AUTHORITY_SEL_EFFECT_COMMIT).to.equal(PINNED_SEL_EFFECT_COMMIT);
      expect(AUTHORITY_SEL_ACCOUNT_SET).to.equal(PINNED_SEL_ACCOUNT_SET);
      expect(PINNED_SEL_EFFECT_COMMIT).to.not.equal(PINNED_SEL_ACCOUNT_SET);
      // They coincide numerically with N1/N2's tags. That is TYPED REUSE: the
      // positions differ — selector at external index 1, role tag at index 0.
      expect(PINNED_SEL_EFFECT_COMMIT).to.equal(17n);
      expect(PINNED_TOPOLOGY[0].numeral).to.equal(17n);
    });
  });

  // ── T-05 ───────────────────────────────────────────────────────────────────
  describe("T-05 — V13: every intermediate node is a checked vector", () => {
    it("N1..N5 AND N6 each agree across producers, at three count profiles", () => {
      for (const [a, b, c] of [
        [2, 2, 1],
        [1, 1, 1],
        [0, 0, 0],
      ]) {
        const r = mustBind(mkInput(a, b, c), `V13 (${a},${b},${c})`);
        for (const n of ["N1", "N2", "N3", "N4", "N5", "N6"]) {
          expect(
            typeof r.p1.nodes[n],
            `P1 ${n} must be a field element at (${a},${b},${c})`
          ).to.equal("bigint");
          expect(
            typeof r.p2[n.toLowerCase()],
            `P2 ${n} must be a field element at (${a},${b},${c})`
          ).to.equal("bigint");
        }
        // The root is N6 and nothing else — not a seventh value computed alongside.
        expect(r.p1.bind, "P1 bind must BE N6").to.equal(r.p1.nodes.N6);
        expect(r.p2.bind, "P2 bind must BE n6").to.equal(r.p2.n6);
      }
    });

    it("a mutation confined to N2 is invisible to a root-only check but not to this one", () => {
      const honest = mustBind(mkInput(2, 2, 1), "V13 honest");
      const mutated = mustBind(
        mkInput(2, 2, 1, {
          inputs: [
            { b05a: 0x2001n, b05b: 0x9999n, b07: 0x2003n },
            { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
          ],
        }),
        "V13 N2 mutant"
      );
      expect(mutated.p1.nodes.N2, "N2 must move").to.not.equal(
        honest.p1.nodes.N2
      );
      expect(mutated.p1.nodes.N1, "N1 must NOT move").to.equal(
        honest.p1.nodes.N1
      );
      expect(mutated.p1.nodes.N3, "N3 must NOT move").to.equal(
        honest.p1.nodes.N3
      );
      expect(mutated.p1.bind, "and the root moves too").to.not.equal(
        honest.p1.bind
      );
    });
  });

  // ── T-06 ───────────────────────────────────────────────────────────────────
  describe("T-06 — V16: B12 payload commitment", () => {
    const components = [0x6001n, 0x6002n, 0x6003n, 0x6004n, 0x6005n, 0x6006n];

    it("B12_o at BOTH o = 1 and o = 2, producers agreeing", () => {
      for (const o of [1, 2]) {
        const a = fromReference(REF.referenceB12(o, components));
        const b = fromProduction(() => PROD.psr1V1B12(o, components));
        expect(a.ok && b.ok, `B12 o=${o} accepted`).to.equal(true);
        expect(hex((a as any).value)).to.equal(hex((b as any).value));
      }
      const one = fromReference(REF.referenceB12(1, components));
      const two = fromReference(REF.referenceB12(2, components));
      expect(
        (one as any).value,
        "the slot index is load-bearing at preimage position 1"
      ).to.not.equal((two as any).value);
    });

    it("the transcript SKIPS k = 5 — a seventh component is refused", () => {
      const seven = [...components, 0x6007n];
      expect(fromReference(REF.referenceB12(1, seven)).ok).to.equal(false);
      expect(fromProduction(() => PROD.psr1V1B12(1, seven)).ok).to.equal(false);
      expect(REF.REFERENCE_B12_COMPONENT_INDICES.slice()).to.deep.equal([
        0, 1, 2, 3, 4, 6,
      ]);
      expect(PROD.PSR1_V1_B12_COMPONENT_INDICES.slice()).to.deep.equal([
        0, 1, 2, 3, 4, 6,
      ]);
    });

    it("o = 0 is refused, and the inactive slot value is exactly the literal zero", () => {
      expect(fromReference(REF.referenceB12(0, components)).ok).to.equal(false);
      expect(fromProduction(() => PROD.psr1V1B12(0, components)).ok).to.equal(
        false
      );
      expect(REF.REFERENCE_B12_INACTIVE).to.equal(0n);
      expect(PROD.PSR1_V1_B12_INACTIVE_VALUE).to.equal(0n);
    });
  });

  // ── T-07 ───────────────────────────────────────────────────────────────────
  describe("T-07 — V14: B17 typed call shape, material OPAQUE", () => {
    it("the material length sweep, both producers agreeing on every outcome", () => {
      for (const len of [0, 1, 2, 3, 4, 5, 6, 7, 11]) {
        const material = Array.from({ length: len }, (_, i) =>
          BigInt(0x900 + i)
        );
        const a = fromReference(REF.referenceB17(material));
        const b = fromProduction(() => PROD.psr1V1B17(material));
        expect(a.ok, `B17 len=${len} accept disagreement`).to.equal(b.ok);
        if (a.ok) expect(hex((a as any).value)).to.equal(hex((b as any).value));
        else
          expect((a as any).cause, `B17 len=${len}`).to.equal((b as any).cause);
      }
    });

    it("t = 3 and t = 8 leave the width whitelist; arity 13 breaks the BOUND for its OWN cause", () => {
      const at = (len: number) =>
        (fromReference(REF.referenceB17(Array(len).fill(0x901n))) as any).cause;
      expect(at(0), "t=3").to.equal("WIDTH_NOT_WHITELISTED");
      expect(at(5), "t=8").to.equal("WIDTH_NOT_WHITELISTED");
      expect(at(11), "arity 13").to.equal("BIND_ARITY_BOUND_EXCEEDED");
    });

    it("the selector sits at external index 1 and the wrong literal is refused", () => {
      expect(
        (
          fromReference(
            REF.referenceB17([0x901n], PINNED_SEL_ACCOUNT_SET)
          ) as any
        ).cause
      ).to.equal("BIND_SELECTOR_MISMATCH");
      expect(
        (
          fromProduction(() =>
            PROD.psr1V1B17([0x901n], PINNED_SEL_ACCOUNT_SET)
          ) as any
        ).cause
      ).to.equal("BIND_SELECTOR_MISMATCH");
    });

    it("material is OPAQUE but LIVE — it changes B17, and its order matters", () => {
      const m = [0x901n, 0x902n, 0x903n, 0x904n];
      const changed = [0x901n, 0x902n, 0x903n, 0x905n];
      const permuted = [0x904n, 0x903n, 0x902n, 0x901n];
      const v = (x: bigint[]) =>
        (fromReference(REF.referenceB17(x)) as any).value;
      expect(v(m)).to.not.equal(v(changed));
      expect(v(m)).to.not.equal(v(permuted));
      expect(v(m)).to.equal(
        (fromProduction(() => PROD.psr1V1B17(m)) as any).value
      );
    });
  });

  // ── T-08 ───────────────────────────────────────────────────────────────────
  describe("T-08 — V15: B18 account-set chaining fold", () => {
    type Account = readonly [bigint, bigint];
    const A1: Account = [0x5001n, 0x5002n];
    const A2: Account = [0x5003n, 0x5004n];
    const A3: Account = [0x5005n, 0x5006n];
    const v = (accounts: readonly Account[], fees: readonly bigint[] = []) =>
      (fromReference(REF.referenceB18(accounts, fees)) as any).value;

    it("the len = 0 edge, one account and a 3-account set, both producers agreeing", () => {
      const cases: ReadonlyArray<
        readonly [readonly Account[], readonly bigint[]]
      > = [
        [[], []],
        [[A1], []],
        [[A1, A2, A3], []],
        [[A1, A2, A3], [0x7001n]],
      ];
      for (const [accounts, fees] of cases) {
        const a = fromReference(REF.referenceB18(accounts, fees));
        const b = fromProduction(() => PROD.psr1V1B18(accounts, fees));
        expect(a.ok && b.ok, `B18 n=${accounts.length}`).to.equal(true);
        expect(hex((a as any).value)).to.equal(hex((b as any).value));
      }
      expect(hex(v([])), "the empty value is unchanged").to.equal(
        "04adecfc728a06ff255576db9cb66228efbd8d896c48a97411c05d237ccb01a3"
      );
    });

    it("the seed is the DECLARED ACCOUNT COUNT, never the half count", () => {
      // One account [0x5001, 0x5002]: the corrected chain is seeded with 1. The legacy
      // chain over the same two halves seeded with 2 is a different value.
      expect(hex(v([A1]))).to.equal(
        "2fc8d93d4685662b16cd72e9575c3e9c9df67e274fdd1f85e6f07bed14019ee0"
      );
      expect(hex(v([A1]))).to.not.equal(
        "1c870dab2584775e0829974731b4f09abb516555f92ac8d7a9e76b88887383aa"
      );
    });

    it("ORDERING is load-bearing — swapping two accounts changes B18", () => {
      expect(v([A1, A2, A3])).to.not.equal(v([A2, A1, A3]));
      expect(v([[0x5001n, 0x5002n]])).to.not.equal(v([[0x5002n, 0x5001n]]));
    });

    it("fee slots fold after every account, and a fee changes B18", () => {
      expect(v([A1], [0x7001n])).to.not.equal(v([A1]));
      expect(v([A1], [0x7001n])).to.not.equal(v([A1], [0x7002n]));
      expect(v([A1], [0x7001n])).to.not.equal(v([A1, [0x7001n, 0n]]));
    });

    it("halves enter as u128 and fees as u64 — wider canonical values are REFUSED", () => {
      const max = (1n << 128n) - 1n;
      const over = 1n << 128n;
      const wayOver = 1n << 200n;
      expect(wayOver < P, "the 2^200 probe must be a canonical Fr").to.equal(
        true
      );
      expect(fromReference(REF.referenceB18([[max, max]])).ok).to.equal(true);
      for (const bad of [over, wayOver])
        for (const account of [
          [bad, 1n],
          [1n, bad],
        ] as Account[]) {
          expect(
            (fromReference(REF.referenceB18([account])) as any).cause
          ).to.equal("U128_RANGE");
          expect(
            (fromProduction(() => PROD.psr1V1B18([account])) as any).cause
          ).to.equal("U128_RANGE");
        }
      const feeOver = 1n << 64n;
      expect(
        (fromReference(REF.referenceB18([A1], [feeOver])) as any).cause
      ).to.equal("U64_RANGE");
      expect(
        (fromProduction(() => PROD.psr1V1B18([A1], [feeOver])) as any).cause
      ).to.equal("U64_RANGE");
      // a bad half is refused before a bad fee
      expect(
        (fromReference(REF.referenceB18([[over, 1n]], [feeOver])) as any).cause
      ).to.equal("U128_RANGE");
    });

    it("a shorter chain and the len = 0 seed are distinct values", () => {
      const chained = v([A1, A2]);
      const oneAccount = v([A1]);
      const empty = v([]);
      expect(chained, "a 2-chain must differ from a 1-chain").to.not.equal(
        oneAccount
      );
      expect(empty, "acc_0 alone is the len = 0 value").to.not.equal(
        oneAccount
      );
    });
  });

  // ── T-09 ───────────────────────────────────────────────────────────────────
  describe("T-09 — N-03: the two selectors are not interchangeable", () => {
    it("each selector where the other is required is refused, in both producers", () => {
      expect(
        (
          fromReference(
            REF.referenceB17([0x901n], PINNED_SEL_ACCOUNT_SET)
          ) as any
        ).cause
      ).to.equal("BIND_SELECTOR_MISMATCH");
      expect(
        (
          fromReference(
            REF.referenceB18([[0x5001n, 0x5002n]], [], PINNED_SEL_EFFECT_COMMIT)
          ) as any
        ).cause
      ).to.equal("BIND_SELECTOR_MISMATCH");
      expect(
        (
          fromProduction(() =>
            PROD.psr1V1B18([[0x5001n, 0x5002n]], [], PINNED_SEL_EFFECT_COMMIT)
          ) as any
        ).cause
      ).to.equal("BIND_SELECTOR_MISMATCH");
    });

    it("a selector at external preimage index 0 is refused for its OWN cause", () => {
      for (const sel of [PINNED_SEL_EFFECT_COMMIT, PINNED_SEL_ACCOUNT_SET]) {
        expect(
          (
            fromReference(
              REF.referenceRs03WithSelectorAtPositionZero(sel, [0x1n, 0x2n])
            ) as any
          ).cause
        ).to.equal("BIND_SELECTOR_AT_POSITION_ZERO");
        expect(
          (
            fromProduction(() =>
              PROD.psr1V1Rs03WithSelectorAtPositionZero(sel, [0x1n, 0x2n])
            ) as any
          ).cause
        ).to.equal("BIND_SELECTOR_AT_POSITION_ZERO");
      }
    });
  });

  // ── T-10 ───────────────────────────────────────────────────────────────────
  describe("T-10 — N-04: the two version axes are separate", () => {
    it("B02 != RS-01 and B01 != CS-09 are TWO DISTINCT detections", () => {
      const honest = mustBind(mkInput(2, 2, 1), "N-04 honest");
      const badB02 = mustBind(mkInput(2, 2, 1, { b02: 0x99n }), "N-04 B02");
      const badB01 = mustBind(mkInput(2, 2, 1, { b01: 0x99n }), "N-04 B01");
      expect(badB02.p1.nodes.N1).to.not.equal(honest.p1.nodes.N1);
      expect(badB01.p1.nodes.N1).to.not.equal(honest.p1.nodes.N1);
      expect(
        badB01.p1.nodes.N1,
        "the two axes must not be fused into one detection"
      ).to.not.equal(badB02.p1.nodes.N1);
    });

    it("the frozen version literals sit at N1 positions 1 and 2", () => {
      expect(PINNED_TOPOLOGY[0].children[0]).to.equal("B01");
      expect(PINNED_TOPOLOGY[0].children[1]).to.equal("B02");
      expect(REF.REFERENCE_B01_VERSION).to.equal(PINNED_B01);
      expect(REF.REFERENCE_B02_VERSION).to.equal(PINNED_B02);
      expect(PROD.PSR1_V1_B01_CONTRACT_ENCODING_VERSION).to.equal(PINNED_B01);
      expect(PROD.PSR1_V1_B02_RELATION_ENCODING_VERSION).to.equal(PINNED_B02);
    });
  });

  // ── T-11 ───────────────────────────────────────────────────────────────────
  describe("T-11 — N-05: every role tag is load-bearing at its OWN node", () => {
    // THE N-03 SELECTOR HELPER IS NOT USED HERE. That helper is the dedicated
    // selector-at-position-zero negative surface and deliberately REFUSES the
    // numerals 17 and 18, so two of the six BIND role tags would yield a refusal
    // instead of a digest and the probe would witness nothing about them. The role
    // tags are exercised against the ACTUAL six-node fold instead.

    it("each node reconstructs EXACTLY from its real child vector under its own tag", () => {
      // The premise of the substitution probe below: the child vector sliced out of
      // `orderedLeaves` really is what that node consumed. If this failed, a
      // difference under a sibling tag would prove nothing about the node.
      const r = mustBind(mkInput(2, 2, 1), "N-05 base");
      const children = nodeChildVectors(r.p1);
      for (const spec of PINNED_TOPOLOGY) {
        const kids = children[spec.node];
        expect(kids.length, `${spec.node} child count`).to.equal(
          spec.children.length
        );
        expect(kids.length + 2, `${spec.node} width`).to.equal(spec.t);
        const rebuilt = referenceHFold(spec.numeral, kids);
        expect(hex(rebuilt), `${spec.node} reconstruction vs P1`).to.equal(
          hex(r.p1.nodes[spec.node])
        );
        expect(hex(rebuilt), `${spec.node} reconstruction vs P2`).to.equal(
          hex(r.p2[spec.node.toLowerCase()])
        );
      }
    });

    it("substituting ANY sibling's role tag changes that node's digest", () => {
      const r = mustBind(mkInput(2, 2, 1), "N-05 base");
      const children = nodeChildVectors(r.p1);
      let substitutions = 0;

      for (const spec of PINNED_TOPOLOGY) {
        const kids = children[spec.node];
        const conforming = referenceHFold(spec.numeral, kids);
        expect(hex(conforming), `${spec.node} control`).to.equal(
          hex(r.p1.nodes[spec.node])
        );

        for (const sibling of PINNED_TOPOLOGY) {
          if (sibling.numeral === spec.numeral) continue;
          // ONLY the role tag changes. The children, the arity and the width are
          // the node's own, so a difference can come from nothing else.
          const mutant = referenceHFold(sibling.numeral, kids);
          expect(
            hex(mutant),
            `${spec.node} under ${sibling.node}'s tag (${sibling.numeral}) must differ`
          ).to.not.equal(hex(conforming));
          substitutions += 1;
        }
      }

      // Six nodes, five siblings each — every ordered pair actually ran.
      expect(substitutions, "every node x every sibling tag").to.equal(30);
    });

    it("the six role numerals are distinct, and each sits at external input 0", () => {
      const numerals = PINNED_TOPOLOGY.map((n) => n.numeral);
      expect(new Set(numerals.map(String)).size).to.equal(6);
      for (const d of [
        REF.referenceBindDescriptor(),
        PROD.psr1V1BindDescriptor(),
      ])
        for (const n of d.nodes) expect(n.tagExternalIndex).to.equal(0);
    });
  });

  // ── T-12 ───────────────────────────────────────────────────────────────────
  describe("T-12 — N-06: section ordering detected STRUCTURALLY", () => {
    it("swapping B20's two Fr changes the root AND is visible positionally", () => {
      const honest = mustBind(mkInput(2, 2, 1), "N-06 honest");
      const swapped = mustBind(
        mkInput(2, 2, 1, { wLo: 0x1007n, wHi: 0x1006n }),
        "N-06 swapped"
      );
      expect(swapped.p1.nodes.N4).to.not.equal(honest.p1.nodes.N4);
      expect(swapped.p1.bind).to.not.equal(honest.p1.bind);
      const i = leafIndex("B20w_lo");
      const j = leafIndex("B20w_hi");
      expect(honest.p1.orderedLeaves[i]).to.equal(0x1006n);
      expect(swapped.p1.orderedLeaves[i]).to.equal(0x1007n);
      expect(j).to.equal(i + 1);
    });

    it("detection is STRUCTURAL, not value comparison — the descriptor carries the order", () => {
      const honest = renderDescriptor(REF.referenceBindDescriptor());
      for (const mutant of [
        honest.replace("SUBTREE:N1,N2,N3,N4,N5", "SUBTREE:N2,N1,N3,N4,N5"),
        honest.replace(
          "FIELD:B08,B09#1,B12#1,B09#2,B12#2",
          "FIELD:B08,B12#1,B09#1,B09#2,B12#2"
        ),
        honest.replace("B16#1,B17,B18", "B16#1,B18,B17"),
      ])
        expect(mutant, "the structural mutant must be visible").to.not.equal(
          honest
        );
    });
  });

  // ── T-13 ───────────────────────────────────────────────────────────────────
  describe("T-13 — N-08: the B07-VISIBLE half of the padding rule", () => {
    it("T-13.a/b/c/d — the padding constants sit at their FIXED positions", () => {
      for (const nOut of [0, 1, 2]) {
        const r = mustBind(mkInput(2, nOut, 1), `padding n_out_pos=${nOut}`);
        for (let o = 0; o < 2; o += 1) {
          const b09 = r.p1.orderedLeaves[leafIndex(`B09#${o + 1}`)];
          const b12 = r.p1.orderedLeaves[leafIndex(`B12#${o + 1}`)];
          if (o >= nOut) {
            expect(b09, `C_PAD at inactive B09 slot ${o + 1}`).to.equal(
              PINNED_C_PAD
            );
            expect(b12, `literal zero at inactive B12 slot ${o + 1}`).to.equal(
              0n
            );
          } else {
            expect(b09).to.not.equal(PINNED_C_PAD);
          }
        }
      }
      const r1 = mustBind(mkInput(1, 2, 1), "PAD_NULLIFIER placement");
      expect(r1.p1.orderedLeaves[leafIndex("B07#2")]).to.equal(
        PINNED_PAD_NULLIFIER
      );
      const r0 = mustBind(mkInput(2, 2, 0), "inactive leg");
      expect(r0.p1.orderedLeaves[leafIndex("B13a#1")]).to.equal(0n);
      expect(REF.REFERENCE_D_V1.includes(0n), "0 is NOT in D_V1").to.equal(
        false
      );
    });

    it("T-13.e — the inactive suffix shape holds; interleaving is refused", () => {
      mustRefuse(
        mkInput(1, 1, 1, {
          inputs: [
            { b05a: 0x2001n, b05b: 0x2002n, b07: PINNED_PAD_NULLIFIER },
            { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
          ],
        }),
        "PAD_NULLIFIER_AS_ACTIVE",
        "padding interleaved into the prefix"
      );
      mustRefuse(
        mkInput(1, 1, 1, {
          inputs: [
            { b05a: 0x2001n, b05b: 0x2002n, b07: 0x2003n },
            { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
          ],
        }),
        "NON_CANONICAL_SLOT_SHAPE",
        "an active slot after a padded slot"
      );
    });

    it("T-13.f — PAD_NULLIFIER inside the active prefix is refused for its OWN cause", () => {
      mustRefuse(
        mkInput(2, 2, 1, {
          inputs: [
            { b05a: 0x2001n, b05b: 0x2002n, b07: PINNED_PAD_NULLIFIER },
            { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
          ],
        }),
        "PAD_NULLIFIER_AS_ACTIVE",
        "PAD_NULLIFIER as an active nullifier"
      );
    });

    it("T-13.g — C_PAD promoted into the positive prefix is refused", () => {
      mustRefuse(
        mkInput(2, 2, 1, {
          outputs: [
            { b09: PINNED_C_PAD, b12: 0x3002n },
            { b09: 0x3003n, b12: 0x3004n },
          ],
        }),
        "NON_CANONICAL_SLOT_SHAPE",
        "C_PAD in the positive prefix"
      );
      mustRefuse(
        mkInput(1, 1, 1, {
          outputs: [
            { b09: 0x3001n, b12: 0x3002n },
            { b09: PINNED_C_PAD, b12: 0x7n },
          ],
        }),
        "NON_CANONICAL_SLOT_SHAPE",
        "inactive B12 not the literal zero"
      );
    });

    it("T-13.h — BIND slot participation is INDEPENDENT of the insertion count", () => {
      const descriptors = [0, 1, 2].map((nOut) =>
        renderDescriptor(
          mustBind(mkInput(2, nOut, 1), `n_out=${nOut}`).p1.descriptor
        )
      );
      expect(new Set(descriptors).size, "the shape must not move").to.equal(1);
      for (const nOut of [0, 1, 2]) {
        const r = mustBind(mkInput(2, nOut, 1), `slots at n_out=${nOut}`);
        expect(r.p1.orderedLeaves.length).to.equal(PINNED_PHYSICAL);
      }
      // The BIND slot count is invariantly N_OUT in every case.
      expect(REF.REFERENCE_N_OUT, "the BIND slot count is invariant").to.equal(
        2
      );
      expect(AUTHORITY_N_OUT, "and P2 reads the same authority").to.equal(2);
      // "g0 == 0 => padding" is unimplementable: no producer exposes or accepts an
      // insertion count, and the shape does not branch on any count.
      expect(Object.keys(REF).some((k) => /insert/i.test(k))).to.equal(false);
      expect(Object.keys(PROD).some((k) => /insert/i.test(k))).to.equal(false);
    });

    it("T-13.i — the two padding axes are recorded as DISTINCT", () => {
      expect(PINNED_C_PAD).to.not.equal(PINNED_PAD_NULLIFIER);
      expect(REF.REFERENCE_C_PAD).to.equal(PINNED_C_PAD);
      expect(REF.REFERENCE_PAD_NULLIFIER).to.equal(PINNED_PAD_NULLIFIER);
      expect(PROD.PSR1_V1_C_PAD).to.equal(PINNED_C_PAD);
      expect(PROD.PSR1_V1_PAD_NULLIFIER).to.equal(PINNED_PAD_NULLIFIER);
    });

    it("NO B07 producer claims to inspect a COMMIT preimage, a knot or an insertion", () => {
      for (const [label, mod] of [
        ["P1", REF],
        ["P2", PROD],
      ] as const) {
        const names = Object.keys(mod);
        for (const bad of [
          "SLOT_PADDING_CONSTANT_IN_COMMITMENT_PREIMAGE",
          "commitPreimage",
          "knot",
          "schedule",
          "insert",
          "mutate",
        ])
          expect(
            names.some((n) => n.toLowerCase().includes(bad.toLowerCase())),
            `${label} exposes a ${bad} surface`
          ).to.equal(false);
      }
    });
  });

  // ── T-14 ───────────────────────────────────────────────────────────────────
  describe("T-14 — V20 / N-10 / N-11: the P2 comparator", () => {
    const cmp = (slots: bigint[], n: number) => ({
      p1: fromReference(REF.referenceP2(slots, n)),
      p2: fromProduction(() =>
        PROD.psr1V1NullifierPrefixStrictlyAscending(slots, n)
      ),
    });

    it("n_in_active = 2 performs EXACTLY ONE comparison and is never vacuous", () => {
      const r = cmp([0x2003n, 0x2006n], 2);
      expect(r.p1.ok && r.p2.ok).to.equal(true);
      expect((r.p1 as any).value).to.deep.equal((r.p2 as any).value);
      expect((r.p1 as any).value.comparisons).to.equal(1);
      expect((r.p1 as any).value.vacuous).to.equal(false);
    });

    it("n_in_active in {0,1} is VACUOUSLY TRUE, padding present and exempt", () => {
      const cases: Array<[bigint[], number]> = [
        [[0x2003n, PINNED_PAD_NULLIFIER], 1],
        [[PINNED_PAD_NULLIFIER, PINNED_PAD_NULLIFIER], 0],
      ];
      for (const [slots, n] of cases) {
        const r = cmp(slots, n);
        expect(r.p1.ok && r.p2.ok).to.equal(true);
        expect((r.p1 as any).value.vacuous).to.equal(true);
        expect((r.p1 as any).value.comparisons).to.equal(0);
        expect((r.p1 as any).value).to.deep.equal((r.p2 as any).value);
      }
    });

    it("N-10 equality and N-11 descent are BOTH refused (STRICT, not non-strict)", () => {
      for (const slots of [
        [0x2003n, 0x2003n],
        [0x2006n, 0x2003n],
      ]) {
        const r = cmp(slots, 2);
        expect((r.p1 as any).cause).to.equal(
          "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
        );
        expect((r.p2 as any).cause).to.equal(
          "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
        );
      }
    });

    it("the BE-vs-LE DISCRIMINATOR — a pair an LE comparator would pass is REFUSED", () => {
      // 0x0100 and 0x0001. Under the frozen big-endian order 0x0100 > 0x0001, so
      // the pair is UNSORTED and must be refused. A little-endian byte comparator
      // reads the trailing bytes first and calls it sorted — which is exactly the
      // comparator an implementer writes by accident.
      const a = 0x0100n;
      const b = 0x0001n;
      expect(a > b, "big-endian integer order").to.equal(true);
      const leA = Buffer.from(hex(a), "hex").reverse();
      const leB = Buffer.from(hex(b), "hex").reverse();
      expect(
        Buffer.compare(leA, leB) < 0,
        "the little-endian reading must disagree, or the probe is vacuous"
      ).to.equal(true);
      const r = cmp([a, b], 2);
      expect((r.p1 as any).cause).to.equal(
        "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
      );
      expect((r.p2 as any).cause).to.equal(
        "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
      );
    });

    it("big-endian lexicographic IS integer order on [0, r)", () => {
      const pairs: Array<[bigint, bigint]> = [
        [0n, 1n],
        [0x0001n, 0x0100n],
        [0xffn, 0x100n],
        [(1n << 200n) - 1n, 1n << 200n],
      ];
      for (const [x, y] of pairs) {
        const bx = Buffer.from(hex(x), "hex");
        const by = Buffer.from(hex(y), "hex");
        expect(x < y).to.equal(Buffer.compare(bx, by) < 0);
      }
    });

    it("PAD_NULLIFIER as an ACTIVE nullifier is refused", () => {
      const r = cmp([PINNED_PAD_NULLIFIER, 0x2006n], 2);
      expect((r.p1 as any).cause).to.equal("PAD_NULLIFIER_AS_ACTIVE");
      expect((r.p2 as any).cause).to.equal("PAD_NULLIFIER_AS_ACTIVE");
    });

    it("a SHORT slot vector is refused, never silently vacuous", () => {
      const r = cmp([0x2003n], 2);
      expect((r.p1 as any).cause).to.equal("NON_CANONICAL_SLOT_SHAPE");
      expect((r.p2 as any).cause).to.equal("NON_CANONICAL_SLOT_SHAPE");
    });

    it("canonicality covers the WHOLE slot vector, active and padded alike", () => {
      for (const slots of [
        [P, PINNED_PAD_NULLIFIER],
        [0x2003n, P],
      ]) {
        const r = cmp(slots, 1);
        expect((r.p1 as any).cause, "P1").to.equal("NON_CANONICAL_FR");
        expect((r.p2 as any).cause, "P2").to.equal("NON_CANONICAL_FR");
      }
    });
  });

  // ── T-15 ───────────────────────────────────────────────────────────────────
  describe("T-15 — 27 physical Fr must not regress to 26", () => {
    it("26 logical, 27 physical, 27 = 26 + w_B11, and B20 contributes TWO", () => {
      expect(REF.REFERENCE_BIND_LOGICAL_FIELD_COUNT).to.equal(PINNED_LOGICAL);
      expect(REF.REFERENCE_BIND_PHYSICAL_FR_COUNT).to.equal(PINNED_PHYSICAL);
      expect(PROD.PSR1_V1_BIND_LOGICAL_FIELD_COUNT).to.equal(PINNED_LOGICAL);
      expect(PROD.PSR1_V1_BIND_PHYSICAL_FR_COUNT).to.equal(PINNED_PHYSICAL);
      expect(PINNED_PHYSICAL).to.equal(PINNED_LOGICAL + PINNED_W_B11);
      expect(REF.REFERENCE_W_B11).to.equal(1);
      expect(PROD.PSR1_V1_W_B11).to.equal(1);
      expect(REF.REFERENCE_LOGICAL_FIELD_MAP.B20.length).to.equal(2);
      expect(4 + 7 + 5 + 4 + 7).to.equal(PINNED_PHYSICAL);
    });

    it("COLLAPSING (w_lo, w_hi) TO ONE Fr would make the count 26 — the regression", () => {
      // A 26-Fr CONTEXT node computes and looks correct, so only the counts catch it.
      const collapsed = PINNED_TOPOLOGY.map((n) =>
        n.node === "N4" ? { ...n, children: ["B11", "B20", "B21"] } : n
      );
      const physical = collapsed
        .filter((n) => n.kind === "FIELD")
        .flatMap((n) => n.children).length;
      expect(physical, "the collapsed shape would be 26").to.equal(26);
      expect(
        physical,
        "and 26 IS NOT the physical width — this is the regression"
      ).to.not.equal(PINNED_PHYSICAL);
      const n4 = collapsed.find((n) => n.node === "N4")!;
      expect(n4.children.length + 1, "its arity would drop to 4").to.equal(4);
    });
  });

  // ── T-16 ───────────────────────────────────────────────────────────────────
  describe("T-16 — shape invariance under the active counts", () => {
    it("the structural descriptor is IDENTICAL for (0,0,0) and (2,2,1)", () => {
      const zero = mustBind(mkInput(0, 0, 0), "(0,0,0)");
      const full = mustBind(mkInput(2, 2, 1), "(2,2,1)");
      expect(renderDescriptor(zero.p1.descriptor)).to.equal(
        renderDescriptor(full.p1.descriptor)
      );
      expect(renderDescriptor(zero.p2.descriptor)).to.equal(
        renderDescriptor(full.p2.descriptor)
      );
      expect(zero.p1.orderedLeaves.length).to.equal(PINNED_PHYSICAL);
      expect(full.p1.orderedLeaves.length).to.equal(PINNED_PHYSICAL);
    });

    it("but the ROOTS differ — the counts are LEAVES, not shape selectors", () => {
      const zero = mustBind(mkInput(0, 0, 0), "(0,0,0)");
      const full = mustBind(mkInput(2, 2, 1), "(2,2,1)");
      expect(zero.p1.bind).to.not.equal(full.p1.bind);
      expect(zero.p1.orderedLeaves[leafIndex("B06")]).to.equal(0n);
      expect(full.p1.orderedLeaves[leafIndex("B06")]).to.equal(2n);
      expect(full.p1.orderedLeaves[leafIndex("B08")]).to.equal(2n);
      expect(full.p1.orderedLeaves[leafIndex("B14")]).to.equal(1n);
    });
  });

  // ── T-17 ───────────────────────────────────────────────────────────────────
  describe("T-17 — canonicality at every one of the 27 leaves", () => {
    it("a leaf equal to r or r + 1 is REJECTED, never reduced", () => {
      const subjects: Array<[string, (v: bigint) => any]> = [
        ["b03", (v) => mkInput(2, 2, 1, { b03: v })],
        ["b11", (v) => mkInput(2, 2, 1, { b11: v })],
        ["wHi", (v) => mkInput(2, 2, 1, { wHi: v })],
        ["b17", (v) => mkInput(2, 2, 1, { b17: v })],
        ["b18", (v) => mkInput(2, 2, 1, { b18: v })],
        ["b21", (v) => mkInput(2, 2, 1, { b21: v })],
      ];
      for (const [label, build] of subjects)
        for (const bad of [P, P + 1n])
          mustRefuse(build(bad), "NON_CANONICAL_FR", `${label} = ${bad}`);
    });

    it("silent modular reduction would give one element two encodings — it does not happen", () => {
      const honest = mustBind(mkInput(2, 2, 1, { b03: 5n }), "canonical 5");
      const reduced = bothBind(mkInput(2, 2, 1, { b03: P + 5n }), "r + 5");
      expect(reduced.ok, "P + 5 must be REFUSED, not reduced to 5").to.equal(
        false
      );
      expect(honest.p1.bind).to.be.a("bigint");
    });
  });

  // ── T-21 ───────────────────────────────────────────────────────────────────
  describe("T-21 — calculator-candidate and UNSPECIFIED-value guards", () => {
    it("the CLOSED rows are asserted: inactive B12 = 0 and inactive B13a = 0", () => {
      const r = mustBind(mkInput(2, 0, 0), "closed rows");
      expect(r.p1.orderedLeaves[leafIndex("B12#1")]).to.equal(0n);
      expect(r.p1.orderedLeaves[leafIndex("B12#2")]).to.equal(0n);
      expect(r.p1.orderedLeaves[leafIndex("B13a#1")]).to.equal(0n);
    });

    /**
     * PART A — executable pass-through liveness for the generic BIND calculator.
     *
     * CLASS: CANDIDATE_SELECTION_FOR_CALCULATOR_CONFORMANCE.
     *
     * AUTHORITY. The inactive values of B05a, B05b, B13b, B13c and B16 are NOT
     * open. Residual closure RC-03 (§7.3, with reservations R-1/R-2/R-3 at §7.4)
     * fixes every one of them at the literal ZERO, and RC-03 remains operative and
     * unrepealed for COMPOSED-RELATION protocol acceptance. Earlier B07 text that
     * called these rows "UNSPECIFIED" or "still open" rested on a dependency
     * inventory that omitted that closure; it is superseded and is not repeated.
     *
     * WHAT THIS FAMILY DOES AND DOES NOT PROVE. Three layers stay distinct:
     *   GENERIC CALCULATOR   deterministically constructs a BIND CANDIDATE from
     *                        the inputs it is handed. That is all it does.
     *   COMPOSED RELATION    a nonzero value at any inactive RC-03 position is
     *                        UNSAT. The relation, not this helper, decides it.
     *   PROTOCOL ACCEPTANCE  a valid proof for the composed relation, a
     *                        reconstructed BIND and the applicable runtime/state
     *                        checks. Helper acceptance is NOT protocol acceptance.
     * So the vectors below are CALCULATOR-CANDIDATE vectors. None of them is a
     * relation SAT witness, and none asserts that a nonzero inactive value is
     * admissible. Relation-level UNSAT coverage is separate and belongs to B09.
     *
     * WHY THE EXPECTATIONS ARE NOT INVERTED. Under the accepted candidate helper
     * contract the calculator stays a faithful encoder: it is not made to reject a
     * nonzero inactive value merely because the composed relation makes it UNSAT.
     * A1-A4 therefore remain exactly as they were, and they keep their purpose --
     * catching a producer that silently rewrites or ignores a supplied value.
     *
     * Two unequal canonical Fr per subject, neither 0, 13 nor 14. For each:
     *   A1 accepted by the calculator   A2 unchanged at the EXACT frozen position
     *   A3 changing IT ALONE moves its intermediate node AND N6
     *   A4 not rewritten to any padding/default literal
     *
     * A2 and A3 are BOTH required: A2 alone cannot see a producer that copies the
     * input into the descriptor while folding a constant, and A3 alone cannot see
     * one that moves the value to a different position.
     *
     * A4 reads as a no-silent-rewrite check FOR THESE DELIBERATELY NONZERO
     * SENTINELS. "not 0" here is never a claim that the protocol permits a nonzero
     * inactive value: the protocol requires ZERO, and the relation enforces it.
     */
    describe("part A — CALCULATOR-CANDIDATE pass-through at inactive positions, proven by execution", () => {
      const SUBJECTS: ReadonlyArray<{
        symbol: string;
        node: string;
        build: (v: bigint) => any;
      }> = [
        {
          symbol: "B05a#2",
          node: "N2",
          build: (v) =>
            mkInput(1, 1, 1, {
              inputs: [
                { b05a: 0x2001n, b05b: 0x2002n, b07: 0x2003n },
                { b05a: v, b05b: 0x2005n, b07: PINNED_PAD_NULLIFIER },
              ],
            }),
        },
        {
          symbol: "B05b#2",
          node: "N2",
          build: (v) =>
            mkInput(1, 1, 1, {
              inputs: [
                { b05a: 0x2001n, b05b: 0x2002n, b07: 0x2003n },
                { b05a: 0x2004n, b05b: v, b07: PINNED_PAD_NULLIFIER },
              ],
            }),
        },
        {
          symbol: "B13b#1",
          node: "N5",
          build: (v) =>
            mkInput(2, 2, 0, {
              legs: [{ b13a: 0n, b13b: v, b13c: 0x4002n, b16: 0x4003n }],
            }),
        },
        {
          symbol: "B13c#1",
          node: "N5",
          build: (v) =>
            mkInput(2, 2, 0, {
              legs: [{ b13a: 0n, b13b: 0x4001n, b13c: v, b16: 0x4003n }],
            }),
        },
        {
          symbol: "B16#1",
          node: "N5",
          build: (v) =>
            mkInput(2, 2, 0, {
              legs: [{ b13a: 0n, b13b: 0x4001n, b13c: 0x4002n, b16: v }],
            }),
        },
      ];

      const VALUE_A = 0x7a11n;
      const VALUE_B = 0x7b22n;
      const FORBIDDEN_SUBSTITUTES = [0n, PINNED_C_PAD, PINNED_PAD_NULLIFIER];

      for (const s of SUBJECTS) {
        it(`${s.symbol} — two unequal canonical Fr pass through unchanged and LIVE`, () => {
          expect(VALUE_A).to.not.equal(VALUE_B);
          for (const v of [VALUE_A, VALUE_B])
            expect(FORBIDDEN_SUBSTITUTES).to.not.include(v);

          const idx = leafIndex(s.symbol);
          const runs = [VALUE_A, VALUE_B].map((v) => ({
            v,
            r: mustBind(s.build(v), `${s.symbol} = ${v}`), // A1 accepted
          }));

          for (const { v, r } of runs) {
            // A2 — unchanged at the EXACT frozen child position, both producers.
            expect(r.p1.orderedLeaves[idx], `${s.symbol} A2 P1`).to.equal(v);
            expect(r.p2.orderedLeaves[idx], `${s.symbol} A2 P2`).to.equal(v);
            // A4 — not rewritten to any selected literal.
            for (const lit of FORBIDDEN_SUBSTITUTES)
              expect(
                r.p1.orderedLeaves[idx],
                `${s.symbol} was rewritten to ${lit}`
              ).to.not.equal(lit);
          }

          // A3 — changing IT ALONE moves its intermediate node and the root.
          const [a, b] = runs;
          expect(
            a.r.p1.nodes[s.node],
            `${s.symbol} A3: ${s.node} must move`
          ).to.not.equal(b.r.p1.nodes[s.node]);
          expect(a.r.p1.bind, `${s.symbol} A3: N6 must move`).to.not.equal(
            b.r.p1.bind
          );
          expect(a.r.p2[s.node.toLowerCase()]).to.not.equal(
            b.r.p2[s.node.toLowerCase()]
          );
          // And NOTHING ELSE moved — the change really was confined.
          const other = s.node === "N2" ? "N5" : "N2";
          expect(
            a.r.p1.nodes[other],
            `${s.symbol}: ${other} must NOT move`
          ).to.equal(b.r.p1.nodes[other]);
        });
      }

      it("no producer substitutes a frozen literal for ANY part A candidate subject", () => {
        for (const s of SUBJECTS) {
          const a = mustBind(s.build(VALUE_A), `${s.symbol} A`);
          const b = mustBind(s.build(VALUE_B), `${s.symbol} B`);
          expect(a.p1.bind).to.not.equal(b.p1.bind);
        }
      });
    });

    describe("part B — B17 material stays opaque", () => {
      it("a caller-supplied canonical Fr vector, typed call shape only", () => {
        for (const len of [1, 2, 3, 4, 6, 7]) {
          const m = Array.from({ length: len }, (_, i) => BigInt(0xa00 + i));
          const a = fromReference(REF.referenceB17(m));
          expect(a.ok, `len ${len}`).to.equal(true);
          expect(hex((a as any).value)).to.equal(
            hex((fromProduction(() => PROD.psr1V1B17(m)) as any).value)
          );
        }
      });

      it("changing the material changes B17, at every legal length", () => {
        for (const len of [1, 2, 3, 4, 6, 7]) {
          const m = Array.from({ length: len }, (_, i) => BigInt(0xa00 + i));
          const m2 = [...m];
          m2[len - 1] = m2[len - 1] + 1n;
          expect(
            (fromReference(REF.referenceB17(m)) as any).value,
            `len ${len} must be material-sensitive`
          ).to.not.equal((fromReference(REF.referenceB17(m2)) as any).value);
        }
      });

      it("NO measured-effect schema is inferred — no producer names one", () => {
        for (const [label, mod] of [
          ["P1", REF],
          ["P2", PROD],
        ] as const)
          for (const bad of ["measuredEffect", "effectSchema", "effectField"])
            expect(
              Object.keys(mod).some((n) =>
                n.toLowerCase().includes(bad.toLowerCase())
              ),
              `${label} names a ${bad}`
            ).to.equal(false);
      });
    });

    describe("part C — no forbidden downstream helper or API is added", () => {
      it("C1 — the export surface is PINNED against an INDEPENDENTLY stated list", () => {
        // The expected sets are literals at the top of this file, not `Object.keys`
        // of the thing under test. A silent addition — the failure mode this guard
        // exists for — changes the left side only, so the comparison goes red.
        expect(
          Object.keys(REF).sort(),
          "P1's export surface drifted from the authorized set"
        ).to.deep.equal([...PINNED_P1_EXPORTS].sort());
        expect(
          Object.keys(PROD).sort(),
          "P2's export surface drifted from the authorized set"
        ).to.deep.equal([...PINNED_P2_EXPORTS].sort());
      });

      it("C1 is NON-VACUOUS — an injected or removed export makes the census red", () => {
        const withInjection = [
          ...PINNED_P1_EXPORTS,
          "b03NativeObjectToFr",
        ].sort();
        expect(
          withInjection,
          "the census must not accept an unexpected export"
        ).to.not.deep.equal([...PINNED_P1_EXPORTS].sort());

        const withRemoval = PINNED_P1_EXPORTS.filter(
          (n) => n !== "referenceEvaluateBind"
        ).sort();
        expect(
          withRemoval,
          "and a removal must be caught too"
        ).to.not.deep.equal([...PINNED_P1_EXPORTS].sort());
      });

      it("C1 pins the PUBLIC surface only — private helpers are deliberately unlisted", () => {
        for (const internal of [
          "fold",
          "guardedFold",
          "admitSlotShape",
          "describeNode",
        ]) {
          expect(
            PINNED_P1_EXPORTS,
            `${internal} must not be pinned`
          ).to.not.include(internal);
          expect(
            PINNED_P2_EXPORTS,
            `${internal} must not be pinned`
          ).to.not.include(internal);
        }
      });

      it("C2 — NO export takes a NATIVE OBJECT for B03/B04/B11/B16/B18/B20 and returns an Fr", () => {
        const natives: any[] = [
          Buffer.alloc(32),
          new Uint8Array(32),
          "0x01",
          { toBytes: () => Buffer.alloc(32) },
          123,
          [1, 2, 3],
        ];
        for (const [label, mod] of [
          ["P1", REF],
          ["P2", PROD],
        ] as const) {
          for (const name of Object.keys(mod)) {
            const fn = (mod as any)[name];
            if (typeof fn !== "function") continue;
            for (const native of natives) {
              let out: any;
              try {
                out = fn(native);
              } catch {
                continue; // refusing is the correct behaviour
              }
              expect(
                typeof out,
                `${label}.${name} reduced a native object to an Fr`
              ).to.not.equal("bigint");
              if (out && typeof out === "object" && "ok" in out)
                expect(
                  out.ok === true && typeof out.value === "bigint",
                  `${label}.${name} reduced a native object to an Fr`
                ).to.equal(false);
            }
          }
        }
      });

      it("C3 — NO export evaluates a predicate over (w_lo, w_hi)", () => {
        // BEHAVIOURAL PROOF. If any window predicate existed, w_lo > w_hi would be
        // refused. It is ACCEPTED — and the swap changes the root, so the pair is
        // positional, not ordered.
        const ascending = mustBind(
          mkInput(2, 2, 1, { wLo: 0x10n, wHi: 0x20n }),
          "w_lo < w_hi"
        );
        const descending = mustBind(
          mkInput(2, 2, 1, { wLo: 0x20n, wHi: 0x10n }),
          "w_lo > w_hi"
        );
        const equal = mustBind(
          mkInput(2, 2, 1, { wLo: 0x10n, wHi: 0x10n }),
          "w_lo == w_hi"
        );
        expect(descending.p1.bind).to.not.equal(ascending.p1.bind);
        expect(equal.p1.bind).to.be.a("bigint");
        for (const [label, mod] of [
          ["P1", REF],
          ["P2", PROD],
        ] as const)
          for (const bad of ["window", "evaluationSlot", "b20Predicate"])
            expect(
              Object.keys(mod).some((n) =>
                n.toLowerCase().includes(bad.toLowerCase())
              ),
              `${label} exposes a ${bad} surface`
            ).to.equal(false);
      });

      it("C4 — NO export computes, names or returns a TID digest", () => {
        for (const [label, mod] of [
          ["P1", REF],
          ["P2", PROD],
        ] as const)
          expect(
            Object.keys(mod).some((n) => /tid/i.test(n)),
            `${label} exposes a TID surface`
          ).to.equal(false);
      });

      it("C5 — the guards are NON-VACUOUS (an injected prohibited signature fails them)", () => {
        const injected = {
          b03ToFr: (bytes: Buffer) => BigInt("0x" + bytes.toString("hex")),
          tidDigest: () => 1n,
          b20WindowPredicate: (lo: bigint, hi: bigint) => lo <= hi,
        };
        expect(
          typeof injected.b03ToFr(Buffer.alloc(32)),
          "the C2 probe must catch this"
        ).to.equal("bigint");
        expect(Object.keys(injected).some((n) => /tid/i.test(n))).to.equal(
          true
        );
        expect(Object.keys(injected).some((n) => /window/i.test(n))).to.equal(
          true
        );
      });

      it("a GENERIC internal helper is NOT rejected for a naming coincidence", () => {
        // Deliberate narrowness: what is pinned is prohibited BEHAVIOUR and the
        // exported surface, never a word list. Both producers legitimately expose
        // u64/u128 embeddings and a hex renderer, and those must stay legal.
        expect(typeof REF.referenceFrFromU64).to.equal("function");
        expect(typeof REF.referenceFrFromU128).to.equal("function");
        expect(REF.referenceFrFromU64(5n)).to.equal(5n);
        expect(REF.referenceBindHex(5n)).to.equal(hex(5n));
      });
    });

    it("part D — the annotation is METADATA and is never read back as an expectation", () => {
      const built = buildCorpusFromP1();
      const zeroRow: any = built.v13Rows.find(
        (r: any) => r.profile === "0,0,0"
      );
      expect(zeroRow.calculatorCandidateFields["B05a#2"]).to.equal(
        "CALCULATOR_ONLY_NONZERO_INACTIVE_CANDIDATE"
      );
      expect(built.v14Rows[0].materialContent).to.equal(
        "MATERIAL_CONTENT_NOT_FROZEN"
      );
      // The annotations record a CALCULATOR-CANDIDATE input, never a protocol
      // permission. Part A above is what proves the pass-through, by execution,
      // and it never reads these strings.
      expect(zeroRow.leaves.length).to.equal(PINNED_PHYSICAL);
    });
  });

  // ── T-20 ───────────────────────────────────────────────────────────────────
  describe("T-20 — isolation and layering", () => {
    it("lib/psr1/bind.ts carries no tests/ path and no fixture path", () => {
      const src = fs.readFileSync(
        path.join(REPO_ROOT, "lib", "psr1", "bind.ts"),
        "utf8"
      );
      const stripped = src
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/(^|[^:])\/\/.*$/gm, "$1");
      for (const forbidden of [
        "tests/reference",
        "tests/fixtures",
        "relation_bind.json",
      ])
        expect(stripped, `production carries ${forbidden}`).to.not.include(
          forbidden
        );
    });

    // B07 banned ./bind from every other lib/psr1 module because, at B07, every
    // other module was Layer A or B. B10 added three higher consumers (PW-02,
    // the B10 PW-01/PW-02 adjudication record): F-01 constructs the BIND statement,
    // F-14 re-authenticates it, and F-04 validates only the B01/B02 version
    // identities. B13 adds the fourth reviewed consumer
    // (the B13 client-conformance implementation contract V2
    // §6.2, §7.2): transition_intent.ts recomputes the program-side statement from
    // instruction arguments and account reads (B12 N-03), with exactly ten symbols.
    // The direct importer set is now this CLOSED table, pinned per consumer to its
    // exact current symbols: any other importer, any added symbol and any stale
    // entry fails. The B07 Layer A/B modules still may not reach BIND, directly or
    // transitively; with bind.ts's own imports pinned to Layer A below, that also
    // keeps BIND out of every import cycle.
    const BIND_CONSUMERS: ReadonlyMap<string, readonly string[]> = new Map([
      [
        "artifact_manifest.ts",
        [
          "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
          "PSR1_V1_B02_RELATION_ENCODING_VERSION",
        ],
      ],
      [
        "submission_core.ts",
        [
          "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
          "PSR1_V1_B02_RELATION_ENCODING_VERSION",
          "PSR1_V1_B12_INACTIVE_VALUE",
          "PSR1_V1_BIND_PHYSICAL_FR_COUNT",
          "PSR1_V1_BIND_PHYSICAL_LEAF_ORDER",
          "PSR1_V1_C_PAD",
          "PSR1_V1_N_IN",
          "Psr1V1BindInput",
          "psr1V1B12",
          "psr1V1Bind",
        ],
      ],
      [
        "transition_intent.ts",
        [
          "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
          "PSR1_V1_B02_RELATION_ENCODING_VERSION",
          "PSR1_V1_B12_INACTIVE_VALUE",
          "PSR1_V1_C_PAD",
          "PSR1_V1_PAD_NULLIFIER",
          "Psr1V1BindInput",
          "psr1V1B12",
          "psr1V1B17",
          "psr1V1B18",
          "psr1V1Bind",
        ],
      ],
      [
        "witness.ts",
        [
          "PSR1_V1_B01_CONTRACT_ENCODING_VERSION",
          "PSR1_V1_B02_RELATION_ENCODING_VERSION",
          "PSR1_V1_B12_INACTIVE_VALUE",
          "PSR1_V1_BIND_PHYSICAL_FR_COUNT",
          "PSR1_V1_BIND_PHYSICAL_LEAF_ORDER",
          "PSR1_V1_C_PAD",
          "PSR1_V1_N_IN",
          "PSR1_V1_PAD_NULLIFIER",
          "Psr1V1BindInput",
          "psr1V1B12",
          "psr1V1Bind",
        ],
      ],
    ]);

    // lib/psr1 at ba0625ef, which introduced T-20: every module but bind.ts.
    const B07_LAYER_A_B = [
      "constants.ts",
      "empty_table.ts",
      "fr.ts",
      "hfold.ts",
      "leaf.ts",
      "output_class.ts",
      "schedule.ts",
      "tree.ts",
      "validity.ts",
    ];

    /** One module reference, as the TypeScript AST reads it. */
    interface ModuleRef {
      /** The literal's DECODED text; null when the specifier is not a literal. */
      readonly specifier: string | null;
      /** The ORIGINAL exported names it takes; "*" is the whole module. */
      readonly symbols: readonly string[];
    }
    interface ModuleScan {
      /** False when the source has a syntax error; the guards then fail closed. */
      readonly parses: boolean;
      readonly refs: readonly ModuleRef[];
    }

    /**
     * Whether `id` only NAMES something (a member, a key, a label, a declared
     * binding or a type) rather than reading the value its text spells.
     * `metadata.require`, `{ require: false }` and `interface M { require: boolean }`
     * name a property; none of them is the loader. Any slot not listed here reads a
     * value, so an unlisted slot fails closed.
     */
    const namesOnly = (id: ts.Identifier): boolean => {
      const p = id.parent;
      return (
        // A member or key of an access, an object literal, a class, an interface
        // or type literal, or an enum; or a declared binding, import or type.
        ((ts.isPropertyAccessExpression(p) ||
          ts.isPropertyAssignment(p) ||
          ts.isPropertyDeclaration(p) ||
          ts.isPropertySignature(p) ||
          ts.isMethodDeclaration(p) ||
          ts.isMethodSignature(p) ||
          ts.isGetAccessorDeclaration(p) ||
          ts.isSetAccessorDeclaration(p) ||
          ts.isEnumMember(p) ||
          ts.isVariableDeclaration(p) ||
          ts.isParameter(p) ||
          ts.isBindingElement(p) ||
          ts.isFunctionDeclaration(p) ||
          ts.isFunctionExpression(p) ||
          ts.isClassDeclaration(p) ||
          ts.isClassExpression(p) ||
          ts.isImportClause(p) ||
          ts.isNamespaceImport(p) ||
          ts.isImportSpecifier(p) ||
          ts.isImportEqualsDeclaration(p) ||
          ts.isInterfaceDeclaration(p) ||
          ts.isTypeAliasDeclaration(p) ||
          ts.isTypeParameterDeclaration(p)) &&
          p.name === id) ||
        ((ts.isBindingElement(p) || ts.isImportSpecifier(p)) &&
          p.propertyName === id) ||
        (ts.isQualifiedName(p) && p.right === id) ||
        (ts.isTypeReferenceNode(p) && p.typeName === id) ||
        (ts.isTypeQueryNode(p) && p.exprName === id) ||
        ((ts.isLabeledStatement(p) || ts.isBreakOrContinueStatement(p)) &&
          p.label === id)
      );
    };

    /** A member access, by dot or by bracket. */
    type MemberAccess =
      | ts.PropertyAccessExpression
      | ts.ElementAccessExpression;
    const isMemberAccess = (node: ts.Node): node is MemberAccess =>
      ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node);

    /**
     * The member an access names when it is spelled statically (`m.x`, `m["x"]`,
     * ``m[`x`]``, `m[0]`), or null when its key is computed. No key is evaluated.
     */
    const memberName = (access: MemberAccess): string | null => {
      if (ts.isPropertyAccessExpression(access)) return access.name.text;
      let key = access.argumentExpression;
      while (ts.isParenthesizedExpression(key)) key = key.expression;
      return ts.isStringLiteral(key) ||
        ts.isNoSubstitutionTemplateLiteral(key) ||
        ts.isNumericLiteral(key)
        ? key.text
        : null;
    };

    /**
     * The outermost expression carrying `node`'s value unchanged, through
     * parentheses, type assertions, `!`, `satisfies` and the last operand of a
     * comma list. Its parent is the slot that value fills.
     */
    const valueOf = (node: ts.Node): ts.Node => {
      let value = node;
      for (;;) {
        const p = value.parent;
        if (
          ts.isParenthesizedExpression(p) ||
          ts.isAsExpression(p) ||
          ts.isTypeAssertionExpression(p) ||
          ts.isNonNullExpression(p) ||
          ts.isSatisfiesExpression(p) ||
          (ts.isBinaryExpression(p) &&
            p.operatorToken.kind === ts.SyntaxKind.CommaToken &&
            p.right === value)
        )
          value = p;
        else return value;
      }
    };

    /** The data fields of a CommonJS module object; every other member reaches its loader. */
    const MODULE_DATA = new Set([
      "exports",
      "filename",
      "id",
      "loaded",
      "path",
      "paths",
    ]);

    /** Whether module object `node` is used only to read one of its data fields. */
    const readsModuleData = (node: ts.Node): boolean => {
      const value = valueOf(node);
      const p = value.parent;
      return (
        isMemberAccess(p) &&
        p.expression === value &&
        MODULE_DATA.has(memberName(p) ?? "")
      );
    };

    /** The CommonJS wrapper's own bindings, which a local declaration can shadow. */
    const COMMONJS_NAMES = new Set(["module", "process", "require"]);

    /**
     * Whether an identifier in `file` names a LOCAL binding of `require`, `module`
     * or `process` rather than the CommonJS one. This is a lexical scope test, not
     * type analysis. Each local declaration of one of those names binds in one
     * scope: a parameter in its function, a `var` in its function's body, a
     * function or class expression's own name in that expression, a catch variable
     * in its clause, and a `let`, `const`, `using`, class or function declaration in
     * its block, case block or loop head. A top-level declaration (it shares or
     * collides with the wrapper's own binding), an ambient or bodiless one, an
     * import, an enum and a namespace bind no scope here, so a name beside them
     * stays the CommonJS one and fails closed.
     */
    const localBindings = (
      file: ts.SourceFile
    ): ((id: ts.Identifier) => boolean) => {
      const scopes = new Map<string, Set<ts.Node>>();
      const bind = (name: ts.BindingName, scope: ts.Node | undefined): void => {
        if (scope === undefined) return;
        if (ts.isIdentifier(name)) {
          if (COMMONJS_NAMES.has(name.text))
            scopes.set(
              name.text,
              (scopes.get(name.text) ?? new Set<ts.Node>()).add(scope)
            );
        } else {
          for (const element of name.elements)
            if (!ts.isOmittedExpression(element)) bind(element.name, scope);
        }
      };
      // The block a declaration statement binds in; none at the top level.
      const blockOf = (statement: ts.Node): ts.Node | undefined => {
        const p = statement.parent;
        if (ts.isBlock(p) || ts.isModuleBlock(p)) return p;
        if (ts.isCaseClause(p) || ts.isDefaultClause(p)) return p.parent;
        return undefined;
      };
      // The function body a `var` binds in; none at the top level.
      const bodyOf = (node: ts.Node): ts.Node | undefined => {
        for (let p = node.parent; !ts.isSourceFile(p); p = p.parent) {
          if (
            ts.isFunctionDeclaration(p) ||
            ts.isFunctionExpression(p) ||
            ts.isArrowFunction(p) ||
            ts.isMethodDeclaration(p) ||
            ts.isConstructorDeclaration(p) ||
            ts.isGetAccessorDeclaration(p) ||
            ts.isSetAccessorDeclaration(p) ||
            ts.isClassStaticBlockDeclaration(p)
          )
            return p.body;
          if (ts.isModuleBlock(p)) return p;
        }
        return undefined;
      };
      const ambient = (node: ts.Declaration): boolean =>
        (ts.getCombinedModifierFlags(node) & ts.ModifierFlags.Ambient) !== 0;
      const visit = (node: ts.Node): void => {
        if (ts.isParameter(node)) bind(node.name, node.parent);
        else if (ts.isVariableDeclaration(node) && !ambient(node)) {
          const list = node.parent;
          if (ts.isCatchClause(list)) bind(node.name, list);
          else if ((list.flags & ts.NodeFlags.BlockScoped) === 0)
            bind(node.name, bodyOf(node));
          else
            bind(
              node.name,
              ts.isVariableStatement(list.parent)
                ? blockOf(list.parent)
                : list.parent
            );
        } else if (
          (ts.isFunctionDeclaration(node) && node.body !== undefined) ||
          (ts.isClassDeclaration(node) && !ambient(node))
        ) {
          if (node.name !== undefined) bind(node.name, blockOf(node));
        } else if (
          (ts.isFunctionExpression(node) || ts.isClassExpression(node)) &&
          node.name !== undefined
        )
          bind(node.name, node);
        ts.forEachChild(node, visit);
      };
      visit(file);
      return (id) => {
        const bound = scopes.get(id.text);
        if (bound === undefined) return false;
        for (let n: ts.Node = id.parent; n !== undefined; n = n.parent)
          if (bound.has(n)) return true;
        return false;
      };
    };

    /**
     * Whether `node` uses the CommonJS loader in a way the scan does not evaluate.
     * Only the two structural loader holders count, judged by AST ROLE and never by
     * text, and only where `local` says no local declaration shadows the name:
     * - the `require` binding, read other than by calling it directly or by
     *   `require.resolve` / `require["resolve"]` (`const load = require`,
     *   `(0, require)(...)`);
     * - a module object, `module` or `process.mainModule`, used for anything but a
     *   data field: `module.require(...)`, `module["require"](...)`, `module[key]`,
     *   `module.parent.require`, or the object itself aliased, passed or
     *   destructured.
     * A property merely NAMED `require`, or a computed member, on any other object
     * (`{ require: false }`, `metadata.require()`, `handler[key]()`) is neither.
     */
    const loaderUse = (
      node: ts.Node,
      local: (id: ts.Identifier) => boolean
    ): boolean => {
      if (!ts.isIdentifier(node) || namesOnly(node) || local(node))
        return false;
      if (node.text === "require")
        return (
          !(
            ts.isCallExpression(node.parent) && node.parent.expression === node
          ) &&
          !(
            isMemberAccess(node.parent) &&
            node.parent.expression === node &&
            memberName(node.parent) === "resolve"
          )
        );
      if (node.text === "module") return !readsModuleData(node);
      if (node.text === "process") {
        const value = valueOf(node);
        const p = value.parent;
        return (
          isMemberAccess(p) &&
          p.expression === value &&
          memberName(p) === "mainModule" &&
          !readsModuleData(p)
        );
      }
      return false;
    };

    const moduleScans = new Map<string, ModuleScan>();

    /**
     * Every module reference in `src`, read from the TypeScript AST and never from
     * its text: import and export declarations, `import x = require(...)`,
     * `import(...)` types, and `require(...)` and dynamic `import(...)` calls. A
     * static specifier is the literal's DECODED text, so an escaped spelling is
     * classified as what it means, and nothing inside a string, template, regular
     * expression or comment is a reference.
     *
     * A named, aliased or type-only binding takes the name the MODULE exports, never
     * the local alias. A default import takes "default"; a namespace import, a star
     * re-export, import-equals, `require` and dynamic `import` take "*"; a bare
     * import takes "(side effect)" and an empty clause "(no binding)". A non-literal
     * specifier, or any other use of a loader holder (see `loaderUse`), is NOT
     * evaluated: it is a reference with a null specifier, and it fails closed.
     * `require.resolve` only locates a path and loads nothing, so it is neither.
     */
    const moduleScan = (src: string): ModuleScan => {
      const known = moduleScans.get(src);
      if (known !== undefined) return known;
      const refs: ModuleRef[] = [];
      const take = (
        specifier: ts.Node | undefined,
        symbols: readonly string[]
      ): void => {
        refs.push({
          specifier:
            specifier !== undefined &&
            (ts.isStringLiteral(specifier) ||
              ts.isNoSubstitutionTemplateLiteral(specifier))
              ? specifier.text
              : null,
          symbols: symbols.length > 0 ? symbols : ["(no binding)"],
        });
      };
      const named = (
        elements: readonly (ts.ImportSpecifier | ts.ExportSpecifier)[]
      ): string[] =>
        elements.map((element) => (element.propertyName ?? element.name).text);
      const file = ts.createSourceFile(
        "module.ts",
        src,
        ts.ScriptTarget.Latest,
        true,
        ts.ScriptKind.TS
      );
      const local = localBindings(file);
      const visit = (node: ts.Node): void => {
        if (ts.isImportDeclaration(node)) {
          const clause = node.importClause;
          const bindings = clause?.namedBindings;
          take(
            node.moduleSpecifier,
            clause === undefined
              ? ["(side effect)"]
              : [
                  ...(clause.name === undefined ? [] : ["default"]),
                  ...(bindings === undefined
                    ? []
                    : ts.isNamespaceImport(bindings)
                    ? ["*"]
                    : named(bindings.elements)),
                ]
          );
        } else if (ts.isExportDeclaration(node)) {
          if (node.moduleSpecifier !== undefined)
            take(
              node.moduleSpecifier,
              node.exportClause === undefined ||
                ts.isNamespaceExport(node.exportClause)
                ? ["*"]
                : named(node.exportClause.elements)
            );
        } else if (ts.isImportEqualsDeclaration(node)) {
          if (ts.isExternalModuleReference(node.moduleReference))
            take(node.moduleReference.expression, ["*"]);
        } else if (ts.isImportTypeNode(node)) {
          // import("m").A.B takes A; a bare import("m") type takes the module.
          const head = (name: ts.EntityName): ts.Identifier =>
            ts.isQualifiedName(name) ? head(name.left) : name;
          take(
            ts.isLiteralTypeNode(node.argument)
              ? node.argument.literal
              : undefined,
            [node.qualifier === undefined ? "*" : head(node.qualifier).text]
          );
        } else if (ts.isCallExpression(node)) {
          // import(...), its import.defer(...) phase form, and require(...).
          const callee = node.expression;
          if (
            callee.kind === ts.SyntaxKind.ImportKeyword ||
            (ts.isMetaProperty(callee) &&
              callee.keywordToken === ts.SyntaxKind.ImportKeyword) ||
            (ts.isIdentifier(callee) &&
              callee.text === "require" &&
              !local(callee))
          )
            take(node.arguments[0], ["*"]);
        } else if (loaderUse(node, local)) {
          take(undefined, ["*"]);
        }
        ts.forEachChild(node, visit);
      };
      visit(file);
      const { diagnostics } = ts.transpileModule(src, {
        reportDiagnostics: true,
        compilerOptions: { target: ts.ScriptTarget.ESNext },
      });
      const scan = { parses: (diagnostics ?? []).length === 0, refs };
      moduleScans.set(src, scan);
      return scan;
    };

    /** The lib/psr1 module a relative specifier written in lib/psr1 names. */
    const localTarget = (specifier: string): string | null => {
      if (!specifier.startsWith(".")) return null;
      const resolved = path.posix
        .join("lib/psr1", specifier)
        .replace(/\.[cm]?[jt]s$/, "");
      const m = /^lib\/psr1\/([^/]+)$/.exec(resolved);
      return m === null ? null : `${m[1]}.ts`;
    };

    // A superset of the B07 predicate, which matched "/bind" and "/bind.ts".
    const isBind = (specifier: string): boolean =>
      localTarget(specifier) === "bind.ts" ||
      /\/bind(?:\.[cm]?[jt]s)?$/.test(specifier);

    /** What `src` takes from ./bind, sorted; empty when it has no BIND edge. */
    const bindSymbols = (src: string): string[] =>
      Array.from(
        new Set(
          moduleScan(src)
            .refs.filter(
              (ref) => ref.specifier !== null && isBind(ref.specifier)
            )
            .flatMap((ref) => ref.symbols)
        )
      ).sort();

    /** Every breach of the consumer table across a `file name -> source` map. */
    const bindEdgeViolations = (
      sources: ReadonlyMap<string, string>
    ): string[] => {
      const violations: string[] = [];
      for (const consumer of BIND_CONSUMERS.keys())
        if (!sources.has(consumer))
          violations.push(
            `${consumer} is a reviewed BIND consumer but is absent`
          );
      for (const [file, src] of sources) {
        // A dependency the AST cannot read is never assumed to miss BIND.
        const scan = moduleScan(src);
        if (!scan.parses) violations.push(`${file} does not parse`);
        if (scan.refs.some((ref) => ref.specifier === null))
          violations.push(`${file} has a non-static module dependency`);
        if (file === "bind.ts") continue;
        const allowed = BIND_CONSUMERS.get(file);
        const taken = bindSymbols(src);
        if (allowed === undefined) {
          if (taken.length > 0) violations.push(`${file} reaches Layer C`);
          continue;
        }
        for (const symbol of taken)
          if (!allowed.includes(symbol))
            violations.push(`${file} takes ${symbol} from ./bind`);
        for (const symbol of allowed)
          if (!taken.includes(symbol))
            violations.push(`${file} no longer takes ${symbol} from ./bind`);
      }
      return violations.sort();
    };

    /**
     * Each B07 Layer A/B module that reaches bind.ts, with its import path. The
     * walk follows the same AST references as the table above; a module on the
     * path whose references the AST cannot read is "(unresolved)" and counts as
     * reaching BIND.
     */
    const layerReachViolations = (
      sources: ReadonlyMap<string, string>
    ): string[] => {
      const pathToBind = (start: string): string | null => {
        const trail = new Map<string, string>([[start, start]]);
        const queue = [start];
        for (let i = 0; i < queue.length; i++) {
          const scan = moduleScan(sources.get(queue[i]) ?? "");
          if (!scan.parses) return `${trail.get(queue[i])} -> (unresolved)`;
          for (const { specifier } of scan.refs) {
            if (specifier === null)
              return `${trail.get(queue[i])} -> (unresolved)`;
            const next = isBind(specifier) ? "bind.ts" : localTarget(specifier);
            if (next === null || trail.has(next)) continue;
            trail.set(next, `${trail.get(queue[i])} -> ${next}`);
            if (next === "bind.ts") return trail.get(next) as string;
            queue.push(next);
          }
        }
        return null;
      };
      const violations: string[] = [];
      for (const file of B07_LAYER_A_B) {
        if (!sources.has(file)) {
          violations.push(`${file} is a B07 Layer A/B module but is absent`);
          continue;
        }
        const reach = pathToBind(file);
        if (reach !== null)
          violations.push(`${file} reaches Layer C: ${reach}`);
      }
      return violations.sort();
    };

    it("BIND is NOT reachable from any Layer A or Layer B module", () => {
      const dir = path.join(REPO_ROOT, "lib", "psr1");
      const sources = new Map<string, string>();
      for (const file of fs.readdirSync(dir))
        if (file.endsWith(".ts"))
          sources.set(file, fs.readFileSync(path.join(dir, file), "utf8"));

      expect(bindEdgeViolations(sources)).to.deep.equal([]);
      expect(layerReachViolations(sources)).to.deep.equal([]);
      expect(
        [...sources]
          .filter(
            ([file, src]) => file !== "bind.ts" && bindSymbols(src).length > 0
          )
          .map(([file]) => file)
          .sort(),
        "the direct BIND importer set is closed"
      ).to.deep.equal([
        "artifact_manifest.ts",
        "submission_core.ts",
        "transition_intent.ts",
        "witness.ts",
      ]);

      // The rule must bite. Each mutant is an in-memory copy of the real tree with
      // one edit; nothing on disk changes.
      const mutant = (
        file: string,
        edit: (src: string) => string
      ): Map<string, string> => {
        const before = sources.get(file);
        expect(before, `${file} exists`).to.be.a("string");
        const after = edit(before as string);
        expect(after, `the ${file} edit is a no-op`).to.not.equal(before);
        return new Map(sources).set(file, after);
      };
      const prepend =
        (line: string) =>
        (src: string): string =>
          `${line}\n${src}`;

      // A fourth importer, from any other module.
      const others = [...sources.keys()].filter(
        (file) => file !== "bind.ts" && !BIND_CONSUMERS.has(file)
      );
      expect(others).to.include.members([
        "attempt_lifecycle.ts",
        "prover.ts",
        "public_inputs.ts",
        "rng.ts",
        ...B07_LAYER_A_B,
      ]);
      for (const file of others)
        expect(
          bindEdgeViolations(
            mutant(file, prepend('import { PSR1_V1_C_PAD } from "./bind";'))
          ),
          file
        ).to.deep.equal([`${file} reaches Layer C`]);
      // Every import form and spelling of the BIND specifier reaches the rule.
      for (const line of [
        'import * as B from "./bind";',
        'import "./bind";',
        'import {} from "./bind";',
        'const B = require("./bind");',
        'void import("./bind");',
        'export { psr1V1Bind } from "./bind";',
        'import type { Psr1V1BindInput } from "./bind.ts";',
        'import { psr1V1Bind } from "../psr1/bind.js";',
        // An escaped specifier is read as what it means, not as it is spelled.
        'import { psr1V1Bind } from ".\\u002fbind";',
        'import { psr1V1Bind } from "./b\\x69nd";',
        // The forms a text scan could not see.
        'void import("./bind", { with: { type: "json" } });',
        'void import("./bind", {});',
        "void import(`./bind`);",
        'void import.defer("./bind");',
        'import B = require("./bind");',
        'export * from "./bind";',
        'export * as B from "./bind";',
        'type I = import("./bind").Psr1V1BindInput;',
        // A real load nested inside a path lookup is still a load.
        'const at = require.resolve("x", require("./bind"));',
        'const at = require["resolve"]("x", require("./bind"));',
        'const at = require[`resolve`].paths(require("./bind"));',
        // A local `require` binds only its own scope; beside it, `require` is
        // still the loader.
        'function g(require: () => void) {}\nconst B = require("./bind");',
      ])
        expect(
          bindEdgeViolations(mutant("attempt_lifecycle.ts", prepend(line))),
          line
        ).to.deep.equal(["attempt_lifecycle.ts reaches Layer C"]);
      // A specifier that is not a literal is not evaluated, and fails closed, as
      // does any use of a loader holder (`require` or the module object), in a
      // reviewed consumer, a non-consumer and bind.ts alike.
      for (const line of [
        'void import("./" + "bind");',
        "void import(`./${name}`);",
        "const B = require(target);",
        'const B = require(("./bind"));',
        'const B = require(require.resolve("./bind"));',
        "const load = require;",
        '(0, require)("./bind");',
        'module.require("./bind");',
        'module["require"]("./bind");',
        'module[`require`]("./bind");',
        'module[key]("./bind");',
        'module.parent.require("./bind");',
        "const { require: load } = module;",
        "{ const require = localLoader; }\nconst load = require;",
      ])
        for (const file of ["attempt_lifecycle.ts", "witness.ts", "bind.ts"])
          expect(
            bindEdgeViolations(mutant(file, prepend(line))),
            `${file}: ${line}`
          ).to.deep.equal([`${file} has a non-static module dependency`]);
      expect(
        bindEdgeViolations(mutant("attempt_lifecycle.ts", prepend("const = ;")))
      ).to.deep.equal(["attempt_lifecycle.ts does not parse"]);
      // Text that only looks like a BIND edge is not one, a path lookup loads
      // nothing, a property merely NAMED `require`, or a computed member, on any
      // other object is not the loader, and neither is a local binding that
      // shadows `require`, `module` or `process`.
      const loaderFree = [
        "const metadata = { require: false };",
        "interface Metadata { require: boolean; }",
        "const flag = metadata.require;",
        "class X { require = false; }",
        "type T = { require: string };",
        'plugin.require(); plugin["require"]();',
        "handler[key]();",
        "function f(module: { custom: boolean }) { return module.custom; }",
        "function g(require: () => void) { require(); }",
        "function h(process: { mainModule: unknown }) { return process.mainModule; }",
        "const fn = (module: { require(): void }) => module.require();",
        "{ const require = localLoader; require(); }",
      ];
      for (const line of [
        "const note = 'import { psr1V1Bind } from \"./bind\";';",
        'const note = `const B = require("./bind"); import("./bind")`;',
        'const pattern = /require("\\.\\/bind")/;',
        '// import * as B from "./bind";',
        '/* export * from "./bind"; */',
        'const at = require.resolve("./bind");',
        "const at = require.resolve(target);",
        'const at = require.resolve.paths("./bind");',
        'const at = require.resolve("./bind").length;',
        'const at = require["resolve"]("./bind");',
        'const at = require[`resolve`]("./bind");',
        'const at = require["resolve"].paths("./bind");',
        'const at = require[`resolve`].paths("./bind");',
        ...loaderFree,
      ])
        expect(
          bindEdgeViolations(mutant("attempt_lifecycle.ts", prepend(line))),
          line
        ).to.deep.equal([]);

      // F-04 takes a BIND execution, order or input symbol, or the whole module.
      for (const symbol of [
        "psr1V1Bind",
        "psr1V1B12",
        "PSR1_V1_BIND_PHYSICAL_LEAF_ORDER",
        "Psr1V1BindInput",
      ])
        expect(
          bindEdgeViolations(
            mutant(
              "artifact_manifest.ts",
              prepend(`import { ${symbol} } from "./bind";`)
            )
          ),
          symbol
        ).to.deep.equal([`artifact_manifest.ts takes ${symbol} from ./bind`]);
      expect(
        bindEdgeViolations(
          mutant(
            "artifact_manifest.ts",
            prepend('import * as B from "./bind";')
          )
        )
      ).to.deep.equal(["artifact_manifest.ts takes * from ./bind"]);
      // A consumer takes the name the module EXPORTS, however it is bound or
      // spelled, and whole-module and side-effect access stay distinct.
      const takes: ReadonlyArray<readonly [string, string]> = [
        ['import { psr1V1Bind as x } from "./bind";', "psr1V1Bind"],
        ['import { psr1V1\\u0042ind as x } from "./bind";', "psr1V1Bind"],
        ['import { "psr1V1Bind" as x } from "./bind";', "psr1V1Bind"],
        ['import { psr1V1Bind } from ".\\u002fbind";', "psr1V1Bind"],
        [
          'import type { Psr1V1BindInput as I } from "./bind";',
          "Psr1V1BindInput",
        ],
        ['import { type Psr1V1BindInput } from "./bind";', "Psr1V1BindInput"],
        ['export { psr1V1Bind as bind } from "./bind";', "psr1V1Bind"],
        ['type I = import("./bind").Psr1V1BindInput;', "Psr1V1BindInput"],
        ['import B from "./bind";', "default"],
        ['import "./bind";', "(side effect)"],
        ['const B = require("./bind");', "*"],
        ['void import("./bind", {});', "*"],
        ['export * from "./bind";', "*"],
      ];
      for (const [line, symbol] of takes)
        expect(
          bindEdgeViolations(mutant("artifact_manifest.ts", prepend(line))),
          line
        ).to.deep.equal([`artifact_manifest.ts takes ${symbol} from ./bind`]);
      // The pins are per consumer, not pooled: F-14 may not take F-01's pad.
      expect(
        bindEdgeViolations(
          mutant(
            "submission_core.ts",
            prepend('import { PSR1_V1_PAD_NULLIFIER } from "./bind";')
          )
        )
      ).to.deep.equal([
        "submission_core.ts takes PSR1_V1_PAD_NULLIFIER from ./bind",
      ]);
      expect(
        bindEdgeViolations(
          mutant(
            "transition_intent.ts",
            prepend(
              'import { PSR1_V1_BIND_PHYSICAL_LEAF_ORDER } from "./bind";'
            )
          )
        )
      ).to.deep.equal([
        "transition_intent.ts takes PSR1_V1_BIND_PHYSICAL_LEAF_ORDER from ./bind",
      ]);
      // A stale entry, and a vanished consumer.
      expect(
        bindEdgeViolations(
          mutant("artifact_manifest.ts", (src) =>
            src.replace(
              '  PSR1_V1_B02_RELATION_ENCODING_VERSION,\n} from "./bind";',
              '} from "./bind";'
            )
          )
        )
      ).to.deep.equal([
        "artifact_manifest.ts no longer takes PSR1_V1_B02_RELATION_ENCODING_VERSION from ./bind",
      ]);
      const withoutF01 = new Map(sources);
      withoutF01.delete("witness.ts");
      expect(bindEdgeViolations(withoutF01)).to.deep.equal([
        "witness.ts is a reviewed BIND consumer but is absent",
      ]);

      // Upward reach through an authorized consumer, and a cycle back into BIND.
      expect(
        layerReachViolations(
          mutant(
            "tree.ts",
            prepend('import { psr1IsConstructedAttempt } from "./witness";')
          )
        )
      ).to.deep.equal([
        "tree.ts reaches Layer C: tree.ts -> witness.ts -> bind.ts",
      ]);
      expect(
        layerReachViolations(
          mutant(
            "constants.ts",
            prepend('import { sha256OfFile } from "./artifact_manifest";')
          )
        )
      ).to.include(
        "constants.ts reaches Layer C: constants.ts -> artifact_manifest.ts -> bind.ts"
      );
      // The walk reads the same AST edges: a decoded or dynamic route upward is
      // followed, an unreadable one fails closed, and text is not an edge.
      expect(
        layerReachViolations(
          mutant("tree.ts", prepend('void import(".\\u002fwitness", {});'))
        )
      ).to.deep.equal([
        "tree.ts reaches Layer C: tree.ts -> witness.ts -> bind.ts",
      ]);
      for (const line of [
        "const m = require(target);",
        "const = ;",
        'module["require"]("./bind");',
        'module[`require`]("./bind");',
      ])
        expect(
          layerReachViolations(mutant("tree.ts", prepend(line))),
          line
        ).to.deep.equal(["tree.ts reaches Layer C: tree.ts -> (unresolved)"]);
      for (const line of [
        "const note = 'import \"./witness\";';",
        ...loaderFree,
      ])
        expect(
          layerReachViolations(mutant("tree.ts", prepend(line))),
          line
        ).to.deep.equal([]);
    });

    it("P2 imports ONLY the Layer A primitives, no sibling layer", () => {
      const src = fs.readFileSync(
        path.join(REPO_ROOT, "lib", "psr1", "bind.ts"),
        "utf8"
      );
      // Every reference form, from the AST; a non-literal one would appear as null.
      const scan = moduleScan(src);
      expect(scan.parses, "bind.ts does not parse").to.equal(true);
      const specifiers = scan.refs.map((ref) => ref.specifier).sort();
      expect(specifiers).to.deep.equal(["./constants", "./fr", "./hfold"]);
    });
  });

  // ── T-19 — the corpus, read ONLY after the live gate ───────────────────────
  describe("T-19 — corpus drift anchor", () => {
    before(function () {
      this.timeout(600000);
      // THE GATE. Every semantic family above has already run and agreed live.
      // Only now may the committed corpus be opened.
      emitted = serialize(buildCorpusFromP1());
      corpusGatePassed = true;
      if (process.env.PSR1_B07_EMIT_CORPUS === "1") {
        fs.mkdirSync(path.dirname(CORPUS_PATH), { recursive: true });
        fs.writeFileSync(CORPUS_PATH, emitted);
      }
    });

    after(function () {
      corpusGatePassed = false;
    });

    it("emission is DETERMINISTIC — re-emitting yields byte-identical JSON", () => {
      expect(serialize(buildCorpusFromP1())).to.equal(emitted);
    });

    it("the corpus carries no timestamp, run id or machine metadata", () => {
      for (const forbidden of ["timestamp", "generatedat", "runid", "hostname"])
        expect(emitted.toLowerCase()).to.not.include(forbidden);
    });

    it("it declares itself a COMPARISON ARTIFACT authored by P1 alone", () => {
      const parsed = JSON.parse(emitted);
      expect(parsed.artifactClass).to.equal("PSR1_LITE_V1_B07_RELATION_BIND");
      expect(parsed.batch).to.equal("B07");
      expect(parsed.role).to.equal("COMPARISON_ARTIFACT_NOT_A_SOURCE");
      expect(parsed.semanticProducer).to.equal("P1_REFERENCE_ONLY");
      expect(parsed.nemStack).to.deep.equal(NEM_STACK);
      expect(parsed.shape.logicalFieldCount).to.equal(PINNED_LOGICAL);
      expect(parsed.shape.physicalFrCount).to.equal(PINNED_PHYSICAL);
      expect(parsed.shape.wB11).to.equal(PINNED_W_B11);
      expect(parsed.shape.nIn).to.equal(2);
      expect(parsed.shape.nOut).to.equal(2);
      expect(parsed.shape.nDomain).to.equal(1);
      for (const family of [
        "v13Rows",
        "v14Rows",
        "v15Rows",
        "v16Rows",
        "v20Rows",
        "n03Rows",
        "n04Rows",
        "n05Rows",
        "n06Rows",
        "n08Rows",
        "n10Rows",
        "n11Rows",
      ]) {
        expect(parsed, `${family} missing`).to.have.property(family);
        expect(parsed[family].length, `${family} empty`).to.be.greaterThan(0);
      }
    });

    it("the builder calls P1 ONLY — never P2, never the corpus", () => {
      const self = fs.readFileSync(__filename, "utf8");
      const builder = self.slice(
        self.indexOf("function buildCorpusFromP1"),
        self.indexOf('describe("PSR-1 Lite V1 — B07 relation')
      );
      expect(builder.length).to.be.greaterThan(0);
      expect(builder, "the builder must not call P2").to.not.include("PROD.");
      expect(builder, "the builder must not read the corpus").to.not.include(
        "readCorpus"
      );
      expect(builder, "the builder must not read any file").to.not.include(
        "readFileSync"
      );
    });

    it("the committed corpus matches P1, read ONLY after the gate", () => {
      expect(
        corpusGatePassed,
        "the door opens only after the live gate"
      ).to.equal(true);
      const committed = readCorpus(CORPUS_PATH);
      expect(corpusReads, "the corpus was read exactly here").to.be.greaterThan(
        0
      );
      expect(committed, "committed corpus drift").to.equal(emitted);
    });

    it("the corpus is consulted in exactly ONE place, and never bypassed", () => {
      expect(
        corpusReads,
        "exactly one corpus read in the whole suite"
      ).to.equal(1);
      const self = fs.readFileSync(__filename, "utf8");
      const direct = (self.match(/readFileSync\(\s*CORPUS_PATH/g) ?? []).length;
      expect(direct, "no direct read bypasses the gated door").to.equal(0);
    });
  });
});
