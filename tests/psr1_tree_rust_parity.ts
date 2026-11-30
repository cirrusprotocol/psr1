// PSR-1 Lite V1 — Batch 6 (B06) tri-producer tree parity across the process boundary.
//
// THE THREE PRODUCERS
//
//   P1  tests/reference/psr1_v1/tree.ts   frontier over the B01 reference engine,
//                                         ARK and MDS REGENERATED from the pinned
//                                         Grain generator
//   P2  lib/psr1/tree.ts                  frontier over circomlibjs, through the one
//                                         production hFold door
//   P3  programs/.../psr1_frontier.rs     frontier over solana_poseidon, through the
//                                         one Rust h_fold door, in a separate process
//
// INPUTS IN, ACTUAL RESULTS OUT. The envelope handed to the Rust child carries LEAF
// VALUES, INDICES, COUNTS and PROBE NAMES, and nothing else. No sibling array, no
// path, no expected root, no expected carry count and no expected refusal cause ever
// crosses into that process — each producer derives its OWN witness from the append
// sequence and runs its own reconstruction locally. That discipline is not merely
// documented: `envelopeViolations` inspects the ACTUAL submitted envelope and is
// itself proven non-vacuous against a deliberately doctored one.
//
// STRUCTURAL, NEVER ROOT-ONLY. The 19 empty entries, the 19 frontier levels INCLUDING
// which are undefined, the ACTUAL retained history run-length encoded, the 18
// siblings, the 18 bits, the carry counts and the refusal causes are compared element
// by element.
//
// THE CORPUS IS COMPARED HERE, AND ONLY AFTER LIVE TRI-PRODUCER AGREEMENT.
//   The committed comparison artifact tests/fixtures/psr1/v1/tree.json is authored by
//   P1 alone. It is read in this suite, after P1/P2/P3 have already agreed
//   structurally on the scenarios it covers, so a corpus mismatch can only ever be a
//   DRIFT signal and can never supply, repair or substitute for a live value.
//
// CLAIM BOUNDARY. `cargo test` exercises solana_poseidon's HOST arm. The BPF syscall
// arm is a different implementation, first reachable under a validator at a later
// batch, exactly as recorded for B02. This suite advances the Rust host leg only and
// discharges no global hypothesis.

import { spawnSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";

import { initPsr1HFold } from "../lib/psr1/hfold";
import { computePsr1V1EmptyTable } from "../lib/psr1/empty_table";
import {
  Psr1V1CommitmentTree,
  Psr1V1TreeRefusal,
  __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix,
  hNode,
  psr1V1AppendIndexAdmissible,
  reconstructRoot,
  verifyMembership,
} from "../lib/psr1/tree";
import {
  PSR1_V1_BN254_FR_MODULUS,
  PSR1_V1_TREE_CAPACITY,
  PSR1_V1_TREE_DEPTH,
} from "../lib/psr1/constants";

import {
  REFERENCE_EMPTY_CHAIN_LENGTH,
  REFERENCE_TREE_CAPACITY,
  REFERENCE_TREE_DEPTH,
  ReferenceCommitmentTree,
  ReferenceTreeRefusal,
  referenceAdmitsAppendAt,
  referenceEmptyChain,
  referenceNodeHash,
  referenceReconstructRoot,
  referenceVerifyMembership,
  testOnlyFrontierFromRepeatedLeafPrefix,
} from "./reference/psr1_v1/tree";

import { frBigIntToHex32, initPoseidon } from "../lib/zk_indexer/poseidon";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const productionHFoldModule = require("../lib/psr1/hfold");
// eslint-disable-next-line @typescript-eslint/no-var-requires
const referenceHFoldModule = require("./reference/psr1_v1/hfold");

const REPO_ROOT = path.join(__dirname, "..");
const CORPUS_PATH = path.join(
  REPO_ROOT,
  "tests",
  "fixtures",
  "psr1",
  "v1",
  "tree.json"
);

// THE ONE CORPUS READ DOOR, AND THE AUTHORIZATION IT ENFORCES.
//
// Every read of the committed artifact in this suite goes through here. The door is
// CLOSED until `runCompleteLiveGate` has returned successfully over EVERY semantic
// observation the corpus carries; until then a read throws.
//
// Ordering alone is not the mechanism, and deliberately so. Mocha keeps running later
// `it` blocks after an earlier one fails, so "the parity test failed first" does not
// stop a corpus comparison. The token below does: a gate that throws never grants it,
// and the door refuses without it. NO COMPLETE LIVE AGREEMENT => NO CORPUS READ.
//
// Patching `fs` itself is not available — Node exports it with getter-only
// properties — and would be the wrong lever anyway: what must be proven is that this
// suite's own live path makes no corpus read.
let corpusReads = 0;
let corpusGatePassed = false;

/** The real door. Kept in a binding so the suppression proof can swap it. */
const realReadCorpus = (at: string): string => {
  if (!corpusGatePassed) {
    throw new Error(
      "corpus read before complete live tri-producer agreement: the gate has not " +
        "granted authorization"
    );
  }
  corpusReads += 1;
  return fs.readFileSync(at, "utf8");
};

let readCorpus: (at: string) => string = realReadCorpus;

const NEM_STACK = {
  normativeEncodingManifestSha256:
    "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf",
  correctedNemApplicationSha256:
    "9d142e519b655db0a85b4ed61531d89373f761ca1faaa988dcef248b19c07e4a",
  p4DomExactPredicateRepairSha256:
    "36f93d6d4666f773bfe5e80f8527922955fa5bca5dafd58ecbe12b5bf8ba9a8c",
};

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

const CARRIER = "PSR1_TREE_CASES_V1";
const BEGIN_SENTINEL = "<<<PSR1_TREE_V1_BEGIN>>>";
const END_SENTINEL = "<<<PSR1_TREE_V1_END>>>";

const MAX_ENVELOPE_BYTES = 262144;
const MAX_CASES = 256;
const SPAWN_TIMEOUT_MS = 900000;
const SPAWN_MAX_BUFFER = 32 * 1024 * 1024;

const CARGO_ARGS = [
  "test",
  "-p",
  "shielded_pool_anchor",
  "--lib",
  "psr1_frontier::parity_transport::emit_parity_results",
  "--",
  "--exact",
  "--nocapture",
  "--test-threads=1",
];

const hex = (x: bigint): string => frBigIntToHex32(x);

interface RustResult {
  readonly ok: boolean;
  /** Keyed fields. Keyed, not positional, so adding one cannot silently re-index. */
  readonly kv: Map<string, string>;
  /** For a refusal, the cause the child named. */
  readonly cause: string;
}

function field(result: RustResult, key: string, label: string): string {
  const value = result.kv.get(key);
  expect(value, `${label}: the child emitted no ${key}`).to.not.equal(
    undefined
  );
  return value as string;
}

function extractFrame(stdout: string): string[] {
  const begin = stdout.indexOf(BEGIN_SENTINEL);
  const end = stdout.indexOf(END_SENTINEL);
  expect(begin, "the child emitted no BEGIN sentinel").to.be.greaterThan(-1);
  expect(end, "the child emitted no END sentinel").to.be.greaterThan(-1);
  expect(stdout.indexOf(BEGIN_SENTINEL, begin + 1), "duplicate BEGIN").to.equal(
    -1
  );
  expect(stdout.indexOf(END_SENTINEL, end + 1), "duplicate END").to.equal(-1);
  expect(end, "END precedes BEGIN").to.be.greaterThan(begin);

  const raw = stdout.slice(begin + BEGIN_SENTINEL.length, end);
  const lines = raw.split("\n");
  expect(lines[0], "missing leading LF").to.equal("");
  expect(lines[lines.length - 1], "missing trailing LF").to.equal("");
  return lines.slice(1, lines.length - 1);
}

/** The exact envelope that was submitted, retained so the guard can inspect it. */
let submittedEnvelope = "";

function runRust(cases: readonly string[]): Map<string, RustResult> {
  expect(cases.length, "an envelope must carry cases").to.be.greaterThan(0);
  expect(cases.length, "case bound").to.be.at.most(MAX_CASES);
  const ids = cases.map((c) => c.split("|")[0]);
  expect(new Set(ids).size, "case ids must be unique").to.equal(ids.length);

  const envelope = cases.join("\n");
  expect(Buffer.byteLength(envelope, "utf8"), "envelope bound").to.be.at.most(
    MAX_ENVELOPE_BYTES
  );
  submittedEnvelope = envelope;

  const env: NodeJS.ProcessEnv = { ...process.env };
  env[CARRIER] = envelope;

  const child = spawnSync("cargo", CARGO_ARGS, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    env,
    timeout: SPAWN_TIMEOUT_MS,
    killSignal: "SIGKILL",
    maxBuffer: SPAWN_MAX_BUFFER,
    windowsHide: true,
    shell: false,
  });

  const stdout = child.stdout ?? "";
  if (child.status !== 0) {
    throw new Error(
      `cargo exited ${child.status}\n--- stdout ---\n${stdout.slice(
        -4000
      )}\n--- stderr ---\n${(child.stderr ?? "").slice(-4000)}`
    );
  }

  const results = new Map<string, RustResult>();
  for (const line of extractFrame(stdout)) {
    const parts = line.split("|");
    const id = parts[0];
    const verdict = parts[1];
    expect(["OK", "ERR"], `case ${id} verdict ${verdict}`).to.include(verdict);
    const kv = new Map<string, string>();
    let cause = "";
    for (const token of parts.slice(2)) {
      const eq = token.indexOf("=");
      if (eq > 0) kv.set(token.slice(0, eq), token.slice(eq + 1));
      else cause = token;
    }
    results.set(id, { ok: verdict === "OK", kv, cause });
  }
  expect(results.size, "one outcome per submitted case").to.equal(cases.length);
  for (const id of ids) {
    expect(results.has(id), `no outcome for case ${id}`).to.equal(true);
  }
  return results;
}

// ---------------------------------------------------------------------------
// TEST-LOCAL observation of ACTUAL producer state.
//
// These reach each producer's PRIVATE retained state from the test and nowhere else.
// They add NO production API, no export and no setter: TypeScript `private` is a
// compile-time boundary, so a cast is the whole mechanism, and the cast lives here in
// the suite. Nothing is serialized and nothing is written back.
//
// The point is that a summary the producer computes for itself — a leaf count, a
// selected witness — must never stand in for the retained history. A refused append
// that pushed one extra entry, or a door that retained n + 1 entries, both leave a
// correct-looking count, so the ACTUAL entries are what get compared.
// ---------------------------------------------------------------------------

interface P2Internals {
  readonly history: readonly bigint[];
  readonly levels: readonly bigint[];
  readonly occupied: readonly boolean[];
}

function p2Internals(tree: Psr1V1CommitmentTree): P2Internals {
  const inner = tree as unknown as {
    history: bigint[];
    levels: bigint[];
    occupied: boolean[];
  };
  expect(
    Array.isArray(inner.history),
    "P2 must retain an ACTUAL history array"
  ).to.equal(true);
  expect(inner.levels.length, "P2 raw level storage").to.equal(19);
  expect(inner.occupied.length, "P2 raw occupancy storage").to.equal(19);
  return {
    history: inner.history,
    levels: inner.levels,
    occupied: inner.occupied,
  };
}

interface P1Internals {
  readonly leaves: readonly bigint[];
  readonly slots: readonly (bigint | null)[];
}

function p1Internals(tree: ReferenceCommitmentTree): P1Internals {
  const inner = tree as unknown as {
    leaves: bigint[];
    slots: (bigint | null)[];
  };
  expect(
    Array.isArray(inner.leaves),
    "P1 must retain an ACTUAL leaf row"
  ).to.equal(true);
  expect(inner.slots.length, "P1 raw slot storage").to.equal(19);
  return { leaves: inner.leaves, slots: inner.slots };
}

/**
 * The lossless run-length encoding of an ACTUAL retained history.
 *
 * Mirrors the Rust transport encoding exactly. It is an encoding of the one history
 * representation, derived on demand — not a second stored representation. Being
 * lossless is the point: an extra entry, a missing entry, or a changed entry at any
 * position each change the string, which a length never would.
 */
function historyRle(history: readonly bigint[]): string {
  const parts: string[] = [];
  let i = 0;
  while (i < history.length) {
    const value = history[i];
    let run = 1;
    while (i + run < history.length && history[i + run] === value) run += 1;
    parts.push(`${run}*${hex(value)}`);
    i += run;
  }
  return parts.join(",");
}

// ---------------------------------------------------------------------------
// The comparable state shapes
// ---------------------------------------------------------------------------

interface SemanticState {
  readonly idx: string;
  readonly occ: string;
  readonly lvl: string;
  readonly root: string;
  readonly hlen: string;
  readonly hrle: string;
}

/** The semantic state of P2, read from its ACTUAL private storage. */
function p2State(tree: Psr1V1CommitmentTree): SemanticState {
  const inner = p2Internals(tree);
  let occ = "";
  const defined: string[] = [];
  for (let h = 0; h < 19; h++) {
    occ += inner.occupied[h] ? "1" : "0";
    if (inner.occupied[h]) defined.push(hex(inner.levels[h]));
  }
  // The single-representation invariant is ASSERTED, never assumed and never used as
  // a substitute for reading the entries.
  expect(
    inner.history.length,
    "P2 history length must equal the append index"
  ).to.equal(tree.nextAppendIndex);
  return {
    idx: String(tree.nextAppendIndex),
    occ,
    lvl: defined.join(","),
    root: hex(tree.root()),
    hlen: String(inner.history.length),
    hrle: historyRle(inner.history),
  };
}

/** The semantic state of P1, read from its ACTUAL private storage. */
function p1State(tree: ReferenceCommitmentTree): SemanticState {
  const inner = p1Internals(tree);
  let occ = "";
  const defined: string[] = [];
  for (let h = 0; h < 19; h++) {
    const slot = inner.slots[h];
    occ += slot === null ? "0" : "1";
    if (slot !== null) defined.push(hex(slot));
  }
  expect(
    inner.leaves.length,
    "P1 retained row length must equal the position count"
  ).to.equal(tree.nextPosition);
  return {
    idx: String(tree.nextPosition),
    occ,
    lvl: defined.join(","),
    root: hex(tree.currentRoot()),
    hlen: String(inner.leaves.length),
    hrle: historyRle(inner.leaves),
  };
}

const SEMANTIC_KEYS: ReadonlyArray<keyof SemanticState> = [
  "idx",
  "occ",
  "lvl",
  "root",
  "hlen",
  "hrle",
];

function expectStatesAgree(
  a: SemanticState,
  b: SemanticState,
  label: string
): void {
  for (const key of SEMANTIC_KEYS) {
    expect(a[key], `${label}: ${key}`).to.equal(b[key]);
  }
}

function expectRustStateAgrees(
  mine: SemanticState,
  result: RustResult,
  prefix: string,
  label: string
): void {
  for (const key of SEMANTIC_KEYS) {
    expect(
      field(result, `${prefix}${key}`, label),
      `${label}: P3 ${key}`
    ).to.equal(mine[key]);
  }
}

/** The WHOLE-STATE snapshot for within-producer atomicity, raw slots included. */
function p2WholeState(tree: Psr1V1CommitmentTree): string {
  const inner = p2Internals(tree);
  const state = p2State(tree);
  const raw = inner.levels.map(hex).join(",");
  return SEMANTIC_KEYS.map((k) => `${k}=${state[k]}`).join("|") + `|raw=${raw}`;
}

/** The same for P1. Its unoccupied slots are null, which is its raw storage. */
function p1WholeState(tree: ReferenceCommitmentTree): string {
  const inner = p1Internals(tree);
  const state = p1State(tree);
  const raw = inner.slots.map((s) => (s === null ? "-" : hex(s))).join(",");
  return SEMANTIC_KEYS.map((k) => `${k}=${state[k]}`).join("|") + `|raw=${raw}`;
}

function buildP2(leaves: readonly bigint[]): Psr1V1CommitmentTree {
  const tree = new Psr1V1CommitmentTree();
  for (const leaf of leaves) tree.append(leaf);
  return tree;
}

function buildP1(leaves: readonly bigint[]): ReferenceCommitmentTree {
  const tree = new ReferenceCommitmentTree();
  for (const leaf of leaves) tree.appendCommitment(leaf);
  return tree;
}

// ---------------------------------------------------------------------------
// The pinned scenario set
// ---------------------------------------------------------------------------

const R_MINUS_1 = PSR1_V1_BN254_FR_MODULUS - 1n;

const ASYMMETRIC: readonly bigint[] = Object.freeze([
  1n,
  R_MINUS_1,
  7919n,
  R_MINUS_1 - 104729n,
  42n,
  1234567890123456789n,
  R_MINUS_1 - 3n,
  999983n,
  2n,
  R_MINUS_1 - 65537n,
  31337n,
  R_MINUS_1 - 1n,
]);

function asymmetricLeaves(n: number): bigint[] {
  const out: bigint[] = [];
  for (let i = 0; i < n; i++) {
    if (i < ASYMMETRIC.length) out.push(ASYMMETRIC[i]);
    else out.push((BigInt(i) * 1000003n + 17n) % PSR1_V1_BN254_FR_MODULUS);
  }
  return out;
}

const SCENARIO_LEAVES: Record<string, bigint[]> = {
  n0: [],
  n1: [11n],
  n2: [11n, 22n],
  n3: [11n, 22n, 33n],
  n4: [11n, 22n, 33n, 44n],
  n5: asymmetricLeaves(5),
  n7: asymmetricLeaves(7),
  n8: asymmetricLeaves(8),
  n11: asymmetricLeaves(11),
  n16: asymmetricLeaves(16),
  dup2: [424242n, 424242n],
};

const PREFIX_LEAF = 0x5053523100000006n;
const BOUNDARY_LEAF_A = R_MINUS_1 - 11n;
const BOUNDARY_LEAF_B = 8675309n;
const BOUNDARY_LEAF_C = 0xdeadbeefn;

// The corpus scenarios — the rows tree.json carries. Tri-producer agreement on these
// is what licenses comparing the committed artifact at all.
const CORPUS_FRONTIER_COUNTS = [0, 1, 2, 3, 4, 5, 7, 8, 12, 16, 31, 32];
const CORPUS_FRONTIER_LEAVES = asymmetricLeaves(32);
const CORPUS_WITNESS_LEAVES = asymmetricLeaves(11);
const CORPUS_WITNESS_INDICES = [0, 1, 2, 5, 10];
const CORPUS_PREDICATE_NUMERALS = [0, 1, 262142, 262143, 262144, 262145];
// The N-07 row's own scenario, exactly as the P1 builder constructs it.
const CORPUS_N07_LEAVES = asymmetricLeaves(3);
const CORPUS_N07_INDEX = 1;
const CORPUS_N07_PROBES = ["NONE", "INVERTBITS", "REVERSE"] as const;

const DIRECTION_PROBES = [
  "NONE",
  "REVERSE",
  "WRONGINDEX",
  "INVERTBITS",
  "MSBFIRST",
  "SHORT",
  "LONG",
] as const;

const DOOR_SAMPLE = [0, 1, 2, 3, 5, 7, 8, 15, 16, 31, 32, 63, 64, 1023, 1024];

const csv = (leaves: readonly bigint[]): string => leaves.map(hex).join(",");

// ---------------------------------------------------------------------------
// Envelope discipline — a pure guard, so it can be proven non-vacuous
// ---------------------------------------------------------------------------

const HEX64 = /[0-9a-f]{64}/g;

/**
 * Every violation of the inputs-only rule in an envelope.
 *
 * A 64-character hex token may appear ONLY if it is a value this side legitimately
 * submitted as an INPUT — a leaf of an append sequence, or a probe leaf. Any other
 * hex token is a producer-derived internal value: a sibling, an internal node or a
 * root. Pure, so the guard itself can be checked against a doctored envelope.
 */
function envelopeViolations(
  envelope: string,
  allowedInputs: ReadonlySet<string>
): string[] {
  const violations: string[] = [];
  const lines = envelope.split("\n");
  for (const line of lines) {
    const fields = line.split("|");
    const id = fields[0];
    const op = fields[1];
    const tokens = line.match(HEX64) ?? [];
    for (const token of tokens) {
      if (!allowedInputs.has(token)) {
        violations.push(`${id}: ${op} carries a non-input value ${token}`);
      }
    }
    // Per-op arity, so a path cannot be smuggled in as an extra field.
    const arity: Record<string, number> = {
      SHAPE: 2,
      EMPTY: 2,
      TREE: 3,
      WIT: 4,
      ADM: 3,
      REFUSE: 4,
      WITFAIL: 4,
      RECONP: 5,
      VERIFY: 5,
      DOOR: 4,
      BND: 7,
      BNDWIT: 7,
    };
    const want = arity[op];
    if (want === undefined) {
      violations.push(`${id}: unknown op ${op}`);
    } else if (fields.length !== want) {
      violations.push(
        `${id}: ${op} has ${fields.length} fields, expected ${want}`
      );
    }
    // A comma-separated field of 18 hex values is a path shape and is never an input.
    for (const f of fields.slice(2)) {
      const parts = f.split(",");
      if (
        parts.length === PSR1_V1_TREE_DEPTH &&
        parts.every((x) => /^[0-9a-f]{64}$/.test(x))
      ) {
        violations.push(`${id}: ${op} carries a ${parts.length}-element path`);
      }
    }
  }
  return violations;
}

describe("PSR-1 Lite V1 — B06 tri-producer tree parity", () => {
  let rust: Map<string, RustResult>;
  let allowedInputs: Set<string>;

  before(async function () {
    this.timeout(900000);
    await initPsr1HFold();
    await initPoseidon();

    const cases: string[] = [];
    allowedInputs = new Set<string>();
    const allow = (leaves: readonly bigint[]): void => {
      for (const leaf of leaves) allowedInputs.add(hex(leaf));
    };

    cases.push("SHAPE|SHAPE");
    cases.push("EMPTY|EMPTY");

    for (const name of Object.keys(SCENARIO_LEAVES)) {
      allow(SCENARIO_LEAVES[name]);
      cases.push(`TREE_${name}|TREE|${csv(SCENARIO_LEAVES[name])}`);
    }

    const witnessProbes: Array<[string, string, number]> = [
      ["WIT_n2_0", "n2", 0],
      ["WIT_n2_1", "n2", 1],
      ["WIT_n3_2", "n3", 2],
      ["WIT_n5_3", "n5", 3],
      ["WIT_n8_0", "n8", 0],
      ["WIT_n8_7", "n8", 7],
      ["WIT_n11_0", "n11", 0],
      ["WIT_n11_5", "n11", 5],
      ["WIT_n11_10", "n11", 10],
      ["WIT_dup2_0", "dup2", 0],
      ["WIT_dup2_1", "dup2", 1],
    ];
    for (const probe of witnessProbes) {
      cases.push(
        `${probe[0]}|WIT|${csv(SCENARIO_LEAVES[probe[1]])}|${probe[2]}`
      );
    }

    for (const n of CORPUS_PREDICATE_NUMERALS) {
      cases.push(`ADM_${n}|ADM|${n}`);
    }

    allowedInputs.add(hex(0n));
    allowedInputs.add(PSR1_V1_BN254_FR_MODULUS.toString(16).padStart(64, "0"));
    cases.push(`REF_NONCANON|REFUSE|${csv(SCENARIO_LEAVES.n5)}|${hex(0n)}`);
    cases.push(
      `REF_MODULUS|REFUSE|${csv(
        SCENARIO_LEAVES.n5
      )}|${PSR1_V1_BN254_FR_MODULUS.toString(16).padStart(64, "0")}`
    );
    cases.push(`WITFAIL_OOR|WITFAIL|${csv(SCENARIO_LEAVES.n3)}|3`);
    cases.push(`WITFAIL_CAP|WITFAIL|${csv(SCENARIO_LEAVES.n3)}|262144`);

    // F-03: reconstruction probes carry the APPEND SEQUENCE, the index and a PROBE
    // NAME. No path. Each producer derives its own witness.
    for (const probe of DIRECTION_PROBES) {
      cases.push(
        `RECONP_${probe}|RECONP|${csv(SCENARIO_LEAVES.n3)}|1|${probe}`
      );
    }

    // F-05: verification probes name a LEVEL, never a value. Level 18 is the honest
    // root; every lower level is an intermediate the child derives for itself.
    for (const level of [0, 1, 9, 17, 18]) {
      cases.push(
        `VERIFY_${level}|VERIFY|${csv(SCENARIO_LEAVES.n5)}|3|${level}`
      );
    }

    allow([PREFIX_LEAF]);
    for (const n of DOOR_SAMPLE) {
      cases.push(`DOOR_${n}|DOOR|${hex(PREFIX_LEAF)}|${n}`);
    }
    cases.push(`DOOR_OVER|DOOR|${hex(PREFIX_LEAF)}|262145`);

    allow([BOUNDARY_LEAF_A, BOUNDARY_LEAF_B, BOUNDARY_LEAF_C]);
    cases.push(
      `BND|BND|${hex(PREFIX_LEAF)}|262142|${hex(BOUNDARY_LEAF_A)}|${hex(
        BOUNDARY_LEAF_B
      )}|${hex(BOUNDARY_LEAF_C)}`
    );
    for (const index of [7, 262142, 262143]) {
      cases.push(
        `BNDWIT_${index}|BNDWIT|${hex(PREFIX_LEAF)}|262142|${hex(
          BOUNDARY_LEAF_A
        )}|${hex(BOUNDARY_LEAF_B)}|${index}`
      );
    }

    // F-04: the corpus scenarios, so tri-producer agreement precedes any corpus read.
    allow(CORPUS_FRONTIER_LEAVES);
    allow(CORPUS_WITNESS_LEAVES);
    for (const n of CORPUS_FRONTIER_COUNTS) {
      cases.push(
        `CORPUS_FRONTIER_${n}|TREE|${csv(CORPUS_FRONTIER_LEAVES.slice(0, n))}`
      );
    }
    for (const index of CORPUS_WITNESS_INDICES) {
      cases.push(
        `CORPUS_WITNESS_${index}|WIT|${csv(CORPUS_WITNESS_LEAVES)}|${index}`
      );
    }
    // The corpus N-07 row is built over asymmetricLeaves(3) at index 1, which is a
    // DIFFERENT leaf set from the general direction probes above, so it gets its own
    // tri-producer cases rather than borrowing theirs.
    allow(CORPUS_N07_LEAVES);
    for (const probe of CORPUS_N07_PROBES) {
      cases.push(
        `CORPUS_N07_${probe}|RECONP|${csv(
          CORPUS_N07_LEAVES
        )}|${CORPUS_N07_INDEX}|${probe}`
      );
    }

    rust = runRust(cases);
  });

  // =========================================================================
  // Envelope discipline — F-03
  // =========================================================================

  describe("envelope discipline — Rust receives inputs only", () => {
    it("the ACTUAL submitted envelope carries no producer-derived value", () => {
      expect(
        submittedEnvelope.length,
        "an envelope was submitted"
      ).to.be.greaterThan(0);
      const violations = envelopeViolations(submittedEnvelope, allowedInputs);
      expect(violations, "inputs-only discipline").to.deep.equal([]);
    });

    it("every reconstruction and verification probe is covered by that scan", () => {
      const lines = submittedEnvelope.split("\n");
      const ops = lines.map((l) => l.split("|")[1]);
      expect(ops, "RECONP probes are in the scanned envelope").to.include(
        "RECONP"
      );
      expect(ops, "VERIFY probes are in the scanned envelope").to.include(
        "VERIFY"
      );
      for (const probe of DIRECTION_PROBES) {
        expect(
          lines.some((l) => l.endsWith(`|${probe}`)),
          `probe ${probe} is submitted by name`
        ).to.equal(true);
      }
    });

    it("the guard is NON-VACUOUS — a doctored envelope is rejected", () => {
      // A real producer-derived path, of the exact kind the old RECON op used to send.
      const tree = buildP2(SCENARIO_LEAVES.n3);
      const derived = tree.membershipWitness(1).siblings.map(hex).join(",");

      const doctoredPath = `${submittedEnvelope}\nEVIL|RECONP|${csv(
        SCENARIO_LEAVES.n3
      )}|1|${derived}`;
      const pathViolations = envelopeViolations(doctoredPath, allowedInputs);
      expect(
        pathViolations.length,
        "an 18-element sibling array must be rejected"
      ).to.be.greaterThan(0);
      expect(pathViolations.join(" ")).to.include("path");

      const doctoredRoot = `${submittedEnvelope}\nEVIL2|TREE|${hex(
        tree.root()
      )}`;
      const rootViolations = envelopeViolations(doctoredRoot, allowedInputs);
      expect(
        rootViolations.length,
        "a producer-derived root must be rejected"
      ).to.be.greaterThan(0);
      expect(rootViolations.join(" ")).to.include("non-input value");

      const doctoredArity = `${submittedEnvelope}\nEVIL3|TREE|${csv(
        SCENARIO_LEAVES.n3
      )}|extra`;
      expect(
        envelopeViolations(doctoredArity, allowedInputs).length,
        "an extra field must be rejected"
      ).to.be.greaterThan(0);
    });
  });

  // =========================================================================
  // T-04 — tri-language empty-table equality, STRUCTURAL
  // =========================================================================

  describe("T-04 — the 19 empty entries agree across three languages", () => {
    it("element by element, never by comparing only entry 18", () => {
      const result = rust.get("EMPTY") as RustResult;
      expect(result.ok).to.equal(true);
      const p3 = field(result, "table", "EMPTY").split(",");
      const p2 = computePsr1V1EmptyTable().map(hex);
      const p1 = referenceEmptyChain().map(hex);

      expect(p3.length, "P3 entry count").to.equal(19);
      expect(p2.length, "P2 entry count").to.equal(19);
      expect(p1.length, "P1 entry count").to.equal(19);

      for (let h = 0; h < 19; h++) {
        expect(p1[h], `P1 vs P2 entry ${h}`).to.equal(p2[h]);
        expect(p3[h], `P3 vs P2 entry ${h}`).to.equal(p2[h]);
        expect(p3[h], `P3 vs P1 entry ${h}`).to.equal(p1[h]);
      }
    });

    it("the recurrence holds inside each language independently", () => {
      const p3 = field(rust.get("EMPTY") as RustResult, "table", "EMPTY").split(
        ","
      );
      const p1 = referenceEmptyChain();
      for (let h = 0; h < 18; h++) {
        expect(hex(referenceNodeHash(p1[h], p1[h])), `entry ${h + 1}`).to.equal(
          p3[h + 1]
        );
      }
    });

    it("the frozen shape numerals agree across three languages", () => {
      const result = rust.get("SHAPE") as RustResult;
      expect(field(result, "depth", "SHAPE")).to.equal(
        String(PSR1_V1_TREE_DEPTH)
      );
      expect(field(result, "capacity", "SHAPE")).to.equal(
        String(PSR1_V1_TREE_CAPACITY)
      );
      expect(field(result, "tablelen", "SHAPE")).to.equal("19");
      expect(REFERENCE_TREE_DEPTH).to.equal(PSR1_V1_TREE_DEPTH);
      expect(REFERENCE_TREE_CAPACITY).to.equal(PSR1_V1_TREE_CAPACITY);
      expect(REFERENCE_EMPTY_CHAIN_LENGTH).to.equal(19);
    });

    it("F-02 — the Rust role tags are the registry's own values", () => {
      // The empty chain reproduces only if TAG_NODE and CS-02 carry the frozen
      // values in every language, so this is where a rewired binding is proven.
      const p3 = field(rust.get("EMPTY") as RustResult, "table", "EMPTY").split(
        ","
      );
      const source = fs.readFileSync(
        path.join(
          REPO_ROOT,
          "programs",
          "shielded_pool_anchor",
          "src",
          "psr1_frontier.rs"
        ),
        "utf8"
      );
      expect(source, "TAG_NODE comes from the domain-tag registry").to.include(
        "use crate::domain_tags::TAG_NODE;"
      );
      expect(source, "CS-02 comes from the identity registry").to.include(
        "use crate::psr1_identity::TAG_PSR1_V1_LEAF_COMMIT;"
      );
      // No second executable declaration site for either role.
      expect(/const\s+TAG_NODE\s*:/.test(source)).to.equal(false);
      expect(/const\s+TAG_PSR1_V1_LEAF_COMMIT\s*:/.test(source)).to.equal(
        false
      );
      expect(/TAG_NODE_NUMERAL|LEAF_COMMIT_NUMERAL/.test(source)).to.equal(
        false
      );
      // And the values still produce the frozen chain.
      expect(p3[0]).to.equal(hex(computePsr1V1EmptyTable()[0]));
    });
  });

  // =========================================================================
  // T-36 — tri-language structural parity
  // =========================================================================

  describe("T-36 — frontier, occupancy, index, root, history and counts", () => {
    it("every pinned scenario agrees across P1, P2 and P3 — history included", () => {
      for (const name of Object.keys(SCENARIO_LEAVES)) {
        const leaves = SCENARIO_LEAVES[name];
        const result = rust.get(`TREE_${name}`) as RustResult;
        expect(result.ok, `TREE_${name} refused: ${result.cause}`).to.equal(
          true
        );

        const p2 = buildP2(leaves);
        const p1 = buildP1(leaves);
        const s2 = p2State(p2);
        const s1 = p1State(p1);

        expectStatesAgree(s1, s2, `TREE_${name} P1 vs P2`);
        expectRustStateAgrees(s2, result, "", `TREE_${name}`);

        // The ACTUAL retained history, entry by entry, in all three.
        const actual2 = p2Internals(p2).history;
        const actual1 = p1Internals(p1).leaves;
        expect(actual2.length, `TREE_${name} P2 history length`).to.equal(
          leaves.length
        );
        expect(actual1.length, `TREE_${name} P1 row length`).to.equal(
          leaves.length
        );
        for (let i = 0; i < leaves.length; i++) {
          expect(actual2[i], `TREE_${name} P2 history[${i}]`).to.equal(
            leaves[i]
          );
          expect(actual1[i], `TREE_${name} P1 row[${i}]`).to.equal(leaves[i]);
        }
        expect(
          field(result, "hrle", `TREE_${name}`),
          `TREE_${name} P3 history`
        ).to.equal(historyRle(leaves));

        const expectedIndices = leaves.map((_, i) => String(i));
        expect(
          field(result, "indices", `TREE_${name}`),
          `TREE_${name} P3 indices`
        ).to.equal(expectedIndices.join(","));

        const M = leaves.length;
        let popcount = 0;
        for (let b = 0; b < 32; b++) if (((M >> b) & 1) === 1) popcount += 1;
        expect(
          field(result, "acalls", `TREE_${name}`),
          `TREE_${name} P3 append evaluations`
        ).to.equal(String(M - popcount));
        expect(
          field(result, "rcalls", `TREE_${name}`),
          `TREE_${name} P3 root evaluations`
        ).to.equal("18");
      }
    });

    it("witnesses agree sibling by sibling and bit by bit across all three", () => {
      const probes: Array<[string, string, number]> = [
        ["WIT_n2_0", "n2", 0],
        ["WIT_n2_1", "n2", 1],
        ["WIT_n3_2", "n3", 2],
        ["WIT_n5_3", "n5", 3],
        ["WIT_n8_0", "n8", 0],
        ["WIT_n8_7", "n8", 7],
        ["WIT_n11_0", "n11", 0],
        ["WIT_n11_5", "n11", 5],
        ["WIT_n11_10", "n11", 10],
        ["WIT_dup2_0", "dup2", 0],
        ["WIT_dup2_1", "dup2", 1],
      ];
      for (const probe of probes) {
        const id = probe[0];
        const leaves = SCENARIO_LEAVES[probe[1]];
        const index = probe[2];
        const result = rust.get(id) as RustResult;
        expect(result.ok, `${id} refused: ${result.cause}`).to.equal(true);

        const w2 = buildP2(leaves).membershipWitness(index);
        const w1 = buildP1(leaves).witnessAt(index);

        expect(w1.path.map(hex), `${id}: P1 vs P2 siblings`).to.deep.equal(
          w2.siblings.map(hex)
        );
        expect(w1.digits, `${id}: P1 vs P2 digits`).to.deep.equal(w2.bits);

        const p3Siblings = field(result, "sibs", id).split(",");
        const p3Bits = field(result, "bits", id);
        expect(p3Siblings.length, `${id}: P3 sibling count`).to.equal(18);
        expect(p3Bits.length, `${id}: P3 bit count`).to.equal(18);
        for (let h = 0; h < 18; h++) {
          expect(p3Siblings[h], `${id}: P3 sibling ${h}`).to.equal(
            hex(w2.siblings[h])
          );
          expect(p3Bits[h], `${id}: P3 bit ${h}`).to.equal(String(w2.bits[h]));
          expect(w2.bits[h], `${id}: digit ${h} comes from the index`).to.equal(
            (index >> h) & 1
          );
        }
        expect(field(result, "root", id), `${id}: P3 root`).to.equal(
          hex(w2.root)
        );
      }
    });

    it("the capacity predicate agrees at the exact numerals", () => {
      const expected: Record<number, boolean> = {
        0: true,
        1: true,
        262142: true,
        262143: true,
        262144: false,
        262145: false,
      };
      for (const n of CORPUS_PREDICATE_NUMERALS) {
        const result = rust.get(`ADM_${n}`) as RustResult;
        expect(
          field(result, "admissible", `ADM_${n}`),
          `P3 admissible(${n})`
        ).to.equal(expected[n] ? "1" : "0");
        expect(psr1V1AppendIndexAdmissible(n), `P2 admissible(${n})`).to.equal(
          expected[n]
        );
        expect(referenceAdmitsAppendAt(n), `P1 admissible(${n})`).to.equal(
          expected[n]
        );
      }
    });

    it("refusal causes and WHOLE-STATE atomicity agree across the boundary", () => {
      const modulus = rust.get("REF_MODULUS") as RustResult;
      expect(modulus.ok).to.equal(true);
      expect(field(modulus, "cause", "REF_MODULUS")).to.equal(
        "NonCanonicalLeaf"
      );
      expect(
        field(modulus, "atomic", "REF_MODULUS"),
        "P3 whole state after the refusal"
      ).to.equal("UNCHANGED");

      const p2 = buildP2(SCENARIO_LEAVES.n5);
      const before2 = p2WholeState(p2);
      const beforeState = p2State(p2);
      let caught: unknown;
      try {
        p2.append(PSR1_V1_BN254_FR_MODULUS);
      } catch (e) {
        caught = e;
      }
      expect((caught as Psr1V1TreeRefusal).refusal, "P2 cause").to.equal(
        "NonCanonicalLeaf"
      );
      expect(p2WholeState(p2), "P2 whole state after a refusal").to.equal(
        before2
      );
      expectRustStateAgrees(beforeState, modulus, "", "REF_MODULUS before");

      const p1 = buildP1(SCENARIO_LEAVES.n5);
      const before1 = p1WholeState(p1);
      let refCaught: unknown;
      try {
        p1.appendCommitment(PSR1_V1_BN254_FR_MODULUS);
      } catch (e) {
        refCaught = e;
      }
      expect((refCaught as ReferenceTreeRefusal).reason, "P1 cause").to.equal(
        "NonCanonicalLeaf"
      );
      expect(p1WholeState(p1), "P1 whole state after a refusal").to.equal(
        before1
      );

      // Zero is an ordinary canonical leaf and is ACCEPTED everywhere.
      const zero = rust.get("REF_NONCANON") as RustResult;
      expect(field(zero, "cause", "REF_NONCANON")).to.equal("ACCEPTED/5");
      expect(() => buildP2(SCENARIO_LEAVES.n5).append(0n)).to.not.throw();

      for (const id of ["WITFAIL_OOR", "WITFAIL_CAP"]) {
        const result = rust.get(id) as RustResult;
        expect(field(result, "cause", id), `${id} P3 cause`).to.equal(
          "IndexOutOfRange"
        );
      }
      const small = buildP2(SCENARIO_LEAVES.n3);
      for (const index of [3, PSR1_V1_TREE_CAPACITY]) {
        let witCaught: unknown;
        try {
          small.membershipWitness(index);
        } catch (e) {
          witCaught = e;
        }
        expect((witCaught as Psr1V1TreeRefusal).refusal).to.equal(
          "IndexOutOfRange"
        );
      }
    });
  });

  // =========================================================================
  // T-19 / T-20 — direction negatives and real verification, F-03 and F-05
  // =========================================================================

  describe("T-19 — every direction inversion fails in ALL THREE, own paths only", () => {
    /** Apply a named probe to a producer's OWN path and report the fold result. */
    function p2Probe(
      leaves: readonly bigint[],
      index: number,
      probe: string
    ): { root?: bigint; refused?: string } {
      const tree = buildP2(leaves);
      const own = tree.membershipWitness(index).siblings;
      const leaf = leaves[index];
      switch (probe) {
        case "NONE":
          return { root: reconstructRoot(leaf, index, own) };
        case "REVERSE":
          return { root: reconstructRoot(leaf, index, [...own].reverse()) };
        case "WRONGINDEX": {
          const other = index === 0 ? 1 : index - 1;
          return { root: reconstructRoot(leaf, other, own) };
        }
        case "SHORT":
        case "LONG": {
          const bad =
            probe === "SHORT"
              ? own.slice(0, own.length - 1)
              : [...own, own[own.length - 1]];
          try {
            reconstructRoot(leaf, index, bad);
            return {};
          } catch (e) {
            return { refused: (e as Psr1V1TreeRefusal).refusal };
          }
        }
        case "INVERTBITS": {
          let cur = leaf;
          for (let h = 0; h < 18; h++) {
            const bit = (index >> h) & 1;
            cur = bit === 0 ? hNode(own[h], cur) : hNode(cur, own[h]);
          }
          return { root: cur };
        }
        case "MSBFIRST": {
          let cur = leaf;
          for (let h = 0; h < 18; h++) {
            const bit = (index >> (17 - h)) & 1;
            cur = bit === 0 ? hNode(cur, own[h]) : hNode(own[h], cur);
          }
          return { root: cur };
        }
        default:
          throw new Error(`unknown probe ${probe}`);
      }
    }

    function p1Probe(
      leaves: readonly bigint[],
      index: number,
      probe: string
    ): { root?: bigint; refused?: string } {
      const tree = buildP1(leaves);
      const own = tree.witnessAt(index).path;
      const leaf = leaves[index];
      switch (probe) {
        case "NONE":
          return { root: referenceReconstructRoot(leaf, index, own) };
        case "REVERSE":
          return {
            root: referenceReconstructRoot(leaf, index, [...own].reverse()),
          };
        case "WRONGINDEX": {
          const other = index === 0 ? 1 : index - 1;
          return { root: referenceReconstructRoot(leaf, other, own) };
        }
        case "SHORT":
        case "LONG": {
          const bad =
            probe === "SHORT"
              ? own.slice(0, own.length - 1)
              : [...own, own[own.length - 1]];
          try {
            referenceReconstructRoot(leaf, index, bad);
            return {};
          } catch (e) {
            return { refused: (e as ReferenceTreeRefusal).reason };
          }
        }
        case "INVERTBITS": {
          let cur = leaf;
          for (let h = 0; h < 18; h++) {
            const bit = (index >> h) & 1;
            cur =
              bit === 0
                ? referenceNodeHash(own[h], cur)
                : referenceNodeHash(cur, own[h]);
          }
          return { root: cur };
        }
        case "MSBFIRST": {
          let cur = leaf;
          for (let h = 0; h < 18; h++) {
            const bit = (index >> (17 - h)) & 1;
            cur =
              bit === 0
                ? referenceNodeHash(cur, own[h])
                : referenceNodeHash(own[h], cur);
          }
          return { root: cur };
        }
        default:
          throw new Error(`unknown probe ${probe}`);
      }
    }

    it("each producer derives its OWN path and reaches the same verdict", () => {
      const leaves = SCENARIO_LEAVES.n3;
      const index = 1;
      const ownRoot2 = buildP2(leaves).root();
      const ownRoot1 = buildP1(leaves).currentRoot();
      expect(ownRoot1, "P1 and P2 agree on the tree root").to.equal(ownRoot2);

      for (const probe of DIRECTION_PROBES) {
        const id = `RECONP_${probe}`;
        const result = rust.get(id) as RustResult;
        expect(result.ok, `${id} aborted: ${result.cause}`).to.equal(true);

        const r2 = p2Probe(leaves, index, probe);
        const r1 = p1Probe(leaves, index, probe);

        if (probe === "SHORT" || probe === "LONG") {
          // The two forbidden lengths REFUSE in all three, with the same cause.
          expect(r2.refused, `${probe} P2 cause`).to.equal("WitnessLengthNotD");
          expect(r1.refused, `${probe} P1 cause`).to.equal("WitnessLengthNotD");
          expect(field(result, "refused", id), `${probe} P3 cause`).to.match(
            /^WitnessLengthNotD/
          );
          continue;
        }

        const matches = field(result, "matches", id);
        const p3Root = field(result, "root", id);
        const shouldMatch = probe === "NONE";

        // Each producer judged ITS OWN reconstruction against ITS OWN root.
        expect(r2.root === ownRoot2, `${probe}: P2 own verdict`).to.equal(
          shouldMatch
        );
        expect(r1.root === ownRoot1, `${probe}: P1 own verdict`).to.equal(
          shouldMatch
        );
        expect(matches, `${probe}: P3 own verdict`).to.equal(
          shouldMatch ? "1" : "0"
        );

        // And the three computed the SAME value, honest or not.
        expect(hex(r2.root as bigint), `${probe}: P1 vs P2 value`).to.equal(
          hex(r1.root as bigint)
        );
        expect(p3Root, `${probe}: P3 value`).to.equal(hex(r2.root as bigint));
      }
    });
  });

  describe("T-20 — the REAL verifier refuses an intermediate as accepted root", () => {
    it("P3 verifies through its own door against roots it derives itself", () => {
      for (const level of [0, 1, 9, 17, 18]) {
        const id = `VERIFY_${level}`;
        const result = rust.get(id) as RustResult;
        expect(result.ok, `${id} aborted: ${result.cause}`).to.equal(true);
        const accepted = field(result, "accepted", id);
        const calls = field(result, "calls", id);
        const offeredIsRoot = field(result, "offeredisroot", id);

        if (level === 18) {
          expect(
            offeredIsRoot,
            `${id}: level 18 offers the honest root`
          ).to.equal("1");
          expect(accepted, `${id}: the honest root is accepted`).to.equal("1");
        } else {
          expect(
            offeredIsRoot,
            `${id}: an intermediate must not equal the root`
          ).to.equal("0");
          expect(
            accepted,
            `${id}: an intermediate must NOT be accepted`
          ).to.equal("0");
        }
        // Either way the verifier did the full fold: no early exit.
        expect(calls, `${id}: exactly d evaluations`).to.equal("18");
      }
    });

    it("P1 and P2 refuse every intermediate through their real verifiers", () => {
      const leaves = SCENARIO_LEAVES.n5;
      const index = 3;

      const p2 = buildP2(leaves);
      const own2 = p2.membershipWitness(index).siblings;
      const root2 = p2.root();
      let cur2 = leaves[index];
      for (let h = 0; h < 18; h++) {
        const bit = (index >> h) & 1;
        cur2 = bit === 0 ? hNode(cur2, own2[h]) : hNode(own2[h], cur2);
        if (h < 17) {
          expect(
            verifyMembership(leaves[index], index, own2, cur2),
            `P2 intermediate at level ${h} must not verify`
          ).to.equal(false);
        }
      }
      expect(cur2, "the final fold IS the root").to.equal(root2);
      expect(
        verifyMembership(leaves[index], index, own2, root2),
        "P2 accepts the honest root"
      ).to.equal(true);

      const p1 = buildP1(leaves);
      const own1 = p1.witnessAt(index).path;
      const root1 = p1.currentRoot();
      let cur1 = leaves[index];
      for (let h = 0; h < 18; h++) {
        const bit = (index >> h) & 1;
        cur1 =
          bit === 0
            ? referenceNodeHash(cur1, own1[h])
            : referenceNodeHash(own1[h], cur1);
        if (h < 17) {
          expect(
            referenceVerifyMembership(leaves[index], index, own1, cur1),
            `P1 intermediate at level ${h} must not verify`
          ).to.equal(false);
        }
      }
      expect(cur1).to.equal(root1);
      expect(
        referenceVerifyMembership(leaves[index], index, own1, root1),
        "P1 accepts the honest root"
      ).to.equal(true);
    });
  });

  // =========================================================================
  // T-38 — the door across three languages, with ACTUAL history
  // =========================================================================

  describe("T-38 — the test-only door agrees across three languages", () => {
    it("whole-state agreement at every sampled n, every history entry compared", () => {
      for (const n of DOOR_SAMPLE) {
        const result = rust.get(`DOOR_${n}`) as RustResult;
        expect(result.ok, `DOOR_${n} refused: ${result.cause}`).to.equal(true);

        const door2 = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
          PREFIX_LEAF,
          n
        );
        const door1 = testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, n);
        const s2 = p2State(door2);
        const s1 = p1State(door1);

        expectStatesAgree(s1, s2, `DOOR_${n} P1 vs P2`);
        expectRustStateAgrees(s2, result, "", `DOOR_${n}`);

        // The ACTUAL retained history is exactly n copies — not n + 1, not n - 1.
        const actual2 = p2Internals(door2).history;
        const actual1 = p1Internals(door1).leaves;
        expect(actual2.length, `DOOR_${n} P2 history length`).to.equal(n);
        expect(actual1.length, `DOOR_${n} P1 row length`).to.equal(n);
        for (let i = 0; i < n; i++) {
          expect(actual2[i], `DOOR_${n} P2 history[${i}]`).to.equal(
            PREFIX_LEAF
          );
          expect(actual1[i], `DOOR_${n} P1 row[${i}]`).to.equal(PREFIX_LEAF);
        }
        expect(field(result, "hrle", `DOOR_${n}`)).to.equal(
          historyRle(new Array(n).fill(PREFIX_LEAF))
        );
      }
    });

    it("n beyond capacity is REFUSED in all three languages", () => {
      const result = rust.get("DOOR_OVER") as RustResult;
      expect(result.ok, "P3 must refuse n = 262145").to.equal(false);
      expect(result.cause, "P3 cause").to.equal("IndexOutOfRange");

      expect(() =>
        __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262145)
      ).to.throw(Psr1V1TreeRefusal);
      expect(() =>
        testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262145)
      ).to.throw(ReferenceTreeRefusal);
    });
  });

  // =========================================================================
  // T-24 / T-36 — the capacity boundary across the process boundary
  // =========================================================================

  describe("T-24 / T-36 — the boundary across the process boundary", () => {
    it("all three run the real core through 262142, 262143 and the full refusal", function () {
      this.timeout(900000);
      const result = rust.get("BND") as RustResult;
      expect(result.ok, `BND refused: ${result.cause}`).to.equal(true);

      const p2 = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      const p1 = testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262142);

      // --- the derived starting state ----------------------------------------
      const start2 = p2State(p2);
      expectStatesAgree(p1State(p1), start2, "boundary start P1 vs P2");
      expectRustStateAgrees(start2, result, "start.", "boundary start");
      expect(
        field(result, "prefixuniform", "BND"),
        "P3 checked every prefix entry"
      ).to.equal("UNIFORM");
      expect(start2.hlen, "the prefix history length").to.equal("262142");

      // --- from 262142: index 262142, ZERO carries ---------------------------
      expect(p2.append(BOUNDARY_LEAF_A), "P2 index").to.equal(262142);
      expect(p1.appendCommitment(BOUNDARY_LEAF_A), "P1 index").to.equal(262142);
      expect(field(result, "a.index", "BND")).to.equal("262142");
      expect(field(result, "a.carries", "BND")).to.equal("0");
      const afterA2 = p2State(p2);
      expectStatesAgree(p1State(p1), afterA2, "after L_a P1 vs P2");
      expectRustStateAgrees(afterA2, result, "a.", "after L_a");

      // --- from 262143: 18 carries, final carry at level 18 ------------------
      expect(p2.append(BOUNDARY_LEAF_B), "P2 index").to.equal(262143);
      expect(p1.appendCommitment(BOUNDARY_LEAF_B), "P1 index").to.equal(262143);
      expect(field(result, "b.index", "BND")).to.equal("262143");
      expect(field(result, "b.carries", "BND")).to.equal("18");
      const afterB2 = p2State(p2);
      expectStatesAgree(p1State(p1), afterB2, "after L_b P1 vs P2");
      expectRustStateAgrees(afterB2, result, "b.", "after L_b");

      expect(afterB2.occ, "level 18 only").to.equal("0000000000000000001");
      const level18 = p2.frontierLevels()[18];
      expect(level18, "the final carry destination").to.not.equal(undefined);
      expect(field(result, "b.level18", "BND")).to.equal(
        hex(level18 as bigint)
      );
      expect(hex(p2.root()), "a full root IS level 18").to.equal(
        hex(level18 as bigint)
      );
      expect(field(result, "b.rootcalls", "BND")).to.equal("0");

      // The carry chain, derived independently from the doubling recurrence.
      const doubling: bigint[] = [PREFIX_LEAF];
      while (doubling.length < 19) {
        const below = doubling[doubling.length - 1];
        doubling.push(referenceNodeHash(below, below));
      }
      let carried = referenceNodeHash(BOUNDARY_LEAF_A, BOUNDARY_LEAF_B);
      for (let h = 1; h <= 17; h++) {
        carried = referenceNodeHash(doubling[h], carried);
      }
      expect(hex(carried), "the independently derived level-18 value").to.equal(
        hex(level18 as bigint)
      );

      // --- the refusals, WHOLE STATE unchanged each time ---------------------
      expect(field(result, "r1.cause", "BND")).to.equal("TreeFull");
      expect(field(result, "r1.atomic", "BND")).to.equal("UNCHANGED");
      expect(field(result, "r2.cause", "BND")).to.equal("TreeFull");
      expect(field(result, "r2.atomic", "BND")).to.equal("UNCHANGED");
      expect(field(result, "nc.cause", "BND")).to.equal("NonCanonicalLeaf");
      expect(field(result, "nc.atomic", "BND")).to.equal("UNCHANGED");

      const whole2 = p2WholeState(p2);
      const whole1 = p1WholeState(p1);
      for (const attempt of [1, 2]) {
        let caught: unknown;
        try {
          p2.append(BOUNDARY_LEAF_C);
        } catch (e) {
          caught = e;
        }
        expect(
          (caught as Psr1V1TreeRefusal).refusal,
          `P2 attempt ${attempt}`
        ).to.equal("TreeFull");
        expect(p2WholeState(p2), `P2 whole state after ${attempt}`).to.equal(
          whole2
        );

        let refCaught: unknown;
        try {
          p1.appendCommitment(BOUNDARY_LEAF_C);
        } catch (e) {
          refCaught = e;
        }
        expect(
          (refCaught as ReferenceTreeRefusal).reason,
          `P1 attempt ${attempt}`
        ).to.equal("TreeFull");
        expect(p1WholeState(p1), `P1 whole state after ${attempt}`).to.equal(
          whole1
        );
      }
      let bothCaught: unknown;
      try {
        p2.append(PSR1_V1_BN254_FR_MODULUS);
      } catch (e) {
        bothCaught = e;
      }
      expect((bothCaught as Psr1V1TreeRefusal).refusal, "P2 order").to.equal(
        "NonCanonicalLeaf"
      );
      expect(p2WholeState(p2)).to.equal(whole2);

      // --- the history tail, from the ACTUAL retained arrays -----------------
      expect(field(result, "tail.a", "BND")).to.equal(hex(BOUNDARY_LEAF_A));
      expect(field(result, "tail.b", "BND")).to.equal(hex(BOUNDARY_LEAF_B));
      expect(
        field(result, "lc", "BND"),
        "the refused leaf is nowhere"
      ).to.equal("ABSENT");

      const actual2 = p2Internals(p2).history;
      const actual1 = p1Internals(p1).leaves;
      expect(actual2.length, "P2 history length").to.equal(262144);
      expect(actual1.length, "P1 row length").to.equal(262144);
      expect(actual2[262142]).to.equal(BOUNDARY_LEAF_A);
      expect(actual2[262143]).to.equal(BOUNDARY_LEAF_B);
      expect(actual1[262142]).to.equal(BOUNDARY_LEAF_A);
      expect(actual1[262143]).to.equal(BOUNDARY_LEAF_B);
      expect(
        actual2.indexOf(BOUNDARY_LEAF_C),
        "the refused leaf entered no position"
      ).to.equal(-1);
      expect(actual1.indexOf(BOUNDARY_LEAF_C)).to.equal(-1);
      // The prefix is still exactly the submitted leaf, checked not assumed.
      expect(historyRle(actual2)).to.equal(
        `262142*${hex(PREFIX_LEAF)},1*${hex(BOUNDARY_LEAF_A)},1*${hex(
          BOUNDARY_LEAF_B
        )}`
      );
      expect(historyRle(actual1)).to.equal(historyRle(actual2));
    });

    it("witnesses on the boundary state agree across three languages", function () {
      this.timeout(900000);
      const p2 = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        262142
      );
      p2.append(BOUNDARY_LEAF_A);
      p2.append(BOUNDARY_LEAF_B);
      const p1 = testOnlyFrontierFromRepeatedLeafPrefix(PREFIX_LEAF, 262142);
      p1.appendCommitment(BOUNDARY_LEAF_A);
      p1.appendCommitment(BOUNDARY_LEAF_B);

      for (const index of [7, 262142, 262143]) {
        const id = `BNDWIT_${index}`;
        const result = rust.get(id) as RustResult;
        expect(result.ok, `${id} refused: ${result.cause}`).to.equal(true);

        const w2 = p2.membershipWitness(index);
        const w1 = p1.witnessAt(index);
        expect(w1.path.map(hex), `${id} P1 vs P2`).to.deep.equal(
          w2.siblings.map(hex)
        );
        expect(w1.digits, `${id} digits`).to.deep.equal(w2.bits);

        const p3Siblings = field(result, "sibs", id).split(",");
        const p3Bits = field(result, "bits", id);
        expect(p3Siblings.length).to.equal(18);
        for (let h = 0; h < 18; h++) {
          expect(p3Siblings[h], `${id} P3 sibling ${h}`).to.equal(
            hex(w2.siblings[h])
          );
          expect(p3Bits[h], `${id} P3 bit ${h}`).to.equal(
            String((index >> h) & 1)
          );
        }
        expect(field(result, "root", id), `${id} P3 root`).to.equal(
          hex(w2.root)
        );
      }
    });
  });

  // =========================================================================
  // T-35 — the corpus, compared ONLY AFTER live tri-producer agreement (F-04)
  // =========================================================================

  describe("T-35 — the corpus, after live tri-producer agreement", () => {
    // =====================================================================
    // THE COMPLETE LIVE GATE
    //
    // One operation, covering EVERY semantic observation tree.json carries. It reads
    // NO corpus, compares P1, P2 and P3 live results structurally rather than by
    // root-only summaries, and THROWS on the first divergence. Only a successful
    // return authorizes corpus access.
    //
    // Each check records the corpus FIELD PATHS it covers, and a path is recorded ONLY
    // after the check that validates it has succeeded — `covered.add` is never a
    // substitute for an agreement check. A separate assertion then requires that
    // coverage to account for every semantic leaf path the P1 emission actually
    // contains, so a new corpus family cannot be added without extending the gate.
    // The corpus schema, not a comment, is the source of truth for the mapping.
    // =====================================================================

    /** Where a deliberate divergence may be injected, for the non-vacuity proofs. */
    interface GateInjection {
      /** Replace one keyed field of one Rust result. */
      readonly rustField?: { id: string; key: string; value: string };
      /** Perturb P2's observed frontier root. */
      readonly divergeP2Root?: boolean;
      /** Perturb P2's observed witness root. */
      readonly divergeP2WitnessRoot?: boolean;
      /** Perturb P2's observed empty-chain entry. */
      readonly divergeP2EmptyEntry?: boolean;
      /** Perturb P2's observed boundary level-18 value. */
      readonly divergeP2Boundary?: boolean;
    }

    function rustResultFor(
      id: string,
      injection: GateInjection | undefined
    ): RustResult {
      const base = rust.get(id);
      if (base === undefined) {
        throw new Error(`live gate: no Rust result for ${id}`);
      }
      const inject = injection?.rustField;
      if (inject === undefined || inject.id !== id) return base;
      const kv = new Map(base.kv);
      kv.set(inject.key, inject.value);
      return { ok: base.ok, kv, cause: base.cause };
    }

    /**
     * Compare every semantic observation the corpus carries, live, across P1/P2/P3.
     *
     * Throws on the FIRST divergence. Returns the set of corpus field paths covered.
     */
    function runCompleteLiveGate(injection?: GateInjection): Set<string> {
      const covered = new Set<string>();
      const same = (what: string, a: string, b: string): void => {
        if (a !== b) {
          throw new Error(
            `COMPLETE LIVE GATE FAILED — ${what}\n  left:  ${a}\n  right: ${b}`
          );
        }
      };

      // ---- shape.depth / capacity / emptyTableLength -----------------------
      const shape = rustResultFor("SHAPE", injection);
      const p3Depth = shape.kv.get("depth") ?? "";
      const p3Capacity = shape.kv.get("capacity") ?? "";
      same("shape.depth P3 vs P2", p3Depth, String(PSR1_V1_TREE_DEPTH));
      same(
        "shape.depth P1 vs P2",
        String(REFERENCE_TREE_DEPTH),
        String(PSR1_V1_TREE_DEPTH)
      );
      covered.add("shape.depth");
      same(
        "shape.capacity P3 vs P2",
        p3Capacity,
        String(PSR1_V1_TREE_CAPACITY)
      );
      same(
        "shape.capacity P1 vs P2",
        String(REFERENCE_TREE_CAPACITY),
        String(PSR1_V1_TREE_CAPACITY)
      );
      covered.add("shape.capacity");
      same(
        "shape.emptyTableLength P3 vs P2",
        shape.kv.get("tablelen") ?? "",
        "19"
      );
      same(
        "shape.emptyTableLength P1 vs P2",
        String(REFERENCE_EMPTY_CHAIN_LENGTH),
        "19"
      );
      covered.add("shape.emptyTableLength");

      // ---- shape.witnessLength — an ACTUAL live witness from each producer --
      const shapeWitness = rustResultFor("CORPUS_WITNESS_0", injection);
      const shapeP3Sibs = (shapeWitness.kv.get("sibs") ?? "").split(",");
      const shapeT2 = buildP2(CORPUS_WITNESS_LEAVES);
      const shapeT1 = buildP1(CORPUS_WITNESS_LEAVES);
      same(
        "shape.witnessLength P2 equals the agreed depth",
        String(shapeT2.membershipWitness(0).siblings.length),
        p3Depth
      );
      same(
        "shape.witnessLength P1 equals the agreed depth",
        String(shapeT1.witnessAt(0).path.length),
        p3Depth
      );
      same(
        "shape.witnessLength P3 equals the agreed depth",
        String(shapeP3Sibs.length),
        p3Depth
      );
      covered.add("shape.witnessLength");

      // ---- shape.firstValidAppendPosition — the first append really returns 0 ----
      const firstT2 = new Psr1V1CommitmentTree();
      const firstT1 = new ReferenceCommitmentTree();
      same(
        "shape.firstValidAppendPosition P2",
        String(firstT2.append(CORPUS_FRONTIER_LEAVES[0])),
        "0"
      );
      same(
        "shape.firstValidAppendPosition P1",
        String(firstT1.appendCommitment(CORPUS_FRONTIER_LEAVES[0])),
        "0"
      );
      same(
        "shape.firstValidAppendPosition P3",
        rustResultFor("CORPUS_FRONTIER_1", injection).kv.get("indices") ?? "",
        "0"
      );
      covered.add("shape.firstValidAppendPosition");

      // ---- emptyTable — all 19 entries, three languages, entry by entry ----
      const emptyResult = rustResultFor("EMPTY", injection);
      const p3Table = (emptyResult.kv.get("table") ?? "").split(",");
      const p2Table = computePsr1V1EmptyTable().map(hex);
      const p1Table = referenceEmptyChain().map(hex);
      same("emptyTable length P3", String(p3Table.length), "19");
      same("emptyTable length P1", String(p1Table.length), "19");
      same("emptyTable length P2", String(p2Table.length), "19");
      for (let h = 0; h < 19; h++) {
        const observed2 =
          injection?.divergeP2EmptyEntry === true && h === 7
            ? hex(3n)
            : p2Table[h];
        same(`emptyTable[${h}] P1 vs P2`, p1Table[h], observed2);
        same(`emptyTable[${h}] P3 vs P2`, p3Table[h], observed2);
        covered.add(`emptyTable[${h}]`);
      }

      // ---- v17FrontierRows -------------------------------------------------
      for (let r = 0; r < CORPUS_FRONTIER_COUNTS.length; r++) {
        const n = CORPUS_FRONTIER_COUNTS[r];
        const leaves = CORPUS_FRONTIER_LEAVES.slice(0, n);
        const result = rustResultFor(`CORPUS_FRONTIER_${n}`, injection);
        const s2 = p2State(buildP2(leaves));
        const s1 = p1State(buildP1(leaves));
        const observed2: SemanticState =
          injection?.divergeP2Root === true ? { ...s2, root: hex(1n) } : s2;
        for (const key of SEMANTIC_KEYS) {
          same(`v17[${r}] (n=${n}) P1 vs P2 ${key}`, s1[key], observed2[key]);
          same(
            `v17[${r}] (n=${n}) P3 vs P2 ${key}`,
            result.kv.get(key) ?? "",
            observed2[key]
          );
        }
        same(`v17[${r}] n`, observed2.idx, String(n));
        covered.add(`v17FrontierRows[${r}].n`);
        covered.add(`v17FrontierRows[${r}].occupancy`);
        covered.add(`v17FrontierRows[${r}].root`);
        // definedLevels is the level/value pairing that `occ` and `lvl` carry jointly:
        // `occ` fixes WHICH levels are defined, `lvl` their values in level order.
        const definedCount = observed2.occ
          .split("")
          .filter((c) => c === "1").length;
        same(
          `v17[${r}] defined level count matches the value list`,
          String(observed2.lvl === "" ? 0 : observed2.lvl.split(",").length),
          String(definedCount)
        );
        for (let d = 0; d < definedCount; d++) {
          covered.add(`v17FrontierRows[${r}].definedLevels[${d}].level`);
          covered.add(`v17FrontierRows[${r}].definedLevels[${d}].value`);
        }
      }

      // ---- the corpus witness tree's RETAINED HISTORY, all THREE producers ----
      //
      // All five witness rows are taken over ONE tree, so its retained leaf sequence
      // is established once, in FULL, before any row's leaf field can be marked
      // covered. The agreed sequence returned here is what the per-row leaf check
      // compares against, so the coverage marker is causally downstream of the
      // agreement: if any producer disagrees this throws and no row is reached.
      //
      // P3's evidence is the EXISTING lossless `hrle` transport on the 11-leaf tree.
      // Length alone would not do: `hlen` is invariant under a changed entry, which
      // is exactly the escape this closes.
      const witnessSequence = CORPUS_WITNESS_LEAVES.map(hex);
      const witnessSequenceCsv = witnessSequence.join(",");

      // The Rust 11-leaf result is only usable here if it really is this scenario.
      // That is AUTHENTICATED, not assumed from the case name: the leaf arrays must
      // match, and the envelope line actually submitted must carry that sequence.
      same(
        "corpus witness tree equals the Rust 11-leaf scenario",
        SCENARIO_LEAVES.n11.map(hex).join(","),
        witnessSequenceCsv
      );
      const submittedN11 = submittedEnvelope
        .split("\n")
        .filter((line) => line.startsWith("TREE_n11|"));
      same("TREE_n11 submitted exactly once", String(submittedN11.length), "1");
      same(
        "TREE_n11 carries the corpus witness sequence",
        submittedN11[0],
        `TREE_n11|TREE|${witnessSequenceCsv}`
      );

      const witnessHistoryP3 = rustResultFor("TREE_n11", injection);
      const expectedWitnessRle = historyRle(CORPUS_WITNESS_LEAVES);
      const historyT2 = buildP2(CORPUS_WITNESS_LEAVES);
      const historyT1 = buildP1(CORPUS_WITNESS_LEAVES);
      const p2Row = p2Internals(historyT2).history;
      const p1Row = p1Internals(historyT1).leaves;

      same(
        "witness tree P2 retained length",
        String(p2Row.length),
        String(CORPUS_WITNESS_LEAVES.length)
      );
      same(
        "witness tree P1 retained length",
        String(p1Row.length),
        String(CORPUS_WITNESS_LEAVES.length)
      );
      same(
        "witness tree P3 retained length",
        witnessHistoryP3.kv.get("hlen") ?? "",
        String(CORPUS_WITNESS_LEAVES.length)
      );
      // The ENTIRE sequence, entry by entry, in P1 and P2.
      for (let i = 0; i < CORPUS_WITNESS_LEAVES.length; i++) {
        same(
          `witness tree P2 retained[${i}]`,
          hex(p2Row[i]),
          witnessSequence[i]
        );
        same(
          `witness tree P1 retained[${i}]`,
          hex(p1Row[i]),
          witnessSequence[i]
        );
      }
      // And the complete LOSSLESS encoding in all three, so corruption at ANY
      // position — including indices 0, 1, 2, 5 and 10 — is caught here.
      same(
        "witness tree P2 retained history",
        historyRle(p2Row),
        expectedWitnessRle
      );
      same(
        "witness tree P1 retained history",
        historyRle(p1Row),
        expectedWitnessRle
      );
      same(
        "witness tree P3 retained history",
        witnessHistoryP3.kv.get("hrle") ?? "",
        expectedWitnessRle
      );

      // Only now is there an AGREED sequence, and only it supplies leaf expectations.
      const agreedWitnessSequence: readonly string[] = witnessSequence;

      // ---- v18WitnessRows — siblings, BITS, ROOT, leaf and index -----------
      for (let r = 0; r < CORPUS_WITNESS_INDICES.length; r++) {
        const index = CORPUS_WITNESS_INDICES[r];
        const result = rustResultFor(`CORPUS_WITNESS_${index}`, injection);
        const t2 = buildP2(CORPUS_WITNESS_LEAVES);
        const t1 = buildP1(CORPUS_WITNESS_LEAVES);
        const w2 = t2.membershipWitness(index);
        const w1 = t1.witnessAt(index);

        const sibs2 = w2.siblings.map(hex);
        const sibs1 = w1.path.map(hex);
        const p3Sibs = (result.kv.get("sibs") ?? "").split(",");
        same(`v18[${r}] P3 sibling count`, String(p3Sibs.length), "18");
        for (let h = 0; h < 18; h++) {
          same(`v18[${r}] sibling ${h} P1 vs P2`, sibs1[h], sibs2[h]);
          same(`v18[${r}] sibling ${h} P3 vs P2`, p3Sibs[h], sibs2[h]);
          covered.add(`v18WitnessRows[${r}].siblings[${h}]`);
        }

        // DIRECTION BITS, element by element — the omission the recheck exploited.
        const p3Bits = result.kv.get("bits") ?? "";
        same(`v18[${r}] P3 bit count`, String(p3Bits.length), "18");
        for (let h = 0; h < 18; h++) {
          same(
            `v18[${r}] bit ${h} P1 vs P2`,
            String(w1.digits[h]),
            String(w2.bits[h])
          );
          same(`v18[${r}] bit ${h} P3 vs P2`, p3Bits[h], String(w2.bits[h]));
          same(
            `v18[${r}] bit ${h} is the digit the INDEX dictates`,
            String(w2.bits[h]),
            String((index >> h) & 1)
          );
        }
        covered.add(`v18WitnessRows[${r}].bits`);

        // WITNESS ROOT — the second omission.
        const root2 =
          injection?.divergeP2WitnessRoot === true ? hex(5n) : hex(w2.root);
        same(`v18[${r}] root P1 vs P2`, hex(w1.root), root2);
        same(`v18[${r}] root P3 vs P2`, result.kv.get("root") ?? "", root2);
        covered.add(`v18WitnessRows[${r}].root`);

        same(`v18[${r}] leafIndex`, String(w2.leafIndex), String(index));
        covered.add(`v18WitnessRows[${r}].leafIndex`);
        // The expectation is the sequence P1, P2 AND P3 already agreed on above, so
        // this binding cannot succeed on a sequence only two of them hold.
        same(
          `v18[${r}] leaf P2 retained at the index`,
          hex(p2Internals(t2).history[index]),
          agreedWitnessSequence[index]
        );
        same(
          `v18[${r}] leaf P1 retained at the index`,
          hex(p1Internals(t1).leaves[index]),
          agreedWitnessSequence[index]
        );
        covered.add(`v18WitnessRows[${r}].leaf`);
      }

      // ---- v19CapacityRows -------------------------------------------------
      for (let r = 0; r < CORPUS_PREDICATE_NUMERALS.length; r++) {
        const n = CORPUS_PREDICATE_NUMERALS[r];
        const result = rustResultFor(`ADM_${n}`, injection);
        const p2Answer = psr1V1AppendIndexAdmissible(n);
        const p1Answer = referenceAdmitsAppendAt(n);
        same(`v19[${r}] (n=${n}) P1 vs P2`, String(p1Answer), String(p2Answer));
        same(
          `v19[${r}] (n=${n}) P3 vs P2`,
          result.kv.get("admissible") ?? "",
          p2Answer ? "1" : "0"
        );
        covered.add(`v19CapacityRows[${r}].nextAppendIndex`);
        covered.add(`v19CapacityRows[${r}].admissible`);
      }

      // ---- n07DirectionRows — the convention negatives, three languages -----
      const n07Leaf = CORPUS_N07_LEAVES[CORPUS_N07_INDEX];
      const n07T2 = buildP2(CORPUS_N07_LEAVES);
      const n07T1 = buildP1(CORPUS_N07_LEAVES);
      const n07Root2 = hex(n07T2.root());
      const n07Root1 = hex(n07T1.currentRoot());
      const own2 = n07T2.membershipWitness(CORPUS_N07_INDEX).siblings;
      const own1 = n07T1.witnessAt(CORPUS_N07_INDEX).path;
      same("n07 root P1 vs P2", n07Root1, n07Root2);
      covered.add("n07DirectionRows[0].root");
      same(
        "n07 leafIndex",
        String(n07T2.membershipWitness(CORPUS_N07_INDEX).leafIndex),
        String(CORPUS_N07_INDEX)
      );
      covered.add("n07DirectionRows[0].leafIndex");

      const n07Cases: Array<[string, string, string]> = [
        ["NONE", "honestReconstruction", "honestMatches"],
        ["INVERTBITS", "invertedBitsReconstruction", "invertedBitsMatches"],
        ["REVERSE", "reversedOrderReconstruction", "reversedOrderMatches"],
      ];
      for (const entry of n07Cases) {
        const probe = entry[0];
        const result = rustResultFor(`CORPUS_N07_${probe}`, injection);

        // Each producer folds with its OWN path; no path crosses producers.
        let value2: bigint;
        let value1: bigint;
        if (probe === "NONE") {
          value2 = reconstructRoot(n07Leaf, CORPUS_N07_INDEX, own2);
          value1 = referenceReconstructRoot(n07Leaf, CORPUS_N07_INDEX, own1);
        } else if (probe === "REVERSE") {
          value2 = reconstructRoot(
            n07Leaf,
            CORPUS_N07_INDEX,
            [...own2].reverse()
          );
          value1 = referenceReconstructRoot(
            n07Leaf,
            CORPUS_N07_INDEX,
            [...own1].reverse()
          );
        } else {
          let cur2 = n07Leaf;
          let cur1 = n07Leaf;
          for (let h = 0; h < 18; h++) {
            const bit = (CORPUS_N07_INDEX >> h) & 1;
            cur2 = bit === 0 ? hNode(own2[h], cur2) : hNode(cur2, own2[h]);
            cur1 =
              bit === 0
                ? referenceNodeHash(own1[h], cur1)
                : referenceNodeHash(cur1, own1[h]);
          }
          value2 = cur2;
          value1 = cur1;
        }

        same(`n07 ${probe} value P1 vs P2`, hex(value1), hex(value2));
        same(
          `n07 ${probe} value P3 vs P2`,
          result.kv.get("root") ?? "",
          hex(value2)
        );
        covered.add(`n07DirectionRows[0].${entry[1]}`);

        // The MATCH VERDICT each producer reached about its OWN root.
        const shouldMatch = probe === "NONE";
        same(
          `n07 ${probe} verdict P2`,
          String(hex(value2) === n07Root2),
          String(shouldMatch)
        );
        same(
          `n07 ${probe} verdict P1`,
          String(hex(value1) === n07Root1),
          String(shouldMatch)
        );
        same(
          `n07 ${probe} verdict P3`,
          result.kv.get("matches") ?? "",
          shouldMatch ? "1" : "0"
        );
        covered.add(`n07DirectionRows[0].${entry[2]}`);
      }

      // ---- n13AppendAfterFullRows — the boundary and its refusals ----------
      const bnd = rustResultFor("BND", injection);
      const b2 = __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        PSR1_V1_TREE_CAPACITY - 2
      );
      const b1 = testOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        REFERENCE_TREE_CAPACITY - 2
      );
      same(
        "n13 prefixLeaf P2",
        hex(p2Internals(b2).history[0]),
        hex(PREFIX_LEAF)
      );
      same(
        "n13 prefixLeaf P1",
        hex(p1Internals(b1).leaves[0]),
        hex(PREFIX_LEAF)
      );
      same(
        "n13 prefix uniform P3",
        bnd.kv.get("prefixuniform") ?? "",
        "UNIFORM"
      );
      covered.add("n13AppendAfterFullRows[0].prefixLeaf");
      same(
        "n13 prefixCountSubmitted",
        String(b2.nextAppendIndex),
        String(PSR1_V1_TREE_CAPACITY - 2)
      );
      covered.add("n13AppendAfterFullRows[0].prefixCountSubmitted");

      const indexA2 = b2.append(BOUNDARY_LEAF_A);
      const indexA1 = b1.appendCommitment(BOUNDARY_LEAF_A);
      same("n13 finalIndexA P1 vs P2", String(indexA1), String(indexA2));
      same(
        "n13 finalIndexA P3 vs P2",
        bnd.kv.get("a.index") ?? "",
        String(indexA2)
      );
      covered.add("n13AppendAfterFullRows[0].finalIndexA");

      const indexB2 = b2.append(BOUNDARY_LEAF_B);
      const indexB1 = b1.appendCommitment(BOUNDARY_LEAF_B);
      same("n13 finalIndexB P1 vs P2", String(indexB1), String(indexB2));
      same(
        "n13 finalIndexB P3 vs P2",
        bnd.kv.get("b.index") ?? "",
        String(indexB2)
      );
      covered.add("n13AppendAfterFullRows[0].finalIndexB");

      const after2 = p2State(b2);
      const after1 = p1State(b1);
      for (const key of SEMANTIC_KEYS) {
        same(`n13 after-append P1 vs P2 ${key}`, after1[key], after2[key]);
        same(
          `n13 after-append P3 vs P2 ${key}`,
          bnd.kv.get(`b.${key}`) ?? "",
          after2[key]
        );
      }
      same("n13 leafCountAfter", after2.idx, String(PSR1_V1_TREE_CAPACITY));
      covered.add("n13AppendAfterFullRows[0].leafCountAfter");
      same("n13 occupancyAfter", after2.occ, "0000000000000000001");
      covered.add("n13AppendAfterFullRows[0].occupancyAfter");

      const level18P2 = b2.frontierLevels()[18];
      if (level18P2 === undefined) {
        throw new Error(
          "COMPLETE LIVE GATE FAILED — n13 levelEighteen: P2 level 18 is undefined"
        );
      }
      const level18P1 = b1.frontierSnapshot()[18];
      if (level18P1 === null) {
        throw new Error(
          "COMPLETE LIVE GATE FAILED — n13 levelEighteen: P1 slot 18 is empty"
        );
      }
      const level18 =
        injection?.divergeP2Boundary === true ? hex(7n) : hex(level18P2);
      same("n13 levelEighteen P1 vs P2", hex(level18P1), level18);
      same(
        "n13 levelEighteen P3 vs P2",
        bnd.kv.get("b.level18") ?? "",
        level18
      );
      covered.add("n13AppendAfterFullRows[0].levelEighteen");
      same("n13 fullRoot P1 vs P2", hex(b1.currentRoot()), after2.root);
      same("n13 fullRoot IS level 18", after2.root, level18);
      covered.add("n13AppendAfterFullRows[0].fullRoot");

      // shape.lastValidAppendPosition — the FINAL valid append actually returned it,
      // in all three producers, and it is capacity - 1 as the agreed capacity says.
      same(
        "shape.lastValidAppendPosition derived from the agreed capacity",
        String(Number(p3Capacity) - 1),
        String(PSR1_V1_TREE_CAPACITY - 1)
      );
      same(
        "shape.lastValidAppendPosition P2 final append",
        String(indexB2),
        String(Number(p3Capacity) - 1)
      );
      same(
        "shape.lastValidAppendPosition P1 final append",
        String(indexB1),
        String(Number(p3Capacity) - 1)
      );
      same(
        "shape.lastValidAppendPosition P3 final append",
        bnd.kv.get("b.index") ?? "",
        String(Number(p3Capacity) - 1)
      );
      covered.add("shape.lastValidAppendPosition");

      // The two refusals, their causes, and the WHOLE state after each.
      const whole2 = p2WholeState(b2);
      const whole1 = p1WholeState(b1);
      const causes2: string[] = [];
      const causes1: string[] = [];
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          b2.append(BOUNDARY_LEAF_C);
          causes2.push("ACCEPTED");
        } catch (e) {
          causes2.push((e as Psr1V1TreeRefusal).refusal);
        }
        try {
          b1.appendCommitment(BOUNDARY_LEAF_C);
          causes1.push("ACCEPTED");
        } catch (e) {
          causes1.push((e as ReferenceTreeRefusal).reason);
        }
        same(
          `n13 whole state after refusal ${attempt + 1} P2`,
          p2WholeState(b2),
          whole2
        );
        same(
          `n13 whole state after refusal ${attempt + 1} P1`,
          p1WholeState(b1),
          whole1
        );
      }
      same("n13 firstRefusal P1 vs P2", causes1[0], causes2[0]);
      same("n13 firstRefusal is TreeFull", causes2[0], "TreeFull");
      same(
        "n13 firstRefusal P3 vs P2",
        bnd.kv.get("r1.cause") ?? "",
        causes2[0]
      );
      same(
        "n13 firstRefusal atomicity P3",
        bnd.kv.get("r1.atomic") ?? "",
        "UNCHANGED"
      );
      covered.add("n13AppendAfterFullRows[0].firstRefusal");
      same("n13 secondRefusal P1 vs P2", causes1[1], causes2[1]);
      same("n13 secondRefusal is TreeFull", causes2[1], "TreeFull");
      same(
        "n13 secondRefusal P3 vs P2",
        bnd.kv.get("r2.cause") ?? "",
        causes2[1]
      );
      same(
        "n13 secondRefusal atomicity P3",
        bnd.kv.get("r2.atomic") ?? "",
        "UNCHANGED"
      );
      covered.add("n13AppendAfterFullRows[0].secondRefusal");

      const afterRefusals2 = p2State(b2);
      const afterRefusals1 = p1State(b1);
      same(
        "n13 leafCountAfterRefusals P1 vs P2",
        afterRefusals1.idx,
        afterRefusals2.idx
      );
      same(
        "n13 leafCountAfterRefusals",
        afterRefusals2.idx,
        String(PSR1_V1_TREE_CAPACITY)
      );
      covered.add("n13AppendAfterFullRows[0].leafCountAfterRefusals");
      same(
        "n13 rootAfterRefusals P1 vs P2",
        afterRefusals1.root,
        afterRefusals2.root
      );
      same("n13 rootAfterRefusals unchanged", afterRefusals2.root, after2.root);
      covered.add("n13AppendAfterFullRows[0].rootAfterRefusals");

      return covered;
    }

    /**
     * Every SEMANTIC leaf path of the P1 emission, so coverage is checked against the
     * schema itself rather than against a list in a comment. Pure metadata — the
     * artifact class, the batch, the role, the producer name and the pinned stack
     * digests — carries no live observation and is excluded by name.
     */
    const METADATA_PATHS = new Set([
      "artifactClass",
      "batch",
      "role",
      "semanticProducer",
      "nemStack.normativeEncodingManifestSha256",
      "nemStack.correctedNemApplicationSha256",
      "nemStack.p4DomExactPredicateRepairSha256",
    ]);

    function semanticFieldPaths(value: unknown, prefix = ""): string[] {
      if (Array.isArray(value)) {
        const out: string[] = [];
        for (let i = 0; i < value.length; i++) {
          out.push(...semanticFieldPaths(value[i], `${prefix}[${i}]`));
        }
        return out;
      }
      if (value !== null && typeof value === "object") {
        const out: string[] = [];
        for (const key of Object.keys(value as Record<string, unknown>)) {
          const path = prefix === "" ? key : `${prefix}.${key}`;
          out.push(
            ...semanticFieldPaths((value as Record<string, unknown>)[key], path)
          );
        }
        return out;
      }
      if (METADATA_PATHS.has(prefix)) return [];
      return [prefix];
    }

    /**
     * Build the corpus from P1, LIVE. P0, P2 and P3 are forbidden as authors, so every
     * semantic value below comes from the reference tree and from nothing else.
     * Emission is deterministic: fixed key order, fixed array order, no timestamp.
     */
    function buildCorpusFromP1(): Record<string, unknown> {
      const emptyTable = referenceEmptyChain().map(hex);

      const v17: unknown[] = [];
      const v17Tree = new ReferenceCommitmentTree();
      const emitFrontierRow = (n: number): void => {
        const snapshot = v17Tree.frontierSnapshot();
        const defined: unknown[] = [];
        for (let h = 0; h < snapshot.length; h++) {
          const value = snapshot[h];
          if (value !== null) defined.push({ level: h, value: hex(value) });
        }
        v17.push({
          n,
          occupancy: snapshot.map((v) => (v === null ? 0 : 1)).join(""),
          definedLevels: defined,
          root: hex(v17Tree.currentRoot()),
        });
      };
      if (CORPUS_FRONTIER_COUNTS.indexOf(0) >= 0) emitFrontierRow(0);
      for (let i = 0; i < 32; i++) {
        v17Tree.appendCommitment(CORPUS_FRONTIER_LEAVES[i]);
        if (CORPUS_FRONTIER_COUNTS.indexOf(i + 1) >= 0) emitFrontierRow(i + 1);
      }

      const v18: unknown[] = [];
      const v18Tree = new ReferenceCommitmentTree();
      for (const leaf of CORPUS_WITNESS_LEAVES) v18Tree.appendCommitment(leaf);
      for (const index of CORPUS_WITNESS_INDICES) {
        const w = v18Tree.witnessAt(index);
        v18.push({
          leafIndex: index,
          leaf: hex(CORPUS_WITNESS_LEAVES[index]),
          siblings: w.path.map(hex),
          bits: w.digits.join(""),
          root: hex(w.root),
        });
      }

      const v19 = CORPUS_PREDICATE_NUMERALS.map((n) => ({
        nextAppendIndex: n,
        admissible: referenceAdmitsAppendAt(n),
      }));

      const n07: unknown[] = [];
      const n07Tree = new ReferenceCommitmentTree();
      const n07Leaves = asymmetricLeaves(3);
      for (const leaf of n07Leaves) n07Tree.appendCommitment(leaf);
      const n07Root = n07Tree.currentRoot();
      const n07Witness = n07Tree.witnessAt(1);
      const honest = referenceReconstructRoot(n07Leaves[1], 1, n07Witness.path);
      let invertedBits = n07Leaves[1];
      for (let h = 0; h < 18; h++) {
        const bit = (1 >> h) & 1;
        invertedBits =
          bit === 0
            ? referenceNodeHash(n07Witness.path[h], invertedBits)
            : referenceNodeHash(invertedBits, n07Witness.path[h]);
      }
      const reversedOrder = referenceReconstructRoot(
        n07Leaves[1],
        1,
        [...n07Witness.path].reverse()
      );
      n07.push({
        leafIndex: 1,
        root: hex(n07Root),
        honestReconstruction: hex(honest),
        invertedBitsReconstruction: hex(invertedBits),
        reversedOrderReconstruction: hex(reversedOrder),
        honestMatches: honest === n07Root,
        invertedBitsMatches: invertedBits === n07Root,
        reversedOrderMatches: reversedOrder === n07Root,
      });

      const n13: unknown[] = [];
      const n13Tree = testOnlyFrontierFromRepeatedLeafPrefix(
        PREFIX_LEAF,
        REFERENCE_TREE_CAPACITY - 2
      );
      const indexA = n13Tree.appendCommitment(BOUNDARY_LEAF_A);
      const indexB = n13Tree.appendCommitment(BOUNDARY_LEAF_B);
      const fullRoot = n13Tree.currentRoot();
      let firstRefusal = "ACCEPTED";
      try {
        n13Tree.appendCommitment(BOUNDARY_LEAF_C);
      } catch (e) {
        firstRefusal = (e as ReferenceTreeRefusal).reason;
      }
      let secondRefusal = "ACCEPTED";
      try {
        n13Tree.appendCommitment(BOUNDARY_LEAF_C);
      } catch (e) {
        secondRefusal = (e as ReferenceTreeRefusal).reason;
      }
      const n13Snapshot = n13Tree.frontierSnapshot();
      const levelEighteen = n13Snapshot[18];
      n13.push({
        prefixLeaf: hex(PREFIX_LEAF),
        prefixCountSubmitted: REFERENCE_TREE_CAPACITY - 2,
        finalIndexA: indexA,
        finalIndexB: indexB,
        leafCountAfter: n13Tree.leafCount,
        occupancyAfter: n13Snapshot.map((v) => (v === null ? 0 : 1)).join(""),
        levelEighteen: levelEighteen === null ? null : hex(levelEighteen),
        fullRoot: hex(fullRoot),
        firstRefusal,
        secondRefusal,
        leafCountAfterRefusals: n13Tree.leafCount,
        rootAfterRefusals: hex(n13Tree.currentRoot()),
      });

      return {
        artifactClass: "PSR1_LITE_V1_B06_TREE",
        batch: "B06",
        role: "COMPARISON_ARTIFACT_NOT_A_SOURCE",
        semanticProducer: "P1_REFERENCE_ONLY",
        nemStack: NEM_STACK,
        shape: {
          depth: REFERENCE_TREE_DEPTH,
          capacity: REFERENCE_TREE_CAPACITY,
          emptyTableLength: REFERENCE_EMPTY_CHAIN_LENGTH,
          witnessLength: REFERENCE_TREE_DEPTH,
          firstValidAppendPosition: 0,
          lastValidAppendPosition: REFERENCE_TREE_CAPACITY - 1,
        },
        emptyTable,
        v17FrontierRows: v17,
        v18WitnessRows: v18,
        v19CapacityRows: v19,
        n07DirectionRows: n07,
        n13AppendAfterFullRows: n13,
      };
    }

    const serialize = (value: unknown): string =>
      `${JSON.stringify(value, null, 2)}\n`;

    let emitted = "";
    let gateCoverage = new Set<string>();
    let emissionSemanticPaths: string[] = [];

    before(function () {
      this.timeout(900000);

      // STEP 1 — the P1-only emission, built with no corpus access whatsoever.
      emitted = serialize(buildCorpusFromP1());
      emissionSemanticPaths = semanticFieldPaths(
        JSON.parse(emitted) as Record<string, unknown>
      );
      expect(
        emissionSemanticPaths.length,
        "the emission must carry semantic observations"
      ).to.be.greaterThan(0);

      // STEP 2, 3 and 4 — live P1, P2 and P3, structurally compared over EVERY
      // semantic observation the emission contains. This THROWS on the first
      // divergence, so the hook fails and no test in this suite runs.
      gateCoverage = runCompleteLiveGate();

      // The gate must account for every semantic leaf path the emission emits. This
      // is what makes "complete" mechanical: adding a corpus family without extending
      // the gate fails here rather than passing silently.
      const uncovered = emissionSemanticPaths.filter(
        (fieldPath) => !gateCoverage.has(fieldPath)
      );
      expect(
        uncovered,
        "every corpus semantic field must have a live tri-producer check"
      ).to.deep.equal([]);

      // STEP 5 — only now is corpus access authorized.
      corpusGatePassed = true;

      if (process.env.PSR1_B06_EMIT_CORPUS === "1") {
        fs.mkdirSync(path.dirname(CORPUS_PATH), { recursive: true });
        fs.writeFileSync(CORPUS_PATH, emitted);
      }
    });

    after(function () {
      // The authorization does not outlive this suite.
      corpusGatePassed = false;
    });

    it("the gate covers EVERY semantic field of the corpus schema", () => {
      const uncovered = emissionSemanticPaths.filter(
        (fieldPath) => !gateCoverage.has(fieldPath)
      );
      expect(uncovered, "uncovered corpus semantic fields").to.deep.equal([]);
      // And the family-level map is complete, named explicitly so a missing family is
      // visible as a named failure rather than only as a path list.
      const families = [
        "shape.",
        "emptyTable[",
        "v17FrontierRows[",
        "v18WitnessRows[",
        "v19CapacityRows[",
        "n07DirectionRows[",
        "n13AppendAfterFullRows[",
      ];
      for (const family of families) {
        expect(
          emissionSemanticPaths.some((f) => f.startsWith(family)),
          `the emission must carry the ${family} family`
        ).to.equal(true);
        expect(
          Array.from(gateCoverage).some((f) => f.startsWith(family)),
          `the gate must cover the ${family} family`
        ).to.equal(true);
      }
      // Specifically the two omissions the recheck exploited.
      for (let r = 0; r < CORPUS_WITNESS_INDICES.length; r++) {
        expect(
          gateCoverage.has(`v18WitnessRows[${r}].bits`),
          `witness row ${r} direction bits must be gated`
        ).to.equal(true);
        expect(
          gateCoverage.has(`v18WitnessRows[${r}].root`),
          `witness row ${r} root must be gated`
        ).to.equal(true);
      }
    });

    /**
     * Run the complete gate under a divergence, with corpus access suppressed, and
     * report what the gate did and whether the corpus was ever reachable.
     *
     * The authorization token is REVOKED for the duration, which is the whole point:
     * a failing gate must leave the read door shut, so "an earlier test failed" is
     * replaced by "the door cannot open".
     */
    function probeDivergence(
      label: string,
      injection: GateInjection
    ): { gateFailed: boolean; reads: number; reachedCorpus: boolean } {
      const restoreDoor = readCorpus;
      const restoreToken = corpusGatePassed;
      const readsBefore = corpusReads;
      let suppressedAttempts = 0;
      corpusGatePassed = false;
      readCorpus = (): string => {
        suppressedAttempts += 1;
        throw new Error("corpus access is suppressed for this proof");
      };
      let gateFailed = false;
      try {
        runCompleteLiveGate(injection);
      } catch (e) {
        gateFailed = true;
        expect(
          (e as Error).message,
          `${label}: the gate must name its own failure`
        ).to.include("COMPLETE LIVE GATE FAILED");
      } finally {
        readCorpus = restoreDoor;
        const reads = corpusReads;
        corpusGatePassed = restoreToken;
        // Recorded before restoring the token so the numbers are the gate's own.
        void reads;
      }
      return {
        gateFailed,
        reads: corpusReads - readsBefore,
        reachedCorpus: suppressedAttempts > 0,
      };
    }

    it("(e) the live gate is COMPLETE WITHOUT the corpus — executable, not asserted", () => {
      const restore = readCorpus;
      const savedToken = corpusGatePassed;
      let suppressedAttempts = 0;
      corpusGatePassed = false;
      readCorpus = (): string => {
        suppressedAttempts += 1;
        throw new Error("corpus access is suppressed for this proof");
      };
      const readsBefore = corpusReads;

      try {
        // With the corpus unreachable AND authorization revoked, the COMPLETE gate
        // still runs to completion and still passes.
        const coverage = runCompleteLiveGate();
        expect(
          coverage.size,
          "the complete gate ran with no corpus"
        ).to.be.greaterThan(0);
        expect(
          suppressedAttempts,
          "the gate never reached for the corpus"
        ).to.equal(0);
        expect(corpusReads, "and made no read through the door").to.equal(
          readsBefore
        );

        // The suppression and the revocation are both real.
        expect(() => readCorpus(CORPUS_PATH)).to.throw("suppressed");
        expect(suppressedAttempts).to.equal(1);
      } finally {
        readCorpus = restore;
        corpusGatePassed = savedToken;
      }

      // And with the door restored but authorization revoked, it still refuses.
      const savedToken2 = corpusGatePassed;
      corpusGatePassed = false;
      try {
        expect(() => readCorpus(CORPUS_PATH)).to.throw(
          "corpus read before complete live tri-producer agreement"
        );
      } finally {
        corpusGatePassed = savedToken2;
      }
    });

    it("MUTATION A — a Rust witness DIRECTION BIT change closes the corpus door", () => {
      // The bounded recheck's first counterexample, verbatim: CORPUS_WITNESS_1's Rust
      // bits go from 100000000000000000 to 000000000000000000 while every sibling
      // stays valid. Previously all 22 tests passed and the corpus was compared.
      const honest = rust.get("CORPUS_WITNESS_1") as RustResult;
      expect(honest.kv.get("bits"), "the honest bit vector").to.equal(
        "100000000000000000"
      );

      const outcome = probeDivergence("MUTATION A", {
        rustField: {
          id: "CORPUS_WITNESS_1",
          key: "bits",
          value: "000000000000000000",
        },
      });
      expect(outcome.gateFailed, "LIVE_GATE_RESULT must be FAIL").to.equal(
        true
      );
      expect(outcome.reads, "CORPUS_READ_COUNT must be 0").to.equal(0);
      expect(
        outcome.reachedCorpus,
        "CORPUS_COMPARISON_REACHED must be NO"
      ).to.equal(false);
    });

    it("MUTATION B — a divergent Rust INVERTBITS direction closes the corpus door", () => {
      // The second counterexample: the Rust direction behaviour for the corpus N-07
      // row diverges. Previously the direction assertion failed while the corpus
      // comparison still ran and passed afterwards.
      const honest = rust.get("CORPUS_N07_INVERTBITS") as RustResult;
      expect(honest.kv.get("root"), "the honest inverted fold").to.not.equal(
        undefined
      );

      // (i) a divergent VALUE
      const byValue = probeDivergence("MUTATION B value", {
        rustField: {
          id: "CORPUS_N07_INVERTBITS",
          key: "root",
          value: hex(123456789n),
        },
      });
      expect(byValue.gateFailed, "LIVE_GATE_RESULT must be FAIL").to.equal(
        true
      );
      expect(byValue.reads, "CORPUS_READ_COUNT must be 0").to.equal(0);
      expect(
        byValue.reachedCorpus,
        "CORPUS_COMPARISON_REACHED must be NO"
      ).to.equal(false);

      // (ii) a divergent VERDICT — the inverted fold claiming it reached the root
      const byVerdict = probeDivergence("MUTATION B verdict", {
        rustField: { id: "CORPUS_N07_INVERTBITS", key: "matches", value: "1" },
      });
      expect(byVerdict.gateFailed).to.equal(true);
      expect(byVerdict.reads).to.equal(0);
      expect(byVerdict.reachedCorpus).to.equal(false);
    });

    /**
     * The corpus witness sequence with exactly ONE retained entry replaced, encoded
     * losslessly the way the Rust transport encodes it.
     *
     * Total length is preserved and every unrelated entry is preserved, so the probe
     * isolates a single corrupted retained leaf — the shape `hlen` alone cannot see.
     */
    function mutatedWitnessHistoryRle(
      index: number,
      replacement: bigint
    ): string {
      const sequence = [...CORPUS_WITNESS_LEAVES];
      sequence[index] = replacement;
      const encoded = historyRle(sequence);
      // The probe must not accidentally change the LENGTH, or it would be caught by
      // `hlen` rather than by the entry comparison under test.
      const lengthOf = (rle: string): number =>
        rle === ""
          ? 0
          : rle
              .split(",")
              .reduce((total, run) => total + Number(run.split("*")[0]), 0);
      expect(
        lengthOf(encoded),
        `probe at ${index} must preserve the retained length`
      ).to.equal(CORPUS_WITNESS_LEAVES.length);
      expect(encoded, `probe at ${index} must actually differ`).to.not.equal(
        historyRle(CORPUS_WITNESS_LEAVES)
      );
      return encoded;
    }

    it("MUTATION C — the Rust RETAINED LEAF counterexample closes the corpus door", () => {
      // The recheck's exact case: TREE_n11's first retained leaf 1 -> 0. Previously
      // the T-36 history assertion failed while the gate PASSED, the read count went
      // to 1, and the corpus comparison executed and passed.
      expect(
        hex(CORPUS_WITNESS_LEAVES[0]),
        "the honest first retained leaf is 1"
      ).to.equal(hex(1n));

      const outcome = probeDivergence("MUTATION C", {
        rustField: {
          id: "TREE_n11",
          key: "hrle",
          value: mutatedWitnessHistoryRle(0, 0n),
        },
      });
      expect(outcome.gateFailed, "LIVE_GATE_RESULT must be FAIL").to.equal(
        true
      );
      expect(outcome.reads, "CORPUS_READ_COUNT must be 0").to.equal(0);
      expect(
        outcome.reachedCorpus,
        "CORPUS_COMPARISON_REACHED must be NO"
      ).to.equal(false);
    });

    it("a Rust retained-leaf corruption at EVERY corpus witness index is caught", () => {
      // Corruption at any index the corpus actually cites must be blocked, not only
      // at position 0. Siblings, bits and roots are left untouched by these probes,
      // so the retained-history check is the only thing that can catch them.
      for (const index of CORPUS_WITNESS_INDICES) {
        const replacement = CORPUS_WITNESS_LEAVES[index] + 1n;
        const outcome = probeDivergence(`retained leaf ${index}`, {
          rustField: {
            id: "TREE_n11",
            key: "hrle",
            value: mutatedWitnessHistoryRle(index, replacement),
          },
        });
        expect(
          outcome.gateFailed,
          `index ${index}: the gate must FAIL`
        ).to.equal(true);
        expect(outcome.reads, `index ${index}: no corpus read`).to.equal(0);
        expect(
          outcome.reachedCorpus,
          `index ${index}: the corpus must be unreachable`
        ).to.equal(false);
      }
    });

    it("a Rust retained LENGTH change is caught as well", () => {
      const shortened = historyRle(CORPUS_WITNESS_LEAVES.slice(0, 10));
      const outcome = probeDivergence("retained length", {
        rustField: { id: "TREE_n11", key: "hrle", value: shortened },
      });
      expect(outcome.gateFailed).to.equal(true);
      expect(outcome.reads).to.equal(0);
      expect(outcome.reachedCorpus).to.equal(false);
    });

    it("the previously OMITTED corpus groups are each non-vacuously gated", () => {
      // One probe per group the recheck named as uncovered, so none of them can be
      // marked covered without actually being compared.
      const probes: Array<[string, GateInjection]> = [
        [
          "witness root (P3)",
          {
            rustField: {
              id: "CORPUS_WITNESS_2",
              key: "root",
              value: hex(999n),
            },
          },
        ],
        ["witness root (P2)", { divergeP2WitnessRoot: true }],
        [
          "empty chain (P3)",
          { rustField: { id: "EMPTY", key: "table", value: hex(1n) } },
        ],
        ["empty chain (P2)", { divergeP2EmptyEntry: true }],
        [
          "boundary level 18 (P3)",
          { rustField: { id: "BND", key: "b.level18", value: hex(2n) } },
        ],
        ["boundary level 18 (P2)", { divergeP2Boundary: true }],
        [
          "boundary refusal cause (P3)",
          {
            rustField: { id: "BND", key: "r1.cause", value: "IndexOutOfRange" },
          },
        ],
        [
          "boundary refusal atomicity (P3)",
          { rustField: { id: "BND", key: "r2.atomic", value: "MUTATED" } },
        ],
        [
          "boundary final index (P3)",
          { rustField: { id: "BND", key: "b.index", value: "262142" } },
        ],
        ["frontier row root (P2)", { divergeP2Root: true }],
        [
          "shape depth (P3)",
          { rustField: { id: "SHAPE", key: "depth", value: "17" } },
        ],
        [
          "shape capacity (P3)",
          { rustField: { id: "SHAPE", key: "capacity", value: "131072" } },
        ],
        [
          "predicate numeral (P3)",
          { rustField: { id: "ADM_262143", key: "admissible", value: "0" } },
        ],
        [
          "witness sibling (P3)",
          {
            rustField: { id: "CORPUS_WITNESS_0", key: "sibs", value: hex(4n) },
          },
        ],
      ];

      for (const entry of probes) {
        const outcome = probeDivergence(entry[0], entry[1]);
        expect(
          outcome.gateFailed,
          `${entry[0]}: the gate must FAIL on this divergence`
        ).to.equal(true);
        expect(outcome.reads, `${entry[0]}: no corpus read`).to.equal(0);
        expect(
          outcome.reachedCorpus,
          `${entry[0]}: the corpus must be unreachable`
        ).to.equal(false);
      }
    });

    it("(b) emission is DETERMINISTIC — re-emitting yields byte-identical JSON", function () {
      this.timeout(900000);
      expect(serialize(buildCorpusFromP1())).to.equal(emitted);
    });

    it("(a) the committed corpus matches P1, read ONLY after the complete gate", () => {
      // Authorization exists only because the complete gate returned successfully in
      // the before hook, over every semantic field of the emission.
      expect(
        corpusGatePassed,
        "the corpus door is open only after the complete live gate"
      ).to.equal(true);
      const uncovered = emissionSemanticPaths.filter(
        (fieldPath) => !gateCoverage.has(fieldPath)
      );
      expect(uncovered, "and only with complete coverage").to.deep.equal([]);
      const committed = readCorpus(CORPUS_PATH);
      expect(corpusReads, "the corpus was read exactly here").to.be.greaterThan(
        0
      );
      expect(committed, "committed corpus drift").to.equal(emitted);
    });

    it("P3 authored nothing in the corpus", () => {
      const parsed = JSON.parse(emitted) as Record<string, unknown>;
      expect(parsed.semanticProducer).to.equal("P1_REFERENCE_ONLY");
      expect(parsed.role).to.equal("COMPARISON_ARTIFACT_NOT_A_SOURCE");
      // Every corpus value reproduces from P1 alone; the builder calls no other
      // producer, asserted over this suite's own source.
      const self = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "psr1_tree_rust_parity.ts"),
        "utf8"
      );
      const builder = self.slice(
        self.indexOf("function buildCorpusFromP1"),
        self.indexOf("const serialize =")
      );
      expect(builder.length).to.be.greaterThan(0);
      expect(builder, "the builder must not call P2").to.not.include(
        "Psr1V1CommitmentTree"
      );
      expect(
        builder,
        "the builder must not read the child's results"
      ).to.not.include("rust.get");
      expect(builder, "the builder must not read the corpus").to.not.include(
        "readFileSync"
      );
    });
  });
});
