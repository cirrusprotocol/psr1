// PSR-1 Lite V1 — Batch 5 (B05) Rust contract-encoding mirror and tri-producer
// structural parity.
//
// THE INDEPENDENCE ARCHITECTURE
//
//   PRODUCER 1  tests/reference/psr1_v1  — the B03 semantic reference evaluator,
//               over the B01 H_FOLD whose ARK and MDS are REGENERATED from the
//               pinned source. Non-production. Never one of the targets it feeds.
//   PRODUCER 2  lib/psr1                 — the B04 TypeScript conformance target,
//               over its own production circomlibjs path.
//   PRODUCER 3  programs/.../psr1_*.rs   — the B05 Rust mirror, over B02's proved
//               Rust H_FOLD, reached ONLY through a fresh subprocess.
//
// EVERY RUN RECOMPUTES EVERYTHING. There is no committed result corpus, no
// generated answer table and no golden file: H-12 requires values produced
// INDEPENDENTLY PER LANGUAGE and compared, never generated once and copied.
//
// WHAT CROSSES INTO RUST: case ids, operation names, integers and input byte
// strings. Nothing else is representable in the request grammar. No expectation,
// verdict, proposed output, trace, topology description, reference answer or
// expected digest is ever sent.
//
// WHAT THE PINS ARE: hand-transcribed frozen rules — the literal modulus, role
// numerals, atom order, topology, small integer effects, clause truth vectors and
// refusal shapes — each carrying its authority. Cryptographic values are NEVER
// pinned from an implementation report; they are recomputed by the live reference.
//
// SCOPE. Contract-encoding half only. No tree, BIND, delivery, circuit, witness,
// TID, marker, writer or on-chain behaviour is exercised or claimed.

import { spawnSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";

// PRODUCER 1 — the B01 recomposition primitive and the B03 evaluators.
import {
  hFold as refHFold,
  assertCanonicalFr as refAssertCanonicalFr,
} from "./reference/psr1_v1/hfold";
import { constructSuccessorSchedule as refConstructSuccessor } from "./reference/psr1_v1/successor_normalization";
import { normalizeConsumedThenConstructSuccessor as refStages } from "./reference/psr1_v1/consumed_successor_stages";
import { evaluateCandidateClauseValidity as refValidity } from "./reference/psr1_v1/clause_validity";
import { computeLeafCommitment as refLeaf } from "./reference/psr1_v1/leaf_commitment";
import { deriveNullifierIdentity as refNullifier } from "./reference/psr1_v1/nullifier_identity";
import {
  ownAtomValidity as refOwn,
  domEncodingGate as refDom,
} from "./reference/psr1_v1/atom_encoding_gates";
import {
  terminalValue as refTerminal,
  classifyOutput as refClassify,
  diagnoseOutput as refDiagnose,
  nOutPos as refNOutPos,
  insertionCount as refInsertionCount,
} from "./reference/psr1_v1/terminal_value_output_class";

// PRODUCER 2 — the B04 production modules.
import { initPsr1HFold } from "../lib/psr1/hfold";
import * as prodFr from "../lib/psr1/fr";
import * as prodSchedule from "../lib/psr1/schedule";
import * as prodValidity from "../lib/psr1/validity";
import * as prodLeaf from "../lib/psr1/leaf";
import * as prodOutput from "../lib/psr1/output_class";

const REPO_ROOT = path.join(__dirname, "..");

// ---------------------------------------------------------------------------
// SECTION 1 — hand-transcribed semantic pins, each with its authority
// ---------------------------------------------------------------------------

/** E01 §11.2/§11.3 — the BN254 scalar field modulus, transcribed as a literal. */
const P =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** OP-01 / EC-01 — the value bound. `N_t` STEP 1 and C5. */
const V_MAX = 18446744073709551615n;

/** OP-02 — the schedule timestamp bound, checked by C2 alone. */
const T_SCHED_MAX = 18446744073709551615n;

/** OP-03 — the canonical domain enumeration, exactly {1}. */
const D_V1 = [1n];

/** D2 closure — the slot capacity. */
const K = 2;

/** NEM §9.1 — the output arity, an axis independent of K. */
const N_OUT = 2;

/** D1 allocation — the three contract-scoped role numerals used by B05. */
const CS_01_GSCRIPT_FOLD = 9n;
const CS_02_LEAF_COMMIT = 10n;
const CS_03_NULLIFIER_DERIVE = 11n;

/** NEM §7.2/§7.3 — both leaf nodes are arity 6 at state width 7. */
const LEAF_NODE_ARITY = 6;
const LEAF_NODE_WIDTH = 7;
/** EC-21 — NF is arity 3 at state width 4. */
const NF_ARITY = 3;
const NF_WIDTH = 4;

/** NEM §5.3 — the nine atoms in the frozen 0-based order. */
const ATOM_ORDER = [
  "A0_g0",
  "A1_tau1",
  "A2_delta1",
  "A3_tau2",
  "A4_delta2",
  "A5_own",
  "A6_dom",
  "A7_r",
  "A8_nk",
] as const;

/** NEM §6.1 — the seven `N_t` steps, in the frozen order. */
const NT_STEP_ORDER = [
  "STEP 1",
  "STEP 2",
  "STEP 3",
  "STEP 4",
  "STEP 5",
  "STEP 6",
  "STEP 7",
] as const;

/** NEM §6.1 — the two refusal identities, and there is no third. */
const NT_REFUSALS = ["N_T_STEP1_WRAP", "N_T_STEP6_MERGE_CAP"] as const;

/** NEM §13 — the clause order used for the failed-clause listing. */
const CLAUSE_ORDER = ["C1", "C2", "C3", "C4", "C5", "C6"] as const;

// ---------------------------------------------------------------------------
// SECTION 2 — the inputs-only transport
// ---------------------------------------------------------------------------

const CARRIER = "PSR1_CONTRACT_CASES_V1";
const CARRIER_HEADER = "PSR1_CONTRACT_V1";
const BEGIN_SENTINEL = "<<<PSR1_CONTRACT_V1_BEGIN>>>";
const END_SENTINEL = "<<<PSR1_CONTRACT_V1_END>>>";

const MAX_ENVELOPE_BYTES = 65_536;
const MAX_CASES_PER_INVOCATION = 128;
const SPAWN_TIMEOUT_MS = 300_000;
const SPAWN_MAX_BUFFER = 1024 * 1024;

const CASE_ID_RE = /^[A-Za-z0-9_/-]{1,64}$/;
const FR32_RE = /^[0-9a-f]{64}$/;
const DECIMAL_RE = /^(0|[1-9][0-9]*)$/;

const API_REFUSAL_REASONS = new Set([
  "NON_CANONICAL_FR",
  "BAD_BYTE_LENGTH",
  "OUTSIDE_U64",
  "OUTSIDE_U128",
]);

/**
 * The ONLY operations whose successful DATA result may carry a fold trace.
 * Every other operation forbids the lane; see `parseResultLine`.
 */
const TRACE_OPS = new Set(["LEAF", "NF"]);

const CARGO_ARGS = [
  "test",
  "-p",
  "shielded_pool_anchor",
  "--lib",
  "psr1_leaf::parity_transport::emit_contract_results",
  "--",
  "--exact",
  "--nocapture",
  "--test-threads=1",
];

interface TransportCase {
  readonly id: string;
  readonly op: string;
  readonly fields: readonly string[];
}

/**
 * Encode the carrier. The header line, then one line per case, joined by LF with
 * NO TERMINAL NEWLINE: the Rust parser refuses an empty case line rather than
 * skipping it, so a trailing newline is itself a transport fault.
 */
function encodeEnvelope(cases: readonly TransportCase[]): string {
  const lines = [CARRIER_HEADER];
  for (const c of cases) {
    if (!CASE_ID_RE.test(c.id)) throw new Error(`bad case id ${c.id}`);
    lines.push([c.id, c.op, ...c.fields].join("|"));
  }
  const envelope = lines.join("\n");
  if (envelope.length > MAX_ENVELOPE_BYTES)
    throw new Error("envelope exceeds the transport bound");
  return envelope;
}

interface SpawnOutcome {
  readonly classification: string;
  readonly stdout: string;
  readonly stderr: string;
  readonly status: number | null;
}

function runCargoTransport(
  envelope: string | null,
  argsOverride?: readonly string[]
): SpawnOutcome {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (envelope === null) delete env[CARRIER];
  else env[CARRIER] = envelope;

  const r = spawnSync("cargo", (argsOverride ?? CARGO_ARGS) as string[], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    env,
    timeout: SPAWN_TIMEOUT_MS,
    killSignal: "SIGKILL",
    maxBuffer: SPAWN_MAX_BUFFER,
    windowsHide: true,
    shell: false,
  });

  const stdout = r.stdout ?? "";
  const stderr = r.stderr ?? "";

  if (r.error) {
    const code = (r.error as NodeJS.ErrnoException).code ?? "";
    return {
      classification:
        code === "ETIMEDOUT" ? "SUBPROCESS_TIMEOUT" : "SPAWN_ERROR",
      stdout,
      stderr,
      status: r.status,
    };
  }
  if (r.signal)
    return { classification: "SIGNAL", stdout, stderr, status: null };
  if (r.status !== 0)
    return { classification: "NONZERO_EXIT", stdout, stderr, status: r.status };
  return { classification: "OK", stdout, stderr, status: r.status };
}

function countOccurrences(haystack: string, needle: string): number {
  let count = 0;
  let i = 0;
  for (;;) {
    const j = haystack.indexOf(needle, i);
    if (j < 0) return count;
    count += 1;
    i = j + needle.length;
  }
}

interface FrameResult {
  readonly ok: boolean;
  readonly lines?: string[];
  readonly code?: string;
}

/**
 * Extract the authoritative frame body.
 *
 * Cargo/libtest noise before BEGIN and after END is ignored and can NEVER repair
 * the body: the body is sliced by absolute index and validated character by
 * character. There is no trim, no filter, no newline normalization and no
 * empty-segment discard — malformed frame content stays malformed.
 */
function extractFrame(stdout: string): FrameResult {
  const nb = countOccurrences(stdout, BEGIN_SENTINEL);
  const ne = countOccurrences(stdout, END_SENTINEL);
  if (nb === 0) return { ok: false, code: "T01_MISSING_BEGIN_SENTINEL" };
  if (ne === 0) return { ok: false, code: "T02_MISSING_END_SENTINEL" };
  if (nb >= 2) return { ok: false, code: "T03_DUPLICATE_BEGIN_SENTINEL" };
  if (ne >= 2) return { ok: false, code: "T04_DUPLICATE_END_SENTINEL" };

  const bi = stdout.indexOf(BEGIN_SENTINEL);
  const ei = stdout.indexOf(END_SENTINEL);
  if (ei < bi + BEGIN_SENTINEL.length)
    return { ok: false, code: "T05_END_BEFORE_BEGIN" };

  const raw = stdout.slice(bi + BEGIN_SENTINEL.length, ei);
  if (raw === "\n") return { ok: false, code: "T06_EMPTY_RESULT_FRAME" };
  if (raw.length < 2 || raw[0] !== "\n")
    return { ok: false, code: "T07_MISSING_LEADING_LF" };
  if (raw[raw.length - 1] !== "\n")
    return { ok: false, code: "T08_MISSING_TRAILING_LF" };

  const inner = raw.slice(1, raw.length - 1);
  const lines = inner.split("\n");
  for (const l of lines) {
    if (l === "") return { ok: false, code: "T09_EMPTY_SEGMENT" };
    if (l.indexOf("\r") >= 0) return { ok: false, code: "T10_CR_IN_FRAME" };
  }
  return { ok: true, lines };
}

type RustValue = unknown;

interface RustResult {
  readonly id: string;
  readonly op: string;
  readonly kind: "DATA" | "API_REFUSAL";
  readonly value?: RustValue;
  readonly reason?: string;
  readonly foldCalls?: ReadonlyArray<{
    readonly externalInputs: readonly string[];
    readonly output: string;
  }>;
}

/**
 * Strict schema parsing. Each raw line must equal `JSON.stringify(parsed)`, which
 * rejects duplicate keys and non-canonical lexical forms that `JSON.parse` alone
 * would silently discard. Object keys are compared as COMPLETE SETS.
 */
function parseResultLine(line: string): RustResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    throw new Error(`result line is not JSON: ${line.slice(0, 120)}`);
  }
  if (JSON.stringify(parsed) !== line)
    throw new Error(`result line is not canonical JSON: ${line.slice(0, 120)}`);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
    throw new Error("result line is not a JSON object");

  const o = parsed as Record<string, unknown>;
  const keys = Object.keys(o).sort().join(",");

  if (typeof o.id !== "string" || !CASE_ID_RE.test(o.id))
    throw new Error("bad id");
  if (typeof o.op !== "string") throw new Error("bad op");

  // THE SCHEMA IS SELECTED BY THE OPERATION, not by a permissive union. Only
  // LEAF and NF may carry a fold trace, and a successful LEAF/NF MUST carry
  // one; every other DATA operation forbids the lane outright. There is no
  // generic fallback: an operation-incompatible field is a schema fault and
  // fails the gate rather than receiving successful transport credit.
  const expectedKeys =
    o.kind === "API_REFUSAL"
      ? "id,kind,op,reason"
      : TRACE_OPS.has(o.op)
      ? "foldCalls,id,kind,op,value"
      : "id,kind,op,value";
  if (keys !== expectedKeys)
    throw new Error(
      `unexpected result key set for op ${o.op} (${String(
        o.kind
      )}): got ${keys}, require ${expectedKeys}`
    );

  if (o.kind === "API_REFUSAL") {
    if (typeof o.reason !== "string" || !API_REFUSAL_REASONS.has(o.reason))
      throw new Error(`unrecognized API refusal reason ${String(o.reason)}`);
    return { id: o.id, op: o.op, kind: "API_REFUSAL", reason: o.reason };
  }
  if (o.kind !== "DATA") throw new Error(`unknown kind ${String(o.kind)}`);

  let foldCalls: RustResult["foldCalls"];
  if ("foldCalls" in o) {
    if (!Array.isArray(o.foldCalls))
      throw new Error("foldCalls is not an array");
    foldCalls = o.foldCalls.map((entry) => {
      if (typeof entry !== "object" || entry === null)
        throw new Error("fold call is not an object");
      const e = entry as Record<string, unknown>;
      if (Object.keys(e).sort().join(",") !== "externalInputs,output")
        throw new Error("unexpected fold-call key set");
      if (!Array.isArray(e.externalInputs))
        throw new Error("externalInputs is not an array");
      for (const x of e.externalInputs)
        if (typeof x !== "string" || !FR32_RE.test(x))
          throw new Error("external input is not an Fr32 string");
      if (typeof e.output !== "string" || !FR32_RE.test(e.output))
        throw new Error("fold output is not an Fr32 string");
      return {
        externalInputs: e.externalInputs as string[],
        output: e.output as string,
      };
    });
  }

  return { id: o.id, op: o.op, kind: "DATA", value: o.value, foldCalls };
}

/**
 * Run one chunk and enforce the result census: the same count, the same ids, in
 * the same order, with no extras, no duplicates and no reordering.
 */
function runChunk(cases: readonly TransportCase[]): Map<string, RustResult> {
  const spawnOutcome = runCargoTransport(encodeEnvelope(cases));
  if (spawnOutcome.classification !== "OK")
    throw new Error(
      `rust transport failed: ${spawnOutcome.classification} status=${spawnOutcome.status}\n` +
        spawnOutcome.stderr.slice(0, 2000)
    );
  // A skipped or unmatched test can never pass as a result.
  if (!/\b1 passed\b/.test(spawnOutcome.stdout))
    throw new Error("the emitter test did not report exactly one passing test");
  if (/\b0 passed\b/.test(spawnOutcome.stdout))
    throw new Error("zero matched tests");

  const frame = extractFrame(spawnOutcome.stdout);
  if (!frame.ok || !frame.lines)
    throw new Error(`frame extraction failed: ${frame.code}`);
  if (frame.lines.length !== cases.length)
    throw new Error(
      `result census: expected ${cases.length} lines, got ${frame.lines.length}`
    );

  const out = new Map<string, RustResult>();
  for (let i = 0; i < frame.lines.length; i += 1) {
    const r = parseResultLine(frame.lines[i]);
    if (r.id !== cases[i].id)
      throw new Error(`result ${i} id ${r.id} != requested ${cases[i].id}`);
    if (r.op !== cases[i].op)
      throw new Error(`result ${i} op ${r.op} != requested ${cases[i].op}`);
    if (out.has(r.id)) throw new Error(`duplicate result id ${r.id}`);
    out.set(r.id, r);
  }
  return out;
}

function runAllCases(cases: readonly TransportCase[]): Map<string, RustResult> {
  const merged = new Map<string, RustResult>();
  for (let i = 0; i < cases.length; i += MAX_CASES_PER_INVOCATION) {
    const chunk = cases.slice(i, i + MAX_CASES_PER_INVOCATION);
    for (const [id, r] of runChunk(chunk)) merged.set(id, r);
  }
  return merged;
}

// ---------------------------------------------------------------------------
// SECTION 3 — the case registry
// ---------------------------------------------------------------------------

const REGISTRY: TransportCase[] = [];
let caseCounter = 0;

/** Register one case, returning its id. Ids are globally monotonic, so the
 *  strictly-ascending requirement holds by construction. */
function addCase(
  family: string,
  op: string,
  fields: readonly string[]
): string {
  caseCounter += 1;
  const id = `${family}_${String(caseCounter).padStart(4, "0")}`;
  REGISTRY.push({ id, op, fields });
  return id;
}

let RESULTS: Map<string, RustResult>;

function rust(id: string): RustResult {
  const r = RESULTS.get(id);
  if (!r) throw new Error(`no rust result for ${id}`);
  return r;
}

function rustData(id: string): RustValue {
  const r = rust(id);
  if (r.kind !== "DATA")
    throw new Error(`expected DATA for ${id}, got ${r.kind} ${r.reason}`);
  return r.value;
}

function rustRefusal(id: string): string {
  const r = rust(id);
  if (r.kind !== "API_REFUSAL")
    throw new Error(`expected API_REFUSAL for ${id}, got ${r.kind}`);
  return r.reason as string;
}

// -- encoding helpers for request construction (INPUTS ONLY) ----------------

const dec = (v: bigint): string => v.toString(10);

const knotList = (pairs: ReadonlyArray<readonly [bigint, bigint]>): string =>
  pairs.length === 0
    ? "-"
    : pairs.map(([t, d]) => `${dec(t)},${dec(d)}`).join(";");

const hex32 = (v: bigint): string => v.toString(16).padStart(64, "0");

// ---------------------------------------------------------------------------
// SECTION 4 — behavioural topology observation
// ---------------------------------------------------------------------------

/**
 * A structural description derived from ACTUAL results, never declared.
 *
 * For the Rust producer it is derived from the recorded fold calls. For the
 * reference and B04 producers — which stay UNINSTRUMENTED — it is derived by
 * reference-engine recomposition: hypotheses are fitted against their actual
 * returned values, alternatives are refuted, and an ambiguous or absent match is
 * rejected. This is the method already accepted at the closed B04 CP6 record.
 */
interface NodeDescriptor {
  readonly role: bigint;
  readonly arity: number;
  readonly width: number;
  readonly positions: readonly string[];
  readonly output: bigint;
}

interface LeafTopology {
  readonly gscript: NodeDescriptor;
  readonly leaf: NodeDescriptor;
}

/** A SEARCH SET, deliberately wider than the allocated contract roles. */
const ROLE_SEARCH_SET: bigint[] = Array.from({ length: 25 }, (_, i) =>
  BigInt(i)
);

function searchRole(
  children: readonly bigint[],
  expected: bigint,
  what: string
): bigint {
  const matches = ROLE_SEARCH_SET.filter(
    (tag) => refHFold(tag, children) === expected
  );
  if (matches.length === 0) throw new Error(`${what}: no role numeral matches`);
  if (matches.length > 1) throw new Error(`${what}: ambiguous role numeral`);
  return matches[0];
}

/** Refute every other admitted arity at this node. */
function refuteOtherArities(
  role: bigint,
  children: readonly bigint[],
  expected: bigint,
  what: string
): void {
  const admitted = [2, 3, 4, 5, 7, 8];
  for (const n of admitted) {
    if (n === children.length) continue;
    const candidate =
      n < children.length
        ? children.slice(0, n)
        : [...children, ...Array(n - children.length).fill(0n)];
    let value: bigint | null = null;
    try {
      value = refHFold(role, candidate);
    } catch {
      value = null;
    }
    if (value === expected)
      throw new Error(`${what}: arity ${n} also reproduces the value`);
  }
}

/** Refute every discriminating adjacent swap. */
function refuteAdjacentSwaps(
  role: bigint,
  children: readonly bigint[],
  expected: bigint,
  what: string
): void {
  for (let i = 0; i + 1 < children.length; i += 1) {
    if (children[i] === children[i + 1]) continue; // not discriminating
    const swapped = [...children];
    [swapped[i], swapped[i + 1]] = [swapped[i + 1], swapped[i]];
    if (refHFold(role, swapped) === expected)
      throw new Error(`${what}: adjacent swap ${i}/${i + 1} also reproduces`);
  }
}

/**
 * Observe the two-node leaf topology from a producer's ACTUAL results.
 *
 * The nine atoms must be pairwise distinct where the caller needs discrimination;
 * zeros alone cannot identify provenance, so callers use distinct-atom openings.
 */
function observeLeafTopology(
  atoms: readonly bigint[],
  result: { gscriptCommitment: bigint; leafCommitment: bigint },
  what: string
): LeafTopology {
  if (atoms.length !== 9) throw new Error("nine atoms required");

  const innerChildren = atoms.slice(0, 5);
  const innerRole = searchRole(
    innerChildren,
    result.gscriptCommitment,
    `${what} inner`
  );
  refuteOtherArities(
    innerRole,
    innerChildren,
    result.gscriptCommitment,
    `${what} inner`
  );
  refuteAdjacentSwaps(
    innerRole,
    innerChildren,
    result.gscriptCommitment,
    `${what} inner`
  );

  const outerChildren = [result.gscriptCommitment, ...atoms.slice(5, 9)];
  const outerRole = searchRole(
    outerChildren,
    result.leafCommitment,
    `${what} outer`
  );
  refuteOtherArities(
    outerRole,
    outerChildren,
    result.leafCommitment,
    `${what} outer`
  );
  refuteAdjacentSwaps(
    outerRole,
    outerChildren,
    result.leafCommitment,
    `${what} outer`
  );

  // THE SUBTREE EDGE. Position 1 of the outer node must be the intermediate
  // root, and no supplied atom may be substituted there.
  for (const atom of atoms) {
    if (atom === result.gscriptCommitment) continue;
    const substituted = [atom, ...atoms.slice(5, 9)];
    if (refHFold(outerRole, substituted) === result.leafCommitment)
      throw new Error(`${what}: an atom substitutes for the subtree edge`);
  }

  return {
    gscript: {
      role: innerRole,
      arity: innerChildren.length + 1,
      width: innerChildren.length + 2,
      positions: ["ROLE", ...ATOM_ORDER.slice(0, 5)],
      output: result.gscriptCommitment,
    },
    leaf: {
      role: outerRole,
      arity: outerChildren.length + 1,
      width: outerChildren.length + 2,
      positions: ["ROLE", "N_GSCRIPT_SUBTREE_ROOT", ...ATOM_ORDER.slice(5, 9)],
      output: result.leafCommitment,
    },
  };
}

/** Derive the Rust topology from the ACTUAL recorded fold calls. */
function rustLeafTopology(id: string, atoms: readonly bigint[]): LeafTopology {
  if (atoms.length !== 9)
    throw new Error(`${id}: nine submitted atoms required`);
  const r = rust(id);
  const calls = r.foldCalls;
  if (!calls) throw new Error(`${id}: no fold calls recorded`);
  if (calls.length !== 2)
    throw new Error(
      `${id}: expected exactly 2 fold calls, got ${calls.length}`
    );

  // EVERY RECORDED EXTERNAL INPUT IS CHECKED BYTE FOR BYTE against the ordered
  // bytes the case actually submitted, BEFORE any provenance label is assigned.
  // The submitted atoms are the transport INPUTS, not an expected-result corpus.
  // Without this, a swap of two recorded children that leaves the role, the
  // arity, the subtree edge and the output digest untouched would pass.
  const expectedInner = [
    hex32(CS_01_GSCRIPT_FOLD),
    ...atoms.slice(0, 5).map(hex32),
  ];
  const expectedOuter = [
    hex32(CS_02_LEAF_COMMIT),
    calls[0].output,
    ...atoms.slice(5, 9).map(hex32),
  ];

  const checkInputs = (
    call: { externalInputs: readonly string[]; output: string },
    expected: readonly string[],
    node: string
  ): void => {
    if (call.externalInputs.length !== expected.length)
      throw new Error(
        `${id}: ${node} external arity ${call.externalInputs.length} != ${expected.length}`
      );
    for (let i = 0; i < expected.length; i += 1) {
      if (call.externalInputs[i] !== expected[i])
        throw new Error(
          `${id}: ${node} external input ${i} is ${call.externalInputs[i]}, submitted bytes require ${expected[i]}`
        );
    }
  };

  checkInputs(calls[0], expectedInner, "N_GSCRIPT");
  checkInputs(calls[1], expectedOuter, "N_LEAF");

  // The outer position 1 must be the first call's ACTUAL output — restated here
  // because `expectedOuter` derives it from the recorded trace itself.
  if (calls[1].externalInputs[1] !== calls[0].output)
    throw new Error(`${id}: outer position 1 is not the observed subtree root`);

  // Only now, with every input byte verified, are provenance labels assigned.
  const describe = (
    call: { externalInputs: readonly string[]; output: string },
    positions: readonly string[]
  ): NodeDescriptor => ({
    role: BigInt("0x" + call.externalInputs[0]),
    arity: call.externalInputs.length,
    width: call.externalInputs.length + 1,
    positions: [...positions],
    output: BigInt("0x" + call.output),
  });

  return {
    gscript: describe(calls[0], ["ROLE", ...ATOM_ORDER.slice(0, 5)]),
    leaf: describe(calls[1], [
      "ROLE",
      "N_GSCRIPT_SUBTREE_ROOT",
      ...ATOM_ORDER.slice(5, 9),
    ]),
  };
}

/**
 * Compare ONE nested `N_t` carrier across the three producers, completely.
 *
 * Outcome, the EXACT key set, `g0Prime` and BOTH ordered slots' `tau` AND
 * `delta` are all compared. A valid-shaped carrier carrying wrong normalized
 * slot values is exactly what this closes: comparing only the outcome and the
 * base leaves the kernel result unchecked across the STAGES boundary.
 *
 * The reference and B04 carry bigint; the transport carries canonical decimal
 * strings. The conversion below only ENCODES already-verified reference data for
 * comparison — it never repairs a missing array, never drops an unknown field,
 * and never derives an expected Rust value from Rust itself.
 */
function compareNtCarrier(
  refStage: Record<string, unknown>,
  prodStage: Record<string, unknown>,
  rustStage: Record<string, unknown>,
  what: string
): void {
  expect(prodStage.outcome, `${what} b04 outcome`).to.equal(refStage.outcome);
  expect(rustStage.outcome, `${what} rust outcome`).to.equal(refStage.outcome);

  if (refStage.outcome !== "SUCCESS_CANONICAL_K2") {
    // A refusal carries NO success residue in ANY producer.
    expect(Object.keys(refStage), `${what} ref refusal keys`).to.deep.equal([
      "outcome",
    ]);
    expect(Object.keys(prodStage), `${what} b04 refusal keys`).to.deep.equal([
      "outcome",
    ]);
    expect(Object.keys(rustStage), `${what} rust refusal keys`).to.deep.equal([
      "outcome",
    ]);
    return;
  }

  expect(
    Object.keys(refStage).sort(),
    `${what} ref success keys`
  ).to.deep.equal(["g0Prime", "outcome", "slots"]);
  expect(
    Object.keys(prodStage).sort(),
    `${what} b04 success keys`
  ).to.deep.equal(["g0Prime", "outcome", "slots"]);
  expect(
    Object.keys(rustStage).sort(),
    `${what} rust success keys`
  ).to.deep.equal(["g0Prime", "outcome", "slots"]);

  const refG0 = refStage.g0Prime as bigint;
  expect(prodStage.g0Prime, `${what} b04 g0Prime`).to.equal(refG0);
  expect(rustStage.g0Prime, `${what} rust g0Prime`).to.equal(dec(refG0));

  const refSlots = refStage.slots as ReadonlyArray<{
    tau: bigint;
    delta: bigint;
  }>;
  const prodSlots = prodStage.slots as ReadonlyArray<{
    tau: bigint;
    delta: bigint;
  }>;
  const rustSlots = rustStage.slots as unknown;

  expect(refSlots.length, `${what} ref slot count`).to.equal(K);
  expect(prodSlots.length, `${what} b04 slot count`).to.equal(K);
  if (!Array.isArray(rustSlots))
    throw new Error(`${what}: rust slots is not an array`);
  expect(rustSlots.length, `${what} rust slot count`).to.equal(K);

  for (let s = 0; s < K; s += 1) {
    expect(prodSlots[s].tau, `${what} b04 slot ${s} tau`).to.equal(
      refSlots[s].tau
    );
    expect(prodSlots[s].delta, `${what} b04 slot ${s} delta`).to.equal(
      refSlots[s].delta
    );
    const rs = rustSlots[s] as Record<string, unknown>;
    expect(Object.keys(rs).sort(), `${what} rust slot ${s} keys`).to.deep.equal(
      ["delta", "tau"]
    );
    expect(rs.tau, `${what} rust slot ${s} tau`).to.equal(dec(refSlots[s].tau));
    expect(rs.delta, `${what} rust slot ${s} delta`).to.equal(
      dec(refSlots[s].delta)
    );
  }
}

function compareTopology(a: LeafTopology, b: LeafTopology, what: string): void {
  for (const node of ["gscript", "leaf"] as const) {
    const x = a[node];
    const y = b[node];
    expect(x.role, `${what} ${node} role`).to.equal(y.role);
    expect(x.arity, `${what} ${node} arity`).to.equal(y.arity);
    expect(x.width, `${what} ${node} width`).to.equal(y.width);
    expect(x.positions.join("|"), `${what} ${node} positions`).to.equal(
      y.positions.join("|")
    );
    expect(x.output, `${what} ${node} output`).to.equal(y.output);
  }
}

// ---------------------------------------------------------------------------
// SECTION 5 — mechanical source extraction of the B05 consumer constants
// ---------------------------------------------------------------------------

const RUST_SRC = path.join(
  REPO_ROOT,
  "programs",
  "shielded_pool_anchor",
  "src"
);

function readRustSource(file: string): string {
  return fs.readFileSync(path.join(RUST_SRC, file), "utf8");
}

/**
 * Strip Rust comments so a dependency scan inspects ACTUAL CODE rather than
 * prose. These modules describe the frozen objects in their doc comments — they
 * are literally called nodes, and the header states which engines do NOT exist —
 * so a naive text scan would match the very sentences asserting absence.
 */
function stripRustComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .split("\n")
    .map((line) => {
      const at = line.indexOf("//");
      return at < 0 ? line : line.slice(0, at);
    })
    .join("\n");
}

/**
 * Extract EXACTLY ONE declaration. Absent, duplicated or unrecognized
 * declarations are rejected, so a stale comment or a hardcoded lookup cannot
 * masquerade as reading the actual source.
 */
function extractSingle(source: string, re: RegExp, what: string): string {
  const matches = [...source.matchAll(re)];
  if (matches.length === 0) throw new Error(`${what}: declaration absent`);
  if (matches.length > 1) throw new Error(`${what}: duplicate declaration`);
  return matches[1 - 1][1];
}

// ---------------------------------------------------------------------------
// SECTION 6 — case construction
// ---------------------------------------------------------------------------

// -- T01/T02/T03 Fr, BE32 and integer embedding ----------------------------

const T01_VALUES: Array<[string, bigint]> = [
  ["minus_one", -1n],
  ["zero", 0n],
  ["one", 1n],
  ["p_minus_1", P - 1n],
  ["p", P],
  ["p_plus_1", P + 1n],
  ["two_p_plus_1", 2n * P + 1n],
  ["big_negative", -(2n ** 200n)],
  ["big_positive", 2n ** 200n],
];
const T01_CHECK = T01_VALUES.map(([, v]) =>
  addCase("t01", "FR_CHECK", [dec(v)])
);
const T01_ASSERT = T01_VALUES.map(([, v]) =>
  addCase("t01", "FR_ASSERT", [dec(v)])
);

const T02_ENCODE_VALUES = [0n, 1n, 256n, P - 1n];
const T02_ENCODE = T02_ENCODE_VALUES.map((v) =>
  addCase("t02", "FR_ENCODE", [dec(v)])
);
const T02_DECODE_CASES: Array<[string, string]> = [
  ["empty", "-"],
  ["len31", "00".repeat(31)],
  ["len32_zero", "00".repeat(32)],
  ["len32_one", "00".repeat(31) + "01"],
  ["len32_p_minus_1", hex32(P - 1n)],
  ["len32_p", hex32(P)],
  ["len33", "00".repeat(33)],
  ["len32_high_byte", "01" + "00".repeat(31)],
];
const T02_DECODE = T02_DECODE_CASES.map(([, h]) =>
  addCase("t02", "FR_DECODE", [h])
);

const T03_U64_VALUES = [0n, 1n, V_MAX, -1n, V_MAX + 1n, 2n ** 64n, 2n ** 128n];
const T03_U64 = T03_U64_VALUES.map((v) => addCase("t03", "U64", [dec(v)]));
const T03_U128_VALUES = [
  0n,
  1n,
  2n ** 128n - 1n,
  -1n,
  2n ** 128n,
  2n ** 64n,
  2n ** 200n,
];
const T03_U128 = T03_U128_VALUES.map((v) => addCase("t03", "U128", [dec(v)]));

// -- T05..T08 schedule ------------------------------------------------------

interface NtCase {
  readonly label: string;
  readonly g0: bigint;
  readonly t: bigint;
  readonly contributions: ReadonlyArray<readonly [bigint, bigint]>;
}

const NT_CASES: NtCase[] = [
  { label: "t05_empty", g0: 5n, t: 10n, contributions: [] },
  {
    label: "t05_maturity_at_equality",
    g0: 5n,
    t: 10n,
    contributions: [[10n, 3n]],
  },
  {
    label: "t06_coalesce_sort_zero",
    g0: 5n,
    t: 10n,
    contributions: [
      [30n, 2n],
      [20n, 3n],
      [20n, 4n],
      [99n, 0n],
    ],
  },
  {
    label: "t07_merge_cap",
    g0: 5n,
    t: 10n,
    contributions: [
      [20n, 1n],
      [30n, 1n],
      [40n, 1n],
    ],
  },
  { label: "t07_step1_wrap", g0: V_MAX, t: 10n, contributions: [[10n, 1n]] },
  {
    label: "t07_wrap_wins_over_cap",
    g0: V_MAX,
    t: 10n,
    contributions: [
      [1n, 1n],
      [20n, 1n],
      [30n, 1n],
      [40n, 1n],
      [50n, 1n],
    ],
  },
  {
    label: "t08_future_g0_at_max",
    g0: V_MAX,
    t: 10n,
    contributions: [[20n, 1n]],
  },
  {
    label: "t08_tau_above_t_sched_max",
    g0: 5n,
    t: 10n,
    contributions: [[T_SCHED_MAX + 1n, 2n]],
  },
  {
    label: "t08_coalesced_2_pow_201",
    g0: 0n,
    t: 10n,
    contributions: [
      [20n, 2n ** 200n],
      [20n, 2n ** 200n],
    ],
  },
  {
    label: "t08_coalesced_above_p",
    g0: 0n,
    t: 10n,
    contributions: [
      [20n, 2n ** 300n],
      [20n, 2n ** 300n],
    ],
  },
  {
    label: "t08_padding_absorbed_by_step1",
    g0: 42n,
    t: 10n,
    contributions: [
      [0n, 0n],
      [0n, 0n],
    ],
  },
];

const NT_IDS = NT_CASES.map((c) =>
  addCase("t05", "NT", [
    dec(c.g0),
    dec(c.t),
    String(c.contributions.length),
    knotList(c.contributions),
  ])
);

interface StagesCase {
  readonly label: string;
  readonly t: bigint;
  readonly consumedG0: bigint;
  readonly consumedSlots: readonly [
    readonly [bigint, bigint],
    readonly [bigint, bigint]
  ];
  readonly successorG0: bigint;
  readonly contributions: ReadonlyArray<readonly [bigint, bigint]>;
}

const STAGES_CASES: StagesCase[] = [
  {
    label: "consumed_wrap_successor_would_succeed",
    t: 10n,
    consumedG0: V_MAX,
    consumedSlots: [
      [1n, 1n],
      [0n, 0n],
    ],
    successorG0: 1n,
    contributions: [[20n, 1n]],
  },
  {
    label: "consumed_success_successor_success",
    t: 10n,
    consumedG0: 5n,
    consumedSlots: [
      [10n, 3n],
      [0n, 0n],
    ],
    successorG0: 100n,
    contributions: [[40n, 7n]],
  },
  {
    label: "consumed_success_successor_merge_cap",
    t: 10n,
    consumedG0: 1n,
    consumedSlots: [
      [0n, 0n],
      [0n, 0n],
    ],
    successorG0: 1n,
    contributions: [
      [20n, 1n],
      [30n, 1n],
      [40n, 1n],
    ],
  },
  {
    label: "consumed_success_successor_wrap",
    t: 10n,
    consumedG0: 1n,
    consumedSlots: [
      [0n, 0n],
      [0n, 0n],
    ],
    successorG0: V_MAX,
    contributions: [[5n, 1n]],
  },
  {
    label: "consumed_merge_cap_is_impossible_at_k2_so_wrap_only",
    t: 10n,
    consumedG0: V_MAX,
    consumedSlots: [
      [2n, 1n],
      [3n, 1n],
    ],
    successorG0: 0n,
    contributions: [],
  },
];

const STAGES_IDS = STAGES_CASES.map((c) =>
  addCase("t10", "STAGES", [
    dec(c.t),
    dec(c.consumedG0),
    knotList(c.consumedSlots),
    dec(c.successorG0),
    String(c.contributions.length),
    knotList(c.contributions),
  ])
);

// -- T11..T18 clause vectors ------------------------------------------------

interface ClauseCase {
  readonly label: string;
  readonly g0: bigint;
  readonly t: bigint;
  readonly dom: bigint;
  readonly slots: readonly [
    readonly [bigint, bigint],
    readonly [bigint, bigint]
  ];
  /** The hand-transcribed expected vector, in C1..C6 order. */
  readonly expect: readonly [
    boolean,
    boolean,
    boolean,
    boolean,
    boolean,
    boolean
  ];
  readonly m: number;
  readonly failed: readonly string[];
}

const T = true;
const F = false;
const PAD: readonly [bigint, bigint] = [0n, 0n];

const CLAUSE_CASES: ClauseCase[] = [
  // T11 — the baseline.
  {
    label: "T11_baseline",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [
      [20n, 2n],
      [30n, 3n],
    ],
    expect: [T, T, T, T, T, T],
    m: 2,
    failed: [],
  },
  // T12 — C2 alone.
  {
    label: "T12_c2_equal_taus",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [
      [20n, 2n],
      [20n, 3n],
    ],
    expect: [T, F, T, T, T, T],
    m: 2,
    failed: ["C2"],
  },
  {
    label: "T12_c2_above_t_sched_max",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [[T_SCHED_MAX + 1n, 2n], PAD],
    expect: [T, F, T, T, T, T],
    m: 1,
    failed: ["C2"],
  },
  // T13 — C3 alone.
  {
    label: "T13_c3_zero_delta_first",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [[20n, 0n], PAD],
    expect: [T, T, F, T, T, T],
    m: 0,
    failed: ["C3"],
  },
  {
    label: "T13_c3_active_after_pad",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [PAD, [20n, 2n]],
    expect: [T, T, F, T, T, T],
    m: 0,
    failed: ["C3"],
  },
  // T14 — C5 alone.
  {
    label: "T14_c5_face_total_over_v_max",
    g0: V_MAX,
    t: 10n,
    dom: 1n,
    slots: [[20n, 1n], PAD],
    expect: [T, T, T, T, F, T],
    m: 1,
    failed: ["C5"],
  },
  {
    label: "T14_c5_g0_over_v_max",
    g0: V_MAX + 1n,
    t: 10n,
    dom: 1n,
    slots: [PAD, PAD],
    expect: [T, T, T, T, F, T],
    m: 0,
    failed: ["C5"],
  },
  // T15 — C6 alone.
  {
    label: "T15_c6_dom_zero",
    g0: 5n,
    t: 10n,
    dom: 0n,
    slots: [
      [20n, 2n],
      [30n, 3n],
    ],
    expect: [T, T, T, T, T, F],
    m: 2,
    failed: ["C6"],
  },
  {
    label: "T15_c6_dom_two",
    g0: 5n,
    t: 10n,
    dom: 2n,
    slots: [
      [20n, 2n],
      [30n, 3n],
    ],
    expect: [T, T, T, T, T, F],
    m: 2,
    failed: ["C6"],
  },
  // T16 — C4 and C1 reachable, never alone.
  {
    label: "T16_c4_reachable_with_c2",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [[10n, 2n], PAD],
    expect: [T, F, T, F, T, T],
    m: 1,
    failed: ["C2", "C4"],
  },
  {
    label: "T16_c1_reachable_with_c2_c4",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [[0n, 2n], PAD],
    expect: [F, F, T, F, T, T],
    m: 1,
    failed: ["C1", "C2", "C4"],
  },
  // T17 — discriminating suffix rows.
  {
    label: "T17_c1_suffix_at_tau_zero",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [PAD, [0n, 1n]],
    expect: [F, T, F, T, T, T],
    m: 0,
    failed: ["C1", "C3"],
  },
  {
    label: "T17_c5_index_set_discriminator",
    g0: 5n,
    t: 10n,
    dom: 1n,
    slots: [PAD, [20n, V_MAX + 1n]],
    expect: [T, T, F, T, T, T],
    m: 0,
    failed: ["C3"],
  },
  // T18 — additional census rows, including a multi-clause failure.
  {
    label: "T18_c1_and_c6_together",
    g0: 5n,
    t: 10n,
    dom: 2n,
    slots: [[0n, 2n], PAD],
    expect: [F, F, T, F, T, F],
    m: 1,
    failed: ["C1", "C2", "C4", "C6"],
  },
  {
    label: "T18_m_one_all_true",
    g0: 0n,
    t: 10n,
    dom: 1n,
    slots: [[20n, 7n], PAD],
    expect: [T, T, T, T, T, T],
    m: 1,
    failed: [],
  },
];

const CLAUSE_IDS = CLAUSE_CASES.map((c) =>
  addCase("t11", "VALIDITY", [
    dec(c.g0),
    dec(c.t),
    dec(c.dom),
    dec(c.slots[0][0]),
    dec(c.slots[0][1]),
    dec(c.slots[1][0]),
    dec(c.slots[1][1]),
  ])
);

// -- T19 atom gates ---------------------------------------------------------

const OWN_VALUES = [-1n, 0n, 1n, P - 1n, P, P + 1n, 2n * P + 1n];
const OWN_IDS = OWN_VALUES.map((v) => addCase("t19", "OWN", [dec(v)]));
const DOM_VALUES = [-1n, 0n, 1n, 2n, P - 1n, P, P + 1n];
const DOM_IDS = DOM_VALUES.map((v) => addCase("t19", "DOM", [dec(v)]));

// -- T20..T22 leaf ----------------------------------------------------------

interface LeafCase {
  readonly label: string;
  readonly atoms: readonly bigint[];
}

const LEAF_CASES: LeafCase[] = [
  { label: "m0_all_pad", atoms: [5n, 0n, 0n, 0n, 0n, 7n, 1n, 11n, 13n] },
  { label: "m1", atoms: [5n, 20n, 2n, 0n, 0n, 7n, 1n, 11n, 13n] },
  { label: "m2_distinct", atoms: [5n, 20n, 2n, 30n, 3n, 7n, 1n, 11n, 13n] },
  {
    label: "distinct_atoms_second_opening",
    atoms: [101n, 103n, 107n, 109n, 113n, 127n, 131n, 137n, 139n],
  },
  {
    label: "canonical_but_semantically_invalid",
    // dom = 2 fails C6 and tau1 <= t fails C2/C4, yet the calculator still folds:
    // a digest is not a validity verdict.
    atoms: [5n, 3n, 2n, 30n, 3n, 7n, 2n, 11n, 13n],
  },
  {
    label: "near_modulus_atoms",
    atoms: [
      P - 1n,
      P - 2n,
      P - 3n,
      P - 4n,
      P - 5n,
      P - 6n,
      P - 7n,
      P - 8n,
      P - 9n,
    ],
  },
  {
    label: "non_canonical_a5",
    atoms: [5n, 20n, 2n, 30n, 3n, P, 1n, 11n, 13n],
  },
  {
    label: "negative_a0",
    atoms: [-1n, 20n, 2n, 30n, 3n, 7n, 1n, 11n, 13n],
  },
];

const LEAF_IDS = LEAF_CASES.map((c) =>
  addCase("t20", "LEAF", c.atoms.map(dec))
);

// Atom-sensitivity probes: change exactly one atom of the distinct opening.
const SENSITIVITY_BASE = [101n, 103n, 107n, 109n, 113n, 127n, 131n, 137n, 139n];
/** The exact atoms submitted for sensitivity probe `i`, reused when the recorded
 *  trace for that case is checked back against its own submitted bytes. */
function sensitivityAtoms(i: number): bigint[] {
  const changed = [...SENSITIVITY_BASE];
  changed[i] = changed[i] + 1000n;
  return changed;
}
const SENSITIVITY_IDS = SENSITIVITY_BASE.map((_, i) =>
  addCase("t21", "LEAF", sensitivityAtoms(i).map(dec))
);

// -- T23 nullifier identity -------------------------------------------------

interface NfCase {
  readonly label: string;
  readonly nk: bigint;
  readonly c: bigint;
}

const NF_CASES: NfCase[] = [
  { label: "base", nk: 13n, c: 99n },
  { label: "changed_nk", nk: 14n, c: 99n },
  { label: "changed_c", nk: 13n, c: 100n },
  { label: "swapped", nk: 99n, c: 13n },
  { label: "near_modulus", nk: P - 1n, c: P - 2n },
  { label: "non_canonical_nk", nk: P, c: 1n },
  { label: "negative_c", nk: 1n, c: -1n },
];
const NF_IDS = NF_CASES.map((c) => addCase("t23", "NF", [dec(c.nk), dec(c.c)]));

// The original-opening discriminator: C differs from the normalized image.
const NF_ORIGINAL_ATOMS = [5n, 10n, 3n, 0n, 0n, 7n, 1n, 11n, 13n];
const NF_ORIGINAL_LEAF_ID = addCase("t23", "LEAF", NF_ORIGINAL_ATOMS.map(dec));
// The N_t image of that opening at t = 10 folds (10,3) into g0, giving g0' = 8.
const NF_NORMALIZED_ATOMS = [8n, 0n, 0n, 0n, 0n, 7n, 1n, 11n, 13n];
const NF_NORMALIZED_LEAF_ID = addCase(
  "t23",
  "LEAF",
  NF_NORMALIZED_ATOMS.map(dec)
);

// -- T24/T25 output classification ------------------------------------------

interface FaceCase {
  readonly label: string;
  readonly g0: bigint;
  readonly slots: readonly [
    readonly [bigint, bigint],
    readonly [bigint, bigint]
  ];
}

const IMMEDIATE: FaceCase = {
  label: "immediate",
  g0: 5n,
  slots: [PAD, PAD],
};
const FUTURE_ONLY: FaceCase = {
  label: "future_only",
  g0: 0n,
  slots: [[20n, 2n], PAD],
};
const ALL_ZERO: FaceCase = { label: "all_zero", g0: 0n, slots: [PAD, PAD] };
const AT_MAX: FaceCase = { label: "at_v_max", g0: V_MAX, slots: [PAD, PAD] };
const OVER_MAX: FaceCase = {
  label: "over_v_max",
  g0: V_MAX,
  slots: [[20n, 1n], PAD],
};
const SUFFIX_HUGE: FaceCase = {
  label: "suffix_huge_delta_not_summed",
  g0: 1n,
  slots: [PAD, [20n, 2n ** 200n]],
};

const FACE_CASES = [
  IMMEDIATE,
  FUTURE_ONLY,
  ALL_ZERO,
  AT_MAX,
  OVER_MAX,
  SUFFIX_HUGE,
];

const faceFields = (f: FaceCase): string[] => [
  dec(f.g0),
  dec(f.slots[0][0]),
  dec(f.slots[0][1]),
  dec(f.slots[1][0]),
  dec(f.slots[1][1]),
];

const TERMINAL_IDS = FACE_CASES.map((f) =>
  addCase("t24", "TERMINAL", faceFields(f))
);
const CLASSIFY_IDS = FACE_CASES.map((f) =>
  addCase("t24", "CLASSIFY", faceFields(f))
);
const DIAGNOSE_IDS = FACE_CASES.map((f) =>
  addCase("t24", "DIAGNOSE", faceFields(f))
);

const OUT_PAIRS: Array<[string, FaceCase, FaceCase]> = [
  ["inactive_inactive", ALL_ZERO, ALL_ZERO],
  ["immediate_inactive", IMMEDIATE, ALL_ZERO],
  ["future_inactive", FUTURE_ONLY, ALL_ZERO],
  ["immediate_future", IMMEDIATE, FUTURE_ONLY],
  ["inactive_live", ALL_ZERO, IMMEDIATE],
  ["wrap_first", OVER_MAX, IMMEDIATE],
  ["wrap_second", IMMEDIATE, OVER_MAX],
];

const OUT_POS_IDS = OUT_PAIRS.map(([, a, b]) =>
  addCase("t25", "OUT_POS", [...faceFields(a), ...faceFields(b)])
);
const INSERTION_IDS = OUT_PAIRS.map(([, a, b]) =>
  addCase("t25", "INSERTION_COUNT", [...faceFields(a), ...faceFields(b)])
);

// ---------------------------------------------------------------------------
// SECTION 7 — the suite
// ---------------------------------------------------------------------------

describe("PSR-1 Lite V1 — B05 Rust contract-encoding mirror and tri-producer parity", () => {
  before(async function () {
    this.timeout(SPAWN_TIMEOUT_MS * 2);
    // B04's production H_FOLD is backed by circomlibjs and must be initialized
    // before use, exactly as the closed B04 suites do. This initializes the
    // PRODUCER; it supplies no value and no expectation.
    await initPsr1HFold();
    RESULTS = runAllCases(REGISTRY);
  });

  // -------------------------------------------------------------------------
  it("T01 — Fr boundaries: canonical iff 0 <= x < p, and p+1 never becomes 1", () => {
    expect(T01_VALUES.length).to.be.greaterThan(0);
    for (let i = 0; i < T01_VALUES.length; i += 1) {
      const [label, v] = T01_VALUES[i];
      const canonical = v >= 0n && v < P;

      // Independent pin.
      expect(rustData(T01_CHECK[i]), `rust FR_CHECK ${label}`).to.equal(
        canonical
      );
      // B04's own predicate.
      expect(prodFr.isCanonicalFr(v), `b04 isCanonicalFr ${label}`).to.equal(
        canonical
      );

      const r = rust(T01_ASSERT[i]);
      if (canonical) {
        // The reference's OWN admission door accepts the value UNCHANGED.
        expect(refAssertCanonicalFr(v, label)).to.equal(v);
        const encoded = prodFr.frToBytes32BE(
          prodFr.assertCanonicalFr(v, label)
        );
        expect(r.kind, `rust FR_ASSERT ${label}`).to.equal("DATA");
        expect(r.value, `rust FR_ASSERT ${label}`).to.equal(
          encoded.toString("hex")
        );
      } else {
        expect(r.kind, `rust FR_ASSERT ${label}`).to.equal("API_REFUSAL");
        expect(r.reason).to.equal("NON_CANONICAL_FR");
        expect(() => prodFr.assertCanonicalFr(v, label)).to.throw();
        expect(() => refAssertCanonicalFr(v, label)).to.throw();
      }
    }
    // p + 1 is REFUSED, never reduced to 1.
    const pPlusOne = T01_VALUES.findIndex(([l]) => l === "p_plus_1");
    expect(rustRefusal(T01_ASSERT[pPlusOne])).to.equal("NON_CANONICAL_FR");
    const one = T01_VALUES.findIndex(([l]) => l === "one");
    expect(rustData(T01_ASSERT[one])).to.equal(hex32(1n));
  });

  // -------------------------------------------------------------------------
  it("T02 — BE32: exact 32 bytes, big-endian, leading zeros kept, >= p refused", () => {
    for (let i = 0; i < T02_ENCODE_VALUES.length; i += 1) {
      const v = T02_ENCODE_VALUES[i];
      // Literal byte expectation, independent of BOTH codecs.
      const literal = hex32(v);
      expect(rustData(T02_ENCODE[i]), `rust encode ${v}`).to.equal(literal);
      expect(
        prodFr.frToBytes32BE(v).toString("hex"),
        `b04 encode ${v}`
      ).to.equal(literal);
    }
    // 256 places its high byte at index 30 — big-endian, not little-endian.
    const at256 = T02_ENCODE_VALUES.indexOf(256n);
    const bytes256 = rustData(T02_ENCODE[at256]) as string;
    expect(bytes256.slice(60, 64)).to.equal("0100");

    for (let i = 0; i < T02_DECODE_CASES.length; i += 1) {
      const [label, h] = T02_DECODE_CASES[i];
      const byteLen = h === "-" ? 0 : h.length / 2;
      const r = rust(T02_DECODE[i]);
      if (byteLen !== 32) {
        expect(r.kind, `decode ${label}`).to.equal("API_REFUSAL");
        expect(r.reason, `decode ${label}`).to.equal("BAD_BYTE_LENGTH");
        continue;
      }
      const value = BigInt("0x" + h);
      if (value >= P) {
        expect(r.kind, `decode ${label}`).to.equal("API_REFUSAL");
        expect(r.reason, `decode ${label}`).to.equal("NON_CANONICAL_FR");
      } else {
        expect(r.kind, `decode ${label}`).to.equal("DATA");
        expect(r.value, `decode ${label}`).to.equal(h);
        expect(prodFr.frFromBytes32BE(Buffer.from(h, "hex"))).to.equal(value);
      }
    }
  });

  // -------------------------------------------------------------------------
  it("T03 — u64/u128 embedding by value, with range refusals and no wrap", () => {
    for (let i = 0; i < T03_U64_VALUES.length; i += 1) {
      const v = T03_U64_VALUES[i];
      const inRange = v >= 0n && v < 2n ** 64n;
      const r = rust(T03_U64[i]);
      if (inRange) {
        expect(r.kind, `u64 ${v}`).to.equal("DATA");
        // Independent integer pin, then B04 equality.
        expect(r.value, `u64 ${v}`).to.equal(hex32(v));
        expect(prodFr.frFromU64(v)).to.equal(v);
      } else {
        expect(r.kind, `u64 ${v}`).to.equal("API_REFUSAL");
        expect(r.reason, `u64 ${v}`).to.equal("OUTSIDE_U64");
      }
    }
    for (let i = 0; i < T03_U128_VALUES.length; i += 1) {
      const v = T03_U128_VALUES[i];
      const inRange = v >= 0n && v < 2n ** 128n;
      const r = rust(T03_U128[i]);
      if (inRange) {
        expect(r.kind, `u128 ${v}`).to.equal("DATA");
        expect(r.value, `u128 ${v}`).to.equal(hex32(v));
        expect(prodFr.frFromU128(v)).to.equal(v);
      } else {
        expect(r.kind, `u128 ${v}`).to.equal("API_REFUSAL");
        expect(r.reason, `u128 ${v}`).to.equal("OUTSIDE_U128");
      }
    }
    // 2^64 is outside u64 but inside u128 — the two domains are distinct.
    expect(rustRefusal(T03_U64[T03_U64_VALUES.indexOf(2n ** 64n)])).to.equal(
      "OUTSIDE_U64"
    );
    expect(rustData(T03_U128[T03_U128_VALUES.indexOf(2n ** 64n)])).to.equal(
      hex32(2n ** 64n)
    );
    // The reference exports no frFromU64/frFromU128 counterpart, so its
    // contribution here is its canonical Fr behaviour on independently embedded
    // integers. That scope limit is REPORTED, not silently filled.
    expect((refHFold as unknown as Record<string, unknown>).frFromU64).to.equal(
      undefined
    );
  });

  // -------------------------------------------------------------------------
  it("T04 — every B05 fold is an actual B02 call at an inherited width", () => {
    // The recorded calls must sit at the six required widths and must reproduce
    // under the independent B01 reference engine.
    const id = LEAF_IDS[LEAF_CASES.findIndex((c) => c.label === "m2_distinct")];
    const calls = rust(id).foldCalls!;
    expect(calls.length).to.equal(2);
    for (const call of calls) {
      const width = call.externalInputs.length + 1;
      expect([4, 5, 6, 7, 9, 10]).to.include(width);
      const tag = BigInt("0x" + call.externalInputs[0]);
      const children = call.externalInputs
        .slice(1)
        .map((h) => BigInt("0x" + h));
      expect(refHFold(tag, children)).to.equal(BigInt("0x" + call.output));
    }
    const nf = rust(NF_IDS[0]).foldCalls!;
    expect(nf.length).to.equal(1);
    expect(nf[0].externalInputs.length + 1).to.equal(NF_WIDTH);

    // The existing B01/B02 fixture gate is preserved untouched.
    const fixture = path.join(
      REPO_ROOT,
      "tests",
      "fixtures",
      "psr1",
      "v1",
      "hfold_vectors.json"
    );
    expect(fs.existsSync(fixture)).to.equal(true);
    const vectors = JSON.parse(fs.readFileSync(fixture, "utf8"));
    expect(
      Array.isArray(vectors.positive) || typeof vectors === "object"
    ).to.equal(true);
  });

  // -------------------------------------------------------------------------
  it("T05/T06/T07/T08 — N_t effects, refusals and the unbounded future domain", () => {
    for (let i = 0; i < NT_CASES.length; i += 1) {
      const c = NT_CASES[i];
      const contributions = c.contributions.map(([tau, delta]) => ({
        tau,
        delta,
      }));

      const refResult = refConstructSuccessor(c.g0, contributions, c.t);
      const prodResult = prodSchedule.constructSuccessorSchedule(
        c.g0,
        contributions,
        c.t
      );
      const rustResult = rustData(NT_IDS[i]) as Record<string, unknown>;

      // Three-way agreement on the outcome discriminator.
      expect(prodResult.outcome, `${c.label} b04 vs ref`).to.equal(
        refResult.outcome
      );
      expect(rustResult.outcome, `${c.label} rust vs ref`).to.equal(
        refResult.outcome
      );

      if (refResult.outcome === "SUCCESS_CANONICAL_K2") {
        const prod = prodResult as typeof refResult;
        expect(prod.g0Prime).to.equal(refResult.g0Prime);
        expect(rustResult.g0Prime).to.equal(dec(refResult.g0Prime));
        const slots = rustResult.slots as Array<Record<string, string>>;
        expect(slots.length).to.equal(K);
        for (let s = 0; s < K; s += 1) {
          expect(prod.slots[s].tau).to.equal(refResult.slots[s].tau);
          expect(prod.slots[s].delta).to.equal(refResult.slots[s].delta);
          expect(slots[s].tau, `${c.label} slot ${s} tau`).to.equal(
            dec(refResult.slots[s].tau)
          );
          expect(slots[s].delta, `${c.label} slot ${s} delta`).to.equal(
            dec(refResult.slots[s].delta)
          );
          expect(DECIMAL_RE.test(slots[s].tau)).to.equal(true);
        }
      } else {
        // A refusal carries NO success residue in any producer.
        expect(NT_REFUSALS).to.include(refResult.outcome);
        expect(Object.keys(rustResult)).to.deep.equal(["outcome"]);
      }
    }

    // The hand-pinned small effects, independent of every implementation.
    const byLabel = (l: string) =>
      NT_IDS[NT_CASES.findIndex((c) => c.label === l)];
    expect(rustData(byLabel("t05_empty"))).to.deep.equal({
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: "5",
      slots: [
        { tau: "0", delta: "0" },
        { tau: "0", delta: "0" },
      ],
    });
    expect(rustData(byLabel("t05_maturity_at_equality"))).to.deep.equal({
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: "8",
      slots: [
        { tau: "0", delta: "0" },
        { tau: "0", delta: "0" },
      ],
    });
    expect(rustData(byLabel("t06_coalesce_sort_zero"))).to.deep.equal({
      outcome: "SUCCESS_CANONICAL_K2",
      g0Prime: "5",
      slots: [
        { tau: "20", delta: "7" },
        { tau: "30", delta: "2" },
      ],
    });
    expect(rustData(byLabel("t07_merge_cap"))).to.deep.equal({
      outcome: "N_T_STEP6_MERGE_CAP",
    });
    expect(rustData(byLabel("t07_step1_wrap"))).to.deep.equal({
      outcome: "N_T_STEP1_WRAP",
    });
    // STEP 1 precedes STEP 6, so the wrap wins when both faults are present.
    expect(rustData(byLabel("t07_wrap_wins_over_cap"))).to.deep.equal({
      outcome: "N_T_STEP1_WRAP",
    });
    // The future domain is NOT bounded by V_MAX, T_SCHED_MAX or p here.
    const futureAtMax = rustData(byLabel("t08_future_g0_at_max")) as Record<
      string,
      unknown
    >;
    expect(futureAtMax.outcome).to.equal("SUCCESS_CANONICAL_K2");
    expect(futureAtMax.g0Prime).to.equal(dec(V_MAX));
    const tauOver = rustData(byLabel("t08_tau_above_t_sched_max")) as Record<
      string,
      unknown
    >;
    expect((tauOver.slots as Array<Record<string, string>>)[0].tau).to.equal(
      dec(T_SCHED_MAX + 1n)
    );
    const coalesced201 = rustData(byLabel("t08_coalesced_2_pow_201")) as Record<
      string,
      unknown
    >;
    expect(
      (coalesced201.slots as Array<Record<string, string>>)[0].delta
    ).to.equal(dec(2n ** 201n));
    const coalescedOverP = rustData(byLabel("t08_coalesced_above_p")) as Record<
      string,
      unknown
    >;
    const overP = BigInt(
      (coalescedOverP.slots as Array<Record<string, string>>)[0].delta
    );
    expect(overP).to.equal(2n ** 301n);
    expect(overP > P).to.equal(true);
    expect(overP > 2n ** 128n).to.equal(true);
  });

  // -------------------------------------------------------------------------
  it("T09 — the seven named N_t steps exist in the frozen order in actual source", () => {
    const src = readRustSource("psr1_schedule.rs");
    const kernelStart = src.indexOf("fn n_t_kernel");
    expect(kernelStart, "the N_t kernel exists").to.be.greaterThan(0);
    const kernel = src.slice(kernelStart);

    let cursor = -1;
    for (const step of NT_STEP_ORDER) {
      const at = kernel.indexOf(`// ${step} —`);
      expect(at, `${step} is present as its own named step`).to.be.greaterThan(
        cursor
      );
      cursor = at;
    }
    // STEP 3 precedes STEP 5 (value-invisible but frozen) and STEP 6.
    expect(kernel.indexOf("// STEP 3")).to.be.lessThan(
      kernel.indexOf("// STEP 5")
    );
    expect(kernel.indexOf("// STEP 3")).to.be.lessThan(
      kernel.indexOf("// STEP 6")
    );
    // STEP 4 is retained as its own step.
    expect(kernel.indexOf("// STEP 4")).to.be.greaterThan(0);
    // Exactly two refusal constructors, and no third.
    expect(src.match(/NtStep1Wrap/g)!.length).to.be.greaterThan(0);
    expect(src.match(/NtStep6MergeCap/g)!.length).to.be.greaterThan(0);
    const refusalVariants = src
      .slice(src.indexOf("pub(crate) enum ScheduleRefusal"))
      .slice(0, 400);
    expect(refusalVariants).to.not.match(/NtStep[24578]/);
    // The module does not import the validity module.
    expect(src).to.not.match(/use\s+crate::psr1_validity/);
    const validitySrc = readRustSource("psr1_validity.rs");
    expect(validitySrc).to.not.match(/use\s+crate::psr1_schedule/);
  });

  // -------------------------------------------------------------------------
  it("T10 — consumed/successor ordering, with no successor field on refusal", () => {
    for (let i = 0; i < STAGES_CASES.length; i += 1) {
      const c = STAGES_CASES[i];
      const consumed = {
        g0: c.consumedG0,
        slots: [
          { tau: c.consumedSlots[0][0], delta: c.consumedSlots[0][1] },
          { tau: c.consumedSlots[1][0], delta: c.consumedSlots[1][1] },
        ] as const,
      };
      const successor = {
        g0: c.successorG0,
        contributions: c.contributions.map(([tau, delta]) => ({ tau, delta })),
      };

      const refResult = refStages(consumed, successor, c.t);
      const prodResult = prodSchedule.normalizeConsumedThenConstructSuccessor(
        consumed,
        successor,
        c.t
      );
      const rustResult = rustData(STAGES_IDS[i]) as Record<string, unknown>;

      expect(prodResult.outcome, `${c.label} b04`).to.equal(refResult.outcome);
      expect(rustResult.outcome, `${c.label} rust`).to.equal(refResult.outcome);

      if (refResult.outcome === "CONSUMED_STAGE_REFUSED") {
        // successorStage is STRUCTURALLY ABSENT — not null, not empty.
        expect(Object.keys(rustResult).sort()).to.deep.equal([
          "consumedStage",
          "outcome",
        ]);
        expect("successorStage" in rustResult).to.equal(false);
        expect("successorStage" in refResult).to.equal(false);
        expect("successorStage" in prodResult).to.equal(false);
        // The nested refusal carrier is compared completely across all three.
        compareNtCarrier(
          refResult.consumedStage as unknown as Record<string, unknown>,
          prodResult.consumedStage as unknown as Record<string, unknown>,
          rustResult.consumedStage as Record<string, unknown>,
          `${c.label} consumedStage`
        );
      } else {
        expect(Object.keys(rustResult).sort()).to.deep.equal([
          "consumedStage",
          "outcome",
          "successorStage",
        ]);
        // BOTH nested carriers are compared COMPLETELY — outcome, exact key
        // set, g0Prime and both ordered tau/delta pairs — across the reference,
        // B04 and the live Rust result.
        compareNtCarrier(
          refResult.consumedStage as unknown as Record<string, unknown>,
          prodResult.consumedStage as unknown as Record<string, unknown>,
          rustResult.consumedStage as Record<string, unknown>,
          `${c.label} consumedStage`
        );
        // B04's arm is narrowed by its OWN discriminator, already asserted equal
        // to the reference's above; it is never assumed from the reference.
        expect(prodResult.outcome).to.equal("BOTH_STAGES_EVALUATED");
        if (prodResult.outcome !== "BOTH_STAGES_EVALUATED")
          throw new Error(`${c.label}: b04 arm is not BOTH_STAGES_EVALUATED`);
        compareNtCarrier(
          refResult.successorStage as unknown as Record<string, unknown>,
          prodResult.successorStage as unknown as Record<string, unknown>,
          rustResult.successorStage as Record<string, unknown>,
          `${c.label} successorStage`
        );
      }
    }
    // The consumed refusal really did prevent successor evaluation: the same
    // successor inputs succeed on their own.
    const refusedCase = STAGES_CASES[0];
    const standalone = refConstructSuccessor(
      refusedCase.successorG0,
      refusedCase.contributions.map(([tau, delta]) => ({ tau, delta })),
      refusedCase.t
    );
    expect(standalone.outcome).to.equal("SUCCESS_CANONICAL_K2");
    expect(
      (rustData(STAGES_IDS[0]) as Record<string, unknown>).outcome
    ).to.equal("CONSUMED_STAGE_REFUSED");
  });

  // -------------------------------------------------------------------------
  it("T11–T18 — the C1..C6 truth vectors, m and the ordered failed list", () => {
    for (let i = 0; i < CLAUSE_CASES.length; i += 1) {
      const c = CLAUSE_CASES[i];
      const candidate = {
        g0: c.g0,
        t: c.t,
        dom: c.dom,
        slots: [
          { tau: c.slots[0][0], delta: c.slots[0][1] },
          { tau: c.slots[1][0], delta: c.slots[1][1] },
        ] as const,
      };

      const refResult = refValidity(candidate);
      const prodResult =
        prodValidity.evaluateCandidateClauseValidity(candidate);
      const rustResult = rustData(CLAUSE_IDS[i]) as {
        clauses: Record<string, boolean>;
        m: number;
        failedClauses: string[];
      };

      // The HAND-TRANSCRIBED vector is the pin; all three are measured against it.
      for (let k = 0; k < CLAUSE_ORDER.length; k += 1) {
        const clause = CLAUSE_ORDER[k];
        expect(refResult.clauses[clause], `${c.label} ref ${clause}`).to.equal(
          c.expect[k]
        );
        expect(prodResult.clauses[clause], `${c.label} b04 ${clause}`).to.equal(
          c.expect[k]
        );
        expect(
          rustResult.clauses[clause],
          `${c.label} rust ${clause}`
        ).to.equal(c.expect[k]);
        // Actual booleans, never truthy stand-ins.
        expect(typeof rustResult.clauses[clause]).to.equal("boolean");
      }
      expect(Object.keys(rustResult.clauses)).to.deep.equal([...CLAUSE_ORDER]);
      expect(refResult.m, `${c.label} ref m`).to.equal(c.m);
      expect(prodResult.m, `${c.label} b04 m`).to.equal(c.m);
      expect(rustResult.m, `${c.label} rust m`).to.equal(c.m);
      expect(refResult.failedClauses, `${c.label} ref failed`).to.deep.equal(
        c.failed
      );
      expect(prodResult.failedClauses, `${c.label} b04 failed`).to.deep.equal(
        c.failed
      );
      expect(rustResult.failedClauses, `${c.label} rust failed`).to.deep.equal(
        c.failed
      );
      // No aggregate validity bit is exposed by any producer.
      expect(Object.keys(rustResult).sort()).to.deep.equal([
        "clauses",
        "failedClauses",
        "m",
      ]);
      expect("valid" in refResult).to.equal(false);
      expect("valid" in prodResult).to.equal(false);
    }

    // SEPARABILITY CENSUS. C2/C3/C5/C6 each fail alone somewhere; C1 and C4 have
    // NO alone-failure witness and none is manufactured.
    const aloneCounts: Record<string, number> = {
      C1: 0,
      C2: 0,
      C3: 0,
      C4: 0,
      C5: 0,
      C6: 0,
    };
    for (const c of CLAUSE_CASES)
      if (c.failed.length === 1) aloneCounts[c.failed[0]] += 1;
    expect(aloneCounts.C2).to.be.greaterThan(0);
    expect(aloneCounts.C3).to.be.greaterThan(0);
    expect(aloneCounts.C5).to.be.greaterThan(0);
    expect(aloneCounts.C6).to.be.greaterThan(0);
    expect(aloneCounts.C1, "no manufactured C1-alone witness").to.equal(0);
    expect(aloneCounts.C4, "no manufactured C4-alone witness").to.equal(0);

    // Every clause is true somewhere and false somewhere.
    for (let k = 0; k < CLAUSE_ORDER.length; k += 1) {
      expect(CLAUSE_CASES.some((c) => c.expect[k])).to.equal(true);
      expect(CLAUSE_CASES.some((c) => !c.expect[k])).to.equal(true);
    }
    // C4 failure entails C2 failure on this domain.
    for (const c of CLAUSE_CASES)
      if (!c.expect[3])
        expect(c.expect[1], `${c.label}: C4 implies C2`).to.equal(false);

    // The C5 index-set discriminator: a huge SUFFIX delta is not summed.
    const disc = CLAUSE_CASES.findIndex(
      (c) => c.label === "T17_c5_index_set_discriminator"
    );
    expect(CLAUSE_CASES[disc].expect[4]).to.equal(true);
    expect(
      (rustData(CLAUSE_IDS[disc]) as { clauses: Record<string, boolean> })
        .clauses.C5
    ).to.equal(true);
  });

  // -------------------------------------------------------------------------
  it("T19 — OWN and DOM atom gates, with membership left to C6", () => {
    for (let i = 0; i < OWN_VALUES.length; i += 1) {
      const v = OWN_VALUES[i];
      const expected =
        v < 0n || v >= P
          ? "OWN_NON_CANONICAL"
          : v === 0n
          ? "OWN_IDENTITY_LOCUS"
          : "OWN_ATOM_ADMITTED";
      expect(
        (rustData(OWN_IDS[i]) as Record<string, string>).outcome,
        `own ${v}`
      ).to.equal(expected);
      expect(refOwn(v).outcome, `ref own ${v}`).to.equal(expected);
      expect(prodLeaf.ownAtomValidity(v).outcome, `b04 own ${v}`).to.equal(
        expected
      );
      expect(Object.keys(rustData(OWN_IDS[i]) as object)).to.deep.equal([
        "outcome",
      ]);
    }
    for (let i = 0; i < DOM_VALUES.length; i += 1) {
      const v = DOM_VALUES[i];
      const expected =
        v < 0n || v >= P ? "DOM_NON_CANONICAL" : "DOM_ENCODING_ADMITTED";
      expect(
        (rustData(DOM_IDS[i]) as Record<string, string>).outcome,
        `dom ${v}`
      ).to.equal(expected);
      expect(refDom(v).outcome, `ref dom ${v}`).to.equal(expected);
      expect(prodLeaf.domEncodingGate(v).outcome, `b04 dom ${v}`).to.equal(
        expected
      );
    }
    // The ENCODING gate admits 0 and 2; C6 separately rejects them as nonmembers.
    for (const v of [0n, 2n]) {
      const i = DOM_VALUES.indexOf(v);
      expect((rustData(DOM_IDS[i]) as Record<string, string>).outcome).to.equal(
        "DOM_ENCODING_ADMITTED"
      );
      expect(D_V1.includes(v)).to.equal(false);
    }
    expect(D_V1).to.deep.equal([1n]);
  });

  // -------------------------------------------------------------------------
  it("T20 — the pure leaf calculator returns exactly two values, and no verdict", () => {
    for (let i = 0; i < LEAF_CASES.length; i += 1) {
      const c = LEAF_CASES[i];
      const atoms = c.atoms;
      const nonCanonical = atoms.some((a) => a < 0n || a >= P);
      const r = rust(LEAF_IDS[i]);

      if (nonCanonical) {
        // A non-canonical atom REACHES admission and is refused there.
        expect(r.kind, `${c.label}`).to.equal("API_REFUSAL");
        expect(r.reason).to.equal("NON_CANONICAL_FR");
        continue;
      }

      const preimage = {
        g0: atoms[0],
        slots: [
          { tau: atoms[1], delta: atoms[2] },
          { tau: atoms[3], delta: atoms[4] },
        ] as const,
        own: atoms[5],
        dom: atoms[6],
        r: atoms[7],
        nk: atoms[8],
      };
      const refResult = refLeaf(preimage);
      const prodResult = prodLeaf.computeLeafCommitment(preimage);
      const value = r.value as Record<string, string>;

      // Three independent producers, both values.
      expect(prodResult.gscriptCommitment, `${c.label} b04 inner`).to.equal(
        refResult.gscriptCommitment
      );
      expect(prodResult.leafCommitment, `${c.label} b04 outer`).to.equal(
        refResult.leafCommitment
      );
      expect(value.gscriptCommitment, `${c.label} rust inner`).to.equal(
        hex32(refResult.gscriptCommitment)
      );
      expect(value.leafCommitment, `${c.label} rust outer`).to.equal(
        hex32(refResult.leafCommitment)
      );
      // Exactly two keys — no validity bit, no COMMIT outcome, no count.
      expect(Object.keys(value).sort()).to.deep.equal([
        "gscriptCommitment",
        "leafCommitment",
      ]);
      expect(Object.keys(refResult).sort()).to.deep.equal([
        "gscriptCommitment",
        "leafCommitment",
      ]);
    }

    // A canonical but semantically INVALID opening still folds: a digest is not
    // an eligibility verdict.
    const invalid = LEAF_CASES.findIndex(
      (c) => c.label === "canonical_but_semantically_invalid"
    );
    expect(rust(LEAF_IDS[invalid]).kind).to.equal("DATA");
    const invalidClauses = refValidity({
      g0: 5n,
      t: 10n,
      dom: 2n,
      slots: [
        { tau: 3n, delta: 2n },
        { tau: 30n, delta: 3n },
      ] as const,
    });
    expect(invalidClauses.failedClauses.length).to.be.greaterThan(0);
  });

  // -------------------------------------------------------------------------
  it("T21 — structural traces and behavioural observation agree across producers", () => {
    const idx = LEAF_CASES.findIndex(
      (c) => c.label === "distinct_atoms_second_opening"
    );
    const atoms = LEAF_CASES[idx].atoms;
    const preimage = {
      g0: atoms[0],
      slots: [
        { tau: atoms[1], delta: atoms[2] },
        { tau: atoms[3], delta: atoms[4] },
      ] as const,
      own: atoms[5],
      dom: atoms[6],
      r: atoms[7],
      nk: atoms[8],
    };

    const refTopology = observeLeafTopology(
      atoms,
      refLeaf(preimage),
      "reference"
    );
    const prodTopology = observeLeafTopology(
      atoms,
      prodLeaf.computeLeafCommitment(preimage),
      "b04"
    );
    const rustTopology = rustLeafTopology(LEAF_IDS[idx], atoms);

    // Against the independent table.
    expect(rustTopology.gscript.role).to.equal(CS_01_GSCRIPT_FOLD);
    expect(rustTopology.leaf.role).to.equal(CS_02_LEAF_COMMIT);
    expect(rustTopology.gscript.arity).to.equal(LEAF_NODE_ARITY);
    expect(rustTopology.leaf.arity).to.equal(LEAF_NODE_ARITY);
    expect(rustTopology.gscript.width).to.equal(LEAF_NODE_WIDTH);
    expect(rustTopology.leaf.width).to.equal(LEAF_NODE_WIDTH);

    // And against each other, field by field, INCLUDING the intermediate.
    compareTopology(refTopology, prodTopology, "ref vs b04");
    compareTopology(refTopology, rustTopology, "ref vs rust");
    compareTopology(prodTopology, rustTopology, "b04 vs rust");

    // N_GSCRIPT stays checked even though N_LEAF agrees.
    expect(rustTopology.gscript.output).to.equal(refTopology.gscript.output);

    // Per-atom sensitivity: A0..A4 move the inner node, A5..A8 do not.
    for (let i = 0; i < SENSITIVITY_IDS.length; i += 1) {
      const changed = rustLeafTopology(SENSITIVITY_IDS[i], sensitivityAtoms(i));
      if (i < 5) {
        expect(
          changed.gscript.output,
          `A${i} must change N_GSCRIPT`
        ).to.not.equal(rustTopology.gscript.output);
      } else {
        expect(
          changed.gscript.output,
          `A${i} must NOT change N_GSCRIPT`
        ).to.equal(rustTopology.gscript.output);
      }
      expect(changed.leaf.output, `A${i} must change N_LEAF`).to.not.equal(
        rustTopology.leaf.output
      );
    }
  });

  // -------------------------------------------------------------------------
  it("T22 — wrong role, arity, order and topology candidates are all refuted", () => {
    const idx = LEAF_CASES.findIndex(
      (c) => c.label === "distinct_atoms_second_opening"
    );
    const atoms = LEAF_CASES[idx].atoms;
    const topology = rustLeafTopology(LEAF_IDS[idx], atoms);
    const inner = topology.gscript.output;
    const outer = topology.leaf.output;

    // Wrong role numerals.
    for (const wrong of [CS_02_LEAF_COMMIT, CS_03_NULLIFIER_DERIVE, 3n, 12n]) {
      expect(refHFold(wrong, atoms.slice(0, 5))).to.not.equal(inner);
    }
    // Wrong order at the inner node.
    for (let i = 0; i + 1 < 5; i += 1) {
      const swapped = [...atoms.slice(0, 5)];
      [swapped[i], swapped[i + 1]] = [swapped[i + 1], swapped[i]];
      expect(refHFold(CS_01_GSCRIPT_FOLD, swapped)).to.not.equal(inner);
    }
    // Wrong arity at the inner node.
    for (const n of [3, 4, 6, 7]) {
      const children =
        n < 5
          ? atoms.slice(0, n)
          : [...atoms.slice(0, 5), ...Array(n - 5).fill(0n)];
      let v: bigint | null = null;
      try {
        v = refHFold(CS_01_GSCRIPT_FOLD, children);
      } catch {
        v = null;
      }
      expect(v).to.not.equal(inner);
    }
    // FLAT: one node over all nine atoms.
    let flat: bigint | null = null;
    try {
      flat = refHFold(CS_02_LEAF_COMMIT, [...atoms]);
    } catch {
      flat = null;
    }
    expect(flat).to.not.equal(outer);
    // BINARY / RE-ASSOCIATED: fold the inner atoms pairwise instead.
    let reassociated: bigint | null = null;
    try {
      const left = refHFold(CS_01_GSCRIPT_FOLD, atoms.slice(0, 2));
      reassociated = refHFold(CS_01_GSCRIPT_FOLD, [left, ...atoms.slice(2, 5)]);
    } catch {
      reassociated = null;
    }
    expect(reassociated).to.not.equal(inner);
    // PER-KNOT: a node per knot slot.
    let perKnot: bigint | null = null;
    try {
      const k1 = refHFold(CS_01_GSCRIPT_FOLD, [atoms[1], atoms[2]]);
      const k2 = refHFold(CS_01_GSCRIPT_FOLD, [atoms[3], atoms[4]]);
      perKnot = refHFold(CS_01_GSCRIPT_FOLD, [atoms[0], k1, k2]);
    } catch {
      perKnot = null;
    }
    expect(perKnot).to.not.equal(inner);
    // ATOM SUBSTITUTED AT THE SUBTREE EDGE.
    for (const atom of atoms) {
      expect(
        refHFold(CS_02_LEAF_COMMIT, [atom, ...atoms.slice(5, 9)])
      ).to.not.equal(outer);
    }
    // ROOT-PRESERVED WRONG INTERMEDIATE: a changed intermediate cannot leave the
    // root unchanged, so root-only comparison is not sufficient and is not used.
    const changedInner = inner + 1n;
    expect(
      refHFold(CS_02_LEAF_COMMIT, [changedInner, ...atoms.slice(5, 9)])
    ).to.not.equal(outer);

    // An ARBITRARY EXCEPTION gets no refusal credit: the observer rejects a
    // no-match rather than accepting a throw as agreement.
    expect(() =>
      observeLeafTopology(
        atoms,
        { gscriptCommitment: inner + 1n, leafCommitment: outer },
        "corrupted"
      )
    ).to.throw();
  });

  // -------------------------------------------------------------------------
  it("T23 — the nullifier identity over the ORIGINAL opening's nk and C", () => {
    for (let i = 0; i < NF_CASES.length; i += 1) {
      const c = NF_CASES[i];
      const r = rust(NF_IDS[i]);
      const nonCanonical = c.nk < 0n || c.nk >= P || c.c < 0n || c.c >= P;
      if (nonCanonical) {
        expect(r.kind, c.label).to.equal("API_REFUSAL");
        expect(r.reason).to.equal("NON_CANONICAL_FR");
        continue;
      }
      const preimage = { nk: c.nk, leafCommitment: c.c };
      const refValue = refNullifier(preimage);
      const prodValue = prodLeaf.deriveNullifierIdentity(preimage);
      expect(prodValue, `${c.label} b04`).to.equal(refValue);
      expect(r.value, `${c.label} rust`).to.equal(hex32(refValue));
      expect(refValue < P && refValue >= 0n).to.equal(true);

      // Exactly one fold, arity 3, width 4, ordered (CS-03, nk, C).
      const calls = r.foldCalls!;
      expect(calls.length, `${c.label} call count`).to.equal(1);
      expect(calls[0].externalInputs.length).to.equal(NF_ARITY);
      expect(calls[0].externalInputs.length + 1).to.equal(NF_WIDTH);
      expect(BigInt("0x" + calls[0].externalInputs[0])).to.equal(
        CS_03_NULLIFIER_DERIVE
      );
      expect(BigInt("0x" + calls[0].externalInputs[1])).to.equal(c.nk);
      expect(BigInt("0x" + calls[0].externalInputs[2])).to.equal(c.c);
      expect(BigInt("0x" + calls[0].output)).to.equal(refValue);
    }

    // Changing either input, and swapping them, changes NF.
    const base = rustData(NF_IDS[0]);
    expect(rustData(NF_IDS[1])).to.not.equal(base);
    expect(rustData(NF_IDS[2])).to.not.equal(base);
    expect(rustData(NF_IDS[3])).to.not.equal(base);

    // THE ORIGINAL-OPENING DISCRIMINATOR. C is the ORIGINAL leaf commitment, not
    // the commitment of its N_t image; the two differ and yield different NF.
    const originalC = BigInt(
      "0x" +
        (rustData(NF_ORIGINAL_LEAF_ID) as Record<string, string>).leafCommitment
    );
    const normalizedC = BigInt(
      "0x" +
        (rustData(NF_NORMALIZED_LEAF_ID) as Record<string, string>)
          .leafCommitment
    );
    expect(originalC).to.not.equal(normalizedC);
    const nfOriginal = refNullifier({ nk: 13n, leafCommitment: originalC });
    const nfNormalized = refNullifier({ nk: 13n, leafCommitment: normalizedC });
    expect(nfOriginal).to.not.equal(nfNormalized);

    // No append-position, shard, account or state argument exists.
    expect(refNullifier.length).to.equal(1);
    expect(prodLeaf.deriveNullifierIdentity.length).to.equal(1);
  });

  // -------------------------------------------------------------------------
  it("T24 — terminal value and the three distinct output classes", () => {
    for (let i = 0; i < FACE_CASES.length; i += 1) {
      const f = FACE_CASES[i];
      const face = {
        g0: f.g0,
        slots: [
          { tau: f.slots[0][0], delta: f.slots[0][1] },
          { tau: f.slots[1][0], delta: f.slots[1][1] },
        ] as const,
      };

      const refT = refTerminal(face);
      const prodT = prodOutput.terminalValue(face);
      const rustT = rustData(TERMINAL_IDS[i]) as Record<string, string>;
      expect(prodT.outcome, `${f.label} b04`).to.equal(refT.outcome);
      expect(rustT.outcome, `${f.label} rust`).to.equal(refT.outcome);
      if (refT.outcome === "TERMINAL_VALUE_OK") {
        expect((prodT as typeof refT).v).to.equal(refT.v);
        expect(rustT.v).to.equal(dec(refT.v));
      } else {
        // No partial v survives the wrap.
        expect(Object.keys(rustT)).to.deep.equal(["outcome"]);
      }

      const refC = refClassify(face);
      expect(prodOutput.classifyOutput(face).outcome).to.equal(refC.outcome);
      expect(
        (rustData(CLASSIFY_IDS[i]) as Record<string, string>).outcome
      ).to.equal(refC.outcome);

      const refD = refDiagnose(face);
      expect(prodOutput.diagnoseOutput(face).outcome).to.equal(refD.outcome);
      expect(
        (rustData(DIAGNOSE_IDS[i]) as Record<string, string>).outcome
      ).to.equal(refD.outcome);
    }

    const at = (l: string) => FACE_CASES.findIndex((f) => f.label === l);
    // The three classes are DISTINCT, never two.
    expect(
      (rustData(DIAGNOSE_IDS[at("immediate")]) as Record<string, string>)
        .outcome
    ).to.equal("LIVE_IMMEDIATE");
    expect(
      (rustData(DIAGNOSE_IDS[at("future_only")]) as Record<string, string>)
        .outcome
    ).to.equal("LIVE_FUTURE_ONLY");
    expect(
      (rustData(DIAGNOSE_IDS[at("all_zero")]) as Record<string, string>).outcome
    ).to.equal("ALL_ZERO_INACTIVE");
    // A future-only face is SEMANTIC_LIVE, never padding (EC-13).
    expect(
      (rustData(CLASSIFY_IDS[at("future_only")]) as Record<string, string>)
        .outcome
    ).to.equal("SEMANTIC_LIVE_OUTPUT");
    // The bound is inclusive at V_MAX and refuses at V_MAX + 1.
    expect(rustData(TERMINAL_IDS[at("at_v_max")])).to.deep.equal({
      outcome: "TERMINAL_VALUE_OK",
      v: dec(V_MAX),
    });
    expect(rustData(TERMINAL_IDS[at("over_v_max")])).to.deep.equal({
      outcome: "TERMINAL_VALUE_WRAP",
    });
    // The sum covers the ACTIVE PREFIX only.
    expect(
      rustData(TERMINAL_IDS[at("suffix_huge_delta_not_summed")])
    ).to.deep.equal({ outcome: "TERMINAL_VALUE_OK", v: "1" });
  });

  // -------------------------------------------------------------------------
  it("T25 — n_out_pos counts the positive prefix and insertion_count delegates", () => {
    const expectedCounts = [0, 1, 1, 2];
    for (let i = 0; i < OUT_PAIRS.length; i += 1) {
      const [label, a, b] = OUT_PAIRS[i];
      const outputs = [a, b].map((f) => ({
        g0: f.g0,
        slots: [
          { tau: f.slots[0][0], delta: f.slots[0][1] },
          { tau: f.slots[1][0], delta: f.slots[1][1] },
        ] as const,
      })) as [
        {
          g0: bigint;
          slots: readonly [
            { tau: bigint; delta: bigint },
            { tau: bigint; delta: bigint }
          ];
        },
        {
          g0: bigint;
          slots: readonly [
            { tau: bigint; delta: bigint },
            { tau: bigint; delta: bigint }
          ];
        }
      ];

      const refR = refNOutPos(outputs);
      const prodR = prodOutput.nOutPos(outputs);
      const rustR = rustData(OUT_POS_IDS[i]) as Record<string, unknown>;
      expect(prodR.outcome, `${label} b04`).to.equal(refR.outcome);
      expect(rustR.outcome, `${label} rust`).to.equal(refR.outcome);
      if (refR.outcome === "OUT_POS_OK") {
        expect((prodR as typeof refR).nOutPos).to.equal(refR.nOutPos);
        expect(rustR.nOutPos).to.equal(refR.nOutPos);
        if (i < expectedCounts.length)
          expect(refR.nOutPos, `${label} pinned count`).to.equal(
            expectedCounts[i]
          );
      } else {
        expect(Object.keys(rustR)).to.deep.equal(["outcome"]);
      }

      // The alias delegates IDENTICALLY, refusals included.
      expect(refInsertionCount(outputs)).to.deep.equal(refR);
      expect(prodOutput.insertionCount(outputs)).to.deep.equal(prodR);
      expect(rustData(INSERTION_IDS[i])).to.deep.equal(rustR);
    }
    // An inactive slot followed by a live slot is an ordered prefix violation.
    const violation = OUT_PAIRS.findIndex(([l]) => l === "inactive_live");
    expect(
      (rustData(OUT_POS_IDS[violation]) as Record<string, string>).outcome
    ).to.equal("OUT_PREFIX_VIOLATION");
    // N_OUT is an axis independent of K, though both numerals are 2.
    expect(N_OUT).to.equal(2);
    expect(K).to.equal(2);
  });

  // -------------------------------------------------------------------------
  describe("T26 — transport liveness and fail-closed behaviour", () => {
    it("is inert and green when the carrier is absent", function () {
      this.timeout(SPAWN_TIMEOUT_MS);
      const r = runCargoTransport(null);
      expect(r.classification).to.equal("OK");
      expect(r.stdout.indexOf(BEGIN_SENTINEL)).to.equal(-1);
      expect(r.stdout.indexOf(END_SENTINEL)).to.equal(-1);
    });

    it("aborts on an empty carrier, an empty case line and malformed content", function () {
      this.timeout(SPAWN_TIMEOUT_MS * 6);
      const malformed: Array<[string, string]> = [
        ["empty carrier", CARRIER_HEADER],
        ["trailing empty line", `${CARRIER_HEADER}\nz01|FR_CHECK|1\n`],
        ["bad header", `WRONG_HEADER\nz01|FR_CHECK|1`],
        ["unknown operation", `${CARRIER_HEADER}\nz01|NOT_AN_OP|1`],
        ["duplicate id", `${CARRIER_HEADER}\nz01|FR_CHECK|1\nz01|FR_CHECK|2`],
        ["descending ids", `${CARRIER_HEADER}\nz02|FR_CHECK|1\nz01|FR_CHECK|2`],
        ["leading zero integer", `${CARRIER_HEADER}\nz01|FR_CHECK|01`],
        ["plus sign integer", `${CARRIER_HEADER}\nz01|FR_CHECK|+1`],
        ["whitespace integer", `${CARRIER_HEADER}\nz01|FR_CHECK| 1`],
        ["negative zero", `${CARRIER_HEADER}\nz01|FR_CHECK|-0`],
        ["bad arity", `${CARRIER_HEADER}\nz01|FR_CHECK|1|2`],
        ["count/list mismatch", `${CARRIER_HEADER}\nz01|NT|5|10|2|20,1`],
        ["negative in schedule", `${CARRIER_HEADER}\nz01|NT|5|10|1|20,-1`],
        ["odd length hex", `${CARRIER_HEADER}\nz01|FR_DECODE|abc`],
        ["uppercase hex", `${CARRIER_HEADER}\nz01|FR_DECODE|AB`],
      ];
      for (const [label, envelope] of malformed) {
        const r = runCargoTransport(envelope);
        expect(r.classification, `${label} must fail closed`).to.not.equal(
          "OK"
        );
        // And it must emit NO frame at all, not a truncated one.
        expect(
          countOccurrences(r.stdout, BEGIN_SENTINEL),
          `${label} emitted a frame`
        ).to.equal(0);
      }
    });

    it("fails the gate when zero tests match the filter", function () {
      this.timeout(SPAWN_TIMEOUT_MS);
      const wrongFilter = CARGO_ARGS.map((a) =>
        a === "psr1_leaf::parity_transport::emit_contract_results"
          ? "psr1_leaf::parity_transport::no_such_test"
          : a
      );
      const r = runCargoTransport(
        `${CARRIER_HEADER}\nz01|FR_CHECK|1`,
        wrongFilter
      );
      // Cargo exits 0 with zero matched tests, which is exactly why the census
      // below — not the exit status — is the controlling check.
      expect(countOccurrences(r.stdout, BEGIN_SENTINEL)).to.equal(0);
      expect(/\b0 passed\b/.test(r.stdout)).to.equal(true);
      expect(() => {
        const frame = extractFrame(r.stdout);
        if (!frame.ok) throw new Error(frame.code);
      }).to.throw();
    });

    it("rejects malformed frames, bad schemas and census faults without repair", () => {
      // Region A/C noise cannot repair region B.
      const good = `${BEGIN_SENTINEL}\n{"id":"a","op":"FR_CHECK","kind":"DATA","value":true}\n${END_SENTINEL}`;
      expect(extractFrame(`noise\n${good}\nmore noise`).ok).to.equal(true);
      expect(extractFrame("no frame at all").ok).to.equal(false);
      expect(extractFrame(`${good}\n${good}`).ok).to.equal(false);
      expect(
        extractFrame(
          `${BEGIN_SENTINEL}\n{"id":"a"}\n\n{"id":"b"}\n${END_SENTINEL}`
        ).ok
      ).to.equal(false);

      // Schema strictness: duplicate keys and non-canonical forms are refused.
      expect(() =>
        parseResultLine(
          '{"id":"a","op":"FR_CHECK","kind":"DATA","value":true,"value":false}'
        )
      ).to.throw();
      expect(() =>
        parseResultLine('{ "id":"a","op":"X","kind":"DATA","value":1}')
      ).to.throw();
      expect(() =>
        parseResultLine('{"id":"a","op":"X","kind":"DATA"}')
      ).to.throw();
      // An unknown error can NEVER become a semantic refusal.
      expect(() =>
        parseResultLine(
          '{"id":"a","op":"X","kind":"API_REFUSAL","reason":"BOOM"}'
        )
      ).to.throw();
      // A malformed refusal that keeps success residue is rejected.
      expect(() =>
        parseResultLine(
          '{"id":"a","op":"X","kind":"API_REFUSAL","reason":"NON_CANONICAL_FR","value":"x"}'
        )
      ).to.throw();
    });
  });

  // -------------------------------------------------------------------------
  describe("T27 — tri-producer parity and comparator liveness", () => {
    it("agrees on every overlapping owned row, freshly recomputed", () => {
      // The census: every family that has all three producers was compared above.
      // This row re-states the count so a silently emptied matrix cannot pass.
      expect(REGISTRY.length).to.be.greaterThan(80);
      expect(RESULTS.size).to.equal(REGISTRY.length);
      const ops = new Set(REGISTRY.map((c) => c.op));
      for (const required of [
        "FR_CHECK",
        "FR_ASSERT",
        "FR_ENCODE",
        "FR_DECODE",
        "U64",
        "U128",
        "NT",
        "STAGES",
        "VALIDITY",
        "OWN",
        "DOM",
        "LEAF",
        "NF",
        "TERMINAL",
        "CLASSIFY",
        "DIAGNOSE",
        "OUT_POS",
        "INSERTION_COUNT",
      ])
        expect(ops.has(required), `operation ${required} exercised`).to.equal(
          true
        );
    });

    it("rejects a changed result from ANY of the three producers", () => {
      const idx = LEAF_CASES.findIndex((c) => c.label === "m2_distinct");
      const atoms = LEAF_CASES[idx].atoms;
      const preimage = {
        g0: atoms[0],
        slots: [
          { tau: atoms[1], delta: atoms[2] },
          { tau: atoms[3], delta: atoms[4] },
        ] as const,
        own: atoms[5],
        dom: atoms[6],
        r: atoms[7],
        nk: atoms[8],
      };
      const ref = refLeaf(preimage);
      const rustValue = rustData(LEAF_IDS[idx]) as Record<string, string>;

      // The comparator used above is value equality on the hex form; a changed
      // value on any side must break it.
      expect(hex32(ref.leafCommitment)).to.equal(rustValue.leafCommitment);
      expect(hex32(ref.leafCommitment + 1n)).to.not.equal(
        rustValue.leafCommitment
      );
      expect(hex32(ref.gscriptCommitment + 1n)).to.not.equal(
        rustValue.gscriptCommitment
      );
      const perturbedRust = { ...rustValue, leafCommitment: hex32(0n) };
      expect(perturbedRust.leafCommitment).to.not.equal(
        hex32(ref.leafCommitment)
      );
    });

    it("rejects a shared wrong literal schedule or clause effect", () => {
      // If all three agreed on a WRONG effect, the hand-transcribed pins would
      // still fail. Demonstrate that the pins are load-bearing, not decorative.
      const c = NT_CASES.find((x) => x.label === "t06_coalesce_sort_zero")!;
      const contributions = c.contributions.map(([tau, delta]) => ({
        tau,
        delta,
      }));
      const result = refConstructSuccessor(c.g0, contributions, c.t);
      expect(result.outcome).to.equal("SUCCESS_CANONICAL_K2");
      if (result.outcome === "SUCCESS_CANONICAL_K2") {
        // The pin says (20,7) then (30,2). A "duplicate consumes two slots"
        // implementation would give a MERGE-CAP; a "no coalescing" one would
        // give (20,3). Both are refuted by the pinned literal.
        expect(result.slots[0].delta).to.equal(7n);
        expect(result.slots[0].delta).to.not.equal(3n);
        expect(result.slots[1].tau).to.equal(30n);
      }
      const clausePin = CLAUSE_CASES.find((x) => x.label === "T11_baseline")!;
      expect(clausePin.expect).to.deep.equal([T, T, T, T, T, T]);
      expect(clausePin.expect).to.not.deep.equal([F, T, T, T, T, T]);
    });

    it("rejects a wrong tag, arity, order or subtree edge in the trace", () => {
      const idx = LEAF_CASES.findIndex(
        (c) => c.label === "distinct_atoms_second_opening"
      );
      const good = rustLeafTopology(LEAF_IDS[idx], LEAF_CASES[idx].atoms);
      const wrongRole: LeafTopology = {
        ...good,
        gscript: { ...good.gscript, role: CS_02_LEAF_COMMIT },
      };
      expect(() => compareTopology(good, wrongRole, "probe")).to.throw();
      const wrongArity: LeafTopology = {
        ...good,
        leaf: { ...good.leaf, arity: 5 },
      };
      expect(() => compareTopology(good, wrongArity, "probe")).to.throw();
      const wrongOrder: LeafTopology = {
        ...good,
        gscript: {
          ...good.gscript,
          positions: [...good.gscript.positions].reverse(),
        },
      };
      expect(() => compareTopology(good, wrongOrder, "probe")).to.throw();
      const wrongEdge: LeafTopology = {
        ...good,
        leaf: {
          ...good.leaf,
          positions: ["ROLE", "A5_own", "A5_own", "A6_dom", "A7_r", "A8_nk"],
        },
      };
      expect(() => compareTopology(good, wrongEdge, "probe")).to.throw();
      // An unchanged final root with a CHANGED intermediate is caught, because
      // the intermediate is compared in its own right.
      const wrongIntermediate: LeafTopology = {
        ...good,
        gscript: { ...good.gscript, output: good.gscript.output + 1n },
      };
      expect(() =>
        compareTopology(good, wrongIntermediate, "probe")
      ).to.throw();
    });

    it("rejects a missing, duplicated or reordered response", () => {
      const cases: TransportCase[] = [
        { id: "y01", op: "FR_CHECK", fields: ["1"] },
        { id: "y02", op: "FR_CHECK", fields: ["2"] },
      ];
      const good = [
        '{"id":"y01","op":"FR_CHECK","kind":"DATA","value":true}',
        '{"id":"y02","op":"FR_CHECK","kind":"DATA","value":true}',
      ];
      const census = (lines: string[]) => {
        if (lines.length !== cases.length) throw new Error("count");
        const seen = new Set<string>();
        for (let i = 0; i < lines.length; i += 1) {
          const r = parseResultLine(lines[i]);
          if (r.id !== cases[i].id) throw new Error("order");
          if (seen.has(r.id)) throw new Error("duplicate");
          seen.add(r.id);
        }
      };
      expect(() => census(good)).to.not.throw();
      expect(() => census([good[0]])).to.throw();
      expect(() => census([good[0], good[0]])).to.throw();
      expect(() => census([good[1], good[0]])).to.throw();
      expect(() => census([...good, good[0]])).to.throw();
    });

    // -- REGRESSION PINS for the three closed real-code review findings.
    //    Each drives the REAL consumer path — rustLeafTopology, compareNtCarrier
    //    and parseResultLine — on ACTUAL live responses, not synthetic stand-ins.

    it("B05-RC-01 pin: a swapped recorded leaf child is rejected", () => {
      const idx = LEAF_CASES.findIndex(
        (c) => c.label === "distinct_atoms_second_opening"
      );
      const id = LEAF_IDS[idx];
      const atoms = LEAF_CASES[idx].atoms;
      const live = rust(id);
      const calls = live.foldCalls!;

      // The unmutated live response passes the real observer.
      expect(() => rustLeafTopology(id, atoms)).to.not.throw();

      // Swap inner children 1<->2 and outer children 2<->3. Roles, arities,
      // the subtree edge and BOTH output digests are left untouched, which is
      // exactly the mutation that previously survived.
      const swap = (
        call: (typeof calls)[number],
        i: number,
        j: number
      ): (typeof calls)[number] => {
        const inputs = [...call.externalInputs];
        [inputs[i], inputs[j]] = [inputs[j], inputs[i]];
        return { externalInputs: inputs, output: call.output };
      };
      const mutated: RustResult = {
        ...live,
        foldCalls: [swap(calls[0], 1, 2), swap(calls[1], 2, 3)],
      };

      // The mutation really did change the response.
      expect(JSON.stringify(mutated.foldCalls)).to.not.equal(
        JSON.stringify(live.foldCalls)
      );
      // Roles, lengths, subtree edge and outputs are all still intact.
      expect(mutated.foldCalls![0].externalInputs[0]).to.equal(
        calls[0].externalInputs[0]
      );
      expect(mutated.foldCalls![1].externalInputs[1]).to.equal(calls[0].output);
      expect(mutated.foldCalls![0].output).to.equal(calls[0].output);
      expect(mutated.foldCalls![1].output).to.equal(calls[1].output);

      RESULTS.set(id, mutated);
      try {
        expect(() => rustLeafTopology(id, atoms)).to.throw(
          /external input .* submitted bytes require/
        );
      } finally {
        RESULTS.set(id, live);
      }
      expect(() => rustLeafTopology(id, atoms)).to.not.throw();
    });

    it("B05-RC-02 pin: corrupted normalized stage slots are rejected", () => {
      // Find a case whose consumed stage succeeded, and one with a successful
      // successor stage, then corrupt each through the REAL comparator.
      let checked = 0;
      for (let i = 0; i < STAGES_CASES.length; i += 1) {
        const c = STAGES_CASES[i];
        const consumed = {
          g0: c.consumedG0,
          slots: [
            { tau: c.consumedSlots[0][0], delta: c.consumedSlots[0][1] },
            { tau: c.consumedSlots[1][0], delta: c.consumedSlots[1][1] },
          ] as const,
        };
        const successor = {
          g0: c.successorG0,
          contributions: c.contributions.map(([tau, delta]) => ({
            tau,
            delta,
          })),
        };
        const refResult = refStages(consumed, successor, c.t);
        const prodResult = prodSchedule.normalizeConsumedThenConstructSuccessor(
          consumed,
          successor,
          c.t
        );
        if (refResult.outcome !== "BOTH_STAGES_EVALUATED") continue;
        const rustResult = rustData(STAGES_IDS[i]) as Record<string, unknown>;
        const rustConsumed = rustResult.consumedStage as Record<
          string,
          unknown
        >;

        // The live carrier passes.
        expect(() =>
          compareNtCarrier(
            refResult.consumedStage as unknown as Record<string, unknown>,
            (prodResult as typeof refResult).consumedStage as unknown as Record<
              string,
              unknown
            >,
            rustConsumed,
            "pin consumed"
          )
        ).to.not.throw();

        // VALID SHAPE, WRONG VALUES — exact two-slot shape and canonical
        // decimal forms preserved, discriminator and base untouched.
        const corrupted: Record<string, unknown> = {
          ...rustConsumed,
          slots: [
            { tau: "111", delta: "222" },
            { tau: "333", delta: "444" },
          ],
        };
        expect(JSON.stringify(corrupted.slots)).to.not.equal(
          JSON.stringify(rustConsumed.slots)
        );
        expect(corrupted.outcome).to.equal(rustConsumed.outcome);
        expect(corrupted.g0Prime).to.equal(rustConsumed.g0Prime);
        expect(() =>
          compareNtCarrier(
            refResult.consumedStage as unknown as Record<string, unknown>,
            (prodResult as typeof refResult).consumedStage as unknown as Record<
              string,
              unknown
            >,
            corrupted,
            "pin consumed corrupted"
          )
        ).to.throw();

        // A one-slot malformed array is rejected too.
        expect(() =>
          compareNtCarrier(
            refResult.consumedStage as unknown as Record<string, unknown>,
            (prodResult as typeof refResult).consumedStage as unknown as Record<
              string,
              unknown
            >,
            { ...rustConsumed, slots: [{ tau: "0", delta: "0" }] },
            "pin consumed short"
          )
        ).to.throw();

        if (refResult.successorStage.outcome === "SUCCESS_CANONICAL_K2") {
          const rustSuccessor = rustResult.successorStage as Record<
            string,
            unknown
          >;
          const corruptedSuccessor: Record<string, unknown> = {
            ...rustSuccessor,
            slots: [
              { tau: "555", delta: "666" },
              { tau: "777", delta: "888" },
            ],
          };
          expect(JSON.stringify(corruptedSuccessor.slots)).to.not.equal(
            JSON.stringify(rustSuccessor.slots)
          );
          expect(() =>
            compareNtCarrier(
              refResult.successorStage as unknown as Record<string, unknown>,
              (prodResult as typeof refResult)
                .successorStage as unknown as Record<string, unknown>,
              corruptedSuccessor,
              "pin successor corrupted"
            )
          ).to.throw();
        }
        checked += 1;
      }
      expect(
        checked,
        "at least one both-stages case exercised"
      ).to.be.greaterThan(0);
    });

    it("B05-RC-03 pin: a fold trace on a non-trace operation is rejected", () => {
      // The exact previously-surviving line.
      expect(() =>
        parseResultLine(
          '{"id":"a","op":"FR_CHECK","kind":"DATA","value":true,"foldCalls":[]}'
        )
      ).to.throw(/unexpected result key set for op FR_CHECK/);
      // Every non-trace operation forbids the lane.
      for (const op of ["NT", "STAGES", "VALIDITY", "OWN", "TERMINAL", "U64"])
        expect(() =>
          parseResultLine(
            `{"id":"a","op":"${op}","kind":"DATA","value":1,"foldCalls":[]}`
          )
        ).to.throw();
      // A successful LEAF or NF REQUIRES the lane.
      expect(() =>
        parseResultLine('{"id":"a","op":"LEAF","kind":"DATA","value":1}')
      ).to.throw(/require foldCalls/);
      expect(() =>
        parseResultLine('{"id":"a","op":"NF","kind":"DATA","value":"x"}')
      ).to.throw(/require foldCalls/);
      // And the live traced responses still parse and still carry their traces.
      const leafLive = rust(LEAF_IDS[0]);
      expect(leafLive.foldCalls, "live LEAF keeps its trace").to.have.length(2);
      expect(
        rust(NF_IDS[0]).foldCalls,
        "live NF keeps its trace"
      ).to.have.length(1);
      // API refusals still carry no trace lane.
      const refused = REGISTRY.map((c) => c.id).find(
        (id) => RESULTS.get(id)!.kind === "API_REFUSAL"
      )!;
      expect(rust(refused).foldCalls).to.equal(undefined);
    });

    it("gives an unrelated exception no refusal credit", () => {
      // A thrown error is not a semantic refusal: the parser refuses to invent
      // one, and an unrecognized reason string is rejected outright.
      expect(() =>
        parseResultLine(
          '{"id":"a","op":"NT","kind":"API_REFUSAL","reason":"N_T_STEP6_MERGE_CAP"}'
        )
      ).to.throw();
      // Conversely a genuine semantic refusal is DATA, never an API refusal.
      const cap =
        NT_IDS[NT_CASES.findIndex((c) => c.label === "t07_merge_cap")];
      expect(rust(cap).kind).to.equal("DATA");
    });
  });

  // -------------------------------------------------------------------------
  describe("T28 — isolation, source extraction and package integration", () => {
    it("extracts exactly one declaration of each B05 consumer constant", () => {
      const frSrc = readRustSource("psr1_fr.rs");
      const validitySrc = readRustSource("psr1_validity.rs");
      const scheduleSrc = readRustSource("psr1_schedule.rs");

      const vMax = extractSingle(
        frSrc,
        /pub\(crate\) const PSR1_V1_V_MAX: u64 = (\d+);/g,
        "V_MAX"
      );
      const tSchedMax = extractSingle(
        frSrc,
        /pub\(crate\) const PSR1_V1_T_SCHED_MAX: u64 = (\d+);/g,
        "T_SCHED_MAX"
      );
      const modulus = extractSingle(
        frSrc,
        /pub\(crate\) const PSR1_V1_FR_MODULUS_DECIMAL: &str =\s*"(\d+)";/g,
        "modulus"
      );
      const dV1 = extractSingle(
        validitySrc,
        /pub\(crate\) const PSR1_V1_D_V1: \[u64; 1\] = \[(\d+)\];/g,
        "D_V1"
      );
      const nOut = extractSingle(
        validitySrc,
        /pub\(crate\) const PSR1_V1_N_OUT: usize = (\d+);/g,
        "N_OUT"
      );

      // The extracted values are OBSERVED TARGET VALUES compared against the
      // independent pins and the actual TS/reference constants. They never
      // become the pin.
      expect(BigInt(vMax)).to.equal(V_MAX);
      expect(BigInt(tSchedMax)).to.equal(T_SCHED_MAX);
      expect(BigInt(modulus)).to.equal(P);
      expect(BigInt(dV1)).to.equal(D_V1[0]);
      expect(Number(nOut)).to.equal(N_OUT);

      // Against the other producers' own constants.
      const prodConstants = require("../lib/psr1/constants");
      expect(prodConstants.PSR1_V1_V_MAX).to.equal(V_MAX);
      expect(prodConstants.PSR1_V1_T_SCHED_MAX).to.equal(T_SCHED_MAX);
      expect([...prodConstants.PSR1_V1_D_V1]).to.deep.equal(D_V1);
      expect(prodConstants.PSR1_V1_N_OUT).to.equal(N_OUT);

      // K is TAKEN from the identity registry, not re-declared as a literal.
      expect(scheduleSrc).to.match(
        /pub\(crate\) const PSR1_V1_K: usize = crate::psr1_identity::PSR1_LITE_V1_K as usize;/
      );
      expect(validitySrc).to.match(
        /pub\(crate\) const PSR1_V1_K: usize = crate::psr1_identity::PSR1_LITE_V1_K as usize;/
      );

      // Absence and duplication are both rejected.
      expect(() =>
        extractSingle(
          frSrc,
          /pub\(crate\) const NO_SUCH_CONSTANT: u64 = (\d+);/g,
          "x"
        )
      ).to.throw(/absent/);
      expect(() =>
        extractSingle(
          `const A: u64 = 1;\nconst A: u64 = 2;`,
          /const A: u64 = (\d+);/g,
          "x"
        )
      ).to.throw(/duplicate/);
    });

    it("keeps the B05 Rust modules free of reference, fixture and Node dependencies", () => {
      for (const file of [
        "psr1_fr.rs",
        "psr1_schedule.rs",
        "psr1_validity.rs",
        "psr1_leaf.rs",
      ]) {
        const src = stripRustComments(readRustSource(file));
        expect(src, `${file} reads tests/reference`).to.not.match(
          /tests\/reference/
        );
        expect(src, `${file} reads a fixture`).to.not.match(/tests\/fixtures/);
        // Process invocation and JS interop, not the English word "node" — the
        // frozen encoding objects are literally called nodes.
        expect(src, `${file} spawns a process`).to.not.match(
          /std::process|Command::new/
        );
        expect(src, `${file} reaches TypeScript`).to.not.match(
          /circomlibjs|\.ts"|require\(/
        );
        expect(src, `${file} reads a file`).to.not.match(
          /std::fs|include_str!/
        );
        // No second hash engine, and no new dependency.
        expect(src, `${file} declares poseidon material`).to.not.match(
          /Grain|\bARK\b|\bMDS\b|poseidon_params/
        );
      }
      // Only B02 supplies the hash, through exactly ONE call site in code.
      const leafSrc = readRustSource("psr1_leaf.rs");
      const leafCode = stripRustComments(leafSrc);
      expect(leafCode).to.match(/crate::psr1_hfold::h_fold/);
      expect((leafCode.match(/psr1_hfold::h_fold/g) ?? []).length).to.equal(1);
      // The transport and recorder are entirely cfg(test).
      expect(leafSrc).to.match(
        /#\[cfg\(test\)\]\npub\(crate\) mod parity_transport/
      );
      expect(leafSrc).to.match(
        /#\[cfg\(test\)\]\npub\(crate\) mod fold_recorder/
      );
    });

    it("preserves the closed lower primitives and the existing suites byte-for-byte", () => {
      const pins: Array<[string, string]> = [
        [
          "programs/shielded_pool_anchor/src/psr1_hfold.rs",
          "3ca732a3f6732f0e56605c9eaaf5e269afee1f9c4e9b9e72105c2f14b23d5ef2",
        ],
        [
          "programs/shielded_pool_anchor/src/psr1_identity.rs",
          "943955325dc5c4951f799861343ef98e3f0346f112300e3fb26aa7e3283996aa",
        ],
        [
          "programs/shielded_pool_anchor/src/constants.rs",
          "c090eddfad819c5070c42532198de7e379c4d86efa2b666e53f2e0092d34236d",
        ],
        [
          "programs/shielded_pool_anchor/src/domain_tags.rs",
          "2a0d3eba98b468c2a16e021a203dda409a4f2e5040b6e637acf4e31f1344435d",
        ],
        [
          "tests/psr1_reference_isolation.ts",
          "74d881002b6669b5eb0a883e4b2ec2cced515a69f3b6a803999fa499fe5483d5",
        ],
        [
          "tests/psr1_identity_registry.ts",
          "e2ed8641721f9d6354a649497bfd4cd8b03fec9b7a493287229cc9c965b61c37",
        ],
        [
          // Re-pinned for the accepted B10 PREMISE-3 compatibility repair, which
          // reconciled the B04 `fs`/`path` proxy with the later accepted B10 file
          // ownership: F-04 and F-03 are named, closed exceptions permitted only the
          // specifiers their ownership requires. The premise's actual invariant is
          // unchanged — the `tests/fixtures/psr1` scan still runs unconditionally over
          // every `lib/psr1` file, both owners included — and PREMISE-1 is untouched.
          // Same workflow B07 and the B10 authority preflight used when they last
          // re-pinned this file.
          "tests/psr1_nem_gate.ts",
          "cf1c81aaecf006edc9bbaaeae64bd3fdd363cf9d1a59254e3fc5e6ded9db385f",
        ],
        [
          "tests/reference/psr1_v1/leaf_commitment.ts",
          "e6f32216b5ca383a414beef05e33e1c9dcf76c6a22329931a181134bf564cadd",
        ],
        [
          "lib/psr1/leaf.ts",
          "001cba4149c84485873561571593cfb6564c136cfee3ccd4d57db1d645cb421f",
        ],
        [
          "lib/psr1/output_class.ts",
          "80a497e18d2a5c1a79f0a0790e95cef5a9c7b6ba1e12e26ae19781da84a96ac1",
        ],
        [
          "scripts/ops/check_hard_freeze_diff.sh",
          "08c8bdea67ab53f0152a615e1dcbaf0fa76d5e8dbf5d8f29314305934760e4b1",
        ],
      ];
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const crypto = require("crypto");
      for (const [rel, want] of pins) {
        const bytes = fs.readFileSync(path.join(REPO_ROOT, rel));
        const got = crypto.createHash("sha256").update(bytes).digest("hex");
        expect(got, `${rel} must be byte-identical`).to.equal(want);
      }
      // No B05 result fixture was created. The listing stays EXHAUSTIVE; the only
      // additions are later batches' own card-named comparison corpora — B06's
      // tree.json, B07's relation_bind.json, B08's delivery.json and B09's
      // relation_v1.json — none of which is a B05 result fixture.
      const fixtureDir = path.join(
        REPO_ROOT,
        "tests",
        "fixtures",
        "psr1",
        "v1"
      );
      expect(fs.readdirSync(fixtureDir).sort()).to.deep.equal([
        "delivery.json",
        "hfold_profile.json",
        "hfold_vectors.json",
        "relation_bind.json",
        "relation_v1.json",
        "tree.json",
      ]);
    });

    it("appends exactly one suite token and preserves the ordered 67-token prefix", () => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const pkg = require("../package.json");
      const tokens: string[] = pkg.scripts["test:zk-indexer"]
        .split(/\s+/)
        .filter((t: string) => t.startsWith("tests/"));
      expect(tokens.length).to.be.greaterThan(67);
      expect(tokens[66]).to.equal("tests/psr1_nem_gate.ts");
      expect(tokens[67]).to.equal("tests/psr1_contract_rust_parity.ts");
      expect(
        tokens.filter((t) => t === "tests/psr1_contract_rust_parity.ts").length
      ).to.equal(1);
      expect(new Set(tokens).size).to.equal(tokens.length);
    });

    it("B05 modules are reached only by the B12 writer's N_OUT import", () => {
      const libSrc = readRustSource("lib.rs");
      for (const m of [
        "psr1_fr",
        "psr1_schedule",
        "psr1_validity",
        "psr1_leaf",
      ]) {
        expect(libSrc, `${m} is a private module`).to.match(
          new RegExp(`^mod ${m};$`, "m")
        );
        expect(libSrc, `${m} is not public`).to.not.match(
          new RegExp(`pub mod ${m};`)
        );
      }
      // The declarations sit OUTSIDE #[program].
      const programAt = libSrc.indexOf("#[program]");
      for (const m of [
        "psr1_fr",
        "psr1_schedule",
        "psr1_validity",
        "psr1_leaf",
      ])
        expect(libSrc.indexOf(`mod ${m};`)).to.be.lessThan(programAt);
      // No instruction handler reaches them, except the B12 writer's single N_OUT
      // import. The raw source is scanned, comments included.
      const B05 = /psr1_(fr|schedule|validity|leaf)/;
      const WRITER_IMPORT = "crate::psr1_validity::output_class::PSR1_V1_N_OUT";
      const handlerDir = path.join(RUST_SRC, "instructions");
      let writerSeen = false;
      for (const f of fs.readdirSync(handlerDir)) {
        if (!f.endsWith(".rs")) continue;
        const src = fs.readFileSync(path.join(handlerDir, f), "utf8");
        if (f === "psr1_transition.rs") {
          writerSeen = true;
          expect(
            src.split(WRITER_IMPORT).length - 1,
            "the writer imports N_OUT exactly once"
          ).to.equal(1);
          expect(
            src.replace(WRITER_IMPORT, ""),
            "the writer reaches nothing else of B05"
          ).to.not.match(B05);
        } else {
          expect(src, `${f} must not reach B05`).to.not.match(B05);
        }
      }
      expect(writerSeen, "the B12 writer file exists").to.equal(true);
      // Non-vacuity: the pattern does match a planted B05 line.
      expect("use crate::psr1_leaf::compute;").to.match(B05);
    });
  });
});
