// PSR-1 Lite V1 — Batch 2 (B02) Rust H_FOLD conformance and tri-directional parity.
//
// CRYPTOGRAPHIC CONFORMANCE ONLY. No PSR resource, schedule, validity, leaf,
// nullifier, BIND, zero-face, domain, tree, TID, delivery or relation semantics are
// exercised here. A frozen role tag appears only as a concrete H_FOLD vector tag;
// B03 remains the first semantic evaluator.
//
// THE INDEPENDENCE ARCHITECTURE
//
//   PRODUCER 1  tests/reference/psr1_v1  — ARK and MDS REGENERATED from the pinned
//                                          Grain generator
//   PRODUCER 2  circomlibjs 0.1.7        — ARK and MDS STORED in the package
//   PRODUCER 3  Rust / solana_poseidon   — parameters internal to the crate, HOST arm
//
// No producer receives another producer's expected digest as a computational input:
// the Rust child is handed (tag, children) and nothing else. The committed B01 corpus
// is checked BESIDE the three live producers as a drift anchor, never AS them — if the
// fixture were deleted the three-way comparison would still be a complete gate.
//
// CLAIM BOUNDARY: `cargo test` exercises solana_poseidon's HOST arm. The BPF syscall
// arm is a different implementation, first reachable under a validator at B13/B14.
// B02 advances only the Rust host H_FOLD leg of H-12; H-12 remains OPEN.

import { spawnSync } from "child_process";
import * as path from "path";
import { expect } from "chai";

import { frToHex32, hFold } from "./reference/psr1_v1/hfold";
import {
  buildPositiveVectors,
  buildTagSeparationVectors,
  ProfileVector,
} from "./reference/psr1_v1/vector_emitter";
import { BN254_FR_MODULUS } from "./reference/psr1_v1/hfold_params";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { buildPoseidon } = require("circomlibjs");

const REPO_ROOT = path.join(__dirname, "..");

// ---------------------------------------------------------------------------
// Transport constants — the effective R1+R2+R3+R4 contract
// ---------------------------------------------------------------------------

const CARRIER = "PSR1_HFOLD_CASES_V1";
const BEGIN_SENTINEL = "<<<PSR1_HFOLD_V1_BEGIN>>>";
const END_SENTINEL = "<<<PSR1_HFOLD_V1_END>>>";

const MAX_ENVELOPE_BYTES = 65_536;
const SPAWN_TIMEOUT_MS = 300_000;
const SPAWN_MAX_BUFFER = 1024 * 1024; // 1 MiB per stream

const CASE_ID_RE = /^[A-Za-z0-9_/-]{1,32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const REASON_CODES = new Set([
  "BAD_LENGTH",
  "BAD_HEX",
  "WIDTH_NOT_WHITELISTED",
  "NON_CANONICAL_FR",
  "POSEIDON_ERROR",
]);
const RESERVED_CASE_IDS = new Set([
  BEGIN_SENTINEL,
  END_SENTINEL,
  "PSR1_HFOLD_V1_BEGIN",
  "PSR1_HFOLD_V1_END",
  "OK",
  "ERR",
  ...REASON_CODES,
]);

const CARGO_ARGS = [
  "test",
  "-p",
  "shielded_pool_anchor",
  "--lib",
  "psr1_hfold::parity_transport::emit_parity_results",
  "--",
  "--exact",
  "--nocapture",
  "--test-threads=1",
];

// ---------------------------------------------------------------------------
// Envelope encoding — deterministic ASCII, no JSON, no dependency
// ---------------------------------------------------------------------------

interface TransportCase {
  readonly id: string;
  /** externalInputs[0] is the role tag; [1..] are the children, in order. */
  readonly externalInputs: readonly string[];
}

function encodeEnvelope(cases: readonly TransportCase[]): string {
  expect(
    cases.length,
    "a transport request must carry at least one case"
  ).to.be.greaterThan(0);
  const sorted = [...cases].sort((a, b) =>
    a.id < b.id ? -1 : a.id > b.id ? 1 : 0
  );
  for (let i = 1; i < sorted.length; i++) {
    expect(sorted[i].id, "case ids must be strictly ascending").to.not.equal(
      sorted[i - 1].id
    );
  }
  const lines = sorted.map((c) => {
    const tag = c.externalInputs[0];
    const kids = c.externalInputs.slice(1);
    return `${c.id}|${tag}|${kids.length}|${kids.join(",")}`;
  });
  const envelope = lines.join("\n");
  expect(
    Buffer.byteLength(envelope, "utf8"),
    "envelope must fit the declared bound"
  ).to.be.at.most(MAX_ENVELOPE_BYTES);
  return envelope;
}

// ---------------------------------------------------------------------------
// STATE 8 — strict frame extraction (R4 controlling)
// ---------------------------------------------------------------------------

export interface FrameResult {
  readonly ok: boolean;
  readonly lines?: string[];
  readonly code?: string;
  readonly sub?: string;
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

/**
 * Extract the authoritative frame body.
 *
 * Region A (pre-BEGIN) and region C (post-END) are ordinary cargo/libtest noise and
 * are ignored. They can never repair region B: the body is sliced by absolute index
 * and validated character by character. There is NO trim, NO filter(Boolean), NO
 * newline normalization and NO leading/trailing empty-segment discard.
 */
export function extractFrame(stdout: string): FrameResult {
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

  // The authoritative frame body. Raw. Untouched.
  const raw = stdout.slice(bi + BEGIN_SENTINEL.length, ei);

  // Structural boundary validation, before any result-line parsing.
  if (raw === "\n") return { ok: false, code: "T12_EMPTY_RESULT_FRAME" };
  if (raw.length < 2 || raw[0] !== "\n")
    return {
      ok: false,
      code: "T06_MALFORMED_RESULT_LINE",
      sub: "g_MISSING_LEADING_LF",
    };
  if (raw[raw.length - 1] !== "\n")
    return {
      ok: false,
      code: "T06_MALFORMED_RESULT_LINE",
      sub: "h_MISSING_TRAILING_LF",
    };

  // Remove EXACTLY one protocol LF at each boundary. Never repeatedly.
  const inner = raw.slice(1, raw.length - 1);
  const lines = inner.split("\n"); // empty segments deliberately preserved
  for (const l of lines) {
    if (l === "")
      return {
        ok: false,
        code: "T06_MALFORMED_RESULT_LINE",
        sub: "i_EMPTY_SEGMENT",
      };
    if (l.indexOf("\r") >= 0)
      return {
        ok: false,
        code: "T06_MALFORMED_RESULT_LINE",
        sub: "j_CR_IN_FRAME",
      };
  }
  return { ok: true, lines };
}

export interface ParsedResult {
  readonly id: string;
  readonly status: "OK" | "ERR";
  readonly value: string;
}

/** Phase 6 result-line classification, applied only after structural validation. */
export interface ParseOutcome {
  readonly ok: boolean;
  readonly results?: ParsedResult[];
  readonly code?: string;
  readonly sub?: string;
}

export function parseResults(
  lines: readonly string[],
  submitted: readonly string[]
): ParseOutcome {
  const parsed: ParsedResult[] = [];
  for (const line of lines) {
    const f = line.split("|");
    if (f.length !== 3)
      return { ok: false, code: "T06_MALFORMED_RESULT_LINE", sub: "a_ARITY" };
    if (!CASE_ID_RE.test(f[0]))
      return {
        ok: false,
        code: "T06_MALFORMED_RESULT_LINE",
        sub: "b_ID_GRAMMAR",
      };
    if (RESERVED_CASE_IDS.has(f[0]))
      return {
        ok: false,
        code: "T06_MALFORMED_RESULT_LINE",
        sub: "c_ID_RESERVED",
      };
    if (f[1] !== "OK" && f[1] !== "ERR")
      return { ok: false, code: "T06_MALFORMED_RESULT_LINE", sub: "d_STATUS" };
    if (f[1] === "OK" && !HEX64_RE.test(f[2]))
      return { ok: false, code: "T06_MALFORMED_RESULT_LINE", sub: "e_DIGEST" };
    if (f[1] === "ERR" && !REASON_CODES.has(f[2]))
      return { ok: false, code: "T06_MALFORMED_RESULT_LINE", sub: "f_REASON" };
    parsed.push({ id: f[0], status: f[1] as "OK" | "ERR", value: f[2] });
  }
  if (parsed.length > submitted.length)
    return { ok: false, code: "T10_EXTRA_RESULT" };
  const submittedSet = new Set(submitted);
  for (const r of parsed)
    if (!submittedSet.has(r.id))
      return { ok: false, code: "T07_UNKNOWN_CASE_ID" };
  const seen = new Set<string>();
  for (const r of parsed) {
    if (seen.has(r.id)) return { ok: false, code: "T08_DUPLICATE_RESULT_ID" };
    seen.add(r.id);
  }
  if (parsed.length < submitted.length)
    return { ok: false, code: "T09_MISSING_RESULT" };
  for (let i = 0; i < submitted.length; i++)
    if (parsed[i].id !== submitted[i])
      return { ok: false, code: "T11_RESULT_ORDER_MISMATCH" };
  return { ok: true, results: parsed };
}

// ---------------------------------------------------------------------------
// STATE 7 — subprocess classification
// ---------------------------------------------------------------------------

interface SpawnOutcome {
  readonly classification: string;
  readonly detail: string;
  readonly stdout: string;
  readonly stderr: string;
  readonly status: number | null;
}

function runCargoTransport(envelope: string | null): SpawnOutcome {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (envelope === null) delete env[CARRIER];
  else env[CARRIER] = envelope;

  const r = spawnSync("cargo", CARGO_ARGS, {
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
    if (code === "ETIMEDOUT")
      return {
        classification: "SUBPROCESS_TIMEOUT",
        detail: code,
        stdout,
        stderr,
        status: null,
      };
    const capped =
      Buffer.byteLength(stdout) >= SPAWN_MAX_BUFFER ||
      Buffer.byteLength(stderr) >= SPAWN_MAX_BUFFER
        ? " MAXBUFFER_SUSPECTED"
        : "";
    return {
      classification: "SUBPROCESS_SPAWN_FAILURE",
      detail: `${code} ${r.error.message}${capped}`,
      stdout,
      stderr,
      status: null,
    };
  }
  if (r.signal !== null && r.signal !== undefined)
    return {
      classification: "SUBPROCESS_SIGNAL_TERMINATION",
      detail: String(r.signal),
      stdout,
      stderr,
      status: null,
    };
  if (r.status !== 0)
    return {
      classification: "SUBPROCESS_NONZERO_EXIT",
      detail: `status=${r.status}`,
      stdout,
      stderr,
      status: r.status,
    };
  // R3-D-01: an exact filter matching zero tests exits 0. That must not fall
  // through and be misclassified as a missing frame.
  if (stdout.indexOf("running 1 test") < 0)
    return {
      classification: "P5_FILTER_MATCHED_ZERO_TESTS",
      detail: "cargo filter matched no test; the transport never executed",
      stdout,
      stderr,
      status: r.status,
    };
  return { classification: "OK", detail: "", stdout, stderr, status: r.status };
}

/** One spawn plus full Phase 6 validation. Any failure is blocking. */
function runParitySpawn(
  cases: readonly TransportCase[]
): Map<string, ParsedResult> {
  const envelope = encodeEnvelope(cases);
  const submitted = [...cases]
    .map((c) => c.id)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const out = runCargoTransport(envelope);
  expect(
    out.classification,
    `subprocess: ${out.detail}\n--- stderr ---\n${out.stderr.slice(-4000)}`
  ).to.equal("OK");
  const frame = extractFrame(out.stdout);
  if (!frame.ok) {
    expect(
      `TRANSPORT_OUTPUT_INVALID/${frame.code}${
        frame.sub ? "/" + frame.sub : ""
      }`
    ).to.equal("ACCEPT");
    throw new Error("unreachable");
  }
  const parsedOut = parseResults(frame.lines as string[], submitted);
  if (!parsedOut.ok) {
    expect(`TRANSPORT_OUTPUT_INVALID/${parsedOut.code}`).to.equal("ACCEPT");
    throw new Error("unreachable");
  }
  const m = new Map<string, ParsedResult>();
  for (const r of parsedOut.results as ParsedResult[]) m.set(r.id, r);
  return m;
}

// ---------------------------------------------------------------------------
// Producers 1 and 2 — live, in-process
// ---------------------------------------------------------------------------

let poseidon: any;
let F: any;

/** PRODUCER 2: circomlibjs, driven exactly as H_FOLD specifies. */
function circomlibHFold(tag: bigint, children: readonly bigint[]): bigint {
  return F.toObject(poseidon([tag, ...children])) as bigint;
}

function hexToBig(h: string): bigint {
  return BigInt("0x" + h);
}

/** PRODUCER 1, computed once. The single reference-leg injection point. */
function refDigest(v: ProfileVector): string {
  return frToHex32(
    hFold(
      hexToBig(v.externalInputs[0]),
      v.externalInputs.slice(1).map(hexToBig)
    )
  );
}

/** PRODUCER 2, computed once. The single circomlibjs-leg injection point. */
function circomDigest(v: ProfileVector): string {
  return frToHex32(
    circomlibHFold(
      hexToBig(v.externalInputs[0]),
      v.externalInputs.slice(1).map(hexToBig)
    )
  );
}

/** Pure. Returns a new case list with external inputs 0 and 1 transposed for one id. */
export function withSwappedExternalInputs01(
  cases: readonly ProfileVector[],
  targetId: string
): readonly ProfileVector[] {
  return cases.map((c) => {
    if (c.id !== targetId) return c;
    const swapped: string[] = c.externalInputs.slice();
    const a = swapped[0];
    swapped[0] = swapped[1];
    swapped[1] = a;
    return { ...c, externalInputs: swapped };
  });
}

// ---------------------------------------------------------------------------

describe("PSR-1 Lite V1 — B02 Rust H_FOLD conformance and tri-directional parity", () => {
  // 52 = 46 ordinary positives ++ 6 tag-separation vectors. BOTH builders are
  // required; the six N-05 vectors are gate 13's authority.
  const ordinary = buildPositiveVectors();
  const tagSep = buildTagSeparationVectors();
  const positives: readonly ProfileVector[] = [...ordinary, ...tagSep];

  let rustResults: Map<string, ParsedResult>;

  before(async function () {
    this.timeout(1_000_000);
    poseidon = await buildPoseidon();
    F = poseidon.F;
    rustResults = runParitySpawn(positives);
  });

  // ---- corpus shape ----

  it("uses the complete 52-case positive corpus (46 + 6)", () => {
    expect(ordinary.length).to.equal(46);
    expect(tagSep.length).to.equal(6);
    expect(positives.length).to.equal(52);
    expect(new Set(positives.map((p) => p.id)).size).to.equal(52);
  });

  it("covers all six required widths", () => {
    const widths = new Set(positives.map((p) => p.externalInputs.length + 1));
    expect([...widths].sort((a, b) => a - b)).to.deep.equal([
      4, 5, 6, 7, 9, 10,
    ]);
  });

  // ---- GATE 9 — B17 t=7 / B18 t=5, selector at external input 1 ----

  it("gate 9: B17 is t=7 and B18 is t=5, with the selector at external input 1", () => {
    const b17 = positives.find((p) => p.id === "P-07/B17")!;
    expect(b17.externalInputs.length + 1, "B17 width").to.equal(7);
    expect(
      hexToBig(b17.externalInputs[0]),
      "role tag at external input 0"
    ).to.equal(23n);
    expect(
      hexToBig(b17.externalInputs[1]),
      "SEL_EFFECT_COMMIT at external input 1"
    ).to.equal(17n);

    for (const id of [
      "P-07/B18-acc0",
      "P-07/B18-acc1",
      "P-07/B18-acc2",
      "P-07/B18-len0",
    ]) {
      const v = positives.find((p) => p.id === id)!;
      expect(v.externalInputs.length + 1, `${id} width`).to.equal(5);
      expect(hexToBig(v.externalInputs[0]), `${id} role tag`).to.equal(23n);
      expect(hexToBig(v.externalInputs[1]), `${id} SEL_ACCOUNT_SET`).to.equal(
        18n
      );
    }
  });

  // ---- GATES 10, 11, 12 — three live producers plus a separate drift anchor ----

  it("gate 10: the B01 reference and Rust agree on all 52 positive cases", () => {
    for (const v of positives) {
      const r = rustResults.get(v.id)!;
      expect(r.status, `${v.id} must compute`).to.equal("OK");
      expect(r.value, `${v.id}: RUST == REF`).to.equal(refDigest(v));
    }
  });

  it("gate 11: circomlibjs and Rust agree on all 52 positive cases", () => {
    for (const v of positives) {
      const r = rustResults.get(v.id)!;
      expect(r.value, `${v.id}: RUST == CIRCOM`).to.equal(circomDigest(v));
    }
  });

  it("gate 12: all three live producers agree, and the fixture is a separate anchor", () => {
    for (const v of positives) {
      const rust = rustResults.get(v.id)!.value;
      const ref = refDigest(v);
      const circom = circomDigest(v);
      expect(rust, `${v.id}: RUST == REF`).to.equal(ref);
      expect(rust, `${v.id}: RUST == CIRCOM`).to.equal(circom);
      expect(ref, `${v.id}: REF == CIRCOM`).to.equal(circom);
      // Separate drift anchor. The verdict above does not depend on it.
      expect(rust, `${v.id}: RUST == FIXTURE (drift anchor)`).to.equal(
        v.expected
      );
    }
  });

  it("gate 13: the P-03/N-05 tag-separation corpus separates domains", () => {
    const p03 = positives.filter((p) => p.id.startsWith("P-03/"));
    const n05 = positives.filter((p) => p.id.startsWith("N-05/"));
    expect(p03.length, "P-03 covers every allocated role tag").to.equal(15);
    expect(n05.length, "N-05 covers the six RS-02 siblings").to.equal(6);

    // N-05 is the SIBLING-SUBSTITUTION probe: each RS-02 node role is applied to
    // an identical child list at its shared width, so any two siblings at the same
    // width differ ONLY in their role tag. If domain separation works, their
    // Rust-computed digests must differ.
    const byWidth = new Map<number, ProfileVector[]>();
    for (const v of n05) {
      const t = v.externalInputs.length + 1;
      if (!byWidth.has(t)) byWidth.set(t, []);
      byWidth.get(t)!.push(v);
    }
    expect([...byWidth.keys()].sort((a, b) => a - b)).to.deep.equal([6, 7, 9]);
    for (const [t, group] of byWidth) {
      expect(group.length, `two siblings share t=${t}`).to.equal(2);
      const [a, b] = group;
      expect(
        a.externalInputs.slice(1),
        `t=${t} siblings share an identical child list`
      ).to.deep.equal(b.externalInputs.slice(1));
      expect(
        a.externalInputs[0],
        `t=${t} siblings differ only in the role tag`
      ).to.not.equal(b.externalInputs[0]);
      expect(
        rustResults.get(a.id)!.value,
        `${a.id} must separate from ${b.id}`
      ).to.not.equal(rustResults.get(b.id)!.value);
    }

    // Every allocated role tag separates: all 15 P-03 digests are distinct.
    const p03Digests = p03.map((v) => rustResults.get(v.id)!.value);
    expect(
      new Set(p03Digests).size,
      "all 15 P-03 digests are distinct"
    ).to.equal(15);
  });

  // ---- Negative / refusal coverage through the transport ----

  it("refuses malformed and non-conforming cases with attributable reason codes", () => {
    const modulusHex = BN254_FR_MODULUS.toString(16).padStart(64, "0");
    const rPlus1Hex = (BN254_FR_MODULUS + 1n).toString(16).padStart(64, "0");
    const one = "0".repeat(63) + "1";
    const tag = "0".repeat(62) + "0b";

    const negatives: TransportCase[] = [
      { id: "P-05/child-eq-r", externalInputs: [tag, modulusHex, one] },
      { id: "P-05/child-eq-r-plus-1", externalInputs: [tag, rPlus1Hex, one] },
      { id: "P-05/bytes32-ge-r", externalInputs: [tag, "f".repeat(64), one] },
      { id: "P-05/bytes31", externalInputs: [tag, "0".repeat(62), one] },
      { id: "P-05/bytes33", externalInputs: [tag, "0".repeat(66), one] },
      {
        id: "R-01/non-whitelisted-width",
        externalInputs: [tag, one, one, one, one, one, one],
      },
      { id: "X-01/bad-hex", externalInputs: [tag, "Z".repeat(64), one] },
    ];
    const expected: Record<string, string> = {
      "P-05/child-eq-r": "NON_CANONICAL_FR",
      "P-05/child-eq-r-plus-1": "NON_CANONICAL_FR",
      "P-05/bytes32-ge-r": "NON_CANONICAL_FR",
      "P-05/bytes31": "BAD_LENGTH",
      "P-05/bytes33": "BAD_LENGTH",
      "R-01/non-whitelisted-width": "WIDTH_NOT_WHITELISTED",
      "X-01/bad-hex": "BAD_HEX",
    };

    const got = runParitySpawn(negatives);
    for (const c of negatives) {
      const r = got.get(c.id)!;
      expect(r.status, `${c.id} must be refused`).to.equal("ERR");
      expect(r.value, `${c.id} must reject for its own reason`).to.equal(
        expected[c.id]
      );
    }
  });

  // ---- GATE 15 — deterministic repeated execution (2 spawns, the binding cap) ----

  it("gate 15: the identical envelope spawned twice yields identical result documents", () => {
    const subset = positives.slice(0, 8);
    const a = runParitySpawn(subset);
    const b = runParitySpawn(subset);
    expect([...a.keys()].sort()).to.deep.equal([...b.keys()].sort());
    for (const k of a.keys())
      expect(a.get(k)!.value, k).to.equal(b.get(k)!.value);
  });

  // ---- GATE 16b — strict frame probes F1..F14, ZERO cargo spawns ----

  describe("gate 16b: strict frame extraction (zero cargo spawns)", () => {
    const RL = "P-01/t4|OK|" + "0".repeat(64);
    const RL2 = "P-01/t5|OK|" + "1".repeat(64);
    const PRE =
      "\nrunning 1 test\ntest parity_transport::emit_parity_results ... ";
    const POST = "\nok\n\ntest result: ok. 1 passed; 0 failed\n";
    const B = BEGIN_SENTINEL;
    const E = END_SENTINEL;

    const probes: [string, string, string, string?][] = [
      ["F1  canonical frame", PRE + B + "\n" + RL + "\n" + E + POST, "ACCEPT"],
      [
        "F2  missing LF after BEGIN",
        PRE + B + RL + "\n" + E + POST,
        "T06_MALFORMED_RESULT_LINE",
        "g_MISSING_LEADING_LF",
      ],
      [
        "F3  extra blank line after BEGIN",
        PRE + B + "\n\n" + RL + "\n" + E + POST,
        "T06_MALFORMED_RESULT_LINE",
        "i_EMPTY_SEGMENT",
      ],
      [
        "F4  missing LF before END",
        PRE + B + "\n" + RL + E + POST,
        "T06_MALFORMED_RESULT_LINE",
        "h_MISSING_TRAILING_LF",
      ],
      [
        "F5  extra blank line before END",
        PRE + B + "\n" + RL + "\n\n" + E + POST,
        "T06_MALFORMED_RESULT_LINE",
        "i_EMPTY_SEGMENT",
      ],
      ["F6  empty body", PRE + B + "\n" + E + POST, "T12_EMPTY_RESULT_FRAME"],
      [
        "F7  duplicate BEGIN",
        PRE + B + "\n" + RL + "\n" + E + POST + B,
        "T03_DUPLICATE_BEGIN_SENTINEL",
      ],
      [
        "F8  duplicate END",
        PRE + B + "\n" + RL + "\n" + E + POST + E,
        "T04_DUPLICATE_END_SENTINEL",
      ],
      [
        "F9  heavy cargo noise",
        "Compiling x v0.1.0\nwarning: unused\n" +
          PRE +
          B +
          "\n" +
          RL +
          "\n" +
          RL2 +
          "\n" +
          E +
          POST,
        "ACCEPT",
      ],
      [
        "F10 sentinel-like text outside frame",
        PRE + B + "\n" + RL + "\n" + E + "\nnote: saw " + B + " earlier\n",
        "T03_DUPLICATE_BEGIN_SENTINEL",
      ],
      [
        "F11 extra LF post-BEGIN, bare",
        B + "\n\n" + RL + "\n" + E,
        "T06_MALFORMED_RESULT_LINE",
        "i_EMPTY_SEGMENT",
      ],
      [
        "F12 internal blank line",
        B + "\n" + RL + "\n\n" + RL2 + "\n" + E,
        "T06_MALFORMED_RESULT_LINE",
        "i_EMPTY_SEGMENT",
      ],
      [
        "F13 CR inside the frame",
        B + "\n" + RL + "\r\n" + E,
        "T06_MALFORMED_RESULT_LINE",
        "j_CR_IN_FRAME",
      ],
      [
        "F14 no frame at all",
        "running 1 test\nok\n",
        "T01_MISSING_BEGIN_SENTINEL",
      ],
    ];

    for (const [name, input, want, wantSub] of probes) {
      it(name, () => {
        const r = extractFrame(input);
        if (want === "ACCEPT") {
          expect(r.ok, `${name} must be accepted`).to.equal(true);
        } else {
          expect(r.ok, `${name} must be rejected`).to.equal(false);
          expect(r.code).to.equal(want);
          if (wantSub) expect(r.sub).to.equal(wantSub);
        }
      });
    }

    it("rejects malformed result lines and count/set/order defects", () => {
      const sub = ["A-1", "B-2"];
      const mk = (id: string) => `${id}|OK|${"0".repeat(64)}`;
      expect(parseResults([`A-1|OK|${"0".repeat(64)}|x`], sub)).to.include({
        sub: "a_ARITY",
      });
      expect(parseResults([`bad.id|OK|${"0".repeat(64)}`], sub)).to.include({
        sub: "b_ID_GRAMMAR",
      });
      expect(parseResults([`OK|OK|${"0".repeat(64)}`], sub)).to.include({
        sub: "c_ID_RESERVED",
      });
      expect(parseResults(["A-1|MAYBE|x"], sub)).to.include({
        sub: "d_STATUS",
      });
      expect(parseResults(["A-1|OK|00ff"], sub)).to.include({
        sub: "e_DIGEST",
      });
      expect(parseResults(["A-1|ERR|NOT_A_CODE"], sub)).to.include({
        sub: "f_REASON",
      });
      expect(parseResults([mk("A-1"), mk("B-2"), mk("A-1")], sub)).to.include({
        code: "T10_EXTRA_RESULT",
      });
      expect(parseResults([mk("A-1"), mk("ZZZ")], sub)).to.include({
        code: "T07_UNKNOWN_CASE_ID",
      });
      expect(parseResults([mk("A-1"), mk("A-1")], sub)).to.include({
        code: "T08_DUPLICATE_RESULT_ID",
      });
      expect(parseResults([mk("A-1")], sub)).to.include({
        code: "T09_MISSING_RESULT",
      });
      expect(parseResults([mk("B-2"), mk("A-1")], sub)).to.include({
        code: "T11_RESULT_ORDER_MISMATCH",
      });
      expect(parseResults([mk("A-1"), mk("B-2")], sub)).to.include({
        ok: true,
      });
    });
  });

  // ---- GATE 24 / 16c — carrier states, end to end ----

  it("gate 24: with the carrier ABSENT the transport is inert and cargo test is green", function () {
    this.timeout(1_000_000);
    const out = runCargoTransport(null);
    expect(out.classification, out.detail).to.equal("OK");
    expect(
      out.stdout.indexOf(BEGIN_SENTINEL),
      "no frame may be emitted"
    ).to.equal(-1);
    expect(out.status).to.equal(0);
  });

  it("gate 16c(i): a PRESENT but EMPTY carrier is E01_EMPTY_ENVELOPE, never inert", function () {
    this.timeout(1_000_000);
    const out = runCargoTransport("");
    // Phase 5 halts here; this run never reaches Phase 6, so it is NOT labelled T01.
    expect(out.classification).to.equal("SUBPROCESS_NONZERO_EXIT");
    // RAW_NO_FRAME_ASSERTION — explicitly outside the Phase-6 pipeline.
    expect(out.stdout.indexOf(BEGIN_SENTINEL), "raw: no frame").to.equal(-1);
    // RAW_ABORT_CODE_ASSERTION — a diagnostic, never a result parse.
    expect(out.stderr).to.contain(
      "PSR1_HFOLD_MALFORMED_ENVELOPE: E01_EMPTY_ENVELOPE"
    );
  });
});
