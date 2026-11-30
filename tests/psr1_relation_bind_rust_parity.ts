// PSR-1 Lite V1 — B07 T-18: LIVE tri-producer parity, reference <-> TS <-> RUST.
//
// P3 IS EXECUTED, NOT READ. This suite spawns a SEPARATE CARGO PROCESS against the
// `#[cfg(test)]` carrier inside psr1_bind.rs, hands it INPUTS ONLY, and compares the
// values that process computed for ITSELF against P1 and P2 observations recomputed
// INDEPENDENTLY in this process.
//
// WHAT MAY CROSS THE BOUNDARY, AND IN WHICH DIRECTION
//   TS -> RUST   canonical Fr leaf values, active counts, slot indices, selectors,
//                B17 material, account-key halves, and a case id. NOTHING ELSE.
//   RUST -> TS   B12 . B17 . B18 . N1..N6 . bind . the 27 ordered leaves . the
//                structural descriptor . the P2 comparator observation . and, for a
//                negative, the REFUSAL CAUSE Rust named.
//
// NO EXPECTED VALUE IS EVER PLACED IN THE ENVELOPE.

import { expect } from "chai";
import { spawnSync } from "child_process";
import * as fs from "fs";
import * as path from "path";

import * as REF from "./reference/psr1_v1/bind";
import * as PROD from "../lib/psr1/bind";
import { initPsr1HFold } from "../lib/psr1/hfold";

const REPO_ROOT = path.resolve(__dirname, "..");

// ── Source-surface extractors ────────────────────────────────────────────────

const stripComments = (s: string): string =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

function dependencySpecifiersOf(src: string): string[] {
  const s = stripComments(src);
  const Q = `["']([^"']+)["']`;
  const out: string[] = [];
  for (const re of [
    new RegExp(`\\bfrom\\s*${Q}`, "g"),
    new RegExp(`\\bimport\\s*${Q}`, "g"),
    new RegExp(`\\brequire\\s*\\(\\s*${Q}\\s*\\)`, "g"),
    new RegExp(`\\bimport\\s*\\(\\s*${Q}\\s*\\)`, "g"),
  ])
    for (const m of s.matchAll(re)) out.push(m[1]);
  return Array.from(new Set(out));
}

function fsMethodsUsed(src: string): string[] {
  const s = stripComments(src);
  const out = new Set<string>();
  for (const m of s.matchAll(
    /\bfs\.(promises\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/g
  ))
    out.add(m[1] ? `promises.${m[2]}` : m[2]);
  return Array.from(out).sort();
}

const PINNED_FS_METHODS = ["readFileSync"];

function readCallArgumentsOf(src: string): string[] {
  const s = stripComments(src);
  // SPLIT SO THE CONTIGUOUS CALL TOKEN EXISTS ONLY AT REAL CALL SITES.
  const NEEDLE = "fs." + "readFileSync(";
  const out: string[] = [];
  let i = s.indexOf(NEEDLE);
  while (i !== -1) {
    let depth = 0;
    let j = i + NEEDLE.length - 1;
    for (; j < s.length; j += 1) {
      if (s[j] === "(") depth += 1;
      else if (s[j] === ")") {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    out.push(
      s
        .slice(i + NEEDLE.length, j)
        .replace(/\s+/g, " ")
        .trim()
    );
    i = s.indexOf(NEEDLE, j);
  }
  return out;
}

const ownSource = (): string => fs.readFileSync(__filename, "utf8");
const rustSource = (): string =>
  fs.readFileSync(
    path.join(
      REPO_ROOT,
      "programs",
      "shielded_pool_anchor",
      "src",
      "psr1_bind.rs"
    ),
    "utf8"
  );
const libSource = (): string =>
  fs.readFileSync(
    path.join(REPO_ROOT, "programs", "shielded_pool_anchor", "src", "lib.rs"),
    "utf8"
  );

function crateModulesUsed(rustSrc: string): Set<string> {
  const src = stripComments(rustSrc);
  const out = new Set<string>();
  for (const m of src.matchAll(/^[ \t]*use[ \t]+([^;]+);/gm)) {
    const stmt = m[1].replace(/\s+/g, " ").trim();
    if (!stmt.startsWith("crate::")) continue;
    const rest = stmt.slice("crate::".length).trim();
    if (rest.startsWith("{"))
      for (const part of rest
        .replace(/^\{/, "")
        .replace(/\}$/, "")
        .split(",")) {
        const seg = part.trim().split("::")[0].trim();
        if (seg) out.add(seg);
      }
    else out.add(rest.split("::")[0].split("{")[0].trim());
  }
  return out;
}

const PINNED_P3_CRATE_MODULES = [
  "psr1_fr",
  "psr1_hfold",
  "psr1_identity",
  "psr1_validity",
];

const FIXTURE_SHAPED = /fixtures|\.json$|relation_bind/;
const Q2 = '"';
const Q1 = "'";
const FIX = "../tests/fixtures/psr1/v1/relation_bind.json";

const DEPENDENCY_CONTROLS: ReadonlyArray<readonly [string, string]> = [
  ["static from, double-quoted", `import corpus from ${Q2}${FIX}${Q2};`],
  ["static from, SINGLE-quoted", `import corpus from ${Q1}${FIX}${Q1};`],
  ["side-effect import, double", `import ${Q2}${FIX}${Q2};`],
  ["side-effect import, SINGLE", `import ${Q1}${FIX}${Q1};`],
  ["require, double-quoted", `const c = require(${Q2}${FIX}${Q2});`],
  ["require, SINGLE-quoted", `const c = require(${Q1}${FIX}${Q1});`],
  ["dynamic import, double", `const p = await import(${Q2}${FIX}${Q2});`],
  ["dynamic import, SINGLE", `const p = await import(${Q1}${FIX}${Q1});`],
];

// ── Transport ────────────────────────────────────────────────────────────────

const CARRIER = "PSR1_BIND_CASES_V1";
const BEGIN_SENTINEL = "<<<PSR1_BIND_V1_BEGIN>>>";
const END_SENTINEL = "<<<PSR1_BIND_V1_END>>>";
const MAX_ENVELOPE_BYTES = 262144;
const MAX_CASES = 256;
const SPAWN_TIMEOUT_MS = 900000;
const SPAWN_MAX_BUFFER = 32 * 1024 * 1024;

const CARGO_ARGS = [
  "test",
  "-p",
  "shielded_pool_anchor",
  "--lib",
  "psr1_bind::parity_transport::emit_parity_results",
  "--",
  "--exact",
  "--nocapture",
  "--test-threads=1",
];

const hex = (x: bigint): string => x.toString(16).padStart(64, "0");
const P = BigInt(
  "21888242871839275222246405745257275088548364400416034343698204186575808495617"
);
const PAD_NULLIFIER = 14n;
const C_PAD = 13n;
const SEL_EFFECT_COMMIT = 17n;
const SEL_ACCOUNT_SET = 18n;
const U128_MAX = (1n << 128n) - 1n;

interface RustResult {
  readonly ok: boolean;
  readonly kv: Map<string, string>;
  readonly descriptor: string | null;
  readonly cause: string;
}

function parseLine(line: string): { id: string; result: RustResult } {
  const descAt = line.indexOf("|desc=");
  const head = descAt === -1 ? line : line.slice(0, descAt);
  const descriptor =
    descAt === -1 ? null : line.slice(descAt + "|desc=".length);
  const parts = head.split("|");
  expect(
    parts.length,
    `malformed frame line: ${line.slice(0, 80)}`
  ).to.be.at.least(2);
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
  return { id, result: { ok: verdict === "OK", kv, descriptor, cause } };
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

let submittedEnvelope = "";
let childStdout = "";
let childStatus: number | null = null;
let spawnCount = 0;
let rust = new Map<string, RustResult>();

function runRust(cases: readonly string[]): Map<string, RustResult> {
  expect(cases.length, "an envelope must carry cases").to.be.greaterThan(0);
  expect(cases.length, "case bound").to.be.at.most(MAX_CASES);
  const ids = cases.map((c) => c.split("|")[0]);
  expect(new Set(ids).size, "case ids must be unique").to.equal(ids.length);
  expect(
    cases.some((c) => c.includes("\n")),
    "no case may embed a newline"
  ).to.equal(false);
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
  spawnCount += 1;
  childStatus = child.status;
  childStdout = child.stdout ?? "";
  if (child.status !== 0)
    throw new Error(
      `cargo exited ${child.status}\n--- stdout ---\n${childStdout.slice(
        -4000
      )}\n--- stderr ---\n${(child.stderr ?? "").slice(-4000)}`
    );
  const out = new Map<string, RustResult>();
  for (const line of extractFrame(childStdout)) {
    const { id, result } = parseLine(line);
    out.set(id, result);
  }
  expect(out.size, "one outcome per submitted case").to.equal(cases.length);
  for (const id of ids)
    expect(out.has(id), `no outcome for case ${id}`).to.equal(true);
  return out;
}

function got(id: string): RustResult {
  const r = rust.get(id);
  expect(r, `no Rust outcome for ${id}`).to.not.equal(undefined);
  return r as RustResult;
}

function field(id: string, key: string): string {
  const r = got(id);
  expect(r.ok, `${id}: expected OK, got ERR|${r.cause}`).to.equal(true);
  const v = r.kv.get(key);
  expect(v, `${id}: the child emitted no ${key}`).to.not.equal(undefined);
  return v as string;
}

function refusal(id: string): string {
  const r = got(id);
  expect(r.ok, `${id}: expected a refusal, got OK`).to.equal(false);
  return r.cause;
}

// ── INPUT-ONLY case construction ─────────────────────────────────────────────

interface BindInput {
  b01: bigint;
  b02: bigint;
  b03: bigint;
  b04: bigint;
  nInActive: number;
  nOutPos: number;
  nDomainActive: number;
  b11: bigint;
  b17: bigint;
  b18: bigint;
  wLo: bigint;
  wHi: bigint;
  b21: bigint;
  inputs: Array<{ b05a: bigint; b05b: bigint; b07: bigint }>;
  outputs: Array<{ b09: bigint; b12: bigint }>;
  legs: Array<{ b13a: bigint; b13b: bigint; b13c: bigint; b16: bigint }>;
}

function mkInput(
  nIn: number,
  nOut: number,
  nDom: number,
  over: Record<string, any> = {}
): BindInput {
  return {
    b01: 1n,
    b02: 2n,
    b03: 0x1001n,
    b04: 0x1002n,
    nInActive: nIn,
    nOutPos: nOut,
    nDomainActive: nDom,
    b11: 0x1003n,
    b17: 0x1004n,
    b18: 0x1005n,
    wLo: 0x1006n,
    wHi: 0x1007n,
    b21: 0x1008n,
    inputs: [
      { b05a: 0x2001n, b05b: 0x2002n, b07: nIn >= 1 ? 0x2003n : PAD_NULLIFIER },
      { b05a: 0x2004n, b05b: 0x2005n, b07: nIn >= 2 ? 0x2006n : PAD_NULLIFIER },
    ],
    outputs: [
      { b09: nOut >= 1 ? 0x3001n : C_PAD, b12: nOut >= 1 ? 0x3002n : 0n },
      { b09: nOut >= 2 ? 0x3003n : C_PAD, b12: nOut >= 2 ? 0x3004n : 0n },
    ],
    legs: [
      { b13a: nDom >= 1 ? 1n : 0n, b13b: 0x4001n, b13c: 0x4002n, b16: 0x4003n },
    ],
    ...over,
  } as BindInput;
}

function bindValues(i: BindInput): bigint[] {
  return [
    i.b01,
    i.b02,
    i.b03,
    i.b04,
    i.b11,
    i.b17,
    i.b18,
    i.wLo,
    i.wHi,
    i.b21,
    i.inputs[0].b05a,
    i.inputs[0].b05b,
    i.inputs[0].b07,
    i.inputs[1].b05a,
    i.inputs[1].b05b,
    i.inputs[1].b07,
    i.outputs[0].b09,
    i.outputs[0].b12,
    i.outputs[1].b09,
    i.outputs[1].b12,
    i.legs[0].b13a,
    i.legs[0].b13b,
    i.legs[0].b13c,
    i.legs[0].b16,
  ];
}

const caseBind = (id: string, i: BindInput): string =>
  [
    id,
    "BIND",
    i.nInActive,
    i.nOutPos,
    i.nDomainActive,
    ...bindValues(i).map(hex),
  ].join("|");
const caseDesc = (id: string): string => `${id}|DESC`;
const caseB12 = (id: string, slot: number, comps: bigint[]): string =>
  [id, "B12", slot, comps.map(hex).join(",")].join("|");
const caseRs03 = (id: string, kind: string, sel: bigint, v: bigint[]): string =>
  [id, kind, sel.toString(), v.map(hex).join(",")].join("|");
// B18 carries FIVE fields (RC §11.3): the selector, the declared accounts' halves as
// one flat hi,lo,hi,lo list, and the declared fee slots.
const caseB18 = (
  id: string,
  sel: bigint,
  accounts: ReadonlyArray<readonly [bigint, bigint]>,
  fees: readonly bigint[]
): string =>
  [
    id,
    "B18",
    sel.toString(),
    accounts
      .flatMap(([hi, lo]) => [hi, lo])
      .map(hex)
      .join(","),
    fees.map(hex).join(","),
  ].join("|");
const caseP2 = (id: string, n: number, slots: bigint[]): string =>
  [id, "P2", n, slots.map(hex).join(",")].join("|");

const B12_COMPONENTS = [0x6001n, 0x6002n, 0x6003n, 0x6004n, 0x6005n, 0x6006n];
const B17_LENS = [0, 1, 2, 3, 4, 5, 6, 7, 11];
const material = (n: number): bigint[] =>
  Array.from({ length: n }, (_, k) => BigInt(0x900 + k));

const BIND_PROFILES: ReadonlyArray<readonly [string, number, number, number]> =
  [
    ["BIND_221", 2, 2, 1],
    ["BIND_111", 1, 1, 1],
    ["BIND_000", 0, 0, 0],
    ["BIND_201", 2, 0, 1],
    ["BIND_220", 2, 2, 0],
  ];

const BIND_NEGATIVES: ReadonlyArray<readonly [string, BindInput]> = [
  [
    "NEG_CPAD_PREFIX",
    mkInput(2, 2, 1, {
      outputs: [
        { b09: C_PAD, b12: 0x3002n },
        { b09: 0x3003n, b12: 0x3004n },
      ],
    }),
  ],
  [
    "NEG_PAD_ACTIVE",
    mkInput(2, 2, 1, {
      inputs: [
        { b05a: 0x2001n, b05b: 0x2002n, b07: PAD_NULLIFIER },
        { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
      ],
    }),
  ],
  [
    "NEG_INACTIVE_B12",
    mkInput(1, 1, 1, {
      outputs: [
        { b09: 0x3001n, b12: 0x3002n },
        { b09: C_PAD, b12: 0x7n },
      ],
    }),
  ],
  [
    "NEG_ACTIVE_AFTER_PAD",
    mkInput(1, 1, 1, {
      inputs: [
        { b05a: 0x2001n, b05b: 0x2002n, b07: 0x2003n },
        { b05a: 0x2004n, b05b: 0x2005n, b07: 0x2006n },
      ],
    }),
  ],
  ["NEG_LEAF_EQ_R", mkInput(2, 2, 1, { b03: P })],
  [
    "NEG_LEG_NOT_ADMITTED",
    mkInput(2, 2, 1, {
      legs: [{ b13a: 0x2n, b13b: 0x4001n, b13c: 0x4002n, b16: 0x4003n }],
    }),
  ],
];

const BIND_SWAPPED = mkInput(2, 2, 1, { wLo: 0x1007n, wHi: 0x1006n });
const BIND_BAD_B01 = mkInput(2, 2, 1, { b01: 0x99n });
const BIND_BAD_B02 = mkInput(2, 2, 1, { b02: 0x99n });

function buildCases(): string[] {
  const c: string[] = [caseDesc("DESC")];
  for (const [id, a, b, d] of BIND_PROFILES)
    c.push(caseBind(id, mkInput(a, b, d)));
  for (const [id, input] of BIND_NEGATIVES) c.push(caseBind(id, input));
  c.push(caseBind("BIND_SWAP", BIND_SWAPPED));
  c.push(caseBind("BIND_B01", BIND_BAD_B01));
  c.push(caseBind("BIND_B02", BIND_BAD_B02));
  c.push(caseB12("B12_O1", 1, B12_COMPONENTS));
  c.push(caseB12("B12_O2", 2, B12_COMPONENTS));
  c.push(caseB12("B12_O0", 0, B12_COMPONENTS));
  c.push(caseB12("B12_SEVEN", 1, [...B12_COMPONENTS, 0x6007n]));
  for (const n of B17_LENS)
    c.push(caseRs03(`B17_L${n}`, "B17", SEL_EFFECT_COMMIT, material(n)));
  c.push(caseRs03("B17_WRONGSEL", "B17", SEL_ACCOUNT_SET, material(1)));
  c.push(
    caseRs03(
      "B17_PERM",
      "B17",
      SEL_EFFECT_COMMIT,
      material(4).slice().reverse()
    )
  );
  {
    const A1: readonly [bigint, bigint] = [0x5001n, 0x5002n];
    const A2: readonly [bigint, bigint] = [0x5003n, 0x5004n];
    const A3: readonly [bigint, bigint] = [0x5005n, 0x5006n];
    c.push(caseB18("B18_L0", SEL_ACCOUNT_SET, [], []));
    c.push(caseB18("B18_L1", SEL_ACCOUNT_SET, [A1], []));
    c.push(caseB18("B18_L3", SEL_ACCOUNT_SET, [A1, A2, A3], []));
    c.push(caseB18("B18_L3_SWAP", SEL_ACCOUNT_SET, [A2, A1, A3], []));
    c.push(caseB18("B18_L3_FEE", SEL_ACCOUNT_SET, [A1, A2, A3], [0x7001n]));
    c.push(caseB18("B18_L1_FEE2", SEL_ACCOUNT_SET, [A1], [0x7001n, 0x7002n]));
    c.push(caseB18("B18_U128MAX", SEL_ACCOUNT_SET, [[U128_MAX, U128_MAX]], []));
    c.push(
      caseB18("B18_U64MAX_FEE", SEL_ACCOUNT_SET, [A1], [(1n << 64n) - 1n])
    );
    c.push(caseB18("B18_OVER", SEL_ACCOUNT_SET, [[1n << 128n, 1n]], []));
    c.push(caseB18("B18_OVER_LO", SEL_ACCOUNT_SET, [[1n, 1n << 128n]], []));
    c.push(caseB18("B18_2E200", SEL_ACCOUNT_SET, [[1n << 200n, 1n]], []));
    c.push(caseB18("B18_FEE_OVER", SEL_ACCOUNT_SET, [A1], [1n << 64n]));
    c.push(
      caseB18(
        "B18_HALF_BEFORE_FEE",
        SEL_ACCOUNT_SET,
        [[1n << 128n, 1n]],
        [1n << 64n]
      )
    );
    c.push(caseB18("B18_WRONGSEL", SEL_EFFECT_COMMIT, [A1], []));
  }
  c.push(caseRs03("SEL0_17", "SEL0", SEL_EFFECT_COMMIT, [0x1n, 0x2n]));
  c.push(caseRs03("SEL0_18", "SEL0", SEL_ACCOUNT_SET, [0x1n, 0x2n]));
  for (const tag of [19n, 20n, 21n, 22n])
    c.push(caseRs03(`SEL0_TAG${tag}`, "SEL0", tag, [0x1n, 0x2n, 0x3n, 0x4n]));
  c.push(caseP2("P2_N2_ASC", 2, [0x2003n, 0x2006n]));
  c.push(caseP2("P2_N1_PAD", 1, [0x2003n, PAD_NULLIFIER]));
  c.push(caseP2("P2_N0_PAD", 0, [PAD_NULLIFIER, PAD_NULLIFIER]));
  c.push(caseP2("P2_EQ", 2, [0x2003n, 0x2003n]));
  c.push(caseP2("P2_DESC", 2, [0x2006n, 0x2003n]));
  c.push(caseP2("P2_PAD_ACTIVE", 2, [PAD_NULLIFIER, 0x2006n]));
  c.push(caseP2("P2_LE_TRAP", 2, [0x0100n, 0x0001n]));
  c.push(caseP2("P2_R_ACTIVE", 1, [P, PAD_NULLIFIER]));
  c.push(caseP2("P2_R_INACTIVE", 1, [0x2003n, P]));
  c.push(`P2_SHORT|P2|2|${hex(0x2003n)}`);
  return c;
}

// ── Tri-producer observation helpers ─────────────────────────────────────────

type Obs =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly cause: string };

type OrderObs =
  | {
      readonly ok: true;
      readonly holds: boolean;
      readonly comparisons: number;
      readonly vacuous: boolean;
    }
  | { readonly ok: false; readonly cause: string };

const obsP1 = (r: any): Obs =>
  REF.referenceAccepted(r)
    ? { ok: true, value: hex((r as any).value) }
    : { ok: false, cause: (r as any).cause };

function obsP2(run: () => bigint): Obs {
  try {
    return { ok: true, value: hex(run()) };
  } catch (e: any) {
    if (e instanceof PROD.Psr1V1BindRefusal)
      return { ok: false, cause: e.refusal };
    throw e;
  }
}

function obsP3(id: string, key: string): Obs {
  const r = got(id);
  return r.ok
    ? { ok: true, value: field(id, key) }
    : { ok: false, cause: r.cause };
}

const orderP1 = (r: any): OrderObs =>
  REF.referenceAccepted(r)
    ? {
        ok: true,
        holds: (r as any).value.holds,
        comparisons: (r as any).value.comparisons,
        vacuous: (r as any).value.vacuous,
      }
    : { ok: false, cause: (r as any).cause };

function orderP2(slots: bigint[], n: number): OrderObs {
  try {
    const v = PROD.psr1V1NullifierPrefixStrictlyAscending(slots, n);
    return {
      ok: true,
      holds: v.holds,
      comparisons: v.comparisons,
      vacuous: v.vacuous,
    };
  } catch (e: any) {
    if (e instanceof PROD.Psr1V1BindRefusal)
      return { ok: false, cause: e.refusal };
    throw e;
  }
}

function orderP3(id: string): OrderObs {
  const r = got(id);
  if (!r.ok) return { ok: false, cause: r.cause };
  return {
    ok: true,
    holds: field(id, "holds") === "1",
    comparisons: Number(field(id, "cmp")),
    vacuous: field(id, "vac") === "1",
  };
}

function agree3(label: string, a: Obs, b: Obs, c: Obs): void {
  expect(a.ok, `${label}: P1 ok=${a.ok} vs P2 ok=${b.ok}`).to.equal(b.ok);
  expect(a.ok, `${label}: P1 ok=${a.ok} vs P3 ok=${c.ok}`).to.equal(c.ok);
  if (a.ok) {
    expect((b as any).value, `${label}: P1 vs P2 value`).to.equal(
      (a as any).value
    );
    expect((c as any).value, `${label}: P1 vs P3 value`).to.equal(
      (a as any).value
    );
  } else {
    expect((b as any).cause, `${label}: P1 vs P2 cause`).to.equal(
      (a as any).cause
    );
    expect((c as any).cause, `${label}: P1 vs P3 cause`).to.equal(
      (a as any).cause
    );
  }
}

function agreeOrder3(
  label: string,
  a: OrderObs,
  b: OrderObs,
  c: OrderObs
): void {
  expect(a.ok, `${label}: P1/P2 acceptance`).to.equal(b.ok);
  expect(a.ok, `${label}: P1/P3 acceptance`).to.equal(c.ok);
  if (a.ok) {
    for (const [who, o] of [
      ["P2", b],
      ["P3", c],
    ] as const) {
      expect((o as any).holds, `${label}: ${who} holds`).to.equal(
        (a as any).holds
      );
      expect((o as any).comparisons, `${label}: ${who} comparisons`).to.equal(
        (a as any).comparisons
      );
      expect((o as any).vacuous, `${label}: ${who} vacuous`).to.equal(
        (a as any).vacuous
      );
    }
  } else {
    expect((b as any).cause, `${label}: P1 vs P2 cause`).to.equal(
      (a as any).cause
    );
    expect((c as any).cause, `${label}: P1 vs P3 cause`).to.equal(
      (a as any).cause
    );
  }
}

const p1Bind = (i: BindInput): any => REF.referenceEvaluateBind(i as any);
function p2Bind(i: BindInput): any {
  try {
    return { ok: true, value: PROD.psr1V1Bind(i as any) };
  } catch (e: any) {
    if (e instanceof PROD.Psr1V1BindRefusal)
      return { ok: false, cause: e.refusal };
    throw e;
  }
}

function renderDescriptor(d: any): string {
  let out = "";
  for (const n of d.nodes)
    out +=
      `${n.node}/${n.numeral}/${n.childCount}/${n.arity}/${n.t}/` +
      `${n.children[0].kind}:${n.children.map((c: any) => c.name).join(",")}|`;
  out +=
    `nodes=${d.nodeCount},roles=${d.roleCount},depth=${d.depth},root=${d.root},` +
    `logical=${d.logicalFieldCount},physical=${d.physicalFrCount},` +
    `arityBound=${d.arityBound}`;
  return out;
}

describe("PSR-1 Lite V1 — B07 T-18: LIVE tri-producer parity", function () {
  this.timeout(1800000);
  let cases: string[] = [];

  before(async function () {
    this.timeout(1800000);
    await initPsr1HFold();
    cases = buildCases();
    rust = runRust(cases);
  });

  describe("no fixture or corpus is a party to T-18", () => {
    it("this suite DEPENDS ON no fixture, corpus or JSON module, in ANY form", () => {
      const specifiers = dependencySpecifiersOf(ownSource());
      expect(
        specifiers.length,
        "the extractor must find real dependencies"
      ).to.be.at.least(4);
      for (const spec of specifiers)
        expect(FIXTURE_SHAPED.test(spec), `T-18 depends on ${spec}`).to.equal(
          false
        );
    });

    it("the ONLY fs door this suite opens is readFileSync", () => {
      expect(
        fsMethodsUsed(ownSource()),
        "an unapproved fs access was introduced"
      ).to.deep.equal(PINNED_FS_METHODS);
    });

    it("EXACTLY three readFileSync sites, each a known target", () => {
      const args = readCallArgumentsOf(ownSource());
      expect(args.length, "the read-site count is pinned").to.equal(3);
      for (const arg of args)
        expect(
          arg.includes("__filename") ||
            arg.includes(`${Q2}psr1_bind.rs${Q2}`) ||
            arg.includes(`${Q2}lib.rs${Q2}`),
          `unexpected read target: ${arg.slice(0, 80)}`
        ).to.equal(true);
      for (const arg of args)
        expect(
          /fixtures|\.json/.test(arg),
          `fixture read: ${arg.slice(0, 80)}`
        ).to.equal(false);
    });

    it("ALL FOUR dependency forms are caught, in BOTH quote styles", () => {
      for (const [label, control] of DEPENDENCY_CONTROLS) {
        const found = dependencySpecifiersOf(control);
        expect(found.length, `${label}: extractor saw nothing`).to.equal(1);
        expect(
          FIXTURE_SHAPED.test(found[0]),
          `${label}: escaped the guard`
        ).to.equal(true);
      }
      expect(
        DEPENDENCY_CONTROLS.length,
        "four forms x two quote styles"
      ).to.equal(8);
    });

    it("a fixture readFileSync is caught", () => {
      const control =
        "const c = " +
        "fs." +
        "readFileSync(" +
        `path.join(R, ${Q2}tests${Q2}, ${Q2}fixtures${Q2}, ${Q2}relation_bind.json${Q2})` +
        ", " +
        Q2 +
        "utf8" +
        Q2 +
        ");";
      const found = readCallArgumentsOf(control);
      expect(found.length, "the scanner must see the synthetic call").to.equal(
        1
      );
      expect(/fixtures|\.json/.test(found[0]), "and must flag it").to.equal(
        true
      );
    });

    it("an unapproved fs method is caught, including the promises surface", () => {
      const call = (m: string) => "fs." + m + "(p)";
      for (const m of [
        "readFile",
        "createReadStream",
        "openSync",
        "writeFileSync",
      ])
        expect(fsMethodsUsed(call(m)), m).to.deep.equal([m]);
      expect(
        fsMethodsUsed("fs." + "promises." + "readFile" + "(p)")
      ).to.deep.equal(["promises.readFile"]);
      for (const m of ["readFile", "createReadStream", "promises.readFile"])
        expect(
          PINNED_FS_METHODS,
          `${m} must not be pre-approved`
        ).to.not.include(m);
    });

    it("a mere PROSE or ASSERTION mention of the corpus is IGNORED", () => {
      const prose = `expect(x).to.not.include(${Q2}relation_bind.json${Q2});`;
      expect(dependencySpecifiersOf(prose)).to.deep.equal([]);
      expect(readCallArgumentsOf(prose)).to.deep.equal([]);
      expect(fsMethodsUsed(prose)).to.deep.equal([]);
    });
  });

  describe("transport integrity — the envelope carries INPUTS ONLY", () => {
    it("a real cargo child ran, exited 0, and framed its own output", () => {
      expect(spawnCount, "exactly one child process").to.equal(1);
      expect(childStatus, "cargo exit status").to.equal(0);
      expect(childStdout).to.include(BEGIN_SENTINEL);
      expect(childStdout).to.include(END_SENTINEL);
      expect(childStdout, "the named cargo test actually ran").to.include(
        "psr1_bind::parity_transport::emit_parity_results"
      );
      expect(rust.size, "one outcome per case").to.equal(cases.length);
    });

    it("EVERY envelope field is an id, a kind, a decimal, or hex INPUT", () => {
      const KINDS = new Set([
        "DESC",
        "BIND",
        "B12",
        "B17",
        "B18",
        "SEL0",
        "P2",
      ]);
      for (const line of submittedEnvelope.split("\n")) {
        const f = line.split("|");
        expect(/^[A-Z0-9_]+$/.test(f[0]), `case id ${f[0]}`).to.equal(true);
        expect(
          KINDS.has(f[1]),
          `unknown kind in ${line.slice(0, 40)}`
        ).to.equal(true);
        for (const token of f.slice(2)) {
          const ok =
            /^[0-9]+$/.test(token) ||
            token === "" ||
            token.split(",").every((h) => /^[0-9a-f]{64}$/.test(h));
          expect(ok, `non-input token in ${f[0]}`).to.equal(true);
        }
      }
    });

    it("NO expected-result FIELD NAME appears anywhere in the envelope", () => {
      for (const name of [
        "n1=",
        "n2=",
        "n3=",
        "n4=",
        "n5=",
        "n6=",
        "bind=",
        "leaves=",
        "desc=",
        "b12=",
        "b17=",
        "b18=",
        "sel0=",
        "holds=",
        "cmp=",
        "vac=",
      ])
        expect(submittedEnvelope, `envelope carries ${name}`).to.not.include(
          name
        );
    });

    it("NO refusal cause name appears anywhere in the envelope", () => {
      for (const cause of [
        "NON_CANONICAL_FR",
        "WIDTH_NOT_WHITELISTED",
        "U64_RANGE",
        "U128_RANGE",
        "BIND_ARITY_BOUND_EXCEEDED",
        "BIND_SELECTOR_MISMATCH",
        "BIND_SELECTOR_AT_POSITION_ZERO",
        "PAD_NULLIFIER_AS_ACTIVE",
        "NON_CANONICAL_SLOT_SHAPE",
        "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING",
        "ACTIVE_COUNT_OUT_OF_RANGE",
        "DOMAIN_ID_NOT_ADMITTED",
      ])
        expect(submittedEnvelope, `envelope carries ${cause}`).to.not.include(
          cause
        );
    });

    it("NO TS-computed OUTPUT value appears anywhere in the envelope", () => {
      const forbidden: string[] = [];
      for (const [, a, b, d] of BIND_PROFILES) {
        const r = p1Bind(mkInput(a, b, d));
        if (REF.referenceAccepted(r))
          for (const n of ["N1", "N2", "N3", "N4", "N5", "N6"])
            forbidden.push(hex((r as any).value.nodes[n]));
      }
      const b12 = REF.referenceB12(1, B12_COMPONENTS);
      if (REF.referenceAccepted(b12)) forbidden.push(hex((b12 as any).value));
      const b17 = REF.referenceB17(material(4));
      if (REF.referenceAccepted(b17)) forbidden.push(hex((b17 as any).value));
      const b18 = REF.referenceB18([
        [0x5001n, 0x5002n],
        [0x5003n, 0x5004n],
        [0x5005n, 0x5006n],
      ]);
      if (REF.referenceAccepted(b18)) forbidden.push(hex((b18 as any).value));
      forbidden.push(renderDescriptor(REF.referenceBindDescriptor()));
      expect(
        forbidden.length,
        "the guard must have subjects"
      ).to.be.greaterThan(10);
      for (const v of forbidden)
        expect(
          submittedEnvelope,
          `an expected OUTPUT leaked: ${v.slice(0, 24)}`
        ).to.not.include(v);
    });

    it("the envelope grammar has NO slot an expected value could occupy", () => {
      for (const line of submittedEnvelope.split("\n")) {
        const f = line.split("|");
        const kind = f[1];
        if (kind === "DESC") expect(f.length).to.equal(2);
        else if (kind === "BIND") expect(f.length).to.equal(2 + 3 + 24);
        else if (kind === "B18") expect(f.length, "B18 arity").to.equal(5);
        else expect(f.length, `${kind} arity`).to.equal(4);
      }
    });

    it("Rust COMPUTES rather than replays — different inputs give different answers", () => {
      expect(field("B12_O1", "b12")).to.not.equal(field("B12_O2", "b12"));
      expect(field("B18_L3", "b18")).to.not.equal(field("B18_L3_SWAP", "b18"));
    });

    it("the comparison is LIVE — a perturbed Rust value is rejected (in memory)", () => {
      const actual = field("B12_O1", "b12");
      const flipped = actual.slice(0, 63) + (actual[63] === "0" ? "1" : "0");
      expect(flipped).to.not.equal(actual);
      const p1 = REF.referenceB12(1, B12_COMPONENTS);
      expect(REF.referenceAccepted(p1)).to.equal(true);
      expect(hex((p1 as any).value)).to.equal(actual);
      expect(hex((p1 as any).value)).to.not.equal(flipped);
    });
  });

  describe("structural descriptor — byte-for-byte across all three producers", () => {
    it("Rust's OWN emitted descriptor equals both TS renderings", () => {
      const fromRust = got("DESC").descriptor as string;
      expect(fromRust).to.be.a("string");
      expect(fromRust.length).to.be.greaterThan(200);
      expect(fromRust, "P1 vs P3").to.equal(
        renderDescriptor(REF.referenceBindDescriptor())
      );
      expect(fromRust, "P2 vs P3").to.equal(
        renderDescriptor(PROD.psr1V1BindDescriptor())
      );
    });

    it("the descriptor carries the frozen 26 / 27 / arity-bound accounting", () => {
      const d = got("DESC").descriptor as string;
      expect(d).to.include("nodes=6,roles=6,depth=2,root=N6");
      expect(d).to.include("logical=26");
      expect(d).to.include("physical=27");
      expect(d).to.include("arityBound=12");
      expect(d).to.include("N4/20/4/5/6/FIELD:B11,B20w_lo,B20w_hi,B21");
      expect(d).to.include("N6/22/5/6/7/SUBTREE:N1,N2,N3,N4,N5");
    });

    it("SHAPE INVARIANCE — Rust's descriptor is identical at every active count", () => {
      const seen = new Set<string>();
      for (const [id] of BIND_PROFILES) seen.add(got(id).descriptor as string);
      expect(seen.size, "the shape must not move with a count").to.equal(1);
      expect(Array.from(seen)[0]).to.equal(got("DESC").descriptor);
    });
  });

  describe("BIND — N1..N6, the 27 ordered leaves, and the root", () => {
    for (const [id, a, b, d] of BIND_PROFILES) {
      it(`(${a},${b},${d}) — all six nodes and all 27 leaves agree across P1/P2/P3`, () => {
        const input = mkInput(a, b, d);
        const r1 = p1Bind(input);
        const r2 = p2Bind(input);
        expect(REF.referenceAccepted(r1), "P1 accepted").to.equal(true);
        expect(r2.ok, "P2 accepted").to.equal(true);
        const e1 = (r1 as any).value;
        const e2 = r2.value;
        for (const n of ["N1", "N2", "N3", "N4", "N5", "N6"]) {
          const fromRust = field(id, n.toLowerCase());
          expect(fromRust, `${id} ${n}: P1 vs P3`).to.equal(hex(e1.nodes[n]));
          expect(fromRust, `${id} ${n}: P2 vs P3`).to.equal(
            hex(e2[n.toLowerCase()])
          );
        }
        expect(field(id, "bind")).to.equal(hex(e1.bind));
        expect(field(id, "bind")).to.equal(field(id, "n6"));
        const leaves = field(id, "leaves").split(",");
        expect(leaves.length, `${id}: 27 physical Fr`).to.equal(27);
        expect(leaves, `${id} leaves: P1 vs P3`).to.deep.equal(
          e1.orderedLeaves.map(hex)
        );
        expect(leaves, `${id} leaves: P2 vs P3`).to.deep.equal(
          e2.orderedLeaves.map(hex)
        );
      });
    }

    it("roots DIFFER across active counts — counts are leaves, not shape selectors", () => {
      const roots = BIND_PROFILES.map(([id]) => field(id, "bind"));
      expect(new Set(roots).size).to.equal(roots.length);
    });

    it("N-06 — swapping B20's two Fr moves N4 and the root, in Rust", () => {
      expect(field("BIND_SWAP", "n4")).to.not.equal(field("BIND_221", "n4"));
      expect(field("BIND_SWAP", "bind")).to.not.equal(
        field("BIND_221", "bind")
      );
      expect(field("BIND_SWAP", "n4")).to.equal(
        hex((p1Bind(BIND_SWAPPED) as any).value.nodes.N4)
      );
    });

    it("N-04 — the two version axes are separately detected, in Rust", () => {
      const honest = field("BIND_221", "n1");
      const badB01 = field("BIND_B01", "n1");
      const badB02 = field("BIND_B02", "n1");
      expect(badB01).to.not.equal(honest);
      expect(badB02).to.not.equal(honest);
      expect(badB01, "the axes must not be fused").to.not.equal(badB02);
      expect(badB01).to.equal(
        hex((p1Bind(BIND_BAD_B01) as any).value.nodes.N1)
      );
      expect(badB02).to.equal(
        hex((p1Bind(BIND_BAD_B02) as any).value.nodes.N1)
      );
    });

    it("N-08 — the padding constants sit at their fixed positions, in Rust's leaves", () => {
      const zeroOut = field("BIND_201", "leaves").split(",");
      expect(zeroOut[12]).to.equal(hex(C_PAD));
      expect(zeroOut[13]).to.equal(hex(0n));
      expect(zeroOut[14]).to.equal(hex(C_PAD));
      expect(zeroOut[15]).to.equal(hex(0n));
      expect(field("BIND_111", "leaves").split(",")[10]).to.equal(
        hex(PAD_NULLIFIER)
      );
      expect(field("BIND_220", "leaves").split(",")[21]).to.equal(hex(0n));
    });

    it("refusal identity parity on every B07-visible BIND negative", () => {
      const expected: Record<string, string> = {
        NEG_CPAD_PREFIX: "NON_CANONICAL_SLOT_SHAPE",
        NEG_PAD_ACTIVE: "PAD_NULLIFIER_AS_ACTIVE",
        NEG_INACTIVE_B12: "NON_CANONICAL_SLOT_SHAPE",
        NEG_ACTIVE_AFTER_PAD: "NON_CANONICAL_SLOT_SHAPE",
        NEG_LEAF_EQ_R: "NON_CANONICAL_FR",
        NEG_LEG_NOT_ADMITTED: "DOMAIN_ID_NOT_ADMITTED",
      };
      for (const [id, input] of BIND_NEGATIVES) {
        const fromRust = refusal(id);
        const r1 = p1Bind(input);
        const r2 = p2Bind(input);
        expect(REF.referenceRefused(r1), `${id}: P1 must refuse`).to.equal(
          true
        );
        expect(r2.ok, `${id}: P2 must refuse`).to.equal(false);
        expect(fromRust, `${id}: P1 vs P3 cause`).to.equal((r1 as any).cause);
        expect(fromRust, `${id}: P2 vs P3 cause`).to.equal(r2.cause);
        expect(fromRust, `${id}: cause identity`).to.equal(expected[id]);
      }
    });
  });

  describe("B12 — per-output-slot payload commitment", () => {
    it("o = 1 and o = 2 agree across P1/P2/P3", () => {
      for (const [id, o] of [
        ["B12_O1", 1],
        ["B12_O2", 2],
      ] as const)
        agree3(
          `B12 o=${o}`,
          obsP1(REF.referenceB12(o, B12_COMPONENTS)),
          obsP2(() => PROD.psr1V1B12(o, B12_COMPONENTS)),
          obsP3(id, "b12")
        );
      expect(field("B12_O1", "b12")).to.not.equal(field("B12_O2", "b12"));
    });

    it("o = 0 and a seventh component REFUSE identically in all three", () => {
      agree3(
        "B12 o=0",
        obsP1(REF.referenceB12(0, B12_COMPONENTS)),
        obsP2(() => PROD.psr1V1B12(0, B12_COMPONENTS)),
        obsP3("B12_O0", "b12")
      );
      const seven = [...B12_COMPONENTS, 0x6007n];
      agree3(
        "B12 seven components",
        obsP1(REF.referenceB12(1, seven)),
        obsP2(() => PROD.psr1V1B12(1, seven)),
        obsP3("B12_SEVEN", "b12")
      );
      expect(refusal("B12_O0")).to.equal("ACTIVE_COUNT_OUT_OF_RANGE");
      expect(refusal("B12_SEVEN")).to.equal("NON_CANONICAL_SLOT_SHAPE");
    });
  });

  describe("B17 — typed call shape, material OPAQUE", () => {
    it("EVERY swept length agrees across P1/P2/P3 — accepted and refused alike", () => {
      for (const n of B17_LENS) {
        const m = material(n);
        agree3(
          `B17 len=${n} (t=${n + 3})`,
          obsP1(REF.referenceB17(m)),
          obsP2(() => PROD.psr1V1B17(m)),
          obsP3(`B17_L${n}`, "b17")
        );
      }
      expect(refusal("B17_L0"), "t = 3").to.equal("WIDTH_NOT_WHITELISTED");
      expect(refusal("B17_L5"), "t = 8").to.equal("WIDTH_NOT_WHITELISTED");
      expect(refusal("B17_L11"), "arity 13").to.equal(
        "BIND_ARITY_BOUND_EXCEEDED"
      );
    });

    it("the wrong selector refuses identically, and ORDER is load-bearing", () => {
      agree3(
        "B17 wrong selector",
        obsP1(REF.referenceB17(material(1), SEL_ACCOUNT_SET)),
        obsP2(() => PROD.psr1V1B17(material(1), SEL_ACCOUNT_SET)),
        obsP3("B17_WRONGSEL", "b17")
      );
      const permuted = material(4).slice().reverse();
      agree3(
        "B17 permuted material",
        obsP1(REF.referenceB17(permuted)),
        obsP2(() => PROD.psr1V1B17(permuted)),
        obsP3("B17_PERM", "b17")
      );
      expect(field("B17_PERM", "b17")).to.not.equal(field("B17_L4", "b17"));
    });
  });

  describe("B18 — account-set chaining fold (RC §11.3)", () => {
    type Account = readonly [bigint, bigint];
    const A1: Account = [0x5001n, 0x5002n];
    const A2: Account = [0x5003n, 0x5004n];
    const A3: Account = [0x5005n, 0x5006n];
    const CHAIN: ReadonlyArray<
      readonly [string, readonly Account[], readonly bigint[]]
    > = [
      ["B18_L0", [], []],
      ["B18_L1", [A1], []],
      ["B18_L3", [A1, A2, A3], []],
      ["B18_L3_SWAP", [A2, A1, A3], []],
      ["B18_L3_FEE", [A1, A2, A3], [0x7001n]],
      ["B18_L1_FEE2", [A1], [0x7001n, 0x7002n]],
      ["B18_U128MAX", [[U128_MAX, U128_MAX]], []],
      ["B18_U64MAX_FEE", [A1], [(1n << 64n) - 1n]],
    ];

    it("every accepted declared set agrees across P1/P2/P3, range boundaries included", () => {
      for (const [id, accounts, fees] of CHAIN)
        agree3(
          `B18 ${id}`,
          obsP1(REF.referenceB18(accounts, fees)),
          obsP2(() => PROD.psr1V1B18(accounts, fees)),
          obsP3(id, "b18")
        );
      expect(field("B18_L3_SWAP", "b18")).to.not.equal(field("B18_L3", "b18"));
      expect(field("B18_L3_FEE", "b18")).to.not.equal(field("B18_L3", "b18"));
    });

    it("BX-03 (tri-producer leg): one declared account is seeded by the ACCOUNT count", () => {
      // All three producers agree on the one-account set (above). Its value differs
      // from a set whose two accounts carry those same halves as their hi halves —
      // the shape a half-count seed of 2 would describe. The literal legacy-chain
      // counterexample is pinned in the Rust (bx_03) and B07 (T-08) legs; this suite
      // holds no digest literal.
      const one = REF.referenceB18([A1]);
      const halvesAsAccounts = REF.referenceB18([
        [A1[0], 0n],
        [A1[1], 0n],
      ]);
      expect(
        REF.referenceAccepted(one) && REF.referenceAccepted(halvesAsAccounts)
      ).to.equal(true);
      expect(field("B18_L1", "b18")).to.equal(hex((one as any).value));
      expect(field("B18_L1", "b18")).to.not.equal(
        hex((halvesAsAccounts as any).value)
      );
    });

    it("2^128 halves, 2^64 fees and the wrong selector REFUSE identically in all three", () => {
      expect(1n << 200n < P, "the 2^200 probe must be a canonical Fr").to.equal(
        true
      );
      const BAD: ReadonlyArray<
        readonly [string, readonly Account[], readonly bigint[], bigint]
      > = [
        ["B18_OVER", [[1n << 128n, 1n]], [], SEL_ACCOUNT_SET],
        ["B18_OVER_LO", [[1n, 1n << 128n]], [], SEL_ACCOUNT_SET],
        ["B18_2E200", [[1n << 200n, 1n]], [], SEL_ACCOUNT_SET],
        ["B18_FEE_OVER", [A1], [1n << 64n], SEL_ACCOUNT_SET],
        [
          "B18_HALF_BEFORE_FEE",
          [[1n << 128n, 1n]],
          [1n << 64n],
          SEL_ACCOUNT_SET,
        ],
        ["B18_WRONGSEL", [A1], [], SEL_EFFECT_COMMIT],
      ];
      for (const [id, accounts, fees, sel] of BAD)
        agree3(
          `B18 ${id}`,
          obsP1(REF.referenceB18(accounts, fees, sel)),
          obsP2(() => PROD.psr1V1B18(accounts, fees, sel)),
          obsP3(id, "b18")
        );
      expect(refusal("B18_OVER")).to.equal("U128_RANGE");
      expect(refusal("B18_OVER_LO")).to.equal("U128_RANGE");
      expect(refusal("B18_2E200")).to.equal("U128_RANGE");
      expect(refusal("B18_FEE_OVER")).to.equal("U64_RANGE");
      expect(refusal("B18_HALF_BEFORE_FEE")).to.equal("U128_RANGE");
      expect(refusal("B18_WRONGSEL")).to.equal("BIND_SELECTOR_MISMATCH");
    });
  });

  describe("N-03 — a component selector at external preimage index 0", () => {
    it("both selectors refuse at index 0, identically in all three", () => {
      for (const [id, sel] of [
        ["SEL0_17", SEL_EFFECT_COMMIT],
        ["SEL0_18", SEL_ACCOUNT_SET],
      ] as const)
        agree3(
          `SEL0 ${sel}`,
          obsP1(REF.referenceRs03WithSelectorAtPositionZero(sel, [0x1n, 0x2n])),
          obsP2(() =>
            PROD.psr1V1Rs03WithSelectorAtPositionZero(sel, [0x1n, 0x2n])
          ),
          obsP3(id, "sel0")
        );
      expect(refusal("SEL0_17")).to.equal("BIND_SELECTOR_AT_POSITION_ZERO");
      expect(refusal("SEL0_18")).to.equal("BIND_SELECTOR_AT_POSITION_ZERO");
    });

    it("non-selector role tags fold, agree across P1/P2/P3, and SEPARATE", () => {
      const kids = [0x1n, 0x2n, 0x3n, 0x4n];
      for (const tag of [19n, 20n, 21n, 22n])
        agree3(
          `SEL0 tag ${tag}`,
          obsP1(REF.referenceRs03WithSelectorAtPositionZero(tag, kids)),
          obsP2(() => PROD.psr1V1Rs03WithSelectorAtPositionZero(tag, kids)),
          obsP3(`SEL0_TAG${tag}`, "sel0")
        );
      const digests = [19n, 20n, 21n, 22n].map((t) =>
        field(`SEL0_TAG${t}`, "sel0")
      );
      expect(new Set(digests).size, "each role tag separates").to.equal(4);
    });
  });

  describe("P2 comparator — counts, vacuity and every refusal, tri-producer", () => {
    const CASES: ReadonlyArray<readonly [string, bigint[], number]> = [
      ["P2_N2_ASC", [0x2003n, 0x2006n], 2],
      ["P2_N1_PAD", [0x2003n, PAD_NULLIFIER], 1],
      ["P2_N0_PAD", [PAD_NULLIFIER, PAD_NULLIFIER], 0],
      ["P2_EQ", [0x2003n, 0x2003n], 2],
      ["P2_DESC", [0x2006n, 0x2003n], 2],
      ["P2_PAD_ACTIVE", [PAD_NULLIFIER, 0x2006n], 2],
      ["P2_LE_TRAP", [0x0100n, 0x0001n], 2],
      ["P2_R_ACTIVE", [P, PAD_NULLIFIER], 1],
      ["P2_R_INACTIVE", [0x2003n, P], 1],
    ];

    it("EVERY comparator case agrees across P1/P2/P3 — holds, comparisons, vacuous, cause", () => {
      for (const [id, slots, n] of CASES)
        agreeOrder3(
          `P2 ${id}`,
          orderP1(REF.referenceP2(slots, n)),
          orderP2(slots, n),
          orderP3(id)
        );
    });

    it("n_in_active = 2 gives EXACTLY ONE comparison; {0,1} are vacuous", () => {
      expect(orderP3("P2_N2_ASC")).to.deep.equal({
        ok: true,
        holds: true,
        comparisons: 1,
        vacuous: false,
      });
      for (const id of ["P2_N1_PAD", "P2_N0_PAD"])
        expect(orderP3(id), id).to.deep.equal({
          ok: true,
          holds: true,
          comparisons: 0,
          vacuous: true,
        });
    });

    it("the frozen refusal identities", () => {
      for (const id of ["P2_EQ", "P2_DESC", "P2_LE_TRAP"])
        expect(refusal(id), id).to.equal(
          "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
        );
      expect(refusal("P2_PAD_ACTIVE")).to.equal("PAD_NULLIFIER_AS_ACTIVE");
      expect(refusal("P2_R_ACTIVE"), "r at an ACTIVE slot").to.equal(
        "NON_CANONICAL_FR"
      );
      expect(refusal("P2_R_INACTIVE"), "r at an INACTIVE slot").to.equal(
        "NON_CANONICAL_FR"
      );
      const leA = Buffer.from(hex(0x0100n), "hex").reverse();
      const leB = Buffer.from(hex(0x0001n), "hex").reverse();
      expect(Buffer.compare(leA, leB) < 0).to.equal(true);
    });

    it("the SHORT slot vector refuses in all three — by different mechanisms", () => {
      expect(refusal("P2_SHORT")).to.equal("NON_CANONICAL_SLOT_SHAPE");
      expect(obsP1(REF.referenceP2([0x2003n], 2))).to.deep.equal({
        ok: false,
        cause: "NON_CANONICAL_SLOT_SHAPE",
      });
      expect(orderP2([0x2003n], 2)).to.deep.equal({
        ok: false,
        cause: "NON_CANONICAL_SLOT_SHAPE",
      });
    });
  });

  describe("static checks — module exposure, visibility and forbidden imports", () => {
    it("the carrier exists and is ENTIRELY cfg(test)", () => {
      const src = rustSource();
      expect(src).to.include("#[cfg(test)]");
      expect(src).to.include("pub(crate) mod parity_transport");
      const at = src.indexOf("pub(crate) mod parity_transport");
      expect(src.slice(Math.max(0, at - 200), at)).to.include("#[cfg(test)]");
    });

    it("the module is registered and is pub(crate), never a public API", () => {
      const lib = libSource();
      expect(lib).to.include("mod psr1_bind;");
      expect(lib, "psr1_bind must NOT be a public module").to.not.include(
        "pub mod psr1_bind;"
      );
      const src = rustSource();
      expect(src).to.include("pub(crate) fn psr1_v1_bind");
      expect(src, "no pub (non-crate) entry point").to.not.match(
        /\n\s*pub fn psr1_v1_/
      );
    });

    it("P3 reaches EXACTLY the four permitted crate modules", () => {
      const used = Array.from(crateModulesUsed(rustSource())).sort();
      expect(used, "P3's crate-module surface drifted").to.deep.equal(
        [...PINNED_P3_CRATE_MODULES].sort()
      );
      for (const forbidden of [
        "state",
        "instructions",
        "zk_verifier",
        "note_tree",
        "psr1_frontier",
        "errors",
        "migration",
      ])
        expect(used, `P3 reaches ${forbidden}`).to.not.include(forbidden);
    });

    it("the crate-module extractor catches BOTH use forms (non-vacuity)", () => {
      expect(
        Array.from(crateModulesUsed("use crate::state::Foo;"))
      ).to.deep.equal(["state"]);
      expect(
        Array.from(crateModulesUsed("use crate::{state, psr1_fr};")).sort()
      ).to.deep.equal(["psr1_fr", "state"]);
      expect(
        Array.from(
          crateModulesUsed("use crate::{ psr1_fr::X, state::Y };")
        ).sort()
      ).to.deep.equal(["psr1_fr", "state"]);
    });

    it("P3 pulls in no framework or account machinery at all", () => {
      expect(stripComments(rustSource())).to.not.include("use anchor_lang");
    });
  });

  describe("H-12 independence — three recomputations, one comparison", () => {
    it("P1 and P2 agree with each other WITHOUT consulting Rust", () => {
      const input = mkInput(2, 2, 1);
      const r1 = p1Bind(input);
      const r2 = p2Bind(input);
      expect(REF.referenceAccepted(r1)).to.equal(true);
      expect(r2.ok).to.equal(true);
      expect(hex((r1 as any).value.bind)).to.equal(hex(r2.value.bind));
      expect(field("BIND_221", "bind")).to.equal(hex((r1 as any).value.bind));
    });

    it("this suite holds no copied expectation and depends on no corpus", () => {
      expect(
        dependencySpecifiersOf(ownSource()).some((s) => FIXTURE_SHAPED.test(s)),
        "corpus non-use is proved by the DEPENDENCY surface, not a text scan"
      ).to.equal(false);
      const longHex =
        stripComments(ownSource()).match(/["'][0-9a-f]{64}["']/g) ?? [];
      expect(
        longHex,
        `hard-coded digest literals: ${longHex.join(", ")}`
      ).to.deep.equal([]);
    });

    it("every case in the matrix actually produced an outcome", () => {
      expect(cases.length, "a substantial matrix").to.be.greaterThan(40);
      for (const line of cases) {
        const id = line.split("|")[0];
        expect(rust.has(id), `${id} produced no outcome`).to.equal(true);
      }
    });
  });
});
