import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as crypto from "crypto";
import { spawnSync } from "child_process";
import { expect } from "chai";
import {
  DEFAULTS,
  PlannerArgs,
  parseArgs,
  validatePrepare,
  validateResume,
  validateSecretOutputPath,
  isSafeOutputDir,
  evaluatePlannerArtifacts,
  caveats,
  planSteps,
  helpText,
  buildDepositCommand,
  buildDepositBindProofCommand,
  buildInspectRootCommand,
  buildInspectNullifierCommand,
  buildWitnessExportCommand,
  buildSnarkjsCommand,
  buildSimulateCommand,
} from "../scripts/ops/devnet_alpha_plan";

const SCRIPT_PATH = path.join(
  __dirname,
  "..",
  "scripts",
  "ops",
  "devnet_alpha_plan.ts"
);
const REPO_ROOT = path.join(__dirname, "..");

function sha256(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

let tmpDir: string;
let counter = 0;
before(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "alpha-plan-"));
});
after(() => {
  try {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  } catch {
    /* best-effort cleanup */
  }
});
function freshDir(): string {
  const d = path.join(tmpDir, `c${counter++}`);
  fs.mkdirSync(d, { recursive: true });
  return d;
}

function fullArgs(overrides: Partial<PlannerArgs> = {}): PlannerArgs {
  return {
    rpc: DEFAULTS.rpc,
    programId: DEFAULTS.programId,
    artifactManifest: "/tmp/m.json",
    wasm: "/tmp/c.wasm",
    zkey: "/tmp/c.zkey",
    secretOutput: "/tmp/secret.hex",
    recipient: "DiuasKhcjWKHnP5gtDf5cBEVUMqoQhcMMUZCtYb7egdv",
    relayer: "3NpDL8TgCvgVqig4REBPDos1YuQarFqh7PEebcq7WGhu",
    denomination: DEFAULTS.denomination,
    fee: DEFAULTS.fee,
    outputDir: DEFAULTS.outputDir,
    allowUnverifiedWasm: false,
    dryRun: false,
    snapshot: "/tmp/snap.json",
    leafIndex: 4,
    root: "06ad62f8b0e1a968d51d6fac563586b70f8d8e3946726c2491495c2d644ca381",
    skipNoteGeneration: false,
    ...overrides,
  };
}

function runCli(args: string[]): {
  status: number | null;
  stdout: string;
  stderr: string;
} {
  const res = spawnSync(
    process.execPath,
    ["-r", "ts-node/register/transpile-only", SCRIPT_PATH, ...args],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
      env: { ...process.env, TS_NODE_TRANSPILE_ONLY: "1" },
      timeout: 55000,
    }
  );
  return {
    status: res.status,
    stdout: res.stdout || "",
    stderr: res.stderr || "",
  };
}

// Builds a temp manifest (zkey hash only, no wasm hash) + matching artifact files.
function setupResumeArtifacts(): {
  dir: string;
  manifestPath: string;
  zkey: string;
  wasm: string;
} {
  const dir = freshDir();
  const zkey = path.join(dir, "c.zkey");
  const wasm = path.join(dir, "c.wasm");
  const zkeyBuf = Buffer.from("dummy-zkey-content");
  fs.writeFileSync(zkey, zkeyBuf);
  fs.writeFileSync(wasm, Buffer.from("dummy-wasm-content"));
  const manifestPath = path.join(dir, "manifest.json");
  fs.writeFileSync(
    manifestPath,
    JSON.stringify({ proving_key_hash_sha256: sha256(zkeyBuf) })
  );
  return { dir, manifestPath, zkey, wasm };
}

// ── parseArgs ─────────────────────────────────────────────────────────────────

describe("devnet_alpha_plan: parseArgs", () => {
  it("1. applies documented defaults", () => {
    const a = parseArgs([]);
    expect(a.rpc).to.equal("https://api.devnet.solana.com");
    expect(a.programId).to.equal(
      "E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq"
    );
    expect(a.denomination).to.equal(1000000000n);
    expect(a.fee).to.equal(1200000n);
    expect(a.outputDir).to.equal("/tmp/cirrus-devnet-alpha");
    expect(a.dryRun).to.equal(false);
    expect(a.allowUnverifiedWasm).to.equal(false);
    expect(a.skipNoteGeneration).to.equal(false);
  });

  it("1b. rejects unknown flags, missing values, malformed numeric/root", () => {
    expect(() => parseArgs(["--nope"])).to.throw(/unknown flag/);
    expect(() => parseArgs(["--rpc"])).to.throw(/requires a value/);
    expect(() => parseArgs(["--leaf-index", "-1"])).to.throw(/non-negative/);
    expect(() => parseArgs(["--root", "xyz"])).to.throw(/64-char hex/);
  });

  it("--json is not a supported flag (removed); it is rejected", () => {
    expect(() => parseArgs(["--json"])).to.throw(/unknown flag: --json/);
  });
});

// ── required fields ─────────────────────────────────────────────────────────────

describe("devnet_alpha_plan: required fields", () => {
  it("prepare mode lists missing required flags", () => {
    const missing = validatePrepare(parseArgs([]));
    expect(missing).to.include.members([
      "--artifact-manifest",
      "--wasm",
      "--zkey",
      "--secret-output",
      "--recipient",
      "--relayer",
    ]);
  });

  it("prepare passes when all required flags are present", () => {
    expect(validatePrepare(fullArgs())).to.deep.equal([]);
  });

  it("resume mode requires snapshot/leaf-index/root/secret-output/recipient/relayer + wasm/zkey/artifact-manifest", () => {
    const missing = validateResume(parseArgs([]));
    expect(missing).to.include.members([
      "--snapshot",
      "--leaf-index",
      "--root",
      "--secret-output",
      "--recipient",
      "--relayer",
      "--wasm",
      "--zkey",
      "--artifact-manifest",
    ]);
  });
});

// ── secret-output path safety ────────────────────────────────────────────────────

describe("devnet_alpha_plan: secret-output path safety", () => {
  it("refuses an in-repo non-ignored secret-output; allows ignored/outside", () => {
    const inRepo = path.join(REPO_ROOT, "scratch-secret.hex");
    expect(() =>
      validateSecretOutputPath(inRepo, REPO_ROOT, () => false)
    ).to.throw(/inside the repository/i);
    expect(() =>
      validateSecretOutputPath(inRepo, REPO_ROOT, () => true)
    ).to.not.throw();
    expect(() =>
      validateSecretOutputPath(
        path.join(os.tmpdir(), "s.hex"),
        REPO_ROOT,
        () => false
      )
    ).to.not.throw();
  });

  it("isSafeOutputDir accepts outside-repo / tmp, rejects in-repo", () => {
    expect(isSafeOutputDir("/tmp/cirrus-devnet-alpha", REPO_ROOT)).to.equal(
      true
    );
    expect(isSafeOutputDir(path.join(os.tmpdir(), "x"), REPO_ROOT)).to.equal(
      true
    );
    expect(isSafeOutputDir(path.join(REPO_ROOT, "out"), REPO_ROOT)).to.equal(
      false
    );
  });
});

// ── wasm verification gate ───────────────────────────────────────────────────────

describe("devnet_alpha_plan: wasm verification gate", () => {
  it("refuses wasm with no manifest hash unless --allow-unverified-wasm", () => {
    const { manifestPath, zkey, wasm } = setupResumeArtifacts();
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const check = evaluatePlannerArtifacts(manifest, zkey, wasm, false);
    expect(check.ok).to.equal(false);
    expect(check.reasons.join(" ")).to.match(/wasm/);
    expect(check.wasmUnverified).to.equal(false);
  });

  it("allows unverified wasm only with the flag, marked UNVERIFIED; zkey stays strict", () => {
    const { manifestPath, zkey, wasm } = setupResumeArtifacts();
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const check = evaluatePlannerArtifacts(manifest, zkey, wasm, true);
    expect(check.ok).to.equal(true);
    expect(check.wasmUnverified).to.equal(true);
    const zres = check.results.find((r) => r.key === "zkey");
    expect(zres && zres.status).to.equal("MATCH");
  });

  it("a zkey hash mismatch always fails, even with --allow-unverified-wasm", () => {
    const { zkey, wasm } = setupResumeArtifacts();
    const manifest = { proving_key_hash_sha256: "ab".repeat(32) };
    const check = evaluatePlannerArtifacts(manifest, zkey, wasm, true);
    expect(check.ok).to.equal(false);
    expect(check.reasons.join(" ")).to.match(/zkey: hash mismatch/);
  });
});

// ── command builders: instructions only, no mutations ────────────────────────────

describe("devnet_alpha_plan: command builders are safe instructions", () => {
  const a = fullArgs();
  const allBuilt = [
    buildDepositCommand(a, "deadbeef"),
    buildDepositBindProofCommand(a),
    buildInspectRootCommand(a),
    buildInspectNullifierCommand(a),
    buildWitnessExportCommand(a),
    buildSnarkjsCommand(a),
    buildSimulateCommand(a),
  ];

  it("deposit & bind-proof & simulate are printed as command strings", () => {
    expect(buildDepositCommand(a, "deadbeef")).to.include(
      "deposit_note_devnet.ts"
    );
    // S12: the deposit needs a DEPOSIT_NOTE_BIND_V1 proof, not an operator root
    // submission. buildSubmitRootCommand is GONE from this planner.
    expect(buildDepositBindProofCommand(a)).to.include("DEPOSIT_NOTE_BIND_V1");
    expect(buildSimulateCommand(a)).to.include("withdraw_zk_devnet.ts");
    expect(buildSimulateCommand(a)).to.include("--simulate");
  });

  it("the planner no longer exports an operator root-submission builder", async () => {
    const mod = await import("../scripts/ops/devnet_alpha_plan");
    expect(Object.keys(mod)).to.not.include("buildSubmitRootCommand");
  });

  // S12: readiness is CANONICAL-root readiness. withdraw_zk never consults
  // config.allowed_roots, so the planner must not send a tester to the
  // allowed-roots inspector for a ZK withdrawal.
  it("the root-readiness command checks the canonical ring, not allowed_roots", () => {
    const cmd = buildInspectRootCommand(a);
    expect(cmd).to.include("devnet_doctor.ts");
    expect(cmd).to.include("recent_roots");
    expect(cmd).to.not.include("inspect_allowed_roots_devnet.ts");
  });

  it("no builder ever constructs a live-send flag", () => {
    for (const cmd of allBuilt) {
      expect(cmd).to.not.include("--" + "send");
    }
  });

  it("the bind-proof command is a local proving step with no network or --yes", () => {
    const cmd = buildDepositBindProofCommand(a);
    expect(cmd).to.include("snarkjs");
    expect(cmd).to.include("groth16 fullprove");
    expect(cmd).to.not.include("--yes");
    expect(cmd).to.not.include("ANCHOR_PROVIDER_URL");
  });

  it("the bind-proof command points at out-of-repo artifacts", () => {
    const cmd = buildDepositBindProofCommand(a);
    expect(cmd).to.include("<artifacts>/");
    expect(cmd).to.include("DEPOSIT_NOTE_BIND_V1_final.zkey");
    expect(cmd).to.include("DEPOSIT_NOTE_BIND_V1.wasm");
  });

  it("keypair references in printed commands are placeholders, not real paths", () => {
    const dep = buildDepositCommand(a, "deadbeef");
    const sub = buildDepositBindProofCommand(a);
    expect(dep).to.include("<your-depositor-keypair.json>");
    for (const cmd of [dep, sub]) {
      expect(cmd).to.not.include("keys/");
      expect(cmd).to.not.include("id.json");
    }
  });

  it("provides caveats and plan steps and frames itself as a planner", () => {
    const c = caveats().join("\n").toLowerCase();
    expect(c).to.include("planner");
    expect(c).to.include("no privacy guarantee");
    expect(c).to.include("never submits roots");
    expect(planSteps().length).to.be.greaterThan(3);
  });
});

// ── CLI: prepare --dry-run ───────────────────────────────────────────────────────

describe("devnet_alpha_plan: CLI prepare --dry-run", () => {
  it("prints planned steps and does not write the secret (no mutation run)", () => {
    const dir = freshDir();
    const secretOut = path.join(dir, "secret.hex");
    const res = runCli([
      "--dry-run",
      "--artifact-manifest",
      path.join(dir, "manifest.json"),
      "--wasm",
      path.join(dir, "c.wasm"),
      "--zkey",
      path.join(dir, "c.zkey"),
      "--secret-output",
      secretOut,
      "--recipient",
      "DiuasKhcjWKHnP5gtDf5cBEVUMqoQhcMMUZCtYb7egdv",
      "--relayer",
      "3NpDL8TgCvgVqig4REBPDos1YuQarFqh7PEebcq7WGhu",
    ]);
    expect(res.status, res.stderr).to.equal(0);
    expect(res.stdout).to.include("DRY RUN");
    expect(res.stdout).to.include("Planned steps");
    expect(res.stdout).to.include("deposit_note_devnet.ts");
    expect(fs.existsSync(secretOut)).to.equal(false);
    expect(res.stdout).to.not.include("--" + "send");
  });
});

// ── CLI: resume verifies artifacts before printing proof/simulate ────────────────

describe("devnet_alpha_plan: CLI resume artifact gate", () => {
  function resumeArgs(
    a: { manifestPath: string; zkey: string; wasm: string },
    extra: string[]
  ): string[] {
    return [
      "--skip-note-generation",
      "--snapshot",
      "/tmp/snap.json",
      "--leaf-index",
      "4",
      "--root",
      "06ad62f8b0e1a968d51d6fac563586b70f8d8e3946726c2491495c2d644ca381",
      "--secret-output",
      "/tmp/secret.hex",
      "--recipient",
      "DiuasKhcjWKHnP5gtDf5cBEVUMqoQhcMMUZCtYb7egdv",
      "--relayer",
      "3NpDL8TgCvgVqig4REBPDos1YuQarFqh7PEebcq7WGhu",
      "--artifact-manifest",
      a.manifestPath,
      "--zkey",
      a.zkey,
      "--wasm",
      a.wasm,
      ...extra,
    ];
  }

  it("fails (exit 1) before printing proof/simulate when wasm is unverified", () => {
    const a = setupResumeArtifacts();
    const res = runCli(resumeArgs(a, []));
    expect(res.status).to.not.equal(0);
    expect(res.stderr).to.include("Artifact verification failed");
    expect(res.stdout).to.not.include("--simulate");
    expect(res.stdout).to.not.include("snarkjs@0.7.4");
  });

  it("with --allow-unverified-wasm: prints UNVERIFIED + the ordered simulate sequence", () => {
    const a = setupResumeArtifacts();
    const res = runCli(resumeArgs(a, ["--allow-unverified-wasm"]));
    expect(res.status, res.stderr).to.equal(0);
    expect(res.stdout).to.include("UNVERIFIED");
    // S12: the resume sequence checks the CANONICAL ring, not allowed_roots.
    expect(res.stdout).to.include("devnet_doctor.ts");
    expect(res.stdout).to.not.include("inspect_allowed_roots_devnet.ts");
    expect(res.stdout).to.include("zk_prover_export_witness.ts");
    expect(res.stdout).to.include("snarkjs@0.7.4");
    expect(res.stdout).to.include("--simulate");
    expect(res.stdout).to.not.include("--" + "send");
  });
});

// ── static safety scan ───────────────────────────────────────────────────────────

describe("devnet_alpha_plan: static safety scan", () => {
  const join = (...p: string[]) => p.join("");
  let src: string;
  before(() => {
    src = fs.readFileSync(SCRIPT_PATH, "utf8");
  });

  it("no send/RPC/airdrop/keypair usage and no live-send flag", () => {
    expect(src).to.not.include(join("send", "Transaction"));
    expect(src).to.not.include(join(".", "rpc", "("));
    expect(src).to.not.include(join("request", "Airdrop"));
    expect(src).to.not.include(join("Key", "pair"));
    expect(src).to.not.include(join("--", "send"));
  });

  it("no keypair file reads or hardcoded private key paths", () => {
    expect(src).to.not.include("id.json");
    expect(src).to.not.include(join("keys", "/"));
    expect(src).to.not.include(".config/solana");
  });

  // S12 inverted this assertion. The planner previously had to prove its
  // operator root-submission command was the dry-run form. Now it must prove
  // the command is GONE: `withdraw_zk` never reads config.allowed_roots, so
  // routing a tester through operator root submission would send them down an
  // authority path that no longer exists.
  it("constructs no operator root-submission command at all", () => {
    expect(src).to.not.include("submit_root_devnet.ts");
    expect(src).to.not.include("inspect_allowed_roots_devnet.ts");
    expect(src).to.not.include("root-submitter-keypair");
    expect(src).to.not.include("buildSubmitRootCommand");
  });

  it("the mandatory deposit bind proof is a local proving step only", () => {
    const idx = src.indexOf("groth16 fullprove");
    expect(idx).to.be.greaterThan(-1);
    const near = src.slice(idx, idx + 400);
    expect(near).to.not.include("--yes");
    expect(near).to.not.include("ANCHOR_PROVIDER_URL");
  });
});

// ── --help output ────────────────────────────────────────────────────────────────

describe("devnet_alpha_plan: --help output", () => {
  const join = (...p: string[]) => p.join("");

  it("CLI --help exits 0 and prints usage", () => {
    const res = runCli(["--help"]);
    expect(res.status, res.stderr).to.equal(0);
    expect(res.stdout).to.include("devnet_alpha_plan");
    expect(res.stdout.toLowerCase()).to.include("planner");
  });

  it("CLI -h exits 0", () => {
    const res = runCli(["-h"]);
    expect(res.status, res.stderr).to.equal(0);
    expect(res.stdout).to.include("devnet_alpha_plan");
  });

  it("help documents both modes and the resume flag", () => {
    const help = helpText().toLowerCase();
    expect(help).to.include("prepare");
    expect(help).to.include("resume");
    expect(help).to.include("--skip-note-generation");
  });

  it("help lists prepare/resume required flags", () => {
    const help = helpText();
    expect(help).to.include("--artifact-manifest");
    expect(help).to.include("--wasm");
    expect(help).to.include("--zkey");
    expect(help).to.include("--secret-output");
    expect(help).to.include("--recipient");
    expect(help).to.include("--relayer");
    expect(help).to.include("--snapshot");
    expect(help).to.include("--leaf-index");
    expect(help).to.include("--root");
    expect(help).to.include("--dry-run");
  });

  it("help frames planner-not-runner, simulate-only, operator-managed, no live withdraw", () => {
    const help = helpText().toLowerCase();
    expect(help).to.include("planner");
    expect(help).to.include("not a runner");
    expect(help).to.include("simulate-only");
    expect(help).to.include("operator-managed");
    expect(help).to.include("no live withdraw");
  });

  it("help omits key paths and a live-send flag", () => {
    const help = helpText();
    expect(help).to.not.include("keys/");
    expect(help).to.not.include("id.json");
    expect(help).to.not.include(".config/solana");
    // safety statement only; the help must not spell a live-send flag token
    expect(help).to.not.include(join("--", "send"));
  });
});

// ── S12-F-04 residual: prose must not restate the pre-S12 root authority ─────
//
// Before S12, `withdraw_zk` read `config.allowed_roots`, so tester-facing text
// correctly said an operator had to allow-list a root before a withdrawal could
// be reached. S12 moved that authority to the program-maintained
// `note_tree_state.recent_roots` ring, which a confirmed deposit populates by
// itself. The executable gates were corrected first; these tests exist because
// the PROSE is what a tester actually follows — stale prose parks them waiting
// on an operator step that no longer exists, which no boolean assertion above
// can catch.
//
// `allowed_roots` is NOT globally obsolete: it still governs `private_claim`
// and the non-ZK committee `withdraw`. So these tests deliberately do not ban
// the term. They ban (a) phrasings that can only mean "allow-listing gates
// withdraw_zk", and (b) any paragraph raising the allowlist or operator root
// submission WITHOUT a token scoping it away from withdraw_zk — an unqualified
// mention is exactly how the stale model survives a search-and-replace.

/** Phrasings whose only possible reading is "allow-listing gates withdraw_zk". */
const STALE_ROOT_READINESS: RegExp[] = [
  /ask the operator/i,
  /operator[-\s]allowed root/i,
  /wait(?:ing)? for the operator/i,
  /once (?:your|the) root is allow-?listed/i,
  /until (?:your|the) root is allow-?listed/i,
  /operator root-?submit command/i,
  /root must be allow-?listed/i,
];

const MENTIONS_ALLOWLIST = /allow-?list|allowed_roots/i;
const MENTIONS_OPERATOR_ROOTS =
  /(?:operator|submit)[^\n]{0,70}root|root[^\n]{0,70}(?:operator|submit)/i;

/** Any token that scopes such a mention away from being a withdraw_zk gate. */
const SCOPED = /\bnot\b|\bno\b|never|private_claim|non-?zk|canonical|only/i;

function assertNoStaleRootReadiness(label: string, text: string): void {
  for (const re of STALE_ROOT_READINESS) {
    expect(
      re.test(text),
      `${label}: stale pre-S12 root guidance matched ${String(re)}`
    ).to.equal(false);
  }
  for (const para of text.split(/\n\s*\n/)) {
    if (!MENTIONS_ALLOWLIST.test(para) && !MENTIONS_OPERATOR_ROOTS.test(para)) {
      continue;
    }
    expect(
      SCOPED.test(para),
      `${label}: unqualified root-authority claim:\n${para}`
    ).to.equal(true);
  }
}

describe("devnet alpha plan: no stale root-authority guidance (S12-F-04)", () => {
  it("helpText, caveats, and planSteps never gate withdraw_zk on an operator", () => {
    assertNoStaleRootReadiness("helpText", helpText());
    assertNoStaleRootReadiness("caveats", caveats().join("\n"));
    assertNoStaleRootReadiness("planSteps", planSteps().join("\n"));
  });

  it("prepare mode does not advertise a root-submit command it never prints", () => {
    // The planner emits no submit_root command at all; help that promised one
    // sent testers looking for a step that does not exist in this flow.
    const src = fs.readFileSync(SCRIPT_PATH, "utf8");
    expect(src).to.not.include("submit_root");
    expect(helpText().toLowerCase()).to.not.include("root-submit command");
  });

  it("planSteps states the deposit itself makes the root canonical", () => {
    const steps = planSteps().join("\n").toLowerCase();
    expect(steps).to.include("canonical");
    expect(steps).to.not.include("allow-list");
  });

  it("no string literal in the script carries the stale phrasings", () => {
    const src = fs.readFileSync(SCRIPT_PATH, "utf8");
    for (const re of STALE_ROOT_READINESS) {
      expect(re.test(src), `source matched ${String(re)}`).to.equal(false);
    }
  });
});
