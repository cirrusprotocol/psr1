import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawnSync } from "child_process";
import { expect } from "chai";

import { CIRRUS_DEVNET_ALPHA_PROFILE } from "../scripts/ops/cirrus_devnet_alpha_profile";
import {
  parseArgs,
  buildDepositPlan,
  formatPlanHuman,
  formatPlanJson,
  depositPlanHelp,
  DepositPlanArgs,
  DepositPlan,
} from "../scripts/ops/shared_pool_deposit_plan";

const REPO_ROOT = path.join(__dirname, "..");
const SCRIPT_PATH = path.join(
  REPO_ROOT,
  "scripts",
  "ops",
  "shared_pool_deposit_plan.ts"
);
const SCRIPT_SRC = fs.readFileSync(SCRIPT_PATH, "utf8");

const P = CIRRUS_DEVNET_ALPHA_PROFILE;
const DEFAULT_DENOM = BigInt(P.defaultDenomination);

// An out-of-repo secret destination (the planner never touches the filesystem,
// so the path need not exist).
const OUT = path.join(os.tmpdir(), "cirrus-deposit-plan-test", "note.hex");

const RECIPIENT = "DiuasKhcjWKHnP5gtDf5cBEVUMqoQhcMMUZCtYb7egdv";
const RELAYER = "3NpDL8TgCvgVqig4REBPDos1YuQarFqh7PEebcq7WGhu";

const mkArgs = (over: Partial<DepositPlanArgs> = {}): DepositPlanArgs => ({
  secretOutput: OUT,
  denomination: DEFAULT_DENOM,
  commitmentLevel: "confirmed",
  json: false,
  ...over,
});

// Tokens that must never appear in planner OUTPUT.
// S12 narrowed this list. The deposit plan must now print the
// DEPOSIT_NOTE_BIND_V1 proving command, because a deposit without that proof is
// rejected on-chain — so `.wasm`, `.zkey`, `bind_proof.json`, `bind_public.json`
// and `bind-input.json` are EXPECTED tokens in the printed plan, all as
// out-of-repo placeholders.
//
// What must still never appear is the ptau, a witness file, or any concrete
// secret or keypath.
const FORBIDDEN_ARTIFACTS = [".ptau", "witness.json", "snapshot.json"];
const FORBIDDEN_KEYPATHS = ["keys/", "id.json", ".config/solana"];

function allOutput(plan: DepositPlan): string {
  return (
    formatPlanHuman(plan) +
    "\n" +
    formatPlanJson(plan) +
    "\n" +
    depositPlanHelp()
  );
}

// ── argument parsing ─────────────────────────────────────────────────────────────

describe("shared pool deposit plan: parseArgs", () => {
  it("requires --secret-output", () => {
    expect(() => parseArgs([], DEFAULT_DENOM)).to.throw(/secret-output/);
  });

  it("defaults denomination, confirmed commitment, human output", () => {
    const a = parseArgs(["--secret-output", OUT], DEFAULT_DENOM);
    expect(a.secretOutput).to.equal(OUT);
    expect(a.denomination).to.equal(DEFAULT_DENOM);
    expect(a.commitmentLevel).to.equal("confirmed");
    expect(a.json).to.equal(false);
    expect(a.recipient).to.equal(undefined);
    expect(a.relayer).to.equal(undefined);
  });

  it("parses recipient, relayer, denomination, commitment, and --json", () => {
    const a = parseArgs(
      [
        "--secret-output",
        OUT,
        "--recipient",
        RECIPIENT,
        "--relayer",
        RELAYER,
        "--denomination",
        "100000000",
        "--commitment",
        "finalized",
        "--json",
      ],
      DEFAULT_DENOM
    );
    expect(a.recipient).to.equal(RECIPIENT);
    expect(a.relayer).to.equal(RELAYER);
    expect(a.denomination).to.equal(100000000n);
    expect(a.commitmentLevel).to.equal("finalized");
    expect(a.json).to.equal(true);
  });

  it("rejects an invalid recipient / relayer", () => {
    expect(() =>
      parseArgs(
        ["--secret-output", OUT, "--recipient", "not a key"],
        DEFAULT_DENOM
      )
    ).to.throw(/recipient/);
    expect(() =>
      parseArgs(["--secret-output", OUT, "--relayer", "0OIl"], DEFAULT_DENOM)
    ).to.throw(/relayer/);
  });

  it("rejects a bad commitment, a bad denomination, and unknown flags", () => {
    expect(() =>
      parseArgs(["--secret-output", OUT, "--commitment", "soon"], DEFAULT_DENOM)
    ).to.throw(/commitment/);
    expect(() =>
      parseArgs(["--secret-output", OUT, "--denomination", "0"], DEFAULT_DENOM)
    ).to.throw();
    expect(() => parseArgs(["--nope"], DEFAULT_DENOM)).to.throw(/unknown flag/);
  });
});

// ── secret-output safety (fail-closed: out-of-repo required) ──────────────────────

describe("shared pool deposit plan: secret-output safety", () => {
  it("accepts an out-of-repo secret-output path", () => {
    const plan = buildDepositPlan(P, mkArgs(), REPO_ROOT);
    expect(plan.secretOutput).to.equal(path.resolve(OUT));
  });

  it("rejects an in-repo secret-output path", () => {
    const inRepo = path.join(REPO_ROOT, "note-secret.hex");
    expect(() =>
      buildDepositPlan(P, mkArgs({ secretOutput: inRepo }), REPO_ROOT)
    ).to.throw(/inside the repository/);
  });

  it("rejects an in-repo path even if it looks git-ignored (fail-closed)", () => {
    // node_modules is typically git-ignored, but this planner never shells out to
    // git, so it must still refuse any in-repo destination.
    const ignoredLooking = path.join(REPO_ROOT, "node_modules", "x.hex");
    expect(() =>
      buildDepositPlan(P, mkArgs({ secretOutput: ignoredLooking }), REPO_ROOT)
    ).to.throw(/inside the repository/);
  });
});

// ── devnet-only guard ────────────────────────────────────────────────────────────

describe("shared pool deposit plan: devnet-only guard", () => {
  it("rejects a non-devnet profile", () => {
    const bad = { ...P, rpc: "https://api.mainnet-beta.solana.com" };
    expect(() => buildDepositPlan(bad, mkArgs(), REPO_ROOT)).to.throw(
      /devnet/i
    );
  });
});

// ── plan content ─────────────────────────────────────────────────────────────────

describe("shared pool deposit plan: content", () => {
  let plan: DepositPlan;
  let out: string;
  before(() => {
    plan = buildDepositPlan(
      P,
      mkArgs({ recipient: RECIPIENT, relayer: RELAYER }),
      REPO_ROOT
    );
    out = allOutput(plan);
  });

  it("includes the shared profile constants", () => {
    for (const v of [
      P.name,
      P.rpc,
      P.programId,
      P.poolPda,
      P.configPda,
      P.noteTreePda,
    ]) {
      expect(out).to.include(v);
    }
    expect(out).to.include(String(P.defaultDenomination));
    expect(out).to.include(String(P.defaultFee));
  });

  it("walks generate -> deposit -> status/readiness -> simulate", () => {
    const ids = plan.steps.map((s) => s.id);
    expect(ids).to.deep.equal([
      "generate-note-secret",
      "deposit",
      "status-readiness",
      "simulate",
    ]);
    expect(out).to.include("generate_note_secret.ts");
    expect(out).to.include("deposit_note_devnet.ts");
    expect(out).to.include("devnet_alpha_plan.ts");
  });

  it("includes the read-only status/readiness command with --expected-root", () => {
    expect(out).to.include("shared_pool_status_devnet.ts --expected-root");
  });

  it("states that root submission is operator-managed", () => {
    expect(out.toLowerCase()).to.include("operator-managed");
    expect(plan.rootSubmission).to.equal("operator-managed");
  });

  it("shows a conservative deposit: dry-run plus an OPTIONAL explicit live --yes", () => {
    const deposit = plan.steps.find((s) => s.id === "deposit")!;
    const text = deposit.commands.join("\n") + "\n" + (deposit.note ?? "");
    expect(text).to.include("--dry-run");
    expect(text).to.include("--yes");
    expect(text.toUpperCase()).to.include("OPTIONAL");
  });

  it("never prints a live withdraw --send or a root-submission command", () => {
    expect(out).to.not.include("--" + "send");
    expect(out).to.not.include("submit_root");
  });

  it("prints no concrete keypair-path patterns", () => {
    for (const tok of FORBIDDEN_KEYPATHS) {
      expect(out, `must not contain ${tok}`).to.not.include(tok);
    }
  });

  it("prints no artifact-file tokens", () => {
    for (const tok of FORBIDDEN_ARTIFACTS) {
      expect(out, `must not contain ${tok}`).to.not.include(tok);
    }
  });

  it("uses a safe wallet placeholder (no concrete local wallet path)", () => {
    expect(out).to.include("<devnet-wallet>");
  });

  it("carries recipient/relayer when provided and null otherwise", () => {
    expect(plan.recipient).to.equal(RECIPIENT);
    expect(plan.relayer).to.equal(RELAYER);
    const bare = buildDepositPlan(P, mkArgs(), REPO_ROOT);
    expect(bare.recipient).to.equal(null);
    expect(bare.relayer).to.equal(null);
    // Placeholder shape appears in the simulate command when omitted.
    expect(formatPlanHuman(bare)).to.include("<recipient>");
  });
});

// ── JSON output ──────────────────────────────────────────────────────────────────

describe("shared pool deposit plan: JSON output", () => {
  it("formatPlanJson round-trips with steps and operator-managed flag", () => {
    const plan = buildDepositPlan(P, mkArgs(), REPO_ROOT);
    const parsed = JSON.parse(formatPlanJson(plan));
    expect(parsed.profile.programId).to.equal(P.programId);
    expect(parsed.rootSubmission).to.equal("operator-managed");
    expect(Array.isArray(parsed.steps)).to.equal(true);
    expect(parsed.steps.length).to.equal(4);
    expect(parsed.denomination).to.equal(String(P.defaultDenomination));
  });
});

// ── real CLI: offline --json emits pure JSON (no network, out-of-repo secret) ─────

describe("shared pool deposit plan: CLI JSON purity", () => {
  it("--secret-output <out-of-repo> --json prints parseable JSON and exits 0", function () {
    this.timeout(60000);
    const res = spawnSync(
      process.execPath,
      [
        "-r",
        "ts-node/register/transpile-only",
        SCRIPT_PATH,
        "--secret-output",
        OUT,
        "--json",
      ],
      {
        cwd: REPO_ROOT,
        encoding: "utf8",
        timeout: 55000,
        env: { ...process.env, TS_NODE_TRANSPILE_ONLY: "1" },
      }
    );
    expect(res.status, res.stderr).to.equal(0);
    const parsed = JSON.parse(res.stdout);
    expect(parsed.rootSubmission).to.equal("operator-managed");
    expect(parsed.steps.length).to.equal(4);
    expect(res.stderr).to.not.include("    at ");
  });

  it("an in-repo secret-output path is refused at the CLI (exit 1)", function () {
    this.timeout(60000);
    const res = spawnSync(
      process.execPath,
      [
        "-r",
        "ts-node/register/transpile-only",
        SCRIPT_PATH,
        "--secret-output",
        path.join(REPO_ROOT, "note-secret.hex"),
      ],
      {
        cwd: REPO_ROOT,
        encoding: "utf8",
        timeout: 55000,
        env: { ...process.env, TS_NODE_TRANSPILE_ONLY: "1" },
      }
    );
    expect(res.status).to.equal(1);
    expect(res.stdout + res.stderr).to.include("inside the repository");
  });
});

// ── help text ────────────────────────────────────────────────────────────────────

describe("shared pool deposit plan: help", () => {
  it("is sober and documents the planner-only / operator-managed boundaries", () => {
    const h = depositPlanHelp().toLowerCase();
    expect(h).to.include("devnet only");
    expect(h).to.include("unaudited");
    expect(h).to.include("no privacy guarantee");
    expect(h).to.include("planner, not a runner");
    expect(h).to.include("no rpc connection");
    expect(h).to.include("no wallet");
    expect(h).to.include("never submits roots");
    expect(h).to.include("operator-managed");
  });
});

// ── source-level safety ──────────────────────────────────────────────────────────

describe("shared pool deposit plan: source safety", () => {
  it("uses no subprocess, wallet, keypair, fs, or transaction surface (exact patterns)", () => {
    for (const pat of [
      "child_process",
      "spawnSync",
      "execSync",
      "Keypair",
      'from "fs"',
      "from 'fs'",
      "readFileSync",
      "sendTransaction",
      "sendAndConfirm",
      "requestAirdrop",
      "process.env.ANCHOR_WALLET",
      "Connection",
    ]) {
      expect(SCRIPT_SRC, `must not contain: ${pat}`).to.not.include(pat);
    }
  });

  it("constructs no live withdraw send flag and no root-submission command", () => {
    expect(SCRIPT_SRC).to.not.include("--" + "send");
    expect(SCRIPT_SRC).to.not.include("submit_root");
  });

  it("declares the planner-only / operator-managed posture in-source", () => {
    expect(SCRIPT_SRC).to.include("operator-managed");
    expect(SCRIPT_SRC.toLowerCase()).to.include("planner, not a runner");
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

describe("shared pool deposit plan: no stale root-authority guidance (S12-F-04)", () => {
  it("help and caveats never present allow-listing as withdraw_zk readiness", () => {
    assertNoStaleRootReadiness("depositPlanHelp", depositPlanHelp());
  });

  it("the rendered human plan is clean end to end", () => {
    const plan = buildDepositPlan(P, mkArgs(), REPO_ROOT);
    assertNoStaleRootReadiness("formatPlanHuman", formatPlanHuman(plan));
    // The simulate step is where the stale model used to live: it told testers
    // to resume "once your root is allow-listed".
    const human = formatPlanHuman(plan).toLowerCase();
    expect(human).to.include("canonical");
  });

  it("no string literal in the script carries the stale phrasings", () => {
    for (const re of STALE_ROOT_READINESS) {
      expect(re.test(SCRIPT_SRC), `source matched ${String(re)}`).to.equal(
        false
      );
    }
  });
});
