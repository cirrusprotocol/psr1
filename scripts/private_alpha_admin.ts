#!/usr/bin/env ts-node
/**
 * Shielded Pool — Private Alpha Admin Operator
 *
 * Commands:
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --print
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --rotate --threshold 2 --verifiers 3 --confirm-ephemeral
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --pause
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --unpause
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --test-withdraw
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --full-flow
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --debug
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --pause --dry-run
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --unpause --dry-run
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --rotate --dry-run
 *
 * WARNING — --rotate:
 *   Generates ephemeral Ed25519 keypairs in memory that are DISCARDED when this script exits.
 *   After rotation, the protocol's verifier set will contain keys that no longer exist.
 *   All withdrawal attempts will fail with AttestationFailed until you rotate again.
 *   This command is for DEMO USE ONLY. Pass --confirm-ephemeral to acknowledge.
 *   For real verifier rotation, call updateVerifierConfig directly with a persistent keypair.
 *   See docs/DEVNET_ALPHA_RUNBOOK.md §5.
 */

import * as anchor from "@anchor-lang/core";
import { BN } from "@anchor-lang/core";
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  SystemProgram,
  Transaction,
} from "@solana/web3.js";
import * as readline from "readline";
import {
  computeIntentHash,
  computeHandshakeHash,
  makeEd25519Instruction,
  randomBytes32,
} from "../lib/crypto";

// ── Types ────────────────────────────────────────────────────────
type WithdrawIntent = {
  commitment: number[];
  nullifier: number[];
  recipient: PublicKey;
  amount: BN;
  fee: BN;
  relayer: PublicKey;
  chain_id: BN;
  nonce: BN;
  audit_hash: number[];
  policy_id: number;
  merkle_root: number[];
};

// ── CLI ──────────────────────────────────────────────────────────
interface AdminArgs {
  print: boolean;
  rotate: boolean;
  pause: boolean;
  unpause: boolean;
  testWithdraw: boolean;
  fullFlow: boolean;
  addRoot: string | null;
  removeRoot: string | null;
  threshold: number;
  verifiers: number;
  debug: boolean;
  confirmEphemeral: boolean;
  dryRun: boolean;
}

function parseArgs(): AdminArgs {
  const a = process.argv.slice(2);
  const get = (f: string, d: string) => {
    const i = a.indexOf(f);
    return i >= 0 && i + 1 < a.length ? a[i + 1] : d;
  };
  const getOpt = (f: string): string | null => {
    const i = a.indexOf(f);
    return i >= 0 && i + 1 < a.length ? a[i + 1] : null;
  };
  const has = (f: string) => a.includes(f);
  return {
    print: has("--print"),
    rotate: has("--rotate"),
    pause: has("--pause"),
    unpause: has("--unpause"),
    testWithdraw: has("--test-withdraw"),
    fullFlow: has("--full-flow"),
    addRoot: getOpt("--add-root"),
    removeRoot: getOpt("--remove-root"),
    threshold: parseInt(get("--threshold", "1"), 10),
    verifiers: parseInt(get("--verifiers", "1"), 10),
    debug: has("--debug"),
    confirmEphemeral: has("--confirm-ephemeral"),
    dryRun: has("--dry-run") || has("--preflight-only"),
  };
}

function parseRoot32(hex: string): number[] {
  const clean =
    hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length !== 64) {
    throw new Error(
      `Root must be exactly 32 bytes (64 hex chars), got ${clean.length} chars`
    );
  }
  const buf = Buffer.from(clean, "hex");
  if (buf.length !== 32) {
    throw new Error(`Invalid hex string: ${hex}`);
  }
  return Array.from(buf);
}

// ── Logging ──────────────────────────────────────────────────────
const C = {
  r: "\x1b[0m",
  b: "\x1b[1m",
  d: "\x1b[2m",
  g: "\x1b[32m",
  y: "\x1b[33m",
  c: "\x1b[36m",
  rd: "\x1b[31m",
  m: "\x1b[35m",
};
let DEBUG = false;

function header(t: string) {
  console.log(`\n${C.b}${C.c}┌${"─".repeat(52)}┐${C.r}`);
  console.log(`${C.b}${C.c}│  ${t.padEnd(50)}│${C.r}`);
  console.log(`${C.b}${C.c}└${"─".repeat(52)}┘${C.r}`);
}
const step = (l: string) => console.log(`\n${C.b}${C.y}▸ ${l}${C.r}`);
const info = (k: string, v: string) =>
  console.log(`  ${C.d}${k.padEnd(24)}${C.r}${v}`);
const ok = (m: string) => console.log(`\n${C.b}${C.g}✓ ${m}${C.r}`);
const fail = (m: string) => console.log(`\n${C.b}${C.rd}✗ ${m}${C.r}`);
const warn = (m: string) => console.log(`\n${C.b}${C.y}⚠  ${m}${C.r}`);
const dbg = (k: string, v: string) => {
  if (DEBUG) console.log(`  ${C.m}[dbg] ${k.padEnd(20)}${C.r}${v}`);
};
const short = (k: PublicKey) => {
  const s = k.toBase58();
  return `${s.slice(0, 6)}…${s.slice(-4)}`;
};
const sol = (l: number) => `${(l / LAMPORTS_PER_SOL).toFixed(4)} SOL`;

// ── Startup warning banner ────────────────────────────────────────
function printWarningBanner() {
  console.log(`\n${C.b}${C.rd}╔${"═".repeat(60)}╗${C.r}`);
  console.log(
    `${C.b}${C.rd}║${C.r}${C.b}  ⚠  ALPHA OPERATOR TOOL — READ BEFORE PROCEEDING        ${C.rd}║${C.r}`
  );
  console.log(`${C.b}${C.rd}╠${"═".repeat(60)}╣${C.r}`);
  console.log(
    `${C.b}${C.rd}║${C.r}                                                            ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}  This script MUTATES live protocol state on the cluster     ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}  it is connected to. It can:                                ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}                                                            ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}    • PAUSE the protocol (blocks all withdrawals)            ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}    • ROTATE the verifier set (invalidates live intents)     ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}    • RECONFIGURE thresholds permanently                     ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}                                                            ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}  FOR ALPHA OPERATORS ONLY. Unaudited. No real funds.        ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}  See docs/DEVNET_ALPHA_RUNBOOK.md before proceeding.        ${C.b}${C.rd}║${C.r}`
  );
  console.log(
    `${C.b}${C.rd}║${C.r}                                                            ${C.b}${C.rd}║${C.r}`
  );
  console.log(`${C.b}${C.rd}╚${"═".repeat(60)}╝${C.r}\n`);
}

function printDryRunBanner() {
  console.log(`\n${C.b}${C.c}╔${"═".repeat(60)}╗${C.r}`);
  console.log(
    `${C.b}${C.c}║${C.r}${C.b}  DRY RUN — no transactions will be sent               ${C.c}║${C.r}`
  );
  console.log(
    `${C.b}${C.c}║${C.r}  Preflight checks and state inspection only.            ${C.b}${C.c}║${C.r}`
  );
  console.log(`${C.b}${C.c}╚${"═".repeat(60)}╝${C.r}\n`);
}

// ── Interactive confirmation ──────────────────────────────────────
// All state-mutating operations require the operator to type "I AM SURE"
// to prevent accidental invocation during demos or scripted pipelines.
async function requireConfirmation(operation: string): Promise<void> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  return new Promise((resolve) => {
    rl.question(
      `\n${C.b}${C.rd}⚠  You are about to: ${C.y}${operation}${C.r}\n` +
        `${C.b}   Type exactly ${C.rd}"I AM SURE"${C.r}${C.b} to confirm, or anything else to abort: ${C.r}`,
      (answer) => {
        rl.close();
        if (answer.trim() !== "I AM SURE") {
          console.log(
            `\n${C.b}${C.rd}Confirmation not received. Operation aborted.${C.r}`
          );
          process.exit(1);
        }
        resolve();
      }
    );
  });
}

// ── Helpers ──────────────────────────────────────────────────────

async function safeFund(
  conn: anchor.web3.Connection,
  pk: PublicKey,
  need: number,
  label: string
) {
  const bal = await conn.getBalance(pk);
  if (bal >= need) {
    dbg(`${label} balance`, `${sol(bal)} >= ${sol(need)} — skip`);
    return;
  }
  const deficit = need - bal;
  info(
    `${label} balance`,
    `${sol(bal)} — need ${sol(need)}, requesting ${sol(deficit)}`
  );
  try {
    const sig = await conn.requestAirdrop(pk, deficit);
    const bh = await conn.getLatestBlockhash();
    await conn.confirmTransaction({ signature: sig, ...bh }, "confirmed");
  } catch (err: any) {
    const msg = String(err);
    if (
      msg.includes("429") ||
      msg.includes("Too Many Requests") ||
      msg.includes("airdrop")
    ) {
      fail(`Airdrop rate-limited for ${label}`);
      info("Current balance", sol(bal));
      info("Required", sol(need));
      info(
        "Fix",
        `solana transfer ${pk.toBase58()} ${(
          deficit / LAMPORTS_PER_SOL
        ).toFixed(2)} --url devnet`
      );
      info("Alt", "Wait 30s and retry, or fund the wallet manually");
      process.exit(1);
    }
    throw err;
  }
}

async function ensurePoolFunded(
  provider: anchor.AnchorProvider,
  payer: PublicKey,
  poolPda: PublicKey,
  minBalance: number,
  topup: number
) {
  const conn = provider.connection;
  const poolBal = await conn.getBalance(poolPda);
  if (poolBal >= minBalance) {
    dbg("Pool balance", `${sol(poolBal)} >= ${sol(minBalance)} — skip`);
    return;
  }
  const payerBal = await conn.getBalance(payer);
  if (payerBal < topup + 10_000) {
    fail("Payer wallet too low to fund pool");
    info("Payer balance", sol(payerBal));
    info("Pool needs", sol(topup));
    info("Fix", `solana airdrop 1 --url devnet`);
    process.exit(1);
  }
  await provider.sendAndConfirm(
    new Transaction().add(
      SystemProgram.transfer({
        fromPubkey: payer,
        toPubkey: poolPda,
        lamports: topup,
      })
    ),
    []
  );
  info("Pool funded", sol(await conn.getBalance(poolPda)));
}

const ERRORS: Record<string, string> = {
  UnauthorizedAdmin: "Signer ≠ config.admin_authority",
  InvalidThreshold: "threshold must be > 0 and ≤ verifier count",
  DuplicateVerifier: "Duplicate pubkey in verifier set",
  TooManyVerifiers: "Exceeds MAX_VERIFIERS (8)",
  EmptyVerifierSet: "Verifier list is empty",
  DefaultVerifierKey: "All-zero pubkey not allowed",
  Paused: "Protocol is paused",
  AttestationFailed: "Threshold not met",
  NullifierAlreadyUsed: "Nullifier already consumed",
  InvalidChainId: "chain_id mismatch",
  UnknownMerkleRoot: "Merkle root not in allowed_roots registry",
  DefaultMerkleRoot: "All-zero root not allowed",
  DuplicateMerkleRoot: "Root already in registry",
  MerkleRootNotFound: "Root not found in registry",
  MerkleRootSetFull: "Registry at capacity (MAX_ROOTS=10)",
};

function decodeErr(err: any): string {
  const s = String(err);
  for (const [k, v] of Object.entries(ERRORS)) {
    if (s.includes(k)) return `${C.rd}${k}${C.r}: ${v}`;
  }
  return s.slice(0, 300);
}

async function printConfig(program: any, configPda: PublicKey) {
  step("Current config");
  try {
    const cfg = await program.account.verifierConfig.fetch(configPda);
    info("Admin", short(cfg.adminAuthority));
    info("Threshold", `${cfg.threshold}`);
    info("Paused", cfg.paused ? `${C.rd}true${C.r}` : "false");
    info("Chain ID", `${cfg.chainId.toNumber()}`);
    const keys = cfg.verifierPubkeys as PublicKey[];
    info("Verifiers", `${keys.length}`);
    keys.forEach((k: PublicKey, i: number) => info(`  [${i}]`, short(k)));
    if (cfg.threshold === 1 && keys.length === 1) {
      warn(
        `1-of-1 config: single key controls all withdrawals — key compromise drains pool`
      );
    } else if (cfg.threshold === 1) {
      warn(
        `threshold=1: any single verifier key can authorize withdrawals alone`
      );
    }
    const roots = cfg.allowedRoots as number[][];
    info(
      "Allowed roots",
      `${roots.length}${
        roots.length === 0
          ? `  ${C.d}(open mode — any root accepted)${C.r}`
          : ""
      }`
    );
    roots.forEach((r: number[], i: number) =>
      info(`  root[${i}]`, Buffer.from(r).toString("hex"))
    );
    return cfg;
  } catch {
    fail("Config PDA not found — run scripts/ops/init_devnet.ts first");
    info(
      "Doctor",
      "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com npx ts-node scripts/ops/devnet_doctor.ts"
    );
    process.exit(1);
  }
}

// ── Withdraw helper ─────────────────────────────────────────────

async function buildWithdrawTx(
  program: any,
  provider: anchor.AnchorProvider,
  payer: anchor.Wallet,
  poolPda: PublicKey,
  configPda: PublicKey,
  relayer: Keypair,
  recipient: Keypair,
  attestor: Keypair,
  chainId: BN,
  fee: BN,
  amountLamports: number
): Promise<{ tx: Transaction; nullPda: PublicKey }> {
  const conn = provider.connection;
  const intent: WithdrawIntent = {
    commitment: randomBytes32(),
    nullifier: randomBytes32(),
    recipient: recipient.publicKey,
    amount: new BN(amountLamports),
    fee,
    relayer: relayer.publicKey,
    chain_id: chainId,
    nonce: new BN(Date.now()),
    audit_hash: randomBytes32(),
    policy_id: 1,
    merkle_root: randomBytes32(),
  };

  const slot = await conn.getSlot("confirmed");
  const expirySlot = new BN(slot + 200);

  const ih = computeIntentHash({
    recipient: intent.recipient,
    relayer: intent.relayer,
    amount: intent.amount,
    fee: intent.fee,
    nonce: intent.nonce,
    chainId: intent.chain_id,
    nullifier: intent.nullifier,
    commitment: intent.commitment,
    merkleRoot: intent.merkle_root,
    auditHash: intent.audit_hash,
    policyId: intent.policy_id,
  });
  const hh = computeHandshakeHash({
    programId: program.programId,
    poolPda,
    configPda,
    expirySlot,
    intentHash: ih,
    auditHash: intent.audit_hash,
    policyId: intent.policy_id,
  });

  const ed25519Ix = makeEd25519Instruction(attestor, hh);
  const nullPda = PublicKey.findProgramAddressSync(
    [Buffer.from("nullifier"), Buffer.from(intent.nullifier)],
    program.programId
  )[0];

  const withdrawIx = await program.methods
    .withdraw(
      {
        commitment: intent.commitment,
        nullifier: intent.nullifier,
        recipient: intent.recipient,
        amount: intent.amount,
        fee: intent.fee,
        relayer: intent.relayer,
        chainId: intent.chain_id,
        nonce: intent.nonce,
        auditHash: intent.audit_hash,
        policyId: intent.policy_id,
        merkleRoot: intent.merkle_root,
      },
      expirySlot
    )
    .accounts({
      relayer: relayer.publicKey,
      poolState: poolPda,
      config: configPda,
      nullifierMarker: nullPda,
      recipient: recipient.publicKey,
      systemProgram: SystemProgram.programId,
      instructionsSysvar: SYSVAR_INSTRUCTIONS_PUBKEY,
    })
    .instruction();

  const tx = new Transaction().add(ed25519Ix, withdrawIx);
  tx.feePayer = payer.publicKey;
  const bh = await conn.getLatestBlockhash();
  tx.recentBlockhash = bh.blockhash;
  return { tx, nullPda };
}

// ═════════════════════════════════════════════════════════════════
// Commands
// ═════════════════════════════════════════════════════════════════

async function cmdRotate(
  program: any,
  payer: anchor.Wallet,
  configPda: PublicKey,
  args: AdminArgs
) {
  if (!args.dryRun && !args.confirmEphemeral) {
    header("⚠  WARNING — EPHEMERAL KEY ROTATION");
    console.log(`
  ${C.rd}${C.b}--rotate generates Ed25519 keypairs in memory that are DISCARDED when this script exits.${C.r}

  After rotation completes, the protocol verifier set will contain keys that
  no longer exist anywhere. Every subsequent withdrawal will fail with
  AttestationFailed until you rotate again to a key you actually hold.

  ${C.b}This command is for DEMO USE ONLY.${C.r}

  To acknowledge and proceed:
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --rotate --confirm-ephemeral [--threshold N] [--verifiers N]

  For actual verifier rotation, call updateVerifierConfig directly with a
  persistent on-disk keypair. See docs/DEVNET_ALPHA_RUNBOOK.md §5.
    `);
    process.exit(1);
  }

  if (!args.dryRun) {
    await requireConfirmation(
      "rotate the verifier set to EPHEMERAL keys (keys will be lost on script exit)"
    );
  }

  header(
    `Verifier Rotation (EPHEMERAL — DEMO ONLY)${
      args.dryRun ? " [DRY RUN]" : ""
    }`
  );
  if (!args.dryRun) {
    console.log(
      `  ${C.y}⚠  Keys generated here will be lost when this script exits.${C.r}\n`
    );
  }
  const before = await printConfig(program, configPda);

  const newVerifiers: Keypair[] = [];
  for (let i = 0; i < args.verifiers; i++)
    newVerifiers.push(Keypair.generate());

  step(args.dryRun ? "Preflight — what would change" : "Rotating");
  info("New threshold", `${args.threshold}`);
  info("New verifier count", `${newVerifiers.length}`);
  newVerifiers.forEach((v, i) => info(`  New [${i}]`, short(v.publicKey)));
  info("Paused", `${before.paused} (unchanged)`);

  if (args.dryRun) {
    step("Simulating instruction");
    try {
      await program.methods
        .updateVerifierConfig(
          args.threshold,
          newVerifiers.map((v: Keypair) => v.publicKey),
          before.paused
        )
        .accounts({ admin: payer.publicKey, config: configPda })
        .simulate();
      ok("Simulation passed");
    } catch (simErr: any) {
      const msg = String(simErr);
      if (msg.includes("is not a function")) {
        info("Simulation", "not performed (simulate() not supported)");
      } else {
        fail(`Simulation failed: ${decodeErr(simErr)}`);
        process.exit(1);
      }
    }
    ok("DRY RUN complete — no transaction sent");
    return;
  }

  try {
    await program.methods
      .updateVerifierConfig(
        args.threshold,
        newVerifiers.map((v: Keypair) => v.publicKey),
        before.paused
      )
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Rotation complete");
  } catch (err: any) {
    fail("Rotation failed");
    console.error(decodeErr(err));
    process.exit(1);
  }

  await printConfig(program, configPda);
}

async function cmdPause(
  program: any,
  payer: anchor.Wallet,
  configPda: PublicKey,
  pause: boolean,
  dryRun: boolean
) {
  const action = pause ? "Pause" : "Unpause";
  header(`Protocol ${action}${dryRun ? " [DRY RUN]" : ""}`);

  const cfg = await printConfig(program, configPda);

  if (cfg.paused === pause) {
    info("Status", `Already ${pause ? "paused" : "unpaused"} — no-op`);
    return;
  }

  const currentKeys = cfg.verifierPubkeys as PublicKey[];

  if (dryRun) {
    step("Preflight — what would change");
    info("paused", `${cfg.paused} → ${pause}`);
    info("threshold", `${cfg.threshold} (unchanged)`);
    info("verifiers", `${currentKeys.length} (unchanged)`);
    step("Simulating instruction");
    try {
      await program.methods
        .updateVerifierConfig(cfg.threshold, currentKeys, pause)
        .accounts({ admin: payer.publicKey, config: configPda })
        .simulate();
      ok("Simulation passed");
    } catch (simErr: any) {
      const msg = String(simErr);
      if (msg.includes("is not a function")) {
        info("Simulation", "not performed (simulate() not supported)");
      } else {
        fail(`Simulation failed: ${decodeErr(simErr)}`);
        process.exit(1);
      }
    }
    ok("DRY RUN complete — no transaction sent");
    return;
  }

  await requireConfirmation(
    `${action.toLowerCase()} the protocol (affects all in-flight withdrawals)`
  );

  step(`Setting paused=${pause}`);

  try {
    await program.methods
      .updateVerifierConfig(cfg.threshold, currentKeys, pause)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok(`${action} complete`);
  } catch (err: any) {
    fail(`${action} failed`);
    console.error(decodeErr(err));
    process.exit(1);
  }

  await printConfig(program, configPda);
}

async function cmdTestWithdraw(
  program: any,
  provider: anchor.AnchorProvider,
  payer: anchor.Wallet,
  poolPda: PublicKey,
  configPda: PublicKey,
  dryRun: boolean
) {
  header(`Test Withdraw${dryRun ? " [DRY RUN]" : ""}`);

  const cfg = await printConfig(program, configPda);

  if (dryRun) {
    step("Preflight — what this command would do");
    info("Step 1", "Temporarily rotate config to an ephemeral test key");
    info("Step 2", "Request airdrop for test relayer wallet (1 SOL)");
    info("Step 3", "Fund pool if below 0.5 SOL");
    info("Step 4", "Build and send a withdraw transaction (1 SOL)");
    info("Step 5", "Restore original config");
    info("chain_id", `${cfg.chainId.toNumber()}`);
    info("threshold", `${cfg.threshold}`);
    info("paused", cfg.paused ? `${C.rd}true${C.r}` : "false");
    warn("Multi-step flow — simulation not performed");
    ok("DRY RUN complete — no transaction sent");
    return;
  }

  const conn = provider.connection;
  const chainId = new BN(cfg.chainId.toNumber());

  await requireConfirmation(
    "temporarily rotate the verifier config to an ephemeral test key, execute a withdrawal, then restore"
  );

  const testVerifier = Keypair.generate();
  const relayer = Keypair.generate();
  const recipient = Keypair.generate();

  step("Setup");
  info("Relayer", short(relayer.publicKey));
  info("Recipient", short(recipient.publicKey));
  info("Test verifier", short(testVerifier.publicKey));
  await safeFund(conn, relayer.publicKey, 1 * LAMPORTS_PER_SOL, "Relayer");

  step("Temporary config for test");
  try {
    await program.methods
      .updateVerifierConfig(1, [testVerifier.publicKey], cfg.paused)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    info("Config", "Rotated to test verifier ✓");
  } catch (err: any) {
    fail(`Cannot rotate: ${decodeErr(err)}`);
    console.error(err);
    process.exit(1);
  }

  const verifierKeys = cfg.verifierPubkeys as PublicKey[];
  try {
    await ensurePoolFunded(
      provider,
      payer.publicKey,
      poolPda,
      LAMPORTS_PER_SOL / 2,
      1 * LAMPORTS_PER_SOL
    );

    const fee = new BN(await conn.getMinimumBalanceForRentExemption(9)).add(
      new BN(50_000)
    );

    const { tx } = await buildWithdrawTx(
      program,
      provider,
      payer,
      poolPda,
      configPda,
      relayer,
      recipient,
      testVerifier,
      chainId,
      fee,
      LAMPORTS_PER_SOL
    );

    step("Sending withdraw");
    try {
      const sig = await provider.sendAndConfirm(tx, [relayer]);
      ok(`Withdraw confirmed: ${sig}`);
      const post = await conn.getBalance(recipient.publicKey);
      info("Recipient received", sol(post));
    } catch (err: any) {
      fail("Withdraw failed");
      console.error(decodeErr(err));
      // Fall through to finally — restore runs regardless
    }
  } finally {
    step("Restoring original config");
    try {
      await program.methods
        .updateVerifierConfig(cfg.threshold, verifierKeys, cfg.paused)
        .accounts({ admin: payer.publicKey, config: configPda })
        .rpc();
      info("Config", "Restored ✓");
    } catch (restoreErr: any) {
      fail(
        "Config restore FAILED — protocol is now pointing at the ephemeral test key"
      );
      console.error("Restore error:", restoreErr);
      info("State", "The test verifier key no longer exists in memory");
      info("Effect", "All future withdrawals will fail with AttestationFailed");
      info("Recovery", "See docs/RECOVERY_PROCEDURES.md R4");
      info("Inspect", "npx ts-node scripts/private_alpha_admin.ts --print");
      info(
        "Doctor",
        "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com npx ts-node scripts/ops/devnet_doctor.ts"
      );
      process.exit(1);
    }
  }
}

async function cmdFullFlow(
  program: any,
  provider: anchor.AnchorProvider,
  payer: anchor.Wallet,
  poolPda: PublicKey,
  configPda: PublicKey,
  dryRun: boolean
) {
  header(`Full Admin Flow Demo${dryRun ? " [DRY RUN]" : ""}`);

  const cfg = await printConfig(program, configPda);

  if (dryRun) {
    step("Preflight — what this flow would do (8 steps)");
    info("Step 1", "Rotate config to testV1 (threshold=1)");
    info("Step 2", "Withdraw with testV1 (expect: success)");
    info("Step 3", "Pause protocol");
    info("Step 4", "Withdraw while paused (expect: fail)");
    info("Step 5", "Unpause protocol");
    info("Step 6", "Withdraw after unpause (expect: success)");
    info("Step 7", "Rotate to testV2; try testV1 (expect: fail)");
    info("Step 8", "Withdraw with testV2 (expect: success)");
    info("Restore", "Original config restored after all steps");
    info("threshold", `${cfg.threshold}`);
    info("paused", cfg.paused ? `${C.rd}true${C.r}` : "false");
    info("verifiers", `${(cfg.verifierPubkeys as PublicKey[]).length}`);
    warn("Multi-step flow — simulation not performed");
    ok("DRY RUN complete — no transaction sent");
    return;
  }

  // Capture the original config BEFORE any confirmation or mutation.
  // This snapshot is what the finally block will restore to, regardless
  // of which step succeeds or fails.
  const originalVerifiers = cfg.verifierPubkeys as PublicKey[];
  const originalThreshold = cfg.threshold as number;
  const originalPaused = cfg.paused as boolean;

  await requireConfirmation(
    "run full demo flow (rotate → pause → withdraw attempts → rotate again) — " +
      "mutates live config; original config will be restored at the end, " +
      "but a restore failure will exit non-zero and leave the protocol in a broken state"
  );

  const conn = provider.connection;
  // testV1 and testV2 are ephemeral keys used only for this demo run.
  // They exist only in memory and are discarded when the script exits.
  // The original verifier config is always restored in the finally block below.
  const testV1 = Keypair.generate();
  const testV2 = Keypair.generate();
  const relayer = Keypair.generate();
  const recipient = Keypair.generate();
  const chainId = new BN(1);

  step("Funding strategy");
  info("Mode", "Devnet-safe");
  info("Relayer funding", "1 SOL");
  info("Pool topup", "1 SOL (if needed)");
  info("Withdraw amount", "0.1 SOL per attempt");

  await safeFund(conn, relayer.publicKey, 1 * LAMPORTS_PER_SOL, "Relayer");
  await ensurePoolFunded(
    provider,
    payer.publicKey,
    poolPda,
    LAMPORTS_PER_SOL / 2,
    1 * LAMPORTS_PER_SOL
  );

  const fee = new BN(await conn.getMinimumBalanceForRentExemption(9)).add(
    new BN(50_000)
  );

  async function tryWithdraw(
    attestor: Keypair,
    label: string
  ): Promise<boolean> {
    const { tx } = await buildWithdrawTx(
      program,
      provider,
      payer,
      poolPda,
      configPda,
      relayer,
      recipient,
      attestor,
      chainId,
      fee,
      LAMPORTS_PER_SOL / 10
    );
    try {
      await provider.sendAndConfirm(tx, [relayer]);
      ok(`${label}: Withdraw succeeded`);
      return true;
    } catch (err: any) {
      info(`${label}`, `Withdraw failed — ${decodeErr(err)}`);
      return false;
    }
  }

  // All config mutations happen inside this try block.
  // The finally block guarantees the original config is restored regardless
  // of which step fails or which assertion throws.
  // process.exit() is intentionally avoided inside the try body so that finally
  // always runs. Assertion failures use throw instead.
  try {
    step("Step 1 — Rotate to testV1 (threshold=1)");
    await program.methods
      .updateVerifierConfig(1, [testV1.publicKey], false)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Rotated to testV1");

    step("Step 2 — Withdraw with testV1 (should succeed)");
    if (!(await tryWithdraw(testV1, "testV1"))) {
      fail("Step 2: expected withdraw to succeed with testV1");
      throw new Error("Step 2 assertion failed — restoring original config");
    }

    step("Step 3 — Pause protocol");
    await program.methods
      .updateVerifierConfig(1, [testV1.publicKey], true)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Protocol paused");

    step("Step 4 — Withdraw while paused (should fail)");
    if (await tryWithdraw(testV1, "paused")) {
      fail(
        "Step 4: expected withdraw to fail while paused — protocol invariant violated"
      );
      throw new Error("Step 4 assertion failed — restoring original config");
    }
    ok("Correctly rejected while paused");

    step("Step 5 — Unpause protocol");
    await program.methods
      .updateVerifierConfig(1, [testV1.publicKey], false)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Protocol unpaused");

    step("Step 6 — Withdraw after unpause (should succeed)");
    if (!(await tryWithdraw(testV1, "unpaused"))) {
      fail("Step 6: expected withdraw to succeed after unpause");
      throw new Error("Step 6 assertion failed — restoring original config");
    }

    step("Step 7 — Rotate to testV2, try testV1 (should fail)");
    await program.methods
      .updateVerifierConfig(1, [testV2.publicKey], false)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Rotated to testV2");

    if (await tryWithdraw(testV1, "old-signer")) {
      fail("Step 7: expected old signer to be rejected after rotation");
      throw new Error("Step 7 assertion failed — restoring original config");
    }
    ok("Old signer correctly rejected");

    step("Step 8 — Withdraw with testV2 (should succeed)");
    if (!(await tryWithdraw(testV2, "new-signer"))) {
      fail("Step 8: expected withdraw to succeed with testV2");
      throw new Error("Step 8 assertion failed — restoring original config");
    }

    header("Full Flow Complete");
    console.log(`
  ${C.g}1${C.r} Rotation          ✓
  ${C.g}2${C.r} Withdraw (v1)     ✓
  ${C.g}3${C.r} Pause             ✓
  ${C.g}4${C.r} Reject (paused)   ✓
  ${C.g}5${C.r} Unpause           ✓
  ${C.g}6${C.r} Withdraw (unpaus) ✓
  ${C.g}7${C.r} Reject (old key)  ✓
  ${C.g}8${C.r} Withdraw (v2)     ✓
  `);
  } finally {
    step("Restoring original config");
    try {
      await program.methods
        .updateVerifierConfig(
          originalThreshold,
          originalVerifiers,
          originalPaused
        )
        .accounts({ admin: payer.publicKey, config: configPda })
        .rpc();
      info("Config", "Restored ✓");
    } catch (restoreErr: any) {
      fail(
        "Config restore FAILED — protocol is now pointing at ephemeral demo keys"
      );
      console.error("Restore error:", restoreErr);
      info(
        "State",
        "The demo verifier keys (testV1/testV2) no longer exist in memory"
      );
      info("Effect", "All future withdrawals will fail with AttestationFailed");
      info("Recovery", "See docs/RECOVERY_PROCEDURES.md R1");
      info("Inspect", "npx ts-node scripts/private_alpha_admin.ts --print");
      info(
        "Doctor",
        "ANCHOR_PROVIDER_URL=https://api.devnet.solana.com npx ts-node scripts/ops/devnet_doctor.ts"
      );
      process.exit(1);
    }
  }
}

async function cmdAddRoot(
  program: any,
  payer: anchor.Wallet,
  configPda: PublicKey,
  rootHex: string,
  dryRun: boolean
) {
  let root: number[];
  try {
    root = parseRoot32(rootHex);
  } catch (e: any) {
    fail(e.message);
    process.exit(1);
  }

  header(`Add Merkle Root${dryRun ? " [DRY RUN]" : ""}`);
  info("Root", rootHex);
  const cfg = await printConfig(program, configPda);

  if (dryRun) {
    step("Preflight validation");
    const roots = cfg.allowedRoots as number[][];
    const rootHexNorm = Buffer.from(root).toString("hex");
    const alreadyPresent = roots.some(
      (r: number[]) => Buffer.from(r).toString("hex") === rootHexNorm
    );
    if (alreadyPresent) {
      warn(
        "Root already in registry — addAllowedRoot would fail with DuplicateMerkleRoot"
      );
    } else if (roots.length >= 10) {
      warn(
        `Registry at capacity (${roots.length}/10) — addAllowedRoot would fail with MerkleRootSetFull`
      );
    } else {
      info(
        "Status",
        `Root not present — would add (${roots.length}/10 → ${
          roots.length + 1
        }/10)`
      );
    }
    step("Simulating instruction");
    try {
      await program.methods
        .addAllowedRoot(root)
        .accounts({ admin: payer.publicKey, config: configPda })
        .simulate();
      ok("Simulation passed");
    } catch (simErr: any) {
      const msg = String(simErr);
      if (msg.includes("is not a function")) {
        info("Simulation", "not performed (simulate() not supported)");
      } else {
        fail(`Simulation failed: ${decodeErr(simErr)}`);
        process.exit(1);
      }
    }
    ok("DRY RUN complete — no transaction sent");
    return;
  }

  await requireConfirmation(
    `add Merkle root ${rootHex.slice(0, 16)}… to the allowed_roots registry`
  );

  step("Adding root");
  try {
    await program.methods
      .addAllowedRoot(root)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Root added");
  } catch (err: any) {
    fail("addAllowedRoot failed");
    console.error(decodeErr(err));
    process.exit(1);
  }

  await printConfig(program, configPda);
}

async function cmdRemoveRoot(
  program: any,
  payer: anchor.Wallet,
  configPda: PublicKey,
  rootHex: string,
  dryRun: boolean
) {
  let root: number[];
  try {
    root = parseRoot32(rootHex);
  } catch (e: any) {
    fail(e.message);
    process.exit(1);
  }

  header(`Remove Merkle Root${dryRun ? " [DRY RUN]" : ""}`);
  info("Root", rootHex);
  const cfg = await printConfig(program, configPda);

  if (dryRun) {
    step("Preflight validation");
    const roots = cfg.allowedRoots as number[][];
    const rootHexNorm = Buffer.from(root).toString("hex");
    const present = roots.some(
      (r: number[]) => Buffer.from(r).toString("hex") === rootHexNorm
    );
    if (!present) {
      warn(
        "Root not found in registry — removeAllowedRoot would fail with MerkleRootNotFound"
      );
    } else {
      info(
        "Status",
        `Root present — would remove (${roots.length}/10 → ${
          roots.length - 1
        }/10)`
      );
    }
    step("Simulating instruction");
    try {
      await program.methods
        .removeAllowedRoot(root)
        .accounts({ admin: payer.publicKey, config: configPda })
        .simulate();
      ok("Simulation passed");
    } catch (simErr: any) {
      const msg = String(simErr);
      if (msg.includes("is not a function")) {
        info("Simulation", "not performed (simulate() not supported)");
      } else {
        fail(`Simulation failed: ${decodeErr(simErr)}`);
        process.exit(1);
      }
    }
    ok("DRY RUN complete — no transaction sent");
    return;
  }

  await requireConfirmation(
    `remove Merkle root ${rootHex.slice(
      0,
      16
    )}… from the allowed_roots registry`
  );

  step("Removing root");
  try {
    await program.methods
      .removeAllowedRoot(root)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
    ok("Root removed");
  } catch (err: any) {
    fail("removeAllowedRoot failed");
    console.error(decodeErr(err));
    process.exit(1);
  }

  await printConfig(program, configPda);
}

// ═════════════════════════════════════════════════════════════════
// Main
// ═════════════════════════════════════════════════════════════════
async function main() {
  const args = parseArgs();
  DEBUG = args.debug;

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  if (provider.connection.rpcEndpoint.includes("mainnet")) {
    process.stderr.write(
      "[ERROR] ANCHOR_PROVIDER_URL appears to point to mainnet. " +
        "This script is for devnet only. Do not use with real funds.\n"
    );
    process.exit(1);
  }
  const program: any = anchor.workspace.ShieldedPoolAnchor;
  const payer = provider.wallet as anchor.Wallet;

  const [poolPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("pool_state")],
    program.programId
  );
  const [configPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("verifier_config")],
    program.programId
  );

  const hasCmd =
    args.print ||
    args.rotate ||
    args.pause ||
    args.unpause ||
    args.testWithdraw ||
    args.fullFlow ||
    args.addRoot !== null ||
    args.removeRoot !== null;

  if (!hasCmd) {
    header("Shielded Pool — Admin Operator");
    console.log(`
  Commands:
    ${C.c}--print${C.r}                   Show current config (verifiers, roots, pause state)
    ${C.c}--rotate${C.r}                  Rotate verifiers (DEMO ONLY — ephemeral keys)
                             Requires: --confirm-ephemeral --threshold N --verifiers N
    ${C.c}--pause${C.r}                   Pause protocol
    ${C.c}--unpause${C.r}                 Unpause protocol
    ${C.c}--add-root <hex32>${C.r}        Add a Merkle root to the allowed_roots registry
                             <hex32>: 64 hex chars (0x prefix optional)
                             ${C.y}Empty registry = open mode (any root accepted).${C.r}
                             ${C.y}Non-empty = all intents must use a listed root.${C.r}
    ${C.c}--remove-root <hex32>${C.r}     Remove a Merkle root from the registry
    ${C.c}--test-withdraw${C.r}           Withdraw smoke test with current config
                             ${C.y}⚠  Requires enough SOL in admin wallet to cover the restore transaction.${C.r}
    ${C.c}--full-flow${C.r}               Full demo: rotate → pause → fail → unpause → succeed
                             ${C.y}⚠  Mutates live config. Restores original config at end.${C.r}
                             ${C.y}   Restore failure exits non-zero and leaves config broken.${C.r}
                             ${C.y}⚠  Requires enough SOL in admin wallet to cover the restore transaction.${C.r}
    ${C.c}--debug${C.r}                   Verbose output
    ${C.c}--dry-run${C.r}                 Preflight only: show what would change, simulate if possible, send no transaction
                             Successful preflight exits 0; failed simulation/preflight exits non-zero.
    ${C.c}--preflight-only${C.r}          Alias for --dry-run

  For devnet, run directly with npx ts-node — anchor run targets the local Anchor provider context (localnet).

  Examples (devnet):
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --print
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --add-root abcd1234...
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --remove-root abcd1234...
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --rotate --threshold 2 --verifiers 3 --confirm-ephemeral
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --pause
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --unpause
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --full-flow --debug

  Dry-run examples (no transaction sent):
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --pause --dry-run
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --unpause --dry-run
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --rotate --dry-run
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --add-root 1111111111111111111111111111111111111111111111111111111111111111 --dry-run
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --test-withdraw --dry-run
    ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=keys/admin.json npx ts-node scripts/private_alpha_admin.ts --full-flow --dry-run

  ${C.d}Tip: run ANCHOR_PROVIDER_URL=https://api.devnet.solana.com npx ts-node scripts/ops/devnet_doctor.ts to inspect devnet state before mutating.${C.r}
    `);
    return;
  }

  // Show warning banner before any command (read-only --print is exempt).
  const isMutating =
    args.rotate ||
    args.pause ||
    args.unpause ||
    args.testWithdraw ||
    args.fullFlow ||
    args.addRoot !== null ||
    args.removeRoot !== null;
  if (isMutating) {
    if (args.dryRun) {
      printDryRunBanner();
    } else {
      printWarningBanner();
    }
  }

  // ── Operator context ──────────────────────────────────────────
  step("Operator context");
  info("Program", program.programId.toBase58());
  info("Admin wallet", short(payer.publicKey));
  info("Cluster", provider.connection.rpcEndpoint);
  if (args.dryRun) info("Mode", "DRY RUN — no transactions will be sent");

  // Fetch and display live protocol state so the operator can see
  // what they are about to modify before confirmation prompts appear.
  if (isMutating) {
    try {
      const cfg = await program.account.verifierConfig.fetch(configPda);
      info("Current threshold", `${cfg.threshold}`);
      info(
        "Paused",
        cfg.paused ? `${C.rd}true (protocol PAUSED)${C.r}` : "false"
      );
      info("Verifier count", `${(cfg.verifierPubkeys as PublicKey[]).length}`);
    } catch {
      warn("Config PDA not yet initialized — some commands may fail");
    }
  }

  if (args.print) await printConfig(program, configPda);
  if (args.rotate) await cmdRotate(program, payer, configPda, args);
  if (args.pause) await cmdPause(program, payer, configPda, true, args.dryRun);
  if (args.unpause)
    await cmdPause(program, payer, configPda, false, args.dryRun);
  if (args.addRoot !== null)
    await cmdAddRoot(program, payer, configPda, args.addRoot, args.dryRun);
  if (args.removeRoot !== null)
    await cmdRemoveRoot(
      program,
      payer,
      configPda,
      args.removeRoot,
      args.dryRun
    );
  if (args.testWithdraw)
    await cmdTestWithdraw(
      program,
      provider,
      payer,
      poolPda,
      configPda,
      args.dryRun
    );
  if (args.fullFlow)
    await cmdFullFlow(
      program,
      provider,
      payer,
      poolPda,
      configPda,
      args.dryRun
    );
}

main().catch((err) => {
  console.log(`\n\x1b[1m\x1b[31m✗ Unexpected error\x1b[0m`);
  console.error(err);
  process.exit(1);
});
