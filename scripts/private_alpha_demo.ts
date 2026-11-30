#!/usr/bin/env ts-node
/**
 * Shielded Pool — Private Alpha Operator Tool
 *
 * Usage:
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=~/.config/solana/id.json npx ts-node scripts/private_alpha_demo.ts --debug
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=~/.config/solana/id.json npx ts-node scripts/private_alpha_demo.ts --amount 2 --threshold 1 --debug
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=~/.config/solana/id.json npx ts-node scripts/private_alpha_demo.ts --threshold 2 --verifiers 3
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=~/.config/solana/id.json npx ts-node scripts/private_alpha_demo.ts --use-payer-as-relayer --debug
 *   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=~/.config/solana/relayer.json npx ts-node scripts/private_alpha_demo.ts --relayer-keypair ~/.config/solana/relayer.json
 *
 * Flags:
 *   --amount <n>              Withdrawal amount in SOL          (default: 1)
 *   --threshold <n>           Attestation threshold             (default: 1)
 *   --verifiers <n>           Number of verifier keypairs       (default: 1)
 *   --expiry-offset <n>       Slots until expiry                (default: 200)
 *   --policy-id <n>           Policy ID byte                    (default: 1)
 *   --nonce <n>               Intent nonce                      (default: 1)
 *   --debug                   Verbose hash / layout output
 *   --reuse-state             Skip init, reuse existing state
 *   --force-init              Re-init even if state exists (needs fresh validator)
 *   --use-payer-as-relayer    Use provider wallet as relayer (no airdrop needed)
 *   --verifier-keypair <path> Load verifier keypair from file (repeatable)
 *   --relayer-keypair <path>  Load relayer from keypair JSON file
 *   --skip-funding            Skip relayer airdrop entirely
 *   --dry-run                 Preflight only — validate config/balances/simulation, no tx sent
 *   --preflight-only          Alias for --dry-run
 *   --confirm-live-withdraw   Required to send a real withdraw on non-localnet clusters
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
import * as fs from "fs";
import {
  computeIntentHash,
  computeHandshakeHash,
  buildAttestationInstruction,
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

interface DemoArgs {
  amount: number;
  threshold: number;
  verifiers: number;
  expiryOffset: number;
  policyId: number;
  nonce: number;
  debug: boolean;
  reuseState: boolean;
  forceInit: boolean;
  usePayerAsRelayer: boolean;
  verifierKeypairPaths: string[];
  relayerKeypairPath: string | null;
  skipFunding: boolean;
  dryRun: boolean;
  confirmLiveWithdraw: boolean;
}

// ── CLI parser ───────────────────────────────────────────────────
function parseArgs(): DemoArgs {
  const argv = process.argv.slice(2);
  const get = (flag: string, def: string): string => {
    const i = argv.indexOf(flag);
    return i >= 0 && i + 1 < argv.length ? argv[i + 1] : def;
  };
  const has = (flag: string) => argv.includes(flag);
  const rkp = get("--relayer-keypair", "");
  return {
    amount: parseFloat(get("--amount", "1")),
    threshold: parseInt(get("--threshold", "1"), 10),
    verifiers: parseInt(get("--verifiers", "1"), 10),
    expiryOffset: parseInt(get("--expiry-offset", "200"), 10),
    policyId: parseInt(get("--policy-id", "1"), 10),
    nonce: parseInt(get("--nonce", "1"), 10),
    debug: has("--debug"),
    reuseState: has("--reuse-state"),
    forceInit: has("--force-init"),
    usePayerAsRelayer: has("--use-payer-as-relayer"),
    verifierKeypairPaths: argv
      .map((a, i) => (a === "--verifier-keypair" ? argv[i + 1] ?? null : null))
      .filter((x): x is string => x !== null),
    relayerKeypairPath: rkp.length > 0 ? rkp : null,
    skipFunding: has("--skip-funding"),
    dryRun: has("--dry-run") || has("--preflight-only"),
    confirmLiveWithdraw: has("--confirm-live-withdraw"),
  };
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
const dbg = (k: string, v: string) => {
  if (DEBUG) console.log(`  ${C.m}[dbg] ${k.padEnd(20)}${C.r}${v}`);
};
const short = (k: PublicKey) => {
  const s = k.toBase58();
  return `${s.slice(0, 6)}…${s.slice(-4)}`;
};
const sol = (l: number) => `${(l / LAMPORTS_PER_SOL).toFixed(4)} SOL`;

// ── Live withdraw guard ──────────────────────────────────────────
function isLocalnetEndpoint(endpoint: string): boolean {
  return (
    endpoint.includes("localhost") ||
    endpoint.includes("127.0.0.1") ||
    endpoint.includes("0.0.0.0")
  );
}

function requireLiveWithdrawConfirmation(
  args: DemoArgs,
  endpoint: string
): void {
  if (args.dryRun) {
    if (args.confirmLiveWithdraw)
      info("Note", "--confirm-live-withdraw is ignored in dry-run");
    return;
  }
  if (isLocalnetEndpoint(endpoint)) return;
  if (args.confirmLiveWithdraw) return;
  fail(
    "Live devnet withdraw requires --confirm-live-withdraw. Run with --dry-run first."
  );
  process.exit(1);
}

// ── Relayer resolution ───────────────────────────────────────────
function loadKeypairFromFile(p: string): Keypair {
  const arr = JSON.parse(fs.readFileSync(p, "utf-8")) as number[];
  return Keypair.fromSecretKey(Uint8Array.from(arr));
}

function getRelayer(
  args: DemoArgs,
  payer: anchor.Wallet
): { relayer: Keypair; relayerIsPayer: boolean } {
  if (args.usePayerAsRelayer) {
    return { relayer: (payer as any).payer as Keypair, relayerIsPayer: true };
  }
  if (args.relayerKeypairPath) {
    return {
      relayer: loadKeypairFromFile(args.relayerKeypairPath),
      relayerIsPayer: false,
    };
  }
  return { relayer: Keypair.generate(), relayerIsPayer: false };
}

async function ensureRelayerBalance(
  conn: anchor.web3.Connection,
  pk: PublicKey,
  need: number,
  args: DemoArgs
): Promise<void> {
  const bal = await conn.getBalance(pk);
  info("Current balance", sol(bal));

  if (bal >= need) {
    info("Status", "Sufficient ✓");
    return;
  }

  if (args.skipFunding) {
    fail(
      `Relayer balance ${sol(bal)} < required ${sol(
        need
      )} — --skip-funding is set`
    );
    info("Fix", `Send SOL to ${pk.toBase58()} or remove --skip-funding`);
    process.exit(1);
  }

  info("Status", "Requesting airdrop…");
  try {
    const sig = await conn.requestAirdrop(pk, need - bal);
    const bh = await conn.getLatestBlockhash();
    await conn.confirmTransaction({ signature: sig, ...bh }, "confirmed");
    info("Status", `Airdrop confirmed ✓ (${sol(need - bal)})`);
  } catch (err: any) {
    const msg = String(err);
    if (
      msg.includes("429") ||
      msg.includes("Too Many Requests") ||
      msg.includes("airdrop")
    ) {
      fail("Airdrop rate-limited (429)");
      info(
        "Fix",
        "Use --use-payer-as-relayer or --skip-funding with a pre-funded relayer"
      );
      info(
        "Alt",
        `Or manually: solana transfer ${pk.toBase58()} ${
          (need - bal) / LAMPORTS_PER_SOL
        } --url devnet`
      );
      process.exit(1);
    }
    throw err;
  }
}

const KNOWN_ERRORS: Record<string, string> = {
  InvalidChainId: "intent.chain_id ≠ config.chain_id",
  AttestationFailed: "Threshold not met — check verifier keys & count",
  NullifierAlreadyUsed: "Nullifier consumed — use a fresh one",
  SettlementExpired: "expiry_slot has passed",
  Unauthorized: "Relayer account ≠ intent.relayer",
  BindingMismatch: "Recipient account ≠ intent.recipient",
  InsufficientPoolBalance: "Pool lacks SOL for this withdrawal",
  FeeTooLow: "Fee < nullifier marker rent cost",
  Paused: "Protocol paused by admin",
  InvalidAmount: "Amount must be > 0",
  InvalidFee: "Fee > amount",
};

function decodeTxError(err: any): string {
  const s = String(err);
  for (const [k, v] of Object.entries(KNOWN_ERRORS)) {
    if (s.includes(k)) return `${C.rd}${k}${C.r}: ${v}`;
  }
  if (s.includes("ECONNREFUSED") || s.includes("fetch failed"))
    return `${C.rd}ConnectionError${C.r}: Cannot reach validator — is it running?`;
  return s.slice(0, 300);
}

// ── State management ────────────────────────────────────────────
async function loadOrInitState(
  program: any,
  provider: anchor.AnchorProvider,
  poolPda: PublicKey,
  configPda: PublicKey,
  verifiers: Keypair[],
  args: DemoArgs,
  chainId: BN
) {
  const conn = provider.connection;
  const payer = (provider.wallet as anchor.Wallet).publicKey;

  step("Pool state");
  const poolInfo = await conn.getAccountInfo(poolPda);
  if (!poolInfo) {
    if (args.reuseState) {
      fail("Pool not found — cannot --reuse-state");
      process.exit(1);
    }
    if (args.dryRun) {
      fail(
        "Pool not found — initialization would be required (re-run without --dry-run)"
      );
      process.exit(1);
    }
    info("Status", "Initializing…");
    await program.methods
      .initializePool()
      .accounts({
        authority: payer,
        poolState: poolPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();
    info("Status", "Created ✓");
  } else {
    info("Status", "Exists ✓");
  }

  step("Verifier config");
  const cfgInfo = await conn.getAccountInfo(configPda);
  if (!cfgInfo) {
    if (args.reuseState) {
      fail("Config not found — cannot --reuse-state");
      process.exit(1);
    }
    if (args.dryRun) {
      fail(
        "Config not found — initialization would be required (re-run without --dry-run)"
      );
      process.exit(1);
    }
    info("Status", "Initializing…");
    await program.methods
      .initializeConfig(
        verifiers[0].publicKey,
        verifiers.map((v) => v.publicKey),
        args.threshold,
        chainId
      )
      .accounts({
        admin: payer,
        config: configPda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();
    info("Status", "Created ✓");
  } else if (args.forceInit) {
    if (args.dryRun) {
      info(
        "Status",
        "Dry run — would force-init (skipped); continuing with existing state"
      );
    } else {
      fail(
        "Config already exists — cannot re-init (PDA uses `init` constraint)"
      );
      info(
        "Fix",
        "solana-test-validator --reset && anchor deploy && anchor run demo"
      );
      process.exit(1);
    }
  } else {
    info("Status", "Exists — validating…");
  }
}

async function validateConfig(
  program: any,
  configPda: PublicKey,
  verifiers: Keypair[],
  args: DemoArgs,
  chainId: BN
) {
  step("Config guard");
  const cfg = await program.account.verifierConfig.fetch(configPda);
  const errs: string[] = [];

  if (cfg.threshold !== args.threshold)
    errs.push(`threshold=${cfg.threshold}, want ${args.threshold}`);
  if (cfg.paused !== false) errs.push(`paused=true`);
  if (cfg.chainId.toNumber() !== chainId.toNumber())
    errs.push(`chain_id=${cfg.chainId.toNumber()}, want ${chainId.toNumber()}`);

  const onChain = (cfg.verifierPubkeys as PublicKey[]).map((k: PublicKey) =>
    k.toBase58()
  );
  const missing = verifiers.filter(
    (v) => !onChain.includes(v.publicKey.toBase58())
  );
  if (missing.length > 0)
    errs.push(
      `verifierPubkeys missing ${missing.length} key(s) — stale config`
    );

  if (errs.length > 0) {
    fail("Config mismatch");
    errs.forEach((e) => info("  ✗", e));
    info(
      "Fix",
      "solana-test-validator --reset && anchor deploy && anchor run demo"
    );
    process.exit(1);
  }

  info("threshold", `${cfg.threshold}`);
  info("chain_id", `${cfg.chainId.toNumber()}`);
  info("paused", `${cfg.paused}`);
  info("verifiers", `${onChain.length} key(s) ✓`);
  ok("Config valid");
}

function buildIntent(
  recipient: PublicKey,
  relayer: PublicKey,
  amountLamports: number,
  fee: BN,
  chainId: BN,
  args: DemoArgs
): WithdrawIntent {
  return {
    commitment: randomBytes32(),
    nullifier: randomBytes32(),
    recipient,
    amount: new BN(amountLamports),
    fee,
    relayer,
    chain_id: chainId,
    nonce: new BN(args.nonce),
    audit_hash: randomBytes32(),
    policy_id: args.policyId,
    merkle_root: randomBytes32(),
  };
}

async function printBalances(
  conn: anchor.web3.Connection,
  label: string,
  pool: PublicKey,
  recip: PublicKey,
  relay: PublicKey,
  prev?: { pool: number; recip: number; relay: number }
) {
  step(`${label} balances`);
  const p = await conn.getBalance(pool);
  const r = await conn.getBalance(recip);
  const l = await conn.getBalance(relay);
  const delta = (cur: number, pre?: number) =>
    pre !== undefined
      ? `  (Δ ${cur - pre >= 0 ? "+" : ""}${sol(cur - pre)})`
      : "";
  info("Pool", sol(p) + delta(p, prev?.pool));
  info("Recipient", sol(r) + delta(r, prev?.recip));
  info("Relayer", sol(l) + delta(l, prev?.relay));
  return { pool: p, recip: r, relay: l };
}

// ── Main ─────────────────────────────────────────────────────────
async function main() {
  const args = parseArgs();
  DEBUG = args.debug;

  header("Shielded Pool — Private Alpha Operator");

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
  const conn = provider.connection;
  const chainId = new BN(1);

  step("Configuration");
  info("Program", program.programId.toBase58());
  info("Payer", short(payer.publicKey));
  info("Cluster", conn.rpcEndpoint);
  info("Amount", `${args.amount} SOL`);
  info("Threshold", `${args.threshold}`);
  info(
    "Verifiers",
    `${
      args.verifierKeypairPaths.length > 0
        ? args.verifierKeypairPaths.length
        : args.verifiers
    }`
  );
  info("Expiry offset", `${args.expiryOffset} slots`);
  info("Policy ID", `${args.policyId}`);
  info("Nonce", `${args.nonce}`);
  info("Dry run", args.dryRun ? "ON" : "OFF");
  if (args.confirmLiveWithdraw && !args.dryRun)
    info("Live withdraw", "CONFIRMED");
  if (args.debug) info("Debug", "ON");
  if (args.reuseState) info("Mode", "reuse-state");
  if (args.forceInit) info("Mode", "force-init");
  if (args.usePayerAsRelayer)
    info("Relayer mode", "payer-as-relayer (no airdrop)");
  else if (args.relayerKeypairPath)
    info("Relayer mode", `keypair: ${args.relayerKeypairPath}`);
  else info("Relayer mode", "ephemeral (will airdrop)");
  if (args.skipFunding) info("Funding", "SKIPPED");

  const [poolPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("pool_state")],
    program.programId
  );
  const [configPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("verifier_config")],
    program.programId
  );

  const { relayer, relayerIsPayer } = getRelayer(args, payer);
  const recipient = Keypair.generate();
  const verifiers: Keypair[] = [];
  if (args.verifierKeypairPaths.length > 0) {
    args.verifierKeypairPaths.forEach((p) =>
      verifiers.push(loadKeypairFromFile(p))
    );
  } else {
    for (let i = 0; i < args.verifiers; i++) verifiers.push(Keypair.generate());
  }

  step("Accounts");
  info("Pool PDA", short(poolPda));
  info("Config PDA", short(configPda));
  info(
    "Relayer",
    short(relayer.publicKey) + (relayerIsPayer ? " (= payer)" : "")
  );
  info("Recipient", short(recipient.publicKey));
  verifiers.forEach((v, i) => info(`Verifier [${i}]`, short(v.publicKey)));

  requireLiveWithdrawConfirmation(args, conn.rpcEndpoint);

  step("Relayer funding");
  if (relayerIsPayer) {
    info("Status", "Skipped — relayer is payer wallet");
    info("Balance", sol(await conn.getBalance(relayer.publicKey)));
  } else if (args.dryRun) {
    const relBal = await conn.getBalance(relayer.publicKey);
    info("Balance", sol(relBal));
    info("Status", "Dry run — airdrop skipped");
  } else {
    await ensureRelayerBalance(
      conn,
      relayer.publicKey,
      5 * LAMPORTS_PER_SOL,
      args
    );
  }

  await loadOrInitState(
    program,
    provider,
    poolPda,
    configPda,
    verifiers,
    args,
    chainId
  );
  await validateConfig(program, configPda, verifiers, args, chainId);

  const amtLam = args.amount * LAMPORTS_PER_SOL;
  step("Funding pool");
  const poolBal = await conn.getBalance(poolPda);
  if (args.dryRun) {
    info("Pool balance", sol(poolBal));
    if (poolBal < amtLam) {
      fail(
        `Pool balance insufficient — needs ${sol(
          amtLam - poolBal
        )} more; dry run will not fund`
      );
      process.exit(1);
    }
    info("Status", "Sufficient ✓");
  } else {
    if (poolBal < amtLam) {
      const need = amtLam + LAMPORTS_PER_SOL - poolBal;
      await provider.sendAndConfirm(
        new Transaction().add(
          SystemProgram.transfer({
            fromPubkey: payer.publicKey,
            toPubkey: poolPda,
            lamports: need,
          })
        ),
        []
      );
    }
    info("Pool balance", sol(await conn.getBalance(poolPda)));
  }

  step("Building intent");
  const fee = new BN(await conn.getMinimumBalanceForRentExemption(9)).add(
    new BN(50_000)
  );
  const intent = buildIntent(
    recipient.publicKey,
    relayer.publicKey,
    amtLam,
    fee,
    chainId,
    args
  );
  info("Amount", sol(amtLam));
  info("Fee", `${fee.toNumber()} lamports`);
  info("Recipient", short(intent.recipient));
  info("Relayer", short(intent.relayer));

  step("Computing hashes");
  const slot = await conn.getSlot("confirmed");
  const expirySlot = new BN(slot + args.expiryOffset);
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
  info("Current slot", `${slot}`);
  info("Expiry slot", `${expirySlot.toNumber()}`);
  info("Intent hash", ih.toString("hex").slice(0, 16) + "…");
  info("Handshake hash", hh.toString("hex").slice(0, 16) + "…");
  dbg("Intent hash (full)", ih.toString("hex"));
  dbg("Handshake hash (full)", hh.toString("hex"));
  dbg(
    "Nullifier",
    Buffer.from(intent.nullifier).toString("hex").slice(0, 16) + "…"
  );

  step("Building attestation");
  const attestors = verifiers.slice(0, args.threshold);
  const ed25519Ix = buildAttestationInstruction(attestors, hh);
  info(
    "Mode",
    attestors.length === 1
      ? "Single-signer"
      : `Multi-signer (${attestors.length} sigs)`
  );
  attestors.forEach((v, i) => info(`Attestor [${i}]`, short(v.publicKey)));
  dbg("Ed25519 data len", `${ed25519Ix.data.length} bytes`);

  step("Building withdraw IX");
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
  info("Nullifier PDA", short(nullPda));
  dbg("Withdraw IX len", `${withdrawIx.data.length} bytes`);

  const pre = await printBalances(
    conn,
    "Pre-flight",
    poolPda,
    recipient.publicKey,
    relayer.publicKey
  );

  const tx = new Transaction().add(ed25519Ix, withdrawIx);
  tx.feePayer = payer.publicKey;
  const bh = await conn.getLatestBlockhash();
  tx.recentBlockhash = bh.blockhash;

  const extraSigners = relayerIsPayer ? [] : [relayer];

  if (args.dryRun) {
    step("Dry run");
    info("Status", "No transaction will be sent");
    try {
      // simulateTransaction with no signers sends sigVerify=false — program logic
      // is fully exercised; transaction-level signature check is skipped.
      const sim = await conn.simulateTransaction(tx);
      if (sim.value.err) {
        fail("Simulation failed");
        info("Error", JSON.stringify(sim.value.err));
        if (sim.value.logs) {
          sim.value.logs.forEach((l) => console.log(`  ${C.d}${l}${C.r}`));
        }
        process.exit(1);
      }
      ok("Simulation passed ✓");
      if (DEBUG && sim.value.logs) {
        sim.value.logs.forEach((l) => dbg("sim", l));
      }
    } catch (err: any) {
      fail("Simulation error");
      console.log(`\n  ${decodeTxError(err)}`);
      if (DEBUG) console.log(`\n${C.d}${String(err).slice(0, 500)}${C.r}`);
      process.exit(1);
    }
    console.log(`\n${C.b}${C.y}DRY RUN: no transaction sent${C.r}`);
    return;
  }

  step("Sending transaction");
  try {
    const sig = await provider.sendAndConfirm(tx, extraSigners);
    ok(`Confirmed: ${sig}`);
  } catch (err: any) {
    fail("Transaction failed");
    console.log(`\n  ${decodeTxError(err)}`);
    if (DEBUG) console.log(`\n${C.d}${String(err).slice(0, 500)}${C.r}`);
    process.exit(1);
  }

  const post = await printBalances(
    conn,
    "Post-flight",
    poolPda,
    recipient.publicKey,
    relayer.publicKey,
    pre
  );

  step("Nullifier check");
  const marker = await program.account.nullifierMarker.fetch(nullPda);
  info("Used", `${marker.used}`);
  marker.used
    ? ok("Nullifier consumed — replay-proof ✓")
    : fail("Nullifier NOT set");

  header("Result");
  console.log(`
  ${C.g}Pool${C.r}       → withdrew ${sol(amtLam)}
  ${C.g}Recipient${C.r}  → received ${sol(post.recip - pre.recip)}
  ${C.g}Relayer${C.r}    → earned ${sol(post.relay - pre.relay)} fee
  ${C.g}Nullifier${C.r}  → consumed (replay-proof)
  ${C.g}Attestors${C.r}  → ${attestors.length}/${
    verifiers.length
  } signed (threshold=${args.threshold})
  `);
}

main().catch((err) => {
  console.log(`\n\x1b[1m\x1b[31m✗ Unexpected error\x1b[0m`);
  console.error(err);
  process.exit(1);
});
