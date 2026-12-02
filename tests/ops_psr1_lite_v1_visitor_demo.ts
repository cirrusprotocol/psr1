// Visitor demo CLI — offline cases for scripts/ops/psr1_lite_v1_visitor_demo.ts.
//
// No network, no proving, no transaction leaves the process. Funding runs against an in-memory RPC
// double; recovery acquisition runs through the unchanged B15 tool and submission module over a
// fake JSON-RPC fetch; locks are real flock(2) locks (util-linux flock(1) is required, as for the
// CLI). The genuine-proof path (artifacts, release, D1, the two recoveries, S2, the replay refusal)
// is exercised only by the local-validator rehearsal, never here.

import { expect } from "chai";
import * as childProcess from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as crypto from "crypto";
import bs58 from "bs58";
import {
  Connection,
  Keypair,
  PublicKey,
  VersionedTransaction,
} from "@solana/web3.js";

import {
  PSR1_VISITOR_AMOUNTS,
  PSR1_VISITOR_DEVNET,
  PSR1_VISITOR_FUNDING,
  PSR1_VISITOR_RELEASE_ASSETS,
  PSR1_VISITOR_RELEASE_BYTES,
  Psr1VisitorRefusal,
  psr1VisitorAcceptedRecovery,
  psr1VisitorAcquireLock,
  psr1VisitorAcquisitionFetch,
  psr1VisitorAssertOutsideRepo,
  psr1VisitorAssertStateRetained,
  psr1VisitorAssetTable,
  psr1VisitorCheckArtifacts,
  psr1VisitorDefaultExpectation,
  psr1VisitorDemoLockPath,
  psr1VisitorDeposit,
  psr1VisitorExtractRelease,
  psr1VisitorFund,
  psr1VisitorFundReconcile,
  psr1VisitorGuidance,
  psr1VisitorInit,
  psr1VisitorInstallArtifacts,
  psr1VisitorMain,
  psr1VisitorNextRecoveryLabel,
  psr1VisitorPaths,
  psr1VisitorPhaseOf,
  psr1VisitorReadProgress,
  psr1VisitorRecover,
  psr1VisitorRelease,
  psr1VisitorReplayCheck,
  psr1VisitorSpend,
  psr1VisitorStoreDir,
  psr1VisitorUnlock,
  psr1VisitorWriteAtomicJson,
} from "../scripts/ops/psr1_lite_v1_visitor_demo";
import type {
  Psr1VisitorFundRpc,
  Psr1VisitorProgress,
} from "../scripts/ops/psr1_lite_v1_visitor_demo";
import {
  PSR1_B15_PUBLIC_GENESIS,
  PSR1_B15_SELECTED,
  psr1B15ParseRecord,
  psr1B15TranscriptFetch,
} from "../scripts/ops/psr1_lite_v1_devnet_transfer";
import { psr1V1FetchProgramHistory } from "../scripts/ops/psr1_lite_v1_submission";
import {
  PSR1_LITE_V1_MANIFEST_PATH,
  inspectPsr1ProvingKey,
  loadPsr1ArtifactManifest,
} from "../lib/psr1/artifact_manifest";

const REPO_ROOT = path.resolve(__dirname, "..");
const LOCAL_GENESIS = "Fake1111111111111111111111111111111111111111";
const LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
const sha = (b: Uint8Array | string) =>
  crypto.createHash("sha256").update(b).digest("hex");

function scratch(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `psr1-visitor-${label}-`));
}

async function refusal(
  p: Promise<unknown> | (() => unknown)
): Promise<Psr1VisitorRefusal | Error> {
  try {
    if (typeof p === "function") await p();
    else await p;
  } catch (e: unknown) {
    return e as Error;
  }
  throw new Error("expected a refusal");
}
const causeOf = (e: unknown) => (e as { cause?: string }).cause;

async function localDemo(label: string) {
  const base = scratch(label);
  const dir = path.join(base, "demo");
  const demo = await psr1VisitorInit({
    dir,
    cluster: "local",
    rpcUrl: "http://127.0.0.1:8899",
    chainId: "1",
    alt: PSR1_VISITOR_DEVNET.alt,
    readGenesis: async () => LOCAL_GENESIS,
  });
  return { base, dir, demo };
}

/** A synthetic B15 role state with one attempt (only the fields the wrapper reads). */
function writeRoleState(
  stateDir: string,
  a: {
    id: string;
    purpose: string;
    coreDigest: string;
    envelopes: number;
    transmissions: number;
    resolution: null | { status: string; signature: string | null };
  }
) {
  const envelopes = Array.from({ length: a.envelopes }, (_, i) => ({
    index: i,
    transmissions: Array.from(
      { length: i === 0 ? a.transmissions : 0 },
      () => ({ at: "t", result: "sig" })
    ),
  }));
  fs.writeFileSync(
    path.join(stateDir, "state.json"),
    JSON.stringify({
      schema: "psr1-b15-dep-pub-state/3",
      attempts: [
        {
          id: a.id,
          purpose: a.purpose,
          kind: "TRANSITION",
          coreDigest: a.coreDigest,
          envelopes,
          resolution:
            a.resolution === null
              ? null
              : { ...a.resolution, slot: "1", at: "t" },
        },
      ],
    })
  );
}

// ─────────────────────────────────────────────────────────────────────────────

describe("visitor demo — init, record and custody layout", function () {
  this.timeout(60000);

  it("a local demo directory: private modes, B15-admitted record, progress, stable lock file", async () => {
    const { dir, demo } = await localDemo("init");
    const P = psr1VisitorPaths(dir);
    for (const d of [
      P.dir,
      P.keys,
      P.keysFunder,
      P.keysSender,
      P.keysRecipient,
      P.state,
      P.stateSender,
      P.stateRecipient,
      P.stateFunder,
      P.evidence,
    ])
      expect(fs.statSync(d).mode & 0o777, d).to.equal(0o700);
    const keyFiles = [
      path.join(P.keysFunder, "funder.json"),
      path.join(P.keysSender, "sender.json"),
      path.join(P.keysSender, "payer.json"),
      path.join(P.keysRecipient, "payer.json"),
      path.join(P.keysRecipient, "settle.json"),
      path.join(P.keysRecipient, "psr_secret.json"),
    ];
    for (const f of keyFiles)
      expect(fs.statSync(f).mode & 0o777, f).to.equal(0o600);
    const record = psr1B15ParseRecord(fs.readFileSync(P.record, "utf8"));
    expect(record.programId).to.equal(PSR1_B15_SELECTED.programId);
    expect(record.operator).to.equal(PSR1_B15_SELECTED.operator);
    expect(record.releaseArtifactPath).to.equal(P.release);
    expect(record.chainId).to.equal("1");
    expect(psr1VisitorReadProgress(dir)).to.deep.equal({
      schema: "psr1-visitor-progress/1",
      d1: null,
      s2: null,
      fund: null,
      recoveries: [],
    });
    expect(fs.statSync(psr1VisitorDemoLockPath(dir)).isFile()).to.equal(true);
    const accts = Object.values(demo.accounts);
    expect(new Set(accts).size).to.equal(5);
    expect(accts).to.not.include(PSR1_B15_SELECTED.operator);
    const sk = JSON.parse(
      fs.readFileSync(path.join(P.keysRecipient, "psr_secret.json"), "utf8")
    ).sk as string;
    const publicDocs = [P.demo, P.record, P.progress]
      .map((f) => fs.readFileSync(f, "utf8"))
      .join("\n");
    expect(publicDocs.includes(sk)).to.equal(false);
    for (const f of keyFiles.slice(0, 5)) {
      const raw = fs.readFileSync(f, "utf8");
      expect(publicDocs.includes(raw.slice(1, 40))).to.equal(false);
      const kp = Keypair.fromSecretKey(Uint8Array.from(JSON.parse(raw)));
      expect(accts).to.include(kp.publicKey.toBase58());
    }
  });

  it("devnet init pins genesis, chain id, ALT and default RPC, reads no network, prints no secret", async () => {
    const dir = path.join(scratch("devnet"), "demo");
    const r = await psr1VisitorMain([
      "init",
      "--dir",
      dir,
      "--cluster",
      "devnet",
    ]);
    expect(r.exitCode).to.equal(0);
    const demo = JSON.parse(
      fs.readFileSync(path.join(dir, "demo.json"), "utf8")
    );
    expect(demo.expectedGenesisHash).to.equal(PSR1_B15_PUBLIC_GENESIS.devnet);
    expect(demo.chainId).to.equal(PSR1_B15_SELECTED.chainId);
    expect(demo.alt).to.equal(PSR1_VISITOR_DEVNET.alt);
    expect(demo.rpcUrl).to.equal(PSR1_VISITOR_DEVNET.rpcUrl);
    const printed = JSON.stringify(r.out);
    const sk = JSON.parse(
      fs.readFileSync(path.join(dir, "keys/recipient/psr_secret.json"), "utf8")
    ).sk as string;
    expect(printed.includes(sk)).to.equal(false);
    expect((r.out as any).fundAtLeastLamports).to.equal("50000000");
  });

  it("refuses a non-empty directory, a directory in the checkout, and pinned-field overrides", async () => {
    const { dir } = await localDemo("reinit");
    let e = await refusal(
      psr1VisitorInit({
        dir,
        cluster: "local",
        rpcUrl: "http://127.0.0.1:8899",
        chainId: "1",
        alt: PSR1_VISITOR_DEVNET.alt,
        readGenesis: async () => LOCAL_GENESIS,
      })
    );
    expect(causeOf(e)).to.equal("DEMO_DIR");
    e = await refusal(() =>
      psr1VisitorAssertOutsideRepo(path.join(REPO_ROOT, "demo-dir"))
    );
    expect(causeOf(e)).to.equal("DEMO_DIR_IN_REPOSITORY");
    psr1VisitorAssertOutsideRepo(
      path.join(path.dirname(REPO_ROOT), "elsewhere")
    );
    const fresh = path.join(scratch("pinned"), "demo");
    e = await refusal(
      psr1VisitorInit({
        dir: fresh,
        cluster: "devnet",
        rpcUrl: null,
        chainId: "7",
        alt: null,
      })
    );
    expect(causeOf(e)).to.equal("USAGE");
    expect(fs.existsSync(fresh)).to.equal(false);
  });

  it("a local rehearsal is refused on a public genesis, a non-loopback RPC or the devnet chain id", async () => {
    for (const o of [
      {
        rpcUrl: "http://127.0.0.1:8899",
        chainId: "1",
        genesis: PSR1_B15_PUBLIC_GENESIS.devnet,
      },
      { rpcUrl: "http://10.0.0.5:8899", chainId: "1", genesis: LOCAL_GENESIS },
      {
        rpcUrl: "http://127.0.0.1:8899",
        chainId: PSR1_B15_SELECTED.chainId,
        genesis: LOCAL_GENESIS,
      },
    ]) {
      const e = await refusal(
        psr1VisitorInit({
          dir: path.join(scratch("g1"), "demo"),
          cluster: "local",
          rpcUrl: o.rpcUrl,
          chainId: o.chainId,
          alt: PSR1_VISITOR_DEVNET.alt,
          readGenesis: async () => o.genesis,
        })
      );
      expect(causeOf(e), JSON.stringify(o)).to.equal("LOCAL_REHEARSAL");
    }
  });

  it("every atomic state write fsyncs the parent directory after its rename (finding 1)", () => {
    const d = scratch("fsync");
    const target = path.join(d, "fund.json");
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const realFs = require("fs");
    const events: string[] = [];
    const origRename = realFs.renameSync;
    const origFsync = realFs.fsyncSync;
    realFs.renameSync = (a: string, b: string) => {
      events.push(`rename:${path.basename(b)}`);
      return origRename(a, b);
    };
    realFs.fsyncSync = (fd: number) => {
      events.push(fs.fstatSync(fd).isDirectory() ? "fsync:dir" : "fsync:file");
      return origFsync(fd);
    };
    try {
      psr1VisitorWriteAtomicJson(target, { a: 1 }, 0o600);
    } finally {
      realFs.renameSync = origRename;
      realFs.fsyncSync = origFsync;
    }
    expect(events).to.deep.equal([
      "fsync:file",
      "rename:fund.json",
      "fsync:dir",
    ]);
    expect(JSON.parse(fs.readFileSync(target, "utf8"))).to.deep.equal({ a: 1 });
  });
});

describe("visitor demo — release bytes", () => {
  const header = (state: number) => {
    const h = Buffer.alloc(45);
    h.writeUInt32LE(state, 0);
    h[12] = 1;
    return h;
  };
  it("refuses a non-ProgramData account, a short one, a non-zero tail and a foreign payload", async () => {
    const body = Buffer.alloc(PSR1_VISITOR_RELEASE_BYTES, 7);
    for (const [d, why] of [
      [Buffer.concat([header(2), body]), "state"],
      [Buffer.concat([header(3), body.subarray(1)]), "short"],
      [Buffer.concat([header(3), body, Buffer.from([0, 0, 1])]), "tail"],
      [Buffer.concat([header(3), body, Buffer.alloc(16)]), "sha"],
    ] as const) {
      const e = await refusal(() => psr1VisitorExtractRelease(d));
      expect(causeOf(e), why).to.equal("RELEASE_MISMATCH");
    }
    const e = await refusal(() =>
      psr1VisitorExtractRelease(Buffer.concat([header(3), body]))
    );
    expect(e.message).to.include(sha(body));
  });
});

describe("visitor demo — proving artifacts", () => {
  const manifest = loadPsr1ArtifactManifest(
    path.join(REPO_ROOT, PSR1_LITE_V1_MANIFEST_PATH)
  );

  it("the asset table binds each asset to its manifest digest and to the prover's paths", () => {
    const t = psr1VisitorAssetTable(manifest);
    expect(t.map((a) => a.sha256)).to.deep.equal([
      manifest.proving_key_hash_sha256,
      manifest.wasm_hash_sha256,
      manifest.verification_key_hash_sha256,
      manifest.r1cs_hash_sha256,
    ]);
    expect(t.map((a) => a.install)).to.deep.equal([
      "final.zkey",
      `${manifest.circuit}_js/${manifest.circuit}.wasm`,
      "verification_key.json",
      `${manifest.circuit}.r1cs`,
    ]);
    const loc = inspectPsr1ProvingKey(manifest, undefined).location;
    expect(path.join(psr1VisitorStoreDir(manifest), "final.zkey")).to.equal(
      loc
    );
    for (const a of PSR1_VISITOR_RELEASE_ASSETS)
      expect(a.asset).to.not.match(
        /ptau|initial|witness|wtns|secret|entropy|sym$/i
      );
  });

  function synthetic(label: string) {
    const from = scratch(`${label}-from`);
    const store = path.join(scratch(`${label}-store`), "store");
    const assets = ["a.bin", "b.bin", "c.bin"].map((n, i) => {
      const data = crypto.randomBytes(100 + i);
      fs.writeFileSync(path.join(from, n), data);
      return {
        asset: n,
        sha256: sha(data),
        bytes: data.length,
        install: i === 1 ? `sub/${n}` : n,
      };
    });
    return { from, store, assets };
  }

  it("installs every admitted asset, then reruns as ALREADY_INSTALLED", () => {
    const { from, store, assets } = synthetic("ok");
    const rows = psr1VisitorInstallArtifacts({ from, storeDir: store, assets });
    expect(rows.map((r) => r.action)).to.deep.equal([
      "INSTALLED",
      "INSTALLED",
      "INSTALLED",
    ]);
    const again = psr1VisitorInstallArtifacts({
      from,
      storeDir: store,
      assets,
    });
    expect(again.map((r) => r.action)).to.deep.equal([
      "ALREADY_INSTALLED",
      "ALREADY_INSTALLED",
      "ALREADY_INSTALLED",
    ]);
  });

  it("a corrupt, resized, missing or linked source refuses before ANY file is installed", async () => {
    for (const fault of ["flip", "size", "missing", "symlink"] as const) {
      const { from, store, assets } = synthetic(fault);
      const last = path.join(from, assets[2].asset);
      const original = fs.readFileSync(last);
      if (fault === "flip") {
        const b = Buffer.from(original);
        b[0] ^= 1;
        fs.writeFileSync(last, b);
      } else if (fault === "size") fs.appendFileSync(last, "x");
      else if (fault === "missing") fs.unlinkSync(last);
      else {
        const real = path.join(scratch("real"), "real.bin");
        fs.writeFileSync(real, original);
        fs.unlinkSync(last);
        fs.symlinkSync(real, last);
      }
      const e = await refusal(() =>
        psr1VisitorInstallArtifacts({ from, storeDir: store, assets })
      );
      const want = {
        flip: "ARTIFACT_DIGEST_MISMATCH",
        size: "ARTIFACT_DIGEST_MISMATCH",
        missing: "ARTIFACT_MISSING",
        symlink: "ARTIFACT_INVALID",
      }[fault];
      expect(causeOf(e), fault).to.equal(want);
      expect(fs.existsSync(store), `${fault}: nothing installed`).to.equal(
        false
      );
    }
  });

  it("an existing destination with other content is never overwritten", async () => {
    const { from, store, assets } = synthetic("conflict");
    fs.mkdirSync(store, { recursive: true });
    fs.writeFileSync(
      path.join(store, assets[0].install),
      "someone else's file"
    );
    const e = await refusal(() =>
      psr1VisitorInstallArtifacts({ from, storeDir: store, assets })
    );
    expect(causeOf(e)).to.equal("ARTIFACT_CONFLICT");
    expect(
      fs.readFileSync(path.join(store, assets[0].install), "utf8")
    ).to.equal("someone else's file");
  });

  it("the prover gate refuses a missing store and a digest-unequal artifact", async () => {
    let e = await refusal(() =>
      psr1VisitorCheckArtifacts({ storeDir: scratch("gate-empty") })
    );
    expect(causeOf(e)).to.equal("PROVING_UNAVAILABLE");
    const store = scratch("gate-wrong");
    for (const a of psr1VisitorAssetTable(manifest)) {
      fs.mkdirSync(path.dirname(path.join(store, a.install)), {
        recursive: true,
      });
      fs.writeFileSync(path.join(store, a.install), `not ${a.asset}`);
    }
    e = await refusal(() => psr1VisitorCheckArtifacts({ storeDir: store }));
    expect(causeOf(e)).to.equal("ARTIFACT_DIGEST_MISMATCH");
  });
});

// ── Findings 1 and 2: funding ────────────────────────────────────────────────

/**
 * An in-memory cluster. Finalized slot and block height advance on every landing. A signature is
 * executed at most once (as on a real cluster). Knobs inject the review's faults: hidden status,
 * lagging status/balance contexts, stale balance values, lost send responses, a crash after the
 * attempt was persisted, an on-chain error.
 */
class FundDouble implements Psr1VisitorFundRpc {
  balances = new Map<string, bigint>();
  slot = 1000n;
  height = 900n;
  statuses = new Map<
    string,
    { slot: number; confirmationStatus: string; err: unknown }
  >();
  executed = new Set<string>();
  sent: Uint8Array[] = [];
  calls = 0;
  genesis = LOCAL_GENESIS;
  hideStatus = false;
  statusContextLag = 0n;
  balanceContextLag = 0n;
  staleBalances: Map<string, bigint> | null = null;
  landOnSend = true;
  failOnChain = false;
  loseSendResponse = false;
  crashOnStatusOnce = false;
  failSends = 0;
  private tick() {
    this.calls++;
  }
  async getGenesisHash() {
    this.tick();
    return this.genesis;
  }
  async getEpochInfo() {
    this.tick();
    return {
      absoluteSlot: Number(this.slot),
      blockHeight: Number(this.height),
    };
  }
  async getBalanceAndContext(k: PublicKey, c: { minContextSlot: number }) {
    this.tick();
    const ctx = this.slot - this.balanceContextLag;
    expect(c.minContextSlot).to.be.a("number");
    const s = k.toBase58();
    const v =
      this.staleBalances !== null && this.staleBalances.has(s)
        ? (this.staleBalances.get(s) as bigint)
        : this.balances.get(s) ?? 0n;
    return { context: { slot: Number(ctx) }, value: Number(v) };
  }
  async getMinimumBalanceForRentExemption() {
    this.tick();
    return 890880;
  }
  async getLatestBlockhashAndContext() {
    this.tick();
    return {
      context: { slot: Number(this.slot) },
      value: {
        blockhash: new PublicKey(crypto.randomBytes(32)).toBase58(),
        lastValidBlockHeight: Number(this.height) + 150,
      },
    };
  }
  async getFeeForMessage() {
    this.tick();
    return { value: 5000 };
  }
  async getSignatureStatuses(s: string[]) {
    this.tick();
    if (this.crashOnStatusOnce) {
      this.crashOnStatusOnce = false;
      throw new Error("simulated crash after persistence");
    }
    return {
      context: { slot: Number(this.slot - this.statusContextLag) },
      value: s.map((x) =>
        this.hideStatus ? null : this.statuses.get(x) ?? null
      ),
    };
  }
  async simulateTransaction() {
    this.tick();
    return { value: { err: null } };
  }
  async sendRawTransaction(b: Uint8Array) {
    this.tick();
    if (this.failSends > 0) {
      this.failSends--;
      throw new Error("network down");
    }
    this.sent.push(Uint8Array.from(b));
    const tx = VersionedTransaction.deserialize(b);
    const sig = bs58.encode(tx.signatures[0]);
    if (this.landOnSend && !this.executed.has(sig)) this.execute(tx, sig);
    if (this.loseSendResponse) throw new Error("response lost");
    return sig;
  }
  execute(tx: VersionedTransaction, sig: string) {
    this.executed.add(sig);
    const keys = tx.message.staticAccountKeys.map((k) => k.toBase58());
    this.balances.set(keys[0], (this.balances.get(keys[0]) ?? 0n) - 5000n);
    if (!this.failOnChain)
      for (const ix of tx.message.compiledInstructions) {
        const lamports = Buffer.from(ix.data).readBigUInt64LE(4);
        const from = keys[ix.accountKeyIndexes[0]];
        const to = keys[ix.accountKeyIndexes[1]];
        this.balances.set(from, (this.balances.get(from) ?? 0n) - lamports);
        this.balances.set(to, (this.balances.get(to) ?? 0n) + lamports);
      }
    this.statuses.set(sig, {
      slot: Number(this.slot),
      confirmationStatus: "finalized",
      err: this.failOnChain ? { InstructionError: [0, "Custom"] } : null,
    });
    this.advance(5n);
  }
  advance(n: bigint) {
    this.slot += n;
    this.height += n;
  }
}

const fundState = (dir: string) =>
  JSON.parse(fs.readFileSync(path.join(dir, "state/funder/fund.json"), "utf8"));
const TOTAL =
  PSR1_VISITOR_FUNDING.depositor +
  PSR1_VISITOR_FUNDING.senderPayer +
  PSR1_VISITOR_FUNDING.recipientPayer;
async function fundedDemo(label: string, funder = 50000000n) {
  const { dir, demo } = await localDemo(label);
  const rpc = new FundDouble();
  rpc.balances.set(demo.accounts.funder, funder);
  return { dir, demo, rpc };
}
const fund = (
  dir: string,
  rpc: FundDouble,
  extra: { newAttempt?: boolean; timeoutMs?: number } = {}
) =>
  psr1VisitorFund({
    dir,
    rpc,
    pollMs: 1,
    timeoutMs: extra.timeoutMs ?? 5000,
    newAttempt: extra.newAttempt,
  });
/** At most one successful payout: the role accounts hold exactly one funding's worth. */
function expectOnePayout(
  rpc: FundDouble,
  demo: { accounts: Record<string, string> }
) {
  expect(rpc.balances.get(demo.accounts.depositor)).to.equal(
    PSR1_VISITOR_FUNDING.depositor
  );
  expect(rpc.balances.get(demo.accounts.senderPayer)).to.equal(
    PSR1_VISITOR_FUNDING.senderPayer
  );
  expect(rpc.balances.get(demo.accounts.recipientPayer)).to.equal(
    PSR1_VISITOR_FUNDING.recipientPayer
  );
}

describe("visitor demo — funding reconciliation (finding 1)", function () {
  this.timeout(60000);

  it("the pure reconciliation rule", () => {
    const pre = {
      funder: "50",
      depositor: "0",
      senderPayer: "0",
      recipientPayer: "0",
    };
    const base = {
      floor: { slot: 100n, blockHeight: 90n },
      lastValidBlockHeight: 80n,
      status: { contextSlot: 100n, value: null },
      balances: { minContextSlot: 100n, values: { ...pre } },
      pre,
    };
    const r = (o: Partial<Parameters<typeof psr1VisitorFundReconcile>[0]>) =>
      psr1VisitorFundReconcile({ ...base, ...o }).kind;
    expect(r({})).to.equal("EXPIRED");
    expect(r({ status: { contextSlot: 99n, value: null } })).to.equal(
      "UNKNOWN"
    );
    expect(
      r({ balances: { minContextSlot: 99n, values: { ...pre } } })
    ).to.equal("UNKNOWN");
    expect(r({ balances: null })).to.equal("UNKNOWN");
    expect(
      r({
        balances: { minContextSlot: 100n, values: { ...pre, depositor: "25" } },
      })
    ).to.equal("UNRECONCILED");
    expect(
      r({ balances: { minContextSlot: 100n, values: { ...pre, funder: "1" } } })
    ).to.equal("UNRECONCILED");
    expect(r({ lastValidBlockHeight: 90n })).to.equal("LIVE");
    expect(
      r({
        status: {
          contextSlot: 100n,
          value: { slot: 95n, confirmationStatus: "confirmed", err: null },
        },
      })
    ).to.equal("WAIT");
    expect(
      r({
        status: {
          contextSlot: 100n,
          value: { slot: 95n, confirmationStatus: "finalized", err: null },
        },
      })
    ).to.equal("LANDED");
    expect(
      r({
        status: {
          contextSlot: 100n,
          value: { slot: 95n, confirmationStatus: "finalized", err: { e: 1 } },
        },
      })
    ).to.equal("FAILED");
    // A status is never trusted from below the floor, even a finalized success.
    expect(
      r({
        status: {
          contextSlot: 99n,
          value: { slot: 95n, confirmationStatus: "finalized", err: null },
        },
      })
    ).to.equal("UNKNOWN");
  });

  it("one transaction, persisted before it leaves; the operation completes on its finalized status", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-ok");
    let persistedAtSend = -1;
    const send = rpc.sendRawTransaction.bind(rpc);
    rpc.sendRawTransaction = async (b: Uint8Array) => {
      const sig = bs58.encode(
        VersionedTransaction.deserialize(b).signatures[0]
      );
      persistedAtSend = fundState(dir).attempts.filter(
        (a: any) => a.signature === sig
      ).length;
      return send(b);
    };
    const r = await fund(dir, rpc);
    expect(persistedAtSend).to.equal(1);
    expect(rpc.sent.length).to.equal(1);
    expect(r.decisions).to.deep.equal(["BUILD", "LIVE", "LANDED"]);
    expect(r.completed?.status).to.equal("LANDED");
    expectOnePayout(rpc, demo);
    expect(rpc.balances.get(demo.accounts.funder)).to.equal(
      50000000n - TOTAL - 5000n
    );
    expect(psr1VisitorReadProgress(dir).fund).to.deep.equal({
      status: "LANDED",
      signature: r.completed!.signature,
      attempts: 1,
    });
  });

  it("finalized success followed by stale finalized balances: no second transfer", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-stale");
    // The review probe: after landing, finalized balance reads of the role accounts lag (zero).
    const send = rpc.sendRawTransaction.bind(rpc);
    rpc.sendRawTransaction = async (b: Uint8Array) => {
      const sig = await send(b);
      rpc.staleBalances = new Map([
        [demo.accounts.depositor, 0n],
        [demo.accounts.senderPayer, 0n],
        [demo.accounts.recipientPayer, 0n],
      ]);
      return sig;
    };
    const r = await fund(dir, rpc);
    expect(r.completed?.status).to.equal("LANDED");
    expect(rpc.sent.length).to.equal(1);
    rpc.staleBalances = null;
    expectOnePayout(rpc, demo);
    const again = await fund(dir, rpc);
    expect(again.decisions).to.deep.equal(["COMPLETE"]);
    expect(rpc.sent.length).to.equal(1);
    expect(fundState(dir).attempts.length).to.equal(1);
  });

  it("status/expiry race: an executed transaction whose status is missing is never rebuilt", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-race");
    rpc.hideStatus = true; // the endpoint lost the status, but the transfer executed
    let e = await refusal(fund(dir, rpc, { timeoutMs: 60 }));
    expect(causeOf(e)).to.equal("FUND_PENDING");
    expect(rpc.executed.size).to.equal(1);
    // Later the blockhash has expired at the finalized floor; status is still missing.
    rpc.advance(1000n);
    e = await refusal(fund(dir, rpc));
    expect(causeOf(e)).to.equal("FUND_UNRECONCILED");
    expect(e.message).to.include("balances moved");
    const s = fundState(dir);
    expect(s.attempts.length).to.equal(1);
    expect(s.attempts[0].resolution).to.equal(null);
    expect(s.completed).to.equal(null);
    expect(rpc.executed.size).to.equal(1);
    expectOnePayout(rpc, demo);
  });

  it("observations below the floor are never used: lagging status or balance contexts wait, then refuse", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-floor");
    rpc.landOnSend = false; // never lands
    let e = await refusal(fund(dir, rpc, { timeoutMs: 60 }));
    expect(causeOf(e)).to.equal("FUND_PENDING");
    rpc.advance(1000n); // expired at the floor
    rpc.statusContextLag = 5n;
    e = await refusal(fund(dir, rpc, { timeoutMs: 60 }));
    expect(causeOf(e)).to.equal("FUND_PENDING");
    expect(e.message).to.include("status context");
    rpc.statusContextLag = 0n;
    rpc.balanceContextLag = 5n;
    e = await refusal(fund(dir, rpc, { timeoutMs: 60 }));
    expect(causeOf(e)).to.equal("FUND_PENDING");
    expect(e.message).to.include("balance context");
    expect(fundState(dir).attempts.length).to.equal(1);
    expect(fundState(dir).attempts[0].resolution).to.equal(null);
    // With consistent reads the never-executed attempt expires and exactly one new one lands.
    rpc.balanceContextLag = 0n;
    rpc.landOnSend = true;
    const r = await fund(dir, rpc);
    expect(r.decisions).to.deep.equal(["EXPIRED", "BUILD", "LIVE", "LANDED"]);
    const s = fundState(dir);
    expect(s.attempts.map((a: any) => a.resolution.status)).to.deep.equal([
      "EXPIRED",
      "LANDED",
    ]);
    expect(
      BigInt(s.attempts[1].pre.contextSlot) >=
        BigInt(s.attempts[0].resolution.floorSlot)
    ).to.equal(true);
    expectOnePayout(rpc, demo);
  });

  it("a lost submission response keeps the attempt; the next observation finds it LANDED", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-lost");
    rpc.loseSendResponse = true;
    const r = await fund(dir, rpc);
    expect(r.decisions).to.deep.equal(["BUILD", "LIVE", "LANDED"]);
    const s = fundState(dir);
    expect(s.attempts.length).to.equal(1);
    expect(s.attempts[0].sends[0].result).to.match(/^error response lost/);
    expect(rpc.executed.size).to.equal(1);
    expectOnePayout(rpc, demo);
  });

  it("restart after persistence: the rerun sends the IDENTICAL persisted bytes, no second attempt", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-restart");
    rpc.crashOnStatusOnce = true;
    const e = await refusal(fund(dir, rpc));
    expect(e.message).to.include("simulated crash after persistence");
    const persisted = fundState(dir).attempts;
    expect(persisted.length).to.equal(1);
    expect(rpc.sent.length).to.equal(0);
    const r = await fund(dir, rpc);
    expect(r.decisions[0]).to.equal("LIVE");
    expect(rpc.sent.length).to.equal(1);
    expect(Buffer.from(rpc.sent[0]).toString("base64")).to.equal(
      persisted[0].wireB64
    );
    expect(fundState(dir).attempts.length).to.equal(1);
    expectOnePayout(rpc, demo);
  });

  it("failed sends and timeouts keep retransmitting the same bytes; an on-chain failure needs --new-attempt", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-failed");
    rpc.failSends = 1000;
    let e = await refusal(fund(dir, rpc, { timeoutMs: 40 }));
    expect(causeOf(e)).to.equal("FUND_PENDING");
    rpc.failSends = 0;
    rpc.failOnChain = true;
    e = await refusal(fund(dir, rpc));
    expect(causeOf(e)).to.equal("FUND_FAILED");
    e = await refusal(fund(dir, rpc));
    expect(causeOf(e)).to.equal("FUND_FAILED");
    expect(fundState(dir).attempts.length).to.equal(1);
    rpc.failOnChain = false;
    const r = await fund(dir, rpc, { newAttempt: true });
    expect(r.completed?.status).to.equal("LANDED");
    expect(
      fundState(dir).attempts.map((a: any) => a.resolution.status)
    ).to.deep.equal(["FAILED", "LANDED"]);
    expectOnePayout(rpc, demo);
  });

  it("refuses before signing when the funder is short or would keep rent dust", async () => {
    for (const lamports of [0n, TOTAL + 5000n - 1n, TOTAL + 5000n + 1n]) {
      const { dir, rpc } = await fundedDemo("fund-short", lamports);
      const e = await refusal(fund(dir, rpc));
      expect(causeOf(e), String(lamports)).to.equal("FUNDER_INSUFFICIENT");
      expect(rpc.sent.length).to.equal(0);
      expect(fs.existsSync(path.join(dir, "state/funder/fund.json"))).to.equal(
        false
      );
    }
  });

  it("refuses another cluster and a held demo lock", async () => {
    const { dir, rpc } = await fundedDemo("fund-guards");
    rpc.genesis = PSR1_B15_PUBLIC_GENESIS.devnet;
    let e = await refusal(fund(dir, rpc));
    expect(causeOf(e)).to.equal("CLUSTER_MISMATCH");
    rpc.genesis = LOCAL_GENESIS;
    const held = psr1VisitorAcquireLock(psr1VisitorDemoLockPath(dir));
    try {
      e = await refusal(fund(dir, rpc));
      expect(causeOf(e)).to.equal("STATE_LOCKED");
    } finally {
      held.release();
    }
    expect(rpc.sent.length).to.equal(0);
  });
});

describe("visitor demo — completed funding stays completed (finding 2)", function () {
  this.timeout(60000);

  it("after D1, S2 and unrelated balance changes a rerun makes no RPC call, signature, transfer or attempt", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-terminal", 100000000n);
    await fund(dir, rpc);
    expect(rpc.sent.length).to.equal(1);
    const before = JSON.stringify(fundState(dir));
    // D1 consumed 20M of the depositor and record rent of the sender payer; S2 the recipient
    // payer's rent; the visitor also moved lamports around unrelatedly.
    rpc.balances.set(demo.accounts.depositor, 5000000n);
    rpc.balances.set(demo.accounts.senderPayer, 7400880n);
    rpc.balances.set(demo.accounts.recipientPayer, 6459320n);
    rpc.balances.set(demo.accounts.funder, 1n);
    for (let i = 0; i < 3; i++) {
      const calls = rpc.calls;
      const r = await fund(dir, rpc);
      expect(r.decisions).to.deep.equal(["COMPLETE"]);
      expect(rpc.calls, "no RPC at all once complete").to.equal(calls);
    }
    expect(rpc.sent.length).to.equal(1);
    expect(JSON.stringify(fundState(dir))).to.equal(before);
    const e = await refusal(fund(dir, rpc, { newAttempt: true }));
    expect(causeOf(e)).to.equal("FUND_COMPLETE");
  });

  it("accounts already funded by hand: NOT_NEEDED is terminal too", async () => {
    const { dir, demo, rpc } = await fundedDemo("fund-not-needed");
    rpc.balances.set(demo.accounts.depositor, PSR1_VISITOR_FUNDING.depositor);
    rpc.balances.set(
      demo.accounts.senderPayer,
      PSR1_VISITOR_FUNDING.senderPayer
    );
    rpc.balances.set(
      demo.accounts.recipientPayer,
      PSR1_VISITOR_FUNDING.recipientPayer
    );
    const r = await fund(dir, rpc);
    expect(r.completed?.status).to.equal("NOT_NEEDED");
    rpc.balances.set(demo.accounts.depositor, 0n);
    const again = await fund(dir, rpc);
    expect(again.decisions).to.deep.equal(["COMPLETE"]);
    expect(rpc.sent.length).to.equal(0);
  });
});

// ── Finding 3: lock safety ───────────────────────────────────────────────────

describe("visitor demo — demo lock (finding 3)", function () {
  this.timeout(120000);

  it("acquire, exclude a second holder, release; the lock file is never removed", async () => {
    const { dir } = await localDemo("lock-basic");
    const p = psr1VisitorDemoLockPath(dir);
    const a = psr1VisitorAcquireLock(p);
    const e = await refusal(() => psr1VisitorAcquireLock(p));
    expect(causeOf(e)).to.equal("STATE_LOCKED");
    a.release();
    a.release(); // idempotent
    const b = psr1VisitorAcquireLock(p);
    b.release();
    expect(fs.existsSync(p)).to.equal(true);
  });

  it("the review's interleaving: two unlockers and a new writer cannot delete the writer's lock", async () => {
    const { dir } = await localDemo("lock-race");
    const b15Lock = path.join(dir, "state/sender/LOCK");
    fs.writeFileSync(b15Lock, "999999 2026-12-01T00:00:00.000Z\n", {
      mode: 0o600,
    });
    const inside: string[] = [];
    // Unlocker A inspects the stale lock; inside its liveness check, unlocker B and a writer try
    // to proceed exactly as in the review probe.
    const a = await psr1VisitorUnlock(dir, "sender", () => {
      const bTry = psr1VisitorUnlock(dir, "sender", () => false);
      bTry.then(
        () => inside.push("B removed"),
        (err) => inside.push(`B ${causeOf(err)}`)
      );
      try {
        psr1VisitorAcquireLock(psr1VisitorDemoLockPath(dir));
        inside.push("writer acquired");
      } catch (err: unknown) {
        inside.push(`writer ${causeOf(err)}`);
      }
      return false;
    });
    await new Promise((r) => setImmediate(r));
    expect(a.removed).to.equal(true);
    expect(inside).to.deep.equal(["writer STATE_LOCKED", "B STATE_LOCKED"]);
    // Now the writer runs, holding the demo lock and its own B15 LOCK.
    const writer = psr1VisitorAcquireLock(psr1VisitorDemoLockPath(dir));
    fs.writeFileSync(b15Lock, `${process.pid} 2026-12-01T00:00:01.000Z\n`, {
      flag: "wx",
      mode: 0o600,
    });
    const late = await refusal(psr1VisitorUnlock(dir, "sender", () => false));
    expect(causeOf(late)).to.equal("STATE_LOCKED");
    expect(fs.readFileSync(b15Lock, "utf8")).to.match(
      new RegExp(`^${process.pid} `)
    );
    writer.release();
  });

  it("malformed, live and stale B15 LOCK records", async () => {
    const { dir } = await localDemo("lock-records");
    const b15Lock = path.join(dir, "state/recipient/LOCK");
    expect((await psr1VisitorUnlock(dir, "recipient")).removed).to.equal(false);
    for (const bad of ["", "garbage\n", "0 x\n", "12 \n", "12 a b\n"]) {
      fs.writeFileSync(b15Lock, bad);
      const e = await refusal(psr1VisitorUnlock(dir, "recipient", () => false));
      expect(causeOf(e), JSON.stringify(bad)).to.equal("STATE_LOCKED");
      expect(fs.existsSync(b15Lock)).to.equal(true);
    }
    fs.writeFileSync(b15Lock, `${process.pid} now\n`);
    const live = await refusal(psr1VisitorUnlock(dir, "recipient"));
    expect(causeOf(live)).to.equal("STATE_LOCKED");
    fs.writeFileSync(b15Lock, "4242 2026-12-01T00:00:00.000Z\n");
    expect(
      (await psr1VisitorUnlock(dir, "recipient", () => false)).removed
    ).to.equal(true);
    expect(fs.existsSync(b15Lock)).to.equal(false);
    const e = await refusal(psr1VisitorUnlock(dir, "funder"));
    expect(causeOf(e)).to.equal("USAGE");
  });

  it("process death releases the lock; a child process of the holder never keeps it", async () => {
    const { dir } = await localDemo("lock-death");
    const p = psr1VisitorDemoLockPath(dir);
    const holder = childProcess.spawn(
      process.execPath,
      [
        "-r",
        "ts-node/register",
        "-e",
        `require(${JSON.stringify(
          path.join(REPO_ROOT, "scripts/ops/psr1_lite_v1_visitor_demo")
        )}).psr1VisitorAcquireLock(${JSON.stringify(
          p
        )}); process.stdout.write("HELD\\n"); setInterval(() => {}, 1000);`,
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, TS_NODE_TRANSPILE_ONLY: "1" },
        stdio: ["ignore", "pipe", "inherit"],
      }
    );
    await new Promise<void>((resolve, reject) => {
      holder.stdout!.on("data", (d) =>
        String(d).includes("HELD") ? resolve() : undefined
      );
      holder.on("exit", (c) => reject(new Error(`holder exited ${c}`)));
    });
    const e = await refusal(() => psr1VisitorAcquireLock(p));
    expect(causeOf(e)).to.equal("STATE_LOCKED");
    const exited = new Promise((r) => holder.once("exit", r));
    holder.kill("SIGKILL");
    await exited;
    const after = psr1VisitorAcquireLock(p);
    // A child spawned while holding does not inherit the lock.
    const child = childProcess.spawn("sleep", ["30"], { stdio: "ignore" });
    after.release();
    const again = psr1VisitorAcquireLock(p);
    again.release();
    child.kill("SIGKILL");
  });

  it("a missing flock(1) is a clear refusal", async () => {
    const { dir } = await localDemo("lock-missing");
    const e = await refusal(() =>
      psr1VisitorAcquireLock(
        psr1VisitorDemoLockPath(dir),
        "flock-not-installed-xyz"
      )
    );
    expect(causeOf(e)).to.equal("LOCK_UNAVAILABLE");
  });

  it("every mutating entry point holds the demo lock before any work", async () => {
    const { dir } = await localDemo("lock-entry");
    const held = psr1VisitorAcquireLock(psr1VisitorDemoLockPath(dir));
    try {
      for (const [name, run] of [
        ["release", () => psr1VisitorRelease({ dir, fromFile: null })],
        ["fund", () => psr1VisitorFund({ dir, rpc: new FundDouble() })],
        ["deposit", () => psr1VisitorDeposit(dir, false)],
        [
          "recover",
          () => psr1VisitorRecover({ dir, label: null, expect: null }),
        ],
        ["spend", () => psr1VisitorSpend(dir, null, false)],
        ["replay-check", () => psr1VisitorReplayCheck(dir, null)],
        ["unlock", () => psr1VisitorUnlock(dir, "sender")],
      ] as [string, () => Promise<unknown>][]) {
        const e = await refusal(run());
        expect(causeOf(e), name).to.equal("STATE_LOCKED");
      }
    } finally {
      held.release();
    }
  });
});

// ── Finding 4: phase-aware guidance and state retention ──────────────────────

describe("visitor demo — guidance and state retention (finding 4)", function () {
  this.timeout(60000);

  it("after a send, a 429, an RPC read failure or a failed retry simulation never claims nothing was sent", async () => {
    const { dir } = await localDemo("guide-sent");
    const P = psr1VisitorPaths(dir);
    writeRoleState(P.stateSender, {
      id: "D1#1",
      purpose: "D1",
      coreDigest: "c1",
      envelopes: 1,
      transmissions: 2,
      resolution: null,
    });
    const phase = psr1VisitorPhaseOf(dir, "deposit");
    expect(phase).to.deep.include({
      kind: "ATTEMPT",
      id: "D1#1",
      envelopes: 1,
      transmissions: 2,
    });
    for (const [cause, message] of [
      [
        "RPC_READ_FAILED",
        "history of registration: HTTP 429 after landed readback",
      ],
      ["FAILURE", "429 Too Many Requests"],
      ["UNRESOLVED", "D1#1: not resolved within the drive timeout"],
      ["SIMULATION_FAILED", "simulation refused"],
    ]) {
      const g = psr1VisitorGuidance({
        command: "deposit",
        cause,
        message,
        phase,
      });
      expect(g, cause).to.match(/may already have been sent/);
      expect(g, cause).to.match(/WITHOUT --new-attempt/);
      expect(g, cause).to.match(/Do not delete state/);
      expect(g, cause).to.not.match(
        /[Nn]othing (was|of this step was) (signed|sent)/
      );
    }
    expect(
      psr1VisitorGuidance({
        command: "deposit",
        cause: "SIMULATION_FAILED",
        message: "",
        phase,
      })
    ).to.match(/earlier transmission may still land/);
  });

  it("after landing, a read-back failure says it landed and only re-verifies", async () => {
    const { dir } = await localDemo("guide-landed");
    const P = psr1VisitorPaths(dir);
    writeRoleState(P.stateRecipient, {
      id: "S2#1",
      purpose: "S2",
      coreDigest: "c2",
      envelopes: 1,
      transmissions: 1,
      resolution: { status: "LANDED", signature: "SIG2" },
    });
    const phase = psr1VisitorPhaseOf(dir, "spend");
    const g = psr1VisitorGuidance({
      command: "spend",
      cause: "RPC_READ_FAILED",
      message: "history of frontier: 429",
      phase,
    });
    expect(g).to.match(/already LANDED \(attempt S2#1, signature SIG2\)/);
    expect(g).to.match(/without --new-attempt/);
  });

  it("before any envelope, and with no attempt, the guidance is exact about what was not sent", async () => {
    const { dir } = await localDemo("guide-early");
    const P = psr1VisitorPaths(dir);
    expect(
      psr1VisitorGuidance({
        command: "deposit",
        cause: "PROVING_UNAVAILABLE",
        message: "",
        phase: psr1VisitorPhaseOf(dir, "deposit"),
      })
    ).to.match(
      /^No deposit attempt exists yet, so nothing of this step was signed or sent/
    );
    writeRoleState(P.stateSender, {
      id: "D1#1",
      purpose: "D1",
      coreDigest: "c1",
      envelopes: 0,
      transmissions: 0,
      resolution: null,
    });
    expect(
      psr1VisitorGuidance({
        command: "deposit",
        cause: "RPC_READ_FAILED",
        message: "429",
        phase: psr1VisitorPhaseOf(dir, "deposit"),
      })
    ).to.match(/no signed envelope of it had been stored yet/);
    writeRoleState(P.stateSender, {
      id: "D1#1",
      purpose: "D1",
      coreDigest: "c1",
      envelopes: 1,
      transmissions: 0,
      resolution: { status: "RESOLVED_FAILED", signature: null },
    });
    expect(
      psr1VisitorGuidance({
        command: "deposit",
        cause: "ATTEMPT_RESOLVED_FAILED",
        message: "",
        phase: psr1VisitorPhaseOf(dir, "deposit"),
      })
    ).to.match(/--new-attempt/);
  });

  it("recover and replay-check guidance states they never sign or send; funding guidance follows its state", async () => {
    const ro = { kind: "READ_ONLY" } as const;
    expect(
      psr1VisitorGuidance({
        command: "recover",
        cause: "HISTORY_INCOMPLETE",
        message: "",
        phase: ro,
      })
    ).to.match(/recover never signs or sends/);
    expect(
      psr1VisitorGuidance({
        command: "recover",
        cause: "RECOVERY_INCOMPLETE",
        message: "",
        phase: ro,
      })
    ).to.match(/never treated as 'no notes'/);
    expect(
      psr1VisitorGuidance({
        command: "replay-check",
        cause: "RPC_READ_FAILED",
        message: "429",
        phase: ro,
      })
    ).to.match(/never signs or sends/);
    expect(
      psr1VisitorGuidance({
        command: "fund",
        cause: "FAILURE",
        message: "429",
        phase: {
          kind: "FUND",
          completed: false,
          pending: { id: 1, sends: 3 },
          lastStatus: null,
        },
      })
    ).to.match(
      /may already have been sent.*rerun fund \(without --new-attempt\)/
    );
    expect(
      psr1VisitorGuidance({
        command: "fund",
        cause: "FUND_COMPLETE",
        message: "",
        phase: {
          kind: "FUND",
          completed: true,
          pending: null,
          lastStatus: "LANDED",
        },
      })
    ).to.match(/never pays again/);
  });

  it("a lost or replaced role state is refused before any work, instead of repeating the step", async () => {
    const { dir } = await localDemo("retain");
    const P = psr1VisitorPaths(dir);
    writeRoleState(P.stateSender, {
      id: "D1#1",
      purpose: "D1",
      coreDigest: "c1",
      envelopes: 1,
      transmissions: 1,
      resolution: { status: "LANDED", signature: "SIG1" },
    });
    const progress: Psr1VisitorProgress = psr1VisitorReadProgress(dir);
    progress.d1 = {
      attemptId: "D1#1",
      coreDigest: "c1",
      status: "LANDED",
      signature: "SIG1",
    };
    psr1VisitorWriteAtomicJson(P.progress, progress, 0o600);
    psr1VisitorAssertStateRetained(dir, "D1");
    // Backup and restore of the whole directory to the same path preserves identity.
    const backup = path.join(path.dirname(dir), "backup");
    childProcess.execFileSync("cp", ["-a", dir, backup]);
    fs.rmSync(dir, { recursive: true });
    childProcess.execFileSync("cp", ["-a", backup, dir]);
    psr1VisitorAssertStateRetained(dir, "D1");
    expect(psr1VisitorPhaseOf(dir, "deposit")).to.deep.include({
      id: "D1#1",
      status: "LANDED",
      signature: "SIG1",
    });
    // Lost sender state: the deposit refuses before artifacts, RPC or B15.
    fs.unlinkSync(path.join(P.stateSender, "state.json"));
    let e = await refusal(psr1VisitorDeposit(dir, false));
    expect(causeOf(e)).to.equal("STATE_MISSING");
    // State from another directory or attempt: refused as a mismatch.
    writeRoleState(P.stateSender, {
      id: "D1#1",
      purpose: "D1",
      coreDigest: "other",
      envelopes: 1,
      transmissions: 1,
      resolution: { status: "LANDED", signature: "SIGX" },
    });
    e = await refusal(psr1VisitorDeposit(dir, false));
    expect(causeOf(e)).to.equal("STATE_MISMATCH");
    // Funding: a recorded operation whose state file vanished is refused too.
    progress.fund = { status: "LANDED", signature: "F", attempts: 1 };
    psr1VisitorWriteAtomicJson(P.progress, progress, 0o600);
    e = await refusal(psr1VisitorFund({ dir, rpc: new FundDouble() }));
    expect(causeOf(e)).to.equal("STATE_MISSING");
  });
});

// ── Finding 5: bounded recovery acquisition ──────────────────────────────────

type Handler = (method: string, params: any[]) => unknown | Promise<unknown>;
/** A fake JSON-RPC endpoint answering through real Response objects. */
function fakeRpc(handler: Handler) {
  const seen: { method: string; params: any[] }[] = [];
  const f = async (_url: unknown, init: any) => {
    const q = JSON.parse(init.body);
    seen.push({ method: q.method, params: q.params });
    const result = await handler(q.method, q.params);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: q.id, result }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { f, seen };
}
const SIG = (n: number) => bs58.encode(Buffer.alloc(64, n));
const sigEntry = (n: number) => ({
  signature: SIG(n),
  slot: 50,
  err: null,
  memo: null,
  blockTime: null,
  confirmationStatus: "finalized",
});
const binding = {
  genesisHash: LOCAL_GENESIS,
  programId: new PublicKey(PSR1_B15_SELECTED.programId),
};

describe("visitor demo — bounded recovery acquisition (finding 5)", function () {
  this.timeout(120000);

  it("a repeated history page (the review probe) terminates with NONPROGRESS inside the frozen submission module", async () => {
    const { f, seen } = fakeRpc((m) =>
      m === "getGenesisHash" ? LOCAL_GENESIS : [sigEntry(1)]
    );
    const acq = psr1VisitorAcquisitionFetch(f, { spacingMs: 0 });
    const conn = new Connection("http://127.0.0.1:1", {
      fetch: acq as any,
      disableRetryOnRateLimit: true,
    });
    const e = await refusal(
      psr1V1FetchProgramHistory(conn, binding as any, 100n)
    );
    expect(acq.trip()).to.match(/^NONPROGRESS/);
    expect(
      seen.filter((s) => s.method === "getSignaturesForAddress").length
    ).to.be.at.most(2);
    expect(e.message).to.match(/RECOVERY_INCOMPLETE|NONPROGRESS/);
  });

  it("a signature listed twice across pages, an exhausted request or signature budget, and the deadline all trip", async () => {
    let page = 0;
    const two = fakeRpc((m) =>
      m === "getGenesisHash"
        ? LOCAL_GENESIS
        : page++ === 0
        ? [sigEntry(1), sigEntry(2)]
        : [sigEntry(2), sigEntry(3)]
    );
    let acq = psr1VisitorAcquisitionFetch(two.f, { spacingMs: 0 });
    await refusal(
      psr1V1FetchProgramHistory(
        new Connection("http://127.0.0.1:1", { fetch: acq as any }),
        binding as any,
        100n
      )
    );
    expect(acq.trip()).to.match(/^NONPROGRESS: signature .* listed twice/);

    let n = 0;
    const endless = fakeRpc((m) =>
      m === "getGenesisHash" ? LOCAL_GENESIS : [sigEntry(++n)]
    );
    acq = psr1VisitorAcquisitionFetch(endless.f, {
      spacingMs: 0,
      maxRequests: 5,
    });
    await refusal(
      psr1V1FetchProgramHistory(
        new Connection("http://127.0.0.1:1", { fetch: acq as any }),
        binding as any,
        100n
      )
    );
    expect(acq.trip()).to.match(/^BUDGET: more than 5 requests/);
    expect(endless.seen.length).to.equal(5);

    n = 0;
    acq = psr1VisitorAcquisitionFetch(endless.f, {
      spacingMs: 0,
      maxSignatures: 3,
    });
    await refusal(
      psr1V1FetchProgramHistory(
        new Connection("http://127.0.0.1:1", { fetch: acq as any }),
        binding as any,
        100n
      )
    );
    expect(acq.trip()).to.match(/^BUDGET: more than 3 history signatures/);

    let t = 0;
    n = 0;
    const slow = fakeRpc((m) => {
      t += 400;
      return m === "getGenesisHash" ? LOCAL_GENESIS : [sigEntry(++n)];
    });
    acq = psr1VisitorAcquisitionFetch(slow.f, {
      spacingMs: 0,
      deadlineMs: 1000,
      now: () => t,
    });
    await refusal(
      psr1V1FetchProgramHistory(
        new Connection("http://127.0.0.1:1", { fetch: acq as any }),
        binding as any,
        100n
      )
    );
    expect(acq.trip()).to.match(/^DEADLINE/);
  });

  it("a stalled request is aborted and trips STALLED", async () => {
    const stalled = fakeRpc((m) =>
      m === "getGenesisHash" ? LOCAL_GENESIS : new Promise(() => undefined)
    );
    const acq = psr1VisitorAcquisitionFetch(stalled.f, {
      spacingMs: 0,
      requestTimeoutMs: 50,
    });
    const t0 = Date.now();
    await refusal(
      psr1V1FetchProgramHistory(
        new Connection("http://127.0.0.1:1", { fetch: acq as any }),
        binding as any,
        100n
      )
    );
    expect(acq.trip()).to.match(/^STALLED/);
    expect(Date.now() - t0).to.be.below(5000);
  });

  it("getBlock pacing and a bounded Retry-After are kept; no retry is added", async () => {
    let t = 0;
    const starts: { method: string; at: number }[] = [];
    let next429: string | null = null;
    const inner = async (_u: unknown, init: any) => {
      const m = JSON.parse(init.body).method;
      starts.push({ method: m, at: t });
      if (m === "getBlock" && next429 !== null) {
        const ra = next429;
        next429 = null;
        return {
          status: 429,
          headers: { get: (h: string) => (h === "retry-after" ? ra : null) },
        };
      }
      return { status: 200, headers: { get: () => null }, tag: m };
    };
    const body = (method: string) => ({
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: [] }),
    });
    const fetch = psr1VisitorAcquisitionFetch(inner, {
      spacingMs: 3000,
      now: () => t,
      wall: () => t,
      sleep: async (ms) => void (t += ms),
    });
    const a = await Promise.all([
      fetch("u", body("getBlock")),
      fetch("u", body("getBlock")),
      fetch("u", body("getTransaction")),
    ]);
    expect(a[2].tag).to.equal("getTransaction");
    const blocks = starts
      .filter((s) => s.method === "getBlock")
      .map((s) => s.at);
    expect(blocks[1] - blocks[0]).to.be.at.least(3000);
    next429 = "5";
    expect((await fetch("u", body("getBlock"))).status).to.equal(429);
    const before = t;
    await fetch("u", body("getBlock"));
    const last = starts.filter((s) => s.method === "getBlock").map((s) => s.at);
    expect(last[last.length - 1] - before).to.be.at.least(5000);
    next429 = "120";
    await fetch("u", body("getBlock"));
    const e = await refusal(fetch("u", body("getBlock")));
    expect(e.message).to.match(/^RECOVERY_INCOMPLETE: THROTTLED/);
  });

  /** A demo whose recovery runs through B15 against a fake endpoint (global fetch). */
  async function recoverAgainst(
    label: string,
    handler: Handler,
    acquisition: Record<string, number>
  ) {
    const { dir } = await localDemo(label);
    const P = psr1VisitorPaths(dir);
    fs.writeFileSync(
      P.release,
      "placeholder; recovery does not read the release"
    );
    const programAccount = {
      data: [Buffer.alloc(36).toString("base64"), "base64"],
      executable: true,
      lamports: 1141440,
      owner: LOADER,
      rentEpoch: 0,
      space: 36,
    };
    const { f, seen } = fakeRpc((m, params) => {
      if (m === "getGenesisHash") return LOCAL_GENESIS;
      if (m === "getSlot") return 100;
      if (m === "getAccountInfo")
        return {
          context: { slot: 100 },
          value:
            params[0] === PSR1_B15_SELECTED.programId ? programAccount : null,
        };
      return handler(m, params);
    });
    const original = (globalThis as any).fetch;
    (globalThis as any).fetch = f;
    let err: Error;
    try {
      err = await refusal(
        psr1VisitorRecover({
          dir,
          label: null,
          expect: null,
          acquisition: { spacingMs: 0, ...acquisition },
        })
      );
    } finally {
      (globalThis as any).fetch = original;
    }
    return { dir, P, err, seen };
  }

  it("end to end: repeated pages, a stalled request or a missing old transaction refuse, accept nothing and keep the transcript", async () => {
    let p = 0;
    for (const [label, handler, acquisition, want] of [
      [
        "e2e-repeat",
        () => [sigEntry(1)],
        {},
        /^RECOVERY_INCOMPLETE: NONPROGRESS/,
      ],
      [
        "e2e-stall",
        (m: string) =>
          m === "getSignaturesForAddress" ? new Promise(() => undefined) : null,
        { requestTimeoutMs: 50 },
        /^RECOVERY_INCOMPLETE: STALLED/,
      ],
      [
        "e2e-missing",
        (m: string) =>
          m === "getSignaturesForAddress"
            ? p++ === 0
              ? [sigEntry(7)]
              : []
            : null,
        {},
        /HISTORY_INCOMPLETE/,
      ],
    ] as [string, Handler, Record<string, number>, RegExp][]) {
      const { dir, P, err } = await recoverAgainst(label, handler, acquisition);
      expect(err.message, label).to.match(want);
      expect(psr1VisitorReadProgress(dir).recoveries, label).to.deep.equal([]);
      expect(
        fs
          .readdirSync(P.stateRecipient)
          .filter((f) => f.startsWith("recovery_")),
        label
      ).to.deep.equal([]);
      const transcripts = fs
        .readdirSync(P.evidence)
        .filter((f) => f.startsWith("RPC_recover-r1_"));
      expect(transcripts.length, label).to.equal(1);
      expect(
        fs.readFileSync(path.join(P.evidence, transcripts[0]), "utf8"),
        label
      ).to.include("getSignaturesForAddress");
      // Nothing incomplete can feed a spend or a replay check.
      const e2 = await refusal(() =>
        psr1VisitorAcceptedRecovery(psr1VisitorReadProgress(dir), null, true)
      );
      expect(causeOf(e2), label).to.equal("RECOVERY_REQUIRED");
      const e3 = await refusal(() =>
        psr1VisitorAcceptedRecovery(psr1VisitorReadProgress(dir), "r1", true)
      );
      expect(causeOf(e3), label).to.equal("RECOVERY_NOT_ACCEPTED");
    }
  });

  it("only complete pre-spend recoveries recorded as RECOVERED_AS_EXPECTED are accepted", async () => {
    const p: Psr1VisitorProgress = {
      schema: "psr1-visitor-progress/1",
      d1: null,
      s2: null,
      fund: null,
      recoveries: [
        {
          label: "r1",
          expect: "unspent=20000000;spent=0",
          verdict: "RECOVERED_AS_EXPECTED",
          at: "t",
        },
        {
          label: "r2",
          expect: "unspent=20000000;spent=0",
          verdict: "FAILED",
          at: "t",
        },
        {
          label: "r3",
          expect: "unspent=5000000;spent=1",
          verdict: "RECOVERED_AS_EXPECTED",
          at: "t",
        },
      ],
    };
    expect(psr1VisitorAcceptedRecovery(p, null, true)).to.equal("r1");
    expect(psr1VisitorAcceptedRecovery(p, "r1", true)).to.equal("r1");
    for (const bad of ["r2", "r3", "r9"]) {
      const e = await refusal(() => psr1VisitorAcceptedRecovery(p, bad, true));
      expect(causeOf(e), bad).to.equal("RECOVERY_NOT_ACCEPTED");
    }
    const d = scratch("labels");
    expect(psr1VisitorNextRecoveryLabel(d, { recoveries: [] })).to.equal("r1");
    fs.writeFileSync(path.join(d, "recovery_r1.json"), "{}");
    expect(psr1VisitorNextRecoveryLabel(d, p)).to.equal("r4");
    expect(psr1VisitorDefaultExpectation(false)).to.equal(
      `unspent=${PSR1_VISITOR_AMOUNTS.deposit};spent=0`
    );
    expect(psr1VisitorDefaultExpectation(true)).to.equal(
      `unspent=${PSR1_VISITOR_AMOUNTS.change};spent=1`
    );
  });
});

// ── Closure round 2 (finding 4): LOCK_UNAVAILABLE keeps the operation's history ───────────

describe("visitor demo — missing flock keeps the earlier operation's history (closure, finding 4)", function () {
  this.timeout(240000);
  const CLI = path.join(REPO_ROOT, "scripts/ops/psr1_lite_v1_visitor_demo.ts");
  /** The real CLI as a child process whose PATH holds no flock(1) at all. */
  function runWithoutFlock(args: string[]) {
    const emptyPath = scratch("no-flock-path");
    return childProcess.spawnSync(
      process.execPath,
      ["-r", "ts-node/register", CLI, ...args],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, PATH: emptyPath, TS_NODE_TRANSPILE_ONLY: "1" },
        encoding: "utf8",
        timeout: 120000,
      }
    );
  }
  /** Every file under state/ plus progress.json, by content, to prove the refusal changed nothing. */
  function stateDigest(dir: string): string {
    const out: string[] = [];
    const walk = (d: string) => {
      for (const e of fs
        .readdirSync(d, { withFileTypes: true })
        .sort((a, b) => a.name.localeCompare(b.name))) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else out.push(`${path.relative(dir, p)} ${sha(fs.readFileSync(p))}`);
      }
    };
    walk(path.join(dir, "state"));
    out.push(
      `progress.json ${sha(fs.readFileSync(path.join(dir, "progress.json")))}`
    );
    return out.join("\n");
  }
  const fundState = (pending: boolean) => ({
    schema: "psr1-visitor-fund/2",
    completed: pending
      ? null
      : {
          status: "LANDED",
          attemptId: 1,
          signature: "FUNDSIG",
          slot: "9",
          at: "t",
          observation: { contextSlot: "9", balances: {} },
        },
    attempts: [
      {
        id: 1,
        signature: "FUNDSIG",
        resolution: pending ? null : { status: "LANDED", slot: "9" },
        sends: [
          { at: "t", result: "x" },
          { at: "t", result: "y" },
        ],
      },
    ],
  });
  const cases: {
    name: string;
    cmd: string;
    seed: (P: ReturnType<typeof psr1VisitorPaths>) => void;
    want: RegExp[];
  }[] = [
    {
      name: "deposit, D1 sent but unresolved",
      cmd: "deposit",
      seed: (P) =>
        writeRoleState(P.stateSender, {
          id: "D1#1",
          purpose: "D1",
          coreDigest: "c1",
          envelopes: 1,
          transmissions: 1,
          resolution: null,
        }),
      want: [
        /A transaction of an earlier run of this deposit may already have been sent \(attempt D1#1: 1 signed envelope\(s\), 1 transmission\(s\)\)/,
        /Do not delete state\//,
        /rerun deposit WITHOUT --new-attempt to reconcile that same attempt/,
      ],
    },
    {
      name: "deposit, D1 landed",
      cmd: "deposit",
      seed: (P) =>
        writeRoleState(P.stateSender, {
          id: "D1#1",
          purpose: "D1",
          coreDigest: "c1",
          envelopes: 1,
          transmissions: 1,
          resolution: { status: "LANDED", signature: "SIGD1" },
        }),
      want: [
        /An earlier run of this deposit already LANDED \(attempt D1#1, signature SIGD1\)/,
        /rerun deposit \(without --new-attempt\) to verify it/,
      ],
    },
    {
      name: "spend, S2 sent but unresolved",
      cmd: "spend",
      seed: (P) =>
        writeRoleState(P.stateRecipient, {
          id: "S2#1",
          purpose: "S2",
          coreDigest: "c2",
          envelopes: 1,
          transmissions: 2,
          resolution: null,
        }),
      want: [
        /A transaction of an earlier run of this spend may already have been sent \(attempt S2#1: 1 signed envelope\(s\), 2 transmission\(s\)\)/,
        /rerun spend WITHOUT --new-attempt to reconcile that same attempt/,
      ],
    },
    {
      name: "spend, S2 landed",
      cmd: "spend",
      seed: (P) =>
        writeRoleState(P.stateRecipient, {
          id: "S2#1",
          purpose: "S2",
          coreDigest: "c2",
          envelopes: 1,
          transmissions: 1,
          resolution: { status: "LANDED", signature: "SIGS2" },
        }),
      want: [
        /An earlier run of this spend already LANDED \(attempt S2#1, signature SIGS2\)/,
        /rerun spend \(without --new-attempt\) to verify it/,
      ],
    },
    {
      name: "fund, attempt pending",
      cmd: "fund",
      seed: (P) => fs.writeFileSync(P.fund, JSON.stringify(fundState(true))),
      want: [
        /Funding attempt 1 of an earlier run may already have been sent \(2 transmission record\(s\)\)/,
        /rerun fund \(without --new-attempt\) to reconcile that same attempt/,
      ],
    },
    {
      name: "fund, completed",
      cmd: "fund",
      seed: (P) => fs.writeFileSync(P.fund, JSON.stringify(fundState(false))),
      want: [/Funding is already complete; rerunning fund never pays again/],
    },
  ];
  for (const c of cases)
    it(`${c.name}: this invocation did not proceed, the earlier history and reconciliation advice remain`, async () => {
      const { dir } = await localDemo(`noflock-${c.cmd}`);
      const P = psr1VisitorPaths(dir);
      c.seed(P);
      const before = stateDigest(dir);
      const r = runWithoutFlock([c.cmd, "--dir", dir]);
      expect(r.error, String(r.error)).to.equal(undefined);
      expect(r.status, r.stderr).to.equal(2);
      const lines = r.stderr.trim().split("\n");
      expect(lines[0]).to.match(
        /^REFUSED LOCK_UNAVAILABLE: util-linux flock\(1\) is required/
      );
      const next = lines.find((l) => l.startsWith("NEXT: ")) as string;
      expect(next, r.stderr).to.match(
        /^NEXT: This invocation did not proceed: it needs util-linux flock\(1\) on PATH \(Linux or WSL2\), took no lock, and read, signed and sent nothing\. /
      );
      for (const w of c.want) expect(next, c.name).to.match(w);
      expect(next).to.not.include("Nothing was signed or sent");
      expect(r.stdout).to.equal("");
      // The refusal changed no state: no new attempt, no B15 LOCK, no progress change.
      expect(stateDigest(dir)).to.equal(before);
      expect(fs.existsSync(path.join(P.stateSender, "LOCK"))).to.equal(false);
      expect(fs.existsSync(path.join(P.stateRecipient, "LOCK"))).to.equal(
        false
      );
    });
});

// ── Closure round 2 (finding 5): response bodies are bounded ─────────────────

/** A streaming body that delivers `prefix` (possibly partial JSON) and then never more, nor closes. */
function stallingBody(prefix: string) {
  const state = { cancelled: false, cancelReason: undefined as unknown };
  const body = new ReadableStream<Uint8Array>({
    start(ctrl) {
      if (prefix.length > 0) ctrl.enqueue(new TextEncoder().encode(prefix));
    },
    pull() {
      return new Promise<void>(() => undefined);
    },
    cancel(reason) {
      state.cancelled = true;
      state.cancelReason = reason;
    },
  });
  return { body, state };
}
/** A streaming body delivered in three chunks with real delays, then closed. */
function chunkedBody(text: string) {
  const bytes = new TextEncoder().encode(text);
  const cut = [
    0,
    Math.floor(bytes.length / 3),
    Math.floor((2 * bytes.length) / 3),
    bytes.length,
  ];
  let i = 0;
  return new ReadableStream<Uint8Array>({
    pull(ctrl) {
      return new Promise<void>((resolve) =>
        setTimeout(() => {
          if (i < 3) ctrl.enqueue(bytes.subarray(cut[i], cut[i + 1]));
          if (++i >= 3) ctrl.close();
          resolve();
        }, 3)
      );
    },
  });
}
const activeTimeouts = () =>
  (process as any)
    .getActiveResourcesInfo()
    .filter((x: string) => x === "Timeout").length;
const PROGRAM_ACCOUNT = {
  data: [Buffer.alloc(36).toString("base64"), "base64"],
  executable: true,
  lamports: 1141440,
  owner: LOADER,
  rentEpoch: 0,
  space: 36,
};
/** The answers a B15 recovery prologue and an empty program history need. */
function emptyHistoryResult(method: string, params: any[]): unknown {
  if (method === "getGenesisHash") return LOCAL_GENESIS;
  if (method === "getSlot") return 100;
  if (method === "getAccountInfo")
    return {
      context: { slot: 100 },
      value: params[0] === PSR1_B15_SELECTED.programId ? PROGRAM_ACCOUNT : null,
    };
  if (method === "getSignaturesForAddress") return [];
  return null;
}

describe("visitor demo — response bodies are bounded through B15 (closure, finding 5)", function () {
  this.timeout(60000);

  for (const c of [
    {
      method: "getSignaturesForAddress",
      prefix: '{"jsonrpc":"2.0","id":',
      acquisition: { requestTimeoutMs: 40 },
      want: /^RECOVERY_INCOMPLETE: STALLED: getSignaturesForAddress exceeded 40 ms \(headers or body\)/,
    },
    {
      method: "getGenesisHash",
      prefix: "",
      acquisition: { requestTimeoutMs: 40 },
      want: /^RECOVERY_INCOMPLETE: STALLED: getGenesisHash exceeded 40 ms \(headers or body\)/,
    },
    {
      method: "getGenesisHash",
      prefix: '{"jsonrpc":"2.0","id":"',
      acquisition: { requestTimeoutMs: 600000, deadlineMs: 150 },
      want: /^RECOVERY_INCOMPLETE: DEADLINE: 150 ms elapsed during getGenesisHash \(headers or body\)/,
    },
  ])
    it(`headers then a stalled ${c.prefix ? "partial " : ""}${
      c.method
    } body: bounded, cancelled, recorded, nothing accepted (${
      c.want.source.split(":")[1]
    })`, async () => {
      const { dir } = await localDemo(`body-${c.method}`);
      const P = psr1VisitorPaths(dir);
      fs.writeFileSync(
        P.release,
        "placeholder; recovery does not read the release"
      );
      let stalled: ReturnType<typeof stallingBody> | null = null;
      let stalledSignal: AbortSignal | null = null;
      const original = (globalThis as any).fetch;
      (globalThis as any).fetch = async (_u: unknown, init: any) => {
        const q = JSON.parse(init.body);
        if (q.method === c.method && stalled === null) {
          stalled = stallingBody(c.prefix);
          stalledSignal = init.signal;
          return new Response(stalled.body, {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: q.id,
            result: emptyHistoryResult(q.method, q.params),
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          }
        );
      };
      const timersBefore = activeTimeouts();
      const t0 = Date.now();
      let outcome: "settled" | "unbounded";
      let err: Error | null = null;
      const p = psr1VisitorRecover({
        dir,
        label: null,
        expect: null,
        acquisition: { spacingMs: 0, ...c.acquisition },
      }).then(
        () => undefined,
        (e: Error) => {
          err = e;
        }
      );
      try {
        // The bound is the candidate's own: nothing below ends the stream for it.
        let raceTimer: NodeJS.Timeout | undefined;
        outcome = await Promise.race([
          p.then(() => "settled" as const),
          new Promise<"unbounded">((r) => {
            raceTimer = setTimeout(() => r("unbounded"), 5000);
          }),
        ]);
        clearTimeout(raceTimer); // the test's own guard timer, not the candidate's
      } finally {
        (globalThis as any).fetch = original;
      }
      expect(outcome, "the recovery settled on its own bound").to.equal(
        "settled"
      );
      expect(Date.now() - t0).to.be.below(5000);
      expect(err, "a stalled body must refuse").to.not.equal(null);
      const e = err as unknown as Error & { cause?: string };
      expect(e.cause).to.equal("RECOVERY_INCOMPLETE");
      expect(e.message).to.match(c.want);
      // Cancelled, not merely abandoned.
      expect(
        stalledSignal,
        "the stalled request carried the candidate's signal"
      ).to.not.equal(null);
      expect((stalledSignal as unknown as AbortSignal).aborted).to.equal(true);
      expect(
        (stalled as unknown as ReturnType<typeof stallingBody>).state.cancelled,
        "the body reader was cancelled"
      ).to.equal(true);
      expect(activeTimeouts(), "no request timer left behind").to.be.at.most(
        timersBefore
      );
      // The failed request is retained in the transcript, as an error line for that request.
      const files = fs
        .readdirSync(P.evidence)
        .filter((f) => f.startsWith("RPC_recover-r1_"));
      expect(files.length).to.equal(1);
      const rows = fs
        .readFileSync(path.join(P.evidence, files[0]), "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      const failed = rows.filter((r: any) => typeof r.error === "string");
      expect(failed.length).to.equal(1);
      expect(JSON.parse(failed[0].request.raw).method).to.equal(c.method);
      expect(failed[0].error).to.match(
        /RECOVERY_INCOMPLETE: (STALLED|DEADLINE)/
      );
      if (c.method === "getGenesisHash") expect(rows[0].seq).to.equal(1); // the very first request
      // Nothing was accepted, and nothing can feed a spend or replay check.
      expect(psr1VisitorReadProgress(dir).recoveries).to.deep.equal([]);
      expect(
        fs
          .readdirSync(P.stateRecipient)
          .filter((f) => f.startsWith("recovery_"))
      ).to.deep.equal([]);
      const e2 = await refusal(() =>
        psr1VisitorAcceptedRecovery(psr1VisitorReadProgress(dir), null, true)
      );
      expect(causeOf(e2)).to.equal("RECOVERY_REQUIRED");
      expect(fs.existsSync(path.join(P.stateRecipient, "LOCK"))).to.equal(
        false
      );
    });

  it("successful chunked bodies pass unchanged: same bytes in the transcript, same RPC results, no timer left", async () => {
    const served = new Map<string, string>();
    const inner = async (_u: unknown, init: any) => {
      const q = JSON.parse(init.body);
      const text = JSON.stringify({
        jsonrpc: "2.0",
        id: q.id,
        result:
          q.method === "getSignaturesForAddress" &&
          q.params?.[1]?.before === undefined &&
          !served.has("page1")
            ? [sigEntry(4), sigEntry(5)]
            : emptyHistoryResult(q.method, q.params),
      });
      if (q.method === "getSignaturesForAddress")
        served.set(served.has("page1") ? "page2" : "page1", text);
      else served.set(q.method, text);
      return new Response(chunkedBody(text), {
        status: 200,
        statusText: "OK",
        headers: { "content-type": "application/json", "x-probe": "kept" },
      });
    };
    const acq = psr1VisitorAcquisitionFetch(inner, {
      spacingMs: 0,
      requestTimeoutMs: 2000,
    });
    const direct = await acq("u", {
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "getGenesisHash",
        params: [],
      }),
    });
    expect(direct.status).to.equal(200);
    expect(direct.statusText).to.equal("OK");
    expect(direct.headers.get("x-probe")).to.equal("kept");
    expect(await direct.text()).to.equal(served.get("getGenesisHash"));
    const file = path.join(scratch("chunked-transcript"), "rpc.jsonl");
    const timersBefore = activeTimeouts();
    const conn = new Connection("http://127.0.0.1:1", {
      fetch: psr1B15TranscriptFetch(file, (i: any, o: any) => acq(i, o)) as any,
    });
    const page = await conn.getSignaturesForAddress(
      binding.programId,
      { limit: 1000 },
      "finalized"
    );
    expect(page.map((x) => x.signature)).to.deep.equal([SIG(4), SIG(5)]);
    expect(await conn.getGenesisHash()).to.equal(LOCAL_GENESIS);
    expect(acq.trip()).to.equal(null);
    expect(activeTimeouts()).to.be.at.most(timersBefore);
    const rows = fs
      .readFileSync(file, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(rows.map((r: any) => r.status)).to.deep.equal([200, 200]);
    expect(rows[0].response.raw).to.equal(served.get("page1"));
    expect(rows[1].response.raw).to.equal(served.get("getGenesisHash"));
  });

  it("a complete recovery through B15 over chunked bodies is still accepted", async () => {
    const { dir } = await localDemo("body-normal");
    const P = psr1VisitorPaths(dir);
    fs.writeFileSync(
      P.release,
      "placeholder; recovery does not read the release"
    );
    const original = (globalThis as any).fetch;
    (globalThis as any).fetch = async (_u: unknown, init: any) => {
      const q = JSON.parse(init.body);
      const text = JSON.stringify({
        jsonrpc: "2.0",
        id: q.id,
        result: emptyHistoryResult(q.method, q.params),
      });
      return new Response(chunkedBody(text), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
    let r: any;
    try {
      // An empty history owns nothing: the expectation "no notes" is the complete, correct result.
      r = await psr1VisitorRecover({
        dir,
        label: null,
        expect: "unspent=;spent=0",
        acquisition: { spacingMs: 0, requestTimeoutMs: 2000 },
      });
    } finally {
      (globalThis as any).fetch = original;
    }
    expect(r.verdict).to.equal("RECOVERED_AS_EXPECTED");
    expect(r.owned).to.deep.equal([]);
    expect(r.acquisition.requests).to.be.greaterThan(3);
    expect(
      psr1VisitorReadProgress(dir).recoveries.map((x) => x.verdict)
    ).to.deep.equal(["RECOVERED_AS_EXPECTED"]);
    const files = fs
      .readdirSync(P.evidence)
      .filter((f) => f.startsWith("RPC_recover-r1_"));
    const rows = fs
      .readFileSync(path.join(P.evidence, files[0]), "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(
      rows.every((x: any) => x.status === 200 && typeof x.error === "undefined")
    ).to.equal(true);
  });
});

// ── Finding 6: CI inclusion ──────────────────────────────────────────────────

describe("visitor demo — CI inclusion (finding 6)", () => {
  it("the CI-executed test:zk-indexer script runs this suite without adding a suite token", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8")
    );
    const zk: string = pkg.scripts["test:zk-indexer"];
    expect(zk.endsWith(" && npm run test:psr1-visitor-demo")).to.equal(true);
    const tokens = zk.split(/\s+/).filter((t) => t.endsWith(".ts"));
    expect(tokens.length).to.equal(85);
    expect(tokens[84]).to.equal("tests/psr1_client_conformance.ts");
    expect(tokens).to.not.include("tests/ops_psr1_lite_v1_visitor_demo.ts");
    expect(pkg.scripts["test:psr1-visitor-demo"]).to.equal(
      "mocha -r ts-node/register --extensions ts -t 1000000 tests/ops_psr1_lite_v1_visitor_demo.ts"
    );
    const ci = fs.readFileSync(
      path.join(REPO_ROOT, ".github/workflows/ci.yml"),
      "utf8"
    );
    expect(ci).to.include("run: npm run test:zk-indexer");
  });
});
