// PSR-1 Lite V1 — visitor demo CLI: one disposable D1 deposit → recipient recovery → S2 spend
// (settle + change) → second recovery against the SELECTED devnet deployment, using only the
// visitor's own freshly generated credentials, recipient secret and state.
//
// WHAT IS DELEGATED. The B15 tool (psr1_lite_v1_devnet_transfer.ts, unchanged) makes every decision
// of these operations: `recipient-keygen` (inside init), `verify --phase post-provision` (status and
// the pre-send preflights), `sender-deposit` (deposit), `recipient-recover` (recover),
// `recipient-spend` (spend) and `recipient-replay-check` (replay-check). Its rules apply unchanged:
// the pinned target, finalized floors, fresh re-verification before every signature and send,
// durable attempts persisted before any envelope leaves the process, identical-bytes
// retransmission, --new-attempt only after RESOLVED_FAILED, landed-effect verification and the
// recovery ingress.
//
// WHAT THIS WRAPPER OWNS (and B15 does not establish): the demo directory and its keys (init); the
// release bytes (release); proving-artifact installation and the pre-proof artifact gate
// (install-artifacts, check-artifacts); funding (fund: one operation from the visitor's own funder,
// reconciled against a finalized floor and terminal once complete); the demo lock (an flock(2)
// lock, util-linux flock(1), held for every mutating command); stale B15 lock removal (unlock); the
// recovery acquisition bounds (pacing, request/signature/deadline budgets, per-request stall
// timeout, nonadvancing-pagination detection); the progress mirror that refuses to continue when a
// role's attempt state has gone missing; and phase-aware refusal guidance.
//
// NOTHING HERE WEAKENS A B15 CHECK. The demo directory must lie outside the checkout so the B15
// source check (O-1, clean tree) holds; an incomplete history is still a refusal.
//
// Never prints or writes a secret key, the recipient secret, a note opening or a witness to the
// terminal or to the evidence directory. Keys and the secret live under <dir>/keys (0700/0600);
// recovered openings stay in <dir>/state/recipient (0600), written by the B15 tool.

import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import {
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";

import {
  PSR1_LITE_V1_CIRCUIT_NAME,
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_MANIFEST_PATH,
  assertPsr1VkShape,
  comparePsr1ArtifactDigestsPartial,
  inspectPsr1ProvingKey,
  loadPsr1ArtifactManifest,
} from "../../lib/psr1/artifact_manifest";
import type { Psr1ArtifactManifest } from "../../lib/psr1/artifact_manifest";
import {
  PSR1_B15_PUBLIC_GENESIS,
  PSR1_B15_SELECTED,
  Psr1B15Refusal,
  psr1B15AssertSelectedTarget,
  psr1B15Main,
  psr1B15ParseBudget,
  psr1B15ParseRecord,
  psr1B15TranscriptFetch,
} from "./psr1_lite_v1_devnet_transfer";

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const UPGRADEABLE_LOADER = new PublicKey(
  "BPFLoaderUpgradeab1e11111111111111111111111"
);

// ── Pinned demo constants ────────────────────────────────────────────────────

export const PSR1_VISITOR_SCHEMA = "psr1-visitor-demo/1";
export const PSR1_VISITOR_PROGRESS_SCHEMA = "psr1-visitor-progress/1";
export const PSR1_VISITOR_FUND_SCHEMA = "psr1-visitor-fund/2";
const RECORD_SCHEMA = "psr1-b15-devnet-deployment-record/1";
const BUDGET_SCHEMA = "psr1-b15-budget/1";

/** The selected deployment's public endpoint default and its canonical lookup table (README §5). */
export const PSR1_VISITOR_DEVNET = Object.freeze({
  rpcUrl: "https://api.devnet.solana.com",
  alt: "85Vz8dqrkGevNwztESLPWgRKQ3tNS8tH4JcTVfeVHVcN",
});

/** Byte length of the selected release whose SHA-256 is PSR1_B15_SELECTED.releaseArtifactSha256. */
export const PSR1_VISITOR_RELEASE_BYTES = 669464;

/** The demonstrated flow: D1 admits 20,000,000; S2 settles 15,000,000 and keeps 5,000,000. */
export const PSR1_VISITOR_AMOUNTS = Object.freeze({
  deposit: 20000000n,
  settle: 15000000n,
  change: 5000000n,
});
export const PSR1_VISITOR_WINDOW_SLOTS = 300n;

/**
 * What the ONE funding operation pays each role account up to, and what a send step requires
 * first. The depositor pays only the deposit (the fee payer pays fees and rent): 25,000,000
 * leaves 5,000,000, above the rent-exempt minimum of an empty account. A payer pays its fee and
 * the rent of the PDAs its transition creates (D1: a 244-byte record; S2: an 8-byte marker and a
 * 244-byte record). Funding is not a replenishment service: once complete it never pays again.
 */
export const PSR1_VISITOR_FUNDING = Object.freeze({
  depositor: 25000000n,
  senderPayer: 10000000n,
  recipientPayer: 10000000n,
});
export const PSR1_VISITOR_MINIMUM = Object.freeze({
  depositor: 21000000n,
  senderPayer: 5000000n,
  recipientPayer: 5000000n,
});

/** Recovery acquisition bounds (recover). Exhaustion is a refusal, never a partial result. */
export const PSR1_VISITOR_ACQUISITION_DEFAULTS = Object.freeze({
  spacingMs: 3000,
  maxRetryAfterMs: 60000,
  maxRequests: 20000,
  maxSignatures: 200000,
  deadlineMs: 30 * 60 * 1000,
  requestTimeoutMs: 120 * 1000,
});

export interface Psr1VisitorAcquisitionOptions {
  spacingMs?: number;
  maxRetryAfterMs?: number;
  maxRequests?: number;
  maxSignatures?: number;
  deadlineMs?: number;
  requestTimeoutMs?: number;
}

/**
 * The proving release assets. Their SHA-256 values are NOT restated here: each is read from the
 * tracked artifact manifest field named below, so a published asset is admitted only at the
 * digest the accepted manifest records. `install` is relative to the directory of the manifest's
 * recorded proving-key location (the B15 prover reads the wasm and verification key next to it).
 */
export const PSR1_VISITOR_RELEASE_ASSETS: readonly {
  readonly asset: string;
  readonly manifestField:
    | "proving_key_hash_sha256"
    | "wasm_hash_sha256"
    | "verification_key_hash_sha256"
    | "r1cs_hash_sha256";
  readonly bytes: number;
  readonly install: string;
}[] = Object.freeze([
  {
    asset: `${PSR1_LITE_V1_CIRCUIT_NAME}_final.zkey`,
    manifestField: "proving_key_hash_sha256",
    bytes: 38238206,
    install: "final.zkey",
  },
  {
    asset: `${PSR1_LITE_V1_CIRCUIT_NAME}.wasm`,
    manifestField: "wasm_hash_sha256",
    bytes: 6171307,
    install: `${PSR1_LITE_V1_CIRCUIT_NAME}_js/${PSR1_LITE_V1_CIRCUIT_NAME}.wasm`,
  },
  {
    asset: `${PSR1_LITE_V1_CIRCUIT_NAME}_verification_key.json`,
    manifestField: "verification_key_hash_sha256",
    bytes: 2922,
    install: "verification_key.json",
  },
  {
    asset: `${PSR1_LITE_V1_CIRCUIT_NAME}.r1cs`,
    manifestField: "r1cs_hash_sha256",
    bytes: 21675340,
    install: `${PSR1_LITE_V1_CIRCUIT_NAME}.r1cs`,
  },
] as const);

// ── Refusals ─────────────────────────────────────────────────────────────────

export class Psr1VisitorRefusal extends Error {
  readonly cause: string;
  constructor(cause: string, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1VisitorRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1VisitorRefusal.prototype);
  }
}
function refuse(cause: string, detail: string): never {
  throw new Psr1VisitorRefusal(cause, detail);
}

const sha256Hex = (b: Uint8Array | string): string =>
  crypto.createHash("sha256").update(b).digest("hex");
const nowIso = (): string => new Date().toISOString();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const stampOf = (): string => nowIso().replace(/[-:.]/g, "");

function sha256OfFileStream(p: string): string {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(p, "r");
  try {
    const buf = Buffer.allocUnsafe(1 << 20);
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

/** fsync a directory, so a just-created or just-renamed entry in it is durable. */
function fsyncDir(dir: string) {
  const fd = fs.openSync(dir, "r");
  try {
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/** Exclusive create, fsync the file, then its directory; mode as given. */
function writeExclusive(p: string, text: string | Uint8Array, mode: number) {
  const fd = fs.openSync(p, "wx", mode);
  try {
    const bytes = typeof text === "string" ? Buffer.from(text, "utf8") : text;
    fs.writeSync(fd, bytes, 0, bytes.length);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fsyncDir(path.dirname(p));
}

/** Atomic replace: exclusive temp, fsync, rename, fsync the parent directory (B15's discipline). */
export function psr1VisitorWriteAtomicJson(
  p: string,
  value: unknown,
  mode: number
) {
  const tmp = `${p}.tmp-${process.pid}`;
  const fd = fs.openSync(tmp, "wx", mode);
  try {
    fs.writeSync(fd, JSON.stringify(value, null, 1) + "\n");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, p);
  fsyncDir(path.dirname(p));
}
const writeAtomicJson = psr1VisitorWriteAtomicJson;

function mkdirPrivate(p: string) {
  fs.mkdirSync(p, { mode: 0o700 });
  fs.chmodSync(p, 0o700);
}

// ── The demo lock ────────────────────────────────────────────────────────────
//
// One exclusive flock(2) lock per demo directory, on `<dir>/.visitor.lock`, which is created once
// and NEVER unlinked, so no holder's lock can be removed by anyone. The lock is taken through
// util-linux flock(1) on a descriptor inherited from this process: flock(2) locks belong to the
// open file description, so the lock stays held by this process after the helper exits and is
// released when this process closes the descriptor or dies. Descriptors opened by Node carry
// O_CLOEXEC, so no other child (the prover's snarkjs processes included) keeps the lock.
// Platform prerequisite: Linux (or WSL2) with util-linux flock(1) on PATH.
//
// Every mutating command (release, fund, deposit, recover, spend, replay-check, unlock) holds this
// lock for its whole duration, including the in-process B15 call and the B15 state LOCK files that
// call creates and removes; `unlock` removes a stale B15 LOCK only while holding it.

export interface Psr1VisitorLock {
  readonly path: string;
  release(): void;
}

export function psr1VisitorAcquireLock(
  lockPath: string,
  flockBin = "flock"
): Psr1VisitorLock {
  let fd: number;
  try {
    fd = fs.openSync(
      lockPath,
      fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW,
      0o600
    );
  } catch (e: unknown) {
    refuse(
      "LOCK_UNAVAILABLE",
      `cannot open ${lockPath}: ${(e as Error)?.message ?? e}`
    );
  }
  const r = childProcess.spawnSync(
    flockBin,
    ["--exclusive", "--nonblock", "--conflict-exit-code", "75", "3"],
    { stdio: ["ignore", "ignore", "pipe", fd], timeout: 30000 }
  );
  if (r.status !== 0) {
    fs.closeSync(fd);
    if (r.status === 75)
      refuse(
        "STATE_LOCKED",
        `another command is running on this demo directory (${lockPath} is held); wait for it to finish`
      );
    refuse(
      "LOCK_UNAVAILABLE",
      r.error
        ? `util-linux flock(1) is required (Linux or WSL2): ${r.error.message}`
        : `flock exited with ${r.status}: ${String(r.stderr ?? "").trim()}`
    );
  }
  let released = false;
  return {
    path: lockPath,
    release: () => {
      if (released) return;
      released = true;
      fs.closeSync(fd);
    },
  };
}

export const psr1VisitorDemoLockPath = (dir: string): string =>
  path.join(path.resolve(dir), ".visitor.lock");

export async function psr1VisitorWithDemoLock<T>(
  dir: string,
  fn: () => Promise<T> | T,
  flockBin?: string
): Promise<T> {
  psr1VisitorLoadDemo(dir);
  const lock = psr1VisitorAcquireLock(psr1VisitorDemoLockPath(dir), flockBin);
  try {
    return await fn();
  } finally {
    lock.release();
  }
}

// ── The demo directory ───────────────────────────────────────────────────────

export interface Psr1VisitorDemo {
  readonly schema: string;
  readonly cluster: "devnet" | "local";
  readonly rpcUrl: string;
  readonly expectedGenesisHash: string;
  readonly programId: string;
  readonly chainId: string;
  readonly alt: string;
  readonly accounts: {
    readonly funder: string;
    readonly depositor: string;
    readonly senderPayer: string;
    readonly recipientPayer: string;
    readonly settle: string;
  };
  readonly recipientOwn: string;
  readonly createdAt: string;
}

/** Every path of a demo directory; nothing outside it except the artifact store is written. */
export function psr1VisitorPaths(dir: string) {
  const d = path.resolve(dir);
  return Object.freeze({
    dir: d,
    demo: path.join(d, "demo.json"),
    record: path.join(d, "record.json"),
    budgetDir: path.join(d, "budget"),
    progress: path.join(d, "progress.json"),
    keys: path.join(d, "keys"),
    keysFunder: path.join(d, "keys", "funder"),
    keysSender: path.join(d, "keys", "sender"),
    keysRecipient: path.join(d, "keys", "recipient"),
    state: path.join(d, "state"),
    stateFunder: path.join(d, "state", "funder"),
    stateSender: path.join(d, "state", "sender"),
    stateRecipient: path.join(d, "state", "recipient"),
    fund: path.join(d, "state", "funder", "fund.json"),
    evidence: path.join(d, "evidence"),
    releaseDir: path.join(d, "release"),
    release: path.join(d, "release", "shielded_pool_anchor.so"),
  });
}
type Paths = ReturnType<typeof psr1VisitorPaths>;

/** A demo directory inside the checkout would make the B15 clean-source check (O-1) fail. */
export function psr1VisitorAssertOutsideRepo(
  dir: string,
  repoRoot = REPO_ROOT
) {
  const rel = path.relative(path.resolve(repoRoot), path.resolve(dir));
  if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel)))
    refuse(
      "DEMO_DIR_IN_REPOSITORY",
      "the demo directory must be outside the repository checkout (the B15 tool requires a clean checkout)"
    );
}

function writeKeypair(dir: string, name: string): PublicKey {
  const kp = Keypair.generate();
  writeExclusive(
    path.join(dir, `${name}.json`),
    JSON.stringify(Array.from(kp.secretKey)),
    0o600
  );
  return kp.publicKey;
}

function loadKeypairFile(p: string): Keypair {
  const st = fs.lstatSync(p);
  if (!st.isFile() || (st.mode & 0o077) !== 0)
    refuse(
      "KEY_CUSTODY",
      `${path.basename(p)} must be a regular file of mode 0600`
    );
  const arr = JSON.parse(fs.readFileSync(p, "utf8"));
  if (!Array.isArray(arr) || arr.length !== 64)
    refuse("KEY_CUSTODY", `${path.basename(p)} is not a 64-byte secret key`);
  return Keypair.fromSecretKey(Uint8Array.from(arr));
}

export function psr1VisitorLoadDemo(dir: string): Psr1VisitorDemo {
  const P = psr1VisitorPaths(dir);
  let d: any;
  try {
    d = JSON.parse(fs.readFileSync(P.demo, "utf8"));
  } catch {
    refuse(
      "DEMO_DIR",
      `${P.dir} is not an initialized demo directory (run init)`
    );
  }
  if (d?.schema !== PSR1_VISITOR_SCHEMA)
    refuse("DEMO_DIR", `unknown demo schema in ${P.demo}`);
  return d as Psr1VisitorDemo;
}

/** The B15 deployment record for this demo (exact key set; the release path is the demo's). */
export function psr1VisitorRecord(o: {
  cluster: "devnet" | "local";
  rpcUrl: string;
  genesis: string;
  chainId: string;
  releasePath: string;
}): string {
  return JSON.stringify({
    schema: RECORD_SCHEMA,
    cluster: o.cluster,
    rpcUrl: o.rpcUrl,
    expectedGenesisHash: o.genesis,
    programId: PSR1_B15_SELECTED.programId,
    releaseArtifactPath: o.releasePath,
    releaseArtifactSha256: PSR1_B15_SELECTED.releaseArtifactSha256,
    chainId: o.chainId,
    shardIds: [...PSR1_B15_SELECTED.shardIds],
    operator: PSR1_B15_SELECTED.operator,
  });
}

// ── Progress: a non-secret mirror of terminal and seen operation identities ──
//
// It lives outside state/ on purpose: if a role's state directory is lost or replaced while the
// mirror still names an attempt, the role's command refuses (STATE_MISSING / STATE_MISMATCH)
// instead of letting B15 see "no prior attempt" and build a second deposit or spend.

export interface Psr1VisitorOpRecord {
  readonly attemptId: string;
  readonly coreDigest: string | null;
  readonly status: string;
  readonly signature: string | null;
}
export interface Psr1VisitorProgress {
  schema: string;
  d1: Psr1VisitorOpRecord | null;
  s2: Psr1VisitorOpRecord | null;
  fund: { status: string; signature: string | null; attempts: number } | null;
  recoveries: { label: string; expect: string; verdict: string; at: string }[];
}

export function psr1VisitorReadProgress(dir: string): Psr1VisitorProgress {
  const P = psr1VisitorPaths(dir);
  let p: any;
  try {
    p = JSON.parse(fs.readFileSync(P.progress, "utf8"));
  } catch {
    refuse(
      "STATE_MISSING",
      `${P.progress} is missing or unreadable; restore the whole demo directory from your backup`
    );
  }
  if (
    p?.schema !== PSR1_VISITOR_PROGRESS_SCHEMA ||
    !Array.isArray(p.recoveries)
  )
    refuse("STATE_SCHEMA", `unknown progress schema in ${P.progress}`);
  return p as Psr1VisitorProgress;
}

function writeProgress(dir: string, p: Psr1VisitorProgress) {
  writeAtomicJson(psr1VisitorPaths(dir).progress, p, 0o600);
}

/** The latest attempt of a purpose in a B15 role state file, read only. */
export function psr1VisitorAttemptOf(
  stateDir: string,
  purpose: string
): {
  id: string;
  status: string;
  signature: string | null;
  coreDigest: string | null;
  envelopes: number;
  transmissions: number;
  attempts: number;
} | null {
  const p = path.join(stateDir, "state.json");
  if (!fs.existsSync(p)) return null;
  const s = JSON.parse(fs.readFileSync(p, "utf8"));
  const a = (s.attempts as any[]).filter((x) => x.purpose === purpose);
  if (a.length === 0) return null;
  const last = a[a.length - 1];
  return {
    id: last.id,
    status: last.resolution?.status ?? "UNRESOLVED",
    signature: last.resolution?.signature ?? null,
    coreDigest: last.coreDigest ?? null,
    envelopes: (last.envelopes ?? []).length,
    transmissions: (last.envelopes ?? []).reduce(
      (n: number, e: any) => n + (e.transmissions ?? []).length,
      0
    ),
    attempts: a.length,
  };
}

/**
 * Refuse when the mirror names an attempt for this purpose but the role state no longer carries
 * it (state lost, replaced or restored from another directory). The B15 state alone decides
 * everything else.
 */
export function psr1VisitorAssertStateRetained(
  dir: string,
  purpose: "D1" | "S2"
) {
  const P = psr1VisitorPaths(dir);
  const progress = psr1VisitorReadProgress(dir);
  const want = purpose === "D1" ? progress.d1 : progress.s2;
  if (want === null) return;
  const stateDir = purpose === "D1" ? P.stateSender : P.stateRecipient;
  let got: ReturnType<typeof psr1VisitorAttemptOf>;
  try {
    got = psr1VisitorAttemptOf(stateDir, purpose);
  } catch {
    refuse(
      "STATE_MISSING",
      `${stateDir}/state.json is unreadable; restore the demo directory from your backup`
    );
  }
  if (got === null)
    refuse(
      "STATE_MISSING",
      `progress.json records ${purpose} attempt ${want.attemptId} (${want.status}) but ${stateDir} has no ${purpose} attempt; restore the whole demo directory from your backup — running this step without that state could repeat it`
    );
  const s = got as NonNullable<typeof got>;
  const sameId =
    s.id === want.attemptId ||
    // A later attempt after a recorded RESOLVED_FAILED is legitimate (--new-attempt).
    (want.status === "RESOLVED_FAILED" &&
      s.attempts > Number(want.attemptId.split("#")[1]));
  if (
    !sameId ||
    (want.coreDigest !== null &&
      s.id === want.attemptId &&
      s.coreDigest !== want.coreDigest) ||
    (want.signature !== null &&
      s.id === want.attemptId &&
      s.signature !== want.signature)
  )
    refuse(
      "STATE_MISMATCH",
      `progress.json records ${purpose} ${want.attemptId} ${want.status} ${
        want.signature ?? ""
      } but the state holds ${s.id} ${s.status} ${
        s.signature ?? ""
      }; restore the matching backup`
    );
}

function mirrorAttempt(dir: string, purpose: "D1" | "S2") {
  const P = psr1VisitorPaths(dir);
  const a = psr1VisitorAttemptOf(
    purpose === "D1" ? P.stateSender : P.stateRecipient,
    purpose
  );
  if (a === null) return;
  const progress = psr1VisitorReadProgress(dir);
  const rec: Psr1VisitorOpRecord = {
    attemptId: a.id,
    coreDigest: a.coreDigest,
    status: a.status,
    signature: a.signature,
  };
  if (purpose === "D1") progress.d1 = rec;
  else progress.s2 = rec;
  writeProgress(dir, progress);
}

/** Mirror after a B15 call; a mirror failure never masks the call's own outcome. */
function mirrorQuietly(dir: string, purpose: "D1" | "S2") {
  try {
    mirrorAttempt(dir, purpose);
  } catch (e: unknown) {
    process.stderr.write(
      `WARNING: progress.json was not updated for ${purpose}: ${
        (e as Error)?.message ?? e
      }\n`
    );
  }
}

// ── init ─────────────────────────────────────────────────────────────────────

export async function psr1VisitorInit(o: {
  dir: string;
  cluster: string;
  rpcUrl: string | null;
  chainId: string | null;
  alt: string | null;
  readGenesis?: (rpcUrl: string) => Promise<string>;
}) {
  if (o.cluster !== "devnet" && o.cluster !== "local")
    refuse("USAGE", "--cluster is devnet or local");
  const cluster = o.cluster as "devnet" | "local";
  const P = psr1VisitorPaths(o.dir);
  psr1VisitorAssertOutsideRepo(P.dir);
  if (fs.existsSync(P.dir) && fs.readdirSync(P.dir).length !== 0)
    refuse(
      "DEMO_DIR",
      `${P.dir} exists and is not empty; use a fresh directory`
    );
  let rpcUrl: string;
  let chainId: string;
  let alt: string;
  let genesis: string;
  if (cluster === "devnet") {
    if (o.chainId !== null || o.alt !== null)
      refuse("USAGE", "--chain-id and --alt are pinned for devnet");
    rpcUrl = o.rpcUrl ?? PSR1_VISITOR_DEVNET.rpcUrl;
    chainId = PSR1_B15_SELECTED.chainId;
    alt = PSR1_VISITOR_DEVNET.alt;
    genesis = PSR1_B15_SELECTED.genesisHash;
  } else {
    if (o.rpcUrl === null || o.chainId === null || o.alt === null)
      refuse("USAGE", "a local rehearsal needs --rpc, --chain-id and --alt");
    rpcUrl = o.rpcUrl;
    chainId = o.chainId;
    alt = o.alt;
    const read =
      o.readGenesis ?? ((u: string) => new Connection(u).getGenesisHash());
    genesis = await read(rpcUrl);
  }
  try {
    new PublicKey(alt);
  } catch {
    refuse("USAGE", "--alt is not a public key");
  }
  // The record is admitted by the B15 parser and target gate before anything is written.
  const recordText = psr1VisitorRecord({
    cluster,
    rpcUrl,
    genesis,
    chainId,
    releasePath: P.release,
  });
  const record = psr1B15ParseRecord(recordText);
  psr1B15AssertSelectedTarget(record, genesis, cluster === "local");

  if (!fs.existsSync(P.dir))
    fs.mkdirSync(P.dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(P.dir, 0o700);
  for (const d of [
    P.keys,
    P.keysFunder,
    P.keysSender,
    P.keysRecipient,
    P.state,
    P.stateFunder,
    P.stateSender,
    P.stateRecipient,
    P.evidence,
    P.releaseDir,
    P.budgetDir,
  ])
    mkdirPrivate(d);
  const funder = writeKeypair(P.keysFunder, "funder");
  const depositor = writeKeypair(P.keysSender, "sender");
  const senderPayer = writeKeypair(P.keysSender, "payer");
  const recipientPayer = writeKeypair(P.keysRecipient, "payer");
  const settle = writeKeypair(P.keysRecipient, "settle");
  // The recipient secret is generated by the B15 tool itself (uniform scalar, 0600, exclusive).
  const kg = (
    await psr1B15Main(["recipient-keygen", "--keys", P.keysRecipient])
  ).out as { own: string };
  const demo: Psr1VisitorDemo = {
    schema: PSR1_VISITOR_SCHEMA,
    cluster,
    rpcUrl,
    expectedGenesisHash: genesis,
    programId: PSR1_B15_SELECTED.programId,
    chainId,
    alt,
    accounts: {
      funder: funder.toBase58(),
      depositor: depositor.toBase58(),
      senderPayer: senderPayer.toBase58(),
      recipientPayer: recipientPayer.toBase58(),
      settle: settle.toBase58(),
    },
    recipientOwn: kg.own,
    createdAt: nowIso(),
  };
  writeExclusive(P.record, recordText, 0o600);
  writeExclusive(P.demo, JSON.stringify(demo, null, 1) + "\n", 0o600);
  const progress: Psr1VisitorProgress = {
    schema: PSR1_VISITOR_PROGRESS_SCHEMA,
    d1: null,
    s2: null,
    fund: null,
    recoveries: [],
  };
  writeAtomicJson(P.progress, progress, 0o600);
  writeExclusive(psr1VisitorDemoLockPath(P.dir), "", 0o600);
  return demo;
}

// ── RPC capture for wrapper-owned operations ─────────────────────────────────

/** A connection whose JSON-RPC traffic is appended to evidence/RPC_<label>_<stamp>.jsonl. */
function capturedConnection(
  demo: Psr1VisitorDemo,
  P: Paths,
  label: string,
  commitment: "finalized" | "confirmed"
): Connection {
  const file = path.join(P.evidence, `RPC_${label}_${stampOf()}.jsonl`);
  return new Connection(demo.rpcUrl, {
    commitment,
    fetch: psr1B15TranscriptFetch(file, (i, o) =>
      (globalThis as any).fetch(i, o)
    ) as any,
  });
}

// ── release ──────────────────────────────────────────────────────────────────

/**
 * The selected release from an upgradeable ProgramData account: the loader header (state 3),
 * the pinned-length payload at offset 45 with the pinned SHA-256, and a zero tail. The B15
 * verifier repeats the full T-3 comparison against the live account before every send.
 */
export function psr1VisitorExtractRelease(programData: Uint8Array): Buffer {
  const d = Buffer.from(programData);
  if (d.length < 45 + PSR1_VISITOR_RELEASE_BYTES || d.readUInt32LE(0) !== 3)
    refuse(
      "RELEASE_MISMATCH",
      "the ProgramData account is not an upgradeable program's data"
    );
  const payload = d.subarray(45, 45 + PSR1_VISITOR_RELEASE_BYTES);
  if (!d.subarray(45 + PSR1_VISITOR_RELEASE_BYTES).every((b) => b === 0))
    refuse(
      "RELEASE_MISMATCH",
      "the deployed program is longer than the selected release"
    );
  const got = sha256Hex(payload);
  if (got !== PSR1_B15_SELECTED.releaseArtifactSha256)
    refuse(
      "RELEASE_MISMATCH",
      `the deployed program's SHA-256 ${got} is not the selected ${PSR1_B15_SELECTED.releaseArtifactSha256}`
    );
  return Buffer.from(payload);
}

async function assertGenesis(
  conn: { getGenesisHash(): Promise<string> },
  demo: Psr1VisitorDemo
) {
  const g = await conn.getGenesisHash();
  if (g !== demo.expectedGenesisHash)
    refuse(
      "CLUSTER_MISMATCH",
      `the RPC genesis ${g} is not the demo's ${demo.expectedGenesisHash}`
    );
  if (demo.cluster === "devnet" && g !== PSR1_B15_PUBLIC_GENESIS.devnet)
    refuse("CLUSTER_MISMATCH", "a devnet demo must run against devnet");
  if (
    demo.cluster === "local" &&
    Object.values(PSR1_B15_PUBLIC_GENESIS).includes(g)
  )
    refuse(
      "CLUSTER_MISMATCH",
      "a local rehearsal must not run against a public cluster"
    );
}

export async function psr1VisitorRelease(o: {
  dir: string;
  fromFile: string | null;
  connection?: Connection;
}) {
  return psr1VisitorWithDemoLock(o.dir, async () => {
    const demo = psr1VisitorLoadDemo(o.dir);
    const P = psr1VisitorPaths(o.dir);
    let bytes: Buffer;
    let source: string;
    if (o.fromFile !== null) {
      bytes = fs.readFileSync(o.fromFile);
      if (
        bytes.length !== PSR1_VISITOR_RELEASE_BYTES ||
        sha256Hex(bytes) !== PSR1_B15_SELECTED.releaseArtifactSha256
      )
        refuse(
          "RELEASE_MISMATCH",
          `${o.fromFile} is not the selected release (${
            bytes.length
          } B, sha256 ${sha256Hex(bytes)})`
        );
      source = "local file";
    } else {
      const conn =
        o.connection ?? capturedConnection(demo, P, "release", "finalized");
      await assertGenesis(conn, demo);
      const program = new PublicKey(demo.programId);
      const prog = await conn.getAccountInfoAndContext(program, {
        commitment: "finalized",
      });
      const pv = prog.value;
      if (
        pv === null ||
        !pv.executable ||
        !pv.owner.equals(UPGRADEABLE_LOADER) ||
        pv.data.length !== 36 ||
        pv.data.readUInt32LE(0) !== 2
      )
        refuse(
          "RELEASE_MISMATCH",
          `${program.toBase58()} is not an upgradeable program`
        );
      const programData = new PublicKey(pv.data.subarray(4, 36));
      const pd = await conn.getAccountInfoAndContext(programData, {
        commitment: "finalized",
        minContextSlot: prog.context.slot,
      });
      if (pd.context.slot < prog.context.slot)
        refuse("RPC_SCHEMA", "the ProgramData read is below its floor");
      if (pd.value === null || !pd.value.owner.equals(UPGRADEABLE_LOADER))
        refuse(
          "RELEASE_MISMATCH",
          "the ProgramData account is absent or foreign"
        );
      bytes = psr1VisitorExtractRelease(pd.value.data);
      source = `ProgramData ${programData.toBase58()} at finalized context ${
        pd.context.slot
      }`;
    }
    if (fs.existsSync(P.release)) {
      if (
        sha256OfFileStream(P.release) !==
        PSR1_B15_SELECTED.releaseArtifactSha256
      )
        refuse(
          "RELEASE_MISMATCH",
          `${P.release} exists with other content; remove it by hand`
        );
      return {
        command: "release",
        release: P.release,
        sha256: PSR1_B15_SELECTED.releaseArtifactSha256,
        source,
        written: false,
      };
    }
    writeExclusive(P.release, bytes, 0o644);
    return {
      command: "release",
      release: P.release,
      sha256: sha256Hex(bytes),
      source,
      written: true,
    };
  });
}

// ── Proving artifacts ────────────────────────────────────────────────────────

export interface Psr1VisitorAsset {
  readonly asset: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly install: string;
}

/** The asset table bound to a manifest: names, pinned sizes, the manifest's digests. */
export function psr1VisitorAssetTable(
  manifest: Psr1ArtifactManifest
): Psr1VisitorAsset[] {
  return PSR1_VISITOR_RELEASE_ASSETS.map((a) => ({
    asset: a.asset,
    sha256: manifest[a.manifestField] as string,
    bytes: a.bytes,
    install: a.install,
  }));
}

/** The installed-artifact directory: the manifest's recorded proving-key location's parent. */
export function psr1VisitorStoreDir(manifest: Psr1ArtifactManifest): string {
  return path.dirname(inspectPsr1ProvingKey(manifest, undefined).location);
}

/**
 * Install release assets from `from` into `storeDir`. EVERY source is admitted (regular file,
 * not a link, pinned size, manifest digest) before ANY byte is written. An existing destination is
 * kept only when digest-equal and is never overwritten. Each copy is written to an exclusive temp
 * file, re-hashed, then linked into place without clobbering.
 */
export function psr1VisitorInstallArtifacts(o: {
  from: string;
  storeDir: string;
  assets: readonly Psr1VisitorAsset[];
}) {
  const plan: {
    a: Psr1VisitorAsset;
    src: string;
    dst: string;
    present: boolean;
  }[] = [];
  for (const a of o.assets) {
    const src = path.join(o.from, a.asset);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(src);
    } catch {
      refuse("ARTIFACT_MISSING", `${a.asset} is not in ${o.from}`);
    }
    if (!st.isFile())
      refuse("ARTIFACT_INVALID", `${a.asset} is not a regular file`);
    if (st.size !== a.bytes)
      refuse(
        "ARTIFACT_DIGEST_MISMATCH",
        `${a.asset}: ${st.size} B, expected ${a.bytes} B`
      );
    const got = sha256OfFileStream(src);
    if (got !== a.sha256)
      refuse(
        "ARTIFACT_DIGEST_MISMATCH",
        `${a.asset}: sha256 ${got}, expected ${a.sha256}`
      );
    const dst = path.join(o.storeDir, a.install);
    let present = false;
    if (fs.existsSync(dst)) {
      if (!fs.lstatSync(dst).isFile() || sha256OfFileStream(dst) !== a.sha256)
        refuse(
          "ARTIFACT_CONFLICT",
          `${dst} exists with other content; it is never overwritten — move it aside by hand`
        );
      present = true;
    }
    plan.push({ a, src, dst, present });
  }
  const rows: {
    asset: string;
    installedAt: string;
    sha256: string;
    action: string;
  }[] = [];
  for (const p of plan) {
    if (!p.present) {
      fs.mkdirSync(path.dirname(p.dst), { recursive: true, mode: 0o700 });
      const tmp = `${p.dst}.partial-${process.pid}`;
      const fdIn = fs.openSync(p.src, "r");
      const fdOut = fs.openSync(tmp, "wx", 0o600);
      try {
        const buf = Buffer.allocUnsafe(1 << 20);
        for (;;) {
          const n = fs.readSync(fdIn, buf, 0, buf.length, null);
          if (n === 0) break;
          fs.writeSync(fdOut, buf, 0, n);
        }
        fs.fsyncSync(fdOut);
      } finally {
        fs.closeSync(fdIn);
        fs.closeSync(fdOut);
      }
      try {
        if (sha256OfFileStream(tmp) !== p.a.sha256)
          refuse(
            "ARTIFACT_COPY",
            `${p.a.asset}: the copy does not hash to the admitted digest`
          );
        fs.linkSync(tmp, p.dst); // fails if the destination appeared meanwhile
      } finally {
        fs.unlinkSync(tmp);
      }
      fsyncDir(path.dirname(p.dst));
    }
    rows.push({
      asset: p.a.asset,
      installedAt: p.dst,
      sha256: p.a.sha256,
      action: p.present ? "ALREADY_INSTALLED" : "INSTALLED",
    });
  }
  return rows;
}

/**
 * The B15 prover's own gate, run before any RPC or proof: the five runtime artifacts (circuit
 * source in the checkout; r1cs, wasm, proving key and verification key in the store) each
 * digest-equal to the manifest, the proving key usable at its recorded location, the VK shape.
 */
export function psr1VisitorCheckArtifacts(
  o: {
    manifestPath?: string;
    storeDir?: string;
  } = {}
) {
  const manifestPath =
    o.manifestPath ?? path.join(REPO_ROOT, PSR1_LITE_V1_MANIFEST_PATH);
  const manifest = loadPsr1ArtifactManifest(manifestPath);
  const storeDir = o.storeDir ?? psr1VisitorStoreDir(manifest);
  const keyPath = path.join(storeDir, "final.zkey");
  const five = {
    circuitSource: path.join(REPO_ROOT, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
    r1cs: path.join(storeDir, `${PSR1_LITE_V1_CIRCUIT_NAME}.r1cs`),
    wasm: path.join(
      storeDir,
      `${PSR1_LITE_V1_CIRCUIT_NAME}_js`,
      `${PSR1_LITE_V1_CIRCUIT_NAME}.wasm`
    ),
    provingKey: keyPath,
    verificationKey: path.join(storeDir, "verification_key.json"),
  };
  const missing = Object.entries(five)
    .filter(([, p]) => !fs.existsSync(p))
    .map(([k]) => k);
  if (missing.length > 0)
    refuse(
      "PROVING_UNAVAILABLE",
      `missing ${missing.join(
        ", "
      )} under ${storeDir}; run install-artifacts first`
    );
  const rows = comparePsr1ArtifactDigestsPartial(manifest, five);
  if (rows.length !== 5 || rows.some((r) => !r.ok))
    refuse(
      "ARTIFACT_DIGEST_MISMATCH",
      rows
        .filter((r) => !r.ok)
        .map((r) => `${r.artifact}: ${r.observed} != ${r.recorded}`)
        .join("; ") || `compared ${rows.length} of 5`
    );
  const key = inspectPsr1ProvingKey(manifest, keyPath);
  if (!key.usable)
    refuse("PROVING_UNAVAILABLE", "the proving key is not usable");
  assertPsr1VkShape(JSON.parse(fs.readFileSync(five.verificationKey, "utf8")));
  return {
    storeDir,
    r1cs: five.r1cs,
    rows: rows.map((r) => ({ artifact: r.artifact, ok: r.ok })),
  };
}

// ── Funding: ONE operation, reconciled against a finalized floor, terminal once complete ──
//
// An attempt is persisted (signed bytes, blockhash validity, the transfers and the pre-build
// balance observation with its context) before its bytes leave the process; simulation included.
// A pending attempt is reconciled only as follows:
//   1. FLOOR: one finalized bank's (slot, block height) pair from getEpochInfo.
//   2. STATUS of the attempt's own signature, from a response whose context is at or above the
//      floor slot. finalized + err null → LANDED (the operation COMPLETES; balances are never
//      consulted again); finalized + err → FAILED (no transfer executed; a new attempt needs
//      --new-attempt); processed/confirmed → wait.
//   3. No status and floor height <= lastValidBlockHeight → the identical bytes may still land:
//      only they are (re)sent, after a successful simulation.
//   4. No status and floor height > lastValidBlockHeight → the transaction can now only be in a
//      finalized ancestor of the floor. Every balance is re-read at a context at or above the
//      floor; only if ALL equal the attempt's pre-build observation is it EXPIRED (no execution
//      and no other movement), and only then is a new attempt built — from those floored reads.
//      Anything else is FUND_UNRECONCILED: a refusal, never a rebuild.
// A context below the floor is an unusable observation (wait, then refuse at the deadline).

export interface Psr1VisitorFundBalances {
  funder: string;
  depositor: string;
  senderPayer: string;
  recipientPayer: string;
}

export interface Psr1VisitorFundAttempt {
  readonly id: number;
  readonly createdAt: string;
  readonly signature: string;
  readonly wireB64: string;
  readonly blockhash: string;
  readonly lastValidBlockHeight: string;
  readonly transfers: { to: string; role: string; lamports: string }[];
  readonly pre: { contextSlot: string; balances: Psr1VisitorFundBalances };
  resolution: null | {
    status: "LANDED" | "FAILED" | "EXPIRED";
    at: string;
    slot: string | null;
    floorSlot: string | null;
    floorBlockHeight: string | null;
    detail: string;
  };
  sends: { at: string; result: string }[];
}

export interface Psr1VisitorFundState {
  schema: string;
  completed: null | {
    status: "LANDED" | "NOT_NEEDED";
    attemptId: number | null;
    signature: string | null;
    slot: string | null;
    at: string;
    observation: { contextSlot: string; balances: Psr1VisitorFundBalances };
  };
  attempts: Psr1VisitorFundAttempt[];
}

export type Psr1VisitorReconcile =
  | { kind: "LANDED"; slot: bigint }
  | { kind: "FAILED"; slot: bigint; err: unknown }
  | { kind: "WAIT"; why: string }
  | { kind: "LIVE" }
  | { kind: "EXPIRED" }
  | { kind: "UNKNOWN"; why: string }
  | { kind: "UNRECONCILED"; why: string };

/** The pure reconciliation rule (steps 2–4 above) over floor-checked observations. */
export function psr1VisitorFundReconcile(o: {
  floor: { slot: bigint; blockHeight: bigint };
  lastValidBlockHeight: bigint;
  status: {
    contextSlot: bigint;
    value: null | {
      slot: bigint;
      confirmationStatus: string | null;
      err: unknown;
    };
  };
  /** Balance reads at or above the floor; supplied only when step 4 applies. */
  balances: null | {
    minContextSlot: bigint;
    values: Psr1VisitorFundBalances;
  };
  pre: Psr1VisitorFundBalances;
}): Psr1VisitorReconcile {
  if (o.status.contextSlot < o.floor.slot)
    return {
      kind: "UNKNOWN",
      why: `status context ${o.status.contextSlot} is below the floor ${o.floor.slot}`,
    };
  const v = o.status.value;
  if (v !== null) {
    if (v.confirmationStatus !== "finalized")
      return { kind: "WAIT", why: `status ${v.confirmationStatus}` };
    return v.err === null || v.err === undefined
      ? { kind: "LANDED", slot: v.slot }
      : { kind: "FAILED", slot: v.slot, err: v.err };
  }
  if (o.floor.blockHeight <= o.lastValidBlockHeight) return { kind: "LIVE" };
  if (o.balances === null)
    return { kind: "UNKNOWN", why: "expired; balances at the floor not read" };
  if (o.balances.minContextSlot < o.floor.slot)
    return {
      kind: "UNKNOWN",
      why: `balance context ${o.balances.minContextSlot} is below the floor ${o.floor.slot}`,
    };
  const moved = (Object.keys(o.pre) as (keyof Psr1VisitorFundBalances)[])
    .filter((k) => o.balances!.values[k] !== o.pre[k])
    .map((k) => `${k} ${o.pre[k]} -> ${o.balances!.values[k]}`);
  if (moved.length > 0)
    return {
      kind: "UNRECONCILED",
      why: `no status for the expired attempt, but balances moved since it was built: ${moved.join(
        ", "
      )}`,
    };
  return { kind: "EXPIRED" };
}

export interface Psr1VisitorFundRpc {
  getGenesisHash(): Promise<string>;
  getEpochInfo(c: {
    commitment: "finalized";
  }): Promise<{ absoluteSlot: number; blockHeight?: number }>;
  getBalanceAndContext(
    k: PublicKey,
    c: { commitment: "finalized"; minContextSlot: number }
  ): Promise<{ context: { slot: number }; value: number }>;
  getMinimumBalanceForRentExemption(n: number): Promise<number>;
  getLatestBlockhashAndContext(c: { commitment: "finalized" }): Promise<{
    context: { slot: number };
    value: { blockhash: string; lastValidBlockHeight: number };
  }>;
  getFeeForMessage(m: any, c: "finalized"): Promise<{ value: number | null }>;
  getSignatureStatuses(
    s: string[],
    c: { searchTransactionHistory: boolean }
  ): Promise<{
    context: { slot: number };
    value: (null | {
      slot: number;
      confirmationStatus?: string | null;
      err: unknown;
    })[];
  }>;
  simulateTransaction(
    tx: VersionedTransaction,
    c: { sigVerify: boolean; commitment: "finalized" }
  ): Promise<{ value: { err: unknown } }>;
  sendRawTransaction(
    b: Uint8Array,
    c: { skipPreflight: boolean; maxRetries: number }
  ): Promise<string>;
}

function loadFundState(p: string): Psr1VisitorFundState {
  if (!fs.existsSync(p))
    return { schema: PSR1_VISITOR_FUND_SCHEMA, completed: null, attempts: [] };
  const s = JSON.parse(fs.readFileSync(p, "utf8"));
  if (s?.schema !== PSR1_VISITOR_FUND_SCHEMA || !Array.isArray(s.attempts))
    refuse("STATE_SCHEMA", "unknown funding state schema");
  return s as Psr1VisitorFundState;
}

export async function psr1VisitorFund(o: {
  dir: string;
  rpc?: Psr1VisitorFundRpc;
  newAttempt?: boolean;
  pollMs?: number;
  timeoutMs?: number;
}) {
  return psr1VisitorWithDemoLock(o.dir, async () => {
    const demo = psr1VisitorLoadDemo(o.dir);
    const P = psr1VisitorPaths(o.dir);
    const progress = psr1VisitorReadProgress(o.dir);
    if (progress.fund !== null && !fs.existsSync(P.fund))
      refuse(
        "STATE_MISSING",
        `progress.json records funding ${progress.fund.status} but ${P.fund} is missing; restore the whole demo directory from your backup`
      );
    const state = loadFundState(P.fund);
    const save = () => {
      writeAtomicJson(P.fund, state, 0o600);
      const pr = psr1VisitorReadProgress(o.dir);
      const pending = state.attempts.find((a) => a.resolution === null);
      pr.fund = {
        status: state.completed
          ? state.completed.status
          : pending
          ? "PENDING"
          : state.attempts.length > 0
          ? state.attempts[state.attempts.length - 1].resolution!.status
          : "NONE",
        signature: state.completed?.signature ?? pending?.signature ?? null,
        attempts: state.attempts.length,
      };
      writeProgress(o.dir, pr);
    };
    const summary = (decisions: string[]) => ({
      command: "fund",
      decisions,
      completed: state.completed,
      attempts: state.attempts.map((a) => ({
        id: a.id,
        signature: a.signature,
        transfers: a.transfers,
        resolution: a.resolution,
        sends: a.sends.length,
      })),
    });
    // TERMINAL: a completed funding operation never builds, signs or sends again.
    if (state.completed !== null) {
      if (o.newAttempt)
        refuse(
          "FUND_COMPLETE",
          "funding already completed; it is one operation, not a top-up service"
        );
      return summary(["COMPLETE"]);
    }
    const rpc =
      o.rpc ??
      (capturedConnection(
        demo,
        P,
        "fund",
        "finalized"
      ) as unknown as Psr1VisitorFundRpc);
    await assertGenesis(rpc, demo);
    const funder = loadKeypairFile(path.join(P.keysFunder, "funder.json"));
    if (funder.publicKey.toBase58() !== demo.accounts.funder)
      refuse("KEY_CUSTODY", "the funder key does not match demo.json");
    const keys: Record<keyof Psr1VisitorFundBalances, PublicKey> = {
      funder: funder.publicKey,
      depositor: new PublicKey(demo.accounts.depositor),
      senderPayer: new PublicKey(demo.accounts.senderPayer),
      recipientPayer: new PublicKey(demo.accounts.recipientPayer),
    };
    /** All four balances at contexts at or above `floor`; refused below it. */
    const observe = async (floor: bigint) => {
      const values = {} as Psr1VisitorFundBalances;
      let minCtx: bigint | null = null;
      let maxCtx = 0n;
      for (const k of Object.keys(keys) as (keyof Psr1VisitorFundBalances)[]) {
        const r = await rpc.getBalanceAndContext(keys[k], {
          commitment: "finalized",
          minContextSlot: Number(floor),
        });
        const ctx = BigInt(r.context.slot);
        if (!Number.isSafeInteger(r.value) || r.value < 0)
          refuse("RPC_SCHEMA", `balance of ${k} is not a safe integer`);
        values[k] = String(r.value);
        minCtx = minCtx === null || ctx < minCtx ? ctx : minCtx;
        if (ctx > maxCtx) maxCtx = ctx;
      }
      return { values, minCtx: minCtx as bigint, maxCtx };
    };
    const pollMs = o.pollMs ?? 2500;
    const timeoutMs = o.timeoutMs ?? 120000;
    const decisions: string[] = [];
    const note = (d: string) => {
      if (decisions[decisions.length - 1] !== d) decisions.push(d);
    };
    const t0 = Date.now();
    let lastSend = 0;
    let lastUnknown = "";
    for (;;) {
      if (Date.now() - t0 > timeoutMs) {
        const pending = state.attempts.find((a) => a.resolution === null);
        refuse(
          pending ? "FUND_PENDING" : "FUND_UNRECONCILED",
          pending
            ? `funding attempt ${pending.id} (${
                pending.signature
              }) is not resolved${
                lastUnknown ? ` (${lastUnknown})` : ""
              }; keep state/funder and rerun fund`
            : "funding could not be reconciled"
        );
      }
      const pending = state.attempts.find((a) => a.resolution === null) ?? null;
      if (pending !== null) {
        // 1. the floor
        const ei = await rpc.getEpochInfo({ commitment: "finalized" });
        if (
          !Number.isSafeInteger(ei.absoluteSlot) ||
          !Number.isSafeInteger(ei.blockHeight)
        )
          refuse("RPC_SCHEMA", "getEpochInfo lacks a slot or block height");
        const floor = {
          slot: BigInt(ei.absoluteSlot),
          blockHeight: BigInt(ei.blockHeight as number),
        };
        // 2. status at or above the floor
        const st = await rpc.getSignatureStatuses([pending.signature], {
          searchTransactionHistory: true,
        });
        const sv = st.value[0] ?? null;
        const lvbh = BigInt(pending.lastValidBlockHeight);
        let balances: null | {
          minContextSlot: bigint;
          values: Psr1VisitorFundBalances;
        } = null;
        if (
          sv === null &&
          BigInt(st.context.slot) >= floor.slot &&
          floor.blockHeight > lvbh
        ) {
          const ob = await observe(floor.slot);
          balances = { minContextSlot: ob.minCtx, values: ob.values };
        }
        const r = psr1VisitorFundReconcile({
          floor,
          lastValidBlockHeight: lvbh,
          status: {
            contextSlot: BigInt(st.context.slot),
            value:
              sv === null
                ? null
                : {
                    slot: BigInt(sv.slot),
                    confirmationStatus: sv.confirmationStatus ?? null,
                    err: sv.err ?? null,
                  },
          },
          balances,
          pre: pending.pre.balances,
        });
        note(r.kind);
        if (r.kind === "LANDED") {
          const ob = await observe(r.slot);
          pending.resolution = {
            status: "LANDED",
            at: nowIso(),
            slot: r.slot.toString(),
            floorSlot: floor.slot.toString(),
            floorBlockHeight: floor.blockHeight.toString(),
            detail: "own signature finalized with err null",
          };
          state.completed = {
            status: "LANDED",
            attemptId: pending.id,
            signature: pending.signature,
            slot: r.slot.toString(),
            at: nowIso(),
            observation: {
              contextSlot: ob.minCtx.toString(),
              balances: ob.values,
            },
          };
          save();
          return summary(decisions);
        }
        if (r.kind === "FAILED") {
          pending.resolution = {
            status: "FAILED",
            at: nowIso(),
            slot: r.slot.toString(),
            floorSlot: floor.slot.toString(),
            floorBlockHeight: floor.blockHeight.toString(),
            detail: JSON.stringify(r.err),
          };
          save();
          refuse(
            "FUND_FAILED",
            `funding attempt ${
              pending.id
            } finalized with error ${JSON.stringify(
              r.err
            )}; no transfer of it executed. Fix the cause, then rerun fund --new-attempt`
          );
        }
        if (r.kind === "UNRECONCILED")
          refuse(
            "FUND_UNRECONCILED",
            `${r.why}. Attempt ${pending.id} (${pending.signature}) is kept unresolved and no new funding transaction is built. Run status: if the role accounts meet their minimums, continue with deposit`
          );
        if (r.kind === "EXPIRED") {
          pending.resolution = {
            status: "EXPIRED",
            at: nowIso(),
            slot: null,
            floorSlot: floor.slot.toString(),
            floorBlockHeight: floor.blockHeight.toString(),
            detail: `no status at context >= ${floor.slot}; block height ${floor.blockHeight} > ${lvbh}; balances unchanged`,
          };
          save();
          continue;
        }
        if (r.kind === "WAIT" || r.kind === "UNKNOWN") {
          if (r.kind === "UNKNOWN") lastUnknown = r.why;
          await sleep(pollMs);
          continue;
        }
        // LIVE: only the identical bytes, after a successful simulation of them.
        if (Date.now() - lastSend > 15000) {
          const tx = VersionedTransaction.deserialize(
            Buffer.from(pending.wireB64, "base64")
          );
          let simOk = false;
          let simDetail = "";
          try {
            const sim = await rpc.simulateTransaction(tx, {
              sigVerify: false,
              commitment: "finalized",
            });
            simOk = sim.value.err === null || sim.value.err === undefined;
            simDetail = JSON.stringify(sim.value.err);
          } catch (e: unknown) {
            simDetail = `threw ${(e as Error)?.message ?? e}`;
          }
          let result: string;
          if (simOk) {
            try {
              result = await rpc.sendRawTransaction(tx.serialize(), {
                skipPreflight: true,
                maxRetries: 0,
              });
            } catch (e: unknown) {
              // The response is uncertain: the bytes may have been accepted. The attempt stays.
              result = `error ${(e as Error)?.message ?? e}`;
            }
          } else result = `not sent: simulation ${simDetail}`;
          pending.sends.push({ at: nowIso(), result });
          save();
          lastSend = Date.now();
        }
        await sleep(pollMs);
        continue;
      }

      // No pending attempt: only the first build, a build after a reconciled EXPIRED attempt,
      // or (with --new-attempt) after a FAILED one. Balances come from reads at or above the
      // last reconciliation floor.
      const last =
        state.attempts.length === 0
          ? null
          : state.attempts[state.attempts.length - 1];
      if (
        last !== null &&
        last.resolution?.status === "FAILED" &&
        !o.newAttempt
      )
        refuse(
          "FUND_FAILED",
          `funding attempt ${last.id} failed (${last.resolution.detail}); rerun fund --new-attempt after fixing the cause`
        );
      if (
        o.newAttempt &&
        (last === null || last.resolution?.status !== "FAILED")
      )
        refuse(
          "USAGE",
          "--new-attempt applies only after a FAILED funding attempt"
        );
      const floor =
        last === null ? 0n : BigInt(last.resolution!.floorSlot ?? "0");
      const ob = await observe(floor);
      if (ob.minCtx < floor) {
        // An observation below the reconciliation floor is never used to build a transfer.
        lastUnknown = `balance context ${ob.minCtx} is below the floor ${floor}`;
        note("UNKNOWN");
        await sleep(pollMs);
        continue;
      }
      const targets: [keyof Psr1VisitorFundBalances, bigint][] = [
        ["depositor", PSR1_VISITOR_FUNDING.depositor],
        ["senderPayer", PSR1_VISITOR_FUNDING.senderPayer],
        ["recipientPayer", PSR1_VISITOR_FUNDING.recipientPayer],
      ];
      const transfers = targets
        .map(([role, want]) => {
          const have = BigInt(ob.values[role]);
          return {
            role,
            key: keys[role],
            lamports: want > have ? want - have : 0n,
          };
        })
        .filter((t) => t.lamports > 0n);
      const shortfall = transfers.reduce((n, t) => n + t.lamports, 0n);
      if (shortfall === 0n) {
        note("NOT_NEEDED");
        state.completed = {
          status: "NOT_NEEDED",
          attemptId: null,
          signature: null,
          slot: null,
          at: nowIso(),
          observation: {
            contextSlot: ob.minCtx.toString(),
            balances: ob.values,
          },
        };
        save();
        return summary(decisions);
      }
      const bh = await rpc.getLatestBlockhashAndContext({
        commitment: "finalized",
      });
      const msg = new TransactionMessage({
        payerKey: funder.publicKey,
        recentBlockhash: bh.value.blockhash,
        instructions: transfers.map((t) =>
          SystemProgram.transfer({
            fromPubkey: funder.publicKey,
            toPubkey: t.key,
            lamports: t.lamports,
          })
        ),
      }).compileToV0Message();
      const feeRead = (await rpc.getFeeForMessage(msg, "finalized")).value;
      if (feeRead === null)
        refuse("FUND_FEE", "the RPC returned no fee for the funding message");
      const fee = BigInt(feeRead);
      const rent0 = BigInt(await rpc.getMinimumBalanceForRentExemption(0));
      const have = BigInt(ob.values.funder);
      const left = have - shortfall - fee;
      if (left < 0n || (left > 0n && left < rent0))
        refuse(
          "FUNDER_INSUFFICIENT",
          `the funder ${funder.publicKey.toBase58()} holds ${have} lamports; it needs ${
            shortfall + fee
          } plus either nothing or at least ${rent0} left over — send at least ${
            shortfall + fee + rent0
          } lamports to it`
        );
      const tx = new VersionedTransaction(msg);
      tx.sign([funder]);
      note("BUILD");
      state.attempts.push({
        id: state.attempts.length + 1,
        createdAt: nowIso(),
        signature: bs58encode(tx.signatures[0]),
        wireB64: Buffer.from(tx.serialize()).toString("base64"),
        blockhash: bh.value.blockhash,
        lastValidBlockHeight: String(bh.value.lastValidBlockHeight),
        transfers: transfers.map((t) => ({
          to: t.key.toBase58(),
          role: t.role,
          lamports: t.lamports.toString(),
        })),
        pre: { contextSlot: ob.minCtx.toString(), balances: ob.values },
        resolution: null,
        sends: [],
      });
      save(); // persisted before the bytes leave the process (simulation included)
      lastSend = 0;
    }
  });
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function bs58encode(b: Uint8Array): string {
  let n = BigInt("0x" + (Buffer.from(b).toString("hex") || "0"));
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const x of b) {
    if (x !== 0) break;
    s = "1" + s;
  }
  return s;
}

// ── Recovery acquisition: pacing plus finite, progress-checked work ───────────

type FetchLike = (input: any, init?: any) => Promise<any>;

/**
 * The fetch every recovery JSON-RPC request passes through (beneath B15's transcript capture and
 * web3.js's own HTTP-429 retry loop). It never retries and never edits a response. It adds:
 *   - getBlock pacing: starts spaced by `spacingMs`, a Retry-After up to `maxRetryAfterMs` honoured
 *     before the next getBlock (a longer one trips);
 *   - finite work: at most `maxRequests` requests, `maxSignatures` listed signatures and
 *     `deadlineMs` elapsed; each request, from dispatch through its complete response body, is
 *     aborted after `requestTimeoutMs` or at the deadline, whichever comes first (see `timed`);
 *   - progress: within one getSignaturesForAddress pagination chain (a first page without
 *     `before`, then cursor pages), a repeated cursor or a signature listed twice trips.
 * Once tripped, every later request is rejected with "RECOVERY_INCOMPLETE: <reason>", so the B15
 * recovery ends in a refusal and never yields a partial result.
 */
export function psr1VisitorAcquisitionFetch(
  inner: FetchLike,
  o: Psr1VisitorAcquisitionOptions & {
    now?: () => number;
    wall?: () => number;
    sleep?: (ms: number) => Promise<void>;
  } = {}
): FetchLike & { trip(): string | null; stats(): Record<string, number> } {
  const c = { ...PSR1_VISITOR_ACQUISITION_DEFAULTS, ...o };
  const now = o.now ?? (() => Date.now());
  const wall = o.wall ?? (() => Date.now());
  const wait = o.sleep ?? sleep;
  const start = now();
  let requests = 0;
  let signatures = 0;
  let tripped: string | null = null;
  const trip = (why: string) => {
    if (tripped === null) tripped = why;
  };
  const chains = new Map<string, { cursors: Set<string>; seen: Set<string> }>();
  let queue: Promise<unknown> = Promise.resolve();
  let lastStart = -Infinity;
  let cooldown = -Infinity;

  /**
   * One request, bounded from dispatch through COMPLETE body consumption by the smaller of
   * `requestTimeoutMs` and the remaining acquisition deadline. The body is read here, so a peer
   * that sends headers and then stalls (or stops part-way through the body) is cancelled: the
   * request is aborted, the body reader cancelled, the timer and abort listener released, and the
   * request rejects with "RECOVERY_INCOMPLETE: <reason>", which B15's transcript records as that
   * request's error line. A complete body is returned unchanged as a new Response carrying the
   * same status, status text, headers and bytes.
   */
  const NULL_BODY_STATUS = new Set([101, 204, 205, 304]);
  const timed = (input: any, init: any, method: string): Promise<any> =>
    new Promise((resolve, reject) => {
      const remaining = c.deadlineMs - (now() - start);
      if (remaining <= 0) {
        trip(`DEADLINE: ${c.deadlineMs} ms elapsed before ${method}`);
        reject(new Error(`RECOVERY_INCOMPLETE: ${tripped}`));
        return;
      }
      const deadlineBinds = remaining < c.requestTimeoutMs;
      const ctrl = new AbortController();
      const outer: AbortSignal | undefined = init?.signal ?? undefined;
      const onOuterAbort = () => ctrl.abort(outer?.reason);
      let reader: {
        read(): Promise<any>;
        cancel(r?: unknown): Promise<void>;
      } | null = null;
      let settled = false;
      let timer: NodeJS.Timeout | undefined = undefined;
      const release = () => {
        clearTimeout(timer);
        outer?.removeEventListener?.("abort", onOuterAbort);
      };
      const fail = (e: unknown) => {
        if (settled) return;
        settled = true;
        release();
        reject(e);
      };
      if (outer) {
        if (outer.aborted) ctrl.abort(outer.reason);
        else outer.addEventListener("abort", onOuterAbort, { once: true });
      }
      timer = setTimeout(
        () => {
          trip(
            deadlineBinds
              ? `DEADLINE: ${c.deadlineMs} ms elapsed during ${method} (headers or body)`
              : `STALLED: ${method} exceeded ${c.requestTimeoutMs} ms (headers or body)`
          );
          const e = new Error(`RECOVERY_INCOMPLETE: ${tripped}`);
          ctrl.abort(e);
          if (reader !== null) reader.cancel(e).catch(() => undefined);
          fail(e);
        },
        deadlineBinds ? remaining : c.requestTimeoutMs
      );
      (async () => {
        const res = await inner(input, {
          ...(init ?? {}),
          signal: ctrl.signal,
        });
        if (typeof res?.body?.getReader !== "function") {
          // No readable body (a null body, or a test double without one): nothing left to bound.
          if (!settled) {
            settled = true;
            release();
            resolve(res);
          }
          return;
        }
        reader = res.body.getReader();
        if (settled) {
          (reader as any).cancel().catch(() => undefined);
          return;
        }
        const chunks: Uint8Array[] = [];
        for (;;) {
          const r = await (reader as any).read();
          if (settled) return; // timed out: the reader was cancelled, the partial body discarded
          if (r.done) break;
          chunks.push(r.value);
        }
        settled = true;
        release();
        resolve(
          new Response(
            NULL_BODY_STATUS.has(res.status) ? null : Buffer.concat(chunks),
            {
              status: res.status,
              statusText: res.statusText,
              headers: res.headers,
            }
          )
        );
      })().catch(fail);
    });

  const f = (async (input: any, init?: any) => {
    let q: any;
    try {
      q = JSON.parse(init?.body);
    } catch {
      q = undefined;
    }
    if (tripped === null && now() - start > c.deadlineMs)
      trip(`DEADLINE: ${c.deadlineMs} ms elapsed`);
    if (tripped === null && ++requests > c.maxRequests)
      trip(`BUDGET: more than ${c.maxRequests} requests`);
    const method = q?.method;
    let chain: { cursors: Set<string>; seen: Set<string> } | null = null;
    let cursor: string | null = null;
    if (tripped === null && method === "getSignaturesForAddress") {
      const addr = String(q.params?.[0]);
      cursor = q.params?.[1]?.before ?? null;
      if (cursor === null || !chains.has(addr))
        chains.set(addr, { cursors: new Set(), seen: new Set() });
      chain = chains.get(addr) as { cursors: Set<string>; seen: Set<string> };
      if (cursor !== null) {
        if (chain.cursors.has(cursor))
          trip(`NONPROGRESS: history cursor ${cursor} repeated`);
        chain.cursors.add(cursor);
      }
    }
    if (tripped !== null)
      return Promise.reject(new Error(`RECOVERY_INCOMPLETE: ${tripped}`));
    if (method !== "getBlock") {
      const res = await timed(input, init, String(method ?? "request"));
      if (chain !== null && res?.status === 200) {
        let list: unknown;
        try {
          list = JSON.parse(await res.clone().text())?.result;
        } catch {
          list = undefined;
        }
        if (Array.isArray(list)) {
          signatures += list.length;
          if (signatures > c.maxSignatures)
            trip(`BUDGET: more than ${c.maxSignatures} history signatures`);
          for (const e of list as { signature?: unknown }[]) {
            const s = String(e?.signature);
            if (chain.seen.has(s))
              trip(
                `NONPROGRESS: signature ${s} listed twice in one history walk`
              );
            chain.seen.add(s);
          }
          if (list.length > 0 && cursor !== null) {
            const lastSig = String(
              (list[list.length - 1] as { signature?: unknown })?.signature
            );
            if (lastSig === cursor)
              trip(
                `NONPROGRESS: history page ends at its own cursor ${cursor}`
              );
          }
        }
      }
      return res;
    }
    const run = queue.then(async () => {
      if (tripped !== null) throw new Error(`RECOVERY_INCOMPLETE: ${tripped}`);
      for (;;) {
        const w = Math.max(lastStart + c.spacingMs, cooldown) - now();
        if (w <= 0) break;
        if (now() + w - start > c.deadlineMs) {
          trip(`DEADLINE: ${c.deadlineMs} ms elapsed`);
          throw new Error(`RECOVERY_INCOMPLETE: ${tripped}`);
        }
        await wait(w);
      }
      lastStart = now();
      const res = await timed(input, init, "getBlock");
      if (res?.status === 429) {
        const ra = res.headers?.get?.("retry-after");
        if (typeof ra === "string") {
          const s = ra.trim();
          const ms = /^\d+$/.test(s)
            ? Number(s) * 1000
            : Date.parse(s) - wall();
          if (!Number.isNaN(ms)) {
            if (ms > c.maxRetryAfterMs)
              trip(
                `THROTTLED: Retry-After ${Math.round(ms / 1000)} s exceeds ${
                  c.maxRetryAfterMs / 1000
                } s`
              );
            else cooldown = Math.max(cooldown, now() + Math.max(0, ms));
          }
        }
      }
      return res;
    });
    queue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }) as FetchLike & { trip(): string | null; stats(): Record<string, number> };
  f.trip = () => tripped;
  f.stats = () => ({ requests, signatures, elapsedMs: now() - start });
  return f;
}

// ── Local progress helpers ───────────────────────────────────────────────────

/** The next unused recovery label r<N> (B15 writes recovery_<label>.json exclusively). */
export function psr1VisitorNextRecoveryLabel(
  stateRecipient: string,
  progress: { recoveries: { label: string }[] }
): string {
  let n = 0;
  for (const f of fs.existsSync(stateRecipient)
    ? fs.readdirSync(stateRecipient)
    : []) {
    const m = /^recovery_r([1-9][0-9]*)\.json$/.exec(f);
    if (m) n = Math.max(n, Number(m[1]));
  }
  for (const r of progress.recoveries) {
    const m = /^r([1-9][0-9]*)$/.exec(r.label);
    if (m) n = Math.max(n, Number(m[1]));
  }
  return `r${n + 1}`;
}

/** The expected owned notes: before S2 lands, the deposit; after, the change and one spent. */
export function psr1VisitorDefaultExpectation(s2Landed: boolean): string {
  return s2Landed
    ? `unspent=${PSR1_VISITOR_AMOUNTS.change};spent=1`
    : `unspent=${PSR1_VISITOR_AMOUNTS.deposit};spent=0`;
}

/** Only a recovery this CLI recorded as RECOVERED_AS_EXPECTED may feed a spend or a replay check. */
export function psr1VisitorAcceptedRecovery(
  progress: Psr1VisitorProgress,
  label: string | null,
  preSpendOnly: boolean
): string {
  const ok = progress.recoveries.filter(
    (r) =>
      r.verdict === "RECOVERED_AS_EXPECTED" &&
      (!preSpendOnly || /;spent=0$/.test(r.expect))
  );
  if (label === null) {
    if (ok.length === 0)
      refuse(
        "RECOVERY_REQUIRED",
        "run recover first (it must find the deposit as the one unspent note)"
      );
    return ok[ok.length - 1].label;
  }
  if (!ok.some((r) => r.label === label))
    refuse(
      "RECOVERY_NOT_ACCEPTED",
      `recovery ${label} is not a complete recovery recorded as RECOVERED_AS_EXPECTED${
        preSpendOnly ? " before the spend" : ""
      }; an incomplete or unexpected recovery is never used`
    );
  return label;
}

// ── Phase-aware guidance ─────────────────────────────────────────────────────

export type Psr1VisitorPhase =
  | { kind: "READ_ONLY" }
  | { kind: "NO_ATTEMPT" }
  | {
      kind: "ATTEMPT";
      id: string;
      status: string;
      envelopes: number;
      transmissions: number;
      signature: string | null;
    }
  | {
      kind: "FUND";
      completed: boolean;
      pending: { id: number; sends: number } | null;
      lastStatus: string | null;
    };

const READ_ONLY_COMMANDS = new Set([
  "recover",
  "status",
  "check-artifacts",
  "install-artifacts",
  "release",
  "replay-check",
  "init",
  "unlock",
]);

/** The state of the operation a command acts on, read after it failed (read only). */
export function psr1VisitorPhaseOf(
  dir: string | null,
  command: string
): Psr1VisitorPhase {
  if (dir === null || READ_ONLY_COMMANDS.has(command))
    return { kind: "READ_ONLY" };
  const P = psr1VisitorPaths(dir);
  try {
    if (command === "fund") {
      if (!fs.existsSync(P.fund))
        return {
          kind: "FUND",
          completed: false,
          pending: null,
          lastStatus: null,
        };
      const s = JSON.parse(fs.readFileSync(P.fund, "utf8"));
      const pending = (s.attempts as any[]).find((a) => a.resolution === null);
      const last = (s.attempts as any[])[s.attempts.length - 1];
      return {
        kind: "FUND",
        completed: s.completed !== null && s.completed !== undefined,
        pending: pending
          ? { id: pending.id, sends: pending.sends.length }
          : null,
        lastStatus: last?.resolution?.status ?? null,
      };
    }
    const a =
      command === "deposit"
        ? psr1VisitorAttemptOf(P.stateSender, "D1")
        : command === "spend"
        ? psr1VisitorAttemptOf(P.stateRecipient, "S2")
        : null;
    if (a === null) return { kind: "NO_ATTEMPT" };
    return {
      kind: "ATTEMPT",
      id: a.id,
      status: a.status,
      envelopes: a.envelopes,
      transmissions: a.transmissions,
      signature: a.signature,
    };
  } catch {
    return { kind: "NO_ATTEMPT" };
  }
}

/**
 * What an EARLIER run of this operation may already have done, from its persisted phase, and how
 * to reconcile that same operation once the current invocation can proceed. Used where the
 * current invocation stopped before doing anything (LOCK_UNAVAILABLE), so that its own inaction is
 * never presented as the operation's history.
 */
export function psr1VisitorPriorOperation(
  command: string,
  phase: Psr1VisitorPhase
): string {
  const once = "once flock(1) is available";
  if (phase.kind === "ATTEMPT") {
    const step = command === "deposit" ? "deposit" : "spend";
    if (phase.status === "LANDED")
      return `An earlier run of this ${step} already LANDED (attempt ${phase.id}, signature ${phase.signature}). Keep state/ and, ${once}, rerun ${step} (without --new-attempt) to verify it.`;
    if (phase.status === "RESOLVED_FAILED")
      return `Attempt ${phase.id} of an earlier run closed without effect (none of its transactions can land); ${once}, rerun ${step} with --new-attempt.`;
    if (phase.envelopes > 0)
      return `A transaction of an earlier run of this ${step} may already have been sent (attempt ${phase.id}: ${phase.envelopes} signed envelope(s), ${phase.transmissions} transmission(s)). Do not delete state/; ${once}, rerun ${step} WITHOUT --new-attempt to reconcile that same attempt.`;
    return `Attempt ${phase.id} of an earlier run is persisted, but none of its transactions left this machine; ${once}, rerun ${step} (without --new-attempt) to continue that same attempt.`;
  }
  if (phase.kind === "FUND") {
    if (phase.completed)
      return "Funding is already complete; rerunning fund never pays again.";
    if (phase.pending !== null)
      return `Funding attempt ${phase.pending.id} of an earlier run may already have been sent (${phase.pending.sends} transmission record(s)). Keep state/funder; ${once}, rerun fund (without --new-attempt) to reconcile that same attempt.`;
    if (phase.lastStatus === "FAILED")
      return `The last funding attempt finalized with an error, so none of its transfers executed; ${once}, fix the cause and rerun fund --new-attempt.`;
    return `No funding transaction has been built yet; ${once}, rerun fund.`;
  }
  if (phase.kind === "NO_ATTEMPT")
    return `No earlier ${command} attempt exists; ${once}, rerun ${command}.`;
  return `This command does not sign or send; ${once}, rerun ${command}.`;
}

/**
 * What is safe to do next, from the command, the refusal and the persisted phase of the
 * operation. Once submission is possible it never claims that nothing was sent.
 */
export function psr1VisitorGuidance(o: {
  command: string;
  cause: string;
  message: string;
  phase: Psr1VisitorPhase;
}): string {
  const { command, cause, phase } = o;
  const throttled =
    /429|Too many requests|THROTTLED|RECOVERY_INCOMPLETE/i.test(o.message) ||
    cause === "HISTORY_INCOMPLETE" ||
    cause === "RECOVERY_INCOMPLETE";
  if (cause === "STATE_LOCKED")
    return "Another command holds this demo directory, or a crashed run left a B15 state LOCK. Wait for any running command to finish; if none is running, run unlock for the named role (it removes a stale B15 LOCK only while holding the demo lock).";
  if (cause === "LOCK_UNAVAILABLE")
    return `This invocation did not proceed: it needs util-linux flock(1) on PATH (Linux or WSL2), took no lock, and read, signed and sent nothing. ${psr1VisitorPriorOperation(
      command,
      phase
    )}`;
  if (cause === "STATE_MISSING" || cause === "STATE_MISMATCH")
    return "This demo directory's attempt state is missing or does not match its progress record. Restore the WHOLE directory from your backup to the same absolute path before running any further command; do not run deposit, spend or fund without it.";
  if (phase.kind === "ATTEMPT") {
    const step = command === "deposit" ? "deposit" : "spend";
    if (phase.status === "LANDED")
      return `This ${step} already LANDED (attempt ${phase.id}, signature ${phase.signature}); the failure happened while re-reading or verifying it. Nothing new will be built. Keep state/ and rerun ${step} (without --new-attempt) to verify it again.`;
    if (phase.status === "RESOLVED_FAILED")
      return `Attempt ${phase.id} closed without effect (its window passed and none of its transactions can land). Rerun ${step} with --new-attempt to create a new one.`;
    if (phase.envelopes > 0)
      return `A transaction of this ${step} may already have been sent (attempt ${
        phase.id
      }: ${phase.envelopes} signed envelope(s), ${
        phase.transmissions
      } transmission(s)). ${
        cause === "SIMULATION_FAILED"
          ? "The latest simulation was refused, so that retry was not sent, but an earlier transmission may still land. "
          : throttled
          ? "The RPC throttled or failed; that is no evidence that the transaction was not sent. "
          : ""
      }Do not delete state/. Rerun ${step} WITHOUT --new-attempt: it reconciles this same attempt and only waits, resends its identical bytes or refreshes the same proof.`;
    return `Attempt ${phase.id} is persisted, but no signed envelope of it had been stored yet, so none of its transactions left this machine. Rerun ${step} (without --new-attempt) to continue the same attempt.`;
  }
  if (phase.kind === "FUND") {
    if (phase.completed)
      return "Funding is already complete. It is one operation; rerunning fund never pays again.";
    if (cause === "FUND_UNRECONCILED")
      return "The previous funding transaction could not be reconciled, so no new one is built. Check its signature in an explorer and run status: if the role accounts meet their minimums, continue with deposit.";
    if (phase.pending !== null)
      return `Funding attempt ${phase.pending.id} may already have been sent (${phase.pending.sends} transmission record(s)). Keep state/funder and rerun fund (without --new-attempt): it reconciles the same attempt and never builds a second transfer while this one can land.`;
    if (cause === "FUND_FAILED" || phase.lastStatus === "FAILED")
      return "The last funding attempt finalized with an error, so none of its transfers executed. Fix the cause, then rerun fund --new-attempt.";
    if (cause === "FUNDER_INSUFFICIENT")
      return "Nothing was signed. Send at least the stated lamports to the funder address, then rerun fund.";
    return "No funding transaction has been built yet, so nothing was signed or sent. Fix the cause above and rerun fund.";
  }
  if (phase.kind === "NO_ATTEMPT") {
    const pre =
      command === "deposit" || command === "spend"
        ? `No ${command} attempt exists yet, so nothing of this step was signed or sent. `
        : "";
    if (
      cause === "PROVING_UNAVAILABLE" ||
      cause === "ARTIFACT_DIGEST_MISMATCH" ||
      cause === "ARTIFACT_MISSING"
    )
      return `${pre}Install the proving artifacts with install-artifacts (checked against the tracked manifest digests), then rerun.`;
    if (cause === "PREFLIGHT_NOT_VERIFIED")
      return `${pre}Run status: fund the accounts it reports below their minimum, or stop if the deployment checks fail.`;
    if (
      cause === "TARGET_NOT_FRESH" ||
      cause === "TARGET_NOT_SELECTED" ||
      cause === "CLUSTER_MISMATCH"
    )
      return `${pre}The deployment or cluster no longer matches the pinned target; the tool refuses to send to it. Stop.`;
    if (
      cause === "RECOVERY_REQUIRED" ||
      cause === "RECOVERY_NOT_ACCEPTED" ||
      cause === "ROOT_RETIRED" ||
      cause === "NOTE_SELECTION"
    )
      return `${pre}Run recover (a new label is chosen automatically) until it reports RECOVERED_AS_EXPECTED, then rerun spend.`;
    if (throttled)
      return `${pre}The RPC throttled or failed before an attempt existed. Rerun later.`;
    return `${pre}Fix the cause above and rerun.`;
  }
  // Read-only and local commands.
  if (command === "recover") {
    if (throttled || cause === "RPC_READ_FAILED")
      return "recover never signs or sends. The chain history it needs was incomplete, throttled or unbounded, so no recovery was accepted (a partial history is never treated as 'no notes' and can never feed a spend). Wait and rerun recover, optionally with a larger --pace-ms or --deadline-s, or use an endpoint that serves full history.";
    if (cause === "RECOVERY_NOT_AS_EXPECTED")
      return "recover never signs or sends. The recovered notes differ from what this step expects (a step may not have landed yet, or someone sent your recipient another note). That recovery is not accepted for spending. Rerun recover with --expect stating what you expect, or finish the pending step first.";
    return "recover never signs or sends. Fix the cause above and rerun it.";
  }
  if (command === "replay-check")
    return "replay-check only simulates an UNSIGNED transaction; it never signs or sends. Fix the cause above and rerun it.";
  if (command === "release")
    return "release only reads the deployed program and writes a local file. A mismatch means the deployment changed: do not continue.";
  if (command === "unlock")
    return "unlock removed nothing. Inspect the named LOCK by hand if it is not from this CLI.";
  return "This command does not sign or send. Fix the cause above and rerun it.";
}

// ── B15 calls ────────────────────────────────────────────────────────────────

function b15Common(demo: Psr1VisitorDemo, P: Paths): string[] {
  return [
    "--record",
    P.record,
    "--evidence",
    P.evidence,
    ...(demo.cluster === "local" ? ["--local-rehearsal"] : []),
  ];
}

function writeBudget(
  P: Paths,
  name: string,
  actors: { role: string; pubkey: string; minLamports: bigint }[]
): string {
  const p = path.join(P.budgetDir, `${name}.json`);
  const text = JSON.stringify({
    schema: BUDGET_SCHEMA,
    actors: actors.map((a) => ({
      role: a.role,
      pubkey: a.pubkey,
      minLamports: a.minLamports.toString(),
    })),
  });
  psr1B15ParseBudget(text);
  writeAtomicJson(p, JSON.parse(text), 0o600);
  return p;
}

function requireRelease(P: Paths) {
  if (!fs.existsSync(P.release))
    refuse(
      "RELEASE_MISSING",
      "run the release command first (it reads the deployed program and checks its SHA-256)"
    );
}

/** A post-provision verification, with the balances the next step needs, before any proof. */
async function preflight(
  demo: Psr1VisitorDemo,
  P: Paths,
  label: string,
  actors: { role: string; pubkey: string; minLamports: bigint }[]
) {
  const args = [
    "verify",
    "--phase",
    "post-provision",
    "--alt",
    demo.alt,
    "--label",
    label,
    ...b15Common(demo, P),
    "--budget",
    writeBudget(P, label, actors),
  ];
  const r = await psr1B15Main(args);
  const v = r.out as {
    verdict: string;
    checks: {
      id: string;
      outcome: string;
      required: boolean;
      detail: string;
    }[];
  };
  if (r.exitCode !== 0)
    refuse(
      "PREFLIGHT_NOT_VERIFIED",
      `${v.verdict}: ${v.checks
        .filter((c) => c.required && c.outcome !== "PASS")
        .map((c) => `${c.id} ${c.outcome} ${c.detail}`)
        .join("; ")}`
    );
  return v;
}

export async function psr1VisitorStatus(dir: string) {
  const demo = psr1VisitorLoadDemo(dir);
  const P = psr1VisitorPaths(dir);
  requireRelease(P);
  const d1 = psr1VisitorAttemptOf(P.stateSender, "D1");
  const s2 = psr1VisitorAttemptOf(P.stateRecipient, "S2");
  // Every demo account is reported; a minimum applies only while the step that spends from it
  // has not landed (the B15 post-provision phase requires a budget of at least one actor).
  const need = (pending: boolean, min: bigint) => (pending ? min : 0n);
  const d1Pending = d1?.status !== "LANDED";
  const s2Pending = s2?.status !== "LANDED";
  const actors = [
    { role: "funder", pubkey: demo.accounts.funder, minLamports: 0n },
    {
      role: "depositor",
      pubkey: demo.accounts.depositor,
      minLamports: need(d1Pending, PSR1_VISITOR_MINIMUM.depositor),
    },
    {
      role: "sender-payer",
      pubkey: demo.accounts.senderPayer,
      minLamports: need(d1Pending, PSR1_VISITOR_MINIMUM.senderPayer),
    },
    {
      role: "recipient-payer",
      pubkey: demo.accounts.recipientPayer,
      minLamports: need(s2Pending, PSR1_VISITOR_MINIMUM.recipientPayer),
    },
    { role: "settle", pubkey: demo.accounts.settle, minLamports: 0n },
  ];
  const r = await psr1B15Main([
    "verify",
    "--phase",
    "post-provision",
    "--alt",
    demo.alt,
    "--label",
    "status",
    ...b15Common(demo, P),
    "--budget",
    writeBudget(P, `status-${process.pid}`, actors),
  ]);
  const v = r.out as {
    verdict: string;
    checks: {
      id: string;
      outcome: string;
      required: boolean;
      detail: string;
    }[];
  };
  const progress = psr1VisitorReadProgress(dir);
  return {
    exitCode: r.exitCode,
    out: {
      command: "status",
      cluster: demo.cluster,
      verdict: v.verdict,
      notPassing: v.checks
        .filter((c) => c.required && c.outcome !== "PASS")
        .map((c) => `${c.id}: ${c.outcome} ${c.detail}`),
      balances: v.checks
        .filter((c) => c.id.startsWith("T-11"))
        .map((c) => `${c.id}: ${c.outcome} ${c.detail}`),
      fund: progress.fund,
      d1,
      s2,
      recoveries: progress.recoveries,
    },
  };
}

export async function psr1VisitorDeposit(dir: string, newAttempt: boolean) {
  return psr1VisitorWithDemoLock(dir, async () => {
    const demo = psr1VisitorLoadDemo(dir);
    const P = psr1VisitorPaths(dir);
    psr1VisitorAssertStateRetained(dir, "D1");
    const art = psr1VisitorCheckArtifacts();
    requireRelease(P);
    const d1 = psr1VisitorAttemptOf(P.stateSender, "D1");
    if (d1 === null || (d1.status === "RESOLVED_FAILED" && newAttempt))
      await preflight(demo, P, "pre-deposit", [
        {
          role: "depositor",
          pubkey: demo.accounts.depositor,
          minLamports: PSR1_VISITOR_MINIMUM.depositor,
        },
        {
          role: "sender-payer",
          pubkey: demo.accounts.senderPayer,
          minLamports: PSR1_VISITOR_MINIMUM.senderPayer,
        },
      ]);
    let r: { out: unknown; exitCode: number };
    try {
      r = await psr1B15Main([
        "sender-deposit",
        ...b15Common(demo, P),
        "--keys",
        P.keysSender,
        "--state",
        P.stateSender,
        "--alt",
        demo.alt,
        "--recipient-own",
        demo.recipientOwn,
        "--lamports",
        PSR1_VISITOR_AMOUNTS.deposit.toString(),
        "--window",
        PSR1_VISITOR_WINDOW_SLOTS.toString(),
        "--r1cs",
        art.r1cs,
        ...(newAttempt ? ["--new-attempt"] : []),
      ]);
    } finally {
      mirrorQuietly(dir, "D1");
    }
    const o = r.out as any;
    return {
      command: "deposit",
      verdict: o.verdict,
      plan: o.plan,
      decisions: o.decisions,
      attempt: psr1VisitorAttemptOf(P.stateSender, "D1")?.id ?? null,
      signature: o.transaction?.signature,
      slot: o.transaction?.slot,
      admitted: o.amounts?.admitted,
      liability: o.registration,
      firstPostImage: o.firstPostImage?.status,
      proofSeconds: o.proofSeconds,
    };
  });
}

export async function psr1VisitorRecover(o: {
  dir: string;
  label: string | null;
  expect: string | null;
  acquisition?: Psr1VisitorAcquisitionOptions;
}) {
  return psr1VisitorWithDemoLock(o.dir, async () => {
    const demo = psr1VisitorLoadDemo(o.dir);
    const P = psr1VisitorPaths(o.dir);
    requireRelease(P);
    const progress = psr1VisitorReadProgress(o.dir);
    const s2 = psr1VisitorAttemptOf(P.stateRecipient, "S2");
    const label =
      o.label ?? psr1VisitorNextRecoveryLabel(P.stateRecipient, progress);
    const expect =
      o.expect ?? psr1VisitorDefaultExpectation(s2?.status === "LANDED");
    const original = (globalThis as any).fetch;
    const acq = psr1VisitorAcquisitionFetch(
      original.bind(globalThis),
      o.acquisition ?? {}
    );
    (globalThis as any).fetch = acq;
    let r: { out: unknown; exitCode: number };
    try {
      r = await psr1B15Main([
        "recipient-recover",
        ...b15Common(demo, P),
        "--keys",
        P.keysRecipient,
        "--state",
        P.stateRecipient,
        "--label",
        label,
        "--expect",
        expect,
      ]);
    } catch (e: unknown) {
      const why = acq.trip();
      if (why !== null)
        refuse(
          "RECOVERY_INCOMPLETE",
          `${why} (after ${JSON.stringify(
            acq.stats()
          )}); no recovery was accepted. Underlying: ${
            (e as Error)?.message ?? e
          }`
        );
      throw e;
    } finally {
      (globalThis as any).fetch = original;
    }
    const out = r.out as any;
    const pr = psr1VisitorReadProgress(o.dir);
    pr.recoveries.push({ label, expect, verdict: out.verdict, at: nowIso() });
    writeProgress(o.dir, pr);
    return {
      command: "recover",
      label,
      expect,
      verdict: out.verdict,
      acquisition: acq.stats(),
      scanned: out.passes,
      owned: (out.owned as any[]).map((n) => ({
        leafIndex: n.leafIndex,
        lamports: n.g0,
        status: n.status,
      })),
      privateResultFile: path.join(P.stateRecipient, out.privateResultFile),
    };
  });
}

export async function psr1VisitorSpend(
  dir: string,
  recovery: string | null,
  newAttempt: boolean
) {
  return psr1VisitorWithDemoLock(dir, async () => {
    const demo = psr1VisitorLoadDemo(dir);
    const P = psr1VisitorPaths(dir);
    psr1VisitorAssertStateRetained(dir, "S2");
    const art = psr1VisitorCheckArtifacts();
    requireRelease(P);
    const s2 = psr1VisitorAttemptOf(P.stateRecipient, "S2");
    // A persisted S2 keeps its own core; the recovery label matters only when a new one is built.
    const creating =
      s2 === null || (s2.status === "RESOLVED_FAILED" && newAttempt);
    const label = psr1VisitorAcceptedRecovery(
      psr1VisitorReadProgress(dir),
      recovery,
      true
    );
    if (creating)
      await preflight(demo, P, "pre-spend", [
        {
          role: "recipient-payer",
          pubkey: demo.accounts.recipientPayer,
          minLamports: PSR1_VISITOR_MINIMUM.recipientPayer,
        },
      ]);
    let r: { out: unknown; exitCode: number };
    try {
      r = await psr1B15Main([
        "recipient-spend",
        ...b15Common(demo, P),
        "--keys",
        P.keysRecipient,
        "--state",
        P.stateRecipient,
        "--alt",
        demo.alt,
        "--recovery",
        label,
        "--settle-lamports",
        PSR1_VISITOR_AMOUNTS.settle.toString(),
        "--change-lamports",
        PSR1_VISITOR_AMOUNTS.change.toString(),
        "--window",
        PSR1_VISITOR_WINDOW_SLOTS.toString(),
        "--r1cs",
        art.r1cs,
        ...(newAttempt ? ["--new-attempt"] : []),
      ]);
    } finally {
      mirrorQuietly(dir, "S2");
    }
    const o = r.out as any;
    return {
      command: "spend",
      recovery: label,
      verdict: o.verdict,
      plan: o.plan,
      decisions: o.decisions,
      attempt: psr1VisitorAttemptOf(P.stateRecipient, "S2")?.id ?? null,
      signature: o.transaction?.signature,
      slot: o.transaction?.slot,
      settled: o.amounts?.settled,
      change: o.amounts?.change,
      settlementAccount: demo.accounts.settle,
      liability: o.registration,
      firstPostImage: o.firstPostImage?.status,
      proofSeconds: o.proofSeconds,
    };
  });
}

export async function psr1VisitorReplayCheck(
  dir: string,
  recovery: string | null
) {
  return psr1VisitorWithDemoLock(dir, async () => {
    const demo = psr1VisitorLoadDemo(dir);
    const P = psr1VisitorPaths(dir);
    const art = psr1VisitorCheckArtifacts();
    requireRelease(P);
    const label = psr1VisitorAcceptedRecovery(
      psr1VisitorReadProgress(dir),
      recovery,
      true
    );
    const r = await psr1B15Main([
      "recipient-replay-check",
      ...b15Common(demo, P),
      "--keys",
      P.keysRecipient,
      "--state",
      P.stateRecipient,
      "--alt",
      demo.alt,
      "--recovery",
      label,
      "--window",
      PSR1_VISITOR_WINDOW_SLOTS.toString(),
      "--r1cs",
      art.r1cs,
    ]);
    const o = r.out as any;
    return {
      command: "replay-check",
      recovery: label,
      verdict: o.verdict,
      classification: o.classification,
      simulationErr: o.simulation?.errJson,
      signed: o.probe?.signed,
    };
  });
}

/**
 * Remove a stale B15 state LOCK of one role. Runs under the demo lock: every visitor command holds
 * that lock for its whole duration, so while this holds it no visitor process is using the role
 * and none can create a replacement LOCK; the pathname removed is therefore never a live visitor
 * writer's. A malformed LOCK, or one naming a running process (something outside this CLI), is
 * refused and left in place.
 */
export async function psr1VisitorUnlock(
  dir: string,
  role: string,
  alive = (pid: number) => {
    try {
      process.kill(pid, 0);
      return true;
    } catch (e: unknown) {
      return (e as { code?: string })?.code === "EPERM";
    }
  },
  flockBin?: string
) {
  const P = psr1VisitorPaths(dir);
  const stateDir =
    role === "sender"
      ? P.stateSender
      : role === "recipient"
      ? P.stateRecipient
      : null;
  if (stateDir === null)
    refuse(
      "USAGE",
      "--role is sender or recipient (funding holds only the demo lock, which is released automatically)"
    );
  return psr1VisitorWithDemoLock(
    dir,
    () => {
      const lock = path.join(stateDir as string, "LOCK");
      if (!fs.existsSync(lock))
        return {
          command: "unlock",
          role,
          removed: false,
          detail: "no B15 LOCK",
        };
      const m = /^([1-9][0-9]*) \S+\n?$/.exec(fs.readFileSync(lock, "utf8"));
      if (m === null)
        refuse(
          "STATE_LOCKED",
          `${lock} is malformed; it was not written by this CLI's B15 run — inspect it by hand`
        );
      const pid = Number(m[1]);
      if (alive(pid))
        refuse(
          "STATE_LOCKED",
          `process ${pid} named by ${lock} is running outside this CLI's lock; stop it first`
        );
      fs.unlinkSync(lock);
      fsyncDir(stateDir as string);
      return {
        command: "unlock",
        role,
        removed: true,
        detail: `stale B15 LOCK of process ${pid} removed under the demo lock`,
      };
    },
    flockBin
  );
}

// ── CLI ──────────────────────────────────────────────────────────────────────

function argOf(argv: string[], name: string): string | null {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return null;
  if (i + 1 >= argv.length || argv[i + 1].startsWith("--"))
    refuse("USAGE", `--${name} needs a value`);
  return argv[i + 1];
}
const flag = (argv: string[], name: string) => argv.includes(`--${name}`);
const wholeNumber = (s: string | null, name: string): number | undefined => {
  if (s === null) return undefined;
  if (!/^[0-9]{1,9}$/.test(s)) refuse("USAGE", `--${name} is a whole number`);
  return Number(s);
};

export const PSR1_VISITOR_USAGE = `PSR-1 Lite V1 devnet visitor demo (experimental, devnet only, unaudited)

  init --dir D --cluster devnet [--rpc URL]
  init --dir D --cluster local --rpc http://127.0.0.1:8899 --chain-id N --alt ADDR
  release --dir D [--from-file PATH]
  install-artifacts --from DIR
  check-artifacts
  fund --dir D [--new-attempt]
  status --dir D
  deposit --dir D [--new-attempt]
  recover --dir D [--label L] [--expect "unspent=V;spent=N"] [--pace-ms MS]
          [--max-requests N] [--deadline-s S] [--request-timeout-s S]
  spend --dir D [--recovery L] [--new-attempt]
  replay-check --dir D [--recovery L]
  unlock --dir D --role sender|recipient
`;

export async function psr1VisitorMain(
  argv: string[]
): Promise<{ out: unknown; exitCode: number }> {
  const cmd = argv[0];
  const dir = () => {
    const d = argOf(argv, "dir");
    if (d === null) refuse("USAGE", "--dir is required");
    return d;
  };
  switch (cmd) {
    case "init": {
      const demo = await psr1VisitorInit({
        dir: dir(),
        cluster:
          argOf(argv, "cluster") ??
          refuse("USAGE", "--cluster devnet|local is required"),
        rpcUrl: argOf(argv, "rpc"),
        chainId: argOf(argv, "chain-id"),
        alt: argOf(argv, "alt"),
      });
      return {
        exitCode: 0,
        out: {
          command: "init",
          cluster: demo.cluster,
          rpcUrl: demo.rpcUrl,
          fundThisAddress: demo.accounts.funder,
          fundAtLeastLamports: (
            PSR1_VISITOR_FUNDING.depositor +
            PSR1_VISITOR_FUNDING.senderPayer +
            PSR1_VISITOR_FUNDING.recipientPayer +
            5000000n
          ).toString(),
          accounts: demo.accounts,
          recipientOwn: demo.recipientOwn,
          retain:
            "Keep this whole directory for as long as you may run any command on it (docs/publication/VISITOR_DEMO.md section 6). keys/recipient/psr_secret.json alone suffices to rediscover your notes from chain history.",
        },
      };
    }
    case "release":
      return {
        exitCode: 0,
        out: await psr1VisitorRelease({
          dir: dir(),
          fromFile: argOf(argv, "from-file"),
        }),
      };
    case "install-artifacts": {
      const from = argOf(argv, "from");
      if (from === null) refuse("USAGE", "--from DIR is required");
      const manifest = loadPsr1ArtifactManifest(
        path.join(REPO_ROOT, PSR1_LITE_V1_MANIFEST_PATH)
      );
      const rows = psr1VisitorInstallArtifacts({
        from,
        storeDir: psr1VisitorStoreDir(manifest),
        assets: psr1VisitorAssetTable(manifest),
      });
      return {
        exitCode: 0,
        out: {
          command: "install-artifacts",
          rows,
          check: psr1VisitorCheckArtifacts(),
        },
      };
    }
    case "check-artifacts":
      return {
        exitCode: 0,
        out: { command: "check-artifacts", ...psr1VisitorCheckArtifacts() },
      };
    case "fund":
      return {
        exitCode: 0,
        out: await psr1VisitorFund({
          dir: dir(),
          newAttempt: flag(argv, "new-attempt"),
        }),
      };
    case "status":
      return psr1VisitorStatus(dir());
    case "deposit":
      return {
        exitCode: 0,
        out: await psr1VisitorDeposit(dir(), flag(argv, "new-attempt")),
      };
    case "recover": {
      const acquisition: Psr1VisitorAcquisitionOptions = {};
      const pace = wholeNumber(argOf(argv, "pace-ms"), "pace-ms");
      const maxRequests = wholeNumber(
        argOf(argv, "max-requests"),
        "max-requests"
      );
      const deadline = wholeNumber(argOf(argv, "deadline-s"), "deadline-s");
      const timeout = wholeNumber(
        argOf(argv, "request-timeout-s"),
        "request-timeout-s"
      );
      if (pace !== undefined) acquisition.spacingMs = pace;
      if (maxRequests !== undefined) acquisition.maxRequests = maxRequests;
      if (deadline !== undefined) acquisition.deadlineMs = deadline * 1000;
      if (timeout !== undefined) acquisition.requestTimeoutMs = timeout * 1000;
      return {
        exitCode: 0,
        out: await psr1VisitorRecover({
          dir: dir(),
          label: argOf(argv, "label"),
          expect: argOf(argv, "expect"),
          acquisition,
        }),
      };
    }
    case "spend":
      return {
        exitCode: 0,
        out: await psr1VisitorSpend(
          dir(),
          argOf(argv, "recovery"),
          flag(argv, "new-attempt")
        ),
      };
    case "replay-check":
      return {
        exitCode: 0,
        out: await psr1VisitorReplayCheck(dir(), argOf(argv, "recovery")),
      };
    case "unlock":
      return {
        exitCode: 0,
        out: await psr1VisitorUnlock(
          dir(),
          argOf(argv, "role") ?? refuse("USAGE", "--role is required")
        ),
      };
    default:
      refuse(
        "USAGE",
        `unknown command ${cmd ?? "(none)"}\n${PSR1_VISITOR_USAGE}`
      );
  }
}

if (require.main === module) {
  const argv = process.argv.slice(2);
  psr1VisitorMain(argv).then(
    ({ out, exitCode }) => {
      process.stdout.write(
        JSON.stringify(
          out,
          (_k, v) => (typeof v === "bigint" ? v.toString() : v),
          1
        ) + "\n"
      );
      process.exit(exitCode);
    },
    (e: unknown) => {
      const cause =
        e instanceof Psr1VisitorRefusal || e instanceof Psr1B15Refusal
          ? e.cause
          : String((e as { cause?: unknown })?.cause ?? "FAILURE");
      const message = (e as Error)?.message ?? String(e);
      const i = argv.indexOf("--dir");
      const dirArg = i >= 0 && i + 1 < argv.length ? argv[i + 1] : null;
      let phase: Psr1VisitorPhase = { kind: "READ_ONLY" };
      try {
        phase = psr1VisitorPhaseOf(dirArg, argv[0] ?? "");
      } catch {
        /* guidance falls back to the read-only text */
      }
      process.stderr.write(
        `REFUSED ${
          message.startsWith(`${cause}:`) ? message : `${cause}: ${message}`
        }\n`
      );
      process.stderr.write(
        `NEXT: ${psr1VisitorGuidance({
          command: argv[0] ?? "",
          cause,
          message,
          phase,
        })}\n`
      );
      process.exit(
        e instanceof Psr1VisitorRefusal || e instanceof Psr1B15Refusal ? 2 : 1
      );
    }
  );
}
