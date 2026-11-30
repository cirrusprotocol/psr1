// PSR-1 Lite V1 — B15 bounded public transfer path (DEP-PUB) for ONE isolated devnet deployment.
//
// Scope (B15 contract correction V3, DEP-PUB; a proposal until adopted):
//   operator:  verify the deployment, initialize the config (first caller), provision the shard,
//              the domain-1 registration and the canonical ALT;
//   sender:    one D1-class transition creating a PSR output owned by a distinct recipient;
//   recipient: generate the delivery secret, recover owned notes from public history with that
//              secret only, and spend one recovered note (S2-class: settle + change).
//
// TARGET. Signing and sending are possible only against the SELECTED deployment pinned below
// (devnet genesis, program id, release artifact, chain id, operator). A deployment record cannot
// retarget another network or program. The only other mode is --local-rehearsal: a loopback RPC,
// a genesis that is no public cluster, and a chain id distinct from the devnet target (G1).
//
// It is NOT the B14 journal and never calls psr1V1OpenJournal, whose fresh-ledger precondition is
// unchanged. Instead each role keeps a DURABLE, file-backed attempt record (every signed envelope
// is persisted before it leaves the process — before its simulation as well as before any send;
// every pre-send observation is persisted before the first envelope; every start re-derives the
// decision from finalized state) and refuses a second process on the same state directory.
//
// OBSERVATIONS. Every account read names a finalized floor; a response whose context is not a
// safe integer at or above that floor is refused before its value (including an explicit null)
// is used. Immediately before every signature and every (re)transmission the selected target is
// re-verified (genesis, release payload and authority, config, and the ALT for a transition).
//
// SUCCESS. An attempt is LANDED only when one of ITS retained envelopes is finalized with
// err === null, the landed message bytes equal the retained ones, and the attempt's own effect
// validates (a transition: the record at its TID carrying its E and payloads; a spend: also the
// nullifier marker). Account presence alone never counts: a prefunded address is ABSENT, a
// foreign occupant (or a nullifier consumed by another attempt) is a STOP. The transition's own
// historical facts come from its authenticated landed transaction (event, balances, top-ups);
// the first exact post-readback is retained once; later runs check only current ledger health.
//
// DUPLICATE SENDS. One purpose = one core (one E, one TID). While unresolved, only the identical
// signed bytes are retransmitted (blockhash still valid at finalized height; sent only after a
// successful simulation of those bytes) or the SAME core is re-signed under a new blockhash
// (REFRESH: same TID, so a second landing is refused on-chain). A new core for a purpose needs
// --new-attempt AND RESOLVED_FAILED (window closed at finalized, effect absent, no retained
// envelope can still land — including the case of no envelope at all).
//
// Never prints or writes a secret key, the recipient secret, an opening's rNote/nk, or a witness.
// Recipient openings stay in the recipient's state directory (mode 0600).

import * as childProcess from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  AddressLookupTableAccount,
  AddressLookupTableProgram,
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import { BN, BorshInstructionCoder } from "@anchor-lang/core";

import { initPsr1HFold } from "../../lib/psr1/hfold";
import {
  initPsr1Delivery,
  psr1V1DeliveryOwnFromSecret,
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
} from "../../lib/psr1/delivery";
import { constructNewAttempt } from "../../lib/psr1/witness";
import { proveNewAttempt } from "../../lib/psr1/prover";
import {
  PSR1_LITE_V1_CIRCUIT_NAME,
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_MANIFEST_PATH,
  comparePsr1ArtifactDigestsPartial,
  inspectPsr1ProvingKey,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
} from "../../lib/psr1/artifact_manifest";
import type { Psr1SubmissionCore } from "../../lib/psr1/submission_core";
import {
  deserializePsr1SubmissionCore,
  serializePsr1SubmissionCore,
} from "../../lib/psr1/submission_core";
import {
  assertPsr1V1PresubmissionBind,
  psr1V1AssembleTransitionIntent,
  psr1V1ProgramSideStatement,
} from "../../lib/psr1/transition_intent";
import type { Psr1V1TransitionIntentInput } from "../../lib/psr1/transition_intent";
import {
  buildPsr1V1InitDomainInstruction,
  buildPsr1V1InitShardInstruction,
  buildPsr1V1TransitionInstruction,
  psr1V1ComputeUnitLimitInstruction,
  psr1V1TransitionArgsFromCore,
} from "../../lib/psr1/instruction";
import type { Psr1V1TransitionAccounts } from "../../lib/psr1/instruction";
import {
  psr1V1Deployment,
  psr1V1NullifierMarkerAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
} from "../../lib/psr1/deployment";
import type { Psr1V1Deployment } from "../../lib/psr1/deployment";
import {
  decodePsr1V1DomainRegistration,
  decodePsr1V1NullifierMarker,
  decodePsr1V1PublicationRecord,
  decodePsr1V1ShardFrontier,
  decodePsr1V1VerifierConfigHead,
} from "../../lib/psr1/accounts";
import type { Psr1AccountSnapshot } from "../../lib/psr1/accounts";
import {
  psr1V1BindCluster,
  psr1V1ClassifyEnvelope,
  psr1V1DecodeAcceptedEvents,
  psr1V1FetchAccountSnapshot,
  psr1V1FetchTransactionOutcome,
  psr1V1JsonOf,
  psr1V1ReadBlockHeight,
  psr1V1ReadLatestBlockhash,
  psr1V1ReadRentMinimum,
  psr1V1ReadSlot,
  psr1V1RecoverRecipientNotes,
  psr1V1SafeU53,
  psr1V1Simulate,
} from "./psr1_lite_v1_submission";
import type {
  Psr1V1ClusterBinding,
  Psr1V1TransactionRead,
} from "./psr1_lite_v1_submission";

const REPO_ROOT = path.resolve(__dirname, "..", "..");
const UPGRADEABLE_LOADER = new PublicKey(
  "BPFLoaderUpgradeab1e11111111111111111111111"
);
const ALT_PROGRAM = AddressLookupTableProgram.programId;
const SYSTEM = SystemProgram.programId;
const U64_MAX = (1n << 64n) - 1n;
const RING_LEN = 32;
const RECORD_SCHEMA = "psr1-b15-devnet-deployment-record/1";
const STATE_SCHEMA = "psr1-b15-dep-pub-state/3";
const BUDGET_SCHEMA = "psr1-b15-budget/1";
const DRIVE_TIMEOUT_MS = 15 * 60 * 1000;
const POLL_MS = 2500;
const RETRANSMIT_EVERY_MS = 12000;
/**
 * createLookupTable needs its recent slot in SlotHashes (512 entries, at the bank). A generation
 * with no retained envelope whose recent slot is older than this at FINALIZED is closed and a new
 * address is derived on rerun; closing early only costs a new address, never an effect.
 */
const ALT_RECENT_SLOT_MAX_AGE = 256n;
/** Anchor codes (idl/shielded_pool_anchor.json): P3.4 runs before P3.5 in psr1_transition.rs. */
const ERR_TRANSITION_ALREADY_ACCEPTED = 6070;
const ERR_NULLIFIER_ALREADY_CONSUMED = 6072;
/** History page bound for the intervening-transition check (F5); a full page is UNAVAILABLE. */
const HISTORY_PAGE_LIMIT = 100;
/** A JSON-RPC body above this size is retained in the transcript as its digest and summary. */
const TRANSCRIPT_BODY_LIMIT = 256 * 1024;

/**
 * V2 §13.2 T-2: the feature gates whose syscalls the selected release imports
 * (sol_alt_bn128_group_op, sol_alt_bn128_compression, sol_poseidon). Identities from
 * agave-feature-set 3.1.12 src/lib.rs:698-699, 706-707, 834-835 (the local toolchain's crate).
 */
export const PSR1_B15_FEATURE_GATES = Object.freeze({
  enable_alt_bn128_syscall: "A16q37opZdQMCbe5qJ6xpBB9usykfv8jZaMkxvZQi4GJ",
  enable_alt_bn128_compression_syscall:
    "EJJewYSddEEtSZHiqugnvhQHiWyZKjkFDQASd7oKSagn",
  enable_poseidon_syscall: "FL9RsQA6TVUoh5xJQ9d936RHSebA1NLQqe3Zv9sXZRpr",
});
const FEATURE_PROGRAM = new PublicKey(
  "Feature111111111111111111111111111111111111"
);

/** The bytes of this tool and of the reused B14 module, read when this module initializes. */
const TOOL_SHA256_AT_LOAD = crypto
  .createHash("sha256")
  .update(fs.readFileSync(__filename))
  .digest("hex");
const SUBMISSION_SHA256_AT_LOAD = crypto
  .createHash("sha256")
  .update(
    fs.readFileSync(
      path.join(__dirname, `psr1_lite_v1_submission${path.extname(__filename)}`)
    )
  )
  .digest("hex");

// ── The selected target (pinned; a record cannot change it) ──────────────────

/** Genesis hashes of the public clusters (each also embedded in the Agave 3.1.13 CLI). */
export const PSR1_B15_PUBLIC_GENESIS: Readonly<Record<string, string>> =
  Object.freeze({
    "mainnet-beta": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
    testnet: "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
    devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  });

/**
 * The one deployment this tool may sign for on a public cluster. `chainId` is the PROPOSED
 * OD-B15-3 assignment for this program id on devnet (distinct from 1, which every local
 * rehearsal and the historical E593 devnet config use); `releaseArtifactSha256` is the
 * `--cfg psr1_b15_devnet` build of the reviewed source. Any change is a code change and is
 * reviewed as one.
 */
export const PSR1_B15_SELECTED = Object.freeze({
  cluster: "devnet",
  genesisHash: PSR1_B15_PUBLIC_GENESIS.devnet,
  programId: "6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA",
  releaseArtifactSha256:
    "04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92",
  chainId: "2",
  shardIds: Object.freeze(["1"]),
  operator: "2RgrWzD4r1vrkg8GvpcubjXEjhj76Y948JbpFD7dG4tv",
});

// ── Refusals ──────────────────────────────────────────────────────────────────

export class Psr1B15Refusal extends Error {
  readonly cause: string;
  constructor(cause: string, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1B15Refusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1B15Refusal.prototype);
  }
}
function refuse(cause: string, detail: string): never {
  throw new Psr1B15Refusal(cause, detail);
}

const sha256Hex = (b: Uint8Array | string): string =>
  crypto.createHash("sha256").update(b).digest("hex");
const nowIso = (): string => new Date().toISOString();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
const unb64 = (s: string): Uint8Array =>
  Uint8Array.from(Buffer.from(s, "base64"));
const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const explorer = (sig: string, cluster: string): string | null =>
  cluster === "devnet"
    ? `https://explorer.solana.com/tx/${sig}?cluster=devnet`
    : null;

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function bs58encode(b: Uint8Array): string {
  let n = BigInt("0x" + (hexOf(b) || "0"));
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

// ── Deployment record ────────────────────────────────────────────────────────

export interface Psr1B15DeploymentRecord {
  readonly schema: string;
  /** "devnet" for the selected deployment; "local" for a rehearsal. */
  readonly cluster: string;
  readonly rpcUrl: string;
  readonly expectedGenesisHash: string;
  readonly programId: string;
  /** The selected release artifact, compared byte for byte with the deployed payload. */
  readonly releaseArtifactPath: string;
  readonly releaseArtifactSha256: string;
  /** Decimal u64, assigned under B12C §6.4. */
  readonly chainId: string;
  readonly shardIds: readonly string[];
  /** Upgrade authority = config admin = ALT authority. */
  readonly operator: string;
}

const RECORD_KEYS = [
  "chainId",
  "cluster",
  "expectedGenesisHash",
  "operator",
  "programId",
  "releaseArtifactPath",
  "releaseArtifactSha256",
  "rpcUrl",
  "schema",
  "shardIds",
];

export function psr1B15ParseRecord(text: string): Psr1B15DeploymentRecord {
  let r: any;
  try {
    r = JSON.parse(text);
  } catch {
    refuse("RECORD_SCHEMA", "the deployment record is not JSON");
  }
  if (r === null || typeof r !== "object" || Array.isArray(r))
    refuse("RECORD_SCHEMA", "the deployment record is not an object");
  if (Object.keys(r).sort().join(",") !== RECORD_KEYS.join(","))
    refuse("RECORD_SCHEMA", `record keys must be exactly ${RECORD_KEYS}`);
  if (r.schema !== RECORD_SCHEMA)
    refuse("RECORD_SCHEMA", `schema must be ${RECORD_SCHEMA}`);
  for (const k of RECORD_KEYS.filter((k) => k !== "shardIds"))
    if (typeof r[k] !== "string" || r[k].length === 0)
      refuse("RECORD_SCHEMA", `${k} must be a non-empty string`);
  for (const k of ["programId", "operator"]) {
    try {
      new PublicKey(r[k]);
    } catch {
      refuse("RECORD_SCHEMA", `${k} is not a public key`);
    }
  }
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(r.expectedGenesisHash))
    refuse("RECORD_SCHEMA", "expectedGenesisHash is not base58");
  if (!/^[0-9a-f]{64}$/.test(r.releaseArtifactSha256))
    refuse("RECORD_SCHEMA", "releaseArtifactSha256 is not lowercase hex");
  if (!/^(0|[1-9][0-9]*)$/.test(r.chainId) || BigInt(r.chainId) > U64_MAX)
    refuse("RECORD_SCHEMA", "chainId is not a canonical decimal u64");
  if (
    !Array.isArray(r.shardIds) ||
    r.shardIds.length < 1 ||
    r.shardIds.some(
      (s: unknown) =>
        typeof s !== "string" || !/^[1-9][0-9]*$/.test(s) || BigInt(s) > U64_MAX
    ) ||
    new Set(r.shardIds).size !== r.shardIds.length
  )
    refuse(
      "RECORD_SCHEMA",
      "shardIds must be distinct canonical decimals >= 1"
    );
  let url: URL;
  try {
    url = new URL(r.rpcUrl);
  } catch {
    refuse("RECORD_SCHEMA", "rpcUrl is not a URL");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:")
    refuse("RECORD_SCHEMA", "rpcUrl must be http(s)");
  return Object.freeze({ ...r, shardIds: Object.freeze([...r.shardIds]) });
}

/**
 * Admit (record, observed genesis) for a run. Default: the record must name exactly the
 * selected deployment and the RPC must answer with the devnet genesis. --local-rehearsal:
 * loopback RPC, a non-public genesis, the selected program and artifact, and a chain id
 * distinct from the devnet target's.
 */
export function psr1B15AssertSelectedTarget(
  record: Psr1B15DeploymentRecord,
  observedGenesis: string,
  localRehearsal: boolean
): void {
  const S = PSR1_B15_SELECTED;
  const same = (k: string, got: string, want: string) => {
    if (got !== want)
      refuse("TARGET_NOT_SELECTED", `${k} ${got} is not the selected ${want}`);
  };
  same("programId", record.programId, S.programId);
  same(
    "releaseArtifactSha256",
    record.releaseArtifactSha256,
    S.releaseArtifactSha256
  );
  same("operator", record.operator, S.operator);
  same("shardIds", record.shardIds.join(","), S.shardIds.join(","));
  if (observedGenesis !== record.expectedGenesisHash)
    refuse(
      "CLUSTER_MISMATCH",
      `the RPC genesis ${observedGenesis} differs from the record's ${record.expectedGenesisHash}`
    );
  if (!localRehearsal) {
    same("cluster", record.cluster, S.cluster);
    same("expectedGenesisHash", record.expectedGenesisHash, S.genesisHash);
    same("chainId", record.chainId, S.chainId);
    return;
  }
  const host = new URL(record.rpcUrl).hostname;
  if (!["127.0.0.1", "localhost", "[::1]", "::1"].includes(host))
    refuse("LOCAL_REHEARSAL", "a rehearsal RPC must be loopback");
  if (Object.values(PSR1_B15_PUBLIC_GENESIS).includes(observedGenesis))
    refuse("LOCAL_REHEARSAL", "a rehearsal must not run on a public cluster");
  if (record.cluster !== "local")
    refuse("LOCAL_REHEARSAL", 'a rehearsal record names cluster "local"');
  if (record.chainId === S.chainId)
    refuse(
      "LOCAL_REHEARSAL",
      "a rehearsal must use a chain_id distinct from the devnet target (G1)"
    );
}

// ── Keys (role custody directories) ──────────────────────────────────────────

function assertPrivateDir(dir: string): void {
  const st = fs.statSync(dir);
  if (!st.isDirectory()) refuse("KEY_CUSTODY", `${dir} is not a directory`);
  if ((st.mode & 0o077) !== 0)
    refuse("KEY_CUSTODY", `${dir} must not be group/other accessible`);
}

export function psr1B15LoadKeypair(dir: string, name: string): Keypair {
  assertPrivateDir(dir);
  const p = path.join(dir, `${name}.json`);
  const st = fs.lstatSync(p);
  if (!st.isFile() || (st.mode & 0o077) !== 0)
    refuse("KEY_CUSTODY", `${name}.json must be a regular file of mode 0600`);
  const arr = JSON.parse(fs.readFileSync(p, "utf8"));
  if (!Array.isArray(arr) || arr.length !== 64)
    refuse("KEY_CUSTODY", `${name}.json is not a 64-byte secret key`);
  return Keypair.fromSecretKey(Uint8Array.from(arr));
}

function loadRecipientSecret(dir: string): bigint {
  assertPrivateDir(dir);
  const p = path.join(dir, "psr_secret.json");
  const st = fs.lstatSync(p);
  if (!st.isFile() || (st.mode & 0o077) !== 0)
    refuse(
      "KEY_CUSTODY",
      "psr_secret.json must be a regular file of mode 0600"
    );
  const j = JSON.parse(fs.readFileSync(p, "utf8"));
  if (typeof j.sk !== "string" || !/^[1-9][0-9]*$/.test(j.sk))
    refuse("KEY_CUSTODY", "psr_secret.json is malformed");
  const sk = BigInt(j.sk);
  if (sk < 1n || sk > PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER - 1n)
    refuse("KEY_CUSTODY", "the recipient secret is outside [1, l-1]");
  return sk;
}

/** A uniform scalar in [1, l-1] by rejection sampling over 251-bit candidates. */
export function psr1B15SampleScalar(
  rand: (n: number) => Buffer = crypto.randomBytes
): bigint {
  const l = PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER;
  for (let i = 0; i < 256; i++) {
    const b = rand(32);
    b[0] &= 0x07;
    const v = BigInt("0x" + b.toString("hex"));
    if (v >= 1n && v <= l - 1n) return v;
  }
  refuse("RNG", "no admissible scalar in 256 draws");
}

// ── Durable per-role state ───────────────────────────────────────────────────

/** One simulation of an envelope's exact bytes. Only an "OK" last simulation permits a send. */
export interface Psr1B15Simulation {
  readonly at: string;
  readonly outcome: "OK" | "ERR" | "THREW";
  readonly errJson: string | null;
  readonly unitsConsumed: string | null;
  /** THREW: the RPC error message (no secret is ever part of a simulation request). */
  readonly detail: string | null;
}

export interface Psr1B15Envelope {
  readonly index: number;
  readonly wireB64: string;
  readonly signature: string;
  readonly blockhash: string;
  readonly lastValidBlockHeight: string;
  readonly cls: "ORIGINAL" | "REFRESH" | "REBUILD";
  readonly createdAt: string;
  readonly context: Record<string, string> | null;
  /** Persisted (empty) before the first simulation; every later simulation is appended. */
  readonly simulations: Psr1B15Simulation[];
  readonly transmissions: { at: string; result: string }[];
}

export interface Psr1B15Attempt {
  readonly id: string;
  readonly purpose: string;
  readonly kind: "OPERATOR" | "TRANSITION";
  /** The account whose VALID state is this attempt's effect. */
  readonly effectAddress: string;
  readonly coreB64: string | null;
  readonly coreDigest: string | null;
  readonly wHi: string | null;
  readonly meta: Record<string, string>;
  /** Observations taken once, before the first envelope; reused on every restart. */
  readonly pre: Record<string, string> | null;
  readonly envelopes: Psr1B15Envelope[];
  resolution: null | {
    status: "LANDED" | "COMPATIBLE_EXISTING" | "RESOLVED_FAILED";
    signature: string | null;
    slot: string | null;
    at: string;
    /** RESOLVED_FAILED: why (WINDOW_CLOSED, LANDED_WITH_ERROR, ALT_EXPIRED, ALT_RECENT_SLOT_AGED). */
    reason?: string;
    /** A retained envelope's finalized error, when one landed with an error. */
    error?: string | null;
  };
  /** A transition's immutable landed facts, retained at its first verification. */
  landing?: Record<string, unknown> | null;
  /** The first exact post-readback (or why none is available), retained once. */
  firstPost?: Record<string, unknown> | null;
}

export interface Psr1B15State {
  readonly schema: string;
  readonly role: string;
  readonly recordSha256: string;
  readonly programId: string;
  readonly genesisHash: string;
  readonly attempts: Psr1B15Attempt[];
  alt: null | { address: string; members: string[]; lastExtendedSlot: string };
}

export class Psr1B15StateStore {
  readonly dir: string;
  readonly state: Psr1B15State;
  private readonly lockPath: string;
  private released = false;

  private constructor(dir: string, lockPath: string, state: Psr1B15State) {
    this.dir = dir;
    this.lockPath = lockPath;
    this.state = state;
  }

  /** Exclusive lock, then load (or create) and bind to the record and cluster. */
  static open(
    dir: string,
    binding: {
      role: string;
      recordSha256: string;
      programId: string;
      genesisHash: string;
    }
  ): Psr1B15StateStore {
    assertPrivateDir(dir);
    const lockPath = path.join(dir, "LOCK");
    let fd: number;
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
    } catch {
      refuse(
        "STATE_LOCKED",
        `${lockPath} exists: another process holds this state, or a crashed run left it; ` +
          `confirm no process uses it before removing the lock by hand`
      );
    }
    fs.writeSync(fd, `${process.pid} ${nowIso()}\n`);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    try {
      const p = path.join(dir, "state.json");
      let state: Psr1B15State;
      if (fs.existsSync(p)) {
        state = JSON.parse(fs.readFileSync(p, "utf8"));
        if (state.schema !== STATE_SCHEMA)
          refuse("STATE_SCHEMA", "unknown state schema");
        for (const k of [
          "role",
          "recordSha256",
          "programId",
          "genesisHash",
        ] as const)
          if (state[k] !== binding[k])
            refuse(
              "STATE_BINDING",
              `state ${k} ${state[k]} differs from this run's ${binding[k]}`
            );
      } else
        state = {
          schema: STATE_SCHEMA,
          ...binding,
          attempts: [],
          alt: null,
        };
      const store = new Psr1B15StateStore(dir, lockPath, state);
      store.save();
      return store;
    } catch (e) {
      fs.unlinkSync(lockPath);
      throw e;
    }
  }

  /** Atomic replace: temp file, fsync, rename, fsync the directory. */
  save(): void {
    const p = path.join(this.dir, "state.json");
    const tmp = p + ".tmp";
    const fd = fs.openSync(tmp, "w", 0o600);
    fs.writeSync(fd, JSON.stringify(this.state, null, 1) + "\n");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmp, p);
    const dfd = fs.openSync(this.dir, "r");
    fs.fsyncSync(dfd);
    fs.closeSync(dfd);
  }

  release(): void {
    if (this.released) return;
    this.released = true;
    fs.unlinkSync(this.lockPath);
  }

  latest(purpose: string): Psr1B15Attempt | null {
    const a = this.state.attempts.filter((x) => x.purpose === purpose);
    return a.length === 0 ? null : a[a.length - 1];
  }

  newAttempt(
    purpose: string,
    kind: "OPERATOR" | "TRANSITION",
    effectAddress: PublicKey,
    extra: {
      coreB64?: string;
      coreDigest?: string;
      wHi?: string;
      meta?: Record<string, string>;
      pre?: Record<string, string>;
    } = {}
  ): Psr1B15Attempt {
    const n = this.state.attempts.filter((x) => x.purpose === purpose).length;
    const a: Psr1B15Attempt = {
      id: `${purpose}#${n + 1}`,
      purpose,
      kind,
      effectAddress: effectAddress.toBase58(),
      coreB64: extra.coreB64 ?? null,
      coreDigest: extra.coreDigest ?? null,
      wHi: extra.wHi ?? null,
      meta: extra.meta ?? {},
      pre: extra.pre ?? null,
      envelopes: [],
      resolution: null,
    };
    this.state.attempts.push(a);
    this.save();
    return a;
  }

  /** Private data (mode 0600, exclusive create) in the state directory. */
  writePrivate(name: string, text: string): string {
    const p = path.join(this.dir, name);
    const fd = fs.openSync(p, "wx", 0o600);
    fs.writeSync(fd, text);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    return p;
  }
}

// ── Pure decisions (unit-tested) ─────────────────────────────────────────────

/** VALID: this attempt's effect. ABSENT: nothing there (or only prefunded lamports). FOREIGN: anything else. */
export type Psr1B15Effect = "VALID" | "ABSENT" | "FOREIGN";

const isPrefundOnly = (s: Psr1AccountSnapshot): boolean =>
  new PublicKey(s.owner).equals(SYSTEM) && s.data.length === 0;

/** The publication record at an attempt's TID: VALID only with its E and its active payloads. */
export function psr1B15ClassifyRecord(
  programId: PublicKey,
  s: Psr1AccountSnapshot | null,
  core: Pick<Psr1SubmissionCore, "ephemeralPublic" | "ciphertexts">
): Psr1B15Effect {
  if (s === null || isPrefundOnly(s)) return "ABSENT";
  try {
    const d = decodePsr1V1PublicationRecord(programId, s);
    const want = core.ciphertexts.filter((c) => c !== null);
    return d.ephemeralPublic === core.ephemeralPublic &&
      psr1V1JsonOf(d.payloads) === psr1V1JsonOf(want)
      ? "VALID"
      : "FOREIGN";
  } catch {
    return "FOREIGN";
  }
}

/** A spend: the marker AND this attempt's record. A marker without our record = consumed elsewhere. */
export function psr1B15ClassifySpend(
  programId: PublicKey,
  marker: Psr1AccountSnapshot | null,
  record: Psr1AccountSnapshot | null,
  core: Pick<Psr1SubmissionCore, "ephemeralPublic" | "ciphertexts">
): Psr1B15Effect {
  const r = psr1B15ClassifyRecord(programId, record, core);
  if (marker === null || isPrefundOnly(marker))
    return r === "ABSENT" ? "ABSENT" : "FOREIGN";
  try {
    decodePsr1V1NullifierMarker(programId, marker);
  } catch {
    return "FOREIGN";
  }
  return r === "VALID" ? "VALID" : "FOREIGN";
}

export type Psr1B15Decision =
  | "DONE"
  | "BUILD_FIRST"
  | "WAIT_UNFINALIZED"
  | "RETRANSMIT_IDENTICAL_ONLY"
  | "REBUILD_ALLOWED"
  | "REFRESH_SAME_CORE"
  | "RESOLVED_FAILED"
  | "STOP_EFFECT_CONFLICT"
  | "STOP_LANDED_WITH_ERROR"
  | "STOP_INCONSISTENT";

export interface Psr1B15Observation {
  readonly kind: "OPERATOR" | "TRANSITION";
  /** Read at finalized with minContextSlot at or above every finalized landing seen. */
  readonly effect: Psr1B15Effect;
  /** A retained envelope finalized with err === null. */
  readonly landedOk: boolean;
  /** A retained envelope finalized with an error (its JSON), else null. */
  readonly landedErr: string | null;
  /** A processed/confirmed status not yet finalized. */
  readonly unfinalizedStatus: boolean;
  readonly envelopeCount: number;
  readonly finalizedBlockHeight: bigint;
  /** Over every retained envelope; null iff envelopeCount === 0. */
  readonly maxLastValidBlockHeight: bigint | null;
  readonly finalizedSlot: bigint;
  readonly wHi: bigint | null;
}

export function psr1B15Decide(o: Psr1B15Observation): Psr1B15Decision {
  if ((o.envelopeCount === 0) !== (o.maxLastValidBlockHeight === null))
    return "STOP_INCONSISTENT";
  if (o.kind === "TRANSITION" && o.wHi === null) return "STOP_INCONSISTENT";
  if (o.effect === "FOREIGN") return "STOP_EFFECT_CONFLICT";
  // An operator account is idempotent by state: a VALID one (ours or pre-existing) is done.
  if (o.kind === "OPERATOR" && o.effect === "VALID") return "DONE";
  // A transition is done only with BOTH its own successful landing and its own effect.
  if (o.kind === "TRANSITION" && o.effect === "VALID" && o.landedOk)
    return "DONE";
  if (o.unfinalizedStatus) return "WAIT_UNFINALIZED";
  // A landing without its effect, or an effect without a retained landing, is not success.
  if (o.landedOk || o.effect === "VALID") return "STOP_INCONSISTENT";
  // No envelope ever left the process (each is persisted before its simulation), the effect is
  // absent at finalized, and a closed window means no unknown envelope could land either (F3).
  if (o.envelopeCount === 0)
    return o.kind === "TRANSITION" && o.finalizedSlot > (o.wHi as bigint)
      ? "RESOLVED_FAILED"
      : "BUILD_FIRST";
  const live =
    o.maxLastValidBlockHeight !== null &&
    o.finalizedBlockHeight <= o.maxLastValidBlockHeight;
  if (o.landedErr !== null) {
    if (o.kind === "TRANSITION" && o.finalizedSlot > (o.wHi as bigint))
      return live ? "WAIT_UNFINALIZED" : "RESOLVED_FAILED";
    // An operator attempt has no window: once no retained envelope can still land, its
    // finalized error is terminal (bounded: a new attempt needs --new-attempt; F3).
    if (o.kind === "OPERATOR")
      return live ? "WAIT_UNFINALIZED" : "RESOLVED_FAILED";
    return "STOP_LANDED_WITH_ERROR";
  }
  if (live) return "RETRANSMIT_IDENTICAL_ONLY";
  if (o.kind === "OPERATOR") return "REBUILD_ALLOWED";
  if (o.finalizedSlot > (o.wHi as bigint)) return "RESOLVED_FAILED";
  return "REFRESH_SAME_CORE";
}

/** What a transition command does with the retained attempt for its purpose. */
export type Psr1B15Plan = "CREATE" | "DRIVE" | "VERIFY_ONLY";

export function psr1B15PlanTransition(
  prior: Pick<Psr1B15Attempt, "id" | "resolution"> | null,
  newAttempt: boolean
): Psr1B15Plan {
  if (prior === null) return "CREATE";
  if (prior.resolution === null) {
    if (newAttempt)
      refuse(
        "ATTEMPT_UNRESOLVED",
        `${prior.id} is unresolved; a new intent could double the effect`
      );
    return "DRIVE";
  }
  if (prior.resolution.status === "LANDED") {
    if (newAttempt)
      refuse(
        "ALREADY_LANDED",
        `${prior.id} landed; a purpose is never repeated`
      );
    return "VERIFY_ONLY";
  }
  if (prior.resolution.status === "RESOLVED_FAILED") {
    if (!newAttempt)
      refuse(
        "ATTEMPT_RESOLVED_FAILED",
        `${prior.id} closed without effect; pass --new-attempt to create a new intent`
      );
    return "CREATE";
  }
  refuse(
    "STATE_INTEGRITY",
    `${prior.id}: unexpected ${prior.resolution.status}`
  );
}

/**
 * What an operator command does with the retained attempt for a purpose. A RESOLVED_FAILED
 * attempt closed by a finalized error (or any non-ALT closure) is terminal: a new attempt needs
 * --new-attempt. An ALT generation closed because it can no longer land (expired or aged, no
 * effect) is replaced by a new address without the flag, as before.
 */
export type Psr1B15OperatorPlan = "CREATE" | "DRIVE" | "DONE";

export function psr1B15PlanOperator(
  prior: Pick<Psr1B15Attempt, "id" | "purpose" | "resolution"> | null,
  newAttempt: boolean
): Psr1B15OperatorPlan {
  if (prior === null) return "CREATE";
  if (prior.resolution === null) {
    if (newAttempt)
      refuse(
        "ATTEMPT_UNRESOLVED",
        `${prior.id} is unresolved; resolve it before a new attempt`
      );
    return "DRIVE";
  }
  const st = prior.resolution.status;
  if (st === "LANDED" || st === "COMPATIBLE_EXISTING") {
    if (newAttempt)
      refuse("ALREADY_LANDED", `${prior.id} is ${st}; nothing to repeat`);
    return "DONE";
  }
  const altGeneration =
    prior.purpose === "ALT-CREATE" &&
    (prior.resolution.reason === "ALT_EXPIRED" ||
      prior.resolution.reason === "ALT_RECENT_SLOT_AGED");
  if (altGeneration || newAttempt) return "CREATE";
  refuse(
    "ATTEMPT_RESOLVED_FAILED",
    `${prior.id} closed (${prior.resolution.reason ?? "?"}${
      prior.resolution.error ? ` ${prior.resolution.error}` : ""
    }); inspect it, then pass --new-attempt to create a new attempt`
  );
}

/**
 * Whether an envelope's last retained simulation succeeded. Necessary, never sufficient: every
 * transmission also consumes a successful simulation of these bytes made by this process
 * immediately before it (transmit, F3); a retained or earlier OK never authorizes a send.
 */
export function psr1B15SendEligibility(
  env: Pick<Psr1B15Envelope, "simulations">
): "TRANSMIT" | "SIMULATE_FIRST" {
  const last = env.simulations[env.simulations.length - 1];
  return last !== undefined && last.outcome === "OK"
    ? "TRANSMIT"
    : "SIMULATE_FIRST";
}

// ── Context ──────────────────────────────────────────────────────────────────

/** The checkout the tool runs from (V2 O-1): HEAD, tree and porcelain status. */
export interface Psr1B15SourceIdentity {
  readonly head: string | null;
  readonly tree: string | null;
  readonly status: readonly string[] | null;
  readonly clean: boolean;
  readonly error: string | null;
}

/** Injected only by offline tests; every CLI context uses DEFAULT_DEPS. */
export interface Psr1B15Deps {
  readonly readRelease: (record: Psr1B15DeploymentRecord) => Uint8Array;
  readonly prove: (
    input: Psr1V1TransitionIntentInput,
    r1cs: string
  ) => {
    core: Psr1SubmissionCore;
    assembled: { sourceShardIds: readonly bigint[] };
    seconds: number;
  };
  readonly sourceIdentity: () => Psr1B15SourceIdentity;
}

/** One account observation: the floor requested and the context actually returned (F2/F7). */
export interface Psr1B15Read {
  readonly at: string;
  readonly address: string;
  readonly minContextSlot: string;
  readonly contextSlot: string;
  readonly value: null | {
    readonly owner: string;
    readonly lamports: string;
    readonly executable: boolean;
    readonly dataLength: number;
    readonly dataSha256: string;
  };
}

/** The target facts re-verified immediately before each signature and transmission (F6). */
export interface Psr1B15FreshScope {
  readonly phase: Psr1B15Phase;
  readonly alt: string | null;
}

/**
 * SELECTED and LOCAL_REHEARSAL are set only by openCtx, after psr1B15AssertSelectedTarget.
 * OFFLINE_NO_SEND (psr1B15OfflineContext, tests over an RPC double) can read, verify and
 * record, but refuses every signature and transmission before either is attempted.
 */
type Psr1B15Gate = "SELECTED" | "LOCAL_REHEARSAL" | "OFFLINE_NO_SEND";

interface Ctx {
  readonly record: Psr1B15DeploymentRecord;
  readonly recordSha256: string;
  readonly connection: Connection;
  readonly programId: PublicKey;
  readonly deployment: Psr1V1Deployment;
  readonly genesisHash: string;
  readonly evidenceDir: string | null;
  readonly runStamp: string;
  readonly gate: Psr1B15Gate;
  readonly deps: Psr1B15Deps;
  binding: Psr1V1ClusterBinding | null;
  /** Every account read of this run: requested floor and returned context (F2/F7). */
  readonly reads: Psr1B15Read[];
  /** Every freshness verification before a signature or transmission (F6). */
  readonly freshness: Record<string, unknown>[];
  /** The raw JSON-RPC transcript file of this run, when evidence is retained (F7). */
  readonly transcript: string | null;
  /** What assertTargetFresh re-verifies; set by each command before it can sign (F6). */
  fresh: Psr1B15FreshScope | null;
}
export type Psr1B15Context = Ctx;

/** An offline context over an injected RPC double. It can never sign or send. */
export function psr1B15OfflineContext(input: {
  readonly recordText: string;
  readonly connection: Connection;
  readonly genesisHash: string;
  readonly evidenceDir: string | null;
  readonly deps: Psr1B15Deps;
}): Psr1B15Context {
  const record = psr1B15ParseRecord(input.recordText);
  if (input.genesisHash !== record.expectedGenesisHash)
    refuse("CLUSTER_MISMATCH", "the double's genesis differs from the record");
  const programId = new PublicKey(record.programId);
  return {
    record,
    recordSha256: sha256Hex(input.recordText),
    connection: input.connection,
    programId,
    deployment: psr1V1Deployment(programId),
    genesisHash: input.genesisHash,
    evidenceDir: input.evidenceDir,
    runStamp: nowIso().replace(/[-:.]/g, ""),
    gate: "OFFLINE_NO_SEND",
    deps: input.deps,
    binding: null,
    reads: [],
    freshness: [],
    transcript: null,
    fresh: null,
  };
}

/** A transcript entry's body: verbatim up to TRANSCRIPT_BODY_LIMIT, else its digest and summary. */
export function psr1B15TranscriptBody(text: string): Record<string, unknown> {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes <= TRANSCRIPT_BODY_LIMIT) return { raw: text };
  const out: Record<string, unknown> = {
    elided: true,
    bytes,
    sha256: sha256Hex(text),
  };
  try {
    const j = JSON.parse(text);
    if (j?.id !== undefined) out.id = j.id;
    if (j?.method !== undefined) out.method = j.method;
    const ctxSlot = j?.result?.context?.slot;
    if (ctxSlot !== undefined) out.contextSlot = ctxSlot;
    const v = j?.result?.value;
    if (v && Array.isArray(v.data) && v.data[1] === "base64") {
      const data = Buffer.from(String(v.data[0]), "base64");
      out.account = {
        owner: v.owner,
        lamports: v.lamports,
        executable: v.executable,
        space: v.space ?? null,
        dataBytes: data.length,
        dataSha256: sha256Hex(data),
        dataHead: data.subarray(0, 64).toString("hex"),
      };
    }
  } catch {
    out.parse = "NOT_JSON";
  }
  return out;
}

type Psr1B15FetchLike = (
  input: unknown,
  init?: { body?: unknown }
) => Promise<{
  status: number;
  statusText: string;
  headers: unknown;
  text(): Promise<string>;
}>;

/**
 * A fetch that appends every JSON-RPC request and response body, verbatim (or digested above
 * the limit), with the endpoint origin and UTC times, to an exclusively created JSONL file.
 */
export function psr1B15TranscriptFetch(
  file: string,
  inner: Psr1B15FetchLike,
  makeResponse: (
    text: string,
    res: { status: number; statusText: string; headers: unknown }
  ) => unknown = (text, res) =>
    new (globalThis as any).Response(text, {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
    })
): (input: unknown, init?: { body?: unknown }) => Promise<unknown> {
  fs.closeSync(fs.openSync(file, "wx", 0o644));
  let seq = 0;
  const line = (o: unknown) =>
    fs.appendFileSync(file, JSON.stringify(o) + "\n");
  return async (input, init) => {
    const n = ++seq;
    const at = nowIso();
    let endpoint = "?";
    try {
      endpoint = new URL(String(input)).origin;
    } catch {
      /* recorded as "?" */
    }
    const request = psr1B15TranscriptBody(
      typeof init?.body === "string" ? init.body : String(init?.body ?? "")
    );
    let res;
    try {
      res = await inner(input, init);
    } catch (e: unknown) {
      line({ seq: n, at, endpoint, request, error: String(e) });
      throw e;
    }
    const text = await res.text();
    line({
      seq: n,
      at,
      receivedAt: nowIso(),
      endpoint,
      request,
      status: res.status,
      response: psr1B15TranscriptBody(text),
    });
    return makeResponse(text, res);
  };
}

async function openCtx(
  recordPath: string,
  evidenceDir: string | null,
  localRehearsal: boolean,
  label: string
): Promise<Ctx> {
  const text = fs.readFileSync(recordPath, "utf8");
  const record = psr1B15ParseRecord(text);
  if (evidenceDir !== null && !fs.statSync(evidenceDir).isDirectory())
    refuse("EVIDENCE", `${evidenceDir} is not a directory`);
  const runStamp = nowIso().replace(/[-:.]/g, "");
  const transcript =
    evidenceDir === null
      ? null
      : path.join(evidenceDir, `RPC_${label}_${runStamp}.jsonl`);
  const connection = new Connection(record.rpcUrl, {
    commitment: "confirmed",
    ...(transcript === null
      ? {}
      : {
          fetch: psr1B15TranscriptFetch(transcript, (i, o) =>
            (globalThis as any).fetch(i, o)
          ) as any,
        }),
  });
  const genesisHash = await connection.getGenesisHash();
  psr1B15AssertSelectedTarget(record, genesisHash, localRehearsal);
  const programId = new PublicKey(record.programId);
  return {
    record,
    recordSha256: sha256Hex(text),
    connection,
    programId,
    deployment: psr1V1Deployment(programId),
    genesisHash,
    evidenceDir,
    runStamp,
    gate: localRehearsal ? "LOCAL_REHEARSAL" : "SELECTED",
    deps: DEFAULT_DEPS,
    binding: null,
    reads: [],
    freshness: [],
    transcript,
    fresh: null,
  };
}

function assertSendGate(ctx: Ctx): void {
  if (ctx.gate !== "SELECTED" && ctx.gate !== "LOCAL_REHEARSAL")
    refuse("OFFLINE_NO_SEND", "this context may never sign or send");
}

/**
 * Immediately before any signature and any (re)transmission (F6): the gate, a genesis re-read,
 * then the command's scope re-verified at fresh finalized floors — the selected release payload
 * and upgrade authority, the config (absent-or-ours before initialization), and for a transition
 * the canonical warm ALT. Anything but a positive verdict refuses before the signature or send.
 */
async function assertTargetFresh(ctx: Ctx, what: string): Promise<void> {
  assertSendGate(ctx);
  const g = await ctx.connection.getGenesisHash();
  if (g !== ctx.genesisHash)
    refuse("CLUSTER_MISMATCH", `the RPC genesis changed to ${g}`);
  if (ctx.fresh === null)
    refuse("TARGET_SCOPE", `${what}: no freshness scope is set`);
  const v = await psr1B15Verify(ctx, {
    phase: ctx.fresh.phase,
    alt: ctx.fresh.alt,
    budget: null,
    expectLiability: null,
  });
  ctx.freshness.push({
    at: nowIso(),
    what,
    phase: v.phase,
    verdict: v.verdict,
    finalizedFloor: v.finalizedFloor,
    notPassing: v.checks
      .filter((c) => c.required && c.outcome !== "PASS")
      .map((c) => `${c.id}: ${c.outcome} ${c.detail}`),
  });
  if (!psr1B15VerdictPositive(v.verdict))
    refuse(
      "TARGET_NOT_FRESH",
      `${what}: ${v.phase} ${v.verdict}: ${v.checks
        .filter((c) => c.required && c.outcome !== "PASS")
        .map((c) => `${c.id} ${c.outcome} ${c.detail}`)
        .join("; ")}`
    );
}

async function bind(ctx: Ctx): Promise<Psr1V1ClusterBinding> {
  if (ctx.binding === null) {
    const b = await psr1V1BindCluster(ctx.connection, ctx.programId);
    if (b.genesisHash !== ctx.genesisHash)
      refuse("CLUSTER_MISMATCH", "binding genesis differs");
    ctx.binding = b;
  }
  return ctx.binding;
}

function jsonOf(v: unknown): string {
  return (
    JSON.stringify(
      v,
      (_k, x) =>
        typeof x === "bigint"
          ? x.toString()
          : x instanceof Uint8Array
          ? hexOf(x)
          : x instanceof PublicKey
          ? x.toBase58()
          : x,
      1
    ) + "\n"
  );
}

/** What produced an evidence file: tool and module bytes, the checkout, the run (F7). */
function provenanceOf(ctx: Ctx): Record<string, unknown> {
  return {
    tool: {
      path: "scripts/ops/psr1_lite_v1_devnet_transfer.ts",
      sha256AtLoad: TOOL_SHA256_AT_LOAD,
    },
    submissionModule: {
      path: "scripts/ops/psr1_lite_v1_submission.ts",
      sha256AtLoad: SUBMISSION_SHA256_AT_LOAD,
    },
    source: ctx.deps.sourceIdentity(),
    node: process.version,
    gate: ctx.gate,
    recordSha256: ctx.recordSha256,
    endpointOrigin: new URL(ctx.record.rpcUrl).origin,
    genesisHash: ctx.genesisHash,
    runStamp: ctx.runStamp,
    rpcTranscript:
      ctx.transcript === null ? null : path.basename(ctx.transcript),
    writtenAt: nowIso(),
  };
}

function writeEvidence(ctx: Ctx, name: string, value: unknown): void {
  if (ctx.evidenceDir === null) return;
  const p = path.join(ctx.evidenceDir, `${name}_${ctx.runStamp}.json`);
  fs.writeFileSync(
    p,
    jsonOf({
      provenance: provenanceOf(ctx),
      ...(value as Record<string, unknown>),
      observations: ctx.reads,
      freshness: ctx.freshness,
    }),
    { flag: "wx", mode: 0o644 }
  );
}

function logRead(
  ctx: Ctx,
  address: PublicKey,
  minContextSlot: bigint,
  contextSlot: bigint,
  value: null | {
    owner: PublicKey | Uint8Array;
    lamports: bigint;
    executable: boolean;
    data: Uint8Array;
  }
): void {
  ctx.reads.push({
    at: nowIso(),
    address: address.toBase58(),
    minContextSlot: minContextSlot.toString(),
    contextSlot: contextSlot.toString(),
    value:
      value === null
        ? null
        : {
            owner: new PublicKey(value.owner).toBase58(),
            lamports: value.lamports.toString(),
            executable: value.executable,
            dataLength: value.data.length,
            dataSha256: sha256Hex(value.data),
          },
  });
}

/** The returned context must be at or above the requested floor before the value is used. */
function requireFloor(
  address: PublicKey,
  minContextSlot: bigint,
  contextSlot: bigint
): void {
  if (contextSlot < minContextSlot)
    refuse(
      "CONTEXT_BELOW_FLOOR",
      `${address.toBase58()}: returned context ${contextSlot} < requested floor ${minContextSlot}`
    );
}

/** A finalized account read through the B14 ingress; its context is checked against the floor. */
async function snap(
  ctx: Ctx,
  address: PublicKey,
  minContextSlot: bigint
): Promise<{ contextSlot: bigint; snapshot: Psr1AccountSnapshot | null }> {
  const binding = await bind(ctx);
  let r: { contextSlot: bigint; snapshot: Psr1AccountSnapshot | null };
  try {
    r = await psr1V1FetchAccountSnapshot(
      ctx.connection,
      binding,
      address,
      minContextSlot,
      "finalized"
    );
  } catch (e: unknown) {
    if (e instanceof Psr1B15Refusal) throw e;
    refuse(
      "RPC_READ_FAILED",
      `${address.toBase58()}: ${(e as Error)?.message ?? String(e)}`
    );
  }
  // The B14 ingress admits the context as a safe integer; the floor is checked here (F2).
  if (typeof r.contextSlot !== "bigint")
    refuse("RPC_SCHEMA", `${address.toBase58()}: no admitted context`);
  requireFloor(address, minContextSlot, r.contextSlot);
  logRead(ctx, address, minContextSlot, r.contextSlot, r.snapshot);
  return r;
}

/** A finalized raw account read: schema, safe-integer context and floor, then the value. */
async function rawAccount(
  ctx: Ctx,
  address: PublicKey,
  minContextSlot: bigint
): Promise<{
  contextSlot: bigint;
  value: null | {
    owner: PublicKey;
    lamports: bigint;
    executable: boolean;
    data: Buffer;
  };
}> {
  let r: unknown;
  try {
    r = await ctx.connection.getAccountInfoAndContext(address, {
      commitment: "finalized",
      minContextSlot: Number(minContextSlot),
    });
  } catch (e: unknown) {
    refuse(
      "RPC_READ_FAILED",
      `${address.toBase58()}: ${(e as Error)?.message ?? String(e)}`
    );
  }
  return admitAccount(ctx, address, minContextSlot, r);
}

/**
 * The account ingress (F2): the response's schema, its safe-integer context at or above the
 * requested floor, then an explicit-null or well-formed value; recorded with both slots. Nothing
 * of the value — an explicit null included — is admitted before the floor holds.
 */
function admitAccount(
  ctx: Ctx,
  address: PublicKey,
  minContextSlot: bigint,
  r: unknown
): {
  contextSlot: bigint;
  value: null | {
    owner: PublicKey;
    lamports: bigint;
    executable: boolean;
    data: Buffer;
  };
} {
  const o = r as { context?: { slot?: unknown }; value?: unknown } | null;
  if (o === null || typeof o !== "object" || typeof o.context !== "object")
    refuse("RPC_SCHEMA", `${address.toBase58()}: the response has no context`);
  let contextSlot: bigint;
  try {
    contextSlot = psr1V1SafeU53((o.context as { slot?: unknown }).slot);
  } catch {
    refuse(
      "RPC_SCHEMA",
      `${address.toBase58()}: context.slot is not a safe integer`
    );
  }
  requireFloor(address, minContextSlot, contextSlot);
  if (!("value" in o) || o.value === undefined)
    refuse(
      "RPC_SCHEMA",
      `${address.toBase58()}: the value is missing, not an explicit null`
    );
  if (o.value === null) {
    logRead(ctx, address, minContextSlot, contextSlot, null);
    return { contextSlot, value: null };
  }
  const v = o.value as {
    owner?: unknown;
    lamports?: unknown;
    executable?: unknown;
    data?: unknown;
  };
  let lamports: bigint;
  try {
    lamports = psr1V1SafeU53(v.lamports);
  } catch {
    refuse("RPC_SCHEMA", `${address.toBase58()}: lamports`);
  }
  if (
    !(v.owner instanceof PublicKey) ||
    typeof v.executable !== "boolean" ||
    !(v.data instanceof Uint8Array)
  )
    refuse("RPC_SCHEMA", `${address.toBase58()}: malformed account value`);
  const value = {
    owner: v.owner,
    lamports,
    executable: v.executable,
    data: Buffer.from(v.data),
  };
  logRead(ctx, address, minContextSlot, contextSlot, value);
  return { contextSlot, value };
}

/** Account-returning methods that would bypass the recovery ingress; refused there (F2). */
const UNADMITTED_ACCOUNT_METHODS: ReadonlySet<string> = new Set([
  "getAccountInfo",
  "getParsedAccountInfo",
  "getMultipleAccountsInfo",
  "getMultipleAccountsInfoAndContext",
  "getMultipleParsedAccounts",
  "getProgramAccounts",
  "getParsedProgramAccounts",
]);

/**
 * The connection the frozen B14 recovery helper reads through (F2). Each of its account reads —
 * the discovered frontiers at the frontier cutoff, then each publication record and the config
 * at that frontier's context — passes admitAccount (schema, safe-integer context at or above
 * the floor it requested, recorded with both slots) BEFORE the helper receives the response,
 * explicit null included. A refusal there ends recovery before any result exists or is written.
 * A floorless account read and the other account-returning methods are refused. Every other
 * method is the context's connection unchanged: genesis, slot, history-page, transaction and
 * block results carry no account context and are given none.
 */
export function psr1B15RecoveryConnection(ctx: Ctx): Connection {
  const inner = ctx.connection;
  const getAccountInfoAndContext = async (
    address: PublicKey,
    config?: { minContextSlot?: unknown }
  ): Promise<unknown> => {
    const key = new PublicKey(address);
    const floor = config?.minContextSlot;
    if (typeof floor !== "number" || !Number.isSafeInteger(floor) || floor < 0)
      refuse(
        "RPC_FLOOR",
        `${key.toBase58()}: a recovery account read without a safe requested floor`
      );
    const r: unknown = await inner.getAccountInfoAndContext(
      address,
      config as Parameters<Connection["getAccountInfoAndContext"]>[1]
    );
    admitAccount(ctx, key, BigInt(floor), r);
    return r;
  };
  return new Proxy(inner, {
    get(target, prop) {
      if (prop === "getAccountInfoAndContext") return getAccountInfoAndContext;
      if (typeof prop === "string" && UNADMITTED_ACCOUNT_METHODS.has(prop))
        return () =>
          refuse(
            "RPC_INGRESS",
            `${prop} bypasses the recovery account ingress`
          );
      const v = Reflect.get(target, prop, target);
      return typeof v === "function" ? v.bind(target) : v;
    },
  });
}

const readFinalized = (ctx: Ctx): Promise<bigint> =>
  psr1V1ReadSlot(ctx.connection, "finalized");

const maxBig = (...xs: bigint[]): bigint =>
  xs.reduce((a, b) => (a > b ? a : b));

// ── Phase verification (V2 §13: PH-2 option N / PH-3), fail-closed (F1) ──────────────────

/**
 * observe       E-0 read-only observation: nothing of the selected deployment exists yet.
 * pre-deploy    immediately before E-2 (after funding): observe's predicates, feature activation
 *               and the actor budget (T-11).
 * post-deploy   after E-2, before E-3: the deployed release; the config absent or already ours.
 * post-config   after E-3, before E-4: the initialized config; shard/registration classified.
 * post-provision after E-4, before E-7: provisioned accounts, the canonical warm ALT, backing.
 * post-transfer E-11 state check (liability as expected, backing). It is NOT end-to-end
 *               acceptance: D1/S2 verification, recovery expectations and the replay simulation
 *               are separate commands with their own exit statuses.
 */
export type Psr1B15Phase =
  | "observe"
  | "pre-deploy"
  | "post-deploy"
  | "post-config"
  | "post-provision"
  | "post-transfer";
export const PSR1_B15_PHASES: readonly Psr1B15Phase[] = Object.freeze([
  "observe",
  "pre-deploy",
  "post-deploy",
  "post-config",
  "post-provision",
  "post-transfer",
]);

/** V2 §13.1 per-check outcomes used here; INFO is recorded only and is never required. */
export type Psr1B15Outcome = "PASS" | "FAIL" | "UNKNOWN" | "INFO";

export interface Psr1B15Check {
  readonly id: string;
  readonly outcome: Psr1B15Outcome;
  readonly required: boolean;
  readonly detail: string;
}

export type Psr1B15Verdict =
  | "READY"
  | "NOT_READY"
  | "VERIFIED"
  | "MISMATCH"
  | "INCOMPLETE";

export interface Psr1B15VerifyResult {
  readonly phase: Psr1B15Phase;
  readonly verdict: Psr1B15Verdict;
  readonly finalizedFloor: string | null;
  readonly checks: readonly Psr1B15Check[];
}

export const psr1B15VerdictPositive = (v: Psr1B15Verdict): boolean =>
  v === "READY" || v === "VERIFIED";

/** V2 §13.1 exit codes: 0 positive, 1 negative, 2 INCOMPLETE (3 = refused input, in main). */
export function psr1B15VerdictExitCode(v: Psr1B15Verdict): 0 | 1 | 2 {
  if (psr1B15VerdictPositive(v)) return 0;
  return v === "INCOMPLETE" ? 2 : 1;
}

export interface Psr1B15Budget {
  readonly actors: readonly {
    readonly role: string;
    readonly pubkey: string;
    readonly minLamports: bigint;
  }[];
}

export function psr1B15ParseBudget(text: string): Psr1B15Budget {
  let j: any;
  try {
    j = JSON.parse(text);
  } catch {
    refuse("BUDGET_SCHEMA", "the budget is not JSON");
  }
  if (
    j === null ||
    typeof j !== "object" ||
    Object.keys(j).sort().join(",") !== "actors,schema" ||
    j.schema !== BUDGET_SCHEMA ||
    !Array.isArray(j.actors) ||
    j.actors.length < 1
  )
    refuse(
      "BUDGET_SCHEMA",
      `the budget is { schema: ${BUDGET_SCHEMA}, actors }`
    );
  const actors = j.actors.map((a: any) => {
    if (
      a === null ||
      typeof a !== "object" ||
      Object.keys(a).sort().join(",") !== "minLamports,pubkey,role" ||
      typeof a.role !== "string" ||
      a.role.length === 0 ||
      typeof a.minLamports !== "string" ||
      !/^(0|[1-9][0-9]*)$/.test(a.minLamports) ||
      BigInt(a.minLamports) > U64_MAX
    )
      refuse("BUDGET_SCHEMA", "each actor is { role, pubkey, minLamports }");
    try {
      new PublicKey(a.pubkey);
    } catch {
      refuse("BUDGET_SCHEMA", `${a.role}: pubkey`);
    }
    return Object.freeze({
      role: a.role,
      pubkey: a.pubkey,
      minLamports: BigInt(a.minLamports),
    });
  });
  return Object.freeze({ actors: Object.freeze(actors) });
}

const isPrefundRaw = (v: { owner: PublicKey; data: Buffer }): boolean =>
  v.owner.equals(SYSTEM) && v.data.length === 0;

function shardFrontiers(ctx: Ctx): { shard: string; address: PublicKey }[] {
  return ctx.record.shardIds.map((s) => ({
    shard: s,
    address: psr1V1ShardFrontierAddress(ctx.programId, BigInt(s)).address,
  }));
}

/** The check ids a phase requires; a missing one is NOT_EVALUATED, never a pass. */
function requiredIds(
  ctx: Ctx,
  phase: Psr1B15Phase,
  o: { budget: Psr1B15Budget | null; expectLiability: bigint | null }
): string[] {
  const ids = ["T-1 genesis", "O-2 release file"];
  if (ctx.gate === "SELECTED") ids.push("O-1 source");
  const fr = shardFrontiers(ctx).map((f) => f.shard);
  const t3 = ["T-3 program", "T-3 header", "T-3 authority", "T-3 payload"];
  const t4 = [
    "T-4 config owner",
    "T-4 config admin",
    "T-4 config chain_id",
    "T-4 config unpaused",
  ];
  const t2 = Object.keys(PSR1_B15_FEATURE_GATES).map((g) => `T-2 ${g}`);
  if (phase === "observe" || phase === "pre-deploy") {
    ids.push(
      "T-3 program absent",
      "T-4 config absent",
      ...fr.map((s) => `T-5 frontier ${s} absent`),
      "T-5 registration absent",
      ...t2
    );
    if (phase === "pre-deploy")
      ids.push(...(o.budget?.actors ?? []).map((a) => `T-11 ${a.role}`));
  } else if (phase === "post-deploy") {
    ids.push(...t3, "T-4 config absent-or-ours");
  } else if (phase === "post-config") {
    ids.push(
      ...t3,
      ...t4,
      ...fr.map((s) => `T-5 frontier ${s}`),
      "T-5 registration"
    );
  } else {
    ids.push(
      ...t3,
      ...t4,
      ...fr.map((s) => `T-5 frontier ${s}`),
      "T-5 registration",
      "T-10 ALT",
      "B-1 backing",
      ...(o.budget?.actors ?? []).map((a) => `T-11 ${a.role}`)
    );
    if (o.expectLiability !== null) ids.push("L-1 liability");
  }
  return ids;
}

/**
 * Verify one phase. Every account read uses a finalized floor taken at the start; a refused
 * read (below floor, malformed, failed) is UNKNOWN, never absence. Aggregation: any required
 * FAIL is negative; otherwise any required non-PASS (or missing) check is INCOMPLETE.
 */
export async function psr1B15Verify(
  ctx: Ctx,
  o: {
    phase: Psr1B15Phase;
    alt: string | null;
    budget: Psr1B15Budget | null;
    expectLiability: bigint | null;
  }
): Promise<Psr1B15VerifyResult> {
  const phase = o.phase;
  const req = new Set(requiredIds(ctx, phase, o));
  const checks: Psr1B15Check[] = [];
  const add = (id: string, outcome: Psr1B15Outcome, detail: string) =>
    checks.push({
      id,
      outcome,
      required: req.has(id) && outcome !== "INFO",
      detail,
    });
  const unknown = (id: string, e: unknown) =>
    add(
      id,
      "UNKNOWN",
      e instanceof Psr1B15Refusal
        ? e.message
        : `${(e as Error)?.message ?? String(e)}`
    );
  const ph2 = phase === "observe" || phase === "pre-deploy";
  const finish = (sF: bigint | null): Psr1B15VerifyResult => {
    for (const id of req)
      if (!checks.some((c) => c.id === id))
        checks.push({
          id,
          outcome: "UNKNOWN",
          required: true,
          detail: "NOT_EVALUATED",
        });
    const required = checks.filter((c) => c.required);
    const verdict: Psr1B15Verdict = required.some((c) => c.outcome === "FAIL")
      ? ph2
        ? "NOT_READY"
        : "MISMATCH"
      : required.some((c) => c.outcome !== "PASS")
      ? "INCOMPLETE"
      : ph2
      ? "READY"
      : "VERIFIED";
    return {
      phase,
      verdict,
      finalizedFloor: sF === null ? null : sF.toString(),
      checks,
    };
  };

  let sF: bigint;
  try {
    sF = await readFinalized(ctx);
  } catch (e: unknown) {
    unknown("T-0 finalized slot", e);
    return finish(null);
  }
  try {
    const g = await ctx.connection.getGenesisHash();
    add(
      "T-1 genesis",
      g === ctx.record.expectedGenesisHash && g === ctx.genesisHash
        ? "PASS"
        : "FAIL",
      g
    );
  } catch (e: unknown) {
    unknown("T-1 genesis", e);
  }
  {
    const s = ctx.deps.sourceIdentity();
    const ok = s.clean && s.head !== null && s.tree !== null;
    add(
      "O-1 source",
      req.has("O-1 source") ? (ok ? "PASS" : "FAIL") : "INFO",
      `head ${s.head} tree ${s.tree} clean ${s.clean}${
        s.error ? ` error ${s.error}` : ""
      }${
        s.status && s.status.length > 0
          ? ` status ${s.status.length} entries`
          : ""
      }`
    );
  }
  let so: Buffer | null = null;
  try {
    so = Buffer.from(ctx.deps.readRelease(ctx.record));
    add(
      "O-2 release file",
      sha256Hex(so) === ctx.record.releaseArtifactSha256 ? "PASS" : "FAIL",
      `${ctx.record.releaseArtifactPath} sha256 ${sha256Hex(so)} (${
        so.length
      } B)`
    );
  } catch (e: unknown) {
    unknown("O-2 release file", e);
  }

  /** An explicit null at or above the floor is absence; anything else is not. */
  const absent = async (id: string, k: PublicKey) => {
    try {
      const r = await rawAccount(ctx, k, sF);
      if (r.value === null)
        add(id, "PASS", `explicit null at context ${r.contextSlot} >= ${sF}`);
      else
        add(
          id,
          "FAIL",
          `present at ${r.contextSlot}: owner ${r.value.owner.toBase58()} ${
            r.value.lamports
          } lamports ${r.value.data.length} B${
            isPrefundRaw(r.value) ? " (prefund only)" : ""
          }`
        );
    } catch (e: unknown) {
      unknown(id, e);
    }
  };

  const balances = async (required: boolean) => {
    for (const a of o.budget?.actors ?? []) {
      const id = `T-11 ${a.role}`;
      try {
        const r = await rawAccount(ctx, new PublicKey(a.pubkey), sF);
        const lam = r.value === null ? 0n : r.value.lamports;
        add(
          id,
          required ? (lam >= a.minLamports ? "PASS" : "FAIL") : "INFO",
          `${a.pubkey} ${lam} lamports at ${r.contextSlot}; budget minimum ${a.minLamports}`
        );
      } catch (e: unknown) {
        unknown(id, e);
      }
    }
  };

  if (ph2) {
    await absent("T-3 program absent", ctx.programId);
    await absent("T-4 config absent", ctx.deployment.configAddress);
    for (const f of shardFrontiers(ctx))
      await absent(`T-5 frontier ${f.shard} absent`, f.address);
    await absent("T-5 registration absent", ctx.deployment.registrationAddress);
    for (const [name, id] of Object.entries(PSR1_B15_FEATURE_GATES)) {
      const cid = `T-2 ${name}`;
      try {
        const r = await rawAccount(ctx, new PublicKey(id), sF);
        if (r.value === null) add(cid, "UNKNOWN", `${id}: no feature account`);
        else if (!r.value.owner.equals(FEATURE_PROGRAM))
          add(cid, "UNKNOWN", `${id}: not owned by the feature program`);
        else if (r.value.data.length >= 9 && r.value.data[0] === 1) {
          const at = r.value.data.readBigUInt64LE(1);
          add(
            cid,
            at <= sF ? "PASS" : "UNKNOWN",
            `${id} activated at slot ${at} (context ${r.contextSlot})`
          );
        } else add(cid, "UNKNOWN", `${id}: pending, not activated`);
      } catch (e: unknown) {
        unknown(cid, e);
      }
    }
    try {
      const len = so === null ? 0 : so.length;
      const sizes: [string, number][] = [
        ["program", 36],
        ["programData", 45 + len],
        ["buffer", 37 + len],
        ["config", 699],
        ["frontier", 1654],
        ["registration", 58],
        ["alt4", 56 + 32 * 4],
        ["record244", 244],
        ["marker8", 8],
        ["systemZeroData", 0],
      ];
      const q: Record<string, string> = {};
      for (const [k, n] of sizes)
        q[`${k}(${n}B)`] = (
          await psr1V1ReadRentMinimum(ctx.connection, n)
        ).toString();
      add("T-6 rent", "INFO", JSON.stringify(q));
    } catch (e: unknown) {
      add("T-6 rent", "INFO", `unavailable: ${(e as Error)?.message ?? e}`);
    }
    try {
      const r = await rawAccount(ctx, new PublicKey(ctx.record.operator), sF);
      add(
        "T-11 operator observed",
        "INFO",
        `${ctx.record.operator} ${
          r.value === null ? 0n : r.value.lamports
        } lamports at ${r.contextSlot}`
      );
    } catch (e: unknown) {
      add("T-11 operator observed", "INFO", `unavailable: ${e}`);
    }
    await balances(phase === "pre-deploy");
    return finish(sF);
  }

  // PH-3: the deployed release (T-3), at the floor.
  const t3ids = ["T-3 program", "T-3 header", "T-3 authority", "T-3 payload"];
  const t3unknown = (from: number, why: string) => {
    for (const id of t3ids.slice(from)) add(id, "UNKNOWN", why);
  };
  try {
    const prog = await rawAccount(ctx, ctx.programId, sF);
    if (prog.value === null) {
      add(
        "T-3 program",
        "FAIL",
        `program absent at context ${prog.contextSlot}`
      );
      t3unknown(1, "depends on T-3 program");
    } else {
      const pd = prog.value.data;
      const okProg =
        prog.value.executable &&
        prog.value.owner.equals(UPGRADEABLE_LOADER) &&
        pd.length === 36 &&
        pd.readUInt32LE(0) === 2;
      add(
        "T-3 program",
        okProg ? "PASS" : "FAIL",
        `executable upgradeable Program at ${prog.contextSlot}`
      );
      if (!okProg) t3unknown(1, "depends on T-3 program");
      else {
        const programData = new PublicKey(pd.subarray(4, 36));
        const pdr = await rawAccount(ctx, programData, sF);
        const d = pdr.value === null ? null : pdr.value.data;
        const header =
          pdr.value !== null &&
          d !== null &&
          pdr.value.owner.equals(UPGRADEABLE_LOADER) &&
          so !== null &&
          d.length >= 45 + so.length &&
          d.readUInt32LE(0) === 3;
        add(
          "T-3 header",
          header ? "PASS" : so === null ? "UNKNOWN" : "FAIL",
          `ProgramData ${programData.toBase58()} ${
            d === null ? "absent" : `len ${d.length}`
          } at ${pdr.contextSlot}`
        );
        if (!header || d === null || so === null)
          t3unknown(2, "depends on T-3 header");
        else {
          const authority =
            d[12] === 1 ? new PublicKey(d.subarray(13, 45)).toBase58() : null;
          add(
            "T-3 authority",
            authority === ctx.record.operator ? "PASS" : "FAIL",
            `upgrade authority ${authority}`
          );
          const payload = d.subarray(45, 45 + so.length);
          const tailZero = d.subarray(45 + so.length).every((b) => b === 0);
          add(
            "T-3 payload",
            sha256Hex(so) === ctx.record.releaseArtifactSha256 &&
              Buffer.compare(payload, so) === 0 &&
              tailZero
              ? "PASS"
              : "FAIL",
            `prefix sha256 ${sha256Hex(payload)}; tail ${
              d.length - 45 - so.length
            } B zero=${tailZero}; last-deployed slot ${d.readBigUInt64LE(
              4
            )}; account sha256 ${sha256Hex(d)}`
          );
        }
      }
    }
  } catch (e: unknown) {
    const have = new Set(checks.map((c) => c.id));
    for (const id of t3ids) if (!have.has(id)) unknown(id, e);
  }

  // T-4: the config.
  const configRead = async () => {
    const r = await rawAccount(ctx, ctx.deployment.configAddress, sF);
    if (r.value === null || isPrefundRaw(r.value))
      return { r, head: null, admin: null, owned: false, absent: true };
    const c = r.value.data;
    const owned = r.value.owner.equals(ctx.programId) && c.length >= 113;
    if (!owned) return { r, head: null, admin: null, owned, absent: false };
    const head = decodePsr1V1VerifierConfigHead(ctx.programId, {
      address: ctx.deployment.configAddress.toBytes(),
      owner: r.value.owner.toBytes(),
      lamports: r.value.lamports,
      executable: r.value.executable,
      data: Uint8Array.from(c),
    });
    const admin = new PublicKey(c.subarray(8, 40)).toBase58();
    return { r, head, admin, owned, absent: false };
  };
  if (phase === "post-deploy") {
    try {
      const c = await configRead();
      const ours =
        c.head !== null &&
        c.admin === ctx.record.operator &&
        c.head.chainId === BigInt(ctx.record.chainId) &&
        c.head.paused === false;
      add(
        "T-4 config absent-or-ours",
        c.absent || ours ? "PASS" : "FAIL",
        c.absent
          ? `absent (or prefund only) at ${c.r.contextSlot}: initialization due`
          : ours
          ? `already initialized by the operator at ${c.r.contextSlot}`
          : `CONFIG_CAPTURED: owner ${c.r.value?.owner.toBase58()} admin ${
              c.admin
            } chain ${c.head?.chainId} paused ${c.head?.paused}`
      );
    } catch (e: unknown) {
      unknown("T-4 config absent-or-ours", e);
    }
    return finish(sF);
  }
  const t4ids = [
    "T-4 config owner",
    "T-4 config admin",
    "T-4 config chain_id",
    "T-4 config unpaused",
  ];
  try {
    const c = await configRead();
    if (c.absent) {
      add("T-4 config owner", "FAIL", `absent at ${c.r.contextSlot}`);
      for (const id of t4ids.slice(1)) add(id, "UNKNOWN", "config absent");
    } else {
      add(
        "T-4 config owner",
        c.owned ? "PASS" : "FAIL",
        `${c.r.value?.owner.toBase58()} at ${c.r.contextSlot}`
      );
      if (c.head === null)
        for (const id of t4ids.slice(1)) add(id, "UNKNOWN", "config not ours");
      else {
        add(
          "T-4 config admin",
          c.admin === ctx.record.operator ? "PASS" : "FAIL",
          String(c.admin)
        );
        add(
          "T-4 config chain_id",
          c.head.chainId === BigInt(ctx.record.chainId) ? "PASS" : "FAIL",
          c.head.chainId.toString()
        );
        add(
          "T-4 config unpaused",
          c.head.paused === false ? "PASS" : "FAIL",
          String(c.head.paused)
        );
      }
    }
  } catch (e: unknown) {
    const have = new Set(checks.map((c) => c.id));
    for (const id of t4ids) if (!have.has(id)) unknown(id, e);
  }

  // T-5: frontiers and the registration — classified (post-config) or required (later).
  const provisioned = phase !== "post-config";
  let registration: {
    lamports: bigint;
    liability: bigint;
  } | null = null;
  for (const f of shardFrontiers(ctx)) {
    const id = `T-5 frontier ${f.shard}`;
    try {
      const r = await snap(ctx, f.address, sF);
      if (r.snapshot === null || isPrefundOnly(r.snapshot))
        add(
          id,
          provisioned ? "FAIL" : "PASS",
          `ABSENT at ${r.contextSlot}${
            provisioned ? "" : " (provisioning due)"
          }`
        );
      else {
        let ok = false;
        let detail = "";
        try {
          const d = decodePsr1V1ShardFrontier(ctx.programId, r.snapshot);
          ok = d.shardId === BigInt(f.shard);
          detail = `shard ${d.shardId} next ${d.nextAppendIndex} at ${r.contextSlot}`;
        } catch (e: unknown) {
          detail = `undecodable: ${(e as Error)?.message ?? e}`;
        }
        add(
          id,
          ok ? "PASS" : "FAIL",
          `${ok ? "COMPATIBLE_EXISTING" : "CONFLICTING"} ${detail}`
        );
      }
    } catch (e: unknown) {
      unknown(id, e);
    }
  }
  try {
    const r = await snap(ctx, ctx.deployment.registrationAddress, sF);
    if (r.snapshot === null || isPrefundOnly(r.snapshot))
      add(
        "T-5 registration",
        provisioned ? "FAIL" : "PASS",
        `ABSENT at ${r.contextSlot}${provisioned ? "" : " (provisioning due)"}`
      );
    else {
      let ok = false;
      let detail = "";
      try {
        const g = decodePsr1V1DomainRegistration(ctx.programId, r.snapshot);
        ok = g.domainId === 1n && g.active === true;
        detail = `domain ${g.domainId} active ${g.active} liability ${g.liability} lamports ${r.snapshot.lamports} at ${r.contextSlot}`;
        registration = {
          lamports: r.snapshot.lamports,
          liability: g.liability,
        };
      } catch (e: unknown) {
        detail = `undecodable: ${(e as Error)?.message ?? e}`;
      }
      add(
        "T-5 registration",
        ok ? "PASS" : "FAIL",
        `${ok ? "COMPATIBLE_EXISTING" : "CONFLICTING"} ${detail}`
      );
    }
  } catch (e: unknown) {
    unknown("T-5 registration", e);
  }
  if (phase === "post-config") return finish(sF);

  // T-10: the canonical ALT, warm at its read context.
  if (o.alt === null) add("T-10 ALT", "UNKNOWN", "no --alt given");
  else
    try {
      const k = new PublicKey(o.alt);
      const r = await snap(ctx, k, sF);
      if (r.snapshot === null)
        add("T-10 ALT", "FAIL", `absent at ${r.contextSlot}`);
      else {
        const t = decodeAlt(r.snapshot);
        const pinned = pinnedAltMembers(ctx).map((x) => x.toBase58());
        const ok =
          t.deactivationSlot === U64_MAX &&
          t.authority === ctx.record.operator &&
          t.members.map((x) => x.toBase58()).join(",") === pinned.join(",") &&
          r.contextSlot > t.lastExtendedSlot;
        add(
          "T-10 ALT",
          ok ? "PASS" : "FAIL",
          `members ${t.members.length} authority ${t.authority} deactivation ${t.deactivationSlot} lastExtended ${t.lastExtendedSlot} context ${r.contextSlot}`
        );
      }
    } catch (e: unknown) {
      unknown("T-10 ALT", e);
    }

  // B-1: the registration's reserve minus its rent floor covers the liability (V2 §14.8).
  try {
    if (registration === null) add("B-1 backing", "UNKNOWN", "no registration");
    else {
      const reg: { lamports: bigint; liability: bigint } = registration;
      const floor = await psr1V1ReadRentMinimum(ctx.connection, 58);
      add(
        "B-1 backing",
        reg.lamports >= floor + reg.liability ? "PASS" : "FAIL",
        `registration ${reg.lamports} >= rent floor ${floor} + liability ${reg.liability}`
      );
      if (o.expectLiability !== null)
        add(
          "L-1 liability",
          reg.liability === o.expectLiability ? "PASS" : "FAIL",
          `liability ${reg.liability}; expected ${o.expectLiability}`
        );
    }
  } catch (e: unknown) {
    unknown("B-1 backing", e);
  }
  await balances(true);
  return finish(sF);
}

// ── Effects of each attempt purpose ──────────────────────────────────────────

function pinnedAltMembers(ctx: Ctx): PublicKey[] {
  return [
    ctx.deployment.configAddress,
    SYSTEM,
    ctx.deployment.registrationAddress,
    ...ctx.record.shardIds.map(
      (s) => psr1V1ShardFrontierAddress(ctx.programId, BigInt(s)).address
    ),
  ];
}

function decodeAlt(s: Psr1AccountSnapshot) {
  const d = Buffer.from(s.data);
  if (
    !new PublicKey(s.owner).equals(ALT_PROGRAM) ||
    d.length < 56 ||
    d.readUInt32LE(0) !== 1
  )
    refuse("ALT_INVALID", "not an address lookup table");
  const members: PublicKey[] = [];
  for (let at = 56; at < d.length; at += 32)
    members.push(new PublicKey(d.subarray(at, at + 32)));
  return {
    deactivationSlot: d.readBigUInt64LE(4),
    lastExtendedSlot: d.readBigUInt64LE(12),
    authority:
      d[21] === 1 ? new PublicKey(d.subarray(22, 54)).toBase58() : null,
    members,
  };
}

function coreOf(a: Psr1B15Attempt): Psr1SubmissionCore {
  if (a.coreB64 === null) refuse("STATE_INTEGRITY", `${a.id} has no core`);
  const core = deserializePsr1SubmissionCore(Buffer.from(unb64(a.coreB64)));
  if (core.coreDigestSha256 !== a.coreDigest)
    refuse("STATE_INTEGRITY", `${a.id}: the retained core digest differs`);
  return core;
}

async function classifyEffect(
  ctx: Ctx,
  a: Psr1B15Attempt,
  minCtx: bigint
): Promise<{ effect: Psr1B15Effect; contextSlot: bigint }> {
  const r = await snap(ctx, new PublicKey(a.effectAddress), minCtx);
  const s = r.snapshot;
  const owned = (owner: PublicKey) =>
    s !== null && new PublicKey(s.owner).equals(owner);
  const out = (effect: Psr1B15Effect) => ({
    effect,
    contextSlot: r.contextSlot,
  });
  if (a.purpose === "D1")
    return out(psr1B15ClassifyRecord(ctx.programId, s, coreOf(a)));
  if (a.purpose === "S2") {
    const rec = await snap(ctx, new PublicKey(a.meta.record), minCtx);
    return out(psr1B15ClassifySpend(ctx.programId, s, rec.snapshot, coreOf(a)));
  }
  if (a.purpose === "ALT-EXTEND") {
    if (s === null) return out("FOREIGN");
    const t = decodeAlt(s);
    if (t.members.length === 0) return out("ABSENT");
    return out(
      t.members.map((k) => k.toBase58()).join(",") ===
        pinnedAltMembers(ctx)
          .map((k) => k.toBase58())
          .join(",")
        ? "VALID"
        : "FOREIGN"
    );
  }
  if (s === null || isPrefundOnly(s)) return out("ABSENT");
  try {
    if (a.purpose === "P-CONFIG") {
      if (!owned(ctx.programId)) return out("FOREIGN");
      const admin = new PublicKey(s.data.subarray(8, 40)).toBase58();
      const head = decodePsr1V1VerifierConfigHead(ctx.programId, s);
      return out(
        admin === ctx.record.operator &&
          head.chainId === BigInt(ctx.record.chainId)
          ? "VALID"
          : "FOREIGN"
      );
    }
    if (a.purpose.startsWith("P-SHARD-")) {
      const f = decodePsr1V1ShardFrontier(ctx.programId, s);
      return out(
        f.shardId === BigInt(a.purpose.slice("P-SHARD-".length))
          ? "VALID"
          : "FOREIGN"
      );
    }
    if (a.purpose === "P-DOMAIN") {
      const g = decodePsr1V1DomainRegistration(ctx.programId, s);
      return out(g.domainId === 1n ? "VALID" : "FOREIGN");
    }
    if (a.purpose === "ALT-CREATE") {
      const t = decodeAlt(s);
      return out(
        t.authority === ctx.record.operator && t.deactivationSlot === U64_MAX
          ? "VALID"
          : "FOREIGN"
      );
    }
  } catch {
    return out("FOREIGN");
  }
  refuse("STATE_INTEGRITY", `unknown purpose ${a.purpose}`);
}

// ── Driving one attempt to a finalized resolution ────────────────────────────

interface Built {
  readonly tx: VersionedTransaction;
  readonly lastValidBlockHeight: bigint;
  readonly context: Record<string, string> | null;
}

async function observe(ctx: Ctx, a: Psr1B15Attempt) {
  const finalizedSlot = await psr1V1ReadSlot(ctx.connection, "finalized");
  const finalizedBlockHeight = await psr1V1ReadBlockHeight(
    ctx.connection,
    "finalized"
  );
  let eff = await classifyEffect(ctx, a, finalizedSlot);
  // Statuses after the effect read: a landing that produced the effect is then visible as finalized.
  const sigs = a.envelopes.map((e) => e.signature);
  let landedOk = false;
  let landedErr: string | null = null;
  let unfinalizedStatus = false;
  let landed: { signature: string; slot: bigint } | null = null;
  let maxLanded = 0n;
  if (sigs.length > 0) {
    const st = await ctx.connection.getSignatureStatuses(sigs, {
      searchTransactionHistory: true,
    });
    st.value.forEach((s, i) => {
      if (s === null) return;
      if (s.confirmationStatus !== "finalized") {
        unfinalizedStatus = true;
        return;
      }
      if (BigInt(s.slot) > maxLanded) maxLanded = BigInt(s.slot);
      if (s.err === null) {
        landedOk = true;
        landed = { signature: sigs[i], slot: BigInt(s.slot) };
      } else if (landedErr === null) landedErr = JSON.stringify(s.err);
    });
  }
  if (maxLanded > eff.contextSlot)
    eff = await classifyEffect(ctx, a, maxLanded);
  const lv = a.envelopes.map((e) => BigInt(e.lastValidBlockHeight));
  const o: Psr1B15Observation = {
    kind: a.kind,
    effect: eff.effect,
    landedOk,
    landedErr,
    unfinalizedStatus,
    envelopeCount: a.envelopes.length,
    finalizedBlockHeight,
    maxLastValidBlockHeight:
      lv.length === 0 ? null : lv.reduce((x, y) => (x > y ? x : y)),
    finalizedSlot,
    wHi: a.wHi === null ? null : BigInt(a.wHi),
  };
  return {
    o,
    landed: landed as { signature: string; slot: bigint } | null,
    effectContextSlot: eff.contextSlot,
  };
}

/** The landed transaction is one of OURS: finalized, err null, message bytes = the retained envelope's. */
async function associateLanding(
  ctx: Ctx,
  a: Psr1B15Attempt,
  sig: string
): Promise<Psr1V1TransactionRead> {
  const env = a.envelopes.find((e) => e.signature === sig);
  if (env === undefined)
    refuse("STOP_INCONSISTENT", `${sig} is not a retained envelope of ${a.id}`);
  const t = await psr1V1FetchTransactionOutcome(
    ctx.connection,
    await bind(ctx),
    sig
  );
  if (t === null)
    refuse("STOP_INCONSISTENT", `${a.id}: ${sig} has no finalized transaction`);
  if (t.errJson !== "null")
    refuse("STOP_INCONSISTENT", `${a.id}: ${sig} finalized with ${t.errJson}`);
  const retained = VersionedTransaction.deserialize(
    unb64(env.wireB64)
  ).message.serialize();
  if (Buffer.compare(Buffer.from(retained), Buffer.from(t.messageBytes)) !== 0)
    refuse(
      "STOP_INCONSISTENT",
      `${a.id}: the landed message differs from the retained envelope`
    );
  return t;
}

/**
 * Successful simulations made by this process and not yet used. Each one authorizes exactly one
 * transmission of its envelope; one loaded from state (a restart) or already used never does (F3).
 */
const FRESH_OK_SIMULATIONS = new WeakSet<Psr1B15Simulation>();

async function transmit(
  ctx: Ctx,
  store: Psr1B15StateStore,
  env: Psr1B15Envelope
): Promise<void> {
  // Never send bytes whose last simulation was not successful, and never on a retained or
  // already used success: this process must have just simulated these exact bytes (F3).
  const last = env.simulations[env.simulations.length - 1];
  if (
    psr1B15SendEligibility(env) !== "TRANSMIT" ||
    !FRESH_OK_SIMULATIONS.delete(last)
  )
    refuse(
      "STATE_INTEGRITY",
      `${env.signature}: no fresh successful simulation of these bytes`
    );
  await assertTargetFresh(ctx, `transmit ${env.signature}`);
  let result: string;
  try {
    const sig = await ctx.connection.sendRawTransaction(
      Buffer.from(unb64(env.wireB64)),
      {
        skipPreflight: true,
        maxRetries: 0,
      }
    );
    result =
      sig === env.signature ? "ACCEPTED" : `ACCEPTED_SIGNATURE_MISMATCH ${sig}`;
  } catch (e: unknown) {
    result = `ERROR ${(e as Error).message}`.slice(0, 500);
  }
  env.transmissions.push({ at: nowIso(), result });
  store.save();
}

type Psr1B15Simulate = (tx: VersionedTransaction) => Promise<{
  errJson: string;
  unitsConsumed: bigint | null;
  logs: readonly string[];
}>;

/**
 * Simulate an envelope's exact bytes and persist the result; refuse unless it is OK. An OK is
 * then this process's single fresh authorization for one transmit of these bytes (F3).
 */
async function simulateEnvelope(
  ctx: Ctx,
  store: Psr1B15StateStore,
  a: Psr1B15Attempt,
  env: Psr1B15Envelope,
  simulate: Psr1B15Simulate
): Promise<void> {
  let rec: Psr1B15Simulation;
  let logs: readonly string[] = [];
  try {
    const sim = await simulate(
      VersionedTransaction.deserialize(unb64(env.wireB64))
    );
    logs = sim.logs;
    rec = {
      at: nowIso(),
      outcome: sim.errJson === "null" ? "OK" : "ERR",
      errJson: sim.errJson,
      unitsConsumed:
        sim.unitsConsumed === null ? null : sim.unitsConsumed.toString(),
      detail: null,
    };
  } catch (e: unknown) {
    rec = {
      at: nowIso(),
      outcome: "THREW",
      errJson: null,
      unitsConsumed: null,
      detail: String((e as Error)?.message ?? e).slice(0, 500),
    };
  }
  env.simulations.push(rec);
  store.save();
  if (rec.outcome === "OK") FRESH_OK_SIMULATIONS.add(rec);
  else {
    writeEvidence(
      ctx,
      `${a.purpose}_simulation_refused_e${env.index}_s${env.simulations.length}`,
      { attempt: a.id, signature: env.signature, simulation: rec, logs }
    );
    refuse(
      "SIMULATION_FAILED",
      `${a.id}: envelope ${env.index} simulation ${rec.outcome} ${
        rec.errJson ?? rec.detail
      }; nothing sent; the envelope is retained`
    );
  }
}

/**
 * Persist a just-signed envelope BEFORE it leaves the process (its simulation is the first time
 * it does), then simulate its exact bytes and persist that result (F3). Nothing is sent here;
 * only an OK simulation lets a later transmit proceed. A crash at any point leaves every envelope
 * that could ever land in the retained state.
 */
export async function psr1B15PersistAndSimulate(
  ctx: Ctx,
  store: Psr1B15StateStore,
  a: Psr1B15Attempt,
  built: Built,
  cls: "ORIGINAL" | "REFRESH" | "REBUILD",
  simulate: Psr1B15Simulate
): Promise<Psr1B15Envelope> {
  const wire = built.tx.serialize();
  const env: Psr1B15Envelope = {
    index: a.envelopes.length,
    wireB64: b64(wire),
    signature: bs58encode(built.tx.signatures[0]),
    blockhash: built.tx.message.recentBlockhash,
    lastValidBlockHeight: built.lastValidBlockHeight.toString(),
    cls,
    createdAt: nowIso(),
    context: built.context,
    simulations: [],
    transmissions: [],
  };
  a.envelopes.push(env); // write-before-simulate (and so before any send)
  store.save();
  await simulateEnvelope(ctx, store, a, env, simulate);
  return env;
}

/**
 * Re-derive the decision from the retained envelopes and a fresh finalized observation; build,
 * PERSIST and simulate a new envelope only when the decision permits; transmit; repeat.
 */
async function drive(
  ctx: Ctx,
  store: Psr1B15StateStore,
  a: Psr1B15Attempt,
  build: (cls: "ORIGINAL" | "REFRESH" | "REBUILD") => Promise<Built>
): Promise<{ decisions: string[]; landedTx: Psr1V1TransactionRead | null }> {
  const t0 = Date.now();
  let lastSend = 0;
  const decisions: string[] = [];
  const simulate: Psr1B15Simulate = (tx) => psr1V1Simulate(ctx.connection, tx);
  for (;;) {
    if (Date.now() - t0 > DRIVE_TIMEOUT_MS)
      refuse(
        "UNRESOLVED",
        `${a.id}: not resolved within the drive timeout; state retained, rerun to continue`
      );
    const { o, landed } = await observe(ctx, a);
    const d = psr1B15Decide(o);
    if (decisions[decisions.length - 1] !== d) decisions.push(d);
    if (d === "DONE") {
      let landedTx: Psr1V1TransactionRead | null = null;
      if (landed !== null)
        landedTx = await associateLanding(ctx, a, landed.signature);
      if (a.kind === "TRANSITION" && landedTx === null)
        refuse("STOP_INCONSISTENT", `${a.id}: no associated landing`);
      a.resolution = {
        status: landedTx === null ? "COMPATIBLE_EXISTING" : "LANDED",
        signature:
          landedTx === null
            ? null
            : (landed as { signature: string }).signature,
        slot: landedTx === null ? null : landedTx.slot.toString(),
        at: nowIso(),
      };
      store.save();
      return { decisions, landedTx };
    }
    if (d.startsWith("STOP_"))
      refuse(
        d,
        `${a.id}: effect ${o.effect}, landedOk ${o.landedOk}, landedErr ${o.landedErr}; state retained`
      );
    if (d === "RESOLVED_FAILED") {
      a.resolution = {
        status: "RESOLVED_FAILED",
        signature: null,
        slot: null,
        at: nowIso(),
        reason: o.landedErr !== null ? "LANDED_WITH_ERROR" : "WINDOW_CLOSED",
        error: o.landedErr,
      };
      store.save();
      return { decisions, landedTx: null };
    }
    if (d === "WAIT_UNFINALIZED") {
      await sleep(POLL_MS);
      continue;
    }
    if (d === "RETRANSMIT_IDENTICAL_ONLY") {
      const env = a.envelopes[a.envelopes.length - 1];
      // Every identical retransmission — the first after a restart and each timed retry —
      // re-simulates the exact retained bytes first, whatever their earlier simulations said;
      // only that new, persisted OK lets transmit send (F3).
      if (Date.now() - lastSend > RETRANSMIT_EVERY_MS) {
        assertSendGate(ctx);
        await simulateEnvelope(ctx, store, a, env, simulate);
        await transmit(ctx, store, env);
        lastSend = Date.now();
      }
      await sleep(POLL_MS);
      continue;
    }
    const cls =
      d === "BUILD_FIRST"
        ? "ORIGINAL"
        : d === "REFRESH_SAME_CORE"
        ? "REFRESH"
        : "REBUILD";
    assertSendGate(ctx); // before any artifact read, blockhash, signature or simulation
    const built = await build(cls);
    if (cls === "REFRESH") {
      const c = psr1V1ClassifyEnvelope(
        unb64(a.envelopes[0].wireB64),
        built.tx.serialize()
      );
      if (c !== "REFRESH")
        refuse(
          "NOT_A_REFRESH",
          `${a.id}: the refreshed envelope classifies ${c}`
        );
    }
    const env = await psr1B15PersistAndSimulate(
      ctx,
      store,
      a,
      built,
      cls,
      simulate
    );
    await transmit(ctx, store, env);
    lastSend = Date.now();
    await sleep(POLL_MS);
  }
}

async function compileSigned(
  ctx: Ctx,
  payer: Keypair,
  signers: Keypair[],
  instructions: TransactionInstruction[],
  alt: AddressLookupTableAccount | null,
  context: Record<string, string> | null = null
): Promise<Built> {
  await assertTargetFresh(ctx, "sign");
  const bh = await psr1V1ReadLatestBlockhash(ctx.connection);
  const msg = new TransactionMessage({
    payerKey: payer.publicKey,
    recentBlockhash: bh.blockhash,
    instructions,
  }).compileToV0Message(alt === null ? [] : [alt]);
  const tx = new VersionedTransaction(msg);
  const req = msg.staticAccountKeys.slice(0, msg.header.numRequiredSignatures);
  const all = [payer, ...signers];
  tx.sign(
    req.map((k) => {
      const s = all.find((x) => x.publicKey.equals(k));
      if (s === undefined)
        refuse("SIGN", `no key for required signer ${k.toBase58()}`);
      return s;
    })
  );
  return { tx, lastValidBlockHeight: bh.lastValidBlockHeight, context };
}

function stateBinding(ctx: Ctx, role: string) {
  return {
    role,
    recordSha256: ctx.recordSha256,
    programId: ctx.record.programId,
    genesisHash: ctx.genesisHash,
  };
}

function summarize(ctx: Ctx, a: Psr1B15Attempt) {
  return {
    id: a.id,
    effectAddress: a.effectAddress,
    resolution: a.resolution,
    envelopes: a.envelopes.map((e) => ({
      index: e.index,
      cls: e.cls,
      signature: e.signature,
      wireSha256: sha256Hex(unb64(e.wireB64)),
      context: e.context,
      simulations: e.simulations,
      transmissions: e.transmissions,
    })),
    explorer: a.resolution?.signature
      ? explorer(a.resolution.signature, ctx.record.cluster)
      : null,
  };
}

function slotOf(a: Psr1B15Attempt): bigint | null {
  return a.resolution?.slot ? BigInt(a.resolution.slot) : null;
}

/** A read floor at or above an attempt's landing and the current finalized slot. */
async function floorAfter(ctx: Ctx, a: Psr1B15Attempt): Promise<bigint> {
  const sF = await readFinalized(ctx);
  const landed = slotOf(a);
  return landed === null ? sF : maxBig(sF, landed);
}

function requirePositive(v: Psr1B15VerifyResult): void {
  if (!psr1B15VerdictPositive(v.verdict))
    refuse(
      "DEPLOYMENT_NOT_VERIFIED",
      `${v.phase} ${v.verdict}: ${v.checks
        .filter((c) => c.required && c.outcome !== "PASS")
        .map((c) => `${c.id} ${c.outcome} ${c.detail}`)
        .join("; ")}`
    );
}

// ── Operator ─────────────────────────────────────────────────────────────────

function operatorKey(ctx: Ctx, keys: string): Keypair {
  const op = psr1B15LoadKeypair(keys, "operator");
  if (op.publicKey.toBase58() !== ctx.record.operator)
    refuse("KEY_CUSTODY", "operator.json is not the record's operator");
  return op;
}

/**
 * One operator purpose by its plan. --new-attempt applies only to a purpose whose latest attempt
 * is RESOLVED_FAILED; a closure by a finalized error refuses with its cause (bounded, F3).
 */
async function operatorStep(
  ctx: Ctx,
  store: Psr1B15StateStore,
  purpose: string,
  address: PublicKey,
  newAttempt: boolean,
  build: (cls: "ORIGINAL" | "REFRESH" | "REBUILD") => Promise<Built>
): Promise<{ a: Psr1B15Attempt; decisions: string[] }> {
  const prior = store.latest(purpose);
  if (prior !== null && prior.effectAddress !== address.toBase58())
    refuse(
      "STATE_INTEGRITY",
      `${prior.id} names ${prior.effectAddress}, not ${address.toBase58()}`
    );
  const plan = psr1B15PlanOperator(
    prior,
    newAttempt && prior?.resolution?.status === "RESOLVED_FAILED"
  );
  const a =
    plan === "CREATE"
      ? store.newAttempt(purpose, "OPERATOR", address)
      : (prior as Psr1B15Attempt);
  let decisions: string[] = [plan];
  if (plan !== "DONE") {
    decisions = (await drive(ctx, store, a, build)).decisions;
    if (a.resolution?.status === "RESOLVED_FAILED")
      refuse(
        "OPERATOR_LANDED_WITH_ERROR",
        `${a.id}: ${a.resolution.error}; inspect it, then rerun with --new-attempt`
      );
  }
  return { a, decisions };
}

export async function psr1B15OperatorInitConfig(
  ctx: Ctx,
  keys: string,
  stateDir: string,
  newAttempt: boolean
) {
  const op = operatorKey(ctx, keys);
  const v = await psr1B15Verify(ctx, {
    phase: "post-deploy",
    alt: null,
    budget: null,
    expectLiability: null,
  });
  const t4 = v.checks.find((c) => c.id === "T-4 config absent-or-ours");
  if (t4?.outcome === "FAIL")
    refuse(
      "CONFIG_CAPTURED",
      `the config exists with another admin or owner: abandon this program id (first-caller policy): ${t4.detail}`
    );
  requirePositive(v);
  ctx.fresh = { phase: "post-deploy", alt: null };
  const store = Psr1B15StateStore.open(stateDir, stateBinding(ctx, "operator"));
  try {
    const idl = JSON.parse(
      fs.readFileSync(
        path.join(REPO_ROOT, "idl", "shielded_pool_anchor.json"),
        "utf8"
      )
    );
    const ix = new TransactionInstruction({
      programId: ctx.programId,
      keys: [
        { pubkey: op.publicKey, isSigner: true, isWritable: true },
        {
          pubkey: ctx.deployment.configAddress,
          isSigner: false,
          isWritable: true,
        },
        { pubkey: SYSTEM, isSigner: false, isWritable: false },
      ],
      data: new BorshInstructionCoder(idl).encode("initialize_config", {
        attester_pubkey: op.publicKey,
        verifier_pubkeys: [op.publicKey],
        threshold: 1,
        chain_id: new BN(ctx.record.chainId),
      }),
    });
    const r = await operatorStep(
      ctx,
      store,
      "P-CONFIG",
      ctx.deployment.configAddress,
      newAttempt,
      () => compileSigned(ctx, op, [], [ix], null)
    );
    const after = await psr1B15Verify(ctx, {
      phase: "post-config",
      alt: null,
      budget: null,
      expectLiability: null,
    });
    requirePositive(after);
    const out = {
      command: "operator-init-config",
      attempt: summarize(ctx, r.a),
      decisions: r.decisions,
      verify: after,
    };
    writeEvidence(ctx, "P-CONFIG", { ...out, attemptFull: r.a });
    return out;
  } finally {
    store.release();
  }
}

export async function psr1B15OperatorProvision(
  ctx: Ctx,
  keys: string,
  stateDir: string,
  newAttempt: boolean
) {
  const op = operatorKey(ctx, keys);
  requirePositive(
    await psr1B15Verify(ctx, {
      phase: "post-config",
      alt: null,
      budget: null,
      expectLiability: null,
    })
  );
  ctx.fresh = { phase: "post-config", alt: null };
  const store = Psr1B15StateStore.open(stateDir, stateBinding(ctx, "operator"));
  try {
    const results: unknown[] = [];
    for (const s of ctx.record.shardIds) {
      const id = BigInt(s);
      const addr = psr1V1ShardFrontierAddress(ctx.programId, id).address;
      const { a } = await operatorStep(
        ctx,
        store,
        `P-SHARD-${s}`,
        addr,
        newAttempt,
        () =>
          compileSigned(
            ctx,
            op,
            [],
            [buildPsr1V1InitShardInstruction(ctx.deployment, op.publicKey, id)],
            null
          )
      );
      const read = await snap(ctx, addr, await floorAfter(ctx, a));
      const fr = decodePsr1V1ShardFrontier(
        ctx.programId,
        read.snapshot as Psr1AccountSnapshot
      );
      results.push({
        ...summarize(ctx, a),
        decoded: {
          shardId: fr.shardId,
          nextAppendIndex: fr.nextAppendIndex,
          ringNext: fr.ringNext,
        },
        readContextSlot: read.contextSlot,
      });
    }
    {
      const addr = ctx.deployment.registrationAddress;
      const { a } = await operatorStep(
        ctx,
        store,
        "P-DOMAIN",
        addr,
        newAttempt,
        () =>
          compileSigned(
            ctx,
            op,
            [],
            [buildPsr1V1InitDomainInstruction(ctx.deployment, op.publicKey)],
            null
          )
      );
      const read = await snap(ctx, addr, await floorAfter(ctx, a));
      const reg = decodePsr1V1DomainRegistration(
        ctx.programId,
        read.snapshot as Psr1AccountSnapshot
      );
      if (reg.active !== true)
        refuse("CONFLICTING", "P-DOMAIN: the registration is inactive");
      const rent58 = await psr1V1ReadRentMinimum(ctx.connection, 58);
      results.push({
        ...summarize(ctx, a),
        decoded: {
          domainId: reg.domainId,
          active: reg.active,
          liability: reg.liability,
          lamports: (read.snapshot as Psr1AccountSnapshot).lamports,
          rentFloor: rent58,
        },
        readContextSlot: read.contextSlot,
      });
    }
    // The canonical ALT: its address is bound to its recent slot, persisted before any send.
    const pinned = pinnedAltMembers(ctx);
    const prior = store.latest("ALT-CREATE");
    const createPlan = psr1B15PlanOperator(
      prior,
      newAttempt && prior?.resolution?.status === "RESOLVED_FAILED"
    );
    let create: Psr1B15Attempt;
    if (createPlan === "CREATE") {
      const recent = await readFinalized(ctx);
      const [, altKey] = AddressLookupTableProgram.createLookupTable({
        authority: op.publicKey,
        payer: op.publicKey,
        recentSlot: recent,
      });
      create = store.newAttempt("ALT-CREATE", "OPERATOR", altKey, {
        meta: { recentSlot: recent.toString() },
      });
    } else create = prior as Psr1B15Attempt;
    if (create.resolution === null) {
      const c = create;
      const recentSlot = BigInt(c.meta.recentSlot);
      const closeGeneration = (reason: string): never => {
        // Nothing is signed here; a rerun derives a new table address from a new slot.
        c.resolution = {
          status: "RESOLVED_FAILED",
          signature: null,
          slot: null,
          at: nowIso(),
          reason,
          error: null,
        };
        store.save();
        refuse(
          "ALT_RECREATE",
          `${c.id} ${reason}: the table was never created; rerun to create a new table`
        );
      };
      // F3: a generation persisted before its first envelope, whose recent slot has aged out
      // of the window createLookupTable accepts. No envelope of it ever left the process.
      if (c.envelopes.length === 0) {
        const sNow = await readFinalized(ctx);
        if (sNow - recentSlot > ALT_RECENT_SLOT_MAX_AGE) {
          const eff = await classifyEffect(ctx, c, sNow);
          if (eff.effect === "ABSENT") closeGeneration("ALT_RECENT_SLOT_AGED");
        }
      }
      await drive(ctx, store, c, async (cls) => {
        // The original can no longer land and the table is absent: close this generation.
        if (cls === "REBUILD") closeGeneration("ALT_EXPIRED");
        const [ix] = AddressLookupTableProgram.createLookupTable({
          authority: op.publicKey,
          payer: op.publicKey,
          recentSlot,
        });
        return compileSigned(ctx, op, [], [ix], null);
      });
      if (c.resolution?.status === "RESOLVED_FAILED")
        refuse(
          "OPERATOR_LANDED_WITH_ERROR",
          `${c.id}: ${c.resolution.error}; inspect it, then rerun with --new-attempt`
        );
    }
    const altKey = new PublicKey(create.effectAddress);
    const { a: ext } = await operatorStep(
      ctx,
      store,
      "ALT-EXTEND",
      altKey,
      newAttempt,
      () =>
        compileSigned(
          ctx,
          op,
          [],
          [
            AddressLookupTableProgram.extendLookupTable({
              lookupTable: altKey,
              authority: op.publicKey,
              payer: op.publicKey,
              addresses: pinned,
            }),
          ],
          null
        )
    );
    const altRead = await snap(ctx, altKey, await floorAfter(ctx, ext));
    const alt = decodeAlt(altRead.snapshot as Psr1AccountSnapshot);
    const altOk =
      alt.deactivationSlot === U64_MAX &&
      alt.authority === op.publicKey.toBase58() &&
      alt.members.map((k) => k.toBase58()).join(",") ===
        pinned.map((k) => k.toBase58()).join(",");
    if (!altOk) refuse("ALT_INVALID", `ALT state ${jsonOf(alt)}`);
    for (;;) {
      const s = await readFinalized(ctx);
      if (s > alt.lastExtendedSlot) break;
      await sleep(POLL_MS);
    }
    store.state.alt = {
      address: altKey.toBase58(),
      members: alt.members.map((k) => k.toBase58()),
      lastExtendedSlot: alt.lastExtendedSlot.toString(),
    };
    store.save();
    const out = {
      command: "operator-provision",
      provisioned: results,
      alt: {
        address: altKey.toBase58(),
        create: summarize(ctx, create),
        extend: summarize(ctx, ext),
        decoded: alt,
        readContextSlot: altRead.contextSlot,
      },
    };
    writeEvidence(ctx, "PROVISION", { ...out, attempts: store.state.attempts });
    return out;
  } finally {
    store.release();
  }
}

// ── Shared transition plumbing ───────────────────────────────────────────────

async function loadAlt(
  ctx: Ctx,
  altAddress: string
): Promise<AddressLookupTableAccount> {
  const key = new PublicKey(altAddress);
  const s = await snap(ctx, key, await readFinalized(ctx));
  if (s.snapshot === null) refuse("ALT_INVALID", "the ALT is absent");
  const alt = decodeAlt(s.snapshot);
  const pinned = pinnedAltMembers(ctx).map((k) => k.toBase58());
  if (
    alt.deactivationSlot !== U64_MAX ||
    alt.authority !== ctx.record.operator ||
    alt.members.map((k) => k.toBase58()).join(",") !== pinned.join(",")
  )
    refuse(
      "ALT_INVALID",
      `the ALT is not the canonical pinned table: ${jsonOf(alt)}`
    );
  if (s.contextSlot <= alt.lastExtendedSlot)
    refuse("ALT_WARMING", "the ALT is still warming up");
  return new AddressLookupTableAccount({
    key,
    state: {
      deactivationSlot: U64_MAX,
      lastExtendedSlot: Number(alt.lastExtendedSlot),
      lastExtendedSlotStartIndex: 0,
      authority: new PublicKey(ctx.record.operator),
      addresses: alt.members,
    },
  });
}

function proverArtifacts(r1cs: string) {
  const manifestPath = path.join(REPO_ROOT, PSR1_LITE_V1_MANIFEST_PATH);
  const manifest = loadPsr1ArtifactManifest(manifestPath);
  const key = inspectPsr1ProvingKey(manifest, undefined);
  if (!(key.present && key.digestOk && key.usable))
    refuse(
      "PROVING_UNAVAILABLE",
      "the proving key is not present and digest-equal"
    );
  if (!path.isAbsolute(r1cs))
    refuse("PROVING_UNAVAILABLE", "--r1cs must be absolute");
  const dir = path.dirname(key.location);
  const five = {
    circuitSource: path.join(REPO_ROOT, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
    r1cs,
    wasm: path.join(
      dir,
      `${PSR1_LITE_V1_CIRCUIT_NAME}_js`,
      `${PSR1_LITE_V1_CIRCUIT_NAME}.wasm`
    ),
    provingKey: key.location,
    verificationKey: path.join(dir, "verification_key.json"),
  };
  const rows = comparePsr1ArtifactDigestsPartial(manifest, five);
  if (rows.length !== 5 || rows.some((r) => !r.ok))
    refuse(
      "ARTIFACT_DIGEST_MISMATCH",
      JSON.stringify(rows.map((r) => [r.artifact, r.ok]))
    );
  return { manifestPath, manifest, five };
}

function prove(intentInput: Psr1V1TransitionIntentInput, r1cs: string) {
  const { manifestPath, five } = proverArtifacts(r1cs);
  const assembled = psr1V1AssembleTransitionIntent(intentInput);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "psr1-b15-prove-"));
  try {
    const t0 = Date.now();
    const core = proveNewAttempt({
      attempt: constructNewAttempt(assembled.intent),
      manifestPath,
      artifacts: five,
      scratchDir: scratch,
    });
    return { core, assembled, seconds: (Date.now() - t0) / 1000 };
  } finally {
    if (fs.readdirSync(scratch).length !== 0)
      refuse("PROVER_CLEANUP", "the prover scratch is not empty");
    fs.rmdirSync(scratch);
  }
}

/** O-1: the checkout's HEAD, tree and porcelain status (untracked included), read now. */
function gitSourceIdentity(): Psr1B15SourceIdentity {
  const git = (args: string[]) =>
    childProcess.execFileSync("git", ["-C", REPO_ROOT, ...args], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  try {
    const head = git(["rev-parse", "HEAD"]).trim();
    const tree = git(["rev-parse", "HEAD^{tree}"]).trim();
    const status = git(["status", "--porcelain=v1", "-uall"])
      .split("\n")
      .filter((l) => l.length > 0);
    return { head, tree, status, clean: status.length === 0, error: null };
  } catch (e: unknown) {
    return {
      head: null,
      tree: null,
      status: null,
      clean: false,
      error: String((e as Error)?.message ?? e).slice(0, 200),
    };
  }
}

const DEFAULT_DEPS: Psr1B15Deps = Object.freeze({
  readRelease: (r: Psr1B15DeploymentRecord): Uint8Array =>
    fs.readFileSync(path.resolve(REPO_ROOT, r.releaseArtifactPath)),
  prove: (input: Psr1V1TransitionIntentInput, r1cs: string) =>
    prove(input, r1cs),
  sourceIdentity: gitSourceIdentity,
});

/** The live artifact identity equals the core's (the journal's T5), before every envelope. */
function assertArtifact(core: Psr1SubmissionCore, r1cs: string): void {
  const { manifest } = proverArtifacts(r1cs);
  if (
    psr1V1JsonOf(psr1ArtifactIdentityFromManifest(manifest)) !==
    psr1V1JsonOf(core.artifact)
  )
    refuse(
      "LIFECYCLE_ARTIFACT_MISMATCH",
      "the core's artifact identity differs from the live manifest"
    );
}

/** The journal's readContext equivalent: finalized context, then the pre-submission BIND assertion. */
async function assertBind(
  ctx: Ctx,
  core: Psr1SubmissionCore,
  accounts: Psr1V1TransitionAccounts,
  rootIndices: number[],
  admit: bigint,
  settle: bigint
) {
  const args = psr1V1TransitionArgsFromCore(core, rootIndices, admit, settle);
  const sF = await psr1V1ReadSlot(ctx.connection, "finalized");
  const need = async (k: PublicKey, what: string) => {
    const r = await snap(ctx, k, sF);
    if (r.snapshot === null)
      refuse("CONTEXT_UNAVAILABLE", `${what} is absent at finalized`);
    return r.snapshot;
  };
  const config = decodePsr1V1VerifierConfigHead(
    ctx.programId,
    await need(ctx.deployment.configAddress, "config")
  );
  if (config.chainId !== BigInt(ctx.record.chainId) || config.paused)
    refuse(
      "CONTEXT_MISMATCH",
      `config chain ${config.chainId} paused ${config.paused}`
    );
  const dest = decodePsr1V1ShardFrontier(
    ctx.programId,
    await need(
      psr1V1ShardFrontierAddress(ctx.programId, accounts.destinationShardId)
        .address,
      "destination frontier"
    )
  );
  const sources = [];
  for (const id of accounts.sourceShardIds) {
    const f = decodePsr1V1ShardFrontier(
      ctx.programId,
      await need(
        psr1V1ShardFrontierAddress(ctx.programId, id).address,
        `source frontier ${id}`
      )
    );
    sources.push({ shardId: f.shardId, ringEntries: f.ringEntries });
  }
  let domain = null;
  if (admit > 0n || settle > 0n) {
    const reg = decodePsr1V1DomainRegistration(
      ctx.programId,
      await need(ctx.deployment.registrationAddress, "registration")
    );
    domain = {
      interfaceIdentity: reg.interfaceIdentity,
      depositor:
        accounts.depositor === null ? null : accounts.depositor.toBytes(),
      recipient:
        accounts.recipient === null ? null : accounts.recipient.toBytes(),
    };
  }
  const statement = psr1V1ProgramSideStatement(args, {
    deployment: ctx.deployment,
    chainId: config.chainId,
    destinationShardId: dest.shardId,
    sources,
    domain,
  });
  assertPsr1V1PresubmissionBind(core, statement);
  return {
    args,
    context: {
      bindFinalizedSlot: sF.toString(),
      bind: statement.bind.toString(),
    },
  };
}

async function lamportsAt(
  ctx: Ctx,
  keys: PublicKey[],
  minCtx: bigint
): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const k of keys) {
    const s = await snap(ctx, k, minCtx);
    out[k.toBase58()] =
      s.snapshot === null ? "ABSENT" : s.snapshot.lamports.toString();
  }
  return out;
}

/** A key's pre/post balance in the authenticated landed transaction. */
function metaBalance(
  t: Psr1V1TransactionRead,
  key: PublicKey
): { pre: bigint; post: bigint } {
  const keys = [...t.staticKeys, ...t.loadedWritable, ...t.loadedReadonly].map(
    (k) => new PublicKey(k)
  );
  const i = keys.findIndex((k) => k.equals(key));
  if (i < 0) refuse("READBACK", `${key.toBase58()} is not in the transaction`);
  return { pre: t.preBalances[i], post: t.postBalances[i] };
}

function metaDelta(t: Psr1V1TransactionRead, key: PublicKey): bigint {
  const b = metaBalance(t, key);
  return b.post - b.pre;
}

function expectEq(f: string[], label: string, got: unknown, want: unknown) {
  if (String(got) !== String(want))
    f.push(`${label}: got ${got}, want ${want}`);
}

/**
 * F4: a canonical PDA the program created in this transaction, judged from the transaction's own
 * balances. The program tops a System-owned prefund up to rent and keeps any excess
 * (psr1_transition.rs psr1_create_canonical_pda): topUp = max(rent - pre, 0); post = pre + topUp.
 */
export function psr1B15TopUp(
  pre: bigint,
  post: bigint,
  rent: bigint
): { topUp: bigint; excessRetained: bigint; ok: boolean; detail: string } {
  const topUp = rent > pre ? rent - pre : 0n;
  const ok = post === pre + topUp && post >= rent;
  return {
    topUp,
    excessRetained: pre > rent ? pre - rent : 0n,
    ok,
    detail: `pre ${pre} post ${post} rent ${rent} topUp ${topUp}`,
  };
}

/**
 * Successful transitions other than ours that wrote any of `addresses` in (after, upTo], from one
 * bounded finalized history page each. A full page that does not reach `after` is unbounded.
 */
async function interveningTransitions(
  ctx: Ctx,
  addresses: PublicKey[],
  after: bigint,
  upTo: bigint,
  ours: string
): Promise<{
  bounded: boolean;
  others: { signature: string; slot: string }[];
}> {
  const others = new Map<string, bigint>();
  let bounded = true;
  for (const addr of addresses) {
    let page: unknown;
    try {
      page = await ctx.connection.getSignaturesForAddress(
        addr,
        { limit: HISTORY_PAGE_LIMIT, minContextSlot: Number(upTo) },
        "finalized"
      );
    } catch (e: unknown) {
      refuse(
        "RPC_READ_FAILED",
        `history of ${addr.toBase58()}: ${(e as Error)?.message ?? e}`
      );
    }
    if (!Array.isArray(page))
      refuse("RPC_SCHEMA", `history of ${addr.toBase58()} is not a list`);
    let reachedAfter = false;
    for (const e of page as {
      signature?: unknown;
      slot?: unknown;
      err?: unknown;
    }[]) {
      if (typeof e?.signature !== "string")
        refuse("RPC_SCHEMA", `history of ${addr.toBase58()}: signature`);
      let slot: bigint;
      try {
        slot = psr1V1SafeU53(e.slot);
      } catch {
        refuse("RPC_SCHEMA", `history of ${addr.toBase58()}: slot`);
      }
      if (slot <= after) {
        reachedAfter = true;
        continue;
      }
      if (slot > upTo || e.err !== null || e.signature === ours) continue;
      others.set(e.signature, slot);
    }
    if ((page as unknown[]).length >= HISTORY_PAGE_LIMIT && !reachedAfter)
      bounded = false;
  }
  return {
    bounded,
    others: [...others].map(([signature, slot]) => ({
      signature,
      slot: slot.toString(),
    })),
  };
}

interface LandedSpec {
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly event: {
    admit: bigint;
    settle: bigint;
    inserted: number;
    shard: bigint;
  };
  /** Exact balance changes of accounts other than the payer and the created PDAs. */
  readonly deltas: { label: string; key: PublicKey; delta: bigint }[];
  /** PDAs this transition creates; the payer funds exactly their top-ups plus the fee. */
  readonly created: { label: string; key: PublicKey; size: number }[];
  readonly payer: PublicKey;
  readonly registration: PublicKey;
  readonly frontier: PublicKey;
  readonly expectLiability: bigint;
}

/**
 * F5. (H) the transition's own historical facts, only from its authenticated landed transaction
 * (window, event, balances, top-ups), retained once; (C) current ledger health at a fresh floor
 * (effects still valid, rent, reserve backing); (F) the first exact post-readback, retained
 * once. A later run reports the retained one; if other successful transitions wrote the
 * registration or frontier since the pre-observation, no exact historical post-image is
 * available from current accounts and that is reported, not treated as this transition failing.
 * Nothing here signs, sends or creates an intent.
 */
async function verifyLanded(
  ctx: Ctx,
  store: Psr1B15StateStore,
  att: Psr1B15Attempt,
  t: Psr1V1TransactionRead,
  spec: LandedSpec
) {
  const f: string[] = [];
  const pre = att.pre as Record<string, string>;
  // (H)
  if (t.slot < spec.wLo || t.slot > spec.wHi) f.push("slot outside [wLo, wHi]");
  const events = psr1V1DecodeAcceptedEvents(t.logMessages);
  expectEq(f, "event count", events.length, 1);
  const ev = events.length === 1 ? events[0] : null;
  if (ev !== null) {
    expectEq(f, "event admit", ev.admitLamports, spec.event.admit);
    expectEq(f, "event settle", ev.settleLamports, spec.event.settle);
    expectEq(f, "event inserted", ev.insertedCount, spec.event.inserted);
    expectEq(f, "event shard", ev.destinationShardId, spec.event.shard);
  }
  const created: Record<string, unknown>[] = [];
  let topUps = 0n;
  for (const c of spec.created) {
    const rent = await psr1V1ReadRentMinimum(ctx.connection, c.size);
    const b = metaBalance(t, c.key);
    const tu = psr1B15TopUp(b.pre, b.post, rent);
    if (!tu.ok) f.push(`${c.label} top-up: ${tu.detail}`);
    topUps += tu.topUp;
    created.push({
      label: c.label,
      address: c.key.toBase58(),
      size: c.size,
      rent,
      pre: b.pre,
      post: b.post,
      topUp: tu.topUp,
      excessRetained: tu.excessRetained,
    });
  }
  for (const d of spec.deltas)
    expectEq(f, `meta ${d.label}`, metaDelta(t, d.key), d.delta);
  expectEq(f, "meta payer", metaDelta(t, spec.payer), -(t.fee + topUps));
  const balances: Record<string, unknown> = {};
  for (const [label, key] of [
    ...spec.deltas.map((d) => [d.label, d.key] as const),
    ["payer", spec.payer] as const,
  ])
    balances[label] = { address: key.toBase58(), ...metaBalance(t, key) };
  const landing = {
    signature: t.signature,
    slot: t.slot,
    fee: t.fee,
    computeUnits: t.computeUnitsConsumed,
    version: t.version,
    messageSha256: sha256Hex(t.messageBytes),
    event: ev,
    created,
    balances,
    payerDebitExpected: t.fee + topUps,
  };
  if (att.landing == null) {
    att.landing = JSON.parse(jsonOf(landing));
    store.save();
  }
  // (C)
  const sNow = maxBig(await readFinalized(ctx), t.slot);
  const current: Record<string, unknown> = { floor: sNow };
  for (const c of created) {
    const r = await snap(ctx, new PublicKey(c.address as string), sNow);
    const lam = r.snapshot === null ? 0n : r.snapshot.lamports;
    if (lam < (c.rent as bigint))
      f.push(`${c.label} now ${lam} < rent ${c.rent}`);
    current[c.label as string] = { lamports: lam, contextSlot: r.contextSlot };
  }
  const regR = await snap(ctx, spec.registration, sNow);
  const reg = decodePsr1V1DomainRegistration(
    ctx.programId,
    regR.snapshot as Psr1AccountSnapshot
  );
  const regLamports = (regR.snapshot as Psr1AccountSnapshot).lamports;
  const rent58 = await psr1V1ReadRentMinimum(ctx.connection, 58);
  if (regLamports < rent58 + reg.liability)
    f.push(
      `backing: registration ${regLamports} < rent ${rent58} + liability ${reg.liability}`
    );
  const frR = await snap(ctx, spec.frontier, sNow);
  const fr = decodePsr1V1ShardFrontier(
    ctx.programId,
    frR.snapshot as Psr1AccountSnapshot
  );
  if (ev !== null && fr.nextAppendIndex < ev.firstLeafIndex + ev.insertedCount)
    f.push(
      `frontier next ${fr.nextAppendIndex} precedes this insertion ${ev.firstLeafIndex}+${ev.insertedCount}`
    );
  const ringHead = fr.ringEntries[(fr.ringNext + RING_LEN - 1) % RING_LEN];
  current.registration = {
    lamports: regLamports,
    rentFloor: rent58,
    liability: reg.liability,
    backingOk: regLamports >= rent58 + reg.liability,
    contextSlot: regR.contextSlot,
  };
  current.frontier = {
    nextAppendIndex: fr.nextAppendIndex,
    ringHead,
    postRootStillInRing:
      ev === null || ev.postRoot === null
        ? null
        : fr.ringEntries.includes(ev.postRoot),
    contextSlot: frR.contextSlot,
  };
  // (F)
  let firstPost: Record<string, unknown>;
  if (att.firstPost != null)
    firstPost = { ...att.firstPost, status: "RETAINED" };
  else {
    const upTo = maxBig(regR.contextSlot, frR.contextSlot);
    const inter = await interveningTransitions(
      ctx,
      [spec.registration, spec.frontier],
      BigInt(pre.contextSlot),
      upTo,
      t.signature
    );
    if (!inter.bounded || inter.others.length > 0)
      firstPost = {
        status: "UNAVAILABLE",
        reason: inter.bounded
          ? "INTERVENING_TRANSITIONS"
          : "HISTORY_PAGE_BOUND",
        intervening: inter.others,
        after: pre.contextSlot,
        upTo,
      };
    else {
      const mism: string[] = [];
      expectEq(mism, "liability", reg.liability, spec.expectLiability);
      if (ev !== null) {
        if (pre.nextAppendIndex !== undefined)
          expectEq(
            mism,
            "pre next = event firstLeaf",
            pre.nextAppendIndex,
            ev.firstLeafIndex
          );
        expectEq(
          mism,
          "nextAppendIndex",
          fr.nextAppendIndex,
          ev.firstLeafIndex + ev.insertedCount
        );
        if (ev.postRoot !== null)
          expectEq(mism, "ring head", ringHead, ev.postRoot);
      }
      if (mism.length === 0) {
        const rec = {
          status: "COMPLETE",
          liability: reg.liability,
          nextAppendIndex: fr.nextAppendIndex,
          ringHead,
          registrationLamports: regLamports,
          contextSlots: {
            registration: regR.contextSlot,
            frontier: frR.contextSlot,
          },
          noInterveningIn: { after: pre.contextSlot, upTo },
          readAt: nowIso(),
        };
        att.firstPost = JSON.parse(jsonOf(rec));
        store.save();
        firstPost = { ...rec, retainedNow: true };
      } else {
        for (const m of mism) f.push(`post-image ${m}`);
        firstPost = { status: "MISMATCH", mismatches: mism };
      }
    }
  }
  return { f, landing, current, firstPost };
}

/** Resolve the plan's attempt: drive it unless already LANDED; never send for VERIFY_ONLY. */
async function landOrVerify(
  ctx: Ctx,
  store: Psr1B15StateStore,
  plan: Psr1B15Plan,
  att: Psr1B15Attempt,
  build: () => Promise<Built>
): Promise<{ decisions: string[]; t: Psr1V1TransactionRead }> {
  let decisions: string[] = ["VERIFY_ONLY"];
  if (plan !== "VERIFY_ONLY") {
    const r = await drive(ctx, store, att, build);
    decisions = r.decisions;
  }
  if (att.resolution?.status === "RESOLVED_FAILED")
    refuse(
      "ATTEMPT_RESOLVED_FAILED",
      `${att.id}: closed without effect (${att.resolution.reason}); rerun with --new-attempt`
    );
  if (att.resolution?.status !== "LANDED" || att.resolution.signature === null)
    refuse("STOP_INCONSISTENT", `${att.id} is not LANDED`);
  // Re-authenticate on every run (VERIFY_ONLY included): ours, finalized, err null, same bytes.
  const t = await associateLanding(ctx, att, att.resolution.signature);
  const eff = await classifyEffect(
    ctx,
    att,
    maxBig(await readFinalized(ctx), t.slot)
  );
  if (eff.effect !== "VALID")
    refuse(
      "STOP_INCONSISTENT",
      `${att.id}: the effect is ${eff.effect} at ${eff.contextSlot}`
    );
  return { decisions, t };
}

// ── Sender: the D1-class transition to a distinct recipient ──────────────────

export async function psr1B15SenderDeposit(
  ctx: Ctx,
  o: {
    keys: string;
    state: string;
    alt: string;
    recipientOwn: bigint;
    lamports: bigint;
    window: bigint;
    r1cs: string;
    newAttempt: boolean;
  }
) {
  const depositor = psr1B15LoadKeypair(o.keys, "sender");
  const payer = psr1B15LoadKeypair(o.keys, "payer");
  requirePositive(
    await psr1B15Verify(ctx, {
      phase: "post-provision",
      alt: o.alt,
      budget: null,
      expectLiability: null,
    })
  );
  const alt = await loadAlt(ctx, o.alt);
  ctx.fresh = { phase: "post-provision", alt: o.alt };
  const store = Psr1B15StateStore.open(o.state, stateBinding(ctx, "sender"));
  try {
    const shard = BigInt(ctx.record.shardIds[0]);
    const frontierAddr = psr1V1ShardFrontierAddress(
      ctx.programId,
      shard
    ).address;
    const watch = [
      depositor.publicKey,
      payer.publicKey,
      ctx.deployment.registrationAddress,
    ];
    const plan = psr1B15PlanTransition(store.latest("D1"), o.newAttempt);
    let att: Psr1B15Attempt;
    if (plan === "CREATE") {
      const now = await psr1V1ReadSlot(ctx.connection, "processed");
      const input: Psr1V1TransitionIntentInput = {
        deployment: ctx.deployment,
        chainId: BigInt(ctx.record.chainId),
        destinationShardId: shard,
        ownerSecret: 0n,
        inputs: [],
        outputs: [
          {
            recipientOwn: o.recipientOwn,
            g0: o.lamports,
            tau1: 0n,
            delta1: 0n,
            tau2: 0n,
            delta2: 0n,
          },
        ],
        effect: {
          admit: {
            lamports: o.lamports,
            depositor: depositor.publicKey.toBytes(),
          },
          settle: null,
        },
        wLo: now,
        wHi: now + o.window,
      };
      const p = ctx.deps.prove(input, o.r1cs);
      // Pre-send observations, once, at finalized; reused verbatim by every later run.
      const sF = await readFinalized(ctx);
      const reg = decodePsr1V1DomainRegistration(
        ctx.programId,
        (await snap(ctx, ctx.deployment.registrationAddress, sF))
          .snapshot as Psr1AccountSnapshot
      );
      const fr = decodePsr1V1ShardFrontier(
        ctx.programId,
        (await snap(ctx, frontierAddr, sF)).snapshot as Psr1AccountSnapshot
      );
      const lam = await lamportsAt(ctx, watch, sF);
      const tid = psr1V1TransitionId(
        ctx.deployment.b03,
        p.core.ephemeralPublic
      );
      att = store.newAttempt(
        "D1",
        "TRANSITION",
        psr1V1PublicationRecordAddress(ctx.programId, tid).address,
        {
          coreB64: b64(serializePsr1SubmissionCore(p.core)),
          coreDigest: p.core.coreDigestSha256,
          wHi: p.core.wHi.toString(),
          meta: {
            lamports: o.lamports.toString(),
            recipientOwn: o.recipientOwn.toString(),
            shard: shard.toString(),
            tid: tid.toString(),
            proofSeconds: String(p.seconds),
          },
          pre: {
            contextSlot: sF.toString(),
            liability: reg.liability.toString(),
            nextAppendIndex: String(fr.nextAppendIndex),
            ...prefixed("lamports:", lam),
          },
        }
      );
    } else att = store.latest("D1") as Psr1B15Attempt;
    const core = coreOf(att);
    const A = BigInt(att.meta.lamports);
    const accounts: Psr1V1TransitionAccounts = {
      payer: payer.publicKey,
      destinationShardId: shard,
      sourceShardIds: [],
      depositor: depositor.publicKey,
      recipient: null,
    };
    const { decisions, t } = await landOrVerify(
      ctx,
      store,
      plan,
      att,
      async () => {
        assertArtifact(core, o.r1cs);
        const b = await assertBind(ctx, core, accounts, [], A, 0n);
        return compileSigned(
          ctx,
          payer,
          [depositor],
          [
            psr1V1ComputeUnitLimitInstruction(),
            buildPsr1V1TransitionInstruction(ctx.deployment, b.args, accounts),
          ],
          alt,
          b.context
        );
      }
    );
    const pre = att.pre as Record<string, string>;
    const recAddr = new PublicKey(att.effectAddress);
    const v = await verifyLanded(ctx, store, att, t, {
      wLo: core.wLo,
      wHi: core.wHi,
      event: { admit: A, settle: 0n, inserted: 1, shard },
      deltas: [
        { label: "depositor", key: depositor.publicKey, delta: -A },
        {
          label: "registration",
          key: ctx.deployment.registrationAddress,
          delta: A,
        },
      ],
      created: [{ label: "record", key: recAddr, size: 244 }],
      payer: payer.publicKey,
      registration: ctx.deployment.registrationAddress,
      frontier: frontierAddr,
      expectLiability: BigInt(pre.liability) + A,
    });
    const f = v.f;
    const now = await lamportsAt(
      ctx,
      watch,
      maxBig(await readFinalized(ctx), t.slot)
    );
    const ev = (v.landing.event ?? null) as {
      firstLeafIndex: number;
      postRoot: bigint | null;
    } | null;
    const out = {
      command: "sender-deposit",
      plan,
      decisions,
      attempt: summarize(ctx, att),
      proofSeconds: att.meta.proofSeconds,
      tid: att.meta.tid,
      recordAddress: recAddr.toBase58(),
      transaction: {
        signature: t.signature,
        slot: t.slot,
        fee: t.fee,
        computeUnits: t.computeUnitsConsumed,
        version: t.version,
        wLo: core.wLo,
        wHi: core.wHi,
      },
      amounts: { admitted: A, created: v.landing.created },
      registration: {
        liabilityPre: pre.liability,
        liabilityExpectedPost: (BigInt(pre.liability) + A).toString(),
      },
      frontier: {
        nextPre: pre.nextAppendIndex,
        eventFirstLeaf: ev?.firstLeafIndex ?? null,
        postRoot: ev?.postRoot ?? null,
      },
      historical: v.landing,
      current: v.current,
      firstPostImage: v.firstPost,
      snapshots: { pre, currentLamports: now },
      verdict: f.length === 0 ? "EXECUTED" : "FAILED",
      failures: f,
    };
    writeEvidence(ctx, "D1", {
      ...out,
      attemptFull: { ...att, coreB64: undefined },
      transactionRead: t,
    });
    if (f.length !== 0) refuse("READBACK", f.join("; "));
    return out;
  } finally {
    store.release();
  }
}

function prefixed(
  p: string,
  r: Record<string, string>
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(r)) out[p + k] = v;
  return out;
}

// ── Recipient ────────────────────────────────────────────────────────────────

async function recipientKeygen(keys: string) {
  assertPrivateDir(keys);
  const sk = psr1B15SampleScalar();
  const own = psr1V1DeliveryOwnFromSecret(sk);
  const fd = fs.openSync(path.join(keys, "psr_secret.json"), "wx", 0o600);
  fs.writeSync(fd, JSON.stringify({ sk: sk.toString() }) + "\n");
  fs.fsyncSync(fd);
  fs.closeSync(fd);
  return {
    command: "recipient-keygen",
    own: own.toString(),
    secretFile: "psr_secret.json (0600, recipient custody)",
  };
}

/** A nullifier marker: ABSENT (none or prefund only), VALID (the program's marker), else FOREIGN. */
export function psr1B15ClassifyMarker(
  programId: PublicKey,
  s: Psr1AccountSnapshot | null
): Psr1B15Effect {
  if (s === null || isPrefundOnly(s)) return "ABSENT";
  try {
    decodePsr1V1NullifierMarker(programId, s);
    return "VALID";
  } catch {
    return "FOREIGN";
  }
}

/** E-8/E-10: the exact owned notes expected — unspent values (a multiset) and the spent count. */
export interface Psr1B15RecoveryExpectation {
  readonly unspent: readonly bigint[];
  readonly spent: number;
}

/** "unspent=<v>[,<v>…];spent=<n>" — e.g. "unspent=20000000;spent=0", "unspent=;spent=1". */
export function psr1B15ParseExpectation(
  text: string
): Psr1B15RecoveryExpectation {
  const m =
    /^unspent=((?:0|[1-9][0-9]*)(?:,(?:0|[1-9][0-9]*))*)?;spent=(0|[1-9][0-9]*)$/.exec(
      text
    );
  if (m === null) refuse("USAGE", "--expect is unspent=<v>[,<v>...];spent=<n>");
  return Object.freeze({
    unspent: Object.freeze(
      (m[1] ?? "")
        .split(",")
        .filter((x) => x.length > 0)
        .map((x) => BigInt(x))
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    ),
    spent: Number(m[2]),
  });
}

/** Failures of recovered notes against the expectation; a foreign marker is a CONFLICT. */
export function psr1B15CheckRecovery(
  notes: readonly {
    leafIndex: number;
    g0: bigint;
    marker: Psr1B15Effect;
    rootUsable: boolean;
  }[],
  expect: Psr1B15RecoveryExpectation
): string[] {
  const f: string[] = [];
  for (const n of notes)
    if (n.marker === "FOREIGN")
      f.push(
        `note leaf ${n.leafIndex}: nullifier marker CONFLICT (foreign occupant)`
      );
  const unspent = notes.filter((n) => n.marker === "ABSENT");
  for (const n of unspent)
    if (!n.rootUsable)
      f.push(
        `note leaf ${n.leafIndex}: unspent but its root is not in the ring`
      );
  const got = unspent
    .map((n) => n.g0)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .join(",");
  if (got !== expect.unspent.join(","))
    f.push(`unspent values [${got}], expected [${expect.unspent.join(",")}]`);
  const spent = notes.filter((n) => n.marker === "VALID").length;
  if (spent !== expect.spent)
    f.push(`spent notes ${spent}, expected ${expect.spent}`);
  return f;
}

async function recipientRecover(
  ctx: Ctx,
  o: {
    keys: string;
    state: string;
    label: string;
    expect: Psr1B15RecoveryExpectation;
  }
) {
  const sk = loadRecipientSecret(o.keys);
  const binding = await bind(ctx);
  const store = Psr1B15StateStore.open(o.state, stateBinding(ctx, "recipient"));
  try {
    // The helper's own account reads pass the B15 ingress before it uses them (F2).
    const rec = await psr1V1RecoverRecipientNotes({
      connection: psr1B15RecoveryConnection(ctx),
      binding,
      recipientSecret: sk,
    });
    const full = psr1V1JsonOf(rec);
    const file = store.writePrivate(`recovery_${o.label}.json`, full + "\n");
    // Every B15 read is bound to the recovery's own cutoffs (F2).
    const floor = maxBig(
      rec.passes.discovery.cutoff,
      ...rec.passes.bounded.map((b) => b.cutoff),
      ...rec.passes.frontiers.map((b) => b.contextSlot)
    );
    const f: string[] = [];
    // Coverage of the selected shard set (V2 §14.9): each shard's frontier was replayed in full,
    // or it has never appended a leaf.
    const coverage = [];
    for (const s of ctx.record.shardIds) {
      const addr = psr1V1ShardFrontierAddress(ctx.programId, BigInt(s)).address;
      const i = rec.frontiers.findIndex((x) =>
        new PublicKey(x.address).equals(addr)
      );
      if (i >= 0) {
        const decoded = decodePsr1V1ShardFrontier(
          ctx.programId,
          rec.frontiers[i].snapshot
        );
        const replay = rec.replays.find((r) => r.shardId === BigInt(s));
        const inserted = replay === undefined ? -1 : replay.insertions.length;
        if (inserted !== decoded.nextAppendIndex)
          f.push(
            `shard ${s}: replayed ${inserted} insertions, frontier next ${decoded.nextAppendIndex}`
          );
        coverage.push({
          shard: s,
          discovered: true,
          replayedInsertions: inserted,
          frontierNext: decoded.nextAppendIndex,
          frontierContext: rec.frontiers[i].contextSlot,
        });
      } else {
        const r = await snap(ctx, addr, floor);
        const next =
          r.snapshot === null
            ? 0
            : decodePsr1V1ShardFrontier(ctx.programId, r.snapshot)
                .nextAppendIndex;
        if (next !== 0)
          f.push(
            `shard ${s}: frontier next ${next} but not discovered in history`
          );
        coverage.push({
          shard: s,
          discovered: false,
          frontierNext: next,
          frontierContext: r.contextSlot,
        });
      }
    }
    const notes = [];
    const checked = [];
    for (const n of rec.owned) {
      const frR = await snap(
        ctx,
        psr1V1ShardFrontierAddress(ctx.programId, n.shardId).address,
        floor
      );
      const fr = decodePsr1V1ShardFrontier(
        ctx.programId,
        frR.snapshot as Psr1AccountSnapshot
      );
      const rootUsable = fr.ringEntries[n.rootIndex] === n.root;
      const m = await snap(
        ctx,
        psr1V1NullifierMarkerAddress(ctx.programId, n.opening.nullifier)
          .address,
        floor
      );
      const marker = psr1B15ClassifyMarker(ctx.programId, m.snapshot);
      checked.push({
        leafIndex: n.leafIndex,
        g0: n.opening.g0,
        marker,
        rootUsable,
      });
      notes.push({
        shardId: n.shardId,
        leafIndex: n.leafIndex,
        rootIndex: n.rootIndex,
        root: n.root,
        rootInRing: rootUsable,
        commitment: n.opening.commitment,
        g0: n.opening.g0,
        dom: n.opening.dom,
        invocation: {
          signature: bs58encode(n.invocation.signature),
          slot: n.invocation.slot,
        },
        status:
          marker === "ABSENT"
            ? "UNSPENT"
            : marker === "VALID"
            ? "SPENT"
            : "CONFLICT",
        markerContextSlot: m.contextSlot,
      });
    }
    f.push(...psr1B15CheckRecovery(checked, o.expect));
    const out = {
      command: "recipient-recover",
      label: o.label,
      passes: {
        discoveryCutoff: rec.passes.discovery.cutoff,
        discoverySignatures: rec.passes.discovery.signatures.length,
        bounded: rec.passes.bounded.map((b) => ({
          cutoff: b.cutoff,
          signatures: b.signatures.length,
        })),
      },
      readFloor: floor,
      coverage,
      replays: rec.replays.length,
      owned: notes,
      expectation: {
        unspent: o.expect.unspent,
        spent: o.expect.spent,
      },
      privateResultSha256: sha256Hex(full),
      privateResultFile: path.basename(file),
      verdict: f.length === 0 ? "RECOVERED_AS_EXPECTED" : "FAILED",
      failures: f,
    };
    writeEvidence(ctx, `RECOVER_${o.label}`, out);
    if (f.length !== 0) refuse("RECOVERY_NOT_AS_EXPECTED", f.join("; "));
    return out;
  } finally {
    store.release();
  }
}

/** The publication record's size for a core: 52-byte head plus 192 bytes per active payload. */
const recordSizeOf = (core: Psr1SubmissionCore): number =>
  52 + 192 * core.ciphertexts.filter((c) => c !== null).length;

/** Select the recovered note to spend: exactly one UNSPENT; a CONFLICT marker refuses. */
async function selectUnspent(
  ctx: Ctx,
  recovery: any,
  floor: bigint
): Promise<any> {
  const unspent = [];
  for (const n of recovery.owned as any[]) {
    const m = await snap(
      ctx,
      psr1V1NullifierMarkerAddress(ctx.programId, BigInt(n.opening.nullifier))
        .address,
      floor
    );
    const c = psr1B15ClassifyMarker(ctx.programId, m.snapshot);
    if (c === "FOREIGN")
      refuse(
        "NOTE_CONFLICT",
        `leaf ${n.leafIndex}: its nullifier marker address has a foreign occupant`
      );
    if (c === "ABSENT") unspent.push(n);
  }
  if (unspent.length !== 1)
    refuse(
      "NOTE_SELECTION",
      `expected exactly one unspent recovered note, found ${unspent.length}`
    );
  return unspent[0];
}

/** The S2-class intent spending `note`: settle S to `settleTo`, change C back to the recipient. */
function spendIntent(
  ctx: Ctx,
  sk: bigint,
  note: any,
  settle: bigint,
  change: bigint,
  settleTo: PublicKey,
  wLo: bigint,
  wHi: bigint
): Psr1V1TransitionIntentInput {
  const op = note.opening;
  const g0 = BigInt(op.g0);
  if (g0 !== settle + change)
    refuse("VALUE", `note value ${g0} != settle ${settle} + change ${change}`);
  const shardId = BigInt(note.shardId);
  return {
    deployment: ctx.deployment,
    chainId: BigInt(ctx.record.chainId),
    destinationShardId: shardId,
    ownerSecret: sk,
    inputs: [
      {
        opening: {
          outputSlot: op.outputSlot,
          commitment: BigInt(op.commitment),
          g0,
          tau1: BigInt(op.tau1),
          delta1: BigInt(op.delta1),
          tau2: BigInt(op.tau2),
          delta2: BigInt(op.delta2),
          dom: BigInt(op.dom),
          own: BigInt(op.own),
          rNote: BigInt(op.rNote),
          nk: BigInt(op.nk),
          nullifier: BigInt(op.nullifier),
        },
        leafIndex: note.leafIndex,
        siblings: (note.siblings as string[]).map((s) => BigInt(s)),
        shardId,
      },
    ],
    outputs:
      change > 0n
        ? [
            {
              recipientOwn: psr1V1DeliveryOwnFromSecret(sk),
              g0: change,
              tau1: 0n,
              delta1: 0n,
              tau2: 0n,
              delta2: 0n,
            },
          ]
        : [],
    effect: {
      admit: null,
      settle: { lamports: settle, recipient: settleTo.toBytes() },
    },
    wLo,
    wHi,
  };
}

async function requireRootInRing(
  ctx: Ctx,
  note: any,
  floor: bigint
): Promise<void> {
  const fr = decodePsr1V1ShardFrontier(
    ctx.programId,
    (
      await snap(
        ctx,
        psr1V1ShardFrontierAddress(ctx.programId, BigInt(note.shardId)).address,
        floor
      )
    ).snapshot as Psr1AccountSnapshot
  );
  if (fr.ringEntries[note.rootIndex] !== BigInt(note.root))
    refuse(
      "ROOT_RETIRED",
      "the recovered root is no longer at its ring slot; recover again"
    );
}

export async function psr1B15RecipientSpend(
  ctx: Ctx,
  o: {
    keys: string;
    state: string;
    alt: string;
    recovery: string;
    settle: bigint;
    change: bigint;
    window: bigint;
    r1cs: string;
    newAttempt: boolean;
  }
) {
  const sk = loadRecipientSecret(o.keys);
  const payer = psr1B15LoadKeypair(o.keys, "payer");
  const settleTo = psr1B15LoadKeypair(o.keys, "settle").publicKey;
  if (settleTo.equals(payer.publicKey))
    refuse(
      "USAGE",
      "the settlement account must differ from the payer (the balance equations assume it)"
    );
  requirePositive(
    await psr1B15Verify(ctx, {
      phase: "post-provision",
      alt: o.alt,
      budget: null,
      expectLiability: null,
    })
  );
  const alt = await loadAlt(ctx, o.alt);
  ctx.fresh = { phase: "post-provision", alt: o.alt };
  const store = Psr1B15StateStore.open(o.state, stateBinding(ctx, "recipient"));
  try {
    const watch = [
      settleTo,
      payer.publicKey,
      ctx.deployment.registrationAddress,
    ];
    const plan = psr1B15PlanTransition(store.latest("S2"), o.newAttempt);
    let att: Psr1B15Attempt;
    if (plan === "CREATE") {
      const recovery = JSON.parse(
        fs.readFileSync(
          path.join(o.state, `recovery_${o.recovery}.json`),
          "utf8"
        )
      );
      const sel = await readFinalized(ctx);
      const note = await selectUnspent(ctx, recovery, sel);
      await requireRootInRing(ctx, note, sel);
      const shardId = BigInt(note.shardId);
      const now = await psr1V1ReadSlot(ctx.connection, "processed");
      const p = ctx.deps.prove(
        spendIntent(
          ctx,
          sk,
          note,
          o.settle,
          o.change,
          settleTo,
          now,
          now + o.window
        ),
        o.r1cs
      );
      const sF = await readFinalized(ctx);
      const reg = decodePsr1V1DomainRegistration(
        ctx.programId,
        (await snap(ctx, ctx.deployment.registrationAddress, sF))
          .snapshot as Psr1AccountSnapshot
      );
      const fr = decodePsr1V1ShardFrontier(
        ctx.programId,
        (
          await snap(
            ctx,
            psr1V1ShardFrontierAddress(ctx.programId, shardId).address,
            sF
          )
        ).snapshot as Psr1AccountSnapshot
      );
      const lam = await lamportsAt(ctx, watch, sF);
      const tid = psr1V1TransitionId(
        ctx.deployment.b03,
        p.core.ephemeralPublic
      );
      att = store.newAttempt(
        "S2",
        "TRANSITION",
        psr1V1NullifierMarkerAddress(
          ctx.programId,
          BigInt(note.opening.nullifier)
        ).address,
        {
          coreB64: b64(serializePsr1SubmissionCore(p.core)),
          coreDigest: p.core.coreDigestSha256,
          wHi: p.core.wHi.toString(),
          meta: {
            settle: o.settle.toString(),
            change: o.change.toString(),
            rootIndex: String(note.rootIndex),
            shard: shardId.toString(),
            sources: p.assembled.sourceShardIds.map(String).join(","),
            tid: tid.toString(),
            record: psr1V1PublicationRecordAddress(
              ctx.programId,
              tid
            ).address.toBase58(),
            recovery: o.recovery,
            proofSeconds: String(p.seconds),
          },
          pre: {
            contextSlot: sF.toString(),
            liability: reg.liability.toString(),
            nextAppendIndex: String(fr.nextAppendIndex),
            ...prefixed("lamports:", lam),
          },
        }
      );
    } else att = store.latest("S2") as Psr1B15Attempt;
    const core = coreOf(att);
    const S = BigInt(att.meta.settle);
    const accounts: Psr1V1TransitionAccounts = {
      payer: payer.publicKey,
      destinationShardId: BigInt(att.meta.shard),
      sourceShardIds: att.meta.sources.split(",").map((s) => BigInt(s)),
      depositor: null,
      recipient: settleTo,
    };
    const { decisions, t } = await landOrVerify(
      ctx,
      store,
      plan,
      att,
      async () => {
        assertArtifact(core, o.r1cs);
        const b = await assertBind(
          ctx,
          core,
          accounts,
          [Number(att.meta.rootIndex)],
          0n,
          S
        );
        return compileSigned(
          ctx,
          payer,
          [],
          [
            psr1V1ComputeUnitLimitInstruction(),
            buildPsr1V1TransitionInstruction(ctx.deployment, b.args, accounts),
          ],
          alt,
          b.context
        );
      }
    );
    const pre = att.pre as Record<string, string>;
    const marker = new PublicKey(att.effectAddress);
    const recAddr = new PublicKey(att.meta.record);
    const inserted = BigInt(att.meta.change) > 0n ? 1 : 0;
    const v = await verifyLanded(ctx, store, att, t, {
      wLo: core.wLo,
      wHi: core.wHi,
      event: {
        admit: 0n,
        settle: S,
        inserted,
        shard: BigInt(att.meta.shard),
      },
      deltas: [
        { label: "settlement", key: settleTo, delta: S },
        {
          label: "registration",
          key: ctx.deployment.registrationAddress,
          delta: -S,
        },
      ],
      created: [
        { label: "marker", key: marker, size: 8 },
        { label: "record", key: recAddr, size: recordSizeOf(core) },
      ],
      payer: payer.publicKey,
      registration: ctx.deployment.registrationAddress,
      frontier: psr1V1ShardFrontierAddress(
        ctx.programId,
        BigInt(att.meta.shard)
      ).address,
      expectLiability: BigInt(pre.liability) - S,
    });
    const f = v.f;
    const now = await lamportsAt(
      ctx,
      watch,
      maxBig(await readFinalized(ctx), t.slot)
    );
    const out = {
      command: "recipient-spend",
      plan,
      decisions,
      attempt: summarize(ctx, att),
      proofSeconds: att.meta.proofSeconds,
      tid: att.meta.tid,
      markerAddress: marker.toBase58(),
      recordAddress: recAddr.toBase58(),
      transaction: {
        signature: t.signature,
        slot: t.slot,
        fee: t.fee,
        computeUnits: t.computeUnitsConsumed,
        version: t.version,
        wLo: core.wLo,
        wHi: core.wHi,
      },
      amounts: {
        settled: S,
        change: att.meta.change,
        created: v.landing.created,
      },
      registration: {
        liabilityPre: pre.liability,
        liabilityExpectedPost: (BigInt(pre.liability) - S).toString(),
      },
      historical: v.landing,
      current: v.current,
      firstPostImage: v.firstPost,
      snapshots: { pre, currentLamports: now },
      verdict: f.length === 0 ? "EXECUTED" : "FAILED",
      failures: f,
    };
    writeEvidence(ctx, "S2", {
      ...out,
      attemptFull: { ...att, coreB64: undefined },
      transactionRead: t,
    });
    if (f.length !== 0) refuse("READBACK", f.join("; "));
    return out;
  } finally {
    store.release();
  }
}

/** The post-S2 same-nullifier probe outcome (V2 §14.10). */
export type Psr1B15ReplayClass =
  | "REFUSED_NULLIFIER_CONSUMED"
  | "REFUSED_TRANSITION_REPLAY"
  | "REFUSED_OTHER"
  | "NOT_REFUSED";

/** Only Anchor 6072 at the transition instruction, with its log line, is the nullifier refusal. */
export function psr1B15ClassifyReplaySimulation(
  errJson: string,
  logs: readonly string[]
): Psr1B15ReplayClass {
  if (errJson === "null") return "NOT_REFUSED";
  let err: any;
  try {
    err = JSON.parse(errJson);
  } catch {
    return "REFUSED_OTHER";
  }
  const ie = err?.InstructionError;
  const custom = Array.isArray(ie) ? ie[1]?.Custom : undefined;
  const logged = (name: string, code: number) =>
    logs.some(
      (l) =>
        l.includes(`Error Code: ${name}.`) &&
        l.includes(`Error Number: ${code}.`)
    );
  if (
    custom === ERR_NULLIFIER_ALREADY_CONSUMED &&
    logged("Psr1NullifierAlreadyConsumed", ERR_NULLIFIER_ALREADY_CONSUMED)
  )
    return "REFUSED_NULLIFIER_CONSUMED";
  if (
    custom === ERR_TRANSITION_ALREADY_ACCEPTED &&
    logged("Psr1TransitionAlreadyAccepted", ERR_TRANSITION_ALREADY_ACCEPTED)
  )
    return "REFUSED_TRANSITION_REPLAY";
  return "REFUSED_OTHER";
}

/**
 * V2 §14.10, simulation only: after S2 LANDED, a FRESH proof (new e, so a new TID whose record is
 * absent and the P3.4 replay check passes) spending the same recovered note is simulated as an
 * UNSIGNED transaction (sigVerify off). It must be refused at P3.5 with
 * Psr1NullifierAlreadyConsumed. No signature exists, so the bytes can never be submitted; no
 * attempt is persisted; nothing is sent.
 */
export async function psr1B15RecipientReplayCheck(
  ctx: Ctx,
  o: {
    keys: string;
    state: string;
    alt: string;
    recovery: string;
    window: bigint;
    r1cs: string;
  }
) {
  const sk = loadRecipientSecret(o.keys);
  const payer = psr1B15LoadKeypair(o.keys, "payer").publicKey;
  const settleTo = psr1B15LoadKeypair(o.keys, "settle").publicKey;
  requirePositive(
    await psr1B15Verify(ctx, {
      phase: "post-provision",
      alt: o.alt,
      budget: null,
      expectLiability: null,
    })
  );
  const alt = await loadAlt(ctx, o.alt);
  assertSendGate(ctx); // a network simulation; an offline context never performs one
  const store = Psr1B15StateStore.open(o.state, stateBinding(ctx, "recipient"));
  try {
    const s2 = store.latest("S2");
    if (
      s2 === null ||
      s2.resolution?.status !== "LANDED" ||
      s2.resolution.signature === null
    )
      refuse("REPLAY_PRECONDITION", "S2 has not LANDED in this state");
    const t = await associateLanding(ctx, s2, s2.resolution.signature);
    const sF = maxBig(await readFinalized(ctx), t.slot);
    const markerRead = await snap(ctx, new PublicKey(s2.effectAddress), sF);
    if (psr1B15ClassifyMarker(ctx.programId, markerRead.snapshot) !== "VALID")
      refuse("REPLAY_PRECONDITION", "the S2 nullifier marker is not VALID");
    const recovery = JSON.parse(
      fs.readFileSync(path.join(o.state, `recovery_${o.recovery}.json`), "utf8")
    );
    const note = (recovery.owned as any[]).find((n) =>
      psr1V1NullifierMarkerAddress(
        ctx.programId,
        BigInt(n.opening.nullifier)
      ).address.equals(new PublicKey(s2.effectAddress))
    );
    if (note === undefined)
      refuse(
        "REPLAY_PRECONDITION",
        `recovery ${o.recovery} has no note whose nullifier is S2's`
      );
    await requireRootInRing(ctx, note, sF);
    const S = BigInt(s2.meta.settle);
    const C = BigInt(s2.meta.change);
    const now = await psr1V1ReadSlot(ctx.connection, "processed");
    const p = ctx.deps.prove(
      spendIntent(ctx, sk, note, S, C, settleTo, now, now + o.window),
      o.r1cs
    );
    const tid = psr1V1TransitionId(ctx.deployment.b03, p.core.ephemeralPublic);
    const record = psr1V1PublicationRecordAddress(ctx.programId, tid).address;
    const recRead = await snap(ctx, record, sF);
    if (recRead.snapshot !== null && !isPrefundOnly(recRead.snapshot))
      refuse("REPLAY_PRECONDITION", "the probe's TID record is not absent");
    const accounts: Psr1V1TransitionAccounts = {
      payer,
      destinationShardId: BigInt(note.shardId),
      sourceShardIds: p.assembled.sourceShardIds.slice(),
      depositor: null,
      recipient: settleTo,
    };
    assertArtifact(p.core, o.r1cs);
    const b = await assertBind(ctx, p.core, accounts, [note.rootIndex], 0n, S);
    const msg = new TransactionMessage({
      payerKey: payer,
      recentBlockhash: PublicKey.default.toBase58(), // replaced by the simulator
      instructions: [
        psr1V1ComputeUnitLimitInstruction(),
        buildPsr1V1TransitionInstruction(ctx.deployment, b.args, accounts),
      ],
    }).compileToV0Message([alt]);
    const unsigned = new VersionedTransaction(msg); // never signed
    if (unsigned.signatures.some((s) => s.some((x) => x !== 0)))
      refuse("STATE_INTEGRITY", "the probe must carry no signature");
    const r = await ctx.connection.simulateTransaction(unsigned, {
      sigVerify: false,
      replaceRecentBlockhash: true,
      commitment: "processed",
    });
    const errJson = JSON.stringify(r.value.err);
    const logs = (r.value.logs ?? []).slice();
    const cls = psr1B15ClassifyReplaySimulation(errJson, logs);
    const out = {
      command: "recipient-replay-check",
      s2: { attempt: s2.id, signature: t.signature, slot: t.slot },
      marker: {
        address: s2.effectAddress,
        class: "VALID",
        contextSlot: markerRead.contextSlot,
      },
      probe: {
        coreDigest: p.core.coreDigestSha256,
        tid: tid.toString(),
        recordAddress: record.toBase58(),
        recordContextSlot: recRead.contextSlot,
        bind: b.context,
        unsignedMessageB64: b64(msg.serialize()),
        unsignedMessageSha256: sha256Hex(msg.serialize()),
        signed: false,
        proofSeconds: p.seconds,
      },
      simulation: {
        contextSlot: r.context.slot,
        errJson,
        unitsConsumed: r.value.unitsConsumed ?? null,
        logs,
      },
      classification: cls,
      verdict:
        cls === "REFUSED_NULLIFIER_CONSUMED"
          ? "SAME_NULLIFIER_REFUSED"
          : "FAILED",
    };
    writeEvidence(ctx, "REPLAY_CHECK", out);
    if (cls !== "REFUSED_NULLIFIER_CONSUMED")
      refuse("REPLAY_NOT_REFUSED_AS_EXPECTED", `${cls}: ${errJson}`);
    return out;
  } finally {
    store.release();
  }
}

// ── CLI ──────────────────────────────────────────────────────────────────────

function argOf(argv: string[], name: string, required = true): string | null {
  const i = argv.indexOf(`--${name}`);
  if (i < 0 || i + 1 >= argv.length) {
    if (required) refuse("USAGE", `--${name} is required`);
    return null;
  }
  return argv[i + 1];
}
const req = (argv: string[], name: string): string =>
  argOf(argv, name) as string;
const flag = (argv: string[], name: string): boolean =>
  argv.includes(`--${name}`);
const decimal = (s: string, what: string): bigint => {
  if (!/^(0|[1-9][0-9]*)$/.test(s))
    refuse("USAGE", `${what} must be a canonical decimal`);
  return BigInt(s);
};

export async function psr1B15Main(
  argv: string[]
): Promise<{ out: unknown; exitCode: number }> {
  const cmd = argv[0];
  await initPsr1HFold();
  await initPsr1Delivery();
  if (cmd === "recipient-keygen")
    return { out: await recipientKeygen(req(argv, "keys")), exitCode: 0 };
  let label = cmd;
  if (cmd === "verify") {
    const phase = req(argv, "phase");
    if (!(PSR1_B15_PHASES as readonly string[]).includes(phase))
      refuse("USAGE", `--phase is one of ${PSR1_B15_PHASES.join(", ")}`);
    label = `verify-${argOf(argv, "label", false) ?? phase}`;
  }
  if (cmd === "recipient-recover") label = `recover-${req(argv, "label")}`;
  const ctx = await openCtx(
    req(argv, "record"),
    argOf(argv, "evidence", false),
    flag(argv, "local-rehearsal"),
    label
  );
  const done = async (p: Promise<unknown>) => ({ out: await p, exitCode: 0 });
  switch (cmd) {
    case "verify": {
      const phase = req(argv, "phase") as Psr1B15Phase;
      const alt = argOf(argv, "alt", false);
      const budgetPath = argOf(argv, "budget", false);
      const el = argOf(argv, "expect-liability", false);
      if (
        (phase === "pre-deploy" || phase === "post-provision") &&
        budgetPath === null
      )
        refuse("USAGE", `--budget is required for ${phase}`);
      if (
        (phase === "post-provision" || phase === "post-transfer") &&
        alt === null
      )
        refuse("USAGE", `--alt is required for ${phase}`);
      if (phase === "post-transfer" && el === null)
        refuse("USAGE", "--expect-liability is required for post-transfer");
      const v = await psr1B15Verify(ctx, {
        phase,
        alt,
        budget:
          budgetPath === null
            ? null
            : psr1B15ParseBudget(fs.readFileSync(budgetPath, "utf8")),
        expectLiability: el === null ? null : decimal(el, "--expect-liability"),
      });
      const exitCode = psr1B15VerdictExitCode(v.verdict);
      const out = {
        command: "verify",
        recordSha256: ctx.recordSha256,
        genesis: ctx.genesisHash,
        ...v,
        exitCode,
      };
      writeEvidence(ctx, `VERIFY_${label.slice("verify-".length)}`, out);
      return { out, exitCode };
    }
    case "operator-init-config":
      return done(
        psr1B15OperatorInitConfig(
          ctx,
          req(argv, "keys"),
          req(argv, "state"),
          flag(argv, "new-attempt")
        )
      );
    case "operator-provision":
      return done(
        psr1B15OperatorProvision(
          ctx,
          req(argv, "keys"),
          req(argv, "state"),
          flag(argv, "new-attempt")
        )
      );
    case "sender-deposit":
      return done(
        psr1B15SenderDeposit(ctx, {
          keys: req(argv, "keys"),
          state: req(argv, "state"),
          alt: req(argv, "alt"),
          recipientOwn: decimal(req(argv, "recipient-own"), "--recipient-own"),
          lamports: decimal(req(argv, "lamports"), "--lamports"),
          window: decimal(req(argv, "window"), "--window"),
          r1cs: req(argv, "r1cs"),
          newAttempt: flag(argv, "new-attempt"),
        })
      );
    case "recipient-recover":
      return done(
        recipientRecover(ctx, {
          keys: req(argv, "keys"),
          state: req(argv, "state"),
          label: req(argv, "label"),
          expect: psr1B15ParseExpectation(req(argv, "expect")),
        })
      );
    case "recipient-spend":
      return done(
        psr1B15RecipientSpend(ctx, {
          keys: req(argv, "keys"),
          state: req(argv, "state"),
          alt: req(argv, "alt"),
          recovery: req(argv, "recovery"),
          settle: decimal(req(argv, "settle-lamports"), "--settle-lamports"),
          change: decimal(req(argv, "change-lamports"), "--change-lamports"),
          window: decimal(req(argv, "window"), "--window"),
          r1cs: req(argv, "r1cs"),
          newAttempt: flag(argv, "new-attempt"),
        })
      );
    case "recipient-replay-check":
      return done(
        psr1B15RecipientReplayCheck(ctx, {
          keys: req(argv, "keys"),
          state: req(argv, "state"),
          alt: req(argv, "alt"),
          recovery: req(argv, "recovery"),
          window: decimal(req(argv, "window"), "--window"),
          r1cs: req(argv, "r1cs"),
        })
      );
    default:
      refuse("USAGE", `unknown command ${cmd}`);
  }
}

if (require.main === module) {
  const cmd = process.argv[2];
  psr1B15Main(process.argv.slice(2)).then(
    ({ out, exitCode }) => {
      process.stdout.write(jsonOf(out));
      process.exit(exitCode);
    },
    (e: unknown) => {
      const cause =
        e instanceof Psr1B15Refusal
          ? e.cause
          : (e as { cause?: unknown })?.cause ?? "FAILURE";
      process.stderr.write(
        `REFUSED ${String(cause)}: ${(e as Error)?.message ?? String(e)}\n`
      );
      // verify: 0/1/2 are verdicts (V2 §13.1); a refused input or read is 3.
      process.exit(cmd === "verify" ? 3 : e instanceof Psr1B15Refusal ? 2 : 1);
    }
  );
}
