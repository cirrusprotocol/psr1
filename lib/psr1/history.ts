// PSR-1 Lite V1 — B13 deterministic history replay, root selection and membership.
//
// A client rebuilds a shard's insertion history from SUCCESSFUL `psr1_transition`
// invocations it observed — top-level and inner (CPI) alike — and authenticates the
// rebuilt sequence against an observed frontier account (B13 contract §10.6–§10.7):
//
//   ordering   transactions in strictly increasing (slot, blockIndex); never sorted here
//   success    a failed transaction contributes nothing, whatever its logs say; events are
//              never consumed (B12 §22.1)
//   decoding   Anchor's dispatch form (trailing bytes ignored); a relevant invocation in a
//              successful transaction must be well formed, else the observation is corrupt
//   batches    one batch per invocation that writes the shard; a non-empty batch pushes
//              EXACTLY ONE root, the post-batch root; an empty batch pushes none
//   frontier   insertion count == next_append_index, and the last min(32, B) batch roots
//              equal the ring entries newest-first, with ring.next == B mod 32
//
// COMPLETENESS IS AN ASSUMPTION, NOT A DEDUCTION FROM ABSENCE: the caller supplies every
// successful transaction that wrote the shard up to the frontier's context slot. A
// violation is detected whenever it changes the count or any retained root; acquisition
// and archival completeness belong to B14 and B15.
//
// `root_index` IS A SELECTOR. The selected ring VALUE is what a spend proves membership
// against; the tree that proves it is rebuilt over exactly the leaves up to the batch that
// produced that value, with the production tree.
//
// Every observation is admitted through its own keys and copied without invoking a getter
// or an iterator; a malformed observation is OBSERVATION_SCHEMA.

import { PublicKey } from "@solana/web3.js";

import {
  PSR1_V1_IX_TRANSITION,
  Psr1InstructionRefusal,
  Psr1V1TransitionArgs,
  decodePsr1V1TransitionData,
} from "./instruction";
import {
  Psr1AccountDecodeRefusal,
  Psr1AccountSnapshot,
  Psr1V1DecodedFrontier,
  decodePsr1V1ShardFrontier,
} from "./accounts";
import { psr1V1ShardFrontierAddress } from "./deployment";
import { Psr1V1CommitmentTree, verifyMembership } from "./tree";
import { isCanonicalFr } from "./fr";

const KEY_BYTES = 32;
const SIGNATURE_BYTES = 64;
const U64_LIMIT = 1n << 64n;
const N_IN_MAX = 2;
const N_OUT_MAX = 2;
const RING_LEN = 32;
const TRANSITION_ACCOUNTS = 12;
const DESTINATION_ACCOUNT = 2;

// Shape bounds: admission never walks an unbounded structure.
const MAX_KEYS = 256;
const MAX_INSTRUCTIONS = 256;
const MAX_TRANSACTIONS = 1 << 20;

const TYPED_ARRAY_LENGTH = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  "length"
)?.get;

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1HistoryRefusalCause =
  | "OBSERVATION_SCHEMA"
  | "ORDER_AMBIGUOUS"
  | "ORDER_NOT_LEDGER_ORDER"
  | "DUPLICATE_TRANSACTION"
  | "MALFORMED_TRANSITION_DATA"
  | "FRONTIER_SNAPSHOT_INVALID"
  | "INSERTION_COUNT_MISMATCH"
  | "RING_MISMATCH"
  | "ROOT_INDEX_OUT_OF_RANGE"
  | "ROOT_NOT_RETAINED"
  | "LEAF_NOT_IN_PREFIX";

export class Psr1HistoryRefusal extends Error {
  readonly cause: Psr1HistoryRefusalCause;

  constructor(cause: Psr1HistoryRefusalCause, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1HistoryRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1HistoryRefusal.prototype);
  }
}

function refuse(cause: Psr1HistoryRefusalCause, detail: string): never {
  throw new Psr1HistoryRefusal(cause, detail);
}

// ── Observation records (CLOSED) ──────────────────────────────────────────────

export interface Psr1ObservedInstruction {
  readonly programIdIndex: number;
  readonly accounts: readonly number[];
  readonly data: Uint8Array;
}

export interface Psr1ObservedTransaction {
  // 64 bytes, the first signature: the transaction identity.
  readonly signature: Uint8Array;
  // Ledger order key 1.
  readonly slot: bigint;
  // Position within the slot: ledger order key 2.
  readonly blockIndex: number;
  // Execution status.
  readonly succeeded: boolean;
  // Resolved keys in message order: static, loaded writable, loaded readonly.
  readonly accountKeys: readonly Uint8Array[];
  // Top level, in order.
  readonly instructions: readonly Psr1ObservedInstruction[];
  readonly innerInstructions: readonly {
    readonly topLevelIndex: number;
    readonly instructions: readonly Psr1ObservedInstruction[];
  }[];
}

export interface Psr1V1TransitionInvocation {
  readonly signature: Uint8Array;
  readonly slot: bigint;
  readonly blockIndex: number;
  readonly topLevelIndex: number;
  // null for a top-level invocation, else its position among the inner list.
  readonly innerIndex: number | null;
  // The 12 resolved account keys.
  readonly accounts: readonly Uint8Array[];
  readonly args: Psr1V1TransitionArgs;
}

export interface Psr1V1ShardReplayInput {
  readonly programId: Uint8Array;
  readonly shardId: bigint;
  readonly transactions: readonly Psr1ObservedTransaction[];
  readonly frontier: Psr1AccountSnapshot & { readonly contextSlot: bigint };
}

export interface Psr1V1ShardReplay {
  readonly programId: Uint8Array;
  readonly shardId: bigint;
  readonly contextSlot: bigint;
  // Every insertion in leaf order; leafIndex is the running count from 0.
  readonly insertions: readonly {
    readonly leafIndex: number;
    readonly signature: Uint8Array;
    readonly slot: bigint;
    readonly blockIndex: number;
    readonly topLevelIndex: number;
    readonly innerIndex: number | null;
    readonly outputPosition: number;
    readonly commitment: bigint;
    readonly ephemeralPublic: bigint;
  }[];
  // One per invocation writing the shard; postRoot is null when it is empty.
  readonly batches: readonly {
    readonly signature: Uint8Array;
    readonly topLevelIndex: number;
    readonly innerIndex: number | null;
    readonly firstLeafIndex: number;
    readonly insertedCount: number;
    readonly postRoot: bigint | null;
  }[];
  // The decoded frontier the replay was authenticated against.
  readonly frontier: Psr1V1DecodedFrontier;
}

export interface Psr1V1MembershipPath {
  readonly leafIndex: number;
  // 18 siblings, leaf to root.
  readonly siblings: readonly bigint[];
  readonly root: bigint;
  readonly rootIndex: number;
}

// ── Admission ─────────────────────────────────────────────────────────────────

function admitClosed(
  value: unknown,
  keys: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("OBSERVATION_SCHEMA", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse("OBSERVATION_SCHEMA", `${what} must be a plain object`);
  const snapshot: Record<string, unknown> = Object.create(null);
  for (const key of Reflect.ownKeys(value as object)) {
    if (typeof key === "symbol" || !keys.includes(key))
      refuse("OBSERVATION_SCHEMA", `${what} carries an undeclared key`);
    const d = Object.getOwnPropertyDescriptor(value as object, key);
    if (d === undefined || !("value" in d))
      refuse("OBSERVATION_SCHEMA", `${what}.${key} must be a data property`);
    snapshot[key] = d.value;
  }
  for (const key of keys)
    if (!Object.prototype.hasOwnProperty.call(snapshot, key))
      refuse("OBSERVATION_SCHEMA", `${what}.${key} is required`);
  return snapshot;
}

function admitArray(v: unknown, max: number, what: string): unknown[] {
  if (!Array.isArray(v) || Object.getPrototypeOf(v) !== Array.prototype)
    refuse("OBSERVATION_SCHEMA", `${what} must be a plain array`);
  const width = v.length;
  if (width > max)
    refuse("OBSERVATION_SCHEMA", `${what} carries more than ${max} entries`);
  const out: unknown[] = new Array(width);
  const seen: boolean[] = new Array(width).fill(false);
  for (const key of Reflect.ownKeys(v)) {
    if (key === "length") continue;
    const index = typeof key === "string" ? Number(key) : NaN;
    if (
      typeof key !== "string" ||
      !Number.isInteger(index) ||
      index < 0 ||
      index >= width ||
      key !== String(index)
    )
      refuse("OBSERVATION_SCHEMA", `${what} carries a non-element key`);
    const d = Object.getOwnPropertyDescriptor(v, key);
    if (d === undefined || !("value" in d))
      refuse("OBSERVATION_SCHEMA", `${what}[${index}] must be a data property`);
    out[index] = d.value;
    seen[index] = true;
  }
  for (let i = 0; i < width; i += 1)
    if (!seen[i]) refuse("OBSERVATION_SCHEMA", `${what} has a hole`);
  return out;
}

function admitBytes(
  v: unknown,
  width: number | null,
  what: string
): Uint8Array {
  if (!(v instanceof Uint8Array) || TYPED_ARRAY_LENGTH === undefined)
    refuse("OBSERVATION_SCHEMA", `${what} is not a byte string`);
  let length: number;
  try {
    length = TYPED_ARRAY_LENGTH.call(v) as number;
  } catch {
    refuse("OBSERVATION_SCHEMA", `${what} is not a byte string`);
  }
  for (const key of Reflect.ownKeys(v)) {
    const index = typeof key === "string" ? Number(key) : NaN;
    if (
      typeof key !== "string" ||
      !Number.isInteger(index) ||
      index < 0 ||
      index >= length ||
      key !== String(index)
    )
      refuse("OBSERVATION_SCHEMA", `${what} carries a non-element key`);
  }
  if (width !== null && length !== width)
    refuse("OBSERVATION_SCHEMA", `${what} is not exactly ${width} bytes`);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) out[i] = v[i];
  return out;
}

function admitIndex(v: unknown, what: string): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0)
    refuse("OBSERVATION_SCHEMA", `${what} is not an index`);
  return v;
}

function admitU64(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v >= U64_LIMIT)
    refuse("OBSERVATION_SCHEMA", `${what} is not a u64`);
  return v;
}

function admitInstruction(v: unknown, what: string): Psr1ObservedInstruction {
  const ix = admitClosed(v, ["programIdIndex", "accounts", "data"], what);
  return Object.freeze({
    programIdIndex: admitIndex(ix.programIdIndex, `${what}.programIdIndex`),
    accounts: Object.freeze(
      admitArray(ix.accounts, MAX_KEYS, `${what}.accounts`).map((a, i) =>
        admitIndex(a, `${what}.accounts[${i}]`)
      )
    ),
    data: admitBytes(ix.data, null, `${what}.data`),
  });
}

const TRANSACTION_KEYS: readonly string[] = Object.freeze([
  "signature",
  "slot",
  "blockIndex",
  "succeeded",
  "accountKeys",
  "instructions",
  "innerInstructions",
]);

function admitTransaction(v: unknown, at: number): Psr1ObservedTransaction {
  const what = `transactions[${at}]`;
  const tx = admitClosed(v, TRANSACTION_KEYS, what);
  if (typeof tx.succeeded !== "boolean")
    refuse("OBSERVATION_SCHEMA", `${what}.succeeded must be a boolean`);
  const accountKeys = admitArray(
    tx.accountKeys,
    MAX_KEYS,
    `${what}.accountKeys`
  ).map((k, i) => admitBytes(k, KEY_BYTES, `${what}.accountKeys[${i}]`));
  const instructions = admitArray(
    tx.instructions,
    MAX_INSTRUCTIONS,
    `${what}.instructions`
  ).map((ix, i) => admitInstruction(ix, `${what}.instructions[${i}]`));
  const inner = admitArray(
    tx.innerInstructions,
    MAX_INSTRUCTIONS,
    `${what}.innerInstructions`
  ).map((entry, j) => {
    const e = admitClosed(
      entry,
      ["topLevelIndex", "instructions"],
      `${what}.innerInstructions[${j}]`
    );
    return Object.freeze({
      topLevelIndex: admitIndex(
        e.topLevelIndex,
        `${what}.innerInstructions[${j}].topLevelIndex`
      ),
      instructions: Object.freeze(
        admitArray(
          e.instructions,
          MAX_INSTRUCTIONS,
          `${what}.innerInstructions[${j}].instructions`
        ).map((ix, k) =>
          admitInstruction(ix, `${what}.innerInstructions[${j}][${k}]`)
        )
      ),
    });
  });
  // Every index must resolve, and each top-level instruction has at most one
  // inner list.
  const seenTop = new Set<number>();
  for (const e of inner) {
    if (e.topLevelIndex >= instructions.length || seenTop.has(e.topLevelIndex))
      refuse(
        "OBSERVATION_SCHEMA",
        `${what} has an inner list for no or a repeated top-level index`
      );
    seenTop.add(e.topLevelIndex);
  }
  const all = [...instructions, ...inner.flatMap((e) => e.instructions)];
  for (const ix of all)
    if (
      ix.programIdIndex >= accountKeys.length ||
      ix.accounts.some((a) => a >= accountKeys.length)
    )
      refuse(
        "OBSERVATION_SCHEMA",
        `${what} has an account index outside its keys`
      );
  return Object.freeze({
    signature: admitBytes(tx.signature, SIGNATURE_BYTES, `${what}.signature`),
    slot: admitU64(tx.slot, `${what}.slot`),
    blockIndex: admitIndex(tx.blockIndex, `${what}.blockIndex`),
    succeeded: tx.succeeded,
    accountKeys: Object.freeze(accountKeys),
    instructions: Object.freeze(instructions),
    innerInstructions: Object.freeze(inner),
  });
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.from(a).equals(Buffer.from(b));
}

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

// ── Invocations ───────────────────────────────────────────────────────────────

/**
 * A relevant invocation in a SUCCESSFUL transaction must be one the program could have
 * accepted: it decodes, carries at most N_IN inputs and N_OUT outputs, 12 accounts,
 * canonical field elements and root indices below 32. Anything else means the observation
 * is corrupt — the program would have refused it.
 */
function decodeRelevant(
  ix: Psr1ObservedInstruction,
  keys: readonly Uint8Array[]
): { readonly accounts: Uint8Array[]; readonly args: Psr1V1TransitionArgs } {
  let args: Psr1V1TransitionArgs;
  try {
    args = decodePsr1V1TransitionData(ix.data).args;
  } catch (e: unknown) {
    if (e instanceof Psr1InstructionRefusal)
      refuse(
        "MALFORMED_TRANSITION_DATA",
        "a successful invocation does not decode"
      );
    throw e;
  }
  const canonical =
    isCanonicalFr(args.ephemeralPublic) &&
    args.inputs.every(
      (i) => isCanonicalFr(i.nullifier) && i.rootIndex < RING_LEN
    ) &&
    args.outputs.every(
      (o) => isCanonicalFr(o.commitment) && o.payload.every(isCanonicalFr)
    );
  if (
    args.inputs.length > N_IN_MAX ||
    args.outputs.length > N_OUT_MAX ||
    ix.accounts.length !== TRANSITION_ACCOUNTS ||
    !canonical
  )
    refuse(
      "MALFORMED_TRANSITION_DATA",
      "a successful invocation carries data the program would refuse"
    );
  return {
    accounts: ix.accounts.map((a) => Uint8Array.from(keys[a])),
    args,
  };
}

function admitProgramId(v: unknown): Uint8Array {
  return admitBytes(v, KEY_BYTES, "programId");
}

/**
 * Every successful `psr1_transition` invocation, in ledger order: per transaction, per
 * top-level index ascending, the top-level instruction and then its inner instructions in
 * recorded order. Ordering is checked, never repaired: a repeated signature is
 * DUPLICATE_TRANSACTION, equal (slot, blockIndex) keys are ORDER_AMBIGUOUS and a
 * decreasing key is ORDER_NOT_LEDGER_ORDER.
 */
export function psr1V1TransitionInvocations(
  programId: Uint8Array,
  transactions: readonly Psr1ObservedTransaction[]
): readonly Psr1V1TransitionInvocation[] {
  const program = admitProgramId(programId);
  const txs = admitArray(transactions, MAX_TRANSACTIONS, "transactions").map(
    admitTransaction
  );

  const signatures = new Set<string>();
  for (const tx of txs) {
    const id = hex(tx.signature);
    if (signatures.has(id))
      refuse("DUPLICATE_TRANSACTION", "a transaction is supplied twice");
    signatures.add(id);
  }
  for (let i = 1; i < txs.length; i += 1) {
    const a = txs[i - 1];
    const b = txs[i];
    if (a.slot === b.slot && a.blockIndex === b.blockIndex)
      refuse("ORDER_AMBIGUOUS", "two transactions share one ledger position");
    if (b.slot < a.slot || (b.slot === a.slot && b.blockIndex < a.blockIndex))
      refuse(
        "ORDER_NOT_LEDGER_ORDER",
        "the transactions are not in ledger order"
      );
  }

  const relevant = (
    tx: Psr1ObservedTransaction,
    ix: Psr1ObservedInstruction
  ): boolean =>
    sameBytes(tx.accountKeys[ix.programIdIndex], program) &&
    ix.data.length >= 8 &&
    hex(ix.data.subarray(0, 8)) === PSR1_V1_IX_TRANSITION;

  const out: Psr1V1TransitionInvocation[] = [];
  for (const tx of txs) {
    if (!tx.succeeded) continue;
    tx.instructions.forEach((ix, top) => {
      const sequence: [Psr1ObservedInstruction, number | null][] = [[ix, null]];
      const inner = tx.innerInstructions.find((e) => e.topLevelIndex === top);
      if (inner !== undefined)
        inner.instructions.forEach((x, k) => sequence.push([x, k]));
      for (const [candidate, innerIndex] of sequence) {
        if (!relevant(tx, candidate)) continue;
        const { accounts, args } = decodeRelevant(candidate, tx.accountKeys);
        out.push(
          Object.freeze({
            signature: Uint8Array.from(tx.signature),
            slot: tx.slot,
            blockIndex: tx.blockIndex,
            topLevelIndex: top,
            innerIndex,
            accounts: Object.freeze(accounts),
            args,
          })
        );
      }
    });
  }
  return Object.freeze(out);
}

// ── Replay ────────────────────────────────────────────────────────────────────

const FRONTIER_KEYS: readonly string[] = Object.freeze([
  "address",
  "owner",
  "lamports",
  "executable",
  "data",
  "contextSlot",
]);

/** Replay one shard and authenticate the result against the observed frontier. */
export function psr1V1ReplayShard(
  input: Psr1V1ShardReplayInput
): Psr1V1ShardReplay {
  const raw = admitClosed(
    input,
    ["programId", "shardId", "transactions", "frontier"],
    "replay input"
  );
  const program = admitProgramId(raw.programId);
  const shardId = admitU64(raw.shardId, "shardId");
  if (shardId === 0n) refuse("OBSERVATION_SCHEMA", "shard 0 has no frontier");
  const f = admitClosed(raw.frontier, FRONTIER_KEYS, "frontier");
  const contextSlot = admitU64(f.contextSlot, "frontier.contextSlot");
  if (typeof f.executable !== "boolean")
    refuse("OBSERVATION_SCHEMA", "frontier.executable must be a boolean");
  const snapshot: Psr1AccountSnapshot = Object.freeze({
    address: admitBytes(f.address, KEY_BYTES, "frontier.address"),
    owner: admitBytes(f.owner, KEY_BYTES, "frontier.owner"),
    lamports: admitU64(f.lamports, "frontier.lamports"),
    executable: f.executable,
    data: admitBytes(f.data, null, "frontier.data"),
  });

  const programId = new PublicKey(program);
  const shardAddress = psr1V1ShardFrontierAddress(programId, shardId).address;
  const invocations = psr1V1TransitionInvocations(
    program,
    raw.transactions as readonly Psr1ObservedTransaction[]
  );

  // The frontier: program-owned, a frontier, at this shard's PDA, storing this shard.
  let frontier: Psr1V1DecodedFrontier;
  try {
    frontier = decodePsr1V1ShardFrontier(programId, snapshot);
  } catch (e: unknown) {
    if (e instanceof Psr1AccountDecodeRefusal)
      refuse("FRONTIER_SNAPSHOT_INVALID", "the frontier does not decode");
    throw e;
  }
  if (
    !sameBytes(snapshot.address, shardAddress.toBytes()) ||
    frontier.shardId !== shardId
  )
    refuse(
      "FRONTIER_SNAPSHOT_INVALID",
      "the frontier is not this shard's account"
    );

  // Insertions and batches, in ledger order, over the production tree.
  const tree = new Psr1V1CommitmentTree();
  const insertions: Psr1V1ShardReplay["insertions"][number][] = [];
  const batches: Psr1V1ShardReplay["batches"][number][] = [];
  for (const inv of invocations) {
    if (!sameBytes(inv.accounts[DESTINATION_ACCOUNT], shardAddress.toBytes()))
      continue;
    const firstLeafIndex = tree.nextAppendIndex;
    inv.args.outputs.forEach((o, position) => {
      const leafIndex = tree.append(o.commitment);
      insertions.push(
        Object.freeze({
          leafIndex,
          signature: inv.signature,
          slot: inv.slot,
          blockIndex: inv.blockIndex,
          topLevelIndex: inv.topLevelIndex,
          innerIndex: inv.innerIndex,
          outputPosition: position,
          commitment: o.commitment,
          ephemeralPublic: inv.args.ephemeralPublic,
        })
      );
    });
    batches.push(
      Object.freeze({
        signature: inv.signature,
        topLevelIndex: inv.topLevelIndex,
        innerIndex: inv.innerIndex,
        firstLeafIndex,
        insertedCount: inv.args.outputs.length,
        postRoot: inv.args.outputs.length > 0 ? tree.root() : null,
      })
    );
  }

  // The cross-check: count, then the ring, newest first.
  if (insertions.length !== frontier.nextAppendIndex)
    refuse(
      "INSERTION_COUNT_MISMATCH",
      "the replayed insertion count differs from next_append_index"
    );
  const roots = batches
    .map((b) => b.postRoot)
    .filter((r): r is bigint => r !== null);
  const pushes = roots.length;
  if (frontier.ringNext !== pushes % RING_LEN)
    refuse("RING_MISMATCH", "the ring cursor differs from the replayed pushes");
  for (let k = 0; k < RING_LEN; k += 1) {
    const at = (((frontier.ringNext - 1 - k) % RING_LEN) + RING_LEN) % RING_LEN;
    const expected = k < pushes ? roots[pushes - 1 - k] : 0n;
    if (frontier.ringEntries[at] !== expected)
      refuse(
        "RING_MISMATCH",
        "a retained root differs from the replayed roots"
      );
  }

  return Object.freeze({
    programId: program,
    shardId,
    contextSlot,
    insertions: Object.freeze(insertions),
    batches: Object.freeze(batches),
    frontier,
  });
}

// ── Root selection and membership ─────────────────────────────────────────────

function admitReplay(replay: Psr1V1ShardReplay): Psr1V1ShardReplay {
  if (
    replay === null ||
    typeof replay !== "object" ||
    !Array.isArray(replay.batches) ||
    !Array.isArray(replay.insertions)
  )
    refuse("OBSERVATION_SCHEMA", "replay must be a shard replay");
  return replay;
}

// The frontier a selection reads must be the replay's authenticated one.
function admitSameFrontier(
  replay: Psr1V1ShardReplay,
  frontier: Psr1V1DecodedFrontier
): void {
  const r = replay.frontier;
  if (
    frontier === null ||
    typeof frontier !== "object" ||
    frontier.shardId !== r.shardId ||
    frontier.nextAppendIndex !== r.nextAppendIndex ||
    frontier.ringNext !== r.ringNext ||
    !Array.isArray(frontier.ringEntries) ||
    frontier.ringEntries.length !== RING_LEN ||
    frontier.ringEntries.some((e, k) => e !== r.ringEntries[k])
  )
    refuse(
      "FRONTIER_SNAPSHOT_INVALID",
      "the frontier is not the one this replay was authenticated against"
    );
}

/**
 * The root a `root_index` selects. Refused when the index is not a ring position
 * (ROOT_INDEX_OUT_OF_RANGE) or the entry is empty or matches no replayed batch root
 * (ROOT_NOT_RETAINED).
 */
export function psr1V1SelectRetainedRoot(
  replay: Psr1V1ShardReplay,
  frontier: Psr1V1DecodedFrontier,
  rootIndex: number
): bigint {
  const r = admitReplay(replay);
  admitSameFrontier(r, frontier);
  if (
    typeof rootIndex !== "number" ||
    !Number.isInteger(rootIndex) ||
    rootIndex < 0 ||
    rootIndex >= RING_LEN
  )
    refuse("ROOT_INDEX_OUT_OF_RANGE", "a root index selects one of 32 entries");
  const root = frontier.ringEntries[rootIndex];
  if (root === 0n || !r.batches.some((b) => b.postRoot === root))
    refuse("ROOT_NOT_RETAINED", "the selected entry is not a retained root");
  return root;
}

/**
 * A membership path for `leafIndex` against the root `rootIndex` selects: the tree is
 * rebuilt over exactly the leaves up to the batch whose post-batch root is that value,
 * and the path is verified against it.
 */
export function psr1V1MembershipPath(
  replay: Psr1V1ShardReplay,
  frontier: Psr1V1DecodedFrontier,
  leafIndex: number,
  rootIndex: number
): Psr1V1MembershipPath {
  const root = psr1V1SelectRetainedRoot(replay, frontier, rootIndex);
  let batch = -1;
  for (let b = 0; b < replay.batches.length; b += 1)
    if (replay.batches[b].postRoot === root) batch = b;
  const selected = replay.batches[batch];
  const prefix = selected.firstLeafIndex + selected.insertedCount;
  if (
    typeof leafIndex !== "number" ||
    !Number.isInteger(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= prefix
  )
    refuse(
      "LEAF_NOT_IN_PREFIX",
      "the leaf is not inside the selected root's prefix"
    );
  const tree = new Psr1V1CommitmentTree();
  for (let i = 0; i < prefix; i += 1)
    tree.append(replay.insertions[i].commitment);
  const witness = tree.membershipWitness(leafIndex);
  if (
    !verifyMembership(
      replay.insertions[leafIndex].commitment,
      leafIndex,
      witness.siblings,
      root
    )
  )
    refuse("RING_MISMATCH", "the rebuilt prefix does not reach the root");
  return Object.freeze({
    leafIndex,
    siblings: Object.freeze(witness.siblings.slice()),
    root,
    rootIndex,
  });
}
