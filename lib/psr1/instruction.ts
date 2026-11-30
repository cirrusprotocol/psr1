// PSR-1 Lite V1 — B13 instruction construction for `psr1_transition` and provisioning.
//
// The client half of the program's argument surface (B12 contract §5.2, §14.1–§14.5):
// the Borsh argument codec, the mapping from a sealed B10 core to the transported
// arguments, the twelve account metas in IDL order, the three provisioning instructions,
// and the compute-unit-limit instruction. INSTRUCTION CONSTRUCTION ONLY: compiling a
// message, signing and submitting it belong to the caller (B14 in production).
//
// LAYOUT (B12 §14.1), little-endian integers, big-endian 32-byte field elements:
//
//   disc 8 ‖ proof_a 32 ‖ proof_b 64 ‖ proof_c 32 ‖ E 32 ‖ w_lo u64 ‖ w_hi u64 ‖
//   admit u64 ‖ settle u64 ‖ u32 n_in ‖ n_in × (root_index u8 ‖ NF 32) ‖
//   u32 n_out ‖ n_out × (commitment 32 ‖ 6 × 32)          D = 208 + 33·n_in + 224·n_out
//
// THE ENCODER ADMITS, THE DECODER DOES NOT. The encoder refuses every out-of-range or
// non-canonical argument. The decoder follows Anchor 1.0.1's dispatch — `deserialize`, not
// `try_from_slice` — so it reads any Borsh-valid prefix, IGNORES trailing bytes and
// applies NO semantic range check (counts, canonicality): the program applies those in
// P1/P2, and `history.ts` applies them to an observed instruction. A 32-byte field at or
// above r is therefore carried as its unreduced integer, never refused here.

import {
  PublicKey,
  TransactionInstruction,
  ComputeBudgetProgram,
} from "@solana/web3.js";
import type { AccountMeta } from "@solana/web3.js";

import {
  Psr1V1Deployment,
  psr1V1NullifierMarkerAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
} from "./deployment";
import { psr1V1CompressProof } from "./proof_compression";
import { isCanonicalFr, frFromBytes32BE, frToBytes32BE } from "./fr";
import { psr1V1BindInputFromPhysicalLeaves } from "./submission_core";
import type { Psr1SubmissionCore } from "./submission_core";

// ── Constants ─────────────────────────────────────────────────────────────────

/** Anchor discriminators, `SHA-256("global:<name>")[0..8]`, as pinned by the IDL. */
export const PSR1_V1_IX_TRANSITION = "a9844cb2ed128b0a";
export const PSR1_V1_IX_INIT_SHARD = "0573942ddc0c3317";
export const PSR1_V1_IX_INIT_DOMAIN = "1d1fb7c5f9e45a97";
export const PSR1_V1_IX_SET_DOMAIN_ACTIVE = "03b6aa66d5a5e28b";

/** The compute-unit limit a client requests for every PSR transition (B12 §22.2). */
export const PSR1_V1_CLIENT_COMPUTE_UNIT_LIMIT = 1_400_000;

const U64_LIMIT = 1n << 64n;
const N_IN_MAX = 2;
const N_OUT_MAX = 2;
const PAYLOAD_COMPONENTS = 6;
const INPUT_BYTES = 1 + 32;
const OUTPUT_BYTES = 32 + 32 * PAYLOAD_COMPONENTS;

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1InstructionRefusalCause =
  | "DISCRIMINATOR_MISMATCH"
  | "DATA_TOO_SHORT"
  | "FIELD_RANGE"
  | "NON_CANONICAL_FR"
  | "SHAPE_OUT_OF_RANGE"
  | "CORE_AMOUNT_MISMATCH"
  | "ROOT_INDEX_COUNT"
  | "ACCOUNT_PRESENCE";

export class Psr1InstructionRefusal extends Error {
  readonly cause: Psr1InstructionRefusalCause;

  constructor(cause: Psr1InstructionRefusalCause, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1InstructionRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1InstructionRefusal.prototype);
  }
}

function refuse(cause: Psr1InstructionRefusalCause, detail: string): never {
  throw new Psr1InstructionRefusal(cause, detail);
}

// ── Arguments ─────────────────────────────────────────────────────────────────

export interface Psr1V1TransitionArgs {
  readonly proofA: Buffer;
  readonly proofB: Buffer;
  readonly proofC: Buffer;
  readonly ephemeralPublic: bigint;
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly admitLamports: bigint;
  readonly settleLamports: bigint;
  readonly inputs: readonly {
    readonly rootIndex: number;
    readonly nullifier: bigint;
  }[];
  /** `payload`: the six components in selector order 0,1,2,3,4,6. */
  readonly outputs: readonly {
    readonly commitment: bigint;
    readonly payload: readonly bigint[];
  }[];
}

function admitBytes(v: unknown, width: number, what: string): Buffer {
  if (!(v instanceof Uint8Array) || v.length !== width)
    refuse("FIELD_RANGE", `${what} must be exactly ${width} bytes`);
  return Buffer.from(v);
}

function admitU64(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v >= U64_LIMIT)
    refuse("FIELD_RANGE", `${what} is outside the u64 domain`);
  return v;
}

function admitFr(v: unknown, what: string): bigint {
  if (typeof v !== "bigint" || !isCanonicalFr(v))
    refuse("NON_CANONICAL_FR", `${what} is not a canonical Fr`);
  return v;
}

function admitRootIndex(v: unknown, what: string): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > 255)
    refuse("FIELD_RANGE", `${what} is not a u8`);
  return v;
}

/** A dense array of at most `max` entries, read once per index. */
function admitList(v: unknown, max: number, what: string): readonly unknown[] {
  if (!Array.isArray(v))
    refuse("SHAPE_OUT_OF_RANGE", `${what} must be an array`);
  if (v.length > max)
    refuse("SHAPE_OUT_OF_RANGE", `${what} carries more than ${max} entries`);
  const out: unknown[] = [];
  for (let i = 0; i < v.length; i += 1) {
    if (!Object.prototype.hasOwnProperty.call(v, i))
      refuse("SHAPE_OUT_OF_RANGE", `${what} has a hole at index ${i}`);
    out.push(v[i]);
  }
  return out;
}

/**
 * A list whose length is fixed by an already-admitted count. The COUNT is compared
 * first, before the generic bound or any element is read, so a wrong count — three
 * entries included — is refused for its own cause. A non-array and a sparse array keep
 * the generic `admitList` refusals.
 */
function admitCountedList(
  v: unknown,
  count: number,
  cause: Psr1InstructionRefusalCause,
  max: number,
  what: string
): readonly unknown[] {
  if (Array.isArray(v) && v.length !== count)
    refuse(cause, `${what} must carry exactly ${count} entries`);
  return admitList(v, max, what);
}

function admitObject(v: unknown, what: string): Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v))
    refuse("SHAPE_OUT_OF_RANGE", `${what} must be an object`);
  return v as Record<string, unknown>;
}

/** Admit every argument once and return a frozen snapshot of it. */
function admitArgs(args: Psr1V1TransitionArgs): Psr1V1TransitionArgs {
  const raw = admitObject(args, "args");
  const inputs = admitList(raw.inputs, N_IN_MAX, "args.inputs").map(
    (entry, i) => {
      const e = admitObject(entry, `args.inputs[${i}]`);
      return Object.freeze({
        rootIndex: admitRootIndex(e.rootIndex, `args.inputs[${i}].rootIndex`),
        nullifier: admitFr(e.nullifier, `args.inputs[${i}].nullifier`),
      });
    }
  );
  const outputs = admitList(raw.outputs, N_OUT_MAX, "args.outputs").map(
    (entry, o) => {
      const e = admitObject(entry, `args.outputs[${o}]`);
      const payload = admitList(
        e.payload,
        PAYLOAD_COMPONENTS,
        `args.outputs[${o}].payload`
      );
      if (payload.length !== PAYLOAD_COMPONENTS)
        refuse(
          "FIELD_RANGE",
          `args.outputs[${o}].payload must carry exactly ${PAYLOAD_COMPONENTS} components`
        );
      return Object.freeze({
        commitment: admitFr(e.commitment, `args.outputs[${o}].commitment`),
        payload: Object.freeze(
          payload.map((c, k) => admitFr(c, `args.outputs[${o}].payload[${k}]`))
        ),
      });
    }
  );
  return Object.freeze({
    proofA: admitBytes(raw.proofA, 32, "args.proofA"),
    proofB: admitBytes(raw.proofB, 64, "args.proofB"),
    proofC: admitBytes(raw.proofC, 32, "args.proofC"),
    ephemeralPublic: admitFr(raw.ephemeralPublic, "args.ephemeralPublic"),
    wLo: admitU64(raw.wLo, "args.wLo"),
    wHi: admitU64(raw.wHi, "args.wHi"),
    admitLamports: admitU64(raw.admitLamports, "args.admitLamports"),
    settleLamports: admitU64(raw.settleLamports, "args.settleLamports"),
    inputs: Object.freeze(inputs),
    outputs: Object.freeze(outputs),
  });
}

function u64LE(v: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(v);
  return b;
}

function u32LE(v: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v);
  return b;
}

/** Encode `psr1_transition`'s data; every argument is admitted first. */
export function encodePsr1V1TransitionData(args: Psr1V1TransitionArgs): Buffer {
  const a = admitArgs(args);
  const parts: Buffer[] = [
    Buffer.from(PSR1_V1_IX_TRANSITION, "hex"),
    a.proofA,
    a.proofB,
    a.proofC,
    frToBytes32BE(a.ephemeralPublic),
    u64LE(a.wLo),
    u64LE(a.wHi),
    u64LE(a.admitLamports),
    u64LE(a.settleLamports),
    u32LE(a.inputs.length),
  ];
  for (const input of a.inputs)
    parts.push(Buffer.from([input.rootIndex]), frToBytes32BE(input.nullifier));
  parts.push(u32LE(a.outputs.length));
  for (const output of a.outputs) {
    parts.push(frToBytes32BE(output.commitment));
    for (const c of output.payload) parts.push(frToBytes32BE(c));
  }
  return Buffer.concat(parts);
}

// ── Decoding (the Anchor dispatch form) ───────────────────────────────────────

export interface Psr1V1DecodedTransitionData {
  readonly args: Psr1V1TransitionArgs;
  /** Bytes the Borsh prefix occupies, discriminator included. */
  readonly consumedBytes: number;
  /** Bytes after that prefix, which the dispatch ignores. */
  readonly trailingBytes: number;
}

/**
 * A 32-byte big-endian field, unvalidated. A canonical value is read through the shared
 * codec; a value at or above r is carried as its unreduced integer so the caller can
 * refuse it — the decoder itself applies no range check (§7.4).
 */
function readField(bytes: Buffer): bigint {
  const value = BigInt("0x" + bytes.toString("hex"));
  return isCanonicalFr(value) ? frFromBytes32BE(bytes) : value;
}

/**
 * Decode exactly as `AnchorDeserialize::deserialize(&mut &data[8..])` would: any
 * Borsh-valid vector length is read when enough bytes exist, insufficient bytes refuse,
 * and trailing bytes are ignored and reported.
 */
export function decodePsr1V1TransitionData(
  data: Uint8Array
): Psr1V1DecodedTransitionData {
  if (!(data instanceof Uint8Array))
    refuse("DATA_TOO_SHORT", "the instruction data is not a byte string");
  const d = Buffer.from(data);
  if (d.length < 8)
    refuse("DATA_TOO_SHORT", "the data is shorter than its discriminator");
  if (d.subarray(0, 8).toString("hex") !== PSR1_V1_IX_TRANSITION)
    refuse("DISCRIMINATOR_MISMATCH", "this is not a psr1_transition");
  let at = 8;
  const need = (n: number): void => {
    if (d.length - at < n)
      refuse("DATA_TOO_SHORT", "the Borsh prefix ends before its fields do");
  };
  const take = (n: number): Buffer => {
    need(n);
    const out = Buffer.from(d.subarray(at, at + n));
    at += n;
    return out;
  };
  const u64 = (): bigint => take(8).readBigUInt64LE(0);
  const u32 = (): number => take(4).readUInt32LE(0);

  const proofA = take(32);
  const proofB = take(64);
  const proofC = take(32);
  const ephemeralPublic = readField(take(32));
  const wLo = u64();
  const wHi = u64();
  const admitLamports = u64();
  const settleLamports = u64();

  const nIn = u32();
  need(nIn * INPUT_BYTES);
  const inputs: { readonly rootIndex: number; readonly nullifier: bigint }[] =
    [];
  for (let i = 0; i < nIn; i += 1) {
    const rootIndex = take(1)[0];
    inputs.push(Object.freeze({ rootIndex, nullifier: readField(take(32)) }));
  }

  const nOut = u32();
  need(nOut * OUTPUT_BYTES);
  const outputs: {
    readonly commitment: bigint;
    readonly payload: readonly bigint[];
  }[] = [];
  for (let o = 0; o < nOut; o += 1) {
    const commitment = readField(take(32));
    const payload: bigint[] = [];
    for (let k = 0; k < PAYLOAD_COMPONENTS; k += 1)
      payload.push(readField(take(32)));
    outputs.push(
      Object.freeze({ commitment, payload: Object.freeze(payload) })
    );
  }

  return Object.freeze({
    args: Object.freeze({
      proofA,
      proofB,
      proofC,
      ephemeralPublic,
      wLo,
      wHi,
      admitLamports,
      settleLamports,
      inputs: Object.freeze(inputs),
      outputs: Object.freeze(outputs),
    }),
    consumedBytes: at,
    trailingBytes: d.length - at,
  });
}

// ── The core-to-arguments mapping ─────────────────────────────────────────────

/**
 * The transported arguments of a sealed core. `n_in` is the core's own B06 leaf; the
 * nullifiers are its active B07 leaves in slot order; the outputs are its positive
 * commitments and sealed ciphertexts; the proof is the sealed encoded triple compressed by
 * K. The caller states the amounts it will pass, and they must equal the core's B13b and
 * B13c leaves — the arguments are never the place an amount is chosen.
 */
export function psr1V1TransitionArgsFromCore(
  core: Psr1SubmissionCore,
  rootIndices: readonly number[],
  admitLamports: bigint,
  settleLamports: bigint
): Psr1V1TransitionArgs {
  const leaf = psr1V1BindInputFromPhysicalLeaves(core.leaves);
  const indices = admitCountedList(
    rootIndices,
    leaf.nInActive,
    "ROOT_INDEX_COUNT",
    N_IN_MAX,
    "rootIndices"
  );
  const admit = admitU64(admitLamports, "admitLamports");
  const settle = admitU64(settleLamports, "settleLamports");
  if (admit !== leaf.legs[0].b13b || settle !== leaf.legs[0].b13c)
    refuse(
      "CORE_AMOUNT_MISMATCH",
      "the stated amounts differ from the core's B13b / B13c leaves"
    );
  const inputs = indices.map((rootIndex, i) => ({
    rootIndex: admitRootIndex(rootIndex, `rootIndices[${i}]`),
    nullifier: leaf.inputs[i].b07,
  }));
  const outputs: { commitment: bigint; payload: readonly bigint[] }[] = [];
  for (let o = 0; o < core.nOutPos; o += 1) {
    const payload = core.ciphertexts[o];
    if (payload === null)
      refuse("SHAPE_OUT_OF_RANGE", "a positive output slot has no ciphertext");
    outputs.push({ commitment: core.outputCommitments[o], payload });
  }
  const proof = psr1V1CompressProof(core.proof.encoded);
  return admitArgs({
    proofA: proof.proofA,
    proofB: proof.proofB,
    proofC: proof.proofC,
    ephemeralPublic: core.ephemeralPublic,
    wLo: core.wLo,
    wHi: core.wHi,
    admitLamports: admit,
    settleLamports: settle,
    inputs,
    outputs,
  });
}

// ── Account metas ─────────────────────────────────────────────────────────────

export interface Psr1V1TransitionAccounts {
  readonly payer: PublicKey;
  readonly destinationShardId: bigint;
  /** One per consumed input, in slot order. */
  readonly sourceShardIds: readonly bigint[];
  readonly depositor: PublicKey | null;
  readonly recipient: PublicKey | null;
}

const SYSTEM_PROGRAM = PublicKey.default;

function admitKey(v: unknown, what: string): PublicKey {
  if (!(v instanceof PublicKey))
    refuse("ACCOUNT_PRESENCE", `${what} must be a public key`);
  return v;
}

function admitDeployment(deployment: Psr1V1Deployment): Psr1V1Deployment {
  const d = admitObject(deployment, "deployment");
  admitKey(d.programId, "deployment.programId");
  admitKey(d.configAddress, "deployment.configAddress");
  admitKey(d.registrationAddress, "deployment.registrationAddress");
  if (typeof d.b03 !== "bigint" || !isCanonicalFr(d.b03))
    refuse("NON_CANONICAL_FR", "deployment.b03 is not a canonical Fr");
  return deployment;
}

const meta = (
  pubkey: PublicKey,
  isWritable: boolean,
  isSigner: boolean
): AccountMeta => ({ pubkey, isSigner, isWritable });

/**
 * The twelve metas in IDL order (B12 §14.2). An absent optional account is the program
 * id, read-only, non-signer (Anchor `Option` None). The presence rules are the program's
 * P1: sources and markers per consumed input; registration iff `A > 0 or S > 0`; depositor
 * iff `A > 0`; recipient iff `S > 0`. A mismatch is refused, and no remaining account is
 * ever added.
 */
export function psr1V1TransitionAccountMetas(
  deployment: Psr1V1Deployment,
  args: Psr1V1TransitionArgs,
  accounts: Psr1V1TransitionAccounts
): AccountMeta[] {
  const dep = admitDeployment(deployment);
  const a = admitArgs(args);
  const acc = admitObject(accounts, "accounts");
  const payer = admitKey(acc.payer, "accounts.payer");
  const sources = admitCountedList(
    acc.sourceShardIds,
    a.inputs.length,
    "ACCOUNT_PRESENCE",
    N_IN_MAX,
    "accounts.sourceShardIds"
  );
  const admitting = a.admitLamports > 0n;
  const settling = a.settleLamports > 0n;
  if (admitting !== (acc.depositor !== null))
    refuse("ACCOUNT_PRESENCE", "a depositor is present iff A > 0");
  if (settling !== (acc.recipient !== null))
    refuse("ACCOUNT_PRESENCE", "a recipient is present iff S > 0");
  const program = dep.programId;
  const absent = meta(program, false, false);

  const sourceMeta = (i: number): AccountMeta =>
    i < sources.length
      ? meta(
          psr1V1ShardFrontierAddress(program, admitU64(sources[i], "shard"))
            .address,
          false,
          false
        )
      : absent;
  const markerMeta = (i: number): AccountMeta =>
    i < a.inputs.length
      ? meta(
          psr1V1NullifierMarkerAddress(program, a.inputs[i].nullifier).address,
          true,
          false
        )
      : absent;
  const tid = psr1V1TransitionId(dep.b03, a.ephemeralPublic);

  return [
    meta(payer, true, true),
    meta(dep.configAddress, false, false),
    meta(
      psr1V1ShardFrontierAddress(
        program,
        admitU64(acc.destinationShardId, "destinationShardId")
      ).address,
      true,
      false
    ),
    sourceMeta(0),
    sourceMeta(1),
    markerMeta(0),
    markerMeta(1),
    meta(psr1V1PublicationRecordAddress(program, tid).address, true, false),
    admitting || settling ? meta(dep.registrationAddress, true, false) : absent,
    admitting
      ? meta(admitKey(acc.depositor, "accounts.depositor"), true, true)
      : absent,
    settling
      ? meta(admitKey(acc.recipient, "accounts.recipient"), true, false)
      : absent,
    meta(SYSTEM_PROGRAM, false, false),
  ];
}

export function buildPsr1V1TransitionInstruction(
  deployment: Psr1V1Deployment,
  args: Psr1V1TransitionArgs,
  accounts: Psr1V1TransitionAccounts
): TransactionInstruction {
  return new TransactionInstruction({
    programId: admitDeployment(deployment).programId,
    keys: psr1V1TransitionAccountMetas(deployment, args, accounts),
    data: encodePsr1V1TransitionData(args),
  });
}

// ── Provisioning ──────────────────────────────────────────────────────────────

/** `psr1_init_shard(shard_id)`: admin w+s, config r, frontier w, System r. */
export function buildPsr1V1InitShardInstruction(
  deployment: Psr1V1Deployment,
  admin: PublicKey,
  shardId: bigint
): TransactionInstruction {
  const dep = admitDeployment(deployment);
  const id = admitU64(shardId, "shardId");
  return new TransactionInstruction({
    programId: dep.programId,
    keys: [
      meta(admitKey(admin, "admin"), true, true),
      meta(dep.configAddress, false, false),
      meta(psr1V1ShardFrontierAddress(dep.programId, id).address, true, false),
      meta(SYSTEM_PROGRAM, false, false),
    ],
    data: Buffer.concat([Buffer.from(PSR1_V1_IX_INIT_SHARD, "hex"), u64LE(id)]),
  });
}

/** `psr1_init_domain()`: admin w+s, config r, registration w, System r. */
export function buildPsr1V1InitDomainInstruction(
  deployment: Psr1V1Deployment,
  admin: PublicKey
): TransactionInstruction {
  const dep = admitDeployment(deployment);
  return new TransactionInstruction({
    programId: dep.programId,
    keys: [
      meta(admitKey(admin, "admin"), true, true),
      meta(dep.configAddress, false, false),
      meta(dep.registrationAddress, true, false),
      meta(SYSTEM_PROGRAM, false, false),
    ],
    data: Buffer.from(PSR1_V1_IX_INIT_DOMAIN, "hex"),
  });
}

/** `psr1_set_domain_active(active)`: admin r+s, config r, registration w. */
export function buildPsr1V1SetDomainActiveInstruction(
  deployment: Psr1V1Deployment,
  admin: PublicKey,
  active: boolean
): TransactionInstruction {
  const dep = admitDeployment(deployment);
  if (typeof active !== "boolean")
    refuse("FIELD_RANGE", "active must be a boolean");
  return new TransactionInstruction({
    programId: dep.programId,
    keys: [
      meta(admitKey(admin, "admin"), false, true),
      meta(dep.configAddress, false, false),
      meta(dep.registrationAddress, true, false),
    ],
    data: Buffer.concat([
      Buffer.from(PSR1_V1_IX_SET_DOMAIN_ACTIVE, "hex"),
      Buffer.from([active ? 1 : 0]),
    ]),
  });
}

/** `ComputeBudgetProgram.setComputeUnitLimit(1_400_000)`. */
export function psr1V1ComputeUnitLimitInstruction(): TransactionInstruction {
  return ComputeBudgetProgram.setComputeUnitLimit({
    units: PSR1_V1_CLIENT_COMPUTE_UNIT_LIMIT,
  });
}
