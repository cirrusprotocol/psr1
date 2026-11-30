// PSR-1 Lite V1 — B13 client deployment identity and PSR addresses.
//
// Everything a client derives from a deployment: the B03 deployment identity, the B04
// chain leaf, the two 16-byte halves of a key, the transition identity TID, and the five
// PSR program-derived addresses. These are the TypeScript halves of the program's
// compiled B03 constant, its `psr1_v1_tid`, and the B11 address wrappers; the host
// carrier compares them with the Rust producers (B13 contract AC-01, AC-02).
//
// PURE. No I/O, no clock, no randomness, no environment. Every function is a function of
// its arguments, and an out-of-range or non-canonical argument is REFUSED with a typed
// cause; nothing is reduced, truncated or substituted.
//
// TID REUSES THE ONE H_FOLD KERNEL. `psr1V1TransitionId` is `hFold(15, [B03, E])` with the
// registry tag and nothing else; no second fold exists here.

import { PublicKey } from "@solana/web3.js";
import { createHash } from "crypto";

import { TAG_PSR1_V1_TID } from "./constants";
import { isCanonicalFr, frFromU64, frFromBytes32BE, frToBytes32BE } from "./fr";
import { hFold } from "./hfold";

/** The ASCII domain of the B03 preimage (46 bytes). */
export const PSR1_V1_B03_DOMAIN =
  "cirrus:psr1-lite-v1:b03:deployment-identity:v1";

/** PDA seed prefixes, exactly as the program and the interface crate spell them. */
export const PSR1_V1_SEED_VERIFIER_CONFIG = "verifier_config";
export const PSR1_V1_SEED_SHARD_FRONTIER = "psr_frontier";
export const PSR1_V1_SEED_NULLIFIER_MARKER = "psr_nullifier";
export const PSR1_V1_SEED_PUBLICATION_RECORD = "psr_pub";
export const PSR1_V1_SEED_DOMAIN_REGISTRATION = "psr_domain";

/** Domain 1, `NATIVE_SOL_LAMPORT_V1` — the only V1 backing domain. */
export const PSR1_V1_NATIVE_SOL_DOMAIN_ID = 1n;

/**
 * The slot-padding nullifier value, which never keys a marker.
 *
 * The §7.0 import table admits only `TAG_PSR1_V1_TID` from `./constants`, so the value of
 * `CONST_PSR1_V1_SLOT_PAD_NULLIFIER` is written here once, privately, for the one refusal
 * that needs it. The conformance suite pins it against the registry export.
 */
const PAD_NULLIFIER_KEY_VALUE = 14n;

const U64_LIMIT = 1n << 64n;
const KEY_BYTES = 32;

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1DeploymentRefusalCause =
  | "KEY_LENGTH"
  | "SHARD_ID_ZERO"
  | "U64_RANGE"
  | "NON_CANONICAL_FR"
  | "PAD_NULLIFIER_KEY"
  | "TID_OUTPUT_NON_CANONICAL";

/** A typed, value-free refusal: it names the rule, never the offending value. */
export class Psr1DeploymentRefusal extends Error {
  readonly cause: Psr1DeploymentRefusalCause;

  constructor(cause: Psr1DeploymentRefusalCause, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1DeploymentRefusal";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1DeploymentRefusal.prototype);
  }
}

function refuse(cause: Psr1DeploymentRefusalCause, detail: string): never {
  throw new Psr1DeploymentRefusal(cause, detail);
}

// ── Deployment identity ───────────────────────────────────────────────────────

export interface Psr1V1Deployment {
  readonly programId: PublicKey;
  /** `PDA(["verifier_config"])`. */
  readonly configAddress: PublicKey;
  /** Leaf B03, a canonical Fr. */
  readonly b03: bigint;
  /** `PDA(["psr_domain", BE32(1)])` — the domain-1 registration and reserve. */
  readonly registrationAddress: PublicKey;
}

function keyBytes(key: PublicKey | Uint8Array, what: string): Uint8Array {
  const bytes = key instanceof PublicKey ? key.toBytes() : key;
  if (!(bytes instanceof Uint8Array) || bytes.length !== KEY_BYTES)
    refuse("KEY_LENGTH", `${what} must be exactly ${KEY_BYTES} bytes`);
  return bytes;
}

/**
 * `B03 = SHA-256(ASCII(domain) ‖ programId ‖ configAddress)` with byte 0 masked by
 * `0x1f`, read big-endian. The mask makes the value lie below 2^253 < r, so it is
 * canonical by construction and is never reduced.
 */
export function psr1V1B03(
  programId: PublicKey,
  configAddress: PublicKey
): bigint {
  const digest = createHash("sha256")
    .update(Buffer.from(PSR1_V1_B03_DOMAIN, "ascii"))
    .update(keyBytes(programId, "programId"))
    .update(keyBytes(configAddress, "configAddress"))
    .digest();
  digest[0] &= 0x1f;
  return frFromBytes32BE(digest);
}

/** The deployment a program id determines: its config, B03 and registration. */
export function psr1V1Deployment(programId: PublicKey): Psr1V1Deployment {
  keyBytes(programId, "programId");
  const configAddress = psr1V1VerifierConfigAddress(programId).address;
  return Object.freeze({
    programId,
    configAddress,
    b03: psr1V1B03(programId, configAddress),
    registrationAddress: psr1V1DomainRegistrationAddress(programId).address,
  });
}

function admitU64(v: bigint, what: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v >= U64_LIMIT)
    refuse("U64_RANGE", `${what} is outside the u64 domain`);
  return frFromU64(v);
}

/** Leaf B04 = the chain id embedded as the Fr of the same integer value. */
export function psr1V1B04(chainId: bigint): bigint {
  return admitU64(chainId, "chainId");
}

/**
 * The B18 halves of one key: `hi = BE(key[0..16])`, `lo = BE(key[16..32])`, each a
 * u128. The all-zero key yields `(0, 0)`.
 */
export function psr1V1KeyHalves(
  key: PublicKey | Uint8Array
): readonly [bigint, bigint] {
  const hex = Buffer.from(keyBytes(key, "key")).toString("hex");
  return Object.freeze([
    BigInt("0x" + hex.slice(0, 32)),
    BigInt("0x" + hex.slice(32, 64)),
  ]) as readonly [bigint, bigint];
}

/** `TID = H_FOLD(15, B03, E)`, mirroring `psr1_v1_tid`. */
export function psr1V1TransitionId(
  b03: bigint,
  ephemeralPublic: bigint
): bigint {
  if (!isCanonicalFr(b03) || !isCanonicalFr(ephemeralPublic))
    refuse("NON_CANONICAL_FR", "both TID children must be canonical Fr");
  const tid = hFold(TAG_PSR1_V1_TID, [b03, ephemeralPublic]);
  if (!isCanonicalFr(tid))
    refuse("TID_OUTPUT_NON_CANONICAL", "the TID fold output is not canonical");
  return tid;
}

// ── Addresses ─────────────────────────────────────────────────────────────────

export interface Psr1V1Address {
  readonly address: PublicKey;
  /** The canonical bump `findProgramAddressSync` returns. */
  readonly bump: number;
}

function pda(programId: PublicKey, seeds: readonly Buffer[]): Psr1V1Address {
  keyBytes(programId, "programId");
  const [address, bump] = PublicKey.findProgramAddressSync(
    seeds.slice(),
    programId
  );
  return Object.freeze({ address, bump });
}

/** `BE32(v)` for a u64: 24 zero bytes then the big-endian u64. */
function be32OfU64(v: bigint, what: string): Buffer {
  return frToBytes32BE(admitU64(v, what));
}

export function psr1V1VerifierConfigAddress(
  programId: PublicKey
): Psr1V1Address {
  return pda(programId, [Buffer.from(PSR1_V1_SEED_VERIFIER_CONFIG, "ascii")]);
}

export function psr1V1ShardFrontierAddress(
  programId: PublicKey,
  shardId: bigint
): Psr1V1Address {
  if (shardId === 0n)
    refuse("SHARD_ID_ZERO", "shard id 0 is reserved and has no frontier");
  return pda(programId, [
    Buffer.from(PSR1_V1_SEED_SHARD_FRONTIER, "ascii"),
    be32OfU64(shardId, "shardId"),
  ]);
}

/** Refusal order mirrors `psr1_nullifier_key_admissible`: canonicality, then the pad. */
export function psr1V1NullifierMarkerAddress(
  programId: PublicKey,
  nullifier: bigint
): Psr1V1Address {
  if (!isCanonicalFr(nullifier))
    refuse("NON_CANONICAL_FR", "a marker key must be a canonical Fr");
  if (nullifier === PAD_NULLIFIER_KEY_VALUE)
    refuse(
      "PAD_NULLIFIER_KEY",
      "the slot-padding nullifier never keys a marker"
    );
  return pda(programId, [
    Buffer.from(PSR1_V1_SEED_NULLIFIER_MARKER, "ascii"),
    frToBytes32BE(nullifier),
  ]);
}

export function psr1V1PublicationRecordAddress(
  programId: PublicKey,
  tid: bigint
): Psr1V1Address {
  if (!isCanonicalFr(tid))
    refuse("NON_CANONICAL_FR", "a record key must be a canonical Fr");
  return pda(programId, [
    Buffer.from(PSR1_V1_SEED_PUBLICATION_RECORD, "ascii"),
    frToBytes32BE(tid),
  ]);
}

export function psr1V1DomainRegistrationAddress(
  programId: PublicKey
): Psr1V1Address {
  return pda(programId, [
    Buffer.from(PSR1_V1_SEED_DOMAIN_REGISTRATION, "ascii"),
    be32OfU64(PSR1_V1_NATIVE_SOL_DOMAIN_ID, "domainId"),
  ]);
}
