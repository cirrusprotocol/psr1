// PSR-1 Lite V1 — B10 artifact identity manifest: schema, admission, comparison.
//
// THE MANIFEST IS EVIDENCE, NOT SEMANTIC AUTHORITY. It records what was built. It
// does not define the relation, and a disagreement between the manifest and the
// frozen encoding is resolved in favour of the frozen encoding, with the artifacts
// rebuilt (§31).
//
// `retry_policy`, `proving_key_retention` and `bound_descriptor_schema_version` ARE
// EVIDENCE TOO, NOT SWITCHES. Nothing here reads them to CHOOSE behaviour; the
// preflight and the tests read them to REFUSE a mismatch.
//
// ONE DECLARATION SITE FOR THE FROZEN IDENTITIES. The circuit digest, the three tool
// pins, the R1CS shape and the minimum ptau class are declared HERE and imported by
// the witness builder, the prover and the preflight. The relation/contract encoding
// versions are NOT redeclared here: they are imported from `lib/psr1/bind.ts`, which
// re-exports the frozen identity registry's own bindings.
//
// SEMANTIC VERSUS DESCRIPTIVE FIELDS, STATED EXPLICITLY. Some manifest fields are
// FROZEN by the contract and are refused on disagreement — the schema version, the
// circuit name and digest, the three tool pins, the R1CS shape, the encoding
// versions, the public-input order, `IC.length`, the retry policy, the descriptor
// schema version, the proof encoding, the audit status, the deployment scope, the
// generated Rust module path, its generator path and the generator-tool string.
// Others are genuinely OPERATOR-PROVIDED PROVENANCE and are admitted for shape only:
// `status`, `ptau_identity`, `ptau_source`, `proving_key_storage_location` and
// `notes`. The structured non-promotion facts live in the FROZEN fields, so a
// manifest can never quietly describe this artifact set as audited or as anything
// other than devnet-only, whatever its prose says.
//
// `nem_hash_sha256` IS THE G1 RELEASE-RECORD BINDING (NEM §15.1; contract §33.1; the
// P-15/G1 resolution authority): the complete-file SHA-256 of the frozen NEM this
// release lineage is bound to. Its SHAPE is admitted here, required and exactly 64
// lowercase hex. Its VALUE is verified by the preflight's P-15, against the sealed NEM
// hash and both source pins. This module adds no import for that comparison.
//
// ADMISSION TAKES A SNAPSHOT, AND THAT RULE HAS NO EXCEPTIONS HERE. Every structured
// value — the manifest, its nested shape object, its order array, and the
// verification key the shape gate inspects — is read once through its property
// descriptors and copied into fresh local state; the caller's object is never read
// again. These entry points accept arbitrary runtime input, so an accessor, a later
// mutation or a proxying `get` that answers one value while being validated and
// another when the value is used must not be able to change what was admitted, and
// must not be able to produce a report whose parts disagree with its own verdict.
//
// TIMESTAMPS ARE OUTSIDE SEMANTIC IDENTITY. `generated_at` is permitted, as the
// `private_claim_v1` precedent carries it, but no comparison here reads it and no
// digest is taken over a structure containing it.
//
// NO PLACEHOLDER IS EVER SYNTHESIZED. This module validates and compares; it never
// invents a digest, a ptau identity, a ceremony provenance or a VK. An artifact that
// has not been generated has no entry, and a manifest claiming one that cannot be
// produced is refused (VK-08, §26.2, §31).
//
// MANIFEST METADATA IS NEVER PROOF OF ADEQUACY. The ptau capacity recorded here is
// checked against the frozen floor, but that is a check on the RECORD. The preflight
// (F-05) independently inspects the real ptau artifact; a number in a JSON file has
// never keyed anything.
//
// DEPENDENCY DIRECTION. This module does NOT import the witness builder, so that
// `lib/psr1/witness.ts` can import the frozen circuit digest from here without a
// cycle. The manifest-versus-builder version equality is therefore asserted by
// `scripts/psr1_artifact_preflight.ts` and `tests/psr1_artifact_identity.ts`, both of
// which may import both; this module admits the field's shape only.

import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";

import {
  PSR1_LITE_V1_PUBLIC_INPUT_COUNT,
  PSR1_LITE_V1_VK_IC_LENGTH,
} from "../zk_prover/vk_parser";
import { PSR1_LITE_V1_PUBLIC_INPUTS_ORDER } from "../zk_prover/public_inputs";
import {
  PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
  PSR1_V1_B02_RELATION_ENCODING_VERSION,
} from "./bind";
import {
  PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION,
  Psr1ArtifactIdentity,
} from "./submission_core";

// ── Frozen identities ─────────────────────────────────────────────────────────

/**
 * The B09 circuit source digest. A CHANGE TO IT IS A KEYING IDENTITY BREAK: it
 * invalidates the R1CS, the wasm, the ptau adequacy determination, the zkey, the VK,
 * the Rust VK module, every proof ever produced, every fixture, and every
 * outstanding submission core that cites it. That is a separately authorized re-key,
 * never a B10 implementation step (§5.2).
 */
export const PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256 =
  "92400e2a9ef1d51cefca231fffa72c46ef541d754f96c2552047dd1b70f38d2b";

/** The circuit source path, relative to the repository root. */
export const PSR1_LITE_V1_CIRCUIT_SOURCE_PATH =
  "circuits/PSR1_RELATION_V1.circom";

/** The exact toolchain B10 must reproduce (§7, §7.1). No range, ever. */
export const PSR1_LITE_V1_CIRCOM_VERSION = "2.1.6";
export const PSR1_LITE_V1_CIRCOMLIB_VERSION = "2.0.5";
export const PSR1_LITE_V1_SNARKJS_VERSION = "0.7.6";

/** The generator-tool string, DERIVED from the three pins rather than transcribed. */
export const PSR1_LITE_V1_GENERATOR_TOOL =
  `circom@${PSR1_LITE_V1_CIRCOM_VERSION} + ` +
  `snarkjs@${PSR1_LITE_V1_SNARKJS_VERSION} + ` +
  `circomlib@${PSR1_LITE_V1_CIRCOMLIB_VERSION}`;

/** The manifest schema version, following the `private_claim_v1` precedent. */
export const PSR1_LITE_V1_MANIFEST_SCHEMA_VERSION = "2";

/** The relation's frozen names, recorded in every manifest instance. */
export const PSR1_LITE_V1_CIRCUIT_NAME = "PSR1_RELATION_V1";
export const PSR1_LITE_V1_RELATION_IDENTIFIER = "PSR1_LITE_V1";

/**
 * The trust-posture labels every B10 artifact carries (§25, §31).
 *
 * These two are FROZEN, not descriptive. A single-contributor Phase 2 means
 * soundness rests on that contributor having discarded their toxic waste, and a
 * locally generated dev ptau carries no ceremony quality claim at all.
 */
export const PSR1_LITE_V1_AUDIT_STATUS = "not-audited";
export const PSR1_LITE_V1_DEPLOYMENT_SCOPE = "devnet-only";

/** The F-02 posture the host code implements. Recorded so the two cannot disagree. */
export const PSR1_LITE_V1_RETRY_POLICY = "POLICY_C";

/**
 * The proof-encoding identifier (§30, §31).
 *
 * §30 freezes the encoding exactly — `proof_a` negated, `proof_b` with the `Fq2`
 * imaginary part first per EIP-197, 64/128/64 big-endian — so the identifier that
 * names it is frozen with it. A manifest recording a different encoding would be
 * describing bytes this batch does not produce.
 */
export const PSR1_LITE_V1_PROOF_ENCODING =
  "groth16-solana-0.2.0/a-negated/fq2-imag-first";

/** The generated Rust VK module and its generator (§36 F-06, F-07; VK-10). */
export const PSR1_LITE_V1_RUST_MODULE =
  "programs/shielded_pool_anchor/src/zk_vk_psr1_lite_v1.rs";
export const PSR1_LITE_V1_TRANSCRIPTION_GENERATOR =
  "scripts/generate_rust_vk_psr1_lite_v1.ts";

/**
 * The compiled R1CS shape, established three independent ways at B09 and re-parsed
 * by the preflight from the binary header rather than taken from a compiler report.
 */
export const PSR1_LITE_V1_R1CS_SHAPE = Object.freeze({
  public_inputs: 1,
  private_inputs: 135,
  constraints: 46953,
  wires: 46713,
  template_instances: 427,
  curve: "bn-128",
});

/**
 * The minimum adequate Powers-of-Tau POWER.
 *
 * `2^13 = 8192`, `2^14 = 16384` and `2^15 = 32768` are all below the 46953
 * non-linear constraints of this circuit; `2^16 = 65536` is adequate and minimal.
 * The repository's pinned precedent is a 2^13 artifact and MUST NOT be carried
 * forward by habit (§26).
 */
export const PSR1_LITE_V1_MIN_PTAU_POWER = 16;

/**
 * The minimum adequate CAPACITY, derived from the power rather than transcribed.
 *
 * `ptau_capacity_class` records the capacity itself, not the exponent, so the floor
 * this schema enforces is `2^16`. "At least as many as the constraint count" is NOT
 * the rule and would admit a 46953- or 50000-capacity artifact that the frozen
 * policy does not permit.
 */
export const PSR1_LITE_V1_MIN_PTAU_CAPACITY = 2 ** PSR1_LITE_V1_MIN_PTAU_POWER;

/** The manifest instance this batch authors. */
export const PSR1_LITE_V1_MANIFEST_PATH =
  "tests/fixtures/zk/psr1_lite_v1/artifact_manifest.json";

/**
 * The Phase-2 contribution hash width, taken from repository evidence rather than
 * guessed: all three keyed adapters record exactly 128 lowercase hex characters,
 * which is the 64-byte BLAKE2b-512 digest `snarkjs zkey contribute` prints.
 */
export const PSR1_LITE_V1_CONTRIBUTION_HASH_HEX_CHARS = 128;

/** The two recorded retention states (§27.1, §31). */
export type Psr1ProvingKeyRetention = "retained-active" | "retired";

/**
 * The artifacts the B10 proving/keying path requires, by manifest digest field.
 * `assertPsr1FullArtifactSetDigests` requires EVERY one of these to be supplied.
 */
export const PSR1_LITE_V1_REQUIRED_ARTIFACTS: readonly string[] = Object.freeze(
  ["circuitSource", "r1cs", "wasm", "provingKey", "verificationKey", "ptau"]
);

// ── Refusals ──────────────────────────────────────────────────────────────────

export type Psr1ManifestRefusal =
  /** The document was absent, unreadable or not JSON. */
  | "MANIFEST_UNREADABLE"
  /** A field was missing, of the wrong type, or of the wrong shape. */
  | "MANIFEST_SHAPE"
  /** An undeclared key, a symbol key, an accessor or a non-canonical index. */
  | "MANIFEST_UNKNOWN_KEY"
  /** A recorded value disagrees with a frozen identity. */
  | "MANIFEST_IDENTITY"
  /** A recorded digest disagrees with an observed artifact. */
  | "ARTIFACT_DIGEST_MISMATCH"
  /** A required artifact was not supplied to a full-set gate. */
  | "ARTIFACT_INCOMPLETE"
  /** The recorded ptau cannot support the frozen minimum class. */
  | "PTAU_INADEQUATE"
  /** The VK shape is not `nPublic = 1` / `IC.length = 2`. */
  | "VK_SHAPE"
  /** An active proving key is absent or does not match its recorded digest. */
  | "PROVING_KEY_UNAVAILABLE";

export class Psr1ManifestError extends Error {
  readonly cause: Psr1ManifestRefusal;

  constructor(cause: Psr1ManifestRefusal, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1ManifestError";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1ManifestError.prototype);
  }
}

function refuse(cause: Psr1ManifestRefusal, detail: string): never {
  throw new Psr1ManifestError(cause, detail);
}

// ── Closed, snapshotting admission ────────────────────────────────────────────
//
// The same discipline F-14 applies to the sealed core, applied here because these
// entry points are exported and are not guaranteed to receive only `JSON.parse`
// output. Kept local to this file: the plan authorizes eighteen entries and no
// shared utility module, so the copies stay in their owners rather than becoming a
// nineteenth.
//
// CLOSED MEANS CLOSED. A typo, a stale field, a superseded schema member or a hidden
// alternate value must not survive validation of an identity document. An
// undeclared key is REFUSED, not ignored.

/** One own data-property read, or `undefined`. Never a second read, never an accessor. */
function ownDataValue(obj: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(obj, key);
  if (descriptor === undefined || !("value" in descriptor)) return undefined;
  return descriptor.value;
}

function admitClosedObject(
  value: unknown,
  allowed: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("MANIFEST_SHAPE", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse(
      "MANIFEST_SHAPE",
      `${what} must be a plain object; an exotic or class prototype is refused`
    );

  const snapshot: Record<string, unknown> = Object.create(null);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "MANIFEST_UNKNOWN_KEY",
        `${what} carries a symbol-keyed property; the schema is closed`
      );
    if (!allowed.includes(key))
      refuse(
        "MANIFEST_UNKNOWN_KEY",
        `${what}.${key} is not a declared manifest field; an identity document may ` +
          `not carry an undeclared, stale or superseded member`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "MANIFEST_UNKNOWN_KEY",
        `${what}.${key} must be an own data property; an accessor is refused`
      );
    snapshot[key] = descriptor.value;
  }
  return snapshot;
}

/**
 * A dense array of exactly `width` entries, snapshotted from its descriptors.
 *
 * Same guarantees as the sealed core's array boundary: a plain `Array` prototype,
 * no symbol keys, no named or extra own properties, no accessors, no holes, and
 * CANONICAL index spellings only — `"01"`, `"1.0"`, `"+1"`, `" 1"` and `"-0"` all
 * coerce to an in-range integer, so a numeric-coercion test alone would admit them
 * as elements. Each descriptor's `value` is copied exactly once into a fresh array
 * and the caller's array is never read again, so a proxying `get` cannot answer
 * `"BIND"` while being validated and something else when the value is stored.
 */
function admitDenseArray(
  value: unknown,
  width: number,
  what: string
): unknown[] {
  if (!Array.isArray(value))
    refuse(
      "MANIFEST_SHAPE",
      `${what} must be an array of exactly ${width} entries`
    );
  if (Object.getPrototypeOf(value) !== Array.prototype)
    refuse(
      "MANIFEST_SHAPE",
      `${what} must be a plain array; a subclassed or exotic array is refused`
    );
  if (value.length !== width)
    refuse(
      "MANIFEST_SHAPE",
      `${what} must have exactly ${width} entries, got ${value.length}`
    );

  const snapshot: unknown[] = new Array(width);
  const seen: boolean[] = new Array(width).fill(false);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "MANIFEST_UNKNOWN_KEY",
        `${what} carries a symbol-keyed property beside its elements`
      );
    if (key === "length") continue;
    const index = Number(key);
    if (
      !Number.isSafeInteger(index) ||
      index < 0 ||
      index >= width ||
      key !== String(index)
    )
      refuse(
        "MANIFEST_UNKNOWN_KEY",
        `${what}.${key} is not a canonical element index; a named property on an ` +
          `admitted array is refused rather than dropped`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "MANIFEST_UNKNOWN_KEY",
        `${what}[${index}] must be an own data property; an accessor is refused`
      );
    snapshot[index] = descriptor.value;
    seen[index] = true;
  }
  for (let i = 0; i < width; i += 1)
    if (!seen[i])
      refuse(
        "MANIFEST_SHAPE",
        `${what} has a hole at index ${i}; sparse arrays are refused`
      );
  return snapshot;
}

const HEX64 = /^[0-9a-f]{64}$/;
const CONTRIBUTION_HEX = new RegExp(
  `^[0-9a-f]{${PSR1_LITE_V1_CONTRIBUTION_HASH_HEX_CHARS}}$`
);

function req(raw: Record<string, unknown>, key: string): unknown {
  if (!Object.prototype.hasOwnProperty.call(raw, key))
    refuse(
      "MANIFEST_SHAPE",
      `the manifest is missing the required field ${key}`
    );
  return raw[key];
}

function str(raw: Record<string, unknown>, key: string): string {
  const v = req(raw, key);
  if (typeof v !== "string" || v.length === 0)
    refuse("MANIFEST_SHAPE", `${key} must be a non-empty string`);
  return v;
}

function digest(raw: Record<string, unknown>, key: string): string {
  const v = str(raw, key);
  if (!HEX64.test(v))
    refuse("MANIFEST_SHAPE", `${key} must be 64 lowercase hex characters`);
  return v;
}

/**
 * An integer identity field. `Number.isSafeInteger`, not `Number.isInteger`: a value
 * beyond 2^53 has already lost precision by the time it is parsed, and there is no
 * reason to admit a numerically unsafe integer into artifact identity metadata.
 */
function int(raw: Record<string, unknown>, key: string): number {
  const v = req(raw, key);
  if (typeof v !== "number" || !Number.isSafeInteger(v))
    refuse("MANIFEST_SHAPE", `${key} must be a safe integer`);
  return v;
}

function frozenStr(
  raw: Record<string, unknown>,
  key: string,
  expected: string
): string {
  const v = str(raw, key);
  if (v !== expected)
    refuse(
      "MANIFEST_IDENTITY",
      `${key} must be exactly "${expected}", got "${v}"`
    );
  return v;
}

// ── The schema ────────────────────────────────────────────────────────────────

/** The recorded R1CS shape, as the manifest carries it. */
export interface Psr1ManifestR1csShape {
  readonly public_inputs: number;
  readonly private_inputs: number;
  readonly constraints: number;
  readonly wires: number;
  readonly template_instances: number;
  readonly curve: string;
}

/** The §31 manifest, in full. */
export interface Psr1ArtifactManifest {
  readonly schema_version: string;
  readonly circuit: string;
  readonly relation_identifier: string;
  /** DESCRIPTIVE — the operator's lifecycle label for this artifact set. */
  readonly status: string;
  readonly audit_status: string;
  readonly deployment_scope: string;
  readonly contract_encoding_version_b01: number;
  readonly relation_encoding_version_b02: number;
  /** G1 — complete-file SHA-256 of the frozen NEM; shape here, value verified by F-05 P-15. */
  readonly nem_hash_sha256: string;
  readonly circuit_source_hash_sha256: string;
  readonly circom_version: string;
  readonly circomlib_version: string;
  readonly snarkjs_version: string;
  readonly wasm_hash_sha256: string;
  readonly r1cs_hash_sha256: string;
  readonly r1cs_shape: Psr1ManifestR1csShape;
  /** DESCRIPTIVE — file name, power/capacity class and curve (PTAU-RULE R4). */
  readonly ptau_identity: string;
  /** DESCRIPTIVE — provenance per PTAU-RULE R2. */
  readonly ptau_source: string;
  readonly ptau_hash_sha256: string;
  readonly ptau_capacity_class: number;
  readonly phase2_contribution_hash: string;
  readonly proving_key_hash_sha256: string;
  readonly proving_key_retention: Psr1ProvingKeyRetention;
  /** DESCRIPTIVE — the ZK-R1 storage location for the retained key. */
  readonly proving_key_storage_location: string;
  readonly verification_key_hash_sha256: string;
  readonly vk_ic_length: number;
  readonly public_inputs_order: readonly string[];
  readonly proof_encoding: string;
  /** Shape-admitted here; equality with the builder constant is F-05's and F-10's. */
  readonly witness_builder_version: string;
  readonly retry_policy: string;
  readonly bound_descriptor_schema_version: number;
  readonly rust_module: string;
  readonly transcription_generator: string;
  readonly generator_tool: string;
  /** DESCRIPTIVE — provenance narrative, non-promotion statement, retention decision. */
  readonly notes: string;
  /** Permitted, and deliberately excluded from every comparison below. */
  readonly generated_at?: string;
}

const MANIFEST_KEYS: readonly string[] = Object.freeze([
  "schema_version",
  "circuit",
  "relation_identifier",
  "status",
  "audit_status",
  "deployment_scope",
  "contract_encoding_version_b01",
  "relation_encoding_version_b02",
  "nem_hash_sha256",
  "circuit_source_hash_sha256",
  "circom_version",
  "circomlib_version",
  "snarkjs_version",
  "wasm_hash_sha256",
  "r1cs_hash_sha256",
  "r1cs_shape",
  "ptau_identity",
  "ptau_source",
  "ptau_hash_sha256",
  "ptau_capacity_class",
  "phase2_contribution_hash",
  "proving_key_hash_sha256",
  "proving_key_retention",
  "proving_key_storage_location",
  "verification_key_hash_sha256",
  "vk_ic_length",
  "public_inputs_order",
  "proof_encoding",
  "witness_builder_version",
  "retry_policy",
  "bound_descriptor_schema_version",
  "rust_module",
  "transcription_generator",
  "generator_tool",
  "notes",
  "generated_at",
]);

const R1CS_SHAPE_KEYS: readonly string[] = Object.freeze([
  "public_inputs",
  "private_inputs",
  "constraints",
  "wires",
  "template_instances",
  "curve",
]);

/**
 * Admit a parsed manifest document against the §31 schema and the frozen identities.
 *
 * IDENTITY DISAGREEMENTS REFUSE HERE, not at proving time. A manifest recording a
 * different circuit digest, a floated tool version, the wrong public-input order, an
 * `IC.length` other than two, an inadequate ptau class or a promoted trust label
 * describes artifacts that cannot be the ones this batch keyed, and discovering that
 * after a key is committed is exactly the failure mode identity binding exists to
 * prevent.
 */
export function validatePsr1ArtifactManifest(
  parsed: unknown
): Psr1ArtifactManifest {
  const raw = admitClosedObject(parsed, MANIFEST_KEYS, "manifest");

  frozenStr(raw, "schema_version", PSR1_LITE_V1_MANIFEST_SCHEMA_VERSION);
  frozenStr(raw, "circuit", PSR1_LITE_V1_CIRCUIT_NAME);
  frozenStr(raw, "relation_identifier", PSR1_LITE_V1_RELATION_IDENTIFIER);
  frozenStr(raw, "audit_status", PSR1_LITE_V1_AUDIT_STATUS);
  frozenStr(raw, "deployment_scope", PSR1_LITE_V1_DEPLOYMENT_SCOPE);
  frozenStr(raw, "circom_version", PSR1_LITE_V1_CIRCOM_VERSION);
  frozenStr(raw, "circomlib_version", PSR1_LITE_V1_CIRCOMLIB_VERSION);
  frozenStr(raw, "snarkjs_version", PSR1_LITE_V1_SNARKJS_VERSION);
  frozenStr(raw, "proof_encoding", PSR1_LITE_V1_PROOF_ENCODING);
  frozenStr(raw, "retry_policy", PSR1_LITE_V1_RETRY_POLICY);
  frozenStr(raw, "rust_module", PSR1_LITE_V1_RUST_MODULE);
  frozenStr(
    raw,
    "transcription_generator",
    PSR1_LITE_V1_TRANSCRIPTION_GENERATOR
  );
  frozenStr(raw, "generator_tool", PSR1_LITE_V1_GENERATOR_TOOL);

  const circuitDigest = digest(raw, "circuit_source_hash_sha256");
  if (circuitDigest !== PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256)
    refuse(
      "MANIFEST_IDENTITY",
      "circuit_source_hash_sha256 does not equal the frozen B09 circuit digest; a " +
        "changed circuit is a re-key trigger, not a manifest edit"
    );

  // The encoding versions are the registry's own numerals, imported rather than
  // written a second time here.
  const b01 = int(raw, "contract_encoding_version_b01");
  const b02 = int(raw, "relation_encoding_version_b02");
  if (BigInt(b01) !== PSR1_V1_B01_CONTRACT_ENCODING_VERSION)
    refuse(
      "MANIFEST_IDENTITY",
      "contract_encoding_version_b01 does not equal the frozen B01 identity"
    );
  if (BigInt(b02) !== PSR1_V1_B02_RELATION_ENCODING_VERSION)
    refuse(
      "MANIFEST_IDENTITY",
      "relation_encoding_version_b02 does not equal the frozen B02 identity"
    );

  const shapeRaw = admitClosedObject(
    req(raw, "r1cs_shape"),
    R1CS_SHAPE_KEYS,
    "manifest.r1cs_shape"
  );
  const r1csShape: Psr1ManifestR1csShape = {
    public_inputs: int(shapeRaw, "public_inputs"),
    private_inputs: int(shapeRaw, "private_inputs"),
    constraints: int(shapeRaw, "constraints"),
    wires: int(shapeRaw, "wires"),
    template_instances: int(shapeRaw, "template_instances"),
    curve: str(shapeRaw, "curve"),
  };
  if (
    r1csShape.public_inputs !== PSR1_LITE_V1_R1CS_SHAPE.public_inputs ||
    r1csShape.private_inputs !== PSR1_LITE_V1_R1CS_SHAPE.private_inputs ||
    r1csShape.constraints !== PSR1_LITE_V1_R1CS_SHAPE.constraints ||
    r1csShape.wires !== PSR1_LITE_V1_R1CS_SHAPE.wires ||
    r1csShape.template_instances !==
      PSR1_LITE_V1_R1CS_SHAPE.template_instances ||
    r1csShape.curve !== PSR1_LITE_V1_R1CS_SHAPE.curve
  )
    refuse(
      "MANIFEST_IDENTITY",
      "r1cs_shape does not equal the frozen B09 shape; a shape difference is " +
        "identity drift, not a recording detail"
    );

  const ptauCapacity = int(raw, "ptau_capacity_class");
  if (ptauCapacity < PSR1_LITE_V1_MIN_PTAU_CAPACITY)
    refuse(
      "PTAU_INADEQUATE",
      `ptau_capacity_class ${ptauCapacity} is below the frozen minimum adequate ` +
        `class 2^${PSR1_LITE_V1_MIN_PTAU_POWER} = ${PSR1_LITE_V1_MIN_PTAU_CAPACITY}; ` +
        `matching the constraint count alone is not the rule`
    );
  if (ptauCapacity < r1csShape.constraints)
    refuse(
      "PTAU_INADEQUATE",
      `ptau_capacity_class ${ptauCapacity} cannot support the ` +
        `${r1csShape.constraints} constraints being keyed`
    );

  const retention = str(raw, "proving_key_retention");
  if (retention !== "retained-active" && retention !== "retired")
    refuse(
      "MANIFEST_SHAPE",
      'proving_key_retention must be "retained-active" or "retired"'
    );

  const vkIcLength = int(raw, "vk_ic_length");
  if (vkIcLength !== PSR1_LITE_V1_VK_IC_LENGTH)
    refuse(
      "MANIFEST_IDENTITY",
      `vk_ic_length must be ${PSR1_LITE_V1_VK_IC_LENGTH} (the Groth16 constant term ` +
        `plus exactly one public input)`
    );

  // Snapshotted before any element is read, so validation and storage cannot see
  // two different arrays.
  const order = admitDenseArray(
    req(raw, "public_inputs_order"),
    PSR1_LITE_V1_PUBLIC_INPUTS_ORDER.length,
    "manifest.public_inputs_order"
  );
  const publicInputsOrder: string[] = [];
  for (let i = 0; i < order.length; i += 1) {
    const entry = order[i];
    if (
      typeof entry !== "string" ||
      entry !== PSR1_LITE_V1_PUBLIC_INPUTS_ORDER[i]
    )
      refuse(
        "MANIFEST_IDENTITY",
        `public_inputs_order[${i}] must be ` +
          `"${PSR1_LITE_V1_PUBLIC_INPUTS_ORDER[i]}"; the declared constant is the ` +
          `single source and the manifest only records it`
      );
    publicInputsOrder.push(entry);
  }

  const descriptorSchema = int(raw, "bound_descriptor_schema_version");
  if (descriptorSchema !== PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION)
    refuse(
      "MANIFEST_IDENTITY",
      `bound_descriptor_schema_version must be ` +
        `${PSR1_BOUND_DESCRIPTOR_SCHEMA_VERSION}`
    );

  const contributionHash = str(raw, "phase2_contribution_hash");
  if (!CONTRIBUTION_HEX.test(contributionHash))
    refuse(
      "MANIFEST_SHAPE",
      `phase2_contribution_hash must be exactly ` +
        `${PSR1_LITE_V1_CONTRIBUTION_HASH_HEX_CHARS} lowercase hex characters, the ` +
        `width snarkjs prints and all three keyed adapters record`
    );

  const manifest: Psr1ArtifactManifest = {
    schema_version: PSR1_LITE_V1_MANIFEST_SCHEMA_VERSION,
    circuit: PSR1_LITE_V1_CIRCUIT_NAME,
    relation_identifier: PSR1_LITE_V1_RELATION_IDENTIFIER,
    status: str(raw, "status"),
    audit_status: PSR1_LITE_V1_AUDIT_STATUS,
    deployment_scope: PSR1_LITE_V1_DEPLOYMENT_SCOPE,
    contract_encoding_version_b01: b01,
    relation_encoding_version_b02: b02,
    nem_hash_sha256: digest(raw, "nem_hash_sha256"),
    circuit_source_hash_sha256: circuitDigest,
    circom_version: PSR1_LITE_V1_CIRCOM_VERSION,
    circomlib_version: PSR1_LITE_V1_CIRCOMLIB_VERSION,
    snarkjs_version: PSR1_LITE_V1_SNARKJS_VERSION,
    wasm_hash_sha256: digest(raw, "wasm_hash_sha256"),
    r1cs_hash_sha256: digest(raw, "r1cs_hash_sha256"),
    r1cs_shape: Object.freeze(r1csShape),
    ptau_identity: str(raw, "ptau_identity"),
    ptau_source: str(raw, "ptau_source"),
    ptau_hash_sha256: digest(raw, "ptau_hash_sha256"),
    ptau_capacity_class: ptauCapacity,
    phase2_contribution_hash: contributionHash,
    proving_key_hash_sha256: digest(raw, "proving_key_hash_sha256"),
    proving_key_retention: retention,
    proving_key_storage_location: str(raw, "proving_key_storage_location"),
    verification_key_hash_sha256: digest(raw, "verification_key_hash_sha256"),
    vk_ic_length: vkIcLength,
    public_inputs_order: Object.freeze(publicInputsOrder),
    proof_encoding: PSR1_LITE_V1_PROOF_ENCODING,
    witness_builder_version: str(raw, "witness_builder_version"),
    retry_policy: PSR1_LITE_V1_RETRY_POLICY,
    bound_descriptor_schema_version: descriptorSchema,
    rust_module: PSR1_LITE_V1_RUST_MODULE,
    transcription_generator: PSR1_LITE_V1_TRANSCRIPTION_GENERATOR,
    generator_tool: PSR1_LITE_V1_GENERATOR_TOOL,
    notes: str(raw, "notes"),
    ...(Object.prototype.hasOwnProperty.call(raw, "generated_at")
      ? { generated_at: str(raw, "generated_at") }
      : {}),
  };

  return Object.freeze(manifest);
}

/** Read and admit a manifest from disk. */
export function loadPsr1ArtifactManifest(path: string): Psr1ArtifactManifest {
  let text: string;
  try {
    text = fs.readFileSync(path, "utf8");
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    refuse("MANIFEST_UNREADABLE", `cannot read ${path}: ${msg}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    refuse("MANIFEST_UNREADABLE", `invalid JSON in ${path}: ${msg}`);
  }
  return validatePsr1ArtifactManifest(parsed);
}

// ── Identity projection and comparison ────────────────────────────────────────

/** The SC-02 identity a sealed core carries, projected from the manifest. */
export function psr1ArtifactIdentityFromManifest(
  manifest: Psr1ArtifactManifest
): Psr1ArtifactIdentity {
  return Object.freeze({
    r1csHashSha256: manifest.r1cs_hash_sha256,
    wasmHashSha256: manifest.wasm_hash_sha256,
    provingKeyHashSha256: manifest.proving_key_hash_sha256,
    verificationKeyHashSha256: manifest.verification_key_hash_sha256,
    witnessBuilderVersion: manifest.witness_builder_version,
    manifestSchemaVersion: manifest.schema_version,
    snarkjsVersion: manifest.snarkjs_version,
  });
}

/** SHA-256 of a file's bytes, lowercase hex. */
export function sha256OfFile(path: string): string {
  let bytes: Buffer;
  try {
    bytes = fs.readFileSync(path);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    refuse("MANIFEST_UNREADABLE", `cannot read ${path}: ${msg}`);
  }
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

/** The artifact files an identity check can be run against. */
export interface Psr1ArtifactPaths {
  readonly circuitSource?: string;
  readonly r1cs?: string;
  readonly wasm?: string;
  readonly provingKey?: string;
  readonly verificationKey?: string;
  readonly ptau?: string;
}

/** One artifact's recorded-versus-observed digest comparison. */
export interface Psr1DigestComparison {
  readonly artifact: string;
  readonly recorded: string;
  readonly observed: string;
  readonly ok: boolean;
}

function recordedDigestFor(
  manifest: Psr1ArtifactManifest,
  artifact: string
): string {
  switch (artifact) {
    case "circuitSource":
      return manifest.circuit_source_hash_sha256;
    case "r1cs":
      return manifest.r1cs_hash_sha256;
    case "wasm":
      return manifest.wasm_hash_sha256;
    case "provingKey":
      return manifest.proving_key_hash_sha256;
    case "verificationKey":
      return manifest.verification_key_hash_sha256;
    case "ptau":
      return manifest.ptau_hash_sha256;
    default:
      return refuse(
        "MANIFEST_SHAPE",
        `${artifact} is not a recorded artifact identity`
      );
  }
}

/**
 * PARTIAL comparison: every artifact the caller SUPPLIED, against its recorded
 * digest. An omitted path is simply not compared.
 *
 * THIS IS NOT THE B10 READINESS GATE, and the name says so. Use
 * `assertPsr1FullArtifactSetDigests` for the proving/keying path, where an omitted
 * path must be a refusal rather than a silently skipped check — a complete preflight
 * must never pass because a required artifact was accidentally left out.
 */
export function comparePsr1ArtifactDigestsPartial(
  manifest: Psr1ArtifactManifest,
  paths: Psr1ArtifactPaths
): readonly Psr1DigestComparison[] {
  const rows: Psr1DigestComparison[] = [];
  const supplied = paths as Record<string, string | undefined>;
  for (let i = 0; i < PSR1_LITE_V1_REQUIRED_ARTIFACTS.length; i += 1) {
    const artifact = PSR1_LITE_V1_REQUIRED_ARTIFACTS[i];
    const path = supplied[artifact];
    if (path === undefined) continue;
    const recorded = recordedDigestFor(manifest, artifact);
    const observed = sha256OfFile(path);
    rows.push(
      Object.freeze({ artifact, recorded, observed, ok: observed === recorded })
    );
  }
  return Object.freeze(rows);
}

/** Refuse unless every SUPPLIED artifact matches its recorded digest. */
export function assertPsr1ArtifactDigestsPartial(
  manifest: Psr1ArtifactManifest,
  paths: Psr1ArtifactPaths
): void {
  const rows = comparePsr1ArtifactDigestsPartial(manifest, paths);
  for (let i = 0; i < rows.length; i += 1)
    if (!rows[i].ok)
      refuse(
        "ARTIFACT_DIGEST_MISMATCH",
        `${rows[i].artifact}: recorded ${rows[i].recorded}, observed ` +
          `${rows[i].observed}`
      );
}

/**
 * THE COMPLETE B10 ARTIFACT GATE.
 *
 * Every artifact in `PSR1_LITE_V1_REQUIRED_ARTIFACTS` must be supplied AND must
 * match its recorded digest. A missing path is `ARTIFACT_INCOMPLETE`, not a skipped
 * row: WG-BIND binds identity ahead of work, and a gate that can pass because a
 * check was omitted is not a gate.
 */
export function assertPsr1FullArtifactSetDigests(
  manifest: Psr1ArtifactManifest,
  paths: Psr1ArtifactPaths
): readonly Psr1DigestComparison[] {
  const supplied = paths as Record<string, string | undefined>;
  const missing: string[] = [];
  for (let i = 0; i < PSR1_LITE_V1_REQUIRED_ARTIFACTS.length; i += 1)
    if (supplied[PSR1_LITE_V1_REQUIRED_ARTIFACTS[i]] === undefined)
      missing.push(PSR1_LITE_V1_REQUIRED_ARTIFACTS[i]);
  if (missing.length > 0)
    refuse(
      "ARTIFACT_INCOMPLETE",
      `the complete artifact gate requires every recorded artifact; missing: ` +
        `${missing.join(", ")}`
    );
  const rows = comparePsr1ArtifactDigestsPartial(manifest, paths);
  if (rows.length !== PSR1_LITE_V1_REQUIRED_ARTIFACTS.length)
    refuse(
      "ARTIFACT_INCOMPLETE",
      `the complete artifact gate compared ${rows.length} artifacts, expected ` +
        `${PSR1_LITE_V1_REQUIRED_ARTIFACTS.length}`
    );
  for (let i = 0; i < rows.length; i += 1)
    if (!rows[i].ok)
      refuse(
        "ARTIFACT_DIGEST_MISMATCH",
        `${rows[i].artifact}: recorded ${rows[i].recorded}, observed ` +
          `${rows[i].observed}`
      );
  return rows;
}

// ── VK readiness ──────────────────────────────────────────────────────────────

/** The VK shape check: `nPublic = 1`, `IC.length = 2`, groth16 over bn128. */
export interface Psr1VkShapeReport {
  readonly protocolOk: boolean;
  readonly curveOk: boolean;
  readonly nPublic: unknown;
  readonly icLength: number;
  readonly ok: boolean;
}

/**
 * Inspect a parsed `verification_key.json` against the PSR-1 pinned shape.
 *
 * SNAPSHOTTED, LIKE EVERY OTHER ADMISSION HERE. The four fields this gate owns are
 * read exactly once through their descriptors, and every line below reads only those
 * locals. Reading the object twice would let a value that changes between reads
 * produce a report whose parts disagree with its own verdict — a `protocolOk: false`
 * beside an `ok: true` that the assert helper would then trust.
 *
 * THIS IS THE SHAPE GATE ONLY. It does not validate the verification key's
 * cryptographic content; byte-level identity remains the separate authority of the
 * recorded `verification_key_hash_sha256`.
 *
 * `IC.length = 2` is checkable only after a REAL VK exists, which is why it is a B10
 * completion condition rather than a precondition — and why no placeholder or
 * fabricated `IC` array may ever be created to satisfy it (VK-07, VK-08, §28.1).
 */
export function inspectPsr1VkShape(vk: unknown): Psr1VkShapeReport {
  if (vk === null || typeof vk !== "object" || Array.isArray(vk))
    refuse("VK_SHAPE", "the verification key must be a JSON object");

  const protocol = ownDataValue(vk as object, "protocol");
  const curve = ownDataValue(vk as object, "curve");
  const nPublic = ownDataValue(vk as object, "nPublic");
  const ic = ownDataValue(vk as object, "IC");

  let icLength = -1;
  if (Array.isArray(ic)) {
    const len = ownDataValue(ic as object, "length");
    if (typeof len === "number" && Number.isSafeInteger(len)) icLength = len;
  }

  const protocolOk = protocol === "groth16";
  const curveOk = curve === "bn128";
  const nPublicOk = nPublic === PSR1_LITE_V1_PUBLIC_INPUT_COUNT;
  const icOk = icLength === PSR1_LITE_V1_VK_IC_LENGTH;

  return Object.freeze({
    protocolOk,
    curveOk,
    nPublic,
    icLength,
    ok: protocolOk && curveOk && nPublicOk && icOk,
  });
}

/**
 * Refuse a VK that is not exactly the PSR-1 shape.
 *
 * The message is built from the REPORT, never from a second read of `vk`.
 */
export function assertPsr1VkShape(vk: unknown): void {
  const report = inspectPsr1VkShape(vk);
  if (!report.ok)
    refuse(
      "VK_SHAPE",
      `the verification key must be groth16 over bn128 with nPublic = ` +
        `${PSR1_LITE_V1_PUBLIC_INPUT_COUNT} and IC.length = ` +
        `${PSR1_LITE_V1_VK_IC_LENGTH}; observed protocolOk=${report.protocolOk} ` +
        `curveOk=${report.curveOk} nPublic=${String(report.nPublic)} ` +
        `IC.length=${report.icLength}`
    );
}

// ── Proving-key retention (HIGH-04: ZK-R2, VK-12, P-17) ───────────────────────

/** The outcome of the active-proving-key availability gate. */
export interface Psr1ProvingKeyReport {
  readonly retention: Psr1ProvingKeyRetention;
  /**
   * The path the gate inspected: an explicit `provingKeyPath` verbatim, otherwise the
   * recorded location resolved by `provingKeyPathFromRecord`. A retirement inspects
   * nothing and reports the location exactly as recorded.
   */
  readonly location: string;
  readonly present: boolean;
  readonly digestOk: boolean;
  readonly usable: boolean;
}

/**
 * The recorded `proving_key_storage_location` as an absolute filesystem path.
 *
 * `~/` IS THE OPERATOR'S HOME, NOT A DIRECTORY NAMED `~`. §27.2 ZK-R1 and §32 state the
 * store shape as `~/.local/share/cirrus/zk_artifacts/…`, and F-08 records it that way so
 * a committed manifest names no one machine's home. The prefix is resolved here, once,
 * through `os.homedir()` — the resolver the repository's other consumers of this store
 * use — and never by a shell. An absolute record is returned as recorded.
 *
 * FAILS CLOSED. Anything else is refused rather than read against the working
 * directory, which may be the repository: a relative record, `~` alone or `~user/…`
 * (whose expansion this gate does not own), and a home directory that cannot be
 * determined or is not absolute. What is resolved is still only a location; ZK-R2's
 * digest comparison decides whether the file there is the key.
 */
function provingKeyPathFromRecord(recorded: string): string {
  if (recorded.startsWith("/")) return recorded;
  if (!recorded.startsWith("~/"))
    refuse(
      "PROVING_KEY_UNAVAILABLE",
      `the recorded proving_key_storage_location ${recorded} is neither absolute nor ` +
        `home-relative (~/); it is not resolved against the working directory, and ` +
        `this state fails closed`
    );
  let home: string;
  try {
    home = os.homedir();
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    refuse(
      "PROVING_KEY_UNAVAILABLE",
      `the recorded proving_key_storage_location ${recorded} is home-relative and ` +
        `the home directory cannot be determined: ${msg}`
    );
  }
  if (!home.startsWith("/"))
    refuse(
      "PROVING_KEY_UNAVAILABLE",
      `the recorded proving_key_storage_location ${recorded} is home-relative and ` +
        `the home directory "${home}" is not an absolute path; this state fails closed`
    );
  return `${home.replace(/\/+$/, "")}/${recorded.slice(2)}`;
}

/**
 * ZK-R2 / P-17 / VK-12 — an ACTIVE VK requires an available, digest-verified
 * proving key.
 *
 * The contribution entropy is deliberately never stored, so a final zkey is NOT
 * reproducible from its inputs: discarding it does not reduce convenience, it ends
 * the ability to produce any further proof verifiable by the committed VK.
 * Committing a VK whose proving key is gone therefore produces a verifier for
 * statements nobody can prove, and this gate is what refuses that state.
 *
 * A manifest recording `"retired"` is a RECORDED RETIREMENT, not a missing key, and
 * is reported as such — but a retired set is not usable for new attempts either.
 *
 * An explicit `provingKeyPath` is inspected verbatim. Without one, the recorded location
 * is inspected through `provingKeyPathFromRecord`, which refuses a location it cannot
 * resolve rather than report on a different one.
 */
export function inspectPsr1ProvingKey(
  manifest: Psr1ArtifactManifest,
  provingKeyPath: string | undefined
): Psr1ProvingKeyReport {
  const retention = manifest.proving_key_retention;
  if (retention === "retired")
    return Object.freeze({
      retention,
      location: manifest.proving_key_storage_location,
      present: false,
      digestOk: false,
      usable: false,
    });

  const path =
    provingKeyPath ??
    provingKeyPathFromRecord(manifest.proving_key_storage_location);
  let present = false;
  let digestOk = false;
  try {
    present = fs.existsSync(path) && fs.statSync(path).isFile();
  } catch {
    present = false;
  }
  if (present) {
    try {
      digestOk = sha256OfFile(path) === manifest.proving_key_hash_sha256;
    } catch {
      digestOk = false;
    }
  }
  return Object.freeze({
    retention,
    location: path,
    present,
    digestOk,
    usable: present && digestOk,
  });
}

/** Refuse unless an active proving key is present and digest-verified. */
export function assertPsr1ActiveProvingKeyUsable(
  manifest: Psr1ArtifactManifest,
  provingKeyPath?: string
): void {
  const report = inspectPsr1ProvingKey(manifest, provingKeyPath);
  if (report.retention === "retired")
    refuse(
      "PROVING_KEY_UNAVAILABLE",
      "the manifest records the proving key as retired; a retired artifact set is " +
        "not usable for new attempts and requires an explicit re-key"
    );
  if (!report.present)
    refuse(
      "PROVING_KEY_UNAVAILABLE",
      `the manifest records proving_key_retention "retained-active" but no proving ` +
        `key is present at ${report.location}; retention is required while the VK ` +
        `is active and this state fails closed`
    );
  if (!report.digestOk)
    refuse(
      "PROVING_KEY_UNAVAILABLE",
      `the proving key at ${report.location} does not match the recorded ` +
        `proving_key_hash_sha256 ${manifest.proving_key_hash_sha256}`
    );
}
