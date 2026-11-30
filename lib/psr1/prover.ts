// PSR-1 Lite V1 — B10 prover: the one proving boundary.
//
// THE PROVER IS NOT A SEMANTIC AUTHORITY (PV-00).
//   It may REFUSE malformed or incompatible input. It may NOT reinterpret PSR-1,
//   repair a witness, re-derive a leaf, adjust a public input, or decide
//   satisfiability. An unsatisfiable witness is snarkjs's refusal to report, not
//   this wrapper's to diagnose.
//
// THE SOLE PSR-1 PROVER OWNER. There is no `scripts/psr1_prove.ts` and no second
// proving path: no adapter in this repository has a per-adapter prove script, and
// the precedent adapter proved through the snarkjs CLI. The keying and proving
// WORKFLOW is driven by the runbook CLI plus the §33 preflight script; this library
// entry is where a proof is actually produced (§18.1, §34.8 OW-6).
//
// NO LIFECYCLE SURFACE (PV-16, PV-18). This module exposes no retransmission, no
// envelope refresh, no rebuild, no record mutation and no CAS write. It never calls
// the RNG, never resamples `e`, and never rebuilds on a TID collision. It proves ONE
// fresh construction handed to it. `lib/psr1/attempt_lifecycle.ts` owns Policy C,
// and this file does not import it.
//
//   THERE IS NO `reproveSameAttemptForRetry`. Re-proving the same semantic witness
//   produces a DIFFERENT proof instance, so it is not the Policy-C retransmission
//   operation and no path here may be called one.
//
// NOT B12. No Solana instruction is built, no account meta is chosen, no transaction
// is serialized or submitted, and no verifier-program integration happens here.
//
// THE PUBLIC-INPUT TRUST BOUNDARY, WHICH IS THE POINT OF THIS FILE.
//   The caller does not get to say what the proof proved. This module takes the RAW
//   `public.json` that the proving operation itself wrote, runs it through F-02's
//   `normalizePsr1V1PublicJson` — which refuses any arity but one, and any
//   non-canonical or malformed decimal — and compares the result against the
//   HOST-COMPUTED `BIND` that F-01 produced from the 27 leaves. A caller-supplied
//   normalized vector, a caller-supplied `[BIND]`, caller-supplied encoded proof
//   bytes and caller-supplied artifact identities are all REFUSED BY CONSTRUCTION:
//   none of them is a parameter. Every identity is re-derived from artifact bytes or
//   from an accepted producer.
//
// ONE CANONICAL PROOF SOURCE. This module hands snarkjs's own `proof.json` to F-14,
// which derives the 64/128/64 encoded triple from it and seals both. No Solana proof
// bytes are produced here, and no proof-shape semantics are duplicated: protocol,
// curve, affine `z`, `Fq` membership and the encoded widths are all F-14's
// admission, through the repository's single encoder.
//
// ONE EXECUTABLE, RESOLVED FROM THIS REPOSITORY'S OWN DEPENDENCY.
//   The caller does not name the prover, because a caller-selected directory that
//   is merely self-consistent proves nothing: a fake can carry the right `name` and
//   `version` in its own `package.json` and any bytes at all in its `bin`. This
//   module therefore RESOLVES `snarkjs` through Node's resolver from a FIXED MODULE
//   ANCHOR — this file's own location — so it finds the installation F-12 pinned in
//   `package.json` and `package-lock.json`, and not a path someone passed in, not
//   whatever the working directory offers, and not a global install.
//
//   Resolution LOCATES the package; it does not execute it. From the resolved entry
//   this module walks to the owning package boundary, reads that package's own
//   `package.json`, requires `name === "snarkjs"` and the exact pinned version, and
//   derives the CLI from its `bin` entry; the CLI must resolve inside that same
//   package root. EVERY snarkjs step — witness calculation, prove and verify — then
//   runs that one derived executable.
//
//   F-12'S PIN IS THE DEPENDENCY AUTHORITY, and this module adds no second
//   package-integrity scheme: no binary digest constant, no manifest field. If the
//   dependency is not installed, this fails closed with PROVER_TOOLCHAIN_IDENTITY —
//   never `npx`, never a `PATH` lookup, never a global installation, never a
//   downloaded tarball, never an alternate version.
//
//   NO UNAUTHENTICATED EXECUTABLE IS RUN. In particular the circom-generated
//   `generate_witness.js` is NOT used: it is executable code, no manifest digest
//   covers it, and the recorded wasm digest does not authenticate it. Stage 2 runs
//   through the pinned CLI's own `wtns calculate` against the DIGEST-BOUND wasm, so
//   the only code this module executes is the package it has just authenticated.
//
// ARTIFACT IDENTITY IS BOUND BEFORE EXPENSIVE WORK (WG-BIND, PV-11, PV-12, PV-13).
//   NEM §14.4: "END-TO-END PROOF FAILURE AFTER DRIFT IS EXPLICITLY NOT AN ADEQUATE
//   SOURCE-PARITY GUARD." Identity is checked ahead of proving, not inferred from a
//   later failure.
//
// RUNTIME PROVING IS NOT PREFLIGHT, AND THIS FILE IS NOT F-05.
//   The artifacts a PROOF needs are the circuit source, the R1CS, the wasm, the
//   final zkey and the verification key. The ptau is NOT among them: §17.1's
//   WG-BIND list does not name it, §18's PV-03/PV-04 name the R1CS and the proving
//   key, and ptau adequacy is §33 P-11 — a keying-time gate that runs once, in the
//   preflight, against the artifact being keyed. Requiring a ptau on every proof
//   would import a keying prerequisite into the proving path that the contract does
//   not put there. This module therefore uses F-04's PARTIAL comparator over an
//   EXPLICIT runtime set and asserts the row count, so an omitted path refuses
//   rather than silently reducing the check.
//
// ADMISSION TAKES A SNAPSHOT. The options and the artifact-path record are inspected
// once through their property descriptors and copied into fresh null-prototype
// objects; the caller's objects are never read again. The values this module uses
// from the F-01 attempt are likewise captured once into locals. F-01 remains the
// authoritative witness producer — nothing here re-validates or reinterprets its
// witness schema.
//
// AN ATTEMPT IS PROVED ONLY IF F-01 BUILT THAT VERY OBJECT (PD-04). A construction
// product's SHAPE proves nothing about where it came from: a spread copy, a clone or
// a hand-assembled object can carry every field of a genuine attempt with an old `e`
// and changed bound material, and the circuit cannot see across attempts. So after
// the three attempt-identity rows — which keep their own identity-naming refusals —
// and before any artifact is hashed, the CALLER'S object, not the captured view, is
// checked with F-01's `psr1IsConstructedAttempt`.
//
// SECRETS.
//   The F-01 `circomInput` contains `sk` and `e`, because they are two of the 135
//   private signals. This module writes it to a mode-0600 file inside a mode-0700
//   scratch directory, feeds it to the bound calculator, and removes it together
//   with the `.wtns` on success and on every failure alike. It is never logged,
//   never returned, never serialized into a diagnostic and never sealed: F-14's
//   closed schema has no field that could hold it.
//
//   SUBPROCESS OUTPUT IS DELIBERATELY NOT PROPAGATED into refusals, and there is no
//   debug opt-in that would change that. A prover's stdout/stderr is not a
//   controlled surface, and the only way to guarantee no witness content reaches an
//   error is never to copy it there. Refusals carry the step, the exit status and
//   non-secret identity context.
//
//   REMOVAL IS OBSERVED, NOT ASSUMED. Overwrite-before-unlink is a BEST EFFORT and
//   is not filesystem zeroization: a journaling filesystem, a copy-on-write snapshot
//   or wear-levelled flash may retain the old blocks, and the in-process `bigint`s
//   cannot be overwritten at all. What this module does guarantee is that it will
//   not report success while a secret-bearing file is still there — if `input.json`
//   or `witness.wtns` could not be removed, the call fails closed even though the
//   proof verified.

import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawnSync } from "child_process";
import { createRequire } from "module";

import {
  PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256,
  PSR1_LITE_V1_SNARKJS_VERSION,
  Psr1ArtifactManifest,
  Psr1ArtifactPaths,
  assertPsr1ActiveProvingKeyUsable,
  assertPsr1ArtifactDigestsPartial,
  comparePsr1ArtifactDigestsPartial,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
} from "./artifact_manifest";
import {
  assertPsr1V1PublicInputMatchesBind,
  normalizePsr1V1PublicJson,
} from "./public_inputs";
import { Psr1SubmissionCore, sealPsr1SubmissionCore } from "./submission_core";
import { Psr1ConstructedAttempt, psr1IsConstructedAttempt } from "./witness";

// ── The runtime artifact set ──────────────────────────────────────────────────

/**
 * The artifacts a PROOF requires, by their F-04 digest-field names.
 *
 * Deliberately WITHOUT the ptau: see the header. Every one of these must be supplied
 * and must match its recorded digest before any proving work begins.
 */
export const PSR1_PROVER_RUNTIME_ARTIFACTS: readonly string[] = Object.freeze([
  "circuitSource",
  "r1cs",
  "wasm",
  "provingKey",
  "verificationKey",
]);

/** The snarkjs package name this module will execute, and nothing else. */
export const PSR1_PROVER_SNARKJS_PACKAGE_NAME = "snarkjs";

// ── Refusals ──────────────────────────────────────────────────────────────────

/**
 * The refusal classes THIS module raises.
 *
 * It raises none that another accepted owner already owns: an artifact digest or
 * retention failure is F-04's `Psr1ManifestError`, and a public-input arity,
 * encoding, canonicality or BIND-mismatch failure is F-02's `Psr1PublicInputError`.
 * Re-labelling those would report the wrong owner for the refusal.
 */
export type Psr1ProverRefusal =
  /** The options did not describe a usable proving invocation. */
  | "PROVER_INVOCATION"
  /** The snarkjs install is absent, is not snarkjs, or is not the pinned version. */
  | "PROVER_TOOLCHAIN_IDENTITY"
  /** A bound artifact is absent, or the attempt and manifest disagree. */
  | "PROVER_ARTIFACT_BINDING"
  /** Stage-2 witness calculation failed, or produced no witness. */
  | "PROVER_WITNESS_GENERATION"
  /** `groth16 prove` failed. */
  | "PROVER_PROOF_GENERATION"
  /** `proof.json` or `public.json` was absent or unparseable. */
  | "PROVER_OUTPUT_SHAPE"
  /** `groth16 verify` did not accept the generated proof. */
  | "PROVER_VERIFICATION_FAILED"
  /** A secret-bearing transient file could not be removed. */
  | "PROVER_CLEANUP_FAILED";

export class Psr1ProverError extends Error {
  readonly cause: Psr1ProverRefusal;

  constructor(cause: Psr1ProverRefusal, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1ProverError";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1ProverError.prototype);
  }
}

function refuse(cause: Psr1ProverRefusal, detail: string): never {
  throw new Psr1ProverError(cause, detail);
}

// ── Closed, snapshotting admission ────────────────────────────────────────────
//
// The same discipline F-04 and F-14 apply, for the same reason: validating a
// caller's object and then reading it again is a read-order hazard. Each own
// property is inspected once through its descriptor and copied into a fresh
// null-prototype record, and the caller's object is never read again.

function admitClosedSnapshot(
  value: unknown,
  allowed: readonly string[],
  what: string
): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    refuse("PROVER_INVOCATION", `${what} must be a plain object`);
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null)
    refuse(
      "PROVER_INVOCATION",
      `${what} must be a plain object; an exotic or class prototype is refused`
    );

  const snapshot: Record<string, unknown> = Object.create(null);
  const keys = Reflect.ownKeys(value as object);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i];
    if (typeof key === "symbol")
      refuse(
        "PROVER_INVOCATION",
        `${what} carries a symbol-keyed property; the proving invocation is closed`
      );
    if (!allowed.includes(key as string))
      refuse(
        "PROVER_INVOCATION",
        `${what}.${String(key)} is not a declared option; the invocation is ` +
          `closed so nothing can be smuggled past the identity gates`
      );
    const descriptor = Object.getOwnPropertyDescriptor(value as object, key);
    if (descriptor === undefined || !("value" in descriptor))
      refuse(
        "PROVER_INVOCATION",
        `${what}.${String(
          key
        )} must be an own data property; an accessor is refused`
      );
    snapshot[key as string] = descriptor.value;
  }
  return snapshot;
}

function requiredPath(
  raw: Record<string, unknown>,
  key: string,
  what: string
): string {
  const v = raw[key];
  if (typeof v !== "string" || v.length === 0)
    refuse(
      "PROVER_INVOCATION",
      `${what}.${key} must be a non-empty path; there is no default for a ` +
        `security-relevant artifact location`
    );
  return v;
}

// ── Invocation ────────────────────────────────────────────────────────────────

/** The artifact file locations. Paths only; every identity is re-derived from bytes. */
export interface Psr1ProverArtifactPaths {
  /** `circuits/PSR1_RELATION_V1.circom`. */
  readonly circuitSource: string;
  /** The compiled R1CS. */
  readonly r1cs: string;
  /** The compiled witness-calculator wasm, fed to `wtns calculate`. */
  readonly wasm: string;
  /** The FINAL contributed zkey. */
  readonly provingKey: string;
  /** The exported `verification_key.json`. */
  readonly verificationKey: string;
}

/**
 * Everything the prover needs. No identity claim, no normalized public vector, no
 * encoded proof, no `e` and NO EXECUTABLE OR TOOLCHAIN PATH appears here, because
 * none of those may come from a caller. The prover is resolved from this
 * repository's own pinned dependency.
 */
export interface Psr1ProveOptions {
  /** The deep-frozen F-01 construction product, consumed as authoritative. */
  readonly attempt: Psr1ConstructedAttempt;
  /** The §31 manifest instance. */
  readonly manifestPath: string;
  readonly artifacts: Psr1ProverArtifactPaths;
  /** Where transient witness/proof files live. Defaults to an OS temp directory. */
  readonly scratchDir?: string;
}

const OPTION_KEYS: readonly string[] = Object.freeze([
  "attempt",
  "manifestPath",
  "artifacts",
  "scratchDir",
]);

const ARTIFACT_PATH_KEYS: readonly string[] = Object.freeze([
  "circuitSource",
  "r1cs",
  "wasm",
  "provingKey",
  "verificationKey",
]);

// ── File presence, with the failure owner the caller will need ────────────────

function isFile(p: string): boolean {
  try {
    return fs.existsSync(p) && fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

function requireToolchainFile(p: string, what: string): void {
  if (!isFile(p))
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      `${what} is not present in the supplied snarkjs package root`
    );
}

function requireArtifactFile(p: string, what: string): void {
  if (!isFile(p))
    refuse(
      "PROVER_ARTIFACT_BINDING",
      `${what} is not present at its supplied location; proving does not proceed ` +
        `on a missing artifact`
    );
}

// ── Subprocess boundary ───────────────────────────────────────────────────────

/**
 * Run one toolchain step, following the repository's `spawnSync` precedent.
 *
 * NEITHER STDOUT NOR STDERR LEAVES THIS FUNCTION. They are piped so they do not
 * reach the terminal, and they are not returned: a prover's output is not a
 * controlled surface, and the only way to guarantee no witness content reaches a
 * refusal is never to carry it there. There is no debug switch that changes this.
 */
function runStatus(cmd: string, args: readonly string[]): number {
  const result = spawnSync(cmd, args.slice(), {
    encoding: "utf-8",
    stdio: "pipe",
  });
  if (result.error !== undefined && result.error !== null)
    refuse("PROVER_INVOCATION", "a toolchain step could not be executed");
  return result.status ?? -1;
}

// ── The gates that run BEFORE any proving work ────────────────────────────────

/** The one authenticated executable this module will run. */
interface BoundToolchain {
  readonly cli: string;
}

/**
 * The nearest owning package boundary for a resolved module file.
 *
 * Node's package semantics are that the NEAREST `package.json` above a file owns
 * it, so the first one found is the one that must say `snarkjs`. Continuing past a
 * different package's manifest would let a file vendored inside some other package
 * be presented as the pinned prover.
 */
function owningPackageRoot(entryFile: string): string {
  let dir: string;
  try {
    dir = path.dirname(fs.realpathSync(entryFile));
  } catch {
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      "the resolved snarkjs entry point does not resolve on disk"
    );
  }
  for (;;) {
    const candidate = path.join(dir, "package.json");
    if (isFile(candidate)) return dir;
    const parent = path.dirname(dir);
    if (parent === dir)
      refuse(
        "PROVER_TOOLCHAIN_IDENTITY",
        "the resolved snarkjs entry point has no owning package manifest"
      );
    dir = parent;
  }
}

/**
 * Resolve and authenticate THIS REPOSITORY'S pinned snarkjs, and derive its CLI
 * (PV-05).
 *
 * The anchor is `__filename` — this module's own location — so resolution climbs
 * the project's `node_modules`, exactly as an ordinary `require("snarkjs")` from
 * this file would. It takes no caller input and does not consult the working
 * directory, `PATH`, or any global installation. `resolve` locates the package
 * without executing it.
 *
 * The pin and the randomized-proof property stand or fall together, so the version
 * is read from the resolved install's own manifest. The executable comes from that
 * same manifest's `bin` entry rather than being named anywhere, and it must resolve
 * inside the package root — so a `bin` pointing outside, or a symlink escaping the
 * package, is refused rather than executed.
 */
function bindToolchain(): BoundToolchain {
  let entry: string;
  try {
    entry = createRequire(__filename).resolve(PSR1_PROVER_SNARKJS_PACKAGE_NAME);
  } catch {
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      `${PSR1_PROVER_SNARKJS_PACKAGE_NAME} is not resolvable from this module; the ` +
        `pinned dependency is not installed, and there is no fallback to a global ` +
        `installation, a PATH lookup or any other copy`
    );
  }

  const rootReal = owningPackageRoot(entry);
  const pkgJsonPath = path.join(rootReal, "package.json");

  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as Record<
      string,
      unknown
    >;
  } catch {
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      "the resolved snarkjs package.json is unreadable or is not JSON"
    );
  }

  if (pkg.name !== PSR1_PROVER_SNARKJS_PACKAGE_NAME)
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      `the package owning the resolved entry declares name ${String(
        pkg.name
      )}, ` + `not ${PSR1_PROVER_SNARKJS_PACKAGE_NAME}`
    );
  if (pkg.version !== PSR1_LITE_V1_SNARKJS_VERSION)
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      `snarkjs must be exactly ${PSR1_LITE_V1_SNARKJS_VERSION}, the installed ` +
        `dependency reports ${String(pkg.version)}`
    );

  const bin = pkg.bin;
  let relativeCli: string | undefined;
  if (typeof bin === "string") relativeCli = bin;
  else if (bin !== null && typeof bin === "object") {
    const named = (bin as Record<string, unknown>)[
      PSR1_PROVER_SNARKJS_PACKAGE_NAME
    ];
    if (typeof named === "string") relativeCli = named;
  }
  if (relativeCli === undefined || relativeCli.length === 0)
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      "the resolved snarkjs package declares no usable bin entry to derive the CLI"
    );

  const cliCandidate = path.resolve(rootReal, relativeCli);
  requireToolchainFile(
    cliCandidate,
    "the snarkjs CLI named by the package bin"
  );

  let cliReal: string;
  try {
    cliReal = fs.realpathSync(cliCandidate);
  } catch {
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      "the derived snarkjs CLI does not resolve"
    );
  }
  if (cliReal !== rootReal && !cliReal.startsWith(rootReal + path.sep))
    refuse(
      "PROVER_TOOLCHAIN_IDENTITY",
      "the derived snarkjs CLI resolves outside its own package root"
    );

  return { cli: cliReal };
}

/** The values F-03 reads from the attempt, captured exactly once. */
interface AttemptView {
  readonly bind: bigint;
  readonly circomInput: unknown;
  readonly leaves: readonly bigint[];
  readonly ciphertexts: readonly (readonly bigint[] | null)[];
  readonly circuitSourceHashSha256: string;
  readonly witnessBuilderVersion: string;
}

/**
 * Capture the attempt's top-level values once.
 *
 * This is NOT a second witness validator: the nested witness schema is F-01's, and
 * nothing here reinterprets it. Only the shapes this module itself consumes are
 * checked, and only the captured locals are used afterwards.
 */
function captureAttempt(value: unknown): AttemptView {
  if (value === null || typeof value !== "object")
    refuse(
      "PROVER_INVOCATION",
      "options.attempt must be a constructed attempt produced by the witness builder"
    );
  const a = value as Psr1ConstructedAttempt;
  const bind = a.bind;
  const circomInput = a.circomInput;
  const leaves = a.leaves;
  const ciphertexts = a.ciphertexts;
  const circuitSourceHashSha256 = a.circuitSourceHashSha256;
  const witnessBuilderVersion = a.witnessBuilderVersion;
  if (
    typeof bind !== "bigint" ||
    circomInput === null ||
    typeof circomInput !== "object" ||
    !Array.isArray(leaves) ||
    !Array.isArray(ciphertexts) ||
    typeof circuitSourceHashSha256 !== "string" ||
    typeof witnessBuilderVersion !== "string"
  )
    refuse(
      "PROVER_INVOCATION",
      "options.attempt is not shaped like a witness-builder construction product"
    );
  return {
    bind,
    circomInput,
    leaves,
    ciphertexts,
    circuitSourceHashSha256,
    witnessBuilderVersion,
  };
}

/**
 * Bind every runtime artifact identity (WG-BIND, PV-03, PV-04, PV-12, PV-13).
 *
 * The manifest has already been admitted by F-04, which pins the circuit digest, the
 * three tool versions, the R1CS shape, the encoding versions, the public-input
 * order, `IC.length`, the retry policy and the descriptor schema version. What
 * remains is to confirm that the FILES on disk are the ones it records, that the
 * attempt was built against the same circuit, that F-01 built that very attempt
 * object, and that the active proving key is actually retrievable.
 */
function bindArtifacts(
  manifest: Psr1ArtifactManifest,
  attempt: AttemptView,
  suppliedAttempt: unknown,
  artifacts: Psr1ProverArtifactPaths
): void {
  const supplied = artifacts as unknown as Record<string, string>;
  for (let i = 0; i < ARTIFACT_PATH_KEYS.length; i += 1)
    requireArtifactFile(
      supplied[ARTIFACT_PATH_KEYS[i]],
      `the ${ARTIFACT_PATH_KEYS[i]} artifact`
    );

  // The attempt's own circuit identity, the manifest's, and the frozen constant must
  // all agree before the compiled artifacts are even hashed.
  if (attempt.circuitSourceHashSha256 !== PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256)
    refuse(
      "PROVER_ARTIFACT_BINDING",
      `the constructed attempt cites circuit ${attempt.circuitSourceHashSha256} ` +
        `and this build is frozen at ${PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256}`
    );
  if (manifest.circuit_source_hash_sha256 !== attempt.circuitSourceHashSha256)
    refuse(
      "PROVER_ARTIFACT_BINDING",
      `the manifest records circuit ${manifest.circuit_source_hash_sha256} and the ` +
        `constructed attempt cites ${attempt.circuitSourceHashSha256}`
    );

  // WG-BIND's witness-builder row. F-04 cannot assert this without importing F-01,
  // so the two consumers that may import both — this module and the preflight — do.
  if (manifest.witness_builder_version !== attempt.witnessBuilderVersion)
    refuse(
      "PROVER_ARTIFACT_BINDING",
      `the manifest records witness_builder_version ` +
        `${manifest.witness_builder_version} and the attempt was emitted by ` +
        `${attempt.witnessBuilderVersion}`
    );

  // PD-04 — provenance, after the identity rows and before any artifact is hashed.
  // Asked of the caller's own object: membership is identity, and the captured view
  // is a fresh object.
  if (!psr1IsConstructedAttempt(suppliedAttempt))
    refuse(
      "PROVER_INVOCATION",
      "options.attempt is not an attempt this process's witness builder " +
        "constructed; a copy or a hand-assembled construction product is refused " +
        "before any artifact or proving work"
    );

  // The RUNTIME artifact set, explicitly enumerated, digest-compared, and
  // row-counted so an omitted path cannot silently shrink the gate.
  const runtimePaths: Psr1ArtifactPaths = {
    circuitSource: artifacts.circuitSource,
    r1cs: artifacts.r1cs,
    wasm: artifacts.wasm,
    provingKey: artifacts.provingKey,
    verificationKey: artifacts.verificationKey,
  };
  const rows = comparePsr1ArtifactDigestsPartial(manifest, runtimePaths);
  if (rows.length !== PSR1_PROVER_RUNTIME_ARTIFACTS.length)
    refuse(
      "PROVER_ARTIFACT_BINDING",
      `the runtime artifact gate compared ${rows.length} artifacts, expected ` +
        `${PSR1_PROVER_RUNTIME_ARTIFACTS.length}`
    );
  assertPsr1ArtifactDigestsPartial(manifest, runtimePaths);

  // PV-04 / ZK-R2 / VK-12: an active VK requires an available, digest-verified
  // proving key. A retired artifact set is refused here, not discovered mid-proof.
  assertPsr1ActiveProvingKeyUsable(manifest, artifacts.provingKey);
}

// ── Scratch handling ──────────────────────────────────────────────────────────

interface Scratch {
  readonly dir: string;
  readonly input: string;
  readonly witness: string;
  readonly proof: string;
  readonly public: string;
}

/** The transient files that carry secret-equivalent material. */
const SECRET_BEARING: readonly ("input" | "witness")[] = Object.freeze([
  "input",
  "witness",
]);

function makeScratch(base: string | undefined): Scratch {
  const root = base ?? os.tmpdir();
  let dir: string;
  try {
    dir = fs.mkdtempSync(path.join(root, "psr1-prove-"));
    fs.chmodSync(dir, 0o700);
  } catch {
    refuse(
      "PROVER_INVOCATION",
      "a private scratch directory for the transient witness could not be created"
    );
  }
  return {
    dir,
    input: path.join(dir, "input.json"),
    witness: path.join(dir, "witness.wtns"),
    proof: path.join(dir, "proof.json"),
    public: path.join(dir, "public.json"),
  };
}

/**
 * Overwrite and remove one transient file. Returns `true` only when the file is
 * OBSERVED to be gone afterwards.
 *
 * The overwrite is a BEST EFFORT and is not filesystem zeroization; the removal is
 * what this function reports on.
 */
function shred(p: string): boolean {
  try {
    if (!fs.existsSync(p)) return true;
    const size = fs.statSync(p).size;
    if (size > 0) fs.writeFileSync(p, Buffer.alloc(size, 0), { mode: 0o600 });
    fs.unlinkSync(p);
  } catch {
    // Fall through to the observation below rather than trusting the exception.
  }
  try {
    return !fs.existsSync(p);
  } catch {
    return false;
  }
}

/**
 * Attempt cleanup of EVERY transient file, whatever happens to any one of them, and
 * report which secret-bearing ones survived.
 *
 * One failure must not prevent the remaining removals: a prover that gave up after
 * the first error would leave more behind, not less.
 */
function disposeScratch(scratch: Scratch): readonly string[] {
  const remaining: string[] = [];
  const names: readonly ("input" | "witness" | "proof" | "public")[] = [
    "input",
    "witness",
    "proof",
    "public",
  ];
  for (let i = 0; i < names.length; i += 1) {
    const name = names[i];
    const removed = shred(scratch[name]);
    if (!removed && (SECRET_BEARING as readonly string[]).includes(name))
      remaining.push(name);
  }
  try {
    fs.rmdirSync(scratch.dir);
  } catch {
    // Only reachable when something still occupies the directory; the per-file
    // observations above are what the caller is told about.
  }
  return remaining;
}

function readJsonFile(p: string, what: string): unknown {
  let text: string;
  try {
    text = fs.readFileSync(p, "utf8");
  } catch {
    refuse(
      "PROVER_OUTPUT_SHAPE",
      `${what} was not written by the proving step`
    );
  }
  try {
    return JSON.parse(text);
  } catch {
    refuse("PROVER_OUTPUT_SHAPE", `${what} is not valid JSON`);
  }
}

// ── The proving boundary ──────────────────────────────────────────────────────

/**
 * PV-API — prove one freshly constructed attempt and seal its immutable core.
 *
 * The pipeline is fixed: resolve and authenticate this repository's pinned snarkjs
 * and derive its CLI, bind every runtime artifact identity, refuse an unusable or
 * retired proving key,
 * calculate the witness through the bound CLI against the digest-bound wasm, prove
 * with the bound final zkey, normalize the RAW public output through F-02, require
 * it to equal the host-computed `BIND`, verify the proof against the bound
 * verification key, and only then seal.
 *
 * A GENERATED-BUT-UNVERIFIED PROOF IS NOT A RESULT, and neither is a verified proof
 * whose secret-bearing transients could not be removed.
 *
 * Proof bytes are not asserted to be reproducible anywhere here: Groth16 proving is
 * randomized, two proofs over one witness differ, and both verify (PV-14, §34.6).
 */
export function proveNewAttempt(options: Psr1ProveOptions): Psr1SubmissionCore {
  const raw = admitClosedSnapshot(options, OPTION_KEYS, "options");
  const attempt = captureAttempt(raw.attempt);
  const manifestPath = requiredPath(raw, "manifestPath", "options");

  const artifactsRaw = admitClosedSnapshot(
    raw.artifacts,
    ARTIFACT_PATH_KEYS,
    "options.artifacts"
  );
  const artifacts: Psr1ProverArtifactPaths = {
    circuitSource: requiredPath(
      artifactsRaw,
      "circuitSource",
      "options.artifacts"
    ),
    r1cs: requiredPath(artifactsRaw, "r1cs", "options.artifacts"),
    wasm: requiredPath(artifactsRaw, "wasm", "options.artifacts"),
    provingKey: requiredPath(artifactsRaw, "provingKey", "options.artifacts"),
    verificationKey: requiredPath(
      artifactsRaw,
      "verificationKey",
      "options.artifacts"
    ),
  };

  const scratchDirRaw = raw.scratchDir;
  if (scratchDirRaw !== undefined && typeof scratchDirRaw !== "string")
    refuse(
      "PROVER_INVOCATION",
      "options.scratchDir must be a path when supplied"
    );
  const scratchDir = scratchDirRaw as string | undefined;

  // ── [1] identity, before any expensive work ──────────────────────────────
  const manifest = loadPsr1ArtifactManifest(manifestPath);
  const toolchain = bindToolchain();
  bindArtifacts(manifest, attempt, raw.attempt, artifacts);

  const scratch = makeScratch(scratchDir);
  let sealed: Psr1SubmissionCore | undefined;
  let failure: unknown;
  let failed = false;

  try {
    // ── [2] Stage 2: the witness, through the BOUND CLI and BOUND wasm ─────
    fs.writeFileSync(scratch.input, JSON.stringify(attempt.circomInput), {
      mode: 0o600,
    });
    const witnessStatus = runStatus("node", [
      toolchain.cli,
      "wtns",
      "calculate",
      artifacts.wasm,
      scratch.input,
      scratch.witness,
    ]);
    if (witnessStatus !== 0)
      refuse(
        "PROVER_WITNESS_GENERATION",
        `the Stage-2 witness calculation exited with status ${witnessStatus}`
      );
    if (!isFile(scratch.witness))
      refuse(
        "PROVER_WITNESS_GENERATION",
        "the Stage-2 witness calculation reported success but wrote no witness"
      );
    try {
      fs.chmodSync(scratch.witness, 0o600);
    } catch {
      // The file already lives inside a 0700 scratch directory.
    }

    // ── [3] Stage 3: the proof, from the BOUND final zkey ──────────────────
    const proveStatus = runStatus("node", [
      toolchain.cli,
      "groth16",
      "prove",
      artifacts.provingKey,
      scratch.witness,
      scratch.proof,
      scratch.public,
    ]);
    if (proveStatus !== 0)
      refuse(
        "PROVER_PROOF_GENERATION",
        `groth16 prove exited with status ${proveStatus}`
      );
    if (!isFile(scratch.proof) || !isFile(scratch.public))
      refuse(
        "PROVER_OUTPUT_SHAPE",
        "groth16 prove reported success but did not write both outputs"
      );

    // ── [4] THE TRUST BOUNDARY: raw public.json -> F-02 -> host BIND ───────
    //
    // The raw bytes snarkjs wrote are the subject. F-02 refuses any arity but one,
    // and any malformed or non-canonical decimal; then the normalized value must
    // equal the BIND the witness builder computed from the 27 leaves. Nothing the
    // caller said about the public statement is consulted.
    const rawPublicJson = readJsonFile(scratch.public, "public.json");
    const normalized = normalizePsr1V1PublicJson(rawPublicJson);
    assertPsr1V1PublicInputMatchesBind(normalized, attempt.bind);

    // ── [5] real Groth16 verification against the BOUND verification key ───
    //
    // The SAME raw public.json the comparison above was taken from. `groth16
    // verify` exits 0 for a valid proof and 1 for an invalid one, so the exit
    // status is the verdict.
    const verifyStatus = runStatus("node", [
      toolchain.cli,
      "groth16",
      "verify",
      artifacts.verificationKey,
      scratch.public,
      scratch.proof,
    ]);
    if (verifyStatus !== 0)
      refuse(
        "PROVER_VERIFICATION_FAILED",
        `the generated proof did not verify against the bound verification key ` +
          `(groth16 verify exited with status ${verifyStatus})`
      );

    // ── [6] seal, through the one canonical proof source ───────────────────
    //
    // The parsed `proof.json` is handed to F-14, which admits its closed Groth16
    // shape, derives the 64/128/64 encoded triple through the repository's single
    // encoder, recomputes `BIND` from the leaves, rebuilds the descriptor and seals
    // everything deep-frozen. No proof bytes are produced here.
    const proofJson = readJsonFile(scratch.proof, "proof.json");
    sealed = sealPsr1SubmissionCore({
      leaves: attempt.leaves,
      ciphertexts: attempt.ciphertexts,
      circuitSourceHashSha256: attempt.circuitSourceHashSha256,
      artifact: psr1ArtifactIdentityFromManifest(manifest),
      proofJson,
      expectedBind: attempt.bind,
    });
  } catch (e: unknown) {
    failed = true;
    failure = e;
  }

  // RNG-22 / PV-17: cleanup is attempted for EVERY transient file, on success and
  // on failure alike, and one failure never prevents the remaining removals.
  const remaining = disposeScratch(scratch);

  // The original failure wins: a cleanup complaint must not mask why proving failed.
  if (failed) throw failure;

  // A verified proof is still not a result while a secret-bearing transient is
  // observably still on disk.
  if (remaining.length > 0)
    refuse(
      "PROVER_CLEANUP_FAILED",
      `the proof verified but ${remaining.length} secret-bearing transient file(s) ` +
        `could not be removed (${remaining.join(
          ", "
        )}); the call fails closed ` +
        `rather than report success while they remain`
    );

  if (sealed === undefined)
    refuse("PROVER_INVOCATION", "the proving path produced no sealed core");
  return sealed;
}
