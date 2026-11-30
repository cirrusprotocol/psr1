#!/usr/bin/env ts-node
// PSR-1 Lite V1 — B10 mechanical artifact preflight (F-05): §33 P-01 … P-18.
//
// THE CONTROL THAT PRECEDES EXPENSIVE, IRREVERSIBLE WORK. It runs before any keying or
// proof generation (§33). A failed `groth16 setup` or a failed proof is not the control;
// this is. Every refusal is deterministic, cheap, and names the P-number that produced it.
//
// EIGHTEEN CHECKS, NOT SIXTEEN. §33's table is P-01 … P-18 and the §36 file plan gives
// F-05 exactly that range. P-01 … P-16 is the SUPERSEDED enumeration: review §19 marked it
// `PREFLIGHT_POLICY: PASS, subject to the bounded file-plan and retention repairs`, and
// P-17 and P-18 ARE those repairs — the mechanical enforcement of HIGH-04 (active
// proving-key retention) and HIGH-05 (production RNG posture). Completion conditions 20
// and 21 require them green and name no other owner.
//
// NO NINETEENTH CHECK, AND NO RENAMED ONE. Facts gathered here that are NOT a numbered
// check — the artifact digest rows, the builder-version equality F-04's header delegates
// to this file, the VK shape — are reported as EVIDENCE and consumed by the P-check that
// owns them. Evidence never becomes a verdict of its own.
//
// THE MANIFEST IS NEVER ITS OWN WITNESS. A manifest asserting a circuit digest, a ptau
// capacity, a constraint count or a retained proving key is a CLAIM. This file hashes the
// real circuit bytes, parses the real R1CS binary header, parses the real ptau binary
// header, and stats and hashes the real proving key, then compares those observations
// against the claim. A number in a JSON file has never keyed anything.
//
// ONE CHECK SET, TWO MANDATORY EVALUATION POINTS (§33.1). Every run names its gate with
// `--gate`, and nothing chooses one for it. K-GATE runs before `groth16 setup`. It
// evaluates P-01 … P-10, P-12 … P-14 and P-18 whole, and it evaluates every K-GATE leg of
// P-11, P-15 and P-16. Those four post-keying checks, P-17 included, may then stand
// NOT_YET_EVALUABLE_POST_KEYING, naming their deferred legs. P-GATE runs after the
// authentic keying outputs and F-08 exist. It evaluates all eighteen as written. There is
// no third gate, no fallback from one gate to the other and no gate inferred from what
// happens to be on disk.
//
// NO FALSE GREEN. A required check that cannot be evaluated FAILS. NOT_YET_EVALUABLE_POST_
// KEYING IS NOT PASS. It is admitted only at K-GATE, only for P-11, P-15, P-16 and P-17,
// only while F-08 is absent, and only after every K-GATE leg of that check has PASSED. The
// runner turns any other deferral into a FAIL. K-GATE success authorizes KEYING ONLY. The
// only N/A below is one the contract itself makes conditional, and it prints its reason.
// AN N/A IS NEVER READINESS: a recorded retirement is a valid lifecycle record (§34.10
// ZK-T3), but §39 item 20 requires P-17 GREEN, so only an all-PASS P-GATE run is
// P-GATE success. The purpose is not to make this environment green; it is to report
// faithfully whether the contract holds.
//
// THIS FILE GENERATES NOTHING RETAINED. It does not download or generate a ptau, run
// Phase 2, export a VK, write a Rust module, prove, stage or commit. Its only writes are
// the transient circom inspection outputs P-06 requires, into a FRESH per-run directory
// it creates inside the out-dir P-13 has proven lies outside the repository, and removes
// again once P-07, P-08 and the digest evidence have read it. They are inspection
// scratch, never final artifacts. The K-GATE report that P-GATE reads back is this file's
// own `--json` output, retained by the operator. F-05 writes no report file, and it never
// writes F-08.
//
// NO WITNESS SECRET REACHES THIS FILE. Inspecting an artifact set needs no witness, no
// `e`, no spending key and no `.wtns`. Subprocess stdout/stderr are piped, never
// inherited, and only an exit status plus a bounded, whitespace-normalized head is carried
// into a report.
//
// NO SHELL, ANYWHERE. Every subprocess is `spawnSync(bin, argv)` with an argument array.
// Artifact paths reach a child as argv elements, never interpolated into a command string,
// so a path containing a space, a quote, a semicolon or a `$(…)` is a filename and not an
// injection. No code path builds a command string; `sh -c` appears nowhere.
//
// NO BYPASS SURFACE. There is no skip flag, no force flag, no environment variable and no
// debug mode that removes a check or downgrades a FAIL. A preflight with a bypass is not a
// preflight, and P-12 exists to refuse that class of path.

import { spawnSync } from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as ts from "typescript";

import {
  PSR1_LITE_V1_CIRCOM_VERSION,
  PSR1_LITE_V1_CIRCOMLIB_VERSION,
  PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
  PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256,
  PSR1_LITE_V1_MANIFEST_PATH,
  PSR1_LITE_V1_MIN_PTAU_CAPACITY,
  PSR1_LITE_V1_MIN_PTAU_POWER,
  PSR1_LITE_V1_R1CS_SHAPE,
  PSR1_LITE_V1_REQUIRED_ARTIFACTS,
  PSR1_LITE_V1_RETRY_POLICY,
  PSR1_LITE_V1_RUST_MODULE,
  PSR1_LITE_V1_SNARKJS_VERSION,
  PSR1_LITE_V1_TRANSCRIPTION_GENERATOR,
  Psr1ArtifactManifest,
  Psr1ArtifactPaths,
  Psr1DigestComparison,
  assertPsr1ActiveProvingKeyUsable,
  assertPsr1VkShape,
  comparePsr1ArtifactDigestsPartial,
  inspectPsr1ProvingKey,
  inspectPsr1VkShape,
  loadPsr1ArtifactManifest,
  sha256OfFile,
} from "../lib/psr1/artifact_manifest";
import {
  PSR1_V1_B01_CONTRACT_ENCODING_VERSION,
  PSR1_V1_B02_RELATION_ENCODING_VERSION,
} from "../lib/psr1/bind";
import { PSR1_V1_BN254_FR_MODULUS } from "../lib/psr1/constants";
import { PSR1_WITNESS_BUILDER_VERSION } from "../lib/psr1/witness";
import { PSR1_LITE_V1_NEM_SHA256 } from "../lib/zk_indexer/psr1_identity_registry";
import { BN254_FQ_MODULUS_DEC } from "../lib/zk_prover/proof_encoder";
import { PSR1_LITE_V1_PUBLIC_INPUTS_ORDER } from "../lib/zk_prover/public_inputs";

// ── The eighteen checks, in contract order ────────────────────────────────────

interface PCheckSpec {
  readonly id: string;
  readonly text: string;
}

/**
 * The §33 identifiers and their contract text, transcribed rather than paraphrased.
 *
 * ONE DECLARATION SITE FOR THE P-SET. The runner iterates this table, the reporter prints
 * from it and the JSON report carries it, so a check cannot be dropped from one surface
 * while appearing green on another.
 */
const P_CHECKS: readonly PCheckSpec[] = Object.freeze([
  {
    id: "P-01",
    text:
      "Source identity: record branch and commit; the working tree must be clean " +
      "for the paths that feed artifact identity",
  },
  {
    id: "P-02",
    text: "circuits/PSR1_RELATION_V1.circom SHA-256 == 92400e2a…f38d2b",
  },
  { id: "P-03", text: "circom --version == 2.1.6" },
  {
    id: "P-04",
    text: "circomlib resolves to exactly 2.0.5 via package-lock.json",
  },
  {
    id: "P-05",
    text: "snarkjs resolves to exactly 0.7.6 via package-lock.json, with integrity",
  },
  { id: "P-06", text: "circom … --r1cs --wasm -l node_modules succeeds" },
  {
    id: "P-07",
    text:
      "R1CS header parsed independently: public inputs == 1, private inputs == " +
      "135, curve prime == BN254 Fr",
  },
  {
    id: "P-08",
    text:
      "Constraint count read from the R1CS being keyed; recorded; == 46953 for " +
      "the current identity",
  },
  {
    id: "P-09",
    text: "IC-02 extraction gate green (tests/psr1_circuit_extraction.ts)",
  },
  {
    id: "P-10",
    text:
      "B09 regression green: tests/psr1_relation_v1.ts, " +
      "tests/psr1_relation_v1_parity.ts, tests/psr1_nem_gate.ts, " +
      "tests/psr1_contract_rust_parity.ts",
  },
  {
    id: "P-11",
    text: "ptau adequacy per PTAU-RULE R1–R5, checked against P-08's count",
  },
  {
    id: "P-12",
    text:
      "No mock/bypass path anywhere in the B10 change; " +
      "check_deploy_artifact_not_mock.sh clean",
  },
  {
    id: "P-13",
    text:
      "Output directory is outside the repository and writable; git check-ignore " +
      "clean for every build output",
  },
  {
    id: "P-14",
    text: "Retained-artifact policy obeyed: nothing from §32's forbidden set is staged",
  },
  {
    id: "P-15",
    text:
      "NEM §15.1 gate status recorded: G1 manifest hash pinned, G2/G3/G4 via " +
      "IC-02 + conformance, G5 ambiguity count 0, G6 recorded per §23 of the " +
      "authority closure",
  },
  {
    id: "P-16",
    text:
      'F-02 posture consistency: manifest.retry_policy == "POLICY_C", the §19 ' +
      "lifecycle operations present, and no generic retry() in the surface",
  },
  {
    id: "P-17",
    text:
      "Active proving-key retention (§27): if manifest.proving_key_retention == " +
      '"retained-active", the final zkey is present at its recorded location and ' +
      "its SHA-256 matches proving_key_hash_sha256",
  },
  {
    id: "P-18",
    text:
      "Production RNG posture (§15): lib/psr1/rng.ts is the single entropy seam; " +
      "no production path references a forbidden source (RNG-03); no environment " +
      "variable or debug flag selects a provider (RNG-19, RNG-20)",
  },
]);

// ── Frozen repository-relative inputs ─────────────────────────────────────────

/**
 * The B10 PRODUCTION source modules, from the §36 file plan.
 *
 * Tests are excluded deliberately: RNG-03 governs PRODUCTION paths, and §34.9's test
 * doubles are the sanctioned way a test reaches the sampler. F-06 is absent because F-05
 * must not assume it exists yet. F-05 itself is absent here and is scanned separately by
 * P-12 through SELF_PATH, so P-18's seam scan is never confused by this file's own
 * pattern tables.
 */
const B10_PRODUCTION_MODULES: readonly string[] = Object.freeze([
  "lib/psr1/witness.ts",
  "lib/psr1/public_inputs.ts",
  "lib/psr1/prover.ts",
  "lib/psr1/artifact_manifest.ts",
  "lib/psr1/submission_core.ts",
  "lib/psr1/attempt_lifecycle.ts",
  "lib/psr1/rng.ts",
  "lib/zk_prover/vk_parser.ts",
  "lib/zk_prover/public_inputs.ts",
]);

/** This file's own repository-relative path, scanned by P-12 along with the rest. */
const SELF_PATH = "scripts/psr1_artifact_preflight.ts";

/**
 * THE B10 CHANGE (P-12): the closed §36 eighteen-entry file plan, every entry, in plan
 * order.
 *
 * "Anywhere in the B10 change" is the whole plan, not its production subset: a bypass
 * marker in a B10 test, the VK generator, the generated Rust module or the manifest
 * suppresses exactly the evidence the no-bypass gate exists to protect. F-12 is ONE plan
 * entry covering BOTH package files (§36 "PLAN SEMANTICS PRESERVED"), so both are listed
 * under it. F-06, F-07 and F-08 are read from F-04's own declarations, not transcribed.
 *
 * AN ENTRY NOT YET AUTHORED IS NOT A FAILURE HERE. P-12 refuses markers; it does not
 * demand that later B10 stages already exist, and it reports which entries were absent.
 */
const B10_CHANGE_PLAN: readonly {
  readonly entry: string;
  readonly paths: readonly string[];
}[] = Object.freeze([
  { entry: "F-01", paths: Object.freeze(["lib/psr1/witness.ts"]) },
  { entry: "F-02", paths: Object.freeze(["lib/psr1/public_inputs.ts"]) },
  { entry: "F-03", paths: Object.freeze(["lib/psr1/prover.ts"]) },
  { entry: "F-04", paths: Object.freeze(["lib/psr1/artifact_manifest.ts"]) },
  { entry: "F-05", paths: Object.freeze([SELF_PATH]) },
  {
    entry: "F-06",
    paths: Object.freeze([PSR1_LITE_V1_TRANSCRIPTION_GENERATOR]),
  },
  { entry: "F-07", paths: Object.freeze([PSR1_LITE_V1_RUST_MODULE]) },
  { entry: "F-08", paths: Object.freeze([PSR1_LITE_V1_MANIFEST_PATH]) },
  { entry: "F-09", paths: Object.freeze(["tests/psr1_witness_builder.ts"]) },
  { entry: "F-10", paths: Object.freeze(["tests/psr1_artifact_identity.ts"]) },
  { entry: "F-11", paths: Object.freeze(["lib/zk_prover/vk_parser.ts"]) },
  {
    entry: "F-12",
    paths: Object.freeze(["package.json", "package-lock.json"]),
  },
  { entry: "F-13", paths: Object.freeze(["tests/psr1_retry_hybrid.ts"]) },
  { entry: "F-14", paths: Object.freeze(["lib/psr1/submission_core.ts"]) },
  { entry: "F-15", paths: Object.freeze(["lib/psr1/attempt_lifecycle.ts"]) },
  { entry: "F-16", paths: Object.freeze(["lib/psr1/rng.ts"]) },
  { entry: "F-17", paths: Object.freeze(["lib/zk_prover/public_inputs.ts"]) },
  { entry: "F-18", paths: Object.freeze(["tests/psr1_rng.ts"]) },
]);

/** The single entropy seam (RNG-02). The only module permitted a randomness API. */
const RNG_SEAM_MODULE = "lib/psr1/rng.ts";

/** F-15, whose three §19 operations P-16 requires present. */
const LIFECYCLE_MODULE = "lib/psr1/attempt_lifecycle.ts";

/** The IC-02 extraction gate (P-09). */
const IC02_GATE_TEST = "tests/psr1_circuit_extraction.ts";

/** The B09 regression set (P-10), in contract order. */
const B09_REGRESSION_TESTS: readonly string[] = Object.freeze([
  "tests/psr1_relation_v1.ts",
  "tests/psr1_relation_v1_parity.ts",
  "tests/psr1_nem_gate.ts",
  "tests/psr1_contract_rust_parity.ts",
]);

/** The paths whose cleanliness feeds artifact identity (P-01). */
const IDENTITY_PATHS: readonly string[] = Object.freeze([
  "circuits",
  "lib",
  "tests",
]);

/** The §32 forbidden-from-commit patterns (P-14). */
const FORBIDDEN_STAGED_PATTERNS: readonly RegExp[] = Object.freeze([
  /\.zkey$/,
  /\.r1cs$/,
  /\.wasm$/,
  /\.ptau$/,
  /\.wtns$/,
  /(^|\/)circuits\/build\//,
  /_js\/(witness_calculator|generate_witness)\.js$/,
]);

/**
 * Randomness APIs. Only the seam may name one (RNG-02, §34.8 OW-5).
 *
 * `randomUUID` and `webcrypto` are included because "it is not used for `e`" is a claim
 * about intent, and OW-5's property is about the import graph.
 */
const RANDOMNESS_API_PATTERNS: readonly RegExp[] = Object.freeze([
  /\brandomBytes\b/,
  /\brandomInt\b/,
  /\brandomFill(Sync)?\b/,
  /\brandomUUID\b/,
  /\bgetRandomValues\b/,
  /\bwebcrypto\b/,
  /\bcrypto\.subtle\b/,
  /\bMath\.random\b/,
]);

/**
 * RNG-03's forbidden sources, as they would appear in source (P-18).
 *
 * APPLIED TO THE WHOLE PRODUCTION PATH, NOT ONLY THE SEAM. RNG-03 forbids these "ON ANY
 * PRODUCTION PATH, INCLUDING AS A FALLBACK AFTER A PROVIDER FAILURE", and a timestamp
 * fallback written in the witness builder is as reachable as one written in `rng.ts`.
 */
const FORBIDDEN_ENTROPY_PATTERNS: readonly RegExp[] = Object.freeze([
  /\bMath\.random\b/,
  /\bDate\.now\b/,
  /\bhrtime\b/,
  /\bperformance\.now\b/,
]);

/**
 * Mock / bypass markers (P-12).
 *
 * ASSEMBLED FROM FRAGMENTS SO THIS FILE DOES NOT MATCH ITSELF. P-12 scans raw bytes of the
 * B10 sources INCLUDING this one, and self-exclusion would be a hole in the very check
 * that exists to refuse bypass paths. A sentinel written contiguously anywhere here — in
 * this table, in a comment, in a helper name, in failure prose or in the usage text —
 * would make the scanner report itself and fail every run. The repository already uses
 * this device: `tests/psr1_nem_gate.ts` builds its sentinel as
 * `"NEM_GATE_COMMENT" + "_SENTINEL_DO_NOT_MATCH"` for the same reason.
 *
 * THE MARKER SET IS NOT WEAKENED BY THE SPLIT. Each `new RegExp` below composes to exactly
 * the sentinel it must catch; only this file's own bytes differ.
 */
const MOCK_MARKER_PATTERNS: readonly RegExp[] = Object.freeze([
  new RegExp("mock" + "-verifier"),
  new RegExp("MOCK " + "VERIFIER ENABLED"),
  new RegExp("Groth16 proof " + "check skipped"),
  new RegExp("\\bskip" + "ProofVerification\\b"),
  new RegExp("\\bBYPASS" + "_PROOF\\b"),
]);

/**
 * The §19 lifecycle operations, and the exports through which F-15 realizes each.
 *
 * §19.1 states its API as "semantics equivalent to", and F-15's own header fixes the
 * realization: PSR_REBUILD is `requestRebuild` + `promoteReplacement`, because F-15
 * deliberately does not call the builder or the prover itself. P-16 checks the operations
 * the accepted owner actually exports; it does not demand a name the owner never had, and
 * F-05 does not reopen F-15 to invent one.
 */
const LIFECYCLE_OPERATIONS: readonly {
  readonly operation: string;
  readonly exports: readonly string[];
}[] = Object.freeze([
  {
    operation: "TRANSPORT_RETRANSMISSION",
    exports: Object.freeze(["retransmitValidAttempt"]),
  },
  {
    operation: "OUTER_ENVELOPE_REFRESH",
    exports: Object.freeze(["refreshOuterEnvelope"]),
  },
  {
    operation: "PSR_REBUILD",
    exports: Object.freeze(["requestRebuild", "promoteReplacement"]),
  },
]);

/**
 * A generic `retry()` surface, forbidden by §9.7 ("the bare word `retry`" in a production
 * interface) and §19.1. Matched against IDENTIFIERS of the exported API surface the
 * TypeScript checker resolves — never against prose, comments or string contents, so the
 * English word in documentation and names such as `retry_policy` are not hits.
 */
const GENERIC_RETRY_NAME = /^retry$/i;

/** How deep P-16 follows member types below an exported symbol. */
const RETRY_SURFACE_MAX_DEPTH = 3;

/** The NEM §15.1 keying gates whose status P-15 requires recorded. */
const NEM_GATES: readonly string[] = Object.freeze([
  "G1",
  "G2",
  "G3",
  "G4",
  "G5",
  "G6",
]);

// ── §33.1 evaluation points ───────────────────────────────────────────────────

/** The two mandatory evaluation points, spelled as §33.1 spells them. */
type Gate = "K-GATE" | "P-GATE";
const GATES: readonly Gate[] = Object.freeze(["K-GATE", "P-GATE"] as Gate[]);

/**
 * §33.1's POST_KEYING_REQUIRED checks — the ONLY ones that may stand
 * NOT_YET_EVALUABLE_POST_KEYING, and only at K-GATE while F-08 is absent. Every other
 * check is PRE_KEYING_EVALUABLE and is evaluated whole at both gates.
 */
const POST_KEYING_REQUIRED: ReadonlySet<string> = new Set([
  "P-11",
  "P-15",
  "P-16",
  "P-17",
]);

/** The run verdicts. Each gate has exactly one success value; everything else refuses. */
const K_GATE_PASSED = "K_GATE_PASSED_KEYING_ONLY";
const P_GATE_PASSED = "P_GATE_PASSED";

/**
 * The one NEM hash every conformance run executes at — P-15's G1 conformance conjunct,
 * a K-GATE leg under §33.1. Transcribed from the contract's §1.3 re-authentication of the
 * effective NEM (1744 lines). The repository's own pins are compared against it; this
 * value is never read from them.
 *
 * TYPED `string`, NOT AS ITS LITERAL. The repository pin is a literal-typed `const`. If the
 * two literals differ, comparing them is a compile error, and a drifted pin would crash the
 * preflight instead of producing the P-15 FAIL that names it.
 */
const NEM_SHA256_CONTRACT: string =
  "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf";

/** The Rust declaration site of the NEM pin, read as source text for G1's conjunct. */
const RUST_NEM_PIN_MODULE =
  "programs/shielded_pool_anchor/src/psr1_identity.rs";

/**
 * The two provenance branches PTAU-RULE R2 admits, and nothing else: a published ceremony
 * artifact from the authoritative source (runbook §2.5), or a locally generated dev ptau
 * with its generating commands and non-promotable status. A mirror, a re-host or any other
 * origin is not a third branch.
 */
const PTAU_PROVENANCE_PUBLISHED = "published-ceremony";
const PTAU_PROVENANCE_LOCAL_DEV = "local-dev";
const PTAU_PROVENANCE_CLASSES: readonly string[] = Object.freeze([
  PTAU_PROVENANCE_PUBLISHED,
  PTAU_PROVENANCE_LOCAL_DEV,
]);

/**
 * The generating command a local dev ptau's record must carry (R2's "exact generating
 * commands"). It must be carried as a COMMAND, in the one form authority grounds. That form
 * is the pinned snarkjs 0.7.6 CLI's own `powersoftau new <curve> <power>
 * [powersoftau_0000.ptau]`. The curve is the one R2's private_claim_v1 precedent records:
 * `snarkjs powersoftau new bn128 13`. `new` writes that power into the header as both
 * `power` and `ceremonyPower`, and `contribute` and `prepare phase2` keep both. So the
 * recorded command must agree with the real header it claims to have generated.
 *
 * A record is split into its commands at a line break, `;`, `&&`, a `:` lead-in or the
 * precedent's ` + ` joiner. Exactly one `powersoftau new` may appear in it. Its command
 * must be exactly `snarkjs powersoftau new bn128 <power>`, optionally followed by a
 * `<name>.ptau` output. Prose, quoting, `echo`, a wrapper, an option or a missing argument
 * is not that command.
 */
const LOCAL_PTAU_NEW_MENTION = /powersoftau\s+new/gi;
const RECORD_COMMAND_SEPARATOR = /\n|;|&&|:|[ \t]\+[ \t]/;
const LOCAL_PTAU_NEW_CURVE = "bn128";
const LOCAL_PTAU_NEW_POWER = /^[1-9][0-9]*$/;
const LOCAL_PTAU_NEW_OUTPUT = /^[\w./][\w./-]*\.ptau$/;

/**
 * The accepted production entry shapes that RNG-16 constrains, verified structurally
 * through the TypeScript checker rather than by parameter NAMES.
 *
 * `constructNewAttempt(intent)` is the construction entry RNG-16 names ("`intent` is the
 * whole input"). The two seam entries are F-16's accepted production surface:
 * `samplePsr1V1EphemeralScalar()` takes nothing at all, and `samplePsr1V1FreshEphemeral`
 * takes only the public collided `E` as a primitive `bigint`. Beyond these pinned shapes,
 * EVERY non-test-only exported function of the seam, and every parameter of the
 * construction entry, must be unable to carry a callable provider — whatever the
 * parameter is named.
 */
const RNG_PRODUCTION_ENTRY_SHAPES: readonly {
  readonly module: string;
  readonly name: string;
  readonly params: readonly ("bigint" | "data")[];
}[] = Object.freeze([
  {
    module: "lib/psr1/witness.ts",
    name: "constructNewAttempt",
    params: Object.freeze(["data" as const]),
  },
  {
    module: "lib/psr1/rng.ts",
    name: "samplePsr1V1EphemeralScalar",
    params: Object.freeze([]),
  },
  {
    module: "lib/psr1/rng.ts",
    name: "samplePsr1V1FreshEphemeral",
    params: Object.freeze(["bigint" as const]),
  },
]);

/** F-16's naming convention for its test-only injection exports (RNG-15, RNG-16). */
const TEST_ONLY_EXPORT_PREFIX = "__psr1TestOnly";

/** How deep a parameter type is followed when deciding whether it can carry a callable. */
const PROVIDER_PARAM_MAX_DEPTH = 6;

// ── Result model ──────────────────────────────────────────────────────────────

/**
 * `NOT_YET_EVALUABLE_POST_KEYING` is the §33.1 non-success state. It is never PASS, never
 * counted green, and admitted by the runner only under §33.1's conditions (`admitCheckState`).
 */
type CheckStatus =
  | "PASS"
  | "FAIL"
  | "NOT_APPLICABLE"
  | "NOT_YET_EVALUABLE_POST_KEYING";

const NOT_YET_EVALUABLE = "NOT_YET_EVALUABLE_POST_KEYING";

interface CheckResult {
  readonly id: string;
  readonly text: string;
  readonly status: CheckStatus;
  /** Non-secret factual context. Deterministic and ordered. */
  readonly detail: readonly string[];
  /** The legs deferred to P-GATE. Non-empty exactly when NOT_YET_EVALUABLE_POST_KEYING. */
  readonly deferred: readonly string[];
}

/** A check's body returns its outcome; a throw becomes a FAIL in the runner. */
interface CheckOutcome {
  readonly status: CheckStatus;
  readonly detail: readonly string[];
  readonly deferred: readonly string[];
}

const NONE: readonly string[] = Object.freeze([]);

function pass(...detail: string[]): CheckOutcome {
  return {
    status: "PASS",
    detail: Object.freeze(detail.slice()),
    deferred: NONE,
  };
}

function fail(...detail: string[]): CheckOutcome {
  return {
    status: "FAIL",
    detail: Object.freeze(detail.slice()),
    deferred: NONE,
  };
}

function notApplicable(...detail: string[]): CheckOutcome {
  return {
    status: "NOT_APPLICABLE",
    detail: Object.freeze(detail.slice()),
    deferred: NONE,
  };
}

/**
 * A post-keying check whose K-GATE legs all PASSED, naming the legs only P-GATE can
 * evaluate. Returning this is a REQUEST: the runner admits it only under §33.1.
 */
function notYetEvaluable(
  deferred: readonly string[],
  ...detail: string[]
): CheckOutcome {
  return {
    status: NOT_YET_EVALUABLE,
    detail: Object.freeze(detail.slice()),
    deferred: Object.freeze(deferred.slice()),
  };
}

// ── Small helpers ─────────────────────────────────────────────────────────────

function isFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Strip block comments and whole-line `//` comments, so prose is not a scan hit. */
function stripComments(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/^[ \t]*\/\/.*$/gm, " ");
}

// ── Options ───────────────────────────────────────────────────────────────────

interface PreflightOptions {
  readonly repoRoot: string;
  /** The §33.1 evaluation point, named explicitly by the operator. Never defaulted. */
  readonly gate: Gate;
  /** K-GATE only — the R2 branch claimed for the ptau (`PTAU_PROVENANCE_CLASSES`). */
  readonly ptauProvenance: string | undefined;
  /** K-GATE only — the R2 provenance record; F-08's `ptau_source` must later equal it. */
  readonly ptauSource: string | undefined;
  /** K-GATE only — the officially published SHA-256, as verified at download time (R3). */
  readonly ptauOfficialSha256: string | undefined;
  /** P-GATE only — the retained `--json` report of the successful K-GATE run. */
  readonly kgateReportPath: string | undefined;
  readonly outDir: string;
  readonly circomBin: string;
  readonly ptauPath: string | undefined;
  readonly provingKeyPath: string | undefined;
  readonly verificationKeyPath: string | undefined;
  readonly wasmPath: string | undefined;
  readonly r1csPath: string | undefined;
  readonly deployArtifactPath: string;
  readonly json: boolean;
  readonly color: boolean;
}

class UsageError extends Error {}

const USAGE = `PSR-1 Lite V1 B10 artifact preflight (F-05) — §33 P-01 … P-18, at §33.1's
two mandatory evaluation points.

Mechanical. It generates no ptau, runs no Phase 2, exports no verification key and
produces no proof. Its only writes are the transient circom inspection outputs P-06
requires, into the --out-dir that P-13 has proven lies outside the repository.

Usage (from the repository root):
  npx ts-node --project tsconfig.json scripts/psr1_artifact_preflight.ts \\
    --gate <K-GATE|P-GATE> [options]

Evaluation point (REQUIRED, exactly once; there is no default and no fallback):
  --gate K-GATE              PRE-KEYING, before groth16 setup. F-08 must be ABSENT.
                             P-01…P-10, P-12…P-14, P-18 and every K-GATE leg of P-11,
                             P-15 and P-16 must PASS; P-11, P-15, P-16 and P-17 then stand
                             NOT_YET_EVALUABLE_POST_KEYING, which is NOT PASS. Success
                             authorizes KEYING ONLY. Retain its --json report for P-GATE
  --gate P-GATE              POST-KEYING, after the final zkey, the exported VK, the
                             contribution evidence, the retention state and F-08 exist,
                             and before any proof. All of P-01 … P-18 must PASS

Options at both gates:
  --help                     Print this usage and exit 0
  --json                     Emit a machine-usable JSON report instead of text
  --no-color                 Disable ANSI colour in the text report
  --out-dir <path>           circom inspection output directory; MUST be outside the
                             repository (default: <tmpdir>/psr1_lite_v1_preflight)
  --circom <path>            circom binary to use; resolved from PATH when omitted.
                             The absolute path actually executed is always recorded
  --ptau <path>              ptau artifact to inspect (P-11). NEVER generated here
  --r1cs <path>              an already-built R1CS, for digest evidence only; P-07 and
                             P-08 always parse the R1CS this run compiles
  --wasm <path>              an already-built witness wasm, for digest evidence

K-GATE only — P-11's R2 admission and R3 verification (§33.1):
  --ptau-provenance <class>  ${PTAU_PROVENANCE_PUBLISHED} | ${PTAU_PROVENANCE_LOCAL_DEV}
  --ptau-source <record>     the R2 provenance record: for a published ceremony artifact,
                             the verified https source URL (runbook §2.5); for a local
                             dev ptau, its exact generating commands with DEV-ONLY and
                             NON-PROMOTABLE status. F-08's ptau_source must equal it
  --ptau-official-sha256 <h> published ceremony artifact only: the officially published
                             SHA-256, verified at download time from the authoritative
                             source. It is compared with the digest of the real bytes

P-GATE only:
  --kgate-report <path>      the retained --json report of the successful K-GATE run;
                             P-11 binds F-08's ptau fields to the ptau it admitted
  --manifest <path>          may name ONLY the canonical F-08,
                             ${PSR1_LITE_V1_MANIFEST_PATH}, which is always
                             the manifest admitted. Any other file, or a link to one, is
                             refused
  --proving-key <path>       optional cross-check for P-17, which ALWAYS evaluates the
                             manifest's recorded proving_key_storage_location. A path
                             given here must canonically be that same location or P-17
                             refuses; it never substitutes for the recorded key
  --verification-key <path>  exported verification_key.json, for P-17's VK-12
                             consequence through the F-04 shape owner

Every other option names an artifact to OBSERVE or a fact to CHECK. There is deliberately
no skip, force, partial, final, ignore, defer or allow flag, and no environment override:
a preflight with a bypass is not a preflight.

Exit codes:
  0  the selected gate succeeded: ${K_GATE_PASSED} (keying only) at K-GATE, or
     ${P_GATE_PASSED} (every one of P-01 … P-18 PASS) at P-GATE
  1  REFUSED — any check FAILED, is N/A, or stands in a state the gate forbids — or
     invalid usage`;

/** The options that belong to exactly one gate, and the gate they belong to. */
const GATE_ONLY_OPTIONS: ReadonlyMap<string, Gate> = new Map<string, Gate>([
  ["--ptau-provenance", "K-GATE"],
  ["--ptau-source", "K-GATE"],
  ["--ptau-official-sha256", "K-GATE"],
  ["--kgate-report", "P-GATE"],
  ["--manifest", "P-GATE"],
  ["--proving-key", "P-GATE"],
  ["--verification-key", "P-GATE"],
]);

function parseOptions(argv: readonly string[]): PreflightOptions | "help" {
  const repoRoot = path.resolve(__dirname, "..");
  let gate: Gate | undefined;
  let ptauProvenance: string | undefined;
  let ptauSource: string | undefined;
  let ptauOfficialSha256: string | undefined;
  let kgateReportPath: string | undefined;
  const seenGateOnly = new Set<string>();
  let manifestNamed: string | undefined;
  let outDir = path.join(os.tmpdir(), "psr1_lite_v1_preflight");
  let circomBin = "";
  let ptauPath: string | undefined;
  let provingKeyPath: string | undefined;
  let verificationKeyPath: string | undefined;
  let wasmPath: string | undefined;
  let r1csPath: string | undefined;
  let json = false;
  let color = true;

  const need = (i: number, flag: string): string => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith("--"))
      throw new UsageError(`${flag} requires a value`);
    return v;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    // A gate-only option given twice is ambiguous, never "the last one wins".
    if (GATE_ONLY_OPTIONS.has(arg)) {
      if (seenGateOnly.has(arg))
        throw new UsageError(`${arg} may be given at most once`);
      seenGateOnly.add(arg);
    }
    switch (arg) {
      case "--help":
      case "-h":
        return "help";
      case "--gate": {
        if (gate !== undefined)
          throw new UsageError("--gate may be given exactly once");
        const v = need(i, arg);
        if (!GATES.includes(v as Gate))
          throw new UsageError(
            `--gate must be exactly ${GATES.join(
              " or "
            )} (§33.1); observed "${v.slice(0, 40)}"`
          );
        gate = v as Gate;
        i += 1;
        break;
      }
      case "--ptau-provenance":
        ptauProvenance = need(i, arg);
        i += 1;
        break;
      case "--ptau-source":
        ptauSource = need(i, arg);
        i += 1;
        break;
      case "--ptau-official-sha256":
        ptauOfficialSha256 = need(i, arg);
        i += 1;
        break;
      case "--kgate-report":
        kgateReportPath = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--json":
        json = true;
        break;
      case "--no-color":
        color = false;
        break;
      case "--manifest":
        manifestNamed = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--out-dir":
        outDir = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--circom":
        circomBin = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--ptau":
        ptauPath = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--proving-key":
        provingKeyPath = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--verification-key":
        verificationKeyPath = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--wasm":
        wasmPath = path.resolve(need(i, arg));
        i += 1;
        break;
      case "--r1cs":
        r1csPath = path.resolve(need(i, arg));
        i += 1;
        break;
      default:
        throw new UsageError(`unrecognized option ${arg}`);
    }
  }

  // NO IMPLICIT GATE. Neither the presence of F-08, nor of a key, nor any environment
  // variable selects one; an operator who has not named the evaluation point has not
  // said which contract the run is checking.
  if (gate === undefined)
    throw new UsageError(
      "--gate is required: K-GATE (pre-keying) or P-GATE (post-keying), §33.1. " +
        "There is no default gate and no fallback from one to the other"
    );
  const wrongGate = Array.from(seenGateOnly).filter(
    (flag) => GATE_ONLY_OPTIONS.get(flag) !== gate
  );
  if (wrongGate.length > 0)
    throw new UsageError(
      `${wrongGate.join(", ")} ${
        wrongGate.length === 1 ? "belongs" : "belong"
      } to the other gate, not to ${gate}. ` +
        (gate === "K-GATE"
          ? "K-GATE precedes keying: F-08, a final zkey and a VK do not exist yet, and " +
            "no retained K-GATE report is an input to itself"
          : "P-GATE binds P-11 to the ptau the retained K-GATE report admitted; R2 " +
            "admission and R3 verification are not re-supplied after keying")
    );
  // F-08 IS ADMITTED ONLY AS ITSELF (§31, §33.1). `--manifest` may restate the canonical
  // path. It may not name another file, or a link to one: that is refused, never followed
  // and never silently ignored.
  if (
    manifestNamed !== undefined &&
    manifestNamed !== path.join(repoRoot, PSR1_LITE_V1_MANIFEST_PATH)
  )
    throw new UsageError(
      `--manifest may name only the canonical F-08, ${PSR1_LITE_V1_MANIFEST_PATH} ` +
        "(§31, §33.1). P-GATE admits F-08 itself, never an alternate file or a link " +
        `to one; observed "${manifestNamed.slice(0, 200)}"`
    );

  return {
    repoRoot,
    gate,
    ptauProvenance,
    ptauSource,
    ptauOfficialSha256,
    kgateReportPath,
    outDir,
    circomBin,
    ptauPath,
    provingKeyPath,
    verificationKeyPath,
    wasmPath,
    r1csPath,
    deployArtifactPath: path.join(
      repoRoot,
      "target",
      "deploy",
      "shielded_pool_anchor.so"
    ),
    json,
    color,
  };
}

// ── Subprocess boundary ───────────────────────────────────────────────────────

interface RunResult {
  readonly status: number;
  /** Raw combined output. Used only by `git` plumbing, which emits no secret. */
  readonly raw: string;
  /** A bounded, whitespace-normalized head. The only form a report may carry. */
  readonly head: string;
  readonly executed: boolean;
}

/**
 * Run one tool, with an ARGUMENT ARRAY and no shell.
 *
 * OUTPUT IS BOUNDED AND SANITIZED BEFORE IT CAN BE REPORTED. stdout and stderr are piped
 * so they never reach the terminal, then collapsed to one whitespace-normalized line and
 * truncated for `head`. A compiler or a test runner can print arbitrary content, and a
 * refusal message is not the place to discover that. `raw` exists for `git` plumbing,
 * whose line structure is the datum.
 */
function run(
  bin: string,
  args: readonly string[],
  cwd: string,
  maxHead = 400
): RunResult {
  const result = spawnSync(bin, args.slice(), {
    cwd,
    encoding: "utf-8",
    stdio: "pipe",
    env: process.env,
  });
  if (result.error !== undefined && result.error !== null)
    return { status: -1, raw: "", head: "", executed: false };
  const raw = `${result.stdout ?? ""}\n${result.stderr ?? ""}`;
  return {
    status: result.status ?? -1,
    raw,
    head: raw.replace(/\s+/g, " ").trim().slice(0, maxHead),
    executed: true,
  };
}

/** `git`, always from the repository root, always read-only in this file. */
function git(repoRoot: string, args: readonly string[]): RunResult {
  return run("git", args, repoRoot);
}

/** The non-empty lines of a git plumbing result, in order. */
function gitLines(result: RunResult): string[] {
  return result.raw
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

/** Resolve a bare command name against PATH, without a shell. */
function resolveOnPath(name: string): string | undefined {
  const raw = process.env.PATH;
  if (raw === undefined) return undefined;
  const parts = raw.split(path.delimiter);
  for (let i = 0; i < parts.length; i += 1) {
    if (parts[i].length === 0) continue;
    const candidate = path.join(parts[i], name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.realpathSync(candidate);
    } catch {
      continue;
    }
  }
  return undefined;
}

// ── Binary artifact inspection ────────────────────────────────────────────────

interface BinSection {
  readonly start: number;
  readonly size: number;
}

/**
 * The ONE R1CS container version the pinned toolchain produces and consumes.
 *
 * Derived per format from the pinned code, not shared across formats: circom 2.1.6 writes
 * R1CS version 1, and snarkjs 0.7.6 reads the R1CS it keys through `r1csfile`, which calls
 * `readBinFile(fileName, "r1cs", 1, …)` — maximum version 1 — and writes version 1.
 * Version 0 is admitted by that `maxVersion` test but is written by nothing, so exact
 * equality is required.
 */
const R1CS_CONTAINER_VERSION = 1;

/**
 * The ONE ptau container version pinned snarkjs 0.7.6 accepts for `groth16 setup`.
 *
 * `zkey_new.js` opens the ptau with `readBinFile(ptauName, "ptau", 1, …)`, and
 * `powersoftau_new.js` / `powersoftau_preparephase2.js` write version 1. The value
 * coincides with R1CS's, but each is its own derivation and neither follows the other.
 */
const PTAU_CONTAINER_VERSION = 1;

/**
 * Parse the iden3 binary container: magic, version and the section index.
 *
 * Both the R1CS and the ptau use this container, and both are parsed HERE from their own
 * bytes rather than from a tool's human-readable report. P-07 requires the header "parsed
 * independently", and §26.1 records the B10 preflight R1CS header as parsed "independently
 * of the compiler's report" — a substring match against `snarkjs r1cs info` output is
 * neither independent nor stable.
 *
 * Deliberately NOT routed through the `r1csfile` package: it is a transitive dependency of
 * snarkjs, unpinned in this repository's own package.json, and F-05 may not modify package
 * files. Reading a frozen twenty-byte layout is the smaller commitment.
 *
 * FAILS CLOSED ON EVERY MALFORMED SHAPE. Short file, wrong magic, unsupported version,
 * absurd section count, truncated section table, impossible section length, a section
 * running past end of file, and trailing bytes after the last section are each an error.
 * A parser that guesses is worse than no parser: it would let a corrupt artifact be keyed.
 *
 * Layout: magic[4], version ULE32, nSections ULE32, then per section a type ULE32, a size
 * ULE64 and that many bytes.
 */
function readBinContainer(
  bytes: Buffer,
  expectedMagic: string,
  acceptedVersion: number
): ReadonlyMap<number, readonly BinSection[]> {
  if (bytes.length < 12)
    throw new Error(
      `file is ${bytes.length} bytes, shorter than a ${expectedMagic} container header`
    );
  const magic = bytes.subarray(0, 4).toString("latin1");
  if (magic !== expectedMagic)
    throw new Error(
      `expected container magic "${expectedMagic}", observed ` +
        `"${magic.replace(/[^\x20-\x7e]/g, ".")}"`
    );

  const version = bytes.readUInt32LE(4);
  if (version !== acceptedVersion)
    throw new Error(
      `unsupported ${expectedMagic} container version ${version}; the pinned toolchain ` +
        `produces and consumes exactly version ${acceptedVersion}, and this parser ` +
        "refuses rather than guessing a layout"
    );

  const nSections = bytes.readUInt32LE(8);
  // Each section costs at least 12 header bytes, so a count that cannot fit is a refusal
  // before any allocation or loop based on it.
  if (nSections * 12 > bytes.length - 12)
    throw new Error(
      `the container declares ${nSections} sections, which cannot fit in ` +
        `${bytes.length} bytes`
    );

  const sections = new Map<number, BinSection[]>();
  let pos = 12;
  for (let i = 0; i < nSections; i += 1) {
    if (pos + 12 > bytes.length)
      throw new Error(`the section table is truncated at section index ${i}`);
    const type = bytes.readUInt32LE(pos);
    const size = bytes.readBigUInt64LE(pos + 4);
    pos += 12;
    if (size > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error(`section ${type} declares an impossible size ${size}`);
    const sizeNum = Number(size);
    if (pos + sizeNum > bytes.length)
      throw new Error(
        `section ${type} declares ${sizeNum} bytes but only ` +
          `${bytes.length - pos} remain; the artifact is truncated`
      );
    const list = sections.get(type) ?? [];
    list.push({ start: pos, size: sizeNum });
    sections.set(type, list);
    pos += sizeNum;
  }
  if (pos !== bytes.length)
    throw new Error(
      `${bytes.length - pos} trailing byte(s) follow the last declared section`
    );
  return sections;
}

function uniqueSection(
  sections: ReadonlyMap<number, readonly BinSection[]>,
  type: number,
  what: string
): BinSection {
  const list = sections.get(type);
  if (list === undefined || list.length === 0)
    throw new Error(`${what} is missing required section ${type}`);
  if (list.length > 1)
    throw new Error(
      `${what} declares section ${type} ${list.length} times; a unique section is required`
    );
  return list[0];
}

/**
 * The field width a header declares, validated before it is used as a length.
 *
 * An `n8` that is zero, absurd, or wider than the section it sits in would otherwise index
 * outside the section and read neighbouring data as a prime.
 */
function admitFieldWidth(n8: number, header: BinSection, what: string): void {
  if (n8 === 0 || n8 > 64)
    throw new Error(`${what} declares an implausible field width n8 = ${n8}`);
  if (4 + n8 > header.size)
    throw new Error(
      `${what} declares field width n8 = ${n8}, which does not fit in its ` +
        `${header.size}-byte header section`
    );
}

function bufferToBigIntLE(buf: Buffer): bigint {
  let value = 0n;
  for (let i = buf.length - 1; i >= 0; i -= 1)
    value = (value << 8n) | BigInt(buf[i]);
  return value;
}

interface R1csHeader {
  readonly prime: bigint;
  readonly nVars: number;
  readonly nOutputs: number;
  readonly nPubInputs: number;
  readonly nPrvInputs: number;
  readonly nLabels: bigint;
  readonly nConstraints: number;
}

/**
 * Parse an R1CS section-1 header from the file's own bytes.
 *
 * Layout: `n8` ULE32, the field prime as `n8` little-endian bytes, then `nVars`,
 * `nOutputs`, `nPubInputs` and `nPrvInputs` as ULE32, `nLabels` as ULE64, and
 * `nConstraints` as ULE32. The consumed length must equal the declared section size, so a
 * header carrying extra or missing trailing fields is refused.
 */
function readR1csHeader(bytes: Buffer): R1csHeader {
  const sections = readBinContainer(bytes, "r1cs", R1CS_CONTAINER_VERSION);
  const header = uniqueSection(sections, 1, "the R1CS");
  const need = 4 + 4 * 4 + 8 + 4;
  if (header.size < need)
    throw new Error(
      `the R1CS header section is ${header.size} bytes, too small for its fixed fields`
    );
  let p = header.start;
  const n8 = bytes.readUInt32LE(p);
  p += 4;
  admitFieldWidth(n8, header, "the R1CS header");
  const prime = bufferToBigIntLE(bytes.subarray(p, p + n8));
  p += n8;
  const nVars = bytes.readUInt32LE(p);
  p += 4;
  const nOutputs = bytes.readUInt32LE(p);
  p += 4;
  const nPubInputs = bytes.readUInt32LE(p);
  p += 4;
  const nPrvInputs = bytes.readUInt32LE(p);
  p += 4;
  const nLabels = bytes.readBigUInt64LE(p);
  p += 8;
  const nConstraints = bytes.readUInt32LE(p);
  p += 4;
  if (p - header.start !== header.size)
    throw new Error(
      `the R1CS header consumed ${p - header.start} bytes of a declared ` +
        `${header.size}; the layout does not match`
    );
  return {
    prime,
    nVars,
    nOutputs,
    nPubInputs,
    nPrvInputs,
    nLabels,
    nConstraints,
  };
}

interface PtauHeader {
  readonly n8: number;
  readonly prime: bigint;
  readonly power: number;
  readonly ceremonyPower: number;
}

/** A parsed ptau: its section-1 header and its full section index. */
interface PtauFile {
  readonly header: PtauHeader;
  readonly sections: ReadonlyMap<number, readonly BinSection[]>;
}

/**
 * Parse a ptau container and its section-1 header from the file's own bytes.
 *
 * Layout: `n8` ULE32, the base field prime `q` as `n8` little-endian bytes, then `power`
 * and `ceremonyPower` as ULE32 — exactly what snarkjs 0.7.6 `readPTauHeader` reads,
 * including its rule that the header's consumed length equal the section size. CAPACITY
 * IS `2^power`, READ FROM THE ARTIFACT — never from `manifest.ptau_capacity_class`, which
 * is the claim under test. Whether the curve, width and prepared sections are USABLE is
 * judged by `ptauSetupCompatibility`, not here.
 */
function readPtau(bytes: Buffer): PtauFile {
  const sections = readBinContainer(bytes, "ptau", PTAU_CONTAINER_VERSION);
  const header = uniqueSection(sections, 1, "the ptau");
  const need = 4 + 4 + 4;
  if (header.size < need)
    throw new Error(
      `the ptau header section is ${header.size} bytes, too small for its fixed fields`
    );
  let p = header.start;
  const n8 = bytes.readUInt32LE(p);
  p += 4;
  admitFieldWidth(n8, header, "the ptau header");
  const prime = bufferToBigIntLE(bytes.subarray(p, p + n8));
  p += n8;
  const power = bytes.readUInt32LE(p);
  p += 4;
  const ceremonyPower = bytes.readUInt32LE(p);
  p += 4;
  if (p - header.start !== header.size)
    throw new Error(
      `the ptau header consumed ${p - header.start} bytes of a declared ` +
        `${header.size}; the layout does not match`
    );
  // `2 ** power` must stay an exact integer for the capacity comparison to mean anything.
  if (power === 0 || power > 40)
    throw new Error(`the ptau declares an implausible power ${power}`);
  return { header: { n8, prime, power, ceremonyPower }, sections };
}

function readPtauHeader(bytes: Buffer): PtauHeader {
  return readPtau(bytes).header;
}

/** The BN254 base field `q`, from the repository's existing Fq declaration (§35). */
const BN254_FQ = BigInt(BN254_FQ_MODULUS_DEC);

/**
 * The byte width snarkjs gives a field element of modulus `m`:
 * `(floor((bitLength(m) - 1) / 64) + 1) * 8`, `zkey_new.js`'s own `n8q` / `n8r` formula.
 */
function snarkjsFieldBytes(m: bigint): number {
  return (Math.floor((m.toString(2).length - 1) / 64) + 1) * 8;
}

/** The 2-adicity of `m - 1` — snarkjs's `curve.Fr.s` when `m` is the scalar field. */
function twoAdicity(m: bigint): number {
  let x = m - 1n;
  let s = 0;
  while (x > 0n && (x & 1n) === 0n) {
    x >>= 1n;
    s += 1;
  }
  return s;
}

/**
 * PTAU-RULE R4/R5 — can pinned snarkjs 0.7.6 `groth16 setup` key THIS R1CS from THIS
 * ptau? Derived line by line from `zkey_new.js` and `powersoftau_utils.js`, so that a
 * setup failure (or a silent out-of-section read) is never the first control:
 *
 *   readPTauHeader   the curve is resolved from `q` (`getCurveFromQ`: only bn128 and
 *                    bls12-381 exist) and `n8` must equal that curve's Fq width. PSR-1 is
 *                    Groth16 over BN254 (§25, PV-05), so `q` must be BN254 Fq exactly.
 *   cirPower         `log2(nConstraints + nPubInputs + nOutputs) + 1` with snarkjs's floor
 *                    `log2`, and setup refuses `cirPower > power`.
 *   section 12       absent => "Powers of tau is not prepared."
 *   reads at D = 2^cirPower, sG1 = 2·n8q, sG2 = 4·n8q (Fq2):
 *     §2   tauG1               H points, indices 0 … 2D−2   ≥ (2D−1)·sG1
 *     §4   alphaTauG1          one G1 at the section start   ≥ sG1
 *     §5   betaTauG1           one G1 at the section start   ≥ sG1
 *     §6   betaG2              one G2 at the section start   ≥ sG2
 *     §12  Lagrange tauG1      [(D−1), (2D−1)) and, for H, [(2D−1), (4D−1))   ≥ (4D−1)·sG1
 *     §13  Lagrange tauG2      [(D−1), (2D−1))                ≥ (2D−1)·sG2
 *     §14  Lagrange alphaTauG1 [(D−1), (2D−1))                ≥ (2D−1)·sG1
 *     §15  Lagrange betaTauG1  [(D−1), (2D−1))                ≥ (2D−1)·sG1
 *   The H read above is the `cirPower < Fr.s` branch; BN254 Fr's 2-adicity is derived
 *   from the Fr constant, and a domain reaching it is refused as outside this derivation.
 *
 * §2, §4, §5 and §6 are read by snarkjs with raw offsets and NO section bound, so a short
 * section there would be read silently past its end; that is why each is sized here.
 * These are minimums, not the writer's exact layout, so a larger prepared ptau (a higher
 * power than the circuit needs) is admitted exactly as snarkjs admits it. This is a
 * structural compatibility check; it does not verify the ceremony's cryptography, which
 * is PTAU-RULE R3's digest-at-download control.
 */
function ptauSetupCompatibility(
  ptau: PtauFile,
  r1cs: R1csHeader
): {
  readonly detail: readonly string[];
  readonly problems: readonly string[];
} {
  const detail: string[] = [];
  const problems: string[] = [];
  const { header, sections } = ptau;

  const fqBytes = snarkjsFieldBytes(BN254_FQ);
  if (header.prime !== BN254_FQ)
    problems.push(
      "R4/R5: the ptau header's base field q is not BN254 Fq. snarkjs 0.7.6 resolves the " +
        "curve from q, and PSR-1 is Groth16 over BN254; this artifact cannot key it" +
        (header.prime === PSR1_V1_BN254_FR_MODULUS
          ? " (q holds the SCALAR field Fr, where the base field belongs)"
          : "")
    );
  else
    detail.push(
      "R4 curve: bn128 — the header's base field q equals BN254 Fq " +
        "(lib/zk_prover/proof_encoder.ts)"
    );
  if (header.n8 !== fqBytes)
    problems.push(
      `R5: the header declares n8 = ${header.n8}; snarkjs requires the ${fqBytes}-byte ` +
        "BN254 Fq width"
    );

  const rows = r1cs.nConstraints + r1cs.nPubInputs + r1cs.nOutputs;
  const cirPower = rows.toString(2).length;
  const domain = 2 ** cirPower;
  detail.push(
    `R5 setup domain: 2^${cirPower} = ${domain}, snarkjs cirPower for ${rows} = ` +
      "constraints + public inputs + outputs"
  );
  if (cirPower > header.power)
    problems.push(
      `R5: groth16 setup needs power ${cirPower} for this R1CS but the ptau's power is ` +
        `${header.power} ("circuit too big for this power of tau ceremony")`
    );
  const frTwoAdicity = twoAdicity(PSR1_V1_BN254_FR_MODULUS);
  if (cirPower >= frTwoAdicity)
    problems.push(
      `R5: a 2^${cirPower} domain reaches BN254 Fr's 2-adicity ${frTwoAdicity}, which ` +
        "is outside the setup layout this check derives"
    );

  const sG1 = 2 * fqBytes;
  const sG2 = 4 * fqBytes;
  const needs: readonly (readonly [number, number, string])[] = [
    [2, (2 * domain - 1) * sG1, "tauG1 (H points)"],
    [4, sG1, "alphaTauG1"],
    [5, sG1, "betaTauG1"],
    [6, sG2, "betaG2"],
    [12, (4 * domain - 1) * sG1, "prepared Lagrange tauG1"],
    [13, (2 * domain - 1) * sG2, "prepared Lagrange tauG2"],
    [14, (2 * domain - 1) * sG1, "prepared Lagrange alphaTauG1"],
    [15, (2 * domain - 1) * sG1, "prepared Lagrange betaTauG1"],
  ];
  let sectionsOk = true;
  for (let i = 0; i < needs.length; i += 1) {
    const [id, minBytes, what] = needs[i];
    const list = sections.get(id);
    if (list === undefined || list.length === 0) {
      sectionsOk = false;
      problems.push(
        `R5: section ${id} (${what}) is absent` +
          (id >= 12
            ? ' — the ptau is not prepared for Phase 2 ("Powers of tau is not prepared.")'
            : "")
      );
    } else if (list.length > 1) {
      sectionsOk = false;
      problems.push(`R5: section ${id} (${what}) appears ${list.length} times`);
    } else if (list[0].size < minBytes) {
      sectionsOk = false;
      problems.push(
        `R5: section ${id} (${what}) is ${list[0].size} bytes; groth16 setup reads ` +
          `${minBytes} at this domain`
      );
    }
  }
  if (sectionsOk)
    detail.push(
      "R5 prepared form: sections 2, 4, 5, 6 and 12–15 are present, unique and large " +
        "enough for every read groth16 setup makes at this domain"
    );
  return { detail, problems };
}

// ── Shared run state ──────────────────────────────────────────────────────────

/**
 * Observations one check makes and a later check consumes.
 *
 * ONLY FORWARD, AND ONLY FACTS. A check never rewrites another's verdict; it reads what was
 * observed. When a producer failed, the value is `undefined` and the consumer fails closed
 * with that stated as its reason rather than inventing a default.
 */
interface RunState {
  manifest?: Psr1ArtifactManifest;
  manifestError?: string;
  r1csHeader?: R1csHeader;
  builtR1csPath?: string;
  builtWasmPath?: string;
  observedConstraints?: number;
  outDirUsable?: boolean;
  /** The CANONICAL out-dir P-13 proved lies outside the repository. P-06 writes here. */
  outDirCanonical?: string;
  /** The fresh directory P-06 created for THIS run's compile; removed after the report. */
  p06RunDir?: string;
  circomResolved?: string;
  /** The TypeScript program over the B10 production modules (P-16, P-18), built once. */
  tsProgram?: ts.Program;
  /**
   * Whether ANY filesystem entry occupies F-08's canonical path. Decided by `lstat`, so a
   * dangling link, a directory or an unreadable file is present too; when absence cannot
   * be proven, F-08 is taken as present and nothing may defer.
   */
  f08Present?: boolean;
  /** P-GATE: the ptau admission the retained K-GATE report carries, once admitted. */
  kgateRecord?: PtauAdmissionRecord;
  kgateReportError?: string;
  /** K-GATE: the ptau facts P-11 admitted this run — reported, and retained for P-GATE. */
  kgatePtauAdmission?: PtauAdmissionRecord;
}

// ── §33.1 ptau admission (P-11 R2/R3 at K-GATE) and continuity (P-11 at P-GATE) ──

/**
 * The ptau facts K-GATE admitted. It is carried in the K-GATE `--json` report as
 * `kgate_ptau_admission`, and P-GATE reads it back from there. It is EVIDENCE in F-05's
 * own report, not a manifest. The four F-08 field names are reused so that the P-GATE
 * binding compares like with like. No F-08 field is added.
 */
interface PtauAdmissionRecord {
  readonly ptau_provenance: string;
  readonly ptau_source: string;
  /** The published hash compared at K-GATE; `null` for a local dev ptau (R3's condition). */
  readonly official_published_sha256: string | null;
  readonly ptau_hash_sha256: string;
  readonly ptau_identity: string;
  readonly ptau_capacity_class: number;
  readonly ptau_file_name: string;
  readonly ptau_power: number;
}

/** R4's exact identity — file name, power/capacity class and curve — in one fixed form. */
function ptauIdentityString(fileName: string, power: number): string {
  return `${fileName}; power ${power}, capacity class ${
    2 ** power
  }; curve bn128`;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * A local dev ptau's recorded `powersoftau new` command, parsed and compared with the real
 * header (R2). The record is operator evidence, so it cannot prove the ptau's history. It
 * can contradict it, or fail to state the facts it claims. Either FAILS here.
 */
function localPtauNewCommandProblems(
  record: string,
  header: PtauHeader
): string[] {
  const mentions = (record.match(LOCAL_PTAU_NEW_MENTION) ?? []).length;
  if (mentions === 0)
    return [
      "R2: a locally generated dev ptau's record must carry its exact generating " +
        `command, \`snarkjs powersoftau new ${LOCAL_PTAU_NEW_CURVE} <power>\``,
    ];
  if (mentions > 1)
    return [
      "R2: the record names `powersoftau new` more than once. One ptau has one " +
        "generating `new` command, and two are refused rather than chosen between",
    ];
  const command = record
    .split(RECORD_COMMAND_SEPARATOR)
    .map((s) => s.trim())
    .find((s) => /powersoftau\s+new/i.test(s));
  const tokens = command === undefined ? [] : command.split(/[ \t]+/);
  if (
    tokens.length < 5 ||
    tokens.length > 6 ||
    tokens[0] !== "snarkjs" ||
    tokens[1] !== "powersoftau" ||
    tokens[2] !== "new" ||
    (tokens.length === 6 && !LOCAL_PTAU_NEW_OUTPUT.test(tokens[5]))
  )
    return [
      "R2: the record names `powersoftau new` but does not carry it as a complete " +
        `command. The admitted form is exactly \`snarkjs powersoftau new ` +
        `${LOCAL_PTAU_NEW_CURVE} <power> [<name>.ptau]\`, standing alone between ` +
        "command separators. Quoting, echoing, wrapping or describing the command does " +
        `not record it (observed: "${(command ?? "").slice(0, 80)}")`,
    ];

  const problems: string[] = [];
  const curve = tokens[3].slice(0, 40);
  const power = tokens[4].slice(0, 40);
  if (curve !== LOCAL_PTAU_NEW_CURVE)
    problems.push(
      `R2: the recorded curve "${curve}" is not ${LOCAL_PTAU_NEW_CURVE}, the ` +
        "curve R2's precedent records and R4 identifies"
    );
  if (header.prime !== BN254_FQ)
    problems.push(
      `R2: the recorded curve ${LOCAL_PTAU_NEW_CURVE} contradicts the real header, ` +
        "whose base field is not BN254 Fq"
    );
  if (!LOCAL_PTAU_NEW_POWER.test(power))
    problems.push(`R2: the recorded power "${power}" is not a decimal power`);
  else if (
    Number(power) !== header.power ||
    Number(power) !== header.ceremonyPower
  )
    problems.push(
      `R2: the recorded command generates power ${power}, but the real header ` +
        `records power ${header.power} and ceremony power ${header.ceremonyPower}. ` +
        "The record contradicts the ptau it describes"
    );
  return problems;
}

/**
 * PTAU-RULE R2 admission and R3 verification of a provenance claim against the digest of
 * the real ptau bytes (§33.1 P-11, K-GATE legs).
 *
 * WHAT THIS CAN AND CANNOT ESTABLISH. F-05 downloads nothing and hardcodes no URL, host or
 * hash, because §26.2 and runbook §2.5 select none. So it cannot observe where the bytes
 * came from, and it cannot fetch the official hash itself. What it does mechanically is
 * this. It admits exactly the two R2 branches. It requires each branch's record. It
 * compares the digest it computed from the real bytes with the officially published hash
 * the operator verified at download time. It compares a local dev ptau's recorded
 * generating command with the real header. It refuses every missing, malformed,
 * contradictory or mismatching fact. The ceremony's own cryptography is outside a
 * preflight, as it always was.
 */
function ptauAdmissionProblems(
  provenance: string | undefined,
  source: string | undefined,
  official: string | null | undefined,
  observedDigest: string,
  header: PtauHeader
): { readonly detail: string[]; readonly problems: string[] } {
  const detail: string[] = [];
  const problems: string[] = [];

  if (provenance === undefined)
    problems.push(
      "R2: no provenance class (--ptau-provenance). Unestablished provenance FAILS P-11 at " +
        "K-GATE; it is never deferred because F-08 is absent (§33.1)"
    );
  else if (!PTAU_PROVENANCE_CLASSES.includes(provenance))
    problems.push(
      `R2: "${provenance.slice(
        0,
        40
      )}" is not an admissible provenance. R2 admits exactly ` +
        `${PTAU_PROVENANCE_CLASSES.join(
          " and "
        )}; a mirror, an unverified re-host or any ` +
        "other origin is refused"
    );
  const record = source === undefined ? "" : source.trim();
  if (record.length === 0)
    problems.push(
      "R2: no provenance record (--ptau-source). The origin MUST be recorded (§26.2 R2)"
    );

  if (provenance === PTAU_PROVENANCE_PUBLISHED) {
    let url: URL | undefined;
    try {
      url = new URL(record);
    } catch {
      url = undefined;
    }
    if (
      url === undefined ||
      url.protocol !== "https:" ||
      url.hostname.length === 0
    )
      problems.push(
        "R2: a published ceremony artifact's record is the verified https source URL it " +
          "was downloaded from (runbook §2.5, step 4). This record is not one"
      );
    else
      detail.push(
        `R2: published ceremony artifact; recorded source ${url.href.slice(
          0,
          200
        )}`,
        "R2: the source is the operator's download-time record. F-05 hardcodes no URL or " +
          "host (§26.2), cannot observe where bytes came from, and admits no mirror or " +
          "re-host branch"
      );
    if (official === undefined || official === null)
      problems.push(
        "R3: a published ceremony artifact whose digest was not compared with the " +
          "officially published hash FAILS P-11 at K-GATE (§33.1). Supply the official " +
          "hash verified at download time (--ptau-official-sha256)"
      );
    else if (!SHA256_HEX.test(official.toLowerCase()))
      problems.push(
        "R3: the supplied official hash is not a 64-hex-digit SHA-256 digest"
      );
    else if (official.toLowerCase() !== observedDigest)
      problems.push(
        "R3: DIGEST MISMATCH. The SHA-256 of the real ptau bytes is not the officially " +
          "published hash",
        `R3 official: ${official.toLowerCase()}`,
        `R3 observed: ${observedDigest}`
      );
    else
      detail.push(
        "R3: the SHA-256 computed from the real bytes equals the officially published hash " +
          "verified at download time"
      );
  } else if (provenance === PTAU_PROVENANCE_LOCAL_DEV) {
    if (official !== undefined && official !== null)
      problems.push(
        "R3: a locally generated dev ptau has no officially published hash. Supplying one " +
          "mixes the two R2 branches, and a mixed claim is refused rather than interpreted"
      );
    // The SAME label rule this file applies to a recorded local ptau at P-GATE.
    const upper = record.toUpperCase();
    const devOnly = upper.includes("DEV-ONLY") || upper.includes("DEV ONLY");
    const nonPromotable =
      upper.includes("NON-PROMOTABLE") || upper.includes("NON PROMOTABLE");
    if (!devOnly || !nonPromotable)
      problems.push(
        "R2: a locally generated dev ptau's non-promotable status must be established. " +
          "Its record must carry BOTH DEV-ONLY and NON-PROMOTABLE " +
          `(DEV-ONLY ${devOnly ? "yes" : "NO"}, NON-PROMOTABLE ${
            nonPromotable ? "yes" : "NO"
          })`
      );
    const command = localPtauNewCommandProblems(record, header);
    problems.push(...command);
    if (devOnly && nonPromotable && command.length === 0)
      detail.push(
        "R2: locally generated dev ptau. Its generating command is recorded as " +
          `\`snarkjs powersoftau new ${LOCAL_PTAU_NEW_CURVE} ${header.power}\`, which ` +
          "agrees with the real header, and its DEV-ONLY / NON-PROMOTABLE status is " +
          "recorded. F-05 never promotes it to ceremony standing",
        "R3: SHA-256 computed from the real bytes. R3's official-hash comparison applies " +
          'only "for a published ceremony artifact" (§26.2 R3), so none is required here'
      );
  }
  return { detail, problems };
}

/**
 * P-GATE revalidation of the retained K-GATE admission against the ptau observed NOW. The
 * report is unsigned evidence. Its fields are mutually consistent whenever someone wrote
 * them so, which is why that consistency is not trusted. Digest, file name, power and
 * capacity class are compared with the real bytes, path and header. The R4 identity is
 * re-derived from the real file name and header in R4's one fixed form. Only a record that
 * survives this is what F-08 is then bound to.
 */
function retainedPtauBindingProblems(
  retained: PtauAdmissionRecord,
  actualFileName: string,
  header: PtauHeader,
  observedDigest: string
): string[] {
  const problems: string[] = [];
  const retainedName = JSON.stringify(retained.ptau_file_name.slice(0, 120));
  const actualName = JSON.stringify(actualFileName);
  const observedIdentity = ptauIdentityString(actualFileName, header.power);
  if (retained.ptau_hash_sha256 !== observedDigest)
    problems.push(
      "P-GATE continuity: the ptau supplied now is not the ptau K-GATE admitted. " +
        "Keying is bound to the admitted bytes, and a different ptau is not the one " +
        "the setup used"
    );
  if (retained.ptau_file_name !== actualFileName)
    problems.push(
      `P-GATE continuity: the retained ptau_file_name ${retainedName} is not the ` +
        `file name of the ptau supplied now (${actualName}). R4 identity is observed ` +
        "from the real path, never taken from the report"
    );
  if (
    retained.ptau_power !== header.power ||
    retained.ptau_capacity_class !== 2 ** header.power
  )
    problems.push(
      "P-GATE continuity: the retained K-GATE power or capacity class does not " +
        "describe the real ptau header"
    );
  if (retained.ptau_identity !== observedIdentity)
    problems.push(
      "P-GATE continuity: the retained ptau_identity is not the R4 identity observed " +
        `now from the real file name and header ("${observedIdentity}")`
    );
  return problems;
}

/**
 * P-GATE continuity. F-08's four ptau fields must record the SAME ptau, with the same
 * provenance, identity and capacity class, that K-GATE admitted (§33.1). Each comparison
 * is exact equality with the retained admission. No prose is interpreted.
 */
function ptauContinuityProblems(
  retained: PtauAdmissionRecord,
  recorded: {
    readonly ptau_source: string;
    readonly ptau_hash_sha256: string;
    readonly ptau_identity: string;
    readonly ptau_capacity_class: number;
  }
): string[] {
  const problems: string[] = [];
  if (recorded.ptau_hash_sha256 !== retained.ptau_hash_sha256)
    problems.push(
      "continuity: F-08 ptau_hash_sha256 is not the digest K-GATE admitted " +
        `(${retained.ptau_hash_sha256}); F-08 records a different ptau`
    );
  if (recorded.ptau_capacity_class !== retained.ptau_capacity_class)
    problems.push(
      `continuity: F-08 ptau_capacity_class ${recorded.ptau_capacity_class} is not the ` +
        `capacity class K-GATE admitted (${retained.ptau_capacity_class})`
    );
  if (recorded.ptau_source !== retained.ptau_source)
    problems.push(
      "continuity: F-08 ptau_source is not the provenance record K-GATE admitted"
    );
  if (recorded.ptau_identity !== retained.ptau_identity)
    problems.push(
      "continuity: F-08 ptau_identity is not the identity K-GATE admitted " +
        `("${retained.ptau_identity}")`
    );
  return problems;
}

/**
 * Read the retained K-GATE report back, for P-GATE (§33.1: "the K-GATE report is retained
 * until P-GATE").
 *
 * EVIDENCE ADMISSION, NOT A P-CHECK, like manifest admission. P-11 consumes the result
 * and fails closed on any refusal. Only a report this tool emitted at K-GATE with the
 * K-GATE success verdict, carrying a well-typed admission, is admitted. P-11 then
 * re-applies R2/R3 admission to it and binds it to the real ptau bytes. A report that
 * merely claims admission cannot stand in for one.
 */
function admitKGateReport(o: PreflightOptions, state: RunState): string[] {
  const refuse = (why: string): string[] => {
    state.kgateReportError = why;
    return [`K-GATE report: REFUSED — ${why}`];
  };
  if (o.kgateReportPath === undefined)
    return refuse(
      "no retained K-GATE report was supplied (--kgate-report). P-11's deferred legs " +
        "bind to the ptau K-GATE admitted, so the K-GATE report is retained until P-GATE"
    );
  const report = readJsonObject(o.kgateReportPath);
  if (report === undefined)
    return refuse(
      "the K-GATE report is absent, unreadable, or not a JSON object"
    );
  if (report.tool !== "psr1_artifact_preflight")
    return refuse("the report was not emitted by psr1_artifact_preflight");
  if (report.gate !== "K-GATE")
    return refuse("the report is not a K-GATE report");
  if (report.verdict !== K_GATE_PASSED)
    return refuse(
      `the report's verdict is not ${K_GATE_PASSED}; keying was never authorized by it`
    );
  const a = field(report, "kgate_ptau_admission");
  if (a === undefined)
    return refuse("the report carries no kgate_ptau_admission");
  const str = (k: string): string | undefined =>
    typeof a[k] === "string" ? (a[k] as string) : undefined;
  const int = (k: string): number | undefined =>
    typeof a[k] === "number" && Number.isSafeInteger(a[k])
      ? (a[k] as number)
      : undefined;
  // Narrowed explicitly: `null` (local dev), a string (published), or malformed.
  const officialRaw = a.official_published_sha256;
  const official: string | null | undefined =
    officialRaw === null
      ? null
      : typeof officialRaw === "string"
      ? officialRaw
      : undefined;
  const provenance = str("ptau_provenance");
  const source = str("ptau_source");
  const digest = str("ptau_hash_sha256");
  const identity = str("ptau_identity");
  const fileName = str("ptau_file_name");
  const capacity = int("ptau_capacity_class");
  const power = int("ptau_power");
  if (
    provenance === undefined ||
    source === undefined ||
    digest === undefined ||
    !SHA256_HEX.test(digest) ||
    identity === undefined ||
    fileName === undefined ||
    capacity === undefined ||
    power === undefined ||
    official === undefined
  )
    return refuse(
      "kgate_ptau_admission is missing a field or carries a malformed one"
    );
  state.kgateRecord = {
    ptau_provenance: provenance,
    ptau_source: source,
    official_published_sha256: official,
    ptau_hash_sha256: digest,
    ptau_identity: identity,
    ptau_capacity_class: capacity,
    ptau_file_name: fileName,
    ptau_power: power,
  };
  return [
    `K-GATE report: ADMITTED from ${o.kgateReportPath}`,
    `verdict ${K_GATE_PASSED}; admitted ptau ${digest}`,
  ];
}

// ── P-01 … P-18 ───────────────────────────────────────────────────────────────

function checkP01(o: PreflightOptions): CheckOutcome {
  const branch = git(o.repoRoot, ["rev-parse", "--abbrev-ref", "HEAD"]);
  const commit = git(o.repoRoot, ["rev-parse", "HEAD"]);
  if (
    !branch.executed ||
    branch.status !== 0 ||
    !commit.executed ||
    commit.status !== 0
  )
    return fail(
      "git could not report the branch and commit of this working tree"
    );

  const detail = [`branch: ${branch.head}`, `commit: ${commit.head}`];

  const status = git(o.repoRoot, [
    "status",
    "--porcelain",
    "--",
    ...IDENTITY_PATHS,
  ]);
  if (!status.executed || status.status !== 0)
    return fail(...detail, "git status failed for the identity paths");

  const dirty = gitLines(status);
  if (dirty.length > 0)
    return fail(
      ...detail,
      `the working tree is not clean for ${IDENTITY_PATHS.join(", ")}`,
      `${dirty.length} dirty entr${dirty.length === 1 ? "y" : "ies"}:`,
      ...dirty.slice(0, 20),
      "artifact identity is recorded against a commit; keying from an uncommitted " +
        "tree records an identity no one can reproduce"
    );
  return pass(...detail, `clean for ${IDENTITY_PATHS.join(", ")}`);
}

function checkP02(o: PreflightOptions): CheckOutcome {
  const circuit = path.join(o.repoRoot, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH);
  if (!isFile(circuit))
    return fail(
      `the circuit source is absent at ${PSR1_LITE_V1_CIRCUIT_SOURCE_PATH}`
    );
  const observed = crypto
    .createHash("sha256")
    .update(fs.readFileSync(circuit))
    .digest("hex");
  if (observed !== PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256)
    return fail(
      `frozen:   ${PSR1_LITE_V1_CIRCUIT_SOURCE_SHA256}`,
      `observed: ${observed}`,
      "a circuit-source change is a KEYING IDENTITY BREAK (§5.2): it invalidates the " +
        "R1CS, the wasm, the ptau adequacy determination, the zkey, the VK and every " +
        "outstanding submission core. That is a separately authorized re-key, never a " +
        "B10 implementation step"
    );
  return pass(
    PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
    `sha256 ${observed}`,
    "hashed from the file's own bytes; manifest.circuit_source_hash_sha256 is not " +
      "consulted for this verdict"
  );
}

function checkP03(o: PreflightOptions, state: RunState): CheckOutcome {
  const bin = o.circomBin.length > 0 ? o.circomBin : "circom";
  const resolved =
    o.circomBin.length > 0 ? o.circomBin : resolveOnPath("circom");
  state.circomResolved = resolved ?? bin;

  const result = run(state.circomResolved, ["--version"], o.repoRoot);
  if (!result.executed)
    return fail(
      `circom could not be executed as "${state.circomResolved}"`,
      "pass --circom <path> to name the binary explicitly"
    );
  if (result.status !== 0)
    return fail(`"${state.circomResolved} --version" exited ${result.status}`);

  // THE WHOLE REPORTED VERSION, NOT A SUBSTRING OF IT. Every whitespace-delimited token
  // carrying a dotted number is a version candidate. Exactly one may exist, and that
  // entire token must equal the frozen release: `2.1.6-dev`, `2.1.6.1` or `v2.1.6` is a
  // different token, and a report naming two versions names no single compiler.
  const candidates = result.raw
    .split(/\s+/)
    .filter((token) => /\d+\.\d+/.test(token));
  // Subprocess text reaches a report only bounded, as everywhere else in this file.
  const bounded = (token: string): string => token.slice(0, 40);
  const listed = candidates.slice(0, 4).map(bounded).join(", ");
  if (candidates.length !== 1)
    return fail(
      candidates.length === 0
        ? `no version could be read from: ${result.head}`
        : `the version report names ${candidates.length} version candidates ` +
            `(${listed}); exactly one is required`,
      `binary: ${state.circomResolved}`
    );
  const observed = candidates[0];

  if (observed !== PSR1_LITE_V1_CIRCOM_VERSION)
    return fail(
      `required: ${PSR1_LITE_V1_CIRCOM_VERSION} (the complete version token)`,
      `observed: ${bounded(observed)}`,
      `binary:   ${state.circomResolved}`,
      "no other compiler is substituted; this is a refusal"
    );
  return pass(
    `circom ${observed}`,
    `binary: ${state.circomResolved}`,
    "the absolute path actually executed is recorded, so no PATH ambiguity survives " +
      "this report"
  );
}

/**
 * circomlib's locked registry integrity, exactly as §7 G-09 records it ("EXACT
 * devDependency in root package.json, locked with integrity sha512-O7NQ8…"). §7: "B10
 * must require these same reproducible bytes." The contract hardcodes no snarkjs digest
 * (B10-TOOL-01 requires only "its registry integrity digest"), so none is invented for it.
 */
const CIRCOMLIB_LOCK_INTEGRITY =
  "sha512-O7NQ8OS+J4eshBuoy36z/TwQU0YHw8W3zxZcs4hVwpEll3e4hDm3mgkIPqItN8FDeLEKZFK3YeT/+k8TiLF3/A==";

/**
 * A registry integrity digest in the lockfile convention G-09 established for circomlib
 * and circomlibjs, which B10-TOOL-01 names as "the identical convention": exactly one
 * `sha512-` Subresource Integrity value whose base64 body decodes to 64 bytes.
 */
function isSha512Integrity(value: string): boolean {
  const m = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(value);
  return m !== null && Buffer.from(m[1], "base64").length === 64;
}

/** The npm dependency groups in which a root declaration can appear. */
const DEPENDENCY_GROUPS: readonly string[] = Object.freeze([
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
]);

function readJsonObject(p: string): Record<string, unknown> | undefined {
  if (!isFile(p)) return undefined;
  try {
    const parsed: unknown = JSON.parse(fs.readFileSync(p, "utf8"));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed))
      return undefined;
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function field(
  obj: Record<string, unknown> | undefined,
  key: string
): Record<string, unknown> | undefined {
  const v = obj === undefined ? undefined : obj[key];
  return v !== null && typeof v === "object" && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

/**
 * The declared root dependency specification, judged as §7 and B10-TOOL-01 state it: an
 * EXACT `devDependencies` entry, and no range anywhere else the same name is declared.
 * Returns the problems found; empty means the declaration is exact.
 */
function rootDeclarationProblems(
  declaring: Record<string, unknown> | undefined,
  where: string,
  packageName: string,
  required: string
): string[] {
  if (declaring === undefined)
    return [`${where} could not be read as a JSON object`];
  const problems: string[] = [];
  const dev = field(declaring, "devDependencies")?.[packageName];
  if (dev === undefined)
    problems.push(
      `${where} declares no devDependencies.${packageName}; the pin is a root ` +
        "devDependency (§7, B10-TOOL-01)"
    );
  for (let i = 0; i < DEPENDENCY_GROUPS.length; i += 1) {
    const spec = field(declaring, DEPENDENCY_GROUPS[i])?.[packageName];
    if (spec !== undefined && spec !== required) {
      const shown = JSON.stringify(spec).slice(0, 40);
      problems.push(
        `${where} ${DEPENDENCY_GROUPS[i]}.${packageName} is ${shown}, not the ` +
          `exact "${required}"; a range or any other specification is refused`
      );
    }
  }
  return problems;
}

/**
 * P-04 and P-05 share one body.
 *
 * WHAT IS CHECKED, AND WHY EACH IS AUTHORITY. (1) The ROOT DECLARATION in package.json and
 * its mirror in the lockfile's root entry must be the exact version: §7 and B10-TOOL-01
 * require an EXACT root devDependency and refuse `^`, `~`, `>=`, `latest` and any range —
 * a refusal that has no meaning against lock entries, which always record a resolved
 * version. (2) The LOCK ENTRY must resolve to exactly the version and carry the registry
 * integrity digest: circomlib's is the value §7 records; snarkjs's must be a well-formed
 * sha512 registry digest. (3) The INSTALLED package must identify itself by the same name
 * and version, because `node_modules` is what circom and snarkjs will actually load.
 *
 * WHAT IS NOT CHECKED. Re-proving that the installed file tree equals the locked tarball.
 * No clause assigns that to P-04/P-05, npm verifies the integrity digest itself when
 * `npm ci` installs (§7's recorded procedure), and doing it here would need a tarball
 * source — a network fetch or a new integrity protocol — that this file must not invent.
 *
 * Everything is read from the repository's own files — never from a global install, a
 * PATH lookup or a floating `npx` fetch. Any disagreement refuses.
 */
function checkPinnedPackage(
  o: PreflightOptions,
  packageName: string,
  required: string,
  expectedIntegrity: string | undefined
): CheckOutcome {
  const rootManifest = readJsonObject(path.join(o.repoRoot, "package.json"));
  const lock = readJsonObject(path.join(o.repoRoot, "package-lock.json"));
  const packages = field(lock, "packages");
  if (packages === undefined)
    return fail(
      "package-lock.json is absent, unreadable, or carries no packages map",
      "an unresolvable pin is a refusal, not a default"
    );
  const entry = field(packages, `node_modules/${packageName}`);
  if (entry === undefined)
    return fail(
      `package-lock.json carries no node_modules/${packageName} entry`,
      "an unresolvable pin is a refusal, not a default"
    );

  const declarationProblems = [
    ...rootDeclarationProblems(
      rootManifest,
      "package.json",
      packageName,
      required
    ),
    ...rootDeclarationProblems(
      field(packages, ""),
      'package-lock.json packages[""]',
      packageName,
      required
    ),
  ];
  if (declarationProblems.length > 0) return fail(...declarationProblems);

  if (typeof entry.version !== "string")
    return fail(`the ${packageName} lock entry records no version string`);
  if (entry.version !== required)
    return fail(
      `required: ${required} (exact)`,
      `locked:   ${entry.version.slice(0, 40)}`,
      "a range, or any other version, is a refusal"
    );
  const integrity = entry.integrity;
  if (typeof integrity !== "string")
    return fail(
      `the ${packageName} lock entry records no integrity digest`,
      "the pin and the artifact provenance stand or fall together"
    );
  const integrityHead = `${integrity.slice(0, 24)}…`;
  if (expectedIntegrity !== undefined && integrity !== expectedIntegrity)
    return fail(
      `the ${packageName} lock integrity is not the value §7 records`,
      `recorded by §7: ${expectedIntegrity.slice(0, 24)}…`,
      `locked:         ${integrityHead}`
    );
  if (expectedIntegrity === undefined && !isSha512Integrity(integrity))
    return fail(
      `the ${packageName} lock integrity is not a well-formed sha512 registry digest`,
      "an empty, truncated, non-sha512 or arbitrary integrity string is not the " +
        "registry integrity digest B10-TOOL-01 requires"
    );

  const detail = [
    `package.json devDependencies.${packageName}: "${required}" (exact), mirrored ` +
      'by package-lock.json packages[""]',
    `package-lock.json: ${packageName}@${entry.version} (exact)`,
    `resolved: ${
      typeof entry.resolved === "string"
        ? entry.resolved.slice(0, 120)
        : "(none recorded)"
    }`,
    expectedIntegrity !== undefined
      ? `integrity: ${integrityHead} — equal to the value §7 records`
      : `integrity: ${integrityHead} — a well-formed sha512 registry digest`,
  ];

  const installed = readJsonObject(
    path.join(o.repoRoot, "node_modules", packageName, "package.json")
  );
  if (installed === undefined)
    return fail(
      ...detail,
      `node_modules/${packageName} is not installed; the lockfile pin is not the ` +
        "code that would run"
    );
  if (installed.name !== packageName || installed.version !== required) {
    const name = JSON.stringify(installed.name).slice(0, 40);
    const version = JSON.stringify(installed.version).slice(0, 40);
    return fail(
      ...detail,
      `installed: ${name}@${version} — the installed tree disagrees with the ` +
        "lockfile pin"
    );
  }
  detail.push(
    `installed tree agrees: ${packageName}@${required}`,
    "resolved from the repository's own node_modules; no global install, no PATH " +
      "fallback, no floating npx fetch",
    "installed-file bytes are not re-hashed against the registry tarball: npm verifies " +
      "the integrity digest at install time and no clause assigns a re-proof here"
  );
  return pass(...detail);
}

function checkP04(o: PreflightOptions): CheckOutcome {
  return checkPinnedPackage(
    o,
    "circomlib",
    PSR1_LITE_V1_CIRCOMLIB_VERSION,
    CIRCOMLIB_LOCK_INTEGRITY
  );
}

function checkP05(o: PreflightOptions): CheckOutcome {
  return checkPinnedPackage(
    o,
    "snarkjs",
    PSR1_LITE_V1_SNARKJS_VERSION,
    undefined
  );
}

function checkP06(o: PreflightOptions, state: RunState): CheckOutcome {
  if (state.outDirUsable !== true)
    return fail(
      "the inspection output directory was refused by P-13; no compilation was attempted",
      "a preflight does not write build outputs into unproven space"
    );
  const bin =
    state.circomResolved ?? (o.circomBin.length > 0 ? o.circomBin : "circom");
  // WRITE WHERE P-13 APPROVED, NOT WHERE THE FLAG SPELLED IT. P-13 proved the CANONICAL
  // directory lies outside the repository; using the raw flag value would re-traverse the
  // link it already resolved.
  const outDir = state.outDirCanonical;
  if (outDir === undefined)
    return fail("P-13 recorded no canonical inspection output directory");

  // OUTPUTS OF THIS INVOCATION, NOT FILES THAT WERE ALREADY THERE. The compile goes into a
  // directory this run creates — `mkdtempSync` fails rather than reuse an existing name —
  // and which is verified empty before circom runs. An R1CS or wasm found in it afterwards
  // can only have been written by this compile, so a stale pair left in the out-dir by an
  // earlier run, or planted there, can never stand in for it. Nothing that already existed
  // is deleted or overwritten.
  let runDir: string;
  try {
    runDir = fs.realpathSync(fs.mkdtempSync(path.join(outDir, "psr1_p06_")));
  } catch (e: unknown) {
    return fail(
      `a fresh per-run compile directory could not be created: ${errText(e)}`
    );
  }
  state.p06RunDir = runDir;
  if (path.dirname(runDir) !== outDir)
    return fail(
      "the fresh per-run compile directory does not canonicalize to a child of the " +
        "P-13-approved out-dir"
    );
  if (fs.readdirSync(runDir).length !== 0)
    return fail("the fresh per-run compile directory is not empty");

  const args = [
    PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
    "--r1cs",
    "--wasm",
    "-l",
    "node_modules",
    "-o",
    runDir,
  ];
  const result = run(bin, args, o.repoRoot);
  if (!result.executed) return fail(`circom could not be executed as "${bin}"`);
  if (result.status !== 0)
    return fail(
      `circom exited ${result.status}`,
      `argv: ${args.slice(0, -1).join(" ")} <fresh per-run directory>`,
      `output head: ${result.head}`
    );

  const stem = path.basename(
    PSR1_LITE_V1_CIRCUIT_SOURCE_PATH,
    path.extname(PSR1_LITE_V1_CIRCUIT_SOURCE_PATH)
  );
  const r1cs = path.join(runDir, `${stem}.r1cs`);
  const wasm = path.join(runDir, `${stem}_js`, `${stem}.wasm`);
  if (!isFile(r1cs))
    return fail(
      "circom reported success but this invocation produced no .r1cs",
      "outputs are only accepted from the fresh directory this run created; a " +
        "pre-existing R1CS elsewhere in the out-dir is never adopted"
    );
  if (!isFile(wasm))
    return fail(
      "circom reported success but this invocation produced no witness .wasm",
      "outputs are only accepted from the fresh directory this run created; a " +
        "pre-existing wasm elsewhere in the out-dir is never adopted"
    );
  state.builtR1csPath = r1cs;
  state.builtWasmPath = wasm;

  return pass(
    `circom ${PSR1_LITE_V1_CIRCUIT_SOURCE_PATH} --r1cs --wasm -l node_modules -o ` +
      "<fresh per-run directory>",
    "exit 0, invoked through an argv array with no shell",
    "compiled into a directory this invocation created empty inside the canonical " +
      "out-dir, so both outputs are this compile's own",
    `r1cs: ${path.basename(r1cs)} (${fs.statSync(r1cs).size} bytes)`,
    `wasm: ${path.basename(wasm)} (${fs.statSync(wasm).size} bytes)`,
    "compiled against the P-04 pinned circomlib through -l node_modules, not a global " +
      "include path",
    "these are TRANSIENT INSPECTION OUTPUTS, not retained final artifacts; the per-run " +
      "directory is removed once P-07, P-08 and the digest evidence have read it"
  );
}

function checkP07(state: RunState): CheckOutcome {
  if (state.builtR1csPath === undefined)
    return fail("no R1CS was produced by P-06; there is nothing to parse");
  let header: R1csHeader;
  try {
    header = readR1csHeader(fs.readFileSync(state.builtR1csPath));
  } catch (e: unknown) {
    return fail(
      `the R1CS binary header could not be parsed: ${errText(e)}`,
      "a malformed or truncated R1CS fails closed; it is never partially trusted"
    );
  }
  state.r1csHeader = header;
  state.observedConstraints = header.nConstraints;

  const observedPublic = header.nPubInputs + header.nOutputs;
  const primeOk = header.prime === PSR1_V1_BN254_FR_MODULUS;
  const detail = [
    "parsed from the R1CS section-1 binary header, not from a compiler report or a " +
      "manifest field",
    `public inputs: ${observedPublic} (nPubInputs ${header.nPubInputs}, nOutputs ` +
      `${header.nOutputs})`,
    `private inputs: ${header.nPrvInputs}`,
    `wires (nVars): ${header.nVars}`,
    `labels: ${header.nLabels.toString()}`,
    `curve prime: ${primeOk ? "BN254 Fr" : header.prime.toString()}`,
  ];

  const problems: string[] = [];
  if (observedPublic !== PSR1_LITE_V1_R1CS_SHAPE.public_inputs)
    problems.push(
      `public inputs: required ${PSR1_LITE_V1_R1CS_SHAPE.public_inputs}, observed ` +
        `${observedPublic}`
    );
  if (header.nPrvInputs !== PSR1_LITE_V1_R1CS_SHAPE.private_inputs)
    problems.push(
      `private inputs: required ${PSR1_LITE_V1_R1CS_SHAPE.private_inputs}, observed ` +
        `${header.nPrvInputs}`
    );
  if (!primeOk) problems.push("curve prime: required BN254 Fr");
  // `wires` is contract-owned identity evidence in F-04's frozen PSR1_LITE_V1_R1CS_SHAPE
  // and in manifest.r1cs_shape, so it is recorded and compared here rather than left
  // unobserved. A disagreement is identity drift in the same sense as P-08's.
  if (header.nVars !== PSR1_LITE_V1_R1CS_SHAPE.wires)
    problems.push(
      `wires: frozen identity records ${PSR1_LITE_V1_R1CS_SHAPE.wires}, observed ` +
        `${header.nVars}`
    );

  if (problems.length > 0) return fail(...detail, ...problems);
  return pass(...detail);
}

function checkP08(state: RunState): CheckOutcome {
  if (state.r1csHeader === undefined)
    return fail(
      "P-07 did not parse an R1CS header; no constraint count was read"
    );
  const observed = state.r1csHeader.nConstraints;
  const detail = [
    `constraints read from the R1CS being keyed: ${observed}`,
    `frozen identity: ${PSR1_LITE_V1_R1CS_SHAPE.constraints}`,
  ];
  if (observed !== PSR1_LITE_V1_R1CS_SHAPE.constraints)
    return fail(
      ...detail,
      "identity drift: the circuit this run compiled is not the circuit the frozen " +
        "identity describes, and every downstream artifact would inherit the drift"
    );
  return pass(
    ...detail,
    "recorded, and consumed by P-11's capacity comparison against the real ptau"
  );
}

/**
 * The runner flags that make a green exit mean the named evidence actually RAN.
 *
 * Mocha's own supported mechanisms, not output parsing: `--forbid-pending` fails the run on
 * any `.skip`, `describe.skip`, `xit`, empty `it` or runtime `this.skip()`;
 * `--forbid-only` fails it on any `.only` that would silently narrow the spec set; and
 * `--fail-zero` fails a run that executed no test at all. Without them a disabled
 * extraction or conformance assertion exits 0.
 */
const MOCHA_EVIDENCE_FLAGS: readonly string[] = Object.freeze([
  "--forbid-pending",
  "--forbid-only",
  "--fail-zero",
]);

/** The same flags as report text. */
const MOCHA_EVIDENCE_FLAGS_TEXT = MOCHA_EVIDENCE_FLAGS.join(" ");

/** Run mocha specs through the repository-local runner, never through npx. */
function runMocha(o: PreflightOptions, specs: readonly string[]): RunResult {
  const mocha = path.join(o.repoRoot, "node_modules", ".bin", "mocha");
  if (!isFile(mocha)) return { status: -1, raw: "", head: "", executed: false };
  return run(
    mocha,
    [
      "-r",
      "ts-node/register",
      "--extensions",
      "ts",
      "-t",
      "1000000",
      ...MOCHA_EVIDENCE_FLAGS,
      ...specs,
    ],
    o.repoRoot,
    600
  );
}

/**
 * The counts in mocha's closing summary, for the report only.
 *
 * The verdict is the exit status under MOCHA_EVIDENCE_FLAGS; these counts are recorded so
 * a green result states how much evidence it rests on. Durations are dropped, so the line
 * is deterministic.
 */
function mochaCounts(raw: string): string {
  const last = (word: string): string => {
    const all = raw.match(new RegExp(`^\\s*(\\d+) ${word}\\b`, "gm"));
    if (all === null) return "0";
    const m = /(\d+)/.exec(all[all.length - 1]);
    return m === null ? "0" : m[1];
  };
  return (
    `mocha summary: ${last("passing")} passing, ${last("failing")} failing, ` +
    `${last("pending")} pending`
  );
}

function checkP09(o: PreflightOptions): CheckOutcome {
  if (!isFile(path.join(o.repoRoot, IC02_GATE_TEST)))
    return fail(`the IC-02 extraction gate is absent at ${IC02_GATE_TEST}`);
  const result = runMocha(o, [IC02_GATE_TEST]);
  if (!result.executed)
    return fail("the repository-local mocha runner could not be executed");
  if (result.status !== 0)
    return fail(
      `${IC02_GATE_TEST} exited ${result.status}`,
      "any non-zero exit is a refusal; no individual assertion is tolerated or filtered",
      `run with ${MOCHA_EVIDENCE_FLAGS_TEXT}: a pending, skipped or exclusive ` +
        "test, or a run with no test, is a refusal",
      mochaCounts(result.raw),
      `output head: ${result.head}`
    );
  return pass(
    `${IC02_GATE_TEST} green`,
    mochaCounts(result.raw),
    `run with ${MOCHA_EVIDENCE_FLAGS_TEXT}, so no case was pending, skipped or ` +
      "narrowed by .only"
  );
}

function checkP10(o: PreflightOptions): CheckOutcome {
  const missing = B09_REGRESSION_TESTS.filter(
    (t) => !isFile(path.join(o.repoRoot, t))
  );
  if (missing.length > 0)
    return fail(`absent B09 regression specs: ${missing.join(", ")}`);
  const result = runMocha(o, B09_REGRESSION_TESTS);
  if (!result.executed)
    return fail("the repository-local mocha runner could not be executed");
  if (result.status !== 0)
    return fail(
      `the B09 regression set exited ${result.status}`,
      `specs: ${B09_REGRESSION_TESTS.join(", ")}`,
      "no spec is removed, filtered, skipped, retried or tolerated",
      `run with ${MOCHA_EVIDENCE_FLAGS_TEXT}: a pending, skipped or exclusive ` +
        "test, or a run with no test, is a refusal",
      mochaCounts(result.raw),
      `output head: ${result.head}`
    );
  return pass(
    "all four B09 regression specs green",
    ...B09_REGRESSION_TESTS,
    mochaCounts(result.raw),
    "run exactly as named, with the repository's own timeout convention and " +
      `${MOCHA_EVIDENCE_FLAGS_TEXT}`
  );
}

/**
 * P-11 — PTAU-RULE R1–R5 against P-08's count, split per §33.1.
 *
 * AT BOTH GATES: R1 capacity, R5 compatibility and the R4 identity, all from the real
 * ptau header against the R1CS being keyed, plus the SHA-256 of the real bytes.
 * AT K-GATE: R2 admission and R3 verification of the operator's provenance claim. These
 * are never deferred. Only F-08's recording of the admitted facts, and its binding to this
 * same ptau, may stand NOT_YET_EVALUABLE_POST_KEYING, and only while F-08 is absent.
 * AT P-GATE: the retained K-GATE admission is re-admitted and bound to the real bytes. The
 * recorded-manifest comparisons run as they always did. F-08's four ptau fields must equal
 * what K-GATE admitted.
 */
function checkP11(
  o: PreflightOptions,
  state: RunState,
  mayDefer: boolean
): CheckOutcome {
  if (o.ptauPath === undefined)
    return fail(
      "no ptau artifact was supplied (--ptau)",
      "PTAU-RULE R5 requires capacity to be confirmed against the R1CS BEFORE " +
        "groth16 setup runs; a setup that fails for capacity reasons at runtime is not " +
        "the intended control",
      "F-05 never downloads or generates a ptau. Obtaining one under R1–R5 is a " +
        "separate operator task and a B10 completion gate (§26.2)"
    );
  if (!isFile(o.ptauPath)) return fail("no readable ptau at the supplied path");

  let ptau: PtauFile;
  try {
    ptau = readPtau(fs.readFileSync(o.ptauPath));
  } catch (e: unknown) {
    return fail(
      `the ptau binary container could not be parsed: ${errText(e)}`,
      "a malformed, truncated or unsupported-version ptau fails closed; capacity is " +
        "never guessed"
    );
  }
  const header = ptau.header;

  const observedCapacity = 2 ** header.power;
  const observedDigest = sha256OfFile(o.ptauPath);
  const detail = [
    `R4 identity: ${path.basename(o.ptauPath)}`,
    `R5 container: ptau version ${PTAU_CONTAINER_VERSION}, the one pinned snarkjs ` +
      "0.7.6 reads",
    `R1 capacity: 2^${header.power} = ${observedCapacity} — derived from the ptau's own ` +
      "section-1 header, not from manifest.ptau_capacity_class",
    `ceremony power: 2^${header.ceremonyPower}`,
    `R3 observed sha256: ${observedDigest}`,
  ];
  const problems: string[] = [];

  if (observedCapacity < PSR1_LITE_V1_MIN_PTAU_CAPACITY)
    problems.push(
      `R1: capacity 2^${header.power} is below the frozen minimum class ` +
        `2^${PSR1_LITE_V1_MIN_PTAU_POWER} = ${PSR1_LITE_V1_MIN_PTAU_CAPACITY}; ` +
        "2^15 and the repository's pinned 2^13 precedent are both inadequate"
    );
  if (state.observedConstraints === undefined)
    problems.push(
      "R1: P-08 produced no constraint count, so capacity could not be checked against " +
        "the R1CS actually being keyed"
    );
  else {
    detail.push(
      `R1 compared against P-08's observed ${state.observedConstraints} constraints`
    );
    if (observedCapacity < state.observedConstraints)
      problems.push(
        `R1: capacity ${observedCapacity} is below the ${state.observedConstraints} ` +
          "constraints of the R1CS being keyed"
      );
  }

  // R4 curve and R5 tool compatibility, against the R1CS P-07 parsed — the one that
  // `groth16 setup` would key.
  if (state.r1csHeader === undefined)
    problems.push(
      "R5: P-07 parsed no R1CS header, so groth16 setup compatibility could not be " +
        "checked against the R1CS being keyed"
    );
  else {
    const compatibility = ptauSetupCompatibility(ptau, state.r1csHeader);
    detail.push(...compatibility.detail);
    problems.push(...compatibility.problems);
  }

  const fileName = path.basename(o.ptauPath);
  const identity = ptauIdentityString(fileName, header.power);
  let retained: PtauAdmissionRecord | undefined;
  if (o.gate === "K-GATE") {
    // R2 ADMISSION AND R3 VERIFICATION — K-GATE legs, never deferred (§33.1).
    const admission = ptauAdmissionProblems(
      o.ptauProvenance,
      o.ptauSource,
      o.ptauOfficialSha256,
      observedDigest,
      header
    );
    detail.push(`R4 observed identity: ${identity}`, ...admission.detail);
    problems.push(...admission.problems);
    // Admitted ONLY when every K-GATE leg passed; this is what the report carries and
    // what P-GATE later binds F-08 to.
    if (problems.length === 0 && o.ptauProvenance !== undefined)
      state.kgatePtauAdmission = {
        ptau_provenance: o.ptauProvenance,
        ptau_source: (o.ptauSource ?? "").trim(),
        official_published_sha256:
          o.ptauOfficialSha256 === undefined
            ? null
            : o.ptauOfficialSha256.toLowerCase(),
        ptau_hash_sha256: observedDigest,
        ptau_identity: identity,
        ptau_capacity_class: observedCapacity,
        ptau_file_name: fileName,
        ptau_power: header.power,
      };
  } else {
    // P-GATE: the ptau K-GATE admitted, re-admitted and bound to THESE bytes, THIS file
    // name and THIS header.
    retained = state.kgateRecord;
    detail.push(`R4 observed identity: ${identity}`);
    if (retained === undefined)
      problems.push(
        `P-GATE continuity: ${
          state.kgateReportError ?? "no retained K-GATE report"
        }`
      );
    else {
      const readmission = ptauAdmissionProblems(
        retained.ptau_provenance,
        retained.ptau_source,
        retained.official_published_sha256,
        retained.ptau_hash_sha256,
        header
      );
      problems.push(
        ...readmission.problems.map((p) => `retained K-GATE admission — ${p}`)
      );
      detail.push(`K-GATE admitted sha256: ${retained.ptau_hash_sha256}`);
      problems.push(
        ...retainedPtauBindingProblems(
          retained,
          fileName,
          header,
          observedDigest
        )
      );
    }
  }

  // K-GATE, F-08 ABSENT: every K-GATE leg has now been evaluated. A failing leg fails the
  // whole check. Only the F-08 recording and its binding to this same ptau remain.
  if (mayDefer) {
    if (problems.length > 0) return fail(...detail, ...problems);
    return notYetEvaluable(
      [
        "F-08 recording of the admitted facts: ptau_source, ptau_hash_sha256, " +
          "ptau_identity, ptau_capacity_class",
        "the binding of that F-08 record to this same K-GATE-admitted ptau",
      ],
      ...detail,
      "every K-GATE leg PASSED: R1 capacity, R2 admission, R3 verification, R4 " +
        "identity observed, R5 before setup",
      "the admitted facts are carried in this report's kgate_ptau_admission; retain it " +
        "for P-GATE"
    );
  }

  const manifest = state.manifest;
  if (manifest === undefined)
    problems.push(
      "R2/R3/R4: no admitted manifest, so the recorded provenance, digest and identity " +
        "could not be compared (see the manifest evidence block)"
    );
  else {
    detail.push(`R3 recorded sha256: ${manifest.ptau_hash_sha256}`);
    if (manifest.ptau_hash_sha256 !== observedDigest)
      problems.push(
        "R3: the supplied ptau's bytes do not match manifest.ptau_hash_sha256"
      );
    if (manifest.ptau_capacity_class !== observedCapacity)
      problems.push(
        `R1: manifest.ptau_capacity_class ${manifest.ptau_capacity_class} disagrees ` +
          `with the artifact's real capacity ${observedCapacity}`
      );
    if (manifest.ptau_source.trim().length === 0)
      problems.push("R2: manifest.ptau_source records no provenance");
    if (manifest.ptau_identity.trim().length === 0)
      problems.push("R4: manifest.ptau_identity records no exact identity");
    else detail.push(`R2/R4 recorded identity: ${manifest.ptau_identity}`);

    // A locally generated dev ptau is permitted for the B10 local keying path ONLY while
    // it says so about itself. F-05 records that posture and never promotes it: no local
    // label, and no absence of a label, is read as ceremony provenance.
    const provenance =
      `${manifest.ptau_source} ${manifest.notes}`.toUpperCase();
    const devOnly =
      provenance.includes("DEV-ONLY") || provenance.includes("DEV ONLY");
    const nonPromotable =
      provenance.includes("NON-PROMOTABLE") ||
      provenance.includes("NON PROMOTABLE");
    if (devOnly || nonPromotable) {
      detail.push(
        `R2: recorded as a LOCAL DEV ptau — DEV-ONLY ${
          devOnly ? "yes" : "NO"
        }, ` + `NON-PROMOTABLE ${nonPromotable ? "yes" : "NO"}`,
        "F-05 records this posture and never upgrades a local artifact into " +
          "production-ceremony standing"
      );
      if (!devOnly || !nonPromotable)
        problems.push(
          "R2: a locally generated ptau must be recorded as BOTH dev-only AND " +
            "non-promotable; a partially labelled local artifact is refused rather " +
            "than promoted"
        );
    }

    // P-GATE: F-08 must record the ptau K-GATE admitted — never another (§33.1).
    if (retained !== undefined) {
      const continuity = ptauContinuityProblems(retained, manifest);
      if (continuity.length > 0) problems.push(...continuity);
      else
        detail.push(
          "P-GATE continuity: F-08's ptau_source, ptau_hash_sha256, ptau_identity and " +
            "ptau_capacity_class record exactly the ptau K-GATE admitted"
        );
    }
  }

  if (problems.length > 0) return fail(...detail, ...problems);
  return pass(...detail);
}

function checkP12(o: PreflightOptions): CheckOutcome {
  const hits: string[] = [];
  const scanned: string[] = [];
  const notYetAuthored: string[] = [];
  for (let i = 0; i < B10_CHANGE_PLAN.length; i += 1) {
    const { entry, paths } = B10_CHANGE_PLAN[i];
    for (let k = 0; k < paths.length; k += 1) {
      const abs = path.join(o.repoRoot, paths[k]);
      if (!isFile(abs)) {
        notYetAuthored.push(`${entry} ${paths[k]}`);
        continue;
      }
      scanned.push(paths[k]);
      // RAW BYTES, comments included: a marker is a marker wherever it is written.
      const text = fs.readFileSync(abs, "utf8");
      for (let j = 0; j < MOCK_MARKER_PATTERNS.length; j += 1)
        if (MOCK_MARKER_PATTERNS[j].test(text))
          hits.push(
            `${entry} ${paths[k]}: /${MOCK_MARKER_PATTERNS[j].source}/`
          );
    }
  }

  const detail = [
    `scanned ${scanned.length} existing file(s) of the closed §36 eighteen-entry B10 ` +
      "plan for mock/bypass markers — production, tests, generator, generated module, " +
      "manifest and package files alike, this preflight's own source included",
    notYetAuthored.length === 0
      ? "every plan path is present"
      : `not yet authored at this B10 stage, so nothing to scan: ${notYetAuthored.join(
          "; "
        )}`,
  ];

  const script = path.join(
    o.repoRoot,
    "scripts",
    "ops",
    "check_deploy_artifact_not_mock.sh"
  );
  if (!isFile(script))
    return fail(
      ...detail,
      "scripts/ops/check_deploy_artifact_not_mock.sh is absent"
    );

  if (isFile(o.deployArtifactPath)) {
    const result = run("bash", [script, o.deployArtifactPath], o.repoRoot);
    if (!result.executed)
      return fail(...detail, "the deploy-artifact guard could not be executed");
    if (result.status !== 0)
      return fail(
        ...detail,
        `check_deploy_artifact_not_mock.sh exited ${result.status} for the deploy ` +
          "artifact — such a binary skips Groth16 verification entirely",
        `output head: ${result.head}`
      );
    detail.push(
      "check_deploy_artifact_not_mock.sh clean for target/deploy/shielded_pool_anchor.so"
    );
  } else {
    detail.push(
      "no deploy artifact at target/deploy/shielded_pool_anchor.so, so the guard had " +
        "no binary to inspect. B10 builds no program and F-07 is wired to nothing, so " +
        "this is the expected B10 state and is not itself a marker"
    );
  }

  if (hits.length > 0)
    return fail(...detail, "mock/bypass markers found:", ...hits);
  return pass(...detail, "no mock/bypass marker in any existing B10 plan file");
}

/**
 * The canonical filesystem location a path WILL occupy, decided WITHOUT creating anything.
 *
 * CONTAINMENT IS A PROPERTY OF THE REAL TARGET, NOT THE SPELLING. `path.resolve` only
 * normalizes text: `/tmp/out` spelled outside the repository may be a symlink whose target
 * is inside it, and every byte written through that name lands in tracked space. Comparing
 * the lexical form is therefore a false-green, so P-13 compares this instead.
 *
 * FOR A PATH THAT EXISTS, the answer is its `realpathSync`, so an alias can never change
 * the verdict.
 *
 * FOR A PATH THAT DOES NOT EXIST YET, walking up to the nearest EXISTING ancestor,
 * canonicalizing that, and re-appending the unresolved suffix gives the location the path
 * would occupy once created. That is what lets P-13 refuse `--out-dir /tmp/parent/child`
 * where `/tmp/parent` is a link into the repository, BEFORE `mkdirSync` would create
 * `child` inside it. Deciding after creation would already have written to tracked space.
 *
 * `existed` is reported so the caller can tell an alias it must refuse from a path it may
 * still create.
 *
 * THIS IS NOT A DEFENCE AGAINST CONCURRENT HOSTILE MUTATION. A link swapped between this
 * resolution and the write that follows is outside what a preflight can settle, and no
 * such immunity is claimed. What it does close is the deterministic alias case under the
 * ordinary local operator model, which is where the false-green lived.
 */
function prospectiveCanonicalPath(p: string): {
  readonly canonical: string;
  readonly existed: boolean;
} {
  const absolute = path.resolve(p);
  try {
    return { canonical: fs.realpathSync(absolute), existed: true };
  } catch {
    // Not present yet; fall through to the nearest existing ancestor.
  }
  const suffix: string[] = [];
  let cursor = absolute;
  for (;;) {
    const parent = path.dirname(cursor);
    if (parent === cursor)
      // Reached the filesystem root with nothing existing along the way. The lexical form
      // is all there is, and it is returned unresolved rather than guessed at.
      return { canonical: absolute, existed: false };
    suffix.unshift(path.basename(cursor));
    cursor = parent;
    try {
      const realAncestor = fs.realpathSync(cursor);
      return {
        canonical: path.join(realAncestor, ...suffix),
        existed: false,
      };
    } catch {
      continue;
    }
  }
}

function checkP13(o: PreflightOptions, state: RunState): CheckOutcome {
  state.outDirUsable = false;
  state.outDirCanonical = undefined;
  let root: string;
  try {
    root = fs.realpathSync(o.repoRoot);
  } catch (e: unknown) {
    return fail(`the repository root does not resolve: ${errText(e)}`);
  }

  const within = (p: string): boolean =>
    p === root || p.startsWith(root + path.sep);

  // ── The out-dir, decided on its canonical target BEFORE anything is created ──
  const requested = path.resolve(o.outDir);
  const out = prospectiveCanonicalPath(requested);
  const detail = [`requested inspection output directory: ${requested}`];
  if (out.canonical !== requested)
    detail.push(
      `canonical target: ${out.canonical} ` +
        `(${
          out.existed
            ? "the path itself is a link"
            : "reached through a linked ancestor"
        })`
    );

  if (within(out.canonical))
    return fail(
      ...detail,
      "the inspection output directory's CANONICAL location is inside the repository: " +
        `${out.canonical}`,
      "containment is decided on the real filesystem target rather than the spelling, so " +
        "an external-looking path that resolves through a link into tracked space is " +
        "refused HERE — before any directory is created and before any write probe",
      "§32 forbids every build output from committed space"
    );

  // Only now, with the prospective location proven external, may anything be created.
  try {
    fs.mkdirSync(out.canonical, { recursive: true });
  } catch (e: unknown) {
    return fail(
      ...detail,
      `the inspection output directory could not be created: ${errText(e)}`
    );
  }

  // Re-canonicalize what was ACTUALLY created and re-check it. Prospective and actual must
  // agree; a discrepancy means the path moved under us and is not a placement to trust.
  let actual: string;
  try {
    actual = fs.realpathSync(out.canonical);
  } catch (e: unknown) {
    return fail(
      ...detail,
      `the created inspection output directory does not resolve: ${errText(e)}`
    );
  }
  if (actual !== out.canonical)
    return fail(
      ...detail,
      `the created directory canonicalizes to ${actual}, not to the ${out.canonical} ` +
        "this check approved; prospective and actual placement disagree"
    );
  if (within(actual))
    return fail(
      ...detail,
      `the created inspection output directory is inside the repository: ${actual}`
    );

  // The probe runs only after both containment gates have passed.
  try {
    const probe = path.join(actual, ".psr1_preflight_write_probe");
    fs.writeFileSync(probe, "");
    fs.unlinkSync(probe);
  } catch (e: unknown) {
    return fail(
      ...detail,
      `the inspection output directory is not writable: ${errText(e)}`
    );
  }

  detail.push(
    `canonical inspection output directory: ${actual}`,
    "outside the repository work tree by canonical location, and writable",
    "therefore no inspection output can become a tracked retained artifact"
  );

  // ── Supplied artifact paths, also by canonical location ──
  //
  // An EXISTING artifact is judged by its real target, so `/tmp/key.zkey` linked to a file
  // inside the repository is refused however external its name looks. A MISSING one gets
  // no fabricated realpath and no verdict here: P-11 and P-17 own artifact presence, and
  // P-13 is a placement check, not an existence check.
  const supplied: { readonly label: string; readonly raw: string }[] = [];
  if (o.ptauPath !== undefined)
    supplied.push({ label: "ptau", raw: o.ptauPath });
  if (o.provingKeyPath !== undefined)
    supplied.push({
      label: "proving key (--proving-key)",
      raw: o.provingKeyPath,
    });
  if (o.verificationKeyPath !== undefined)
    supplied.push({ label: "verification key", raw: o.verificationKeyPath });

  // THE KEY P-17 ACTUALLY EVALUATES IS PLACED TOO. With no override, P-17 reads the
  // manifest's recorded location, so leaving it out would let an ignored, repository-
  // resident zkey pass every placement rule while P-17 verifies its digest. The location
  // comes from F-04's own path selection — the report the P-17 owner produces — rather
  // than a second copy of that rule here. Manifest admission precedes every check, so it
  // is known now; with no admitted manifest there is no recorded location to place, and
  // P-17 fails closed on that absence itself.
  const recordedKey =
    state.manifest === undefined
      ? undefined
      : inspectPsr1ProvingKey(state.manifest, undefined).location;
  if (recordedKey === undefined)
    detail.push(
      "no admitted manifest, so there is no recorded proving-key location to place; " +
        "P-17 owns the absent record (FAIL at P-GATE; not yet evaluable at K-GATE)"
    );
  else if (recordedKey.trim().length === 0)
    // An empty string would resolve to the process cwd, which is not a recorded location.
    detail.push(
      "the manifest records an empty proving_key_storage_location, so there is " +
        "nothing to place; P-17 refuses it"
    );
  else
    supplied.push({
      label: "proving key at its recorded location",
      raw: recordedKey,
    });

  const offenders: string[] = [];
  let evaluated = 0;
  let notPresent = 0;
  for (let i = 0; i < supplied.length; i += 1) {
    const { label, raw } = supplied[i];
    const resolved = prospectiveCanonicalPath(raw);
    if (!resolved.existed) {
      notPresent += 1;
      detail.push(
        `${label}: not present at its supplied path; containment not evaluated, and its ` +
          "owner check applies"
      );
      continue;
    }
    evaluated += 1;
    if (!within(resolved.canonical)) continue;
    const ignored = git(o.repoRoot, [
      "check-ignore",
      "-q",
      "--",
      resolved.canonical,
    ]);
    offenders.push(
      `${label}: canonical location ${path.relative(
        root,
        resolved.canonical
      )} lies ` +
        `inside the repository (git check-ignore: ${
          ignored.executed && ignored.status === 0 ? "ignored" : "NOT IGNORED"
        })`
    );
  }
  if (offenders.length > 0)
    return fail(
      ...detail,
      "artifacts whose CANONICAL location is inside the repository:",
      ...offenders,
      "a link whose name is external does not make its target external, and an " +
        "ignored path inside the repository is still inside it"
    );

  state.outDirCanonical = actual;
  state.outDirUsable = true;
  detail.push(
    supplied.length === 0
      ? "no artifact paths to place yet"
      : `${evaluated} artifact path(s) canonically checked, ${notPresent} not ` +
          "present; none inside the repository"
  );
  return pass(...detail);
}

function checkP14(o: PreflightOptions): CheckOutcome {
  // THE GIT INDEX IS THE EVIDENCE, NOT THE WORK TREE. `diff --cached` reports exactly what
  // is STAGED; an untracked, unstaged or ignored artifact is none of those and must not be
  // reported as a §32 violation.
  const staged = git(o.repoRoot, ["diff", "--cached", "--name-only"]);
  if (!staged.executed || staged.status !== 0)
    return fail("git could not report the staged path set from the index");
  const paths = gitLines(staged);
  if (paths.length === 0)
    return pass(
      "the git index is empty; nothing is staged, so no §32 forbidden path can be",
      "untracked and unstaged artifacts are deliberately NOT counted here"
    );

  const offenders = new Set<string>();
  for (let i = 0; i < paths.length; i += 1)
    for (let j = 0; j < FORBIDDEN_STAGED_PATTERNS.length; j += 1)
      if (FORBIDDEN_STAGED_PATTERNS[j].test(paths[i])) offenders.add(paths[i]);

  if (offenders.size > 0)
    return fail(
      `${paths.length} path(s) staged in the index`,
      "§32 forbidden artifacts are staged:",
      ...Array.from(offenders),
      "no large key file, R1CS, wasm, ptau or witness is ever added to git; only the " +
        "generated Rust VK module and the manifest are committed"
    );
  return pass(
    `${paths.length} path(s) staged in the index, none from §32's forbidden set`
  );
}

/**
 * P-15 G1's conformance conjunct, "every conformance run is executed at ONE manifest
 * version hash" (NEM §15.1), a K-GATE leg under §33.1. The conformance runs (P-09, P-10)
 * execute against this repository. Its TypeScript and Rust NEM declarations must each
 * name exactly the §1.3 hash.
 */
function nemPinEvidence(o: PreflightOptions): {
  readonly detail: string[];
  readonly problems: string[];
  /** The Rust pin's value when exactly one declaration exists, for G1's release-record conjunct. */
  readonly rustPin: string | undefined;
} {
  const detail: string[] = [];
  const problems: string[] = [];
  let rustPin: string | undefined;
  if (PSR1_LITE_V1_NEM_SHA256 !== NEM_SHA256_CONTRACT)
    problems.push(
      "G1: lib/zk_indexer/psr1_identity_registry.ts pins a NEM hash other than §1.3's"
    );
  else detail.push("TypeScript NEM pin == §1.3");
  const rust = path.join(o.repoRoot, RUST_NEM_PIN_MODULE);
  if (!isFile(rust))
    problems.push(
      `G1: ${RUST_NEM_PIN_MODULE} is absent; the Rust NEM pin is unreadable`
    );
  else {
    const pins = Array.from(
      stripComments(fs.readFileSync(rust, "utf8")).matchAll(
        /\bpub\s+const\s+PSR1_LITE_V1_NEM_SHA256\s*:\s*&str\s*=\s*"([^"]*)"\s*;/g
      )
    ).map((m) => m[1]);
    if (pins.length === 1) rustPin = pins[0];
    if (pins.length !== 1)
      problems.push(
        `G1: ${RUST_NEM_PIN_MODULE} declares PSR1_LITE_V1_NEM_SHA256 ${pins.length} ` +
          "time(s); exactly one declaration is required"
      );
    else if (pins[0] !== NEM_SHA256_CONTRACT)
      problems.push(
        `G1: ${RUST_NEM_PIN_MODULE} pins a NEM hash other than §1.3's`
      );
    else detail.push("Rust NEM pin == §1.3");
  }
  return { detail, problems, rustPin };
}

/**
 * P-15 G1's release-record conjunct at P-GATE: "the exact manifest version hash … is
 * recorded in the release record" (NEM §15.1), whose vehicle is F-08 (§33.1). The P-15/G1
 * resolution authority fixes the record as F-08 `nem_hash_sha256`, holding the NEM's
 * complete-file SHA-256, in agreement with both source pins.
 *
 * ADMISSION OF F-08 IS NOT THIS CONJUNCT. Admission proves F-08's shape; this compares the
 * recorded value itself. Every comparison is exact equality with a lowercase 64-hex value,
 * so a missing, malformed, uppercase, truncated or substituted hash (the NEM §18 trailer
 * hash included) cannot pass.
 */
function nemReleaseRecordProblems(
  recorded: unknown,
  sealed: string,
  typescriptPin: string,
  rustPin: string | undefined
): string[] {
  if (typeof recorded !== "string" || !SHA256_HEX.test(recorded))
    return [
      "F-08 nem_hash_sha256 is missing or is not 64 lowercase hex characters",
    ];
  const problems: string[] = [];
  if (recorded !== sealed)
    problems.push(
      "F-08 nem_hash_sha256 is not the sealed NEM complete-file SHA-256 (§1.3)"
    );
  if (recorded !== typescriptPin)
    problems.push(
      "F-08 nem_hash_sha256 disagrees with the TypeScript NEM pin " +
        "(lib/zk_indexer/psr1_identity_registry.ts)"
    );
  if (rustPin === undefined)
    problems.push(
      `the Rust NEM pin (${RUST_NEM_PIN_MODULE}) is not exactly one readable declaration`
    );
  else if (recorded !== rustPin)
    problems.push(
      `F-08 nem_hash_sha256 disagrees with the Rust NEM pin (${RUST_NEM_PIN_MODULE})`
    );
  return problems;
}

function checkP15(
  o: PreflightOptions,
  state: RunState,
  soFar: readonly CheckResult[],
  mayDefer: boolean
): CheckOutcome {
  const statusOf = (id: string): string =>
    soFar.find((r) => r.id === id)?.status ?? "not run";

  const ic02 = statusOf("P-09");
  const conformance = statusOf("P-10");
  const viaGates =
    ic02 === "PASS" && conformance === "PASS" ? "RECORDED" : "UNRECORDED";

  // THE K-GATE LEGS (§33.1): G2, G3, G4 via IC-02 and conformance; G5; and G1's
  // conformance conjunct. Evaluated at BOTH gates.
  const nem = nemPinEvidence(o);
  const g1Conformance =
    `${
      viaGates === "RECORDED" && nem.problems.length === 0
        ? "RECORDED"
        : "UNRECORDED"
    } — conformance conjunct: this run's conformance (P-09 ${ic02}, P-10 ` +
    `${conformance}) executes at ONE NEM hash, ${NEM_SHA256_CONTRACT.slice(
      0,
      8
    )}… ` +
    `(§1.3)${nem.detail.length > 0 ? `: ${nem.detail.join(", ")}` : ""}`;
  const g2 =
    `${viaGates} — numeral/role injectivity via the IC-02 extraction gate ` +
    `(P-09 ${ic02}) and the conformance set (P-10 ${conformance})`;
  const g3 =
    `${viaGates} — Rust · TypeScript · Program · Circuit conformance via P-10 ` +
    `(${conformance}); the circuit target via P-09 (${ic02})`;
  const g4 = `${viaGates} — circuit literal and topology extraction via IC-02 (P-09 ${ic02})`;

  if (mayDefer) {
    const kLegs = new Map<string, string>([
      ["G1", g1Conformance],
      ["G2", g2],
      ["G3", g3],
      ["G4", g4],
      [
        "G5",
        "RECORDED — unresolved prose-only encoding ambiguity count == 0, frozen by the " +
          "NEM §15.2 trailer and carried by the repository's frozen encoding versions " +
          `b01=${PSR1_V1_B01_CONTRACT_ENCODING_VERSION.toString()}, ` +
          `b02=${PSR1_V1_B02_RELATION_ENCODING_VERSION.toString()} (lib/psr1/bind.ts)`,
      ],
    ]);
    const detail = Array.from(kLegs).map(([g, s]) => `${g}: ${s}`);
    const unrecorded = Array.from(kLegs)
      .filter(([, s]) => s.startsWith("UNRECORDED"))
      .map(([g]) => g);
    if (unrecorded.length > 0)
      return fail(
        ...detail,
        ...nem.problems,
        `unrecorded K-GATE leg(s): ${unrecorded.join(", ")}`,
        "a failing K-GATE leg fails the whole check; it is never deferred"
      );
    return notYetEvaluable(
      [
        "G1 release-record conjunct: the NEM hash recorded in the release record, whose " +
          "established vehicle is artifact_manifest.json (F-08)",
        "G6: the deployment_scope / audit_status labels on the B10 artifacts (F-08)",
      ],
      ...detail,
      "every K-GATE leg is RECORDED"
    );
  }

  const manifest = state.manifest;
  if (manifest === undefined)
    return fail(
      "G1: no admitted manifest, and artifact_manifest.json is the established vehicle " +
        "for the pinned hash and the release record",
      state.manifestError ?? "the manifest could not be admitted",
      "no manifest is synthesized and no gate is downgraded to N/A; this fails closed"
    );

  const scopeOk = manifest.deployment_scope === "devnet-only";
  const auditOk = manifest.audit_status === "not-audited";

  // G1'S RELEASE-RECORD CONJUNCT IS EVALUATED HERE, NEVER INFERRED FROM ADMISSION: the NEM
  // hash F-08 records must equal the sealed hash and both source pins, and the
  // conformance conjunct above must also hold.
  const release = nemReleaseRecordProblems(
    manifest.nem_hash_sha256,
    NEM_SHA256_CONTRACT,
    PSR1_LITE_V1_NEM_SHA256,
    nem.rustPin
  );

  const gates = new Map<string, string>([
    [
      "G1",
      g1Conformance.startsWith("UNRECORDED")
        ? g1Conformance
        : release.length > 0
        ? `UNRECORDED — release-record conjunct: ${release.join("; ")}`
        : "RECORDED — release-record conjunct: F-08 nem_hash_sha256 " +
          `${manifest.nem_hash_sha256.slice(0, 8)}… equals the sealed NEM ` +
          "complete-file SHA-256 (§1.3), the TypeScript NEM pin and the Rust NEM pin; " +
          `manifest admitted at schema_version ${manifest.schema_version}, circuit ` +
          `${manifest.circuit}; ${g1Conformance.slice("RECORDED — ".length)}`,
    ],
    ["G2", g2],
    ["G3", g3],
    ["G4", g4],
    [
      "G5",
      "RECORDED — unresolved prose-only encoding ambiguity count == 0, frozen by the " +
        "NEM §15.2 trailer and carried by the admitted encoding versions " +
        `b01=${manifest.contract_encoding_version_b01}, ` +
        `b02=${manifest.relation_encoding_version_b02}`,
    ],
    [
      "G6",
      `${scopeOk && auditOk ? "RECORDED" : "UNRECORDED"} — deployment_scope ` +
        `"${manifest.deployment_scope}", audit_status "${manifest.audit_status}". The ` +
        "bounded recording obligation is that B10 artifacts are devnet-only and " +
        'not-audited, and are NOT yet "considered valid"; OP-10 closes at B11 and is ' +
        "not a B10 blocker",
    ],
  ]);

  const detail = NEM_GATES.map((g) => `${g}: ${gates.get(g) ?? "UNRECORDED"}`);
  const unrecorded = NEM_GATES.filter((g) =>
    (gates.get(g) ?? "UNRECORDED").startsWith("UNRECORDED")
  );
  if (unrecorded.length > 0)
    return fail(
      ...detail,
      ...nem.problems,
      `unrecorded gate(s): ${unrecorded.join(", ")}`,
      "every gate must carry a recorded status; an unevaluated gate is not a passing one"
    );
  return pass(...detail);
}

// ── TypeScript surface evidence (P-16, P-18) ─────────────────────────────────

/**
 * The TypeScript program over the B10 production modules, built once per run.
 *
 * THE CHECKER, NOT A REGEX, DECIDES WHAT A MODULE EXPORTS AND WHAT A SIGNATURE ACCEPTS.
 * `export function`, `export const`, a declaration later listed in `export { … }`, an
 * alias `export { a as b }`, `export … from` and `export *` all resolve to one exported
 * symbol table, and a parameter's type is what it is whatever the parameter is named.
 * The compiler options are the repository's own `tsconfig.json`, and `typescript` is
 * already a root devDependency, so nothing is added.
 */
function productionProgram(o: PreflightOptions, state: RunState): ts.Program {
  if (state.tsProgram !== undefined) return state.tsProgram;
  const read = ts.readConfigFile(path.join(o.repoRoot, "tsconfig.json"), (p) =>
    ts.sys.readFile(p)
  );
  if (read.error !== undefined)
    throw new Error(
      "tsconfig.json could not be read: " +
        ts.flattenDiagnosticMessageText(read.error.messageText, " ")
    );
  const config = read.config as { compilerOptions?: unknown } | undefined;
  const converted = ts.convertCompilerOptionsFromJson(
    config?.compilerOptions ?? {},
    o.repoRoot
  );
  if (converted.errors.length > 0)
    throw new Error(
      "tsconfig.json compilerOptions are invalid: " +
        ts.flattenDiagnosticMessageText(converted.errors[0].messageText, " ")
    );
  const roots = B10_PRODUCTION_MODULES.map((m) =>
    path.join(o.repoRoot, m)
  ).filter(isFile);
  state.tsProgram = ts.createProgram(roots, {
    ...converted.options,
    noEmit: true,
  });
  return state.tsProgram;
}

/** The exported symbols of one module, as the checker resolves them; `undefined` if absent. */
function moduleExports(
  program: ts.Program,
  repoRoot: string,
  rel: string
): readonly ts.Symbol[] | undefined {
  const sf = program.getSourceFile(path.join(repoRoot, rel));
  if (sf === undefined) return undefined;
  const checker = program.getTypeChecker();
  const moduleSymbol = checker.getSymbolAtLocation(sf);
  return moduleSymbol === undefined
    ? []
    : checker.getExportsOfModule(moduleSymbol);
}

function resolveAlias(checker: ts.TypeChecker, s: ts.Symbol): ts.Symbol {
  return (s.flags & ts.SymbolFlags.Alias) !== 0
    ? checker.getAliasedSymbol(s)
    : s;
}

/** Whether a declaration lives in repository source rather than a library typing. */
function isRepoDeclaration(program: ts.Program, decl: ts.Node): boolean {
  const sf = decl.getSourceFile();
  return (
    !sf.isDeclarationFile &&
    !program.isSourceFileDefaultLibrary(sf) &&
    !program.isSourceFileFromExternalLibrary(sf) &&
    !sf.fileName.split(/[\\/]/).includes("node_modules")
  );
}

/**
 * The generic-retry hits one exported symbol contributes (§9.7, §19.1).
 *
 * THE EXPORTED NAME, THE DECLARED NAME AND EVERY MEMBER. An export named `retry` in any
 * spelling of the export syntax, a default export of a function named `retry`, and a
 * `retry` member reachable through the exported value or type — a class method, an
 * object-literal property, a namespace member, an interface member, or a member of what
 * an exported function returns — are each a production `retry()` surface. Only
 * identifiers are compared, never comments or strings, and members are followed into
 * repository-declared types only, to `RETRY_SURFACE_MAX_DEPTH`.
 */
function retrySurfaceHits(
  program: ts.Program,
  rel: string,
  exported: ts.Symbol
): string[] {
  const checker = program.getTypeChecker();
  const hits: string[] = [];
  const exportedName = exported.getName();
  const target = resolveAlias(checker, exported);
  // The DECLARED identifier too: `export default function retry()` is exported under the
  // symbol name `default`, and only its declaration still carries the name `retry`.
  const declaredNames = (target.declarations ?? []).map((d) => {
    const n = ts.getNameOfDeclaration(d);
    return n !== undefined && ts.isIdentifier(n) ? n.text : "";
  });
  const declaredRetry = [target.getName(), ...declaredNames].find((n) =>
    GENERIC_RETRY_NAME.test(n)
  );
  if (GENERIC_RETRY_NAME.test(exportedName))
    hits.push(`${rel}: export ${exportedName}`);
  else if (declaredRetry !== undefined)
    hits.push(`${rel}: export ${exportedName} is ${declaredRetry}`);

  const seen = new Set<ts.Type>();
  const visit = (type: ts.Type, trail: string, depth: number): void => {
    if (depth > RETRY_SURFACE_MAX_DEPTH || seen.has(type)) return;
    seen.add(type);
    const props = checker.getPropertiesOfType(type);
    for (let i = 0; i < props.length; i += 1) {
      const name = props[i].getName();
      if (GENERIC_RETRY_NAME.test(name)) hits.push(`${rel}: ${trail}.${name}`);
      const decl = props[i].valueDeclaration ?? props[i].declarations?.[0];
      if (decl !== undefined && isRepoDeclaration(program, decl))
        visit(
          checker.getTypeOfSymbolAtLocation(props[i], decl),
          `${trail}.${name}`,
          depth + 1
        );
    }
    const signatures = [
      ...type.getCallSignatures(),
      ...type.getConstructSignatures(),
    ];
    for (let i = 0; i < signatures.length; i += 1)
      visit(signatures[i].getReturnType(), `${trail}()`, depth + 1);
  };

  const decl = target.valueDeclaration ?? target.declarations?.[0];
  if (decl !== undefined) {
    if ((target.flags & ts.SymbolFlags.Value) !== 0)
      visit(checker.getTypeOfSymbolAtLocation(target, decl), exportedName, 0);
    if (
      (target.flags &
        (ts.SymbolFlags.Class |
          ts.SymbolFlags.Interface |
          ts.SymbolFlags.TypeAlias)) !==
      0
    )
      visit(checker.getDeclaredTypeOfSymbol(target), exportedName, 0);
  }
  return hits;
}

/**
 * P-16. K-GATE legs: the §19 lifecycle operations present and no generic `retry()` in the
 * surface. The one post-keying leg is `manifest.retry_policy == "POLICY_C"`, an F-08
 * field binding an ARTIFACT SET to the host posture (§31). No artifact set exists before
 * keying.
 */
function checkP16(
  o: PreflightOptions,
  state: RunState,
  mayDefer: boolean
): CheckOutcome {
  const manifest = state.manifest;
  const detail: string[] = [];
  const problems: string[] = [];

  if (mayDefer)
    detail.push(
      "manifest.retry_policy: not yet evaluable — F-08 is absent at K-GATE, and no " +
        "artifact set exists for it to bind"
    );
  else if (manifest === undefined)
    problems.push(
      "manifest.retry_policy could not be read: " +
        (state.manifestError ?? "the manifest could not be admitted")
    );
  else {
    detail.push(`manifest.retry_policy: "${manifest.retry_policy}"`);
    if (manifest.retry_policy !== PSR1_LITE_V1_RETRY_POLICY)
      problems.push(
        `retry_policy must be "${PSR1_LITE_V1_RETRY_POLICY}", observed ` +
          `"${manifest.retry_policy}"`
      );
  }

  // SOURCE EVIDENCE, NOT COMMENTS. Each operation must appear as a real exported function
  // declaration in the accepted owner; a prose claim that it exists is not accepted.
  const lifecycle = path.join(o.repoRoot, LIFECYCLE_MODULE);
  if (!isFile(lifecycle))
    problems.push(
      `${LIFECYCLE_MODULE} is absent; the §19 operations have no owner`
    );
  else {
    const text = stripComments(fs.readFileSync(lifecycle, "utf8"));
    for (let i = 0; i < LIFECYCLE_OPERATIONS.length; i += 1) {
      const op = LIFECYCLE_OPERATIONS[i];
      const missing = op.exports.filter(
        (name) => !new RegExp(`export\\s+function\\s+${name}\\b`).test(text)
      );
      if (missing.length > 0)
        problems.push(
          `§19 ${op.operation} is not exported by ${LIFECYCLE_MODULE}: missing ` +
            missing.join(", ") +
            " — accepted F-15 no longer matches the contract surface"
        );
      else
        detail.push(`§19 ${op.operation} present as ${op.exports.join(" + ")}`);
    }
  }

  // THE EXPORTED API SURFACE, AS THE CHECKER RESOLVES IT. Every export form reaches the
  // same symbol table, so no export spelling can hide a `retry`.
  const retrySurface: string[] = [];
  let program: ts.Program | undefined;
  try {
    program = productionProgram(o, state);
  } catch (e: unknown) {
    problems.push(
      `the B10 production export surface could not be resolved: ${errText(e)}`
    );
  }
  let modulesResolved = 0;
  if (program !== undefined)
    for (let i = 0; i < B10_PRODUCTION_MODULES.length; i += 1) {
      const rel = B10_PRODUCTION_MODULES[i];
      if (!isFile(path.join(o.repoRoot, rel))) continue;
      const exported = moduleExports(program, o.repoRoot, rel);
      if (exported === undefined) {
        problems.push(`${rel} could not be loaded by the TypeScript checker`);
        continue;
      }
      modulesResolved += 1;
      for (let j = 0; j < exported.length; j += 1)
        retrySurface.push(...retrySurfaceHits(program, rel, exported[j]));
    }
  if (retrySurface.length > 0)
    problems.push(
      "a generic retry() surface is present:",
      ...Array.from(new Set(retrySurface)),
      "a call that silently chose between cached reuse and construction would make the " +
        'difference between "we resent bytes" and "we spent a new e" invisible at the ' +
        "call site"
    );
  else if (program !== undefined)
    detail.push(
      `no generic retry() in the exported API surface of ${modulesResolved} B10 ` +
        "production module(s): exported names, re-exports, and class, object, " +
        "namespace, interface and returned members, resolved by the TypeScript checker"
    );

  if (problems.length > 0) return fail(...detail, ...problems);
  if (mayDefer)
    return notYetEvaluable(
      [
        'manifest.retry_policy == "POLICY_C" — the F-08 field that binds the artifact ' +
          "set to this host posture (§31)",
      ],
      ...detail,
      "every K-GATE leg PASSED: the §19 lifecycle operations are present and no generic " +
        "retry() is in the surface"
    );
  return pass(...detail);
}

function checkP17(
  o: PreflightOptions,
  state: RunState,
  mayDefer: boolean
): CheckOutcome {
  // WHOLLY POST-KEYING (§33.1): K-GATE evaluates nothing of P-17. The final zkey, its
  // digest, its retention state and its storage location do not exist before keying,
  // and none is assumed, placeholdered or synthesized here.
  if (mayDefer)
    return notYetEvaluable(
      [
        "proving_key_retention, proving_key_hash_sha256 and proving_key_storage_location " +
          "(F-08)",
        "the final zkey itself: present at its recorded location, digest-verified (§27)",
      ],
      "K-GATE evaluates no leg of P-17; it is wholly post-keying"
    );

  const manifest = state.manifest;
  if (manifest === undefined)
    return fail(
      "no admitted manifest, so proving_key_retention could not be read",
      state.manifestError ?? "the manifest could not be admitted",
      "an unreadable retention posture fails closed; it is never assumed retained"
    );

  const detail = [
    `manifest.proving_key_retention: "${manifest.proving_key_retention}"`,
    "manifest.proving_key_storage_location: " +
      (manifest.proving_key_storage_location.trim().length > 0
        ? "recorded"
        : "EMPTY"),
  ];

  if (manifest.proving_key_retention === "retired") {
    const report = inspectPsr1ProvingKey(manifest, undefined);
    return notApplicable(
      ...detail,
      "the manifest records an explicit RETIREMENT, which the contract accepts as a " +
        "recorded state rather than a missing key (§34.10 ZK-T3). P-17's presence and " +
        'digest clauses are conditional on "retained-active" and do not apply',
      `usable for new attempts: ${report.usable ? "yes" : "NO"}`,
      "a retired artifact set is not usable for new attempts and requires an explicit " +
        "re-key; this run is NOT proving-ready, and an N/A P-17 is never readiness " +
        "(§39 item 20 requires P-17 green)"
    );
  }

  if (manifest.proving_key_storage_location.trim().length === 0)
    return fail(...detail, "ZK-R1: no storage location is recorded");

  // THE RECORDED LOCATION IS WHAT IS EVALUATED — ALWAYS. P-17's invariant is the key
  // present "at its recorded location". The F-04 owner is therefore asked about the
  // manifest's own location (its default selection), never about a caller-supplied path:
  // a digest-identical copy somewhere else says nothing about whether the retained key the
  // VK depends on still exists where it was recorded.
  try {
    assertPsr1ActiveProvingKeyUsable(manifest, undefined);
  } catch (e: unknown) {
    return fail(
      ...detail,
      `ZK-R2/VK-12: ${errText(e)}`,
      "a manifest string saying retained-active is not sufficient; a repository whose " +
        "manifest claims an active retained proving key that is not actually there has " +
        "already lost the property §27 secures"
    );
  }
  const report = inspectPsr1ProvingKey(manifest, undefined);
  detail.push(
    "the final zkey exists, is readable at its recorded location, and its SHA-256 " +
      "matches proving_key_hash_sha256",
    `present: ${report.present}, digestOk: ${report.digestOk}, usable: ${report.usable}`
  );

  // --proving-key IS A CROSS-CHECK, NEVER A SUBSTITUTE. It must name the recorded key
  // itself: both paths are canonicalized and must be the same file.
  if (o.provingKeyPath !== undefined) {
    let same = false;
    try {
      same =
        fs.realpathSync(o.provingKeyPath) === fs.realpathSync(report.location);
    } catch {
      same = false;
    }
    if (!same)
      return fail(
        ...detail,
        "--proving-key does not canonically name the recorded location; a supplied " +
          "path is only a cross-check of the recorded key and never stands in for it"
      );
    detail.push("--proving-key canonically names the recorded location");
  }

  // WHAT THIS RECORDING CHECK DOES AND DOES NOT ESTABLISH. §31 assigns manifest.notes the
  // retention decision "in prose as the runbook requires" (§27.3, ZK-T5), so its mention of
  // retention is RECORDING evidence only. P-17's refusal set is exactly absent, unreadable
  // or digest mismatch; ZK-R1 owner-only permissions, ZK-R3 access limitation and the ZK-R4
  // recoverable copy are separate §39 item 20 completion obligations with no manifest
  // field, and nothing here claims to have verified them.
  if (!manifest.notes.toLowerCase().includes("retain"))
    return fail(
      ...detail,
      "§27.3: manifest.notes does not record the retention decision, which the " +
        "runbook's documentation obligation requires and this contract keeps"
    );
  detail.push(
    "§27.3: manifest.notes records a retention decision (recording evidence only)",
    "not established by P-17: ZK-R1 owner-only permissions, ZK-R3 access limitation, " +
      "ZK-R4 recoverable copy — §39 item 20 completion obligations, not P-17 refusals"
  );

  // VK-12's consequence, through the accepted F-04 shape owner, which itself reads F-11's
  // nPublic and IC.length constants. SUPPORTING EVIDENCE for P-17, not a numbered check:
  // §33 defines no VK-shape P-check, and F-05 creates neither one nor a duplicate
  // constant. §33 requires no Rust-VK parity anywhere, so none is attempted.
  if (o.verificationKeyPath === undefined)
    detail.push(
      "VK-12 consequence: no verification key supplied (--verification-key), so the " +
        "F-04 shape owner was not consulted this run"
    );
  else if (!isFile(o.verificationKeyPath))
    return fail(
      ...detail,
      "VK-12: no readable verification key at the supplied path"
    );
  else {
    let vk: unknown;
    try {
      vk = JSON.parse(fs.readFileSync(o.verificationKeyPath, "utf8"));
    } catch (e: unknown) {
      return fail(
        ...detail,
        `VK-12: the verification key is not JSON: ${errText(e)}`
      );
    }
    try {
      assertPsr1VkShape(vk);
    } catch (e: unknown) {
      return fail(...detail, `VK-12: ${errText(e)}`);
    }
    const shape = inspectPsr1VkShape(vk);
    detail.push(
      "VK-12 consequence via F-04 inspectPsr1VkShape (F-11 owns the constants): " +
        `protocol ok ${shape.protocolOk}, curve ok ${shape.curveOk}, nPublic ` +
        `${String(shape.nPublic)}, IC.length ${shape.icLength}`
    );
    if (
      sha256OfFile(o.verificationKeyPath) !==
      manifest.verification_key_hash_sha256
    )
      return fail(
        ...detail,
        "VK-12: the verification key's bytes do not match " +
          "manifest.verification_key_hash_sha256"
      );
    detail.push("the VK's observed digest matches the manifest");
  }

  return pass(...detail);
}

/**
 * Whether a parameter of this type could carry a callable — a provider — in production.
 *
 * STRUCTURAL, WHATEVER THE PARAMETER IS NAMED. A function or constructor type, `any`,
 * `unknown`, `object`, an unconstrained generic, and any object, array, tuple, union or
 * index signature through which one of those is reachable can all carry a provider. A
 * primitive or literal cannot. Past `PROVIDER_PARAM_MAX_DEPTH` the answer is "yes", so an
 * unexamined shape is never taken as provider-free.
 */
function paramAdmitsCallable(
  checker: ts.TypeChecker,
  type: ts.Type,
  depth: number,
  seen: Set<ts.Type>
): boolean {
  if (depth > PROVIDER_PARAM_MAX_DEPTH) return true;
  if (seen.has(type)) return false;
  seen.add(type);
  if (
    (type.flags &
      (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.NonPrimitive)) !==
    0
  )
    return true;
  if ((type.flags & ts.TypeFlags.TypeParameter) !== 0) {
    const constraint = checker.getBaseConstraintOfType(type);
    return (
      constraint === undefined ||
      paramAdmitsCallable(checker, constraint, depth + 1, seen)
    );
  }
  if (type.isUnionOrIntersection())
    return type.types.some((t) =>
      paramAdmitsCallable(checker, t, depth + 1, seen)
    );
  if ((type.flags & ts.TypeFlags.Object) === 0) return false;
  if (
    type.getCallSignatures().length > 0 ||
    type.getConstructSignatures().length > 0
  )
    return true;
  if (checker.isArrayType(type) || checker.isTupleType(type))
    return checker
      .getTypeArguments(type as ts.TypeReference)
      .some((t) => paramAdmitsCallable(checker, t, depth + 1, seen));
  const indexInfos = checker.getIndexInfosOfType(type);
  for (let i = 0; i < indexInfos.length; i += 1)
    if (paramAdmitsCallable(checker, indexInfos[i].type, depth + 1, seen))
      return true;
  const props = checker.getPropertiesOfType(type);
  for (let i = 0; i < props.length; i += 1)
    if (
      paramAdmitsCallable(
        checker,
        checker.getTypeOfSymbol(props[i]),
        depth + 1,
        seen
      )
    )
      return true;
  return false;
}

/**
 * RNG-16 — the production entries' ACTUAL signatures, from the checker.
 *
 * Each pinned entry must be exported and every one of its signatures must have exactly the
 * accepted parameters: none for `samplePsr1V1EphemeralScalar`, one primitive `bigint` for
 * `samplePsr1V1FreshEphemeral`, one provider-free data argument for `constructNewAttempt`.
 * Beyond the pins, every exported function of the seam that is not a named
 * `__psr1TestOnly*` export must take no parameter that can carry a callable.
 */
function providerSurfaceProblems(
  program: ts.Program,
  repoRoot: string
): string[] {
  const checker = program.getTypeChecker();
  const problems: string[] = [];
  const signaturesOf = (s: ts.Symbol): readonly ts.Signature[] => {
    const target = resolveAlias(checker, s);
    const decl = target.valueDeclaration ?? target.declarations?.[0];
    return decl === undefined
      ? []
      : checker.getTypeOfSymbolAtLocation(target, decl).getCallSignatures();
  };
  const paramType = (p: ts.Symbol): ts.Type => checker.getTypeOfSymbol(p);
  const isRestOrOptional = (p: ts.Symbol): boolean => {
    const d = p.valueDeclaration;
    return (
      d !== undefined &&
      ts.isParameter(d) &&
      (d.dotDotDotToken !== undefined ||
        d.questionToken !== undefined ||
        d.initializer !== undefined)
    );
  };

  for (let i = 0; i < RNG_PRODUCTION_ENTRY_SHAPES.length; i += 1) {
    const shape = RNG_PRODUCTION_ENTRY_SHAPES[i];
    const exported = moduleExports(program, repoRoot, shape.module);
    const symbol = exported?.find((s) => s.getName() === shape.name);
    const signatures = symbol === undefined ? [] : signaturesOf(symbol);
    if (signatures.length === 0) {
      problems.push(
        `RNG-16: ${shape.name} is not exported as a function by ${shape.module}`
      );
      continue;
    }
    for (let k = 0; k < signatures.length; k += 1) {
      const params = signatures[k].getParameters();
      const rendered = `${shape.name}(${params
        .map((p) => `${p.getName()}: ${checker.typeToString(paramType(p))}`)
        .join(", ")})`.slice(0, 160);
      if (params.length !== shape.params.length) {
        problems.push(
          `RNG-16: ${rendered} takes ${params.length} parameter(s); the accepted ` +
            `production shape takes ${shape.params.length}`
        );
        continue;
      }
      for (let j = 0; j < params.length; j += 1) {
        const t = paramType(params[j]);
        const wrongKind =
          shape.params[j] === "bigint"
            ? (t.flags & ts.TypeFlags.BigInt) === 0
            : paramAdmitsCallable(checker, t, 0, new Set<ts.Type>());
        if (wrongKind || isRestOrOptional(params[j]))
          problems.push(
            `RNG-16: ${rendered} — parameter ${j + 1} is not the accepted ` +
              (shape.params[j] === "bigint"
                ? "required primitive bigint"
                : "required provider-free data argument") +
              "; it could carry a caller-selected provider"
          );
      }
    }
  }

  const seamExports = moduleExports(program, repoRoot, RNG_SEAM_MODULE) ?? [];
  for (let i = 0; i < seamExports.length; i += 1) {
    const name = seamExports[i].getName();
    if (name.startsWith(TEST_ONLY_EXPORT_PREFIX)) continue;
    const signatures = signaturesOf(seamExports[i]);
    for (let k = 0; k < signatures.length; k += 1) {
      const params = signatures[k].getParameters();
      for (let j = 0; j < params.length; j += 1) {
        const param = params[j].getName();
        if (
          paramAdmitsCallable(
            checker,
            paramType(params[j]),
            0,
            new Set<ts.Type>()
          )
        )
          problems.push(
            `RNG-16: the seam's production export ${name} accepts parameter ` +
              `"${param}" of a type that can carry a callable provider; ` +
              `injection is reachable only through a named ${TEST_ONLY_EXPORT_PREFIX}* ` +
              "export"
          );
      }
    }
  }
  return problems;
}

/**
 * The repository-local production path: every non-declaration source file the TypeScript
 * program reaches from the B10 production modules, excluding library typings and
 * `node_modules`. These are the files whose code runs when production code runs.
 */
function productionPathFiles(program: ts.Program, repoRoot: string): string[] {
  const root = path.resolve(repoRoot);
  const files: string[] = [];
  const sources = program.getSourceFiles();
  for (let i = 0; i < sources.length; i += 1) {
    const sf = sources[i];
    if (!isRepoDeclaration(program, sf)) continue;
    const rel = path.relative(root, path.resolve(sf.fileName));
    if (rel.startsWith("..") || path.isAbsolute(rel)) continue;
    files.push(rel.split(path.sep).join("/"));
  }
  return files.sort();
}

function checkP18(o: PreflightOptions, state: RunState): CheckOutcome {
  const seam = path.join(o.repoRoot, RNG_SEAM_MODULE);
  if (!isFile(seam))
    return fail(
      `${RNG_SEAM_MODULE} is absent; there is no entropy seam to verify`
    );

  const detail: string[] = [];
  const problems: string[] = [];

  let program: ts.Program | undefined;
  try {
    program = productionProgram(o, state);
  } catch (e: unknown) {
    problems.push(
      `the B10 production path could not be resolved by the TypeScript checker: ${errText(
        e
      )}`
    );
  }

  // RNG-02 / OW-5: the seam is the ONLY B10 module that names a randomness API. Source
  // structure and ownership are the evidence; no live randomness is drawn.
  const offenders: string[] = [];
  for (let i = 0; i < B10_PRODUCTION_MODULES.length; i += 1) {
    const rel = B10_PRODUCTION_MODULES[i];
    if (rel === RNG_SEAM_MODULE) continue;
    const abs = path.join(o.repoRoot, rel);
    if (!isFile(abs)) continue;
    const text = stripComments(fs.readFileSync(abs, "utf8"));
    for (let j = 0; j < RANDOMNESS_API_PATTERNS.length; j += 1)
      if (RANDOMNESS_API_PATTERNS[j].test(text))
        offenders.push(`${rel}: /${RANDOMNESS_API_PATTERNS[j].source}/`);
  }
  if (offenders.length > 0)
    problems.push("a randomness API is named outside the seam:", ...offenders);
  else
    detail.push(
      `RNG-02: ${RNG_SEAM_MODULE} is the only one of ` +
        `${B10_PRODUCTION_MODULES.length} B10 production modules that names a ` +
        "randomness API"
    );

  const seamText = stripComments(fs.readFileSync(seam, "utf8"));

  // RNG-01: the approved provider is the OS-backed CSPRNG.
  if (/from "crypto"|require\("crypto"\)|from "node:crypto"/.test(seamText))
    detail.push(
      "RNG-01: the seam's provider is node crypto's OS-backed randomBytes"
    );
  else
    problems.push(
      "RNG-01: the seam does not import node crypto; the approved OS-backed provider " +
        "is not visibly its source"
    );

  // RNG-03: no forbidden source ANYWHERE on the production path — every B10 production
  // module and every repository file they reach, not only the seam. A timestamp fallback
  // wrapped around the sampler in the witness builder is a production path too.
  const pathFiles = new Set<string>(
    B10_PRODUCTION_MODULES.filter((m) => isFile(path.join(o.repoRoot, m)))
  );
  if (program !== undefined) {
    const reached = productionPathFiles(program, o.repoRoot);
    for (let i = 0; i < reached.length; i += 1) pathFiles.add(reached[i]);
  }
  const forbidden: string[] = [];
  const scannedPath = Array.from(pathFiles).sort();
  for (let i = 0; i < scannedPath.length; i += 1) {
    const text = stripComments(
      fs.readFileSync(path.join(o.repoRoot, scannedPath[i]), "utf8")
    );
    for (let j = 0; j < FORBIDDEN_ENTROPY_PATTERNS.length; j += 1)
      if (FORBIDDEN_ENTROPY_PATTERNS[j].test(text))
        forbidden.push(
          `${scannedPath[i]}: /${FORBIDDEN_ENTROPY_PATTERNS[j].source}/`
        );
  }
  if (forbidden.length > 0)
    problems.push(
      "RNG-03: a forbidden source is referenced on the production path:",
      ...forbidden
    );
  else
    detail.push(
      `RNG-03: no forbidden source in any of the ${scannedPath.length} repository ` +
        "file(s) on the production path — the B10 production modules and every " +
        "repository module they import"
    );

  // RNG-15/17: the deterministic provider stays test-only — no production module reaches
  // it, so there is no bypass from the proving/keying surface into the injectable seam.
  const testOnlyImporters: string[] = [];
  for (let i = 0; i < B10_PRODUCTION_MODULES.length; i += 1) {
    const rel = B10_PRODUCTION_MODULES[i];
    if (rel === RNG_SEAM_MODULE) continue;
    const abs = path.join(o.repoRoot, rel);
    if (!isFile(abs)) continue;
    if (/__psr1TestOnly/.test(stripComments(fs.readFileSync(abs, "utf8"))))
      testOnlyImporters.push(rel);
  }
  if (testOnlyImporters.length > 0)
    problems.push(
      "RNG-15/17: the test-only seam is reachable from production: " +
        testOnlyImporters.join(", ")
    );
  else
    detail.push(
      "RNG-15/17: no production module references a __psr1TestOnly export; the " +
        "deterministic provider is not reachable from the proving/keying surface"
    );

  // RNG-19/20: no environment variable or debug flag selects a provider.
  const envReaders: string[] = [];
  for (let i = 0; i < B10_PRODUCTION_MODULES.length; i += 1) {
    const rel = B10_PRODUCTION_MODULES[i];
    const abs = path.join(o.repoRoot, rel);
    if (!isFile(abs)) continue;
    if (/process\.env/.test(stripComments(fs.readFileSync(abs, "utf8"))))
      envReaders.push(rel);
  }
  if (envReaders.length > 0)
    problems.push(
      `RNG-19/20: a B10 production module consults process.env: ${envReaders.join(
        ", "
      )}`
    );
  else
    detail.push(
      "RNG-19/20: no B10 production module consults process.env; no NODE_ENV, PSR1_* " +
        "variable, config file, CLI flag or debug mode can change the provider"
    );

  // RNG-16: no production entry can be handed a provider — decided from the checker's
  // view of the real signatures, not from what the parameters are called.
  if (program !== undefined) {
    const providerProblems = providerSurfaceProblems(program, o.repoRoot);
    if (providerProblems.length > 0) problems.push(...providerProblems);
    else
      detail.push(
        "RNG-16: constructNewAttempt(intent) takes one provider-free data argument, " +
          "samplePsr1V1EphemeralScalar() takes none, samplePsr1V1FreshEphemeral takes " +
          "one primitive bigint, and no other non-test-only seam export takes a " +
          "parameter that can carry a callable — verified structurally by the " +
          "TypeScript checker"
      );
  }

  if (problems.length > 0) return fail(...detail, ...problems);
  return pass(...detail);
}

// ── Evidence (not a numbered check) ───────────────────────────────────────────

/**
 * Admit the manifest once, and record the facts F-04 delegates here.
 *
 * NOT A P-CHECK. §33 numbers no manifest-admission check, so this produces EVIDENCE that
 * P-15, P-16 and P-17 consume; when admission fails, each of those fails closed naming
 * this cause. F-04's header assigns the manifest-versus-builder version equality to this
 * file and to `tests/psr1_artifact_identity.ts`, because F-04 may not import the builder
 * without a cycle — so it is asserted here, as part of admission, rather than becoming a
 * nineteenth verdict.
 *
 * ONLY THE CANONICAL F-08 IS EVER ADMITTED (§31 fixes its path; §32 and §33.1 make it the
 * committed file P-01 binds). It must be a regular file at that path, reached through no
 * link: not a symbolic link, not a directory, and not under a linked directory whose
 * target lies elsewhere. Otherwise P-01 would bind only a link while the bytes consumed
 * came from outside it.
 */
function admitManifest(o: PreflightOptions, state: RunState): string[] {
  const f08 = path.join(o.repoRoot, PSR1_LITE_V1_MANIFEST_PATH);
  let entry: fs.Stats;
  try {
    entry = fs.lstatSync(f08);
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") {
      state.manifestError =
        `no manifest at ${PSR1_LITE_V1_MANIFEST_PATH} — F-08 is not yet authored, ` +
        "and F-05 neither creates nor synthesizes it";
      return [`manifest: ABSENT — ${state.manifestError}`];
    }
    state.manifestError = `F-08's canonical path could not be examined: ${errText(
      e
    )}`;
    return [`manifest: REFUSED — ${state.manifestError}`];
  }
  let real: string | undefined;
  try {
    real = path.relative(fs.realpathSync(o.repoRoot), fs.realpathSync(f08));
  } catch {
    real = undefined;
  }
  if (
    entry.isSymbolicLink() ||
    !entry.isFile() ||
    real !== PSR1_LITE_V1_MANIFEST_PATH
  ) {
    state.manifestError =
      `F-08's canonical path ${PSR1_LITE_V1_MANIFEST_PATH} does not hold F-08 itself ` +
      `(${
        entry.isSymbolicLink()
          ? "a symbolic link"
          : !entry.isFile()
          ? "not a regular file"
          : "reached through a linked directory"
      }). Only the canonical regular file is admitted; a link, an alias or another ` +
      "file never stands in for it";
    return [`manifest: REFUSED — ${state.manifestError}`];
  }
  let manifest: Psr1ArtifactManifest;
  try {
    manifest = loadPsr1ArtifactManifest(f08);
  } catch (e: unknown) {
    state.manifestError = errText(e);
    return [`manifest: REFUSED — ${state.manifestError}`];
  }

  if (manifest.witness_builder_version !== PSR1_WITNESS_BUILDER_VERSION) {
    state.manifestError =
      `manifest.witness_builder_version ${manifest.witness_builder_version} ` +
      `disagrees with the builder's own ${PSR1_WITNESS_BUILDER_VERSION}`;
    return [`manifest: REFUSED — ${state.manifestError}`];
  }

  const orderOk =
    manifest.public_inputs_order.length ===
      PSR1_LITE_V1_PUBLIC_INPUTS_ORDER.length &&
    manifest.public_inputs_order.every(
      (name, i) => name === PSR1_LITE_V1_PUBLIC_INPUTS_ORDER[i]
    );
  if (!orderOk) {
    state.manifestError =
      "manifest.public_inputs_order disagrees with the single declaration site in " +
      "lib/zk_prover/public_inputs.ts";
    return [`manifest: REFUSED — ${state.manifestError}`];
  }

  state.manifest = manifest;
  return [
    `manifest: ADMITTED from ${PSR1_LITE_V1_MANIFEST_PATH}`,
    `schema_version ${manifest.schema_version}, circuit ${manifest.circuit}`,
    `witness_builder_version ${manifest.witness_builder_version} == the builder's own`,
    `public_inputs_order [${manifest.public_inputs_order.join(", ")}]`,
  ];
}

/**
 * Compare every artifact this run can actually see against its recorded digest.
 *
 * EVIDENCE, NOT A VERDICT. The rows are consumed by the P-checks that own each artifact —
 * P-11 for the ptau, P-17 for the proving key and the VK.
 * `assertPsr1FullArtifactSetDigests` is deliberately NOT invoked as a pass/fail: §33
 * numbers no artifact-set check, and inventing one would be a nineteenth verdict. What the
 * complete gate WOULD require is reported instead, so a partial set can never be printed
 * as final-ready.
 */
function artifactEvidence(o: PreflightOptions, state: RunState): string[] {
  const manifest = state.manifest;
  if (manifest === undefined)
    return ["artifact digests: not compared — no admitted manifest"];

  const paths: Psr1ArtifactPaths = {
    circuitSource: path.join(o.repoRoot, PSR1_LITE_V1_CIRCUIT_SOURCE_PATH),
    r1cs: o.r1csPath ?? state.builtR1csPath,
    wasm: o.wasmPath ?? state.builtWasmPath,
    provingKey: o.provingKeyPath,
    verificationKey: o.verificationKeyPath,
    ptau: o.ptauPath,
  };

  let rows: readonly Psr1DigestComparison[];
  try {
    rows = comparePsr1ArtifactDigestsPartial(manifest, paths);
  } catch (e: unknown) {
    return [`artifact digests: comparison refused — ${errText(e)}`];
  }

  const supplied = new Set(rows.map((r) => r.artifact));
  const absent = PSR1_LITE_V1_REQUIRED_ARTIFACTS.filter(
    (a) => !supplied.has(a)
  );
  const lines = rows.map(
    (r) => `${r.ok ? "match   " : "MISMATCH"} ${r.artifact}`
  );
  if (absent.length > 0)
    lines.push(
      `NOT PRESENT: ${absent.join(", ")}`,
      "the complete artifact gate (assertPsr1FullArtifactSetDigests) would refuse this " +
        "set as ARTIFACT_INCOMPLETE; this run is therefore NOT final-ready"
    );
  else
    lines.push(
      "every artifact in PSR1_LITE_V1_REQUIRED_ARTIFACTS is present and compared"
    );
  return lines;
}

// ── Reporting ─────────────────────────────────────────────────────────────────

const COLORS: Record<CheckStatus, string> = {
  PASS: "\x1b[1;32m",
  FAIL: "\x1b[1;31m",
  NOT_APPLICABLE: "\x1b[1;33m",
  NOT_YET_EVALUABLE_POST_KEYING: "\x1b[1;35m",
};

function label(status: CheckStatus, color: boolean): string {
  const text =
    status === "NOT_APPLICABLE"
      ? "N/A "
      : status === NOT_YET_EVALUABLE
      ? "NYE "
      : status.padEnd(4);
  return color ? `${COLORS[status]}${text}\x1b[0m` : text;
}

type VerdictName = typeof K_GATE_PASSED | typeof P_GATE_PASSED | "REFUSED";

interface Verdict {
  readonly verdict: VerdictName;
  readonly failed: readonly string[];
  readonly notApplicable: readonly string[];
  readonly notYetEvaluable: readonly string[];
  /** Gate-level refusals that are not a single check's FAIL. */
  readonly refusals: readonly string[];
}

/**
 * The runner's admission of a check's state (§33.1). NOT_YET_EVALUABLE_POST_KEYING is a
 * request that the runner grants ONLY at K-GATE, ONLY for a POST_KEYING_REQUIRED check,
 * ONLY while F-08 is absent, and ONLY when the check names its deferred legs. Any other
 * deferral is converted to a FAIL here, whichever check body produced it. A check cannot
 * defer itself out of the gate.
 */
function admitCheckState(
  gate: Gate,
  f08Present: boolean,
  id: string,
  outcome: CheckOutcome
): CheckOutcome {
  if (outcome.status !== NOT_YET_EVALUABLE) {
    if (outcome.deferred.length === 0) return outcome;
    return fail(
      ...outcome.detail,
      `REFUSED STATE: a ${outcome.status} result may not carry deferred legs`
    );
  }
  const problems: string[] = [];
  if (gate !== "K-GATE")
    problems.push(`${NOT_YET_EVALUABLE} does not exist at P-GATE (§33.1)`);
  if (!POST_KEYING_REQUIRED.has(id))
    problems.push(
      `${id} is PRE_KEYING_EVALUABLE; only P-11, P-15, P-16 and P-17 may defer (§33.1)`
    );
  if (f08Present)
    problems.push(
      "F-08 is present; a manifest before keying is never grounds for deferral (§33.1)"
    );
  if (outcome.deferred.length === 0)
    problems.push("the deferral names no deferred legs (§33.1)");
  if (problems.length === 0) return outcome;
  return fail(
    ...outcome.detail,
    `ILLEGAL DEFERRAL REFUSED — ${NOT_YET_EVALUABLE} is not PASS:`,
    ...problems
  );
}

/**
 * The gate's verdict (§33.1).
 *
 * K-GATE succeeds ONLY WHEN F-08 is absent, every PRE_KEYING_EVALUABLE check is PASS, and
 * P-11, P-15, P-16 and P-17 — no more and no fewer — are NOT_YET_EVALUABLE_POST_KEYING,
 * each naming its deferred legs. A post-keying check's K-GATE legs passed exactly when it
 * reached that state. Its success is KEYING ONLY.
 *
 * P-GATE succeeds ONLY WHEN every one of P-01 … P-18 is PASS and F-08 is present at its
 * canonical path.
 *
 * At either gate a FAIL refuses, and so does an N/A. The only N/A is P-17's recorded
 * retirement, which §34.10 ZK-T3 accepts as a valid lifecycle record rather than a missing
 * key — so it stays N/A and is not rewritten as a FAIL — but a retired set is not usable
 * for new attempts, needs a separately authorized re-key, and §39 item 20 requires P-17
 * GREEN. Counting an N/A, or a deferral, as satisfied would print readiness nothing earned.
 */
function gateVerdict(
  gate: Gate,
  f08Present: boolean,
  ordered: readonly CheckResult[]
): Verdict {
  const ids = (s: CheckStatus): string[] =>
    ordered.filter((r) => r.status === s).map((r) => r.id);
  const failed = ids("FAIL");
  const notApplicable = ids("NOT_APPLICABLE");
  const notYetEvaluable = ids(NOT_YET_EVALUABLE);
  const refusals: string[] = [];

  if (
    ordered.length !== P_CHECKS.length ||
    ordered.some((r, i) => r.id !== P_CHECKS[i].id)
  )
    refusals.push(
      "the result set is not exactly P-01 … P-18 in contract order"
    );

  if (gate === "K-GATE") {
    if (f08Present)
      refusals.push(
        "F-08 is present at K-GATE; §33.1 requires it ABSENT before keying, and a " +
          "manifest present before keying is never grounds for deferral"
      );
    for (let i = 0; i < ordered.length; i += 1) {
      const r = ordered[i];
      if (POST_KEYING_REQUIRED.has(r.id)) {
        if (r.status === "PASS")
          refusals.push(
            `${r.id} is PASS at K-GATE; K-GATE requires it NOT_YET_EVALUABLE_POST_KEYING`
          );
        else if (r.status === NOT_YET_EVALUABLE && r.deferred.length === 0)
          refusals.push(`${r.id} is deferred without naming its deferred legs`);
      } else if (r.status === NOT_YET_EVALUABLE)
        refusals.push(
          `${r.id} is PRE_KEYING_EVALUABLE and may not be deferred`
        );
    }
  } else {
    if (!f08Present)
      refusals.push(
        "F-08 is ABSENT at its canonical path at P-GATE; §33.1 runs P-GATE only after " +
          "F-08 exists, and no other file stands in for it"
      );
    if (notYetEvaluable.length > 0)
      refusals.push(`${NOT_YET_EVALUABLE} is forbidden at P-GATE`);
  }

  const clean =
    refusals.length === 0 && failed.length === 0 && notApplicable.length === 0;
  const success =
    gate === "K-GATE"
      ? clean &&
        ordered.every((r) =>
          POST_KEYING_REQUIRED.has(r.id)
            ? r.status === NOT_YET_EVALUABLE && r.deferred.length > 0
            : r.status === "PASS"
        )
      : clean && ordered.every((r) => r.status === "PASS");
  return {
    verdict: success
      ? gate === "K-GATE"
        ? K_GATE_PASSED
        : P_GATE_PASSED
      : "REFUSED",
    failed,
    notApplicable,
    notYetEvaluable,
    refusals,
  };
}

/**
 * Admit every check's state and take the gate's verdict. The ONE path from check
 * outcomes to a verdict, used by the runner and by the test-only seam alike.
 */
function settleGate(
  gate: Gate,
  f08Present: boolean,
  raw: readonly (CheckOutcome & { readonly id: string })[]
): { readonly ordered: readonly CheckResult[]; readonly verdict: Verdict } {
  const ordered = P_CHECKS.map((spec) => {
    const found = raw.find((r) => r.id === spec.id);
    const outcome =
      found === undefined
        ? fail("the check produced no result")
        : admitCheckState(gate, f08Present, spec.id, found);
    return {
      id: spec.id,
      text: spec.text,
      status: outcome.status,
      detail: outcome.detail,
      deferred: outcome.deferred,
    };
  });
  return { ordered, verdict: gateVerdict(gate, f08Present, ordered) };
}

/**
 * Remove the per-run compile directory P-06 created, and nothing else.
 *
 * It is removed only if it still canonicalizes to itself, is a direct child of the
 * P-13-approved out-dir, and carries this file's own prefix — so no pre-existing operator
 * path, and nothing inside the repository, can be the target. Returns a report line only
 * when removal did not happen, so a normal report stays deterministic.
 */
function removeP06RunDir(state: RunState): string | undefined {
  const dir = state.p06RunDir;
  if (dir === undefined || state.outDirCanonical === undefined)
    return undefined;
  try {
    if (
      fs.realpathSync(dir) !== dir ||
      path.dirname(dir) !== state.outDirCanonical ||
      !path.basename(dir).startsWith("psr1_p06_")
    )
      return "the per-run compile directory no longer matches its creation record and was left in place";
    fs.rmSync(dir, { recursive: true, force: true });
    return undefined;
  } catch (e: unknown) {
    return `the per-run compile directory could not be removed: ${errText(e)}`;
  }
}

function main(): number {
  let parsed: PreflightOptions | "help";
  try {
    parsed = parseOptions(process.argv.slice(2));
  } catch (e: unknown) {
    if (e instanceof UsageError) {
      process.stderr.write(`${e.message}\n\n${USAGE}\n`);
      return 1;
    }
    throw e;
  }
  if (parsed === "help") {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  const o = parsed;
  const state: RunState = {};

  // F-08 PRESENCE AT ITS CANONICAL PATH, decided before any check (§33.1: "F-08 MUST BE
  // ABSENT AT K-GATE"). Only a proven ENOENT is absence.
  const f08Canonical = path.join(o.repoRoot, PSR1_LITE_V1_MANIFEST_PATH);
  let f08Present = true;
  try {
    fs.lstatSync(f08Canonical);
  } catch (e: unknown) {
    f08Present = (e as NodeJS.ErrnoException).code !== "ENOENT";
  }
  state.f08Present = f08Present;
  // Deferral is permitted to the four post-keying checks only here; everywhere else they
  // are evaluated as written. `admitCheckState` enforces the same rule independently.
  const mayDefer = o.gate === "K-GATE" && !f08Present;

  const manifestEvidence = admitManifest(o, state);
  if (o.gate === "K-GATE")
    manifestEvidence.push(
      f08Present
        ? "K-GATE: F-08 is PRESENT at its canonical path. §33.1 requires it ABSENT before " +
            "keying; it is evaluated as written, is never grounds for deferral, and K-GATE " +
            "is refused"
        : "K-GATE: F-08 is ABSENT, as §33.1 requires before keying; it is neither created " +
            "nor synthesized here"
    );
  const kgateReportEvidence =
    o.gate === "P-GATE" ? admitKGateReport(o, state) : [];

  const results: CheckResult[] = [];
  const record = (id: string, body: () => CheckOutcome): void => {
    const spec = P_CHECKS.find((c) => c.id === id);
    if (spec === undefined) throw new Error(`no such P-check: ${id}`);
    let outcome: CheckOutcome;
    try {
      outcome = body();
    } catch (e: unknown) {
      outcome = fail(`the check threw: ${errText(e)}`);
    }
    // Admitted here, so a later check reading `results` sees only admitted states.
    outcome = admitCheckState(o.gate, f08Present, spec.id, outcome);
    results.push({
      id: spec.id,
      text: spec.text,
      status: outcome.status,
      detail: outcome.detail,
      deferred: outcome.deferred,
    });
  };

  // EXECUTION ORDER IS A DEPENDENCY ORDER, NOT THE REPORT ORDER. P-13 runs before P-06
  // because P-06 must not write into unproven space, and P-15 runs after P-09/P-10 because
  // it records their outcome. The report is always printed in contract order.
  record("P-01", () => checkP01(o));
  record("P-02", () => checkP02(o));
  record("P-03", () => checkP03(o, state));
  record("P-04", () => checkP04(o));
  record("P-05", () => checkP05(o));
  record("P-13", () => checkP13(o, state));
  record("P-06", () => checkP06(o, state));
  record("P-07", () => checkP07(state));
  record("P-08", () => checkP08(state));
  record("P-09", () => checkP09(o));
  record("P-10", () => checkP10(o));
  record("P-11", () => checkP11(o, state, mayDefer));
  record("P-12", () => checkP12(o));
  record("P-14", () => checkP14(o));
  record("P-15", () => checkP15(o, state, results, mayDefer));
  record("P-16", () => checkP16(o, state, mayDefer));
  record("P-17", () => checkP17(o, state, mayDefer));
  record("P-18", () => checkP18(o, state));

  const artifacts = artifactEvidence(o, state);
  const cleanup = removeP06RunDir(state);
  if (cleanup !== undefined) artifacts.push(cleanup);

  const { ordered, verdict: v } = settleGate(o.gate, f08Present, results);
  const { verdict, failed, notApplicable, notYetEvaluable, refusals } = v;
  const success = verdict !== "REFUSED";
  const exitCode = success ? 0 : 1;
  // Only a K-GATE success carries an admission; a refused run admitted nothing.
  const admission =
    o.gate === "K-GATE" && verdict === K_GATE_PASSED
      ? state.kgatePtauAdmission ?? null
      : null;
  const authorizes =
    verdict === K_GATE_PASSED
      ? "KEYING ONLY — groth16 setup, the Phase 2 contribution, the final zkey and VK " +
        "export. NOT proof generation, NOT F-07 final acceptance or commit, NOT B10 " +
        "completion, NOT deployment or devnet use"
      : verdict === P_GATE_PASSED
      ? "the §33.1 P-GATE readiness that proof generation, F-07 final acceptance and " +
        "§39 items 18-21 require; not an audit, a promotion or any other §39 item"
      : "NOTHING";

  if (o.json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          tool: "psr1_artifact_preflight",
          contract_section: "33",
          evaluation_point_section: "33.1",
          check_range: "P-01..P-18",
          gate: o.gate,
          verdict,
          authorizes,
          failed,
          not_applicable: notApplicable,
          not_yet_evaluable_post_keying: notYetEvaluable,
          refusals,
          f08_present: f08Present,
          checks: ordered.map((r) => ({
            id: r.id,
            status: r.status,
            requirement: r.text,
            detail: r.detail,
            deferred_legs: r.deferred,
          })),
          manifest_evidence: manifestEvidence,
          kgate_report_evidence: kgateReportEvidence,
          kgate_ptau_admission: admission,
          artifact_digest_evidence: artifacts,
        },
        null,
        2
      )}\n`
    );
    return exitCode;
  }

  const out: string[] = [];
  out.push(
    `PSR-1 Lite V1 — B10 artifact preflight (F-05), §33 P-01 … P-18 at ${o.gate} (§33.1)`
  );
  out.push("");
  out.push("Manifest evidence");
  for (let i = 0; i < manifestEvidence.length; i += 1)
    out.push(`  ${manifestEvidence[i]}`);
  if (kgateReportEvidence.length > 0) {
    out.push("");
    out.push("Retained K-GATE report evidence");
    for (let i = 0; i < kgateReportEvidence.length; i += 1)
      out.push(`  ${kgateReportEvidence[i]}`);
  }
  out.push("");
  out.push("Artifact digest evidence (recorded versus observed bytes)");
  for (let i = 0; i < artifacts.length; i += 1) out.push(`  ${artifacts[i]}`);
  out.push("");
  for (let i = 0; i < ordered.length; i += 1) {
    const r = ordered[i];
    out.push(`${label(r.status, o.color)} ${r.id}  ${r.text}`);
    if (r.status === NOT_YET_EVALUABLE)
      out.push(`       ${NOT_YET_EVALUABLE} — NOT PASS`);
    for (let j = 0; j < r.detail.length; j += 1)
      out.push(`       ${r.detail[j]}`);
    for (let j = 0; j < r.deferred.length; j += 1)
      out.push(`       deferred to P-GATE: ${r.deferred[j]}`);
  }
  if (admission !== null) {
    out.push("");
    out.push(
      "K-GATE ptau admission (retain for P-GATE; F-08 must record exactly these)"
    );
    out.push(`  ptau_provenance:  ${admission.ptau_provenance}`);
    out.push(`  ptau_source:      ${admission.ptau_source}`);
    out.push(
      `  official sha256:  ${
        admission.official_published_sha256 ?? "none — local dev ptau"
      }`
    );
    out.push(`  ptau_hash_sha256: ${admission.ptau_hash_sha256}`);
    out.push(`  ptau_identity:    ${admission.ptau_identity}`);
    out.push(`  ptau_capacity_class: ${admission.ptau_capacity_class}`);
  }
  out.push("");
  if (verdict === K_GATE_PASSED) {
    out.push(
      `VERDICT: ${verdict} — P-01 … P-10, P-12 … P-14 and P-18 PASS; every K-GATE leg ` +
        "of P-11, P-15 and P-16 PASS; P-11, P-15, P-16 and P-17 are " +
        `${NOT_YET_EVALUABLE}, which is NOT PASS.`
    );
    out.push(`AUTHORIZED FOR ${authorizes}.`);
    out.push(
      "P-GATE is mandatory after keying and before any proof. Only a P-GATE run with " +
        "all eighteen PASS is F-05 readiness; retain this run's --json report for it."
    );
  } else if (verdict === P_GATE_PASSED) {
    out.push(
      `VERDICT: ${verdict} — every one of P-01 … P-18 is PASS at P-GATE.`
    );
    out.push(
      `This is ${authorizes}. This run itself generated, keyed and proved nothing.`
    );
  } else {
    const reasons: string[] = [];
    if (failed.length > 0)
      reasons.push(`${failed.length} check(s) failed: ${failed.join(", ")}`);
    if (notApplicable.length > 0)
      reasons.push(
        `${notApplicable.length} check(s) not applicable, which is not readiness: ` +
          notApplicable.join(", ")
      );
    reasons.push(...refusals);
    out.push(`VERDICT: ${verdict} at ${o.gate} — ${reasons.join("; ")}`);
    out.push(
      o.gate === "K-GATE"
        ? "Keying may not begin: no setup, contribution, final zkey or VK export."
        : "No proof generation, F-07 final acceptance or commit, B10 completion or " +
            "B11/B12 progression may proceed on this artifact set."
    );
  }
  process.stdout.write(`${out.join("\n")}\n`);
  return exitCode;
}

// ── Test-only seam ────────────────────────────────────────────────────────────
//
// The binary parsers are the one part of this file whose malformed-input behaviour cannot
// be exercised end to end: P-07 parses whatever circom just produced, and a real compile
// never yields a truncated section. These named exports let the scratch validation harness
// feed crafted buffers directly. The same holds for the §33.1 gate machinery: an illegal
// deferral, or a P-GATE outcome set, cannot be produced end to end without fabricating a
// key or a manifest, which VK-08 and §33.1 forbid. They follow F-16's `__psr1TestOnly*`
// precedent, add no CLI surface, change no verdict, and are not referenced by any
// production module.

/** TEST ONLY. Parse an R1CS section-1 header, or throw. */
export function __psr1TestOnlyReadR1csHeader(bytes: Buffer): R1csHeader {
  return readR1csHeader(bytes);
}

/** TEST ONLY. Parse a ptau section-1 header, or throw. */
export function __psr1TestOnlyReadPtauHeader(bytes: Buffer): PtauHeader {
  return readPtauHeader(bytes);
}

// The §33.1 gate machinery is exercised through the same functions the runner uses. The
// seams take CHECK OUTCOMES and PTAU FACTS. They take no manifest, key, VK or IC array, so
// VK-08 and the no-synthesized-F-08 rule are kept by construction.

/** TEST ONLY. The runner's state admission and gate verdict over supplied outcomes. */
export function __psr1TestOnlySettleGate(
  gate: Gate,
  f08Present: boolean,
  raw: readonly (CheckOutcome & { readonly id: string })[]
): { readonly ordered: readonly CheckResult[]; readonly verdict: Verdict } {
  return settleGate(gate, f08Present, raw);
}

/** TEST ONLY. The verdict alone, WITHOUT state admission — the defence in depth. */
export function __psr1TestOnlyGateVerdict(
  gate: Gate,
  f08Present: boolean,
  ordered: readonly CheckResult[]
): Verdict {
  return gateVerdict(gate, f08Present, ordered);
}

/** TEST ONLY. P-11's R2 admission / R3 verification of a claim against a digest and header. */
export function __psr1TestOnlyPtauAdmission(
  provenance: string | undefined,
  source: string | undefined,
  official: string | null | undefined,
  observedDigest: string,
  header: PtauHeader
): { readonly detail: string[]; readonly problems: string[] } {
  return ptauAdmissionProblems(
    provenance,
    source,
    official,
    observedDigest,
    header
  );
}

/** TEST ONLY. P-11's P-GATE revalidation of a retained admission against observed facts. */
export function __psr1TestOnlyRetainedPtauBinding(
  retained: PtauAdmissionRecord,
  actualFileName: string,
  header: PtauHeader,
  observedDigest: string
): string[] {
  return retainedPtauBindingProblems(
    retained,
    actualFileName,
    header,
    observedDigest
  );
}

/** TEST ONLY. P-11's P-GATE binding of four recorded ptau fields to a K-GATE admission. */
export function __psr1TestOnlyPtauContinuity(
  retained: PtauAdmissionRecord,
  recorded: {
    readonly ptau_source: string;
    readonly ptau_hash_sha256: string;
    readonly ptau_identity: string;
    readonly ptau_capacity_class: number;
  }
): string[] {
  return ptauContinuityProblems(retained, recorded);
}

if (require.main === module) process.exit(main());
