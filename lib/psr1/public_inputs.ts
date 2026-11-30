// PSR-1 Lite V1 — B10 public-input construction, normalization and comparison.
//
// EXACTLY ONE PUBLIC SIGNAL: `[BIND]`, and `BIND === N6`. B09 declares
// `component main { public [BIND] }` and nothing else, and the R1CS header records
// one public input and zero public outputs. B10 MAY NOT introduce a second public
// input: that is a circuit change and a re-key trigger, not an implementation
// option (B10 contract §29).
//
// THIS MODULE DECLARES NEITHER THE ORDER NOR THE COUNT (PI-09, §29.1, §36 F-11).
//
//   the ORDER  `PSR1_LITE_V1_PUBLIC_INPUTS_ORDER`  lives in
//              `lib/zk_prover/public_inputs.ts`, beside the three existing adapter
//              order arrays, and is IMPORTED here;
//   the SHAPE  `PSR1_LITE_V1_PUBLIC_INPUT_COUNT` and `PSR1_LITE_V1_VK_IC_LENGTH`
//              live in `lib/zk_prover/vk_parser.ts`, beside the three existing
//              adapter shape constants, and are IMPORTED here.
//
// Each value therefore has exactly ONE declaration site, and this module adds no
// third. What it DOES add is the mechanical tie between them: the two parity
// assertions below run at module load, so a future edit that moves one value
// without the other fails immediately rather than drifting silently. The same two
// parities are asserted again from tests/psr1_artifact_identity.ts, because a
// load-time check only fires where the module is imported.
//
// WHAT THIS MODULE IS FOR. The generic helpers in `lib/zk_prover/public_inputs.ts`
// are relation-independent and stay that way; PSR-1's arity gate, its
// decimal/BE-hex normalization and its host-vs-snarkjs identity check live here.
// That is the same `private_claim_input.ts -> public_inputs.ts` relationship
// already in the tree.
//
// POLICY C ADDS NO PUBLIC INPUT. An attempt id, a lifecycle state, a transmission
// count and the bound-material descriptor are HOST artifacts. None of them enters
// the statement, the witness or any BIND leaf.

import {
  PSR1_LITE_V1_PUBLIC_INPUTS_ORDER,
  bigintToHex32BE,
} from "../zk_prover/public_inputs";
import {
  PSR1_LITE_V1_PUBLIC_INPUT_COUNT,
  PSR1_LITE_V1_VK_IC_LENGTH,
} from "../zk_prover/vk_parser";
import { decimalStringToBigIntStrict } from "../zk_prover/proof_encoder";
import { assertCanonicalFr, frToBytes32BE } from "./fr";

// ── Load-time parity between the two declaration sites ────────────────────────

if (PSR1_LITE_V1_PUBLIC_INPUT_COUNT !== PSR1_LITE_V1_PUBLIC_INPUTS_ORDER.length)
  throw new Error(
    `psr1 public inputs: PSR1_LITE_V1_PUBLIC_INPUT_COUNT ` +
      `(${PSR1_LITE_V1_PUBLIC_INPUT_COUNT}) must equal the declared order length ` +
      `(${PSR1_LITE_V1_PUBLIC_INPUTS_ORDER.length})`
  );

// IC[0] is the Groth16 constant term; IC[i>=1] corresponds to public signal i-1.
if (PSR1_LITE_V1_VK_IC_LENGTH !== PSR1_LITE_V1_PUBLIC_INPUT_COUNT + 1)
  throw new Error(
    `psr1 public inputs: PSR1_LITE_V1_VK_IC_LENGTH ` +
      `(${PSR1_LITE_V1_VK_IC_LENGTH}) must equal the public-input count plus the ` +
      `Groth16 constant term (${PSR1_LITE_V1_PUBLIC_INPUT_COUNT + 1})`
  );

/** The name of the single public signal, read from the one declared order. */
export const PSR1_LITE_V1_PUBLIC_INPUT_NAME =
  PSR1_LITE_V1_PUBLIC_INPUTS_ORDER[0];

/** The refusal classes this module raises. Each is total for a given input. */
export type Psr1PublicInputRefusal =
  /** The vector was not a one-element array of the expected element type. */
  | "PUBLIC_INPUT_ARITY"
  /** An element was not a strict non-negative decimal string. */
  | "PUBLIC_INPUT_ENCODING"
  /** An element was not a canonical Fr. */
  | "PUBLIC_INPUT_NOT_CANONICAL_FR"
  /** snarkjs `public.json` disagreed with the host-computed `BIND`. */
  | "PUBLIC_INPUT_BIND_MISMATCH";

/** A refusal that names its class and the disagreeing shape, never a secret. */
export class Psr1PublicInputError extends Error {
  readonly cause: Psr1PublicInputRefusal;

  constructor(cause: Psr1PublicInputRefusal, detail: string) {
    super(`${cause}: ${detail}`);
    this.name = "Psr1PublicInputError";
    this.cause = cause;
    Object.setPrototypeOf(this, Psr1PublicInputError.prototype);
  }
}

function refuse(cause: Psr1PublicInputRefusal, detail: string): never {
  throw new Psr1PublicInputError(cause, detail);
}

/**
 * The normalized PSR-1 public signal, in the three forms B10 needs.
 *
 * `bind` is the canonical Fr; `bindBeHex` is the 64-char lowercase big-endian hex
 * the repository uses for every 32-byte field context; `decimal` is the form snarkjs
 * reads and writes.
 *
 * ALL THREE ARE DERIVED FROM THE ONE PARSED VALUE, NEVER CARRIED INDEPENDENTLY, and
 * in particular `decimal` is re-rendered rather than echoed. The repository's strict
 * parser admits `/^[0-9]+$/`, which accepts leading zeros — `"00"`, `"01"` and
 * `"0001"` all parse — so echoing the supplied text would let this structure hold
 * two different strings for one field element and would make a later textual
 * comparison answer a question about formatting rather than about value. Every
 * comparison in B10 is over `bindBeHex`, and `decimal` is canonical for the same
 * reason.
 */
export interface Psr1NormalizedPublicInputs {
  readonly order: readonly string[];
  readonly bind: bigint;
  readonly bindBeHex: string;
  readonly decimal: readonly string[];
}

/** Build the frozen normalized view from one already-admitted canonical Fr. */
function normalized(bind: bigint): Psr1NormalizedPublicInputs {
  return Object.freeze({
    order: PSR1_LITE_V1_PUBLIC_INPUTS_ORDER,
    bind,
    bindBeHex: bigintToHex32BE(bind),
    decimal: Object.freeze([bind.toString(10)]),
  });
}

/**
 * Build the one-element public-input vector from a host-computed `BIND` (PI-01).
 *
 * `BIND` must already be a canonical Fr. There is no reduction at this boundary and
 * no repair: an out-of-range value is REFUSED, matching the frozen `H_FOLD` rule and
 * `lib/psr1/fr.ts`.
 */
export function psr1V1PublicInputVector(
  bind: bigint
): Psr1NormalizedPublicInputs {
  if (typeof bind !== "bigint")
    refuse(
      "PUBLIC_INPUT_NOT_CANONICAL_FR",
      "BIND must be a bigint field element"
    );
  try {
    assertCanonicalFr(bind, "psr1 public input: BIND");
  } catch {
    refuse(
      "PUBLIC_INPUT_NOT_CANONICAL_FR",
      "BIND is not a canonical Fr; a value >= r is refused and never reduced"
    );
  }
  return normalized(bind);
}

/** The canonical 32-byte big-endian encoding of the single public signal (PI-02). */
export function psr1V1PublicInputBytes(bind: bigint): Buffer {
  return frToBytes32BE(bind);
}

/**
 * Normalize a snarkjs `public.json` value for PSR-1 (PI-03, PI-06).
 *
 * A SEPARATE normalizer, deliberately: the generic arity-3 normalizer in
 * `lib/zk_prover/public_inputs.ts` is not loosened to accept one element, because
 * loosening it would let a PSR-1 vector satisfy a withdraw comparison. Length other
 * than one is a HARD REFUSAL before any value is read.
 */
export function normalizePsr1V1PublicJson(
  publicJson: unknown
): Psr1NormalizedPublicInputs {
  if (!Array.isArray(publicJson))
    refuse(
      "PUBLIC_INPUT_ARITY",
      `expected a one-element array, got ${typeof publicJson}`
    );
  if (publicJson.length !== PSR1_LITE_V1_PUBLIC_INPUT_COUNT)
    refuse(
      "PUBLIC_INPUT_ARITY",
      `expected exactly ${PSR1_LITE_V1_PUBLIC_INPUT_COUNT} public signal ` +
        `(${PSR1_LITE_V1_PUBLIC_INPUT_NAME}), got ${publicJson.length}`
    );
  if (typeof publicJson[0] !== "string")
    refuse(
      "PUBLIC_INPUT_ENCODING",
      "the public signal must be a decimal string, as snarkjs emits it"
    );

  let value: bigint;
  try {
    value = decimalStringToBigIntStrict(publicJson[0] as string);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    refuse("PUBLIC_INPUT_ENCODING", `the public signal is malformed: ${msg}`);
  }

  try {
    assertCanonicalFr(value, "psr1 public input: BIND");
  } catch {
    refuse(
      "PUBLIC_INPUT_NOT_CANONICAL_FR",
      "the public signal is not a canonical Fr; it is refused, never reduced"
    );
  }

  return normalized(value);
}

/** The outcome of comparing a proved public signal against the host's `BIND`. */
export interface Psr1PublicInputComparison {
  readonly ok: boolean;
  readonly expectedBeHex: string;
  readonly actualBeHex: string;
}

/**
 * Compare a normalized snarkjs `public.json` against the host-computed `BIND`.
 *
 * TOTAL AND EXACT. Equality of the canonical 32-byte big-endian encodings; no
 * tolerance, no normalization pass and no field-specific special case.
 */
export function comparePsr1V1PublicInputs(
  actual: Psr1NormalizedPublicInputs,
  hostBind: bigint
): Psr1PublicInputComparison {
  const expected = psr1V1PublicInputVector(hostBind);
  return Object.freeze({
    ok: actual.bindBeHex === expected.bindBeHex,
    expectedBeHex: expected.bindBeHex,
    actualBeHex: actual.bindBeHex,
  });
}

/**
 * PI-07 — the primary end-to-end correctness check of B10.
 *
 * The single proved public signal MUST equal the `BIND` the witness builder computed
 * through `lib/psr1/bind.ts`. A disagreement means the proof authenticates a
 * different statement from the one the host believes it built, and it is a hard
 * refusal rather than a warning.
 */
export function assertPsr1V1PublicInputMatchesBind(
  actual: Psr1NormalizedPublicInputs,
  hostBind: bigint
): void {
  const result = comparePsr1V1PublicInputs(actual, hostBind);
  if (!result.ok)
    refuse(
      "PUBLIC_INPUT_BIND_MISMATCH",
      `the proved public signal does not equal the host-computed BIND ` +
        `(host ${result.expectedBeHex}, proved ${result.actualBeHex})`
    );
}
