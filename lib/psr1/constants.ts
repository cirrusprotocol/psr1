// PSR-1 Lite V1 — Layer-A constants surface.
//
// B04-CP1. This module is DECLARATION ONLY: it carries the numerals PSR-1 Lite V1
// is built from and nothing else. No validation predicate, no hashing, no state, no
// I/O, no tree behaviour, no BIND behaviour, no selector-placement behaviour lives
// here or may be added here.
//
// DECLARING A NUMERAL IS NOT IMPLEMENTING ITS FUTURE BEHAVIOUR.
//   d = 18 and capacity 262144 are B04 numerals; the tree, empty chain, frontier and
//   membership witness that consume them remain B06. The slot-pad and selector
//   numerals are B04 numerals; slot placement, B17/B18 construction and the six-node
//   fold that consume them remain B07. Delivery is B08, the circuit B09, the
//   witness/prover B10.
//
// ONE NUMERAL, ONE DECLARATION SITE. The nineteen registry-owned values are
// RE-EXPORTED from the frozen identity registry under their existing names — never
// re-transcribed here — and the BN254 Fr modulus is DERIVED from the existing
// production hex constant rather than written out a second time.

import { BN254_FR_MODULUS_HEX } from "../zk_indexer/constants";

// ── Registry-owned identity numerals — 19, re-exported, never re-declared ──────
//
// Source of truth: ../zk_indexer/psr1_identity_registry, which allocates these at
// D1 in frozen NEM order. Re-exporting preserves export identity: each name below
// IS the registry's own binding, so the two can never drift apart.

export {
  // Contract-scoped roles CS-01 .. CS-09.
  TAG_PSR1_V1_GSCRIPT_FOLD,
  TAG_PSR1_V1_LEAF_COMMIT,
  TAG_PSR1_V1_NULLIFIER_DERIVE,
  TAG_PSR1_V1_DOM_ID,
  CONST_PSR1_V1_SLOT_PAD_COMMITMENT,
  CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
  TAG_PSR1_V1_TID,
  TAG_PSR1_V1_OUTPUT_DERIVE,
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  // Relation-scoped role RS-01.
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  // Relation-scoped roles RS-02-01 .. RS-02-06, BIND fold topology order N1..N6.
  TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
  TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
  TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
  TAG_PSR1_RELATION_BIND_FOLD_ROOT,
  // Relation-scoped roles RS-03 and RS-04.
  TAG_PSR1_RELATION_EFFECT_COMMIT,
  TAG_PSR1_RELATION_PAYLOAD_COMMIT,
  // D2 product parameter closure. K is a REGISTRY value, so it is re-exported
  // rather than declared here: one numeral, one declaration site.
  PSR1_LITE_V1_K,
} from "../zk_indexer/psr1_identity_registry";

// ── Locally declared Layer-A constants — 10 ───────────────────────────────────

/** Maximum resource value carried by a V1 atom: 2^64 - 1. */
export const PSR1_V1_V_MAX = 18446744073709551615n;

/** Maximum V1 schedule time: 2^64 - 1. */
export const PSR1_V1_T_SCHED_MAX = 18446744073709551615n;

/** V1 commitment tree depth. A NUMERAL: no tree behaviour exists at Layer A. */
export const PSR1_V1_TREE_DEPTH = 18;

/**
 * V1 commitment tree capacity, 2^18. The last valid append position is 262143.
 * A NUMERAL: append, frontier and membership behaviour are not Layer A.
 */
export const PSR1_V1_TREE_CAPACITY = 262144;

/**
 * Component selector for the measured-effect commitment (B17).
 *
 * TYPED REUSE, NOT REGISTRY OWNERSHIP. This selector's numeral coincides with
 * TAG_PSR1_RELATION_BIND_FOLD_IDENTITY's, and the coincidence is authorized: the
 * two live at different preimage positions in different roles and are separate
 * exported identities. Numeric equality never collapses role identity.
 */
export const PSR1_V1_SEL_EFFECT_COMMIT = 17n;

/**
 * Component selector for the account-set commitment (B18). Shares its numeral with
 * TAG_PSR1_RELATION_BIND_FOLD_INPUTS under the same typed-reuse rule as
 * PSR1_V1_SEL_EFFECT_COMMIT. Selector PLACEMENT is B07, not Layer A.
 */
export const PSR1_V1_SEL_ACCOUNT_SET = 18n;

/** The V1 backing-domain vector, N_DOMAIN = 1. Frozen. */
export const PSR1_V1_D_V1: readonly bigint[] = Object.freeze([1n]);

/** V1 output arity, N_OUT = 2. */
export const PSR1_V1_N_OUT = 2;

/**
 * The EC-23 normative H_FOLD state widths. Frozen, and the ONLY width authority in
 * production: a natural width outside this set is refused, never adapted.
 */
export const PSR1_V1_REQUIRED_WIDTHS: readonly number[] = Object.freeze([
  4, 5, 6, 7, 9, 10,
]);

/**
 * The BN254 Fr modulus, DERIVED from the existing production hex constant.
 *
 * The decimal literal is deliberately absent: writing it out would create a second
 * modulus declaration site that could silently diverge from the one the rest of the
 * repository already hashes against.
 */
export const PSR1_V1_BN254_FR_MODULUS = BigInt("0x" + BN254_FR_MODULUS_HEX);
