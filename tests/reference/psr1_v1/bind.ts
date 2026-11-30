// PSR-1 Lite V1 — the REFERENCE relation / BIND encoding half. Non-production.
//
// See ./README.md. This is P1: a conformance producer and the SOLE SEMANTIC AUTHOR
// of tests/fixtures/psr1/v1/relation_bind.json. It is not an authority on the frozen
// record — it is one of three independent recomputations of it.
//
// It is written over the reference H_FOLD of ./hfold, whose ARK and MDS are
// REGENERATED from the pinned Grain generator, so it shares no parameter material
// and no permutation implementation with either other producer.
//
// INDEPENDENCE IS THE POINT, SO THE FORMULATION IS DELIBERATELY NOT THE PRODUCTION
// ONE. Wherever the frozen semantics leave a choice, this file chooses differently
// from the production Layer-C module:
//
//   * the fold is DECLARATIVE — a frozen node table names each node's children by
//     SYMBOL, and one generic evaluator resolves symbols against an assembled leaf
//     environment. The production module hand-writes one explicit function per node
//     with no table and no symbol resolution;
//   * refusal is a RESULT VALUE here (`{ ok: false, cause }`), not a thrown typed
//     error;
//   * the leaf environment is a flat Map keyed by canonical child symbol, not a
//     positional array threaded through per-section builders.
//
// Two producers that agree while disagreeing this much about how to get there is
// evidence. Two producers that agree because one was transcribed from the other is
// not.
//
// WHAT THIS FILE MAY IMPORT.
//   ./hfold and ./hfold_params (the reference engine), and — as the ONE permitted
//   dependency outside the reference tree — the frozen identity registry, for
//   NUMERAL AUTHORITY ONLY. That exception is pre-existing: the repository-wide
//   isolation guard already allows the frozen identity registries to the reference
//   tree because they carry numerals, not encoding behaviour, and three reference
//   producers already depend on it. It permits reading a FROZEN NUMERAL and nothing
//   else: no expected BIND value, no node value, no descriptor, no fold, no
//   comparator and no padding behaviour is ever sourced from production here.
//
// WHAT THIS FILE IS NOT.
//   No circuit, no witness builder, no proving or verifying artifact, no account
//   type, no PDA seed, no instruction handler, no on-chain recomputation, no tree
//   insertion, no frontier mutation, no capacity guard, no delivery derivation, no
//   Baby Jubjub, no D_o(k), no mask, no TID and no TID digest live here or may be
//   added here.
//
//   IN PARTICULAR IT NEVER INSPECTS A COMMIT(theta) PREIMAGE, A KNOT, A SCHEDULE OR
//   AN INSERTION REQUEST. BIND producers are handed ENCODED canonical Fr. The
//   COMMIT(theta) / knot separation is carried by the existing B03/NEM comparator and
//   is not reproduced here; physical insertion is B12's act and is not simulated.

import { hFold, assertCanonicalFr, frToHex32, BN254_FR_MODULUS } from "./hfold";
import {
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
  TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
  TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
  TAG_PSR1_RELATION_BIND_FOLD_ROOT,
  TAG_PSR1_RELATION_EFFECT_COMMIT,
  TAG_PSR1_RELATION_PAYLOAD_COMMIT,
  CONST_PSR1_V1_SLOT_PAD_COMMITMENT,
  CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
} from "../../../lib/zk_indexer/psr1_identity_registry";

// The twelve numerals above are IMPORTED, never re-transcribed. B07 allocates NO
// identity numeral: every role tag, both version identifiers and both slot-padding
// constants already exist at D1, and re-declaring any of them here would create a
// second literal that could silently drift from the registry.

// ── The closed relation tuple ─────────────────────────────────────────────────
//
// (N_IN, N_OUT, N_DOMAIN) = (2, 2, 1). EC-30's OP-11 / OP-12 / OP-13 are all CLOSED.
// These are REFERENCE-SCOPED names: they are parameters of this producer, not a
// second declaration of any production constant.

export const REFERENCE_N_IN = 2;
export const REFERENCE_N_OUT = 2;
export const REFERENCE_N_DOMAIN = 1;

/** The count of NAMED BIND FIELDS. Never the physical width. */
export const REFERENCE_BIND_LOGICAL_FIELD_COUNT = 26;

/**
 * The count of ENCODED FIELD ELEMENTS.
 *
 * 27 IS THE FINAL ACCEPTED PHYSICAL CONTRACT AND MUST NOT BE REVERTED TO 26.
 * The two differ because logical `B20` contributes TWO Fr (`w_lo`, `w_hi`) while
 * `B11` contributes `w_B11 = 1`: 26 + w_B11 = 27.
 */
export const REFERENCE_BIND_PHYSICAL_FR_COUNT = 27;

/** `w_B11`. `B11` is EXACTLY `E` — one canonical Fr, nothing else. */
export const REFERENCE_W_B11 = 1;

/** The 18 encoded field GROUPS, and their V1 instance count. */
export const REFERENCE_BIND_ENCODED_FIELD_GROUPS = 18;
export const REFERENCE_BIND_GROUP_INSTANCES = 22;

/** EC-15 (M4): arity INCLUDING the position-0 role tag may never exceed this. */
export const REFERENCE_BIND_ARITY_BOUND = 12;

/** The admitted domain set. An ACTIVE leg carries `B13a = 1`; 0 is not a member. */
export const REFERENCE_D_V1: readonly bigint[] = Object.freeze([1n]);

/** EC-18 component selectors — a namespace DISJOINT from the D1 role numerals. */
export const REFERENCE_SEL_EFFECT_COMMIT = 17n;
export const REFERENCE_SEL_ACCOUNT_SET = 18n;

// `17` and `18` coincide numerically with the N1 and N2 role tags. That is TYPED
// REUSE, not collision: the operative content of EC-19 is namespace disjointness
// plus positional and arity separation, not numeric non-coincidence across disjoint
// namespaces. A selector lives at external preimage index 1 of an RS-03 call; a role
// tag lives at external preimage index 0 of a BIND node. The two are never
// interchangeable and neither may stand in for the other.

// ── Embeddings ────────────────────────────────────────────────────────────────

const U64_LIMIT = 1n << 64n;
const U128_LIMIT = 1n << 128n;

/** `u64 -> Fr` by INTEGER VALUE. Injective: 2^64 < r. Never wraps. */
export function referenceFrFromU64(v: bigint): bigint {
  if (typeof v !== "bigint")
    throw new Error("referenceFrFromU64: expected a bigint u64 value");
  if (v < 0n || v >= U64_LIMIT)
    throw new Error("referenceFrFromU64: value outside the u64 domain");
  return assertCanonicalFr(v, "referenceFrFromU64");
}

/**
 * `u128 -> Fr` by INTEGER VALUE. Injective: 2^128 < r. Never wraps.
 *
 * THE DOMAIN CHECK IS LOAD-BEARING AND IS NOT SUBSUMED BY CANONICALITY. Every value
 * in `[2^128, r)` is a perfectly canonical Fr and is NOT a u128: accepting one would
 * admit an "account-key half" that is not a 16-byte half at all, which is exactly the
 * embedding EC-19 fixes. Canonicality is the wider gate; this is the narrower one,
 * and B18 needs the narrower one.
 */
export function referenceFrFromU128(v: bigint): bigint {
  if (typeof v !== "bigint")
    throw new Error("referenceFrFromU128: expected a bigint u128 value");
  if (v < 0n || v >= U128_LIMIT)
    throw new Error("referenceFrFromU128: value outside the u128 domain");
  return assertCanonicalFr(v, "referenceFrFromU128");
}

// ── Refusal identity ──────────────────────────────────────────────────────────

/**
 * The refusal causes this producer can name.
 *
 * The first four are B01's, REUSED unchanged. The rest are the causes B07 introduces
 * because the frozen text names a prohibition with no existing carrier.
 *
 * DELIBERATELY ABSENT, and not to be added: any cause claiming to detect a
 * slot-padding constant INSIDE a COMMIT(theta) preimage, an inactive knot
 * represented by a slot-padding constant, or a physical insertion / mutation
 * request. A BIND producer is handed encoded Fr and receives none of those objects,
 * so such a cause could never fire for its own reason. The COMMIT(theta) / knot
 * separation is carried by the existing B03/NEM comparator; physical insertion is
 * deferred to B12.
 */
export type ReferenceBindRefusalCause =
  | "NON_CANONICAL_FR"
  | "WIDTH_NOT_WHITELISTED"
  | "U64_RANGE"
  | "U128_RANGE"
  | "BIND_ARITY_BOUND_EXCEEDED"
  | "BIND_SELECTOR_MISMATCH"
  | "BIND_SELECTOR_AT_POSITION_ZERO"
  | "PAD_NULLIFIER_AS_ACTIVE"
  | "NON_CANONICAL_SLOT_SHAPE"
  | "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING"
  | "ACTIVE_COUNT_OUT_OF_RANGE"
  | "DOMAIN_ID_NOT_ADMITTED";

export interface ReferenceAccepted<T> {
  readonly ok: true;
  readonly value: T;
}

export interface ReferenceRefused {
  readonly ok: false;
  readonly cause: ReferenceBindRefusalCause;
}

export type ReferenceResult<T> = ReferenceAccepted<T> | ReferenceRefused;

const ok = <T>(value: T): ReferenceResult<T> => ({ ok: true, value });
const no = <T>(cause: ReferenceBindRefusalCause): ReferenceResult<T> => ({
  ok: false,
  cause,
});

/**
 * Narrow a result to its refusal arm.
 *
 * This repository's `tsconfig.json` does not enable `strictNullChecks`, and without
 * it a `true` / `false` literal discriminant does not narrow a union. An EXPLICIT
 * TYPE PREDICATE narrows regardless, so the refusal arm stays statically checked
 * instead of quietly degrading to `any` on a property that may not exist. The
 * alternative — widening the result to one interface with two optional fields —
 * would lose exactly the guarantee this producer wants: that a value and a cause are
 * never both readable on the same result.
 */
export function referenceRefused<T>(
  result: ReferenceResult<T>
): result is ReferenceRefused {
  return result.ok === false;
}

/** Narrow a result to its accepted arm. Companion to `referenceRefused`. */
export function referenceAccepted<T>(
  result: ReferenceResult<T>
): result is ReferenceAccepted<T> {
  return result.ok === true;
}

/**
 * Evaluate one reference `H_FOLD` call, mapping the engine's own refusals onto this
 * producer's cause set.
 *
 * The ARITY BOUND is checked HERE, before the engine sees the call, so an over-arity
 * call is refused for ITS OWN cause rather than for the width refusal it also
 * triggers. No fixture violates exactly the arity bound without also leaving the
 * width whitelist — `t = arity + 1` and the whitelist caps at 10 — so the order is
 * pinned rather than left to whichever check happens to run first.
 */
function fold(
  tag: bigint,
  children: readonly bigint[]
): ReferenceResult<bigint> {
  if (children.length + 1 > REFERENCE_BIND_ARITY_BOUND)
    return no("BIND_ARITY_BOUND_EXCEEDED");
  try {
    return ok(hFold(tag, children));
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    if (detail.includes("state width")) return no("WIDTH_NOT_WHITELISTED");
    return no("NON_CANONICAL_FR");
  }
}

// ── The frozen fold topology — EC-15, six typed nodes, OP-14 CLOSED ───────────
//
// The node table is DATA. The evaluator below reads it; it encodes no node shape of
// its own, so a topology defect has exactly one place to live and exactly one place
// to be compared.
//
// RULE 1  root sections ordered by ASCENDING MINIMUM B-NUMBER of their members
// RULE 2  within a slot-bearing section the ACTIVE-COUNT field comes FIRST
// RULE 3  slot tuples follow in ASCENDING SLOT INDEX, slot-major
// RULE 4  within a slot tuple, components in ASCENDING B-NUMBER
// RULE 5  non-slot fields of a section follow in ASCENDING B-NUMBER after the tuples
//
// A flat node, a different child order, a binary tree, a per-slot decomposition or a
// re-associated fold is NON-CONFORMANT EVEN IF IT AGREES ON A FIXTURE.

/** How a child enters its parent: as an encoded leaf, or as another node's value. */
export type ReferenceChildKind = "FIELD" | "SUBTREE";

export interface ReferenceNodeSpec {
  readonly node: string;
  readonly role: string;
  readonly numeral: bigint;
  readonly children: readonly string[];
  readonly kind: ReferenceChildKind;
}

export const REFERENCE_BIND_NODES: readonly ReferenceNodeSpec[] = Object.freeze(
  [
    {
      node: "N1",
      role: "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
      numeral: TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
      children: ["B01", "B02", "B03", "B04"],
      kind: "FIELD",
    },
    {
      node: "N2",
      role: "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
      numeral: TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
      children: [
        "B06",
        "B05a#1",
        "B05b#1",
        "B07#1",
        "B05a#2",
        "B05b#2",
        "B07#2",
      ],
      kind: "FIELD",
    },
    {
      node: "N3",
      role: "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
      numeral: TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
      children: ["B08", "B09#1", "B12#1", "B09#2", "B12#2"],
      kind: "FIELD",
    },
    {
      // EC-15's CONTEXT arity 5. The relation parameter closure's arity-4 form —
      // tag, B11, B20, B21 — is SUPERSEDED: the delivery/nullifier joint closure
      // expands B20 into TWO Fr and corrected-NEM §5.2 records the supersession.
      // Implementing the arity-4 form is negative N-06 and still yields a
      // valid-looking Fr, which is exactly why it is compared structurally.
      node: "N4",
      role: "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
      numeral: TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
      children: ["B11", "B20w_lo", "B20w_hi", "B21"],
      kind: "FIELD",
    },
    {
      node: "N5",
      role: "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
      numeral: TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
      children: ["B14", "B13a#1", "B13b#1", "B13c#1", "B16#1", "B17", "B18"],
      kind: "FIELD",
    },
    {
      node: "N6",
      role: "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
      numeral: TAG_PSR1_RELATION_BIND_FOLD_ROOT,
      children: ["N1", "N2", "N3", "N4", "N5"],
      kind: "SUBTREE",
    },
  ]
);

/** The 27 physical Fr leaf symbols, in frozen bottom-up positional order. */
export const REFERENCE_PHYSICAL_LEAF_ORDER: readonly string[] = Object.freeze(
  REFERENCE_BIND_NODES.filter((n) => n.kind === "FIELD").flatMap(
    (n) => n.children as string[]
  )
);

/**
 * The 26 LOGICAL field names, each mapped to the physical symbols it occupies.
 *
 * `B20` is the one logical field with two physical elements; every other logical
 * field has exactly one. This map is what makes 26 and 27 separately assertable
 * instead of one number standing in for both.
 */
export const REFERENCE_LOGICAL_FIELD_MAP: Readonly<
  Record<string, readonly string[]>
> = Object.freeze({
  B01: ["B01"],
  B02: ["B02"],
  B03: ["B03"],
  B04: ["B04"],
  B06: ["B06"],
  B08: ["B08"],
  B11: ["B11"],
  B14: ["B14"],
  B17: ["B17"],
  B18: ["B18"],
  B20: ["B20w_lo", "B20w_hi"],
  B21: ["B21"],
  "B05a#1": ["B05a#1"],
  "B05b#1": ["B05b#1"],
  "B07#1": ["B07#1"],
  "B05a#2": ["B05a#2"],
  "B05b#2": ["B05b#2"],
  "B07#2": ["B07#2"],
  "B09#1": ["B09#1"],
  "B12#1": ["B12#1"],
  "B09#2": ["B09#2"],
  "B12#2": ["B12#2"],
  "B13a#1": ["B13a#1"],
  "B13b#1": ["B13b#1"],
  "B13c#1": ["B13c#1"],
  "B16#1": ["B16#1"],
});

// ── The structural descriptor — NEM §15.3 ─────────────────────────────────────

export interface ReferenceChildDescriptor {
  readonly externalIndex: number;
  readonly name: string;
  readonly kind: ReferenceChildKind;
}

export interface ReferenceNodeDescriptor {
  readonly node: string;
  readonly role: string;
  readonly numeral: string;
  readonly childCount: number;
  readonly arity: number;
  readonly t: number;
  readonly tagExternalIndex: 0;
  readonly children: readonly ReferenceChildDescriptor[];
}

export interface ReferenceBindDescriptor {
  readonly nodeCount: number;
  readonly roleCount: number;
  readonly depth: number;
  readonly root: string;
  readonly logicalFieldCount: number;
  readonly physicalFrCount: number;
  readonly arityBound: number;
  readonly nodes: readonly ReferenceNodeDescriptor[];
}

/**
 * The structural descriptor. CARRIES NO VALUE AND NO ACTIVE COUNT.
 *
 * That is not an omission: the counts `B06`, `B08` and `B14` are LEAVES, never shape
 * selectors, so the tree for `(0,0,0)` and for `(2,2,1)` is IDENTICAL. A descriptor
 * that varied with a count would be a descriptor of a dynamic topology, which is
 * precisely what shape invariance forbids.
 */
export function referenceBindDescriptor(): ReferenceBindDescriptor {
  return {
    nodeCount: REFERENCE_BIND_NODES.length,
    roleCount: new Set(REFERENCE_BIND_NODES.map((n) => n.numeral)).size,
    depth: 2,
    root: "N6",
    logicalFieldCount: REFERENCE_BIND_LOGICAL_FIELD_COUNT,
    physicalFrCount: REFERENCE_BIND_PHYSICAL_FR_COUNT,
    arityBound: REFERENCE_BIND_ARITY_BOUND,
    nodes: REFERENCE_BIND_NODES.map((n) => ({
      node: n.node,
      role: n.role,
      numeral: n.numeral.toString(),
      childCount: n.children.length,
      arity: n.children.length + 1,
      t: n.children.length + 2,
      tagExternalIndex: 0 as const,
      children: n.children.map((name, i) => ({
        externalIndex: i + 1,
        name,
        kind: n.kind,
      })),
    })),
  };
}

// ── B12 — per-output-slot payload commitment, EC-17 ───────────────────────────

/** The six component indices of the B12 transcript. `k = 5` DOES NOT EXIST. */
export const REFERENCE_B12_COMPONENT_INDICES: readonly number[] = Object.freeze(
  [0, 1, 2, 3, 4, 6]
);

/**
 * `B12_o := H_FOLD(RS-04, o, c_{o,0..4}, c_{o,6})` — arity 8, `t = 9`, one Fr.
 *
 * `o` is the ONE-BASED output slot index, embedded by the `u64 -> Fr` rule at
 * preimage position 1. The transcript SKIPS `k = 5`: six components, not seven.
 * The mask relation `c_{o,k} = m_{o,k} + D_o(k)` belongs to B08; B07 receives every
 * `c_{o,k}` as an already-canonical Fr and derives none of them.
 */
export function referenceB12(
  slotIndex: number,
  components: readonly bigint[]
): ReferenceResult<bigint> {
  if (!Number.isInteger(slotIndex) || slotIndex < 1)
    return no("ACTIVE_COUNT_OUT_OF_RANGE");
  if (components.length !== REFERENCE_B12_COMPONENT_INDICES.length)
    return no("NON_CANONICAL_SLOT_SHAPE");
  let o: bigint;
  try {
    o = referenceFrFromU64(BigInt(slotIndex));
  } catch {
    return no("U64_RANGE");
  }
  return fold(TAG_PSR1_RELATION_PAYLOAD_COMMIT, [o, ...components]);
}

/** The inactive-output-slot `B12` value: the LITERAL ZERO (C3-preserved). */
export const REFERENCE_B12_INACTIVE = 0n;

// ── B17 / B18 — EC-18, EC-19 ──────────────────────────────────────────────────

/**
 * `B17 := H_FOLD(RS-03, SEL_EFFECT_COMMIT, <measured-effect material>)`.
 *
 * THE MATERIAL IS PROGRAM-SIDE AND OPAQUE (corrected-NEM §20.6,
 * PROGRAM_CONFORMANCE_NOT_RS01_BLOCKING). This producer implements the TYPED CALL
 * SHAPE only — tag at position 0, selector at external index 1, material from index
 * 2, arity bounded — and asserts NOTHING about which measured quantities occupy it.
 * No schema is inferred and none may be added.
 *
 * The material elements are CANONICAL Fr and carry NO narrower domain: unlike B18's
 * account-key halves, the record fixes no width for them, so imposing one here would
 * be inventing the schema this batch is forbidden to invent.
 */
export function referenceB17(
  material: readonly bigint[],
  selector: bigint = REFERENCE_SEL_EFFECT_COMMIT
): ReferenceResult<bigint> {
  if (selector !== REFERENCE_SEL_EFFECT_COMMIT)
    return no("BIND_SELECTOR_MISMATCH");
  return fold(TAG_PSR1_RELATION_EFFECT_COMMIT, [selector, ...material]);
}

/**
 * `B18` — the EC-19 account-set CHAINING fold over the REGISTRATION-DECLARED set, as
 * RC §11.3 fixes its material.
 *
 *     acc_0 = H_FOLD(RS-03, SEL_ACCOUNT_SET, len_fr, 0)   len_fr = DECLARED ACCOUNT COUNT
 *     per declared account, in declared order:  acc <- fold(acc, key_hi); acc <- fold(acc, key_lo)
 *     per declared fee slot, in declared order: acc <- fold(acc, fee)
 *     B18   = acc
 *
 * FOUR external Fr per call including the role tag, so `t = 5` at every step.
 * ACCOUNT ORDERING IS REGISTRATION-DECLARED ORDER, NEVER transaction account-meta
 * order.
 *
 * THE SEED COUNTS ACCOUNTS. An account is one `[key_hi, key_lo]` pair, so the seed of a
 * three-account set is 3, never the six halves it carries.
 *
 * ACCOUNT KEYS ENTER AS 16-BYTE HALVES EMBEDDED AS u128, AND FEE SLOTS AS u64, AND
 * BOTH EMBEDDINGS ARE ENFORCED PER VALUE before any folding: a half outside the u128
 * domain is refused as `U128_RANGE`, a fee outside the u64 domain as `U64_RANGE`, in
 * that order, never folded.
 *
 * Unlike B17's, this material IS fully determined by the frozen record given the
 * declared set, so it is asserted exactly rather than swept for opacity.
 */
export function referenceB18(
  declaredAccountKeyHalves: readonly (readonly [bigint, bigint])[],
  declaredFeeSlots: readonly bigint[] = [],
  selector: bigint = REFERENCE_SEL_ACCOUNT_SET
): ReferenceResult<bigint> {
  if (selector !== REFERENCE_SEL_ACCOUNT_SET)
    return no("BIND_SELECTOR_MISMATCH");

  // The chain sequence, built in full before any folding: hi, lo per account, then
  // every fee slot.
  const sequence: bigint[] = [];
  for (const [hi, lo] of declaredAccountKeyHalves) {
    try {
      sequence.push(referenceFrFromU128(hi), referenceFrFromU128(lo));
    } catch {
      return no("U128_RANGE");
    }
  }
  for (const fee of declaredFeeSlots) {
    try {
      sequence.push(referenceFrFromU64(fee));
    } catch {
      return no("U64_RANGE");
    }
  }

  let lenFr: bigint;
  try {
    lenFr = referenceFrFromU64(BigInt(declaredAccountKeyHalves.length));
  } catch {
    return no("U64_RANGE");
  }

  const seeded = fold(TAG_PSR1_RELATION_EFFECT_COMMIT, [selector, lenFr, 0n]);
  if (!referenceAccepted(seeded)) return seeded;
  let acc = seeded.value;
  for (const x of sequence) {
    const step = fold(TAG_PSR1_RELATION_EFFECT_COMMIT, [selector, acc, x]);
    if (!referenceAccepted(step)) return step;
    acc = step.value;
  }
  return ok(acc);
}

/**
 * A selector presented at external preimage index 0, where ONLY the role tag may
 * sit. Exposed so the N-03 negative can be exercised as a REFUSAL rather than as a
 * value comparison: position 0 is reserved, and a producer that quietly accepted a
 * selector there would be domain-separating on the selector.
 */
export function referenceRs03WithSelectorAtPositionZero(
  selector: bigint,
  rest: readonly bigint[]
): ReferenceResult<bigint> {
  if (
    selector === REFERENCE_SEL_EFFECT_COMMIT ||
    selector === REFERENCE_SEL_ACCOUNT_SET
  )
    return no("BIND_SELECTOR_AT_POSITION_ZERO");
  return fold(selector, rest);
}

// ── Slot padding — EC-11 and corrected-NEM §16 ────────────────────────────────
//
// INACTIVE OUTPUT SLOT   B09 = CONST_PSR1_V1_SLOT_PAD_COMMITMENT (CS-05 = 13)
//                        B12 = the literal zero
// INACTIVE INPUT SLOT    B07 = CONST_PSR1_V1_SLOT_PAD_NULLIFIER (CS-06 = 14),
//                        PROHIBITED as an ACTIVE nullifier
// INACTIVE A/S LEG       B13a = 0, and 0 is NOT a member of D_V1 = {1}
//
// Padding is a SUFFIX, never interleaved. The positive prefix is 1..n.
//
// THE TWO PADDING CONCEPTS REMAIN STRICTLY DISTINCT. Schedule padding is the
// literal pair (0,0) at inactive knot slots inside one G — a LEAF-ENCODING axis with
// no numeric allocation. Slot padding is CS-05 / CS-06 at inactive input/output
// slots of a TRANSITION. This producer records the distinction and never conflates
// them; it does not and cannot inspect a knot to check the other axis.
//
// BIND PARTICIPATION != PHYSICAL INSERTION. The BIND slot count is invariantly
// N_OUT = 2 in every case; the physical insertion count is n_out_pos in {0,1,2} and
// is B12's business. "DO NOT INVENT g0 == 0 => padding" — there is no branch on any
// count anywhere in this file, which is what makes that unimplementable here.

export const REFERENCE_C_PAD = CONST_PSR1_V1_SLOT_PAD_COMMITMENT;
export const REFERENCE_PAD_NULLIFIER = CONST_PSR1_V1_SLOT_PAD_NULLIFIER;

// ── P2 — the active-prefix nullifier comparator, EC-21 / NEM §9.1 ─────────────

export interface ReferenceP2Result {
  readonly holds: boolean;
  readonly comparisons: number;
  readonly vacuous: boolean;
}

/**
 * `P2`: for `i in 1 .. n_in_active - 1`, `NF_i < NF_{i+1}`. STRICT.
 *
 * INPUT SHAPE — THE FIXED N_IN SLOT VECTOR, NOT AN ACTIVE-PREFIX VECTOR.
 *   `slotNullifiers` carries EXACTLY `REFERENCE_N_IN` entries: the active prefix
 *   followed by the padding suffix, with `PAD_NULLIFIER` occupying every inactive
 *   slot. A shorter vector is REFUSED as `NON_CANONICAL_SLOT_SHAPE` and is never
 *   silently truncated. That refusal is load-bearing: truncating instead would let
 *   `n_in_active = 2` with one supplied nullifier report ZERO comparisons and
 *   VACUOUSLY TRUE, when the frozen rule requires EXACTLY ONE comparison there. A
 *   missing element must never be able to manufacture vacuity.
 *
 * ACTIVE PREFIX ONLY — the padding suffix is EXEMPT FROM THE ORDERING and is not
 * compared against anything. The order is INTEGER ORDER on the canonical Fr value in
 * `[0, r)`, which is EQUIVALENT to big-endian lexicographic order on the 32-byte
 * encoding. It is NOT little-endian byte order, and a pair that is sorted under
 * little-endian byte comparison while unsorted under this one must be REFUSED.
 *
 * CLASS RELATION_PREDICATE — proved, never published. It is NOT an encoded BIND
 * field, and nothing here writes one.
 */
export function referenceP2(
  slotNullifiers: readonly bigint[],
  nInActive: number
): ReferenceResult<ReferenceP2Result> {
  if (
    !Number.isInteger(nInActive) ||
    nInActive < 0 ||
    nInActive > REFERENCE_N_IN
  )
    return no("ACTIVE_COUNT_OUT_OF_RANGE");
  if (slotNullifiers.length !== REFERENCE_N_IN)
    return no("NON_CANONICAL_SLOT_SHAPE");

  // Canonicality covers the whole slot vector — every entry is an encoded Fr at a
  // fixed BIND position. Only the ORDERING and the active-nullifier prohibition are
  // restricted to the prefix.
  for (const nf of slotNullifiers) {
    if (typeof nf !== "bigint" || nf < 0n || nf >= BN254_FR_MODULUS)
      return no("NON_CANONICAL_FR");
  }

  const active = slotNullifiers.slice(0, nInActive);
  for (const nf of active) {
    if (nf === REFERENCE_PAD_NULLIFIER) return no("PAD_NULLIFIER_AS_ACTIVE");
  }

  let comparisons = 0;
  for (let i = 0; i + 1 < active.length; i += 1) {
    comparisons += 1;
    if (!(active[i] < active[i + 1]))
      return no("P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING");
  }
  // comparisons === nInActive - 1 for nInActive >= 1, and 0 at nInActive = 0.
  // At nInActive = 2 that is EXACTLY ONE, unconditionally, because the vector length
  // is pinned above.
  return ok({ holds: true, comparisons, vacuous: comparisons === 0 });
}

// ── The BIND input ────────────────────────────────────────────────────────────

export interface ReferenceInputSlot {
  readonly b05a: bigint;
  readonly b05b: bigint;
  readonly b07: bigint;
}

export interface ReferenceOutputSlot {
  readonly b09: bigint;
  readonly b12: bigint;
}

export interface ReferenceDomainLeg {
  readonly b13a: bigint;
  readonly b13b: bigint;
  readonly b13c: bigint;
  readonly b16: bigint;
}

/**
 * Everything B07 is handed. EVERY FIELD IS ALREADY A CANONICAL Fr OR A COUNT.
 *
 * `b03`, `b04`, `b11`, `b16`, `b18` and the `w_lo` / `w_hi` pair arrive REDUCED.
 * This producer consumes them and MUST NOT choose a reduction from any native
 * object: those reductions are downstream gates IC-03 / IC-13 / IC-18 and are
 * UNSPECIFIED at this baseline.
 */
export interface ReferenceBindInput {
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
  readonly nInActive: number;
  readonly nOutPos: number;
  readonly b11: bigint;
  readonly nDomainActive: number;
  readonly b17: bigint;
  readonly b18: bigint;
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly b21: bigint;
  readonly inputs: readonly ReferenceInputSlot[];
  readonly outputs: readonly ReferenceOutputSlot[];
  readonly legs: readonly ReferenceDomainLeg[];
}

export interface ReferenceBindEvaluation {
  readonly nodes: Readonly<Record<string, bigint>>;
  readonly bind: bigint;
  readonly leaves: Readonly<Record<string, bigint>>;
  readonly orderedLeaves: readonly bigint[];
  readonly descriptor: ReferenceBindDescriptor;
}

/**
 * Slot-shape admission — the B07-VISIBLE half of N-08, and only that half.
 *
 * Every check here reads a value this producer is actually handed: an encoded leaf
 * at a fixed child position, or an active count. Nothing here reads a COMMIT(theta)
 * preimage, a knot, a schedule or an insertion request, because none of those is an
 * input to a BIND producer.
 */
function admitSlotShape(
  input: ReferenceBindInput
): ReferenceBindRefusalCause | null {
  const { nInActive, nOutPos, nDomainActive } = input;
  if (
    !Number.isInteger(nInActive) ||
    nInActive < 0 ||
    nInActive > REFERENCE_N_IN ||
    !Number.isInteger(nOutPos) ||
    nOutPos < 0 ||
    nOutPos > REFERENCE_N_OUT ||
    !Number.isInteger(nDomainActive) ||
    nDomainActive < 0 ||
    nDomainActive > REFERENCE_N_DOMAIN
  )
    return "ACTIVE_COUNT_OUT_OF_RANGE";
  if (
    input.inputs.length !== REFERENCE_N_IN ||
    input.outputs.length !== REFERENCE_N_OUT ||
    input.legs.length !== REFERENCE_N_DOMAIN
  )
    return "NON_CANONICAL_SLOT_SHAPE";

  // INPUT slots. The positive prefix is 1..n_in_active; padding is the suffix.
  for (let i = 0; i < REFERENCE_N_IN; i += 1) {
    const active = i < nInActive;
    const nf = input.inputs[i].b07;
    if (active && nf === REFERENCE_PAD_NULLIFIER)
      return "PAD_NULLIFIER_AS_ACTIVE";
    if (!active && nf !== REFERENCE_PAD_NULLIFIER)
      // A non-padding nullifier at an inactive position is an ACTIVE SLOT AFTER A
      // PADDED SLOT, or padding interleaved into the prefix. Either way the suffix
      // shape is broken.
      return "NON_CANONICAL_SLOT_SHAPE";
  }

  // OUTPUT slots.
  for (let o = 0; o < REFERENCE_N_OUT; o += 1) {
    const active = o < nOutPos;
    const { b09, b12 } = input.outputs[o];
    if (active && b09 === REFERENCE_C_PAD)
      // C_PAD promoted into the positive prefix.
      return "NON_CANONICAL_SLOT_SHAPE";
    if (!active && (b09 !== REFERENCE_C_PAD || b12 !== REFERENCE_B12_INACTIVE))
      return "NON_CANONICAL_SLOT_SHAPE";
  }

  // A/S legs.
  for (let d = 0; d < REFERENCE_N_DOMAIN; d += 1) {
    const active = d < nDomainActive;
    const b13a = input.legs[d].b13a;
    if (active && !REFERENCE_D_V1.includes(b13a))
      return "DOMAIN_ID_NOT_ADMITTED";
    if (!active && b13a !== 0n) return "DOMAIN_ID_NOT_ADMITTED";
  }
  return null;
}

/** Assemble the 27 physical leaves into a flat symbol environment. */
function assembleLeaves(
  input: ReferenceBindInput
): ReferenceResult<Record<string, bigint>> {
  const env: Record<string, bigint> = {};
  let counts: { b06: bigint; b08: bigint; b14: bigint };
  try {
    counts = {
      b06: referenceFrFromU64(BigInt(input.nInActive)),
      b08: referenceFrFromU64(BigInt(input.nOutPos)),
      b14: referenceFrFromU64(BigInt(input.nDomainActive)),
    };
  } catch {
    return no("U64_RANGE");
  }
  env.B01 = input.b01;
  env.B02 = input.b02;
  env.B03 = input.b03;
  env.B04 = input.b04;
  env.B06 = counts.b06;
  env.B08 = counts.b08;
  env.B11 = input.b11;
  env.B14 = counts.b14;
  env.B17 = input.b17;
  env.B18 = input.b18;
  env.B20w_lo = input.wLo;
  env.B20w_hi = input.wHi;
  env.B21 = input.b21;
  input.inputs.forEach((slot, i) => {
    env[`B05a#${i + 1}`] = slot.b05a;
    env[`B05b#${i + 1}`] = slot.b05b;
    env[`B07#${i + 1}`] = slot.b07;
  });
  input.outputs.forEach((slot, o) => {
    env[`B09#${o + 1}`] = slot.b09;
    env[`B12#${o + 1}`] = slot.b12;
  });
  input.legs.forEach((leg, d) => {
    env[`B13a#${d + 1}`] = leg.b13a;
    env[`B13b#${d + 1}`] = leg.b13b;
    env[`B13c#${d + 1}`] = leg.b13c;
    env[`B16#${d + 1}`] = leg.b16;
  });
  for (const symbol of REFERENCE_PHYSICAL_LEAF_ORDER) {
    const value = env[symbol];
    if (typeof value !== "bigint" || value < 0n || value >= BN254_FR_MODULUS)
      return no("NON_CANONICAL_FR");
  }
  return ok(env);
}

/**
 * Evaluate the six-node fold. STRICTLY BOTTOM-UP: N1..N5 are independent, N6 LAST.
 *
 * The evaluator is generic over the node table: it resolves each child symbol
 * against the leaf environment or against an already-computed node, and folds. It
 * knows no node's shape, so it cannot silently disagree with the declared topology.
 */
export function referenceEvaluateBind(
  input: ReferenceBindInput
): ReferenceResult<ReferenceBindEvaluation> {
  const shape = admitSlotShape(input);
  if (shape !== null) return no(shape);

  const assembled = assembleLeaves(input);
  if (referenceRefused(assembled)) return no(assembled.cause);
  if (!referenceAccepted(assembled)) return no("NON_CANONICAL_SLOT_SHAPE");
  const leaves = assembled.value;

  const nodes: Record<string, bigint> = {};
  for (const spec of REFERENCE_BIND_NODES) {
    const children: bigint[] = [];
    for (const symbol of spec.children) {
      const value = spec.kind === "FIELD" ? leaves[symbol] : nodes[symbol];
      if (typeof value !== "bigint") return no("NON_CANONICAL_SLOT_SHAPE");
      children.push(value);
    }
    const folded = fold(spec.numeral, children);
    if (referenceRefused(folded)) return no(folded.cause);
    if (!referenceAccepted(folded)) return no("NON_CANONICAL_FR");
    nodes[spec.node] = folded.value;
  }

  return ok({
    nodes,
    bind: nodes.N6,
    leaves,
    orderedLeaves: REFERENCE_PHYSICAL_LEAF_ORDER.map((s) => leaves[s]),
    descriptor: referenceBindDescriptor(),
  });
}

/** Render one canonical Fr in the repository's 64-char big-endian hex form. */
export function referenceBindHex(x: bigint): string {
  return frToHex32(x);
}

// ── The frozen version identifiers, re-exported for the vectors ───────────────

export const REFERENCE_B01_VERSION = ID_PSR1_CONTRACT_ENCODING_VERSION_V1;
export const REFERENCE_B02_VERSION = ID_PSR1_RELATION_ENCODING_VERSION_V1;
