// PSR-1 Lite V1 — the PRODUCTION relation / BIND encoding half. Layer C.
//
// This is P2: the production TypeScript conformance target for the six-node BIND
// fold. It is ONE OF THREE INDEPENDENT RECOMPUTATIONS of the frozen record, not an
// authority over it, and it is never the source of another producer's expectation.
//
// LAYER C, AND THE BOUNDARY IS LOAD-BEARING. BIND is the public statement and is
// recomputed by the program; it MUST NOT be reachable from Layer A or Layer B. This
// module therefore imports ONLY ./constants, ./fr and ./hfold — the Layer A
// primitives — and reaches into no sibling: not ./schedule, ./validity, ./leaf,
// ./output_class, ./tree or ./empty_table. Nothing under tests/ is imported and no
// fixture path is named, here or in prose.
//
// INDEPENDENCE IS THE POINT, SO THE FORMULATION IS DELIBERATELY NOT THE REFERENCE
// ONE. Wherever the frozen semantics leave a choice, this module chooses differently
// from the non-production reference producer:
//
//   * the fold is EXPLICIT — one hand-written function per node, each taking its
//     children as NAMED PARAMETERS in frozen order. There is no node table, no
//     symbol environment and no generic evaluator, so the child order is written out
//     six times in the only place it can be written out;
//   * refusal is a THROWN TYPED ERROR carrying a distinguishable cause, not a result
//     value;
//   * the 27 leaves are assembled as a POSITIONAL ARRAY, section by section, not as
//     a symbol-keyed map;
//   * the width whitelist is checked HERE, against the Layer A table, rather than by
//     catching and classifying the engine's own refusal.
//
// Two producers that agree while disagreeing this much about how they got there is
// evidence. Two producers that agree because one was transcribed from the other is
// not.
//
// WHAT THIS MODULE IS NOT.
//   No circuit, no witness builder, no proving or verifying artifact, no account
//   type, no PDA seed, no instruction handler, no on-chain recomputation, no tree
//   insertion, no frontier mutation, no capacity guard, no delivery derivation, no
//   Baby Jubjub, no D_o(k), no mask, no TID and no TID digest live here or may be
//   added here.
//
//   IN PARTICULAR IT NEVER INSPECTS A COMMIT(theta) PREIMAGE, A KNOT, A SCHEDULE OR
//   AN INSERTION REQUEST. A BIND producer is handed ENCODED canonical Fr. The
//   COMMIT(theta) / knot separation is carried by the existing contract-half
//   comparator and is not reproduced here; physical insertion is a later batch's act
//   and is neither performed nor simulated.

import {
  PSR1_V1_N_OUT,
  PSR1_V1_D_V1,
  PSR1_V1_REQUIRED_WIDTHS,
  PSR1_V1_SEL_EFFECT_COMMIT,
  PSR1_V1_SEL_ACCOUNT_SET,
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
} from "./constants";
import { isCanonicalFr, frFromU64, frFromU128 } from "./fr";
import { hFold } from "./hfold";

// Every numeral above is IMPORTED from the Layer A constants module, which itself
// RE-EXPORTS the frozen registry bindings rather than re-declaring them. B07
// allocates no identity numeral and declares no second literal for one: each numeral
// keeps EXACTLY ONE declaration site per language.

// ── The closed relation tuple ─────────────────────────────────────────────────
//
// (N_IN, N_OUT, N_DOMAIN) = (2, 2, 1). All three are CLOSED.
//
// `PSR1_V1_N_OUT` is IMPORTED — it already has a declaration site and redeclaring it
// here would create a second one. `PSR1_V1_N_IN` and `PSR1_V1_N_DOMAIN` have none,
// so the module that needs them declares them, which is exactly the shape the Rust
// side already uses for its own parameters. The Layer A constants module is NOT
// modified: its export census is closed and sealed by an earlier batch's suite.

/** `N_IN = 2`. Declared here because no other module declares it. */
export const PSR1_V1_N_IN = 2;

/** `N_DOMAIN = 1`. Declared here because no other module declares it. */
export const PSR1_V1_N_DOMAIN = 1;

/** The count of NAMED BIND FIELDS. This is NEVER the physical width. */
export const PSR1_V1_BIND_LOGICAL_FIELD_COUNT = 26;

/**
 * The count of ENCODED FIELD ELEMENTS.
 *
 * 27 IS THE FINAL ACCEPTED PHYSICAL CONTRACT AND MUST NOT BE REVERTED TO 26.
 * The two differ because logical `B20` contributes TWO Fr — `w_lo` and `w_hi` — while
 * `B11` contributes `w_B11 = 1`:  26 + w_B11 = 27.
 */
export const PSR1_V1_BIND_PHYSICAL_FR_COUNT = 27;

/** `w_B11`. `B11` is EXACTLY `E` — one canonical Fr, nothing else. */
export const PSR1_V1_W_B11 = 1;

/** The 18 encoded field GROUPS, and their V1 instance count. */
export const PSR1_V1_BIND_ENCODED_FIELD_GROUPS = 18;
export const PSR1_V1_BIND_GROUP_INSTANCES = 22;

/** Arity INCLUDING the position-0 role tag may never exceed this at any node. */
export const PSR1_V1_BIND_ARITY_BOUND = 12;

/** The six component indices of the `B12` transcript. `k = 5` DOES NOT EXIST. */
export const PSR1_V1_B12_COMPONENT_INDICES: readonly number[] = Object.freeze([
  0, 1, 2, 3, 4, 6,
]);

/** The inactive-output-slot `B12` value: the LITERAL ZERO. */
export const PSR1_V1_B12_INACTIVE_VALUE = 0n;

/**
 * The 27 physical Fr leaf symbols in frozen bottom-up positional order.
 *
 * Written out in full rather than derived, because this module has no node table to
 * derive it from. It is the ONE place the physical ordering is stated here, and the
 * assembled leaf array is asserted against its length.
 */
export const PSR1_V1_BIND_PHYSICAL_LEAF_ORDER: readonly string[] =
  Object.freeze([
    "B01",
    "B02",
    "B03",
    "B04",
    "B06",
    "B05a#1",
    "B05b#1",
    "B07#1",
    "B05a#2",
    "B05b#2",
    "B07#2",
    "B08",
    "B09#1",
    "B12#1",
    "B09#2",
    "B12#2",
    "B11",
    "B20w_lo",
    "B20w_hi",
    "B21",
    "B14",
    "B13a#1",
    "B13b#1",
    "B13c#1",
    "B16#1",
    "B17",
    "B18",
  ]);

// ── Refusal identity ──────────────────────────────────────────────────────────

/**
 * The refusal causes this module can name. These are IMPLEMENTATION REFUSAL
 * IDENTITIES — they are not protocol verdicts and carry no clause meaning.
 *
 * The first four are inherited unchanged from the Layer A primitives. The rest are
 * the causes this batch introduces, each because the frozen text names a prohibition
 * with no existing carrier.
 *
 * DELIBERATELY ABSENT, AND NOT TO BE ADDED: any cause claiming to detect a
 * slot-padding constant INSIDE a COMMIT(theta) preimage, an inactive knot
 * represented by a slot-padding constant, or a physical insertion / mutation
 * request. A BIND producer is handed encoded Fr and receives none of those objects,
 * so such a cause could never fire for its own reason — it would be an unfirable
 * claim, which is a false green rather than a check.
 */
export type Psr1V1BindRefusalCause =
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

/** A BIND refusal, carrying its own distinguishable cause. */
export class Psr1V1BindRefusal extends Error {
  readonly refusal: Psr1V1BindRefusalCause;

  constructor(refusal: Psr1V1BindRefusalCause, detail: string) {
    super(`${refusal}: ${detail}`);
    this.name = "Psr1V1BindRefusal";
    this.refusal = refusal;
    // Restore the prototype chain: ES2020 output down-levels `extends Error`, and
    // without this an `instanceof` check in a consumer silently answers false.
    Object.setPrototypeOf(this, Psr1V1BindRefusal.prototype);
  }
}

function refuse(cause: Psr1V1BindRefusalCause, detail: string): never {
  throw new Psr1V1BindRefusal(cause, detail);
}

// ── One guarded fold ──────────────────────────────────────────────────────────

/**
 * Evaluate one `H_FOLD` call under this module's own gates.
 *
 * CHECK ORDER IS PINNED: ARITY, then WIDTH, then CANONICALITY.
 *
 * The arity bound is checked FIRST so an over-arity call is refused for ITS OWN
 * cause. It has to be first to be reachable at all: `t = arity + 1` and the width
 * whitelist caps at 10, so every call that breaks the bound of 12 also leaves the
 * whitelist, and checking width first would make `BIND_ARITY_BOUND_EXCEEDED` dead
 * code that no input could ever produce.
 *
 * Width before canonicality matches the Rust conformance target's pinned order, so
 * two independent implementations emit the same reason code for the same input. No
 * corpus case violates both, and the pin exists so that none can.
 */
function guardedFold(
  tag: bigint,
  children: readonly bigint[],
  what: string
): bigint {
  if (children.length + 1 > PSR1_V1_BIND_ARITY_BOUND)
    refuse(
      "BIND_ARITY_BOUND_EXCEEDED",
      `${what}: arity ${children.length + 1} exceeds the bound of ` +
        `${PSR1_V1_BIND_ARITY_BOUND} including the position-0 role tag`
    );

  const t = children.length + 2;
  if (!PSR1_V1_REQUIRED_WIDTHS.includes(t))
    refuse(
      "WIDTH_NOT_WHITELISTED",
      `${what}: natural state width t=${t} is outside the frozen whitelist ` +
        `{${PSR1_V1_REQUIRED_WIDTHS.join(
          ","
        )}}; a call is REFUSED, never adapted`
    );

  if (!isCanonicalFr(tag))
    refuse("NON_CANONICAL_FR", `${what}: the role tag is not a canonical Fr`);
  children.forEach((c, i) => {
    if (!isCanonicalFr(c))
      refuse(
        "NON_CANONICAL_FR",
        `${what}: child ${i} is not a canonical Fr; a value >= r is REJECTED ` +
          `and is NEVER reduced`
      );
  });

  return hFold(tag, children);
}

// ── The six nodes, written out explicitly ─────────────────────────────────────
//
// One function per node. Each takes its children as NAMED PARAMETERS in the frozen
// order, so the positional contract is stated in the signature and cannot be
// reordered by a data edit somewhere else.
//
// RULE 1  root sections ordered by ASCENDING MINIMUM B-NUMBER of their members:
//         IDENTITY (min B01), INPUTS (min B05), OUTPUTS (min B08), CONTEXT (min B11),
//         EFFECTS (min B13)
// RULE 2  within a slot-bearing section the ACTIVE-COUNT field comes FIRST
// RULE 3  slot tuples follow in ASCENDING SLOT INDEX, slot-major
// RULE 4  within a slot tuple, components in ASCENDING B-NUMBER
// RULE 5  non-slot fields follow in ASCENDING B-NUMBER after the slot tuples
//
// A flat node, a different child order, a binary tree, a per-slot decomposition or a
// re-associated fold is NON-CONFORMANT EVEN IF IT AGREES ON A FIXTURE. Conformance is
// checked STRUCTURALLY, never by final values alone.

/** `N1` IDENTITY — 4 children, arity 5, `t = 6`. */
export function psr1V1BindNodeIdentity(
  b01: bigint,
  b02: bigint,
  b03: bigint,
  b04: bigint
): bigint {
  return guardedFold(
    TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
    [b01, b02, b03, b04],
    "N1 IDENTITY"
  );
}

/** `N2` INPUTS — 7 children, arity 8, `t = 9`. The count `B06` comes FIRST. */
export function psr1V1BindNodeInputs(
  b06: bigint,
  b05a1: bigint,
  b05b1: bigint,
  b071: bigint,
  b05a2: bigint,
  b05b2: bigint,
  b072: bigint
): bigint {
  return guardedFold(
    TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
    [b06, b05a1, b05b1, b071, b05a2, b05b2, b072],
    "N2 INPUTS"
  );
}

/** `N3` OUTPUTS — 5 children, arity 6, `t = 7`. The count `B08` comes FIRST. */
export function psr1V1BindNodeOutputs(
  b08: bigint,
  b091: bigint,
  b121: bigint,
  b092: bigint,
  b122: bigint
): bigint {
  return guardedFold(
    TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
    [b08, b091, b121, b092, b122],
    "N3 OUTPUTS"
  );
}

/**
 * `N4` CONTEXT — 4 children, arity 5, `t = 6`.
 *
 * THIS IS THE EFFECTIVE FORM. The older arity-4 CONTEXT — tag, B11, B20, B21 — is
 * SUPERSEDED: the delivery/nullifier joint closure expands `B20` into TWO Fr, and the
 * supersession is recorded in the corrected application. Implementing the arity-4
 * form is a named negative, and it still yields a perfectly valid-looking Fr, which
 * is exactly why the topology is compared structurally rather than by value.
 *
 * `w_lo` and `w_hi` are NOT INTERCHANGEABLE: swapping them is a distinct negative.
 * This module ENCODES the two as two canonical Fr at fixed child positions and
 * EVALUATES NO PREDICATE over them — no comparison, no ordering, no containment, no
 * windowing and no slot selection. The evaluation-slot rule inside `B20` is a
 * downstream gate and must not add a BIND field group.
 */
export function psr1V1BindNodeContext(
  b11: bigint,
  wLo: bigint,
  wHi: bigint,
  b21: bigint
): bigint {
  return guardedFold(
    TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
    [b11, wLo, wHi, b21],
    "N4 CONTEXT"
  );
}

/** `N5` EFFECTS — 7 children, arity 8, `t = 9`. `B17` then `B18` follow the leg. */
export function psr1V1BindNodeEffects(
  b14: bigint,
  b13a1: bigint,
  b13b1: bigint,
  b13c1: bigint,
  b161: bigint,
  b17: bigint,
  b18: bigint
): bigint {
  return guardedFold(
    TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
    [b14, b13a1, b13b1, b13c1, b161, b17, b18],
    "N5 EFFECTS"
  );
}

/** `N6` ROOT — 5 children, arity 6, `t = 7`. `BIND(tau) := N6`. */
export function psr1V1BindNodeRoot(
  n1: bigint,
  n2: bigint,
  n3: bigint,
  n4: bigint,
  n5: bigint
): bigint {
  return guardedFold(
    TAG_PSR1_RELATION_BIND_FOLD_ROOT,
    [n1, n2, n3, n4, n5],
    "N6 ROOT"
  );
}

// ── The structural descriptor ─────────────────────────────────────────────────

export type Psr1V1BindChildKind = "FIELD" | "SUBTREE";

export interface Psr1V1BindChildDescriptor {
  readonly externalIndex: number;
  readonly name: string;
  readonly kind: Psr1V1BindChildKind;
}

export interface Psr1V1BindNodeDescriptor {
  readonly node: string;
  readonly role: string;
  readonly numeral: string;
  readonly childCount: number;
  readonly arity: number;
  readonly t: number;
  readonly tagExternalIndex: 0;
  readonly children: readonly Psr1V1BindChildDescriptor[];
}

export interface Psr1V1BindDescriptor {
  readonly nodeCount: number;
  readonly roleCount: number;
  readonly depth: number;
  readonly root: string;
  readonly logicalFieldCount: number;
  readonly physicalFrCount: number;
  readonly arityBound: number;
  readonly nodes: readonly Psr1V1BindNodeDescriptor[];
}

/** Build one node descriptor from its child names. POSITION 0 IS ALWAYS THE TAG. */
function describeNode(
  node: string,
  role: string,
  numeral: bigint,
  kind: Psr1V1BindChildKind,
  childNames: readonly string[]
): Psr1V1BindNodeDescriptor {
  return {
    node,
    role,
    numeral: numeral.toString(),
    childCount: childNames.length,
    arity: childNames.length + 1,
    t: childNames.length + 2,
    tagExternalIndex: 0,
    children: childNames.map((name, i) => ({
      externalIndex: i + 1,
      name,
      kind,
    })),
  };
}

/**
 * The structural descriptor. IT CARRIES NO VALUE AND NO ACTIVE COUNT.
 *
 * That is not an omission. The counts `B06`, `B08` and `B14` are LEAVES, never shape
 * selectors, so the tree is IDENTICAL for `(0,0,0)` and for `(2,2,1)`. A descriptor
 * that varied with a count would be describing a dynamic topology, which is precisely
 * what shape invariance forbids — and a producer that skipped padding work to "save"
 * a fold would leak the active counts through its shape and be caught here.
 */
export function psr1V1BindDescriptor(): Psr1V1BindDescriptor {
  const nodes: readonly Psr1V1BindNodeDescriptor[] = [
    describeNode(
      "N1",
      "TAG_PSR1_RELATION_BIND_FOLD_IDENTITY",
      TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
      "FIELD",
      ["B01", "B02", "B03", "B04"]
    ),
    describeNode(
      "N2",
      "TAG_PSR1_RELATION_BIND_FOLD_INPUTS",
      TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
      "FIELD",
      ["B06", "B05a#1", "B05b#1", "B07#1", "B05a#2", "B05b#2", "B07#2"]
    ),
    describeNode(
      "N3",
      "TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS",
      TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
      "FIELD",
      ["B08", "B09#1", "B12#1", "B09#2", "B12#2"]
    ),
    describeNode(
      "N4",
      "TAG_PSR1_RELATION_BIND_FOLD_CONTEXT",
      TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
      "FIELD",
      ["B11", "B20w_lo", "B20w_hi", "B21"]
    ),
    describeNode(
      "N5",
      "TAG_PSR1_RELATION_BIND_FOLD_EFFECTS",
      TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
      "FIELD",
      ["B14", "B13a#1", "B13b#1", "B13c#1", "B16#1", "B17", "B18"]
    ),
    describeNode(
      "N6",
      "TAG_PSR1_RELATION_BIND_FOLD_ROOT",
      TAG_PSR1_RELATION_BIND_FOLD_ROOT,
      "SUBTREE",
      ["N1", "N2", "N3", "N4", "N5"]
    ),
  ];
  return {
    nodeCount: nodes.length,
    roleCount: new Set(nodes.map((n) => n.numeral)).size,
    depth: 2,
    root: "N6",
    logicalFieldCount: PSR1_V1_BIND_LOGICAL_FIELD_COUNT,
    physicalFrCount: PSR1_V1_BIND_PHYSICAL_FR_COUNT,
    arityBound: PSR1_V1_BIND_ARITY_BOUND,
    nodes,
  };
}

// ── B12 — per-output-slot payload commitment ──────────────────────────────────

/**
 * `B12_o := H_FOLD(RS-04, o, c_{o,0..4}, c_{o,6})` — arity 8, `t = 9`, one Fr.
 *
 * `o` is the ONE-BASED output slot index, embedded by the `u64 -> Fr` rule at
 * external preimage index 1 — BEFORE the components, never after them. The transcript
 * SKIPS `k = 5`: six components, not seven, and `c_{o,5}` does not exist in it.
 *
 * The mask relation `c_{o,k} = m_{o,k} + D_o(k)` belongs to a LATER batch. This
 * module receives every `c_{o,k}` as an already-canonical Fr and derives none of them.
 */
export function psr1V1B12(
  slotIndex: number,
  components: readonly bigint[]
): bigint {
  if (!Number.isInteger(slotIndex) || slotIndex < 1)
    refuse(
      "ACTIVE_COUNT_OUT_OF_RANGE",
      `B12: output slot index ${slotIndex} is not a 1-based slot index`
    );
  if (components.length !== PSR1_V1_B12_COMPONENT_INDICES.length)
    refuse(
      "NON_CANONICAL_SLOT_SHAPE",
      `B12: expected exactly ${PSR1_V1_B12_COMPONENT_INDICES.length} components ` +
        `(k = 0,1,2,3,4,6 — k = 5 does not exist), got ${components.length}`
    );

  let o: bigint;
  try {
    o = frFromU64(BigInt(slotIndex));
  } catch {
    refuse(
      "U64_RANGE",
      `B12: slot index ${slotIndex} is outside the u64 domain`
    );
  }

  return guardedFold(
    TAG_PSR1_RELATION_PAYLOAD_COMMIT,
    [o, ...components],
    `B12 slot ${slotIndex}`
  );
}

// ── B17 / B18 ─────────────────────────────────────────────────────────────────

/**
 * `B17 := H_FOLD(RS-03, SEL_EFFECT_COMMIT, <measured-effect material>)`.
 *
 * THE MATERIAL IS PROGRAM-SIDE AND OPAQUE. This module implements the TYPED CALL
 * SHAPE only — role tag at position 0, selector at external index 1, material from
 * index 2, arity bounded — and asserts NOTHING about which measured quantities occupy
 * it. NO SCHEMA IS INFERRED AND NONE MAY BE ADDED: no field name, no ordering rule
 * and no cardinality claim.
 *
 * The material elements are canonical Fr and carry NO narrower domain. Unlike `B18`'s
 * account-key halves, the record fixes no width for them, so imposing one here would
 * be inventing the very schema this batch is forbidden to invent.
 */
export function psr1V1B17(
  material: readonly bigint[],
  selector: bigint = PSR1_V1_SEL_EFFECT_COMMIT
): bigint {
  if (selector !== PSR1_V1_SEL_EFFECT_COMMIT)
    refuse(
      "BIND_SELECTOR_MISMATCH",
      `B17: external preimage index 1 must equal SEL_EFFECT_COMMIT ` +
        `(${PSR1_V1_SEL_EFFECT_COMMIT}), got ${selector}`
    );
  return guardedFold(
    TAG_PSR1_RELATION_EFFECT_COMMIT,
    [selector, ...material],
    "B17"
  );
}

/**
 * `B18` — the account-set CHAINING fold over the REGISTRATION-DECLARED set, exactly
 * as RC §11.3 fixes it.
 *
 *     acc_0 = H_FOLD(RS-03, SEL_ACCOUNT_SET, len_fr, 0)   len_fr = DECLARED ACCOUNT COUNT
 *     then, per declared account in declared order:
 *             acc = H_FOLD(RS-03, SEL_ACCOUNT_SET, acc, key_hi)
 *             acc = H_FOLD(RS-03, SEL_ACCOUNT_SET, acc, key_lo)
 *     then, per declared fee slot in declared order:
 *             acc = H_FOLD(RS-03, SEL_ACCOUNT_SET, acc, fee)
 *     B18   = acc
 *
 * THE SEED IS THE ACCOUNT COUNT, NOT THE HALF COUNT. Each declared account is ONE pair
 * `[key_hi, key_lo]`; a flattened half list seeded with its own length is a different
 * chain for every nonempty set, and the two agree only at the empty point, whose value
 * is unchanged. Fee slots fold after every account.
 *
 * FOUR external Fr per call including the role tag, so `t = 5` at every step. A flat
 * fold over the accounts, a differently seeded chain, or a dropped `len_fr` seed are
 * each non-conformant.
 *
 * ACCOUNT ORDERING IS REGISTRATION-DECLARED ORDER, NEVER transaction account-meta
 * order.
 *
 * EVERY HALF IS EMBEDDED AS A u128 AND EVERY FEE SLOT AS A u64, BEFORE ANY FOLDING.
 * Passing a value straight into the fold because it already is a canonical Fr would be
 * wrong: every value in `[2^128, r)` is canonical and is NOT a 16-byte half. Check
 * order is pinned: the selector, every half (hi then lo, accounts in order), every fee
 * slot, the count.
 */
export function psr1V1B18(
  declaredAccountKeyHalves: readonly (readonly [bigint, bigint])[],
  declaredFeeSlots: readonly bigint[] = [],
  selector: bigint = PSR1_V1_SEL_ACCOUNT_SET
): bigint {
  if (selector !== PSR1_V1_SEL_ACCOUNT_SET)
    refuse(
      "BIND_SELECTOR_MISMATCH",
      `B18: external preimage index 1 must equal SEL_ACCOUNT_SET ` +
        `(${PSR1_V1_SEL_ACCOUNT_SET}), got ${selector}`
    );

  // Embed EVERY half and EVERY fee slot BEFORE any folding, so a malformed set is
  // refused for its embedding rule rather than half-consumed by the chain.
  const embedded: (readonly [bigint, bigint])[] = [];
  declaredAccountKeyHalves.forEach((account, j) => {
    const pair: bigint[] = [];
    for (let h = 0; h < 2; h += 1) {
      try {
        pair.push(frFromU128(account[h]));
      } catch {
        refuse(
          "U128_RANGE",
          `B18: account ${j} key ${
            h === 0 ? "hi" : "lo"
          } half is outside the ` +
            `u128 domain; a canonical Fr at or above 2^128 is NOT a 16-byte half`
        );
      }
    }
    embedded.push([pair[0], pair[1]]);
  });
  const fees: bigint[] = [];
  declaredFeeSlots.forEach((fee, j) => {
    try {
      fees.push(frFromU64(fee));
    } catch {
      refuse("U64_RANGE", `B18: fee slot ${j} is outside the u64 domain`);
    }
  });

  let lenFr: bigint;
  try {
    lenFr = frFromU64(BigInt(embedded.length));
  } catch {
    refuse("U64_RANGE", "B18: the account count is outside the u64 domain");
  }

  let acc = guardedFold(
    TAG_PSR1_RELATION_EFFECT_COMMIT,
    [selector, lenFr, 0n],
    "B18 acc_0"
  );
  embedded.forEach(([hi, lo], j) => {
    acc = guardedFold(
      TAG_PSR1_RELATION_EFFECT_COMMIT,
      [selector, acc, hi],
      `B18 account ${j} hi`
    );
    acc = guardedFold(
      TAG_PSR1_RELATION_EFFECT_COMMIT,
      [selector, acc, lo],
      `B18 account ${j} lo`
    );
  });
  fees.forEach((fee, j) => {
    acc = guardedFold(
      TAG_PSR1_RELATION_EFFECT_COMMIT,
      [selector, acc, fee],
      `B18 fee ${j}`
    );
  });
  return acc;
}

/**
 * An RS-03 call presenting a component selector at external preimage index 0, where
 * ONLY the role tag may sit.
 *
 * Exposed so the negative is exercisable as a REFUSAL rather than as a value
 * comparison. A producer that quietly accepted a selector at position 0 would be
 * domain-separating on the selector instead of on the role, and the two selectors
 * coincide numerically with two role tags — so a value comparison alone could not
 * tell the collapse from a legitimate call.
 */
export function psr1V1Rs03WithSelectorAtPositionZero(
  selector: bigint,
  rest: readonly bigint[]
): bigint {
  if (
    selector === PSR1_V1_SEL_EFFECT_COMMIT ||
    selector === PSR1_V1_SEL_ACCOUNT_SET
  )
    refuse(
      "BIND_SELECTOR_AT_POSITION_ZERO",
      `RS-03: ${selector} is a COMPONENT SELECTOR and may not occupy external ` +
        `preimage index 0, which is reserved for the role tag`
    );
  return guardedFold(selector, rest, "RS-03 arbitrary tag");
}

// ── Slot padding ──────────────────────────────────────────────────────────────
//
// INACTIVE OUTPUT SLOT   B09 = CONST_PSR1_V1_SLOT_PAD_COMMITMENT (C_PAD)
//                        B12 = the literal zero
// INACTIVE INPUT SLOT    B07 = CONST_PSR1_V1_SLOT_PAD_NULLIFIER, PROHIBITED as an
//                        ACTIVE nullifier
// INACTIVE A/S LEG       B13a = 0, and 0 is NOT a member of D_V1
//
// Padding is a SUFFIX, never interleaved. The positive prefix is 1..n.
//
// THE TWO PADDING CONCEPTS REMAIN STRICTLY DISTINCT. Schedule padding is the literal
// pair (0,0) at inactive knot slots inside one G — a LEAF-ENCODING axis, on the far
// side of a boundary this module never crosses. Slot padding is the two constants
// above at inactive input/output slots of a TRANSITION. This module records the
// distinction and never conflates them; it cannot inspect a knot to check the other
// axis and does not pretend to.
//
// BIND PARTICIPATION IS NOT PHYSICAL INSERTION. The BIND slot count is invariantly
// N_OUT in every case; the physical insertion count is a later batch's business.
// "DO NOT INVENT g0 == 0 => padding" — there is NO BRANCH ON ANY COUNT anywhere in
// this module, which is what makes that interpretation unimplementable here rather
// than merely discouraged.

export const PSR1_V1_C_PAD = CONST_PSR1_V1_SLOT_PAD_COMMITMENT;
export const PSR1_V1_PAD_NULLIFIER = CONST_PSR1_V1_SLOT_PAD_NULLIFIER;

// ── The active-prefix nullifier comparator ────────────────────────────────────

export interface Psr1V1NullifierOrderResult {
  readonly holds: boolean;
  readonly comparisons: number;
  readonly vacuous: boolean;
}

/**
 * For `i in 1 .. n_in_active - 1`: `NF_i < NF_{i+1}`. STRICT.
 *
 * INPUT SHAPE — THE FIXED `N_IN` SLOT VECTOR, NOT AN ACTIVE-PREFIX VECTOR.
 *   `slotNullifiers` carries EXACTLY `PSR1_V1_N_IN` entries: the active prefix
 *   followed by the padding suffix, with the padding nullifier occupying every
 *   inactive slot. A SHORTER VECTOR IS REFUSED and is never silently truncated. That
 *   refusal is load-bearing: truncating instead would let `n_in_active = 2` with one
 *   supplied nullifier report ZERO comparisons and VACUOUSLY TRUE, when the frozen
 *   rule requires EXACTLY ONE comparison there. A missing element must never be able
 *   to manufacture vacuity.
 *
 * ACTIVE PREFIX ONLY — the padding suffix is EXEMPT FROM THE ORDERING and is compared
 * against nothing. The order is INTEGER ORDER on the canonical Fr value in `[0, r)`,
 * EQUIVALENTLY big-endian lexicographic on the 32-byte encoding. IT IS NOT
 * LITTLE-ENDIAN BYTE ORDER: a pair sorted under little-endian byte comparison but
 * unsorted under this one MUST be refused, and that is the discriminator a naive
 * implementation fails.
 *
 * CLASS RELATION_PREDICATE — proved, never published. It is NOT an encoded BIND field
 * and nothing here writes one.
 */
export function psr1V1NullifierPrefixStrictlyAscending(
  slotNullifiers: readonly bigint[],
  nInActive: number
): Psr1V1NullifierOrderResult {
  if (!Number.isInteger(nInActive) || nInActive < 0 || nInActive > PSR1_V1_N_IN)
    refuse(
      "ACTIVE_COUNT_OUT_OF_RANGE",
      `P2: n_in_active ${nInActive} is outside 0..${PSR1_V1_N_IN}`
    );
  if (slotNullifiers.length !== PSR1_V1_N_IN)
    refuse(
      "NON_CANONICAL_SLOT_SHAPE",
      `P2: expected the fixed ${PSR1_V1_N_IN}-slot nullifier vector, got ` +
        `${slotNullifiers.length}; a short vector is REFUSED, never truncated`
    );

  // Canonicality covers the WHOLE slot vector — every entry is an encoded Fr at a
  // fixed BIND position. Only the ORDERING and the active-nullifier prohibition are
  // restricted to the prefix.
  slotNullifiers.forEach((nf, i) => {
    if (!isCanonicalFr(nf))
      refuse("NON_CANONICAL_FR", `P2: slot ${i + 1} is not a canonical Fr`);
  });

  let comparisons = 0;
  for (let i = 0; i < nInActive; i += 1) {
    if (slotNullifiers[i] === PSR1_V1_PAD_NULLIFIER)
      refuse(
        "PAD_NULLIFIER_AS_ACTIVE",
        `P2: the slot-padding nullifier is PROHIBITED as an active nullifier, ` +
          `found at active slot ${i + 1}`
      );
    if (i + 1 < nInActive) {
      comparisons += 1;
      if (!(slotNullifiers[i] < slotNullifiers[i + 1]))
        refuse(
          "P2_ACTIVE_PREFIX_NOT_STRICTLY_ASCENDING",
          `P2: NF_${i + 1} < NF_${i + 2} fails; the active prefix must be ` +
            `STRICTLY ascending in integer order on [0, r)`
        );
    }
  }

  // `comparisons === max(0, nInActive - 1)`. At `nInActive = 2` that is EXACTLY ONE,
  // unconditionally, because the vector length is pinned above.
  return { holds: true, comparisons, vacuous: comparisons === 0 };
}

// ── The BIND input ────────────────────────────────────────────────────────────

export interface Psr1V1BindInputSlot {
  readonly b05a: bigint;
  readonly b05b: bigint;
  readonly b07: bigint;
}

export interface Psr1V1BindOutputSlot {
  readonly b09: bigint;
  readonly b12: bigint;
}

export interface Psr1V1BindDomainLeg {
  readonly b13a: bigint;
  readonly b13b: bigint;
  readonly b13c: bigint;
  readonly b16: bigint;
}

/**
 * Everything this module is handed. EVERY FIELD IS ALREADY A CANONICAL Fr OR A COUNT.
 *
 * `b03`, `b04`, `b11`, `b16`, `b18` and the `wLo` / `wHi` pair ARRIVE REDUCED. This
 * module consumes them and MUST NOT choose a reduction from any native object: those
 * reductions are downstream gates and are UNSPECIFIED at this baseline. There is
 * deliberately NO entry point here that accepts bytes, a string, a key or a struct
 * for any of them and returns an Fr.
 */
export interface Psr1V1BindInput {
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
  readonly inputs: readonly Psr1V1BindInputSlot[];
  readonly outputs: readonly Psr1V1BindOutputSlot[];
  readonly legs: readonly Psr1V1BindDomainLeg[];
}

export interface Psr1V1BindEvaluation {
  readonly n1: bigint;
  readonly n2: bigint;
  readonly n3: bigint;
  readonly n4: bigint;
  readonly n5: bigint;
  readonly n6: bigint;
  readonly bind: bigint;
  readonly orderedLeaves: readonly bigint[];
  readonly descriptor: Psr1V1BindDescriptor;
}

/**
 * Admit the slot shape — the BIND-VISIBLE half of the padding negative, and only
 * that half.
 *
 * Every check here reads something this module is ACTUALLY HANDED: an encoded leaf at
 * a fixed child position, or an active count. Nothing here reads a COMMIT(theta)
 * preimage, a knot, a schedule or an insertion request, because none of those is an
 * input to a BIND producer, and a check that cannot observe its subject is not a
 * check.
 */
function admitSlotShape(input: Psr1V1BindInput): void {
  const { nInActive, nOutPos, nDomainActive } = input;
  if (
    !Number.isInteger(nInActive) ||
    nInActive < 0 ||
    nInActive > PSR1_V1_N_IN ||
    !Number.isInteger(nOutPos) ||
    nOutPos < 0 ||
    nOutPos > PSR1_V1_N_OUT ||
    !Number.isInteger(nDomainActive) ||
    nDomainActive < 0 ||
    nDomainActive > PSR1_V1_N_DOMAIN
  )
    refuse(
      "ACTIVE_COUNT_OUT_OF_RANGE",
      `BIND: active counts (${nInActive}, ${nOutPos}, ${nDomainActive}) are ` +
        `outside (0..${PSR1_V1_N_IN}, 0..${PSR1_V1_N_OUT}, 0..${PSR1_V1_N_DOMAIN})`
    );
  if (
    input.inputs.length !== PSR1_V1_N_IN ||
    input.outputs.length !== PSR1_V1_N_OUT ||
    input.legs.length !== PSR1_V1_N_DOMAIN
  )
    refuse(
      "NON_CANONICAL_SLOT_SHAPE",
      `BIND: the slot vectors must be exactly (${PSR1_V1_N_IN}, ` +
        `${PSR1_V1_N_OUT}, ${PSR1_V1_N_DOMAIN}) long`
    );

  // INPUT slots. The positive prefix is 1..n_in_active; padding is the suffix.
  for (let i = 0; i < PSR1_V1_N_IN; i += 1) {
    const isActive = i < nInActive;
    const nf = input.inputs[i].b07;
    if (isActive && nf === PSR1_V1_PAD_NULLIFIER)
      refuse(
        "PAD_NULLIFIER_AS_ACTIVE",
        `BIND: the slot-padding nullifier sits at ACTIVE input slot ${i + 1}`
      );
    if (!isActive && nf !== PSR1_V1_PAD_NULLIFIER)
      // A non-padding nullifier at an inactive position is an ACTIVE SLOT AFTER A
      // PADDED SLOT, or padding interleaved into the prefix. Either way the suffix
      // shape is broken.
      refuse(
        "NON_CANONICAL_SLOT_SHAPE",
        `BIND: inactive input slot ${i + 1} must carry the slot-padding ` +
          `nullifier; padding is a SUFFIX and is never interleaved`
      );
  }

  // OUTPUT slots.
  for (let o = 0; o < PSR1_V1_N_OUT; o += 1) {
    const isActive = o < nOutPos;
    const slot = input.outputs[o];
    if (isActive && slot.b09 === PSR1_V1_C_PAD)
      refuse(
        "NON_CANONICAL_SLOT_SHAPE",
        `BIND: C_PAD is promoted into the positive prefix at output slot ${
          o + 1
        }`
      );
    if (!isActive && slot.b09 !== PSR1_V1_C_PAD)
      refuse(
        "NON_CANONICAL_SLOT_SHAPE",
        `BIND: inactive output slot ${o + 1} must carry C_PAD at B09`
      );
    if (!isActive && slot.b12 !== PSR1_V1_B12_INACTIVE_VALUE)
      refuse(
        "NON_CANONICAL_SLOT_SHAPE",
        `BIND: inactive output slot ${o + 1} must carry the literal zero at B12`
      );
  }

  // A/S legs.
  for (let d = 0; d < PSR1_V1_N_DOMAIN; d += 1) {
    const isActive = d < nDomainActive;
    const b13a = input.legs[d].b13a;
    if (isActive && !PSR1_V1_D_V1.includes(b13a))
      refuse(
        "DOMAIN_ID_NOT_ADMITTED",
        `BIND: active leg ${d + 1} carries B13a=${b13a}, which is not in D_V1`
      );
    if (!isActive && b13a !== 0n)
      refuse(
        "DOMAIN_ID_NOT_ADMITTED",
        `BIND: inactive leg ${d + 1} must carry B13a = 0, got ${b13a}`
      );
  }
}

/**
 * `BIND(tau) := N6 = H_FOLD(ROOT, N1, N2, N3, N4, N5)`.
 *
 * STRICTLY BOTTOM-UP: `N1..N5` are INDEPENDENT and `N6` is evaluated LAST. Each of
 * the five is computed by its own explicit function and is returned alongside the
 * root, because a topology defect that cancels at the root is invisible to a
 * root-only comparison — root equality alone is never an accepted pass.
 *
 * THERE IS NO BRANCH ON ANY ACTIVE COUNT below this line. The same six folds run for
 * `(0,0,0)` and for `(2,2,1)`: counts are leaves, and the padding constants are
 * ordinary Fr at fixed positions.
 */
export function psr1V1Bind(input: Psr1V1BindInput): Psr1V1BindEvaluation {
  admitSlotShape(input);

  let b06: bigint;
  let b08: bigint;
  let b14: bigint;
  try {
    b06 = frFromU64(BigInt(input.nInActive));
    b08 = frFromU64(BigInt(input.nOutPos));
    b14 = frFromU64(BigInt(input.nDomainActive));
  } catch {
    refuse("U64_RANGE", "BIND: an active count is outside the u64 domain");
  }

  const in1 = input.inputs[0];
  const in2 = input.inputs[1];
  const out1 = input.outputs[0];
  const out2 = input.outputs[1];
  const leg1 = input.legs[0];

  const n1 = psr1V1BindNodeIdentity(input.b01, input.b02, input.b03, input.b04);
  const n2 = psr1V1BindNodeInputs(
    b06,
    in1.b05a,
    in1.b05b,
    in1.b07,
    in2.b05a,
    in2.b05b,
    in2.b07
  );
  const n3 = psr1V1BindNodeOutputs(b08, out1.b09, out1.b12, out2.b09, out2.b12);
  const n4 = psr1V1BindNodeContext(input.b11, input.wLo, input.wHi, input.b21);
  const n5 = psr1V1BindNodeEffects(
    b14,
    leg1.b13a,
    leg1.b13b,
    leg1.b13c,
    leg1.b16,
    input.b17,
    input.b18
  );
  const n6 = psr1V1BindNodeRoot(n1, n2, n3, n4, n5);

  // The 27 physical leaves, in the same frozen positional order the nodes consumed
  // them. Assembled section by section, so the ordering claim is checkable against
  // the declared symbol order rather than asserted.
  const orderedLeaves: readonly bigint[] = [
    input.b01,
    input.b02,
    input.b03,
    input.b04,
    b06,
    in1.b05a,
    in1.b05b,
    in1.b07,
    in2.b05a,
    in2.b05b,
    in2.b07,
    b08,
    out1.b09,
    out1.b12,
    out2.b09,
    out2.b12,
    input.b11,
    input.wLo,
    input.wHi,
    input.b21,
    b14,
    leg1.b13a,
    leg1.b13b,
    leg1.b13c,
    leg1.b16,
    input.b17,
    input.b18,
  ];
  if (orderedLeaves.length !== PSR1_V1_BIND_PHYSICAL_FR_COUNT)
    refuse(
      "NON_CANONICAL_SLOT_SHAPE",
      `BIND: assembled ${orderedLeaves.length} physical leaves, expected ` +
        `${PSR1_V1_BIND_PHYSICAL_FR_COUNT}`
    );

  return {
    n1,
    n2,
    n3,
    n4,
    n5,
    n6,
    bind: n6,
    orderedLeaves,
    descriptor: psr1V1BindDescriptor(),
  };
}

// ── The frozen version identifiers ────────────────────────────────────────────

export const PSR1_V1_B01_CONTRACT_ENCODING_VERSION =
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1;
export const PSR1_V1_B02_RELATION_ENCODING_VERSION =
  ID_PSR1_RELATION_ENCODING_VERSION_V1;
