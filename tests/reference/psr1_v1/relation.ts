// PSR-1 Lite V1 — the REFERENCE composed-relation evaluator (B09). Non-production.
//
// See ./README.md. This is P1 for the composed relation: an independent
// recomputation of `COMPLETE-RELATION-V1` and the semantic author of the B09
// comparison corpus. It is NOT an authority on the frozen record and it is NOT one
// of the artifacts whose correctness it tests.
//
// INDEPENDENCE IS THE POINT, SO THE FORMULATION IS DELIBERATELY NOT THE PRODUCTION
// ONE. Wherever the frozen semantics leave a choice, this file chooses differently
// from the production evaluator:
//
//   * the conjunction is DECLARATIVE — a frozen table names each predicate and
//     carries its own evaluator, and one generic driver runs the table in order.
//     The production module assigns each predicate imperatively in one long body;
//   * refusal is a RESULT VALUE here, never a thrown error and never a null hole:
//     a derivation that cannot be completed is recorded as a refused derivation and
//     every predicate that depends on it reads that refusal;
//   * the leaf environment is a SYMBOL-KEYED MAP resolved against the reference node
//     table, not a positional array threaded through hand-written folds;
//   * the group layer is the reference tree's AFFINE double-and-add over an explicit
//     modular inverse. The production evaluator uses projective coordinates with one
//     inversion at the end. Two formulations of the same group, agreeing, is
//     evidence; one transcribed from the other is not;
//   * the economics are accumulated over an explicit ascending knot list rather than
//     by filtering a fixed-width slot tuple.
//
// WHAT THIS FILE MAY IMPORT.
//   The reference tree's own modules, and — as the ONE permitted dependency outside
//   it — the frozen identity registry, for NUMERAL AUTHORITY ONLY. No production
//   module is imported, no production value is ever an expectation here, and no
//   committed corpus is read.
//
// WHAT THIS FILE IS NOT.
//   No circuit, no witness generator for a proving system, no proving or verifying
//   artifact, no key material, no account type, no instruction handler and no
//   on-chain recomputation live here or may be added here. It decides one question:
//   does this witness satisfy the conjunction?

import { hFold, assertCanonicalFr, BN254_FR_MODULUS } from "./hfold";
import {
  REFERENCE_BIND_NODES,
  REFERENCE_PHYSICAL_LEAF_ORDER,
  REFERENCE_C_PAD,
  REFERENCE_PAD_NULLIFIER,
  REFERENCE_B01_VERSION,
  REFERENCE_B02_VERSION,
  REFERENCE_N_IN,
  REFERENCE_N_OUT,
  REFERENCE_B12_COMPONENT_INDICES,
  referenceB12,
  referenceB17,
  referenceB18,
  referenceAccepted,
} from "./bind";
import { computeLeafCommitment } from "./leaf_commitment";
import { deriveNullifierIdentity } from "./nullifier_identity";
import {
  constructSuccessorSchedule,
  PSR1_V1_V_MAX,
} from "./successor_normalization";
import {
  evaluateCandidateClauseValidity,
  PSR1_V1_D_V1,
} from "./clause_validity";
import {
  REFERENCE_TREE_DEPTH,
  ReferenceCommitmentTree,
  referenceNodeHash,
  referenceEmptyChain,
} from "./tree";
import {
  REFERENCE_BASE_POINT,
  REFERENCE_IDENTITY,
  REFERENCE_SUBGROUP_ORDER,
  REFERENCE_PAYLOAD_SELECTORS,
  REFERENCE_SELECTOR_R,
  REFERENCE_SELECTOR_NK,
  REFERENCE_CORPUS_B01,
  REFERENCE_CORPUS_B02,
  REFERENCE_CORPUS_B03,
  REFERENCE_CORPUS_B04,
  REFERENCE_CORPUS_E,
  REFERENCE_CORPUS_E_ALT,
  REFERENCE_CORPUS_SK1,
  REFERENCE_CORPUS_SK2,
  ReferencePoint,
  ReferenceDeliveryContext,
  referenceIsOnCurve,
  referenceIsIdentity,
  referenceIsInPrimeOrderSubgroup,
  referenceScalarMultiply,
  referenceDecodeE1,
  referenceOwnFromSecret,
  referenceEphemeralPublic,
  referenceDeliveryMask,
} from "./delivery";

const R = BN254_FR_MODULUS;
const M = PSR1_V1_V_MAX;
const L = REFERENCE_SUBGROUP_ORDER;

/** `3M` — the ceiling of either economic side and of any slack. 66 bits. */
export const REFERENCE_RELATION_MAX_ECONOMIC_SIDE = 3n * PSR1_V1_V_MAX;

/** The comparator bit width. `2^253 < r < 2^254`. */
export const REFERENCE_RELATION_COMPARATOR_BITS = 254;

/** `nPublic = 1`, and the one public input is `BIND = N6`. */
export const REFERENCE_RELATION_NPUBLIC = 1;

/** 27 physical statement leaves; 26 logical fields. */
export const REFERENCE_RELATION_PHYSICAL_LEAF_COUNT = 27;
export const REFERENCE_RELATION_LOGICAL_FIELD_COUNT = 26;

// ── The witness language ──────────────────────────────────────────────────────
//
// Declared structurally rather than imported: the reference tree may not depend on
// production types, and a structural declaration lets ONE witness object be handed
// to BOTH evaluators without a cast, which is what makes the parity comparison a
// comparison of behaviour rather than of transcription.

export interface ReferenceRelationContext {
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

export interface ReferenceRelationInputWitness {
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly own: bigint;
  readonly dom: bigint;
  readonly rNote: bigint;
  readonly nk: bigint;
  readonly siblings: readonly bigint[];
  readonly directions: readonly number[];
  readonly normalizationEndpoint?: bigint;
  readonly normalizedOverride?: {
    readonly g0: bigint;
    readonly tau1: bigint;
    readonly delta1: bigint;
    readonly tau2: bigint;
    readonly delta2: bigint;
  };
  readonly nullifierNk?: bigint;
  readonly nullifierCommitment?: bigint;
  readonly ownerSecret?: bigint;
  readonly comparatorBits?: readonly number[];
}

export interface ReferenceRelationOutputWitness {
  readonly slotLabel: number;
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly own: bigint;
  readonly y: bigint;
  readonly dom: bigint;
  readonly rNote: bigint;
  readonly nk: bigint;
  readonly ephemeralPublic: bigint;
  readonly context: ReferenceRelationContext;
  readonly futureEndpoint?: bigint;
  readonly sharedX?: bigint;
  readonly plaintext?: readonly bigint[];
}

export interface ReferenceRelationWitness {
  readonly publicBind: bigint;
  readonly leaves: readonly bigint[];
  readonly nInActive: number;
  readonly nOutPos: number;
  readonly effectLeg: number;
  readonly admitted: bigint;
  readonly settled: bigint;
  readonly interfaceId: bigint;
  readonly legDomain: bigint;
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly b21: bigint;
  readonly b17: bigint;
  readonly b18: bigint;
  readonly sk: bigint;
  readonly e: bigint;
  readonly inputs: readonly ReferenceRelationInputWitness[];
  readonly outputs: readonly ReferenceRelationOutputWitness[];
  readonly span?: bigint;
  readonly breakpoints?: readonly bigint[];
  readonly slacks?: readonly bigint[];
  readonly comparisonEnabled?: boolean;
}

// ── Results, as values ────────────────────────────────────────────────────────

export type ReferenceRelationSchemaRefusal = "WITNESS_SHAPE" | "WITNESS_DOMAIN";

export interface ReferenceRelationEvaluation {
  readonly satisfied: boolean;
  readonly schemaRefusal: ReferenceRelationSchemaRefusal | null;
  readonly predicates: Readonly<Record<string, boolean>>;
  readonly failed: readonly string[];
  readonly nodes: Readonly<Record<string, bigint | null>> | null;
  readonly bind: bigint | null;
  readonly breakpoints: readonly bigint[];
  readonly inputDigests: readonly (Readonly<Record<string, bigint>> | null)[];
  readonly outputDigests: readonly (Readonly<Record<string, bigint>> | null)[];
}

// ── Total field and group helpers ─────────────────────────────────────────────

function mod(v: bigint): bigint {
  const x = v % R;
  return x < 0n ? x + R : x;
}

function canonical(x: unknown): x is bigint {
  return typeof x === "bigint" && x >= 0n && x < R;
}

function u64(x: unknown): x is bigint {
  return typeof x === "bigint" && x >= 0n && x <= M;
}

function scalarInDomain(x: unknown): x is bigint {
  return typeof x === "bigint" && x >= 1n && x <= L - 1n;
}

/** `EMPTY[0]`, taken from the reference empty chain's own recurrence. */
function emptyLeaf(): bigint {
  return referenceEmptyChain()[0];
}

/** The five `VALID_OWN` conjuncts, each with its own independently proved hypothesis. */
export interface ReferenceValidOwn {
  readonly canonical: boolean;
  readonly onCurve: boolean;
  readonly subgroup: boolean;
  readonly nonIdentity: boolean;
  readonly uniqueLift: boolean;
  readonly holds: boolean;
}

/**
 * `VALID_OWN(P_o)`, formulated over the reference tree's affine group arithmetic.
 *
 * Conjunct 3 multiplies by the LITERAL subgroup order on a point whose curve
 * membership conjunct 2 has already established; it is never delegated to a gadget
 * whose own correctness precondition is the thing being decided. Conjunct 5 selects
 * the unique lift by re-testing the complementary point `(x, -y)` rather than by
 * reading a sign convention: `(x, -y) = -P + T` with `T = (0, -1)` of order two, and
 * `T` lies outside the odd-order subgroup, so at most one of the two lifts can pass.
 */
export function referenceRelationValidOwn(
  own: bigint,
  y: bigint
): ReferenceValidOwn {
  const isCanonical = canonical(own) && canonical(y);
  const point: ReferencePoint = { x: own, y };
  const onCurve = isCanonical && referenceIsOnCurve(point);
  const subgroup =
    onCurve && referenceIsIdentity(referenceScalarMultiply(point, L));
  const nonIdentity = isCanonical && own !== 0n && !referenceIsIdentity(point);
  const mirror: ReferencePoint = { x: own, y: mod(-y) };
  const mirrorAlsoValid =
    onCurve &&
    mirror.y !== y &&
    referenceIsOnCurve(mirror) &&
    referenceIsInPrimeOrderSubgroup(mirror) &&
    !referenceIsIdentity(mirror);
  const uniqueLift = onCurve && subgroup && nonIdentity && !mirrorAlsoValid;
  return {
    canonical: isCanonical,
    onCurve,
    subgroup,
    nonIdentity,
    uniqueLift,
    holds: isCanonical && onCurve && subgroup && nonIdentity && uniqueLift,
  };
}

// ── Schedules, accumulated over an explicit ascending knot list ───────────────

interface RefKnot {
  readonly tau: bigint;
  readonly delta: bigint;
}

interface RefSchedule {
  readonly base: bigint;
  /** Only the POSITIVE knots, ascending by `tau`. Padding never appears here. */
  readonly knots: readonly RefKnot[];
}

function scheduleFromSlots(
  base: bigint,
  slots: readonly RefKnot[]
): RefSchedule {
  const positive = slots
    .filter((k) => k.delta > 0n)
    .slice()
    .sort((x, y) => (x.tau < y.tau ? -1 : x.tau > y.tau ? 1 : 0));
  return { base, knots: positive };
}

function valueAt(schedule: RefSchedule, u: bigint): bigint {
  return schedule.knots.reduce(
    (total, knot) => (knot.tau <= u ? total + knot.delta : total),
    schedule.base
  );
}

function terminal(schedule: RefSchedule): bigint {
  return schedule.knots.reduce(
    (total, knot) => total + knot.delta,
    schedule.base
  );
}

// ── The derivation context ────────────────────────────────────────────────────

interface RefInputDerivation {
  readonly active: boolean;
  readonly gs: bigint | null;
  readonly commitment: bigint | null;
  readonly nullifier: bigint | null;
  readonly root: bigint | null;
  readonly normalized: RefSchedule | null;
  readonly normalizedSlots: readonly RefKnot[] | null;
  readonly normalizedBase: bigint | null;
  readonly clausesPass: boolean;
  readonly pathWellFormed: boolean;
  readonly sameObjectNullifier: boolean;
  readonly comparedInteger: bigint | null;
  readonly decompositionHolds: boolean;
}

interface RefOutputDerivation {
  readonly positive: boolean;
  readonly validOwn: ReferenceValidOwn | null;
  readonly sharedXDerived: bigint | null;
  readonly sharedXUsed: bigint | null;
  readonly sharedNonIdentity: boolean;
  readonly masks: readonly (bigint | null)[];
  readonly maskR: bigint | null;
  readonly maskNk: bigint | null;
  readonly ciphertext: readonly (bigint | null)[];
  readonly payloadCommitment: bigint | null;
  readonly gs: bigint | null;
  readonly commitment: bigint | null;
  readonly schedule: RefSchedule | null;
  readonly clauses: Record<string, boolean> | null;
  readonly plaintextIsCanon: boolean;
  readonly rangesOk: boolean;
}

interface RefContext {
  readonly w: ReferenceRelationWitness;
  readonly leafEnv: ReadonlyMap<string, bigint>;
  readonly a: readonly boolean[];
  readonly p: readonly boolean[];
  readonly d: boolean;
  readonly emptyLeafDigest: bigint;
  readonly commonOwner: bigint | null;
  readonly ephemeralPublic: bigint | null;
  readonly inputs: readonly RefInputDerivation[];
  readonly outputs: readonly RefOutputDerivation[];
  readonly breakpoints: readonly bigint[];
  readonly nodes: Readonly<Record<string, bigint | null>>;
  readonly economicsComputable: boolean;
  readonly activeInputSchedules: readonly RefSchedule[];
  readonly positiveOutputSchedules: readonly RefSchedule[];
}

function leaf(ctx: RefContext, symbol: string): bigint {
  const v = ctx.leafEnv.get(symbol);
  return v === undefined ? -1n : v;
}

// ── The declarative predicate table ───────────────────────────────────────────
//
// One row per numbered predicate, in frozen order, each carrying its own evaluator.
// The driver runs every row on every witness: no short-circuit, no precedence, no
// early return. A row that cannot be decided because a derivation refused answers
// `false`, which is the honest verdict — an undecidable obligation is not a met one.

interface RefPredicateSpec {
  readonly id: string;
  readonly group: string;
  readonly evaluate: (ctx: RefContext) => boolean;
}

const PREDICATES: readonly RefPredicateSpec[] = Object.freeze([
  {
    id: "P-01",
    group: "A",
    evaluate: (c) => leaf(c, "B01") === REFERENCE_B01_VERSION,
  },
  {
    id: "P-02",
    group: "A",
    evaluate: (c) => leaf(c, "B02") === REFERENCE_B02_VERSION,
  },
  {
    id: "P-03",
    group: "A",
    evaluate: (c) =>
      REFERENCE_PHYSICAL_LEAF_ORDER.every((s) => canonical(c.leafEnv.get(s))),
  },
  { id: "P-04", group: "A", evaluate: (c) => c.nodes.N1 !== null },
  { id: "P-05", group: "A", evaluate: (c) => c.nodes.N2 !== null },
  { id: "P-06", group: "A", evaluate: (c) => c.nodes.N3 !== null },
  { id: "P-07", group: "A", evaluate: (c) => c.nodes.N4 !== null },
  { id: "P-08", group: "A", evaluate: (c) => c.nodes.N5 !== null },
  { id: "P-09", group: "A", evaluate: (c) => c.nodes.N6 !== null },
  {
    id: "P-10",
    group: "A",
    evaluate: (c) => c.nodes.N6 !== null && c.nodes.N6 === c.w.publicBind,
  },
  {
    id: "P-11",
    group: "B",
    evaluate: (c) =>
      c.w.nInActive >= 0 &&
      c.w.nInActive <= REFERENCE_N_IN &&
      c.w.nOutPos >= 0 &&
      c.w.nOutPos <= REFERENCE_N_OUT &&
      c.w.effectLeg >= 0 &&
      c.w.effectLeg <= 1,
  },
  {
    id: "P-12",
    group: "B",
    evaluate: (c) =>
      c.a.every((v, i) => v === i < c.w.nInActive) &&
      c.a.filter(Boolean).length === c.w.nInActive &&
      leaf(c, "B06") === BigInt(c.w.nInActive),
  },
  {
    id: "P-13",
    group: "B",
    evaluate: (c) =>
      c.p.every((v, o) => v === o < c.w.nOutPos) &&
      c.p.filter(Boolean).length === c.w.nOutPos &&
      leaf(c, "B08") === BigInt(c.w.nOutPos),
  },
  {
    id: "P-14",
    group: "B",
    evaluate: (c) =>
      typeof c.w.admitted === "bigint" &&
      typeof c.w.settled === "bigint" &&
      c.w.effectLeg === (c.w.admitted > 0n || c.w.settled > 0n ? 1 : 0) &&
      leaf(c, "B14") === BigInt(c.w.effectLeg),
  },
  {
    id: "P-15",
    group: "B",
    evaluate: (c) =>
      c.w.legDomain === (c.d ? 1n : 0n) && leaf(c, "B13a#1") === c.w.legDomain,
  },
  {
    id: "P-16",
    group: "B",
    evaluate: (c) => {
      const inputsClean = c.w.inputs.every((s, i) =>
        c.a[i]
          ? true
          : [
              s.g0,
              s.tau1,
              s.delta1,
              s.tau2,
              s.delta2,
              s.own,
              s.dom,
              s.rNote,
              s.nk,
            ].every((v) => v === 0n) &&
            s.siblings.every((v) => v === 0n) &&
            s.directions.every((v) => v === 0)
      );
      const outputsClean = c.w.outputs.every((s, o) =>
        c.p[o]
          ? true
          : [
              s.g0,
              s.tau1,
              s.delta1,
              s.tau2,
              s.delta2,
              s.own,
              s.y,
              s.dom,
              s.rNote,
              s.nk,
            ].every((v) => v === 0n)
      );
      const secretCell = c.w.nInActive === 0 ? c.w.sk === 0n : c.w.sk !== 0n;
      return inputsClean && outputsClean && secretCell;
    },
  },
  {
    id: "P-17",
    group: "C",
    evaluate: (c) =>
      [0, 1].every((i) => c.a[i] || leaf(c, `B05a#${i + 1}`) === 0n),
  },
  {
    id: "P-18",
    group: "C",
    evaluate: (c) =>
      [0, 1].every((i) => c.a[i] || leaf(c, `B05b#${i + 1}`) === 0n),
  },
  { id: "P-19", group: "C", evaluate: (c) => c.d || leaf(c, "B13b#1") === 0n },
  { id: "P-20", group: "C", evaluate: (c) => c.d || leaf(c, "B13c#1") === 0n },
  { id: "P-21", group: "C", evaluate: (c) => c.d || leaf(c, "B16#1") === 0n },
  {
    id: "P-22",
    group: "D",
    evaluate: (c) =>
      [0, 1].every((i) =>
        c.a[i]
          ? leaf(c, `B07#${i + 1}`) !== REFERENCE_PAD_NULLIFIER
          : leaf(c, `B07#${i + 1}`) === REFERENCE_PAD_NULLIFIER
      ),
  },
  {
    id: "P-23",
    group: "D",
    evaluate: (c) =>
      [0, 1].every((o) =>
        c.p[o]
          ? leaf(c, `B09#${o + 1}`) !== REFERENCE_C_PAD &&
            leaf(c, `B09#${o + 1}`) !== c.emptyLeafDigest
          : leaf(c, `B09#${o + 1}`) === REFERENCE_C_PAD
      ),
  },
  {
    id: "P-24",
    group: "D",
    evaluate: (c) =>
      [0, 1].every((o) => c.p[o] || leaf(c, `B12#${o + 1}`) === 0n),
  },
  {
    id: "P-25",
    group: "D",
    evaluate: (c) =>
      [0, 1].every((i) => {
        if (!c.a[i]) return true;
        const v = leaf(c, `B05a#${i + 1}`);
        return v >= 1n && v <= M;
      }),
  },
  {
    id: "P-26",
    group: "D",
    evaluate: (c) =>
      c.d
        ? c.w.interfaceId >= 1n &&
          c.w.interfaceId <= R - 1n &&
          leaf(c, "B16#1") === c.w.interfaceId
        : c.w.interfaceId === 0n,
  },
  {
    id: "P-27",
    group: "D",
    evaluate: (c) =>
      c.w.b21 >= 1n && c.w.b21 <= M && leaf(c, "B21") === c.w.b21,
  },
  {
    id: "P-28",
    group: "D",
    evaluate: (c) =>
      c.w.inputs.every(
        (s, i) =>
          !c.a[i] || (s.dom !== 0n && PSR1_V1_D_V1.some((m) => m === s.dom))
      ) &&
      c.w.outputs.every(
        (s, o) =>
          !c.p[o] || (s.dom !== 0n && PSR1_V1_D_V1.some((m) => m === s.dom))
      ),
  },
  {
    id: "P-29",
    group: "E",
    evaluate: (c) =>
      u64(c.w.wLo) &&
      u64(c.w.wHi) &&
      leaf(c, "B20w_lo") === c.w.wLo &&
      leaf(c, "B20w_hi") === c.w.wHi,
  },
  {
    id: "P-30",
    group: "E",
    evaluate: (c) => u64(c.w.wLo) && u64(c.w.wHi) && c.w.wLo <= c.w.wHi,
  },
  {
    id: "P-31",
    group: "E",
    evaluate: (c) =>
      c.w.inputs.every(
        (s) =>
          s.normalizationEndpoint === undefined ||
          s.normalizationEndpoint === c.w.wLo
      ),
  },
  {
    id: "P-32",
    group: "E",
    evaluate: (c) =>
      c.w.outputs.every(
        (s) => s.futureEndpoint === undefined || s.futureEndpoint === c.w.wHi
      ),
  },
  {
    id: "P-33",
    group: "E",
    evaluate: (c) =>
      c.w.span === undefined ||
      (u64(c.w.span) && c.w.span + c.w.wLo === c.w.wHi),
  },
  {
    id: "P-34",
    group: "F",
    evaluate: (c) =>
      c.w.inputs.every((s, i) => {
        if (!c.a[i]) return true;
        return (
          u64(s.g0) &&
          u64(s.tau1) &&
          u64(s.delta1) &&
          u64(s.tau2) &&
          u64(s.delta2) &&
          canonical(s.own) &&
          canonical(s.dom) &&
          canonical(s.rNote) &&
          canonical(s.nk) &&
          u64(s.dom)
        );
      }),
  },
  {
    id: "P-35",
    group: "F",
    evaluate: (c) => c.inputs.every((x) => !x.active || x.gs !== null),
  },
  {
    id: "P-36",
    group: "F",
    evaluate: (c) => c.inputs.every((x) => !x.active || x.commitment !== null),
  },
  {
    id: "P-37",
    group: "F",
    evaluate: (c) =>
      c.inputs.every(
        (x) =>
          !x.active ||
          (x.commitment !== null && x.commitment !== c.emptyLeafDigest)
      ),
  },
  {
    id: "P-38",
    group: "F",
    evaluate: (c) =>
      c.inputs.every(
        (x, i) =>
          !x.active ||
          (x.pathWellFormed &&
            x.root !== null &&
            x.root === leaf(c, `B05b#${i + 1}`))
      ),
  },
  {
    id: "P-39",
    group: "F",
    evaluate: (c) =>
      c.inputs.every(
        (x, i) =>
          !x.active ||
          (x.sameObjectNullifier &&
            x.nullifier !== null &&
            x.nullifier === leaf(c, `B07#${i + 1}`))
      ),
  },
  {
    id: "P-40",
    group: "F",
    evaluate: (c) => {
      if (c.w.nInActive === 0) return true;
      if (!scalarInDomain(c.w.sk) || c.commonOwner === null) return false;
      return c.w.inputs.every(
        (s, i) =>
          !c.a[i] ||
          (s.own === c.commonOwner &&
            (s.ownerSecret === undefined || s.ownerSecret === c.w.sk))
      );
    },
  },
  {
    id: "P-41",
    group: "F",
    evaluate: (c) =>
      c.inputs.every((x, i) => {
        if (!x.active) return true;
        if (x.normalized === null || x.normalizedSlots === null) return false;
        const ov = c.w.inputs[i].normalizedOverride;
        if (ov === undefined) return true;
        return (
          ov.g0 === x.normalizedBase &&
          ov.tau1 === x.normalizedSlots[0].tau &&
          ov.delta1 === x.normalizedSlots[0].delta &&
          ov.tau2 === x.normalizedSlots[1].tau &&
          ov.delta2 === x.normalizedSlots[1].delta
        );
      }),
  },
  {
    id: "P-42",
    group: "F",
    evaluate: (c) => c.inputs.every((x) => !x.active || x.normalized !== null),
  },
  {
    id: "P-43",
    group: "F",
    evaluate: (c) =>
      c.inputs.every(
        (x) =>
          !x.active ||
          (x.clausesPass &&
            x.normalized !== null &&
            terminal(x.normalized) > 0n)
      ),
  },
  {
    id: "P-44",
    group: "G",
    evaluate: (c) => c.inputs.every((x) => !x.active || x.decompositionHolds),
  },
  {
    id: "P-45",
    group: "G",
    evaluate: (c) => {
      const enabled =
        c.w.comparisonEnabled === undefined
          ? c.w.nInActive === 2
          : c.w.comparisonEnabled;
      if (enabled !== (c.w.nInActive === 2)) return false;
      if (!enabled) return true;
      const left = c.inputs[0].comparedInteger;
      const right = c.inputs[1].comparedInteger;
      return left !== null && right !== null && left < right;
    },
  },
  {
    id: "P-46",
    group: "H",
    evaluate: (c) =>
      c.outputs.every(
        (x) =>
          !x.positive ||
          (x.rangesOk &&
            x.clauses !== null &&
            x.clauses.C1 &&
            x.clauses.C2 &&
            x.clauses.C3 &&
            x.clauses.C4 &&
            x.clauses.C5)
      ),
  },
  {
    id: "P-47",
    group: "H",
    evaluate: (c) =>
      c.outputs.every((x) => {
        if (!x.positive) return true;
        if (x.schedule === null) return false;
        const v = terminal(x.schedule);
        return v >= 1n && v <= M;
      }),
  },
  {
    id: "P-48",
    group: "H",
    evaluate: (c) => c.w.outputs.every((s, o) => !c.p[o] || s.dom === 1n),
  },
  {
    id: "P-49",
    group: "H",
    evaluate: (c) =>
      c.outputs.every(
        (x) => !x.positive || (x.validOwn !== null && x.validOwn.holds)
      ),
  },
  {
    id: "P-50",
    group: "H",
    evaluate: (c) =>
      scalarInDomain(c.w.e) &&
      c.ephemeralPublic !== null &&
      c.ephemeralPublic !== 0n &&
      leaf(c, "B11") === c.ephemeralPublic,
  },
  {
    id: "P-51",
    group: "H",
    evaluate: (c) =>
      c.outputs.every(
        (x) =>
          !x.positive ||
          (x.sharedXDerived !== null &&
            x.sharedXUsed === x.sharedXDerived &&
            x.sharedNonIdentity)
      ),
  },
  {
    id: "P-52",
    group: "H",
    evaluate: (c) =>
      c.outputs.every((x, o) => {
        if (!x.positive) return true;
        const s = c.w.outputs[o];
        return (
          x.masks.every((m) => m !== null) &&
          x.maskR !== null &&
          x.maskNk !== null &&
          s.slotLabel === o + 1 &&
          s.ephemeralPublic === leaf(c, "B11") &&
          s.context.b01 === leaf(c, "B01") &&
          s.context.b02 === leaf(c, "B02") &&
          s.context.b03 === leaf(c, "B03") &&
          s.context.b04 === leaf(c, "B04")
        );
      }),
  },
  {
    id: "P-53",
    group: "H",
    evaluate: (c) =>
      c.outputs.every((x, o) => {
        if (!x.positive) return true;
        const s = c.w.outputs[o];
        return (
          x.maskR !== null &&
          x.maskNk !== null &&
          s.rNote === x.maskR &&
          s.nk === x.maskNk
        );
      }),
  },
  {
    id: "P-54",
    group: "H",
    evaluate: (c) =>
      c.outputs.every(
        (x) =>
          !x.positive ||
          (x.plaintextIsCanon && x.ciphertext.every((v) => v !== null))
      ),
  },
  {
    id: "P-55",
    group: "H",
    evaluate: (c) =>
      c.outputs.every(
        (x, o) =>
          !x.positive ||
          (x.payloadCommitment !== null &&
            x.payloadCommitment === leaf(c, `B12#${o + 1}`))
      ),
  },
  {
    id: "P-56",
    group: "H",
    evaluate: (c) =>
      c.outputs.every(
        (x, o) =>
          !x.positive ||
          (x.commitment !== null && x.commitment === leaf(c, `B09#${o + 1}`))
      ),
  },
  {
    id: "P-57",
    group: "H",
    evaluate: (c) =>
      c.outputs.every((x) => {
        if (!x.positive) return true;
        if (x.schedule === null || x.clauses === null) return false;
        const times = x.schedule.knots.map((k) => k.tau);
        const distinct =
          new Set(times.map((t) => t.toString())).size === times.length;
        return x.clauses.C3 && distinct && times.every((t) => t > c.w.wHi);
      }),
  },
  {
    id: "P-58",
    group: "I",
    evaluate: (c) =>
      u64(c.w.admitted) &&
      u64(c.w.settled) &&
      leaf(c, "B13b#1") === c.w.admitted &&
      leaf(c, "B13c#1") === c.w.settled,
  },
  {
    id: "P-59",
    group: "I",
    evaluate: (c) => {
      if (!c.economicsComputable) return false;
      if (c.w.breakpoints !== undefined) {
        const covered = c.breakpoints.every((q) =>
          c.w.breakpoints!.some((s) => s === q)
        );
        if (!covered) return false;
      }
      return c.breakpoints.every((q, idx) => {
        const lhs = c.positiveOutputSchedules.reduce(
          (t, s) => t + valueAt(s, q),
          c.w.settled
        );
        const rhs = c.activeInputSchedules.reduce(
          (t, s) => t + valueAt(s, q),
          c.w.admitted
        );
        const supplied = c.w.slacks === undefined ? undefined : c.w.slacks[idx];
        const z =
          supplied === undefined ? (rhs >= lhs ? rhs - lhs : null) : supplied;
        if (z === null || z === undefined) return false;
        return (
          z >= 0n &&
          z <= REFERENCE_RELATION_MAX_ECONOMIC_SIDE &&
          lhs + z === rhs
        );
      });
    },
  },
  {
    id: "P-60",
    group: "I",
    evaluate: (c) => {
      if (!c.economicsComputable) return false;
      const lhs = c.positiveOutputSchedules.reduce(
        (t, s) => t + terminal(s),
        c.w.settled
      );
      const rhs = c.activeInputSchedules.reduce(
        (t, s) => t + terminal(s),
        c.w.admitted
      );
      return (
        lhs <= REFERENCE_RELATION_MAX_ECONOMIC_SIDE &&
        rhs <= REFERENCE_RELATION_MAX_ECONOMIC_SIDE &&
        lhs === rhs
      );
    },
  },
  {
    id: "P-61",
    group: "I",
    evaluate: (c) => {
      if (!c.economicsComputable) return false;
      if (c.w.settled === 0n) return true;
      return c.activeInputSchedules.every(
        (s) => terminal(s) - valueAt(s, c.w.wLo) === 0n
      );
    },
  },
  {
    id: "P-62",
    group: "I",
    evaluate: (c) => {
      if (!c.economicsComputable) return false;
      return c.breakpoints.every((q, idx) => {
        const lhs = c.positiveOutputSchedules.reduce(
          (t, s) => t + valueAt(s, q),
          c.w.settled
        );
        const rhs = c.activeInputSchedules.reduce(
          (t, s) => t + valueAt(s, q),
          c.w.admitted
        );
        const supplied = c.w.slacks === undefined ? undefined : c.w.slacks[idx];
        const z =
          supplied === undefined ? (rhs >= lhs ? rhs - lhs : 0n) : supplied;
        return (
          lhs >= 0n &&
          lhs <= REFERENCE_RELATION_MAX_ECONOMIC_SIDE &&
          rhs >= 0n &&
          rhs <= REFERENCE_RELATION_MAX_ECONOMIC_SIDE &&
          z >= 0n &&
          z <= REFERENCE_RELATION_MAX_ECONOMIC_SIDE
        );
      });
    },
  },
  {
    id: "P-63",
    group: "J",
    evaluate: (c) =>
      canonical(c.w.b17) &&
      canonical(c.w.b18) &&
      leaf(c, "B17") === c.w.b17 &&
      leaf(c, "B18") === c.w.b18,
  },
]);

/** The 63 predicate identifiers, in frozen order. */
export const REFERENCE_RELATION_PREDICATE_IDS: readonly string[] =
  Object.freeze(PREDICATES.map((row) => row.id));

// ── Derivation ────────────────────────────────────────────────────────────────

/**
 * `REFERENCE_WITNESS_CELL_TABLE` — the declared cell census, as DATA.
 *
 * AN UNDECLARED CELL IS UNREPRESENTABLE, and a declared cell is admitted by its
 * RUNTIME TYPE before any predicate reads it. The subject of this evaluator is data
 * that has already left the type system, so testing an optional cell with
 * `!== undefined` and then dereferencing it is not enough: `null` passes that test
 * and throws on the next line. One generic driver walks the table below; it knows no
 * cell's meaning, so it cannot quietly skip one.
 *
 * Two refusal classes: a wrong CONTAINER — the wrong kind of collection, the wrong
 * width, or an undeclared cell — is `WITNESS_SHAPE`; a wrong PRIMITIVE, in a cell or
 * in an element, is `WITNESS_DOMAIN`.
 *
 * THE OPTIONAL CELLS ARE ADVERSARIAL TEST INSTRUMENTATION FOR THIS EVALUATOR. They
 * are not witness signals of the normative circuit, which takes the non-auxiliary
 * formulation and has no cell for any of them. Each is defined by an equality the
 * relation already enforces, so admitting one adds no freedom to the language.
 */
type ReferenceCellKind =
  | "field"
  | "wholeNumber"
  | "boolean"
  | "fieldArray"
  | "numberArray"
  | "record"
  | "recordArray";

interface ReferenceCellSpec {
  readonly name: string;
  readonly kind: ReferenceCellKind;
  readonly optional: boolean;
  /** A fixed width, where the schema fixes one. `undefined` leaves it to the witness. */
  readonly width?: number;
  /** The nested census, for a record or a record array. */
  readonly cells?: readonly ReferenceCellSpec[];
}

const referenceFieldCell = (name: string): ReferenceCellSpec => ({
  name,
  kind: "field",
  optional: false,
});

const referenceOptionalFieldCell = (name: string): ReferenceCellSpec => ({
  name,
  kind: "field",
  optional: true,
});

const REFERENCE_NORMALIZED_OVERRIDE_CELLS: readonly ReferenceCellSpec[] =
  Object.freeze(
    ["g0", "tau1", "delta1", "tau2", "delta2"].map(referenceFieldCell)
  );

const REFERENCE_CONTEXT_CELLS: readonly ReferenceCellSpec[] = Object.freeze(
  ["b01", "b02", "b03", "b04"].map(referenceFieldCell)
);

const REFERENCE_INPUT_SLOT_CELL_TABLE: readonly ReferenceCellSpec[] =
  Object.freeze([
    ...[
      "g0",
      "tau1",
      "delta1",
      "tau2",
      "delta2",
      "own",
      "dom",
      "rNote",
      "nk",
    ].map(referenceFieldCell),
    {
      name: "siblings",
      kind: "fieldArray",
      optional: false,
      width: REFERENCE_TREE_DEPTH,
    },
    // Directions are admitted as NUMBERS; whether they are BITS is P-38's obligation.
    {
      name: "directions",
      kind: "numberArray",
      optional: false,
      width: REFERENCE_TREE_DEPTH,
    },
    referenceOptionalFieldCell("normalizationEndpoint"),
    {
      name: "normalizedOverride",
      kind: "record",
      optional: true,
      cells: REFERENCE_NORMALIZED_OVERRIDE_CELLS,
    },
    referenceOptionalFieldCell("nullifierNk"),
    referenceOptionalFieldCell("nullifierCommitment"),
    referenceOptionalFieldCell("ownerSecret"),
    // Numbers here; whether they recompose canonically is P-44's obligation.
    {
      name: "comparatorBits",
      kind: "numberArray",
      optional: true,
      width: REFERENCE_RELATION_COMPARATOR_BITS,
    },
  ]);

const REFERENCE_OUTPUT_SLOT_CELL_TABLE: readonly ReferenceCellSpec[] =
  Object.freeze([
    // A whole number here; whether it is THIS slot's BIND position is P-52's.
    { name: "slotLabel", kind: "wholeNumber", optional: false },
    ...[
      "g0",
      "tau1",
      "delta1",
      "tau2",
      "delta2",
      "own",
      "y",
      "dom",
      "rNote",
      "nk",
      "ephemeralPublic",
    ].map(referenceFieldCell),
    {
      name: "context",
      kind: "record",
      optional: false,
      cells: REFERENCE_CONTEXT_CELLS,
    },
    referenceOptionalFieldCell("futureEndpoint"),
    referenceOptionalFieldCell("sharedX"),
    {
      name: "plaintext",
      kind: "fieldArray",
      optional: true,
      width: REFERENCE_PAYLOAD_SELECTORS.length,
    },
  ]);

// The table is walked IN ORDER, so its order is also the refusal order. It follows
// the same sequence the production evaluator uses — collections, counts, required
// field elements, then the optional auxiliaries — so that a single malformed cell
// yields the same refusal class in both producers.
const REFERENCE_WITNESS_CELL_TABLE: readonly ReferenceCellSpec[] =
  Object.freeze([
    {
      name: "leaves",
      kind: "fieldArray",
      optional: false,
      width: REFERENCE_RELATION_PHYSICAL_LEAF_COUNT,
    },
    { name: "nInActive", kind: "wholeNumber", optional: false },
    { name: "nOutPos", kind: "wholeNumber", optional: false },
    { name: "effectLeg", kind: "wholeNumber", optional: false },
    ...[
      "publicBind",
      "admitted",
      "settled",
      "interfaceId",
      "legDomain",
      "wLo",
      "wHi",
      "b21",
      "b17",
      "b18",
      "sk",
      "e",
    ].map(referenceFieldCell),
    {
      name: "inputs",
      kind: "recordArray",
      optional: false,
      width: REFERENCE_N_IN,
      cells: REFERENCE_INPUT_SLOT_CELL_TABLE,
    },
    {
      name: "outputs",
      kind: "recordArray",
      optional: false,
      width: REFERENCE_N_OUT,
      cells: REFERENCE_OUTPUT_SLOT_CELL_TABLE,
    },
    referenceOptionalFieldCell("span"),
    // No schema width: a set that omits a required knot, or a slack list shorter than
    // the evaluated set, is a SEMANTIC refusal decided by P-59, never a shape refusal.
    { name: "breakpoints", kind: "fieldArray", optional: true },
    { name: "slacks", kind: "fieldArray", optional: true },
    { name: "comparisonEnabled", kind: "boolean", optional: true },
  ]);

function referenceIsRecord(value: unknown): boolean {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Is every declared position of this array one the array ACTUALLY STORES?
 *
 * `delete directions[3]` leaves `.length` at 18 while index 3 stops being an own
 * property. `Array.prototype.every`, `map`, `forEach` and `filter` all SKIP such a
 * hole, so a table that admits array cells through them reports a complete array
 * while a normative cell is missing, and the predicate that reads it afterwards sees
 * `undefined` and scores it as a zero, a canonical default or an absent optional.
 *
 * This census is formulated the opposite way round from the production one: rather
 * than probing each position in turn, it asks the array to ENUMERATE what it stores
 * and then requires that enumeration to cover `0 .. length - 1`. Two different
 * mechanisms, one meaning — a sparse array is never a witness array.
 */
function referenceDenseIndices(value: readonly unknown[]): boolean {
  const stored = new Set<string>();
  for (const key of Reflect.ownKeys(value))
    if (typeof key === "string") stored.add(key);
  for (let position = value.length - 1; position >= 0; position -= 1)
    if (!stored.has(String(position))) return false;
  return true;
}

/** Admit one cell against its spec. Total: it returns a refusal, never throws. */
function admitCell(
  value: unknown,
  spec: ReferenceCellSpec
): ReferenceRelationSchemaRefusal | null {
  if (value === undefined) return spec.optional ? null : "WITNESS_DOMAIN";
  if (spec.kind === "field")
    return typeof value === "bigint" ? null : "WITNESS_DOMAIN";
  if (spec.kind === "wholeNumber")
    return typeof value === "number" && Number.isInteger(value)
      ? null
      : "WITNESS_DOMAIN";
  if (spec.kind === "boolean")
    return typeof value === "boolean" ? null : "WITNESS_DOMAIN";
  if (spec.kind === "record") return admitCells(value, spec.cells ?? []);
  if (!Array.isArray(value)) return "WITNESS_SHAPE";
  if (spec.width !== undefined && value.length !== spec.width)
    return "WITNESS_SHAPE";
  // A hole is an absent cell. It is refused at the class a dense `undefined` in the
  // same position already takes, and it is refused HERE, so that nothing sparse ever
  // reaches a predicate as though the array were complete.
  if (!referenceDenseIndices(value)) return "WITNESS_DOMAIN";
  if (spec.kind === "fieldArray") {
    for (let at = 0; at < value.length; at += 1)
      if (typeof value[at] !== "bigint") return "WITNESS_DOMAIN";
    return null;
  }
  if (spec.kind === "numberArray") {
    for (let at = 0; at < value.length; at += 1)
      if (typeof value[at] !== "number") return "WITNESS_DOMAIN";
    return null;
  }
  for (let at = 0; at < value.length; at += 1) {
    const refusal = admitCells(value[at], spec.cells ?? []);
    if (refusal !== null) return refusal;
  }
  return null;
}

/** Admit one record: its census first, then every declared cell, in table order. */
function admitCells(
  subject: unknown,
  table: readonly ReferenceCellSpec[]
): ReferenceRelationSchemaRefusal | null {
  if (!referenceIsRecord(subject)) return "WITNESS_DOMAIN";
  const declared = table.map((spec) => spec.name);
  for (const key of Object.keys(subject as object))
    if (!declared.includes(key)) return "WITNESS_SHAPE";
  const cells = subject as Record<string, unknown>;
  for (const spec of table) {
    const refusal = admitCell(cells[spec.name], spec);
    if (refusal !== null) return refusal;
  }
  return null;
}

function admitShape(
  w: ReferenceRelationWitness
): ReferenceRelationSchemaRefusal | null {
  return admitCells(w, REFERENCE_WITNESS_CELL_TABLE);
}

function tryFold(tag: bigint, children: readonly bigint[]): bigint | null {
  try {
    return hFold(tag, children);
  } catch {
    return null;
  }
}

/** The canonical 254-bit decomposition, with the integer-below-`r` half included. */
function referenceCanonicalBits(value: bigint): readonly number[] | null {
  if (!canonical(value)) return null;
  const bits: number[] = [];
  for (let i = 0; i < REFERENCE_RELATION_COMPARATOR_BITS; i += 1)
    bits.push(Number((value >> BigInt(i)) & 1n));
  return bits;
}

function bitsToInteger(bits: readonly number[]): bigint {
  return bits.reduce(
    (total, bit, index) => (bit === 1 ? total + (1n << BigInt(index)) : total),
    0n
  );
}

function deriveInput(
  w: ReferenceRelationWitness,
  index: number,
  active: boolean,
  emptyDigest: bigint
): RefInputDerivation {
  const s = w.inputs[index];
  if (!active)
    return {
      active: false,
      gs: null,
      commitment: null,
      nullifier: null,
      root: null,
      normalized: null,
      normalizedSlots: null,
      normalizedBase: null,
      clausesPass: true,
      pathWellFormed: true,
      sameObjectNullifier: true,
      comparedInteger: null,
      decompositionHolds: true,
    };

  let gs: bigint | null = null;
  let commitment: bigint | null = null;
  try {
    const fold = computeLeafCommitment({
      g0: s.g0,
      slots: [
        { tau: s.tau1, delta: s.delta1 },
        { tau: s.tau2, delta: s.delta2 },
      ],
      own: s.own,
      dom: s.dom,
      r: s.rNote,
      nk: s.nk,
    });
    gs = fold.gscriptCommitment;
    commitment = fold.leafCommitment;
  } catch {
    gs = null;
    commitment = null;
  }

  const pathWellFormed =
    s.directions.every((b) => b === 0 || b === 1) &&
    s.siblings.every(canonical);
  let root: bigint | null = pathWellFormed ? commitment : null;
  if (root !== null) {
    for (let h = 0; h < REFERENCE_TREE_DEPTH; h += 1) {
      if (root === null) break;
      try {
        root =
          s.directions[h] === 1
            ? referenceNodeHash(s.siblings[h], root)
            : referenceNodeHash(root, s.siblings[h]);
      } catch {
        root = null;
      }
    }
  }

  const nfNk = s.nullifierNk === undefined ? s.nk : s.nullifierNk;
  const nfC =
    s.nullifierCommitment === undefined ? commitment : s.nullifierCommitment;
  let nullifier: bigint | null = null;
  if (nfC !== null) {
    try {
      nullifier = deriveNullifierIdentity({ nk: nfNk, leafCommitment: nfC });
    } catch {
      nullifier = null;
    }
  }
  const sameObjectNullifier =
    nfNk === s.nk && commitment !== null && nfC === commitment;

  let normalized: RefSchedule | null = null;
  let normalizedSlots: readonly RefKnot[] | null = null;
  let normalizedBase: bigint | null = null;
  if (u64(w.wLo)) {
    const result = constructSuccessorSchedule(
      s.g0,
      [
        { tau: s.tau1, delta: s.delta1 },
        { tau: s.tau2, delta: s.delta2 },
      ],
      w.wLo
    );
    if (result.outcome === "SUCCESS_CANONICAL_K2") {
      normalizedBase = result.g0Prime;
      normalizedSlots = [
        { tau: result.slots[0].tau, delta: result.slots[0].delta },
        { tau: result.slots[1].tau, delta: result.slots[1].delta },
      ];
      normalized = scheduleFromSlots(result.g0Prime, normalizedSlots);
    }
  }

  let clausesPass = false;
  if (
    normalized !== null &&
    normalizedSlots !== null &&
    normalizedBase !== null
  ) {
    const verdicts = evaluateCandidateClauseValidity({
      g0: normalizedBase,
      slots: [normalizedSlots[0], normalizedSlots[1]],
      t: w.wLo,
      dom: s.dom,
    });
    clausesPass = verdicts.failedClauses.length === 0;
  }

  let comparedInteger: bigint | null = null;
  let decompositionHolds = false;
  if (nullifier !== null) {
    const bits =
      s.comparatorBits === undefined
        ? referenceCanonicalBits(nullifier)
        : s.comparatorBits;
    if (
      bits !== null &&
      bits.length === REFERENCE_RELATION_COMPARATOR_BITS &&
      bits.every((b) => b === 0 || b === 1)
    ) {
      const integer = bitsToInteger(bits);
      if (integer < R && integer === nullifier) {
        comparedInteger = integer;
        decompositionHolds = true;
      }
    }
  }

  return {
    active: true,
    gs,
    commitment,
    nullifier,
    root,
    normalized,
    normalizedSlots,
    normalizedBase,
    clausesPass,
    pathWellFormed,
    sameObjectNullifier,
    comparedInteger,
    decompositionHolds,
  };
}

function deriveOutput(
  w: ReferenceRelationWitness,
  index: number,
  positive: boolean
): RefOutputDerivation {
  const s = w.outputs[index];
  if (!positive)
    return {
      positive: false,
      validOwn: null,
      sharedXDerived: null,
      sharedXUsed: null,
      sharedNonIdentity: true,
      masks: [],
      maskR: null,
      maskNk: null,
      ciphertext: [],
      payloadCommitment: null,
      gs: null,
      commitment: null,
      schedule: null,
      clauses: null,
      plaintextIsCanon: true,
      rangesOk: true,
    };

  const validOwn = referenceRelationValidOwn(s.own, s.y);
  let sharedPoint: ReferencePoint | null = null;
  if (validOwn.holds && scalarInDomain(w.e))
    sharedPoint = referenceScalarMultiply({ x: s.own, y: s.y }, w.e);
  const sharedXDerived = sharedPoint === null ? null : sharedPoint.x;
  const sharedXUsed = s.sharedX === undefined ? sharedXDerived : s.sharedX;
  const sharedNonIdentity =
    sharedPoint !== null && !referenceIsIdentity(sharedPoint);

  const ctx: ReferenceDeliveryContext = {
    ephemeralPublic: s.ephemeralPublic,
    outputSlot: s.slotLabel,
    b01: s.context.b01,
    b02: s.context.b02,
    b03: s.context.b03,
    b04: s.context.b04,
  };
  const maskAt = (k: number): bigint | null => {
    if (sharedXUsed === null) return null;
    try {
      return referenceDeliveryMask(sharedXUsed, ctx, k);
    } catch {
      return null;
    }
  };
  const masks = REFERENCE_PAYLOAD_SELECTORS.map((k) => maskAt(k));
  const maskR = maskAt(REFERENCE_SELECTOR_R);
  const maskNk = maskAt(REFERENCE_SELECTOR_NK);

  const canon: readonly bigint[] = [
    s.g0,
    s.tau1,
    s.delta1,
    s.tau2,
    s.delta2,
    s.dom,
  ];
  const plain = s.plaintext === undefined ? canon : s.plaintext;
  const plaintextIsCanon = plain.every((m, i) => m === canon[i]);
  const ciphertext = plain.map((m, i) => {
    const mask = masks[i];
    return mask === null ? null : mod(m + mask);
  });

  let payloadCommitment: bigint | null = null;
  if (ciphertext.every((v) => v !== null)) {
    const result = referenceB12(s.slotLabel, ciphertext as bigint[]);
    payloadCommitment = referenceAccepted(result) ? result.value : null;
  }

  let gs: bigint | null = null;
  let commitment: bigint | null = null;
  try {
    const fold = computeLeafCommitment({
      g0: s.g0,
      slots: [
        { tau: s.tau1, delta: s.delta1 },
        { tau: s.tau2, delta: s.delta2 },
      ],
      own: s.own,
      dom: s.dom,
      r: s.rNote,
      nk: s.nk,
    });
    gs = fold.gscriptCommitment;
    commitment = fold.leafCommitment;
  } catch {
    gs = null;
    commitment = null;
  }

  const rangesOk =
    u64(s.g0) && u64(s.tau1) && u64(s.delta1) && u64(s.tau2) && u64(s.delta2);
  const verdicts = evaluateCandidateClauseValidity({
    g0: s.g0,
    slots: [
      { tau: s.tau1, delta: s.delta1 },
      { tau: s.tau2, delta: s.delta2 },
    ],
    t: w.wHi,
    dom: s.dom,
  });

  return {
    positive: true,
    validOwn,
    sharedXDerived,
    sharedXUsed,
    sharedNonIdentity,
    masks,
    maskR,
    maskNk,
    ciphertext,
    payloadCommitment,
    gs,
    commitment,
    schedule: scheduleFromSlots(s.g0, [
      { tau: s.tau1, delta: s.delta1 },
      { tau: s.tau2, delta: s.delta2 },
    ]),
    clauses: { ...verdicts.clauses },
    plaintextIsCanon,
    rangesOk,
  };
}

/**
 * The six-node fold, resolved generically against the reference node table.
 *
 * The evaluator knows no node's shape: it reads each child SYMBOL from the table and
 * resolves it against the leaf environment or an already-computed node. A topology
 * that disagrees with the declared table is therefore not expressible here.
 */
function foldNodes(
  leafEnv: ReadonlyMap<string, bigint>
): Readonly<Record<string, bigint | null>> {
  const nodes: Record<string, bigint | null> = {};
  for (const spec of REFERENCE_BIND_NODES) {
    const children: bigint[] = [];
    let resolvable = true;
    for (const symbol of spec.children) {
      const value = spec.kind === "FIELD" ? leafEnv.get(symbol) : nodes[symbol];
      if (typeof value !== "bigint") {
        resolvable = false;
        break;
      }
      children.push(value);
    }
    // A node that cannot be resolved is recorded as refused and the walk CONTINUES:
    // each of N1..N6 is its own numbered predicate, and collapsing them into one
    // all-or-nothing answer would hide which node a mutation actually broke.
    nodes[spec.node] = resolvable ? tryFold(spec.numeral, children) : null;
  }
  return nodes;
}

// ── The one public door ───────────────────────────────────────────────────────

/**
 * Evaluate `COMPLETE-RELATION-V1` over one witness, independently of production.
 *
 * Acceptance is exactly the conjunction of the declared predicate table. Nothing is
 * discharged by a helper returning success, and no corpus is consulted.
 */
export function referenceEvaluateRelation(
  witness: ReferenceRelationWitness
): ReferenceRelationEvaluation {
  const refusal = admitShape(witness);
  if (refusal !== null)
    return Object.freeze({
      satisfied: false,
      schemaRefusal: refusal,
      predicates: Object.freeze(
        Object.fromEntries(
          REFERENCE_RELATION_PREDICATE_IDS.map((id) => [id, false])
        )
      ),
      failed: Object.freeze([refusal]),
      nodes: null,
      bind: null,
      breakpoints: Object.freeze([]),
      inputDigests: Object.freeze([]),
      outputDigests: Object.freeze([]),
    });

  const leafEnv = new Map<string, bigint>();
  REFERENCE_PHYSICAL_LEAF_ORDER.forEach((symbol, position) => {
    leafEnv.set(symbol, witness.leaves[position]);
  });

  const a = [0, 1].map((i) => i < witness.nInActive);
  const p = [0, 1].map((o) => o < witness.nOutPos);
  const d = witness.effectLeg === 1;
  const emptyDigest = emptyLeaf();

  const commonOwner =
    witness.nInActive > 0 && scalarInDomain(witness.sk)
      ? referenceOwnFromSecret(witness.sk)
      : null;
  const ephemeralPublic = scalarInDomain(witness.e)
    ? referenceEphemeralPublic(witness.e).value
    : null;

  const inputs = [0, 1].map((i) => deriveInput(witness, i, a[i], emptyDigest));
  const outputs = [0, 1].map((o) => deriveOutput(witness, o, p[o]));

  // `Q = {w_lo} union {active knot times of positive outputs}`, ascending and
  // deduplicated. Input-only knot times are deliberately absent: `F` cannot decrease
  // at one, so evaluating there would add a check no authority requires.
  const required: bigint[] = [witness.wLo];
  for (const out of outputs) {
    if (out.schedule === null) continue;
    for (const knot of out.schedule.knots) required.push(knot.tau);
  }
  const breakpoints = Array.from(
    new Map(required.map((q) => [q.toString(), q])).values()
  ).sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));

  const activeInputSchedules = inputs
    .filter((x, i) => a[i] && x.normalized !== null)
    .map((x) => x.normalized as RefSchedule);
  const positiveOutputSchedules = outputs
    .filter((x, o) => p[o] && x.schedule !== null)
    .map((x) => x.schedule as RefSchedule);
  const economicsComputable =
    activeInputSchedules.length === witness.nInActive &&
    positiveOutputSchedules.length === witness.nOutPos &&
    u64(witness.admitted) &&
    u64(witness.settled);

  const nodes = foldNodes(leafEnv);

  const ctx: RefContext = {
    w: witness,
    leafEnv,
    a,
    p,
    d,
    emptyLeafDigest: emptyDigest,
    commonOwner,
    ephemeralPublic,
    inputs,
    outputs,
    breakpoints,
    nodes,
    economicsComputable,
    activeInputSchedules,
    positiveOutputSchedules,
  };

  const predicates: Record<string, boolean> = {};
  const failed: string[] = [];
  for (const row of PREDICATES) {
    let verdict: boolean;
    try {
      verdict = row.evaluate(ctx);
    } catch {
      verdict = false;
    }
    predicates[row.id] = verdict;
    if (!verdict) failed.push(row.id);
  }

  return Object.freeze({
    satisfied: failed.length === 0,
    schemaRefusal: null,
    predicates: Object.freeze(predicates),
    failed: Object.freeze(failed),
    nodes,
    bind: nodes.N6,
    breakpoints: Object.freeze(breakpoints),
    inputDigests: Object.freeze(
      inputs.map((x) =>
        x.active &&
        x.gs !== null &&
        x.commitment !== null &&
        x.nullifier !== null
          ? Object.freeze({
              gs: x.gs,
              commitment: x.commitment,
              nullifier: x.nullifier,
            })
          : null
      )
    ),
    outputDigests: Object.freeze(
      outputs.map((x) =>
        x.positive && x.commitment !== null && x.payloadCommitment !== null
          ? Object.freeze({
              commitment: x.commitment,
              payloadCommitment: x.payloadCommitment,
            })
          : null
      )
    ),
  });
}

// ── The deterministic witness constructor ─────────────────────────────────────
//
// FIXED INPUTS ONLY, AND EVERY DERIVED VALUE IS EXECUTED, NEVER TRANSCRIBED.
//
//   Every digest below — GS, C, NF, D_o(k), r_note, nk, the ciphertext, B12, B09,
//   the Merkle path, B17, B18 and the six nodes — is produced by running the frozen
//   derivation. No numeral is invented: the scalars and context fields are the
//   reference tree's already-declared corpus constants, the schedule values are the
//   plan's own, and the padding values are the frozen literals.
//
//   The consumed notes' `r_note` and `nk` are not arbitrary either: they are
//   `D(7)` and `D(8)` of an EARLIER transition, which is exactly how a consumed note
//   comes to hold them. That keeps every atom in its own domain by construction.

export interface ReferenceRelationSlotPlan {
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
}

export interface ReferenceRelationOutputPlan extends ReferenceRelationSlotPlan {
  /** The recipient's secret. Only its public `x` reaches the witness. */
  readonly recipientSecret: bigint;
}

export interface ReferenceRelationPlan {
  readonly id: string;
  readonly nInActive: number;
  readonly nOutPos: number;
  readonly inputs: readonly ReferenceRelationSlotPlan[];
  readonly outputs: readonly ReferenceRelationOutputPlan[];
  readonly admitted: bigint;
  readonly settled: bigint;
  readonly interfaceId: bigint;
  readonly wLo: bigint;
  readonly wHi: bigint;
  readonly b21: bigint;
  /** The one transition ephemeral. Defaults to the declared corpus scalar. */
  readonly e?: bigint;
  /** The one common owner secret. Defaults to the declared corpus scalar. */
  readonly sk?: bigint;
}

/** The declared shard identity for a live input slot. `0` is reserved, so this is 1. */
export const REFERENCE_RELATION_SHARD_ID = 1n;

function mintedSecrets(
  own: bigint,
  slot: number
): { readonly rNote: bigint; readonly nk: bigint } {
  const mintEphemeral = referenceEphemeralPublic(REFERENCE_CORPUS_E_ALT);
  const shared = referenceScalarMultiply(
    referenceDecodeE1(own),
    REFERENCE_CORPUS_E_ALT
  );
  const ctx: ReferenceDeliveryContext = {
    ephemeralPublic: mintEphemeral.value,
    outputSlot: slot,
    b01: REFERENCE_CORPUS_B01,
    b02: REFERENCE_CORPUS_B02,
    b03: REFERENCE_CORPUS_B03,
    b04: REFERENCE_CORPUS_B04,
  };
  return {
    rNote: referenceDeliveryMask(shared.x, ctx, REFERENCE_SELECTOR_R),
    nk: referenceDeliveryMask(shared.x, ctx, REFERENCE_SELECTOR_NK),
  };
}

/**
 * `B17` and `B18`, produced by executing their frozen typed call shapes.
 *
 * THE MATERIAL IS OPAQUE AND NO SCHEMA IS IMPLIED. The relation binds two canonical
 * `Fr` leaves and imposes no preimage rule on either, so what matters here is only
 * that both values are DERIVED rather than invented. `B17` is folded over a
 * single-element material list because the selector plus one element is the smallest
 * call in the frozen width table; the element's value carries no claim. `B18` is the
 * account-set chain's `len = 0` seed.
 */
export function referenceRelationEffectMaterial(): {
  readonly b17: bigint;
  readonly b18: bigint;
} {
  const b17 = referenceB17([0n]);
  const b18 = referenceB18([]);
  if (!referenceAccepted(b17) || !referenceAccepted(b18))
    throw new Error("reference relation: effect material could not be derived");
  return { b17: b17.value, b18: b18.value };
}

/**
 * Build one complete, satisfying witness from a plan.
 *
 * The active input slots are ordered by canonical `NF` ASCENDING before they are
 * placed, because the relation requires strict ascending order on the active prefix
 * and a corpus that could not meet it would be testing the wrong thing.
 */
export function referenceBuildRelationWitness(
  plan: ReferenceRelationPlan
): ReferenceRelationWitness {
  const e = plan.e === undefined ? REFERENCE_CORPUS_E : plan.e;
  const sk =
    plan.nInActive === 0
      ? 0n
      : plan.sk === undefined
      ? REFERENCE_CORPUS_SK1
      : plan.sk;
  const ephemeral = referenceEphemeralPublic(e);
  const own = plan.nInActive === 0 ? 0n : referenceOwnFromSecret(sk);
  const { b17, b18 } = referenceRelationEffectMaterial();

  // ── consumed notes ────────────────────────────────────────────────────────
  interface BuiltInput {
    readonly plan: ReferenceRelationSlotPlan;
    readonly rNote: bigint;
    readonly nk: bigint;
    readonly commitment: bigint;
    readonly nullifier: bigint;
  }
  const built: BuiltInput[] = [];
  for (let i = 0; i < plan.nInActive; i += 1) {
    const slotPlan = plan.inputs[i];
    const secrets = mintedSecrets(own, i + 1);
    const fold = computeLeafCommitment({
      g0: slotPlan.g0,
      slots: [
        { tau: slotPlan.tau1, delta: slotPlan.delta1 },
        { tau: slotPlan.tau2, delta: slotPlan.delta2 },
      ],
      own,
      dom: 1n,
      r: secrets.rNote,
      nk: secrets.nk,
    });
    built.push({
      plan: slotPlan,
      rNote: secrets.rNote,
      nk: secrets.nk,
      commitment: fold.leafCommitment,
      nullifier: deriveNullifierIdentity({
        nk: secrets.nk,
        leafCommitment: fold.leafCommitment,
      }),
    });
  }
  built.sort((x, y) =>
    x.nullifier < y.nullifier ? -1 : x.nullifier > y.nullifier ? 1 : 0
  );

  // ── the commitment tree and the membership paths ──────────────────────────
  const tree = new ReferenceCommitmentTree();
  const leafIndices: number[] = [];
  for (const entry of built)
    leafIndices.push(tree.appendCommitment(entry.commitment));
  const witnesses = leafIndices.map((index) => tree.witnessAt(index));

  const inputs: ReferenceRelationInputWitness[] = [];
  for (let i = 0; i < REFERENCE_N_IN; i += 1) {
    if (i < plan.nInActive) {
      const entry = built[i];
      const membership = witnesses[i];
      inputs.push({
        g0: entry.plan.g0,
        tau1: entry.plan.tau1,
        delta1: entry.plan.delta1,
        tau2: entry.plan.tau2,
        delta2: entry.plan.delta2,
        own,
        dom: 1n,
        rNote: entry.rNote,
        nk: entry.nk,
        siblings: membership.path.slice(),
        directions: membership.digits.slice(),
      });
    } else {
      inputs.push({
        g0: 0n,
        tau1: 0n,
        delta1: 0n,
        tau2: 0n,
        delta2: 0n,
        own: 0n,
        dom: 0n,
        rNote: 0n,
        nk: 0n,
        siblings: new Array(REFERENCE_TREE_DEPTH).fill(0n),
        directions: new Array(REFERENCE_TREE_DEPTH).fill(0),
      });
    }
  }

  // ── delivered outputs ─────────────────────────────────────────────────────
  const bindContext: ReferenceRelationContext = {
    b01: REFERENCE_CORPUS_B01,
    b02: REFERENCE_CORPUS_B02,
    b03: REFERENCE_CORPUS_B03,
    b04: REFERENCE_CORPUS_B04,
  };
  const outputs: ReferenceRelationOutputWitness[] = [];
  const outputCommitments: bigint[] = [];
  const outputPayloads: bigint[] = [];
  for (let o = 0; o < REFERENCE_N_OUT; o += 1) {
    if (o < plan.nOutPos) {
      const slotPlan = plan.outputs[o];
      const recipientOwn = referenceOwnFromSecret(slotPlan.recipientSecret);
      const recipientPoint = referenceDecodeE1(recipientOwn);
      const shared = referenceScalarMultiply(recipientPoint, e);
      const ctx: ReferenceDeliveryContext = {
        ephemeralPublic: ephemeral.value,
        outputSlot: o + 1,
        b01: bindContext.b01,
        b02: bindContext.b02,
        b03: bindContext.b03,
        b04: bindContext.b04,
      };
      const rNote = referenceDeliveryMask(shared.x, ctx, REFERENCE_SELECTOR_R);
      const nk = referenceDeliveryMask(shared.x, ctx, REFERENCE_SELECTOR_NK);
      const plaintext = [
        slotPlan.g0,
        slotPlan.tau1,
        slotPlan.delta1,
        slotPlan.tau2,
        slotPlan.delta2,
        1n,
      ];
      const ciphertext = REFERENCE_PAYLOAD_SELECTORS.map((k, i) =>
        mod(plaintext[i] + referenceDeliveryMask(shared.x, ctx, k))
      );
      const b12 = referenceB12(o + 1, ciphertext);
      if (!referenceAccepted(b12))
        throw new Error("reference relation: B12 could not be derived");
      const fold = computeLeafCommitment({
        g0: slotPlan.g0,
        slots: [
          { tau: slotPlan.tau1, delta: slotPlan.delta1 },
          { tau: slotPlan.tau2, delta: slotPlan.delta2 },
        ],
        own: recipientOwn,
        dom: 1n,
        r: rNote,
        nk,
      });
      outputs.push({
        slotLabel: o + 1,
        g0: slotPlan.g0,
        tau1: slotPlan.tau1,
        delta1: slotPlan.delta1,
        tau2: slotPlan.tau2,
        delta2: slotPlan.delta2,
        own: recipientOwn,
        y: recipientPoint.y,
        dom: 1n,
        rNote,
        nk,
        ephemeralPublic: ephemeral.value,
        context: bindContext,
      });
      outputCommitments.push(fold.leafCommitment);
      outputPayloads.push(b12.value);
    } else {
      outputs.push({
        slotLabel: o + 1,
        g0: 0n,
        tau1: 0n,
        delta1: 0n,
        tau2: 0n,
        delta2: 0n,
        own: 0n,
        y: 0n,
        dom: 0n,
        rNote: 0n,
        nk: 0n,
        ephemeralPublic: ephemeral.value,
        context: bindContext,
      });
      outputCommitments.push(REFERENCE_C_PAD);
      outputPayloads.push(0n);
    }
  }

  const effectActive = plan.admitted > 0n || plan.settled > 0n;
  const membershipRoots = witnesses.map((x) => x.root);

  const leaves: bigint[] = [
    REFERENCE_B01_VERSION,
    REFERENCE_B02_VERSION,
    bindContext.b03,
    bindContext.b04,
    BigInt(plan.nInActive),
    plan.nInActive > 0 ? REFERENCE_RELATION_SHARD_ID : 0n,
    plan.nInActive > 0 ? membershipRoots[0] : 0n,
    plan.nInActive > 0 ? built[0].nullifier : REFERENCE_PAD_NULLIFIER,
    plan.nInActive > 1 ? REFERENCE_RELATION_SHARD_ID : 0n,
    plan.nInActive > 1 ? membershipRoots[1] : 0n,
    plan.nInActive > 1 ? built[1].nullifier : REFERENCE_PAD_NULLIFIER,
    BigInt(plan.nOutPos),
    outputCommitments[0],
    outputPayloads[0],
    outputCommitments[1],
    outputPayloads[1],
    ephemeral.value,
    plan.wLo,
    plan.wHi,
    plan.b21,
    BigInt(effectActive ? 1 : 0),
    effectActive ? 1n : 0n,
    plan.admitted,
    plan.settled,
    effectActive ? plan.interfaceId : 0n,
    b17,
    b18,
  ];

  const leafEnv = new Map<string, bigint>();
  REFERENCE_PHYSICAL_LEAF_ORDER.forEach((symbol, position) => {
    leafEnv.set(symbol, leaves[position]);
  });
  const nodes = foldNodes(leafEnv);
  if (nodes.N6 === null)
    throw new Error("reference relation: the BIND fold could not be evaluated");

  return {
    publicBind: nodes.N6,
    leaves,
    nInActive: plan.nInActive,
    nOutPos: plan.nOutPos,
    effectLeg: effectActive ? 1 : 0,
    admitted: plan.admitted,
    settled: plan.settled,
    interfaceId: effectActive ? plan.interfaceId : 0n,
    legDomain: effectActive ? 1n : 0n,
    wLo: plan.wLo,
    wHi: plan.wHi,
    b21: plan.b21,
    b17,
    b18,
    sk,
    e,
    inputs,
    outputs,
  };
}

/** The declared recipient secrets a plan may draw on. Both are in `[1, l-1]`. */
export const REFERENCE_RELATION_RECIPIENT_SECRETS: readonly bigint[] =
  Object.freeze([REFERENCE_CORPUS_SK2, REFERENCE_CORPUS_SK1]);

/** Re-exported so a suite can state the leaf order without reaching production. */
export const REFERENCE_RELATION_LEAF_ORDER = REFERENCE_PHYSICAL_LEAF_ORDER;

/** Re-exported for corpus rows: the six transported selectors, `k = 5` absent. */
export const REFERENCE_RELATION_PAYLOAD_SELECTORS =
  REFERENCE_B12_COMPONENT_INDICES;

/** The base point and identity, for a suite that needs to state a group edge case. */
export const REFERENCE_RELATION_BASE_POINT = REFERENCE_BASE_POINT;
export const REFERENCE_RELATION_GROUP_IDENTITY = REFERENCE_IDENTITY;
export const REFERENCE_RELATION_SUBGROUP_ORDER = REFERENCE_SUBGROUP_ORDER;

/** Canonical `Fr` admission, re-exported so a suite need not import the kernel. */
export function referenceRelationAssertCanonical(
  x: bigint,
  what: string
): bigint {
  return assertCanonicalFr(x, what);
}

// ── Corpus construction — the 16 SAT vectors and the 67-row UNSAT matrix ──────
//
// CONSTRUCTION RULES, NOT INVENTED DIGESTS.
//
//   No digest below is transcribed. Every commitment, nullifier, transcript value,
//   ciphertext, payload commitment, Merkle path and node value is produced by running
//   the frozen derivation over the plan's own schedule values, the already-declared
//   corpus scalars and the frozen literals. The plans carry schedule arithmetic and
//   nothing else.
//
//   The two window endpoints are the same pair for every row except where the row's
//   own edge requires otherwise, so a reader comparing two rows is comparing the
//   thing the row is about.

/** The corpus window. A row overrides it only when its own edge is about the window. */
export const REFERENCE_RELATION_W_LO = 1700000000n;
export const REFERENCE_RELATION_W_HI = 1700000100n;

/** The least admissible interface identity. `0` is reserved as "no interface". */
export const REFERENCE_RELATION_INTERFACE_ID = 1n;

/** The 16 SAT golden vectors, as plans. */
export const REFERENCE_RELATION_SAT_PLANS: readonly ReferenceRelationPlan[] =
  Object.freeze([
    {
      id: "SV-01",
      nInActive: 0,
      nOutPos: 0,
      inputs: [],
      outputs: [],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-02",
      nInActive: 1,
      nOutPos: 1,
      inputs: [
        { g0: 1000n, tau1: 1600000000n, delta1: 500n, tau2: 0n, delta2: 0n },
      ],
      outputs: [
        {
          g0: 1500n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-03",
      nInActive: 2,
      nOutPos: 2,
      inputs: [
        { g0: 1000n, tau1: 1600000000n, delta1: 500n, tau2: 0n, delta2: 0n },
        { g0: 2000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
      ],
      outputs: [
        {
          g0: 1000n,
          tau1: 1700000200n,
          delta1: 300n,
          tau2: 1700000300n,
          delta2: 200n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
        {
          g0: 1600n,
          tau1: 1700000400n,
          delta1: 400n,
          tau2: 1700000500n,
          delta2: 100n,
          recipientSecret: REFERENCE_CORPUS_SK1,
        },
      ],
      admitted: 100n,
      settled: 0n,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-04",
      nInActive: 1,
      nOutPos: 1,
      inputs: [{ g0: 1n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [
        {
          g0: 0n,
          tau1: 1700000200n,
          delta1: 1n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-05",
      nInActive: 1,
      nOutPos: 1,
      inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [
        {
          g0: 900n,
          tau1: 1700000001n,
          delta1: 100n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_LO,
      b21: 1n,
    },
    {
      id: "SV-06",
      nInActive: 1,
      nOutPos: 1,
      inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [
        {
          g0: 1000n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: PSR1_V1_V_MAX,
      b21: 1n,
    },
    {
      id: "SV-07",
      nInActive: 1,
      nOutPos: 1,
      inputs: [
        {
          g0: 1000n,
          tau1: REFERENCE_RELATION_W_HI,
          delta1: 500n,
          tau2: 0n,
          delta2: 0n,
        },
      ],
      outputs: [
        {
          g0: 1000n,
          tau1: 1700000200n,
          delta1: 500n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-08",
      nInActive: 2,
      nOutPos: 2,
      inputs: [
        { g0: PSR1_V1_V_MAX, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
        { g0: PSR1_V1_V_MAX, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
      ],
      outputs: [
        {
          g0: PSR1_V1_V_MAX,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
        {
          g0: PSR1_V1_V_MAX,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK1,
        },
      ],
      admitted: PSR1_V1_V_MAX,
      settled: PSR1_V1_V_MAX,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-09",
      nInActive: 1,
      nOutPos: 1,
      inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [
        {
          g0: 1500n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 500n,
      settled: 0n,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-10",
      nInActive: 1,
      nOutPos: 1,
      inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [
        {
          g0: 600n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 400n,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-11",
      nInActive: 1,
      nOutPos: 1,
      inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [
        {
          g0: 1100n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 300n,
      settled: 200n,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-12",
      nInActive: 0,
      nOutPos: 1,
      inputs: [],
      outputs: [
        {
          g0: 1000n,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 1000n,
      settled: 0n,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-13",
      nInActive: 1,
      nOutPos: 0,
      inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
      outputs: [],
      admitted: 0n,
      settled: 1000n,
      interfaceId: REFERENCE_RELATION_INTERFACE_ID,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-14",
      nInActive: 2,
      nOutPos: 2,
      inputs: [
        { g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
        { g0: 1500n, tau1: 1700000150n, delta1: 500n, tau2: 0n, delta2: 0n },
      ],
      outputs: [
        {
          g0: 1000n,
          tau1: 1700000200n,
          delta1: 200n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
        {
          g0: 1500n,
          tau1: 1700000300n,
          delta1: 300n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK1,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-15",
      nInActive: 2,
      nOutPos: 2,
      inputs: [
        { g0: 1000n, tau1: 1600000000n, delta1: 500n, tau2: 0n, delta2: 0n },
        { g0: 2000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
      ],
      outputs: [
        {
          g0: 1000n,
          tau1: 1700000200n,
          delta1: 300n,
          tau2: 1700000300n,
          delta2: 200n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
        {
          g0: 1500n,
          tau1: 1700000400n,
          delta1: 400n,
          tau2: 1700000500n,
          delta2: 100n,
          recipientSecret: REFERENCE_CORPUS_SK1,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
    {
      id: "SV-16",
      nInActive: 1,
      nOutPos: 1,
      inputs: [
        { g0: 1000n, tau1: 1700000200n, delta1: 500n, tau2: 0n, delta2: 0n },
      ],
      outputs: [
        {
          g0: 1000n,
          tau1: 1700000200n,
          delta1: 500n,
          tau2: 0n,
          delta2: 0n,
          recipientSecret: REFERENCE_CORPUS_SK2,
        },
      ],
      admitted: 0n,
      settled: 0n,
      interfaceId: 0n,
      wLo: REFERENCE_RELATION_W_LO,
      wHi: REFERENCE_RELATION_W_HI,
      b21: 1n,
    },
  ]);

/** Look one SAT plan up by id. */
export function referenceRelationPlan(id: string): ReferenceRelationPlan {
  const found = REFERENCE_RELATION_SAT_PLANS.find((row) => row.id === id);
  if (found === undefined)
    throw new Error(`reference relation: no SAT plan named ${id}`);
  return found;
}

/** A deep, bigint-safe copy. Every mutation works on its own object graph. */
export function referenceCloneWitness(
  w: ReferenceRelationWitness
): ReferenceRelationWitness {
  const clone = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(clone);
    if (typeof value === "object" && value !== null) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value)) out[k] = clone(v);
      return out;
    }
    return value;
  };
  return clone(w) as ReferenceRelationWitness;
}

/** What a reseal recomputes. */
export interface ReferenceResealOptions {
  /** Recompute each positive output's `r_note`/`nk` from its own `D_o` transcript. */
  readonly rederiveDeliverySecrets?: boolean;
}

/** Recompute `N1..N6` from the CURRENT 27 leaves and republish `BIND`. */
export function referenceResealBind(
  w: ReferenceRelationWitness
): ReferenceRelationWitness {
  const env = new Map<string, bigint>();
  REFERENCE_PHYSICAL_LEAF_ORDER.forEach((symbol, position) => {
    env.set(symbol, w.leaves[position]);
  });
  const nodes = foldNodes(env);
  return { ...w, publicBind: nodes.N6 === null ? w.publicBind : nodes.N6 };
}

/**
 * Recompute every DERIVED statement leaf from the witness's own semantic objects,
 * then republish `BIND`.
 *
 * This is what an honest prover does after changing a semantic value: the statement
 * it hands the verifier is consistent with the objects it holds. Resealing is
 * therefore the DEFAULT for a semantic mutation, so the row's failure is attributable
 * to the obligation the mutation actually broke rather than to a stale digest.
 *
 * Leaves with no semantic source inside the relation — `B03`, `B04`, `B05a#i` — are
 * carried through unchanged, which is exactly why a mutation of one of those stays
 * visible after a reseal.
 */
export function referenceResealWitness(
  w: ReferenceRelationWitness,
  options: ReferenceResealOptions = {}
): ReferenceRelationWitness {
  const next = referenceCloneWitness(w);
  const leaves = next.leaves.slice();
  const a = [0, 1].map((i) => i < next.nInActive);
  const p = [0, 1].map((o) => o < next.nOutPos);

  leaves[4] = BigInt(next.nInActive);
  leaves[11] = BigInt(next.nOutPos);
  leaves[17] = next.wLo;
  leaves[18] = next.wHi;
  leaves[19] = next.b21;
  leaves[20] = BigInt(next.effectLeg);
  leaves[21] = next.legDomain;
  leaves[22] = next.admitted;
  leaves[23] = next.settled;
  leaves[24] = next.interfaceId;
  leaves[25] = next.b17;
  leaves[26] = next.b18;

  const ephemeral = scalarInDomain(next.e)
    ? referenceEphemeralPublic(next.e).value
    : leaves[16];
  leaves[16] = ephemeral;

  for (let i = 0; i < REFERENCE_N_IN; i += 1) {
    const s = next.inputs[i];
    const rootSlot = i === 0 ? 6 : 9;
    const nfSlot = i === 0 ? 7 : 10;
    if (!a[i]) {
      leaves[i === 0 ? 5 : 8] = 0n;
      leaves[rootSlot] = 0n;
      leaves[nfSlot] = REFERENCE_PAD_NULLIFIER;
      continue;
    }
    try {
      const fold = computeLeafCommitment({
        g0: s.g0,
        slots: [
          { tau: s.tau1, delta: s.delta1 },
          { tau: s.tau2, delta: s.delta2 },
        ],
        own: s.own,
        dom: s.dom,
        r: s.rNote,
        nk: s.nk,
      });
      let root: bigint = fold.leafCommitment;
      for (let h = 0; h < REFERENCE_TREE_DEPTH; h += 1)
        root =
          s.directions[h] === 1
            ? referenceNodeHash(s.siblings[h], root)
            : referenceNodeHash(root, s.siblings[h]);
      leaves[rootSlot] = root;
      const nfNk = s.nullifierNk === undefined ? s.nk : s.nullifierNk;
      const nfC =
        s.nullifierCommitment === undefined
          ? fold.leafCommitment
          : s.nullifierCommitment;
      leaves[nfSlot] = deriveNullifierIdentity({
        nk: nfNk,
        leafCommitment: nfC,
      });
    } catch {
      // A slot whose atoms cannot be folded keeps the leaves it was handed: the
      // reseal repairs a consistent statement, it does not repair a broken one.
    }
  }

  for (let o = 0; o < REFERENCE_N_OUT; o += 1) {
    const s = next.outputs[o];
    const commitSlot = o === 0 ? 12 : 14;
    const payloadSlot = o === 0 ? 13 : 15;
    if (!p[o]) {
      leaves[commitSlot] = REFERENCE_C_PAD;
      leaves[payloadSlot] = 0n;
      continue;
    }
    try {
      const validOwn = referenceRelationValidOwn(s.own, s.y);
      const sharedPoint = validOwn.holds
        ? referenceScalarMultiply({ x: s.own, y: s.y }, next.e)
        : null;
      const derivedX = sharedPoint === null ? null : sharedPoint.x;
      const sharedX = s.sharedX === undefined ? derivedX : s.sharedX;
      if (sharedX === null) continue;
      const ctx: ReferenceDeliveryContext = {
        ephemeralPublic: s.ephemeralPublic,
        outputSlot: s.slotLabel,
        b01: s.context.b01,
        b02: s.context.b02,
        b03: s.context.b03,
        b04: s.context.b04,
      };
      if (options.rederiveDeliverySecrets === true) {
        (next.outputs as ReferenceRelationOutputWitness[])[o] = {
          ...s,
          rNote: referenceDeliveryMask(sharedX, ctx, REFERENCE_SELECTOR_R),
          nk: referenceDeliveryMask(sharedX, ctx, REFERENCE_SELECTOR_NK),
        };
      }
      const current = next.outputs[o];
      const canon = [
        current.g0,
        current.tau1,
        current.delta1,
        current.tau2,
        current.delta2,
        current.dom,
      ];
      const plain = current.plaintext === undefined ? canon : current.plaintext;
      const ciphertext = REFERENCE_PAYLOAD_SELECTORS.map((k, idx) =>
        mod(plain[idx] + referenceDeliveryMask(sharedX, ctx, k))
      );
      const b12 = referenceB12(current.slotLabel, ciphertext);
      if (referenceAccepted(b12)) leaves[payloadSlot] = b12.value;
      const fold = computeLeafCommitment({
        g0: current.g0,
        slots: [
          { tau: current.tau1, delta: current.delta1 },
          { tau: current.tau2, delta: current.delta2 },
        ],
        own: current.own,
        dom: current.dom,
        r: current.rNote,
        nk: current.nk,
      });
      leaves[commitSlot] = fold.leafCommitment;
    } catch {
      // As above: an unfoldable slot keeps its leaves.
    }
  }

  return referenceResealBind({ ...next, leaves });
}

/** One row of the UNSAT matrix. */
export interface ReferenceRelationMutation {
  readonly id: string;
  /** The SAT plan the row is built from, or `OWN_PLAN` when it builds its own. */
  readonly basis: string;
  /** The frozen mutation text. */
  readonly mutation: string;
  readonly expected:
    | "UNSAT"
    | "HOST_REFUSAL"
    | "RUNTIME_REJECTION"
    | "CONTRACT_VIOLATION";
  /** The owning constraint family the contract names for this row. */
  readonly contractOwner: readonly string[];
  /** The predicates this row asserts are refused. Empty for a non-witness row. */
  readonly enforcedBy: readonly string[];
  /** Absent for a row that is not a witness at all. */
  readonly apply?: (base: ReferenceRelationWitness) => ReferenceRelationWitness;
}

function withLeaf(
  w: ReferenceRelationWitness,
  index: number,
  value: bigint
): ReferenceRelationWitness {
  const leaves = w.leaves.slice();
  leaves[index] = value;
  return { ...w, leaves };
}

function withInput(
  w: ReferenceRelationWitness,
  index: number,
  patch: Partial<ReferenceRelationInputWitness>
): ReferenceRelationWitness {
  const inputs = w.inputs.slice();
  inputs[index] = { ...inputs[index], ...patch };
  return { ...w, inputs };
}

function withOutput(
  w: ReferenceRelationWitness,
  index: number,
  patch: Partial<ReferenceRelationOutputWitness>
): ReferenceRelationWitness {
  const outputs = w.outputs.slice();
  outputs[index] = { ...outputs[index], ...patch };
  return { ...w, outputs };
}

/** `P + T` where `T = (0, -1)` has order two: an on-curve point of order `2l`. */
function plusOrderTwo(point: ReferencePoint): ReferencePoint {
  return { x: mod(-point.x), y: mod(-point.y) };
}

/**
 * The base for UM-14: two consumed slots of equal value, which the row then makes
 * carry the SAME opening.
 *
 * Presenting one note twice is the only way to reach `NF_1 = NF_2` without a hash
 * collision, and it is exactly the double-spend the strict order exists to refuse.
 * The builder gives each slot its own minted `r_note`/`nk`, so the row copies slot 1
 * over slot 2 — path included, since both prove the SAME commitment at the SAME leaf
 * index — and reseals.
 */
const DUPLICATE_NULLIFIER_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-14-PLAN",
  nInActive: 2,
  nOutPos: 1,
  inputs: [
    { g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
    { g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n },
  ],
  outputs: [
    {
      g0: 2000n,
      tau1: 0n,
      delta1: 0n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** Accessibility fails at `q = w_lo`: the output is liquid before the input is. */
const WLO_ACCESSIBILITY_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-17-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 0n, tau1: 1700000200n, delta1: 1n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 1n,
      tau1: 0n,
      delta1: 0n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** Accessibility fails at an ACTIVE OUTPUT KNOT, not at `w_lo`. */
const KNOT_ACCESSIBILITY_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-17b-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 1n, tau1: 1700000300n, delta1: 1n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 1n,
      tau1: 1700000200n,
      delta1: 1n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** Two positive output knots at the SAME canonical timestamp. */
const DUPLICATE_TIMESTAMP_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-17e-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 1200n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 1000n,
      tau1: 1700000200n,
      delta1: 100n,
      tau2: 1700000200n,
      delta2: 100n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** An active output knot that is MATURE at `w_hi`. */
const MATURE_OUTPUT_KNOT_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-17f-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 1100n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 1000n,
      tau1: 1700000050n,
      delta1: 100n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** Terminal loss: the pointwise law holds and value is destroyed unsettled. */
const TERMINAL_LOSS_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-18a-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 1000n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 900n,
      tau1: 0n,
      delta1: 0n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/**
 * Acceleration, carried verbatim from the closure: input `delta = 1` at `tau = 20`,
 * output `g0 = 1` at `t = 0`, `A = S = 0`. Terminal equality holds and the pointwise
 * law fails, which is why neither law substitutes for the other.
 */
const ACCELERATION_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-18b-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 0n, tau1: 20n, delta1: 1n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 1n,
      tau1: 0n,
      delta1: 0n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: 0n,
  wHi: 10n,
  b21: 1n,
});

/**
 * Settlement isolation, carried verbatim: input `g0 = 5` with `delta = 5` at a future
 * `tau`, output `delta = 5` at the same `tau`, `S_eff = 5`, `A = 0`. Both economic
 * equations hold; mixed locked input makes settlement forbidden anyway.
 */
const SETTLEMENT_ISOLATION_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-18c-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 5n, tau1: 1700000200n, delta1: 5n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 0n,
      tau1: 1700000200n,
      delta1: 5n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 5n,
  interfaceId: REFERENCE_RELATION_INTERFACE_ID,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** A live slot whose terminal value is zero. */
const ZERO_VALUE_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-29-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [{ g0: 0n, tau1: 0n, delta1: 0n, tau2: 0n, delta2: 0n }],
  outputs: [
    {
      g0: 0n,
      tau1: 0n,
      delta1: 0n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** The mature fold leaves `[0, V_MAX]`: normalization refuses at STEP 1. */
const NORMALIZATION_WRAP_PLAN: ReferenceRelationPlan = Object.freeze({
  id: "UM-30-PLAN",
  nInActive: 1,
  nOutPos: 1,
  inputs: [
    { g0: PSR1_V1_V_MAX, tau1: 1699999999n, delta1: 1n, tau2: 0n, delta2: 0n },
  ],
  outputs: [
    {
      g0: 1n,
      tau1: 0n,
      delta1: 0n,
      tau2: 0n,
      delta2: 0n,
      recipientSecret: REFERENCE_CORPUS_SK2,
    },
  ],
  admitted: 0n,
  settled: 0n,
  interfaceId: 0n,
  wLo: REFERENCE_RELATION_W_LO,
  wHi: REFERENCE_RELATION_W_HI,
  b21: 1n,
});

/** Every plan a mutation row builds for itself, so a suite can enumerate them. */
export const REFERENCE_RELATION_MUTATION_PLANS: readonly ReferenceRelationPlan[] =
  Object.freeze([
    DUPLICATE_NULLIFIER_PLAN,
    WLO_ACCESSIBILITY_PLAN,
    KNOT_ACCESSIBILITY_PLAN,
    DUPLICATE_TIMESTAMP_PLAN,
    MATURE_OUTPUT_KNOT_PLAN,
    TERMINAL_LOSS_PLAN,
    ACCELERATION_PLAN,
    SETTLEMENT_ISOLATION_PLAN,
    ZERO_VALUE_PLAN,
    NORMALIZATION_WRAP_PLAN,
  ]);

/**
 * A 254-bit vector whose ORDINARY INTEGER is `value + r`.
 *
 * It recomposes to `value` in `Fr` and is therefore accepted by a decomposition that
 * checks only the field recomposition. The canonicality half — the integer must be
 * strictly below `r` — is what refuses it. `null` when the alias does not fit in 254
 * bits, which is a property of the value rather than a choice.
 */
export function referenceAliasBits(value: bigint): readonly number[] | null {
  const alias = value + R;
  if (alias >= 1n << BigInt(REFERENCE_RELATION_COMPARATOR_BITS)) return null;
  const bits: number[] = [];
  for (let i = 0; i < REFERENCE_RELATION_COMPARATOR_BITS; i += 1)
    bits.push(Number((alias >> BigInt(i)) & 1n));
  return bits;
}

/** The canonical bits with ONE high bit that the value does not have, set free. */
export function referenceFreeHighBits(value: bigint): readonly number[] {
  const bits = (referenceCanonicalBits(value) as number[]).slice();
  for (let i = REFERENCE_RELATION_COMPARATOR_BITS - 1; i >= 0; i -= 1) {
    if (bits[i] === 0) {
      bits[i] = 1;
      return bits;
    }
  }
  return bits;
}

/**
 * The first corpus nullifier whose `a + r` alias fits in 254 bits, searched in the
 * frozen SAT order and then, if no corpus value qualifies, over a declared offset
 * sequence on the common owner secret. The search is deterministic and reads only
 * values the corpus already derives; it invents nothing.
 */
export function referenceAliasableBase(): {
  readonly witness: ReferenceRelationWitness;
  readonly slot: number;
  readonly source: string;
} {
  for (const plan of REFERENCE_RELATION_SAT_PLANS) {
    if (plan.nInActive === 0) continue;
    const w = referenceBuildRelationWitness(plan);
    for (let i = 0; i < plan.nInActive; i += 1) {
      const nf = w.leaves[i === 0 ? 7 : 10];
      if (referenceAliasBits(nf) !== null)
        return { witness: w, slot: i, source: plan.id };
    }
  }
  const base = referenceRelationPlan("SV-02");
  for (let offset = 1n; offset <= 64n; offset += 1n) {
    const w = referenceBuildRelationWitness({
      ...base,
      sk: REFERENCE_CORPUS_SK1 + offset,
    });
    if (referenceAliasBits(w.leaves[7]) !== null)
      return { witness: w, slot: 0, source: `SV-02+sk${offset}` };
  }
  throw new Error(
    "reference relation: no corpus nullifier admits a 254-bit a + r alias"
  );
}

/**
 * `B09_UNSAT_MATRIX` — 67 rows.
 *
 * A row that changes a SEMANTIC value RESEALS the statement afterwards, because an
 * honest prover hands the verifier a statement consistent with the objects it holds;
 * without the reseal every row would fail the public edge and nothing else would be
 * attributable. A row whose whole point is a DIVERGENCE between the statement and the
 * objects deliberately reseals only `BIND`, so the divergence survives.
 */
export const REFERENCE_RELATION_UNSAT_MATRIX: readonly ReferenceRelationMutation[] =
  Object.freeze([
    {
      id: "UM-01",
      basis: "SV-02",
      mutation: "inactive B05a#i := nonzero",
      expected: "UNSAT",
      contractOwner: ["P-17"],
      enforcedBy: ["P-17"],
      apply: (w) => referenceResealBind(withLeaf(w, 8, 1n)),
    },
    {
      id: "UM-02",
      basis: "SV-02",
      mutation: "inactive B05b#i := nonzero",
      expected: "UNSAT",
      contractOwner: ["P-18"],
      enforcedBy: ["P-18"],
      apply: (w) => referenceResealBind(withLeaf(w, 9, 1n)),
    },
    {
      id: "UM-03",
      basis: "SV-02",
      mutation: "inactive B13b#1 := nonzero",
      expected: "UNSAT",
      contractOwner: ["P-19"],
      enforcedBy: ["P-19"],
      apply: (w) => referenceResealBind(withLeaf(w, 22, 1n)),
    },
    {
      id: "UM-04",
      basis: "SV-02",
      mutation: "inactive B13c#1 := nonzero",
      expected: "UNSAT",
      contractOwner: ["P-20"],
      enforcedBy: ["P-20"],
      apply: (w) => referenceResealBind(withLeaf(w, 23, 1n)),
    },
    {
      id: "UM-05",
      basis: "SV-02",
      mutation: "inactive B16#1 := nonzero",
      expected: "UNSAT",
      contractOwner: ["P-21"],
      enforcedBy: ["P-21"],
      apply: (w) => referenceResealBind(withLeaf(w, 24, 1n)),
    },
    {
      id: "UM-06",
      basis: "SV-02",
      mutation: "active B05a#i := 0",
      expected: "UNSAT",
      contractOwner: ["P-25"],
      enforcedBy: ["P-25"],
      apply: (w) => referenceResealBind(withLeaf(w, 5, 0n)),
    },
    {
      id: "UM-07",
      basis: "SV-09",
      mutation: "active B16#1 := 0",
      expected: "UNSAT",
      contractOwner: ["P-26"],
      enforcedBy: ["P-26"],
      apply: (w) =>
        referenceResealBind(withLeaf({ ...w, interfaceId: 0n }, 24, 0n)),
    },
    {
      id: "UM-08a",
      basis: "SV-02",
      mutation: "inactive B07#i != 14",
      expected: "UNSAT",
      contractOwner: ["P-22"],
      enforcedBy: ["P-22"],
      apply: (w) => referenceResealBind(withLeaf(w, 10, 1n)),
    },
    {
      id: "UM-08b",
      basis: "SV-02",
      mutation: "active B07#i = 14",
      expected: "UNSAT",
      contractOwner: ["P-22"],
      enforcedBy: ["P-22", "P-39"],
      apply: (w) =>
        referenceResealBind(withLeaf(w, 7, REFERENCE_PAD_NULLIFIER)),
    },
    {
      id: "UM-08c",
      basis: "SV-02",
      mutation: "inactive B09#o != 13, or inactive B12#o != 0",
      expected: "UNSAT",
      contractOwner: ["P-23", "P-24"],
      enforcedBy: ["P-23", "P-24"],
      apply: (w) => referenceResealBind(withLeaf(withLeaf(w, 14, 1n), 15, 1n)),
    },
    {
      id: "UM-08d",
      basis: "SV-02",
      mutation: "active B09#o = EMPTY[0]",
      expected: "UNSAT",
      contractOwner: ["P-23", "P-37"],
      enforcedBy: ["P-23"],
      apply: (w) =>
        referenceResealBind(withLeaf(w, 12, referenceEmptyChain()[0])),
    },
    {
      id: "UM-09",
      basis: "SV-04",
      mutation: "malformed padded suffix: a positive knot after a (0,0) pad",
      expected: "UNSAT",
      contractOwner: ["P-46", "P-57"],
      enforcedBy: ["P-46", "P-57"],
      apply: (w) =>
        referenceResealWitness(
          withOutput(w, 0, {
            tau1: 0n,
            delta1: 0n,
            tau2: 1700000200n,
            delta2: 1n,
          }),
          { rederiveDeliverySecrets: true }
        ),
    },
    {
      id: "UM-10a",
      basis: "SV-02",
      mutation: "non-prefix activity: slot 2 live while slot 1 is inactive",
      expected: "UNSAT",
      contractOwner: ["P-12", "P-13"],
      enforcedBy: ["P-16", "P-22"],
      apply: (w) => {
        const inputs = w.inputs.slice();
        const moved = inputs[0];
        inputs[0] = inputs[1];
        inputs[1] = moved;
        const leaves = w.leaves.slice();
        for (const [lo, hi] of [
          [5, 8],
          [6, 9],
          [7, 10],
        ]) {
          const carry = leaves[lo];
          leaves[lo] = leaves[hi];
          leaves[hi] = carry;
        }
        return referenceResealBind({ ...w, inputs, leaves });
      },
    },
    {
      id: "UM-10b",
      basis: "SV-02",
      mutation: "count mismatch: B06 disagrees with the proved active slots",
      expected: "UNSAT",
      contractOwner: ["P-12", "P-13"],
      enforcedBy: ["P-12"],
      apply: (w) => referenceResealBind(withLeaf(w, 4, 2n)),
    },
    {
      id: "UM-10c",
      basis: "SV-02",
      mutation: "nonzero absent supplied witness cell",
      expected: "UNSAT",
      contractOwner: ["P-16"],
      enforcedBy: ["P-16"],
      apply: (w) => referenceResealBind(withInput(w, 1, { nk: 1n })),
    },
    {
      id: "UM-10d",
      basis: "SV-02",
      mutation: "B14 inconsistent with A / S_eff, and B13a#1 != d",
      expected: "UNSAT",
      contractOwner: ["P-14", "P-15"],
      enforcedBy: ["P-14", "P-15"],
      apply: (w) =>
        referenceResealBind(withLeaf({ ...w, effectLeg: 1 }, 20, 1n)),
    },
    {
      id: "UM-11a",
      basis: "SV-02",
      mutation:
        "delivery split object: r_note_o supplied independently of D_o(7)",
      expected: "UNSAT",
      contractOwner: ["P-53"],
      enforcedBy: ["P-53"],
      apply: (w) =>
        referenceResealWitness(
          withOutput(w, 0, { rNote: mod(w.outputs[0].rNote + 1n) })
        ),
    },
    {
      id: "UM-11b",
      basis: "SV-02",
      mutation:
        "relabelled slot: D_o and B12 computed at a different literal o",
      expected: "UNSAT",
      contractOwner: ["P-52", "P-55"],
      enforcedBy: ["P-52"],
      apply: (w) =>
        referenceResealWitness(withOutput(w, 0, { slotLabel: 2 }), {
          rederiveDeliverySecrets: true,
        }),
    },
    {
      id: "UM-11c",
      basis: "SV-02",
      mutation: "B12#o recomputed over a plaintext detached from CANON_o",
      expected: "UNSAT",
      contractOwner: ["P-54", "P-55"],
      enforcedBy: ["P-54"],
      apply: (w) =>
        referenceResealWitness(
          withOutput(w, 0, {
            plaintext: [
              w.outputs[0].g0 + 1n,
              w.outputs[0].tau1,
              w.outputs[0].delta1,
              w.outputs[0].tau2,
              w.outputs[0].delta2,
              w.outputs[0].dom,
            ],
          })
        ),
    },
    {
      id: "UM-11d",
      basis: "SV-02",
      mutation: "E != x([e]B)",
      expected: "UNSAT",
      contractOwner: ["P-50"],
      enforcedBy: ["P-50"],
      apply: (w) =>
        referenceResealBind(withLeaf(w, 16, mod(w.leaves[16] + 1n))),
    },
    {
      id: "UM-12a",
      basis: "SV-02",
      mutation: "nullifier split object: B07#i presented for another C",
      expected: "UNSAT",
      contractOwner: ["P-38", "P-39"],
      enforcedBy: ["P-39"],
      apply: (w) =>
        referenceResealWitness(
          withInput(w, 0, { nullifierCommitment: w.leaves[6] })
        ),
    },
    {
      id: "UM-12b",
      basis: "SV-02",
      mutation: "original-vs-normalized NF swap: NF over C(N_wlo(theta))",
      expected: "UNSAT",
      contractOwner: ["P-39"],
      enforcedBy: ["P-39"],
      apply: (w) => {
        const s = w.inputs[0];
        const normalized = constructSuccessorSchedule(
          s.g0,
          [
            { tau: s.tau1, delta: s.delta1 },
            { tau: s.tau2, delta: s.delta2 },
          ],
          w.wLo
        );
        if (normalized.outcome !== "SUCCESS_CANONICAL_K2")
          throw new Error("UM-12b: the base opening must normalize");
        const normalizedCommitment = computeLeafCommitment({
          g0: normalized.g0Prime,
          slots: [
            { tau: normalized.slots[0].tau, delta: normalized.slots[0].delta },
            { tau: normalized.slots[1].tau, delta: normalized.slots[1].delta },
          ],
          own: s.own,
          dom: s.dom,
          r: s.rNote,
          nk: s.nk,
        }).leafCommitment;
        return referenceResealWitness(
          withInput(w, 0, { nullifierCommitment: normalizedCommitment })
        );
      },
    },
    {
      id: "UM-12c",
      basis: "SV-02",
      mutation: "NF using a different nk than the one inside C_i's preimage",
      expected: "UNSAT",
      contractOwner: ["P-39"],
      enforcedBy: ["P-39"],
      apply: (w) =>
        referenceResealWitness(
          withInput(w, 0, { nullifierNk: mod(w.inputs[0].nk + 1n) })
        ),
    },
    {
      id: "UM-13a",
      basis: "SV-02",
      mutation: "invalid curve point: P_o off-curve",
      expected: "UNSAT",
      contractOwner: ["P-49"],
      enforcedBy: ["P-49"],
      apply: (w) =>
        referenceResealWitness(
          withOutput(w, 0, { y: mod(w.outputs[0].y + 1n) })
        ),
    },
    {
      id: "UM-13b",
      basis: "SV-02",
      mutation: "wrong subgroup: P_o on-curve but of order 2l",
      expected: "UNSAT",
      contractOwner: ["P-49"],
      enforcedBy: ["P-49"],
      apply: (w) => {
        const shifted = plusOrderTwo({
          x: w.outputs[0].own,
          y: w.outputs[0].y,
        });
        return referenceResealWitness(
          withOutput(w, 0, { own: shifted.x, y: shifted.y })
        );
      },
    },
    {
      id: "UM-13c",
      basis: "SV-02",
      mutation: "identity: P_o = (0, 1) and own = 0",
      expected: "UNSAT",
      contractOwner: ["P-49"],
      enforcedBy: ["P-49"],
      apply: (w) =>
        referenceResealWitness(withOutput(w, 0, { own: 0n, y: 1n })),
    },
    {
      id: "UM-13d",
      basis: "SV-02",
      mutation: "invalid lift: the wrong y branch for a given x",
      expected: "UNSAT",
      contractOwner: ["P-49"],
      enforcedBy: ["P-49"],
      apply: (w) =>
        referenceResealWitness(withOutput(w, 0, { y: mod(-w.outputs[0].y) })),
    },
    {
      id: "UM-13e",
      basis: "SV-02",
      mutation: "ownership mismatch: active own_i != Pub(sk)",
      expected: "UNSAT",
      contractOwner: ["P-40"],
      enforcedBy: ["P-40"],
      apply: (w) =>
        referenceResealWitness(
          withInput(w, 0, { own: referenceOwnFromSecret(REFERENCE_CORPUS_SK2) })
        ),
    },
    {
      id: "UM-13f",
      basis: "SV-02",
      mutation: "fabricated shared point: x(S_o) supplied rather than computed",
      expected: "UNSAT",
      contractOwner: ["P-51"],
      enforcedBy: ["P-51"],
      apply: (w) => {
        const point = referenceDecodeE1(w.outputs[0].own);
        const shared = referenceScalarMultiply(point, w.e);
        return referenceResealWitness(
          withOutput(w, 0, { sharedX: mod(shared.x + 1n) }),
          { rederiveDeliverySecrets: true }
        );
      },
    },
    {
      id: "UM-13g",
      basis: "SV-02",
      mutation: "an unconstrained auxiliary coordinate admits an invalid point",
      expected: "UNSAT",
      contractOwner: ["P-49"],
      enforcedBy: ["P-49"],
      apply: (w) => referenceResealWitness(withOutput(w, 0, { y: 0n })),
    },
    {
      id: "UM-14",
      basis: "OWN_PLAN",
      mutation: "NF_1 = NF_2 at B06 = 2 where strict order is required",
      expected: "UNSAT",
      contractOwner: ["P-45"],
      enforcedBy: ["P-45"],
      apply: () => {
        const base = referenceBuildRelationWitness(DUPLICATE_NULLIFIER_PLAN);
        const inputs = base.inputs.slice();
        inputs[1] = {
          ...inputs[0],
          siblings: inputs[0].siblings.slice(),
          directions: inputs[0].directions.slice(),
        };
        return referenceResealWitness({ ...base, inputs });
      },
    },
    {
      id: "UM-15",
      basis: "SV-14",
      mutation: "descending order NF_1 > NF_2",
      expected: "UNSAT",
      contractOwner: ["P-45"],
      enforcedBy: ["P-45"],
      apply: (w) => {
        const inputs = w.inputs.slice();
        const carry = inputs[0];
        inputs[0] = inputs[1];
        inputs[1] = carry;
        const leaves = w.leaves.slice();
        for (const [lo, hi] of [
          [6, 9],
          [7, 10],
        ]) {
          const held = leaves[lo];
          leaves[lo] = leaves[hi];
          leaves[hi] = held;
        }
        return referenceResealBind({ ...w, inputs, leaves });
      },
    },
    {
      id: "UM-16",
      basis: "SV-14",
      mutation:
        "comparator input out of range: the decomposition is not below r",
      expected: "UNSAT",
      contractOwner: ["P-44"],
      enforcedBy: ["P-44"],
      apply: (w) =>
        withInput(w, 0, {
          comparatorBits: new Array(REFERENCE_RELATION_COMPARATOR_BITS).fill(1),
        }),
    },
    {
      id: "UM-16b",
      basis: "OWN_PLAN",
      mutation: "alternate encoding: the alias a + r accepted as a",
      expected: "UNSAT",
      contractOwner: ["P-44"],
      enforcedBy: ["P-44"],
      apply: () => {
        const base = referenceAliasableBase();
        const slotLeaf = base.slot === 0 ? 7 : 10;
        const alias = referenceAliasBits(base.witness.leaves[slotLeaf]);
        if (alias === null)
          throw new Error("UM-16b: the located base no longer admits an alias");
        return withInput(base.witness, base.slot, { comparatorBits: alias });
      },
    },
    {
      id: "UM-16c",
      basis: "SV-14",
      mutation: "free high bits in a 254-bit decomposition",
      expected: "UNSAT",
      contractOwner: ["P-44"],
      enforcedBy: ["P-44"],
      apply: (w) =>
        withInput(w, 0, {
          comparatorBits: referenceFreeHighBits(w.leaves[7]),
        }),
    },
    {
      id: "UM-16d",
      basis: "SV-14",
      mutation: "comparison disabled while B06 = 2",
      expected: "UNSAT",
      contractOwner: ["P-45"],
      enforcedBy: ["P-45"],
      apply: (w) => ({ ...w, comparisonEnabled: false }),
    },
    {
      id: "UM-17",
      basis: "OWN_PLAN",
      mutation: "accessibility violation: F(q) < 0 at q = w_lo",
      expected: "UNSAT",
      contractOwner: ["P-59"],
      enforcedBy: ["P-59"],
      apply: () => referenceBuildRelationWitness(WLO_ACCESSIBILITY_PLAN),
    },
    {
      id: "UM-17b",
      basis: "OWN_PLAN",
      mutation: "accessibility violation at an active output knot",
      expected: "UNSAT",
      contractOwner: ["P-59"],
      enforcedBy: ["P-59"],
      apply: () => referenceBuildRelationWitness(KNOT_ACCESSIBILITY_PLAN),
    },
    {
      id: "UM-17c",
      basis: "SV-15",
      mutation:
        "omitted output-knot check: a required knot absent from the set",
      expected: "UNSAT",
      contractOwner: ["P-59"],
      enforcedBy: ["P-59"],
      apply: (w) => ({
        ...w,
        breakpoints: [w.wLo, 1700000200n, 1700000300n, 1700000400n],
      }),
    },
    {
      id: "UM-17d",
      basis: "SV-02",
      mutation: "hidden extra knot: a third positive knot in one output leaf",
      expected: "UNSAT",
      contractOwner: ["P-46", "P-57"],
      enforcedBy: [],
      apply: (w) => {
        const outputs = w.outputs.slice();
        outputs[0] = {
          ...outputs[0],
          tau3: 1700000400n,
          delta3: 7n,
        } as unknown as ReferenceRelationOutputWitness;
        return { ...w, outputs };
      },
    },
    {
      id: "UM-17e",
      basis: "OWN_PLAN",
      mutation: "duplicate canonical output timestamps",
      expected: "UNSAT",
      contractOwner: ["P-57"],
      enforcedBy: ["P-46", "P-57"],
      apply: () => referenceBuildRelationWitness(DUPLICATE_TIMESTAMP_PLAN),
    },
    {
      id: "UM-17f",
      basis: "OWN_PLAN",
      mutation: "mature output knot: active output tau <= w_hi",
      expected: "UNSAT",
      contractOwner: ["P-46"],
      enforcedBy: ["P-46", "P-57"],
      apply: () => referenceBuildRelationWitness(MATURE_OUTPUT_KNOT_PLAN),
    },
    {
      id: "UM-18a",
      basis: "OWN_PLAN",
      mutation: "terminal loss while the pointwise law holds",
      expected: "UNSAT",
      contractOwner: ["P-60"],
      enforcedBy: ["P-60"],
      apply: () => referenceBuildRelationWitness(TERMINAL_LOSS_PLAN),
    },
    {
      id: "UM-18b",
      basis: "OWN_PLAN",
      mutation: "acceleration while terminal equality holds",
      expected: "UNSAT",
      contractOwner: ["P-59"],
      enforcedBy: ["P-59"],
      apply: () => referenceBuildRelationWitness(ACCELERATION_PLAN),
    },
    {
      id: "UM-18c",
      basis: "OWN_PLAN",
      mutation: "settlement isolation: S_eff > 0 with a locked active input",
      expected: "UNSAT",
      contractOwner: ["P-61"],
      enforcedBy: ["P-61"],
      apply: () => referenceBuildRelationWitness(SETTLEMENT_ISOLATION_PLAN),
    },
    {
      id: "UM-19",
      basis: "SV-07",
      mutation: "input normalization performed at w_hi",
      expected: "UNSAT",
      contractOwner: ["P-31", "P-41"],
      enforcedBy: ["P-31", "P-41"],
      apply: (w) => {
        const s = w.inputs[0];
        const atWHi = constructSuccessorSchedule(
          s.g0,
          [
            { tau: s.tau1, delta: s.delta1 },
            { tau: s.tau2, delta: s.delta2 },
          ],
          w.wHi
        );
        if (atWHi.outcome !== "SUCCESS_CANONICAL_K2")
          throw new Error("UM-19: the base opening must normalize at w_hi");
        return withInput(w, 0, {
          normalizationEndpoint: w.wHi,
          normalizedOverride: {
            g0: atWHi.g0Prime,
            tau1: atWHi.slots[0].tau,
            delta1: atWHi.slots[0].delta,
            tau2: atWHi.slots[1].tau,
            delta2: atWHi.slots[1].delta,
          },
        });
      },
    },
    {
      id: "UM-20",
      basis: "SV-02",
      mutation: "output canonical-future conditions evaluated at w_lo",
      expected: "UNSAT",
      contractOwner: ["P-32"],
      enforcedBy: ["P-32"],
      apply: (w) => withOutput(w, 0, { futureEndpoint: w.wLo }),
    },
    {
      id: "UM-21",
      basis: "SV-02",
      mutation: "reversed window w_lo > w_hi",
      expected: "UNSAT",
      contractOwner: ["P-30"],
      enforcedBy: ["P-30"],
      apply: (w) =>
        referenceResealBind(
          withLeaf(
            withLeaf({ ...w, wLo: w.wHi, wHi: w.wLo }, 17, w.wHi),
            18,
            w.wLo
          )
        ),
    },
    {
      id: "UM-21b",
      basis: "SV-02",
      mutation: "out-of-u64 endpoint",
      expected: "UNSAT",
      contractOwner: ["P-29"],
      enforcedBy: ["P-29"],
      apply: (w) =>
        referenceResealBind(
          withLeaf({ ...w, wHi: PSR1_V1_V_MAX + 1n }, 18, PSR1_V1_V_MAX + 1n)
        ),
    },
    {
      id: "UM-21c",
      basis: "SV-02",
      mutation:
        "detached endpoint: a span auxiliary untied to the two endpoints",
      expected: "UNSAT",
      contractOwner: ["P-33"],
      enforcedBy: ["P-33"],
      apply: (w) => ({ ...w, span: 1n }),
    },
    {
      id: "UM-22",
      basis: "SV-02",
      mutation: "w_lo and w_hi swapped at N4 child positions 2 and 3",
      expected: "UNSAT",
      contractOwner: ["P-29"],
      enforcedBy: ["P-29"],
      apply: (w) =>
        referenceResealBind(withLeaf(withLeaf(w, 17, w.wHi), 18, w.wLo)),
    },
    {
      id: "UM-23",
      basis: "SV-02",
      mutation: "integer overflow: a leaf terminal value of M + 1",
      expected: "UNSAT",
      contractOwner: ["P-47"],
      enforcedBy: ["P-46", "P-47"],
      apply: (w) =>
        referenceResealWitness(withOutput(w, 0, { g0: PSR1_V1_V_MAX + 1n }), {
          rederiveDeliverySecrets: true,
        }),
    },
    {
      id: "UM-23b",
      basis: "SV-09",
      mutation: "r - 1 treated as a negative amount",
      expected: "UNSAT",
      contractOwner: ["P-58"],
      enforcedBy: ["P-58"],
      apply: (w) =>
        referenceResealBind(withLeaf({ ...w, admitted: R - 1n }, 22, R - 1n)),
    },
    {
      id: "UM-23c",
      basis: "SV-02",
      mutation: "invalid slack: z_q outside [0, 3M]",
      expected: "UNSAT",
      contractOwner: ["P-62"],
      enforcedBy: ["P-59", "P-62"],
      apply: (w) => ({
        ...w,
        slacks: [REFERENCE_RELATION_MAX_ECONOMIC_SIDE + 1n],
      }),
    },
    {
      id: "UM-23d",
      basis: "SV-02",
      mutation: "A = S = 2^63 wrapped sum falsely treated as inactive",
      expected: "UNSAT",
      contractOwner: ["P-14"],
      enforcedBy: ["P-14", "P-19", "P-20"],
      apply: (w) =>
        referenceResealBind(
          withLeaf(
            withLeaf(
              { ...w, admitted: 1n << 63n, settled: 1n << 63n },
              22,
              1n << 63n
            ),
            23,
            1n << 63n
          )
        ),
    },
    {
      id: "UM-24",
      basis: "SV-02",
      mutation: "wrong relation version: B02 != 2",
      expected: "UNSAT",
      contractOwner: ["P-02"],
      enforcedBy: ["P-02"],
      apply: (w) => referenceResealBind(withLeaf(w, 1, 3n)),
    },
    {
      id: "UM-24a",
      basis: "SV-02",
      mutation: "B03 changed at one use only: BIND versus D_o",
      expected: "UNSAT",
      contractOwner: ["P-52"],
      enforcedBy: ["P-52"],
      apply: (w) =>
        referenceResealWitness(
          withOutput(w, 0, {
            context: {
              ...w.outputs[0].context,
              b03: mod(w.outputs[0].context.b03 + 1n),
            },
          }),
          { rederiveDeliverySecrets: true }
        ),
    },
    {
      id: "UM-25",
      basis: "SV-02",
      mutation: "BIND semantic-copy mismatch: a parallel B07#1 leaf",
      expected: "UNSAT",
      contractOwner: ["P-39"],
      enforcedBy: ["P-39"],
      apply: (w) => referenceResealBind(withLeaf(w, 7, mod(w.leaves[7] + 1n))),
    },
    {
      id: "UM-25b",
      basis: "SV-02",
      mutation:
        "arity-4 N4 CONTEXT form, or any altered tag, arity or child order",
      expected: "CONTRACT_VIOLATION",
      contractOwner: ["P-07"],
      enforcedBy: [],
    },
    {
      id: "UM-26",
      basis: "SV-02",
      mutation: "public-input mismatch: N6 != BIND",
      expected: "UNSAT",
      contractOwner: ["P-10"],
      enforcedBy: ["P-10"],
      apply: (w) => ({ ...w, publicBind: mod(w.publicBind + 1n) }),
    },
    {
      id: "UM-26b",
      basis: "SV-02",
      mutation: "a second public input added",
      expected: "CONTRACT_VIOLATION",
      contractOwner: ["P-10"],
      enforcedBy: [],
    },
    {
      id: "UM-27",
      basis: "SV-02",
      mutation: "non-Boolean path direction",
      expected: "UNSAT",
      contractOwner: ["P-38"],
      enforcedBy: ["P-38"],
      apply: (w) => {
        const directions = w.inputs[0].directions.slice();
        directions[0] = 2;
        return referenceResealBind(withInput(w, 0, { directions }));
      },
    },
    {
      id: "UM-28",
      basis: "SV-02",
      mutation: "a live dom outside D_V1",
      expected: "UNSAT",
      contractOwner: ["P-28"],
      enforcedBy: ["P-28", "P-43"],
      apply: (w) => referenceResealWitness(withInput(w, 0, { dom: 2n })),
    },
    {
      id: "UM-29",
      basis: "OWN_PLAN",
      mutation: "live v = 0 on an active slot and a positive output",
      expected: "UNSAT",
      contractOwner: ["P-43", "P-47"],
      enforcedBy: ["P-43", "P-47"],
      apply: () => referenceBuildRelationWitness(ZERO_VALUE_PLAN),
    },
    {
      id: "UM-30",
      basis: "OWN_PLAN",
      mutation: "normalization overflow: the mature fold leaves [0, V_MAX]",
      expected: "UNSAT",
      contractOwner: ["P-41", "P-43"],
      enforcedBy: ["P-41", "P-42", "P-43"],
      apply: () => referenceBuildRelationWitness(NORMALIZATION_WRAP_PLAN),
    },
    {
      id: "UM-31",
      basis: "SV-02",
      mutation:
        "exact-merge request: three surviving positive knots into one leaf",
      expected: "HOST_REFUSAL",
      contractOwner: [],
      enforcedBy: [],
    },
    {
      id: "UM-32",
      basis: "SV-02",
      mutation: "unretained root, or out-of-window inclusion slot s",
      expected: "RUNTIME_REJECTION",
      contractOwner: [],
      enforcedBy: [],
    },
  ]);
