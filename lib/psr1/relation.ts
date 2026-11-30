// PSR-1 Lite V1 — the PRODUCTION composed-relation acceptance evaluator (B09).
//
// `PSR1_RELATION_V1( public: BIND ; private: W )`. This module is the executable
// acceptance model for the composed relation: it decides, for one complete witness
// assignment, whether the conjunction P-01 … P-63 plus the 71 equality edges holds.
// `circuits/PSR1_RELATION_V1.circom` is the NORMATIVE relation; this module and the
// non-production reference evaluator carry the same conjunction in a form the
// repository can execute, exactly as the BIND fold is carried by a production module
// and an independent reference producer.
//
// ONE PUBLIC INPUT, AND ONLY ONE.
//   `nPublic = 1`. The public input is `BIND`, and `BIND = N6`. The 27 statement
//   leaves are externally reconstructible BIND-bound data carried as PRIVATE witness
//   signals; they are NOT public inputs. Relation version, delivery, nullifier,
//   timing and every semantic object bind through BIND and through nothing else.
//
// SAME OBJECT, NEVER A PARALLEL COPY.
//   Every derived value — GS, C, NF, the normalized schedule, D_o(k), r_note, nk,
//   the six ciphertext components, B12, B09, N1..N6 — is COMPUTED HERE from the
//   supplied atoms. Where the witness also supplies the corresponding statement
//   leaf, the leaf is tied to the derived value by an explicit equality edge. A
//   "semantic copy" and a "hashed copy" that can differ is a soundness defect, so
//   the two are compared rather than assumed equal.
//
// TOTAL, NEVER THROWING, NEVER SHORT-CIRCUITING.
//   The subject of this evaluator is an ADVERSARIAL witness. A non-canonical atom, a
//   malformed path, an off-curve point or an out-of-domain scalar is a VERDICT, not
//   an exception: every hashing and group call is guarded, and a value that cannot
//   be derived marks its dependent predicates false instead of unwinding the stack.
//   Every predicate and every edge is evaluated on every witness, in frozen order,
//   with no early return — a witness that already fails P-17 is still measured
//   against P-59, because a suite must be able to see exactly which obligations a
//   mutation broke.
//
// WHAT THIS MODULE DOES NOT PROVE, AND MUST NOT APPEAR TO.
//   Solana execution; nullifier or TID unusedness; the authenticated `Clock` or any
//   chain-time progression; root retention or canonical-writer lineage; actual
//   effect execution, publication or atomic mutation. Those are runtime and chain
//   state obligations. In particular the relation proves that a nullifier is the
//   CORRECT one for the object being spent; it does not, and cannot, prove that the
//   nullifier was never used before.
//
// LAYERING.
//   This module sits above the Layer A primitives and the Layer B semantic modules
//   and reaches NONE of them for an expected value — it consumes their behaviour.
//   It does not import the BIND encoding half: the six-node fold is written out here
//   over the same frozen role tags, and agreement with the other BIND producers is
//   established by comparison in the suites rather than by sharing one implementation.
//   That is the repository's existing independence discipline, not a new one.
//
// NO MOCK PATH. There is no bypass flag, no acceptance shortcut, no placeholder
// verdict and no development-only door anywhere in this file.

import {
  PSR1_V1_V_MAX,
  PSR1_V1_D_V1,
  PSR1_V1_N_OUT,
  PSR1_V1_BN254_FR_MODULUS,
  PSR1_V1_TREE_DEPTH,
  ID_PSR1_CONTRACT_ENCODING_VERSION_V1,
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
  TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
  TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
  TAG_PSR1_RELATION_BIND_FOLD_ROOT,
  TAG_PSR1_RELATION_PAYLOAD_COMMIT,
  CONST_PSR1_V1_SLOT_PAD_COMMITMENT,
  CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
} from "./constants";
import { isCanonicalFr } from "./fr";
import { hFold } from "./hfold";
import { computeLeafCommitment, deriveNullifierIdentity } from "./leaf";
import { constructSuccessorSchedule, ScheduleKnot } from "./schedule";
import { evaluateCandidateClauseValidity } from "./validity";
import { hNode } from "./tree";
import { computePsr1V1EmptyTable } from "./empty_table";
import {
  PSR1_V1_BABYJUBJUB_A,
  PSR1_V1_BABYJUBJUB_D,
  PSR1_V1_BABYJUBJUB_BASE_POINT,
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  PSR1_V1_BABYJUBJUB_IDENTITY,
  PSR1_V1_DELIVERY_PAYLOAD_SELECTORS,
  PSR1_V1_DELIVERY_SELECTOR_R,
  PSR1_V1_DELIVERY_SELECTOR_NK,
  psr1V1DeliveryMask,
  Psr1V1DeliveryPoint,
  Psr1V1DeliveryPublicContext,
} from "./delivery";

// ── Frozen numerals ───────────────────────────────────────────────────────────
//
// Every numeral below is IMPORTED or DERIVED from an imported one. This module
// allocates no identity numeral, declares no curve constant and introduces no second
// declaration site for a value that already has one.

const R = PSR1_V1_BN254_FR_MODULUS;
const M = PSR1_V1_V_MAX;
const L = PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER;

/** `N_IN = 2`. The input-slot arity of the composed relation. */
export const PSR1_V1_RELATION_N_IN = 2;

/** `N_OUT = 2`, consumed from the Layer A closure rather than redeclared. */
export const PSR1_V1_RELATION_N_OUT = PSR1_V1_N_OUT;

/** `N_DOMAIN = 1`. One effect leg. */
export const PSR1_V1_RELATION_N_DOMAIN = 1;

/** `K = 2` knot slots per opening. Carried by the fixed-width slot tuples. */
export const PSR1_V1_RELATION_K = 2;

/** `nPublic = 1`. The single public input is `BIND`, and `BIND = N6`. */
export const PSR1_V1_RELATION_NPUBLIC = 1;

/** The name of the one public input. */
export const PSR1_V1_RELATION_PUBLIC_INPUT_NAME = "BIND";

/** 27 physical `Fr` statement leaves; 26 logical fields; `w_B11 = 1`. */
export const PSR1_V1_RELATION_PHYSICAL_LEAF_COUNT = 27;
export const PSR1_V1_RELATION_LOGICAL_FIELD_COUNT = 26;

/** The six node arities INCLUDING the role tag, and their Poseidon state widths. */
export const PSR1_V1_RELATION_NODE_ARITIES: readonly number[] = Object.freeze([
  5, 8, 6, 5, 8, 6,
]);
export const PSR1_V1_RELATION_NODE_WIDTHS: readonly number[] = Object.freeze([
  6, 9, 7, 6, 9, 7,
]);

/**
 * `CONSERVATION_BOUND_BITS = 66`.
 *
 * `3M < 2^66` and `6M < 2^67 < r`. Both economic sides, every slack and every
 * evaluated `G` sum live in `[0, 3M]`, so `|L - R| <= 3M < r` and field equality
 * forces ordinary integer equality; with a slack, `|L + z - R| <= 6M < r`.
 */
export const PSR1_V1_RELATION_CONSERVATION_BOUND_BITS = 66;

/** `3M` — the maximum value either economic side or a slack may take. */
export const PSR1_V1_RELATION_MAX_ECONOMIC_SIDE = 3n * PSR1_V1_V_MAX;

/** The comparator bit width. `2^253 < r < 2^254`. */
export const PSR1_V1_RELATION_COMPARATOR_BITS = 254;

/** `EMPTY[0] = H(CS-02, 0, 0, 0, 0, 0)`, recomputed from the frozen recurrence. */
function emptyLeafDigest(): bigint | null {
  try {
    return computePsr1V1EmptyTable()[0];
  } catch {
    return null;
  }
}

/**
 * The 27 physical leaf symbols in frozen bottom-up positional order.
 *
 * Written out here because this module assembles the statement vector positionally.
 * It is compared element by element against the other BIND producers in the suites.
 */
export const PSR1_V1_RELATION_LEAF_ORDER: readonly string[] = Object.freeze([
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

/** Positional indices into the 27-leaf statement vector, by symbol. */
const LEAF = Object.freeze({
  B01: 0,
  B02: 1,
  B03: 2,
  B04: 3,
  B06: 4,
  B05a1: 5,
  B05b1: 6,
  B071: 7,
  B05a2: 8,
  B05b2: 9,
  B072: 10,
  B08: 11,
  B091: 12,
  B121: 13,
  B092: 14,
  B122: 15,
  B11: 16,
  WLO: 17,
  WHI: 18,
  B21: 19,
  B14: 20,
  B13a1: 21,
  B13b1: 22,
  B13c1: 23,
  B161: 24,
  B17: 25,
  B18: 26,
});

// ── The numbered predicates ───────────────────────────────────────────────────

/** P-01 … P-63, in frozen order. The relation is exactly their conjunction plus §20. */
export const PSR1_V1_RELATION_PREDICATE_IDS = Object.freeze([
  "P-01",
  "P-02",
  "P-03",
  "P-04",
  "P-05",
  "P-06",
  "P-07",
  "P-08",
  "P-09",
  "P-10",
  "P-11",
  "P-12",
  "P-13",
  "P-14",
  "P-15",
  "P-16",
  "P-17",
  "P-18",
  "P-19",
  "P-20",
  "P-21",
  "P-22",
  "P-23",
  "P-24",
  "P-25",
  "P-26",
  "P-27",
  "P-28",
  "P-29",
  "P-30",
  "P-31",
  "P-32",
  "P-33",
  "P-34",
  "P-35",
  "P-36",
  "P-37",
  "P-38",
  "P-39",
  "P-40",
  "P-41",
  "P-42",
  "P-43",
  "P-44",
  "P-45",
  "P-46",
  "P-47",
  "P-48",
  "P-49",
  "P-50",
  "P-51",
  "P-52",
  "P-53",
  "P-54",
  "P-55",
  "P-56",
  "P-57",
  "P-58",
  "P-59",
  "P-60",
  "P-61",
  "P-62",
  "P-63",
] as const);

export type Psr1V1RelationPredicateId =
  (typeof PSR1_V1_RELATION_PREDICATE_IDS)[number];

/** The two equality-edge classes of the composed-relation equality map. */
export type Psr1V1RelationEdgeClass =
  | "DIRECT_SIGNAL_REUSE"
  | "EXPLICIT_EQUALITY_CONSTRAINT";

export interface Psr1V1RelationEdgeSpec {
  readonly id: string;
  readonly section: "GLOBAL" | "INPUT" | "OUTPUT" | "BIND" | "CONTEXT";
  readonly edgeClass: Psr1V1RelationEdgeClass | "STRUCTURAL";
  readonly statement: string;
}

/**
 * `B09_COMPOSED_RELATION_EQUALITY_MAP` — all 71 classified edges.
 *
 * `DIRECT_SIGNAL_REUSE` is the preferred class and is what the circuit uses: the
 * identical signal is wired into both consumers, so divergence is structurally
 * impossible. A host function has no signal graph, so an edge of that class is
 * carried here as an IDENTITY CHECK against the single derived signal — the accepted
 * witness language is the same, and the check is live rather than assumed.
 */
export const PSR1_V1_RELATION_EQUALITY_MAP: readonly Psr1V1RelationEdgeSpec[] =
  Object.freeze([
    {
      id: "EQ-G01",
      section: "GLOBAL",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "contract_version = B01 = 1 at N1 and at every D_o",
    },
    {
      id: "EQ-G02",
      section: "GLOBAL",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "relation_version = B02 = 2 at N1 and at every D_o",
    },
    {
      id: "EQ-G03",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "deployment = B03 at N1 and at every D_o",
    },
    {
      id: "EQ-G04",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "chain = B04 at N1 and at every D_o",
    },
    {
      id: "EQ-G05",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "input_endpoint = same B20.w_lo everywhere and at N4",
    },
    {
      id: "EQ-G06",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "output_endpoint = same B20.w_hi everywhere and at N4",
    },
    {
      id: "EQ-G07",
      section: "GLOBAL",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "a[i] = (i <= B06), p[o] = (o <= B08)",
    },
    {
      id: "EQ-G08",
      section: "GLOBAL",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "d = B14 = (A > 0 OR S_eff > 0)",
    },
    {
      id: "EQ-G09",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "A = same B13b#1 ; S_eff = same B13c#1",
    },
    {
      id: "EQ-G10",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "Q = [same e]B ; E = same Q.x = same B11",
    },
    {
      id: "EQ-G11",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "common_owner = x([same sk]B), only when B06 > 0",
    },
    {
      id: "EQ-G12",
      section: "GLOBAL",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "B13a#1 = same d",
    },
    {
      id: "EQ-G13",
      section: "GLOBAL",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "B21 is one signal at N4 with B21 in [1, M]",
    },
    {
      id: "EQ-I01",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "GS_raw = H(9, same RAW[0..4])",
    },
    {
      id: "EQ-I02",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "C_i = H(10, same GS_raw, same own, dom, r_note, nk)",
    },
    {
      id: "EQ-I03",
      section: "INPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "C_i != EMPTY[0]",
    },
    {
      id: "EQ-I04",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "membership.leaf = same C_i",
    },
    {
      id: "EQ-I05",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "membership.siblings / directions = same 18 Fr / 18 Booleans",
    },
    {
      id: "EQ-I06",
      section: "INPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "membership.result = same B05b#i",
    },
    {
      id: "EQ-I07",
      section: "INPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "root_scope = same B05a#i",
    },
    {
      id: "EQ-I08",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "NF_i = H(11, same RAW.nk, same C_i)",
    },
    {
      id: "EQ-I09",
      section: "INPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "order.NF[i] = same NF_i = same B07#i",
    },
    {
      id: "EQ-I10",
      section: "INPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "RAW.own = same common_owner = Pub(same sk)",
    },
    {
      id: "EQ-I11",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "NORM.schedule = N_(same B20.w_lo)(same RAW[0..4])",
    },
    {
      id: "EQ-I12",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "NORM.own / dom / r_note / nk = same RAW atoms",
    },
    {
      id: "EQ-I13",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "input_validity.schedule = same NORM.schedule",
    },
    {
      id: "EQ-I14",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "input_validity.dom = domain_policy.input[i] = same NORM.dom",
    },
    {
      id: "EQ-I15",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "economic.input[i] = G(same NORM.schedule)",
    },
    {
      id: "EQ-I16",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "terminal.input[i] = v(same NORM.schedule)",
    },
    {
      id: "EQ-I17",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "settlement.input[i] = Lambda(same NORM.schedule, same w_lo)",
    },
    {
      id: "EQ-I18",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "BIND.input_tuple[i] = (same B05a#i, B05b#i, B07#i)",
    },
    {
      id: "EQ-I19",
      section: "INPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "BIND.input_count = same B06",
    },
    {
      id: "EQ-O01",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "output_validity.schedule = same CANON[0..4] at same w_hi",
    },
    {
      id: "EQ-O02",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "v(same CANON[0..4]) > 0",
    },
    {
      id: "EQ-O03",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "domain_policy.output[o] = same CANON.dom = 1",
    },
    {
      id: "EQ-O04",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "P_o = (same CANON.own, y_o) ; VALID_OWN(same P_o)",
    },
    {
      id: "EQ-O05",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "S_o = [same e](same P_o)",
    },
    {
      id: "EQ-O06",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement:
        "D_o(k) = H(16, literal k, same S_o.x, same E, literal o, same B01..B04)",
    },
    {
      id: "EQ-O07",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "CANON.r_note = same D_o(7)",
    },
    {
      id: "EQ-O08",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "CANON.nk = same D_o(8)",
    },
    {
      id: "EQ-O09",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "GS_o = H(9, same CANON[0..4])",
    },
    {
      id: "EQ-O10",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "C_o = H(10, same GS_o, same CANON.own/dom/r_note/nk)",
    },
    {
      id: "EQ-O11",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "B09#o = same C_o",
    },
    {
      id: "EQ-O12",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "m[0..4] = same CANON schedule atoms ; m[6] = same CANON.dom",
    },
    {
      id: "EQ-O13",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "c[o,k] = same m[k] + same D_o(k) mod r, k in {0,1,2,3,4,6}",
    },
    {
      id: "EQ-O14",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "B12#o = H(24, literal o, same c[o,0..4], same c[o,6])",
    },
    {
      id: "EQ-O15",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "economic.output[o] = G(same CANON[0..4])",
    },
    {
      id: "EQ-O16",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "terminal.output[o] = v(same CANON[0..4])",
    },
    {
      id: "EQ-O17",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "BIND.output_tuple[o] = (same B09#o, same B12#o)",
    },
    {
      id: "EQ-O18",
      section: "OUTPUT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "BIND.output_count = same B08",
    },
    {
      id: "EQ-O19",
      section: "OUTPUT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "slot_in_D = slot_in_B12 = physical_BIND_position = literal o",
    },
    {
      id: "EQ-B01",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "N1 exactly as the frozen topology",
    },
    {
      id: "EQ-B02",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "N2 exactly as the frozen topology",
    },
    {
      id: "EQ-B03",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "N3 exactly as the frozen topology",
    },
    {
      id: "EQ-B04",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "N4 exactly as the frozen topology",
    },
    {
      id: "EQ-B05",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "N5 exactly as the frozen topology",
    },
    {
      id: "EQ-B06",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "N6 exactly as the frozen topology",
    },
    {
      id: "EQ-B07",
      section: "BIND",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "public.BIND = same N6",
    },
    {
      id: "EQ-B08",
      section: "BIND",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "B17 / B18 are the same externally reconstructed Fr leaves",
    },
    {
      id: "EQ-B09",
      section: "BIND",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement:
        "inactive positions carry the exact literals; no inactive object reaches active semantics",
    },
    {
      id: "EQ-B10",
      section: "BIND",
      edgeClass: "STRUCTURAL",
      statement:
        "physical_leaves = 27, logical_fields = 26, arities (5,8,6,5,8,6), widths (6,9,7,6,9,7)",
    },
    {
      id: "EQ-T01",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement:
        "the w_lo signal at N4 IS the one in N_wlo, ORD and the first economic check",
    },
    {
      id: "EQ-T02",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "the w_hi signal at N4 IS the one gating every output tau",
    },
    {
      id: "EQ-T03",
      section: "CONTEXT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement:
        "optional span + w_lo = w_hi ties any span auxiliary to the same endpoints",
    },
    {
      id: "EQ-C01",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement:
        "B06 at N2 IS the count used by every input mask and the comparator enable",
    },
    {
      id: "EQ-C02",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "B08 at N3 IS the count used by every output mask",
    },
    {
      id: "EQ-C03",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "B14 at N5 IS d in every effect-leg gate",
    },
    {
      id: "EQ-E01",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement: "B13b#1 at N5 IS A in both economic laws",
    },
    {
      id: "EQ-E02",
      section: "CONTEXT",
      edgeClass: "DIRECT_SIGNAL_REUSE",
      statement:
        "B13c#1 at N5 IS S_eff in both economic laws and in settlement isolation",
    },
    {
      id: "EQ-E03",
      section: "CONTEXT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement: "B16#1 at N5 is the interface identity gated by P-21 / P-26",
    },
    {
      id: "EQ-R01",
      section: "CONTEXT",
      edgeClass: "EXPLICIT_EQUALITY_CONSTRAINT",
      statement:
        "any duplicate range-check signal is tied to the original value it bounds",
    },
  ]);

/** The 71 equality-edge identifiers, in frozen order. */
export const PSR1_V1_RELATION_EDGE_IDS: readonly string[] = Object.freeze(
  PSR1_V1_RELATION_EQUALITY_MAP.map((e) => e.id)
);

// ── The witness language ──────────────────────────────────────────────────────

/** The four identity / context fields a `D_o(k)` transcript consumes. */
export interface Psr1V1RelationContext {
  readonly b01: bigint;
  readonly b02: bigint;
  readonly b03: bigint;
  readonly b04: bigint;
}

/**
 * One input slot's supplied witness: the nine raw atoms, the depth-18 path, and the
 * optional auxiliary cells whose only purpose is to let a mutation be EXPRESSED.
 *
 * Every optional cell is DEFINED by an equality the relation enforces. When absent,
 * the relation uses the value that equality forces, so an honest prover never needs
 * to supply one and a dishonest one gains nothing by doing so.
 */
export interface Psr1V1RelationInputWitness {
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly own: bigint;
  readonly dom: bigint;
  readonly rNote: bigint;
  readonly nk: bigint;
  /** 18 siblings, leaf-to-root. */
  readonly siblings: readonly bigint[];
  /** 18 direction bits, leaf-to-root; 0 = current node is the LEFT child. */
  readonly directions: readonly number[];
  /** The endpoint this slot normalizes at. Must be `w_lo` (P-31). */
  readonly normalizationEndpoint?: bigint;
  /** A claimed normalized schedule. Must equal `N_{w_lo}(raw)` (P-41). */
  readonly normalizedOverride?: {
    readonly g0: bigint;
    readonly tau1: bigint;
    readonly delta1: bigint;
    readonly tau2: bigint;
    readonly delta2: bigint;
  };
  /** The `nk` fed to `NF`. Must be the SAME atom as `nk` (P-39). */
  readonly nullifierNk?: bigint;
  /** The `C` fed to `NF`. Must be the SAME commitment proved in the tree (P-39). */
  readonly nullifierCommitment?: bigint;
  /** The owner secret this slot claims. Must be the ONE common `sk` (P-40). */
  readonly ownerSecret?: bigint;
  /** A 254-bit decomposition of this slot's `NF`. Defined by P-44. */
  readonly comparatorBits?: readonly number[];
}

/** One output slot's supplied witness: the canonical opening plus delivery context. */
export interface Psr1V1RelationOutputWitness {
  /** The literal `o` used in `D_o` and in `B12#o`. Must be the BIND position (EQ-O19). */
  readonly slotLabel: number;
  readonly g0: bigint;
  readonly tau1: bigint;
  readonly delta1: bigint;
  readonly tau2: bigint;
  readonly delta2: bigint;
  readonly own: bigint;
  /** The recipient lift `y_o`. Together with `own` it is `P_o`. */
  readonly y: bigint;
  readonly dom: bigint;
  /** Supplied `r_note_o`. Must equal `D_o(7)` (P-53). */
  readonly rNote: bigint;
  /** Supplied `nk_o`. Must equal `D_o(8)` (P-53). */
  readonly nk: bigint;
  /** The `E` this slot's `D_o` consumes. Must be `x([e]B)` (P-50). */
  readonly ephemeralPublic: bigint;
  /** The `B01..B04` this slot's `D_o` consumes. Must be the BIND leaves (EQ-G01..G04). */
  readonly context: Psr1V1RelationContext;
  /** The endpoint the output conditions use. Must be `w_hi` (P-32). */
  readonly futureEndpoint?: bigint;
  /** A claimed `x(S_o)`. Must be `x([e]P_o)` (P-51). */
  readonly sharedX?: bigint;
  /** A claimed plaintext `m` in selector order 0,1,2,3,4,6. Must be `CANON` (P-54). */
  readonly plaintext?: readonly bigint[];
}

/** The complete private witness `W` plus the one public input. */
export interface Psr1V1RelationWitness {
  /** The single public input. */
  readonly publicBind: bigint;
  /** The 27 supplied statement leaves, in the frozen physical order. */
  readonly leaves: readonly bigint[];
  /** `B06` — the active input count. */
  readonly nInActive: number;
  /** `B08` — the positive output count. */
  readonly nOutPos: number;
  /** `B14` — the effect-leg mask. */
  readonly effectLeg: number;
  /** `A` — gross admission. Bound at `B13b#1`. */
  readonly admitted: bigint;
  /** `S_eff` — gross settlement. Bound at `B13c#1`. */
  readonly settled: bigint;
  /** `B16#1` — the interface identity. */
  readonly interfaceId: bigint;
  /** `B13a#1` — the domain-leg identifier. */
  readonly legDomain: bigint;
  /** The two ordered `u64` endpoints. */
  readonly wLo: bigint;
  readonly wHi: bigint;
  /** `B21` — the destination shard. Nonzero even with no outputs. */
  readonly b21: bigint;
  /** `B17` / `B18` — opaque canonical `Fr` effect material. */
  readonly b17: bigint;
  readonly b18: bigint;
  /** The one common owner secret. `0` exactly when `B06 = 0`. */
  readonly sk: bigint;
  /** The one ephemeral scalar. Present unconditionally. */
  readonly e: bigint;
  readonly inputs: readonly Psr1V1RelationInputWitness[];
  readonly outputs: readonly Psr1V1RelationOutputWitness[];
  /** An optional span auxiliary. Defined by `span + w_lo = w_hi` (P-33). */
  readonly span?: bigint;
  /** A host-supplied accessibility check set. It may not omit a required knot. */
  readonly breakpoints?: readonly bigint[];
  /** Optional slacks, one per evaluated breakpoint, each `z_q = R(q) - L(q)`. */
  readonly slacks?: readonly bigint[];
  /** Whether the nullifier comparison is enabled. Defined by `B06 = 2` (P-45). */
  readonly comparisonEnabled?: boolean;
}

// ── Refusal identity ──────────────────────────────────────────────────────────

/**
 * A witness that is not even shaped like a witness carries no per-predicate verdict.
 *
 * `WITNESS_SHAPE` means a fixed-width vector had the wrong width — 27 leaves, two
 * input slots, two output slots, 18 siblings, 18 directions, 254 comparator bits.
 * The widths are the frozen representability bound: a third knot in one leaf is not
 * a rejected value, it is unrepresentable, and this is the refusal that says so.
 *
 * `WITNESS_DOMAIN` means a cell was not of its declared JavaScript type. Neither is
 * a protocol verdict and neither carries clause meaning.
 */
export type Psr1V1RelationSchemaRefusal = "WITNESS_SHAPE" | "WITNESS_DOMAIN";

/** One input slot's derived semantic objects. */
export interface Psr1V1RelationInputDerivation {
  readonly active: boolean;
  readonly gsRaw: bigint | null;
  readonly commitment: bigint | null;
  readonly nullifier: bigint | null;
  readonly membershipRoot: bigint | null;
  readonly normalized: {
    readonly g0: bigint;
    readonly tau1: bigint;
    readonly delta1: bigint;
    readonly tau2: bigint;
    readonly delta2: bigint;
  } | null;
  readonly terminalValue: bigint | null;
  readonly ownerPublic: bigint | null;
}

/** One output slot's derived semantic objects. */
export interface Psr1V1RelationOutputDerivation {
  readonly positive: boolean;
  readonly point: Psr1V1DeliveryPoint | null;
  readonly sharedX: bigint | null;
  readonly transcript: readonly bigint[] | null;
  readonly rNote: bigint | null;
  readonly nk: bigint | null;
  readonly ciphertext: readonly bigint[] | null;
  readonly payloadCommitment: bigint | null;
  readonly gs: bigint | null;
  readonly commitment: bigint | null;
  readonly terminalValue: bigint | null;
}

/** The full evaluation of one witness against `COMPLETE-RELATION-V1`. */
export interface Psr1V1RelationEvaluation {
  /** `true` exactly when every predicate and every equality edge holds. */
  readonly satisfied: boolean;
  /** Non-null when the witness was not shaped like a witness at all. */
  readonly schemaRefusal: Psr1V1RelationSchemaRefusal | null;
  readonly predicates: Readonly<Record<Psr1V1RelationPredicateId, boolean>>;
  readonly edges: Readonly<Record<string, boolean>>;
  /** Every failed predicate id, in frozen order. Acceptance is their conjunction. */
  readonly failed: readonly string[];
  /** Every failed equality-edge id, in frozen order. A view, never a separate rule. */
  readonly failedEdges: readonly string[];
  readonly n1: bigint | null;
  readonly n2: bigint | null;
  readonly n3: bigint | null;
  readonly n4: bigint | null;
  readonly n5: bigint | null;
  readonly n6: bigint | null;
  readonly bind: bigint | null;
  readonly orderedLeaves: readonly bigint[] | null;
  /** The accessibility check set `Q`, ascending. */
  readonly breakpoints: readonly bigint[];
  readonly ephemeralPublic: bigint | null;
  readonly ownerPublic: bigint | null;
  readonly inputs: readonly Psr1V1RelationInputDerivation[];
  readonly outputs: readonly Psr1V1RelationOutputDerivation[];
}

// ── Total primitives ──────────────────────────────────────────────────────────
//
// Each returns `null` on refusal instead of throwing. The subject is adversarial
// data, so an unwound stack would be a missing verdict rather than a safe default.

function safeFold(tag: bigint, children: readonly bigint[]): bigint | null {
  try {
    return hFold(tag, children);
  } catch {
    return null;
  }
}

/** `true` iff `x` is a canonical `Fr` whose integer value is also a `u64`. */
function isU64(x: bigint): boolean {
  return typeof x === "bigint" && x >= 0n && x <= M;
}

function inRange(x: bigint, lo: bigint, hi: bigint): boolean {
  return typeof x === "bigint" && x >= lo && x <= hi;
}

function isBit(b: number): boolean {
  return b === 0 || b === 1;
}

/** `true` iff `s` is a canonical group scalar in `[1, l-1]`. */
function isGroupScalar(s: bigint): boolean {
  return typeof s === "bigint" && s >= 1n && s <= L - 1n;
}

function frAdd(a: bigint, b: bigint): bigint {
  const s = (a + b) % R;
  return s < 0n ? s + R : s;
}

function frMul(a: bigint, b: bigint): bigint {
  const s = (a * b) % R;
  return s < 0n ? s + R : s;
}

function frSub(a: bigint, b: bigint): bigint {
  const s = (a - b) % R;
  return s < 0n ? s + R : s;
}

/** Modular inverse by the extended Euclidean algorithm. `null` for a zero input. */
function frInverse(a: bigint): bigint | null {
  let t = 0n;
  let newT = 1n;
  let r = R;
  let newR = ((a % R) + R) % R;
  if (newR === 0n) return null;
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) return null;
  return ((t % R) + R) % R;
}

// ── Baby Jubjub, in projective coordinates ────────────────────────────────────
//
// THE HYPOTHESES ARE PROVED BEFORE THE GADGET IS USED, NEVER BY IT.
//
//   `a = 168700` is a square in F_r and `d = 168696` is a non-square. The twisted
//   Edwards addition law is therefore COMPLETE on the curve: its denominators
//   `1 ± d x1 x2 y1 y2` never vanish for curve points, so there is no exceptional
//   case, no branch, and no valid point is excluded to avoid one.
//
//   Completeness holds FOR CURVE POINTS. Every call site below therefore proves the
//   curve equation for its operand FIRST, by evaluating the curve equation itself
//   over the fixed parameters — never by asking a multiplication gadget whether it
//   liked the input. A subgroup test performed with a gadget whose own correctness
//   precondition is subgroup membership would be circular, and no such test is made
//   here: `[l]P = O` is computed by ordinary group multiplication with the LITERAL
//   subgroup order, on a point already proved to be on the curve.
//
//   Projective coordinates are an arithmetic representation, not a semantic choice:
//   `(X : Y : Z)` denotes `(X/Z, Y/Z)`, the one inversion happens at the end, and
//   two representations of the same point compare equal after normalization.

interface ProjectivePoint {
  readonly X: bigint;
  readonly Y: bigint;
  readonly Z: bigint;
}

const A_COEFF = PSR1_V1_BABYJUBJUB_A;
const D_COEFF = PSR1_V1_BABYJUBJUB_D;

const PROJECTIVE_IDENTITY: ProjectivePoint = Object.freeze({
  X: PSR1_V1_BABYJUBJUB_IDENTITY.x,
  Y: PSR1_V1_BABYJUBJUB_IDENTITY.y,
  Z: 1n,
});

function toProjective(p: Psr1V1DeliveryPoint): ProjectivePoint {
  return { X: p.x, Y: p.y, Z: 1n };
}

function fromProjective(p: ProjectivePoint): Psr1V1DeliveryPoint | null {
  const zInv = frInverse(p.Z);
  if (zInv === null) return null;
  return { x: frMul(p.X, zInv), y: frMul(p.Y, zInv) };
}

/** `add-2008-bbjlp` — the complete twisted Edwards projective addition. */
function projectiveAdd(
  p1: ProjectivePoint,
  p2: ProjectivePoint
): ProjectivePoint {
  const a = frMul(p1.Z, p2.Z);
  const b = frMul(a, a);
  const c = frMul(p1.X, p2.X);
  const d = frMul(p1.Y, p2.Y);
  const e = frMul(frMul(D_COEFF, c), d);
  const f = frSub(b, e);
  const g = frAdd(b, e);
  const inner = frSub(frSub(frMul(frAdd(p1.X, p1.Y), frAdd(p2.X, p2.Y)), c), d);
  return {
    X: frMul(frMul(a, f), inner),
    Y: frMul(frMul(a, g), frSub(d, frMul(A_COEFF, c))),
    Z: frMul(f, g),
  };
}

/** `dbl-2008-bbjlp` — the complete twisted Edwards projective doubling. */
function projectiveDouble(p: ProjectivePoint): ProjectivePoint {
  const b = frMul(frAdd(p.X, p.Y), frAdd(p.X, p.Y));
  const c = frMul(p.X, p.X);
  const d = frMul(p.Y, p.Y);
  const e = frMul(A_COEFF, c);
  const f = frAdd(e, d);
  const h = frMul(p.Z, p.Z);
  const j = frSub(f, frAdd(h, h));
  return {
    X: frMul(frSub(frSub(b, c), d), j),
    Y: frMul(f, frSub(e, d)),
    Z: frMul(f, j),
  };
}

/** `[k]P`, most-significant bit first. `k >= 0`. */
function projectiveScalarMultiply(
  p: ProjectivePoint,
  k: bigint
): ProjectivePoint {
  if (k <= 0n) return PROJECTIVE_IDENTITY;
  let acc = PROJECTIVE_IDENTITY;
  const bits = k.toString(2);
  for (const ch of bits) {
    acc = projectiveDouble(acc);
    if (ch === "1") acc = projectiveAdd(acc, p);
  }
  return acc;
}

/** `[k]P` as affine coordinates, or `null` when the operand is unusable. */
function scalarMultiplyAffine(
  p: Psr1V1DeliveryPoint,
  k: bigint
): Psr1V1DeliveryPoint | null {
  return fromProjective(projectiveScalarMultiply(toProjective(p), k));
}

/** Conjunct 2 — the curve equation, evaluated over the fixed parameters. */
function isOnCurve(p: Psr1V1DeliveryPoint): boolean {
  const x2 = frMul(p.x, p.x);
  const y2 = frMul(p.y, p.y);
  const lhs = frAdd(frMul(A_COEFF, x2), y2);
  const rhs = frAdd(1n, frMul(frMul(D_COEFF, x2), y2));
  return lhs === rhs;
}

/** Conjunct 3 — `[l]P = O`, by group multiplication with the literal `l`. */
function isInPrimeOrderSubgroup(p: Psr1V1DeliveryPoint): boolean {
  const q = scalarMultiplyAffine(p, L);
  if (q === null) return false;
  return (
    q.x === PSR1_V1_BABYJUBJUB_IDENTITY.x &&
    q.y === PSR1_V1_BABYJUBJUB_IDENTITY.y
  );
}

/** The five conjuncts of `VALID_OWN(P_o)`, each reported separately. */
export interface Psr1V1RelationValidOwn {
  /** 1 — both coordinates are canonical `Fr`. */
  readonly canonical: boolean;
  /** 2 — the point satisfies the curve equation. */
  readonly onCurve: boolean;
  /** 3 — `[l]P = O`, on a point already proved to be on the curve. */
  readonly subgroup: boolean;
  /** 4 — `P != O` and `own != 0`, which also excludes the order-2 point `(0,-1)`. */
  readonly nonIdentity: boolean;
  /** 5 — the unique lift: `x` is injective on the prime-order subgroup. */
  readonly uniqueLift: boolean;
  readonly holds: boolean;
}

/**
 * `VALID_OWN(P_o)` — the independent, non-circular conjunction.
 *
 * Each conjunct states its own hypothesis and proves it from fixed verified
 * parameters or from a conjunct already established. Conjunct 3 runs only after
 * conjunct 2, because the completeness argument for the addition law is about curve
 * points; conjunct 5 runs only after 2, 3 and 4, because the injectivity of `x` is a
 * statement about the odd-order subgroup.
 *
 * Conjunct 5 is not a sign convention. For `P = (x, y)` the other same-`x` lift is
 * `(x, -y) = -P + T` with `T = (0, -1)` of order two; `T` lies outside the odd-order
 * subgroup, so the other lift cannot also belong to it. The valid lift is therefore
 * unique, and the check is that the supplied `y` is the one whose point passes
 * conjuncts 2, 3 and 4 — never that it matches a stored parity bit.
 */
export function psr1V1RelationValidOwn(
  own: bigint,
  y: bigint
): Psr1V1RelationValidOwn {
  const canonical = isCanonicalFr(own) && isCanonicalFr(y);
  const point: Psr1V1DeliveryPoint = { x: own, y };
  const onCurve = canonical && isOnCurve(point);
  const subgroup = onCurve && isInPrimeOrderSubgroup(point);
  const nonIdentity =
    canonical &&
    own !== 0n &&
    !(
      own === PSR1_V1_BABYJUBJUB_IDENTITY.x &&
      y === PSR1_V1_BABYJUBJUB_IDENTITY.y
    );
  // The complementary lift is (x, r - y). It is on the curve whenever this one is,
  // so the selection is made by the subgroup and nonidentity conjuncts, which is the
  // injectivity argument executed rather than asserted.
  const otherLift: Psr1V1DeliveryPoint = { x: own, y: frSub(0n, y) };
  const uniqueLift =
    onCurve &&
    subgroup &&
    nonIdentity &&
    !(
      isOnCurve(otherLift) &&
      isInPrimeOrderSubgroup(otherLift) &&
      !(
        otherLift.x === PSR1_V1_BABYJUBJUB_IDENTITY.x &&
        otherLift.y === PSR1_V1_BABYJUBJUB_IDENTITY.y
      ) &&
      otherLift.y !== y
    );
  return {
    canonical,
    onCurve,
    subgroup,
    nonIdentity,
    uniqueLift,
    holds: canonical && onCurve && subgroup && nonIdentity && uniqueLift,
  };
}

/** `Pub(sk) = x([sk]B)`, over the prime-order base point. */
function publicFromSecret(sk: bigint): bigint | null {
  if (!isGroupScalar(sk)) return null;
  const p = scalarMultiplyAffine(PSR1_V1_BABYJUBJUB_BASE_POINT, sk);
  return p === null ? null : p.x;
}

// ── The comparator ────────────────────────────────────────────────────────────

/**
 * The canonical 254-bit decomposition of one `Fr`, or `null` when it does not exist.
 *
 * `Num2Bits(254)` alone is insufficient: it admits the alias `a + r` whenever both
 * representations fit in 254 bits. The definition carried here is therefore BOTH
 * halves — the bits recompose to the value IN `Fr`, AND their ordinary integer sum
 * is strictly below `r`. The second half is what rejects the alias.
 */
function canonicalBits(value: bigint): readonly number[] | null {
  if (!isCanonicalFr(value)) return null;
  const bits: number[] = new Array(PSR1_V1_RELATION_COMPARATOR_BITS);
  for (let i = 0; i < PSR1_V1_RELATION_COMPARATOR_BITS; i += 1)
    bits[i] = Number((value >> BigInt(i)) & 1n);
  return bits;
}

/** The integer a bit vector denotes, without any modular reduction. */
function integerFromBits(bits: readonly number[]): bigint {
  let total = 0n;
  for (let i = 0; i < bits.length; i += 1)
    if (bits[i] === 1) total += 1n << BigInt(i);
  return total;
}

/**
 * P-44 over one compared value: the supplied bits are Boolean, they recompose to the
 * value in `Fr`, and their integer sum is `< r`.
 */
function comparatorDecompositionHolds(
  value: bigint,
  bits: readonly number[]
): boolean {
  if (bits.length !== PSR1_V1_RELATION_COMPARATOR_BITS) return false;
  if (!bits.every(isBit)) return false;
  const integer = integerFromBits(bits);
  if (integer >= R) return false;
  return integer % R === ((value % R) + R) % R && integer === value;
}

// ── Schedules ─────────────────────────────────────────────────────────────────

interface Knot {
  readonly tau: bigint;
  readonly delta: bigint;
}

interface Opening {
  readonly g0: bigint;
  readonly knots: readonly [Knot, Knot];
}

/** `G(u) = g0 + sum over active knots of delta_j * [tau_j <= u]`. */
function scheduleAt(opening: Opening, u: bigint): bigint {
  let total = opening.g0;
  for (const k of opening.knots)
    if (k.delta > 0n && k.tau <= u) total += k.delta;
  return total;
}

/** `v = g0 + sum over active knots of delta_j`. The terminal value. */
function terminalValueOf(opening: Opening): bigint {
  let total = opening.g0;
  for (const k of opening.knots) if (k.delta > 0n) total += k.delta;
  return total;
}

/** The active knot times of one opening, in slot order. */
function activeKnotTimes(opening: Opening): readonly bigint[] {
  return opening.knots.filter((k) => k.delta > 0n).map((k) => k.tau);
}

// ── Schema admission ──────────────────────────────────────────────────────────

/**
 * The declared cell census of the witness, of one input slot and of one output slot.
 *
 * A WITNESS OBJECT HAS NO UNDECLARED CELLS. The `K = 2` knot width is the frozen
 * representability bound, so a third knot in one leaf is not a value the relation
 * rejects — it is a shape the witness language cannot express, and an object
 * carrying a cell outside its census is refused for that reason rather than folded.
 *
 * THE NEVER-THROW BOUNDARY IS STRUCTURAL, NOT INCIDENTAL. The subject of this
 * evaluator is data that has already left the TypeScript type system — a witness
 * decoded from JSON, or one a suite has deliberately malformed. Testing an optional
 * cell with `!== undefined` and then dereferencing it is NOT sufficient: `null`
 * passes that test and throws on the next line. Every declared cell is therefore
 * admitted by its RUNTIME TYPE below, before any predicate reads it.
 *
 * Two refusal classes, following the convention this admission already used: a wrong
 * CONTAINER — the wrong kind of collection, the wrong width, or a cell the census
 * does not declare — is `WITNESS_SHAPE`; a wrong PRIMITIVE, in a cell or in an
 * element, is `WITNESS_DOMAIN`.
 *
 * NOTE ON THE OPTIONAL CELLS. `normalizationEndpoint`, `normalizedOverride`,
 * `nullifierNk`, `nullifierCommitment`, `ownerSecret`, `comparatorBits`,
 * `futureEndpoint`, `sharedX`, `plaintext`, `span`, `breakpoints`, `slacks` and
 * `comparisonEnabled` are ADVERSARIAL TEST INSTRUMENTATION for this host evaluator.
 * They are NOT witness signals of the normative circuit, which takes the
 * non-auxiliary formulation and therefore has no cell for any of them. Each is
 * defined here by the equality the relation already enforces, so admitting one adds
 * no freedom: an honest prover never supplies one, and a dishonest one gains nothing.
 */
const WITNESS_CELLS: readonly string[] = Object.freeze([
  "publicBind",
  "leaves",
  "nInActive",
  "nOutPos",
  "effectLeg",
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
  "inputs",
  "outputs",
  "span",
  "breakpoints",
  "slacks",
  "comparisonEnabled",
]);

const INPUT_SLOT_CELLS: readonly string[] = Object.freeze([
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
  "own",
  "dom",
  "rNote",
  "nk",
  "siblings",
  "directions",
  "normalizationEndpoint",
  "normalizedOverride",
  "nullifierNk",
  "nullifierCommitment",
  "ownerSecret",
  "comparatorBits",
]);

const OUTPUT_SLOT_CELLS: readonly string[] = Object.freeze([
  "slotLabel",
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
  "context",
  "futureEndpoint",
  "sharedX",
  "plaintext",
]);

const NORMALIZED_OVERRIDE_CELLS: readonly string[] = Object.freeze([
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
]);

const CONTEXT_CELLS: readonly string[] = Object.freeze([
  "b01",
  "b02",
  "b03",
  "b04",
]);

/** The required field-element cells of the witness, of an input and of an output. */
const WITNESS_FIELD_CELLS: readonly string[] = Object.freeze([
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
]);

const INPUT_FIELD_CELLS: readonly string[] = Object.freeze([
  "g0",
  "tau1",
  "delta1",
  "tau2",
  "delta2",
  "own",
  "dom",
  "rNote",
  "nk",
]);

const INPUT_OPTIONAL_FIELD_CELLS: readonly string[] = Object.freeze([
  "normalizationEndpoint",
  "nullifierNk",
  "nullifierCommitment",
  "ownerSecret",
]);

const OUTPUT_FIELD_CELLS: readonly string[] = Object.freeze([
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
]);

function hasOnlyDeclaredCells(
  slot: object,
  census: readonly string[]
): boolean {
  return Object.keys(slot).every((key) => census.includes(key));
}

/** One canonical-domain carrier: a field element arrives as a `bigint` and nothing else. */
function isFieldCell(value: unknown): boolean {
  return typeof value === "bigint";
}

/** A count, a slot label or a mask: a whole `number`, never a float and never a string. */
function isWholeNumberCell(value: unknown): boolean {
  return typeof value === "number" && Number.isInteger(value);
}

/** A record cell. An array is NOT a record, so it is refused here rather than indexed. */
function isRecordCell(value: unknown): boolean {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Does this array STORE a value at every one of its own declared positions?
 *
 * A JavaScript array can carry its full `.length` while an index is simply absent:
 * `delete path[3]` leaves a HOLE, not a stored `undefined`. `every`, `map`, `forEach`
 * and `filter` all SKIP a hole, so a census written with them reports success for an
 * array that is missing a normative cell, and the reader that follows then sees the
 * hole as `undefined` and treats it as a zero or as an absent optional value. Every
 * array in this witness language is DENSE: it is exactly as long as it says it is,
 * and it holds an own element at each of those positions.
 *
 * The walk is an explicit index probe for exactly that reason — it asks each position
 * whether it exists rather than asking the array to enumerate what it has.
 */
function isDenseArray(value: readonly unknown[]): boolean {
  for (let index = 0; index < value.length; index += 1)
    if (!Object.prototype.hasOwnProperty.call(value, index)) return false;
  return true;
}

function cellsOf(value: unknown): Record<string, unknown> {
  return value as Record<string, unknown>;
}

/**
 * Admit one optional array of field elements. `width` of `null` means the length is
 * decided by the witness rather than by the schema — a slack or a breakpoint set is
 * as long as the prover made it, and a short one is a SEMANTIC refusal, not a
 * malformed shape.
 */
function admitFieldArray(
  value: unknown,
  width: number | null
): Psr1V1RelationSchemaRefusal | null {
  if (value === undefined) return null;
  if (!Array.isArray(value)) return "WITNESS_SHAPE";
  if (width !== null && value.length !== width) return "WITNESS_SHAPE";
  // A hole is an ABSENT cell, and an absent cell is not a field element. It takes the
  // same class a dense `undefined` in that position already takes, so a supplied
  // auxiliary never reaches a predicate as though it were complete.
  if (!isDenseArray(value)) return "WITNESS_DOMAIN";
  for (let index = 0; index < value.length; index += 1)
    if (!isFieldCell(value[index])) return "WITNESS_DOMAIN";
  return null;
}

/** Admit one nested record: its census, then every cell's runtime type. */
function admitRecord(
  value: unknown,
  census: readonly string[]
): Psr1V1RelationSchemaRefusal | null {
  if (!isRecordCell(value)) return "WITNESS_DOMAIN";
  if (!hasOnlyDeclaredCells(value as object, census)) return "WITNESS_SHAPE";
  const cells = cellsOf(value);
  return census.every((name) => isFieldCell(cells[name]))
    ? null
    : "WITNESS_DOMAIN";
}

function admitSchema(
  witness: Psr1V1RelationWitness
): Psr1V1RelationSchemaRefusal | null {
  if (!isRecordCell(witness)) return "WITNESS_DOMAIN";
  if (!hasOnlyDeclaredCells(witness, WITNESS_CELLS)) return "WITNESS_SHAPE";

  // The statement vector and the two slot vectors: kind and width first, so a
  // malformed collection is refused before anything indexes into it.
  if (
    !Array.isArray(witness.leaves) ||
    witness.leaves.length !== PSR1_V1_RELATION_PHYSICAL_LEAF_COUNT
  )
    return "WITNESS_SHAPE";
  if (
    !Array.isArray(witness.inputs) ||
    witness.inputs.length !== PSR1_V1_RELATION_N_IN ||
    !Array.isArray(witness.outputs) ||
    witness.outputs.length !== PSR1_V1_RELATION_N_OUT
  )
    return "WITNESS_SHAPE";
  if (!isDenseArray(witness.inputs) || !isDenseArray(witness.outputs))
    return "WITNESS_DOMAIN";
  if (!isDenseArray(witness.leaves)) return "WITNESS_DOMAIN";
  for (let index = 0; index < witness.leaves.length; index += 1)
    if (!isFieldCell(witness.leaves[index])) return "WITNESS_DOMAIN";

  // The counts and the required top-level field elements.
  if (
    !isWholeNumberCell(witness.nInActive) ||
    !isWholeNumberCell(witness.nOutPos) ||
    !isWholeNumberCell(witness.effectLeg)
  )
    return "WITNESS_DOMAIN";
  const top = cellsOf(witness);
  for (const name of WITNESS_FIELD_CELLS)
    if (!isFieldCell(top[name])) return "WITNESS_DOMAIN";

  // The optional top-level auxiliaries. `breakpoints` and `slacks` carry no schema
  // width: a set that omits a required knot, or a slack list shorter than the
  // evaluated set, is a SEMANTIC refusal and is decided by P-59, not here.
  if (top.span !== undefined && !isFieldCell(top.span)) return "WITNESS_DOMAIN";
  const breakpoints = admitFieldArray(top.breakpoints, null);
  if (breakpoints !== null) return breakpoints;
  const slacks = admitFieldArray(top.slacks, null);
  if (slacks !== null) return slacks;
  if (
    top.comparisonEnabled !== undefined &&
    typeof top.comparisonEnabled !== "boolean"
  )
    return "WITNESS_DOMAIN";

  for (const slot of witness.inputs) {
    if (!isRecordCell(slot)) return "WITNESS_DOMAIN";
    if (!hasOnlyDeclaredCells(slot, INPUT_SLOT_CELLS)) return "WITNESS_SHAPE";
    const cells = cellsOf(slot);
    for (const name of INPUT_FIELD_CELLS)
      if (!isFieldCell(cells[name])) return "WITNESS_DOMAIN";
    if (
      !Array.isArray(slot.siblings) ||
      slot.siblings.length !== PSR1_V1_TREE_DEPTH
    )
      return "WITNESS_SHAPE";
    if (!isDenseArray(slot.siblings)) return "WITNESS_DOMAIN";
    for (let d = 0; d < slot.siblings.length; d += 1)
      if (!isFieldCell(slot.siblings[d])) return "WITNESS_DOMAIN";
    if (
      !Array.isArray(slot.directions) ||
      slot.directions.length !== PSR1_V1_TREE_DEPTH
    )
      return "WITNESS_SHAPE";
    // A direction is admitted as a NUMBER here; whether it is a BIT is P-38's
    // obligation, so a non-Boolean digit stays a semantic refusal.
    if (!isDenseArray(slot.directions)) return "WITNESS_DOMAIN";
    for (let d = 0; d < slot.directions.length; d += 1)
      if (typeof slot.directions[d] !== "number") return "WITNESS_DOMAIN";
    for (const name of INPUT_OPTIONAL_FIELD_CELLS)
      if (cells[name] !== undefined && !isFieldCell(cells[name]))
        return "WITNESS_DOMAIN";
    if (cells.normalizedOverride !== undefined) {
      const override = admitRecord(
        cells.normalizedOverride,
        NORMALIZED_OVERRIDE_CELLS
      );
      if (override !== null) return override;
    }
    if (cells.comparatorBits !== undefined) {
      if (
        !Array.isArray(cells.comparatorBits) ||
        cells.comparatorBits.length !== PSR1_V1_RELATION_COMPARATOR_BITS
      )
        return "WITNESS_SHAPE";
      // Numbers here; whether they are BITS that recompose canonically is P-44's.
      if (!isDenseArray(cells.comparatorBits)) return "WITNESS_DOMAIN";
      for (let b = 0; b < cells.comparatorBits.length; b += 1)
        if (typeof cells.comparatorBits[b] !== "number")
          return "WITNESS_DOMAIN";
    }
  }

  for (const slot of witness.outputs) {
    if (!isRecordCell(slot)) return "WITNESS_DOMAIN";
    if (!hasOnlyDeclaredCells(slot, OUTPUT_SLOT_CELLS)) return "WITNESS_SHAPE";
    const cells = cellsOf(slot);
    // The slot label is admitted as a whole number; whether it is THIS slot's
    // physical BIND position is P-52's obligation.
    if (!isWholeNumberCell(cells.slotLabel)) return "WITNESS_DOMAIN";
    for (const name of OUTPUT_FIELD_CELLS)
      if (!isFieldCell(cells[name])) return "WITNESS_DOMAIN";
    const context = admitRecord(cells.context, CONTEXT_CELLS);
    if (context !== null) return context;
    for (const name of ["futureEndpoint", "sharedX"])
      if (cells[name] !== undefined && !isFieldCell(cells[name]))
        return "WITNESS_DOMAIN";
    const plaintext = admitFieldArray(
      cells.plaintext,
      PSR1_V1_DELIVERY_PAYLOAD_SELECTORS.length
    );
    if (plaintext !== null) return plaintext;
  }

  return null;
}

function refusedEvaluation(
  refusal: Psr1V1RelationSchemaRefusal
): Psr1V1RelationEvaluation {
  const predicates = {} as Record<Psr1V1RelationPredicateId, boolean>;
  for (const id of PSR1_V1_RELATION_PREDICATE_IDS) predicates[id] = false;
  const edges: Record<string, boolean> = {};
  for (const id of PSR1_V1_RELATION_EDGE_IDS) edges[id] = false;
  return Object.freeze({
    satisfied: false,
    schemaRefusal: refusal,
    predicates: Object.freeze(predicates),
    edges: Object.freeze(edges),
    failed: Object.freeze([refusal]),
    failedEdges: Object.freeze(PSR1_V1_RELATION_EDGE_IDS.slice()),
    n1: null,
    n2: null,
    n3: null,
    n4: null,
    n5: null,
    n6: null,
    bind: null,
    orderedLeaves: null,
    breakpoints: Object.freeze([]),
    ephemeralPublic: null,
    ownerPublic: null,
    inputs: Object.freeze([]),
    outputs: Object.freeze([]),
  });
}

// ── The one public door ───────────────────────────────────────────────────────

/**
 * Evaluate `COMPLETE-RELATION-V1` over one complete witness assignment.
 *
 * ACCEPTANCE IS EXACTLY THE CONJUNCTION. `satisfied` is true only when every one of
 * P-01 … P-63 and every one of the 71 equality edges holds. Nothing is discharged by
 * a phrase such as "valid transition", by a helper returning success, or by a
 * fixture annotation.
 *
 * NO SHORT-CIRCUIT AND NO PRECEDENCE. Every predicate is computed on every witness.
 * A suite reading `result.predicates["P-17"]` learns whether that obligation held,
 * independently of whether an earlier one did.
 */
export function evaluatePsr1V1Relation(
  witness: Psr1V1RelationWitness
): Psr1V1RelationEvaluation {
  const refusal = admitSchema(witness);
  if (refusal !== null) return refusedEvaluation(refusal);

  const predicates = {} as Record<Psr1V1RelationPredicateId, boolean>;
  for (const id of PSR1_V1_RELATION_PREDICATE_IDS) predicates[id] = false;
  const edges: Record<string, boolean> = {};
  for (const id of PSR1_V1_RELATION_EDGE_IDS) edges[id] = false;

  const leaves = witness.leaves;
  const b06n = witness.nInActive;
  const b08n = witness.nOutPos;
  const b14n = witness.effectLeg;
  const wLo = witness.wLo;
  const wHi = witness.wHi;
  const emptyLeaf = emptyLeafDigest();

  // ── Group B — counts, prefix masks, activation ────────────────────────────
  //
  // Activity is a PREFIX, never a set. `a_i = [i <= B06]` is the exact predicate:
  // a Boolean vector with the right sum but the wrong shape is UNSAT.
  predicates["P-11"] =
    b06n >= 0 &&
    b06n <= PSR1_V1_RELATION_N_IN &&
    b08n >= 0 &&
    b08n <= PSR1_V1_RELATION_N_OUT &&
    b14n >= 0 &&
    b14n <= PSR1_V1_RELATION_N_DOMAIN;

  const a: readonly boolean[] = [0, 1].map((i) => i < b06n);
  const p: readonly boolean[] = [0, 1].map((o) => o < b08n);
  const d = b14n === 1;

  predicates["P-12"] =
    predicates["P-11"] &&
    a.filter(Boolean).length === b06n &&
    a.every((v, i) => v === i < b06n) &&
    leaves[LEAF.B06] === BigInt(b06n);
  predicates["P-13"] =
    predicates["P-11"] &&
    p.filter(Boolean).length === b08n &&
    p.every((v, o) => v === o < b08n) &&
    leaves[LEAF.B08] === BigInt(b08n);

  const A = witness.admitted;
  const S = witness.settled;
  predicates["P-14"] =
    typeof A === "bigint" &&
    typeof S === "bigint" &&
    b14n === (A > 0n || S > 0n ? 1 : 0) &&
    leaves[LEAF.B14] === BigInt(b14n);
  predicates["P-15"] =
    witness.legDomain === (d ? 1n : 0n) &&
    leaves[LEAF.B13a1] === witness.legDomain;

  // ── P-16 — every absent supplied cell is the literal zero ─────────────────
  let absentCellsAreZero = true;
  for (let i = 0; i < PSR1_V1_RELATION_N_IN; i += 1) {
    if (a[i]) continue;
    const s = witness.inputs[i];
    absentCellsAreZero =
      absentCellsAreZero &&
      s.g0 === 0n &&
      s.tau1 === 0n &&
      s.delta1 === 0n &&
      s.tau2 === 0n &&
      s.delta2 === 0n &&
      s.own === 0n &&
      s.dom === 0n &&
      s.rNote === 0n &&
      s.nk === 0n &&
      s.siblings.every((v) => v === 0n) &&
      s.directions.every((v) => v === 0);
  }
  for (let o = 0; o < PSR1_V1_RELATION_N_OUT; o += 1) {
    if (p[o]) continue;
    const s = witness.outputs[o];
    absentCellsAreZero =
      absentCellsAreZero &&
      s.g0 === 0n &&
      s.tau1 === 0n &&
      s.delta1 === 0n &&
      s.tau2 === 0n &&
      s.delta2 === 0n &&
      s.own === 0n &&
      s.y === 0n &&
      s.dom === 0n &&
      s.rNote === 0n &&
      s.nk === 0n;
  }
  // The common `sk` cell is zero EXACTLY when there is no active input.
  absentCellsAreZero =
    absentCellsAreZero && (b06n === 0 ? witness.sk === 0n : witness.sk !== 0n);
  predicates["P-16"] = absentCellsAreZero;

  // ── Group C — RC-03 inactive literals ─────────────────────────────────────
  //
  // Canonical encoding and economic contribution are INDEPENDENT obligations: an
  // inactive slot carries its literal whether or not economics is masked, and a
  // nonzero value at any of these five positions is UNSAT regardless of whether a
  // generic calculator successfully hashed it.
  predicates["P-17"] =
    (a[0] || leaves[LEAF.B05a1] === 0n) && (a[1] || leaves[LEAF.B05a2] === 0n);
  predicates["P-18"] =
    (a[0] || leaves[LEAF.B05b1] === 0n) && (a[1] || leaves[LEAF.B05b2] === 0n);
  predicates["P-19"] = d || leaves[LEAF.B13b1] === 0n;
  predicates["P-20"] = d || leaves[LEAF.B13c1] === 0n;
  predicates["P-21"] = d || leaves[LEAF.B161] === 0n;

  // ── Group D — remaining literal, pad and reservation rules ────────────────
  const nfLeaf = [leaves[LEAF.B071], leaves[LEAF.B072]];
  const commitLeaf = [leaves[LEAF.B091], leaves[LEAF.B092]];
  const payloadLeaf = [leaves[LEAF.B121], leaves[LEAF.B122]];
  const rootScopeLeaf = [leaves[LEAF.B05a1], leaves[LEAF.B05a2]];
  const membershipLeaf = [leaves[LEAF.B05b1], leaves[LEAF.B05b2]];

  predicates["P-22"] = [0, 1].every((i) =>
    a[i]
      ? nfLeaf[i] !== CONST_PSR1_V1_SLOT_PAD_NULLIFIER
      : nfLeaf[i] === CONST_PSR1_V1_SLOT_PAD_NULLIFIER
  );
  predicates["P-23"] =
    emptyLeaf !== null &&
    [0, 1].every((o) =>
      p[o]
        ? commitLeaf[o] !== CONST_PSR1_V1_SLOT_PAD_COMMITMENT &&
          commitLeaf[o] !== emptyLeaf
        : commitLeaf[o] === CONST_PSR1_V1_SLOT_PAD_COMMITMENT
    );
  predicates["P-24"] = [0, 1].every((o) => p[o] || payloadLeaf[o] === 0n);
  predicates["P-25"] = [0, 1].every(
    (i) => !a[i] || inRange(rootScopeLeaf[i], 1n, M)
  );
  predicates["P-26"] = d
    ? inRange(witness.interfaceId, 1n, R - 1n) &&
      leaves[LEAF.B161] === witness.interfaceId
    : witness.interfaceId === 0n;
  predicates["P-27"] =
    inRange(witness.b21, 1n, M) && leaves[LEAF.B21] === witness.b21;

  // ── Group E — the two-endpoint window ─────────────────────────────────────
  predicates["P-29"] =
    isU64(wLo) &&
    isU64(wHi) &&
    leaves[LEAF.WLO] === wLo &&
    leaves[LEAF.WHI] === wHi;
  predicates["P-30"] = isU64(wLo) && isU64(wHi) && wLo <= wHi;
  predicates["P-31"] = witness.inputs.every(
    (s) =>
      s.normalizationEndpoint === undefined || s.normalizationEndpoint === wLo
  );
  predicates["P-32"] = witness.outputs.every(
    (s) => s.futureEndpoint === undefined || s.futureEndpoint === wHi
  );
  predicates["P-33"] =
    witness.span === undefined ||
    (isU64(witness.span) && witness.span + wLo === wHi);

  // ── Group F — input opening, membership, identity, ownership ──────────────
  const commonOwner = b06n > 0 ? publicFromSecret(witness.sk) : null;
  let rawRangesHold = true;
  let gsHolds = true;
  let commitmentHolds = true;
  let notEmptyHolds = true;
  let membershipHolds = true;
  let nullifierHolds = true;
  let ownershipHolds =
    b06n === 0 || (isGroupScalar(witness.sk) && commonOwner !== null);
  let normalizationHolds = true;
  let atomPreservationHolds = true;
  let normalizedValidityHolds = true;
  let liveDomHolds = true;

  const inputDerivations: Psr1V1RelationInputDerivation[] = [];
  const normalizedOpenings: (Opening | null)[] = [];
  const nullifiers: (bigint | null)[] = [];

  for (let i = 0; i < PSR1_V1_RELATION_N_IN; i += 1) {
    const s = witness.inputs[i];
    const active = a[i];

    if (!active) {
      inputDerivations.push({
        active: false,
        gsRaw: null,
        commitment: null,
        nullifier: null,
        membershipRoot: null,
        normalized: null,
        terminalValue: null,
        ownerPublic: null,
      });
      normalizedOpenings.push(null);
      nullifiers.push(null);
      continue;
    }

    rawRangesHold =
      rawRangesHold &&
      isU64(s.g0) &&
      isU64(s.tau1) &&
      isU64(s.delta1) &&
      isU64(s.tau2) &&
      isU64(s.delta2) &&
      isCanonicalFr(s.own) &&
      isCanonicalFr(s.dom) &&
      isCanonicalFr(s.rNote) &&
      isCanonicalFr(s.nk) &&
      isU64(s.dom);

    // GS and C over the SAME raw atoms. The leaf calculator is the repository's
    // one commitment door; nothing is re-folded by hand here.
    let gsRaw: bigint | null = null;
    let commitment: bigint | null = null;
    try {
      const leafResult = computeLeafCommitment({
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
      gsRaw = leafResult.gscriptCommitment;
      commitment = leafResult.leafCommitment;
    } catch {
      gsRaw = null;
      commitment = null;
    }
    gsHolds = gsHolds && gsRaw !== null;
    commitmentHolds = commitmentHolds && commitment !== null;
    notEmptyHolds =
      notEmptyHolds &&
      commitment !== null &&
      emptyLeaf !== null &&
      commitment !== emptyLeaf;

    // Membership: 18 levels, the supplied Boolean directions, the SAME C as the leaf.
    let root: bigint | null = commitment;
    let pathWellFormed =
      s.directions.every(isBit) && s.siblings.every(isCanonicalFr);
    if (root !== null && pathWellFormed) {
      for (let h = 0; h < PSR1_V1_TREE_DEPTH && root !== null; h += 1) {
        try {
          root =
            s.directions[h] === 0
              ? hNode(root, s.siblings[h])
              : hNode(s.siblings[h], root);
        } catch {
          root = null;
        }
      }
    } else {
      root = null;
    }
    membershipHolds =
      membershipHolds && root !== null && root === membershipLeaf[i];

    // The nullifier is DERIVED from the SAME `nk` atom and the SAME `C` proved in
    // the tree. A nullifier presented for a different object would need a different
    // `C`, which the membership fold above already refuses.
    const nfNk = s.nullifierNk === undefined ? s.nk : s.nullifierNk;
    const nfC =
      s.nullifierCommitment === undefined ? commitment : s.nullifierCommitment;
    let nf: bigint | null = null;
    if (nfC !== null) {
      try {
        nf = deriveNullifierIdentity({ nk: nfNk, leafCommitment: nfC });
      } catch {
        nf = null;
      }
    }
    const sameObjectNullifier =
      nfNk === s.nk && commitment !== null && nfC === commitment;
    nullifierHolds =
      nullifierHolds && sameObjectNullifier && nf !== null && nf === nfLeaf[i];

    // Ownership: ONE common `sk`, never a per-input secret.
    const slotSecret = s.ownerSecret === undefined ? witness.sk : s.ownerSecret;
    ownershipHolds =
      ownershipHolds &&
      slotSecret === witness.sk &&
      commonOwner !== null &&
      s.own === commonOwner;

    // Normalization at `w_lo`, through the one seven-step kernel. A refusal is UNSAT.
    const rawKnots: readonly ScheduleKnot[] = [
      { tau: s.tau1, delta: s.delta1 },
      { tau: s.tau2, delta: s.delta2 },
    ];
    let normalized: Opening | null = null;
    if (isU64(wLo)) {
      const result = constructSuccessorSchedule(s.g0, rawKnots, wLo);
      if (result.outcome === "SUCCESS_CANONICAL_K2") {
        normalized = {
          g0: result.g0Prime,
          knots: [
            { tau: result.slots[0].tau, delta: result.slots[0].delta },
            { tau: result.slots[1].tau, delta: result.slots[1].delta },
          ],
        };
      }
    }
    if (normalized === null) normalizationHolds = false;
    if (normalized !== null && s.normalizedOverride !== undefined) {
      const ov = s.normalizedOverride;
      normalizationHolds =
        normalizationHolds &&
        ov.g0 === normalized.g0 &&
        ov.tau1 === normalized.knots[0].tau &&
        ov.delta1 === normalized.knots[0].delta &&
        ov.tau2 === normalized.knots[1].tau &&
        ov.delta2 === normalized.knots[1].delta;
    }

    // Normalization touches the schedule and nothing else: the four identity atoms
    // are carried through unchanged, which is why `C` and `NF` stay the ORIGINAL
    // opening's and are never recomputed over a normalized identity.
    atomPreservationHolds = atomPreservationHolds && normalized !== null;

    // The normalized face at `w_lo`, and a live terminal value.
    let terminal: bigint | null = null;
    if (normalized !== null) {
      const verdicts = evaluateCandidateClauseValidity({
        g0: normalized.g0,
        slots: [
          { tau: normalized.knots[0].tau, delta: normalized.knots[0].delta },
          { tau: normalized.knots[1].tau, delta: normalized.knots[1].delta },
        ],
        t: wLo,
        dom: s.dom,
      });
      terminal = terminalValueOf(normalized);
      normalizedValidityHolds =
        normalizedValidityHolds &&
        verdicts.failedClauses.length === 0 &&
        terminal > 0n;
    } else {
      normalizedValidityHolds = false;
    }

    liveDomHolds = liveDomHolds && s.dom !== 0n && PSR1_V1_D_V1.includes(s.dom);

    inputDerivations.push({
      active: true,
      gsRaw,
      commitment,
      nullifier: nf,
      membershipRoot: root,
      normalized:
        normalized === null
          ? null
          : {
              g0: normalized.g0,
              tau1: normalized.knots[0].tau,
              delta1: normalized.knots[0].delta,
              tau2: normalized.knots[1].tau,
              delta2: normalized.knots[1].delta,
            },
      terminalValue: terminal,
      ownerPublic: commonOwner,
    });
    normalizedOpenings.push(normalized);
    nullifiers.push(nf);
  }

  predicates["P-34"] = rawRangesHold;
  predicates["P-35"] = gsHolds;
  predicates["P-36"] = commitmentHolds;
  predicates["P-37"] = notEmptyHolds;
  predicates["P-38"] = membershipHolds;
  predicates["P-39"] = nullifierHolds;
  predicates["P-40"] = ownershipHolds;
  predicates["P-41"] = normalizationHolds;
  predicates["P-42"] = atomPreservationHolds;
  predicates["P-43"] = normalizedValidityHolds;
  predicates["P-28"] =
    liveDomHolds &&
    witness.outputs.every(
      (s, o) => !p[o] || (s.dom !== 0n && PSR1_V1_D_V1.includes(s.dom))
    );

  // ── Group G — nullifier order ─────────────────────────────────────────────
  //
  // The compared values are the DERIVED `NF_i` signals, which EQ-I09 ties to the
  // `B07#i` leaves. There is no detached order list, and no independently supplied
  // duplicate may stand in for the bound value.
  let decompositionHolds = true;
  const comparedIntegers: (bigint | null)[] = [];
  for (let i = 0; i < PSR1_V1_RELATION_N_IN; i += 1) {
    if (!a[i]) {
      comparedIntegers.push(null);
      continue;
    }
    const value = nullifiers[i];
    if (value === null) {
      decompositionHolds = false;
      comparedIntegers.push(null);
      continue;
    }
    const supplied = witness.inputs[i].comparatorBits;
    const bits = supplied === undefined ? canonicalBits(value) : supplied;
    if (bits === null || !comparatorDecompositionHolds(value, bits)) {
      decompositionHolds = false;
      comparedIntegers.push(null);
      continue;
    }
    comparedIntegers.push(integerFromBits(bits));
  }
  predicates["P-44"] = decompositionHolds;

  const comparisonEnabled =
    witness.comparisonEnabled === undefined
      ? b06n === 2
      : witness.comparisonEnabled;
  let orderHolds = comparisonEnabled === (b06n === 2);
  if (comparisonEnabled) {
    const left = comparedIntegers[0];
    const right = comparedIntegers[1];
    orderHolds = orderHolds && left !== null && right !== null && left < right;
  }
  predicates["P-45"] = orderHolds;

  // ── Group H — outputs, delivery, commitment ───────────────────────────────
  const ephemeral = isGroupScalar(witness.e)
    ? scalarMultiplyAffine(PSR1_V1_BABYJUBJUB_BASE_POINT, witness.e)
    : null;
  const ephemeralPublic = ephemeral === null ? null : ephemeral.x;

  // P-50 is UNCONDITIONAL: `e`, `Q`, `E` and the `B11` leaf exist even with no
  // positive output.
  predicates["P-50"] =
    isGroupScalar(witness.e) &&
    ephemeralPublic !== null &&
    ephemeralPublic !== 0n &&
    leaves[LEAF.B11] === ephemeralPublic;

  let outputCanonicalHolds = true;
  let terminalBoundHolds = true;
  let outputDomHolds = true;
  let validOwnHolds = true;
  let sharedPointHolds = true;
  let transcriptHolds = true;
  let derivedSecretsHolds = true;
  let ciphertextHolds = true;
  let payloadHolds = true;
  let openingHolds = true;
  let representabilityHolds = true;
  let slotLabelHolds = true;
  let contextReuseHolds = true;
  let ephemeralReuseHolds = true;

  const outputDerivations: Psr1V1RelationOutputDerivation[] = [];
  const outputOpenings: (Opening | null)[] = [];

  for (let o = 0; o < PSR1_V1_RELATION_N_OUT; o += 1) {
    const s = witness.outputs[o];
    if (!p[o]) {
      outputDerivations.push({
        positive: false,
        point: null,
        sharedX: null,
        transcript: null,
        rNote: null,
        nk: null,
        ciphertext: null,
        payloadCommitment: null,
        gs: null,
        commitment: null,
        terminalValue: null,
      });
      outputOpenings.push(null);
      continue;
    }

    const opening: Opening = {
      g0: s.g0,
      knots: [
        { tau: s.tau1, delta: s.delta1 },
        { tau: s.tau2, delta: s.delta2 },
      ],
    };
    outputOpenings.push(opening);

    // P-46 — the canonical positive schedule, evaluated at `w_hi`. Every active
    // `tau` is strictly in the future of the window, so `N_s` is a fixed point for
    // every allowed inclusion slot.
    const verdicts = evaluateCandidateClauseValidity({
      g0: s.g0,
      slots: [
        { tau: s.tau1, delta: s.delta1 },
        { tau: s.tau2, delta: s.delta2 },
      ],
      t: wHi,
      dom: s.dom,
    });
    const rangesOk =
      isU64(s.g0) &&
      isU64(s.tau1) &&
      isU64(s.delta1) &&
      isU64(s.tau2) &&
      isU64(s.delta2);
    outputCanonicalHolds =
      outputCanonicalHolds &&
      rangesOk &&
      verdicts.clauses.C1 &&
      verdicts.clauses.C2 &&
      verdicts.clauses.C3 &&
      verdicts.clauses.C4 &&
      verdicts.clauses.C5;

    const v = terminalValueOf(opening);
    terminalBoundHolds = terminalBoundHolds && v >= 1n && v <= M;
    outputDomHolds = outputDomHolds && s.dom === 1n;

    // P-57 — representability. The K = 2 slot width is the structural bound on knot
    // count, so a third positive knot is unrepresentable rather than rejected; what
    // remains to check is the canonical suffix, distinct timestamps and maturity.
    const activeTimes = activeKnotTimes(opening);
    representabilityHolds =
      representabilityHolds &&
      verdicts.clauses.C3 &&
      new Set(activeTimes.map((t) => t.toString())).size ===
        activeTimes.length &&
      activeTimes.every((t) => t > wHi);

    // VALID_OWN on the SAME `own` atom that feeds `GS_o`, `C_o` and the plaintext.
    const validOwn = psr1V1RelationValidOwn(s.own, s.y);
    validOwnHolds = validOwnHolds && validOwn.holds;
    const point: Psr1V1DeliveryPoint | null = validOwn.holds
      ? { x: s.own, y: s.y }
      : null;

    // `S_o = [e]P_o`, from the ONE ephemeral scalar and THAT exact recipient point.
    let sharedPoint: Psr1V1DeliveryPoint | null = null;
    if (point !== null && isGroupScalar(witness.e))
      sharedPoint = scalarMultiplyAffine(point, witness.e);
    const derivedSharedX = sharedPoint === null ? null : sharedPoint.x;
    const sharedX = s.sharedX === undefined ? derivedSharedX : s.sharedX;
    sharedPointHolds =
      sharedPointHolds &&
      derivedSharedX !== null &&
      sharedX === derivedSharedX &&
      sharedPoint !== null &&
      !(
        sharedPoint.x === PSR1_V1_BABYJUBJUB_IDENTITY.x &&
        sharedPoint.y === PSR1_V1_BABYJUBJUB_IDENTITY.y
      );

    // The slot numeral in `D_o` and in `B12#o` IS the physical BIND position.
    slotLabelHolds = slotLabelHolds && s.slotLabel === o + 1;
    contextReuseHolds =
      contextReuseHolds &&
      s.context.b01 === leaves[LEAF.B01] &&
      s.context.b02 === leaves[LEAF.B02] &&
      s.context.b03 === leaves[LEAF.B03] &&
      s.context.b04 === leaves[LEAF.B04];
    ephemeralReuseHolds =
      ephemeralReuseHolds && s.ephemeralPublic === leaves[LEAF.B11];

    // `D_o(k)` through the B08 derivation, unchanged.
    const ctx: Psr1V1DeliveryPublicContext = {
      ephemeralPublic: s.ephemeralPublic,
      outputSlot: s.slotLabel,
      b01: s.context.b01,
      b02: s.context.b02,
      b03: s.context.b03,
      b04: s.context.b04,
    };
    const mask = (k: number): bigint | null => {
      if (sharedX === null) return null;
      try {
        return psr1V1DeliveryMask(sharedX, ctx, k);
      } catch {
        return null;
      }
    };
    const dValues = PSR1_V1_DELIVERY_PAYLOAD_SELECTORS.map((k) => mask(k));
    const dR = mask(PSR1_V1_DELIVERY_SELECTOR_R);
    const dNk = mask(PSR1_V1_DELIVERY_SELECTOR_NK);
    transcriptHolds =
      transcriptHolds &&
      dValues.every((x) => x !== null) &&
      dR !== null &&
      dNk !== null;

    // `r_note_o` and `nk_o` are NOT supplied material: they ARE `D_o(7)` and
    // `D_o(8)`, and they are consumed by the very `C_o` that becomes `B09#o`.
    derivedSecretsHolds =
      derivedSecretsHolds &&
      dR !== null &&
      dNk !== null &&
      s.rNote === dR &&
      s.nk === dNk;

    // The plaintext masked into `c[o,k]` is the SAME opening that feeds `GS_o` and
    // the economics, so `B12#o` and `B09#o` cannot describe different objects.
    const canonPlain: readonly bigint[] = [
      s.g0,
      s.tau1,
      s.delta1,
      s.tau2,
      s.delta2,
      s.dom,
    ];
    const plain = s.plaintext === undefined ? canonPlain : s.plaintext;
    const plaintextIsCanon = plain.every((m, idx) => m === canonPlain[idx]);
    const ciphertext: (bigint | null)[] = plain.map((m, idx) => {
      const dv = dValues[idx];
      return dv === null ? null : frAdd(m, dv);
    });
    ciphertextHolds =
      ciphertextHolds &&
      plaintextIsCanon &&
      ciphertext.every((c) => c !== null);

    const b12 = ciphertext.every((c) => c !== null)
      ? safeFold(TAG_PSR1_RELATION_PAYLOAD_COMMIT, [
          BigInt(s.slotLabel),
          ...(ciphertext as bigint[]),
        ])
      : null;
    payloadHolds = payloadHolds && b12 !== null && b12 === payloadLeaf[o];

    // `GS_o` then `C_o` — the SAME opening, never a parallel one.
    let gs: bigint | null = null;
    let commitment: bigint | null = null;
    try {
      const leafResult = computeLeafCommitment({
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
      gs = leafResult.gscriptCommitment;
      commitment = leafResult.leafCommitment;
    } catch {
      gs = null;
      commitment = null;
    }
    openingHolds =
      openingHolds && commitment !== null && commitment === commitLeaf[o];

    outputDerivations.push({
      positive: true,
      point,
      sharedX,
      transcript: dValues.every((x) => x !== null)
        ? (dValues as bigint[])
        : null,
      rNote: dR,
      nk: dNk,
      ciphertext: ciphertext.every((c) => c !== null)
        ? (ciphertext as bigint[])
        : null,
      payloadCommitment: b12,
      gs,
      commitment,
      terminalValue: v,
    });
  }

  predicates["P-46"] = outputCanonicalHolds;
  predicates["P-47"] = terminalBoundHolds;
  predicates["P-48"] = outputDomHolds;
  predicates["P-49"] = validOwnHolds;
  predicates["P-51"] = sharedPointHolds;
  predicates["P-52"] =
    transcriptHolds &&
    contextReuseHolds &&
    ephemeralReuseHolds &&
    slotLabelHolds;
  predicates["P-53"] = derivedSecretsHolds;
  predicates["P-54"] = ciphertextHolds;
  predicates["P-55"] = payloadHolds;
  predicates["P-56"] = openingHolds;
  predicates["P-57"] = representabilityHolds;

  // ── Group I — economics ───────────────────────────────────────────────────
  predicates["P-58"] =
    isU64(A) &&
    isU64(S) &&
    leaves[LEAF.B13b1] === A &&
    leaves[LEAF.B13c1] === S;

  // The finite breakpoint set. `Q = {w_lo} union {active knot times of positive
  // outputs}`, and `|Q| <= 1 + N_OUT * K = 5`. Input-only knot times are NOT
  // evaluated: `F` cannot decrease there, so such a check is redundant.
  const requiredBreakpoints: bigint[] = [wLo];
  for (let o = 0; o < PSR1_V1_RELATION_N_OUT; o += 1) {
    const opening = outputOpenings[o];
    if (opening === null) continue;
    for (const t of activeKnotTimes(opening)) requiredBreakpoints.push(t);
  }
  const uniqueBreakpoints = Array.from(
    new Map(requiredBreakpoints.map((q) => [q.toString(), q])).values()
  ).sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));

  // A host-supplied check set may not OMIT a required knot: coverage is an
  // obligation of the relation, never a host assertion.
  const coverageHolds =
    witness.breakpoints === undefined ||
    uniqueBreakpoints.every((q) =>
      witness.breakpoints!.some((supplied) => supplied === q)
    );

  const activeInputOpenings = normalizedOpenings.filter(
    (x, i) => a[i] && x !== null
  ) as Opening[];
  const positiveOutputOpenings = outputOpenings.filter(
    (x, o) => p[o] && x !== null
  ) as Opening[];
  const economicsComputable =
    activeInputOpenings.length === b06n &&
    positiveOutputOpenings.length === b08n &&
    isU64(A) &&
    isU64(S);

  let accessibilityHolds = economicsComputable && coverageHolds;
  let sideBoundsHold = economicsComputable;
  const suppliedSlacks = witness.slacks;

  if (economicsComputable) {
    for (let idx = 0; idx < uniqueBreakpoints.length; idx += 1) {
      const q = uniqueBreakpoints[idx];
      let lhs = S;
      for (const out of positiveOutputOpenings) lhs += scheduleAt(out, q);
      let rhs = A;
      for (const inp of activeInputOpenings) rhs += scheduleAt(inp, q);

      // Both sides live in [0, 3M] — 66 bits — so the comparison and any slack
      // equality below correspond to ordinary integer facts rather than field ones.
      sideBoundsHold =
        sideBoundsHold &&
        lhs >= 0n &&
        lhs <= PSR1_V1_RELATION_MAX_ECONOMIC_SIDE &&
        rhs >= 0n &&
        rhs <= PSR1_V1_RELATION_MAX_ECONOMIC_SIDE;

      const derivedSlack = rhs >= lhs ? rhs - lhs : null;
      const slack =
        suppliedSlacks === undefined ? derivedSlack : suppliedSlacks[idx];
      if (slack === undefined || slack === null) {
        accessibilityHolds = false;
        continue;
      }
      // `L + z = R` with `z in [0, 3M]` is sound AND complete for `L <= R`: the
      // forward direction is arithmetic, the converse takes `z = R - L`.
      const slackInRange =
        slack >= 0n && slack <= PSR1_V1_RELATION_MAX_ECONOMIC_SIDE;
      sideBoundsHold = sideBoundsHold && slackInRange;
      accessibilityHolds =
        accessibilityHolds && slackInRange && lhs + slack === rhs;
    }
  } else {
    accessibilityHolds = false;
    sideBoundsHold = false;
  }
  predicates["P-59"] = accessibilityHolds;
  predicates["P-62"] = sideBoundsHold;

  // Terminal conservation is a SEPARATE equality and may not be inferred from the
  // pointwise inequalities: finite inequalities alone can leave `F_inf > 0`, and
  // terminal equality alone permits acceleration.
  let terminalConservation = economicsComputable;
  if (economicsComputable) {
    let lhs = S;
    for (const out of positiveOutputOpenings) lhs += terminalValueOf(out);
    let rhs = A;
    for (const inp of activeInputOpenings) rhs += terminalValueOf(inp);
    terminalConservation =
      lhs <= PSR1_V1_RELATION_MAX_ECONOMIC_SIDE &&
      rhs <= PSR1_V1_RELATION_MAX_ECONOMIC_SIDE &&
      lhs === rhs;
  }
  predicates["P-60"] = terminalConservation;

  // Settlement isolation is independent of both economic laws: economics can pass
  // while a mixed locked input makes settlement forbidden.
  let settlementIsolation = economicsComputable;
  if (economicsComputable && S > 0n) {
    for (const inp of activeInputOpenings) {
      const lambda = terminalValueOf(inp) - scheduleAt(inp, wLo);
      if (lambda !== 0n) settlementIsolation = false;
    }
  }
  predicates["P-61"] = settlementIsolation;

  // ── Group J — effect material ─────────────────────────────────────────────
  predicates["P-63"] =
    isCanonicalFr(witness.b17) &&
    isCanonicalFr(witness.b18) &&
    leaves[LEAF.B17] === witness.b17 &&
    leaves[LEAF.B18] === witness.b18;

  // ── Group A — identity, topology and the public edge ──────────────────────
  predicates["P-01"] =
    leaves[LEAF.B01] === ID_PSR1_CONTRACT_ENCODING_VERSION_V1;
  predicates["P-02"] =
    leaves[LEAF.B02] === ID_PSR1_RELATION_ENCODING_VERSION_V1;
  predicates["P-03"] = leaves.every(isCanonicalFr);

  const n1 = safeFold(TAG_PSR1_RELATION_BIND_FOLD_IDENTITY, [
    leaves[LEAF.B01],
    leaves[LEAF.B02],
    leaves[LEAF.B03],
    leaves[LEAF.B04],
  ]);
  const n2 = safeFold(TAG_PSR1_RELATION_BIND_FOLD_INPUTS, [
    leaves[LEAF.B06],
    leaves[LEAF.B05a1],
    leaves[LEAF.B05b1],
    leaves[LEAF.B071],
    leaves[LEAF.B05a2],
    leaves[LEAF.B05b2],
    leaves[LEAF.B072],
  ]);
  const n3 = safeFold(TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS, [
    leaves[LEAF.B08],
    leaves[LEAF.B091],
    leaves[LEAF.B121],
    leaves[LEAF.B092],
    leaves[LEAF.B122],
  ]);
  const n4 = safeFold(TAG_PSR1_RELATION_BIND_FOLD_CONTEXT, [
    leaves[LEAF.B11],
    leaves[LEAF.WLO],
    leaves[LEAF.WHI],
    leaves[LEAF.B21],
  ]);
  const n5 = safeFold(TAG_PSR1_RELATION_BIND_FOLD_EFFECTS, [
    leaves[LEAF.B14],
    leaves[LEAF.B13a1],
    leaves[LEAF.B13b1],
    leaves[LEAF.B13c1],
    leaves[LEAF.B161],
    leaves[LEAF.B17],
    leaves[LEAF.B18],
  ]);
  const n6 =
    n1 !== null && n2 !== null && n3 !== null && n4 !== null && n5 !== null
      ? safeFold(TAG_PSR1_RELATION_BIND_FOLD_ROOT, [n1, n2, n3, n4, n5])
      : null;

  predicates["P-04"] = n1 !== null;
  predicates["P-05"] = n2 !== null;
  predicates["P-06"] = n3 !== null;
  predicates["P-07"] = n4 !== null;
  predicates["P-08"] = n5 !== null;
  predicates["P-09"] = n6 !== null;
  predicates["P-10"] = n6 !== null && n6 === witness.publicBind;

  // ── The equality map ──────────────────────────────────────────────────────
  //
  // EVERY EDGE IS A VIEW OVER THE PREDICATES, NEVER A SEPARATE OBLIGATION.
  //
  //   Each of the 71 classified edges is the conjunction of the numbered predicates
  //   that carry it, so the map reports WHICH same-object obligation a mutation
  //   broke without becoming a second, independently satisfiable acceptance rule.
  //   Acceptance is therefore exactly P-01 ... P-63, as the relation statement says,
  //   and an edge cannot silently admit or refuse anything on its own.
  //
  //   The classification itself lives in `PSR1_V1_RELATION_EQUALITY_MAP`. A
  //   `DIRECT_SIGNAL_REUSE` edge is one the circuit discharges by wiring a single
  //   signal into both consumers; the predicate that reports it here is the same
  //   obligation evaluated on the one derived value.

  const P = predicates;

  edges["EQ-G01"] = P["P-01"] && P["P-52"];
  edges["EQ-G02"] = P["P-02"] && P["P-52"];
  edges["EQ-G03"] = P["P-03"] && P["P-52"];
  edges["EQ-G04"] = P["P-03"] && P["P-52"];
  edges["EQ-G05"] = P["P-29"] && P["P-31"];
  edges["EQ-G06"] = P["P-29"] && P["P-32"];
  edges["EQ-G07"] = P["P-12"] && P["P-13"];
  edges["EQ-G08"] = P["P-14"];
  edges["EQ-G09"] = P["P-58"];
  edges["EQ-G10"] = P["P-50"] && P["P-52"];
  edges["EQ-G11"] = P["P-40"];
  edges["EQ-G12"] = P["P-15"];
  edges["EQ-G13"] = P["P-27"];

  edges["EQ-I01"] = P["P-35"];
  edges["EQ-I02"] = P["P-36"];
  edges["EQ-I03"] = P["P-37"];
  edges["EQ-I04"] = P["P-36"] && P["P-38"];
  edges["EQ-I05"] = P["P-38"];
  edges["EQ-I06"] = P["P-38"];
  edges["EQ-I07"] = P["P-25"] && P["P-17"];
  edges["EQ-I08"] = P["P-39"];
  edges["EQ-I09"] = P["P-39"] && P["P-45"];
  edges["EQ-I10"] = P["P-40"];
  edges["EQ-I11"] = P["P-41"] && P["P-31"];
  edges["EQ-I12"] = P["P-42"];
  edges["EQ-I13"] = P["P-43"];
  edges["EQ-I14"] = P["P-28"];
  edges["EQ-I15"] = P["P-41"] && P["P-59"];
  edges["EQ-I16"] = P["P-41"] && P["P-60"];
  edges["EQ-I17"] = P["P-41"] && P["P-61"];
  edges["EQ-I18"] =
    P["P-17"] && P["P-18"] && P["P-22"] && P["P-38"] && P["P-39"];
  edges["EQ-I19"] = P["P-12"];

  edges["EQ-O01"] = P["P-46"] && P["P-32"];
  edges["EQ-O02"] = P["P-47"];
  edges["EQ-O03"] = P["P-48"];
  edges["EQ-O04"] = P["P-49"];
  edges["EQ-O05"] = P["P-51"];
  edges["EQ-O06"] = P["P-52"];
  edges["EQ-O07"] = P["P-53"];
  edges["EQ-O08"] = P["P-53"];
  edges["EQ-O09"] = P["P-56"];
  edges["EQ-O10"] = P["P-56"];
  edges["EQ-O11"] = P["P-56"] && P["P-23"];
  edges["EQ-O12"] = P["P-54"];
  edges["EQ-O13"] = P["P-54"];
  edges["EQ-O14"] = P["P-55"] && P["P-24"];
  edges["EQ-O15"] = P["P-59"];
  edges["EQ-O16"] = P["P-60"];
  edges["EQ-O17"] = P["P-55"] && P["P-56"];
  edges["EQ-O18"] = P["P-13"];
  edges["EQ-O19"] = P["P-52"];

  edges["EQ-B01"] = P["P-04"];
  edges["EQ-B02"] = P["P-05"];
  edges["EQ-B03"] = P["P-06"];
  edges["EQ-B04"] = P["P-07"];
  edges["EQ-B05"] = P["P-08"];
  edges["EQ-B06"] = P["P-09"];
  edges["EQ-B07"] = P["P-10"];
  edges["EQ-B08"] = P["P-63"];
  edges["EQ-B09"] =
    P["P-16"] &&
    P["P-17"] &&
    P["P-18"] &&
    P["P-19"] &&
    P["P-20"] &&
    P["P-21"] &&
    P["P-22"] &&
    P["P-23"] &&
    P["P-24"];
  edges["EQ-B10"] =
    leaves.length === PSR1_V1_RELATION_PHYSICAL_LEAF_COUNT &&
    PSR1_V1_RELATION_LEAF_ORDER.length ===
      PSR1_V1_RELATION_PHYSICAL_LEAF_COUNT &&
    PSR1_V1_RELATION_NODE_ARITIES.length === 6 &&
    PSR1_V1_RELATION_NODE_WIDTHS.length === 6;

  edges["EQ-T01"] = P["P-29"] && P["P-31"];
  edges["EQ-T02"] = P["P-29"] && P["P-32"];
  edges["EQ-T03"] = P["P-33"];
  edges["EQ-C01"] = P["P-12"] && P["P-45"];
  edges["EQ-C02"] = P["P-13"];
  edges["EQ-C03"] = P["P-14"] && P["P-15"];
  edges["EQ-E01"] = P["P-58"];
  edges["EQ-E02"] = P["P-58"];
  edges["EQ-E03"] = P["P-26"];
  edges["EQ-R01"] = P["P-62"];

  // Acceptance is the predicate conjunction. The failed-edge view is reported
  // alongside it, never added to it: an edge is a view over predicates, so a failed
  // edge always has at least one failed predicate underneath it.
  const failed: string[] = [];
  for (const id of PSR1_V1_RELATION_PREDICATE_IDS)
    if (!predicates[id]) failed.push(id);
  const failedEdges: string[] = [];
  for (const id of PSR1_V1_RELATION_EDGE_IDS)
    if (!edges[id]) failedEdges.push(id);

  return Object.freeze({
    satisfied: failed.length === 0,
    failedEdges: Object.freeze(failedEdges),
    schemaRefusal: null,
    predicates: Object.freeze(predicates),
    edges: Object.freeze(edges),
    failed: Object.freeze(failed),
    n1,
    n2,
    n3,
    n4,
    n5,
    n6,
    bind: n6,
    orderedLeaves: Object.freeze(leaves.slice()),
    breakpoints: Object.freeze(uniqueBreakpoints),
    ephemeralPublic,
    ownerPublic: commonOwner,
    inputs: Object.freeze(inputDerivations),
    outputs: Object.freeze(outputDerivations),
  });
}

// ── The host-side exact-merge refusal ─────────────────────────────────────────

/** The host's verdict on a proposed successor construction. */
export type Psr1V1RelationHostAdmission =
  | { readonly outcome: "SUCCESSOR_REPRESENTABLE" }
  | { readonly outcome: "HOST_REFUSAL_EXACT_MERGE_UNREPRESENTABLE" }
  | { readonly outcome: "HOST_REFUSAL_MATURE_FOLD_WRAP" };

/**
 * The exact-merge refusal, which is a HOST obligation and NOT a circuit branch.
 *
 * Two outputs may jointly contain four distinct future times, and a four-time union
 * across two valid leaves is NOT refused merely for exceeding `K`. What IS refused is
 * an exact merge of three surviving positive knots into ONE leaf: that curve is
 * unrepresentable at `K = 2`, and dropping or postponing a jump is a DIFFERENT curve
 * from the one requested. The refusal therefore happens here, before any mutation,
 * rather than becoming a silently different transition inside the relation.
 */
export function psr1V1RelationHostAdmitSuccessor(
  g0: bigint,
  contributions: readonly ScheduleKnot[],
  endpoint: bigint
): Psr1V1RelationHostAdmission {
  const result = constructSuccessorSchedule(g0, contributions, endpoint);
  if (result.outcome === "N_T_STEP1_WRAP")
    return { outcome: "HOST_REFUSAL_MATURE_FOLD_WRAP" };
  if (result.outcome === "N_T_STEP6_MERGE_CAP")
    return { outcome: "HOST_REFUSAL_EXACT_MERGE_UNREPRESENTABLE" };
  return { outcome: "SUCCESSOR_REPRESENTABLE" };
}
