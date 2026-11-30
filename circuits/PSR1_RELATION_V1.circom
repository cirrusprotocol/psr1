pragma circom 2.1.6;

// Circuit: PSR1_RELATION_V1
// Relation encoding version: B02 = 2 (RS-01)
// Contract encoding version: B01 = 1 (CS-09)
// Hash: H_FOLD — Poseidon BN254 x5 with the role tag at external input 0,
//       capacity zero, state [0, tag, children...], output state[0].
//
// Authority: the accepted PSR-1 B09 composed-relation implementation contract.
//            Predicates P-01 ... P-63, the 71-edge equality map, the frozen 27-leaf
//            BIND topology, RC-03, RC-02, the two conservation laws and the curve,
//            comparator and delivery contracts are carried from it without change.
//
// ── What this circuit proves ────────────────────────────────────────────────
//
//   PSR1_RELATION_V1(public: BIND ; private: W) is satisfiable for a given BIND
//   IFF there exists a witness satisfying ALL of P-01 ... P-63 simultaneously,
//   with every same-object equality discharged by a shared signal or by an
//   explicit constraint. Acceptance is exactly that conjunction. Nothing here is
//   discharged by a phrase such as "valid transition", and no predicate may be
//   dropped because a host routine returned success.
//
// ── What it deliberately does NOT prove ─────────────────────────────────────
//
//   Solana execution; nullifier or TID unusedness; the authenticated Clock, chain
//   time, finality or actual inclusion; retained root history or canonical-writer
//   lineage; actual effect execution, publication or atomic mutation. Those are
//   runtime MEASURED / chain STATEFUL obligations and are premises of the external
//   acceptance theorem, not hidden conjuncts of this relation.
//
//   In particular the relation proves that a nullifier is the CORRECT one for the
//   object being spent. It does not, and cannot, prove that the nullifier was
//   never used before.
//
// ── Public inputs (order is locked) ─────────────────────────────────────────
//
//   snarkjs public.json index -> Groth16 IC index -> signal
//   public.json[0]            -> IC[1]            -> BIND
//   (IC[0] is the Groth16 constant term, always 1 in the verifier)
//
//   nPublic = 1, IC.length = 2
//
//   BIND === N6, the root of the frozen six-node fold. The 27 statement leaves are
//   externally reconstructible, BIND-bound data carried as PRIVATE signals. NO
//   ADDITIONAL PUBLIC INPUT MAY BE ADDED: relation version, delivery, nullifier,
//   timing and every semantic object bind through BIND and through nothing else.
//   A reader who takes the closure's "bound/public values" to mean R1CS-public
//   will wrongly produce a 28-input circuit. That is the single most likely
//   misreading and it is called out here deliberately.
//
// ── Frozen parameters ───────────────────────────────────────────────────────
//
//   r      = 21888242871839275222246405745257275088548364400416034343698204186575808495617
//   M      = 2^64 - 1 = 18446744073709551615     (V_MAX and T_SCHED_MAX alike)
//   K = 2, N_IN = 2, N_OUT = 2, N_DOMAIN = 1, tree depth d = 18, D_V1 = {1}
//   TAGS   TAG_NODE = 3   GS = 9   LEAF_COMMIT = 10   NF_DERIVE = 11
//          OUTPUT_DERIVE = 16      N1..N6 = 17..22    PAYLOAD_COMMIT = 24
//   LITERALS  C_PAD = 13   PAD_NULLIFIER = 14
//   Baby Jubjub over r: a = 168700, d = 168696, cofactor 8, subgroup order l,
//   prime-order base point B. NO NEW CURVE CONSTANT IS INTRODUCED.
//
// ── No mock path ────────────────────────────────────────────────────────────
//
//   There is no bypass signal, no development-only branch and no acceptance
//   shortcut anywhere in this source. Every template ends in constraints.
//
// ── Artifact discipline ─────────────────────────────────────────────────────
//
//   circuits/ is SOURCE ONLY. No .r1cs, .wasm, .zkey, .ptau, .wtns,
//   verification_key.json, proof.json or public.json may be committed. Before any
//   artifact generation, confirm nPublic = 1 from `snarkjs r1cs info` and
//   IC.length = 2 after VK export, and record the SHA-256 of this file. See
//   docs/PSR1_RELATION_V1.md and the existing artifact-preflight runbook.

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/babyjub.circom";
include "circomlib/circuits/escalarmulany.circom";
include "circomlib/circuits/escalarmulfix.circom";

// ─────────────────────────────────────────────────────────────────────────────
// H_FOLD — the one hashing kernel
// ─────────────────────────────────────────────────────────────────────────────
//
// The role tag is an ORDINARY EXTERNAL INPUT AT POSITION 0, not a capacity value
// and not a library domain tag. Poseidon(n+1) over [tag, children...] builds the
// state [0, tag, children...] at natural width t = n + 2, which is exactly the
// frozen EC-23 profile. There is no padding entry point and no width reuse.
template PsrHFold(n) {
    signal input tag;
    signal input children[n];
    signal output out;

    component h = Poseidon(n + 1);
    h.inputs[0] <== tag;
    for (var i = 0; i < n; i++) {
        h.inputs[i + 1] <== children[i];
    }
    out <== h.out;
}

// ─────────────────────────────────────────────────────────────────────────────
// Range and canonicality
// ─────────────────────────────────────────────────────────────────────────────

/// `0 <= v <= 2^bits - 1`, by an exact decomposition. Nothing is truncated.
template RangeBits(bits) {
    signal input v;
    component b = Num2Bits(bits);
    b.in <== v;
}

/**
 * The canonical 254-bit decomposition of one Fr.
 *
 * `Num2Bits(254)` ALONE IS INSUFFICIENT: it admits the alias `a + r` whenever both
 * representations fit in 254 bits. `Num2Bits_strict` adds the AliasCheck, which is
 * precisely the second half of the frozen definition — the bits recompose to the
 * value in Fr AND their ordinary integer is strictly below r. Both halves are
 * required, and removing either one reintroduces the alias.
 */
template CanonicalFrBits() {
    signal input v;
    signal output bits[254];

    component d = Num2Bits_strict();
    d.in <== v;
    for (var i = 0; i < 254; i++) {
        bits[i] <== d.out[i];
    }
}

/**
 * FULL-FR-STRICT-ORDER: `out = 1` iff `a < b` as ordinary integers.
 *
 * Most-significant-bit lexicographic order over two canonical 254-bit vectors. At
 * the greatest differing index k, 2^k exceeds the sum of every lower-bit
 * difference, so the first difference decides. Equal vectors give `out = 0`, which
 * is what makes the comparison STRICT and what refuses a duplicate nullifier.
 *
 * The withdrawn `n = 252` expression is not used and must not be reintroduced: for
 * a = r-1, b = 0 it returns a spurious acceptance, which is full-Fr comparator
 * unsoundness rather than a tuning parameter.
 */
template FrStrictLessThan() {
    signal input a[254];
    signal input b[254];
    signal output out;

    signal lt[255];
    signal eq[255];
    signal nab[254];
    signal same[254];

    lt[254] <== 0;
    eq[254] <== 1;
    for (var i = 253; i >= 0; i--) {
        nab[i] <== (1 - a[i]) * b[i];
        lt[i] <== lt[i + 1] + eq[i + 1] * nab[i];
        same[i] <== 1 - (a[i] - b[i]) * (a[i] - b[i]);
        eq[i] <== eq[i + 1] * same[i];
    }
    out <== lt[0];
}

// ─────────────────────────────────────────────────────────────────────────────
// Schedules
// ─────────────────────────────────────────────────────────────────────────────

/// `G(u) = g0 + sum over knots with delta > 0 and tau <= u of delta`.
template ScheduleValueAt() {
    signal input g0;
    signal input tau[2];
    signal input delta[2];
    signal input u;
    signal output out;

    component le[2];
    component pos[2];
    signal live[2];
    signal term[2];
    for (var j = 0; j < 2; j++) {
        le[j] = LessEqThan(64);
        le[j].in[0] <== tau[j];
        le[j].in[1] <== u;
        pos[j] = IsZero();
        pos[j].in <== delta[j];
        live[j] <== le[j].out * (1 - pos[j].out);
        term[j] <== live[j] * delta[j];
    }
    out <== g0 + term[0] + term[1];
}

/// `v = g0 + sum over knots with delta > 0 of delta`. The terminal value.
template ScheduleTerminal() {
    signal input g0;
    signal input delta[2];
    signal output out;
    out <== g0 + delta[0] + delta[1];
}

/**
 * `N_t` STEPS 1-7 at `K = 2`, exactly as frozen.
 *
 *   1 MATURE FOLD, wide-checked: `g0' = g0 + sum{delta_j : tau_j <= t}`, and
 *     `g0' <= M` is enforced. The fold is over the exact integers, so it cannot
 *     silently wrap, and a wrap is UNSAT rather than a repaired value.
 *   2 FUTURE RETENTION: keep exactly `tau_j > t` AND `delta_j > 0`.
 *   3 COALESCE equal `tau` by exact addition.
 *   4 ZERO ELIMINATION — vacuous on the admitted domain, and still in the sequence
 *     because the frozen order does not permit deleting a step.
 *   5 SORT strictly ascending by `tau`.
 *   6 CAPACITY: at `K = 2` at most two knots can survive, so the test cannot
 *     refuse here; the refusal path exists at the host, before mutation.
 *   7 PAD to exactly `K` slots with the literal pair `(0, 0)`.
 *
 * One semantic schedule therefore has exactly one canonical encoding, and no
 * ordering, padding-position, duplicate-timestamp or zero-coordinate freedom
 * survives.
 */
template NormalizeAt() {
    signal input g0;
    signal input tau[2];
    signal input delta[2];
    signal input t;
    signal output g0p;
    signal output otau[2];
    signal output odelta[2];

    // STEP 1 — mature fold, wide-checked.
    component mature[2];
    signal matured[2];
    for (var j = 0; j < 2; j++) {
        mature[j] = LessEqThan(64);
        mature[j].in[0] <== tau[j];
        mature[j].in[1] <== t;
        matured[j] <== mature[j].out * delta[j];
    }
    g0p <== g0 + matured[0] + matured[1];
    component g0pRange = RangeBits(64);
    g0pRange.v <== g0p;

    // STEP 2 — future retention.
    component zero[2];
    signal retained[2];
    for (var j = 0; j < 2; j++) {
        zero[j] = IsZero();
        zero[j].in <== delta[j];
        retained[j] <== (1 - mature[j].out) * (1 - zero[j].out);
    }

    // STEPS 3, 5 — coalesce equal tau, then sort ascending. With two candidates the
    // five cases are exhaustive: none, only one, two at equal tau, two ascending,
    // two descending.
    component tauEq = IsEqual();
    tauEq.in[0] <== tau[0];
    tauEq.in[1] <== tau[1];
    component tauLt = LessThan(64);
    tauLt.in[0] <== tau[0];
    tauLt.in[1] <== tau[1];
    component tauGt = LessThan(64);
    tauGt.in[0] <== tau[1];
    tauGt.in[1] <== tau[0];

    signal both;
    signal only0;
    signal only1;
    both <== retained[0] * retained[1];
    only0 <== retained[0] * (1 - retained[1]);
    only1 <== (1 - retained[0]) * retained[1];

    signal bothEq;
    signal bothLt;
    signal bothGt;
    bothEq <== both * tauEq.out;
    bothLt <== both * tauLt.out;
    bothGt <== both * tauGt.out;

    // STEP 7 — pad. An unselected slot contributes the literal pair (0, 0), so the
    // suffix is canonical by construction rather than by a later repair.
    signal s0a;
    signal s0b;
    signal s0c;
    signal s0d;
    signal s0e;
    s0a <== only0 * tau[0];
    s0b <== only1 * tau[1];
    s0c <== bothEq * tau[0];
    s0e <== bothLt * tau[0];
    s0d <== bothGt * tau[1];
    otau[0] <== s0a + s0b + s0c + s0d + s0e;

    signal d0a;
    signal d0b;
    signal d0c;
    signal d0d;
    signal d0e;
    signal d0f;
    d0a <== only0 * delta[0];
    d0b <== only1 * delta[1];
    d0c <== bothEq * delta[0];
    d0d <== bothEq * delta[1];
    d0e <== bothLt * delta[0];
    d0f <== bothGt * delta[1];
    odelta[0] <== d0a + d0b + d0c + d0d + d0e + d0f;

    signal s1a;
    signal s1b;
    s1a <== bothLt * tau[1];
    s1b <== bothGt * tau[0];
    otau[1] <== s1a + s1b;

    signal d1a;
    signal d1b;
    d1a <== bothLt * delta[1];
    d1b <== bothGt * delta[0];
    odelta[1] <== d1a + d1b;
}

/**
 * The normalized input face at `w_lo`, and the frozen clause obligations on it.
 *
 * C1 no positive delta at a zero timestamp and a positive active prefix;
 * C2 `t < tau_1 < tau_2 <= T_SCHED_MAX` over the active prefix;
 * C3 every suffix slot is exactly `(0, 0)`;
 * C4 no active knot is mature at `t`;
 * C5 `v = g0 + sum delta <= V_MAX`, and `v > 0` for a live leaf;
 * C6 `dom in D_V1 = {1}` — exact finite-set membership, never a range test.
 */
template CanonicalFaceAt() {
    signal input g0;
    signal input tau[2];
    signal input delta[2];
    signal input t;
    signal input dom;
    signal input live;

    // The active prefix. `m = p0 + p0*p1`, the LEADING run of positive deltas.
    component isZero[2];
    signal positive[2];
    for (var j = 0; j < 2; j++) {
        isZero[j] = IsZero();
        isZero[j].in <== delta[j];
        positive[j] <== 1 - isZero[j].out;
    }

    // C3 — a padded slot is the literal (0, 0), and an active slot never follows a
    // padded one: slot 1 positive while slot 0 is not is refused outright.
    signal suffixActive;
    suffixActive <== (1 - positive[0]) * positive[1];
    suffixActive === 0;
    signal padTau;
    padTau <== (1 - positive[1]) * tau[1];
    padTau === 0;
    signal padTau0;
    padTau0 <== (1 - positive[0]) * tau[0];
    padTau0 === 0;

    // C1 — no positive delta at tau = 0. With C3 above, a positive slot has tau > t
    // and t is a u64, so this is implied at t > 0 and is asserted unconditionally.
    component tauZero[2];
    signal zeroTauPositive[2];
    for (var j = 0; j < 2; j++) {
        tauZero[j] = IsZero();
        tauZero[j].in <== tau[j];
        zeroTauPositive[j] <== positive[j] * tauZero[j].out;
        zeroTauPositive[j] === 0;
    }

    // C2 and C4 — the chain threaded from `t`. Both are the SAME frozen relation
    // applied at successive positions, so one walk expresses both: an active knot
    // strictly after `t`, and a strictly ascending prefix.
    component afterT = LessThan(64);
    afterT.in[0] <== t;
    afterT.in[1] <== tau[0];
    signal firstAfterT;
    firstAfterT <== positive[0] * (1 - afterT.out);
    firstAfterT === 0;

    component ascending = LessThan(64);
    ascending.in[0] <== tau[0];
    ascending.in[1] <== tau[1];
    signal strictlyAscending;
    strictlyAscending <== positive[1] * (1 - ascending.out);
    strictlyAscending === 0;

    // C5 — the terminal face, wide-checked against V_MAX. A live leaf is nonzero.
    signal v;
    v <== g0 + delta[0] + delta[1];
    component vRange = RangeBits(64);
    vRange.v <== v;
    component vZero = IsZero();
    vZero.in <== v;
    signal liveNonZero;
    liveNonZero <== live * vZero.out;
    liveNonZero === 0;

    // C6 — exact finite-set membership over D_V1 = {1}. Not a range, not a width.
    signal domOff;
    domOff <== live * (dom - 1);
    domOff === 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// Baby Jubjub — the non-circular curve, ownership and subgroup conjunction
// ─────────────────────────────────────────────────────────────────────────────
//
// THE CIRCULARITY PROHIBITION, AS AN IMPLEMENTATION RULE.
//
//   A scalar-multiplication gadget whose own correctness precondition is subgroup
//   membership MUST NOT be used to establish subgroup membership. The form "the
//   gadget accepts the point because the gadget assumes the point is valid" is
//   forbidden, and its zero-x special handling substitutes for nothing.
//
//   `[l]P = O` below is computed by ORDINARY GROUP ARITHMETIC with the LITERAL
//   subgroup order, over BabyAdd / BabyDbl, on a point whose curve membership
//   BabyCheck has ALREADY established. `l` is never reduced before being used to
//   test membership: `l mod l = 0` would make the test vacuous.
//
//   `EscalarMulAny` is used ONLY AFTER that proof, to COMPUTE `[e]P_o`. Computing
//   with a gadget whose precondition has been independently discharged is sound;
//   proving the precondition with it is not.

/// `[l]P` by double-and-add over the compile-time bits of the literal subgroup order.
template MulBySubgroupOrder() {
    signal input x;
    signal input y;
    signal output outx;
    signal output outy;

    // l = 2736030358979909402780800718157159386076813972158567259200215660948447373041
    var l = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    var bits[252];
    var nbits = 0;
    var acc = l;
    while (acc > 0) {
        bits[nbits] = acc & 1;
        acc = acc >> 1;
        nbits++;
    }

    // Accumulate most-significant bit first, starting from the identity (0, 1).
    component dbl[252];
    component add[252];
    signal accx[253];
    signal accy[253];
    accx[0] <== 0;
    accy[0] <== 1;
    var step = 0;
    for (var i = nbits - 1; i >= 0; i--) {
        dbl[step] = BabyDbl();
        dbl[step].x <== accx[step];
        dbl[step].y <== accy[step];
        if (bits[i] == 1) {
            add[step] = BabyAdd();
            add[step].x1 <== dbl[step].xout;
            add[step].y1 <== dbl[step].yout;
            add[step].x2 <== x;
            add[step].y2 <== y;
            accx[step + 1] <== add[step].xout;
            accy[step + 1] <== add[step].yout;
        } else {
            accx[step + 1] <== dbl[step].xout;
            accy[step + 1] <== dbl[step].yout;
        }
        step++;
    }
    outx <== accx[step];
    outy <== accy[step];
}

/**
 * `VALID_OWN(P_o)` — five conjuncts, each proved from fixed verified parameters or
 * from a conjunct already established, never from the gadget under test.
 *
 *   1 canonical: both coordinates are canonical Fr in [0, r). A byte boundary that
 *     silently reduces is refused rather than repaired.
 *   2 on-curve: `168700 x^2 + y^2 = 1 + 168696 x^2 y^2`, by the curve equation over
 *     the fixed parameters. BabyCheck is that equation and nothing else.
 *   3 subgroup: `[l]P = O`, by group multiplication with the literal `l`, on a point
 *     conjunct 2 has already placed on the curve.
 *   4 nonidentity: `P != O` and explicitly `own != 0`, which also excludes the
 *     order-2 point `(0, -1)`.
 *   5 unique lift: for `P = (x, y)` the other same-x lift is `(x, -y) = -P + T` with
 *     `T = (0, -1)` of order two. `T` lies outside the odd-order subgroup, so the
 *     other lift CANNOT also belong to it. Conjuncts 2, 3 and 4 therefore already
 *     pin the unique valid lift, and NO ARBITRARY SIGN CONVENTION REPLACES IT. This
 *     is the injectivity of `x` on the prime-order subgroup, carried as a theorem
 *     over the parameters rather than as a stored parity bit.
 */
template ValidOwn() {
    signal input x;
    signal input y;

    // 1 — canonical coordinates.
    component cx = CanonicalFrBits();
    cx.v <== x;
    component cy = CanonicalFrBits();
    cy.v <== y;

    // 2 — on the curve.
    component curve = BabyCheck();
    curve.x <== x;
    curve.y <== y;

    // 3 — prime-order subgroup, on a point already proved to be on the curve.
    component order = MulBySubgroupOrder();
    order.x <== x;
    order.y <== y;
    order.outx === 0;
    order.outy === 1;

    // 4 — nonidentity. `x != 0` excludes both O = (0, 1) and the order-2 point
    // (0, -1) in one constraint, because those are the only curve points with x = 0.
    component xZero = IsZero();
    xZero.in <== x;
    xZero.out === 0;
}

/// A group scalar in `[1, l-1]`: 251 bits is NOT sufficient on its own.
template ScalarInDomain() {
    signal input s;
    signal output bits[251];

    component d = Num2Bits(251);
    d.in <== s;
    for (var i = 0; i < 251; i++) {
        bits[i] <== d.out[i];
    }

    // s != 0
    component z = IsZero();
    z.in <== s;
    z.out === 0;

    // s < l, compared against the literal subgroup order over the 251-bit domain.
    // A 251-bit bound alone admits every value in [l, 2^251), which is why the
    // explicit comparison is here and may not be removed.
    component lt = LessThan(252);
    lt.in[0] <== s;
    lt.in[1] <== 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    lt.out === 1;
}

// ─────────────────────────────────────────────────────────────────────────────
// Commitments, nullifiers and membership
// ─────────────────────────────────────────────────────────────────────────────

/// `GS = H(9, g0, tau1, delta1, tau2, delta2)` then `C = H(10, GS, own, dom, r, nk)`.
template LeafCommit() {
    signal input g0;
    signal input tau[2];
    signal input delta[2];
    signal input own;
    signal input dom;
    signal input rNote;
    signal input nk;
    signal output gs;
    signal output commitment;

    component gsFold = PsrHFold(5);
    gsFold.tag <== 9;
    gsFold.children[0] <== g0;
    gsFold.children[1] <== tau[0];
    gsFold.children[2] <== delta[0];
    gsFold.children[3] <== tau[1];
    gsFold.children[4] <== delta[1];
    gs <== gsFold.out;

    // The Gscript root enters as ONE CHILD at position 1. The five raw atoms are
    // never flattened into the outer node.
    component cFold = PsrHFold(5);
    cFold.tag <== 10;
    cFold.children[0] <== gs;
    cFold.children[1] <== own;
    cFold.children[2] <== dom;
    cFold.children[3] <== rNote;
    cFold.children[4] <== nk;
    commitment <== cFold.out;
}

/// The depth-18 membership fold. Directions are Boolean and are the witness's own.
template MerklePath18() {
    signal input leaf;
    signal input siblings[18];
    signal input directions[18];
    signal output root;

    signal cur[19];
    signal left[18];
    signal right[18];
    component node[18];
    cur[0] <== leaf;
    for (var h = 0; h < 18; h++) {
        directions[h] * (directions[h] - 1) === 0;
        left[h] <== cur[h] + directions[h] * (siblings[h] - cur[h]);
        right[h] <== siblings[h] + directions[h] * (cur[h] - siblings[h]);
        node[h] = PsrHFold(2);
        node[h].tag <== 3;
        node[h].children[0] <== left[h];
        node[h].children[1] <== right[h];
        cur[h + 1] <== node[h].out;
    }
    root <== cur[18];
}

/// `D_o(k) = H(16, k, x(S_o), E, o, B01, B02, B03, B04)`. Eight children, t = 10.
template DeliveryMask() {
    signal input k;
    signal input sharedX;
    signal input ephemeralPublic;
    signal input slot;
    signal input b01;
    signal input b02;
    signal input b03;
    signal input b04;
    signal output out;

    component f = PsrHFold(8);
    f.tag <== 16;
    f.children[0] <== k;
    f.children[1] <== sharedX;
    f.children[2] <== ephemeralPublic;
    f.children[3] <== slot;
    f.children[4] <== b01;
    f.children[5] <== b02;
    f.children[6] <== b03;
    f.children[7] <== b04;
    out <== f.out;
}

// ─────────────────────────────────────────────────────────────────────────────
// The composed relation
// ─────────────────────────────────────────────────────────────────────────────

template PSR1_RELATION_V1() {
    // ── The one public input ────────────────────────────────────────────────
    signal input BIND;

    // ── The 27 statement leaves, in frozen physical order ───────────────────
    //
    // PRIVATE. They are externally reconstructible BIND-bound data, not public
    // inputs. Where a leaf is also derived below, the derived signal is wired in
    // directly or tied by an explicit equality; there is no parallel copy that
    // could diverge from the semantic object.
    signal input B01;
    signal input B02;
    signal input B03;
    signal input B04;
    signal input B06;
    signal input B05a[2];
    signal input B05b[2];
    signal input B07[2];
    signal input B08;
    signal input B09[2];
    signal input B12[2];
    signal input B11;
    signal input wLo;
    signal input wHi;
    signal input B21;
    signal input B14;
    signal input B13a;
    signal input B13b;
    signal input B13c;
    signal input B16;
    signal input B17;
    signal input B18;

    // ── The consumed openings ───────────────────────────────────────────────
    signal input inG0[2];
    signal input inTau[2][2];
    signal input inDelta[2][2];
    signal input inOwn[2];
    signal input inDom[2];
    signal input inRNote[2];
    signal input inNk[2];
    signal input inSiblings[2][18];
    signal input inDirections[2][18];

    // ── The delivered openings ──────────────────────────────────────────────
    signal input outG0[2];
    signal input outTau[2][2];
    signal input outDelta[2][2];
    signal input outOwn[2];
    signal input outY[2];
    signal input outDom[2];

    // ── Scalars ─────────────────────────────────────────────────────────────
    //
    // ONE common owner secret, ONE transition ephemeral. A per-input secret and a
    // per-output ephemeral are not expressible: there is one cell for each.
    signal input sk;
    signal input e;

    // ── Activation ──────────────────────────────────────────────────────────
    //
    // ACTIVITY IS A PREFIX, NEVER A SET. `a[i] = [i <= B06]`, `p[o] = [o <= B08]`
    // is the EXACT predicate: a Boolean vector with the right sum but the wrong
    // shape is UNSAT. The masks are DERIVED from the counts, so a non-prefix
    // pattern has no representation.
    signal a[2];
    signal p[2];
    component b06Bits = Num2Bits(2);
    b06Bits.in <== B06;
    component b08Bits = Num2Bits(2);
    b08Bits.in <== B08;
    component b06le2 = LessEqThan(3);
    b06le2.in[0] <== B06;
    b06le2.in[1] <== 2;
    b06le2.out === 1;
    component b08le2 = LessEqThan(3);
    b08le2.in[0] <== B08;
    b08le2.in[1] <== 2;
    b08le2.out === 1;

    component aMask[2];
    component pMask[2];
    for (var i = 0; i < 2; i++) {
        aMask[i] = LessEqThan(3);
        aMask[i].in[0] <== i + 1;
        aMask[i].in[1] <== B06;
        a[i] <== aMask[i].out;
        pMask[i] = LessEqThan(3);
        pMask[i].in[0] <== i + 1;
        pMask[i].in[1] <== B08;
        p[i] <== pMask[i].out;
    }
    a[0] + a[1] === B06;
    p[0] + p[1] === B08;

    // The effect-leg mask. `B14 = 1` IFF `A > 0 OR S_eff > 0`.
    B14 * (B14 - 1) === 0;
    component aRange = RangeBits(64);
    aRange.v <== B13b;
    component sRange = RangeBits(64);
    sRange.v <== B13c;
    component aZero = IsZero();
    aZero.in <== B13b;
    component sZero = IsZero();
    sZero.in <== B13c;
    signal bothZero;
    bothZero <== aZero.out * sZero.out;
    B14 === 1 - bothZero;
    // `B13a#1 = d`: the active leg carries 1, the inactive leg carries 0.
    B13a === B14;

    // ── RC-03 — the five inactive literals ──────────────────────────────────
    //
    // Canonical encoding and economic contribution are INDEPENDENT obligations. A
    // nonzero value at any of these positions is UNSAT for the whole relation,
    // regardless of whether a generic calculator successfully hashed it, and
    // regardless of whether economics is masked at that slot.
    for (var i = 0; i < 2; i++) {
        (1 - a[i]) * B05a[i] === 0;
        (1 - a[i]) * B05b[i] === 0;
    }
    (1 - B14) * B13b === 0;
    (1 - B14) * B13c === 0;
    (1 - B14) * B16 === 0;

    // ── Versions and the remaining literal / reservation rules ──────────────
    B01 === 1;
    B02 === 2;

    // Inactive B07 is the padding nullifier; an ACTIVE slot may never carry it.
    component nfIsPad[2];
    for (var i = 0; i < 2; i++) {
        (1 - a[i]) * (B07[i] - 14) === 0;
        nfIsPad[i] = IsEqual();
        nfIsPad[i].in[0] <== B07[i];
        nfIsPad[i].in[1] <== 14;
        a[i] * nfIsPad[i].out === 0;
    }

    // Inactive B09 is C_PAD and inactive B12 is the literal zero; an ACTIVE output
    // may carry neither C_PAD nor the empty-leaf digest.
    signal emptyLeaf;
    component emptyFold = PsrHFold(5);
    emptyFold.tag <== 10;
    emptyFold.children[0] <== 0;
    emptyFold.children[1] <== 0;
    emptyFold.children[2] <== 0;
    emptyFold.children[3] <== 0;
    emptyFold.children[4] <== 0;
    emptyLeaf <== emptyFold.out;

    component cIsPad[2];
    component cIsEmpty[2];
    for (var o = 0; o < 2; o++) {
        (1 - p[o]) * (B09[o] - 13) === 0;
        (1 - p[o]) * B12[o] === 0;
        cIsPad[o] = IsEqual();
        cIsPad[o].in[0] <== B09[o];
        cIsPad[o].in[1] <== 13;
        p[o] * cIsPad[o].out === 0;
        cIsEmpty[o] = IsEqual();
        cIsEmpty[o].in[0] <== B09[o];
        cIsEmpty[o].in[1] <== emptyLeaf;
        p[o] * cIsEmpty[o].out === 0;
    }

    // RES R-2: a live shard identity is at least 1; 0 is reserved as "no root
    // domain". RES R-3: a registered interface identity is at least 1.
    component shardRange[2];
    component shardZero[2];
    for (var i = 0; i < 2; i++) {
        shardRange[i] = RangeBits(64);
        shardRange[i].v <== B05a[i];
        shardZero[i] = IsZero();
        shardZero[i].in <== B05a[i];
        a[i] * shardZero[i].out === 0;
    }
    component ifaceZero = IsZero();
    ifaceZero.in <== B16;
    B14 * ifaceZero.out === 0;

    // `B21` is nonzero and a u64 UNCONDITIONALLY, including a null transition.
    component b21Range = RangeBits(64);
    b21Range.v <== B21;
    component b21Zero = IsZero();
    b21Zero.in <== B21;
    b21Zero.out === 0;

    // `B17` / `B18` are canonical Fr leaves only. No preimage schema is imposed on
    // them here, and none may be added: their content is a runtime obligation.
    component b17Canon = CanonicalFrBits();
    b17Canon.v <== B17;
    component b18Canon = CanonicalFrBits();
    b18Canon.v <== B18;
    component b03Canon = CanonicalFrBits();
    b03Canon.v <== B03;
    component b04Canon = CanonicalFrBits();
    b04Canon.v <== B04;

    // ── The two-endpoint window (RC-02) ─────────────────────────────────────
    //
    // Ordering is NON-STRICT and unconditional: equal endpoints are valid. The
    // circuit proves neither the Clock, nor chain-time progression, nor finality,
    // nor actual inclusion; the runtime requires `w_lo <= s <= w_hi` separately.
    component wLoRange = RangeBits(64);
    wLoRange.v <== wLo;
    component wHiRange = RangeBits(64);
    wHiRange.v <== wHi;
    component ordered = LessEqThan(64);
    ordered.in[0] <== wLo;
    ordered.in[1] <== wHi;
    ordered.out === 1;

    // ── The common owner and the ephemeral ──────────────────────────────────
    //
    // `Pub(sk) = x([sk]B)` over the PRIME-ORDER base point, and `E = x([e]B)`.
    // Both scalars are proved to be in `[1, l-1]` first; `sk` proves nonidentity
    // subgroup status for the consumed owner BY CONSTRUCTION.
    var BASE[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    component eDomain = ScalarInDomain();
    eDomain.s <== e;
    component eMul = EscalarMulFix(251, BASE);
    for (var i = 0; i < 251; i++) {
        eMul.e[i] <== eDomain.bits[i];
    }
    // `E` is UNCONDITIONAL: it exists and is nonzero even with zero outputs.
    B11 === eMul.out[0];
    component b11Zero = IsZero();
    b11Zero.in <== B11;
    b11Zero.out === 0;

    // The `sk` cell is zero EXACTLY when `B06 = 0`, and is a domain scalar
    // otherwise. The domain proof is gated so a null transition stays satisfiable.
    component b06Zero = IsZero();
    b06Zero.in <== B06;
    b06Zero.out * sk === 0;
    signal skGated;
    skGated <== sk + b06Zero.out;
    component skDomain = ScalarInDomain();
    skDomain.s <== skGated;
    component skMul = EscalarMulFix(251, BASE);
    for (var i = 0; i < 251; i++) {
        skMul.e[i] <== skDomain.bits[i];
    }
    signal commonOwner;
    commonOwner <== skMul.out[0];

    // ── The consumed side ───────────────────────────────────────────────────
    component inGsRange[2][5];
    component inCommit[2];
    component inPath[2];
    component inNf[2];
    component inNorm[2];
    component inFace[2];
    component inEmpty[2];
    component inValueAtWLo[2];
    component inTerminal[2];
    signal inV[2];
    signal inG[2];

    for (var i = 0; i < 2; i++) {
        // Raw atoms: five u64 schedule atoms; the four identity atoms are canonical
        // Fr and `dom` is additionally a u64 identifier.
        inGsRange[i][0] = RangeBits(64);
        inGsRange[i][0].v <== inG0[i];
        inGsRange[i][1] = RangeBits(64);
        inGsRange[i][1].v <== inTau[i][0];
        inGsRange[i][2] = RangeBits(64);
        inGsRange[i][2].v <== inDelta[i][0];
        inGsRange[i][3] = RangeBits(64);
        inGsRange[i][3].v <== inTau[i][1];
        inGsRange[i][4] = RangeBits(64);
        inGsRange[i][4].v <== inDelta[i][1];

        // Every ABSENT supplied cell is the literal zero. An unused ABI cell is not
        // a live leaf and not a valid recipient; a nonzero one is UNSAT.
        (1 - a[i]) * inG0[i] === 0;
        (1 - a[i]) * inTau[i][0] === 0;
        (1 - a[i]) * inDelta[i][0] === 0;
        (1 - a[i]) * inTau[i][1] === 0;
        (1 - a[i]) * inDelta[i][1] === 0;
        (1 - a[i]) * inOwn[i] === 0;
        (1 - a[i]) * inDom[i] === 0;
        (1 - a[i]) * inRNote[i] === 0;
        (1 - a[i]) * inNk[i] === 0;
        for (var h = 0; h < 18; h++) {
            (1 - a[i]) * inSiblings[i][h] === 0;
            (1 - a[i]) * inDirections[i][h] === 0;
        }

        // Ownership: the SAME common `sk` for every active input, never a per-input
        // secret — there is only one cell.
        a[i] * (inOwn[i] - commonOwner) === 0;

        // GS and C over the SAME raw atoms, then membership over the SAME C, then
        // the nullifier over the SAME `nk` atom and that SAME C. A nullifier for a
        // different object would need a different C, which the path refuses.
        inCommit[i] = LeafCommit();
        inCommit[i].g0 <== inG0[i];
        inCommit[i].tau[0] <== inTau[i][0];
        inCommit[i].tau[1] <== inTau[i][1];
        inCommit[i].delta[0] <== inDelta[i][0];
        inCommit[i].delta[1] <== inDelta[i][1];
        inCommit[i].own <== inOwn[i];
        inCommit[i].dom <== inDom[i];
        inCommit[i].rNote <== inRNote[i];
        inCommit[i].nk <== inNk[i];

        // Genesis exclusion: an active commitment is never the empty-leaf digest.
        inEmpty[i] = IsEqual();
        inEmpty[i].in[0] <== inCommit[i].commitment;
        inEmpty[i].in[1] <== emptyLeaf;
        a[i] * inEmpty[i].out === 0;

        inPath[i] = MerklePath18();
        inPath[i].leaf <== inCommit[i].commitment;
        for (var h = 0; h < 18; h++) {
            inPath[i].siblings[h] <== inSiblings[i][h];
            inPath[i].directions[h] <== inDirections[i][h];
        }
        a[i] * (inPath[i].root - B05b[i]) === 0;

        inNf[i] = PsrHFold(2);
        inNf[i].tag <== 11;
        inNf[i].children[0] <== inNk[i];
        inNf[i].children[1] <== inCommit[i].commitment;
        a[i] * (inNf[i].out - B07[i]) === 0;

        // Normalization at `w_lo` — the SAME `w_lo` signal that sits at N4 and that
        // gates the first economic check. There is no second endpoint cell.
        inNorm[i] = NormalizeAt();
        inNorm[i].g0 <== inG0[i];
        inNorm[i].tau[0] <== inTau[i][0];
        inNorm[i].tau[1] <== inTau[i][1];
        inNorm[i].delta[0] <== inDelta[i][0];
        inNorm[i].delta[1] <== inDelta[i][1];
        inNorm[i].t <== wLo;

        // The normalized face, and a live nonzero terminal value. Normalization
        // touches the SCHEDULE ONLY: `own`, `dom`, `r_note` and `nk` pass through
        // unchanged, which is why C and NF stay the ORIGINAL opening's.
        inFace[i] = CanonicalFaceAt();
        inFace[i].g0 <== inNorm[i].g0p;
        inFace[i].tau[0] <== inNorm[i].otau[0];
        inFace[i].tau[1] <== inNorm[i].otau[1];
        inFace[i].delta[0] <== inNorm[i].odelta[0];
        inFace[i].delta[1] <== inNorm[i].odelta[1];
        inFace[i].t <== wLo;
        inFace[i].dom <== inDom[i];
        inFace[i].live <== a[i];

        inValueAtWLo[i] = ScheduleValueAt();
        inValueAtWLo[i].g0 <== inNorm[i].g0p;
        inValueAtWLo[i].tau[0] <== inNorm[i].otau[0];
        inValueAtWLo[i].tau[1] <== inNorm[i].otau[1];
        inValueAtWLo[i].delta[0] <== inNorm[i].odelta[0];
        inValueAtWLo[i].delta[1] <== inNorm[i].odelta[1];
        inValueAtWLo[i].u <== wLo;
        inG[i] <== inValueAtWLo[i].out;

        inTerminal[i] = ScheduleTerminal();
        inTerminal[i].g0 <== inNorm[i].g0p;
        inTerminal[i].delta[0] <== inNorm[i].odelta[0];
        inTerminal[i].delta[1] <== inNorm[i].odelta[1];
        inV[i] <== inTerminal[i].out;
    }

    // ── Nullifier order ─────────────────────────────────────────────────────
    //
    // `B06 = 2` IFF exactly one comparison is enabled, on the adjacent active pair,
    // requiring STRICT `NF_1 < NF_2` in canonical full-Fr integer order. At
    // `B06 in {0, 1}` nothing is compared and NO PADDING VALUE PARTICIPATES.
    component nfBits0 = CanonicalFrBits();
    nfBits0.v <== inNf[0].out;
    component nfBits1 = CanonicalFrBits();
    nfBits1.v <== inNf[1].out;
    component nfOrder = FrStrictLessThan();
    for (var i = 0; i < 254; i++) {
        nfOrder.a[i] <== nfBits0.bits[i];
        nfOrder.b[i] <== nfBits1.bits[i];
    }
    signal comparisonEnabled;
    comparisonEnabled <== a[0] * a[1];
    comparisonEnabled * (1 - nfOrder.out) === 0;

    // ── The delivered side ──────────────────────────────────────────────────
    component outOwnValid[2];
    component outShared[2];
    component outOwnBits[2];
    component mask[2][8];
    component outCommit[2];
    component payload[2];
    component outFace[2];
    component outRange[2][5];
    component outTerminal[2];
    signal outV[2];
    signal cipher[2][6];
    signal outRNote[2];
    signal outNk[2];

    for (var o = 0; o < 2; o++) {
        // Absent cells are zero, and an absent recipient never invokes validation.
        (1 - p[o]) * outG0[o] === 0;
        (1 - p[o]) * outTau[o][0] === 0;
        (1 - p[o]) * outDelta[o][0] === 0;
        (1 - p[o]) * outTau[o][1] === 0;
        (1 - p[o]) * outDelta[o][1] === 0;
        (1 - p[o]) * outOwn[o] === 0;
        (1 - p[o]) * outY[o] === 0;
        (1 - p[o]) * outDom[o] === 0;

        // The canonical output schedule, evaluated at `w_hi`: active `tau` strictly
        // in the FUTURE of the window, active `delta >= 1`, padded knot exactly
        // (0, 0), canonical suffix, no duplicate timestamp, no mature knot.
        outRange[o][0] = RangeBits(64);
        outRange[o][0].v <== outG0[o];
        outRange[o][1] = RangeBits(64);
        outRange[o][1].v <== outTau[o][0];
        outRange[o][2] = RangeBits(64);
        outRange[o][2].v <== outDelta[o][0];
        outRange[o][3] = RangeBits(64);
        outRange[o][3].v <== outTau[o][1];
        outRange[o][4] = RangeBits(64);
        outRange[o][4].v <== outDelta[o][1];

        outFace[o] = CanonicalFaceAt();
        outFace[o].g0 <== outG0[o];
        outFace[o].tau[0] <== outTau[o][0];
        outFace[o].tau[1] <== outTau[o][1];
        outFace[o].delta[0] <== outDelta[o][0];
        outFace[o].delta[1] <== outDelta[o][1];
        outFace[o].t <== wHi;
        outFace[o].dom <== outDom[o];
        outFace[o].live <== p[o];

        // `dom_o = 1` exactly for a positive output.
        p[o] * (outDom[o] - 1) === 0;

        outTerminal[o] = ScheduleTerminal();
        outTerminal[o].g0 <== outG0[o];
        outTerminal[o].delta[0] <== outDelta[o][0];
        outTerminal[o].delta[1] <== outDelta[o][1];
        outV[o] <== outTerminal[o].out;

        // VALID_OWN on the SAME `own` atom that feeds `GS_o`, `C_o`, the plaintext
        // and the economics. A gated form keeps a null transition satisfiable while
        // refusing any free coordinate at a POSITIVE slot.
        outOwnValid[o] = ValidOwn();
        outOwnValid[o].x <== outOwn[o] + (1 - p[o]) * BASE[0];
        outOwnValid[o].y <== outY[o] + (1 - p[o]) * BASE[1];

        // `S_o = [e]P_o` — THAT exact recipient point and THAT exact ephemeral.
        // EscalarMulAny is used to COMPUTE, after ValidOwn has independently proved
        // the precondition; it is never the proof of that precondition.
        outShared[o] = EscalarMulAny(251);
        for (var i = 0; i < 251; i++) {
            outShared[o].e[i] <== eDomain.bits[i];
        }
        outShared[o].p[0] <== outOwnValid[o].x;
        outShared[o].p[1] <== outOwnValid[o].y;

        // The eight governed selectors. `k = 5` is `own` — owner-held, neither
        // derived nor transported — so it DOES NOT EXIST in this transcript.
        var SELECTORS[8] = [0, 1, 2, 3, 4, 6, 7, 8];
        for (var s = 0; s < 8; s++) {
            mask[o][s] = DeliveryMask();
            mask[o][s].k <== SELECTORS[s];
            mask[o][s].sharedX <== outShared[o].out[0];
            mask[o][s].ephemeralPublic <== B11;
            mask[o][s].slot <== o + 1;
            mask[o][s].b01 <== B01;
            mask[o][s].b02 <== B02;
            mask[o][s].b03 <== B03;
            mask[o][s].b04 <== B04;
        }

        // `r_note_o` and `nk_o` are NOT supplied: they ARE `D_o(7)` and `D_o(8)`,
        // and they are consumed by the very `C_o` that becomes `B09#o`. That single
        // wiring is what makes a split-object proof unrepresentable.
        outRNote[o] <== mask[o][6].out;
        outNk[o] <== mask[o][7].out;

        // The plaintext masked into `c[o,k]` is the SAME opening that feeds `GS_o`
        // and the economics, so `B12#o` and `B09#o` cannot describe different
        // objects. The addition is the ONE authorized modular wrap in the relation.
        cipher[o][0] <== outG0[o] + mask[o][0].out;
        cipher[o][1] <== outTau[o][0] + mask[o][1].out;
        cipher[o][2] <== outDelta[o][0] + mask[o][2].out;
        cipher[o][3] <== outTau[o][1] + mask[o][3].out;
        cipher[o][4] <== outDelta[o][1] + mask[o][4].out;
        cipher[o][5] <== outDom[o] + mask[o][5].out;

        // `slot_in_D = slot_in_B12 = physical_BIND_position = literal o`.
        payload[o] = PsrHFold(7);
        payload[o].tag <== 24;
        payload[o].children[0] <== o + 1;
        for (var c = 0; c < 6; c++) {
            payload[o].children[c + 1] <== cipher[o][c];
        }
        p[o] * (payload[o].out - B12[o]) === 0;

        outCommit[o] = LeafCommit();
        outCommit[o].g0 <== outG0[o];
        outCommit[o].tau[0] <== outTau[o][0];
        outCommit[o].tau[1] <== outTau[o][1];
        outCommit[o].delta[0] <== outDelta[o][0];
        outCommit[o].delta[1] <== outDelta[o][1];
        outCommit[o].own <== outOwn[o];
        outCommit[o].dom <== outDom[o];
        outCommit[o].rNote <== outRNote[o];
        outCommit[o].nk <== outNk[o];
        p[o] * (outCommit[o].commitment - B09[o]) === 0;
    }

    // ── Accessibility over the finite breakpoint set ────────────────────────
    //
    // `Q = {w_lo} union {active knot times of positive outputs}`, and
    // `|Q| <= 1 + N_OUT * K = 5`. The set is built STRUCTURALLY: an inactive knot
    // position contributes `w_lo`, a duplicate evaluation which the accepted rule
    // expressly permits. A host-supplied check set therefore cannot omit a required
    // knot, because there is no host-supplied set — coverage is structural.
    //
    // INPUT-ONLY KNOT TIMES ARE DELIBERATELY ABSENT. `F` cannot decrease at one, so
    // such a check is redundant; no authority requires it and none is added.
    signal q[5];
    q[0] <== wLo;
    signal knotLive[4];
    component knotZero[4];
    var slotIndex = 0;
    for (var o = 0; o < 2; o++) {
        for (var j = 0; j < 2; j++) {
            knotZero[slotIndex] = IsZero();
            knotZero[slotIndex].in <== outDelta[o][j];
            knotLive[slotIndex] <== p[o] * (1 - knotZero[slotIndex].out);
            q[slotIndex + 1] <== wLo + knotLive[slotIndex] * (outTau[o][j] - wLo);
            slotIndex++;
        }
    }

    // P6-ECON-A, finite form. Both sides live in [0, 3M] — 66 bits — so the
    // comparison corresponds to the intended integer fact rather than a field one.
    component lhsAt[5][2];
    component rhsAt[5][2];
    signal lhs[5];
    signal rhs[5];
    component lhsRange[5];
    component rhsRange[5];
    component affordable[5];
    for (var k = 0; k < 5; k++) {
        for (var o = 0; o < 2; o++) {
            lhsAt[k][o] = ScheduleValueAt();
            lhsAt[k][o].g0 <== outG0[o];
            lhsAt[k][o].tau[0] <== outTau[o][0];
            lhsAt[k][o].tau[1] <== outTau[o][1];
            lhsAt[k][o].delta[0] <== outDelta[o][0];
            lhsAt[k][o].delta[1] <== outDelta[o][1];
            lhsAt[k][o].u <== q[k];
            rhsAt[k][o] = ScheduleValueAt();
            rhsAt[k][o].g0 <== inNorm[o].g0p;
            rhsAt[k][o].tau[0] <== inNorm[o].otau[0];
            rhsAt[k][o].tau[1] <== inNorm[o].otau[1];
            rhsAt[k][o].delta[0] <== inNorm[o].odelta[0];
            rhsAt[k][o].delta[1] <== inNorm[o].odelta[1];
            rhsAt[k][o].u <== q[k];
        }
        lhs[k] <== lhsAt[k][0].out + lhsAt[k][1].out + B13c;
        rhs[k] <== rhsAt[k][0].out + rhsAt[k][1].out + B13b;
        lhsRange[k] = RangeBits(66);
        lhsRange[k].v <== lhs[k];
        rhsRange[k] = RangeBits(66);
        rhsRange[k].v <== rhs[k];
        affordable[k] = LessEqThan(66);
        affordable[k].in[0] <== lhs[k];
        affordable[k].in[1] <== rhs[k];
        affordable[k].out === 1;
    }

    // P6-ECON-B — TERMINAL CONSERVATION, a separate EQUALITY and never inferred
    // from the inequalities above. Finite inequalities alone can leave `F_inf > 0`
    // (unsettled destruction); terminal equality alone permits acceleration. Both
    // are required, and neither substitutes for the other.
    signal terminalLhs;
    signal terminalRhs;
    terminalLhs <== outV[0] + outV[1] + B13c;
    terminalRhs <== inV[0] + inV[1] + B13b;
    component terminalLhsRange = RangeBits(66);
    terminalLhsRange.v <== terminalLhs;
    component terminalRhsRange = RangeBits(66);
    terminalRhsRange.v <== terminalRhs;
    terminalLhs === terminalRhs;

    // P-SETTLE-ISOLATION — independent of both economic laws. `S_eff > 0` implies
    // `Lambda_i(w_lo) = 0` for EVERY active input. Economics can pass while a mixed
    // locked input makes settlement forbidden, and no liquid-part exception exists.
    signal settling;
    settling <== 1 - sZero.out;
    signal lambda[2];
    for (var i = 0; i < 2; i++) {
        lambda[i] <== inV[i] - inG[i];
        settling * lambda[i] === 0;
    }

    // ── BIND — the 27 frozen leaves, six nodes, root ────────────────────────
    //
    // Shared tags, child order and leaf positions are OBLIGATIONS, not values that
    // happen to match a fixture. `w_lo` and `w_hi` are NOT interchangeable, and the
    // arity-4 CONTEXT form is superseded: N4 has four children plus its tag.
    component n1 = PsrHFold(4);
    n1.tag <== 17;
    n1.children[0] <== B01;
    n1.children[1] <== B02;
    n1.children[2] <== B03;
    n1.children[3] <== B04;

    component n2 = PsrHFold(7);
    n2.tag <== 18;
    n2.children[0] <== B06;
    n2.children[1] <== B05a[0];
    n2.children[2] <== B05b[0];
    n2.children[3] <== B07[0];
    n2.children[4] <== B05a[1];
    n2.children[5] <== B05b[1];
    n2.children[6] <== B07[1];

    component n3 = PsrHFold(5);
    n3.tag <== 19;
    n3.children[0] <== B08;
    n3.children[1] <== B09[0];
    n3.children[2] <== B12[0];
    n3.children[3] <== B09[1];
    n3.children[4] <== B12[1];

    component n4 = PsrHFold(4);
    n4.tag <== 20;
    n4.children[0] <== B11;
    n4.children[1] <== wLo;
    n4.children[2] <== wHi;
    n4.children[3] <== B21;

    component n5 = PsrHFold(7);
    n5.tag <== 21;
    n5.children[0] <== B14;
    n5.children[1] <== B13a;
    n5.children[2] <== B13b;
    n5.children[3] <== B13c;
    n5.children[4] <== B16;
    n5.children[5] <== B17;
    n5.children[6] <== B18;

    component n6 = PsrHFold(5);
    n6.tag <== 22;
    n6.children[0] <== n1.out;
    n6.children[1] <== n2.out;
    n6.children[2] <== n3.out;
    n6.children[3] <== n4.out;
    n6.children[4] <== n5.out;

    // The single public edge. `N6` is the SAME signal the fold produced.
    n6.out === BIND;
}

// The public input order is locked here: [BIND]. nPublic = 1, IC.length = 2.
// Adding a second public input changes the verifier ABI, the VK and the accepted
// statement, and is outside this relation.
component main {public [BIND]} = PSR1_RELATION_V1();
