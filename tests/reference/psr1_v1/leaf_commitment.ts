// PSR-1 Lite V1 — Batch 3 CHECKPOINT 3: the pure deterministic leaf calculator.
//
// NON-PRODUCTION. See ./README.md. This module computes the frozen TWO-NODE leaf
// fold (NEM §7.2/§7.3) over NINE supplied atoms, using the merged reference
// H_FOLD, and NOTHING ELSE.
//
// WHAT THIS DOOR IS
//   A CALCULATOR over supplied atoms. It takes the nine atoms A0..A8 in their
//   frozen slot-major order and returns the two inert deterministic roots the
//   construction produces. COMPUTE_COMMITMENT != COMMIT_ELIGIBILITY: this door
//   does not decide whether its atoms are canonical under E01, satisfy C1-C6,
//   are eligible for COMMIT, are publishable, are insertable, or came from a
//   verified opening. It asserts none of those things for the caller.
//
// WHAT THIS DOOR IS NOT
//   It is NOT a commitment authority. NEM §4.3 E08-5 says COMMIT "MUST NOT be
//   evaluated on an opening that fails E01's canonicality gate or C1-C6", and
//   that a value computed from such an opening "is not a PSR-1 Lite V1
//   commitment". That second clause is decisive, and it separates three layers:
//
//     A  the raw mathematical fold mapping — deterministic roots from Fr atoms;
//     B  THIS MODULE — a pure calculator exposing only those inert roots;
//     C  the later protocol COMMIT action — which MUST establish E01 and all of
//        C1-C6 BEFORE treating, binding, publishing or inserting a calculated
//        value as a PSR-1 Lite V1 commitment.
//
//   This module is layer B exactly. Its output IS `COMMIT(theta)` only once
//   layer C has established E01 canonicality and C1-C6 — which this module
//   neither performs nor asserts, and which nothing here weakens. A caller that
//   skips layer C holds a field element, not a commitment.
//
//   It performs NO normalization: nothing is sorted, coalesced, zero-dropped,
//   padded, moved, re-timestamped or repaired, and it never calls
//   `constructSuccessorSchedule`. It evaluates NO clause and reads no verdict:
//   it never calls `evaluateCandidateClauseValidity`. Checkpoint 1 and
//   checkpoint 2 are NOT imported — not a door, not a type, not an inert
//   numeral — and neither module is edited. Checkpoint 2's precedent of
//   importing `V_MAX` and `K` from checkpoint 1 is deliberately NOT followed:
//   checkpoint 2 needed those numerals to state its clauses; checkpoint 3 bounds
//   nothing, so it needs none. No brand, Symbol, WeakSet, registry or capability
//   token is used — DATA_PREDICATES_ONLY.
//
// WHAT IS DELIBERATELY ABSENT — later work, not oversight
//   COMMIT eligibility and the eligible-COMMIT flow; the E01 encoding gate (the
//   32-byte big-endian decode, the u64 range discipline on g0/tau/delta, `own`
//   in the image of Pub, the D enumeration and width, the §11.2 output byte
//   form); C1-C6; D_V1 membership; publication; tree insertion; membership;
//   n_out_pos; NF / EC-21 and nullifier flow; consumed-opening integration;
//   F-08 / F-10 closure; zero-face classes; proof/witness; circuit; programs/;
//   crates/; lib/ production code; validator; devnet; byte/hex serialization;
//   fixtures; emitter; scanner; B20 windows; T-B'; T-C; ORD; BIND. No parent B03
//   blocker is closed here.
//
// THE ARITHMETIC BOUNDARY, AND WHAT IT IS NOT
//   Three requirements are arithmetic preconditions without which H_FOLD cannot
//   compute at all, and ALL THREE ARE ALREADY ENFORCED INSIDE THE REUSED
//   PRIMITIVE. No guard is added here and nothing is caught here:
//
//     A-1  every atom is a canonical Fr, a bigint with 0 <= x < r.
//          `assertCanonicalFr` REJECTS x < 0 and x >= r and NEVER REDUCES
//          (NEM §11.2 forbids silent reduction).
//     A-2  each node presents exactly five children, so t = 7, a whitelisted
//          width. Structural in the fixed types below; `assertWhitelistedWidth`
//          is the mechanical backstop.
//     A-3  N_GSCRIPT is `state[0]` of a permutation and is therefore canonical
//          by construction, so the outer node's position-1 child is always in
//          range. No check is needed and none is added.
//
//   An atom outside canonical Fr makes the call THROW FROM THE H_FOLD INPUT
//   CONTRACT. That is an arithmetic precondition failure — API misuse — exactly
//   as checkpoints 1 and 2 rule for out-of-domain input. It is NOT a semantic
//   refusal: it carries no clause meaning and no refusal identifier, and this
//   module defines no `try`, no `catch`, no result variant and no error ABI for
//   it. The H_FOLD scalar-domain precondition is NOT the E01 byte / u64 / domain
//   / key-image eligibility gate, and must never be read as one.
//
// THE FROZEN CONSTRUCTION — NEM §5.3 (atom order) and §7.2/§7.3 (topology),
// normative, transcribed verbatim and implemented in exactly this shape:
//
//   ATOM ORDER, 0-based, SLOT-MAJOR — §5.2 expressly refutes (g0, t1, t2, d1, d2):
//
//     A0 g0 · A1 tau_1 · A2 delta_1 · A3 tau_2 · A4 delta_2 ·
//     A5 own · A6 dom · A7 r · A8 nk
//
//     Gscript = A0..A4 (2K+1 = 5) · own,dom,r,nk = A5..A8 · nine atoms (2K+5).
//
//   TWO NODES, TWO ROLE TAGS, DEPTH 2, STRICTLY BOTTOM-UP:
//
//     N_GSCRIPT := H_FOLD( CS-01 , A0 , A1 , A2 , A3 , A4 )
//     N_LEAF    := H_FOLD( CS-02 , N_GSCRIPT , A5 , A6 , A7 , A8 )
//
//   Position 1 of the outer node is THE GSCRIPT SUBTREE ROOT SCALAR, never the
//   five raw Gscript atoms. Positions 2..5 are A5..A8 as themselves, each
//   exactly one Fr. Both nodes: one tag at external input 0, five children, six
//   external inputs, t = 7, output `state[0]`, one canonical Fr.
//
//   EVALUATION ORDER: N_GSCRIPT first, then N_LEAF.
//
//   There is NO extra domain separator, no omitted atom, no reordered atom, no
//   convenience hash, no packed atom pair, no per-knot node, no flat node and no
//   re-association. A flat nine-child leaf is refused by NEM §7.1 ON PRINCIPLE
//   rather than on capacity, and per-knot (tau_j, delta_j) nodes are refused as
//   gratuitous. NEM §7.3: "No alternate equivalent tree is permitted … Topology
//   equality is checked structurally … not by output comparison." Do not
//   silently flatten, and do not add nesting.

import { hFold } from "./hfold";
import {
  TAG_PSR1_V1_GSCRIPT_FOLD,
  TAG_PSR1_V1_LEAF_COMMIT,
} from "../../../lib/zk_indexer/psr1_identity_registry";

// The two role numerals are IMPORTED, never re-transcribed. `TAG_PSR1_V1_GSCRIPT_FOLD`
// is CS-01 and `TAG_PSR1_V1_LEAF_COMMIT` is CS-02, from the merged D1 identity
// registry. The isolation boundary expressly permits this: its
// ALLOWED_IDENTITY_REGISTRIES contains that registry, because a registry "carr[ies]
// numerals, not encoding behaviour, and the reference consumes them as inputs".
// Checkpoint 3 is the FIRST module to use CS-01/CS-02 SEMANTICALLY — a wrong numeral
// here silently yields a wrong digest rather than a loud failure — so a third
// transcription of the numerals would be pure drift surface. Neither is re-exported.

/**
 * One knot slot of the supplied preimage: a timestamp `tau` and an increment
 * `delta`.
 *
 * Declared locally on purpose. Checkpoint 1's `CanonicalKnotSlot` asserts a
 * qualifier an arbitrary supplied pair has not earned, and checkpoint 2's
 * `CandidateKnotSlot` asserts an under-evaluation posture this module does not
 * take: nothing here is being evaluated. All three stay structurally
 * compatible, so a checkpoint 1 result or a checkpoint 2 subject needs no cast —
 * that is convenience, and never authority.
 */
export interface PreimageKnotSlot {
  readonly tau: bigint;
  readonly delta: bigint;
}

/**
 * The nine supplied atoms, in the frozen slot-major order.
 *
 * `preimage` is NEM §4.3's own heading word — "E08 — the leaf commitment
 * preimage". The name is NOT `Verified*`, `Valid*`, `Eligible*` or
 * `CanonicalOpening*`: frozen authority grants none of those qualifications to an
 * arbitrary supplied atom bundle, and this module asserts none on the caller's
 * behalf.
 *
 * `t` is ABSENT BY DESIGN: it is normalization and validity context, never a leaf
 * atom, and carrying it would imply this calculator knows about mint slots. `m` is
 * absent too — never an input (NEM §4.1) and never in the fold (§7.4), so the two
 * slots fold identically whatever their shape.
 */
export interface LeafCommitmentPreimageK2 {
  readonly g0: bigint;
  readonly slots: readonly [PreimageKnotSlot, PreimageKnotSlot];
  readonly own: bigint;
  readonly dom: bigint;
  readonly r: bigint;
  readonly nk: bigint;
}

/**
 * The two inert deterministic roots, and nothing else.
 *
 * `gscriptCommitment` is observable because NEM §7.3 forbids proving topology by
 * output comparison. With the subtree root visible, a suite shows POSITIVELY that
 * A5..A8 do not enter the inner node and that position 1 of the outer node is that
 * scalar — structural evidence rather than a collision argument. It is the minimum
 * that demonstrates the two-stage construction.
 *
 * ABSENT, DELIBERATELY: any `valid` boolean, any eligibility boolean, a COMMIT
 * outcome, a refusal code, publication or insertion status, an outcome
 * discriminator, a byte/hex serialization, a caller-supplied `m`, and any count or
 * length. There is no discriminated union because this module has no refusal, so a
 * discriminator would encode variance that does not exist.
 *
 * NO STABLE PRODUCTION RESULT ABI IS DEFINED OR IMPLIED.
 */
export interface LeafCommitmentResult {
  readonly gscriptCommitment: bigint;
  readonly leafCommitment: bigint;
}

/**
 * The inner node: `N_GSCRIPT := H_FOLD(CS-01, A0, A1, A2, A3, A4)`.
 *
 * MODULE-PRIVATE ON PURPOSE, mirroring checkpoint 1's private kernel. Its value
 * is already observable through the result, so exporting it would create a
 * second, untyped commitment door for no gain. Five children, six external inputs
 * including the tag, t = 7, one canonical Fr out.
 */
function foldGscriptNode(
  g0: bigint,
  slots: readonly [PreimageKnotSlot, PreimageKnotSlot]
): bigint {
  return hFold(TAG_PSR1_V1_GSCRIPT_FOLD, [
    g0, // A0
    slots[0].tau, // A1
    slots[0].delta, // A2
    slots[1].tau, // A3
    slots[1].delta, // A4
  ]);
}

/**
 * THE CALCULATOR — the one public semantic door of checkpoint 3.
 *
 * Computes `N_GSCRIPT` over A0..A4, then `N_LEAF` over that subtree root
 * followed by A5..A8, and returns both as inert data. Bottom-up, in that order.
 *
 * The outer fold receives the Gscript root AS ONE CHILD; the five raw Gscript
 * atoms are never flattened into it.
 *
 * PURE. `preimage` and its slots are read and never mutated; the result is
 * freshly constructed; no state, cache or memo is retained between calls, so the
 * same atoms always produce the same roots. Out-of-range atoms throw from the
 * H_FOLD input contract and are given no semantic meaning here.
 */
export function computeLeafCommitment(
  preimage: LeafCommitmentPreimageK2
): LeafCommitmentResult {
  const gscriptCommitment = foldGscriptNode(preimage.g0, preimage.slots);

  const leafCommitment = hFold(TAG_PSR1_V1_LEAF_COMMIT, [
    gscriptCommitment, // position 1 — the Gscript SUBTREE ROOT, not raw atoms
    preimage.own, // A5
    preimage.dom, // A6
    preimage.r, // A7
    preimage.nk, // A8
  ]);

  return { gscriptCommitment, leafCommitment };
}
