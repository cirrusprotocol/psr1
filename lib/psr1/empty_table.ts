// PSR-1 Lite V1 — THE PSR EMPTY CHAIN, derived at runtime from its recurrence.
//
// B06. Nineteen entries, levels 0 .. 18 INCLUSIVE, for the d = 18 PSR commitment
// tree. This module declares NO append behaviour, no frontier, no witness and no
// capacity predicate: it carries the empty chain and nothing else.
//
// THE TABLE IS A DERIVED CACHE, NEVER AN AUTHORITY.
//
//   EMPTY[0]    = H_FOLD( CS-02 , 0 , 0 , 0 , 0 , 0 )      five zero children, t = 7
//   EMPTY[h+1]  = H_FOLD( TAG_NODE , EMPTY[h] , EMPTY[h] )  h = 0 .. 17,      t = 4
//
// The RECURRENCE is normative; any stored table is a cache of it. No literal digest
// is committed to this file, and none may be added: a hand-written table is a second
// authority that can silently drift from the kernel every other PSR object hashes
// through. The suites recompute all nineteen entries in three languages and compare
// them entry by entry, which is only a real gate while the values live nowhere but
// in the recurrence.
//
// EMPTY[0] IS NOT THE NOTE-FAMILY EMPTY LEAF.
//   The legacy note chain is TAG_LEAF-rooted with 21 entries over levels 0..20; this
//   chain is CS-02-rooted with 19 entries over levels 0..18. They are different
//   objects and no value crosses between them. This module therefore reaches the
//   note-tree constants for nothing at all.
//
// READINESS. Every export here hashes, so `initPsr1HFold()` must have been awaited
// once in the process first — the same precondition every other PSR hashing surface
// in this directory carries. Readiness is not protocol state and mints no refusal.

import { hFold } from "./hfold";
import { TAG_PSR1_V1_LEAF_COMMIT } from "./constants";
import { TAG_NODE } from "../zk_indexer/constants";

/** Levels 0 .. 18 inclusive: `d + 1` entries for `d = 18`. */
export const PSR1_V1_EMPTY_TABLE_LENGTH = 19;

/** The number of zero children in the CS-02 all-zero preimage that seeds level 0. */
const PSR1_V1_EMPTY_LEAF_CHILD_COUNT = 5;

/**
 * `H_NODE(left, right)` as this module needs it for the doubling step.
 *
 * Declared locally and deliberately NOT imported from `./tree`: the empty chain is
 * the tree's input, so importing the tree here would make the dependency circular
 * and would put the chain downstream of the very module it feeds. Both sites are one
 * `hFold` call with the same frozen role tag at external input 0, so they cannot
 * express different node functions.
 */
function emptyChainNode(left: bigint, right: bigint): bigint {
  return hFold(TAG_NODE, [left, right]);
}

/**
 * Compute all nineteen PSR empty-chain entries from the recurrence.
 *
 * Returns a FRESH frozen array on every call. Nothing is memoized across calls: a
 * module-level cache would be a stored table by another name, and callers that
 * compare two independently produced tables must be comparing two independent
 * computations for the comparison to mean anything.
 *
 * `result[h]` is the root of a COMPLETE level-`h` subtree containing no insertions.
 * `result[18]` is therefore the root of a tree with zero insertions.
 */
export function computePsr1V1EmptyTable(): readonly bigint[] {
  const table: bigint[] = new Array(PSR1_V1_EMPTY_TABLE_LENGTH);

  // Level 0 — the PSR-owned CS-02 all-zero preimage digest at its ORDINARY width.
  // Five zero children give the natural width t = 7; the zeros are ordinary Fr
  // values, not padding, and this call is not a width-reuse door.
  const zeroChildren: bigint[] = new Array(PSR1_V1_EMPTY_LEAF_CHILD_COUNT).fill(
    0n
  );
  table[0] = hFold(TAG_PSR1_V1_LEAF_COMMIT, zeroChildren);

  // Levels 1 .. 18 — the doubling recurrence, one H_NODE evaluation per level.
  for (let h = 0; h + 1 < PSR1_V1_EMPTY_TABLE_LENGTH; h++) {
    table[h + 1] = emptyChainNode(table[h], table[h]);
  }

  return Object.freeze(table);
}

/**
 * `EMPTY[18]` — the root of a PSR commitment tree with zero insertions.
 *
 * Derived from the same recurrence on every call, never read from a stored entry.
 */
export function psr1V1EmptyRoot(): bigint {
  return computePsr1V1EmptyTable()[PSR1_V1_EMPTY_TABLE_LENGTH - 1];
}
