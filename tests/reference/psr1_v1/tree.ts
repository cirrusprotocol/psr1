// PSR-1 Lite V1 — the REFERENCE commitment tree. Non-production.
//
// See ./README.md. This is a conformance producer, not an authority. It is written
// over the reference H_FOLD of ./hfold, whose ARK and MDS are REGENERATED from the
// pinned Grain generator, so it shares no parameter material with the production
// path and no permutation implementation with either other producer.
//
// INDEPENDENCE IS THE POINT, SO THE FORMULATION IS DELIBERATELY NOT THE PRODUCTION
// ONE. The names, the carrier shapes and the internal algorithms here were chosen to
// differ from lib/psr1/tree.ts wherever the frozen semantics leave a choice:
//
//   * the frontier is ONE array of `bigint | null` — a null slot IS an unoccupied
//     level — rather than a value array beside a parallel occupancy array;
//   * the carry chain counts its trailing ones up front and folds that many levels,
//     rather than testing and clearing a bit at a time;
//   * witness siblings are derived by ITERATIVE BOTTOM-UP LEVEL COMPRESSION of the
//     retained leaf row, rather than by top-down recursive subtree descent.
//
// Two producers that agree while disagreeing this much about how to get there is
// evidence; two producers that agree because one was transcribed from the other is
// not. Nothing in this file is imported from lib/psr1, and nothing here reads a
// fixture, a committed table or another producer's result.
//
// WHAT THIS FILE IS NOT.
//   No handler, no account layout, no on-chain state, no root ring, no spend
//   authorization, no BIND, no nullifier, no TID and no delivery semantics live here
//   or may be added here. Tree membership is a data property at this batch.

import { hFold, BN254_FR_MODULUS } from "./hfold";
import { TAG_PSR1_V1_LEAF_COMMIT } from "../../../lib/zk_indexer/psr1_identity_registry";
import { TAG_NODE } from "../../../lib/zk_indexer/constants";

// The two role numerals are IMPORTED, never re-transcribed — the same discipline
// checkpoint 3 already applies to CS-01/CS-02. `TAG_PSR1_V1_LEAF_COMMIT` is CS-02,
// the PSR leaf-commitment role, and `TAG_NODE` is the EXISTING shared note-family
// node role, numeral 3. B06 allocates NO new identity numeral: the tree reuses the
// node role every other tree in this repository already uses, and separates itself
// from the note family through its LEAF, not through a new node tag. Both are
// numerals consumed as inputs, which is exactly what the isolation boundary permits
// a reference module to take from a registry.

// ── Frozen shape ───────────────────────────────────────────────────────────────

/** Depth in HASH STEPS. A membership path has exactly this many siblings. */
export const REFERENCE_TREE_DEPTH = 18;

/** `2 ** 18`. The last valid insertion position is `REFERENCE_TREE_CAPACITY - 1`. */
export const REFERENCE_TREE_CAPACITY = 262144;

/** Levels 0 .. 18 inclusive — one more than the depth, so the full tree has a root. */
export const REFERENCE_EMPTY_CHAIN_LENGTH = 19;

/** The count of zero children in the CS-02 all-zero preimage seeding level 0. */
const EMPTY_LEAF_ZERO_CHILDREN = 5;

// ── Refusal identity ───────────────────────────────────────────────────────────

/**
 * The four refusal reasons, kept distinguishable.
 *
 * These are implementation refusal identities in the established conformance style.
 * They are NOT protocol verdicts, they name no clause, and nothing here invents a
 * verdict name.
 */
export type ReferenceTreeRefusalReason =
  | "NonCanonicalLeaf"
  | "TreeFull"
  | "IndexOutOfRange"
  | "WitnessLengthNotD";

/** A refusal that names its own reason. The four are never fused. */
export class ReferenceTreeRefusal extends Error {
  readonly reason: ReferenceTreeRefusalReason;

  constructor(reason: ReferenceTreeRefusalReason, detail: string) {
    super(`${reason}: ${detail}`);
    this.name = "ReferenceTreeRefusal";
    this.reason = reason;
    Object.setPrototypeOf(this, ReferenceTreeRefusal.prototype);
  }
}

function withinField(x: bigint): boolean {
  return typeof x === "bigint" && x >= 0n && x < BN254_FR_MODULUS;
}

function wholeNumber(x: number): boolean {
  return typeof x === "number" && Number.isInteger(x);
}

// ── The node function and the empty chain ──────────────────────────────────────

/**
 * `H_NODE(left, right) = H_FOLD(TAG_NODE, left, right)`.
 *
 * ORDERED children at external inputs 1 and 2, immediately after the position-0 role
 * tag. NO SORTING: the argument order is the tree's left/right order, and reversing
 * it is a different node.
 */
export function referenceNodeHash(left: bigint, right: bigint): bigint {
  return hFold(TAG_NODE, [left, right]);
}

/**
 * The nineteen empty-chain entries, rebuilt from the recurrence on every call.
 *
 *   entry[0]   = H_FOLD(CS-02, 0, 0, 0, 0, 0)          five zero children, t = 7
 *   entry[h+1] = H_NODE(entry[h], entry[h])
 *
 * Nothing is cached at module scope and no digest is written down. A stored table
 * would be a second authority, and a reference producer that reads one is no longer
 * an independent producer.
 */
export function referenceEmptyChain(): bigint[] {
  const chain: bigint[] = [];
  chain.push(
    hFold(
      TAG_PSR1_V1_LEAF_COMMIT,
      new Array(EMPTY_LEAF_ZERO_CHILDREN).fill(0n) as bigint[]
    )
  );
  while (chain.length < REFERENCE_EMPTY_CHAIN_LENGTH) {
    const below = chain[chain.length - 1];
    chain.push(referenceNodeHash(below, below));
  }
  return chain;
}

/** `true` iff a leaf may still be inserted at this append position. */
export function referenceAdmitsAppendAt(nextAppendIndex: number): boolean {
  return (
    wholeNumber(nextAppendIndex) &&
    nextAppendIndex >= 0 &&
    nextAppendIndex < REFERENCE_TREE_CAPACITY
  );
}

// ── Witness shape ──────────────────────────────────────────────────────────────

/**
 * A witness of exactly `REFERENCE_TREE_DEPTH` levels, leaf-to-root, LSB-first.
 *
 * `path[0]` is the leaf-level sibling; `digits[h] = (leafIndex >> h) & 1`, where 0
 * means the current node is the LEFT child. No level index is carried: an exact
 * `d`-length path is required instead of a level binding.
 */
export interface ReferenceMembershipWitness {
  readonly leafIndex: number;
  readonly path: bigint[];
  readonly digits: number[];
  readonly root: bigint;
}

/**
 * The 18-step reconstruction. Digits are derived from `leafIndex`, never read from a
 * witness field, so a witness carrying digits that disagree with its index cannot
 * steer this fold.
 *
 * There is no early exit and no intermediate comparison: the caller compares once,
 * after exactly 18 iterations have run.
 */
export function referenceReconstructRoot(
  commitment: bigint,
  leafIndex: number,
  path: readonly bigint[]
): bigint {
  if (
    !wholeNumber(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= REFERENCE_TREE_CAPACITY
  )
    throw new ReferenceTreeRefusal(
      "IndexOutOfRange",
      `referenceReconstructRoot: ${String(leafIndex)} is outside 0 .. ${
        REFERENCE_TREE_CAPACITY - 1
      }`
    );
  if (!Array.isArray(path) || path.length !== REFERENCE_TREE_DEPTH)
    throw new ReferenceTreeRefusal(
      "WitnessLengthNotD",
      `referenceReconstructRoot: a path is exactly ${REFERENCE_TREE_DEPTH} siblings; ` +
        `a shorter or longer one is refused, never padded and never truncated`
    );
  if (!withinField(commitment))
    throw new ReferenceTreeRefusal(
      "NonCanonicalLeaf",
      "referenceReconstructRoot: the commitment is not a canonical Fr"
    );

  let carried = commitment;
  for (let level = 0; level < REFERENCE_TREE_DEPTH; level += 1) {
    const goesRight = ((leafIndex >> level) & 1) === 1;
    carried = goesRight
      ? referenceNodeHash(path[level], carried)
      : referenceNodeHash(carried, path[level]);
  }
  return carried;
}

/** Reconstruct, then compare ONCE against the accepted root. */
export function referenceVerifyMembership(
  commitment: bigint,
  leafIndex: number,
  path: readonly bigint[],
  acceptedRoot: bigint
): boolean {
  return referenceReconstructRoot(commitment, leafIndex, path) === acceptedRoot;
}

// ── Run-compressed rows — a TRANSIENT evaluation structure, not a history ───────
//
// A tree row is a sequence of node values. At the capacity boundary a row begins
// with a quarter of a million equal entries, and hashing that row pair by pair would
// cost more reference permutations than the whole suite can afford. So each row is
// carried here as adjacent RUNS of equal values, and a pair of equal runs is hashed
// ONCE and repeated.
//
// THIS IS NOT A SECOND HISTORY REPRESENTATION. It is a local variable inside one
// witness derivation, rebuilt from the one retained leaf array on every call, and it
// is never stored on the tree, never exposed, and never consulted by append, by the
// frontier or by the root. Deleting it would change the cost of `witnessAt` and
// nothing else about any value it returns.

interface ValueRun {
  value: bigint;
  count: number;
}

function appendRun(row: ValueRun[], value: bigint, count: number): void {
  if (count <= 0) return;
  const tail = row.length > 0 ? row[row.length - 1] : undefined;
  if (tail !== undefined && tail.value === value) tail.count += count;
  else row.push({ value, count });
}

function runsFromLeaves(leaves: readonly bigint[]): ValueRun[] {
  const row: ValueRun[] = [];
  for (const leaf of leaves) appendRun(row, leaf, 1);
  return row;
}

function rowLength(row: readonly ValueRun[]): number {
  let total = 0;
  for (const run of row) total += run.count;
  return total;
}

/** The value at `position`, or `absent` when the row does not reach that far. */
function valueAt(
  row: readonly ValueRun[],
  position: number,
  absent: bigint
): bigint {
  let seen = 0;
  for (const run of row) {
    if (position < seen + run.count) return run.value;
    seen += run.count;
  }
  return absent;
}

/**
 * Fold one row into the row above it.
 *
 * Entries pair left-to-right. A final odd entry pairs with the empty subtree of the
 * level being left, which is exactly what an absent right sibling is. Equal adjacent
 * pairs collapse into one hash evaluation and one run.
 */
function foldRowUp(
  row: readonly ValueRun[],
  emptyBelow: bigint,
  hash: (l: bigint, r: bigint) => bigint
): ValueRun[] {
  const above: ValueRun[] = [];
  let runIndex = 0;
  let consumed = 0;

  while (runIndex < row.length) {
    const run = row[runIndex];
    const remaining = run.count - consumed;

    if (remaining >= 2) {
      const pairs = Math.floor(remaining / 2);
      appendRun(above, hash(run.value, run.value), pairs);
      consumed += pairs * 2;
      if (consumed === run.count) {
        runIndex += 1;
        consumed = 0;
      }
      continue;
    }

    // Exactly one entry is left in this run; its partner is the next row entry, or
    // the empty subtree when the row ends here.
    const left = run.value;
    runIndex += 1;
    consumed = 0;
    if (runIndex < row.length) {
      const nextRun = row[runIndex];
      appendRun(above, hash(left, nextRun.value), 1);
      consumed = 1;
      if (consumed === nextRun.count) {
        runIndex += 1;
        consumed = 0;
      }
    } else {
      appendRun(above, hash(left, emptyBelow), 1);
    }
  }

  return above;
}

// ── The reference tree ─────────────────────────────────────────────────────────

/**
 * The reference PSR commitment tree.
 *
 * The frontier is ONE array of 19 slots; `null` IS the unoccupied level. The frozen
 * invariant, for every reachable leaf count `n` and every level `h` in 0..18:
 *
 *     slot h is non-null  <=>  ((n >> h) & 1) === 1
 *     and a non-null slot holds the root of the LAST COMPLETE level-h subtree.
 *
 * THE RETAINED LEAF ROW is this producer's own append history, and its only one:
 *
 *     leaves.length === leafCount        in every reachable state
 *     leaves[i]     === the leaf admitted at position i
 *
 * A frontier digest is not invertible, so witnesses cannot be served from the 19
 * slots alone; this row is where they come from. It is private, it is this
 * producer's OWN input — never another producer's, never a fixture — and there is no
 * setter for it. One successful append pushes exactly one leaf; a refusal pushes
 * nothing.
 */
export class ReferenceCommitmentTree {
  private readonly slots: (bigint | null)[];
  private readonly leaves: bigint[];
  private readonly emptyChain: bigint[];
  private count: number;

  /** A fresh empty tree. No depth argument, no table argument, no state argument. */
  constructor() {
    this.emptyChain = referenceEmptyChain();
    this.slots = new Array(REFERENCE_EMPTY_CHAIN_LENGTH).fill(null);
    this.leaves = [];
    this.count = 0;
  }

  /** Successful insertions so far; also the next position to be assigned. */
  get leafCount(): number {
    return this.count;
  }

  /** The next append position. Identical to `leafCount`. */
  get nextPosition(): number {
    return this.count;
  }

  /** A copy of the 19 slots; `null` marks an unoccupied level. */
  frontierSnapshot(): (bigint | null)[] {
    return this.slots.slice();
  }

  /** A copy of the empty chain this instance derived at construction. */
  emptyChainSnapshot(): bigint[] {
    return this.emptyChain.slice();
  }

  /**
   * The root, derived on demand.
   *
   * A full tree's root is the slot the last carry landed on, reached with NO hashing
   * at all. Otherwise exactly `REFERENCE_TREE_DEPTH` evaluations run, folding the
   * occupied slots on the left and the empty chain on the right.
   */
  currentRoot(): bigint {
    if (this.count === REFERENCE_TREE_CAPACITY) {
      const top = this.slots[REFERENCE_TREE_DEPTH];
      if (top === null)
        throw new Error(
          "referenceCurrentRoot: a full tree must occupy the top slot"
        );
      return top;
    }

    let carried = this.emptyChain[0];
    for (let level = 0; level < REFERENCE_TREE_DEPTH; level += 1) {
      const occupant = this.slots[level];
      carried =
        occupant === null
          ? referenceNodeHash(carried, this.emptyChain[level])
          : referenceNodeHash(occupant, carried);
    }
    return carried;
  }

  /**
   * Insert one commitment; return the position it took.
   *
   * Admission runs entirely before any mutation, canonicality FIRST so that an input
   * violating both rules names the canonicality reason. No further admission rule
   * exists: duplicate values are ordinary, and the all-zero CS-02 digest is not
   * specially refused.
   */
  appendCommitment(commitment: bigint): number {
    if (!withinField(commitment))
      throw new ReferenceTreeRefusal(
        "NonCanonicalLeaf",
        "appendCommitment: a value at or above r is refused and never reduced"
      );
    if (!referenceAdmitsAppendAt(this.count))
      throw new ReferenceTreeRefusal(
        "TreeFull",
        `appendCommitment: no position remains; ${
          REFERENCE_TREE_CAPACITY - 1
        } was the last`
      );

    const position = this.count;

    // How many complete subtrees this leaf closes: the trailing ones of the position.
    // Counted up front, then folded, so the loop below has a fixed trip count.
    let carries = 0;
    while (((position >> carries) & 1) === 1) carries += 1;

    let carried = commitment;
    for (let level = 0; level < carries; level += 1) {
      const occupant = this.slots[level];
      if (occupant === null)
        throw new Error(
          `referenceAppend: slot ${level} must be occupied at position ${position}`
        );
      carried = referenceNodeHash(occupant, carried);
      this.slots[level] = null;
    }
    this.slots[carries] = carried;

    this.count = position + 1;
    this.leaves.push(commitment);
    return position;
  }

  /**
   * The witness for a position this tree holds. INDEX-BOUND — there is no door that
   * takes a commitment VALUE and answers with a witness, an index or a list of them.
   *
   * A PURE read. The retained row, the slots, the count and the root are untouched;
   * calling this repeatedly, in any order, returns byte-identical results.
   *
   * Derivation is iterative and bottom-up: the retained leaf row is folded one level
   * at a time, and at each level the sibling of the tracked position is read off the
   * row before the fold. Positions the row does not reach are, by definition, empty
   * subtrees at that level.
   */
  witnessAt(leafIndex: number): ReferenceMembershipWitness {
    if (!wholeNumber(leafIndex) || leafIndex < 0)
      throw new ReferenceTreeRefusal(
        "IndexOutOfRange",
        `witnessAt: ${String(leafIndex)} is not a non-negative integer position`
      );
    if (leafIndex >= REFERENCE_TREE_CAPACITY)
      throw new ReferenceTreeRefusal(
        "IndexOutOfRange",
        `witnessAt: ${leafIndex} is beyond the capacity ${REFERENCE_TREE_CAPACITY}`
      );
    if (leafIndex >= this.count)
      throw new ReferenceTreeRefusal(
        "IndexOutOfRange",
        `witnessAt: position ${leafIndex} holds no leaf; leafCount=${this.count}`
      );

    // One hash memo for this derivation. Equal pairs are evaluated once.
    const pairMemo = new Map<string, bigint>();
    const hash = (l: bigint, r: bigint): bigint => {
      const key = `${l.toString(16)}|${r.toString(16)}`;
      const seen = pairMemo.get(key);
      if (seen !== undefined) return seen;
      const value = referenceNodeHash(l, r);
      pairMemo.set(key, value);
      return value;
    };

    let row = runsFromLeaves(this.leaves);
    let position = leafIndex;
    const path: bigint[] = [];
    const digits: number[] = [];

    for (let level = 0; level < REFERENCE_TREE_DEPTH; level += 1) {
      digits.push(position & 1);
      path.push(valueAt(row, position ^ 1, this.emptyChain[level]));
      row = foldRowUp(row, this.emptyChain[level], hash);
      position = position >> 1;
    }

    return {
      leafIndex,
      path,
      digits,
      root: this.currentRoot(),
    };
  }

  /** Row length at level 0. Present for the boundary harness only. */
  retainedLeafCount(): number {
    return this.leaves.length;
  }

  /** The leaf this producer admitted at `position`, from its OWN retained row. */
  retainedLeafAt(position: number): bigint {
    if (
      !wholeNumber(position) ||
      position < 0 ||
      position >= this.leaves.length
    )
      throw new ReferenceTreeRefusal(
        "IndexOutOfRange",
        `retainedLeafAt: ${String(position)} is outside the retained row`
      );
    return this.leaves[position];
  }

  /** See `testOnlyFrontierFromRepeatedLeafPrefix`. Reachable only from it. */
  private seedRepeatedLeafPrefix(leaf: bigint, n: number): void {
    // Complete level-h subtree roots of a range holding only `leaf`, by doubling.
    // 18 evaluations regardless of n; no append runs and no transition is replayed.
    const doubled: bigint[] = [leaf];
    while (doubled.length < REFERENCE_EMPTY_CHAIN_LENGTH) {
      const below = doubled[doubled.length - 1];
      doubled.push(referenceNodeHash(below, below));
    }

    for (let level = 0; level < REFERENCE_EMPTY_CHAIN_LENGTH; level += 1)
      this.slots[level] = ((n >> level) & 1) === 1 ? doubled[level] : null;
    this.count = n;

    // The ORDINARY retained row: the history left by n successful appends of `leaf`
    // IS n copies of `leaf`, so exactly that is written, directly. Nothing hashes
    // here and no append executes, so the append call counts stay uncontaminated.
    this.leaves.length = 0;
    for (let i = 0; i < n; i += 1) this.leaves.push(leaf);
  }
}

/**
 * The reference half of the §9.2 test-only reachable-state door.
 *
 * This module is NON-PRODUCTION in its entirety, so the door needs no marker in its
 * name to stay out of production — nothing under lib/ or programs/ may import this
 * file at all, and the isolation guard enforces that independently.
 *
 * It takes exactly `(leaf, n)`. It DERIVES the slots by doubling and the occupancy
 * from the frontier bit rule itself. It accepts no slot value, no occupancy flag, no
 * root, no index and no witness, so an incoherent state cannot be expressed through
 * it. It returns a FRESH tree and can mutate no existing one. Depth stays 18 and the
 * empty chain stays the PSR chain. `appendCommitment`, `currentRoot` and `witnessAt`
 * on the result are the ordinary reference implementations, unchanged.
 */
export function testOnlyFrontierFromRepeatedLeafPrefix(
  leaf: bigint,
  n: number
): ReferenceCommitmentTree {
  if (!withinField(leaf))
    throw new ReferenceTreeRefusal(
      "NonCanonicalLeaf",
      "testOnlyFrontierFromRepeatedLeafPrefix: the prefix leaf is not canonical"
    );
  if (!wholeNumber(n) || n < 0)
    throw new ReferenceTreeRefusal(
      "IndexOutOfRange",
      `testOnlyFrontierFromRepeatedLeafPrefix: n must be a whole count, got ${String(
        n
      )}`
    );
  if (n > REFERENCE_TREE_CAPACITY)
    throw new ReferenceTreeRefusal(
      "IndexOutOfRange",
      `testOnlyFrontierFromRepeatedLeafPrefix: n=${n} exceeds capacity ` +
        `${REFERENCE_TREE_CAPACITY} and names no reachable state`
    );

  const tree = new ReferenceCommitmentTree();
  const seeder = tree as unknown as RepeatedLeafPrefixSeeder;
  seeder.seedRepeatedLeafPrefix(leaf, n);
  return tree;
}

/** The private seeder's shape, named only so the door's cast reads plainly. */
interface RepeatedLeafPrefixSeeder {
  seedRepeatedLeafPrefix(leaf: bigint, n: number): void;
}
