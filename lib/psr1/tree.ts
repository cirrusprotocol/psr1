// PSR-1 Lite V1 — THE PSR COMMITMENT TREE. Production frontier, d = 18.
//
// B06. Pure, in-memory append math over the one production H_FOLD kernel. This
// module is ALGORITHM AND DATA ONLY: it declares no handler, no account layout, no
// on-chain state, no root ring, no retained-root policy and no spend authorization.
// Holding a membership witness here confers nothing — root acceptance and every
// writer semantic belong to later batches, not to this file.
//
// THE NODE FUNCTION
//   H_NODE(left, right) = H_FOLD( TAG_NODE , left , right )
//   The role tag sits at external input 0; the children follow in ORDERED (left,
//   right) positions. THERE IS NO SORTING. A sorted-pair node function would make
//   two different trees hash alike and is not this construction.
//
// THE ONE HASH DOOR
//   Every evaluation in this file goes through `./hfold`. A direct call to the
//   Poseidon primitive that bypassed that module would be a divergence door, and
//   `./hfold`'s own header records that none exists. This file adds none either.
//
// CAPACITY
//   d = 18, capacity 2^18 = 262144, valid append positions 0 .. 262143, and
//   `nextAppendIndex` ranges over 0 .. 262144 inclusive. 262144 is REACHABLE and
//   denotes the exhausted tree; it is not itself an insertion position. There is
//   exactly ONE stopping condition and exactly ONE capacity predicate.
//
// NO LOOKUP-BY-VALUE DOOR.
//   Membership is INDEX-BOUND, always. There is no `getProofByCommitment`-shaped
//   export and no `indicesOfCommitment`-shaped export here, and neither may be
//   added. Duplicate commitment values are permitted and are two distinct
//   POSITIONAL memberships; a by-value door would silently pick one of them, which
//   is exactly the legacy note-tree behaviour this construction does not inherit.
//   `append` already returns the authoritative index, so no lookup is needed.
//
// NO CONSTRUCTION DOORS.
//   The constructor takes nothing. There is no depth argument, no injectable empty
//   table, no injectable node hash, no root setter, no frontier setter, no index
//   setter, no alternate-depth entry point and no second capacity constant.
//
// READINESS. `initPsr1HFold()` must have been awaited once in the process before any
// call here hashes. Readiness is a programming precondition, not protocol state: it
// mints no refusal identity and cannot influence a correctly initialized result.

import { hFold } from "./hfold";
import { isCanonicalFr } from "./fr";
import { PSR1_V1_TREE_CAPACITY, PSR1_V1_TREE_DEPTH } from "./constants";
import {
  PSR1_V1_EMPTY_TABLE_LENGTH,
  computePsr1V1EmptyTable,
} from "./empty_table";
import { TAG_NODE } from "../zk_indexer/constants";

// ── Refusal identity — four causes, never fused ────────────────────────────────
//
// Every refusal names its OWN cause. Two independent implementers must emit the same
// cause for the same input, so the ORDER is pinned as well: CANONICALITY BEFORE
// CAPACITY. No B06 input violates both, and the pin exists so that none can.

/** The four B06 refusal causes. These are implementation refusal identities — they
 * are NOT protocol verdicts and carry no clause meaning. */
export type Psr1V1TreeRefusalCause =
  | "NonCanonicalLeaf"
  | "TreeFull"
  | "IndexOutOfRange"
  | "WitnessLengthNotD";

/** A B06 tree refusal, carrying its own distinguishable cause. */
export class Psr1V1TreeRefusal extends Error {
  readonly refusal: Psr1V1TreeRefusalCause;

  constructor(refusal: Psr1V1TreeRefusalCause, detail: string) {
    super(`${refusal}: ${detail}`);
    this.name = "Psr1V1TreeRefusal";
    this.refusal = refusal;
    // Restore the prototype chain: ES2020 output down-levels `extends Error`, and
    // without this an `instanceof` check in a consumer silently answers false.
    Object.setPrototypeOf(this, Psr1V1TreeRefusal.prototype);
  }
}

// ── The membership witness ─────────────────────────────────────────────────────

/**
 * An index-bound membership witness of EXACTLY `d` levels.
 *
 * `siblings` runs LEAF-TO-ROOT: `siblings[0]` is the leaf-level sibling. `bits` runs
 * LSB-FIRST from the leaf, `bits[h] = (leafIndex >> h) & 1`, where 0 means the
 * current node is the LEFT child and 1 means it is the RIGHT child. There is NO
 * level binding in the witness — an exact `d`-length path is required instead.
 */
export interface Psr1V1MembershipWitness {
  readonly leafIndex: number;
  readonly siblings: readonly bigint[];
  readonly bits: readonly number[];
  readonly root: bigint;
}

// ── The node function and the capacity predicate ───────────────────────────────

/**
 * `H_NODE(left, right)` — ordered, tagged, unsorted.
 *
 * The two children are consumed in the order given. Swapping them is a different
 * node and yields a different digest, which is exactly what the witness direction
 * convention depends on.
 */
export function hNode(left: bigint, right: bigint): bigint {
  return hFold(TAG_NODE, [left, right]);
}

/**
 * THE ONE capacity predicate: `0 <= nextAppendIndex < 262144`.
 *
 * The decision is a function of the append index ALONE. It does not read the leaf
 * value, the frontier, the root or the history, and there is no second stopping
 * condition anywhere in this module. `append` consults this exact exported
 * predicate, so a test that exercises the predicate is exercising the real door.
 */
export function psr1V1AppendIndexAdmissible(nextAppendIndex: number): boolean {
  return (
    typeof nextAppendIndex === "number" &&
    Number.isInteger(nextAppendIndex) &&
    nextAppendIndex >= 0 &&
    nextAppendIndex < PSR1_V1_TREE_CAPACITY
  );
}

// ── Reconstruction — the terminal 18-step fold ─────────────────────────────────

function assertWitnessLengthIsD(
  siblings: readonly bigint[],
  what: string
): void {
  if (!Array.isArray(siblings) || siblings.length !== PSR1_V1_TREE_DEPTH)
    throw new Psr1V1TreeRefusal(
      "WitnessLengthNotD",
      `${what}: a membership path is EXACTLY ${PSR1_V1_TREE_DEPTH} siblings, got ` +
        `${
          Array.isArray(siblings) ? siblings.length : "a non-array"
        }; a short, ` +
        `long or variable-length path is never padded and never truncated`
    );
}

function assertLeafIndexInDomain(leafIndex: number, what: string): void {
  if (
    typeof leafIndex !== "number" ||
    !Number.isInteger(leafIndex) ||
    leafIndex < 0 ||
    leafIndex >= PSR1_V1_TREE_CAPACITY
  )
    throw new Psr1V1TreeRefusal(
      "IndexOutOfRange",
      `${what}: leaf index must be an integer in 0 .. ${
        PSR1_V1_TREE_CAPACITY - 1
      }, got ${String(leafIndex)}`
    );
}

/**
 * Reconstruct a root from a commitment, its leaf index and its `d` siblings.
 *
 * EXACTLY 18 iterations run. The digits come from `leafIndex` and from nothing else:
 * the witness does not carry its own direction bits into this function, so a witness
 * whose stored bits disagree with its index cannot smuggle a different path in here.
 * There is no early exit — an intermediate value equal to some root is not a match,
 * because the comparison happens only after the final iteration.
 */
export function reconstructRoot(
  commitment: bigint,
  leafIndex: number,
  siblings: readonly bigint[]
): bigint {
  assertLeafIndexInDomain(leafIndex, "reconstructRoot");
  assertWitnessLengthIsD(siblings, "reconstructRoot");
  if (!isCanonicalFr(commitment))
    throw new Psr1V1TreeRefusal(
      "NonCanonicalLeaf",
      "reconstructRoot: the commitment is not a canonical Fr and is never reduced"
    );

  let cur = commitment;
  for (let h = 0; h < PSR1_V1_TREE_DEPTH; h++) {
    const bit = (leafIndex >> h) & 1;
    cur = bit === 0 ? hNode(cur, siblings[h]) : hNode(siblings[h], cur);
  }
  return cur;
}

/**
 * Verify membership: reconstruct, then compare ONCE, terminally.
 *
 * Returns a boolean for an honest reconstruction that simply does not match. A
 * malformed witness — wrong length, out-of-domain index, non-canonical commitment —
 * is a REFUSAL and throws, because answering `false` there would report a
 * well-formed non-member where the caller in fact supplied an unusable witness.
 */
export function verifyMembership(
  commitment: bigint,
  leafIndex: number,
  siblings: readonly bigint[],
  acceptedRoot: bigint
): boolean {
  return reconstructRoot(commitment, leafIndex, siblings) === acceptedRoot;
}

// ── The tree ───────────────────────────────────────────────────────────────────

/**
 * The PSR commitment tree at the frozen depth.
 *
 * STATE
 *   `levels[0..18]` / `occupied[0..18]`   the 19-level frontier
 *   `nextAppendIndex`                     count of successful appends, 0 .. 262144
 *   `history`                             THE ONE append history (see below)
 *
 * THE FRONTIER INVARIANT, for every reachable `N = nextAppendIndex` and every level
 * `h` in 0..18:
 *
 *     level h is DEFINED  <=>  ((N >> h) & 1) == 1
 *     and when defined it holds the root of the LAST COMPLETE level-h subtree.
 *
 * THE HISTORY — EXACTLY ONE REPRESENTATION.
 *   A frontier keeps one digest per completed subtree, and those digests are not
 *   invertible: after appending distinct `L0` and `L1`, level 1 holds
 *   `H_NODE(L0, L1)` and neither leaf survives in any level slot. A witness for
 *   index 0 needs `L1`, so `membershipWitness` cannot be served from the compact
 *   frontier alone in any language. This class therefore retains its own append
 *   inputs privately, in `history`, and derives every sibling from them with its own
 *   kernel.
 *
 *     history.length === nextAppendIndex        IN EVERY REACHABLE STATE
 *     history[i]     === the leaf admitted at index i
 *
 *   There is no compressed prefix, no prefix/count pair, no second field and no
 *   alternate index-to-leaf mapping. A successful append pushes EXACTLY ONE leaf; a
 *   REFUSED append pushes nothing and leaves the history byte-identical.
 *
 *   The history never substitutes for the frontier: the level values and their
 *   defined/undefined pattern stay independently observable through
 *   `frontierLevels()` and are never compared in the history's place.
 */
export class Psr1V1CommitmentTree {
  private readonly levels: bigint[];
  private readonly occupied: boolean[];
  private readonly emptyTable: readonly bigint[];
  private readonly history: bigint[];
  private appendIndex: number;

  /**
   * A fresh, empty tree. TAKES NOTHING.
   *
   * `d` and the empty table are FIXED. There is deliberately no depth argument and
   * no table argument: either one would be a second construction with a second set
   * of digests, reachable from production code.
   *
   * The 19 empty-chain entries are derived once, here, from the recurrence. That is
   * a per-instance cache of a normative recurrence, not a stored table — and holding
   * it here is what keeps `root()` to its exact 18 evaluations instead of
   * re-deriving the chain on every call.
   */
  constructor() {
    this.emptyTable = computePsr1V1EmptyTable();
    this.levels = new Array(PSR1_V1_EMPTY_TABLE_LENGTH).fill(0n);
    this.occupied = new Array(PSR1_V1_EMPTY_TABLE_LENGTH).fill(false);
    this.history = [];
    this.appendIndex = 0;
  }

  /** Successful appends so far. Equals the leaf count. Range 0 .. 262144. */
  get nextAppendIndex(): number {
    return this.appendIndex;
  }

  /** Identical to `nextAppendIndex` by construction: one position per append. */
  get leafCount(): number {
    return this.appendIndex;
  }

  /**
   * The 19 frontier levels, `undefined` where the level is unoccupied.
   *
   * A fresh array every call, for invariant checking. This is an observation door,
   * not a setter: mutating the returned array cannot reach the tree.
   */
  frontierLevels(): readonly (bigint | undefined)[] {
    const out: (bigint | undefined)[] = new Array(PSR1_V1_EMPTY_TABLE_LENGTH);
    for (let h = 0; h < PSR1_V1_EMPTY_TABLE_LENGTH; h++)
      out[h] = this.occupied[h] ? this.levels[h] : undefined;
    return out;
  }

  /**
   * The current root, DERIVED — never stored by `append`.
   *
   * Exactly 18 `H_NODE` evaluations when the tree is not full, and exactly 0 when it
   * is: a full tree's root is the level-18 value the final carry landed on, and
   * folding empty siblings over it would be both wrong and a 19th level.
   */
  root(): bigint {
    if (this.appendIndex === PSR1_V1_TREE_CAPACITY)
      return this.levels[PSR1_V1_TREE_DEPTH];

    let cur = this.emptyTable[0];
    for (let h = 0; h < PSR1_V1_TREE_DEPTH; h++) {
      cur = this.occupied[h]
        ? hNode(this.levels[h], cur)
        : hNode(cur, this.emptyTable[h]);
    }
    return cur;
  }

  /**
   * Append one commitment and return the position it was assigned.
   *
   * ADMISSION, both checks BEFORE any mutation, in the pinned order:
   *   A1  canonical Fr                 else refuse `NonCanonicalLeaf`
   *   A2  the capacity predicate       else refuse `TreeFull`
   *
   * Canonicality precedes capacity, so an input that violates both names the
   * canonicality cause. A refused append mutates nothing at all — not a level, not
   * an occupancy flag, not the index, and not one byte of history.
   *
   * B06 imposes NO other admission rule: no commitment-value uniqueness, no
   * eligibility, no classification. `EMPTY[0]` is not specially refused.
   */
  append(commitment: bigint): number {
    // ---- STEP A: admission -------------------------------------------------
    if (!isCanonicalFr(commitment))
      throw new Psr1V1TreeRefusal(
        "NonCanonicalLeaf",
        "append: a commitment at or above r is REJECTED and is never reduced"
      );
    if (!psr1V1AppendIndexAdmissible(this.appendIndex))
      throw new Psr1V1TreeRefusal(
        "TreeFull",
        `append: the tree is exhausted at nextAppendIndex=${this.appendIndex}; ` +
          `${PSR1_V1_TREE_CAPACITY - 1} was the last valid position`
      );

    // ---- STEP B: the position this call owns -------------------------------
    const assignedIndex = this.appendIndex;

    // ---- STEP C: the carry chain -------------------------------------------
    // The loop runs over the TRAILING ONES of the assigned index, which is exactly
    // the set of levels holding a complete subtree that this leaf completes into a
    // larger one. Each carried level is cleared as it is consumed.
    let cur = commitment;
    let h = 0;
    while (((assignedIndex >> h) & 1) === 1) {
      cur = hNode(this.levels[h], cur);
      this.occupied[h] = false;
      this.levels[h] = 0n;
      h++;
    }
    this.levels[h] = cur;
    this.occupied[h] = true;

    // ---- STEP D: the index, and the one history push -----------------------
    this.appendIndex = assignedIndex + 1;
    this.history.push(commitment);

    // ---- STEP E ------------------------------------------------------------
    return assignedIndex;
  }

  /**
   * The membership witness for a position this tree already holds.
   *
   * INDEX-BOUND. The caller names the position; there is no way to ask for "the
   * witness of this VALUE". A PURE read: no level, occupancy flag, index, root or
   * history entry is mutated, and repeated calls in any order return byte-identical
   * results.
   *
   * Every sibling is derived HERE, from this producer's own retained history and its
   * own kernel, plus its own empty table for subtrees that do not exist yet. No
   * fixture, no other producer and no expected path is read.
   */
  membershipWitness(leafIndex: number): Psr1V1MembershipWitness {
    assertLeafIndexInDomain(leafIndex, "membershipWitness");
    if (leafIndex >= this.appendIndex)
      throw new Psr1V1TreeRefusal(
        "IndexOutOfRange",
        `membershipWitness: index ${leafIndex} has not been appended; ` +
          `leafCount=${this.appendIndex}`
      );

    // A memo local to THIS call. Nothing is retained on the instance, so the method
    // stays a pure read and two calls cannot influence one another.
    const uniformMemo = new Map<string, bigint>();

    const siblings: bigint[] = new Array(PSR1_V1_TREE_DEPTH);
    const bits: number[] = new Array(PSR1_V1_TREE_DEPTH);
    for (let h = 0; h < PSR1_V1_TREE_DEPTH; h++) {
      bits[h] = (leafIndex >> h) & 1;
      // The sibling at level h covers the leaf range beginning here.
      const siblingStart = ((leafIndex >> h) ^ 1) << h;
      siblings[h] = this.subtreeRoot(siblingStart, h, uniformMemo);
    }

    return {
      leafIndex,
      siblings,
      bits,
      root: this.root(),
    };
  }

  /**
   * The root of the complete level-`level` subtree beginning at `startLeafIndex`.
   *
   * Three cases, in order:
   *   1. the range begins beyond every appended leaf   -> the empty-chain entry
   *   2. the range is fully populated by ONE repeated value -> the doubling chain
   *   3. otherwise                                     -> split and recurse
   *
   * Case 2 is a pure evaluation shortcut and never a second representation: it reads
   * the same `history`, and returns exactly what case 3 would return for the same
   * range. Scanning for equality costs integer comparisons, while hashing a
   * 2^17-leaf range costs 131071 field permutations, which is why the boundary
   * states are reachable at all.
   */
  private subtreeRoot(
    startLeafIndex: number,
    level: number,
    uniformMemo: Map<string, bigint>
  ): bigint {
    if (startLeafIndex >= this.history.length) return this.emptyTable[level];

    const size = 1 << level;
    if (startLeafIndex + size <= this.history.length) {
      const first = this.history[startLeafIndex];
      let uniform = true;
      for (let k = 1; k < size; k++) {
        if (this.history[startLeafIndex + k] !== first) {
          uniform = false;
          break;
        }
      }
      if (uniform) return this.uniformSubtreeRoot(first, level, uniformMemo);
    }

    if (level === 0) return this.history[startLeafIndex];

    const half = size >> 1;
    return hNode(
      this.subtreeRoot(startLeafIndex, level - 1, uniformMemo),
      this.subtreeRoot(startLeafIndex + half, level - 1, uniformMemo)
    );
  }

  /** The root of a complete level-`level` subtree whose every leaf is `value`. */
  private uniformSubtreeRoot(
    value: bigint,
    level: number,
    uniformMemo: Map<string, bigint>
  ): bigint {
    const key = `${level}:${value.toString(16)}`;
    const hit = uniformMemo.get(key);
    if (hit !== undefined) return hit;

    let cur = value;
    for (let k = 0; k < level; k++) {
      const inner = `${k + 1}:${value.toString(16)}`;
      const seen = uniformMemo.get(inner);
      if (seen !== undefined) {
        cur = seen;
        continue;
      }
      cur = hNode(cur, cur);
      uniformMemo.set(inner, cur);
    }
    uniformMemo.set(key, cur);
    return cur;
  }

  /**
   * Install a derived repeated-leaf prefix state. TEST-ONLY. See the exported door.
   *
   * Private, and reachable only through `__psr1V1TestOnlyFrontierFromRepeatedLeafPrefix`,
   * which constructs a FRESH instance. There is no path by which an existing tree is
   * mutated through here.
   */
  private installRepeatedLeafPrefix(leaf: bigint, n: number): void {
    // The complete level-h subtree root of a range holding only `leaf`, by doubling.
    // 18 evaluations, independent of n. No append runs and no transition is replayed.
    const doubling: bigint[] = new Array(PSR1_V1_EMPTY_TABLE_LENGTH);
    doubling[0] = leaf;
    for (let h = 0; h + 1 < PSR1_V1_EMPTY_TABLE_LENGTH; h++)
      doubling[h + 1] = hNode(doubling[h], doubling[h]);

    // The frontier invariant then fixes the whole state with no further choice.
    for (let h = 0; h < PSR1_V1_EMPTY_TABLE_LENGTH; h++) {
      const defined = ((n >> h) & 1) === 1;
      this.occupied[h] = defined;
      this.levels[h] = defined ? doubling[h] : 0n;
    }
    this.appendIndex = n;

    // The ORDINARY history of this class — the one and only representation. The
    // reachable history after n successful appends of `leaf` IS n copies of `leaf`,
    // so exactly that is written. No append executes and nothing is hashed here.
    this.history.length = 0;
    for (let i = 0; i < n; i++) this.history.push(leaf);
  }
}

// ── The §9.2 test-only reachable-state door ────────────────────────────────────

/**
 * Construct the state that `n` ordinary successful appends of `leaf` would leave.
 *
 * TEST-ONLY, AND NOT A PRODUCTION DOOR. The name carries the marker deliberately,
 * and no module under `lib/`, `programs/` or `scripts/` may reference it. It exists
 * so the REAL append core can be run at the capacity boundary without 262142 actual
 * appends, which no reference engine could evaluate in reasonable time.
 *
 * "RepeatedLeafPrefix" describes the door's INPUT SHAPE — a prefix of `n` copies of
 * one leaf. It is NOT a history representation, NOT a type, NOT a stored field and
 * NOT a second interpretation of history. The state produced uses the ordinary
 * history exclusively.
 *
 * IT TAKES exactly `(leaf, n)` and nothing else. It DERIVES the level values by
 * doubling and the occupancy from the frontier bit rule ITSELF. It accepts no
 * caller-supplied level value, occupancy flag, root, index or witness, so AN
 * INCOHERENT STATE IS NOT EXPRESSIBLE — there is no parameter through which to
 * fabricate one.
 *
 * IT IS NOT a setter: a fresh instance is returned and no existing tree is reachable.
 * IT IS NOT an alternate depth: `d` stays 18 and the empty table stays the PSR table.
 * IT IS NOT an alternate append: `append`, `root`, `membershipWitness` and the
 * capacity predicate on the returned instance are the ACTUAL production ones.
 */
export function __psr1V1TestOnlyFrontierFromRepeatedLeafPrefix(
  leaf: bigint,
  n: number
): Psr1V1CommitmentTree {
  if (!isCanonicalFr(leaf))
    throw new Psr1V1TreeRefusal(
      "NonCanonicalLeaf",
      "test-only prefix door: the prefix leaf is not a canonical Fr"
    );
  if (typeof n !== "number" || !Number.isInteger(n) || n < 0)
    throw new Psr1V1TreeRefusal(
      "IndexOutOfRange",
      `test-only prefix door: n must be a non-negative integer, got ${String(
        n
      )}`
    );
  if (n > PSR1_V1_TREE_CAPACITY)
    throw new Psr1V1TreeRefusal(
      "IndexOutOfRange",
      `test-only prefix door: n=${n} exceeds the capacity ${PSR1_V1_TREE_CAPACITY}; ` +
        `no such tree state is reachable`
    );

  const tree = new Psr1V1CommitmentTree();
  // The installer is a private method; the cast reaches it from this module only.
  // It is not a widening of the class surface: `installRepeatedLeafPrefix` stays
  // private, so no consumer can reach it without restating this cast, and the door
  // above is the single place in the repository that does.
  const installer = tree as unknown as RepeatedLeafPrefixInstaller;
  installer.installRepeatedLeafPrefix(leaf, n);
  return tree;
}

/** The private installer's shape, named only so the door's cast is readable. */
interface RepeatedLeafPrefixInstaller {
  installRepeatedLeafPrefix(leaf: bigint, n: number): void;
}
