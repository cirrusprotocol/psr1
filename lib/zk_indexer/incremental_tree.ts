// In-memory incremental Merkle tree for depth-20 BN254 note commitments.
//
// Prerequisites: call initPoseidon() from poseidon.ts before any append/proof call.
//
// Path convention (matches Phase 2 ShieldedWithdraw circuit):
//   path_indices[i] = (leaf_index >> i) & 1
//   0 = current node is LEFT child, sibling is RIGHT
//   1 = current node is RIGHT child, sibling is LEFT
//
// All hex values: 64-char lowercase, 32-byte big-endian, no 0x prefix.

import { poseidonHash, hexToFrBigInt, frBigIntToHex32 } from "./poseidon";
import { TAG_NODE, TREE_DEPTH, EMPTY_SUBTREES } from "./constants";

export interface MerkleProof {
  leaf_index: number;
  root_be_hex: string;
  commitment_be_hex: string;
  path_elements_be_hex: string[]; // length = depth, level 0 = leaf level
  path_indices: number[]; // length = depth, 0 = left child, 1 = right child
}

/**
 * Optional construction parameters. ADDITIVE AND DEFAULT-PRESERVING.
 *
 * Omit the argument entirely, or pass a bare depth number as before, and every
 * observable behaviour is what it has always been: depth 20, the note-family
 * EMPTY_SUBTREES chain, the same roots, the same proof shape, the same errors and
 * the same messages. Nothing about the note tree changes.
 *
 * Supplying `emptySubtrees` swaps ONLY the empty-subtree constants this instance
 * folds against; the node hash, the hex codec, the canonicality behaviour, the path
 * convention and every method's semantics are untouched. It exists so a caller can
 * obtain an INDEPENDENT full-recomputation oracle at another depth over another
 * empty chain — a second opinion about a root, reached by a different algorithm
 * than an incremental frontier implementation would use.
 *
 * This does NOT make the class a frontier: it still recomputes from the whole leaf
 * array exactly as it always has. The module gains no new import, depends on no
 * other tree implementation, and keeps every constant it already had.
 */
export interface IncrementalMerkleTreeOptions {
  /** Defaults to TREE_DEPTH. Must be in [1, 30]. */
  readonly depth?: number;
  /** Defaults to EMPTY_SUBTREES. Needs an entry for every level 0..depth. */
  readonly emptySubtrees?: readonly string[];
}

export class IncrementalMerkleTree {
  readonly depth: number;
  // Leaves stored as 64-char lowercase hex, one per inserted commitment.
  private readonly leaves: string[];
  private _root: string;
  // Maps normalized commitment hex → all leaf indices (insertion order).
  private readonly commitmentToLeafIndices: Map<string, number[]>;
  // The empty-subtree chain this instance folds against. Defaults to the shared
  // note-family EMPTY_SUBTREES, so an instance built the old way is unchanged.
  private readonly emptySubtrees: readonly string[];

  constructor(
    depthOrOptions: number | IncrementalMerkleTreeOptions = TREE_DEPTH
  ) {
    // A bare number keeps meaning exactly what it meant before.
    const options: IncrementalMerkleTreeOptions =
      typeof depthOrOptions === "number"
        ? { depth: depthOrOptions }
        : depthOrOptions ?? {};

    const depth = options.depth === undefined ? TREE_DEPTH : options.depth;
    const emptySubtrees =
      options.emptySubtrees === undefined
        ? EMPTY_SUBTREES
        : options.emptySubtrees;

    if (depth < 1 || depth > 30)
      throw new Error("IncrementalMerkleTree: depth must be in [1, 30]");
    // The existing entry-present validation, now evaluated against whichever table
    // this instance will actually use. The message is unchanged.
    if (!emptySubtrees[depth])
      throw new Error(
        `IncrementalMerkleTree: EMPTY_SUBTREES has no entry for depth ${depth}`
      );
    this.depth = depth;
    this.emptySubtrees = emptySubtrees;
    this.leaves = [];
    this._root = emptySubtrees[depth];
    this.commitmentToLeafIndices = new Map();
  }

  getLeafCount(): number {
    return this.leaves.length;
  }

  getRoot(): string {
    return this._root;
  }

  /**
   * Insert a commitment as the next leaf.
   *
   * @param commitmentHex  64-char lowercase hex, no 0x prefix.
   * @param expectedLeafIndex  If provided, must equal current leafCount. Use this
   *   to detect gaps: if event.leaf_index != tree.getLeafCount(), pass it here and
   *   let append() throw rather than silently inserting at the wrong position.
   * @returns The leaf index assigned to this commitment.
   */
  append(commitmentHex: string, expectedLeafIndex?: number): number {
    // Validate and normalize to lowercase 64-char hex. hexToFrBigInt throws on
    // 0x prefix, non-hex chars, or wrong length.
    const normalized = frBigIntToHex32(hexToFrBigInt(commitmentHex));

    const leafIndex = this.leaves.length;

    if (expectedLeafIndex !== undefined && expectedLeafIndex !== leafIndex) {
      throw new Error(
        `append: expectedLeafIndex=${expectedLeafIndex} but tree leafCount=${leafIndex}`
      );
    }

    const capacity = 1 << this.depth;
    if (leafIndex >= capacity) {
      throw new Error(`append: tree is full (capacity=${capacity})`);
    }

    this.leaves.push(normalized);

    const existing = this.commitmentToLeafIndices.get(normalized);
    if (existing) {
      existing.push(leafIndex);
    } else {
      this.commitmentToLeafIndices.set(normalized, [leafIndex]);
    }

    // Recompute root from full leaf array. O(N*depth) but correct.
    this._root = this.computeSubtreeHash(0, this.depth);
    return leafIndex;
  }

  /**
   * Compute the hash of the subtree whose leaves span
   * [startLeafIdx, startLeafIdx + 2^level - 1].
   *
   * If the entire range is beyond the populated leaves, return the cached
   * empty subtree constant (no Poseidon calls needed).
   */
  private computeSubtreeHash(startLeafIdx: number, level: number): string {
    if (startLeafIdx >= this.leaves.length) {
      return this.emptySubtrees[level];
    }
    if (level === 0) {
      return this.leaves[startLeafIdx];
    }
    const half = 1 << (level - 1);
    const left = this.computeSubtreeHash(startLeafIdx, level - 1);
    const right = this.computeSubtreeHash(startLeafIdx + half, level - 1);
    return frBigIntToHex32(
      poseidonHash([TAG_NODE, hexToFrBigInt(left), hexToFrBigInt(right)])
    );
  }

  getProofByLeafIndex(index: number): MerkleProof {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error(
        `getProofByLeafIndex: index ${index} out of range, leafCount=${this.leaves.length}`
      );
    }

    const pathElements: string[] = [];
    const pathIndices: number[] = [];

    for (let i = 0; i < this.depth; i++) {
      const bit = (index >> i) & 1;
      pathIndices.push(bit);
      // Sibling's subtree starts at the leaf index of the node adjacent
      // to the current node at this level.
      const siblingStart = ((index >> i) ^ 1) << i;
      pathElements.push(this.computeSubtreeHash(siblingStart, i));
    }

    return {
      leaf_index: index,
      root_be_hex: this._root,
      commitment_be_hex: this.leaves[index],
      path_elements_be_hex: pathElements,
      path_indices: pathIndices,
    };
  }

  /**
   * Return a proof for the first insertion of this commitment.
   * Throws if the commitment has never been appended — callers must not pass
   * an unknown commitment into witness construction.
   * If the same commitment was appended more than once, the proof for the
   * earliest leaf_index is returned; all occurrences remain accessible via
   * getProofByLeafIndex.
   */
  getProofByCommitment(commitmentHex: string): MerkleProof {
    const normalized = frBigIntToHex32(hexToFrBigInt(commitmentHex));
    const indices = this.commitmentToLeafIndices.get(normalized);
    if (!indices || indices.length === 0)
      throw new Error(`getProofByCommitment: commitment not found in tree`);
    return this.getProofByLeafIndex(indices[0]);
  }

  /**
   * Return proof shaped for direct use as circuit witness inputs.
   * Delegates to getProofByCommitment; throws if commitment is not in the tree.
   */
  exportWitnessInputs(commitmentHex: string): MerkleProof {
    return this.getProofByCommitment(commitmentHex);
  }
}
