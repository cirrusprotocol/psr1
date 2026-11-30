// PSR-1 Lite V1 — the reference H_FOLD.
//
// NON-PRODUCTION. See ./README.md. This is a conformance kernel, not an authority
// and not a semantic evaluator: it implements the EC-23 cryptographic profile and
// nothing above it. No resource, schedule, validity, leaf, BIND, zero-face, domain
// or tree semantics live here or may be added here.
//
// H_FOLD is a FIXED-ARITY TAGGED COMPRESSION. There is no sponge, no absorb loop, no
// squeeze loop, no padding rule and no duplex mode anywhere in PSR-1 Lite V1
// (remediation §12).

import {
  BN254_FR_MODULUS,
  HFoldWidthParameters,
  PSR1_V1_ALPHA,
  PSR1_V1_REQUIRED_WIDTHS,
  PSR1_V1_RF,
  generateWidthParameters,
} from "./hfold_params";

const P = BN254_FR_MODULUS;

// ── Canonical Fr contract — remediation §17 ────────────────────────────────────

/**
 * Reject anything outside `0 <= x < r`. NEVER REDUCE.
 *
 * An implementation may not "fix" a non-canonical input by reduction: silent
 * reduction would give one element two encodings and destroy the
 * one-content-one-encoding property.
 */
export function assertCanonicalFr(x: bigint, what: string): bigint {
  if (typeof x !== "bigint")
    throw new Error(`${what}: expected a bigint field element`);
  if (x < 0n) throw new Error(`${what}: negative value is not a canonical Fr`);
  if (x >= P)
    throw new Error(
      `${what}: value >= r is REJECTED and is never reduced (non-canonical Fr)`
    );
  return x;
}

/**
 * Decode a 32-byte big-endian encoding of one canonical Fr.
 *
 * Serialization is a BOUNDARY RULE, not part of the permutation (remediation §17.1).
 * A 31- or 33-byte encoding is a validity failure, not something to pad or truncate.
 */
export function frFromBytes32BE(bytes: Buffer | Uint8Array): bigint {
  if (bytes.length !== 32)
    throw new Error(
      `frFromBytes32BE: expected exactly 32 bytes, got ${bytes.length}`
    );
  const hex = Buffer.from(bytes).toString("hex");
  return assertCanonicalFr(BigInt("0x" + hex), "frFromBytes32BE");
}

/** Encode one canonical Fr as 32 bytes big-endian. */
export function frToBytes32BE(x: bigint): Buffer {
  assertCanonicalFr(x, "frToBytes32BE");
  return Buffer.from(x.toString(16).padStart(64, "0"), "hex");
}

/**
 * Render one canonical Fr as a 64-char lowercase big-endian hex string, WITHOUT a
 * `0x` prefix — the repository's canonical Fr string form, matching
 * `lib/zk_indexer/poseidon.ts`'s `frBigIntToHex32`, whose inverse explicitly rejects
 * a prefixed string.
 */
export function frToHex32(x: bigint): string {
  assertCanonicalFr(x, "frToHex32");
  return x.toString(16).padStart(64, "0");
}

// ── The permutation — remediation §9.4 ─────────────────────────────────────────

function pow5(x: bigint): bigint {
  const x2 = (x * x) % P;
  const x4 = (x2 * x2) % P;
  return (x4 * x) % P;
}

/**
 * The HADES permutation at the pinned profile.
 *
 * Round order, at EVERY round: add round constants to ALL t cells, then the S-box,
 * then `state <- M * state`.
 *
 *   · full rounds       x^5 on ALL t cells        (4 before, 4 after)
 *   · partial rounds    x^5 on state[0] ONLY
 *
 * THE FINAL ROUND'S MATRIX MULTIPLICATION IS PRESENT. Both this and the `M * state`
 * orientation are documented historical divergences the authors themselves once had
 * wrong (remediation §9.5) — they are pinned here, not left to a library.
 */
export function permute(
  state: readonly bigint[],
  params: HFoldWidthParameters
): bigint[] {
  const { t, rp, roundConstants, mds } = params;
  if (state.length !== t)
    throw new Error(`permute: state length ${state.length} != t=${t}`);

  let s = state.slice();
  let k = 0;
  const halfFull = PSR1_V1_RF / 2;
  const rounds = PSR1_V1_RF + rp;

  for (let r = 0; r < rounds; r++) {
    // ARC — all t cells, every round. Flat consumption order, roundConstants[r*t+i].
    for (let i = 0; i < t; i++) s[i] = (s[i] + roundConstants[k++]) % P;

    // S-box.
    if (r < halfFull || r >= halfFull + rp) {
      for (let i = 0; i < t; i++) s[i] = pow5(s[i]);
    } else {
      s[0] = pow5(s[0]);
    }

    // MDS — out[i] = SUM_j M[i][j] * state[j]. Not state * M, and not the transpose.
    const next: bigint[] = new Array(t);
    for (let i = 0; i < t; i++) {
      let acc = 0n;
      const row = mds[i];
      for (let j = 0; j < t; j++) acc = (acc + row[j] * s[j]) % P;
      next[i] = acc;
    }
    s = next;
  }

  if (k !== roundConstants.length)
    throw new Error(
      `permute: consumed ${k} of ${roundConstants.length} round constants`
    );
  return s;
}

// ── H_FOLD ─────────────────────────────────────────────────────────────────────

/** `t = external inputs + 1 = n_child + 2`. Remediation §5. */
export function stateWidthForChildren(childCount: number): number {
  return childCount + 2;
}

function assertWhitelistedWidth(t: number): void {
  if (!PSR1_V1_REQUIRED_WIDTHS.includes(t))
    throw new Error(
      `hFold: state width t=${t} is not in the PSR-1 Lite V1 width whitelist ` +
        `{${PSR1_V1_REQUIRED_WIDTHS.join(",")}}`
    );
}

/**
 * `H_FOLD(tag, children...)` — the one call every PSR-1 Lite V1 object is built from.
 *
 *   state[0]        = 0                  THE CAPACITY ELEMENT, fixed at zero
 *   state[1]        = tag                the PSR role tag, at external input 0
 *   state[2..t-1]   = children           in the role's frozen order
 *   result          = state[0] after the final permutation
 *
 * The role tag is an ORDINARY EXTERNAL Fr INPUT. It is not a capacity value, not a
 * library "domain tag", and not a parameter of the permutation. The only
 * domain-separation channel in PSR-1 Lite V1 is the role tag at external input 0
 * (remediation §18).
 */
export function hFold(tag: bigint, children: readonly bigint[]): bigint {
  assertCanonicalFr(tag, "hFold: role tag");
  children.forEach((c, i) => assertCanonicalFr(c, `hFold: child ${i}`));

  const t = stateWidthForChildren(children.length);
  assertWhitelistedWidth(t);

  const params = generateWidthParameters(t);
  const state = [0n, tag, ...children];
  return permute(state, params)[0];
}

// ── Explicit refusals — EC-23's forbidden alternatives, made mechanical ─────────
//
// Each of these exists so that a nonconforming construction FAILS LOUDLY instead of
// silently producing a plausible-looking digest. Every one of them is a real
// divergence class that a library API actively invites.

/**
 * Refuse to evaluate a narrow call under a wider parameter set.
 *
 * PADDING TO A WIDER WIDTH IS FORBIDDEN (remediation §14.2): no authority defines a
 * pad element for a Poseidon preimage, and padding would create a second way to
 * express the same object.
 */
export function hFoldAtWidth(
  tag: bigint,
  children: readonly bigint[],
  requestedT: number
): bigint {
  const natural = stateWidthForChildren(children.length);
  if (requestedT !== natural)
    throw new Error(
      `hFoldAtWidth: refusing to evaluate a t=${natural} call at t=${requestedT}; ` +
        `padding a narrow call up to a wider parameter set is FORBIDDEN`
    );
  return hFold(tag, children);
}

/**
 * Refuse any tag position other than external input 0.
 *
 * A selector placed at position 0 would become a role tag; a role tag placed
 * elsewhere breaks NEM §7.3, which is absolute: "No node may omit its tag, place it
 * elsewhere, or share a tag with another node role."
 */
export function hFoldWithTagAt(
  tagPosition: number,
  tag: bigint,
  children: readonly bigint[]
): bigint {
  if (tagPosition !== 0)
    throw new Error(
      `hFoldWithTagAt: the role tag must sit at external input 0 (state index 1); ` +
        `position ${tagPosition} is FORBIDDEN`
    );
  return hFold(tag, children);
}

/**
 * Refuse a non-zero capacity.
 *
 * light-poseidon's `with_domain_tag` and circomlibjs' non-zero `initState` both place
 * a value at state[0]. An implementation that carries the PSR role tag there instead
 * of at external input 0 produces a DIFFERENT DIGEST FOR EVERY OBJECT IN THE PROTOCOL
 * while looking correct in review (remediation §10.3).
 */
export function hFoldWithCapacity(
  capacity: bigint,
  tag: bigint,
  children: readonly bigint[]
): bigint {
  if (capacity !== 0n)
    throw new Error(
      "hFoldWithCapacity: the capacity element is FIXED AT ZERO; a non-zero " +
        "capacity / domain-tag initialisation is FORBIDDEN"
    );
  return hFold(tag, children);
}

/**
 * Refuse a multi-output squeeze.
 *
 * H_FOLD returns exactly one canonical Fr, `state[0]`. circomlibjs' `nOut > 1` form
 * MUST NOT be used (remediation §12).
 */
export function hFoldSqueeze(
  tag: bigint,
  children: readonly bigint[],
  nOut: number
): bigint {
  if (nOut !== 1)
    throw new Error(
      `hFoldSqueeze: H_FOLD returns exactly one Fr (state[0]); a ${nOut}-element ` +
        `squeeze is FORBIDDEN`
    );
  return hFold(tag, children);
}

/**
 * Refuse an invented iterative fold used to reuse a narrower width.
 *
 * Replacing a wide node with a chain of narrow ones changes the node's function and
 * therefore every dependent digest (remediation §14.2). The B18 account-set chain is
 * NOT such an invention — it is that object's own frozen definition — which is why it
 * is expressed as ordinary `hFold` calls at their natural width, not through here.
 */
export function hFoldIterative(
  tag: bigint,
  children: readonly bigint[],
  chunkWidth: number
): bigint {
  throw new Error(
    `hFoldIterative: iterative folding for width reuse is FORBIDDEN ` +
      `(tag ${tag}, ${children.length} children, requested chunk width ${chunkWidth})`
  );
}

// ── Tamper helpers — used ONLY to prove conformance sensitivity ────────────────
//
// These deliberately compute values a conforming implementation MUST NOT produce, so
// that the negative vectors record them and the suite can assert they differ from the
// conforming digest. They are never a supported way to evaluate H_FOLD.

/** The same call under a TRANSPOSED MDS. Nonconforming by remediation §9.5. */
export function hFoldUnderTransposedMds(
  tag: bigint,
  children: readonly bigint[]
): bigint {
  const t = stateWidthForChildren(children.length);
  assertWhitelistedWidth(t);
  const base = generateWidthParameters(t);
  const transposed = base.mds.map((_, i) => base.mds.map((row) => row[i]));
  return permute([0n, tag, ...children], { ...base, mds: transposed })[0];
}

/** The same call under a NON-ZERO capacity. Nonconforming by remediation §10.3. */
export function hFoldUnderNonZeroCapacity(
  capacity: bigint,
  tag: bigint,
  children: readonly bigint[]
): bigint {
  assertCanonicalFr(capacity, "hFoldUnderNonZeroCapacity: capacity");
  const t = stateWidthForChildren(children.length);
  assertWhitelistedWidth(t);
  return permute([capacity, tag, ...children], generateWidthParameters(t))[0];
}

export { PSR1_V1_ALPHA, PSR1_V1_REQUIRED_WIDTHS, PSR1_V1_RF, BN254_FR_MODULUS };
