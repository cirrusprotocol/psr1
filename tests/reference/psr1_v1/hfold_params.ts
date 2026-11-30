// PSR-1 Lite V1 — H_FOLD parameter material, reproduced for the six frozen widths.
//
// NON-PRODUCTION. See ./README.md. This file takes NO library input: every round
// constant and every MDS entry below is produced by the Grain LFSR seeded from the
// seven generator arguments, exactly as the pinned source does it.
//
// WHAT THIS FILE IS, EXACTLY
//   A PSR-1 V1 PROFILE-SCOPED DETERMINISTIC PARAMETER REPRODUCTION.
//
//   It reproduces, for the six frozen V1 widths only:
//     · the Grain stream and its 80-bit seed;
//     · ARK (round-constant) generation, including rejection sampling;
//     · candidate MDS construction, its orientation, and the stream ordering that
//       makes constants precede the matrix draw.
//
//   For those six widths the resulting COMPLETE ARK and MDS material is REQUIRED to
//   match authenticated material element by element; tests/psr1_hfold_profile.ts
//   enforces that and fails otherwise.
//
// WHAT THIS FILE IS NOT
//   It is NOT a complete reimplementation of generate_parameters_grain.sage, and it
//   MUST NOT be treated as a general replacement for it. The pinned generator's MDS
//   security-property filters — algorithm_1, algorithm_2 and algorithm_3, which may
//   reject a candidate matrix and force a redraw — are deliberately NOT reimplemented
//   here. Omitting them is acceptable ONLY because, at each of the six frozen widths,
//   the authenticated final matrices prove that the candidate this code consumes IS
//   the pinned generator's accepted output. That justification does not extend to any
//   other width, and this code must not be used to derive one.
//
// AUTHORITY
//   EC-23, carried in full by PSR1_LITE_V1_H_FOLD_PROFILE_REMEDIATION.md
//   (sha256 f603c08d458134da8c8dfecc5d56f6fe70c0369c627e54dedcde4d8b77df24cd)
//   and its internal review (sha256 01ba240b…0c18fec), which independently reproduced
//   every constant and MDS entry at all six required widths.
//
// The generator is the authors' own deprecated circom-profile parameter generator:
//
//   sage generate_parameters_grain.sage 1 0 254 <t> 8 <R_P(t)> \
//        0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
//
// `sage` is not installed in this environment, so the .sage file itself is NOT
// executed here. FULL_PARAMETER_REPRODUCTION_GATE REMAINS OPEN until the pinned Sage
// source is itself executed; the gate is recorded in the profile fixture and
// asserted by the suite so it cannot be silently dropped.

/** BN254 scalar field modulus r. Remediation §17. */
export const BN254_FR_MODULUS =
  0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;

/** Remediation §17: r has 254 bits and the generator draws 254 bits per value. */
export const FIELD_SIZE_BITS = 254;

/** EC-23. The S-box exponent. Note it is NOT a generator argument — see §7.3. */
export const PSR1_V1_ALPHA = 5;

/** EC-23. Total full rounds, split 4 before / 4 after the partial rounds. */
export const PSR1_V1_RF = 8;

/**
 * EC-23 normative width table. These are the ONLY widths in the PSR-1 Lite V1
 * profile. A width outside this set does not become normative merely because the
 * generator is total over a larger range (remediation §8.4), and this file's
 * reproduction is scoped to exactly these six.
 */
export const PSR1_V1_REQUIRED_WIDTHS: readonly number[] = [4, 5, 6, 7, 9, 10];

/** EC-23 normative width table: partial rounds per state width. */
export const PSR1_V1_RP: Readonly<Record<number, number>> = {
  4: 56,
  5: 60,
  6: 60,
  7: 63,
  9: 63,
  10: 60,
};

/** EC-23 normative width table: (R_F + R_P) * t round constants per width. */
export const PSR1_V1_CONSTANT_COUNT: Readonly<Record<number, number>> = {
  4: 256,
  5: 340,
  6: 408,
  7: 497,
  9: 639,
  10: 680,
};

/**
 * The pinned generator source identity. Remediation §6.2.
 *
 * Recorded and asserted mechanically. NO NETWORK FETCH IS PERFORMED and URL
 * reachability is deliberately not a test: the content identities are what bind.
 */
export const PINNED_GENERATOR = {
  repository: "https://extgit.isec.tugraz.at/krypto/hadeshash.git",
  commit: "b5434fd2b2785926dd1dd386efbef167da57c064",
  commitParent: "95b8cc5412ffe6331b96f85409b361e8b73063dd",
  path: "code/generate_parameters_grain.sage",
  sourceSha256:
    "8d692787eee9dbd3ff8aab083a0ffc35c118d9ac70466d3feb179d2b0eaa1630",
  sourceGitBlobSha1: "27d72f6b6ced925d1a2a418fdcac63a8f5ab3395",
  sourceSizeBytes: 14681,
} as const;

/**
 * The seven generator arguments, by position. Remediation §7.2.
 *
 * `t` and `R_P` are the only two that vary across the profile; the other five are
 * fixed for every PSR-1 Lite V1 width.
 */
export const GENERATOR_ARGUMENTS = {
  field: 1, // argv[1] FIELD       1 = GF(p)
  sbox: 0, // argv[2] SBOX        0 = x^alpha, in THIS revision
  fieldSizeBits: 254, // argv[3] FIELD_SIZE
  // argv[4] NUM_CELLS = t          (the STATE WIDTH, not the external input count)
  roundsFull: 8, // argv[5] R_F_FIXED
  // argv[6] R_P_FIXED = PSR1_V1_RP[t]
  primeNumber: BN254_FR_MODULUS, // argv[7] PRIME_NUMBER, parsed as hex
} as const;

export interface HFoldWidthParameters {
  /** State width. */
  readonly t: number;
  /** Partial rounds. */
  readonly rp: number;
  /** Flat round-constant list, consumed in round order as `roundConstants[r*t + i]`. */
  readonly roundConstants: readonly bigint[];
  /** Row-major MDS. `mds[i][j]`; row index i takes xs, column index j takes ys. */
  readonly mds: readonly (readonly bigint[])[];
}

// ── The Grain LFSR, exactly as remediation §7.3 and §7.4 specify ────────────────

function bitsOf(value: number, width: number): number[] {
  const out: number[] = [];
  for (let i = width - 1; i >= 0; i--) out.push((value >> i) & 1);
  return out;
}

/**
 * Build the 80-bit INIT_SEQUENCE. Remediation §7.3.
 *
 * The seed is a PURE FUNCTION of the seven generator arguments. There is no seed
 * argument, no randomness source, no environment variable, no wall-clock input and
 * no hidden default anywhere in the pinned source.
 */
function initSequence(t: number, rp: number): number[] {
  const seq = [
    ...bitsOf(GENERATOR_ARGUMENTS.field, 2),
    ...bitsOf(GENERATOR_ARGUMENTS.sbox, 4),
    ...bitsOf(GENERATOR_ARGUMENTS.fieldSizeBits, 12),
    ...bitsOf(t, 12),
    ...bitsOf(GENERATOR_ARGUMENTS.roundsFull, 10),
    ...bitsOf(rp, 10),
    ...new Array(30).fill(1),
  ];
  if (seq.length !== 80)
    throw new Error(`initSequence: expected 80 bits, got ${seq.length}`);
  return seq;
}

/**
 * The Grain bit stream. Remediation §7.4.
 *
 * Feedback taps 62, 51, 38, 23, 13, 0; exactly 160 discarded warm-up steps; then the
 * standard bit-dropping output rule — evaluate a bit, and while it is 0 discard one
 * bit and re-evaluate; once it is 1, the NEXT bit is the emitted bit.
 */
function grainBitStream(t: number, rp: number): () => number {
  const s = initSequence(t, rp);
  const step = (): number => {
    const nb = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0];
    s.shift();
    s.push(nb);
    return nb;
  };
  for (let i = 0; i < 160; i++) step();
  return (): number => {
    let b = step();
    while (b === 0) {
      step(); // discard one bit
      b = step(); // re-evaluate
    }
    return step();
  };
}

/**
 * `grain_random_bits(num)` — read `num` successive emitted bits MOST-SIGNIFICANT-BIT
 * FIRST. Remediation §7.4: the pinned source's `random_bits.reverse()` line is
 * COMMENTED OUT, so MSB-first is the active convention and an implementation that
 * reverses is nonconforming.
 */
function makeRandomBits(next: () => number): (num: number) => bigint {
  return (num: number): bigint => {
    let v = 0n;
    for (let i = 0; i < num; i++) v = (v << 1n) | BigInt(next());
    return v;
  };
}

function modInverse(a: bigint, m: bigint): bigint {
  let [old_r, r] = [m, ((a % m) + m) % m];
  let [old_s, s] = [0n, 1n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error("modInverse: value is not invertible");
  return ((old_s % m) + m) % m;
}

// ── Parameter reproduction, scoped to the six frozen widths ────────────────────

const cache = new Map<number, HFoldWidthParameters>();

/**
 * Reproduce the round constants and MDS matrix for one frozen state width.
 *
 * ORDER IS NORMATIVE (remediation §9.1). ONE Grain stream serves both stages: the
 * round constants are drawn FIRST, and the MDS draw CONTINUES the same stream. An
 * implementation that generates the MDS first, or restarts the stream between the
 * two stages, produces a different MDS.
 *
 * The asymmetry between the two stages is also part of the contract: round constants
 * use REJECTION SAMPLING against the modulus, MDS draws use MODULAR REDUCTION.
 *
 * SCOPE LIMIT: only the six frozen V1 widths are admitted. The pinned generator's
 * algorithm_1/algorithm_2/algorithm_3 MDS filters are not reimplemented here, so
 * this function is not a general parameter generator and must not be used to derive
 * a width outside PSR1_V1_REQUIRED_WIDTHS. See the file header.
 */
export function generateWidthParameters(t: number): HFoldWidthParameters {
  const cached = cache.get(t);
  if (cached !== undefined) return cached;

  const rp = PSR1_V1_RP[t];
  if (rp === undefined)
    throw new Error(
      `generateWidthParameters: t=${t} is not a PSR-1 Lite V1 required width`
    );

  const p = BN254_FR_MODULUS;
  const randomBits = makeRandomBits(grainBitStream(t, rp));

  // Stage 1 — round constants. Rejection sampling, NOT reduction.
  const total = (PSR1_V1_RF + rp) * t;
  const roundConstants: bigint[] = [];
  for (let i = 0; i < total; i++) {
    let v = randomBits(FIELD_SIZE_BITS);
    while (v >= p) v = randomBits(FIELD_SIZE_BITS);
    roundConstants.push(v);
  }

  // Stage 2 — the Cauchy MDS candidate, continuing the SAME stream. Reduction, NOT
  // rejection.
  //
  // The pinned generator redraws the whole 2t list on a duplicate or on any zero
  // (xs[i] + ys[j]); both of those redraw conditions are implemented below. It then
  // redraws AGAIN if algorithm_1/2/3 reject the candidate — that filter stage is NOT
  // implemented here, so what this loop returns is the FIRST CANDIDATE, not a
  // filter-accepted matrix in the general case. For the six frozen widths the two
  // coincide, and that is established empirically rather than assumed: the emitted
  // matrix is compared element by element against authenticated material at every
  // required width by tests/psr1_hfold_profile.ts, which fails if the pinned
  // generator had in fact rejected this candidate.
  let mds: bigint[][] | null = null;
  while (mds === null) {
    const randList: bigint[] = [];
    for (let i = 0; i < 2 * t; i++)
      randList.push(randomBits(FIELD_SIZE_BITS) % p);

    if (new Set(randList.map(String)).size !== 2 * t) continue;

    const xs = randList.slice(0, t);
    const ys = randList.slice(t);
    if (xs.some((x) => ys.some((y) => (x + y) % p === 0n))) continue;

    // ORIENTATION: M[i][j] = 1 / (xs[i] + ys[j]). Row index i takes xs, column
    // index j takes ys. Remediation §9.1 and §9.5 — the TRANSPOSE IS NONCONFORMING
    // and is a documented historical divergence, not a hypothetical one.
    mds = xs.map((x) => ys.map((y) => modInverse((x + y) % p, p)));
  }

  const params: HFoldWidthParameters = {
    t,
    rp,
    roundConstants,
    mds,
  };
  cache.set(t, params);
  return params;
}

/** Reproduce every required width. */
export function generateAllRequiredWidths(): Map<number, HFoldWidthParameters> {
  const out = new Map<number, HFoldWidthParameters>();
  for (const t of PSR1_V1_REQUIRED_WIDTHS)
    out.set(t, generateWidthParameters(t));
  return out;
}
