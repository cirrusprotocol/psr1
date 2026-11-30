// PSR-1 Lite V1 — deterministic emission of the Batch 1 H_FOLD profile corpus.
//
// NON-PRODUCTION. See ./README.md.
//
// SCOPE: PROFILE ONLY. The corpus below is the reviewed Batch 1 subset — P-01…P-08
// plus profile-level refusals and the H_FOLD-level portion of N-05. The larger
// semantic manifests (V01–V20, N-01–N-13) belong to their own later batches and are
// NOT generated here. Nothing in this file implements resource validity, schedule
// normalization, leaf semantics, BIND semantics, zero-face, domain or tree
// semantics: a frozen role tag is used here strictly as a concrete H_FOLD vector
// tag, never as the higher-level object it names.
//
// DETERMINISM: the output is a pure function of the frozen profile. There is no
// timestamp, no environment capture and no randomness anywhere in it, so re-running
// the emitter produces byte-identical files.

import {
  BN254_FR_MODULUS,
  PINNED_GENERATOR,
  PSR1_V1_ALPHA,
  PSR1_V1_CONSTANT_COUNT,
  PSR1_V1_REQUIRED_WIDTHS,
  PSR1_V1_RF,
  PSR1_V1_RP,
  generateWidthParameters,
} from "./hfold_params";
import {
  frToHex32,
  hFold,
  hFoldUnderNonZeroCapacity,
  hFoldUnderTransposedMds,
  stateWidthForChildren,
} from "./hfold";
import * as crypto from "crypto";

// ── Identity inputs, consumed from the merged D1 baseline at HEAD ──────────────
//
// Batch 1 ALLOCATES NOTHING. These numerals already exist in both language
// registries; they are read here as inputs to profile vectors.

export const TAG_NODE = 3n; // shared, existing
export const TAG_CS01_GSCRIPT_FOLD = 9n;
export const TAG_CS02_LEAF_COMMIT = 10n;
export const TAG_CS03_NULLIFIER_DERIVE = 11n;
export const TAG_CS04_DOM_ID = 12n;
export const TAG_CS07_TID = 15n;
export const TAG_CS08_OUTPUT_DERIVE = 16n;
export const TAG_RS02_N1_IDENTITY = 17n;
export const TAG_RS02_N2_INPUTS = 18n;
export const TAG_RS02_N3_OUTPUTS = 19n;
export const TAG_RS02_N4_CONTEXT = 20n;
export const TAG_RS02_N5_EFFECTS = 21n;
export const TAG_RS02_N6_ROOT = 22n;
export const TAG_RS03_EFFECT_COMMIT = 23n;
export const TAG_RS04_PAYLOAD_COMMIT = 24n;

// Component selectors. These live in a literal namespace DISJOINT from the
// domain-tag registry and consume no D1 numeral. They sit at external input 1;
// POSITION 0 IS ALWAYS THE ROLE TAG.
export const SEL_EFFECT_COMMIT = 17n;
export const SEL_ACCOUNT_SET = 18n;

/**
 * B1-04 — the static call-site / width manifest.
 *
 * Recovered from authenticated authority (H_FOLD remediation §4 and §4.2), NOT from
 * memory. This is a profile / call-width manifest only: it records which frozen V1
 * call classes land at which state width, and implements none of them.
 *
 * CARRIES THE REVIEWED RS-03 CORRECTION (C-01): B17 is a six-external-input call at
 * t = 7, while each B18 chain node is a four-external-input call at t = 5. The
 * implementation plan contradicts itself on this point in three later places; the
 * corrected mapping is what is carried here.
 */
export const CALL_SITE_WIDTH_MANIFEST: ReadonlyArray<{
  readonly t: number;
  readonly callSites: readonly string[];
}> = [
  {
    t: 4,
    callSites: [
      "CS-03 — NF_i = H_FOLD(CS-03, nk_i, C_i); 2 children",
      "TREE-NODE — H_NODE(l, r) = H_FOLD(TAG_NODE, l, r); 2 children (conditional, remediation §14.3)",
    ],
  },
  {
    t: 5,
    callSites: [
      "RS-03 B18 acc_0 — H_FOLD(RS-03, SEL_ACCOUNT_SET, len_fr, 0); 3 children",
      "RS-03 B18 acc_j — H_FOLD(RS-03, SEL_ACCOUNT_SET, acc_{j-1}, x_j); 3 children",
    ],
  },
  {
    t: 6,
    callSites: [
      "RS-02 N1 IDENTITY — 4 children (B01, B02, B03, B04)",
      "RS-02 N4 CONTEXT — 4 children (B11, w_lo, w_hi, B21)",
    ],
  },
  {
    t: 7,
    callSites: [
      "CS-01 N_GSCRIPT — 5 children (A0..A4)",
      "CS-02 N_LEAF / empty leaf — 5 children (N_GSCRIPT, A5..A8)",
      "RS-02 N3 OUTPUTS — 5 children",
      "RS-02 N6 ROOT — 5 children (N1..N5)",
      "RS-03 B17 — 5 children (SEL_EFFECT_COMMIT, B16, B18, delta_admit, delta_settle)",
    ],
  },
  {
    t: 9,
    callSites: [
      "RS-02 N2 INPUTS — 7 children",
      "RS-02 N5 EFFECTS — 7 children",
      "RS-04 B12 — 7 children (o, c_0..c_4, c_6)",
    ],
  },
  {
    t: 10,
    callSites: ["CS-08 D_o(k) — 8 children (k, x(S_o), E, o, B01..B04)"],
  },
];

// ── Vector shapes ─────────────────────────────────────────────────────────────

export interface ProfileVector {
  readonly id: string;
  readonly case: string;
  readonly description: string;
  readonly t: number;
  readonly rp: number;
  readonly roleTag: string;
  readonly roleTagName: string;
  readonly callSiteClass: string;
  /** Ordered external inputs, INCLUDING the role tag at index 0. */
  readonly externalInputs: readonly string[];
  readonly expected: string;
  readonly parameterSetIdentity: string;
  readonly authority: string;
  /**
   * Set when a role has no frozen V1 call shape and the entry exercises the tag
   * only. Such a vector MUST NOT be read as selecting an H_FOLD call shape for that
   * role, and its width is a probe width that selects nothing (execution-plan review §7).
   */
  readonly nonSemanticProfileProbe?: true;
}

export interface NegativeVector {
  readonly id: string;
  readonly case: string;
  readonly description: string;
  readonly kind: "REFUSAL" | "TAMPER";
  /** For REFUSAL: the conforming implementation must throw. */
  readonly mustReject?: true;
  /** For TAMPER: a value a conforming implementation MUST NOT produce. */
  readonly nonConformingOutput?: string;
  readonly conformingOutput?: string;
  readonly authority: string;
}

const P = BN254_FR_MODULUS;

/**
 * Render the field modulus r as a 64-char lowercase hex string.
 *
 * r is a FIELD PARAMETER, not a canonical Fr element — `frToHex32` would (correctly)
 * refuse it, since the canonical range is `0 <= x < r`. Field-parameter formatting is
 * kept deliberately separate from canonical-Fr formatting.
 */
function fieldParameterToHex64(x: bigint): string {
  return x.toString(16).padStart(64, "0");
}

function digestOfBigInts(values: readonly bigint[]): string {
  const h = crypto.createHash("sha256");
  for (const v of values) h.update(frToHex32(v));
  return h.digest("hex");
}

/** Stable per-width identity of the regenerated ARK/MDS material. */
export function parameterSetIdentity(t: number): string {
  const p = generateWidthParameters(t);
  const ark = digestOfBigInts(p.roundConstants);
  const mds = digestOfBigInts(p.mds.flatMap((row) => [...row]));
  return crypto
    .createHash("sha256")
    .update(`t=${t};rp=${p.rp};ark=${ark};mds=${mds}`)
    .digest("hex");
}

export function arkDigest(t: number): string {
  return digestOfBigInts(generateWidthParameters(t).roundConstants);
}

export function mdsDigest(t: number): string {
  return digestOfBigInts(
    generateWidthParameters(t).mds.flatMap((row) => [...row])
  );
}

function vector(
  id: string,
  caseId: string,
  description: string,
  roleTag: bigint,
  roleTagName: string,
  callSiteClass: string,
  children: readonly bigint[],
  authority: string,
  nonSemanticProfileProbe?: true
): ProfileVector {
  const t = stateWidthForChildren(children.length);
  const out: ProfileVector = {
    id,
    case: caseId,
    description,
    t,
    rp: PSR1_V1_RP[t],
    roleTag: roleTag.toString(),
    roleTagName,
    callSiteClass,
    externalInputs: [roleTag, ...children].map(frToHex32),
    expected: frToHex32(hFold(roleTag, children)),
    parameterSetIdentity: parameterSetIdentity(t),
    authority,
    ...(nonSemanticProfileProbe ? { nonSemanticProfileProbe } : {}),
  };
  return out;
}

/** The representative role tag used for each width in P-01/P-02/P-04. */
const WIDTH_PRIMARY_ROLE: ReadonlyArray<{
  t: number;
  tag: bigint;
  name: string;
  cls: string;
}> = [
  { t: 4, tag: TAG_CS03_NULLIFIER_DERIVE, name: "CS-03", cls: "CS-03" },
  { t: 5, tag: TAG_RS03_EFFECT_COMMIT, name: "RS-03", cls: "RS-03 B18" },
  { t: 6, tag: TAG_RS02_N1_IDENTITY, name: "RS-02-N1", cls: "RS-02 N1" },
  { t: 7, tag: TAG_CS01_GSCRIPT_FOLD, name: "CS-01", cls: "CS-01" },
  { t: 9, tag: TAG_RS02_N2_INPUTS, name: "RS-02-N2", cls: "RS-02 N2" },
  { t: 10, tag: TAG_CS08_OUTPUT_DERIVE, name: "CS-08", cls: "CS-08" },
];

/**
 * The P-03 role-tag sweep — EXACTLY the tags the implementation plan §7.3 P-03
 * enumerates: CS-01 9, CS-02 10, CS-03 11, CS-04 12, CS-07 15, CS-08 16,
 * RS-02 17–22, RS-03 23, RS-04 24, and the shared TAG_NODE 3. Fifteen entries.
 *
 * WHY 13 AND 14 ARE NOT HERE. `CONST_PSR1_V1_SLOT_PAD_COMMITMENT = 13` (CS-05) and
 * `CONST_PSR1_V1_SLOT_PAD_NULLIFIER = 14` (CS-06) are not role tags and not
 * invocation sites. Remediation §4.1 classifies each of them as "a CONSTANT, not a
 * call" — they are slot-padding literals that appear as a child value at an inactive
 * slot, never at external input 0. There is therefore no role-tag vector to emit for
 * them, and inventing one would imply a call shape no authority defines. They are
 * exercised where they actually live, at B07, not here. `CS-09` is excluded for the
 * same class of reason: it is a version identifier, not a call.
 *
 * CS-04 and CS-07 ARE in the plan's list but have no frozen V1 call shape, so they
 * are emitted as NON-SEMANTIC PROFILE PROBES per execution-plan review §7. Their probe
 * width selects nothing; see the per-entry descriptions.
 */
const ROLE_TAG_SWEEP: ReadonlyArray<{
  tag: bigint;
  name: string;
  cls: string;
  t: number;
  probe?: true;
  probeNote?: string;
}> = [
  { tag: TAG_NODE, name: "TAG_NODE", cls: "TREE-NODE", t: 4 },
  { tag: TAG_CS01_GSCRIPT_FOLD, name: "CS-01", cls: "CS-01", t: 7 },
  { tag: TAG_CS02_LEAF_COMMIT, name: "CS-02", cls: "CS-02", t: 7 },
  { tag: TAG_CS03_NULLIFIER_DERIVE, name: "CS-03", cls: "CS-03", t: 4 },
  {
    tag: TAG_CS04_DOM_ID,
    name: "CS-04",
    cls: "CS-04",
    t: 4,
    probe: true,
    probeNote:
      "CS-04 is a registry-namespace role and is NOT an invocation site in V1 " +
      "(remediation §4.1). No authority defines any V1 H_FOLD call carrying it at " +
      "position 0. The width used here is a probe width chosen only to exercise the " +
      "tag; it selects no call shape and no arity.",
  },
  {
    tag: TAG_CS07_TID,
    name: "CS-07",
    cls: "CS-07",
    t: 4,
    probe: true,
    probeNote:
      "CS-07/TID is program-side and its digest primitive is OP-10, which is OPEN " +
      "and is NOT closed here. Remediation §4.1 records — as an observation, not a " +
      "decision — that were OP-10 later to adopt H_FOLD the call would have three " +
      "external inputs and therefore t = 4. This probe uses that recorded width and " +
      "selects nothing.",
  },
  { tag: TAG_CS08_OUTPUT_DERIVE, name: "CS-08", cls: "CS-08", t: 10 },
  { tag: TAG_RS02_N1_IDENTITY, name: "RS-02-N1", cls: "RS-02 N1", t: 6 },
  { tag: TAG_RS02_N2_INPUTS, name: "RS-02-N2", cls: "RS-02 N2", t: 9 },
  { tag: TAG_RS02_N3_OUTPUTS, name: "RS-02-N3", cls: "RS-02 N3", t: 7 },
  { tag: TAG_RS02_N4_CONTEXT, name: "RS-02-N4", cls: "RS-02 N4", t: 6 },
  { tag: TAG_RS02_N5_EFFECTS, name: "RS-02-N5", cls: "RS-02 N5", t: 9 },
  { tag: TAG_RS02_N6_ROOT, name: "RS-02-N6", cls: "RS-02 N6", t: 7 },
  { tag: TAG_RS03_EFFECT_COMMIT, name: "RS-03", cls: "RS-03 B18", t: 5 },
  { tag: TAG_RS04_PAYLOAD_COMMIT, name: "RS-04", cls: "RS-04 B12", t: 9 },
];

function ascending(n: number): bigint[] {
  return Array.from({ length: n }, (_, i) => BigInt(i + 1));
}

function zeros(n: number): bigint[] {
  return new Array(n).fill(0n);
}

// ── The corpus ────────────────────────────────────────────────────────────────

export function buildPositiveVectors(): ProfileVector[] {
  const out: ProfileVector[] = [];

  // P-01 — width coverage: one vector per required width, ascending small children.
  for (const w of WIDTH_PRIMARY_ROLE) {
    out.push(
      vector(
        `P-01/t${w.t}`,
        "P-01",
        `width coverage at t=${w.t}, ascending small children`,
        w.tag,
        w.name,
        w.cls,
        ascending(w.t - 2),
        "EC-23 normative width table"
      )
    );
  }

  // P-02 — the all-zero children case at each width.
  for (const w of WIDTH_PRIMARY_ROLE) {
    out.push(
      vector(
        `P-02/t${w.t}`,
        "P-02",
        `all-zero children at t=${w.t}`,
        w.tag,
        w.name,
        w.cls,
        zeros(w.t - 2),
        "H-12 §9.4 required coverage: the all-zero children case"
      )
    );
  }

  // P-03 — one call per role tag in the plan's enumerated list, at its frozen width.
  for (const r of ROLE_TAG_SWEEP) {
    out.push(
      vector(
        `P-03/${r.name}`,
        "P-03",
        r.probe
          ? `role-tag coverage for ${r.name} — NON-SEMANTIC PROFILE PROBE. ${r.probeNote}`
          : `role-tag coverage for ${r.name} at its frozen width t=${r.t}`,
        r.tag,
        r.name,
        r.cls,
        ascending(r.t - 2),
        "Implementation plan §7.3 P-03; execution-plan review §7 for probe labelling",
        r.probe
      )
    );
  }

  // P-04 — near-modulus: every child = r - 1, at each width. MUST HASH.
  for (const w of WIDTH_PRIMARY_ROLE) {
    out.push(
      vector(
        `P-04/t${w.t}`,
        "P-04",
        `near-modulus valid input at t=${w.t}: every child = r - 1`,
        w.tag,
        w.name,
        w.cls,
        new Array(w.t - 2).fill(P - 1n),
        "Remediation §17 canonical range 0 <= x < r; r-1 is VALID and MUST HASH"
      )
    );
  }

  // P-06 — CS-08 selector sweep at t = 10. The selector k sits at external input 1;
  // position 0 is the role tag. The remaining children are fixed profile inputs and
  // carry NO delivery semantics: no derivation is implemented here.
  const cs08Tail = [101n, 202n, 1n, 1n, 2n, 303n, 404n];
  for (const k of [0n, 1n, 2n, 3n, 4n, 6n, 7n, 8n]) {
    out.push(
      vector(
        `P-06/k${k}`,
        "P-06",
        `CS-08 selector sweep at k=${k}, t=10; selector at external input 1`,
        TAG_CS08_OUTPUT_DERIVE,
        "CS-08",
        "CS-08 D_o(k)",
        [k, ...cs08Tail],
        "Remediation §4 CS-08 call shape; profile inputs only, no delivery derivation"
      )
    );
  }

  // P-07 — the RS-03 selector pair, CARRYING THE REVIEWED CORRECTION.
  //
  //   B17  SEL_EFFECT_COMMIT = 17  ->  5 children  ->  t = 7
  //   B18  SEL_ACCOUNT_SET   = 18  ->  3 children  ->  t = 5
  //
  // These are NOT one shared width. The plan's collective t=5 placement is corrected.
  out.push(
    vector(
      "P-07/B17",
      "P-07",
      "RS-03 B17 probe: SEL_EFFECT_COMMIT at external input 1, t=7",
      TAG_RS03_EFFECT_COMMIT,
      "RS-03",
      "RS-03 B17",
      [SEL_EFFECT_COMMIT, 501n, 502n, 503n, 504n],
      "Execution-plan review C-01: B17 is a six-external-input call at t=7"
    )
  );

  // The B18 chain: acc_0 then acc_j, a chain of length >= 2, exhibiting acc_last.
  // The account material is a fixed profile placeholder sequence — the registration
  // -declared account set is NOT implemented here.
  const lenFr = 2n;
  const acc0 = hFold(TAG_RS03_EFFECT_COMMIT, [SEL_ACCOUNT_SET, lenFr, 0n]);
  out.push(
    vector(
      "P-07/B18-acc0",
      "P-07",
      "RS-03 B18 chain initialisation acc_0, t=5",
      TAG_RS03_EFFECT_COMMIT,
      "RS-03",
      "RS-03 B18 acc_0",
      [SEL_ACCOUNT_SET, lenFr, 0n],
      "Execution-plan review C-01: each B18 chain node is a four-external-input call at t=5"
    )
  );
  let acc = acc0;
  const accountHalves = [0x1111n, 0x2222n];
  accountHalves.forEach((x, j) => {
    out.push(
      vector(
        `P-07/B18-acc${j + 1}`,
        "P-07",
        `RS-03 B18 chain step acc_${j + 1}, t=5`,
        TAG_RS03_EFFECT_COMMIT,
        "RS-03",
        "RS-03 B18 acc_j",
        [SEL_ACCOUNT_SET, acc, x],
        "Execution-plan review C-01: each B18 chain node is a four-external-input call at t=5"
      )
    );
    acc = hFold(TAG_RS03_EFFECT_COMMIT, [SEL_ACCOUNT_SET, acc, x]);
  });

  // The len = 0 edge of the same chain.
  out.push(
    vector(
      "P-07/B18-len0",
      "P-07",
      "RS-03 B18 chain initialisation at the len = 0 edge, t=5",
      TAG_RS03_EFFECT_COMMIT,
      "RS-03",
      "RS-03 B18 acc_0",
      [SEL_ACCOUNT_SET, 0n, 0n],
      "Execution-plan review C-01; H-12 §9.4 edge coverage"
    )
  );

  return out;
}

/**
 * The H_FOLD-level portion of N-05: for each BIND node, substituting a sibling's tag
 * must change the digest. This proves each domain separation actually separates. It
 * implements no BIND semantics — only the tag-separation property of H_FOLD.
 */
export function buildTagSeparationVectors(): ProfileVector[] {
  const siblings: ReadonlyArray<{ tag: bigint; name: string; t: number }> = [
    { tag: TAG_RS02_N1_IDENTITY, name: "RS-02-N1", t: 6 },
    { tag: TAG_RS02_N4_CONTEXT, name: "RS-02-N4", t: 6 },
    { tag: TAG_RS02_N3_OUTPUTS, name: "RS-02-N3", t: 7 },
    { tag: TAG_RS02_N6_ROOT, name: "RS-02-N6", t: 7 },
    { tag: TAG_RS02_N2_INPUTS, name: "RS-02-N2", t: 9 },
    { tag: TAG_RS02_N5_EFFECTS, name: "RS-02-N5", t: 9 },
  ];
  return siblings.map((s) =>
    vector(
      `N-05/${s.name}`,
      "N-05",
      `sibling-role substitution probe: ${s.name} over a fixed child list at t=${s.t}`,
      s.tag,
      s.name,
      "RS-02 sibling substitution",
      ascending(s.t - 2),
      "NEM §13 / N-05: each node role must separate from its siblings"
    )
  );
}

export function buildNegativeVectors(): NegativeVector[] {
  const out: NegativeVector[] = [];

  // P-05 — modulus rejection. REJECT, NEVER REDUCE.
  out.push({
    id: "P-05/child-eq-r",
    case: "P-05",
    description: "a child equal to r must be REJECTED, never reduced to 0",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §17; NEM §11.2",
  });
  out.push({
    id: "P-05/child-eq-r-plus-1",
    case: "P-05",
    description: "a child equal to r + 1 must be REJECTED, never reduced to 1",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §17; NEM §11.2",
  });
  out.push({
    id: "P-05/bytes32-ge-r",
    case: "P-05",
    description:
      "a 32-byte big-endian encoding whose integer value is >= r must be REJECTED",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §17.1 boundary rule",
  });
  out.push({
    id: "P-05/bytes31",
    case: "P-05",
    description: "a 31-byte encoding must be REJECTED, not left-padded",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §17.1; H-12 §9.4 V-05",
  });
  out.push({
    id: "P-05/bytes33",
    case: "P-05",
    description: "a 33-byte encoding must be REJECTED, not truncated",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §17.1; H-12 §9.4 V-05",
  });

  // Profile-selection refusals.
  out.push({
    id: "R-01/non-whitelisted-width",
    case: "R-01",
    description:
      "a call whose natural state width is t=8 must be REJECTED: 8 is not in the V1 whitelist",
    kind: "REFUSAL",
    mustReject: true,
    authority: "EC-23 normative width table; remediation §8.4",
  });
  out.push({
    id: "R-02/wider-width-padding",
    case: "R-02",
    description:
      "evaluating a t=6 call under the t=7 parameter set must be REJECTED: padding to a wider width is FORBIDDEN",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §14.2",
  });
  out.push({
    id: "R-03/tag-misplacement",
    case: "R-03",
    description:
      "placing the role tag anywhere but external input 0 must be REJECTED",
    kind: "REFUSAL",
    mustReject: true,
    authority: "NEM §7.3; remediation §11 and §18",
  });
  out.push({
    id: "R-04/non-zero-capacity",
    case: "R-04",
    description:
      "a non-zero capacity / domain-tag initialisation must be REJECTED",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §10.3",
  });
  out.push({
    id: "R-05/multi-output-squeeze",
    case: "R-05",
    description:
      "a multi-element squeeze must be REJECTED; H_FOLD returns state[0]",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §12",
  });
  out.push({
    id: "R-06/iterative-fold",
    case: "R-06",
    description: "an invented iterative fold for width reuse must be REJECTED",
    kind: "REFUSAL",
    mustReject: true,
    authority: "Remediation §14.2",
  });

  // Tamper cases — values a conforming implementation MUST NOT produce.
  const tamperTag = TAG_CS01_GSCRIPT_FOLD;
  const tamperChildren = ascending(5); // t = 7
  const conforming = hFold(tamperTag, tamperChildren);

  out.push({
    id: "T-01/tag-tamper",
    case: "T-01",
    description:
      "substituting CS-02's tag for CS-01's over identical children must change the digest",
    kind: "TAMPER",
    conformingOutput: frToHex32(conforming),
    nonConformingOutput: frToHex32(hFold(TAG_CS02_LEAF_COMMIT, tamperChildren)),
    authority: "NEM §7.3 tag separation",
  });
  out.push({
    id: "T-02/input-order",
    case: "T-02",
    description:
      "permuting the child order over identical values must change the digest",
    kind: "TAMPER",
    conformingOutput: frToHex32(conforming),
    nonConformingOutput: frToHex32(
      hFold(tamperTag, [...tamperChildren].reverse())
    ),
    authority: "Remediation §11 child order contract",
  });
  out.push({
    id: "T-03/single-field",
    case: "T-03",
    description: "changing exactly one child field must change the digest",
    kind: "TAMPER",
    conformingOutput: frToHex32(conforming),
    nonConformingOutput: frToHex32(
      hFold(tamperTag, [...tamperChildren.slice(0, 4), tamperChildren[4] + 1n])
    ),
    authority: "Profile sensitivity",
  });
  out.push({
    id: "T-04/transposed-mds",
    case: "T-04",
    description:
      "the same call under a TRANSPOSED MDS — a documented historical divergence that no security review catches",
    kind: "TAMPER",
    conformingOutput: frToHex32(conforming),
    nonConformingOutput: frToHex32(
      hFoldUnderTransposedMds(tamperTag, tamperChildren)
    ),
    authority: "Remediation §9.5; H-12 §9.4 V-16",
  });
  out.push({
    id: "T-05/non-zero-capacity-value",
    case: "T-05",
    description:
      "the same semantic call evaluated with a NON-ZERO capacity: the role tag value is placed at state[0] in ADDITION to its correct position at external input 0, leaving the external inputs untouched",
    kind: "TAMPER",
    conformingOutput: frToHex32(conforming),
    nonConformingOutput: frToHex32(
      hFoldUnderNonZeroCapacity(tamperTag, tamperTag, tamperChildren)
    ),
    authority: "Remediation §10.3; H-12 §9.4 V-15",
  });
  out.push({
    id: "T-06/wider-width-value",
    case: "T-06",
    description:
      "the same semantic children zero-padded up to the next whitelisted width produce a different digest",
    kind: "TAMPER",
    conformingOutput: frToHex32(conforming),
    nonConformingOutput: frToHex32(
      hFold(tamperTag, [...tamperChildren, 0n, 0n])
    ),
    authority: "Remediation §14.2",
  });

  return out;
}

// ── Emitted documents ─────────────────────────────────────────────────────────

const NEM_STACK = {
  normativeEncodingManifestSha256:
    "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf",
  correctedNemApplicationSha256:
    "9d142e519b655db0a85b4ed61531d89373f761ca1faaa988dcef248b19c07e4a",
  p4DomExactPredicateRepairSha256:
    "36f93d6d4666f773bfe5e80f8527922955fa5bca5dafd58ecbe12b5bf8ba9a8c",
} as const;

const DERIVED_AUTHORITY = {
  hFoldProfileRemediationSha256:
    "f603c08d458134da8c8dfecc5d56f6fe70c0369c627e54dedcde4d8b77df24cd",
  hFoldProfileRemediationReviewSha256:
    "01ba240baec4c49307cea1de2edcdad79ccdac89d57dd405b95123aed0c18fec",
  remainingPrimitiveAndConstantClosureSha256:
    "6db2d5b19744bbe2a8722f053f51465d1bc403b0b301e1c4b5e28383e120a965",
} as const;

export function buildProfileDocument(): unknown {
  return {
    artifactClass: "PSR1_LITE_V1_HFOLD_PROFILE",
    batch: "B01",
    role: "COMPARISON_ARTIFACT_NOT_A_SOURCE",
    nemStack: NEM_STACK,
    derivedAuthority: DERIVED_AUTHORITY,
    profile: {
      field: "BN254_Fr",
      fieldModulusDecimal: BN254_FR_MODULUS.toString(10),
      fieldModulusHex: fieldParameterToHex64(BN254_FR_MODULUS),
      alpha: PSR1_V1_ALPHA,
      rf: PSR1_V1_RF,
      rfSplit: "4 before the partial rounds, 4 after",
      requiredWidths: [...PSR1_V1_REQUIRED_WIDTHS],
      stateConvention: "[0, tag, child_1, ..., child_n]",
      capacityCount: 1,
      capacityValue: 0,
      roleTagExternalInputPosition: 0,
      roleTagStateIndex: 1,
      outputStateIndex: 0,
      mode: "FIXED_ARITY_TAGGED_COMPRESSION",
    },
    pinnedGenerator: {
      repository: PINNED_GENERATOR.repository,
      commit: PINNED_GENERATOR.commit,
      commitParent: PINNED_GENERATOR.commitParent,
      path: PINNED_GENERATOR.path,
      sourceSha256: PINNED_GENERATOR.sourceSha256,
      sourceGitBlobSha1: PINNED_GENERATOR.sourceGitBlobSha1,
      sourceSizeBytes: PINNED_GENERATOR.sourceSizeBytes,
      invocation:
        "sage generate_parameters_grain.sage 1 0 254 <t> 8 <R_P(t)> " +
        "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
    },
    fullParameterReproductionGate: {
      status: "PRESERVED_NONBLOCKING_FOR_BATCH1",
      currentEnvSageAvailable: false,
      pinnedGeneratorSourceAuthenticated: true,
      fullParameterReproductionFromPinnedSageSource:
        "NOT_EXECUTED_ENVIRONMENT_MISSING_SAGE",
      note:
        "hfold_params.ts is a PSR-1 V1 profile-scoped deterministic parameter " +
        "reproduction covering the six frozen widths. It does NOT reimplement the " +
        "pinned generator's algorithm_1/algorithm_2/algorithm_3 MDS security " +
        "filters and is NOT a general replacement for generate_parameters_grain.sage. " +
        "Final profile conformance still requires reproduction from the pinned " +
        "generator source itself.",
    },
    widths: PSR1_V1_REQUIRED_WIDTHS.map((t) => ({
      t,
      externalInputCount: t - 1,
      semanticChildCount: t - 2,
      rf: PSR1_V1_RF,
      rp: PSR1_V1_RP[t],
      alpha: PSR1_V1_ALPHA,
      roundConstantCount: PSR1_V1_CONSTANT_COUNT[t],
      mdsDimension: `${t} x ${t}`,
      arkSha256: arkDigest(t),
      mdsSha256: mdsDigest(t),
      parameterSetIdentity: parameterSetIdentity(t),
    })),
    callSiteWidthManifest: CALL_SITE_WIDTH_MANIFEST.map((r) => ({
      t: r.t,
      callSites: [...r.callSites],
    })),
    rs03WidthCorrection: {
      source: "execution-plan review C-01",
      b17StateWidth: 7,
      b18StateWidth: 5,
      note:
        "B17 is a six-external-input call at t=7; each B18 chain node is a " +
        "four-external-input call at t=5. They do not share one width.",
    },
  };
}

export function buildVectorsDocument(): unknown {
  return {
    artifactClass: "PSR1_LITE_V1_HFOLD_PROFILE_VECTORS",
    batch: "B01",
    scope: "PROFILE_ONLY",
    role: "COMPARISON_ARTIFACT_NOT_A_SOURCE",
    nemStack: NEM_STACK,
    derivedAuthority: DERIVED_AUTHORITY,
    note:
      "Each consumer recomputes every value and compares. Nothing imports this " +
      "corpus as input. Batch 1 is profile-only: no PSR semantic object is " +
      "implemented, and a frozen role tag appears here strictly as an H_FOLD " +
      "vector tag.",
    positive: [...buildPositiveVectors(), ...buildTagSeparationVectors()],
    negative: buildNegativeVectors(),
  };
}

/** Deterministic serialization: 2-space JSON with a trailing newline. */
export function serialize(doc: unknown): string {
  return JSON.stringify(doc, null, 2) + "\n";
}
