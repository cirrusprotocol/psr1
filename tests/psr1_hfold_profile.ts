// PSR-1 Lite V1 — Batch 1 (B01) H_FOLD profile and width conformance.
//
// This suite pins the EC-23 cryptographic profile and nothing above it. It is a
// CONFORMANCE KERNEL: no PSR resource, schedule, validity, leaf, BIND, zero-face,
// domain or tree semantics are exercised here, and a frozen role tag appears only as
// a concrete H_FOLD vector tag.
//
// THE INDEPENDENCE ARCHITECTURE, STATED ONCE
//
//   conformer A   tests/reference/psr1_v1  — ARK and MDS REGENERATED from the pinned
//                                            Grain generator; takes no library input
//   conformer B   circomlibjs 0.1.7        — ARK and MDS STORED in the package
//
// The two share no parameter material and no code, so neither can be the sole oracle
// for its own output. `tests/fixtures/psr1/v1/*.json` is a COMPARISON ARTIFACT: every
// value in it is recomputed here and compared, never read as an input.
//
// This is an independent PROFILE-LEVEL compatibility cross-check within TypeScript.
// It does NOT discharge H-12, whose obligation is cross-LANGUAGE independent
// production and comparison (Rust at B02, lib/psr1 at B04, the Rust mirror at B05,
// the circuit at B09). circomlibjs is compatibility evidence only; EC-23 is explicit
// that no library is the semantic definition.

import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";

import {
  BN254_FR_MODULUS,
  PINNED_GENERATOR,
  PSR1_V1_ALPHA,
  PSR1_V1_CONSTANT_COUNT,
  PSR1_V1_REQUIRED_WIDTHS,
  PSR1_V1_RF,
  PSR1_V1_RP,
  generateWidthParameters,
} from "./reference/psr1_v1/hfold_params";
import {
  assertCanonicalFr,
  frFromBytes32BE,
  frToHex32,
  hFold,
  hFoldAtWidth,
  hFoldIterative,
  hFoldSqueeze,
  hFoldUnderNonZeroCapacity,
  hFoldUnderTransposedMds,
  hFoldWithCapacity,
  hFoldWithTagAt,
  permute,
  stateWidthForChildren,
} from "./reference/psr1_v1/hfold";
import {
  buildProfileDocument,
  buildVectorsDocument,
  serialize,
  ProfileVector,
  NegativeVector,
  TAG_CS01_GSCRIPT_FOLD,
  TAG_CS02_LEAF_COMMIT,
} from "./reference/psr1_v1/vector_emitter";

import {
  ID_PSR1_RELATION_ENCODING_VERSION_V1,
  TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
  TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
  TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
  TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
  TAG_PSR1_RELATION_BIND_FOLD_ROOT,
  TAG_PSR1_RELATION_EFFECT_COMMIT,
  TAG_PSR1_RELATION_PAYLOAD_COMMIT,
} from "../lib/zk_indexer/psr1_identity_registry";
import { NEXT_AVAILABLE_DOMAIN_TAG } from "../lib/zk_indexer/domain_tag_registry";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { buildPoseidon } = require("circomlibjs");

// circomlibjs' STORED parameter tables — conformer B's material, entirely separate
// from the reference's regenerated material. The package's `exports` map does not
// expose this subpath, so it is resolved from the package root rather than imported
// by subpath specifier.
const CIRCOMLIBJS_ROOT = path.dirname(
  path.dirname(require.resolve("circomlibjs"))
);
const circomlibConstants = JSON.parse(
  fs.readFileSync(
    path.join(CIRCOMLIBJS_ROOT, "src", "poseidon_constants.json"),
    "utf8"
  )
);

const PROFILE_PATH = "tests/fixtures/psr1/v1/hfold_profile.json";
const VECTORS_PATH = "tests/fixtures/psr1/v1/hfold_vectors.json";

const R = BN254_FR_MODULUS;

/**
 * The six primitive-level digest probes published by the authenticated H_FOLD
 * authority (remediation §15.2) and independently reproduced by its internal review
 * (§10). These are literal authenticated values, not library output: they let the
 * reference be checked against the authority itself, with no library in the path.
 *
 * They carry no role tag and no PSR semantics — they are PRIMITIVE-LEVEL probes.
 */
const AUTHENTICATED_DIGEST_PROBES: ReadonlyArray<{
  t: number;
  inputs: bigint[];
  expected: string;
}> = [
  {
    t: 4,
    inputs: [11n, 22n, 33n],
    expected:
      "121541d507c908ee36116665469848060f2725c9f9d0a0dae84f1ec2f206dc11",
  },
  {
    t: 5,
    inputs: [1n, 2n, 3n, 4n],
    expected:
      "299c867db6c1fdd79dcefa40e4510b9837e60ebb1ce0663dbaa525df65250465",
  },
  {
    t: 6,
    inputs: [0n, 0n, 0n, 0n, 0n],
    expected:
      "2066be41bebe6caf7e079360abe14fbf9118c62eabc42e2fe75e342b160a95bc",
  },
  {
    t: 7,
    inputs: [7n, 13n, 17n, 19n, 23n, 29n],
    expected:
      "1c5c947de14e7a1820ecd371f4f4af688e852d0317dfca6d294757a51bfef3c0",
  },
  {
    t: 9,
    inputs: [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n],
    expected:
      "2921ab9bd0140cbc98e40395c0fefb40337a4d54fbbecd9a4d43b3d8d0c4d8d1",
  },
  {
    t: 10,
    inputs: [1n, 2n, 3n, 4n, 5n, 6n, 7n, 8n, 9n],
    expected:
      "1e0b893aa2ad802275e749d260330b7675b22bb3aaa4461d204af32e60cd9078",
  },
];

let poseidon: any;
let F: any;

/** Conformer B: circomlibjs, driven exactly as H_FOLD specifies. */
function circomlibHFold(tag: bigint, children: readonly bigint[]): bigint {
  // initState omitted => capacity zero; nOut omitted => single output state[0].
  return F.toObject(poseidon([tag, ...children])) as bigint;
}

describe("PSR-1 Lite V1 — B01 H_FOLD profile and width conformance", function () {
  this.timeout(300000);

  let profileDoc: any;
  let vectorsDoc: any;
  let committedProfile: any;
  let committedVectors: any;

  before(async () => {
    poseidon = await buildPoseidon();
    F = poseidon.F;
    profileDoc = buildProfileDocument();
    vectorsDoc = buildVectorsDocument();
    committedProfile = JSON.parse(fs.readFileSync(PROFILE_PATH, "utf8"));
    committedVectors = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8"));
  });

  // ── B1-10 · profile identity ────────────────────────────────────────────────

  describe("profile identity (B1-10)", () => {
    it("field is BN254 Fr with the exact frozen modulus", () => {
      expect(R.toString(10)).to.equal(
        "21888242871839275222246405745257275088548364400416034343698204186575808495617"
      );
      expect(R.toString(16)).to.equal(
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
      );
      expect(R.toString(2).length).to.equal(254);
    });

    it("alpha = 5 and R_F = 8", () => {
      expect(PSR1_V1_ALPHA).to.equal(5);
      expect(PSR1_V1_RF).to.equal(8);
    });

    it("the required width set is exactly {4,5,6,7,9,10}", () => {
      expect([...PSR1_V1_REQUIRED_WIDTHS]).to.deep.equal([4, 5, 6, 7, 9, 10]);
    });

    it("per-width R_P and constant counts match the EC-23 normative table", () => {
      expect(PSR1_V1_REQUIRED_WIDTHS.map((t) => PSR1_V1_RP[t])).to.deep.equal([
        56, 60, 60, 63, 63, 60,
      ]);
      expect(
        PSR1_V1_REQUIRED_WIDTHS.map((t) => PSR1_V1_CONSTANT_COUNT[t])
      ).to.deep.equal([256, 340, 408, 497, 639, 680]);
    });

    it("t = external inputs + 1 = children + 2", () => {
      for (const t of PSR1_V1_REQUIRED_WIDTHS) {
        expect(stateWidthForChildren(t - 2)).to.equal(t);
      }
    });

    it("state is [0, tag, children...]: capacity zero, tag at state[1], children from state[2]", () => {
      // Proven structurally: hFold must equal an explicit permutation of exactly
      // that state, and must differ from any other placement.
      const tag = 9n;
      const children = [1n, 2n, 3n, 4n, 5n];
      const t = stateWidthForChildren(children.length);
      const params = generateWidthParameters(t);

      const explicit = permute([0n, tag, ...children], params)[0];
      expect(frToHex32(hFold(tag, children))).to.equal(frToHex32(explicit));

      // capacity is genuinely load-bearing
      const nonZeroCapacity = permute([1n, tag, ...children], params)[0];
      expect(frToHex32(nonZeroCapacity)).to.not.equal(frToHex32(explicit));

      // tag position is genuinely load-bearing
      const tagElsewhere = permute(
        [0n, children[0], tag, ...children.slice(1)],
        params
      )[0];
      expect(frToHex32(tagElsewhere)).to.not.equal(frToHex32(explicit));
    });

    it("output is state[0] after the final permutation", () => {
      const tag = 11n;
      const children = [7n, 8n];
      const params = generateWidthParameters(4);
      const finalState = permute([0n, tag, ...children], params);
      expect(frToHex32(hFold(tag, children))).to.equal(
        frToHex32(finalState[0])
      );
      // and it is not some other cell
      for (let i = 1; i < finalState.length; i++) {
        expect(frToHex32(finalState[i])).to.not.equal(frToHex32(finalState[0]));
      }
    });
  });

  // ── B1-11 · generator pin ───────────────────────────────────────────────────

  describe("pinned generator identity (B1-11)", () => {
    it("carries the exact pinned source identity", () => {
      expect(PINNED_GENERATOR.repository).to.equal(
        "https://extgit.isec.tugraz.at/krypto/hadeshash.git"
      );
      expect(PINNED_GENERATOR.commit).to.equal(
        "b5434fd2b2785926dd1dd386efbef167da57c064"
      );
      expect(PINNED_GENERATOR.path).to.equal(
        "code/generate_parameters_grain.sage"
      );
      expect(PINNED_GENERATOR.sourceSha256).to.equal(
        "8d692787eee9dbd3ff8aab083a0ffc35c118d9ac70466d3feb179d2b0eaa1630"
      );
      expect(PINNED_GENERATOR.sourceGitBlobSha1).to.equal(
        "27d72f6b6ced925d1a2a418fdcac63a8f5ab3395"
      );
      expect(PINNED_GENERATOR.sourceSizeBytes).to.equal(14681);
      expect(PINNED_GENERATOR.commitParent).to.equal(
        "95b8cc5412ffe6331b96f85409b361e8b73063dd"
      );
    });

    it("records the pin in the committed profile without any network fetch", () => {
      // URL reachability is deliberately NOT a test: content identity is what binds.
      expect(committedProfile.pinnedGenerator.sourceSha256).to.equal(
        PINNED_GENERATOR.sourceSha256
      );
      expect(committedProfile.pinnedGenerator.invocation).to.contain(
        "1 0 254 <t> 8 <R_P(t)>"
      );
    });
  });

  // ── B1-05 / B1-23 · full parameter reproduction gate ────────────────────────

  describe("full parameter reproduction gate (B1-05, B1-23)", () => {
    it("is PRESERVED and honestly reports that sage was not executed", () => {
      const gate = committedProfile.fullParameterReproductionGate;
      expect(gate.status).to.equal("PRESERVED_NONBLOCKING_FOR_BATCH1");
      expect(gate.currentEnvSageAvailable).to.equal(false);
      expect(gate.pinnedGeneratorSourceAuthenticated).to.equal(true);
      expect(gate.fullParameterReproductionFromPinnedSageSource).to.equal(
        "NOT_EXECUTED_ENVIRONMENT_MISSING_SAGE"
      );
      // The scope limit must stay visible: this is not a general replacement for
      // the pinned generator.
      expect(gate.note).to.contain("algorithm_1");
      expect(gate.note).to.contain("NOT a general replacement");
    });
  });

  // ── Gate 2 + C-03 · parameter provenance, COMPLETE ARK/MDS ──────────────────

  describe("parameter provenance — complete ARK/MDS material (Gate 2, C-03)", () => {
    it("regenerates the exact constant count and MDS dimension at every width", () => {
      for (const t of PSR1_V1_REQUIRED_WIDTHS) {
        const p = generateWidthParameters(t);
        expect(p.rp, `R_P at t=${t}`).to.equal(PSR1_V1_RP[t]);
        expect(p.roundConstants.length, `constants at t=${t}`).to.equal(
          PSR1_V1_CONSTANT_COUNT[t]
        );
        expect(p.roundConstants.length).to.equal((PSR1_V1_RF + p.rp) * t);
        expect(p.mds.length, `MDS rows at t=${t}`).to.equal(t);
        for (const row of p.mds) expect(row.length).to.equal(t);
      }
    });

    it("every round constant is a canonical Fr", () => {
      for (const t of PSR1_V1_REQUIRED_WIDTHS) {
        for (const c of generateWidthParameters(t).roundConstants) {
          expect(c >= 0n && c < R, `constant out of range at t=${t}`).to.equal(
            true
          );
        }
      }
    });

    // C-03: counts alone are NOT bit-exact reproduction. Every ARK entry and every
    // row-major MDS entry is compared against authenticated material — the stored
    // circomlibjs tables, which the H_FOLD authority (§15.1) and its internal review
    // (§9) each independently verified equal the pinned generator's output, element
    // for element, at all six required widths.
    it("matches authenticated ARK material element by element at all six widths", () => {
      for (const t of PSR1_V1_REQUIRED_WIDTHS) {
        const mine = generateWidthParameters(t).roundConstants;
        const authenticated = circomlibConstants.C[t - 2].map((h: string) =>
          BigInt(h)
        );
        expect(authenticated.length, `ARK length at t=${t}`).to.equal(
          mine.length
        );
        for (let i = 0; i < mine.length; i++) {
          expect(mine[i] === authenticated[i], `ARK[${i}] at t=${t}`).to.equal(
            true
          );
        }
      }
    });

    it("matches authenticated MDS material element by element at all six widths", () => {
      for (const t of PSR1_V1_REQUIRED_WIDTHS) {
        const mine = generateWidthParameters(t).mds;
        const authenticated = circomlibConstants.M[t - 2].map((row: string[]) =>
          row.map((h) => BigInt(h))
        );
        expect(authenticated.length, `MDS rows at t=${t}`).to.equal(
          mine.length
        );
        for (let i = 0; i < t; i++) {
          for (let j = 0; j < t; j++) {
            expect(
              mine[i][j] === authenticated[i][j],
              `MDS[${i}][${j}] at t=${t}`
            ).to.equal(true);
          }
        }
      }
    });

    it("MDS orientation is observable: the transpose does NOT match", () => {
      for (const t of PSR1_V1_REQUIRED_WIDTHS) {
        const mine = generateWidthParameters(t).mds;
        const authenticated = circomlibConstants.M[t - 2].map((row: string[]) =>
          row.map((h) => BigInt(h))
        );
        let transposeMatches = true;
        for (let i = 0; i < t && transposeMatches; i++) {
          for (let j = 0; j < t; j++) {
            if (mine[i][j] !== authenticated[j][i]) {
              transposeMatches = false;
              break;
            }
          }
        }
        expect(transposeMatches, `transpose accepted at t=${t}`).to.equal(
          false
        );
      }
    });

    it("reproduces the six authenticated primitive-level digest probes", () => {
      // Straight from the authenticated authority (remediation §15.2). No library
      // is involved on either side of this comparison.
      for (const probe of AUTHENTICATED_DIGEST_PROBES) {
        const params = generateWidthParameters(probe.t);
        const out = permute([0n, ...probe.inputs], params)[0];
        expect(frToHex32(out), `probe at t=${probe.t}`).to.equal(
          probe.expected
        );
      }
    });
  });

  // ── Gate 3 + B1-22 · two independent conformers, every required width ───────

  describe("two-conformer determinism (Gate 3, B1-22)", () => {
    it("agrees with circomlibjs on the six authenticated probes", () => {
      for (const probe of AUTHENTICATED_DIGEST_PROBES) {
        const tag = probe.inputs[0];
        const children = probe.inputs.slice(1);
        expect(frToHex32(circomlibHFold(tag, children))).to.equal(
          probe.expected
        );
      }
    });

    for (const t of [4, 5, 6, 7, 9, 10]) {
      it(`agrees with circomlibjs across the whole corpus at t=${t}`, () => {
        const at = (committedVectors.positive as ProfileVector[]).filter(
          (v) => v.t === t
        );
        expect(at.length, `no corpus coverage at t=${t}`).to.be.greaterThan(0);
        for (const v of at) {
          const inputs = v.externalInputs.map((h) => BigInt("0x" + h));
          const tag = inputs[0];
          const children = inputs.slice(1);

          // conformer A — regenerated parameters
          const a = hFold(tag, children);
          // conformer B — circomlibjs' stored parameters
          const b = circomlibHFold(tag, children);

          expect(frToHex32(a), `${v.id} reference vs corpus`).to.equal(
            v.expected
          );
          expect(frToHex32(b), `${v.id} circomlibjs vs corpus`).to.equal(
            v.expected
          );
        }
      });
    }

    it("covers every required width in the positive corpus", () => {
      const covered = new Set(
        (committedVectors.positive as ProfileVector[]).map((v) => v.t)
      );
      expect([...covered].sort((x, y) => x - y)).to.deep.equal([
        4, 5, 6, 7, 9, 10,
      ]);
    });

    it("the two conformers share no parameter material", () => {
      // Conformer A regenerates; conformer B reads a stored table. If the reference
      // were ever rewired to read circomlibjs' table, this comparison would become
      // vacuous — so assert the reference produces its parameters itself.
      const src = fs.readFileSync(
        "tests/reference/psr1_v1/hfold_params.ts",
        "utf8"
      );
      expect(src).to.not.contain("circomlibjs");
      expect(src).to.not.contain("poseidon_constants");
      expect(src).to.contain("grainBitStream");
    });
  });

  // ── B1-04 · call-site / width manifest, with the RS-03 correction ───────────

  describe("call-site width manifest (B1-04, C-01)", () => {
    it("maps RS-03 B17 to t=7 and RS-03 B18 to t=5", () => {
      expect(committedProfile.rs03WidthCorrection.b17StateWidth).to.equal(7);
      expect(committedProfile.rs03WidthCorrection.b18StateWidth).to.equal(5);

      const b17 = (committedVectors.positive as ProfileVector[]).find(
        (v) => v.id === "P-07/B17"
      );
      const b18 = (committedVectors.positive as ProfileVector[]).filter((v) =>
        v.id.startsWith("P-07/B18")
      );
      expect(b17, "P-07/B17 missing").to.not.equal(undefined);
      expect(b17!.t).to.equal(7);
      expect(b18.length).to.be.greaterThan(1);
      for (const v of b18) expect(v.t, `${v.id} width`).to.equal(5);
    });

    it("places the RS-03 selector at external input 1, never at position 0", () => {
      for (const v of (committedVectors.positive as ProfileVector[]).filter(
        (x) => x.case === "P-07"
      )) {
        expect(BigInt("0x" + v.externalInputs[0])).to.equal(23n); // role tag
        const selector = BigInt("0x" + v.externalInputs[1]);
        expect([17n, 18n]).to.include(selector);
      }
    });

    it("names an authenticated call-site class for every required width", () => {
      const manifest = committedProfile.callSiteWidthManifest;
      expect(manifest.map((r: any) => r.t)).to.deep.equal([4, 5, 6, 7, 9, 10]);
      for (const row of manifest) {
        expect(
          row.callSites.length,
          `no call sites at t=${row.t}`
        ).to.be.greaterThan(0);
      }
    });

    it("labels roles without a frozen V1 call shape as non-semantic probes", () => {
      const probes = (committedVectors.positive as ProfileVector[]).filter(
        (v) => v.nonSemanticProfileProbe
      );
      expect(probes.map((p) => p.roleTagName).sort()).to.deep.equal([
        "CS-04",
        "CS-07",
      ]);
      for (const p of probes) {
        expect(p.description).to.contain("NON-SEMANTIC PROFILE PROBE");
      }
    });
  });

  // ── Gate 5 (C-04) · tag separation, via P-03 / N-05 ─────────────────────────

  describe("tag separation (Gate 5 via P-03/N-05)", () => {
    it("every allocated role tag in the P-03 sweep yields a distinct digest at a shared width", () => {
      // Group P-03 by width and require pairwise distinctness inside each group:
      // substituting one role's tag for another's must change the digest.
      const byWidth = new Map<number, ProfileVector[]>();
      for (const v of (committedVectors.positive as ProfileVector[]).filter(
        (x) => x.case === "P-03"
      )) {
        byWidth.set(v.t, [...(byWidth.get(v.t) ?? []), v]);
      }
      for (const [t, group] of byWidth) {
        const digests = group.map((g) => g.expected);
        expect(new Set(digests).size, `role tags collide at t=${t}`).to.equal(
          group.length
        );
      }
    });

    it("N-05 sibling-role substitution changes the digest for every BIND node", () => {
      const n05 = (committedVectors.positive as ProfileVector[]).filter(
        (v) => v.case === "N-05"
      );
      expect(n05.length).to.equal(6);
      const byWidth = new Map<number, ProfileVector[]>();
      for (const v of n05) byWidth.set(v.t, [...(byWidth.get(v.t) ?? []), v]);
      for (const [t, group] of byWidth) {
        expect(group.length, `expected a sibling pair at t=${t}`).to.equal(2);
        expect(group[0].expected, `siblings collide at t=${t}`).to.not.equal(
          group[1].expected
        );
      }
    });
  });

  // ── Gate 4 / B1-09 · refusals, each for its own reason ──────────────────────

  describe("profile refusals (Gate 4, B1-09)", () => {
    function rejects(fn: () => unknown, needle: string): void {
      let threw: Error | null = null;
      try {
        fn();
      } catch (e) {
        threw = e as Error;
      }
      expect(threw, `expected a refusal mentioning "${needle}"`).to.not.equal(
        null
      );
      expect(threw!.message.toLowerCase()).to.contain(needle.toLowerCase());
    }

    it("rejects a child equal to r, and never reduces it", () => {
      rejects(() => hFold(9n, [R, 1n, 2n, 3n, 4n]), "never reduced");
      // the reduced-and-accepted value would have been hFold(9, [0,...]) — prove we
      // did not silently produce it
      expect(() => hFold(9n, [R, 1n, 2n, 3n, 4n])).to.throw();
    });

    it("rejects r + 1", () => {
      rejects(() => hFold(9n, [R + 1n, 1n, 2n, 3n, 4n]), "never reduced");
    });

    it("rejects a 32-byte big-endian encoding whose value is >= r", () => {
      const tooBig = Buffer.from("ff".repeat(32), "hex");
      rejects(() => frFromBytes32BE(tooBig), "never reduced");
    });

    it("rejects 31-byte and 33-byte encodings", () => {
      rejects(() => frFromBytes32BE(Buffer.alloc(31)), "exactly 32 bytes");
      rejects(() => frFromBytes32BE(Buffer.alloc(33)), "exactly 32 bytes");
    });

    it("rejects a non-whitelisted width", () => {
      // 6 children => t = 8, which is NOT in {4,5,6,7,9,10}
      rejects(() => hFold(9n, [1n, 2n, 3n, 4n, 5n, 6n]), "whitelist");
    });

    it("rejects padding a narrow call up to a wider parameter set", () => {
      rejects(() => hFoldAtWidth(9n, [1n, 2n, 3n, 4n], 7), "forbidden");
    });

    it("rejects a role tag at any position but external input 0", () => {
      rejects(() => hFoldWithTagAt(1, 9n, [1n, 2n, 3n, 4n, 5n]), "forbidden");
    });

    it("rejects a non-zero capacity", () => {
      rejects(
        () => hFoldWithCapacity(1n, 9n, [1n, 2n, 3n, 4n, 5n]),
        "fixed at zero"
      );
    });

    it("rejects a multi-output squeeze", () => {
      rejects(() => hFoldSqueeze(9n, [1n, 2n, 3n, 4n, 5n], 2), "forbidden");
    });

    it("rejects an invented iterative fold for width reuse", () => {
      rejects(() => hFoldIterative(9n, [1n, 2n, 3n, 4n, 5n], 4), "forbidden");
    });

    it("rejects a negative value as non-canonical", () => {
      rejects(() => assertCanonicalFr(-1n, "probe"), "negative");
    });

    it("accepts r - 1 — the near-modulus value is VALID and must hash", () => {
      expect(() => hFold(9n, new Array(5).fill(R - 1n))).to.not.throw();
    });
  });

  // ── B1-09 · tamper sensitivity ──────────────────────────────────────────────

  describe("tamper sensitivity (B1-09)", () => {
    const children = [1n, 2n, 3n, 4n, 5n];
    const conforming = () => hFold(TAG_CS01_GSCRIPT_FOLD, children);

    it("a tag substitution changes the digest", () => {
      expect(frToHex32(hFold(TAG_CS02_LEAF_COMMIT, children))).to.not.equal(
        frToHex32(conforming())
      );
    });

    it("a child-order permutation changes the digest", () => {
      expect(
        frToHex32(hFold(TAG_CS01_GSCRIPT_FOLD, [...children].reverse()))
      ).to.not.equal(frToHex32(conforming()));
    });

    it("a single changed child field changes the digest", () => {
      expect(
        frToHex32(hFold(TAG_CS01_GSCRIPT_FOLD, [...children.slice(0, 4), 6n]))
      ).to.not.equal(frToHex32(conforming()));
    });

    it("a transposed MDS changes the digest", () => {
      expect(
        frToHex32(hFoldUnderTransposedMds(TAG_CS01_GSCRIPT_FOLD, children))
      ).to.not.equal(frToHex32(conforming()));
    });

    it("a non-zero capacity changes the digest", () => {
      expect(
        frToHex32(
          hFoldUnderNonZeroCapacity(
            TAG_CS01_GSCRIPT_FOLD,
            TAG_CS01_GSCRIPT_FOLD,
            children
          )
        )
      ).to.not.equal(frToHex32(conforming()));
    });

    it("zero-padding to a wider width changes the digest", () => {
      expect(
        frToHex32(hFold(TAG_CS01_GSCRIPT_FOLD, [...children, 0n, 0n]))
      ).to.not.equal(frToHex32(conforming()));
    });

    it("every recorded tamper vector differs from its conforming output", () => {
      for (const n of (committedVectors.negative as NegativeVector[]).filter(
        (x) => x.kind === "TAMPER"
      )) {
        expect(
          n.nonConformingOutput,
          `${n.id} missing tamper value`
        ).to.not.equal(undefined);
        expect(n.nonConformingOutput, `${n.id} did not diverge`).to.not.equal(
          n.conformingOutput
        );
      }
    });
  });

  // ── Gate 6 · regeneration determinism ───────────────────────────────────────

  describe("regeneration determinism (Gate 6)", () => {
    it("the committed profile equals a fresh in-process regeneration, byte for byte", () => {
      expect(serialize(profileDoc)).to.equal(
        fs.readFileSync(PROFILE_PATH, "utf8")
      );
    });

    it("the committed vectors equal a fresh in-process regeneration, byte for byte", () => {
      expect(serialize(vectorsDoc)).to.equal(
        fs.readFileSync(VECTORS_PATH, "utf8")
      );
    });

    it("re-running the emitter twice is byte-identical", () => {
      expect(serialize(buildVectorsDocument())).to.equal(
        serialize(buildVectorsDocument())
      );
      expect(serialize(buildProfileDocument())).to.equal(
        serialize(buildProfileDocument())
      );
    });

    it("the corpus carries no timestamp or other nondeterministic metadata", () => {
      const raw = fs.readFileSync(VECTORS_PATH, "utf8");
      expect(/"(timestamp|generatedAt|date|createdAt)"/i.test(raw)).to.equal(
        false
      );
    });

    it("the corpus is declared a comparison artifact, not a source", () => {
      expect(committedVectors.role).to.equal(
        "COMPARISON_ARTIFACT_NOT_A_SOURCE"
      );
      expect(committedProfile.role).to.equal(
        "COMPARISON_ARTIFACT_NOT_A_SOURCE"
      );
      expect(committedVectors.scope).to.equal("PROFILE_ONLY");
    });

    it("pins the effective NEM stack on both documents", () => {
      for (const doc of [committedProfile, committedVectors]) {
        expect(doc.nemStack.normativeEncodingManifestSha256).to.equal(
          "6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf"
        );
        expect(doc.nemStack.correctedNemApplicationSha256).to.equal(
          "9d142e519b655db0a85b4ed61531d89373f761ca1faaa988dcef248b19c07e4a"
        );
        expect(doc.nemStack.p4DomExactPredicateRepairSha256).to.equal(
          "36f93d6d4666f773bfe5e80f8527922955fa5bca5dafd58ecbe12b5bf8ba9a8c"
        );
      }
    });
  });

  // ── B1-15 · identity non-change ─────────────────────────────────────────────

  describe("identity non-change audit (B1-15)", () => {
    it("relation encoding version remains 2", () => {
      expect(ID_PSR1_RELATION_ENCODING_VERSION_V1).to.equal(2n);
    });

    it("relation tags 17..24 are unchanged", () => {
      expect([
        TAG_PSR1_RELATION_BIND_FOLD_IDENTITY,
        TAG_PSR1_RELATION_BIND_FOLD_INPUTS,
        TAG_PSR1_RELATION_BIND_FOLD_OUTPUTS,
        TAG_PSR1_RELATION_BIND_FOLD_CONTEXT,
        TAG_PSR1_RELATION_BIND_FOLD_EFFECTS,
        TAG_PSR1_RELATION_BIND_FOLD_ROOT,
        TAG_PSR1_RELATION_EFFECT_COMMIT,
        TAG_PSR1_RELATION_PAYLOAD_COMMIT,
      ]).to.deep.equal([17n, 18n, 19n, 20n, 21n, 22n, 23n, 24n]);
    });

    it("NEXT_AVAILABLE_DOMAIN_TAG remains 25", () => {
      expect(NEXT_AVAILABLE_DOMAIN_TAG).to.equal(25n);
    });

    it("Batch 1 allocates no new identity of any kind", () => {
      // Every tag the corpus uses must already exist in the merged D1 baseline.
      const allocated = new Set(
        [
          3n,
          9n,
          10n,
          11n,
          12n,
          15n,
          16n,
          17n,
          18n,
          19n,
          20n,
          21n,
          22n,
          23n,
          24n,
        ].map(String)
      );
      for (const v of committedVectors.positive as ProfileVector[]) {
        expect(
          allocated.has(v.roleTag),
          `${v.id} uses unallocated tag ${v.roleTag}`
        ).to.equal(true);
      }
    });
  });
});
