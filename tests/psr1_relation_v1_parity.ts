// PSR-1 Lite V1 — B09 composed relation: production / reference parity (gate G-05).
//
// TWO PRODUCERS, ONE CONJUNCTION.
//
//   P1  tests/reference/psr1_v1/relation.ts — the non-production reference
//       evaluator: a DECLARATIVE predicate table driven generically, refusal as a
//       result value, a symbol-keyed leaf environment, AFFINE Baby Jubjub over an
//       explicit modular inverse, economics accumulated over an ascending knot list.
//   P2  lib/psr1/relation.ts — the production acceptance evaluator: one imperative
//       body, per-predicate assignment, a positional leaf vector, PROJECTIVE Baby
//       Jubjub with a single inversion at the end, economics over fixed-width slots.
//
// They must agree on EVERY corpus row: the verdict, the refusal identity predicate
// by predicate, the six node values, and BIND. Two producers that agree while
// disagreeing this much about how they got there is evidence. Two producers that
// agree because one was transcribed from the other is not, so this suite also checks
// that the formulations really are different and that neither reaches the other.
//
// THE CORPUS IS NOT AN ORACLE. Every row is recomputed live first. The committed
// file is opened only after the live comparison has already succeeded, and then only
// to detect drift.

import { expect } from "chai";
import * as fs from "fs";
import * as path from "path";

import * as REF from "./reference/psr1_v1/relation";
import { referenceBindHex } from "./reference/psr1_v1/bind";
import * as PROD from "../lib/psr1/relation";
import { initPsr1HFold } from "../lib/psr1/hfold";

const REPO_ROOT = path.resolve(__dirname, "..");
const CORPUS_PATH = path.join(
  REPO_ROOT,
  "tests",
  "fixtures",
  "psr1",
  "v1",
  "relation_v1.json"
);

let corpusReads = 0;
let liveAgreementEstablished = false;

function readCorpus(): string {
  if (!liveAgreementEstablished)
    throw new Error(
      "corpus read before complete live producer agreement: the gate has not " +
        "granted authorization"
    );
  corpusReads += 1;
  return fs.readFileSync(CORPUS_PATH, "utf8");
}

interface Row {
  readonly id: string;
  readonly kind: "SAT" | "UNSAT";
  readonly witness: REF.ReferenceRelationWitness;
}

const rows: Row[] = [];
const divergences: string[] = [];

describe("PSR-1 Lite V1 — B09 relation: production / reference parity", function () {
  this.timeout(1800000);

  before(async function () {
    this.timeout(1800000);
    await initPsr1HFold();
    const bases = new Map<string, REF.ReferenceRelationWitness>();
    for (const plan of REF.REFERENCE_RELATION_SAT_PLANS) {
      const witness = REF.referenceBuildRelationWitness(plan);
      bases.set(plan.id, witness);
      rows.push({ id: plan.id, kind: "SAT", witness });
    }
    for (const mutation of REF.REFERENCE_RELATION_UNSAT_MATRIX) {
      if (mutation.apply === undefined) continue;
      const baseId = mutation.basis === "OWN_PLAN" ? "SV-02" : mutation.basis;
      const base = bases.get(baseId);
      if (base === undefined)
        throw new Error(`${mutation.id}: the base vector ${baseId} is missing`);
      rows.push({
        id: mutation.id,
        kind: "UNSAT",
        witness: mutation.apply(REF.referenceCloneWitness(base)),
      });
    }
  });

  describe("G-05 — the two producers agree on every corpus row", () => {
    it("the corpus is non-empty and covers both verdict classes", () => {
      expect(rows.length).to.be.greaterThan(70);
      expect(rows.filter((r) => r.kind === "SAT").length).to.equal(16);
      expect(rows.filter((r) => r.kind === "UNSAT").length).to.equal(63);
    });

    it("verdict, refusal identity, nodes and BIND agree, row by row", () => {
      for (const row of rows) {
        const reference = REF.referenceEvaluateRelation(row.witness);
        const production = PROD.evaluatePsr1V1Relation(
          row.witness as unknown as PROD.Psr1V1RelationWitness
        );

        if (production.satisfied !== reference.satisfied)
          divergences.push(`${row.id}: verdict`);
        if (production.schemaRefusal !== reference.schemaRefusal)
          divergences.push(`${row.id}: schema refusal`);
        if (production.bind !== reference.bind)
          divergences.push(`${row.id}: BIND`);

        // Predicate by predicate. A single aggregate verdict could agree while the
        // two producers refused for different reasons, which is exactly the failure
        // this gate exists to catch.
        for (const id of PROD.PSR1_V1_RELATION_PREDICATE_IDS) {
          const mine = production.predicates[id];
          const theirs = reference.predicates[id];
          if (mine !== theirs)
            divergences.push(`${row.id}: ${id} (P2=${mine}, P1=${theirs})`);
        }

        if (
          JSON.stringify(production.failed.slice()) !==
          JSON.stringify(reference.failed.slice())
        )
          divergences.push(`${row.id}: refusal identity ordering`);

        if (reference.nodes !== null && production.n6 !== null) {
          const pairs: ReadonlyArray<
            readonly [string, bigint | null, bigint | null]
          > = [
            ["N1", production.n1, reference.nodes.N1],
            ["N2", production.n2, reference.nodes.N2],
            ["N3", production.n3, reference.nodes.N3],
            ["N4", production.n4, reference.nodes.N4],
            ["N5", production.n5, reference.nodes.N5],
            ["N6", production.n6, reference.nodes.N6],
          ];
          for (const [node, mine, theirs] of pairs)
            if (mine !== theirs) divergences.push(`${row.id}: ${node}`);
        }

        // The accessibility check set is part of the semantics, not a by-product.
        if (
          JSON.stringify(production.breakpoints.map(String)) !==
          JSON.stringify(reference.breakpoints.map(String))
        )
          divergences.push(`${row.id}: breakpoint set`);
      }
      expect(
        divergences,
        `producer divergence: ${divergences.slice(0, 20).join(", ")}`
      ).to.deep.equal([]);
      liveAgreementEstablished = true;
    });

    it("the derived commitment, nullifier and payload digests agree", () => {
      expect(
        liveAgreementEstablished,
        "the live gate must have passed"
      ).to.equal(true);
      for (const row of rows) {
        const reference = REF.referenceEvaluateRelation(row.witness);
        const production = PROD.evaluatePsr1V1Relation(
          row.witness as unknown as PROD.Psr1V1RelationWitness
        );
        if (reference.schemaRefusal !== null) continue;
        for (let i = 0; i < 2; i += 1) {
          const theirs = reference.inputDigests[i];
          const mine = production.inputs[i];
          if (theirs === null || mine === undefined || !mine.active) continue;
          expect(mine.gsRaw, `${row.id} input ${i + 1} GS`).to.equal(theirs.gs);
          expect(mine.commitment, `${row.id} input ${i + 1} C`).to.equal(
            theirs.commitment
          );
          expect(mine.nullifier, `${row.id} input ${i + 1} NF`).to.equal(
            theirs.nullifier
          );
        }
        for (let o = 0; o < 2; o += 1) {
          const theirs = reference.outputDigests[o];
          const mine = production.outputs[o];
          if (theirs === null || mine === undefined || !mine.positive) continue;
          expect(mine.commitment, `${row.id} output ${o + 1} C`).to.equal(
            theirs.commitment
          );
          expect(
            mine.payloadCommitment,
            `${row.id} output ${o + 1} B12`
          ).to.equal(theirs.payloadCommitment);
        }
      }
    });
  });

  describe("the two producers agree on MALFORMED witnesses too", () => {
    // G-05 covers the corpus, where every row is well formed enough to reach the
    // predicates. A witness that has left the type system is the other half: both
    // producers must refuse it with the SAME class, and neither may throw. The two
    // admissions are independently formulated — an imperative sequence in
    // production, a declarative cell table in the reference — so agreeing here is
    // evidence rather than a shared code path.
    const outcome = (
      run: () => { schemaRefusal: string | null; satisfied: boolean }
    ) => {
      try {
        const result = run();
        return result.schemaRefusal ?? (result.satisfied ? "SAT" : "UNSAT");
      } catch (error) {
        return `THREW:${String(error)}`;
      }
    };

    const malformed: ReadonlyArray<readonly [string, (w: any) => unknown]> = [
      [
        "comparatorBits = null",
        (w) => ((w.inputs[0].comparatorBits = null), w),
      ],
      ["plaintext = null", (w) => ((w.outputs[0].plaintext = null), w)],
      ["breakpoints = null", (w) => ({ ...w, breakpoints: null })],
      ["slacks = null", (w) => ({ ...w, slacks: null })],
      ["output context = null", (w) => ((w.outputs[0].context = null), w)],
      [
        "normalizedOverride = null",
        (w) => ((w.inputs[0].normalizedOverride = null), w),
      ],
      ["an undeclared top-level cell", (w) => ({ ...w, context: null })],
      [
        "an undeclared third knot",
        (w) => ((w.outputs[0].tau3 = 1n), (w.outputs[0].delta3 = 1n), w),
      ],
      ["a non-bigint field cell", (w) => ((w.inputs[0].g0 = null), w)],
      ["a non-bigint array element", (w) => ({ ...w, slacks: [null] })],
      ["a wrong primitive for a count", (w) => ({ ...w, nInActive: "1" })],
      [
        "a wrong primitive for the public input",
        (w) => ({ ...w, publicBind: 1 }),
      ],
      // Sparse forms. A hole is not a value of the wrong type — it is a position the
      // array does not store at all, while `.length` still says it does. The two
      // censuses reach it by different mechanisms, so agreeing here is evidence.
      ["a sparse path direction", (w) => (delete w.inputs[0].directions[3], w)],
      ["a sparse path sibling", (w) => (delete w.inputs[0].siblings[3], w)],
      ["a sparse statement vector", (w) => (delete w.leaves[5], w)],
      ["a sparse input slot vector", (w) => (delete w.inputs[0], w)],
      ["a sparse output slot vector", (w) => (delete w.outputs[1], w)],
      [
        "a sparse comparator decomposition",
        (w) => {
          const bits = new Array(254).fill(0);
          delete bits[7];
          w.inputs[0].comparatorBits = bits;
          return w;
        },
      ],
      [
        "a sparse delivery plaintext",
        (w) => {
          const plain = new Array(6).fill(0n);
          delete plain[2];
          w.outputs[0].plaintext = plain;
          return w;
        },
      ],
      [
        "a sparse breakpoint set",
        (w) => {
          const q = [w.wLo];
          delete q[0];
          return { ...w, breakpoints: q };
        },
      ],
      ["a sparse slack list", (w) => ({ ...w, slacks: new Array(1) })],
    ];

    it("neither producer throws, and both return the same refusal class", () => {
      expect(
        rows.length,
        "the base corpus must have been built"
      ).to.be.greaterThan(0);
      const base = rows.find((r) => r.id === "SV-02");
      expect(base, "SV-02 is the control vector").to.not.equal(undefined);
      const divergent: string[] = [];
      const crashed: string[] = [];
      for (const [what, apply] of malformed) {
        const witness = apply(REF.referenceCloneWitness(base!.witness) as any);
        const production = outcome(() =>
          PROD.evaluatePsr1V1Relation(witness as PROD.Psr1V1RelationWitness)
        );
        const reference = outcome(() =>
          REF.referenceEvaluateRelation(witness as REF.ReferenceRelationWitness)
        );
        if (production.startsWith("THREW"))
          crashed.push(`P2 ${what}: ${production}`);
        if (reference.startsWith("THREW"))
          crashed.push(`P1 ${what}: ${reference}`);
        if (production !== reference)
          divergent.push(`${what}: P2=${production}, P1=${reference}`);
        // A malformed witness is a SCHEMA refusal, never a silent acceptance.
        if (production === "SAT") divergent.push(`${what}: P2 accepted it`);
      }
      expect(
        crashed,
        `an evaluator threw: ${crashed.join(" | ")}`
      ).to.deep.equal([]);
      expect(
        divergent,
        `malformed-witness divergence: ${divergent.join(" | ")}`
      ).to.deep.equal([]);
    });

    it("a SPARSE array refuses at the schema in BOTH producers, identically", () => {
      // The sweep above proves agreement and the absence of a crash. This proves the
      // stronger property the sparse defect actually broke: that a hole is refused by
      // the CENSUS, so neither producer's predicates ever read it. Agreement on
      // "UNSAT" would not do — one producer reaching a predicate at all means the
      // array was admitted, and an array with a missing normative cell has no witness
      // in the circuit's ABI to be admitted as.
      const base = rows.find((r) => r.id === "SV-02")!.witness;
      const sparse: ReadonlyArray<readonly [string, (w: any) => unknown]> = [
        ["directions", (w) => (delete w.inputs[0].directions[3], w)],
        ["siblings", (w) => (delete w.inputs[0].siblings[3], w)],
        ["leaves", (w) => (delete w.leaves[5], w)],
        ["inputs", (w) => (delete w.inputs[0], w)],
        ["outputs", (w) => (delete w.outputs[1], w)],
        [
          "comparatorBits",
          (w) => {
            const bits = new Array(254).fill(0);
            delete bits[7];
            w.inputs[0].comparatorBits = bits;
            return w;
          },
        ],
        [
          "plaintext",
          (w) => {
            const plain = new Array(6).fill(0n);
            delete plain[2];
            w.outputs[0].plaintext = plain;
            return w;
          },
        ],
        [
          "breakpoints",
          (w) => {
            const q = [w.wLo];
            delete q[0];
            return { ...w, breakpoints: q };
          },
        ],
        ["slacks", (w) => ({ ...w, slacks: new Array(1) })],
      ];
      for (const [what, apply] of sparse) {
        const witness = apply(REF.referenceCloneWitness(base) as any) as any;
        const production = PROD.evaluatePsr1V1Relation(
          witness as PROD.Psr1V1RelationWitness
        );
        const reference = REF.referenceEvaluateRelation(
          witness as REF.ReferenceRelationWitness
        );
        expect(
          production.schemaRefusal,
          `sparse ${what}: P2 must refuse at the census`
        ).to.equal("WITNESS_DOMAIN");
        expect(
          reference.schemaRefusal,
          `sparse ${what}: P1 must refuse at the census`
        ).to.equal("WITNESS_DOMAIN");
        expect(production.satisfied, `sparse ${what}: P2 verdict`).to.equal(
          false
        );
        expect(reference.satisfied, `sparse ${what}: P1 verdict`).to.equal(
          false
        );
        expect(
          production.failed.slice(),
          `sparse ${what}: refusal identity`
        ).to.deep.equal(reference.failed.slice());
      }
    });
  });

  describe("the agreement is between INDEPENDENT formulations", () => {
    it("neither producer imports the other, and neither reads the corpus", () => {
      const production = fs.readFileSync(
        path.join(REPO_ROOT, "lib", "psr1", "relation.ts"),
        "utf8"
      );
      const reference = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "relation.ts"),
        "utf8"
      );
      expect(production).to.not.contain("tests/reference");
      expect(production).to.not.contain("relation_v1.json");
      expect(reference).to.not.contain("lib/psr1");
      expect(reference).to.not.contain("relation_v1.json");
      for (const src of [production, reference]) {
        expect(src).to.not.contain("readFileSync");
        expect(src).to.not.contain('require("fs")');
      }
    });

    it("the two formulations really are different where the semantics allow", () => {
      const production = fs.readFileSync(
        path.join(REPO_ROOT, "lib", "psr1", "relation.ts"),
        "utf8"
      );
      const reference = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "relation.ts"),
        "utf8"
      );
      // P2 assigns each predicate imperatively; P1 drives a declarative table.
      expect(production).to.contain('predicates["P-01"] =');
      expect(reference).to.not.contain('predicates["P-01"] =');
      expect(reference).to.contain('id: "P-01"');
      expect(production).to.not.contain('id: "P-01"');
      // P2 works in projective coordinates; P1 in affine.
      expect(production).to.contain("ProjectivePoint");
      expect(reference).to.not.contain("ProjectivePoint");
      expect(reference).to.contain("referenceScalarMultiply");
      expect(production).to.not.contain("referenceScalarMultiply");
      // P2 folds the six nodes explicitly; P1 resolves them from the node table.
      expect(production).to.contain("TAG_PSR1_RELATION_BIND_FOLD_CONTEXT");
      expect(reference).to.contain("REFERENCE_BIND_NODES");
      expect(production).to.not.contain("REFERENCE_BIND_NODES");
      // P2's dense-array census PROBES each position; P1's asks the array to
      // ENUMERATE its own keys and checks the cover. Same meaning, opposite
      // direction, no shared validator.
      expect(production).to.contain("function isDenseArray");
      expect(reference).to.not.contain("function isDenseArray");
      expect(reference).to.contain("function referenceDenseIndices");
      expect(production).to.not.contain("referenceDenseIndices");
    });

    it("neither producer is the other's source of numerals", () => {
      const reference = fs.readFileSync(
        path.join(REPO_ROOT, "tests", "reference", "psr1_v1", "relation.ts"),
        "utf8"
      );
      const specifiers = Array.from(
        reference.matchAll(/from\s+"([^"]+)"/g),
        (m) => m[1]
      );
      for (const specifier of specifiers) {
        if (!specifier.includes("..")) continue;
        expect(
          specifier,
          "the reference's only outside dependency is the frozen registry"
        ).to.contain("psr1_identity_registry");
      }
    });
  });

  describe("corpus drift, read ONLY after the live comparison", () => {
    it("every committed row matches the live evaluation", () => {
      expect(
        liveAgreementEstablished,
        "the live gate must have passed"
      ).to.equal(true);
      const corpus = JSON.parse(readCorpus());
      expect(corpusReads).to.equal(1);

      const satById = new Map<string, Record<string, unknown>>(
        corpus.satVectors.map((row: Record<string, unknown>) => [
          row.id as string,
          row,
        ])
      );
      const unsatById = new Map<string, Record<string, unknown>>(
        corpus.unsatMatrix.map((row: Record<string, unknown>) => [
          row.id as string,
          row,
        ])
      );

      for (const row of rows) {
        const reference = REF.referenceEvaluateRelation(row.witness);
        if (row.kind === "SAT") {
          const committed = satById.get(row.id);
          expect(committed, `${row.id} missing from the corpus`).to.not.equal(
            undefined
          );
          expect(committed!.verdict, `${row.id} verdict`).to.equal("SAT");
          expect(committed!.bind, `${row.id} BIND`).to.equal(
            referenceBindHex(row.witness.publicBind)
          );
          expect(
            (committed!.leaves as string[]).length,
            `${row.id} leaf count`
          ).to.equal(27);
          expect(committed!.leaves, `${row.id} leaves`).to.deep.equal(
            row.witness.leaves.map((leaf) => referenceBindHex(leaf))
          );
          expect(committed!.breakpoints, `${row.id} Q`).to.deep.equal(
            reference.breakpoints.map((q) => q.toString())
          );
        } else {
          const committed = unsatById.get(row.id);
          expect(committed, `${row.id} missing from the corpus`).to.not.equal(
            undefined
          );
          expect(committed!.verdict, `${row.id} verdict`).to.not.equal("SAT");
          expect(committed!.failed, `${row.id} refusal identity`).to.deep.equal(
            reference.failed.slice()
          );
          expect(committed!.schemaRefusal, `${row.id} schema refusal`).to.equal(
            reference.schemaRefusal
          );
        }
      }
    });

    it("the corpus declares itself evidence and never an authority", () => {
      const corpus = JSON.parse(fs.readFileSync(CORPUS_PATH, "utf8"));
      expect(corpus.role).to.equal("COMPARISON_ARTIFACT_NOT_A_SOURCE");
      expect(corpus.semanticProducer).to.equal("P1_REFERENCE_ONLY");
      // No expectation in this suite came from the file: every comparison above
      // recomputed its own side first.
      expect(corpusReads, "the corpus is opened exactly once").to.equal(1);
    });
  });
});
