// B15 DEP-PUB — offline regression cases for scripts/ops/psr1_lite_v1_devnet_transfer.ts.
//
// No network, no transaction, no proving. Covers: (1) the selected-target gate, (2) effect
// classification and the attempt decision (presence alone is never success), (3) restart
// planning and durable pre-send observations, (4) restart THROUGH the D1/S2 and operator
// orchestration over a minimal in-memory RPC double whose send-side methods only count, and
// (5) the phased verifier. Cases tagged F1–F8 are the bounded-repair regressions for the
// independent review (the B15 dependency and publication review record); "review repro" marks a
// review reproduction converted to assert the repaired behavior.
//
// The cores in (4) are sealed with a SHAPE-ONLY proof (as tests/psr1_retry_hybrid.ts does).
// They exist only in these offline fixtures and are not proof-validity evidence.

import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import bs58 from "bs58";
import {
  AddressLookupTableAccount,
  AddressLookupTableProgram,
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  TransactionInstruction,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";

import {
  PSR1_B15_FEATURE_GATES,
  PSR1_B15_PUBLIC_GENESIS,
  PSR1_B15_SELECTED,
  Psr1B15Refusal,
  Psr1B15StateStore,
  psr1B15AssertSelectedTarget,
  psr1B15CheckRecovery,
  psr1B15ClassifyMarker,
  psr1B15ClassifyRecord,
  psr1B15ClassifyReplaySimulation,
  psr1B15ClassifySpend,
  psr1B15Decide,
  psr1B15Main,
  psr1B15OfflineContext,
  psr1B15OperatorProvision,
  psr1B15ParseBudget,
  psr1B15ParseExpectation,
  psr1B15ParseRecord,
  psr1B15PersistAndSimulate,
  psr1B15PlanOperator,
  psr1B15PlanTransition,
  psr1B15RecipientSpend,
  psr1B15RecoveryConnection,
  psr1B15SampleScalar,
  psr1B15SendEligibility,
  psr1B15SenderDeposit,
  psr1B15TopUp,
  psr1B15TranscriptFetch,
  psr1B15VerdictExitCode,
  psr1B15Verify,
} from "../scripts/ops/psr1_lite_v1_devnet_transfer";
import type {
  Psr1B15Context,
  Psr1B15Deps,
  Psr1B15Observation,
  Psr1B15Simulation,
} from "../scripts/ops/psr1_lite_v1_devnet_transfer";
import {
  PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER,
  initPsr1Delivery,
  psr1V1DeliveryOwnFromSecret,
} from "../lib/psr1/delivery";
import { initPsr1HFold } from "../lib/psr1/hfold";
import { constructNewAttempt } from "../lib/psr1/witness";
import {
  PSR1_LITE_V1_MANIFEST_PATH,
  loadPsr1ArtifactManifest,
  psr1ArtifactIdentityFromManifest,
} from "../lib/psr1/artifact_manifest";
import {
  sealPsr1SubmissionCore,
  serializePsr1SubmissionCore,
} from "../lib/psr1/submission_core";
import type { Psr1SubmissionCore } from "../lib/psr1/submission_core";
import { psr1V1AssembleTransitionIntent } from "../lib/psr1/transition_intent";
import {
  buildPsr1V1InitShardInstruction,
  buildPsr1V1TransitionInstruction,
  psr1V1ComputeUnitLimitInstruction,
  psr1V1TransitionArgsFromCore,
} from "../lib/psr1/instruction";
import {
  psr1V1Deployment,
  psr1V1NullifierMarkerAddress,
  psr1V1PublicationRecordAddress,
  psr1V1ShardFrontierAddress,
  psr1V1TransitionId,
} from "../lib/psr1/deployment";

const PROGRAM = new PublicKey(PSR1_B15_SELECTED.programId);
const OTHER = new PublicKey("E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq");

function causeOf(f: () => unknown): string {
  try {
    f();
  } catch (e: unknown) {
    if (e instanceof Psr1B15Refusal) return e.cause;
    throw e;
  }
  return "NO_REFUSAL";
}

const devnetRecord = (over: Record<string, unknown> = {}) =>
  psr1B15ParseRecord(
    JSON.stringify({
      schema: "psr1-b15-devnet-deployment-record/1",
      cluster: "devnet",
      rpcUrl: "https://api.devnet.solana.com",
      expectedGenesisHash: PSR1_B15_SELECTED.genesisHash,
      programId: PSR1_B15_SELECTED.programId,
      releaseArtifactPath: "target/b15cfg/deploy/shielded_pool_anchor.so",
      releaseArtifactSha256: PSR1_B15_SELECTED.releaseArtifactSha256,
      chainId: PSR1_B15_SELECTED.chainId,
      shardIds: ["1"],
      operator: PSR1_B15_SELECTED.operator,
      ...over,
    })
  );
const LOCAL_GENESIS = "4yfcLBrQpoQ8CeQWzHEbXspKGKiMg3Gmp9pmd2B37PeD";
const localRecord = (over: Record<string, unknown> = {}) =>
  devnetRecord({
    cluster: "local",
    rpcUrl: "http://127.0.0.1:8899",
    expectedGenesisHash: LOCAL_GENESIS,
    chainId: "1",
    ...over,
  });

// ── 32-byte big-endian helpers and account fixtures ───────────────────────────

const be32 = (v: bigint): Buffer =>
  Buffer.from(v.toString(16).padStart(64, "0"), "hex");
function recordBytes(e: bigint, payloads: bigint[][]): Uint8Array {
  const head = Buffer.alloc(52);
  Buffer.from("d9113f645a3a8977", "hex").copy(head, 0);
  head.writeBigUInt64LE(2n, 8);
  be32(e).copy(head, 16);
  head.writeUInt32LE(payloads.length, 48);
  return Uint8Array.from(Buffer.concat([head, ...payloads.flat().map(be32)]));
}
const snapshot = (
  owner: PublicKey,
  data: Uint8Array,
  lamports = 1_000_000n
) => ({
  address: new Uint8Array(32).fill(7),
  owner: owner.toBytes(),
  lamports,
  executable: false,
  data,
});
const E = 123456789n;
const PAY = [1n, 2n, 3n, 4n, 5n, 6n];
const CORE = { ephemeralPublic: E, ciphertexts: [PAY, null] };
const markerBytes = Uint8Array.from(Buffer.from("a2e9de8c06f40163", "hex"));

const obs = (o: Partial<Psr1B15Observation>): Psr1B15Observation => ({
  kind: "TRANSITION",
  effect: "ABSENT",
  landedOk: false,
  landedErr: null,
  unfinalizedStatus: false,
  envelopeCount: 1,
  finalizedBlockHeight: 100n,
  maxLastValidBlockHeight: 150n,
  finalizedSlot: 1000n,
  wHi: 2000n,
  ...o,
});

describe("B15 DEP-PUB — selected target, effects, decisions, restart", () => {
  // ── (1) Target ──────────────────────────────────────────────────────────────
  it("T1 admits exactly the selected devnet deployment", () => {
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          devnetRecord(),
          PSR1_B15_SELECTED.genesisHash,
          false
        )
      )
    ).to.equal("NO_REFUSAL");
  });

  it("T2 a record cannot retarget another network, program, artifact, chain id, operator or shard set", () => {
    const cases: [Record<string, unknown>, string][] = [
      [
        { expectedGenesisHash: PSR1_B15_PUBLIC_GENESIS["mainnet-beta"] },
        PSR1_B15_PUBLIC_GENESIS["mainnet-beta"],
      ],
      [
        { expectedGenesisHash: PSR1_B15_PUBLIC_GENESIS.testnet },
        PSR1_B15_PUBLIC_GENESIS.testnet,
      ],
      [{ programId: OTHER.toBase58() }, PSR1_B15_SELECTED.genesisHash],
      [
        {
          releaseArtifactSha256:
            "79c77afeec6a5a14401e43acdf6a748fa259c0d6bd653c06ca0bbe5b9920b0d3",
        },
        PSR1_B15_SELECTED.genesisHash,
      ],
      [{ chainId: "1" }, PSR1_B15_SELECTED.genesisHash],
      [{ operator: OTHER.toBase58() }, PSR1_B15_SELECTED.genesisHash],
      [{ shardIds: ["1", "2"] }, PSR1_B15_SELECTED.genesisHash],
      [{ cluster: "local" }, PSR1_B15_SELECTED.genesisHash],
    ];
    for (const [over, observed] of cases)
      expect(
        causeOf(() =>
          psr1B15AssertSelectedTarget(devnetRecord(over), observed, false)
        ),
        JSON.stringify(over)
      ).to.equal("TARGET_NOT_SELECTED");
  });

  it("T3 the RPC must answer with the record's genesis", () => {
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          devnetRecord(),
          PSR1_B15_PUBLIC_GENESIS["mainnet-beta"],
          false
        )
      )
    ).to.equal("CLUSTER_MISMATCH");
  });

  it("T4 local rehearsal: loopback, non-public genesis, cluster local, chain id distinct from devnet's", () => {
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(localRecord(), LOCAL_GENESIS, true)
      )
    ).to.equal("NO_REFUSAL");
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          localRecord({ rpcUrl: "https://api.devnet.solana.com" }),
          LOCAL_GENESIS,
          true
        )
      )
    ).to.equal("LOCAL_REHEARSAL");
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          localRecord({ expectedGenesisHash: PSR1_B15_SELECTED.genesisHash }),
          PSR1_B15_SELECTED.genesisHash,
          true
        )
      )
    ).to.equal("LOCAL_REHEARSAL");
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          localRecord({ chainId: PSR1_B15_SELECTED.chainId }),
          LOCAL_GENESIS,
          true
        )
      )
    ).to.equal("LOCAL_REHEARSAL");
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          localRecord({ cluster: "devnet" }),
          LOCAL_GENESIS,
          true
        )
      )
    ).to.equal("LOCAL_REHEARSAL");
    // Without the flag, a local record is not the selected target.
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(localRecord(), LOCAL_GENESIS, false)
      )
    ).to.equal("TARGET_NOT_SELECTED");
    // The rehearsal flag never relaxes the program or artifact.
    expect(
      causeOf(() =>
        psr1B15AssertSelectedTarget(
          localRecord({ programId: OTHER.toBase58() }),
          LOCAL_GENESIS,
          true
        )
      )
    ).to.equal("TARGET_NOT_SELECTED");
  });

  // ── (2) Effects and decisions ───────────────────────────────────────────────
  it("E1 a record is VALID only with this attempt's E and payloads; prefunded is ABSENT", () => {
    expect(psr1B15ClassifyRecord(PROGRAM, null, CORE)).to.equal("ABSENT");
    expect(
      psr1B15ClassifyRecord(
        PROGRAM,
        snapshot(SystemProgram.programId, new Uint8Array(0)),
        CORE
      )
    ).to.equal("ABSENT");
    expect(
      psr1B15ClassifyRecord(
        PROGRAM,
        snapshot(PROGRAM, recordBytes(E, [PAY])),
        CORE
      )
    ).to.equal("VALID");
    expect(
      psr1B15ClassifyRecord(
        PROGRAM,
        snapshot(PROGRAM, recordBytes(E + 1n, [PAY])),
        CORE
      )
    ).to.equal("FOREIGN");
    expect(
      psr1B15ClassifyRecord(
        PROGRAM,
        snapshot(PROGRAM, recordBytes(E, [[9n, 2n, 3n, 4n, 5n, 6n]])),
        CORE
      )
    ).to.equal("FOREIGN");
    expect(
      psr1B15ClassifyRecord(
        PROGRAM,
        snapshot(OTHER, recordBytes(E, [PAY])),
        CORE
      )
    ).to.equal("FOREIGN");
    expect(
      psr1B15ClassifyRecord(
        PROGRAM,
        snapshot(SystemProgram.programId, new Uint8Array(4)),
        CORE
      )
    ).to.equal("FOREIGN");
  });

  it("E2 a spend is VALID only with the marker AND this attempt's record; a nullifier consumed elsewhere is FOREIGN", () => {
    const rec = snapshot(PROGRAM, recordBytes(E, [PAY]));
    const marker = snapshot(PROGRAM, markerBytes);
    expect(psr1B15ClassifySpend(PROGRAM, marker, rec, CORE)).to.equal("VALID");
    expect(psr1B15ClassifySpend(PROGRAM, null, null, CORE)).to.equal("ABSENT");
    expect(
      psr1B15ClassifySpend(
        PROGRAM,
        snapshot(SystemProgram.programId, new Uint8Array(0)),
        null,
        CORE
      )
    ).to.equal("ABSENT");
    expect(psr1B15ClassifySpend(PROGRAM, marker, null, CORE)).to.equal(
      "FOREIGN"
    );
    expect(
      psr1B15ClassifySpend(
        PROGRAM,
        marker,
        snapshot(PROGRAM, recordBytes(E + 1n, [PAY])),
        CORE
      )
    ).to.equal("FOREIGN");
    expect(psr1B15ClassifySpend(PROGRAM, null, rec, CORE)).to.equal("FOREIGN");
    expect(
      psr1B15ClassifySpend(PROGRAM, snapshot(OTHER, markerBytes), rec, CORE)
    ).to.equal("FOREIGN");
  });

  it("D1 a transition is DONE only with its own landing AND its valid effect", () => {
    expect(psr1B15Decide(obs({ effect: "VALID", landedOk: true }))).to.equal(
      "DONE"
    );
    expect(psr1B15Decide(obs({ effect: "VALID", landedOk: false }))).to.equal(
      "STOP_INCONSISTENT"
    );
    expect(psr1B15Decide(obs({ effect: "ABSENT", landedOk: true }))).to.equal(
      "STOP_INCONSISTENT"
    );
    expect(psr1B15Decide(obs({ effect: "FOREIGN", landedOk: true }))).to.equal(
      "STOP_EFFECT_CONFLICT"
    );
    expect(
      psr1B15Decide(
        obs({
          effect: "FOREIGN",
          envelopeCount: 0,
          maxLastValidBlockHeight: null,
        })
      )
    ).to.equal("STOP_EFFECT_CONFLICT");
    expect(
      psr1B15Decide(
        obs({ effect: "VALID", landedOk: false, unfinalizedStatus: true })
      )
    ).to.equal("WAIT_UNFINALIZED");
  });

  it("D2 duplicate-send rules: retransmit only while live; refresh the same core before wHi; resolve after", () => {
    expect(
      psr1B15Decide(obs({ envelopeCount: 0, maxLastValidBlockHeight: null }))
    ).to.equal("BUILD_FIRST");
    expect(psr1B15Decide(obs({}))).to.equal("RETRANSMIT_IDENTICAL_ONLY");
    expect(psr1B15Decide(obs({ finalizedBlockHeight: 151n }))).to.equal(
      "REFRESH_SAME_CORE"
    );
    expect(
      psr1B15Decide(obs({ finalizedBlockHeight: 151n, finalizedSlot: 2001n }))
    ).to.equal("RESOLVED_FAILED");
    expect(psr1B15Decide(obs({ finalizedSlot: 2001n }))).to.equal(
      "RETRANSMIT_IDENTICAL_ONLY"
    );
    expect(
      psr1B15Decide(obs({ landedErr: '{"x":1}', finalizedBlockHeight: 151n }))
    ).to.equal("STOP_LANDED_WITH_ERROR");
    expect(
      psr1B15Decide(
        obs({
          landedErr: '{"x":1}',
          finalizedBlockHeight: 151n,
          finalizedSlot: 2001n,
        })
      )
    ).to.equal("RESOLVED_FAILED");
    expect(
      psr1B15Decide(obs({ landedErr: '{"x":1}', finalizedSlot: 2001n }))
    ).to.equal("WAIT_UNFINALIZED");
    expect(psr1B15Decide(obs({ wHi: null }))).to.equal("STOP_INCONSISTENT");
    expect(
      psr1B15Decide(obs({ envelopeCount: 1, maxLastValidBlockHeight: null }))
    ).to.equal("STOP_INCONSISTENT");
  });

  it("D3 operator accounts are idempotent by validated state, never by presence", () => {
    const op = (o: Partial<Psr1B15Observation>) =>
      obs({ kind: "OPERATOR", wHi: null, ...o });
    expect(
      psr1B15Decide(
        op({ effect: "VALID", envelopeCount: 0, maxLastValidBlockHeight: null })
      )
    ).to.equal("DONE");
    expect(
      psr1B15Decide(
        op({
          effect: "FOREIGN",
          envelopeCount: 0,
          maxLastValidBlockHeight: null,
        })
      )
    ).to.equal("STOP_EFFECT_CONFLICT");
    expect(psr1B15Decide(op({ effect: "ABSENT", landedOk: true }))).to.equal(
      "STOP_INCONSISTENT"
    );
    expect(psr1B15Decide(op({ finalizedBlockHeight: 151n }))).to.equal(
      "REBUILD_ALLOWED"
    );
    // F3: an operator attempt has no window; its finalized error is terminal once no retained
    // envelope can still land (RESOLVED_FAILED, then --new-attempt), and waits while one can.
    expect(
      psr1B15Decide(op({ landedErr: '{"x":1}', finalizedBlockHeight: 151n }))
    ).to.equal("RESOLVED_FAILED");
    expect(psr1B15Decide(op({ landedErr: '{"x":1}' }))).to.equal(
      "WAIT_UNFINALIZED"
    );
    expect(
      psr1B15Decide(op({ envelopeCount: 0, maxLastValidBlockHeight: null }))
    ).to.equal("BUILD_FIRST");
  });

  it("F3 D4 an envelope-free transition resolves at finalized window closure, else builds", () => {
    const none = { envelopeCount: 0, maxLastValidBlockHeight: null };
    expect(psr1B15Decide(obs({ ...none, finalizedSlot: 2001n }))).to.equal(
      "RESOLVED_FAILED"
    );
    expect(psr1B15Decide(obs({ ...none, finalizedSlot: 2000n }))).to.equal(
      "BUILD_FIRST"
    );
    // A foreign or present effect still stops first.
    expect(
      psr1B15Decide(obs({ ...none, finalizedSlot: 2001n, effect: "FOREIGN" }))
    ).to.equal("STOP_EFFECT_CONFLICT");
    expect(
      psr1B15Decide(obs({ ...none, finalizedSlot: 2001n, effect: "VALID" }))
    ).to.equal("STOP_INCONSISTENT");
  });

  it("F3 P1 operator plan: a finalized-error closure needs --new-attempt; an expired ALT generation is replaced", () => {
    const at = (purpose: string, resolution: any) => ({
      id: `${purpose}#1`,
      purpose,
      resolution,
    });
    const failed = (reason: string) => ({
      status: "RESOLVED_FAILED",
      signature: null,
      slot: null,
      at: "t",
      reason,
      error: reason === "LANDED_WITH_ERROR" ? '{"x":1}' : null,
    });
    expect(psr1B15PlanOperator(null, false)).to.equal("CREATE");
    expect(psr1B15PlanOperator(at("P-SHARD-1", null), false)).to.equal("DRIVE");
    expect(
      causeOf(() => psr1B15PlanOperator(at("P-SHARD-1", null), true))
    ).to.equal("ATTEMPT_UNRESOLVED");
    const landed = {
      status: "COMPATIBLE_EXISTING",
      signature: null,
      slot: null,
      at: "t",
    };
    expect(psr1B15PlanOperator(at("P-SHARD-1", landed), false)).to.equal(
      "DONE"
    );
    expect(
      causeOf(() => psr1B15PlanOperator(at("P-SHARD-1", landed), true))
    ).to.equal("ALREADY_LANDED");
    const err = at("P-SHARD-1", failed("LANDED_WITH_ERROR"));
    expect(causeOf(() => psr1B15PlanOperator(err, false))).to.equal(
      "ATTEMPT_RESOLVED_FAILED"
    );
    expect(psr1B15PlanOperator(err, true)).to.equal("CREATE");
    const altErr = at("ALT-CREATE", failed("LANDED_WITH_ERROR"));
    expect(causeOf(() => psr1B15PlanOperator(altErr, false))).to.equal(
      "ATTEMPT_RESOLVED_FAILED"
    );
    for (const r of ["ALT_EXPIRED", "ALT_RECENT_SLOT_AGED"])
      expect(psr1B15PlanOperator(at("ALT-CREATE", failed(r)), false)).to.equal(
        "CREATE"
      );
  });

  it("F3 P2 only bytes whose last simulation succeeded may be transmitted", () => {
    const sim = (outcome: Psr1B15Simulation["outcome"]): Psr1B15Simulation => ({
      at: "t",
      outcome,
      errJson: outcome === "OK" ? "null" : outcome === "ERR" ? '{"x":1}' : null,
      unitsConsumed: null,
      detail: null,
    });
    expect(psr1B15SendEligibility({ simulations: [] })).to.equal(
      "SIMULATE_FIRST"
    );
    expect(psr1B15SendEligibility({ simulations: [sim("OK")] })).to.equal(
      "TRANSMIT"
    );
    expect(psr1B15SendEligibility({ simulations: [sim("THREW")] })).to.equal(
      "SIMULATE_FIRST"
    );
    expect(
      psr1B15SendEligibility({ simulations: [sim("OK"), sim("ERR")] })
    ).to.equal("SIMULATE_FIRST");
    expect(
      psr1B15SendEligibility({ simulations: [sim("ERR"), sim("OK")] })
    ).to.equal("TRANSMIT");
  });

  it("F4 T1 a created PDA's top-up is max(rent - pre, 0); excess is retained; anything else fails", () => {
    const rent = 2_589_120n;
    expect(psr1B15TopUp(0n, rent, rent)).to.include({ topUp: rent, ok: true });
    expect(psr1B15TopUp(1n, rent, rent)).to.include({
      topUp: rent - 1n,
      ok: true,
    });
    expect(psr1B15TopUp(rent + 7n, rent + 7n, rent)).to.include({
      topUp: 0n,
      excessRetained: 7n,
      ok: true,
    });
    expect(psr1B15TopUp(1n, rent + 1n, rent).ok).to.equal(false);
    expect(psr1B15TopUp(0n, rent - 1n, rent).ok).to.equal(false);
  });

  it("F7 R4 recovery expectations: exact unspent values and spent count; a foreign marker is a CONFLICT", () => {
    expect(psr1B15ParseExpectation("unspent=20000000;spent=0")).to.deep.equal({
      unspent: [20000000n],
      spent: 0,
    });
    expect(psr1B15ParseExpectation("unspent=;spent=1")).to.deep.equal({
      unspent: [],
      spent: 1,
    });
    expect(causeOf(() => psr1B15ParseExpectation("RECOVERED"))).to.equal(
      "USAGE"
    );
    const n = (
      leafIndex: number,
      g0: bigint,
      marker: any,
      rootUsable = true
    ) => ({
      leafIndex,
      g0,
      marker,
      rootUsable,
    });
    const e2 = psr1B15ParseExpectation("unspent=5000000;spent=1");
    expect(
      psr1B15CheckRecovery(
        [n(0, 20000000n, "VALID"), n(1, 5000000n, "ABSENT")],
        e2
      )
    ).to.deep.equal([]);
    // A foreign occupant at the marker address is not evidence of a spend.
    const f = psr1B15CheckRecovery(
      [n(0, 20000000n, "FOREIGN"), n(1, 5000000n, "ABSENT")],
      e2
    );
    expect(f.some((x) => x.includes("CONFLICT"))).to.equal(true);
    expect(f.some((x) => x.includes("spent notes 0"))).to.equal(true);
    // Merely finding one note is not enough: values and root usability are exact.
    expect(
      psr1B15CheckRecovery(
        [n(0, 19999999n, "ABSENT")],
        psr1B15ParseExpectation("unspent=20000000;spent=0")
      )
    ).to.have.length(1);
    expect(
      psr1B15CheckRecovery(
        [n(0, 20000000n, "ABSENT", false)],
        psr1B15ParseExpectation("unspent=20000000;spent=0")
      )
    ).to.have.length(1);
    expect(psr1B15ClassifyMarker(PROGRAM, null)).to.equal("ABSENT");
    expect(
      psr1B15ClassifyMarker(
        PROGRAM,
        snapshot(SystemProgram.programId, new Uint8Array(0))
      )
    ).to.equal("ABSENT");
    expect(
      psr1B15ClassifyMarker(PROGRAM, snapshot(PROGRAM, markerBytes))
    ).to.equal("VALID");
    expect(
      psr1B15ClassifyMarker(PROGRAM, snapshot(OTHER, markerBytes))
    ).to.equal("FOREIGN");
    expect(
      psr1B15ClassifyMarker(PROGRAM, snapshot(PROGRAM, new Uint8Array(8)))
    ).to.equal("FOREIGN");
  });

  it("F1 RP1 the post-S2 probe counts only Anchor 6072 with its log line as the same-nullifier refusal", () => {
    const log = (name: string, n: number) =>
      `Program log: AnchorError occurred. Error Code: ${name}. Error Number: ${n}. Error Message: x.`;
    const ie = (n: number) =>
      JSON.stringify({ InstructionError: [1, { Custom: n }] });
    expect(
      psr1B15ClassifyReplaySimulation(ie(6072), [
        log("Psr1NullifierAlreadyConsumed", 6072),
      ])
    ).to.equal("REFUSED_NULLIFIER_CONSUMED");
    // A refresh of the landed core is refused earlier, at P3.4: the wrong reason.
    expect(
      psr1B15ClassifyReplaySimulation(ie(6070), [
        log("Psr1TransitionAlreadyAccepted", 6070),
      ])
    ).to.equal("REFUSED_TRANSITION_REPLAY");
    expect(psr1B15ClassifyReplaySimulation(ie(6072), [])).to.equal(
      "REFUSED_OTHER"
    );
    expect(psr1B15ClassifyReplaySimulation("null", [])).to.equal("NOT_REFUSED");
    expect(
      psr1B15ClassifyReplaySimulation(JSON.stringify("BlockhashNotFound"), [])
    ).to.equal("REFUSED_OTHER");
  });

  it("F1 V0 verdict exit codes and the budget schema", () => {
    expect(
      ["READY", "VERIFIED", "NOT_READY", "MISMATCH", "INCOMPLETE"].map((v) =>
        psr1B15VerdictExitCode(v as any)
      )
    ).to.deep.equal([0, 0, 1, 1, 2]);
    const b = psr1B15ParseBudget(
      JSON.stringify({
        schema: "psr1-b15-budget/1",
        actors: [
          {
            role: "operator",
            pubkey: PSR1_B15_SELECTED.operator,
            minLamports: "7000000000",
          },
        ],
      })
    );
    expect(b.actors[0].minLamports).to.equal(7000000000n);
    expect(
      causeOf(() =>
        psr1B15ParseBudget(
          JSON.stringify({
            schema: "psr1-b15-budget/1",
            actors: [{ role: "x", pubkey: "p", minLamports: 1 }],
          })
        )
      )
    ).to.equal("BUDGET_SCHEMA");
  });

  it("F7 TR1 the RPC transcript keeps bodies verbatim, digests large ones with their account summary, and is exclusive", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "b15-transcript-"));
    try {
      const file = path.join(dir, "RPC_x.jsonl");
      const big = Buffer.alloc(300 * 1024, 7);
      const bodies = [
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: "genesis" }),
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          result: {
            context: { slot: 99 },
            value: {
              owner: "BPFLoaderUpgradeab1e11111111111111111111111",
              lamports: 5,
              executable: false,
              space: big.length,
              data: [big.toString("base64"), "base64"],
            },
          },
        }),
      ];
      let i = 0;
      const tf = psr1B15TranscriptFetch(
        file,
        async () => ({
          status: 200,
          statusText: "OK",
          headers: {},
          text: async () => bodies[i++],
        }),
        (text) => text
      );
      expect(
        await tf("http://127.0.0.1:8899/", {
          body: '{"method":"getGenesisHash"}',
        })
      ).to.equal(bodies[0]);
      await tf("http://127.0.0.1:8899/", {
        body: '{"method":"getAccountInfo"}',
      });
      const lines = fs
        .readFileSync(file, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      expect(lines.map((l) => [l.seq, l.endpoint, l.status])).to.deep.equal([
        [1, "http://127.0.0.1:8899", 200],
        [2, "http://127.0.0.1:8899", 200],
      ]);
      expect(lines[0].response.raw).to.equal(bodies[0]);
      expect(lines[0].request.raw).to.equal('{"method":"getGenesisHash"}');
      expect(lines[1].response.elided).to.equal(true);
      expect(lines[1].response.sha256).to.equal(
        crypto.createHash("sha256").update(bodies[1]).digest("hex")
      );
      expect(lines[1].response.contextSlot).to.equal(99);
      expect(lines[1].response.account.dataSha256).to.equal(
        crypto.createHash("sha256").update(big).digest("hex")
      );
      expect(() =>
        psr1B15TranscriptFetch(file, async () => ({} as any))
      ).to.throw();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  // ── (3) Restart ─────────────────────────────────────────────────────────────
  it("R1 a LANDED attempt is VERIFY_ONLY (no send); an unresolved one is driven; no new intent while unresolved or landed", () => {
    const at = (resolution: any) => ({ id: "D1#1", resolution });
    expect(psr1B15PlanTransition(null, false)).to.equal("CREATE");
    expect(psr1B15PlanTransition(at(null), false)).to.equal("DRIVE");
    expect(causeOf(() => psr1B15PlanTransition(at(null), true))).to.equal(
      "ATTEMPT_UNRESOLVED"
    );
    const landed = { status: "LANDED", signature: "s", slot: "1", at: "t" };
    expect(psr1B15PlanTransition(at(landed), false)).to.equal("VERIFY_ONLY");
    expect(causeOf(() => psr1B15PlanTransition(at(landed), true))).to.equal(
      "ALREADY_LANDED"
    );
    const failed = {
      status: "RESOLVED_FAILED",
      signature: null,
      slot: null,
      at: "t",
    };
    expect(causeOf(() => psr1B15PlanTransition(at(failed), false))).to.equal(
      "ATTEMPT_RESOLVED_FAILED"
    );
    expect(psr1B15PlanTransition(at(failed), true)).to.equal("CREATE");
    expect(
      causeOf(() =>
        psr1B15PlanTransition(at({ status: "COMPATIBLE_EXISTING" }), false)
      )
    ).to.equal("STATE_INTEGRITY");
  });

  it("R2 pre-send observations and envelopes survive a restart unchanged; the lock and the binding are enforced", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "b15-state-"));
    const binding = {
      role: "sender",
      recordSha256: "a".repeat(64),
      programId: PROGRAM.toBase58(),
      genesisHash: PSR1_B15_SELECTED.genesisHash,
    };
    try {
      const s1 = Psr1B15StateStore.open(dir, binding);
      expect(causeOf(() => Psr1B15StateStore.open(dir, binding))).to.equal(
        "STATE_LOCKED"
      );
      const pre = {
        contextSlot: "10",
        liability: "0",
        nextAppendIndex: "0",
        "lamports:X": "5",
      };
      const a = s1.newAttempt("D1", "TRANSITION", PROGRAM, {
        coreB64: "AA==",
        coreDigest: "d",
        wHi: "99",
        pre,
      });
      a.envelopes.push({
        index: 0,
        wireB64: "AQ==",
        signature: "sig",
        blockhash: "bh",
        lastValidBlockHeight: "150",
        cls: "ORIGINAL",
        createdAt: "t",
        context: null,
        simulations: [
          {
            at: "t",
            outcome: "OK",
            errJson: "null",
            unitsConsumed: "1",
            detail: null,
          },
        ],
        transmissions: [],
      });
      s1.save();
      s1.release();
      const s2 = Psr1B15StateStore.open(dir, binding);
      const b = s2.latest("D1");
      expect(b?.pre).to.deep.equal(pre);
      expect(b?.envelopes.map((e) => e.signature)).to.deep.equal(["sig"]);
      s2.release();
      expect(
        causeOf(() =>
          Psr1B15StateStore.open(dir, {
            ...binding,
            recordSha256: "b".repeat(64),
          })
        )
      ).to.equal("STATE_BINDING");
      expect(
        causeOf(() =>
          Psr1B15StateStore.open(dir, {
            ...binding,
            genesisHash: PSR1_B15_PUBLIC_GENESIS.testnet,
          })
        )
      ).to.equal("STATE_BINDING");
      expect(fs.existsSync(path.join(dir, "LOCK"))).to.equal(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("R3 the recipient scalar sampler stays in [1, l-1] and rejects out-of-range draws", () => {
    const l = PSR1_V1_BABYJUBJUB_SUBGROUP_ORDER;
    let n = 0;
    const draws = [
      Buffer.alloc(32),
      Buffer.from("07" + "ff".repeat(31), "hex"),
      Buffer.from("00".repeat(31) + "05", "hex"),
    ];
    const v = psr1B15SampleScalar(() => Buffer.from(draws[n++]));
    expect(v).to.equal(5n);
    expect(n).to.equal(3);
    for (let i = 0; i < 50; i++) {
      const x = psr1B15SampleScalar();
      expect(x >= 1n && x <= l - 1n).to.equal(true);
    }
  });
});

// ── (4) Restart through the D1/S2 orchestration, over an in-memory RPC double ────────

const REPO_ROOT = path.resolve(__dirname, "..");
const BN254_FQ =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
/** As tests/psr1_retry_hybrid.ts: a well-formed proof object that proves nothing. */
const shapeOnlyProofJson = (): Record<string, unknown> => ({
  protocol: "groth16",
  curve: "bn128",
  pi_a: ["1", (BN254_FQ - 2n).toString(), "1"],
  pi_b: [
    [
      "10857046999023057135944570762232829481370756359578518086990519993285655852781",
      "11559732032986387107991004021392285783925812861821192530917403151452391805634",
    ],
    [
      "8495653923123431417604973247489272438418190587263600148770280649306958101930",
      "4082367875863433681332203403145435568316851327593401208105741076214120093531",
    ],
    ["1", "0"],
  ],
  pi_c: ["1", "2", "1"],
});

const LOADER = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");
const ALT_PROGRAM = new PublicKey(
  "AddressLookupTab1e1111111111111111111111111"
);
const U64_MAX = (1n << 64n) - 1n;
const OFF_GENESIS = "4yfcLBrQpoQ8CeQWzHEbXspKGKiMg3Gmp9pmd2B37PeD";
const S_LAND = 1100;
const S_FIN = 1200;
const FEE = 10000;
const rentOf = (n: number): number => (n + 128) * 6960;
const u64 = (v: bigint): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(v);
  return b;
};
const u32 = (v: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v);
  return b;
};
const sha = (b: Uint8Array | string): string =>
  crypto.createHash("sha256").update(b).digest("hex");

interface Acct {
  owner: PublicKey;
  lamports: number;
  data: Buffer;
  executable: boolean;
}

const OK_SIM = (units: string): Psr1B15Simulation => ({
  at: "2026-11-17T00:00:00.500Z",
  outcome: "OK",
  errJson: "null",
  unitsConsumed: units,
  detail: null,
});

/** Reads come from maps; every send-side method only counts and throws. */
class RpcDouble {
  readonly accounts = new Map<string, Acct>();
  readonly statuses = new Map<string, unknown>();
  readonly txs = new Map<string, unknown>();
  /** getSignaturesForAddress pages by address (newest first). */
  readonly history = new Map<
    string,
    { signature: string; slot: number; err: unknown }[]
  >();
  readonly calls: Record<string, number> = {};
  /** A test may replace the returned account context (or its shape) per address. */
  contextOf: (k: string, floor: number) => unknown = () => this.slot;
  slot = S_FIN;
  private hit(m: string): void {
    this.calls[m] = (this.calls[m] ?? 0) + 1;
  }
  async getGenesisHash() {
    this.hit("getGenesisHash");
    return OFF_GENESIS;
  }
  async getSlot() {
    this.hit("getSlot");
    return this.slot;
  }
  async getBlockHeight() {
    this.hit("getBlockHeight");
    return 4000;
  }
  async getAccountInfoAndContext(
    k: PublicKey,
    cfg?: { minContextSlot?: number }
  ) {
    this.hit("getAccountInfo");
    if ((cfg?.minContextSlot ?? 0) > this.slot)
      throw new Error("minimum context slot has not been reached");
    const a = this.accounts.get(k.toBase58());
    const c = this.contextOf(k.toBase58(), cfg?.minContextSlot ?? 0);
    return {
      ...(c === "NO_CONTEXT" ? {} : { context: { slot: c } }),
      value: a === undefined ? null : { ...a, rentEpoch: 0 },
    };
  }
  async getSignaturesForAddress(k: PublicKey) {
    this.hit("getSignaturesForAddress");
    return (this.history.get(k.toBase58()) ?? []).map((e) => ({
      ...e,
      memo: null,
      blockTime: null,
      confirmationStatus: "finalized",
    }));
  }
  async getSignatureStatuses(sigs: string[]) {
    this.hit("getSignatureStatuses");
    return {
      context: { slot: S_FIN },
      value: sigs.map((s) => this.statuses.get(s) ?? null),
    };
  }
  async getTransaction(sig: string) {
    this.hit("getTransaction");
    return this.txs.get(sig) ?? null;
  }
  async getMinimumBalanceForRentExemption(n: number) {
    this.hit("getMinimumBalanceForRentExemption");
    return rentOf(n);
  }
  async sendRawTransaction(): Promise<never> {
    this.hit("SEND");
    throw new Error("send attempted");
  }
  async sendTransaction(): Promise<never> {
    this.hit("SEND");
    throw new Error("send attempted");
  }
  async simulateTransaction(): Promise<never> {
    this.hit("SIMULATE");
    throw new Error("simulation attempted");
  }
  async getLatestBlockhash(): Promise<never> {
    this.hit("BLOCKHASH");
    throw new Error("blockhash acquisition attempted");
  }
  async requestAirdrop(): Promise<never> {
    this.hit("AIRDROP");
    throw new Error("airdrop attempted");
  }
  sendSide(): number {
    return ["SEND", "SIMULATE", "BLOCKHASH", "AIRDROP"].reduce(
      (n, m) => n + (this.calls[m] ?? 0),
      0
    );
  }
}

function privateDir(tag: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `b15-${tag}-`)); // mode 0700
}
function writeSecretFile(dir: string, name: string, text: string): void {
  const fd = fs.openSync(path.join(dir, name), "wx", 0o600);
  fs.writeSync(fd, text);
  fs.closeSync(fd);
}
const writeKey = (dir: string, name: string, k: Keypair) =>
  writeSecretFile(dir, `${name}.json`, JSON.stringify(Array.from(k.secretKey)));

function registrationBytes(liability: bigint): Buffer {
  return Buffer.concat([
    Buffer.from("a53eafe47ba6da3a", "hex"),
    u64(1n),
    be32(5n),
    Buffer.from([1]),
    u64(liability),
    Buffer.from([255]),
  ]);
}
function frontierBytes(next: number, ring: bigint[]): Buffer {
  const ringBuf = Buffer.alloc(32 * 32);
  ring.forEach((r, i) => be32(r).copy(ringBuf, 32 * i));
  return Buffer.concat([
    Buffer.from("01f746bf3f88d0af", "hex"),
    u64(1n),
    Buffer.from([255]),
    u32(next),
    Buffer.alloc(32 * 19),
    ringBuf,
    Buffer.from([ring.length % 32]),
  ]);
}
function eventLine(
  first: number,
  root: bigint,
  admit: bigint,
  settle: bigint
): string {
  const e = Buffer.concat([
    Buffer.from("4dbec1203b28bd51", "hex"),
    u64(1n),
    u32(first),
    Buffer.from([1, 1]),
    be32(root),
    u64(admit),
    u64(settle),
  ]);
  return `Program data: ${e.toString("base64")}`;
}

/** The deployed program, its config and the canonical ALT, as one isolated deployment. */
function world(opts: { operator?: PublicKey } = {}) {
  const dbl = new RpcDouble();
  const release = crypto.randomBytes(1000);
  const operator = opts.operator ?? new PublicKey(PSR1_B15_SELECTED.operator);
  const dep = psr1V1Deployment(PROGRAM);
  const recordText = JSON.stringify({
    schema: "psr1-b15-devnet-deployment-record/1",
    cluster: "devnet",
    rpcUrl: "http://rpc-double.invalid",
    expectedGenesisHash: OFF_GENESIS,
    programId: PROGRAM.toBase58(),
    releaseArtifactPath: "rpc-double-release.so",
    releaseArtifactSha256: sha(release),
    chainId: "1",
    shardIds: ["1"],
    operator: operator.toBase58(),
  });
  const put = (
    k: PublicKey,
    owner: PublicKey,
    data: Buffer,
    lamports?: number,
    executable = false
  ) =>
    dbl.accounts.set(k.toBase58(), {
      owner,
      data,
      lamports: lamports ?? rentOf(data.length),
      executable,
    });
  const programData = Keypair.generate().publicKey;
  put(
    PROGRAM,
    LOADER,
    Buffer.concat([u32(2), programData.toBuffer()]),
    rentOf(36),
    true
  );
  put(
    programData,
    LOADER,
    Buffer.concat([
      u32(3),
      u64(500n),
      Buffer.from([1]),
      operator.toBuffer(),
      release,
    ])
  );
  const cfg = Buffer.alloc(699);
  Buffer.from("b067f8248aa7b0dc", "hex").copy(cfg, 0);
  operator.toBuffer().copy(cfg, 8);
  cfg.writeBigUInt64LE(1n, 104);
  put(dep.configAddress, PROGRAM, cfg);
  const frontier = psr1V1ShardFrontierAddress(PROGRAM, 1n).address;
  const members = [
    dep.configAddress,
    SystemProgram.programId,
    dep.registrationAddress,
    frontier,
  ];
  const altKey = Keypair.generate().publicKey;
  const altHead = Buffer.alloc(56);
  altHead.writeUInt32LE(1, 0);
  altHead.writeBigUInt64LE(U64_MAX, 4);
  altHead.writeBigUInt64LE(900n, 12);
  altHead[21] = 1;
  operator.toBuffer().copy(altHead, 22);
  put(
    altKey,
    ALT_PROGRAM,
    Buffer.concat([altHead, ...members.map((m) => m.toBuffer())])
  );
  const alt = new AddressLookupTableAccount({
    key: altKey,
    state: {
      deactivationSlot: U64_MAX,
      lastExtendedSlot: 900,
      lastExtendedSlotStartIndex: 0,
      authority: operator,
      addresses: members,
    },
  });
  return {
    dbl,
    release,
    recordText,
    dep,
    frontier,
    alt,
    altKey,
    put,
    programData,
    operator,
    members,
  };
}

/** The finalized getTransaction response for a retained wire; deltas by key. */
function landedResponse(
  tx: VersionedTransaction,
  alt: AddressLookupTableAccount | null,
  deltas: Map<string, number>,
  logs: string[],
  pres: Map<string, number> = new Map()
) {
  const m = tx.message;
  const l = m.addressTableLookups[0];
  const w =
    l && alt ? l.writableIndexes.map((i) => alt.state.addresses[i]) : [];
  const r =
    l && alt ? l.readonlyIndexes.map((i) => alt.state.addresses[i]) : [];
  const keys = [...m.staticAccountKeys, ...w, ...r];
  const pre = keys.map((k) => pres.get(k.toBase58()) ?? 5_000_000_000);
  return {
    slot: S_LAND,
    version: 0,
    blockTime: null,
    transaction: {
      message: m,
      signatures: tx.signatures.map((s) => bs58.encode(s)),
    },
    meta: {
      err: null,
      fee: FEE,
      preBalances: pre,
      postBalances: keys.map(
        (k, i) => pre[i] + (deltas.get(k.toBase58()) ?? 0)
      ),
      innerInstructions: [],
      logMessages: logs,
      loadedAddresses: { writable: w, readonly: r },
      computeUnitsConsumed: 230000,
    },
  };
}

const FINALIZED_OK = {
  slot: S_LAND,
  confirmations: null,
  err: null,
  confirmationStatus: "finalized",
};

describe("B15 DEP-PUB — restart through the D1/S2 orchestration (offline RPC double)", function () {
  this.timeout(300000);
  let LIVE: Psr1SubmissionCore["artifact"];
  const A = 20_000_000n;
  const S = 15_000_000n;
  const C = 5_000_000n;
  const ROOT1 = 777001n;
  const ROOT2 = 777002n;
  const cleanup: string[] = [];

  before(async () => {
    await initPsr1HFold();
    await initPsr1Delivery();
    LIVE = psr1ArtifactIdentityFromManifest(
      loadPsr1ArtifactManifest(path.join(REPO_ROOT, PSR1_LITE_V1_MANIFEST_PATH))
    );
  });
  after(() => {
    for (const d of cleanup) fs.rmSync(d, { recursive: true, force: true });
  });

  /** A D1-shaped core sealed with a shape-only proof (offline fixture only). */
  const sealedCore = (
    depositor: PublicKey,
    own: bigint,
    lamports: bigint
  ): Psr1SubmissionCore => {
    const asm = psr1V1AssembleTransitionIntent({
      deployment: psr1V1Deployment(PROGRAM),
      chainId: 1n,
      destinationShardId: 1n,
      ownerSecret: 0n,
      inputs: [],
      outputs: [
        {
          recipientOwn: own,
          g0: lamports,
          tau1: 0n,
          delta1: 0n,
          tau2: 0n,
          delta2: 0n,
        },
      ],
      effect: {
        admit: { lamports, depositor: depositor.toBytes() },
        settle: null,
      },
      wLo: 1000n,
      wHi: 1300n,
    });
    const at = constructNewAttempt(asm.intent);
    return sealPsr1SubmissionCore({
      leaves: at.leaves,
      ciphertexts: at.ciphertexts,
      circuitSourceHashSha256: at.circuitSourceHashSha256,
      artifact: LIVE,
      proofJson: shapeOnlyProofJson(),
      expectedBind: at.bind,
    } as never);
  };

  const deps = (
    counter: { prove: number },
    release: Uint8Array
  ): Psr1B15Deps => ({
    readRelease: () => release,
    prove: () => {
      counter.prove += 1;
      throw new Error("prove attempted");
    },
    sourceIdentity: () => ({
      head: "f".repeat(40),
      tree: "e".repeat(40),
      status: [],
      clean: true,
      error: null,
    }),
  });

  const ctxOf = (
    w: ReturnType<typeof world>,
    counter: { prove: number },
    evidence: string | null
  ) =>
    psr1B15OfflineContext({
      recordText: w.recordText,
      connection: w.dbl as unknown as Connection,
      genesisHash: OFF_GENESIS,
      evidenceDir: evidence,
      deps: deps(counter, w.release),
    });

  const stateBinding = (w: ReturnType<typeof world>, role: string) => ({
    role,
    recordSha256: sha(w.recordText),
    programId: PROGRAM.toBase58(),
    genesisHash: OFF_GENESIS,
  });

  /** The pre-crash D1 state: attempt, persisted pre-observations and one retained envelope. */
  function d1Scenario(opts: {
    landed: boolean;
    record: "OURS" | "FOREIGN" | "NONE";
    envelope: boolean;
    /** The record's balance before the landing (a System-owned prefund when > 0). */
    recordPre?: number;
    /** The payer's balance change in the landed transaction (default: fee + top-up). */
    payerDelta?: number;
  }) {
    const w = world();
    const keys = privateDir("sender-keys");
    const state = privateDir("sender-state");
    const evidence = privateDir("sender-evidence");
    cleanup.push(keys, state, evidence);
    const depositor = Keypair.generate();
    const payer = Keypair.generate();
    writeKey(keys, "sender", depositor);
    writeKey(keys, "payer", payer);
    const own = psr1V1DeliveryOwnFromSecret(psr1B15SampleScalar());
    const core = sealedCore(depositor.publicKey, own, A);
    const tid = psr1V1TransitionId(w.dep.b03, core.ephemeralPublic);
    const record = psr1V1PublicationRecordAddress(PROGRAM, tid).address;
    const accounts = {
      payer: payer.publicKey,
      destinationShardId: 1n,
      sourceShardIds: [],
      depositor: depositor.publicKey,
      recipient: null,
    };
    const msg = new TransactionMessage({
      payerKey: payer.publicKey,
      recentBlockhash: bs58.encode(crypto.randomBytes(32)),
      instructions: [
        psr1V1ComputeUnitLimitInstruction(),
        buildPsr1V1TransitionInstruction(
          w.dep,
          psr1V1TransitionArgsFromCore(core, [], A, 0n),
          accounts
        ),
      ],
    }).compileToV0Message([w.alt]);
    const tx = new VersionedTransaction(msg);
    tx.sign([payer, depositor]);
    const sig = bs58.encode(tx.signatures[0]);
    // The ledger AFTER the landing: liability A, next 1. The persisted pre says 0 and 0.
    w.put(
      w.dep.registrationAddress,
      PROGRAM,
      registrationBytes(opts.landed ? A : 0n),
      rentOf(58) + Number(opts.landed ? A : 0n)
    );
    w.put(
      w.frontier,
      PROGRAM,
      frontierBytes(opts.landed ? 1 : 0, opts.landed ? [ROOT1] : [])
    );
    if (opts.record === "OURS")
      w.put(
        record,
        PROGRAM,
        Buffer.from(
          recordBytes(core.ephemeralPublic, [core.ciphertexts[0] as bigint[]])
        )
      );
    if (opts.record === "FOREIGN")
      w.put(
        record,
        PROGRAM,
        Buffer.from(
          recordBytes(core.ephemeralPublic + 1n, [
            core.ciphertexts[0] as bigint[],
          ])
        )
      );
    if (opts.landed) {
      // The program tops the record up to rent from whatever it held (F4).
      const recPre = opts.recordPre ?? 0;
      const topUp = Math.max(rentOf(244) - recPre, 0);
      w.dbl.statuses.set(sig, FINALIZED_OK);
      w.dbl.txs.set(
        sig,
        landedResponse(
          tx,
          w.alt,
          new Map([
            [depositor.publicKey.toBase58(), -Number(A)],
            [payer.publicKey.toBase58(), opts.payerDelta ?? -(FEE + topUp)],
            [w.dep.registrationAddress.toBase58(), Number(A)],
            [record.toBase58(), topUp],
          ]),
          [eventLine(0, ROOT1, A, 0n)],
          new Map([[record.toBase58(), recPre]])
        )
      );
      // Finalized history of the accounts it wrote.
      for (const k of [w.dep.registrationAddress, w.frontier])
        w.dbl.history.set(k.toBase58(), [
          { signature: sig, slot: S_LAND, err: null },
        ]);
      if (opts.record === "OURS" && recPre > rentOf(244))
        w.dbl.accounts.get(record.toBase58())!.lamports = recPre;
    }
    const store = Psr1B15StateStore.open(state, stateBinding(w, "sender"));
    const a = store.newAttempt("D1", "TRANSITION", record, {
      coreB64: serializePsr1SubmissionCore(core).toString("base64"),
      coreDigest: core.coreDigestSha256,
      wHi: core.wHi.toString(),
      meta: {
        lamports: A.toString(),
        recipientOwn: own.toString(),
        shard: "1",
        tid: tid.toString(),
        proofSeconds: "0",
      },
      pre: { contextSlot: "1000", liability: "0", nextAppendIndex: "0" },
    });
    if (opts.envelope)
      a.envelopes.push({
        index: 0,
        wireB64: Buffer.from(tx.serialize()).toString("base64"),
        signature: sig,
        blockhash: msg.recentBlockhash,
        lastValidBlockHeight: "5000",
        cls: "ORIGINAL",
        createdAt: "2026-11-17T00:00:00.000Z",
        context: null,
        simulations: [OK_SIM("230000")],
        transmissions: [{ at: "2026-11-17T00:00:01.000Z", result: "ACCEPTED" }],
      });
    store.save();
    store.release(); // the crash: resolution never recorded
    const run = {
      keys,
      state,
      alt: w.altKey.toBase58(),
      recipientOwn: own,
      lamports: A,
      window: 300n,
      r1cs: "/nonexistent/offline-fixture.r1cs",
      newAttempt: false,
    };
    return {
      w,
      state,
      evidence,
      core,
      sig,
      run,
      tx,
      record,
      payer,
      depositor,
    };
  }

  const reopen = (w: ReturnType<typeof world>, state: string, role: string) => {
    const s = Psr1B15StateStore.open(state, stateBinding(w, role));
    const out = JSON.parse(JSON.stringify(s.state));
    s.release();
    return out;
  };

  async function refusal(p: Promise<unknown>): Promise<string> {
    try {
      await p;
    } catch (e: unknown) {
      if (e instanceof Psr1B15Refusal) return e.cause;
      throw e;
    }
    return "NO_REFUSAL";
  }

  it("O1 D1 landed before the crash: verified from the persisted pre, nothing sent or proved, then VERIFY_ONLY", async () => {
    const { w, state, evidence, core, sig, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    const counter = { prove: 0 };
    const out: any = await psr1B15SenderDeposit(
      ctxOf(w, counter, evidence),
      run
    );
    expect([out.plan, out.verdict, out.failures]).to.deep.equal([
      "DRIVE",
      "EXECUTED",
      [],
    ]);
    expect(out.transaction.signature).to.equal(sig);
    // The persisted pre, not a fresh read of the post-landing ledger (which says A and 1);
    // the first exact post-readback is complete and retained (F5).
    expect([
      out.registration.liabilityPre,
      out.firstPostImage.status,
      String(out.firstPostImage.liability),
    ]).to.deep.equal(["0", "COMPLETE", A.toString()]);
    expect([
      out.frontier.nextPre,
      out.frontier.eventFirstLeaf,
      out.firstPostImage.nextAppendIndex,
    ]).to.deep.equal(["0", 0, 1]);
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    const s1 = reopen(w, state, "sender");
    expect(s1.attempts.length).to.equal(1);
    expect(s1.attempts[0].coreDigest).to.equal(core.coreDigestSha256);
    expect(s1.attempts[0].envelopes.length).to.equal(1);
    expect([
      s1.attempts[0].resolution.status,
      s1.attempts[0].resolution.signature,
    ]).to.deep.equal(["LANDED", sig]);
    expect(
      fs.readdirSync(evidence).filter((f) => f.startsWith("D1_")).length
    ).to.equal(1);
    // A second invocation: VERIFY_ONLY, still nothing sent or proved.
    const out2: any = await psr1B15SenderDeposit(ctxOf(w, counter, null), run);
    expect([
      out2.plan,
      out2.verdict,
      out2.decisions,
      out2.firstPostImage.status,
    ]).to.deep.equal(["VERIFY_ONLY", "EXECUTED", ["VERIFY_ONLY"], "RETAINED"]);
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    const s2 = reopen(w, state, "sender");
    expect([s2.attempts.length, s2.attempts[0].coreDigest]).to.deep.equal([
      1,
      core.coreDigestSha256,
    ]);
  });

  it("O2 D1 with a foreign publication record at the TID refuses STOP_EFFECT_CONFLICT with nothing sent", async () => {
    const { w, state, run } = d1Scenario({
      landed: false,
      record: "FOREIGN",
      envelope: true,
    });
    const counter = { prove: 0 };
    expect(
      await refusal(psr1B15SenderDeposit(ctxOf(w, counter, null), run))
    ).to.equal("STOP_EFFECT_CONFLICT");
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    expect(reopen(w, state, "sender").attempts[0].resolution).to.equal(null);
  });

  it("O3 an offline context refuses to build a first envelope before any blockhash, signature, simulation or proof", async () => {
    const { w, run } = d1Scenario({
      landed: false,
      record: "NONE",
      envelope: false,
    });
    const counter = { prove: 0 };
    expect(
      await refusal(psr1B15SenderDeposit(ctxOf(w, counter, null), run))
    ).to.equal("OFFLINE_NO_SEND");
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
  });

  /**
   * The pre-crash S2 state. The retained core is a sealed D1-shaped placeholder: only its E,
   * payloads, window and digest are used by the restart path, and the retained wire is a
   * fixture instruction over the spend's accounts. The relation shape is not under test here.
   */
  function s2Scenario(opts: {
    landed: boolean;
    record: "OURS" | "NONE";
    marker: boolean;
    /** The marker's balance before the landing (a System-owned prefund when > 0). */
    markerPre?: number;
  }) {
    const w = world();
    const keys = privateDir("recipient-keys");
    const state = privateDir("recipient-state");
    cleanup.push(keys, state);
    const payer = Keypair.generate();
    const settle = Keypair.generate();
    const sk = psr1B15SampleScalar();
    writeKey(keys, "payer", payer);
    writeKey(keys, "settle", settle);
    writeSecretFile(
      keys,
      "psr_secret.json",
      JSON.stringify({ sk: sk.toString() })
    );
    const core = sealedCore(
      Keypair.generate().publicKey,
      psr1V1DeliveryOwnFromSecret(sk),
      C
    );
    const tid = psr1V1TransitionId(w.dep.b03, core.ephemeralPublic);
    const record = psr1V1PublicationRecordAddress(PROGRAM, tid).address;
    const marker = psr1V1NullifierMarkerAddress(PROGRAM, 987654321n).address;
    const ix = new TransactionInstruction({
      programId: PROGRAM,
      keys: [
        payer.publicKey,
        w.dep.registrationAddress,
        settle.publicKey,
        marker,
        record,
      ].map((pubkey, i) => ({ pubkey, isSigner: i === 0, isWritable: true })),
      data: Buffer.from("b15-s2-fixture"),
    });
    const msg = new TransactionMessage({
      payerKey: payer.publicKey,
      recentBlockhash: bs58.encode(crypto.randomBytes(32)),
      instructions: [psr1V1ComputeUnitLimitInstruction(), ix],
    }).compileToV0Message([]);
    const tx = new VersionedTransaction(msg);
    tx.sign([payer]);
    const sig = bs58.encode(tx.signatures[0]);
    w.put(
      w.dep.registrationAddress,
      PROGRAM,
      registrationBytes(opts.landed ? A - S : A),
      rentOf(58) + Number(opts.landed ? A - S : A)
    );
    w.put(w.frontier, PROGRAM, frontierBytes(2, [ROOT1, ROOT2]));
    if (opts.marker)
      w.put(marker, PROGRAM, Buffer.from("a2e9de8c06f40163", "hex"));
    if (opts.record === "OURS")
      w.put(
        record,
        PROGRAM,
        Buffer.from(
          recordBytes(core.ephemeralPublic, [core.ciphertexts[0] as bigint[]])
        )
      );
    if (opts.landed) {
      const mPre = opts.markerPre ?? 0;
      const mTop = Math.max(rentOf(8) - mPre, 0);
      w.dbl.statuses.set(sig, FINALIZED_OK);
      w.dbl.txs.set(
        sig,
        landedResponse(
          tx,
          null,
          new Map([
            [settle.publicKey.toBase58(), Number(S)],
            [w.dep.registrationAddress.toBase58(), -Number(S)],
            [payer.publicKey.toBase58(), -(FEE + rentOf(244) + mTop)],
            [record.toBase58(), rentOf(244)],
            [marker.toBase58(), mTop],
          ]),
          [eventLine(1, ROOT2, 0n, S)],
          new Map([
            [record.toBase58(), 0],
            [marker.toBase58(), mPre],
            [settle.publicKey.toBase58(), 0],
          ])
        )
      );
      for (const k of [w.dep.registrationAddress, w.frontier])
        w.dbl.history.set(k.toBase58(), [
          { signature: sig, slot: S_LAND, err: null },
        ]);
    }
    const store = Psr1B15StateStore.open(state, stateBinding(w, "recipient"));
    const a = store.newAttempt("S2", "TRANSITION", marker, {
      coreB64: serializePsr1SubmissionCore(core).toString("base64"),
      coreDigest: core.coreDigestSha256,
      wHi: core.wHi.toString(),
      meta: {
        settle: S.toString(),
        change: C.toString(),
        rootIndex: "0",
        shard: "1",
        sources: "1",
        tid: tid.toString(),
        record: record.toBase58(),
        recovery: "r1",
        proofSeconds: "0",
      },
      pre: {
        contextSlot: "1000",
        liability: A.toString(),
        nextAppendIndex: "1",
      },
    });
    a.envelopes.push({
      index: 0,
      wireB64: Buffer.from(tx.serialize()).toString("base64"),
      signature: sig,
      blockhash: msg.recentBlockhash,
      lastValidBlockHeight: "5000",
      cls: "ORIGINAL",
      createdAt: "2026-11-17T00:00:00.000Z",
      context: null,
      simulations: [OK_SIM("240000")],
      transmissions: [{ at: "2026-11-17T00:00:01.000Z", result: "ACCEPTED" }],
    });
    store.save();
    store.release();
    const run = {
      keys,
      state,
      alt: w.altKey.toBase58(),
      recovery: "r1",
      settle: S,
      change: C,
      window: 300n,
      r1cs: "/nonexistent/offline-fixture.r1cs",
      newAttempt: false,
    };
    return { w, state, core, sig, run, marker, record };
  }

  it("O4 S2 landed before the crash: verified from the persisted pre, nothing sent or proved, then VERIFY_ONLY", async () => {
    const { w, state, core, sig, run } = s2Scenario({
      landed: true,
      record: "OURS",
      marker: true,
    });
    const counter = { prove: 0 };
    const out: any = await psr1B15RecipientSpend(ctxOf(w, counter, null), run);
    expect([out.plan, out.verdict, out.failures]).to.deep.equal([
      "DRIVE",
      "EXECUTED",
      [],
    ]);
    expect(out.transaction.signature).to.equal(sig);
    expect([
      out.registration.liabilityPre,
      out.firstPostImage.status,
      String(out.firstPostImage.liability),
    ]).to.deep.equal([A.toString(), "COMPLETE", (A - S).toString()]);
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    const s1 = reopen(w, state, "recipient");
    expect([
      s1.attempts.length,
      s1.attempts[0].coreDigest,
      s1.attempts[0].resolution.status,
    ]).to.deep.equal([1, core.coreDigestSha256, "LANDED"]);
    const out2: any = await psr1B15RecipientSpend(ctxOf(w, counter, null), run);
    expect([out2.plan, out2.verdict]).to.deep.equal([
      "VERIFY_ONLY",
      "EXECUTED",
    ]);
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    expect(reopen(w, state, "recipient").attempts.length).to.equal(1);
  });

  it("O5 S2 whose nullifier was consumed without our matching record refuses STOP_EFFECT_CONFLICT with nothing sent", async () => {
    const { w, state, run } = s2Scenario({
      landed: false,
      record: "NONE",
      marker: true,
    });
    const counter = { prove: 0 };
    expect(
      await refusal(psr1B15RecipientSpend(ctxOf(w, counter, null), run))
    ).to.equal("STOP_EFFECT_CONFLICT");
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    expect(reopen(w, state, "recipient").attempts[0].resolution).to.equal(null);
  });
  async function refusalOf(
    p: Promise<unknown>
  ): Promise<{ cause: string; message: string }> {
    try {
      await p;
    } catch (e: unknown) {
      if (e instanceof Psr1B15Refusal)
        return { cause: e.cause, message: e.message };
      return { cause: "ERROR", message: String((e as Error)?.message ?? e) };
    }
    return { cause: "NO_REFUSAL", message: "" };
  }

  // ── F2: returned contexts are checked against their floors ───────────────────

  it("F2 O6 (review repro) every account context below the floor: refused before verification, nothing sent, unresolved", async () => {
    const { w, state, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    w.dbl.contextOf = () => S_LAND - 1;
    const counter = { prove: 0 };
    const r = await refusalOf(
      psr1B15SenderDeposit(ctxOf(w, counter, null), run)
    );
    expect(r.cause).to.equal("DEPLOYMENT_NOT_VERIFIED");
    expect(r.message).to.include("CONTEXT_BELOW_FLOOR");
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    expect(reopen(w, state, "sender").attempts[0].resolution).to.equal(null);
  });

  it("F2 O6b a landed D1 whose effect read is below the floor is not accepted as EXECUTED", async () => {
    const { w, state, run, record } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    w.dbl.contextOf = (k) => (k === record.toBase58() ? S_LAND - 1 : S_FIN);
    const counter = { prove: 0 };
    const r = await refusalOf(
      psr1B15SenderDeposit(ctxOf(w, counter, null), run)
    );
    expect(r.cause).to.equal("CONTEXT_BELOW_FLOOR");
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    expect(reopen(w, state, "sender").attempts[0].resolution).to.equal(null);
  });

  it("F2 O7 an explicit null below the floor is not absence; a missing or unsafe context is refused", async () => {
    const { w, run, record } = d1Scenario({
      landed: false,
      record: "NONE",
      envelope: true,
    });
    w.dbl.contextOf = (k) => (k === record.toBase58() ? S_FIN - 1 : S_FIN);
    const counter = { prove: 0 };
    // Before the repair this null was ABSENT and the run went on toward retransmission.
    expect(
      (await refusalOf(psr1B15SenderDeposit(ctxOf(w, counter, null), run)))
        .cause
    ).to.equal("CONTEXT_BELOW_FLOOR");
    for (const bad of ["NO_CONTEXT", 2 ** 53, -1, "1200"]) {
      w.dbl.contextOf = (k) => (k === PROGRAM.toBase58() ? bad : S_FIN);
      const r = await refusalOf(
        psr1B15SenderDeposit(ctxOf(w, counter, null), run)
      );
      expect(
        [r.cause, r.message.includes("RPC_SCHEMA")],
        String(bad)
      ).to.deep.equal(["DEPLOYMENT_NOT_VERIFIED", true]);
    }
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
  });

  // ── F3: unsent expiry, persistence before simulation, ALT generations, terminal errors ──

  it("F3 O8 (review repro) an unsent D1 past wHi resolves RESOLVED_FAILED; a new intent only with --new-attempt", async () => {
    const { w, state, run } = d1Scenario({
      landed: false,
      record: "NONE",
      envelope: false,
    });
    w.dbl.slot = 2001; // finalized (and every context) past wHi = 1300
    const counter = { prove: 0 };
    expect(
      (await refusalOf(psr1B15SenderDeposit(ctxOf(w, counter, null), run)))
        .cause
    ).to.equal("ATTEMPT_RESOLVED_FAILED");
    const st = reopen(w, state, "sender");
    expect([
      st.attempts.length,
      st.attempts[0].envelopes.length,
      st.attempts[0].resolution.status,
      st.attempts[0].resolution.reason,
    ]).to.deep.equal([1, 0, "RESOLVED_FAILED", "WINDOW_CLOSED"]);
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    // Without the flag: refused. With it: a new intent is begun (here, the offline prover).
    expect(
      (await refusalOf(psr1B15SenderDeposit(ctxOf(w, counter, null), run)))
        .cause
    ).to.equal("ATTEMPT_RESOLVED_FAILED");
    expect(counter.prove).to.equal(0);
    const r = await refusalOf(
      psr1B15SenderDeposit(ctxOf(w, counter, null), {
        ...run,
        newAttempt: true,
      })
    );
    expect([r.cause, r.message, counter.prove]).to.deep.equal([
      "ERROR",
      "prove attempted",
      1,
    ]);
    expect(w.dbl.sendSide()).to.equal(0);
  });

  it("F3 O9 a signed envelope is persisted before its simulation; a failed or unsimulated envelope is never sent", async () => {
    const sc = d1Scenario({ landed: false, record: "NONE", envelope: false });
    const counter = { prove: 0 };
    const ctx = ctxOf(sc.w, counter, null);
    const statePath = path.join(sc.state, "state.json");
    for (const mode of ["THREW", "ERR"] as const) {
      const store = Psr1B15StateStore.open(
        sc.state,
        stateBinding(sc.w, "sender")
      );
      let persistedBeforeSimulation = false;
      let r;
      try {
        const att = store.latest("D1") as any;
        r = await refusalOf(
          psr1B15PersistAndSimulate(
            ctx,
            store,
            att,
            { tx: sc.tx, lastValidBlockHeight: 5000n, context: null },
            "ORIGINAL",
            async () => {
              // At the moment of simulation the new envelope is already on disk, unsimulated.
              const disk = JSON.parse(fs.readFileSync(statePath, "utf8"));
              const envs = disk.attempts[0].envelopes;
              const e = envs[envs.length - 1];
              persistedBeforeSimulation =
                envs.length === (mode === "THREW" ? 1 : 2) &&
                e.signature === sc.sig &&
                e.simulations.length === 0;
              if (mode === "THREW") throw new Error("rpc unavailable");
              return {
                errJson: '{"InstructionError":[1,{"Custom":1}]}',
                unitsConsumed: 5n,
                logs: [],
              };
            }
          )
        );
      } finally {
        store.release();
      }
      expect([r.cause, persistedBeforeSimulation], mode).to.deep.equal([
        "SIMULATION_FAILED",
        true,
      ]);
    }
    const st = reopen(sc.w, sc.state, "sender");
    const envs = st.attempts[0].envelopes;
    expect(
      envs.map((e: any) => e.simulations.map((x: any) => x.outcome))
    ).to.deep.equal([["THREW"], ["ERR"]]);
    expect(envs.map((e: any) => e.transmissions.length)).to.deep.equal([0, 0]);
    // A restart with these live, unsuccessfully simulated envelopes: nothing is sent; the offline
    // context cannot even re-simulate (a live context re-simulates the identical bytes first).
    expect(
      (
        await refusalOf(
          psr1B15SenderDeposit(ctxOf(sc.w, counter, null), sc.run)
        )
      ).cause
    ).to.equal("OFFLINE_NO_SEND");
    expect([sc.w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
  });

  function operatorScenario(opts: { frontier: boolean }) {
    const opKey = Keypair.generate();
    const w = world({ operator: opKey.publicKey });
    if (opts.frontier) w.put(w.frontier, PROGRAM, frontierBytes(0, []));
    w.put(
      w.dep.registrationAddress,
      PROGRAM,
      registrationBytes(0n),
      rentOf(58)
    );
    const keys = privateDir("op-keys");
    const state = privateDir("op-state");
    cleanup.push(keys, state);
    writeKey(keys, "operator", opKey);
    return { w, keys, state, opKey };
  }

  it("F3 O10 an ALT generation persisted before any envelope whose recent slot aged is closed; a rerun derives a new table", async () => {
    const { w, keys, state, opKey } = operatorScenario({ frontier: true });
    const aged = BigInt(S_FIN - 1000);
    const [, agedKey] = AddressLookupTableProgram.createLookupTable({
      authority: opKey.publicKey,
      payer: opKey.publicKey,
      recentSlot: aged,
    });
    {
      const store = Psr1B15StateStore.open(state, stateBinding(w, "operator"));
      store.newAttempt("ALT-CREATE", "OPERATOR", agedKey, {
        meta: { recentSlot: aged.toString() },
      });
      store.release(); // the crash: before the first envelope
    }
    const counter = { prove: 0 };
    expect(
      (
        await refusalOf(
          psr1B15OperatorProvision(ctxOf(w, counter, null), keys, state, false)
        )
      ).cause
    ).to.equal("ALT_RECREATE");
    let alts = reopen(w, state, "operator").attempts.filter(
      (a: any) => a.purpose === "ALT-CREATE"
    );
    expect(
      alts.map((a: any) => [
        a.resolution?.status,
        a.resolution?.reason,
        a.envelopes.length,
      ])
    ).to.deep.equal([["RESOLVED_FAILED", "ALT_RECENT_SLOT_AGED", 0]]);
    // The shard and registration were valid already: COMPATIBLE_EXISTING, nothing signed.
    expect(
      reopen(w, state, "operator")
        .attempts.filter((a: any) => a.purpose !== "ALT-CREATE")
        .map((a: any) => [a.purpose, a.resolution.status])
    ).to.deep.equal([
      ["P-SHARD-1", "COMPATIBLE_EXISTING"],
      ["P-DOMAIN", "COMPATIBLE_EXISTING"],
    ]);
    // Rerun: a new generation at a fresh slot; building it needs a signing context.
    expect(
      (
        await refusalOf(
          psr1B15OperatorProvision(ctxOf(w, counter, null), keys, state, false)
        )
      ).cause
    ).to.equal("OFFLINE_NO_SEND");
    alts = reopen(w, state, "operator").attempts.filter(
      (a: any) => a.purpose === "ALT-CREATE"
    );
    expect(
      alts.map((a: any) => [
        a.id,
        a.meta.recentSlot,
        a.resolution?.status ?? null,
      ])
    ).to.deep.equal([
      ["ALT-CREATE#1", aged.toString(), "RESOLVED_FAILED"],
      ["ALT-CREATE#2", String(S_FIN), null],
    ]);
    expect(alts[1].effectAddress).to.not.equal(alts[0].effectAddress);
    expect(w.dbl.sendSide()).to.equal(0);
  });

  it("F3 O11 an operator envelope finalized with an error is a bounded terminal closure; only --new-attempt retries", async () => {
    const { w, keys, state, opKey } = operatorScenario({ frontier: false });
    const msg = new TransactionMessage({
      payerKey: opKey.publicKey,
      recentBlockhash: bs58.encode(crypto.randomBytes(32)),
      instructions: [
        buildPsr1V1InitShardInstruction(w.dep, opKey.publicKey, 1n),
      ],
    }).compileToV0Message([]);
    const tx = new VersionedTransaction(msg);
    tx.sign([opKey]);
    const sig = bs58.encode(tx.signatures[0]);
    w.dbl.statuses.set(sig, {
      ...FINALIZED_OK,
      err: { InstructionError: [0, { Custom: 1 }] },
    });
    {
      const store = Psr1B15StateStore.open(state, stateBinding(w, "operator"));
      const a = store.newAttempt("P-SHARD-1", "OPERATOR", w.frontier);
      a.envelopes.push({
        index: 0,
        wireB64: Buffer.from(tx.serialize()).toString("base64"),
        signature: sig,
        blockhash: msg.recentBlockhash,
        lastValidBlockHeight: "3000", // below the finalized block height 4000: cannot land
        cls: "ORIGINAL",
        createdAt: "2026-11-17T00:00:00.000Z",
        context: null,
        simulations: [OK_SIM("5000")],
        transmissions: [{ at: "2026-11-17T00:00:01.000Z", result: "ACCEPTED" }],
      });
      store.save();
      store.release();
    }
    const counter = { prove: 0 };
    const ctx = () => ctxOf(w, counter, null);
    expect(
      (await refusalOf(psr1B15OperatorProvision(ctx(), keys, state, false)))
        .cause
    ).to.equal("OPERATOR_LANDED_WITH_ERROR");
    let a = reopen(w, state, "operator").attempts;
    expect([
      a.length,
      a[0].resolution.status,
      a[0].resolution.reason,
      a[0].resolution.error,
    ]).to.deep.equal([
      1,
      "RESOLVED_FAILED",
      "LANDED_WITH_ERROR",
      '{"InstructionError":[0,{"Custom":1}]}',
    ]);
    expect(
      (await refusalOf(psr1B15OperatorProvision(ctx(), keys, state, false)))
        .cause
    ).to.equal("ATTEMPT_RESOLVED_FAILED");
    expect(
      (await refusalOf(psr1B15OperatorProvision(ctx(), keys, state, true)))
        .cause
    ).to.equal("OFFLINE_NO_SEND");
    a = reopen(w, state, "operator").attempts;
    expect(
      a.map((x: any) => [
        x.id,
        x.resolution?.status ?? null,
        x.envelopes.length,
      ])
    ).to.deep.equal([
      ["P-SHARD-1#1", "RESOLVED_FAILED", 1],
      ["P-SHARD-1#2", null, 0],
    ]);
    expect(w.dbl.sendSide()).to.equal(0);
  });

  // ── F3 (focused repair review R-F3): a fresh simulation before every transmission ──

  /**
   * A send-capable context over the double: the LOCAL_REHEARSAL gate that openCtx sets only after
   * the target assertion. Test-only: the CLI never builds it over a double, and an offline
   * context still refuses before any simulation or send. Throwaway keys; no network.
   */
  const rehearsalCtxOf = (
    w: ReturnType<typeof world>,
    counter: { prove: number }
  ): Psr1B15Context => ({
    ...ctxOf(w, counter, null),
    gate: "LOCAL_REHEARSAL",
  });

  /** Scripted simulation outcomes and an accepting send on the double, logged in call order. */
  function scriptSends(
    w: ReturnType<typeof world>,
    sims: ("OK" | "ERR" | "THREW")[],
    onSend: (n: number) => void = () => undefined
  ): { event: string; wireSha256: string }[] {
    const log: { event: string; wireSha256: string }[] = [];
    const d = w.dbl as any;
    d.simulateTransaction = async (tx: VersionedTransaction) => {
      w.dbl.calls.SIMULATE = (w.dbl.calls.SIMULATE ?? 0) + 1;
      const outcome = sims.shift() ?? "UNSCRIPTED";
      log.push({
        event: `SIMULATE ${outcome}`,
        wireSha256: sha(tx.serialize()),
      });
      if (outcome !== "OK" && outcome !== "ERR")
        throw new Error(`rpc unavailable (${outcome})`);
      return {
        context: { slot: S_FIN },
        value: {
          err:
            outcome === "OK"
              ? null
              : { InstructionError: [1, { Custom: 6055 }] },
          logs: [],
          unitsConsumed: 230000,
          innerInstructions: [],
        },
      };
    };
    d.sendRawTransaction = async (wire: Uint8Array) => {
      w.dbl.calls.SEND = (w.dbl.calls.SEND ?? 0) + 1;
      log.push({ event: "SEND", wireSha256: sha(wire) });
      onSend(w.dbl.calls.SEND);
      return bs58.encode(VersionedTransaction.deserialize(wire).signatures[0]);
    };
    return log;
  }

  /**
   * An unresolved, effect-absent D1 restart whose one retained live envelope's last simulation
   * is OK (sent once before the crash, or crashed between that OK and its first send). Its landing
   * becomes visible only when land() is called (from an accepted send).
   */
  function okRetainedD1(transmitted: boolean) {
    const sc = d1Scenario({ landed: true, record: "OURS", envelope: true });
    const { w } = sc;
    const landedAccounts = new Map(w.dbl.accounts);
    const landedStatuses = new Map(w.dbl.statuses);
    const landedTxs = new Map(w.dbl.txs);
    const landedHistory = new Map(w.dbl.history);
    w.dbl.accounts.delete(sc.record.toBase58());
    w.put(
      w.dep.registrationAddress,
      PROGRAM,
      registrationBytes(0n),
      rentOf(58)
    );
    w.put(w.frontier, PROGRAM, frontierBytes(0, []));
    w.dbl.statuses.clear();
    w.dbl.txs.clear();
    w.dbl.history.clear();
    const restore = <K, V>(m: Map<K, V>, from: Map<K, V>) => {
      m.clear();
      from.forEach((v, k) => m.set(k, v));
    };
    const land = () => {
      restore(w.dbl.accounts, landedAccounts);
      restore(w.dbl.statuses, landedStatuses);
      restore(w.dbl.txs, landedTxs);
      restore(w.dbl.history, landedHistory);
    };
    if (!transmitted) {
      const s = Psr1B15StateStore.open(sc.state, stateBinding(w, "sender"));
      (s.latest("D1") as any).envelopes[0].transmissions.splice(0);
      s.save();
      s.release();
    }
    return { ...sc, land, wire: sha(sc.tx.serialize()) };
  }

  it("F3 O19 restart with a retained OK simulation re-simulates first; a new ERR or THREW sends nothing", async () => {
    for (const transmitted of [true, false]) {
      const sc = okRetainedD1(transmitted);
      const counter = { prove: 0 };
      // Unchanged OFFLINE_NO_SEND: refused before any simulation or send.
      expect(
        (
          await refusalOf(
            psr1B15SenderDeposit(ctxOf(sc.w, counter, null), sc.run)
          )
        ).cause
      ).to.equal("OFFLINE_NO_SEND");
      expect(sc.w.dbl.sendSide()).to.equal(0);
      // A send would land: before the repair the retained OK was sent without a new simulation.
      const log = scriptSends(sc.w, ["ERR", "THREW"], () => sc.land());
      for (const want of ["simulation ERR", "simulation THREW"]) {
        const r = await refusalOf(
          psr1B15SenderDeposit(rehearsalCtxOf(sc.w, counter), sc.run)
        );
        expect(
          [r.cause, r.message.includes(want)],
          `${transmitted} ${want}`
        ).to.deep.equal(["SIMULATION_FAILED", true]);
      }
      expect(log).to.deep.equal([
        { event: "SIMULATE ERR", wireSha256: sc.wire },
        { event: "SIMULATE THREW", wireSha256: sc.wire },
      ]);
      expect([
        sc.w.dbl.calls.SEND ?? 0,
        sc.w.dbl.calls.BLOCKHASH ?? 0,
        counter.prove,
      ]).to.deep.equal([0, 0, 0]);
      const a = reopen(sc.w, sc.state, "sender").attempts;
      expect([
        a.length,
        a[0].coreDigest,
        a[0].resolution,
        a[0].envelopes.length,
        a[0].envelopes[0].simulations.map((s: any) => s.outcome),
        a[0].envelopes[0].transmissions.length,
      ]).to.deep.equal([
        1,
        sc.core.coreDigestSha256,
        null,
        1,
        ["OK", "ERR", "THREW"],
        transmitted ? 1 : 0,
      ]);
    }
  });

  it("F3 O20 a permitted retransmission after restart re-simulates the identical retained bytes, then sends them once", async () => {
    const sc = okRetainedD1(true);
    const counter = { prove: 0 };
    const log = scriptSends(sc.w, ["OK"], () => sc.land());
    const out: any = await psr1B15SenderDeposit(
      rehearsalCtxOf(sc.w, counter),
      sc.run
    );
    expect([out.plan, out.verdict, out.transaction.signature]).to.deep.equal([
      "DRIVE",
      "EXECUTED",
      sc.sig,
    ]);
    expect(log).to.deep.equal([
      { event: "SIMULATE OK", wireSha256: sc.wire },
      { event: "SEND", wireSha256: sc.wire },
    ]);
    const a = reopen(sc.w, sc.state, "sender").attempts;
    const e = a[0].envelopes[0];
    expect([
      a.length,
      a[0].coreDigest,
      a[0].resolution.status,
      a[0].envelopes.length,
      e.simulations.map((s: any) => s.outcome),
      e.transmissions.map((t: any) => t.result),
    ]).to.deep.equal([
      1,
      sc.core.coreDigestSha256,
      "LANDED",
      1,
      ["OK", "OK"],
      ["ACCEPTED", "ACCEPTED"],
    ]);
    // The new simulation was persisted before the new transmission.
    expect(
      Date.parse(e.simulations[1].at) <= Date.parse(e.transmissions[1].at)
    ).to.equal(true);
    expect([sc.w.dbl.calls.BLOCKHASH ?? 0, counter.prove]).to.deep.equal([
      0, 0,
    ]);
  });

  it("F3 O21 an earlier fresh OK (and its send) never authorizes the timed retry: it re-simulates, and an ERR stops it", async () => {
    const sc = okRetainedD1(true);
    const counter = { prove: 0 };
    // A second send would land: before the repair the timed retry re-sent on the earlier OK.
    const log = scriptSends(sc.w, ["OK", "ERR"], (n) => {
      if (n >= 2) sc.land();
    });
    const r = await refusalOf(
      psr1B15SenderDeposit(rehearsalCtxOf(sc.w, counter), sc.run)
    );
    expect([r.cause, r.message.includes("simulation ERR")]).to.deep.equal([
      "SIMULATION_FAILED",
      true,
    ]);
    expect(log).to.deep.equal([
      { event: "SIMULATE OK", wireSha256: sc.wire },
      { event: "SEND", wireSha256: sc.wire },
      { event: "SIMULATE ERR", wireSha256: sc.wire },
    ]);
    let e = reopen(sc.w, sc.state, "sender").attempts[0].envelopes[0];
    expect([
      e.simulations.map((s: any) => s.outcome),
      e.transmissions.length,
    ]).to.deep.equal([["OK", "OK", "ERR"], 2]);
    // The next run re-simulates again; only that new OK sends the identical bytes, which land.
    const log2 = scriptSends(sc.w, ["OK"], () => sc.land());
    const out: any = await psr1B15SenderDeposit(
      rehearsalCtxOf(sc.w, counter),
      sc.run
    );
    expect([out.verdict, log2]).to.deep.equal([
      "EXECUTED",
      [
        { event: "SIMULATE OK", wireSha256: sc.wire },
        { event: "SEND", wireSha256: sc.wire },
      ],
    ]);
    const a = reopen(sc.w, sc.state, "sender").attempts;
    e = a[0].envelopes[0];
    expect([
      a.length,
      a[0].envelopes.length,
      a[0].resolution.status,
      e.simulations.map((s: any) => s.outcome),
      e.transmissions.length,
      counter.prove,
    ]).to.deep.equal([1, 1, "LANDED", ["OK", "OK", "ERR", "OK"], 3, 0]);
  });

  it("F3 O22 with a send-capable context, landed and VERIFY_ONLY D1/S2 still simulate, sign and send nothing", async () => {
    const counter = { prove: 0 };
    const d1 = d1Scenario({ landed: true, record: "OURS", envelope: true });
    const d1Log = scriptSends(d1.w, []);
    const s2 = s2Scenario({ landed: true, record: "OURS", marker: true });
    const s2Log = scriptSends(s2.w, []);
    const plans: string[][] = [];
    for (let i = 0; i < 2; i++) {
      const o1: any = await psr1B15SenderDeposit(
        rehearsalCtxOf(d1.w, counter),
        d1.run
      );
      const o2: any = await psr1B15RecipientSpend(
        rehearsalCtxOf(s2.w, counter),
        s2.run
      );
      plans.push([o1.plan, o1.verdict, o2.plan, o2.verdict]);
    }
    expect(plans).to.deep.equal([
      ["DRIVE", "EXECUTED", "DRIVE", "EXECUTED"],
      ["VERIFY_ONLY", "EXECUTED", "VERIFY_ONLY", "EXECUTED"],
    ]);
    expect([
      d1Log,
      s2Log,
      d1.w.dbl.sendSide(),
      s2.w.dbl.sendSide(),
      counter.prove,
    ]).to.deep.equal([[], [], 0, 0, 0]);
    for (const [sc, role] of [
      [d1, "sender"],
      [s2, "recipient"],
    ] as const) {
      const e = reopen(sc.w, sc.state, role).attempts[0].envelopes;
      expect([
        e.length,
        e[0].simulations.length,
        e[0].transmissions.length,
      ]).to.deep.equal([1, 1, 1]);
    }
  });

  // ── F4: prefunded targets, from the landed transaction's own balances ───────

  it("F4 O12 (review repro) a 1-lamport prefunded record topped up to rent is EXECUTED with the actual top-up", async () => {
    const { w, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
      recordPre: 1,
    });
    const counter = { prove: 0 };
    const out: any = await psr1B15SenderDeposit(ctxOf(w, counter, null), run);
    expect([out.verdict, out.failures]).to.deep.equal(["EXECUTED", []]);
    const c = out.historical.created[0];
    expect([String(c.pre), String(c.post), String(c.topUp)]).to.deep.equal([
      "1",
      String(rentOf(244)),
      String(rentOf(244) - 1),
    ]);
    expect(String(out.historical.payerDebitExpected)).to.equal(
      String(FEE + rentOf(244) - 1)
    );
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
  });

  it("F4 O13 an above-rent prefund keeps its excess with no top-up; an inconsistent payer debit still fails", async () => {
    const ok = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
      recordPre: rentOf(244) + 7,
    });
    const out: any = await psr1B15SenderDeposit(
      ctxOf(ok.w, { prove: 0 }, null),
      ok.run
    );
    expect([
      out.verdict,
      String(out.historical.created[0].topUp),
      String(out.historical.created[0].excessRetained),
    ]).to.deep.equal(["EXECUTED", "0", "7"]);
    const bad = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
      recordPre: 1,
      payerDelta: -(FEE + rentOf(244)),
    });
    const r = await refusalOf(
      psr1B15SenderDeposit(ctxOf(bad.w, { prove: 0 }, null), bad.run)
    );
    expect([r.cause, r.message.includes("meta payer")]).to.deep.equal([
      "READBACK",
      true,
    ]);
  });

  it("F4 O14 S2 with a prefunded nullifier marker is EXECUTED with the marker's actual top-up", async () => {
    const { w, run } = s2Scenario({
      landed: true,
      record: "OURS",
      marker: true,
      markerPre: 1,
    });
    const out: any = await psr1B15RecipientSpend(
      ctxOf(w, { prove: 0 }, null),
      run
    );
    expect([out.verdict, out.failures]).to.deep.equal(["EXECUTED", []]);
    const m = out.historical.created.find((c: any) => c.label === "marker");
    expect([String(m.pre), String(m.topUp)]).to.deep.equal([
      "1",
      String(rentOf(8) - 1),
    ]);
    expect(w.dbl.sendSide()).to.equal(0);
  });

  // ── F5: historical transition assertions versus the current ledger ─────────────

  /** The ledger after the planned S2: liability C, frontier next 2, and S2 in the history. */
  function advanceBySpend(w: ReturnType<typeof world>) {
    w.put(
      w.dep.registrationAddress,
      PROGRAM,
      registrationBytes(C),
      rentOf(58) + Number(C)
    );
    w.put(w.frontier, PROGRAM, frontierBytes(2, [ROOT1, ROOT2]));
    const s2sig = bs58.encode(crypto.randomBytes(64));
    for (const k of [w.dep.registrationAddress, w.frontier])
      w.dbl.history.set(k.toBase58(), [
        { signature: s2sig, slot: S_LAND + 50, err: null },
        ...(w.dbl.history.get(k.toBase58()) ?? []),
      ]);
    return s2sig;
  }

  it("F5 O15 (review repro) D1 re-verification after the planned S2 is EXECUTED from its retained post-readback", async () => {
    const { w, state, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    const counter = { prove: 0 };
    const first: any = await psr1B15SenderDeposit(ctxOf(w, counter, null), run);
    expect(first.firstPostImage.status).to.equal("COMPLETE");
    advanceBySpend(w);
    const out: any = await psr1B15SenderDeposit(ctxOf(w, counter, null), run);
    expect([
      out.plan,
      out.verdict,
      out.failures,
      out.firstPostImage.status,
    ]).to.deep.equal(["VERIFY_ONLY", "EXECUTED", [], "RETAINED"]);
    // The current ledger is reported as such, with its backing; nothing is re-asserted against it.
    expect([
      String(out.current.registration.liability),
      out.current.registration.backingOk,
    ]).to.deep.equal([C.toString(), true]);
    expect(String(out.firstPostImage.liability)).to.equal(A.toString());
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
    expect(reopen(w, state, "sender").attempts.length).to.equal(1);
  });

  it("F5 O16 a delayed first completion after S2: EXECUTED, its historical post-image reported UNAVAILABLE, nothing sent", async () => {
    const { w, state, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    const s2sig = advanceBySpend(w);
    const counter = { prove: 0 };
    const out: any = await psr1B15SenderDeposit(ctxOf(w, counter, null), run);
    expect([
      out.verdict,
      out.firstPostImage.status,
      out.firstPostImage.reason,
    ]).to.deep.equal(["EXECUTED", "UNAVAILABLE", "INTERVENING_TRANSITIONS"]);
    expect(
      out.firstPostImage.intervening.map((x: any) => x.signature)
    ).to.deep.equal([s2sig]);
    const st = reopen(w, state, "sender").attempts[0];
    expect([
      st.resolution.status,
      st.firstPost ?? null,
      st.landing.signature,
    ]).to.deep.equal(["LANDED", null, st.resolution.signature]);
    expect([w.dbl.sendSide(), counter.prove]).to.deep.equal([0, 0]);
  });

  it("F5 O17 with no intervening transition the exact post-image still binds (a wrong liability fails)", async () => {
    const { w, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    w.put(
      w.dep.registrationAddress,
      PROGRAM,
      registrationBytes(A + 1n),
      rentOf(58) + Number(A) + 1
    );
    const r = await refusalOf(
      psr1B15SenderDeposit(ctxOf(w, { prove: 0 }, null), run)
    );
    expect([r.cause, r.message.includes("post-image liability")]).to.deep.equal(
      ["READBACK", true]
    );
  });

  // ── F7: retained provenance and per-read contexts ─────────────────────────────

  it("F7 O18 evidence carries the tool's digest, the checkout identity, every read's floor and context, and the transaction read", async () => {
    const { w, evidence, run } = d1Scenario({
      landed: true,
      record: "OURS",
      envelope: true,
    });
    await psr1B15SenderDeposit(ctxOf(w, { prove: 0 }, evidence), run);
    const f = fs.readdirSync(evidence).filter((x) => x.startsWith("D1_"));
    expect(f.length).to.equal(1);
    const j = JSON.parse(fs.readFileSync(path.join(evidence, f[0]), "utf8"));
    expect(j.provenance.tool.sha256AtLoad).to.equal(
      sha(
        fs.readFileSync(
          path.join(REPO_ROOT, "scripts/ops/psr1_lite_v1_devnet_transfer.ts")
        )
      )
    );
    expect(j.provenance.source).to.include({ clean: true });
    expect(j.observations.length).to.be.greaterThan(10);
    for (const o of j.observations)
      expect(
        BigInt(o.contextSlot) >= BigInt(o.minContextSlot),
        o.address
      ).to.equal(true);
    expect(j.transactionRead.signature).to.equal(j.transaction.signature);
    expect(j.historical.balances.payer).to.have.keys([
      "address",
      "pre",
      "post",
    ]);
    expect(j.current.registration).to.have.keys([
      "lamports",
      "rentFloor",
      "liability",
      "backingOk",
      "contextSlot",
    ]);
  });

  // ── F1/F6: the phased verifier (also the freshness check before each sign/send) ───

  const verifyOf = (
    w: ReturnType<typeof world>,
    o: {
      phase: any;
      alt?: string | null;
      budget?: any;
      expectLiability?: bigint | null;
    }
  ) =>
    psr1B15Verify(ctxOf(w, { prove: 0 }, null), {
      phase: o.phase,
      alt: o.alt ?? null,
      budget: o.budget ?? null,
      expectLiability: o.expectLiability ?? null,
    });
  const outcome = (v: any, id: string) =>
    v.checks.find((c: any) => c.id === id);
  const FEATURE = new PublicKey("Feature111111111111111111111111111111111111");
  const activateFeatures = (w: ReturnType<typeof world>) => {
    for (const id of Object.values(PSR1_B15_FEATURE_GATES))
      w.put(
        new PublicKey(id),
        FEATURE,
        Buffer.concat([Buffer.from([1]), u64(0n)])
      );
  };
  const undeploy = (w: ReturnType<typeof world>) => {
    for (const k of [PROGRAM, w.programData, w.dep.configAddress, w.altKey])
      w.dbl.accounts.delete(k.toBase58());
  };
  const budget = (op: PublicKey, min: bigint) =>
    psr1B15ParseBudget(
      JSON.stringify({
        schema: "psr1-b15-budget/1",
        actors: [
          {
            role: "operator",
            pubkey: op.toBase58(),
            minLamports: min.toString(),
          },
        ],
      })
    );

  it("F1 V1 observe (E-0): program AND config independently explicit-null; features; fail-closed verdicts", async () => {
    const w = world();
    undeploy(w);
    activateFeatures(w);
    let v = await verifyOf(w, { phase: "observe" });
    expect([v.verdict, psr1B15VerdictExitCode(v.verdict)]).to.deep.equal([
      "READY",
      0,
    ]);
    expect(
      [
        "T-3 program absent",
        "T-4 config absent",
        "T-5 frontier 1 absent",
        "T-5 registration absent",
      ].map((id) => outcome(v, id).outcome)
    ).to.deep.equal(["PASS", "PASS", "PASS", "PASS"]);
    expect(outcome(v, "O-1 source")).to.include({
      outcome: "INFO",
      required: false,
    });
    expect(outcome(v, "T-6 rent").outcome).to.equal("INFO");
    // Without feature activation evidence: INCOMPLETE, never READY.
    const nf = world();
    undeploy(nf);
    v = await verifyOf(nf, { phase: "observe" });
    expect([v.verdict, psr1B15VerdictExitCode(v.verdict)]).to.deep.equal([
      "INCOMPLETE",
      2,
    ]);
    // A below-floor null is UNKNOWN, not absence.
    w.dbl.contextOf = (k) => (k === PROGRAM.toBase58() ? S_FIN - 1 : S_FIN);
    v = await verifyOf(w, { phase: "observe" });
    expect([v.verdict, outcome(v, "T-3 program absent").outcome]).to.deep.equal(
      ["INCOMPLETE", "UNKNOWN"]
    );
    expect(outcome(v, "T-3 program absent").detail).to.include(
      "CONTEXT_BELOW_FLOOR"
    );
    w.dbl.contextOf = () => w.dbl.slot;
    // A config prefund is not absence; a deployed program is NOT_READY.
    w.put(w.dep.configAddress, SystemProgram.programId, Buffer.alloc(0), 1);
    v = await verifyOf(w, { phase: "observe" });
    expect([v.verdict, outcome(v, "T-4 config absent").outcome]).to.deep.equal([
      "NOT_READY",
      "FAIL",
    ]);
    const dep = world();
    activateFeatures(dep);
    v = await verifyOf(dep, { phase: "observe" });
    expect([
      v.verdict,
      psr1B15VerdictExitCode(v.verdict),
      outcome(v, "T-3 program absent").outcome,
    ]).to.deep.equal(["NOT_READY", 1, "FAIL"]);
  });

  it("F1 V2 pre-deploy requires the actor budget (T-11)", async () => {
    const w = world();
    undeploy(w);
    activateFeatures(w);
    w.put(w.operator, SystemProgram.programId, Buffer.alloc(0), 6_999_999_999);
    let v = await verifyOf(w, {
      phase: "pre-deploy",
      budget: budget(w.operator, 7_000_000_000n),
    });
    expect([v.verdict, outcome(v, "T-11 operator").outcome]).to.deep.equal([
      "NOT_READY",
      "FAIL",
    ]);
    w.put(w.operator, SystemProgram.programId, Buffer.alloc(0), 7_000_000_000);
    v = await verifyOf(w, {
      phase: "pre-deploy",
      budget: budget(w.operator, 7_000_000_000n),
    });
    expect(v.verdict).to.equal("READY");
  });

  it("F1/F6 V3 post-deploy: the release payload and authority bind; the config may be absent or ours, never captured", async () => {
    const w = world();
    expect((await verifyOf(w, { phase: "post-deploy" })).verdict).to.equal(
      "VERIFIED"
    );
    w.dbl.accounts.delete(w.dep.configAddress.toBase58());
    let v = await verifyOf(w, { phase: "post-deploy" });
    expect([
      v.verdict,
      outcome(v, "T-4 config absent-or-ours").detail,
    ]).to.satisfy(
      ([verdict, d]: [string, string]) =>
        verdict === "VERIFIED" && d.includes("initialization due")
    );
    const cfg = Buffer.alloc(699);
    Buffer.from("b067f8248aa7b0dc", "hex").copy(cfg, 0);
    Keypair.generate().publicKey.toBuffer().copy(cfg, 8);
    cfg.writeBigUInt64LE(1n, 104);
    w.put(w.dep.configAddress, PROGRAM, cfg);
    v = await verifyOf(w, { phase: "post-deploy" });
    expect([
      v.verdict,
      outcome(v, "T-4 config absent-or-ours").detail.startsWith(
        "CONFIG_CAPTURED"
      ),
    ]).to.deep.equal(["MISMATCH", true]);
    // A changed program byte, or a changed upgrade authority, between entry and signing.
    const w2 = world();
    const pd = w2.dbl.accounts.get(w2.programData.toBase58())!;
    pd.data[45 + 10] ^= 1;
    v = await verifyOf(w2, { phase: "post-deploy" });
    expect([v.verdict, outcome(v, "T-3 payload").outcome]).to.deep.equal([
      "MISMATCH",
      "FAIL",
    ]);
    pd.data[45 + 10] ^= 1;
    Keypair.generate().publicKey.toBuffer().copy(pd.data, 13);
    v = await verifyOf(w2, { phase: "post-deploy" });
    expect([v.verdict, outcome(v, "T-3 authority").outcome]).to.deep.equal([
      "MISMATCH",
      "FAIL",
    ]);
  });

  it("F1/F6 V4 post-provision and post-transfer: ALT, pause, backing and liability each refuse", async () => {
    const provisioned = () => {
      const w = world();
      w.put(w.frontier, PROGRAM, frontierBytes(1, [ROOT1]));
      w.put(
        w.dep.registrationAddress,
        PROGRAM,
        registrationBytes(A),
        rentOf(58) + Number(A)
      );
      w.put(w.operator, SystemProgram.programId, Buffer.alloc(0), 10);
      return w;
    };
    const ok = provisioned();
    const altOf = (w: ReturnType<typeof world>) => w.altKey.toBase58();
    expect(
      (
        await verifyOf(ok, {
          phase: "post-provision",
          alt: altOf(ok),
          budget: budget(ok.operator, 10n),
        })
      ).verdict
    ).to.equal("VERIFIED");
    expect((await verifyOf(ok, { phase: "post-provision" })).verdict).to.equal(
      "INCOMPLETE"
    );
    expect(
      (
        await verifyOf(ok, {
          phase: "post-transfer",
          alt: altOf(ok),
          expectLiability: A,
        })
      ).verdict
    ).to.equal("VERIFIED");
    let v = await verifyOf(ok, {
      phase: "post-transfer",
      alt: altOf(ok),
      expectLiability: C,
    });
    expect([v.verdict, outcome(v, "L-1 liability").outcome]).to.deep.equal([
      "MISMATCH",
      "FAIL",
    ]);
    const altMut = async (mut: (d: Buffer) => Buffer) => {
      const w = provisioned();
      const a = w.dbl.accounts.get(w.altKey.toBase58())!;
      a.data = mut(Buffer.from(a.data));
      return verifyOf(w, { phase: "post-provision", alt: altOf(w) });
    };
    for (const [label, mut] of [
      [
        "extra member",
        (d: Buffer) =>
          Buffer.concat([d, Keypair.generate().publicKey.toBuffer()]),
      ],
      ["deactivated", (d: Buffer) => (d.writeBigUInt64LE(5n, 4), d)],
      ["not warm", (d: Buffer) => (d.writeBigUInt64LE(BigInt(S_FIN), 12), d)],
      [
        "other authority",
        (d: Buffer) => (Keypair.generate().publicKey.toBuffer().copy(d, 22), d),
      ],
    ] as const) {
      v = await altMut(mut);
      expect([v.verdict, outcome(v, "T-10 ALT").outcome], label).to.deep.equal([
        "MISMATCH",
        "FAIL",
      ]);
    }
    const paused = provisioned();
    paused.dbl.accounts.get(paused.dep.configAddress.toBase58())!.data[112] = 1;
    v = await verifyOf(paused, { phase: "post-provision", alt: altOf(paused) });
    expect([
      v.verdict,
      outcome(v, "T-4 config unpaused").outcome,
    ]).to.deep.equal(["MISMATCH", "FAIL"]);
    const short = provisioned();
    short.dbl.accounts.get(short.dep.registrationAddress.toBase58())!.lamports =
      rentOf(58) + Number(A) - 1;
    v = await verifyOf(short, { phase: "post-provision", alt: altOf(short) });
    expect([v.verdict, outcome(v, "B-1 backing").outcome]).to.deep.equal([
      "MISMATCH",
      "FAIL",
    ]);
  });
});

/**
 * F2 (focused repair review R-F2): the frozen recovery helper's own frontier, publication-record
 * and config reads. The review's reproductions: the actual recipient-recover command over an offline
 * fetch that answers only from the retained public r1 transcript of the local rehearsal
 * (tests/fixtures/psr1/b15_recover_r1, byte-identical to RUN/tool members), refusing every
 * send-side method. A request repeated in the transcript is answered in retained order, so the
 * unedited replay is the original run's: every floored read returned exactly its floor, 781.
 * The recipient secret is a fresh throwaway scalar owning nothing there.
 */
describe("B15 DEP-PUB — recovery account ingress (F2, retained r1 transcript)", function () {
  this.timeout(300000);
  const FIX = path.join(REPO_ROOT, "tests/fixtures/psr1/b15_recover_r1");
  const rows = fs
    .readFileSync(
      path.join(FIX, "RPC_recover-r1_20261117T145240385Z.jsonl"),
      "utf8"
    )
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l))
    .map((r) => ({
      q: JSON.parse(r.request.raw),
      a: JSON.parse(r.response.raw),
    }));
  const keyOf = (q: any) =>
    JSON.stringify([
      q.method,
      q.params?.[0] ?? null,
      q.params?.[1]?.before ?? null,
    ]);
  const FRONTIER = "6MQdmqEZevJ1YLKxfJkkJuiZDzzFNmWCkrQa1LAZFy6A";
  const PUBLICATION = "Ci6Yhdj5seJScANgChk3aFSXPXEABaXRiJ6jKtEmK6ww";
  const CONFIG = "GaF6f17pqToWqBFUzC3HUtwF65ckQRsrT8YaEVh5kuvs";
  const FLOOR = 781;
  const SEND_SIDE = [
    "sendTransaction",
    "simulateTransaction",
    "requestAirdrop",
    "getLatestBlockhash",
  ];
  const cleanup: string[] = [];
  after(() => {
    for (const d of cleanup) fs.rmSync(d, { recursive: true, force: true });
  });

  /** A floored account read's response, edited in place before the client receives it. */
  type Edit = (a: any, floor: number) => void;
  async function recover(edits: Record<string, Edit> = {}) {
    const root = privateDir("recover");
    cleanup.push(root);
    const [keys, state, evidence] = ["keys", "state", "evidence"].map((d) => {
      fs.mkdirSync(path.join(root, d), { mode: 0o700 });
      return path.join(root, d);
    });
    writeSecretFile(
      keys,
      "psr_secret.json",
      JSON.stringify({ sk: psr1B15SampleScalar().toString() })
    );
    const recordPath = path.join(root, "record.json");
    fs.copyFileSync(path.join(FIX, "record.json"), recordPath);
    const queues = new Map<string, unknown[]>();
    for (const r of rows)
      queues.set(keyOf(r.q), [...(queues.get(keyOf(r.q)) ?? []), r.a]);
    const methods: string[] = [];
    const edited: { address: string; requested: number; returned: unknown }[] =
      [];
    const prior = (globalThis as any).fetch;
    (globalThis as any).fetch = async (_url: unknown, init: any) => {
      const q = JSON.parse(String(init.body));
      methods.push(q.method);
      if (SEND_SIDE.includes(q.method))
        throw new Error(`forbidden ${q.method}`);
      const a0 = queues.get(keyOf(q))?.shift();
      if (a0 === undefined) throw new Error(`unknown offline RPC ${q.method}`);
      const a = JSON.parse(JSON.stringify(a0));
      a.id = q.id;
      const floor = q.params?.[1]?.minContextSlot;
      const edit = edits[q.params?.[0]];
      if (
        edit !== undefined &&
        q.method === "getAccountInfo" &&
        floor !== undefined
      ) {
        edit(a, floor);
        edited.push({
          address: q.params[0],
          requested: floor,
          returned: a.result.context?.slot,
        });
      }
      return new (globalThis as any).Response(JSON.stringify(a), {
        status: 200,
        statusText: "OK",
        headers: { "content-type": "application/json" },
      });
    };
    let result: any = null;
    let error: any = null;
    try {
      result = await psr1B15Main([
        "recipient-recover",
        "--record",
        recordPath,
        "--keys",
        keys,
        "--state",
        state,
        "--evidence",
        evidence,
        "--label",
        "probe",
        "--expect",
        "unspent=;spent=0",
        "--local-rehearsal",
      ]);
    } catch (e: unknown) {
      error = e;
    } finally {
      (globalThis as any).fetch = prior;
    }
    const recovered = fs
      .readdirSync(evidence)
      .filter((n) => n.startsWith("RECOVER_"));
    return {
      result,
      error,
      methods,
      edited,
      stateFiles: fs.readdirSync(state).sort(),
      recover:
        recovered.length === 0
          ? null
          : JSON.parse(
              fs.readFileSync(path.join(evidence, recovered[0]), "utf8")
            ),
    };
  }
  const slotAt =
    (d: number): Edit =>
    (a, floor) => {
      a.result.context.slot = floor + d;
    };
  /** Refused at the ingress: no private result, no recovery evidence, the refused read last. */
  function refusedBeforeUse(r: Awaited<ReturnType<typeof recover>>) {
    expect([
      r.result,
      r.stateFiles,
      r.recover,
      r.methods[r.methods.length - 1],
      r.methods.filter((m) => SEND_SIDE.includes(m)),
    ]).to.deep.equal([null, ["state.json"], null, "getAccountInfo", []]);
  }
  const obsOf = (r: Awaited<ReturnType<typeof recover>>) =>
    r.recover.observations.map((o: any) => [
      o.address,
      Number(o.minContextSlot),
      Number(o.contextSlot),
    ]);

  it("F2 RC1 the retained responses (each exactly at its floor) and above-floor ones recover, each read recorded with both slots", async () => {
    const ok = await recover();
    expect([ok.error, ok.result.exitCode, ok.result.out.verdict]).to.deep.equal(
      [null, 0, "RECOVERED_AS_EXPECTED"]
    );
    expect(ok.stateFiles).to.deep.equal(["recovery_probe.json", "state.json"]);
    expect(obsOf(ok)).to.deep.equal([
      [FRONTIER, FLOOR, FLOOR],
      [PUBLICATION, FLOOR, FLOOR],
      [CONFIG, FLOOR, FLOOR],
    ]);
    expect(ok.methods.filter((m) => SEND_SIDE.includes(m))).to.deep.equal([]);
    // Above their floors (the record and config at the frontier's context) is admitted too.
    const above = await recover({
      [PUBLICATION]: slotAt(1),
      [CONFIG]: slotAt(3),
    });
    expect([above.error, above.result?.out.verdict]).to.deep.equal([
      null,
      "RECOVERED_AS_EXPECTED",
    ]);
    expect(obsOf(above)).to.deep.equal([
      [FRONTIER, FLOOR, FLOOR],
      [PUBLICATION, FLOOR, FLOOR + 1],
      [CONFIG, FLOOR, FLOOR + 3],
    ]);
  });

  it("F2 RC2 (review repros) a frontier, publication-record or config context one below its floor is refused before use", async () => {
    for (const target of [FRONTIER, PUBLICATION, CONFIG]) {
      const r = await recover({ [target]: slotAt(-1) });
      expect(
        [r.error instanceof Psr1B15Refusal, r.error?.cause, r.edited],
        target
      ).to.deep.equal([
        true,
        "CONTEXT_BELOW_FLOOR",
        [{ address: target, requested: FLOOR, returned: FLOOR - 1 }],
      ]);
      expect(r.error.message).to.include(
        `${target}: returned context ${FLOOR - 1} < requested floor ${FLOOR}`
      );
      refusedBeforeUse(r);
    }
    // The record/config floor is the frontier's returned context: a frontier answered at 782
    // (as in the original reproduction's replay, which reused a later frontier response) makes
    // the retained record at 781 one below its requested 782.
    const chained = await recover({ [FRONTIER]: slotAt(1) });
    expect([chained.error?.cause, chained.edited]).to.deep.equal([
      "CONTEXT_BELOW_FLOOR",
      [{ address: FRONTIER, requested: FLOOR, returned: FLOOR + 1 }],
    ]);
    expect(chained.error.message).to.include(
      `${PUBLICATION}: returned context ${FLOOR} < requested floor ${FLOOR + 1}`
    );
    refusedBeforeUse(chained);
  });

  it("F2 RC3 an explicit null below the floor is not absence; at the floor it is; an unsafe or missing context is refused", async () => {
    for (const target of [FRONTIER, PUBLICATION]) {
      const r = await recover({
        [target]: (a, floor) => {
          a.result.context.slot = floor - 1;
          a.result.value = null;
        },
      });
      expect([r.error?.cause, r.edited.length], target).to.deep.equal([
        "CONTEXT_BELOW_FLOOR",
        1,
      ]);
      refusedBeforeUse(r);
    }
    // At its floor an explicit null passes the ingress; the helper's own absence refusal follows.
    const absent = await recover({
      [PUBLICATION]: (a) => {
        a.result.value = null;
      },
    });
    expect([
      absent.error instanceof Psr1B15Refusal,
      absent.error?.cause,
      absent.edited,
      absent.stateFiles,
      absent.recover,
    ]).to.deep.equal([
      false,
      "RECORD_UNAVAILABLE",
      [{ address: PUBLICATION, requested: FLOOR, returned: FLOOR }],
      ["state.json"],
      null,
    ]);
    for (const bad of [2 ** 53, -1]) {
      const r = await recover({
        [CONFIG]: (a) => {
          a.result.context.slot = bad;
        },
      });
      expect([r.error?.cause, r.edited.length], String(bad)).to.deep.equal([
        "RPC_SCHEMA",
        1,
      ]);
      refusedBeforeUse(r);
    }
    // A response without a context fails web3.js's own response schema, before any ingress.
    const none = await recover({
      [CONFIG]: (a) => {
        delete a.result.context;
      },
    });
    expect([
      none.error === null,
      none.error instanceof Psr1B15Refusal,
      none.stateFiles,
      none.recover,
    ]).to.deep.equal([false, false, ["state.json"], null]);
  });

  it("F2 RC4 the ingress refuses floorless and bypassing account reads; contextless methods pass unchanged", async () => {
    const w = world();
    const ctx = psr1B15OfflineContext({
      recordText: w.recordText,
      connection: w.dbl as unknown as Connection,
      genesisHash: OFF_GENESIS,
      evidenceDir: null,
      deps: {
        readRelease: () => w.release,
        prove: () => {
          throw new Error("prove attempted");
        },
        sourceIdentity: () => ({
          head: null,
          tree: null,
          status: null,
          clean: false,
          error: "offline",
        }),
      },
    });
    const c = psr1B15RecoveryConnection(ctx);
    const cfg = w.dep.configAddress;
    const cause = async (p: () => Promise<unknown>) => {
      try {
        await p();
      } catch (e: unknown) {
        return e instanceof Psr1B15Refusal ? e.cause : String(e);
      }
      return "NO_REFUSAL";
    };
    expect(
      await cause(() =>
        c.getAccountInfoAndContext(cfg, { commitment: "finalized" })
      )
    ).to.equal("RPC_FLOOR");
    expect(w.dbl.calls.getAccountInfo ?? 0).to.equal(0);
    expect([
      await cause(async () => c.getAccountInfo(cfg)),
      await cause(async () => c.getMultipleAccountsInfo([cfg])),
      await cause(async () => c.getProgramAccounts(PROGRAM)),
    ]).to.deep.equal(["RPC_INGRESS", "RPC_INGRESS", "RPC_INGRESS"]);
    w.dbl.contextOf = () => S_FIN - 1;
    expect(
      await cause(() =>
        c.getAccountInfoAndContext(cfg, { minContextSlot: S_FIN })
      )
    ).to.equal("CONTEXT_BELOW_FLOOR");
    w.dbl.contextOf = () => S_FIN;
    const r: any = await c.getAccountInfoAndContext(cfg, {
      commitment: "finalized",
      minContextSlot: S_FIN,
    });
    expect([r.context.slot, ctx.reads.length]).to.deep.equal([S_FIN, 1]);
    expect([
      await c.getGenesisHash(),
      await c.getSlot(),
      ctx.reads.length,
    ]).to.deep.equal([OFF_GENESIS, S_FIN, 1]);
    expect(ctx.reads[0]).to.include({
      address: cfg.toBase58(),
      minContextSlot: String(S_FIN),
      contextSlot: String(S_FIN),
    });
  });
});
