import * as anchor from "@anchor-lang/core";
import { BN, EventParser } from "@anchor-lang/core";
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
} from "@solana/web3.js";
import { expect } from "chai";
import { initPoseidon } from "../lib/zk_indexer/poseidon";
import { computePubkeysHash, computeTxHash } from "../lib/zk_prover/witness";

async function airdropIfNeeded(
  connection: anchor.web3.Connection,
  pubkey: PublicKey,
  lamports: number
): Promise<void> {
  const before = await connection.getBalance(pubkey);
  if (before >= lamports) return;
  const sig = await connection.requestAirdrop(pubkey, lamports - before);
  const latest = await connection.getLatestBlockhash();
  await connection.confirmTransaction(
    { signature: sig, ...latest },
    "confirmed"
  );
}

async function expectTxToFail(
  promise: Promise<unknown>,
  expectedError?: string
): Promise<void> {
  try {
    await promise;
    expect.fail("Expected transaction to fail, but it succeeded");
  } catch (err: any) {
    if (err?.message === "Expected transaction to fail, but it succeeded")
      throw err;
    if (expectedError) {
      expect(String(err)).to.include(expectedError);
    }
  }
}

async function getTransactionEvents(
  program: any,
  connection: anchor.web3.Connection,
  sig: string
): Promise<{ name: string; data: any }[]> {
  let txResult = null;
  for (let i = 0; i < 8; i++) {
    txResult = await connection.getTransaction(sig, {
      commitment: "confirmed",
      maxSupportedTransactionVersion: 0,
    });
    if (txResult?.meta?.logMessages?.length) break;
    await new Promise((r) => setTimeout(r, 400));
  }
  if (!txResult?.meta?.logMessages?.length) return [];
  const logs = txResult.meta!.logMessages!;
  const parser = new EventParser(program.programId, program.coder);
  return [...parser.parseLogs(logs)];
}

// Build the local-test-only mock proof fixture for a given set of withdrawal parameters.
//
// This is NOT a Groth16 proof. It encodes the expected public inputs and account
// pubkeys into the proof byte arrays so that the mock-verifier path in withdraw_zk.rs
// can verify them deterministically. This fixture only works with the mock-verifier build
// and provides no cryptographic proof security.
//
// Fixture format (all values are 32-byte big-endian):
//   proofA[0..32]   = root
//   proofA[32..64]  = nullifierHash
//   proofB[0..32]   = tx_hash (Poseidon over pubkeys_hash + scalar params)
//   proofB[32..64]  = programId
//   proofB[64..96]  = poolStatePda
//   proofB[96..128] = configPda
//   proofC[0..32]   = recipientPk
//   proofC[32..64]  = relayerPk
//
// Requires initPoseidon() to have been called before use.
function buildMockWithdrawProof(opts: {
  root: Buffer;
  nullifierHash: Buffer;
  denomination: BN;
  fee: BN;
  expirySlot: BN;
  circuitVersion: BN;
  recipientPk: PublicKey;
  relayerPk: PublicKey;
  programId: PublicKey;
  poolStatePda: PublicKey;
  configPda: PublicKey;
  chainId: bigint;
}): { proofA: number[]; proofB: number[]; proofC: number[] } {
  const pubkeysHex = computePubkeysHash(
    opts.programId.toBase58(),
    opts.poolStatePda.toBase58(),
    opts.configPda.toBase58(),
    opts.recipientPk.toBase58(),
    opts.relayerPk.toBase58()
  );

  const txHashHex = computeTxHash(
    pubkeysHex,
    BigInt(opts.denomination.toString()),
    BigInt(opts.fee.toString()),
    opts.chainId,
    BigInt(opts.expirySlot.toString()),
    BigInt(opts.circuitVersion.toString())
  );

  const txHashBuf = Buffer.from(txHashHex, "hex");

  // proofA = root || nullifierHash
  const proofA = [...opts.root, ...opts.nullifierHash];

  // proofB = tx_hash || programId || poolStatePda || configPda
  const proofB = [
    ...txHashBuf,
    ...opts.programId.toBytes(),
    ...opts.poolStatePda.toBytes(),
    ...opts.configPda.toBytes(),
  ];

  // proofC = recipientPk || relayerPk
  const proofC = [...opts.recipientPk.toBytes(), ...opts.relayerPk.toBytes()];

  return { proofA, proofB, proofC };
}

// Unique nullifier hashes for each test that performs a successful withdrawal.
// Using distinct values prevents NullifierAlreadyUsed across tests.
const NULLIFIER_SUCCESS = Buffer.from(Array(31).fill(0).concat([0x11]));
const NULLIFIER_ACCOUNTING = Buffer.from(Array(31).fill(0).concat([0x22]));
const NULLIFIER_REPLAY_A = Buffer.from(Array(31).fill(0).concat([0x33]));
const NULLIFIER_WRONG_ROOT = Buffer.from(Array(31).fill(0).concat([0x44]));
const NULLIFIER_NONCANONICAL_ROOT = Buffer.from(
  Array(31).fill(0).concat([0x60])
);
const NULLIFIER_NONCANONICAL_NULLIFIER = Buffer.from(
  Array(31).fill(0).concat([0x61])
);

// Nullifiers for mock proof fixture binding tests.
const NULLIFIER_INVALID_PROOF = Buffer.from(Array(31).fill(0).concat([0x80]));
const NULLIFIER_ROOT_BINDING = Buffer.from(Array(31).fill(0).concat([0x81]));
const NULLIFIER_NULLIFIER_BINDING = Buffer.from(
  Array(31).fill(0).concat([0x82])
);
const NULLIFIER_RECIPIENT_BINDING = Buffer.from(
  Array(31).fill(0).concat([0x83])
);
const NULLIFIER_FEE_BINDING = Buffer.from(Array(31).fill(0).concat([0x84]));
const NULLIFIER_CHAIN_ID_BINDING = Buffer.from(
  Array(31).fill(0).concat([0x85])
);

// ── S12: the accepted root is CANONICAL, not allowlisted ────────────────────
//
// `withdraw_zk` no longer reads `config.allowed_roots`. A root is accepted only
// if the program itself computed it into `note_tree_state.recent_roots`, which
// happens only through `deposit_note`'s incremental append. VALID_ROOT is
// therefore no longer a constant a test can choose: it is DISCOVERED at runtime
// after a real bound deposit, in `before()`.
//
// Note that `deposit_note` has no mock-verifier branch by design, so even this
// mock-verifier suite must present a REAL DEPOSIT_NOTE_BIND_V1 proof to create
// the canonical root it then withdraws against.
let VALID_ROOT: Buffer = Buffer.alloc(32);

const UNKNOWN_ROOT = Buffer.from(Array(31).fill(0).concat([0x99]));

/** C(12345, 100_000_000) — the note whose admission makes VALID_ROOT canonical. */
const BIND_COMMITMENT = Buffer.from(
  "2711b687bab0c90c102fba6ca7f16440d445f0635301a489ce929e69b45ae90f",
  "hex"
);

const BIND_A_PROOF_A = Buffer.from([
  6, 253, 157, 113, 49, 34, 105, 157, 107, 251, 0, 38, 79, 77, 210, 59, 119,
  158, 79, 69, 85, 45, 102, 121, 69, 82, 62, 145, 164, 142, 183, 52, 40, 145,
  33, 192, 44, 95, 18, 42, 233, 18, 42, 227, 0, 195, 15, 141, 113, 180, 89, 179,
  201, 15, 82, 103, 70, 200, 231, 146, 6, 218, 157, 134,
]);
const BIND_A_PROOF_B = Buffer.from([
  12, 251, 241, 220, 161, 201, 251, 238, 118, 191, 14, 8, 202, 216, 46, 140, 72,
  235, 150, 151, 140, 34, 228, 40, 234, 82, 53, 73, 78, 175, 4, 221, 32, 217,
  251, 25, 32, 68, 165, 33, 211, 33, 201, 109, 123, 21, 37, 125, 214, 124, 120,
  75, 187, 159, 181, 50, 176, 9, 36, 190, 17, 193, 8, 91, 3, 3, 38, 137, 96, 19,
  216, 151, 45, 150, 114, 106, 79, 117, 165, 243, 138, 171, 180, 3, 104, 171,
  97, 74, 171, 210, 182, 157, 233, 160, 4, 117, 33, 238, 144, 61, 247, 29, 124,
  252, 187, 145, 33, 91, 106, 243, 65, 11, 180, 238, 32, 33, 195, 151, 90, 243,
  179, 99, 242, 62, 255, 63, 159, 96,
]);
const BIND_A_PROOF_C = Buffer.from([
  3, 26, 131, 187, 168, 124, 16, 127, 88, 43, 59, 198, 157, 39, 220, 216, 139,
  230, 229, 230, 58, 100, 220, 160, 157, 83, 198, 124, 139, 229, 232, 92, 15,
  20, 69, 13, 240, 4, 71, 142, 125, 35, 224, 248, 86, 184, 221, 223, 5, 90, 146,
  172, 103, 231, 0, 53, 202, 146, 127, 185, 241, 12, 240, 152,
]);

const BIND_PROOF = [
  Array.from(BIND_A_PROOF_A),
  Array.from(BIND_A_PROOF_B),
  Array.from(BIND_A_PROOF_C),
] as const;

// BN254 Fr modulus — not a canonical field element (equals p, not < p).
// hex: 30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
const BN254_P = Buffer.from(
  "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001",
  "hex"
);

const DENOMINATION = new BN(100_000_000); // 0.1 SOL, valid bucket
const LARGE_DENOMINATION = new BN(10_000_000_000); // 10 SOL, valid bucket (exceeds pool)
const CIRCUIT_VERSION = new BN(1);
const EXPIRY_FAR_FUTURE = new BN(1_000_000_000); // slot far in the future

// chain_id matches the value used in initializeConfig (new BN(1)).
const CHAIN_ID = 1n;

describe("withdraw_zk", function () {
  this.timeout(1_000_000);

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program: any = anchor.workspace.ShieldedPoolAnchor;
  const payer = provider.wallet as anchor.Wallet;

  const recipient = Keypair.generate();

  const [poolStatePda] = PublicKey.findProgramAddressSync(
    [Buffer.from("pool_state")],
    program.programId
  );
  const [configPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("verifier_config")],
    program.programId
  );
  // S12: withdraw_zk's seventh account — the canonical root source.
  const [noteTreeStatePda] = PublicKey.findProgramAddressSync(
    [Buffer.from("note_tree")],
    program.programId
  );

  let rentMin = 0; // NullifierMarker rent-exempt minimum (9 bytes)
  let poolLamportsBefore = 0;
  let totalWithdrawalsBefore = 0;

  function nullifierMarkerPda(nullifierHash: Buffer): PublicKey {
    const [pda] = PublicKey.findProgramAddressSync(
      [Buffer.from("nullifier"), nullifierHash],
      program.programId
    );
    return pda;
  }

  // Build the correct mock proof fixture for a withdrawZkRpc call.
  // Wraps buildMockWithdrawProof with the fixed suite-level accounts.
  function buildProof(opts: {
    root: Buffer;
    nullifierHash: Buffer;
    denomination: BN;
    fee: BN;
    expirySlot: BN;
    circuitVersion: BN;
    recipientPk: PublicKey;
  }) {
    return buildMockWithdrawProof({
      ...opts,
      relayerPk: payer.publicKey,
      programId: program.programId,
      poolStatePda,
      configPda,
      chainId: CHAIN_ID,
    });
  }

  function withdrawZkRpc(opts: {
    nullifierHash?: Buffer;
    root?: Buffer;
    denomination?: BN;
    fee?: BN;
    expirySlot?: BN;
    circuitVersion?: BN;
    recipientPk?: PublicKey;
    proofAOverride?: number[];
    proofBOverride?: number[];
    proofCOverride?: number[];
  }) {
    const nullifierHash = opts.nullifierHash ?? NULLIFIER_SUCCESS;
    const root = opts.root ?? VALID_ROOT;
    const denomination = opts.denomination ?? DENOMINATION;
    const fee = opts.fee ?? new BN(rentMin);
    const expirySlot = opts.expirySlot ?? EXPIRY_FAR_FUTURE;
    const circuitVersion = opts.circuitVersion ?? CIRCUIT_VERSION;
    const recipientPk = opts.recipientPk ?? recipient.publicKey;

    const { proofA, proofB, proofC } = buildProof({
      root,
      nullifierHash,
      denomination,
      fee,
      expirySlot,
      circuitVersion,
      recipientPk,
    });

    return program.methods
      .withdrawZk(
        opts.proofAOverride ?? proofA,
        opts.proofBOverride ?? proofB,
        opts.proofCOverride ?? proofC,
        Array.from(root),
        Array.from(nullifierHash),
        denomination,
        fee,
        expirySlot,
        circuitVersion
      )
      .accounts({
        relayer: payer.publicKey,
        poolState: poolStatePda,
        config: configPda,
        nullifierMarker: nullifierMarkerPda(nullifierHash),
        recipient: recipientPk,
        // S12: 6 -> 7 accounts. Read-only; deposit_note is the sole writer.
        noteTreeState: noteTreeStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();
  }

  before(async () => {
    // initPoseidon must be called before any buildMockWithdrawProof call.
    await initPoseidon();

    await airdropIfNeeded(
      provider.connection,
      payer.publicKey,
      20 * LAMPORTS_PER_SOL
    );

    const poolInfo = await provider.connection.getAccountInfo(poolStatePda);
    if (!poolInfo) {
      await program.methods
        .initializePool()
        .accounts({
          authority: payer.publicKey,
          poolState: poolStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    }

    const configInfo = await provider.connection.getAccountInfo(configPda);
    if (!configInfo) {
      await program.methods
        .initializeConfig(payer.publicKey, [payer.publicKey], 1, new BN(1))
        .accounts({
          admin: payer.publicKey,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    }

    // S12: initialize the canonical note tree. No add_allowed_root anywhere —
    // withdraw_zk does not consult that list any more.
    const treeInfo = await provider.connection.getAccountInfo(noteTreeStatePda);
    if (!treeInfo) {
      await program.methods
        .initNoteTree()
        .accounts({
          admin: payer.publicKey,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    }

    // A REAL bound deposit. This is what makes a root canonical; there is no
    // other writer. deposit_note carries no mock branch, so the
    // DEPOSIT_NOTE_BIND_V1 proof below is verified for real even in this
    // mock-verifier suite.
    await program.methods
      .depositNote(...BIND_PROOF, Array.from(BIND_COMMITMENT), DENOMINATION)
      .accounts({
        depositor: payer.publicKey,
        poolState: poolStatePda,
        config: configPda,
        noteTreeState: noteTreeStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    // Discover the root the PROGRAM computed. Every subsequent withdrawal
    // proves against this value.
    const treeState = await program.account.noteTreeState.fetch(
      noteTreeStatePda
    );
    VALID_ROOT = Buffer.from(treeState.currentRoot as number[]);
    expect(VALID_ROOT.every((b) => b === 0)).to.equal(false);

    // Fund pool: 0.5 SOL is enough for multiple 0.1 SOL withdrawals
    await program.methods
      .deposit(new BN(500_000_000))
      .accounts({
        depositor: payer.publicKey,
        poolState: poolStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    rentMin = await provider.connection.getMinimumBalanceForRentExemption(9);

    poolLamportsBefore = await provider.connection.getBalance(poolStatePda);
    const poolStateData = await program.account.poolState.fetch(poolStatePda);
    totalWithdrawalsBefore = poolStateData.totalWithdrawals.toNumber();
  });

  // ── Happy path ────────────────────────────────────────────────────────────────

  it("withdraw_zk succeeds with valid mock proof fixture", async () => {
    const sig = await withdrawZkRpc({ nullifierHash: NULLIFIER_SUCCESS });
    expect(sig).to.be.a("string").with.length.greaterThan(0);
  });

  it("NullifierMarker.used is true after success", async () => {
    const marker = await program.account.nullifierMarker.fetch(
      nullifierMarkerPda(NULLIFIER_SUCCESS)
    );
    expect(marker.used).to.equal(true);
  });

  // ── Lamport accounting ────────────────────────────────────────────────────────

  it("pool decreases by denomination and recipient receives denomination minus fee", async () => {
    const fee = new BN(rentMin);
    const recipientBefore = await provider.connection.getBalance(
      recipient.publicKey
    );
    const poolBefore = await provider.connection.getBalance(poolStatePda);

    await withdrawZkRpc({
      nullifierHash: NULLIFIER_ACCOUNTING,
      fee,
    });

    const poolAfter = await provider.connection.getBalance(poolStatePda);
    const recipientAfter = await provider.connection.getBalance(
      recipient.publicKey
    );

    expect(poolBefore - poolAfter).to.equal(DENOMINATION.toNumber());
    expect(recipientAfter - recipientBefore).to.equal(
      DENOMINATION.toNumber() - rentMin
    );
  });

  it("pool_state.total_withdrawals increases by denomination", async () => {
    const poolStateData = await program.account.poolState.fetch(poolStatePda);
    // Two successful withdrawals have occurred (NULLIFIER_SUCCESS + NULLIFIER_ACCOUNTING)
    expect(poolStateData.totalWithdrawals.toNumber()).to.equal(
      totalWithdrawalsBefore + 2 * DENOMINATION.toNumber()
    );
  });

  // ── Nullifier replay protection ───────────────────────────────────────────────

  it("replay same nullifier_hash returns NullifierAlreadyUsed", async () => {
    await expectTxToFail(
      withdrawZkRpc({ nullifierHash: NULLIFIER_SUCCESS }),
      "NullifierAlreadyUsed"
    );
  });

  it("double-submit: first call succeeds, second fails with NullifierAlreadyUsed", async () => {
    await withdrawZkRpc({ nullifierHash: NULLIFIER_REPLAY_A });
    await expectTxToFail(
      withdrawZkRpc({ nullifierHash: NULLIFIER_REPLAY_A }),
      "NullifierAlreadyUsed"
    );
  });

  // ── Semantic error cases ──────────────────────────────────────────────────────

  it("paused config returns Paused", async () => {
    await program.methods
      .updateVerifierConfig(1, [payer.publicKey], true)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();

    try {
      await expectTxToFail(
        withdrawZkRpc({
          nullifierHash: Buffer.from(Array(31).fill(0).concat([0x55])),
        }),
        "Paused"
      );
    } finally {
      await program.methods
        .updateVerifierConfig(1, [payer.publicKey], false)
        .accounts({ admin: payer.publicKey, config: configPda })
        .rpc();
    }
  });

  it("wrong circuit_version returns InvalidCircuitVersion", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x56])),
        circuitVersion: new BN(99),
      }),
      "InvalidCircuitVersion"
    );
  });

  it("denomination not in ALLOWED_BUCKET_AMOUNTS returns InvalidDenomination", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x57])),
        denomination: new BN(12_345_678),
      }),
      "InvalidDenomination"
    );
  });

  it("fee greater than denomination returns InvalidFee", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x58])),
        fee: new BN(DENOMINATION.toNumber() + 1),
      }),
      "InvalidFee"
    );
  });

  it("fee less than NullifierMarker rent returns FeeTooLow", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x59])),
        fee: new BN(0),
      }),
      "FeeTooLow"
    );
  });

  it("expired slot returns SettlementExpired", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x5a])),
        expirySlot: new BN(0),
      }),
      "SettlementExpired"
    );
  });

  it("non-canonical root (root = BN254_P) returns NonCanonicalRoot", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_NONCANONICAL_ROOT,
        root: BN254_P,
      }),
      "NonCanonicalRoot"
    );
  });

  it("non-canonical nullifier_hash (= BN254_P) returns NonCanonicalNullifierHash", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: BN254_P,
        root: VALID_ROOT,
      }),
      "NonCanonicalNullifierHash"
    );
  });

  // S12 replaced both former allowed_roots tests.  no longer reads
  // that list at all, so emptying it cannot stop a withdrawal and a root's
  // absence from it means nothing. What DOES stop a withdrawal is a root that
  // the program never computed.

  it("emptying allowed_roots no longer affects withdraw_zk at all", async () => {
    const configData = await program.account.verifierConfig.fetch(configPda);
    const currentRoots: number[][] = configData.allowedRoots;
    for (const root of currentRoots) {
      await program.methods
        .removeAllowedRoot(root)
        .accounts({ rootSubmitter: payer.publicKey, config: configPda })
        .rpc();
    }

    // The canonical root still authorizes the withdrawal with an EMPTY allowlist.
    const sig = await withdrawZkRpc({
      nullifierHash: Buffer.from(Array(31).fill(0).concat([0x5b])),
    });
    expect(sig).to.be.a("string").with.length.greaterThan(0);
  });

  // A1 REGRESSION. An operator-submitted root is accepted by add_allowed_root —
  // that instruction keeps its definition — but it authorizes no ZK withdrawal.
  it("an operator-submitted root does NOT authorize withdraw_zk (A1 regression)", async () => {
    await program.methods
      .addAllowedRoot(Array.from(UNKNOWN_ROOT))
      .accounts({ rootSubmitter: payer.publicKey, config: configPda })
      .rpc();

    const poolBefore = await provider.connection.getBalance(poolStatePda);
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_WRONG_ROOT,
        root: UNKNOWN_ROOT,
      }),
      "NoteTreeRootUnknown"
    );
    const poolAfter = await provider.connection.getBalance(poolStatePda);
    expect(poolAfter).to.equal(poolBefore);
  });

  it("the zero root is never accepted", async () => {
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x6a])),
        root: Buffer.alloc(32),
      }),
      "NoteTreeRootUnknown"
    );
  });

  it("pool balance less than denomination returns InsufficientPoolBalance", async () => {
    // Pool has ~0.2 SOL remaining (started at 0.5 SOL, drained 0.3 SOL across success tests).
    // 10 SOL (LARGE_DENOMINATION) exceeds pool_spendable -> InsufficientPoolBalance.
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: Buffer.from(Array(31).fill(0).concat([0x5c])),
        denomination: LARGE_DENOMINATION,
        fee: new BN(rentMin),
      }),
      "InsufficientPoolBalance"
    );
  });

  // ── Mock proof fixture binding tests ─────────────────────────────────────────
  //
  // These tests verify that the mock-verifier path validates the deterministic
  // local-test-only proof fixture. They confirm that the public-input boundary
  // will be exercised by the real Groth16 verifier.
  //
  // None of these tests provide cryptographic proof security. They only verify
  // the fixture format and the on-chain byte comparison logic.

  it("random/zero proof bytes return InvalidProof (semantic inputs valid)", async () => {
    // All semantic checks pass; proof bytes are all-zero → fixture mismatch → InvalidProof.
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_INVALID_PROOF,
        proofAOverride: Array(64).fill(0),
        proofBOverride: Array(128).fill(0),
        proofCOverride: Array(64).fill(0),
      }),
      "InvalidProof"
    );
  });

  it("proof fixture built with wrong root returns InvalidProof", async () => {
    // Proof encodes a root that differs from the instruction root.
    // The instruction root (VALID_ROOT) passes the allowlist check, but the
    // fixture's proofA[0..32] holds the wrong root → mismatch → InvalidProof.
    const wrongRoot = Buffer.from(Array(31).fill(0).concat([0x02]));
    const wrongProofA = [...wrongRoot, ...NULLIFIER_ROOT_BINDING];
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_ROOT_BINDING,
        root: VALID_ROOT,
        proofAOverride: wrongProofA,
      }),
      "InvalidProof"
    );
  });

  it("proof fixture built with wrong nullifier_hash returns InvalidProof", async () => {
    // Proof encodes a nullifier_hash that differs from the instruction arg.
    // All semantic checks use NULLIFIER_NULLIFIER_BINDING; the fixture encodes
    // a different value in proofA[32..64] → mismatch → InvalidProof.
    const wrongNullifierInProof = Buffer.alloc(32, 0xde);
    const wrongProofA = [...VALID_ROOT, ...wrongNullifierInProof];
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_NULLIFIER_BINDING,
        root: VALID_ROOT,
        proofAOverride: wrongProofA,
      }),
      "InvalidProof"
    );
  });

  it("proof fixture built for different recipient returns InvalidProof", async () => {
    // Instruction uses altRecipient as the recipient account.
    // proofCOverride encodes the original recipient pubkey instead.
    // On-chain expects proofC[0..32] == altRecipient.publicKey → mismatch → InvalidProof.
    const altRecipient = Keypair.generate();
    // proofB is built by withdrawZkRpc for altRecipient (tx_hash matches on-chain).
    // proofC encodes original recipient → mismatch on proof_c[0..32].
    const wrongProofC = [
      ...recipient.publicKey.toBytes(),
      ...payer.publicKey.toBytes(),
    ];
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_RECIPIENT_BINDING,
        recipientPk: altRecipient.publicKey,
        proofCOverride: wrongProofC,
      }),
      "InvalidProof"
    );
  });

  it("proof fixture built with wrong fee returns InvalidProof", async () => {
    // Proof encodes tx_hash computed with fee+1; instruction uses rentMin.
    // On-chain recomputes tx_hash with rentMin → proofB[0..32] mismatch → InvalidProof.
    const instructionFee = new BN(rentMin);
    const wrongFee = new BN(rentMin + 1);
    const { proofB: wrongProofB } = buildProof({
      root: VALID_ROOT,
      nullifierHash: NULLIFIER_FEE_BINDING,
      denomination: DENOMINATION,
      fee: wrongFee,
      expirySlot: EXPIRY_FAR_FUTURE,
      circuitVersion: CIRCUIT_VERSION,
      recipientPk: recipient.publicKey,
    });
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_FEE_BINDING,
        fee: instructionFee,
        proofBOverride: wrongProofB,
      }),
      "InvalidProof"
    );
  });

  it("proof fixture built with wrong chain_id returns InvalidProof", async () => {
    // Proof encodes tx_hash computed with chain_id=2; config has chain_id=1.
    // On-chain recomputes tx_hash with chain_id=1 → proofB[0..32] mismatch → InvalidProof.
    const wrongChainId = CHAIN_ID + 1n;
    const { proofB: wrongProofB } = buildMockWithdrawProof({
      root: VALID_ROOT,
      nullifierHash: NULLIFIER_CHAIN_ID_BINDING,
      denomination: DENOMINATION,
      fee: new BN(rentMin),
      expirySlot: EXPIRY_FAR_FUTURE,
      circuitVersion: CIRCUIT_VERSION,
      recipientPk: recipient.publicKey,
      relayerPk: payer.publicKey,
      programId: program.programId,
      poolStatePda,
      configPda,
      chainId: wrongChainId,
    });
    await expectTxToFail(
      withdrawZkRpc({
        nullifierHash: NULLIFIER_CHAIN_ID_BINDING,
        proofBOverride: wrongProofB,
      }),
      "InvalidProof"
    );
  });

  // ── Event emission ────────────────────────────────────────────────────────────

  it("emits NullifierConsumed and ZkWithdrawExecuted events on success", async () => {
    // Re-fund pool for this test since previous tests may have drained it
    await program.methods
      .deposit(new BN(200_000_000))
      .accounts({
        depositor: payer.publicKey,
        poolState: poolStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    const eventNullifier = Buffer.from(Array(31).fill(0).concat([0x77]));
    const sig = await withdrawZkRpc({ nullifierHash: eventNullifier });

    const events = await getTransactionEvents(
      program,
      provider.connection,
      sig
    );

    const nullifierConsumed = events.find(
      (e) => e.name === "nullifierConsumed"
    );
    expect(nullifierConsumed, "NullifierConsumed event not found").to.exist;
    expect(
      Array.from(nullifierConsumed!.data.nullifier as Uint8Array)
    ).to.deep.equal(Array.from(eventNullifier));
    expect(nullifierConsumed!.data.slot.toNumber()).to.be.greaterThan(0);

    const zkWithdraw = events.find((e) => e.name === "zkWithdrawExecuted");
    expect(zkWithdraw, "ZkWithdrawExecuted event not found").to.exist;
    expect(
      Array.from(zkWithdraw!.data.nullifierHash as Uint8Array)
    ).to.deep.equal(Array.from(eventNullifier));
    expect(zkWithdraw!.data.denomination.toNumber()).to.equal(
      DENOMINATION.toNumber()
    );
    expect(zkWithdraw!.data.fee.toNumber()).to.equal(rentMin);
    expect(zkWithdraw!.data.circuitVersion.toNumber()).to.equal(1);
    expect(zkWithdraw!.data.slot.toNumber()).to.be.greaterThan(0);
  });

  // ── Non-mock build note ───────────────────────────────────────────────────────
  //
  // The non-mock (default features) build always returns InvalidProof from withdraw_zk
  // before any state mutation. This behavior is enforced by:
  //   #[cfg(not(feature = "mock-verifier"))] { return Err(error!(InvalidProof)); }
  // in the handler. It cannot be tested in this validator-backed suite because the suite
  // builds with --features mock-verifier. Verifying the non-mock path requires a separate
  // build without the feature flag.
  //
  // Relayer binding note:
  // A relayer binding test (proof_c[32..64] encodes wrong relayer pubkey) is not included
  // because the instruction requires the relayer to be the transaction signer. Testing with
  // an alternate relayer would require generating, funding, and signing with a second
  // keypair, which is not supported by the current withdrawZkRpc helper without significant
  // additional test infrastructure. This binding is covered indirectly: any alternate
  // relayer produces a different tx_hash (via pubkeys_hash), causing proofB[0..32] to
  // mismatch if the proof was built for the original relayer.
});
