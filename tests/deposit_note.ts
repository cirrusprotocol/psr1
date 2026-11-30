import * as anchor from "@anchor-lang/core";
import { BN, EventParser } from "@anchor-lang/core";
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
} from "@solana/web3.js";
import { expect } from "chai";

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

const BN254_FR_MODULUS = Buffer.from([
  0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81,
  0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1,
  0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
]);

const BN254_FR_P_MINUS_1 = Buffer.from([
  0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81,
  0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1,
  0xf5, 0x93, 0xf0, 0x00, 0x00, 0x00,
]);

const ABOVE_FR_MODULUS = Buffer.from([
  0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81,
  0x81, 0x58, 0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1,
  0xf5, 0x93, 0xf0, 0x00, 0x00, 0x02,
]);

// ── S12: a deposit requires a DEPOSIT_NOTE_BIND_V1 proof ────────────────────
//
// An ARBITRARY commitment can no longer be deposited. The depositor must know a
// secret `s` with commitment = Poseidon(TAG_LEAF = 2, s, denomination) and must
// prove it. The two commitments below are therefore real leaves with real
// proofs, generated from PUBLIC test secrets (12345 and 777) that will never
// hold funds.
//
// Groth16 proving is randomized, so these fixtures assert ACCEPTANCE, never
// byte-equality against a regenerated proof.

const DENOMINATION = new BN(100_000_000);

/** C(12345, 100_000_000). */
const VALID_COMMITMENT = Buffer.from(
  "2711b687bab0c90c102fba6ca7f16440d445f0635301a489ce929e69b45ae90f",
  "hex"
);

/** C(777, 100_000_000) — a distinct note, so the tree gets two distinct leaves. */
const SECOND_COMMITMENT = Buffer.from(
  "29eef163a1ff66256abc5c7381e28fdd45093b44bf8320f31e20fb2e6de29f2e",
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

const BIND_B_PROOF_A = Buffer.from([
  24, 134, 35, 73, 160, 234, 13, 114, 225, 109, 32, 205, 81, 7, 41, 219, 218,
  135, 224, 245, 135, 169, 225, 194, 85, 103, 185, 103, 97, 222, 125, 253, 4,
  159, 123, 19, 236, 88, 122, 180, 6, 152, 249, 227, 129, 13, 208, 200, 59, 169,
  130, 246, 85, 7, 180, 182, 211, 37, 227, 194, 195, 136, 71, 69,
]);
const BIND_B_PROOF_B = Buffer.from([
  3, 243, 34, 192, 36, 233, 185, 172, 148, 45, 241, 116, 136, 90, 22, 139, 136,
  4, 139, 223, 90, 5, 196, 96, 126, 190, 174, 174, 235, 30, 69, 7, 45, 202, 96,
  217, 171, 58, 254, 107, 163, 249, 122, 209, 196, 40, 193, 227, 16, 161, 80,
  223, 69, 120, 44, 78, 137, 81, 101, 89, 191, 89, 95, 152, 37, 126, 245, 191,
  239, 71, 117, 240, 182, 56, 137, 34, 36, 8, 103, 215, 51, 53, 33, 204, 38, 85,
  30, 51, 209, 144, 50, 134, 202, 126, 162, 57, 13, 169, 169, 126, 240, 34, 77,
  147, 172, 145, 63, 43, 138, 80, 27, 60, 237, 244, 65, 121, 155, 101, 153, 241,
  182, 85, 143, 85, 248, 37, 159, 62,
]);
const BIND_B_PROOF_C = Buffer.from([
  6, 40, 35, 87, 119, 223, 137, 113, 135, 23, 208, 209, 22, 117, 11, 188, 35,
  27, 119, 104, 157, 36, 176, 18, 161, 33, 58, 237, 158, 24, 52, 121, 11, 1,
  106, 226, 130, 113, 131, 115, 42, 219, 230, 191, 121, 62, 189, 172, 53, 2,
  243, 5, 151, 57, 77, 99, 140, 226, 209, 75, 119, 191, 40, 79,
]);

/** The bind proof for VALID_COMMITMENT at DENOMINATION. */
const VALID_BIND = [
  Array.from(BIND_A_PROOF_A),
  Array.from(BIND_A_PROOF_B),
  Array.from(BIND_A_PROOF_C),
] as const;

/** The bind proof for SECOND_COMMITMENT at DENOMINATION. */
const SECOND_BIND = [
  Array.from(BIND_B_PROOF_A),
  Array.from(BIND_B_PROOF_B),
  Array.from(BIND_B_PROOF_C),
] as const;

/**
 * Proof-shaped bytes that are NOT a valid proof for anything.
 *
 * Used only where the handler must reject BEFORE verification (zero commitment,
 * non-canonical commitment, unsupported denomination, paused, wrong PDA). If any
 * of those tests ever started reaching the verifier, it would fail with
 * InvalidProof instead of the expected error — which is itself a useful signal
 * that the cheap-rejection ordering regressed.
 */
const DUMMY_BIND = [
  Array.from(Buffer.alloc(64)),
  Array.from(Buffer.alloc(128)),
  Array.from(Buffer.alloc(64)),
] as const;

describe("deposit_note", function () {
  this.timeout(1_000_000);

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program: any = anchor.workspace.ShieldedPoolAnchor;
  const payer = provider.wallet as anchor.Wallet;
  const chainId = new BN(1);
  const verifier = Keypair.generate();

  const [poolStatePda] = PublicKey.findProgramAddressSync(
    [Buffer.from("pool_state")],
    program.programId
  );
  const [configPda] = PublicKey.findProgramAddressSync(
    [Buffer.from("verifier_config")],
    program.programId
  );
  const [noteTreeStatePda] = PublicKey.findProgramAddressSync(
    [Buffer.from("note_tree")],
    program.programId
  );

  let poolLamportsBefore = 0;
  let totalDepositsBefore = 0;
  let firstDepositSig = "";

  before(async () => {
    await airdropIfNeeded(
      provider.connection,
      payer.publicKey,
      10 * LAMPORTS_PER_SOL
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
        .initializeConfig(verifier.publicKey, [verifier.publicKey], 1, chainId)
        .accounts({
          admin: payer.publicKey,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    }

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

    poolLamportsBefore = await provider.connection.getBalance(poolStatePda);
    const poolState = await program.account.poolState.fetch(poolStatePda);
    totalDepositsBefore = poolState.totalDeposits.toNumber();
  });

  // ── Happy path: first deposit ─────────────────────────────────

  it("deposit_note succeeds for valid commitment and denomination", async () => {
    firstDepositSig = await program.methods
      .depositNote(...VALID_BIND, Array.from(VALID_COMMITMENT), DENOMINATION)
      .accounts({
        depositor: payer.publicKey,
        poolState: poolStatePda,
        config: configPda,
        noteTreeState: noteTreeStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();
    expect(firstDepositSig).to.be.a("string").with.length.greaterThan(0);
  });

  it("pool_state lamports increase by denomination", async () => {
    const after = await provider.connection.getBalance(poolStatePda);
    expect(after - poolLamportsBefore).to.equal(DENOMINATION.toNumber());
  });

  it("pool_state.total_deposits increments by denomination", async () => {
    const state = await program.account.poolState.fetch(poolStatePda);
    expect(state.totalDeposits.toNumber()).to.equal(
      totalDepositsBefore + DENOMINATION.toNumber()
    );
  });

  it("note_tree_state.leaf_count increments from 0 to 1", async () => {
    const tree = await program.account.noteTreeState.fetch(noteTreeStatePda);
    expect(tree.leafCount.toNumber()).to.equal(1);
  });

  it("NoteDeposited event has correct commitment, denomination, leaf_index=0, depositor, slot", async () => {
    const events = await getTransactionEvents(
      program,
      provider.connection,
      firstDepositSig
    );
    const event = events.find((e) => e.name === "noteDeposited");
    expect(event, "NoteDeposited event not found").to.exist;
    expect(Array.from(event!.data.commitment as Uint8Array)).to.deep.equal(
      Array.from(VALID_COMMITMENT)
    );
    expect(event!.data.denomination.toNumber()).to.equal(
      DENOMINATION.toNumber()
    );
    expect(event!.data.leafIndex.toNumber()).to.equal(0);
    expect(event!.data.depositor.toBase58()).to.equal(
      payer.publicKey.toBase58()
    );
    expect(event!.data.slot.toNumber()).to.be.greaterThan(0);
  });

  // ── Second deposit: leaf_index advances ──────────────────────

  it("second deposit emits leaf_index=1 and leaf_count becomes 2", async () => {
    const sig = await program.methods
      .depositNote(...SECOND_BIND, Array.from(SECOND_COMMITMENT), DENOMINATION)
      .accounts({
        depositor: payer.publicKey,
        poolState: poolStatePda,
        config: configPda,
        noteTreeState: noteTreeStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    const events = await getTransactionEvents(
      program,
      provider.connection,
      sig
    );
    const event = events.find((e) => e.name === "noteDeposited");
    expect(event, "NoteDeposited event not found on second deposit").to.exist;
    expect(event!.data.leafIndex.toNumber()).to.equal(1);

    const tree = await program.account.noteTreeState.fetch(noteTreeStatePda);
    expect(tree.leafCount.toNumber()).to.equal(2);
  });

  // ── Commitment validation ──────────────────────────────────────

  it("zero commitment rejected with InvalidCommitment", async () => {
    const zero = Array.from(Buffer.alloc(32));
    await expectTxToFail(
      program.methods
        .depositNote(...DUMMY_BIND, zero, DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidCommitment"
    );
  });

  it("commitment equal to BN254 modulus rejected with NonCanonicalCommitment", async () => {
    await expectTxToFail(
      program.methods
        .depositNote(...DUMMY_BIND, Array.from(BN254_FR_MODULUS), DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "NonCanonicalCommitment"
    );
  });

  it("commitment one above BN254 modulus rejected with NonCanonicalCommitment", async () => {
    await expectTxToFail(
      program.methods
        .depositNote(...DUMMY_BIND, Array.from(ABOVE_FR_MODULUS), DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "NonCanonicalCommitment"
    );
  });

  // S12 changed this outcome, deliberately. p-1 is still a CANONICAL Fr element,
  // so it passes the cheap canonicality check exactly as before — but nobody
  // knows a secret that opens it, so it can no longer be admitted. The rejection
  // now comes from the verifier rather than from a range check, which is the
  // whole point of A1-R1: canonicality is not backing.
  it("commitment p-1 is canonical but UNPROVABLE, so it is rejected", async () => {
    await expectTxToFail(
      program.methods
        .depositNote(
          ...DUMMY_BIND,
          Array.from(BN254_FR_P_MINUS_1),
          DENOMINATION
        )
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidProof"
    );
  });

  // ── S12: the binding itself ────────────────────────────────────

  // THE A1-R1 gate. A genuine proof for one denomination must not admit the
  // same commitment at another. Both denominations are whitelisted, so the
  // cheap policy check passes and the rejection comes from the verifier.
  it("a proof for one denomination does not admit another (wrong denomination)", async () => {
    await expectTxToFail(
      program.methods
        .depositNote(
          ...VALID_BIND,
          Array.from(VALID_COMMITMENT),
          new BN(1_000_000_000)
        )
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidProof"
    );
  });

  it("a one-byte commitment change is rejected", async () => {
    const tampered = Buffer.from(VALID_COMMITMENT);
    tampered[31] ^= 0x01;
    await expectTxToFail(
      program.methods
        .depositNote(...VALID_BIND, Array.from(tampered), DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidProof"
    );
  });

  it("a proof for a different note does not admit this commitment", async () => {
    await expectTxToFail(
      program.methods
        .depositNote(...SECOND_BIND, Array.from(VALID_COMMITMENT), DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidProof"
    );
  });

  it("an all-zero proof is rejected — verification is real Groth16", async () => {
    await expectTxToFail(
      program.methods
        .depositNote(...DUMMY_BIND, Array.from(VALID_COMMITMENT), DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidProof"
    );
  });

  // ── Denomination validation ────────────────────────────────────

  it("invalid denomination rejected with InvalidDenomination", async () => {
    const badDenom = new BN(12_345_678);
    await expectTxToFail(
      program.methods
        .depositNote(...DUMMY_BIND, Array.from(VALID_COMMITMENT), badDenom)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: noteTreeStatePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "InvalidDenomination"
    );
  });

  // ── Protocol pause ─────────────────────────────────────────────

  it("paused protocol rejects deposit_note with Paused", async () => {
    await program.methods
      .updateVerifierConfig(1, [verifier.publicKey], true)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();

    try {
      await expectTxToFail(
        program.methods
          .depositNote(
            ...VALID_BIND,
            Array.from(VALID_COMMITMENT),
            DENOMINATION
          )
          .accounts({
            depositor: payer.publicKey,
            poolState: poolStatePda,
            config: configPda,
            noteTreeState: noteTreeStatePda,
            systemProgram: SystemProgram.programId,
          })
          .rpc(),
        "Paused"
      );
    } finally {
      await program.methods
        .updateVerifierConfig(1, [verifier.publicKey], false)
        .accounts({ admin: payer.publicKey, config: configPda })
        .rpc();
    }
  });

  // ── Account validation ─────────────────────────────────────────

  it("wrong note_tree_state PDA fails", async () => {
    const fakeNoteTreePda = Keypair.generate().publicKey;
    await expectTxToFail(
      program.methods
        .depositNote(...VALID_BIND, Array.from(VALID_COMMITMENT), DENOMINATION)
        .accounts({
          depositor: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          noteTreeState: fakeNoteTreePda,
          systemProgram: SystemProgram.programId,
        })
        .rpc()
    );
  });

  // ── Non-ZK deposit compatibility ───────────────────────────────

  it("existing non-ZK deposit still works and does not increment note_tree_state.leaf_count", async () => {
    const treeBefore = await program.account.noteTreeState.fetch(
      noteTreeStatePda
    );
    const leafCountBefore = treeBefore.leafCount.toNumber();

    await program.methods
      .deposit(new BN(1_000_000))
      .accounts({
        depositor: payer.publicKey,
        poolState: poolStatePda,
        systemProgram: SystemProgram.programId,
      })
      .rpc();

    const treeAfter = await program.account.noteTreeState.fetch(
      noteTreeStatePda
    );
    expect(treeAfter.leafCount.toNumber()).to.equal(leafCountBefore);
  });
});
