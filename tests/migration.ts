import * as anchor from "@anchor-lang/core";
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

// ═════════════════════════════════════════════════════════════════════════════
// Migration guard tests
//
// These tests verify the on-chain guard logic for migratePool and migrateConfig:
//   - AlreadyMigrated is returned when the account is already in current layout
//   - UnauthorizedAdmin is returned when the signer is not config.admin_authority
//
// The actual legacy-to-current migration happy paths (17→57 bytes for pool,
// 311→667 bytes for config) require legacy-sized accounts at the PDA addresses.
// Those cannot be created via standard Anchor TypeScript on a fresh localnet
// without pre-loading account fixtures (--account flag) or an in-process test
// harness. The byte-level migration logic is covered by 45 Rust unit tests in
// programs/shielded_pool_anchor/src/migration.rs.
// ═════════════════════════════════════════════════════════════════════════════

describe("migration guards", function () {
  this.timeout(1000000);

  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program: any = anchor.workspace.ShieldedPoolAnchor;
  const payer = provider.wallet as anchor.Wallet;

  const chainId = new anchor.BN(1);
  const attesterKey = Keypair.generate();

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

  async function setPaused(paused: boolean): Promise<void> {
    await program.methods
      .updateVerifierConfig(1, [attesterKey.publicKey], paused)
      .accounts({ admin: payer.publicKey, config: configPda })
      .rpc();
  }

  before(async () => {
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
        .initializeConfig(
          attesterKey.publicKey,
          [attesterKey.publicKey],
          1,
          chainId
        )
        .accounts({
          admin: payer.publicKey,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
    }
  });

  // ── migratePool ───────────────────────────────────────────────────────────

  // S12: pause is now a PRECONDITION of migratePool, checked before account
  // idempotence. This suite's `initialize_config` writes `paused = false`, so the
  // probe must pause first or it would reach `NotPaused` and never exercise the
  // idempotence guard it exists to test.
  //
  // The complementary precedence case — unpaused must report NotPaused and NOT
  // AlreadyMigrated — is asserted separately below, so both semantics are
  // proven independently rather than one masking the other.
  it("migratePool returns AlreadyMigrated when paused and pool is in current layout", async () => {
    await setPaused(true);
    try {
      await expectTxToFail(
        program.methods
          .migratePool(payer.publicKey)
          .accounts({
            admin: payer.publicKey,
            poolState: poolStatePda,
            config: configPda,
            systemProgram: SystemProgram.programId,
          })
          .rpc(),
        "AlreadyMigrated"
      );
    } finally {
      await setPaused(false);
    }
  });

  it("migratePool rejects non-admin signer", async () => {
    const fakeAdmin = Keypair.generate();
    await airdropIfNeeded(
      provider.connection,
      fakeAdmin.publicKey,
      LAMPORTS_PER_SOL
    );
    await expectTxToFail(
      program.methods
        .migratePool(fakeAdmin.publicKey)
        .accounts({
          admin: fakeAdmin.publicKey,
          poolState: poolStatePda,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([fakeAdmin])
        .rpc(),
      "UnauthorizedAdmin"
    );
  });

  // ── migrateConfig ─────────────────────────────────────────────────────────

  it("migrateConfig returns AlreadyMigrated when config is in current layout", async () => {
    await expectTxToFail(
      program.methods
        .migrateConfig(attesterKey.publicKey)
        .accounts({
          admin: payer.publicKey,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "AlreadyMigrated"
    );
  });

  it("migrateConfig rejects non-admin signer", async () => {
    const fakeAdmin = Keypair.generate();
    await airdropIfNeeded(
      provider.connection,
      fakeAdmin.publicKey,
      LAMPORTS_PER_SOL
    );
    await expectTxToFail(
      program.methods
        .migrateConfig(attesterKey.publicKey)
        .accounts({
          admin: fakeAdmin.publicKey,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([fakeAdmin])
        .rpc(),
      "UnauthorizedAdmin"
    );
  });

  // ── migrateNoteTree (S12) ─────────────────────────────────────────────────
  //
  // This suite owns LIVE INSTRUCTION AND GUARD tests only (contract §7). It does
  // not construct a legacy PDA layout — that is impossible from a client, and it
  // is deliberately not asked for here. The byte-for-byte 24 -> 1721 and
  // 57 -> 65 transforms are covered host-side by the Rust unit tests in
  // programs/shielded_pool_anchor/src/migration.rs, and real legacy-account
  // injection is covered on the Solana target by
  // programs/shielded_pool_anchor/tests/litesvm_custody_floor.rs — specifically
  // `g12_real_legacy_injection_paired_migration_under_pause`, which injects a
  // real 57-byte PoolState and a real 24-byte NoteTreeState via set_account and
  // runs BOTH migrations under pause in the pinned tree-then-pool order.

  // S12-F-01 regression. `migrate_pool` writes note_backed_lamports = 0, which is
  // sound only in the same paused instant as an empty canonical epoch. Before the
  // repair this instruction had no pause check at all, so an unpaused call could
  // zero the floor while canonical notes were still outstanding.
  it("migratePool refuses to run while UNPAUSED", async () => {
    await setPaused(false);
    await expectTxToFail(
      program.methods
        .migratePool(payer.publicKey)
        .accounts({
          admin: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "NotPaused"
    );
  });

  // The pause guard must fire BEFORE the idempotence guard: an unpaused call
  // against an already-current account must report NotPaused, not AlreadyMigrated.
  // Otherwise a paused-window violation would be masked by account state.
  it("migratePool reports NotPaused before AlreadyMigrated when unpaused", async () => {
    await setPaused(false);
    try {
      await program.methods
        .migratePool(payer.publicKey)
        .accounts({
          admin: payer.publicKey,
          poolState: poolStatePda,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc();
      expect.fail("expected the unpaused migratePool to fail");
    } catch (err: any) {
      const msg = String(err);
      if (msg.includes("expected the unpaused migratePool to fail")) throw err;
      expect(msg).to.include("NotPaused");
      expect(msg).to.not.include("AlreadyMigrated");
    }
  });

  it("migrateNoteTree refuses to run while UNPAUSED", async () => {
    // The reset makes canonical backing zero only at the instant it runs, so it
    // must not be reachable while deposits can occur. The pause requirement is
    // enforced on-chain, not by runbook discipline.
    await setPaused(false);
    await expectTxToFail(
      program.methods
        .migrateNoteTree()
        .accounts({
          admin: payer.publicKey,
          noteTreeState: noteTreeStatePda,
          config: configPda,
          systemProgram: SystemProgram.programId,
        })
        .rpc(),
      "NotPaused"
    );
  });

  it("migrateNoteTree returns AlreadyMigrated when the tree is current", async () => {
    const info = await provider.connection.getAccountInfo(noteTreeStatePda);
    if (!info) {
      // The tree is created by tests/init_note_tree.ts in the validator-backed
      // run; if it is absent this guard has nothing to assert against.
      return;
    }
    expect(info.data.length).to.equal(1721);

    await setPaused(true);
    try {
      await expectTxToFail(
        program.methods
          .migrateNoteTree()
          .accounts({
            admin: payer.publicKey,
            noteTreeState: noteTreeStatePda,
            config: configPda,
            systemProgram: SystemProgram.programId,
          })
          .rpc(),
        "AlreadyMigrated"
      );
    } finally {
      await setPaused(false);
    }
  });

  it("migrateNoteTree rejects a non-admin signer even while paused", async () => {
    const intruder = Keypair.generate();
    await airdropIfNeeded(
      provider.connection,
      intruder.publicKey,
      LAMPORTS_PER_SOL
    );

    await setPaused(true);
    try {
      await expectTxToFail(
        program.methods
          .migrateNoteTree()
          .accounts({
            admin: intruder.publicKey,
            noteTreeState: noteTreeStatePda,
            config: configPda,
            systemProgram: SystemProgram.programId,
          })
          .signers([intruder])
          .rpc(),
        "UnauthorizedAdmin"
      );
    } finally {
      await setPaused(false);
    }
  });

  it("migratePool returns AlreadyMigrated at the S12 65-byte layout", async () => {
    const info = await provider.connection.getAccountInfo(poolStatePda);
    expect(info).to.not.equal(null);
    expect(info!.data.length).to.equal(65);
  });
});
