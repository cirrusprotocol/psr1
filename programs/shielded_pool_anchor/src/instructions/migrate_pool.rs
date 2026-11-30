use anchor_lang::prelude::*;
use anchor_lang::system_program;

use crate::errors::ShieldedPoolError;
use crate::migration::{
    CURRENT_CONFIG_LEN, CURRENT_POOL_LEN, LEGACY_CONFIG_LEN, LEGACY_POOL_LEN,
    PRE_S12_POOL_LEN,
};
use crate::state::{PoolState, VerifierConfig};

#[derive(Accounts)]
pub struct MigratePool<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,

    /// CHECK: PDA ownership is verified via seeds constraint.
    /// Data may be in legacy 17-byte layout; deserialization is performed manually.
    #[account(
        mut,
        seeds = [b"pool_state"],
        bump,
    )]
    pub pool_state: UncheckedAccount<'info>,

    /// CHECK: PDA ownership is verified via seeds constraint.
    /// Admin authority is read from bytes [8..40], valid for both legacy and current layouts.
    #[account(
        seeds = [b"verifier_config"],
        bump,
    )]
    pub config: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

/// Migrate the pool account to the current layout.
///
/// For the S12 57 -> 65 step this appends `note_backed_lamports = 0`. That zero
/// is sound ONLY in the same paused activation as `migrate_note_tree`, which
/// resets the canonical note epoch to empty (contract §5.2). Running this while
/// canonical notes are outstanding would erase real backing liability.
///
/// **`config.paused` is REQUIRED and enforced below** (error `NotPaused`), before
/// any mutation, on every accepted input layout. `migrate_note_tree` must run
/// FIRST in the same paused window; the operational sequence, its pause window
/// and its verification steps are pinned in docs/DEVNET_UPGRADE_RUNBOOK.md and
/// executed in that order by scripts/ops/migrate_devnet.ts.
pub fn handler(ctx: Context<MigratePool>, authority: Pubkey) -> Result<()> {
    // ── Verify admin authorization via config ─────────────────────────────────
    {
        let config_data = ctx.accounts.config.data.borrow();
        let config_len = config_data.len();

        require!(
            config_len == LEGACY_CONFIG_LEN || config_len == CURRENT_CONFIG_LEN,
            ShieldedPoolError::UnexpectedAccountSize
        );
        require!(
            &config_data[0..8] == VerifierConfig::DISCRIMINATOR,
            ShieldedPoolError::InvalidAccountData
        );
        // admin_authority is at [8..40] in both legacy (311-byte) and current (667-byte) layouts.
        let admin_authority =
            Pubkey::from(<[u8; 32]>::try_from(&config_data[8..40]).unwrap());
        require_keys_eq!(
            ctx.accounts.admin.key(),
            admin_authority,
            ShieldedPoolError::UnauthorizedAdmin
        );

        // ── Pause is MANDATORY before any mutation (contract §5.2) ────────────
        //
        // This migration writes `note_backed_lamports = 0`. That zero is sound
        // ONLY in the same paused instant as an empty canonical note epoch.
        // Without the pause, an unpaused invocation after the combined binary is
        // deployed makes the committee path usable against a newly zero floor
        // while canonical notes are still outstanding — the committee could then
        // withdraw the lamports backing those notes, and a later `withdraw_zk`
        // would underflow `B` and fail closed for an honest depositor.
        //
        // Admin authorization does NOT make that safe: the hazard is accidental
        // or out-of-order zeroing by the legitimate admin, which is exactly the
        // mixed-activation window the combined S12 unit exists to prevent. The
        // pause must span the whole activation, so it is enforced on-chain here
        // rather than left to operator discipline.
        //
        // `paused` sits at a different offset in the two layouts: [48] legacy,
        // [112] current. Read the right one rather than assuming. Same
        // layout-aware read as `migrate_note_tree`.
        let paused_offset = if config_len == CURRENT_CONFIG_LEN { 112 } else { 48 };
        require!(
            config_data[paused_offset] != 0,
            ShieldedPoolError::NotPaused
        );
    } // config borrow dropped here

    let pool_state = &ctx.accounts.pool_state;

    // Copy bytes before any mutation; RefCell borrow is released at end of let.
    let old_data: Vec<u8> = pool_state.data.borrow().to_vec();
    let old_len = old_data.len();

    if old_len == CURRENT_POOL_LEN {
        return err!(ShieldedPoolError::AlreadyMigrated);
    }
    // Two accepted input layouts: the v1.6.3 17-byte account, and the pre-S12
    // 57-byte account that the S12 activation appends `note_backed_lamports` to.
    if old_len != LEGACY_POOL_LEN && old_len != PRE_S12_POOL_LEN {
        return err!(ShieldedPoolError::UnexpectedAccountSize);
    }

    let migrated = crate::migration::migrate_pool_bytes(
        &old_data,
        authority,
        ctx.bumps.pool_state,
    )?;

    // Rent top-up: admin covers any additional lamports required by the larger account.
    let rent = Rent::get()?;
    let required = rent.minimum_balance(PoolState::LEN);
    let current = pool_state.lamports();
    let top_up = required.saturating_sub(current);

    if top_up > 0 {
        system_program::transfer(
            CpiContext::new(
                system_program::ID,
                system_program::Transfer {
                    from: ctx.accounts.admin.to_account_info(),
                    to: pool_state.to_account_info(),
                },
            ),
            top_up,
        )?;
    }

    pool_state.resize(PoolState::LEN)?;

    pool_state.data.borrow_mut().copy_from_slice(&migrated);

    msg!(
        "migrate_pool: {} → {} bytes, authority={}",
        old_len,
        PoolState::LEN,
        authority,
    );

    Ok(())
}
