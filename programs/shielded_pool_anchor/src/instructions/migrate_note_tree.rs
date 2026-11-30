use anchor_lang::prelude::*;
use anchor_lang::system_program;

use crate::errors::ShieldedPoolError;
use crate::migration::{
    CURRENT_CONFIG_LEN, CURRENT_NOTE_TREE_LEN, LEGACY_CONFIG_LEN, PRE_S12_NOTE_TREE_LEN,
};
use crate::state::{NoteTreeState, VerifierConfig};

/// Resize the note tree account from the pre-S12 24-byte layout to the canonical
/// 1721-byte layout and reset the canonical epoch (contract §5.2 step 4).
///
/// Follows the established migration pattern of `migrate_pool` and
/// `migrate_config`: length-gated manual deserialization, admin rent top-up,
/// `resize`, byte rewrite.
#[derive(Accounts)]
pub struct MigrateNoteTree<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,

    /// CHECK: PDA ownership is verified via the seeds constraint. Data is in the
    /// pre-S12 24-byte layout, so deserialization is performed manually.
    #[account(
        mut,
        seeds = [b"note_tree"],
        bump,
    )]
    pub note_tree_state: UncheckedAccount<'info>,

    /// CHECK: PDA ownership is verified via the seeds constraint. `admin_authority`
    /// is read from bytes [8..40], valid for both the legacy and current layouts.
    #[account(
        seeds = [b"verifier_config"],
        bump,
    )]
    pub config: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

/// Reset and resize the canonical note tree.
///
/// ## Must run PAUSED, in one activation with `migrate_pool`
///
/// This instruction requires `config.paused`. The reset makes canonical backing
/// zero only at the instant it runs, so:
///
///   - if `migrate_pool` (which writes `B = 0`) ran while deposits were still
///     possible, a canonical liability created in between would be erased and the
///     committee could withdraw the value backing those omitted notes;
///   - if this reset ran while the old arbitrary-root withdrawal path was still
///     live, a `withdraw_zk` against an operator-submitted root could decrement a
///     zero counter.
///
/// The pause requirement enforced here is what removes both windows on-chain
/// rather than by runbook discipline. There is deliberately no unpaused path.
///
/// ## DEVNET ONLY — NOT A PRODUCTION MIGRATION MODEL
///
/// Pre-reset notes are not carried across. Old bearer-note semantics are
/// terminated for this devnet epoch; disposition is reconciled off-chain against
/// the pinned pre-reset snapshot and cutoff (contract §5.3). The new leaf index
/// zero belongs only to the new epoch: old and new `NoteDeposited` events both
/// begin at index zero and must never be replayed into one sequence.
pub fn handler(ctx: Context<MigrateNoteTree>) -> Result<()> {
    // ── Verify admin authorization and the pause window via config ────────────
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

        // admin_authority is at [8..40] in both the legacy and current layouts.
        let admin_authority = Pubkey::from(<[u8; 32]>::try_from(&config_data[8..40]).unwrap());
        require_keys_eq!(
            ctx.accounts.admin.key(),
            admin_authority,
            ShieldedPoolError::UnauthorizedAdmin
        );

        // `paused` sits at a different offset in the two layouts: [48] legacy,
        // [112] current. Read the right one rather than assuming.
        let paused_offset = if config_len == CURRENT_CONFIG_LEN { 112 } else { 48 };
        require!(
            config_data[paused_offset] != 0,
            ShieldedPoolError::NotPaused
        );
    } // config borrow dropped here

    let note_tree_state = &ctx.accounts.note_tree_state;

    // Copy bytes before any mutation; the RefCell borrow is released at end of let.
    let old_data: Vec<u8> = note_tree_state.data.borrow().to_vec();
    let old_len = old_data.len();

    if old_len == CURRENT_NOTE_TREE_LEN {
        return err!(ShieldedPoolError::AlreadyMigrated);
    }
    if old_len != PRE_S12_NOTE_TREE_LEN {
        return err!(ShieldedPoolError::UnexpectedAccountSize);
    }

    let old_leaf_count = u64::from_le_bytes(old_data[8..16].try_into().unwrap());

    let migrated = crate::migration::migrate_note_tree_bytes(&old_data)?;

    // Rent top-up: the admin covers the additional lamports the larger account
    // needs. 24 -> 1721 bytes is a substantial increase, so this is never a
    // no-op in practice.
    let rent = Rent::get()?;
    let required = rent.minimum_balance(NoteTreeState::LEN);
    let current = note_tree_state.lamports();
    let top_up = required.saturating_sub(current);

    if top_up > 0 {
        system_program::transfer(
            CpiContext::new(
                system_program::ID,
                system_program::Transfer {
                    from: ctx.accounts.admin.to_account_info(),
                    to: note_tree_state.to_account_info(),
                },
            ),
            top_up,
        )?;
    }

    note_tree_state.resize(NoteTreeState::LEN)?;

    note_tree_state.data.borrow_mut().copy_from_slice(&migrated);

    msg!(
        "migrate_note_tree: {} -> {} bytes, epoch reset (old leaf_count={} discarded), leaf_count=0",
        old_len,
        NoteTreeState::LEN,
        old_leaf_count,
    );
    msg!(
        "migrate_note_tree: DEVNET-ONLY reset — pre-reset notes are NOT carried across; \
         reconcile them off-chain against the pinned snapshot and cutoff"
    );

    Ok(())
}
