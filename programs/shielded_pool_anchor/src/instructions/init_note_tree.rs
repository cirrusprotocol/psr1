use anchor_lang::prelude::*;

use crate::errors::ShieldedPoolError;
use crate::note_tree;
use crate::state::{NoteTreeState, VerifierConfig, NOTE_TREE_DEPTH, NOTE_TREE_ROOT_WINDOW};

#[derive(Accounts)]
pub struct InitNoteTree<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,

    #[account(
        seeds = [b"verifier_config"],
        bump = config.bump,
    )]
    pub config: Account<'info, VerifierConfig>,

    #[account(
        init,
        payer = admin,
        space = NoteTreeState::LEN,
        seeds = [b"note_tree"],
        bump
    )]
    // Boxed for the same reason as in `deposit_note` and `withdraw_zk`: the
    // deserialized NoteTreeState is ~1704 bytes, and on the `init` path it is
    // Anchor's generated `try_accounts` frame that overflows the 4KB SBF limit.
    pub note_tree_state: Box<Account<'info, NoteTreeState>>,

    pub system_program: Program<'info, System>,
}

/// Initialize a fresh canonical note tree.
///
/// S12 (contract §1.3) adds the frontier, the root ring and the current root.
/// The tree starts EMPTY:
///
///   filled_subtrees   = EMPTY_SUBTREES[0..20]
///   recent_roots      = all zero
///   recent_roots_index = 0
///   current_root      = EMPTY_SUBTREES[20]
///
/// The all-zero ring is deliberate and safe: `withdraw_zk` rejects the zero root
/// outright and also requires `leaf_count > 0`, so an unwritten ring slot can
/// never satisfy the root-membership test. A root becomes acceptable only once
/// `deposit_note` has computed and written one.
pub fn handler(ctx: Context<InitNoteTree>) -> Result<()> {
    require!(
        ctx.accounts.admin.key() == ctx.accounts.config.admin_authority,
        ShieldedPoolError::UnauthorizedAdmin
    );

    let tree = &mut ctx.accounts.note_tree_state;
    tree.leaf_count = 0;
    tree.tree_depth = NOTE_TREE_DEPTH;
    tree.bump = ctx.bumps.note_tree_state;
    tree.padding = [0u8; 6];
    tree.filled_subtrees = note_tree::initial_filled_subtrees();
    tree.recent_roots = [[0u8; 32]; NOTE_TREE_ROOT_WINDOW];
    tree.recent_roots_index = 0;
    tree.current_root = note_tree::empty_tree_root();

    msg!(
        "init_note_tree: depth={}, pda={}, empty_root set, ring empty",
        NOTE_TREE_DEPTH,
        ctx.accounts.note_tree_state.key()
    );

    Ok(())
}
