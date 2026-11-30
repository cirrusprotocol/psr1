use anchor_lang::prelude::*;
use shielded_pool_interface::{psr1_shard_seed_key, PSR1_SHARD_FRONTIER_SEED};

use crate::errors::ShieldedPoolError;
use crate::psr1_state::{Psr1ShardFrontier, Psr1StorageError};
use crate::state::VerifierConfig;

// PSR-1 Lite V1 B12 — admin-gated shard provisioning.
//
// Creates exactly ONE empty shard frontier at its canonical PDA through Anchor
// `init` (canonical bump, prefund-safe top-up / allocate / assign) and writes the
// B11 empty state `Psr1ShardFrontier::initial`. It writes no commitment, marker,
// record, liability or reserve: provisioning is not a writer of PSR state. A second
// call for the same shard fails inside `init` with the account unchanged; there is
// no re-provision, reset or teardown path. `paused` is not consulted.

#[derive(Accounts)]
#[instruction(shard_id: u64)]
pub struct Psr1InitShard<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,

    #[account(
        seeds = [b"verifier_config"],
        bump = config.bump,
    )]
    pub config: Box<Account<'info, VerifierConfig>>,

    #[account(
        init,
        payer = admin,
        space = Psr1ShardFrontier::LEN,
        seeds = [PSR1_SHARD_FRONTIER_SEED, &psr1_shard_seed_key(shard_id)],
        bump,
    )]
    pub frontier: Box<Account<'info, Psr1ShardFrontier>>,

    pub system_program: Program<'info, System>,
}

pub fn handler(ctx: Context<Psr1InitShard>, shard_id: u64) -> Result<()> {
    require_keys_eq!(
        ctx.accounts.admin.key(),
        ctx.accounts.config.admin_authority,
        ShieldedPoolError::UnauthorizedAdmin
    );

    let initial = Psr1ShardFrontier::initial(ctx.program_id, shard_id).map_err(|e| match e {
        Psr1StorageError::ShardIdZero => error!(ShieldedPoolError::Psr1ShardIdZero),
        _ => error!(ShieldedPoolError::Psr1InternalInvariant),
    })?;
    // The stored bump is the one `initial` derived; it must be the one `init` used.
    require!(
        initial.bump() == ctx.bumps.frontier,
        ShieldedPoolError::Psr1InternalInvariant
    );
    **ctx.accounts.frontier = initial;
    Ok(())
}
