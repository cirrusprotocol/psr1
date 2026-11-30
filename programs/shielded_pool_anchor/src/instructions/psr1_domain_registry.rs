use anchor_lang::prelude::*;
use shielded_pool_interface::{psr1_domain_seed_key, PSR1_DOMAIN_REGISTRATION_SEED};

use crate::errors::ShieldedPoolError;
use crate::psr1_domain_state::{
    reserve_backing, Psr1DomainRegistration, Psr1EffectError, PSR1_V1_NATIVE_SOL_DOMAIN_ID,
};
use crate::state::VerifierConfig;

// PSR-1 Lite V1 B12 — the domain-1 registry lifecycle (DR §11.2).
//
//   psr1_init_domain        T1  L0 -> L1   create the singleton registration, which IS the
//                                          domain's exclusive native-SOL reserve
//   psr1_set_domain_active  T2  L1 -> L2   deactivate: effect legs refused, reshape kept
//                           T3  L2 -> L1   reactivate, re-verifying solvency
//
// Admin-gated by `VerifierConfig.admin_authority`. The admin may CREATE the registration
// and flip `active`; it has no authority over the reserve's lamports, the liability, B16,
// the domain id or the bump, and neither instruction moves a lamport of the reserve or
// writes the liability. Neither consults `paused`, so an operator can always deactivate.
// There is no data-update (T4) path, no close and no re-registration.

#[derive(Accounts)]
pub struct Psr1InitDomain<'info> {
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
        space = Psr1DomainRegistration::LEN,
        seeds = [PSR1_DOMAIN_REGISTRATION_SEED, &psr1_domain_seed_key(PSR1_V1_NATIVE_SOL_DOMAIN_ID)],
        bump,
    )]
    pub domain_registration: Box<Account<'info, Psr1DomainRegistration>>,

    pub system_program: Program<'info, System>,
}

pub fn init_domain_handler(ctx: Context<Psr1InitDomain>) -> Result<()> {
    require_keys_eq!(
        ctx.accounts.admin.key(),
        ctx.accounts.config.admin_authority,
        ShieldedPoolError::UnauthorizedAdmin
    );
    **ctx.accounts.domain_registration =
        Psr1DomainRegistration::initial(ctx.bumps.domain_registration);
    require!(
        ctx.accounts.domain_registration.conforms(ctx.program_id),
        ShieldedPoolError::Psr1InternalInvariant
    );
    Ok(())
}

#[derive(Accounts)]
pub struct Psr1SetDomainActive<'info> {
    pub admin: Signer<'info>,

    #[account(
        seeds = [b"verifier_config"],
        bump = config.bump,
    )]
    pub config: Box<Account<'info, VerifierConfig>>,

    #[account(
        mut,
        seeds = [PSR1_DOMAIN_REGISTRATION_SEED, &psr1_domain_seed_key(PSR1_V1_NATIVE_SOL_DOMAIN_ID)],
        bump = domain_registration.bump(),
    )]
    pub domain_registration: Box<Account<'info, Psr1DomainRegistration>>,
}

pub fn set_domain_active_handler(ctx: Context<Psr1SetDomainActive>, active: bool) -> Result<()> {
    require_keys_eq!(
        ctx.accounts.admin.key(),
        ctx.accounts.config.admin_authority,
        ShieldedPoolError::UnauthorizedAdmin
    );
    let registration = &ctx.accounts.domain_registration;
    require!(
        registration.conforms(ctx.program_id),
        ShieldedPoolError::Psr1DomainRegistrationNonconforming
    );
    require!(
        registration.active() != active,
        ShieldedPoolError::Psr1DomainStatusUnchanged
    );
    if active {
        // T3 re-verifies solvency: Reserve* >= L. Read only; nothing here writes either.
        let rent_floor = Rent::get()?.minimum_balance(Psr1DomainRegistration::LEN);
        let backing = reserve_backing(registration.to_account_info().lamports(), rent_floor)
            .map_err(|_: Psr1EffectError| error!(ShieldedPoolError::Psr1ReserveInvariantViolated))?;
        require!(
            backing >= registration.liability(),
            ShieldedPoolError::Psr1ReserveInvariantViolated
        );
    }
    ctx.accounts.domain_registration.set_active(active);
    Ok(())
}
