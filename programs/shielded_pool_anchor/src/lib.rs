use anchor_lang::prelude::*;

pub mod constants;
// Domain tag / adapter id registry — constants and tests only; not reachable
// from any instruction handler and intentionally not part of the public
// crate surface.
mod domain_tags;
pub mod errors;
pub mod instructions;
pub mod migration;
// S12: the ONLY on-chain Merkle construction. Canonical incremental frontier and
// node hashing for the program-maintained note tree (contract §1.3).
pub mod note_tree;
// PSR-1 Lite V1 relation / BIND encoding half (B07) — the six-node BIND fold,
// B12, B17/B18, slot padding and the active-prefix nullifier comparator. Pure
// calculators, no account or state definition and no public crate API. Since B12
// the canonical writer `psr1_transition` reaches it to recompute BIND on-chain.
mod psr1_bind;
// PSR-1 Lite V1 domain-1 registration and custody state (B12) — the singleton
// domain registration that is also the native-SOL reserve, and the pure effect
// arithmetic. Reached only by the B12 writer and the domain registry; private.
mod psr1_domain_state;
// PSR-1 Lite V1 contract-encoding mirror (B05) — pure integer/Fr mechanics,
// schedule normalization, clause validity with the pure output-slot classes,
// and the leaf/nullifier calculators. Same discipline as psr1_hfold and
// psr1_identity: no runtime behaviour, no account or state definition and no
// public crate API. The B12 writer imports only N_OUT from the B05 modules;
// they are otherwise reached only through the B07/B11 layers.
mod psr1_fr;
// PSR-1 Lite V1 commitment tree (B06) — pure in-memory frontier append math and
// index-bound membership derivation at d = 18. Same discipline as psr1_hfold and
// psr1_fr: no account or state definition and no public crate API. Reached at
// runtime only through the B11 storage layer's append door.
mod psr1_frontier;
// PSR-1 Lite V1 H_FOLD conformance target — cryptographic conformance only,
// same discipline as domain_tags and psr1_identity: no PSR semantics. Since B12
// it is the one H_FOLD kernel the canonical writer's recomputations run on.
mod psr1_hfold;
// PSR-1 Lite V1 contract-scoped identity registry — constants and tests only,
// same discipline as domain_tags: no hash construction. Since B12 the writer
// imports its version identifiers and slot-padding constants.
mod psr1_identity;
mod psr1_leaf;
mod psr1_schedule;
// PSR-1 Lite V1 program storage + PDA layer (B11) — the shard frontier with its
// root ring, the nullifier marker and the publication record, their seeds, the TID
// digest and pure storage transitions. Account LAYOUTS only. Since B12 they are
// reached by exactly two instructions: `psr1_init_shard` creates an empty frontier
// and `psr1_transition`, the one canonical writer, mutates them.
mod psr1_state;
mod psr1_validity;
pub mod state;
pub mod zk_hash;
pub mod zk_verifier;
pub mod zk_vk_withdraw_sol_v1;
// DEPOSIT_NOTE_BIND_V1 VK constants (S12) — consumed by
// zk_verifier::verify_deposit_note_bind_v1_proof. NON-PRODUCTION trusted setup.
pub mod zk_vk_deposit_note_bind_v1;
// PRIVATE_CLAIM_V1 VK constants (Stage 5B integrated, devnet-alpha only) —
// consumed by zk_verifier::verify_private_claim_v1_proof.
pub mod zk_vk_private_claim_v1;
// PSR1_RELATION_V1 VK constants (B10, devnet-only, single-contributor Phase 2) —
// PRIVATE, and consumed only by zk_verifier::verify_psr1_lite_v1_admitted_proof.
mod zk_vk_psr1_lite_v1;

use instructions::initialize_pool::*;
use instructions::initialize_config::*;
use instructions::update_verifier_config::*;
use instructions::withdraw::*;
use instructions::add_allowed_root::*;
use instructions::remove_allowed_root::*;
use instructions::set_root_submitter_authority::*;
use instructions::migrate_pool::*;
use instructions::migrate_config::*;
use instructions::migrate_note_tree::*;
use instructions::deposit::*;
use instructions::deposit_note::*;
use instructions::init_note_tree::*;
use instructions::withdraw_zk::*;
use instructions::private_claim::*;
use instructions::psr1_init_shard::*;
use instructions::psr1_domain_registry::*;
use instructions::psr1_transition::*;

use state::WithdrawIntent;

#[cfg(not(psr1_b15_devnet))] declare_id!("E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq"); #[cfg(psr1_b15_devnet)] declare_id!("6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA"); // B15 isolated devnet release only: built with RUSTFLAGS="--cfg psr1_b15_devnet"; one line so no later line number (and no default-build byte) moves

#[program]
pub mod shielded_pool_anchor {
    use super::*;

    pub fn initialize_pool(ctx: Context<InitializePool>) -> Result<()> {
        instructions::initialize_pool::handler(ctx)
    }

    pub fn initialize_config(
        ctx: Context<InitializeConfig>,
        attester_pubkey: Pubkey,
        verifier_pubkeys: Vec<Pubkey>,
        threshold: u8,
        chain_id: u64,
    ) -> Result<()> {
        instructions::initialize_config::handler(
            ctx,
            attester_pubkey,
            verifier_pubkeys,
            threshold,
            chain_id,
        )
    }

    pub fn update_verifier_config(
        ctx: Context<UpdateVerifierConfig>,
        new_threshold: u8,
        new_verifiers: Vec<Pubkey>,
        paused: bool,
    ) -> Result<()> {
        instructions::update_verifier_config::handler(
            ctx,
            new_threshold,
            new_verifiers,
            paused,
        )
    }

    pub fn withdraw(
        ctx: Context<Withdraw>,
        intent: WithdrawIntent,
        expiry_slot: u64,
    ) -> Result<()> {
        instructions::withdraw::handler(ctx, intent, expiry_slot)
    }

    pub fn add_allowed_root(ctx: Context<AddAllowedRoot>, root: [u8; 32]) -> Result<()> {
        instructions::add_allowed_root::handler(ctx, root)
    }

    pub fn remove_allowed_root(ctx: Context<RemoveAllowedRoot>, root: [u8; 32]) -> Result<()> {
        instructions::remove_allowed_root::handler(ctx, root)
    }

    pub fn set_root_submitter_authority(
        ctx: Context<SetRootSubmitterAuthority>,
        new_root_submitter: Pubkey,
    ) -> Result<()> {
        instructions::set_root_submitter_authority::handler(ctx, new_root_submitter)
    }

    pub fn migrate_pool(ctx: Context<MigratePool>, authority: Pubkey) -> Result<()> {
        instructions::migrate_pool::handler(ctx, authority)
    }

    pub fn migrate_config(ctx: Context<MigrateConfig>, attester_pubkey: Pubkey) -> Result<()> {
        instructions::migrate_config::handler(ctx, attester_pubkey)
    }

    // S12 — resize the note tree 24 -> 1721 and reset the canonical epoch.
    // Requires config.paused; see instructions::migrate_note_tree for why the
    // pause window is enforced on-chain rather than by runbook discipline.
    // DEVNET ONLY: pre-reset notes are not carried across.
    pub fn migrate_note_tree(ctx: Context<MigrateNoteTree>) -> Result<()> {
        instructions::migrate_note_tree::handler(ctx)
    }

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        instructions::deposit::handler(ctx, amount)
    }

    pub fn init_note_tree(ctx: Context<InitNoteTree>) -> Result<()> {
        instructions::init_note_tree::handler(ctx)
    }

    // S12 — one atomic value-bearing admission transition (contract §2.5).
    //
    // Verification of DEPOSIT_NOTE_BIND_V1 over exactly [commitment,
    // denomination] is MANDATORY: there is no legacy bypass, no second unbound
    // instruction, no Option<proof>, no config flag, no operator-selected VK and
    // no mock-verifier branch. The name is unchanged, so the Anchor
    // discriminator is unchanged and an outdated client sending the old 48-byte
    // payload fails closed at deserialization rather than being interpreted as a
    // valid unbound deposit.
    //
    // S12_DEPOSIT_ATOMICITY: SINGLE_INSTRUCTION_REQUIRED. No multi-instruction
    // or multi-transaction deposit split is authorized.
    pub fn deposit_note(
        ctx: Context<DepositNote>,
        proof_a: [u8; 64],
        proof_b: [u8; 128],
        proof_c: [u8; 64],
        commitment: [u8; 32],
        denomination: u64,
    ) -> Result<()> {
        instructions::deposit_note::handler(
            ctx,
            proof_a,
            proof_b,
            proof_c,
            commitment,
            denomination,
        )
    }

    pub fn withdraw_zk(
        ctx: Context<WithdrawZk>,
        proof_a: [u8; 64],
        proof_b: [u8; 128],
        proof_c: [u8; 64],
        root: [u8; 32],
        nullifier_hash: [u8; 32],
        denomination: u64,
        fee: u64,
        expiry_slot: u64,
        circuit_version: u64,
    ) -> Result<()> {
        instructions::withdraw_zk::handler(
            ctx,
            proof_a,
            proof_b,
            proof_c,
            root,
            nullifier_hash,
            denomination,
            fee,
            expiry_slot,
            circuit_version,
        )
    }

    // PRIVATE_CLAIM_V1 — Stage 5B verifier integration (devnet-alpha only).
    // Deterministic pre-verifier checks run first, then Groth16 verification
    // over exactly [claim_root, claim_nullifier, claim_intent_hash]; the
    // nullifier marker is consumed only after verifier success. Every failure
    // path returns before that single mutation (the failing transaction
    // reverts any marker init). A claim moves nothing: no transfer, pool
    // debit/credit, recipient, relayer, fee, or event.
    pub fn private_claim(
        ctx: Context<PrivateClaim>,
        proof_a: [u8; 64],
        proof_b: [u8; 128],
        proof_c: [u8; 64],
        claim_root: [u8; 32],
        claim_nullifier: [u8; 32],
        claim_intent_hash: [u8; 32],
        claim_context_commitment: [u8; 32],
        expiry_slot: u64,
        circuit_version: u64,
    ) -> Result<()> {
        instructions::private_claim::handler(
            ctx,
            proof_a,
            proof_b,
            proof_c,
            claim_root,
            claim_nullifier,
            claim_intent_hash,
            claim_context_commitment,
            expiry_slot,
            circuit_version,
        )
    }

    // PSR-1 Lite V1 B12. Provisioning and the domain registry are admin-gated and
    // write no commitment, nullifier, publication, liability or reserve lamport.
    pub fn psr1_init_shard(ctx: Context<Psr1InitShard>, shard_id: u64) -> Result<()> {
        instructions::psr1_init_shard::handler(ctx, shard_id)
    }

    pub fn psr1_init_domain(ctx: Context<Psr1InitDomain>) -> Result<()> {
        instructions::psr1_domain_registry::init_domain_handler(ctx)
    }

    pub fn psr1_set_domain_active(ctx: Context<Psr1SetDomainActive>, active: bool) -> Result<()> {
        instructions::psr1_domain_registry::set_domain_active_handler(ctx, active)
    }

    // THE canonical PSR writer: one atomic transition — reshape with optional native-SOL
    // DIRECT ADMIT and DIRECT SETTLE — proof-bound over [BIND] and effects-inclusive.
    #[allow(clippy::too_many_arguments)]
    pub fn psr1_transition(
        ctx: Context<Psr1Transition>,
        proof_a: [u8; 32],
        proof_b: [u8; 64],
        proof_c: [u8; 32],
        ephemeral_public: [u8; 32],
        w_lo: u64,
        w_hi: u64,
        admit_lamports: u64,
        settle_lamports: u64,
        inputs: Vec<Psr1InputArgs>,
        outputs: Vec<Psr1OutputArgs>,
    ) -> Result<()> {
        instructions::psr1_transition::handler(
            ctx,
            proof_a,
            proof_b,
            proof_c,
            ephemeral_public,
            w_lo,
            w_hi,
            admit_lamports,
            settle_lamports,
            inputs,
            outputs,
        )
    }
}