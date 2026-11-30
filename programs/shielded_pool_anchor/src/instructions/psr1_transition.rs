use anchor_lang::prelude::*;
use anchor_lang::solana_program::{program::invoke_signed, system_instruction};
use anchor_lang::system_program::{allocate, assign, transfer, Allocate, Assign, Transfer};
use shielded_pool_interface::{PSR1_NULLIFIER_MARKER_SEED, PSR1_PUBLICATION_RECORD_SEED};

use crate::constants::is_canonical_fr;
use crate::errors::ShieldedPoolError;
use crate::psr1_bind::{
    psr1_v1_b12, psr1_v1_b17, psr1_v1_b18, psr1_v1_bind,
    psr1_v1_nullifier_prefix_strictly_ascending, Psr1BindDomainLeg, Psr1BindError,
    Psr1BindInput, Psr1BindInputSlot, Psr1BindOutputSlot, PSR1_V1_N_IN,
    PSR1_V1_SEL_ACCOUNT_SET, PSR1_V1_SEL_EFFECT_COMMIT,
};
use crate::psr1_domain_state::{
    b18_declared_account_halves, measure_admit, measure_settle, next_liability,
    psr1_domain_registration_address, reserve_backing, settle_admissible, solvent,
    Psr1DomainRegistration, Psr1EffectError,
};
use crate::psr1_hfold::u64_to_be32;
use crate::psr1_identity::{
    CONST_PSR1_V1_SLOT_PAD_COMMITMENT, CONST_PSR1_V1_SLOT_PAD_NULLIFIER,
    ID_PSR1_CONTRACT_ENCODING_VERSION_V1, ID_PSR1_RELATION_ENCODING_VERSION_V1,
};
use crate::psr1_state::{
    psr1_nullifier_marker_address, psr1_publication_record_address, psr1_v1_tid,
    Psr1NullifierMarker, Psr1PublicationRecord, Psr1ShardFrontier, Psr1StorageError,
    Psr1V1DeliveryPayload, PSR1_V1_PAYLOAD_COMPONENT_COUNT, PSR1_V1_ROOT_RING_LEN,
};
use crate::psr1_validity::output_class::PSR1_V1_N_OUT;
use crate::state::VerifierConfig;
use crate::zk_verifier::{
    admit_psr1_lite_v1_compressed_proof, verify_psr1_lite_v1_admitted_proof,
    Psr1LiteV1AdmittedProof, PSR1_LITE_V1_PUBLIC_INPUT_COUNT,
};

// PSR-1 Lite V1 B12 — THE canonical PSR writer.
//
// Authority: the repaired B12 runtime-writer implementation contract (sha256
// 56426502…21cf7) as amended by the B12 compressed-proof canonicality repair
// (sha256 4cf89126…e781), by the B12 B01 contract amendment (sha256
// 9e7c2419…78cd9; §19.1 settlement synchronization) and by its repair
// record (sha256 da45a8a2…8e18e9; P3.9).
//
// One atomic transition: RESHAPE, with an optional native-SOL DIRECT ADMIT and an
// optional DIRECT SETTLE for domain 1. There is no independent admit, settle, publish or
// effect instruction. ONE schedule, no alternative:
//
//   P0  Anchor: discriminator, Borsh args, typed accounts, config seeds, duplicate-mutable
//   PT  compressed proof admission: decode once, canonical round trip K(D(w)) == w
//   P1  shape: paused, counts, optional-account presence, remaining accounts, window
//   P2  canonical: E, nullifiers (strictly ascending), commitments, payloads, root indices
//   P3  reads: destination, sources and roots, capacity, TID + record, markers,
//       registration, depositor, recipient — every replay refusal precedes every effect;
//       P3.9 last: the declared System Program key, before any CPI or lamport move
//   P4  effects, TENTATIVE: ADMIT (one System transfer) then SETTLE (one direct debit),
//       each executed, reloaded and measured exactly once; L' and solvency in memory
//   P5  B18 over the accounts actually passed, then B17 over the measured amounts
//   P6  BIND (27 leaves), then Groth16 over [BIND] on the PT-admitted proof
//   P7  persistent: record, markers, frontier append, liability, event
//
// Every persistent PSR write happens only after Groth16 accepts. Any later failure —
// including a failure of a sibling instruction — reverts the whole transaction, the
// tentative lamport movements included. A transport refusal at PT happens before any
// check, CPI or lamport move.
//
// The event is emitted at the writer's own success point. Logs of a transaction that
// later fails may still show it, so log presence is not acceptance: consumers must
// require a successful transaction status. Account state is authoritative.

/// Leaf B03, the deployment identity: SHA-256("cirrus:psr1-lite-v1:b03:deployment-identity:v1"
/// ‖ program id ‖ verifier-config PDA) with byte 0 masked by 0x1f. Compiled, never
/// caller-supplied, never recomputed per transition; BIND and TID read this one value.
pub(crate) const PSR1_V1_B03_DEPLOYMENT_IDENTITY: [u8; 32] = if cfg!(psr1_b15_devnet) { [0x13, 0xe9, 0xbe, 0x7b, 0xce, 0x3a, 0x41, 0xdc, 0xb2, 0x93, 0x73, 0x33, 0xed, 0xaf, 0x90, 0x41, 0x3e, 0x25, 0xb1, 0x86, 0x49, 0xe8, 0xa6, 0x07, 0xe4, 0xec, 0x26, 0xe5, 0xde, 0xea, 0x91, 0x86] } else { [
    0x19, 0xe7, 0xb5, 0xde, 0x0b, 0x33, 0xb1, 0x91, 0x5e, 0x94, 0xd2, 0x0a, 0x59, 0xe8, 0x23, 0xd1,
    0xa5, 0x72, 0x8d, 0x6e, 0xe9, 0x94, 0x05, 0x93, 0x17, 0x77, 0x15, 0x4e, 0x51, 0x6d, 0x7d, 0x9f,
] }; // B15: the cfg branch is B03 of 6qcz2tDj…3PvA, rederived from crate::ID by bd_01 under the cfg

/// One consumed input: the ring slot of the proved root in its source shard, and NF.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Psr1InputArgs {
    pub root_index: u8,
    pub nullifier: [u8; 32],
}

/// One positive output: its commitment and the six transported components in selector
/// order 0, 1, 2, 3, 4, 6.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Psr1OutputArgs {
    pub commitment: [u8; 32],
    pub payload: [[u8; 32]; PSR1_V1_PAYLOAD_COMPONENT_COUNT],
}

/// Emitted once, at the writer's success point (P7.5). Carries no NF, TID, E, payload or
/// key. Presence in logs is not durable success; see the module comment.
#[event]
pub struct Psr1TransitionAccepted {
    pub destination_shard_id: u64,
    pub first_leaf_index: u32,
    pub inserted_count: u8,
    pub post_root: Option<[u8; 32]>,
    pub admit_lamports: u64,
    pub settle_lamports: u64,
}

#[derive(Accounts)]
pub struct Psr1Transition<'info> {
    /// Funds the transaction fee and the rent of the record and markers created in P7.
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        seeds = [b"verifier_config"],
        bump = config.bump,
    )]
    pub config: Box<Account<'info, VerifierConfig>>,

    /// The destination shard: B21 is its stored id. Authenticated by the canonical PDA of
    /// that id in P3.1; the only frontier the writer mutates.
    #[account(mut)]
    pub destination_frontier: Box<Account<'info, Psr1ShardFrontier>>,

    /// CHECK: present iff at least one input is consumed. P3.2 accepts exactly the
    /// destination itself, or a program-owned shard frontier at the canonical PDA of its
    /// stored id; B05a is that id and B05b the ring entry at the input's root index.
    pub source_frontier_1: Option<UncheckedAccount<'info>>,

    /// CHECK: present iff two inputs are consumed; authenticated as `source_frontier_1`.
    pub source_frontier_2: Option<UncheckedAccount<'info>>,

    /// CHECK: present iff at least one input is consumed. Must be the canonical marker PDA
    /// of nullifier 1 (P3.5); created only in P7.2, after verification.
    #[account(mut)]
    pub nullifier_marker_1: Option<UncheckedAccount<'info>>,

    /// CHECK: present iff two inputs are consumed; the canonical marker PDA of nullifier 2.
    #[account(mut)]
    pub nullifier_marker_2: Option<UncheckedAccount<'info>>,

    /// CHECK: must be the canonical record PDA of TID = H_FOLD(15, B03, E) (P3.4); created
    /// only in P7.1, after verification.
    #[account(mut)]
    pub publication_record: UncheckedAccount<'info>,

    /// The domain-1 registration, which is the domain's exclusive reserve. Present iff an
    /// effect leg exists (A > 0 or S > 0); canonical address, conformance and status are
    /// checked in P3.6.
    #[account(mut)]
    pub domain_registration: Option<Box<Account<'info, Psr1DomainRegistration>>>,

    /// Present iff A > 0: the System-owned funding signer whose lamports are admitted.
    #[account(mut)]
    pub depositor: Option<Signer<'info>>,

    /// CHECK: present iff S > 0: the non-executable account credited with S. Bound in B18;
    /// alias rules in P3.8.
    #[account(mut)]
    pub recipient: Option<UncheckedAccount<'info>>,

    pub system_program: Program<'info, System>,
}

#[allow(clippy::too_many_arguments)]
pub fn handler(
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
    // ── PT: canonical compressed-proof admission, the first action ───────────
    let admitted = Box::new(admit_psr1_lite_v1_compressed_proof(&proof_a, &proof_b, &proof_c)?);

    // ── P1: shape ─────────────────────────────────────────────────────────────
    let presence = Psr1AccountPresence::of(&ctx);
    psr1_check_p1(
        ctx.accounts.config.paused,
        inputs.len(),
        outputs.len(),
        &presence,
        admit_lamports,
        settle_lamports,
        w_lo,
        w_hi,
        Clock::get()?.slot,
    )?;

    // ── P2: canonical transported values ─────────────────────────────────────
    psr1_check_p2(&ephemeral_public, &inputs, &outputs)?;

    // ── P3: authenticated reads, replay classification, effect accounts ──────
    let b03 = PSR1_V1_B03_DEPLOYMENT_IDENTITY;
    let reads = psr1_read_p3(
        ctx.accounts,
        ctx.program_id,
        &b03,
        &ephemeral_public,
        &inputs,
        outputs.len(),
        admit_lamports,
        settle_lamports,
    )?;

    // ── P3.9: the declared System Program, unconditionally, before P4 ────────
    // Anchor's `Program<System>` checks executability only (the System id is the default
    // key), so the identity is checked here, before ADMIT, SETTLE, any CPI, the proof and
    // any persistent write.
    require_keys_eq!(
        ctx.accounts.system_program.key(),
        anchor_lang::system_program::ID,
        anchor_lang::error::ErrorCode::InvalidProgramId
    );

    // ── P4: tentative effects, each executed, reloaded and measured once ─────
    let measured = psr1_execute_p4(ctx.accounts, admit_lamports, settle_lamports)?;

    // ── P5 + P6: B18, B17, BIND and Groth16 over the admitted proof ──────────
    let view = Psr1StatementView {
        b03,
        chain_id: ctx.accounts.config.chain_id,
        ephemeral_public,
        w_lo,
        w_hi,
        destination_shard_id: reads.destination_shard_id,
        sources: reads.sources,
        inputs: &inputs,
        outputs: &outputs,
        effect: psr1_effect_view(ctx.accounts, admit_lamports, settle_lamports, &measured),
    };
    psr1_verify_p6(&admitted, &view)?;

    // ── P7: permanent PSR state, only after the proof is accepted ────────────
    psr1_persist_p7(
        ctx.accounts,
        ctx.program_id,
        &reads,
        &ephemeral_public,
        &inputs,
        &outputs,
        &measured,
        admit_lamports,
        settle_lamports,
    )
}

// ===========================================================================
// P1 — shape
// ===========================================================================

/// Which optional accounts Anchor resolved as present, and whether any remaining account
/// was supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Psr1AccountPresence {
    pub(crate) source_1: bool,
    pub(crate) source_2: bool,
    pub(crate) marker_1: bool,
    pub(crate) marker_2: bool,
    pub(crate) registration: bool,
    pub(crate) depositor: bool,
    pub(crate) recipient: bool,
    pub(crate) remaining_empty: bool,
}

impl Psr1AccountPresence {
    fn of(ctx: &Context<Psr1Transition>) -> Self {
        Psr1AccountPresence {
            source_1: ctx.accounts.source_frontier_1.is_some(),
            source_2: ctx.accounts.source_frontier_2.is_some(),
            marker_1: ctx.accounts.nullifier_marker_1.is_some(),
            marker_2: ctx.accounts.nullifier_marker_2.is_some(),
            registration: ctx.accounts.domain_registration.is_some(),
            depositor: ctx.accounts.depositor.is_some(),
            recipient: ctx.accounts.recipient.is_some(),
            remaining_empty: ctx.remaining_accounts.is_empty(),
        }
    }
}

/// P1.1–P1.8 in pinned order. `n_domain_active` is DERIVED as `A > 0 or S > 0`, the
/// circuit's own definition of B14, so no count can disagree with the amounts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn psr1_check_p1(
    paused: bool,
    n_in: usize,
    n_out: usize,
    presence: &Psr1AccountPresence,
    admit_lamports: u64,
    settle_lamports: u64,
    w_lo: u64,
    w_hi: u64,
    slot: u64,
) -> Result<()> {
    require!(!paused, ShieldedPoolError::Paused);
    require!(n_in <= PSR1_V1_N_IN, ShieldedPoolError::Psr1InputCountExceeded);
    require!(n_out <= PSR1_V1_N_OUT, ShieldedPoolError::Psr1OutputCountExceeded);
    require!(
        presence.source_1 == (n_in > 0)
            && presence.marker_1 == (n_in > 0)
            && presence.source_2 == (n_in > 1)
            && presence.marker_2 == (n_in > 1),
        ShieldedPoolError::Psr1AccountShapeMismatch
    );
    let act = admit_lamports > 0 || settle_lamports > 0;
    require!(
        presence.registration == act
            && presence.depositor == (admit_lamports > 0)
            && presence.recipient == (settle_lamports > 0)
            && presence.remaining_empty,
        ShieldedPoolError::Psr1AccountShapeMismatch
    );
    require!(w_lo <= w_hi, ShieldedPoolError::Psr1WindowInverted);
    require!(w_lo <= slot, ShieldedPoolError::Psr1WindowNotOpen);
    require!(slot <= w_hi, ShieldedPoolError::Psr1WindowExpired);
    Ok(())
}

// ===========================================================================
// P2 — canonical transported values
// ===========================================================================

fn pad_nullifier() -> [u8; 32] {
    u64_to_be32(CONST_PSR1_V1_SLOT_PAD_NULLIFIER)
}

fn pad_commitment() -> [u8; 32] {
    u64_to_be32(CONST_PSR1_V1_SLOT_PAD_COMMITMENT)
}

/// P2.1–P2.7 in pinned order. Every transported Fr is refused at or above r, never
/// reduced; the slot-padding constants never stand in for an active value.
pub(crate) fn psr1_check_p2(
    ephemeral_public: &[u8; 32],
    inputs: &[Psr1InputArgs],
    outputs: &[Psr1OutputArgs],
) -> Result<()> {
    require!(
        is_canonical_fr(ephemeral_public),
        ShieldedPoolError::Psr1NonCanonicalEphemeral
    );
    require!(*ephemeral_public != [0u8; 32], ShieldedPoolError::Psr1ZeroEphemeral);
    let pad_nf = pad_nullifier();
    for input in inputs {
        require!(
            is_canonical_fr(&input.nullifier),
            ShieldedPoolError::Psr1NonCanonicalNullifier
        );
        require!(
            input.nullifier != pad_nf,
            ShieldedPoolError::Psr1PadNullifierAsActive
        );
    }
    let mut slots = [pad_nf; PSR1_V1_N_IN];
    for (slot, input) in slots.iter_mut().zip(inputs.iter()) {
        *slot = input.nullifier;
    }
    psr1_v1_nullifier_prefix_strictly_ascending(&slots, inputs.len()).map_err(|e| match e {
        Psr1BindError::P2ActivePrefixNotStrictlyAscending => {
            error!(ShieldedPoolError::Psr1NullifiersNotStrictlyAscending)
        }
        Psr1BindError::PadNullifierAsActive => error!(ShieldedPoolError::Psr1PadNullifierAsActive),
        Psr1BindError::NonCanonicalFr => error!(ShieldedPoolError::Psr1NonCanonicalNullifier),
        _ => error!(ShieldedPoolError::Psr1InputCountExceeded),
    })?;
    let pad_c = pad_commitment();
    for output in outputs {
        require!(
            is_canonical_fr(&output.commitment),
            ShieldedPoolError::Psr1NonCanonicalCommitment
        );
        require!(
            output.commitment != pad_c,
            ShieldedPoolError::Psr1PadCommitmentAsActive
        );
    }
    for output in outputs {
        for component in output.payload.iter() {
            require!(
                is_canonical_fr(component),
                ShieldedPoolError::Psr1NonCanonicalPayload
            );
        }
    }
    for input in inputs {
        require!(
            (input.root_index as usize) < PSR1_V1_ROOT_RING_LEN,
            ShieldedPoolError::Psr1RootIndexOutOfRange
        );
    }
    Ok(())
}

// ===========================================================================
// P3 — authenticated reads, replay classification, effect accounts
// ===========================================================================

/// A consumed input's proved root context: B05a (the source's stored shard id) and B05b
/// (the source ring's entry at the input's root index).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Psr1SourceView {
    pub(crate) shard_id: u64,
    pub(crate) root: [u8; 32],
}

/// Everything P3 established that later phases consume.
struct Psr1Reads {
    destination_shard_id: u64,
    sources: [Option<Psr1SourceView>; PSR1_V1_N_IN],
    tid: [u8; 32],
    record_bump: u8,
    marker_bumps: [Option<u8>; PSR1_V1_N_IN],
}

/// `TID = H_FOLD(15, B03, E)` with the B11 storage refusals mapped (§21).
pub(crate) fn psr1_transition_id(b03: &[u8; 32], ephemeral_public: &[u8; 32]) -> Result<[u8; 32]> {
    psr1_v1_tid(b03, ephemeral_public).map_err(|e| psr1_storage_error(e, Psr1KeyClass::Tid))
}

/// Replay-target classification at an independently derived canonical address (§19.2).
/// Program-owned (initialized OR malformed) is the class's replay refusal and is never
/// repaired; System-owned with zero data is creatable whatever its lamports; anything
/// else is refused. No rule here looks at lamports.
fn psr1_classify_target(
    target: &AccountInfo,
    payer: &Pubkey,
    program_id: &Pubkey,
    replay: ShieldedPoolError,
) -> Result<()> {
    if target.owner == program_id {
        return Err(error!(replay));
    }
    require!(
        *target.owner == anchor_lang::system_program::ID && target.data_is_empty(),
        ShieldedPoolError::Psr1TargetAccountInvalid
    );
    require_keys_neq!(*target.key, *payer, ShieldedPoolError::Psr1TargetAccountInvalid);
    Ok(())
}

/// P3.2 for one source. The destination alias reads the in-memory destination; any other
/// account must be a program-owned shard frontier at the canonical PDA of its stored id.
fn psr1_source_view(
    frontier: &Psr1ShardFrontier,
    root_index: u8,
) -> Result<Psr1SourceView> {
    let root = frontier.ring().entries()[root_index as usize];
    require!(root != [0u8; 32], ShieldedPoolError::Psr1RootNotRetained);
    Ok(Psr1SourceView {
        shard_id: frontier.shard_id(),
        root,
    })
}

#[inline(never)]
fn psr1_load_source(program_id: &Pubkey, source: &AccountInfo) -> Result<Box<Psr1ShardFrontier>> {
    require_keys_eq!(
        *source.owner,
        *program_id,
        ShieldedPoolError::Psr1SourceFrontierInvalid
    );
    let frontier = {
        let data = source.try_borrow_data()?;
        Box::new(
            Psr1ShardFrontier::try_deserialize(&mut &data[..])
                .map_err(|_| error!(ShieldedPoolError::Psr1SourceFrontierInvalid))?,
        )
    };
    require!(
        frontier.matches_address(program_id, source.key),
        ShieldedPoolError::Psr1FrontierAddressMismatch
    );
    Ok(frontier)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn psr1_read_p3(
    accounts: &Psr1Transition,
    program_id: &Pubkey,
    b03: &[u8; 32],
    ephemeral_public: &[u8; 32],
    inputs: &[Psr1InputArgs],
    n_out: usize,
    admit_lamports: u64,
    settle_lamports: u64,
) -> Result<Psr1Reads> {
    // P3.1 destination: B21 is the stored id of the authenticated canonical frontier.
    let destination: &Psr1ShardFrontier = &accounts.destination_frontier;
    let destination_key = accounts.destination_frontier.key();
    require!(
        destination.matches_address(program_id, &destination_key),
        ShieldedPoolError::Psr1FrontierAddressMismatch
    );

    // P3.2 sources. S_i = destination reads the in-memory destination; S1 = S2 is
    // deserialized once.
    let source_infos = [
        accounts.source_frontier_1.as_ref().map(|s| s.to_account_info()),
        accounts.source_frontier_2.as_ref().map(|s| s.to_account_info()),
    ];
    let mut sources: [Option<Psr1SourceView>; PSR1_V1_N_IN] = [None; PSR1_V1_N_IN];
    let mut loaded: Option<(Pubkey, Box<Psr1ShardFrontier>)> = None;
    for (i, input) in inputs.iter().enumerate() {
        let info = source_infos[i]
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        let view = if *info.key == destination_key {
            psr1_source_view(destination, input.root_index)?
        } else {
            let reuse = matches!(&loaded, Some((key, _)) if key == info.key);
            if !reuse {
                loaded = Some((*info.key, psr1_load_source(program_id, info)?));
            }
            let (_, frontier) = loaded
                .as_ref()
                .ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?;
            psr1_source_view(frontier, input.root_index)?
        };
        sources[i] = Some(view);
    }

    // P3.3 capacity, before any verification.
    require!(
        destination.capacity_admits(n_out),
        ShieldedPoolError::Psr1ShardCapacityExceeded
    );

    // P3.4 TID and the publication record: replay is refused before any effect.
    let tid = psr1_transition_id(b03, ephemeral_public)?;
    let (record_address, record_bump) = psr1_publication_record_address(program_id, &tid)
        .map_err(|e| psr1_storage_error(e, Psr1KeyClass::Tid))?;
    let record = accounts.publication_record.to_account_info();
    require_keys_eq!(
        *record.key,
        record_address,
        ShieldedPoolError::Psr1PublicationRecordAddressMismatch
    );
    psr1_classify_target(
        &record,
        accounts.payer.key,
        program_id,
        ShieldedPoolError::Psr1TransitionAlreadyAccepted,
    )?;

    // P3.5 nullifier markers.
    let marker_infos = [
        accounts.nullifier_marker_1.as_ref().map(|m| m.to_account_info()),
        accounts.nullifier_marker_2.as_ref().map(|m| m.to_account_info()),
    ];
    let mut marker_bumps: [Option<u8>; PSR1_V1_N_IN] = [None; PSR1_V1_N_IN];
    for (i, input) in inputs.iter().enumerate() {
        let (marker_address, marker_bump) =
            psr1_nullifier_marker_address(program_id, &input.nullifier)
                .map_err(|e| psr1_storage_error(e, Psr1KeyClass::Nullifier))?;
        let marker = marker_infos[i]
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        require_keys_eq!(
            *marker.key,
            marker_address,
            ShieldedPoolError::Psr1NullifierMarkerAddressMismatch
        );
        psr1_classify_target(
            marker,
            accounts.payer.key,
            program_id,
            ShieldedPoolError::Psr1NullifierAlreadyConsumed,
        )?;
        marker_bumps[i] = Some(marker_bump);
    }

    // P3.6 the domain-1 registration, iff an effect leg exists.
    let act = admit_lamports > 0 || settle_lamports > 0;
    if act {
        let registration = accounts
            .domain_registration
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        let (canonical, _) = psr1_domain_registration_address(program_id);
        require_keys_eq!(
            registration.key(),
            canonical,
            ShieldedPoolError::Psr1DomainRegistrationAddressMismatch
        );
        require!(
            registration.conforms(program_id),
            ShieldedPoolError::Psr1DomainRegistrationNonconforming
        );
        require!(registration.active(), ShieldedPoolError::Psr1DomainInactive);
    }

    // The accounts of this transition that no counterparty may alias.
    let mut forbidden: Vec<Pubkey> = vec![
        accounts.config.key(),
        destination_key,
        *record.key,
        anchor_lang::system_program::ID,
    ];
    if let Some(registration) = accounts.domain_registration.as_ref() {
        forbidden.push(registration.key());
    }
    for info in source_infos.iter().chain(marker_infos.iter()).flatten() {
        forbidden.push(*info.key);
    }

    // P3.7 depositor: the System-owned, data-free funding signer, aliasing nothing PSR.
    if admit_lamports > 0 {
        let depositor = accounts
            .depositor
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        let info = depositor.to_account_info();
        require!(
            *info.owner == anchor_lang::system_program::ID && info.data_is_empty(),
            ShieldedPoolError::Psr1DepositorInvalid
        );
        require!(
            !forbidden.contains(info.key),
            ShieldedPoolError::Psr1DepositorInvalid
        );
    }

    // P3.8 recipient: non-executable, aliasing nothing PSR.
    if settle_lamports > 0 {
        let recipient = accounts
            .recipient
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        let info = recipient.to_account_info();
        require!(!info.executable, ShieldedPoolError::Psr1RecipientInvalid);
        require!(
            !forbidden.contains(info.key),
            ShieldedPoolError::Psr1RecipientInvalid
        );
    }

    Ok(Psr1Reads {
        destination_shard_id: destination.shard_id(),
        sources,
        tid,
        record_bump,
        marker_bumps,
    })
}

// ===========================================================================
// P4 — effects (tentative until P6 accepts)
// ===========================================================================

/// The measured gross amounts and the candidate liability, held in memory until P7.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Psr1Measured {
    pub(crate) admitted: u64,
    pub(crate) settled: u64,
    pub(crate) liability_next: u64,
}

#[inline(never)]
fn psr1_execute_p4(
    accounts: &Psr1Transition,
    admit_lamports: u64,
    settle_lamports: u64,
) -> Result<Option<Psr1Measured>> {
    let registration = match accounts.domain_registration.as_ref() {
        Some(registration) => registration,
        None => return Ok(None),
    };
    let reserve = registration.to_account_info();

    // P4.1 snapshot R0 and the rent floor from the CURRENT Rent sysvar.
    let rent_floor = Rent::get()?.minimum_balance(Psr1DomainRegistration::LEN);
    let r0 = reserve.lamports();
    reserve_backing(r0, rent_floor).map_err(psr1_effect_error)?;

    // P4.2 ADMIT: the only admit CPI, inside a window holding nothing else.
    let mut r1 = r0;
    let mut admitted = 0u64;
    if admit_lamports > 0 {
        let depositor = accounts
            .depositor
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?
            .to_account_info();
        let dp0 = depositor.lamports();
        transfer(
            CpiContext::new(
                accounts.system_program.key(),
                Transfer {
                    from: depositor.clone(),
                    to: reserve.clone(),
                },
            ),
            admit_lamports,
        )?;
        // The expected post-admit balance of an amount that was actually moved cannot
        // overflow (total supply < 2^64); kept as a fail-closed assertion (§8.4).
        r0.checked_add(admit_lamports)
            .ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?;
        r1 = reserve.lamports();
        let dp1 = depositor.lamports();
        admitted = measure_admit(r0, r1, dp0, dp1, admit_lamports).map_err(psr1_effect_error)?;
    }

    // P4.3 SETTLE: the only reserve debit, a direct move by the owning program.
    let mut settled = 0u64;
    if settle_lamports > 0 {
        let recipient = accounts
            .recipient
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?
            .to_account_info();
        settle_admissible(r1, rent_floor, settle_lamports).map_err(psr1_effect_error)?;
        let rc0 = recipient.lamports();
        let credited = rc0
            .checked_add(settle_lamports)
            .ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?;
        let debited = r1
            .checked_sub(settle_lamports)
            .ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?;
        **reserve.try_borrow_mut_lamports()? = debited;
        **recipient.try_borrow_mut_lamports()? = credited;
        let r2 = reserve.lamports();
        let rc1 = recipient.lamports();
        settled = measure_settle(r1, r2, rc0, rc1, settle_lamports).map_err(psr1_effect_error)?;
    }

    // P4.4 L' = (L + A_measured) - S_measured, in memory only.
    let liability_next =
        next_liability(registration.liability(), admitted, settled).map_err(psr1_effect_error)?;

    // P4.5 post-effect solvency, Reserve* >= L'.
    solvent(reserve.lamports(), rent_floor, liability_next).map_err(psr1_effect_error)?;

    Ok(Some(Psr1Measured {
        admitted,
        settled,
        liability_next,
    }))
}

// ===========================================================================
// P5 + P6 — effect commitments, BIND, verification
// ===========================================================================

/// The active domain leg as the program observed it: identity from the authenticated
/// registration, bound amounts from the signed arguments, measured amounts from P4, and
/// the declared account set from the keys actually passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Psr1EffectView {
    pub(crate) domain_id: u64,
    pub(crate) interface_identity: [u8; 32],
    pub(crate) admit_bound: u64,
    pub(crate) settle_bound: u64,
    pub(crate) admit_measured: u64,
    pub(crate) settle_measured: u64,
    pub(crate) account_halves: Vec<[[u8; 32]; 2]>,
}

/// Everything the BIND recomputation consumes, every item already gated or measured.
pub(crate) struct Psr1StatementView<'a> {
    pub(crate) b03: [u8; 32],
    pub(crate) chain_id: u64,
    pub(crate) ephemeral_public: [u8; 32],
    pub(crate) w_lo: u64,
    pub(crate) w_hi: u64,
    pub(crate) destination_shard_id: u64,
    pub(crate) sources: [Option<Psr1SourceView>; PSR1_V1_N_IN],
    pub(crate) inputs: &'a [Psr1InputArgs],
    pub(crate) outputs: &'a [Psr1OutputArgs],
    pub(crate) effect: Option<Psr1EffectView>,
}

/// The recomputed statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Psr1Assembly {
    pub(crate) b18: [u8; 32],
    pub(crate) b17: [u8; 32],
    pub(crate) bind: [u8; 32],
    pub(crate) leaves: Vec<[u8; 32]>,
}

fn psr1_effect_view(
    accounts: &Psr1Transition,
    admit_lamports: u64,
    settle_lamports: u64,
    measured: &Option<Psr1Measured>,
) -> Option<Psr1EffectView> {
    let registration = accounts.domain_registration.as_ref()?;
    let measured = measured.as_ref()?;
    let depositor = accounts.depositor.as_ref().map(|d| d.key());
    let recipient = accounts.recipient.as_ref().map(|r| r.key());
    Some(Psr1EffectView {
        domain_id: registration.domain_id(),
        interface_identity: *registration.interface_identity(),
        admit_bound: admit_lamports,
        settle_bound: settle_lamports,
        admit_measured: measured.admitted,
        settle_measured: measured.settled,
        account_halves: b18_declared_account_halves(
            &registration.key(),
            depositor.as_ref(),
            recipient.as_ref(),
        )
        .to_vec(),
    })
}

fn psr1_bind_error(_: Psr1BindError) -> Error {
    error!(ShieldedPoolError::Psr1BindRecomputationFailed)
}

/// P5 and P6.1–P6.2: B18, then B17 from the measured amounts, then the 27 leaves and
/// the six-node fold. Inactive positions carry their frozen literals.
#[inline(never)]
pub(crate) fn psr1_assemble(view: &Psr1StatementView) -> Result<Psr1Assembly> {
    let nil = [0u8; 32];

    // P5.1 B18 over the declared accounts actually passed; the empty set when inactive.
    let b18 = match &view.effect {
        Some(effect) => psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &effect.account_halves, &[]),
        None => psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[], &[]),
    }
    .map_err(psr1_bind_error)?;

    // P5.2 B17 over the MEASURED gross amounts; the no-effect value when inactive.
    let b17 = match &view.effect {
        Some(effect) => psr1_v1_b17(
            PSR1_V1_SEL_EFFECT_COMMIT,
            &[
                effect.interface_identity,
                b18,
                u64_to_be32(effect.admit_measured),
                u64_to_be32(effect.settle_measured),
            ],
        ),
        None => psr1_v1_b17(PSR1_V1_SEL_EFFECT_COMMIT, &[nil, b18, nil, nil]),
    }
    .map_err(psr1_bind_error)?;

    // P6.1 the slots.
    let mut input_slots = [Psr1BindInputSlot {
        b05a: nil,
        b05b: nil,
        b07: pad_nullifier(),
    }; PSR1_V1_N_IN];
    for (i, input) in view.inputs.iter().enumerate() {
        let source = view.sources[i].ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?;
        input_slots[i] = Psr1BindInputSlot {
            b05a: u64_to_be32(source.shard_id),
            b05b: source.root,
            b07: input.nullifier,
        };
    }
    let mut output_slots = [Psr1BindOutputSlot {
        b09: pad_commitment(),
        b12: nil,
    }; PSR1_V1_N_OUT];
    for (o, output) in view.outputs.iter().enumerate() {
        output_slots[o] = Psr1BindOutputSlot {
            b09: output.commitment,
            b12: psr1_v1_b12(o as u64 + 1, &output.payload).map_err(psr1_bind_error)?,
        };
    }
    let leg = match &view.effect {
        Some(effect) => Psr1BindDomainLeg {
            b13a: u64_to_be32(effect.domain_id),
            b13b: u64_to_be32(effect.admit_bound),
            b13c: u64_to_be32(effect.settle_bound),
            b16: effect.interface_identity,
        },
        None => Psr1BindDomainLeg {
            b13a: nil,
            b13b: nil,
            b13c: nil,
            b16: nil,
        },
    };

    // P6.2 the 27 leaves and the fold.
    let input = Box::new(Psr1BindInput {
        b01: u64_to_be32(ID_PSR1_CONTRACT_ENCODING_VERSION_V1),
        b02: u64_to_be32(ID_PSR1_RELATION_ENCODING_VERSION_V1),
        b03: view.b03,
        b04: u64_to_be32(view.chain_id),
        n_in_active: view.inputs.len(),
        n_out_pos: view.outputs.len(),
        b11: view.ephemeral_public,
        n_domain_active: usize::from(view.effect.is_some()),
        b17,
        b18,
        w_lo: u64_to_be32(view.w_lo),
        w_hi: u64_to_be32(view.w_hi),
        b21: u64_to_be32(view.destination_shard_id),
        inputs: input_slots,
        outputs: output_slots,
        legs: [leg],
    });
    let evaluation = psr1_v1_bind(&input).map_err(psr1_bind_error)?;
    Ok(Psr1Assembly {
        b18,
        b17,
        bind: evaluation.bind,
        leaves: evaluation.leaves.to_vec(),
    })
}

/// P6.3–P6.4: the PT-admitted proof, never re-decoded, verified over exactly [BIND].
#[inline(never)]
fn psr1_verify_p6(admitted: &Psr1LiteV1AdmittedProof, view: &Psr1StatementView) -> Result<()> {
    let assembly = psr1_assemble(view)?;
    let public_inputs: [[u8; 32]; PSR1_LITE_V1_PUBLIC_INPUT_COUNT] = [assembly.bind];
    verify_psr1_lite_v1_admitted_proof(admitted, &public_inputs)
}

// ===========================================================================
// P7 — permanent PSR state, after verification only
// ===========================================================================

/// The two payer-funded System operations of the §19.1 helper (FUND).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Psr1Fund {
    /// Fresh target: `create_account(payer → target, lamports, space, owner)`.
    CreateAccount { lamports: u64, space: u64 },
    /// Prefunded target below rent: `transfer(payer → target, lamports)`.
    TopUp { lamports: u64 },
}

/// FUND construction (§19.1-S), pure: the canonical builder's instruction as returned —
/// program id, data and metas never modified — plus, iff `sync` is Some, the reserve as
/// the LAST meta, read-only and non-signer.
fn psr1_fund_instruction(
    kind: Psr1Fund,
    payer: &Pubkey,
    target: &Pubkey,
    owner: &Pubkey,
    sync: Option<&Pubkey>,
) -> anchor_lang::solana_program::instruction::Instruction {
    let mut ix = match kind {
        Psr1Fund::CreateAccount { lamports, space } => {
            system_instruction::create_account(payer, target, lamports, space, owner)
        }
        Psr1Fund::TopUp { lamports } => system_instruction::transfer(payer, target, lamports),
    };
    if let Some(reserve) = sync {
        ix.accounts.push(AccountMeta::new_readonly(*reserve, false));
    }
    ix
}

/// Operation-exact equivalent of Anchor 1.0.1's create-account path for a canonical PDA,
/// with settlement synchronization (§19.1-S): fresh target -> create_account; prefunded
/// System-owned target -> top up to rent, allocate, assign, keeping any excess. There is
/// no lamport-presence refusal, no re-creation and no destructive path. The bump comes
/// from this invocation's canonical derivation; `signer_seeds` is (prefix, key, [bump]).
///
/// `sync_reserve` is the domain-1 registration iff SYNC_R (S > 0 and recipient = payer).
/// It rides only on the payer-funded FUND calls, so a CPI that imports the payer's
/// caller-side `+S` also imports the reserve's `-S` and the runtime sees a balanced
/// instruction. It never rides on allocate/assign.
fn psr1_create_canonical_pda<'info>(
    payer: &AccountInfo<'info>,
    target: &AccountInfo<'info>,
    system_program: &AccountInfo<'info>,
    program_id: &Pubkey,
    signer_seeds: &[&[u8]],
    space: usize,
    sync_reserve: Option<&AccountInfo<'info>>,
) -> Result<()> {
    // Defense in depth: P3.9 already authenticated this same key.
    require_keys_eq!(
        *system_program.key,
        anchor_lang::system_program::ID,
        anchor_lang::error::ErrorCode::InvalidProgramId
    );
    let space_admitted = space == Psr1NullifierMarker::LEN
        || (0..=PSR1_V1_N_OUT).any(|n| Psr1PublicationRecord::len_for(n) == Some(space));
    require!(space_admitted, ShieldedPoolError::Psr1InternalInvariant);
    require!(
        *target.owner == anchor_lang::system_program::ID
            && target.data_is_empty()
            && target.is_writable,
        ShieldedPoolError::Psr1TargetAccountInvalid
    );
    let derived = Pubkey::create_program_address(signer_seeds, program_id)
        .map_err(|_| error!(ShieldedPoolError::Psr1InternalInvariant))?;
    require_keys_eq!(*target.key, derived, ShieldedPoolError::Psr1InternalInvariant);
    require_keys_neq!(*payer.key, *target.key, ShieldedPoolError::Psr1TargetAccountInvalid);
    // A duplicate of a writable base key would silently union privileges; fail closed.
    if let Some(reserve) = sync_reserve {
        require!(
            reserve.key != payer.key && reserve.key != target.key,
            ShieldedPoolError::Psr1InternalInvariant
        );
    }

    // FUND: the only raw invocation in this file. The AccountInfos are exactly those of
    // the instruction's metas, in meta order.
    let fund = |kind: Psr1Fund, seeds: &[&[&[u8]]]| -> Result<()> {
        let ix = psr1_fund_instruction(kind, payer.key, target.key, program_id, sync_reserve.map(|r| r.key));
        let mut infos = vec![payer.clone(), target.clone()];
        infos.extend(sync_reserve.cloned());
        invoke_signed(&ix, &infos, seeds)?;
        Ok(())
    };

    let rent = Rent::get()?;
    let current = target.lamports();
    let seeds = [signer_seeds];
    if current == 0 {
        fund(
            Psr1Fund::CreateAccount {
                lamports: rent.minimum_balance(space),
                space: space as u64,
            },
            &seeds,
        )?;
    } else {
        let required = rent.minimum_balance(space).max(1).saturating_sub(current);
        if required > 0 {
            fund(Psr1Fund::TopUp { lamports: required }, &[])?;
        }
        allocate(
            CpiContext::new_with_signer(
                *system_program.key,
                Allocate {
                    account_to_allocate: target.clone(),
                },
                &seeds,
            ),
            space as u64,
        )?;
        assign(
            CpiContext::new_with_signer(
                *system_program.key,
                Assign {
                    account_to_assign: target.clone(),
                },
                &seeds,
            ),
            program_id,
        )?;
    }
    Ok(())
}

/// Write an account's exact serialized image into a just-created target.
fn psr1_write_exact<T: AccountSerialize>(target: &AccountInfo, value: &T, space: usize) -> Result<()> {
    let mut image: Vec<u8> = Vec::with_capacity(space);
    value.try_serialize(&mut image)?;
    require!(image.len() == space, ShieldedPoolError::Psr1InternalInvariant);
    let mut data = target.try_borrow_mut_data()?;
    require!(data.len() == space, ShieldedPoolError::Psr1InternalInvariant);
    data.copy_from_slice(&image);
    Ok(())
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn psr1_persist_p7(
    accounts: &mut Psr1Transition,
    program_id: &Pubkey,
    reads: &Psr1Reads,
    ephemeral_public: &[u8; 32],
    inputs: &[Psr1InputArgs],
    outputs: &[Psr1OutputArgs],
    measured: &Option<Psr1Measured>,
    admit_lamports: u64,
    settle_lamports: u64,
) -> Result<()> {
    let payer = accounts.payer.to_account_info();
    let system_program = accounts.system_program.to_account_info();

    // §19.1-S: SYNC_R := S > 0 and recipient = payer, from the declared keys only. The
    // P4.3 SETTLE left the reserve's -S and the payer's +S in caller memory; every
    // payer-funded creation CPI then carries the reserve, read-only, so both endpoints
    // are imported together.
    let sync_r = settle_lamports > 0
        && accounts.recipient.as_ref().map(|r| r.key()) == Some(accounts.payer.key());
    let sync_reserve = if sync_r {
        Some(
            accounts
                .domain_registration
                .as_ref()
                .ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?
                .to_account_info(),
        )
    } else {
        None
    };

    // P7.1 the publication record: the replay fact for TID and the delivery material.
    let payloads: Vec<Psr1V1DeliveryPayload> = outputs.iter().map(|o| o.payload).collect();
    let record = Psr1PublicationRecord::v1(ephemeral_public, &payloads)
        .map_err(|e| psr1_storage_error(e, Psr1KeyClass::Tid))?;
    let record_space =
        Psr1PublicationRecord::len_for(outputs.len()).ok_or(error!(ShieldedPoolError::Psr1OutputCountExceeded))?;
    require!(
        record.space() == Some(record_space),
        ShieldedPoolError::Psr1InternalInvariant
    );
    let record_info = accounts.publication_record.to_account_info();
    let record_bump = [reads.record_bump];
    psr1_create_canonical_pda(
        &payer,
        &record_info,
        &system_program,
        program_id,
        &[PSR1_PUBLICATION_RECORD_SEED, &reads.tid, &record_bump],
        record_space,
        sync_reserve.as_ref(),
    )?;
    psr1_write_exact(&record_info, &record, record_space)?;

    // P7.2 one marker per consumed nullifier: its committed existence is the replay fact.
    let marker_infos = [
        accounts.nullifier_marker_1.as_ref().map(|m| m.to_account_info()),
        accounts.nullifier_marker_2.as_ref().map(|m| m.to_account_info()),
    ];
    let marker_space = Psr1NullifierMarker::LEN;
    for (i, input) in inputs.iter().enumerate() {
        let marker = marker_infos[i]
            .as_ref()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        let marker_bump = [reads.marker_bumps[i].ok_or(error!(ShieldedPoolError::Psr1InternalInvariant))?];
        let marker_seeds: [&[u8]; 3] = [PSR1_NULLIFIER_MARKER_SEED, &input.nullifier, &marker_bump];
        psr1_create_canonical_pda(
            &payer,
            marker,
            &system_program,
            program_id,
            &marker_seeds,
            marker_space,
            sync_reserve.as_ref(),
        )?;
        psr1_write_exact(marker, &Psr1NullifierMarker {}, marker_space)?;
    }

    // P7.3 append the positive outputs to the destination, once.
    let first_leaf_index = accounts.destination_frontier.next_append_index();
    let commitments: Vec<[u8; 32]> = outputs.iter().map(|o| o.commitment).collect();
    let post_root = accounts
        .destination_frontier
        .append_positive_outputs(&commitments)
        .map_err(|e| psr1_storage_error(e, Psr1KeyClass::Tid))?;

    // P7.4 the only accounting mutation: L := L'.
    if let Some(measured) = measured {
        let registration = accounts
            .domain_registration
            .as_mut()
            .ok_or(error!(ShieldedPoolError::Psr1AccountShapeMismatch))?;
        registration.set_liability(measured.liability_next);
    }

    // P7.5 the event, at the writer's success point.
    emit!(Psr1TransitionAccepted {
        destination_shard_id: reads.destination_shard_id,
        first_leaf_index,
        inserted_count: u8::try_from(outputs.len())
            .map_err(|_| error!(ShieldedPoolError::Psr1OutputCountExceeded))?,
        post_root,
        admit_lamports,
        settle_lamports,
    });

    // P7.6 Anchor serializes the destination (and the registration) on return.
    Ok(())
}

// ===========================================================================
// Refusal mapping (§21)
// ===========================================================================

/// Which key a B11 `NonCanonicalKey` refusal was about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Psr1KeyClass {
    Nullifier,
    Tid,
}

pub(crate) fn psr1_storage_error(e: Psr1StorageError, class: Psr1KeyClass) -> Error {
    match e {
        Psr1StorageError::ShardIdZero => error!(ShieldedPoolError::Psr1ShardIdZero),
        Psr1StorageError::NonCanonicalKey => match class {
            Psr1KeyClass::Nullifier => error!(ShieldedPoolError::Psr1NonCanonicalNullifier),
            Psr1KeyClass::Tid => error!(ShieldedPoolError::Psr1InternalInvariant),
        },
        Psr1StorageError::PadNullifierKey => error!(ShieldedPoolError::Psr1PadNullifierAsActive),
        Psr1StorageError::NonCanonicalDeploymentIdentity => {
            error!(ShieldedPoolError::Psr1InternalInvariant)
        }
        Psr1StorageError::NonCanonicalEphemeral => error!(ShieldedPoolError::Psr1NonCanonicalEphemeral),
        Psr1StorageError::NonCanonicalLeaf => error!(ShieldedPoolError::Psr1NonCanonicalCommitment),
        Psr1StorageError::PadCommitmentLeaf => error!(ShieldedPoolError::Psr1PadCommitmentAsActive),
        Psr1StorageError::CapacityExceeded => error!(ShieldedPoolError::Psr1ShardCapacityExceeded),
        Psr1StorageError::PayloadCountExceeded => error!(ShieldedPoolError::Psr1OutputCountExceeded),
        Psr1StorageError::NonCanonicalPayload => error!(ShieldedPoolError::Psr1NonCanonicalPayload),
        Psr1StorageError::Invariant(_) => error!(ShieldedPoolError::Psr1InternalInvariant),
        Psr1StorageError::HFold(_) | Psr1StorageError::Frontier(_) => {
            error!(ShieldedPoolError::HashComputationFailed)
        }
    }
}

pub(crate) fn psr1_effect_error(e: Psr1EffectError) -> Error {
    match e {
        Psr1EffectError::AdmitMeasurementMismatch => {
            error!(ShieldedPoolError::Psr1AdmitMeasurementMismatch)
        }
        Psr1EffectError::SettleMeasurementMismatch => {
            error!(ShieldedPoolError::Psr1SettleMeasurementMismatch)
        }
        Psr1EffectError::InsufficientReserve => error!(ShieldedPoolError::Psr1InsufficientReserve),
        Psr1EffectError::LiabilityOverflow => error!(ShieldedPoolError::Psr1LiabilityOverflow),
        Psr1EffectError::LiabilityUnderflow => error!(ShieldedPoolError::Psr1LiabilityUnderflow),
        Psr1EffectError::ReserveInvariantViolated => {
            error!(ShieldedPoolError::Psr1ReserveInvariantViolated)
        }
        Psr1EffectError::InternalInvariant => error!(ShieldedPoolError::Psr1InternalInvariant),
    }
}

// ===========================================================================
// VF tests (contract §25; canonicality amendment §11; B01 amendment §11, repair §7)
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psr1_hfold::{h_fold, Psr1HFoldError};
    use crate::psr1_identity::TAG_PSR1_RELATION_EFFECT_COMMIT;
    use crate::psr1_state::Psr1StorageInvariant;
    use crate::zk_verifier::psr1_test_support::verify_uncompressed_triple;
    use solana_program::hash::hashv;
    use anchor_lang::{Discriminator, InstructionData, ToAccountMetas};

    // ── FX-04 (embedded, public data only; generated from b12_fixtures.json) ──
    // (1,2) none: a1@1 -> b1, b2 -> shard 1 (source = destination). Proved with the
    // frozen B10 PSR1_RELATION_V1 artifacts; compressed with solana-bn254 2.2.2.
    const FX04_E: &str = "0f93bd17b4a727ed5a241e624f71e12c021ea0e664f41a6952b123583c272d3c";
    const FX04_W_LO: u64 = 1000;
    const FX04_W_HI: u64 = 1000000;
    const FX04_DEST: u64 = 1;
    const FX04_ROOT_INDEX: u8 = 0;
    const FX04_SOURCE_SHARD: u64 = 1;
    const FX04_SOURCE_ROOT: &str = "10067160478c9189ce8d27321af2e7b9a1b8ccaec2a0bcd73850e1a7c4667691";
    const FX04_NULLIFIER: &str = "2a49759cac28e098b5c849a1e18211ea65f419875f6aff4721a1414c92e482de";
    const FX04_OUTPUTS: [(&str, [&str; 6]); 2] = [
        ("2c43a6cdb602e5900d8910d0ca9d524f0cb01c722b62b653c80df80a114db22a", ["00f657c9698559d68fab50a94855523f389bc0c251a37323a3a6b05dac7e377a", "0d0b595b243aa52a31bdf976c1fdff1c704ffe26a977d5085e558a75141b8f1d", "1a9c093bb530660817681050c93427854f3c30e3367844ac07cb1e2783df1dee", "0c6b67f3d7e4b6788254008b5daf0918d95781a01c5668480857539fc497e0b6", "14d073df427c9b489f2c1c66d290c465bb71ed3ae9db8233c339ac9ae7c25296", "0e2a8a1ea9d60db0903ecd687a43ffd4ad390b67b8c9cd7111d8ee61802e0368"]),
        ("2fd667249d068b8c4711592d5e613c025ce8ba5c8277fb4a8f5cb780deea9513", ["118641e92fd689bead3871610e182630e5065a6270abadf0db35851d2445675a", "25693af0819149f8f1279be1b9e86cea9b7fc978435f91355b5a9de469d7856a", "04e62f66dc9c3b21e49db7a3919ff7e7ce4491838f2a0eedf77e7eba589b6e28", "22276b6f01be2f47941af55d99bf718b3cf64ab14080fbc8843a70416c1a6ca4", "1fb3464d089a00f29f9ff15104551e47f38fbec7e1f10f0b59deb9be976288e9", "28b484124c80340af5a2288f778acda8403bb59edc8e2277cbcf14e0b967acd3"]),
    ];
    const FX04_BIND: &str = "23a45b6d952ff9bc82a94890b2916c83db3f2352035c7568e7f49be0904d1937";
    const FX04_B17: &str = "2574cfd8772e5d265f9967077adf143b366ccd860225aad577bfc5894fd640fd";
    const FX04_B18: &str = "04adecfc728a06ff255576db9cb66228efbd8d896c48a97411c05d237ccb01a3";
    const FX04_LEAVES: [&str; 27] = [
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "19e7b5de0b33b1915e94d20a59e823d1a5728d6ee99405931777154e516d7d9f",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "10067160478c9189ce8d27321af2e7b9a1b8ccaec2a0bcd73850e1a7c4667691",
        "2a49759cac28e098b5c849a1e18211ea65f419875f6aff4721a1414c92e482de",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000e",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "2c43a6cdb602e5900d8910d0ca9d524f0cb01c722b62b653c80df80a114db22a",
        "10c3d486812035a2c03f7bee38a1f42ec198e5094a6307959a06d1ece18d5d37",
        "2fd667249d068b8c4711592d5e613c025ce8ba5c8277fb4a8f5cb780deea9513",
        "17de6e4d569e44e0460e0146acf3f832afe8863884c04739020ad4ea2d56295e",
        "0f93bd17b4a727ed5a241e624f71e12c021ea0e664f41a6952b123583c272d3c",
        "00000000000000000000000000000000000000000000000000000000000003e8",
        "00000000000000000000000000000000000000000000000000000000000f4240",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "2574cfd8772e5d265f9967077adf143b366ccd860225aad577bfc5894fd640fd",
        "04adecfc728a06ff255576db9cb66228efbd8d896c48a97411c05d237ccb01a3",
    ];
    const FX04_CA: &str = "138362e571f33534b52e8dc9ee5f8fbdc4ea47d1b720e218e51b3e4ed1365e5b";
    const FX04_CB: &str = "a71e71c8087fe02c8fb6660844b4f657d77b0e2d8a2f785eb89517bec644554e0059c7f61b860fc698b3700df25ac7e4aafc812985676ce8cdbfe244ee52297c";
    const FX04_CC: &str = "91ce03176292c8b5aef937f0c7db24404db4efb86b322a7d9ff68e8f1f62d768";
    const FX04_A: &str = "138362e571f33534b52e8dc9ee5f8fbdc4ea47d1b720e218e51b3e4ed1365e5b1800323dda2389e0b45c7011f43f6b35bab14d3400626ba11e354db22afa78b3";
    const FX04_B: &str = "271e71c8087fe02c8fb6660844b4f657d77b0e2d8a2f785eb89517bec644554e0059c7f61b860fc698b3700df25ac7e4aafc812985676ce8cdbfe244ee52297c24c9f069289957f6bfdd8592f455439c58a4c2e9b34556fba10d38ada42639fb2896760d116f631390833aac90c300cbeebac54983c0b7714d313f28b57f9ae4";
    const FX04_C: &str = "11ce03176292c8b5aef937f0c7db24404db4efb86b322a7d9ff68e8f1f62d7682bede360b56cedc5cce8b57cca97232f62ab24456518967cc2f87e3b177b66d1";

    // ── helpers ─────────────────────────────────────────────────────────────

    fn hexv(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn h32(s: &str) -> [u8; 32] {
        hexv(s).try_into().unwrap()
    }

    fn h64(s: &str) -> [u8; 64] {
        hexv(s).try_into().unwrap()
    }

    fn h128(s: &str) -> [u8; 128] {
        hexv(s).try_into().unwrap()
    }

    fn fr(v: u64) -> [u8; 32] {
        u64_to_be32(v)
    }

    /// `a + k` over 256-bit big-endian integers.
    fn plus(a: &[u8; 32], k: u8) -> [u8; 32] {
        let mut out = *a;
        let mut carry = k as u16;
        for b in out.iter_mut().rev() {
            let s = *b as u16 + carry;
            *b = (s & 0xff) as u8;
            carry = s >> 8;
            if carry == 0 {
                break;
            }
        }
        out
    }

    /// The BN254 scalar modulus r, big-endian.
    fn r_mod() -> [u8; 32] {
        h32("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001")
    }

    fn code(e: ShieldedPoolError) -> u32 {
        u32::from(e)
    }

    /// The Anchor error number of a refusal.
    fn number<T>(r: Result<T>) -> u32 {
        match r {
            Err(anchor_lang::error::Error::AnchorError(ae)) => ae.error_code_number,
            Err(other) => panic!("expected an Anchor error, got {other:?}"),
            Ok(_) => panic!("expected a refusal, the call succeeded"),
        }
    }

    fn fx04_inputs() -> Vec<Psr1InputArgs> {
        vec![Psr1InputArgs { root_index: FX04_ROOT_INDEX, nullifier: h32(FX04_NULLIFIER) }]
    }

    fn fx04_outputs() -> Vec<Psr1OutputArgs> {
        FX04_OUTPUTS
            .iter()
            .map(|(c, p)| Psr1OutputArgs { commitment: h32(c), payload: core::array::from_fn(|k| h32(p[k])) })
            .collect()
    }

    /// The program-side statement view of the embedded FX-04 transition.
    fn fx04_view<'a>(inputs: &'a [Psr1InputArgs], outputs: &'a [Psr1OutputArgs]) -> Psr1StatementView<'a> {
        Psr1StatementView {
            b03: PSR1_V1_B03_DEPLOYMENT_IDENTITY,
            chain_id: 1,
            ephemeral_public: h32(FX04_E),
            w_lo: FX04_W_LO,
            w_hi: FX04_W_HI,
            destination_shard_id: FX04_DEST,
            sources: [Some(Psr1SourceView { shard_id: FX04_SOURCE_SHARD, root: h32(FX04_SOURCE_ROOT) }), None],
            inputs,
            outputs,
            effect: None,
        }
    }

    fn fx04_leaves() -> Vec<[u8; 32]> {
        FX04_LEAVES.iter().map(|s| h32(s)).collect()
    }

    /// The BIND input carried by a 27-leaf vector (counts from leaves 4, 11, 20).
    fn input_from_leaves(l: &[[u8; 32]]) -> Psr1BindInput {
        let count = |x: &[u8; 32]| u64::from_be_bytes(x[24..].try_into().unwrap()) as usize;
        Psr1BindInput {
            b01: l[0],
            b02: l[1],
            b03: l[2],
            b04: l[3],
            n_in_active: count(&l[4]),
            n_out_pos: count(&l[11]),
            b11: l[16],
            n_domain_active: count(&l[20]),
            b17: l[25],
            b18: l[26],
            w_lo: l[17],
            w_hi: l[18],
            b21: l[19],
            inputs: [
                Psr1BindInputSlot { b05a: l[5], b05b: l[6], b07: l[7] },
                Psr1BindInputSlot { b05a: l[8], b05b: l[9], b07: l[10] },
            ],
            outputs: [Psr1BindOutputSlot { b09: l[12], b12: l[13] }, Psr1BindOutputSlot { b09: l[14], b12: l[15] }],
            legs: [Psr1BindDomainLeg { b13a: l[21], b13b: l[22], b13c: l[23], b16: l[24] }],
        }
    }

    /// The VF-08 BIND′ values: FX-04's statement with B01 = fr(2), B02 = fr(3), B02 = fr(1).
    fn bind_primes() -> Vec<[u8; 32]> {
        [(0usize, 2u64), (1, 3), (1, 1)]
            .iter()
            .map(|(at, v)| {
                let mut l = fx04_leaves();
                l[*at] = fr(*v);
                psr1_v1_bind(&input_from_leaves(&l)).unwrap().bind
            })
            .collect()
    }

    fn src_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
    }

    fn read_src(rel: &str) -> String {
        std::fs::read_to_string(src_dir().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }

    fn src_files() -> Vec<std::path::PathBuf> {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().map(|e| e == "rs").unwrap_or(false) {
                    out.push(p);
                }
            }
        }
        let mut out = Vec::new();
        walk(&src_dir(), &mut out);
        out.sort();
        out
    }

    /// Rust source with comments removed; string and char literals kept as code.
    fn strip_comments(src: &str) -> String {
        let s: Vec<char> = src.chars().collect();
        let n = s.len();
        let mut out = String::with_capacity(n);
        let mut i = 0;
        while i < n {
            let c = s[i];
            let next = if i + 1 < n { s[i + 1] } else { '\0' };
            if c == '/' && next == '/' {
                while i < n && s[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if c == '/' && next == '*' {
                let mut depth = 1;
                i += 2;
                while i < n && depth > 0 {
                    if s[i] == '/' && i + 1 < n && s[i + 1] == '*' {
                        depth += 1;
                        i += 2;
                    } else if s[i] == '*' && i + 1 < n && s[i + 1] == '/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
                continue;
            }
            if c == '"' {
                out.push(c);
                i += 1;
                while i < n {
                    if s[i] == '\\' && i + 1 < n {
                        out.push(s[i]);
                        out.push(s[i + 1]);
                        i += 2;
                        continue;
                    }
                    out.push(s[i]);
                    i += 1;
                    if s[i - 1] == '"' {
                        break;
                    }
                }
                continue;
            }
            if c == '\'' && next == '\\' {
                let mut j = i + 3;
                while j < n && s[j] != '\'' {
                    j += 1;
                }
                out.extend(&s[i..(j + 1).min(n)]);
                i = j + 1;
                continue;
            }
            if c == '\'' && i + 2 < n && s[i + 2] == '\'' {
                out.extend(&s[i..i + 3]);
                i += 3;
                continue;
            }
            out.push(c);
            i += 1;
        }
        out
    }

    /// The production part of this file — everything before its test module — with
    /// comments stripped. The tests below name forbidden tokens as data, so every scan
    /// judges the production part (the B11 `cl_01_02` convention).
    fn production() -> String {
        let src = read_src("instructions/psr1_transition.rs");
        let marker = "#[cfg(test)]\nmod tests {";
        assert_eq!(src.matches(marker).count(), 1, "exactly one test-module marker");
        strip_comments(&src[..src.find(marker).unwrap()])
    }

    /// A source file as the program-wide scans judge it: this file by its production
    /// part (its tests name the needles as data), every other file whole.
    fn judged(f: &std::path::Path) -> String {
        if f.file_name().map(|n| n == "psr1_transition.rs").unwrap_or(false) {
            production()
        } else {
            strip_comments(&std::fs::read_to_string(f).unwrap())
        }
    }

    /// The production part of another source file, comments stripped.
    fn production_of(rel: &str) -> String {
        let src = read_src(rel);
        let cut = src.find("#[cfg(test)]").unwrap_or(src.len());
        strip_comments(&src[..cut])
    }

    /// `tok` occurs with identifier boundaries where it begins / ends with an identifier
    /// character.
    fn token_count(code: &str, tok: &str) -> usize {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let first = tok.chars().next().unwrap();
        let last = tok.chars().last().unwrap();
        code.match_indices(tok)
            .filter(|(at, _)| {
                let before = code[..*at].chars().last();
                let after = code[at + tok.len()..].chars().next();
                (!ident(first) || before.map(|c| !ident(c)).unwrap_or(true))
                    && (!ident(last) || after.map(|c| !ident(c)).unwrap_or(true))
            })
            .count()
    }

    /// The text of a function from `sig` (e.g. `"fn handler("`) to its matching `}`.
    fn fn_text<'a>(code: &'a str, sig: &str) -> &'a str {
        let start = code.find(sig).unwrap_or_else(|| panic!("no {sig}"));
        let open = start + code[start..].find('{').unwrap();
        let mut depth = 0usize;
        for (k, ch) in code[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &code[start..open + k + 1];
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced {sig}")
    }

    /// Offset of the first occurrence of `needle` in `hay`, which must exist.
    fn at(hay: &str, needle: &str) -> usize {
        hay.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
    }

    /// A frontier image (test technique only): shard id, any bump, the given append
    /// index, zero levels and the given ring.
    fn frontier_with(shard_id: u64, next: u32, ring: &[[u8; 32]]) -> Psr1ShardFrontier {
        let mut d = Psr1ShardFrontier::DISCRIMINATOR.to_vec();
        d.extend_from_slice(&shard_id.to_le_bytes());
        d.push(255);
        d.extend_from_slice(&next.to_le_bytes());
        d.extend_from_slice(&[0u8; 32 * 19]);
        for k in 0..PSR1_V1_ROOT_RING_LEN {
            d.extend_from_slice(ring.get(k).unwrap_or(&[0u8; 32]));
        }
        d.push((ring.len() % PSR1_V1_ROOT_RING_LEN) as u8);
        assert_eq!(d.len(), Psr1ShardFrontier::LEN);
        Psr1ShardFrontier::try_deserialize(&mut &d[..]).unwrap()
    }

    fn presence(n_in: usize, reg: bool, dep: bool, rcp: bool) -> Psr1AccountPresence {
        Psr1AccountPresence {
            source_1: n_in > 0,
            source_2: n_in > 1,
            marker_1: n_in > 0,
            marker_2: n_in > 1,
            registration: reg,
            depositor: dep,
            recipient: rcp,
            remaining_empty: true,
        }
    }

    // ── PV-01 · BD-02 · VF-08 · CT-01…03 · CT-11 · CT-12 (c) — the embedded FX-04 ──

    #[test]
    fn pv_01_bd_02_vf_08_ct_01_03_ct_11_ct_12_fx04_assembles_admits_and_verifies() {
        let (ins, outs) = (fx04_inputs(), fx04_outputs());
        let a = psr1_assemble(&fx04_view(&ins, &outs)).unwrap();
        // PV-01: the program-side assembly equals FX-04's public BIND, leaf for leaf.
        assert_eq!(a.leaves, fx04_leaves());
        assert_eq!(a.bind, h32(FX04_BIND));
        assert_eq!(a.b17, h32(FX04_B17));
        assert_eq!(a.b18, h32(FX04_B18));
        assert_eq!(psr1_v1_bind(&input_from_leaves(&a.leaves)).unwrap().bind, a.bind);
        // BD-02: leaf 2 is the compiled B03 and TID is H_FOLD(15, leaf 2, leaf 16).
        assert_eq!(a.leaves[2], PSR1_V1_B03_DEPLOYMENT_IDENTITY);
        assert_eq!(
            psr1_transition_id(&PSR1_V1_B03_DEPLOYMENT_IDENTITY, &h32(FX04_E)).unwrap(),
            psr1_v1_tid(&a.leaves[2], &a.leaves[16]).unwrap()
        );
        // CT-01…03 (F01) / CT-12 (c): admitted; the admitted triple is the embedded B10 triple.
        let admitted =
            admit_psr1_lite_v1_compressed_proof(&h32(FX04_CA), &h64(FX04_CB), &h32(FX04_CC)).expect("FX-04 admitted");
        let (da, db, dc) = admitted.decoded();
        assert_eq!((*da, *db, *dc), (h64(FX04_A), h128(FX04_B), h64(FX04_C)));
        // CT-11 / VF-08: Ok over [BIND]; Err over each BIND′.
        assert!(verify_psr1_lite_v1_admitted_proof(&admitted, &[a.bind]).is_ok());
        let primes = bind_primes();
        assert_eq!(primes.len(), 3);
        for p in &primes {
            assert_ne!(*p, a.bind);
            assert_eq!(number(verify_psr1_lite_v1_admitted_proof(&admitted, &[*p])), code(ShieldedPoolError::InvalidProof));
        }
        // CT-12 (c): Groth16 + F-07 over the admitted triple and over the embedded B10
        // triple (test-only direct call) give identical outcomes.
        let (ea, eb, ec) = (h64(FX04_A), h128(FX04_B), h64(FX04_C));
        assert!(verify_uncompressed_triple(da, db, dc, &[a.bind]));
        assert!(verify_uncompressed_triple(&ea, &eb, &ec, &[a.bind]));
        for p in &primes {
            assert_eq!(verify_uncompressed_triple(da, db, dc, &[*p]), verify_uncompressed_triple(&ea, &eb, &ec, &[*p]));
            assert!(!verify_uncompressed_triple(da, db, dc, &[*p]));
        }
    }

    // ── CT-08…CT-10 (F01) — corrupted FX-04 elements ───────────────────────────

    #[test]
    fn ct_08_10_corrupted_fx04_elements_are_refused_in_one_of_the_two_phases() {
        let bind = h32(FX04_BIND);
        let (ca, cb, cc) = (h32(FX04_CA), h64(FX04_CB), h32(FX04_CC));
        let q = h32("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47");
        let invalid = code(ShieldedPoolError::InvalidProof);
        for pos in 0..3usize {
            let mutate = |f: &dyn Fn(&mut [u8])| {
                let (mut a, mut b, mut c) = (ca, cb, cc);
                match pos {
                    0 => f(&mut a),
                    1 => f(&mut b),
                    _ => f(&mut c),
                }
                (a, b, c)
            };
            // (s) the sign bit: canonical, admitted at PT, refused by Groth16.
            let (a, b, c) = mutate(&|w: &mut [u8]| w[0] ^= 0x80);
            let admitted = admit_psr1_lite_v1_compressed_proof(&a, &b, &c).expect("(s) admitted");
            assert_eq!(number(verify_psr1_lite_v1_admitted_proof(&admitted, &[bind])), invalid, "(s) pos {pos}");
            // (i) the infinity bit and (n) x := q with the original flags: refused at PT.
            let (a, b, c) = mutate(&|w: &mut [u8]| w[0] |= 0x40);
            assert_eq!(number(admit_psr1_lite_v1_compressed_proof(&a, &b, &c)), invalid, "(i) pos {pos}");
            let (a, b, c) = mutate(&|w: &mut [u8]| {
                let flags = w[0] & 0xc0;
                w[..32].copy_from_slice(&q);
                w[0] |= flags;
            });
            assert_eq!(number(admit_psr1_lite_v1_compressed_proof(&a, &b, &c)), invalid, "(n) pos {pos}");
            // (b) the last byte's low bit: refused at PT, or admitted and refused by Groth16.
            let (a, b, c) = mutate(&|w: &mut [u8]| {
                let n = w.len();
                w[n - 1] ^= 0x01
            });
            match admit_psr1_lite_v1_compressed_proof(&a, &b, &c) {
                Ok(admitted) => {
                    assert_eq!(number(verify_psr1_lite_v1_admitted_proof(&admitted, &[bind])), invalid, "(b) pos {pos}")
                }
                Err(e) => assert_eq!(number::<()>(Err(e)), invalid, "(b) pos {pos}"),
            }
        }
    }

    // ── PV-02…06 · PV-15 · PV-23 — P1 ──────────────────────────────────────────

    #[test]
    fn pv_02_06_pv_15_pv_23_p1_counts_window_and_presence() {
        let slot = 5_000u64;
        let ok = presence(0, false, false, false);
        let p1 = |paused, n_in, n_out, pr: &Psr1AccountPresence, a, s, lo, hi, slot| {
            psr1_check_p1(paused, n_in, n_out, pr, a, s, lo, hi, slot)
        };
        assert!(p1(false, 0, 0, &ok, 0, 0, 1_000, 1_000_000, slot).is_ok());
        // PV-02 / PV-03.
        assert_eq!(number(p1(false, 3, 0, &ok, 0, 0, 1_000, 1_000_000, slot)), code(ShieldedPoolError::Psr1InputCountExceeded));
        assert_eq!(number(p1(false, 0, 3, &ok, 0, 0, 1_000, 1_000_000, slot)), code(ShieldedPoolError::Psr1OutputCountExceeded));
        // PV-04…06: order and inclusive bounds at w_lo - 1, w_lo, w_hi, w_hi + 1.
        assert_eq!(number(p1(false, 0, 0, &ok, 0, 0, 11, 10, slot)), code(ShieldedPoolError::Psr1WindowInverted));
        assert_eq!(number(p1(false, 0, 0, &ok, 0, 0, slot + 1, slot + 9, slot)), code(ShieldedPoolError::Psr1WindowNotOpen));
        assert!(p1(false, 0, 0, &ok, 0, 0, slot, slot + 9, slot).is_ok());
        assert!(p1(false, 0, 0, &ok, 0, 0, slot - 9, slot, slot).is_ok());
        assert_eq!(number(p1(false, 0, 0, &ok, 0, 0, slot - 9, slot - 1, slot)), code(ShieldedPoolError::Psr1WindowExpired));
        assert!(p1(false, 0, 0, &ok, 0, 0, slot, slot, slot).is_ok());
        // PV-23: the presence truth table — registration / depositor / recipient x A / S.
        let shape = code(ShieldedPoolError::Psr1AccountShapeMismatch);
        for (a, s) in [(0u64, 0u64), (1, 0), (0, 1), (1, 1)] {
            for mask in 0..8u8 {
                let (reg, dep, rcp) = (mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
                let r = p1(false, 0, 0, &presence(0, reg, dep, rcp), a, s, 1_000, 1_000_000, slot);
                let diagonal = reg == (a > 0 || s > 0) && dep == (a > 0) && rcp == (s > 0);
                if diagonal {
                    assert!(r.is_ok(), "A={a} S={s} mask={mask}");
                } else {
                    assert_eq!(number(r), shape, "A={a} S={s} mask={mask}");
                }
            }
        }
        // Source / marker presence follows the input count; remaining accounts refused.
        for n_in in 0..=2usize {
            assert!(p1(false, n_in, 0, &presence(n_in, false, false, false), 0, 0, 1_000, 1_000_000, slot).is_ok());
            for other in (0..=2usize).filter(|o| *o != n_in) {
                assert_eq!(number(p1(false, n_in, 0, &presence(other, false, false, false), 0, 0, 1_000, 1_000_000, slot)), shape);
            }
        }
        let mut extra = ok;
        extra.remaining_empty = false;
        assert_eq!(number(p1(false, 0, 0, &extra, 0, 0, 1_000, 1_000_000, slot)), shape, "AS-09 / B01-R13");
        // PV-15 (P1 pairs): paused precedes counts precedes presence precedes the window.
        let bad = presence(1, true, false, false);
        assert_eq!(number(p1(true, 3, 3, &bad, 0, 0, 11, 10, slot)), code(ShieldedPoolError::Paused));
        assert_eq!(number(p1(false, 3, 3, &bad, 0, 0, 11, 10, slot)), code(ShieldedPoolError::Psr1InputCountExceeded));
        assert_eq!(number(p1(false, 0, 3, &bad, 0, 0, 11, 10, slot)), code(ShieldedPoolError::Psr1OutputCountExceeded));
        assert_eq!(number(p1(false, 0, 0, &bad, 0, 0, 11, 10, slot)), shape, "presence precedes the window");
        assert_eq!(number(p1(true, 0, 0, &ok, 1, 0, 1_000, 1_000_000, slot)), code(ShieldedPoolError::Paused), "paused vs effect");
    }

    // ── PV-07…13 — P2 ──────────────────────────────────────────────────────────

    #[test]
    fn pv_07_13_p2_canonical_values_truth_tables_and_order() {
        let e = fr(77);
        let nf = |v: u64| Psr1InputArgs { root_index: 0, nullifier: fr(v) };
        let out = |c: [u8; 32]| Psr1OutputArgs { commitment: c, payload: [fr(5); 6] };
        assert!(psr1_check_p2(&e, &[nf(20), nf(21)], &[out(fr(30))]).is_ok());
        // PV-07 / PV-08.
        for bad in [r_mod(), plus(&r_mod(), 1), [0xffu8; 32]] {
            assert_eq!(number(psr1_check_p2(&bad, &[], &[])), code(ShieldedPoolError::Psr1NonCanonicalEphemeral));
        }
        assert_eq!(number(psr1_check_p2(&[0u8; 32], &[], &[])), code(ShieldedPoolError::Psr1ZeroEphemeral));
        // PV-09.
        let over = Psr1InputArgs { root_index: 0, nullifier: r_mod() };
        assert_eq!(number(psr1_check_p2(&e, &[over], &[])), code(ShieldedPoolError::Psr1NonCanonicalNullifier));
        assert_eq!(number(psr1_check_p2(&e, &[nf(14)], &[])), code(ShieldedPoolError::Psr1PadNullifierAsActive));
        // PV-10: the P2 truth table — single, ascending, equal, descending.
        assert!(psr1_check_p2(&e, &[nf(20)], &[]).is_ok());
        assert!(psr1_check_p2(&e, &[nf(20), nf(21)], &[]).is_ok());
        let not_asc = code(ShieldedPoolError::Psr1NullifiersNotStrictlyAscending);
        assert_eq!(number(psr1_check_p2(&e, &[nf(20), nf(20)], &[])), not_asc);
        assert_eq!(number(psr1_check_p2(&e, &[nf(21), nf(20)], &[])), not_asc);
        // PV-11 / PV-12.
        assert_eq!(number(psr1_check_p2(&e, &[], &[out(r_mod())])), code(ShieldedPoolError::Psr1NonCanonicalCommitment));
        assert_eq!(number(psr1_check_p2(&e, &[], &[out(fr(13))])), code(ShieldedPoolError::Psr1PadCommitmentAsActive));
        for slot in 0..2usize {
            for k in 0..6usize {
                let mut outs = vec![out(fr(30)), out(fr(31))];
                outs[slot].payload[k] = r_mod();
                assert_eq!(number(psr1_check_p2(&e, &[], &outs)), code(ShieldedPoolError::Psr1NonCanonicalPayload), "{slot}/{k}");
            }
        }
        // PV-13: root_index 32 is out of range; 31 is the last slot.
        let ri = |r: u8| Psr1InputArgs { root_index: r, nullifier: fr(20) };
        assert_eq!(number(psr1_check_p2(&e, &[ri(32)], &[])), code(ShieldedPoolError::Psr1RootIndexOutOfRange));
        assert!(psr1_check_p2(&e, &[ri(31)], &[]).is_ok());
        // Pinned order inside P2: E, then NFs, then commitments, then payloads, then indices.
        assert_eq!(number(psr1_check_p2(&r_mod(), &[over], &[out(r_mod())])), code(ShieldedPoolError::Psr1NonCanonicalEphemeral));
        assert_eq!(number(psr1_check_p2(&e, &[over], &[out(r_mod())])), code(ShieldedPoolError::Psr1NonCanonicalNullifier));
        let mut bad_payload = out(r_mod());
        bad_payload.payload[0] = r_mod();
        assert_eq!(number(psr1_check_p2(&e, &[ri(32)], &[bad_payload])), code(ShieldedPoolError::Psr1NonCanonicalCommitment));
    }

    // ── PV-13 / PV-14 — retained roots and the EC-26 capacity table ───────────

    #[test]
    fn pv_13_14_retained_roots_and_capacity() {
        let root = fr(4242);
        let f = frontier_with(3, 1, &[root]);
        assert_eq!(psr1_source_view(&f, 0).unwrap(), Psr1SourceView { shard_id: 3, root });
        assert_eq!(number(psr1_source_view(&f, 1)), code(ShieldedPoolError::Psr1RootNotRetained));
        // EC-26: n_out admitted iff n_out <= 2^18 - next_append_index.
        for (next, admits) in [(0u32, [true, true, true]), (262_143, [true, true, false]), (262_144, [true, false, false])] {
            let f = frontier_with(4, next, &[root]);
            for (n_out, expected) in admits.iter().enumerate() {
                assert_eq!(f.capacity_admits(n_out), *expected, "next {next} n_out {n_out}");
            }
        }
        // P3.3 maps a refused capacity to its §21 code before the P3.4 replay check.
        let p3 = fn_text_owned("fn psr1_read_p3(");
        assert!(p3.contains("destination.capacity_admits(n_out),\n        ShieldedPoolError::Psr1ShardCapacityExceeded"));
        assert!(at(&p3, "capacity_admits(") < at(&p3, "psr1_transition_id("));
    }

    fn fn_text_owned(sig: &str) -> String {
        let code = production();
        fn_text(&code, sig).to_string()
    }

    // ── PV-16 · PV-17 · PV-22 — literals of inactive positions, the active leg ──

    #[test]
    fn pv_16_17_22_inactive_literals_and_active_leg_leaves() {
        let nil = [0u8; 32];
        let empty_b18 = h32("04adecfc728a06ff255576db9cb66228efbd8d896c48a97411c05d237ccb01a3");
        // PV-17: the inactive B18 / B17 equal the direct H_FOLD evaluation.
        let tag = fr(TAG_PSR1_RELATION_EFFECT_COMMIT);
        let direct_b18 = h_fold(&tag, &[&fr(PSR1_V1_SEL_ACCOUNT_SET), &fr(0), &nil]).unwrap();
        assert_eq!(direct_b18, empty_b18);
        assert_eq!(psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &[], &[]).unwrap(), empty_b18);
        let direct_b17 = h_fold(&tag, &[&fr(PSR1_V1_SEL_EFFECT_COMMIT), &nil, &empty_b18, &nil, &nil]).unwrap();
        let reg = Pubkey::new_from_array([0x31; 32]);
        let dep = Pubkey::new_from_array([0x42; 32]);
        let rcp = Pubkey::new_from_array([0x53; 32]);
        for n_in in 0..=2usize {
            for n_out in 0..=2usize {
                for (a, s) in [(0u64, 0u64), (7, 0), (0, 9), (7, 9)] {
                    let inputs: Vec<Psr1InputArgs> =
                        (0..n_in).map(|i| Psr1InputArgs { root_index: i as u8, nullifier: fr(100 + i as u64) }).collect();
                    let outputs: Vec<Psr1OutputArgs> = (0..n_out)
                        .map(|o| Psr1OutputArgs { commitment: fr(200 + o as u64), payload: [fr(300 + o as u64); 6] })
                        .collect();
                    let mut sources = [None; PSR1_V1_N_IN];
                    for (i, slot) in sources.iter_mut().enumerate().take(n_in) {
                        *slot = Some(Psr1SourceView { shard_id: 1 + i as u64, root: fr(400 + i as u64) });
                    }
                    let act = a > 0 || s > 0;
                    let effect = act.then(|| Psr1EffectView {
                        domain_id: 1,
                        interface_identity: crate::psr1_domain_state::PSR1_V1_DOMAIN1_INTERFACE_IDENTITY,
                        admit_bound: a,
                        settle_bound: s,
                        admit_measured: a,
                        settle_measured: s,
                        account_halves: b18_declared_account_halves(
                            &reg,
                            (a > 0).then_some(&dep),
                            (s > 0).then_some(&rcp),
                        )
                        .to_vec(),
                    });
                    let view = Psr1StatementView {
                        b03: PSR1_V1_B03_DEPLOYMENT_IDENTITY,
                        chain_id: 1,
                        ephemeral_public: fr(55),
                        w_lo: 1,
                        w_hi: 2,
                        destination_shard_id: 3,
                        sources,
                        inputs: &inputs,
                        outputs: &outputs,
                        effect,
                    };
                    let l = psr1_assemble(&view).unwrap().leaves;
                    let label = format!("({n_in},{n_out}) A={a} S={s}");
                    for i in n_in..PSR1_V1_N_IN {
                        assert_eq!([l[5 + 3 * i], l[6 + 3 * i], l[7 + 3 * i]], [nil, nil, fr(14)], "{label} input slot {i}");
                    }
                    for o in n_out..PSR1_V1_N_OUT {
                        assert_eq!([l[12 + 2 * o], l[13 + 2 * o]], [fr(13), nil], "{label} output slot {o}");
                    }
                    assert_eq!(l[4], fr(n_in as u64));
                    assert_eq!(l[11], fr(n_out as u64));
                    if act {
                        // PV-22: leaves 20..24 = fr(1), fr(1), fr(A), fr(S), B16.
                        assert_eq!(
                            [l[20], l[21], l[22], l[23], l[24]],
                            [fr(1), fr(1), fr(a), fr(s), crate::psr1_domain_state::PSR1_V1_DOMAIN1_INTERFACE_IDENTITY],
                            "{label}"
                        );
                        assert_ne!(l[26], empty_b18);
                    } else {
                        assert_eq!([l[20], l[21], l[22], l[23], l[24]], [nil; 5], "{label}");
                        assert_eq!([l[25], l[26]], [direct_b17, empty_b18], "{label}");
                    }
                }
            }
        }
    }

    // ── PV-18 · PV-19 — slot binding and 27-leaf sensitivity ──────────────────

    #[test]
    fn pv_18_19_b12_is_one_based_and_slot_bound_and_every_leaf_is_bound() {
        let (ins, outs) = (fx04_inputs(), fx04_outputs());
        let a = psr1_assemble(&fx04_view(&ins, &outs)).unwrap();
        // PV-18: B12_o is evaluated with the one-based slot index.
        assert_eq!(a.leaves[13], psr1_v1_b12(1, &outs[0].payload).unwrap());
        assert_eq!(a.leaves[15], psr1_v1_b12(2, &outs[1].payload).unwrap());
        assert_ne!(a.leaves[13], psr1_v1_b12(2, &outs[0].payload).unwrap());
        let swapped = vec![outs[1], outs[0]];
        assert_ne!(psr1_assemble(&fx04_view(&ins, &swapped)).unwrap().bind, a.bind, "a slot swap changes BIND");
        // PV-19: every one of the 27 leaves is bound — a change is refused by the
        // shape gate or changes BIND; the refusals are exactly the shape-governed leaves.
        let mut refused = vec![];
        for k in 0..27usize {
            let mut l = fx04_leaves();
            l[k] = plus(&l[k], 1);
            match psr1_v1_bind(&input_from_leaves(&l)) {
                Ok(e) => assert_ne!(e.bind, a.bind, "leaf {k}"),
                Err(_) => refused.push(k),
            }
        }
        // 4: n_in 2 with a pad slot; 10: inactive B07; 11: n_out 3; 20: active leg with
        // B13a 0; 21: inactive B13a nonzero.
        assert_eq!(refused, vec![4, 10, 11, 20, 21]);
    }

    // ── PV-20 · PV-24 · BD-06 · VF-07 — identity and argument surface ─────────

    #[test]
    fn pv_20_24_bd_06_vf_07_versions_b03_and_the_argument_surface() {
        let code_ = production();
        // PV-20: the versions come from the registry; no B01/B02 numeral in this file.
        assert_eq!(ID_PSR1_CONTRACT_ENCODING_VERSION_V1, 1);
        assert_eq!(ID_PSR1_RELATION_ENCODING_VERSION_V1, 2);
        assert_eq!(code_.matches("b01: u64_to_be32(ID_PSR1_CONTRACT_ENCODING_VERSION_V1)").count(), 1);
        assert_eq!(code_.matches("b02: u64_to_be32(ID_PSR1_RELATION_ENCODING_VERSION_V1)").count(), 1);
        assert_eq!(code_.matches("b01:").count(), 1);
        assert_eq!(code_.matches("b02:").count(), 1);
        for tok in ["VERSION_V1: u64", "const B01", "const B02"] {
            assert!(!code_.contains(tok), "{tok}");
        }
        let l = fx04_leaves();
        assert_eq!((l[0], l[1]), (fr(1), fr(2)));
        // PV-24: ONE read of the compiled B03 feeds both TID (P3) and BIND (P6).
        assert_eq!(token_count(&code_, "PSR1_V1_B03_DEPLOYMENT_IDENTITY"), 2, "declaration + one read");
        let handler = fn_text(&code_, "pub fn handler(");
        assert_eq!(handler.matches("let b03 = PSR1_V1_B03_DEPLOYMENT_IDENTITY;").count(), 1);
        assert!(handler.contains("&b03,"), "TID: the P3 read receives the one value");
        assert!(handler.contains("b03,\n        chain_id"), "BIND: the statement view receives the same value");
        // BD-06: one B03 declaration program-wide; no chain id writer; no caller-supplied
        // chain / B03 / B04 / B16 / BIND / version argument.
        let mut declarations = 0;
        for f in src_files() {
            declarations += judged(&f).matches("const PSR1_V1_B03_DEPLOYMENT_IDENTITY").count();
        }
        assert_eq!(declarations, 1);
        assert!(!code_.contains("chain_id ="));
        let sig = &handler[..at(handler, "-> Result<()>")];
        let args: Vec<String> = sig
            .split(',')
            .filter_map(|p| p.split(':').next().map(|n| n.trim().trim_start_matches("pub fn handler(").trim().to_string()))
            .filter(|n| !n.is_empty() && !n.starts_with("ctx") && !n.starts_with(')'))
            .collect();
        assert_eq!(
            args,
            vec![
                "proof_a",
                "proof_b",
                "proof_c",
                "ephemeral_public",
                "w_lo",
                "w_hi",
                "admit_lamports",
                "settle_lamports",
                "inputs",
                "outputs"
            ]
        );
        for a in &args {
            for bad in ["chain", "b03", "b04", "b16", "bind", "version", "vk"] {
                assert!(!a.contains(bad), "{a}");
            }
        }
        // VF-07: the verifier receives exactly the P6 BIND, as its only public input.
        assert_eq!(PSR1_LITE_V1_PUBLIC_INPUT_COUNT, 1);
        let p6 = fn_text(&code_, "fn psr1_verify_p6(");
        assert!(p6.contains("let public_inputs: [[u8; 32]; PSR1_LITE_V1_PUBLIC_INPUT_COUNT] = [assembly.bind];"));
        assert!(p6.contains("verify_psr1_lite_v1_admitted_proof(admitted, &public_inputs)"));
        // Non-vacuity: the declaration counter sees a planted second declaration.
        assert_eq!("const PSR1_V1_B03_DEPLOYMENT_IDENTITY x const PSR1_V1_B03_DEPLOYMENT_IDENTITY".matches("const PSR1_V1_B03_DEPLOYMENT_IDENTITY").count(), 2);
    }

    // ── BD-01 · BD-08 · VF-02 ─────────────────────────────────────────────────

    #[test]
    fn bd_01_b03_rederives_from_the_program_id_and_config_pda() {
        let config = Pubkey::find_program_address(&[b"verifier_config"], &crate::ID).0;
        let mut d = hashv(&[b"cirrus:psr1-lite-v1:b03:deployment-identity:v1", crate::ID.as_ref(), config.as_ref()]).to_bytes();
        d[0] &= 0x1f;
        assert_eq!(d, PSR1_V1_B03_DEPLOYMENT_IDENTITY);
        assert!(crate::constants::is_canonical_fr(&d));
    }

    #[test]
    fn bd_08_b16_is_declared_once_written_only_by_initial_and_never_an_argument() {
        let decl = "const PSR1_V1_DOMAIN1_INTERFACE_IDENTITY";
        let mut declarations = 0;
        for f in src_files() {
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            let c = judged(&f);
            declarations += c.matches(decl).count();
            // A B16 value is never a parameter of any function.
            let mut from = 0;
            while let Some(i) = c[from..].find("fn ") {
                let start = from + i;
                from = start + 3;
                let end = c[start..].find(['{', ';']).map(|e| start + e).unwrap_or(c.len());
                let sig = &c[start..end];
                assert!(!sig.contains("interface_identity:") && !sig.contains("b16:"), "{name}: {sig}");
            }
            if name != "psr1_domain_state.rs" && name != "psr1_transition.rs" {
                assert!(!c.contains("PSR1_V1_DOMAIN1_INTERFACE_IDENTITY"), "{name}");
            }
            assert!(!c.contains("interface_identity = "), "{name}: no B16 assignment");
        }
        assert_eq!(declarations, 1);
        // Written exactly once, in `initial`.
        let f04 = production_of("psr1_domain_state.rs");
        assert_eq!(f04.matches("interface_identity: PSR1_V1_DOMAIN1_INTERFACE_IDENTITY").count(), 1);
        assert!(fn_text(&f04, "pub(crate) fn initial(").contains("interface_identity: PSR1_V1_DOMAIN1_INTERFACE_IDENTITY"));
        // The writer only READS the registration's B16.
        assert!(!production().contains("PSR1_V1_DOMAIN1_INTERFACE_IDENTITY"));
        assert!(production().contains("*registration.interface_identity()"));
    }

    #[test]
    fn vf_02_f07_vk_digest_equals_the_manifest_and_the_registry_versions() {
        let f07 = read_src(concat!("zk_vk_psr1", "_lite_v1.rs"));
        let digest = f07
            .lines()
            .find_map(|l| l.strip_prefix("// VK sha256: "))
            .expect("F-07 header digest")
            .trim()
            .to_string();
        assert_eq!(digest, "334969957f6a6d19578c0ee0619fa70d88aad6ad2f560737b224035150fdc31e");
        let manifest = std::fs::read_to_string(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/zk/psr1_lite_v1/artifact_manifest.json"),
        )
        .unwrap();
        let field = |k: &str| -> String {
            let at = manifest.find(&format!("\"{k}\":")).unwrap_or_else(|| panic!("{k}"));
            manifest[at + k.len() + 3..].split([',', '\n']).next().unwrap().trim().trim_matches('"').to_string()
        };
        assert_eq!(field("verification_key_hash_sha256"), digest);
        assert_eq!(field("contract_encoding_version_b01"), ID_PSR1_CONTRACT_ENCODING_VERSION_V1.to_string());
        assert_eq!(field("relation_encoding_version_b02"), ID_PSR1_RELATION_ENCODING_VERSION_V1.to_string());
        let order = &manifest[at(&manifest, "\"public_inputs_order\":")..];
        let order = &order[..at(order, "]")];
        assert_eq!(order.matches('"').count(), 4, "one entry: {order}");
        assert!(order.contains("\"BIND\""));
    }

    // ── PV-21 — the B11 storage-error mapping (§21) ───────────────────────────

    #[test]
    fn pv_21_storage_error_mapping_is_exact() {
        use Psr1KeyClass::{Nullifier, Tid};
        use Psr1StorageError as E;
        let cases: Vec<(E, Psr1KeyClass, ShieldedPoolError)> = vec![
            (E::ShardIdZero, Tid, ShieldedPoolError::Psr1ShardIdZero),
            (E::NonCanonicalKey, Nullifier, ShieldedPoolError::Psr1NonCanonicalNullifier),
            (E::NonCanonicalKey, Tid, ShieldedPoolError::Psr1InternalInvariant),
            (E::PadNullifierKey, Nullifier, ShieldedPoolError::Psr1PadNullifierAsActive),
            (E::NonCanonicalDeploymentIdentity, Tid, ShieldedPoolError::Psr1InternalInvariant),
            (E::NonCanonicalEphemeral, Tid, ShieldedPoolError::Psr1NonCanonicalEphemeral),
            (E::NonCanonicalLeaf, Tid, ShieldedPoolError::Psr1NonCanonicalCommitment),
            (E::PadCommitmentLeaf, Tid, ShieldedPoolError::Psr1PadCommitmentAsActive),
            (E::CapacityExceeded, Tid, ShieldedPoolError::Psr1ShardCapacityExceeded),
            (E::PayloadCountExceeded, Tid, ShieldedPoolError::Psr1OutputCountExceeded),
            (E::NonCanonicalPayload, Tid, ShieldedPoolError::Psr1NonCanonicalPayload),
            (E::Invariant(Psr1StorageInvariant::BumpNotCanonical), Tid, ShieldedPoolError::Psr1InternalInvariant),
            (E::HFold(Psr1HFoldError::NonCanonicalInput { index: 1 }), Tid, ShieldedPoolError::HashComputationFailed),
        ];
        for (e, class, expected) in cases {
            let label = format!("{e:?}/{class:?}");
            assert_eq!(number::<()>(Err(psr1_storage_error(e, class))), code(expected), "{label}");
        }
        // The B06 frontier refusal shares the HFold arm (its type is not nameable here).
        assert!(production().contains(
            "Psr1StorageError::HFold(_) | Psr1StorageError::Frontier(_) => {\n            error!(ShieldedPoolError::HashComputationFailed)"
        ));
        // F04's effect errors map one-to-one onto 6083…6088 and 6075.
        for (e, expected) in [
            (Psr1EffectError::AdmitMeasurementMismatch, ShieldedPoolError::Psr1AdmitMeasurementMismatch),
            (Psr1EffectError::SettleMeasurementMismatch, ShieldedPoolError::Psr1SettleMeasurementMismatch),
            (Psr1EffectError::InsufficientReserve, ShieldedPoolError::Psr1InsufficientReserve),
            (Psr1EffectError::LiabilityOverflow, ShieldedPoolError::Psr1LiabilityOverflow),
            (Psr1EffectError::LiabilityUnderflow, ShieldedPoolError::Psr1LiabilityUnderflow),
            (Psr1EffectError::ReserveInvariantViolated, ShieldedPoolError::Psr1ReserveInvariantViolated),
            (Psr1EffectError::InternalInvariant, ShieldedPoolError::Psr1InternalInvariant),
        ] {
            assert_eq!(number::<()>(Err(psr1_effect_error(e))), code(expected));
        }
    }

    // ── CT-16 (F01) · AT-08 · B01-R12′ — structure and order ─────────────────

    #[test]
    fn ct_16_at_08_r12p_admission_validation_effects_proof_persistence_order() {
        let code_ = production();
        let handler = fn_text(&code_, "pub fn handler(");
        // CT-16: one admission, the handler's first action; every decompression in F07.
        assert_eq!(code_.matches("admit_psr1_lite_v1_compressed_proof(").count(), 1);
        assert_eq!(code_.matches("verify_psr1_lite_v1_admitted_proof(").count(), 1);
        for forbidden in ["decompress_", "groth16_solana", "Groth16Verifier"] {
            assert!(!code_.contains(forbidden), "{forbidden}");
        }
        let body = &handler[at(handler, "{") + 1..];
        let first_stmt = body.trim_start();
        assert!(first_stmt.starts_with("let admitted = Box::new(admit_psr1_lite_v1_compressed_proof("), "PT first");
        // The handler's phase calls in the one pinned order (AT-08, repair §5.4 R12′):
        // PT → P1 → P2 → P3 → P3.9 → P4 → P5/P6 → P7.
        let p39 = "require_keys_eq!(\n        ctx.accounts.system_program.key(),\n        anchor_lang::system_program::ID,\n        anchor_lang::error::ErrorCode::InvalidProgramId\n    );";
        let order = [
            "admit_psr1_lite_v1_compressed_proof(",
            "psr1_check_p1(",
            "psr1_check_p2(",
            "psr1_read_p3(",
            p39,
            "psr1_execute_p4(",
            "psr1_effect_view(",
            "psr1_verify_p6(",
            "psr1_persist_p7(",
        ];
        let positions: Vec<usize> = order.iter().map(|t| at(handler, t)).collect();
        for w in positions.windows(2) {
            assert!(w[0] < w[1], "handler phase order");
        }
        for t in order {
            assert_eq!(handler.matches(t).count(), 1, "{t}: exactly once in the handler");
        }
        // P3.9 is unconditional: not inside any branch of the handler.
        let before_p39 = &handler[..at(handler, p39)];
        assert_eq!(before_p39.matches('{').count() - before_p39.matches('}').count(), 1, "P3.9 at handler top level");
        // No CPI token, lamport write or persistent write lives in PT…P3 or the handler;
        // they exist only in the P4 / P7 bodies, which the handler calls after P3.9.
        let p4 = fn_text(&code_, "fn psr1_execute_p4(");
        let p7 = fn_text(&code_, "fn psr1_persist_p7(");
        let helper = fn_text(&code_, "fn psr1_create_canonical_pda<");
        for (name, f) in [
            ("handler", handler),
            ("p1", fn_text(&code_, "pub(crate) fn psr1_check_p1(")),
            ("p2", fn_text(&code_, "pub(crate) fn psr1_check_p2(")),
            ("p3", fn_text(&code_, "fn psr1_read_p3(")),
            ("p6", fn_text(&code_, "fn psr1_verify_p6(")),
            ("assemble", fn_text(&code_, "pub(crate) fn psr1_assemble(")),
        ] {
            for t in ["transfer(", "invoke_signed(", "allocate(", "assign(", "try_borrow_mut_lamports", "set_liability(", "append_positive_outputs(", "psr1_write_exact(", "psr1_create_canonical_pda("] {
                assert!(!f.contains(t), "{name} carries {t}");
            }
        }
        // AT-08: ADMIT before SETTLE; each measured before the liability update.
        assert!(at(p4, "transfer(") < at(p4, "try_borrow_mut_lamports"));
        assert!(at(p4, "measure_admit(") < at(p4, "measure_settle("));
        assert!(at(p4, "measure_settle(") < at(p4, "next_liability("));
        // Persistent writes only in P7, after the verify call in the handler.
        for t in ["set_liability(", "append_positive_outputs(", "psr1_write_exact(", "psr1_create_canonical_pda("] {
            assert!(p7.contains(t), "{t} in P7");
        }
        // B17 is formed from the P4 measurements (effect view after P4, assembly in P6).
        let assemble = fn_text(&code_, "pub(crate) fn psr1_assemble(");
        assert!(assemble.contains("u64_to_be32(effect.admit_measured)") && assemble.contains("u64_to_be32(effect.settle_measured)"));
        assert!(at(assemble, "psr1_v1_b18(") < at(assemble, "psr1_v1_b17("));
        assert!(at(assemble, "psr1_v1_b17(") < at(assemble, "psr1_v1_bind("));
        // R12′: the helper's FIRST statement is the identity reassertion (same key, same error).
        let hbody = helper[at(helper, ") -> Result<()> {") + ") -> Result<()> {".len()..].trim_start();
        assert!(hbody.starts_with(
            "require_keys_eq!(\n        *system_program.key,\n        anchor_lang::system_program::ID,\n        anchor_lang::error::ErrorCode::InvalidProgramId\n    );"
        ));
        assert_eq!(code_.matches("anchor_lang::error::ErrorCode::InvalidProgramId").count(), 2, "P3.9 + the reassertion");
        // Non-vacuity: the order check fails on a planted reversed pair.
        let planted = "psr1_execute_p4( x require_keys_eq!(";
        assert!(at(planted, "psr1_execute_p4(") < at(planted, "require_keys_eq!("));
    }

    // ── WI-11 · B01-R11 · R12′ · R13 · R14 — the CPI allowlist and FUND ───────

    #[test]
    fn wi_11_b01_r11_fund_construction_metas_flags_and_fixed_target() {
        let payer = Pubkey::new_from_array([0x0a; 32]);
        let target = Pubkey::new_from_array([0x0b; 32]);
        let reserve = Pubkey::new_from_array([0x0c; 32]);
        let owner = crate::ID;
        for kind in [Psr1Fund::CreateAccount { lamports: 1_224_960, space: 52 }, Psr1Fund::TopUp { lamports: 77 }] {
            let builder = match kind {
                Psr1Fund::CreateAccount { lamports, space } => {
                    system_instruction::create_account(&payer, &target, lamports, space, &owner)
                }
                Psr1Fund::TopUp { lamports } => system_instruction::transfer(&payer, &target, lamports),
            };
            // R11: without the sync key, FUND is exactly the builder's instruction.
            let plain = psr1_fund_instruction(kind, &payer, &target, &owner, None);
            assert_eq!(plain, builder, "{kind:?}");
            // With it: the builder's metas unchanged, then the reserve LAST, read-only and
            // non-signer; data and program id unchanged.
            let synced = psr1_fund_instruction(kind, &payer, &target, &owner, Some(&reserve));
            assert_eq!(synced.program_id, builder.program_id);
            assert_eq!(synced.data, builder.data);
            assert_eq!(synced.accounts.len(), builder.accounts.len() + 1);
            assert_eq!(synced.accounts[..builder.accounts.len()], builder.accounts[..]);
            let last = synced.accounts.last().unwrap();
            assert_eq!(*last, AccountMeta::new_readonly(reserve, false));
            assert!(!last.is_writable && !last.is_signer, "B01-R10: read-only, non-signer");
            // R12′: the built target is the canonical System Program id, both kinds.
            assert_eq!(synced.program_id, anchor_lang::system_program::ID);
            assert_eq!(plain.program_id, anchor_lang::system_program::ID);
            // Base metas: create [P (w,s), T (w,s)]; top-up [P (w,s), T (w,-)].
            assert_eq!(builder.accounts[0], AccountMeta::new(payer, true));
            match kind {
                Psr1Fund::CreateAccount { .. } => assert_eq!(builder.accounts[1], AccountMeta::new(target, true)),
                Psr1Fund::TopUp { .. } => assert_eq!(builder.accounts[1], AccountMeta::new(target, false)),
            }
        }
    }

    #[test]
    fn wi_11_b01_r11_r12p_r13_r14_scans_of_the_cpi_surface() {
        let code_ = production();
        let helper = fn_text(&code_, "fn psr1_create_canonical_pda<");
        let construction = fn_text(&code_, "fn psr1_fund_instruction(");
        let p4 = fn_text(&code_, "fn psr1_execute_p4(");
        let p7 = fn_text(&code_, "fn psr1_persist_p7(");
        // WI-11 (B01 amendment §6.9.1): the Anchor `transfer(` wrapper only in P4.2.
        let wrapper_transfers = |c: &str| c.matches("transfer(").count() - c.matches("system_instruction::transfer(").count();
        assert_eq!(wrapper_transfers(&code_), 1);
        assert_eq!(wrapper_transfers(p4), 1);
        // `allocate(` / `assign(` wrappers only in the helper.
        for w in ["allocate(", "assign("] {
            assert_eq!(code_.matches(w).count(), 1, "{w}");
            assert_eq!(helper.matches(w).count(), 1, "{w}");
        }
        // The canonical builders only in the helper's pure construction.
        for b in ["system_instruction::create_account(", "system_instruction::transfer("] {
            assert_eq!(code_.matches(b).count(), 1, "{b}");
            assert_eq!(construction.matches(b).count(), 1, "{b}");
        }
        // Exactly one raw invocation (FUND), inside the helper; nothing unchecked or hand-built.
        assert_eq!(code_.matches("invoke_signed(").count(), 1);
        assert_eq!(helper.matches("invoke_signed(").count(), 1);
        for forbidden in ["invoke(", "invoke_unchecked", "invoke_signed_unchecked", ".program_id =", "solana_cpi", "sol_invoke_signed"] {
            assert!(!code_.contains(forbidden), "{forbidden}");
        }
        let literal = |c: &str| {
            c.match_indices("Instruction {")
                .filter(|(i, _)| {
                    let rest = c[i + "Instruction {".len()..].trim_start();
                    rest.starts_with("program_id") || rest.starts_with("accounts") || rest.starts_with("data")
                })
                .count()
        };
        assert_eq!(literal(&code_), 0, "no hand-built Instruction literal");
        assert_eq!(literal("Instruction { program_id: x, accounts: y, data: z }"), 1, "non-vacuity");
        // The only CPI targets: P4.2's wrapper (builder-fixed System id) and FUND / the
        // wrappers in the helper. No account supplies a target.
        assert_eq!(code_.matches("CpiContext::").count(), 3, "ADMIT, allocate, assign");
        // R11: the one meta append is read-only and non-signer; nothing writable or
        // signing is built; no flag rewrite; no fabricated AccountInfo.
        assert_eq!(code_.matches("AccountMeta::new_readonly(").count(), 1);
        assert_eq!(construction.matches("AccountMeta::new_readonly(*reserve, false)").count(), 1);
        for forbidden in ["AccountMeta::new(", "AccountMeta {", "set_is_writable", "set_is_signer", "AccountInfo {", "AccountInfo::new("] {
            assert!(!code_.contains(forbidden), "{forbidden}");
        }
        // No registration seeds anywhere: the registration is never a signer.
        assert!(!code_.contains(concat!("PSR1_DOMAIN_", "REGISTRATION_SEED")));
        assert_eq!(code_.matches("psr1_domain_registration_address(").count(), 1, "P3.6 address check only");
        // R13: the helper takes no account slice and reads no remaining accounts; the
        // sync source is only declared #9, under SYNC_R, in P7.
        let helper_sig = &helper[..at(helper, ") -> Result<()>")];
        assert!(!helper_sig.contains("&[AccountInfo") && !helper_sig.contains("Vec<AccountInfo"));
        assert!(helper_sig.contains("sync_reserve: Option<&AccountInfo<'info>>"));
        assert_eq!(code_.matches("remaining_accounts").count(), 1, "P1.5 presence only");
        assert!(code_.contains("remaining_empty: ctx.remaining_accounts.is_empty()"));
        assert!(p7.contains(
            "let sync_r = settle_lamports > 0\n        && accounts.recipient.as_ref().map(|r| r.key()) == Some(accounts.payer.key());"
        ));
        assert_eq!(p7.matches("sync_reserve.as_ref(),").count(), 2, "P7.1 and P7.2, the same value");
        assert!(at(p7, "let sync_reserve = if sync_r {") < at(p7, "psr1_create_canonical_pda("));
        assert!(fn_text(p7, "let sync_reserve = if sync_r {").contains(".domain_registration"));
        assert_eq!(code_.matches("sync_reserve").count() - helper.matches("sync_reserve").count(), p7.matches("sync_reserve").count());
        // FUND appends the sync AccountInfo exactly when it appends the meta (infos =
        // the metas' accounts, in meta order).
        assert!(helper.contains("let mut infos = vec![payer.clone(), target.clone()];\n        infos.extend(sync_reserve.cloned());"));
        assert!(helper.contains("psr1_fund_instruction(kind, payer.key, target.key, program_id, sync_reserve.map(|r| r.key))"));
        // Duplicate privileges cannot union: the reserve is never the payer or target.
        assert!(helper.contains("reserve.key != payer.key && reserve.key != target.key"));
        // R14: B18 is still formed over the three declared roles; the sync meta enters
        // no statement material.
        let effect_view = fn_text(&code_, "fn psr1_effect_view(");
        assert!(effect_view.contains("b18_declared_account_halves(\n            &registration.key(),\n            depositor.as_ref(),\n            recipient.as_ref(),\n        )"));
        let assemble = fn_text(&code_, "pub(crate) fn psr1_assemble(");
        assert!(assemble.contains("psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &effect.account_halves, &[])"));
        for f in [effect_view, assemble, fn_text(&code_, "fn psr1_verify_p6(")] {
            assert!(!f.contains("sync"), "no statement input from the sync rule");
        }
        // Non-vacuity of the invocation counter.
        assert_eq!("invoke_signed(a) invoke_signed(b)".matches("invoke_signed(").count(), 2);
    }

    // ── WI-04 · WI-06 · WI-07 · WI-13 · WI-14 ─────────────────────────────────

    #[test]
    fn wi_04_06_07_13_14_isolation_freeze_and_measurement_scans() {
        // WI-04: psr1_state.rs lines 1–662 are the B11 freeze except doc-comment lines 14 and 16, which carry the published substitutions.
        let state = read_src("psr1_state.rs");
        let prefix: String = state.split_inclusive('\n').take(662).collect();
        let digest: String = hashv(&[prefix.as_bytes()]).to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, "6d5f3b1f8b146bc1b8145f8d8dfe1c8d2b22c0f8d1cabb9cd20a6c06defab9b7");
        let code_ = production();
        let b12_files = [
            "instructions/psr1_transition.rs",
            "instructions/psr1_init_shard.rs",
            "instructions/psr1_domain_registry.rs",
            "psr1_domain_state.rs",
        ];
        // WI-06: no re-init / destructive token in any B12 file; the only lamport debit
        // is the registration in F01 P4.3 (one debit, one credit, in P4 only).
        for f in b12_files {
            let c = production_of(f);
            for t in ["init_if_needed", concat!("clo", "se"), concat!("real", "loc"), concat!("re", "size")] {
                assert_eq!(token_count(&c, t), 0, "{f} carries {t}");
            }
        }
        assert_eq!(code_.matches("try_borrow_mut_lamports").count(), 2);
        let p4 = fn_text(&code_, "fn psr1_execute_p4(");
        assert!(p4.contains("**reserve.try_borrow_mut_lamports()? = debited;"));
        assert!(p4.contains("**recipient.try_borrow_mut_lamports()? = credited;"));
        assert!(at(p4, "settle_admissible(") < at(p4, "try_borrow_mut_lamports"));
        for f in &b12_files[1..] {
            let c = production_of(f);
            assert!(!c.contains("try_borrow_mut_lamports") && !c.contains("set_lamports"), "{f}");
        }
        // WI-07: no mock path in any B12 file or in the PSR verifier entries.
        for f in b12_files {
            let c = production_of(f);
            assert!(!c.contains(concat!("mock", "-verifier")) && !c.contains(concat!("mock", "_verifier")) && !c.contains("cfg(feature"), "{f}");
        }
        // WI-13 (SC-1): `set_liability` is called only by the writer, `set_active` only
        // by the registry; F03 / F04 write no lamports.
        for f in src_files() {
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            let rel = f.strip_prefix(src_dir()).unwrap().to_string_lossy().to_string();
            let c = production_of(&rel);
            let calls = |tok: &str| c.matches(tok).count() - c.matches(&format!("fn {tok}")).count();
            match name.as_str() {
                "psr1_transition.rs" => assert_eq!(calls("set_liability("), 1),
                "psr1_domain_registry.rs" => assert_eq!(calls("set_active("), 1),
                _ => {
                    assert_eq!(calls("set_liability("), 0, "{name}");
                    if name != "psr1_domain_state.rs" {
                        assert_eq!(c.matches(".set_active(").count(), 0, "{name}");
                    }
                }
            }
        }
        // WI-14: per leg, snapshot → move → reload → equality, exactly once.
        let admit = &p4[at(p4, "if admit_lamports > 0 {")..at(p4, "let mut settled = 0u64;")];
        let settle = &p4[at(p4, "if settle_lamports > 0 {")..];
        for (leg, s, steps) in [
            ("admit", admit, ["let dp0 = depositor.lamports();", "transfer(", "r1 = reserve.lamports();", "measure_admit("]),
            ("settle", settle, ["let rc0 = recipient.lamports();", "try_borrow_mut_lamports", "let r2 = reserve.lamports();", "measure_settle("]),
        ] {
            let pos: Vec<usize> = steps.iter().map(|t| at(s, t)).collect();
            assert!(pos.windows(2).all(|w| w[0] < w[1]), "{leg}: measurement order");
            assert_eq!(s.matches(steps[3]).count(), 1, "{leg}: measured once");
        }
    }

    // ── RP-04 · RP-08 · CL-06h · RV-06 ────────────────────────────────────────

    #[test]
    fn rp_04_08_cl_06h_rv_06_replay_addresses_no_destructive_or_surplus_path() {
        let code_ = production();
        // RP-04: replay addresses only through the B11 wrappers; the helper only
        // re-asserts the wrapper's address with the wrapper's bump.
        assert_eq!(code_.matches("psr1_nullifier_marker_address(").count(), 1);
        assert_eq!(code_.matches("psr1_publication_record_address(").count(), 1);
        assert!(!code_.contains("find_program_address("));
        assert_eq!(code_.matches("create_program_address(").count(), 1);
        assert!(fn_text(&code_, "fn psr1_create_canonical_pda<").contains("Pubkey::create_program_address(signer_seeds, program_id)"));
        // RP-08: no destructive path — nothing closes, shrinks, reassigns to System or
        // drains a PSR account; `assign(` only gives the target to this program.
        for t in [concat!("clo", "se"), concat!("real", "loc"), concat!("re", "size"), "set_lamports"] {
            assert_eq!(token_count(&code_, t), 0, "{t}");
        }
        let helper = fn_text(&code_, "fn psr1_create_canonical_pda<");
        assert!(helper.contains("Assign {\n                    account_to_assign: target.clone(),\n                },\n                &seeds,\n            ),\n            program_id,"));
        // CL-06h: replay classification has no lamport-presence rule.
        assert!(!fn_text(&code_, "fn psr1_classify_target(").contains("lamports"));
        // RV-06: the only reserve debit is the settle, after its admissibility check, and
        // its amount is exactly S; there is no surplus-debit path.
        let p4 = fn_text(&code_, "fn psr1_execute_p4(");
        assert_eq!(p4.matches("checked_sub(").count(), 1);
        assert!(p4.contains("let debited = r1\n            .checked_sub(settle_lamports)"));
        assert!(at(p4, "settle_admissible(r1, rent_floor, settle_lamports)") < at(p4, "let debited"));
    }

    // ── IDL-01…05 · AS-06 · EV-02 · CT-17 — the outer surface ─────────────────

    #[test]
    fn idl_01_discriminators_are_pinned() {
        assert_eq!(crate::instruction::Psr1InitShard::DISCRIMINATOR, h64_8("0573942ddc0c3317"));
        assert_eq!(crate::instruction::Psr1InitDomain::DISCRIMINATOR, h64_8("1d1fb7c5f9e45a97"));
        assert_eq!(crate::instruction::Psr1SetDomainActive::DISCRIMINATOR, h64_8("03b6aa66d5a5e28b"));
        assert_eq!(crate::instruction::Psr1Transition::DISCRIMINATOR, h64_8("a9844cb2ed128b0a"));
        assert_eq!(Psr1ShardFrontier::DISCRIMINATOR, h64_8("01f746bf3f88d0af"));
        assert_eq!(Psr1DomainRegistration::DISCRIMINATOR, h64_8("a53eafe47ba6da3a"));
        assert_eq!(Psr1TransitionAccepted::DISCRIMINATOR, h64_8("4dbec1203b28bd51"));
    }

    fn h64_8(s: &str) -> &'static [u8] {
        Box::leak(hexv(s).into_boxed_slice())
    }

    #[test]
    fn idl_03_as_06_account_lists_order_and_flags() {
        let k = |b: u8| Pubkey::new_from_array([b; 32]);
        let full = crate::accounts::Psr1Transition {
            payer: k(1),
            config: k(2),
            destination_frontier: k(3),
            source_frontier_1: Some(k(4)),
            source_frontier_2: Some(k(5)),
            nullifier_marker_1: Some(k(6)),
            nullifier_marker_2: Some(k(7)),
            publication_record: k(8),
            domain_registration: Some(k(9)),
            depositor: Some(k(10)),
            recipient: Some(k(11)),
            system_program: anchor_lang::system_program::ID,
        };
        let metas = full.to_account_metas(None);
        // §14.2, in IDL order: (key, writable, signer).
        let expected = [
            (k(1), true, true),
            (k(2), false, false),
            (k(3), true, false),
            (k(4), false, false),
            (k(5), false, false),
            (k(6), true, false),
            (k(7), true, false),
            (k(8), true, false),
            (k(9), true, false),
            (k(10), true, true),
            (k(11), true, false),
            (anchor_lang::system_program::ID, false, false),
        ];
        assert_eq!(metas.len(), 12, "§14.2: twelve accounts; B01 / P3.9 add none");
        for (m, (key, w, s)) in metas.iter().zip(expected) {
            assert_eq!((m.pubkey, m.is_writable, m.is_signer), (key, w, s));
        }
        // Absent optional accounts encode as the program id, read-only.
        let none = crate::accounts::Psr1Transition {
            source_frontier_1: None,
            source_frontier_2: None,
            nullifier_marker_1: None,
            nullifier_marker_2: None,
            domain_registration: None,
            depositor: None,
            recipient: None,
            ..full
        };
        let metas = none.to_account_metas(None);
        assert_eq!(metas.len(), 12);
        for i in [3usize, 4, 5, 6, 8, 9, 10] {
            assert_eq!(metas[i], AccountMeta::new_readonly(crate::ID, false), "slot {i}");
        }
        // §14.3–§14.5.
        let shard = crate::accounts::Psr1InitShard { admin: k(1), config: k(2), frontier: k(3), system_program: k(4) };
        let flags = |m: Vec<AccountMeta>| m.iter().map(|m| (m.is_writable, m.is_signer)).collect::<Vec<_>>();
        assert_eq!(flags(shard.to_account_metas(None)), vec![(true, true), (false, false), (true, false), (false, false)]);
        let domain = crate::accounts::Psr1InitDomain { admin: k(1), config: k(2), domain_registration: k(3), system_program: k(4) };
        assert_eq!(flags(domain.to_account_metas(None)), vec![(true, true), (false, false), (true, false), (false, false)]);
        let status = crate::accounts::Psr1SetDomainActive { admin: k(1), config: k(2), domain_registration: k(3) };
        assert_eq!(flags(status.to_account_metas(None)), vec![(false, true), (false, false), (true, false)]);
        // AS-06: no Anchor `init` in the writer; exactly one in each provisioning file.
        let inits = |c: &str| {
            let mut n = 0;
            for attr in c.split("#[account(").skip(1) {
                let attr = &attr[..attr.find(")]").unwrap_or(attr.len())];
                n += token_count(attr, "init");
                assert_eq!(token_count(attr, "init_if_needed") + token_count(attr, "zero"), 0);
            }
            n
        };
        assert_eq!(inits(&production()), 0);
        assert_eq!(inits(&production_of("instructions/psr1_init_shard.rs")), 1);
        assert_eq!(inits(&production_of("instructions/psr1_domain_registry.rs")), 1);
        assert_eq!(inits("#[account(init, payer = a)] x #[account(mut)]"), 1, "non-vacuity");
        // The P3.9 realization is a handler comparison, never an address constraint:
        // `system_program` carries no attribute at all.
        let accounts = fn_text_like_struct(&production(), "pub struct Psr1Transition<'info> {");
        assert!(accounts.contains("    pub recipient: Option<UncheckedAccount<'info>>,\n\n    pub system_program: Program<'info, System>,\n}"));
        assert!(!accounts.contains("address ="));
    }

    fn fn_text_like_struct(code: &str, head: &str) -> String {
        let s = at(code, head);
        let e = s + at(&code[s..], "\n}\n") + 3;
        code[s..e].to_string()
    }

    #[test]
    fn idl_04_ct_17_argument_layout_and_d() {
        let input = Psr1InputArgs { root_index: 5, nullifier: [0x11; 32] };
        let output = Psr1OutputArgs { commitment: [0x22; 32], payload: [[0x33; 32]; PSR1_V1_PAYLOAD_COMPONENT_COUNT] };
        for (n_in, n_out) in [(0usize, 0usize), (1, 0), (0, 1), (2, 2)] {
            let ix = crate::instruction::Psr1Transition {
                proof_a: [1; 32],
                proof_b: [2; 64],
                proof_c: [3; 32],
                ephemeral_public: [4; 32],
                w_lo: 5,
                w_hi: 6,
                admit_lamports: 7,
                settle_lamports: 8,
                inputs: vec![input; n_in],
                outputs: vec![output; n_out],
            };
            let d = ix.data();
            assert_eq!(d.len(), 208 + 33 * n_in + 224 * n_out, "D at ({n_in},{n_out})");
            assert_eq!(&d[..8], crate::instruction::Psr1Transition::DISCRIMINATOR);
            // proof_a [u8;32], proof_b [u8;64], proof_c [u8;32], E, then the u64s in order.
            assert_eq!(&d[8..40], &[1u8; 32]);
            assert_eq!(&d[40..104], &[2u8; 64]);
            assert_eq!(&d[104..136], &[3u8; 32]);
            assert_eq!(&d[136..168], &[4u8; 32]);
            for (i, v) in [5u64, 6, 7, 8].iter().enumerate() {
                assert_eq!(d[168 + 8 * i..176 + 8 * i], v.to_le_bytes());
            }
        }
        assert_eq!(208 + 33 * 2 + 224 * 2, 722, "CT-17: D = 722 at (2,2)");
        assert_eq!(PSR1_V1_PAYLOAD_COMPONENT_COUNT, 6);
        let shard = crate::instruction::Psr1InitShard { shard_id: 9 }.data();
        assert_eq!(shard.len(), 16);
        let status = crate::instruction::Psr1SetDomainActive { active: true }.data();
        assert_eq!(status.len(), 9);
        assert_eq!(crate::instruction::Psr1InitDomain {}.data().len(), 8);
    }

    #[test]
    fn idl_05_errors_6050_6088_in_order_and_existing_codes_unchanged() {
        use ShieldedPoolError as S;
        let b12 = [
            S::Psr1InputCountExceeded,
            S::Psr1OutputCountExceeded,
            S::Psr1AccountShapeMismatch,
            S::Psr1WindowInverted,
            S::Psr1WindowNotOpen,
            S::Psr1WindowExpired,
            S::Psr1NonCanonicalEphemeral,
            S::Psr1ZeroEphemeral,
            S::Psr1NonCanonicalNullifier,
            S::Psr1PadNullifierAsActive,
            S::Psr1NullifiersNotStrictlyAscending,
            S::Psr1NonCanonicalCommitment,
            S::Psr1PadCommitmentAsActive,
            S::Psr1NonCanonicalPayload,
            S::Psr1RootIndexOutOfRange,
            S::Psr1FrontierAddressMismatch,
            S::Psr1SourceFrontierInvalid,
            S::Psr1RootNotRetained,
            S::Psr1ShardCapacityExceeded,
            S::Psr1PublicationRecordAddressMismatch,
            S::Psr1TransitionAlreadyAccepted,
            S::Psr1NullifierMarkerAddressMismatch,
            S::Psr1NullifierAlreadyConsumed,
            S::Psr1TargetAccountInvalid,
            S::Psr1BindRecomputationFailed,
            S::Psr1InternalInvariant,
            S::Psr1ShardIdZero,
            S::Psr1DomainRegistrationAddressMismatch,
            S::Psr1DomainRegistrationNonconforming,
            S::Psr1DomainInactive,
            S::Psr1DomainStatusUnchanged,
            S::Psr1DepositorInvalid,
            S::Psr1RecipientInvalid,
            S::Psr1AdmitMeasurementMismatch,
            S::Psr1SettleMeasurementMismatch,
            S::Psr1InsufficientReserve,
            S::Psr1LiabilityOverflow,
            S::Psr1LiabilityUnderflow,
            S::Psr1ReserveInvariantViolated,
        ];
        assert_eq!(b12.len(), 39);
        for (i, e) in b12.into_iter().enumerate() {
            assert_eq!(u32::from(e), 6050 + i as u32);
        }
        for (e, n) in [(S::Paused, 6000), (S::UnauthorizedAdmin, 6013), (S::InvalidProof, 6035), (S::HashComputationFailed, 6037), (S::NotPaused, 6049)] {
            assert_eq!(u32::from(e), n);
        }
        // P3.9 reuses Anchor's own code; B01 adds no variant.
        assert_eq!(u32::from(anchor_lang::error::ErrorCode::InvalidProgramId), 3008);
        assert_eq!(u32::from(anchor_lang::error::ErrorCode::InvalidProgramExecutable), 3009);
    }

    #[test]
    fn ev_02_event_field_set_is_exactly_the_contract() {
        let ev = Psr1TransitionAccepted {
            destination_shard_id: 1,
            first_leaf_index: 2,
            inserted_count: 3,
            post_root: Some([4; 32]),
            admit_lamports: 5,
            settle_lamports: 6,
        };
        let mut bytes = Vec::new();
        ev.serialize(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 8 + 4 + 1 + 1 + 32 + 8 + 8);
        // Exhaustive destructuring: an added field (a key, NF, TID or payload) stops this
        // test from compiling.
        let Psr1TransitionAccepted {
            destination_shard_id: _,
            first_leaf_index: _,
            inserted_count: _,
            post_root: _,
            admit_lamports: _,
            settle_lamports: _,
        } = ev;
    }
}

#[cfg(test)]
mod b13_client_parity {
    // B13 host carrier (B13 contract §7.13, §10.9, §12.3.3).
    //
    // `emit_b13_client_parity` reads the envelope in PSR1_B13_CLIENT_CASES_V1 — INPUTS
    // only, one case per line, `<KIND>|<id>|k=v|…` with a closed field set per kind —
    // runs the named production functions of this crate on them, and writes one framed
    // result: one LF, BEGIN, `ENVELOPE|sha256=…|cases=n`, one outcome line per case,
    // END. Every case is evaluated before anything is written, and a malformed envelope
    // panics before the frame opens. No expected value can enter: an undeclared field
    // such as `expect=` is E05_UNKNOWN_FIELD. With the variable absent the test is inert,
    // and an inert pass is evidence of nothing.
    //
    // Naming: every carrier-local name starts with b13_ (B13 for types), so nothing
    // declared here can match a token a whole-file scan of this file judges.

    use super::*;
    use crate::psr1_domain_state::PSR1_V1_DOMAIN1_INTERFACE_IDENTITY;
    use crate::psr1_state::psr1_shard_frontier_address;
    use anchor_lang::{
        AccountDeserialize, AccountSerialize, AnchorDeserialize, Discriminator, Event,
        InstructionData, ToAccountMetas,
    };
    use shielded_pool_interface::verifier_config_pda;
    use solana_program::hash::hashv;
    use std::collections::BTreeMap;
    use std::io::Write;

    const B13_CARRIER: &str = "PSR1_B13_CLIENT_CASES_V1";
    const B13_BEGIN: &str = "<<<PSR1_B13_CLIENT_V1_BEGIN>>>";
    const B13_END: &str = "<<<PSR1_B13_CLIENT_V1_END>>>";
    const B13_MAX_BYTES: usize = 262_144;
    const B13_MAX_CASES: usize = 256;
    const B13_MAX_ID: usize = 48;

    type B13Key = [u8; 32];

    // ── The closed per-kind field sets ──────────────────────────────────────────

    const B13_KINDS: [(&str, &[&str]); 20] = [
        ("DEPLOY", &[]),
        ("TID", &["b03", "e"]),
        ("PDA_RECORD", &["program", "tid"]),
        ("PDA_MARKER", &["program", "nf"]),
        ("PDA_FRONTIER", &["program", "shard"]),
        ("PDA_REGISTRATION", &["program"]),
        ("FRONTIER_MATCH", &["program", "address", "frontier"]),
        ("B16", &[]),
        ("B18", &["reserve", "depositor", "recipient"]),
        ("B17", &["b16", "b18", "a", "s"]),
        (
            "ASSEMBLE",
            &["chain_id", "e", "w_lo", "w_hi", "dest", "src1", "src2", "inputs", "outputs", "effect"],
        ),
        ("ADMIT", &["a", "b", "c"]),
        ("VERIFY", &["a", "b", "c", "bind"]),
        ("IX_DECODE", &["data"]),
        (
            "IX_ENCODE",
            &["proof_a", "proof_b", "proof_c", "e", "w_lo", "w_hi", "admit", "settle", "inputs", "outputs"],
        ),
        ("SER_RECORD", &["e", "payloads"]),
        ("SER_FRONTIER", &["program", "shard", "batches"]),
        ("SER_REGISTRATION", &["bump", "active", "liability"]),
        ("SER_MARKER", &[]),
        ("SER_EVENT", &["dest", "first", "count", "post_root", "admit", "settle"]),
    ];

    // PROV_ENCODE and METAS: the closed field set is fixed by the `ix` value.
    const B13_PROV_FIELDS: [(&str, &[&str]); 3] = [
        ("init_shard", &["ix", "shard"]),
        ("init_domain", &["ix"]),
        ("set_domain_active", &["ix", "active"]),
    ];
    const B13_METAS_FIELDS: [(&str, &[&str]); 4] = [
        (
            "transition",
            &[
                "ix", "payer", "config", "dest", "src1", "src2", "nf1", "nf2", "record", "registration",
                "depositor", "recipient", "system",
            ],
        ),
        ("init_shard", &["ix", "admin", "config", "frontier", "system"]),
        ("init_domain", &["ix", "admin", "config", "registration", "system"]),
        ("set_domain_active", &["ix", "admin", "config", "registration"]),
    ];

    // ── Parsed cases (inputs only) ──────────────────────────────────────────────

    struct B13Effect {
        b13_reserve: B13Key,
        b13_depositor: Option<B13Key>,
        b13_recipient: Option<B13Key>,
        b13_admit: u64,
        b13_settle: u64,
    }

    struct B13Assemble {
        b13_chain_id: u64,
        b13_e: B13Key,
        b13_w_lo: u64,
        b13_w_hi: u64,
        b13_dest: u64,
        b13_sources: [Option<(u64, B13Key)>; 2],
        b13_inputs: Vec<Psr1InputArgs>,
        b13_outputs: Vec<Psr1OutputArgs>,
        b13_effect: Option<B13Effect>,
    }

    struct B13Transition {
        b13_proof_a: [u8; 32],
        b13_proof_b: [u8; 64],
        b13_proof_c: [u8; 32],
        b13_e: B13Key,
        b13_w_lo: u64,
        b13_w_hi: u64,
        b13_admit: u64,
        b13_settle: u64,
        b13_inputs: Vec<Psr1InputArgs>,
        b13_outputs: Vec<Psr1OutputArgs>,
    }

    enum B13Provision {
        B13InitShard(u64),
        B13InitDomain,
        B13SetDomainActive(bool),
    }

    enum B13Metas {
        B13TransitionMetas(Box<[Option<B13Key>; 12]>),
        B13InitShardMetas([B13Key; 4]),
        B13InitDomainMetas([B13Key; 4]),
        B13SetDomainActiveMetas([B13Key; 3]),
    }

    enum B13Case {
        B13Deploy,
        B13Tid(B13Key, B13Key),
        B13PdaRecord(B13Key, B13Key),
        B13PdaMarker(B13Key, B13Key),
        B13PdaFrontier(B13Key, u64),
        B13PdaRegistration(B13Key),
        B13FrontierMatch(B13Key, B13Key, Vec<u8>),
        B13B16,
        B13B18(B13Key, Option<B13Key>, Option<B13Key>),
        B13B17(B13Key, B13Key, u64, u64),
        B13AssembleCase(Box<B13Assemble>),
        B13Admit([u8; 32], [u8; 64], [u8; 32]),
        B13Verify([u8; 32], [u8; 64], [u8; 32], B13Key),
        B13IxDecode(Vec<u8>),
        B13IxEncode(Box<B13Transition>),
        B13ProvEncode(B13Provision),
        B13MetasCase(B13Metas),
        B13SerRecord(B13Key, Vec<Psr1V1DeliveryPayload>),
        B13SerFrontier(B13Key, u64, Vec<Vec<B13Key>>),
        B13SerRegistration(u8, bool, u64),
        B13SerMarker,
        B13SerEvent(u64, u32, u8, Option<B13Key>, u64, u64),
    }

    // ── Value parsing (every failure is E09_BAD_VALUE) ──────────────────────────

    const B13_BAD: &str = "E09_BAD_VALUE";

    fn b13_unhex(b13_text: &str) -> std::result::Result<Vec<u8>, &'static str> {
        let b13_digits = b13_text.as_bytes();
        if b13_digits.len() % 2 != 0
            || !b13_digits.iter().all(|b13_c| b13_c.is_ascii_digit() || (b'a'..=b'f').contains(b13_c))
        {
            return Err(B13_BAD);
        }
        Ok((0..b13_digits.len() / 2)
            .map(|b13_i| u8::from_str_radix(&b13_text[2 * b13_i..2 * b13_i + 2], 16).unwrap_or(0))
            .collect())
    }

    fn b13_fixed<const N: usize>(b13_text: &str) -> std::result::Result<[u8; N], &'static str> {
        b13_unhex(b13_text)?.try_into().map_err(|_| B13_BAD)
    }

    fn b13_uint(b13_text: &str, b13_max: u64) -> std::result::Result<u64, &'static str> {
        let b13_canonical = !b13_text.is_empty()
            && b13_text.bytes().all(|b13_c| b13_c.is_ascii_digit())
            && (b13_text.len() == 1 || !b13_text.starts_with('0'));
        if !b13_canonical {
            return Err(B13_BAD);
        }
        match b13_text.parse::<u64>() {
            Ok(b13_v) if b13_v <= b13_max => Ok(b13_v),
            _ => Err(B13_BAD),
        }
    }

    fn b13_optional_key(b13_text: &str) -> std::result::Result<Option<B13Key>, &'static str> {
        if b13_text == "-" {
            Ok(None)
        } else {
            b13_fixed::<32>(b13_text).map(Some)
        }
    }

    fn b13_list(b13_text: &str, b13_max: usize) -> std::result::Result<Vec<&str>, &'static str> {
        if b13_text == "-" {
            return Ok(Vec::new());
        }
        let b13_items: Vec<&str> = b13_text.split(';').collect();
        if b13_items.len() > b13_max {
            return Err(B13_BAD);
        }
        Ok(b13_items)
    }

    fn b13_input_list(b13_text: &str, b13_max: usize) -> std::result::Result<Vec<Psr1InputArgs>, &'static str> {
        b13_list(b13_text, b13_max)?
            .into_iter()
            .map(|b13_item| {
                let (b13_index, b13_nf) = b13_item.split_once(':').ok_or(B13_BAD)?;
                Ok(Psr1InputArgs {
                    root_index: b13_uint(b13_index, u8::MAX as u64)? as u8,
                    nullifier: b13_fixed::<32>(b13_nf)?,
                })
            })
            .collect()
    }

    fn b13_payload(b13_text: &str) -> std::result::Result<Psr1V1DeliveryPayload, &'static str> {
        let b13_parts: Vec<&str> = b13_text.split(',').collect();
        if b13_parts.len() != PSR1_V1_PAYLOAD_COMPONENT_COUNT {
            return Err(B13_BAD);
        }
        let mut b13_payload = [[0u8; 32]; PSR1_V1_PAYLOAD_COMPONENT_COUNT];
        for (b13_slot, b13_part) in b13_payload.iter_mut().zip(b13_parts) {
            *b13_slot = b13_fixed::<32>(b13_part)?;
        }
        Ok(b13_payload)
    }

    fn b13_output_list(b13_text: &str, b13_max: usize) -> std::result::Result<Vec<Psr1OutputArgs>, &'static str> {
        b13_list(b13_text, b13_max)?
            .into_iter()
            .map(|b13_item| {
                let (b13_commitment, b13_rest) = b13_item.split_once(':').ok_or(B13_BAD)?;
                Ok(Psr1OutputArgs { commitment: b13_fixed::<32>(b13_commitment)?, payload: b13_payload(b13_rest)? })
            })
            .collect()
    }

    fn b13_source(b13_text: &str) -> std::result::Result<Option<(u64, B13Key)>, &'static str> {
        if b13_text == "-" {
            return Ok(None);
        }
        let (b13_shard, b13_root) = b13_text.split_once(':').ok_or(B13_BAD)?;
        Ok(Some((b13_uint(b13_shard, u64::MAX)?, b13_fixed::<32>(b13_root)?)))
    }

    fn b13_effect(b13_text: &str) -> std::result::Result<Option<B13Effect>, &'static str> {
        if b13_text == "-" {
            return Ok(None);
        }
        let b13_parts: Vec<&str> = b13_text.split(':').collect();
        if b13_parts.len() != 5 {
            return Err(B13_BAD);
        }
        Ok(Some(B13Effect {
            b13_reserve: b13_fixed::<32>(b13_parts[0])?,
            b13_depositor: b13_optional_key(b13_parts[1])?,
            b13_recipient: b13_optional_key(b13_parts[2])?,
            b13_admit: b13_uint(b13_parts[3], u64::MAX)?,
            b13_settle: b13_uint(b13_parts[4], u64::MAX)?,
        }))
    }

    fn b13_bool(b13_text: &str) -> std::result::Result<bool, &'static str> {
        match b13_text {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(B13_BAD),
        }
    }

    // ── Envelope admission ──────────────────────────────────────────────────────

    fn b13_valid_id(b13_id: &str) -> bool {
        !b13_id.is_empty()
            && b13_id.len() <= B13_MAX_ID
            && b13_id.bytes().all(|b13_c| b13_c.is_ascii_alphanumeric() || b13_c == b'_' || b13_c == b'-')
    }

    /// The carrier variable: absent is inert; not Unicode is E00.
    fn b13_read_envelope(b13_var: std::result::Result<String, std::env::VarError>) -> std::result::Result<Option<String>, &'static str> {
        match b13_var {
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err("E00_NOT_UNICODE"),
            Ok(b13_raw) => Ok(Some(b13_raw)),
        }
    }

    fn b13_allowed(b13_kind: &str, b13_fields: &BTreeMap<&str, &str>) -> std::result::Result<&'static [&'static str], &'static str> {
        let b13_table: &[(&str, &[&str])] = match b13_kind {
            "PROV_ENCODE" => &B13_PROV_FIELDS,
            "METAS" => &B13_METAS_FIELDS,
            _ => {
                return B13_KINDS
                    .iter()
                    .find(|(b13_k, _)| *b13_k == b13_kind)
                    .map(|(_, b13_f)| *b13_f)
                    .ok_or("E04_UNKNOWN_KIND")
            }
        };
        let b13_ix = b13_fields.get("ix").ok_or("E06_MISSING_FIELD")?;
        b13_table.iter().find(|(b13_k, _)| b13_k == b13_ix).map(|(_, b13_f)| *b13_f).ok_or(B13_BAD)
    }

    fn b13_case_of(b13_kind: &str, b13_f: &BTreeMap<&str, &str>) -> std::result::Result<B13Case, &'static str> {
        let b13_get = |b13_k: &str| b13_f.get(b13_k).copied().unwrap_or("");
        let b13_key = |b13_k: &str| b13_fixed::<32>(b13_get(b13_k));
        let b13_u64 = |b13_k: &str| b13_uint(b13_get(b13_k), u64::MAX);
        Ok(match b13_kind {
            "DEPLOY" => B13Case::B13Deploy,
            "TID" => B13Case::B13Tid(b13_key("b03")?, b13_key("e")?),
            "PDA_RECORD" => B13Case::B13PdaRecord(b13_key("program")?, b13_key("tid")?),
            "PDA_MARKER" => B13Case::B13PdaMarker(b13_key("program")?, b13_key("nf")?),
            "PDA_FRONTIER" => B13Case::B13PdaFrontier(b13_key("program")?, b13_u64("shard")?),
            "PDA_REGISTRATION" => B13Case::B13PdaRegistration(b13_key("program")?),
            "FRONTIER_MATCH" => {
                B13Case::B13FrontierMatch(b13_key("program")?, b13_key("address")?, b13_unhex(b13_get("frontier"))?)
            }
            "B16" => B13Case::B13B16,
            "B18" => B13Case::B13B18(
                b13_key("reserve")?,
                b13_optional_key(b13_get("depositor"))?,
                b13_optional_key(b13_get("recipient"))?,
            ),
            "B17" => B13Case::B13B17(b13_key("b16")?, b13_key("b18")?, b13_u64("a")?, b13_u64("s")?),
            "ASSEMBLE" => B13Case::B13AssembleCase(Box::new(B13Assemble {
                b13_chain_id: b13_u64("chain_id")?,
                b13_e: b13_key("e")?,
                b13_w_lo: b13_u64("w_lo")?,
                b13_w_hi: b13_u64("w_hi")?,
                b13_dest: b13_u64("dest")?,
                b13_sources: [b13_source(b13_get("src1"))?, b13_source(b13_get("src2"))?],
                b13_inputs: b13_input_list(b13_get("inputs"), PSR1_V1_N_IN)?,
                b13_outputs: b13_output_list(b13_get("outputs"), PSR1_V1_N_OUT)?,
                b13_effect: b13_effect(b13_get("effect"))?,
            })),
            "ADMIT" => B13Case::B13Admit(
                b13_fixed::<32>(b13_get("a"))?,
                b13_fixed::<64>(b13_get("b"))?,
                b13_fixed::<32>(b13_get("c"))?,
            ),
            "VERIFY" => B13Case::B13Verify(
                b13_fixed::<32>(b13_get("a"))?,
                b13_fixed::<64>(b13_get("b"))?,
                b13_fixed::<32>(b13_get("c"))?,
                b13_key("bind")?,
            ),
            "IX_DECODE" => B13Case::B13IxDecode(b13_unhex(b13_get("data"))?),
            "IX_ENCODE" => B13Case::B13IxEncode(Box::new(B13Transition {
                b13_proof_a: b13_fixed::<32>(b13_get("proof_a"))?,
                b13_proof_b: b13_fixed::<64>(b13_get("proof_b"))?,
                b13_proof_c: b13_fixed::<32>(b13_get("proof_c"))?,
                b13_e: b13_key("e")?,
                b13_w_lo: b13_u64("w_lo")?,
                b13_w_hi: b13_u64("w_hi")?,
                b13_admit: b13_u64("admit")?,
                b13_settle: b13_u64("settle")?,
                b13_inputs: b13_input_list(b13_get("inputs"), PSR1_V1_N_IN)?,
                b13_outputs: b13_output_list(b13_get("outputs"), PSR1_V1_N_OUT)?,
            })),
            "PROV_ENCODE" => B13Case::B13ProvEncode(match b13_get("ix") {
                "init_shard" => B13Provision::B13InitShard(b13_u64("shard")?),
                "init_domain" => B13Provision::B13InitDomain,
                _ => B13Provision::B13SetDomainActive(b13_bool(b13_get("active"))?),
            }),
            "METAS" => B13Case::B13MetasCase(match b13_get("ix") {
                "transition" => {
                    let mut b13_keys: [Option<B13Key>; 12] = [None; 12];
                    let b13_names = [
                        "payer", "config", "dest", "src1", "src2", "nf1", "nf2", "record", "registration",
                        "depositor", "recipient", "system",
                    ];
                    for (b13_slot, b13_name) in b13_keys.iter_mut().zip(b13_names) {
                        *b13_slot = b13_optional_key(b13_get(b13_name))?;
                    }
                    // The required accounts take no absent marker.
                    for b13_required in [0usize, 1, 2, 7, 11] {
                        if b13_keys[b13_required].is_none() {
                            return Err(B13_BAD);
                        }
                    }
                    B13Metas::B13TransitionMetas(Box::new(b13_keys))
                }
                "init_shard" => B13Metas::B13InitShardMetas([
                    b13_key("admin")?,
                    b13_key("config")?,
                    b13_key("frontier")?,
                    b13_key("system")?,
                ]),
                "init_domain" => B13Metas::B13InitDomainMetas([
                    b13_key("admin")?,
                    b13_key("config")?,
                    b13_key("registration")?,
                    b13_key("system")?,
                ]),
                _ => B13Metas::B13SetDomainActiveMetas([
                    b13_key("admin")?,
                    b13_key("config")?,
                    b13_key("registration")?,
                ]),
            }),
            "SER_RECORD" => B13Case::B13SerRecord(
                b13_key("e")?,
                b13_list(b13_get("payloads"), 4)?.into_iter().map(b13_payload).collect::<std::result::Result<_, _>>()?,
            ),
            "SER_FRONTIER" => {
                let b13_batches = b13_list(b13_get("batches"), 64)?
                    .into_iter()
                    .map(|b13_batch| {
                        if b13_batch.is_empty() {
                            return Ok(Vec::new());
                        }
                        let b13_items: Vec<&str> = b13_batch.split(',').collect();
                        if b13_items.len() > 8 {
                            return Err(B13_BAD);
                        }
                        b13_items.into_iter().map(b13_fixed::<32>).collect::<std::result::Result<Vec<_>, _>>()
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                B13Case::B13SerFrontier(b13_key("program")?, b13_u64("shard")?, b13_batches)
            }
            "SER_REGISTRATION" => B13Case::B13SerRegistration(
                b13_uint(b13_get("bump"), u8::MAX as u64)? as u8,
                b13_bool(b13_get("active"))?,
                b13_u64("liability")?,
            ),
            "SER_MARKER" => B13Case::B13SerMarker,
            "SER_EVENT" => B13Case::B13SerEvent(
                b13_u64("dest")?,
                b13_uint(b13_get("first"), u32::MAX as u64)? as u32,
                b13_uint(b13_get("count"), u8::MAX as u64)? as u8,
                b13_optional_key(b13_get("post_root"))?,
                b13_u64("admit")?,
                b13_u64("settle")?,
            ),
            _ => return Err("E04_UNKNOWN_KIND"),
        })
    }

    /// The whole envelope is admitted before any case is evaluated.
    fn b13_parse_envelope(b13_raw: &str) -> std::result::Result<Vec<(String, B13Case)>, &'static str> {
        if b13_raw.is_empty() {
            return Err("E01_EMPTY");
        }
        if b13_raw.len() > B13_MAX_BYTES {
            return Err("E02_TOO_LARGE");
        }
        let b13_lines: Vec<&str> = b13_raw.split('\n').collect();
        if b13_lines.iter().any(|b13_line| b13_line.is_empty()) {
            return Err("E14_EMPTY_LINE");
        }
        if b13_lines.len() > B13_MAX_CASES {
            return Err("E03_TOO_MANY_CASES");
        }
        let mut b13_ids: Vec<&str> = Vec::new();
        let mut b13_cases = Vec::new();
        for b13_line in b13_lines {
            let mut b13_parts = b13_line.split('|');
            let b13_kind = b13_parts.next().unwrap_or("");
            if b13_kind != "PROV_ENCODE"
                && b13_kind != "METAS"
                && !B13_KINDS.iter().any(|(b13_k, _)| *b13_k == b13_kind)
            {
                return Err("E04_UNKNOWN_KIND");
            }
            let b13_id = b13_parts.next().ok_or("E06_MISSING_FIELD")?;
            if !b13_valid_id(b13_id) {
                return Err(B13_BAD);
            }
            if b13_ids.contains(&b13_id) {
                return Err("E08_DUPLICATE_ID");
            }
            b13_ids.push(b13_id);
            let mut b13_fields: BTreeMap<&str, &str> = BTreeMap::new();
            for b13_part in b13_parts {
                let (b13_k, b13_v) = b13_part.split_once('=').ok_or("E05_UNKNOWN_FIELD")?;
                if b13_fields.insert(b13_k, b13_v).is_some() {
                    return Err("E07_DUPLICATE_FIELD");
                }
            }
            let b13_allowed_fields = b13_allowed(b13_kind, &b13_fields)?;
            if b13_fields.keys().any(|b13_k| !b13_allowed_fields.contains(b13_k)) {
                return Err("E05_UNKNOWN_FIELD");
            }
            if b13_allowed_fields.iter().any(|b13_k| !b13_fields.contains_key(b13_k)) {
                return Err("E06_MISSING_FIELD");
            }
            b13_cases.push((b13_id.to_string(), b13_case_of(b13_kind, &b13_fields)?));
        }
        Ok(b13_cases)
    }

    // ── Outcome text ────────────────────────────────────────────────────────────

    fn b13_hex(b13_bytes: &[u8]) -> String {
        b13_bytes.iter().map(|b13_b| format!("{:02x}", b13_b)).collect()
    }

    fn b13_anchor_cause(b13_e: &anchor_lang::error::Error) -> String {
        match b13_e {
            anchor_lang::error::Error::AnchorError(b13_ae) => b13_ae.error_name.clone(),
            anchor_lang::error::Error::ProgramError(b13_pe) => format!("{:?}", b13_pe.program_error),
        }
    }

    fn b13_inputs_text(b13_inputs: &[Psr1InputArgs]) -> String {
        if b13_inputs.is_empty() {
            return "-".to_string();
        }
        b13_inputs
            .iter()
            .map(|b13_i| format!("{}:{}", b13_i.root_index, b13_hex(&b13_i.nullifier)))
            .collect::<Vec<_>>()
            .join(";")
    }

    fn b13_outputs_text(b13_outputs: &[Psr1OutputArgs]) -> String {
        if b13_outputs.is_empty() {
            return "-".to_string();
        }
        b13_outputs
            .iter()
            .map(|b13_o| {
                let b13_payload: Vec<String> = b13_o.payload.iter().map(|b13_c| b13_hex(b13_c)).collect();
                format!("{}:{}", b13_hex(&b13_o.commitment), b13_payload.join(","))
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    fn b13_ok(b13_fields: &[(&str, String)]) -> String {
        let b13_parts: Vec<String> = b13_fields.iter().map(|(b13_k, b13_v)| format!("{}={}", b13_k, b13_v)).collect();
        format!("OK|{}", b13_parts.join("|"))
    }

    fn b13_err(b13_cause: &str) -> String {
        format!("ERR|{}", b13_cause)
    }

    fn b13_pubkey(b13_bytes: &B13Key) -> Pubkey {
        Pubkey::new_from_array(*b13_bytes)
    }

    fn b13_address(b13_r: std::result::Result<(Pubkey, u8), Psr1StorageError>) -> String {
        match b13_r {
            Ok((b13_a, b13_b)) => b13_ok(&[("address", b13_hex(&b13_a.to_bytes())), ("bump", b13_b.to_string())]),
            Err(b13_e) => b13_err(&format!("{:?}", b13_e)),
        }
    }

    fn b13_serialized<T: AccountSerialize>(b13_value: &T) -> std::result::Result<Vec<u8>, String> {
        let mut b13_bytes = Vec::new();
        b13_value.try_serialize(&mut b13_bytes).map_err(|b13_e| b13_anchor_cause(&b13_e))?;
        Ok(b13_bytes)
    }

    fn b13_metas_text(b13_metas: &[AccountMeta]) -> String {
        let b13_parts: Vec<String> = b13_metas
            .iter()
            .map(|b13_m| {
                format!(
                    "{}/{}{}",
                    b13_hex(&b13_m.pubkey.to_bytes()),
                    u8::from(b13_m.is_writable),
                    u8::from(b13_m.is_signer)
                )
            })
            .collect();
        b13_ok(&[("metas", b13_parts.join(","))])
    }

    fn b13_assemble(b13_a: &B13Assemble) -> String {
        let b13_view = Psr1StatementView {
            b03: PSR1_V1_B03_DEPLOYMENT_IDENTITY,
            chain_id: b13_a.b13_chain_id,
            ephemeral_public: b13_a.b13_e,
            w_lo: b13_a.b13_w_lo,
            w_hi: b13_a.b13_w_hi,
            destination_shard_id: b13_a.b13_dest,
            sources: b13_a
                .b13_sources
                .map(|b13_s| b13_s.map(|(b13_shard, b13_root)| Psr1SourceView { shard_id: b13_shard, root: b13_root })),
            inputs: &b13_a.b13_inputs,
            outputs: &b13_a.b13_outputs,
            effect: b13_a.b13_effect.as_ref().map(|b13_e| Psr1EffectView {
                domain_id: Psr1DomainRegistration::initial(0).domain_id(),
                interface_identity: PSR1_V1_DOMAIN1_INTERFACE_IDENTITY,
                admit_bound: b13_e.b13_admit,
                settle_bound: b13_e.b13_settle,
                admit_measured: b13_e.b13_admit,
                settle_measured: b13_e.b13_settle,
                account_halves: b18_declared_account_halves(
                    &b13_pubkey(&b13_e.b13_reserve),
                    b13_e.b13_depositor.map(|b13_k| b13_pubkey(&b13_k)).as_ref(),
                    b13_e.b13_recipient.map(|b13_k| b13_pubkey(&b13_k)).as_ref(),
                )
                .to_vec(),
            }),
        };
        match psr1_assemble(&b13_view) {
            Ok(b13_r) => {
                let b13_leaves: Vec<String> = b13_r.leaves.iter().map(|b13_l| b13_hex(b13_l)).collect();
                b13_ok(&[
                    ("bind", b13_hex(&b13_r.bind)),
                    ("b17", b13_hex(&b13_r.b17)),
                    ("b18", b13_hex(&b13_r.b18)),
                    ("leaves", b13_leaves.join(",")),
                ])
            }
            Err(b13_e) => b13_err(&b13_anchor_cause(&b13_e)),
        }
    }

    fn b13_ix_decode(b13_data: &[u8]) -> String {
        if b13_data.len() < 8 {
            return b13_err("DataTooShort");
        }
        if &b13_data[..8] != crate::instruction::Psr1Transition::DISCRIMINATOR {
            return b13_err("DiscriminatorMismatch");
        }
        let mut b13_rest: &[u8] = &b13_data[8..];
        match <crate::instruction::Psr1Transition as AnchorDeserialize>::deserialize(&mut b13_rest) {
            Ok(b13_ix) => b13_ok(&[
                ("proof_a", b13_hex(&b13_ix.proof_a)),
                ("proof_b", b13_hex(&b13_ix.proof_b)),
                ("proof_c", b13_hex(&b13_ix.proof_c)),
                ("e", b13_hex(&b13_ix.ephemeral_public)),
                ("w_lo", b13_ix.w_lo.to_string()),
                ("w_hi", b13_ix.w_hi.to_string()),
                ("admit", b13_ix.admit_lamports.to_string()),
                ("settle", b13_ix.settle_lamports.to_string()),
                ("inputs", b13_inputs_text(&b13_ix.inputs)),
                ("outputs", b13_outputs_text(&b13_ix.outputs)),
                ("consumed", (b13_data.len() - b13_rest.len()).to_string()),
            ]),
            Err(_) => b13_err("InstructionDidNotDeserialize"),
        }
    }

    fn b13_metas(b13_m: &B13Metas) -> String {
        let b13_k = |b13_bytes: &B13Key| b13_pubkey(b13_bytes);
        let b13_o = |b13_bytes: &Option<B13Key>| b13_bytes.map(|b13_v| b13_pubkey(&b13_v));
        match b13_m {
            B13Metas::B13TransitionMetas(b13_keys) => {
                let b13_required = |b13_i: usize| b13_keys[b13_i].map(|b13_v| b13_pubkey(&b13_v)).unwrap_or_default();
                b13_metas_text(
                    &crate::accounts::Psr1Transition {
                        payer: b13_required(0),
                        config: b13_required(1),
                        destination_frontier: b13_required(2),
                        source_frontier_1: b13_o(&b13_keys[3]),
                        source_frontier_2: b13_o(&b13_keys[4]),
                        nullifier_marker_1: b13_o(&b13_keys[5]),
                        nullifier_marker_2: b13_o(&b13_keys[6]),
                        publication_record: b13_required(7),
                        domain_registration: b13_o(&b13_keys[8]),
                        depositor: b13_o(&b13_keys[9]),
                        recipient: b13_o(&b13_keys[10]),
                        system_program: b13_required(11),
                    }
                    .to_account_metas(None),
                )
            }
            B13Metas::B13InitShardMetas(b13_keys) => b13_metas_text(
                &crate::accounts::Psr1InitShard {
                    admin: b13_k(&b13_keys[0]),
                    config: b13_k(&b13_keys[1]),
                    frontier: b13_k(&b13_keys[2]),
                    system_program: b13_k(&b13_keys[3]),
                }
                .to_account_metas(None),
            ),
            B13Metas::B13InitDomainMetas(b13_keys) => b13_metas_text(
                &crate::accounts::Psr1InitDomain {
                    admin: b13_k(&b13_keys[0]),
                    config: b13_k(&b13_keys[1]),
                    domain_registration: b13_k(&b13_keys[2]),
                    system_program: b13_k(&b13_keys[3]),
                }
                .to_account_metas(None),
            ),
            B13Metas::B13SetDomainActiveMetas(b13_keys) => b13_metas_text(
                &crate::accounts::Psr1SetDomainActive {
                    admin: b13_k(&b13_keys[0]),
                    config: b13_k(&b13_keys[1]),
                    domain_registration: b13_k(&b13_keys[2]),
                }
                .to_account_metas(None),
            ),
        }
    }

    /// One case's outcome, by the production function its kind names.
    fn b13_outcome(b13_case: &B13Case) -> String {
        match b13_case {
            B13Case::B13Deploy => b13_ok(&[
                ("program", b13_hex(&crate::ID.to_bytes())),
                ("config", b13_hex(&verifier_config_pda(&crate::ID).0.to_bytes())),
                ("b03", b13_hex(&PSR1_V1_B03_DEPLOYMENT_IDENTITY)),
            ]),
            B13Case::B13Tid(b13_b03, b13_e) => match psr1_transition_id(b13_b03, b13_e) {
                Ok(b13_tid) => b13_ok(&[("tid", b13_hex(&b13_tid))]),
                Err(b13_x) => b13_err(&b13_anchor_cause(&b13_x)),
            },
            B13Case::B13PdaRecord(b13_p, b13_tid) => {
                b13_address(psr1_publication_record_address(&b13_pubkey(b13_p), b13_tid))
            }
            B13Case::B13PdaMarker(b13_p, b13_nf) => b13_address(psr1_nullifier_marker_address(&b13_pubkey(b13_p), b13_nf)),
            B13Case::B13PdaFrontier(b13_p, b13_shard) => {
                b13_address(psr1_shard_frontier_address(&b13_pubkey(b13_p), *b13_shard))
            }
            B13Case::B13PdaRegistration(b13_p) => b13_address(Ok(psr1_domain_registration_address(&b13_pubkey(b13_p)))),
            B13Case::B13FrontierMatch(b13_p, b13_a, b13_bytes) => {
                match Psr1ShardFrontier::try_deserialize(&mut &b13_bytes[..]) {
                    Ok(b13_f) => b13_ok(&[(
                        "matches",
                        u8::from(b13_f.matches_address(&b13_pubkey(b13_p), &b13_pubkey(b13_a))).to_string(),
                    )]),
                    Err(b13_x) => b13_err(&b13_anchor_cause(&b13_x)),
                }
            }
            B13Case::B13B16 => b13_ok(&[("b16", b13_hex(&PSR1_V1_DOMAIN1_INTERFACE_IDENTITY))]),
            B13Case::B13B18(b13_r, b13_d, b13_c) => {
                let b13_halves = b18_declared_account_halves(
                    &b13_pubkey(b13_r),
                    b13_d.map(|b13_v| b13_pubkey(&b13_v)).as_ref(),
                    b13_c.map(|b13_v| b13_pubkey(&b13_v)).as_ref(),
                );
                match psr1_v1_b18(PSR1_V1_SEL_ACCOUNT_SET, &b13_halves, &[]) {
                    Ok(b13_v) => b13_ok(&[("b18", b13_hex(&b13_v))]),
                    Err(b13_x) => b13_err(&format!("{:?}", b13_x)),
                }
            }
            B13Case::B13B17(b13_b16, b13_b18, b13_a, b13_s) => match psr1_v1_b17(
                PSR1_V1_SEL_EFFECT_COMMIT,
                &[*b13_b16, *b13_b18, u64_to_be32(*b13_a), u64_to_be32(*b13_s)],
            ) {
                Ok(b13_v) => b13_ok(&[("b17", b13_hex(&b13_v))]),
                Err(b13_x) => b13_err(&format!("{:?}", b13_x)),
            },
            B13Case::B13AssembleCase(b13_a) => b13_assemble(b13_a),
            B13Case::B13Admit(b13_a, b13_b, b13_c) => match admit_psr1_lite_v1_compressed_proof(b13_a, b13_b, b13_c) {
                Ok(b13_admitted) => {
                    let (b13_da, b13_db, b13_dc) = b13_admitted.decoded();
                    b13_ok(&[("a_dec", b13_hex(b13_da)), ("b_dec", b13_hex(b13_db)), ("c_dec", b13_hex(b13_dc))])
                }
                Err(b13_x) => b13_err(&b13_anchor_cause(&b13_x)),
            },
            B13Case::B13Verify(b13_a, b13_b, b13_c, b13_bind) => {
                match admit_psr1_lite_v1_compressed_proof(b13_a, b13_b, b13_c) {
                    Ok(b13_admitted) => {
                        let b13_verified = verify_psr1_lite_v1_admitted_proof(&b13_admitted, &[*b13_bind]).is_ok();
                        b13_ok(&[("admitted", "1".to_string()), ("verified", u8::from(b13_verified).to_string())])
                    }
                    Err(_) => b13_ok(&[("admitted", "0".to_string())]),
                }
            }
            B13Case::B13IxDecode(b13_data) => b13_ix_decode(b13_data),
            B13Case::B13IxEncode(b13_t) => {
                let b13_data = crate::instruction::Psr1Transition {
                    proof_a: b13_t.b13_proof_a,
                    proof_b: b13_t.b13_proof_b,
                    proof_c: b13_t.b13_proof_c,
                    ephemeral_public: b13_t.b13_e,
                    w_lo: b13_t.b13_w_lo,
                    w_hi: b13_t.b13_w_hi,
                    admit_lamports: b13_t.b13_admit,
                    settle_lamports: b13_t.b13_settle,
                    inputs: b13_t.b13_inputs.clone(),
                    outputs: b13_t.b13_outputs.clone(),
                }
                .data();
                b13_ok(&[("data", b13_hex(&b13_data))])
            }
            B13Case::B13ProvEncode(b13_p) => {
                let b13_data = match b13_p {
                    B13Provision::B13InitShard(b13_shard) => {
                        crate::instruction::Psr1InitShard { shard_id: *b13_shard }.data()
                    }
                    B13Provision::B13InitDomain => crate::instruction::Psr1InitDomain {}.data(),
                    B13Provision::B13SetDomainActive(b13_active) => {
                        crate::instruction::Psr1SetDomainActive { active: *b13_active }.data()
                    }
                };
                b13_ok(&[("data", b13_hex(&b13_data))])
            }
            B13Case::B13MetasCase(b13_m) => b13_metas(b13_m),
            B13Case::B13SerRecord(b13_e, b13_payloads) => match Psr1PublicationRecord::v1(b13_e, b13_payloads) {
                Ok(b13_record) => match b13_serialized(&b13_record) {
                    Ok(b13_bytes) => b13_ok(&[("bytes", b13_hex(&b13_bytes))]),
                    Err(b13_x) => b13_err(&b13_x),
                },
                Err(b13_x) => b13_err(&format!("{:?}", b13_x)),
            },
            B13Case::B13SerFrontier(b13_p, b13_shard, b13_batches) => {
                let mut b13_frontier = match Psr1ShardFrontier::initial(&b13_pubkey(b13_p), *b13_shard) {
                    Ok(b13_f) => b13_f,
                    Err(b13_x) => return b13_err(&format!("{:?}", b13_x)),
                };
                let mut b13_pushes = 0u32;
                for b13_batch in b13_batches {
                    match b13_frontier.append_positive_outputs(b13_batch) {
                        Ok(Some(_)) => b13_pushes += 1,
                        Ok(None) => {}
                        Err(b13_x) => return b13_err(&format!("{:?}", b13_x)),
                    }
                }
                match b13_serialized(&b13_frontier) {
                    Ok(b13_bytes) => b13_ok(&[("bytes", b13_hex(&b13_bytes)), ("pushes", b13_pushes.to_string())]),
                    Err(b13_x) => b13_err(&b13_x),
                }
            }
            B13Case::B13SerRegistration(b13_bump, b13_active, b13_liability) => {
                let mut b13_registration = Psr1DomainRegistration::initial(*b13_bump);
                b13_registration.set_active(*b13_active);
                b13_registration.set_liability(*b13_liability);
                match b13_serialized(&b13_registration) {
                    Ok(b13_bytes) => b13_ok(&[("bytes", b13_hex(&b13_bytes))]),
                    Err(b13_x) => b13_err(&b13_x),
                }
            }
            B13Case::B13SerMarker => match b13_serialized(&Psr1NullifierMarker {}) {
                Ok(b13_bytes) => b13_ok(&[("bytes", b13_hex(&b13_bytes))]),
                Err(b13_x) => b13_err(&b13_x),
            },
            B13Case::B13SerEvent(b13_dest, b13_first, b13_count, b13_root, b13_admit, b13_settle) => {
                let b13_event = Psr1TransitionAccepted {
                    destination_shard_id: *b13_dest,
                    first_leaf_index: *b13_first,
                    inserted_count: *b13_count,
                    post_root: *b13_root,
                    admit_lamports: *b13_admit,
                    settle_lamports: *b13_settle,
                };
                b13_ok(&[("bytes", b13_hex(&b13_event.data()))])
            }
        }
    }

    /// The emitter: admit the whole envelope, evaluate every case, then write the frame
    /// once — one LF, BEGIN, the frame lines, END — and nothing else.
    #[test]
    fn emit_b13_client_parity() {
        let b13_raw = match b13_read_envelope(std::env::var(B13_CARRIER)) {
            Ok(None) => return,
            Ok(Some(b13_raw)) => b13_raw,
            Err(b13_code) => panic!("PSR1_B13_CLIENT_MALFORMED_ENVELOPE: {}", b13_code),
        };
        let b13_cases = match b13_parse_envelope(&b13_raw) {
            Ok(b13_cases) => b13_cases,
            Err(b13_code) => panic!("PSR1_B13_CLIENT_MALFORMED_ENVELOPE: {}", b13_code),
        };
        let b13_lines: Vec<String> = b13_cases
            .iter()
            .map(|(b13_id, b13_case)| format!("{}|{}", b13_id, b13_outcome(b13_case)))
            .collect();
        let mut b13_frame = String::new();
        b13_frame.push('\n');
        b13_frame.push_str(B13_BEGIN);
        b13_frame.push('\n');
        b13_frame.push_str(&format!(
            "ENVELOPE|sha256={}|cases={}\n",
            b13_hex(&hashv(&[b13_raw.as_bytes()]).to_bytes()),
            b13_cases.len()
        ));
        for b13_line in &b13_lines {
            b13_frame.push_str(b13_line);
            b13_frame.push('\n');
        }
        b13_frame.push_str(B13_END);
        b13_frame.push('\n');
        let mut b13_stdout = std::io::stdout().lock();
        b13_stdout.write_all(b13_frame.as_bytes()).expect("the frame is written");
        b13_stdout.flush().expect("the frame is flushed");
    }

    /// Pure parser negatives: each malformed-envelope code fires for its own reason, and
    /// a well-formed envelope of every kind is admitted (non-vacuity). Writes nothing.
    #[test]
    fn b13_client_transport_refuses_malformed_envelopes() {
        let b13_k = "11".repeat(32);
        let b13_valid = [
            "DEPLOY|d".to_string(),
            format!("TID|t|b03={b13_k}|e={b13_k}"),
            format!("PDA_RECORD|r|program={b13_k}|tid={b13_k}"),
            format!("PDA_MARKER|m|program={b13_k}|nf={b13_k}"),
            format!("PDA_FRONTIER|f|program={b13_k}|shard=1"),
            format!("PDA_REGISTRATION|g|program={b13_k}"),
            format!("FRONTIER_MATCH|fm|program={b13_k}|address={b13_k}|frontier=00"),
            "B16|b16".to_string(),
            format!("B18|b18|reserve={b13_k}|depositor=-|recipient={b13_k}"),
            format!("B17|b17|b16={b13_k}|b18={b13_k}|a=1|s=0"),
            format!(
                "ASSEMBLE|as|chain_id=1|e={b13_k}|w_lo=1|w_hi=2|dest=1|src1=1:{b13_k}|src2=-|inputs=0:{b13_k}|outputs=-|effect=-"
            ),
            format!("ADMIT|ad|a={b13_k}|b={b13_k}{b13_k}|c={b13_k}"),
            format!("VERIFY|ve|a={b13_k}|b={b13_k}{b13_k}|c={b13_k}|bind={b13_k}"),
            "IX_DECODE|xd|data=00".to_string(),
            format!(
                "IX_ENCODE|xe|proof_a={b13_k}|proof_b={b13_k}{b13_k}|proof_c={b13_k}|e={b13_k}|w_lo=1|w_hi=2|admit=0|settle=0|inputs=-|outputs=-"
            ),
            "PROV_ENCODE|p1|ix=init_shard|shard=1".to_string(),
            "PROV_ENCODE|p2|ix=init_domain".to_string(),
            "PROV_ENCODE|p3|ix=set_domain_active|active=1".to_string(),
            format!("METAS|ms|ix=set_domain_active|admin={b13_k}|config={b13_k}|registration={b13_k}"),
            format!("SER_RECORD|sr|e={b13_k}|payloads=-"),
            format!("SER_FRONTIER|sf|program={b13_k}|shard=1|batches=-"),
            "SER_REGISTRATION|sg|bump=255|active=0|liability=0".to_string(),
            "SER_MARKER|sm".to_string(),
            "SER_EVENT|se|dest=1|first=0|count=1|post_root=-|admit=0|settle=0".to_string(),
        ];
        let b13_all = b13_valid.join("\n");
        assert_eq!(b13_parse_envelope(&b13_all).map(|b13_c| b13_c.len()), Ok(b13_valid.len()));

        let b13_refused = |b13_raw: &str| b13_parse_envelope(b13_raw).map(|b13_c| b13_c.len());
        let b13_tid = |b13_tail: &str| format!("TID|t|b03={b13_k}|e={b13_k}{b13_tail}");
        assert_eq!(
            b13_read_envelope(Err(std::env::VarError::NotUnicode(std::ffi::OsString::from("x")))),
            Err("E00_NOT_UNICODE")
        );
        assert_eq!(b13_read_envelope(Err(std::env::VarError::NotPresent)), Ok(None));
        assert_eq!(b13_refused(""), Err("E01_EMPTY"));
        assert_eq!(b13_refused(&"D".repeat(B13_MAX_BYTES + 1)), Err("E02_TOO_LARGE"));
        let b13_many: Vec<String> = (0..=B13_MAX_CASES).map(|b13_i| format!("DEPLOY|d{b13_i}")).collect();
        assert_eq!(b13_refused(&b13_many.join("\n")), Err("E03_TOO_MANY_CASES"));
        assert_eq!(b13_refused(&b13_many[..B13_MAX_CASES].join("\n")), Ok(B13_MAX_CASES));
        assert_eq!(b13_refused("NOPE|a"), Err("E04_UNKNOWN_KIND"));
        assert_eq!(b13_refused(&b13_tid("|expect=1")), Err("E05_UNKNOWN_FIELD"));
        assert_eq!(b13_refused(&b13_tid("|bare")), Err("E05_UNKNOWN_FIELD"));
        assert_eq!(b13_refused(&format!("TID|t|b03={b13_k}")), Err("E06_MISSING_FIELD"));
        assert_eq!(b13_refused("DEPLOY"), Err("E06_MISSING_FIELD"));
        assert_eq!(b13_refused("METAS|m|admin=00"), Err("E06_MISSING_FIELD"));
        assert_eq!(b13_refused(&b13_tid(&format!("|e={b13_k}"))), Err("E07_DUPLICATE_FIELD"));
        assert_eq!(b13_refused("DEPLOY|a\nDEPLOY|a"), Err("E08_DUPLICATE_ID"));
        assert_eq!(b13_refused(&format!("TID|t|b03=zz|e={b13_k}")), Err("E09_BAD_VALUE"));
        assert_eq!(b13_refused("DEPLOY|a b"), Err("E09_BAD_VALUE"));
        assert_eq!(b13_refused("PDA_FRONTIER|f|program=00|shard=1"), Err("E09_BAD_VALUE"));
        assert_eq!(b13_refused("PROV_ENCODE|p|ix=other"), Err("E09_BAD_VALUE"));
        assert_eq!(b13_refused("SER_REGISTRATION|s|bump=01|active=0|liability=0"), Err("E09_BAD_VALUE"));
        assert_eq!(b13_refused("DEPLOY|a\n\nDEPLOY|b"), Err("E14_EMPTY_LINE"));
        assert_eq!(b13_refused("DEPLOY|a\n"), Err("E14_EMPTY_LINE"));
        // The doctored form CC-02 relies on: a valid envelope plus one `expect=` field.
        assert_eq!(b13_refused(&format!("{b13_all}|expect=00")), Err("E05_UNKNOWN_FIELD"));
    }
}
