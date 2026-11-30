use anchor_lang::prelude::*;

#[error_code]
pub enum ShieldedPoolError {
    #[msg("Contract is paused")]
    Paused,

    #[msg("Invalid chain ID")]
    InvalidChainId,

    #[msg("Settlement expired")]
    SettlementExpired,

    #[msg("Invalid withdrawal amount")]
    InvalidAmount,

    #[msg("Invalid fee")]
    InvalidFee,

    #[msg("Fee too low")]
    FeeTooLow,

    #[msg("Insufficient pool balance")]
    InsufficientPoolBalance,

    #[msg("Nullifier already used")]
    NullifierAlreadyUsed,

    #[msg("Arithmetic overflow")]
    ArithmeticOverflow,

    #[msg("Unauthorized")]
    Unauthorized,

    #[msg("Binding mismatch")]
    BindingMismatch,

    #[msg("Invalid account data")]
    InvalidAccountData,

    #[msg("Attestation failed")]
    AttestationFailed,

    // ── Phase 1 hardening ────────────────────────────────────────

    #[msg("Unauthorized admin: signer is not config.admin_authority")]
    UnauthorizedAdmin,

    #[msg("Invalid threshold: must be > 0 and <= verifier count")]
    InvalidThreshold,

    #[msg("Duplicate verifier pubkey in set")]
    DuplicateVerifier,

    #[msg("Verifier count exceeds MAX_VERIFIERS")]
    TooManyVerifiers,

    #[msg("Verifier set must not be empty")]
    EmptyVerifierSet,

    #[msg("Default pubkey (all zeros) not allowed as verifier")]
    DefaultVerifierKey,

    // ── Merkle root registry ─────────────────────────────────────

    #[msg("Merkle root not in allowed_roots registry")]
    UnknownMerkleRoot,

    #[msg("Default (all-zeros) value not allowed as Merkle root")]
    DefaultMerkleRoot,

    #[msg("Merkle root already present in allowed_roots")]
    DuplicateMerkleRoot,

    #[msg("Merkle root not found in allowed_roots")]
    MerkleRootNotFound,

    #[msg("Merkle root registry is at capacity (MAX_ROOTS)")]
    MerkleRootSetFull,

    // ── Migration ─────────────────────────────────────────────────────────────

    #[msg("Account is already at the current layout size; migration not needed")]
    AlreadyMigrated,

    #[msg("Account size does not match the expected legacy or current layout")]
    UnexpectedAccountSize,

    // ── Deposit ───────────────────────────────────────────────────────────────

    #[msg("Deposit amount must be greater than zero")]
    InvalidDepositAmount,

    // ── ZK deposit ────────────────────────────────────────────────────────────

    #[msg("Commitment must be a non-zero BN254 Fr element")]
    InvalidCommitment,

    #[msg("Commitment is not a canonical BN254 Fr element (>= field modulus)")]
    NonCanonicalCommitment,

    #[msg("Denomination is not in the allowed bucket set")]
    InvalidDenomination,

    #[msg("Merkle tree is full (leaf_count >= capacity)")]
    TreeFull,

    #[msg("Note tree has unexpected tree_depth; was it initialized by a compatible version?")]
    InvalidTreeDepth,

    // ── Root submitter authority ──────────────────────────────────────────────

    #[msg("Unauthorized root submitter: signer is not config.root_submitter_authority")]
    UnauthorizedRootSubmitter,

    #[msg("Invalid root submitter authority: default pubkey (all zeros) is not allowed")]
    InvalidRootSubmitterAuthority,

    // ── ZK withdrawal ─────────────────────────────────────────────────────────────

    #[msg("Merkle root allowlist is empty; no ZK withdrawals possible until a root is submitted")]
    NoAllowedRootsConfigured,

    #[msg("Groth16 proof verification failed")]
    InvalidProof,

    #[msg("circuit_version does not match the supported verifier version")]
    InvalidCircuitVersion,

    #[msg("Poseidon hash computation failed")]
    HashComputationFailed,

    #[msg("root is not a canonical BN254 Fr element")]
    NonCanonicalRoot,

    #[msg("nullifier_hash is not a canonical BN254 Fr element")]
    NonCanonicalNullifierHash,

    // ── PRIVATE_CLAIM_V1 (variants appended in Stage 5A) ──────────────────────
    // New variants are appended only; existing error codes stay stable.
    // ClaimVerifierUnavailable is retained for error-code and IDL stability
    // but has been unreachable since the Stage 5B verifier integration; its
    // message text is kept verbatim so the IDL snapshot stays byte-identical.

    #[msg("Claim action expired (current slot is past expiry_slot)")]
    ClaimExpired,

    #[msg("claim_intent_hash is not a canonical BN254 Fr element")]
    NonCanonicalClaimIntentHash,

    #[msg("claim_context_commitment is not a canonical BN254 Fr element")]
    NonCanonicalClaimContextCommitment,

    #[msg("claim_intent_hash does not match the on-chain recomputation")]
    ClaimIntentHashMismatch,

    #[msg("No PRIVATE_CLAIM_V1 verifying key is integrated; private_claim fails closed")]
    ClaimVerifierUnavailable,

    // ── S12: canonical note tree, deposit binding, backing floor ─────────────
    // Appended only; every error code above keeps its existing numeric value.

    #[msg("root is not present in the program-maintained canonical root ring")]
    NoteTreeRootUnknown,

    #[msg("note tree is not initialized; canonical root history is unavailable")]
    NoteTreeNotInitialized,

    #[msg("withdrawal would reduce the pool below the note-backing floor")]
    CustodyFloorViolation,

    #[msg("note-backing floor underflow: a withdrawal exceeded the recorded backing")]
    NoteBackingUnderflow,

    #[msg("protocol must be paused for this migration; unpaused migration is not authorized")]
    NotPaused,

    // ── PSR-1 Lite V1 B12: canonical runtime writer, provisioning, domain 1 ──
    // Appended only; every error code above keeps its existing numeric value.
    // A context mismatch, a version/B03/B04/B17/B18 mismatch and a malformed or
    // noncanonical compressed proof all surface as InvalidProof (6035).

    #[msg("PSR transition supplies more inputs than N_IN")]
    Psr1InputCountExceeded,

    #[msg("PSR transition supplies more outputs than N_OUT")]
    Psr1OutputCountExceeded,

    #[msg("PSR optional-account presence does not match the transition's activity")]
    Psr1AccountShapeMismatch,

    #[msg("PSR validity window is inverted (w_lo > w_hi)")]
    Psr1WindowInverted,

    #[msg("PSR validity window is not open yet (slot < w_lo)")]
    Psr1WindowNotOpen,

    #[msg("PSR validity window has expired (slot > w_hi)")]
    Psr1WindowExpired,

    #[msg("PSR ephemeral public E is not a canonical Fr")]
    Psr1NonCanonicalEphemeral,

    #[msg("PSR ephemeral public E is zero")]
    Psr1ZeroEphemeral,

    #[msg("PSR active nullifier is not a canonical Fr")]
    Psr1NonCanonicalNullifier,

    #[msg("PSR active nullifier equals the slot-padding nullifier")]
    Psr1PadNullifierAsActive,

    #[msg("PSR active nullifiers are not strictly ascending")]
    Psr1NullifiersNotStrictlyAscending,

    #[msg("PSR active commitment is not a canonical Fr")]
    Psr1NonCanonicalCommitment,

    #[msg("PSR active commitment equals the slot-padding commitment")]
    Psr1PadCommitmentAsActive,

    #[msg("PSR payload component is not a canonical Fr")]
    Psr1NonCanonicalPayload,

    #[msg("PSR root index is outside the root ring")]
    Psr1RootIndexOutOfRange,

    #[msg("PSR shard frontier is not the canonical PDA of its stored shard id")]
    Psr1FrontierAddressMismatch,

    #[msg("PSR source frontier is not a program-owned shard frontier")]
    Psr1SourceFrontierInvalid,

    #[msg("PSR root ring entry at the root index is empty")]
    Psr1RootNotRetained,

    #[msg("PSR destination shard has no capacity for the outputs")]
    Psr1ShardCapacityExceeded,

    #[msg("PSR publication record is not the canonical PDA of the transition id")]
    Psr1PublicationRecordAddressMismatch,

    #[msg("PSR transition id was already accepted")]
    Psr1TransitionAlreadyAccepted,

    #[msg("PSR nullifier marker is not the canonical PDA of the nullifier")]
    Psr1NullifierMarkerAddressMismatch,

    #[msg("PSR nullifier was already consumed")]
    Psr1NullifierAlreadyConsumed,

    #[msg("PSR replay target account is foreign-owned, carries data, or is the payer")]
    Psr1TargetAccountInvalid,

    #[msg("PSR BIND recomputation failed")]
    Psr1BindRecomputationFailed,

    #[msg("PSR internal invariant violated")]
    Psr1InternalInvariant,

    #[msg("PSR shard id 0 is reserved and has no frontier")]
    Psr1ShardIdZero,

    #[msg("PSR domain registration is not the canonical domain-1 PDA")]
    Psr1DomainRegistrationAddressMismatch,

    #[msg("PSR domain registration does not conform to domain 1")]
    Psr1DomainRegistrationNonconforming,

    #[msg("PSR domain is inactive; effect legs are refused")]
    Psr1DomainInactive,

    #[msg("PSR domain status is already the requested value")]
    Psr1DomainStatusUnchanged,

    #[msg("PSR depositor is not a valid System-owned funding signer")]
    Psr1DepositorInvalid,

    #[msg("PSR recipient is executable or aliases a forbidden account")]
    Psr1RecipientInvalid,

    #[msg("PSR measured admission does not equal the bound amount")]
    Psr1AdmitMeasurementMismatch,

    #[msg("PSR measured settlement does not equal the bound amount")]
    Psr1SettleMeasurementMismatch,

    #[msg("PSR reserve backing is below the settlement amount")]
    Psr1InsufficientReserve,

    #[msg("PSR domain liability would overflow")]
    Psr1LiabilityOverflow,

    #[msg("PSR domain liability would underflow")]
    Psr1LiabilityUnderflow,

    #[msg("PSR reserve backing is below its liability or rent floor")]
    Psr1ReserveInvariantViolated,
}