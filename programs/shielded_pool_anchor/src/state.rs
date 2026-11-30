use anchor_lang::prelude::*;

pub const DISCRIMINATOR_SIZE: usize = 8;
pub const MAX_VERIFIERS: usize = 8;
pub const MAX_ROOTS: usize = 10;
pub const MAX_NULLIFIERS: usize = 1024;
pub const NOTE_TREE_DEPTH: u8 = 20;

/// Size of the canonical root ring maintained by `deposit_note` (contract §1.3).
///
/// A withdrawal proof is generated against a root that was canonical when the
/// prover built its witness; the ring is what lets that proof stay valid across
/// the deposits that land in between. 32 entries is the frozen window.
pub const NOTE_TREE_ROOT_WINDOW: usize = 32;

#[account]
pub struct PoolState {
    pub authority: Pubkey,
    pub total_deposits: u64,
    pub total_withdrawals: u64,
    pub bump: u8,
    /// CONSERVATIVE NOTE-BACKING / RESERVE FLOOR `B` (contract §3.3).
    ///
    /// Deposited canonical note value minus successfully withdrawn canonical
    /// note value. It is an UPPER BOUND on currently redeemable withdrawal
    /// liability, never an exact measure of it, and it must never be described
    /// as exact liability.
    ///
    /// Transitions, exhaustively:
    ///   successful `deposit_note(C, D)`   `B += D`
    ///   successful `withdraw_zk(.., D)`   `B -= D` (checked; underflow aborts)
    ///   successful `private_claim`        UNCHANGED — the handler has neither
    ///                                     the pool account nor a public
    ///                                     denomination, so a sacrificially
    ///                                     claimed note stops being redeemable
    ///                                     while its amount stays reserved
    ///   plain `deposit` / raw transfer    UNCHANGED (committee-custodied surplus)
    ///   committee non-ZK `withdraw(W)`    UNCHANGED, and permitted only if the
    ///                                     post-withdraw spendable pool >= B
    ///   failed or replayed operation      UNCHANGED
    ///
    /// `B >= L` always after deposit binding; `B > L` permanently whenever a
    /// note was claimed sacrificially, a commitment was duplicated, or two notes
    /// share one secret. Over-reservation is the SAFE direction: it constrains
    /// the committee further and can never permit an over-withdrawal. Do not
    /// "correct" it into exact accounting — blindly decrementing `B` on
    /// `private_claim` would be unsafe because that handler authenticates no
    /// amount, and inferring one from caller input would open a new hole.
    pub note_backed_lamports: u64,
}

impl PoolState {
    // 57 -> 65. Appended field only; the existing prefix stays byte-stable, so
    // migrate_pool can rewrite a legacy account without touching the prefix.
    pub const LEN: usize = DISCRIMINATOR_SIZE + 32 + 8 + 8 + 1 + 8;
}

#[account]
pub struct NullifierMarker {
    pub used: bool,
}

impl NullifierMarker {
    pub const LEN: usize = DISCRIMINATOR_SIZE + 1;
}

/// Canonical, program-maintained note tree state (contract §1.3).
///
/// The four appended fields turn this account from a bare leaf counter into the
/// sole authority on which Merkle roots a value-bearing ZK withdrawal may use.
/// `deposit_note` is the ONLY writer of `filled_subtrees`, `recent_roots`,
/// `recent_roots_index` and `current_root`; `withdraw_zk` reads them and never
/// consults `config.allowed_roots`.
#[account]
pub struct NoteTreeState {
    pub leaf_count: u64,
    pub tree_depth: u8,
    pub bump: u8,
    pub padding: [u8; 6],
    /// Incremental-append frontier. `filled_subtrees[i]` is the most recent
    /// complete subtree of height `i` whose sibling is still outstanding.
    pub filled_subtrees: [[u8; 32]; NOTE_TREE_DEPTH as usize],
    /// Canonical root ring. A withdrawal root is accepted only if it is nonzero
    /// and equal to one of these entries.
    pub recent_roots: [[u8; 32]; NOTE_TREE_ROOT_WINDOW],
    /// Next write position in `recent_roots`, advancing modulo the window.
    pub recent_roots_index: u8,
    /// The root after the most recent append. Equal to `EMPTY_SUBTREES[20]` for
    /// a freshly initialized or freshly reset tree.
    pub current_root: [u8; 32],
}

impl NoteTreeState {
    // 24 -> 1721. Appended fields only; the leaf_count/tree_depth/bump/padding
    // prefix stays byte-stable.
    pub const LEN: usize = DISCRIMINATOR_SIZE
        + 8   // leaf_count
        + 1   // tree_depth
        + 1   // bump
        + 6   // padding
        + (32 * NOTE_TREE_DEPTH as usize)      // filled_subtrees  640
        + (32 * NOTE_TREE_ROOT_WINDOW)         // recent_roots    1024
        + 1   // recent_roots_index
        + 32; // current_root
}

#[account]
pub struct VerifierConfig {
    pub admin_authority: Pubkey,
    pub attester_pubkey: Pubkey,
    pub root_submitter_authority: Pubkey,
    pub chain_id: u64,
    pub paused: bool,
    pub threshold: u8,
    pub verifier_pubkeys: Vec<Pubkey>,
    pub allowed_roots: Vec<[u8; 32]>,
    pub bump: u8,
}

impl VerifierConfig {
    pub const LEN: usize = DISCRIMINATOR_SIZE
        + 32  // admin_authority
        + 32  // attester_pubkey
        + 32  // root_submitter_authority
        + 8   // chain_id
        + 1   // paused
        + 1   // threshold
        + 4 + (32 * MAX_VERIFIERS)
        + 4 + (32 * MAX_ROOTS)
        + 1;  // bump
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq)]
pub struct WithdrawIntent {
    pub commitment: [u8; 32],
    pub nullifier: [u8; 32],
    pub recipient: Pubkey,
    pub amount: u64,
    pub fee: u64,
    pub relayer: Pubkey,
    pub chain_id: u64,
    pub nonce: u64,
    pub audit_hash: [u8; 32],
    pub policy_id: u8,
    pub merkle_root: [u8; 32],
}

// ── Events (Phase 1 hardening) ──────────────────────────────────

#[event]
pub struct WithdrawExecuted {
    pub intent_hash: [u8; 32],
    pub handshake_hash: [u8; 32],
    pub nullifier: [u8; 32],
    pub recipient: Pubkey,
    pub relayer: Pubkey,
    pub amount: u64,
    pub fee: u64,
    pub signer_count: u8,
    pub threshold: u8,
    pub slot: u64,
}

#[event]
pub struct VerifierConfigUpdated {
    pub admin: Pubkey,
    pub threshold: u8,
    pub verifier_count: u8,
    pub paused: bool,
}

#[event]
pub struct ProtocolPaused {
    pub admin: Pubkey,
}

#[event]
pub struct ProtocolUnpaused {
    pub admin: Pubkey,
}

#[event]
pub struct NullifierConsumed {
    pub nullifier: [u8; 32],
    pub slot: u64,
}

#[event]
pub struct DepositReceived {
    pub depositor: Pubkey,
    pub amount: u64,
    pub slot: u64,
}

#[event]
pub struct NoteDeposited {
    pub commitment: [u8; 32],
    pub denomination: u64,
    pub leaf_index: u64,
    pub depositor: Pubkey,
    pub slot: u64,
}

#[event]
pub struct ZkWithdrawExecuted {
    pub nullifier_hash: [u8; 32],
    pub recipient: Pubkey,
    pub relayer: Pubkey,
    pub denomination: u64,
    pub fee: u64,
    pub circuit_version: u64,
    pub slot: u64,
}