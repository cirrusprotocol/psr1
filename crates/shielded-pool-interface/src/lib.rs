//! Shared interface crate for shielded pool program.
//! This crate provides types and constants shared between on-chain program and off-chain tooling.
//! It does NOT include the program entrypoint or declare_id!.

pub mod instruction;
pub mod state;
pub mod commitment;
pub mod pda;

// Re-export commonly used types
pub use instruction::{ShieldedPoolInstruction, WithdrawalIntent, WithdrawalIntentV1};
pub use state::{PoolState, VerifierConfig, NullifierSet, Nullifier, StateError};
// NOTE: this re-exports commitment::compute_intent_hash_v1 (SHA-256, legacy domain tag).
// The canonical V1 intent hash used by the current Anchor alpha is
// instruction::compute_intent_hash_v1 (Keccak256, SHIELDED_POOL_INTENT_V1 tag).
// These are different functions with different outputs.
pub use commitment::{Commitment, compute_withdraw_commitment_v1, compute_intent_hash_v1};
pub use pda::{pool_state_pda, nullifier_set_pda, verifier_config_pda};
pub use pda::{
    psr1_nullifier_marker_pda, psr1_publication_record_pda, psr1_shard_frontier_pda,
    psr1_shard_seed_key,
};
pub use pda::{psr1_domain_registration_pda, psr1_domain_seed_key};

// PDA seeds (constants)
pub const POOL_STATE_SEED: &[u8] = b"pool_state";
pub const NULLIFIER_SET_SEED: &[u8] = b"nullifier_set";
pub const VERIFIER_CONFIG_SEED: &[u8] = b"verifier_config";

// PSR-1 Lite V1 storage seeds (B11). This is their ONLY declaration site: the
// program imports them from here and writes no seed literal of its own.
//
// The `psr_` prefix family is reserved for PSR-1. `psr_pub` is fixed by the frozen
// implementation architecture (IA §G.1); the other two come from the B11 contract.
// The three are prefix-free with one another and with every seed above, and each
// is followed by exactly one 32-byte key, so no two seed tuples from different
// classes can concatenate to the same bytes.
//
// The PSR nullifier keyspace is deliberately NOT the program's legacy
// `[b"nullifier", nf]` keyspace: PSR leaves are a different note family, and the
// B11 contract §8.2 records the candidate-set analysis.
pub const PSR1_SHARD_FRONTIER_SEED: &[u8] = b"psr_frontier";
pub const PSR1_NULLIFIER_MARKER_SEED: &[u8] = b"psr_nullifier";
pub const PSR1_PUBLICATION_RECORD_SEED: &[u8] = b"psr_pub";

// PSR-1 Lite V1 domain registration seed (B12). The singleton domain-1
// registration is also the domain's exclusive native-SOL reserve. Its key is
// `psr1_domain_seed_key(domain_id)`, the 32 bytes the domain id has as leaf
// B13a, so the seed and the bound value are one representation. `psr_domain` is
// prefix-free against every seed above, including the three B11 PSR seeds.
pub const PSR1_DOMAIN_REGISTRATION_SEED: &[u8] = b"psr_domain";

// Parity test infrastructure: tests/parity_canonical.ts (21 tests).
// Run with: anchor run test_parity
