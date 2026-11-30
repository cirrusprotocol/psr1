//! Program Derived Address (PDA) helpers for the shielded pool program.
//! These functions provide a single source of truth for PDA derivation.

use solana_program::pubkey::Pubkey;

use crate::{POOL_STATE_SEED, NULLIFIER_SET_SEED, VERIFIER_CONFIG_SEED};
use crate::{PSR1_NULLIFIER_MARKER_SEED, PSR1_PUBLICATION_RECORD_SEED, PSR1_SHARD_FRONTIER_SEED};
use crate::PSR1_DOMAIN_REGISTRATION_SEED;

/// Derive the Pool State PDA for a given program ID.
/// Returns (pubkey, bump_seed).
pub fn pool_state_pda(program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[POOL_STATE_SEED], program_id)
}

/// Derive the Nullifier Set PDA for a given program ID.
/// Returns (pubkey, bump_seed).
pub fn nullifier_set_pda(program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[NULLIFIER_SET_SEED], program_id)
}

/// Derive the Verifier Config PDA for a given program ID.
/// Returns (pubkey, bump_seed).
pub fn verifier_config_pda(program_id: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[VERIFIER_CONFIG_SEED], program_id)
}

// ── PSR-1 Lite V1 storage PDAs (B11) ─────────────────────────────────────────
//
// RAW derivations. Every PSR key is ONE canonical BN254 Fr in 32 big-endian bytes,
// and these helpers do not check that: canonicality lives with the program, whose
// validating wrappers (`psr1_state.rs`) refuse a non-canonical key, the reserved
// shard id 0 and the slot-padding nullifier before calling here. Deriving an
// address for an invalid key creates nothing; it names an account that can never
// be initialized.
//
// Every bump returned is the canonical one, and no helper accepts a bump: a PSR
// account exists only at its canonical address.

/// The 32-byte seed key of a PSR-1 shard id: 24 zero bytes, then the `u64`
/// big-endian.
///
/// These are exactly the bytes the shard id has as a BIND leaf (`B21` / `B05a`),
/// so the seed and the bound value are one representation. Shard id 0 is reserved
/// as "no root domain" and has no frontier.
pub fn psr1_shard_seed_key(shard_id: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[24..32].copy_from_slice(&shard_id.to_be_bytes());
    key
}

/// Derive the PSR-1 shard frontier PDA: `[b"psr_frontier", psr1_shard_seed_key(id)]`.
/// Returns (pubkey, canonical bump).
pub fn psr1_shard_frontier_pda(program_id: &Pubkey, shard_id: u64) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[PSR1_SHARD_FRONTIER_SEED, &psr1_shard_seed_key(shard_id)],
        program_id,
    )
}

/// Derive the PSR-1 nullifier marker PDA: `[b"psr_nullifier", nullifier]`.
/// Returns (pubkey, canonical bump).
pub fn psr1_nullifier_marker_pda(program_id: &Pubkey, nullifier: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[PSR1_NULLIFIER_MARKER_SEED, nullifier], program_id)
}

/// Derive the PSR-1 publication / replay record PDA: `[b"psr_pub", tid]`.
/// Returns (pubkey, canonical bump).
pub fn psr1_publication_record_pda(program_id: &Pubkey, tid: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[PSR1_PUBLICATION_RECORD_SEED, tid], program_id)
}

// ── PSR-1 Lite V1 domain registration PDA (B12) ──────────────────────────────
//
// RAW derivation, like the B11 helpers above: the program's wrapper in
// `psr1_domain_state.rs` is the admission boundary. V1 admits exactly domain 1.

/// The 32-byte seed key of a PSR-1 domain id: 24 zero bytes, then the `u64`
/// big-endian — exactly the bytes the domain id has as leaf `B13a`.
pub fn psr1_domain_seed_key(domain_id: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[24..32].copy_from_slice(&domain_id.to_be_bytes());
    key
}

/// Derive the PSR-1 domain registration PDA:
/// `[b"psr_domain", psr1_domain_seed_key(domain_id)]`.
/// Returns (pubkey, canonical bump).
pub fn psr1_domain_registration_pda(program_id: &Pubkey, domain_id: u64) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[PSR1_DOMAIN_REGISTRATION_SEED, &psr1_domain_seed_key(domain_id)],
        program_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program_id() -> Pubkey {
        Pubkey::new_from_array([0x5a; 32])
    }

    // PDA-05 (interface half): the seed bytes are pinned, so an edit to a seed is
    // a visible test change rather than a silent move of every PSR address.
    #[test]
    fn psr1_seed_bytes_are_pinned() {
        assert_eq!(PSR1_SHARD_FRONTIER_SEED, &[0x70, 0x73, 0x72, 0x5f, 0x66, 0x72, 0x6f, 0x6e, 0x74, 0x69, 0x65, 0x72]);
        assert_eq!(
            PSR1_NULLIFIER_MARKER_SEED,
            &[0x70, 0x73, 0x72, 0x5f, 0x6e, 0x75, 0x6c, 0x6c, 0x69, 0x66, 0x69, 0x65, 0x72]
        );
        assert_eq!(PSR1_PUBLICATION_RECORD_SEED, &[0x70, 0x73, 0x72, 0x5f, 0x70, 0x75, 0x62]);
    }

    // PDA-06 (interface half): 24 zero bytes, then the u64 big-endian.
    #[test]
    fn psr1_shard_seed_key_is_be32_of_the_u64() {
        for id in [1u64, 2, 255, 256, 1 << 32, u64::MAX] {
            let key = psr1_shard_seed_key(id);
            assert_eq!(&key[..24], &[0u8; 24]);
            assert_eq!(&key[24..], &id.to_be_bytes());
        }
        assert_eq!(psr1_shard_seed_key(1)[31], 1);
        assert_eq!(psr1_shard_seed_key(256)[30], 1);
    }

    // PDA-01 (interface half): determinism and the canonical bump.
    #[test]
    fn psr1_pdas_are_deterministic_and_canonical() {
        let pid = program_id();
        let key = [0x11u8; 32];
        for (a, b, seeds) in [
            (
                psr1_shard_frontier_pda(&pid, 7),
                psr1_shard_frontier_pda(&pid, 7),
                vec![PSR1_SHARD_FRONTIER_SEED.to_vec(), psr1_shard_seed_key(7).to_vec()],
            ),
            (
                psr1_nullifier_marker_pda(&pid, &key),
                psr1_nullifier_marker_pda(&pid, &key),
                vec![PSR1_NULLIFIER_MARKER_SEED.to_vec(), key.to_vec()],
            ),
            (
                psr1_publication_record_pda(&pid, &key),
                psr1_publication_record_pda(&pid, &key),
                vec![PSR1_PUBLICATION_RECORD_SEED.to_vec(), key.to_vec()],
            ),
        ] {
            assert_eq!(a, b);
            let refs: Vec<&[u8]> = seeds.iter().map(|s| s.as_slice()).collect();
            assert_eq!(a, Pubkey::find_program_address(&refs, &pid));
            let mut with_bump = refs.clone();
            let bump = [a.1];
            with_bump.push(&bump);
            assert_eq!(Pubkey::create_program_address(&with_bump, &pid).unwrap(), a.0);
        }
    }

    // The same 32 key bytes under the marker and record prefixes are different
    // accounts, and both differ from the legacy `[b"nullifier", ..]` marker.
    #[test]
    fn psr1_classes_do_not_share_addresses() {
        let pid = program_id();
        let key = [0x22u8; 32];
        let marker = psr1_nullifier_marker_pda(&pid, &key).0;
        let record = psr1_publication_record_pda(&pid, &key).0;
        let legacy = Pubkey::find_program_address(&[b"nullifier", &key], &pid).0;
        assert_ne!(marker, record);
        assert_ne!(marker, legacy);
        assert_ne!(record, legacy);
        assert_ne!(psr1_shard_frontier_pda(&pid, 1).0, psr1_shard_frontier_pda(&pid, 2).0);
    }

    // B12: the domain seed bytes are pinned like the three B11 seeds.
    #[test]
    fn psr1_domain_seed_bytes_are_pinned() {
        assert_eq!(
            PSR1_DOMAIN_REGISTRATION_SEED,
            &[0x70, 0x73, 0x72, 0x5f, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e]
        );
    }

    // B12: the domain key is 24 zero bytes, then the u64 big-endian, so domain 1
    // keys its registration with exactly the bytes of fr(1).
    #[test]
    fn psr1_domain_seed_key_is_be32_of_the_u64() {
        for id in [1u64, 2, 255, 256, 1 << 32, u64::MAX] {
            let key = psr1_domain_seed_key(id);
            assert_eq!(&key[..24], &[0u8; 24]);
            assert_eq!(&key[24..], &id.to_be_bytes());
        }
        let mut fr_one = [0u8; 32];
        fr_one[31] = 1;
        assert_eq!(psr1_domain_seed_key(1), fr_one);
    }

    // B12: determinism, the canonical bump, and the reconstruction from it.
    #[test]
    fn psr1_domain_pda_is_deterministic_and_canonical() {
        let pid = program_id();
        let a = psr1_domain_registration_pda(&pid, 1);
        assert_eq!(a, psr1_domain_registration_pda(&pid, 1));
        let key = psr1_domain_seed_key(1);
        assert_eq!(a, Pubkey::find_program_address(&[PSR1_DOMAIN_REGISTRATION_SEED, &key], &pid));
        assert_eq!(
            Pubkey::create_program_address(&[PSR1_DOMAIN_REGISTRATION_SEED, &key, &[a.1]], &pid).unwrap(),
            a.0
        );
        assert_ne!(a.0, psr1_domain_registration_pda(&pid, 2).0);
    }

    // B12: the same id under the frontier and domain prefixes names two accounts,
    // and `psr_domain` is prefix-free against every other seed of this crate.
    #[test]
    fn psr1_domain_pda_is_distinct_and_prefix_free() {
        let pid = program_id();
        for id in [1u64, 2, 7] {
            assert_ne!(psr1_domain_registration_pda(&pid, id).0, psr1_shard_frontier_pda(&pid, id).0);
        }
        for other in [
            POOL_STATE_SEED,
            NULLIFIER_SET_SEED,
            VERIFIER_CONFIG_SEED,
            PSR1_SHARD_FRONTIER_SEED,
            PSR1_NULLIFIER_MARKER_SEED,
            PSR1_PUBLICATION_RECORD_SEED,
            b"note_tree".as_slice(),
            b"nullifier".as_slice(),
        ] {
            assert!(
                !PSR1_DOMAIN_REGISTRATION_SEED.starts_with(other) && !other.starts_with(PSR1_DOMAIN_REGISTRATION_SEED),
                "psr_domain is not prefix-free against {:?}",
                other
            );
        }
    }
}
