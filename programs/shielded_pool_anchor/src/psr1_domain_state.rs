//! PSR-1 Lite V1 domain-1 registration and custody state (B12).
//!
//! ONE ACCOUNT, ONE DOMAIN, ONE RESERVE:
//!
//! ```text
//!   Psr1DomainRegistration   [b"psr_domain", BE32(1)]   the singleton domain-1 registration
//!                                                      AND its exclusive native-SOL reserve
//!   Reserve*_1 = lamports - Rent.minimum_balance(LEN)   counted backing; the rent floor never is
//!   L_1        = liability                              lamports owed to live domain-1 leaves
//!   invariant  Reserve*_1 >= L_1                         checked after every effect
//! ```
//!
//! Authority: the repaired B12 runtime-writer implementation contract §7, §8,
//! §11 (sha256 56426502aab11a6c4320365bdd8922d03deb73fefef62848bed40a2b7f021cf7).
//!
//! NATIVE SOL ONLY. Domain 1 is `NATIVE_SOL_LAMPORT_V1`: the unit is the lamport and the
//! referent is the reserve's native lamport balance. No field can express another asset,
//! unit or reserve, so a nonconforming registration is unrepresentable through any
//! instruction. There is no mint, no fee account and no generic asset registry.
//!
//! WRITERS. `initial` is the only constructor (`psr1_init_domain`). `set_active` is called
//! only by the status instruction and `set_liability` only by the canonical writer.
//! `domain_id`, `interface_identity` and `bump` are written once and never again.
//!
//! PURE ARITHMETIC. Everything below the account type is a pure function over `u64`
//! values and keys: no instruction, no context, no lamport mutation and no hashing. The
//! writer executes and reloads the effects; these functions only judge the numbers it
//! measured, with checked arithmetic that refuses rather than wraps.
#![allow(dead_code)]

use anchor_lang::prelude::*;
use shielded_pool_interface::psr1_domain_registration_pda;

use crate::psr1_validity::PSR1_V1_D_V1;
use crate::state::DISCRIMINATOR_SIZE;

/// Domain 1, `NATIVE_SOL_LAMPORT_V1`. Taken from the frozen `D_V1 = {1}`, not restated.
pub(crate) const PSR1_V1_NATIVE_SOL_DOMAIN_ID: u64 = PSR1_V1_D_V1[0];

/// Leaf `B16` for domain 1: SHA-256 of the 62-byte ASCII string
/// `cirrus:psr1-lite-v1:b16:native-sol-lamport-direct-interface:v1`, with byte 0 masked by
/// `0x1f`. Canonical and nonzero. Written into the registration at creation and read back
/// from it by the writer; never caller-supplied.
pub(crate) const PSR1_V1_DOMAIN1_INTERFACE_IDENTITY: [u8; 32] = [
    0x14, 0x2f, 0x3e, 0xc5, 0xff, 0x4c, 0xfa, 0x6b, 0x55, 0x2a, 0xec, 0x09, 0x16, 0x02, 0x63, 0x27,
    0x96, 0xc6, 0x0f, 0x41, 0xb1, 0x1e, 0xa4, 0xd6, 0x1d, 0x64, 0x07, 0x1b, 0x23, 0xab, 0xcd, 0x2e,
];

/// The domain-1 declared account set, in declared order: reserve, depositor, recipient.
pub(crate) const PSR1_V1_DOMAIN1_DECLARED_ACCOUNTS: usize = 3;

/// Domain 1 declares no fee slot: no protocol fee exists, so gross `S` is net `S`.
pub(crate) const PSR1_V1_DOMAIN1_DECLARED_FEE_SLOTS: usize = 0;

/// The registration account of domain 1. It IS the domain's exclusive reserve: the
/// lamports above its rent floor are the counted backing, and `liability` is `L_1`.
#[account]
pub struct Psr1DomainRegistration {
    domain_id: u64,
    interface_identity: [u8; 32],
    active: bool,
    liability: u64,
    bump: u8,
}

impl Psr1DomainRegistration {
    pub const LEN: usize = DISCRIMINATOR_SIZE
        + 8 // domain_id
        + 32 // interface_identity
        + 1 // active
        + 8 // liability
        + 1; // bump

    /// The freshly registered domain 1: L1 (active), no liability. The bump is the one
    /// Anchor's `init` just derived for the canonical address.
    pub(crate) fn initial(bump: u8) -> Self {
        Psr1DomainRegistration {
            domain_id: PSR1_V1_NATIVE_SOL_DOMAIN_ID,
            interface_identity: PSR1_V1_DOMAIN1_INTERFACE_IDENTITY,
            active: true,
            liability: 0,
            bump,
        }
    }

    pub(crate) fn domain_id(&self) -> u64 {
        self.domain_id
    }

    pub(crate) fn interface_identity(&self) -> &[u8; 32] {
        &self.interface_identity
    }

    pub(crate) fn active(&self) -> bool {
        self.active
    }

    pub(crate) fn liability(&self) -> u64 {
        self.liability
    }

    pub(crate) fn bump(&self) -> u8 {
        self.bump
    }

    /// DR T2 / T3. The status instruction's only write.
    pub(crate) fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    /// `L_1 := L'`. The canonical writer's only accounting write (P7.4).
    pub(crate) fn set_liability(&mut self, liability: u64) {
        self.liability = liability;
    }

    /// §7.4 conformance: the stored identity is exactly domain 1's, and the stored bump
    /// is the canonical bump of the registration address.
    pub(crate) fn conforms(&self, program_id: &Pubkey) -> bool {
        let (_, canonical_bump) = psr1_domain_registration_address(program_id);
        self.domain_id == PSR1_V1_NATIVE_SOL_DOMAIN_ID
            && self.interface_identity == PSR1_V1_DOMAIN1_INTERFACE_IDENTITY
            && self.bump == canonical_bump
    }
}

/// The canonical domain-1 registration address and bump, derived in this invocation.
pub(crate) fn psr1_domain_registration_address(program_id: &Pubkey) -> (Pubkey, u8) {
    psr1_domain_registration_pda(program_id, PSR1_V1_NATIVE_SOL_DOMAIN_ID)
}

// ---------------------------------------------------------------------------
// Pure effect arithmetic
// ---------------------------------------------------------------------------

/// Effect refusals. Each maps one-to-one onto a program error (6083..6088, 6075).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Psr1EffectError {
    AdmitMeasurementMismatch,
    SettleMeasurementMismatch,
    InsufficientReserve,
    LiabilityOverflow,
    LiabilityUnderflow,
    ReserveInvariantViolated,
    InternalInvariant,
}

/// `Reserve* = lamports - rent_floor`. A reserve below its rent floor is refused.
pub(crate) fn reserve_backing(lamports: u64, rent_floor: u64) -> std::result::Result<u64, Psr1EffectError> {
    lamports
        .checked_sub(rent_floor)
        .ok_or(Psr1EffectError::ReserveInvariantViolated)
}

/// ADMIT measurement: the reserve gained exactly `admitted` and the depositor lost exactly
/// `admitted`. Returns the measured gross `A`. A decrease where an increase was expected
/// is a mismatch, never a wrapped value.
pub(crate) fn measure_admit(
    reserve_before: u64,
    reserve_after: u64,
    depositor_before: u64,
    depositor_after: u64,
    admitted: u64,
) -> std::result::Result<u64, Psr1EffectError> {
    let measured = reserve_after
        .checked_sub(reserve_before)
        .ok_or(Psr1EffectError::AdmitMeasurementMismatch)?;
    let debited = depositor_before
        .checked_sub(depositor_after)
        .ok_or(Psr1EffectError::AdmitMeasurementMismatch)?;
    if measured != admitted || debited != admitted {
        return Err(Psr1EffectError::AdmitMeasurementMismatch);
    }
    Ok(measured)
}

/// The SETTLE precondition, on the post-ADMIT reserve: `Reserve* >= settled`.
pub(crate) fn settle_admissible(
    reserve_lamports: u64,
    rent_floor: u64,
    settled: u64,
) -> std::result::Result<(), Psr1EffectError> {
    if reserve_backing(reserve_lamports, rent_floor)? < settled {
        return Err(Psr1EffectError::InsufficientReserve);
    }
    Ok(())
}

/// SETTLE measurement: the reserve lost exactly `settled` and the recipient gained exactly
/// `settled`. Returns the measured gross `S`.
pub(crate) fn measure_settle(
    reserve_before: u64,
    reserve_after: u64,
    recipient_before: u64,
    recipient_after: u64,
    settled: u64,
) -> std::result::Result<u64, Psr1EffectError> {
    let measured = reserve_before
        .checked_sub(reserve_after)
        .ok_or(Psr1EffectError::SettleMeasurementMismatch)?;
    let credited = recipient_after
        .checked_sub(recipient_before)
        .ok_or(Psr1EffectError::SettleMeasurementMismatch)?;
    if measured != settled || credited != settled {
        return Err(Psr1EffectError::SettleMeasurementMismatch);
    }
    Ok(measured)
}

/// `L' = (L + A_measured) - S_measured`, checked in that order.
pub(crate) fn next_liability(
    liability: u64,
    admitted_measured: u64,
    settled_measured: u64,
) -> std::result::Result<u64, Psr1EffectError> {
    liability
        .checked_add(admitted_measured)
        .ok_or(Psr1EffectError::LiabilityOverflow)?
        .checked_sub(settled_measured)
        .ok_or(Psr1EffectError::LiabilityUnderflow)
}

/// The post-effect solvency invariant `Reserve* >= L'`.
pub(crate) fn solvent(
    reserve_lamports: u64,
    rent_floor: u64,
    liability: u64,
) -> std::result::Result<(), Psr1EffectError> {
    if reserve_backing(reserve_lamports, rent_floor)? < liability {
        return Err(Psr1EffectError::ReserveInvariantViolated);
    }
    Ok(())
}

/// One account key as its two `u128` halves, each placed big-endian in the low 16 bytes of
/// a 32-byte word: `[key_hi, key_lo]`. Injective, never reduced.
fn key_halves(key: &[u8; 32]) -> [[u8; 32]; 2] {
    let mut hi = [0u8; 32];
    let mut lo = [0u8; 32];
    hi[16..32].copy_from_slice(&key[0..16]);
    lo[16..32].copy_from_slice(&key[16..32]);
    [hi, lo]
}

/// The B18 material of domain 1, in DECLARED order — reserve, depositor, recipient — from
/// the keys ACTUALLY PASSED. An absent role is the all-zero key, so its halves are
/// `(0, 0)` (reservation R-4: the zero key is the System Program, which can neither sign
/// nor receive).
pub(crate) fn b18_declared_account_halves(
    reserve: &Pubkey,
    depositor: Option<&Pubkey>,
    recipient: Option<&Pubkey>,
) -> [[[u8; 32]; 2]; PSR1_V1_DOMAIN1_DECLARED_ACCOUNTS] {
    let absent = [0u8; 32];
    [
        key_halves(&reserve.to_bytes()),
        key_halves(&depositor.map(|k| k.to_bytes()).unwrap_or(absent)),
        key_halves(&recipient.map(|k| k.to_bytes()).unwrap_or(absent)),
    ]
}

// ===========================================================================
// Tests — cargo only. Ids follow the repaired B12 contract §25 (EF, DM-pure).
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::is_canonical_fr;
    use shielded_pool_interface::{psr1_domain_seed_key, PSR1_DOMAIN_REGISTRATION_SEED};

    fn pid() -> Pubkey {
        crate::ID
    }

    fn ser(r: &Psr1DomainRegistration) -> Vec<u8> {
        let mut v = Vec::new();
        r.try_serialize(&mut v).unwrap();
        v
    }

    #[test]
    fn ef_01_reserve_backing_excludes_the_rent_floor() {
        assert_eq!(reserve_backing(99, 100), Err(Psr1EffectError::ReserveInvariantViolated));
        assert_eq!(reserve_backing(100, 100), Ok(0));
        assert_eq!(reserve_backing(1_294_560 + 7, 1_294_560), Ok(7));
        assert_eq!(reserve_backing(u64::MAX, 0), Ok(u64::MAX));
    }

    #[test]
    fn ef_02_03_measure_admit_requires_both_legs_to_equal_a() {
        assert_eq!(measure_admit(1_000, 1_500, 9_000, 8_500, 500), Ok(500));
        // reserve delta != A
        assert_eq!(
            measure_admit(1_000, 1_501, 9_000, 8_500, 500),
            Err(Psr1EffectError::AdmitMeasurementMismatch)
        );
        // depositor delta != A
        assert_eq!(
            measure_admit(1_000, 1_500, 9_000, 8_499, 500),
            Err(Psr1EffectError::AdmitMeasurementMismatch)
        );
        // both equal to each other but not to A
        assert_eq!(
            measure_admit(1_000, 1_400, 9_000, 8_600, 500),
            Err(Psr1EffectError::AdmitMeasurementMismatch)
        );
    }

    #[test]
    fn ef_04_measure_admit_never_wraps() {
        // a decreasing reserve is a mismatch, not u64::MAX - k
        assert_eq!(
            measure_admit(1_500, 1_000, 9_000, 8_500, 500),
            Err(Psr1EffectError::AdmitMeasurementMismatch)
        );
        // an increasing depositor is a mismatch
        assert_eq!(
            measure_admit(1_000, 1_500, 8_500, 9_000, 500),
            Err(Psr1EffectError::AdmitMeasurementMismatch)
        );
        assert_eq!(measure_admit(0, u64::MAX, u64::MAX, 0, u64::MAX), Ok(u64::MAX));
        assert_eq!(
            measure_admit(u64::MAX, 0, u64::MAX, 0, u64::MAX),
            Err(Psr1EffectError::AdmitMeasurementMismatch)
        );
    }

    #[test]
    fn ef_05_measure_settle() {
        assert_eq!(measure_settle(5_000, 4_000, 10, 1_010, 1_000), Ok(1_000));
        assert_eq!(
            measure_settle(5_000, 3_999, 10, 1_010, 1_000),
            Err(Psr1EffectError::SettleMeasurementMismatch)
        );
        assert_eq!(
            measure_settle(5_000, 4_000, 10, 1_011, 1_000),
            Err(Psr1EffectError::SettleMeasurementMismatch)
        );
        assert_eq!(
            measure_settle(4_000, 5_000, 10, 1_010, 1_000),
            Err(Psr1EffectError::SettleMeasurementMismatch)
        );
        assert_eq!(
            measure_settle(5_000, 4_000, 1_010, 10, 1_000),
            Err(Psr1EffectError::SettleMeasurementMismatch)
        );
        assert_eq!(settle_admissible(1_100, 100, 1_000), Ok(()));
        assert_eq!(settle_admissible(1_099, 100, 1_000), Err(Psr1EffectError::InsufficientReserve));
        assert_eq!(settle_admissible(99, 100, 0), Err(Psr1EffectError::ReserveInvariantViolated));
    }

    #[test]
    fn ef_06_next_liability_is_checked_in_order() {
        assert_eq!(next_liability(10, 5, 3), Ok(12));
        assert_eq!(next_liability(10, 0, 10), Ok(0));
        assert_eq!(next_liability(u64::MAX, 1, 0), Err(Psr1EffectError::LiabilityOverflow));
        // L + A is formed first, so A may fund S within one transition
        assert_eq!(next_liability(u64::MAX - 1, 1, u64::MAX), Ok(0));
        assert_eq!(next_liability(3, 1, 5), Err(Psr1EffectError::LiabilityUnderflow));
        // overflow wins over a would-be underflow
        assert_eq!(next_liability(u64::MAX, 1, u64::MAX), Err(Psr1EffectError::LiabilityOverflow));
    }

    #[test]
    fn ef_07_solvency_boundary() {
        let rent = 1_294_560;
        assert_eq!(solvent(rent + 50, rent, 50), Ok(()));
        assert_eq!(solvent(rent + 49, rent, 50), Err(Psr1EffectError::ReserveInvariantViolated));
        assert_eq!(solvent(rent + 51, rent, 50), Ok(()));
        assert_eq!(solvent(rent - 1, rent, 0), Err(Psr1EffectError::ReserveInvariantViolated));
    }

    #[test]
    fn ef_08_b18_halves_are_declared_order_and_exact() {
        let reserve = Pubkey::new_from_array([0xff; 32]);
        let mut mixed = [0u8; 32];
        for (i, b) in mixed.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        let depositor = Pubkey::new_from_array(mixed);
        let recipient = Pubkey::new_from_array([0x5a; 32]);

        let all = b18_declared_account_halves(&reserve, Some(&depositor), Some(&recipient));
        for h in all.iter().flat_map(|a| a.iter()) {
            assert_eq!(&h[0..16], &[0u8; 16], "every half is a u128 in the low 16 bytes");
        }
        assert_eq!(&all[0][0][16..], &[0xff; 16]);
        assert_eq!(&all[0][1][16..], &[0xff; 16]);
        assert_eq!(&all[1][0][16..], &mixed[0..16]);
        assert_eq!(&all[1][1][16..], &mixed[16..32]);
        assert_eq!(&all[2][0][16..], &[0x5a; 16]);

        // absent roles are (0, 0); the reserve is always present
        let admit_only = b18_declared_account_halves(&reserve, Some(&depositor), None);
        assert_eq!(admit_only[2], [[0u8; 32], [0u8; 32]]);
        let settle_only = b18_declared_account_halves(&reserve, None, Some(&recipient));
        assert_eq!(settle_only[1], [[0u8; 32], [0u8; 32]]);
        assert_eq!(settle_only[2], all[2]);

        // order is declared order: swapping depositor and recipient changes the material
        let swapped = b18_declared_account_halves(&reserve, Some(&recipient), Some(&depositor));
        assert_ne!(swapped, all);
        assert_eq!(PSR1_V1_DOMAIN1_DECLARED_ACCOUNTS, 3);
        assert_eq!(PSR1_V1_DOMAIN1_DECLARED_FEE_SLOTS, 0);
    }

    #[test]
    fn ef_09_b16_pin() {
        let domain = b"cirrus:psr1-lite-v1:b16:native-sol-lamport-direct-interface:v1";
        assert_eq!(domain.len(), 62);
        let mut digest = solana_program::hash::hashv(&[domain]).to_bytes();
        digest[0] &= 0x1f;
        assert_eq!(digest, PSR1_V1_DOMAIN1_INTERFACE_IDENTITY);
        assert!(is_canonical_fr(&PSR1_V1_DOMAIN1_INTERFACE_IDENTITY));
        assert_ne!(PSR1_V1_DOMAIN1_INTERFACE_IDENTITY, [0u8; 32]);
    }

    #[test]
    fn ef_10_registration_layout_and_initial_values() {
        assert_eq!(Psr1DomainRegistration::LEN, 58);
        assert_eq!(
            Psr1DomainRegistration::DISCRIMINATOR,
            &[0xa5, 0x3e, 0xaf, 0xe4, 0x7b, 0xa6, 0xda, 0x3a]
        );
        let r = Psr1DomainRegistration::initial(253);
        let bytes = ser(&r);
        assert_eq!(bytes.len(), Psr1DomainRegistration::LEN);
        assert_eq!(&bytes[0..8], Psr1DomainRegistration::DISCRIMINATOR);
        assert_eq!(&bytes[8..16], &1u64.to_le_bytes());
        assert_eq!(&bytes[16..48], &PSR1_V1_DOMAIN1_INTERFACE_IDENTITY);
        assert_eq!(bytes[48], 1);
        assert_eq!(&bytes[49..57], &0u64.to_le_bytes());
        assert_eq!(bytes[57], 253);
        assert_eq!(
            (r.domain_id(), r.interface_identity(), r.active(), r.liability(), r.bump()),
            (1, &PSR1_V1_DOMAIN1_INTERFACE_IDENTITY, true, 0, 253)
        );
        let back = Psr1DomainRegistration::try_deserialize(&mut bytes.as_slice()).unwrap();
        assert_eq!(ser(&back), bytes);
        // exhaustive destructuring: adding a field stops this from compiling
        let Psr1DomainRegistration {
            domain_id: _,
            interface_identity: _,
            active: _,
            liability: _,
            bump: _,
        } = back;
    }

    #[test]
    fn ef_11_domain_id_seed_and_canonical_address() {
        assert_eq!(PSR1_V1_NATIVE_SOL_DOMAIN_ID, PSR1_V1_D_V1[0]);
        assert_eq!(PSR1_V1_NATIVE_SOL_DOMAIN_ID, 1);
        assert_eq!(psr1_domain_seed_key(1), crate::psr1_hfold::u64_to_be32(1));
        let (addr, bump) = psr1_domain_registration_address(&pid());
        assert_eq!(
            (addr, bump),
            Pubkey::find_program_address(&[PSR1_DOMAIN_REGISTRATION_SEED, &psr1_domain_seed_key(1)], &pid())
        );
        assert_eq!(addr.to_string(), "6aiQZyVA7X5WN64uzBr5itXFUGtku2iEXqhfiLvDmZh8");
        assert_eq!(bump, 253);
        // no alternate bump names the canonical address
        for b in 0..bump {
            if let Ok(alt) = Pubkey::create_program_address(
                &[PSR1_DOMAIN_REGISTRATION_SEED, &psr1_domain_seed_key(1), &[b]],
                &pid(),
            ) {
                assert_ne!(alt, addr);
            }
        }
    }

    #[test]
    fn ef_12_conformance_refuses_each_mutated_identity() {
        let (_, bump) = psr1_domain_registration_address(&pid());
        let good = Psr1DomainRegistration::initial(bump);
        assert!(good.conforms(&pid()));
        let mut wrong_domain = Psr1DomainRegistration::initial(bump);
        wrong_domain.domain_id = 2;
        assert!(!wrong_domain.conforms(&pid()));
        let mut wrong_b16 = Psr1DomainRegistration::initial(bump);
        wrong_b16.interface_identity[31] ^= 1;
        assert!(!wrong_b16.conforms(&pid()));
        let wrong_bump = Psr1DomainRegistration::initial(bump - 1);
        assert!(!wrong_bump.conforms(&pid()));
        // status and liability are not identity
        let mut inactive = Psr1DomainRegistration::initial(bump);
        inactive.set_active(false);
        inactive.set_liability(77);
        assert!(inactive.conforms(&pid()));
    }
}
