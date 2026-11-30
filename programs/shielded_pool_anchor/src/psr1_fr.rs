//! PSR-1 Lite V1 integer mechanics, canonical Fr and BE32 — Rust layer A (B05).
//!
//! Pure encoding and integer mechanics only. This module declares NO PSR
//! predicate, no schedule, no clause, no leaf, no nullifier and no relation
//! semantics, and is not reachable from any instruction handler — the same
//! discipline as `crate::psr1_hfold`, `crate::psr1_identity` and
//! `crate::domain_tags`.
//!
//! Two distinct numeric domains live here and are deliberately NOT unified:
//!
//!   * `Fr` — an ADMITTED canonical BN254 scalar, held as 32 big-endian bytes.
//!     Admission is `0 <= x < p`, by REJECTION, never by reduction.
//!
//!   * `Nat` — an arbitrary-length non-negative integer. The frozen schedule and
//!     validity semantics admit contribution and base values with no `u64`,
//!     `u128` or field bound: `N_t` bounds only the STEP 1 mature fold, while
//!     `T_SCHED_MAX` and `V_MAX` are C2's and C5's to enforce. A narrower type
//!     would force `N_t` to refuse where the frozen text requires it to succeed
//!     and leave the rejection to a clause, fusing a boundary the manifest keeps
//!     open. `Nat` is ordinary integer arithmetic — it is NOT a second field, NOT
//!     a Poseidon engine, and performs no reduction.
//!
//! Holding admitted `Fr` bytes confers no opening provenance, no COMMIT
//! eligibility and no membership. `DATA_PREDICATES_ONLY` stands.
#![allow(dead_code)]

// ---------------------------------------------------------------------------
// Frozen wide bounds
//
// Declared ONCE in the crate, here, because both the schedule module and the
// validity module need them and NEITHER MAY IMPORT THE OTHER. They are integer
// bounds, so the integer-mechanics module is their neutral home. The two
// numerals are equal and their ROLES ARE DISTINCT; they are never aliased.
// ---------------------------------------------------------------------------

/// `V_MAX` (OP-01) — the value bound. `N_t` STEP 1's mature-fold bound and C5's
/// terminal-face bound. It is NOT a timestamp bound.
pub(crate) const PSR1_V1_V_MAX: u64 = 18446744073709551615;

/// `T_SCHED_MAX` (OP-02) — the schedule TIMESTAMP bound, checked by C2 alone.
/// `N_t` never checks it. It is NOT a value bound.
pub(crate) const PSR1_V1_T_SCHED_MAX: u64 = 18446744073709551615;

/// The BN254 scalar field modulus as a decimal literal, for documentation and
/// for the in-module pin below. The BYTES in `crate::constants` remain the one
/// operative source; this module introduces no competing modulus.
pub(crate) const PSR1_V1_FR_MODULUS_DECIMAL: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

// ---------------------------------------------------------------------------
// Nat — arbitrary-length non-negative integer
// ---------------------------------------------------------------------------

/// Little-endian base-2^32 limbs, normalized so the most significant limb is
/// never zero. The empty limb vector is exactly zero.
///
/// The frozen semantics need COMPARISON, EXACT ADDITION and CHECKED CONVERSION
/// and nothing else: no subtraction, no general multiplication, no division, no
/// modular reduction. The two small-scalar helpers below are RADIX-CONVERSION
/// MECHANICS for the decimal transport form, not semantic arithmetic, and are
/// private.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) struct Nat {
    limbs: Vec<u32>,
}

impl Nat {
    pub(crate) fn zero() -> Self {
        Nat { limbs: Vec::new() }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn normalize(mut limbs: Vec<u32>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Nat { limbs }
    }

    pub(crate) fn from_u64(v: u64) -> Self {
        Nat::normalize(vec![(v & 0xffff_ffff) as u32, (v >> 32) as u32])
    }

    pub(crate) fn from_u128(v: u128) -> Self {
        Nat::normalize(vec![
            (v & 0xffff_ffff) as u32,
            ((v >> 32) & 0xffff_ffff) as u32,
            ((v >> 64) & 0xffff_ffff) as u32,
            ((v >> 96) & 0xffff_ffff) as u32,
        ])
    }

    pub(crate) fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs: Vec<u32> = Vec::new();
        let mut acc: u32 = 0;
        let mut shift = 0u32;
        for b in bytes.iter().rev() {
            acc |= (*b as u32) << shift;
            shift += 8;
            if shift == 32 {
                limbs.push(acc);
                acc = 0;
                shift = 0;
            }
        }
        if shift > 0 {
            limbs.push(acc);
        }
        Nat::normalize(limbs)
    }

    /// Exact addition. Unbounded: there is no machine wrap to detect, so a
    /// caller's "wide check" is always an explicit COMPARISON of the exact
    /// total, never an overflow flag.
    pub(crate) fn add(&self, other: &Nat) -> Nat {
        let n = core::cmp::max(self.limbs.len(), other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry: u64 = 0;
        for i in 0..n {
            let a = *self.limbs.get(i).unwrap_or(&0) as u64;
            let b = *other.limbs.get(i).unwrap_or(&0) as u64;
            let s = a + b + carry;
            out.push((s & 0xffff_ffff) as u32);
            carry = s >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Nat::normalize(out)
    }

    /// Minimal big-endian byte length; zero has length 0.
    pub(crate) fn byte_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(top) => {
                let leading = top.leading_zeros() as usize / 8;
                (self.limbs.len() - 1) * 4 + (4 - leading)
            }
        }
    }

    /// Big-endian 32-byte encoding, or `None` when the value needs more than 32
    /// bytes. No truncation and no repair: an over-wide value is refused.
    pub(crate) fn to_be_bytes_32(&self) -> Option<[u8; 32]> {
        if self.byte_len() > 32 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, limb) in self.limbs.iter().enumerate() {
            let be = limb.to_be_bytes();
            for k in 0..4 {
                let pos = 32 - (i * 4) - (4 - k);
                out[pos] = be[k];
            }
        }
        Some(out)
    }

    pub(crate) fn to_u64(&self) -> Option<u64> {
        if self.limbs.len() > 2 {
            return None;
        }
        let lo = *self.limbs.first().unwrap_or(&0) as u64;
        let hi = *self.limbs.get(1).unwrap_or(&0) as u64;
        Some((hi << 32) | lo)
    }

    pub(crate) fn to_u128(&self) -> Option<u128> {
        if self.limbs.len() > 4 {
            return None;
        }
        let mut v: u128 = 0;
        for (i, limb) in self.limbs.iter().enumerate() {
            v |= (*limb as u128) << (32 * i);
        }
        Some(v)
    }

    /// RADIX MECHANIC — `self := self * mul + add`, for decimal parsing only.
    fn mul_add_small(&mut self, mul: u32, add: u32) {
        let mut carry: u64 = add as u64;
        for limb in self.limbs.iter_mut() {
            let cur = (*limb as u64) * (mul as u64) + carry;
            *limb = (cur & 0xffff_ffff) as u32;
            carry = cur >> 32;
        }
        while carry != 0 {
            self.limbs.push((carry & 0xffff_ffff) as u32);
            carry >>= 32;
        }
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    /// RADIX MECHANIC — divide by a small scalar in place, returning the
    /// remainder. Used only to render the decimal transport form.
    fn divmod_small(&mut self, d: u32) -> u32 {
        let mut rem: u64 = 0;
        for limb in self.limbs.iter_mut().rev() {
            let cur = (rem << 32) | (*limb as u64);
            *limb = (cur / d as u64) as u32;
            rem = cur % d as u64;
        }
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        rem as u32
    }

    /// Parse a bare digit string. The caller enforces the transport's integer
    /// GRAMMAR (no sign, no leading zero, no whitespace); this accepts digits.
    pub(crate) fn from_dec_digits(s: &str) -> Option<Nat> {
        if s.is_empty() {
            return None;
        }
        let mut n = Nat::zero();
        for c in s.chars() {
            let d = c.to_digit(10)?;
            n.mul_add_small(10, d);
        }
        Some(n)
    }

    pub(crate) fn to_dec_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut work = self.clone();
        let mut digits: Vec<u8> = Vec::new();
        while !work.is_zero() {
            let r = work.divmod_small(10);
            digits.push(b'0' + r as u8);
        }
        digits.reverse();
        String::from_utf8(digits).expect("ascii digits")
    }

    /// `2^bits`, for wide-domain test construction.
    pub(crate) fn pow2(bits: usize) -> Nat {
        let mut limbs = vec![0u32; bits / 32 + 1];
        limbs[bits / 32] = 1u32 << (bits % 32);
        Nat::normalize(limbs)
    }
}

impl PartialOrd for Nat {
    fn partial_cmp(&self, other: &Nat) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Nat {
    fn cmp(&self, other: &Nat) -> core::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            let o = self.limbs[i].cmp(&other.limbs[i]);
            if o != core::cmp::Ordering::Equal {
                return o;
            }
        }
        core::cmp::Ordering::Equal
    }
}

/// The modulus as a `Nat`, derived from the crate's operative byte constant.
pub(crate) fn fr_modulus_nat() -> Nat {
    Nat::from_be_bytes(&crate::constants::BN254_FR_MODULUS)
}

/// `V_MAX` as a `Nat`, for comparison against unbounded totals.
pub(crate) fn v_max_nat() -> Nat {
    Nat::from_u64(PSR1_V1_V_MAX)
}

/// `T_SCHED_MAX` as a `Nat`, for comparison against unbounded timestamps.
pub(crate) fn t_sched_max_nat() -> Nat {
    Nat::from_u64(PSR1_V1_T_SCHED_MAX)
}

// ---------------------------------------------------------------------------
// RawInt — a SIGN-BEARING transported integer, before any admission
// ---------------------------------------------------------------------------

/// A raw requested integer that has not been admitted to any domain.
///
/// It exists so that a NEGATIVE probe stays observable at the door that owns the
/// refusal — `own`'s canonicality arm, the Fr gate, the `u64`/`u128` range
/// adapters — instead of being absorbed by a type that cannot represent it.
/// Schedule, validity and output-class doors do not accept it: their admitted
/// domain is non-negative, so a negative there is transport/API misuse and never
/// a schedule refusal or a clause witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawInt {
    negative: bool,
    magnitude: Nat,
}

impl RawInt {
    pub(crate) fn from_parts(negative: bool, magnitude: Nat) -> Self {
        // Negative zero is not representable: the grammar forbids `-0` and the
        // constructor normalizes defensively rather than carrying two zeros.
        let negative = negative && !magnitude.is_zero();
        RawInt {
            negative,
            magnitude,
        }
    }

    pub(crate) fn non_negative(magnitude: Nat) -> Self {
        RawInt {
            negative: false,
            magnitude,
        }
    }

    pub(crate) fn is_negative(&self) -> bool {
        self.negative
    }

    pub(crate) fn magnitude(&self) -> &Nat {
        &self.magnitude
    }
}

// ---------------------------------------------------------------------------
// Fr — an ADMITTED canonical scalar
// ---------------------------------------------------------------------------

/// Refusal causes stay distinguishable, following B02's rejection of a fused
/// error. These are ARITHMETIC/API refusals of this module's own doors; they are
/// not protocol refusal identities and allocate nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrError {
    /// Negative, or `>= p`. NEVER reduced.
    NonCanonical,
    /// A byte string whose length is not exactly 32.
    BadByteLength { len: usize },
    /// A raw integer request outside `[0, 2^64)`.
    OutsideU64,
    /// A raw integer request outside `[0, 2^128)`.
    OutsideU128,
}

/// An admitted canonical scalar in `[0, p)`, held as 32 big-endian bytes.
///
/// It can only be constructed through an admission door below, so a value of
/// this type has passed the canonicality gate. That is ALL it carries: it is not
/// an opening, not a commitment, not provenance and not COMMIT eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fr([u8; 32]);

impl Fr {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The canonicality predicate. Delegates to the crate's existing byte gate —
/// exactly E01's rule — so no competing canonicality definition is introduced.
pub(crate) fn is_canonical_fr(bytes: &[u8; 32]) -> bool {
    crate::constants::is_canonical_fr(bytes)
}

/// Admission. Accepts an in-range value UNCHANGED; refuses `>= p`. Never reduces.
pub(crate) fn assert_canonical_fr(bytes: &[u8; 32]) -> Result<Fr, FrError> {
    if is_canonical_fr(bytes) {
        Ok(Fr(*bytes))
    } else {
        Err(FrError::NonCanonical)
    }
}

/// `u64 -> Fr` BY VALUE. Total: every `u64` is `< p`.
///
/// Reuses B02's `u64_to_be32` because its existing interface suffices; no
/// existing file is edited to expose anything.
pub(crate) fn fr_from_u64(v: u64) -> Fr {
    Fr(crate::psr1_hfold::u64_to_be32(v))
}

/// `u128 -> Fr` BY VALUE. Total: every `u128` is `< p`.
///
/// The `zk_hash` u128 encoder is module-private and that file may not be edited,
/// so the identical convention is restated locally: 16 zero bytes followed by the
/// 16-byte big-endian value. An ENCODING MECHANIC, not a competing rule.
pub(crate) fn fr_from_u128(v: u128) -> Fr {
    let mut out = [0u8; 32];
    out[16..32].copy_from_slice(&v.to_be_bytes());
    Fr(out)
}

/// Byte decode. EXACTLY 32 bytes, big-endian, no padding and no truncation; a
/// 31- or 33-byte string is a length refusal, not a repairable input. A
/// well-formed 32-byte string whose integer is `>= p` is refused, never reduced.
pub(crate) fn fr_from_bytes32_be(bytes: &[u8]) -> Result<Fr, FrError> {
    if bytes.len() != 32 {
        return Err(FrError::BadByteLength { len: bytes.len() });
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(bytes);
    assert_canonical_fr(&buf)
}

/// Byte encode — 32 bytes, big-endian, leading zeros retained.
pub(crate) fn fr_to_bytes32_be(fr: &Fr) -> [u8; 32] {
    fr.0
}

/// Admit a raw transported integer as `Fr`. A negative request and an
/// out-of-range magnitude are the SAME refusal here: both are non-canonical.
pub(crate) fn fr_from_raw_int(raw: &RawInt) -> Result<Fr, FrError> {
    if raw.is_negative() {
        return Err(FrError::NonCanonical);
    }
    let bytes = match raw.magnitude().to_be_bytes_32() {
        Some(b) => b,
        None => return Err(FrError::NonCanonical),
    };
    assert_canonical_fr(&bytes)
}

/// Range-check a raw request against `[0, 2^64)` and THEN use the typed `u64`
/// constructor. The typed constructor's own domain is unchanged; this adapter
/// exists only so an out-of-range or negative request stays observable.
pub(crate) fn fr_from_raw_u64(raw: &RawInt) -> Result<Fr, FrError> {
    if raw.is_negative() {
        return Err(FrError::OutsideU64);
    }
    match raw.magnitude().to_u64() {
        Some(v) => Ok(fr_from_u64(v)),
        None => Err(FrError::OutsideU64),
    }
}

/// Range-check a raw request against `[0, 2^128)` and THEN use the typed `u128`
/// constructor. Same discipline as `fr_from_raw_u64`.
pub(crate) fn fr_from_raw_u128(raw: &RawInt) -> Result<Fr, FrError> {
    if raw.is_negative() {
        return Err(FrError::OutsideU128);
    }
    match raw.magnitude().to_u128() {
        Some(v) => Ok(fr_from_u128(v)),
        None => Err(FrError::OutsideU128),
    }
}

// ---------------------------------------------------------------------------
// In-module tests — small arithmetic pins taken DIRECTLY from the frozen rules.
// No B03 or B04 result value is copied here, as a "golden vector" or otherwise.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Nat {
        Nat::from_dec_digits(s).expect("digits")
    }

    #[test]
    fn modulus_bytes_and_decimal_pin_agree() {
        // The byte constant and the documented decimal literal are the same
        // number. This is the only place the literal is used operatively.
        assert_eq!(fr_modulus_nat().to_dec_string(), PSR1_V1_FR_MODULUS_DECIMAL);
    }

    #[test]
    fn canonical_boundary_is_exactly_zero_to_p_minus_one() {
        let p = fr_modulus_nat();
        let p_minus_1 = dec(
            "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        );
        let zero = Nat::zero();
        assert!(fr_from_raw_int(&RawInt::non_negative(zero)).is_ok());
        assert!(fr_from_raw_int(&RawInt::non_negative(p_minus_1)).is_ok());
        assert_eq!(
            fr_from_raw_int(&RawInt::non_negative(p.clone())),
            Err(FrError::NonCanonical)
        );
        assert_eq!(
            fr_from_raw_int(&RawInt::non_negative(p.add(&Nat::from_u64(1)))),
            Err(FrError::NonCanonical)
        );
    }

    #[test]
    fn p_plus_one_is_never_reduced_to_one() {
        let p_plus_1 = fr_modulus_nat().add(&Nat::from_u64(1));
        // Refused outright. If it were reduced it would become 1 and be admitted.
        assert!(fr_from_raw_int(&RawInt::non_negative(p_plus_1)).is_err());
        let one = fr_from_raw_int(&RawInt::non_negative(Nat::from_u64(1))).expect("1 admitted");
        assert_ne!(fr_to_bytes32_be(&one), [0u8; 32]);
    }

    #[test]
    fn negative_probe_is_non_canonical_never_wrapped() {
        let minus_one = RawInt::from_parts(true, Nat::from_u64(1));
        assert_eq!(fr_from_raw_int(&minus_one), Err(FrError::NonCanonical));
        assert_eq!(fr_from_raw_u64(&minus_one), Err(FrError::OutsideU64));
        assert_eq!(fr_from_raw_u128(&minus_one), Err(FrError::OutsideU128));
    }

    #[test]
    fn be32_literal_encodings() {
        assert_eq!(fr_to_bytes32_be(&fr_from_u64(0)), [0u8; 32]);
        let one = fr_to_bytes32_be(&fr_from_u64(1));
        let mut want_one = [0u8; 32];
        want_one[31] = 1;
        assert_eq!(one, want_one);
        // 256 = 0x0100 — big-endian places the high byte at index 30.
        let n256 = fr_to_bytes32_be(&fr_from_u64(256));
        let mut want_256 = [0u8; 32];
        want_256[30] = 1;
        assert_eq!(n256, want_256);
    }

    #[test]
    fn byte_length_refusals_are_not_repaired() {
        assert_eq!(
            fr_from_bytes32_be(&[]),
            Err(FrError::BadByteLength { len: 0 })
        );
        assert_eq!(
            fr_from_bytes32_be(&[0u8; 31]),
            Err(FrError::BadByteLength { len: 31 })
        );
        assert_eq!(
            fr_from_bytes32_be(&[0u8; 33]),
            Err(FrError::BadByteLength { len: 33 })
        );
        assert!(fr_from_bytes32_be(&[0u8; 32]).is_ok());
    }

    #[test]
    fn u64_and_u128_range_adapters() {
        assert!(fr_from_raw_u64(&RawInt::non_negative(Nat::from_u64(u64::MAX))).is_ok());
        // 2^64 is the first value outside u64.
        assert_eq!(
            fr_from_raw_u64(&RawInt::non_negative(Nat::pow2(64))),
            Err(FrError::OutsideU64)
        );
        assert!(fr_from_raw_u128(&RawInt::non_negative(Nat::pow2(64))).is_ok());
        assert!(fr_from_raw_u128(&RawInt::non_negative(Nat::from_u128(u128::MAX))).is_ok());
        assert_eq!(
            fr_from_raw_u128(&RawInt::non_negative(Nat::pow2(128))),
            Err(FrError::OutsideU128)
        );
    }

    #[test]
    fn u64_and_u128_embeddings_are_by_value_and_distinct() {
        // 2^64 embedded as u128 occupies the 16-byte window at out[16..32], so
        // its single set byte lands at index 23 — outside the u64 window.
        let big = fr_to_bytes32_be(&fr_from_u128(1u128 << 64));
        assert_eq!(big[15], 0);
        assert_eq!(big[23], 1);
        assert!(big[24..32].iter().all(|b| *b == 0));
        // A u64 value embeds identically under both constructors.
        assert_eq!(
            fr_to_bytes32_be(&fr_from_u64(7)),
            fr_to_bytes32_be(&fr_from_u128(7))
        );
    }

    #[test]
    fn wide_values_are_representable_and_exact() {
        // > 2^64, > 2^128 and > p all round-trip through the decimal form.
        for bits in [64usize, 65, 128, 129, 200, 201, 300, 301] {
            let v = Nat::pow2(bits);
            let s = v.to_dec_string();
            assert_eq!(dec(&s), v, "2^{} round trip", bits);
        }
        // The coalescing cases the schedule needs, both EXACT.
        assert_eq!(Nat::pow2(200).add(&Nat::pow2(200)), Nat::pow2(201));
        assert_eq!(Nat::pow2(300).add(&Nat::pow2(300)), Nat::pow2(301));
        // 2^201 already exceeds u64 and u128, so it cannot be carried by either
        // narrow embedding. It is still below p.
        assert_eq!(Nat::pow2(201).to_u64(), None);
        assert_eq!(Nat::pow2(201).to_u128(), None);
        assert!(Nat::pow2(201) < fr_modulus_nat());
        // 2^301 additionally exceeds p and does not even fit 32 bytes, so it
        // could not be forced through Fr under any encoding.
        assert!(Nat::pow2(301) > fr_modulus_nat());
        assert!(Nat::pow2(301).to_be_bytes_32().is_none());
    }

    #[test]
    fn nat_ordering_and_addition() {
        assert!(Nat::from_u64(0) < Nat::from_u64(1));
        assert!(Nat::pow2(64) > Nat::from_u64(u64::MAX));
        assert_eq!(
            Nat::from_u64(u64::MAX).add(&Nat::from_u64(1)),
            Nat::pow2(64)
        );
        assert_eq!(Nat::zero().add(&Nat::zero()), Nat::zero());
        assert!(Nat::zero().is_zero());
        assert_eq!(Nat::zero().to_dec_string(), "0");
    }

    #[test]
    fn v_max_and_t_sched_max_are_equal_numerals_with_distinct_roles() {
        assert_eq!(PSR1_V1_V_MAX, 18446744073709551615);
        assert_eq!(PSR1_V1_T_SCHED_MAX, 18446744073709551615);
        assert_eq!(v_max_nat(), t_sched_max_nat());
        assert_eq!(v_max_nat(), Nat::from_u64(u64::MAX));
    }

    #[test]
    fn decimal_grammar_helper_rejects_non_digits() {
        assert!(Nat::from_dec_digits("").is_none());
        assert!(Nat::from_dec_digits("1a").is_none());
        assert!(Nat::from_dec_digits("-1").is_none());
        assert_eq!(Nat::from_dec_digits("0").unwrap(), Nat::zero());
    }

    #[test]
    fn negative_zero_is_not_representable() {
        let z = RawInt::from_parts(true, Nat::zero());
        assert!(!z.is_negative());
    }
}
