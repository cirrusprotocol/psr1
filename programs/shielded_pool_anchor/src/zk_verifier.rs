use anchor_lang::prelude::*;
use groth16_solana::decompression::{decompress_g1, decompress_g2};
use groth16_solana::groth16::Groth16Verifier;

// Re-export so the verifying key type is accessible from the program crate
// without a direct dependency on groth16-solana at the call sites.
pub use groth16_solana::groth16::Groth16Verifyingkey;

use crate::zk_vk_deposit_note_bind_v1::DEPOSIT_NOTE_BIND_V1_VK;
use crate::zk_vk_private_claim_v1::PRIVATE_CLAIM_V1_VK;
use crate::zk_vk_psr1_lite_v1::PSR1_LITE_V1_VK as PSR1_FIXED_VK;
use crate::zk_vk_withdraw_sol_v1::WITHDRAW_SOL_V1_VK;

pub const WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT: usize = 3;

pub const PRIVATE_CLAIM_V1_PUBLIC_INPUT_COUNT: usize = 3;

// DEPOSIT_NOTE_BIND_V1 public inputs are exactly [commitment, denomination] in
// that locked order. Arity 2 — one fewer than both existing relations.
pub const DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT: usize = 2;

pub fn verify_withdraw_sol_v1_proof(
    proof_a: &[u8; 64],
    proof_b: &[u8; 128],
    proof_c: &[u8; 64],
    public_inputs: &[[u8; 32]; WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT],
) -> Result<()> {
    let mut verifier = Groth16Verifier::new(
        proof_a,
        proof_b,
        proof_c,
        public_inputs,
        &WITHDRAW_SOL_V1_VK,
    )
    .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    verifier
        .verify()
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    Ok(())
}

// PRIVATE_CLAIM_V1 verifier path (Stage 5B). Own VK, own function — nothing is
// shared with or reused from WITHDRAW_SOL_V1. Public inputs are exactly
// [claim_root, claim_nullifier, claim_intent_hash] in that locked order;
// claim_context_commitment is never a public input (it is folded into
// claim_intent_hash by the on-chain recomputation in private_claim).
pub fn verify_private_claim_v1_proof(
    proof_a: &[u8; 64],
    proof_b: &[u8; 128],
    proof_c: &[u8; 64],
    public_inputs: &[[u8; 32]; PRIVATE_CLAIM_V1_PUBLIC_INPUT_COUNT],
) -> Result<()> {
    let mut verifier = Groth16Verifier::new(
        proof_a,
        proof_b,
        proof_c,
        public_inputs,
        &PRIVATE_CLAIM_V1_VK,
    )
    .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    verifier
        .verify()
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    Ok(())
}

// DEPOSIT_NOTE_BIND_V1 verifier path (S12, finding A1-R1). MANDATORY: every
// successful `deposit_note` passes through here.
//
// Own VK, own function, own arity — nothing is shared with or reused from
// WITHDRAW_SOL_V1 or PRIVATE_CLAIM_V1. Public inputs are exactly
// [commitment, denomination] in that locked order, where `denomination` is the
// u64 argument encoded as 32-byte big-endian (24 zero bytes ‖ 8 BE bytes).
//
// The signature takes NO verifying-key argument, deliberately. A generic
// `verify(vk, inputs)` is forbidden by the contract (§2.8.6): it would put a VK
// parameter at a solvency-critical call site, and an operator able to install a
// key for a trivial relation could admit every subsequent deposit with a
// meaningless proof — reproducing A1's shape one layer down. The key is a
// compile-time static; rotation requires a program upgrade.
pub fn verify_deposit_note_bind_v1_proof(
    proof_a: &[u8; 64],
    proof_b: &[u8; 128],
    proof_c: &[u8; 64],
    public_inputs: &[[u8; 32]; DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT],
) -> Result<()> {
    let mut verifier = Groth16Verifier::new(
        proof_a,
        proof_b,
        proof_c,
        public_inputs,
        &DEPOSIT_NOTE_BIND_V1_VK,
    )
    .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    verifier
        .verify()
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    Ok(())
}

// ── PSR-1 Lite V1 (B12): fixed verifier and compressed transport ─────────────
//
// The proof travels COMPRESSED (32 + 64 + 32 bytes) and is admitted ONCE, at the
// writer's first action (phase PT), by the canonical round trip
//
//     K(D(w)) == w, byte for byte, for each of A (G1), B (G2), C (G1)
//
// where D is the pinned groth16-solana 0.2.0 decompressor and K the canonical
// recompressor below. One accepted compressed string exists per decoded point, so
// the 0x40-flagged infinity aliases the decoder tolerates are refused here, before
// any check, CPI, lamport move or persistent write. Only the admitted, already
// decoded triple ever reaches Groth16: `Psr1LiteV1AdmittedProof` has private fields
// and exactly one constructor, the admission function, so no second decode path
// and no verification of a non-admitted proof can exist.
//
// The verifier takes NO verifying-key argument: the PSR VK is the compile-time
// F-07 static, wired here and nowhere else. Public input is exactly [BIND].

/// Public inputs of PSR1_RELATION_V1: exactly `[BIND]`.
pub(crate) const PSR1_LITE_V1_PUBLIC_INPUT_COUNT: usize = 1;

/// The BN254 base-field modulus q, big-endian. A public curve constant; the only
/// numeral the canonicality amendment adds.
const PSR1_BN254_FQ_MODULUS_BE: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x97, 0x81, 0x6a, 0x91, 0x68, 0x71, 0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47,
];

/// `int(v) < q` on 32-byte big-endian strings.
fn psr1_fq_canonical(v: &[u8; 32]) -> bool {
    v < &PSR1_BN254_FQ_MODULUS_BE
}

/// `neg(v)`: `0` for `v = 0`, else `q - v`. Defined for canonical `v` only.
fn psr1_fq_neg(v: &[u8; 32]) -> [u8; 32] {
    if *v == [0u8; 32] {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let minuend = PSR1_BN254_FQ_MODULUS_BE[i] as u16;
        let subtrahend = v[i] as u16 + borrow;
        if minuend >= subtrahend {
            out[i] = (minuend - subtrahend) as u8;
            borrow = 0;
        } else {
            out[i] = (minuend + 256 - subtrahend) as u8;
            borrow = 1;
        }
    }
    out
}

/// arkworks `YIsNegative`: NOT (y <= -y) under the integer order of canonical values,
/// which is the lexicographic order of the 32-byte big-endian strings.
fn psr1_fq_sign_is_negative(v: &[u8; 32]) -> bool {
    *v > psr1_fq_neg(v)
}

/// K_G1: the pinned solana-bn254 G1 compressor, restated on the decoder's image.
/// `x_BE ‖ y_BE` → `x_BE` with bit 7 of byte 0 set iff `y > q - y`; the all-zero
/// identity → `0^32`. Never writes the infinity flag, never reduces; a coordinate at
/// or above q (unreachable from the decoder) is refused.
fn psr1_bn254_canonical_compress_g1(point: &[u8; 64]) -> Option<[u8; 32]> {
    if *point == [0u8; 64] {
        return Some([0u8; 32]);
    }
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&point[0..32]);
    y.copy_from_slice(&point[32..64]);
    if !psr1_fq_canonical(&x) || !psr1_fq_canonical(&y) {
        return None;
    }
    let mut out = x;
    if psr1_fq_sign_is_negative(&y) {
        out[0] |= 0x80;
    }
    Some(out)
}

/// K_G2: the pinned solana-bn254 G2 compressor on the decoder's image. Layout
/// `x.c1 ‖ x.c0 ‖ y.c1 ‖ y.c0` (32-byte BE each) → `x.c1 ‖ x.c0` with bit 7 of byte 0
/// set iff y is negative under the Fq2 order (c1 decides unless it is zero, then c0);
/// the all-zero identity → `0^64`.
fn psr1_bn254_canonical_compress_g2(point: &[u8; 128]) -> Option<[u8; 64]> {
    if *point == [0u8; 128] {
        return Some([0u8; 64]);
    }
    let mut x1 = [0u8; 32];
    let mut x0 = [0u8; 32];
    let mut y1 = [0u8; 32];
    let mut y0 = [0u8; 32];
    x1.copy_from_slice(&point[0..32]);
    x0.copy_from_slice(&point[32..64]);
    y1.copy_from_slice(&point[64..96]);
    y0.copy_from_slice(&point[96..128]);
    if !psr1_fq_canonical(&x1)
        || !psr1_fq_canonical(&x0)
        || !psr1_fq_canonical(&y1)
        || !psr1_fq_canonical(&y0)
    {
        return None;
    }
    let negative = if y1 != [0u8; 32] {
        psr1_fq_sign_is_negative(&y1)
    } else {
        psr1_fq_sign_is_negative(&y0)
    };
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&x1);
    out[32..64].copy_from_slice(&x0);
    if negative {
        out[0] |= 0x80;
    }
    Some(out)
}

/// A PSR proof that passed transport admission: the decoded B10 encoded triple
/// (A negated, Fq2 imaginary-first, 32-byte BE). Constructed ONLY by
/// `admit_psr1_lite_v1_compressed_proof`.
pub(crate) struct Psr1LiteV1AdmittedProof {
    a: [u8; 64],
    b: [u8; 128],
    c: [u8; 64],
}

impl Psr1LiteV1AdmittedProof {
    /// Read-only view of the decoded triple (used by tests; production verifies the
    /// admitted object directly).
    #[allow(dead_code)]
    pub(crate) fn decoded(&self) -> (&[u8; 64], &[u8; 128], &[u8; 64]) {
        (&self.a, &self.b, &self.c)
    }
}

/// Phase PT. For A, then B, then C: decode once with the pinned decompressor,
/// recompress with K, and require byte equality with the ORIGINAL transported bytes.
/// The first failure wins; every failure is `InvalidProof`.
pub(crate) fn admit_psr1_lite_v1_compressed_proof(
    proof_a: &[u8; 32],
    proof_b: &[u8; 64],
    proof_c: &[u8; 32],
) -> Result<Psr1LiteV1AdmittedProof> {
    let a = decompress_g1(proof_a)
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;
    require!(
        psr1_bn254_canonical_compress_g1(&a) == Some(*proof_a),
        crate::errors::ShieldedPoolError::InvalidProof
    );
    let b = decompress_g2(proof_b)
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;
    require!(
        psr1_bn254_canonical_compress_g2(&b) == Some(*proof_b),
        crate::errors::ShieldedPoolError::InvalidProof
    );
    let c = decompress_g1(proof_c)
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;
    require!(
        psr1_bn254_canonical_compress_g1(&c) == Some(*proof_c),
        crate::errors::ShieldedPoolError::InvalidProof
    );
    Ok(Psr1LiteV1AdmittedProof { a, b, c })
}

/// Phase P6.4. Groth16 over exactly `[BIND]` with the fixed F-07 key, on the
/// PT-admitted triple. Every verifier error is `InvalidProof`.
pub(crate) fn verify_psr1_lite_v1_admitted_proof(
    proof: &Psr1LiteV1AdmittedProof,
    public_inputs: &[[u8; 32]; PSR1_LITE_V1_PUBLIC_INPUT_COUNT],
) -> Result<()> {
    let mut verifier = Groth16Verifier::new(
        &proof.a,
        &proof.b,
        &proof.c,
        public_inputs,
        &PSR1_FIXED_VK,
    )
    .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    verifier
        .verify()
        .map_err(|_| error!(crate::errors::ShieldedPoolError::InvalidProof))?;

    Ok(())
}

/// TEST-ONLY support for the writer's embedded-fixture tests (CT-12 c): Groth16 with
/// the fixed key over an UNCOMPRESSED triple, so the outcome over the admitted triple
/// can be compared with the outcome over the embedded B10 triple. Not compiled into
/// the program.
#[cfg(test)]
pub(crate) mod psr1_test_support {
    use super::*;

    pub(crate) fn verify_uncompressed_triple(
        a: &[u8; 64],
        b: &[u8; 128],
        c: &[u8; 64],
        public_inputs: &[[u8; 32]; PSR1_LITE_V1_PUBLIC_INPUT_COUNT],
    ) -> bool {
        match Groth16Verifier::new(a, b, c, public_inputs, &PSR1_FIXED_VK) {
            Ok(mut v) => v.verify().is_ok(),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_boundary_uses_three_public_inputs() {
        assert_eq!(WITHDRAW_SOL_V1_PUBLIC_INPUT_COUNT, 3);
    }

    #[test]
    fn groth16_solana_bn254_field_check_accessible() {
        // Zero is always strictly less than the BN254 field modulus.
        assert!(groth16_solana::groth16::is_less_than_bn254_field_size_be(
            &[0u8; 32]
        ));
    }

    #[test]
    fn vk_nr_pubinputs_is_four() {
        assert_eq!(WITHDRAW_SOL_V1_VK.nr_pubinputs, 4);
    }

    #[test]
    fn vk_ic_length_is_four() {
        assert_eq!(WITHDRAW_SOL_V1_VK.vk_ic.len(), 4);
    }

    #[test]
    fn claim_verifier_boundary_uses_three_public_inputs() {
        assert_eq!(PRIVATE_CLAIM_V1_PUBLIC_INPUT_COUNT, 3);
    }

    #[test]
    fn claim_vk_shape_is_three_public_inputs_plus_constant_term() {
        assert_eq!(PRIVATE_CLAIM_V1_VK.nr_pubinputs, 4);
        assert_eq!(PRIVATE_CLAIM_V1_VK.vk_ic.len(), 4);
        assert_eq!(
            PRIVATE_CLAIM_V1_VK.vk_ic.len(),
            PRIVATE_CLAIM_V1_PUBLIC_INPUT_COUNT + 1
        );
    }

    // The claim adapter must never share or reuse the withdraw verifying key:
    // every point of the two VKs comes from a distinct circuit and setup.
    #[test]
    fn claim_vk_is_distinct_from_withdraw_vk() {
        assert_ne!(PRIVATE_CLAIM_V1_VK.vk_alpha_g1, WITHDRAW_SOL_V1_VK.vk_alpha_g1);
        assert_ne!(PRIVATE_CLAIM_V1_VK.vk_delta_g2, WITHDRAW_SOL_V1_VK.vk_delta_g2);
        for (claim_ic, withdraw_ic) in PRIVATE_CLAIM_V1_VK
            .vk_ic
            .iter()
            .zip(WITHDRAW_SOL_V1_VK.vk_ic.iter())
        {
            assert_ne!(claim_ic, withdraw_ic);
        }
    }

    // ── DEPOSIT_NOTE_BIND_V1 (S12) ───────────────────────────────────────────

    #[test]
    fn deposit_bind_verifier_boundary_uses_two_public_inputs() {
        assert_eq!(DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT, 2);
    }

    // Shape gate: the deposit VK is arity 2, one fewer than both pre-existing
    // relations. Groth16Verifier::new enforces vk_ic.len() == inputs.len() + 1,
    // so a VK of the wrong arity cannot be silently used at this call site.
    #[test]
    fn deposit_bind_vk_shape_is_two_public_inputs_plus_constant_term() {
        assert_eq!(DEPOSIT_NOTE_BIND_V1_VK.nr_pubinputs, 3);
        assert_eq!(DEPOSIT_NOTE_BIND_V1_VK.vk_ic.len(), 3);
        assert_eq!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_ic.len(),
            DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT + 1
        );
    }

    // The deposit VK arity differs from both existing relations, so a
    // WITHDRAW_SOL_V1 or PRIVATE_CLAIM_V1 key could not even be substituted
    // without changing the public-input count at the call site.
    #[test]
    fn deposit_bind_vk_arity_differs_from_both_existing_relations() {
        assert_ne!(
            DEPOSIT_NOTE_BIND_V1_VK.nr_pubinputs,
            WITHDRAW_SOL_V1_VK.nr_pubinputs
        );
        assert_ne!(
            DEPOSIT_NOTE_BIND_V1_VK.nr_pubinputs,
            PRIVATE_CLAIM_V1_VK.nr_pubinputs
        );
    }

    // Three-way pairwise distinctness, asserted on the components that are
    // actually relation-specific.
    //
    // WHY NOT vk_alpha_g1 / vk_beta_g2 / vk_gamme_g2: those three are PHASE 1
    // quantities. Contract §2.7 requires DEPOSIT_NOTE_BIND_V1 to REUSE the
    // published, Blake2b-verified `powersOfTau28_hez_final_13.ptau` that
    // WITHDRAW_SOL_V1 already uses, because reusing a multi-party Phase 1 is
    // strictly better than a locally generated one for a solvency-gating
    // relation. Sharing Phase 1 makes alpha, beta and gamma identical BY
    // CONSTRUCTION between those two relations. Asserting they differ would
    // assert against the contract's own mandate.
    //
    // PRIVATE_CLAIM_V1's alpha does differ, but only because its manifest
    // records a locally generated ptau — exactly the pattern §2.7 says must not
    // be repeated here. That difference is an artifact of a weaker setup, not a
    // security property, so it is not what this gate rests on.
    //
    // What must differ is the Phase 2 and circuit-specific material: `delta_g2`
    // is fixed by each relation's own Phase 2 contribution, and `vk_ic` encodes
    // the circuit's public-input structure. If either were shared, one key had
    // been reused across relations.
    #[test]
    fn all_three_vks_are_pairwise_distinct_in_phase2_and_circuit_material() {
        let deltas = [
            WITHDRAW_SOL_V1_VK.vk_delta_g2,
            PRIVATE_CLAIM_V1_VK.vk_delta_g2,
            DEPOSIT_NOTE_BIND_V1_VK.vk_delta_g2,
        ];
        for i in 0..3 {
            for j in (i + 1)..3 {
                assert_ne!(deltas[i], deltas[j], "vk_delta_g2 shared by {} and {}", i, j);
            }
        }

        // IC points are circuit-specific. Compare across the shortest common
        // prefix, since the deposit relation has one fewer public input.
        for k in 0..DEPOSIT_NOTE_BIND_V1_VK.vk_ic.len() {
            assert_ne!(
                DEPOSIT_NOTE_BIND_V1_VK.vk_ic[k], WITHDRAW_SOL_V1_VK.vk_ic[k],
                "vk_ic[{}] shared with WITHDRAW_SOL_V1",
                k
            );
            assert_ne!(
                DEPOSIT_NOTE_BIND_V1_VK.vk_ic[k], PRIVATE_CLAIM_V1_VK.vk_ic[k],
                "vk_ic[{}] shared with PRIVATE_CLAIM_V1",
                k
            );
        }
        for k in 0..WITHDRAW_SOL_V1_VK.vk_ic.len() {
            assert_ne!(
                WITHDRAW_SOL_V1_VK.vk_ic[k], PRIVATE_CLAIM_V1_VK.vk_ic[k],
                "vk_ic[{}] shared between WITHDRAW_SOL_V1 and PRIVATE_CLAIM_V1",
                k
            );
        }
    }

    // Pin the Phase 1 reuse itself, so it reads as a deliberate property rather
    // than an accident, and so a future regeneration of DEPOSIT_NOTE_BIND_V1
    // against some OTHER ptau fails loudly here and gets re-adjudicated against
    // contract §2.7 instead of silently weakening the setup.
    #[test]
    fn deposit_bind_shares_withdraw_phase1_by_contract_mandate() {
        assert_eq!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_alpha_g1, WITHDRAW_SOL_V1_VK.vk_alpha_g1,
            "DEPOSIT_NOTE_BIND_V1 must reuse the published Phase 1 that \
             WITHDRAW_SOL_V1 uses (contract §2.7)"
        );
        assert_eq!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_beta_g2, WITHDRAW_SOL_V1_VK.vk_beta_g2,
            "shared Phase 1 implies a shared beta"
        );
        assert_eq!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_gamme_g2, WITHDRAW_SOL_V1_VK.vk_gamme_g2,
            "shared Phase 1 implies a shared gamma"
        );
    }

    // The two VKs are nonetheless DIFFERENT KEYS: a shared Phase 1 does not make
    // them interchangeable, because the Phase 2 delta and the circuit IC differ.
    #[test]
    fn shared_phase1_does_not_make_the_keys_interchangeable() {
        assert_ne!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_delta_g2,
            WITHDRAW_SOL_V1_VK.vk_delta_g2
        );
        assert_ne!(
            DEPOSIT_NOTE_BIND_V1_VK.vk_ic[0],
            WITHDRAW_SOL_V1_VK.vk_ic[0]
        );
        assert_ne!(
            DEPOSIT_NOTE_BIND_V1_VK.nr_pubinputs,
            WITHDRAW_SOL_V1_VK.nr_pubinputs
        );
    }

    // ── PSR1_LITE_V1 (B12): fixed verifier and canonical compressed transport ──
    //
    // Ids follow the repaired B12 contract §25 and the canonicality amendment §11.

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    fn hex64(s: &str) -> [u8; 64] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    const Q: [u8; 32] = PSR1_BN254_FQ_MODULUS_BE;

    fn add_small(a: &[u8; 32], k: u8) -> [u8; 32] {
        let mut out = *a;
        let mut carry = k as u16;
        for byte in out.iter_mut().rev() {
            let s = *byte as u16 + carry;
            *byte = (s & 0xff) as u8;
            carry = s >> 8;
        }
        out
    }

    fn sub_one(a: &[u8; 32]) -> [u8; 32] {
        let mut out = *a;
        for byte in out.iter_mut().rev() {
            if *byte == 0 {
                *byte = 0xff;
            } else {
                *byte -= 1;
                break;
            }
        }
        out
    }

    fn shr1(a: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u8;
        for i in 0..32 {
            out[i] = (a[i] >> 1) | (carry << 7);
            carry = a[i] & 1;
        }
        out
    }

    /// Negate a G1 point (x, q - y); the identity stays the identity.
    fn neg_g1(p: &[u8; 64]) -> [u8; 64] {
        let mut out = *p;
        let y: [u8; 32] = p[32..64].try_into().unwrap();
        out[32..64].copy_from_slice(&psr1_fq_neg(&y));
        out
    }

    /// Negate a G2 point componentwise in y.
    fn neg_g2(p: &[u8; 128]) -> [u8; 128] {
        let mut out = *p;
        let y1: [u8; 32] = p[64..96].try_into().unwrap();
        let y0: [u8; 32] = p[96..128].try_into().unwrap();
        out[64..96].copy_from_slice(&psr1_fq_neg(&y1));
        out[96..128].copy_from_slice(&psr1_fq_neg(&y0));
        out
    }

    fn code(r: &Result<Psr1LiteV1AdmittedProof>) -> Option<u32> {
        match r {
            Ok(_) => None,
            Err(anchor_lang::error::Error::AnchorError(ae)) => Some(ae.error_code_number),
            Err(other) => panic!("unexpected error kind: {other}"),
        }
    }

    const INVALID_PROOF: u32 = crate::errors::ShieldedPoolError::InvalidProof as u32 + 6000;

    // Table R (canonicality amendment §11.2): pinned-compressor outputs for the public
    // F-07 VK points and their negations.
    const R_ALPHA: &str = "0538bd5f8e13e85624e9730e6d98694d3c9acc3cccb30c0ead6493211fefeaaf";
    const R_NEG_ALPHA: &str = "8538bd5f8e13e85624e9730e6d98694d3c9acc3cccb30c0ead6493211fefeaaf";
    const R_IC0: &str = "807933058b153724c6da1b1b9c3b802b69a911a49ff8e8959667a79b8be69abf";
    const R_NEG_IC0: &str = "007933058b153724c6da1b1b9c3b802b69a911a49ff8e8959667a79b8be69abf";
    const R_IC1: &str = "3039dd4096ebe8536de9587d53d897e2868b2f72e878dd9a2f7b26d8a9711b9c";
    const R_NEG_IC1: &str = "b039dd4096ebe8536de9587d53d897e2868b2f72e878dd9a2f7b26d8a9711b9c";
    const R_BETA: &str = "20c7a50f7d982a5746d84094e3245c3a6255a712dc4dcde77dd1c1fc2401556c27d2ae1cbc087a5b67ef61d37607b3433d504840732ab0487a970740b8e11e3d";
    const R_NEG_BETA: &str = "a0c7a50f7d982a5746d84094e3245c3a6255a712dc4dcde77dd1c1fc2401556c27d2ae1cbc087a5b67ef61d37607b3433d504840732ab0487a970740b8e11e3d";
    const R_GAMMA: &str = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed";
    const R_NEG_GAMMA: &str = "998e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c21800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed";
    const R_DELTA: &str = "10d0fa54a8715d8b71e33686d070b451f77e224c22a0a4b514bf59054228c20c21542011fde70afc096c10a3365cb08431928075e3e7d37ebd681a70d83b59c1";
    const R_NEG_DELTA: &str = "90d0fa54a8715d8b71e33686d070b451f77e224c22a0a4b514bf59054228c20c21542011fde70afc096c10a3365cb08431928075e3e7d37ebd681a70d83b59c1";

    /// Canonical, finite companions for one-element admission tests: A = K(alpha),
    /// B = K(beta), C = K(ic1).
    fn companions() -> ([u8; 32], [u8; 64], [u8; 32]) {
        (hex32(R_ALPHA), hex64(R_BETA), hex32(R_IC1))
    }

    // Table V (canonicality amendment §11.2).
    fn v_a1() -> [u8; 32] {
        let mut w = [0u8; 32];
        w[0] = 0x40;
        w
    }
    fn v_a2() -> [u8; 32] {
        let mut w = v_a1();
        w[31] = 0x01;
        w
    }
    fn v_a3() -> [u8; 32] {
        let mut w = sub_one(&Q);
        w[0] |= 0x40;
        w
    }
    fn v_b1() -> [u8; 64] {
        let mut w = [0u8; 64];
        w[0] = 0x40;
        w
    }
    fn v_b2() -> [u8; 64] {
        let mut w = v_b1();
        w[63] = 0x01;
        w
    }
    fn v_b3() -> [u8; 64] {
        let mut w = v_b1();
        w[31] = 0x01;
        w
    }
    fn v_b4() -> [u8; 64] {
        let qm1 = sub_one(&Q);
        let mut w = [0u8; 64];
        w[0..32].copy_from_slice(&qm1);
        w[0] |= 0x40;
        w[32..64].copy_from_slice(&qm1);
        w
    }
    fn g1_decode_refusals() -> Vec<[u8; 32]> {
        let mut n3 = [0xffu8; 32];
        n3[0] = 0x3f;
        let mut n4 = Q;
        n4[0] |= 0x40;
        let mut n5 = [0u8; 32];
        n5[0] = 0xc0;
        vec![Q, add_small(&Q, 1), n3, n4, n5]
    }
    fn g2_decode_refusals() -> Vec<[u8; 64]> {
        let mut n6 = [0u8; 64];
        n6[0..32].copy_from_slice(&Q);
        let mut n7 = [0u8; 64];
        n7[32..64].copy_from_slice(&Q);
        let mut n8 = [0u8; 64];
        n8[0] = 0xc0;
        vec![n6, n7, n8]
    }

    #[test]
    fn vf_01_psr_entry_shape_and_fixed_vk() {
        assert_eq!(PSR1_LITE_V1_PUBLIC_INPUT_COUNT, 1);
        assert_eq!(PSR1_FIXED_VK.nr_pubinputs, 2);
        assert_eq!(PSR1_FIXED_VK.vk_ic.len(), 2);
        assert_eq!(PSR1_FIXED_VK.vk_ic.len(), PSR1_LITE_V1_PUBLIC_INPUT_COUNT + 1);
        for other in [&WITHDRAW_SOL_V1_VK, &PRIVATE_CLAIM_V1_VK, &DEPOSIT_NOTE_BIND_V1_VK] {
            assert_ne!(PSR1_FIXED_VK.vk_delta_g2, other.vk_delta_g2);
            assert_ne!(PSR1_FIXED_VK.vk_alpha_g1, other.vk_alpha_g1);
            assert_ne!(PSR1_FIXED_VK.vk_ic[0], other.vk_ic[0]);
            assert_ne!(PSR1_FIXED_VK.nr_pubinputs, other.nr_pubinputs);
        }
        // The two PSR entries take only the three compressed arrays, resp. the admitted
        // proof and one public input; neither takes a key.
        let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/zk_verifier.rs")).unwrap();
        let production = &src[..src.find("#[cfg(test)]").unwrap()];
        let admit_sig = &production[production.find("pub(crate) fn admit_psr1_lite_v1_compressed_proof(").unwrap()..];
        let admit_sig = &admit_sig[..admit_sig.find('{').unwrap()];
        assert!(admit_sig.contains("proof_a: &[u8; 32]") && admit_sig.contains("proof_b: &[u8; 64]") && admit_sig.contains("proof_c: &[u8; 32]"));
        let verify_sig = &production[production.find("pub(crate) fn verify_psr1_lite_v1_admitted_proof(").unwrap()..];
        let verify_sig = &verify_sig[..verify_sig.find('{').unwrap()];
        assert!(verify_sig.contains("proof: &Psr1LiteV1AdmittedProof"));
        assert!(verify_sig.contains("public_inputs: &[[u8; 32]; PSR1_LITE_V1_PUBLIC_INPUT_COUNT]"));
        for sig in [admit_sig, verify_sig] {
            assert!(!sig.contains("Groth16Verifyingkey") && !sig.contains("vk"), "{sig}");
            assert!(!sig.contains("[u8; 128]"), "no PSR entry accepts uncompressed proof bytes");
        }
    }

    #[test]
    fn ct_k1_q_is_pinned_against_the_pinned_decoder() {
        assert_eq!(
            PSR1_BN254_FQ_MODULUS_BE,
            hex32("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47")
        );
        let mut n3 = [0xffu8; 32];
        n3[0] = 0x3f;
        for refused in [Q, add_small(&Q, 1), n3] {
            assert!(decompress_g1(&refused).is_err());
        }
        // x = q - 1 lies on G1 under both signs.
        let f1 = sub_one(&Q);
        let mut f2 = f1;
        f2[0] |= 0x80;
        let p1 = decompress_g1(&f1).expect("F1 decodes");
        let p2 = decompress_g1(&f2).expect("F2 decodes");
        assert_ne!(p1, [0u8; 64]);
        assert_eq!(&p1[0..32], &f1);
        assert_eq!(p2, neg_g1(&p1));
        for refused in g2_decode_refusals().into_iter().take(2) {
            assert!(decompress_g2(&refused).is_err());
        }
    }

    #[test]
    fn ct_k2_identity_maps_to_all_zero() {
        assert_eq!(psr1_bn254_canonical_compress_g1(&[0u8; 64]), Some([0u8; 32]));
        assert_eq!(psr1_bn254_canonical_compress_g2(&[0u8; 128]), Some([0u8; 64]));
    }

    #[test]
    fn ct_k3_k_equals_the_pinned_compressor_on_table_r() {
        let g1_rows: [(&[u8; 64], &str, &str); 3] = [
            (&PSR1_FIXED_VK.vk_alpha_g1, R_ALPHA, R_NEG_ALPHA),
            (&PSR1_FIXED_VK.vk_ic[0], R_IC0, R_NEG_IC0),
            (&PSR1_FIXED_VK.vk_ic[1], R_IC1, R_NEG_IC1),
        ];
        for (p, pos, neg) in g1_rows {
            let k = psr1_bn254_canonical_compress_g1(p).unwrap();
            assert_eq!(k, hex32(pos));
            assert_eq!(decompress_g1(&k).unwrap(), *p);
            let kn = psr1_bn254_canonical_compress_g1(&neg_g1(p)).unwrap();
            assert_eq!(kn, hex32(neg));
            let mut toggled = k;
            toggled[0] ^= 0x80;
            assert_eq!(kn, toggled);
            assert_eq!(decompress_g1(&kn).unwrap(), neg_g1(p));
        }
        let g2_rows: [(&[u8; 128], &str, &str); 3] = [
            (&PSR1_FIXED_VK.vk_beta_g2, R_BETA, R_NEG_BETA),
            (&PSR1_FIXED_VK.vk_gamme_g2, R_GAMMA, R_NEG_GAMMA),
            (&PSR1_FIXED_VK.vk_delta_g2, R_DELTA, R_NEG_DELTA),
        ];
        for (p, pos, neg) in g2_rows {
            let k = psr1_bn254_canonical_compress_g2(p).unwrap();
            assert_eq!(k, hex64(pos));
            assert_eq!(decompress_g2(&k).unwrap(), *p);
            let kn = psr1_bn254_canonical_compress_g2(&neg_g2(p)).unwrap();
            assert_eq!(kn, hex64(neg));
            let mut toggled = k;
            toggled[0] ^= 0x80;
            assert_eq!(kn, toggled);
            assert_eq!(decompress_g2(&kn).unwrap(), neg_g2(p));
        }
    }

    #[test]
    fn ct_k4_sign_truth_table_pins_the_order() {
        let qm1 = sub_one(&Q);
        let half_down = shr1(&qm1); // (q - 1) / 2
        let half_up = add_small(&half_down, 1); // (q + 1) / 2
        let one = add_small(&[0u8; 32], 1);
        let x = add_small(&[0u8; 32], 7);
        let g1_point = |y: &[u8; 32]| {
            let mut p = [0u8; 64];
            p[0..32].copy_from_slice(&x);
            p[32..64].copy_from_slice(y);
            p
        };
        for (y, negative) in [(one, false), (half_down, false), (half_up, true), (qm1, true)] {
            let k = psr1_bn254_canonical_compress_g1(&g1_point(&y)).unwrap();
            assert_eq!(k[0] & 0x80 != 0, negative);
            assert_eq!(k[0] & 0x40, 0, "K never writes the infinity flag");
        }
        let zero = [0u8; 32];
        let g2_point = |c1: &[u8; 32], c0: &[u8; 32]| {
            let mut p = [0u8; 128];
            p[0..32].copy_from_slice(&x);
            p[32..64].copy_from_slice(&x);
            p[64..96].copy_from_slice(c1);
            p[96..128].copy_from_slice(c0);
            p
        };
        for (c1, c0, negative) in [
            (zero, one, false),
            (zero, qm1, true),
            (one, qm1, false),
            (half_down, zero, false),
            (half_up, one, true),
            (qm1, one, true),
        ] {
            let k = psr1_bn254_canonical_compress_g2(&g2_point(&c1, &c0)).unwrap();
            assert_eq!(k[0] & 0x80 != 0, negative, "c1-then-c0 order");
        }
    }

    #[test]
    fn ct_k5_fail_closed_on_any_coordinate_at_or_above_q() {
        let mut p = [0u8; 64];
        p[0..32].copy_from_slice(&Q);
        assert_eq!(psr1_bn254_canonical_compress_g1(&p), None);
        let mut p = [0u8; 64];
        p[32..64].copy_from_slice(&Q);
        assert_eq!(psr1_bn254_canonical_compress_g1(&p), None);
        let p = [0xffu8; 64];
        assert_eq!(psr1_bn254_canonical_compress_g1(&p), None);
        for at in [0usize, 32, 64, 96] {
            let mut p = [0u8; 128];
            p[at..at + 32].copy_from_slice(&Q);
            assert_eq!(psr1_bn254_canonical_compress_g2(&p), None, "component at {at}");
        }
    }

    #[test]
    fn ct_01_03_canonical_finite_elements_are_admitted_and_decoded() {
        let (a, b, c) = companions();
        let admitted = admit_psr1_lite_v1_compressed_proof(&a, &b, &c).expect("canonical triple admitted");
        let (da, db, dc) = admitted.decoded();
        assert_eq!(*da, PSR1_FIXED_VK.vk_alpha_g1);
        assert_eq!(*db, PSR1_FIXED_VK.vk_beta_g2);
        assert_eq!(*dc, PSR1_FIXED_VK.vk_ic[1]);
        // the sign-flipped (negated) elements are canonical too
        let na = hex32(R_NEG_ALPHA);
        let nb = hex64(R_NEG_BETA);
        let nc = hex32(R_NEG_IC1);
        let admitted = admit_psr1_lite_v1_compressed_proof(&na, &nb, &nc).expect("negations admitted");
        assert_eq!(*admitted.decoded().0, neg_g1(&PSR1_FIXED_VK.vk_alpha_g1));
    }

    #[test]
    fn ct_04_g1_alternate_infinity_in_a_is_refused() {
        let (a, b, c) = companions();
        let mut genuine_flagged = a;
        assert_eq!(genuine_flagged[0] & 0xc0, 0, "companion A carries flag 00");
        genuine_flagged[0] |= 0x40;
        for w in [v_a1(), v_a2(), v_a3(), genuine_flagged] {
            assert_eq!(decompress_g1(&w).unwrap(), [0u8; 64], "non-vacuity: decoder accepts as identity");
            assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&w, &b, &c)), Some(INVALID_PROOF));
        }
    }

    #[test]
    fn ct_05_g2_alternate_infinity_in_b_is_refused() {
        let (a, b, c) = companions();
        let mut genuine_flagged = b;
        assert_eq!(genuine_flagged[0] & 0xc0, 0, "companion B carries flag 00");
        genuine_flagged[0] |= 0x40;
        for w in [v_b1(), v_b2(), v_b3(), v_b4(), genuine_flagged] {
            assert_eq!(decompress_g2(&w).unwrap(), [0u8; 128], "non-vacuity: decoder accepts as identity");
            assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&a, &w, &c)), Some(INVALID_PROOF));
        }
    }

    #[test]
    fn ct_06_g1_aliases_in_c_and_in_several_positions_are_refused() {
        let (a, b, c) = companions();
        let mut genuine_flagged = c;
        assert_eq!(genuine_flagged[0] & 0xc0, 0, "companion C carries flag 00");
        genuine_flagged[0] |= 0x40;
        for w in [v_a1(), v_a2(), v_a3(), genuine_flagged] {
            assert_eq!(decompress_g1(&w).unwrap(), [0u8; 64]);
            assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&a, &b, &w)), Some(INVALID_PROOF));
        }
        assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&v_a1(), &b, &v_a2())), Some(INVALID_PROOF));
        assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&v_a2(), &v_b2(), &v_a3())), Some(INVALID_PROOF));
    }

    #[test]
    fn ct_07_noncanonical_coordinates_and_invalid_flags_are_refused() {
        let (a, b, c) = companions();
        for w in g1_decode_refusals() {
            assert!(decompress_g1(&w).is_err(), "non-vacuity: decoder refuses");
            assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&w, &b, &c)), Some(INVALID_PROOF));
            assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&a, &b, &w)), Some(INVALID_PROOF));
        }
        for w in g2_decode_refusals() {
            assert!(decompress_g2(&w).is_err(), "non-vacuity: decoder refuses");
            assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&a, &w, &c)), Some(INVALID_PROOF));
        }
        // a flag-80 genuine element with the infinity bit set is both flags: decoder error
        let mut both = hex32(R_IC0);
        both[0] |= 0x40;
        assert!(decompress_g1(&both).is_err());
        assert_eq!(code(&admit_psr1_lite_v1_compressed_proof(&both, &b, &c)), Some(INVALID_PROOF));
    }

    #[test]
    fn ct_14_canonical_infinity_passes_transport_and_the_verifier_decides() {
        let (a, b, c) = companions();
        let (z1, z2) = ([0u8; 32], [0u8; 64]);
        let only_a = admit_psr1_lite_v1_compressed_proof(&z1, &b, &c).expect("Z1 in A admitted");
        assert_eq!(*only_a.decoded().0, [0u8; 64]);
        let only_b = admit_psr1_lite_v1_compressed_proof(&a, &z2, &c).expect("Z2 in B admitted");
        assert_eq!(*only_b.decoded().1, [0u8; 128]);
        let only_c = admit_psr1_lite_v1_compressed_proof(&a, &b, &z1).expect("Z1 in C admitted");
        assert_eq!(*only_c.decoded().2, [0u8; 64]);
        let all = admit_psr1_lite_v1_compressed_proof(&z1, &z2, &z1).expect("G_ADM admitted");
        let mut fr_one = [0u8; 32];
        fr_one[31] = 1;
        let verdict = verify_psr1_lite_v1_admitted_proof(&all, &[fr_one]);
        match verdict {
            Err(anchor_lang::error::Error::AnchorError(ae)) => assert_eq!(ae.error_code_number, INVALID_PROOF),
            other => panic!("the verifier must refuse the all-zero proof: {other:?}"),
        }
    }

    /// CT-16 (F07 half): every decompression lives inside the admission function, the
    /// admitted type is constructed only there, and K and q are private.
    #[test]
    fn ct_16_f07_admission_structure() {
        let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/zk_verifier.rs")).unwrap();
        let production: String = src[..src.find("#[cfg(test)]").unwrap()]
            .lines()
            .map(|l| match l.find("//") {
                Some(at) => &l[..at],
                None => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        let start = production.find("pub(crate) fn admit_psr1_lite_v1_compressed_proof(").unwrap();
        let end = production.find("pub(crate) fn verify_psr1_lite_v1_admitted_proof(").unwrap();
        assert!(start < end);
        let admission = &production[start..end];
        assert_eq!(production.matches("decompress_g1(").count(), 2);
        assert_eq!(production.matches("decompress_g2(").count(), 1);
        assert_eq!(admission.matches("decompress_g1(").count(), 2);
        assert_eq!(admission.matches("decompress_g2(").count(), 1);
        // the struct literal appears only inside the admission function
        let literal = "Psr1LiteV1AdmittedProof {";
        let constructions: Vec<usize> = production
            .match_indices(literal)
            .map(|(i, _)| i)
            .filter(|&i| {
                let before = &production[..i];
                !before.ends_with("struct ") && !before.ends_with("impl ")
            })
            .collect();
        assert_eq!(constructions.len(), 1);
        assert!(constructions[0] > start && constructions[0] < end);
        for forbidden in ["unsafe", "sol_alt_bn128", "solana_bn254", "ark_"] {
            assert!(!production.contains(forbidden), "{forbidden}");
        }
        for private in [
            "fn psr1_bn254_canonical_compress_g1",
            "fn psr1_bn254_canonical_compress_g2",
            "const PSR1_BN254_FQ_MODULUS_BE",
        ] {
            let at = production.find(private).unwrap();
            let line_start = production[..at].rfind('\n').map(|n| n + 1).unwrap_or(0);
            assert!(!production[line_start..at].contains("pub"), "{private} must not be pub");
        }
        // non-vacuity: the counters see a planted call
        assert_eq!("x decompress_g1(&a) decompress_g1(&b)".matches("decompress_g1(").count(), 2);
    }
}
