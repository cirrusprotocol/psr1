use anchor_lang::prelude::*;
use anchor_lang::system_program;

use crate::constants::{is_canonical_fr, ALLOWED_BUCKET_AMOUNTS};
use crate::errors::ShieldedPoolError;
use crate::note_tree;
use crate::state::{
    NoteDeposited, NoteTreeState, PoolState, VerifierConfig, NOTE_TREE_DEPTH,
    NOTE_TREE_ROOT_WINDOW,
};

#[derive(Accounts)]
pub struct DepositNote<'info> {
    #[account(mut)]
    pub depositor: Signer<'info>,

    #[account(
        mut,
        seeds = [b"pool_state"],
        bump = pool_state.bump,
    )]
    pub pool_state: Account<'info, PoolState>,

    #[account(seeds = [b"verifier_config"], bump = config.bump)]
    pub config: Account<'info, VerifierConfig>,

    #[account(
        mut,
        seeds = [b"note_tree"],
        bump = note_tree_state.bump,
        constraint = note_tree_state.tree_depth == NOTE_TREE_DEPTH
            @ ShieldedPoolError::InvalidTreeDepth
    )]
    // Boxed for the same reason as in `withdraw_zk`: the deserialized
    // NoteTreeState is ~1704 bytes and would otherwise sit in the generated
    // trampoline's 4KB SBF stack frame. Anchor still serializes the mutated
    // account back on exit, so the write path is unchanged.
    pub note_tree_state: Box<Account<'info, NoteTreeState>>,

    pub system_program: Program<'info, System>,
}

/// Encode a u64 as a 32-byte big-endian field element: 24 zero bytes followed by
/// the 8-byte big-endian value.
///
/// This is the exact encoding `DEPOSIT_NOTE_BIND_V1` consumes for its second
/// public input, and it is byte-identical to `zk_hash::u64_to_be_bytes32` and to
/// `encodeU64ToBytes32BE` in lib/zk_prover/deposit_note_bind_input.ts.
/// tests/zk_deposit_note_bind_parity.ts pins the TS-versus-Rust equality across
/// every supported bucket plus 0 and u64::MAX.
fn u64_to_be_bytes32(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&v.to_be_bytes());
    b
}

/// One atomic value-bearing admission transition (contract §2.5).
///
/// A single successful `deposit_note` establishes ALL of the following, or none:
///
///   1. denomination policy valid   ALLOWED_BUCKET_AMOUNTS.contains(&denomination)
///   2. commitment canonical        commitment != 0 && is_canonical_fr(&commitment)
///   3. DEPOSIT_NOTE_BIND_V1 verified over exactly
///                                  [commitment, u64_to_be_bytes32(denomination)]
///   4. D lamports funded           System Program CPI transfer of `denomination`
///   5. B += D                      note_backed_lamports checked_add
///   6. C appended                  note_tree::append_leaf at leaf_index = prior leaf_count
///   7. root/ring updated           current_root; recent_roots[idx]; idx advanced mod 32
///   8. event emitted               NoteDeposited
///
/// S12_DEPOSIT_ATOMICITY: SINGLE_INSTRUCTION_REQUIRED. Splitting these steps
/// across two or more top-level instructions is NOT authorised, in the same
/// transaction or across transactions, and no such split may be implemented,
/// deployed or activated. The reason is authorisation binding, not rollback:
/// transaction atomicity rolls back every *included* instruction if one fails,
/// but it does not force a caller to include the later instruction, and it gives
/// a later state-mutating instruction no way to authenticate that an earlier one
/// verified `DEPOSIT_NOTE_BIND_V1` over the *same* commitment, denomination and
/// deposit operation. Supplying that binding would need a cross-instruction
/// authorisation mechanism — an instructions-sysvar adjacency protocol, an
/// ephemeral single-use authorisation PDA, a capability token, or equivalent —
/// and NONE of those is designed, specified or authorised. If the single
/// instruction ever fails to fit a supported compute budget, S12 stops for a
/// separate architecture review; it is not split.
///
/// ## CONTRACT INVARIANT — no mutation, transfer, CPI or event before verification
///
/// The cheap rejections below are placed BEFORE the pairing so a malformed call
/// cannot consume the verification budget, and the verification precedes the CPI
/// so no cross-program invocation is issued on a path that will revert.
/// Refactoring must preserve both orderings.
///
/// ## CONTRACT INVARIANT — one and the same `denomination` binding
///
/// The whitelist check, the transfer, the `B` increment and the public-input
/// encoding all read the SAME `denomination` binding. It is never re-read from
/// an account, recomputed, or re-derived. If these could diverge, the proof
/// would bind a value other than the one actually paid, which is exactly the
/// A1-R1 hole this instruction exists to close.
///
/// ## Mandatory, non-configurable verification
///
/// There is no path through this handler that admits a leaf without a verified
/// proof: no legacy bypass, no `Option<proof>`, no config flag, no operator
/// selected VK, and deliberately NO `#[cfg(feature = "mock-verifier")]` branch
/// (`withdraw_zk` carries one for historical reasons; the deposit path must not).
pub fn handler(
    ctx: Context<DepositNote>,
    proof_a: [u8; 64],
    proof_b: [u8; 128],
    proof_c: [u8; 64],
    commitment: [u8; 32],
    denomination: u64,
) -> Result<()> {
    // ── Cheap rejections, all before the pairing ─────────────────────────────

    require!(!ctx.accounts.config.paused, ShieldedPoolError::Paused);
    require!(commitment != [0u8; 32], ShieldedPoolError::InvalidCommitment);
    require!(
        is_canonical_fr(&commitment),
        ShieldedPoolError::NonCanonicalCommitment
    );
    require!(
        ALLOWED_BUCKET_AMOUNTS.contains(&denomination),
        ShieldedPoolError::InvalidDenomination
    );

    let capacity: u64 = 1u64 << ctx.accounts.note_tree_state.tree_depth;
    require!(
        ctx.accounts.note_tree_state.leaf_count < capacity,
        ShieldedPoolError::TreeFull
    );

    let leaf_index = ctx.accounts.note_tree_state.leaf_count;

    // ── DEPOSIT_NOTE_BIND_V1 — expensive, and still before any CPI ───────────
    //
    // Public inputs are exactly [commitment, denomination] in the locked order.
    // `commitment` is passed through unchanged and unreinterpreted; the
    // denomination is the SAME binding used for the whitelist check above and
    // for the transfer and the `B` increment below.
    {
        let public_inputs: [[u8; 32]; crate::zk_verifier::DEPOSIT_NOTE_BIND_V1_PUBLIC_INPUT_COUNT] =
            [commitment, u64_to_be_bytes32(denomination)];

        crate::zk_verifier::verify_deposit_note_bind_v1_proof(
            &proof_a,
            &proof_b,
            &proof_c,
            &public_inputs,
        )?;
    }

    // ── Transfer exactly D lamports ──────────────────────────────────────────
    //
    // Unconditional and for the full denomination. The proof is an ADDITIONAL
    // precondition, never a substitute for payment: replaying a valid proof for
    // an identical [C, D] pair is possible by design and costs the replayer the
    // full `D` again (contract §2.6).
    //
    // CpiContext::new takes a Pubkey program id in anchor-lang 1.0.1
    // (context.rs:188, with `pub program_id: Pubkey` at :179), so the system
    // program is named by ID here while its AccountInfo travels in the
    // instruction's account list via the `system_program` field above. This is
    // the same form used by every other CPI in this program.
    system_program::transfer(
        CpiContext::new(
            system_program::ID,
            system_program::Transfer {
                from: ctx.accounts.depositor.to_account_info(),
                to: ctx.accounts.pool_state.to_account_info(),
            },
        ),
        denomination,
    )?;

    // ── Counters, including the backing floor ────────────────────────────────

    let pool_state = &mut ctx.accounts.pool_state;
    pool_state.total_deposits = pool_state
        .total_deposits
        .checked_add(denomination)
        .ok_or(ShieldedPoolError::ArithmeticOverflow)?;

    // B += D. With the binding verified above, the `D` added here is provably
    // the value the leaf appended below opens to.
    pool_state.note_backed_lamports = pool_state
        .note_backed_lamports
        .checked_add(denomination)
        .ok_or(ShieldedPoolError::ArithmeticOverflow)?;

    // ── Canonical append, root, ring, leaf count ─────────────────────────────

    let note_tree_state = &mut ctx.accounts.note_tree_state;

    let new_root = note_tree::append_leaf(
        &mut note_tree_state.filled_subtrees,
        leaf_index,
        commitment,
    )?;

    note_tree_state.current_root = new_root;

    // A stored index outside the window means the account bytes are corrupt;
    // fail closed rather than write past the ring.
    let ring_index = note_tree_state.recent_roots_index as usize;
    require!(
        ring_index < NOTE_TREE_ROOT_WINDOW,
        ShieldedPoolError::InvalidAccountData
    );
    note_tree_state.recent_roots[ring_index] = new_root;
    note_tree_state.recent_roots_index = ((ring_index + 1) % NOTE_TREE_ROOT_WINDOW) as u8;

    note_tree_state.leaf_count = note_tree_state
        .leaf_count
        .checked_add(1)
        .ok_or(ShieldedPoolError::TreeFull)?;

    // ── Event ────────────────────────────────────────────────────────────────

    let clock = Clock::get()?;
    emit!(NoteDeposited {
        commitment,
        denomination,
        leaf_index,
        depositor: ctx.accounts.depositor.key(),
        slot: clock.slot,
    });

    msg!(
        "deposit_note: leaf_index={}, denomination={}, slot={}",
        leaf_index,
        denomination,
        clock.slot
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The public-input encoding of `denomination` is 24 zero bytes followed by
    // the 8-byte big-endian value. A little-endian slip here would produce a
    // public input the prover never committed to, so every proof would fail —
    // or, worse under a future refactor, a different value would verify.
    #[test]
    fn u64_encoding_is_24_zero_bytes_then_big_endian() {
        let e = u64_to_be_bytes32(1_000_000_000);
        assert!(e[..24].iter().all(|b| *b == 0));
        assert_eq!(&e[24..], &1_000_000_000u64.to_be_bytes());

        assert_eq!(u64_to_be_bytes32(0), [0u8; 32]);

        let max = u64_to_be_bytes32(u64::MAX);
        assert!(max[..24].iter().all(|b| *b == 0));
        assert!(max[24..].iter().all(|b| *b == 0xff));
    }

    // Every supported bucket round-trips through the encoding.
    #[test]
    fn every_allowed_bucket_encodes_and_decodes() {
        for d in ALLOWED_BUCKET_AMOUNTS {
            let e = u64_to_be_bytes32(d);
            let back = u64::from_be_bytes(e[24..].try_into().unwrap());
            assert_eq!(back, d);
        }
    }

    // Distinct denominations must never collide in the encoding: a collision
    // would let a proof for one bucket satisfy a deposit of another.
    #[test]
    fn distinct_buckets_encode_distinctly() {
        for (i, a) in ALLOWED_BUCKET_AMOUNTS.iter().enumerate() {
            for b in ALLOWED_BUCKET_AMOUNTS.iter().skip(i + 1) {
                assert_ne!(u64_to_be_bytes32(*a), u64_to_be_bytes32(*b));
            }
        }
    }
}
