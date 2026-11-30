pragma circom 2.1.6;

// Circuit: DEPOSIT_NOTE_BIND_V1
// Version: 1
// Hash: Poseidon BN254 x5 (circomlib-compatible, matches circomlibjs 0.1.7)
//
// Authority: CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md
//            (revision 3) §2.3, §2.7 — implementation unit S12, finding A1-R1.
//
// ── What this circuit proves ────────────────────────────────────────────────
//
//   The opaque 32-byte `commitment` argument of `deposit_note` opens, under a
//   secret the prover knows, to exactly the `denomination` that the same
//   `deposit_note` invocation transfers into the pool:
//
//       commitment === Poseidon(TAG_LEAF = 2, note_secret, denomination)
//
//   That is the whole relation. Nothing else is proven and nothing else may be
//   added to it.
//
// ── The relation is VALUE BINDING ONLY (contract §2.3, frozen) ─────────────
//
//   It is NOT transaction authorization, NOT depositor authorization, NOT
//   recipient binding, NOT pool binding, NOT leaf-index binding, and NOT
//   transaction-intent binding.  No public input may be added.
//
//   The controlling architecture report adjudicated every candidate field and
//   found `circuit_version`, `chain_id`, `program_id`, `pool_pda`, `nonce`,
//   tree id, adapter id and a relation-id scalar UNNECESSARY, and `depositor`
//   and `leaf_index` actively HARMFUL — `depositor` because it would forbid the
//   existing commitment-only funding model in which a funder need not know the
//   secret, and `leaf_index` because it races with concurrent deposits and
//   would force proof regeneration on every race while proving nothing about
//   value.
//
// ── Public inputs (order is locked) ────────────────────────────────────────
//
//   snarkjs public.json index → Groth16 IC index → signal
//   public.json[0]            → IC[1]             → commitment
//   public.json[1]            → IC[2]             → denomination
//   (IC[0] is the Groth16 constant term, always 1 in the verifier)
//
//   nPublic = 2, IC.length = 3
//
//   Changing this order invalidates all existing proofs and VKs.
//
// ── Encoding contract with the on-chain verifier ───────────────────────────
//
//   commitment   the 32-byte deposit_note argument, big-endian BN254 Fr,
//                passed through unchanged and unreinterpreted.
//   denomination the u64 argument encoded as 32-byte big-endian
//                (24 zero bytes ‖ 8 BE bytes), byte-identical to the
//                `u64_to_be_bytes32` encoding used on-chain.
//
// ── Domain tag ─────────────────────────────────────────────────────────────
//
//   TAG_LEAF = 2, in Poseidon input position 0.  This is the SAME leaf formula
//   WITHDRAW_SOL_V1 and PRIVATE_CLAIM_V1 already use — the note commitment
//   formula is deliberately UNCHANGED (contract §2.4).  No new position-0
//   domain tag is allocated, so NEXT_AVAILABLE_DOMAIN_TAG stays 25.
//
// ── Soundness note ─────────────────────────────────────────────────────────
//
//   Verification over [C, D_paid] establishes ∃ s : C = Poseidon(2, s, D_paid).
//   A withdrawal proving C = Poseidon(2, s', D_proved) with D_proved ≠ D_paid
//   exhibits a Poseidon collision.  Poseidon collision resistance is already
//   assumed by the leaf, the node hash and the nullifier, so this relation
//   introduces NO new cryptographic hardness assumption.  It introduces a new
//   trusted-setup assumption only: see docs/DEPOSIT_NOTE_BIND_V1.md.
//
// ── Trusted setup ──────────────────────────────────────────────────────────
//
//   NON-PRODUCTION.  The devnet/research artifacts are produced by a single
//   local Phase 2 contribution and carry no trusted-setup quality claim.  A
//   party retaining the Phase 2 toxic waste can forge deposit-binding proofs.
//   Production promotion requires the separately governed multi-contributor
//   Phase 2 ceremony defined by the contract (§2.7).

include "circomlib/circuits/poseidon.circom";

// ────────────────────────────────────────────────────────────────────────────
// DEPOSIT_NOTE_BIND_V1
// ────────────────────────────────────────────────────────────────────────────
//
// One Poseidon(3) component and one equality constraint.  No Merkle verifier,
// no comparators, no bit decomposition, no range checks (contract §2.7).
template DEPOSIT_NOTE_BIND_V1() {
    // ── Public inputs (declaration order is the public.json order) ─────────
    signal input commitment;
    signal input denomination;

    // ── Private input ──────────────────────────────────────────────────────
    signal input note_secret;

    // ── Core constraint ────────────────────────────────────────────────────
    // commitment === Poseidon(TAG_LEAF = 2, note_secret, denomination)
    // Arity 3, position-0 tag.  Byte-identical to the leaf computed by
    // lib/zk_prover/witness.ts::computeNoteCommitment and to the leaf
    // WITHDRAW_SOL_V1 proves membership of.
    component commitment_hasher = Poseidon(3);
    commitment_hasher.inputs[0] <== 2; // TAG_LEAF
    commitment_hasher.inputs[1] <== note_secret;
    commitment_hasher.inputs[2] <== denomination;

    commitment_hasher.out === commitment;
}

// Public input order is locked here: [commitment, denomination].
component main {public [commitment, denomination]} = DEPOSIT_NOTE_BIND_V1();
