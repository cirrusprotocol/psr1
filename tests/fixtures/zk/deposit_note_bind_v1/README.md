# DEPOSIT_NOTE_BIND_V1 — artifact provenance

Authority: `CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md`
(revision 3) §2.7 — implementation unit S12, finding A1-R1.

This directory holds **hashes only**. No proving key, verification key, witness,
proof, R1CS, wasm or ptau file is ever committed to this repository.

## What the relation is

```
RELATION_ID    DEPOSIT_NOTE_BIND_V1
PRIVATE        note_secret
PUBLIC         [commitment, denomination]        (order locked, arity 2)
CONSTRAINT     commitment === Poseidon_BN254X5(TAG_LEAF = 2, note_secret, denomination)
```

It proves that the opaque 32-byte `commitment` argument of `deposit_note` opens,
under a secret the depositor knows, to exactly the `denomination` that the same
instruction transfers into the pool.

**The relation is VALUE BINDING ONLY.** It is not transaction authorization, not
depositor authorization, not recipient binding, not pool binding, not leaf-index
binding, and not transaction-intent binding. No public input may be added.

## Why it exists

Before S12, `deposit_note(commitment, denomination)` applied five checks and no
relation between its two arguments. A depositor could pay `D_small` while
inserting a commitment that opens to `D_large`, then later withdraw `D_large`
through a fully valid membership proof — consuming other depositors' backing.

The computed witness for that attack, using the repository's public test secret
`12345`:

```
C(12345, 100_000_000_000)
  = 0f0d083d1f0398e0237c54aa0da05b251f82d58a07cfd89c29ed0f67f3ea368a
```

could be deposited for `denomination = 1 000` and later withdrawn for
`100 000 000 000`. Gate G19 in
`programs/shielded_pool_anchor/tests/litesvm_deposit_note_bind.rs` now runs
exactly that attack against the real SBF artifact and asserts it fails.

## Soundness reduction

Verification over `[C, D_paid]` establishes `∃ s : C = Poseidon(2, s, D_paid)`.
A withdrawal proving `C = Poseidon(2, s', D_proved)` with `D_proved ≠ D_paid`
exhibits a Poseidon collision. Poseidon collision resistance is **already**
assumed by the leaf, the node hash and the nullifier, so this relation
introduces **no new cryptographic hardness assumption**.

It introduces a new **trusted-setup** assumption only.

## TRUSTED SETUP — NON-PRODUCTION

`NEW_TRUSTED_SETUP_SURFACE: YES`. The statement "TRUSTED_SETUP: UNCHANGED" is
false for this milestone and must not appear in any derived document.

| Phase | Source |
|---|---|
| Phase 1 | **REUSED** — the published, Blake2b-verified `powersOfTau28_hez_final_13.ptau`, the same multi-party ptau `WITHDRAW_SOL_V1` uses. 2^13 = 8 192 constraints is ample for a 258-constraint relation. Reusing a multi-party Phase 1 is strictly better than a locally generated one, and that locally-generated pattern must not be repeated for a solvency-gating relation. |
| Phase 2 | **NEW, SINGLE LOCAL CONTRIBUTION.** 32 bytes from `/dev/urandom`, entropy never printed, stored or retained. `snarkjs zkey verify` was run and its result is recorded in the manifest. |

**A party retaining the Phase 2 toxic waste can forge deposit-binding proofs and
thereby restore A1-R1 in full.** No hash, manifest, transcript or reproducible
build can demonstrate destruction of that randomness; artifact hashes establish
which artifacts were used and nothing more.

The honest framing: **a previously unconditional solvency hole is exchanged for
a conditional one gated on trusted setup.** That is a large improvement and it
is not elimination.

Because Phase 1 is shared with `WITHDRAW_SOL_V1`, the two verifying keys have
**identical** `vk_alpha_1`, `vk_beta_2` and `vk_gamma_2` by construction. They
remain different keys: `vk_delta_2` (Phase 2) and `IC` (circuit-specific) differ,
and the arities differ (2 public inputs versus 3). This is pinned by
`deposit_bind_shares_withdraw_phase1_by_contract_mandate` and
`all_three_vks_are_pairwise_distinct_in_phase2_and_circuit_material` in
`programs/shielded_pool_anchor/src/zk_verifier.rs`.

### Production promotion — separately governed, NOT part of M2-S

Promotion to any value-bearing deployment requires:

- at least three Phase 2 contributions from independently controlled parties
  with published identities;
- a public verifiable random beacon as the final contribution;
- a published transcript re-verifiable by a third party;
- `snarkjs zkey verify` executed and recorded by a party other than the
  coordinator;
- independent re-export and byte-comparison of the Rust VK module by a party
  other than its generator.

None of that has been performed. **Do not use these artifacts on mainnet or in
any environment where real funds are at risk.**

## Proving-artifact distribution — deliberately PUBLIC

`docs/ZK_ARTIFACTS.md` records that the `WITHDRAW_SOL_V1` wasm and zkey are
distributed out of band to authorised testers. For this relation that would be
actively **harmful**: every depositor needs the artifacts, so an out-of-band
channel becomes a registration list linking funding identities to artifact
requests.

Publishing a proving key does not weaken Groth16 soundness — a zkey proves true
statements, not false ones. The `DEPOSIT_NOTE_BIND_V1` wasm and zkey are
therefore authorised to be published openly, with hashes recorded in the
manifest (`proving_key_distribution: "public"`).

## Regenerating

Artifacts are generated **outside** this repository. The circuit source is
`circuits/DEPOSIT_NOTE_BIND_V1.circom`; it is the only part committed here.

```
circom circuits/DEPOSIT_NOTE_BIND_V1.circom --r1cs --wasm --sym \
  -l <circomlib-parent> -o <out>/build

snarkjs groth16 setup <out>/build/DEPOSIT_NOTE_BIND_V1.r1cs \
  powersOfTau28_hez_final_13.ptau <out>/DEPOSIT_NOTE_BIND_V1_0000.zkey

# Entropy from /dev/urandom; never printed, stored or retained.
snarkjs zkey contribute <out>/DEPOSIT_NOTE_BIND_V1_0000.zkey \
  <out>/DEPOSIT_NOTE_BIND_V1_final.zkey --name="single-local-dev-contribution"

snarkjs zkey verify <out>/build/DEPOSIT_NOTE_BIND_V1.r1cs \
  powersOfTau28_hez_final_13.ptau <out>/DEPOSIT_NOTE_BIND_V1_final.zkey

snarkjs zkey export verificationkey \
  <out>/DEPOSIT_NOTE_BIND_V1_final.zkey <out>/verification_key.json

npx ts-node --project tsconfig.json \
  scripts/generate_rust_vk_deposit_note_bind_v1.ts \
  <out>/verification_key.json <vk-sha256> \
  programs/shielded_pool_anchor/src/zk_vk_deposit_note_bind_v1.rs
```

Regeneration produces a **different** Phase 2 and therefore a different VK, which
invalidates every previously generated proof and requires a program upgrade.

Groth16 proving is randomized, so CI asserts **acceptance** of the committed
fixture proofs, never byte-equality against a regenerated proof.

## What a passing manifest does and does not mean

| Claim | Supported? |
|---|---|
| These exact artifacts were used | yes |
| The circuit source matches its recorded hash | yes |
| The VK the program embeds matches the manifest | yes |
| `snarkjs zkey verify` succeeded | yes, recorded |
| The Phase 2 toxic waste was destroyed | **NO — unprovable** |
| Safe for mainnet or real funds | **NO** |
| Audited | **NO** |
