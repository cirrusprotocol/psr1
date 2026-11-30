# DEPOSIT_NOTE_BIND_V1 — mandatory deposit value binding

Status: **INTEGRATED, MANDATORY** (implementation unit S12)
Scope: **devnet-only**, **not audited**, **NOT production**
Authority: `CIRRUS_A1_A2_A6_SECURITY_REMEDIATION_IMPLEMENTATION_CONTRACT.md`
(revision 3) §2 — finding A1-R1.

This relation is deliberately **not** filed under `docs/adapters/`. It carries no
root, no global nullifier and no intent hash, so it is not an adapter under the
core invariant in `docs/ADAPTER_MODEL.md`; filing it as one would be a category
error.

---

## 1. The hole this closes

Before S12, `deposit_note(commitment, denomination)` applied five checks and
**no relation between its two arguments**:

```
!config.paused
commitment != [0u8; 32]
is_canonical_fr(&commitment)
ALLOWED_BUCKET_AMOUNTS.contains(&denomination)
leaf_count < capacity
```

The commitment is opaque. Nothing forced it to open to the denomination that was
actually paid. A depositor could pay `D_small` while inserting a commitment that
opens to `D_large`, then later withdraw `D_large` through a **fully valid**
Merkle membership proof — consuming other depositors' backing.

The authority was not a compromised operator. It was **any depositor**.

Computed witness, using the repository's public test secret `12345`:

```
C(12345, 100_000_000_000)
  = 0f0d083d1f0398e0237c54aa0da05b251f82d58a07cfd89c29ed0f67f3ea368a
```

That commitment could be deposited for `denomination = 1 000` and later withdrawn
for `100 000 000 000`.

Gate **G19** in `programs/shielded_pool_anchor/tests/litesvm_deposit_note_bind.rs`
now runs exactly that attack against the real SBF artifact and asserts it fails,
moving no lamports and appending no leaf.

---

## 2. The relation

```
RELATION_ID    DEPOSIT_NOTE_BIND_V1   (circuit version 1)

PRIVATE_INPUT  note_secret                                  [count 1]

PUBLIC_INPUTS  [commitment, denomination]                   [count 2, order locked]
               commitment   — the 32-byte deposit_note argument, big-endian
                              BN254 Fr, passed through unchanged and
                              unreinterpreted
               denomination — the u64 argument encoded as 32-byte big-endian
                              (24 zero bytes ‖ 8 BE bytes)

CONSTRAINT     commitment === Poseidon_BN254X5(TAG_LEAF = 2, note_secret, denomination)
```

`nPublic = 2`, `IC.length = 3`. Measured R1CS shape: **258 constraints**, 261
wires, 938 labels, one `Poseidon(3)` component and one equality.

### VALUE BINDING ONLY — frozen

The relation is **not** transaction authorization, **not** depositor
authorization, **not** recipient binding, **not** pool binding, **not**
leaf-index binding, and **not** transaction-intent binding.

**No public input may be added.** The controlling architecture report adjudicated
every candidate and found `circuit_version`, `chain_id`, `program_id`,
`pool_pda`, `nonce`, tree id, adapter id and a relation-id scalar UNNECESSARY,
and two actively HARMFUL:

| Candidate | Why it is harmful |
|---|---|
| `depositor` | Would forbid the existing commitment-only funding model, in which a funder need not know the secret |
| `leaf_index` | Races with concurrent deposits, forcing proof regeneration on every race while proving nothing about value |

### What does not change

| Item | Status |
|---|---|
| Note commitment formula `Poseidon(TAG_LEAF=2, secret, denomination)` | **UNCHANGED** |
| `circuits/WITHDRAW_SOL_V1.circom` and its whole artifact chain | **UNCHANGED** |
| `circuits/PRIVATE_CLAIM_V1.circom` and its whole artifact chain | **UNCHANGED** |
| Canonical tree model | **ONE shared, denomination-agnostic depth-20 tree** |
| `NEXT_AVAILABLE_DOMAIN_TAG` | **STAYS 25** — no new position-0 tag is allocated |

A 1-SOL-backed and a 100-SOL-backed note coexist safely in one tree precisely
because each leaf's funded denomination was proven at admission. A Merkle tree
authenticates set membership; the denomination is a property of the leaf's
preimage, which `WITHDRAW_SOL_V1` already reads from the opening.
Denomination-separated trees are **rejected and frozen out**.

---

## 3. Soundness reduction

Verification over `[C, D_paid]` establishes `∃ s : C = Poseidon(2, s, D_paid)`.

A withdrawal proving `C = Poseidon(2, s', D_proved)` with `D_proved ≠ D_paid`
exhibits a **Poseidon collision**. Poseidon collision resistance is already
assumed by the leaf, the node hash and the nullifier.

**The repair introduces no new cryptographic hardness assumption.** It introduces
a new *trusted-setup* assumption only — see §5.

---

## 4. Where it is enforced

One atomic instruction. `deposit_note` establishes all of the following, or none:

| # | Step | Class |
|---|---|---|
| 1 | Anchor account constraints: PDA seeds, bumps, `tree_depth == NOTE_TREE_DEPTH` | pre-handler |
| 2 | `!config.paused` | cheap |
| 3 | `commitment != [0u8; 32]` | cheap |
| 4 | `is_canonical_fr(&commitment)` | cheap |
| 5 | `ALLOWED_BUCKET_AMOUNTS.contains(&denomination)` | cheap |
| 6 | `leaf_count < capacity` | cheap |
| 7 | **Groth16 verify over `[commitment, u64_to_be_bytes32(denomination)]`** | **expensive** |
| 8 | System Program CPI transfer of `denomination` | mutation |
| 9 | `total_deposits += denomination` (checked) | mutation |
| 10 | `note_backed_lamports += denomination` (checked) | mutation |
| 11 | `append_leaf` → `current_root`, `recent_roots[idx]`, advance ring | mutation |
| 12 | `leaf_count += 1` (checked) | mutation |
| 13 | `emit!(NoteDeposited { .. })` | event |

**No mutation, transfer, CPI or event may precede step 7.** The handler uses one
and the same `denomination` binding for the whitelist check, the transfer, the
`B` increment and the public-input encoding — it is never re-read or re-derived.

```
S12_DEPOSIT_ATOMICITY:                 SINGLE_INSTRUCTION_REQUIRED
MULTI_INSTRUCTION_DEPOSIT_AUTHORIZED:  NO
MULTI_TRANSACTION_DEPOSIT_AUTHORIZED:  NO
```

Splitting the operation is **not authorised**. Transaction atomicity rolls back
every *included* instruction if one fails, but it does not force a caller to
include the later instruction, and it gives a later state-mutating instruction no
way to authenticate that an earlier one verified this relation over the *same*
commitment, denomination and deposit operation. No cross-instruction
authorisation mechanism is designed, specified or authorised.

### Mandatory and non-configurable

1. **Verification is unconditional** — no path admits a leaf without a verified proof.
2. **No legacy bypass** — no `deposit_note_legacy`, no `deposit_note_unbound`, no `Option<proof>`.
3. **No config flag** — `VerifierConfig` gains no field that can disable or reroute it.
4. **No operator-selected VK** — the key is a compile-time static; rotation requires a program upgrade.
5. **No mock branch** — `deposit_note` has no `#[cfg(feature = "mock-verifier")]` path. `withdraw_zk` carries one for historical reasons; the deposit path must not.
6. **Relation-specific wrapper** — a generic `verify(vk, inputs)` is forbidden.

If the deposit-binding VK were operator-selectable, an operator could install a
key for a trivial relation and every subsequent deposit would be admitted with a
meaningless proof. The backing invariant would become bypassable by
**configuration** rather than by cryptography — A1's shape, one layer down.

### Instruction shape

```rust
deposit_note(
    proof_a: [u8; 64],
    proof_b: [u8; 128],
    proof_c: [u8; 64],
    commitment: [u8; 32],
    denomination: u64,
)
```

Instruction data grows from 48 to **304 bytes**, far inside the 1 232-byte
transaction limit. The **account list is unchanged at five accounts**: both
public inputs are instruction data and the VK is a compile-time static.

The instruction is **replaced in place**: it keeps the name `deposit_note`, so
the Anchor discriminator is unchanged. An outdated client sending the old
48-byte payload reaches the deserializer with too few bytes and **fails closed**.
It cannot be silently interpreted as a valid unbound deposit.

### Measured cost

OIM-1, measured on the real non-mock SBF artifact by
`oim1_single_instruction_deposit_compute_budget_measurement`:

```
complete single-instruction deposit path:  126 500 CU (worst observed)
fits the DEFAULT 200 000 CU per-instruction budget:  YES
```

Cost is constant across leaf indices: the append is always exactly 20
`Poseidon(3)` syscalls.

---

## 5. TRUSTED SETUP — NON-PRODUCTION

`NEW_TRUSTED_SETUP_SURFACE: YES`. The statement "TRUSTED_SETUP: UNCHANGED" is
**false** for this milestone and must not appear in any derived document.

| Phase | Source |
|---|---|
| Phase 1 | **REUSED** — the published, Blake2b-verified `powersOfTau28_hez_final_13.ptau`, the same multi-party ptau `WITHDRAW_SOL_V1` uses (`95751b52…`). 2^13 = 8 192 constraints is ample for 258. |
| Phase 2 | **NEW, SINGLE LOCAL CONTRIBUTION.** 32 bytes from `/dev/urandom`, never printed, stored or retained. `snarkjs zkey verify` run and recorded. |

**A party retaining the Phase 2 toxic waste can forge deposit-binding proofs and
thereby restore A1-R1 in full.** No hash, manifest, transcript or reproducible
build can demonstrate destruction of that randomness; artifact hashes establish
which artifacts were used and nothing more.

The honest framing: **a previously unconditional solvency hole is exchanged for a
conditional one gated on trusted setup.** That is a large improvement and it is
not elimination.

Because Phase 1 is shared with `WITHDRAW_SOL_V1`, the two verifying keys have
**identical** `vk_alpha_1`, `vk_beta_2` and `vk_gamma_2` by construction. They
are still different keys — `vk_delta_2` (Phase 2) and `IC` (circuit-specific)
differ, and the arities differ (2 vs 3). Both facts are pinned by tests in
`programs/shielded_pool_anchor/src/zk_verifier.rs`.

### Production promotion — separately governed, NOT part of M2-S

- at least three Phase 2 contributions from independently controlled parties with published identities;
- a public verifiable random beacon as the final contribution;
- a published transcript re-verifiable by a third party;
- `snarkjs zkey verify` executed and recorded by a party other than the coordinator;
- independent re-export and byte-comparison of the Rust VK module by a party other than its generator.

None of that has been performed.

### Proving-artifact distribution — deliberately PUBLIC

`docs/ZK_ARTIFACTS.md` records that the `WITHDRAW_SOL_V1` wasm and zkey are
distributed out of band to authorised testers. For this relation that would be
actively **harmful**: every depositor needs them, so an out-of-band channel
becomes a registration list linking funding identities to artifact requests.

Publishing a proving key does not weaken Groth16 soundness — a zkey proves true
statements, not false ones.

---

## 6. Replay and duplicate commitments — pinned, not changed

**Proof replay for an identical `[C, D]` is not an inflation vector.** The
relation is a pure predicate over its own public inputs, so a verifying proof is
reusable by anyone for that exact pair. Every successful `deposit_note`
nonetheless performs an **unconditional transfer of the full denomination**. The
proof is an additional precondition, never a substitute for payment. A replayer
pays `D` again.

Duplicate-commitment semantics are **exactly the pre-existing documented policy**
and are unchanged: a replayed deposit inserts a second leaf with an identical
value; both open to the same secret and produce the same `nullifier_hash`; the
marker PDA admits exactly one consumption; the duplicate note is unspendable and
the tree is not corrupted. The loss falls on whoever paid for the duplicate.

**Solvency direction:** `B` increases by `D` for an unspendable note, so `B`
over-reserves. Over-reservation is conservative — it constrains the committee
further and can never permit an over-withdrawal.

**No commitment-uniqueness check is added.** `deposit_note` stores no commitment
set, so one is not expressible without new state.

---

## 7. Artifacts and regeneration

Hashes live in `tests/fixtures/zk/deposit_note_bind_v1/artifact_manifest.json`.
No proving key, verification key, witness, proof, R1CS, wasm or ptau file is ever
committed. Regeneration instructions are in that directory's `README.md`.

Regeneration produces a **different** Phase 2 and therefore a different VK, which
invalidates every previously generated proof and requires a program upgrade.

Groth16 proving is randomized, so CI asserts **acceptance** of the committed
fixture proofs, never byte-equality against a regenerated proof.

---

## 8. What this does and does not establish

| Claim | Supported? |
|---|---|
| A deposited commitment opens to the denomination that was paid | **YES**, subject to Groth16 soundness and §5 setup trust |
| The cross-value attack of §1 is impossible | **YES**, under those same assumptions |
| No new cryptographic hardness assumption was introduced | **YES** |
| The Phase 2 toxic waste was destroyed | **NO — unprovable** |
| Safe for mainnet or real funds | **NO** |
| Audited | **NO** |
| The upgrade authority is constrained | **NO** — it can deploy a binary without the check; that is a pre-existing, dominant, separately documented trust assumption and is not repaired here |
