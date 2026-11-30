# ZK Real Proof CU Benchmark

**Status:** Devnet alpha — unaudited. LiteSVM/local measurement only; not a mainnet-latency
or production-runtime guarantee. Re-verify on devnet before updating operator documentation.

## Commit under test

| Field             | Value                         |
|-------------------|-------------------------------|
| Branch            | `test/zk-litesvm-real-proof-cu` |
| Base commit       | `b950ce1`                     |
| Benchmark commit  | pending PR commit             |

## Versions

| Component          | Version |
|--------------------|---------|
| LiteSVM            | 0.10.0  |
| groth16-solana     | 0.2.0   |
| anchor-lang        | 1.0.1   |
| agave-feature-set  | 3.1.12  |
| Other Solana crates | see `Cargo.lock` |

## Proof provenance

| Field                  | Value |
|------------------------|-------|
| Circuit                | `WITHDRAW_SOL_V1` (Groth16/BN254) |
| Secret                 | `TEST_SECRET=12345` (test-only, known preimage) |
| proof SHA-256          | `1619f42785e72006658c778d30b52c4b08e989c6bbc4f333f393e3f7c4bb447c` |
| root (BE hex)          | `019484fc7e68257f3bbfbd277beabb5a6082bc0dd6f96154bdebde0b81b72f38` |
| nullifier\_hash (BE hex) | `27cb78d0541f3912c8645bd60acbe7a7205225e0e6f55a17f4843ac719e3eafe` |
| tx\_hash (BE hex)      | `17115e272898a4cca8177791e2e99f51b2e01e7bc2d1381164217f6ef931bcac` |

## Measured CU

| Metric                     | Value     |
|----------------------------|-----------|
| Program CU consumed        | 119,514   |
| Transaction CU consumed    | 119,664   |
| Compute budget used in test | 1,400,000 |

## Recommended compute budget

| Budget                             | Value     | Notes |
|------------------------------------|-----------|-------|
| Measured TX CU                     | 119,664   | LiteSVM local |
| +20% buffer                        | ~143,600  | |
| **Recommended devnet-alpha limit** | **200,000** | round-number headroom above buffer |
| Diagnostic ceiling (test only)     | 1,400,000 | guards against infinite loops; not steady-state |

The 1,400,000 compute-unit limit in the test is a diagnostic ceiling, not the
recommended operator configuration. Use **200,000** as the starting `SetComputeUnitLimit`
for devnet-alpha until a mainnet measurement is available and operator docs are updated.

## Caveats

- CU measurements vary with Solana/Agave/LiteSVM/runtime/groth16-solana version upgrades.
  Re-measure whenever any of these dependencies change.
- LiteSVM is an approximation of the Solana runtime. The CU figure must be re-verified on
  devnet before this number is used in operator runbooks or fee guidance.
- This benchmark does not certify the system as audited or mainnet-ready.

## Artifact safety note

No raw proof artifacts (`.ptau`, `.r1cs`, `.wasm`, `.sym`, `.wtns`, `.zkey`,
`verification_key.json`, `proof.json`, `public.json`, `input.json`, `metadata.json`)
are committed to the repository. The test file embeds only encoded proof **bytes** derived
from the canonical devnet artifact, for CI-safe BPF integration testing.

## Test coverage

`programs/shielded_pool_anchor/tests/litesvm_real_proof.rs`

Both tests are marked `#[ignore]` because they require a prebuilt BPF artifact from
`anchor build`. They are excluded from the default `cargo test` run and must be invoked
explicitly:

```
anchor build
cargo test --manifest-path programs/shielded_pool_anchor/Cargo.toml \
    --test litesvm_real_proof -- --ignored --nocapture
```

| Test | Description |
|------|-------------|
| `withdraw_zk_real_proof_succeeds_and_reports_cu` | Happy path: canonical real Groth16 proof verifies on-chain via `alt_bn128_versioned_pairing` syscall. CU asserted in `(100_000, 1_400_000)`. |
| `withdraw_zk_tampered_proof_rejected` | Flips `proof_a[0]`; on-chain `Groth16Verifier::verify()` must reject. |

Setup uses a full instruction chain: `initialize_pool` → `initialize_config` →
`init_note_tree` → `deposit_note` (carrying a DEPOSIT_NOTE_BIND_V1 proof) →
`withdraw_zk`. No direct account injection; the full program initialization flow
is exercised.

S12 removed `add_allowed_root` from this setup entirely. The root the withdrawal
proves against is the one the **program itself computed** when the bound deposit
appended its leaf, which is what makes the end-to-end path meaningful: it no
longer depends on an operator having submitted anything.

## DEPOSIT_NOTE_BIND_V1 — measured deposit path (OIM-1)

`deposit_note` became the second Groth16 verification site in the program. The
complete SINGLE-INSTRUCTION deposit path was measured as an implementation
go/no-go gate (contract §9) by
`oim1_single_instruction_deposit_compute_budget_measurement` in
`programs/shielded_pool_anchor/tests/litesvm_deposit_note_bind.rs`, on the real
non-mock SBF artifact.

| Measurement | Value |
|---|---|
| First deposit (leaf index 0, all-left path) | **126 500 CU** |
| Second deposit (exercises right-child levels) | **126 491 CU** |
| Worst observed | **126 500 CU** |
| Fits the default 200 000 CU per-instruction budget | **YES** |
| Maximum requestable transaction budget | 1 400 000 CU |

`OIM1_RESULT: PASS`.

The path covers, in one instruction: Groth16 verification over
`[commitment, denomination]`; the canonical depth-20 append (exactly 20
`Poseidon(3)` syscalls, 1 091 CU each); the System Program transfer CPI; the
`note_backed_lamports` update; and the `NoteDeposited` event.

Cost is essentially constant across leaf indices — the append is always 20
syscalls regardless of position — which the test asserts directly (the two
figures above differ by 9 CU).

These figures are MEASURED, not estimated. They were not written here before the
measurement existed.

### Why this is not derivable from the withdraw figure

The deposit path differs from `withdraw_zk` in both directions: two public inputs
instead of three, and **zero** Poseidon syscalls for the proof itself, but 20
`Poseidon(3)` syscalls for the canonical append. The combined figure had to be
measured.
