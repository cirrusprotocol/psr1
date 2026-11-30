# Phase 4 Witness Export

> **Historical status note.** This document records Phase 4 witness export tooling at
> the time it was written. See [`README.md`](../../../README.md) for current status.
>
> **Scope:** This document covers the off-chain prover-input export tool. It does not
> cover the on-chain `withdraw_zk` instruction or the Groth16 verifier, which are
> implemented separately.

---

## Purpose

`scripts/zk_prover_export_witness.ts` reads a local indexer snapshot (produced by `scripts/zk_indexer_rpc_fetch.ts`), selects a committed note, validates note ownership using the provided secret, and exports two files:

- **`witness.json`** — private prover inputs bundle (see caveat below)
- **`public.json`** — public inputs for the on-chain verifier

This tool produces prover-input files. It does **not** generate or verify a Groth16 proof. It does not submit roots. It does not send transactions.

Its purpose is to lock the witness / public-input boundary before implementing `withdraw_zk`.

---

## witness.json caveat — not a complete standalone private witness

`witness.json` is a **deterministic prover-input bundle**, not a complete standalone private witness in the sense required by some ZK tooling.

**Specifically: `witness.json` does NOT persist the raw note secret.**

The raw secret is accepted as `--secret <hex>` at the command line for local prover-input generation only, held in memory for the duration of the run, and then discarded. It never appears in `witness.json`, `public.json`, log output, error messages, or any file written by this tool.

This means `witness.json` alone is not sufficient to re-run witness generation without the original secret. A future proof generator must either:

- Re-run this tool with the secret to reconstruct the full witness, or
- Accept the note secret as a separate input alongside `witness.json`.

This is intentional. Persisting the raw secret in a file on disk is a security anti-pattern. The secret is the long-term spending credential for the note; storing it in a named output file increases the risk of accidental exposure via backup, log shipping, or file transfer.

**Fields present in `witness.json`:**

- Merkle path (`path_elements_be_hex`, `path_indices`, `root_be_hex`)
- Derived commitment (`commitment_be_hex`, `leaf_index`)
- Derived nullifier hash (`nullifier_hash_be_hex`) — one-way hash of the secret
- Derived pubkeys hash and tx hash
- Withdrawal parameters (`denomination`, `fee`, `chain_id`, `expiry_slot`, `circuit_version`)

**Fields absent from `witness.json`:**

- Raw `secret` — never written to any output file

---

## Public input order

The public input order is locked and matches the circuit IC accumulation (spec §1):

| Index   | Signal           |
| ------- | ---------------- |
| `IC[0]` | constant term    |
| `IC[1]` | `root`           |
| `IC[2]` | `nullifier_hash` |
| `IC[3]` | `tx_hash`        |

`public.json` makes this explicit:

```json
{
  "public_inputs_order": ["root", "nullifier_hash", "tx_hash"],
  "root_be_hex": "...",
  "nullifier_hash_be_hex": "...",
  "tx_hash_be_hex": "..."
}
```

All hash values are 64-char lowercase big-endian hex strings (32-byte BN254 Fr elements, no `0x` prefix).

A deterministic public-input test vector is committed at `tests/fixtures/zk/withdraw_sol_v1/public_test_vector.json`. Its `tx_hash_be_hex` is pinned by `tests/zk_real_fixture_shape.ts` and equals the parity vector shared with the Rust `zk_hash::tests`. The current `root_be_hex` and `nullifier_hash_be_hex` values in that fixture are zero placeholders and do not represent a real note secret or Merkle tree.

---

## Hash constructions

All hash constructions follow the locked parameters in `docs/ZK_DEPOSIT_AND_INDEXER_SPEC.md` §1:

```
note_leaf      = Poseidon(TAG_LEAF=2,     secret, denomination)
nullifier_hash = Poseidon(TAG_NULLIFIER=1, secret)

pubkeys_hash   = Poseidon(TAG_TX_INNER=5,
                   program_id_lo, program_id_hi,
                   pool_pda_lo,   pool_pda_hi,
                   config_pda_lo, config_pda_hi,
                   recipient_lo,  recipient_hi,
                   relayer_lo,    relayer_hi)

tx_hash        = Poseidon(TAG_TX=4,
                   pubkeys_hash, denomination, fee,
                   chain_id, expiry_slot, circuit_version)
```

---

## Pubkey split convention

For any 32-byte Ed25519 pubkey `pk`:

```
lo = pk[0..16]  interpreted as little-endian 128-bit integer
hi = pk[16..32] interpreted as little-endian 128-bit integer
```

**Endianness warning:** `lo` and `hi` use little-endian byte order. This is the opposite of the big-endian serialization used for all hash output values. Tests in `tests/zk_prover_witness.ts` pin this with known byte-vector examples; do not change this convention without re-running the full circuit validation pipeline.

---

## Indexer / service boundary

The indexer service knows:

- snapshots, events, commitments, leaf indices, Merkle root, Merkle path elements and indices, snapshot metadata

The indexer does **not** know:

- note secrets, nullifier secrets, private witness inputs

The witness export tool consumes indexer snapshots but runs locally, in a prover context that has access to the note secret. Never pass a real note secret to a service, daemon, remote host, or shared environment.

---

## Duplicate commitment note

If the same commitment was deposited more than once (identical `secret + denomination`), it appears at multiple leaf indices. The `--commitment` selector uses the first occurrence. When duplicates exist, the tool prints a warning listing all matching leaf indices.

**Prefer `--leaf-index` when the specific occurrence matters.** Using `--leaf-index` eliminates ambiguity and ensures you are proving membership for the intended note.

---

## Root allowlist boundary

Witness export does not check whether `root_be_hex` is currently present in the on-chain `allowed_roots` registry.

Run `scripts/ops/inspect_allowed_roots_devnet.ts` or a future explicit `--check-allowed-root` flow before submitting or proving against a live deployment.

---

## Proof Encoding

`lib/zk_prover/proof_encoder.ts` converts snarkjs Groth16 proof JSON into the byte arrays expected by the future `withdraw_zk` real verifier path: `proof_a: [u8; 64]`, `proof_b: [u8; 128]`, and `proof_c: [u8; 64]`.

This encoder performs shape validation and serialization only. It does **not** verify cryptographic proof validity, does not check whether proof points are on-curve, and does not require real proving or verifying keys.

The encoder uses BN254 Fq (base field) for proof coordinate validation and `proof_a.y` negation. Public inputs remain BN254 Fr (scalar field) elements in the locked order `[root, nullifier_hash, tx_hash]`. These are different moduli and must not be confused.

For `proof_b`, snarkjs emits Fq2 coordinates as `[c0, c1]` (real part first, imaginary second), while the `groth16-solana` / EIP-197 byte layout uses `c1 || c0` (imaginary first, then real) per coordinate. The current encoding is pinned by synthetic shape tests in `tests/zk_proof_encoder_shape.ts` and must be verified end-to-end with real circuit output before production reliance. The byte layout is source-backed by groth16-solana 0.2.0 source inspection (groth16.rs PROOF layout, decompression.rs G2 round-trip, and parse_vk_to_rust.js VK conversion), but end-to-end confirmation with real WITHDRAW_SOL_V1 proof output is still required before verifier wiring.

---

## Transition to real proof artifacts

Witness export is not proof generation. The steps from witness export to a real Groth16 proof are:

1. **Witness export** (`scripts/zk_prover_export_witness.ts`) — produces `witness.json` (prover input bundle) and `public.json` (public inputs). This step is already implemented by the existing witness export tooling.
2. **Proof generation** (future) — a separate snarkjs prover step consumes the witness and the proving key to produce `proof.json` and `public.json`. Not yet implemented.
3. **Proof encoding** (`lib/zk_prover/proof_encoder.ts`) — converts `proof.json` into `proof_a`, `proof_b`, `proof_c` byte arrays matching the `withdraw_zk` instruction signature. Shape/serialization only; does not verify cryptographic validity.
4. **On-chain verification** (future) — the real Groth16 verifier in `programs/shielded_pool_anchor/src/zk_verifier.rs` checks the proof against the verifying key and public inputs. Not yet implemented.

**Key distinctions:**

- `proof.json` is generated by the prover from `witness.wtns` + proving key. It is not produced by this tool.
- `verification_key.json` is verifier metadata, not a proof. It must be embedded (or stored in a PDA) on-chain for the real verifier call. Not yet committed.
- `proof_encoder.ts` does not verify proof validity. It only serializes the snarkjs proof JSON into the byte layout expected by `groth16-solana`. Real proof validity requires an offline or on-chain Groth16 pairing check against the VK and public inputs.
- `public.json` order must remain `[root, nullifier_hash, tx_hash]`. This is the locked public input order for `WITHDRAW_SOL_V1`.

**Current encoder tests are shape/serialization tests only.** Synthetic fixture coordinates in `tests/fixtures/zk/withdraw_sol_v1/synthetic_snarkjs_proof_shape.json` are not on-curve and have no cryptographic meaning. The encoding has not yet been verified against real circuit output.

### Future artifact handoff checklist

The following steps must be completed before the real Groth16 verifier PR. Each item is future work:

- [ ] Generate canonical witness from the deterministic test vector (`public_test_vector.json` params)
- [ ] Generate `proof.json` using the proving key and canonical witness
- [ ] Generate `public.json` from the same prover run
- [ ] Confirm `public.json` inputs equal `[root, nullifier_hash, tx_hash]` in the locked order
- [ ] Run `loadAndEncodeSnarkjsGroth16Proof` against real `proof.json` — confirm no validation errors
- [ ] Confirm encoded `proof_a` / `proof_b` / `proof_c` byte layout matches `groth16-solana` expectations end-to-end
- [ ] Hash all generated artifacts (`sha256sum`)
- [ ] Update `tests/fixtures/zk/withdraw_sol_v1/artifact_manifest.json` from `"placeholder"` to `"real"` with all hash fields populated
- [ ] Add real-proof integration tests (see `docs/PHASE4_STATUS_AND_GROTH16_CHECKLIST.md` §5.E)

---

## Secret handling warning

`--secret` is for local test/dev prover-input generation only.

**Never pass a real note secret:**

- on shared shells (shell history records command-line arguments)
- in CI logs or hosted runners
- in multi-user environments
- in environment variables that are logged or exported

The tool never prints the raw secret to stdout, stderr, log output, or any output file.

---

## Example commands

These examples use obviously fake test values only.

**Dry-run (no files written):**

```bash
npx ts-node scripts/zk_prover_export_witness.ts \
  --snapshot /tmp/my_snapshot.json \
  --leaf-index 0 \
  --secret 0000000000000000000000000000000000000000000000000000000000003039 \
  --denomination 1000000000 \
  --fee 10000000 \
  --expiry-slot 500000 \
  --program-id E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq \
  --pool-pda 11111111111111111111111111111111 \
  --config-pda TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA \
  --recipient FTu67mwyPuoaRB7U3zewHfAmRXvHC7y7zEt5a5eEwx8o \
  --relayer 7GhrwRsxkBrE1bKYdbBUbDZXhY4aBB8bG4d6V1BPAcXe \
  --dry-run
```

**Write mode:**

```bash
npx ts-node scripts/zk_prover_export_witness.ts \
  --snapshot /tmp/my_snapshot.json \
  --leaf-index 0 \
  --secret 0000000000000000000000000000000000000000000000000000000000003039 \
  --denomination 1000000000 \
  --fee 10000000 \
  --expiry-slot 500000 \
  --program-id E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq \
  --pool-pda 11111111111111111111111111111111 \
  --config-pda TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA \
  --recipient FTu67mwyPuoaRB7U3zewHfAmRXvHC7y7zEt5a5eEwx8o \
  --relayer 7GhrwRsxkBrE1bKYdbBUbDZXhY4aBB8bG4d6V1BPAcXe \
  --witness-output /tmp/witness.json \
  --public-output /tmp/public.json \
  --yes
```
