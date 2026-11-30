# Alpha Tester Onboarding

> **Network:** Solana devnet  
> **Program ID:** `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq`  
> **Pool:** shared Cirrus devnet alpha pool — one recommended bucket: 1 SOL\
> **Status:** Cirrus Protocol devnet alpha — unaudited, single-operator deployment

---

## STOP. Read This First.

```
╔══════════════════════════════════════════════════════════════════╗
║  THIS PROTOCOL IS NOT WHAT ITS NAME SUGGESTS                     ║
╠══════════════════════════════════════════════════════════════════╣
║                                                                  ║
║  "Shielded pool" implies privacy. There is none.                 ║
║                                                                  ║
║  - Every recipient address is PLAINTEXT on-chain.                ║
║  - Every amount is PLAINTEXT on-chain.                           ║
║  - Every relayer address is PLAINTEXT on-chain.                  ║
║  - Every withdrawal is publicly visible on Solana devnet.        ║
║                                                                  ║
║  The `withdraw_zk` path runs a real Groth16 ZK verifier and      ║
║  proves note ownership and Merkle membership. It does NOT hide   ║
║  the recipient, amount, relayer, or fee. Withdrawal execution    ║
║  details are still plaintext on-chain.                           ║
║                                                                  ║
║  DO NOT USE REAL FUNDS. DO NOT USE REAL WALLET ADDRESSES.        ║
║  THIS CODE IS UNAUDITED. DEVNET ALPHA ONLY.                      ║
╚══════════════════════════════════════════════════════════════════╝
```

---

## What This Protocol Actually Does

**Shielded Pool Anchor** has two on-chain withdrawal mechanisms.

### `withdraw` — Ed25519 threshold attestation

A relayer submits a signed intent. The on-chain program:

1. Checks the intent has not expired (by slot number)
2. Verifies that threshold-of-N Ed25519 keys co-signed the intent hash
3. Checks the nullifier has not been used before (replay protection)
4. When an allowed-roots allowlist is configured, checks the submitted root is on it
5. Transfers SOL from the pool PDA to the recipient and fee to the relayer

The `commitment` and `merkle_root` fields are included in the signed hash but the program
performs no ZK proof verification for this path. The root check is an allowlist gate, not
a Merkle membership proof.

### `withdraw_zk` — Groth16 ZK-gated withdrawal

A relayer submits a Groth16/BN254 proof alongside the withdrawal. The on-chain program:

1. Performs expiry, denomination, fee, and nullifier checks (same as `withdraw`)
2. Checks the submitted root is in the admin-managed allowlist (fail-closed — empty list → rejected)
3. Recomputes `tx_hash` on-chain from the actual accounts and parameters, binding recipient,
   relayer, both PDAs, denomination, fee, chain_id, expiry_slot, and circuit_version to the proof
4. Verifies the Groth16 proof against the embedded `WITHDRAW_SOL_V1` verifying key using
   `alt_bn128_versioned_pairing` syscalls
5. On proof success, marks the nullifier used and settles funds

The proof confirms: the prover knows a note secret whose commitment is a leaf in the Merkle tree
rooted at `root`, the `nullifier_hash` is correct for that note, and `tx_hash` encodes the exact
withdrawal parameters submitted on-chain.

**What neither path provides:**

| Claim | Reality |
|---|---|
| Anonymous withdrawals | Recipient, amount, relayer visible in every tx for both paths. |
| Hidden amounts | Denomination is a plaintext parameter on-chain. |
| ZK as a privacy guarantee | `withdraw_zk` proves membership and binds parameters. It does not hide recipient, fee, or denomination. |
| Trustless operation | Root submitter and verifier committee are single-operator. A threshold of verifier keys can drain the pool via `withdraw`. |
| Decentralized | Single operator controls all keys in this alpha deployment. |
| Production-ready | Unaudited. Not suitable for real funds at any denomination. |
| Cross-chain bridge | `chain_id` prevents replay across deployments, not a bridge. |
| SPL token support | Native SOL only. |

---

## Trust Model

You are trusting the operator. Specifically:

- The **verifier committee** is controlled by a single party. A threshold of those keys can authorize any withdrawal from the pool, to any address, at any time. **Threshold attestation is not multi-party security in this alpha** — all verifier keys are held by one operator, so threshold=1-of-3 is no safer against operator misbehavior than threshold=1-of-1. Threshold only protects against external attackers who would need to compromise independently-held keys.
- The **admin authority** is a single keypair. It can pause the protocol, rotate verifiers, and change the threshold without any time-lock or multi-sig.
- The **upgrade authority** (`keys/upgrade_authority.json`) controls the program binary. A holder of this key can replace all protocol logic — including removing attestation and pause checks — without any on-chain delay. This is a more powerful role than the admin authority. See `docs/INCIDENT_RESPONSE.md` IR-4.
- There is no governance, no DAO, no timelocked operations, no fraud proofs.

This is appropriate for a controlled devnet alpha where the operator is testing protocol mechanics. It is not appropriate for handling funds you cannot afford to lose.

---

## Shared devnet alpha pool

This alpha uses **one shared Cirrus devnet alpha pool** rather than each tester spinning up
isolated local pools — a single program deployment, pool, note tree, and root allowlist. Please
test against the shared pool so deposits accumulate in one common set.

- **Use the shared 1 SOL devnet bucket.** The recommended (and currently exercised) denomination
  is 1 SOL of **devnet** test SOL. Do not use real funds or real wallet addresses.
- **Root submission is operator-managed.** Adding a Merkle root to the on-chain allowlist is an
  operator action. Testers do not submit roots; ask the operator if the root you need is not yet
  allowed.
- **Simulate-first.** The default target is simulation (`--simulate`) — a read-only preflight that
  broadcasts nothing and consumes no nullifier. Live send is a separate, explicit operator step.
- **Guided path.** The `@cirrusprotocol/devnet-alpha` `run` command and the in-repo planner
  (`scripts/ops/devnet_alpha_plan.ts`) print the ordered commands for this flow. See the repo
  README "Cirrus Protocol devnet alpha" section for the guided quickstart. For a short,
  command-first version using the `npm run alpha:*` aliases, see
  [`docs/DEVNET_ALPHA_TESTER_QUICKSTART.md`](DEVNET_ALPHA_TESTER_QUICKSTART.md).

### Check shared-pool status / readiness (read-only)

Before depositing or attempting a simulate, you can print the shared-pool profile and check
on-chain readiness with a **read-only** script. It requires **no wallet**, reads **no keypairs**,
sends **no transactions**, and never submits roots:

```bash
# Static profile only (no network):
npx ts-node --project tsconfig.json scripts/ops/shared_pool_status_devnet.ts --offline

# Read the on-chain verifier_config (read-only) and check a specific root:
npx ts-node --project tsconfig.json scripts/ops/shared_pool_status_devnet.ts \
  --expected-root <64-hex-root>
```

It prints the program, pool, config, and note-tree addresses and the default 1 SOL bucket. With
`--expected-root`, "readiness" means that root is already allow-listed for the `withdraw_zk
--simulate` flow. Root submission is **operator-managed**: if the root is not present, ask the
operator to submit it — testers do not submit roots. Devnet only, unaudited, not for real funds,
no privacy guarantee.

### Plan a shared-pool deposit (planner only)

To see the exact, ordered commands for depositing into the shared pool and then checking
readiness, use the deposit **planner**. It is pure/offline and prints commands only:

```bash
npx ts-node --project tsconfig.json scripts/ops/shared_pool_deposit_plan.ts \
  --secret-output <path-outside-the-repo>
```

The planner **does not** generate a secret, deposit, submit roots, or withdraw — it prints the
steps you run yourself: generate the note secret locally, optionally deposit the commitment,
check readiness, then assemble the simulate sequence. `--secret-output` must be **outside the
repository**. Root submission is **operator-managed**. Devnet only, unaudited, not for real funds,
no privacy guarantee.

For the full manual shared-pool deposit rehearsal — plan, generate the secret, optionally deposit,
derive the Merkle root, check readiness, and reach `withdraw_zk --simulate` readiness — see
`docs/SHARED_POOL_DEPOSIT_REHEARSAL.md`.

---

## Prerequisites

Before requesting alpha access, confirm you have:

- [ ] Read this document in full
- [ ] Read `docs/KNOWN_LIMITATIONS.md`
- [ ] Read `docs/ZK_ARTIFACTS.md` if testing the `withdraw_zk` Groth16 path
- [ ] Solana CLI installed (`solana --version` → 1.18+)
- [ ] Node.js 20+ installed
- [ ] A devnet wallet with airdropped SOL (no real funds)
- [ ] Understood that all your test transactions are publicly visible

---

## Environment Setup

### 1. Get the repository

```bash
git clone <repo_url> shielded_pool_anchor
cd shielded_pool_anchor
npm install
```

### 2. Set environment variables

These are required for all devnet commands. The demo and admin scripts read them at startup.

```bash
export ANCHOR_PROVIDER_URL=https://api.devnet.solana.com
export ANCHOR_WALLET=~/.config/solana/your-devnet-wallet.json
```

Add to your shell profile or prefix every command explicitly.

### 3. Verify program is deployed

```bash
solana program show E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq --url devnet
```

If the program is not deployed, contact the operator. Testers do not deploy.

### 4. Check pool balance

The pool must have sufficient SOL for withdrawals. The pool debit per withdrawal is exactly `intent.amount` lamports. Within that amount, `intent.fee` (minimum ~0.00112 SOL — the cost of creating the `NullifierMarker` account) goes to the relayer; the remainder (`amount - fee`) goes to the recipient.

```bash
# Pool PDA address — seeds: ["pool_state"], program: E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq
solana balance <POOL_PDA_ADDRESS> --url devnet
```

If the pool is empty, contact the operator. Testers do not fund the pool.

---

## Running a Test Withdrawal

### Smoke test (recommended first step)

```bash
npx ts-node scripts/private_alpha_demo.ts --reuse-state --use-payer-as-relayer --debug
```

This:
- Reuses the existing on-chain config (does not re-initialize)
- Uses your wallet as both payer and relayer (no separate airdrop needed)
- Generates a fresh random nullifier each run (no replay errors)
- Prints full debug output

Expected success output includes:
```
withdraw: chain_id verified
withdraw: attestation verified, signers=1, threshold=1
withdraw: settlement complete, amount=..., fee=..., slot=...
✓ Confirmed: <tx_signature>
```

### Multi-signer threshold test

If the alpha is configured with a 2-of-3 verifier set:

```bash
npx ts-node scripts/private_alpha_demo.ts --threshold 2 --verifiers 3 --reuse-state --debug
```

---

## Optional: simulate-only ZK withdrawal path

The standard tester flow above uses the simpler devnet-alpha demo path (`private_alpha_demo.ts`).
Technical testers who want to exercise the real-proof `withdraw_zk` path should start with
simulation only.

Simulation is a read-only preflight. It does not broadcast a transaction and does not consume
the nullifier. Do not run `--send` as part of basic tester onboarding.

This path requires several ZK artifacts that are not committed to this repository and is more
involved than the smoke test above. For a controlled devnet-alpha test session, get the current
`.wasm` and `.zkey` artifacts from the operator, or reproduce them using the toolchain and
provenance path in `docs/ZK_ARTIFACTS.md`. Before attempting it, read:

- `docs/ZK_ARTIFACTS.md` — artifact dependency manifest, provenance, and handling rules for
  `.wasm`, `.zkey`, proof, public input, witness, snapshot, and secret files.
- `docs/DEVNET_ALPHA_RUNBOOK.md` §2.8–§2.10 — the full operator procedure: diagnostics,
  snapshot and allowed-roots hygiene, witness export, and simulate-only withdrawal.

High-level simulate-only sequence:

1. Run devnet doctor and allowed-roots diagnostics to confirm the session is clean enough to proceed.
2. Confirm the expected Merkle root is CANONICAL — present in
   `note_tree_state.recent_roots` — using `scripts/ops/devnet_doctor.ts`.
   Since S12, `withdraw_zk` does not read `config.allowed_roots`, so
   `inspect_allowed_roots_devnet.ts` is not a readiness check for this path.
   The root becomes canonical automatically when the deposit confirms, and is
   evicted after 32 further deposits.
3. Store the note secret in a file outside the repository; do not paste secrets into shell history.
4. Export witness and circuit input material with `scripts/zk_prover_export_witness.ts --dry-run`
   first, then `--yes`.
5. Generate proof and public inputs externally using matching `.wasm` and `.zkey` artifacts
   (see `docs/ZK_ARTIFACTS.md`).
6. Run `scripts/ops/withdraw_zk_devnet.ts --simulate` with the generated proof and public inputs.
7. Treat `simulationOk: true` as a simulation result only — not a privacy guarantee, audit result,
   or production approval.

Live send (`--send`) is an operator action, not a basic tester onboarding step. It permanently
marks the nullifier on-chain and should only be attempted after simulation, manual diagnostics,
and explicit operator approval. See `docs/DEVNET_ALPHA_RUNBOOK.md` §2.10.

This path is devnet-alpha only and unaudited. Do not use real funds or real wallet addresses.

### Guided devnet-alpha planner (prototype)

`scripts/ops/devnet_alpha_plan.ts` is a guided command **planner**, not a runner. It helps you
produce the correct, ordered commands for the simulate-only `withdraw_zk` flow above, so you do
not have to assemble each step by hand.

It may perform two safe local prepare steps for you: verifying your local `.zkey`/`.wasm`
artifacts against the artifact manifest, and generating a fresh note secret + commitment (the
secret is written outside the repo and is never printed). For every other step — deposit, root
submission, witness export, proof generation, and simulate — it only **prints** the exact command
for you to run.

It does **not** submit roots, run a live withdrawal, run `withdraw_zk` with a live send, read
keypair contents, or print secrets. Root submission remains operator-managed, and the default
target remains simulate-only — the planner gets you to `--simulate`, it does not go past it.

The current artifact manifest records no `.wasm` hash, so the `.wasm` cannot be verified yet.
`--allow-unverified-wasm` must be passed explicitly to proceed, and the planner then reports the
wasm as **UNVERIFIED**. Run with `--dry-run` first to preview the planned steps without writing
anything.

---

## Verifying a Transaction

After a successful withdrawal, verify on Solana Explorer (devnet):

```
https://explorer.solana.com/tx/<SIGNATURE>?cluster=devnet
```

You will see:
- The recipient address (plaintext)
- The amount transferred (plaintext)
- The relayer address (plaintext)
- The Ed25519 precompile verification instructions
- The nullifier marker account created

This is all public. There is no privacy layer.

---

## What To Test

### Happy path

1. `npx ts-node scripts/private_alpha_demo.ts --reuse-state --use-payer-as-relayer --debug` passes
2. Transaction appears on Solana Explorer with correct amounts
3. Running the same command again produces a different nullifier and succeeds (fresh nullifier each run)

### Expected failure cases

These should fail and are not bugs:

| Test | Expected error | How to trigger |
|---|---|---|
| Replay same nullifier | `NullifierAlreadyUsed` | Submit identical intent twice (rare — demo generates fresh nullifier each run; use a fixed nullifier manually) |
| Expired intent | `SettlementExpired` | Use `--expiry-offset 1` so the slot window closes before submission |
| Wrong chain_id in intent | `InvalidChainId` | Modify demo to use `chain_id = 999` |
| Pool too low | `InsufficientPoolBalance` | Attempt a withdrawal for more than the pool's spendable balance; contact the operator to top up the pool |

### What NOT to test

- **Do not attempt to drain the pool.** The pool holds shared devnet funds. Withdrawals above pool balance fail with `InsufficientPoolBalance` — this is handled gracefully.
- **Do not call `initializeConfig` again.** The config PDA already exists. Attempting re-initialization will fail at the Anchor level with an account-already-initialized error.
- **Do not use `--rotate` on devnet.** `npx ts-node scripts/private_alpha_admin.ts --rotate` generates ephemeral verifier keys that are discarded when the script exits. If run on devnet, all subsequent withdrawals will fail until the operator recovers. If you need to test rotation behavior, run it against a local validator (`anchor test`).

---

## Monitoring Events

To watch protocol events in real time:

```bash
npx ts-node scripts/monitor_devnet.ts --verbose
```

This streams decoded events from the program:

- `WithdrawExecuted` — with recipient, amount, fee, signer count, slot (`withdraw` path)
- `ZkWithdrawExecuted` — with recipient, denomination, fee, nullifier hash, root, slot (`withdraw_zk` path)
- `NullifierConsumed` — nullifier bytes and slot
- `VerifierConfigUpdated` — admin rotation/threshold changes
- `ProtocolPaused` / `ProtocolUnpaused` — admin actions

All event data is plaintext. Recipient addresses and amounts are visible to anyone monitoring the program's logs.

---

## Checking Protocol State

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=~/.config/solana/your-devnet-wallet.json \
npx ts-node scripts/private_alpha_admin.ts --print
```

Expected output format:

```
Admin       <admin_pubkey>
Threshold   1
Paused      false
Chain ID    1
Verifiers   1
  [0]       <verifier_pubkey>
```

If `Paused: true`, all withdrawals will fail with `Paused`. Contact the operator.

---

## Known Limitations Relevant to Testers

| Limitation | Impact |
|---|---|
| Single operator controls verifiers | Any threshold of verifier keys can authorize arbitrary withdrawals |
| No admin transfer mechanism | If operator loses `admin_authority` keypair, protocol cannot be modified |
| `--test-withdraw` has a silent restore failure path | If the restore step fails, devnet is left with a dead verifier key (see `docs/KNOWN_LIMITATIONS.md`) |
| Devnet resets periodically | All on-chain state is destroyed; operator must redeploy |
| Raw lamport transfers bypass deposit accounting | A `deposit` instruction exists for protocolized pool funding. Raw `SystemProgram.transfer` still adds spendable lamports but bypasses `pool_state.total_deposits` tracking and `DepositReceived` events. |
| `commitment` is not proof-verified (`withdraw` path) | In the `withdraw` path, `commitment` exists in the intent struct and is included in the signed hash, but the on-chain program performs no ZK proof verification of its content. In the `withdraw_zk` path, the Groth16 proof does verify that the commitment is a leaf in the Merkle tree. |
| `merkle_root` is an allowlist gate for `withdraw`; a canonical, program-computed value for `withdraw_zk` | In the `withdraw` path, `merkle_root` is included in the signed intent hash. When `config.allowed_roots` is non-empty, the program checks the root is in the admin-managed allowlist — this is an allowlist gate, not a membership proof. **That half is unchanged.** In the `withdraw_zk` path, S12 removed the allowlist check entirely: `root` must appear in the program-maintained 32-entry `recent_roots` ring, every entry of which the program computed itself from the commitment sequence `deposit_note` admitted. The Groth16 proof additionally proves the prover's note is a leaf under that root. |
| `commitment` is value-bound at deposit (`deposit_note`) | S12 made `DEPOSIT_NOTE_BIND_V1` mandatory: a commitment is admitted only with a proof that it opens to the denomination actually paid. Before S12 the two `deposit_note` arguments were unrelated, so a depositor could pay a small denomination and insert a note redeemable for a large one. This closure is subject to Groth16 soundness and the relation's **non-production** Phase 2 setup trust — see `docs/DEPOSIT_NOTE_BIND_V1.md`. |
| The committee cannot cross the note-backing floor | A threshold-attested non-ZK `withdraw` is rejected with `CustodyFloorViolation` if it would take the spendable pool below `pool_state.note_backed_lamports`. The committee retains unconstrained custody over everything above that floor. |
| Devnet slot timing varies | `SettlementExpired` may occur during congestion even with large expiry offsets |

See `docs/KNOWN_LIMITATIONS.md` for the complete list.

---

## Reporting Issues

When reporting a bug or unexpected behavior, include:

1. **Exact command run** (with all flags)
2. **Transaction signature** (if a transaction was submitted)
3. **Program logs** (from Explorer or `--debug` output)
4. **Error code** (numeric, e.g., `6012` for `AttestationFailed`)
5. **Output of `npx ts-node scripts/private_alpha_admin.ts --print`** (current protocol state)
6. **Output of `solana balance <POOL_PDA> --url devnet`** (pool balance)

**Error codes (stable identifiers):**

| Code | Name | Meaning |
|---|---|---|
| 6000 | Paused | Protocol paused by admin |
| 6001 | InvalidChainId | Intent chain_id ≠ config chain_id |
| 6002 | SettlementExpired | Current slot past intent expiry_slot |
| 6003 | InvalidAmount | Amount is zero |
| 6004 | InvalidFee | Fee exceeds amount |
| 6005 | FeeTooLow | Fee below nullifier marker rent (~0.00112 SOL) |
| 6006 | InsufficientPoolBalance | Pool lacks sufficient SOL |
| 6007 | NullifierAlreadyUsed | Replay attempt |
| 6012 | AttestationFailed | Signature check failed (wrong key, wrong message, threshold not met) |
| 6013 | UnauthorizedAdmin | Non-admin called admin-only instruction |

---

## What This Alpha Is NOT

This is not a mixer. This is not a privacy tool. This is not a production system. This is not a trustless protocol.

The `withdraw_zk` path runs a real Groth16/BN254 verifier on-chain and proves note ownership
and Merkle membership. The proof does not hide the recipient, relayer, fee, or denomination —
those are plaintext in every transaction. Real privacy also requires anonymity set size,
denomination discipline, relayer behavior, and operational setup that this devnet alpha does not provide.

This is a mechanical test of an intent-based settlement design with Ed25519 threshold attestation
(`withdraw`) and ZK-gated withdrawal (`withdraw_zk`), running on Solana devnet with a single
operator controlling all privileged roles.

If you are testing under the assumption that this provides anonymity, financial privacy, or censorship resistance — it does not.

---

## Quick Reference

```bash
# Check program is deployed
solana program show E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq --url devnet

# Check protocol config
npx ts-node scripts/private_alpha_admin.ts --print

# Run smoke test withdrawal
npx ts-node scripts/private_alpha_demo.ts --reuse-state --use-payer-as-relayer --debug

# Watch events in real time
npx ts-node scripts/monitor_devnet.ts --verbose

# Run full local test suite (does not touch devnet)
anchor run test_all
```

---

## Contact

For access, pool funding requests, or bug reports, contact the operator through the designated channel for this alpha.

This is a Cirrus Protocol **devnet** alpha. Everything here uses test SOL on Solana devnet — never use real funds or real wallet addresses, and treat no result as a privacy, audit, or production guarantee.
