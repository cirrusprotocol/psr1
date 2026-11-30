# Devnet Upgrade Runbook: Legacy → Current Account Layout

> **Scope:** One-time procedure for upgrading from the v1.6.3 binary to any binary that includes
> `migratePool` / `migrateConfig` and the updated `PoolState` / `VerifierConfig` account layouts.
> Run this after deploying the migration-capable binary and before resuming any protocol operations.
>
> **Network:** Solana devnet only. `migrate_devnet.ts` hard-aborts if `ANCHOR_PROVIDER_URL`
> contains `mainnet`.

---

## 0. Do Not (before migration is complete)

- **Do not call `--add-root` / `--remove-root`** until the Config PDA is on the current 699-byte
  layout. The `add_allowed_root` and `remove_allowed_root` instructions target the `allowed_roots`
  vec, which does not exist in the legacy 311-byte or previous 667-byte layout. The transaction will fail.
- **Do not run the withdraw smoke test** until both PDAs are migrated. The legacy 17-byte pool
  has no `authority` field; the program cannot execute withdrawals against it.
- **Do not skip the dry run.** Run `--dry-run` first and confirm both accounts appear in the
  output before sending live transactions.

---

## 1. Pre-upgrade Checks

Confirm the live devnet state shows legacy layouts before touching anything:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/devnet_doctor.ts --no-color
```

These two lines must appear before proceeding:

```
[FAIL] Pool PDA uses legacy 17-byte layout
[FAIL] Config PDA uses legacy 311-byte layout
```

Also confirm from the Observed State section:

- `Admin authority` matches the pubkey of `keys/admin.json` (the wallet that will sign the
  migration transactions)
- `keys/attester.json` is on disk, or note the attester pubkey to pass via `--attester <base58>`
- Admin wallet has devnet SOL: `solana balance --url devnet`
- `keys/upgrade_authority.json` is present

---

## 2. Build

```bash
anchor build
```

`declare_id!` in `src/lib.rs` and `Anchor.toml [programs.localnet]` both contain
`E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq`, matching the deployed devnet keypair.
`--ignore-keys` is no longer needed and must not be used as a workaround for
program-ID mismatch.

Expected artifacts after build:

- `target/deploy/shielded_pool_anchor.so`
- `target/idl/shielded_pool_anchor.json`

---

## 3. Deploy

```bash
bash scripts/deploy_devnet.sh
```

Type `DEPLOY TO DEVNET` when prompted. After the script completes, run its printed post-deploy
steps 1 and 2: dump the on-chain binary and compare SHA-256 hashes. Do not proceed to the IDL
upgrade or migration until the hash matches your local build.

The program ID remains `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq`. Existing PDAs
(`pool_state`, `verifier_config`) are untouched by the binary upgrade and remain at their legacy
sizes until §4.

### 3a. Upgrade the on-chain IDL

> **`deploy_devnet.sh` upgrades the binary only.** The on-chain IDL metadata account (queried by
> `anchor idl fetch`) is a separate on-chain artifact that is not updated by the deploy script. If
> this step is skipped after a binary upgrade, `anchor idl fetch` will return the pre-upgrade
> instruction set — operators verifying the deployment via `anchor idl fetch` would see a stale
> view and could be misled about which instructions are live.
>
> In the 2026-06-01 devnet audit, the on-chain IDL was confirmed stale relative to the current
> repo, and the failed `init_note_tree` attempt with `InstructionFallbackNotFound` strongly
> indicated that the deployed binary was also not reconciled with the current repo. Running this
> step after every binary upgrade prevents the on-chain IDL from lagging behind the deployed
> binary.

**Preconditions before running the IDL upgrade command:**

1. The binary has been deployed via `bash scripts/deploy_devnet.sh` and the confirmation prompt answered.
2. The SHA-256 hash of the deployed binary matches the local build (step 1 of the post-deploy output printed by `deploy_devnet.sh`). Do not proceed if the hash does not match.

The upgrade authority keypair path is `keys/upgrade_authority.json`, as documented by `scripts/deploy_devnet.sh` via `UPGRADE_AUTH_KEYPAIR="keys/upgrade_authority.json"` and by §1 of this runbook. Verify the keypair pubkey matches the on-chain upgrade authority before running:

```bash
# read-only precheck — safe to run now
solana-keygen pubkey keys/upgrade_authority.json
# output must be: GdiRFMEZs9Tpt3sbTEgg5o1x1aPVC4fy236S64mNrpax
```

```bash
# DO NOT RUN YET — binary hash verification (precondition 2 above) must pass first
anchor idl upgrade E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq \
  --filepath target/idl/shielded_pool_anchor.json \
  --provider.cluster https://api.devnet.solana.com \
  --provider.wallet keys/upgrade_authority.json
```

After the IDL upgrade, verify it was applied:

```bash
# read-only
anchor idl fetch E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq \
  --provider.cluster https://api.devnet.solana.com
```

The fetched IDL must include all instructions from `target/idl/shielded_pool_anchor.json`, including `init_note_tree` and `deposit_note`. Only after both the binary hash (§3 post-deploy step 1) and the on-chain IDL fetch are confirmed current should you proceed to §4.

Once §3 and §3a are complete and verified, it becomes safe to run `init_note_tree_devnet.ts --dry-run` (no transaction sent). Do not run `init_note_tree_devnet.ts --yes` without explicit human approval — complete §4 migration first and confirm with `devnet_doctor` before retrying.

---

## 3b. S12 combined activation — READ BEFORE MIGRATING

**CLASSIFICATION: DEVNET ONLY — NOT A PRODUCTION MIGRATION MODEL.**

S12 activates three things as ONE combined state change: the program-maintained canonical
note tree and root ring, the mandatory `DEPOSIT_NOTE_BIND_V1` deposit proof, and the
conservative note-backing floor `B`. **There is no separately activatable tree-only or
floor-only deployment**, and none may be created.

The reason is a real solvency window, not tidiness. `migrate_pool` writes
`note_backed_lamports = 0`. That zero is sound **only** in the same paused instant as an
empty canonical note epoch. Any successful `deposit_note` between a tree-only activation
and a later floor migration would create a canonical liability that the zero write then
erases, after which the committee could withdraw the value backing those notes and a later
`withdraw_zk` could underflow the counter. The reverse order is not safe either: a binary
carrying the canonical tree but not the deposit proof would admit unbound leaves into the
new epoch, which is precisely what the migration exists to prevent.

**The program enforces the pause on BOTH migrations** — `migrate_note_tree` and
`migrate_pool` each require `config.paused` and reject with `NotPaused` before any
mutation. `scripts/ops/migrate_devnet.ts` additionally performs a pause preflight and
aborts before sending anything, and executes the two migrations in the pinned
tree-then-pool order.

Ordering and pausing are therefore enforced, not left to operator discipline. What
remains operator discipline is the surrounding sequence: the snapshot, the cutoff
record, the verification pass, the reconciliation ledger, and the decision to unpause.

### The pinned sequence

```
1. PAUSE
     update_verifier_config(paused = true)
     Confirm no deposit and no withdrawal can execute.

2. PIN the pre-reset snapshot and cutoff
     Finalized NoteDeposited event sequence with totals, old leaf_count,
     old note_tree PDA, old tree_depth, and the pre-reset current_root as
     reconstructed off-chain.

3. DEPLOY the combined binary
     canonical tree + root ring, mandatory DEPOSIT_NOTE_BIND_V1, floor B.

4. MIGRATE the note tree, STILL PAUSED
     migrate_note_tree: resize 24 -> 1721, leaf_count = 0,
     frontier = EMPTY_SUBTREES, ring zeroed, current_root = EMPTY_SUBTREES[20].

5. MIGRATE the pool in the SAME paused activation
     migrate_pool: resize 57 -> 65, note_backed_lamports = 0.

6. VERIFY on-chain, still paused (see §5).

7. ESTABLISH the new indexer epoch
     Record the migrate_note_tree signature and finalized slot as the cutoff.
     Configure every indexer rebuild to EXCLUDE pre-cutoff events.

8. RECONCILE old notes (see below).

9. UNPAUSE only after every check in step 6 passes.
```

**No deposit or withdrawal may occur between steps 4 and 5.** The pause spans steps 1–9.

### Required record before unpause — all mandatory

| Item | Requirement |
|---|---|
| Finalized cutoff | The `migrate_note_tree` transaction signature and its finalized slot |
| Pre-reset event snapshot | A finalized, complete `NoteDeposited` sequence with totals, captured before step 4 |
| Old tree identity | Old `note_tree` PDA, old `tree_depth`, and the pre-reset `current_root` as reconstructed off-chain |
| Old leaf count | The exact pre-reset `leaf_count` |
| Old-note reconciliation evidence | Every old commitment, its denomination, and its disposition |
| Prior nullifier status | For each old note, whether its nullifier was already consumed by `withdraw_zk` or `private_claim` |
| Reimbursement / disposition record | Payee basis, reimbursement transaction signature, and final disposition per old note |
| New epoch boundary | Every indexer rebuild configured to exclude pre-cutoff events |
| Leaf-index rule | New leaf index zero belongs only to the new epoch; old and new `NoteDeposited` events both begin at index zero and must NEVER be replayed into one sequence |

If any of these cannot be produced, the correct response is a **new program or tree PDA
epoch**, not an in-place reset.

### What the reset does and does not preserve

`migrate_note_tree` starts an EMPTY epoch. Pre-reset notes are **not** carried across, and
this procedure makes **no claim of trustless preservation** of them. Old bearer-note
semantics are terminated for this devnet epoch; disposition is reconciled off-chain against
the pinned snapshot, and reimbursement comes from committee-custodied liquidity.

Off-chain reconstruction from a complete `NoteDeposited` sequence is technically possible
and is what the indexer does, but it is **not an authenticated on-chain migration source**:
the program cannot inspect historical logs, and accepting an operator-supplied frontier
would restore exactly the trust boundary S12 removes. That is why an empty epoch was chosen
over importing a frontier.

---

## 4. Migrate PDAs

Run immediately after the binary is deployed and hash-verified. Do not perform any other protocol
operations between deploy and migration.

### 4.1 Dry run

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
  npx ts-node scripts/ops/migrate_devnet.ts \
  --attester <attester_pubkey_base58> \
  --dry-run
```

Confirm the output shows both accounts:

```
[DRY RUN] No transactions will be sent.

Pool PDA:      17 bytes  (legacy=17, current=57)
DRY RUN: would call migratePool(authority=<admin_pubkey>)

Config PDA:    311 bytes  (legacy=311, prev=667, current=699)
DRY RUN: would call migrateConfig(attester=<attester_pubkey>)

Dry run complete — 0 transactions sent.
```

If the dry run shows `already at current layout — skipping` (pool) or
`canonical Borsh layout — skipping` (config) for either account, that account has
already been migrated. Proceed; the live run will skip it safely.

### 4.2 Live migration

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
  npx ts-node scripts/ops/migrate_devnet.ts \
  --attester <attester_pubkey_base58>
```

Expected output:

```
Pool PDA:      migrated 17 → 57 bytes
migratePool tx: <signature>

Config PDA:    migrated 311 → 699 bytes
migrateConfig tx: <signature>

Migration complete.
```

Save both transaction signatures for your records.

`migrate_devnet.ts` is idempotent. If the pool is already at the current size it prints
`already at current layout — skipping`; if the config is already canonical it prints
`canonical Borsh layout — skipping`. No transaction is sent for a skipped account.
Re-running after a partial failure is safe.

If the Config PDA is already at the previous 667-byte layout (an intermediate state
from an earlier migration run), `migrate_devnet.ts` will migrate it to the current
699-byte layout by calling `migrateConfig` with the same attester. The dry-run output
will show `667 bytes  (legacy=311, prev=667, current=699)` for this case.

**Authority notes:**

- `migratePool` sets `PoolState.authority` to the admin wallet pubkey (`ANCHOR_WALLET`). Use
  `keys/admin.json` — the same wallet that holds `admin_authority` in the config. The script
  defaults to this automatically.
- `migrateConfig` sets `VerifierConfig.attester_pubkey` to the value provided via `--attester`.
  Use the intended long-term attester key. This field cannot be updated without another migration.
- `migrateConfig` sets `VerifierConfig.root_submitter_authority` to `admin_authority` (the signer
  wallet). This preserves existing behavior after migration. Use `setRootSubmitterAuthority` after
  migration if you want a dedicated hot key for root submission.

---

## 5. Verify Migration

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/devnet_doctor.ts --no-color
```

The two layout FAILs must be gone. Expected passing lines:

```
[PASS] Pool PDA discriminator matches PoolState (current layout)
[PASS] Config PDA discriminator matches VerifierConfig (current layout)
```

### S12 verification — STILL PAUSED, before unpause

Every item must hold before step 9:

| Check | Expected |
|---|---|
| `note_tree_state` account size | 1721 bytes |
| `pool_state` account size | 65 bytes |
| `leaf_count` | 0 |
| `recent_roots` | all 32 entries zero |
| `recent_roots_index` | 0 |
| `current_root` | `08309ccafe9e331e3fc326a38fd73b32814d59314dde4a71ed629bd5e9067a25` (EMPTY_SUBTREES[20]) |
| `note_backed_lamports` (`B`) | 0 |
| `tree_depth` | 20 (preserved across the reset) |

Then, still paused, confirm the two negative behaviours directly:

- a deposit carrying **no** proof is rejected — the pre-S12 48-byte payload fails closed at
  deserialization;
- a deposit carrying a **wrong-denomination** proof is rejected with `InvalidProof`.

Only after all of the above passes, and the §3b reconciliation record is complete, unpause.

The Observed State section must show:

```
Pool layout         current
Config layout       current
Attester pubkey     <your_attester_pubkey>
Allowed roots       0
```

devnet_doctor exits **0** after a clean migration. The two pre-existing WARNs (upgrade-authority
not parsed, pool balance low) do not affect the exit code — the output reads
`PASSED with 2 warning(s)`. Do not proceed to §6 or §7 while any layout FAIL is present.

---

## 6. Root Add/Remove Smoke Test

Only run this section after §5 passes.

```bash
# Generate a random test root
TEST_ROOT=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
echo "Test root: $TEST_ROOT"

# Add the root
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
  npx ts-node scripts/private_alpha_admin.ts --add-root $TEST_ROOT

# Confirm Allowed roots: 1
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/devnet_doctor.ts --no-color
# Look for: Allowed roots       1

# Remove the root
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
  npx ts-node scripts/private_alpha_admin.ts --remove-root $TEST_ROOT

# Confirm Allowed roots: 0
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/devnet_doctor.ts --no-color
# Look for: Allowed roots       0
```

---

## 7. Withdraw Smoke Test

Standard smoke test from `docs/DEVNET_ALPHA_RUNBOOK.md §4`. Run the dry run first:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
  npx ts-node scripts/private_alpha_demo.ts \
  --reuse-state \
  --use-payer-as-relayer \
  --verifier-keypair keys/committee_keys/verifier_1.json \
  --dry-run \
  --debug
```

Expected: simulation passes, `DRY RUN: no transaction sent`. Once the dry run passes, send the live withdraw:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
  npx ts-node scripts/private_alpha_demo.ts \
  --reuse-state \
  --use-payer-as-relayer \
  --verifier-keypair keys/committee_keys/verifier_1.json \
  --confirm-live-withdraw \
  --debug
```

Successful live output includes:

```
withdraw: chain_id verified
withdraw: attestation verified, signers=1, threshold=1
withdraw: settlement complete, amount=..., fee=..., slot=...
✓ Confirmed: <tx_sig>
```

---

## 8. Rollback and Recovery

**Source rollback is not state rollback.** The general statement "rollback = redeploy the
old binary" is wrong and must not be used. The boundary depends on what state has already
been written:

| Situation | Rollback boundary |
|---|---|
| **Before any post-migration state write**, deployment still paused | A paused binary rollback **may** be possible, but only if state compatibility is **explicitly proven** for both resized accounts. The appended fields sit after byte-stable prefixes, so a prior binary deserializes `leaf_count`/`tree_depth`/`bump` and `authority`/`total_deposits`/`total_withdrawals`/`bump` correctly — but neither account is shrinkable in place, the additional rent stays committed, and the compatibility proof must be produced, not assumed |
| **After any canonical `deposit_note`** | Old-binary redeploy alone is **NOT** safe. The prior binary cannot interpret the frontier or ring, and the admitted leaves have no unbound-deposit equivalent |
| **After any `withdraw_zk`** | Not safe. `B` and the ring have advanced |
| **After any committee `withdraw`** | Not safe. Pool lamports have moved under a floor the old binary does not enforce |
| **After any `private_claim`** affecting the relevant state assumptions | Not safe. A nullifier is consumed while `B` is unchanged |
| **After any reimbursement or new-epoch mutation** | Not safe. A reimbursed old note could become redeemable again under a rolled-back binary |

**Required in every case after post-migration writes: a forward fix, or an explicit state
migration and reconciliation plan.** A Git revert and an old-binary redeploy are neither.

Rolling back at any point re-exposes findings A1, A1-R1 and A2 **simultaneously**, against
state the new binary has already written.

**Migration is one-way.** There is no `migrate_back` instruction. The in-place account resize
and byte overwrite cannot be reversed on-chain without closing and re-initializing both PDAs,
which destroys all nullifier state and constitutes a full protocol reset.

| Scenario                                               | Action                                                                                                                                                                       |
| ------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `migratePool` succeeded, `migrateConfig` failed        | Re-run `migrate_devnet.ts`. Pool is skipped (`already at current layout`); config retries.                                                                                   |
| Either fails with `UnauthorizedAdmin (6009)`           | `ANCHOR_WALLET` is not the `admin_authority` wallet. Set `ANCHOR_WALLET=keys/admin.json`.                                                                                    |
| Either returns `AlreadyMigrated (6024)`                | That account is already at the current layout. No action needed; re-run to migrate the other if necessary.                                                                   |
| Either returns `UnexpectedAccountSize (6025)`          | Account is neither the expected legacy nor current size. Run `devnet_doctor` and inspect the raw account size. Manual investigation required.                                |
| Binary deploy needs to be rolled back before migration | Redeploy the previous `.so` with `bash scripts/deploy_devnet.sh` after rebuilding from the prior git tag. PDAs remain at legacy size and are unaffected.                     |
| Binary needs to be rolled back after migration         | See the state-aware boundary below. "Redeploy the old binary" is NOT a general rollback.                                                                                     |
| Binary deploy interrupted mid-upgrade                  | Re-run `bash scripts/deploy_devnet.sh`. Anchor resumes the multi-transaction buffer-write from where it stopped.                                                             |
