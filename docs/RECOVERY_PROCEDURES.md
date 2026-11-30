# Recovery Procedures

> This document covers recovery procedures that are actually possible given the current implementation. Where recovery is not possible, this is stated explicitly.

---

## R1: Stale Verifier Config (Attestation Fails After Rotation)

**Symptom:** All withdrawal transactions fail with `AttestationFailed`. This persists across multiple attempts with freshly signed intents.

**Diagnosis:**
```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
```
Check that the `verifierPubkeys` shown match the keys you are using to sign attestations. If they do not match (e.g., keys from a previous ephemeral rotation are listed), the config is stale.

**Recovery:** The `admin_authority` wallet must be available.

Call `updateVerifierConfig` with the correct persistent verifier pubkeys. This can be done via:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --rotate --threshold 1 --verifiers 1 --confirm-ephemeral
```

> **Warning:** `--rotate` generates *new ephemeral keys* and rotates to those. Do not use this for real recovery — it replaces one broken verifier set with another temporary one.

For actual recovery, call `updateVerifierConfig` programmatically with your persistent verifier keypair public key. Example:

```typescript
import * as anchor from "@anchor-lang/core";
import { PublicKey } from "@solana/web3.js";

const provider = anchor.AnchorProvider.env();
anchor.setProvider(provider);
const program = anchor.workspace.ShieldedPoolAnchor as any;

const [configPda] = PublicKey.findProgramAddressSync(
  [Buffer.from("verifier_config")],
  program.programId,
);

await program.methods
  .updateVerifierConfig(
    1,                                    // threshold
    [new PublicKey("YOUR_VERIFIER_KEY")], // persistent verifier pubkey
    false,                                // paused
  )
  .accounts({
    admin: provider.wallet.publicKey,
    config: configPda,
  })
  .rpc();
```

Run with `ANCHOR_PROVIDER_URL` and `ANCHOR_WALLET` set to the `admin_authority` wallet.

**No recovery if:** The `admin_authority` keypair is lost. There is no on-chain mechanism to change admin_authority.

---

## R2: Protocol Paused

**Symptom:** All withdrawal transactions fail with `Paused`.

**Diagnosis:**
```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
# paused field shows: true
```

**Recovery:** The `admin_authority` wallet must be available.

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --unpause
```

This calls `updateVerifierConfig` with the current verifier set, current threshold, and `paused = false`.

**No recovery if:** The `admin_authority` keypair is lost.

---

## R3: Insufficient Pool Balance

**Symptom:** Withdrawal transactions fail with `InsufficientPoolBalance`.

**Diagnosis:**
```bash
solana balance <POOL_PDA> --url devnet
```

The pool PDA balance must be ≥ `intent.amount`. The pool PDA address is:
```
PDA derived from seeds [b"pool_state"] and program ID E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq
```

You can find the exact address from demo output (`Pool PDA` field) or derive it:
```bash
# In TypeScript
const [poolPda] = PublicKey.findProgramAddressSync(
  [Buffer.from("pool_state")],
  new PublicKey("E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq"),
);
```

**Recovery:** Transfer SOL to the pool PDA. No permission check restricts who can fund the pool.

```bash
solana transfer <POOL_PDA_ADDRESS> <AMOUNT_SOL> \
  --url devnet \
  --allow-unfunded-recipient \
  --keypair keys/admin.json
```

No on-chain instruction is needed. A raw SOL transfer is sufficient.

---

## R3b: Committee Withdrawal Blocked by the Note-Backing Floor (S12)

**Symptom:** A threshold-attested non-ZK `withdraw` fails with
`CustodyFloorViolation` (error 6047) even though the pool balance visibly exceeds
the requested amount.

**This is the floor working, not a fault.** Since S12 the committee may withdraw
only down to `pool_state.note_backed_lamports` (`B`), the lamports backing
outstanding canonical notes.

**Diagnosis:**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/devnet_doctor.ts --no-color
```

Read `note_backed_lamports (B)` and the pool vault balance. The maximum
committee-withdrawable amount is:

```
pool_spendable  =  pool_lamports − rent_exempt_minimum(PoolState::LEN)
max_withdrawal  =  pool_spendable − B
```

**Resolution paths, in order of preference:**

1. **Withdraw less.** Request at most `max_withdrawal`. This is the intended path.
2. **Wait for redemptions.** Each successful `withdraw_zk` decrements `B` by the
   note's denomination, releasing that much to the committee.
3. **Add non-note-backed liquidity.** A plain `deposit` or a raw transfer raises
   the spendable pool without raising `B`.

**What is NOT a resolution:** there is no instruction to lower `B` directly, and
none is planned. `B` is deliberately not operator-adjustable — an adjustable floor
would be bypassable by configuration rather than by cryptography, which is the
shape of the defect S12 repaired.

**If `B` exceeds what is genuinely redeemable**, that is expected
over-reservation, not corruption. `B` is a conservative upper bound: notes
extinguished through `private_claim`, duplicate commitments, and two notes sharing
one secret all leave `B` above true liability, permanently. See
`KNOWN_LIMITATIONS.md`. Over-reservation is solvency-safe; do not attempt to
"correct" it.

**Escalate only if** `B` exceeds `total_deposits`, which would indicate counter
corruption rather than over-reservation.

---

## R3c: Canonical Root Not Accepted by `withdraw_zk` (S12)

**Symptom:** `withdraw_zk` fails with `NoteTreeRootUnknown` (6045) or
`NoteTreeNotInitialized` (6046).

**Since S12, `add_allowed_root` cannot fix this.** `withdraw_zk` does not read
`config.allowed_roots`. A root is accepted only if the program itself computed it
into the 32-entry `note_tree_state.recent_roots` ring.

| Error | Meaning | Resolution |
|---|---|---|
| `NoteTreeNotInitialized` (6046) | `leaf_count == 0` — the tree has accepted no deposit in this epoch | Expected before the first canonical deposit. Deposit first. |
| `NoteTreeRootUnknown` (6045) | The root is not in the ring | Either the deposit has not confirmed, or the root was **evicted** by 32 later deposits |

**Diagnosis:** run `devnet_doctor.ts` and compare the proof's root against the
ring contents.

**Resolution for eviction:** re-export the witness against a root still inside the
32-entry window and regenerate the proof. This requires the note secret to still
be available. There is no operator action that can re-admit an evicted root, and
`add_allowed_root` has no effect on this path.

---

## R4: Accidental Rotation to Ephemeral Key (`--test-withdraw`)

**Symptom:** After running `npx ts-node scripts/private_alpha_admin.ts --test-withdraw`, withdrawals fail with `AttestationFailed`. The script output may include: `Restore skipped (original keys may be ephemeral)`.

**Diagnosis:**
```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
```
The `verifierPubkeys` list will show a key that does not match any keypair you have on disk.

**Recovery:** Same as R1. Use `updateVerifierConfig` directly with your known persistent verifier key. The ephemeral key from `--test-withdraw` is gone — you cannot use it to sign anything. You only need the `admin_authority` wallet to perform the rotation.

---

## R5: Wrong Expiry Slot (`SettlementExpired`)

**Symptom:** A freshly-signed intent fails with `SettlementExpired` on first submission.

**Cause:** The expiry slot passed between when the handshake hash was signed and when the transaction landed.

**Recovery:** There is no recovery for the signed intent. A new intent must be built with a later expiry slot, and the verifier must sign the new handshake hash.

Prevention: Use `--expiry-offset 500` (or higher) in the demo to give more window. On devnet, 500 slots is approximately 200 seconds.

---

## R6: Stale IDL After Rebuild

**Symptom:** TypeScript scripts fail with argument count mismatches or "unknown instruction" errors after an `anchor build`.

**Cause:** The TypeScript scripts use the IDL from `target/idl/shielded_pool_anchor.json`. If the Rust instruction signatures changed and the IDL was not updated (e.g., using a cached build), the TypeScript layer operates with wrong argument expectations.

**Recovery:**

```bash
anchor build   # regenerates IDL
```

Then re-run the failing script. If using a deployed devnet program, the deployed program and the IDL must match. If you deployed a new program binary, the IDL on disk must match that binary.

---

## Post-S12 Rollback Boundary

**Source rollback is not state rollback.** After the S12 activation, redeploying
the previous binary is NOT a general recovery action, because that binary cannot
interpret the canonical frontier, the root ring, or the backing floor.

| State already written | Old-binary redeploy |
|---|---|
| None; still paused, immediately post-migration | **Possibly** safe, but only with an explicit, produced proof of state compatibility for both resized accounts. Neither account is shrinkable in place and the extra rent stays committed |
| Any canonical `deposit_note` | **NOT safe** — admitted leaves have no unbound-deposit equivalent |
| Any `withdraw_zk` | **NOT safe** — `B` and the ring have advanced |
| Any committee `withdraw` | **NOT safe** — lamports moved under a floor the old binary does not enforce |
| Any `private_claim` | **NOT safe** — a nullifier is consumed while `B` is unchanged |
| Any reimbursement or new-epoch mutation | **NOT safe** — a reimbursed old note could become redeemable again |

Rolling back re-exposes findings A1, A1-R1 and A2 **simultaneously**, against
state the new binary has already written.

**Required after any post-migration write: a forward fix, or an explicit state
migration and reconciliation plan.** A Git revert plus an old-binary redeploy is
neither. See `DEVNET_UPGRADE_RUNBOOK.md` §8.

---

## Non-Recoverable Situations

The following situations have no recovery path within the current implementation:

### Lost `admin_authority` keypair

If the wallet used to call `initializeConfig` is lost, the following becomes permanently impossible:
- Rotating the verifier set
- Updating the threshold
- Pausing or unpausing the protocol

The protocol remains functional for withdrawals as long as the current verifier set is operational. But it cannot be administratively modified.

A program upgrade (requiring the upgrade authority keypair) could add a new admin transfer instruction, but this is not currently implemented.

### Wrong `chain_id` at initialization

If the config PDA was initialized with the wrong `chain_id` (any value other than what intent builders use), all withdrawals fail with `InvalidChainId`. The `chain_id` field cannot be updated after initialization.

Recovery requires destroying the config PDA and re-initializing, which is not possible without a program upgrade or a redeployment from scratch.

### Pool SOL locked with no verifier key

If the `admin_authority` keypair is lost AND the current verifier set keys are also lost, pool SOL is inaccessible. There is no emergency drain instruction. The SOL cannot be recovered without a program upgrade.

### Lost upgrade authority keypair

If `keys/upgrade_authority.json` is lost, the program binary is effectively frozen — no further upgrades or patches are possible. The protocol continues to function normally for withdrawals as long as the current verifier set and admin authority are intact. This is a loss of operational capability, not a security incident, unless the existing binary contains an exploitable bug.

There is no recovery path for a lost upgrade authority key. The program remains deployed and operational under its current binary.

### Compromised upgrade authority keypair

A holder of the upgrade authority key can deploy a replacement binary that removes any on-chain control — attestation checks, pause checks, nullifier replay protection. This is the highest blast-radius single-key failure in the system.

See `docs/INCIDENT_RESPONSE.md` IR-4 for the complete compromise response procedure, including binary verification commands, immediate containment steps, and recovery scenarios.

### Devnet ledger reset

Solana devnet periodically resets its ledger. When this happens, all on-chain state (pool_state PDA, verifier_config PDA, all nullifier_marker PDAs) is destroyed. The deployed program also disappears. A full redeploy and re-initialization is required.
