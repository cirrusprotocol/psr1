# Incident Response Runbook

> **Scope:** This runbook covers the three most likely failure scenarios for
> the Shielded Pool Devnet Alpha. It is grounded in the current implementation
> and current trust model. Recovery steps that are not possible given the
> existing on-chain program are marked explicitly as **NOT POSSIBLE**.
>
> **Tone:** Fail-closed. When in doubt, pause the protocol and assess before
> acting. A paused protocol is recoverable. A drained pool or a locked-out
> admin is not.
>
> **Trust model reminder:** A single operator controls the admin authority
> and all verifier keys. There is no multi-sig, no timelock, and no
> governance. All privileged actions require the admin wallet.

---

## Quick Decision Tree

```
All withdrawals failing?
├── Error is Paused          → see IR-2 (confirm intentional, then unpause)
├── Error is AttestationFailed
│   ├── just after rotation  → see IR-1 (stale quorum after rotation)
│   └── verifiers all online → see IR-1 (quorum health check)
├── Error is InvalidChainId  → intent builder using wrong chain_id (see docs/DEVNET_ALPHA_RUNBOOK.md §8.5)
└── Error is SettlementExpired → intent builder issue, not an incident

Attestation nodes offline?
└── see IR-2 (broken verifier quorum)

No intents being produced by the Python EQE side?
└── see IR-3 (stale or stuck EQE)

Any suspicion of admin key compromise?
└── see IR-1 (compromised admin key) — PAUSE FIRST

Any suspicion of verifier key compromise?
├── threshold = 1          → treat as full compromise — see IR-1, then IR-5
└── threshold > 1          → see IR-5 (compromised single verifier key) — PAUSE, then ROTATE

Any suspicion of upgrade authority compromise, or protocol behaving unexpectedly?
└── see IR-4 (compromised upgrade authority) — STOP SUBMITTING INTENTS FIRST
```

---

## IR-1 — Compromised Admin Key

### Classification

**Severity: Critical.** The `admin_authority` keypair is the permanent
administrative root for this deployment. It can pause the protocol, rotate
verifiers, and change the threshold without any additional authorization.
There is no other account that can perform these operations.

### What an attacker with the admin key can do

- Rotate the verifier set to keys they control, enabling them to sign and
  submit arbitrary withdrawal intents
- Unpause the protocol if it is paused
- Change the threshold to 1 and insert a single attacker-controlled verifier
- They **cannot** upgrade the program binary (that requires the upgrade
  authority keypair, which is separate)
- They **cannot** directly transfer SOL out of the pool — they must go
  through a valid `withdraw` transaction signed by their now-controlled
  verifier set

### Immediate steps

**Step 1: Pause the protocol.**

Do this before anything else. A paused protocol blocks all `withdraw`
instructions. The attacker cannot drain the pool while the protocol is paused,
even if they control the verifier set.

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --pause
```

Confirm pause:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
# Paused field must show: true
```

If pause fails because the admin key is already compromised and the attacker
has rotated the verifier config:

- The attacker may have already changed `admin_authority` — **NOT POSSIBLE**
  via the current on-chain program. `admin_authority` is set at
  `initializeConfig` and there is no mechanism to change it. The admin key
  you hold is still the admin key.
- If the attacker holds the `admin_authority` keypair itself (not a copy),
  you have lost administrative control. See "No recovery path" below.

**Step 2: Rotate the verifier set to a new key you control.**

If the attacker has not yet rotated the verifier set (pause was fast enough):

```typescript
import * as anchor from "@anchor-lang/core";
import { Keypair, PublicKey } from "@solana/web3.js";
import * as fs from "fs";

const provider = anchor.AnchorProvider.env();
anchor.setProvider(provider);
const program = anchor.workspace.ShieldedPoolAnchor as any;

const [configPda] = PublicKey.findProgramAddressSync(
  [Buffer.from("verifier_config")],
  program.programId,
);

// Load a NEW persistent verifier key that has not been compromised.
// Do NOT reuse any key that may have been exposed.
const newVerifier = Keypair.fromSecretKey(
  Uint8Array.from(
    JSON.parse(fs.readFileSync("keys/committee_keys/verifier_REPLACEMENT.json", "utf8"))
  )
);

await program.methods
  .updateVerifierConfig(
    1,                           // threshold
    [newVerifier.publicKey],     // new verifier set
    true,                        // remain paused until verified
  )
  .accounts({ admin: provider.wallet.publicKey, config: configPda })
  .rpc();
```

**Step 3: Verify the new config.**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
# Verify: verifier pubkey matches your new key
# Verify: Paused is still true
```

**Step 4: Assess whether any unauthorized withdrawals occurred.**

Check `WithdrawExecuted` events since the compromise window using the monitor:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/monitor_devnet.ts
```

Review transaction history for the pool PDA on Solana Explorer. Any
`WithdrawExecuted` event you did not authorize is an unauthorized drain.

**Step 5: Unpause only after assessment is complete.**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --unpause
```

### No recovery path

**If the `admin_authority` keypair itself is lost or irreversibly compromised:**

- The protocol cannot be paused by the admin.
- The verifier set cannot be rotated.
- The protocol will remain in whatever state it is in until the pool is drained
  or the program is upgraded.

The only remaining lever is the **upgrade authority keypair** (`keys/upgrade_authority.json`),
which can deploy a new program binary. A program upgrade can be used to change
the admin authority, but:

1. This requires writing, auditing, and deploying a new version of the program.
2. The upgrade does not affect existing on-chain accounts (pool PDA, config PDA)
   unless the new program explicitly handles migration.
3. Existing on-chain state with the old admin authority remains until accounts
   are closed or migrated by the new program logic.

If neither the admin keypair nor the upgrade authority keypair is recoverable,
the protocol is effectively permanently frozen. The pool SOL cannot be withdrawn
through normal protocol flow (assuming no active attacker). The lamports remain
in the pool PDA indefinitely.

---

## IR-2 — Broken Verifier Quorum

### Classification

**Severity: High.** If fewer than `threshold` verifier nodes are online and
able to sign, no new withdrawal intents can be attested. The protocol enters a
state where all `withdraw` transactions will fail with `AttestationFailed`.
Existing funds in the pool are safe — the failure is at attestation, before
any transfer.

### Distinguishing quorum loss from stale config

These two failure modes produce the same on-chain error (`AttestationFailed`)
but have different causes and different recovery paths.

**Check 1: Is the config PDA pointing at the right keys?**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
```

Compare the listed verifier pubkeys against the keys you believe are active.
If they match: the config is correct and the problem is that nodes are offline.
If they do not match: this is a stale config incident — see recovery below.

**Check 2: Can the verifier nodes produce a valid signature?**

Attempt to produce a handshake signature offline (not submitted to chain) from
each verifier key. If a node is truly offline, this will fail at the signing
step, not the submission step.

**Check 3: Is the threshold met even with partial availability?**

If threshold is 2 and 2 of 3 verifiers are online, operation continues
normally. Loss of quorum only occurs when online verifiers < threshold.

### Recovery: quorum loss (nodes offline, config correct)

**Option A: Wait for nodes to come back online.**

The protocol does not time out or degrade further. Once the offline nodes
return and resume signing, attestation works again. No on-chain action required.

**Option B: Lower the threshold temporarily.**

If nodes are permanently offline, rotate the verifier set to the remaining
online keys and reduce the threshold to match.

```typescript
// With admin wallet:
await program.methods
  .updateVerifierConfig(
    1,                              // new threshold (matches remaining online count)
    [onlineVerifier1.publicKey],    // only include keys for nodes that are online
    false,                          // unpaused
  )
  .accounts({ admin: provider.wallet.publicKey, config: configPda })
  .rpc();
```

Do not lower the threshold below what is operationally justified. A threshold
of 1 means a single key compromise can authorize any withdrawal.

**Option C: Rotate to new keys.**

Generate new verifier keys, bring new nodes online with those keys, rotate
the verifier set. See `docs/DEVNET_ALPHA_RUNBOOK.md` §5 for the rotation
procedure.

### Recovery: stale config (verifier keys rotated to inaccessible keys)

This is a special case of quorum loss where the config PDA contains pubkeys
for which no corresponding private key is available.

Cause: `npx ts-node scripts/private_alpha_admin.ts --rotate` was run (generates ephemeral keys) and
the script exited before a restore, or manual rotation was done to a key that
was later lost.

Recovery requires the `admin_authority` keypair (not the verifier keys). Call
`updateVerifierConfig` with known persistent verifier pubkeys. Full procedure
in `docs/RECOVERY_PROCEDURES.md` §R1.

### Validating committee health

Before declaring a quorum incident, confirm:

1. The config PDA shows the expected pubkeys (`--print` above).
2. At least one failed `withdraw` transaction has been submitted with a fresh
   intent (not a replay — check the nullifier is new). Retrieve its logs:

   ```bash
   solana confirm <TX_SIGNATURE> -v --url devnet
   ```

   The log should show `withdraw: attestation check` failing, not an earlier
   step. If it fails before attestation, the issue is something else (e.g.,
   expired intent, wrong chain_id).

3. The verifier nodes are checked independently (process health, disk space,
   network connectivity to the signing endpoint).

---

## IR-3 — Stale or Stuck EQE (External Quote Engine)

### What the EQE does and does not do

The Python EQE (External Quote Engine) side is responsible for:
- Constructing `WithdrawIntent` structs (defining recipient, amount, fee,
  nullifier, expiry, commitment, merkle_root)
- Hashing the intent using the canonical hash defined in
  `crates/shielded-pool-interface/src/instruction.rs`
- Signing the intent hash with the verifier committee keys
- Producing the attestation payload (Ed25519 signatures) for the relayer

The on-chain program does **not** communicate with the EQE. It only verifies
that the submitted transaction includes valid Ed25519 signatures over the
correct intent hash. If the EQE stops producing intents, withdrawals cannot be
submitted — but the on-chain state is unaffected.

### Failure mode the protocol enters

If the EQE stops producing handshakes:
- No new withdrawal intents can be attested.
- Any in-flight intents that were already signed and not yet submitted will
  expire at their `expiry_slot` and become invalid.
- The pool balance is unaffected — no funds are moved.
- The on-chain program continues running and accepting any correctly attested
  transactions that do arrive. The problem is exclusively on the off-chain side.

This is **not** an on-chain incident. The protocol does not enter a degraded
or error state on-chain. `AttestationFailed` errors on submitted transactions
indicate bad signatures or expired intents, not an EQE outage.

### Diagnosing EQE vs. quorum vs. client error

| Symptom | Likely cause |
|---|---|
| No new transactions submitted at all | EQE or relayer has stopped |
| Transactions submitted but all return `AttestationFailed` | Quorum loss or stale config (IR-2) |
| Transactions submitted but all return `SettlementExpired` | EQE is producing intents with too-short expiry, or there is submission lag |
| Transactions submitted but all return `NullifierAlreadyUsed` | Duplicate intent submission (EQE bug or relayer retry loop) |

### What to check first

1. **Is the EQE process running?** Check process status on the EQE host.

2. **Is the EQE producing intent structs?** Check EQE logs for intent
   construction activity. The EQE should be logging each intent it builds.

3. **Is the canonical hash matching?** Run the parity gate locally to confirm
   `lib/crypto.ts` has not drifted from the Rust implementation:

   ```bash
   anchor run test_parity
   ```

   Expected: `21 passing`. If this fails, `lib/crypto.ts` has drifted from the
   Rust-generated committed golden vectors, and the EQE may be hashing intents
   differently from what the on-chain program expects. If `instruction.rs` changed
   recently, regenerate `tests/fixtures/parity_vectors.json` with the Rust generator
   and review the layout change before resuming.

4. **Is the EQE signing with the correct verifier keys?** Confirm the EQE
   is using the keys listed in the on-chain config:

   ```bash
   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
   ANCHOR_WALLET=keys/admin.json \
   npx ts-node scripts/private_alpha_admin.ts --print
   # Compare verifier pubkeys against EQE signing key configuration
   ```

5. **Is the relayer submission pipeline functional?** Confirm the relayer
   can reach devnet RPC, has sufficient SOL for transaction fees, and is not
   rate-limited.

### Resuming safely after an EQE outage

1. Fix the underlying EQE issue.
2. Run the parity gate (`anchor run test_parity`) to confirm canonical hash integrity.
3. Generate a fresh intent (new nullifier, new expiry slot far enough in the
   future — use `--expiry-offset 500` to allow for devnet slot time variance).
4. Do not reuse any intent that was signed before the outage. Those intents
   have a fixed `expiry_slot`. If they have expired, they cannot be used.
   If they have not expired, they can still be submitted — but assess whether
   the recipient and amount are still valid before doing so.
5. Submit a smoke test withdrawal via the demo script to confirm end-to-end
   function before resuming normal operation:

   ```bash
   ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
   ANCHOR_WALLET=keys/admin.json \
   npx ts-node scripts/private_alpha_demo.ts --reuse-state --use-payer-as-relayer --debug
   ```

### If the EQE cannot be recovered

If the EQE host is permanently lost and the EQE signing keys are not separately
backed up:
- The verifier committee can be rotated to new keys on new infrastructure
  (requires admin authority keypair).
- See `docs/DEVNET_ALPHA_RUNBOOK.md` §5 for the rotation procedure.
- After rotation, a new EQE instance must be configured with the new signing keys.
- Any unsigned intents from the previous configuration are permanently invalid
  (they would fail attestation with the new verifier set).

---

## IR-4 — Compromised Upgrade Authority

### Classification

**Severity: Critical.** The upgrade authority keypair (`keys/upgrade_authority.json`,
pubkey `GdiRFMEZs9Tpt3sbTEgg5o1x1aPVC4fy236S64mNrpax`) controls the BPF
Upgradeable Loader for this program. It can deploy a replacement binary to the
same program ID without changing any on-chain account state. An attacker who
controls this key can silently replace every security check in the protocol.

This is the highest blast-radius single-key failure mode in this deployment. It
supersedes admin key compromise: a malicious upgrade renders admin authority,
verifier attestation, pause state, and nullifier replay protection all irrelevant,
because the replacement binary can ignore all of them.

**S12 did not reduce this.** Everything S12 added is enforced *in program code*, so
a replacement binary can remove all of it:

- the mandatory `DEPOSIT_NOTE_BIND_V1` deposit verification, letting unfunded
  commitments enter the canonical tree again (finding A1-R1 reopened);
- the canonical root check, letting `withdraw_zk` accept operator-submitted roots
  again (finding A1 reopened);
- the note-backing floor `B`, letting a verifier threshold drain the lamports
  backing outstanding notes (finding A2 reopened).

The upgrade authority remains a separate, pre-existing trust assumption that is
**dominant over every in-program measure** and is explicitly not repaired by S12.
It is not counted as closure of anything. See `SECURITY_MODEL.md` §10 and §13.4.

**Distinguish loss from compromise from malicious upgrade — the response differs:**

- **Loss** (key unavailable): the program binary is frozen; no further upgrades
  or patches are possible. This is not a security incident unless the current
  binary contains an exploitable bug.
- **Compromise** (attacker has a copy, you still hold it): the attacker can
  upgrade the binary at any time. You can still act first.
- **Malicious upgrade already deployed**: the attacker has replaced the binary.
  Pause commands and verifier rotation may no longer function. The pool must be
  treated as unsafe until the binary is re-verified.

### What an attacker with the upgrade authority can do

- Deploy a malicious replacement binary to `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq`
  without touching any existing on-chain account (config PDA, pool PDA, nullifiers)
- Remove the attestation check — making the verifier committee irrelevant
- Remove the pause check — making admin authority irrelevant
- Remove the nullifier replay protection — allowing any signed intent to be
  submitted repeatedly
- Add a drain instruction that transfers the entire pool balance to an
  attacker-controlled address in a single transaction
- Quietly weaken controls: ignore the stored threshold, redirect fees, or
  approve arbitrary withdrawals regardless of attestation
- Brick the protocol by deploying code that always reverts or corrupts account state
- Transfer the upgrade authority to another key they control, permanently
  locking out the original operator

Using upgrade authority **alone**, the attacker cannot sign withdrawal intents
(requires verifier keys) or call `update_verifier_config` in the current binary
(requires admin authority). Both constraints evaporate the moment a malicious
binary is deployed. There is no delay between deployment and the new binary
taking effect on-chain.

### Immediate steps

**Step 1: Stop submitting withdrawal intents.**

Do not submit any new signed intents. If a malicious binary is live, the
protocol cannot be trusted to enforce any invariant. Hold any in-flight intents.

**Step 2: Verify the deployed binary against the release snapshot.**

The on-chain ProgramData account may be larger than the local `.so` after
`solana program extend`. Compare only the program payload prefix:

```bash
solana program dump E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq downloaded.so \
  --url https://api.devnet.solana.com
LOCAL_SIZE=$(wc -c < target/deploy/shielded_pool_anchor.so)
cmp -n "$LOCAL_SIZE" downloaded.so target/deploy/shielded_pool_anchor.so && echo "PREFIX_MATCH=YES"
head -c "$LOCAL_SIZE" downloaded.so > downloaded.trimmed.so
sha256sum downloaded.trimmed.so target/deploy/shielded_pool_anchor.so
rm -f downloaded.so downloaded.trimmed.so
```

`PREFIX_MATCH=YES` must appear and both `sha256sum` lines must show identical hashes.
Compare the trimmed hash against the release snapshot in `docs/releases/RELEASE_SNAPSHOT_v1_6_3.md`.

Current devnet trimmed hash (as of latest verification run — update after each deployment):
`45411a75943950a1450f67a120f680972d0a100a3c9937677003ffb7c1671591`

If the prefix does not match (`cmp` fails): assume a malicious upgrade has occurred.
Do not issue any admin commands against a binary you cannot verify.

**Step 3: Check the current upgrade authority and last deploy slot.**

```bash
solana program show E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq \
  --url https://api.devnet.solana.com
```

Expected values:
- `Upgrade Authority`: `GdiRFMEZs9Tpt3sbTEgg5o1x1aPVC4fy236S64mNrpax`
- `Last Deployed In Slot`: `465568933`

If the deploy slot is later than `465568933`, the binary was replaced after the
latest known-good deployment. Treat an unexpected slot as a potential upgrade
event and verify the binary hash (Step 2) before taking any admin action.
If the upgrade authority pubkey differs from the expected value, the authority
was transferred — you may no longer control the program.

The known-good slot is recorded in `docs/releases/RELEASE_SNAPSHOT_v1_6_3.md`.
Update it after every intentional deployment.

**Step 4: Pause the protocol — only if the binary is confirmed unmodified.**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --pause
```

This only works against the original binary. If a malicious binary is live, the
pause instruction may be silently ignored, may always succeed without effect, or
may not exist. Do not treat a successful pause response as confirmation that
the binary is safe.

**Step 5: If the key is compromised but the binary is still original — rotate
the upgrade authority immediately.**

```bash
# Standard Solana CLI — not a script provided by this repository
solana program set-upgrade-authority E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq \
  --new-upgrade-authority <NEW_OFFLINE_PUBKEY> \
  --keypair keys/upgrade_authority.json \
  --url https://api.devnet.solana.com
```

Generate and back up the new keypair offline before running this command. If you
no longer control `keys/upgrade_authority.json`, this command is not available.
See "No recovery path" below.

**Step 6: Preserve a state snapshot.**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/export_devnet_state.ts \
  --out snapshots/incident_upgrade_$(date +%Y%m%d_%H%M%S).json
```

Capture this before any recovery action. It is an audit record, not a recovery
mechanism. The binary hash from Step 2 should also be recorded alongside it.

### Recovery paths

**Scenario A — Key compromised, binary not yet replaced, you still hold the key.**

Act before the attacker:

1. Rotate the upgrade authority to a new offline key (`solana program set-upgrade-authority`).
2. Confirm the current binary hash still matches the release snapshot (Step 2 above).
3. Pause the protocol via the admin key while you assess exposure.
4. Unpause only after you are confident the binary is unmodified and the new
   upgrade authority key is secure.

This is the only scenario with a full recovery. Speed matters — the attacker
may also be racing to upgrade.

**Scenario B — Binary replaced, you still control the upgrade authority.**

The attacker has deployed malicious code. The pool may have been partially or
fully drained.

1. Do not issue any further intents or admin commands against the modified binary.
2. Re-deploy the known-good binary from the release artifact:

   ```bash
   ANCHOR_WALLET=keys/upgrade_authority.json \
   anchor program deploy \
     --provider.cluster https://api.devnet.solana.com \
     --program-keypair target/deploy/shielded_pool_anchor-keypair.json \
     --provider.wallet keys/upgrade_authority.json
   ```

3. Re-verify the binary hash after re-deployment.
4. Rotate the upgrade authority to a new offline key immediately.
5. Assess the pool balance and nullifier state. SOL drained before re-deployment
   is not recoverable. Account state corrupted by the malicious binary requires
   manual investigation before protocol operations resume.

**Scenario C — Binary replaced, upgrade authority also lost or transferred.**

No re-deployment is possible. The attacker can upgrade over anything you attempt
to deploy. The program and pool must be treated as permanently unsafe for this
deployment.

Do not fund the pool further. Do not submit new intents. On devnet, a fresh
deployment to a new program ID is the only path to a clean protocol instance.
That requires going through the full bootstrap and initialization procedure in
`docs/DEVNET_ALPHA_RUNBOOK.md`.

**Scenario D — Upgrade authority lost (not compromised).**

The binary is frozen — no further upgrades or patches are possible. This is not
a security incident. All other protocol operations (withdraw, admin, verifier
rotation) continue normally. No recovery of the upgrade authority is possible;
`docs/RECOVERY_PROCEDURES.md` does not document one because none exists.

### No recovery path

If the upgrade authority keypair is irreversibly lost and the binary has an
exploitable bug: the protocol cannot be patched. Pool SOL can still exit via
`withdraw` (if the verifier set is operational), but no program change is
possible.

If the attacker controls the upgrade authority and you do not: they can upgrade
over any binary you attempt to deploy. There is no on-chain mechanism to revoke
or compete with a held upgrade authority. The program is effectively under
attacker control.

If a malicious binary has already drained the pool: the SOL is not recoverable.
On devnet, this is devnet SOL with no real-world value.

### Operational guidance

- Store `keys/upgrade_authority.json` offline, separately from `keys/admin.json`.
  A single workstation compromise should not expose both.
- Do not load the upgrade authority keypair for any purpose other than deploying
  a new binary. Do not use it as a funding wallet or general-purpose signer.
- The upgrade authority pubkey (`GdiRFMEZs9Tpt3sbTEgg5o1x1aPVC4fy236S64mNrpax`)
  and the deployed binary SHA-256 are both recorded in
  `docs/releases/RELEASE_SNAPSHOT_v1_6_3.md`. Verify both periodically against
  the live program using Steps 2 and 3 above.
- For any deployment beyond the current private alpha, consider making the program
  non-upgradeable: `solana program set-upgrade-authority --final`. This
  permanently freezes the binary and eliminates upgrade authority as an attack
  surface. It is irreversible — weigh it against the need for future patches.

---

## IR-5 — Compromised Single Verifier Key

### Classification

**Severity: Depends on threshold.**

The impact of a single verifier key compromise depends entirely on the configured threshold and whether other key holders are truly independent.

| Configuration | Single key compromised | Impact |
|---|---|---|
| threshold = 1 (any n) | Attacker can sign alone | **Critical** — equivalent to full verifier compromise |
| threshold = k > 1, single operator holds all keys | Attacker holds one key; operator holds others | **Critical** — operator or attacker can combine to meet threshold |
| threshold = k > 1, genuinely independent key holders | Attacker holds one key | **High** — cannot drain pool unilaterally; risk grows if other holders are compromised |

**For the current private devnet alpha (single-operator, threshold=1):** a single compromised verifier key is equivalent to full compromise. Follow IR-1 immediately.

### What an attacker with one verifier key can do

- Sign handshake hashes for any intent
- If threshold = 1: authorize and submit any withdrawal → drain pool
- If threshold > 1 (and attacker holds only 1 key): cannot drain pool unilaterally — must combine with other compromised keys or a colluding holder

An attacker with one verifier key **cannot** (without additional access):
- Rotate the verifier set (requires admin_authority)
- Pause or unpause the protocol
- Bypass nullifier replay protection
- Upgrade the binary (requires upgrade authority)

### Immediate steps

**Step 1: Determine whether threshold has been met.**

If `threshold = 1` or you suspect multiple keys may be compromised: **treat as full pool compromise — pause immediately** and follow IR-1.

If `threshold > 1` and only one key is confirmed compromised with independent holders: the immediate pool risk is lower, but the verifier set must still be rotated.

```bash
# Check current config and threshold
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --print
```

**Step 2: Pause the protocol while rotating (recommended even if threshold > 1).**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
ANCHOR_WALLET=keys/admin.json \
npx ts-node scripts/private_alpha_admin.ts --pause
```

**Step 3: Rotate the compromised key out.**

Call `updateVerifierConfig` with a replacement key set that excludes the compromised key. The admin_authority wallet is required. See `docs/DEVNET_ALPHA_RUNBOOK.md §5.1` for the rotation procedure.

After rotation, the compromised key produces signatures that are no longer accepted on-chain (key not in `config.verifier_pubkeys`).

**Step 4: Assess whether unauthorized withdrawals occurred.**

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/monitor_devnet.ts
```

Review `WithdrawExecuted` events since the compromise window. If threshold = 1 and the key was exploited, treat as a drain incident.

**Step 5: Unpause only after the new verifier set is confirmed and assessment is complete.**

### No recovery path

If the admin_authority keypair is also lost or compromised: the verifier set cannot be rotated. Follow the IR-1 "No recovery path" section.

---

## Operational Principles

**Fail closed.** When a failure mode is ambiguous, pause the protocol before
investigating. A paused protocol cannot be drained. An unpaused protocol with
a broken verifier set may be exploitable by anyone who can sign with the
active verifier keys.

**Check state before acting.** Before any recovery operation, run
`npx ts-node scripts/private_alpha_admin.ts --print` and `scripts/ops/export_devnet_state.ts` to
snapshot the current on-chain state. This creates a before-state record.

**No automated recovery.** All recovery operations in this runbook require
explicit operator action. There are no automated recovery scripts. Automation
that mutates protocol state without operator confirmation is prohibited.

**One change at a time.** When recovering from a multi-factor incident (e.g.,
EQE down + stale config), fix one issue at a time and verify the state after
each step. Do not batch recovery operations.

**Record everything.** After any incident, capture the state snapshot, the
recovery steps taken, and the final verified state. Store this in
`docs/releases/` alongside the launch snapshot.
