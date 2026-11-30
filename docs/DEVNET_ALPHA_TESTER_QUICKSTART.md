# Devnet Alpha Tester Quickstart

> **Network:** Solana devnet — Cirrus Protocol devnet alpha.
> Unaudited, single-operator, no privacy guarantee. Devnet test SOL only.

A short, command-first path for trying the shared devnet-alpha pool. Read
[`docs/TESTER_ONBOARDING.md`](TESTER_ONBOARDING.md) first for the full picture —
what the protocol does and does not provide, the trust model, and known
limitations.

## Before you start

- **Devnet only.** Do not use mainnet funds or real wallet addresses.
- **Keep private files out of commits.** Note files and wallet keypairs must
  stay outside the repository and must never be committed.
- Use the recommended **1 SOL** devnet bucket.
- **Root submission is operator-managed.** Testers do not submit roots.

Placeholders below are not real paths — substitute your own:

| Placeholder | Meaning |
|---|---|
| `<TESTER_KEYPAIR>` | Your devnet wallet keypair, stored outside the repo |
| `<NOTE_OUTPUT_OUTSIDE_REPO>` | Path the deposit writes your note file to, outside the repo |
| `<SNAPSHOT_JSON>` | Operator-provided note-tree snapshot |
| `<ROOT_HEX>` | 64-hex Merkle root |
| `<LEAF_INDEX>` | Your note's leaf index in the tree |
| `<RECIPIENT_PUBKEY>` | Withdrawal recipient (public) |
| `<RELAYER_PUBKEY>` | Relayer (public); must differ from the recipient |

## 1. Check shared-pool status (read-only)

```bash
npm run alpha:status -- --rpc-url https://api.devnet.solana.com --json
```

A healthy shared pool reports:

- `configExists: true`
- `paused: false`
- `rootCapacitySeverity: ok`

This step is read-only: no wallet, no keypairs, no transactions, no root
submission.

## 2. Preview a deposit

```bash
npm run alpha:deposit -- --wallet <TESTER_KEYPAIR> --note-output <NOTE_OUTPUT_OUTSIDE_REPO>
```

Without `--yes` this is a preview: it validates your inputs and explains what
would happen, but signs nothing, sends no transaction, and writes no note file.
Review the planned denomination and addresses before continuing.

## 3. Run the deposit

```bash
npm run alpha:deposit -- --wallet <TESTER_KEYPAIR> --note-output <NOTE_OUTPUT_OUTSIDE_REPO> --yes
```

**S12: a deposit requires a `DEPOSIT_NOTE_BIND_V1` proof.** An arbitrary commitment
can no longer be deposited — you must prove your commitment opens to the
denomination you are paying. Generate the proof out of band first; the circuit
wasm and proving key are published openly for exactly this reason (see
[`DEPOSIT_NOTE_BIND_V1.md`](DEPOSIT_NOTE_BIND_V1.md)). Pass the generated files to the guided deposit with `--proof` and `--public`:

```bash
npm run alpha:deposit -- --wallet <TESTER_KEYPAIR> \
  --note-output <NOTE_OUTPUT_OUTSIDE_REPO> \
  --proof <out>/bind_proof.json --public <out>/bind_public.json --yes
```

The guided deposit forwards those exact paths to `deposit_note_devnet.ts`, which
reads the commitment and denomination it sends **from the proof's own public
inputs** — so you cannot accidentally send a pair the proof does not cover.
Omitting either flag with `--yes` is refused up front rather than failing
mid-deposit.

After a successful deposit:

- **Keep the note file private** and outside the repo — it is what lets you
  withdraw later. There is no operator recovery for a lost note file.
- Share only public coordination info (transaction signature, Merkle root) with
  the operator as needed.
- **Your root is already canonical.** Since S12 the program computes the Merkle
  root itself as part of your deposit, so there is nothing to submit and nobody
  to wait for. `withdraw_zk` accepts a root only if the program computed it.

## 4. Confirm your root is canonical

There is no operator step here. Your deposit's root entered the program's
32-entry `recent_roots` ring the moment the deposit confirmed. Verify it:

```bash
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com \
  npx ts-node scripts/ops/devnet_doctor.ts --no-color
```

Confirm your root appears in `note_tree_state.recent_roots`.

**The ring holds only the 32 most recent roots.** If 32 further deposits land
before you withdraw, your root is evicted and you must re-export the witness
against a root still inside the window and regenerate the proof. Your note secret
is all you need to do that — nothing is lost — but you cannot re-admit an evicted
root, and no operator can do it for you.

`npm run alpha:status -- --expected-root <ROOT_HEX>` still reports allowed-roots
membership, but that list no longer governs `withdraw_zk`: it applies to
`private_claim` and the non-ZK `withdraw` path only.

## 5. Simulate a withdrawal (no live send)

```bash
npm run alpha:withdraw:simulate -- --note <NOTE_OUTPUT_OUTSIDE_REPO> --snapshot <SNAPSHOT_JSON> --leaf-index <LEAF_INDEX> --root <ROOT_HEX> --recipient <RECIPIENT_PUBKEY> --relayer <RELAYER_PUBKEY>
```

- `--recipient` and `--relayer` must be **distinct** pubkeys.
- This is a read-only preflight: it does **not** broadcast a transaction and
  does **not** consume your nullifier.

## Live withdrawal

The `withdraw_zk` live path has been **proven in a devnet rehearsal** — a real
on-chain spend. In this alpha, the live send remains **operator-assisted** and
lower-level; the guided `alpha:withdraw:simulate` command stops at simulation
and never sends. If you need a live withdrawal, coordinate with the operator.

## Troubleshooting

| Symptom | What it means / what to do |
|---|---|
| **`NoteTreeRootUnknown` (6045)** | Your root is not in the canonical ring. Either the deposit has not confirmed yet, or 32 later deposits evicted it. Re-export the witness against a current root and regenerate the proof. There is no operator action for this. |
| **`NoteTreeNotInitialized` (6046)** | The tree has accepted no deposit in this epoch. Deposit first. |
| **Root capacity warning** | `rootCapacitySeverity` refers to `config.allowed_roots`, which since S12 governs `private_claim` and the non-ZK `withdraw` path only. It does not affect your `withdraw_zk` simulation. |
| **`InvalidProof` on deposit** | Your `DEPOSIT_NOTE_BIND_V1` proof does not cover the `[commitment, denomination]` pair you sent. The commitment must equal `Poseidon(TAG_LEAF=2, secret, denomination)` for the exact denomination being paid. |
| **Recipient equals relayer** | The simulate command rejects identical `--recipient` and `--relayer`. Use two distinct pubkeys. |
| **Note file missing** | Keep the file written by `--note-output` safe and outside the repo. Without it you cannot assemble a withdrawal, and the operator cannot recover it for you. |
| **Never commit private files** | Note files and wallet keypairs stay out of every commit. Confirm they are git-ignored or live outside the working tree. |

---

Devnet only, unaudited, no privacy guarantee. Everything here uses test SOL on
Solana devnet — never use real funds or real wallet addresses, and treat no
result as a privacy, audit, or production guarantee.
