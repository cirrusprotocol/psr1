# Shared Pool Deposit Rehearsal

> **Devnet alpha.** Unaudited. Not for real funds. No privacy guarantee.
> Not Tornado-level privacy. Roots are operator-managed. Simulate-first.

A short, manual walkthrough for rehearsing a deposit into the shared Cirrus
devnet alpha pool end to end — from generating a note secret to reaching
`withdraw_zk --simulate` readiness. It stitches together existing read-only and
guarded scripts; nothing here is an automatic runner. You run each mutating step
yourself, explicitly.

What this rehearsal never does: it does not auto-deposit, does not submit roots,
and does not run or spell a live withdrawal. Root submission is operator-managed —
testers do not submit roots. The target is simulate-only.

Commands below use generic placeholders in `<angle-brackets>`. Read the public
shared-pool profile (RPC, program id, and PDAs) any time with:

    npx ts-node --project tsconfig.json scripts/ops/shared_pool_status_devnet.ts --offline

---

## Step 1 — Plan the sequence

Print the exact, ordered commands with the pure/offline planner (it executes
nothing):

    npx ts-node --project tsconfig.json scripts/ops/shared_pool_deposit_plan.ts \
      --secret-output <outside-repo-path>

`--secret-output` must be **outside the repository**. The planner rejects in-repo
destinations.

## Step 2 — Generate the note secret

Dry-run first to confirm the path, then generate with explicit `--yes`:

    npx ts-node --project tsconfig.json scripts/ops/generate_note_secret.ts \
      --secret-output <outside-repo-path> --denomination 1000000000 --dry-run

    npx ts-node --project tsconfig.json scripts/ops/generate_note_secret.ts \
      --secret-output <outside-repo-path> --denomination 1000000000 --yes

- The secret file must stay **outside the repository**; never commit or share it.
- The raw secret is **never printed** — it lives only in that file (mode 0600).
- The `--yes` run prints the **public commitment** (and nullifier hash). The
  commitment is public and is what you deposit in Step 3.

## Step 3 — Deposit the commitment (optional, explicit)

Preview with a dry-run. The dry-run sends nothing. It may read local wallet/config
inputs only to show the planned depositor and transaction shape:

    ANCHOR_PROVIDER_URL=<shared-rpc> ANCHOR_WALLET=<devnet-wallet> \
      npx ts-node --project tsconfig.json scripts/ops/deposit_note_devnet.ts \
      --commitment <commitment-from-step-2> --denomination 1000000000 --dry-run

The live deposit is **optional and user-triggered** — run it only if you (or the
operator) intentionally choose to. It sends exactly one `depositNote` transaction:

    ANCHOR_PROVIDER_URL=<shared-rpc> ANCHOR_WALLET=<devnet-wallet> \
      npx ts-node --project tsconfig.json scripts/ops/deposit_note_devnet.ts \
      --commitment <commitment-from-step-2> --denomination 1000000000 --yes

Use a generic devnet wallet placeholder only. Do not paste concrete local wallet
paths. This rehearsal never deposits for you.

## Step 4 — Index and derive the Merkle root (read-only)

Derive the current Merkle root from the on-chain deposit events with the indexer
in **`--dry-run`**, which is read-only and **writes nothing**:

    npx ts-node --project tsconfig.json scripts/zk_indexer_rpc_fetch.ts \
      --rpc-url <shared-rpc> \
      --address <program-id> \
      --program-id <program-id> \
      --idl idl/shielded_pool_anchor.json \
      --decoder anchor-event-parser \
      --output <out-path-outside-repo> \
      --limit 10 --commitment confirmed --dry-run

The command prints `root: <hex>` and `leaf_count`. In `--dry-run` the `--output`
path is still **required by the parser but nothing is written to it** — the
snapshot is built in memory only. The printed `root` value feeds both the
readiness check (Step 5) and the simulate flow (Step 6).

## Step 5 — Check readiness

Check whether your root is allow-listed and the pool is unpaused (read-only):

    npx ts-node --project tsconfig.json scripts/ops/shared_pool_status_devnet.ts \
      --expected-root <64-hex-root>

- **Ready** means the expected root is allow-listed and the protocol is not paused.
- Adding a root to the on-chain allowlist is **operator-managed**. Testers do not
  submit roots.
- If it is not ready, ask the operator to submit your root — this tool never does.

## Step 6 — Simulate (stop here)

Once your root is allow-listed, assemble the simulate-first `withdraw_zk` sequence
with the guided planner. Start from its help and run with `--dry-run` first:

    npx ts-node --project tsconfig.json scripts/ops/devnet_alpha_plan.ts --help

The guided planner stops at `--simulate`: a read-only preflight that broadcasts
nothing and consumes no nullifier. **Stop at simulate readiness.** Any live send is
outside this rehearsal and must remain a separate, explicit, operator-controlled
action.

---

Devnet only. Unaudited. Not for real funds. No privacy guarantee. Not
Tornado-level privacy. Roots are operator-managed. Simulate-first.
