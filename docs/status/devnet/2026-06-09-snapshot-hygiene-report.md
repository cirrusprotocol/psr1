# Devnet snapshot hygiene report — 2026-06-09

> **Scope:** Read-only local snapshot diagnostic.
> No RPC. No signing. No transaction broadcast. No chain mutation.
> No proof generation. No witness generation. No secrets or keypairs.
>
> **Devnet-alpha operator tooling. Unaudited. Not for real funds.**

---

## Scope

`scripts/ops/analyze_snapshot_hygiene.ts` is a local, read-only diagnostic CLI.
It reads a local indexer snapshot JSON and emits conservative public-state diagnostic
warnings. It does not call RPC, does not use a `Connection`, does not import
`@solana/web3.js`, does not sign anything, does not broadcast transactions, does not
mutate chain state, does not generate proofs, does not export witnesses, and does not
handle secrets or keypairs.

It is devnet-alpha operator tooling. Not for real funds.

---

## Why it exists

Earlier snapshot hygiene guardrails were attached to specific flows:

- `scripts/ops/withdraw_zk_devnet.ts` emits role/amount/operator hygiene warnings
  during withdrawal flows.
- `scripts/ops/zk_prover_export_witness.ts` emits `[SMALL_SNAPSHOT_LEAF_COUNT]` and
  `[SELECTED_LEAF_IS_LATEST]` warnings during witness export.

Those warnings are gated on running those scripts. The new CLI lets operators inspect a
local snapshot directly — before or during testing — without generating a witness or
touching the chain. It makes tree and bucket diagnostics repeatable as a standalone step.

---

## What it checks

The CLI reads a local snapshot JSON and performs the following checks:

- Reads `leaf_count` from the snapshot (or derives it from the events array length).
- Supports snapshot arrays named `events` or `leaves`.
- Builds denomination bucket counts from the events array.
- Accepts an optional `--leaf-index <n>` to select a specific leaf for analysis.
- Accepts an optional `--denomination <lamports>` to select a denomination bucket directly.
- Normalizes denominations strictly to canonical decimal strings (e.g. `"001000"` → `"1000"`).
- Rejects out-of-range `--leaf-index` values (index ≥ leaf_count).
- Emits conservative warning codes:
  - `[SMALL_SNAPSHOT_LEAF_COUNT]`
  - `[SELECTED_LEAF_IS_LATEST]`
  - `[LOW_BUCKET_POPULATION]`

Warnings are non-blocking. Exit code 0 even when warnings are present. Exit non-zero
only for invalid args, unreadable/malformed snapshot, or out-of-range leaf index.

---

## Warning meanings

### `[SMALL_SNAPSHOT_LEAF_COUNT]`

Snapshot has fewer leaves than the configured threshold (default: 10, configurable via
`--small-leaf-threshold`). Leaf count is not an anonymity set. Small snapshots are weak
hygiene for privacy-mode testing. A warning does not mean the proof is invalid.

### `[SELECTED_LEAF_IS_LATEST]`

Selected leaf index is the latest known leaf in the snapshot. Withdrawing the newest note
can increase timing-link risk in small devnet-alpha sets. This is not a proof of
linkability.

### `[LOW_BUCKET_POPULATION]`

Selected denomination bucket has fewer leaves than the configured threshold (default: 5,
configurable via `--low-bucket-threshold`). Bucket population is not an anonymity set. A
larger bucket is not a privacy guarantee.

---

## What it does not do

- Does not call RPC.
- Does not verify allowed roots on-chain.
- Does not check nullifier state.
- Does not inspect relayer or RPC metadata.
- Does not analyze recipient reuse.
- Does not identify users.
- Does not compute an effective anonymity set.
- Does not output a privacy score.
- Does not prove privacy.
- Does not audit protocol correctness.
- Does not make the system production-ready.

---

## Example command

```bash
npx ts-node --project tsconfig.json scripts/ops/analyze_snapshot_hygiene.ts \
  --snapshot /path/to/snapshot.json \
  --leaf-index <n> \
  --denomination <lamports> \
  --json
```

Optional threshold overrides:

```bash
--small-leaf-threshold <n>
--low-bucket-threshold <n>
```

Omit `--leaf-index` and `--denomination` to get a summary of all buckets without
leaf-specific checks.

---

## Test result

| Suite | Result |
|---|---|
| `npx mocha tests/ops_analyze_snapshot_hygiene.ts` | 46 passing |
| `npx mocha tests/zk_prover_witness.ts` | 94 passing |
| `npm run test:zk-indexer` | 1183 passing |

Tests use injected fakes. No live devnet required.

Static safety properties confirmed in source:

- No `Connection` import or instantiation.
- No `@solana/web3.js` dependency.
- No `sendRawTransaction`.
- No `Keypair.generate()`.
- No `--send` flag handling.

---

## Relationship to previous records

This record does not replace the live send or post-send verification records. It
documents local public-state diagnostics for snapshots before or around witness and
withdrawal testing.

- **Real-proof simulation record:**
  [`2026-06-08-withdraw-zk-real-proof-smoke.md`](2026-06-08-withdraw-zk-real-proof-smoke.md)
  — Groth16 `withdraw_zk` simulation on devnet: `simulationOk: true`,
  `unitsConsumed: 119953`.

- **First live send record:**
  [`2026-06-08-withdraw-zk-live-send-smoke.md`](2026-06-08-withdraw-zk-live-send-smoke.md)
  — Fresh sacrificial note deposited, proved, and spent on devnet; nullifier PDA created;
  balances settled; regression fixture preserved.

- **Post-send verifier record:**
  [`2026-06-09-withdraw-zk-post-send-verifier.md`](2026-06-09-withdraw-zk-post-send-verifier.md)
  — Read-only post-send verifier: signature status, nullifier PDA derivation, account
  owner/length, balances; 35 tests, 1119 total passing.
