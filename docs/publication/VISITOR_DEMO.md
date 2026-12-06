# PSR-1 Lite V1 — visitor demo on public devnet (CLI)

> **Experimental, devnet only.** The four proving assets this demo needs are published as assets of the GitHub
> prerelease [`psr1-devnet-alpha-assets-v1`](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1)
> (section 4). One public-devnet run of this workflow, performed by the project owner from commit `b001e88f…`, is
> recorded in [`VISITOR_DEMO_RESULT.md`](VISITOR_DEMO_RESULT.md). It was not an independent outsider trial. The
> deployment is shared and upgradeable, and may change or stop accepting this demo at any time (section 8).

The demo is experimental. It runs on devnet only, moves no real value and is not audited. Its proving keys come from
a DEV-ONLY, single-contributor setup and are non-promotable. It makes no anonymity or unlinkability claim: the funding
step links every demo account to one funder address in public.

## 1. What it does

With credentials it generates for you and devnet SOL you supply, the CLI
[`scripts/ops/psr1_lite_v1_visitor_demo.ts`](../../scripts/ops/psr1_lite_v1_visitor_demo.ts) runs one round trip
against the deployed program `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` (README section 5):

1. **D1 deposit.** 20,000,000 lamports go into a new note owned by your recipient key.
2. **Recovery.** The note is found from public chain history with the recipient secret alone.
3. **S2 spend.** 15,000,000 lamports are settled to your settlement account, and 5,000,000 stay in a new change note.
4. **Second recovery.** The original note is now spent and the change note can be recovered.
5. **Optional replay check.** An unsigned simulation shows that a second spend of the original note is refused with
   6072.

It uses the existing deployment as it stands. It deploys nothing, needs no operator action and changes no program,
circuit or verification key.

**What is delegated, and what the CLI owns.**

- **Delegated to the reviewed B15 tool** ([`psr1_lite_v1_devnet_transfer.ts`](../../scripts/ops/psr1_lite_v1_devnet_transfer.ts),
  unchanged): every decision of `deposit`, `recover`, `spend`, `replay-check` and `status`, the pre-send checks, and
  the recipient-secret generation inside `init`. Its rules apply unchanged:
  - the target is pinned: genesis, program id, release SHA-256, chain id and operator;
  - account reads are finalized and checked against a context floor;
  - the deployment is re-verified immediately before every signature and send;
  - each attempt is persisted before any byte leaves the process, and a retry resends only the identical bytes;
  - a new attempt is allowed only after the previous one provably cannot land;
  - a landed effect is verified before it counts;
  - an incomplete chain history is refused, never reported as "no notes".
- **Owned by the CLI itself**, which the B15 tool does not establish:
  - the demo directory and its keys (`init`);
  - the release bytes (`release`);
  - artifact installation and the pre-proof artifact check (`install-artifacts`, `check-artifacts`);
  - funding (`fund`);
  - the demo lock and stale-lock removal (`unlock`);
  - the recovery acquisition bounds;
  - the progress record and the refusal guidance.

## 2. Prerequisites

- **Linux or WSL2**, with util-linux `flock(1)` on `PATH`. The CLI holds an `flock(2)` lock on its demo directory
  for every command that changes state, and refuses to run without it. Also Git, and Node.js 20 with npm. No Solana
  CLI, Rust or Anchor toolchain is needed.
- An **unmodified, clean checkout** of this repository at the pinned release tag (section 3). On devnet the tool
  refuses to sign from a checkout that has local changes or untracked files. Keep the demo directory and the
  downloaded assets **outside** the checkout.
- The four proving assets, downloaded from the release and checked as in section 3. That step uses `curl` and
  `sha256sum`.
- About 0.05 devnet SOL, sent to one address the CLI prints (section 5).
- Network access to GitHub for the downloads, and to a devnet RPC endpoint that serves the program's full history. The
  default endpoint is `https://api.devnet.solana.com`; you choose it at `init`.
- About 70 MB of disk space for the downloaded assets and about 70 MB more for the installed copies.

**Timings.** In the recorded run on the development host, the CLI reported proof times of 3.3 to 3.5 s and recovery
times of about 49 s and 57 s. They are single-run observations, not benchmarks. Recovery time grows with the
program's history (section 8).

## 3. Command sequence

What each command does on the network:

| Command | Network effect |
|---|---|
| `install-artifacts`, `check-artifacts`, `init` (devnet), `unlock` | local only; no RPC call |
| `release`, `status`, `recover` | read-only RPC calls; never sign or send |
| `replay-check` | read-only calls and one simulation of an **unsigned** transaction; never signs or sends |
| `fund`, `deposit`, `spend` | read-only checks, then **sign and send** one transaction; a rerun reconciles the same attempt (section 7) |

Run the steps below in order, from the repository root after step 1. `A` (the downloaded assets) and `D` (your demo
directory) are absolute paths outside the checkout. If you continue in a new shell, set them again to the same paths.

**1. Pinned checkout** (local, plus the clone itself). The tag is the release tag of the assets; its commit is the
demonstrated source.

```sh
git clone --branch psr1-devnet-alpha-assets-v1 https://github.com/cirrusprotocol/psr1.git psr1
cd psr1
git rev-parse HEAD 'HEAD^{tree}'
# expected: b001e88f53e86405e09026a6d0b46b4ed61926cc
#           ac8d56ef22f6d00ab5043894812b8ffaf92568c6
npm ci
git status --porcelain=v1 -uall    # expected: no output
```

Git reports a detached HEAD for a tag checkout; that is expected. The guide you are reading is a later
documentation revision; the copy of this guide inside the tag predates the asset publication.

**2. Download and verify the four assets** (GitHub only; no Solana RPC).

```sh
A="$(cd .. && pwd)/psr1-assets"
mkdir -p "$A"
U=https://github.com/cirrusprotocol/psr1/releases/download/psr1-devnet-alpha-assets-v1
for f in PSR1_RELATION_V1_final.zkey PSR1_RELATION_V1.wasm \
         PSR1_RELATION_V1_verification_key.json PSR1_RELATION_V1.r1cs; do
  curl -fL -o "$A/$f" "$U/$f"
done
(cd "$A" && sha256sum -c) <<'EOF'
7a00019ad39fe2c026b5dec557dfd6193de44b63ae978f8a5d5e865d283a1f3a  PSR1_RELATION_V1_final.zkey
500e7881ce99c41912b4a6a7cc37dadc599ddaa528b85397dff3158300d89bd6  PSR1_RELATION_V1.wasm
334969957f6a6d19578c0ee0619fa70d88aad6ad2f560737b224035150fdc31e  PSR1_RELATION_V1_verification_key.json
fc20609551957ce38f8109494ff364b4e86c34170f7e07afa2a66be12a376dd5  PSR1_RELATION_V1.r1cs
EOF
# expected: four lines ending in ": OK"
```

Do not continue unless all four lines report `OK`.

**3. Install and check the artifacts** (local only). `install-artifacts` checks each size and digest again and
never overwrites a different file (section 4).

```sh
npm run -s psr1:demo -- install-artifacts --from "$A"
npm run -s psr1:demo -- check-artifacts
```

**4. Fresh demo directory** (local only): new credentials, recipient secret and state. `D` must not exist yet, or
must be empty.

```sh
D="$(cd .. && pwd)/psr1-demo"
npm run -s psr1:demo -- init --dir "$D" --cluster devnet
```

**5. Deployed release bytes** (reads devnet). The command refuses unless the program bytes hash to
`04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92`.

```sh
npm run -s psr1:demo -- release --dir "$D"
```

**6. Funding and status.** Send 0.05 devnet SOL to the `fundThisAddress` printed by `init`, from any devnet source
(for example a devnet faucet). That transfer is outside the CLI. Then:

```sh
npm run -s psr1:demo -- fund --dir "$D"            # SIGNS AND SENDS one funding transaction
npm run -s psr1:demo -- status --dir "$D"          # reads only; expect "verdict": "VERIFIED"
```

Before `fund` has completed, `status` reports `MISMATCH` (exit code 1) for the empty role accounts; that is expected.

**7. Round trip.**

```sh
npm run -s psr1:demo -- deposit --dir "$D"         # SIGNS AND SENDS D1: 20,000,000 to the recipient note
npm run -s psr1:demo -- recover --dir "$D"         # reads only; expects unspent=20000000;spent=0
npm run -s psr1:demo -- spend --dir "$D"           # SIGNS AND SENDS S2: settle 15,000,000, change 5,000,000
npm run -s psr1:demo -- recover --dir "$D"         # reads only; expects unspent=5000000;spent=1
npm run -s psr1:demo -- replay-check --dir "$D"    # unsigned simulation only; refused with 6072
npm run -s psr1:demo -- status --dir "$D"          # reads only; final check
```

Expected verdicts: `deposit` and `spend` report `EXECUTED`; each `recover` reports `RECOVERED_AS_EXPECTED`;
`replay-check` reports `SAME_NULLIFIER_REFUSED` with `"signed": false`; the final `status` reports `VERIFIED` with
an empty `notPassing` list. `replay-check` is optional. It re-proves a spend of the original note from the first,
pre-spend recovery and only simulates it.

If any command refuses, read its `NEXT:` line and section 7 before running anything else. Never delete `state/`.

Each command prints a JSON summary. On a refusal it prints `REFUSED <cause>: …` and a `NEXT:` line. That line is
derived from the command and the persisted state of the operation, so it says whether a transaction of that step may
already have been sent.

Exit codes: `0` success; `2` a refusal; `1` an unexpected failure. For `status`, `1` means a check failed and `2` that
one is incomplete.

**Evidence** goes to `D/evidence/`:

- the B15 tool's results and raw JSON-RPC transcripts for its operations;
- raw transcripts `RPC_release_*` and `RPC_fund_*` for the CLI's own `release` and `fund` reads and sends.

Transcripts name the endpoint by origin only. `install-artifacts`, `check-artifacts` and `unlock` make no RPC call. On
devnet `init` makes none either; in local mode it reads the genesis hash once, uncaptured.

## 4. Release assets

**Location.** The four assets are the only assets of the GitHub prerelease
[`psr1-devnet-alpha-assets-v1`](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1),
whose tag targets commit `b001e88f53e86405e09026a6d0b46b4ed61926cc`. Each one downloads from
`https://github.com/cirrusprotocol/psr1/releases/download/psr1-devnet-alpha-assets-v1/<asset>`. The location is only
a place to fetch bytes; the sizes and SHA-256 digests below are what the CLI accepts. The owner's anonymous download
check after publication matched all four sizes and digests.

The CLI admits each asset only at the SHA-256 recorded in the tracked manifest
[`tests/fixtures/zk/psr1_lite_v1/artifact_manifest.json`](../../tests/fixtures/zk/psr1_lite_v1/artifact_manifest.json)
and at the size pinned in the CLI. It installs the assets at the manifest's recorded location
(`~/.local/share/cirrus/zk_artifacts/psr1_relation_v1/devnet-alpha/<VK digest>/`). It never overwrites a different
file there.

| Asset | Bytes | SHA-256 | Used by |
|---|---|---|---|
| `PSR1_RELATION_V1_final.zkey` | 38,238,206 | `7a00019ad39fe2c026b5dec557dfd6193de44b63ae978f8a5d5e865d283a1f3a` | Groth16 proving |
| `PSR1_RELATION_V1.wasm` | 6,171,307 | `500e7881ce99c41912b4a6a7cc37dadc599ddaa528b85397dff3158300d89bd6` | witness calculation |
| `PSR1_RELATION_V1_verification_key.json` | 2,922 | `334969957f6a6d19578c0ee0619fa70d88aad6ad2f560737b224035150fdc31e` | local proof verification before any send |
| `PSR1_RELATION_V1.r1cs` | 21,675,340 | `fc20609551957ce38f8109494ff364b4e86c34170f7e07afa2a66be12a376dd5` | the prover's artifact-identity gate (digest only) |

These are the artifacts of the accepted keying, the ones the deployed verifier was built for. A newly generated key
would not verify on chain. The circuit source is part of the checkout. The setup files remain withheld; neither they
nor any intermediate key, witness, contribution entropy or key material is an asset.

## 5. Funding

`init` prints one **funder** address and four role addresses: depositor, sender payer, recipient payer and settlement
account. You fund the funder only. `fund` is **one operation**: it pays the three spending accounts up to the targets
below, in one transaction, exactly once.

| Account | `fund` target | Spent on |
|---|---|---|
| depositor | 25,000,000 | the 20,000,000 deposit; 5,000,000 remain |
| sender payer | 10,000,000 | D1 fees and the 244-byte publication record's rent (about 2.6M) |
| recipient payer | 10,000,000 | S2 fees, the nullifier marker's and the publication record's rent (about 3.5M) |
| settlement account | — | receives the 15,000,000 settlement |

**Funder balance.** The funder needs at least 45,895,880 lamports when the role accounts are empty; 0.05 SOL is
enough. `fund` refuses before signing if the funder holds too little, or if the payment would leave it below the
rent-exempt minimum.

**Persistence.** The transaction is persisted in `D/state/funder/fund.json` before it leaves the machine.

**Completion is terminal.** Once its own signature is finalized without error, or the accounts were already funded,
funding is complete. Rerunning `fund` after the deposit, the spend or any other balance change makes no RPC call and
never pays again; this CLI has no top-up feature.

**Reconciliation.** An unresolved funding transaction is settled only from its own signature status. The status, and
any balance read, must come from a context at or above a finalized slot whose block height is first observed.

- **Live:** while the transaction can still land, only its identical bytes are resent.
- **Expired:** once it can no longer land and every balance still equals what was observed before it was built, a
  new one is built from balances read at or above that floor.
- **Inconsistent:** if the balances moved without a status, `fund` refuses (`FUND_UNRECONCILED`) and builds nothing.
  Check the signature, run `status`, and continue with `deposit` if the minimums are met.
- **Failed:** a transaction that finalized with an error transferred nothing. A new one needs `fund --new-attempt`.

**Not returned by the demo:**

- the rent locked in the two publication records and the nullifier marker;
- the fees;
- the 5,000,000-lamport change note, which this CLI does not spend.

## 6. What to keep

There are three distinct needs, and each requires something different:

| To… | You need |
|---|---|
| **rediscover your notes** from chain history | `D/keys/recipient/psr_secret.json` alone (with a full-history endpoint and the deployment still in place). It never appears in terminal output, logs or evidence. Losing it loses the change note. |
| **resume or rerun this CLI** on the same demo | the **whole demo directory at the same absolute path**: `demo.json`, `record.json`, `progress.json`, `keys/`, `release/` and all of `state/`, including the **terminal** D1, S2 and funding records. Keep them for as long as you may run any command on the directory. |
| **prove and spend** | the four installed assets, a recovery of the note that this CLI recorded as complete (`RECOVERED_AS_EXPECTED`, whose membership root is still among the shard's 32 latest; otherwise recover again), and the funded visitor signing keys (`keys/recipient/payer.json` pays the fees; `settle.json` receives the settlement). |

`keys/` and `state/` hold the signing keys, the recipient secret and the recovered note data. Never publish or share
them.

**Backup.** `tar -C "$(dirname "$D")" -cpf demo-backup.tar "$(basename "$D")"`

**Restore.** Restore to the **same absolute path**, with `tar -C "$(dirname "$D")" -xpf demo-backup.tar`. The record
names the release file's path, and the role state is bound to the record's digest.

**Operation identity.** After a restore, rerunning `deposit`, `spend` or `fund` only re-verifies the recorded
attempts.

**Missing state.** Deleting `state/` would let the tool see "no prior deposit" and build a second one. `progress.json`
mirrors each attempt's identity, so `deposit`, `spend` and `fund` refuse (`STATE_MISSING`, `STATE_MISMATCH`) when the
state they name is missing or replaced.

## 7. Interruptions, throttling and other refusals

- **Interrupted or failed send** (Ctrl-C, crash, timeout, HTTP 429 or another RPC error after a transaction could
  have been sent, or a failed retry simulation):
  - None of these mean that nothing was sent.
  - Keep `state/` and rerun the same command **without** `--new-attempt`.
  - It reconciles the same attempt: it waits, resends its identical bytes or verifies the landing.
  - It never creates a second deposit, spend or funding transaction while the first can still land.
  - The `NEXT:` line names the attempt and how many envelopes and transmissions it has.
- **Refusal before an attempt exists** (for example a connection timeout during the pre-deposit check): the `NEXT:`
  line says that no attempt of the step exists, so nothing of it was signed or sent. Rerun the same command;
  `--new-attempt` is not needed. The recorded run met this once
  ([`VISITOR_DEMO_RESULT.md`](VISITOR_DEMO_RESULT.md) section 4).
- **Throttling that does not end the command:** the RPC client may print a `Server responded with 429 …` retry
  message and repeat the HTTP request. If the command then completes, its reported result stands. The attempt's
  persisted transmission count records the tool's own sends; it does not show HTTP-level retries made by the RPC
  client.
- **Failure after landing:** the step is done. Rerunning it only re-verifies.
- **`STATE_LOCKED`:**
  - A command is already running on the directory: wait for it.
  - A crash releases the demo lock automatically, but can leave the B15 tool's own `state/<role>/LOCK`.
  - `unlock --dir "$D" --role sender|recipient` removes that file only while holding the demo lock, and only if the
    process it names is gone.
- **`LOCK_UNAVAILABLE`:** `flock(1)` is missing, so that invocation did nothing at all. Anything an earlier run of
  the same operation may already have sent still stands; the `NEXT:` line restates it. Install `flock(1)` and rerun
  the same command without `--new-attempt`.
- **`ATTEMPT_RESOLVED_FAILED`:** the previous attempt's window closed and none of its transactions can land. Rerun
  with `--new-attempt`.
- **Recovery refused** (`HISTORY_INCOMPLETE`, `RECOVERY_INCOMPLETE`, HTTP 429):
  - Recovery never signs or sends. Each run is bounded:
    - `getBlock` calls are spaced 3 s apart, and a `Retry-After` of up to 60 s is honoured;
    - at most 20,000 requests and 200,000 listed signatures;
    - a 30-minute deadline;
    - 120 s per request, counted from dispatch through the complete response body and never past the deadline; a
      request whose headers or body stall is aborted, its body read is cancelled, and it is recorded in the
      transcript as a failed request;
    - a repeated or non-advancing history page stops it.
  - Wait and rerun, optionally with `--pace-ms`, `--deadline-s`, `--max-requests` or `--request-timeout-s`, or use
    an endpoint that serves full history.
  - An incomplete or unexpected recovery is never accepted for spending.
- **`ROOT_RETIRED`:** too many other transitions landed after your recovery. Recover again, then spend.
- **`TARGET_NOT_FRESH` / `TARGET_NOT_SELECTED`:** the deployment no longer matches the pinned target. Stop.

## 8. Limits of this demo

- **Shared deployment.** All visitors use the same program, shard, domain registration and lookup table. The
  operator keeps the upgrade, config-admin and lookup-table authorities. It can pause the config, deactivate the
  domain, close the table or upgrade the program. The CLI then refuses, and deposited devnet SOL may become
  unspendable.
- **Recovery reads the program's whole history, twice per run.** That is one `getTransaction` per program
  transaction and one `getBlock` per slot. Its duration grows with everyone's use, anyone can add transactions to
  that history, and the bounds above can end a recovery before it completes. An endpoint that no longer serves an old
  transaction or block makes every recovery refuse.
- **Root window.** A spend must use one of the shard's 32 most recent roots.
- **One endpoint per demo directory.** The state is bound to the deployment record, which includes the RPC URL.
  Choose the endpoint at `init`.
- **Platform.** Linux or WSL2 with `flock(1)` only.
- **Fixed amounts.** The CLI runs only the 20,000,000 / 15,000,000 / 5,000,000 round trip.

## 9. Local rehearsal mode

`init --cluster local --rpc http://127.0.0.1:8899 --chain-id <N≠2> --alt <ALT>` runs the same flow against a loopback
validator. That validator must hold the selected release at the pinned program id, with a provisioned config, shard
1, domain 1 and the canonical table. The target gate refuses public genesis hashes and chain id 2 in this mode, and
the B15 clean-source check is reported for information only. This mode is for development checks; it is not a reader
workflow and does not stand in for a public run.

## 10. Recorded result

[`VISITOR_DEMO_RESULT.md`](VISITOR_DEMO_RESULT.md) records one public-devnet run of sections 3 to 7, performed by the
project owner from commit `b001e88f…` on 2026-12-04 and 2026-12-05. It lists the D1 and S2 transactions, the
recovery and replay-check verdicts, the interruptions met on the way, and the run's qualifications: it ran on the
existing development machine, three of the four assets were already installed there, and it is not an independent
outsider trial. A run by any other reader is a separate result.
