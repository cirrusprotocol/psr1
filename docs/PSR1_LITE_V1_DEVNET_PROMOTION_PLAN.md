# PSR-1 Lite V1 — Devnet Promotion Plan and Runbook (B15, Model B)

This is the B15 promotion plan and runbook, written from the execution evidence of the one supervised public-devnet run
(2026-11-20 to 2026-11-21). It describes what ran, with which tool, under which gate, and what stopped or changed
the run. The outcome is recorded in
[`status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md`](status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md).

This document authorizes nothing. Every public action ran only under the owner's GO naming it. Any further public
action needs a new owner decision. E-12 surplus returns are **not authorized**.

## 1. Status and non-goals

- **Status.** Executed once. The owner accepted B15 Model B completion on 2026-11-21 after the independent result
  review.
- **Scope.**
  - One isolated program on public devnet, with no real value. Unaudited.
  - The proving keys come from the B10 devnet-only, single-contributor setup. The release is non-promotable beyond
    this demonstration (IC-09, PD-4).
- **Non-goals.**
  - mainnet, production readiness or an audit;
  - any unlinkability or anonymity claim;
  - production economics, throughput or contention;
  - reclamation of rent or change backing;
  - multi-operator coordination;
  - the legacy program `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq` and its balances. Neither was touched.
- **Not the local runner.** The B14 local-validator runner is not a public tool and was not used here. All public steps
  use the B15 tool below or the Solana CLI.

## 2. Promotion definition (Model B)

B15 Model B completes only when all of the following hold:
- these live classes are EXECUTED, all finalized on public devnet:
  - a D1 deposit to a distinct recipient;
  - recipient recovery and membership with the recipient's own secret only;
  - a recipient S2 spend;
- the execution evidence is independently reviewed;
- the owner accepts the outcome;
- the result is committed by the owner as F-7 under CP-1.

A readiness checkpoint, a green offline check or a deployment alone is not completion.

**Commit policy CP-1** (owner disposition PD-2):
1. One owner implementation commit: `411c556a1f1d5b00bdf31d9bc959e6c68635d364`, carrying `[freeze-ok]` under PD-5.
2. Execution under per-action GO.
3. One docs-only result commit after the independent result review, containing this file (F-2), F-7 and the
   [`status/README.md`](status/README.md) entry (F-3).

The F-1 preflight is served by the tool's `verify` command.

## 3. Pinned target

| Pin | Value |
|---|---|
| Endpoint / genesis | `https://api.devnet.solana.com` / `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` |
| Code release | commit `411c556a1f1d5b00bdf31d9bc959e6c68635d364` |
| Artifact | `--cfg psr1_b15_devnet` build, SHA-256 `04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92`. A clean rebuild must reproduce it exactly, or the release stops (PD-5) |
| Program / `chain_id` | `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` / 2 (local rehearsals keep 1) |
| Operator (upgrade, config-admin, ALT authority) | `2RgrWzD4r1vrkg8GvpcubjXEjhj76Y948JbpFD7dG4tv` |

These values are pinned in `scripts/ops/psr1_lite_v1_devnet_transfer.ts` (`PSR1_B15_SELECTED`). A deployment record
cannot retarget another cluster, program, artifact or `chain_id`.

## 4. Owner dispositions in force for the run

- **PB-2 custody.** The owner is the sole holder. The operator authority, the recipient secret and openings, the
  release, the proving artifacts, the record and the evidence are retained while any leaf lives. A physical backup is
  made after E-6 and after E-10, each into a new folder.
- **PB-3 first caller.** The first-caller risk is accepted for devnet. If the config is captured, ProgramData is
  prefunded or SIMD-0500 is present, the run stops and the program id is abandoned.
- **PB-4 authorities.** The operator keeps upgrade, config-admin and ALT authority. No `--final`.
- **PB-5 history.** The bounded-risk option: the sole public endpoint plus the retained raw evidence. E-8 must
  reconstruct the note before E-9. The version-1 fail-closed liveness risk is accepted.
- **PB-6 funding.** Option A: 7 SOL to the operator, 0.025 SOL to the sender depositor and 0.01 SOL to each payer.
  The owner signs E-1. The settlement account is not funded.
- **PB-7 GO.** One supervised run of E-0…E-11 with the commands below. Operator, sender and recipient steps are signed
  with the B15 custody keys. E-10a is authorized separately. Any stop ends the run until a new owner instruction.
- **PB-8 (E-12).** Not authorized.

## 5. Conventions

- `T` = `node -r ts-node/register scripts/ops/psr1_lite_v1_devnet_transfer.ts`, run from the repository root with
  `--record <deployment-record> --evidence <run-dir>/tool`.
- `<keys>/<role>` and `<state>/<role>` are the owner-held custody key and state directories. They are not part of this
  repository. `<r1cs>` is the B10 relation constraint file. `<ALT>` is the lookup table created at E-4. `<own>` is the
  recipient's published delivery value.
- **Captures.** Every step is captured by the unchanged evidence wrapper into a fresh run directory in the restricted
  evidence store. Each capture keeps exclusive stdout, stderr, exit-status and metadata files. The run is closed by a
  manifest and a bounded secret scan.
- **Tool guarantees.**
  - Every account read names a finalized floor.
  - The selected target is re-verified immediately before every signature and every (re)transmission.
  - Each transition is simulated before it is sent.
  - A purpose that is already LANDED is re-run only as `VERIFY_ONLY`.

## 6. Runbook

| Step | Action | Signer | Pass | Stop |
|---|---|---|---|---|
| E-0 | release binding and artifact digest; `T verify --phase observe`; raw target and balance reads; SIMD-0500 and feature reads; assessment | none | READY; owner balance covers the funding plus fees | any other |
| E-1 | 4 × `solana -u <endpoint> -k <owner-keypair> --commitment finalized transfer --allow-unfunded-recipient <dest> <SOL>` (7, 0.025, 0.01, 0.01) | owner | finalized; balances read back exactly | mismatch |
| E-2a | `T verify --phase pre-deploy --budget <budget_pre_deploy.json>` | none | READY | otherwise |
| E-2b | immediately before the CLI: genesis hash, program and operator public keys, artifact digest, SIMD-0500 absent, ProgramData absent, operator balance; create a fresh buffer keypair | operator custody | all equal | any difference |
| E-2c | `solana -u <endpoint> -k <operator-keypair> --commitment finalized program deploy --program-id <program-keypair> --upgrade-authority <operator-keypair> --buffer <buffer-keypair> <artifact.so>` | operator | exit 0; finalized deploy | read the buffer state; resume with the same `--buffer` or close it (owner decision) |
| E-2d | `T verify --phase post-deploy` | none | VERIFIED | MISMATCH |
| E-3 / E-3v | `T operator-init-config --keys <keys>/operator --state <state>/operator`, promptly / `T verify --phase post-config` | operator | exit 0 / VERIFIED | `CONFIG_CAPTURED` → abandon |
| E-4 / E-4v | `T operator-provision --keys <keys>/operator --state <state>/operator` (shard, domain-1 registration, ALT create and extend) / `T verify --phase post-provision --alt <ALT> --budget <budget_pre_send.json>` | operator | exit 0 / VERIFIED | any refusal |
| E-5 | PB-5 disposition recorded and in force | owner | recorded | absent → no E-7 |
| E-6 | `T recipient-keygen --keys <keys>/recipient`; publish `own` only; backup per PB-2 | recipient | — | — |
| E-7 | `T sender-deposit --keys <keys>/sender --state <state>/sender --alt <ALT> --recipient-own <own> --lamports 20000000 --r1cs <r1cs> --window 300` | sender | EXECUTED; first post-image COMPLETE | refusal |
| E-8 | `T recipient-recover --keys <keys>/recipient --state <state>/recipient --label r1 --expect 'unspent=20000000;spent=0'` | none (reads) | `RECOVERED_AS_EXPECTED` | otherwise: no E-9 |
| E-9 | `T recipient-spend --keys <keys>/recipient --state <state>/recipient --alt <ALT> --recovery r1 --settle-lamports 15000000 --change-lamports 5000000 --window 300 --r1cs <r1cs>` | recipient payer | EXECUTED; COMPLETE | otherwise |
| E-10 | `T recipient-recover … --label r2 --expect 'unspent=5000000;spent=1'`; backup per PB-2 | none (reads) | `RECOVERED_AS_EXPECTED` | otherwise |
| E-10a | `T recipient-replay-check … --alt <ALT> --recovery r2 --window 300 --r1cs <r1cs>`. Unsigned simulation only | none | `SAME_NULLIFIER_REFUSED` (6072) | otherwise |
| E-11 | E-7 and E-9 rerun as `VERIFY_ONLY` (zero sends); `T verify --phase post-transfer --alt <ALT> --expect-liability 5000000`; final finalized reads; transcript-freshness check; manifest; secret scan; result record → independent review | none | all pass | any failure |
| E-12 | surplus return | — | — | **not authorized** |

## 7. Deviations that occurred, and how each was handled

1. **E-0 checker defect.** The assessment checker had a schema defect. It was fixed narrowly under owner authority and
   re-run. The failed capture is retained.
2. **E-2c transport.** The GO named `--use-rpc`. That deploy stopped after 17 of 662 buffer writes ("Max retries
   exceeded"). The buffer state was read. Under a separate owner authorization, the deploy resumed against the same
   buffer and release over the default transport, and finalized.
3. **E-8 public-endpoint rate limits.** The public endpoint returned HTTP 429 to `getBlock`, and the first recovery
   refused fail-closed (`HISTORY_INCOMPLETE`). Under owner authorization, E-8 and E-10 then ran with a process-local
   `getBlock` pacing wrapper:
   - spacing of at least 3 s on a monotonic clock;
   - `Retry-After` honored up to 60 s;
   - no added retries.

   The wrapper is outside this repository, and no repository code changed. Success under pacing is not a permanent
   rate guarantee.
4. **Backup fingerprint.** The backup script's check of pre-existing files reported mismatches. They were resolved as
   an unstable-sort comparison defect: a culture-sensitive sort without a stable order, filtered without re-sorting.
   The resolution covers file metadata only. The new backup copies were verified separately by read-back hash.
5. **Transcript-freshness checker.** The original checker flagged two byte-identical HTTP retries inside one RPC call.
   A narrowly corrected checker, validated against 13 focused controls, passed. The original checker and its FAIL are
   retained.

Every failed capture stays visible in the evidence. A correction never rewrites one.

## 8. Success criteria and observed outcome

| Criterion | Observed |
|---|---|
| Deploy finalized at the pinned release | slot 524,380,660, `err` null; post-deploy 8/8 |
| Config and provisioning | post-config 13/13; post-provision 18/18 |
| D1 EXECUTED to a distinct recipient | slot 524,387,082; admit 20,000,000; one leaf |
| E-8 recipient recovery | `unspent=20000000;spent=0` |
| S2 EXECUTED | slot 524,738,508; settle 15,000,000; change 5,000,000 |
| E-10 change recovery | `unspent=5000000;spent=1` |
| E-10a replay refused | `Custom: 6072`, no send |
| E-11 verification only | zero sends; post-transfer 16/16; liability 5,000,000 |
| Independent review and owner acceptance | review found no blocker; owner accepted 2026-11-21 |

Signatures, Explorer links, accounting, limitations and continuing obligations are in the result
([`status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md`](status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md)).

## 9. After the run

- The 5,000,000-lamport change note is live. Custody and retention (PB-2/IC-14), history availability (PB-5/IC-22)
  and proving operability continue while it lives.
- The operator authorities stay as disclosed. The program remains upgradeable.
- E-12 surplus returns, any authority change, any further send and any external sharing of the raw evidence each
  need a separate owner decision. Sharing needs a separately sanitized copy, and the originals stay unchanged.
