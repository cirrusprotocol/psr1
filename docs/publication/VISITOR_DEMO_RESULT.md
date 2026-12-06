# PSR-1 Lite V1 — public-devnet visitor run: result

> **Experimental, devnet only.** No real value, not audited, not production- or mainnet-ready. The proving keys come
> from a DEV-ONLY, single-contributor setup and are non-promotable. This result makes no anonymity, unlinkability,
> performance or customer-adoption claim.

This document records one run of the W5 visitor workflow ([`VISITOR_DEMO.md`](VISITOR_DEMO.md)) on public devnet,
with freshly generated visitor credentials, against the deployed program. It is a subsequent visitor-workflow
demonstration. The B14 local rehearsal
([`PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md`](../status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md))
and the supervised B15 devnet run
([`PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md`](../status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md)) remain the
historical records and are unchanged.

## 1. Identity

| Item | Value |
|---|---|
| Executed source | commit `b001e88f53e86405e09026a6d0b46b4ed61926cc`, tree `ac8d56ef22f6d00ab5043894812b8ffaf92568c6`: the target of tag `psr1-devnet-alpha-assets-v1` |
| This document | added by a later, documentation-only revision ([`PROVENANCE.md`](PROVENANCE.md) section 11); that revision was not itself executed |
| Execution dates (UTC) | preparation on 2026-12-04; deposit, both recoveries, spend, replay check and final status on 2026-12-05 |
| Program and release | `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA`; `release` read the deployed bytes and verified SHA-256 `04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92` |
| Endpoint | `https://api.devnet.solana.com` |
| Proving assets | the four assets of the prerelease [`psr1-devnet-alpha-assets-v1`](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1), at the sizes and SHA-256 digests in [`VISITOR_DEMO.md`](VISITOR_DEMO.md) section 4 |
| Environment | Node 20.18.0, npm 10.8.2, Git 2.43.0, util-linux `flock` 2.39.3; Linux under WSL |

## 2. Who ran it, and on what

- The project owner ran it, not an independent outside reader.
- **The machine was the existing development machine, not a pristine one.** At `install-artifacts`, the proving key,
  the witness WASM and the verification-key JSON were already installed at the manifest location. Each passed its
  hash check and was kept; only the R1CS was newly installed.
- The run used a fresh clone of the release tag, whose commit and tree were checked, then `npm ci`, a new demo
  directory, and new visitor credentials, recipient secret and state from `init`.
- The four assets were downloaded from the release for this run and passed their hash checks. Separately, the
  owner's anonymous download check after publication matched all four sizes and digests.

## 3. Sequence and results

| Step | Network effect | Result |
|---|---|---|
| `install-artifacts`, `check-artifacts` | local only | three assets kept as already installed, the R1CS installed; checks passed |
| `init` | local only | fresh credentials, recipient secret and state |
| `release` | read | deployed bytes verified at `04f716e5…de92` |
| funding transfer | outside the CLI | 0.05 devnet SOL to the funder address |
| `fund` | signs and sends | the role funding landed once (one attempt) |
| `status` | read | `VERIFIED` |
| `deposit` (D1) | signs and sends | `EXECUTED`, attempt `D1#1`; 20,000,000 lamports admitted; slot 529745398; first post-image `COMPLETE`; reported proof time 3.319 s |
| `recover` (r1) | read | `RECOVERED_AS_EXPECTED` for `unspent=20000000;spent=0`; leaf 2: 20,000,000 lamports, `UNSPENT` |
| `spend` (S2) | signs and sends | `EXECUTED`, attempt `S2#1`; 15,000,000 lamports settled to `F2ASmGQ2tcNfPnfMYtAzBWG4C6nRMtPs35MhQwkWjhjg`; 5,000,000 retained as a change note; slot 529746353; first post-image `COMPLETE`; reported proof time 3.449 s |
| `recover` (r2) | read | `RECOVERED_AS_EXPECTED` for `unspent=5000000;spent=1`; leaf 2: 20,000,000 lamports, `SPENT`; leaf 3: 5,000,000 lamports, `UNSPENT` |
| `replay-check` (from r1) | unsigned simulation | `SAME_NULLIFIER_REFUSED`, classification `REFUSED_NULLIFIER_CONSUMED`, custom error 6072; `signed` false; no transaction sent |
| `status` (final) | read | `VERIFIED`, `notPassing` empty; funding, D1 and S2 `LANDED`; D1 and S2 each one attempt, one envelope and one transmission; both recoveries keep their verdicts; checkout clean |

Transactions (Solana Explorer, devnet):

- D1 deposit: [`21miVyoQ…77Qx`](https://explorer.solana.com/tx/21miVyoQgDUsQsC6MYcAADwZmnrcXnVkPRERN3hyicMWzmnt9hFBFiUfayqoE9PuLRte9TCEfV95B7yKtPit77Qx?cluster=devnet)
  — `21miVyoQgDUsQsC6MYcAADwZmnrcXnVkPRERN3hyicMWzmnt9hFBFiUfayqoE9PuLRte9TCEfV95B7yKtPit77Qx`
- S2 spend: [`4B5YWjh8…7qBp`](https://explorer.solana.com/tx/4B5YWjh8MrwSkXdJVTwDeVdce9N3mDPSogoejgpAkJUDacZaRAijmA3vuCKEkxW2b8CkVajRwB6XxEyCfnqB7qBp?cluster=devnet)
  — `4B5YWjh8MrwSkXdJVTwDeVdce9N3mDPSogoejgpAkJUDacZaRAijmA3vuCKEkxW2b8CkVajRwB6XxEyCfnqB7qBp`

**Recoveries (observations, not benchmarks).** The first recovery made 47 requests in 49,138 ms; the second made 55
requests in 56,953 ms. The acquisition signature counts, 14 and 16, count two passes over the program's history:
seven signatures per pass in the first recovery and eight in the second. They are not 14 or 16 distinct transactions.

## 4. Interruptions

- **Before D1.** The first `deposit` invocation, on 2026-12-04, refused with a `ConnectTimeoutError` during its
  pre-deposit check, before any deposit attempt existed. Its output stated that nothing was signed or sent. The
  ordinary rerun on 2026-12-05, without `--new-attempt`, created attempt `D1#1`, which landed.
- **During D1 and S2.** Both commands printed HTTP 429 retry messages and then completed. The tool's retained
  JSON-RPC transcripts record 6 (D1) and 8 (S2) HTTP 429 responses, all to read or simulation requests, and one
  `sendTransaction` request for each transition.
- **What the counts show.** "One attempt, one envelope, one transmission" are the tool's persisted counts of its own
  sends. They do not by themselves establish that no HTTP-level retry occurred.
- **Before funding.** A `status` read taken before `fund` reported `MISMATCH`. Its only failing checks were the three
  role accounts, which were still empty, as expected at that point.

## 5. Balances after the run

- This visitor's remaining note is the 5,000,000-lamport change note (leaf 3). The CLI does not spend it.
- The settlement account received 15,000,000 lamports.
- The shared domain-1 registration's expected liability was 5,000,000 lamports before D1, 25,000,000 after D1 and
  10,000,000 after S2. The 10,000,000 includes the earlier B15 change note. It is a global value of the shared
  registration, not this visitor's balance.
- The demo does not return the rent of the two publication records and the nullifier marker, or the fees.

## 6. Evidence basis

- **Reported.** The results above are the owner's execution results, taken from the run's terminal output.
- **Cross-checked against retained captures.** These values match the run's retained non-secret evidence: the CLI's
  progress record, and the B15 tool's result files and JSON-RPC transcripts. They cover:
  - the source identity the B15 tool recorded in each of its result files: `status`, the pre-deposit and pre-spend
    checks, D1, both recoveries, S2 and the replay check (head `b001e88f…`, tree `ac8d56ef…`, no local changes or
    untracked files);
  - the D1 and S2 signatures, slots, amounts, attempt, envelope and transmission counts, first post-images and proof
    times;
  - both recovery verdicts, expectations and owned leaves, and the request counts (47 and 55 transcript entries) and
    per-pass signature counts;
  - the replay-check verdict, classification, error 6072 and `signed` false;
  - the final status verdict with no failing required check;
  - the SHA-256 of the retained release bytes and of the four downloaded assets.
- **Terminal output only.** These rest on the run's terminal output alone:
  - the `ConnectTimeoutError` name (the retained transcript of that invocation records one failed request,
    `fetch failed`);
  - the wording of the 429 retry messages;
  - the recovery durations;
  - the npm, Git and `flock` versions;
  - the funding amount;
  - the artifact-installation actions;
  - the anonymous download check.
- **Not performed.** No independent finality check beyond the tool's own finalized reads, and no new chain read for
  this document. The raw evidence is retained privately and is not published.

## 7. Limits

- **One run.** This was one owner-run execution on the development machine. It is not an independent outsider
  trial or a pristine-machine installation, and it does not show that W5 will work for another reader, machine or
  endpoint, or later.
- **Setup trust.** Publishing the four assets does not change the DEV-ONLY, single-contributor setup limitation. The
  setup files remain withheld.
- **Shared deployment.** The operator keeps the upgrade, config-admin and lookup-table authorities, and the deployment
  may change ([`VISITOR_DEMO.md`](VISITOR_DEMO.md) section 8).
- **RPC and history.** Recovery depends on an endpoint that serves the program's full history. Its duration grows
  with that history.
- **No privacy claim.** The funding step links every demo account to one funder address in public. No anonymity,
  unlinkability, customer-adoption or market claim is made.
- **Timings.** The proof and recovery times above are single observations on one host, not benchmarks.
