# PSR-1 Lite V1 — B14 local-validator rehearsal result

This document records the final ordered run of the B14 local-validator rehearsal (`#4` of the V7 §4.1 file plan) after
the V7-IR01-1 repair and the PR-01 repair of §7.4 snapshot request bounds. Every figure is derived from retained evidence of that run; the measurement block is copied byte
for byte from the run's `measurements.md`. Evidence lives outside the repository in the external store
`MSG/B14_LOCAL_VALIDATOR_EVIDENCE/` (final run directory `final_20261112T174250Z`). The repository post-run gates (AC-19's `cmp` and
personal-path checks, AC-22 and IA-1) run after this file exists; their results are recorded in the external result
record, not here. The session's own post-checks (§4) are a different, narrower check. AC-23 (commit) is pending its own
authorization. The results below are execution results; contractual acceptance is for independent review.

## 1. Governing records

| Record | File | Complete SHA-256 |
|---|---|---|
| V7 (sealed contract) | restricted record | `afafd1a45744b77c33cc3c139820bf051fa142fa72edf5d8a291873fd97e6264` |
| V7 owner adoption and seal record | restricted record | `bf7defb1b18d69bbc81cd3e46a903bc653469185ad019f042fda988f94a9ad59` |
| Venue amendment review (V7-NETNS-1 = §5 A–F) | restricted record | `08b9372c97e4f8824c5490d518eb62d0554d85fffdc1cfd22b136551f4b02c0f` |
| V7-NETNS-1 owner adoption and seal record | restricted record | `f30eed3d9b437a22ffc15a34d73bc3b5fb1fbcf4bff65d6a3331907ed18ffc9e` |
| Implementation review (IR-01…IR-05, VG-01) | restricted record | `e75b4ba0d16418dc9c8c4116c244ccb85a6974e2e58f4f237ae3f34136657f38` |
| IR-01 resolution report (V7-IR01-1 = its quoted operative text) | restricted record | `fb43d6b19d909915672689b7d1be6827c2c4a291b242987cb18bcbc89c092234` |
| V7-IR01-1 owner adoption and seal record | restricted record | `ebb09dc81f4a622103e83eaf20fe97eaf9030e5f1d22321ba545e5fb21c37710` |
| Repair review (PR-01: §7.4 snapshot request bounds) | restricted record | `45019352f7bc504bb605a1c0f3023eb9054247d9f7b07e7ac441d8f3cad85a59` |

V7-NETNS-1 is NAR §5 A–F, bytes `[16975, 26729)`, SHA-256 `ad87460fdfd1a425f4672b90db895acd7f01c02a3d91d22aaa78f192bde14fe8`, a venue-only addendum. V7-IR01-1 is the quoted
operative text of the IR-01 resolution report, bytes `[19175, 21228)`, SHA-256 `44f8d20e2cfbd50a45eed15721803f7bc39a397f3267fddf6aa64cdd8a929b9c`. It changes only V7 §8.6 steps 8
and 9 and the AC-15 text it names; §7.4 is unchanged. Every other V7 requirement is unchanged. The repair review
(PR-01) amends nothing: it applies unchanged §7.4 to the acceptance post-state snapshots.

## 2. Identities and path accounting

- H: branch `feat/psr1-b14-local-validator`, HEAD `500cc11fe6f19a898c024ef0042cf42f09e87dec`, tree `96099e7bee406c782df2a15ea7f7a42c413f5255` (the authorized baseline); nothing staged.
- Program `.so` rebuilt in this run with `anchor build --ignore-keys`: `79c77afeec6a5a14401e43acdf6a748fa259c0d6bd653c06ca0bbe5b9920b0d3`, 669464 bytes; mock marker absent;
  non-mock guard exit 0.
- Validator: `solana-test-validator 3.1.13 (src:437252fc; feat:534737035, client:Agave)`.

| # | Path | Op | SHA-256 at the final run |
|---|---|---|---|
| 1 | `scripts/ops/psr1_lite_v1_submission.ts` | ADD | `6cd831674d00e004346aa0ace80c474f7cb8415d76512fa676dd382b6d1cf165` |
| 2 | `tests/psr1_lite_v1_e2e.ts` | ADD | `f4936b9922cbdbff6eca3bed316ef1c9bfebce798d36af640690f32a54a7c07a` |
| 3 | `scripts/run_all_tests.sh` | MODIFY (additive) | `b5ed06cd36f725b1168bdb40a2f6ba16a66f7c708b60fa3b6f684b46ad1aa48e` |
| 4 | `docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md` | ADD | this file (digest in the external record) |

This file was absent during the run and was generated afterwards; the previous version is retained in the run
directory. Every other tracked file is byte-identical to the entry capture (`pre/18_tracked_sha256` against the entry
baseline; the only difference is #3).

## 3. Commands of the final run

All captured with the unchanged `run.sh` (`065ca2ef…54a5`). `H` is the repository root, `MSG/` the message store,
`ROOT/` the research root.

| Capture | argv | Exit | stdout SHA-256 |
|---|---|---:|---|
| `pre/00_git_head` | `git --no-optional-locks rev-parse HEAD` | 0 | `4952a9a684ee6f3bc4778f98539860764f7e28b6045a1d7b56702aadfff989de` |
| `pre/01_git_tree` | `git --no-optional-locks rev-parse HEAD\^\{tree\}` | 0 | `5d958099cd17d373782cb84e7abedcef3753953d7ed82fa7984796866d18621a` |
| `pre/02_git_branch` | `git --no-optional-locks symbolic-ref --short HEAD` | 0 | `277e854beff58dac66509cf10dfe5296c841ba2228b0e9619af9d98a710b866b` |
| `pre/03_git_status` | `git --no-optional-locks status --porcelain=v1 -uall` | 0 | `62968d986d6642bdf61492d2a5bc5c1d9e4e7f7e3e625001f0cc82d2a4a2097e` |
| `pre/04_git_staged` | `git --no-optional-locks diff --cached --name-only` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `pre/05_ver_solana` | `solana --version` | 0 | `35a0b430f47d6bff0b83fd05bdb4463337c13b6bedf40c8c6082a477768391e1` |
| `pre/06_ver_validator` | `solana-test-validator --version` | 0 | `b5021f2087c77e78f38930c15d55dbdd9507db9d7dad394e871e7e8c85f0549d` |
| `pre/07_ver_anchor` | `anchor --version` | 0 | `e6b0da350e448af2b4b2647110433b0c7282698884f0aa118fca13f7b9c9e53b` |
| `pre/08_ver_node` | `node --version` | 0 | `d85aaae22c42de8cbe257b6a027960f678fc8f27e2ed4ab00691bab0e69967cd` |
| `pre/09_ver_rustc` | `rustc --version` | 0 | `62b5c37aaa2182e71e4741c0b003df6fd1d30cdbc5d2f25ac17d1a42ecc2f02c` |
| `pre/10_ver_cargo` | `cargo --version` | 0 | `d9c53b5819cae0544e68a6d49a19524be2b76c6240870657966218a6f8ba369c` |
| `pre/11_anchor_build` | `env -u FORCE_COLOR anchor build --ignore-keys` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `pre/12_so_sha256` | `sha256sum target/deploy/shielded_pool_anchor.so` | 0 | `c843729d5fb67ae99c10c7d4ec19519dcbe19ccc32c6c9307d33dd6c37523eda` |
| `pre/13_so_size` | `stat -c %s target/deploy/shielded_pool_anchor.so` | 0 | `d2197196a8b10931ed9388cd7be9a4a93058f03d3d73d003afaa28a62859b919` |
| `pre/14_mock_marker_absent` | `test \! -e target/deploy/.shielded_pool_anchor_mock_verifier_local_test_only` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `pre/15_non_mock_guard` | `bash scripts/ops/check_deploy_artifact_not_mock.sh target/deploy/shielded_pool_anchor.so` | 0 | `ca61d57814a80fd4b62401c0c930c9e0a1ecd38fb1fe550fade214a10cf82e03` |
| `pre/16_git_status_postbuild` | `git --no-optional-locks status --porcelain=v1 -uall` | 0 | `62968d986d6642bdf61492d2a5bc5c1d9e4e7f7e3e625001f0cc82d2a4a2097e` |
| `pre/17_ignored_listing` | `git --no-optional-locks status --porcelain=v1 --ignored` | 0 | `9f5acfb42a09b281f93207cd00a726ae149e154fa4230b44eddca6b59b984101` |
| `pre/18_tracked_sha256` | `bash -c git\ --no-optional-locks\ ls-files\ -z\ \\|\ xargs\ -0\ sha256sum` | 0 | `31449b009a7b6dafd2aaae4c55428781e7b3374189f0803b9b3443d11a3eb928` |
| `pre/19_impl_sha256` | `sha256sum scripts/ops/psr1_lite_v1_submission.ts tests/psr1_lite_v1_e2e.ts scripts/run_all_tests.sh` | 0 | `ab4eb8326be9f5fd51b0211d515fc759fc7e5cfefce9885be96b3f66cf0db934` |
| `session/psr1_e2e` | `env -u FORCE_COLOR B13_LOCAL_R1CS_PATH=ROOT/b10_keying_20260929/r1cs/out_attempt1/PSR1_RELATION_V1.r1cs PSR1_B14_EVIDENCE_DIR=MSG/B14_LOCAL_VALIDATOR_EVIDENCE/final_20261112T174250Z/session/evidence bash scripts/run_all_tests.sh --psr1-e2e` | 0 | `450708ebf1db9b7477997d0fbd7cb5bc5c8a86f025eaffd244a077d8617ededa` |

## 4. Venue (V7-NETNS-1)

Execution context: an unprivileged shell context, captured anew by the N0 supervisor. Recorded ancestry:
omitted from this public copy (retained in the restricted B14 evidence of run `final_20261112T174250Z`). Supervisor: uid/gid 1000/1000, `user:[4026531837]`, N0 `net:[4026531840]`, CapEff `0000000000000000`, NoNewPrivs 0,
Seccomp 0.

| Stage | Result |
|---|---|
| Pre-loopback identity handshake | flushed with the directory before loopback; 19/19 checks pass. Worker N1 `net:[4026532231]` / `user:[4026532230]`, maps `0 1000 1`, setgroups deny; worker CapEff `000001ffffffffff` (in N1's user namespace), NoNewPrivs 0, Seccomp 0; pid/mnt/uts/ipc/cgroup/time shared |
| N1 topology | only `lo` (UP), `127.0.0.1/8` and `::1/128`, no usable route; netlink and supervisor `/proc` views agree; kernel reject/null IPv6 routes identified: 2 |
| Validator | §5.1 step-4 argv unchanged; executable digest pinned; started in N1 as a child of the worker |
| Health | 2 slot probe(s), ready after 1.057 s of the 30-second bound (blocking probe time included) |
| Three ports | each IPv4 listener held exclusively by the validator; table below |
| N0 socket tables | the validator's inodes absent from N0 tcp/tcp6 and from N0 `ss` |
| N0 connections (venue gate) | REFUSED_ALL: 9 attempts, each `ECONNREFUSED` |
| Feature status (§9.5) | `solana feature status --url http://127.0.0.1:8899` run by the worker in N1 before the suite: exit 0, 35580 bytes of stdout retained in full in the venue record (SHA-256 `7736f2b575d2503bc3e333be67782e9c0619feed1c43f09836adc854b54e9e02`) |
| Runner | actual runner pid observed in N1 by the supervisor (not the `npx` launcher) |
| E-01 | the runner's own observations: 17 predicates, all pass; and, on its request during E-01, fresh worker (N1) and supervisor (N0) raw captures judged by the runner: 21 predicates, all pass (UP link, every routing table through netlink, route lookups, `/proc` views from both sides, listener inodes from three views, N1 and N0 `ss`, N0 tables, 9 N0 connection attempts all refused, the feature-status record) |
| Teardown | suite exit 0; validator terminated (exit -15); ledger removed after diagnostics were preserved |
| Cleanup scan (bounded) | among readable processes, none remained in N1 or the worker group; 20 process network namespaces were unreadable and stay UNKNOWN, not checked absence |
| Session statuses | suite 0, venue PASS, cleanup PASS, post-checks PASS; session exit 0. The session post-checks compare the named repository files, Git state and N0 topology before and after; they are not the repository post-run gates |

| Port | Actual bind (as observed) | Socket inode → holder pid(s) | Ownership checks | IPv6 listener |
|---|---|---|---|---|
| 8899 | 0.0.0.0 (IPv4 wildcard; not a literal loopback bind) | 19797 → [4968] | all pass | none |
| 8900 | 0.0.0.0 (IPv4 wildcard; not a literal loopback bind) | 18617 → [4968] | all pass | none |
| 9900 | 0.0.0.0 (IPv4 wildcard; not a literal loopback bind) | 16250 → [4968] | all pass | none |

Wildcard binds are recorded as observed and never relabeled as loopback. The runner's direct read of the supervisor's
namespace links from N1 failed and is recorded as UNKNOWN, never as a pass; this run does not establish the kernel
cause of that failure (the ptrace access check across user namespaces is a plausible explanation, an inference only).
N0 is established instead through the supervisor's own flushed identity record and its fresh E-01 observations. The
E-01 holder scan could not read 19 processes; those are UNKNOWN as well.

Recipient-only processes (namespaces observed from `/proc` before INIT; IPC protocol unchanged):

| RRP | INIT | Class | Exit | Namespace observation | In the runner's namespaces |
|---|---|---|---:|---|---|
| NB-1a | yes | PROTOCOL_REFUSAL | 0 | available | True |
| NB-1b | yes | PROTOCOL_RESULT | 0 | available | True |
| RCV-1 | yes | PROTOCOL_RESULT | 0 | available | True |
| RCV-2 | yes | PROTOCOL_RESULT | 0 | available | True |
| RCV-SKC | yes | PROTOCOL_RESULT | 0 | available | True |
| RCV-W1 | yes | PROTOCOL_REFUSAL | 0 | available | True |
| RCV-W2 | yes | PROTOCOL_RESULT | 0 | available | True |
| RRP-SF | no (RRP-SF control) | STARTUP_FAILED/BOOT_LOAD | 1 | available | True |

## 5. Acceptance (suite side of the final run): execution results

| Check | Case | Result |
|---|---|---|
| AC-01(suite) | E-00 | suite check PASS (execution) |
| AC-02 | E-01 | suite check PASS (execution) |
| AC-03 | E-02 | suite check PASS (execution) |
| AC-04 | E-03 | suite check PASS (execution) |
| AC-05 | E-04 | suite check PASS (execution) |
| AC-06 | E-05 | suite check PASS (execution) |
| AC-07 | E-06 | suite check PASS (execution) |
| AC-08 | E-07 | suite check PASS (execution) |
| AC-09 | E-08 | suite check PASS (execution) |
| AC-10 | E-09 | suite check PASS (execution) |
| AC-10(build) | S2-PROVE | suite check PASS (execution) |
| AC-11 | E-10 | suite check PASS (execution) |
| AC-12 | E-11 | suite check PASS (execution) |
| AC-13 | E-12 | suite check PASS (execution) |
| AC-14 | E-13 | suite check PASS (execution) |
| AC-15 | E-14 | suite check PASS (execution), under §8.6 as amended by V7-IR01-1 |
| AC-16 | E-15 | suite check PASS (execution) |
| AC-17 | E-16 | suite check PASS (execution) |
| AC-18 | E-17 | suite check PASS (execution) |
| AC-19(suite) | E-18 | suite check PASS (execution) |
| AC-20 | E-19 | suite check PASS (execution) |
| AC-21 | E-20 | suite check PASS (execution) |
| AC-24 | E-03 | suite check PASS (execution) |
| AC-25 | E-21 | suite check PASS (execution) |

AC-01's entry part is the pre phase above (baseline identity, rebuild, digests, guard). AC-19's `cmp` and
personal-path checks, AC-22 and IA-1 run after this file exists and are recorded externally. AC-23 is PENDING.

## 6. RT-3 under V7-IR01-1 (AC-15)

Order, by tap index: E1′'s pre snapshots (A) 1142–1147; step 6 sends E1′ at 1158; step 7 refuses with no request;
E1′'s finalized outcome at 1187 (slot 922); its post snapshots (B) 1188–1193, each requested with `minContextSlot`
922; RT3-CTL's pre snapshots 1194–1195; the precondition at 1196 (`isBlockhashValid` true) and 1197 (confirmed
block height 954 ≤ `lastValidBlockHeight` 993); the RT3-CTL send at 1198 (the retained E1 bytes,
`skipPreflight` true); its finalized outcome at 1227 (slot 955 > `wHi(D3)` 888, `{"InstructionError":[1,{"Custom":6055}]}`); its post snapshots (D)
1228–1233, each requested with `minContextSlot` 955; `reconcile("RT3")` from tap 1234. The only forwarded sends
from the first A read to the last D read are 1158, 1198. E1′'s post snapshots precede the RT3-CTL send.

| Transaction | Account | Own meta delta | Own snapshot delta | Pair contexts | Post request |
|---|---|---:|---:|---|---|
| RT-3 E1′ | C | -1000000 | -1000000 | `890` → `923` | requested `minContextSlot` 922 |
| RT-3 E1′ | P_C | -2599120 | -2599120 | `890` → `923` | requested `minContextSlot` 922 |
| RT-3 E1′ | registration | 1000000 | 1000000 | `890` → `923` | requested `minContextSlot` 922 |
| RT3-CTL | C | 0 | 0 | `923` → `955` | requested `minContextSlot` 955 |
| RT3-CTL | P_C | -10000 | -10000 | `923` → `955` | requested `minContextSlot` 955 |

State relations on E1′'s pair: liability 2000000 → 3000000; frontier(2) `nextAppendIndex` 2 → 3; D3′ record
ABSENT → PRESENT; D3 record ABSENT → ABSENT. Registration, frontier(2) and the D3′ record are byte-identical across RT3-CTL.

Coverage given up by the owner-adopted amendment: RT3-CTL is submitted after E1′ is finalized and its bounded post
snapshots are acquired, so this run does not show the original being submitted while the replacement is still in
flight. Independent per-transaction accounting (§7.4) is kept: both ACCOUNTING_BEGIN/RESULT pairs above are OK.

## 7. Further repaired observations in this run

- **ALT-04 (§7.4):** ADMIN −`fee` (5000) on its own meta and on its own snapshot pair (pre read before the
  submission, post read requested at `minContextSlot = s_d`); a record inventory of 12 addresses
  (nullifier marker: 2, 2 existing; publication record: 10, 6 existing) is byte-identical before and after.
- **D1 and S2 (§9.4):** simulated `err` and the normalized inner-instruction multiset (index, program, type, account
  roles, amount and size) equal the executed ones: D1 2 instructions, S2 2. Simulated amounts pass the
  ingress (`I-SIM`); executed amounts are read from the instruction bytes. Logs and compute units are recorded, not
  compared.
- **Fees (§10):** for D1 and S2, `getFeeForMessage` on exactly the sent message precedes its first transmission
  (10000 and 5000; `meta.fee` 10000 and 5000). The read sits in the `simulateFirst` branch before the
  payer reading; T2 remains the last read before every send, and no replacement request carries it.
- **Wall clock (§10):** send-to-confirmed and send-to-finalized for all 24 awaited signatures, every landed
  transaction included (table in §9).
- **Feature status (§9.5)** and **E-01's fresh observations:** §4.
- **§7.4 post-state request bounds (PR-01):** the N3 and N4 isolation reads, V-1's five post-state reads, the RT-1
  and RT-2 record reads and the E-02 provisioning readbacks are requested at finalized with `minContextSlot` equal to
  the finalized slot of the transaction they follow (for E-02, of the transaction that writes the account); pre
  snapshots keep their unbounded reads. #2's snapshot reader refuses a returned context below the requested bound.
  The per-read request and context table is in the external result record.

## 8. §14.2 events

- **Venue (contract conflict, resolved by the owner).** V7's literal loopback bind was unsatisfiable on the pinned
  test-validator (wildcard listeners). The owner adopted V7-NETNS-1; this run uses that venue.
- **RT-3 schedule (resolved by the owner).** An earlier implementation awaited E1′ before RT3-CTL (a deviation from
  §8.6). Restoring V7's order produced a run where both transactions finalized in one slot, so §7.4's per-transaction
  snapshot equations could not be established. The owner adopted V7-IR01-1; this run implements it.
- **RD-1 repairs** (each in #1–#3, with retained evidence): E-01's N0 handling; AC-06(2) frontier identification;
  the R-4 static-policy labels; CS-F15's exact-argument witness; RD-2's circuit-path constant; then IR-01 (causal
  observation pairs), IR-02 (ALT-04 accounting and record inventory), IR-03 (fresh E-01 observations), IR-04 (simulation
  against execution), IR-05 (feature status, pre-send fee estimates, send timings) and two launcher review findings
  fixed before the previous final run (an E-01 runner-discovery race in the supervisor loop, and a whitespace
  slip); then PR-01 (§7.4 request bounds on the N3/N4 isolation, V-1, RT-1/RT-2 record and E-02 readback
  snapshots, and the below-bound refusal in #2's snapshot reader), the only source change since that run.
- **Earlier runs** (retained, none superseded in place): `final_20261109T131004Z`, `final_20261109T132128Z`,
  `final_20261109T135544Z` and `final_20261112T112345Z`, and the IR-01 diagnostic and mechanism-validation sessions.
- **RD-3:** none in this run. Slot facts: RT-3 `s0` 828, `wHi(D3)` 888, step-4 block height 921; ALT
  `s_d` 987, `s_q` 1018, landing 1019.
- **STOP:** none.

## 9. Measurements

<!-- B14_MEASUREMENTS_BEGIN -->
| Transaction | Wire bytes | Message bytes | Signatures | Lookups (w/r) | Zero-lookup bytes | Fee | Fee estimate before the send | CU consumed | Simulated CU | err |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---|
| P-01 | 323 | 258 | 1 | 0 (0/0) | — | 5000 | — | 11555 | — | null |
| P-02 | 287 | 222 | 1 | 0 (0/0) | — | 5000 | — | 17692 | — | null |
| P-03 | 287 | 222 | 1 | 0 (0/0) | — | 5000 | — | 14692 | — | null |
| P-04 | 279 | 214 | 1 | 0 (0/0) | — | 5000 | — | 16655 | — | null |
| ALT-01 | 252 | 187 | 1 | 0 (0/0) | — | 5000 | — | 10511 | — | null |
| ALT-02 | 412 | 347 | 1 | 0 (0/0) | — | 5000 | — | 7245 | — | null |
| T-3b | 1232 | 1167 | 1 | 0 (0/0) | — | 5000 | — | 150 | — | {"InstructionError":[0,"InvalidInstructionData"]} |
| D1 | 822 | 693 | 2 | 1 (2/2) | 912 | 10000 | 10000 | 229982 | 229982 | null |
| D1-RFR | 822 | 693 | 2 | 1 (2/2) | — | 10000 | — | 34504 | — | {"InstructionError":[1,{"Custom":6070}]} |
| N3-SKIP | 823 | 758 | 1 | 1 (2/2) | — | 5000 | — | 29908 | — | {"InstructionError":[1,{"Custom":6054}]} |
| N4 | 823 | 758 | 1 | 1 (2/2) | — | 5000 | — | 175370 | — | {"InstructionError":[1,{"Custom":6035}]} |
| S2 | 823 | 758 | 1 | 1 (2/2) | 913 | 5000 | 5000 | 240664 | 240664 | null |
| V-1 | 823 | 758 | 1 | 1 (2/2) | — | 5000 | — | 237814 | — | {"InsufficientFundsForRent":{"account_index":3}} |
| V-2 | 663 | 534 | 2 | 1 (2/2) | — | 10000 | — | 186969 | — | null |
| RT-1 E1 | 822 | 693 | 2 | 1 (2/2) | — | 10000 | — | 232988 | — | null |
| RT-2 E2 | 822 | 693 | 2 | 1 (2/2) | — | 10000 | — | 232826 | — | null |
| RT3-CTL | 822 | 693 | 2 | 1 (2/2) | — | 10000 | — | 29618 | — | {"InstructionError":[1,{"Custom":6055}]} |
| RT-3 E1′ | 822 | 693 | 2 | 1 (2/2) | — | 10000 | — | 231470 | — | null |
| ALT-04 | 209 | 144 | 1 | 0 (0/0) | — | 5000 | — | 3151 | — | null |
| ALT-PROBE | 822 | 693 | 2 | 1 (2/2) | — | 10000 | — | 29622 | — | {"InstructionError":[1,{"Custom":6055}]} |

| Awaited signature | Send to confirmed, ms | Send to finalized, ms | Status polls |
|---|---:|---:|---:|
| FUNDING | 507.5 | 13554.4 | 28 |
| FUNDING | 13556.0 | 13556.0 | 1 |
| FUNDING | 13555.7 | 13555.7 | 1 |
| FUNDING | 13555.5 | 13555.5 | 1 |
| P-01 | 508.9 | 13055.5 | 27 |
| P-02 | 503.7 | 13553.0 | 28 |
| P-03 | 504.8 | 13060.3 | 27 |
| P-04 | 505.1 | 13565.3 | 28 |
| ALT-01 | 506.3 | 13055.4 | 27 |
| ALT-02 | 504.5 | 13552.2 | 28 |
| T-3b | 504.8 | 13053.9 | 27 |
| D1 | 517.3 | 13063.9 | 27 |
| D1-RFR | 504.6 | 13558.1 | 28 |
| N3-SKIP | 506.7 | 13557.8 | 28 |
| N4 | 503.6 | 13550.1 | 28 |
| S2 | 518.9 | 13567.6 | 28 |
| V-1 | 506.9 | 13044.5 | 27 |
| V-2 | 514.5 | 13058.3 | 27 |
| RT-1 E1 | 623.9 | 13675.8 | 28 |
| RT-2 E2 | 513.9 | 13555.4 | 28 |
| RT-3 E1′ | 517.0 | 13569.4 | 28 |
| RT3-CTL | 503.7 | 13548.3 | 28 |
| ALT-04 | 503.7 | 13048.3 | 27 |
| ALT-PROBE | 502.3 | 13541.9 | 28 |

Send timings run from this machine's clock at the first forwarded send to the status poll that first reported the level (poll period 500 ms); each is an upper bound, and a level first seen as already finalized bounds both.

| Rent: bytes | lamports |
|---:|---:|
| 0 | 890880 |
| 8 | 946560 |
| 52 | 1252800 |
| 58 | 1294560 |
| 244 | 2589120 |
| 436 | 3925440 |
| 1654 | 12402720 |
| 216 | 2394240 |

| Proof | seconds |
|---|---:|
| D1 | 3.254 |
| S2 | 3.193 |
| V-1 | 3.208 |
| V-2 | 5.941 |
| D5 | 2.968 |
| D5-prime | 2.992 |
| D6 | 3.084 |
| D6-prime | 3.053 |
| D3 | 3.212 |
| D3-prime | 3.224 |

Whole run (this machine): 470.8 s. Priority fee: zero by construction. Compute-unit limit requested: 1,400,000.
<!-- B14_MEASUREMENTS_END -->

## 10. §6.9.3 call sites in #1 (file:line at the final run)

Counts are the run's `(callSiteId, fieldPath)` witness totals over the runner and every RRP; no pair is missing and no
violation occurred. Counts are per call-site id, so every row of one id shows the same totals. A count shows that
some call reaching that id ran with those fields; it is aggregate, not per-branch coverage. In this run the journal
records these F-15 events: `F15_ABANDON` 1, `F15_CREATE` 7, `F15_OBSERVE_ACCEPTANCE` 6, `F15_OBSERVE_EXPIRY` 1, `F15_PROMOTE` 1, `F15_REFRESH` 1. Both `observeTidCollision` branches in #1 (in `requestZeroInputReplacement` and in `closeCollided`) require the gate decision `COLLIDED_REPLACEMENT_PERMITTED`. None of this run's 12 `GATE_DECIDED` events has it; consistently, the journal has no `F15_OBSERVE_TID_COLLISION` event, no `CHAIN_CLOSED` with closure `C-COL` and no refused `closeCollided`, and no chain in the final snapshot is closed `C-COL`. Neither branch ran; their rows show the shared `CS-F15` totals.

| Call site | Witness | B10–B13 call | Field paths | Min count | Provenance |
|---|---|---|---:|---:|---|
| `CS-INV` | `scripts/ops/psr1_lite_v1_submission.ts:1500` | `:1502` `psr1V1TransitionInvocations` | 13 | 11 | programId L; signature B; slot N (I-TX-SLOT); blockIndex D; accountKeys B; instruction indices N (I-TX-IX); data B; inner indices N (I-TX-INNER) |
| `CS-DEC` | `scripts/ops/psr1_lite_v1_submission.ts:1517` | `:1518` `return fresh(decoder(arg.programId, arg.snapshot), "decoded");` | 6 | 38 | programId L; snapshot.lamports N (I-LAMP); address L or B; owner and data B |
| `CS-REPLAY` | `scripts/ops/psr1_lite_v1_submission.ts:1535` | `:1536` `psr1V1ReplayShard` | 20 | 8 | programId L; shardId B (CS-DEC output); transactions as CS-INV; frontier.lamports N (I-LAMP), contextSlot N (I-CTX), rest B |
| `CS-EVT` | `scripts/ops/psr1_lite_v1_submission.ts:1600` | `:1603` `decodePsr1V1TransitionAcceptedEvent` | 1 | 2 | eventData B (corroboration only) |
| `CS-CTX` | `scripts/ops/psr1_lite_v1_submission.ts:1991` | `:1992` `psr1V1ProgramSideStatement` | 14 | 3 | ctx fields B from finalized snapshots; depositor and recipient L |
| `CS-CTX` | `scripts/ops/psr1_lite_v1_submission.ts:1997` | `:1998` `assertPsr1V1PresubmissionBind` | 14 | 3 | ctx fields B from finalized snapshots; depositor and recipient L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:2178` | `:2180` `retransmitValidAttempt` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:2243` | `:2245` `retransmitValidAttempt` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:2667` | `:2669` `refreshOuterEnvelope` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-GATE` | `scripts/ops/psr1_lite_v1_submission.ts:2739` | `:2740` `psr1V1ZeroInputReplacementGate` | 14 | 4 | programId L; finalizedSlot.slot N (I-SLOT-F); publicationAccount.contextSlot N (I-CTX), address L; state.lamports N (I-LAMP), owner and data B |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:2865` | `:2867` `observeExpiry` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:2879` | `:2880` `observeTidCollision` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:2948` | `:2949` `observeAcceptance` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:3066` | `:3067` `observeExpiry` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:3074` | `:3075` `observeTidCollision` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-F15` | `scripts/ops/psr1_lite_v1_submission.ts:3128` | `:3129` `abandonAttempt` | 10 | 1 | observedSlot N (I-SLOT-P or I-SLOT-F of the same operation); currentArtifact L; the rest journal-held L |
| `CS-TID` | `scripts/ops/psr1_lite_v1_submission.ts:3461` | `:3462` `psr1V1TransitionId` | 2 | 6 | b03 L; ephemeralPublic B (CS-INV output) |
| `CS-RECADDR` | `scripts/ops/psr1_lite_v1_submission.ts:3464` | `:3465` `psr1V1PublicationRecordAddress` | 2 | 6 | programId L; tid B (CS-TID output) |
| `CS-SCAN` | `scripts/ops/psr1_lite_v1_submission.ts:3500` | `:3501` `psr1V1RecipientScan` | 30 | 1 | programId L; configAccount.* and publicationRecordAccount.* as CS-DEC; transition.* (CS-INV output) |
| `CS-PATH` | `scripts/ops/psr1_lite_v1_submission.ts:3519` | `:3520` `psr1V1MembershipPath` | 32 | 4 | replay and frontier B (CS-REPLAY output); leafIndex B; rootIndex D |

The `CS-DEC` call invokes the decoder its caller passes; the decoders are `decodePsr1V1DomainRegistration`, `decodePsr1V1ShardFrontier`, `decodePsr1V1VerifierConfigHead`.

Exclusions (every argument L):

| Call | Function | Arguments |
|---|---|---|
| `scripts/ops/psr1_lite_v1_submission.ts:1246` | `psr1V1PublicationRecordAddress` | address helper over binding.programId and a journal-held core's E (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1248` | `psr1V1TransitionId` | TID over b03 and a journal-held core's E (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1249` | `psr1V1Deployment` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1559` | `psr1V1ShardFrontierAddress` | binding.programId and a caller/transition-input shardId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1634` | `decodePsr1V1TransitionData` | journal-retained envelope bytes or a locally compiled message (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1769` | `psr1V1BindInputFromPhysicalLeaves` | journal-held core leaves (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1845` | `psr1V1Deployment` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1906` | `psr1V1TransitionArgsFromCore` | journal-held sealed core and caller transition inputs (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1927` | `psr1V1VerifierConfigAddress` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1935` | `psr1V1ShardFrontierAddress` | binding.programId and a caller/transition-input shardId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1948` | `psr1V1ShardFrontierAddress` | binding.programId and a caller/transition-input shardId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:1966` | `psr1V1DomainRegistrationAddress` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2404` | `createLiveAttemptRecord` | F-15 call without observedSlot; journal-held (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2408` | `serializePsr1SubmissionCore` | journal-held core (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2452` | `psr1V1ComputeUnitLimitInstruction` | builder, constant (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2453` | `buildPsr1V1TransitionInstruction` | builder over journal-held args and accounts (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2679` | `psr1V1ComputeUnitLimitInstruction` | builder, constant (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2680` | `buildPsr1V1TransitionInstruction` | builder over journal-held args and accounts (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2888` | `rebuildRequirementForTerminatedAttempt` | F-15 call without observedSlot; journal-held (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2892` | `promoteReplacement` | F-15 call without observedSlot; journal-held (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2903` | `serializePsr1SubmissionCore` | journal-held core (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2994` | `psr1V1PublicationRecordAddress` | address helper over binding.programId and a journal-held core's E (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:2996` | `psr1V1TransitionId` | TID over b03 and a journal-held core's E (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:3271` | `psr1V1VerifierConfigAddress` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:3392` | `psr1V1Deployment` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:3393` | `psr1V1VerifierConfigAddress` | binding.programId (L) |
| `scripts/ops/psr1_lite_v1_submission.ts:3631` | `initPsr1Delivery` | no argument |

## 11. Limitations

V7 §11, unchanged:

| Limit | Detail |
|---|---|
| Finality strength | `finalized` here means rooted by the only validator's votes at 100% stake. It says nothing about a supermajority of independent stake, reorg resistance or fork choice. |
| RPC trust | The node is both the cluster and the RPC. B14 simulates exactly three RPC trust faults (F-1, F-2, F-3), each through a tap the runner controls. Its other rewrites (F-4/F-5, RCV-W1/W2, NB-1/NB-2) test B14's own code paths, not RPC trust. A real lagging, load-balanced or lying public RPC is not tested. AR-3 makes integers exact; it does not authenticate them. |
| Recipient isolation | The RRP is a separate OS process of the same user, on the same machine, running code from the same checkout. It shows that recovery is independent of the sender's process state. It is not isolation from a hostile operating environment or a hostile checkout. |
| Ingress and scheduling | No remote QUIC/TPU path, stake-weighted QoS, congestion, fee market or account-lock contention (IC-19). |
| Slots and time | No leader rotation, so no realistic skipped slots or slot-versus-block-height divergence. Blockhash lifetime and the wall-clock length of windows differ on public clusters. |
| Feature set | The genesis features of this release only (§9.5). B15 checks the target cluster. |
| History and journal | Full history on a fresh ledger with one journal. Pruned public history and archive redundancy (IC-22) are B15 scope (V2-B13 §15). Pre-existing ledgers, coordination of the same submission attempt across independent submitter processes, and durable journals are outside B14; §15.4 records them as prerequisites, not as B15 scope (V6). The recipient-only child process (§6.8.2) is a second process that B14 requires and keeps in scope; it submits nothing. |
| ALT lifecycle (V6) | One deactivation, its readback and one lookup inside the guaranteed cooldown (§9.2.1). Unavailability after the cooldown, closing, recreation and ALT-authority governance are not observed. |
| Deployment | Genesis loading is not `solana program deploy` under an upgrade authority (B15). |

Venue limitations retained from the amendment review: the cleanup scans see readable processes only (unreadable
process namespaces are unknown, not checked absence; this is no proof of kernel namespace destruction); the N0
connection checks are N0-local and make no Windows, WSL forwarding or LAN claim; no equivalence to another execution
context is claimed.

## 12. Adopted §15.2 scope decision (OD-B14-2)

| Item | Source | Needed to be reachable | B14's actual inputs | Proposed scope decision |
|---|---|---|---|---|
| O-1 `programKey` | `accounts.ts:147–157` | an accessor or changing `toBytes` on `programId` | always `binding.programId` (AR-9), at CS-DEC | not reachable in B14; no change; **OPEN** |
| O-2 `admitKeyBytes` | `transition_intent.ts:193–197` | a key view with an overridden `length` or iterator | local `Keypair.publicKey.toBytes()`, at CS-CTX | not reachable; no change; **OPEN** |
| O-3 `admitClosed` / `admitArray` traps | `transition_intent.ts:135–173` | a Proxy object | #1-built literals and B13 frozen outputs, at CS-CTX | not reachable; no change; **OPEN** |
| O-4 event decoder | `accounts.ts:442–464` | a non-genuine `eventData` view | an AR-10 fresh `Uint8Array`; corroboration only, at CS-EVT | not reachable; no change; **OPEN** |
| PL `copyBytes` `instanceof` trap | `accounts.ts:124–140`; FRC | a Proxy in a genuine view's prototype chain | fresh intrinsic-prototype views, witnessed per field (AC-20) | not reachable; no change; **OPEN** |

O-1…O-4 and PL remain OPEN. No B13 change follows.

## 13. Implementation-time assumptions IA-1…IA-9, as observed

| Id | Observation in the final run | Disposition |
|---|---|---|
| IA-1 | resolution of #1's `../../lib/psr1/delivery` and `recipient.ts`'s `./delivery` to one file (external post-run capture) | see the external record |
| IA-2 | every INIT-receiving RRP reached READY (classes above); CH-4 within AC-06 | held |
| IA-3 | AC-06(2), PV-1 and AC-07 pass | held |
| IA-4 | AC-06 (CH-2, W1-2/W1-3, CH-4 exit 0) passes | held |
| IA-5 | all RD-3-relevant preconditions met (§8 slot facts; §6 RT3-CTL precondition) | held; no RD-3 |
| IA-6 | ALT-04 lands with `err` null; AC-25 decode passes | held |
| IA-7 | ALT-PROBE resolves D1's lookups in the cooldown and refuses 6055 (AC-25) | held |
| IA-8 | `deactivationSlot = s_d` (AC-25) | held |
| IA-9 | RRP-SF: `STARTUP_FAILED/BOOT_LOAD`, `MODULE_NOT_FOUND` and the injected path, exit nonzero (AC-06(5)) | held |
