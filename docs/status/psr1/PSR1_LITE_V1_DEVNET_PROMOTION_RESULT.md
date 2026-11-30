# PSR-1 Lite V1 — B15 public devnet promotion result

Status: **PROMOTED (Model B, public devnet only)**. B15 Model B completion was accepted by the owner on 2026-11-21 for
an isolated, no-real-value public-devnet demonstration, within the evidence limits documented by the independent
review (§6).

PSR-1 Lite V1 deployed on devnet at `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` (slot 524,380,660, `.so`
`04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92`). The D1 deposit (2026-11-20), recipient recovery
and S2 recipient spend (2026-11-21) executed on public devnet.

Scope:
- Devnet only, with no real value. Unaudited. Not production-ready and not mainnet-ready.
- The proving keys come from the B10 devnet-only, single-contributor setup. The release is non-promotable beyond this
  demonstration.
- The document makes no unlinkability or anonymity claim, no production-economics, throughput or contention claim, and
  no reclamation promise.
- Durability holds only as the IC-14/IC-22 dispositions state (§7).

Derivation: this public copy is a narrower presentation derived from the original result document, as specified in
[`../../publication/PROVENANCE.md`](../../publication/PROVENANCE.md).

This is a sanitized summary for the repository. The raw evidence is retained unmodified outside this repository, in
the restricted owner evidence store, and is identified in §8 by SHA-256. It comprises captures, RPC
transcripts, signed envelopes and capture metadata with local paths, together with the run result, the independent
review and the owner acceptance record. No secret key, recipient secret, note opening, witness, key location or local
path is reproduced here.

## 1. Governing records

| Record | File | SHA-256 |
|---|---|---|
| Owner pre-commit disposition (PD-2: CP-1; PD-4: IC-09; PD-5: release) | restricted record | `e14e3eae0b93f1c50ec60cb6f19ffb8598499d7ef11359c70ad247041e38c658` |
| Release binding and execution package | restricted record | `b895773154725fe1cfcb5cd9425301b4f241cc1cbbed1d6815985e2823925a47` |
| Run result | restricted record | `b36f3dc1cdfc9294422494533e45968e77f324bbce6927e512fe26324ec5c945` |
| Independent result review | restricted record | `dc73a4d207da2f3fff232d55f1c31fd7415c457e446a789b723021b3f688fed4` |
| Owner acceptance record | restricted record | `52c3a369e86920e5d1e205ff0de3b42369c3c9cf2f9bcce546b3f152900cf2a9` |

CP-1 (PD-2) is one owner implementation commit (`411c556a`), then execution under per-action GO, then one docs-only
result commit after the independent result review. The result commit contains this file (F-7), the runbook
[`../../PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md`](../../PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md) (F-2) and one entry in
[`../README.md`](../README.md) (F-3).

## 2. Release and deployment identity

| Item | Value |
|---|---|
| Deployed code release | commit `411c556a1f1d5b00bdf31d9bc959e6c68635d364`, tree `1878949e3a512da11dfa843c2a6955fae8fd60a9` |
| Deployed artifact | the `--cfg psr1_b15_devnet` build of that commit: 669,464 bytes, SHA-256 `04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92`. It was adopted only because the clean post-commit rebuild matched exactly (PD-5) |
| B03 deployment identity (devnet cfg) | `13e9be7bce3a41dcb2937333edaf90413e25b18649e8a607e4ec26e5deea9186` |
| Cluster | public devnet, `https://api.devnet.solana.com`, genesis `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` |
| Program / ProgramData | `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` / `66f8WViJWpPp4ZepWRQo7PJtzu38SsXKaCRRA4GzXxAk` |
| Upgrade, config-admin and ALT authority | the operator `2RgrWzD4r1vrkg8GvpcubjXEjhj76Y948JbpFD7dG4tv`, retained. The program remains upgradeable (no `--final`) |
| Config / `chain_id` | `GaF6f17pqToWqBFUzC3HUtwF65ckQRsrT8YaEVh5kuvs` / 2 |
| Shard / domain-1 registration | `6MQdmqEZevJ1YLKxfJkkJuiZDzzFNmWCkrQa1LAZFy6A` / `4dCpX1aqVLYSxaPNq63KmsuE1RbC3QEcnNH9ZY8firue` |
| Address lookup table | `85Vz8dqrkGevNwztESLPWgRKQ3tNS8tH4JcTVfeVHVcN` |
| Deployment record (restricted store) | SHA-256 `a7128b1ec5b703ed3de72c7d42649c80b0144b9b0d1251903ef39f049e01a87e` |

## 3. Executed public transactions

All 8 listed are finalized with `err` null. Funding transfers occurred and are not listed.

| Step | Signer | Slot | Effect | Transaction |
|---|---|---:|---|---|
| E-2c program deploy (final) | operator | 524,380,660 | release `04f716e5…` deployed | [`2TnwycMP…evaS`](https://explorer.solana.com/tx/2TnwycMPkLXR69xZZuDnm664f1U8tNWyt3fawFJWipJcQqhtBdwK6cgGuDjj2jZRuXK3e3ExdejPpFUxmCRRevaS?cluster=devnet) |
| E-3 config | operator | 524,380,970 | config initialized | [`1cdMrw3u…fTbj`](https://explorer.solana.com/tx/1cdMrw3uhcd44Qw6qbGBkjHmAdwzxSD3UKvxQiaytA9koN8VMTgVjNT9u2xEgJM99j5MCmKAam6SFSD2mMAfTbj?cluster=devnet) |
| E-4 shard | operator | 524,381,085 | shard 1 | [`4yci5KB4…uGnD`](https://explorer.solana.com/tx/4yci5KB44P3umghUwoPaCSysEoMMqSspLsQEBxFS4ukK6eXXWztZwenG8Kd7wDkUvqpX1TRroL5HN1iS5bGkuGnD?cluster=devnet) |
| E-4 domain | operator | 524,381,117 | domain-1 registration | [`4qqU8RnD…nAQK`](https://explorer.solana.com/tx/4qqU8RnDePrk7KuoxBQM3BaTWWkK7vQQLyDaQb78KXM9HCZFTeBjPttA955reLC4NQdZboGsyyDLeVS5G5dQnAQK?cluster=devnet) |
| E-4 ALT create | operator | 524,381,169 | lookup table created | [`26tGztbd…bosA`](https://explorer.solana.com/tx/26tGztbdWN7jUgN1azR3RSmc8YwVxFtK3JMJLNy8vz9YMArjeKP3eiAA7G7Ekj6E5Yx6hALp7CyvzLa3hn9TbosA?cluster=devnet) |
| E-4 ALT extend | operator | 524,381,201 | lookup table extended | [`5Niqof3o…w6aK`](https://explorer.solana.com/tx/5Niqof3o48HWXvmZEB6XcaKhXyNBKeZzZjzN9qqBqf581zGKPTpUgGgDQ5QCPrrN4NhwS3w83VGtRSsLGGhJw6aK?cluster=devnet) |
| E-7 **D1** deposit | sender | 524,387,082 | admit 20,000,000 to a note owned by a distinct recipient; one leaf | [`4LJ8UiUR…ZU6Z`](https://explorer.solana.com/tx/4LJ8UiUR37tVmRJFy1RGtawQiFdXKTCGjzuSicZbtFSCyVy2T7QQV16DMWcp74K6wRJMpyfXLugeqLykDDyZZU6Z?cluster=devnet) |
| E-9 **S2** spend | recipient payer | 524,738,508 | settle 15,000,000; one 5,000,000 change leaf | [`ZSvtuscr…fvy9`](https://explorer.solana.com/tx/ZSvtuscr5WHREVgsbZ4ZAq9K85AqiYUS8u9GTmFetvoeHPraMhC27U2BJFAypzqQ3B6V8jBK6QqVGuhzErifvy9?cluster=devnet) |

Full signatures:

```text
E-2c  2TnwycMPkLXR69xZZuDnm664f1U8tNWyt3fawFJWipJcQqhtBdwK6cgGuDjj2jZRuXK3e3ExdejPpFUxmCRRevaS
E-3   1cdMrw3uhcd44Qw6qbGBkjHmAdwzxSD3UKvxQiaytA9koN8VMTgVjNT9u2xEgJM99j5MCmKAam6SFSD2mMAfTbj
E-4   4yci5KB44P3umghUwoPaCSysEoMMqSspLsQEBxFS4ukK6eXXWztZwenG8Kd7wDkUvqpX1TRroL5HN1iS5bGkuGnD
E-4   4qqU8RnDePrk7KuoxBQM3BaTWWkK7vQQLyDaQb78KXM9HCZFTeBjPttA955reLC4NQdZboGsyyDLeVS5G5dQnAQK
E-4   26tGztbdWN7jUgN1azR3RSmc8YwVxFtK3JMJLNy8vz9YMArjeKP3eiAA7G7Ekj6E5Yx6hALp7CyvzLa3hn9TbosA
E-4   5Niqof3o48HWXvmZEB6XcaKhXyNBKeZzZjzN9qqBqf581zGKPTpUgGgDQ5QCPrrN4NhwS3w83VGtRSsLGGhJw6aK
D1    4LJ8UiUR37tVmRJFy1RGtawQiFdXKTCGjzuSicZbtFSCyVy2T7QQV16DMWcp74K6wRJMpyfXLugeqLykDDyZZU6Z
S2    ZSvtuscr5WHREVgsbZ4ZAq9K85AqiYUS8u9GTmFetvoeHPraMhC27U2BJFAypzqQ3B6V8jBK6QqVGuhzErifvy9
```

- **CLI buffer activity.** The deploy also made CLI buffer initialization and write transactions. Their individual
  metadata is not retained and they are not counted here.
- **Tool sends.** The tool made 7 logical transmissions: config 1, provision 4, D1 1 and S2 1. There were 8 HTTP send
  attempts, because one ALT-create request was retried byte-identically after an HTTP 429 inside the same RPC call.
- **Simulation before send.** D1 and S2 were each simulated before transmission.
- **No-send steps.** The E-10a replay check and every verification-only rerun sent nothing.

## 4. Recovery, replay refusal and final verification

| Step | Result |
|---|---|
| E-8 recipient recovery (secret only) | `RECOVERED_AS_EXPECTED`, `unspent=20000000;spent=0`: one owned, unspent 20,000,000 note |
| E-10 change recovery | `RECOVERED_AS_EXPECTED`, `unspent=5000000;spent=1`: the D1 note is SPENT and the S2 5,000,000 change is UNSPENT |
| E-10a replay refusal | one unsigned simulation (signature verification off) re-spending the recovered note returned `InstructionError: [1, {Custom: 6072}]` (`Psr1NullifierAlreadyConsumed`). No send |
| E-11 D1 / S2 | `VERIFY_ONLY`: the original landings were re-authenticated with zero `sendTransaction`, `simulateTransaction` and `getLatestBlockhash` calls |
| E-11 S2 final read | finalized, `err` null; final balances captured (§5) |

| Verification phase | Verdict | Required checks |
|---|---|---|
| post-deploy | VERIFIED | 8/8 |
| post-config | VERIFIED | 13/13 |
| post-provision | VERIFIED | 18/18 |
| post-transfer | VERIFIED | 16/16 |

**The first E-8 attempt failed.** On 2026-11-20 the public endpoint answered HTTP 429 to `getBlock`, the retries ran
out, and E-8 was refused fail-closed (`HISTORY_INCOMPLETE`). That refusal is retained as a failure.

**The retry used getBlock pacing.** E-8 and E-10 then ran with an owner-authorized, process-local `getBlock` pacing
wrapper:
- spacing of at least 3 s on a monotonic clock;
- `Retry-After` honored up to 60 s;
- no added retries.

All paced `getBlock` requests returned HTTP 200. The wrapper is not part of this repository, and no repository code
changed. Success under pacing does not establish a permanent endpoint rate guarantee.

## 5. Accounting

- **Liability.** Liability went 0 → 20,000,000 → 5,000,000 lamports. Final registration backing is 5,944,880 −
  944,880 (rent floor) = 5,000,000. The change is retained note value backed by the registration, not a further
  settlement transfer.
- **D1.**
  - The depositor went 25,000,000 → 5,000,000, and the registration 944,880 → 20,944,880.
  - The sender payer paid record rent 1,889,760 + fee 10,000, leaving 8,100,240.
- **S2.**
  - The registration went 20,944,880 → 5,944,880, and the settlement account 0 → 15,000,000.
  - The recipient payer paid marker rent 690,880 + record rent 1,889,760 + fee 5,000 = 2,585,640, leaving 7,414,360.
- **Fees.** For each transaction, the summed account-balance decrease equals its fee.
- **Operator costs.** 3,405,919,080 (aggregate deployment debit) and 15,808,560 (config and provisioning).

Final balances in lamports, from finalized reads at contexts at or above slot 524,746,757. These are retained
observations, not claims about later balances. The account addresses are visible in the linked transactions.

| Account | Lamports |
|---|---:|
| Settlement | 15,000,000 |
| Domain-1 registration | 5,944,880 |
| S2 nullifier marker | 690,880 |
| S2 record | 1,889,760 |

E-12 surplus returns were not authorized and were not performed.

## 6. Review limitations

The independent review found no execution or implementation repair blocker. The following qualifications carry with
the accepted outcome:

1. **Failed captures stay visible.** Eight captures exited nonzero and remain retained unchanged:
   - the E-0 assessment checker (schema defect, corrected);
   - the first `--use-rpc` deployment, which stopped after 17 of 662 buffer writes. It was resumed with the same buffer
     over the default transport under owner authority;
   - a process-check helper that matched its own command line;
   - the first E-8 recovery refusal;
   - the original transcript-freshness checker;
   - three custody-process diagnostics (backup verification), retained privately.

   Later corrections do not rewrite them.
2. **Freshness.** The fresh-target requirement (F6) is assessed at the tool's logical signing and transmission
   boundary. A corrected checker recognizes only byte-identical HTTP retries after a recorded 429, keeps every HTTP
   attempt counted, and requires HTTP 200 for the required reads. The original checker and its FAIL remain retained.
   The corrected checker is not a general validator of HTTP-200 JSON-RPC content.
3. **Backups.** Custody backup verification details are retained privately.
4. **Pacing validation.** The offline validation of the pacing wrapper is a reconstructed record of an earlier run.
   Its two raw offline transcripts were lost.
5. **Summarized evidence.** Large ProgramData responses are retained as digest and header summaries. The deployment fee
   residual is an aggregate balance reconciliation, not an enumeration of CLI transactions.
6. **Offline review.** Transaction signatures do not independently attest RPC finality or replace a consensus proof.
7. **Secret scan.** The scan found zero matches within its stated scope only: 436 evidence files at
   2026-11-21T14:47:10Z. Files added later are outside that scope, so this is not a secrecy claim for the whole bundle.
8. **Sharing.** The raw evidence bundle is not shareable as it stands. External sharing requires a separately
   identified, sanitized copy with its own manifest. The originals stay unchanged.

## 7. Continuing obligations

- **Live change note.** The 5,000,000-lamport change note remains live. While that leaf lives, three obligations
  continue:
  - custody and retention (PB-2/IC-14) of the recipient secret and openings, deployment identities, evidence, release
    and historical proving artifacts;
  - history availability (PB-5/IC-22), bounded to the accepted endpoint-plus-evidence arrangement, including the
    version-1 fail-closed liveness risk;
  - proving operability.

  Successful recovery now does not guarantee future endpoint history, root availability or proving operability.
- **Authorities.** The operator retains upgrade, config-admin and ALT authority. The program remains upgradeable.
- **Non-promotability.** Existing non-promotability restrictions remain. The IC-09 setup-trust limitation is accepted
  only for this no-real-value devnet demonstration (PD-4). No production acceptance follows from this result.
- **Not free surplus.** The registration's live-change backing and the permanent rents are not free surplus.
- **E-12.** Surplus returns remain unauthorized.

## 8. Evidence identity (restricted store, not in this repository)

| Item | SHA-256 |
|---|---|
| Run manifest (461 members) | `91f1ab0827d7d39eac0900ff1fa31b243b8b2bd8986c97625b97cfb5edcad156` |
| Run manifest sizes | `d38e5a601687469d0f9a2a1988acdee927f0b7f8e139d7197f61c97d963e345a` |
| Deployment record | `a7128b1ec5b703ed3de72c7d42649c80b0144b9b0d1251903ef39f049e01a87e` |
| Owner GO note (in the run) | `b003deb9feba869c0909e21b6e6428d83949e4562d2f33626601a42238a50cf3` |
