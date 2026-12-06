# PSR-1 Lite V1 — experimental devnet reference implementation

> **Status: experimental devnet reference implementation. Read before use.**
>
> - Devnet only, with no real value.
> - **Not audited.** Not production-ready and not mainnet-ready.
> - The proving keys come from a DEV-ONLY, single-contributor trusted setup. The release is non-promotable.
> - This publication makes no anonymity or unlinkability claim.
> - The deployed program is upgradeable. Its operator keeps the upgrade, config-admin and lookup-table authorities.

This repository is a source snapshot of the Cirrus shielded-pool program workspace, published for the PSR-1 Lite V1
private-state transition, with two follow-on changes: a visitor demo CLI (W5), and the documentation of its
public-devnet result. It contains source, non-proving verification and that CLI. It does not contain proving keys or
other proving artifacts. Proofs cannot be generated from the repository alone: W5 downloads four proving assets from
the GitHub prerelease
[`psr1-devnet-alpha-assets-v1`](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1)
(see section 6). One public-devnet visitor run, performed by the project owner, is recorded in
[`docs/publication/VISITOR_DEMO_RESULT.md`](docs/publication/VISITOR_DEMO_RESULT.md).

## 1. Status

| Item | Value |
|---|---|
| What this is | a reference snapshot for inspection, building and non-proving tests, plus a visitor demo CLI (W5) for an experimental devnet round trip with the reader's own fresh keys |
| Demonstration | one supervised run on public devnet, 2026-11-20 to 2026-11-21, recorded in [`docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md`](docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md) |
| Visitor run | one owner-run W5 run on public devnet from commit `b001e88f…`, 2026-12-04 to 2026-12-05, on the development machine, recorded in [`docs/publication/VISITOR_DEMO_RESULT.md`](docs/publication/VISITOR_DEMO_RESULT.md); not an independent outsider trial |
| Proving assets | the four W5 assets, on the GitHub prerelease [`psr1-devnet-alpha-assets-v1`](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1) (experimental, devnet only); the setup files remain withheld |
| Claims and limits | [`docs/publication/STATUS_AND_CLAIMS.md`](docs/publication/STATUS_AND_CLAIMS.md) |
| Not established | an audit of any kind, production or mainnet readiness, setup soundness beyond one contributor, setup verification, anonymity or unlinkability, economics, throughput or performance, cross-host build reproduction, a visitor run by an independent outsider or on a clean machine, customer adoption, rights clearance |

## 2. What PSR-1 does

PSR-1 Lite V1 adds four instructions to the shared program: `psr1_init_shard`, `psr1_init_domain`,
`psr1_set_domain_active` and `psr1_transition`. A transition is accepted only with a Groth16 proof for the composed
relation `PSR1_RELATION_V1`, whose single public input `BIND` commits to the statement data, together with the
runtime and chain-state checks the relation deliberately leaves to the program. The relation, what it proves and
what it does not prove are described in [`docs/PSR1_RELATION_V1.md`](docs/PSR1_RELATION_V1.md) (sections 1 to 3). The
circuit source is [`circuits/PSR1_RELATION_V1.circom`](circuits/PSR1_RELATION_V1.circom).

The demonstrated transition classes are:

- **D1 deposit:** value is admitted to a new note owned by a distinct recipient (one new leaf).
- **Recovery:** the recipient finds and checks the note from chain history with their own secret only.
- **S2 spend:** the recipient spends the note, settling part of its value and creating one change leaf.
- **Replay refusal:** re-spending a consumed note is refused by the program with custom error 6072
  (`Psr1NullifierAlreadyConsumed`).

The client library is [`lib/psr1/`](lib/psr1/README.md). The reference model and its vectors are in
[`tests/reference/psr1_v1/`](tests/reference/psr1_v1/README.md).

## 3. Relationship to Cirrus

- PSR-1's four instructions are compiled into the shared `shielded_pool_anchor` program, together with 15 non-PSR
  instructions.
- The repository keeps the whole workspace so that the existing build and verification routes run unchanged.
- The non-PSR documentation is retained as shared-workspace context. It is not compiled into the binary.
- A separate repository is not a separate protocol or a separate deployment.

## 4. Shared Cirrus workspace overview

The workspace also contains earlier Cirrus components: the devnet-alpha shared pool, deposit and withdrawal flows,
the `WITHDRAW_SOL_V1`, `DEPOSIT_NOTE_BIND_V1` and `PRIVATE_CLAIM_V1` circuits and their adapters, the indexer and
prover helpers, and operator tooling. Their documents describe their own history and claims. Those claims are
historical and outside this publication's claims.

Starting points for that context:

- [`docs/status/README.md`](docs/status/README.md) — index of historical status notes
- [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md)
- [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md)
- [`docs/DEVNET_ALPHA_RUNBOOK.md`](docs/DEVNET_ALPHA_RUNBOOK.md)
- [`docs/status/devnet/2026-06-09-snapshot-hygiene-report.md`](docs/status/devnet/2026-06-09-snapshot-hygiene-report.md)

Some retained documents link to this file as the project overview or current status. This section is that overview.
Four inherited links in retained documents point to paths that do not exist; they are listed in
[`docs/publication/PROVENANCE.md`](docs/publication/PROVENANCE.md) and are left unchanged.

## 5. Deployed instance (public devnet)

| Item | Value |
|---|---|
| Program | `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` |
| Release artifact | `--cfg psr1_b15_devnet` build, 669,464 bytes, SHA-256 `04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92` |
| B03 deployment identity | `13e9be7bce3a41dcb2937333edaf90413e25b18649e8a607e4ec26e5deea9186` |
| Config / `chain_id` | `GaF6f17pqToWqBFUzC3HUtwF65ckQRsrT8YaEVh5kuvs` / 2 |
| Shard / domain-1 registration | `6MQdmqEZevJ1YLKxfJkkJuiZDzzFNmWCkrQa1LAZFy6A` / `4dCpX1aqVLYSxaPNq63KmsuE1RbC3QEcnNH9ZY8firue` |
| Address lookup table | `85Vz8dqrkGevNwztESLPWgRKQ3tNS8tH4JcTVfeVHVcN` |
| Operator (upgrade, config-admin and ALT authority, retained) | `2RgrWzD4r1vrkg8GvpcubjXEjhj76Y948JbpFD7dG4tv` |

Transactions of the supervised B15 run:

- Program deploy: [`2TnwycMP…evaS`](https://explorer.solana.com/tx/2TnwycMPkLXR69xZZuDnm664f1U8tNWyt3fawFJWipJcQqhtBdwK6cgGuDjj2jZRuXK3e3ExdejPpFUxmCRRevaS?cluster=devnet)
- D1 deposit: [`4LJ8UiUR…ZU6Z`](https://explorer.solana.com/tx/4LJ8UiUR37tVmRJFy1RGtawQiFdXKTCGjzuSicZbtFSCyVy2T7QQV16DMWcp74K6wRJMpyfXLugeqLykDDyZZU6Z?cluster=devnet)
- S2 spend: [`ZSvtuscr…fvy9`](https://explorer.solana.com/tx/ZSvtuscr5WHREVgsbZ4ZAq9K85AqiYUS8u9GTmFetvoeHPraMhC27U2BJFAypzqQ3B6V8jBK6QqVGuhzErifvy9?cluster=devnet)

The configuration and provisioning transactions are listed in the result document.

Transactions of the W5 visitor run (2026-12-05), recorded in
[`docs/publication/VISITOR_DEMO_RESULT.md`](docs/publication/VISITOR_DEMO_RESULT.md):

- D1 deposit: [`21miVyoQ…77Qx`](https://explorer.solana.com/tx/21miVyoQgDUsQsC6MYcAADwZmnrcXnVkPRERN3hyicMWzmnt9hFBFiUfayqoE9PuLRte9TCEfV95B7yKtPit77Qx?cluster=devnet)
- S2 spend: [`4B5YWjh8…7qBp`](https://explorer.solana.com/tx/4B5YWjh8MrwSkXdJVTwDeVdce9N3mDPSogoejgpAkJUDacZaRAijmA3vuCKEkxW2b8CkVajRwB6XxEyCfnqB7qBp?cluster=devnet)

The default (non-cfg) build of the same source selects the program id `E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq`
(B03 `19e7b5de0b33b1915e94d20a59e823d1a5728d6ee99405931777154e516d7d9f`). The tracked IDL,
[`idl/shielded_pool_anchor.json`](idl/shielded_pool_anchor.json), carries that default address, not the devnet release
address.

## 6. Supported workflows

Only the workflows below are supported by this publication. Commands, toolchain pins and limits are in
[`docs/publication/REPRODUCIBILITY.md`](docs/publication/REPRODUCIBILITY.md).

| ID | Workflow | Notes |
|---|---|---|
| W1 | `npm ci`, `npm run lint`, `npx tsc --noEmit`, `npm run test:zk-indexer`, the canonical parity gate, `cargo test` | non-proving; needs the npm registry and crates.io; `test:zk-indexer` also runs the offline visitor-demo suite |
| W2 | `anchor build --ignore-keys`, then the LiteSVM security targets | non-proving; Solana and Anchor toolchain |
| — | `npm run test:psr1-b15-dep-pub` | the offline B15 tool suite; non-proving, no network |
| W3 | the `--cfg psr1_b15_devnet` release build, compared with `04f716e5…` | a reproduction candidate; see the host qualification |
| W4 | read-only verification of the live deployment with the B15 tool's `verify` command | only when the reader's W3 output equals `04f716e5…`; public devnet RPC reads only; no keys |
| W5 | the visitor demo: D1 deposit, recovery, S2 spend and second recovery on devnet with the reader's own fresh keys | experimental, devnet only; downloads the four proving assets of the prerelease `psr1-devnet-alpha-assets-v1` and checks them against the tracked manifest; one owner-run public result in [`docs/publication/VISITOR_DEMO_RESULT.md`](docs/publication/VISITOR_DEMO_RESULT.md); Linux or WSL2 with `flock(1)`; see [`docs/publication/VISITOR_DEMO.md`](docs/publication/VISITOR_DEMO.md) |

**Not available from this publication:**

- generating proofs outside the W5 CLI: the accepted proving key is published only as a W5 asset, for that CLI;
- `npm run test:psr1-client-flow`: it needs the proving artifacts installed; without them it fails its artifact
  check (it is not skipped). It is not a supported reader workflow;
- `scripts/run_all_tests.sh --psr1-e2e` (the local-validator rehearsal);
- setup verification: the setup files remain withheld and are not W5 assets.

**Sending transactions to `6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA`** is supported only through the W5 visitor
CLI, with the reader's own freshly generated keys. The commands in
[`docs/PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md`](docs/PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md) that take `<keys>/<role>`
or `<state>/<role>` are owner operations against owner-held custody material. They are not reader workflows.

## 7. Repository map

| Path | Contents |
|---|---|
| `programs/shielded_pool_anchor/` | the shared on-chain program, PSR-1 instructions included, and its LiteSVM tests |
| `crates/shielded-pool-interface/` | interface crate used by the program |
| `circuits/` | circuit sources: `PSR1_RELATION_V1.circom` and the earlier Cirrus circuits |
| `lib/psr1/` | the PSR-1 client library |
| `lib/zk_indexer/`, `lib/zk_prover/`, `lib/zk_hygiene/`, `lib/crypto.ts` | shared indexer, prover and helper modules |
| `scripts/` | build, preflight and operator scripts, including the B15 tool `scripts/ops/psr1_lite_v1_devnet_transfer.ts` and the W5 visitor CLI `scripts/ops/psr1_lite_v1_visitor_demo.ts` |
| `tests/` | TypeScript suites, fixtures and the PSR-1 reference model |
| `idl/` | the tracked IDL (default-build address) |
| `packages/devnet-alpha/` | the earlier devnet-alpha package scaffold |
| `docs/` | relation, runbook, security and historical documentation |
| `docs/status/psr1/` | the B14 local rehearsal result and the B15 devnet result (derived public copies) |
| `docs/publication/` | publication documents: claims, reproducibility, provenance, the visitor guide and its result, and the file manifest |

## 8. Continuing obligations

- The 5,000,000-lamport change note from the B15 S2 spend remains live. It is under the owner's obligations; it is
  not accessible to readers.
- The W5 visitor run's own 5,000,000-lamport change note also remains live, under that run's visitor credentials. The
  shared registration's liability after that run, 10,000,000 lamports, counts both change notes.
- The deployment may change: the program is upgradeable and the operator keeps its authorities.
- Surplus returns (E-12) are not authorized.

## 9. Review characterization

Reviews are internal independent development reviews (independent of the implementation step, not of the project).
They are not a professional, third-party or formal security audit. This publication does not describe who or what
performed them and makes no claim about reviewer qualifications. References to internal development records use
neutral labels and SHA-256 identifiers; those records are not published.

## 10. Licence, notices and determination status

The repository's own material is offered under the ISC licence in [`LICENSE`](LICENSE). Third-party components,
notices and the status of the open licensing determinations are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
Those determinations are pending. This publication is not described as rights-cleared.

## 11. Provenance

The initial snapshot is a single fresh-history commit derived from a private source tree. The source identities, the
exact documented differences, the inherited documentation defects and a recomputation procedure are in
[`docs/publication/PROVENANCE.md`](docs/publication/PROVENANCE.md). Its sections 10 and 11 list the two follow-on
changes. The visitor-demo change modifies `package.json` and the publication documents and adds three files. The
result-documentation change is documentation only and adds one file. The file manifest is
[`docs/publication/PUBLICATION_MANIFEST.tsv`](docs/publication/PUBLICATION_MANIFEST.tsv).
