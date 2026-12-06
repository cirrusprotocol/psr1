# PSR-1 Lite V1 publication — reproducibility

This publication's supported workflows W1 to W4 are **source and non-proving only**. They cover building the
program, running the non-proving verification, attempting a reproduction of the demonstrated release binary, and a
read-only check of the live devnet deployment. The repository itself distributes no proving artifact or program
binary.

The W5 visitor demo (section 7) is the one proving workflow. Its four proving assets are published as assets of the
GitHub prerelease `psr1-devnet-alpha-assets-v1`, and one owner-run public-devnet run of it is recorded. Proof
generation is supported only through the W5 CLI. The proving local flows and setup verification are not supported.

## 1. Toolchain

| Tool | Version | Notes |
|---|---|---|
| Rust | 1.89.0 | pinned by `rust-toolchain.toml` |
| Solana CLI (Agave) | 3.1.13 | with `cargo-build-sbf` 3.1.13 and platform-tools v1.52 |
| Anchor CLI | 1.0.1 | `anchor build --ignore-keys` |
| Node.js | 20 | the original development host used v20.18.0 with npm 10.8.2; CI uses Node 20 |
| npm packages | as locked | `npm ci` from `package-lock.json`; do not upgrade the lock |
| Rust crates | as locked | from `Cargo.lock` |

Recorded owner-host provenance, not a requirement: the `cargo-build-sbf` binary used for the demonstrated release had
SHA-256 `30f59c241d60cb2944d9793916a5d12aca3888e5510afdfd51d17ecbbd8ce876`.

All commands below run from the repository root.

## 2. W1 — host checks

```sh
npm ci
npm run lint
npx tsc --noEmit
bash scripts/ops/check_security_test_inventory.sh typescript
npm run test:zk-indexer          # ends by running the offline visitor-demo suite
npx mocha -r ts-node/register --extensions ts -t 60000 tests/parity_canonical.ts
cargo test
bash scripts/ops/check_public_hygiene.sh
```

These are the main host steps of [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml), which also runs shell
syntax and whitespace checks. They need the npm registry and crates.io for installation only. Some checks read Git state (tracked files, ignore rules), so run them in a Git
checkout of this repository.

## 3. W2 — SBF build and LiteSVM security targets

```sh
rm -f target/deploy/shielded_pool_anchor.so
anchor build --ignore-keys
bash scripts/ops/check_deploy_artifact_not_mock.sh target/deploy/shielded_pool_anchor.so
sha256sum target/deploy/shielded_pool_anchor.so
bash scripts/ops/check_security_test_inventory.sh rust
```

This is the Solana job of the CI workflow. It builds the default (non-cfg) program, whose program id is
`E593efjkVU3Z6pJQtSLf7jECFeGBVy2UQZwET4nqLhyq`, and runs the LiteSVM targets against that binary. This publication
makes no claim about the byte identity of the default build.

## 4. Offline B15 tool suite

```sh
npm run test:psr1-b15-dep-pub
```

It runs `tests/ops_psr1_lite_v1_devnet_transfer.ts` offline. It needs no network, no keys and no proving artifact.

## 5. W3 — release build reproduction candidate

The demonstrated artifact is the `--cfg psr1_b15_devnet` build of the program, 669,464 bytes, SHA-256
`04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92`. Build it into a fresh target directory with no
feature flag:

```sh
R="$(pwd)"
rm -rf "$R/target/b15cfg"
(cd programs/shielded_pool_anchor && \
  RUSTFLAGS="--cfg psr1_b15_devnet" CARGO_TARGET_DIR="$R/target/b15cfg" \
  cargo build-sbf --sbf-out-dir "$R/target/b15cfg/deploy")
sha256sum target/b15cfg/deploy/shielded_pool_anchor.so
```

The build prints three expected `unexpected cfg` warnings for the `psr1_b15_devnet` cfg.

**Host qualification.** The demonstrated artifact was reproduced exactly by clean builds of the private deployed source
tree on the original development host. Builds on any other host are unverified. The published source differs from the
deployed tree only in the documented spans listed in [`PROVENANCE.md`](PROVENANCE.md), which include comment and
documentation lines in program sources; documentation comments are compiler input. A build reproduces the
demonstrated artifact only if its output is byte-equal to the digest above. This document does not itself assert a
reproduction result. A different digest must never be presented as the demonstrated artifact.

## 6. W4 — read-only verification of the live deployment

W4 runs the B15 tool's `verify` command against public devnet. It takes no keys, sends no transaction and makes read
RPC calls only. Prerequisites:

- **A clean Git checkout of this publication.** The tool requires `git status --porcelain=v1 -uall` to be empty, so
  keep the deployment record and any evidence directory **outside** the repository.
- **The W3 output** at `target/b15cfg/deploy/shielded_pool_anchor.so` with SHA-256 `04f716e5…de92`. The tool reads and
  hashes that file, and a mismatch fails that check. W4 is therefore available only when the reader's W3 output equals
  the demonstrated artifact.
- **The deployment record**, 485 bytes, recreated exactly as below.
- Access to `https://api.devnet.solana.com`.

The deployment record is this one line, written with no trailing newline:

```sh
printf '%s' '{"schema":"psr1-b15-devnet-deployment-record/1","cluster":"devnet","rpcUrl":"https://api.devnet.solana.com","expectedGenesisHash":"EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG","programId":"6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA","releaseArtifactPath":"target/b15cfg/deploy/shielded_pool_anchor.so","releaseArtifactSha256":"04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92","chainId":"2","shardIds":["1"],"operator":"2RgrWzD4r1vrkg8GvpcubjXEjhj76Y948JbpFD7dG4tv"}' > ../record.json
sha256sum ../record.json
# expected: a7128b1ec5b703ed3de72c7d42649c80b0144b9b0d1251903ef39f049e01a87e
```

Then, with `T` = `node -r ts-node/register scripts/ops/psr1_lite_v1_devnet_transfer.ts`:

```sh
T verify --phase post-deploy --record ../record.json
T verify --phase post-transfer --record ../record.json \
  --alt 85Vz8dqrkGevNwztESLPWgRKQ3tNS8tH4JcTVfeVHVcN --expect-liability 5000000
```

An optional `--evidence <dir>` must also be outside the repository. A verdict reflects the chain state read at that
time; the deployment is upgradeable and may change.

The B15 tool's own signing commands are bound to owner-held custody roles. A reader sends transactions to
`6qcz2tDjTpUXD3s8Q5eMVB5iBp4c9mJZ1Z32QTYK3PvA` only through the W5 visitor CLI (section 7).

## 7. W5 — visitor demo (experimental, devnet only)

[`VISITOR_DEMO.md`](VISITOR_DEMO.md) describes a CLI round trip on devnet with the reader's own fresh keys: D1 deposit,
recovery, S2 spend, a second recovery and an optional unsigned replay check. Its section 3 is the complete command
path: the pinned checkout of tag `psr1-devnet-alpha-assets-v1` (commit `b001e88f…`), the four asset downloads from
that prerelease and their checksum verification, installation, a fresh `init`, release acquisition, funding,
status, and the round trip. The setup files remain withheld and are not among the assets. The CLI installs the assets
only at the digests the tracked artifact manifest records. It requires Linux or WSL2 with util-linux `flock(1)`.

The CLI's offline suite needs no network and no artifacts. It is part of `npm run test:zk-indexer`, the command CI
runs, and can be run on its own:

```sh
npm run test:psr1-visitor-demo
```

One public-devnet run of W5, performed by the project owner from commit `b001e88f…` on 2026-12-04 and 2026-12-05, is
recorded in [`VISITOR_DEMO_RESULT.md`](VISITOR_DEMO_RESULT.md). It ran on the existing development machine, where three
of the four assets were already installed. It is not an independent outsider trial or a pristine-machine installation.
A local-validator rehearsal does not substitute for a public run.

## 8. Not available from this publication

| Capability | Why |
|---|---|
| Proof generation outside W5 | The accepted proving key is published only as a W5 asset, for the visitor CLI. Its exact bytes cannot be regenerated from public inputs, because the contribution entropy was discarded. A new setup would produce a key incompatible with the verifying key embedded in the deployed program |
| `npm run test:psr1-client-flow` | It needs the proving artifacts installed; without them it fails its artifact check (it is not skipped). It is not a supported reader workflow |
| `scripts/run_all_tests.sh --psr1-e2e` | the local-validator rehearsal needs the proving artifacts |
| Setup verification | it needs the setup transcript files, which are not distributed and are not W5 assets |

The identities of the proving artifacts are listed in [`PROVENANCE.md`](PROVENANCE.md) and, with their installed
locations, in [`VISITOR_DEMO.md`](VISITOR_DEMO.md).
