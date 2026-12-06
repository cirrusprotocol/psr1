# PSR-1 Lite V1 publication — status and claim boundaries

This document states what this publication may claim, on what basis, and what it does not establish. Restricted
records are internal development records that are not published; they are identified here by role and SHA-256 only.

## 1. Claim boundaries

| Layer | What may be stated | Basis |
|---|---|---|
| What the implementation does | The four PSR-1 instructions (`psr1_init_shard`, `psr1_init_domain`, `psr1_set_domain_active`, `psr1_transition`); D1 and S2 transition semantics; recipient recovery; refusal of a replayed spend with custom error 6072; the client library and the B15 tool's commands | the source; [`../PSR1_RELATION_V1.md`](../PSR1_RELATION_V1.md); [`../../lib/psr1/README.md`](../../lib/psr1/README.md) |
| Source derivation | The initial snapshot derives from private source tree `9eb383823317108e3b30015aa5b4e154b6ebb01f`. It differs from that tree only in the documented spans: comments, documentation text, five test titles, fixture metadata strings and the emitter strings that produce them, and four test pins (three identify published files, one a line range of a published file). Behaviour, protocol values and cryptographic expectations are unchanged. The deployed binary was built from private tree `1878949e3a512da11dfa843c2a6955fae8fd60a9`. A build of this publication reproduces the deployed artifact only if its output is byte-equal to `04f716e5…`; this document does not itself assert a reproduction result. A follow-on visitor-demo change then modifies `package.json` (two scripts added, one extended) and the publication documents, and adds the visitor CLI, its offline suite and its guide. It changes no program, circuit, library, B15 tool, submission module or fixture. A second follow-on change is documentation only: it records the published assets and the public visitor run, and adds the result document | [`PROVENANCE.md`](PROVENANCE.md) sections 1 to 11 |
| B14 demonstration (local) | One final ordered local-validator rehearsal, run `final_20261112T174250Z`: a single validator on a fresh ledger inside an isolated network namespace, with recorded **execution results**. The rehearsal document itself says that contractual acceptance is for independent review. Its section 11 limitations apply, including single-validator finality, three simulated RPC trust faults only, a same-user recipient process, no QUIC/TPU path or fee market, and genesis loading rather than `program deploy` | [`../status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md`](../status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md) (a derived public copy) |
| B14 review and closure | An internal review of the PR-01 repair result concluded READY_FOR_OWNER_COMMIT_DECISION, after which AC-23 was captured. Owner disposition PD-1 closed B14 | restricted records: PR-01 repair result `4f467caac039a5890ce26a50c1a0297179240ddd5fb504edb47a22b7e0364024`; its review `e378899898b9f4b38d2b7baf764d57b54095fde52834fb836c6da4551c8b35f1`; owner pre-commit disposition `e14e3eae0b93f1c50ec60cb6f19ffb8598499d7ef11359c70ad247041e38c658` |
| B15 demonstration (public devnet) | One supervised run: deploy, config, provision, D1 deposit of 20,000,000 lamports, recipient recovery, S2 spend (15,000,000 settled and a 5,000,000 change note), change recovery, an unsigned replay simulation refused with 6072, then verification-only checks passing 8/8, 13/13, 18/18 and 16/16. Eight failed captures are retained and disclosed. Eight transaction signatures are listed; the funding transfers occurred and are not listed | [`../status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md`](../status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md) (a narrower derived public copy); restricted records: run result `b36f3dc1cdfc9294422494533e45968e77f324bbce6927e512fe26324ec5c945`, result review `dc73a4d207da2f3fff232d55f1c31fd7415c457e446a789b723021b3f688fed4`, owner acceptance `52c3a369e86920e5d1e205ff0de3b42369c3c9cf2f9bcce546b3f152900cf2a9` |
| Reviews | **Internal independent development reviews**: independent of the implementation step, not of the project. The B15 run review is an **offline** evidence review; transaction signatures do not attest RPC finality | the restricted review records above |
| Visitor demo (W5) | The repository contains a CLI for a devnet round trip with a reader's own fresh keys. The B15 tool makes every decision of its deposit, recovery, spend, replay check and status. Its release acquisition, funding, artifact installation, locking, recovery bounds and guidance are its own. Its offline regression suite runs in CI. A genuine-proof rehearsal of the CLI on an isolated local validator was executed privately. That validator held the selected release and pre-provisioned accounts; the rehearsal is not a public result. | [`VISITOR_DEMO.md`](VISITOR_DEMO.md); the CLI and its suite; private rehearsal evidence (not published) |
| W5 proving assets | The four W5 assets (final zkey, witness WASM, verification-key JSON, R1CS) are published as the assets of the GitHub prerelease `psr1-devnet-alpha-assets-v1`, whose tag targets commit `b001e88f53e86405e09026a6d0b46b4ed61926cc`. Their SHA-256 digests are those the tracked artifact manifest records, and their sizes those the CLI pins; the owner's anonymous download check matched 4/4. Publication does not change the setup-trust limitation below. The setup files remain withheld | [the release page](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1); [`VISITOR_DEMO.md`](VISITOR_DEMO.md) section 4; [`PROVENANCE.md`](PROVENANCE.md) sections 1 and 11 |
| W5 visitor run (public devnet) | One run of the W5 workflow by the project owner, from a fresh clone of the release tag (commit `b001e88f…`, tree `ac8d56ef…`), with fresh visitor credentials, on 2026-12-04 and 2026-12-05. It covered funding, D1 (20,000,000 lamports admitted), a recovery `RECOVERED_AS_EXPECTED`, S2 (15,000,000 settled and a 5,000,000 change note), a second recovery `RECOVERED_AS_EXPECTED`, an unsigned replay simulation refused with 6072, and a final status `VERIFIED`. It ran on the existing development machine, where three of the four assets were already installed. It is not an independent outsider trial or a pristine-machine installation. The results are the owner's, cross-checked against retained evidence that is not published | [`VISITOR_DEMO_RESULT.md`](VISITOR_DEMO_RESULT.md) |
| Setup trust | The proving keys come from a DEV-ONLY trusted setup with a single contributor in each phase and no ceremony standing. It is non-promotable. The setup-trust limitation (IC-09) was accepted only for the no-real-value devnet demonstration (PD-4) | the manifest schema's pinned `audit_status` value `not-audited` (`PSR1_LITE_V1_AUDIT_STATUS` in [`../../lib/psr1/artifact_manifest.ts`](../../lib/psr1/artifact_manifest.ts)); the result document |

## 2. Not established

This publication does not establish, and must not be read as claiming:

- a professional, third-party or formal audit of any kind;
- production or mainnet readiness;
- setup soundness beyond one contributor's recorded discard of entropy;
- anonymity or unlinkability;
- economics, throughput, performance or contention behaviour (the proof and recovery times in the visitor result are
  single-run observations, not benchmarks);
- cross-host build reproduction;
- setup verification, or public availability of the setup files (they remain withheld; the four W5 assets are
  published, see section 1);
- that W5 works for an independent outside reader, on another machine or endpoint, or later (the one recorded public
  visitor run was owner-run on the development machine);
- future endpoint history, root availability or proving operability;
- market validation or customer adoption;
- rights clearance (see [`../../THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md)).

The word "review" in this publication never means an audit.

Continuous-integration results recorded for the private source tree are evidence about that tree only. They are not
claims about this publication tree.

## 3. Review characterization

Reviews are internal independent development reviews (independent of the implementation step, not of the project).
They are not a professional, third-party or formal security audit. This publication does not describe who or what
performed them and makes no claim about reviewer qualifications. References to internal development records use
neutral labels and SHA-256 identifiers; those records are not published.

## 4. B15 limitations carried with the result

The result document's section 6 governs. In summary:

1. Eight captures exited nonzero and remain retained unchanged, including three custody-process diagnostics (backup
   verification) retained privately. Later corrections do not rewrite them.
2. The fresh-target requirement is assessed at the tool's logical signing and transmission boundary. The corrected
   freshness checker is not a general validator of HTTP-200 JSON-RPC content.
3. Custody backup verification details are retained privately.
4. The offline validation of the `getBlock` pacing wrapper is a reconstructed record; its two raw offline transcripts
   were lost.
5. Large ProgramData responses are retained as digest and header summaries. The deployment fee residual is an
   aggregate balance reconciliation, not an enumeration of CLI transactions.
6. The review is offline. Transaction signatures do not independently attest RPC finality or replace a consensus
   proof.
7. The secret scan found zero matches within its stated scope only. It is not a secrecy claim for the whole bundle.
8. The raw evidence bundle is not shareable as it stands. External sharing requires a separately identified, sanitized
   copy with its own manifest.

Continuing obligations: the 5,000,000-lamport change note remains live under the owner's obligations; the operator
retains the upgrade, config-admin and lookup-table authorities; surplus returns (E-12) are not authorized.

## 5. Unpublished normative reference

The PSR-1 identity registry pins a normative encoding manifest by SHA-256
`6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf` (108,794 bytes). That document is an unpublished
normative reference. No executable reads it, and the pin cannot be checked as a complete document from this
publication.
