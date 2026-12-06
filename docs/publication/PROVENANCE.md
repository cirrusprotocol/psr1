# PSR-1 Lite V1 publication — provenance

This document records where this publication comes from and exactly how it differs from its private source.
Sections 1 to 9 describe the initial snapshot; sections 10 and 11 describe two follow-on changes, the visitor demo and
the documentation of its public-devnet result. It never reproduces replaced, deleted or omitted original text.
Private commits and restricted records named here are recorded provenance. They are not objects available in this
repository's history, and none of them is an audit.

## 1. Source identities

| Identity | Value | Note |
|---|---|---|
| Source tree | `9eb383823317108e3b30015aa5b4e154b6ebb01f` | 387 entries (381 mode `100644`, 6 mode `100755`; no symlinks or submodules), listed in [`PUBLICATION_MANIFEST.tsv`](PUBLICATION_MANIFEST.tsv) |
| Source tree commit aliases (private) | `d528c3a5113994cf9b2c9e6ab6b70cda933ae2a6`, `0c3f80d1e46b65945ed916538f2d3c6ea93f9c28`, `07855490ae02576a62b0a9ba8c2ab3adb26184fd` | three commits with the same tree; recorded provenance only |
| Deployed code tree | `1878949e3a512da11dfa843c2a6955fae8fd60a9` | recorded commit `411c556a1f1d5b00bdf31d9bc959e6c68635d364`, replayed with the same tree as `7007dc6ce6189a27f08f222a5be0950b4581a004` (private) |
| Deployed tree from source tree | remove `docs/PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md` (blob `3bc377a9d76e2272d631fec0e76feecc2439932f`) and `docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md` (blob `7efc3b5586ae014eff77ec5d1eb3b8c21da48a00`); set `docs/status/README.md` to blob `6a2733ebf3168dc4da2429c3ccc2a4758f334056` | the deployed tree differs from the source tree in documentation only |
| Demonstrated release artifact | `04f716e513f8e9599f4be4fcee854eeb1ce5eb3d3e88a951cd0218b46eb1de92`, 669,464 bytes | the `--cfg psr1_b15_devnet` build of the deployed tree on the original development host; not distributed here |
| Default build of the deployed tree (recorded) | `79c77afeec6a5a14401e43acdf6a748fa259c0d6bd653c06ca0bbe5b9920b0d3` | recorded for the private tree; this publication makes no claim that its own default build equals it |
| `cargo-build-sbf` binary (original development host) | `30f59c241d60cb2944d9793916a5d12aca3888e5510afdfd51d17ecbbd8ce876` | provenance only |
| Deployment record | `a7128b1ec5b703ed3de72c7d42649c80b0144b9b0d1251903ef39f049e01a87e`, 485 bytes | reconstructible exactly from public values; see [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) |
| PSR-1 circuit source | `92400e2a9ef1d51cefca231fffa72c46ef541d754f96c2552047dd1b70f38d2b` | `circuits/PSR1_RELATION_V1.circom`, tracked |
| Tracked IDL | `d36f1e61992230f9eda5ee33e85f51d276b50e2dda005fbeb34aa0af5fdb7b7c` | `idl/shielded_pool_anchor.json` (default-build address) |
| Normative encoding manifest | `6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf`, 108,794 bytes | unpublished normative reference; the pin cannot be checked as a complete document |

The tracked PSR-1 artifact manifest `tests/fixtures/zk/psr1_lite_v1/artifact_manifest.json` (SHA-256
`fde638784728413fdcfbbd6ae6f144e4ff8facb188e0870203806c638e845cd2`) records the digests of the artifacts below. None
of them is in this repository.

Proving assets of the accepted keying. They are the four W5 assets. They are not tracked in this repository; they are
published as the four assets of the GitHub prerelease `psr1-devnet-alpha-assets-v1` (section 11):

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| Final zkey | 38,238,206 | `7a00019ad39fe2c026b5dec557dfd6193de44b63ae978f8a5d5e865d283a1f3a` |
| Verification-key JSON | 2,922 | `334969957f6a6d19578c0ee0619fa70d88aad6ad2f560737b224035150fdc31e` |
| Witness WASM | 6,171,307 | `500e7881ce99c41912b4a6a7cc37dadc599ddaa528b85397dff3158300d89bd6` |
| R1CS | 21,675,340 | `fc20609551957ce38f8109494ff364b4e86c34170f7e07afa2a66be12a376dd5` |

Withheld setup material (identity for reference only; not distributed, no public route, not a W5 asset):

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| Prepared powers-of-tau (DEV-ONLY) | 75,498,912 | `2e19976a097b760afa6da87f249d58eecc33de9d70b08d3f338f267cd2cff5b7` |

Restricted records (not public), by role:

| Role | SHA-256 |
|---|---|
| B15 owner pre-commit disposition | `e14e3eae0b93f1c50ec60cb6f19ffb8598499d7ef11359c70ad247041e38c658` |
| B15 release binding and execution package | `b895773154725fe1cfcb5cd9425301b4f241cc1cbbed1d6815985e2823925a47` |
| B15 run result | `b36f3dc1cdfc9294422494533e45968e77f324bbce6927e512fe26324ec5c945` |
| B15 result review | `dc73a4d207da2f3fff232d55f1c31fd7415c457e446a789b723021b3f688fed4` |
| B15 owner acceptance | `52c3a369e86920e5d1e205ff0de3b42369c3c9cf2f9bcce546b3f152900cf2a9` |
| B15 run manifest (461 members) | `91f1ab0827d7d39eac0900ff1fa31b243b8b2bd8986c97625b97cfb5edcad156` |
| Publication scope plan, revision 2 | `0402a9697a1985a6acd807c9afc12c02dd295be623f178d20df6107ea156d322` |
| Publication reference-removal amendment | `8e8286f72340d0213cc1bd95119f8296b2f19209b227980da23f428f0ae8fc61` |
| Review of that amendment | `cf8fe7aa990579b809a8d549a4dec772ac44b4712ba85648fa79523fda503acf` |
| Preparation specification corrections | `40b427cd53035c4ae5bd1e540d7ab234c4222fb6a2fd7ca26e6e97671143a669` |

The B14 governing records are identified in the B14 rehearsal result's own record table.

## 2. Classification of the source entries

| Disposition | Source entries |
|---|---:|
| Copied byte-identically | 349 |
| Derived (documented changes below) | 20 |
| Excluded | 18 |
| **Total** | **387** |

Six new publication documents are added (`README.md`, `THIRD_PARTY_NOTICES.md` and four files in `docs/publication/`),
so the initial snapshot tracks 375 files. The first follow-on change (section 10) adds three files (378); the second
(section 11) adds one, so the repository now tracks 379. The excluded entries are the original root `README.md`
content, whose path the new `README.md` occupies, and 17 internal or legacy documents. Their paths and blob ids are
listed in the manifest; their contents are not published.

## 3. Derived files

Each derived file keeps its path and mode `100644`. For the fixed-span derivatives the published bytes are the
original bytes with the spans in section 4 replaced, and every line count is preserved. The B15 result document is a
narrower derived document (section 5).

| D | Path | Original blob / SHA-256 | Published blob / SHA-256 | Spans by class |
|---|---|---|---|---|
| D01 | `docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md` | `83ef795de3174f58ac1529ceb64eeafb10b66c56` / `e2d3dea91c814c1a974d08f6ef2f9821d19eaf2d54dee7c79dc915296ff13075` | `6ad7b6e8bf52ca4e4cd59b18350d8f11bda4abf6` / `8ec313708dea4e290acfb0ddb9c7fbcff1cc90074a560914986413b4120d5e61` | 8 internal record identifier; 2 execution-context text |
| D02 | `docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md` | `7efc3b5586ae014eff77ec5d1eb3b8c21da48a00` / `3d3452d1084cbef0fe9ad1367b32dc3bc844a875d7d1783778bdeae86677b4a8` | `a973011f605850850dd699e59b5145e0771e65a0` / `e49bc7bb7158f64b87d55b9c5782b8ccbbf861376543792b9dd83b0da119192f` | 5 internal record identifier; plus the section-level derivation of section 5 |
| D03 | `programs/shielded_pool_anchor/src/instructions/psr1_transition.rs` | `39ad0dbcadeea69b19b76317ac2e87c19f599e8c` / `0a93c38903dd919479c9fd21f7cc724e4c2da969b5b2c2a985b0e8c3d674d634` | `7b53bfaf09a2300ca437bc653cd93a1cceb24a44` / `d0d891eac95bbe9e56370411b75557a1565d9803a1b09b6170fa9f65bbfb8236` | 4 internal record identifier; 1 dependent test pin; 1 dependent pin wording |
| D04 | `programs/shielded_pool_anchor/src/psr1_domain_state.rs` | `3796659d8a2a6162d8b4abd0f4334019cc2f25bb` / `ae7eee6a699b592633675536f931f55cb5e16757062d1afbe977df3a834d1252` | `f609166e2819e3eb5e13b7b00d1f6a63db66f70e` / `b434885f47a91ae758fddabfc1a63cedd04a927fb094a885677c866fcd07d3db` | 1 internal record identifier |
| D05 | `programs/shielded_pool_anchor/src/psr1_state.rs` | `d116242c7353de1f7023a37554109a515158d490` / `1743ed2d013f03e7e374cc461666aa8502e0d210d1879ea1f9fefc7b1ab0e118` | `75d55c08562bbf731a269a9b63f99e4fd42663ba` / `66ff7887afd02d5fe3e2b80cea2589882a69131a24b98ba30e0a6ebed11e744e` | 2 internal record identifier |
| D06 | `programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs` | `4ce2fd86e58dd845e64e01d863ab2c00a1a16ec4` / `9f1089afbba41b1d8367f71f5603e9a945b917c37fe15a11a3f2941e016bf45f` | `7d21f4c4c3d8ac6c1d2ae8ac512f22c2e532728f` / `01850f4855476036dfe27c2f6e5d0809d67190b37c29c4e7bc909d8fedcfe153` | 5 internal record identifier |
| D07 | `scripts/ops/psr1_lite_v1_submission.ts` | `a9f569e8c70c50b5b896b2f6cc2272dd2bea3bc7` / `6cd831674d00e004346aa0ace80c474f7cb8415d76512fa676dd382b6d1cf165` | `bc85b44626faea5c299b2189ceed588dcd3c10a5` / `813e8953cda8d17c965f4a58af334a2a43630bf46015d3ccfe556ade640e4573` | 2 internal record identifier |
| D08 | `tests/fixtures/psr1/v1/hfold_profile.json` | `7911c3cc18032a80036d6df4d76a8754dadf438a` / `c2d066dde66a0adedb851c9cdfbe86aa4c9d592d6c697f66b7239c3c2c8703e8` | `ffbda61b71f45bf9a0186767039d487664491c69` / `2e71095cc2df614252fa4d54b0bc79e0d402ac205b659eacb5ecc9e0b819afe2` | 1 internal record identifier |
| D09 | `tests/fixtures/psr1/v1/hfold_vectors.json` | `9130a5d0082cc44e44ac95ecc123dff6acdbd2b5` / `e08b8df965a2090bb0c81dc3afe2f737a9bb30ccaabe9c6f0d36d7cda72fa04e` | `78c2a5fd2ff55b5e9294252a2ce8484fcdcf19fb` / `f99bbd730754af340fde2c16baaea6b72f15cad6a65409665546263fecad44a2` | 20 internal review label |
| D10 | `tests/ops_psr1_lite_v1_devnet_transfer.ts` | `5de6e95fc8ef7643bbce43ec16343b4ec474717b` / `06b6d041b90ad8d9e6ca6214e0b26777ce4ac09e3693cbe078d5c6ac6953c59e` | `af4a531e0a9b5d4032b6c66144e0c8d60ce1ea95` / `41063491d2d5f2525881a1c00be3a051ed8e202e7d162d11712c27a5befe308f` | 1 internal record identifier; 7 internal review label |
| D11 | `tests/psr1_client_conformance.ts` | `3a1ef2aa49de70c534283db7ca724f809e2d7afc` / `dd99fc9f9561c98e0c23dfad838d5d3bd69ad12f84bd9ed4c72822444c8b2796` | `242d46b5a630c975c4ec554054885a66019bc1d2` / `d06b001c847bab63bdf52ebbdf2c9bd9e64d18fde113c2ce82924dbb154cea13` | 1 internal record identifier |
| D12 | `tests/psr1_client_flow.ts` | `2a49191b8e574e0df602174e095e069165368807` / `cf0f76ac947efc2c40de741d704fd3dfba2c79e42a7172bb85d7c3852bbba129` | `0bcd5c24d0f42f10e01414ded6a2469e73803b39` / `1a1e8469104f4124fcf9410f6c51969714c237b466198e62470114939cb5dea3` | 1 internal record identifier |
| D13 | `tests/psr1_hfold_profile.ts` | `57f402e27e843e64faf4170ad1263371a8151f6d` / `fe8cd546a1644b6ead6d9c5a4caa0b9b4a69755c5db8950d8f25153df07330f3` | `11e151bd9f59833df777065cfb4a1d07fc682021` / `580f860afef27c27aca4f4fea944610e06a27e5dadda8085eb49395a5097b94f` | 2 internal review label |
| D14 | `tests/psr1_lite_v1_e2e.ts` | `92ca34e6a53b6aa0eefa6b3cf34e58a2352b5310` / `f4936b9922cbdbff6eca3bed316ef1c9bfebce798d36af640690f32a54a7c07a` | `592ad2c86c48b5bbcaa6275bfda74de34bbb73f5` / `557d7a5d3dc4e2ed21c8307b94fcc0f975dce076e332ef947631d8ce86af1489` | 2 internal record identifier; 3 dependent test pin |
| D15 | `tests/psr1_relation_bind.ts` | `8e97d452acd54aa8b4a5b984fe8cb562d132f40c` / `27b245a5709df4ee19b1bd150d31a2552f7137262a6741e52037481ac705b4de` | `20f622440b6157dfd026223de96c1d3221852e33` / `abd623792348fb9c6bd75ea75469cae0f23f32ac0f333c04097ca19eea054c19` | 2 internal record identifier |
| D16 | `tests/psr1_retry_hybrid.ts` | `2983447163dcb8660dc7ab0d89c0b2b3ef5112c0` / `97931482751964def5b865275c1fee6b794f64735cf13bb02d834b686b760a37` | `08a0c0bfa140499829030640eeb6e5ab546682d7` / `dfb5bf47262b240f1768dfcc87027ca4b392ed175e6c2038d5622e2c9c964c69` | 1 internal record identifier |
| D17 | `tests/psr1_tree.ts` | `6b56d2bd3e0bdd5a53c25d380774cec2a1237864` / `dcf9eca793fd5f933ec8b24b37004e588bb6f13c92fcbe153cc71009f00deef4` | `2448b22528685fd3b91d91ff176af5fbe8432a4b` / `c861c2106d246fc2e0f431796bb84f3820de96e149494663c1570dcaa72bd81c` | 1 internal record identifier |
| D18 | `tests/reference/psr1_v1/README.md` | `a7931d839a995e50dd1aeaa5a258b463bf0e39d6` / `4860f4eb069cb0bc9e143942c58b77fb269bfe63f81e92f512f3fab35d7ce583` | `6ed5747217f0314c5d3c88da00fa9e9eea6266f8` / `85c9440ef6acf20f60680e8d3e6bbabf17f462401de2684f25bdf962022d496a` | 9 internal record identifier |
| D19 | `tests/reference/psr1_v1/hfold_params.ts` | `7d912934897df9562f437351ee0a076517af4636` / `87ffe5dda65686a5e1e070256df625e4ab452bc3dc0ddfc88ad77878477aa7df` | `8fb6d0577beadf8fc8f64fc7e9988dfdf17fd517` / `88005af6d9e092734313bfce3b2318a2c6c95f9ddfc4fc0db4eb026f9102e5b7` | 1 internal review label |
| D20 | `tests/reference/psr1_v1/vector_emitter.ts` | `3ec7b4e70e7882ada55d5fe50d4dc11e5eebf0d2` / `89d7020d277bb2d30736fb1551d85d13105d61c74504e20c6a8c2ab350ec2a5e` | `ad8d457a8dc53dcd0c7bb354083e52815add9d98` / `ab578a16a58c600f63c0817e2f0bb558e71b4c1c3f3d0501e09752e292c96673` | 1 internal record identifier; 7 internal review label |

Span classes: an **internal record identifier** is the name of an unpublished development record, replaced by a
neutral role phrase or by `restricted record`; an **internal review label** is wording that named a development
tool, replaced by a neutral review term; **execution-context text** is the two B14 execution-context spans; a
**dependent test pin** is a test expectation updated to identify a published derived file or a line range of one;
**dependent pin wording** is the one comment that describes such an expectation (section 6).

## 4. Exact span map

One JSON object per span. `offset` is the zero-based byte offset into the **original** file and `length` is the
original span length in bytes. `replacement` is the exact UTF-8 text that replaces the span. Apply the spans of a
file either by composing original slices or in descending offset order; never apply an original offset to
partly edited text. The original span text is not reproduced.

```text
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 15, "offset": 1032, "length": 78, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 16, "offset": 1220, "length": 50, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 17, "offset": 1394, "length": 64, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 18, "offset": 1576, "length": 58, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 19, "offset": 1755, "length": 41, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 20, "offset": 1936, "length": 43, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 21, "offset": 2096, "length": 57, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 22, "offset": 2282, "length": 58, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 78, "offset": 7921, "length": 42, "class": "execution-context text", "replacement": "an unprivileged shell context"}
{"d": "D01", "path": "docs/status/psr1/PSR1_LITE_V1_B14_LOCAL_VALIDATOR_REHEARSAL_RESULT.md", "line": 79, "offset": 8020, "length": 103, "class": "execution-context text", "replacement": "omitted from this public copy (retained in the restricted B14 evidence of run `final_20261112T174250Z`)"}
{"d": "D02", "path": "docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md", "line": 29, "offset": 1677, "length": 56, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D02", "path": "docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md", "line": 30, "offset": 1847, "length": 70, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D02", "path": "docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md", "line": 31, "offset": 2004, "length": 38, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D02", "path": "docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md", "line": 32, "offset": 2144, "length": 44, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D02", "path": "docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md", "line": 33, "offset": 2288, "length": 44, "class": "internal record identifier", "replacement": "restricted record"}
{"d": "D03", "path": "programs/shielded_pool_anchor/src/instructions/psr1_transition.rs", "line": 38, "offset": 1727, "length": 66, "class": "internal record identifier", "replacement": "the repaired B12 runtime-writer implementation contract"}
{"d": "D03", "path": "programs/shielded_pool_anchor/src/instructions/psr1_transition.rs", "line": 39, "offset": 1837, "length": 55, "class": "internal record identifier", "replacement": "the B12 compressed-proof canonicality repair"}
{"d": "D03", "path": "programs/shielded_pool_anchor/src/instructions/psr1_transition.rs", "line": 40, "offset": 1925, "length": 46, "class": "internal record identifier", "replacement": "the B12 B01 contract amendment"}
{"d": "D03", "path": "programs/shielded_pool_anchor/src/instructions/psr1_transition.rs", "line": 42, "offset": 2057, "length": 53, "class": "internal record identifier", "replacement": "record"}
{"d": "D03", "path": "programs/shielded_pool_anchor/src/instructions/psr1_transition.rs", "line": 2318, "offset": 108233, "length": 37, "class": "dependent pin wording", "replacement": "are the B11 freeze except doc-comment lines 14 and 16, which carry the published substitutions."}
{"d": "D03", "path": "programs/shielded_pool_anchor/src/instructions/psr1_transition.rs", "line": 2322, "offset": 108538, "length": 64, "class": "dependent test pin", "replacement": "6d5f3b1f8b146bc1b8145f8d8dfe1c8d2b22c0f8d1cabb9cd20a6c06defab9b7"}
{"d": "D04", "path": "programs/shielded_pool_anchor/src/psr1_domain_state.rs", "line": 13, "offset": 623, "length": 68, "class": "internal record identifier", "replacement": "the repaired B12 runtime-writer implementation contract"}
{"d": "D05", "path": "programs/shielded_pool_anchor/src/psr1_state.rs", "line": 14, "offset": 676, "length": 56, "class": "internal record identifier", "replacement": "the B11 storage and PDA implementation contract"}
{"d": "D05", "path": "programs/shielded_pool_anchor/src/psr1_state.rs", "line": 16, "offset": 828, "length": 47, "class": "internal record identifier", "replacement": "its contract review record"}
{"d": "D06", "path": "programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs", "line": 5, "offset": 237, "length": 66, "class": "internal record identifier", "replacement": "the repaired B12 runtime-writer implementation contract"}
{"d": "D06", "path": "programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs", "line": 7, "offset": 369, "length": 55, "class": "internal record identifier", "replacement": "the B12 compressed-proof canonicality repair"}
{"d": "D06", "path": "programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs", "line": 8, "offset": 463, "length": 46, "class": "internal record identifier", "replacement": "the B12 B01 contract amendment"}
{"d": "D06", "path": "programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs", "line": 9, "offset": 578, "length": 53, "class": "internal record identifier", "replacement": "record"}
{"d": "D06", "path": "programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs", "line": 1695, "offset": 121927, "length": 40, "class": "internal record identifier", "replacement": "the B12 implementation result record"}
{"d": "D07", "path": "scripts/ops/psr1_lite_v1_submission.ts", "line": 3, "offset": 81, "length": 76, "class": "internal record identifier", "replacement": "the B14 local-validator implementation contract V7"}
{"d": "D07", "path": "scripts/ops/psr1_lite_v1_submission.ts", "line": 4, "offset": 210, "length": 48, "class": "internal record identifier", "replacement": "the V7 owner adoption and seal record"}
{"d": "D08", "path": "tests/fixtures/psr1/v1/hfold_profile.json", "line": 183, "offset": 7007, "length": 62, "class": "internal record identifier", "replacement": "\"execution-plan review C-01\""}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 284, "offset": 13391, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 305, "offset": 14411, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 326, "offset": 15432, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 344, "offset": 16225, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 362, "offset": 17294, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 381, "offset": 18459, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 406, "offset": 19749, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 426, "offset": 20706, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 449, "offset": 21891, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 470, "offset": 22924, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 490, "offset": 23881, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 513, "offset": 25066, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 534, "offset": 26099, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 553, "offset": 26972, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 576, "offset": 28149, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 914, "offset": 45353, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 933, "offset": 46215, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 952, "offset": 47084, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 971, "offset": 47953, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D09", "path": "tests/fixtures/psr1/v1/hfold_vectors.json", "line": 990, "offset": 48846, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 8, "offset": 576, "length": 44, "class": "internal record identifier", "replacement": "the B15 dependency and publication review record"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 8, "offset": 623, "length": 13, "class": "internal review label", "replacement": "\"review repro\""}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 1818, "offset": 58093, "length": 13, "class": "internal review label", "replacement": "(review repro)"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 1879, "offset": 60561, "length": 13, "class": "internal review label", "replacement": "(review repro)"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 2426, "offset": 79957, "length": 13, "class": "internal review label", "replacement": "(review repro)"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 2520, "offset": 83112, "length": 13, "class": "internal review label", "replacement": "(review repro)"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 2892, "offset": 96085, "length": 21, "class": "internal review label", "replacement": "The review's reproductions"}
{"d": "D10", "path": "tests/ops_psr1_lite_v1_devnet_transfer.ts", "line": 3078, "offset": 102423, "length": 14, "class": "internal review label", "replacement": "(review repros)"}
{"d": "D11", "path": "tests/psr1_client_conformance.ts", "line": 3, "offset": 110, "length": 79, "class": "internal record identifier", "replacement": "the B13 client-conformance implementation contract V2"}
{"d": "D12", "path": "tests/psr1_client_flow.ts", "line": 3, "offset": 92, "length": 79, "class": "internal record identifier", "replacement": "the B13 client-conformance implementation contract V2"}
{"d": "D13", "path": "tests/psr1_hfold_profile.ts", "line": 100, "offset": 3515, "length": 16, "class": "internal review label", "replacement": "its internal review"}
{"d": "D13", "path": "tests/psr1_hfold_profile.ts", "line": 332, "offset": 12379, "length": 16, "class": "internal review label", "replacement": "its internal review"}
{"d": "D14", "path": "tests/psr1_lite_v1_e2e.ts", "line": 3, "offset": 97, "length": 76, "class": "internal record identifier", "replacement": "the B14 local-validator implementation contract V7"}
{"d": "D14", "path": "tests/psr1_lite_v1_e2e.ts", "line": 4, "offset": 226, "length": 48, "class": "internal record identifier", "replacement": "the V7 owner adoption and seal record"}
{"d": "D14", "path": "tests/psr1_lite_v1_e2e.ts", "line": 3687, "offset": 125850, "length": 64, "class": "dependent test pin", "replacement": "66ff7887afd02d5fe3e2b80cea2589882a69131a24b98ba30e0a6ebed11e744e"}
{"d": "D14", "path": "tests/psr1_lite_v1_e2e.ts", "line": 3695, "offset": 126186, "length": 64, "class": "dependent test pin", "replacement": "01850f4855476036dfe27c2f6e5d0809d67190b37c29c4e7bc909d8fedcfe153"}
{"d": "D14", "path": "tests/psr1_lite_v1_e2e.ts", "line": 3708, "offset": 126810, "length": 10, "class": "dependent test pin", "replacement": "\"1a1e8469\""}
{"d": "D15", "path": "tests/psr1_relation_bind.ts", "line": 2210, "offset": 84857, "length": 40, "class": "internal record identifier", "replacement": "the B10 PW-01/PW-02 adjudication record"}
{"d": "D15", "path": "tests/psr1_relation_bind.ts", "line": 2213, "offset": 85078, "length": 79, "class": "internal record identifier", "replacement": "the B13 client-conformance implementation contract V2"}
{"d": "D16", "path": "tests/psr1_retry_hybrid.ts", "line": 1969, "offset": 72896, "length": 44, "class": "internal record identifier", "replacement": "for B10 R-1 late acceptance"}
{"d": "D17", "path": "tests/psr1_tree.ts", "line": 2412, "offset": 88750, "length": 40, "class": "internal record identifier", "replacement": "the B10 PW-01/PW-02 adjudication record"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 627, "offset": 42081, "length": 89, "class": "internal record identifier", "replacement": "checkpoint 1 definition review (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 634, "offset": 42701, "length": 77, "class": "internal record identifier", "replacement": "checkpoint 2 definition review (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 635, "offset": 42997, "length": 65, "class": "internal record identifier", "replacement": "checkpoint 2 local-repair recheck (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 646, "offset": 43852, "length": 83, "class": "internal record identifier", "replacement": "checkpoint 3 definition review (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 647, "offset": 44178, "length": 65, "class": "internal record identifier", "replacement": "checkpoint 3 local-repair recheck (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 661, "offset": 45374, "length": 93, "class": "internal record identifier", "replacement": "checkpoint 4 definition review (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 672, "offset": 46494, "length": 62, "class": "internal record identifier", "replacement": "checkpoint 5 definition review (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 673, "offset": 46779, "length": 76, "class": "internal record identifier", "replacement": "checkpoint 5 local-repair recheck (restricted record)"}
{"d": "D18", "path": "tests/reference/psr1_v1/README.md", "line": 686, "offset": 47857, "length": 57, "class": "internal record identifier", "replacement": "H_FOLD profile remediation review (restricted record)"}
{"d": "D19", "path": "tests/reference/psr1_v1/hfold_params.ts", "line": 33, "offset": 1823, "length": 16, "class": "internal review label", "replacement": "its internal review"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 143, "offset": 5248, "length": 23, "class": "internal review label", "replacement": "(execution-plan review §7)"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 261, "offset": 9429, "length": 25, "class": "internal review label", "replacement": "per execution-plan review §7"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 370, "offset": 13250, "length": 43, "class": "internal review label", "replacement": "; execution-plan review §7 for probe labelling"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 426, "offset": 15016, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 444, "offset": 15636, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 459, "offset": 16073, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 475, "offset": 16522, "length": 23, "class": "internal review label", "replacement": "\"Execution-plan review C-01"}
{"d": "D20", "path": "tests/reference/psr1_v1/vector_emitter.ts", "line": 776, "offset": 26931, "length": 62, "class": "internal record identifier", "replacement": "\"execution-plan review C-01\""}
```

For `docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md` (D02) the five spans above are applied to the
original first; section 5 then describes the remaining derivation, which is not expressed as offsets.

## 5. The B15 result document (D02)

D02 is composed in this order: the five record-cell spans are replaced at their original coordinates; the section
rules below are then applied; the identity is computed over the complete result. Every value the document keeps is
byte-equal to the original's value.

| Section | Derivation |
|---|---|
| Title, status, scope | kept; one derivation line pointing to this document added after the scope list |
| Summary paragraph | kept; the restricted store is named "the restricted owner evidence store" instead of by an alias |
| 1. Governing records | Record and SHA-256 columns kept; each of the five File cells is `restricted record`; the File column header no longer names the store alias |
| 2. Release and deployment identity | kept in full |
| 3. Executed public transactions | the deploy, config, four provisioning, D1 and S2 rows and their eight full signatures kept; the four funding-transfer rows and their four signature lines omitted; the count sentence states that the 8 listed transactions are finalized and that funding transfers occurred and are not listed; the four bullets kept |
| 4. Recovery, replay refusal and final verification | kept in full |
| 5. Accounting | the liability progression, the D1 and S2 account flows and the fee statement kept; the funding arithmetic omitted and replaced by an operator-costs bullet carrying the two retained operator cost values; the final-balance rows of the five funded actor accounts omitted; the four program-account rows kept |
| 6. Review limitations | items 2 and 4 to 7 kept; item 1 keeps its count of eight retained failed captures, with the entries for the three backup-related captures replaced by one entry describing them as custody-process diagnostics retained privately; item 3 replaced by a statement that custody backup verification details are retained privately; item 8 kept in generic form |
| 7. Continuing obligations; 8. Evidence identity | kept |

Identities: original blob `7efc3b5586ae014eff77ec5d1eb3b8c21da48a00`, SHA-256 `3d3452d1084cbef0fe9ad1367b32dc3bc844a875d7d1783778bdeae86677b4a8` (16,273 bytes, 220 lines); published blob `a973011f605850850dd699e59b5145e0771e65a0`, SHA-256 `e49bc7bb7158f64b87d55b9c5782b8ccbbf861376543792b9dd83b0da119192f` (14,319 bytes, 202 lines).

## 6. Dependent test pins and historical hashes

Entry check E-00 in `tests/psr1_lite_v1_e2e.ts` pins the textual identity of three reviewed files. Its three pins
(lines 3687, 3695 and 3708) were updated to the published derived files: the full SHA-256 `66ff7887afd02d5fe3e2b80cea2589882a69131a24b98ba30e0a6ebed11e744e` of
`programs/shielded_pool_anchor/src/psr1_state.rs`, the full SHA-256 `01850f4855476036dfe27c2f6e5d0809d67190b37c29c4e7bc909d8fedcfe153` of
`programs/shielded_pool_anchor/tests/litesvm_psr1_transition.rs`, and the 8-hex prefix `1a1e8469` of
`tests/psr1_client_flow.ts`. The assertion kinds (full equality twice, an 8-hex prefix once) are unchanged. The
evidence label `V7_PREFIX` is kept as text; the prefix it now carries is the published file's prefix, not the
prefix recorded by the internal V7 contract. E-00 belongs to the local-validator rehearsal, which needs proving
artifacts that are not distributed here.

A fourth dependent pin is in the `#[cfg(test)]` module of `programs/shielded_pool_anchor/src/instructions/psr1_transition.rs`.
Its WI-04 check hashes lines 1 to 662 of `programs/shielded_pool_anchor/src/psr1_state.rs` (the file text split after
each newline, the first 662 pieces with their newlines, SHA-256) and asserts equality with an expected digest. Two
documentation-comment lines in that range, 14 and 16, are derived for this publication, so the expected digest (line
2322) is now `6d5f3b1f8b146bc1b8145f8d8dfe1c8d2b22c0f8d1cabb9cd20a6c06defab9b7`, the digest of the published range, and the comment on line 2318 states
that the range is the B11 freeze except those two documentation-comment lines. The guarded range, the hashing and the
equality assertion are unchanged. The check therefore binds the published text of the range, not the original
freeze bytes, which differ from it only in those two lines.

Lines 38 and 39 of the B14 rehearsal result record the SHA-256 of `scripts/ops/psr1_lite_v1_submission.ts`
(`6cd831674d00e004346aa0ace80c474f7cb8415d76512fa676dd382b6d1cf165`) and `tests/psr1_lite_v1_e2e.ts` (`f4936b9922cbdbff6eca3bed316ef1c9bfebce798d36af640690f32a54a7c07a`) as used in that run. They describe the
original files and are kept unchanged as historical record. The published derivatives of those two files have
SHA-256 `813e8953cda8d17c965f4a58af334a2a43630bf46015d3ccfe556ade640e4573` and `557d7a5d3dc4e2ed21c8307b94fcc0f975dce076e332ef947631d8ce86af1489`.

## 7. Source derivation and the deployed binary

The initial snapshot's source derives from source tree `9eb38382…` and differs from it only in the spans and the D02
derivation documented above: comments, documentation text, five test titles, fixture metadata values and the six
emitter strings that produce them, and the four dependent test pins with the one comment that describes the fourth.
Behaviour, protocol values, program ids, B03 values, circuits, verifying keys and cryptographic expectations are
unchanged. In the four program-crate files the changes are comment lines plus one expected digest inside a
`#[cfg(test)]` test module, with every line position kept. That does not by itself establish an identical compiled
binary, because documentation comments are compiler input.

The deployed binary `04f716e5…` was built from the private deployed tree `1878949e…`. The published source is the
documented derivative of the source tree. A build of this publication reproduces the deployed binary only if its
output is byte-equal to `04f716e5…`. Cross-host reproduction is unverified.

## 8. Inherited documentation defects

Four relative links in retained documents point to paths that do not exist. They are left unchanged:

| File and line | Intended target |
|---|---|
| `docs/DEVNET_ALPHA_RUNBOOK.md:1232` | `docs/status/devnet/2026-06-09-snapshot-hygiene-report.md` |
| `docs/status/phase4/PHASE4_STATUS_AND_GROTH16_CHECKLIST.md:402` | `docs/KNOWN_LIMITATIONS.md` |
| `docs/status/phase4/PHASE4_STATUS_AND_GROTH16_CHECKLIST.md:403` | `docs/SECURITY_MODEL.md` |
| `docs/status/phase4/PHASE4_STATUS_AND_GROTH16_CHECKLIST.md:404` | `docs/DEVNET_ALPHA_RUNBOOK.md` |

Six retained documents link to the root `README.md` as the project overview or current status; that path is the new
publication README.

## 9. Recomputation procedure

The `SOURCE` rows of [`PUBLICATION_MANIFEST.tsv`](PUBLICATION_MANIFEST.tsv) carry `(mode, blob, path)` for all 387
source entries. Git tree hashing over them recomputes `9eb38382…`; applying the three documentation substitutions in
section 1 recomputes `1878949e…`. This script does both (`python3 recompute.py PUBLICATION_MANIFEST.tsv`):

```python
import hashlib, sys

rows = [l.rstrip("\n").split("\t") for l in open(sys.argv[1], encoding="utf-8") if l.startswith("SOURCE\t")]
src = {r[3]: (r[1], r[2]) for r in rows}


def tree_id(entries):
    root = {}
    for path, (mode, blob) in entries.items():
        node = root
        *dirs, name = path.split("/")
        for d in dirs:
            node = node.setdefault(d, {})
        node[name] = (mode, blob)

    def h(node):
        items = []
        for name, v in node.items():
            if isinstance(v, dict):
                items.append(((name + "/").encode(), b"40000 " + name.encode() + b"\0" + bytes.fromhex(h(v))))
            else:
                items.append((name.encode(), v[0].encode() + b" " + name.encode() + b"\0" + bytes.fromhex(v[1])))
        body = b"".join(e for _, e in sorted(items))
        return hashlib.sha1(b"tree %d\0" % len(body) + body).hexdigest()

    return h(root)


print("source  ", tree_id(src))
dep = dict(src)
del dep["docs/PSR1_LITE_V1_DEVNET_PROMOTION_PLAN.md"]
del dep["docs/status/psr1/PSR1_LITE_V1_DEVNET_PROMOTION_RESULT.md"]
dep["docs/status/README.md"] = ("100644", "6a2733ebf3168dc4da2429c3ccc2a4758f334056")
print("deployed", tree_id(dep))
```

In a clone of this repository, `git ls-tree -r HEAD` (or `git hash-object <path>`) checks that every published file
equals its `DESTINATION` row, and every `UNCHANGED` file's blob equals its `SOURCE` row. `package.json` is the one
`MODIFIED` source entry (section 10): its `SOURCE` row keeps the original blob, and its `DESTINATION` row records the
current file.

Recomputation authenticates the listing's tree identities and every published unchanged blob. It does not reveal the
contents of excluded or original files, prove a private commit's author or parents, prove that a binary was built from
a tree, or make restricted records accessible.

## 10. Follow-on change: the W5 visitor demo

After the initial snapshot, one follow-on change adds the W5 visitor demo
([`VISITOR_DEMO.md`](VISITOR_DEMO.md)). It is limited to these nine paths:

| Path | Change |
|---|---|
| `scripts/ops/psr1_lite_v1_visitor_demo.ts` | added: the visitor CLI |
| `tests/ops_psr1_lite_v1_visitor_demo.ts` | added: its offline regression suite |
| `docs/publication/VISITOR_DEMO.md` | added: the visitor guide |
| `package.json` | modified: adds `test:psr1-visitor-demo` and `psr1:demo`, and appends `&& npm run test:psr1-visitor-demo` to `test:zk-indexer`, so CI runs the suite; its 85 suite files are unchanged |
| `README.md`, `docs/publication/REPRODUCIBILITY.md`, `docs/publication/STATUS_AND_CLAIMS.md`, this document | modified: describe W5 and this change |
| `docs/publication/PUBLICATION_MANIFEST.tsv` | regenerated last |

It changes no program, circuit, library under `lib/`, B15 tool, submission module, fixture or verification key.
The CLI delegates every decision of its deposit, recovery, spend, replay check and status to the unchanged B15 tool.
Its release acquisition, funding, artifact installation, locking, recovery bounds, progress record and guidance are
its own.

What the change does not include:

- **The four proving assets** listed in section 1 are external to the repository. They were not yet published when
  this change was made; they were published later as release assets (section 11). The CLI admits them only at the
  digests the tracked artifact manifest records.
- **The setup files** remain withheld.
- **A public visitor run** was still pending when this change was made. Neither the earlier supervised B15 run nor a
  local rehearsal substituted for it. The later run is recorded as described in section 11.

Manifest conventions after this change:

- The 387 `SOURCE` rows still describe source tree `9eb38382…`, so the recomputation in section 9 is unaffected.
- The only change among them is the `package.json` row. Its disposition is now `MODIFIED`, and its `original_sha256`
  column carries the original file's SHA-256.
- `DESTINATION` rows listed all 377 files then tracked, except the manifest. Their source column is the source path,
  or `NEW` for the six initial publication documents, or `FOLLOW-ON` for the three files this change adds. Section 11
  gives the current count.

## 11. Follow-on change: the visitor-demo result documentation

After the four W5 assets were published and the W5 workflow was run on public devnet, a second follow-on change
records both. It is documentation only and is limited to these seven paths:

| Path | Change |
|---|---|
| `docs/publication/VISITOR_DEMO_RESULT.md` | added: the result of the public-devnet visitor run |
| `README.md`, `docs/publication/VISITOR_DEMO.md`, `docs/publication/REPRODUCIBILITY.md`, `docs/publication/STATUS_AND_CLAIMS.md`, this document | modified: the assets' publication, the reader's command path and the result |
| `docs/publication/PUBLICATION_MANIFEST.tsv` | regenerated last |

It changes no executable code, test, fixture, dependency, workflow, circuit, program source, proving asset, `LICENSE`
or `THIRD_PARTY_NOTICES.md`.

**Executed source.** The run used commit `b001e88f53e86405e09026a6d0b46b4ed61926cc` (tree
`ac8d56ef22f6d00ab5043894812b8ffaf92568c6`), the target of tag `psr1-devnet-alpha-assets-v1`. This change is a later
documentation revision; it was not itself executed, and the result document keeps `b001e88f…` as the demonstrated
source.

**Published assets.** The GitHub prerelease
[`psr1-devnet-alpha-assets-v1`](https://github.com/cirrusprotocol/psr1/releases/tag/psr1-devnet-alpha-assets-v1)
carries exactly the four assets in section 1, at the sizes and SHA-256 digests listed there, under the asset names
`PSR1_RELATION_V1_final.zkey`, `PSR1_RELATION_V1.wasm`, `PSR1_RELATION_V1_verification_key.json` and
`PSR1_RELATION_V1.r1cs`. The setup material in section 1 remains withheld.

Manifest conventions after this change:

- The 387 `SOURCE` rows are byte-identical to those after section 10, so the recomputation in section 9 is unaffected.
- `DESTINATION` rows list all 378 tracked files except the manifest. The result document's source column is
  `FOLLOW-ON`, as for the three files section 10 adds.
