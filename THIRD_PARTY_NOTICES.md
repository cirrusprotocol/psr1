# Third-party notices and licensing status

This document records the licence facts known for this publication, the notices identified so far, and the status of
the licensing determinations that are still open. It is not legal advice, it is not a complete bill of materials, and
it does not describe the publication as rights-cleared.

## 1. Determination status

| ID | Question | Status |
|---|---|---|
| LQ-1 | Coverage of compiled circuit and trusted-setup artifacts (zkey, witness WASM, R1CS, verification-key JSON, powers-of-tau file) | **Not applicable to this publication.** No such artifact is distributed here. It applies before any such artifact is distributed |
| LQ-2 | Whether the source package, as composed, needs anything beyond identifying its GPL-3.0 dependencies: the four circuit sources that include circomlib by path; the four generated Rust verifying-key modules `programs/shielded_pool_anchor/src/zk_vk_*.rs`, whose setup-derived curve points are compiled into the program; the tracked TypeScript that loads GPL-3.0 packages at run time; and the tracked tests and fixtures that embed proof or verifying-key bytes produced from those circuits | **Pending** a qualified determination |
| LQ-3 | Whether `tests/reference/psr1_v1/hfold_params.ts` copies or translates protected expression of the Hades parameter generator (section 5), and if so whether carrying its MIT notice here is adequate | **Pending** a qualified determination |
| Rights holder | Confirmation of the "Cirrus Protocol" rights-holder line and of the right to grant ISC over the repository's original material | **Pending** |

None of the following is assumed: that compiler output inherits the compiler's licence; that embedded library
material is exempt; that a rights-holder confirmation resolves third-party terms; that a source-only release removes
every question.

## 2. This repository

The repository's original material is licensed under the ISC licence, "Copyright (c) 2026 Cirrus Protocol"
([`LICENSE`](LICENSE)). The root `package.json` and `packages/devnet-alpha/package.json` both declare `ISC`. There are
no SPDX headers in the source files.

Dependencies are **not vendored**. Readers install them from the npm registry (`package-lock.json`) and from crates.io
(`Cargo.lock`) under each package's own licence.

## 3. circomlib (circuit templates)

- **Package:** `circomlib` 2.0.5 (locked), package licence `GPL-3.0`. The npm package contains no COPYING or LICENSE
  file.
- **Use:** `circuits/PSR1_RELATION_V1.circom` includes circomlib templates by path from the installed package. It
  instantiates Poseidon, Num2Bits, Num2Bits_strict, LessThan, LessEqThan, IsZero, IsEqual, BabyAdd, BabyDbl,
  BabyCheck, EscalarMulAny and EscalarMulFix, and defines 15 templates of its own. The other three circuits in
  `circuits/` also include circomlib.
- **Include closure of the PSR-1 circuit:** 12 circomlib files. Ten carry a GPL-3.0-or-later header with the line
  "Copyright 2018 0KIMS association": `aliascheck`, `babyjub`, `binsum`, `bitify`, `comparators`, `compconstant`,
  `escalarmulany`, `escalarmulfix`, `montgomery` and `mux3` (`.circom`). `poseidon.circom` and
  `poseidon_constants.circom` carry no header.

The header carried by those ten files reads:

```text
    Copyright 2018 0KIMS association.

    This file is part of circom (Zero Knowledge Circuit Compiler).

    circom is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    circom is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with circom. If not, see <https://www.gnu.org/licenses/>.
```

If a determination concludes that GPL-3.0 licence text must accompany a deliverable, that text will be taken from the
pinned primary release, not from the npm package.

## 4. GPL-3.0 npm packages used at run time or by tests

| Package | Version | Licence | Use |
|---|---|---|---|
| `snarkjs` | 0.7.6 | GPL-3.0 | its command-line interface is invoked at run time by `lib/psr1/prover.ts`; not vendored |
| `circomlibjs` | 0.1.7 | GPL-3.0 | required at run time by `lib/psr1/delivery.ts` (`buildBabyjub`) and `lib/zk_indexer/poseidon.ts` (`buildPoseidon`), and by four PSR-1 test suites. The lock's `dev` flag does not make it build-only |
| `ffjavascript` | 0.2.63 | GPL-3.0 | transitive dependency |

The lock also records these GPL-3.0 packages as transitive dependencies: `@iden3/bigarray` 0.0.2,
`@iden3/binfileutils` 0.0.12, `fastfile` 0.0.20, `ffjavascript` 0.3.0 and 0.3.1, `r1csfile` 0.0.48, `wasmbuilder`
0.0.16 and `wasmcurves` 0.2.2. The lock's licence fields are incomplete (most entries carry none), so this list is an
input to the determinations, not a bill of materials.

The `circom` compiler 2.1.6 (GPL-3.0) is a build tool used to compile circuits. It is not distributed here.

## 5. Hades parameter generator (reference code origin)

`tests/reference/psr1_v1/hfold_params.ts` states that it reproduces the Grain LFSR, round-constant generation and
candidate-MDS construction of `code/generate_parameters_grain.sage` (14,681 bytes, SHA-256
`8d692787eee9dbd3ff8aab083a0ffc35c118d9ac70466d3feb179d2b0eaa1630`) in the `hadeshash` repository at commit
`b5434fd2b2785926dd1dd386efbef167da57c064`, and that it is not a complete reimplementation. The profile constants it
reproduces are in `tests/fixtures/psr1/v1/hfold_profile.json`.

- **Licence at that commit:** the repository's root LICENSE is the MIT License, "Copyright (c) 2019 Graz University of
  Technology". The `.sage` file carries no header of its own.
- **Notice text:** reproduced verbatim below from the root `LICENSE` file at that commit (1,074 bytes, SHA-256
  `26bb7205849d6e19f4c2f7ebee9f77ea0c4df9742135f62ff2e36c82b0ee779a`, Git blob
  `1522178db902a25ae864a7642e6460e4ba9ba94e`). Carrying it here does not resolve LQ-3.

```text
Copyright (c) 2019 Graz University of Technology

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the ""Software""), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED *AS IS*, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## 6. Rust crates

The program and its tests depend on crates from crates.io, resolved by `Cargo.lock` (374 package entries, the
workspace's own crates included). Examples:

| Crate | Version | Licence |
|---|---|---|
| `anchor-lang` | 1.0.1 | Apache-2.0 |
| `solana-program` | 3.0.0 | Apache-2.0 |
| `solana-poseidon` | 3.1.12 | Apache-2.0 |
| `light-poseidon` | 0.2.0 and 0.4.0 | Apache-2.0 |
| `litesvm` (tests only) | 0.10.0 | Apache-2.0 |
| `groth16-solana` | 0.2.0 | MIT |

This publication distributes source only. It distributes no compiled program binary, so no binary redistribution
notice set has been assembled.
