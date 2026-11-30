# PSR1_RELATION_V1 — the PSR-1 Lite V1 composed relation

Status: **SOURCE ONLY, NO ARTIFACT, NOT PRODUCTION** (batch B09)
Scope: circuit source plus two host-side acceptance evaluators
Authority: the accepted PSR-1 B09 composed-relation implementation contract,
which carries predicates P-01 … P-63, the 71-edge equality map, the frozen
27-leaf BIND topology, RC-02, RC-03, both conservation laws, and the comparator,
curve and delivery contracts.

This document describes what the relation proves, what it deliberately does not
prove, and where each obligation is actually enforced. It introduces no protocol
semantics of its own.

---

## 1. Shape

```
PSR1_RELATION_V1( public: BIND ; private: W )
```

**Public input: exactly one field element, `BIND`. `nPublic = 1`.**

`BIND === N6`, the root of the frozen six-node fold. The 27 statement leaves are
externally reconstructible, BIND-bound data carried as **private** signals. They
are not public inputs, and no public input may be added for implementation
convenience: doing so changes the verifier ABI, the verifying key and the
accepted statement.

| `public.json` index | Groth16 IC index | Signal |
| --- | --- | --- |
| 0 | `IC[1]` | `BIND` |

`IC[0]` is the Groth16 constant term. `nPublic = 1`, `IC.length = 2`.

The closure's phrase "bound/public values" means **BIND-bound**, not R1CS-public.
A reader who collapses the two readings will wrongly produce a 28-input circuit.
That is the single most likely misreading of the relation, and it is called out
in the circuit source as well as here.

In particular:

- **relation version** `B02` is not public. It is a leaf of `N1` and a child of
  every `D_o(k)` transcript.
- **delivery binding** is not public. `B11` and `B12#o` are BIND leaves.
- **nullifier binding** is not public. `B07#i` are BIND leaves.
- **root / state anchor** is not public. `B05a#i` and `B05b#i` are BIND leaves,
  and root authentication is a runtime obligation.

---

## 2. What it proves

The relation is satisfiable for a given `BIND` **iff** there exists a witness
satisfying **all** of the numbered predicates P-01 … P-63 simultaneously, with
every same-object equality discharged by a shared signal or by an explicit
constraint.

Acceptance is exactly that conjunction. Nothing is discharged by a phrase such as
"valid transition", and no predicate may be dropped because a helper, calculator
or host routine returned success.

Grouped, the conjunction proves:

| Group | Content |
| --- | --- |
| A | the version literals, canonical leaves, the six-node fold, and `N6 === BIND` |
| B | counts, the **exact prefix** activation masks, the effect-leg mask, and the literal zero at every absent cell |
| C | the five RC-03 inactive literals — `B05a`, `B05b`, `B13b`, `B13c`, `B16` |
| D | pad and reservation rules: `PAD_NULLIFIER`, `C_PAD`, live shard `>= 1`, live interface `>= 1`, `B21 in [1, M]`, `dom in D_V1` |
| E | the two-endpoint window: ordered canonical `u64` `w_lo <= w_hi` |
| F | input opening, membership at depth 18, nullifier derivation, one common owner secret, normalization at `w_lo`, and the normalized face |
| G | canonical full-`Fr` strict nullifier order on the active prefix |
| H | the canonical output schedule at `w_hi`, `VALID_OWN`, the delivery transcript, `r_note`/`nk`, the six ciphertext components, `B12` and `B09` |
| I | both conservation laws and settlement isolation |
| J | `B17` / `B18` as canonical `Fr` leaves with **no** preimage schema |

---

## 3. What it deliberately does NOT prove

The relation does not prove Solana execution; nullifier or TID unusedness; the
authenticated `Clock`, chain-time progression, finality or actual inclusion;
retained root history or canonical-writer lineage; actual effect execution,
publication or atomic mutation.

Those are runtime **MEASURED** and chain **STATEFUL** obligations. They are
premises of the external acceptance theorem, not hidden circuit conjuncts:

```
PROOF_VALID AND BIND_RECONSTRUCTED AND RUNTIME_MEASUREMENTS_MATCH
AND STATEFUL_REPLAY_CHECKS_PASS AND ATOMIC_MUTATION
IMPLIES the intended accepted PSR-1 Lite V1 transition,
conditional on the explicit cryptographic and writer-history assumptions.
```

Two limits are worth stating in their own words.

**The relation proves that a nullifier is the correct one for the object being
spent. It does not, and cannot, prove that the nullifier was never used before.**
Global uniqueness is durable chain state plus atomic mutation.

**The relation proves ordered window arithmetic, not time.** The runtime reads
the authenticated `Clock` and requires `w_lo <= s <= w_hi` for the actual
inclusion slot `s`. Neither endpoint is the transaction time or the mint time.

---

## 4. Time and accessibility

```
0 <= w_lo <= w_hi <= M          both ordered canonical u64
```

Input accessibility is evaluated at `w_lo`: normalization `N_{w_lo}`, the
normalized clause face, `Lambda_i(w_lo)`, and the first economic check. Output
accessibility is evaluated at `w_hi`: every active output `tau > w_hi`.

Ordering is **non-strict and unconditional**. Equal endpoints are valid. An input
knot at exactly `w_hi > w_lo` stays in `N_{w_lo}` and is included at `u = w_hi`.
An output knot at `w_lo` or at `w_hi` rejects. At `w_hi = M` only empty future
output schedules are possible.

**The finite breakpoint theorem.** With `F(u) = sum G_i(u) + A - sum G_o(u) - S`
and `Q = {w_lo} union {active knot times of positive outputs}`, `F(u) >= 0` for
every integer `u >= w_lo` **iff** `F(q) >= 0` for every `q` in `Q`, and
`|Q| <= 1 + N_OUT * K = 5`.

The relation therefore evaluates at exactly the members of `Q` and nowhere else.
**Input-only knot times are not evaluated**: an input jump can only raise `F`, so
a check there is redundant. The circuit builds `Q` structurally — an inactive
knot position contributes `w_lo`, a duplicate evaluation the accepted rule
expressly permits — so a host-supplied check set cannot omit a required knot.

---

## 5. Owner-authorized re-locking

Owner-authorized re-locking is permitted and **no blanket knot-inheritance
restriction exists**. An ordinary input worth 1, fully mature at `w_lo`, may
become an output with `delta = 1` at a new `tau > w_hi`; that is a valid
re-lock and a knot-inheritance rule would wrongly reject it.

Two outputs may jointly carry four distinct future times. An **exact merge** of
three surviving positive knots into one leaf is unrepresentable at `K = 2` and is
refused by the **host before mutation** — it is not a circuit branch, and
dropping or postponing a jump is not the curve that was requested.

---

## 6. Conservation — two laws, never collapsed

```
P6-ECON-A:  for every integer u >= w_lo,
            sum G_o(u) + S_eff  <=  sum G_i(u) + A

P6-ECON-B:  sum v_o + S_eff  =  sum v_i + A
```

Neither substitutes for the other. Finite inequalities alone can leave
`F_inf > 0` — unsettled destruction. Terminal equality alone permits
acceleration. Both are enforced, and both directions are exercised as separate
negative cases.

**P-SETTLE-ISOLATION is independent of both.** `S_eff > 0` implies
`Lambda_i(w_lo) = 0` for every active input. Economically valid does not mean
settlement-policy allowed, and there is no liquid-part exception.

`A` and `S_eff` stay gross and separate. There is **no** `A + S <= M` constraint
and **no** aggregate cap across leaves: two live leaves may legitimately sum above
`M`, and rejecting a valid aggregate total for being an aggregate would itself be
a defect.

---

## 7. Integer domains and no-wrap

```
CONSERVATION_BOUND_BITS = 66
3M = 55340232221128654845  < 2^66
6M = 110680464442257309690 < 2^67 < r
```

Both economic sides, every evaluated `G` sum and every slack live in `[0, 3M]`,
so `|L - R| <= 3M < r` and field equality forces ordinary integer equality; with
a slack, `|L + z - R| <= 6M < r`. Decompositions up to 67 bits cannot alias
because `2^67 < r`.

The **one authorized wrap** is the delivery mask `c = m + D mod r`. That
permission never extends to economic arithmetic.

---

## 8. Comparator

Nullifier order is **strict**, over the **canonical full-`Fr`** integer, on a
254-bit decomposition that satisfies both halves of the definition: the bits
recompose to the value in `Fr` **and** their ordinary integer is strictly below
`r`. `Num2Bits(254)` alone is insufficient — it admits the alias `a + r` whenever
both representations fit — so `Num2Bits_strict` is used and its alias check may
not be removed.

Equal values reject. Descending order rejects. Valid nullifiers at or above
`2^252` or above `l` remain admissible when their canonical order is correct and
must not be rejected.

The withdrawn `n = 252` expression is not used: for `a = r-1`, `b = 0` it returns
a spurious acceptance, which is full-`Fr` comparator unsoundness.

---

## 9. Curve, ownership and subgroup

`VALID_OWN(P_o)` is an independent five-conjunct conjunction, each conjunct
proved from fixed verified parameters or from a conjunct already established:

1. both coordinates are canonical `Fr` in `[0, r)`;
2. `168700 x^2 + y^2 = 1 + 168696 x^2 y^2` — the curve equation itself;
3. `[l] P = O`, by group multiplication with the **literal** subgroup order, on a
   point conjunct 2 has already placed on the curve;
4. `P != O` and `own != 0`, which also excludes the order-2 point `(0, -1)`;
5. the unique lift: the other same-`x` lift is `(x, -y) = -P + T` with `T` of
   order two, and `T` lies outside the odd-order subgroup, so at most one lift can
   belong to it.

**The circularity prohibition.** A scalar-multiplication gadget whose own
correctness precondition is subgroup membership may not be used to establish
subgroup membership. `EscalarMulAny` is used only to **compute** `[e]P_o`, after
`VALID_OWN` has independently discharged its precondition.

No new curve constant is introduced. `sk` and `e` are canonical 251-bit integers
**and** in `[1, l-1]`; a 251-bit bound alone is insufficient.

---

## 10. Delivery and nullifier — one object, never two

B08 is upstream and is not redesigned. Eight governed selectors
`{0,1,2,3,4,6,7,8}`; six transported payload selectors `{0,1,2,3,4,6}`; selector
`5` is `own`, owner-held, so **`k = 5` does not exist** in `B12`.

`r_note_o` and `nk_o` are **not supplied**: they are `D_o(7)` and `D_o(8)`, and
they are consumed by the very `C_o` that becomes `B09#o`. The plaintext masked
into `c[o,k]` is the same opening that feeds `GS_o` and the economics, so
`B12#o` and `B09#o` cannot describe different objects.
`slot_in_D = slot_in_B12 = physical_BIND_position = literal o`.

On the consumed side, `NF_i = H(11, nk_i, C_i)` uses the **original** opening's
`nk` and the very `C` proved in the tree. A nullifier for a different object
would require a different `C`, which the membership fold refuses. The original
identity is never replaced by a normalized one.

---

## 11. Where each obligation is enforced

| Property | Circuit | Host calculator | Runtime / program | Chain state |
| --- | --- | --- | --- | --- |
| RC-03 inactive literals | **primary** | — | defence in depth | — |
| Prefix masks and exact counts | **primary** | — | defence in depth | — |
| BIND topology, tags, arities, child order | **primary** | defence in depth | defence in depth | — |
| `BIND` equals the proof's public input | — | binding only | **primary** | — |
| Window order `w_lo <= w_hi` | **primary** | — | defence in depth | — |
| Actual inclusion `w_lo <= s <= w_hi` | — | — | **primary** | binding |
| Input opening / path arithmetic | **primary** | — | — | — |
| Root retention and writer lineage | — | — | defence in depth | **primary** |
| NF derivation and canonical order | **primary** | — | defence in depth | — |
| **NF unusedness / already-spent** | — | — | defence in depth | **primary** |
| Curve / subgroup / nonidentity | **primary** | — | — | — |
| Exact-merge refusal (3 knots to 1 leaf) | — | **primary** | defence in depth | — |
| Pointwise accessibility and terminal conservation | **primary** | — | — | — |
| Settlement isolation | **primary** | — | — | — |
| Integer no-wrap bounds | **primary** | defence in depth | defence in depth | — |
| Delivery correspondence | **primary** | defence in depth | defence in depth | — |
| Gross `A` / `S_eff` measurement | binding only | — | **primary** | defence in depth |
| `B17` / `B18` material correctness | binding only | — | **primary** | defence in depth |
| Relation version `B02 = 2` | **primary** (literal) | binding | compares reconstructed against pinned | — |
| VK selection | independent second barrier | — | — | — |
| Atomic mutation and rollback | — | — | **primary** | defence in depth |

**VK selection direction.** Deployment and configuration pin the expected
relation version and its admitted verifying key **first**; the runtime then
compares the reconstructed statement version to that pinned value and rejects a
mismatch. **An untrusted `B02` value never chooses a verifying key.**

---

## 12. Where the code lives

| Path | Role |
| --- | --- |
| `circuits/PSR1_RELATION_V1.circom` | the **normative** relation source |
| `lib/psr1/relation.ts` | the production acceptance evaluator |
| `tests/reference/psr1_v1/relation.ts` | the independent, non-production reference evaluator and the corpus author |
| `tests/fixtures/psr1/v1/relation_v1.json` | the comparison corpus — evidence, never an authority |
| `tests/psr1_relation_v1.ts` | SAT vectors, the UNSAT matrix, the equality map, false-positive guards |
| `tests/psr1_relation_v1_parity.ts` | production / reference parity across the whole corpus |

The repository carries no `circom`/`snarkjs` toolchain in CI and `circuits/` is
source-only, so the two host evaluators carry the executable acceptance predicate
exactly as `lib/psr1/bind.ts` and its reference counterpart carry BIND. This is a
placement decision, not a semantic one: the circuit remains the normative
relation, and the evaluators are proved equivalent to it by construction and by
the corpus.

### 12.1 Evaluator auxiliary cells are not circuit witness signals

The two host evaluators admit a set of **optional** witness cells that the circuit
does not have:

`normalizationEndpoint`, `normalizedOverride`, `nullifierNk`,
`nullifierCommitment`, `ownerSecret`, `comparatorBits`, `futureEndpoint`,
`sharedX`, `plaintext`, `span`, `breakpoints`, `slacks`, `comparisonEnabled`.

These are **adversarial test instrumentation**. They exist so that a negative case
the contract names can be EXPRESSED against a host function, which has no signal
graph and therefore no other way to model a prover who supplies a value the circuit
would have wired directly.

Three consequences, stated so the boundary cannot be misread:

- **They are not additional normative witness signals.** The circuit's witness ABI
  is exactly the signal set declared in `template PSR1_RELATION_V1()`, and a test
  asserts that set element by element and asserts that none of the names above
  appears as a `signal input`.
- **A mutation that exists only through such a cell has no circuit representation
  at all.** In the circuit the corresponding value is either derived (the comparator
  decomposition, the comparison enable, the breakpoint set, the normalization
  endpoint, `r_note`/`nk`, `x(S_o)`, the plaintext) or simply absent (`span`, the
  slack). That is a STRONGER discharge than a refusal: there is nothing to refuse.
- **They add no hidden witness freedom.** Each optional cell is defined by an
  equality the relation already enforces, so an honest prover never supplies one
  and a dishonest one gains nothing. Existential projection over the auxiliaries
  yields the same accepted language, which is the condition the contract places on
  auxiliary layout freedom.

Separately, both evaluators admit every declared cell by its **runtime type** before
any predicate reads it, because their subject is data that has already left the
TypeScript type system. A wrong container, a wrong width or an undeclared cell is
`WITNESS_SHAPE`; a wrong primitive, in a cell or in an element, is `WITNESS_DOMAIN`.
Neither evaluator throws on malformed input, and a malformed witness never reaches
the predicate conjunction. Whether a value is *correct* remains the numbered
predicates' business: a non-Boolean path digit is P-38's, a non-canonical
decomposition is P-44's, a relabelled slot is P-52's.

**Every witness array is DENSE.** A JavaScript array can report its full `.length`
while an index is simply not stored: `delete directions[3]` leaves `directions.length
=== 18` and `3 in directions === false`. `every`, `map`, `forEach` and `filter` all
SKIP such a hole, so a census written with them calls the array complete and the
reader that follows sees the hole as `undefined` — and then scores it as a zero, a
canonical default or an absent optional. An array missing a normative cell has no
representation in the circuit's witness ABI, which takes all 18 direction signals and
all 18 siblings, so it is outside the accepted witness language and must never reach
a predicate. Both evaluators therefore check the container, check the exact length
wherever the schema fixes one, check that **every** index `0 .. length-1` is an own
element, and only then walk the elements BY INDEX; a hole is `WITNESS_DOMAIN`, the
same class a dense `undefined` in that position already takes. This holds for the
required arrays (`leaves`, `inputs`, `outputs`, `siblings`, `directions`) and for the
optional auxiliaries when they are supplied (`comparatorBits`, `plaintext`,
`breakpoints`, `slacks`). `breakpoints` and `slacks` still carry no schema width, so
a SHORT one remains P-59's semantic business — but a hole inside the length they do
declare is a schema refusal. An **absent** optional field is still `undefined` and
still keeps its accepted meaning. The two censuses
stay independently formulated — production probes each position, the reference
enumerates the array's own keys and checks the cover — and neither imports the other.

---

## 13. Artifacts and regeneration

`circuits/` is **source only**. None of `*.r1cs`, `*.wasm`, `*.zkey`, `*.ptau`,
`*.wtns`, `verification_key.json`, `proof.json` or `public.json` may be
committed; all are covered by the root `.gitignore`. Run `git check-ignore` on
anything produced by a build before staging it.

Before any artifact generation:

- [ ] `nPublic = 1` confirmed from `snarkjs r1cs info`
- [ ] `IC.length = 2` confirmed after verifying-key export
- [ ] `circomlib` pinned to the exact dependency bytes a source-level gadget
      proof is claimed against (`^2.0.5` is recorded as the target in
      `circuits/package.json` notes and is **not** yet a repository pin)
- [ ] Poseidon parameterisation matches `circomlibjs 0.1.7` for every used arity
- [ ] circuit source frozen and its SHA-256 recorded
- [ ] `circom` and `snarkjs` versions recorded

**Key material and verifying-key deployment need separate keying authorization
and are outside this batch.** No trusted setup is performed here and no proving
or verifying artifact exists.

To regenerate the comparison corpus:

```bash
PSR1_B09_EMIT_CORPUS=1 npx mocha -r ts-node/register --extensions ts \
  -t 1800000 tests/psr1_relation_v1.ts
```

The corpus is emitted by the reference producer alone, is byte-deterministic, and
carries no timestamp, run identifier or machine metadata.

---

## 14. What this does and does not establish

It establishes that a proof under this relation, for a given `BIND`, witnesses a
complete consistent transition statement: the consumed notes exist in an
authenticated tree, are owned by one secret, carry correctly derived nullifiers in
canonical strict order, the delivered notes are canonical, affordable at every
required breakpoint, conserved exactly at the terminal, correctly delivered to
valid recipients, and every one of the 27 statement fields hashes to that `BIND`.

It establishes nothing about chain state. A valid proof against an unretained
root, an out-of-window inclusion slot, an already-spent nullifier or a
non-atomic mutation is still rejected — by the runtime and by durable state,
which is where those obligations live.
