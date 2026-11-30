# `lib/psr1` — PSR-1 Lite V1 production Layer A

Batch 4, checkpoint 1. This directory holds the Layer-A foundation and nothing above
it: the constants surface, canonical Fr admission, and the one production H_FOLD
kernel.

**This README is not normative authority.** Every rule it records is already fixed by
the accepted PSR-1 Lite V1 contract and the B04-CP1 definition. No semantics exist
only here.

## Layer-A purpose

| Module | Role |
|---|---|
| `constants.ts` | the complete Layer-A constants surface — declaration only |
| `fr.ts` | canonical Fr admission, `u64`/`u128` embedding, the BE-32 boundary codec |
| `hfold.ts` | the one production H_FOLD kernel |

## Constants ownership

Nineteen values are **registry-owned** and are re-exported from
`../zk_indexer/psr1_identity_registry` under the registry's own names. Ten are
declared here. The BN254 Fr modulus is **derived** from the existing
`BN254_FR_MODULUS_HEX` rather than transcribed again.

One numeral, one declaration site. A second literal for a registry role — or a second
copy of the modulus — would be a value that can silently drift from the one the rest
of the repository already hashes against.

The two component selectors share their numerals with two BIND fold tags (`17`, `18`).
That reuse is **typed and authorized**: the roles are separate exported identities at
different preimage positions, and numeric equality never collapses role identity.

## Canonical Fr — NEVER REDUCE

No export reduces modulo `p`, and none returns a repaired value. `p`, `p + 1` and
`2p + 1` each refuse; `p + 1` never behaves as `1`. Serialization is a boundary rule:
a 31- or 33-byte encoding is a validity failure, never left-padded and never
truncated.

These failures are **API misuse**. They throw, they mint no refusal identity, they
carry no clause meaning and no error ABI. The named semantic gates that return inert
verdicts over the same domain — `OWN_NON_CANONICAL`, `OWN_IDENTITY_LOCUS`,
`DOM_NON_CANONICAL` — are later-batch leaf semantics and are not implemented here.

## One H_FOLD kernel

```
lib/zk_indexer/poseidon.ts   the production primitive
        ↓
lib/psr1/hfold.ts            THE ONE PRODUCTION H_FOLD KERNEL
        ↓
future lib/psr1 modules
```

`state = [0, tag, children...]`, capacity fixed at zero, tag at external input 0,
result `state[0]`; `t = children.length + 2`, whitelist `{4, 5, 6, 7, 9, 10}`.

The permutation is not reimplemented and no parameter table or generator is copied
into `lib/`. Prohibited: a second H_FOLD implementation, a per-role crypto kernel, and
any role-specific direct call to the Poseidon primitive that bypasses `hfold.ts`.

`hFold` takes `(tag, children)` and nothing else. There is no requested width, no
padding-to-a-wider-width entry point, no tag relocation, no non-zero capacity, no
multi-output squeeze, no iterative folding and no alternate engine — those doors are
**absent**, not offered-and-rejected. An ordinary call whose own child count yields a
whitelisted width is not a door, and a child whose value is `0n` is an ordinary Fr
value.

## Production / reference separation

`tests/reference/psr1_v1/**` is a non-production conformance reference. Nothing here
imports it, imports anything under `tests/`, or reads a fixture at runtime — the
dependency is refused in both directions and enforced by
`tests/psr1_reference_isolation.ts`.

## Initialization

`await initPsr1HFold()` once per process before the first `hFold` call. Readiness is
**not PSR protocol state**: calling `hFold` early is a programming error that throws,
mints no refusal identity, and cannot influence the result of any correctly
initialized computation.

## Declaring a constant is not implementing its behaviour

`PSR1_V1_TREE_DEPTH` and `PSR1_V1_TREE_CAPACITY` are B04 numerals; the tree, empty
chain, frontier and membership witness that consume them are B06. The slot-pad and
selector numerals are B04 numerals; slot placement, B17/B18 construction and the
six-node fold are B07.

## Not implemented here

Schedule, validity, leaf, output-class and NEM-gate modules; tree, empty table,
frontier, BIND, witness and public inputs; delivery (B08), circuit (B09),
witness/prover (B10); Rust PSR code, instruction code, on-chain behaviour, state
mutation, TID state, nullifier marker state, canonical-writer behaviour, devnet
behaviour.

## Checkpoint 2 — `schedule.ts`, the first Layer-B module

**This section is ADDITIVE.** It amends, and does not replace, the two statements
above that were written when this directory held Layer A alone: the opening sentence
("the Layer-A foundation and nothing above it") and the "Not implemented here" entry
for the schedule module. Both are left standing as the checkpoint-1 record; this
section is the amendment. `README_IS_NORMATIVE_AUTHORITY: NO` still holds — no rule
exists only here.

| Module | Role |
|---|---|
| `schedule.ts` | the frozen `N_t` STEPS 1–7 and the EB-2 stage composition |

### What `schedule.ts` owns

`N_t` STEPS 1–7 exactly as frozen — mature fold, future retention, coalescing by
equal `τ`, zero elimination, ascending sort, the capacity test and padding to the
canonical width — together with the EB-2 stage ordering as an executable property:
STAGE 2 (the consumed opening's `N_t`) strictly before STAGE 3 (output construction),
with the successor arm **structurally absent** when the consumed stage refuses.

Two public doors, one private STEPS 1–7 kernel, and **no shared public entry**. The
kernel is module-private: exporting it would create a second, untyped normalization
door with no stage index. Eleven exports — nine erased types and two functions — and
no constant: `V_MAX` and `K` keep their one declaration site.

### Exactly two refusals, and no third

`N_T_STEP1_WRAP` and `N_T_STEP6_MERGE_CAP`, each returned as **inert data** — never an
exception, never `null`, never a sentinel number — and each constructed at exactly one
site, reached only from its own frozen step. MERGE-CAP is relation unsatisfiability:
it **refuses** and never truncates, drops, merges, reorders or caps a knot, and the
count it measures is the post-coalescing, post-zero-elimination survivor count, never
a raw input length.

Totality is claimed over the **declared semantic domain** only: non-negative bigints,
a finite knot list, and exactly two slots on a consumed opening. Out-of-domain
JavaScript is a programming error at the call site — it has **no required result**,
no runtime domain guard is added, and neither frozen refusal identity may ever be
minted by an input-shape, type, arity, arrayness or negativity check.

### What `schedule.ts` does NOT do

No identity of any kind: no nullifier, no commitment, no digest, no `H_FOLD` call, no
Fr encoding, no byte or hex form. It imports neither `./hfold` nor `./fr`, so none is
derivable inside it, and no function consumes a normalization result as the input of a
derivation. Original-opening identity derivation is complete **upstream** of both
doors; that ordering is honoured structurally and negatively, never by a brand, token,
`kind` field, `WeakSet`, verified-opening type or pipeline-history authority —
`COMMIT_ORIGIN_REQUIREMENT = DATA_PREDICATES_ONLY` is unchanged.

It applies `V_MAX` at STEP 1 and nowhere else, and it does not read `T_SCHED_MAX`:
C1–C6 validity, the terminal value, zero-face classes and `n_out_pos` belong to later
checkpoints. A strictly-future `τ` beyond a later schedule bound is normalized in the
ordinary way, and `g0 = V_MAX` with a strictly-future positive `δ` does not wrap.

`K` is the canonical schedule **slot width** of one leaf and is the only one of `K`,
`N_IN` and `N_OUT` this module reads. The three numerals coincide; the roles do not,
and `K` determines neither fan-in nor fan-out.

A result of this module **authorizes nothing**: it is not a validity verdict, not
eligibility, not admission, not proof, and not evidence that any earlier stage ran. It
mutates nothing — no protocol state, no marker, no keyspace, no module-level state and
no caller object.

## Checkpoint 3 — `validity.ts`, C1–C6 as six independent predicates

**This section is ADDITIVE.** It amends, and does not replace, the statements above
that were written when this directory held Layer A alone and when it held Layer A and
the schedule module: the opening sentence, the "Not implemented here" entry for the
validity module, and every sentence of the checkpoint-2 section. All are left standing
as their own checkpoint record; this section is the amendment.
`README_IS_NORMATIVE_AUTHORITY: NO` still holds — no rule exists only here.

| Module | Role |
|---|---|
| `validity.ts` | the six frozen validity clauses C1–C6 over one candidate opening, and the derived `m` |

### What `validity.ts` owns

The six frozen clauses of NEM §4.1 (= Turn-07 §7.1, T-A′), evaluated over ONE subject
— a **candidate** `K = 2` opening — as six separately computed, separately reported
predicates:

```
(C1)  δ_j > 0                              for 1 ≤ j ≤ m
(C2)  t < τ₁ < … < τ_m ≤ T_SCHED_MAX
(C3)  (τ_j, δ_j) = (0,0)                   for m < j ≤ K
(C4)  no active knot satisfies τ ≤ t       equivalently g₀ = G_out(t)
(C5)  0 ≤ g₀ and v = g₀ + Σ_{j≤m} δ_j ≤ V_MAX, checked, no wrap
(C6)  dom ∈ D
```

`m` is **derived here and never supplied**: it is the number of leading slots with
`δ_j > 0`, NEM forbids it as an input rather than as an output, and **one** derivation
feeds all six clauses. The leading run stops at the first non-positive `δ` even when a
later slot is active; C3 is what reports that shape, and `m` is never adjusted to
describe it away.

**All six are always computed.** NEM §4.1 is explicit that the six are independently
checkable and independently rejectable, that an implementation must not fuse two
clauses into one test, must not short-circuit in a way that makes a clause's rejection
unreachable, and must report which clause rejected. No clause gates another, no clause
consumes another's verdict, there is no precedence and there is no first-failure code.
The clause NAME is the report.

Six exports — five erased types and one function — and **one public semantic door**.
Seven module-private helpers, each invoked exactly once, at six unconditional call
sites in the frozen order C1…C6 inside a single object literal. Three conjuncts are
structurally unreachable and are computed anyway, each as a distinct conjunct of its
own clause: C1's prefix positivity, C3's no-`δ`-in-suffix test and C5's `0 ≤ g₀`.
Deleting any of the three is a defect, not an optimization.

This module is a validity **observer**, not a gate. It admits objects that violate the
clauses — that is the precondition of being able to reject them — and returns the
verdicts as inert data. It repairs nothing and normalizes nothing.

### One import, three numerals, three roles

`validity.ts` imports `./constants` and **nothing else**: not the schedule module, not
the fold kernel, not the field codec, no node builtin and no package. Keeping `N_t`
apart from C1–C6 is what keeps the EB-2 boundary visible in the code — a validity
module that imported the normalization door would make C1–C6 depend on `N_t`, and a
normalization module that imported the validity door would make the schedule module
perform C1–C6 in effect. Neither exists: the two are siblings, both importing
`./constants`, neither importing the other, and neither edits the other.

Each numeral is read by exactly one clause and by no other: `V_MAX` is C5's,
`T_SCHED_MAX` is C2's, `D_V1` is C6's. `K` is **not** imported — the frozen slot width
is carried by the candidate tuple type and by nothing else, so loop bounds read the
tuple's own length and no second, decorative declaration of the width appears in a
module that never compares anything against it. The `K` ↔ arity agreement is asserted
in the suite, where it belongs.

### Zero refusal identities

`validity.ts` mints **none**, and a clause verdict is not a refusal: the six clauses
report as six booleans plus a derived ordered view, which is exactly what "must report
which clause rejected" asks for. No `outcome` discriminator, no refusal string
constant and no error code is introduced. The schedule module's two frozen refusals
are ITS own, are constructed only by their owning steps, and appear nowhere here —
not as a value, a type, a comparison or a re-export.

Totality is claimed over the **declared semantic domain** only: `g0`, `tau`, `delta`,
`t` and `dom` are non-negative bigints and `slots` is a two-element tuple. `tau` is not
upper-bounded by the type, because C2's `τ > T_SCHED_MAX` rejection must be reachable
and the canonical Fr / u64 encoding gate is a separate gate outside this module.
Out-of-domain JavaScript is a programming error at the call site: it has no required
result, no runtime domain guard is added, and no clause meaning attaches to whatever
bits such a call returns.

### No aggregate boolean

There is no `valid`, `isValid`, `ok`, `accepted`, `eligible`, `admissible`,
`commitEligible` or `passed` field, export or module-private name. An `isValid` field
would be read as the COMMIT-eligibility signal this module must not provide. "All six
true" is the **caller's own conjunction** and carries no commitment, insertion,
admission or promotion meaning. Holding a `ClauseValidityResult` establishes nothing
about validity, eligibility, provenance, admission or insertion —
`COMMIT_ORIGIN_REQUIREMENT = DATA_PREDICATES_ONLY` is unchanged and is re-asserted
here.

### The four boundaries this module does not blur

- **C5's terminal face is not the schedule module's STEP-1 mature fold.** STEP 1 sums
  over `τ ≤ t`; C5 sums over the active prefix, which C2 and C4 place at `τ > t`. The
  index sets are disjoint, so a STEP-1 pass does not imply a C5 pass.
- **C5's index set is `j ≤ m`, not `j ≤ K`.** The two coincide on a canonical subject
  because the suffix is `(0,0)`; they differ on exactly the non-canonical subjects C3
  exists to reject. Following the frozen index set is what keeps C5 independent of C3.
- **C6 is not the `dom` encoding gate.** The canonical domain-id encoding gate is not
  merged into C6 and must not be: it is prior and separate, and this module is silent
  on it. C6 is exact finite-set membership in `D_V1 = { 1 }` — not a range test, not a
  width test, and `C6(0)` is false unconditionally.
- **C3's padding pair is a frozen literal `(0,0)` and consumes no allocated numeral.**
  The slot-padding constants of the placement axis are a different thing on a
  different axis, and neither appears here.

### C1 and C4 admit no alone-fail witness

C2, C3, C5 and C6 each have an input on which that clause is the only one that fails.
C1 and C4 do not: every input that fails C1 necessarily fails C2 or C3 as well, and
every input that fails C4 necessarily fails C2 as well.

**This is a property of the frozen clause text. It is not fusion, and it is not a
defect.** What the independence obligation requires is that each clause is computed by
its own predicate, is reported in its own right, and that the clauses which remain
satisfied are still reported true alongside the failures. It does not require — and it
is not true — that every clause has an input on which it alone fails. An
implementation that made C1 or C4 separable would have changed the semantics, so the
property is reproduced here rather than repaired.

### What `validity.ts` does NOT do

No normalization of any kind: no sort, no coalescing, no zero elimination, no padding,
no slot move, no timestamp adjustment and no repair of an invalid candidate. It
observes validity; it does not make invalid data valid, and it calls neither door of
the schedule module.

No identity and no encoding: no `H_FOLD` call, no Fr encoding, no canonicality check,
no digest, byte or hex form, no commitment, no `NF` and no nullifier. No atom validity
and no atom gate. No terminal value emitted as an object: C5's internal sum is
computed because it is C5's own conjunct, but `v` is not returned, not exported and
not classified. No output class, no `n_out_pos` and no insertion count. No tree, no
`BIND`, no delivery, no circuit, no witness, no public inputs and no on-chain
behaviour.

It mutates nothing — no protocol state, no marker, no keyspace, no module-level state
and no caller object. The candidate and its slots are read and never written, the
result is constructed fresh on every call, nothing is cached or shared between calls,
and the door needs no initialization and has none. A result of this module
**authorizes nothing**: it is not eligibility, not admission, not proof, and not
evidence that any earlier stage ran.

## Checkpoint 4 — `leaf.ts`, the atoms and the two-node fold

`leaf.ts` is Layer B. It owns the nine canonical atoms `A0…A8` in the frozen
slot-major order, the atom-level `own` gate (EC-22), the canonical domain-id
**encoding** gate PART 1 only (P4-DOM §10.1), the typed two-node fold
`N_GSCRIPT` then `N_LEAF == COMMIT(θ)`, and the nullifier identity
`NF = H_FOLD(CS-03, nk, C)` at `t = 4`. It owns nothing else.

### Three imports, five symbols

| Symbol | From | Role |
|---|---|---|
| `TAG_PSR1_V1_GSCRIPT_FOLD` | `./constants` | CS-01 = 9, the inner node's role tag |
| `TAG_PSR1_V1_LEAF_COMMIT` | `./constants` | CS-02 = 10, the outer node's role tag |
| `TAG_PSR1_V1_NULLIFIER_DERIVE` | `./constants` | CS-03 = 11, the NF role tag |
| `isCanonicalFr` | `./fr` | the total canonical predicate both atom gates classify with |
| `hFold` | `./hfold` | THE one production H_FOLD kernel — all three fold nodes |

`./schedule` and `./validity` are **not** imported: not a door, not a type, not an
inert numeral. E08-2/E08-3 fix `COMMIT` over the mint-time form and forbid recomputing
it over an `N_t` image, and E08-5's clause obligation belongs to layer C, not to a
calculator.

### Two totality regimes, and the asymmetry is required

`ownAtomValidity` and `domEncodingGate` are **total over every `bigint`**, negatives
included, and never throw — EC-22 and P4-DOM §10.1 assign negatives a *named* semantic
refusal. `computeLeafCommitment` and `deriveNullifierIdentity` are total on the
canonical-Fr domain only; outside it the call **throws from the CP1 H_FOLD input
contract**. That throw is an arithmetic precondition failure — API misuse — with no
clause meaning, no refusal identity and no error ABI. No second domain layer is added
here and nothing is caught here.

### Zero new refusal identities — and two classes, never totalled as one

**Frozen refusal identities (3):** `OWN_NON_CANONICAL`, `OWN_IDENTITY_LOCUS` (EC-22),
`DOM_NON_CANONICAL` (P4-DOM §10.1 PART 1). `leaf.ts` mints none of them.

**Definition-selected API admission labels (2):** `OWN_ATOM_ADMITTED`,
`DOM_ENCODING_ADMITTED`. The frozen text fixes the admission *behaviour* and no
spelling for the admitting arm, so these are this checkpoint's source-API choice.
Changing a frozen identity is a semantic-authority violation; changing an admission
label is an API change.

### `COMPUTE_COMMITMENT != COMMIT_ELIGIBILITY`

NEM §4.3 E08-5 separates three layers: **A** the raw fold mapping, **B** this module —
a pure calculator exposing inert roots, **C** the later protocol COMMIT action, which
must establish E01 canonicality and C1–C6 *before* treating a calculated value as a
PSR-1 Lite V1 commitment. This module is layer B exactly. A caller that skips layer C
holds a field element, not a commitment — and layer C is equally not pulled in here.

### Identity is not state

`deriveNullifierIdentity` returns the protocol-wide PSR nullifier **identity**, at full
strength. It establishes nothing about mutable keyspace state: not unusedness, not
uniqueness in state, not a marker, not single use, not ordering, not a canonical
writer. It is also not the adapter object `GLOBAL_NULLIFIER_V1` (tag 1); CS-03 exists
precisely to separate them. `CONST_PSR1_V1_SLOT_PAD_NULLIFIER = 14n` is recorded, not
enforced — its prohibition as an *active* nullifier is B07 encoding, so `14n` folds
like any other field element.

### PART 1 / PART 2 / PART 3, kept apart

`domEncodingGate` asks exactly one question: is the supplied value a canonical `Fr`?
PART 1 is expressly *"NOT MERGED INTO C6 AND MUST NOT BE"*. Two admissions look
counter-intuitive and are correct:

- `dom = 0n` is **ADMITTED** here, although `C6(0) = FALSE` unconditionally — the zero
  exclusion is PART 2's;
- `dom = 2n` is **ADMITTED** here, and is rejected by C6 — two different questions.

PART 2 (`dom ∈ D_V1`) stays in `validity.ts`; `leaf.ts` reads no `D_V1` and writes no
second evaluator. PART 3 (`dom = 1`) must not be stated alone and is stated nowhere.

### What `leaf.ts` does NOT do

No terminal value, output class, `n_out_pos` or insertion count (CP5). No NEM-GATE
(CP6). No `N_t`, no normalization, no `m`, no C1–C6. No curve equation, point
reconstruction, subgroup or image-of-`Pub` check (B08/B09). No tree, BIND, delivery,
witness, circuit, marker state, TID, writer or on-chain behaviour. No state, cache,
memo, counter, I/O, clock, randomness or logging; caller data is read and never
mutated, and every result is freshly constructed. No brand, `Symbol`, `WeakSet`,
`Proxy` or capability token — `DATA_PREDICATES_ONLY`.

## Checkpoint 5 — `output_class.ts`, the terminal value and the output classes

`output_class.ts` is the last production module of the B04 aggregate. It owns exactly
two frozen rows — row 3 and row 9 — and keeps them distinct: row 3 answers *what the
terminal value is*, row 9 answers *which class an opening falls in and how many
commitments a valid transition would insert*. Eleven exports: six erased carriers
(`OutputKnotSlot`, `OutputOpeningK2`, `TerminalValueResult`, `OutputClassResult`,
`OutputDiagnosisResult`, `OutPosResult`) and five runtime doors (`terminalValue`,
`classifyOutput`, `diagnoseOutput`, `nOutPos`, `insertionCount`). One import,
`./constants`, two symbols, `PSR1_V1_V_MAX` and `PSR1_V1_N_OUT`.

### What `output_class.ts` owns

**Row 3** — `terminalValue(opening)` returns `TERMINAL_VALUE_OK { v }` or
`TERMINAL_VALUE_WRAP`. `v = g0 + Σ_{j ≤ m} δ_j`, where **`m` is DERIVED here as the
leading run of slots with `δ > 0`** and stops at the first non-positive `δ`. NEM §4.1
instantiates the range at `K = 2` as `1 ≤ j ≤ m`; in array coordinates the sum ranges
over exactly `{ i : 0 ≤ i < m }`. It is **never `j ≤ K`**, never `slots.length`, never
`N_OUT` (which counts *output* slots, not *schedule* slots) and never a maturity
predicate. On the canonical domain the padded suffix is the literal `(0, 0)`, so every
wrong index set yields the *same number* — the distinction is semantic topology, not
arithmetic, and the suite enforces it over the source rather than by comparing values.
`m` is never supplied, never returned and never exported: the observable derived `m`
is row 4 and belongs to `validity.ts`. The bound is **inclusive** — `v = V_MAX` is
admitted and the first refusal is `V_MAX + 1` — and `bigint` is exact, so the frozen
"wide check" is the single comparison of the exact total against `V_MAX`.

**Row 9** — `classifyOutput` keys on **`v > 0` alone**. `nOutPos` counts the live
prefix over the ordered `N_OUT = 2` pair and returns `OUT_POS_OK { 0 | 1 | 2 }`;
`n_out_pos = 0` is **accepted, not a refusal**. A live slot after an inactive one is
`OUT_PREFIX_VIOLATION`. A future-only positive output — `g0 = 0` with a positive
future knot — is `SEMANTIC_LIVE_OUTPUT` and contributes one insertion: EC-13 makes the
rule `g0 == 0 ⇒ non-insert` **non-conformant**.

`V_MAX` is a **per-output** bound. EC-01 says in terms that it is *not* a
sum-of-all-leaves bound: two outputs each individually admitted at `v = V_MAX` have a
combined value of `2 · V_MAX` and still count **2**. No aggregate refusal exists and
none is invented; a pure count must not decide a validity condition it does not own.

### Two levels, and the second one feeds nothing

LEVEL 1 is **normative** and is the only level any rule may key on:
`classifyOutput → SEMANTIC_LIVE_OUTPUT | ALL_ZERO_INACTIVE_FACE`, from `v` alone. It
alone determines `n_out_pos`. LEVEL 2 is **diagnostic**:
`diagnoseOutput → LIVE_IMMEDIATE | LIVE_FUTURE_ONLY | ALL_ZERO_INACTIVE`, exhaustive
and mutually exclusive for non-refusing inputs.

The phrase *"three output classes"* is a LEVEL-2 statement. LEVEL 1 has **two**. The
two levels are not fused, not collapsed into one enum and not returned by one door.
`diagnoseOutput` is required to **exist** and forbidden to **feed** anything — not
`classifyOutput`, not `nOutPos`, not any C-clause, not `C_PAD` placement, not any
insertion decision. Nothing in the module calls it: **being called by nothing is its
specification, not a defect.** It is the only place `g0` is read outside the row-3
kernel, and that read is legitimate there precisely because it decides nothing.

### Two refusal identities, both already in the frozen register

`TERMINAL_VALUE_WRAP` (row 3, EC-01) and `OUT_PREFIX_VIOLATION` (row 9, NEM §9.1).
**Zero new refusal identifiers are introduced.** `TERMINAL_VALUE_OK` and `OUT_POS_OK`
are arm labels carrying no numeral; the five class labels are not errors. Refusal is
**data**: no door throws, returns `null`/`undefined`, invents a numeric sentinel, or
carries a partial `v` or a partial count on a refusal arm. Each refusal fires for its
own reason and the two are never fused. `OUT_PREFIX_VIOLATION` is a *transition-layer*
object and a **different object** from `validity.ts`'s `C3` schedule-padding suffix
rule — NEM §4.2 forbids mixing, sharing or implementing the two by one constant.

Canonicality is a **precondition, not a refusal**. A negative `δ`, a negative `g0`, an
unsorted pair or a non-`(0,0)` suffix is API misuse and is deliberately given no
semantic refusal identifier: `0 ≤ g0` is C5's, slot canonicality is CP2's and C1/C3's,
and `τ > t` is C2/C4's. Over the admitted canonical domain every door is total.

### Counting is not inserting

`insertionCount` **delegates**: one call to `nOutPos`, on the same input, returning
that result unchanged, so its refusal behaviour is identical *by construction* rather
than by coincidence. It **inserts nothing** — no tree, no account, no writer, no state,
no publication. *"Exactly `n_out_pos` commitments are inserted"* (NEM §9.1) is a
statement about a valid transition that a later batch performs: CP5 supplies the
**number**, B06/B11/B12 supply the **act**.

### What `output_class.ts` does NOT do

A CP5 result is a **data predicate over a canonical opening**. It establishes nothing
about transition validity — C1…C6 are `validity.ts`'s, and EC-13 says terminal
positivity *"does NOT replace the remaining output-validity gates"* — nothing about
eligibility to be committed, nothing about provenance or opening validity (STAGE 0 is
not performed), nothing about conservation, domain preservation, ORD or settle
isolation, nothing about proof verification, BIND or tree membership, and nothing
about whether any insertion has occurred, may occur, or is authorised.
`SEMANTIC_LIVE_OUTPUT` is **not** permission to insert a commitment.

No `N_t`, normalization or schedule repair (CP2). No C1–C6 and no observable `m`
(CP3). No atoms, `own`/`dom` gates, `COMMIT(θ)` or `NF` (CP4). No `H_FOLD`, canonical
`Fr` or digest of any kind (CP1) — `v` is a `u64`-bounded integer, not a field element,
so no canonicality gate and no BE-32 codec applies. No NEM-GATE (CP6). No tree, BIND,
delivery, settlement, TID, marker state, circuit, witness, writer or on-chain
behaviour. No multi-output capacity guard: EC-26 makes it a derived program-side
pre-mutation guard that consumes tree state, which does not exist in B04. No aggregate
`valid`/`ok`/`eligible` boolean and no boolean-valued export at all. No state, cache,
memo, counter, I/O, clock, randomness or logging; caller data is read and never
mutated, and every result is freshly constructed. No brand, `Symbol`, `WeakSet`,
`Proxy` or capability token — `DATA_PREDICATES_ONLY`.
