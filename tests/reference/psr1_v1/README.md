# PSR-1 Lite V1 — reference conformance kernel

**This directory is NOT production code and is NOT an authority.**

Everything under `tests/reference/psr1_v1/` exists to derive values mechanically from
the frozen encoding contract so that the real implementations can be *checked against
something that has no stake in the answer*. It is deliberately isolated:

- no file here may be imported by `lib/`, `programs/`, `crates/`, `circuits/`,
  `scripts/` or `packages/` — `tests/psr1_reference_isolation.ts` enforces that
  mechanically rather than by convention;
- nothing here runs unless a suite names it, because `package.json`'s
  `test:zk-indexer` is an explicit file list and not a glob.

## Why it is not an authority

> NEM §14.1 — the manifest is the sole encoding authority; Rust, TypeScript, the
> circuit, the program and the indexer are all **conformance targets** and none of
> them is a tie-breaker.

> NEM §14.2 — the reference evaluator is *mechanically derived*, *explicitly
> non-production*, and is **NOT one of the artifacts whose correctness it tests**.

If this reference and the frozen manifest disagree, that is a **conformance failure
and a release blocker**. The frozen manifest remains controlling: the reference is
what gets corrected, unless the authority is separately amended through the
authorized process. A disagreement is never resolved in the reference's favour by
the reference, and this directory never becomes a tie-breaker.

The same rule applies downward. `circomlibjs` is used here only as **compatibility
evidence**: EC-23 states outright that *no library is the semantic definition*. The
parameters in `hfold_params.ts` are regenerated from the pinned Hades generator and
take no library input at all.

## Batch scope

This directory contains **Batch 1 (B01)** — the H_FOLD cryptographic profile and its
width conformance vectors — and the **first seven checkpoints of Batch 3 (B03)**. B01
is the *cryptographic conformance kernel*; it is **not** the reference semantic
evaluator. That evaluator is B03, it depends on B01, and it is being built one
reviewable checkpoint at a time rather than in one piece.

### B03 checkpoint 1 — construction-door normalization only

`successor_normalization.ts` executes the frozen normalization relation `N_t`
(NEM §6.1, STEPS 1-7) over **one** semantic domain — the **proposed successor**, at
Stage 3 — through **one** public door, and nothing else. Its admitted input is `g0`,
an arbitrary finite unordered sequence of `(tau, delta)` contributions, and the slot
context `t`; its output is the canonical `K = 2` schedule, the STEP-1 mature-fold
refusal, or the STEP-6 MERGE-CAP refusal, always as inert data. Authority for
applying STEPS 1-7 to a proposed successor at Stage 3 is RV-02 A-04, A-05, §9.2 and
§13.2; NEM §6.1's own signature line is the Stage-2 consume statement and is not
relied on here.

**What checkpoint 1 deliberately does not contain**, and must not acquire without its
own definition and review: a consumed-opening door (there is exactly one public
semantic door, and it asserts no Stage-0/Stage-1 provenance); a generic
`normalize(raw)` entry; C1-C6 validity; `dom` / `D_V1`; atom validity; A5-A8; H_FOLD
use; Gscript or leaf commitment; COMMIT; NF / EC-21; `n_out_pos`; zero-face insertion;
membership; proof, circuit, program, validator or devnet behaviour. In particular C5's
**terminal-face** bound `v = g0 + Σ active future δ ≤ V_MAX` is **not** evaluated here:
checkpoint 1 owns STEP 1's own wide-checked mature fold and no other `V_MAX` rule.

No carrier machinery is used to keep that boundary: no `kind` field, Symbol, WeakSet,
brand, registry or caller-supplied capability token. The domain is carried by the
door's name, its type and its documented contract — `DATA_PREDICATES_ONLY`.

`tests/psr1_successor_normalization.ts` is the focused suite. It owns its input rows
as literals and derives every expectation from an independent map-based reading of the
same frozen steps; it never uses the door, a module-private helper, or an emitted
fixture as its own oracle. No fixture, emitter or scanner belongs to this checkpoint,
and `vector_emitter.ts` is neither used nor modified by it.

The remaining B03 responsibilities are **not** discharged by this checkpoint, and no
parent B03 blocker is closed by it. Where a family's premise is simply absent here —
no emitter, no fold, no COMMIT, no NF, no second carrier — the status is
`NOT_APPLICABLE_TO_CHECKPOINT_1`, never `CLOSED_FOR_B03`.

### B03 checkpoint 2 — C1-C6 validity only

`clause_validity.ts` evaluates the **six frozen clauses C1-C6** (NEM §4.1 = Turn-07
§7.1, T-A′) over **one** subject — a **candidate** `K = 2` opening face — through
**one** public door, and nothing else. Its input is `g0`, the two candidate
`(tau, delta)` slots, the slot context `t` and the domain atom `dom`; its output is
one inert result carrying **all six verdicts**, the derived `m`, and an ordered
`failedClauses` view.

`m` is **derived, never supplied** (NEM §4.1, §6.4): the length of the leading run of
slots with `delta > 0`. One derivation feeds all six clauses.

**What checkpoint 2 deliberately does not do:**

- it does **not normalize** — nothing is sorted, coalesced, zero-dropped, moved,
  re-timestamped or repaired, and it never calls `constructSuccessorSchedule`.
  Importing that door would make validity depend on normalization and would make
  checkpoint 1 perform C1-C6 in effect; **no second normalization door is added and
  checkpoint 1 is not edited**. Exactly two *inert numerals* — `PSR1_V1_V_MAX` and
  `PSR1_V1_K` — are imported from it so that one frozen constant keeps one
  declaration site, and neither is re-exported;
- it does **not commit** — no H_FOLD, no Gscript or leaf commitment, no COMMIT;
- it does **not decide COMMIT eligibility** — there is deliberately **no aggregate
  `valid` boolean**, because such a field would be read as exactly that signal.
  "All six true" is the caller's own conjunction and carries no commitment,
  insertion or promotion meaning;
- it does **not close any parent B03 blocker**.

Also absent, and not acquirable without their own definition and review: NF / EC-21,
nullifier flow, consumed-opening integration, F-08 / F-10 closure, `n_out_pos`,
zero-face classes and insertion, tree insertion, membership, proof/witness, circuit,
`programs/`, validator, devnet, fixtures, emitter, scanner, atom validity for A5-A8,
the canonical `Fr` / `u64` domain-id **encoding** gate (which EC-05 keeps separate
from C6), B20 windows (`w_lo` / `w_hi`), T-B′, T-C, ORD / SETTLE-ISOLATION and BIND.

The subject's authorized name is **candidate**, not "verified opening" (RV-02 §6): a
candidate slot may be non-canonical — that is what C1 and C3 exist to reject — so the
module declares its own `CandidateKnotSlot` rather than borrowing checkpoint 1's
`CanonicalKnotSlot`, whose name would assert a qualifier the object has not earned.
The two stay structurally compatible, so a checkpoint 1 result needs no cast. No
`kind` field, Symbol, WeakSet, brand, registry or capability token is used —
`DATA_PREDICATES_ONLY`.

C5's **terminal face** `v = g0 + Σ_{j≤m} δ_j ≤ V_MAX` is checkpoint 2's, and it is
**not** checkpoint 1's STEP-1 mature fold: STEP 1 sums the contributions at `τ ≤ t`,
C5 sums the *active future* prefix, and the index sets are disjoint. A STEP-1 pass
therefore does **not** imply a C5 pass, and one test pins that. No per-atom `V_MAX`
rule is added; corrected NEM §6.2 / EC-01 forbid one.

`tests/psr1_clause_validity.ts` is the focused suite. It owns its input rows as
literals, pins every row with a hand-derived six-character verdict string, and
derives its expectations from an independent tuple/slice/`findIndex`/`reduce`/
`includes` reading of the same frozen text; it never uses the door, a module-private
helper, or an emitted fixture as its own oracle. No fixture, emitter or scanner
belongs to this checkpoint, and `vector_emitter.ts` is neither used nor modified by
it. The one test that calls checkpoint 1 uses it as a *subject producer*, never as an
oracle.

### B03 checkpoint 3 — pure deterministic leaf commitment only

`leaf_commitment.ts` computes the frozen **two-node leaf fold** (NEM §7.2/§7.3) over
the **nine supplied atoms** A0..A8, through **one** public door, and nothing else:

```text
A0 g0 · A1 tau_1 · A2 delta_1 · A3 tau_2 · A4 delta_2 · A5 own · A6 dom · A7 r · A8 nk

N_GSCRIPT := H_FOLD( TAG_PSR1_V1_GSCRIPT_FOLD , A0 , A1 , A2 , A3 , A4 )
N_LEAF    := H_FOLD( TAG_PSR1_V1_LEAF_COMMIT  , N_GSCRIPT , A5 , A6 , A7 , A8 )
```

The atom order is **slot-major** (NEM §5.3; §5.2 expressly refutes
`(g0, τ₁, τ₂, δ₁, δ₂)`). Position 1 of the outer node is the **Gscript subtree root
scalar**, never the five raw Gscript atoms. Both nodes are one tag at external input
0, five children, six external inputs, `t = 7`, output `state[0]` — a flat nine-child
leaf would need `t = 11`, which is not an accepted width. The result is the two inert
roots `gscriptCommitment` and `leafCommitment`; the intermediate root is observable
because NEM §7.3 forbids proving topology by output comparison, so the suite shows
**positively** that A5..A8 never enter the inner node.

`hfold.ts` is **reused**: no second H_FOLD, permutation, MDS, round-constant table or
parameter generator is written, and `hfold.ts` is not edited. The two role numerals
are **imported** from `lib/zk_indexer/psr1_identity_registry` — the isolation
boundary's `ALLOWED_IDENTITY_REGISTRIES` expressly permits it, and checkpoint 3 is the
first module to use CS-01/CS-02 *semantically*, where a wrong numeral silently yields
a wrong digest — so a third transcription of `9n`/`10n` would be drift surface.
Nothing is re-exported.

**`COMPUTE_COMMITMENT != COMMIT_ELIGIBILITY`.** NEM §4.3 E08-5 says `COMMIT` must not
be evaluated on an opening failing E01 or C1–C6, and that a value computed from one
*"is not a PSR-1 Lite V1 commitment"*. That second clause separates three layers: **A**
the raw mathematical fold mapping; **B** this module, a pure calculator exposing only
inert roots; **C** the later protocol `COMMIT` action, which **must** establish E01 and
all of C1–C6 before treating, binding, publishing or inserting a calculated value as a
commitment. Checkpoint 3 is layer B exactly, and nothing here discharges layer C's duty.

**What checkpoint 3 deliberately does not do:**

- it does **not normalize** and it does **not evaluate C1-C6** — it imports *nothing*
  from checkpoint 1 or checkpoint 2, not a door, not a type, not an inert numeral, and
  edits neither. Checkpoint 2's precedent of importing `V_MAX` and `K` is deliberately
  **not** followed: checkpoint 2 needed those numerals to state its clauses;
  checkpoint 3 bounds nothing, so it needs none;
- it does **not implement the E01 gate** — the 32-byte decode, the `u64` range
  discipline, `own` in the image of `Pub` (OP-05) and the `D` enumeration (OP-03) are a
  separate gate. The reused primitive's canonical-`Fr` check (`0 <= x < r`, never
  reduce) is an **arithmetic call contract**, not an eligibility gate: an out-of-range
  atom **throws** from it, and that is API misuse with no clause meaning and no refusal
  identifier — no `try`, no `catch`, no result variant and no error ABI;
- it does **not decide COMMIT eligibility** — there is no `valid`, `eligible`, COMMIT
  outcome, refusal code, publication or insertion status, outcome discriminator or
  serialization, and no `m` is accepted or returned;
- it does **not close any parent B03 blocker**.

Also absent, and not acquirable without their own definition and review: NF / EC-21,
nullifier flow, consumed-opening integration, F-08 / F-10 closure, `n_out_pos`,
zero-face classes and insertion, tree insertion, membership, proof/witness, circuit,
`programs/`, `crates/`, validator, devnet, byte/hex serialization, fixtures, emitter,
scanner, B20 windows, T-B′, T-C, ORD and BIND.

The input's authorized name is **preimage** — NEM §4.3's own heading word for E08 — not
`Verified*`, `Valid*`, `Eligible*` or `CanonicalOpening*`: frozen authority grants none
of those qualifications to an arbitrary supplied atom bundle. The module declares its
own `PreimageKnotSlot` for the same reason checkpoint 2 declared `CandidateKnotSlot`;
all three slot types stay structurally compatible, so a checkpoint 1 result or a
checkpoint 2 subject needs no cast. No `kind` field, Symbol, WeakSet, brand, registry
or capability token is used — `DATA_PREDICATES_ONLY`.

`tests/psr1_leaf_commitment.ts` is the focused suite. Its **single materially
independent oracle** is `circomlibjs` 0.1.7 — an independently written Poseidon whose
ARK/MDS tables are *stored in the package* rather than regenerated — with the
**two-stage composition formulated by the suite itself** from literal tags `9` and
`10`. The suite owns its rows as flat nine-atom tuples where the door takes a nested
record, never calls `computeLeafCommitment` or `hFold` to obtain an expected root, and
does not import `hFold` at all. The committed B01 corpus is **not** an independent CP3
oracle: its `expected` fields were emitted by `vector_emitter.ts` through the same
`hFold` checkpoint 3 reuses. It is read at exactly **two** places, and neither one
supplies an expected CP3 root — **T-04** alone uses its *digest values*, as **pre-CP3
primitive drift anchors** beneath the calculator, and **T-05** reads only its
*metadata*, to confirm that no `t = 11` row exists. No fixture is created or modified,
and `vector_emitter.ts` is neither used nor modified.

Checkpoints 1 and 2 are used only as **test-subject / setup producers**. Checkpoint 1
constructs a test subject, and checkpoint 2 supplies its own C1-C6 verdict as *test
setup* for that subject — T-17 does assert `failedClauses = []` for one row, and that
verdict is checkpoint 2's own, about that row only. Neither checkpoint is checkpoint 3
authority, neither is the CP3 oracle, neither supplies an expected commitment root, and
neither establishes protocol COMMIT eligibility. A second row makes the boundary
explicit: a subject that **fails** C1-C6 still computes ordinary inert roots, because
the calculator gates nothing.

### B03 checkpoint 4 — the consumed → successor stage boundary only

`consumed_successor_stages.ts` makes the frozen **EB-2 stage order** executable — B03
execution plan §4.1 **item 13**, *"the EB-2 stage ordering as an executable property
of the evaluator's own pipeline"* [NEM §12.2] — through **one** public door, and
nothing else. No frozen artifact names a "checkpoint 4"; the label is this
repository's working sequence position, and item 13 is the responsibility discharged.

It is an **executable EB-2 order/gating boundary**. It is **not** a transition engine, not
an allocation engine, not COMMIT authority and not a provenance authority.

```text
STAGE 0   verify the commitment opening              (NOT PERFORMED, NOT ASSERTED)
STAGE 1   derive the nullifier identity              (NOT PERFORMED, NOT ASSERTED)
───────── THE EB-2 BOUNDARY ────────────────────────────────────────────────────────
STAGE 2   the CONSUMED opening's N_t                 <- FIRST SEMANTIC OPERATION
STAGE 3   the PROPOSED SUCCESSOR's construction      <- only if STAGE 2 succeeded
```

`normalizeConsumedThenConstructSuccessor(consumed, successor, t)` takes exactly three
arguments and no ambient state: a consumed opening's `N_t` **inputs** (`g0` and
**exactly two** `(tau, delta)` slots — NEM §5.1/§5.3/§6.4, RV-02 §13.1 carrier A), a
proposed-successor construction request (its **own** `g0` and an arbitrary finite
contribution sequence), and the slot context `t`. Its result is a two-arm
discriminated union carrying the stage results as inert data: `CONSUMED_STAGE_REFUSED`
with `consumedStage` only, or `BOTH_STAGES_EVALUATED` with `consumedStage` and
`successorStage`. **`successorStage` is structurally absent in the refusal arm**, and
that absence is the executable form of item 13 — STAGE 3 cannot have run before, or
without, STAGE 2 (NEM §6.1 *"wrap is REJECT"*; NEM §6.5 *"the transition FAILS BEFORE
ANY STATE MUTATION"*; RV-02 F-11).

**Checkpoint 1 is reused, not duplicated.** Both stages run through
`constructSuccessorSchedule`, the only route to checkpoint 1's single module-private
STEPS 1-7 kernel: **one** checkpoint-1 call on the refusal path, **two** on the
both-stages path. Duplicating STEPS 1-7 would manufacture the two-implementation
divergence NEM §14.1 forbids, and exporting checkpoint 1's private kernel would add a
second untyped normalization door; RV-02 §9.3 permits the shared kernel and forbids a
shared **public** entry, so the exactly-K=2 precondition lives on this module's own
input type and this module's own door names the stage index. **No second normalization
implementation exists here** — no sort, coalescing, zero elimination, padding,
capacity test or `V_MAX` comparison — and checkpoints 1, 2 and 3 are not edited. The
two calls are two **different subjects** at two **different frozen stages**; no
subject is normalized twice and no `N_t` image is ever re-normalized.

**No value crosses the stage boundary.** The successor's `g0` and contributions are
caller-supplied and reach checkpoint 1 **unchanged** — same array reference, order and
elements, with no filter, sort, coalesce, cap, re-timestamp, append or prepend.
Nothing derived from the consumed opening is written into the successor stage. This is
a determination from frozen authority: the architecture freeze §N states `K` does
**not** determine fan-in or fan-out and fixes no per-output allocation rule; the only
input→output law is **T-B′**, an *aggregate* per-domain law over `Σ_out` and `Σ_in`
with `A_d` and `S_d`, evaluated at STAGE 3 over the whole transition (NEM §12.2); and
RV-02 §13.1 says carrier B is *"NOT a transition object: no own, dom, r, nk, output
slot, BIND field, conservation term or input side"*. Deriving a successor base or
contributions from one consumed opening would fix a split and allocation policy no
frozen artifact fixes. **Checkpoint 4 owns the ORDER, not a value mapping.**

**MERGE-CAP is observed, never re-ruled.** No capacity rule, threshold, counter,
truncation or cap is added, and `m'` is not measured here; the capacity subject remains
checkpoint 1's post-coalescing count of surviving distinct positive future knots, never
a raw length. On the exactly-K=2 consumed domain STEP 6 is structurally unreachable
(RV-02 §10), and that is **not** re-typed away: checkpoint 1's wider return union is
retained verbatim, and unreachability is carried as a **finite positive witness set**
beside the closed-form argument, never as an asserted universal over malformed inputs.

**What checkpoint 4 deliberately does not do:**

- it does **not verify, attest, re-run, simulate or assert** STAGE 0 or STAGE 1 — it
  *receives* an opening already positioned after that boundary, and positioning is a
  scope record, not a claim (RV-02 §8: `STAGE_0_STAGE_1_PROVENANCE:
  NOT_ESTABLISHED_BY_B03`). `t` is received as the **inert bigint value** already
  positioned by the pipeline and is **not authenticated** here;
- it does **not evaluate C1-C6 and does not commit** — checkpoint 2 and checkpoint 3
  are neither imported nor called, and no clause verdict, `m`, commitment or digest
  appears on the result;
- it mints **zero new refusal identifiers** — `CONSUMED_STAGE_REFUSED` is the
  integration union's **arm discriminator**, a statement about which stages ran, and
  the nested `N_T_STEP1_WRAP` / `N_T_STEP6_MERGE_CAP` identity is checkpoint 1's own,
  forwarded verbatim;
- it does **not decide COMMIT eligibility** — a `BOTH_STAGES_EVALUATED` value is not a
  verified opening, not a valid opening, not a commitment, not publishable, not
  insertable, and not evidence that STAGE 0 or STAGE 1 ever ran;
- it does **not close any parent B03 blocker**.

Also absent, and not acquirable without their own definition and review: the E01
canonicality gate, NF / EC-21 and nullifier flow, tree insertion, membership, BIND,
TID, settlement, replay, conservation / T-B′, T-C, ORD, SETTLE-ISOLATION, B20 windows,
the terminal value `v`, zero-face classification, `n_out_pos`, own and domain encoding
gates, proof/witness, circuit, `programs/`, validator, devnet, byte/hex serialization,
fixtures and emitter. The **partial-consume** and **capacity** faces are exercised now;
the **full-consume**, **all-zero** and **future-only** faces are *representable and
exercised structurally* — canonical STEP-7 output reproduces the required `(0,0)`
padding shape where applicable — but their semantic classes (`ALL_ZERO_INACTIVE`
EC-14, `LIVE_FUTURE_ONLY` EC-13/V05) are **deferred**, and no zero-face or
tree-insertion semantics are imported.

The subject's authorized name is **consumed** — NEM §6.1's own word for a leaf's
*pipeline position* (*"the relation's first operation on a consumed leaf"*), adopted by
RV-02 §13.1's rename `normalizeVerifiedOpening → normalizeConsumedOpening`. `verified`
appears in no name or label here, and the module declares its own `ConsumedKnotSlot`
for the same reason checkpoints 2 and 3 declared `CandidateKnotSlot` and
`PreimageKnotSlot`; all four stay structurally compatible, so no cast is needed. No
`kind` field, Symbol, WeakSet, brand, registry or capability token is used —
`DATA_PREDICATES_ONLY`. The exactly-two precondition is expressed by the tuple **type**
and erased at runtime; out-of-domain input is API misuse with no semantic refusal
identifier and no runtime domain guard, exactly as checkpoints 1, 2 and 3 rule.

`tests/psr1_consumed_successor_stages.ts` is the focused suite. It proves the
**composition boundary** and never re-litigates checkpoint 1's STEPS 1-7: order, gating,
exact checkpoint-1 call counts per arm, argument identity at the real call boundary,
the absence of any consumed → successor value flow, the result shape, purity and carrier
neutrality. It owns its input rows as literals and derives each stage expectation from
an **independent map-based reading** of the same frozen steps, applied **per stage**;
it never uses the door, checkpoint 1, a module-private helper or an emitted fixture as
its own oracle. Its source-text policy checks are explicitly complementary to the
runtime evidence and are not treated as completeness proofs. No fixture, emitter or
scanner belongs to this checkpoint, and `vector_emitter.ts` is neither used nor
modified by it.

The remaining B03 responsibilities are **not** discharged by this checkpoint, and no
parent B03 blocker is closed by it. Where a family's premise is simply absent here, the
status is `NOT_APPLICABLE_TO_CHECKPOINT_4`, never `CLOSED_FOR_B03`.

### B03 checkpoint 5 — the STAGE-1 nullifier identity derivation only

`nullifier_identity.ts` makes the frozen EC-21 derivation executable — B03 execution
plan §4.1 **item 8**, `NF = H_FOLD(CS-03, nk, C)`, NEM §12.2's **STAGE 1**, *"derive
the nullifier identity from the opening"* — through **one** public door, and nothing
else. No frozen artifact names a "checkpoint 5"; the label is this repository's working
sequence position, and item 8 is the responsibility discharged.

```text
NF     = H_FOLD(CS-03, nk, C)
state  = [ 0 , CS-03 , nk , C ] ; result = state[0] after the final permutation
shape  = 2 semantic children [nk, C] · 3 external inputs incl. the tag · width t = 4
CS-03  = TAG_PSR1_V1_NULLIFIER_DERIVE = 11n, IMPORTED from the merged D1 registry
```

`deriveNullifierIdentity(preimage)` takes one record of two `readonly bigint` fields —
`nk` (atom `A8`) and `leafCommitment` (`C`) — and returns a **bare `bigint`**: one
canonical `Fr` in `[0, r)`. There is one fold node, so there is no intermediate node to
expose, no result record, no result union and no refusal arm.

**What it DOES.** It computes the **protocol-wide PSR nullifier identity**: EC-21 makes
that value one canonical, program-scoped, shard-independent BN254 `Fr`, and this
checkpoint asserts that at full strength.

**What it DOES NOT do — identity is a value, state is a different question.** It does
not authenticate the opening (STAGE 0 is `NOT PERFORMED BY B03`); it **does not read
keyspace state**; it **does not prove unusedness**; it **does not enforce single use**;
it **does not create a nullifier marker**; it does not order active nullifiers; it does
not grant COMMIT authority; it does not insert a tree leaf; it performs no transition
flow; and it mutates no state. It is also **not** the distinct adapter object
`GLOBAL_NULLIFIER_V1` (`TAG_NULLIFIER`) — CS-03 exists precisely to separate the two.
Marker publication and single use are B11/B12; the P2 ordering comparator is
B07/B09/B12; the canonical writer is B12.

**The shared fold is reused, not duplicated.** The module's entire body is ONE
`hFold` call; it implements no Poseidon rounds, no round constants, no MDS matrix and
no permutation, and it imports exactly `./hfold` plus the identity registry — no prior
checkpoint, not a door, not a type, not an inert numeral. A `C` folded from an opening
that fails C1-C6 yields an ordinary inert `NF` here, exactly as one that passes does.

**Its suite owns its expectations.** Expected values come from circomlibjs driven at
the LITERAL numeral `11`, never from the door, the shared fold or the committed corpus;
the committed `P-01/t4` row is a pre-checkpoint primitive drift anchor only. Checkpoint
1 and checkpoint 3 appear as **test-subject producers only** — checkpoint 1 for the real
`N_t` image, checkpoint 3 as a scalar producer for `C` — and neither is authority,
neither is the oracle, and neither is a production dependency. Checkpoint 2 is used
nowhere. Its source-text policy checks are explicitly bounded guards, not completeness
proofs. No fixture, emitter or scanner belongs to this checkpoint.

The remaining B03 responsibilities are **not** discharged by this checkpoint, and no
parent B03 blocker is closed by it. Where a family's premise is simply absent here, the
status is `NOT_APPLICABLE_TO_CHECKPOINT_5`, never `CLOSED_FOR_B03`.

### B03 checkpoint 6 — the STAGE-3 atom encoding and validity gates only

`atom_encoding_gates.ts` makes exactly two frozen atom-level gates executable —
B03 execution plan §4.1 **row 10**, the atom-level `own` gate (EC-22), and §4.1
**row 11 PART 1**, the canonical domain-id encoding gate (P4-DOM §10.1 PART 1) —
through **two** public doors, and nothing else. No frozen artifact names a
"checkpoint 6"; the label is this repository's working sequence position, and
rows 10 and 11 PART 1 are the responsibilities discharged.

```text
ownAtomValidity(own)  own < 0 or own >= r -> OWN_NON_CANONICAL
                      own = 0             -> OWN_IDENTITY_LOCUS
                      otherwise           -> OWN_ATOM_ADMITTED
domEncodingGate(dom)  dom < 0 or dom >= r -> DOM_NON_CANONICAL
                      otherwise           -> DOM_ENCODING_ADMITTED
r = BN254_FR_MODULUS, IMPORTED from hfold_params.ts; it is not re-declared here
```

**Row 11 is split, and only PART 1 is here.** P4-DOM §10.1 separates the domain
question into three parts. PART 1 — the canonical encoding gate — is expressly
*"NOT MERGED INTO C6 AND MUST NOT BE"* and is *"prior and separate"*; it is what
this module implements. **`row 11 PART 2 remains checkpoint 2's`** `C6(dom) :=
dom ∈ D_V1`, and no second C1-C6 evaluator is written here. PART 3, the `dom = 1`
derived simplification, MUST NOT BE STATED ALONE and is stated nowhere.

The separation is observable, not merely asserted. At the numeral `0` three
different frozen clauses give three different answers — the encoding gate
ADMITS, the `own` gate reports `OWN_IDENTITY_LOCUS`, and `C6(0)` is
unconditionally false. At `2`, a perfectly canonical value outside the frozen
singleton `D_V1 = { 1 }`, the encoding gate ADMITS while `C6` rejects. Encoding
validity is **not** finite-set membership.

**The two `own` refusals are never fused.** `OWN_NON_CANONICAL` reports a value
that is not a canonical field element; `OWN_IDENTITY_LOCUS` reports a value that
is canonical but names the identity locus. The conditions are disjoint by
construction, so no input can make one mask the other.

**NEVER REDUCE.** Neither door reduces a caller's value modulo `r` and neither
returns a field element: `r`, `r + 1` and `2r + 1` each refuse, and `r + 1` never
behaves as `1`. The gates classify the input; they do not transform it. Both are
total over every `bigint` — a deliberate, authority-driven difference from
checkpoints 1-3, which treat a negative `bigint` as out-of-domain API misuse,
because the frozen register assigns negatives a **named** semantic refusal here.

**What it does NOT do.** It is `DATA_PREDICATES_ONLY`: every verdict is inert
data, and no brand, `Symbol`, capability token or provenance evidence is
attached. There is **no curve arithmetic** — `VALID_OWN` (V2), (V3) and (V4),
the curve equation, the square root in `F_r`, scalar multiplication, subgroup
validation and the image-of-`Pub` claim are DEFERRED to B08/B09. There is **no
u64 range gate**: `atomFromU64` / `ATOM_U64_RANGE` is a separate register-support
row, and row 11 PART 1 is canonical `Fr` validity at this layer. It takes no
byte-array input; it computes no hash, commitment or nullifier; it grants no
C1-C6 validity, COMMIT eligibility, membership or ownership authority; it
**mutates no state**; and it **inserts no tree leaf**. No fixture, emitter or
scanner belongs to this checkpoint.

**Rows 3 and 9 are not absorbed.** `row 3 (terminal value) and row 9` — output
classification, `n_out_pos` and insertion counting — `remain OPEN B03
responsibilities`, implemented nowhere in this module; the module's entire
runtime surface is the two doors above. The B03 gap set moves from
`{ 3, 9, 10, 11-PART-1 }` to `{ 3, 9 }`, so **`B03 is NOT closed by this
checkpoint`** and no parent B03 blocker is closed by it. Where a family's premise
is simply absent here, the status is `NOT_APPLICABLE_TO_CHECKPOINT_6`,
never `CLOSED_FOR_B03`.

Its suite owns its expectations: every verdict is a literal hand-transcribed from
EC-22, A11 §6.2 and P4-DOM §10.1 PART 1, the modulus is written out
independently and asserted against the B01 constant, and the range test is
re-expressed in a different formulation from the door. Checkpoint 2 appears as a
**test-subject producer only**, observed for `C6` and never consulted as the
oracle. Its source-text policy checks are explicitly bounded guards, not
completeness proofs.

### B03 checkpoint 7 — the observable terminal value and the output-slot classification only

`terminal_value_output_class.ts` implements B03 execution plan §4.1 **row 3** — the
observable terminal value `v = g0 + Σ_{j≤m} δ_j`, wide-checked (EC-01) — and §4.1
**row 9** — output-slot classification, `n_out_pos` and the insertion count
(EC-12/13/14; NEM §9.1) — through **six** runtime exports, and nothing else. This
checkpoint implements row 3 and row 9 only. No frozen artifact names a
"checkpoint 7"; the label is this repository's working sequence position.

```text
terminalValue(schedule)   v = g0 + Σ_{j≤m} δ_j     -> TERMINAL_VALUE_OK { v }
                          v > V_MAX                -> TERMINAL_VALUE_WRAP
classifyOutput(schedule)  v_o > 0                  -> SEMANTIC_LIVE_OUTPUT
                          v_o = 0                  -> ALL_ZERO_INACTIVE_FACE
diagnoseOutput(schedule)  v_o > 0 and g0 > 0       -> LIVE_IMMEDIATE
                          v_o > 0 and g0 = 0       -> LIVE_FUTURE_ONLY
                          v_o = 0                  -> ALL_ZERO_INACTIVE
nOutPos(outputs)          live prefix count        -> OUT_POS_OK { nOutPos }
                          live slot after inactive -> OUT_PREFIX_VIOLATION
insertionCount(outputs)   delegates to nOutPos and returns its result unchanged
V_MAX and K are IMPORTED from successor_normalization.ts; neither is re-declared
```

**One value, one class, one count.** Where C5 returns a boolean inside a six-clause
map and discards the value, the terminal value is OBSERVABLE here: the success arm
carries `v` and nothing else. `m` is derived internally from the leading active
prefix, is never a parameter and is never a public field — the observable derived
`m` is row 4, and row 4 is checkpoint 2's. `terminalValue` is the single row-3
kernel in this module and row 9 CALLS it: no classifier re-derives `m`, re-sums a
schedule or compares the terminal bound a second time. The sum ranges over the
leading active prefix `j ≤ m`, never over `j ≤ K` and never over a maturity
predicate — the slot context `t` is not an input to these doors at all, so
checkpoint 1's STEP-1 mature fold is not expressible by them.

**The normative class keys on `v_o > 0` ALONE.** zero-face §21.3 STEP C admits no
second predicate, no tie-break, no current-face test, no maturity test and no
presence bit. In particular EC-13 makes the rule `g0 == 0 ⇒ non-insert`
NON-CONFORMANT: a FUTURE-ONLY positive output is `SEMANTIC_LIVE_OUTPUT`, a real
economic resource that receives one normal insertion. `diagnoseOutput` is a required
second level and is structurally inert — it reports `LIVE_IMMEDIATE`,
`LIVE_FUTURE_ONLY` and `ALL_ZERO_INACTIVE`, nothing in the module consumes it, and
the diagnostic class feeds no normative decision: not `classifyOutput`, not
`n_out_pos`, not the insertion count, not a C-clause, not padding placement and not
any insertion decision.

**The ordered output width is N_OUT = 2**, so n_out_pos in {0, 1, 2}, and
n_out_pos = 0 is ACCEPTED rather than refused — NEM §9.1 fixes the range as
`[0, N_OUT]`. Live outputs occupy the canonical prefix `POS_OUT`, so a live slot
after an inactive one is `OUT_PREFIX_VIOLATION`: a TRANSITION-layer object, never the
same constant as C3's schedule-padding rule inside one `𝒢` (NEM §4.2). A slot whose
terminal value refuses has no class at all, so that dependency refusal is surfaced
verbatim and no partial count is formed. `insertionCount` === `nOutPos`, identically:
it delegates and returns that result unchanged, refusal arms included.

**What it does NOT do.** `insertionCount` is a PURE DERIVED COUNT — it counts how
many commitments a valid transition WOULD insert. There is **no physical insertion**
here: it inserts no commitment, touches no tree, writes no file, mutates no account,
calls no canonical writer and publishes nothing; physical commitment-tree mutation,
account mutation and the canonical writer are B06/B11/B12. It is
`DATA_PREDICATES_ONLY`: the schedule and the output pair are plain data with no
brand, `kind` field, `Symbol`, `WeakSet`/`WeakMap` or capability token, so holding
one establishes nothing about a valid transition. It **mutates no state**, asserts
**no provenance**, constructs and verifies **no BIND**, computes no commitment and no
nullifier, decides no COMMIT eligibility, no membership and no conservation, and
returns no aggregate "the transition is valid" boolean. Canonicality is a
PRECONDITION of these doors and not a refusal of them: no `TERMINAL_VALUE_NEGATIVE`
and no `SCHEDULE_NON_CANONICAL` is invented, because `0 ≤ g₀` is C5's, slot
canonicality is checkpoint 1's STEP 7 and C1/C3's, and `τ > t` is C2/C4's. ZERO new
refusal identities are introduced: `TERMINAL_VALUE_WRAP` and `OUT_PREFIX_VIOLATION`
are both already in the frozen register, and neither is `C5_TERMINAL_VALUE_WRAP`,
`N_T_STEP1_WRAP` or `C3_ACTIVE_SLOT_AFTER_PADDED_SLOT`.

**With rows 3 and 9, every §4.1 responsibility now has a real executable owner.** The
B03 gap set moves from `{ 3, 9 }` to `{ }`:

```text
CP1 -> rows 2, 12                    CP2 -> rows 4, 5, 11-PART-2
CP3 -> rows 1, 6, 7                  CP4 -> row 13
CP5 -> row 8                         CP6 -> rows 10, 11-PART-1
this checkpoint -> rows 3, 9
13 of 13 owned.  UNOWNED: 0.
```

**B03 real-source closure is NOT PSR-1 completion**, and no README line, test name or
report may imply otherwise. It means ONLY this: every responsibility A09 §4.1 assigns
to Batch 3 now has a real executable reference owner. B03 is the reference SEMANTIC
EVALUATOR; it is not the protocol. Full PSR-1 implementation, the end-to-end
transition pipeline, BIND field construction and verification, physical
commitment-tree mutation and membership, the canonical writer, the proof system,
circuit, gadget and VK, global nullifier keyspace state, single-use enforcement and
marker publication, the P2 strict-ascending comparator, conservation T-B′, domain
preservation T-C, delivery, DIRECT_ONLY_V1, TID/OP-10, local end-to-end, devnet
readiness, mainnet readiness, and STAGE 0 provenance — "verify the commitment
opening" is NOT PERFORMED BY B03 — all remain OPEN. Where a family's premise is
simply absent here, the status is `NOT_APPLICABLE_TO_CHECKPOINT_7`,
never `CLOSED_FOR_B03`.

Its suite owns its expectations: every value, class, subclass, count and refusal is a
literal hand-transcribed from the frozen text; the numerals V_MAX, K and N_OUT are
written out independently and asserted against the reference constants; and the
oracle re-expresses each rule in a different formulation from the door — prefix
selection and `reduce` against the door's loop, an inclusive bound against its
exclusive refusal test, and a total-versus-prefix-length comparison against its
stateful walk. Checkpoint 2 appears as a **test-subject producer only**, observed for
`C5` in the R3-13 non-divergence gate and never consulted as the oracle. Its
source-text policy checks are explicitly bounded guards, not completeness proofs.

Beyond these seven checkpoints, no PSR resource, BIND, domain or tree semantics are
implemented in this directory, and no leaf semantics beyond the deterministic fold
above. The zero-face material above is the output-slot CLASS alone: it inserts
nothing, binds nothing and mutates nothing.

| File | Role |
|---|---|
| `hfold_params.ts` | profile-scoped deterministic parameter reproduction for the six frozen widths; ARK + MDS per width, no library input |
| `hfold.ts` | the reference permutation and `hFold(tag, children)`, with every EC-23 refusal made explicit |
| `vector_emitter.ts` | deterministic emission of the P-01…P-08 profile corpus |
| `successor_normalization.ts` | **B03 checkpoint 1** — the proposed-successor construction door: frozen `N_t` STEPS 1-7 and nothing else |
| `clause_validity.ts` | **B03 checkpoint 2** — the candidate-opening validity door: the six frozen clauses C1-C6 and nothing else; no normalization, no commitment, no COMMIT eligibility |
| `leaf_commitment.ts` | **B03 checkpoint 3** — the pure leaf calculator: the frozen two-node fold `H_FOLD(CS-02, H_FOLD(CS-01, A0..A4), A5..A8)` and nothing else; no normalization, no C1-C6, no E01 gate, no COMMIT eligibility |
| `consumed_successor_stages.ts` | **B03 checkpoint 4** — the executable EB-2 order/gating boundary: the consumed opening's STAGE-2 `N_t`, then the proposed successor's STAGE-3 construction only if STAGE 2 succeeded, both through checkpoint 1; no second normalization, no value mapping, no C1-C6, no commitment, no provenance |
| `nullifier_identity.ts` | **B03 checkpoint 5** — the STAGE-1 nullifier identity kernel: the frozen single fold `NF = H_FOLD(CS-03, nk, C)` at `t = 4` and nothing else, returning a bare `bigint`; computes the protocol-wide PSR nullifier identity but reads no keyspace state, proves no unusedness, enforces no single use, creates no marker, and confers no provenance, C1-C6 validity, COMMIT eligibility or insertion |
| `atom_encoding_gates.ts` | **B03 checkpoint 6** — the STAGE-3 atom-level gate pair: EC-22's `own` gate with its two never-fused refusals, and P4-DOM §10.1 PART 1's canonical domain-id encoding gate, and nothing else; classifies one `bigint` per door and never reduces it, performs no `D_V1` membership (that is PART 2, and it stays checkpoint 2's), no curve arithmetic, no u64 range test, no commitment, no COMMIT eligibility and no insertion |
| `terminal_value_output_class.ts` | Checkpoint 7 — A09 §4.1 rows 3 and 9: the observable terminal value `v` and the output-slot class, `n_out_pos` and `insertionCount`. Counts only; inserts nothing. |

## Pinned authority

The numbers here are meaningful only against the exact frozen documents below. Each
is pinned by complete-file SHA-256 so that no vector can be read against the wrong
contract version.

### Effective NEM stack

| Artifact | SHA-256 |
|---|---|
| `PSR1_LITE_V1_NORMATIVE_ENCODING_MANIFEST.md` | `6b5abe566dee59cddf4c8cd9a33164962cd088e2f59ae6d96121c954d9633ddf` |
| `PSR1_LITE_V1_CORRECTED_NEM_APPLICATION.md` | `9d142e519b655db0a85b4ed61531d89373f761ca1faaa988dcef248b19c07e4a` |
| `PSR1_LITE_V1_CORRECTED_NEM_APPLICATION_P4_DOM_EXACT_PREDICATE_REPAIR.md` | `36f93d6d4666f773bfe5e80f8527922955fa5bca5dafd58ecbe12b5bf8ba9a8c` |

Precedence: the P4-DOM repair supersedes the corrected NEM only on its express
subject; the corrected NEM supersedes the original NEM only on its express subjects;
all unsuperseded original NEM text remains controlling.

### Derived load-bearing inputs consumed by B03 checkpoint 1

| Artifact | SHA-256 | What it alone carries |
|---|---|---|
| `PSR1_LITE_V1_BATCH_3_RV02_FROZEN_CARRIER_BOUNDARY_ADJUDICATION.md` | `92bc60466d23ae13509764001ab554f609ca22dcfcac8b06d921dc644b05f7f5` | A-04, A-05, §9.2 and §13.2 — the Stage-3 construction-door authority and the successor precondition (finiteness only) |
| `PSR1_LITE_V1_BATCH_3_CHECKPOINT_1_CONSTRUCTION_NORMALIZATION_DEFINITION.md` | `f1b077aed8ee0d76cc972aa0850f8ea251b0ab81a2e776b4d9d6e775c4f2f76a` | the accepted checkpoint definition: one door, seven frozen steps, three results, four paths |
| checkpoint 1 definition review (restricted record) | `d27e94882bcc2cf8b4b482becbbd5da34e14b2ee2f9f2098d00afdcacd9d0bd8` | the independent acceptance: 0 blocking findings, 0 local repairs |

### Derived load-bearing inputs consumed by B03 checkpoint 2

| Artifact | SHA-256 | What it alone carries |
|---|---|---|
| `PSR1_LITE_V1_BATCH_3_CHECKPOINT_2_C1_C6_VALIDITY_DEFINITION.md` | `1ab1bfc56681e86a79646c28aebbded8e9b6e25294d01fd6d291b82ddc30355a` | the accepted checkpoint definition: one door, six always-evaluated clauses, the derived `m`, the CP1/CP2 boundary, four paths |
| checkpoint 2 definition review (restricted record) | `5b428f4268ebbc1b0063166f67bca502aafeeeb6ec05fd804d65e11397db48eb` | the focused independent review: 0 blocking findings, 1 local repair (LD-01), and the accepted proof that C1 and C4 admit no alone-fail witness |
| checkpoint 2 local-repair recheck (restricted record) | `da875e841809779d33c899256a873d42731ccb5909f3e8d3eb62c737846acbad` | the final disposition `CP2_DEFINITION_ACCEPTED_READY_FOR_IMPLEMENTATION` |

The frozen constants checkpoint 2 recovers, and does not select: `K = 2` (D2 §4),
`V_MAX = 2^64 − 1` (EC-01/02), `T_SCHED_MAX = 2^64 − 1` (EC-03/04) and
`D_V1 = {1}` (EC-05/06).

### Derived load-bearing inputs consumed by B03 checkpoint 3

| Artifact | SHA-256 | What it alone carries |
|---|---|---|
| `PSR1_LITE_V1_BATCH_3_CHECKPOINT_3_PURE_LEAF_COMMITMENT_DEFINITION.md` | `89eb51c4b0106eb0612daad9830067af1e12fde5596d290a76c273a5b2c7a4cb` | the accepted checkpoint definition: the two exact formulas, the slot-major atom order, the nested topology, one door, three types, the E08-5 adjudication, the oracle strategy, four paths |
| checkpoint 3 definition review (restricted record) | `9776ddc08d695be148c5934ddd0fd1dcec8fcfa930d126368baf5faec0fa9439` | the focused independent review: 0 blocking findings, 3 local repairs (LR-01…LR-03), the independent reproduction of both roots, and OOS-01's later-COMMIT obligation |
| checkpoint 3 local-repair recheck (restricted record) | `a55e78889fcb52fed122cd887e8411482b29a72af1bee1059bd65c5b2cacf389` | the final disposition `CP3_DEFINITION_ACCEPTED_READY_FOR_IMPLEMENTATION` |

The frozen constants checkpoint 3 recovers, and does not select: `TAG_PSR1_V1_GSCRIPT_FOLD
= 9` (CS-01), `TAG_PSR1_V1_LEAF_COMMIT = 10` (CS-02), `t = 7` at both nodes, and `K = 2`.
Both tag numerals are imported from the merged D1 identity registry rather than
transcribed. The two roots independently reproduced by the review for atoms `1..9` are
`N_GSCRIPT = 21dcbf34…83de` (also the committed `P-03/CS-01` drift anchor) and
`N_LEAF = 20ddf782…08c8`.

### Derived load-bearing inputs consumed by B03 checkpoint 4

| Artifact | SHA-256 | What it alone carries |
|---|---|---|
| `PSR1_LITE_V1_BATCH_3_CHECKPOINT_4_CONSUMED_SUCCESSOR_INTEGRATION_DEFINITION.md` | `63f3c394d05b284f106f6dfad4da2e5eeb6eec6e9f525bbf7476cbce3dddcfbb` | the accepted checkpoint definition: the item-13 mapping, the exact three inputs, the single door and its signature, the two-arm result, the structural refusal gate, the no-value-mapping determination, the T-01…T-17 decision basis, four paths |
| checkpoint 4 definition review (restricted record) | `a5c228b998dce2d2971aaaac540c7f51c1af0af1a83abb6d4d4fffd0c21d34ec` | the focused independent review and the final disposition `CP4_DEFINITION_ACCEPTED_READY_FOR_IMPLEMENTATION`: 0 blocking findings, 0 local repairs |

Checkpoint 4 selects **no** constant and recovers none of its own: it imports one
callable and five types from checkpoint 1, and `K = 2` reaches it only as the width of
its own consumed tuple type.

### Derived load-bearing inputs consumed by B03 checkpoint 5

| Artifact | SHA-256 | What it alone carries |
|---|---|---|
| `PSR1_LITE_V1_BATCH_3_CHECKPOINT_5_DEFINITION.md` | `90b54733d6546505fd2d4aea6357b232f15a8aac3d7092733c26f1058ef13774` | the accepted checkpoint definition, repaired in place: the item-8 mapping, the exact formula `NF = H_FOLD(CS-03, nk, C)` with child order `nk` then `C` at `t = 4`, the single door and its bare-`bigint` signature, the identity-versus-keyspace-state split, the `RESULT_OBJECT_FRESHNESS: NOT_APPLICABLE` disposition, the T-01…T-15 decision basis, four paths |
| checkpoint 5 definition review (restricted record) | `b22b51c8722e97fb6e73d84268910474cefb8de49ffe363ec5dff35e20486ef3` | the focused independent review and its disposition `CP5_DEFINITION_ACCEPTED_PENDING_LOCAL_REPAIR`: 0 blocking findings, 4 enumerated local repairs |
| checkpoint 5 local-repair recheck (restricted record) | `cd1a737459ce9cb7332673ee08ad77fa1041d3869c0c2c34a46eb44035bd8410` | the bounded recheck closing all four repairs and the final disposition `CP5_DEFINITION_ACCEPTED_READY_FOR_IMPLEMENTATION`: 0 remaining blocking findings, 0 remaining local repairs |

Checkpoint 5 recovers **no** constant of its own: it imports the single callable
`hFold` from the shared primitive and the one numeral `TAG_PSR1_V1_NULLIFIER_DERIVE`
(CS-03 = 11) from the merged D1 identity registry, which the isolation boundary
expressly allows because identity registries carry numerals, not encoding behaviour.
`t = 4` is never passed: the shared fold infers the state width from the child count.

### Derived load-bearing inputs consumed by Batch 1

| Artifact | SHA-256 | What it alone carries |
|---|---|---|
| `PSR1_LITE_V1_H_FOLD_PROFILE_REMEDIATION.md` | `f603c08d458134da8c8dfecc5d56f6fe70c0369c627e54dedcde4d8b77df24cd` | the pinned Grain generator invocation, its seven arguments by position, the per-width tuples |
| H_FOLD profile remediation review (restricted record) | `01ba240baec4c49307cea1de2edcdad79ccdac89d57dd405b95123aed0c18fec` | the independent reproduction of every constant and MDS entry at all six widths |
| `PSR1_LITE_V1_REMAINING_RELATION_PRIMITIVE_AND_CONSTANT_CLOSURE.md` | `6db2d5b19744bbe2a8722f053f51465d1bc403b0b301e1c4b5e28383e120a965` | §9.4 (A-47), the H-12 test-vector contract |

### H-12 — the independence rule, and what Batch 1 does about it

> Vectors MUST be produced **independently per language and compared**, never
> generated once and copied.

`tests/fixtures/psr1/v1/*.json` is therefore a **comparison artifact, not a source**.
Every consumer recomputes each value and compares; nothing imports the corpus as
input.

What Batch 1 supplies is an **independent profile-level compatibility cross-check**
within TypeScript: two producers of the same digest that share no parameter material
— this reference, whose ARK/MDS are regenerated from the pinned generator, and
`circomlibjs` 0.1.7, whose ARK/MDS are stored in the package — required to agree at
all six required widths. That is enough to stop this reference from being the sole
oracle for its own tests, and it is what makes the committed corpus checkable rather
than merely asserted.

**It does not discharge H-12.** H-12's obligation is cross-*language* independent
production and comparison, and it remains open: Rust at **B02**, the TypeScript
conformance target under `lib/psr1/` at **B04**, the Rust mirror at **B05**, and the
circuit at **B09**, where all four are compared. Nothing in Batch 1 may be cited as
having satisfied that obligation, and `circomlibjs` remains compatibility evidence
only in every one of those batches.

## Full parameter reproduction gate

`sage` is **not** installed in the current environment, so the pinned
`generate_parameters_grain.sage` has **not** been executed here.

`hfold_params.ts` is a **PSR-1 V1 profile-scoped deterministic parameter
reproduction**, not a complete reimplementation of that generator. It reproduces the
Grain stream, ARK generation, candidate MDS construction, orientation and stream
ordering needed by the six frozen V1 widths, and for those widths its complete ARK
and MDS material is required to match authenticated material element by element.

It deliberately does **not** reimplement the generator's `algorithm_1`,
`algorithm_2` and `algorithm_3` MDS security-property filters, which can reject a
candidate matrix and force a redraw. Omitting them is acceptable **only** because the
authenticated final matrices prove that, at each of the six frozen widths, the
candidate this code consumes is the pinned generator's accepted output. That
justification does not extend to any other width, and this code **must not** be
treated as a general replacement for `generate_parameters_grain.sage`.

`FULL_PARAMETER_REPRODUCTION_GATE` therefore **remains open** until the pinned Sage
source is itself executed. The gate is recorded, not discharged, in
`tests/fixtures/psr1/v1/hfold_profile.json` under `fullParameterReproductionGate`,
and it is asserted by the profile suite so it cannot be silently dropped.
