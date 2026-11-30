# Cirrus Adapter Model (M1.x)

> Devnet-alpha only. Unaudited. This document describes a design foundation, not a
> shipped feature. It does not claim mainnet readiness, full anonymity, or any
> legal/compliance guarantee. `WITHDRAW_SOL_V1` is the frozen reference adapter;
> `PRIVATE_CLAIM_V1` is the second implemented adapter. The concrete adapter
> registry lives in [`adapters/README.md`](adapters/README.md).

---

## Status and scope

- **Status:** design foundation (M1.x). Descriptive of the reference adapter and
  prescriptive for the ones that follow it; per-adapter records live in
  [`adapters/README.md`](adapters/README.md). No code changes accompany this document.
- **Scope:** defines the generic shape every Cirrus adapter is expected to follow so
  that future adapters can be added *additively* without reworking the existing
  `WITHDRAW_SOL_V1` path.
- **Out of scope:** implementing a new adapter, building a generic adapter router,
  changing on-chain code, circuits, IDL, or any existing devnet-alpha behavior.

This document is the parent of:

- [`DELAYED_ADAPTER_BINDING.md`](DELAYED_ADAPTER_BINDING.md) — when adapter identity is bound.
- [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md) — what an action can reveal.
- [`PRIVACY_DIAGNOSTIC_MODEL.md`](PRIVACY_DIAGNOSTIC_MODEL.md) — how surfaces are reported.
- [`HIDDEN_EXIT_COMMITMENT.md`](HIDDEN_EXIT_COMMITMENT.md) — a future optional adapter pattern.

---

## The core invariant

Every Cirrus private action is validated against one invariant:

```text
proof + root + global_nullifier + intent_hash = valid private action
```

| Term | Role |
|---|---|
| `proof` | A Groth16/BN254 zero-knowledge proof that the prover knows a note opening and that the public inputs were derived correctly. |
| `root` | A Merkle root the proof is anchored to. Must be a currently allowed root in the adapter's **root domain**. Establishes "this note exists in a known commitment set." |
| `global_nullifier` | A deterministic, note-derived value consumed at most once across the whole protocol. Prevents double-spend / double-action of the same note across *all* adapters. |
| `intent_hash` | A commitment to the *specific action* (its accounts and parameters) recomputed independently on-chain. Binds the proof to exactly one action so it cannot be replayed against different parameters. |

The three values `{root, global_nullifier, intent_hash}` are the **public inputs**
of the proof. The `proof` attests they are consistent with a private note opening.

> A valid proof attests that an action is *well-formed and unique*. It does not, by
> itself, make the action *private*. See [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md).

---

## Adapter fields

An adapter is defined by the following design fields. `WITHDRAW_SOL_V1` is shown as
the concrete reference in each.

### Adapter id

A stable identifier for the action family (e.g. `WITHDRAW_SOL_V1`). The adapter id
names a fixed tuple of: circuit + locked public-input order + intent-hash schema +
nullifier policy + on-chain handler + event set.

- An adapter id is **versioned and immutable** once artifacts exist. A change to the
  circuit, public-input order, or intent-hash schema is a *new* adapter id, never an
  in-place edit.
- The adapter id is **not** part of the generic note commitment by default; see
  [`DELAYED_ADAPTER_BINDING.md`](DELAYED_ADAPTER_BINDING.md).

### Root domain

The commitment tree (and therefore the root namespace) the adapter's proofs are
anchored to.

- Reference: `WITHDRAW_SOL_V1` anchors to the single shared note tree
  (`note_tree`, depth 20, internal hashing `Poseidon(TAG_NODE=3, left, right)`,
  empty leaf `Poseidon(TAG_LEAF=2, 0, 0)`). Since S12 the on-chain `NoteTreeState`
  holds a **program-maintained 32-entry `recent_roots` ring**; a proof's `root`
  must be present in that ring. Every entry was computed by the program itself, by
  the canonical node hash, over exactly the commitment sequence `deposit_note`
  admitted — there is no signature-authorised alternative admission path.
  `config.allowed_roots` is no longer read by `withdraw_zk`; it remains live for
  `private_claim` (which moves no lamports) and for the non-ZK `withdraw` path.
- Two adapters that share a root domain draw from the **same candidate set**. Two
  adapters with separate root domains **fragment** candidate sets — see
  [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md).

### Note family

The commitment scheme for the notes the adapter consumes — i.e. the leaf preimage
inserted into the tree at deposit time.

- Reference (generic note family): `note_leaf = Poseidon(TAG_LEAF=2, secret, denomination)`.
- The generic note family is **adapter-agnostic**: a note does not encode which
  adapter will later consume it. This is the basis of delayed adapter binding.
- A note family that embeds adapter-distinguishing data produces notes that are
  *distinguishable on-chain*, shrinking the effective candidate set. New adapters
  SHOULD consume the generic note family unless a documented reason requires
  otherwise.

### Intent hash

A Poseidon commitment to the concrete action, recomputed on-chain from the actual
accounts/parameters and supplied to the verifier as a public input.

- Reference (`WITHDRAW_SOL_V1`, `tx_hash`):
  ```text
  intent_hash = tx_hash
    = Poseidon(TAG_TX=4, pubkeys_hash, denomination, fee, chain_id, expiry_slot, circuit_version)
  pubkeys_hash = Poseidon(TAG_TX_INNER=5, program_id, pool_pda, config_pda, recipient, relayer)
                 (each pubkey split into two little-endian u128 halves)
  ```
- The on-chain handler recomputes `intent_hash` from `ctx.accounts` and the
  instruction parameters; a mismatch fails with `InvalidProof`. The prover cannot
  substitute a different recipient/relayer/amount after the fact.
- Each adapter defines its **own** intent-hash schema. The schema is part of the
  adapter id and is immutable once locked.

### Global nullifier

A deterministic note-derived value, unique per note, consumed at most once
**protocol-wide**.

- Reference (`WITHDRAW_SOL_V1`, `nullifier_hash`):
  ```text
  global_nullifier = nullifier_hash = Poseidon(TAG_NULLIFIER=1, secret)
  ```
- Consumption is recorded by a nullifier-marker account keyed by the nullifier bytes
  (`seeds = [b"nullifier", nullifier_hash]`). The keyspace is shared across paths, so
  a note can be actioned only once regardless of which adapter consumes it.
- The global nullifier domain — `TAG_NULLIFIER`, referred to as `GLOBAL_NULLIFIER_V1` — is
  **shared** across adapters that
  consume the same note family. This is intentional: it makes double-action across
  adapter paths infeasible. It also means a note's nullifier is the same value no
  matter which adapter spends it.

### Public inputs

Exactly the invariant triple, in a **locked order**:

```text
[ root, global_nullifier, intent_hash ]      // nPublic = 3
```

- Reference (`WITHDRAW_SOL_V1`): `[root, nullifier_hash, tx_hash]`, `nPublic = 3`,
  verifying-key `IC.length = 4` (the three inputs plus the Groth16 constant term).
- The order is part of the adapter id. Changing it invalidates all existing proofs
  and verifying keys and therefore defines a new adapter.

### Private witness

Everything the prover knows but the chain does not. The witness is used only to
produce the proof and to let the circuit derive the public inputs.

- Reference (`WITHDRAW_SOL_V1`): the note opening (`secret`, `denomination`), the
  Merkle membership path (sibling elements + path indices), the account-pubkey
  halves used to form `pubkeys_hash`, and the action parameters (`fee`, `chain_id`,
  `expiry_slot`, `circuit_version`).
- **Witness data must never be logged, persisted to a tracked file, embedded in an
  event, or transmitted.** Secrets, Merkle paths, and nullifier preimages stay
  client-side. This document does not contain any such value.

### Event policy

What the on-chain handler emits.

- Reference (`WITHDRAW_SOL_V1`): a global `NullifierConsumed { nullifier, slot }` and
  an adapter-specific `ZkWithdrawExecuted { nullifier_hash, recipient, relayer,
  denomination, fee, circuit_version, slot }`.
- Rules for every adapter:
  - Events MUST NOT contain any private witness value (no secret, no Merkle path, no
    nullifier preimage).
  - Events necessarily expose **action-time metadata** (amounts, target, relayer,
    slot). That exposure is a privacy surface, not a leak of the proof — see
    [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md).
  - Declare the event policy explicitly. The default expectation is to emit the
    global nullifier-consumed event so the shared double-spend ledger stays
    observable across adapters; an adapter MAY instead declare a documented
    no-event policy (as `PRIVATE_CLAIM_V1` does), in which case nullifier
    consumption is observable only through the marker accounts.

---

## Adapter compatibility

Two adapters are **candidate-set compatible** when they share both a root domain and
a note family. In that case a single deposited note is indistinguishable with respect
to which compatible adapter will consume it, and all such adapters draw anonymity from
the same population.

- **Shared note family + shared root domain** → one candidate set (best for privacy).
- **Shared global-nullifier domain** → mutual double-action protection across adapters.
- **Distinct note family or distinct root domain** → fragmented candidate sets; each
  fragment is smaller and easier to correlate.

A new adapter should prefer compatibility with `WITHDRAW_SOL_V1`'s generic note family
and shared root domain unless a documented design reason requires a separate domain.

---

## Relationship to `WITHDRAW_SOL_V1`

`WITHDRAW_SOL_V1` is the **frozen reference adapter**. It instantiates every field
above and maps onto the invariant as:

```text
nullifier_hash = global_nullifier
tx_hash        = intent_hash
```

with public inputs `[root, nullifier_hash, tx_hash]`.

- This document is **descriptive** of `WITHDRAW_SOL_V1` and **prescriptive** for
  future adapters.
- Nothing here authorizes editing `WITHDRAW_SOL_V1`'s circuit, public-input order,
  intent-hash schema, nullifier policy, handler, or events. Any such change would be a
  new adapter id, not a modification.

---

## Future adapter expectations

A future adapter is expected to:

1. Declare a fixed, versioned **adapter id**.
2. Reuse the generic **note family** and shared **root domain** unless it documents why
   not (and accepts the candidate-set fragmentation that follows).
3. Define a locked **intent-hash schema** recomputed on-chain from real accounts/params.
4. Use the shared **global-nullifier** domain so double-action protection holds across
   adapters.
5. Keep public inputs to the invariant triple in a locked order.
6. Follow the **event policy** (no witness in events; either emit the global
   nullifier event or document a no-event policy).
7. Ship with the **required tests** below and a privacy-surface review.

---

## Non-goals

- No generic adapter router. Adapters are added one at a time, explicitly.
- No change to `WITHDRAW_SOL_V1`.
- No claim of mainnet readiness, full anonymity, or compliance.
- No on-chain registry of adapter ids in this milestone.
- No cross-adapter "universal" proof; each adapter has its own circuit and verifying key.

---

## Required tests (for any future adapter, not now)

> The operational, per-PR form of these requirements (including domain tag
> allocation, runner wiring, and the CI-vs-manual rehearsal boundary) is the
> [adapter conformance checklist](adapters/CONFORMANCE_CHECKLIST.md).

- Public-input order and count locked and asserted (parity with circuit + verifier).
- Intent-hash parity: on-chain recomputation matches the off-chain/circuit value
  (cross-language parity test).
- Global-nullifier uniqueness: second consumption of the same nullifier fails.
- Negative tests: wrong target/amount/relayer → intent-hash mismatch → `InvalidProof`.
- Root-domain checks: unknown/disallowed root rejected; non-canonical field element
  rejected.
- Event-shape tests: events contain no witness data.

---

## Open questions

- Should adapter compatibility be expressed as an explicit on-chain value, or remain a
  property derived from shared note family + root domain?
- How should multiple adapters coordinate root-set windows in a shared root domain?
- What is the migration story when an adapter id is retired (new version)?
- Where does adapter-frequency analysis live operationally — see
  [`PRIVACY_DIAGNOSTIC_MODEL.md`](PRIVACY_DIAGNOSTIC_MODEL.md) (`ADAPTER_FREQUENCY`).
