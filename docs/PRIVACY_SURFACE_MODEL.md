# Privacy Surface Model (M1.x)

> Devnet-alpha only. Unaudited. This enumerates what *can* become visible in a Cirrus
> action. It is not a privacy guarantee, not an anonymity claim, and not a mainnet or
> compliance statement. `WITHDRAW_SOL_V1` is the reference and is unchanged.

---

## Status and scope

- **Status:** design foundation (M1.x), companion to [`ADAPTER_MODEL.md`](ADAPTER_MODEL.md).
- **Scope:** a checklist of metadata surfaces every Cirrus action should be evaluated
  against. It is the vocabulary that [`PRIVACY_DIAGNOSTIC_MODEL.md`](PRIVACY_DIAGNOSTIC_MODEL.md)
  reports on.
- **Out of scope:** code, new adapters, routers, or any behavior change.

---

## Governing principle

```text
proof privacy is not action privacy
```

A valid zero-knowledge proof hides the **note opening** (the secret, the Merkle path,
the link from a specific deposit to a specific action). It does **not** hide the
**action** itself. Everything the transaction must reveal to execute — accounts,
amounts, timing, who submitted it — is still observable. A clean proof does not make
any of the surfaces below disappear.

---

## Surfaces

Each surface is something an external observer (chain explorer, RPC provider, relayer,
indexer) may learn. For each, the table notes what the proof hides vs. what remains
visible.

### Deposit-time metadata
- **Visible:** that a deposit happened, its denomination/bucket, the depositor address
  that funded it, the slot, the resulting leaf index (`NoteDeposited`).
- **Hidden by proof:** which future action (if any) will consume this note.
- See [`DELAYED_ADAPTER_BINDING.md`](DELAYED_ADAPTER_BINDING.md).

### Action-time metadata
- **Visible:** that an action executed, its parameters as committed in `intent_hash`
  (amount, fee, target, relayer), the executing slot.
- **Hidden by proof:** the specific deposit/note that authorized it (within the
  candidate set).

### Root metadata
- **Visible:** which allowed root a proof anchored to, and the set of allowed roots on
  chain. The chosen root narrows the candidate set to leaves present at that root.
- **Risk:** a freshly submitted root with few new leaves, or selecting an
  unusual/stale root, can shrink or fingerprint the candidate set.

### Nullifier metadata
- **Visible:** the `global_nullifier` value and the slot it was consumed
  (`NullifierConsumed`). One nullifier = one note actioned exactly once protocol-wide.
- **Hidden by proof:** the nullifier preimage (the note secret). The preimage must
  never appear anywhere.
- **Risk:** the nullifier is a stable per-note tag; once published it links any future
  reference to that same note-action.

### Intent hash metadata
- **Visible:** the `intent_hash` value, and — because the handler recomputes it from
  real accounts/params — the parameters it commits to are themselves on-chain.
- **Note:** `intent_hash` does not *add* privacy to those parameters; it binds them.

### Amount / bucket metadata
- **Visible:** the denomination bucket of a deposit and the amount/fee of an action.
- **Risk:** uncommon amounts, or buckets with few participants, are highly linkable.
  Equal-denomination buckets exist to enlarge candidate sets; thinly populated buckets
  defeat that.

### Recipient / target metadata
- **Visible:** the action's target account (for `WITHDRAW_SOL_V1`, the recipient).
- **Risk:** target reuse across actions links them; a target tied to a known identity
  deanonymizes the action regardless of proof validity.

### Relayer metadata
- **Visible:** the relayer/submitter that paid for and sent the transaction, and the
  fee it received.
- **Risk:** a single or rarely-used relayer correlates the actions it submits; relayer
  selection is itself a fingerprint.

### RPC / submission metadata
- **Visible (off-chain):** which RPC endpoint received the transaction, source IP,
  timing, mempool/preflight behavior.
- **Risk:** network-level observation can link a submitter to an action even when the
  on-chain data is clean. This surface is outside the chain and outside the proof.

### Event metadata
- **Visible:** emitted events (`NoteDeposited`, `NullifierConsumed`,
  `ZkWithdrawExecuted`) and all their fields.
- **Note:** events never contain witness data, but they do publish action-time fields
  (amount, fee, target, relayer, slot) in an easily indexed form.

### Account-list metadata
- **Visible:** the full ordered account list of the transaction (program, pool PDA,
  config PDA, nullifier marker PDA, target, relayer, system program).
- **Risk:** the account list and instruction layout fingerprint the adapter and can
  distinguish adapters from one another.

### Snapshot / indexer metadata
- **Visible (local/operational):** the indexer snapshot used to build a proof — its
  leaf count, the selected leaf position, the chosen root.
- **Risk:** selecting the latest or edge-most leaf, or a tiny snapshot, reveals
  position information and shrinks the effective candidate set. Snapshots may also leak
  if mishandled — they must not contain secrets and must not be published carelessly.

### Adapter-specific metadata
- **Visible:** anything unique to a given adapter's circuit, public inputs, intent-hash
  schema, instruction shape, or events.
- **Risk:** distinct adapter shapes are individually fingerprintable; mixing adapters in
  one root domain/note family helps, distinct domains fragment.

### Claim metadata
- **Visible (for a claim-style adapter):** the existence of a claim action (its
  instruction shape and account list), the consumed nullifier, and the opaque
  `claim_context_commitment` instruction argument.
- **Note:** `PRIVATE_CLAIM_V1` is implemented (see
  [`adapters/PRIVATE_CLAIM_V1.md`](adapters/PRIVATE_CLAIM_V1.md)). It emits **no
  event**, so there are no claim-specific event fields; the claim is still
  identifiable from the transaction itself. No raw user id, email, resource id,
  receipt id, route, or issuer metadata may ever be exposed by a claim adapter.

---

## Cross-cutting effects

### Timing linkability
Correlation by *when* things happen: deposit→action delay, batching/bursts, action
clustering, slot proximity. Strong, cheap, and independent of proof validity. Short or
regular deposit→action intervals are among the most common deanonymizers.

### Candidate set fragmentation
The anonymity of an action is bounded by the size of the set of notes it could plausibly
be. Anything that splits that set — a distinguishable note family, a separate root
domain, a thin denomination bucket, a fresh root with few leaves, an adapter-specific
shape — shrinks effective privacy, sometimes to one. Fragmentation can be caused by
design choices *and* by usage patterns.

---

## Non-goals

- Not a privacy score and not an anonymity-set size guarantee.
- Not an exhaustive threat model or an audit.
- Not a promise that addressing these surfaces yields anonymity; it does not.
- Not a change to `WITHDRAW_SOL_V1`.

This model only enumerates surfaces. Reporting on them — conservatively, with
`UNKNOWN` for missing data — is defined in
[`PRIVACY_DIAGNOSTIC_MODEL.md`](PRIVACY_DIAGNOSTIC_MODEL.md).
