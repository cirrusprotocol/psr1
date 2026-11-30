# Delayed Adapter Binding (M1.x)

> Devnet-alpha only. Unaudited. Design foundation, not a shipped guarantee. Reduces
> one deposit-time leakage surface only. Does not provide full anonymity and makes no
> mainnet or compliance claim. `WITHDRAW_SOL_V1` is frozen and unchanged by this doc.

---

## Status and scope

- **Status:** design rule (M1.x), extending [`ADAPTER_MODEL.md`](ADAPTER_MODEL.md).
- **Scope:** defines *when* a note becomes bound to a specific adapter and action, and
  why that binding should happen at action time rather than deposit time.
- **Out of scope:** any code change, any new adapter, any adapter router.

---

## The rule

```text
deposit-time:  note_family + root_domain
action-time:   adapter_id + intent_hash
```

- **At deposit** a note commits only to its **note family** and lands in a **root
  domain** (a commitment tree). It does **not** commit to which adapter will later
  consume it, nor to the action's parameters.
- **At action time** the proof binds the note to a specific **adapter id** and a
  specific **intent hash** (the concrete accounts/parameters), recomputed and checked
  on-chain.

Deposit says *"a note exists."* Action says *"this note authorizes exactly this
action."* The gap between them is "delayed adapter binding."

---

## Generic note commitments should not include `adapter_id`

By default the generic note family is:

```text
note_leaf = Poseidon(TAG_LEAF=2, secret, denomination)
```

It deliberately contains **no `adapter_id`** and **no action parameters**.

Why this matters:

- If `adapter_id` were part of the leaf, every deposit would publicly pre-announce the
  *kind* of action it is destined for. Observers could segment the tree by adapter at
  deposit time, before any action happens.
- Excluding `adapter_id` lets one deposited note be a candidate for *any* adapter that
  is compatible with the generic note family. All compatible adapters then draw from
  the same population — see adapter compatibility in
  [`ADAPTER_MODEL.md`](ADAPTER_MODEL.md).

A future adapter that *needs* adapter-specific data in the leaf (for example
[`HIDDEN_EXIT_COMMITMENT.md`](HIDDEN_EXIT_COMMITMENT.md)) creates a **distinguishable
note family** and therefore a separate, smaller candidate set. That trade-off must be
documented explicitly for that adapter and is not the default.

---

## How `WITHDRAW_SOL_V1` already follows this rule

`WITHDRAW_SOL_V1` is the reference for delayed binding and is unchanged by this
document:

- **Deposit-time:** a note is `Poseidon(TAG_LEAF=2, secret, denomination)`, inserted
  into the shared note tree. No adapter id, no recipient, no relayer, no fee.
- **Action-time:** the withdraw proof binds the note to the `WITHDRAW_SOL_V1` adapter
  and to `intent_hash = tx_hash`, which commits to program/pool/config/recipient/relayer
  and to `denomination, fee, chain_id, expiry_slot, circuit_version`. The handler
  recomputes `tx_hash` from the real accounts and rejects any mismatch.

So the recipient, relayer, and fee are chosen and committed **at action time**, not
baked into the deposit.

---

## What delayed binding does and does not buy

### Reduces

- **Deposit-time action leakage.** A deposit does not reveal the intended adapter,
  target, relayer, or amount-routing of a future action.

### Does **not** solve

Delayed binding addresses *one* surface. It does **not** address:

- **Timing linkability** — correlation between a deposit and a later action by time.
- **Relayer metadata** — who submits the action transaction and patterns in that.
- **Recipient/target metadata** — the action still reveals its target on-chain.
- **Event metadata** — emitted events expose action-time fields (amount, target, slot).
- **RPC / submission metadata** — network-level observation of who submits what, when.
- **Candidate-set metadata** — small or fragmented anonymity sets remain weak even with
  delayed binding.

The full enumeration lives in [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md);
how these are reported lives in [`PRIVACY_DIAGNOSTIC_MODEL.md`](PRIVACY_DIAGNOSTIC_MODEL.md).

> Delaying the *binding* is not the same as hiding the *action*. Proof privacy is not
> action privacy.

---

## Non-goals

- Not a router and not a registry. Binding is enforced per adapter by that adapter's
  intent-hash schema, not by a generic dispatcher.
- Not a change to `WITHDRAW_SOL_V1`.
- Not an anonymity guarantee.

---

## Required tests (for any future adapter, not now)

- Assert the generic note leaf preimage contains no adapter id and no action params.
- Assert action-time intent-hash binding is enforced on-chain (negative tests for
  substituted target/relayer/amount).
- Assert that a single generic note can satisfy more than one compatible adapter's
  membership check (candidate-set sharing), where such adapters exist.

---

## Open questions

- Should there be an explicit, documented allowlist of which adapters are compatible
  with the generic note family, to prevent accidental fragmentation?
- For adapters that must embed data in the leaf, can the distinguishable note family be
  padded or batched to limit candidate-set shrinkage?
- How should delayed binding interact with future multi-asset notes?
