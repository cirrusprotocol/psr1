# Hidden Exit Commitment (M1.x, future pattern)

> Devnet-alpha only. Unaudited. This describes a **future, optional** adapter pattern.
> It is **not implemented**, must not be implemented now, and does not modify
> `WITHDRAW_SOL_V1`. It delays one disclosure surface; it is not anonymity and makes no
> mainnet or compliance claim.

---

## Status and scope

- **Status:** future design pattern (M1.x). Not built. No code, circuit, or test
  accompanies this document.
- **Scope:** describes a commit-now / reveal-later pattern for an action's target, as a
  possible *additive* future adapter under [`ADAPTER_MODEL.md`](ADAPTER_MODEL.md).
- **Hard constraints:** does not modify `WITHDRAW_SOL_V1`; does not introduce a generic
  adapter router; does not replace `intent_hash` or `global_nullifier`.

---

## The idea

```text
bind the target early
reveal it later
prove the reveal matches the commitment
```

Instead of disclosing the action's target at the moment of the action, a hidden-exit
adapter would:

1. **Bind the target early** — commit to the target inside a hidden-exit commitment
   (e.g. `Poseidon(domain_tag, target, blinding)`), without revealing the target.
2. **Reveal it later** — at a separate, later step, disclose the target.
3. **Prove the reveal matches the commitment** — a proof shows the revealed target is
   exactly the one previously committed (same `target`, same `blinding`), so the early
   commitment and the later reveal are bound together without the target being visible
   in between.

The blinding factor and the target preimage are **private witness** and must never be
logged, persisted, or emitted. This document contains no such value.

---

## What it does and does not provide

### Delays one surface
- It moves the **target/recipient disclosure** from action time to a later reveal time.
  For the interval between commit and reveal, the target is not directly published.

### Does **not** provide
- **Permanent target privacy.** The target is revealed by construction at the reveal
  step. Hidden exit *delays* disclosure; it does not prevent it.
- It does **not replace `intent_hash`.** The action still needs an intent hash binding
  its concrete parameters and accounts, recomputed on-chain. Hidden exit is layered on
  top of, not instead of, the invariant.
- It does **not replace `global_nullifier`.** Double-action protection still comes from
  the shared global nullifier. A note is still consumed exactly once.
- It does **not solve** timing linkability, relayer metadata, RPC/submission metadata,
  account-list metadata, recipient reuse, or event metadata. See
  [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md). In particular, the commit step,
  the reveal step, and their timing are themselves observable and linkable.

> Delaying *when* the target is revealed is not the same as hiding it. Proof privacy is
> not action privacy.

---

## Anonymity-set impact

A hidden-exit note may be **distinguishable** from a generic note (different leaf
preimage / different note family), which creates a separate, smaller candidate set — see
[`DELAYED_ADAPTER_BINDING.md`](DELAYED_ADAPTER_BINDING.md) and adapter compatibility in
[`ADAPTER_MODEL.md`](ADAPTER_MODEL.md).

- If hidden-exit notes are distinguishable on-chain, they only mix with each other, not
  with the generic population. This can **reduce the effective anonymity set**.
- The two-step (commit, then reveal) shape is itself a fingerprint and can cluster
  hidden-exit users together.
- Net effect on privacy is **not assumed positive**. The pattern must be evaluated
  against candidate-set fragmentation before it is ever built.

---

## Event policy (if ever built)

- Events MUST NOT contain the target preimage or the blinding factor before reveal, and
  MUST NOT contain any witness data at any step.
- A commit event would reveal that *a* hidden-exit commitment exists (and its slot); a
  reveal event would reveal the target. Both are action-time metadata surfaces and must
  be listed in the privacy surface review for the adapter.
- The shared `global_nullifier` consumption event is still emitted, as for any adapter.

---

## Diagnostic requirements (if ever built)

Per [`PRIVACY_DIAGNOSTIC_MODEL.md`](PRIVACY_DIAGNOSTIC_MODEL.md):

- A hidden-exit diagnostic must report `CANDIDATE_SET` and `ADAPTER_FREQUENCY` with the
  fragmentation caveat (hidden-exit notes may mix only with each other).
- `TIMING_LINKABILITY` must cover the commit→reveal interval, not just deposit→action.
- `RECIPIENT_OR_TARGET` applies once the target is revealed.
- Any topic without data is reported `UNKNOWN`, never a pass. The pattern must never be
  reported as providing target privacy.

---

## Failure modes

- **Distinguishable note family** → shrunken candidate set; possibly worse privacy than
  the generic path.
- **Reveal-time deanonymization** → target is public after reveal; reuse or known-identity
  targets defeat the delay entirely.
- **Commit/reveal timing correlation** → the gap and ordering link the two steps and the
  user across them.
- **Blinding mishandling** → if the blinding is weak, reused, or leaked, the early
  commitment can be brute-forced or linked to the target before reveal.
- **Operator/relayer metadata** → unchanged from the generic surfaces; hidden exit adds
  no protection here.

---

## Implementation staging (not now)

1. Design review of the note family and candidate-set impact (must justify any
   distinguishable note family).
2. Circuit + locked public-input order + intent-hash schema as a **new adapter id**
   (never an edit to `WITHDRAW_SOL_V1`).
3. On-chain commit and reveal handlers with independent recomputation/verification.
4. Diagnostics extended per the requirements above.
5. Privacy-surface sign-off before any devnet exposure.

No step begins without an explicit follow-up task. This document does not authorize any
of it.

---

## Required tests (for the future adapter, not now)

- Reveal proof rejects any target that does not match the prior commitment.
- Commitment and events never expose the target preimage or blinding before reveal.
- Global nullifier still enforces single consumption across the commit/reveal lifecycle.
- Negative tests: mismatched blinding, replayed commitment, substituted target.
- Candidate-set / fragmentation diagnostic emits the correct caveats (and `UNKNOWN` when
  data is absent).

---

## Open questions

- Can hidden-exit notes be made indistinguishable from generic notes, or is a separate
  candidate set unavoidable?
- What minimum population is required before the commit/reveal shape stops being a
  per-user fingerprint?
- How should the commit→reveal interval be chosen to limit timing correlation without
  harming usability?
- Does hidden exit interact safely with the shared root domain, or does it require its
  own — and if so, at what fragmentation cost?
