# Privacy Diagnostic Model (M1.x)

> Devnet-alpha only. Unaudited. Diagnostics **report surfaces; they do not certify
> privacy**. A clean report is not anonymity, not safety, and not a mainnet or
> compliance statement. Missing data is reported as `UNKNOWN`, never as a pass.

---

## Status and scope

- **Status:** design foundation (M1.x). Generalizes the existing read-only diagnostic
  tooling described in [`DIAGNOSTIC_LAYER_SCOPE.md`](DIAGNOSTIC_LAYER_SCOPE.md) into a
  model future adapters share.
- **Scope:** how Cirrus reports the surfaces enumerated in
  [`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md) — conservatively, deterministically,
  and without ever claiming privacy.
- **Out of scope:** code, new adapters, scoring/aggregation, automation, monitoring.

---

## Core stance

Diagnostics describe **observable conditions**. They never issue a privacy verdict.

- A diagnostic reports *what a surface looks like*, not *whether the action is private*.
- Diagnostics are read-only and offline-first: no signing, no keypairs, no transactions,
  no proof/witness generation, no reading of secrets or note files.
- Diagnostics are **conservative**: when in doubt, escalate or mark `UNKNOWN`. They
  never round missing or ambiguous data up to "fine."

---

## Finding levels

```text
CRITICAL   An observed condition that is very likely to deanonymize or directly
           undermine the action. Stop and reconsider.
HIGH       An observed condition that strongly weakens privacy.
ELEVATED   An observed condition that measurably weakens privacy or warrants caution.
OBSERVED   A surface is present and was measured; reported as context, not alarm.
UNKNOWN    The data needed to assess this surface was missing, unreadable, or out of
           scope. NOT a pass.
```

Ordering for display/aggregation: `CRITICAL > HIGH > ELEVATED > OBSERVED > UNKNOWN`.

> The existing devnet-alpha tool
> (`scripts/ops/shared_pool_privacy_diagnostics.ts`) currently emits a narrower
> `info | warning | high` severity set. This model is the forward target; it adds
> `CRITICAL`, `ELEVATED`, `OBSERVED`, and the mandatory `UNKNOWN`. Existing behavior is
> unchanged by this document.

### The `UNKNOWN` rule (mandatory)

If the inputs required to evaluate a topic are absent, partial, malformed, or outside
what the diagnostic can observe, the topic MUST be reported as `UNKNOWN`.

- `UNKNOWN` MUST NOT be downgraded to `private`, `anonymous`, `acceptable`, `safe`,
  `ok`, or `pass`.
- Absence of evidence is not evidence of privacy. A topic with no data is unassessed,
  not clean.

---

## Diagnostic topics

Each topic maps to one or more surfaces in
[`PRIVACY_SURFACE_MODEL.md`](PRIVACY_SURFACE_MODEL.md).

```text
CANDIDATE_SET            Size/shape of the plausible note set for an action.
ROOT_FRESHNESS           Which root was chosen; new-root thinness; stale/edge selection.
TIMING_LINKABILITY       Deposit→action timing, bursts, clustering, slot proximity.
PARAMETER_FINGERPRINT    Uncommon amount/fee/param combinations that stand out.
RECIPIENT_OR_TARGET      Target reuse or association with a known identity.
RELAYER_SUBMISSION       Relayer concentration / rare relayer selection.
EVENT_METADATA           Action-time fields published via events.
SNAPSHOT_HYGIENE         Indexer snapshot leaf count, selected leaf position, root match.
ADAPTER_FREQUENCY        Rarity of the adapter/action shape; per-adapter distinguishability.
CLAIM_METADATA           (Future) claim-adapter action existence/target; no raw identifiers.
INFRASTRUCTURE_METADATA  RPC/submission/network observation outside the chain and proof.
```

Notes:
- `SNAPSHOT_HYGIENE`, `CANDIDATE_SET`, `TIMING_LINKABILITY`, `PARAMETER_FINGERPRINT`,
  `RECIPIENT_OR_TARGET`, and `RELAYER_SUBMISSION` already have partial coverage in the
  current devnet-alpha tooling.
- `CLAIM_METADATA` is a placeholder for a future claim-style adapter that does not exist
  yet; it must never surface raw user id, email, resource id, receipt id, route, or
  issuer metadata — only the conservative existence/target observation.
- `INFRASTRUCTURE_METADATA` is largely off-chain; a chain/snapshot-only diagnostic will
  usually report it `UNKNOWN`, which is correct (not a pass).

---

## Data source model

A diagnostic declares its inputs and stays within them.

| Source | Examples | Constraints |
|---|---|---|
| Local snapshot/file | indexer snapshot JSON, selected leaf index, chosen root | Read-only; the only file read; contains no secrets. |
| Public on-chain state | allowed roots, config, pool, nullifier markers, leaf count | Read-only RPC; no signing, no send. |
| Operator-supplied context | denomination, fee, target, relayer (for what-if checks) | Treated as parameters, never persisted. |
| Out-of-scope | RPC/IP/network telemetry, witness, secrets, keypairs | Not collected. Topics depending on these report `UNKNOWN`. |

Determinism: given the same declared inputs, a diagnostic MUST produce the same report.

What diagnostics MUST NOT read or emit: note secrets, nullifier preimages, Merkle paths,
witness data, keypairs/seed phrases, proof or public-input files, or any private local
path. None of these appear in reports.

---

## Diagnostic output policy

- Reports are **non-blocking signals**, not gates. The decision to proceed is always the
  operator's. (Guarded mutation tools are separate and require explicit confirmation —
  see [`DIAGNOSTIC_LAYER_SCOPE.md`](DIAGNOSTIC_LAYER_SCOPE.md).)
- Every report includes an explicit overall caveat: *a clean report is not a privacy
  guarantee.*
- No score. Findings are listed per topic with a level; they are not summed into a
  single number or grade.
- Each finding states the **observed condition** and the **surface** it maps to, not a
  verdict about the user's safety.
- Unassessed topics appear explicitly as `UNKNOWN` — they are never omitted to imply
  everything is fine.

---

## Example report shape

Illustrative only (not real data; values are placeholders):

```json
{
  "adapter_id": "WITHDRAW_SOL_V1",
  "overall_caveat": "Devnet-alpha, unaudited. This report describes observable surfaces. It is not a privacy guarantee.",
  "findings": [
    { "topic": "CANDIDATE_SET",         "level": "ELEVATED", "observation": "Plausible note set is small for the selected root." },
    { "topic": "ROOT_FRESHNESS",        "level": "OBSERVED", "observation": "Selected root is the current allowed root." },
    { "topic": "TIMING_LINKABILITY",    "level": "UNKNOWN",  "observation": "Deposit time not provided; cannot assess deposit-to-action timing." },
    { "topic": "PARAMETER_FINGERPRINT", "level": "OBSERVED", "observation": "Amount matches a standard denomination bucket." },
    { "topic": "RECIPIENT_OR_TARGET",   "level": "UNKNOWN",  "observation": "No target supplied for this check." },
    { "topic": "RELAYER_SUBMISSION",    "level": "UNKNOWN",  "observation": "No relayer supplied for this check." },
    { "topic": "EVENT_METADATA",        "level": "OBSERVED", "observation": "Action will publish amount, fee, target, relayer, slot via events." },
    { "topic": "SNAPSHOT_HYGIENE",      "level": "HIGH",     "observation": "Selected leaf is the latest leaf in a small snapshot." },
    { "topic": "ADAPTER_FREQUENCY",     "level": "UNKNOWN",  "observation": "Cross-adapter frequency data not in scope of this diagnostic." },
    { "topic": "CLAIM_METADATA",        "level": "UNKNOWN",  "observation": "No claim adapter present." },
    { "topic": "INFRASTRUCTURE_METADATA","level": "UNKNOWN", "observation": "Network/RPC observation is out of scope; not assessed." }
  ]
}
```

Note that every topic is present and that missing data is `UNKNOWN`, never a pass.

---

## Required tests (for any future diagnostic, not now)

- Missing/partial/malformed input for a topic yields `UNKNOWN`, never a positive verdict.
- A diagnostic never reads secrets, keypairs, witness, proof, or private paths
  (asserted by injected/mocked inputs; no live RPC needed).
- Determinism: identical inputs produce identical reports.
- Output contains no banned vocabulary for unassessed topics (`private`, `anonymous`,
  `acceptable`, `safe`, `pass`) where data is absent.
- Every topic in the requested set appears in the report (none silently dropped).
- The overall caveat string is always present.

---

## Non-goals

- Not a privacy score, grade, or anonymity-set certificate.
- Not automation, monitoring, alerting, or telemetry.
- Not an audit.
- Not a gate on actions; operator judgment is required.
- Not a change to `WITHDRAW_SOL_V1` or to existing diagnostic tools.
