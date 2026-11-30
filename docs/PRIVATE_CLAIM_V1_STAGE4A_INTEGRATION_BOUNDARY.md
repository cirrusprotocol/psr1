# PRIVATE_CLAIM_V1 Stage 4A — integration boundary package

> Devnet-alpha only. Unaudited. This document **locks the future
> PRIVATE_CLAIM_V1 handler/verifier interface before any on-chain
> implementation exists**. It implements no handler, instruction, account
> context, IDL, event, or verifier; commits no verifying key; and generates no
> proving artifact. The handler interface described here is a **candidate**,
> not a commitment to build — Implementation Plan Stages 4–5 remain separately
> gated. It makes no claim of full anonymity, production readiness, or any
> legal, compliance, regulatory, identity, or entitlement guarantee.
> `WITHDRAW_SOL_V1` remains a frozen reference adapter.

## Status and scope

- **Status:** Stage 4A boundary lock — documentation plus source-level
  TypeScript boundary helpers and tests. Off-chain only.
- **What this stage adds:** this document,
  `lib/zk_prover/private_claim_interface.ts` (the boundary module), and
  `tests/zk_private_claim_interface.ts` (the boundary tests).
- **What this stage does NOT do:** no `programs/` change, no `circuits/`
  change, no verifying-key commit, no trusted setup, no proof generation, no
  IDL, no deployment, no `WITHDRAW_SOL_V1` change, no `package.json` change.

## Baseline

```text
branch = feat/private-claim-v1-integration-boundary
HEAD   = e926889 docs: add PRIVATE_CLAIM_V1 Stage 3C proof verifier rehearsal
```

Completed foundation: hash parity (Stage 1B), source-only circuit (2B/2C),
input builder (Stage 2/3), builder → witness rehearsal (3A), verifier/zkey
export discipline plan (3B), and the scratch-only Groth16 prove/verify
rehearsal (3C) — including a tampered-public-signal rejection.

## 1. Public proof inputs (locked)

Exactly three, in a locked order that is part of the adapter id:

```text
public[0] = claim_root
public[1] = claim_nullifier
public[2] = claim_intent_hash

nPublic = 3, verifying-key IC.length = 4 (nPublic + 1 constant term)
```

Verified through real compilation and proof in Stages 2C / 3A / 3C
(witness indices 1–3 map to the three signals in this order; a Groth16 proof
verified `OK!` against exactly this vector and was rejected when
`claim_intent_hash` was tampered). Changing the order or count defines a
**different adapter** and invalidates all claim proofs and verifying keys —
it is a hard stop, not a migration.

Meaning of each input:

- **`claim_root`** — the accepted-root role: a root of the existing shared
  note tree, validated on-chain against the existing allowed-roots mechanism.
  No new tree, root domain, or governance.
- **`claim_nullifier`** — `GLOBAL_NULLIFIER_V1`:
  `Poseidon(TAG_NULLIFIER, note_secret)`. The same protocol-wide nullifier
  domain `WITHDRAW_SOL_V1` consumes; a note is consumable once, by exactly one
  adapter (single global consumption; sacrificial-note consequence per the
  implementation decisions).
- **`claim_intent_hash`** — the adapter-specific intent hash:
  `Poseidon(DOMAIN_CLAIM_INTENT_V1, claim_action_context_hash,
  claim_context_commitment)`. `DOMAIN_CLAIM_INTENT_V1 = 8` encodes the adapter
  id, domain-separating claims from every `WITHDRAW_SOL_V1` value.

## 2. Where `claim_context_commitment` sits

| Surface | Placement |
|---|---|
| Circuit | **Derived inside the circuit** from the four private context preimages (`claim_domain_commitment`, `verifier_context_commitment`, `request_metadata_commitment`, `claim_blinding`) via `Poseidon(DOMAIN_CLAIM_CONTEXT_V1, …)` |
| Circuit public signals | **Absent.** It is folded into `claim_intent_hash`; it is never a fourth public signal |
| Builder circom input | **Absent.** Not an input key of `buildPrivateClaimV1CircomInput` (only its preimages are private inputs) |
| Future handler | **Candidate opaque instruction argument.** The handler folds it into the recomputed `claim_intent_hash` and compares against the proof's public input (recompute-and-compare) |
| Secrecy | **Not a secret.** Once used it is published (instruction data / event). Its preimages and `claim_blinding` are the private material, never the commitment itself |
| Semantics | **Not claim truth, identity, entitlement, or privacy.** It is an opaque binding value; interpreting a claim is an off-chain contract outside this adapter |

It is also a **stable per-claim value once published** — a linkability
surface, not a hiding guarantee (hiding depends on preimage entropy, primarily
`claim_blinding`).

## 3. Candidate future handler interface (documented only — NOT implemented)

Candidate argument set (mirrored source-level by
`PrivateClaimV1HandlerBoundaryCandidate` /
`buildPrivateClaimV1HandlerBoundaryCandidate`):

```text
proof bytes                     opaque Groth16 proof (encoding deferred to the verifier stage)
claim_root                      public input [0]
claim_nullifier                 public input [1]
claim_intent_hash               public input [2] — DERIVED, never independently caller-pinned
claim_context_commitment        opaque commitment argument (single field element)
expiry_slot                     action-context field, bound into claim_action_context_hash
circuit_version                 must equal CLAIM_CIRCUIT_VERSION = 1
```

Deliberately absent from the argument set:

- `chain_id` — read from `config` on-chain, never a caller argument.
- `program_id`, `config_pda`, `submitter` — taken from the real accounts in
  the instruction context, never caller-supplied scalars.
- `recipient`, `relayer`, `fee`, settlement amount, `pool_pda`, any pool
  mutation — **a claim moves nothing**.

Candidate accounts context (per the implementation plan, Stage 5): `config`
(read-only), the shared nullifier-marker PDA (init), `submitter`
(signer/fee-payer), `system_program`. **No pool account exists in the claim
context at all.**

## 4. Future on-chain checks (documented only — NOT implemented)

The future handler must, in order:

1. Assert the protocol is not paused; assert
   `circuit_version == CLAIM_CIRCUIT_VERSION`.
2. Assert `claim_root`, `claim_nullifier`, `claim_context_commitment` are
   canonical field elements; assert `claim_root` is in the existing
   allowed-roots set.
3. Assert `claim_nullifier` has not already been consumed (existing shared
   nullifier-marker keyspace).
4. **Recompute** `claim_action_context_hash` from the real accounts
   (`program_id`, `config_pda`, `submitter`) + `config.chain_id` +
   `expiry_slot` + `circuit_version` — `Poseidon(DOMAIN_CLAIM_ACTION_V1, …)`,
   ten inputs, **no pool_pda**.
5. **Recompute** `claim_intent_hash = Poseidon(DOMAIN_CLAIM_INTENT_V1,
   claim_action_context_hash, claim_context_commitment)` and assert it equals
   the proof's public input — else invalid proof.
6. Verify the Groth16 proof against exactly
   `[claim_root, claim_nullifier, claim_intent_hash]` with the (future,
   separately-gated) PRIVATE_CLAIM_V1 verifying key.
7. Consume the global nullifier **if and only if** the claim action is
   accepted (marker init is the write; a second consumption by claim or
   withdraw fails).
8. Emit/record the claim action if a later handler stage chooses to
   (existing `NullifierConsumed` + a claim event with opaque/public fields
   only).
9. Perform **no SOL/token settlement**, **no pool debit/credit**, **no
   recipient transfer** — the marker rent paid by the submitter is the only
   value movement in the transaction, and it is not a settlement.

`buildPrivateClaimV1HandlerBoundaryCandidate` rehearses check 5 off-chain
today: the boundary's `claim_intent_hash` is always derived from
`claim_action_context_hash` + `claim_context_commitment` via the same
`computeClaimIntentHash` helper the parity tests pin, so a boundary whose
intent hash disagrees with its commitment cannot be constructed.

## 5. What must never appear in PRIVATE_CLAIM_V1

Forbidden in any input, output, event, or handler-argument surface
(`PRIVATE_CLAIM_V1_FORBIDDEN_FIELDS`, enforced recursively by
`assertPrivateClaimV1NoSettlementFields` with canonicalized key matching that
catches snake_case, camelCase, case, and suffix variants):

```text
pool_pda, poolPda, recipient, recipient_lo, recipient_hi,
relayer, relayer_lo, relayer_hi, fee, settlement, settlement_amount,
amount, pool_mutation, withdraw, withdraw_sol
```

Also never present anywhere on-chain, in events, logs, or committed files:
raw user id, email, resource id, receipt id, API route, issuer metadata,
claim secret, claim blinding, Merkle path, raw claim domain / verifier
context / request metadata (committed, never raw).

## 6. How PRIVATE_CLAIM_V1 differs from WITHDRAW_SOL_V1

| Surface | WITHDRAW_SOL_V1 (frozen) | PRIVATE_CLAIM_V1 |
|---|---|---|
| Public inputs | `[root, nullifier_hash, tx_hash]` | `[claim_root, claim_nullifier, claim_intent_hash]` |
| Intent schema | `tx_hash = Poseidon(TAG_TX=4, pubkeys_hash, denomination, fee, chain_id, expiry_slot, circuit_version)` | `claim_intent_hash = Poseidon(DOMAIN_CLAIM_INTENT_V1=8, claim_action_context_hash, claim_context_commitment)` |
| Account hash | `pubkeys_hash`: Poseidon(11) over `TAG_TX_INNER=5` + program, **pool**, config, **recipient**, **relayer** halves | `claim_action_context_hash`: Poseidon(10) over `DOMAIN_CLAIM_ACTION_V1=6` + program, config, **submitter** halves — no pool_pda |
| Settlement | Moves SOL: pool debit, recipient credit, relayer fee | **Moves nothing.** No settlement, no pool account, no recipient, no relayer, no fee |
| denomination | Bound into `tx_hash` (value semantics) | Note-internal only (membership); **not** bound into the intent hash |
| Opaque context | none | `claim_context_commitment` (internal to circuit; candidate opaque handler argument) |
| On-chain writes | nullifier marker + settlement transfers | nullifier marker + events only |
| Nullifier | `GLOBAL_NULLIFIER_V1` (shared) | `GLOBAL_NULLIFIER_V1` (same domain — single global consumption across both adapters) |
| Domain tags | 1–5 | 1–3 shared (note/tree), 6/7/8 claim-specific — disjoint from 4/5 |

`WITHDRAW_SOL_V1` stays frozen: its circuit, verifying key, public-input
order, handler, events, and TS helpers are not modified, imported into the
claim surface, or generalized. The claim adapter is additive; it replaces
nothing.

## 7. What enforces the boundary now

- **`tests/zk_private_claim_interface.ts`** (Stage 4A, 17 tests): locked
  count/order; verifier public inputs equal the real builder's
  `publicSignals`; Stage 1B `claim_intent_hash` vector reproduced;
  `claim_nullifier` = GLOBAL_NULLIFIER_V1; claim-side snarkjs `public.json`
  normalizer positive/negative cases; boundary candidate binding (changing the
  opaque commitment changes the derived intent hash); exact unique key sets;
  no `chain_id` argument; opaque commitment never a public signal;
  `circuit_version` pin; canonical/hex rejections; every forbidden field
  (including camelCase/suffix/case variants) rejected at top level, nested,
  and in arrays; the real builder input passes the scan.
- **`tests/zk_private_claim_input.ts`** (13 tests): builder-level locked
  order, GLOBAL_NULLIFIER_V1, Stage 1B vectors, internal-only
  `claim_context_commitment`, exact 20-key circom input set, forbidden
  settlement fields absent, membership-consistency rejections.
- **`tests/zk_claim_intent_parity.ts`** (18 tests): TS↔Rust parity vectors,
  domain-tag disjointness, negative vectors, withdraw/claim domain separation.
- **Circuit-level evidence** (Stages 2C/3A/3C): R1CS shape 3 public / 55
  private (no pool halves), `WITNESS IS CORRECT`, proof verified `OK!`,
  tampered public signal rejected.

## 8. Privacy boundary (mandatory framing)

- A valid witness does not imply privacy. A verifying proof does not imply
  privacy. A verifier key does not imply privacy.
- A valid PRIVATE_CLAIM_V1 proof only demonstrates satisfaction of the
  circuit constraints for the declared public inputs. It does **not** imply
  claim truth, user entitlement, identity correctness, or safe metadata.
- Privacy surfaces remain open and `requires review`: candidate-set size and
  per-bucket structure, deposit→claim timing, adapter rarity at low volume,
  claim-context (opaque-commitment) linkability, submitter/fee-payer/RPC
  metadata, and operational metadata.

## 9. Stop conditions and next milestone

Hard stops (unchanged from Stage 3B §8): public-input drift or
`nPublic ≠ 3` / `IC.length ≠ 4`; undocumented circuit-shape drift; any
proving artifact in `git status`; any `package.json` / `package-lock.json`
change; any `WITHDRAW_SOL_V1` coupling; any forbidden settlement field
appearing anywhere in the claim surface. Additionally for Stage 4A+: any
handler-argument surface that adds `chain_id` as a caller argument, makes
`claim_context_commitment` a public signal, or lets a caller pin a
`claim_intent_hash` that was not derived from its commitment.

Suggested next milestone (requires explicit authorization; nothing here
begins it): **Stage 4B — verifying-key export / transcription review
procedure** per the Stage 3B plan (field-by-field VK review from a freshly
re-run ceremony, `IC.length == 4` self-check, public-order mapping,
per-artifact reviewer approval), followed — separately gated — by the Stage 5
handler implementation against the interface locked here.
