// PSR-1 Lite V1 — THE ONE PRODUCTION H_FOLD KERNEL.
//
// B04-CP1. Every PSR-1 Lite V1 object in production is built from this call and no
// other. A second H_FOLD implementation, a per-role crypto kernel, or a role-specific
// direct call to the Poseidon primitive that bypasses this module would each be a
// divergence door, so none exists.
//
// The permutation itself is NOT reimplemented here: this module wraps the existing
// production primitive in ../zk_indexer/poseidon. No Hades parameter table and no
// parameter generator is copied into lib/. What the PSR-typed layer adds is exactly
// what the primitive does not carry: the canonical-Fr gate, the EC-23 width
// whitelist, and the tag-at-external-input-0 rule.
//
// FROZEN BEHAVIOUR
//   state  = [ 0 , tag , children... ]   capacity FIXED at zero, tag at external
//                                        input 0, children in the role's frozen order
//   result = state[0] after the final permutation
//   t      = children.length + 2         whitelist { 4, 5, 6, 7, 9, 10 }
//   Every input — the tag and every child — is gated through ./fr: a value at or
//   above p is REJECTED and is NEVER REDUCED.
//
// NO CONSTRUCTION DOORS.
//   `hFold` takes (tag, children) and nothing else. There is no requested width, no
//   padding-to-a-wider-width entry point, no tag relocation, no non-zero capacity, no
//   multi-output squeeze, no iterative folding for width reuse, no alternate Poseidon
//   implementation and no transposed MDS. The natural width is determined ONLY by
//   children.length + 2, and an ordinary call whose own child count yields a
//   whitelisted width is not a door: hFold(9n, [1n,2n,3n,4n,5n,0n,0n]) is a legal
//   seven-child call at natural width 9, and its two zero children are ordinary Fr
//   values.
//
// READINESS IS NOT PROTOCOL STATE.
//   Calling `hFold` before `initPsr1HFold` is a programming error: it throws, it mints
//   no refusal identity, it has no clause meaning, and it cannot influence the result
//   of any correctly initialized computation. Readiness is not an input to the digest.

import { PSR1_V1_REQUIRED_WIDTHS } from "./constants";
import { assertCanonicalFr } from "./fr";
import { initPoseidon, poseidonHash } from "../zk_indexer/poseidon";

/**
 * Prepare the production Poseidon primitive. Idempotent, and must be awaited once
 * per process before the first `hFold` call. This module keeps no readiness state of
 * its own — there is one primitive and one place that initializes it.
 */
export async function initPsr1HFold(): Promise<void> {
  await initPoseidon();
}

/**
 * `H_FOLD(tag, children...)` — the one call every PSR-1 Lite V1 object is built from.
 *
 * The role tag is an ORDINARY EXTERNAL Fr INPUT at external input 0. It is not a
 * capacity value, not a library "domain tag" and not a parameter of the permutation:
 * the role tag at external input 0 is the only domain-separation channel in V1.
 */
export function hFold(tag: bigint, children: readonly bigint[]): bigint {
  // The natural state width, and the only width this call can ever be evaluated at.
  const t = children.length + 2;

  // Refuse an unsupported natural width BEFORE anything could adapt it. There is no
  // padding fallback: a width outside the EC-23 table is out of profile scope, not a
  // shape to be fitted to a neighbouring parameter set.
  if (!PSR1_V1_REQUIRED_WIDTHS.includes(t))
    throw new Error(
      `hFold: natural state width t=${t} is not in the PSR-1 Lite V1 width ` +
        `whitelist {${PSR1_V1_REQUIRED_WIDTHS.join(
          ","
        )}}; padding a call to a ` +
        `different width is FORBIDDEN`
    );

  assertCanonicalFr(tag, "hFold: role tag");
  children.forEach((c, i) => assertCanonicalFr(c, `hFold: child ${i}`));

  // poseidonHash builds the state [0, tag, ...children] — capacity zero, single
  // output state[0] — which is exactly t = children.length + 2.
  return poseidonHash([tag, ...children]);
}
