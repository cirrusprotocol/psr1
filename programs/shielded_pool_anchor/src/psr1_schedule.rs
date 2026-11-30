//! PSR-1 Lite V1 `N_t` and the consumed/successor ordering boundary — Rust
//! layer A (B05).
//!
//! Pure schedule normalization only. Not reachable from any instruction handler.
//!
//! `N_t` is a TOTAL function: `REJECT` is a defined result on every input, never
//! a panic and never an implementation-chosen fallback. It has EXACTLY TWO
//! refusals — STEP 1 wrap and STEP 6 capacity — and there is no third.
//!
//! WHAT THIS MODULE DELIBERATELY DOES NOT DO. It does not evaluate C5, does not
//! check `T_SCHED_MAX` (C2's), does not impose any canonical-Fr bound on a
//! schedule integer, does not truncate or saturate a retained future delta, and
//! does not verify STAGE 0/1 or derive a commitment or nullifier. It DOES NOT
//! IMPORT `crate::psr1_validity`, and that module does not import this one: the
//! EB-2 boundary between `N_t` (STAGE 2) and every semantic predicate (STAGE 3)
//! stays visible in the code, not merely in prose.
//!
//! Retained future values are unbounded on the admitted domain, so every value
//! here is a `Nat`. An implementation overflow is impossible by construction
//! rather than mapped onto MERGE-CAP, C5 or a canonicality verdict.
#![allow(dead_code)]

use crate::psr1_fr::{v_max_nat, Nat};

/// `K = 2`, the frozen slot capacity. Taken from the identity registry rather
/// than re-declared, so no second source for the numeral exists in the crate.
pub(crate) const PSR1_V1_K: usize = crate::psr1_identity::PSR1_LITE_V1_K as usize;

/// One proposed contribution. The list is arbitrary and finite; it is neither
/// pre-sorted nor pre-coalesced by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Contribution {
    pub(crate) tau: Nat,
    pub(crate) delta: Nat,
}

/// One slot of a canonical schedule. A padded slot is the literal pair `(0, 0)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KnotSlot {
    pub(crate) tau: Nat,
    pub(crate) delta: Nat,
}

impl KnotSlot {
    pub(crate) fn pad() -> Self {
        KnotSlot {
            tau: Nat::zero(),
            delta: Nat::zero(),
        }
    }
}

/// The success arm, carrying the normalized base and EXACTLY `K` ordered slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScheduleSuccess {
    pub(crate) g0_prime: Nat,
    pub(crate) slots: [KnotSlot; PSR1_V1_K],
}

/// The two frozen refusal identities, and no others.
///
/// A refusal carries NO FIELDS: no partial `g0`, no partial slots, no `m`, no
/// recovered remainder. A refusal is not a partially successful normalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScheduleRefusal {
    /// STEP 1 — the mature fold exceeded `V_MAX`.
    NtStep1Wrap,
    /// STEP 6 — more than `K` distinct positive future knots survived.
    NtStep6MergeCap,
}

impl ScheduleRefusal {
    pub(crate) fn outcome_name(&self) -> &'static str {
        match self {
            ScheduleRefusal::NtStep1Wrap => "N_T_STEP1_WRAP",
            ScheduleRefusal::NtStep6MergeCap => "N_T_STEP6_MERGE_CAP",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScheduleResult {
    Success(ScheduleSuccess),
    Refused(ScheduleRefusal),
}

/// A consumed opening's face: the base value and its `K` slots as they stand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConsumedOpeningK2 {
    pub(crate) g0: Nat,
    pub(crate) slots: [KnotSlot; PSR1_V1_K],
}

/// A proposed successor construction: ITS OWN base and ITS OWN contributions.
/// Nothing here is silently derived from the consumed result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProposedSuccessorConstruction {
    pub(crate) g0: Nat,
    pub(crate) contributions: Vec<Contribution>,
}

/// The two-arm integration result.
///
/// `successor_stage` is STRUCTURALLY ABSENT from the refusal arm — it is not an
/// `Option` set to `None`, it is not a field at all — so a consumed refusal
/// cannot carry a successor result in any shape. The arm discriminator is a
/// statement about WHICH STAGES RAN and mints no new refusal identity: the
/// nested `ScheduleRefusal` remains the only semantic refusal there is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConsumedSuccessorStageResult {
    ConsumedStageRefused {
        consumed_stage: ScheduleRefusal,
    },
    BothStagesEvaluated {
        consumed_stage: ScheduleSuccess,
        successor_stage: ScheduleResult,
    },
}

// ---------------------------------------------------------------------------
// The single private `N_t` kernel — seven named steps, no reordering permitted
// ---------------------------------------------------------------------------

/// `N_t : (proposed base, proposed contributions, slot t) -> canonical schedule
/// | REJECT`.
///
/// The seven steps below are the frozen sentence decomposed. Each is written as
/// its own step even where its effect is invisible, so that no implementation is
/// free to choose an order the manifest fixed:
///
///   * STEP 1 BEFORE STEP 2 is material — an increment at `tau <= t` is mature
///     and belongs in `g0'`, never in a retained knot.
///   * STEP 3 BEFORE STEP 5 is immaterial to the result and is fixed anyway.
///   * STEP 3 BEFORE STEP 6 is material — simultaneity consumes ONE unit of
///     capacity, never two, so coalescing precedes the capacity test.
///   * STEP 4 is retained as a separate step even though STEP 2's `delta > 0`
///     filter leaves it no nonzero effect on the admitted domain.
fn n_t_kernel(g0: &Nat, contributions: &[Contribution], t: &Nat) -> ScheduleResult {
    // STEP 1 — MATURE FOLD. Every contribution at or before `t` is absorbed.
    // The accumulation is exact and unbounded, so the "wide check" IS the single
    // explicit comparison below; there is no machine wrap to observe.
    let mut g0_prime = g0.clone();
    for c in contributions {
        if c.tau <= *t {
            g0_prime = g0_prime.add(&c.delta);
        }
    }
    if g0_prime > v_max_nat() {
        return ScheduleResult::Refused(ScheduleRefusal::NtStep1Wrap);
    }

    // STEP 2 — FUTURE RETENTION. Strictly future AND strictly positive.
    let mut retained: Vec<Contribution> = Vec::new();
    for c in contributions {
        if c.tau > *t && !c.delta.is_zero() {
            retained.push(c.clone());
        }
    }

    // STEP 3 — COALESCE. Group by EQUAL tau and sum the deltas by exact
    // addition. Never an approximation, never a cap.
    let mut coalesced: Vec<Contribution> = Vec::new();
    for c in retained {
        match coalesced.iter_mut().find(|e| e.tau == c.tau) {
            Some(existing) => existing.delta = existing.delta.add(&c.delta),
            None => coalesced.push(c),
        }
    }

    // STEP 4 — ZERO ELIMINATION. Zero coordinates disappear under
    // canonicalization. Retained as its own step; unreachable as a nonzero
    // effect because STEP 2 already required `delta > 0` and STEP 3 only adds
    // positive values.
    coalesced.retain(|c| !c.delta.is_zero());

    // STEP 5 — SORT. Strictly ascending by tau. STEP 3 made the taus distinct,
    // so the order is total.
    coalesced.sort_by(|a, b| a.tau.cmp(&b.tau));

    // STEP 6 — CAPACITY TEST, on the SURVIVING DISTINCT knots, before any
    // padding and before any further work.
    if coalesced.len() > PSR1_V1_K {
        return ScheduleResult::Refused(ScheduleRefusal::NtStep6MergeCap);
    }

    // STEP 7 — PAD to exactly `K` with the literal pair `(0, 0)`.
    let mut slots: Vec<KnotSlot> = coalesced
        .into_iter()
        .map(|c| KnotSlot {
            tau: c.tau,
            delta: c.delta,
        })
        .collect();
    while slots.len() < PSR1_V1_K {
        slots.push(KnotSlot::pad());
    }
    let slots: [KnotSlot; PSR1_V1_K] = [slots[0].clone(), slots[1].clone()];

    ScheduleResult::Success(ScheduleSuccess { g0_prime, slots })
}

// ---------------------------------------------------------------------------
// The two owned doors
// ---------------------------------------------------------------------------

/// Construct a canonical successor schedule from a proposed base, an arbitrary
/// finite contribution list and the authenticated slot `t`.
pub(crate) fn construct_successor_schedule(
    g0: &Nat,
    contributions: &[Contribution],
    t: &Nat,
) -> ScheduleResult {
    n_t_kernel(g0, contributions, t)
}

/// The ordering boundary.
///
/// The consumed opening's ENTIRE `N_t` runs first, over its base and its two
/// slots forwarded AS THEMSELVES — not sorted, filtered, coalesced, padded or
/// re-timestamped by this door before the call. A consumed refusal ENDS the
/// evaluation: the successor construction below is not reached and no successor
/// result exists in that arm, in any shape.
///
/// The successor receives ITS OWN base and ITS OWN contributions. No value is
/// silently carried across from the consumed result.
///
/// This door establishes no identity, verifies no opening, derives no
/// commitment or nullifier, and confers no COMMIT eligibility.
pub(crate) fn normalize_consumed_then_construct_successor(
    consumed: &ConsumedOpeningK2,
    successor: &ProposedSuccessorConstruction,
    t: &Nat,
) -> ConsumedSuccessorStageResult {
    let consumed_contributions: Vec<Contribution> = consumed
        .slots
        .iter()
        .map(|s| Contribution {
            tau: s.tau.clone(),
            delta: s.delta.clone(),
        })
        .collect();

    let consumed_stage = n_t_kernel(&consumed.g0, &consumed_contributions, t);

    let consumed_success = match consumed_stage {
        ScheduleResult::Refused(r) => {
            return ConsumedSuccessorStageResult::ConsumedStageRefused { consumed_stage: r }
        }
        ScheduleResult::Success(s) => s,
    };

    let successor_stage = n_t_kernel(&successor.g0, &successor.contributions, t);

    ConsumedSuccessorStageResult::BothStagesEvaluated {
        consumed_stage: consumed_success,
        successor_stage,
    }
}

// ---------------------------------------------------------------------------
// In-module tests — small schedule effects pinned DIRECTLY from the frozen
// STEPS. No B03 or B04 result value is copied here.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn n(v: u64) -> Nat {
        Nat::from_u64(v)
    }

    fn c(tau: Nat, delta: Nat) -> Contribution {
        Contribution { tau, delta }
    }

    fn slot(tau: Nat, delta: Nat) -> KnotSlot {
        KnotSlot { tau, delta }
    }

    fn success(r: &ScheduleResult) -> &ScheduleSuccess {
        match r {
            ScheduleResult::Success(s) => s,
            ScheduleResult::Refused(x) => panic!("expected success, got {:?}", x),
        }
    }

    #[test]
    fn k_comes_from_the_identity_registry() {
        assert_eq!(PSR1_V1_K, 2);
        assert_eq!(PSR1_V1_K as u64, crate::psr1_identity::PSR1_LITE_V1_K);
    }

    #[test]
    fn empty_contribution_list_and_maturity_at_equality() {
        // g0 = 5, t = 10, no contributions -> (5, P, P).
        let r = construct_successor_schedule(&n(5), &[], &n(10));
        let s = success(&r);
        assert_eq!(s.g0_prime, n(5));
        assert_eq!(s.slots, [KnotSlot::pad(), KnotSlot::pad()]);

        // tau == t is MATURE, not future: 5 + 3 = 8 folds into the base.
        let r = construct_successor_schedule(&n(5), &[c(n(10), n(3))], &n(10));
        let s = success(&r);
        assert_eq!(s.g0_prime, n(8));
        assert_eq!(s.slots, [KnotSlot::pad(), KnotSlot::pad()]);
    }

    #[test]
    fn coalescing_and_sorting_with_a_zero_delta_dropped() {
        // Duplicate tau consumes ONE slot; a zero delta consumes NONE.
        let r = construct_successor_schedule(
            &n(5),
            &[
                c(n(30), n(2)),
                c(n(20), n(3)),
                c(n(20), n(4)),
                c(n(99), n(0)),
            ],
            &n(10),
        );
        let s = success(&r);
        assert_eq!(s.g0_prime, n(5));
        assert_eq!(s.slots, [slot(n(20), n(7)), slot(n(30), n(2))]);
    }

    #[test]
    fn merge_cap_and_wrap_are_the_only_refusals() {
        // Three distinct positive future knots -> STEP 6.
        let r = construct_successor_schedule(
            &n(5),
            &[c(n(20), n(1)), c(n(30), n(1)), c(n(40), n(1))],
            &n(10),
        );
        assert_eq!(
            r,
            ScheduleResult::Refused(ScheduleRefusal::NtStep6MergeCap)
        );

        // A mature fold above V_MAX -> STEP 1.
        let r = construct_successor_schedule(&n(u64::MAX), &[c(n(10), n(1))], &n(10));
        assert_eq!(r, ScheduleResult::Refused(ScheduleRefusal::NtStep1Wrap));
    }

    #[test]
    fn wrap_precedes_merge_cap_when_both_faults_are_present() {
        // A wrapping mature fold AND four distinct future knots. STEP 1 runs
        // first, so the wrap is the observed refusal.
        let r = construct_successor_schedule(
            &n(u64::MAX),
            &[
                c(n(1), n(1)),
                c(n(20), n(1)),
                c(n(30), n(1)),
                c(n(40), n(1)),
                c(n(50), n(1)),
            ],
            &n(10),
        );
        assert_eq!(r, ScheduleResult::Refused(ScheduleRefusal::NtStep1Wrap));
    }

    #[test]
    fn future_values_are_not_bounded_by_v_max_t_sched_max_or_p() {
        // g0 = M with a FUTURE knot: nothing matures, so STEP 1 sees M and the
        // schedule SUCCEEDS. The terminal value M+1 is C5's to reject, not N_t's.
        let r = construct_successor_schedule(&n(u64::MAX), &[c(n(20), n(1))], &n(10));
        let s = success(&r);
        assert_eq!(s.g0_prime, n(u64::MAX));
        assert_eq!(s.slots[0], slot(n(20), n(1)));

        // tau above T_SCHED_MAX is admitted here; C2 owns that bound.
        let tau_over = Nat::pow2(64);
        let r = construct_successor_schedule(&n(5), &[c(tau_over.clone(), n(2))], &n(10));
        let s = success(&r);
        assert_eq!(s.slots[0].tau, tau_over);

        // Equal-time future deltas of 2^200 coalesce to EXACTLY 2^201, a value
        // above both 2^64 and 2^128. Nothing is capped, saturated or reduced.
        let big = Nat::pow2(200);
        let r = construct_successor_schedule(
            &n(0),
            &[c(n(20), big.clone()), c(n(20), big.clone())],
            &n(10),
        );
        let s = success(&r);
        assert_eq!(s.slots[0].delta, Nat::pow2(201));
        assert_eq!(s.slots[0].delta.to_u128(), None);

        // And at 2^300 the coalesced 2^301 exceeds p as well, so no field
        // embedding could carry it either.
        let huge = Nat::pow2(300);
        let r = construct_successor_schedule(
            &n(0),
            &[c(n(20), huge.clone()), c(n(20), huge.clone())],
            &n(10),
        );
        let s = success(&r);
        assert_eq!(s.slots[0].delta, Nat::pow2(301));
        assert!(s.slots[0].delta > crate::psr1_fr::fr_modulus_nat());
    }

    #[test]
    fn refusal_carries_no_partial_success_fields() {
        // The refusal variants are field-free by construction; this test pins
        // that a refusal is matched as a whole and exposes no base or slots.
        let r = construct_successor_schedule(&n(u64::MAX), &[c(n(0), n(1))], &n(10));
        match r {
            ScheduleResult::Refused(ScheduleRefusal::NtStep1Wrap) => {}
            other => panic!("expected a bare STEP 1 wrap, got {:?}", other),
        }
    }

    #[test]
    fn consumed_refusal_prevents_successor_evaluation() {
        let consumed = ConsumedOpeningK2 {
            g0: n(u64::MAX),
            slots: [slot(n(1), n(1)), KnotSlot::pad()],
        };
        // A successor that would otherwise succeed.
        let successor = ProposedSuccessorConstruction {
            g0: n(1),
            contributions: vec![c(n(20), n(1))],
        };
        let r = normalize_consumed_then_construct_successor(&consumed, &successor, &n(10));
        match r {
            ConsumedSuccessorStageResult::ConsumedStageRefused { consumed_stage } => {
                assert_eq!(consumed_stage, ScheduleRefusal::NtStep1Wrap);
            }
            other => panic!("expected a consumed refusal, got {:?}", other),
        }
    }

    #[test]
    fn both_stages_evaluated_keeps_the_two_faces_independent() {
        let consumed = ConsumedOpeningK2 {
            g0: n(5),
            slots: [slot(n(10), n(3)), KnotSlot::pad()],
        };
        let successor = ProposedSuccessorConstruction {
            g0: n(100),
            contributions: vec![c(n(40), n(7))],
        };
        let r = normalize_consumed_then_construct_successor(&consumed, &successor, &n(10));
        match r {
            ConsumedSuccessorStageResult::BothStagesEvaluated {
                consumed_stage,
                successor_stage,
            } => {
                // Consumed: (10,3) is mature at t = 10, so 5 + 3 = 8.
                assert_eq!(consumed_stage.g0_prime, n(8));
                // Successor: its OWN base, untouched by the consumed result.
                let s = success(&successor_stage);
                assert_eq!(s.g0_prime, n(100));
                assert_eq!(s.slots[0], slot(n(40), n(7)));
            }
            other => panic!("expected both stages, got {:?}", other),
        }
    }

    #[test]
    fn successor_stage_may_itself_refuse_after_a_successful_consumed_stage() {
        let consumed = ConsumedOpeningK2 {
            g0: n(1),
            slots: [KnotSlot::pad(), KnotSlot::pad()],
        };
        let successor = ProposedSuccessorConstruction {
            g0: n(1),
            contributions: vec![c(n(20), n(1)), c(n(30), n(1)), c(n(40), n(1))],
        };
        let r = normalize_consumed_then_construct_successor(&consumed, &successor, &n(10));
        match r {
            ConsumedSuccessorStageResult::BothStagesEvaluated {
                successor_stage, ..
            } => assert_eq!(
                successor_stage,
                ScheduleResult::Refused(ScheduleRefusal::NtStep6MergeCap)
            ),
            other => panic!("expected both stages, got {:?}", other),
        }
    }

    #[test]
    fn consumed_slots_are_forwarded_unchanged_including_padding() {
        // A padded consumed slot (0,0) is tau = 0 <= t, so STEP 1 absorbs it as
        // a zero-valued mature increment. Folding padding and dropping padding
        // are numerically identical; STEP 1 is the frozen path.
        let consumed = ConsumedOpeningK2 {
            g0: n(42),
            slots: [KnotSlot::pad(), KnotSlot::pad()],
        };
        let successor = ProposedSuccessorConstruction {
            g0: n(0),
            contributions: vec![],
        };
        let r = normalize_consumed_then_construct_successor(&consumed, &successor, &n(10));
        match r {
            ConsumedSuccessorStageResult::BothStagesEvaluated { consumed_stage, .. } => {
                assert_eq!(consumed_stage.g0_prime, n(42));
                assert_eq!(consumed_stage.slots, [KnotSlot::pad(), KnotSlot::pad()]);
            }
            other => panic!("expected both stages, got {:?}", other),
        }
    }

    #[test]
    fn step_three_precedes_step_six_so_simultaneity_consumes_one_unit() {
        // Four contributions at two distinct taus. Coalescing FIRST leaves two
        // survivors and the capacity test passes; testing capacity before
        // coalescing would have refused with four.
        let r = construct_successor_schedule(
            &n(0),
            &[
                c(n(20), n(1)),
                c(n(20), n(1)),
                c(n(30), n(1)),
                c(n(30), n(1)),
            ],
            &n(10),
        );
        let s = success(&r);
        assert_eq!(s.slots, [slot(n(20), n(2)), slot(n(30), n(2))]);
    }
}
