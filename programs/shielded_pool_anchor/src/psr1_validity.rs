//! PSR-1 Lite V1 clause validity `C1`–`C6`, and the pure output-slot classes —
//! Rust layer A (B05).
//!
//! Pure predicates only. Not reachable from any instruction handler.
//!
//! SIX SEPARATELY EVALUABLE, SEPARATELY REJECTING PREDICATES. Every clause is
//! evaluated on every candidate; none short-circuits another; each names its own
//! clause identity; and no aggregate `valid` boolean exists, because a fused bit
//! is exactly what NEM §13 forbids. Each predicate's arguments DESCRIBE DATA and
//! never carry another clause's verdict.
//!
//! `m` IS DERIVED, NEVER SUPPLIED. It is the length of the LEADING RUN of slots
//! whose delta is positive, stopping at the first non-positive delta. The
//! candidate door accepts no `m`, and a direct predicate call obtains `m` from
//! the same derivation through `CandidateContext`, so an invented `m` is not
//! expressible.
//!
//! SEPARABILITY IS NOT ALONE-FAILURE. `C2`, `C3`, `C5` and `C6` have
//! discriminating alone-failure witnesses. `C1` and `C4` do not, and none is
//! manufactured: on the closed non-negative candidate domain with a derived `m`,
//! a `C4` failure entails a `C2` failure, and a `C1` failure at `tau = 0` also
//! trips `C2`/`C4` or `C3`. `C1`'s prefix-positivity conjunct, `C3`'s
//! no-active-suffix conjunct and `C5`'s non-negativity conjunct are RETAINED as
//! explicit conjuncts even where the domain or the derivation makes their
//! individual falsity unreachable. Retaining frozen text is not a waiver.
//!
//! This module DOES NOT IMPORT `crate::psr1_schedule`, and that module does not
//! import this one.
#![allow(dead_code)]

use crate::psr1_fr::{t_sched_max_nat, v_max_nat, Nat};

/// `K = 2`, from the identity registry. Not re-declared as a local numeral.
pub(crate) const PSR1_V1_K: usize = crate::psr1_identity::PSR1_LITE_V1_K as usize;

/// `D_V1` — the canonical domain enumeration, EXACTLY `{1}`.
///
/// Membership is `C6`'s, and only `C6`'s. It is a different axis from the
/// domain-id ENCODING gate, which admits any canonical Fr including `0` and `2`.
pub(crate) const PSR1_V1_D_V1: [u64; 1] = [1];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CandidateKnotSlot {
    pub(crate) tau: Nat,
    pub(crate) delta: Nat,
}

/// A candidate opening face. `t` is the authenticated slot and `dom` the
/// domain id. There is NO `m` field and no aggregate verdict field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CandidateOpeningK2 {
    pub(crate) g0: Nat,
    pub(crate) slots: [CandidateKnotSlot; PSR1_V1_K],
    pub(crate) t: Nat,
    pub(crate) dom: Nat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClauseId {
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
}

impl ClauseId {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            ClauseId::C1 => "C1",
            ClauseId::C2 => "C2",
            ClauseId::C3 => "C3",
            ClauseId::C4 => "C4",
            ClauseId::C5 => "C5",
            ClauseId::C6 => "C6",
        }
    }
}

/// The frozen clause order, used for the failed-clause listing.
pub(crate) const CLAUSE_ORDER: [ClauseId; 6] = [
    ClauseId::C1,
    ClauseId::C2,
    ClauseId::C3,
    ClauseId::C4,
    ClauseId::C5,
    ClauseId::C6,
];

/// Six ACTUAL booleans. Not an aggregate, not a bitmask, not a first-failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClauseVerdicts {
    pub(crate) c1: bool,
    pub(crate) c2: bool,
    pub(crate) c3: bool,
    pub(crate) c4: bool,
    pub(crate) c5: bool,
    pub(crate) c6: bool,
}

/// The observer's result: six booleans, the derived `m`, and every false clause
/// in `C1..C6` order. There is deliberately no `valid` field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClauseValidityResult {
    pub(crate) clauses: ClauseVerdicts,
    pub(crate) m: usize,
    pub(crate) failed_clauses: Vec<ClauseId>,
}

/// `m` := the length of the leading run of positive deltas. STOPS at the first
/// non-positive delta; it is NOT a count of all positive slots.
fn derive_leading_active_run(slots: &[CandidateKnotSlot]) -> usize {
    let mut run = 0usize;
    while run < slots.len() && !slots[run].delta.is_zero() {
        run += 1;
    }
    run
}

/// The shared candidate context.
///
/// It exists so that the six predicates and the aggregate observer read the SAME
/// derived `m`, obtained the same way. There is no constructor that accepts an
/// `m`, so a caller cannot override the derivation or invent a value.
pub(crate) struct CandidateContext<'a> {
    opening: &'a CandidateOpeningK2,
    m: usize,
}

impl<'a> CandidateContext<'a> {
    pub(crate) fn derive(opening: &'a CandidateOpeningK2) -> Self {
        let m = derive_leading_active_run(&opening.slots);
        CandidateContext { opening, m }
    }

    pub(crate) fn m(&self) -> usize {
        self.m
    }

    pub(crate) fn opening(&self) -> &CandidateOpeningK2 {
        self.opening
    }
}

// ---------------------------------------------------------------------------
// The six predicates — each independently callable, each naming its own clause
// ---------------------------------------------------------------------------

/// `C1` — `delta_j > 0` for `1 <= j <= m`, and no positive delta at `tau = 0`.
///
/// The first conjunct is RETAINED though the derivation of `m` makes it
/// unreachable as an individual falsity: `m` counts exactly the leading positive
/// deltas, so a slot inside the active prefix cannot carry a zero delta.
pub(crate) fn evaluate_c1(ctx: &CandidateContext) -> bool {
    let slots = &ctx.opening.slots;

    for slot in slots.iter().take(ctx.m) {
        if slot.delta.is_zero() {
            return false;
        }
    }
    for slot in slots.iter() {
        if slot.tau.is_zero() && !slot.delta.is_zero() {
            return false;
        }
    }
    true
}

/// `C2` — `t < tau_1 < ... < tau_m` and every active `tau <= T_SCHED_MAX`.
pub(crate) fn evaluate_c2(ctx: &CandidateContext) -> bool {
    let slots = &ctx.opening.slots;
    let t = &ctx.opening.t;

    if ctx.m >= 1 && !(*t < slots[0].tau) {
        return false;
    }
    for j in 1..ctx.m {
        if !(slots[j - 1].tau < slots[j].tau) {
            return false;
        }
    }
    let bound = t_sched_max_nat();
    for slot in slots.iter().take(ctx.m) {
        if slot.tau > bound {
            return false;
        }
    }
    true
}

/// `C3` — every slot after the leading run is EXACTLY the literal pair `(0, 0)`,
/// so padding is a suffix and no active slot follows a padded slot.
pub(crate) fn evaluate_c3(ctx: &CandidateContext) -> bool {
    let slots = &ctx.opening.slots;
    for slot in slots.iter().skip(ctx.m) {
        if !slot.tau.is_zero() || !slot.delta.is_zero() {
            return false;
        }
    }
    true
}

/// `C4` — no active prefix knot at `tau <= t` in an emitted output.
///
/// An OUTPUT-ONLY structural condition. It is not conservation, and it is not a
/// statement about `g0` accounting across a transition.
pub(crate) fn evaluate_c4(ctx: &CandidateContext) -> bool {
    let slots = &ctx.opening.slots;
    let t = &ctx.opening.t;
    for slot in slots.iter().take(ctx.m) {
        if slot.tau <= *t {
            return false;
        }
    }
    true
}

/// `C5` — `0 <= g0` and `g0 + sum(delta_j : j <= m) <= V_MAX`, exact, no wrap.
///
/// The sum ranges over the ACTIVE PREFIX ONLY — it is NOT `N_t` STEP 1's mature
/// index set, and it is NOT all `K` slots. On a candidate whose suffix carries a
/// large delta, including that delta would be a fused, wrong verdict.
///
/// The non-negativity conjunct is RETAINED although the admitted domain is
/// non-negative, so it is unreachable as an individual falsity.
pub(crate) fn evaluate_c5(ctx: &CandidateContext) -> bool {
    let g0 = &ctx.opening.g0;

    if !(*g0 >= Nat::zero()) {
        return false;
    }

    let mut total = g0.clone();
    for slot in ctx.opening.slots.iter().take(ctx.m) {
        total = total.add(&slot.delta);
    }
    total <= v_max_nat()
}

/// `C6` — `dom` is a member of `D_V1`.
///
/// Finite-set membership only. A non-canonical domain encoding is a DIFFERENT,
/// prior gate and is never merged into this clause.
pub(crate) fn evaluate_c6(ctx: &CandidateContext) -> bool {
    let dom = &ctx.opening.dom;
    PSR1_V1_D_V1.iter().any(|d| *dom == Nat::from_u64(*d))
}

/// The aggregate observer.
///
/// Evaluates ALL SIX predicates — no short-circuit, no early return — and
/// reports six actual booleans, the derived `m`, and every false clause in
/// `C1..C6` order. It never normalizes or repairs a candidate to make a clause
/// pass, and it returns no aggregate validity bit.
pub(crate) fn evaluate_candidate_clause_validity(
    opening: &CandidateOpeningK2,
) -> ClauseValidityResult {
    let ctx = CandidateContext::derive(opening);

    let clauses = ClauseVerdicts {
        c1: evaluate_c1(&ctx),
        c2: evaluate_c2(&ctx),
        c3: evaluate_c3(&ctx),
        c4: evaluate_c4(&ctx),
        c5: evaluate_c5(&ctx),
        c6: evaluate_c6(&ctx),
    };

    let mut failed_clauses: Vec<ClauseId> = Vec::new();
    for clause in CLAUSE_ORDER.iter() {
        let holds = match clause {
            ClauseId::C1 => clauses.c1,
            ClauseId::C2 => clauses.c2,
            ClauseId::C3 => clauses.c3,
            ClauseId::C4 => clauses.c4,
            ClauseId::C5 => clauses.c5,
            ClauseId::C6 => clauses.c6,
        };
        if !holds {
            failed_clauses.push(*clause);
        }
    }

    ClauseValidityResult {
        clauses,
        m: ctx.m(),
        failed_clauses,
    }
}

// ===========================================================================
// OUTPUT CLASSIFICATION — the PURE CONTRACT HALF ONLY
//
// Nested here rather than in a fifth Rust file, because the B05 card fixes the
// four-module surface and Rust module decomposition inside the frozen prefix is
// a delegated implementation detail. Its presence is required: the zero-face
// classes and `n_out_pos` must be exposed by EVERY conformance target, and this
// is the Rust contract-half target.
//
// It is ISOLATED FROM C1-C6 BY CONSTRUCTION: it calls no clause predicate, takes
// no verdict as input, carries its own opening type and its own `m` derivation,
// and performs no normalization, hashing or state access. Nesting is a file
// placement; it is not a fusion of predicates.
//
// IT COUNTS; IT DOES NOT INSERT. No insertion, capacity consumption, destination
// guard, slot-pad placement, conservation, delivery or COMMIT eligibility is
// implemented or implied here.
// ===========================================================================

pub(crate) mod output_class {
    use super::Nat;
    use crate::psr1_fr::v_max_nat;

    /// `N_OUT = 2`. Declared INDEPENDENTLY of `K`: the two numerals are equal
    /// and the axes are distinct, so neither is defined in terms of the other.
    pub(crate) const PSR1_V1_N_OUT: usize = 2;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct OutputKnotSlot {
        pub(crate) tau: Nat,
        pub(crate) delta: Nat,
    }

    /// A normalized canonical output face. No `t` field, so no maturity
    /// predicate is expressible here; no `dom` field, because no door here
    /// decides membership.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct OutputOpeningK2 {
        pub(crate) g0: Nat,
        pub(crate) slots: [OutputKnotSlot; PSR1_V1_N_OUT],
    }

    /// The success arm carries `v` ALONE; the refusal arm carries NO `v`, so an
    /// out-of-range total cannot escape as a value.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum TerminalValueResult {
        Ok { v: Nat },
        Wrap,
    }

    /// LEVEL 1, NORMATIVE — the coarse class. `LIVE_IMMEDIATE` and
    /// `LIVE_FUTURE_ONLY` are two readings of ONE live class.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OutputClassResult {
        SemanticLiveOutput,
        AllZeroInactiveFace,
        TerminalValueWrap,
    }

    /// LEVEL 2, DIAGNOSTIC — three distinct classes, never two. The rule
    /// `g0 == 0 => non-insert` is NON-CONFORMANT: a future-only face is live,
    /// positive, a real resource and NOT padding.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OutputDiagnosisResult {
        LiveImmediate,
        LiveFutureOnly,
        AllZeroInactive,
        TerminalValueWrap,
    }

    /// `n_out_pos` lies in `[0, N_OUT]`, so `0` is an ACCEPTED count and never
    /// a refusal. No count accompanies either refusal arm.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum OutPosResult {
        Ok { n_out_pos: usize },
        OutPrefixViolation,
        TerminalValueWrap,
    }

    /// This module's OWN derivation, deliberately not shared with the clause
    /// observer above: importing it would create the coupling this nesting must
    /// not introduce.
    fn derive_leading_active_run(slots: &[OutputKnotSlot]) -> usize {
        let mut run = 0usize;
        while run < slots.len() && !slots[run].delta.is_zero() {
            run += 1;
        }
        run
    }

    /// The single terminal-value kernel: `v = g0 + sum(delta_j : j < m)`.
    ///
    /// Accumulation is exact and unbounded, so the frozen "wide check" IS the
    /// single comparison against `V_MAX`, performed once. The bound is
    /// INCLUSIVE: `v = V_MAX` is admitted and `V_MAX + 1` is the first refusal.
    pub(crate) fn terminal_value(opening: &OutputOpeningK2) -> TerminalValueResult {
        let m = derive_leading_active_run(&opening.slots);
        let mut total = opening.g0.clone();
        for slot in opening.slots.iter().take(m) {
            total = total.add(&slot.delta);
        }
        if total > v_max_nat() {
            return TerminalValueResult::Wrap;
        }
        TerminalValueResult::Ok { v: total }
    }

    /// LEVEL 1 — the normative class.
    pub(crate) fn classify_output(opening: &OutputOpeningK2) -> OutputClassResult {
        match terminal_value(opening) {
            TerminalValueResult::Wrap => OutputClassResult::TerminalValueWrap,
            TerminalValueResult::Ok { v } => {
                if !v.is_zero() {
                    OutputClassResult::SemanticLiveOutput
                } else {
                    OutputClassResult::AllZeroInactiveFace
                }
            }
        }
    }

    /// LEVEL 2 — the three diagnostic classes.
    pub(crate) fn diagnose_output(opening: &OutputOpeningK2) -> OutputDiagnosisResult {
        match terminal_value(opening) {
            TerminalValueResult::Wrap => OutputDiagnosisResult::TerminalValueWrap,
            TerminalValueResult::Ok { v } => {
                if v.is_zero() {
                    OutputDiagnosisResult::AllZeroInactive
                } else if !opening.g0.is_zero() {
                    OutputDiagnosisResult::LiveImmediate
                } else {
                    OutputDiagnosisResult::LiveFutureOnly
                }
            }
        }
    }

    /// The count of live output slots in the POSITIVE PREFIX of exactly
    /// `N_OUT = 2` slots. An inactive slot followed by a live slot is an ordered
    /// prefix violation. Iteration is in slot order; there is no global refusal
    /// priority.
    pub(crate) fn n_out_pos(outputs: &[OutputOpeningK2; PSR1_V1_N_OUT]) -> OutPosResult {
        let mut live_prefix_length = 0usize;
        let mut inactive_seen = false;

        for output in outputs.iter().take(PSR1_V1_N_OUT) {
            match classify_output(output) {
                OutputClassResult::TerminalValueWrap => {
                    return OutPosResult::TerminalValueWrap;
                }
                OutputClassResult::AllZeroInactiveFace => {
                    inactive_seen = true;
                }
                OutputClassResult::SemanticLiveOutput => {
                    if inactive_seen {
                        return OutPosResult::OutPrefixViolation;
                    }
                    live_prefix_length += 1;
                }
            }
        }

        OutPosResult::Ok {
            n_out_pos: live_prefix_length,
        }
    }

    /// A DELEGATING ALIAS: one call to `n_out_pos`, on its own parameter
    /// unchanged, returning that result unchanged. Its refusal behaviour is
    /// identical BY CONSTRUCTION rather than by coincidence.
    ///
    /// IT COUNTS. IT DOES NOT INSERT.
    pub(crate) fn insertion_count(outputs: &[OutputOpeningK2; PSR1_V1_N_OUT]) -> OutPosResult {
        n_out_pos(outputs)
    }
}

// ---------------------------------------------------------------------------
// In-module tests — clause truth vectors pinned DIRECTLY from the frozen
// rejection conditions. No B03 or B04 result value is copied here.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::output_class::*;
    use super::*;

    const M: u64 = 18446744073709551615;

    fn n(v: u64) -> Nat {
        Nat::from_u64(v)
    }

    fn s(tau: Nat, delta: Nat) -> CandidateKnotSlot {
        CandidateKnotSlot { tau, delta }
    }

    fn pad() -> CandidateKnotSlot {
        s(Nat::zero(), Nat::zero())
    }

    /// The row baseline: `t = 10`, `g0 = 5`, `dom = 1` unless a row overrides.
    fn candidate(
        g0: Nat,
        s1: CandidateKnotSlot,
        s2: CandidateKnotSlot,
        t: Nat,
        dom: Nat,
    ) -> CandidateOpeningK2 {
        CandidateOpeningK2 {
            g0,
            slots: [s1, s2],
            t,
            dom,
        }
    }

    fn base(s1: CandidateKnotSlot, s2: CandidateKnotSlot) -> CandidateOpeningK2 {
        candidate(n(5), s1, s2, n(10), n(1))
    }

    fn vector(r: &ClauseValidityResult) -> [bool; 6] {
        [
            r.clauses.c1,
            r.clauses.c2,
            r.clauses.c3,
            r.clauses.c4,
            r.clauses.c5,
            r.clauses.c6,
        ]
    }

    fn failed(r: &ClauseValidityResult) -> Vec<&'static str> {
        r.failed_clauses.iter().map(|c| c.name()).collect()
    }

    #[test]
    fn t11_baseline_all_six_true() {
        let r = evaluate_candidate_clause_validity(&base(s(n(20), n(2)), s(n(30), n(3))));
        assert_eq!(vector(&r), [true, true, true, true, true, true]);
        assert_eq!(r.m, 2);
        assert!(failed(&r).is_empty());
    }

    #[test]
    fn t12_c2_alone() {
        // Equal taus: strict ascent fails, nothing else does.
        let r = evaluate_candidate_clause_validity(&base(s(n(20), n(2)), s(n(20), n(3))));
        assert_eq!(vector(&r), [true, false, true, true, true, true]);
        assert_eq!(r.m, 2);
        assert_eq!(failed(&r), ["C2"]);

        // tau above T_SCHED_MAX: only C2 objects. M+1 needs more than 64 bits.
        let over = Nat::pow2(64);
        let r = evaluate_candidate_clause_validity(&base(s(over, n(2)), pad()));
        assert_eq!(vector(&r), [true, false, true, true, true, true]);
        assert_eq!(r.m, 1);
        assert_eq!(failed(&r), ["C2"]);
    }

    #[test]
    fn t13_c3_alone_and_later_activity_cannot_extend_m() {
        // A zero delta stops the run at once, so the whole pair is suffix.
        let r = evaluate_candidate_clause_validity(&base(s(n(20), n(0)), pad()));
        assert_eq!(vector(&r), [true, true, false, true, true, true]);
        assert_eq!(r.m, 0);
        assert_eq!(failed(&r), ["C3"]);

        // Activity AFTER a padded slot does not extend m; it violates C3.
        let r = evaluate_candidate_clause_validity(&base(pad(), s(n(20), n(2))));
        assert_eq!(vector(&r), [true, true, false, true, true, true]);
        assert_eq!(r.m, 0);
        assert_eq!(failed(&r), ["C3"]);
    }

    #[test]
    fn t14_c5_alone() {
        // g0 = M with one active delta: the face total is M+1 > V_MAX.
        let r = evaluate_candidate_clause_validity(&candidate(
            n(M),
            s(n(20), n(1)),
            pad(),
            n(10),
            n(1),
        ));
        assert_eq!(vector(&r), [true, true, true, true, false, true]);
        assert_eq!(r.m, 1);
        assert_eq!(failed(&r), ["C5"]);

        // g0 = M+1 alone, with no active slot at all.
        let r = evaluate_candidate_clause_validity(&candidate(
            Nat::pow2(64),
            pad(),
            pad(),
            n(10),
            n(1),
        ));
        assert_eq!(vector(&r), [true, true, true, true, false, true]);
        assert_eq!(r.m, 0);
        assert_eq!(failed(&r), ["C5"]);
    }

    #[test]
    fn t15_c6_alone_and_dom_one_passes() {
        for bad in [0u64, 2u64] {
            let r = evaluate_candidate_clause_validity(&candidate(
                n(5),
                s(n(20), n(2)),
                s(n(30), n(3)),
                n(10),
                n(bad),
            ));
            assert_eq!(vector(&r), [true, true, true, true, true, false]);
            assert_eq!(failed(&r), ["C6"]);
        }
        let r = evaluate_candidate_clause_validity(&base(s(n(20), n(2)), s(n(30), n(3))));
        assert!(r.clauses.c6);
    }

    #[test]
    fn t16_c4_and_c1_are_reachable_but_never_alone() {
        // tau == t is a mature knot left in the active prefix: C4 fails, and C2
        // fails too because t < tau_1 does not hold. NOT an alone-failure.
        let r = evaluate_candidate_clause_validity(&base(s(n(10), n(2)), pad()));
        assert_eq!(vector(&r), [true, false, true, false, true, true]);
        assert_eq!(r.m, 1);
        assert_eq!(failed(&r), ["C2", "C4"]);

        // A positive delta at tau = 0 trips C1, and also C2 and C4.
        let r = evaluate_candidate_clause_validity(&base(s(n(0), n(2)), pad()));
        assert_eq!(vector(&r), [false, false, true, false, true, true]);
        assert_eq!(r.m, 1);
        assert_eq!(failed(&r), ["C1", "C2", "C4"]);
    }

    #[test]
    fn t17_discriminating_suffix_rows() {
        // A positive delta at tau = 0 in the SUFFIX: C1's second conjunct is
        // "anywhere", so it fires, and C3 fires because the suffix is not (0,0).
        let r = evaluate_candidate_clause_validity(&base(pad(), s(n(0), n(1))));
        assert_eq!(vector(&r), [false, true, false, true, true, true]);
        assert_eq!(r.m, 0);
        assert_eq!(failed(&r), ["C1", "C3"]);

        // THE C5 INDEX-SET DISCRIMINATOR. A delta of M+1 sits in the SUFFIX, so
        // with m = 0 the C5 sum is over the empty prefix and C5 HOLDS. An
        // implementation that summed all K slots would wrongly fail C5 here.
        let r = evaluate_candidate_clause_validity(&base(pad(), s(n(20), Nat::pow2(64))));
        assert_eq!(vector(&r), [true, true, false, true, true, true]);
        assert_eq!(r.m, 0);
        assert_eq!(failed(&r), ["C3"]);
    }

    #[test]
    fn t18_every_clause_is_true_somewhere_and_false_somewhere() {
        let mut seen_true = [false; 6];
        let mut seen_false = [false; 6];

        let rows: Vec<CandidateOpeningK2> = vec![
            base(s(n(20), n(2)), s(n(30), n(3))),
            base(s(n(20), n(2)), s(n(20), n(3))),
            base(s(n(20), n(0)), pad()),
            base(pad(), s(n(20), n(2))),
            candidate(n(M), s(n(20), n(1)), pad(), n(10), n(1)),
            candidate(n(5), s(n(20), n(2)), s(n(30), n(3)), n(10), n(0)),
            base(s(n(10), n(2)), pad()),
            base(s(n(0), n(2)), pad()),
            base(pad(), s(n(0), n(1))),
        ];

        for row in &rows {
            let r = evaluate_candidate_clause_validity(row);
            for (i, v) in vector(&r).iter().enumerate() {
                if *v {
                    seen_true[i] = true;
                } else {
                    seen_false[i] = true;
                }
            }
        }

        assert_eq!(seen_true, [true; 6], "every clause true somewhere");
        // C1 and C4 are false somewhere too — jointly, never alone.
        assert_eq!(seen_false, [true; 6], "every clause false somewhere");
    }

    #[test]
    fn predicates_are_independently_callable_on_the_same_derivation() {
        let opening = base(s(n(10), n(2)), pad());
        let ctx = CandidateContext::derive(&opening);
        assert_eq!(ctx.m(), 1);
        // Direct calls agree with the aggregate, clause by clause.
        let aggregate = evaluate_candidate_clause_validity(&opening);
        assert_eq!(evaluate_c1(&ctx), aggregate.clauses.c1);
        assert_eq!(evaluate_c2(&ctx), aggregate.clauses.c2);
        assert_eq!(evaluate_c3(&ctx), aggregate.clauses.c3);
        assert_eq!(evaluate_c4(&ctx), aggregate.clauses.c4);
        assert_eq!(evaluate_c5(&ctx), aggregate.clauses.c5);
        assert_eq!(evaluate_c6(&ctx), aggregate.clauses.c6);
    }

    #[test]
    fn all_six_are_evaluated_even_when_an_earlier_clause_fails() {
        // C1 fails first in order; C6 must still report its own verdict.
        let r = evaluate_candidate_clause_validity(&candidate(
            n(5),
            s(n(0), n(2)),
            pad(),
            n(10),
            n(2),
        ));
        assert!(!r.clauses.c1);
        assert!(!r.clauses.c6);
        assert_eq!(failed(&r), ["C1", "C2", "C4", "C6"]);
    }

    #[test]
    fn d_v1_is_exactly_one() {
        assert_eq!(PSR1_V1_D_V1, [1]);
        assert_eq!(PSR1_V1_K, 2);
    }

    // ---------------- output classification ----------------

    fn os(tau: Nat, delta: Nat) -> OutputKnotSlot {
        OutputKnotSlot { tau, delta }
    }

    fn opad() -> OutputKnotSlot {
        os(Nat::zero(), Nat::zero())
    }

    fn face(g0: Nat, s1: OutputKnotSlot, s2: OutputKnotSlot) -> OutputOpeningK2 {
        OutputOpeningK2 {
            g0,
            slots: [s1, s2],
        }
    }

    #[test]
    fn t24_terminal_value_and_the_three_diagnostic_classes() {
        // Immediate: v = g0 = 5.
        let immediate = face(n(5), opad(), opad());
        assert_eq!(
            terminal_value(&immediate),
            TerminalValueResult::Ok { v: n(5) }
        );
        assert_eq!(
            diagnose_output(&immediate),
            OutputDiagnosisResult::LiveImmediate
        );
        assert_eq!(
            classify_output(&immediate),
            OutputClassResult::SemanticLiveOutput
        );

        // Future-only: g0 = 0, v = 2 > 0. LIVE, POSITIVE, NOT PADDING.
        let future = face(n(0), os(n(20), n(2)), opad());
        assert_eq!(terminal_value(&future), TerminalValueResult::Ok { v: n(2) });
        assert_eq!(
            diagnose_output(&future),
            OutputDiagnosisResult::LiveFutureOnly
        );
        assert_eq!(
            classify_output(&future),
            OutputClassResult::SemanticLiveOutput
        );

        // All-zero inactive: v = 0 iff g0 = 0 and m = 0.
        let inactive = face(n(0), opad(), opad());
        assert_eq!(
            terminal_value(&inactive),
            TerminalValueResult::Ok { v: Nat::zero() }
        );
        assert_eq!(
            diagnose_output(&inactive),
            OutputDiagnosisResult::AllZeroInactive
        );
        assert_eq!(
            classify_output(&inactive),
            OutputClassResult::AllZeroInactiveFace
        );

        // The bound is inclusive at V_MAX and refuses at V_MAX + 1, with no
        // partial value on the refusal arm.
        let at_max = face(n(M), opad(), opad());
        assert_eq!(terminal_value(&at_max), TerminalValueResult::Ok { v: n(M) });
        let over_max = face(n(M), os(n(20), n(1)), opad());
        assert_eq!(terminal_value(&over_max), TerminalValueResult::Wrap);
        assert_eq!(
            classify_output(&over_max),
            OutputClassResult::TerminalValueWrap
        );
        assert_eq!(
            diagnose_output(&over_max),
            OutputDiagnosisResult::TerminalValueWrap
        );
    }

    #[test]
    fn t25_two_output_counts_prefix_violation_and_delegation() {
        let live = face(n(5), opad(), opad());
        let future = face(n(0), os(n(20), n(2)), opad());
        let inactive = face(n(0), opad(), opad());
        let wrap = face(n(M), os(n(20), n(1)), opad());

        let cases: Vec<([OutputOpeningK2; 2], OutPosResult)> = vec![
            (
                [inactive.clone(), inactive.clone()],
                OutPosResult::Ok { n_out_pos: 0 },
            ),
            (
                [live.clone(), inactive.clone()],
                OutPosResult::Ok { n_out_pos: 1 },
            ),
            (
                [future.clone(), inactive.clone()],
                OutPosResult::Ok { n_out_pos: 1 },
            ),
            (
                [live.clone(), future.clone()],
                OutPosResult::Ok { n_out_pos: 2 },
            ),
            (
                [inactive.clone(), live.clone()],
                OutPosResult::OutPrefixViolation,
            ),
            ([wrap.clone(), live.clone()], OutPosResult::TerminalValueWrap),
            (
                [live.clone(), wrap.clone()],
                OutPosResult::TerminalValueWrap,
            ),
        ];

        for (outputs, want) in cases {
            assert_eq!(n_out_pos(&outputs), want);
            // The alias delegates identically, refusals included.
            assert_eq!(insertion_count(&outputs), want);
        }
    }

    #[test]
    fn n_out_is_declared_independently_of_k() {
        assert_eq!(PSR1_V1_N_OUT, 2);
        assert_eq!(PSR1_V1_K, 2);
    }

    #[test]
    fn a_future_only_face_is_never_classed_as_padding() {
        // EC-13: the rule `g0 == 0 => non-insert` is NON-CONFORMANT. A
        // future-only face counts inside the positive prefix.
        let future = face(n(0), os(n(20), n(2)), opad());
        let inactive = face(n(0), opad(), opad());
        assert_eq!(
            n_out_pos(&[future, inactive]),
            OutPosResult::Ok { n_out_pos: 1 }
        );
    }

    #[test]
    fn output_class_sums_only_the_active_prefix() {
        // A huge delta in the SUFFIX is outside the sum, exactly as in C5.
        let f = face(n(1), opad(), os(n(20), Nat::pow2(200)));
        assert_eq!(terminal_value(&f), TerminalValueResult::Ok { v: n(1) });
    }
}
