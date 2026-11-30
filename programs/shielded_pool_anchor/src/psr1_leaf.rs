//! PSR-1 Lite V1 atom gates, the two-node leaf commitment and the nullifier
//! identity — Rust layer A (B05).
//!
//! Pure calculators only. Not reachable from any instruction handler.
//!
//! THE TWO-NODE TYPED FOLD, depth 2, bottom-up, both nodes arity 6 at state
//! width 7:
//!
//! ```text
//!   N_GSCRIPT = H_FOLD( CS-01, A0, A1, A2, A3, A4 )
//!   N_LEAF    = H_FOLD( CS-02, N_GSCRIPT, A5, A6, A7, A8 )
//! ```
//!
//! A FLAT NODE, A BINARY TREE, A PER-KNOT NODE and A RE-ASSOCIATED FOLD ARE ALL
//! FORBIDDEN. All nine atoms occur exactly once; `A0..A4` only inside the inner
//! node and `A5..A8` only at the outer node, whose position 1 is the Gscript
//! SUBTREE ROOT and never a raw atom. No tenth atom, type bit, count, validity
//! bit, version, padding sentinel or discriminator is added, and every `m` folds
//! identically.
//!
//! The role tags come from `crate::psr1_identity` and the hash comes from B02's
//! `psr1_hfold::h_fold`. NO SECOND POSEIDON, GRAIN, ARK/MDS OR H_FOLD ENGINE
//! EXISTS HERE, and no role numeral is duplicated as a local literal.
//!
//! WHAT A RETURNED DIGEST IS NOT. Producing an inert digest from supplied
//! canonical atoms confers no COMMIT eligibility, no opening provenance, no
//! membership and no insertion permission. This module runs no `N_t`, evaluates
//! no clause, classifies no output and establishes no tree state.
//! `DATA_PREDICATES_ONLY` stands.
#![allow(dead_code)]

use crate::psr1_fr::{
    assert_canonical_fr, fr_from_raw_int, fr_from_u64, fr_to_bytes32_be, Fr, RawInt,
};
use crate::psr1_hfold::Psr1HFoldError;
use crate::psr1_identity::{
    TAG_PSR1_V1_GSCRIPT_FOLD, TAG_PSR1_V1_LEAF_COMMIT, TAG_PSR1_V1_NULLIFIER_DERIVE,
};

/// The nine leaf atoms, in the frozen slot-major order.
pub(crate) const PSR1_V1_LEAF_ATOM_COUNT: usize = 9;

// ---------------------------------------------------------------------------
// Atom-level encoding gates
// ---------------------------------------------------------------------------

/// EC-22's atom-level `own` gate. The two refusal conditions are evaluated in
/// the frozen order and are disjoint: CANONICALITY FIRST, then the identity
/// locus, which is itself a canonical value.
///
/// This is an atom-level check. It is NOT Baby Jubjub point recovery, NOT
/// subgroup validation and NOT a statement about owner knowledge; those are
/// later batches. The frozen own encoding is E1 and never a sign bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnAtomGateResult {
    OwnAtomAdmitted,
    OwnNonCanonical,
    OwnIdentityLocus,
}

impl OwnAtomGateResult {
    pub(crate) fn outcome_name(&self) -> &'static str {
        match self {
            OwnAtomGateResult::OwnAtomAdmitted => "OWN_ATOM_ADMITTED",
            OwnAtomGateResult::OwnNonCanonical => "OWN_NON_CANONICAL",
            OwnAtomGateResult::OwnIdentityLocus => "OWN_IDENTITY_LOCUS",
        }
    }
}

/// The domain-id ENCODING gate — PART 1 only.
///
/// There is deliberately no `WRONG_DOMAIN` and no `C6_FALSE` arm: finite-set
/// membership in `D_V1` is PART 2 and belongs to `C6`. This gate admits any
/// canonical Fr INCLUDING `0` and `2`, which `C6` separately rejects as
/// non-members. No `u64` cutoff is added to the closed broad observer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DomEncodingGateResult {
    DomEncodingAdmitted,
    DomNonCanonical,
}

impl DomEncodingGateResult {
    pub(crate) fn outcome_name(&self) -> &'static str {
        match self {
            DomEncodingGateResult::DomEncodingAdmitted => "DOM_ENCODING_ADMITTED",
            DomEncodingGateResult::DomNonCanonical => "DOM_NON_CANONICAL",
        }
    }
}

/// Total over every raw request; pure, deterministic and stateless. The caller's
/// `own` is read and never reduced, rewritten or returned.
pub(crate) fn own_atom_validity(own: &RawInt) -> OwnAtomGateResult {
    match fr_from_raw_int(own) {
        Err(_) => OwnAtomGateResult::OwnNonCanonical,
        Ok(fr) => {
            if fr_to_bytes32_be(&fr) == [0u8; 32] {
                OwnAtomGateResult::OwnIdentityLocus
            } else {
                OwnAtomGateResult::OwnAtomAdmitted
            }
        }
    }
}

/// Total over every raw request. Admits `0` and `2`; membership is `C6`'s.
pub(crate) fn dom_encoding_gate(dom: &RawInt) -> DomEncodingGateResult {
    match fr_from_raw_int(dom) {
        Err(_) => DomEncodingGateResult::DomNonCanonical,
        Ok(_) => DomEncodingGateResult::DomEncodingAdmitted,
    }
}

// ---------------------------------------------------------------------------
// The leaf commitment preimage and result
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreimageKnotSlot {
    pub(crate) tau: RawInt,
    pub(crate) delta: RawInt,
}

/// The nine supplied atoms.
///
/// `t` is ABSENT BY DESIGN — it is normalization and validity context, never a
/// leaf atom. `m` is absent too: never an input and never in the fold, so the
/// two slots fold identically whatever their shape. The name is not `Verified*`,
/// `Valid*` or `Eligible*`: frozen authority grants none of those to an
/// arbitrary supplied atom bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeafCommitmentPreimageK2 {
    pub(crate) g0: RawInt,
    pub(crate) slots: [PreimageKnotSlot; 2],
    pub(crate) own: RawInt,
    pub(crate) dom: RawInt,
    pub(crate) r: RawInt,
    pub(crate) nk: RawInt,
}

/// The two inert deterministic roots, and nothing else.
///
/// `gscript_commitment` is observable because topology may not be proved by root
/// comparison alone: with the subtree root visible a suite shows POSITIVELY that
/// `A5..A8` do not enter the inner node.
///
/// ABSENT, DELIBERATELY: any validity or eligibility boolean, a COMMIT outcome,
/// publication or insertion status, a caller-supplied `m`, and any count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeafCommitmentResult {
    pub(crate) gscript_commitment: Fr,
    pub(crate) leaf_commitment: Fr,
}

/// Arithmetic admission refusals of these calculators. Not protocol refusal
/// identities; they allocate nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LeafError {
    /// A supplied atom is negative or `>= p`. Never reduced.
    NonCanonicalAtom { index: usize },
    /// A refusal raised by B02's `h_fold` itself.
    HFold(Psr1HFoldError),
}

/// The nullifier identity preimage: two supplied canonical values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NullifierIdentityPreimage {
    /// The ORIGINAL opening's `nk` — atom `A8`, never an `N_t` image.
    pub(crate) nk: RawInt,
    /// `C` — the ORIGINAL opening's leaf commitment. NOT an append index and
    /// NOT the commitment's `N_t` image.
    pub(crate) leaf_commitment: RawInt,
}

// ---------------------------------------------------------------------------
// The single B02-forwarding helper, and the test-only recorder at its call site
// ---------------------------------------------------------------------------

/// THE ONE PLACE THIS MODULE CALLS THE HASH.
///
/// Every fold performed by this module goes through here, so the `#[cfg(test)]`
/// observation below sees every actual external preimage and every actual
/// returned value, in execution order. Under `cfg(not(test))` the recorder does
/// not exist and this function is a plain forward to unchanged B02.
///
/// It computes nothing itself, chooses no alternate implementation, and changes
/// no result.
fn forward_h_fold(tag: &Fr, children: &[Fr]) -> Result<Fr, LeafError> {
    let tag_bytes = fr_to_bytes32_be(tag);
    let child_bytes: Vec<[u8; 32]> = children.iter().map(fr_to_bytes32_be).collect();
    let child_refs: Vec<&[u8; 32]> = child_bytes.iter().collect();

    let out = crate::psr1_hfold::h_fold(&tag_bytes, &child_refs).map_err(LeafError::HFold)?;

    #[cfg(test)]
    {
        let mut external_inputs: Vec<[u8; 32]> = Vec::with_capacity(child_bytes.len() + 1);
        external_inputs.push(tag_bytes);
        external_inputs.extend_from_slice(&child_bytes);
        fold_recorder::record(external_inputs, out);
    }

    // An H_FOLD output is a field element by construction; the admission is
    // defensive and introduces no new rule.
    assert_canonical_fr(&out).map_err(|_| LeafError::HFold(Psr1HFoldError::PoseidonError))
}

/// The inner node. Five children, six external inputs including the tag.
fn fold_gscript_node(a0: Fr, a1: Fr, a2: Fr, a3: Fr, a4: Fr) -> Result<Fr, LeafError> {
    forward_h_fold(
        &fr_from_u64(TAG_PSR1_V1_GSCRIPT_FOLD),
        &[a0, a1, a2, a3, a4],
    )
}

/// The outer node. Position 1 is the Gscript SUBTREE ROOT, not a raw atom.
fn fold_leaf_node(gscript: Fr, a5: Fr, a6: Fr, a7: Fr, a8: Fr) -> Result<Fr, LeafError> {
    forward_h_fold(
        &fr_from_u64(TAG_PSR1_V1_LEAF_COMMIT),
        &[gscript, a5, a6, a7, a8],
    )
}

// ---------------------------------------------------------------------------
// The owned doors
// ---------------------------------------------------------------------------

/// THE PURE LEAF CALCULATOR.
///
/// Admits the nine atoms in index order, then performs exactly two folds and
/// returns exactly two values. It does not normalize a schedule, evaluate a
/// clause, classify an output, prove COMMIT eligibility, establish membership or
/// establish opening provenance.
pub(crate) fn compute_leaf_commitment(
    preimage: &LeafCommitmentPreimageK2,
) -> Result<LeafCommitmentResult, LeafError> {
    // A0 g0 · A1 tau_1 · A2 delta_1 · A3 tau_2 · A4 delta_2 · A5 own · A6 dom ·
    // A7 r · A8 nk — the frozen 0-based order, each atom exactly once.
    let raw_atoms: [&RawInt; PSR1_V1_LEAF_ATOM_COUNT] = [
        &preimage.g0,
        &preimage.slots[0].tau,
        &preimage.slots[0].delta,
        &preimage.slots[1].tau,
        &preimage.slots[1].delta,
        &preimage.own,
        &preimage.dom,
        &preimage.r,
        &preimage.nk,
    ];

    let mut atoms: Vec<Fr> = Vec::with_capacity(PSR1_V1_LEAF_ATOM_COUNT);
    for (index, raw) in raw_atoms.iter().enumerate() {
        match fr_from_raw_int(raw) {
            Ok(fr) => atoms.push(fr),
            Err(_) => return Err(LeafError::NonCanonicalAtom { index }),
        }
    }

    let gscript_commitment = fold_gscript_node(atoms[0], atoms[1], atoms[2], atoms[3], atoms[4])?;
    let leaf_commitment =
        fold_leaf_node(gscript_commitment, atoms[5], atoms[6], atoms[7], atoms[8])?;

    Ok(LeafCommitmentResult {
        gscript_commitment,
        leaf_commitment,
    })
}

/// THE NULLIFIER IDENTITY — `NF = H_FOLD(CS-03, nk, C)`, arity 3, width 4.
///
/// The role tag is external input 0 and the two semantic children follow in the
/// frozen order `nk` THEN `C`. Returns one canonical Fr.
///
/// THE RETURNED VALUE IS AN IDENTITY, NOT A STATUS. It confers no provenance, no
/// C1-C6 validity, no COMMIT eligibility, no unusedness, no single use and no
/// insertion. There is no append-position variant, no successor nullifier, and
/// no shard, deployment, account or state argument. Active-prefix ordering,
/// duplicate enforcement and the slot-pad numeral are later batches.
pub(crate) fn derive_nullifier_identity(
    preimage: &NullifierIdentityPreimage,
) -> Result<Fr, LeafError> {
    let nk = fr_from_raw_int(&preimage.nk).map_err(|_| LeafError::NonCanonicalAtom { index: 0 })?;
    let c = fr_from_raw_int(&preimage.leaf_commitment)
        .map_err(|_| LeafError::NonCanonicalAtom { index: 1 })?;

    forward_h_fold(&fr_from_u64(TAG_PSR1_V1_NULLIFIER_DERIVE), &[nk, c])
}

// ===========================================================================
// TEST-ONLY FOLD RECORDER
//
// Everything below is `#[cfg(test)]`. It is absent from any non-test build, so
// no trace, callback, I/O or metadata becomes a production API.
// ===========================================================================

#[cfg(test)]
pub(crate) mod fold_recorder {
    use std::cell::RefCell;

    /// One actual call: the ordered EXTERNAL inputs (index 0 is the role tag)
    /// and the actual returned value.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct FoldCall {
        pub(crate) external_inputs: Vec<[u8; 32]>,
        pub(crate) output: [u8; 32],
    }

    thread_local! {
        /// `None` means NOT RECORDING. The recorder is explicitly scoped: it is
        /// armed immediately before one operation and disarmed immediately
        /// after, so no record can leak between operations or between threads.
        static ACTIVE: RefCell<Option<Vec<FoldCall>>> = const { RefCell::new(None) };
    }

    /// Arm the recorder, discarding anything a previous scope left behind.
    pub(crate) fn begin() {
        ACTIVE.with(|a| *a.borrow_mut() = Some(Vec::new()));
    }

    /// Disarm and return what was actually recorded.
    pub(crate) fn take() -> Vec<FoldCall> {
        ACTIVE.with(|a| a.borrow_mut().take()).unwrap_or_default()
    }

    /// Disarm and discard.
    pub(crate) fn clear() {
        ACTIVE.with(|a| *a.borrow_mut() = None);
    }

    pub(crate) fn record(external_inputs: Vec<[u8; 32]>, output: [u8; 32]) {
        ACTIVE.with(|a| {
            if let Some(calls) = a.borrow_mut().as_mut() {
                calls.push(FoldCall {
                    external_inputs,
                    output,
                });
            }
        });
    }

    /// Run one operation with the recorder armed, returning its result and the
    /// actual calls it made. Clears before AND after.
    pub(crate) fn scoped<T>(f: impl FnOnce() -> T) -> (T, Vec<FoldCall>) {
        clear();
        begin();
        let value = f();
        let calls = take();
        clear();
        (value, calls)
    }
}

// ===========================================================================
// TEST-ONLY PARITY TRANSPORT
//
// Everything below is `#[cfg(test)]`. No production code path reaches it and
// nothing here is exported from the crate. It creates no production API.
//
// It receives INPUTS ONLY. No expectation, verdict, proposed output, trace,
// topology description, reference answer or expected digest crosses into Rust,
// and none is representable in the request grammar below.
// ===========================================================================

#[cfg(test)]
pub(crate) mod parity_transport {
    use super::*;
    use crate::psr1_fr::{
        fr_from_bytes32_be, fr_from_raw_u128, fr_from_raw_u64, is_canonical_fr, FrError, Nat,
    };
    use crate::psr1_schedule as sched;
    use crate::psr1_validity as val;
    use crate::psr1_validity::output_class as oc;

    pub(crate) const CARRIER: &str = "PSR1_CONTRACT_CASES_V1";
    pub(crate) const BEGIN_SENTINEL: &str = "<<<PSR1_CONTRACT_V1_BEGIN>>>";
    pub(crate) const END_SENTINEL: &str = "<<<PSR1_CONTRACT_V1_END>>>";
    pub(crate) const CARRIER_HEADER: &str = "PSR1_CONTRACT_V1";

    // Mechanical transport bounds. These are NOT PSR semantic caps: the pure
    // functions above accept arbitrary finite lists and integers, and exceeding
    // an envelope bound is an ABORT, never MERGE-CAP, C5 or a canonicality
    // verdict.
    pub(crate) const MAX_ENVELOPE_BYTES: usize = 65_536;
    pub(crate) const MAX_CASES: usize = 128;
    pub(crate) const MAX_CASE_BYTES: usize = 16_384;
    pub(crate) const MAX_INT_DIGITS: usize = 1_024;
    pub(crate) const MAX_CONTRIBUTIONS: usize = 128;
    pub(crate) const MAX_CASE_ID_CHARS: usize = 64;

    // -- request parsing ---------------------------------------------------

    struct Case {
        id: String,
        op: String,
        fields: Vec<String>,
    }

    fn valid_case_id(id: &str) -> bool {
        !id.is_empty()
            && id.chars().count() <= MAX_CASE_ID_CHARS
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'/' || b == b'-')
    }

    /// The frozen integer grammar: `0`, `[1-9][0-9]*` or `-[1-9][0-9]*`. No
    /// plus, no leading zeros, no negative zero, no exponent, no decimal
    /// fraction, no whitespace, and no JS-number conversion anywhere.
    fn parse_int(s: &str) -> Option<RawInt> {
        let (negative, digits) = match s.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        if digits.is_empty() || digits.len() > MAX_INT_DIGITS {
            return None;
        }
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if digits.len() > 1 && digits.starts_with('0') {
            return None;
        }
        if negative && digits == "0" {
            return None;
        }
        Some(RawInt::from_parts(negative, Nat::from_dec_digits(digits)?))
    }

    /// Schedule, validity and output operations admit NON-NEGATIVE integers
    /// only. A negative there is transport/API misuse and aborts the envelope;
    /// it is never a schedule refusal and never a clause witness.
    fn parse_nat(s: &str) -> Option<Nat> {
        let raw = parse_int(s)?;
        if raw.is_negative() {
            return None;
        }
        Some(raw.magnitude().clone())
    }

    fn parse_count(s: &str) -> Option<usize> {
        let n = parse_nat(s)?;
        let v = n.to_u64()?;
        if v as usize > MAX_CONTRIBUTIONS {
            return None;
        }
        Some(v as usize)
    }

    /// `;` between pairs, `,` inside each `(tau, delta)` pair, `-` for the
    /// empty list ONLY.
    fn parse_knot_list(s: &str) -> Option<Vec<(Nat, Nat)>> {
        if s == "-" {
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        for pair in s.split(';') {
            let mut parts = pair.split(',');
            let tau = parse_nat(parts.next()?)?;
            let delta = parse_nat(parts.next()?)?;
            if parts.next().is_some() {
                return None;
            }
            out.push((tau, delta));
        }
        if out.len() > MAX_CONTRIBUTIONS {
            return None;
        }
        Some(out)
    }

    /// Lowercase, even-length hex with its ACTUAL length retained, or `-` for
    /// the empty byte string. Malformed hex is a transport error; well-formed
    /// 31- and 33-byte data reaches the decoder and is refused there.
    fn parse_hex(s: &str) -> Option<Vec<u8>> {
        if s == "-" {
            return Some(Vec::new());
        }
        if s.is_empty() || s.len() % 2 != 0 {
            return None;
        }
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.chunks(2) {
            let hi = hex_val(chunk[0])?;
            let lo = hex_val(chunk[1])?;
            out.push((hi << 4) | lo);
        }
        Some(out)
    }

    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }

    fn parse_envelope(raw: &str) -> Result<Vec<Case>, String> {
        if raw.len() > MAX_ENVELOPE_BYTES {
            return Err("E01_ENVELOPE_TOO_LARGE".to_string());
        }
        let mut lines = raw.split('\n');
        let header = lines.next().ok_or("E02_MISSING_HEADER")?;
        if header != CARRIER_HEADER {
            return Err("E03_BAD_HEADER".to_string());
        }

        let mut cases: Vec<Case> = Vec::new();
        let mut previous_id: Option<String> = None;

        for line in lines {
            // EVERY line after the header must be an actual case line. An empty
            // line is malformed frame content and is REFUSED, never skipped:
            // trimming or filtering it would let malformed content pass into
            // validity. This deliberately also rejects a terminal newline, so
            // the producer must emit the carrier without one.
            if line.is_empty() {
                return Err("E11_EMPTY_CASE_LINE".to_string());
            }
            if line.len() > MAX_CASE_BYTES {
                return Err("E04_CASE_TOO_LARGE".to_string());
            }
            let mut fields = line.split('|').map(|s| s.to_string());
            let id = fields.next().ok_or("E05_MISSING_ID")?;
            let op = fields.next().ok_or("E06_MISSING_OP")?;
            if !valid_case_id(&id) {
                return Err("E07_BAD_CASE_ID".to_string());
            }
            // Strictly ascending, which also makes duplicates impossible.
            if let Some(prev) = &previous_id {
                if id.as_str() <= prev.as_str() {
                    return Err("E08_IDS_NOT_STRICTLY_ASCENDING".to_string());
                }
            }
            previous_id = Some(id.clone());
            cases.push(Case {
                id,
                op,
                fields: fields.collect(),
            });
            if cases.len() > MAX_CASES {
                return Err("E09_TOO_MANY_CASES".to_string());
            }
        }

        // A PRESENT carrier is a transport request and must carry at least one
        // case. An empty carrier aborts rather than emitting an empty frame.
        if cases.is_empty() {
            return Err("E10_EMPTY_CARRIER".to_string());
        }
        Ok(cases)
    }

    // -- response emission -------------------------------------------------

    fn hex32(bytes: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes.iter() {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn fr_hex(fr: &Fr) -> String {
        hex32(&fr_to_bytes32_be(fr))
    }

    fn json_str(s: &str) -> String {
        // Every string emitted here comes from a restricted grammar — case IDs,
        // operation names, fixed outcome names, lowercase hex and canonical
        // decimal — so no escape sequence is reachable and no JSON library or
        // manifest change is needed.
        format!("\"{}\"", s)
    }

    fn refusal_reason(e: FrError) -> &'static str {
        match e {
            FrError::NonCanonical => "NON_CANONICAL_FR",
            FrError::BadByteLength { .. } => "BAD_BYTE_LENGTH",
            FrError::OutsideU64 => "OUTSIDE_U64",
            FrError::OutsideU128 => "OUTSIDE_U128",
        }
    }

    /// One case's outcome. `Data` is a successful call, INCLUDING a semantic
    /// refusal, which is a DATA result with its own one-arm or nested shape.
    /// `ApiRefusal` is a well-formed input refused by the arithmetic/embedding
    /// API. Anything else aborts the whole envelope.
    enum Outcome {
        Data {
            value: String,
            fold_calls: Option<String>,
        },
        ApiRefusal {
            reason: &'static str,
        },
    }

    fn data(value: String) -> Outcome {
        Outcome::Data {
            value,
            fold_calls: None,
        }
    }

    fn outcome_only(name: &str) -> String {
        format!("{{\"outcome\":{}}}", json_str(name))
    }

    fn slots_json(slots: &[sched::KnotSlot]) -> String {
        let parts: Vec<String> = slots
            .iter()
            .map(|s| {
                format!(
                    "{{\"tau\":{},\"delta\":{}}}",
                    json_str(&s.tau.to_dec_string()),
                    json_str(&s.delta.to_dec_string())
                )
            })
            .collect();
        format!("[{}]", parts.join(","))
    }

    fn schedule_json(r: &sched::ScheduleResult) -> String {
        match r {
            sched::ScheduleResult::Refused(x) => outcome_only(x.outcome_name()),
            sched::ScheduleResult::Success(s) => schedule_success_json(s),
        }
    }

    fn schedule_success_json(s: &sched::ScheduleSuccess) -> String {
        format!(
            "{{\"outcome\":\"SUCCESS_CANONICAL_K2\",\"g0Prime\":{},\"slots\":{}}}",
            json_str(&s.g0_prime.to_dec_string()),
            slots_json(&s.slots)
        )
    }

    fn fold_calls_json(calls: &[fold_recorder::FoldCall]) -> String {
        let parts: Vec<String> = calls
            .iter()
            .map(|c| {
                let inputs: Vec<String> = c
                    .external_inputs
                    .iter()
                    .map(|b| json_str(&hex32(b)))
                    .collect();
                format!(
                    "{{\"externalInputs\":[{}],\"output\":{}}}",
                    inputs.join(","),
                    json_str(&hex32(&c.output))
                )
            })
            .collect();
        format!("[{}]", parts.join(","))
    }

    // -- per-operation evaluation -----------------------------------------

    fn need(fields: &[String], n: usize) -> Result<(), String> {
        if fields.len() != n {
            return Err(format!("E20_BAD_ARITY_EXPECTED_{}", n));
        }
        Ok(())
    }

    fn int_at(fields: &[String], i: usize) -> Result<RawInt, String> {
        parse_int(&fields[i]).ok_or_else(|| format!("E21_BAD_INTEGER_AT_{}", i))
    }

    fn nat_at(fields: &[String], i: usize) -> Result<Nat, String> {
        parse_nat(&fields[i]).ok_or_else(|| format!("E22_BAD_NON_NEGATIVE_AT_{}", i))
    }

    fn contributions_at(
        fields: &[String],
        count_index: usize,
        list_index: usize,
    ) -> Result<Vec<sched::Contribution>, String> {
        let declared = parse_count(&fields[count_index])
            .ok_or_else(|| format!("E23_BAD_COUNT_AT_{}", count_index))?;
        let pairs = parse_knot_list(&fields[list_index])
            .ok_or_else(|| format!("E24_BAD_KNOT_LIST_AT_{}", list_index))?;
        // The declared count must equal the ACTUAL list length.
        if declared != pairs.len() {
            return Err("E25_COUNT_LIST_LENGTH_MISMATCH".to_string());
        }
        Ok(pairs
            .into_iter()
            .map(|(tau, delta)| sched::Contribution { tau, delta })
            .collect())
    }

    fn output_face(fields: &[String], base: usize) -> Result<oc::OutputOpeningK2, String> {
        Ok(oc::OutputOpeningK2 {
            g0: nat_at(fields, base)?,
            slots: [
                oc::OutputKnotSlot {
                    tau: nat_at(fields, base + 1)?,
                    delta: nat_at(fields, base + 2)?,
                },
                oc::OutputKnotSlot {
                    tau: nat_at(fields, base + 3)?,
                    delta: nat_at(fields, base + 4)?,
                },
            ],
        })
    }

    fn evaluate_case(case: &Case) -> Result<Outcome, String> {
        let f = &case.fields;
        match case.op.as_str() {
            "FR_CHECK" => {
                need(f, 1)?;
                let raw = int_at(f, 0)?;
                // A negative or over-wide request is simply not canonical.
                let canonical = match raw.magnitude().to_be_bytes_32() {
                    Some(b) if !raw.is_negative() => is_canonical_fr(&b),
                    _ => false,
                };
                Ok(data(if canonical { "true" } else { "false" }.to_string()))
            }
            "FR_ASSERT" | "FR_ENCODE" => {
                need(f, 1)?;
                let raw = int_at(f, 0)?;
                match fr_from_raw_int(&raw) {
                    Ok(fr) => Ok(data(json_str(&fr_hex(&fr)))),
                    Err(e) => Ok(Outcome::ApiRefusal {
                        reason: refusal_reason(e),
                    }),
                }
            }
            "FR_DECODE" => {
                need(f, 1)?;
                let bytes = parse_hex(&f[0]).ok_or("E26_BAD_HEX")?;
                match fr_from_bytes32_be(&bytes) {
                    Ok(fr) => Ok(data(json_str(&fr_hex(&fr)))),
                    Err(e) => Ok(Outcome::ApiRefusal {
                        reason: refusal_reason(e),
                    }),
                }
            }
            "U64" => {
                need(f, 1)?;
                let raw = int_at(f, 0)?;
                match fr_from_raw_u64(&raw) {
                    Ok(fr) => Ok(data(json_str(&fr_hex(&fr)))),
                    Err(e) => Ok(Outcome::ApiRefusal {
                        reason: refusal_reason(e),
                    }),
                }
            }
            "U128" => {
                need(f, 1)?;
                let raw = int_at(f, 0)?;
                match fr_from_raw_u128(&raw) {
                    Ok(fr) => Ok(data(json_str(&fr_hex(&fr)))),
                    Err(e) => Ok(Outcome::ApiRefusal {
                        reason: refusal_reason(e),
                    }),
                }
            }
            "NT" => {
                need(f, 4)?;
                let g0 = nat_at(f, 0)?;
                let t = nat_at(f, 1)?;
                let contributions = contributions_at(f, 2, 3)?;
                let r = sched::construct_successor_schedule(&g0, &contributions, &t);
                Ok(data(schedule_json(&r)))
            }
            "STAGES" => {
                need(f, 6)?;
                let t = nat_at(f, 0)?;
                let consumed_g0 = nat_at(f, 1)?;
                let consumed_pairs = parse_knot_list(&f[2]).ok_or("E24_BAD_KNOT_LIST_AT_2")?;
                if consumed_pairs.len() != sched::PSR1_V1_K {
                    return Err("E27_CONSUMED_FACE_NOT_K".to_string());
                }
                let successor_g0 = nat_at(f, 3)?;
                let contributions = contributions_at(f, 4, 5)?;

                let consumed = sched::ConsumedOpeningK2 {
                    g0: consumed_g0,
                    slots: [
                        sched::KnotSlot {
                            tau: consumed_pairs[0].0.clone(),
                            delta: consumed_pairs[0].1.clone(),
                        },
                        sched::KnotSlot {
                            tau: consumed_pairs[1].0.clone(),
                            delta: consumed_pairs[1].1.clone(),
                        },
                    ],
                };
                let successor = sched::ProposedSuccessorConstruction {
                    g0: successor_g0,
                    contributions,
                };
                let r =
                    sched::normalize_consumed_then_construct_successor(&consumed, &successor, &t);
                let value = match &r {
                    sched::ConsumedSuccessorStageResult::ConsumedStageRefused {
                        consumed_stage,
                    } => format!(
                        "{{\"outcome\":\"CONSUMED_STAGE_REFUSED\",\"consumedStage\":{}}}",
                        outcome_only(consumed_stage.outcome_name())
                    ),
                    sched::ConsumedSuccessorStageResult::BothStagesEvaluated {
                        consumed_stage,
                        successor_stage,
                    } => format!(
                        "{{\"outcome\":\"BOTH_STAGES_EVALUATED\",\"consumedStage\":{},\"successorStage\":{}}}",
                        schedule_success_json(consumed_stage),
                        schedule_json(successor_stage)
                    ),
                };
                Ok(data(value))
            }
            "VALIDITY" => {
                need(f, 7)?;
                let opening = val::CandidateOpeningK2 {
                    g0: nat_at(f, 0)?,
                    t: nat_at(f, 1)?,
                    dom: nat_at(f, 2)?,
                    slots: [
                        val::CandidateKnotSlot {
                            tau: nat_at(f, 3)?,
                            delta: nat_at(f, 4)?,
                        },
                        val::CandidateKnotSlot {
                            tau: nat_at(f, 5)?,
                            delta: nat_at(f, 6)?,
                        },
                    ],
                };
                let r = val::evaluate_candidate_clause_validity(&opening);
                let failed: Vec<String> =
                    r.failed_clauses.iter().map(|c| json_str(c.name())).collect();
                let value = format!(
                    "{{\"clauses\":{{\"C1\":{},\"C2\":{},\"C3\":{},\"C4\":{},\"C5\":{},\"C6\":{}}},\"m\":{},\"failedClauses\":[{}]}}",
                    r.clauses.c1,
                    r.clauses.c2,
                    r.clauses.c3,
                    r.clauses.c4,
                    r.clauses.c5,
                    r.clauses.c6,
                    r.m,
                    failed.join(",")
                );
                Ok(data(value))
            }
            "OWN" => {
                need(f, 1)?;
                let raw = int_at(f, 0)?;
                Ok(data(outcome_only(own_atom_validity(&raw).outcome_name())))
            }
            "DOM" => {
                need(f, 1)?;
                let raw = int_at(f, 0)?;
                Ok(data(outcome_only(dom_encoding_gate(&raw).outcome_name())))
            }
            "LEAF" => {
                need(f, PSR1_V1_LEAF_ATOM_COUNT)?;
                let mut atoms: Vec<RawInt> = Vec::with_capacity(PSR1_V1_LEAF_ATOM_COUNT);
                for i in 0..PSR1_V1_LEAF_ATOM_COUNT {
                    atoms.push(int_at(f, i)?);
                }
                let preimage = LeafCommitmentPreimageK2 {
                    g0: atoms[0].clone(),
                    slots: [
                        PreimageKnotSlot {
                            tau: atoms[1].clone(),
                            delta: atoms[2].clone(),
                        },
                        PreimageKnotSlot {
                            tau: atoms[3].clone(),
                            delta: atoms[4].clone(),
                        },
                    ],
                    own: atoms[5].clone(),
                    dom: atoms[6].clone(),
                    r: atoms[7].clone(),
                    nk: atoms[8].clone(),
                };
                let (result, calls) = fold_recorder::scoped(|| compute_leaf_commitment(&preimage));
                match result {
                    Ok(leaf) => Ok(Outcome::Data {
                        value: format!(
                            "{{\"gscriptCommitment\":{},\"leafCommitment\":{}}}",
                            json_str(&fr_hex(&leaf.gscript_commitment)),
                            json_str(&fr_hex(&leaf.leaf_commitment))
                        ),
                        fold_calls: Some(fold_calls_json(&calls)),
                    }),
                    Err(LeafError::NonCanonicalAtom { .. }) => Ok(Outcome::ApiRefusal {
                        reason: "NON_CANONICAL_FR",
                    }),
                    Err(LeafError::HFold(_)) => Err("E30_HFOLD_REFUSAL".to_string()),
                }
            }
            "NF" => {
                need(f, 2)?;
                let preimage = NullifierIdentityPreimage {
                    nk: int_at(f, 0)?,
                    leaf_commitment: int_at(f, 1)?,
                };
                let (result, calls) =
                    fold_recorder::scoped(|| derive_nullifier_identity(&preimage));
                match result {
                    Ok(nf) => Ok(Outcome::Data {
                        value: json_str(&fr_hex(&nf)),
                        fold_calls: Some(fold_calls_json(&calls)),
                    }),
                    Err(LeafError::NonCanonicalAtom { .. }) => Ok(Outcome::ApiRefusal {
                        reason: "NON_CANONICAL_FR",
                    }),
                    Err(LeafError::HFold(_)) => Err("E30_HFOLD_REFUSAL".to_string()),
                }
            }
            "TERMINAL" => {
                need(f, 5)?;
                let face = output_face(f, 0)?;
                let value = match oc::terminal_value(&face) {
                    oc::TerminalValueResult::Wrap => outcome_only("TERMINAL_VALUE_WRAP"),
                    oc::TerminalValueResult::Ok { v } => format!(
                        "{{\"outcome\":\"TERMINAL_VALUE_OK\",\"v\":{}}}",
                        json_str(&v.to_dec_string())
                    ),
                };
                Ok(data(value))
            }
            "CLASSIFY" => {
                need(f, 5)?;
                let face = output_face(f, 0)?;
                let name = match oc::classify_output(&face) {
                    oc::OutputClassResult::SemanticLiveOutput => "SEMANTIC_LIVE_OUTPUT",
                    oc::OutputClassResult::AllZeroInactiveFace => "ALL_ZERO_INACTIVE_FACE",
                    oc::OutputClassResult::TerminalValueWrap => "TERMINAL_VALUE_WRAP",
                };
                Ok(data(outcome_only(name)))
            }
            "DIAGNOSE" => {
                need(f, 5)?;
                let face = output_face(f, 0)?;
                let name = match oc::diagnose_output(&face) {
                    oc::OutputDiagnosisResult::LiveImmediate => "LIVE_IMMEDIATE",
                    oc::OutputDiagnosisResult::LiveFutureOnly => "LIVE_FUTURE_ONLY",
                    oc::OutputDiagnosisResult::AllZeroInactive => "ALL_ZERO_INACTIVE",
                    oc::OutputDiagnosisResult::TerminalValueWrap => "TERMINAL_VALUE_WRAP",
                };
                Ok(data(outcome_only(name)))
            }
            "OUT_POS" | "INSERTION_COUNT" => {
                need(f, 10)?;
                let outputs = [output_face(f, 0)?, output_face(f, 5)?];
                let r = if case.op == "OUT_POS" {
                    oc::n_out_pos(&outputs)
                } else {
                    oc::insertion_count(&outputs)
                };
                let value = match r {
                    oc::OutPosResult::Ok { n_out_pos } => {
                        format!("{{\"outcome\":\"OUT_POS_OK\",\"nOutPos\":{}}}", n_out_pos)
                    }
                    oc::OutPosResult::OutPrefixViolation => outcome_only("OUT_PREFIX_VIOLATION"),
                    oc::OutPosResult::TerminalValueWrap => outcome_only("TERMINAL_VALUE_WRAP"),
                };
                Ok(data(value))
            }
            other => Err(format!("E40_UNKNOWN_OPERATION_{}", other)),
        }
    }

    /// The parity transport entry point.
    ///
    /// STATE 0: the carrier is ABSENT — no transport request exists. Return
    /// immediately, emit nothing, exit 0. This is the only inert path and it is
    /// what keeps an ordinary `cargo test` green.
    ///
    /// A PRESENT carrier is a transport request and must carry at least one
    /// case. Any envelope, arity, grammar or unknown-operation fault PANICS, so
    /// no BEGIN token is emitted and the whole run fails: a transport fault can
    /// never be reclassified as a successful semantic refusal.
    #[test]
    fn emit_contract_results() {
        let raw = match std::env::var(CARRIER) {
            Err(std::env::VarError::NotPresent) => return,
            Err(std::env::VarError::NotUnicode(_)) => {
                panic!("PSR1_CONTRACT_MALFORMED_ENVELOPE: E00_ENVELOPE_NOT_UNICODE")
            }
            Ok(s) => s,
        };

        let cases = match parse_envelope(&raw) {
            Ok(c) => c,
            Err(code) => panic!("PSR1_CONTRACT_MALFORMED_ENVELOPE: {}", code),
        };

        // Every case is evaluated BEFORE any output is written, so an abort
        // produces no frame at all rather than a truncated one.
        let mut lines: Vec<String> = Vec::with_capacity(cases.len());
        for case in &cases {
            let outcome = match evaluate_case(case) {
                Ok(o) => o,
                Err(code) => panic!(
                    "PSR1_CONTRACT_MALFORMED_ENVELOPE: {} (case {})",
                    code, case.id
                ),
            };
            let line = match outcome {
                Outcome::Data {
                    value,
                    fold_calls: None,
                } => format!(
                    "{{\"id\":{},\"op\":{},\"kind\":\"DATA\",\"value\":{}}}",
                    json_str(&case.id),
                    json_str(&case.op),
                    value
                ),
                Outcome::Data {
                    value,
                    fold_calls: Some(calls),
                } => format!(
                    "{{\"id\":{},\"op\":{},\"kind\":\"DATA\",\"value\":{},\"foldCalls\":{}}}",
                    json_str(&case.id),
                    json_str(&case.op),
                    value,
                    calls
                ),
                Outcome::ApiRefusal { reason } => format!(
                    "{{\"id\":{},\"op\":{},\"kind\":\"API_REFUSAL\",\"reason\":{}}}",
                    json_str(&case.id),
                    json_str(&case.op),
                    json_str(reason)
                ),
            };
            lines.push(line);
        }

        println!("{}", BEGIN_SENTINEL);
        for line in &lines {
            println!("{}", line);
        }
        println!("{}", END_SENTINEL);
    }
}

// ---------------------------------------------------------------------------
// In-module tests — topology and gate pins taken DIRECTLY from the frozen
// encoding objects. No B03 or B04 result value is copied here.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psr1_fr::Nat;

    fn raw(v: u64) -> RawInt {
        RawInt::non_negative(Nat::from_u64(v))
    }

    fn preimage(atoms: [u64; 9]) -> LeafCommitmentPreimageK2 {
        LeafCommitmentPreimageK2 {
            g0: raw(atoms[0]),
            slots: [
                PreimageKnotSlot {
                    tau: raw(atoms[1]),
                    delta: raw(atoms[2]),
                },
                PreimageKnotSlot {
                    tau: raw(atoms[3]),
                    delta: raw(atoms[4]),
                },
            ],
            own: raw(atoms[5]),
            dom: raw(atoms[6]),
            r: raw(atoms[7]),
            nk: raw(atoms[8]),
        }
    }

    fn tag_bytes(tag: u64) -> [u8; 32] {
        fr_to_bytes32_be(&fr_from_u64(tag))
    }

    #[test]
    fn role_numerals_come_from_the_identity_registry() {
        assert_eq!(TAG_PSR1_V1_GSCRIPT_FOLD, 9);
        assert_eq!(TAG_PSR1_V1_LEAF_COMMIT, 10);
        assert_eq!(TAG_PSR1_V1_NULLIFIER_DERIVE, 11);
        assert_eq!(
            PSR1_V1_LEAF_ATOM_COUNT,
            crate::psr1_identity::PSR1_LITE_V1_LEAF_ATOM_COUNT
        );
    }

    #[test]
    fn leaf_makes_exactly_two_calls_with_the_frozen_topology() {
        let p = preimage([5, 20, 2, 30, 3, 7, 1, 11, 13]);
        let (result, calls) = fold_recorder::scoped(|| compute_leaf_commitment(&p));
        let leaf = result.expect("canonical atoms admitted");

        assert_eq!(calls.len(), 2, "exactly two folds");

        // Call 1 — N_GSCRIPT: CS-01 at external position 0, then A0..A4.
        let g = &calls[0];
        assert_eq!(g.external_inputs.len(), 6, "external arity 6");
        assert_eq!(g.external_inputs[0], tag_bytes(TAG_PSR1_V1_GSCRIPT_FOLD));
        for (i, v) in [5u64, 20, 2, 30, 3].iter().enumerate() {
            assert_eq!(g.external_inputs[i + 1], tag_bytes(*v), "A{}", i);
        }
        assert_eq!(g.output, fr_to_bytes32_be(&leaf.gscript_commitment));

        // Call 2 — N_LEAF: CS-02, the SUBTREE ROOT at position 1, then A5..A8.
        let l = &calls[1];
        assert_eq!(l.external_inputs.len(), 6, "external arity 6");
        assert_eq!(l.external_inputs[0], tag_bytes(TAG_PSR1_V1_LEAF_COMMIT));
        assert_eq!(
            l.external_inputs[1], g.output,
            "position 1 is the subtree edge, never an atom"
        );
        for (i, v) in [7u64, 1, 11, 13].iter().enumerate() {
            assert_eq!(l.external_inputs[i + 2], tag_bytes(*v), "A{}", i + 5);
        }
        assert_eq!(l.output, fr_to_bytes32_be(&leaf.leaf_commitment));
    }

    #[test]
    fn outer_atoms_do_not_enter_the_inner_node() {
        let a = preimage([5, 20, 2, 30, 3, 7, 1, 11, 13]);
        let b = preimage([5, 20, 2, 30, 3, 70, 1, 11, 13]); // A5 changed only
        let ra = compute_leaf_commitment(&a).unwrap();
        let rb = compute_leaf_commitment(&b).unwrap();
        assert_eq!(
            ra.gscript_commitment, rb.gscript_commitment,
            "A5 must not reach N_GSCRIPT"
        );
        assert_ne!(ra.leaf_commitment, rb.leaf_commitment);
    }

    #[test]
    fn every_inner_atom_is_load_bearing() {
        let base = [5u64, 20, 2, 30, 3, 7, 1, 11, 13];
        let reference = compute_leaf_commitment(&preimage(base)).unwrap();
        for i in 0..5 {
            let mut changed = base;
            changed[i] += 1;
            let r = compute_leaf_commitment(&preimage(changed)).unwrap();
            assert_ne!(
                r.gscript_commitment, reference.gscript_commitment,
                "atom A{} must change N_GSCRIPT",
                i
            );
        }
    }

    #[test]
    fn nf_makes_exactly_one_call_at_arity_three() {
        let p = NullifierIdentityPreimage {
            nk: raw(13),
            leaf_commitment: raw(99),
        };
        let (result, calls) = fold_recorder::scoped(|| derive_nullifier_identity(&p));
        let nf = result.expect("canonical inputs admitted");
        assert_eq!(calls.len(), 1);
        let c = &calls[0];
        assert_eq!(c.external_inputs.len(), 3, "external arity 3");
        assert_eq!(c.external_inputs[0], tag_bytes(TAG_PSR1_V1_NULLIFIER_DERIVE));
        assert_eq!(c.external_inputs[1], tag_bytes(13), "nk first");
        assert_eq!(c.external_inputs[2], tag_bytes(99), "C second");
        assert_eq!(c.output, fr_to_bytes32_be(&nf));
    }

    #[test]
    fn nf_ordering_is_not_symmetric() {
        let ab = derive_nullifier_identity(&NullifierIdentityPreimage {
            nk: raw(13),
            leaf_commitment: raw(99),
        })
        .unwrap();
        let ba = derive_nullifier_identity(&NullifierIdentityPreimage {
            nk: raw(99),
            leaf_commitment: raw(13),
        })
        .unwrap();
        assert_ne!(ab, ba, "swapping nk and C must change NF");
    }

    #[test]
    fn nf_uses_the_supplied_c_not_a_derived_one() {
        // Two different C values give two different NF values, so the door
        // cannot be silently substituting some other commitment.
        let a = derive_nullifier_identity(&NullifierIdentityPreimage {
            nk: raw(13),
            leaf_commitment: raw(99),
        })
        .unwrap();
        let b = derive_nullifier_identity(&NullifierIdentityPreimage {
            nk: raw(13),
            leaf_commitment: raw(100),
        })
        .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn every_m_folds_with_the_same_topology() {
        // m = 0, 1 and 2 all produce exactly two calls at arity 6.
        for slots in [[0u64, 0, 0, 0], [20, 2, 0, 0], [20, 2, 30, 3]] {
            let p = preimage([5, slots[0], slots[1], slots[2], slots[3], 7, 1, 11, 13]);
            let (r, calls) = fold_recorder::scoped(|| compute_leaf_commitment(&p));
            assert!(r.is_ok());
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0].external_inputs.len(), 6);
            assert_eq!(calls[1].external_inputs.len(), 6);
        }
    }

    #[test]
    fn non_canonical_atoms_reach_admission_and_are_refused_by_index() {
        let p_modulus = crate::psr1_fr::fr_modulus_nat();
        let mut p = preimage([5, 20, 2, 30, 3, 7, 1, 11, 13]);
        p.own = RawInt::non_negative(p_modulus.clone());
        assert_eq!(
            compute_leaf_commitment(&p),
            Err(LeafError::NonCanonicalAtom { index: 5 })
        );

        let mut p = preimage([5, 20, 2, 30, 3, 7, 1, 11, 13]);
        p.g0 = RawInt::from_parts(true, Nat::from_u64(1));
        assert_eq!(
            compute_leaf_commitment(&p),
            Err(LeafError::NonCanonicalAtom { index: 0 })
        );
    }

    #[test]
    fn own_gate_arms_in_the_frozen_order() {
        assert_eq!(
            own_atom_validity(&raw(1)),
            OwnAtomGateResult::OwnAtomAdmitted
        );
        assert_eq!(
            own_atom_validity(&raw(0)),
            OwnAtomGateResult::OwnIdentityLocus
        );
        assert_eq!(
            own_atom_validity(&RawInt::from_parts(true, Nat::from_u64(1))),
            OwnAtomGateResult::OwnNonCanonical
        );
        assert_eq!(
            own_atom_validity(&RawInt::non_negative(crate::psr1_fr::fr_modulus_nat())),
            OwnAtomGateResult::OwnNonCanonical
        );
    }

    #[test]
    fn dom_encoding_gate_admits_zero_and_two() {
        // Membership is C6's; this gate is broad canonicality only.
        assert_eq!(
            dom_encoding_gate(&raw(0)),
            DomEncodingGateResult::DomEncodingAdmitted
        );
        assert_eq!(
            dom_encoding_gate(&raw(1)),
            DomEncodingGateResult::DomEncodingAdmitted
        );
        assert_eq!(
            dom_encoding_gate(&raw(2)),
            DomEncodingGateResult::DomEncodingAdmitted
        );
        assert_eq!(
            dom_encoding_gate(&RawInt::non_negative(crate::psr1_fr::fr_modulus_nat())),
            DomEncodingGateResult::DomNonCanonical
        );
        assert_eq!(
            dom_encoding_gate(&RawInt::from_parts(true, Nat::from_u64(1))),
            DomEncodingGateResult::DomNonCanonical
        );
    }

    #[test]
    fn recorder_is_scoped_and_records_nothing_when_disarmed() {
        fold_recorder::clear();
        let _ = compute_leaf_commitment(&preimage([1, 0, 0, 0, 0, 1, 1, 1, 1]));
        assert!(
            fold_recorder::take().is_empty(),
            "a disarmed recorder captures nothing"
        );
    }

    #[test]
    fn recorder_does_not_change_the_result() {
        let p = preimage([5, 20, 2, 30, 3, 7, 1, 11, 13]);
        let plain = compute_leaf_commitment(&p).unwrap();
        let (recorded, calls) = fold_recorder::scoped(|| compute_leaf_commitment(&p));
        assert_eq!(plain, recorded.unwrap());
        assert_eq!(calls.len(), 2);
    }
}
