//! PSR-1 Lite V1 H_FOLD — Rust conformance target (B02).
//!
//! Cryptographic conformance only. This module declares NO PSR predicate, no
//! schedule, no leaf, no nullifier, no BIND and no relation semantics, and is
//! not reachable from any instruction handler — the same discipline as
//! `crate::psr1_identity` and `crate::domain_tags`.
//!
//! EC-23 reserves the semantic definition to the pinned generator alone. This
//! module is a conformance TARGET, never an authority. It allocates no identity
//! numeral and declares no parameter material: `alpha`, `R_F`, `R_P`, ARK and MDS
//! live inside `solana_poseidon`, and re-declaring them here would create a second
//! parameter source in the crate — the opposite of what B02 exists to test.
//!
//! Claim boundary: `cargo test` exercises `solana_poseidon`'s HOST arm only. The
//! BPF syscall arm is a different implementation and is first reachable under a
//! validator at B13/B14. B02 proves host-target interface parity, nothing more.
#![allow(dead_code)]

use solana_poseidon::{hashv, Endianness, Parameters};

/// The exact V1 required state widths. `t = children.len() + 2`.
pub(crate) const PSR1_V1_REQUIRED_WIDTHS: [usize; 6] = [4, 5, 6, 7, 9, 10];

/// Refusal causes stay distinguishable.
///
/// B02 deliberately does NOT copy `zk_hash.rs`'s fused `poseidon_err`: NEM §13
/// requires a conformance target to expose which clause rejected and forbids one
/// fused predicate. A fused error would make a negative vector that rejects for
/// the wrong reason indistinguishable from one that rejects correctly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Psr1HFoldError {
    /// An input (tag at index 0, children at 1..n) is >= r. Never reduced.
    NonCanonicalInput { index: usize },
    /// `t = children.len() + 2` is not in `PSR1_V1_REQUIRED_WIDTHS`.
    WidthNotWhitelisted { t: usize },
    /// Defensive mapping of a `solana_poseidon` dependency error. This is NOT a
    /// claim that the B02 corpus reaches it.
    PoseidonError,
}

/// Derive and validate the natural state width. There is no width parameter and
/// no padding helper: `t` is a function of the child count alone.
pub(crate) fn state_width_for_children(child_count: usize) -> Result<usize, Psr1HFoldError> {
    let t = child_count + 2; // +1 for the role tag, +1 for the zero capacity
    if !PSR1_V1_REQUIRED_WIDTHS.contains(&t) {
        return Err(Psr1HFoldError::WidthNotWhitelisted { t });
    }
    Ok(t)
}

/// The one entry point.
///
/// `tag` is the role tag and is ALWAYS external input 0 (state index 1).
/// `children` are the semantic children in positional order (state indices 2..).
/// State index 0 is the capacity element, fixed at zero by the construction.
/// The output is final state[0].
///
/// Structural prohibitions, enforced by the ABSENCE of any API to request them:
///   * non-zero capacity  — `hashv` exposes no capacity parameter
///   * multi-output squeeze — `hashv` returns exactly one element
///   * wider-width padding — `t` is derived; there is no width argument
///   * iterative folding  — exactly one `hashv` call, no loop, no accumulator
///
/// B02 enforces the POSITION of the tag. It attaches no meaning to the value and
/// does not decide whether the value is a semantically authorized role tag.
pub(crate) fn h_fold(
    tag: &[u8; 32],
    children: &[&[u8; 32]],
) -> Result<[u8; 32], Psr1HFoldError> {
    // Width first, then canonicality. This refusal order is pinned so two
    // independent implementers emit the same reason code for an input that
    // violates both clauses. No B02 corpus case violates both.
    let _t = state_width_for_children(children.len())?;

    // Canonicality is REJECTION, never reduction. Reuses the existing crate
    // predicate as-is; no competing canonicality definition is introduced.
    if !crate::constants::is_canonical_fr(tag) {
        return Err(Psr1HFoldError::NonCanonicalInput { index: 0 });
    }
    for (i, c) in children.iter().enumerate() {
        if !crate::constants::is_canonical_fr(c) {
            return Err(Psr1HFoldError::NonCanonicalInput { index: i + 1 });
        }
    }

    let mut inputs: Vec<&[u8]> = Vec::with_capacity(children.len() + 1);
    inputs.push(tag.as_slice());
    for c in children {
        inputs.push(c.as_slice());
    }

    let hash = hashv(Parameters::Bn254X5, Endianness::BigEndian, &inputs)
        .map_err(|_| Psr1HFoldError::PoseidonError)?;

    Ok(hash.to_bytes())
}

/// Local `u64 -> Fr` big-endian encoder.
///
/// `zk_hash.rs`'s encoders are module-private and that file may not be edited by
/// B02, so the identical convention is restated locally: 24 zero bytes followed by
/// the 8-byte big-endian value. This is an ENCODING MECHANIC, not a competing
/// semantic rule.
pub(crate) fn u64_to_be32(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

// ===========================================================================
// TEST-ONLY PARITY TRANSPORT
//
// Everything below is `#[cfg(test)]`. No production code path reaches it, and
// nothing here is exported from the crate.
// ===========================================================================

#[cfg(test)]
pub(crate) mod parity_transport {
    use super::*;

    pub(crate) const CARRIER: &str = "PSR1_HFOLD_CASES_V1";
    pub(crate) const BEGIN_SENTINEL: &str = "<<<PSR1_HFOLD_V1_BEGIN>>>";
    pub(crate) const END_SENTINEL: &str = "<<<PSR1_HFOLD_V1_END>>>";

    pub(crate) const MAX_ENVELOPE_BYTES: usize = 65_536;
    pub(crate) const MAX_CASES: usize = 128;
    pub(crate) const MAX_LINE_BYTES: usize = 1_280;
    pub(crate) const MAX_CASE_ID_CHARS: usize = 32;
    pub(crate) const MAX_CHILD_COUNT: usize = 16;
    // NOTE: there is deliberately NO layer-1 element-length bound. The sole
    // envelope-level length limits are MAX_ENVELOPE_BYTES and MAX_LINE_BYTES; any
    // element whose length is not exactly 64 is a PER-CASE `BAD_LENGTH` outcome.

    /// Case IDs that may never appear in an envelope. Byte-compared, case-sensitive.
    pub(crate) const RESERVED_CASE_IDS: [&str; 11] = [
        "<<<PSR1_HFOLD_V1_BEGIN>>>",
        "<<<PSR1_HFOLD_V1_END>>>",
        "PSR1_HFOLD_V1_BEGIN",
        "PSR1_HFOLD_V1_END",
        "OK",
        "ERR",
        "BAD_LENGTH",
        "BAD_HEX",
        "WIDTH_NOT_WHITELISTED",
        "NON_CANONICAL_FR",
        "POSEIDON_ERROR",
    ];

    /// One parsed envelope line, structurally valid at layer 1.
    #[derive(Debug, Clone)]
    pub(crate) struct ParsedCase {
        pub id: String,
        pub tag: String,
        pub children: Vec<String>,
    }

    /// A per-case outcome. Exactly one is produced for every submitted case.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum CaseOutcome {
        Ok(String),
        Err(&'static str),
    }

    fn is_case_id_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '/'
    }

    /// Phases 1-3. Envelope-level validation. `Err(code)` is an abort.
    pub(crate) fn parse_envelope(raw: &str) -> Result<Vec<ParsedCase>, &'static str> {
        // ---- PHASE 1: whole-document checks, first match halts ----
        // 1.1 no byte outside {LF, SP, TAB, CR} => the request carries no case content
        if !raw
            .bytes()
            .any(|b| b != b'\n' && b != b' ' && b != b'\t' && b != b'\r')
        {
            return Err("E01_EMPTY_ENVELOPE");
        }
        // 1.2
        if raw.len() > MAX_ENVELOPE_BYTES {
            return Err("E02_ENVELOPE_TOO_LARGE");
        }
        // 1.3 any byte outside printable ASCII, other than LF
        if raw.bytes().any(|b| b != b'\n' && !(0x20..=0x7e).contains(&b)) {
            return Err("E05_NON_ASCII");
        }
        // 1.4 SP is printable, so it survives 1.3 and is caught here
        if raw.bytes().any(|b| b == b' ') {
            return Err("E13_WHITESPACE_PRESENT");
        }
        let segments: Vec<&str> = raw.split('\n').collect();
        // 1.5
        if segments.iter().any(|s| s.is_empty()) {
            return Err("E14_EMPTY_LINE");
        }
        // 1.6
        if segments.len() > MAX_CASES {
            return Err("E03_TOO_MANY_CASES");
        }
        // 1.7
        if segments.iter().any(|s| s.len() > MAX_LINE_BYTES) {
            return Err("E04_LINE_TOO_LARGE");
        }

        // ---- PHASE 2: per line, ascending, first offending line halts ----
        let mut cases: Vec<ParsedCase> = Vec::with_capacity(segments.len());
        for line in &segments {
            let fields: Vec<&str> = line.split('|').collect();
            // 2.1
            if fields.len() != 4 {
                return Err("E06_BAD_LINE_ARITY");
            }
            let (id, tag, count_s, child_s) = (fields[0], fields[1], fields[2], fields[3]);
            let child_tokens: Vec<&str> = child_s.split(',').collect();
            // 2.2 any of the four fields empty, or any child element token empty
            if id.is_empty()
                || tag.is_empty()
                || count_s.is_empty()
                || child_s.is_empty()
                || child_tokens.iter().any(|t| t.is_empty())
            {
                return Err("E11_EMPTY_FIELD");
            }
            // 2.3
            if id.chars().count() > MAX_CASE_ID_CHARS || !id.chars().all(is_case_id_char) {
                return Err("E07_BAD_CASE_ID");
            }
            // 2.4
            if RESERVED_CASE_IDS.contains(&id) {
                return Err("E16_RESERVED_CASE_ID");
            }
            // 2.5 one or two digits, no leading zero, value in 1..=MAX_CHILD_COUNT
            let declared = {
                let n = count_s.len();
                if !(1..=2).contains(&n)
                    || !count_s.bytes().all(|b| b.is_ascii_digit())
                    || count_s.starts_with('0')
                {
                    return Err("E09_BAD_CHILD_COUNT");
                }
                match count_s.parse::<usize>() {
                    Ok(v) if (1..=MAX_CHILD_COUNT).contains(&v) => v,
                    _ => return Err("E09_BAD_CHILD_COUNT"),
                }
            };
            // 2.6 element alphabet, tag first then children left to right
            if !tag.chars().all(|c| c.is_ascii_alphanumeric())
                || child_tokens
                    .iter()
                    .any(|t| !t.chars().all(|c| c.is_ascii_alphanumeric()))
            {
                return Err("E12_BAD_ELEMENT_CHARSET");
            }
            // 2.7
            if declared != child_tokens.len() {
                return Err("E10_CHILD_COUNT_MISMATCH");
            }
            cases.push(ParsedCase {
                id: id.to_string(),
                tag: tag.to_string(),
                children: child_tokens.iter().map(|t| t.to_string()).collect(),
            });
        }

        // ---- PHASE 3: cross-line relations ----
        // 3.1 duplication is the specific diagnosis; it also breaks strict ascent
        for i in 1..cases.len() {
            for j in 0..i {
                if cases[i].id == cases[j].id {
                    return Err("E08_DUPLICATE_CASE_ID");
                }
            }
        }
        // 3.2 strictly ascending by byte order
        for i in 1..cases.len() {
            if cases[i].id.as_bytes() <= cases[i - 1].id.as_bytes() {
                return Err("E15_CASE_ORDER_NOT_ASCENDING");
            }
        }

        Ok(cases)
    }

    /// Decode exactly 64 lowercase hex characters into a big-endian 32-byte value.
    /// Length is checked before alphabet, so a 62/66-character probe reports
    /// `BAD_LENGTH` rather than a hex complaint. No modulus arithmetic occurs here:
    /// canonicality is `h_fold`'s decision, via `crate::constants::is_canonical_fr`.
    fn decode_element(tok: &str) -> Result<[u8; 32], &'static str> {
        if tok.len() != 64 {
            return Err("BAD_LENGTH");
        }
        if !tok
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("BAD_HEX");
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&tok[2 * i..2 * i + 2], 16).map_err(|_| "BAD_HEX")?;
        }
        Ok(out)
    }

    /// Phase 4. Every case receives exactly one outcome; evaluation never halts.
    pub(crate) fn evaluate_case(c: &ParsedCase) -> CaseOutcome {
        // 4.1 / 4.2 — elements scanned in positional order: tag first, then children.
        // The first failing element determines the code.
        let tag = match decode_element(&c.tag) {
            Ok(v) => v,
            Err(code) => return CaseOutcome::Err(code),
        };
        let mut kids: Vec<[u8; 32]> = Vec::with_capacity(c.children.len());
        for tok in &c.children {
            match decode_element(tok) {
                Ok(v) => kids.push(v),
                Err(code) => return CaseOutcome::Err(code),
            }
        }
        // 4.3 / 4.4 / 4.5 — h_fold's own refusals, in its pinned order.
        let refs: Vec<&[u8; 32]> = kids.iter().collect();
        match h_fold(&tag, &refs) {
            Ok(d) => CaseOutcome::Ok(to_hex64(&d)),
            Err(Psr1HFoldError::WidthNotWhitelisted { .. }) => {
                CaseOutcome::Err("WIDTH_NOT_WHITELISTED")
            }
            Err(Psr1HFoldError::NonCanonicalInput { .. }) => CaseOutcome::Err("NON_CANONICAL_FR"),
            Err(Psr1HFoldError::PoseidonError) => CaseOutcome::Err("POSEIDON_ERROR"),
        }
    }

    pub(crate) fn to_hex64(b: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for byte in b.iter() {
            s.push_str(&format!("{:02x}", byte));
        }
        s
    }

    /// The parity transport entry point.
    ///
    /// STATE 0: the carrier is ABSENT — no transport request exists. Return
    /// immediately, emit nothing, exit 0. This is the only inert path and it is
    /// what keeps an ordinary `cargo test` green.
    ///
    /// A PRESENT carrier is a transport request and must carry at least one case.
    #[test]
    fn emit_parity_results() {
        let raw = match std::env::var(CARRIER) {
            Err(std::env::VarError::NotPresent) => return,
            Err(std::env::VarError::NotUnicode(_)) => {
                panic!("PSR1_HFOLD_MALFORMED_ENVELOPE: E00_ENVELOPE_NOT_UNICODE")
            }
            Ok(s) => s,
        };

        let cases = match parse_envelope(&raw) {
            Ok(c) => c,
            Err(code) => panic!("PSR1_HFOLD_MALFORMED_ENVELOPE: {}", code),
        };

        // STATE 6: the frame is written only after every case has an outcome, so
        // an envelope abort produces no BEGIN token at all. Each `println!` emits
        // exactly one trailing LF, giving the canonical frame body
        //   LF RESULT_LINE *( LF RESULT_LINE ) LF
        let outcomes: Vec<(String, CaseOutcome)> = cases
            .iter()
            .map(|c| (c.id.clone(), evaluate_case(c)))
            .collect();

        println!("{}", BEGIN_SENTINEL);
        for (id, outcome) in &outcomes {
            match outcome {
                CaseOutcome::Ok(d) => println!("{}|OK|{}", id, d),
                CaseOutcome::Err(code) => println!("{}|ERR|{}", id, code),
            }
        }
        println!("{}", END_SENTINEL);
    }
}

#[cfg(test)]
mod tests {
    use super::parity_transport::*;
    use super::*;

    const R_MINUS_1: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58,
        0x5d, 0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00,
        0x00, 0x00,
    ];
    const R: [u8; 32] = crate::constants::BN254_FR_MODULUS;

    fn r_plus_1() -> [u8; 32] {
        let mut v = R;
        v[31] = 0x02; // r ends ...f0 00 00 01; +1 in the low byte
        v
    }

    fn kids(n: usize) -> Vec<[u8; 32]> {
        (0..n).map(|i| u64_to_be32(i as u64 + 1)).collect()
    }

    fn refs(v: &[[u8; 32]]) -> Vec<&[u8; 32]> {
        v.iter().collect()
    }

    // ---- GATE 5 — canonicality refusals, never reduction ----

    #[test]
    fn rejects_input_equal_to_modulus() {
        let k = kids(2);
        assert_eq!(
            h_fold(&R, &refs(&k)),
            Err(Psr1HFoldError::NonCanonicalInput { index: 0 })
        );
    }

    #[test]
    fn rejects_input_equal_to_modulus_plus_one() {
        let k = kids(2);
        assert_eq!(
            h_fold(&r_plus_1(), &refs(&k)),
            Err(Psr1HFoldError::NonCanonicalInput { index: 0 })
        );
    }

    #[test]
    fn rejects_non_canonical_child_and_reports_its_index() {
        let mut k = kids(3);
        k[1] = R;
        assert_eq!(
            h_fold(&u64_to_be32(11), &refs(&k)),
            Err(Psr1HFoldError::NonCanonicalInput { index: 2 })
        );
    }

    #[test]
    fn accepts_r_minus_one_the_canonical_upper_boundary() {
        let k = vec![R_MINUS_1, R_MINUS_1];
        assert!(h_fold(&u64_to_be32(11), &refs(&k)).is_ok());
    }

    #[test]
    fn non_canonical_input_is_never_reduced() {
        // If r were reduced to 0, h_fold(r) would equal h_fold(0). It must refuse instead.
        let k = kids(2);
        let zero = [0u8; 32];
        assert!(h_fold(&R, &refs(&k)).is_err());
        assert!(h_fold(&zero, &refs(&k)).is_ok());
    }

    // ---- GATE 6 — width whitelist refusals ----

    #[test]
    fn refuses_non_whitelisted_widths() {
        for (child_count, t) in [(1usize, 3usize), (6, 8), (9, 11), (10, 12)] {
            let k = kids(child_count);
            assert_eq!(
                h_fold(&u64_to_be32(11), &refs(&k)),
                Err(Psr1HFoldError::WidthNotWhitelisted { t }),
                "child_count {} must refuse t={}",
                child_count,
                t
            );
            assert_eq!(
                state_width_for_children(child_count),
                Err(Psr1HFoldError::WidthNotWhitelisted { t })
            );
        }
    }

    #[test]
    fn width_is_checked_before_canonicality() {
        // t = 8 is not whitelisted AND the tag is non-canonical. Width wins.
        let k = kids(6);
        assert_eq!(
            h_fold(&R, &refs(&k)),
            Err(Psr1HFoldError::WidthNotWhitelisted { t: 8 })
        );
    }

    // ---- GATE 8 — all six required widths compute ----

    #[test]
    fn computes_at_every_required_width() {
        for t in PSR1_V1_REQUIRED_WIDTHS {
            let k = kids(t - 2);
            assert_eq!(state_width_for_children(t - 2), Ok(t));
            assert!(h_fold(&u64_to_be32(11), &refs(&k)).is_ok(), "t={}", t);
        }
    }

    // ---- GATE 7 / 14 — tag position and prohibited modes ----

    #[test]
    fn tag_position_is_load_bearing() {
        // Moving a tag value into the children position yields a different digest.
        let a = h_fold(&u64_to_be32(23), &refs(&[u64_to_be32(17), u64_to_be32(5)])).unwrap();
        let b = h_fold(&u64_to_be32(17), &refs(&[u64_to_be32(23), u64_to_be32(5)])).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn tag_separation_changes_the_digest() {
        let k = kids(2);
        let a = h_fold(&u64_to_be32(11), &refs(&k)).unwrap();
        let b = h_fold(&u64_to_be32(12), &refs(&k)).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn wider_width_padding_changes_the_value() {
        // T-06: the same semantic children zero-padded to the next whitelisted
        // width are a DIFFERENT call, not the same one.
        let narrow = h_fold(&u64_to_be32(11), &refs(&kids(2))).unwrap();
        let mut padded = kids(2);
        padded.push([0u8; 32]);
        let wide = h_fold(&u64_to_be32(11), &refs(&padded)).unwrap();
        assert_ne!(narrow, wide);
    }

    #[test]
    fn output_is_exactly_one_element() {
        // No multi-output squeeze is expressible: the return type is [u8; 32].
        let d = h_fold(&u64_to_be32(11), &refs(&kids(2))).unwrap();
        assert_eq!(d.len(), 32);
    }

    #[test]
    fn u64_to_be32_uses_the_repository_convention() {
        let v = u64_to_be32(0x0102_0304_0506_0708);
        assert_eq!(&v[0..24], &[0u8; 24]);
        assert_eq!(&v[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    // ---- GATE 16a — transport rejection precedence, Phases 0-4 ----
    //
    // Zero cargo spawns: these call the parser directly.

    const H: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn line(id: &str, tag: &str, count: usize, kids: &[&str]) -> String {
        format!("{}|{}|{}|{}", id, tag, count, kids.join(","))
    }

    fn envelope_err(raw: &str) -> &'static str {
        parse_envelope(raw).unwrap_err()
    }

    #[test]
    fn overlap_1_2_3_empty_envelope_wins() {
        assert_eq!(envelope_err(""), "E01_EMPTY_ENVELOPE");
        assert_eq!(envelope_err("\n"), "E01_EMPTY_ENVELOPE"); // beats E14
        assert_eq!(envelope_err("   "), "E01_EMPTY_ENVELOPE"); // beats E13
        assert_eq!(envelope_err("\r\n"), "E01_EMPTY_ENVELOPE"); // beats E05
    }

    #[test]
    fn overlap_4_tab_and_cr_are_non_ascii_not_whitespace() {
        let l = format!("A-1|{}|1|{}\tx", H, H);
        assert_eq!(envelope_err(&l), "E05_NON_ASCII");
        let l = format!("A-1|{}|1|{}\rx", H, H);
        assert_eq!(envelope_err(&l), "E05_NON_ASCII");
    }

    #[test]
    fn overlap_5_space_is_whitespace_present() {
        let l = format!("A-1|{}|1|{} x", H, H);
        assert_eq!(envelope_err(&l), "E13_WHITESPACE_PRESENT");
    }

    #[test]
    fn overlap_6_duplicate_id_beats_strict_order() {
        let a = line("A-1", H, 2, &[H, H]);
        let raw = format!("{}\n{}", a, a);
        assert_eq!(envelope_err(&raw), "E08_DUPLICATE_CASE_ID");
    }

    #[test]
    fn overlap_7_empty_field_beats_count_mismatch() {
        // declared 1 child, tokens are ["", ""] => both E10 and E11 apply
        let raw = format!("A-1|{}|1|,", H);
        assert_eq!(envelope_err(&raw), "E11_EMPTY_FIELD");
    }

    #[test]
    fn overlap_8_count_mismatch_remains_reachable() {
        let raw = format!("A-1|{}|2|{}", H, H);
        assert_eq!(envelope_err(&raw), "E10_CHILD_COUNT_MISMATCH");
    }

    #[test]
    fn overlap_9_reserved_case_id_is_rejected() {
        let raw = line("PSR1_HFOLD_V1_BEGIN", H, 2, &[H, H]);
        assert_eq!(envelope_err(&raw), "E16_RESERVED_CASE_ID");
        let raw = line("OK", H, 2, &[H, H]);
        assert_eq!(envelope_err(&raw), "E16_RESERVED_CASE_ID");
    }

    #[test]
    fn overlap_10_bad_case_id_grammar_beats_reserved_lookup() {
        let long_id = "A".repeat(40);
        let raw = line(&long_id, H, 2, &[H, H]);
        assert_eq!(envelope_err(&raw), "E07_BAD_CASE_ID");
        let raw = line("bad.id", H, 2, &[H, H]);
        assert_eq!(envelope_err(&raw), "E07_BAD_CASE_ID");
    }

    #[test]
    fn overlap_11_bad_length_beats_bad_hex() {
        let short = "z".repeat(62);
        let c = ParsedCase {
            id: "X".into(),
            tag: H.into(),
            children: vec![short, H.into()],
        };
        assert_eq!(evaluate_case(&c), CaseOutcome::Err("BAD_LENGTH"));
    }

    #[test]
    fn overlap_12_bad_length_beats_width_not_whitelisted() {
        // t = 8 (six children) AND a 62-character element. Transport wins.
        let short = "0".repeat(62);
        let mut children = vec![short];
        for _ in 0..5 {
            children.push(H.into());
        }
        let c = ParsedCase {
            id: "X".into(),
            tag: H.into(),
            children,
        };
        assert_eq!(evaluate_case(&c), CaseOutcome::Err("BAD_LENGTH"));
    }

    #[test]
    fn overlap_13_width_beats_non_canonical() {
        let r_hex = to_hex64(&R);
        let c = ParsedCase {
            id: "X".into(),
            tag: r_hex,
            children: (0..6).map(|_| H.to_string()).collect(),
        };
        assert_eq!(evaluate_case(&c), CaseOutcome::Err("WIDTH_NOT_WHITELISTED"));
    }

    #[test]
    fn overlap_16_oversized_element_is_a_per_case_bad_length() {
        // R2-NB-01: there is NO layer-1 element bound. A 129-character tag makes a
        // 198-byte line, which passes every Phase-1/2/3 predicate and becomes a
        // PER-CASE BAD_LENGTH — it is not an envelope abort.
        let big = "a".repeat(129);
        let raw = format!("A|{}|1|{}", big, H);
        assert_eq!(raw.len(), 198, "the review's exact 198-byte construction");
        let cases = parse_envelope(&raw).expect("must pass layer 1");
        assert_eq!(cases.len(), 1);
        assert_eq!(evaluate_case(&cases[0]), CaseOutcome::Err("BAD_LENGTH"));
    }

    #[test]
    fn remaining_envelope_codes_are_reachable() {
        assert_eq!(
            envelope_err(&"x".repeat(MAX_ENVELOPE_BYTES + 1)),
            "E02_ENVELOPE_TOO_LARGE"
        );
        let long_line = format!("A-1|{}|1|{}", "a".repeat(MAX_LINE_BYTES), H);
        assert_eq!(envelope_err(&long_line), "E04_LINE_TOO_LARGE");
        let many: Vec<String> = (0..=MAX_CASES)
            .map(|i| line(&format!("C{:04}", i), H, 2, &[H, H]))
            .collect();
        assert_eq!(envelope_err(&many.join("\n")), "E03_TOO_MANY_CASES");
        let a = line("A-1", H, 2, &[H, H]);
        let b = line("B-2", H, 2, &[H, H]);
        assert_eq!(envelope_err(&format!("{}\n\n{}", a, b)), "E14_EMPTY_LINE");
        assert_eq!(
            envelope_err(&format!("{}\n{}", b, a)),
            "E15_CASE_ORDER_NOT_ASCENDING"
        );
        assert_eq!(envelope_err(&format!("A-1|{}|1", H)), "E06_BAD_LINE_ARITY");
        assert_eq!(
            envelope_err(&format!("A-1|{}|07|{}", H, H)),
            "E09_BAD_CHILD_COUNT"
        );
        assert_eq!(
            envelope_err(&format!("A-1|{}|0|{}", H, H)),
            "E09_BAD_CHILD_COUNT"
        );
        assert_eq!(
            envelope_err(&format!("A-1|{}|1|{}", H, "a".repeat(63) + "!")),
            "E12_BAD_ELEMENT_CHARSET"
        );
    }

    #[test]
    fn per_case_codes_are_reachable() {
        let ok = ParsedCase {
            id: "X".into(),
            tag: H.into(),
            children: vec![H.into(), H.into()],
        };
        assert!(matches!(evaluate_case(&ok), CaseOutcome::Ok(_)));

        let bad_hex = ParsedCase {
            id: "X".into(),
            tag: "Z".repeat(64),
            children: vec![H.into(), H.into()],
        };
        assert_eq!(evaluate_case(&bad_hex), CaseOutcome::Err("BAD_HEX"));

        let noncanon = ParsedCase {
            id: "X".into(),
            tag: to_hex64(&R),
            children: vec![H.into(), H.into()],
        };
        assert_eq!(evaluate_case(&noncanon), CaseOutcome::Err("NON_CANONICAL_FR"));

        let bad_width = ParsedCase {
            id: "X".into(),
            tag: H.into(),
            children: (0..6).map(|_| H.to_string()).collect(),
        };
        assert_eq!(
            evaluate_case(&bad_width),
            CaseOutcome::Err("WIDTH_NOT_WHITELISTED")
        );
    }

    #[test]
    fn a_valid_envelope_round_trips() {
        let a = line("A-1", H, 2, &[H, H]);
        let b = line("B-2", H, 3, &[H, H, H]);
        let cases = parse_envelope(&format!("{}\n{}", a, b)).unwrap();
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0].id, "A-1");
        assert_eq!(cases[1].children.len(), 3);
        for c in &cases {
            assert!(matches!(evaluate_case(c), CaseOutcome::Ok(_)));
        }
    }
}
