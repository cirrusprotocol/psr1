//! LiteSVM carrier for the PSR-1 Lite V1 B13 client flow: it EXECUTES TypeScript-signed
//! transaction bytes and reports what LiteSVM returned (B13 contract §7.11, §10.8,
//! §12.3).
//!
//! The carrier builds no PSR instruction and injects no PSR state (`set_account` is never
//! used). Each invocation starts a fresh LiteSVM with the blockhash check OFF and
//! signature verification ON (which keeps the processed-signature history check), loads
//! the SBF artifact from `anchor build`, performs one fixed genesis — the envelope's
//! airdrops, then a carrier-built `initialize_config` (the F11 genesis form) — and then
//! re-executes the COMPLETE ordered transcript in the envelope. The venue is
//! deterministic, so a transcript prefix re-executes to identical state; the TypeScript
//! driver checks that across its three invocations.
//!
//! Each TX step's wire bytes are decoded by this file's own decoder (legacy, or v0 with
//! no address-table lookup), must re-serialize to exactly the received message bytes, and
//! are submitted as received. The response frame is written once, after every step, as
//! one LF, BEGIN, the frame lines, END; nothing else is written to stdout. A malformed
//! envelope or wire panics before any stdout write.
//!
//! Both tests are `#[ignore]`: they need the SBF artifact.
//!
//!   anchor build --ignore-keys
//!   cargo test -p shielded_pool_anchor --test litesvm_psr1_client_flow -- --ignored

use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm::LiteSVM;
use shielded_pool_interface::verifier_config_pda;
use solana_keypair::Keypair;
use solana_message::{v0, MessageHeader};
use solana_program::hash::hashv;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction::{
    AccountMeta, Address, CompiledInstruction, Hash, Instruction, InstructionError, Message,
    Signature, TransactionError, VersionedMessage,
};
use std::io::Write;

// ── Identities ────────────────────────────────────────────────────────────────

/// The program id the IDL pins (`E593efjk…qLhyq`), as bytes.
const B13_PROGRAM_ID: [u8; 32] = [
    0xc2, 0x37, 0x59, 0xbe, 0x31, 0xac, 0xe7, 0xbc, 0xda, 0xe3, 0xfb, 0x83, 0x53, 0xdf, 0x50,
    0xb4, 0x89, 0x98, 0x1d, 0xf0, 0xfa, 0xb6, 0xf5, 0x52, 0xa7, 0x10, 0x87, 0x15, 0x99, 0x0c,
    0xa0, 0x58,
];

/// `SHA-256("global:initialize_config")[..8]`.
const B13_DISC_INIT_CONFIG: [u8; 8] = [0xd0, 0x7f, 0x15, 0x01, 0xc2, 0xbe, 0xc4, 0x46];

const B13_CARRIER: &str = "PSR1_B13_FLOW_CASES_V1";
const B13_BEGIN: &str = "<<<PSR1_B13_FLOW_V1_BEGIN>>>";
const B13_END: &str = "<<<PSR1_B13_FLOW_V1_END>>>";
const B13_MAX_BYTES: usize = 120_000;
const B13_MAX_STEPS: usize = 64;
const B13_RENT_SIZES: [usize; 6] = [0, 8, 58, 244, 436, 1654];

fn b13_program() -> Address {
    Address::from(B13_PROGRAM_ID)
}

fn b13_config() -> Address {
    verifier_config_pda(&b13_program()).0
}

fn b13_load_program() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target/deploy/shielded_pool_anchor.so"
    ))
    .expect("shielded_pool_anchor.so not found — run `anchor build --ignore-keys` first")
}

// ── Hex, base64, compact-u16 ──────────────────────────────────────────────────

fn b13_hex(b13_bytes: &[u8]) -> String {
    b13_bytes.iter().map(|b13_b| format!("{:02x}", b13_b)).collect()
}

fn b13_unhex(b13_text: &str) -> Option<Vec<u8>> {
    let b13_digits = b13_text.as_bytes();
    if b13_digits.len() % 2 != 0
        || !b13_digits
            .iter()
            .all(|b13_c| b13_c.is_ascii_digit() || (b'a'..=b'f').contains(b13_c))
    {
        return None;
    }
    (0..b13_digits.len() / 2)
        .map(|b13_i| u8::from_str_radix(&b13_text[2 * b13_i..2 * b13_i + 2], 16).ok())
        .collect()
}

fn b13_base64(b13_bytes: &[u8]) -> String {
    const B13_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b13_out = String::new();
    for b13_chunk in b13_bytes.chunks(3) {
        let b13_n = (b13_chunk[0] as u32) << 16
            | (*b13_chunk.get(1).unwrap_or(&0) as u32) << 8
            | *b13_chunk.get(2).unwrap_or(&0) as u32;
        for b13_k in 0..4 {
            if b13_k <= b13_chunk.len() {
                b13_out.push(B13_ALPHABET[(b13_n >> (18 - 6 * b13_k) & 63) as usize] as char);
            } else {
                b13_out.push('=');
            }
        }
    }
    b13_out
}

fn b13_shortvec(b13_n: usize) -> Vec<u8> {
    let mut b13_out = Vec::new();
    let mut b13_rem = b13_n;
    loop {
        let mut b13_byte = (b13_rem & 0x7f) as u8;
        b13_rem >>= 7;
        if b13_rem != 0 {
            b13_byte |= 0x80;
        }
        b13_out.push(b13_byte);
        if b13_rem == 0 {
            return b13_out;
        }
    }
}

/// The complete wire form: compact-u16 signature count, the signatures, the message.
fn b13_wire_bytes(b13_tx: &VersionedTransaction) -> Vec<u8> {
    let mut b13_out = b13_shortvec(b13_tx.signatures.len());
    for b13_sig in &b13_tx.signatures {
        b13_out.extend_from_slice(b13_sig.as_ref());
    }
    b13_out.extend_from_slice(&b13_tx.message.serialize());
    b13_out
}

// ── The carrier's own wire decoder ────────────────────────────────────────────

struct B13Reader<'b13> {
    b13_bytes: &'b13 [u8],
    b13_at: usize,
}

impl<'b13> B13Reader<'b13> {
    fn b13_take(&mut self, b13_n: usize) -> Result<&'b13 [u8], &'static str> {
        if self.b13_bytes.len() - self.b13_at < b13_n {
            return Err("WIRE_TRUNCATED");
        }
        let b13_slice = &self.b13_bytes[self.b13_at..self.b13_at + b13_n];
        self.b13_at += b13_n;
        Ok(b13_slice)
    }

    fn b13_u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.b13_take(1)?[0])
    }

    /// A canonical compact-u16.
    fn b13_len(&mut self) -> Result<usize, &'static str> {
        let b13_start = self.b13_at;
        let mut b13_value = 0usize;
        for b13_k in 0..3 {
            let b13_byte = self.b13_u8()?;
            b13_value |= ((b13_byte & 0x7f) as usize) << (7 * b13_k);
            if b13_byte & 0x80 == 0 {
                if b13_shortvec(b13_value) != self.b13_bytes[b13_start..self.b13_at]
                    || b13_value > u16::MAX as usize
                {
                    return Err("WIRE_NONCANONICAL_LENGTH");
                }
                return Ok(b13_value);
            }
        }
        Err("WIRE_NONCANONICAL_LENGTH")
    }

    fn b13_key(&mut self) -> Result<Address, &'static str> {
        let b13_k: [u8; 32] = self.b13_take(32)?.try_into().map_err(|_| "WIRE_TRUNCATED")?;
        Ok(Address::from(b13_k))
    }
}

/// Decode one serialized transaction: legacy, or v0 with NO address-table lookup.
/// Trailing bytes are refused, and the decoded message must re-serialize to exactly the
/// received message bytes.
fn b13_decode_wire(b13_wire: &[u8]) -> Result<VersionedTransaction, &'static str> {
    let mut b13_r = B13Reader { b13_bytes: b13_wire, b13_at: 0 };
    let b13_sig_count = b13_r.b13_len()?;
    let mut b13_signatures = Vec::with_capacity(b13_sig_count);
    for _ in 0..b13_sig_count {
        let b13_sig: [u8; 64] = b13_r.b13_take(64)?.try_into().map_err(|_| "WIRE_TRUNCATED")?;
        b13_signatures.push(Signature::from(b13_sig));
    }
    let b13_message_start = b13_r.b13_at;
    let b13_first = *b13_wire.get(b13_r.b13_at).ok_or("WIRE_TRUNCATED")?;
    let b13_versioned = b13_first & 0x80 != 0;
    if b13_versioned {
        if b13_first & 0x7f != 0 {
            return Err("WIRE_VERSION_UNSUPPORTED");
        }
        b13_r.b13_u8()?;
    }
    let b13_header = MessageHeader {
        num_required_signatures: b13_r.b13_u8()?,
        num_readonly_signed_accounts: b13_r.b13_u8()?,
        num_readonly_unsigned_accounts: b13_r.b13_u8()?,
    };
    let b13_key_count = b13_r.b13_len()?;
    let mut b13_keys = Vec::with_capacity(b13_key_count);
    for _ in 0..b13_key_count {
        b13_keys.push(b13_r.b13_key()?);
    }
    let b13_hash: [u8; 32] = b13_r.b13_take(32)?.try_into().map_err(|_| "WIRE_TRUNCATED")?;
    let b13_ix_count = b13_r.b13_len()?;
    let mut b13_instructions = Vec::with_capacity(b13_ix_count);
    for _ in 0..b13_ix_count {
        let b13_program_index = b13_r.b13_u8()?;
        let b13_account_count = b13_r.b13_len()?;
        let b13_accounts = b13_r.b13_take(b13_account_count)?.to_vec();
        let b13_data_len = b13_r.b13_len()?;
        let b13_data = b13_r.b13_take(b13_data_len)?.to_vec();
        b13_instructions.push(CompiledInstruction {
            program_id_index: b13_program_index,
            accounts: b13_accounts,
            data: b13_data,
        });
    }
    let b13_message = if b13_versioned {
        if b13_r.b13_len()? != 0 {
            return Err("LOOKUPS_NOT_SUPPORTED_IN_B13");
        }
        VersionedMessage::V0(v0::Message {
            header: b13_header,
            account_keys: b13_keys,
            recent_blockhash: Hash::new_from_array(b13_hash),
            instructions: b13_instructions,
            address_table_lookups: Vec::new(),
        })
    } else {
        VersionedMessage::Legacy(Message {
            header: b13_header,
            account_keys: b13_keys,
            recent_blockhash: Hash::new_from_array(b13_hash),
            instructions: b13_instructions,
        })
    };
    if b13_r.b13_at != b13_wire.len() {
        return Err("WIRE_TRAILING_BYTES");
    }
    if b13_message.serialize() != b13_wire[b13_message_start..] {
        return Err("WIRE_REENCODE_MISMATCH");
    }
    Ok(VersionedTransaction { signatures: b13_signatures, message: b13_message })
}

// ── The envelope ──────────────────────────────────────────────────────────────

struct B13Genesis {
    b13_admin_seed: [u8; 32],
    b13_chain_id: u64,
    b13_airdrops: Vec<(Address, u64)>,
}

enum B13StepKind {
    B13Tx(Box<VersionedTransaction>),
    B13Obs,
}

struct B13Step {
    b13_id: String,
    b13_slot: u64,
    b13_kind: B13StepKind,
    b13_observe: Vec<Address>,
}

fn b13_uint(b13_text: &str) -> Result<u64, &'static str> {
    let b13_ok = !b13_text.is_empty()
        && b13_text.bytes().all(|b13_c| b13_c.is_ascii_digit())
        && (b13_text.len() == 1 || !b13_text.starts_with('0'));
    if !b13_ok {
        return Err("F08_BAD_VALUE");
    }
    b13_text.parse::<u64>().map_err(|_| "F08_BAD_VALUE")
}

fn b13_key_of(b13_text: &str) -> Result<Address, &'static str> {
    let b13_bytes = b13_unhex(b13_text).ok_or("F08_BAD_VALUE")?;
    let b13_k: [u8; 32] = b13_bytes.try_into().map_err(|_| "F08_BAD_VALUE")?;
    Ok(Address::from(b13_k))
}

/// One `name=value` field, required at this exact position.
fn b13_field<'b13>(b13_part: Option<&'b13 str>, b13_name: &str) -> Result<&'b13 str, &'static str> {
    let b13_part = b13_part.ok_or("F07_BAD_FIELD")?;
    let (b13_k, b13_v) = b13_part.split_once('=').ok_or("F07_BAD_FIELD")?;
    if b13_k != b13_name {
        return Err("F07_BAD_FIELD");
    }
    Ok(b13_v)
}

fn b13_observe_list(b13_text: &str, b13_required: bool) -> Result<Vec<Address>, &'static str> {
    if b13_text.is_empty() {
        return if b13_required { Err("F08_BAD_VALUE") } else { Ok(Vec::new()) };
    }
    b13_text.split(',').map(b13_key_of).collect()
}

fn b13_valid_id(b13_id: &str) -> bool {
    !b13_id.is_empty()
        && b13_id.len() <= 32
        && b13_id.bytes().all(|b13_c| b13_c.is_ascii_alphanumeric() || b13_c == b'_' || b13_c == b'-')
}

/// Admit the whole envelope — every line, field and wire — before anything executes.
fn b13_parse_envelope(b13_raw: &str) -> Result<(B13Genesis, Vec<B13Step>), &'static str> {
    if b13_raw.is_empty() {
        return Err("F01_EMPTY");
    }
    if b13_raw.len() > B13_MAX_BYTES {
        return Err("F02_TOO_LARGE");
    }
    let b13_lines: Vec<&str> = b13_raw.split('\n').collect();
    if b13_lines.iter().any(|b13_line| b13_line.is_empty()) {
        return Err("F11_EMPTY_LINE");
    }
    if b13_lines.len() < 2 || b13_lines[0] != "B13FLOW|v=1" {
        return Err("F04_BAD_HEADER");
    }
    if b13_lines.len() - 2 > B13_MAX_STEPS {
        return Err("F03_TOO_MANY_STEPS");
    }

    let mut b13_g = b13_lines[1].split('|');
    if b13_g.next() != Some("GENESIS") {
        return Err("F05_BAD_GENESIS");
    }
    let b13_seed: [u8; 32] = b13_unhex(b13_field(b13_g.next(), "admin_seed")?)
        .ok_or("F08_BAD_VALUE")?
        .try_into()
        .map_err(|_| "F08_BAD_VALUE")?;
    let b13_chain_id = b13_uint(b13_field(b13_g.next(), "chain_id")?)?;
    let b13_airdrops = b13_field(b13_g.next(), "airdrops")?
        .split(';')
        .map(|b13_item| {
            let (b13_k, b13_v) = b13_item.split_once(':').ok_or("F08_BAD_VALUE")?;
            Ok((b13_key_of(b13_k)?, b13_uint(b13_v)?))
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    if b13_g.next().is_some() {
        return Err("F07_BAD_FIELD");
    }

    let mut b13_steps: Vec<B13Step> = Vec::new();
    for b13_line in &b13_lines[2..] {
        let mut b13_p = b13_line.split('|');
        let b13_kind = b13_p.next().unwrap_or("");
        if b13_kind != "TX" && b13_kind != "OBS" {
            return Err("F06_UNKNOWN_KIND");
        }
        let b13_id = b13_p.next().ok_or("F07_BAD_FIELD")?;
        if !b13_valid_id(b13_id) {
            return Err("F08_BAD_VALUE");
        }
        if b13_steps.iter().any(|b13_s| b13_s.b13_id == b13_id) {
            return Err("F09_DUPLICATE_ID");
        }
        let b13_slot = b13_uint(b13_field(b13_p.next(), "slot")?)?;
        if b13_steps.last().map(|b13_s| b13_s.b13_slot > b13_slot).unwrap_or(false) {
            return Err("F10_SLOT_ORDER");
        }
        let b13_step_kind = if b13_kind == "TX" {
            let b13_wire = b13_unhex(b13_field(b13_p.next(), "wire")?).ok_or("F08_BAD_VALUE")?;
            B13StepKind::B13Tx(Box::new(b13_decode_wire(&b13_wire)?))
        } else {
            B13StepKind::B13Obs
        };
        let b13_observe = b13_observe_list(b13_field(b13_p.next(), "observe")?, b13_kind == "OBS")?;
        if b13_p.next().is_some() {
            return Err("F07_BAD_FIELD");
        }
        b13_steps.push(B13Step {
            b13_id: b13_id.to_string(),
            b13_slot,
            b13_kind: b13_step_kind,
            b13_observe,
        });
    }
    Ok((
        B13Genesis { b13_admin_seed: b13_seed, b13_chain_id, b13_airdrops },
        b13_steps,
    ))
}

// ── Genesis ───────────────────────────────────────────────────────────────────

/// The fixed genesis: program, airdrops in envelope order, then `initialize_config`
/// signed by the admin with attester = verifier = admin, one verifier, threshold 1.
fn b13_genesis(b13_g: &B13Genesis) -> LiteSVM {
    let mut b13_svm = LiteSVM::new().with_blockhash_check(false);
    b13_svm.add_program(b13_program(), &b13_load_program()).expect("load the program");
    for (b13_key, b13_lamports) in &b13_g.b13_airdrops {
        b13_svm.airdrop(b13_key, *b13_lamports).expect("genesis airdrop");
    }
    let b13_admin = Keypair::new_from_array(b13_g.b13_admin_seed);
    let mut b13_data = B13_DISC_INIT_CONFIG.to_vec();
    b13_data.extend_from_slice(b13_admin.pubkey().as_ref());
    b13_data.extend_from_slice(&1u32.to_le_bytes());
    b13_data.extend_from_slice(b13_admin.pubkey().as_ref());
    b13_data.push(1);
    b13_data.extend_from_slice(&b13_g.b13_chain_id.to_le_bytes());
    let b13_ix = Instruction {
        program_id: b13_program(),
        accounts: vec![
            AccountMeta::new(b13_admin.pubkey(), true),
            AccountMeta::new(b13_config(), false),
            AccountMeta::new_readonly(Address::from([0u8; 32]), false),
        ],
        data: b13_data,
    };
    let b13_message = Message::new_with_blockhash(&[b13_ix], Some(&b13_admin.pubkey()), &b13_svm.latest_blockhash());
    let b13_tx = VersionedTransaction::try_new(VersionedMessage::Legacy(b13_message), &[&b13_admin])
        .expect("sign initialize_config");
    if let Err(b13_failed) = b13_svm.send_transaction(b13_tx) {
        panic!("PSR1_B13_FLOW_GENESIS_FAILED: {:?}", b13_failed.err);
    }
    b13_svm
}

// ── Execution and the frame ───────────────────────────────────────────────────

fn b13_canonical_error(b13_err: &TransactionError) -> String {
    match b13_err {
        TransactionError::InstructionError(b13_i, InstructionError::Custom(b13_n)) => {
            format!("ix={}:custom={}", b13_i, b13_n)
        }
        TransactionError::InstructionError(b13_i, b13_e) => format!("ix={}:{:?}", b13_i, b13_e),
        b13_other => format!("tx={:?}", b13_other),
    }
}

fn b13_account_line(b13_svm: &LiteSVM, b13_id: &str, b13_address: &Address) -> String {
    match b13_svm.get_account(b13_address) {
        None => format!("ACCT|{}|{}|exists=0", b13_id, b13_hex(b13_address.as_ref())),
        Some(b13_a) => format!(
            "ACCT|{}|{}|exists=1|owner={}|lamports={}|executable={}|data={}",
            b13_id,
            b13_hex(b13_address.as_ref()),
            b13_hex(&b13_a.owner.to_bytes()),
            b13_a.lamports,
            u8::from(b13_a.executable),
            b13_hex(&b13_a.data)
        ),
    }
}

/// `IX` lines for the submitted message: keys resolved, flags from the header.
fn b13_ix_lines(b13_id: &str, b13_message: &VersionedMessage) -> Vec<String> {
    let b13_header = b13_message.header();
    let b13_keys = b13_message.static_account_keys();
    let b13_signed = b13_header.num_required_signatures as usize;
    let b13_writable = |b13_i: usize| {
        if b13_i < b13_signed {
            b13_i < b13_signed - b13_header.num_readonly_signed_accounts as usize
        } else {
            b13_i < b13_keys.len() - b13_header.num_readonly_unsigned_accounts as usize
        }
    };
    b13_message
        .instructions()
        .iter()
        .enumerate()
        .map(|(b13_t, b13_ix)| {
            let b13_accounts: Vec<String> = b13_ix
                .accounts
                .iter()
                .map(|b13_a| {
                    let b13_a = *b13_a as usize;
                    format!(
                        "{}/w{}s{}",
                        b13_hex(b13_keys[b13_a].as_ref()),
                        u8::from(b13_writable(b13_a)),
                        u8::from(b13_a < b13_signed)
                    )
                })
                .collect();
            format!(
                "IX|{}|{}|program={}|accounts={}|data={}",
                b13_id,
                b13_t,
                b13_hex(b13_keys[b13_ix.program_id_index as usize].as_ref()),
                b13_accounts.join(","),
                b13_hex(&b13_ix.data)
            )
        })
        .collect()
}

fn b13_meta_lines(b13_id: &str, b13_keys: &[Address], b13_meta: &TransactionMetadata) -> Vec<String> {
    let mut b13_out = Vec::new();
    for (b13_t, b13_list) in b13_meta.inner_instructions.iter().enumerate() {
        for (b13_k, b13_inner) in b13_list.iter().enumerate() {
            let b13_ix = &b13_inner.instruction;
            let b13_accounts: Vec<String> =
                b13_ix.accounts.iter().map(|b13_a| b13_hex(b13_keys[*b13_a as usize].as_ref())).collect();
            b13_out.push(format!(
                "INNER|{}|{}|{}|stack={}|program={}|accounts={}|data={}",
                b13_id,
                b13_t,
                b13_k,
                b13_inner.stack_height as u32,
                b13_hex(b13_keys[b13_ix.program_id_index as usize].as_ref()),
                b13_accounts.join(","),
                b13_hex(&b13_ix.data)
            ));
        }
    }
    for (b13_k, b13_log) in b13_meta.logs.iter().enumerate() {
        b13_out.push(format!("LOG|{}|{}|{}", b13_id, b13_k, b13_base64(b13_log.as_bytes())));
    }
    b13_out
}

/// Genesis, then every step in envelope order; returns the frame lines after ENVELOPE.
fn b13_execute(b13_genesis_spec: &B13Genesis, b13_steps: &[B13Step]) -> Vec<String> {
    let mut b13_svm = b13_genesis(b13_genesis_spec);
    let b13_rents: Vec<String> = B13_RENT_SIZES
        .iter()
        .map(|b13_n| format!("rent{}={}", b13_n, b13_svm.minimum_balance_for_rent_exemption(*b13_n)))
        .collect();
    let mut b13_lines = vec![format!(
        "GENESIS|program={}|config={}|{}",
        b13_hex(b13_program().as_ref()),
        b13_hex(b13_config().as_ref()),
        b13_rents.join("|")
    )];
    for b13_step in b13_steps {
        b13_svm.warp_to_slot(b13_step.b13_slot);
        match &b13_step.b13_kind {
            B13StepKind::B13Tx(b13_tx) => {
                let b13_sig = b13_hex(b13_tx.signatures[0].as_ref());
                let b13_result: Result<TransactionMetadata, FailedTransactionMetadata> =
                    b13_svm.send_transaction((**b13_tx).clone());
                let (b13_status, b13_meta) = match &b13_result {
                    Ok(b13_m) => ("status=OK".to_string(), b13_m),
                    Err(b13_f) => (format!("status=ERR|err={}", b13_canonical_error(&b13_f.err)), &b13_f.meta),
                };
                b13_lines.push(format!(
                    "STEP|{}|slot={}|{}|fee={}|cu={}|sig={}",
                    b13_step.b13_id, b13_step.b13_slot, b13_status, b13_meta.fee, b13_meta.compute_units_consumed, b13_sig
                ));
                b13_lines.extend(b13_ix_lines(&b13_step.b13_id, &b13_tx.message));
                b13_lines.extend(b13_meta_lines(&b13_step.b13_id, b13_tx.message.static_account_keys(), b13_meta));
            }
            B13StepKind::B13Obs => {
                b13_lines.push(format!("STEP|{}|slot={}|status=OBSERVED", b13_step.b13_id, b13_step.b13_slot));
            }
        }
        for b13_address in &b13_step.b13_observe {
            b13_lines.push(b13_account_line(&b13_svm, &b13_step.b13_id, b13_address));
        }
    }
    b13_lines
}

#[test]
#[ignore]
fn b13_flow_carrier_execute_transcript() {
    let b13_raw = match std::env::var(B13_CARRIER) {
        Err(std::env::VarError::NotPresent) => {
            println!("B13_FLOW_CARRIER: NO_ENVELOPE");
            return;
        }
        Err(std::env::VarError::NotUnicode(_)) => panic!("PSR1_B13_FLOW_MALFORMED_ENVELOPE: F00_NOT_UNICODE"),
        Ok(b13_raw) => b13_raw,
    };
    let (b13_genesis_spec, b13_steps) = match b13_parse_envelope(&b13_raw) {
        Ok(b13_parsed) => b13_parsed,
        Err(b13_code) => panic!("PSR1_B13_FLOW_MALFORMED_ENVELOPE: {}", b13_code),
    };
    let b13_lines = b13_execute(&b13_genesis_spec, &b13_steps);
    let mut b13_frame = String::new();
    b13_frame.push('\n');
    b13_frame.push_str(B13_BEGIN);
    b13_frame.push('\n');
    b13_frame.push_str(&format!(
        "ENVELOPE|sha256={}|lines={}\n",
        b13_hex(&hashv(&[b13_raw.as_bytes()]).to_bytes()),
        b13_raw.split('\n').count()
    ));
    for b13_line in &b13_lines {
        b13_frame.push_str(b13_line);
        b13_frame.push('\n');
    }
    b13_frame.push_str(B13_END);
    b13_frame.push('\n');
    let mut b13_stdout = std::io::stdout().lock();
    b13_stdout.write_all(b13_frame.as_bytes()).expect("the frame is written");
    b13_stdout.flush().expect("the frame is flushed");
}

/// The venue facts the flow relies on, checked with carrier-built transactions only.
/// Writes nothing to stdout.
#[test]
#[ignore]
fn b13_flow_carrier_self_check() {
    let b13_admin_seed = [0xa1u8; 32];
    let b13_payer = Keypair::new_from_array([0xc1u8; 32]);
    let b13_spec = B13Genesis {
        b13_admin_seed,
        b13_chain_id: 1,
        b13_airdrops: vec![
            (Keypair::new_from_array(b13_admin_seed).pubkey(), 10_000_000_000),
            (b13_payer.pubkey(), 10_000_000_000),
        ],
    };

    // Genesis succeeds and the config decodes with the chain id.
    let mut b13_svm = b13_genesis(&b13_spec);
    let b13_config_data = b13_svm.get_account(&b13_config()).expect("the config exists").data;
    assert_eq!(u64::from_le_bytes(b13_config_data[104..112].try_into().unwrap()), 1, "chain_id");
    assert_eq!(b13_config_data[112], 0, "paused");

    // A carrier-built System transfer, signed by a genesis key, with an arbitrary
    // blockhash (the blockhash check is off), succeeds.
    let b13_recipient = Address::from(hashv(&[b"b13-self-check:recipient"]).to_bytes());
    let mut b13_data = 2u32.to_le_bytes().to_vec();
    b13_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    let b13_transfer = Instruction {
        program_id: Address::from([0u8; 32]),
        accounts: vec![AccountMeta::new(b13_payer.pubkey(), true), AccountMeta::new(b13_recipient, false)],
        data: b13_data,
    };
    let b13_signed = |b13_hash: [u8; 32]| {
        let b13_message =
            Message::new_with_blockhash(&[b13_transfer.clone()], Some(&b13_payer.pubkey()), &Hash::new_from_array(b13_hash));
        VersionedTransaction::try_new(VersionedMessage::Legacy(b13_message), &[&b13_payer]).expect("sign")
    };
    let b13_ok = b13_signed(hashv(&[b"b13-self-check:blockhash-1"]).to_bytes());
    assert!(b13_svm.send_transaction(b13_ok.clone()).is_ok(), "a correctly signed transfer succeeds");

    // One flipped signature byte: refused by signature verification.
    let mut b13_bad = b13_ok.clone();
    let mut b13_sig: [u8; 64] = b13_bad.signatures[0].as_ref().try_into().unwrap();
    b13_sig[7] ^= 0x01;
    b13_bad.signatures[0] = Signature::from(b13_sig);
    let b13_refused = b13_svm.send_transaction(b13_bad).expect_err("a bad signature is refused");
    assert_eq!(b13_canonical_error(&b13_refused.err), "tx=SignatureFailure");

    // The successful bytes again: refused by the processed-signature history.
    let b13_again = b13_svm.send_transaction(b13_ok.clone()).expect_err("a replay is refused");
    assert_eq!(b13_canonical_error(&b13_again.err), "tx=AlreadyProcessed");

    // Arbitrary blockhash bytes are accepted: the check is off.
    assert!(b13_svm.send_transaction(b13_signed([0x5au8; 32])).is_ok(), "arbitrary blockhash accepted");

    // The wire decoder round-trips legacy and v0 (no lookup) byte for byte.
    let b13_legacy_wire = b13_wire_bytes(&b13_ok);
    let b13_legacy = b13_decode_wire(&b13_legacy_wire).expect("legacy decodes");
    assert_eq!(b13_wire_bytes(&b13_legacy), b13_legacy_wire);
    let b13_v0_message =
        v0::Message::try_compile(&b13_payer.pubkey(), &[b13_transfer.clone()], &[], Hash::new_from_array([0x33; 32]))
            .expect("compile v0");
    let b13_v0_tx = VersionedTransaction::try_new(VersionedMessage::V0(b13_v0_message.clone()), &[&b13_payer])
        .expect("sign v0");
    let b13_v0_wire = b13_wire_bytes(&b13_v0_tx);
    let b13_v0 = b13_decode_wire(&b13_v0_wire).expect("v0 decodes");
    assert_eq!(b13_wire_bytes(&b13_v0), b13_v0_wire);
    assert!(matches!(b13_v0.message, VersionedMessage::V0(_)));

    // A v0 message with an address-table lookup, and trailing bytes, are refused.
    let mut b13_with_lookup = b13_v0_message;
    b13_with_lookup.address_table_lookups.push(v0::MessageAddressTableLookup {
        account_key: Address::from([0x44; 32]),
        writable_indexes: vec![0],
        readonly_indexes: vec![],
    });
    let b13_lookup_tx = VersionedTransaction {
        signatures: b13_v0_tx.signatures.clone(),
        message: VersionedMessage::V0(b13_with_lookup),
    };
    assert_eq!(
        b13_decode_wire(&b13_wire_bytes(&b13_lookup_tx)).err(),
        Some("LOOKUPS_NOT_SUPPORTED_IN_B13")
    );
    let mut b13_trailing = b13_legacy_wire.clone();
    b13_trailing.push(0);
    assert_eq!(b13_decode_wire(&b13_trailing).err(), Some("WIRE_TRAILING_BYTES"));
}
