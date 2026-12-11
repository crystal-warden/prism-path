// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! In-toto Statement v1 attestations in DSSE v1.0 envelopes, verified: the reading half of
//! `prismpath/ledgers/intoto.py` (`open_statement`, `verify_root_statements` and `from_bundle`). An envelope
//! holds a base64 canon/2 statement and Ed25519 signatures over the DSSE Pre-Authentication Encoding of it. Nothing
//! here signs or exports, and the check of a sealed core run directory (`intoto.verify`, which reads the whole
//! run through `core_evidence`) stays Python.
//!
//! Every refusal is the Python sentence word for word, and `tests/test_verify_proofs_cross_language.rs` holds the
//! two to the frozen corpus `verify_proofs.json`.

use crate::pyval::from_hex;
use crate::root_statement::{self, key_id_of};
use crate::{sha256_hex, verify_ed25519};
use prismpath_rs::{canon2, durable};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const PREDICATE_TYPE: &str = "https://prismpath.dev/attestations/core-run/v1";
pub const ROOT_STATEMENT_PREDICATE_TYPE: &str = "https://prismpath.dev/attestations/root-statement/v1";
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// An envelope or bundle that fails in-toto or DSSE verification, with the sentence the reference gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn refuse<T>(message: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal(message.into()))
}

/// DSSE v1.0 Pre-Authentication Encoding: `DSSEv1 <len type> <type> <len body> <body>`, lengths in ASCII decimal.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (place, byte)| word | u32::from(*byte) << (16 - 8 * place));
        for place in 0..4 {
            if place <= chunk.len() {
                out.push(char::from(ALPHABET[((word >> (18 - 6 * place)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// What Python's `base64.b64decode(text, validate=True)` accepts: the standard alphabet, at most two `=` at the end
/// and a length that is a multiple of four. The bits past the last byte are not checked, which is why a caller
/// compares the result's spelling.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    let padding = text.len() - body.len();
    if padding > 2 || !text.len().is_multiple_of(4) || !body.bytes().all(|byte| ALPHABET.contains(&byte)) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let (mut word, mut bits) = (0u32, 0u32);
    for byte in body.bytes() {
        word = word << 6 | ALPHABET.iter().position(|letter| *letter == byte)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((word >> bits) as u8);
            word &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn decode(value: &Value, what: &str) -> Result<Vec<u8>, Refusal> {
    let Some(text) = value.as_str().filter(|text| !text.is_empty()) else {
        return refuse(format!("the DSSE {what} is not a non-empty base64 string"));
    };
    let Some(raw) = base64_decode(text) else { return refuse(format!("the DSSE {what} is not valid base64")) };
    if base64_encode(&raw) != text {
        return refuse(format!("the DSSE {what} is not in canonical base64 spelling"));
    }
    Ok(raw)
}

fn keys_of(object: &Map<String, Value>) -> BTreeSet<&str> {
    object.keys().map(String::as_str).collect()
}

fn has_members(value: &Value, members: &[&str]) -> bool {
    value.as_object().is_some_and(|object| keys_of(object) == members.iter().copied().collect())
}

const ENVELOPE_SHAPE: &str = "the DSSE envelope must be an object with payloadType, payload and signatures";

/// The Statement v1 a DSSE envelope carries, once the envelope has its three members, a payload in canonical base64
/// and canonical canon/2, the Statement v1 fields with `predicate_type`, and a signature that verifies under the 32
/// raw public bytes `public_raw` over the PAE. Key ids are a hint only: every entry whose signature verifies
/// counts, and one that does not is skipped.
pub fn open_statement(envelope: &Value, public_raw: &[u8], predicate_type: &str) -> Result<Value, Refusal> {
    if !has_members(envelope, &["payloadType", "payload", "signatures"]) {
        return refuse(ENVELOPE_SHAPE);
    }
    if envelope["payloadType"].as_str() != Some(PAYLOAD_TYPE) {
        return refuse(format!("the DSSE payloadType is not {PAYLOAD_TYPE}"));
    }
    let payload = decode(&envelope["payload"], "payload")?;
    let Some(signatures) = envelope["signatures"].as_array().filter(|list| !list.is_empty()) else {
        return refuse("the DSSE envelope carries no signatures");
    };
    // The reference builds the key object here: any length but 32 is refused, a 32 byte string that is no curve
    // point is not, and then no signature verifies under it.
    if public_raw.len() != 32 {
        return refuse("the run's signer key is not a raw 32 byte Ed25519 public key");
    }
    let message = pae(PAYLOAD_TYPE, &payload);
    let verified = signatures.iter().any(|entry| {
        entry["sig"].as_str().is_some_and(|text| decode(&Value::String(text.to_string()), "signature").is_ok_and(|signature| verify_ed25519(public_raw, &message, &signature)))
    });
    if !verified {
        return refuse("no DSSE signature verifies under the key given");
    }
    let document = match canon2::read(&payload) {
        Ok(document) => document,
        Err(error) => return refuse(format!("the in-toto statement payload is not a canon/2 document ({})", error.rule())),
    };
    let statement = document.to_json();
    if !statement.is_object() {
        return refuse("the in-toto statement payload is not in its canonical canon/2 spelling");
    }
    if !has_members(&statement, &["_type", "subject", "predicateType", "predicate"]) || statement["_type"].as_str() != Some(STATEMENT_TYPE) {
        return refuse("the in-toto statement does not have the Statement v1 fields");
    }
    if statement["predicateType"].as_str() != Some(predicate_type) {
        return refuse(format!("the in-toto statement predicateType is not {predicate_type}"));
    }
    Ok(statement)
}

fn subject_name(statement: &Value) -> String {
    let log = statement["log"].as_str().unwrap_or("");
    format!("{log}/{}", statement["seq"])
}

/// `intoto.verify_root_statements`: envelopes from `export_root_statements` against the text of the statements
/// file. Each must open under the key its statement names (pinned when `pinned` is given), carry exactly one
/// subject naming its predicate by hash, and hold as its predicate, byte for byte in canon/2, the statement at its
/// position in the file, whose own signature verifies. The chain and the log it covers are
/// `root_statement::verify_chain`'s to check.
pub fn verify_root_statements(envelopes: &Value, statements_text: &str, pinned: &[Vec<u8>]) -> Result<Value, Refusal> {
    let (statements, _findings) = root_statement::read_statements_text(statements_text);
    let Some(envelopes) = envelopes.as_array().filter(|list| !list.is_empty()) else { return refuse("no DSSE envelopes given") };
    if envelopes.len() != statements.len() {
        return refuse(format!("{} envelope(s) for {} statement(s)", envelopes.len(), statements.len()));
    }
    let mut pinned_ids = BTreeSet::new();
    for raw in pinned {
        if raw.len() != 32 {
            return refuse("the run's instance key is not a raw 32 byte Ed25519 public key");
        }
        pinned_ids.insert(sha256_hex(raw));
    }
    for (index, (envelope, held)) in envelopes.iter().zip(&statements).enumerate() {
        let log = held.get("log").and_then(Value::as_str).unwrap_or("");
        let is_empty = held.as_object().is_none_or(Map::is_empty);
        if is_empty || !root_statement::well_formed(held, log) {
            return refuse(format!("statement {index} of the file does not read"));
        }
        let public_raw = held["public_key"].as_str().and_then(from_hex).unwrap_or_default();
        if !pinned_ids.is_empty() && !held["key_id"].as_str().is_some_and(|key_id| pinned_ids.contains(key_id)) {
            return refuse(format!("statement {index} is signed by a key that is not pinned"));
        }
        let opened = open_statement(envelope, &public_raw, ROOT_STATEMENT_PREDICATE_TYPE)?;
        let predicate = &opened["predicate"];
        if !predicate.is_object() || durable::canon2_bytes(predicate).ok() != durable::canon2_bytes(held).ok() {
            return refuse(format!("envelope {index}'s predicate is not statement {index} of the file"));
        }
        let hash = root_statement::statement_hash(held).unwrap_or_default();
        let wanted = json!([{"name": subject_name(held), "digest": {"sha256": hash}}]);
        if opened["subject"] != wanted {
            return refuse(format!("envelope {index}'s subject does not name statement {index} by its hash"));
        }
        if held["key_id"].as_str() != Some(key_id_of(&public_raw).as_str()) || !root_statement::signature_verifies(held) {
            return refuse(format!("statement {index}'s own signature does not verify"));
        }
    }
    let last = statements.last().and_then(root_statement::statement_hash);
    Ok(json!({"statements": statements.len(), "pinned": !pinned_ids.is_empty(), "last_statement_sha256": last}))
}

/// `intoto.from_bundle`: the DSSE envelope a Sigstore bundle v0.3 from `to_bundle` carries. The hint must be the
/// signature's key id, and a bundle with transparency log entries or a certificate is refused, because this
/// reader checks neither.
pub fn from_bundle(bundle: &Value) -> Result<Value, Refusal> {
    if !has_members(bundle, &["mediaType", "verificationMaterial", "dsseEnvelope"]) {
        return refuse("a bundle has mediaType, verificationMaterial and dsseEnvelope");
    }
    if bundle["mediaType"].as_str() != Some(BUNDLE_MEDIA_TYPE) {
        return refuse(format!("the bundle mediaType is not {BUNDLE_MEDIA_TYPE}"));
    }
    let material = &bundle["verificationMaterial"];
    let hint_only = material.get("publicKey").is_some_and(|key| has_members(key, &["hint"]));
    let stray_members = material.as_object().is_none_or(|object| keys_of(object).iter().any(|key| !matches!(*key, "publicKey" | "tlogEntries")));
    if stray_members || !hint_only {
        return refuse("the bundle's verification material is not a public key hint");
    }
    if material.get("tlogEntries").is_some_and(|entries| *entries != json!([])) {
        return refuse("the bundle carries transparency log entries, which this reader does not check");
    }
    let envelope = &bundle["dsseEnvelope"];
    if !has_members(envelope, &["payload", "payloadType", "signatures"]) {
        return refuse("the bundle's dsseEnvelope must have payload, payloadType and signatures");
    }
    let one_signature = envelope["signatures"].as_array().filter(|list| list.len() == 1).filter(|list| has_members(&list[0], &["keyid", "sig"]));
    let Some(signatures) = one_signature else { return refuse("the bundle's envelope carries exactly one signature with a key id") };
    if signatures[0]["keyid"] != material["publicKey"]["hint"] {
        return refuse("the bundle's key hint is not the signature's key id");
    }
    Ok(json!({"payloadType": envelope["payloadType"], "payload": envelope["payload"],
        "signatures": [{"keyid": signatures[0]["keyid"], "sig": signatures[0]["sig"]}]}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_every_length_and_refuses_what_python_refuses() {
        for length in 0..40usize {
            let data: Vec<u8> = (0..length).map(|index| (index * 37 + 11) as u8).collect();
            let text = base64_encode(&data);
            assert_eq!(base64_decode(&text), Some(data));
        }
        for bad in ["Q", "QQ=", "QQQ", "Q===", "QQ==QQ==", "QQ\n=", "QU-_", "QQ==\n"] {
            assert_eq!(base64_decode(bad), None, "{bad:?}");
        }
        // bits past the last byte are read, and the spelling check is what refuses them
        assert_eq!(base64_decode("QR=="), Some(vec![b'A']));
        assert_ne!(base64_encode(b"A"), "QR==");
    }

    #[test]
    fn the_pre_authentication_encoding_counts_bytes() {
        assert_eq!(pae("a", b"bc"), b"DSSEv1 1 a 2 bc".to_vec());
        assert_eq!(pae("é", b""), "DSSEv1 2 é 0 ".as_bytes().to_vec());
    }
}
