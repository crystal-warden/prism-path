// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The places the receipt verifiers are deliberately not the Python reference, and the shapes the
//! frozen vectors cannot carry. Each is fail closed: Rust refuses what Python would let through, never
//! the reverse. (The vectors in `test_receipt_verify.rs` hold every other verdict to Python's.)

mod common;

use ed25519_dalek::{Signer, SigningKey};
use prismpath_hotswap_rs::flow_authority::{verify_flow, VersionFloor, FLOW_MANIFEST_FORMAT};
use prismpath_hotswap_rs::root_statement::{
    key_id_of, read_statements_text, signed_bytes, statement_hash, statements_path_for, verify_receipt_bundle, verify_trail,
    INVALID, SIGNED, STATEMENT_FORMAT,
};
use prismpath_hotswap_rs::merkle::merkle_root;
use prismpath_hotswap_rs::{canonical_bytes, sha256_hex, verify_ed25519};
use serde_json::{json, Value};

fn key(label: u8) -> SigningKey {
    SigningKey::from_bytes(&[label; 32])
}

/// A statement signed in the test, to exercise shapes the Python generator does not emit.
fn statement(signer: &SigningKey, seq: i64, leaves: i64, root: &str, prev: &str) -> Value {
    let public = signer.verifying_key().to_bytes();
    let mut statement = json!({
        "format": STATEMENT_FORMAT, "encoding": "canon/2", "log": "audit-log", "seq": seq, "root": root,
        "leaves": leaves, "prev": prev, "time_us": 1762257600250000i64, "trigger": "run-end", "key_id": key_id_of(&public),
        "public_key": hex::encode(public), "policy": null,
    });
    let signature = signer.sign(&signed_bytes(&statement).unwrap());
    statement["sig"] = json!(hex::encode(signature.to_bytes()));
    statement
}

#[test]
fn a_small_order_key_is_refused_where_python_accepts_its_signature() {
    let identity = [&[1u8][..], &[0u8; 31]].concat();
    let forged = [identity.clone(), vec![0u8; 32]].concat();
    assert!(!verify_ed25519(&identity, b"any message at all", &forged));
}

#[test]
fn keys_and_signatures_of_the_wrong_length_verify_nothing() {
    let signer = key(7);
    let signature = signer.sign(b"m").to_bytes();
    let public = signer.verifying_key().to_bytes();
    assert!(verify_ed25519(&public, b"m", &signature));
    assert!(!verify_ed25519(&public[..31], b"m", &signature));
    assert!(!verify_ed25519(&public, b"m", &signature[..63]));
    assert!(!verify_ed25519(&public, b"m", &[signature.as_slice(), &[0u8]].concat()));
    assert!(!verify_ed25519(&public, b"other", &signature));
}

#[test]
fn a_boolean_is_not_an_integer_in_a_statement() {
    let signer = key(7);
    let log = "";
    let mut stmt = statement(&signer, 0, 0, "", "");
    stmt["seq"] = json!(false);
    let report = verify_trail(log, Some(&format!("{stmt}\n")), &[signer.verifying_key().to_bytes().to_vec()]);
    assert_eq!(report.status, INVALID);
    assert_eq!(report.finding_names(), ["bad_format"]);
}

/// A `prismpath-root-statement/2` statement stated a root of the retired tree (no domain prefixes, the last
/// node of an odd layer duplicated): it is refused by name, in a chain and in a receipt bundle, even signed
/// by the pinned key and with the root the retired tree gives.
#[test]
fn an_old_scheme_statement_is_refused_by_name() {
    let signer = key(7);
    let pinned = vec![signer.verifying_key().to_bytes().to_vec()];
    let event = json!({"idx": 0, "id": "0", "ts_us": 1730800000500000i64, "actor": "a", "action": "decision", "data": {}, "encoding": "canon/2"});
    let leaf = sha256_hex(&canonical_bytes(&event).unwrap());
    let public = signer.verifying_key().to_bytes();
    let mut old = json!({
        "format": "prismpath-root-statement/2", "encoding": "canon/2", "log": "audit-log", "seq": 0, "root": leaf,
        "leaves": 1, "prev": "", "time_us": 1762257600250000i64, "trigger": "run-end", "key_id": key_id_of(&public),
        "public_key": hex::encode(public), "policy": null,
    });
    let mut signed = b"prismpath-root-statement/2\x00".to_vec();
    signed.extend(canonical_bytes(&old).unwrap());
    old["sig"] = json!(hex::encode(signer.sign(&signed).to_bytes()));
    let log = format!("{}\n", String::from_utf8(prismpath_rs::durable::canon2_bytes(&event).unwrap()).unwrap());
    let report = verify_trail(&log, Some(&format!("{old}\n")), &pinned);
    assert_eq!(report.status, INVALID);
    assert_eq!(report.finding_names(), ["old_merkle_scheme"]);
    let bundle = json!({"receipt": event, "index": 0, "leaf": leaf, "path": [], "statement": old});
    let verdict = verify_receipt_bundle(&bundle, &pinned).unwrap().to_json();
    assert_eq!(verdict["status"], json!(INVALID));
    assert!(verdict["problem"].as_str().unwrap().contains("retired Merkle tree"), "{verdict}");
}

#[test]
fn a_chain_signed_in_rust_test_code_verifies_like_one_signed_by_python() {
    let signer = key(7);
    let pinned = vec![signer.verifying_key().to_bytes().to_vec()];
    let events = [json!({"idx": 0, "id": "0", "ts_us": 1730800000500000i64, "actor": "a", "action": "decision", "data": {}, "encoding": "canon/2"})];
    let leaf = sha256_hex(&canonical_bytes(&events[0]).unwrap());
    let root = merkle_root(std::slice::from_ref(&leaf)).unwrap();
    let first = statement(&signer, 0, 1, &root, "");
    let log = format!("{}\n", String::from_utf8(prismpath_rs::durable::canon2_bytes(&events[0]).unwrap()).unwrap());
    let report = verify_trail(&log, Some(&format!("{first}\n")), &pinned);
    assert_eq!((report.status, report.findings.len()), (SIGNED, 0));
    assert_eq!(report.last_statement_sha256.as_deref(), statement_hash(&first).as_deref());
    // A second statement that names the first.
    let second = statement(&signer, 1, 1, &root, &statement_hash(&first).unwrap());
    assert_eq!(verify_trail(&log, Some(&format!("{first}\n{second}\n")), &pinned).status, SIGNED);
    // The same chain read without its newline at the end verifies; with Windows line endings a statement
    // is not its canonical bytes, and the chain does not verify.
    assert_eq!(verify_trail(&log, Some(&format!("{first}\n{second}")), &pinned).status, SIGNED);
    assert_eq!(verify_trail(&log, Some(&format!("{first}\r\n{second}")), &pinned).status, INVALID);
}

#[test]
fn a_statement_hash_covers_the_signature() {
    let signer = key(7);
    let one = statement(&signer, 0, 0, "", "");
    let mut other = one.clone();
    other["sig"] = json!("00".repeat(64));
    assert_ne!(statement_hash(&one), statement_hash(&other));
}

#[test]
fn reading_statements_names_the_line() {
    let (statements, findings) = read_statements_text("{\"a\": 1}\nnot json\n{\"b\": 2}\n{\"c\"");
    assert_eq!(statements.len(), 3);
    // a complete line that is not canon/2 (here, with no tag) is `bad_format`, never a torn write; only a line that is not JSON at the end is
    assert_eq!(
        findings,
        vec![
            json!({"finding": "bad_format", "line": 1}),
            json!({"finding": "bad_format", "line": 2}),
            json!({"finding": "bad_format", "line": 3}),
            json!({"finding": "interrupted_statement", "line": 4}),
        ]
    );
    let (one, torn) = read_statements_text("{\"a\": 1}\n");
    assert_eq!((one.len(), torn), (1, vec![json!({"finding": "bad_format", "line": 1})]), "a lone untagged line is refused, not dropped as torn");
    assert_eq!(read_statements_text("").0.len(), 0);
}

#[test]
fn statements_sit_beside_the_log() {
    assert_eq!(statements_path_for("run.audit.jsonl"), "run.audit.roots.jsonl");
    assert_eq!(statements_path_for("state/swaps.log"), "state/swaps.log.roots.jsonl");
}

#[test]
fn a_flow_manifest_with_a_boolean_version_is_bad_format() {
    let authority = key(9);
    let flow = b"---\nname: t\n---\n";
    let manifest = json!({"format": FLOW_MANIFEST_FORMAT, "encoding": "canon/2", "flow": "t", "flow_sha256": sha256_hex(flow), "version": true,
                          "key_id": key_id_of(&authority.verifying_key().to_bytes()), "created": "2026-11-04T12:00:00+00:00"});
    let signature = authority.sign(&prismpath_rs::durable::signed_message(&manifest).unwrap()).to_bytes();
    let verdict = verify_flow(flow, Some(&manifest.to_string()), Some(&signature), &[authority.verifying_key().to_bytes().to_vec()], &[], None).unwrap();
    assert_eq!(verdict.causes, ["manifest:bad-format"]);
}

#[test]
fn a_pinned_key_of_the_wrong_length_is_an_error_even_when_another_pin_verifies() {
    let authority = key(9);
    let flow = b"---\nname: t\n---\n";
    let manifest = json!({"format": FLOW_MANIFEST_FORMAT, "encoding": "canon/2", "flow": "t", "flow_sha256": sha256_hex(flow), "version": 1,
                          "key_id": key_id_of(&authority.verifying_key().to_bytes()), "created": "x"});
    let signature = authority.sign(&prismpath_rs::durable::signed_message(&manifest).unwrap()).to_bytes();
    let good = authority.verifying_key().to_bytes().to_vec();
    let text = manifest.to_string();
    // The good key alone authorizes the flow.
    assert!(verify_flow(flow, Some(&text), Some(&signature), std::slice::from_ref(&good), &[], None).unwrap().ok);
    // A pinned key of 31 bytes, before or after the good one, is refused the way Python's ValueError refuses it.
    for pins in [vec![vec![7u8; 31], good.clone()], vec![good.clone(), vec![7u8; 31]], vec![Vec::new(), good.clone()]] {
        assert!(verify_flow(flow, Some(&text), Some(&signature), &pins, &[], None).is_err());
    }
}

#[test]
fn a_flow_that_is_not_utf8_does_not_match_its_hash() {
    let authority = key(9);
    let flow = [0xffu8, 0xfe, b'\n'];
    let manifest = json!({"format": FLOW_MANIFEST_FORMAT, "encoding": "canon/2", "flow": "t", "flow_sha256": sha256_hex(&flow), "version": 1,
                          "key_id": key_id_of(&authority.verifying_key().to_bytes()), "created": "x"});
    let signature = authority.sign(&prismpath_rs::durable::signed_message(&manifest).unwrap()).to_bytes();
    let verdict = verify_flow(&flow, Some(&manifest.to_string()), Some(&signature), &[authority.verifying_key().to_bytes().to_vec()], &[], None).unwrap();
    assert_eq!(verdict.causes, ["flow:sha256-mismatch"]);
}

#[test]
fn the_version_floor_reads_and_writes_the_file_python_keeps() {
    let text = "{\n \"b\": {\n  \"flow_sha256\": \"x\",\n  \"manifest_sha256\": \"y\",\n  \"version\": 1\n },\n \"triage\": {\n  \"flow_sha256\": \"ab\",\n  \"manifest_sha256\": \"cd\",\n  \"version\": 3\n }\n}\n";
    let floor = VersionFloor::from_json_str(text).unwrap();
    assert_eq!(floor.to_json_string(), text);
    assert!(VersionFloor::from_json_str("[]").is_err());
    assert!(VersionFloor::from_json_str("nope").is_err());
}

#[test]
fn a_damaged_floor_entry_admits_nothing() {
    let floor = VersionFloor::from_json_str(r#"{"triage": {"version": "three"}}"#).unwrap();
    assert!(!floor.admits(&json!({"flow": "triage", "version": 4, "flow_sha256": "ab"})));
    assert!(floor.admits(&json!({"flow": "another", "version": 1, "flow_sha256": "ab"})));
}

#[test]
fn the_rust_audit_log_writes_leaves_the_verifier_reads_the_same() {
    use prismpath_hotswap_rs::host::{open_audit, HostAudit};
    use prismpath_hotswap_rs::root_statement::{AuditLogView, UNSIGNED};
    let dir = common::Scratch::new("receipt_edges");
    let path = dir.join("swaps.log");
    let log = open_audit(path.to_str().unwrap()).unwrap();
    log.append("policy_host", "swap", vec![("to_hash", json!("ab")), ("version", json!(1)), ("note", json!("caf\u{e9} \u{1d11e}")), ("ratio_ppm", json!(1)), ("result", json!("accepted"))]).unwrap();
    // canon/2 has no float: an event that carries one is refused with nothing written
    assert!(log.append("policy_host", "probe", vec![("ratio", json!(1e-7))]).is_err());
    log.append("policy_host", "attest", vec![("ok", json!(true))]).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let view = AuditLogView::from_text(&text);
    assert_eq!(view.leaves, log.leaves());
    assert_eq!(view.root_at(2), log.current_root());
    let report = verify_trail(&text, None, &[]);
    assert_eq!((report.status, report.log_leaves, report.unsigned_tail), (UNSIGNED, 2, 2));
}
