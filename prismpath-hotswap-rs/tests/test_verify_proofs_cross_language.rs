// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Verify side cross-language gate: replay `verify_proofs.json`, which a deterministic Python generator wrote
//! with fixed keys (witness cosignatures, in-toto DSSE envelopes and OpenTimestamps proofs), and require every
//! verdict, reason and finding to be what the Python reference returned. `receipts.json` and
//! `merkle_consistency.json` hold the pieces this verify side stands on: a trail's last statement has the same
//! content address here, and every consistency proof a witness checks gives its verdict. Every case runs; a
//! failing test names all that differ.

use base64::Engine;
use prismpath_hotswap_rs::intoto_verify::{from_bundle, open_statement, pae, verify_root_statements, PAYLOAD_TYPE};
use prismpath_hotswap_rs::ots_verify::verify_proof;
use prismpath_hotswap_rs::root_statement::{read_statements_text, statement_hash};
use prismpath_hotswap_rs::witness_verify::{
    check_against_head, cosignature_problem, report_for_run, subject_of, verify, verify_consistency, verify_run, RunFiles,
};
use serde_json::{json, Value};

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the fixture")).expect("parse the fixture")
}

fn corpus() -> Value {
    fixture("verify_proofs.json")
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex in the corpus")
}

fn keys(case: &Value, field: &str) -> Vec<Vec<u8>> {
    case[field].as_array().unwrap().iter().map(|key| unhex(key.as_str().unwrap())).collect()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|text| text.as_str().unwrap().to_string()).collect()
}

fn list(value: &Value) -> Vec<Value> {
    value.as_array().unwrap().clone()
}

/// Run every case of a section and name each that differs from what Python returned.
fn replay(section: &str, run: impl Fn(&Value) -> Result<Value, String>) -> usize {
    let doc = corpus();
    let cases = doc[section].as_array().unwrap_or_else(|| panic!("the corpus has no {section}"));
    let mut failures = Vec::new();
    for case in cases {
        match run(case) {
            Ok(got) if got == case["expect"] => {}
            Ok(got) => failures.push(format!("{}: expected {}\n     got {got}", case["name"], case["expect"])),
            Err(why) => failures.push(format!("{}: {why}", case["name"])),
        }
    }
    eprintln!("{section}: {}/{} cases agree with Python", cases.len() - failures.len(), cases.len());
    assert!(failures.is_empty(), "{} {section} case(s) differ from the Python reference:\n{}", failures.len(), failures.join("\n"));
    cases.len()
}

fn outcome<T: Into<Value>, E: std::fmt::Display>(result: Result<T, E>) -> Value {
    match result {
        Ok(value) => json!({"ok": value.into()}),
        Err(refusal) => json!({"refusal": refusal.to_string()}),
    }
}

#[test]
fn cosignature_problems_are_the_words_python_gave() {
    let count = replay("cosignature_problems", |case| Ok(cosignature_problem(&case["cosignature"]).map_or(Value::Null, Value::from)));
    assert!(count >= 20);
}

#[test]
fn a_chain_of_statements_is_witnessed_as_python_reports() {
    let count = replay("chains", |case| {
        verify(&list(&case["statements"]), &list(&case["cosignatures"]), &keys(case, "pinned"), &[])
    });
    assert!(count >= 13);
}

#[test]
fn a_governed_run_is_witnessed_as_python_reports() {
    let count = replay("runs", |case| {
        verify_run(&case["statement"], &strings(&case["leaves"]), case["run"].as_str().unwrap(), &list(&case["cosignatures"]), &keys(case, "pinned"), &[])
    });
    assert!(count >= 13);
}

#[test]
fn the_head_a_witness_answered_gives_python_s_reason() {
    let count = replay("heads", |case| {
        let cosignature = (!case["cosignature"].is_null()).then(|| &case["cosignature"]);
        let reason = check_against_head(
            cosignature,
            &case["statement"],
            &strings(&case["leaves"]),
            case["run"].as_str().unwrap(),
            &unhex(case["pinned"].as_str().unwrap()),
        )?;
        Ok(reason.map_or(Value::Null, Value::from))
    });
    assert!(count >= 11);
}

#[test]
fn a_run_directory_reports_as_python_reports() {
    let count = replay("run_reports", |case| {
        let attempt = (!case["attempt"].is_null()).then(|| &case["attempt"]);
        let files = RunFiles {
            roots: case["roots_text"].as_str().unwrap().as_bytes(),
            receipts: case["receipts_text"].as_str().unwrap().as_bytes(),
            witness_file: case["witness_text"].as_str(),
            attempt,
            witness_named: case["witness_named"].as_bool().unwrap(),
        };
        let pin = case["pin"].as_str().map(unhex);
        report_for_run(&files, case["run"].as_str().unwrap(), pin.as_deref())
    });
    assert!(count >= 20);
}

#[test]
fn an_envelope_opens_or_is_refused_as_python_has_it() {
    let count = replay("open_statement", |case| {
        let public = unhex(case["public_key"].as_str().unwrap());
        if let Some(expected) = case["pae_hex"].as_str() {
            let payload = base64::engine::general_purpose::STANDARD.decode(case["envelope"]["payload"].as_str().unwrap()).unwrap();
            if hex::encode(pae(PAYLOAD_TYPE, &payload)) != expected {
                return Err("the Pre-Authentication Encoding differs".to_string());
            }
        }
        Ok(outcome(open_statement(&case["envelope"], &public, case["predicate_type"].as_str().unwrap())))
    });
    assert!(count >= 26);
}

#[test]
fn envelopes_of_a_statements_file_check_as_python_checks_them() {
    let count = replay("root_statements", |case| {
        Ok(outcome(verify_root_statements(&json!(case["envelopes"]), case["statements_text"].as_str().unwrap(), &keys(case, "pinned"))))
    });
    assert!(count >= 12);
}

#[test]
fn a_bundle_gives_its_envelope_or_the_refusal_python_gave() {
    let count = replay("bundles", |case| Ok(outcome(from_bundle(&case["bundle"]))));
    assert!(count >= 10);
}

#[test]
fn an_ots_proof_gets_python_s_status_and_reason() {
    let count = replay("ots", |case| Ok(verify_proof(&unhex(case["proof_hex"].as_str().unwrap()), case["file_text"].as_str().unwrap().as_bytes())));
    assert!(count >= 30);
    let doc = corpus();
    let statuses: Vec<&str> = doc["ots"].as_array().unwrap().iter().map(|case| case["expect"]["status"].as_str().unwrap()).collect();
    for status in ["complete", "pending", "refused"] {
        assert!(statuses.contains(&status), "the corpus holds no {status} proof");
    }
}

#[test]
fn every_consistency_proof_python_wrote_verifies_and_each_probe_gets_its_verdict() {
    let doc = fixture("merkle_consistency.json");
    let mut checked = 0;
    for set in doc["sets"].as_array().unwrap() {
        for proof in set["proofs"].as_array().unwrap() {
            let (old, new) = (proof["old"].as_u64().unwrap(), proof["new"].as_u64().unwrap());
            let nodes = strings(&proof["proof"]);
            let (old_root, new_root) = (proof["old_root"].as_str().unwrap(), proof["new_root"].as_str().unwrap());
            assert!(verify_consistency(old, new, old_root, new_root, &nodes), "{} {old} to {new}", set["name"]);
            checked += 1;
            if let Some(first) = nodes.first() {
                let mut changed = nodes.clone();
                changed[0] = format!("{}{}", &first[..63], if first.ends_with('0') { '1' } else { '0' });
                assert!(!verify_consistency(old, new, old_root, new_root, &changed), "a changed proof verified: {old} to {new}");
            }
        }
    }
    assert_eq!(checked as u64, doc["counts"]["proofs"].as_u64().unwrap());
    for probe in doc["probes"].as_array().unwrap() {
        let got = verify_consistency(
            probe["old"].as_u64().unwrap(),
            probe["new"].as_u64().unwrap(),
            probe["old_root"].as_str().unwrap(),
            probe["new_root"].as_str().unwrap(),
            &strings(&probe["proof"]),
        );
        assert_eq!(got, probe["valid"].as_bool().unwrap(), "{}", probe["name"]);
    }
}

#[test]
fn a_statement_python_wrote_has_the_content_address_python_gave_it() {
    let doc = fixture("receipts.json");
    let mut checked = 0;
    for case in doc["cases"].as_array().unwrap() {
        let Some(expected) = case["expect"]["last_statement_sha256"].as_str() else { continue };
        let (statements, _findings) = read_statements_text(case["statements_text"].as_str().unwrap());
        let last = statements.last().expect("a trail with a last statement hash has statements");
        assert_eq!(statement_hash(last).as_deref(), Some(expected), "{}", case["name"]);
        // a statement the witness reads has that address as its subject; a retired format is no subject at all
        match subject_of(last) {
            Ok(subject) => assert_eq!(subject.digest, expected, "{}", case["name"]),
            Err(_) => assert_ne!(last["format"], "prismpath-root-statement/3", "{}", case["name"]),
        }
        checked += 1;
    }
    assert!(checked >= 80, "only {checked} trails carried a last statement hash");
}
