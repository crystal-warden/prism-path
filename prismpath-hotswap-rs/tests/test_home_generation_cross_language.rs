// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Home generation cross-language gate: replay `home_generation.json`, which a deterministic Python generator wrote
//! with fixed keys and a real witness, and require every word, head and standing to be what the Python reference
//! returned. The histories hold good, rolled back, emptied and reset sequences, and a refusal must leave the head
//! where it was. Every case runs; a failing test names all that differ.

use prismpath_hotswap_rs::witness_verify::{
    home_apply, home_cosignature_problem, home_statement_hash, home_standing, home_statement_problem, EMPTY_FLOOR_SHA256,
};
use serde_json::{json, Value};

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/home_generation.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the fixture")).expect("parse the fixture")
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex in the corpus")
}

fn keys(list: &Value) -> Vec<Vec<u8>> {
    list.as_array().unwrap().iter().map(|key| unhex(key.as_str().unwrap())).collect()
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

#[test]
fn the_empty_floor_digest_is_the_sha256_of_nothing() {
    assert_eq!(corpus()["empty_floor_sha256"], json!(EMPTY_FLOOR_SHA256));
}

#[test]
fn a_home_statement_is_accepted_or_refused_as_python_does() {
    let count = replay("statements", |case| {
        Ok(home_statement_problem(&case["statement"], &keys(&case["pinned"])).map_or(Value::Null, Value::from))
    });
    assert!(count >= 40);
}

#[test]
fn a_witness_cosignature_of_a_home_is_read_as_python_reads_it() {
    let count = replay("cosignatures", |case| Ok(home_cosignature_problem(&case["cosignature"]).map_or(Value::Null, Value::from)));
    assert!(count >= 24);
}

/// What a step's expectation says the witness's head is after an accepted statement.
fn head_of(expect: &Value) -> Value {
    expect["accepted"].clone()
}

#[test]
fn a_history_of_statements_gives_the_heads_and_refusals_python_gave_and_a_refusal_changes_nothing() {
    let doc = corpus();
    let mut failures = Vec::new();
    let histories = doc["histories"].as_array().unwrap();
    for history in histories {
        let pinned = keys(&history["pinned"]);
        // a witness keeps one head per home, under the home's id
        let mut heads: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
        for (index, step) in history["steps"].as_array().unwrap().iter().enumerate() {
            let expect = &step["expect"];
            let home = step["statement"]["home"].as_str().unwrap_or_default().to_string();
            let before = heads.get(&home).cloned();
            let got = home_apply(before.as_ref(), &step["statement"], &pinned);
            match (got, expect.get("accepted").is_some()) {
                (Ok(new_head), true) => {
                    if new_head != head_of(expect) {
                        failures.push(format!("{} step {index}: expected head {}\n     got {new_head}", history["name"], head_of(expect)));
                    }
                    // the witness's own cosignature of the step verifies, and names this statement
                    let cosignature = &step["cosignature"];
                    if home_cosignature_problem(cosignature).is_some() {
                        failures.push(format!("{} step {index}: the cosignature does not verify", history["name"]));
                    }
                    if cosignature["statement_sha256"].as_str() != home_statement_hash(&step["statement"]).as_deref()
                        || cosignature["generation"] != step["statement"]["generation"]
                        || cosignature["floor_sha256"] != step["statement"]["floor_sha256"]
                    {
                        failures.push(format!("{} step {index}: the cosignature is of another statement", history["name"]));
                    }
                    heads.insert(home, new_head);
                }
                (Err((reason, message)), false) => {
                    if json!(reason) != expect["refused"] || json!(message) != expect["message"] {
                        failures.push(format!("{} step {index}: expected refusal {} {}\n     got {reason} {message}", history["name"], expect["refused"], expect["message"]));
                    }
                    if heads.get(&home) != before.as_ref() {
                        failures.push(format!("{} step {index}: a refusal changed the head", history["name"]));
                    }
                }
                (got, _) => failures.push(format!("{} step {index}: expected {expect}\n     got {got:?}", history["name"])),
            }
        }
    }
    eprintln!("histories: {} replayed, {} differences", histories.len(), failures.len());
    assert!(failures.is_empty(), "{} history step(s) differ from the Python reference:\n{}", failures.len(), failures.join("\n"));
    assert!(histories.len() >= 10);
}

#[test]
fn a_home_stands_against_its_witness_as_python_says() {
    let count = replay("standings", |case| {
        let answer = (!case["answer"].is_null()).then(|| &case["answer"]);
        Ok(home_standing(
            case["home"].as_str().unwrap(),
            case["generation"].as_u64().unwrap(),
            case["floor_sha256"].as_str().unwrap(),
            case["holds_floor"].as_bool().unwrap(),
            answer,
            &unhex(case["pinned_witness"].as_str().unwrap()),
        ))
    });
    assert!(count >= 16);
}
