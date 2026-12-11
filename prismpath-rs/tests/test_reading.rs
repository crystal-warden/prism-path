// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust classifier replays the frozen reading corpus (`prismpath/portable/conformance/reading.json`): every case is a
//! line of the differential harness with the facts Python asked for, and the answer must be Python's reading, call and
//! workspace for it, field for field.

use prismpath_rs::reading::batch::answer_line;
use prismpath_rs::reading::tables;
use serde_json::Value;

fn corpus() -> Value {
    let text = std::fs::read_to_string("tests/fixtures/reading.json").expect("read reading.json");
    serde_json::from_str(&text).expect("parse reading.json")
}

#[test]
fn every_frozen_case_reads_as_python_read_it() {
    let doc = corpus();
    assert_eq!(doc["classifier_version"].as_u64().unwrap(), tables::CLASSIFIER_VERSION as u64);
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 3300, "the corpus holds the recorded, generated and request cases");
    let mut failures = Vec::new();
    for case in cases {
        let line = case["line"].to_string();
        let answer = answer_line(&line);
        for (key, want) in case["expect"].as_object().unwrap() {
            let got = answer.get(key).unwrap_or(&Value::Null);
            if got != want {
                failures.push(format!("{} {key}: want {want} got {got}", case["line"]["id"]));
            }
        }
        assert!(answer.get("missing").is_none(), "{} needed a fact the tables lack", case["line"]["id"]);
    }
    assert!(failures.is_empty(), "{} disagreements, first: {:?}", failures.len(), &failures[..failures.len().min(5)]);
}

#[test]
fn the_corpus_meets_every_kind_and_reading_class() {
    let doc = corpus();
    let cases = doc["cases"].as_array().unwrap();
    let kinds: std::collections::BTreeSet<&str> = cases.iter().map(|case| case["line"]["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["call", "hook", "http", "mcp", "request", "session"].into_iter().collect());
    let tools: std::collections::BTreeSet<&str> = cases.iter().filter_map(|case| case["expect"]["reading"]["tool"].as_str()).collect();
    for tool in ["run_command", "git", "read_file", "write_file", "list_dir", "delete_path", "connect", "unknown"] {
        assert!(tools.contains(tool), "no case reads as {tool}");
    }
}
