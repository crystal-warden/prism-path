// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust `parse` information point against the frozen corpus of what the Python one reads (`parse_facts.json`, written by
//! `prismpath/portable/gen_parse_facts_fixtures.py`). Each case is the text of a file before and after an edit, the path the
//! edit is to and what Python read: `edit_kind`, `behaviour_preserving` with its reason, and the whole answer of the point.
//! Every one must be equal, the reason included.
//!
//! `divergent` holds the cases the Rust reading answers at the restrictive values by design (DIVERGENCES.md): a text
//! the Rust parser cannot read, and a tree in the band between 900 frames and Python's own limit.
#![cfg(target_os = "linux")]

use std::time::Duration;

use prismpath_hotswap_rs::agent::parsefacts::{behaviour_preserving, edit_kind, facts, too_big, utf8_declared, Edit};
use serde_json::{json, Value};

fn corpus() -> Value {
    let text = std::fs::read_to_string(format!("{}/tests/fixtures/parse_facts.json", env!("CARGO_MANIFEST_DIR"))).expect("the corpus is there");
    serde_json::from_str(&text).expect("the corpus is JSON")
}

/// `apply_patch` of the generator: the second text of a generated case.
fn apply_patch(base: &str, patch: &[Value]) -> String {
    let mut text = base.to_string();
    for step in patch {
        match step[0].as_str().unwrap() {
            "lines" => {
                let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
                let (first, last) = (step[1].as_u64().unwrap() as usize, step[2].as_u64().unwrap() as usize);
                let (first, last) = (first.min(lines.len()), last.min(lines.len()).max(first.min(lines.len())));
                lines.splice(first..last, [step[3].as_str().unwrap().to_string()]);
                text = lines.join("\n");
            }
            "eol" => text = text.replace('\n', step[1].as_str().unwrap()),
            "cut" => text = text.chars().take(step[1].as_u64().unwrap() as usize).collect(),
            other => panic!("no step {other}"),
        }
    }
    text
}

/// A text of the corpus: a string, or `{"repeat": [text, count]}`.
fn expand(text: &Value) -> String {
    match text.get("repeat") {
        Some(repeat) => repeat[0].as_str().unwrap().repeat(repeat[1].as_u64().unwrap() as usize),
        None => text.as_str().unwrap().to_string(),
    }
}

fn budget_of(case: &Value) -> Duration {
    Duration::from_secs_f64(case["budget"].as_f64().unwrap())
}

/// What the Rust point reads of one change, in the shape the corpus holds Python's reading in.
fn reading_of(path: Option<&str>, old: &str, new: &str, budget: Duration) -> Value {
    let evidence = facts(path.map(|relative| Edit { relative, old, new }), budget);
    if path.is_none() {
        return json!({"facts": evidence.to_json()});
    }
    let (value, why) = behaviour_preserving(old, new);
    json!({"kind": edit_kind(old, new), "behaviour": [value, why], "facts": evidence.to_json()})
}

fn compared(label: &str, case: &Value, got: &Value) -> Option<String> {
    let differing: Vec<String> = ["kind", "behaviour", "facts"].iter().filter(|member| case.get(**member) != got.get(**member)).map(|member| format!("{member}: Python {} but Rust {}", case[*member], got[*member])).collect();
    (!differing.is_empty()).then(|| format!("{label}: {}", differing.join("; ")))
}

#[test]
fn every_generated_case_reads_as_python_reads_it() {
    let corpus = corpus();
    let sources = corpus["sources"].as_array().unwrap();
    let mut disagreements = Vec::new();
    let cases = corpus["generated"].as_array().unwrap();
    for case in cases {
        let old = sources[case["source"].as_u64().unwrap() as usize]["text"].as_str().unwrap();
        let new = apply_patch(old, case["patch"].as_array().unwrap());
        let got = reading_of(case["path"].as_str(), old, &new, budget_of(case));
        disagreements.extend(compared(case["label"].as_str().unwrap(), case, &got));
    }
    eprintln!("{} of {} generated cases read as Python reads them", cases.len() - disagreements.len(), cases.len());
    assert!(disagreements.is_empty(), "{} of {} disagree:\n{}", disagreements.len(), cases.len(), disagreements.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn every_hand_written_case_reads_as_python_reads_it() {
    let corpus = corpus();
    let cases = corpus["hand"].as_array().unwrap();
    let mut disagreements = Vec::new();
    for case in cases {
        let (old, new) = (expand(&case["old"]), expand(&case["new"]));
        let got = reading_of(case["path"].as_str(), &old, &new, budget_of(case));
        disagreements.extend(compared(case["label"].as_str().unwrap(), case, &got));
    }
    eprintln!("{} of {} hand written cases read as Python reads them", cases.len() - disagreements.len(), cases.len());
    assert!(disagreements.is_empty(), "{} of {} disagree:\n{}", disagreements.len(), cases.len(), disagreements.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn the_encoding_and_size_checks_read_as_python_reads_them() {
    let corpus = corpus();
    let rows = corpus["encodings"].as_array().unwrap();
    let wrong: Vec<String> = rows
        .iter()
        .filter(|row| {
            let text = row["text"].as_str().unwrap();
            utf8_declared(text) != row["utf8"].as_bool().unwrap() || too_big(&[text]) != row["too_big"].as_bool().unwrap()
        })
        .map(|row| format!("{:?}", row["text"]))
        .collect();
    assert!(wrong.is_empty(), "{} of {} texts are read otherwise: {}", wrong.len(), rows.len(), wrong.join(", "));
    assert_eq!(corpus["limits"], json!({"max_chars": 2_000_000, "max_lines": 20_000}));
}

#[test]
fn what_the_rust_reading_cannot_read_it_reads_at_the_restrictive_values() {
    let corpus = corpus();
    for case in corpus["divergent"].as_array().unwrap() {
        let (old, new) = (case["old"].as_str().unwrap(), case["new"].as_str().unwrap());
        let label = case["label"].as_str().unwrap();
        let python = &case["python"]["facts"]["readings"];
        let got = reading_of(case["path"].as_str(), old, new, Duration::from_secs(1_000_000_000));
        assert_eq!(got["facts"]["readings"], case["rust"], "{label}");
        assert_ne!(&got["facts"]["readings"], python, "{label} reads the same as Python, so it is not a divergence");
    }
}

#[test]
fn the_corpus_holds_every_kind_of_edit_and_both_values() {
    let corpus = corpus();
    let all: Vec<&Value> = corpus["generated"].as_array().unwrap().iter().chain(corpus["hand"].as_array().unwrap()).collect();
    for kind in ["comment", "docstring", "annotation", "code"] {
        for value in [true, false] {
            let held = all.iter().filter(|case| case["facts"]["readings"]["edit_kind"] == kind && case["facts"]["readings"]["behaviour_preserving"] == value).count();
            // an inert kind is read only for an edit that preserves behaviour, so those two kinds hold no false case
            assert!(held > 0 || (!value && kind != "code" && kind != "comment"), "no case reads {kind} with {value}");
        }
    }
    assert!(all.iter().filter(|case| case["kind"] != Value::Null).count() > 800);
}
