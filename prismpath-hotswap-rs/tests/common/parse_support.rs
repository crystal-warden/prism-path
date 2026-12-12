// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the tests of the `parse` information point share: the second text of a generated case, a text of the corpus, the
//! reading of one change in the shape the corpus holds Python's in, and the comparison of the two.
#![cfg(target_os = "linux")]
#![allow(dead_code)]

use std::time::Duration;

use prismpath_hotswap_rs::agent::parsefacts::{behaviour_preserving, edit_kind, facts, Edit};
use serde_json::{json, Value};

/// `apply_patch` of the generator: the second text of a generated case.
pub fn apply_patch(base: &str, patch: &[Value]) -> String {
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
pub fn expand(text: &Value) -> String {
    match text.get("repeat") {
        Some(repeat) => repeat[0].as_str().unwrap().repeat(repeat[1].as_u64().unwrap() as usize),
        None => text.as_str().unwrap().to_string(),
    }
}

pub fn budget_of(case: &Value) -> Duration {
    Duration::from_secs_f64(case["budget"].as_f64().unwrap())
}

/// What the Rust point reads of one change, in the shape the corpus holds Python's reading in.
pub fn reading_of(path: Option<&str>, old: &str, new: &str, budget: Duration) -> Value {
    let evidence = facts(path.map(|relative| Edit { relative, old, new }), budget);
    if path.is_none() {
        return json!({"facts": evidence.to_json()});
    }
    let (value, why) = behaviour_preserving(old, new);
    json!({"kind": edit_kind(old, new), "behaviour": [value, why], "facts": evidence.to_json()})
}

/// What differs between Python's reading of a case and the Rust reading, or None when they are equal.
pub fn compared(label: &str, case: &Value, got: &Value) -> Option<String> {
    let differing: Vec<String> = ["kind", "behaviour", "facts"].iter().filter(|member| case.get(**member) != got.get(**member)).map(|member| format!("{member}: Python {} but Rust {}", case[*member], got[*member])).collect();
    (!differing.is_empty()).then(|| format!("{label}: {}", differing.join("; ")))
}
