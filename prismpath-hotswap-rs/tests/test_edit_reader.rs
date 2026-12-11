// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust edit reader against the frozen corpus of what the Python edit reader reads (`edit_reader.json`, written by
//! `prismpath/portable/gen_edit_reader_fixtures.py`). Each case is a module's text, a patch that makes the edited text, and
//! what Python read of the edit (`prismpath.information.editreach.read_edit` and the witnesses of `contracts.py`). The
//! reading and the witnesses must be equal, field for field and in the order the fields came.
//!
//! The cases of `divergent` are texts Python reads and the Rust parser cannot. Rust must read each as a text that does not
//! parse, which is `unknown` for the adapter, and never read it.
#![cfg(target_os = "linux")]

use std::collections::HashMap;

use prismpath_hotswap_rs::agent::contextcloud::editreach::{read_edit, ReadError};
use prismpath_hotswap_rs::agent::contextcloud::witnesses::{report, TestRoots};
use serde_json::{json, Value};

fn corpus() -> Value {
    let text = std::fs::read_to_string(format!("{}/tests/fixtures/edit_reader.json", env!("CARGO_MANIFEST_DIR"))).expect("the corpus is there");
    serde_json::from_str(&text).expect("the corpus is JSON")
}

/// `apply_patch` of the generator: the second text of a case.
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

fn reading_of(old: &str, new: &str, module: &str, package: bool) -> Value {
    match read_edit(old, new, module, package) {
        Ok(reading) => reading.to_json(),
        Err(ReadError::Parse(_) | ReadError::Lines(_) | ReadError::Recursion) => json!({"error": "unparsable"}),
    }
}

fn roots(corpus: &Value) -> TestRoots {
    let map = |name: &str| -> HashMap<String, String> { corpus["roots"][name].as_object().unwrap().iter().map(|(key, value)| (key.clone(), value.as_str().unwrap().to_string())).collect() };
    let globs: Vec<String> = corpus["roots"]["globs"].as_array().unwrap().iter().map(|glob| glob.as_str().unwrap().to_string()).collect();
    TestRoots::new(&globs, &map("module_of"), &map("symbol_file"))
}

#[test]
fn every_case_reads_as_python_reads_it() {
    let corpus = corpus();
    let roots = roots(&corpus);
    let sources = corpus["sources"].as_array().unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert!(cases.len() > 900, "the corpus holds {} cases", cases.len());
    let mut readings = 0;
    for case in cases {
        let old = sources[case["source"].as_u64().unwrap() as usize]["text"].as_str().unwrap();
        let new = apply_patch(old, case["patch"].as_array().unwrap());
        let (module, package) = (case["module"].as_str().unwrap(), case["package"].as_bool().unwrap());
        let label = case["label"].as_str().unwrap();
        let ours = reading_of(old, &new, module, package);
        assert_eq!(ours, case["reading"], "the reading of {label}");
        if ours.get("error").is_none() {
            readings += 1;
        }
        assert_eq!(report(old, &new, module, package, &roots), case["witnesses"], "the witnesses of {label}");
    }
    assert!(readings > 700, "the corpus holds readings and not only errors: {readings}");
}

#[test]
fn what_the_rust_parser_cannot_read_is_never_read() {
    let corpus = corpus();
    for case in corpus["divergent"].as_array().unwrap() {
        let (old, new) = (case["old"].as_str().unwrap(), case["new"].as_str().unwrap());
        let (module, package) = (case["module"].as_str().unwrap(), case["package"].as_bool().unwrap());
        let label = case["label"].as_str().unwrap();
        assert_eq!(apply_patch(old, case["patch"].as_array().unwrap()), new, "the patch of {label}");
        assert_eq!(reading_of(old, new, module, package), case["rust"], "the reading of {label}");
        assert_eq!(case["python_reads"], true, "Python reads {label}");
    }
}

/// Python's own limits on a text, each read as a text that does not parse and never as a crash: brackets nested over 200,
/// indentation over 99 levels, a tree deeper than `ast.parse` builds or than the reader's recursion goes, a null byte and a byte order mark. A text just inside
/// each limit is read.
#[test]
fn the_limits_of_the_python_parser_hold() {
    let reads = |text: String| read_edit(&text, &format!("{text}\n# edited\n"), "pkg.mod", false).is_ok();
    let indented = |levels: usize| (0..levels).map(|level| format!("{}if 1:\n", " ".repeat(level))).collect::<String>() + &" ".repeat(levels) + "pass\n";
    assert!(reads(format!("x = {}1{}\n", "(".repeat(200), ")".repeat(200))));
    assert!(!reads(format!("x = {}1{}\n", "(".repeat(201), ")".repeat(201))));
    assert!(reads(indented(99)));
    assert!(!reads(indented(101)));
    assert!(reads(format!("x = 1{}\n", "+1".repeat(500))));
    // Python parses this and then raises `RecursionError` in the reader's own recursion, so it does not read either
    assert!(!reads(format!("x = 1{}\n", "+1".repeat(5000))));
    assert!(!reads(format!("x = 1{}\n", "+1".repeat(30000))));
    assert!(!reads("x = 1\0\n".to_string()));
    assert!(!reads("\u{feff}x = 1\n".to_string()));
}

/// A text whose tokens end in an error (an unterminated triple quoted string, a stray quote) is read as a text that does not
/// parse. A lexer that meets such an error can go on giving errors without end, so this holds the reading to finishing.
#[test]
fn a_text_the_lexer_cannot_finish_is_not_read_and_does_not_hang() {
    for text in ["x = \"\"\"never closed\n", "x = 'never closed\n", "def f():\n    return \"\"\"a\n", "x = (1,\n", "\\\n"] {
        assert!(read_edit(text, &format!("{text}# edited\n"), "pkg.mod", false).is_err(), "{text:?}");
    }
}
