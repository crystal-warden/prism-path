// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The rate book of a floor (spec-policy-distribution.md, AF8, SI11) is one document under one format name in both
//! runtimes. A book Rust wrote reads in Python to the same counts, and a book Python wrote, with operator allows
//! and open escalations, reads in Rust to the same counts and is spent where Python says it is spent. Both runtimes
//! start a lost book spent. The Python half runs through `PRISMPATH_PYTHON` (see
//! `common::python_for_cross_language`) in a scratch HOME.

#[path = "common/mod.rs"]
mod common;

use prismpath_hotswap_rs::dist::install::Rate;
use prismpath_hotswap_rs::dist::rate_book::Book;
use serde_json::{json, Value};

const RATE: Rate = Rate { allows: 2, window: 600 };
const NOW: i64 = 1_800_003_600;

/// Python writes a book the way a Python PEP does: two overrides counted, an operator allow counted, an
/// escalation open. Or it reads the book at `paths` and spends one more override, and tells what it found.
const PYTHON: &str = r#"
import json, os
from prismpath.distribution.floor_book import Book
step = json.loads(open(os.environ["PP_IN"]).read())
paths = tuple(step["paths"])
rate = {"allows": 2, "window": 600}
if step["op"] == "write":
    Book.begin(paths)
    book = Book.load(paths)
    book.spend("rule-a", rate, step["now"])
    book.spend("rule-a", rate, step["now"] + 1)
    book.spend_answer({"allows": 3, "window": 600}, step["now"])
    book.escalated("ab" * 32, "cd" * 32, step["now"], rule="rule-a")
    print(json.dumps({}))
else:
    book = Book.load(paths)
    first = book.spend("rule-a", rate, step["now"] + 2)
    print(json.dumps({"lost": book.lost, "rules": book.rules, "answers": book.answers, "open": len(book.open),
                      "spent": first}))
"#;

fn python(step: Value, what: &str) -> Option<Value> {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let python = common::python_for_cross_language(&repo, what)?;
    let scratch = common::Scratch::new("rate_book_python");
    let home = scratch.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let input = scratch.join("step.json");
    std::fs::write(&input, step.to_string()).unwrap();
    let out = std::process::Command::new(&python)
        .arg("-c")
        .arg(PYTHON)
        .current_dir(&*scratch)
        .env("HOME", &home)
        .env("PYTHONPATH", common::python_path_for_cross_language(&repo))
        .env("PP_IN", &input)
        .output()
        .expect("run the Python half");
    assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
    Some(serde_json::from_slice(&out.stdout).unwrap())
}

fn book_paths(scratch: &common::Scratch) -> [String; 2] {
    [scratch.join("a/rates.json").display().to_string(), scratch.join("b/rates.json").display().to_string()]
}

/// case_371: AF8. Python writes the book with operator allows and an open escalation, and Rust reads it.
#[test]
fn case_371_a_book_python_wrote_reads_in_rust_to_the_same_counts_and_is_spent_there() {
    let scratch = common::Scratch::new("rate_book_python_wrote");
    let paths = book_paths(&scratch);
    if python(json!({"op": "write", "paths": paths, "now": NOW}), "a rate book Python wrote").is_none() {
        return;
    }
    let mut book = Book::load(paths.clone());
    assert!(!book.is_lost(), "the book Python wrote reads in Rust");
    assert_eq!(book.counted("rule-a"), Some((NOW, 2)));
    assert_eq!(book.answers_and_open(), ((NOW, 1), 1));
    assert_eq!(book.spend("rule-a", RATE, NOW + 2).unwrap(), None, "the rate Python spent is spent in Rust");
    assert_eq!(book.counted("rule-a"), Some((NOW, 2)), "a spent rate counts nothing");
    assert_eq!(book.spend("rule-b", RATE, NOW + 2).unwrap(), Some((NOW + 2, 1)), "another rule is its own count");
    assert_eq!(book.answers_and_open(), ((NOW, 1), 1), "Rust keeps the members it does not use");
}

/// case_371: AF8. Rust writes the book and Python reads it.
#[test]
fn case_371_a_book_rust_wrote_reads_in_python_to_the_same_counts() {
    let scratch = common::Scratch::new("rate_book_rust_wrote");
    let paths = book_paths(&scratch);
    Book::begin(paths.clone()).unwrap();
    let mut book = Book::load(paths.clone());
    assert_eq!(book.spend("rule-a", RATE, NOW).unwrap(), Some((NOW, 1)));
    assert_eq!(book.spend("rule-a", RATE, NOW + 1).unwrap(), Some((NOW, 2)));
    let Some(found) = python(json!({"op": "read", "paths": paths, "now": NOW}), "a rate book Rust wrote") else { return };
    assert_eq!(found["lost"], json!(false));
    assert_eq!(found["rules"], json!({"rule-a": [NOW, 2]}));
    assert_eq!(found["answers"], json!([0, 0]));
    assert_eq!(found["open"], json!(0));
    assert_eq!(found["spent"], Value::Null, "the rate Rust spent is spent in Python");
}

/// case_371: SI11. A lost book starts spent in both runtimes.
#[test]
fn case_371_both_runtimes_start_a_lost_book_spent() {
    let scratch = common::Scratch::new("rate_book_lost");
    let paths = book_paths(&scratch);
    std::fs::create_dir_all(scratch.join("a")).unwrap();
    std::fs::write(&paths[0], b"not a rate book").unwrap();
    let mut book = Book::load(paths.clone());
    assert!(book.is_lost());
    assert_eq!(book.spend("rule-a", RATE, NOW).unwrap(), None, "Rust starts the window spent");
    let Some(found) = python(json!({"op": "read", "paths": paths, "now": NOW}), "a lost rate book") else { return };
    assert_eq!(found["lost"], json!(true));
    assert_eq!(found["spent"], Value::Null, "Python starts the window spent");
}
