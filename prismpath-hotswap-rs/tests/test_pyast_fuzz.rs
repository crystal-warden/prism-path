// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust syntax tree reader against CPython's `ast.parse` on random small texts.
//!
//! The Python probe (`prismpath/tests/pyast_fuzz_probe.py`) writes texts made from statement templates whose holes take
//! every kind of expression, and mutations of them, each with whether `ast.parse` accepts it. The Rust parser must refuse
//! every text CPython refuses, because a text it reads that Python calls unparsable reads `comment` and `true` here where
//! Python reads `code` and `false` (DIVERGENCES.md). A text CPython reads and Rust refuses is the restrictive direction,
//! which is allowed, and the test counts how many.
//!
//! `PYAST_FUZZ_COUNT` (default 40000) and `PYAST_FUZZ_SEED` (default 1) set the run, and a long run uses a new seed each time.
//! `PYAST_FUZZ_DUMP` names a file the permissive texts are written to, one JSON string a line, for finding the next rule.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;

use std::io::Write;

use prismpath_hotswap_rs::agent::contextcloud::pyast;
use serde_json::Value;

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|text| text.parse().ok()).unwrap_or(default)
}

fn probe(python: &str, repo: &str, scratch: &std::path::Path, arguments: &[String]) -> Vec<(String, bool)> {
    let out = std::process::Command::new(python)
        .args(["-m", "prismpath.tests.pyast_fuzz_probe"])
        .args(arguments)
        .current_dir(scratch)
        .env("PYTHONPATH", common::python_path_for_cross_language(repo))
        .env("HOME", scratch)
        .output()
        .expect("start the Python probe");
    assert!(out.status.success(), "the Python probe failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout)
        .expect("the probe prints text")
        .lines()
        .map(|line| {
            let row: Value = serde_json::from_str(line).expect("a row is JSON");
            (row["text"].as_str().expect("text").to_string(), row["accepted"].as_bool().expect("accepted"))
        })
        .collect()
}

#[test]
fn the_rust_parser_refuses_every_text_cpython_refuses() {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "CPython's ast.parse") else { return };
    let scratch = common::Scratch::new("pyast_fuzz");
    let (seed, count) = (env_number("PYAST_FUZZ_SEED", 1), env_number("PYAST_FUZZ_COUNT", 40_000));
    let rows = probe(&python, &repo, &scratch, &[seed.to_string(), count.to_string()]);
    assert!(rows.len() as u64 >= count, "the probe made {} texts", rows.len());
    let (mut both_read, mut both_refuse, mut restrictive) = (0, 0, Vec::new());
    let mut permissive = Vec::new();
    for (text, python_reads) in &rows {
        let rust_reads = pyast::parse(text).is_ok();
        match (python_reads, rust_reads) {
            (true, true) => both_read += 1,
            (false, false) => both_refuse += 1,
            (true, false) => restrictive.push(text.clone()),
            (false, true) => permissive.push(text.clone()),
        }
    }
    eprintln!("seed {seed}, {} texts: {both_read} read by both, {both_refuse} refused by both, {} read only by CPython (restrictive, allowed), {} read only by Rust", rows.len(), restrictive.len(), permissive.len());
    for text in restrictive.iter().take(5) {
        eprintln!("restrictive: {text:?}");
    }
    if let Ok(path) = std::env::var("PYAST_FUZZ_DUMP") {
        let mut file = std::fs::File::create(path).expect("the dump file");
        for text in &permissive {
            writeln!(file, "{}", serde_json::to_string(text).unwrap()).unwrap();
        }
    }
    assert!(both_read > 1000 && both_refuse > 1000, "the texts were not a mix ({both_read} read, {both_refuse} refused)");
    assert!(permissive.is_empty(), "{} texts CPython refuses and Rust reads, for example:\n{}", permissive.len(), permissive.iter().take(25).map(|text| format!("{text:?}")).collect::<Vec<_>>().join("\n"));
}

/// The same with lines of the standard library, a few together, most with a character or a token changed.
#[test]
fn the_rust_parser_refuses_every_line_of_the_standard_library_cpython_refuses_once_changed() {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "CPython's ast.parse") else { return };
    let scratch = common::Scratch::new("pyast_fuzz");
    let (seed, count) = (env_number("PYAST_FUZZ_SEED", 1), env_number("PYAST_FUZZ_COUNT", 40_000) / 2);
    let rows = probe(&python, &repo, &scratch, &["lines".to_string(), seed.to_string(), count.to_string()]);
    assert!(rows.len() as u64 >= count, "the probe made {} texts", rows.len());
    let (mut both_read, mut both_refuse, mut restrictive) = (0, 0, Vec::new());
    let mut permissive = Vec::new();
    for (text, python_reads) in &rows {
        let rust_reads = pyast::parse(text).is_ok();
        match (python_reads, rust_reads) {
            (true, true) => both_read += 1,
            (false, false) => both_refuse += 1,
            (true, false) => restrictive.push(text.clone()),
            (false, true) => permissive.push(text.clone()),
        }
    }
    eprintln!("seed {seed}, {} texts: {both_read} read by both, {both_refuse} refused by both, {} read only by CPython (restrictive, allowed), {} read only by Rust", rows.len(), restrictive.len(), permissive.len());
    for text in restrictive.iter().take(5) {
        eprintln!("restrictive: {text:?}");
    }
    if let Ok(path) = std::env::var("PYAST_FUZZ_DUMP_LINES") {
        let mut file = std::fs::File::create(path).expect("the dump file");
        for text in &permissive {
            writeln!(file, "{}", serde_json::to_string(text).unwrap()).unwrap();
        }
    }
    assert!(both_read > 1000 && both_refuse > 1000, "the texts were not a mix ({both_read} read, {both_refuse} refused)");
    assert!(permissive.is_empty(), "{} texts CPython refuses and Rust reads, for example:\n{}", permissive.len(), permissive.iter().take(25).map(|text| format!("{text:?}")).collect::<Vec<_>>().join("\n"));
}

/// Every character of the first three planes, as a name alone and after a letter. CPython takes any character above 127 as the start
/// of a word and refuses the word unless Python calls it an identifier, and the Rust lexer has its own table (it reads an
/// emoji as a name). The table `validate.rs` holds is written from Python (`gen_identifier_chars_rs.py`), so the two agree on
/// the Python this was written from. A character Python 3.12 knows and an older table does not is refused here, which is allowed.
#[test]
fn every_character_is_an_identifier_here_only_where_python_says_it_is() {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "CPython's ast.parse") else { return };
    let scratch = common::Scratch::new("pyast_identifiers");
    let rows = probe(&python, &repo, &scratch, &["identifiers".to_string()]);
    let (mut permissive, mut restrictive) = (Vec::new(), 0usize);
    for (text, python_reads) in &rows {
        match (python_reads, pyast::parse(text).is_ok()) {
            (false, true) => permissive.push(text.clone()),
            (true, false) => restrictive += 1,
            _ => {}
        }
    }
    eprintln!("{} texts, {restrictive} read only by CPython (a character the Rust lexer does not know), {} read only by Rust", rows.len(), permissive.len());
    assert!(permissive.is_empty(), "{} names CPython refuses and Rust reads, for example {:?}", permissive.len(), permissive.iter().take(10).collect::<Vec<_>>());
}
