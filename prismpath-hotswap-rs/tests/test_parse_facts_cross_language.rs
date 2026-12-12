// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust `parse` information point against the Python one, on edits neither was tuned on.
//!
//! The Python probe (`prismpath/tests/parse_facts_probe.py`) makes edits to Python files of this repository and of the
//! standard library with the generator of the frozen corpus, under a seed the corpus does not use, and reads each with
//! `ParseFacts`. The Rust point reads the same edits, and every answer is compared: `edit_kind`, `behaviour_preserving`,
//! the reason, and the whole answer of the point. A file the Rust parser cannot read (a quote of the same kind nested in an
//! f string, a surrogate spelled by an escape, DIVERGENCES.md) is held to the restrictive values instead, since that is
//! what Rust reads of it by design. Every other edit reads the same, and the test counts how many.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;
#[path = "common/parse_support.rs"]
mod support;

use std::io::Write;
use std::path::{Path, PathBuf};

use prismpath_hotswap_rs::agent::contextcloud::pyast;
use serde_json::{json, Value};
use support::{apply_patch, compared, reading_of};

const SEED: u64 = 20_261_213;
const PER_FILE: u64 = 14;

/// The repository's own Python files the edits are made to, and a few of the standard library of the Python that runs the probe.
fn files(repo: &Path, stdlib: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for directory in ["prismpath/information", "prismpath/kernel", "prismpath/agent", "prismpath/reading", "prismpath/onion", "prismpath/distribution"] {
        let mut names: Vec<PathBuf> = std::fs::read_dir(repo.join(directory)).map(|entries| entries.filter_map(Result::ok).map(|entry| entry.path()).collect()).unwrap_or_default();
        names.retain(|path| path.extension().is_some_and(|extension| extension == "py") && std::fs::metadata(path).is_ok_and(|meta| meta.len() < 120_000));
        names.sort();
        found.extend(names.into_iter().take(4));
    }
    for name in ["textwrap.py", "argparse.py", "dataclasses.py", "shlex.py", "string.py", "fractions.py"] {
        let path = stdlib.join(name);
        if path.is_file() {
            found.push(path);
        }
    }
    found
}

fn probe(python: &str, repo: &str, scratch: &Path, files: &[PathBuf]) -> Value {
    let command = json!({"seed": SEED, "per_file": PER_FILE, "files": files.iter().map(|path| path.to_string_lossy().to_string()).collect::<Vec<_>>()});
    let mut child = std::process::Command::new(python)
        .args(["-m", "prismpath.tests.parse_facts_probe"])
        .current_dir(scratch)
        .env("PYTHONPATH", common::python_path_for_cross_language(repo))
        .env("HOME", scratch)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start the Python probe");
    child.stdin.take().unwrap().write_all(command.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "the Python probe failed: {}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("the probe prints JSON")
}

#[test]
fn both_information_points_read_every_generated_edit_alike() {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "the Python parse information point") else { return };
    let scratch = common::Scratch::new("parse_facts");
    let stdlib = std::process::Command::new(&python).args(["-I", "-c", "import sysconfig; print(sysconfig.get_paths()['stdlib'])"]).output().expect("ask Python for its standard library");
    let listed = files(Path::new(&repo), Path::new(String::from_utf8_lossy(&stdlib.stdout).trim()));
    assert_eq!(listed.len(), 30, "the edits are made to 24 repository files and 6 of the standard library's, found {listed:?}");
    let answer = probe(&python, &repo, &scratch, &listed);
    let sources = answer["sources"].as_array().unwrap();
    let cases = answer["generated"].as_array().unwrap();
    assert!(sources.len() >= 20 && cases.len() >= 300, "the probe made {} edits to {} files", cases.len(), sources.len());
    let unreadable: Vec<bool> = sources.iter().map(|source| pyast::parse(source["text"].as_str().unwrap()).is_err()).collect();
    let (mut equal, mut held_to_restrictive, mut different) = (0, 0, Vec::new());
    let mut kinds = std::collections::BTreeMap::new();
    for case in cases {
        let source = case["source"].as_u64().unwrap() as usize;
        let old = sources[source]["text"].as_str().unwrap();
        let new = apply_patch(old, case["patch"].as_array().unwrap());
        let got = reading_of(case["path"].as_str(), old, &new, std::time::Duration::from_secs(1_000_000_000));
        let label = case["label"].as_str().unwrap();
        if unreadable[source] {
            held_to_restrictive += 1;
            if got["facts"]["readings"] != json!({"edit_kind": "code", "behaviour_preserving": false}) {
                different.push(format!("{label}: Rust reads a file it cannot parse as {}", got["facts"]["readings"]));
            }
            continue;
        }
        match compared(label, case, &got) {
            None => {
                equal += 1;
                *kinds.entry(format!("{}/{}", case["facts"]["readings"]["edit_kind"], case["facts"]["readings"]["behaviour_preserving"])).or_insert(0) += 1;
            }
            Some(difference) => different.push(difference),
        }
    }
    eprintln!("{} edits to {} files: {equal} read equal, {held_to_restrictive} of files the Rust parser cannot read held to the restrictive values, {} different; {kinds:?}", cases.len(), sources.len(), different.len());
    assert!(different.is_empty(), "{} differ:\n{}", different.len(), different.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
    assert!(equal >= 300, "only {equal} edits were compared");
    for kind in ["\"comment\"/true", "\"docstring\"/true", "\"annotation\"/true", "\"code\"/false"] {
        assert!(kinds.contains_key(kind), "the edits hold none read as {kind}");
    }
}
