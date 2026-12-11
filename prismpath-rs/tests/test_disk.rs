// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust disk reader replays the frozen disk corpus (`prismpath/portable/conformance/disk.json`): every case is a real
//! directory tree written as data, the questions the classifier is asked of it, and Python's answer. The tree is made in a
//! fresh temporary directory, the questions go to the same request reader the cross language tests use, and the answer, with
//! the directory of the tree written `{root}`, must be Python's.

#![cfg(unix)]

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use prismpath_rs::reading::disk_batch::answer_line;
use serde_json::{json, Value};

const MARK: &str = "{root}";

fn corpus() -> Value {
    let text = fs::read_to_string("tests/fixtures/disk.json").expect("read disk.json");
    serde_json::from_str(&text).expect("parse disk.json")
}

fn fill(value: &Value, root: &str) -> Value {
    match value {
        Value::String(text) => Value::String(text.replace(MARK, root)),
        Value::Array(items) => Value::Array(items.iter().map(|item| fill(item, root)).collect()),
        Value::Object(members) => Value::Object(members.iter().map(|(key, item)| (key.replace(MARK, root), fill(item, root))).collect()),
        other => other.clone(),
    }
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2).map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).expect("hex")).collect()
}

fn entry_path(root: &Path, entry: &Value, key: &str) -> PathBuf {
    let name: Vec<u8> = match entry.get(format!("{key}_hex")).and_then(Value::as_str) {
        Some(hex) => hex_bytes(hex),
        None => entry[key].as_str().expect("path").as_bytes().to_vec(),
    };
    root.join(std::ffi::OsStr::from_bytes(&name))
}

fn build_tree(root: &Path, entries: &[Value]) {
    let real = root.to_str().expect("utf8 root");
    for entry in entries {
        let kind = entry["kind"].as_str().expect("kind");
        match kind {
            "files" => {
                let base = entry_path(root, entry, "dir");
                fs::create_dir_all(&base).unwrap();
                let prefix = entry.get("prefix").and_then(Value::as_str).unwrap_or("f");
                for number in 0..entry["count"].as_u64().unwrap() {
                    fs::File::create(base.join(format!("{prefix}{number:05}"))).unwrap();
                }
            }
            "chain" => {
                let mut base = entry_path(root, entry, "dir");
                for _ in 0..entry["depth"].as_u64().unwrap() {
                    base.push(entry["name"].as_str().unwrap());
                }
                fs::create_dir_all(&base).unwrap();
            }
            "dir" => fs::create_dir_all(entry_path(root, entry, "path")).unwrap(),
            _ => {
                let path = entry_path(root, entry, "path");
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                match kind {
                    "file" => {
                        let data = match entry.get("hex").and_then(Value::as_str) {
                            Some(hex) => hex_bytes(hex),
                            None => entry.get("text").and_then(Value::as_str).unwrap_or("").replace(MARK, real).into_bytes(),
                        };
                        fs::write(&path, data).unwrap();
                    }
                    "symlink" => {
                        let target = match entry.get("target_hex").and_then(Value::as_str) {
                            Some(hex) => hex_bytes(hex),
                            None => entry["target"].as_str().unwrap().replace(MARK, real).into_bytes(),
                        };
                        symlink(std::ffi::OsStr::from_bytes(&target), &path).unwrap();
                    }
                    "hardlink" => fs::hard_link(entry_path(root, entry, "of"), &path).unwrap(),
                    other => panic!("unknown tree entry kind {other}"),
                }
            }
        }
    }
}

fn strip_hex(hex: &Value, root: &str) -> Value {
    let bytes = hex_bytes(hex.as_str().expect("hex"));
    let needle = root.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at..].starts_with(needle) {
            out.extend_from_slice(MARK.as_bytes());
            at += needle.len();
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    Value::String(out.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn sorted(mut items: Vec<Value>) -> Value {
    items.sort_by_key(|item| item.to_string());
    Value::Array(items)
}

/// The answer with the tree's directory written `{root}` in every path and the file system ordered lists sorted.
fn strip_root(result: &Value, root: &str) -> Value {
    let mut out = result.clone();
    if let Some(programs) = result.get("programs").and_then(Value::as_array) {
        out["programs"] = Value::Array(programs.iter().map(|item| strip_hex(item, root)).collect());
    }
    if let Some(walks) = result.get("walk").and_then(Value::as_array) {
        out["walk"] = Value::Array(walks.iter().map(|found| sorted(found.as_array().unwrap().iter().map(|item| strip_hex(item, root)).collect())).collect());
    }
    if let Some(lists) = result.get("git_sub_dirs").and_then(Value::as_array) {
        let one = |found: &Value| sorted(found.as_array().unwrap().iter().map(|pair| json!([strip_hex(&pair[0], root), pair[1]])).collect());
        out["git_sub_dirs"] = Value::Array(lists.iter().map(one).collect());
    }
    if let Some(hooks) = result.get("hooks") {
        let escaped = serde_json::to_string(root).unwrap();
        let text = serde_json::to_string(hooks).unwrap().replace(&escaped[1..escaped.len() - 1], MARK);
        out["hooks"] = serde_json::from_str(&text).unwrap();
    }
    out
}

fn scratch_directory(tag: usize) -> PathBuf {
    let base = std::env::temp_dir().join(format!("pp-disk-rs-{}-{tag}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    fs::canonicalize(&base).unwrap()
}

#[test]
fn every_frozen_tree_is_read_as_python_read_it() {
    let doc = corpus();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 2000, "the corpus holds the hand written, random, zone and cleaning cases");
    let mut failures = Vec::new();
    for (number, case) in cases.iter().enumerate() {
        let mut request = case["request"].clone();
        let entries: Vec<Value> = request.as_object_mut().unwrap().remove("entries").and_then(|found| found.as_array().cloned()).unwrap_or_default();
        let root = scratch_directory(number % 4);
        let real = root.to_str().unwrap().to_string();
        build_tree(&root, &entries);
        let line = fill(&request, &real).to_string();
        let answer = answer_line(&line);
        let result = answer.get("result").unwrap_or(&Value::Null);
        let got = if request["op"] == "tree" { strip_root(result, &real) } else { result.clone() };
        let want = if request["op"] == "tree" { normalized_expectation(&case["expect"]) } else { case["expect"].clone() };
        fs::remove_dir_all(&root).unwrap();
        if got != want {
            let keys: Vec<&String> = want.as_object().unwrap().keys().filter(|key| got.get(*key) != want.get(*key)).collect();
            failures.push(format!("{} differs in {keys:?}", request["id"]));
        }
    }
    assert!(failures.is_empty(), "{} disagreements, first: {:?}", failures.len(), &failures[..failures.len().min(5)]);
}

/// The recorded expectation already has `{root}` in its paths, and only its lists need sorting as the answer's do.
fn normalized_expectation(expect: &Value) -> Value {
    let mut out = expect.clone();
    if let Some(walks) = expect.get("walk").and_then(Value::as_array) {
        out["walk"] = Value::Array(walks.iter().map(|found| sorted(found.as_array().unwrap().clone())).collect());
    }
    if let Some(lists) = expect.get("git_sub_dirs").and_then(Value::as_array) {
        out["git_sub_dirs"] = Value::Array(lists.iter().map(|found| sorted(found.as_array().unwrap().clone())).collect());
    }
    out
}

#[test]
fn the_corpus_holds_every_kind_of_question() {
    let doc = corpus();
    let cases = doc["cases"].as_array().unwrap();
    let ops: std::collections::BTreeSet<&str> = cases.iter().map(|case| case["request"]["op"].as_str().unwrap()).collect();
    assert_eq!(ops, ["clean", "tree", "zone"].into_iter().collect());
    let mut flags = [0usize; 7];
    for case in cases.iter().filter(|case| case["request"]["op"] == "tree") {
        for row in case["expect"]["disk"].as_array().unwrap() {
            for (at, flag) in row.as_array().unwrap().iter().enumerate() {
                flags[at] += usize::from(flag.as_bool().unwrap());
            }
        }
    }
    assert!(flags.iter().all(|count| *count > 20), "each of the seven disk facts is true in some cases: {flags:?}");
    let with_programs = cases.iter().filter(|case| case["expect"].get("programs").and_then(Value::as_array).is_some_and(|found| !found.is_empty())).count();
    assert!(with_programs > 20, "installed hooks are read from settings files");
}
