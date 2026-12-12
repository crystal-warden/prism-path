// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The floor log and the trail held to Python by the frozen corpus `floor_trail.json`
//! (`prismpath/portable/gen_floor_trail_fixtures.py`). Every floor case is replayed operation by operation against
//! the Rust floor log, and what each returns and every file the directory holds at the end must be the bytes Python
//! recorded (the receipt file, the seal and each kept answer). Every trail case replays a log and the statements
//! beside it and must give Python's report and its text, and the bundle and since cases do the same for the
//! offline bundle check and the time bound.

#[path = "common/mod.rs"]
mod common;

use prismpath_hotswap_rs::audit_log::{AuditLog, AuditOptions};
use prismpath_hotswap_rs::floor_log::{receipt, FloorLog, FloorLogError, SEAL_PAYLOAD};
use prismpath_hotswap_rs::intoto_verify::pae;
use prismpath_hotswap_rs::keys::{FileKey, Signer};
use prismpath_hotswap_rs::trail::{bundle_text, check_bundle, parse_since, render, run, TrailOptions};
use prismpath_rs::canon2;
use serde_json::{json, Map, Value};
use std::io::Write;
use std::path::Path;

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/floor_trail.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read floor_trail.json")).expect("parse floor_trail.json")
}

fn key_named(corpus: &Value, name: &str) -> FileKey {
    let seed: [u8; 32] = hex::decode(corpus["seeds"][name].as_str().unwrap()).unwrap().try_into().unwrap();
    FileKey::from_seed(&seed)
}

fn bytes_of(step: &Value, field: &str) -> Vec<u8> {
    hex::decode(step[field].as_str().unwrap()).unwrap()
}

/// What `FloorLog.verify` found, the same words except where the words came from Python's own runtime: a reason
/// after "the seal does not hold" that is not one of the three the log writes itself only has to be there.
fn problems_agree(ours: &Value, expected: &Value) -> bool {
    const PREFIX: &str = "the seal does not hold: ";
    const OWN: [&str; 4] = ["another node's seal", "a seal that does not verify", "a seal whose kept answers do not read", "'sig'"];
    let (ours, expected) = (ours.as_array().unwrap(), expected.as_array().unwrap());
    ours.len() == expected.len()
        && ours.iter().zip(expected).all(|(left, right)| {
            let (left, right) = (left.as_str().unwrap(), right.as_str().unwrap());
            left == right || (left.starts_with(PREFIX) && right.starts_with(PREFIX) && !OWN.contains(&&right[PREFIX.len()..]))
        })
}

fn verdict_agrees(ours: &Value, expected: &Value) -> bool {
    let strip = |value: &Value| {
        let mut copy = value.clone();
        copy.as_object_mut().unwrap().remove("problems");
        copy
    };
    strip(ours) == strip(expected) && problems_agree(&ours["problems"], &expected["problems"])
}

fn files_under(root: &Path) -> Map<String, Value> {
    fn walk(root: &Path, directory: &Path, found: &mut Map<String, Value>) {
        let mut entries: Vec<_> = std::fs::read_dir(directory).unwrap().map(|entry| entry.unwrap().path()).collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                found.insert(path.strip_prefix(root).unwrap().to_string_lossy().into_owned(), json!(hex::encode(std::fs::read(&path).unwrap())));
            }
        }
    }
    let mut found = Map::new();
    walk(root, root, &mut found);
    found
}

fn doc_of(value: &Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// One floor operation against the Rust log, as the corpus records its result.
fn floor_step(corpus: &Value, work: &Path, log: &FloorLog, step: &Value) -> Value {
    let instance = key_named(corpus, "instance");
    match step["op"].as_str().unwrap() {
        "append" => {
            let (line, digest) = log.append(&doc_of(&step["doc"]), &receipt).unwrap();
            json!({"ok": {"line": hex::encode(line), "digest": digest}})
        }
        "raw" => {
            std::fs::OpenOptions::new().append(true).create(true).open(log.path()).unwrap().write_all(&bytes_of(step, "hex")).unwrap();
            json!({"ok": null})
        }
        "keep" => match log.keep_answer(step["id"].as_str().unwrap(), &bytes_of(step, "sealed"), &bytes_of(step, "body")) {
            Ok(()) => json!({"ok": null}),
            Err(FloorLogError::Invalid(_)) => json!({"error": "invalid"}),
            Err(other) => panic!("{other}"),
        },
        "seal" => json!({"ok": log.seal(&instance, step["policy"].as_str()).unwrap()}),
        "seal_doc" => {
            let signer = key_named(corpus, step["key"].as_str().unwrap_or("instance"));
            let doc = step["doc"].clone();
            let signature = signer.sign(&pae(SEAL_PAYLOAD, &canon2::write_json(&doc).unwrap())).unwrap();
            let mut signed = doc;
            signed["sig"] = json!(hex::encode(signature));
            std::fs::write(log.seal_path(), canon2::write_json(&signed).unwrap()).unwrap();
            json!({"ok": null})
        }
        "verify" => {
            let node = step["node"].as_str().map(|text| hex::decode(text).unwrap());
            json!({"ok": log.verify(node.as_deref()).unwrap().to_json()})
        }
        "head" => {
            let (count, digest) = log.head().unwrap();
            json!({"ok": [count, digest]})
        }
        "kept" => json!({"ok": log.kept_answers().unwrap()}),
        "kept_answer" => match log.kept_answer(step["id"].as_str().unwrap()).unwrap() {
            None => json!({"ok": null}),
            Some((sealed, body)) => json!({"ok": [hex::encode(sealed), hex::encode(body)]}),
        },
        "write" => {
            let target = work.join(step["name"].as_str().unwrap());
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(target, bytes_of(step, "hex")).unwrap();
            json!({"ok": null})
        }
        "remove" => {
            std::fs::remove_file(work.join(step["name"].as_str().unwrap())).unwrap();
            json!({"ok": null})
        }
        "replace" => {
            let target = work.join(step["name"].as_str().unwrap());
            let data = std::fs::read(&target).unwrap();
            let old = bytes_of(step, "old");
            let at = data.windows(old.len()).position(|window| window == old.as_slice()).expect("the bytes to replace are there");
            let mut changed = data[..at].to_vec();
            changed.extend(bytes_of(step, "new"));
            changed.extend(&data[at + old.len()..]);
            std::fs::write(target, changed).unwrap();
            json!({"ok": null})
        }
        other => panic!("an operation the corpus does not name: {other}"),
    }
}

#[test]
fn every_floor_case_does_what_python_did() {
    let corpus = corpus();
    for case in corpus["floor"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let scratch = common::Scratch::new("floor_case");
        let work = scratch.join("log");
        std::fs::create_dir_all(&work).unwrap();
        let log = FloorLog::new(work.join("floor-receipts.jsonl"));
        for (index, step) in case["ops"].as_array().unwrap().iter().enumerate() {
            let got = floor_step(&corpus, &work, &log, step);
            let want = &case["expect"]["results"][index];
            let agrees = if step["op"] == "verify" { verdict_agrees(&got["ok"], &want["ok"]) } else { got == *want };
            assert!(agrees, "{name} step {index} ({}): got {got}, Python gave {want}", step["op"]);
        }
        let want_files = case["expect"]["files"].as_object().unwrap();
        let got_files = files_under(&work);
        assert_eq!(got_files.keys().collect::<Vec<_>>(), want_files.keys().collect::<Vec<_>>(), "{name}: the files the directory holds");
        for (file, bytes) in want_files {
            assert_eq!(got_files[file], *bytes, "{name}: {file} is not Python's bytes");
        }
    }
}

fn write_trail_files(work: &Path, case: &Value) {
    std::fs::write(work.join("run.audit.jsonl"), case["log"].as_str().unwrap()).unwrap();
    if let Some(statements) = case["statements"].as_str() {
        std::fs::write(work.join("run.audit.roots.jsonl"), statements).unwrap();
    }
}

fn pinned_of(case: &Value) -> Vec<Vec<u8>> {
    case["pinned"].as_array().unwrap().iter().map(|key| hex::decode(key.as_str().unwrap()).unwrap()).collect()
}

#[test]
fn every_trail_case_reports_what_python_reported() {
    let corpus = corpus();
    for case in corpus["trail"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let scratch = common::Scratch::new("trail_case");
        write_trail_files(&scratch, case);
        let pinned = pinned_of(case);
        let log = AuditLog::open(scratch.join("run.audit.jsonl"), AuditOptions::default()).unwrap();
        let options = &case["options"];
        let report = run(
            "run.audit.jsonl",
            &TrailOptions {
                since: options["since"].as_str(),
                last: options["last"].as_i64(),
                pinned: &pinned,
                statements_path: None,
                receipt: options["receipt"].as_u64().map(|index| index as usize),
            },
            Some(&log),
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
        let mut got = report.to_json();
        got["signing"]["statements_path"] = json!("run.audit.roots.jsonl");
        assert_eq!(got, case["expect"]["report"], "{name}: the report");
        assert_eq!(render(&report).unwrap(), case["expect"]["text"].as_str().unwrap(), "{name}: the text");
    }
}

#[test]
fn every_bundle_is_checked_as_python_checked_it() {
    let corpus = corpus();
    for case in corpus["bundles"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let result = check_bundle(&case["bundle"], &pinned_of(case)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(result, case["expect"]["result"], "{name}: the result");
        assert_eq!(bundle_text(&result), case["expect"]["text"].as_str().unwrap(), "{name}: the text");
    }
}

#[test]
fn every_since_bound_reads_as_python_read_it() {
    let corpus = corpus();
    for case in corpus["since"].as_array().unwrap() {
        let got = parse_since(case["text"].as_str());
        match case.get("error") {
            Some(_) => assert!(got.is_err(), "{}: Python refused it, Rust gave {got:?}", case["text"]),
            None => assert_eq!(got.unwrap(), case["seconds"].as_f64(), "{}", case["text"]),
        }
    }
}

#[test]
fn a_trail_of_a_log_that_is_not_there_is_empty_and_unsigned() {
    let scratch = common::Scratch::new("trail_missing");
    let log = AuditLog::open(scratch.join("nothing.jsonl"), AuditOptions::default()).unwrap();
    let report = run("nothing.jsonl", &TrailOptions::default(), Some(&log)).unwrap();
    assert!(report.ok());
    assert_eq!(report.signing["status"], "unsigned");
    assert!(render(&report).unwrap().starts_with("trail: nothing.jsonl  events 0 of 0  root (empty)  verifies True"));
}
