// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two runtimes meet on one floor log and one audit log. Python's `FloorLog.verify` accepts a log Rust appended
//! to, kept answers beside and sealed, and Python's `trail.run` reports a signed audit log Rust wrote exactly as
//! Rust's `trail::run` does. Rust verifies a floor log Python sealed and finds the same damage, and either runtime
//! carries on a log the other cut. The Python half runs through `PRISMPATH_PYTHON` (see
//! `common::python_for_cross_language`) in a scratch HOME.

#[path = "common/mod.rs"]
mod common;

use prismpath_hotswap_rs::audit_log::{AuditLog, AuditOptions};
use prismpath_hotswap_rs::floor_log::{receipt, FloorLog};
use prismpath_hotswap_rs::keys::{FileKey, Signer};
use prismpath_hotswap_rs::trail::{run, TrailOptions};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::path::PathBuf;

const SEED: [u8; 32] = [7u8; 32];
const POLICY: &str = "11111111111111111111111111111111111111111111111111111111111111ab";

struct Python {
    python: String,
    repo: String,
    scratch: common::Scratch,
}

impl Python {
    fn new(what: &str) -> Option<Python> {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let python = common::python_for_cross_language(&repo, what)?;
        Some(Python { python, repo, scratch: common::Scratch::new("floor_trail_cross") })
    }

    /// Run `script` with `step` as its input, in a scratch HOME, and read the JSON it prints.
    fn run(&self, script: &str, step: Value) -> Value {
        let home = self.scratch.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let input = self.scratch.join("step.json");
        std::fs::write(&input, step.to_string()).unwrap();
        let out = std::process::Command::new(&self.python)
            .arg("-c")
            .arg(script)
            .current_dir(&*self.scratch)
            .env("HOME", &home)
            .env("PYTHONPATH", common::python_path_for_cross_language(&self.repo))
            .env("PP_IN", &input)
            .output()
            .expect("run the Python half");
        assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.scratch.join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}

fn key() -> FileKey {
    FileKey::from_seed(&SEED)
}

fn doc(outcome: &str, time: i64) -> Map<String, Value> {
    json!({"basis": "floor", "outcome": outcome, "policy_sha256": POLICY, "time": time, "session": "sess"}).as_object().unwrap().clone()
}

fn answer_id(letter: char) -> String {
    letter.to_string().repeat(64)
}

const PYTHON_FLOOR: &str = r#"
import json, os
from prismpath.distribution import floor
from prismpath.ledgers import root_statement
from prismpath.ledgers.floor_log import FloorLog

step = json.loads(open(os.environ["PP_IN"]).read())
log = FloorLog(step["path"])
pub = bytes.fromhex(step["pub"])
out = {}
if step["mode"] == "verify":
    out["verdict"] = log.verify(pub)
    out["kept"] = {name: [value.hex() for value in log.kept_answer(name[:64])] for name in log.kept_answers() if name.endswith(".sealed")}
elif step["mode"] == "append_and_seal":
    out["appended"] = [log.append(item, floor.receipt)[1] for item in step["docs"]]
    key = root_statement.InstanceKey.load(step["key"])
    log.seal(key, step.get("policy"))
    out["verdict"] = log.verify(pub)
elif step["mode"] == "write":
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(step["seed"]))
    open(step["key"], "wb").write(private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    os.chmod(step["key"], 0o600)
    key = root_statement.InstanceKey.load(step["key"])
    for item in step["docs"]:
        log.append(item, floor.receipt)
    for name, sealed, body in step["answers"]:
        log.keep_answer(name, bytes.fromhex(sealed), bytes.fromhex(body))
    out["seal"] = log.seal(key, step["policy"])
    out["verdict"] = log.verify(pub)
print(json.dumps(out, sort_keys=True))
"#;

const PYTHON_TRAIL: &str = r#"
import json, os
from prismpath import trail

step = json.loads(open(os.environ["PP_IN"]).read())
os.chdir(step["dir"])
report = trail.run("run.audit.jsonl", pinned=[bytes.fromhex(item) for item in step["pinned"]] or None,
                   receipt=step.get("receipt"), since=step.get("since"), last=step.get("last"))
print(json.dumps({"report": report, "text": trail.render(report)}, sort_keys=True))
"#;

fn public_hex() -> String {
    hex::encode(key().public_raw())
}

#[test]
fn python_verifies_a_floor_log_rust_appended_kept_answers_beside_and_sealed() {
    let Some(python) = Python::new("a Python verifier of a Rust floor log") else { return };
    let path = python.dir("rust").join("floor-receipts.jsonl");
    let log = FloorLog::new(&path);
    log.keep_answer(&answer_id('a'), b"sealed envelope a", b"body a").unwrap();
    log.append(&doc("allow", 1_765_000_000), &receipt).unwrap();
    log.append(&doc("refuse", 1_765_000_001), &receipt).unwrap();
    let operator = json!({"basis": "operator", "outcome": "allow", "answer": answer_id('a'), "answers": answer_id('b'), "policy_sha256": POLICY, "kept": true, "time": 1_765_000_002});
    log.append(operator.as_object().unwrap(), &receipt).unwrap();
    let sealed = log.seal(&key(), Some(POLICY)).unwrap();
    let step = json!({"mode": "verify", "path": path, "pub": public_hex()});
    let answered = python.run(PYTHON_FLOOR, step);
    assert_eq!(answered["verdict"]["problems"], json!([]), "Python found a problem with a log Rust sealed");
    assert_eq!(answered["verdict"]["sealed"], 3);
    assert_eq!(answered["verdict"]["policy_sha256"], POLICY);
    assert_eq!(answered["verdict"]["answers"], sealed["answers"]);
    assert_eq!(answered["kept"][format!("{}.sealed", answer_id('a'))], json!([hex::encode(b"sealed envelope a"), hex::encode(b"body a")]));
    assert_eq!(log.verify(Some(&key().public_raw())).unwrap().to_json(), answered["verdict"], "the two verdicts differ");
}

#[test]
fn python_finds_the_damage_rust_finds_in_a_floor_log() {
    let Some(python) = Python::new("a Python verifier of a damaged floor log") else { return };
    let path = python.dir("damaged").join("floor-receipts.jsonl");
    let log = FloorLog::new(&path);
    log.keep_answer(&answer_id('c'), b"sealed", b"body").unwrap();
    for index in 0..3 {
        log.append(&doc(if index == 1 { "refuse" } else { "allow" }, 1_765_000_000 + index), &receipt).unwrap();
    }
    log.seal(&key(), Some(POLICY)).unwrap();
    let text = std::fs::read(&path).unwrap();
    let edited = String::from_utf8(text).unwrap().replacen("refuse", "allow!", 1);
    std::fs::write(&path, edited).unwrap();
    std::fs::write(log.answers_path().join(format!("{}.body", answer_id('c'))), b"swapped").unwrap();
    let ours = log.verify(Some(&key().public_raw())).unwrap().to_json();
    assert!(!ours["problems"].as_array().unwrap().is_empty());
    let theirs = python.run(PYTHON_FLOOR, json!({"mode": "verify", "path": path, "pub": public_hex()}));
    assert_eq!(theirs["verdict"], ours, "the two runtimes found different damage");
}

#[test]
fn rust_verifies_a_floor_log_python_wrote_kept_answers_beside_and_sealed() {
    let Some(python) = Python::new("a Rust verifier of a Python floor log") else { return };
    let directory = python.dir("python");
    let path = directory.join("floor-receipts.jsonl");
    let docs: Vec<Value> = vec![Value::Object(doc("allow", 1_765_000_000)), Value::Object(doc("refuse", 1_765_000_001))];
    let step = json!({"mode": "write", "path": path, "key": directory.join("instance.key"), "seed": hex::encode(SEED), "pub": public_hex(), "policy": POLICY,
                      "docs": docs, "answers": [[answer_id('d'), hex::encode(b"sealed d"), hex::encode(b"body d")]]});
    let written = python.run(PYTHON_FLOOR, step);
    assert_eq!(written["verdict"]["problems"], json!([]));
    let log = FloorLog::new(&path);
    let verdict = log.verify(Some(&key().public_raw())).unwrap();
    assert!(verdict.problems.is_empty(), "Rust found {:?} in a log Python sealed", verdict.problems);
    assert_eq!(verdict.to_json(), written["verdict"]);
    assert_eq!(log.kept_answer(&answer_id('d')).unwrap(), Some((b"sealed d".to_vec(), b"body d".to_vec())));
    assert_eq!(log.verify(Some(&[0u8; 32])).unwrap().problems, vec!["the seal does not hold: another node's seal".to_string()]);
}

#[test]
fn either_runtime_carries_on_a_log_the_other_cut_and_sealed() {
    let Some(python) = Python::new("a Python floor log carried on by Rust and back") else { return };
    let directory = python.dir("carry");
    let path = directory.join("floor-receipts.jsonl");
    let log = FloorLog::new(&path);
    log.append(&doc("allow", 1_765_000_000), &receipt).unwrap();
    std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"{\"half\":").unwrap();
    assert_eq!(log.verify(None).unwrap().problems, vec!["the last line is cut".to_string()]);
    let key_path = directory.join("instance.key");
    let step = json!({"mode": "write", "path": path, "key": key_path, "seed": hex::encode(SEED), "pub": public_hex(), "policy": POLICY, "docs": [doc("refuse", 1_765_000_001)], "answers": []});
    let carried = python.run(PYTHON_FLOOR, step);
    assert_eq!(carried["verdict"]["problems"], json!([]), "Python did not cut the fragment Rust left");
    assert_eq!(carried["verdict"]["receipts"], 2);
    let (count, _) = log.head().unwrap();
    assert_eq!(count, 2);
    log.append(&doc("allow", 1_765_000_002), &receipt).unwrap();
    log.seal(&key(), None).unwrap();
    let again = python.run(PYTHON_FLOOR, json!({"mode": "verify", "path": path, "pub": public_hex()}));
    assert_eq!(again["verdict"]["problems"], json!([]));
    assert_eq!(again["verdict"]["receipts"], 3);
    assert_eq!(again["verdict"]["policy_sha256"], Value::Null);
}

fn write_signed_audit_log(directory: &std::path::Path) {
    let options = AuditOptions { instance_key: Some(Box::new(key()) as Box<dyn Signer>), sign_appends: true, ..AuditOptions::default() };
    let mut log = AuditLog::open(directory.join("run.audit.jsonl"), options).unwrap();
    let events = [
        ("pep", "decision", json!({"outcome": "allow", "cause": 0, "rule": "r-allow"})),
        ("pep", "decision", json!({"outcome": "refuse", "cause": 2, "rule": "r-deny"})),
        ("host", "swap", json!({"version": 1, "to_hash": "a".repeat(64), "overlay_of": "c".repeat(64)})),
        ("host", "swap_rejected", json!({"reasons": ["envelope:bad", "pack:stale"]})),
        ("host", "rollback", json!({"to_hash": "a".repeat(64)})),
        ("pep", "decision", json!({"outcome": "refuse", "cause": 999, "rule": "r-odd"})),
    ];
    for (index, (actor, action, data)) in events.into_iter().enumerate() {
        log.append_at(actor, action, data, 1_765_000_000_000_000 + index as i64 * 1_250_000).unwrap();
    }
}

#[test]
fn the_trail_of_a_signed_audit_log_rust_wrote_is_the_trail_python_reports() {
    let Some(python) = Python::new("a Python trail of a Rust audit log") else { return };
    let directory = python.dir("trail");
    write_signed_audit_log(&directory);
    let log = AuditLog::open(directory.join("run.audit.jsonl"), AuditOptions::default()).unwrap();
    let pinned = vec![key().public_raw().to_vec()];
    for (label, options, step) in [
        ("whole log, pinned", TrailOptions { pinned: &pinned, ..TrailOptions::default() }, json!({"pinned": [public_hex()]})),
        ("whole log, unpinned", TrailOptions::default(), json!({"pinned": []})),
        ("last three and one receipt", TrailOptions { pinned: &pinned, last: Some(3), receipt: Some(1), ..TrailOptions::default() },
         json!({"pinned": [public_hex()], "last": 3, "receipt": 1})),
        ("since a time", TrailOptions { since: Some("2025-12-06T05:46:42Z"), ..TrailOptions::default() }, json!({"pinned": [], "since": "2025-12-06T05:46:42Z"})),
    ] {
        let ours = run("run.audit.jsonl", &options, Some(&log)).unwrap();
        let mut step = step;
        step["dir"] = json!(directory);
        let theirs = python.run(PYTHON_TRAIL, step);
        let mut report = ours.to_json();
        report["signing"]["statements_path"] = json!("run.audit.roots.jsonl");
        assert_eq!(report, theirs["report"], "{label}: the reports differ");
        assert_eq!(prismpath_hotswap_rs::trail::render(&ours).unwrap(), theirs["text"].as_str().unwrap(), "{label}: the text differs");
    }
}
