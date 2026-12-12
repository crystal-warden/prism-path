// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The receipt writer held to Python. The frozen corpora first: every trail in `receipts.json` is read by the
//! writer's own log and checked, and every honest one is written again by the writer, at the corpus's own
//! times, to the exact bytes Python wrote (the keys are the corpus's fixed labels). The merkle corpora then
//! drive the writer's running root and consistency proofs. Last the two runtimes meet: Python's own verifier
//! checks a log and statements Rust wrote, Rust verifies and carries on a log Python wrote, and the two
//! write the same bytes for the same key and entries. The Python half runs through `PRISMPATH_PYTHON`
//! (see `common::python_for_cross_language`).

#[path = "common/mod.rs"]
mod common;

use prismpath_hotswap_rs::audit_log::{consistency_proof, AuditLog, AuditOptions, RunningRoot};
use prismpath_hotswap_rs::keys::{keygen_from_seed, private_pem, FileKey, Replace, Signer};
use prismpath_hotswap_rs::root_statement::{verify_receipt_bundle, LOG_AUDIT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn corpus(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the corpus")).expect("parse the corpus")
}

/// The seed `gen_receipt_fixtures.seeded` derives from a label.
fn corpus_seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("prismpath-receipt-vectors/{label}").as_bytes()).into()
}

fn corpus_keys() -> Vec<FileKey> {
    ["instance", "instance-b", "intruder", "authority", "stranger"].iter().map(|label| FileKey::from_seed(&corpus_seed(label))).collect()
}

fn pinned_of(case: &Value) -> Vec<Vec<u8>> {
    case["pinned"].as_array().unwrap().iter().map(|key| hex::decode(key.as_str().unwrap()).unwrap()).collect()
}

fn options_with(key: Option<FileKey>) -> AuditOptions {
    AuditOptions { instance_key: key.map(|key| Box::new(key) as Box<dyn Signer>), ..AuditOptions::default() }
}

// ------------------------------------------------------------------ the receipts corpus

#[test]
fn the_writers_log_gives_every_trail_the_verdict_python_gave() {
    let doc = corpus("receipts.json");
    let mut checked = 0;
    let mut failures = Vec::new();
    for case in doc["cases"].as_array().unwrap().iter().filter(|case| case["kind"] == "trail") {
        let log = AuditLog::from_snapshot(
            case["log_text"].as_str().unwrap().as_bytes(),
            case["statements_text"].as_str().map(str::as_bytes),
            AuditOptions::default(),
        );
        let report = log.verify_statements(&pinned_of(case)).unwrap().to_json();
        checked += 1;
        if report != case["expect"] {
            failures.push(format!("{}: expected {} got {report}", case["name"], case["expect"]));
        }
    }
    assert!(checked >= 90, "the corpus lost its trails");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The events of a corpus log: each line's actor, action, data and time. `None` when the text is not a plain
/// run of canonical lines the writer could have written (a CR, a blank line, a damaged line).
fn events_of(log_text: &str) -> Option<Vec<Value>> {
    let body = log_text.strip_suffix('\n').unwrap_or(log_text);
    if log_text.is_empty() || log_text.contains('\r') || body.split('\n').any(str::is_empty) {
        return log_text.is_empty().then_some(Vec::new());
    }
    body.split('\n').enumerate().map(|(index, line)| serde_json::from_str::<Value>(line).ok().filter(|event| event["idx"] == index)).collect()
}

#[test]
fn every_honest_trail_is_written_again_byte_for_byte() {
    let doc = corpus("receipts.json");
    let keys = corpus_keys();
    let mut replayed = 0;
    let mut with_statements = 0;
    let mut failures = Vec::new();
    for case in doc["cases"].as_array().unwrap().iter().filter(|case| case["kind"] == "trail") {
        let expect = &case["expect"];
        let honest = matches!(expect["status"].as_str(), Some("signed" | "signed-unpinned" | "unsigned")) && expect["findings"] == json!([]);
        let log_text = case["log_text"].as_str().unwrap();
        let statements_text = case["statements_text"].as_str().unwrap_or("");
        let Some(events) = events_of(log_text).filter(|_| honest) else { continue };
        let statements: Vec<Value> = statements_text.split_terminator('\n').map(|line| serde_json::from_str(line).unwrap()).collect();
        // a statements file the writer could have written: ends in a line feed, and no statement covers nothing
        if (!statements_text.is_empty() && !statements_text.ends_with('\n')) || statements.iter().any(|statement| statement["leaves"] == 0) {
            continue;
        }
        let scratch = common::Scratch::new("writer_corpus");
        let path = scratch.join("run.audit.jsonl");
        let mut done = 0usize;
        let mut write_events_to = |target: usize, path: &std::path::Path| {
            let mut log = AuditLog::open(path, AuditOptions::default()).unwrap();
            for event in &events[done..target] {
                log.append_at(event["actor"].as_str().unwrap(), event["action"].as_str().unwrap(), event["data"].clone(), event["ts_us"].as_i64().unwrap()).unwrap();
            }
            done = target;
        };
        let mut problem = None;
        for statement in &statements {
            let count = statement["leaves"].as_u64().unwrap() as usize;
            write_events_to(count, &path);
            let key = keys.iter().position(|key| key.key_id() == statement["key_id"].as_str().unwrap());
            let Some(key) = key else { problem = Some("a statement of a key the corpus does not derive".to_string()); break };
            // reopened for each statement, so the chain is carried on from the file, across a key change too
            let mut log = AuditLog::open(&path, options_with(Some(FileKey::from_seed(&corpus_seed(["instance", "instance-b", "intruder", "authority", "stranger"][key]))))).unwrap();
            let policy = Some(statement["policy"].clone()).filter(|policy| !policy.is_null());
            let written = log.checkpoint_at(statement["trigger"].as_str().unwrap(), policy, statement["time_us"].as_i64().unwrap()).unwrap();
            if written.as_ref() != Some(statement) {
                problem = Some(format!("statement {} differs: {written:?}", statement["seq"]));
                break;
            }
        }
        write_events_to(events.len(), &path);
        replayed += 1;
        with_statements += usize::from(!statements.is_empty());
        let log_bytes = std::fs::read_to_string(&path).unwrap_or_default();
        let statement_bytes = std::fs::read_to_string(scratch.join("run.audit.roots.jsonl")).unwrap_or_default();
        if problem.is_none() && log_bytes != log_text {
            problem = Some("the log bytes differ".to_string());
        }
        if problem.is_none() && statement_bytes != statements_text {
            problem = Some("the statements bytes differ".to_string());
        }
        if let Some(problem) = problem {
            failures.push(format!("{}: {problem}", case["name"]));
        }
    }
    assert!(replayed >= 8 && with_statements >= 5, "too few honest trails were written again: {replayed} and {with_statements}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_writers_running_root_gives_the_corpus_roots() {
    let doc = corpus("receipts.json");
    for case in doc["cases"].as_array().unwrap().iter().filter(|case| case["kind"] == "merkle") {
        let mut running = RunningRoot::new();
        for leaf in case["leaves"].as_array().unwrap() {
            running.add_hex(leaf.as_str().unwrap()).unwrap();
        }
        assert_eq!(running.root_hex(), case["root"].as_str().unwrap(), "{}", case["name"]);
    }
}

#[test]
fn the_writers_inclusion_proofs_are_the_corpus_paths() {
    // an audit log whose events hash to the corpus's leaves is not constructible, so the proofs are held to the
    // corpus through the log's own: every proof the log gives verifies and is the tree's path for its leaf
    let log = {
        let mut log = AuditLog::in_memory(AuditOptions::default());
        for index in 0..13 {
            log.append_at("engine", "decision", json!({"seq": index}), 1_730_800_000_000_000 + index).unwrap();
        }
        log
    };
    let root = log.current_root();
    let expected = prismpath_hotswap_rs::merkle::merkle_root(log.leaves()).unwrap();
    assert_eq!(root, expected);
    assert!(log.verify_log());
    for index in 0..13 {
        let proof = log.prove(index).unwrap();
        assert!(prismpath_hotswap_rs::merkle::verify_leaf(&log.leaves()[index], &proof.path, &root).unwrap());
        assert_eq!(proof.peaks, vec![root.clone()]);
    }
    assert!(log.prove(13).is_err());
}

// ------------------------------------------------------------------ the merkle corpora

#[test]
fn the_running_root_gives_the_stream_corpus_after_every_leaf() {
    let doc = corpus("merkle_stream.json");
    let mut checked = 0;
    for set in doc["sets"].as_array().unwrap() {
        let mut running = RunningRoot::new();
        let roots = set["roots"].as_array().unwrap();
        assert_eq!(running.root_hex(), roots[0].as_str().unwrap_or(""), "{} empty", set["name"]);
        for (index, leaf) in set["leaves"].as_array().unwrap().iter().enumerate() {
            running.add_hex(leaf.as_str().unwrap()).unwrap();
            assert_eq!(running.root_hex(), roots[index + 1].as_str().unwrap(), "{} after {} leaves", set["name"], index + 1);
            checked += 1;
        }
    }
    assert!(checked >= 370);
}

#[test]
fn the_consistency_proofs_are_the_corpus_proofs() {
    let doc = corpus("merkle_consistency.json");
    let mut checked = 0;
    for set in doc["sets"].as_array().unwrap() {
        let leaves: Vec<String> = set["leaves"].as_array().unwrap().iter().map(|leaf| leaf.as_str().unwrap().to_string()).collect();
        for case in set["proofs"].as_array().unwrap() {
            let (old, new) = (case["old"].as_u64().unwrap() as usize, case["new"].as_u64().unwrap() as usize);
            let expected: Vec<&str> = case["proof"].as_array().unwrap().iter().map(|node| node.as_str().unwrap()).collect();
            assert_eq!(consistency_proof(&leaves[..new], old).unwrap(), expected, "{} {old}..{new}", set["name"]);
            checked += 1;
        }
    }
    assert!(checked >= 600);
    assert!(consistency_proof(&["00".to_string()], 2).is_err());
}

// ------------------------------------------------------------------ the writer's own behaviour

#[test]
fn an_event_that_cannot_be_written_leaves_the_log_as_it_was() {
    let scratch = common::Scratch::new("writer_failure");
    let path = scratch.join("run.audit.jsonl");
    let mut log = AuditLog::open(&path, AuditOptions::default()).unwrap();
    log.append_at("a", "b", json!({"n": 1}), 5).unwrap();
    let root = log.current_root();
    // a float has no canon/2 form: nothing is written and nothing has a leaf
    let refused = log.append_at("a", "b", json!({"n": 1.5}), 6).unwrap_err();
    assert!(refused.is_write_failure());
    assert_eq!((log.events().len(), log.current_root()), (1, root));
    assert!(log.verify_persisted());
    // a directory that cannot be written to
    use std::os::unix::fs::PermissionsExt;
    let locked = scratch.join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
    let mut log = AuditLog::open(locked.join("run.audit.jsonl"), AuditOptions::default()).unwrap();
    let refused = log.append_at("a", "b", json!({}), 1);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(refused.unwrap_err().is_write_failure());
    assert!(log.events().is_empty() && log.current_root().is_empty());
    // an in memory log is never persisted
    assert!(!AuditLog::in_memory(AuditOptions::default()).verify_persisted());
}

#[test]
fn a_statement_that_cannot_be_written_is_reported_and_the_event_stays() {
    let scratch = common::Scratch::new("writer_statement_failure");
    let path = scratch.join("run.audit.jsonl");
    // the statements file is a directory, so no statement can be appended to it
    std::fs::create_dir(scratch.join("run.audit.roots.jsonl")).unwrap();
    let options = AuditOptions { sign_appends: true, ..options_with(Some(FileKey::from_seed(&[1u8; 32]))) };
    let mut log = AuditLog::open(&path, options).unwrap();
    assert!(log.append_at("a", "b", json!({}), 1).unwrap_err().is_write_failure());
    assert_eq!(log.events().len(), 1);
    assert!(log.verify_persisted());
}

#[test]
fn a_log_without_a_key_or_with_nothing_to_cover_signs_nothing() {
    let scratch = common::Scratch::new("writer_unsigned");
    let mut unsigned = AuditLog::open(scratch.join("a.audit.jsonl"), AuditOptions::default()).unwrap();
    unsigned.append_at("a", "b", json!({}), 1).unwrap();
    assert!(!unsigned.signing() && unsigned.checkpoint("checkpoint", None).unwrap().is_none());
    assert!(!scratch.join("a.audit.roots.jsonl").exists());
    assert_eq!(unsigned.verify_statements(&[]).unwrap().status, "unsigned");
    let mut empty = AuditLog::open(scratch.join("b.audit.jsonl"), options_with(Some(FileKey::from_seed(&[1u8; 32])))).unwrap();
    assert!(empty.signing() && empty.checkpoint("checkpoint", None).unwrap().is_none());
}

#[test]
fn a_torn_final_statement_is_dropped_and_the_chain_goes_on() {
    let scratch = common::Scratch::new("writer_torn");
    let path = scratch.join("run.audit.jsonl");
    let key = || FileKey::from_seed(&[2u8; 32]);
    let mut log = AuditLog::open(&path, options_with(Some(key()))).unwrap();
    log.append_at("a", "b", json!({}), 1).unwrap();
    let first = log.checkpoint_at("one", None, 10).unwrap().unwrap();
    drop(log);
    let statements = scratch.join("run.audit.roots.jsonl");
    let mut torn = std::fs::read(&statements).unwrap();
    torn.extend_from_slice(b"{\"format\":\"prismpath-root-");
    std::fs::write(&statements, torn).unwrap();
    let mut log = AuditLog::open(&path, options_with(Some(key()))).unwrap();
    log.append_at("a", "b", json!({}), 2).unwrap();
    let second = log.checkpoint_at("two", None, 20).unwrap().unwrap();
    assert_eq!(second["seq"], 1);
    assert_eq!(second["prev"], prismpath_hotswap_rs::root_statement::statement_hash(&first).unwrap());
    let report = log.verify_statements(&[key().public_raw().to_vec()]).unwrap();
    assert_eq!((report.status, report.findings.len()), ("signed", 0));
}

#[test]
fn a_policy_is_asked_for_when_a_statement_is_signed_without_one() {
    let scratch = common::Scratch::new("writer_policy");
    let options = AuditOptions {
        policy_of: Some(Box::new(|| Some(json!({"flow_sha256": "ab".repeat(32)})))),
        sign_appends: true,
        ..options_with(Some(FileKey::from_seed(&[5u8; 32])))
    };
    let mut log = AuditLog::open(scratch.join("p.audit.jsonl"), options).unwrap();
    log.append_at("a", "b", json!({}), 1).unwrap();
    let statements = std::fs::read_to_string(scratch.join("p.audit.roots.jsonl")).unwrap();
    let statement: Value = serde_json::from_str(statements.trim()).unwrap();
    assert_eq!(statement["policy"], json!({"flow_sha256": "ab".repeat(32)}));
    assert_eq!((statement["trigger"].clone(), statement["log"].clone()), (json!("append"), json!(LOG_AUDIT)));
}

#[test]
fn a_receipt_bundle_from_the_writer_verifies_offline() {
    let scratch = common::Scratch::new("writer_bundle");
    let key = FileKey::from_seed(&[6u8; 32]);
    let public = key.public_raw().to_vec();
    let mut log = AuditLog::open(scratch.join("r.audit.jsonl"), options_with(Some(key))).unwrap();
    for index in 0..7 {
        log.append_at("engine", "decision", json!({"seq": index}), 100 + index).unwrap();
    }
    assert!(log.receipt_bundle(0).unwrap_err().to_string().contains("no root statement covers receipt 0"));
    log.checkpoint_at("checkpoint", None, 500).unwrap();
    for index in 0..7 {
        let verdict = verify_receipt_bundle(&log.receipt_bundle(index).unwrap(), std::slice::from_ref(&public)).unwrap();
        assert!(verdict.ok, "receipt {index}");
    }
    assert!(log.receipt_bundle(7).is_err());
}

#[test]
fn the_pem_a_key_is_written_as_reads_back_and_a_raw_seed_does_not() {
    let scratch = common::Scratch::new("writer_pem");
    let files = keygen_from_seed(scratch.join("keys"), "instance", Replace::Never, &[8u8; 32]).unwrap();
    assert_eq!(std::fs::read_to_string(&files.private).unwrap(), private_pem(&[8u8; 32]));
    assert_eq!(FileKey::load(&files.private).unwrap().key_id(), files.key_id);
    std::fs::write(scratch.join("raw.key"), [8u8; 32]).unwrap();
    assert!(FileKey::load(scratch.join("raw.key")).is_err());
}

// ------------------------------------------------------------------ the two runtimes

struct Python {
    python: String,
    repo: String,
    scratch: common::Scratch,
}

impl Python {
    fn new(what: &str) -> Option<Python> {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let python = common::python_for_cross_language(&repo, what)?;
        Some(Python { python, repo, scratch: common::Scratch::new("writer_cross") })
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
            .env("PP_REPO", &self.repo)
            .env("PP_IN", &input)
            .output()
            .expect("run the Python half");
        assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }
}

const PYTHON: &str = r#"
import hashlib, json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from prismpath.ledgers import audit_log, root_statement as rs
from prismpath.onion import keys

step = json.loads(open(os.environ["PP_IN"]).read())
out = {}
if step["op"] == "write":
    # the same events at the same times, signed by the same key: the bytes Rust must reproduce
    key = keys.fixed_signer(bytes.fromhex(step["seed"]))
    times = iter(step["times"])
    audit_log._now_us = lambda: next(times)
    rs.now_us = lambda: next(times)
    log = audit_log.AuditLog(step["log"], instance_key=key)
    for entry in step["entries"]:
        log.append(entry["actor"], entry["action"], entry["data"])
        if entry.get("checkpoint"):
            log.checkpoint(entry["checkpoint"], entry.get("policy"))
    out["key_id"] = key.key_id
elif step["op"] == "verify":
    pinned = [bytes.fromhex(step["pinned"])]
    log = audit_log.AuditLog(step["log"])
    out["report"] = log.verify_statements(pinned=pinned)
    out["verify_log"] = log.verify_log()
    out["verify_persisted"] = log.verify_persisted()
    out["events"] = len(log.events)
    out["bundles"] = [rs.verify_receipt_bundle(log.receipt_bundle(i), pinned=pinned)["ok"] for i in range(len(log.events))]
elif step["op"] == "write_with_key_file":
    key = rs.InstanceKey.load(step["key_file"])
    log = audit_log.AuditLog(step["log"], instance_key=key, sign_appends=True)
    for index in range(step["count"]):
        log.append("python", "decision", {"seq": index, "note": "café ☃ \U0001d11e"})
    out["key_id"] = key.key_id
    out["public"] = key.public_raw.hex()
elif step["op"] == "pem":
    private, _public, serialization, _invalid = keys.primitives()
    key = private.from_private_bytes(bytes.fromhex(step["seed"]))
    out["pem"] = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()).decode()
print(json.dumps(out))
"#;

fn entries() -> Vec<Value> {
    (0..9)
        .map(|index| {
            let mut entry = json!({"actor": "engine", "action": "decision",
                "data": {"seq": index, "note": "caf\u{e9} \u{2603} \u{1d11e} \"q\" \\", "edge": 9_007_199_254_740_991i64, "ratio": "1e-07", "none": null, "list": [1, "2.5", true]}});
            if index == 2 || index == 6 {
                entry["checkpoint"] = json!("checkpoint");
            }
            if index == 6 {
                entry["policy"] = json!({"flow_sha256": "ab".repeat(32)});
            }
            if index == 8 {
                entry["checkpoint"] = json!("run-end");
            }
            entry
        })
        .collect()
}

#[test]
fn rust_and_python_write_the_same_bytes_for_the_same_key_and_entries() {
    let Some(python) = Python::new("the same bytes in both writers") else { return };
    let seed = [0x5au8; 32];
    let entries = entries();
    // the clock both read: an event's time, then each statement's
    let mut times = Vec::new();
    let mut tick = 1_762_257_600_000_000i64;
    for entry in &entries {
        tick += 1_111;
        times.push(tick);
        if entry.get("checkpoint").is_some() {
            tick += 777;
            times.push(tick);
        }
    }
    let python_dir = python.scratch.join("py");
    std::fs::create_dir_all(&python_dir).unwrap();
    let wrote = python.run(PYTHON, json!({"op": "write", "seed": hex::encode(seed), "times": times,
        "log": python_dir.join("run.audit.jsonl").to_str().unwrap(), "entries": entries}));
    let rust_dir = python.scratch.join("rs");
    let mut log = AuditLog::open(rust_dir.join("run.audit.jsonl"), options_with(Some(FileKey::from_seed(&seed)))).unwrap();
    let mut clock = times.iter();
    for entry in &entries {
        log.append_at(entry["actor"].as_str().unwrap(), entry["action"].as_str().unwrap(), entry["data"].clone(), *clock.next().unwrap()).unwrap();
        if let Some(trigger) = entry["checkpoint"].as_str() {
            log.checkpoint_at(trigger, Some(entry["policy"].clone()).filter(|policy| !policy.is_null()), *clock.next().unwrap()).unwrap();
        }
    }
    assert_eq!(wrote["key_id"], FileKey::from_seed(&seed).key_id());
    for name in ["run.audit.jsonl", "run.audit.roots.jsonl"] {
        assert_eq!(std::fs::read(rust_dir.join(name)).unwrap(), std::fs::read(python_dir.join(name)).unwrap(), "{name}");
    }
    // the PEM of a key is the PEM Python writes for it
    let pem = python.run(PYTHON, json!({"op": "pem", "seed": hex::encode(seed)}));
    assert_eq!(pem["pem"].as_str().unwrap(), private_pem(&seed));
}

#[test]
fn python_verifies_a_log_and_its_statements_rust_wrote() {
    let Some(python) = Python::new("Python verifying what Rust wrote") else { return };
    let files = keygen_from_seed(python.scratch.join("keys"), "instance", Replace::Never, &[0x33u8; 32]).unwrap();
    let key = FileKey::load(&files.private).unwrap();
    let public = key.public_raw();
    let path = python.scratch.join("rust.audit.jsonl");
    let options = AuditOptions { sign_appends: true, ..options_with(Some(key)) };
    let mut log = AuditLog::open(&path, options).unwrap();
    for entry in entries() {
        log.append(entry["actor"].as_str().unwrap(), entry["action"].as_str().unwrap(), entry["data"].clone()).unwrap();
    }
    log.checkpoint("run-end", None).unwrap();
    let seen = python.run(PYTHON, json!({"op": "verify", "log": path.to_str().unwrap(), "pinned": hex::encode(public)}));
    assert_eq!(seen["report"]["status"], "signed", "{seen}");
    assert_eq!(seen["report"]["findings"], json!([]));
    assert_eq!((seen["report"]["statements"].as_u64(), seen["report"]["log_leaves"].as_u64(), seen["report"]["unsigned_tail"].as_u64()), (Some(10), Some(9), Some(0)));
    assert_eq!((seen["verify_log"].clone(), seen["verify_persisted"].clone()), (json!(true), json!(true)));
    assert_eq!(seen["bundles"], json!(vec![true; 9]));
    assert_eq!(log.verify_statements(&[public.to_vec()]).unwrap().to_json(), seen["report"]);
    // a pin that is not the key fails in Python as it does in Rust
    let wrong = python.run(PYTHON, json!({"op": "verify", "log": path.to_str().unwrap(), "pinned": hex::encode([1u8; 32])}));
    assert_eq!(wrong["report"]["status"], "invalid");
    assert_eq!(log.verify_statements(&[vec![1u8; 32]]).unwrap().to_json(), wrong["report"]);
}

#[test]
fn rust_verifies_a_log_python_wrote_and_carries_the_chain_on() {
    let Some(python) = Python::new("Rust carrying on what Python wrote") else { return };
    let (private, public) = (python.scratch.join("keys/instance.key"), python.scratch.join("keys/instance.pub"));
    // Python generates the key, `ledger keygen`'s PKCS8 PEM, which Rust loads
    let made = python.run(
        "import os, sys, json\nsys.path.insert(0, os.environ['PP_REPO'])\nfrom prismpath.ledgers import root_statement as rs\nprint(json.dumps(rs.keygen(json.load(open(os.environ['PP_IN']))['dir'])))\n",
        json!({"dir": python.scratch.join("keys").to_str().unwrap()}),
    );
    assert_eq!(made["private"], private.to_str().unwrap());
    let path = python.scratch.join("py.audit.jsonl");
    let wrote = python.run(PYTHON, json!({"op": "write_with_key_file", "key_file": private.to_str().unwrap(), "log": path.to_str().unwrap(), "count": 5}));
    let key = FileKey::load(&private).unwrap();
    assert_eq!(key.key_id(), made["key_id"].as_str().unwrap());
    assert_eq!(hex::encode(key.public_raw()), wrote["public"].as_str().unwrap());
    assert_eq!(std::fs::read(&public).unwrap(), key.public_raw());
    let pinned = vec![key.public_raw().to_vec()];
    let options = AuditOptions { sign_appends: true, ..options_with(Some(key)) };
    let mut log = AuditLog::open(&path, options).unwrap();
    assert_eq!(log.events().len(), 5);
    let before = log.verify_statements(&pinned).unwrap();
    assert_eq!((before.status, before.statements, before.findings.len()), ("signed", 5, 0));
    assert!(log.verify_log() && log.verify_persisted());
    // Rust appends to the Python log, each event signed, and Python's verifier takes the whole
    for index in 5..8 {
        log.append("rust", "decision", json!({"seq": index})).unwrap();
    }
    let seen = python.run(PYTHON, json!({"op": "verify", "log": path.to_str().unwrap(), "pinned": hex::encode(&pinned[0])}));
    assert_eq!(seen["report"]["status"], "signed", "{seen}");
    assert_eq!((seen["report"]["statements"].as_u64(), seen["report"]["findings"].clone()), (Some(8), json!([])));
    assert_eq!(seen["bundles"], json!(vec![true; 8]));
}

#[test]
fn a_log_edited_after_it_was_signed_fails_in_both_runtimes() {
    let Some(python) = Python::new("a tampered log read by both") else { return };
    let key = FileKey::from_seed(&[0x77u8; 32]);
    let public = key.public_raw();
    let path = python.scratch.join("t.audit.jsonl");
    let mut log = AuditLog::open(&path, AuditOptions { sign_appends: true, ..options_with(Some(key)) }).unwrap();
    for index in 0..4 {
        log.append("a", "b", json!({"seq": index})).unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("\"seq\":1", "\"seq\":9", 1)).unwrap();
    let rust = AuditLog::open(&path, AuditOptions::default()).unwrap().verify_statements(&[public.to_vec()]).unwrap();
    let seen = python.run(PYTHON, json!({"op": "verify", "log": path.to_str().unwrap(), "pinned": hex::encode(public)}));
    assert_eq!(rust.status, "invalid");
    assert_eq!(rust.to_json(), seen["report"]);
}
