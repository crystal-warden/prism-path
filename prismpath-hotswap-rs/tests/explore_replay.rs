// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust half of the state machine explorer cross-language replay (`prismpath/tests/test_distribution_explore.py`).
//!
//! When `PRISMPATH_EXPLORE_WIRE` and `PRISMPATH_EXPLORE_OUT` are set, replays every JSONL wire sequence on the Rust
//! host PEP and writes one JSON result line per sequence. When `fail_event` and `fail_at` are set on a sequence,
//! arms `host_io::fault::fail_write("", fail_at)` for that event and reports the resulting state and probe outcomes.
//! With no `PRISMPATH_EXPLORE_WIRE` it returns immediately so a plain `cargo test` is unchanged.

#[path = "common/mod.rs"]
mod common;
#[path = "common/dist.rs"]
mod dist;
#[path = "common/install.rs"]
mod installs;

use dist::*;
use prismpath_hotswap_rs::host_io;
use prismpath_hotswap_rs::dist::install::SetKind;
use prismpath_hotswap_rs::host_adapter::HostAdapter;
use prismpath_hotswap_rs::dist::pep::{Pep, PepError, REFUSE};
use prismpath_hotswap_rs::dist::state_record::{self, StateRecord};
use prismpath_hotswap_rs::dist::Hex64;
use serde_json::{json, Value};
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

fn ec(record: &StateRecord) -> String {
    match &record.cause {
        Some(cause) => format!("{}:{cause}", record.event),
        None => record.event.to_string(),
    }
}

fn read_rec(key: &ed25519_dalek::SigningKey, raw: &[u8]) -> StateRecord {
    state_record::read(raw, &key.verifying_key().to_bytes()).unwrap()
}

fn dom_qualification(dom: &str) -> Value {
    let mut qual = qualification();
    if dom == "B" {
        qual["fields"]["y"] = json!("int");
    } else if dom == "C" {
        qual["fields"]["z"] = json!("int");
    }
    qual
}

fn open_dom(dir: &Path, dom: &str, now: &Rc<Cell<i64>>, key: &ed25519_dalek::SigningKey) -> Result<Pep<HostAdapter>, PepError> {
    let host = prismpath_hotswap_rs::host::PolicyHost::new(dir.to_str().unwrap(), Vec::new(), dom_qualification(dom), Vec::new())?;
    // built with no layout, as the Python explorer's host is, so it takes no action floor and a release needs only a
    // ceiling (IS3, AF9)
    let adapter = HostAdapter::new(host);
    Pep::with_install_copy(dir.to_str().unwrap(), adapter, key.clone(), clock_of(now), REFUSE, true, None)
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn remove_if_exists(path: &Path) {
    if path.is_dir() {
        let _ = fs::remove_dir_all(path);
    } else if path.exists() {
        let _ = fs::remove_file(path);
    }
}

fn take_snap(dist: &Path, snap: &Path) {
    remove_if_exists(snap);
    fs::create_dir_all(snap).unwrap();
    for name in ["install", "install-copy"] {
        let src = dist.join(name);
        let dst = snap.join(name);
        fs::create_dir_all(&dst).unwrap();
        for item in ["record.json", "staged.json"] {
            if src.join(item).exists() {
                fs::copy(src.join(item), dst.join(item)).unwrap();
            }
        }
        if src.join("blobs").is_dir() {
            copy_dir_all(&src.join("blobs"), &dst.join("blobs"));
        }
    }
    if dist.join("marks.json").exists() {
        fs::copy(dist.join("marks.json"), snap.join("marks.json")).unwrap();
    }
}

fn restore_snap(dist: &Path, snap: &Path) {
    for name in ["install", "install-copy"] {
        let target = dist.join(name);
        fs::create_dir_all(&target).unwrap();
        let src = snap.join(name);
        for item in ["record.json", "staged.json"] {
            remove_if_exists(&target.join(item));
            if src.join(item).exists() {
                fs::copy(src.join(item), target.join(item)).unwrap();
            }
        }
        remove_if_exists(&target.join("blobs"));
        if src.join("blobs").is_dir() {
            copy_dir_all(&src.join("blobs"), &target.join("blobs"));
        }
    }
    if snap.join("marks.json").exists() {
        fs::copy(snap.join("marks.json"), dist.join("marks.json")).unwrap();
    }
}

fn run_op(
    op: &Value,
    pep: &mut Option<Pep<HostAdapter>>,
    pending_fp: &mut Option<Hex64>,
    state_dir: &Path,
    snap_dir: &Path,
    now: &Rc<Cell<i64>>,
    key: &ed25519_dalek::SigningKey,
) -> String {
    let kind = op["op"].as_str().unwrap();
    let dist = state_dir.join("dist");
    match kind {
        "start" => {
            let dom = op["dom"].as_str().unwrap();
            *pep = None;
            match open_dom(state_dir, dom, now, key) {
                Ok(mut opened) => {
                    let drained: Vec<String> = opened.drain().into_iter().map(|raw| ec(&read_rec(key, &raw))).collect();
                    *pep = Some(opened);
                    format!("start[{}]", drained.join(","))
                }
                Err(error) => format!("raised:{error}"),
            }
        }
        "lose_blobs" => {
            for copy in ["install", "install-copy"] {
                let blobs = dist.join(copy).join("blobs");
                if let Ok(entries) = fs::read_dir(&blobs) {
                    for entry in entries.flatten() {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
            "lost".to_string()
        }
        "lose_record" => {
            remove_if_exists(&dist.join("install/record.json"));
            remove_if_exists(&dist.join("install-copy/record.json"));
            "lost".to_string()
        }
        "lose_record_and_marks" => {
            remove_if_exists(&dist.join("install/record.json"));
            remove_if_exists(&dist.join("install-copy/record.json"));
            remove_if_exists(&dist.join("marks.json"));
            "lost".to_string()
        }
        "lose_first_copy" => {
            remove_if_exists(&dist.join("install/record.json"));
            "lost".to_string()
        }
        "lose_one_witness" => {
            remove_if_exists(&dist.join("witness.json"));
            "lost".to_string()
        }
        "lose_witness" => {
            remove_if_exists(&dist.join("witness.json"));
            remove_if_exists(&dist.join("install-copy/witness.json"));
            "lost".to_string()
        }
        "snap" => {
            take_snap(&dist, snap_dir);
            "snapped".to_string()
        }
        "restore_older_install" => {
            restore_snap(&dist, snap_dir);
            "restored".to_string()
        }
        "provision" => {
            let anchor = hex::decode(op["anchor"].as_str().unwrap()).unwrap();
            let brought: Vec<(Vec<u8>, Vec<u8>)> = op["brought"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|pair| {
                            (
                                hex::decode(pair[0].as_str().unwrap()).unwrap(),
                                hex::decode(pair[1].as_str().unwrap()).unwrap(),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            let live = pep.as_mut().expect("live pep for provision");
            match live.provision_with(&anchor, &brought) {
                Ok(fp) => {
                    *pending_fp = Some(fp);
                    "ok".to_string()
                }
                Err(error) => {
                    *pending_fp = None;
                    format!("raised:{error}")
                }
            }
        }
        "confirm" => {
            let live = pep.as_mut().expect("live pep for confirm");
            let Some(fp) = pending_fp.take() else {
                return "raised:no pending fingerprint".to_string();
            };
            match live.confirm(&fp) {
                Ok(raw) => {
                    let ans = ec(&read_rec(key, &raw));
                    live.drain();
                    ans
                }
                Err(error) => format!("raised:{error}"),
            }
        }
        "stage" => {
            let sealed = hex::decode(op["sealed"].as_str().unwrap()).unwrap();
            let body = hex::decode(op["body"].as_str().unwrap()).unwrap();
            let live = pep.as_mut().expect("live pep for stage");
            match live.stage(&sealed, &body) {
                Ok(raw) => ec(&read_rec(key, &raw)),
                Err(error) => format!("raised:{error}"),
            }
        }
        "commit" => {
            let seq = op["seq"].as_i64().unwrap();
            let policy = Hex64::try_from(op["policy"].as_str().unwrap()).unwrap();
            let live = pep.as_mut().expect("live pep for commit");
            match live.commit(STREAM, seq, &policy, 0) {
                Ok(raw) => ec(&read_rec(key, &raw)),
                Err(error) => format!("raised:{error}"),
            }
        }
        "rollback" => {
            let live = pep.as_mut().expect("live pep for rollback");
            match live.rollback() {
                Ok(raw) => ec(&read_rec(key, &raw)),
                Err(error) => format!("raised:{error}"),
            }
        }
        "state" => serde_json::to_string(&state_summary(pep.as_ref())).unwrap(),
        other => panic!("unknown wire op {other}"),
    }
}

fn state_summary(pep: Option<&Pep<HostAdapter>>) -> Value {
    let Some(pep) = pep else {
        return json!({"live": false});
    };
    let status = pep.install_status();
    let held_ceiling = pep.installed.held(SetKind::Ceiling).is_some();
    let seqs = pep.installed.record.as_ref().map(|r| {
        json!({"trust": r.trust_seq, "floor": r.seqs[0], "fallback": r.seqs[1], "ceiling": r.seqs[2]})
    });
    json!({
        "live": true,
        "locked": pep.state() == "locked",
        "record_lost": pep.installed.record_lost,
        "ceiling_lost": pep.installed.ceiling_lost,
        "witness_lost": status.witness_lost,
        "held_ceiling": held_ceiling,
        "seqs": seqs,
    })
}

fn replay_one(doc: &Value, idx: usize) -> Value {
    let scratch = common::Scratch::new(&format!("explore_{idx}"));
    let state_dir: PathBuf = scratch.join("host");
    let snap_dir: PathBuf = scratch.join("snap");
    let now = Rc::new(Cell::new(NOW));
    let key = test_key("I");
    let mut pep: Option<Pep<HostAdapter>> = None;
    let mut pending_fp: Option<Hex64> = None;
    let mut results = Vec::new();

    for op in doc["first"].as_array().unwrap() {
        let got = run_op(op, &mut pep, &mut pending_fp, &state_dir, &snap_dir, &now, &key);
        results.push(json!({"event": "first", "op": op["op"], "py": op["py"], "rs": got}));
    }

    let fail_event = doc.get("fail_event").and_then(Value::as_u64).map(|v| v as usize);
    let fail_at = doc.get("fail_at").and_then(Value::as_u64).map(|v| v as usize);
    let fail_reopen = doc.get("fail_reopen").and_then(Value::as_str);
    let cut = doc.get("fail_mode").and_then(Value::as_str) == Some("cut");

    for (ev_index, event) in doc["events"].as_array().unwrap().iter().enumerate() {
        let ev_name = event["event"].as_str().unwrap();
        let armed = fail_event == Some(ev_index) && fail_at.is_some();
        if armed && cut {
            host_io::fault::cut(fail_at.unwrap()); // a power cut: this write and every one after it do not take
        } else if armed {
            host_io::fault::fail_write("", fail_at.unwrap());
        }
        let mut failed_here = false;
        for op in event["ops"].as_array().unwrap() {
            let got = run_op(op, &mut pep, &mut pending_fp, &state_dir, &snap_dir, &now, &key);
            if armed && (got.contains("the write fails once") || got.contains("the power is cut")) {
                failed_here = true;
            }
            results.push(json!({"event": ev_name, "op": op["op"], "py": op["py"], "rs": got}));
            if failed_here {
                break;
            }
        }
        if armed {
            // Disarm if the event made fewer writes than `fail_at`.
            host_io::fault::fail_write("\0never-match", usize::MAX);
            host_io::fault::restore();
            // a start the fault ended is tried again in its own build domain, as the explorer starts again after it
            let start_dom = event["ops"].as_array().unwrap().iter()
                .find(|op| op["op"] == "start").and_then(|op| op["dom"].as_str());
            if let Some(dom) = fail_reopen.or(if pep.is_none() { start_dom } else { None }) {
                let start_op = json!({"op": "start", "dom": dom});
                let got = run_op(&start_op, &mut pep, &mut pending_fp, &state_dir, &snap_dir, &now, &key);
                results.push(json!({"event": "fail_reopen", "op": "start", "py": Value::Null, "rs": got}));
            }
        }
    }

    let mut probe_results = Vec::new();
    if let Some(probes) = doc.get("probes").and_then(Value::as_array) {
        for op in probes {
            let got = run_op(op, &mut pep, &mut pending_fp, &state_dir, &snap_dir, &now, &key);
            probe_results.push(json!({"tag": op["tag"], "op": op["op"], "rs": got}));
        }
    }

    json!({
        "path": doc["path"],
        "results": results,
        "end": state_summary(pep.as_ref()),
        "probes": probe_results,
    })
}

#[test]
fn replay_explorer_wire_sequences() {
    let Ok(wire_path) = std::env::var("PRISMPATH_EXPLORE_WIRE") else { return };
    let out_path = std::env::var("PRISMPATH_EXPLORE_OUT").expect("PRISMPATH_EXPLORE_OUT");
    let text = fs::read_to_string(&wire_path).expect("read PRISMPATH_EXPLORE_WIRE");
    let mut out_lines = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let doc: Value = serde_json::from_str(line).expect("parse wire sequence");
        let res = replay_one(&doc, idx);
        out_lines.push(serde_json::to_string(&res).unwrap());
    }
    fs::write(&out_path, out_lines.join("\n") + "\n").expect("write PRISMPATH_EXPLORE_OUT");
}
