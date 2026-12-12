// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust hook reads the homes that follow a stream as Python's `prismpath agent hook` reads them
//! (`follower_homes` of `hook_io.json`). Each home was made by the real PEP over the agent home adapter, with the test
//! keys of the distribution corpus, and holds every file the hook reads, `dist/` included. Each is run at the one
//! moment the corpus names, so no answer and no receipt holds the day it was made on.
//!
//! The hook asks the home's action floor first in every state. For each step the Rust hook gives the same words and
//! exit code, the same journal and outcome lines of the session, the same lines of the floor's own run, and when the
//! last step has run the same bytes in the floor's receipts and their seal, the rate counts and the spools. A
//! cross language test has Python verify the floor log and the runs the Rust hook wrote.

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;

use serde_json::{json, Value};
use std::path::Path;
use prismpath_hotswap_rs::run_store::run_dir_name;
use support::{agent_dir_of, corpus, Arena};

const SESSION: &str = "follower-session";

/// The home the corpus describes: every file the hook reads, written as it was.
pub fn build_follower_home(agent_dir: &Path, home: &Value) {
    std::fs::create_dir_all(agent_dir).unwrap();
    std::fs::set_permissions(agent_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    for (name, hex_text) in home["files"].as_object().unwrap() {
        let path = agent_dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, hex::decode(hex_text.as_str().unwrap()).unwrap()).unwrap();
        if name.ends_with(".key") {
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        }
    }
}

fn differences(expected: &Value, got: &Value) -> String {
    ["stdout", "exit_code", "journal", "outcomes", "floor_journal"]
        .iter()
        .filter(|member| expected[**member] != got[**member])
        .map(|member| format!("{member}: expected {} but got {}", expected[*member], got[*member]))
        .collect::<Vec<_>>()
        .join("; ")
}

/// The state a home keeps beside its runs: the files the corpus names, as hex.
fn state_of(agent_dir: &Path, names: &[String]) -> Value {
    let mut state = serde_json::Map::new();
    for name in names {
        if let Ok(data) = std::fs::read(agent_dir.join(name)) {
            state.insert(name.clone(), json!(hex::encode(data)));
        }
    }
    Value::Object(state)
}

/// Every follower home of the corpus, or only `only`, its inputs in order, run in `arena`, which keeps them on disk
/// after the run. Returns (steps run, what disagrees).
fn run_in(arena: &mut Arena, corpus: &Value, only: Option<&str>) -> (usize, Vec<String>) {
    let base = std::fs::canonicalize(&*arena.root).unwrap();
    let (mut run, mut disagreements) = (0, Vec::new());
    for home in corpus["follower_homes"].as_array().unwrap() {
        let name = home["name"].as_str().unwrap();
        if only.is_some_and(|only| only != name) {
            continue;
        }
        let home_dir = base.join(format!("home-{name}"));
        build_follower_home(&agent_dir_of(&home_dir), home);
        arena.homes.insert(name.to_string(), home_dir);
        arena.now = home["clock"].as_i64();
        let (mut seen_journal, mut seen_outcomes, mut seen_floor) = (0, 0, 0);
        for (step, input) in home["inputs"].as_array().unwrap().iter().enumerate() {
            let mut got = arena.run_one(name, input, &Value::Object(Default::default()), None, (seen_journal, seen_outcomes));
            let (journal, outcomes) = arena.journal_of(name, SESSION);
            (seen_journal, seen_outcomes) = (journal.len(), outcomes.len());
            let (floor_lines, _none) = arena.journal_of(name, &format!("floor-{SESSION}"));
            let floor_lines: Vec<Value> = serde_json::from_str(&arena.tokens_back(&Value::Array(floor_lines).to_string(), name)).unwrap();
            got["floor_journal"] = Value::Array(floor_lines[seen_floor..].to_vec());
            seen_floor = floor_lines.len();
            let expected = &home["results"][step];
            run += 1;
            if !differences(expected, &got).is_empty() {
                disagreements.push(format!("{name} step {step}: {}", differences(expected, &got)));
            }
        }
        let names: Vec<String> = home["state"].as_object().unwrap().keys().cloned().collect();
        let kept = state_of(&arena.agent_dir(name), &names);
        // the floor's receipts and their seal, the rate counts and the spools: the bytes Python left
        if kept != home["state"] {
            disagreements.push(format!("{name} state: expected {} but got {}", home["state"], kept));
        }
    }
    (run, disagreements)
}

#[test]
fn every_home_that_follows_a_stream_answers_as_python_did() {
    let (run, disagreements) = run_homes(&corpus());
    eprintln!("{} of {run} answers are Python's", run - disagreements.len());
    assert!(disagreements.is_empty(), "{} of {run} disagree:\n{}", disagreements.len(), disagreements.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn the_corpus_holds_the_homes_the_proof_counts() {
    let corpus = corpus();
    let homes = corpus["follower_homes"].as_array().unwrap();
    assert_eq!(homes.len(), 30, "the homes the generator makes");
    let answers = |home: &Value, word: &str| home["results"].as_array().unwrap().iter().filter(|step| step["stdout"].as_str().unwrap().contains(word)).count();
    let floor_runs: usize = homes.iter().map(|home| home["results"].as_array().unwrap().iter().filter(|step| !step["floor_journal"].as_array().unwrap().is_empty()).count()).sum();
    assert!(floor_runs >= 20, "{floor_runs} steps were answered by the floor and receipted in its run");
    assert!(homes.iter().any(|home| answers(home, "dist:floor-rate") > 0), "a home spends its rate");
    assert!(homes.iter().any(|home| answers(home, "Action floor unable") > 0), "a home whose floor is unable says so");
    assert!(homes.iter().all(|home| home["state"].as_object().unwrap().len() <= 7));
}

const VERIFY: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from pathlib import Path
from prismpath.ledgers import core_evidence
from prismpath.ledgers.floor_log import FloorLog
from prismpath.ledgers.run_store import run_dir_name
home = Path(os.environ["PP_HOME"])
log = FloorLog(str(home / "dist" / "install" / "floor-receipts.jsonl"))
report = log.verify(node=(home / "instance.pub").read_bytes())
pins = {"pin_anchor": home / "dist" / "anchor.json", "pin_instance": home / "instance.pub"}
runs = {}
for session in ("follower-session", "floor-follower-session"):
    run_dir = home / "runs" / run_dir_name(session)
    runs[session] = core_evidence.verify(run_dir, sample=None, **pins)["receipts"] if run_dir.exists() else None
print(json.dumps({"floor": report, "runs": runs}))
"#;

/// Every follower home of the corpus. Returns (steps run, what disagrees).
pub fn run_homes(corpus: &Value) -> (usize, Vec<String>) {
    run_in(&mut Arena::new(corpus), corpus, None)
}

/// What Python's own verifiers say of a home the Rust hook ran, session end included: the floor's receipts chain and
/// their seal (under the instance key), and each run, the session's and the floor's, with both keys pinned.
fn python_verifies(name: &str) {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "Python verifying the floor log and runs the Rust hook wrote") else { return };
    let corpus = corpus();
    let home = corpus["follower_homes"].as_array().unwrap().iter().find(|home| home["name"] == name).unwrap();
    let mut arena = Arena::new(&corpus);
    let (run, disagreements) = run_in(&mut arena, &corpus, Some(name));
    assert!(disagreements.is_empty(), "{disagreements:?}");
    assert_eq!(run, home["inputs"].as_array().unwrap().len());
    let agent_dir = arena.agent_dir(name);
    let out = std::process::Command::new(&python)
        .arg("-c")
        .arg(VERIFY)
        .env("PP_REPO", &repo)
        .env("PP_HOME", &agent_dir)
        .env("PYTHONPATH", common::python_path_for_cross_language(&repo))
        .output()
        .expect("run the Python half");
    assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
    let seen: Value = serde_json::from_slice(&out.stdout).unwrap();
    let receipts = std::fs::read_to_string(agent_dir.join("dist/install/floor-receipts.jsonl")).unwrap().lines().count();
    assert_eq!(seen["floor"]["problems"], json!([]), "the floor log the Rust hook wrote verifies in Python");
    assert_eq!(seen["floor"]["receipts"], json!(receipts));
    assert_eq!(seen["floor"]["sealed"], json!(receipts), "the session's end sealed every receipt");
    let lines = |dir: &str| std::fs::read_to_string(agent_dir.join("runs").join(dir).join("journal.jsonl")).map(|text| text.lines().count()).unwrap_or(0);
    assert_eq!(seen["runs"]["follower-session"], json!(lines(&run_dir_name("follower-session"))));
    assert_eq!(seen["runs"]["floor-follower-session"], json!(lines(&run_dir_name("floor-follower-session"))));
}

#[test]
fn python_verifies_the_floor_log_and_the_runs_of_a_home_that_overrides_a_release() {
    python_verifies("floor-allows-reads");
}

#[test]
fn python_verifies_a_floor_log_that_spent_its_rate_and_asked_the_person() {
    python_verifies("floor-rate-spent");
}

#[test]
fn python_verifies_a_floor_log_that_escalated_and_kept_an_open_escalation() {
    python_verifies("floor-escalates");
}

/// case_337: the floor's receipts are chained and sealed by the Rust hook, and each change to them is found. The home
/// answers from its floor, the session ends and seals the head, and Python's own check agrees (the tests above). Here the
/// log is read back by the Rust verifier: whole, then with a line edited, the file cut, a line removed and the file removed.
#[test]
fn case_337_the_floor_receipts_are_chained_and_sealed_and_each_change_is_found() {
    use prismpath_hotswap_rs::floor_log::FloorLog;
    let corpus = corpus();
    let mut arena = Arena::new(&corpus);
    let (_run, disagreements) = run_in(&mut arena, &corpus, Some("floor-allows-reads"));
    assert!(disagreements.is_empty(), "{disagreements:?}");
    let agent_dir = arena.agent_dir("floor-allows-reads");
    let path = agent_dir.join("dist/install/floor-receipts.jsonl");
    let node = std::fs::read(agent_dir.join("instance.pub")).unwrap();
    let verdict = || FloorLog::new(&path).verify(Some(&node)).unwrap();
    let good = std::fs::read(&path).unwrap();
    let whole = verdict();
    assert!(whole.problems.is_empty() && whole.receipts >= 3, "{:?}", whole.problems);
    assert_eq!(whole.sealed, Some(whole.receipts as i64), "the session's end sealed every receipt");
    let lines: Vec<&[u8]> = good.split_inclusive(|byte| *byte == b'\n').collect();
    let edited = [String::from_utf8(lines[0].to_vec()).unwrap().replacen("\"allow\"", "\"refuse\"", 1).into_bytes(), lines[1..].concat()].concat();
    for (what, changed) in [("an edited line", Some(edited)), ("a cut file", Some(good[..20].to_vec())), ("a removed line", Some([lines[0], lines[2]].concat())), ("a removed file", None)] {
        match changed {
            Some(bytes) => std::fs::write(&path, bytes).unwrap(),
            None => std::fs::remove_file(&path).unwrap(),
        }
        assert!(!verdict().problems.is_empty(), "{what} was not found");
        std::fs::write(&path, &good).unwrap();
    }
    assert!(verdict().problems.is_empty());
}

/// case_338: a floor whose rate counts are lost or damaged starts spent. Python's bytes for the two homes (the rate is
/// spent, then both copies are removed, or damaged) are the Rust hook's, and the floor's receipts name the rate.
#[test]
fn case_338_lost_or_damaged_rate_counts_escalate_and_are_never_allowed() {
    let corpus = corpus();
    for name in ["rate-counts-lost", "rate-counts-damaged"] {
        let mut arena = Arena::new(&corpus);
        let (run, disagreements) = run_in(&mut arena, &corpus, Some(name));
        assert!(run > 0 && disagreements.is_empty(), "{name}: {disagreements:?}");
        let receipts = std::fs::read_to_string(arena.agent_dir(name).join("dist/install/floor-receipts.jsonl")).unwrap();
        assert!(receipts.contains("dist:floor-rate"), "{name}: the floor did not name the rate");
        let home = corpus["follower_homes"].as_array().unwrap().iter().find(|home| home["name"] == name).unwrap();
        let last_asks = home["results"].as_array().unwrap().iter().rev().skip(1).take(2).all(|step| step["stdout"].as_str().unwrap().contains("\"ask\""));
        assert!(last_asks, "{name}: a call after the counts were lost was not escalated");
    }
}

/// The hook on Linux with the per call sandbox supported and a runner named, which is how a shell command is rewritten.
#[cfg(target_os = "linux")]
fn shell_command_in(name: &str, step: usize) -> String {
    use prismpath_hotswap_rs::agent::hook::{hook, SandboxMode};
    use prismpath_hotswap_rs::agent::rewrite::Runner;
    let corpus = corpus();
    let home = corpus["follower_homes"].as_array().unwrap().iter().find(|home| home["name"] == name).unwrap();
    let mut arena = Arena::new(&corpus);
    let base = std::fs::canonicalize(&*arena.root).unwrap();
    let home_dir = base.join(format!("home-{name}"));
    build_follower_home(&agent_dir_of(&home_dir), home);
    arena.homes.insert(name.to_string(), home_dir);
    arena.now = home["clock"].as_i64();
    let mut options = arena.options_deciding(name, &Value::Object(Default::default()), None, "rust");
    options.sandbox = SandboxMode::Platform;
    options.runner = Some(Runner { python: "/usr/bin/python3".to_string(), script: "/nowhere/sandbox_exec.py".to_string() });
    hook(&arena.stdin_bytes(&home["inputs"][step], name), &options)
}

#[cfg(target_os = "linux")]
#[test]
fn a_shell_command_a_floor_escalates_is_never_run_in_the_release_sandbox_alone() {
    // Python asks (cause 132) and runs the approved command in a sandbox built from the release and the floor together;
    // this program cannot build that profile, so it refuses with the sandbox cause and rewrites nothing
    let answer = shell_command_in("floor-escalates-shell", 1);
    assert!(answer.contains("\"permissionDecision\":\"deny\"") || answer.contains("\"permissionDecision\": \"deny\""), "{answer}");
    assert!(answer.contains("agent:sandbox-unavailable"), "{answer}");
    assert!(!answer.contains("updatedInput"), "{answer}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_shell_command_the_release_allows_when_the_floor_is_silent_is_refused_for_the_sandbox() {
    let answer = shell_command_in("floor-silent-on-shell", 1);
    assert!(answer.contains("agent:sandbox-unavailable"), "{answer}");
    assert!(!answer.contains("updatedInput"), "{answer}");
}
