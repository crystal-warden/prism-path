// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two runtimes meet on one agent home. Python's own run verifier accepts the runs the Rust hook wrote and
//! sealed, and a session begun by the Rust hook is carried on by the Python hook, and back, with the session
//! starter counting the shell runs of both. A run is verified whole by one decider (the seal names it and every
//! receipt must say it), so the mixed session is checked by what each runtime reads off its journal, not verified. The Python half runs through `PRISMPATH_PYTHON` (see
//! `common::python_for_cross_language`) with the home as its `HOME`.

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;

use prismpath_hotswap_rs::agent::hook::AgentImage;
use prismpath_hotswap_rs::agent::session::AgentFold;
use prismpath_hotswap_rs::run_store::RunStore;
use serde_json::{json, Value};
use std::path::Path;
use support::{corpus, Arena};

const PYTHON: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from pathlib import Path
from prismpath.agent import decide, sandbox_hook
from prismpath.reading import session_state

sandbox_hook.supported = lambda: False      # the corpus is recorded with no per call sandbox
step = json.loads(open(os.environ["PP_IN"]).read())
home = Path(step["home"])
out = {}
if step["op"] == "hook":
    out = [json.dumps(decide.hook(bytes.fromhex(raw))) + "\n" for raw in step["inputs"]]
elif step["op"] == "read":
    # a Rust object keeps its members in key order where Python keeps them as the document wrote them, so the
    # comparison puts Python's in key order too (DIVERGENCES.md)
    def in_key_order(value):
        if isinstance(value, dict):
            return {key: in_key_order(member) for key, member in sorted(value.items())}
        return [in_key_order(item) for item in value] if isinstance(value, list) else value

    # what the hook says of an input that does not read: the decode error, the JSON error, or the value's repr
    out = []
    for raw in step["inputs"]:
        try:
            text = bytes.fromhex(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            out.append(["decode", str(exc)])
            continue
        try:
            out.append(["ok", repr(in_key_order(json.loads(text)))])
        except ValueError as exc:
            out.append(["json", str(exc)])
elif step["op"] == "state":
    fields, held = session_state.read(session_state.store(home / "runs"), step["session"])
    out = {"fields": fields, "held": held}
elif step["op"] == "verify":
    store = session_state.store(home / "runs")
    run = store.get(step["session"])
    result = run.verify(home, seal=bool(step.get("seal")))
    kept = ("cases", "excluded", "receipts", "root", "root_statement", "images", "observations", "outcomes", "marks", "bound")
    count, entries = run.snapshot()
    out = {"verify": {key: result[key] for key in kept}, "summary": run.summary(), "count": count,
           "deciders": sorted({entry["receipt"]["decider"] for entry in entries}), "counts": run.outcome_counts()}
print(json.dumps(out, sort_keys=True))
"#;

struct Python {
    python: String,
    repo: String,
    scratch: common::Scratch,
}

impl Python {
    fn new(what: &str) -> Option<Python> {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let python = common::python_for_cross_language(&repo, what)?;
        Some(Python { python, repo, scratch: common::Scratch::new("hook_io_cross") })
    }

    fn run(&self, home: &Path, step: Value) -> Value {
        let input = self.scratch.join("step.json");
        std::fs::write(&input, step.to_string()).unwrap();
        let out = std::process::Command::new(&self.python)
            .arg("-c")
            .arg(PYTHON)
            .current_dir(&*self.scratch)
            .env("HOME", home.parent().and_then(Path::parent).and_then(Path::parent).unwrap())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CLAUDE_PROJECT_DIR")
            .env("PYTHONPATH", common::python_path_for_cross_language(&self.repo))
            .env("PP_REPO", &self.repo)
            .env("PP_IN", &input)
            .output()
            .expect("run the Python half");
        assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }
}

fn sequence<'a>(corpus: &'a Value, name: &str) -> &'a Value {
    corpus["sequences"].as_array().unwrap().iter().find(|one| one["name"] == name).unwrap_or_else(|| panic!("no sequence {name}"))
}

fn stdout_of(result: &Value) -> &str {
    result["stdout"].as_str().unwrap()
}

#[test]
fn python_verifies_the_runs_the_rust_hook_wrote_and_sealed() {
    let Some(python) = Python::new("Python verifying a run the Rust hook sealed") else { return };
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let agent_dir = arena.agent_dir("default");
    // a session that ended and is not decided after the end is sealed as the hook left it
    for name in ["sequence-outcomes"] {
        let inputs = sequence(&corpus, name)["inputs"].as_array().unwrap();
        for input in inputs {
            arena.run_one_deciding("default", input, &json!({}), input["zone"].as_str(), (0, 0), "rust");
        }
        let session = inputs[0]["json"]["session_id"].as_str().unwrap();
        let theirs = python.run(&agent_dir, json!({"op": "verify", "home": agent_dir, "session": session}));
        let run = RunStore::new(agent_dir.join("runs"), Some(AgentFold::shared())).get(session).unwrap();
        let ours = run.verify(&agent_dir, &AgentImage, false, true, None).unwrap();
        for key in ["receipts", "root_statement", "outcomes", "observations", "marks", "images", "cases"] {
            assert_eq!(theirs["verify"][key], ours[key], "{name}: Python's verify and Rust's differ on {key}");
        }
        assert_eq!(theirs["verify"]["root_statement"], "signed", "{name}");
        assert_eq!(theirs["deciders"], json!(["rust"]), "{name}: the receipts say which runtime decided them");
        assert_eq!(theirs["summary"]["seal"], "sealed", "{name}");
    }
}

#[test]
fn a_session_begun_by_the_rust_hook_is_carried_on_by_the_python_hook_and_back() {
    let Some(python) = Python::new("Python deciding a session the Rust hook begun") else { return };
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let agent_dir = arena.agent_dir("session");
    let steps = sequence(&corpus, "sequence-shell-budget");
    let (inputs, expected) = (steps["inputs"].as_array().unwrap(), steps["results"]["session"].as_array().unwrap());
    let mut answers: Vec<String> = Vec::new();
    for (step, input) in inputs.iter().enumerate() {
        // Rust decides the first eight and the last eight, Python the shell runs between them, so the count the
        // session starter reads at the twentieth run was kept by both
        if !(8..15).contains(&step) {
            let got = arena.run_one_deciding("session", input, &json!({}), None, (0, 0), "rust");
            answers.push(stdout_of(&got).to_string());
        } else {
            let raw = hex::encode(arena.stdin_bytes(input, "session"));
            let said = python.run(&agent_dir, json!({"op": "hook", "home": agent_dir, "inputs": [raw]}));
            answers.push(arena.tokens_back(said[0].as_str().unwrap(), "session"));
        }
    }
    for (step, answer) in answers.iter().enumerate() {
        let wanted = stdout_of(&expected[step]);
        let decision = |text: &str| serde_json::from_str::<Value>(text).unwrap()["hookSpecificOutput"]["permissionDecision"].clone();
        assert_eq!(decision(answer), decision(wanted), "step {step}: the session starter asks from the twentieth shell run, whoever counted the runs before");
    }
    // both runtimes read the session's history the same way off a journal that both wrote
    let ours = prismpath_hotswap_rs::agent::session::read(&agent_dir.join("runs"), "sequence-shell-budget", &[]);
    let theirs = python.run(&agent_dir, json!({"op": "state", "home": agent_dir, "session": "sequence-shell-budget"}));
    assert_eq!(theirs, json!({"fields": ours.0, "held": ours.1}));
    assert_eq!(theirs["held"], 23);
    assert_eq!(theirs["fields"]["session_shell_runs"], "many");
}

/// The documents the reader is tried on: valid ones with their keys in order, every prefix of each, and each with one
/// character changed to one that breaks a part of the grammar.
fn texts_for_reading() -> Vec<Vec<u8>> {
    let documents = [
        r#"{"a": [1, 2.5, -3, 1e3, true, false, null], "b": "it's", "c": {"d": "x\"y"}}"#,
        r#"["\u00e9", "\ud83d\ude00", "tab\there", {"k": []}, {}]"#,
        r#"  {"session_id": "s", "hook_event_name": "PreToolUse"}  "#,
        "[0, -0, 10, 1E5, 1e-2, 0.5]",
    ];
    let breakers = ['"', '\\', ',', ':', '}', ']', '{', '[', 'x', '\n', '\t', '0', '-', '.', 'e', 'u', ' '];
    let mut out: Vec<Vec<u8>> = vec![Vec::new(), b" ".to_vec(), b"x".to_vec(), "\u{feff}{}".as_bytes().to_vec(), b"1 2".to_vec(), b"{} x".to_vec(), b"01".to_vec(), b"-".to_vec()];
    for document in documents {
        let characters: Vec<char> = document.chars().collect();
        out.push(document.as_bytes().to_vec());
        for end in 0..characters.len() {
            out.push(characters[..end].iter().collect::<String>().into_bytes());
        }
        for at in 0..characters.len() {
            for breaker in breakers {
                let mut changed = characters.clone();
                changed[at] = breaker;
                out.push(changed.iter().collect::<String>().into_bytes());
            }
        }
    }
    out
}

/// Bytes that are not UTF-8, every way the first bytes can go wrong, and a deterministic spread of the rest.
fn bytes_for_decoding() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = (0x80..=0xffu8).map(|byte| vec![byte]).collect();
    for first in [0xc0u8, 0xc2, 0xe0, 0xe1, 0xe2, 0xed, 0xef, 0xf0, 0xf1, 0xf4, 0xf5] {
        for second in [0x00u8, 0x28, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0] {
            for third in [None, Some(0x28u8), Some(0x80), Some(0xa1)] {
                let mut bytes = b"ab".to_vec();
                bytes.extend([first, second]);
                bytes.extend(third);
                out.push(bytes);
            }
        }
    }
    let mut state = 12345u64;
    for _ in 0..1500 {
        let length = 1 + (state % 7) as usize;
        let mut bytes = Vec::new();
        for _ in 0..length {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            bytes.push((state >> 33) as u8);
        }
        out.push(bytes);
    }
    out
}

#[test]
fn an_input_that_does_not_read_is_worded_as_python_words_it() {
    use prismpath_hotswap_rs::agent::pyerr::{decode_utf8, loads, repr};
    let Some(python) = Python::new("Python wording the errors of an input that does not read") else { return };
    let mut inputs = texts_for_reading();
    inputs.extend(bytes_for_decoding());
    let home = python.scratch.join("home").join(".config").join("prismpath").join("agent");
    let said = python.run(&home, json!({"op": "read", "home": home, "inputs": inputs.iter().map(hex::encode).collect::<Vec<_>>()}));
    let mut disagreements = Vec::new();
    for (bytes, theirs) in inputs.iter().zip(said.as_array().unwrap()) {
        let ours = match decode_utf8(bytes) {
            Err(message) => json!(["decode", message]),
            Ok(text) => match loads(text) {
                Ok(parsed) if parsed.lone_surrogate => continue,
                Ok(parsed) => json!(["ok", repr(&parsed.value)]),
                Err(message) => json!(["json", message]),
            },
        };
        // Python writes a code point it does not know as printable with an escape and Rust, which carries no table of
        // them, writes it as it is (DIVERGENCES.md), so a text Python escapes is not held to the letter
        let escaped = theirs[1].as_str().is_some_and(|text| text.contains("\\u") || text.contains("\\U"));
        if &ours != theirs && !(theirs[0] == "ok" && escaped) {
            disagreements.push(format!("{:?}: Python {theirs}, Rust {ours}", String::from_utf8_lossy(bytes)));
        }
    }
    assert!(disagreements.is_empty(), "{} of {} differ:\n{}", disagreements.len(), inputs.len(), disagreements.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}
