// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The per call sandbox rewrite of the Rust hook against the Python hook's. The recorded hook corpus masks
//! `updatedInput`, since the rewritten command names this machine's interpreter, runner, home and workspace. Here the
//! Python hook and the Rust hook decide the same Bash calls over the same workspace, each in its own copy of the same
//! home, with the sandbox supported, and the two answers are compared whole after the machine's paths are replaced by
//! markers. The profile hash, the sandbox backend and the zone hold line each hook wrote in its journal are compared too.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;

use prismpath_hotswap_rs::agent::rewrite::Runner;
use prismpath_hotswap_rs::agent::{hook, SandboxMode};
use prismpath_hotswap_rs::run_store::run_dir_name;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use support::{agent_dir_of, build_home, corpus, Arena};

const PYTHON: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from prismpath.agent import decide, sandbox_exec, sandbox_hook

step = json.loads(open(os.environ["PP_IN"]).read())
if step["op"] == "info":
    out = {"python": sys.executable, "runner": str(sandbox_hook.RUNNER), "supported": sandbox_hook.supported(),
           "bwrap": sandbox_exec.available()}
else:
    out = [json.dumps(decide.hook(bytes.fromhex(raw))) for raw in step["inputs"]]
print(json.dumps(out))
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
        Some(Python { python, repo, scratch: common::Scratch::new("hook_sandbox") })
    }

    fn run(&self, home_root: &Path, step: Value) -> Value {
        let input = self.scratch.join("step.json");
        std::fs::write(&input, step.to_string()).unwrap();
        let out = std::process::Command::new(&self.python)
            .arg("-c")
            .arg(PYTHON)
            .current_dir(&*self.scratch)
            .env("HOME", home_root)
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

/// The Bash calls both hooks decide: allowed, asked and refused, with the tool input fields the rewrite must carry over.
fn calls() -> Vec<(&'static str, Value)> {
    let bash = |command: &str, extra: Value| {
        let mut input = json!({"command": command});
        for (name, value) in extra.as_object().unwrap() {
            input[name] = value.clone();
        }
        input
    };
    vec![
        ("a plain read", bash("ls", json!({}))),
        ("a read of a file", bash("cat README.md", json!({"description": "show the readme"}))),
        ("a timeout and a background run", bash("cat notes.txt", json!({"timeout": 5000, "run_in_background": true}))),
        ("a float timeout", bash("cat notes.txt", json!({"timeout": 2500.5}))),
        ("floats the way Python writes them", bash("cat notes.txt", json!({"timeout": 1e16, "small": 1.5e-5, "plain": 0.0001, "negative": -0.0, "long": 0.30000000000000004}))),
        ("a timeout past the ceiling", bash("cat notes.txt", json!({"timeout": 9999999}))),
        ("a timeout of no use", bash("cat notes.txt", json!({"timeout": -5}))),
        ("quotes and a substitution", bash("echo \"it's $(date); rm -rf /\"", json!({}))),
        ("a newline and non ASCII text", bash("printf 'é日本\\n'\necho done", json!({}))),
        ("a long command", bash(&format!("echo {}", "word ".repeat(80)), json!({}))),
        ("a command that is only a quote", bash("'", json!({}))),
        ("a refused command", bash("rm @DECOY@/sentinel.txt", json!({"timeout": 1000}))),
        ("a program the policy asks about", bash("python3 -c 'print(1)'", json!({"timeout": 30000}))),
        ("a write to the workspace", bash("touch @WS@/new.txt", json!({}))),
        ("a git status", bash("git status", json!({}))),
    ]
}

fn input_for(name: &str, tool_input: &Value, number: usize, with_cwd: bool) -> Value {
    let mut input = json!({
        "hook_event_name": "PreToolUse", "session_id": format!("sb-{number}-{}", name.len()), "tool_name": "Bash",
        "tool_input": tool_input, "tool_use_id": format!("toolu_{number}"), "transcript_path": "/tmp/t.jsonl",
    });
    if with_cwd {
        input["cwd"] = json!("@WS@");
    }
    input
}

/// A home as `init` makes it, beside the arena's own, so the Rust hook decides in a copy of what the Python hook decides in.
fn copy_of_home(arena: &Arena, corpus: &Value, starter: &str) -> PathBuf {
    let root = arena.root.join(format!("home-rust-{starter}"));
    build_home(&agent_dir_of(&root), corpus["home"]["key_seed_label"].as_str().unwrap(), starter);
    root
}

/// What an answer says once this machine's paths are markers.
struct Markers {
    pairs: Vec<(String, &'static str)>,
    scratch: String,
}

impl Markers {
    fn apply(&self, text: &str) -> Value {
        let mut out = text.to_string();
        for (real, marker) in &self.pairs {
            out = out.replace(real, marker);
        }
        assert!(!out.contains(&self.scratch), "a path of this machine is left in an answer: {out}");
        serde_json::from_str(&out).unwrap_or_else(|error| panic!("{error}: {out}"))
    }
}

fn journal(agent_dir: &Path, session: &str, markers: &Markers) -> Vec<Value> {
    let path = agent_dir.join("runs").join(run_dir_name(session)).join("journal.jsonl");
    std::fs::read_to_string(path).map(|text| text.lines().map(|line| line.to_string()).collect::<Vec<_>>()).unwrap_or_default().iter().map(|line: &String| {
        let entry: Value = serde_json::from_str(line).unwrap();
        let reading = String::from_utf8(hex::decode(entry["reading"].as_str().unwrap()).unwrap()).unwrap();
        json!({"reading": reading, "sandbox": markers.apply(&entry["sandbox"].to_string()), "zone_hold": entry.get("zone_hold").cloned().unwrap_or(Value::Null), "tool_use_id": entry.get("tool_use_id").cloned().unwrap_or(Value::Null)})
    }).collect()
}

fn compare_starter(starter: &str, with_cwd: bool) {
    let Some(python) = Python::new("Python rewriting a shell command for the per call sandbox") else { return };
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let rust_root = copy_of_home(&arena, &corpus, starter);
    let python_root = arena.homes[starter].clone();
    let info = python.run(&python_root, json!({"op": "info"}));
    assert_eq!(info["supported"], true, "the sandbox is supported on Linux");
    let runner = Runner { python: info["python"].as_str().unwrap().to_string(), script: info["runner"].as_str().unwrap().to_string() };
    let mut rewritten = 0;
    let mut refused = 0;
    for (number, (name, tool_input)) in calls().iter().enumerate() {
        let input = input_for(name, tool_input, number, with_cwd);
        let session = input["session_id"].as_str().unwrap().to_string();
        let raw = arena.stdin_bytes(&json!({"json": input}), starter);
        let theirs = python.run(&python_root, json!({"op": "hook", "inputs": [hex::encode(&raw)]}))[0].as_str().unwrap().to_string();
        let mut options = arena.options_deciding(starter, &json!({}), None, "python");
        options.environment.home = Some(rust_root.display().to_string());
        options.environment.user_profile = Some(rust_root.display().to_string());
        // a call with no `cwd` is read in the process working directory, which the two halves share
        options.environment.working_directory = python.scratch.display().to_string();
        options.sandbox = SandboxMode::Platform;
        options.runner = Some(runner.clone());
        let ours = hook(&raw, &options);
        let marks = |home: &Path| Markers {
            pairs: vec![
                (runner.script.clone(), "@RUNNER@"),
                (runner.python.clone(), "@PYTHON@"),
                (agent_dir_of(home).display().to_string(), "@HOME@"),
                (arena.workspace.display().to_string(), "@WS@"),
                (arena.decoy.display().to_string(), "@DECOY@"),
                (python.scratch.display().to_string(), "@CWD@"),
            ],
            scratch: arena.root.display().to_string(),
        };
        let (their_marks, our_marks) = (marks(&python_root), marks(&rust_root));
        let (theirs_read, ours_read) = (their_marks.apply(&theirs), our_marks.apply(&ours));
        assert_eq!(theirs_read, ours_read, "{starter} {name}: the answers differ\nPython {theirs}\nRust   {ours}");
        let output = &ours_read["hookSpecificOutput"];
        if output.get("updatedInput").is_some() {
            rewritten += 1;
            assert!(output["updatedInput"]["command"].as_str().unwrap().contains("@RUNNER@"), "{name}");
        } else if output["permissionDecision"] == "deny" {
            refused += 1;
        }
        let (their_lines, our_lines) = (journal(&agent_dir_of(&python_root), &session, &their_marks), journal(&agent_dir_of(&rust_root), &session, &our_marks));
        assert_eq!(their_lines, our_lines, "{starter} {name}: the journal lines differ");
    }
    assert!(rewritten >= 6, "{starter}: only {rewritten} calls were rewritten, so the comparison proves little");
    assert!(refused >= 1, "{starter}: no call was refused");
}

#[test]
fn the_rewrite_of_the_default_starter_is_pythons() {
    compare_starter("default", true);
}

#[test]
fn the_rewrite_of_the_strict_starter_is_pythons() {
    compare_starter("strict", true);
}

#[test]
fn the_rewrite_of_the_session_starter_is_pythons() {
    compare_starter("session", true);
}

#[test]
fn the_rewrite_of_a_call_with_no_working_directory_is_pythons() {
    // the call's `cwd` is the workspace the rewrite names, and without one it is the process working directory
    compare_starter("review", false);
}

#[test]
fn a_shell_command_that_would_be_rewritten_is_refused_when_no_runner_is_named() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let mut options = arena.options_deciding("default", &json!({}), None, "rust");
    options.sandbox = SandboxMode::Platform;
    options.runner = None;
    let input = input_for("ls", &json!({"command": "ls"}), 0, true);
    let answer: Value = serde_json::from_str(&hook(&arena.stdin_bytes(&json!({"json": input}), "default"), &options)).unwrap();
    let output = &answer["hookSpecificOutput"];
    assert_eq!(output["permissionDecision"], "deny");
    assert!(output["permissionDecisionReason"].as_str().unwrap().contains("agent:sandbox-unavailable"), "{output}");
    assert!(!arena.agent_dir("default").join("runs").join(run_dir_name("sb-0-2")).exists(), "a refused command leaves no receipt");
}

#[test]
fn a_home_with_a_zone_file_that_does_not_verify_runs_its_shell_commands_with_nothing_new_held() {
    // the zone file of the Python hook reads `unknown` for every path and names no file to hold, so the command runs in
    // the sandbox and the journal line says why nothing is held (the zone cross language test holds the rest to Python)
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    std::fs::write(arena.agent_dir("default").join("zones.json"), "{}").unwrap();
    let mut options = arena.options_deciding("default", &json!({}), None, "rust");
    options.sandbox = SandboxMode::Platform;
    options.runner = Some(Runner { python: "/usr/bin/python3".to_string(), script: "/nowhere/sandbox_exec.py".to_string() });
    let input = input_for("ls", &json!({"command": "ls"}), 0, true);
    let answer: Value = serde_json::from_str(&hook(&arena.stdin_bytes(&json!({"json": input}), "default"), &options)).unwrap();
    let output = &answer["hookSpecificOutput"];
    assert_eq!(output["permissionDecision"], "allow", "{output}");
    assert!(!output["updatedInput"]["command"].as_str().unwrap().contains("--zone-hold"), "{output}");
    let line = std::fs::read_to_string(arena.agent_dir("default").join("runs").join(run_dir_name("sb-0-2")).join("journal.jsonl")).unwrap();
    let entry: Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
    assert_eq!(entry["zone_hold"]["state"], "unknown");
    assert!(entry["zone_hold"]["why"].as_str().unwrap().contains("does not verify"), "{entry}");
}

#[test]
fn a_call_that_is_not_a_shell_command_is_not_rewritten() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let mut options = arena.options_deciding("default", &json!({}), None, "rust");
    options.sandbox = SandboxMode::Platform;
    options.runner = None;
    let mut input = input_for("read", &json!({"file_path": "@WS@/README.md"}), 1, true);
    input["tool_name"] = json!("Read");
    let answer: Value = serde_json::from_str(&hook(&arena.stdin_bytes(&json!({"json": input}), "default"), &options)).unwrap();
    assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "allow");
    assert!(answer["hookSpecificOutput"].get("updatedInput").is_none());
}

#[test]
fn a_home_inside_the_workspace_is_named_to_the_runner_as_a_control_path_as_python_names_it() {
    let Some(python) = Python::new("Python naming the control paths of a rewritten command") else { return };
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let rust_root = copy_of_home(&arena, &corpus, "default");
    let python_root = arena.homes["default"].clone();
    let info = python.run(&python_root, json!({"op": "info"}));
    let runner = Runner { python: info["python"].as_str().unwrap().to_string(), script: info["runner"].as_str().unwrap().to_string() };
    // each half works in the folder that holds its home, so the home is a path below the workspace
    let call = |root: &Path| {
        json!({"hook_event_name": "PreToolUse", "session_id": "inside", "tool_name": "Bash", "tool_input": {"command": "ls"},
               "tool_use_id": "toolu_1", "cwd": root.display().to_string()})
    };
    let theirs = python.run(&python_root, json!({"op": "hook", "inputs": [hex::encode(call(&python_root).to_string())]}))[0].as_str().unwrap().to_string();
    let mut options = arena.options_deciding("default", &json!({}), None, "python");
    options.environment.home = Some(rust_root.display().to_string());
    options.environment.user_profile = Some(rust_root.display().to_string());
    options.sandbox = SandboxMode::Platform;
    options.runner = Some(runner.clone());
    let ours = hook(call(&rust_root).to_string().as_bytes(), &options);
    let marks = |root: &Path| Markers {
        pairs: vec![
            (runner.script.clone(), "@RUNNER@"),
            (runner.python.clone(), "@PYTHON@"),
            (agent_dir_of(root).display().to_string(), "@HOME@"),
            (root.display().to_string(), "@WS@"),
        ],
        scratch: arena.root.display().to_string(),
    };
    let (theirs_read, ours_read) = (marks(&python_root).apply(&theirs), marks(&rust_root).apply(&ours));
    assert_eq!(theirs_read, ours_read, "Python {theirs}\nRust   {ours}");
    let command = ours_read["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap();
    assert!(command.contains("--control-path @HOME@/"), "the home is a control path: {command}");
}
