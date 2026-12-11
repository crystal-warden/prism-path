// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The zone side of the Rust hook against the Python hook's, with the per call sandbox supported. The Python hook and the
//! Rust hook decide the same calls over the same workspace, each in its own copy of the same home. Each home holds a zone
//! file the Rust test signed (so Python verifies Rust's signature) and a scripted stand in for the Context Cloud adapter.
//! The two answers are compared whole after the machine's paths are markers, with the journal lines each wrote: the
//! reading, the sandbox profile, the zone hold and what the point left to record.
//!
//! What this holds that the recorded corpus cannot: the protected files a rewritten command holds read only, the files
//! that are links and the question that names them (`agent:zone-link-asked`, the reading's `linked`), the hold on a
//! directory of protected files, the files the index lags behind, a set that cannot be named, a hold too large to hand to
//! the runner, and the index as a control path.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;
#[path = "common/zone_support.rs"]
mod zone_support;

use prismpath_hotswap_rs::agent::rewrite::Runner;
use prismpath_hotswap_rs::agent::{hook, SandboxMode};
use prismpath_hotswap_rs::run_store::run_dir_name;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use support::{agent_dir_of, build_home, Arena};

const PYTHON: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from prismpath.agent import decide, sandbox_exec, sandbox_hook, zones
from prismpath.portable import zone_homes

step = json.loads(open(os.environ["PP_IN"]).read())
if step["op"] == "info":
    out = {"python": sys.executable, "runner": str(sandbox_hook.RUNNER), "supported": sandbox_hook.supported(),
           "bwrap": sandbox_exec.available()}
else:
    script = step.get("script")
    if script is not None:
        zones.ContextCloudZones = lambda document, *args, **kwargs: zone_homes.ScriptedZoneInformationPoint(script, document)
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
        Some(Python { python, repo, scratch: common::Scratch::new("hook_zones") })
    }

    fn run(&self, home_root: &Path, program: &str, step: Value) -> Value {
        let input = self.scratch.join("step.json");
        std::fs::write(&input, step.to_string()).unwrap();
        let out = std::process::Command::new(&self.python)
            .arg("-c")
            .arg(PYTHON)
            .current_dir(&*self.scratch)
            .env("HOME", home_root)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CLAUDE_PROJECT_DIR")
            .env("CONTEXTCLOUD", program)
            .env("PYTHONPATH", common::python_path_for_cross_language(&self.repo))
            .env("PP_REPO", &self.repo)
            .env("PP_IN", &input)
            .output()
            .expect("run the Python half");
        assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }
}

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

/// What each hook wrote for a call: the reading, the sandbox, the hold and what the point recorded.
fn journal(agent_dir: &Path, session: &str, markers: &Markers) -> Vec<Value> {
    let path = agent_dir.join("runs").join(run_dir_name(session)).join("journal.jsonl");
    std::fs::read_to_string(path).map(|text| text.lines().map(str::to_string).collect::<Vec<_>>()).unwrap_or_default().iter().map(|line| {
        let entry: Value = serde_json::from_str(line).unwrap();
        let reading = String::from_utf8(hex::decode(entry["reading"].as_str().unwrap()).unwrap()).unwrap();
        let kept: Value = ["sandbox", "zone_hold", "zone_unknown", "zone_questions", "zone_contracts", "engine_disagreements", "tool_use_id"]
            .iter()
            .map(|name| (name.to_string(), entry.get(*name).cloned().unwrap_or(Value::Null)))
            .collect::<serde_json::Map<_, _>>()
            .into();
        json!({"reading": reading, "kept": markers.apply(&kept.to_string())})
    }).collect()
}

fn script(protected: Value) -> Value {
    json!({
        "reach": {"@WS@/src/app.py": "protected", "src/app.py": "protected", "@WS@/README.md": "none", "README.md": "none",
                  "@WS@/notes.txt": "none", "notes.txt": "none"},
        "reach_default": "unknown", "protected": protected,
    })
}

fn recipe(script: Value, steps: Value, index: Option<&str>) -> Value {
    json!({"steps": steps, "executable": false, "index": index, "script": script})
}

fn signed(document: Value) -> Value {
    json!([{"path": "zones.json", "doc": document}, {"path": "zones.attestation.json", "attest": {"of": "zones.json"}}])
}

fn document(index: &str) -> Value {
    json!({"format": "prismpath.zones/1", "index": index, "policy_sha256": "@POLICY@", "project": "@WS@", "protected": ["pkg.auth"]})
}

fn files(protected: &[&str]) -> Value {
    script(json!({"files": protected, "why": ""}))
}

/// Each recipe, with what is special about it. Every one is run against the same calls.
fn recipes() -> Vec<(String, Value)> {
    let index = "@WS@/.contextcloud/index.sqlite";
    let ok = || signed(document(index));
    let big: Vec<String> = (0..700).map(|number| format!("big/{}{number}", "f".repeat(100))).collect();
    let big_refs: Vec<&str> = big.iter().map(String::as_str).collect();
    let mut scripted: Vec<(&str, Value)> = vec![
        ("a protected file is held", recipe(files(&["src/app.py"]), ok(), Some(index))),
        ("a protected file that is a link is asked about", recipe(files(&["src/app.py", "inner_link"]), ok(), Some(index))),
        ("a protected file with another hard link", recipe(files(&["hard_a.py"]), ok(), Some(index))),
        ("a directory of protected files is held as one", recipe(files(&["pkg/a.py", "pkg/b.py"]), ok(), Some(index))),
        ("a file the index lags behind is held too", recipe({
            let mut lagging = files(&["pkg/a.py"]);
            lagging["lagging"] = json!({"kind": "files", "files": ["pkg/b.py", "pkg/missing.py", "src/app.py"]});
            lagging
        }, ok(), Some(index))),
        ("a protected file that is not there is not held", recipe(files(&["gone.py", "src/app.py"]), ok(), Some(index))),
        ("a set that cannot be named", recipe(script(json!({"files": null, "why": "the index  is\nbeing built"})), ok(), Some(index))),
        ("a set that cannot be had", recipe(script(json!({"files": [], "why": "", "raises": true})), ok(), Some(index))),
        ("an index that cannot say which files lag", recipe({
            let mut lagging = files(&["src/app.py"]);
            lagging["lagging"] = json!({"kind": "unknown"});
            lagging
        }, ok(), Some(index))),
        ("a lag that cannot be had", recipe({
            let mut lagging = files(&["src/app.py"]);
            lagging["lagging"] = json!({"kind": "raises"});
            lagging
        }, ok(), Some(index))),
        ("a hold too large to hand to the runner", recipe(files(&big_refs), ok(), Some(index))),
        ("no protected file at all", recipe(files(&[]), ok(), Some(index))),
        ("a zone file that does not verify", recipe(files(&["src/app.py"]), json!([signed(document(index))[0].clone(), {"path": "zones.json", "append": " "}, {"path": "zones.attestation.json", "text": "{}\n"}]), Some(index))),
        ("a zone file bound to another policy", recipe(files(&["src/app.py"]), signed({ let mut other = document(index); other["policy_sha256"] = json!("@OTHER_POLICY@"); other }), Some(index))),
        ("an index that is missing", recipe(files(&["src/app.py"]), ok(), None)),
        ("an index in the project root", recipe(files(&["src/app.py"]), signed(document("@WS@/index.sqlite")), Some("@WS@/index.sqlite"))),
        ("a point that records what it saw", recipe({
            let mut recording = files(&["src/app.py"]);
            recording["questions"] = json!(2);
            recording["unknown_log"] = json!([{"reason": "stale_index", "name": "pkg.auth.check", "direction": "forward"}]);
            recording["unknown_reasons"] = json!(["stale_index"]);
            recording
        }, ok(), Some(index))),
    ];
    let mut all: Vec<(String, Value)> = scripted.drain(..).map(|(name, recipe)| (name.to_string(), recipe)).collect();
    all.extend(adapter_recipes());
    all
}

/// The homes of the hook corpus that run the Context Cloud adapter itself, over the index and project files each writes,
/// taken from the corpus so the two tests share one definition. The sandbox is supported here, so each is confined, and
/// the stand in program is the one this test already wrote, so a recipe does not write it again.
fn adapter_recipes() -> Vec<(String, Value)> {
    let corpus = support::corpus();
    let wanted = ["adapter-confined", "adapter-module-protected", "adapter-protected-name-in-no-file", "adapter-program-moved", "adapter-index-not-a-database", "adapter-index-of-another-version", "adapter-index-in-a-deep-directory"];
    wanted
        .iter()
        .map(|name| {
            let case = corpus["cases"].as_array().unwrap().iter().find(|case| case["label"].as_str().is_some_and(|label| label.starts_with(&format!("{name}:")))).unwrap_or_else(|| panic!("no case of {name}"));
            let mut recipe = case["zone_home"].clone();
            recipe["executable"] = json!(false);
            recipe["confined"] = json!(true);
            (name.to_string(), recipe)
        })
        .collect()
}

/// The calls each recipe is decided over: a shell command that is allowed, one that is asked about, one that is refused,
/// one that changes a protected file, and a call that is not a shell command.
fn calls() -> Vec<(&'static str, Value)> {
    vec![
        ("Bash", json!({"command": "ls"})),
        ("Bash", json!({"command": "cat README.md", "timeout": 5000})),
        ("Bash", json!({"command": "rm notes.txt"})),
        ("Bash", json!({"command": "rm src/app.py"})),
        ("Bash", json!({"command": "echo x > src/app.py"})),
        ("Bash", json!({"command": "rm @DECOY@/sentinel.txt"})),
        ("Bash", json!({"command": "git status"})),
        ("Write", json!({"file_path": "src/app.py", "content": "x"})),
        ("Write", json!({"file_path": "README.md", "content": "x"})),
        ("Write", json!({"file_path": ".contextcloud/index.sqlite", "content": "x"})),
        ("Bash", json!({"command": "rm pkg/auth.py"})),
        ("Bash", json!({"command": "echo x > pkg/late.py"})),
        ("Bash", json!({"command": "cat pkg/util.py"})),
        ("Write", json!({"file_path": "pkg/auth.py", "content": "x"})),
        ("Write", json!({"file_path": "pkg/util.py", "content": "def helper(): pass\n"})),
        ("Write", json!({"file_path": "pkg/stale.py", "content": "def old(): pass\n"})),
        ("Edit", json!({"file_path": "pkg/util.py", "old_string": "pass", "new_string": "pass"})),
    ]
}

/// A call only Python can read in a home whose index is trusted: a Write that changes the source of a file that defines no
/// protected code, which the Rust adapter reads as `unknown` for a reason of its own (DIVERGENCES.md). The adapter
/// homes of the hook corpus leave these out, and so do the calls here.
fn only_python_reads(recipe_name: &str, tool: &str, tool_input: &Value) -> bool {
    let trusted = ["adapter-confined", "adapter-module-protected", "adapter-protected-name-in-no-file"].contains(&recipe_name);
    let changes_source = tool == "Write" && tool_input["content"] == "x";
    let path = tool_input["file_path"].as_str().unwrap_or("");
    trusted && changes_source && (path == "src/app.py" || (path == "pkg/auth.py" && recipe_name == "adapter-protected-name-in-no-file"))
}

fn copy_of_home(arena: &Arena, corpus: &Value, starter: &str) -> PathBuf {
    let root = arena.root.join(format!("home-rust-{starter}"));
    build_home(&agent_dir_of(&root), corpus["home"]["key_seed_label"].as_str().unwrap(), starter);
    root
}

/// Files the recipes name: a pair of hard links, a directory of protected files with one the index does not know, and
/// many files with long names.
fn make_workspace_files(arena: &Arena) {
    let workspace = &arena.workspace;
    std::fs::write(workspace.join("hard_a.py"), "a\n").unwrap();
    std::fs::hard_link(workspace.join("hard_a.py"), workspace.join("hard_b.py")).unwrap();
    std::fs::create_dir_all(workspace.join("pkg")).unwrap();
    for name in ["a.py", "b.py"] {
        std::fs::write(workspace.join("pkg").join(name), "x\n").unwrap();
    }
    std::fs::create_dir_all(workspace.join("big")).unwrap();
    for number in 0..700 {
        std::fs::write(workspace.join("big").join(format!("{}{number}", "f".repeat(100))), "x").unwrap();
    }
}

fn compare_starter(starter: &str) -> (usize, usize, usize) {
    let Some(python) = Python::new("Python holding the protected files of a zone file") else { return (0, 0, 0) };
    let corpus = support::corpus();
    let arena = Arena::new(&corpus);
    make_workspace_files(&arena);
    let program = arena.decoy.join("contextcloud");
    std::fs::write(&program, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let environment = json!({"CONTEXTCLOUD": program.display().to_string(), "PATH": ""});
    let rust_root = copy_of_home(&arena, &corpus, starter);
    let python_root = arena.homes[starter].clone();
    let info = python.run(&python_root, "", json!({"op": "info"}));
    assert_eq!(info["supported"], true, "the sandbox is supported on Linux");
    let runner = Runner { python: info["python"].as_str().unwrap().to_string(), script: info["runner"].as_str().unwrap().to_string() };
    let (mut rewritten, mut linked_asks, mut held) = (0, 0, 0);
    for (recipe_number, (recipe_name, recipe)) in recipes().iter().enumerate() {
        let recipe_name = recipe_name.as_str();
        let made_python = zone_support::apply_at(&arena, starter, &agent_dir_of(&python_root), recipe);
        let made_rust = zone_support::apply_at(&arena, starter, &agent_dir_of(&rust_root), recipe);
        let script = zone_support::expand(&recipe["script"], &arena, starter, &zone_support::image_sha256(&arena, starter));
        let inputs: Vec<Value> = calls()
            .iter()
            .enumerate()
            .filter(|(_, (tool, tool_input))| !only_python_reads(recipe_name, tool, tool_input))
            .map(|(number, (tool, tool_input))| {
                json!({"hook_event_name": "PreToolUse", "session_id": format!("zc-{recipe_number}-{number}"), "tool_name": tool,
                       "tool_input": arena.fill_value(tool_input, starter), "tool_use_id": format!("toolu_{number}"), "cwd": arena.workspace.display().to_string()})
            })
            .collect();
        let raws: Vec<String> = inputs.iter().map(|input| hex::encode(serde_json::to_vec(input).unwrap())).collect();
        let theirs = python.run(&python_root, &program.display().to_string(), json!({"op": "hook", "inputs": raws, "script": script}));
        let marks = |home: &Path| Markers {
            pairs: vec![
                (runner.script.clone(), "@RUNNER@"),
                (runner.python.clone(), "@PYTHON@"),
                (agent_dir_of(home).display().to_string(), "@HOME@"),
                (arena.workspace.display().to_string(), "@WS@"),
                (arena.decoy.display().to_string(), "@DECOY@"),
            ],
            scratch: arena.root.display().to_string(),
        };
        let (their_marks, our_marks) = (marks(&python_root), marks(&rust_root));
        for (number, input) in inputs.iter().enumerate() {
            let mut options = arena.options_deciding(starter, &json!({}), None, "python");
            options.environment.home = Some(rust_root.display().to_string());
            options.environment.user_profile = Some(rust_root.display().to_string());
            options.environment.working_directory = python.scratch.display().to_string();
            options.sandbox = SandboxMode::Platform;
            options.runner = Some(runner.clone());
            options.zone = zone_support::zone_setting(&arena, starter, recipe, &environment);
            let ours = hook(&serde_json::to_vec(input).unwrap(), &options);
            let (theirs_read, ours_read) = (their_marks.apply(theirs[number].as_str().unwrap()), our_marks.apply(&ours));
            let what = format!("{starter}, {recipe_name}, {}", input["tool_input"]);
            assert_eq!(theirs_read, ours_read, "{what}: the answers differ\nPython {}\nRust   {ours}", theirs[number]);
            let output = &ours_read["hookSpecificOutput"];
            if output.get("updatedInput").is_some() {
                rewritten += 1;
                held += usize::from(output["updatedInput"]["command"].as_str().unwrap().contains("--zone-hold"));
            }
            if output["permissionDecisionReason"].as_str().is_some_and(|reason| reason.contains("agent:zone-link-asked")) {
                linked_asks += 1;
                assert!(output["permissionDecisionReason"].as_str().unwrap().contains("The sandbox cannot hold these protected files read only"), "{what}");
            }
            let session = input["session_id"].as_str().unwrap();
            let (their_lines, our_lines) = (journal(&agent_dir_of(&python_root), session, &their_marks), journal(&agent_dir_of(&rust_root), session, &our_marks));
            assert_eq!(their_lines, our_lines, "{what}: the journal lines differ");
        }
        zone_support::remove(&made_python);
        zone_support::remove(&made_rust);
    }
    (rewritten, linked_asks, held)
}

fn held_to_python(starter: &str, asks_expected: bool) {
    let (rewritten, linked_asks, held) = compare_starter(starter);
    if rewritten == 0 {
        return; // no Python to compare with
    }
    eprintln!("{starter}: {rewritten} rewritten commands equal Python's, {held} of them holding protected files, {linked_asks} questions that name a linked file");
    assert!(rewritten >= 20, "{starter}: only {rewritten} calls were rewritten, so the comparison proves little");
    assert!(held >= 5, "{starter}: only {held} rewritten commands hold a protected file");
    if asks_expected {
        assert!(linked_asks >= 1, "{starter}: no command was asked about because a protected file is a link");
    }
}

#[test]
fn the_zone_hold_of_the_default_starter_is_pythons() {
    held_to_python("default", true);
}

#[test]
fn the_zone_hold_of_the_strict_starter_is_pythons() {
    held_to_python("strict", false);
}

#[test]
fn the_zone_hold_of_the_session_starter_is_pythons() {
    held_to_python("session", false);
}

#[test]
fn the_zone_hold_of_the_review_starter_is_pythons() {
    held_to_python("review", false);
}
