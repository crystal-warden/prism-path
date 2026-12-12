// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The program `prismpath-agent-hook`, run as Claude Code runs a hook: bytes on standard input, one JSON line on
//! standard output, exit status 0. Where the platform has the per call sandbox (Linux) a shell command it would have to
//! rewrite runs under `prismpath-sandbox-run` found beside the hook, or under the Python runner when
//! `PRISMPATH_SANDBOX_PYTHON` and `PRISMPATH_SANDBOX_RUNNER` name it, and with neither it is refused with its own
//! cause and no receipt.

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
use support::{corpus, Arena};

/// The program run in the arena's home for `starter`, with `stdin` on its standard input.
fn run_program(arena: &Arena, starter: &str, stdin: &[u8], project_dir: Option<&str>) -> (String, i32) {
    run_program_with(arena, starter, stdin, project_dir, &[])
}

fn run_program_with(arena: &Arena, starter: &str, stdin: &[u8], project_dir: Option<&str>, environment: &[(&str, &str)]) -> (String, i32) {
    run_program_from(env!("CARGO_BIN_EXE_prismpath-agent-hook"), arena, starter, stdin, project_dir, environment)
}

fn run_program_from(program: &str, arena: &Arena, starter: &str, stdin: &[u8], project_dir: Option<&str>, environment: &[(&str, &str)]) -> (String, i32) {
    let home = arena.homes[starter].display().to_string();
    let mut command = Command::new(program);
    command.env_clear().env("HOME", &home).env("USERPROFILE", &home).current_dir(env!("CARGO_MANIFEST_DIR"));
    command.envs(environment.iter().copied());
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(directory) = project_dir {
        command.env("CLAUDE_PROJECT_DIR", directory);
    }
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let done = child.wait_with_output().unwrap();
    (String::from_utf8(done.stdout).unwrap(), done.status.code().unwrap())
}

fn case<'a>(corpus: &'a Value, name: &str) -> &'a Value {
    corpus["cases"].as_array().unwrap().iter().find(|one| one["name"] == name).unwrap_or_else(|| panic!("no case {name}"))
}

#[test]
fn the_program_answers_a_call_that_needs_no_sandbox_as_python_did() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    // a read, a refused write outside the workspace, a control file, an input that is no object, and bytes that are not UTF-8
    for name in ["recorded-ok-1", "generated-000", "generated-007", "generated-301", "generated-305"] {
        let one = case(&corpus, name);
        if one["stdin"]["json"]["tool_name"] == "Bash" {
            continue;
        }
        for starter in ["strict", "default"] {
            let (stdout, code) = run_program(&arena, starter, &arena.stdin_bytes(&one["stdin"], starter), None);
            assert_eq!(code, 0, "{name} under {starter}");
            assert_eq!(arena.tokens_back(&stdout, starter), one["results"][starter]["stdout"].as_str().unwrap(), "{name} under {starter}");
        }
    }
}

#[test]
fn a_shell_command_the_program_would_have_to_rewrite_is_refused_where_it_has_no_runner() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let one = corpus["cases"].as_array().unwrap().iter().find(|one| one["label"] == "Bash 'ls'").unwrap(); // from the workspace, which the default starter allows
    assert_eq!(one["stdin"]["json"]["tool_input"]["command"], "ls");
    // a copy of the program alone in a folder, with no `prismpath-sandbox-run` beside it
    let alone = common::Scratch::new("hook_alone");
    let copy = alone.join("prismpath-agent-hook");
    std::fs::copy(env!("CARGO_BIN_EXE_prismpath-agent-hook"), &copy).unwrap();
    let (stdout, code) = run_program_from(copy.to_str().unwrap(), &arena, "default", &arena.stdin_bytes(&one["stdin"], "default"), None, &[]);
    assert_eq!(code, 0);
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    let output = &answer["hookSpecificOutput"];
    if cfg!(target_os = "linux") {
        assert_eq!(output["permissionDecision"], "deny");
        assert!(output["permissionDecisionReason"].as_str().unwrap().contains("cause 129 agent:sandbox-unavailable"), "{stdout}");
        let session = one["stdin"]["json"]["session_id"].as_str().unwrap();
        assert!(!arena.agent_dir("default").join("runs").join(session).join("journal.jsonl").exists(), "no receipt is written for a call that was not decided");
    } else {
        assert_eq!(output["permissionDecision"], "allow");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn a_shell_command_is_rewritten_to_the_runner_program_beside_the_hook_by_default() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let one = corpus["cases"].as_array().unwrap().iter().find(|one| one["label"] == "Bash 'ls'").unwrap();
    let (stdout, code) = run_program(&arena, "default", &arena.stdin_bytes(&one["stdin"], "default"), None);
    assert_eq!(code, 0);
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    let output = &answer["hookSpecificOutput"];
    if output["permissionDecision"] == "allow" {
        let command = output["updatedInput"]["command"].as_str().unwrap();
        let beside = std::path::Path::new(env!("CARGO_BIN_EXE_prismpath-agent-hook")).with_file_name("prismpath-sandbox-run");
        assert!(command.starts_with(&format!("{} --workspace ", beside.display())), "no interpreter, the program beside the hook: {command}");
        assert!(command.ends_with(" -- ls"), "{command}");
    } else {
        assert!(output["permissionDecisionReason"].as_str().unwrap().contains("bwrap is missing"), "{stdout}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn a_shell_command_is_rewritten_when_the_environment_names_the_runner() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let one = corpus["cases"].as_array().unwrap().iter().find(|one| one["label"] == "Bash 'ls'").unwrap();
    let script = runner_file(&arena, "runner.py", 0o755);
    let environment = [("PRISMPATH_SANDBOX_PYTHON", "/usr/bin/python3"), ("PRISMPATH_SANDBOX_RUNNER", script.as_str())];
    let (stdout, code) = run_program_with(&arena, "default", &arena.stdin_bytes(&one["stdin"], "default"), None, &environment);
    assert_eq!(code, 0);
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    let output = &answer["hookSpecificOutput"];
    // bubblewrap is the one thing the host may lack, and then the answer is the refusal Python gives
    if output["permissionDecision"] == "allow" {
        let command = output["updatedInput"]["command"].as_str().unwrap();
        assert!(command.starts_with(&format!("/usr/bin/python3 -I {script} --workspace ")), "{command}");
        assert!(command.ends_with(" -- ls"), "{command}");
    } else {
        assert!(output["permissionDecisionReason"].as_str().unwrap().contains("bwrap is missing"), "{stdout}");
    }
}

/// A file in the arena with `mode`, and its path.
#[cfg(target_os = "linux")]
fn runner_file(arena: &Arena, name: &str, mode: u32) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = arena.root.join(name);
    std::fs::write(&path, "# a runner\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path.display().to_string()
}

/// The answer to `ls` when the environment names this interpreter and runner.
#[cfg(target_os = "linux")]
fn answer_with_runner(arena: &Arena, corpus: &Value, python: Option<&str>, script: Option<&str>) -> String {
    let one = corpus["cases"].as_array().unwrap().iter().find(|one| one["label"] == "Bash 'ls'").unwrap();
    let mut environment = Vec::new();
    if let Some(python) = python {
        environment.push(("PRISMPATH_SANDBOX_PYTHON", python));
    }
    if let Some(script) = script {
        environment.push(("PRISMPATH_SANDBOX_RUNNER", script));
    }
    let (stdout, code) = run_program_with(arena, "default", &arena.stdin_bytes(&one["stdin"], "default"), None, &environment);
    assert_eq!(code, 0);
    stdout
}

#[test]
#[cfg(target_os = "linux")]
fn a_runner_from_the_environment_that_is_not_pinned_is_refused_as_the_sandbox_being_unavailable() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let writable = runner_file(&arena, "group_writable.py", 0o775);
    let others_writable = runner_file(&arena, "others_writable.py", 0o757);
    let good = runner_file(&arena, "good.py", 0o755);
    let directory = arena.root.join("a_directory");
    std::fs::create_dir(&directory).unwrap();
    let directory = directory.display().to_string();
    let missing = arena.root.join("missing.py").display().to_string();
    let refused: [(&str, Option<&str>, Option<&str>); 6] = [
        ("PRISMPATH_SANDBOX_RUNNER is refused (the group or others can write it)", Some("/usr/bin/python3"), Some(&writable)),
        ("PRISMPATH_SANDBOX_RUNNER is refused (the group or others can write it)", Some("/usr/bin/python3"), Some(&others_writable)),
        ("PRISMPATH_SANDBOX_RUNNER is refused (it is not a regular file)", Some("/usr/bin/python3"), Some(&directory)),
        ("PRISMPATH_SANDBOX_RUNNER is refused (the file cannot be read", Some("/usr/bin/python3"), Some(&missing)),
        ("PRISMPATH_SANDBOX_PYTHON is refused (the path is not absolute)", Some("python3"), Some(&good)),
        ("needs both PRISMPATH_SANDBOX_PYTHON and PRISMPATH_SANDBOX_RUNNER", None, Some(&good)),
    ];
    for (reason, python, script) in refused {
        let stdout = answer_with_runner(&arena, &corpus, python, script);
        let answer: Value = serde_json::from_str(&stdout).unwrap();
        let output = &answer["hookSpecificOutput"];
        assert_eq!(output["permissionDecision"], "deny", "{stdout}");
        let text = output["permissionDecisionReason"].as_str().unwrap();
        assert!(text.contains("cause 129 agent:sandbox-unavailable") && text.contains(reason), "{reason}: {stdout}");
    }
}

#[test]
fn a_hook_that_cannot_decide_denies_and_counts_the_error() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let (stdout, code) = run_program(&arena, "default", b"not json", None);
    assert_eq!(code, 0, "a nonzero exit would let Claude Code run the call");
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
    let recorded = std::fs::read_to_string(arena.agent_dir("default").join("hook-errors.jsonl")).unwrap();
    let line: Value = serde_json::from_str(recorded.lines().last().unwrap()).unwrap();
    assert_eq!(line["detail"], "Expecting value: line 1 column 1 (char 0)");
    assert!(line["time"].as_i64().unwrap() > 1_700_000_000);
}

#[test]
fn a_home_whose_policy_is_attested_by_another_key_denies_every_call() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let one = case(&corpus, "generated-000");
    let agent_dir = arena.agent_dir("default");
    let image = std::fs::read(agent_dir.join("policy.core.json")).unwrap();
    support::attest(&agent_dir, &image, "instance"); // a valid envelope, signed by a key that is not the authority
    let (stdout, _) = run_program(&arena, "default", &arena.stdin_bytes(&one["stdin"], "default"), None);
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = answer["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("cause 126 agent:hook-error") && reason.contains("sig:invalid"), "{stdout}");
    let session = one["stdin"]["json"]["session_id"].as_str().unwrap();
    assert!(!agent_dir.join("runs").join(session).exists(), "nothing is decided, so no run is made");
}

#[test]
fn a_home_whose_attestation_was_changed_denies_every_call() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let one = case(&corpus, "generated-000");
    let attestation = arena.agent_dir("default").join("policy.attestation.json");
    let mut sealed = std::fs::read(&attestation).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    std::fs::write(&attestation, sealed).unwrap();
    let (stdout, _) = run_program(&arena, "default", &arena.stdin_bytes(&one["stdin"], "default"), None);
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answer["hookSpecificOutput"]["permissionDecision"], "deny");
}
