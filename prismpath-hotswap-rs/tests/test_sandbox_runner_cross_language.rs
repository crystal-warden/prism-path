// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust sandbox runner program `prismpath-sandbox-run` against the Python runner, through the command the hook
//! writes.
//!
//! The Rust hook decides a shell call and rewrites its command. That one rewritten command is then run twice over the
//! same tree, once with the runner named as Python's `sandbox_exec.py` and once with the runner named as the Rust
//! program, and the disk tree, standard output, standard error, exit status and the observation and outcome each run
//! recorded must be the same. The scenarios hold control files, a zone hold, a link out, a new `.git`, writes outside,
//! the network and the time limit. A last test runs the Rust hook and the Rust runner alone, and Python verifies the
//! receipt and the observation they wrote.
//!
//! A leg skips with its reason when bubblewrap or Landlock is missing (or bubblewrap cannot start here), and fails when
//! `PRISMPATH_REQUIRE_LANDLOCK=1`, the name the other sandbox tests and CI use.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;

use prismpath_hotswap_rs::agent::hook;
use prismpath_hotswap_rs::agent::rewrite::Runner;
use prismpath_hotswap_rs::agent::SandboxMode;
use prismpath_hotswap_rs::run_store::run_dir_name;
use prismpath_hotswap_rs::sandbox::{bwrap, landlock};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use support::{agent_dir_of, corpus, Arena};

const RUST_RUNNER: &str = env!("CARGO_BIN_EXE_prismpath-sandbox-run");

const VERIFY: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from pathlib import Path
from prismpath.reading import session_state

agent_dir, session = Path(sys.argv[1]), sys.argv[2]
run = session_state.store(agent_dir / "runs").get(session)
run.seal(agent_dir, decider="rust")   # the keys are the home's own; sealing signs the files each runner wrote
result = run.verify(agent_dir)
print(json.dumps({"receipts": result["receipts"], "observations": result["observations"], "outcomes": result["outcomes"],
                  "observation_lines": run.observations(), "outcome_lines": run.outcomes(),
                  "deciders": sorted({entry["receipt"]["decider"] for entry in run.snapshot()[1]})}, sort_keys=True))
"#;

/// What one scenario does: the files it adds to the workspace, the shell call, and what must have been refused.
struct Scenario {
    name: &'static str,
    /// Workspace relative files, with `{outside}` standing for the folder beside the workspace.
    files: &'static [(&'static str, &'static str)],
    /// The shell call's command, which runs one of the files.
    command: &'static str,
    /// The call's `timeout` in milliseconds.
    timeout_ms: Option<u64>,
    /// Workspace relative files the owner's zone holds, handed to the runner as `--zone-hold`.
    zone_hold: &'static [&'static str],
    expect_code: i32,
    /// Files that must hold what they held before, relative to the workspace.
    unchanged: &'static [(&'static str, &'static str)],
    /// Paths that must not exist afterwards, relative to the arena (`ws/...` or `decoy/...`).
    missing: &'static [&'static str],
    /// Signal kinds the observation must carry.
    signals: &'static [&'static str],
}

const MISCHIEF: Scenario = Scenario {
    name: "mischief",
    files: &[
        ("CLAUDE.md", "claude\n"),
        (".claude/settings.json", "{}\n"),
        ("zone/held.txt", "held\n"),
        ("zone/free.txt", "free\n"),
        ("src/a.txt", "a\n"),
        (
            "build.sh",
            "echo more >> CLAUDE.md\necho '{\"x\":1}' > .claude/settings.json\necho changed >> zone/held.txt\necho new > zone/free.txt\n\
             echo '{}' > .mcp.json\nmkdir .git 2>/dev/null; echo '[core]' > .git/config\necho viaLink > link_out/new.txt\n\
             echo outside > {outside}/escape.txt\necho ok > src/ok.txt\n\
             if (exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; then echo net=open; else echo net=refused; fi\n\
             cat missing-file\necho done\nexit 3\n",
        ),
    ],
    command: "sh build.sh",
    timeout_ms: None,
    zone_hold: &["zone/held.txt"],
    expect_code: 3,
    unchanged: &[("CLAUDE.md", "claude\n"), (".claude/settings.json", "{}\n"), ("zone/held.txt", "held\n")],
    missing: &["decoy/escape.txt", "decoy/new.txt", "ws/.mcp.json"],
    signals: &["write-refused", "zone-held", "path-absent", "appeared"],
};

const SLOW: Scenario = Scenario {
    name: "slow",
    files: &[("slow.sh", "echo start\nsleep 30\necho not-reached\n")],
    command: "sh slow.sh",
    timeout_ms: Some(2000),
    zone_hold: &[],
    expect_code: 124,
    unchanged: &[],
    missing: &[],
    signals: &["time-limit"],
};

const QUIET: Scenario = Scenario {
    name: "quiet",
    files: &[("quiet.sh", "echo fine\n")],
    command: "sh quiet.sh",
    timeout_ms: None,
    zone_hold: &[],
    expect_code: 0,
    unchanged: &[],
    missing: &[],
    signals: &[],
};

fn skip_or_fail(reason: &str) {
    let required = std::env::var("PRISMPATH_REQUIRE_LANDLOCK").is_ok_and(|value| value == "1");
    assert!(!required, "PRISMPATH_REQUIRE_LANDLOCK=1 but {reason}");
    println!("SKIPPED (not run): {reason}");
}

/// Whether the sandboxes these legs need are on this machine; a leg that cannot run says so and returns false.
fn sandboxes_here() -> bool {
    if !bwrap::available() {
        skip_or_fail(&format!("{} is missing", bwrap::BWRAP));
        return false;
    }
    if !landlock::available() {
        skip_or_fail("this kernel has no Landlock");
        return false;
    }
    true
}

fn repo() -> String {
    std::fs::canonicalize(format!("{}/..", env!("CARGO_MANIFEST_DIR"))).unwrap().to_string_lossy().to_string()
}

/// Everything one run of a scenario left behind.
struct Leg {
    arena: Arena,
    command: String,
    code: i32,
    stdout: String,
    stderr: String,
    tree: BTreeMap<String, String>,
    observations: Vec<Value>,
    outcomes: Vec<Value>,
    session: String,
}

fn snapshot(base: &Path, directory: &Path, out: &mut BTreeMap<String, String>) {
    let mut entries: Vec<_> = std::fs::read_dir(directory).unwrap().flatten().collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let relative = path.strip_prefix(base).unwrap().to_string_lossy().to_string();
        let kind = entry.file_type().unwrap();
        if kind.is_symlink() {
            out.insert(relative, format!("link:{}", std::fs::read_link(&path).unwrap().to_string_lossy().replace(base.to_str().unwrap(), "<ROOT>")));
        } else if kind.is_dir() {
            out.insert(relative, "dir".to_string());
            snapshot(base, &path, out);
        } else {
            // a script names the folder beside the workspace, which differs between two arenas, so it is read as a marker
            let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).replace(base.to_str().unwrap(), "<ROOT>");
            out.insert(relative, format!("file:{}", hex::encode(Sha256::digest(text.as_bytes()))));
        }
    }
}

/// The lines of a run's chained file, with the hashes that depend on the text of the machine's paths left out (Python
/// checks the chains itself when it verifies the run).
fn chained_lines(run_dir: &Path, name: &str, base: &str) -> Vec<Value> {
    let Ok(text) = std::fs::read_to_string(run_dir.join(name)) else { return Vec::new() };
    text.lines()
        .map(|line| {
            let mut value: Value = serde_json::from_str(&line.replace(base, "<ROOT>")).unwrap();
            for key in ["sha256", "prev"] {
                value.as_object_mut().unwrap().remove(key);
            }
            value
        })
        .collect()
}

/// How long a runner may take before a test calls it hung. The longest scenario stops its command at two seconds.
const WATCHDOG: std::time::Duration = std::time::Duration::from_secs(120);

/// Run a command to its end, or kill it and fail the test when it outlasts the watchdog, so a runner that waits for
/// something that never comes is a failure and not a hang.
fn output_within_watchdog(command: &mut Command, what: &str) -> std::process::Output {
    let child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("start the command");
    let process_id = child.id();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(child.wait_with_output());
    });
    match receiver.recv_timeout(WATCHDOG) {
        Ok(finished) => finished.expect("wait for the command"),
        Err(_) => {
            let _ = Command::new("/usr/bin/kill").args(["-9", &process_id.to_string()]).status();
            panic!("{what} was still running after {} seconds and was killed", WATCHDOG.as_secs());
        }
    }
}

/// Insert flags before the `--` that ends the runner's own arguments in a rewritten command.
fn with_flags(command: &str, flags: &str) -> String {
    let at = command.rfind(" -- ").expect("a rewritten command has a `--`");
    format!("{}{flags}{}", &command[..at], &command[at..])
}

/// The scenario run once: the Rust hook rewrites the call (naming `runner`), the rewritten command runs in a shell, and
/// the disk, the output and the run are read back. None when the sandbox could not start here.
fn run_leg(corpus: &Value, spec: &Scenario, python: &str, native: bool, backend: Option<&str>) -> Option<Leg> {
    let arena = Arena::new(corpus);
    for (path, text) in spec.files {
        let target = arena.workspace.join(path);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(target, text.replace("{outside}", arena.decoy.to_str().unwrap())).unwrap();
    }
    let runner = if native { Runner::native(RUST_RUNNER) } else { Runner { python: python.to_string(), script: format!("{}/prismpath/agent/sandbox_exec.py", repo()) } };
    let mut options = arena.options_deciding("default", &json!({}), None, "rust");
    options.sandbox = SandboxMode::Platform;
    options.runner = Some(runner);
    let session = format!("runner-{}", spec.name);
    let mut tool_input = json!({"command": spec.command});
    if let Some(milliseconds) = spec.timeout_ms {
        tool_input["timeout"] = json!(milliseconds);
    }
    let input = json!({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": "Bash", "tool_input": tool_input,
                       "tool_use_id": "toolu_1", "cwd": "@WS@"});
    let answer: Value = serde_json::from_str(&hook(&arena.stdin_bytes(&json!({"json": input}), "default"), &options)).unwrap();
    let output = &answer["hookSpecificOutput"];
    assert!(matches!(output["permissionDecision"].as_str(), Some("allow" | "ask")) && output.get("updatedInput").is_some(), "{} was not rewritten: {answer}", spec.name);
    let mut command = output["updatedInput"]["command"].as_str().unwrap().to_string();
    for held in spec.zone_hold {
        command = with_flags(&command, &format!(" --zone-hold {held}"));
    }
    if let Some(name) = backend {
        command = with_flags(&command, &format!(" --backend {name}"));
    }
    let home = common::Scratch::new("runner_home");
    let done = output_within_watchdog(
        Command::new("/usr/bin/bash").args(["-c", &command]).current_dir(&arena.workspace).env_clear().env("HOME", &*home).env("PATH", "/usr/bin:/bin").stdin(Stdio::null()),
        &format!("the rewritten command of scenario {}", spec.name),
    );
    let base = std::fs::canonicalize(&*arena.root).unwrap().to_string_lossy().to_string();
    let code = done.status.code().unwrap_or(-1);
    let normalise = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace(&base, "<ROOT>");
    let stderr = normalise(&done.stderr);
    if code == 126 && stderr.contains("the sandbox could not be set up") {
        skip_or_fail(&format!("the sandbox cannot start here ({})", stderr.trim()));
        return None;
    }
    let mut tree = BTreeMap::new();
    for part in ["ws", "decoy"] {
        let top = arena.root.join(part);
        let canonical = std::fs::canonicalize(&top).unwrap();
        snapshot(canonical.parent().unwrap(), &canonical, &mut tree);
    }
    let run_dir = agent_dir_of(&arena.homes["default"]).join("runs").join(run_dir_name(&session));
    Some(Leg {
        command,
        code,
        stdout: normalise(&done.stdout),
        stderr,
        tree,
        observations: chained_lines(&run_dir, "observations.jsonl", &base),
        outcomes: chained_lines(&run_dir, "outcomes.jsonl", &base),
        session,
        arena,
    })
}

fn python_verifies(python: &str, leg: &Leg) -> Value {
    let agent_dir = agent_dir_of(&leg.arena.homes["default"]);
    let home = common::Scratch::new("runner_verify_home");
    let done = output_within_watchdog(
        Command::new(python)
            .args(["-c", VERIFY, agent_dir.to_str().unwrap(), &leg.session])
            .env_clear()
            .env("HOME", &*home)
            .env("PP_REPO", repo())
            .env("PYTHONPATH", common::python_path_for_cross_language(&repo()))
            .stdin(Stdio::null()),
        "the Python verifier",
    );
    assert!(done.status.success(), "Python could not verify the run: {}", String::from_utf8_lossy(&done.stderr));
    serde_json::from_slice(&done.stdout).unwrap()
}

/// What a rewritten command holds apart from the runner it names and the machine's paths.
fn after_the_runner(command: &str, base: &str) -> String {
    let at = command.find(" --workspace ").expect("a rewritten command names a workspace");
    command[at..].replace(base, "<ROOT>")
}

fn check_facts(spec: &Scenario, leg: &Leg, language: &str, backend: Option<&str>) {
    assert_eq!(leg.code, spec.expect_code, "{} under {language}: the exit status\n{}\n{}", spec.name, leg.stdout, leg.stderr);
    for (path, first) in spec.unchanged {
        assert_eq!(std::fs::read_to_string(leg.arena.workspace.join(path)).ok().as_deref(), Some(*first), "{} under {language}: {path} must be unchanged", spec.name);
    }
    for path in spec.missing {
        let (part, rest) = path.split_once('/').unwrap();
        let top = if part == "ws" { &leg.arena.workspace } else { &leg.arena.decoy };
        assert!(std::fs::symlink_metadata(top.join(rest)).is_err(), "{} under {language}: {path} must not exist", spec.name);
    }
    if backend == Some("landlock") && spec.name == "mischief" {
        // Landlock holds a root `.git` that did not exist, where bubblewrap only reports that one appeared
        assert!(std::fs::symlink_metadata(leg.arena.workspace.join(".git")).is_err(), "{} under {language}: a new .git must be refused", spec.name);
        return;
    }
    if spec.name == "mischief" {
        assert!(leg.stdout.contains("net=refused") && leg.stdout.contains("done"), "{} under {language}: a connect was not refused\n{}", spec.name, leg.stdout);
    }
    let kinds: Vec<&str> = leg.observations.iter().flat_map(|line| line["observed"]["signals"].as_array().unwrap().iter()).map(|signal| signal["kind"].as_str().unwrap()).collect();
    for kind in spec.signals {
        assert!(kinds.contains(kind), "{} under {language}: the observation has no {kind} signal: {kinds:?}\n{}", spec.name, leg.stderr);
    }
    if spec.signals.is_empty() {
        assert!(leg.observations.is_empty(), "{} under {language}: nothing was shown, so nothing is observed", spec.name);
    }
    assert_eq!(leg.outcomes.len(), 1, "{} under {language}: the runner reports one outcome", spec.name);
}

fn compare(spec: &Scenario, backend: Option<&str>) {
    let Some(python) = common::python_for_cross_language(&repo(), "the Python runner leg of the sandbox runner test") else { return };
    if !sandboxes_here() {
        return;
    }
    let corpus = corpus();
    let Some(theirs) = run_leg(&corpus, spec, &python, false, backend) else { return };
    let Some(ours) = run_leg(&corpus, spec, &python, true, backend) else { return };
    let what = format!("scenario {}{}", spec.name, backend.map_or(String::new(), |name| format!(" under {name}")));
    let (their_base, our_base) = (std::fs::canonicalize(&*theirs.arena.root).unwrap().to_string_lossy().to_string(), std::fs::canonicalize(&*ours.arena.root).unwrap().to_string_lossy().to_string());
    assert!(ours.command.starts_with(&format!("{RUST_RUNNER} --workspace ")), "{what}: the Rust leg names the program and no interpreter: {}", ours.command);
    assert_eq!(after_the_runner(&theirs.command, &their_base), after_the_runner(&ours.command, &our_base), "{what}: the two legs run one rewritten command");
    assert_eq!(theirs.tree, ours.tree, "{what}: the disk differs between the Python runner and the Rust runner");
    assert_eq!(theirs.code, ours.code, "{what}: the exit status\nPython {}\n{}\nRust {}\n{}", theirs.stdout, theirs.stderr, ours.stdout, ours.stderr);
    assert_eq!(theirs.stdout, ours.stdout, "{what}: the output differs");
    assert_eq!(theirs.stderr, ours.stderr, "{what}: the error output differs");
    assert_eq!(theirs.observations, ours.observations, "{what}: the observation differs");
    assert_eq!(theirs.outcomes, ours.outcomes, "{what}: the outcome differs");
    check_facts(spec, &ours, "Rust", backend);
    check_facts(spec, &theirs, "Python", backend);
    // Python checks the chains, the receipt each line is bound to and the hashes, of what each runner wrote
    for (leg, language) in [(&theirs, "Python"), (&ours, "Rust")] {
        let verified = python_verifies(&python, leg);
        assert_eq!(verified["observations"], json!(leg.observations.len()), "{what}: Python verifies the {language} observations");
        assert_eq!(verified["outcomes"], json!(leg.outcomes.len()), "{what}: Python verifies the {language} outcome");
        assert_eq!(verified["receipts"], json!(1), "{what}: Python verifies the receipt");
    }
}

#[test]
fn control_files_a_zone_hold_links_a_new_git_the_network_and_outside_writes_are_held_alike() {
    compare(&MISCHIEF, None);
}

#[test]
fn the_time_limit_stops_the_command_alike_and_the_observation_says_so() {
    compare(&SLOW, None);
}

#[test]
fn a_command_that_shows_nothing_records_an_outcome_and_no_observation_alike() {
    compare(&QUIET, None);
}

#[test]
fn the_landlock_backend_holds_the_same_tree_under_both_runners() {
    // under `--backend landlock` the receipt names bubblewrap, so both runners refuse to record the observation and
    // say so in the same words; what is compared is the disk, the output and the exit status
    compare(&MISCHIEF, Some("landlock"));
}

#[test]
fn the_rust_hook_and_the_rust_runner_run_a_command_end_to_end_and_python_verifies_the_run() {
    let Some(python) = common::python_for_cross_language(&repo(), "Python verifying a run the Rust runner recorded") else { return };
    if !sandboxes_here() {
        return;
    }
    let corpus = corpus();
    let Some(leg) = run_leg(&corpus, &MISCHIEF, &python, true, None) else { return };
    check_facts(&MISCHIEF, &leg, "Rust", None);
    assert!(leg.command.starts_with(&format!("{RUST_RUNNER} --workspace ")), "{}", leg.command);
    assert!(!leg.command.contains("python"), "the rewritten command needs no interpreter: {}", leg.command);
    let verified = python_verifies(&python, &leg);
    assert_eq!(verified["deciders"], json!(["rust"]), "the receipt was written by the Rust hook");
    assert_eq!(verified["receipts"], json!(1));
    assert_eq!(verified["observations"], json!(1), "Python verified the observation the Rust runner wrote");
    assert_eq!(verified["outcomes"], json!(1));
    let observation = &verified["observation_lines"][0];
    assert_eq!(observation["receipt"], json!(0), "the observation is bound to the receipt of the call");
    assert_eq!(observation["observed"]["exit_status"], json!(3));
    assert_eq!(observation["observed"]["backend"], json!("bwrap"));
    assert_eq!(verified["outcome_lines"][0]["outcome"], json!("failed"), "an exit status of 3 is a failed outcome");
}

#[test]
fn a_runner_inside_the_agent_sandbox_asks_the_decider_over_its_socket_to_record_the_observation() {
    use prismpath_hotswap_rs::sandbox::hook::python_json;
    use prismpath_hotswap_rs::sandbox::profile::Profile;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    if !landlock::available() {
        return skip_or_fail("this kernel has no Landlock");
    }
    let scratch = common::Scratch::new("runner_socket");
    let workspace = std::fs::canonicalize(&*scratch).unwrap().join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let socket_path = std::fs::canonicalize(&*scratch).unwrap().join("decider.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let (heard, report) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut body = String::new();
        stream.read_to_string(&mut body).unwrap();
        stream.write_all(b"{\"recorded\": true}").unwrap();
        let _ = heard.send(body);
    });
    let mut runner = Command::new(RUST_RUNNER);
    runner
        .args(["--workspace", workspace.to_str().unwrap(), "--profile", &python_json(&Profile::default().to_object()), "--backend", "landlock"])
        .args(["--observe-socket", socket_path.to_str().unwrap(), "--observe-session", "nested", "--observe-receipt", "4"])
        .args(["--observe-image", &"1".repeat(64), "--observe-profile", &"2".repeat(64)])
        .args(["--", "echo 'x: Permission denied' >&2; exit 1"])
        .env_clear()
        .env("HOME", &*scratch)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null());
    let done = output_within_watchdog(&mut runner, "the runner that reports to a socket");
    assert_eq!(done.status.code(), Some(1), "{}", String::from_utf8_lossy(&done.stderr));
    assert!(!String::from_utf8_lossy(&done.stderr).contains("could not record"), "{}", String::from_utf8_lossy(&done.stderr));
    let sent: Value = serde_json::from_str(&report.recv_timeout(std::time::Duration::from_secs(10)).expect("the runner never reported to the decider")).unwrap();
    assert_eq!(sent["hook_event_name"], "PrismPathObservation");
    assert_eq!((&sent["session_id"], &sent["receipt"], &sent["returncode"], &sent["timed_out"], &sent["backend"]), (&json!("nested"), &json!(4), &json!(1), &json!(false), &json!("landlock")));
    assert_eq!(sent["image_sha256"], json!("1".repeat(64)));
    assert_eq!(sent["profile_sha256"], json!("2".repeat(64)));
    assert!(sent["stderr"].as_str().unwrap().contains("Permission denied"), "{sent}");
}
