// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The process limit of the per call sandbox and the way it is held (`src/sandbox/process_limit.rs`, the port of
//! `prismpath/agent/process_limit.py`). The choice is tried on a made up cgroup tree. The behaviour is tried on the real
//! host, where a leg skips with its reason when the user has no delegated cgroup or no reachable systemd manager, and is
//! then compared with the Python runner: the same method named and the same number of tasks started.

use crate::common::{python_for_cross_language, python_path_for_cross_language, Scratch};
use crate::Case;
use prismpath_hotswap_rs::sandbox::bwrap;
use prismpath_hotswap_rs::sandbox::landlock;
use prismpath_hotswap_rs::sandbox::landlock_run::run_landlock_by;
use prismpath_hotswap_rs::sandbox::process_limit as limit;
use prismpath_hotswap_rs::sandbox::profile::Profile;
use prismpath_hotswap_rs::sandbox::{ControlPaths, SandboxResult};
use std::path::Path;
use std::process::{Child, Command, Stdio};

const ALLOWANCE: u32 = 8;
/// Starts children that wait, until the kernel refuses one, then says how many it got. It waits first so the user's other
/// tasks have time to end. The same text as the Python test's, so the two runners are asked the same thing.
const COUNT_SCRIPT: &str = "python3 -c \"
import os, time
time.sleep(1.2)
release, hold = os.pipe()
started = 0
try:
    while True:
        if os.fork() == 0:
            os.read(release, 1)
            os._exit(0)
        started += 1
except BlockingIOError:
    print('started', started)
\"
";

pub fn cases() -> Vec<Case> {
    vec![
        ("process_limit_candidates_stop_at_the_delegated_service", candidates_stop_at_the_delegated_service),
        ("process_limit_a_cgroup_of_another_owner_is_never_a_candidate", another_owner_is_never_a_candidate),
        ("process_limit_no_candidate_without_a_unified_hierarchy", no_candidate_without_a_unified_hierarchy),
        ("process_limit_a_child_without_the_pids_controller_is_not_used", a_child_without_pids_is_not_used),
        ("process_limit_a_list_ending_in_rlimit_always_holds", a_list_ending_in_rlimit_always_holds),
        ("process_limit_cgroup_is_exact_under_landlock_and_leaves_nothing", cgroup_exact_under_landlock),
        ("process_limit_cgroup_is_exact_under_bwrap", cgroup_exact_under_bwrap),
        ("process_limit_scope_is_exact_under_landlock", scope_exact_under_landlock),
        ("process_limit_scope_is_exact_under_bwrap", scope_exact_under_bwrap),
        ("process_limit_scope_hands_bwrap_none_of_the_callers_environment", scope_hands_bwrap_no_environment),
        ("process_limit_rlimit_fallback_is_named_and_still_stops_a_fork", rlimit_fallback_named_and_holds),
        ("process_limit_both_runners_name_the_same_method_and_start_the_same_count", both_runners_agree),
    ]
}

fn fake_tree() -> (Scratch, std::path::PathBuf, String, u32) {
    let uid = unsafe { libc::geteuid() };
    let own = format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/app-x.scope");
    let scratch = Scratch::new("limit_tree");
    let root = scratch.join("cgroup");
    std::fs::create_dir_all(root.join(own.trim_start_matches('/'))).unwrap();
    std::fs::write(root.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    (scratch, root, own, uid)
}

fn candidates_stop_at_the_delegated_service() {
    let (_keep, root, own, uid) = fake_tree();
    let names: Vec<String> = limit::candidate_parents(&root, Some(&own), Some(uid)).iter().map(|path| path.file_name().unwrap().to_string_lossy().to_string()).collect();
    assert_eq!(names, ["app-x.scope".to_string(), "app.slice".to_string(), format!("user@{uid}.service")]);
}

fn another_owner_is_never_a_candidate() {
    let (_keep, root, own, uid) = fake_tree();
    assert!(limit::candidate_parents(&root, Some(&own), Some(uid + 1)).is_empty());
}

fn no_candidate_without_a_unified_hierarchy() {
    let (_keep, root, own, uid) = fake_tree();
    std::fs::remove_file(root.join("cgroup.controllers")).unwrap();
    assert!(limit::candidate_parents(&root, Some(&own), Some(uid)).is_empty());
}

fn a_child_without_pids_is_not_used() {
    let (_keep, root, own, uid) = fake_tree();
    let parents = limit::candidate_parents(&root, Some(&own), Some(uid));
    let count = |path: &Path| std::fs::read_dir(path).unwrap().count();
    let before = count(&parents[0]);
    assert!(limit::make_child(&parents[0], 5).is_none());
    assert_eq!(count(&parents[0]), before, "a child that cannot limit tasks must not be left behind");
}

fn a_list_ending_in_rlimit_always_holds() {
    let nowhere = Scratch::new("limit_nowhere");
    let root = nowhere.join("no-cgroups-here");
    let held = limit::acquire(5, 0, &["cgroup", "rlimit"], Some(&root)).unwrap();
    assert!(held.method == "rlimit" && held.uses_rlimit() && held.prefix(true, false).is_empty() && held.procs_file().is_none());
    assert!(limit::acquire(5, 0, &["nonsense"], None).is_err());
    assert!(limit::acquire(0, 0, &["rlimit"], None).is_err());
    assert!(limit::acquire(5, 0, &["cgroup"], Some(&root)).is_err(), "a list with nothing that holds must refuse");
}

// ------------------------------------------------------------------------------------------------ the behaviour
/// Other tasks of this user that come and go while a command runs.
struct Churn {
    children: Vec<Child>,
}

impl Churn {
    fn start() -> Churn {
        let mut children = vec![Command::new("bash").args(["-c", "while :; do sleep 0.005; done"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap()];
        for _ in 0..20 {
            children.push(Command::new("sleep").arg("0.7").spawn().unwrap());
        }
        Churn { children }
    }
}

impl Drop for Churn {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn profile() -> Profile {
    Profile { max_processes: ALLOWANCE, timeout_s: 30, ..Profile::default() }
}

fn started(done: &SandboxResult) -> u32 {
    assert_eq!(done.returncode, 0, "{}", String::from_utf8_lossy(&done.stderr));
    String::from_utf8_lossy(&done.stdout).split_whitespace().last().unwrap().parse().unwrap()
}

fn landlock_run(methods: &[&str], command: &str) -> Option<SandboxResult> {
    if !landlock::available() {
        println!("SKIPPED (not run): this kernel has no Landlock");
        return None;
    }
    let workspace = Scratch::new("limit_ws");
    Some(run_landlock_by(command, &workspace, &profile(), b"", "", &ControlPaths::default(), methods).unwrap())
}

fn bwrap_run(methods: &[&str], command: &str) -> Option<SandboxResult> {
    if !bwrap::available() {
        println!("SKIPPED (not run): {} is missing", bwrap::BWRAP);
        return None;
    }
    let workspace = Scratch::new("limit_ws");
    let argv = [bwrap::SHELL.to_string(), "-c".to_string(), command.to_string()];
    match bwrap::run_sandboxed_by(&argv, &workspace, &profile(), b"", &workspace.display().to_string(), "", "", &ControlPaths::default(), methods) {
        Ok(done) => Some(done),
        Err(why) => {
            println!("SKIPPED (not run): bubblewrap cannot start here ({why})");
            None
        }
    }
}

fn have_cgroup() -> bool {
    let present = limit::cgroup_parent(None).is_some();
    if !present {
        println!("NOT ON THIS HOST: the user has no delegated cgroup to write here");
    }
    present
}

fn have_scope() -> bool {
    let present = limit::scope_available();
    if !present {
        println!("NOT ON THIS HOST: the user's systemd manager cannot be reached here");
    }
    present
}

/// The cgroups below the user's parent that this process made.
fn ours(parent: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(parent).unwrap().flatten().map(|entry| entry.file_name().to_string_lossy().to_string()).filter(|name| name.starts_with(&format!("{}{}-", limit::CGROUP_NAME_PREFIX, std::process::id()))).collect();
    names.sort();
    names
}

fn cgroup_exact_under_landlock() {
    if !have_cgroup() {
        return;
    }
    let parent = limit::cgroup_parent(None).unwrap();
    let before = ours(&parent);
    let churn = Churn::start();
    let Some(done) = landlock_run(&["cgroup", "rlimit"], COUNT_SCRIPT) else { return };
    drop(churn);
    assert_eq!(done.limit_method, "cgroup");
    assert_eq!(started(&done), ALLOWANCE - 1, "the command's own first task and the seven it started are the eight");
    let left = landlock_run(&["cgroup"], "(sleep 30 &) ; echo started").unwrap();
    assert_eq!(left.returncode, 0);
    assert_eq!(ours(&parent), before, "a cgroup call must leave no cgroup behind");
}

fn cgroup_exact_under_bwrap() {
    if !have_cgroup() {
        return;
    }
    let churn = Churn::start();
    let Some(done) = bwrap_run(&["cgroup", "rlimit"], COUNT_SCRIPT) else { return };
    drop(churn);
    assert_eq!(done.limit_method, "cgroup");
    assert_eq!(started(&done), ALLOWANCE - 1, "bwrap's own two tasks are not counted");
}

fn scope_exact_under_landlock() {
    if !have_scope() {
        return;
    }
    let churn = Churn::start();
    let Some(done) = landlock_run(&["systemd-scope", "rlimit"], COUNT_SCRIPT) else { return };
    drop(churn);
    assert_eq!(done.limit_method, "systemd-scope");
    assert_eq!(started(&done), ALLOWANCE - 1);
}

fn scope_exact_under_bwrap() {
    if !have_scope() {
        return;
    }
    let churn = Churn::start();
    let Some(done) = bwrap_run(&["systemd-scope", "rlimit"], COUNT_SCRIPT) else { return };
    drop(churn);
    assert_eq!(done.limit_method, "systemd-scope");
    assert_eq!(started(&done), ALLOWANCE - 1);
}

fn scope_hands_bwrap_no_environment() {
    if !have_scope() {
        return;
    }
    std::env::set_var("PRISMPATH_LIMIT_SECRET", "kept-out");
    let shown = bwrap_run(&["systemd-scope"], "cat /proc/1/environ /proc/self/environ | tr '\\0' '\\n'");
    std::env::remove_var("PRISMPATH_LIMIT_SECRET");
    let Some(done) = shown else { return };
    assert_eq!(done.limit_method, "systemd-scope");
    let text = String::from_utf8_lossy(&done.stdout).to_string();
    assert!(!text.contains("kept-out") && !text.contains("XDG_RUNTIME_DIR"), "the sandbox saw the caller's environment: {text}");
}

fn rlimit_fallback_named_and_holds() {
    if let Some(done) = landlock_run(&["rlimit"], "for i in $(seq 300); do sleep 5 & done; wait") {
        assert_eq!(done.limit_method, "rlimit");
        let text = String::from_utf8_lossy(&done.stderr).to_string();
        assert!(text.contains("retry") || text.contains("Resource temporarily unavailable") || text.contains("Cannot fork"), "{text}");
    }
    if let Some(done) = bwrap_run(&["rlimit"], "for i in $(seq 1 40); do sleep 3 & done; wait") {
        assert_eq!(done.limit_method, "rlimit");
        assert!(String::from_utf8_lossy(&done.stderr).contains("Resource temporarily unavailable"));
    }
}

/// What the Python runner says for the same call: the method it named and the tasks it started.
fn python_answer(python: &str, repo: &str, home: &Path, backend: &str, method: &str) -> Option<(String, u32)> {
    const SCRIPT: &str = r#"
import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[4])      # -I ignores PYTHONPATH, and this checkout's code is the code under test
from prismpath.agent import sandbox_exec
from prismpath.agent.profile import Profile
backend, method, script = sys.argv[1], sys.argv[2], sys.argv[3]
workspace = Path(tempfile.mkdtemp())
profile = Profile(max_processes=8, timeout_s=30)
methods = (method, "rlimit")
try:
    if backend == "landlock":
        done = sandbox_exec.run_landlock(script, workspace, profile, limit_methods=methods)
    else:
        done = sandbox_exec.run_sandboxed(["/usr/bin/bash", "-c", script], workspace, profile, limit_methods=methods)
except sandbox_exec.SandboxUnavailable:
    print(json.dumps(None))
    sys.exit(0)
print(json.dumps([done.limit_method, int(done.stdout.split()[-1])]))
"#;
    let output = Command::new(python)
        .args(["-I", "-c", SCRIPT, backend, method, COUNT_SCRIPT, repo])
        .env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("PYTHONPATH", python_path_for_cross_language(repo))
        .envs(["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"].iter().filter_map(|name| std::env::var(name).ok().map(|value| (name.to_string(), value))))
        .output()
        .expect("run the Python runner");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    answer.as_array().map(|pair| (pair[0].as_str().unwrap().to_string(), pair[1].as_u64().unwrap() as u32))
}

fn both_runners_agree() {
    let repo = std::fs::canonicalize(format!("{}/..", env!("CARGO_MANIFEST_DIR"))).unwrap().to_string_lossy().to_string();
    let Some(python) = python_for_cross_language(&repo, "the process limit leg") else { return };
    let home = Scratch::new("limit_home");
    for method in ["cgroup", "systemd-scope", "rlimit"] {
        let usable = match method {
            "cgroup" => limit::cgroup_parent(None).is_some(),
            "systemd-scope" => limit::scope_available(),
            _ => true,
        };
        if !usable {
            println!("NOT ON THIS HOST: {method} cannot hold a limit here");
            continue;
        }
        for backend in ["landlock", "bwrap"] {
            let rust = if backend == "landlock" { landlock_run(&[method, "rlimit"], COUNT_SCRIPT) } else { bwrap_run(&[method, "rlimit"], COUNT_SCRIPT) };
            let Some(rust) = rust else { continue };
            let Some((python_method, python_started)) = python_answer(&python, &repo, &home, backend, method) else { continue };
            assert_eq!(rust.limit_method, python_method, "{backend} under {method}: the two runners name different methods");
            assert_eq!(rust.limit_method, method);
            if method != "rlimit" {
                assert_eq!(started(&rust), python_started, "{backend} under {method}: the two runners start different counts");
                assert_eq!(python_started, ALLOWANCE - 1);
            }
            println!("process limit: both runners agree under {method} with {backend}");
        }
    }
}
