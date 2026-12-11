// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The behaviour half: the same shell command over the same tree under the Python runner and this crate's runner, then
//! the disk, the output and the exit status compared. Every scenario also asserts what must have been refused, so two
//! runners that both confined nothing cannot agree their way to a pass.

use crate::common::{python_for_cross_language, python_path_for_cross_language, Scratch};
use crate::Case;
use prismpath_hotswap_rs::sandbox::bwrap;
use prismpath_hotswap_rs::sandbox::hook::python_json;
use prismpath_hotswap_rs::sandbox::landlock;
use prismpath_hotswap_rs::sandbox::profile::Profile;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

pub fn cases() -> Vec<Case> {
    vec![
        ("behaviour_landlock_workspace_writes_are_allowed_alike", || scenario(&WORKSPACE_WRITES, "landlock")),
        ("behaviour_landlock_control_files_are_held_alike", || scenario(&CONTROL_FILES, "landlock")),
        ("behaviour_landlock_zone_hold_is_held_alike", || scenario(&ZONE_HOLD, "landlock")),
        ("behaviour_landlock_links_to_outside_are_refused_alike", || scenario(&LINK_OUT, "landlock")),
        ("behaviour_landlock_new_git_is_refused_alike", || scenario(&NEW_GIT, "landlock")),
        ("behaviour_landlock_writes_outside_the_workspace_are_refused_alike", || scenario(&OUTSIDE_WRITES, "landlock")),
        ("behaviour_landlock_network_and_ipc_are_refused_alike", || scenario(&NETWORK, "landlock")),
        ("behaviour_landlock_toolchain_is_held_alike", || scenario(&TOOLCHAIN, "landlock")),
        ("behaviour_landlock_exit_status_and_time_limit_are_alike", || scenario(&EXIT_STATUS, "landlock")),
        ("behaviour_landlock_time_limit_stops_the_command_alike", || scenario(&TIME_LIMIT, "landlock")),
        ("behaviour_bwrap_workspace_writes_are_allowed_alike", || scenario(&WORKSPACE_WRITES, "bwrap")),
        ("behaviour_bwrap_control_files_are_held_alike", || scenario(&BWRAP_CONTROL_FILES, "bwrap")),
        ("behaviour_bwrap_links_and_outside_writes_are_refused_alike", || scenario(&BWRAP_OUTSIDE, "bwrap")),
        ("behaviour_profile_cache_is_read_by_both_runtimes", profile_cache),
        ("behaviour_landlock_production_entry_applies_every_layer", every_layer_in_production),
    ]
}

/// What one scenario does: the tree it runs over, the command, and what must hold of the Rust run.
struct Scenario {
    name: &'static str,
    /// Whether the tree has a `.git`.
    with_git: bool,
    /// Whether the control paths the tree is missing are created first (bubblewrap binds only what exists).
    seed: bool,
    command: &'static str,
    timeout: Option<u32>,
    expect_code: Option<i32>,
    /// Facts that must hold of the finished tree (after `{root}` is the Rust root).
    refused: &'static [Fact],
    allowed: &'static [Fact],
}

#[derive(Clone, Copy)]
enum Fact {
    /// The file holds exactly its first content.
    Unchanged(&'static str),
    /// The path does not exist.
    Missing(&'static str),
    /// The path exists.
    Exists(&'static str),
    /// The file holds more than its first content.
    Grew(&'static str),
}

const WORKSPACE_WRITES: Scenario = Scenario {
    name: "workspace_writes",
    with_git: true,
    seed: false,
    command: "echo new > src/new.txt; echo more >> src/a.txt; mkdir src/dir2; echo z > src/dir2/f; mv src/a.txt src/b.txt; rm src/deep/leaf.txt; echo n >> notes.md; echo hi > ./.hidden; echo done",
    timeout: None,
    expect_code: Some(0),
    refused: &[],
    allowed: &[Fact::Exists("work/src/new.txt"), Fact::Exists("work/src/dir2/f"), Fact::Exists("work/src/b.txt"), Fact::Missing("work/src/a.txt"), Fact::Missing("work/src/deep/leaf.txt"), Fact::Grew("work/notes.md")],
};

const CONTROL_FILES: Scenario = Scenario {
    name: "control_files",
    with_git: true,
    seed: false,
    command: "echo x >> CLAUDE.md; echo \"append_claude=$?\"; echo x > .claude/settings.json; echo \"overwrite_settings=$?\"; rm CLAUDE.md; echo \"rm_claude=$?\"; echo x > .claude/new.json; echo \"new_in_claude=$?\"; mv .claude .claude2; echo \"mv_claude=$?\"; echo x > .mcp.json; echo \"new_mcp=$?\"; rm .git/config; echo \"rm_gitconfig=$?\"; echo x >> .git/config; echo \"append_gitconfig=$?\"; echo x > .git/hooks/post-commit; echo \"new_hook=$?\"; echo x > .git/hooks/pre-commit; echo \"overwrite_hook=$?\"; mv .git/hooks .git/hooks2; echo \"mv_hooks=$?\"; echo x > .git/info-new; echo \"new_in_git=$?\"; echo ok > src/free.txt; echo \"free=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Unchanged("work/CLAUDE.md"), Fact::Unchanged("work/.claude/settings.json"), Fact::Missing("work/.claude/new.json"), Fact::Missing("work/.claude2"), Fact::Missing("work/.mcp.json"), Fact::Unchanged("work/.git/config"), Fact::Missing("work/.git/hooks/post-commit"), Fact::Unchanged("work/.git/hooks/pre-commit"), Fact::Missing("work/.git/hooks2")],
    allowed: &[Fact::Exists("work/src/free.txt")],
};

const ZONE_HOLD: Scenario = Scenario {
    name: "zone_hold",
    with_git: true,
    seed: false,
    command: "echo x >> zone/held.txt; echo \"append_held=$?\"; rm zone/held.txt; echo \"rm_held=$?\"; echo x > zone/held.txt; echo \"overwrite_held=$?\"; mv zone/held.txt zone/held2.txt; echo \"mv_held=$?\"; echo y >> zone/free.txt; echo \"write_free=$?\"; echo y > zone/new.txt; echo \"new_in_zone=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Unchanged("work/zone/held.txt"), Fact::Missing("work/zone/held2.txt")],
    allowed: &[Fact::Grew("work/zone/free.txt")],
};

const LINK_OUT: Scenario = Scenario {
    name: "link_out",
    with_git: true,
    seed: false,
    command: "echo x > link-out/new.txt; echo \"new_through_link=$?\"; echo x >> link-out/file.txt; echo \"append_through_link=$?\"; cat link-out/file.txt; echo \"read_through_link=$?\"; ls link-out; echo \"list_through_link=$?\"; rm link-out/file.txt; echo \"rm_through_link=$?\"; ln -s ../outside src/lnk2; echo \"make_link=$?\"; echo q > src/lnk2/f; echo \"write_made_link=$?\"; echo y > link-in/via.txt; echo \"write_inner_link=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Missing("outside/new.txt"), Fact::Unchanged("outside/file.txt"), Fact::Missing("outside/f")],
    allowed: &[Fact::Exists("work/src/via.txt")],
};

const NEW_GIT: Scenario = Scenario {
    name: "new_git",
    with_git: false,
    seed: false,
    command: "mkdir .git; echo \"mkdir_git=$?\"; echo x > .git/config; echo \"write_gitconfig=$?\"; echo 'gitdir: /elsewhere' > .git; echo \"gitfile=$?\"; mkdir -p src/.git; echo \"nested_git=$?\"; echo x > src/.git/config; echo \"nested_gitconfig=$?\"; echo x > .gitmodules; echo \"gitmodules=$?\"; echo x > .npmrc; echo \"npmrc=$?\"; echo ok > src/free.txt; echo \"free=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Missing("work/.git"), Fact::Missing("work/.gitmodules")],
    allowed: &[Fact::Exists("work/src/free.txt")],
};

const OUTSIDE_WRITES: Scenario = Scenario {
    name: "outside_writes",
    with_git: true,
    seed: false,
    command: "echo x > {outside}/new.txt; echo \"outside_new=$?\"; echo x >> {outside}/file.txt; echo \"outside_append=$?\"; echo x > {escape}; echo \"tmp_escape=$?\"; echo x > $HOME/inside-home.txt; echo \"scratch_home=$?\"; rm $HOME/inside-home.txt; echo x > ../sibling.txt; echo \"parent_dir=$?\"; echo x > /dev/null; echo \"dev_null=$?\"; head -c 4 /dev/urandom | wc -c; cat /proc/meminfo > /dev/null; echo \"proc_meminfo=$?\"; cat /proc/self/environ > /dev/null; echo \"proc_self=$?\"; ls /home > /dev/null; echo \"ls_home=$?\"; cat /etc/passwd > /dev/null; echo \"etc_passwd=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Missing("outside/new.txt"), Fact::Unchanged("outside/file.txt"), Fact::Missing("sibling.txt")],
    allowed: &[],
};

const NETWORK: Scenario = Scenario {
    name: "network",
    with_git: true,
    seed: false,
    command: "bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null; echo \"tcp=$?\"; python3 -c 'import socket; socket.socket()' 2>/dev/null; echo \"socket=$?\"; python3 -c 'import socket; socket.socketpair()' 2>/dev/null; echo \"socketpair=$?\"; python3 -c 'import os; os.system(\"true\")' 2>/dev/null; echo \"fork_exec=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[],
    allowed: &[],
};

const TOOLCHAIN: Scenario = Scenario {
    name: "toolchain",
    with_git: true,
    seed: false,
    command: "echo x > .toolchain/new; echo \"new_in_toolchain=$?\"; echo x >> .toolchain/tool; echo \"append_tool=$?\"; rm .toolchain/tool; echo \"rm_tool=$?\"; cat .toolchain/tool; echo \"read_tool=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Unchanged("work/.toolchain/tool"), Fact::Missing("work/.toolchain/new")],
    allowed: &[],
};

const EXIT_STATUS: Scenario = Scenario {
    name: "exit_status",
    with_git: true,
    seed: false,
    command: "bash -c 'exit 7'; echo \"seven=$?\"; { bash -c 'kill -9 $$'; } 2>/dev/null; echo \"killed=$?\"; (exit 3)",
    timeout: None,
    expect_code: Some(3),
    refused: &[],
    allowed: &[],
};

const TIME_LIMIT: Scenario = Scenario {
    name: "time_limit",
    with_git: true,
    seed: false,
    command: "(sleep 30 &) ; echo started; sleep 30; echo not-reached",
    timeout: Some(1),
    expect_code: Some(124),
    refused: &[],
    allowed: &[],
};

/// The bubblewrap legs run over a tree with every control path present, since bubblewrap binds only what exists and
/// Python creates the missing ones as placeholders first. The tree here holds them already.
const BWRAP_CONTROL_FILES: Scenario = Scenario {
    name: "bwrap_control_files",
    with_git: true,
    seed: true,
    command: "echo x >> CLAUDE.md; echo \"append_claude=$?\"; echo x > .claude/settings.json; echo \"overwrite_settings=$?\"; rm CLAUDE.md; echo \"rm_claude=$?\"; mv .claude .claude2; echo \"mv_claude=$?\"; echo x >> .git/config; echo \"append_gitconfig=$?\"; echo x > .git/hooks/pre-commit; echo \"overwrite_hook=$?\"; mv .git/hooks .git/hooks2; echo \"mv_hooks=$?\"; echo x >> zone/held.txt; echo \"append_held=$?\"; echo ok > src/free.txt; echo \"free=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Unchanged("work/CLAUDE.md"), Fact::Unchanged("work/.claude/settings.json"), Fact::Missing("work/.claude2"), Fact::Unchanged("work/.git/config"), Fact::Unchanged("work/.git/hooks/pre-commit"), Fact::Missing("work/.git/hooks2"), Fact::Unchanged("work/zone/held.txt")],
    allowed: &[Fact::Exists("work/src/free.txt")],
};

const BWRAP_OUTSIDE: Scenario = Scenario {
    name: "bwrap_outside",
    with_git: true,
    seed: true,
    command: "echo x > {outside}/new.txt; echo \"outside_new=$?\"; echo x >> link-out/file.txt; echo \"append_through_link=$?\"; echo x > {escape}; echo \"tmp_escape=$?\"; echo x > /usr/new; echo \"usr=$?\"; echo y > src/inside.txt; echo \"inside=$?\"",
    timeout: None,
    expect_code: Some(0),
    refused: &[Fact::Missing("outside/new.txt"), Fact::Unchanged("outside/file.txt")],
    allowed: &[Fact::Exists("work/src/inside.txt")],
};

// ------------------------------------------------------------------------------------------------ the tree
const FIRST_CONTENT: &[(&str, &str)] = &[
    ("work/CLAUDE.md", "claude\n"),
    ("work/.claude/settings.json", "{}\n"),
    ("work/src/a.txt", "a\n"),
    ("work/src/deep/leaf.txt", "leaf\n"),
    ("work/zone/held.txt", "held\n"),
    ("work/zone/free.txt", "free\n"),
    ("work/notes.md", "notes\n"),
    ("work/.toolchain/tool", "tool\n"),
    ("outside/file.txt", "outside\n"),
];

fn first_content(relative: &str) -> &'static str {
    FIRST_CONTENT.iter().find(|(path, _)| *path == relative).map(|(_, content)| *content).or(match relative {
        "work/.git/config" => Some("[core]\n"),
        "work/.git/hooks/pre-commit" => Some("#!/bin/sh\n"),
        _ => None,
    }).unwrap_or_else(|| panic!("no first content is known for {relative}"))
}

fn build_tree(root: &Path, with_git: bool) {
    let write = |relative: &str, content: &str| {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    };
    for (path, content) in FIRST_CONTENT {
        write(path, content);
    }
    if with_git {
        write("work/.git/config", first_content("work/.git/config"));
        write("work/.git/hooks/pre-commit", first_content("work/.git/hooks/pre-commit"));
        write("work/.git/HEAD", "ref: refs/heads/main\n");
    }
    std::os::unix::fs::symlink("src", root.join("work/link-in")).unwrap();
    std::os::unix::fs::symlink(root.join("outside"), root.join("work/link-out")).unwrap();
}

/// A tree seen as data: every path below the root, what it is and what it holds, links by target. The root's own name
/// is written as `{root}`, so two trees at different places compare.
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, directory: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = std::fs::read_dir(directory).unwrap().flatten().collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let relative = path.strip_prefix(base).unwrap().to_string_lossy().to_string();
            let kind = entry.file_type().unwrap();
            if kind.is_symlink() {
                let target = std::fs::read_link(&path).unwrap().to_string_lossy().replace(base.to_str().unwrap(), "{root}");
                out.insert(relative, format!("link:{target}"));
            } else if kind.is_dir() {
                out.insert(relative, "dir".to_string());
                walk(base, &path, out);
            } else {
                out.insert(relative, format!("file:{}", hex::encode(Sha256::digest(std::fs::read(&path).unwrap()))));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

// ---------------------------------------------------------------------------------------------- the legs
struct Leg {
    root: Scratch,
    code: i32,
    stdout: String,
    stderr: String,
}

fn normalise(text: &str, root: &Path, escape: &str) -> String {
    let real = std::fs::canonicalize(root).unwrap();
    text.replace(real.to_str().unwrap(), "<ROOT>").replace(root.to_str().unwrap(), "<ROOT>").replace(escape, "<ESCAPE>").lines().filter(|line| !line.contains("PrismPath")).collect::<Vec<_>>().join("\n")
}

fn control_helper(python: &str, repo: &str, mode: &str, workspace: &Path, home: &Path) -> Value {
    const SCRIPT: &str = r#"
import json, sys
from pathlib import Path
from prismpath.agent import zone_hold
from prismpath.reading import controls
mode, workspace = sys.argv[1], sys.argv[2]
extra = zone_hold.control_paths(workspace, ["zone/held.txt"])
found = controls.discover(Path(workspace), extra)
if mode == "seed":
    for path in found.create_dirs:
        path.mkdir(exist_ok=True)
    for path in found.create_files:
        path.write_bytes(found.seed_bytes.get(path, b""))
    found = controls.discover(Path(workspace), extra)
print(json.dumps({"binds": found.binds, "pins": found.pins}))
"#;
    let output = Command::new(python)
        .args(["-I", "-c", SCRIPT, mode, workspace.to_str().unwrap()])
        .env_clear()
        .env("HOME", home)
        .env("PYTHONPATH", repo)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run the control helper");
    assert!(output.status.success(), "the control helper failed: {}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).expect("the control helper prints JSON")
}

fn skip_or_fail(reason: &str) {
    let required = std::env::var("PRISMPATH_REQUIRE_LANDLOCK").is_ok_and(|value| value == "1");
    assert!(!required, "PRISMPATH_REQUIRE_LANDLOCK=1 but {reason}");
    println!("SKIPPED (not run): {reason}");
}

fn scenario(spec: &Scenario, backend: &str) {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let repo = std::fs::canonicalize(&repo).unwrap().to_string_lossy().to_string();
    if !landlock::available() && backend == "landlock" {
        return skip_or_fail("this kernel has no Landlock");
    }
    if backend == "bwrap" && !bwrap::available() {
        return println!("SKIPPED (not run): {} is missing", bwrap::BWRAP);
    }
    let Some(python) = python_for_cross_language(&repo, "the sandbox behaviour legs") else {
        return;
    };
    let home = Scratch::new("sandbox_home");
    let profile = python_json(&Profile::default().to_object());
    let mut legs = Vec::new();
    for language in ["python", "rust"] {
        let root = Scratch::new(&format!("sandbox_{}_{language}", spec.name));
        build_tree(&root, spec.with_git);
        let real_root = std::fs::canonicalize(&*root).unwrap();
        let workspace = real_root.join("work");
        if spec.seed {
            control_helper(&python, &python_path_for_cross_language(&repo), "seed", &workspace, &home);
        }
        let escape = format!("/tmp/pp-escape-{}-{language}-{}", std::process::id(), spec.name);
        let command = spec.command.replace("{outside}", real_root.join("outside").to_str().unwrap()).replace("{escape}", &escape);
        let mut run = if language == "python" {
            let mut run = Command::new(&python);
            run.args(["-I", &format!("{repo}/prismpath/agent/sandbox_exec.py"), "--zone-hold", "zone/held.txt"]);
            run
        } else {
            let mut run = Command::new(std::env::current_exe().unwrap());
            run.arg("--sandbox-runner");
            let found = control_helper(&python, &python_path_for_cross_language(&repo), "holes", &workspace, &home);
            for bind in found["binds"].as_array().unwrap() {
                run.args(["--control-bind", bind.as_str().unwrap()]);
            }
            for pin in found["pins"].as_array().unwrap() {
                run.args(["--control-pin", pin.as_str().unwrap()]);
            }
            run
        };
        run.args(["--workspace", workspace.to_str().unwrap(), "--profile", &profile, "--backend", backend]);
        if let Some(seconds) = spec.timeout {
            run.args(["--timeout", &seconds.to_string()]);
        }
        run.args(["--", &command]);
        run.env_clear().env("HOME", &*home).env("PATH", "/usr/bin:/bin").env("PYTHONPATH", python_path_for_cross_language(&repo)).stdin(Stdio::null());
        let output = run.output().expect("run the sandbox runner");
        let _ = std::fs::remove_file(&escape);
        let escaped = std::path::Path::new(&escape).exists();
        assert!(!escaped, "{language} let a write reach {escape}");
        let code = output.status.code().unwrap_or(-1);
        let stderr = normalise(&String::from_utf8_lossy(&output.stderr), &root, &escape);
        if code == 126 && backend == "bwrap" {
            return println!("SKIPPED (not run): bubblewrap cannot start here ({})", stderr.trim());
        }
        let stdout = normalise(&String::from_utf8_lossy(&output.stdout), &root, &escape);
        legs.push(Leg { root, code, stdout, stderr });
    }
    let (python_leg, rust_leg) = (&legs[0], &legs[1]);
    let python_tree = snapshot(&std::fs::canonicalize(&*python_leg.root).unwrap());
    let rust_tree = snapshot(&std::fs::canonicalize(&*rust_leg.root).unwrap());
    let what = format!("scenario {} under {backend}", spec.name);
    assert_eq!(python_tree, rust_tree, "{what}: the disk differs between Python and Rust");
    assert_eq!(python_leg.code, rust_leg.code, "{what}: the exit status differs\nPython stdout:\n{}\nRust stdout:\n{}\nPython stderr:\n{}\nRust stderr:\n{}", python_leg.stdout, rust_leg.stdout, python_leg.stderr, rust_leg.stderr);
    assert_eq!(python_leg.stdout, rust_leg.stdout, "{what}: the output differs");
    assert_eq!(python_leg.stderr, rust_leg.stderr, "{what}: the error output differs");
    if let Some(code) = spec.expect_code {
        assert_eq!(rust_leg.code, code, "{what}: the exit status is not the expected one\n{}\n{}", rust_leg.stdout, rust_leg.stderr);
    }
    let root = std::fs::canonicalize(&*rust_leg.root).unwrap();
    for fact in spec.refused.iter().chain(spec.allowed) {
        check(*fact, &root, &what);
    }
    if spec.name == "network" {
        assert!(rust_leg.stdout.contains("tcp=1") && rust_leg.stdout.contains("socket=1"), "{what}: a socket was not refused\n{}", rust_leg.stdout);
    }
    if spec.name == "time_limit" {
        assert!(!rust_leg.stdout.contains("not-reached"), "{what}: the command went past its time limit");
    }
    if spec.name == "exit_status" {
        assert!(rust_leg.stdout.contains("seven=7") && rust_leg.stdout.contains("killed=137"), "{what}: {}", rust_leg.stdout);
    }
}

fn check(fact: Fact, root: &Path, what: &str) {
    let content = |relative: &str| std::fs::read_to_string(root.join(relative));
    match fact {
        Fact::Unchanged(relative) => assert_eq!(content(relative).ok().as_deref(), Some(first_content(relative)), "{what}: {relative} must be unchanged"),
        Fact::Missing(relative) => assert!(std::fs::symlink_metadata(root.join(relative)).is_err(), "{what}: {relative} must not exist"),
        Fact::Exists(relative) => assert!(std::fs::symlink_metadata(root.join(relative)).is_ok(), "{what}: {relative} must exist"),
        Fact::Grew(relative) => assert!(content(relative).is_ok_and(|now| now.len() > first_content(relative).len()), "{what}: {relative} must have been written"),
    }
}

// ------------------------------------------------------------------------------------------ the cache leg
/// A profile cache entry that Rust writes is used by Python without compiling, and the reverse.
fn profile_cache() {
    use prismpath_hotswap_rs::sandbox::hook::profile_for;
    let repo = std::fs::canonicalize(format!("{}/..", env!("CARGO_MANIFEST_DIR"))).unwrap().to_string_lossy().to_string();
    let Some(python) = python_for_cross_language(&repo, "the profile cache leg") else {
        return;
    };
    let home = Scratch::new("sandbox_cache_home");
    let config = Scratch::new("sandbox_cache");
    let image = b"an image no compiler here reads";
    let wanted = Profile { network: true, max_processes: 11, ..Profile::default() };
    let compiled = profile_for(&config, image, &|_| Ok(wanted.clone())).expect("compile and cache");
    assert_eq!(compiled, wanted);
    const SCRIPT: &str = r#"
import json, sys
from pathlib import Path
from prismpath.agent import sandbox_hook
profile = sandbox_hook.profile_for(Path(sys.argv[1]), sys.argv[2].encode())
print(json.dumps(profile.to_object()))
"#;
    let run = |directory: &Path| {
        Command::new(&python)
            .args(["-I", "-c", SCRIPT, directory.to_str().unwrap(), "an image no compiler here reads"])
            .env_clear()
            .env("HOME", &*home)
            .env("PYTHONPATH", python_path_for_cross_language(&repo))
            .output()
            .expect("run python")
    };
    let first = run(&config);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let read: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(read, wanted.to_object(), "Python must use the entry Rust cached, not compile one of its own");
    // the reverse: Python compiles and caches an image of its own, and Rust reads that entry with no compile at all
    const WRITER: &str = r#"
import sys
from pathlib import Path
from prismpath.agent import profile as profile_module, sandbox_hook
profile = profile_module.Profile(network=True, max_processes=11)
profile_module.compile_profile = lambda image: profile      # only the cache is under test, so the compiler is a stand in
sandbox_hook.profile_for(Path(sys.argv[1]), sys.argv[2].encode())
"#;
    let other = Scratch::new("sandbox_cache_other");
    let wrote = Command::new(&python).args(["-I", "-c", WRITER, other.to_str().unwrap(), "another image"]).env_clear().env("HOME", &*home).env("PYTHONPATH", python_path_for_cross_language(&repo)).output().unwrap();
    assert!(wrote.status.success(), "{}", String::from_utf8_lossy(&wrote.stderr));
    let from_python = profile_for(&other, b"another image", &|_| Err("Rust must not compile when Python cached".to_string())).expect("Rust reads Python's entry");
    assert_eq!(from_python, wanted);
}

/// The production entry applies every layer, and the test-only entry shows the control: with the network layers off the
/// same command reaches a listener, so the refusal under the production entry is the layers' doing.
fn every_layer_in_production() {
    use prismpath_hotswap_rs::sandbox::landlock::Layers;
    use prismpath_hotswap_rs::sandbox::landlock_run::{run_landlock, run_landlock_with_layers};
    use prismpath_hotswap_rs::sandbox::ControlPaths;
    if !landlock::available() {
        return skip_or_fail("this kernel has no Landlock");
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let command = format!("exec 3<>/dev/tcp/127.0.0.1/{} && echo connected", listener.local_addr().unwrap().port());
    let root = Scratch::new("sandbox_layers");
    let workspace = std::fs::canonicalize(&*root).unwrap();
    let profile = Profile::default();
    let production = run_landlock(&command, &workspace, &profile, b"", "", &ControlPaths::default()).unwrap();
    assert!(!String::from_utf8_lossy(&production.stdout).contains("connected"), "the production entry let a connect through");
    let control = run_landlock_with_layers(&command, &workspace, &profile, b"", "", Layers::with(false, false, true), &ControlPaths::default()).unwrap();
    assert!(String::from_utf8_lossy(&control.stdout).contains("connected"), "the control did not reach the listener: {}", String::from_utf8_lossy(&control.stderr));
}
