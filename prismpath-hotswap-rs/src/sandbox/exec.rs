// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The backends together and the sandbox runner program, the port of the rest of `prismpath/agent/sandbox_exec.py`:
//! `run_backend`, and `main`, which runs one shell command string under a profile and exits with the command's status.
//! A sandbox that cannot start exits 126 with the reason on standard error and the command is not run.
//!
//! Around the command the runner does what the Python runner does. It finds the workspace's control paths itself
//! (`prismpath_rs::reading::controls`), reads the `--zone-hold` files into further control paths, lists the control
//! names before and after (`appeared`), says on standard error what appeared and which hold refused, and, when the hook
//! asked for it, records an observation bound to the call's receipt (`observe`). It is shipped as the program
//! `prismpath-sandbox-run`, so the hook can name it and no interpreter is needed at run time.

use super::bwrap::{self, run_sandboxed};
use super::landlock::Layers;
use super::landlock_run::{self, run_landlock};
use super::observe::{self, Binding, Finished};
use super::profile::Profile;
use super::{appeared, ControlPaths, SandboxError, SandboxResult};
use prismpath_rs::reading::controls::{discover, prepare, Controls};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const BACKENDS: [&str; 2] = ["bwrap", "landlock"];

fn bytes_of(paths: &[String]) -> Vec<Vec<u8>> {
    paths.iter().map(|path| path.as_bytes().to_vec()).collect()
}

fn paths_of(found: &[Vec<u8>]) -> Vec<PathBuf> {
    found.iter().map(|path| PathBuf::from(std::ffi::OsStr::from_bytes(path))).collect()
}

/// The bubblewrap backend: the control paths are discovered (and the root ones that are missing made, so they can be
/// bound read only), the command is run, and what was made is removed again.
#[allow(clippy::too_many_arguments)]
fn run_bwrap(command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], mount: &str, cwd: &str, proxy_socket: &str, control_paths: &[String]) -> Result<SandboxResult, SandboxError> {
    let real = super::paths::realpath(workspace);
    let mut made = Controls::default();
    let outcome = match prepare(real.as_os_str().as_bytes(), &mut made, None, &bytes_of(control_paths)) {
        Ok(found) => {
            let controls = ControlPaths { binds: paths_of(&found.binds), pins: paths_of(&found.pins) };
            run_sandboxed(&[bwrap::SHELL.to_string(), "-c".to_string(), command.to_string()], workspace, profile, stdin, mount, cwd, proxy_socket, &controls)
        }
        Err(_) => Err(SandboxError::Unavailable("the workspace's control paths cannot be protected (a directory could not be listed), so the command was not run".to_string())),
    };
    made.remove_created();
    outcome
}

/// The Landlock backend: the control paths are discovered and nothing is made, so they become holes in the rules.
fn run_landlock_found(command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], cwd: &str, control_paths: &[String]) -> Result<SandboxResult, SandboxError> {
    let real = super::paths::realpath(workspace);
    let found = discover(real.as_os_str().as_bytes(), &bytes_of(control_paths)).map_err(|_| SandboxError::Unavailable("the workspace's control paths cannot be protected (a directory could not be listed), so the command was not run".to_string()))?;
    run_landlock(command, workspace, profile, stdin, cwd, Layers::default(), &ControlPaths { binds: paths_of(&found.binds), pins: Vec::new() })
}

/// Run one shell command string with the backend named. `control_paths` are the extra control paths the hook read off
/// the signed zone file and the zone hold, held read only beside the fixed ones. `auto` tries bubblewrap and, only when
/// its sandbox could not be started (so nothing ran), Landlock; a host with neither is `Unavailable`. A named backend
/// that is not available is `Unavailable` too, and never another backend.
#[allow(clippy::too_many_arguments)]
pub fn run_backend(backend: &str, command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], mount: &str, cwd: &str, proxy_socket: &str, control_paths: &[String]) -> Result<SandboxResult, SandboxError> {
    if backend != "auto" && !BACKENDS.contains(&backend) {
        return Err(SandboxError::BadValue(format!("unknown backend {backend:?}")));
    }
    if backend == "bwrap" || backend == "auto" {
        match run_bwrap(command, workspace, profile, stdin, mount, cwd, proxy_socket, control_paths) {
            Err(SandboxError::Unavailable(why)) => {
                if backend == "bwrap" || !landlock_run::refusal(profile).is_empty() {
                    return Err(SandboxError::Unavailable(why));
                }
            }
            other => return other,
        }
    }
    run_landlock_found(command, workspace, profile, stdin, cwd, control_paths)
}

/// What the runner was asked for, parsed from its arguments.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunnerArguments {
    pub workspace: String,
    pub cwd: String,
    pub profile: String,
    pub proxy_socket: String,
    pub timeout: Option<i64>,
    pub backend: String,
    pub control_paths: Vec<String>,
    pub zone_hold: Vec<String>,
    pub observe_socket: Option<String>,
    pub observe_run: Option<String>,
    pub observe_session: Option<String>,
    pub observe_receipt: Option<String>,
    pub observe_image: Option<String>,
    pub observe_profile: Option<String>,
    pub observe_tool_use_id: Option<String>,
    pub command: String,
}

/// Parse the runner's arguments (everything after the program name). A flag may come in any order, `--` ends the flags,
/// and exactly one command string is required. The error is the text for standard error.
pub fn parse_arguments(arguments: &[String]) -> Result<RunnerArguments, String> {
    let mut parsed = RunnerArguments { backend: "auto".to_string(), ..RunnerArguments::default() };
    let mut positional: Vec<String> = Vec::new();
    let mut have_workspace = false;
    let mut have_profile = false;
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--" {
            positional.extend(arguments[index + 1..].iter().cloned());
            break;
        }
        if !argument.starts_with("--") {
            positional.push(argument.clone());
            index += 1;
            continue;
        }
        let value = arguments.get(index + 1).ok_or_else(|| format!("{argument} needs a value"))?.clone();
        match argument.as_str() {
            "--workspace" => {
                parsed.workspace = value;
                have_workspace = true;
            }
            "--cwd" => parsed.cwd = value,
            "--profile" => {
                parsed.profile = value;
                have_profile = true;
            }
            "--proxy-socket" => parsed.proxy_socket = value,
            "--timeout" => parsed.timeout = Some(value.parse::<i64>().map_err(|_| format!("--timeout needs an integer, not {value:?}"))?),
            "--backend" => {
                if value != "auto" && !BACKENDS.contains(&value.as_str()) {
                    return Err(format!("--backend must be auto, bwrap or landlock, not {value:?}"));
                }
                parsed.backend = value;
            }
            "--control-path" => parsed.control_paths.push(value),
            "--zone-hold" => parsed.zone_hold.push(value),
            "--observe-socket" => parsed.observe_socket = Some(value),
            "--observe-run" => parsed.observe_run = Some(value),
            "--observe-session" => parsed.observe_session = Some(value),
            "--observe-receipt" => parsed.observe_receipt = Some(value),
            "--observe-image" => parsed.observe_image = Some(value),
            "--observe-profile" => parsed.observe_profile = Some(value),
            "--observe-tool-use-id" => parsed.observe_tool_use_id = Some(value),
            other => return Err(format!("unrecognized argument {other}")),
        }
        index += 2;
    }
    if !have_workspace || !have_profile {
        return Err("--workspace and --profile are required".to_string());
    }
    if positional.len() != 1 {
        return Err("exactly one command string is required".to_string());
    }
    parsed.command = positional.remove(0);
    Ok(parsed)
}

fn setup_failed(why: &dyn std::fmt::Display) -> i32 {
    let _ = writeln!(std::io::stderr(), "PrismPath did not run this command: the sandbox could not be set up ({why})");
    126
}

/// What ran: the command's result, with the time limit it ran under and the names that appeared while it ran.
struct Ran {
    done: SandboxResult,
    time_limit: u64,
    seen: Vec<u8>,
}

/// Everything before and around the command, in the order the Python runner does it. A failure is a reason the sandbox
/// could not be set up, and the command is not run.
fn run_command(parsed: &RunnerArguments) -> Result<Ran, String> {
    let mut profile = Profile::from_json(&parsed.profile).map_err(|why| why.to_string())?;
    if let Some(seconds) = parsed.timeout {
        if seconds < 1 {
            return Err("the time limit is not positive".to_string());
        }
        profile.timeout_s = seconds as u64;
    }
    let workspace = super::paths::realpath(Path::new(&parsed.workspace));
    let relative = super::paths::relpath(&super::paths::realpath(&workspace.join(&parsed.cwd)), &workspace);
    let relative_text = relative.to_string_lossy().to_string();
    if relative_text == ".." || relative_text.starts_with("../") {
        return Err("the working directory is outside the workspace".to_string());
    }
    let workspace_text = workspace.to_string_lossy().to_string();
    let held = crate::agent::zone_hold::control_paths(&workspace_text, &parsed.zone_hold)?;
    let before = appeared::snapshot(workspace.as_os_str().as_bytes(), &parsed.zone_hold);
    let mut control_paths = parsed.control_paths.clone();
    control_paths.extend(held);
    let cwd = if relative_text == "." { "" } else { relative_text.as_str() };
    // the workspace stays at its own path, as the Python runner mounts it
    let done = run_backend(&parsed.backend, &parsed.command, &workspace, &profile, b"", &workspace_text, cwd, &parsed.proxy_socket, &control_paths).map_err(|why| why.to_string())?;
    let after = appeared::snapshot(workspace.as_os_str().as_bytes(), &parsed.zone_hold);
    Ok(Ran { done, time_limit: profile.timeout_s, seen: appeared::note(&appeared::appeared(&before, &after)) })
}

/// Record what the finished command showed, when the hook asked for it. An observation never changes the command's
/// output or exit status, and a failure to record one only says so on standard error.
fn observe_finished(parsed: &RunnerArguments, done: &SandboxResult, stderr: &[u8]) {
    if parsed.observe_run.is_none() && parsed.observe_socket.is_none() {
        return;
    }
    let recorded = (|| -> Result<(), String> {
        let missing = |name: &str| format!("the observation needs {name}");
        let binding = Binding {
            session: parsed.observe_session.clone().ok_or_else(|| missing("--observe-session"))?,
            receipt: parsed.observe_receipt.as_deref().ok_or_else(|| missing("--observe-receipt"))?.trim().parse::<i64>().map_err(|why| why.to_string())?,
            image_sha256: parsed.observe_image.clone().ok_or_else(|| missing("--observe-image"))?,
            profile_sha256: parsed.observe_profile.clone().ok_or_else(|| missing("--observe-profile"))?,
            tool_use_id: parsed.observe_tool_use_id.clone().filter(|id| !id.is_empty()),
            // the runner computes the digest of the command it runs itself, so the report is its own account of the call
            command_sha256: crate::sha256_hex(parsed.command.as_bytes()),
        };
        let finished = Finished { returncode: i64::from(done.returncode), stderr, timed_out: done.timed_out, backend: Some(done.backend.as_str()), limit_method: Some(done.limit_method.as_str()) };
        match (&parsed.observe_socket, &parsed.observe_run) {
            (Some(socket), _) => observe::send(socket, &binding, &finished),
            (None, Some(run_dir)) => observe::record(Path::new(run_dir), &binding, &finished).map(|_| ()).map_err(|why| why.to_string()),
            (None, None) => Ok(()),
        }
    })();
    if let Err(why) = recorded {
        let _ = writeln!(std::io::stderr(), "PrismPath could not record an observation ({})", observe::short_words(&why));
    }
}

/// The runner. Returns the exit status to exit with: the command's status, 124 for a command stopped at its time limit,
/// 126 when the sandbox could not be set up, 2 for arguments it cannot read.
pub fn main(arguments: &[String]) -> i32 {
    if arguments.len() == 2 && arguments[0] == landlock_run::CHILD_FLAG {
        return landlock_run::run_child(&arguments[1]);
    }
    let parsed = match parse_arguments(arguments) {
        Ok(parsed) => parsed,
        Err(why) => {
            let _ = writeln!(std::io::stderr(), "sandbox runner: {why}");
            return 2;
        }
    };
    let ran = match run_command(&parsed) {
        Ok(ran) => ran,
        Err(why) => return setup_failed(&why),
    };
    let mut done = ran.done;
    let _ = std::io::stdout().write_all(&done.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&done.stderr);
    // a hold refused the command, and the agent, the person and the observation are told which file
    let note = crate::agent::zone_hold::failure_note(&parsed.zone_hold, &done.stderr, done.returncode);
    let _ = std::io::stderr().write_all(&note);
    done.stderr.extend_from_slice(&note);
    // what the command made that nothing held while it ran is shown, and the observation records it
    let _ = std::io::stderr().write_all(&ran.seen);
    done.stderr.extend_from_slice(&ran.seen);
    let _ = std::io::stderr().flush();
    let shown = done.stderr.clone();
    observe_finished(&parsed, &done, &shown);
    if done.timed_out {
        let _ = writeln!(std::io::stderr(), "PrismPath stopped this command after {} seconds", ran.time_limit);
        return 124;
    }
    if done.returncode >= 0 {
        done.returncode
    } else {
        128 - done.returncode
    }
}
