// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The backends together and the sandbox runner program, the port of the rest of `prismpath/agent/sandbox_exec.py`:
//! `run_backend`, and `main`, which runs one shell command string under a profile and exits with the command's status.
//! A sandbox that cannot start exits 126 with the reason on standard error and the command is not run.
//!
//! What the Python runner does around the command and this one does not: it finds the control paths itself, reads the
//! zone hold files, lists the names that appeared while the command ran and records an observation. Those belong to
//! the reading and agent parts that are not ported, so this runner takes the control paths already found
//! (`--control-bind`, `--control-pin`) and runs the command.

use super::bwrap::{self, run_sandboxed};
use super::landlock::Layers;
use super::landlock_run::{self, run_landlock};
use super::profile::Profile;
use super::{ControlPaths, SandboxError, SandboxResult};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const BACKENDS: [&str; 2] = ["bwrap", "landlock"];

/// Run one shell command string with the backend named. `auto` tries bubblewrap and, only when its sandbox could not be
/// started (so nothing ran), Landlock; a host with neither is `Unavailable`. A named backend that is not available is
/// `Unavailable` too, and never another backend.
#[allow(clippy::too_many_arguments)]
pub fn run_backend(backend: &str, command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], mount: &str, cwd: &str, proxy_socket: &str, controls: &ControlPaths) -> Result<SandboxResult, SandboxError> {
    if backend != "auto" && !BACKENDS.contains(&backend) {
        return Err(SandboxError::BadValue(format!("unknown backend {backend:?}")));
    }
    if backend == "bwrap" || backend == "auto" {
        let first = run_sandboxed(&[bwrap::SHELL.to_string(), "-c".to_string(), command.to_string()], workspace, profile, stdin, mount, cwd, proxy_socket, controls);
        match first {
            Err(SandboxError::Unavailable(why)) => {
                if backend == "bwrap" || !landlock_run::refusal(profile).is_empty() {
                    return Err(SandboxError::Unavailable(why));
                }
            }
            other => return other,
        }
    }
    run_landlock(command, workspace, profile, stdin, cwd, Layers::default(), controls)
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
    pub control_binds: Vec<PathBuf>,
    pub control_pins: Vec<PathBuf>,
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
            "--control-bind" => parsed.control_binds.push(PathBuf::from(value)),
            "--control-pin" => parsed.control_pins.push(PathBuf::from(value)),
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
    let mut profile = match Profile::from_json(&parsed.profile) {
        Ok(profile) => profile,
        Err(why) => return setup_failed(&why),
    };
    if let Some(seconds) = parsed.timeout {
        if seconds < 1 {
            return setup_failed(&"the time limit is not positive");
        }
        profile.timeout_s = seconds as u64;
    }
    let workspace = super::paths::realpath(Path::new(&parsed.workspace));
    let relative = super::paths::relpath(&super::paths::realpath(&workspace.join(&parsed.cwd)), &workspace);
    let relative_text = relative.to_string_lossy().to_string();
    if relative_text == ".." || relative_text.starts_with("../") {
        return setup_failed(&"the working directory is outside the workspace");
    }
    let workspace_text = workspace.to_string_lossy().to_string();
    let controls = ControlPaths { binds: parsed.control_binds.clone(), pins: parsed.control_pins.clone() };
    let mount = workspace_text.clone(); // the workspace stays at its own path, as the Python runner mounts it
    let cwd = if relative_text == "." { "" } else { relative_text.as_str() };
    let done = match run_backend(&parsed.backend, &parsed.command, &workspace, &profile, b"", &mount, cwd, &parsed.proxy_socket, &controls) {
        Ok(done) => done,
        Err(why) => return setup_failed(&why),
    };
    let _ = std::io::stdout().write_all(&done.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&done.stderr);
    let _ = std::io::stderr().flush();
    if done.timed_out {
        let _ = writeln!(std::io::stderr(), "PrismPath stopped this command after {} seconds", profile.timeout_s);
        return 124;
    }
    if done.returncode >= 0 {
        done.returncode
    } else {
        128 - done.returncode
    }
}
