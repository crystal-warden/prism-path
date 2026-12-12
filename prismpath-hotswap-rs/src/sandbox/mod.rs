// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The OS sandbox bindings of the per call sandbox, natively and on Linux only: the Landlock backend, the
//! bubblewrap command line and its runner, the sandbox runner program and the rewrite the Claude Code hook makes of
//! an allowed Bash call. It is a port of `prismpath/agent/landlock.py`, `prismpath/agent/sandbox_exec.py`,
//! `prismpath/onion/bwrap.py` and `prismpath/agent/sandbox_hook.py`.
//!
//! No corpus can hold what a kernel does, so the proof is in two parts. The words of a bubblewrap line, the seccomp
//! program and the hook's rewritten command are pure data, held to Python by `tests/fixtures/sandbox.json`. What a
//! Landlock confined command can and cannot change on disk is held by `tests/test_sandbox_cross_language.rs`, which
//! runs the same commands over the same trees under the Python runner and under this one.
//!
//! What the runner program does around a command (the control paths, the zone hold files, the names that appeared, the
//! observation) is in `exec`, `appeared` and `observe`; the policy to profile compiler is the agent part's
//! (`agent::profile`), and the hook takes it as a function. Nothing in this module widens a sandbox: every function that
//! cannot confine a call returns `SandboxError::Unavailable` and the command is not run.

pub mod appeared;
pub mod bwrap;
pub mod exec;
pub mod hook;
pub mod landlock;
pub mod landlock_run;
pub mod observe;
pub mod paths;
pub mod process_limit;
pub mod profile;
pub mod seccomp;

use std::fmt;
use std::path::PathBuf;

/// What can stop a call from running in its sandbox. The first is `SandboxUnavailable` in Python, the second is
/// `ProfileError` and the third is a `ValueError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// The sandbox cannot be set up here, so the command was not run.
    Unavailable(String),
    /// A profile that cannot exist.
    Profile(String),
    /// An argument that is not a value this module takes.
    BadValue(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxError::Unavailable(text) | SandboxError::Profile(text) | SandboxError::BadValue(text) => formatter.write_str(text),
        }
    }
}

impl std::error::Error for SandboxError {}

/// What one confined command did. A command that fails is a result, never an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxResult {
    /// The exit status, or minus the signal number when the command was killed by a signal.
    pub returncode: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    /// Which backend ran it, `bwrap` or `landlock`.
    pub backend: String,
    /// How the process limit was held, `cgroup`, `systemd-scope` or `rlimit` (`process_limit.rs`).
    pub limit_method: String,
}

/// The control paths of a workspace as found: the existing ones to hold read only (`binds`) and the directories that
/// hold them, parents first, to pin as mount points (`pins`). Finding them is the reading's work
/// (`prismpath_rs::reading::controls`), which the runner calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ControlPaths {
    pub binds: Vec<PathBuf>,
    pub pins: Vec<PathBuf>,
}
