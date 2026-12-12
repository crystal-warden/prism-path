// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! How the per call sandbox holds a command to `policy.max_processes`, and which way it held it. A port of
//! `prismpath/agent/process_limit.py`, which says why and in what order: a cgroup `pids.max` below a cgroup the user owns,
//! else a `systemd-run --user --scope -p TasksMax=N` wrapper, else the soft `RLIMIT_NPROC` cap. The method that held is
//! named in the result (`limit_method`), and the runner that records an observation writes it there.
//!
//! Nothing here writes a cgroup the user does not own. A candidate parent is owned by the caller, writable, and at or below
//! `user@UID.service` when the caller runs under one, and a child of it has to offer the pids controller. No controller is
//! turned on in another cgroup and no unit is edited.

use super::SandboxError;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

pub const METHOD_CGROUP: &str = "cgroup";
pub const METHOD_SYSTEMD_SCOPE: &str = "systemd-scope";
pub const METHOD_RLIMIT: &str = "rlimit";
/// In the order they are tried; the last always holds.
pub const METHODS: [&str; 3] = [METHOD_CGROUP, METHOD_SYSTEMD_SCOPE, METHOD_RLIMIT];

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
pub const ENV: &str = "/usr/bin/env";
/// The same bash as the sandbox's own `SHELL`.
pub const SHELL: &str = "/usr/bin/bash";
pub const CGROUP_NAME_PREFIX: &str = "prismpath-sandbox-";
/// systemd-run needs these to find the user's manager; nothing else of the caller's environment is handed on.
pub const MANAGER_VARIABLES: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];
/// The join step of a command started through a shell: write "0" (the writer itself) to cgroup.procs, then exec the command.
pub const JOIN_SCRIPT: &str = "echo 0 > \"$1\" || exit 125; shift; exec /usr/bin/env -i \"$@\""; // env -i: the shell's own PWD and SHLVL must not reach bwrap
/// bubblewrap itself and the init it forks for the sandbox's PID namespace, both inside the command's cgroup.
pub const BWRAP_WRAPPER_TASKS: u64 = 2;
/// The Landlock child execs into the command, so its cgroup holds the command's tasks and nothing else.
pub const LANDLOCK_WRAPPER_TASKS: u64 = 0;

/// The variables systemd-run is given, as name and value pairs.
type ManagerEnvironment = Vec<(String, String)>;

/// One call's hold on its process limit. `prefix` is the argv put before the command, `procs_file` the file an in process
/// caller writes "0" to (the Landlock child, which cannot be wrapped once it is confined), and `uses_rlimit` says the
/// caller must still apply RLIMIT_NPROC itself.
#[derive(Debug)]
pub struct ProcessLimit {
    pub method: &'static str,
    pub allowance: u64,
    cgroup: Option<PathBuf>,
    scope_environment: Vec<(String, String)>,
    scope_tasks: u64,
}

impl ProcessLimit {
    pub fn uses_rlimit(&self) -> bool {
        self.method == METHOD_RLIMIT
    }

    pub fn procs_file(&self) -> Option<PathBuf> {
        self.cgroup.as_ref().map(|path| path.join("cgroup.procs"))
    }

    /// `base` with what systemd-run needs to reach the user's manager, for the scope method.
    pub fn environment(&self, base: &[(String, String)]) -> Vec<(String, String)> {
        let mut environment = base.to_vec();
        if self.method == METHOD_SYSTEMD_SCOPE {
            environment.extend(self.scope_environment.iter().cloned());
        }
        environment
    }

    /// The argv to put before the command. A cgroup is joined by a shell step when `join_in_shell` (bubblewrap, whose
    /// command line is built outside), and by the caller itself otherwise. `clear_environment` starts the command through
    /// `env -i`, for a runner that must not hand the caller's environment on.
    pub fn prefix(&self, join_in_shell: bool, clear_environment: bool) -> Vec<String> {
        if self.method == METHOD_SYSTEMD_SCOPE {
            let mut argv: Vec<String> = [SYSTEMD_RUN, "--user", "--scope", "--quiet", "--collect", "-p"].iter().map(|word| word.to_string()).collect();
            argv.push(format!("TasksMax={}", self.scope_tasks));
            argv.push("--".to_string());
            if clear_environment {
                argv.push(ENV.to_string());
                argv.push("-i".to_string());
            }
            return argv;
        }
        if self.method == METHOD_CGROUP && join_in_shell {
            let procs = self.procs_file().map(|path| path.display().to_string()).unwrap_or_default();
            return vec![SHELL.to_string(), "-c".to_string(), JOIN_SCRIPT.to_string(), "bash".to_string(), procs];
        }
        Vec::new()
    }

    /// End whatever is left in the cgroup and remove it. The scope method has nothing to remove.
    pub fn close(&mut self) {
        if let Some(cgroup) = self.cgroup.take() {
            remove_cgroup(&cgroup);
        }
    }
}

impl Drop for ProcessLimit {
    fn drop(&mut self) {
        self.close();
    }
}

/// Hold a command to `allowance` tasks with the first of `methods` that works here. `wrapper_tasks` are the tasks the
/// runner puts around the command. `rlimit` is always possible, so a list that ends with it never fails.
pub fn acquire(allowance: u64, wrapper_tasks: u64, methods: &[&str], root: Option<&Path>) -> Result<ProcessLimit, SandboxError> {
    if allowance < 1 {
        return Err(SandboxError::BadValue("the process limit is not positive".to_string()));
    }
    let tasks = allowance + wrapper_tasks;
    let default_root = PathBuf::from(CGROUP_ROOT);
    for method in methods {
        match *method {
            METHOD_CGROUP => {
                if let Some(made) = make_cgroup(tasks, root.unwrap_or(&default_root)) {
                    return Ok(ProcessLimit { method: METHOD_CGROUP, allowance, cgroup: Some(made), scope_environment: Vec::new(), scope_tasks: 0 });
                }
            }
            METHOD_SYSTEMD_SCOPE => {
                if let Some(environment) = scope_environment() {
                    if scope_reachable(&environment) {
                        return Ok(ProcessLimit { method: METHOD_SYSTEMD_SCOPE, allowance, cgroup: None, scope_environment: environment, scope_tasks: tasks });
                    }
                }
            }
            METHOD_RLIMIT => return Ok(ProcessLimit { method: METHOD_RLIMIT, allowance, cgroup: None, scope_environment: Vec::new(), scope_tasks: 0 }),
            other => return Err(SandboxError::BadValue(format!("unknown process limit method {other:?}"))),
        }
    }
    Err(SandboxError::BadValue("no process limit method of those asked for can hold the limit here".to_string()))
}

// ------------------------------------------------------------------------------------------------ the cgroup method
/// This process's cgroup v2 path (`0::/user.slice/...`), or None when it is not under the unified hierarchy.
fn own_cgroup() -> Option<String> {
    let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    text.lines().find_map(|line| line.strip_prefix("0::").map(str::to_string))
}

fn effective_user() -> u32 {
    // SAFETY: reading the effective user id.
    unsafe { libc::geteuid() }
}

/// The cgroups this user may make a child in, nearest first: the caller's own cgroup and each ancestor of it, up to
/// `user@UID.service` when the caller runs under one and up to the cgroup root otherwise, keeping only those the user owns
/// and may write. Nothing above `user@UID.service` is ever listed, whoever owns it.
pub fn candidate_parents(root: &Path, own: Option<&str>, uid: Option<u32>) -> Vec<PathBuf> {
    let own = match own {
        Some(path) => Some(path.to_string()),
        None => own_cgroup(),
    };
    let uid = uid.unwrap_or_else(effective_user);
    let Some(own) = own else {
        return Vec::new();
    };
    if !root.join("cgroup.controllers").exists() {
        return Vec::new();
    }
    let parts: Vec<&str> = own.split('/').filter(|part| !part.is_empty()).collect();
    let boundary = format!("user@{uid}.service");
    let lowest = parts.iter().position(|part| *part == boundary).map_or(0, |at| at + 1); // the delegated directory itself, or the root
    let mut found = Vec::new();
    for depth in (lowest..=parts.len()).rev() {
        let mut directory = root.to_path_buf();
        directory.extend(&parts[..depth]);
        if std::fs::metadata(&directory).is_ok_and(|meta| meta.uid() == uid) && writable(&directory) {
            found.push(directory);
        }
    }
    found
}

fn writable(directory: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(text) = std::ffi::CString::new(directory.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `text` is a C string.
    unsafe { libc::access(text.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// The first parent below which a child with the pids controller can be made, or None. The child is removed again.
pub fn cgroup_parent(root: Option<&Path>) -> Option<PathBuf> {
    let default_root = PathBuf::from(CGROUP_ROOT);
    for parent in candidate_parents(root.unwrap_or(&default_root), None, None) {
        if let Some(probe) = make_child(&parent, 1) {
            remove_cgroup(&probe);
            return Some(parent);
        }
    }
    None
}

fn child_name() -> String {
    use rand::Rng;
    format!("{CGROUP_NAME_PREFIX}{}-{:08x}", std::process::id(), rand::thread_rng().gen::<u32>())
}

/// A new cgroup below `parent` that can limit tasks, with `pids.max` set, or None (and nothing left behind).
pub fn make_child(parent: &Path, tasks: u64) -> Option<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let child = parent.join(child_name());
    std::fs::DirBuilder::new().mode(0o700).create(&child).ok()?;
    // the child offers the pids controller only when the parent turned it on for its children; this module never turns one
    // on, since that would edit a cgroup it did not make
    let held = (|| -> std::io::Result<()> {
        let controllers = std::fs::read_to_string(child.join("cgroup.controllers"))?;
        if !controllers.split_whitespace().any(|name| name == "pids") {
            return Err(std::io::Error::other("no pids controller"));
        }
        std::fs::write(child.join("pids.max"), tasks.to_string())?;
        if std::fs::read_to_string(child.join("pids.max"))?.trim() != tasks.to_string() {
            return Err(std::io::Error::other("pids.max was not set"));
        }
        Ok(())
    })();
    if held.is_err() {
        remove_cgroup(&child);
        return None;
    }
    Some(child)
}

fn make_cgroup(tasks: u64, root: &Path) -> Option<PathBuf> {
    candidate_parents(root, None, None).iter().find_map(|parent| make_child(parent, tasks))
}

/// SIGKILL every task in `cgroup`: `cgroup.kill` (Linux 5.14 and up) or, without it, each pid the cgroup lists.
fn kill_all(cgroup: &Path) {
    if cgroup.join("cgroup.kill").exists() {
        let _ = std::fs::write(cgroup.join("cgroup.kill"), "1");
        return;
    }
    if let Ok(listing) = std::fs::read_to_string(cgroup.join("cgroup.procs")) {
        for pid in listing.split_whitespace().filter_map(|text| text.parse::<libc::pid_t>().ok()) {
            // SAFETY: signalling a task of a cgroup this module made.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// Kill what is left in a cgroup this module made, wait once for it to be empty, and remove it. A cgroup that will not go
/// is left, since removing it would need more than this user may do.
fn remove_cgroup(cgroup: &Path) {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    kill_all(cgroup);
    if let Ok(mut events) = std::fs::File::open(cgroup.join("cgroup.events")) {
        let mut text = String::new();
        if events.read_to_string(&mut text).is_ok() && text.contains("populated 1") {
            let mut watched = libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLPRI | libc::POLLERR, revents: 0 };
            // SAFETY: one valid pollfd, waited on once.
            unsafe {
                libc::poll(&mut watched, 1, 2000);
            }
        }
    }
    let _ = std::fs::remove_dir(cgroup);
}

// ------------------------------------------------------------------------------------------------ the scope method
/// What systemd-run needs to reach this user's manager, or None when the program or the manager's socket is absent.
fn scope_environment() -> Option<Vec<(String, String)>> {
    use std::os::unix::fs::PermissionsExt;
    if !std::fs::metadata(SYSTEMD_RUN).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0) {
        return None;
    }
    let environment: Vec<(String, String)> = MANAGER_VARIABLES.iter().filter_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()).map(|value| (name.to_string(), value))).collect();
    let runtime = environment.iter().find(|(name, _)| name == "XDG_RUNTIME_DIR").map(|(_, value)| value.clone())?;
    if !Path::new(&runtime).join("systemd").is_dir() {
        return None;
    }
    Some(environment)
}

/// Whether `systemd-run --user --scope` can start a command with a task limit, asked once per environment by running `true`.
fn scope_reachable(environment: &[(String, String)]) -> bool {
    static ASKED: OnceLock<Mutex<HashMap<ManagerEnvironment, bool>>> = OnceLock::new();
    let asked = ASKED.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(answer) = asked.lock().ok().and_then(|map| map.get(environment).copied()) {
        return answer;
    }
    let answer = Command::new(SYSTEMD_RUN)
        .args(["--user", "--scope", "--quiet", "--collect", "-p", "TasksMax=64", "--", "/usr/bin/true"])
        .env_clear()
        .envs(environment.iter().cloned())
        .output()
        .is_ok_and(|done| done.status.success());
    if let Ok(mut map) = asked.lock() {
        map.insert(environment.to_vec(), answer);
    }
    answer
}

/// Whether the scope method can hold a limit here: systemd-run is there and the user's manager answers.
pub fn scope_available() -> bool {
    scope_environment().is_some_and(|environment| scope_reachable(&environment))
}
