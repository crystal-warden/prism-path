// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Running one shell command string under the Landlock backend, the port of `run_landlock` and `LandlockSandbox` in
//! `prismpath/agent/landlock.py`. It sets the process it runs in as a subreaper, so it belongs in a process of its own
//! (the sandbox runner program), never in one that has other children it needs.

use super::landlock::{self, Confinement, Layers, Rule};
use super::paths::realpath;
use super::process_limit::{self, ProcessLimit};
use super::profile::Profile;
use super::{ControlPaths, SandboxError, SandboxResult};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::FromRawFd;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

pub const SHELL: &str = "/usr/bin/bash";
/// The first argument of the copy of the runner that a systemd scope starts, which applies the confinement and execs the
/// command (`prismpath/agent/sandbox_exec.py` `--landlock-child`).
pub const CHILD_FLAG: &str = "--landlock-child";

static CHILD_PREFIX: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The arguments that make this program's `exec::main` run as the runner, for a program whose own `main` must be told so
/// (a test binary started with `--sandbox-runner`). The sandbox runner program itself needs none.
pub fn set_child_prefix(prefix: Vec<String>) {
    let _ = CHILD_PREFIX.set(prefix);
}

/// The program and arguments of a copy of this runner, to which the confinement job is appended after `CHILD_FLAG`.
fn child_command() -> Vec<String> {
    let mut line = vec![std::env::current_exe().map(|path| path.display().to_string()).unwrap_or_default()];
    line.extend(CHILD_PREFIX.get().cloned().unwrap_or_default());
    line
}

/// A pipe whose read end closes on exec and whose write end is inherited, by which the child tells why it could not be
/// confined. The parent reads until the child's exec closes its copy, or until it ends.
fn error_pipe() -> std::io::Result<(libc::c_int, libc::c_int)> {
    let mut descriptors = [0 as libc::c_int; 2];
    // SAFETY: `descriptors` holds the two descriptors the call fills in.
    if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: setting close on exec on a descriptor just made.
    unsafe {
        libc::fcntl(descriptors[0], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    Ok((descriptors[0], descriptors[1]))
}

fn read_problem(read_end: libc::c_int) -> String {
    // SAFETY: the read end is this function's own and closed here.
    let mut file = unsafe { File::from_raw_fd(read_end) };
    let mut bytes = Vec::new();
    let _ = Read::take(&mut file, 4096).read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).to_string()
}

fn child_job(command: &str, cwd: &Path, env: &[(String, String)], abi: u32, rules: &[Rule], errfd: libc::c_int) -> String {
    serde_json::json!({
        "command": command,
        "cwd": cwd.display().to_string(),
        "env": env,
        "abi": abi,
        "rules": rules.iter().map(|rule| serde_json::json!([rule.path.display().to_string(), rule.access])).collect::<Vec<_>>(),
        "errfd": errfd,
    })
    .to_string()
}

/// The other half of a scoped Landlock run, started as `--landlock-child JOB` inside the scope: confine this process, then
/// replace it with `bash -c COMMAND`. Whatever fails is told to the parent over the error pipe and the command is not run.
/// It returns only when the exec did not happen, with the exit status to use.
pub fn run_child(job_text: &str) -> i32 {
    let Ok(job) = serde_json::from_str::<serde_json::Value>(job_text) else {
        return 127;
    };
    let errfd = job["errfd"].as_i64().unwrap_or(-1) as libc::c_int;
    let tell = |why: String| {
        if errfd >= 0 {
            // SAFETY: writing a short message to the pipe the parent handed this process.
            unsafe {
                libc::write(errfd, why.as_ptr().cast(), why.len().min(500));
            }
        }
        127
    };
    // SAFETY: setting close on exec on the error pipe, and closing every other descriptor above the standard three.
    unsafe {
        libc::fcntl(errfd, libc::F_SETFD, libc::FD_CLOEXEC);
        if errfd > 3 {
            libc::syscall(libc::SYS_close_range, 3u32, (errfd - 1) as u32, 0u32);
        }
        libc::syscall(libc::SYS_close_range, (errfd + 1) as u32, u32::MAX, 0u32);
    }
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
    let rules: Vec<Rule> = job["rules"].as_array().map(|list| list.iter().map(|pair| Rule { path: PathBuf::from(text(&pair[0])), access: pair[1].as_u64().unwrap_or(0) }).collect()).unwrap_or_default();
    if job.get("layers").is_some() {
        return tell("a job that turns a sandbox layer off is refused".to_string());      // nothing relaxes this
    }
    if let Err(error) = std::env::set_current_dir(text(&job["cwd"])) {
        return tell(format!("{error}"));
    }
    if let Err(error) = landlock::enforce(&rules, job["abi"].as_u64().map(|abi| abi as u32), None) {
        return tell(format!("{error}"));
    }
    let env: Vec<(String, String)> = job["env"].as_array().map(|list| list.iter().map(|pair| (text(&pair[0]), text(&pair[1]))).collect()).unwrap_or_default();
    let error = Command::new(SHELL).arg("-c").arg(text(&job["command"])).env_clear().envs(env).exec();
    tell(format!("{error}"))
}

/// Why the Landlock backend cannot run a call under `profile` here, or an empty string when it can. It never runs a
/// profile it cannot hold to what bubblewrap would hold it to.
pub fn refusal(profile: &Profile) -> String {
    if landlock::abi_version() < 1 {
        return "Landlock is not available on this kernel".to_string();
    }
    if profile.network || profile.net != "none" {
        return "the Landlock backend runs only profiles with no network".to_string();
    }
    String::new()
}

/// True when `path` is under a read only mount already, so nothing more is needed for it.
fn on_read_only_mount(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(text) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `status` is a valid out parameter and `text` is a C string.
    let mut status: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(text.as_ptr(), &mut status) == 0 && (status.f_flag & libc::ST_RDONLY) != 0 }
}

/// The paths below the workspace that must stay read only and that no read only mount protects: the control paths the
/// caller found (those that exist and sit on a read only mount are left out, and a missing one stays, so a script
/// cannot create it) and `.toolchain`.
pub fn holes(workspace: &Path, discovered: &[PathBuf]) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = discovered.iter().filter(|path| !(std::fs::symlink_metadata(path).is_ok() && on_read_only_mount(path))).cloned().collect();
    let toolchain = workspace.join(".toolchain");
    let is_link = std::fs::symlink_metadata(&toolchain).is_ok_and(|meta| meta.file_type().is_symlink());
    if toolchain.is_dir() && !is_link && !on_read_only_mount(&toolchain) {
        found.push(toolchain);
    }
    found
}

/// How many tasks (threads) this user has in the process namespace: what RLIMIT_NPROC counts.
fn task_count() -> u64 {
    // SAFETY: reading the real user id.
    let uid = unsafe { libc::getuid() };
    let Ok(listing) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let mut total = 0;
    for entry in listing.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(entry.path()) else {
            continue;
        };
        if meta.uid() != uid {
            continue;
        }
        if let Ok(tasks) = std::fs::read_dir(entry.path().join("task")) {
            total += tasks.count() as u64;
        }
    }
    total
}

/// The processes whose parent is `pid`.
fn children(pid: u32) -> Vec<u32> {
    let Ok(listing) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in listing.flatten() {
        let Ok(number) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read(format!("/proc/{number}/stat")) else {
            continue;
        };
        // the command name sits in parentheses and may hold anything, so the fields are read after the last one
        let Some(after) = stat.iter().rposition(|byte| *byte == b')').map(|at| &stat[at + 1..]) else {
            continue;
        };
        let fields: Vec<&[u8]> = after.split(|byte| byte.is_ascii_whitespace()).filter(|field| !field.is_empty()).collect();
        if fields.get(1).and_then(|field| std::str::from_utf8(field).ok()).and_then(|text| text.parse::<u32>().ok()) == Some(pid) {
            found.push(number);
        }
    }
    found
}

/// Kill the command's process group and then whatever it left running (orphans came to this process, the subreaper),
/// as the end of bubblewrap's PID namespace does. `keep` is the command's own process, already reaped by its waiter.
fn end_descendants(group: u32, keep: u32) {
    let me = std::process::id();
    // SAFETY: signalling a process group by number.
    unsafe {
        libc::killpg(group as libc::pid_t, libc::SIGKILL);
    }
    for _ in 0..50 {
        let kids: Vec<u32> = children(me).into_iter().filter(|kid| *kid != keep).collect();
        for kid in &kids {
            // SAFETY: signalling and reaping a child of this process by number.
            unsafe {
                libc::kill(*kid as libc::pid_t, libc::SIGKILL);
                libc::waitpid(*kid as libc::pid_t, std::ptr::null_mut(), 0);
            }
        }
        if kids.is_empty() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// An anonymous file in the temporary directory, gone when closed.
fn anonymous_file() -> std::io::Result<File> {
    let directory = if std::fs::metadata("/tmp").is_ok() { PathBuf::from("/tmp") } else { std::env::temp_dir() };
    std::fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_TMPFILE).mode(0o600).open(directory)
}

/// A private scratch directory `/tmp/pp-call-<random>` for the command's `TMPDIR` and `HOME`, mode 0700.
fn make_scratch() -> Option<PathBuf> {
    use rand::Rng;
    let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789_".chars().collect();
    let directory = if std::fs::metadata("/tmp").is_ok() { PathBuf::from("/tmp") } else { std::env::temp_dir() };
    for _ in 0..100 {
        let suffix: String = (0..8).map(|_| alphabet[rand::thread_rng().gen_range(0..alphabet.len())]).collect();
        let path = directory.join(format!("pp-call-{suffix}"));
        if std::fs::DirBuilder::new().mode(0o700).create(&path).is_ok() {
            return Some(path);
        }
    }
    None
}

/// The environment of a confined command, in Python's order.
fn command_environment(scratch: Option<&Path>) -> Vec<(String, String)> {
    let home = scratch.map(|path| path.display().to_string()).unwrap_or_else(|| "/nonexistent".to_string());
    let mut env: Vec<(String, String)> = [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", home.as_str()),
        ("LANG", "C.UTF-8"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_AUTHOR_NAME", "agent"),
        ("GIT_AUTHOR_EMAIL", "agent@workspace.invalid"),
        ("GIT_COMMITTER_NAME", "agent"),
        ("GIT_COMMITTER_EMAIL", "agent@workspace.invalid"),
    ]
    .iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect();
    if let Some(path) = scratch {
        env.push(("TMPDIR".to_string(), path.display().to_string()));
    }
    env
}

/// Run one shell command string with the Landlock backend: build the confinement, fork, confine the child, exec
/// `bash -c`. The same inputs as the bubblewrap backend for a no network profile, and the same result. A host or a
/// profile that cannot be confined is `Unavailable`, and the command is not run.
pub fn run_landlock(command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], cwd: &str, controls: &ControlPaths) -> Result<SandboxResult, SandboxError> {
    run_landlock_by(command, workspace, profile, stdin, cwd, controls, &process_limit::METHODS)
}

/// `run_landlock` with the ways to hold the process limit that may be tried, in order.
pub fn run_landlock_by(command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], cwd: &str, controls: &ControlPaths, limit_methods: &[&str]) -> Result<SandboxResult, SandboxError> {
    run_landlock_layers(command, workspace, profile, stdin, cwd, Layers::default(), controls, limit_methods)
}

/// `run_landlock` with the layers the caller names. Only the tests can make a `Layers` other than the default.
#[cfg(feature = "test-support")]
pub fn run_landlock_with_layers(command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], cwd: &str, layers: Layers, controls: &ControlPaths) -> Result<SandboxResult, SandboxError> {
    // A run with a layer off is a test control, so it never takes the systemd scope, whose child applies every layer.
    let methods: &[&str] = if layers == Layers::default() { &process_limit::METHODS } else { &[process_limit::METHOD_CGROUP, process_limit::METHOD_RLIMIT] };
    run_landlock_layers(command, workspace, profile, stdin, cwd, layers, controls, methods)
}

#[allow(clippy::too_many_arguments)]
fn run_landlock_layers(command: &str, workspace: &Path, profile: &Profile, stdin: &[u8], cwd: &str, layers: Layers, controls: &ControlPaths, limit_methods: &[&str]) -> Result<SandboxResult, SandboxError> {
    let why = refusal(profile);
    if !why.is_empty() {
        return Err(SandboxError::Unavailable(format!("{why}, so the command was not run")));
    }
    let workspace = realpath(workspace);
    let abi = landlock::abi_version();
    let relative = cwd.trim_matches('/');
    let where_to = if relative.is_empty() { workspace.clone() } else { workspace.join(relative) };
    if !where_to.is_dir() {
        return Err(SandboxError::Unavailable(format!("the working directory {} is not a directory, so the command was not run", where_to.display())));
    }
    let limit = process_limit::acquire(u64::from(profile.max_processes), process_limit::LANDLOCK_WRAPPER_TASKS, limit_methods, None)?;
    let scratch = make_scratch();
    let outcome = run_in_scratch(command, &workspace, &where_to, profile, stdin, layers, controls, abi, scratch.as_deref(), &limit);
    if let Some(path) = &scratch {
        let _ = std::fs::remove_dir_all(path);
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
fn run_in_scratch(command: &str, workspace: &Path, where_to: &Path, profile: &Profile, stdin: &[u8], layers: Layers, controls: &ControlPaths, abi: u32, scratch: Option<&Path>, limit: &ProcessLimit) -> Result<SandboxResult, SandboxError> {
    let unavailable = |why: String| SandboxError::Unavailable(why);
    let env = command_environment(scratch);
    let rules: Vec<Rule> = landlock::rules_for(&profile.ro_mounts, profile.host_write, workspace, scratch, true, &holes(workspace, &controls.binds));
    let nproc = limit.uses_rlimit().then(|| task_count() + u64::from(profile.max_processes)); // the other methods count the command's tasks themselves
    let mut out = anonymous_file().map_err(|error| unavailable(format!("the Landlock sandbox could not be started: {error}")))?;
    let mut err = anonymous_file().map_err(|error| unavailable(format!("the Landlock sandbox could not be started: {error}")))?;
    let feed = if stdin.is_empty() {
        None
    } else {
        let mut file = anonymous_file().map_err(|error| unavailable(format!("the Landlock sandbox could not be started: {error}")))?;
        file.write_all(stdin).and_then(|_| file.seek(SeekFrom::Start(0)).map(|_| ())).map_err(|error| unavailable(format!("the Landlock sandbox could not be started: {error}")))?;
        Some(file)
    };
    // SAFETY: setting a process attribute on this process.
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
    let mut confinement = Confinement::prepare_layers(&rules, abi, layers, nproc).map_err(|error| unavailable(format!("the Landlock sandbox could not be applied: {error}")))?;
    let procs = match limit.procs_file() {
        Some(path) => Some(std::fs::OpenOptions::new().write(true).open(&path).map_err(|error| unavailable(format!("the process limit's cgroup could not be joined: {error}")))?),
        None => None,
    };
    if let Some(file) = &procs {
        confinement.join_cgroup(file.as_raw_fd());
    }
    let scoped = limit.method == process_limit::METHOD_SYSTEMD_SCOPE;
    let mut process;
    let mut error_read = None;
    if scoped {
        if layers != Layers::default() {
            return Err(unavailable("a run with a layer of the confinement off cannot be made inside a systemd scope".to_string()));
        }
        // The scope has to be made by systemd-run before the confinement, which forbids the sockets it needs, so a copy of
        // this program started inside the scope applies the confinement and execs the command.
        let (read_end, write_end) = error_pipe().map_err(|error| unavailable(format!("the Landlock sandbox could not be started: {error}")))?;
        let job = child_job(command, where_to, &env, abi, &rules, write_end);
        let mut line = limit.prefix(false, false);
        line.extend(child_command());
        line.push(CHILD_FLAG.to_string());
        line.push(job);
        process = Command::new(&line[0]);
        process.args(&line[1..]).env_clear().envs(limit.environment(&[]));
        // SAFETY: only setsid runs in the child.
        unsafe {
            process.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        error_read = Some((read_end, write_end));
    } else {
        process = Command::new(SHELL);
        process.arg("-c").arg(command).env_clear().envs(env).current_dir(where_to);
        confinement.confine(&mut process);
    }
    process.stdin(feed.map_or_else(Stdio::null, Stdio::from));
    process.stdout(Stdio::from(out.try_clone().map_err(|error| unavailable(error.to_string()))?));
    process.stderr(Stdio::from(err.try_clone().map_err(|error| unavailable(error.to_string()))?));
    let child = process.spawn().map_err(|error| unavailable(format!("the Landlock sandbox could not be applied: {error}")))?;
    drop(confinement);
    drop(procs);
    if let Some((read_end, write_end)) = error_read {
        // SAFETY: the write end is this function's own, closed once the child holds its copy.
        unsafe {
            libc::close(write_end);
        }
        let problem = read_problem(read_end);
        if !problem.is_empty() {
            let pid = child.id();
            let mut child = child;
            let _ = child.wait();
            end_descendants(pid, pid);
            return Err(unavailable(format!("the Landlock sandbox could not be applied: {problem}")));
        }
    }
    let pid = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut child = child;
        let _ = sender.send(child.wait());
    });
    let mut timed_out = false;
    let status = match receiver.recv_timeout(Duration::from_secs(profile.timeout_s)) {
        Ok(status) => status,
        Err(_) => {
            timed_out = true;
            end_descendants(pid, pid);
            receiver.recv().unwrap_or_else(|_| Ok(std::process::ExitStatus::from_raw(9)))
        }
    };
    end_descendants(pid, pid);
    let returncode = if timed_out {
        -9
    } else {
        match status {
            Ok(done) => done.code().unwrap_or_else(|| -done.signal().unwrap_or(0)),
            Err(error) => return Err(unavailable(format!("the Landlock sandbox could not be waited for: {error}"))),
        }
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    out.seek(SeekFrom::Start(0)).and_then(|_| out.read_to_end(&mut stdout)).map_err(|error| unavailable(error.to_string()))?;
    err.seek(SeekFrom::Start(0)).and_then(|_| err.read_to_end(&mut stderr)).map_err(|error| unavailable(error.to_string()))?;
    Ok(SandboxResult { returncode, stdout, stderr, timed_out, backend: "landlock".to_string(), limit_method: limit.method.to_string() })
}
