// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The bubblewrap backend: the command line builder (`prismpath/onion/bwrap.py`), the per call line
//! (`bwrap_argv`, `limited` and `with_relay` of `prismpath/agent/sandbox_exec.py`) and the runner that starts it.
//! The words must equal Python's for the same inputs, and `tests/fixtures/sandbox.json` holds them to it.

use super::paths::{realpath, relpath, text};
use super::process_limit::{self, ProcessLimit};
use super::profile::Profile;
use super::{ControlPaths, SandboxError, SandboxResult};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

pub const BWRAP: &str = "/usr/bin/bwrap";
pub const MOUNT: &str = "/workspace";
/// The relay's loopback port inside the sandbox, which has its own network namespace, so it cannot clash.
pub const PROXY_PORT: u16 = 3128;
/// Where the proxy's unix socket appears inside; a bind mount cannot be unlinked from inside.
pub const PROXY_SOCKET_IN: &str = "/tmp/.pp-egress.sock";
pub const MODEL_SOCKET_IN: &str = "/tmp/.pp-model.sock";
pub const RELAY: &str = "/usr/bin/socat";
pub const SHELL: &str = "/usr/bin/bash";

/// One bwrap command line, built word by word, with the spelling of each option in one place.
pub struct BwrapLine {
    words: Vec<String>,
}

impl BwrapLine {
    pub fn new(binary: &str) -> BwrapLine {
        BwrapLine { words: vec![binary.to_string()] }
    }

    fn add(&mut self, words: &[&str]) -> &mut BwrapLine {
        self.words.extend(words.iter().map(|word| word.to_string()));
        self
    }

    pub fn unshare_all(&mut self) -> &mut BwrapLine {
        self.add(&["--unshare-all"])
    }
    pub fn share_net(&mut self) -> &mut BwrapLine {
        self.add(&["--share-net"])
    }
    pub fn die_with_parent(&mut self) -> &mut BwrapLine {
        self.add(&["--die-with-parent"])
    }
    pub fn new_session(&mut self) -> &mut BwrapLine {
        self.add(&["--new-session"])
    }
    pub fn cap_drop(&mut self, capability: &str) -> &mut BwrapLine {
        self.add(&["--cap-drop", capability])
    }
    pub fn clearenv(&mut self) -> &mut BwrapLine {
        self.add(&["--clearenv"])
    }
    pub fn setenv(&mut self, name: &str, value: &str) -> &mut BwrapLine {
        self.add(&["--setenv", name, value])
    }
    pub fn bind(&mut self, source: &str, destination: &str) -> &mut BwrapLine {
        self.add(&["--bind", source, destination])
    }
    pub fn ro_bind(&mut self, source: &str, destination: &str) -> &mut BwrapLine {
        self.add(&["--ro-bind", source, destination])
    }
    pub fn symlink(&mut self, target: &str, link: &str) -> &mut BwrapLine {
        self.add(&["--symlink", target, link])
    }
    pub fn proc(&mut self, path: &str) -> &mut BwrapLine {
        self.add(&["--proc", path])
    }
    pub fn dev(&mut self, path: &str) -> &mut BwrapLine {
        self.add(&["--dev", path])
    }
    pub fn tmpfs(&mut self, path: &str) -> &mut BwrapLine {
        self.add(&["--tmpfs", path])
    }
    pub fn chdir(&mut self, path: &str) -> &mut BwrapLine {
        self.add(&["--chdir", path])
    }
    /// Words a caller built itself, placed as they are.
    pub fn raw(&mut self, words: &[String]) -> &mut BwrapLine {
        self.words.extend(words.iter().cloned());
        self
    }
    /// The whole line with `argv` as the command, after `--` when `separator` is set.
    pub fn command(&self, argv: &[String], separator: bool) -> Vec<String> {
        let mut line = self.words.clone();
        if separator {
            line.push("--".to_string());
        }
        line.extend(argv.iter().cloned());
        line
    }
}

/// What the sandbox mounts beside the profile's own read only paths. `control_binds` are host paths below the workspace
/// bound read only over the writable workspace, `control_dirs` the directories that hold them (parents first), each
/// bound onto itself read write first so that as mount points they cannot be renamed, moved or removed from inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mounts {
    pub extra_ro_binds: Vec<(String, String)>,
    pub mount: String,
    pub control_binds: Vec<String>,
    pub extra_args: Vec<String>,
    pub control_dirs: Vec<String>,
}

impl Default for Mounts {
    fn default() -> Mounts {
        Mounts { extra_ro_binds: Vec::new(), mount: MOUNT.to_string(), control_binds: Vec::new(), extra_args: Vec::new(), control_dirs: Vec::new() }
    }
}

/// The two facts about the host that the line depends on, named so a test can fix them: `/usr/lib64` is where x86_64
/// finds its dynamic loader, and `/workspace` is the default mount point a read only host root does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostFacts {
    pub usr_lib64: bool,
    pub workspace_dir: bool,
}

impl HostFacts {
    pub fn probe() -> HostFacts {
        HostFacts { usr_lib64: Path::new("/usr/lib64").is_dir(), workspace_dir: Path::new(MOUNT).is_dir() }
    }
}

fn utf8(path: &Path) -> Result<String, SandboxError> {
    text(path).ok_or_else(|| SandboxError::Unavailable(format!("{} is not text, so the command was not run", path.display())))
}

/// The full bwrap command line, with the mounts of `mounts`. The command starts in `cwd` (a path below the workspace,
/// relative, or empty for its root). A profile whose `net` is a proxy state needs `proxy_socket`, the host path of the
/// proxy's unix socket, which is bound in; the sandbox keeps its own network namespace with only `lo`, and
/// `--share-net` is never added for these states. `env` is (name, value) pairs set after the fixed ones, so they win.
#[allow(clippy::too_many_arguments)]
pub fn bwrap_argv(workspace: &Path, profile: &Profile, command: &[String], mounts: &Mounts, cwd: &str, proxy_socket: &str, env: &[(String, String)], host: HostFacts) -> Result<Vec<String>, SandboxError> {
    let workspace = realpath(workspace);
    let workspace_text = utf8(&workspace)?;
    if profile.net != "none" && proxy_socket.is_empty() {
        return Err(SandboxError::Unavailable("the profile asks for a proxy and no proxy socket was given, so the command was not run".to_string()));
    }
    let mut line = BwrapLine::new(BWRAP);
    line.unshare_all();
    if profile.network && profile.net == "none" {
        line.share_net();
    }
    line.die_with_parent().new_session().cap_drop("ALL").clearenv();
    for (name, value) in [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/tmp"),
        ("LANG", "C.UTF-8"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_AUTHOR_NAME", "agent"),
        ("GIT_AUTHOR_EMAIL", "agent@workspace.invalid"),
        ("GIT_COMMITTER_NAME", "agent"),
        ("GIT_COMMITTER_EMAIL", "agent@workspace.invalid"),
    ] {
        line.setenv(name, value);
    }
    let whole_host = profile.ro_mounts.iter().any(|mount| mount == "/");
    let mut mount = mounts.mount.clone();
    if whole_host && mount == MOUNT && !host.workspace_dir {
        mount = workspace_text.clone(); // a read only host root has no /workspace to mount on, so the workspace stays at its own path
    }
    if whole_host {
        if profile.host_write {
            line.bind("/", "/");
        } else {
            line.ro_bind("/", "/");
        }
    }
    for path in &profile.ro_mounts {
        if path != "/" {
            line.ro_bind(path, path);
        }
    }
    if !whole_host {
        line.symlink("usr/bin", "/bin").symlink("usr/lib", "/lib").symlink("usr/sbin", "/sbin");
        if host.usr_lib64 {
            line.symlink("usr/lib64", "/lib64"); // x86_64 finds its dynamic loader at /lib64; without it nothing starts
        }
    }
    line.proc("/proc").dev("/dev").tmpfs("/tmp").bind(&workspace_text, &mount);
    if profile.net != "none" {
        let proxy = format!("http://127.0.0.1:{PROXY_PORT}");
        line.bind(&utf8(&realpath(Path::new(proxy_socket)))?, PROXY_SOCKET_IN);
        for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            line.setenv(name, &proxy);
        }
        line.setenv("NO_PROXY", "").setenv("no_proxy", "");
    }
    for (name, value) in env {
        line.setenv(name, value);
    }
    line.raw(&mounts.extra_args);
    let toolchain = workspace.join(".toolchain");
    if toolchain.is_dir() && !std::fs::symlink_metadata(&toolchain).is_ok_and(|meta| meta.file_type().is_symlink()) {
        line.ro_bind(&utf8(&toolchain)?, &format!("{mount}/.toolchain"));
    }
    for source in &mounts.control_dirs {
        let relative = utf8(&relpath(Path::new(source), &workspace))?;
        let is_link = std::fs::symlink_metadata(source).is_ok_and(|meta| meta.file_type().is_symlink());
        if relative != "." && relative != ".." && !relative.starts_with("../") && Path::new(source).is_dir() && !is_link {
            line.bind(source, &format!("{mount}/{relative}"));
        }
    }
    for source in &mounts.control_binds {
        let relative = utf8(&relpath(Path::new(source), &workspace))?;
        if relative != ".." && !relative.starts_with("../") && std::fs::symlink_metadata(source).is_ok() {
            line.ro_bind(source, &format!("{mount}/{relative}"));
        }
    }
    for (source, destination) in &mounts.extra_ro_binds {
        line.ro_bind(source, destination);
    }
    let below = cwd.trim_matches('/');
    line.chdir(&if below.is_empty() { mount.clone() } else { format!("{mount}/{below}") });
    Ok(line.command(command, false))
}

/// `command` run by a `bash` that first sets the process limit, then replaces itself with the command (dash has no
/// `ulimit -u`, and bwrap has no process limit of its own).
pub fn limited(command: &[String], max_processes: u32) -> Vec<String> {
    let mut line = vec![SHELL.to_string(), "-c".to_string(), format!("ulimit -u {max_processes} && exec \"$@\""), "bash".to_string()];
    line.extend(command.iter().cloned());
    line
}

/// `command` run after a `socat` relay from 127.0.0.1:PROXY_PORT to the bound proxy socket is listening, and with
/// `model_port` a second relay from 127.0.0.1:model_port to the bound local model socket as well. One that does not come
/// up within about five seconds stops the command, so nothing runs with a route it cannot reach.
pub fn with_relay(command: &[String], model_port: u16) -> Vec<String> {
    let mut ports = vec![(PROXY_PORT, PROXY_SOCKET_IN)];
    if model_port != 0 {
        ports.push((model_port, MODEL_SOCKET_IN));
    }
    let mut script = String::new();
    for (port, socket) in &ports {
        script += &format!("{RELAY} TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:{socket} & ");
    }
    for (port, _) in &ports {
        script += &format!(
            "for i in $(seq 50); do grep -q \":{port:04X} .* 0A \" /proc/net/tcp && break; sleep 0.1; done; grep -q \":{port:04X} .* 0A \" /proc/net/tcp || {{ echo \"the relay on port {port} did not start\" >&2; exit 125; }}; "
        );
    }
    script += "exec \"$@\"";
    let mut line = vec![SHELL.to_string(), "-c".to_string(), script, "bash".to_string()];
    line.extend(command.iter().cloned());
    line
}

/// Run `command` (an argv list) in the sandbox and return what it did. A command that fails is a result. A sandbox
/// that cannot start is `Unavailable`. `controls` are the workspace's control paths as the caller found them.
#[allow(clippy::too_many_arguments)]
pub fn run_sandboxed(command: &[String], workspace: &Path, profile: &Profile, stdin: &[u8], mount: &str, cwd: &str, proxy_socket: &str, controls: &ControlPaths) -> Result<SandboxResult, SandboxError> {
    run_sandboxed_by(command, workspace, profile, stdin, mount, cwd, proxy_socket, controls, &process_limit::METHODS)
}

/// `run_sandboxed` with the ways to hold the process limit that may be tried, in order (the tests narrow it to show each way
/// on its own).
#[allow(clippy::too_many_arguments)]
pub fn run_sandboxed_by(command: &[String], workspace: &Path, profile: &Profile, stdin: &[u8], mount: &str, cwd: &str, proxy_socket: &str, controls: &ControlPaths, limit_methods: &[&str]) -> Result<SandboxResult, SandboxError> {
    if command.is_empty() {
        return Err(SandboxError::BadValue("an empty command".to_string()));
    }
    let limit = process_limit::acquire(u64::from(profile.max_processes), process_limit::BWRAP_WRAPPER_TASKS, limit_methods, None)?;
    let relayed = if profile.net != "none" { with_relay(command, 0) } else { command.to_vec() };
    let inner = if limit.uses_rlimit() { limited(&relayed, profile.max_processes) } else { relayed };
    let mounts = Mounts {
        mount: mount.to_string(),
        control_binds: controls.binds.iter().map(|path| utf8(path)).collect::<Result<_, _>>()?,
        control_dirs: controls.pins.iter().map(|path| utf8(path)).collect::<Result<_, _>>()?,
        ..Mounts::default()
    };
    let argv = bwrap_argv(workspace, profile, &inner, &mounts, cwd, proxy_socket, &[], HostFacts::probe())?;
    run_line(&argv, profile.timeout_s, stdin, &limit)
}

/// Run a built bwrap line. `--info-fd` makes bwrap write a line once its sandbox exists, so a start failure (no user
/// namespaces, a bad mount) is told apart from the command failing. bwrap itself runs with an empty environment so
/// nothing the caller holds appears in `/proc/1/environ` inside. `limit` is how the process limit is held, which puts its
/// own words before bwrap's (a cgroup join or a systemd scope) and says which method held it in the result.
pub fn run_line(argv: &[String], timeout_s: u64, stdin: &[u8], limit: &ProcessLimit) -> Result<SandboxResult, SandboxError> {
    let unavailable = |why: String| SandboxError::Unavailable(why);
    if !available() {
        return Err(unavailable(format!("{BWRAP} is missing or not executable, so the command was not run")));
    }
    let mut descriptors = [0 as RawFd; 2];
    // SAFETY: `descriptors` holds the two descriptors the call fills in.
    if unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(unavailable(format!("{BWRAP} could not be started: {}", std::io::Error::last_os_error())));
    }
    // SAFETY: both descriptors are new and owned here.
    let (read_end, write_end) = unsafe { (OwnedFd::from_raw_fd(descriptors[0]), OwnedFd::from_raw_fd(descriptors[1])) };
    let write_number = write_end.as_raw_fd();
    let mut line = limit.prefix(true, true);
    line.push(argv[0].clone());
    let mut command = Command::new(&line[0]);
    command.args(&line[1..]).arg("--info-fd").arg(write_number.to_string()).args(&argv[1..]).env_clear().envs(limit.environment(&[]));
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // The write end must survive the exec so bwrap can write to it, which is the one descriptor to keep.
    // SAFETY: only an fcntl system call runs in the child.
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(move || {
            let flags = libc::fcntl(write_number, libc::F_GETFD);
            if flags < 0 || libc::fcntl(write_number, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| unavailable(format!("{BWRAP} could not be started: {error}")))?;
    drop(write_end);
    let mut input = child.stdin.take();
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let data = stdin.to_vec();
    let feeder = std::thread::spawn(move || {
        if let Some(pipe) = input.as_mut() {
            let _ = pipe.write_all(&data);
        }
        drop(input);
    });
    let out_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(pipe) = out_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    });
    let err_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(pipe) = err_pipe.as_mut() {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    });
    let pid = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(child.wait());
    });
    let mut timed_out = false;
    let status = match receiver.recv_timeout(Duration::from_secs(timeout_s)) {
        Ok(status) => status,
        Err(_) => {
            timed_out = true;
            // SAFETY: killing the one process this function started.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            receiver.recv().unwrap_or_else(|_| Err(std::io::Error::other("the waiter ended")))
        }
    };
    let _ = feeder.join();
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    // One read, as Python reads: a process the command left behind may still hold the write end open.
    let mut info = vec![0u8; 65536];
    let length = std::fs::File::from(read_end).read(&mut info).unwrap_or(0);
    info.truncate(length);
    let started = serde_json::from_slice::<serde_json::Value>(&info).ok().and_then(|value| value.as_object().map(|map| map.contains_key("child-pid"))).unwrap_or(false);
    if !started {
        let reason: String = String::from_utf8_lossy(&stderr).chars().take(500).collect();
        return Err(unavailable(format!("bwrap did not start the sandbox: {reason}")));
    }
    let returncode = if timed_out {
        -9
    } else {
        use std::os::unix::process::ExitStatusExt;
        let done = status.map_err(|error| unavailable(format!("{BWRAP} could not be waited for: {error}")))?;
        done.code().unwrap_or_else(|| -done.signal().unwrap_or(0))
    };
    Ok(SandboxResult { returncode, stdout, stderr, timed_out, backend: "bwrap".to_string(), limit_method: limit.method.to_string() })
}

/// True when bwrap is there to be run (it may still fail to start, which is `Unavailable` at run).
pub fn available() -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(BWRAP).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}
