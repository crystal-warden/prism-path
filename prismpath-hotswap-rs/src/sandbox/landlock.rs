// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Landlock backend of the per call sandbox: the same profile, applied by the kernel to one process instead of by a
//! mount namespace. It is the port of `prismpath/agent/landlock.py`, and its comments there explain the choices (why
//! Landlock at all, why the seccomp filter refuses `socket()`, what a hole in the workspace costs). What follows says
//! only what differs in how this port does it.
//!
//! Python forks a fresh interpreter that confines itself and execs. Here the confinement is built before the fork (the
//! ruleset and its rules), and the child applies it between fork and exec with system calls only. A confinement that
//! cannot be applied makes `spawn` fail, so the command is never run unconfined.

use super::paths::normpath;
use super::seccomp;
use std::collections::HashSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

const SYS_CREATE: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT: libc::c_long = 446;
const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

pub const FS_EXECUTE: u64 = 1 << 0;
pub const FS_WRITE_FILE: u64 = 1 << 1;
pub const FS_READ_FILE: u64 = 1 << 2;
pub const FS_READ_DIR: u64 = 1 << 3;
pub const FS_REFER: u64 = 1 << 13;
pub const FS_TRUNCATE: u64 = 1 << 14;
pub const FS_IOCTL_DEV: u64 = 1 << 15;
pub const FS_RESOLVE_UNIX: u64 = 1 << 16;
pub const NET_BIND_TCP: u64 = 1 << 0;
pub const NET_CONNECT_TCP: u64 = 1 << 1;
pub const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub const SCOPE_SIGNAL: u64 = 1 << 1;

const FS_FIRST_ABI: u64 = (1 << 13) - 1;
/// (first ABI that has it, right)
const FS_BY_ABI: [(u32, u64); 4] = [(2, FS_REFER), (3, FS_TRUNCATE), (5, FS_IOCTL_DEV), (9, FS_RESOLVE_UNIX)];

pub const READ_ONLY: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
/// What a rule on something that is not a directory may carry.
const FILE_RIGHTS: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
/// Every right, which is what Python's `~0` asks for before it is masked to what the ABI handles.
pub const ALL_RIGHTS: u64 = u64::MAX;

pub const DEVICES: [&str; 5] = ["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom"];
pub const PROC_FILES: [&str; 5] = ["/proc/cpuinfo", "/proc/meminfo", "/proc/loadavg", "/proc/uptime", "/proc/version"];

/// The kernel's Landlock ABI, or 0 when Landlock is not usable here (a kernel before 5.13, a build or boot setting
/// without it, or a machine this module has no syscall table for).
pub fn abi_version() -> u32 {
    if !matches!(seccomp::machine(), "x86_64" | "aarch64") {
        return 0;
    }
    // SAFETY: a version query takes a null attribute and a zero size and touches no memory.
    let got = unsafe { libc::syscall(SYS_CREATE, std::ptr::null::<libc::c_void>(), 0usize, CREATE_RULESET_VERSION) };
    if got > 0 {
        got as u32
    } else {
        0
    }
}

pub fn available() -> bool {
    abi_version() >= 1
}

pub fn handled_fs(abi: u32) -> u64 {
    FS_BY_ABI.iter().filter(|(first, _)| abi >= *first).fold(FS_FIRST_ABI, |mask, (_, right)| mask | right)
}

pub fn handled_net(abi: u32) -> u64 {
    if abi >= 4 {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0
    }
}

pub fn handled_scope(abi: u32) -> u64 {
    if abi >= 6 {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0
    }
}

/// One path and the access it is granted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rule {
    pub path: PathBuf,
    pub access: u64,
}

fn rule(path: impl Into<PathBuf>, access: u64) -> Rule {
    Rule { path: path.into(), access }
}

/// The rules that make the workspace writable except for `holes`, which stay read only. See the Python docstring for
/// what a hole costs: a directory that has a hole at or below it is entered entry by entry, so a new entry cannot be
/// made directly in it. Links are skipped, so a link is never a way to a path that has no rule.
pub fn workspace_rules(workspace: &Path, holes: &[PathBuf]) -> Vec<Rule> {
    let workspace = normpath(workspace);
    let holes: HashSet<PathBuf> = holes.iter().map(|hole| normpath(hole)).collect();
    if holes.is_empty() {
        return vec![rule(workspace, ALL_RIGHTS)];
    }
    let mut rules = Vec::new();
    plan_directory(&workspace, &holes, &mut rules);
    rules
}

/// True when a hole is strictly below `path`, compared as Python does, on the path text with one slash added.
fn hole_below(path: &Path, holes: &HashSet<PathBuf>) -> bool {
    let mut prefix = path.as_os_str().as_encoded_bytes().to_vec();
    while prefix.last() == Some(&b'/') {
        prefix.pop();
    }
    prefix.push(b'/');
    holes.iter().any(|hole| hole.as_os_str().as_encoded_bytes().starts_with(&prefix))
}

fn plan_directory(directory: &Path, holes: &HashSet<PathBuf>, rules: &mut Vec<Rule>) {
    rules.push(rule(directory, FS_READ_DIR));
    let Ok(listing) = std::fs::read_dir(directory) else {
        return;
    };
    let entries: Vec<_> = listing.flatten().collect();
    for entry in entries {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if holes.contains(&path) {
            rules.push(rule(path, if kind.is_dir() { READ_ONLY } else { FS_READ_FILE }));
        } else if kind.is_dir() {
            if hole_below(&path, holes) {
                plan_directory(&path, holes, rules);
            } else {
                rules.push(rule(path, ALL_RIGHTS));
            }
        } else {
            rules.push(rule(path, FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_EXECUTE));
        }
    }
}

/// The path rules of a no network profile. The caller supplies the paths as they are in the outer sandbox, so the
/// workspace is at its own path.
pub fn rules_for(ro_mounts: &[String], host_write: bool, workspace: &Path, scratch: Option<&Path>, proc_files: bool, holes: &[PathBuf]) -> Vec<Rule> {
    let mut out = Vec::new();
    for path in ro_mounts {
        out.push(rule(path, if path == "/" && host_write { ALL_RIGHTS } else { READ_ONLY }));
    }
    out.extend(workspace_rules(workspace, holes));
    if let Some(scratch) = scratch {
        out.push(rule(scratch, ALL_RIGHTS));
    }
    for device in DEVICES {
        out.push(rule(device, FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV));
    }
    if proc_files {
        for path in PROC_FILES {
            out.push(rule(path, FS_READ_FILE));
        }
    }
    out
}

/// Which layers of the confinement are applied. A normal build has one value, every layer on, and no way to make another.
/// The tests that show each layer stops what it should on its own build the others with `Layers::with`, which exists
/// only under the `test-support` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layers {
    net_rules: bool,
    seccomp: bool,
    scope_rules: bool,
}

impl Default for Layers {
    fn default() -> Layers {
        Layers { net_rules: true, seccomp: true, scope_rules: true }
    }
}

#[cfg(feature = "test-support")]
impl Layers {
    /// A confinement with the named layers on and the rest off.
    pub fn with(net_rules: bool, seccomp: bool, scope_rules: bool) -> Layers {
        Layers { net_rules, seccomp, scope_rules }
    }
}

fn last_error(step: &str) -> std::io::Error {
    let error = std::io::Error::last_os_error();
    std::io::Error::new(error.kind(), format!("{step}: {error}"))
}

fn create_ruleset(abi: u32, layers: Layers) -> std::io::Result<OwnedFd> {
    let fs = handled_fs(abi);
    let net = if layers.net_rules { handled_net(abi) } else { 0 };
    let scope = if layers.scope_rules { handled_scope(abi) } else { 0 };
    let mut attribute: Vec<u8> = fs.to_ne_bytes().to_vec();
    if abi >= 4 {
        attribute.extend_from_slice(&net.to_ne_bytes());
    }
    if abi >= 6 {
        attribute.extend_from_slice(&scope.to_ne_bytes());
    }
    // SAFETY: the attribute buffer is as long as the size passed with it.
    let descriptor = unsafe { libc::syscall(SYS_CREATE, attribute.as_ptr(), attribute.len(), 0u32) };
    if descriptor < 0 {
        return Err(last_error("landlock_create_ruleset"));
    }
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor as RawFd) })
}

/// Add one path rule. A path that does not exist is skipped, since there is nothing to allow.
fn add_rule(ruleset: &OwnedFd, handled: u64, path_rule: &Rule) -> std::io::Result<bool> {
    let Ok(opened) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_CLOEXEC).open(&path_rule.path) else {
        return Ok(false);
    };
    let mut access = path_rule.access & handled;
    if !path_rule.path.is_dir() {
        access &= FILE_RIGHTS;
    }
    if access == 0 {
        return Ok(false);
    }
    let mut attribute = [0u8; 12];
    attribute[..8].copy_from_slice(&access.to_ne_bytes());
    attribute[8..].copy_from_slice(&opened.as_raw_fd().to_ne_bytes());
    // SAFETY: the attribute is the 12 byte packed `landlock_path_beneath_attr` the kernel reads.
    let status = unsafe { libc::syscall(SYS_ADD_RULE, ruleset.as_raw_fd(), RULE_PATH_BENEATH, attribute.as_ptr(), 0u32) };
    if status != 0 {
        let error = std::io::Error::last_os_error();
        return Err(std::io::Error::new(error.kind(), format!("landlock_add_rule {}: {error}", path_rule.path.display())));
    }
    Ok(true)
}

/// What a child applies to itself: plain data and one descriptor number, so it can move into a `pre_exec` closure.
#[derive(Clone)]
struct Applier {
    ruleset: RawFd,
    filters: Option<Arc<Vec<libc::sock_filter>>>,
    nproc: Option<libc::rlim_t>,
    /// An open `cgroup.procs` of the command's process limit cgroup, which the process joins before it is confined.
    join_procs: Option<RawFd>,
}

impl Applier {
    /// The system calls that confine the calling process for good: the cgroup join, no new privileges, the process limit,
    /// the seccomp filter, then the Landlock domain. It allocates nothing, so a forked child may run it before exec.
    fn apply(&self) -> std::io::Result<()> {
        if let Some(procs) = self.join_procs {
            // "0" names the writer itself. It is done before the confinement, which forbids the write, and before any task is made.
            // SAFETY: writing one byte from a static buffer to a descriptor the caller keeps open.
            if unsafe { libc::write(procs, b"0".as_ptr().cast(), 1) } != 1 {
                return Err(last_error("cgroup join"));
            }
        }
        // SAFETY: plain system calls on this process with values that live for the call.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(last_error("no_new_privs"));
            }
            if let Some(limit) = self.nproc {
                let setting = libc::rlimit { rlim_cur: limit, rlim_max: limit };
                if libc::setrlimit(libc::RLIMIT_NPROC, &setting) != 0 {
                    return Err(last_error("setrlimit"));
                }
            }
        }
        if let Some(filters) = &self.filters {
            seccomp::install(filters)?;
        }
        // SAFETY: restricting this process with a ruleset descriptor it holds.
        if unsafe { libc::syscall(SYS_RESTRICT, self.ruleset, 0u32) } != 0 {
            return Err(last_error("landlock_restrict_self"));
        }
        Ok(())
    }
}

/// A confinement built and ready to apply: the ruleset with its rules, the seccomp program, the process limit.
pub struct Confinement {
    ruleset: OwnedFd,
    filters: Option<Arc<Vec<libc::sock_filter>>>,
    nproc: Option<libc::rlim_t>,
    join_procs: Option<RawFd>,
}

impl Confinement {
    /// Build the ruleset and its rules. Nothing is applied to any process yet. `nproc` is the process limit, lowered to
    /// the hard limit of the caller's own outer sandbox when that is smaller, never raised past it.
    pub fn prepare(rules: &[Rule], abi: u32, nproc: Option<u64>) -> std::io::Result<Confinement> {
        Confinement::prepare_layers(rules, abi, Layers::default(), nproc)
    }

    /// `prepare` with the layers the caller names. Only the tests can make a `Layers` other than the default.
    #[cfg(feature = "test-support")]
    pub fn prepare_with_layers(rules: &[Rule], abi: u32, layers: Layers, nproc: Option<u64>) -> std::io::Result<Confinement> {
        Confinement::prepare_layers(rules, abi, layers, nproc)
    }

    pub(super) fn prepare_layers(rules: &[Rule], abi: u32, layers: Layers, nproc: Option<u64>) -> std::io::Result<Confinement> {
        if abi < 1 {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }
        let ruleset = create_ruleset(abi, layers)?;
        let handled = handled_fs(abi);
        for path_rule in rules {
            add_rule(&ruleset, handled, path_rule)?;
        }
        let filters = if layers.seccomp { Some(Arc::new(seccomp::filters(seccomp::machine()).map_err(|error| std::io::Error::other(error.to_string()))?)) } else { None };
        let nproc = nproc.map(|wanted| {
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: `limit` is a valid out parameter.
            let known = unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut limit) } == 0;
            let wanted = wanted as libc::rlim_t;
            if known && limit.rlim_max != libc::RLIM_INFINITY {
                wanted.min(limit.rlim_max)
            } else {
                wanted
            }
        });
        Ok(Confinement { ruleset, filters, nproc, join_procs: None })
    }

    /// Have the confined process write "0" to this open `cgroup.procs` first, which moves it into the cgroup of its process
    /// limit. The caller keeps the file open until the child has been spawned.
    pub fn join_cgroup(&mut self, procs: RawFd) {
        self.join_procs = Some(procs);
    }

    fn applier(&self) -> Applier {
        Applier { ruleset: self.ruleset.as_raw_fd(), filters: self.filters.clone(), nproc: self.nproc, join_procs: self.join_procs }
    }

    /// Confine the calling process for good. Any failure must stop the caller before it runs anything.
    pub fn apply(&self) -> std::io::Result<()> {
        self.applier().apply()
    }

    /// Arrange for the child of `command` to apply this confinement, in a new session, with every inherited descriptor
    /// above the standard three marked close on exec, before it execs. The caller keeps this value alive until `spawn`
    /// has returned, since the closure names its ruleset descriptor.
    pub fn confine(&self, command: &mut Command) {
        let applier = self.applier();
        // SAFETY: the closure makes only system calls and allocates nothing after the fork.
        unsafe {
            command.pre_exec(move || {
                libc::setsid();
                // CLOSE_RANGE_CLOEXEC, so the standard library's own pipe still reports an exec failure
                libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32);
                applier.apply()
            });
        }
    }
}

/// Confine the calling process for good, as `landlock.enforce` does: no new privileges, the process limit, the seccomp
/// filter, then the Landlock domain with `rules`. Errors when any part cannot be applied, and the caller must then not
/// exec.
pub fn enforce(rules: &[Rule], abi: Option<u32>, nproc: Option<u64>) -> std::io::Result<()> {
    let abi = abi.unwrap_or_else(abi_version);
    Confinement::prepare(rules, abi, nproc)?.apply()
}

