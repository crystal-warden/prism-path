// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The workspace's control paths, found in one place for every layer that has to keep them read only
//! (`prismpath/reading/controls.py`).
//!
//! `discover` only looks. It returns every control path that exists and what would have to be created to bind the root
//! ones that are missing, so that a script cannot create `.claude/settings.json` where there is none. `materialize` makes
//! what is missing and records it in a marker file in a private directory outside the workspace, so that a run that was
//! killed before it cleaned up is cleaned up by the next one (`sweep_stale`). The marker is the same JSON Python writes,
//! and each side sweeps the other's. A path is bytes. Python raises where a directory cannot be listed, and the functions
//! that can raise here return `Err`.

use std::collections::HashMap;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

use sha2::{Digest, Sha256};

use super::disk::{git_sub_dirs, walk_names};
use super::Raised;
use super::posix::{self, Bytes};
use super::pyjson::{self, Json};
use super::tables;
use super::unicode::{fold, sort_key};

/// `_COMMONDIR_PLACEHOLDERS`: what an empty `commondir` is seeded with, so git keeps working while it is held read only.
const COMMONDIR_PLACEHOLDERS: [&[u8]; 2] = [b".\n", b"../..\n"];

/// What the caller created, to remove what is still empty afterwards.
#[derive(Debug, Default, Clone)]
pub struct Controls {
    pub binds: Vec<Bytes>,
    pub created_files: Vec<Bytes>,
    pub created_dirs: Vec<Bytes>,
    pub marker: Option<Bytes>,
    pub pins: Vec<Bytes>,
}

/// `Found`: the control paths to protect and what would have to be made to bind them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Found {
    pub binds: Vec<Bytes>,
    pub create_files: Vec<Bytes>,
    pub create_dirs: Vec<Bytes>,
    pub seed_bytes: Vec<(Bytes, Vec<u8>)>,
    pub workspace: Bytes,
    pub pins: Vec<Bytes>,
}

impl Found {
    fn seed_of(&self, path: &[u8]) -> Option<&Vec<u8>> {
        self.seed_bytes.iter().find(|entry| entry.0 == path).map(|entry| &entry.1)
    }
}

fn push_once(list: &mut Vec<Bytes>, path: &[u8]) {
    if !list.iter().any(|known| known == path) {
        list.push(path.to_vec());
    }
}

fn starts_with_directory(path: &[u8], directory: &[u8]) -> bool {
    let mut prefix = directory.to_vec();
    while prefix.last() == Some(&b'/') {
        prefix.pop();
    }
    prefix.push(b'/');
    path.starts_with(&prefix)
}

// ----------------------------------------------------------------- the process and the machine

fn current_uid() -> u32 {
    fs::metadata("/proc/self").map(|found| found.uid()).unwrap_or(u32::MAX)
}

/// `_alive(pid)`: the process exists. A process that cannot be told is taken as alive, so that nothing is swept for it.
fn process_alive(pid: i64) -> bool {
    if pid <= 0 {
        return true;
    }
    let proc_root = std::path::Path::new("/proc");
    if !proc_root.join("self").exists() {
        return true;
    }
    proc_root.join(pid.to_string()).exists()
}

fn candidate_temp_directories() -> Vec<Bytes> {
    let mut out: Vec<Bytes> = Vec::new();
    for name in ["TMPDIR", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(name) {
            out.push(value.as_bytes().to_vec());
        }
    }
    out.extend(["/tmp", "/var/tmp", "/usr/tmp"].iter().map(|dir| dir.as_bytes().to_vec()));
    out
}

/// `tempfile.gettempdir()`: the first candidate directory a file can be made in.
fn temp_directory() -> Bytes {
    for candidate in candidate_temp_directories() {
        let directory = posix::abspath(&candidate);
        let probe = posix::join(&directory, format!("pp-probe-{}", std::process::id()).as_bytes());
        if fs::OpenOptions::new().write(true).create_new(true).open(posix::os_str(&probe)).is_ok() {
            let _ = fs::remove_file(posix::os_str(&probe));
            return directory;
        }
    }
    posix::abspath(b".")
}

/// `marker_dir()`: the private directory the markers live in, outside every workspace.
pub fn marker_dir() -> Bytes {
    posix::join(&temp_directory(), format!("prismpath-controls-{}", current_uid()).as_bytes())
}

/// The name a marker of `workspace` starts with: the first 24 hex digits of the SHA-256 of its resolved path.
pub fn workspace_key(workspace: &[u8]) -> String {
    let digest = Sha256::digest(posix::realpath(workspace));
    digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()[..24].to_string()
}

/// `_private(directory)`: a real directory this user owns that no one else can read or write.
fn private_directory(directory: &[u8]) -> bool {
    match fs::symlink_metadata(posix::os_str(directory)) {
        Ok(found) => found.is_dir() && found.uid() == current_uid() && found.mode() & 0o077 == 0,
        Err(_) => false,
    }
}

/// `on_read_only_mount(path)`: the path is under a read only mount already (the launcher's bind). Read from the mount table,
/// where Python asks `statvfs`, since the standard library has no such call. A table that cannot be read says no.
pub fn on_read_only_mount(path: &[u8]) -> bool {
    let Ok(table) = fs::read("/proc/self/mountinfo") else {
        return false;
    };
    let real = posix::realpath(path);
    let mut best: Option<(usize, bool)> = None;
    for line in table.split(|byte| *byte == b'\n') {
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
        let Some(separator) = fields.iter().position(|field| *field == b"-") else {
            continue;
        };
        if fields.len() < 6 || separator + 3 > fields.len() {
            continue;
        }
        let mount_point = unescape_mount(fields[4]);
        if mount_point != b"/" && !posix::under(&real, &mount_point) {
            continue;
        }
        let read_only = |options: &[u8]| options.split(|byte| *byte == b',').any(|option| option == b"ro");
        let rdonly = read_only(fields[5]) || fields.get(separator + 3).is_some_and(|options| read_only(options));
        if best.is_none_or(|(length, _)| mount_point.len() >= length) {
            best = Some((mount_point.len(), rdonly));
        }
    }
    best.is_some_and(|(_, rdonly)| rdonly)
}

/// The mount table writes a space, tab, newline or backslash in a path as a three digit octal escape.
fn unescape_mount(field: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(field.len());
    let mut at = 0;
    while at < field.len() {
        let octal = field.get(at + 1..at + 4).filter(|digits| field[at] == b'\\' && digits.iter().all(|digit| (b'0'..=b'7').contains(digit)));
        match octal {
            Some(digits) => {
                out.push(digits.iter().fold(0u8, |value, digit| value.wrapping_mul(8).wrapping_add(digit - b'0')));
                at += 4;
            }
            None => {
                out.push(field[at]);
                at += 1;
            }
        }
    }
    out
}

// ----------------------------------------------------------------- the marker

/// `json.dumps` of one text with `ensure_ascii`, or `Err` where Python cannot encode the text (a name that is not UTF-8).
fn dump_text(path: &[u8]) -> Result<String, Raised> {
    let text = std::str::from_utf8(path).map_err(|_| Raised)?;
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(character),
            _ => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    Ok(out)
}

fn dump_list(paths: &[Bytes]) -> Result<String, Raised> {
    let items: Result<Vec<String>, Raised> = paths.iter().map(|path| dump_text(path)).collect();
    Ok(format!("[{}]", items?.join(", ")))
}

static MARKER_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// `_write_marker`: record, before it is created, what is about to be, so that a crash cannot lose it.
fn write_marker(out: &mut Controls, workspace: &[u8], directory: Option<&[u8]>, files: &[Bytes], dirs: &[Bytes]) -> Result<(), Raised> {
    let directory = directory.map(<[u8]>::to_vec).unwrap_or_else(marker_dir);
    let made = make_private_directory(&directory);
    if made.is_err() || !private_directory(&directory) {
        out.marker = None;
        return Ok(());
    }
    if out.marker.is_none() {
        let token = MARKER_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("{}.{}.{token:x}.json", workspace_key(workspace), std::process::id());
        out.marker = Some(posix::join(&directory, name.as_bytes()));
    }
    let text = format!(
        "{{\"pid\": {}, \"workspace\": {}, \"files\": {}, \"dirs\": {}}}",
        std::process::id(),
        dump_text(workspace)?,
        dump_list(files)?,
        dump_list(dirs)?
    );
    let marker = out.marker.clone().unwrap_or_default();
    if fs::write(posix::os_str(&marker), text).is_err() {
        out.marker = None;
    }
    Ok(())
}

/// `directory.mkdir(mode=0o700, parents=True, exist_ok=True)`: the parents get the ordinary mode and the directory 0700.
fn make_private_directory(directory: &[u8]) -> Result<(), Raised> {
    if posix::isdir(directory) {
        return Ok(());
    }
    let parent = posix::dirname(directory);
    if !parent.is_empty() && parent != directory && !posix::isdir(&parent) {
        fs::create_dir_all(posix::os_str(&parent)).map_err(|_| Raised)?;
    }
    fs::DirBuilder::new().mode(0o700).create(posix::os_str(directory)).map_err(|_| Raised)
}

// ----------------------------------------------------------------- sweeping what a killed run left

/// `_removable_file`: the file is an empty placeholder, or a `commondir` placeholder, PrismPath created.
fn removable_file(path: &[u8]) -> std::io::Result<bool> {
    let size = fs::metadata(posix::os_str(path))?.len();
    if size == 0 {
        return Ok(true);
    }
    if posix::pure_name(path) == b"commondir" && size <= 8 {
        let content = fs::read(posix::os_str(path))?;
        return Ok(COMMONDIR_PLACEHOLDERS.contains(&content.as_slice()));
    }
    Ok(false)
}

impl Controls {
    /// `Controls.remove_created`: remove what is still an empty placeholder, the empty directories after it, and the marker.
    pub fn remove_created(&mut self) {
        for path in &self.created_files {
            if posix::isfile(path) && !posix::islink(path) && removable_file(path).unwrap_or(false) {
                let _ = fs::remove_file(posix::os_str(path));
            }
        }
        for path in self.created_dirs.iter().rev() {
            let _ = fs::remove_dir(posix::os_str(path));
        }
        if let Some(marker) = self.marker.take() {
            let _ = fs::remove_file(posix::os_str(&marker));
        }
    }
}

/// `_sweepable`: the only paths a sweep may remove, whatever a marker says.
fn sweepable(workspace: &[u8], extra: &[Bytes]) -> Vec<Bytes> {
    let root = posix::pure_str(&posix::realpath(workspace));
    let under_root = |name: &[u8]| posix::pure_join(&root, name);
    let mut out: Vec<Bytes> = Vec::new();
    for name in [".claude", ".mcp.json", ".gitmodules"].iter().chain(tables::ROOT_CONTROL_NAMES.iter()) {
        out.push(under_root(name.as_bytes()));
    }
    out.extend(tables::TOOL_CONTROL_NAMES.iter().filter(|name| !tables::TOOL_PLACEHOLDER_SKIP.contains(name)).map(|name| under_root(name.as_bytes())));
    out.extend(tables::TOOL_CONTROL_DIRS.iter().map(|name| under_root(name.as_bytes())));
    out.extend(tables::TOOL_CONTROL_FILES.iter().map(|name| under_root(name.as_bytes())));
    for venv in [".venv", "venv"] {
        for name in ["pip.conf", "pip.ini"] {
            out.push(posix::pure_join(&under_root(venv.as_bytes()), name.as_bytes()));
        }
    }
    for entry in extra {
        let mut trimmed = entry.clone();
        while trimmed.last() == Some(&b'/') {
            trimmed.pop();
        }
        let named = posix::pure_str(&trimmed);
        out.push(posix::pure_join(&posix::pure_str(&posix::realpath(&posix::pure_parent(&named))), &posix::pure_name(&named)));
    }
    let git_root = under_root(b".git");
    let mut gitdirs = vec![git_root.clone()];
    gitdirs.extend(git_sub_dirs(&git_root).into_iter().map(|(sub, _)| sub));
    for gitdir in gitdirs {
        out.extend(tables::GIT_CONTROL_FILES.iter().map(|name| posix::pure_join(&gitdir, name.as_bytes())));
        out.extend(tables::GIT_CONTROL_TREES.iter().map(|name| posix::pure_join(&gitdir, name.as_bytes())));
        out.extend(tables::GIT_CONTROL_ANCESTORS.iter().map(|name| posix::pure_join(&gitdir, name.as_bytes())));
    }
    out
}

fn sweepable_path(path: &[u8], allowed: &[Bytes]) -> bool {
    let pure = posix::pure_str(path);
    let resolved = posix::pure_join(&posix::pure_str(&posix::realpath(&posix::pure_parent(&pure))), &posix::pure_name(&pure));
    allowed.contains(&resolved)
}

/// `int(value)` of a JSON value, or `Err` where Python raises.
fn python_int(value: &Json) -> Result<i64, Raised> {
    match value {
        Json::Bool(flag) => Ok(i64::from(*flag)),
        Json::Int(text) => match text.parse::<i64>() {
            Ok(number) => Ok(number),
            Err(_) => text.parse::<f64>().ok().filter(|number| number.is_finite()).map(|number| number.trunc() as i64).ok_or(Raised),
        },
        Json::Float(number) if number.is_finite() => Ok(number.trunc() as i64),
        Json::Text(text) => text.trim().parse::<i64>().map_err(|_| Raised),
        _ => Err(Raised),
    }
}

fn member<'a>(record: &'a [(String, Json)], key: &str) -> Result<&'a Json, Raised> {
    record.iter().find(|entry| entry.0 == key).map(|entry| &entry.1).ok_or(Raised)
}

fn path_list(value: &Json, allowed: &[Bytes]) -> Result<Vec<Bytes>, Raised> {
    let Json::List(items) = value else {
        return Err(Raised);
    };
    let mut out = Vec::new();
    for item in items {
        let Json::Text(text) = item else {
            return Err(Raised);
        };
        if sweepable_path(text.as_bytes(), allowed) {
            out.push(text.as_bytes().to_vec());
        }
    }
    Ok(out)
}

/// One marker read and acted on. `Ok(true)` when its process is still alive, so the marker stays.
fn sweep_one(marker: &[u8], allowed: &[Bytes]) -> Result<bool, Raised> {
    let text = String::from_utf8(fs::read(posix::os_str(marker)).map_err(|_| Raised)?).map_err(|_| Raised)?;
    let Json::Object(record) = pyjson::loads(&text)? else {
        return Err(Raised);
    };
    let pid = python_int(member(&record, "pid")?)?;
    if pid == i64::from(std::process::id()) || process_alive(pid) {
        return Ok(true);
    }
    let files = path_list(member(&record, "files")?, allowed)?;
    let dirs = path_list(member(&record, "dirs")?, allowed)?;
    Controls { created_files: files, created_dirs: dirs, ..Controls::default() }.remove_created();
    Ok(false)
}

/// `sweep_stale`: remove what an earlier run of this workspace created and did not clean up, when it is provably still ours.
pub fn sweep_stale(workspace: &[u8], directory: Option<&[u8]>, extra: &[Bytes]) {
    let directory = directory.map(<[u8]>::to_vec).unwrap_or_else(marker_dir);
    if !private_directory(&directory) {
        return;
    }
    let key = workspace_key(workspace);
    let allowed = sweepable(workspace, extra);
    let Some(names) = posix::listdir(&directory) else {
        return;
    };
    let prefix = format!("{key}.");
    for name in names {
        if !name.starts_with(prefix.as_bytes()) || !name.ends_with(b".json") {
            continue;
        }
        let marker = posix::pure_join(&directory, &name);
        if sweep_one(&marker, &allowed) == Ok(true) {
            continue;
        }
        let _ = fs::remove_file(posix::os_str(&marker));
    }
}

// ----------------------------------------------------------------- discover

/// `held_path(path, workspace)`: what a bind holds for the control path, or `None` for a link that leaves the workspace.
pub fn held_path(path: &[u8], workspace: &[u8]) -> Option<Bytes> {
    if !posix::islink(path) {
        return Some(path.to_vec());
    }
    let target = posix::realpath(path);
    let mut root = posix::realpath(workspace);
    while root.last() == Some(&b'/') {
        root.pop();
    }
    root.push(b'/');
    if target.starts_with(&root) && posix::exists(&target) {
        Some(target)
    } else {
        None
    }
}

/// `extra_path(named, workspace)`: the path and its parent of an extra control path below the workspace, else `None`.
pub fn extra_path(named: &[u8], workspace: &[u8]) -> Option<(Bytes, Bytes)> {
    let mut trimmed = named.to_vec();
    while trimmed.last() == Some(&b'/') {
        trimmed.pop();
    }
    let path = posix::pure_str(if trimmed.is_empty() { b"/" } else { &trimmed });
    let parent = posix::pure_str(&posix::realpath(&posix::pure_parent(&path)));
    let mut root = posix::realpath(workspace);
    while root.last() == Some(&b'/') {
        root.pop();
    }
    root.push(b'/');
    let mut bare = parent.clone();
    while bare.last() == Some(&b'/') {
        bare.pop();
    }
    bare.push(b'/');
    if bare.starts_with(&root) {
        Some((path, parent))
    } else {
        None
    }
}

struct GitWalk<'a> {
    found: &'a mut Found,
    gitdir: Bytes,
}

impl GitWalk<'_> {
    fn bind(&mut self, path: &[u8]) {
        if !posix::islink(path) {
            self.found.binds.push(path.to_vec());
        }
    }

    fn ensure_parent(&mut self, parent: &[u8]) -> bool {
        if parent == self.gitdir.as_slice() {
            return true;
        }
        if posix::islink(parent) {
            return false;
        }
        if posix::isdir(parent) {
            return true;
        }
        if posix::lexists(parent) {
            return false;
        }
        let above = posix::pure_parent(parent);
        if above == parent || !self.ensure_parent(&above) {
            return false;
        }
        push_once(&mut self.found.create_dirs, parent);
        true
    }

    fn ensure_file(&mut self, relative: &str, seed: Option<&[u8]>) {
        let path = posix::pure_join(&self.gitdir, relative.as_bytes());
        if posix::islink(&path) {
            return;
        }
        if !posix::lexists(&path) {
            if !self.ensure_parent(&posix::pure_parent(&path)) {
                return;
            }
            push_once(&mut self.found.create_files, &path);
            if let Some(seed) = seed {
                self.found.seed_bytes.retain(|entry| entry.0 != path);
                self.found.seed_bytes.push((path.clone(), seed.to_vec()));
            }
        }
        self.bind(&path);
    }

    fn ensure_dir(&mut self, relative: &str) {
        let path = posix::pure_join(&self.gitdir, relative.as_bytes());
        if posix::islink(&path) {
            return;
        }
        if !posix::lexists(&path) {
            if !self.ensure_parent(&posix::pure_parent(&path)) {
                return;
            }
            push_once(&mut self.found.create_dirs, &path);
        }
        self.bind(&path);
    }
}

fn sorted_names(directory: &[u8]) -> Result<Vec<Bytes>, Raised> {
    let mut names = posix::listdir(directory).ok_or(Raised)?;
    names.sort_by_key(|name| sort_key(name));
    Ok(names)
}

/// `_discover_gitdir`: every git control file and tree under `gitdir`, with the missing ones scheduled to be made.
fn discover_gitdir(gitdir: &[u8], found: &mut Found, is_worktree: bool) -> Result<(), Raised> {
    {
        let mut walk = GitWalk { found, gitdir: gitdir.to_vec() };
        for name in tables::GIT_CONTROL_FILES {
            if *name == "gitdir" && !is_worktree && !posix::lexists(&posix::pure_join(gitdir, name.as_bytes())) {
                continue;
            }
            if is_worktree && name.starts_with("objects/") && !posix::isdir(&posix::pure_join(gitdir, b"objects")) {
                continue;
            }
            let seed: Option<&[u8]> = if *name == "commondir" { Some(if is_worktree { b"../..\n" } else { b".\n" }) } else { None };
            walk.ensure_file(name, seed);
        }
        for tree in tables::GIT_CONTROL_TREES {
            if is_worktree && tree.starts_with("refs/") && !posix::isdir(&posix::pure_join(gitdir, b"refs")) {
                continue;
            }
            walk.ensure_dir(tree);
        }
    }
    if is_worktree {
        return Ok(());
    }
    let worktrees = posix::pure_join(gitdir, b"worktrees");
    if !posix::lexists(&worktrees) {
        GitWalk { found, gitdir: gitdir.to_vec() }.ensure_dir("worktrees");
    } else if posix::isdir(&worktrees) && !posix::islink(&worktrees) {
        let mut directories: Vec<Bytes> = Vec::new();
        for name in sorted_names(&worktrees)? {
            let entry = posix::pure_join(&worktrees, &name);
            if posix::isdir(&entry) && !posix::islink(&entry) {
                directories.push(entry);
            }
        }
        if directories.is_empty() {
            GitWalk { found, gitdir: gitdir.to_vec() }.bind(&worktrees);
        } else {
            for worktree in directories {
                discover_gitdir(&worktree, found, true)?;
            }
        }
    }
    let modules = posix::pure_join(gitdir, b"modules");
    if !posix::lexists(&modules) {
        GitWalk { found, gitdir: gitdir.to_vec() }.ensure_dir("modules");
    } else if posix::isdir(&modules) && !posix::islink(&modules) {
        let mut bare = modules.clone();
        while bare.last() == Some(&b'/') {
            bare.pop();
        }
        bare.push(b'/');
        let submodules: Vec<Bytes> = git_sub_dirs(gitdir).into_iter().filter(|(sub, is_worktree)| !is_worktree && sub.starts_with(&bare)).map(|(sub, _)| sub).collect();
        if submodules.is_empty() {
            GitWalk { found, gitdir: gitdir.to_vec() }.bind(&modules);
        } else {
            for sub in submodules {
                discover_gitdir(&sub, found, false)?;
            }
        }
    }
    Ok(())
}

fn folded_entries(directory: &[u8]) -> Option<HashMap<Bytes, Bytes>> {
    let mut entries = HashMap::new();
    let mut names = posix::listdir(directory)?;
    names.sort();   // the last of two names that fold alike wins, in byte order on any file system, as controls.py reads it
    for name in names {
        entries.insert(fold(&name), name);
    }
    Some(entries)
}

fn bind_held(found: &mut Found, path: &[u8], workspace: &[u8]) {
    if let Some(held) = held_path(path, workspace) {
        found.binds.push(held);
    }
}

/// `_discover_tool_configs`: the tool configuration files that exist at the root, in tool directories and in a virtual environment.
fn discover_tool_configs(workspace: &[u8], existing: &HashMap<Bytes, Bytes>, found: &mut Found) {
    for name in tables::TOOL_CONTROL_NAMES {
        if let Some(actual) = existing.get(&fold(name.as_bytes())) {
            bind_held(found, &posix::pure_join(workspace, actual), workspace);
        }
    }
    let mut by_directory: Vec<(&str, Vec<&str>)> = Vec::new();
    for entry in tables::TOOL_CONTROL_FILES {
        let (parent, child) = entry.split_once('/').unwrap_or((entry, ""));
        match by_directory.iter_mut().find(|group| group.0 == parent) {
            Some(group) => group.1.push(child),
            None => by_directory.push((parent, vec![child])),
        }
    }
    for (directory, children) in by_directory {
        let Some(actual) = existing.get(&fold(directory.as_bytes())) else {
            continue;
        };
        let Some(linked) = held_path(&posix::pure_join(workspace, actual), workspace) else {
            continue;
        };
        if !posix::isdir(&linked) {
            continue;
        }
        let parent_path = posix::pure_str(&linked);
        if directory == ".cargo" || on_read_only_mount(&parent_path) {
            bind_held(found, &parent_path, workspace);
            continue;
        }
        let Some(inside) = folded_entries(&parent_path) else {
            continue;
        };
        for child in children {
            if let Some(actual_child) = inside.get(&fold(child.as_bytes())) {
                bind_held(found, &posix::pure_join(&parent_path, actual_child), workspace);
            }
        }
    }
    for venv_name in [".venv", "venv"] {
        let Some(actual) = existing.get(venv_name.as_bytes()).filter(|name| !name.is_empty()) else {
            continue;
        };
        let venv_path = posix::pure_join(workspace, actual);
        if posix::islink(&venv_path) || !posix::isdir(&venv_path) {
            continue;
        }
        let Some(entries) = folded_entries(&venv_path) else {
            continue;
        };
        for wanted in ["pyvenv.cfg", "pip.conf", "pip.ini"] {
            if let Some(actual_entry) = entries.get(wanted.as_bytes()) {
                bind_held(found, &posix::pure_join(&venv_path, actual_entry), workspace);
            }
        }
    }
}

fn ancestors(path: &[u8]) -> Vec<Bytes> {
    let mut out = Vec::new();
    let mut here = posix::pure_str(path);
    loop {
        let parent = posix::pure_parent(&here);
        if parent == here {
            break;
        }
        out.push(parent.clone());
        here = parent;
    }
    out
}

/// `discover(workspace, extra)`: look at `workspace` and list its control paths, creating nothing. `Err` where Python raises.
pub fn discover(workspace: &[u8], extra: &[Bytes]) -> Result<Found, Raised> {
    let workspace = posix::pure_str(workspace);
    let mut found = Found { workspace: workspace.clone(), ..Found::default() };
    let mut existing = folded_entries(&workspace).ok_or(Raised)?;
    let mut root_names: Vec<&str> = vec![".claude", ".mcp.json"];
    root_names.extend(tables::ROOT_CONTROL_NAMES);
    for name in root_names {
        let key = fold(name.as_bytes());
        if !existing.contains_key(&key) {
            let path = posix::pure_join(&workspace, name.as_bytes());
            if name == ".claude" { found.create_dirs.push(path) } else { found.create_files.push(path) }
            existing.insert(key.clone(), name.as_bytes().to_vec());
        }
        let actual = existing[&key].clone();
        bind_held(&mut found, &posix::pure_join(&workspace, &actual), &workspace);
    }
    discover_tool_configs(&workspace, &existing, &mut found);
    let git_name = existing.get(b".git".as_slice()).cloned();
    let git = match &git_name {
        Some(name) => posix::pure_join(&workspace, name),
        None => posix::pure_join(&workspace, b".git"),
    };
    if git_name.is_some() && !posix::islink(&git) && (posix::isdir(&git) || posix::isfile(&git)) {
        if !existing.contains_key(b".gitmodules".as_slice()) {
            found.create_files.push(posix::pure_join(&workspace, b".gitmodules"));
            existing.insert(b".gitmodules".to_vec(), b".gitmodules".to_vec());
        }
        let modules_file = posix::pure_join(&workspace, &existing[b".gitmodules".as_slice()]);
        bind_held(&mut found, &modules_file, &workspace);
        if posix::isfile(&git) {
            bind_held(&mut found, &git, &workspace);
        } else {
            discover_gitdir(&git, &mut found, false)?;
        }
    } else if let Some(actual) = existing.get(b".gitmodules".as_slice()) {
        let modules_file = posix::pure_join(&workspace, actual);
        bind_held(&mut found, &modules_file, &workspace);
    }
    for named in extra {
        let Some((path, parent)) = extra_path(named, &workspace) else {
            continue;
        };
        if !posix::lexists(&path) {
            if !posix::isdir(&parent) {
                continue;
            }
            if named.ends_with(b"/") { found.create_dirs.push(path.clone()) } else { found.create_files.push(path.clone()) }
        }
        bind_held(&mut found, &path, &workspace);
    }
    let bound_dirs: Vec<Bytes> = found.binds.clone();
    for hit in walk_names(&workspace) {
        let path = posix::pure_str(&hit);
        if posix::pure_parent(&path) != workspace && !ancestors(&path).iter().any(|parent| bound_dirs.contains(parent)) {
            bind_held(&mut found, &path, &workspace);
        }
    }
    let mut unique: Vec<Bytes> = Vec::new();
    for bind in &found.binds {
        push_once(&mut unique, bind);
    }
    found.binds = unique;
    let mut gitdirs: Vec<Bytes> = Vec::new();
    if git_name.is_some() && posix::isdir(&git) && !posix::islink(&git) {
        gitdirs.push(git.clone());
        gitdirs.extend(git_sub_dirs(&git).into_iter().map(|(sub, _)| sub));
    }
    found.pins = pin_dirs(&workspace, &found.binds, &gitdirs);
    Ok(found)
}

/// `pin_dirs`: the directories bubblewrap binds onto themselves so that none can be renamed, moved or removed from inside
/// the sandbox, parents before their children.
pub fn pin_dirs(workspace: &[u8], binds: &[Bytes], gitdirs: &[Bytes]) -> Vec<Bytes> {
    let root = posix::normpath(workspace);
    let held: Vec<Bytes> = binds.iter().map(|bind| posix::normpath(bind)).collect();
    let mut wanted: Vec<Bytes> = Vec::new();
    let climb = |start: &[u8], wanted: &mut Vec<Bytes>| {
        let mut chain: Vec<Bytes> = Vec::new();
        let mut directory = start.to_vec();
        while directory != root && starts_with_directory(&directory, &root) {
            chain.push(directory.clone());
            directory = posix::dirname(&directory);
        }
        for here in chain.into_iter().rev() {
            push_once(wanted, &here);
        }
    };
    for path in binds {
        climb(&posix::dirname(&posix::normpath(path)), &mut wanted);
    }
    for gitdir in gitdirs {
        climb(&posix::normpath(gitdir), &mut wanted);
    }
    let covered = |start: &[u8]| {
        let mut directory = start.to_vec();
        while directory != root && starts_with_directory(&directory, &root) {
            if held.contains(&directory) {
                return true;
            }
            directory = posix::dirname(&directory);
        }
        false
    };
    let mut pins: Vec<Bytes> = wanted.into_iter().filter(|directory| !covered(directory) && posix::realpath(directory) == *directory).collect();
    pins.sort_by_key(|directory| directory.iter().filter(|byte| **byte == b'/').count());
    pins
}

/// `materialize(found, out, directory)`: create what `found` says is missing, so it can be bound, and record it in `out` as it
/// goes. The marker is written before the creating, so a crash cannot lose what was made. `Err` where Python raises.
pub fn materialize(found: &Found, out: &mut Controls, directory: Option<&[u8]>) -> Result<(), Raised> {
    let mut planned_dirs: Vec<Bytes> = Vec::new();
    for path in &found.create_dirs {
        let parent = posix::pure_parent(path);
        if posix::isdir(&parent) || planned_dirs.contains(&parent) {
            planned_dirs.push(path.clone());
        }
    }
    let planned_files: Vec<Bytes> = found.create_files.iter().filter(|path| {
        let parent = posix::pure_parent(path);
        posix::isdir(&parent) || planned_dirs.contains(&parent)
    }).cloned().collect();
    if !found.workspace.is_empty() && (!planned_files.is_empty() || !planned_dirs.is_empty()) {
        write_marker(out, &found.workspace, directory, &planned_files, &planned_dirs)?;
    }
    for path in &planned_dirs {
        if posix::isdir(&posix::pure_parent(path)) {
            match fs::create_dir(posix::os_str(path)) {
                Ok(()) => {}
                Err(_) if posix::isdir(path) => {}
                Err(_) => return Err(Raised),
            }
            out.created_dirs.push(path.clone());
        }
    }
    for path in &planned_files {
        if posix::isdir(&posix::pure_parent(path)) {
            match found.seed_of(path) {
                Some(seed) => fs::write(posix::os_str(path), seed).map_err(|_| Raised)?,
                None => {
                    let file = fs::OpenOptions::new().append(true).create(true).open(posix::os_str(path)).map_err(|_| Raised)?;
                    let _ = file.set_modified(std::time::SystemTime::now());
                }
            }
            out.created_files.push(path.clone());
        }
    }
    out.binds = found.binds.clone();
    out.pins = found.pins.clone();
    Ok(())
}

/// `prepare(workspace, out, directory, extra)`: `sweep_stale`, then `discover`, then `materialize` into `out`, in that order.
pub fn prepare(workspace: &[u8], out: &mut Controls, directory: Option<&[u8]>, extra: &[Bytes]) -> Result<Found, Raised> {
    sweep_stale(workspace, directory, extra);
    let found = discover(workspace, extra)?;
    materialize(&found, out, directory)?;
    Ok(found)
}

/// The mode a file the process makes gets, for a test that compares what Python and Rust created.
pub fn permissions_of(path: &[u8]) -> Option<u32> {
    fs::metadata(posix::os_str(path)).ok().map(|found| found.permissions().mode() & 0o7777)
}
