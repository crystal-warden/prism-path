// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The disk half of the reading: what a path resolves to, whether a link is on the way, and whether a file is a control file
//! or a hard link to one. This is `disk_facts` of `prismpath/reading/classifier.py` and everything it calls, reading the
//! disk the way Python does at the moment of the call.
//!
//! [`DiskReader`] implements [`Facts`], so `classify` reads a call on a real tree with no recorded tables. Every name is
//! compared as `fold(name)`, which is NFC then case folding (`unicode.rs`), and a walk looks at the same entries in the
//! same order and stops at the same limit as `os.walk` does (`posix.rs`). A path is bytes, since a name on the disk need
//! not be UTF-8. The hook's own code paths, which Python reads off the running interpreter, are given by the caller.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;

use super::pyjson::{self, Json};
use super::Raised;
use super::posix::{self, Bytes};
use super::tables;
use super::unicode::{fold, sort_key};
use super::zone::{InformationPoint, ZoneSource};
use super::{DiskFacts, Facts};

/// What the classifier is told about the world on the disk: the workspace, the toolchain directories, the PrismPath home
/// and the code the hook runs from. Built the way `Config.__post_init__` builds its fields.
#[derive(Debug, Clone)]
pub struct DiskConfig {
    /// The workspace, resolved.
    pub workspace: Bytes,
    /// The toolchain directories, each as `str(Path(...))`.
    pub toolchain_dirs: Vec<Bytes>,
    /// The PrismPath home directory, normalized, when one is set.
    pub home: Option<Bytes>,
    /// The paths the hook's own code is loaded from. Python reads the running interpreter's when none are given, and no
    /// Rust process has such paths, so the caller names them.
    pub hook_code: Vec<Bytes>,
}

impl DiskConfig {
    /// `Config(workspace, toolchain_dirs, ..., home, hook_code)`.
    pub fn new(workspace: &[u8], toolchain_dirs: &[Bytes], home: Option<&[u8]>, hook_code: &[Bytes]) -> DiskConfig {
        DiskConfig {
            workspace: posix::pure_str(&posix::realpath(workspace)),
            toolchain_dirs: toolchain_dirs.iter().map(|dir| posix::pure_str(dir)).collect(),
            home: home.map(|dir| posix::pure_str(&posix::normpath(&posix::pure_str(dir)))),
            hook_code: hook_code.to_vec(),
        }
    }

    /// `Config.for_workspace`: the workspace's own `.toolchain` and the host's toolchain directories under `user_home`.
    pub fn for_workspace(workspace: &[u8], user_home: &[u8], home: Option<&[u8]>, hook_code: &[Bytes]) -> DiskConfig {
        let resolved = posix::pure_str(&posix::realpath(workspace));
        let mut dirs = vec![posix::pure_join(&resolved, b".toolchain")];
        dirs.extend(["/usr", "/opt", "/etc"].iter().map(|dir| dir.as_bytes().to_vec()));
        for name in [".cargo", ".rustup", ".elan", ".local", ".npm", ".pyenv"] {
            dirs.push(posix::pure_join(user_home, name.as_bytes()));
        }
        DiskConfig::new(&resolved, &dirs, home, hook_code)
    }

    /// `host_path`: the host path a model's path names, lexically. Relative paths are inside the workspace, and `/workspace`
    /// is the workspace's mount point in the sandbox.
    pub fn host_path(&self, raw: &[u8]) -> Bytes {
        let mount = tables::MOUNT.as_bytes();
        if raw == mount || (raw.starts_with(mount) && raw.get(mount.len()) == Some(&b'/')) {
            let mut out = self.workspace.clone();
            out.extend_from_slice(&raw[mount.len()..]);
            return out;
        }
        if raw.first() == Some(&b'/') {
            return raw.to_vec();
        }
        let mut out = self.workspace.clone();
        out.push(b'/');
        out.extend_from_slice(raw);
        out
    }
}

fn listed(list: &[&str], name: &[u8]) -> bool {
    list.iter().any(|word| word.as_bytes() == name)
}

fn joined(parts: &[&[u8]]) -> Bytes {
    parts.join(&b'/')
}

fn components(path: &[u8]) -> Vec<&[u8]> {
    path.split(|byte| *byte == b'/').collect()
}

fn starts_with_directory(path: &[u8], directory: &[u8]) -> bool {
    let mut prefix = directory.to_vec();
    while prefix.last() == Some(&b'/') {
        prefix.pop();
    }
    prefix.push(b'/');
    path.starts_with(&prefix)
}

fn trim_slashes(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    &path[..end]
}

// ----------------------------------------------------------------- the walks

/// `walk_names(top)`: every file or directory below `top` whose name is a control name, or whose parent and name are a
/// listed tool control file. At most `WALK_LIMIT` entries are examined, and the skipped and control directories are not entered.
pub fn walk_names(top: &[u8]) -> Vec<Bytes> {
    let mut found: Vec<Bytes> = Vec::new();
    let mut seen = 0usize;
    posix::walk(top, |listing| {
        listing.dirs.retain(|name| !listed(tables::WALK_SKIP, name));
        listing.dirs.sort();                       // one order on any file system, as classifier.walk_names reads it
        listing.files.sort();
        let parent_folded = fold(&posix::basename(&listing.here));
        let check_pair = listed(tables::TOOL_CONTROL_DIRS, &parent_folded);
        let pair_matches = |name_folded: &[u8]| {
            let pair = [parent_folded.as_slice(), name_folded].join(&b'/');
            check_pair && listed(tables::TOOL_CONTROL_FILES, &pair)
        };
        let names_control = |name_folded: &[u8]| listed(tables::CONTROL_NAMES, name_folded) || listed(tables::TOOL_CONTROL_NAMES, name_folded);
        let mut next_dirs: Vec<Bytes> = Vec::new();
        for name in std::mem::take(&mut listing.dirs) {
            seen += 1;
            let name_folded = fold(&name);
            if listed(tables::CONTROL_DIR_NAMES, &name_folded) {
                found.push(posix::join(&listing.here, &name));
                continue;
            }
            if names_control(&name_folded) || pair_matches(&name_folded) {
                found.push(posix::join(&listing.here, &name));
            }
            next_dirs.push(name);
        }
        listing.dirs = next_dirs;
        for name in &listing.files {
            seen += 1;
            let name_folded = fold(name);
            if names_control(&name_folded) || listed(tables::CONTROL_DIR_NAMES, &name_folded) || pair_matches(&name_folded) {
                found.push(posix::join(&listing.here, name));
            }
        }
        seen > tables::WALK_LIMIT
    });
    found
}

fn is_real_directory(path: &[u8]) -> bool {
    posix::isdir(path) && !posix::islink(path)
}

fn sorted_entries(directory: &[u8]) -> Option<Vec<Bytes>> {
    let mut names: Vec<Bytes> = std::fs::read_dir(posix::os_str(directory))
        .ok()?
        .map(|entry| entry.map(|found| std::os::unix::ffi::OsStrExt::as_bytes(found.file_name().as_os_str()).to_vec()))
        .collect::<Result<_, _>>()
        .ok()?;
    names.sort_by_key(|name| sort_key(name));
    Some(names)
}

struct SubDirectoryWalk {
    found: Vec<(Bytes, bool)>,
    seen: usize,
}

impl SubDirectoryWalk {
    fn walk_gitdir(&mut self, root: &[u8]) {
        let worktrees = posix::pure_join(root, b"worktrees");
        if is_real_directory(&worktrees) {
            for name in sorted_entries(&worktrees).unwrap_or_default() {
                self.seen += 1;
                if self.seen > tables::WALK_LIMIT {
                    return;
                }
                let entry = posix::pure_join(&worktrees, &name);
                if is_real_directory(&entry) {
                    self.found.push((entry, true));
                }
            }
        }
        let modules = posix::pure_join(root, b"modules");
        if !is_real_directory(&modules) {
            return;
        }
        let markers: [&[u8]; 7] = [b"HEAD", b"config", b"hooks", b"commondir", b"gitdir", b"objects", b"refs"];
        let mut stack: Vec<Bytes> = vec![modules];
        while !stack.is_empty() && self.seen <= tables::WALK_LIMIT {
            let here = stack.pop().unwrap_or_default();
            let Some(names) = sorted_entries(&here) else {
                continue;
            };
            for name in names {
                self.seen += 1;
                if self.seen > tables::WALK_LIMIT {
                    return;
                }
                let entry = posix::pure_join(&here, &name);
                if !is_real_directory(&entry) {
                    continue;
                }
                if markers.iter().any(|marker| posix::exists(&posix::pure_join(&entry, marker))) {
                    self.found.push((entry.clone(), false));
                    self.walk_gitdir(&entry);
                } else if !self.skips_inside(&name) && name != b"worktrees" {
                    stack.push(entry);
                }
            }
        }
    }

    fn skips_inside(&self, name: &[u8]) -> bool {
        let folded = fold(name);
        listed(tables::GIT_NON_MODULE_DIRS, &folded)
            || tables::GIT_CONTROL_TREES.iter().any(|tree| tree.split('/').next().is_some_and(|head| head.as_bytes() == folded.as_slice()))
    }
}

/// `git_sub_dirs(git_root)`: the existing linked worktree and submodule git directories below `git_root`, each with whether
/// it is a worktree. Walks without following links and stops at `WALK_LIMIT` entries.
pub fn git_sub_dirs(git_root: &[u8]) -> Vec<(Bytes, bool)> {
    let mut walk = SubDirectoryWalk { found: Vec::new(), seen: 0 };
    if is_real_directory(git_root) {
        walk.walk_gitdir(git_root);
    }
    walk.found
}

// ----------------------------------------------------------------- the control tests on a path's text

/// `_git_sub_control(parts)`: whether folded workspace relative `parts` is a control path inside `.git/worktrees/<id>/`
/// or `.git/modules/<name>/` (a submodule name may hold slashes or a nested `modules/`).
fn matches_git_control(tail: &[&[u8]]) -> bool {
    for tree in tables::GIT_CONTROL_TREES {
        let head: Vec<&[u8]> = tree.split('/').map(str::as_bytes).collect();
        if tail.len() >= head.len() && tail[..head.len()] == head[..] {
            return true;
        }
    }
    listed(tables::GIT_CONTROL_FILES, &joined(tail))
}

fn matches_git_ancestor(tail: &[&[u8]]) -> bool {
    listed(tables::GIT_CONTROL_ANCESTORS, &joined(tail))
}

fn git_sub_control(parts: &[&[u8]]) -> bool {
    if parts.len() < 4 || parts[0] != b".git" {
        return false;
    }
    if parts[1] == b"worktrees" {
        return matches_git_control(&parts[3..]);
    }
    if parts[1] == b"modules" {
        for at in 3..parts.len() {
            if matches_git_control(&parts[at..]) {
                return true;
            }
            if listed(tables::GIT_NON_MODULE_DIRS, parts[at]) {
                break;
            }
        }
    }
    false
}

fn git_sub_holder(parts: &[&[u8]]) -> bool {
    if parts.len() < 3 || parts[0] != b".git" {
        return false;
    }
    if parts[1] == b"worktrees" {
        return parts.len() == 3 || matches_git_ancestor(&parts[3..]);
    }
    if parts[1] == b"modules" {
        if parts.len() == 3 {
            return true;
        }
        if listed(tables::GIT_ORDINARY_FILES, parts[parts.len() - 1]) {
            return false;
        }
        for at in 3..parts.len() {
            if matches_git_ancestor(&parts[at..]) {
                return true;
            }
            if listed(tables::GIT_NON_MODULE_DIRS, parts[at]) {
                return false;
            }
        }
        return true;
    }
    false
}

fn matches_tool_control_file(parts: &[&[u8]]) -> bool {
    tables::TOOL_CONTROL_FILES.iter().any(|entry| {
        let segments: Vec<&[u8]> = entry.split('/').map(str::as_bytes).collect();
        parts.len() >= segments.len() && parts[parts.len() - segments.len()..] == segments[..]
    })
}

/// The path name part of what is control and of what holds control: the zone index paths, the hook programs and the tables.
struct ControlTests {
    workspace: Bytes,
    hooks: Vec<Bytes>,
    zone: Vec<Bytes>,
}

impl ControlTests {
    fn new(workspace: &[u8], programs: &[Bytes], extra: &[Bytes]) -> ControlTests {
        ControlTests {
            workspace: fold(workspace),
            hooks: programs.iter().map(|program| fold(&posix::normpath(program))).collect(),
            zone: extra.iter().map(|path| fold(path)).collect(),
        }
    }

    /// The folded path and its workspace relative components, `Some(empty)` for the workspace itself, `None` outside it.
    fn parts_of(&self, path: &[u8]) -> (Bytes, Option<usize>) {
        let folded = fold(path);
        if folded == self.workspace {
            return (folded, Some(0));
        }
        let trimmed = trim_slashes(&self.workspace);
        if !starts_with_directory(&folded, trimmed) {
            return (folded, None);
        }
        let start = trimmed.len() + 1;
        (folded, Some(start))
    }

    fn control(&self, path: &[u8]) -> bool {
        let (folded, start) = self.parts_of(path);
        if self.zone.iter().any(|zone| folded == *zone || starts_with_directory(&folded, zone)) {
            return true;
        }
        let Some(start) = start else {
            return self.hooks.contains(&folded);
        };
        if folded == self.workspace {
            return false;
        }
        let parts = components(&folded[start..]);
        let last = parts[parts.len() - 1];
        let names_control = listed(tables::CONTROL_NAMES, last) || listed(tables::TOOL_CONTROL_NAMES, last);
        if names_control || parts.iter().any(|part| listed(tables::CONTROL_DIR_NAMES, part)) || matches_tool_control_file(&parts) {
            return true;
        }
        for tree in tables::CONTROL_TREES {
            let head: Vec<&[u8]> = tree.split('/').map(str::as_bytes).collect();
            if parts.len() >= head.len() && parts[..head.len()] == head[..] {
                return true;
            }
        }
        listed(tables::CONTROL_FILES, &joined(&parts)) || git_sub_control(&parts) || self.hooks.contains(&folded)
    }

    fn holder(&self, path: &[u8]) -> bool {
        let (folded, start) = self.parts_of(path);
        let mut directory = trim_slashes(&folded).to_vec();
        directory.push(b'/');
        if self.zone.iter().any(|zone| zone.starts_with(&directory)) {
            return true;
        }
        let Some(start) = start else {
            return self.hooks.iter().any(|hook| hook.starts_with(&directory));
        };
        if folded == self.workspace {
            return true;
        }
        let parts = components(&folded[start..]);
        let mut below = folded.clone();
        below.push(b'/');
        listed(tables::CONTROL_ANCESTORS, &joined(&parts)) || git_sub_holder(&parts) || self.hooks.iter().any(|hook| hook.starts_with(&below))
    }
}

// ----------------------------------------------------------------- the reader

/// The disk facts of a call's paths, read from a real disk, and the zone answers of an information point.
pub struct DiskReader<'a> {
    pub config: DiskConfig,
    source: ZoneSource<'a>,
}

impl<'a> DiskReader<'a> {
    pub fn new(config: DiskConfig, source: ZoneSource<'a>) -> DiskReader<'a> {
        DiskReader { config, source }
    }

    /// A reader for a point, which is how a caller with an information point builds one.
    pub fn with_information_point(config: DiskConfig, information_point: &'a mut dyn InformationPoint) -> DiskReader<'a> {
        DiskReader::new(config, ZoneSource::InformationPoint(information_point))
    }

    /// The zone mode the reader answers in, for the `Config` that `classify` takes.
    pub fn zones(&self) -> super::Zones {
        self.source.mode()
    }

    fn under_workspace(&self, path: &[u8]) -> bool {
        posix::under(path, &self.config.workspace)
    }

    /// `hook_programs`: the program each PrismPath hook command in the workspace's `.claude/settings.json` runs, when it is a
    /// path inside the workspace. A settings file that does not read names the programs found before the fault, as Python's does.
    pub fn hook_programs(&self) -> Vec<Bytes> {
        let mut out: Vec<Bytes> = Vec::new();
        let file = posix::pure_join(&posix::pure_join(&self.config.workspace, b".claude"), b"settings.json");
        let Ok(raw) = std::fs::read(posix::os_str(&file)) else {
            return out;
        };
        let Ok(text) = String::from_utf8(raw) else {
            return out;
        };
        let _ = self.scan_hooks(&text, &mut out);
        out
    }

    fn scan_hooks(&self, text: &str, out: &mut Vec<Bytes>) -> Result<(), Raised> {
        let Json::Object(top) = pyjson::loads(text)? else {
            return Err(Raised);
        };
        let hooks = match top.iter().find(|member| member.0 == "hooks") {
            Some((_, value)) => value.clone(),
            None => Json::Object(Vec::new()),
        };
        let Json::Object(by_event) = hooks else {
            return Err(Raised);
        };
        let workspace = String::from_utf8_lossy(&self.config.workspace).to_string();
        for (_, groups) in &by_event {
            for group in iterate(groups)? {
                let Json::Object(members) = group else {
                    return Err(Raised);
                };
                let inner = match members.iter().find(|member| member.0 == "hooks") {
                    Some((_, value)) => value.clone(),
                    None => Json::List(Vec::new()),
                };
                for hook in iterate(&inner)? {
                    let Json::Object(fields) = hook else {
                        return Err(Raised);
                    };
                    let Some((_, Json::Text(command))) = fields.iter().find(|member| member.0 == "command") else {
                        return Err(Raised);
                    };
                    let words = super::shell::split(&command.replace("$CLAUDE_PROJECT_DIR", &workspace))?;
                    let names_hook = words.iter().any(|word| word == "agent")
                        && words.iter().any(|word| word == "hook")
                        && words.iter().any(|word| word.contains("prismpath"));
                    if let Some(first) = words.first() {
                        if names_hook && first.starts_with('/') && self.under_workspace(&posix::normpath(first.as_bytes())) {
                            out.push(first.as_bytes().to_vec());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn zone_control_paths(&self) -> Vec<Bytes> {
        self.source.control_paths().iter().map(|path| posix::normpath(path)).collect()
    }

    fn home_control_paths(&self) -> Vec<Bytes> {
        let Some(home) = &self.config.home else {
            return Vec::new();
        };
        let mut out = vec![posix::normpath(home)];
        let real = posix::realpath(home);
        if !out.contains(&real) {
            out.push(real);
        }
        out
    }

    fn hook_code_control_paths(&self) -> Vec<Bytes> {
        let mut out: Vec<Bytes> = Vec::new();
        for raw in &self.config.hook_code {
            let normal = posix::normpath(raw);
            let real = posix::realpath(&normal);
            for candidate in [normal, real] {
                if !out.contains(&candidate) {
                    out.push(candidate);
                }
            }
        }
        out
    }

    fn extra_control_paths(&self) -> Vec<Bytes> {
        let mut out = self.zone_control_paths();
        out.extend(self.home_control_paths());
        out.extend(self.hook_code_control_paths());
        out
    }

    fn home_inodes(&self) -> HashSet<(u64, u64)> {
        let mut out = HashSet::new();
        for root in self.home_control_paths() {
            if posix::isdir(&root) {
                posix::walk(&root, |listing| {
                    for name in &listing.files {
                        if let Some(found) = posix::device_and_inode(&posix::join(&listing.here, name)) {
                            out.insert(found);
                        }
                    }
                    false
                });
            }
        }
        out
    }

    /// `_in_home`: the path names the PrismPath home, anything below it, or a hard link to a file inside it.
    fn in_home(&self, resolved: &[u8], normal: &[u8]) -> bool {
        let homes: Vec<Bytes> = self.home_control_paths().iter().map(|path| fold(path)).collect();
        if homes.is_empty() {
            return false;
        }
        for path in [fold(resolved), fold(normal)] {
            if homes.iter().any(|home| path == *home || starts_with_directory(&path, home)) {
                return true;
            }
        }
        let Ok(found) = std::fs::metadata(posix::os_str(resolved)) else {
            return false;
        };
        !found.is_dir() && found.nlink() > 1 && self.home_inodes().contains(&(found.dev(), found.ino()))
    }

    fn workspace_relative_parts(&self, path: &[u8]) -> Option<Vec<Bytes>> {
        let folded = fold(path);
        let mut root = fold(&self.config.workspace);
        while root.last() == Some(&b'/') {
            root.pop();
        }
        root.push(b'/');
        if !folded.starts_with(&root) {
            return None;
        }
        Some(folded[root.len()..].split(|byte| *byte == b'/').map(<[u8]>::to_vec).collect())
    }

    /// `_in_dependency_tree`: the path names a file inside a workspace dependency tree at any depth.
    fn in_dependency_tree(&self, resolved: &[u8], normal: &[u8]) -> bool {
        [resolved, normal].iter().any(|path| {
            self.workspace_relative_parts(path)
                .is_some_and(|parts| parts.len() >= 2 && parts[..parts.len() - 1].iter().any(|part| listed(tables::DEPENDENCY_TREES, part)))
        })
    }

    /// `_in_git_dir`: the path names something inside a git directory, the repository's or any nested one.
    fn in_git_dir(&self, resolved: &[u8], normal: &[u8]) -> bool {
        [resolved, normal].iter().any(|path| {
            self.workspace_relative_parts(path)
                .is_some_and(|parts| parts.len() >= 2 && parts[..parts.len() - 1].iter().any(|part| part == b".git"))
        })
    }

    /// `_escapes_workspace`: a control tree inside the workspace that is a link leading out of it.
    fn escapes_workspace(&self, tree: &[u8]) -> bool {
        self.under_workspace(tree) && posix::islink(tree) && !self.under_workspace(&posix::realpath(tree))
    }

    /// `_tree_files`: every file below the control trees, examining at most `WALK_LIMIT` entries over all of them and leaving out
    /// a tree that is a link out of the workspace. `None` when the limit is passed.
    fn tree_files(&self, trees: &[Bytes]) -> Option<Vec<Bytes>> {
        let mut found: Vec<Bytes> = Vec::new();
        let mut seen = 0usize;
        let mut exceeded = false;
        let mut walked: HashSet<&Bytes> = HashSet::new();
        for tree in trees {
            // a tree named twice is walked, and counted, once
            if !walked.insert(tree) || self.escapes_workspace(tree) {
                continue;
            }
            posix::walk(tree, |listing| {
                seen += listing.dirs.len() + listing.files.len();
                if seen > tables::WALK_LIMIT {
                    exceeded = true;
                    return true;
                }
                found.extend(listing.files.iter().map(|name| posix::join(&listing.here, name)));
                false
            });
            if exceeded {
                return None;
            }
        }
        Some(found)
    }

    /// `_control_inodes`: the device and inode of every control file that exists, or `None` when the walk below the control
    /// trees passed the limit, which no one can tell from a set that holds every inode.
    fn control_inodes(&self, programs: &[Bytes]) -> Option<HashSet<(u64, u64)>> {
        let workspace = &self.config.workspace;
        let mut fixed_extra = self.zone_control_paths();
        fixed_extra.extend(self.home_control_paths());
        let hook_paths = self.hook_code_control_paths();
        let mut files: Vec<Bytes> = tables::CONTROL_FILES.iter().map(|name| posix::pure_join(workspace, name.as_bytes())).collect();
        files.extend(programs.iter().cloned());
        files.extend(fixed_extra.iter().cloned());
        files.extend(hook_paths.iter().cloned());
        let mut trees: Vec<Bytes> = tables::CONTROL_TREES.iter().map(|tree| posix::pure_join(workspace, tree.as_bytes())).collect();
        trees.extend(fixed_extra);
        for path in &hook_paths {
            if !posix::isdir(path) {
                continue;
            }
            if self.under_workspace(path) {
                trees.push(path.clone());
            } else if let Ok(entries) = std::fs::read_dir(posix::os_str(path)) {
                for entry in entries.flatten() {
                    files.push(posix::join(path, std::os::unix::ffi::OsStrExt::as_bytes(entry.file_name().as_os_str())));
                }
            }
        }
        let git_root = posix::pure_join(workspace, b".git");
        for (sub, _is_worktree) in git_sub_dirs(&git_root) {
            files.extend(tables::GIT_CONTROL_FILES.iter().map(|name| posix::pure_join(&sub, name.as_bytes())));
            trees.extend(tables::GIT_CONTROL_TREES.iter().map(|tree| posix::pure_join(&sub, tree.as_bytes())));
        }
        for hit in walk_names(workspace) {
            if posix::isdir(&hit) {
                trees.push(hit);
            } else {
                files.push(hit);
            }
        }
        files.extend(self.tree_files(&trees)?);
        for venv in [".venv", "venv"] {
            for name in ["pyvenv.cfg", "pip.conf", "pip.ini"] {
                files.push(posix::pure_join(&posix::pure_join(workspace, venv.as_bytes()), name.as_bytes()));
            }
        }
        Some(files.iter().filter_map(|name| posix::device_and_inode(name)).collect())
    }

    /// `_control_facts`: `(control, holder)` of a path, compared case insensitively, reading the disk now. Control is a
    /// control file or tree or a hard link to one, and a holder is the workspace root or a directory with a control path in it.
    fn control_facts(&self, resolved: &[u8], normal: &[u8]) -> (bool, bool) {
        let programs = self.hook_programs();
        let tests = ControlTests::new(&self.config.workspace, &programs, &self.extra_control_paths());
        let mut is_control = tests.control(resolved) || tests.control(normal);
        let mut is_holder = tests.holder(resolved) || tests.holder(normal);
        let Ok(found) = std::fs::metadata(posix::os_str(resolved)) else {
            return (is_control, is_holder);
        };
        if found.is_dir() {
            if !is_holder && self.under_workspace(resolved) && !walk_names(resolved).is_empty() {
                is_holder = true;
            }
        } else if !is_control && found.nlink() > 1 {
            // a walk that ran out of budget cannot say the link is not to a control file, so it reads as one
            is_control = self.control_inodes(&programs).is_none_or(|inodes| inodes.contains(&(found.dev(), found.ino())));
        }
        (is_control, is_holder)
    }

    /// `disk_facts(raw, config)`: the observations of one path the syntactic checks passed.
    pub fn disk_facts(&self, raw: &[u8]) -> DiskFacts {
        let config = &self.config;
        let lexical = config.host_path(raw);
        let resolved = posix::realpath(&lexical);
        let start: &[u8] = if self.under_workspace(&lexical) { &config.workspace } else { b"" };
        let mut prefix = start.to_vec();
        let mut symlink = false;
        for part in lexical[start.len()..].split(|byte| *byte == b'/').filter(|part| !part.is_empty()) {
            prefix.push(b'/');
            prefix.extend_from_slice(part);
            if posix::islink(&prefix) {
                symlink = true;
                break;
            }
        }
        let normal = posix::normpath(&lexical);
        let toolchain = config.toolchain_dirs.iter().any(|root| posix::under(&resolved, root) || posix::under(&normal, root));
        let mut inside = self.under_workspace(&resolved) && self.under_workspace(&normal);
        let (control, holder) = self.control_facts(&resolved, &normal);
        let dependency = self.in_dependency_tree(&resolved, &normal);
        let git_dir = self.in_git_dir(&resolved, &normal);
        if inside && self.in_home(&resolved, &normal) {
            inside = false;
        }
        DiskFacts { inside, toolchain, symlink, control, holder, dependency, git_dir }
    }
}

/// What `for item in value` goes over without failing: a list's items, and nothing for an empty object or text. Anything
/// else raises in Python (a number, null, a non empty object whose keys are text, non empty text), which ends the scan.
fn iterate(value: &Json) -> Result<Vec<&Json>, Raised> {
    match value {
        Json::List(items) => Ok(items.iter().collect()),
        Json::Object(members) if members.is_empty() => Ok(Vec::new()),
        Json::Text(text) if text.is_empty() => Ok(Vec::new()),
        _ => Err(Raised),
    }
}

impl Facts for DiskReader<'_> {
    fn disk(&mut self, raw: &str) -> DiskFacts {
        self.disk_facts(raw.as_bytes())
    }

    fn zone(&mut self, raw: &str) -> String {
        self.source.fact(raw).to_string()
    }

    fn contract(&mut self, raw: &str) -> Option<String> {
        self.source.contract(raw)
    }

    fn note_unknown(&mut self, reason: &str) {
        self.source.note(reason);
    }

    fn inside(&mut self, path: &str, root: &str) -> bool {
        let (path, root) = (posix::realpath(path.as_bytes()), posix::realpath(root.as_bytes()));
        posix::under(&path, &root)
    }

    fn same(&mut self, path: &str, root: &str) -> bool {
        posix::realpath(path.as_bytes()) == posix::realpath(root.as_bytes())
    }

    fn exists(&mut self, path: &str) -> bool {
        posix::lexists(path.as_bytes())
    }
}
