// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What a shell command made appear that nothing held while it ran, written as a line the observation records, the port
//! of `prismpath/agent/appeared_paths.py`.
//!
//! The per call sandbox holds what exists when a command starts. The runner lists the control names, and the names that
//! would shadow a held protected module, before and after the command, and says on standard error which appeared or
//! changed kind. This is detection and not prevention. The listing is the reading's own walk (`walk_names`), so it covers
//! the first `WALK_LIMIT` entries of the workspace and not what lies below the directories that walk skips.
//!
//! One difference from Python, named in DIVERGENCES.md. Python lists the compiled extension suffixes of the interpreter
//! that runs the runner (`importlib.machinery.EXTENSION_SUFFIXES`). This program has no interpreter, so it looks beside
//! a held module for a compiled module of any CPython version (`.cpython-<tag>.so`), `.abi3.so` and `.so`.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use prismpath_rs::reading::disk::walk_names;

/// The line a note starts with. The observation reads a line that starts so as `appeared`. The authority is
/// `appeared_paths.NOTE_START` in Python, and the cross language runner test compares the lines each runner writes.
pub const NOTE_START: &str = "PrismPath saw this command create ";
pub const MAX_NAMED: usize = 5;
/// `walk_names` skips `.git`, so a new one at the root is looked for by name.
const ROOT_NAMES: [&str; 1] = [".git"];

/// A workspace relative path (bytes, since a name need not be text) and its kind: file, directory or link.
pub type Entry = (Vec<u8>, &'static str);

fn kind_of(path: &[u8]) -> Option<&'static str> {
    let meta = std::fs::symlink_metadata(OsStr::from_bytes(path)).ok()?;
    Some(if meta.file_type().is_symlink() { "link" } else if meta.is_dir() { "directory" } else { "file" })
}

/// The compiled module names that sit beside the held module `base` in `directory`: a name Python's path finder would
/// try before the source file.
fn compiled_names(directory: &[u8], base: &[u8]) -> Vec<Vec<u8>> {
    let Ok(listing) = std::fs::read_dir(OsStr::from_bytes(directory)) else {
        return Vec::new();
    };
    let mut found: Vec<Vec<u8>> = Vec::new();
    for entry in listing.flatten() {
        let name = entry.file_name().as_bytes().to_vec();
        let Some(suffix) = name.strip_prefix(base) else { continue };
        let compiled = suffix == b".so" || suffix == b".abi3.so" || (suffix.starts_with(b".cpython-") && suffix.ends_with(b".so") && suffix.len() > b".cpython-.so".len());
        if compiled {
            found.push(name);
        }
    }
    found
}

/// The workspace relative names that would shadow a held protected module if they appeared beside it: the package
/// directory of the same name and each compiled extension module of it. A held directory and a package's `__init__.py`
/// have none, since a package directory is found before any file beside it.
pub fn shadow_names(workspace: &[u8], held: &[String]) -> Vec<Vec<u8>> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for relative in held {
        let base_name = relative.rsplit('/').next().unwrap_or(relative);
        if relative.ends_with('/') || !relative.ends_with(".py") || base_name == "__init__.py" {
            continue;
        }
        let module = &relative.as_bytes()[..relative.len() - ".py".len()];
        names.push(module.to_vec());
        let (directory_part, base) = match module.iter().rposition(|byte| *byte == b'/') {
            Some(slash) => (&module[..slash], &module[slash + 1..]),
            None => (&module[..0], module),
        };
        let mut directory = workspace.to_vec();
        if !directory_part.is_empty() {
            directory.push(b'/');
            directory.extend_from_slice(directory_part);
        }
        for name in compiled_names(&directory, base) {
            let mut entry = directory_part.to_vec();
            if !entry.is_empty() {
                entry.push(b'/');
            }
            entry.extend_from_slice(&name);
            names.push(entry);
        }
    }
    names
}

/// The control names below `workspace` and the shadow names of `held` that exist now, each with its kind.
pub fn snapshot(workspace: &[u8], held: &[String]) -> BTreeSet<Entry> {
    let mut entries = BTreeSet::new();
    for path in walk_names(workspace) {
        if let Some(kind) = kind_of(&path) {
            let relative = path.strip_prefix(workspace).unwrap_or(&path);
            let relative = relative.strip_prefix(b"/").unwrap_or(relative);
            entries.insert((relative.to_vec(), kind));
        }
    }
    let roots = ROOT_NAMES.iter().map(|name| name.as_bytes().to_vec()).chain(shadow_names(workspace, held));
    for relative in roots {
        let mut path = workspace.to_vec();
        path.push(b'/');
        path.extend_from_slice(&relative);
        if let Some(kind) = kind_of(&path) {
            entries.insert((relative, kind));
        }
    }
    entries
}

/// The paths in `after` that were not in `before` with the same kind, sorted.
pub fn appeared(before: &BTreeSet<Entry>, after: &BTreeSet<Entry>) -> Vec<Vec<u8>> {
    let mut paths: Vec<Vec<u8>> = after.difference(before).map(|(relative, _)| relative.clone()).collect();
    paths.sort();
    paths.dedup();
    paths
}

/// The line for standard error naming what appeared, or empty when nothing did.
pub fn note(paths: &[Vec<u8>]) -> Vec<u8> {
    if paths.is_empty() {
        return Vec::new();
    }
    let shown: Vec<String> = paths.iter().take(MAX_NAMED).map(|path| String::from_utf8_lossy(path).to_string()).collect();
    let more = if paths.len() > MAX_NAMED { format!(" and {} more", paths.len() - MAX_NAMED) } else { String::new() };
    format!("{NOTE_START}{}{more}, which no hold covered while it ran\n", shown.join(", ")).into_bytes()
}
