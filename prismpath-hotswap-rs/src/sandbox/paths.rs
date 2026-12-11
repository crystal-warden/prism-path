// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The path arithmetic of Python's `os.path` that the sandbox words depend on (`normpath`, `relpath`, `realpath`),
//! written over bytes so a path need not be text. A bubblewrap word must match Python's character for character, so
//! these follow `posixpath` and not the standard library's own, slightly different, rules.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// `os.path.normpath`: collapse separators, `.` and `..` lexically. A path of exactly two leading slashes keeps both.
pub fn normpath(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return PathBuf::from(".");
    }
    let mut initial_slashes = usize::from(bytes.starts_with(b"/"));
    if bytes.starts_with(b"//") && !bytes.starts_with(b"///") {
        initial_slashes = 2;
    }
    let mut kept: Vec<&[u8]> = Vec::new();
    for component in bytes.split(|byte| *byte == b'/') {
        if component.is_empty() || component == b"." {
            continue;
        }
        let last_is_parent = kept.last().is_some_and(|last| *last == b"..");
        if component != b".." || (initial_slashes == 0 && kept.is_empty()) || last_is_parent {
            kept.push(component);
        } else if !kept.is_empty() {
            kept.pop();
        }
    }
    let mut out = vec![b'/'; initial_slashes];
    out.extend(kept.join(&b'/'));
    if out.is_empty() {
        out.push(b'.');
    }
    PathBuf::from(OsString::from_vec(out))
}

/// `os.path.abspath`: the path made absolute against the working directory, then normalised.
pub fn abspath(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return normpath(path);
    }
    let current = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    normpath(&current.join(path))
}

/// `os.path.relpath(path, start)`.
pub fn relpath(path: &Path, start: &Path) -> PathBuf {
    let parts = |value: PathBuf| -> Vec<OsString> {
        value.as_os_str().as_bytes().split(|byte| *byte == b'/').filter(|part| !part.is_empty()).map(|part| OsStr::from_bytes(part).to_os_string()).collect()
    };
    let start_list = parts(abspath(start));
    let path_list = parts(abspath(path));
    let common = start_list.iter().zip(path_list.iter()).take_while(|(left, right)| left == right).count();
    let mut out = PathBuf::new();
    for _ in common..start_list.len() {
        out.push("..");
    }
    for part in &path_list[common..] {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// `os.path.realpath` with its default, non strict reading: a link is followed where it exists, and a component that
/// does not exist is kept as written. More than forty links in one path stop the following, as a loop would.
pub fn realpath(path: &Path) -> PathBuf {
    let start = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(path) };
    let mut pending: VecDeque<OsString> = start.as_os_str().as_bytes().split(|byte| *byte == b'/').filter(|part| !part.is_empty() && *part != b".").map(|part| OsStr::from_bytes(part).to_os_string()).collect();
    let mut resolved = PathBuf::from("/");
    let mut links = 0;
    while let Some(name) = pending.pop_front() {
        if name == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&name);
        let is_link = std::fs::symlink_metadata(&candidate).is_ok_and(|meta| meta.file_type().is_symlink());
        if !is_link {
            resolved = candidate;
            continue;
        }
        links += 1;
        let Ok(target) = std::fs::read_link(&candidate) else {
            resolved = candidate;
            continue;
        };
        if links > 40 {
            resolved = candidate;
            continue;
        }
        if target.is_absolute() {
            resolved = PathBuf::from("/");
        }
        for part in target.as_os_str().as_bytes().split(|byte| *byte == b'/').rev().filter(|part| !part.is_empty() && *part != b".") {
            pending.push_front(OsStr::from_bytes(part).to_os_string());
        }
    }
    resolved
}

/// The path as text, or `None` when it is not UTF-8 (a bubblewrap word is text).
pub fn text(path: &Path) -> Option<String> {
    path.to_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normpath_follows_posixpath() {
        let cases = [("", "."), ("a//b/./c/..", "a/b"), ("/../a", "/a"), ("//a", "//a"), ("///a", "/a"), ("../../a", "../../a"), ("a/../..", ".."), ("/", "/")];
        for (given, want) in cases {
            assert_eq!(normpath(Path::new(given)), PathBuf::from(want), "{given}");
        }
    }

    #[test]
    fn relpath_follows_posixpath() {
        assert_eq!(relpath(Path::new("/a/b/c"), Path::new("/a")), PathBuf::from("b/c"));
        assert_eq!(relpath(Path::new("/a"), Path::new("/a")), PathBuf::from("."));
        assert_eq!(relpath(Path::new("/x/y"), Path::new("/a/b")), PathBuf::from("../../x/y"));
    }
}
