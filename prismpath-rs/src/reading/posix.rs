// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python's `os.path`, `pathlib` and `os.walk` over the bytes of a Unix path, written out where the reading depends on them.
//!
//! The reading asks the disk what Python's `os.path.realpath`, `normpath`, `islink`, `lexists` and `os.walk` ask it, and
//! the answer has to be the same bytes, including where a link loops, a name is too long or a directory cannot be read.
//! Rust's `std::fs::canonicalize` differs from `realpath` at each of those (it fails on a missing part, where Python keeps
//! the rest as it is), so the resolution is the algorithm of CPython 3.12's `posixpath._joinrealpath`. A path is bytes
//! because a name on the disk need not be UTF-8. Nothing here is for another platform, so the module is Unix only.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// A path as the bytes the kernel holds.
pub type Bytes = Vec<u8>;

/// The operating system's view of a byte path.
pub fn os_str(path: &[u8]) -> &OsStr {
    OsStr::from_bytes(path)
}

fn as_path(path: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(path))
}

/// `os.path.lstat` succeeding and the file being a symbolic link. Any error, an embedded NUL included, is false.
pub fn islink(path: &[u8]) -> bool {
    fs::symlink_metadata(as_path(path)).map(|found| found.file_type().is_symlink()).unwrap_or(false)
}

/// `os.path.lexists`: something, a link included, is at `path`.
pub fn lexists(path: &[u8]) -> bool {
    fs::symlink_metadata(as_path(path)).is_ok()
}

/// `os.path.exists`: the path resolves to something.
pub fn exists(path: &[u8]) -> bool {
    fs::metadata(as_path(path)).is_ok()
}

/// `os.path.isdir`: the path resolves to a directory.
pub fn isdir(path: &[u8]) -> bool {
    fs::metadata(as_path(path)).map(|found| found.is_dir()).unwrap_or(false)
}

/// `os.path.isfile`: the path resolves to a regular file.
pub fn isfile(path: &[u8]) -> bool {
    fs::metadata(as_path(path)).map(|found| found.is_file()).unwrap_or(false)
}

/// The device and inode of what `path` resolves to (`os.stat`), or `None` when it resolves to nothing.
pub fn device_and_inode(path: &[u8]) -> Option<(u64, u64)> {
    fs::metadata(as_path(path)).ok().map(|found| (found.dev(), found.ino()))
}

/// `os.path.isabs`.
pub fn isabs(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
}

/// `os.path.join(first, second)`.
pub fn join(first: &[u8], second: &[u8]) -> Bytes {
    if isabs(second) {
        return second.to_vec();
    }
    let mut out = first.to_vec();
    if !out.is_empty() && out.last() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(second);
    out
}

/// `os.path.split`: the head without trailing slashes (unless it is all slashes) and the tail after the last slash.
pub fn split(path: &[u8]) -> (Bytes, Bytes) {
    let cut = path.iter().rposition(|byte| *byte == b'/').map_or(0, |at| at + 1);
    let (head, tail) = path.split_at(cut);
    let mut head = head.to_vec();
    if !head.is_empty() && head.iter().any(|byte| *byte != b'/') {
        while head.last() == Some(&b'/') {
            head.pop();
        }
    }
    (head, tail.to_vec())
}

/// `os.path.dirname`.
pub fn dirname(path: &[u8]) -> Bytes {
    split(path).0
}

/// `os.path.basename`.
pub fn basename(path: &[u8]) -> Bytes {
    split(path).1
}

/// `os.path.normpath`: no `.` or empty part, each `..` removing the part before it, and two leading slashes kept.
pub fn normpath(path: &[u8]) -> Bytes {
    if path.is_empty() {
        return b".".to_vec();
    }
    let leading = path.iter().take_while(|byte| **byte == b'/').count();
    let initial = if leading == 2 { 2 } else { usize::from(leading > 0) };
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        let keeps_parent = parts.last().is_some_and(|last| *last == b"..");
        if part != b".." || (initial == 0 && parts.is_empty()) || keeps_parent {
            parts.push(part);
        } else if !parts.is_empty() {
            parts.pop();
        }
    }
    let mut out = vec![b'/'; initial];
    out.extend(parts.join(&b'/'));
    if out.is_empty() {
        b".".to_vec()
    } else {
        out
    }
}

fn working_directory() -> Bytes {
    std::env::current_dir().map(|dir| dir.as_os_str().as_bytes().to_vec()).unwrap_or_else(|_| b"/".to_vec())
}

/// `os.path.abspath`.
pub fn abspath(path: &[u8]) -> Bytes {
    if isabs(path) {
        normpath(path)
    } else {
        normpath(&join(&working_directory(), path))
    }
}

/// `_joinrealpath(path, rest, False, seen)`: the resolved path and whether every link on the way resolved.
fn join_realpath(path: &[u8], rest: &[u8], seen: &mut HashMap<Bytes, Option<Bytes>>) -> (Bytes, bool) {
    let mut path = path.to_vec();
    let mut rest = rest;
    if isabs(rest) {
        rest = &rest[1..];
        path = b"/".to_vec();
    }
    while !rest.is_empty() {
        let (name, after) = match rest.iter().position(|byte| *byte == b'/') {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = after;
        if name.is_empty() || name == b"." {
            continue;
        }
        if name == b".." {
            if path.is_empty() {
                path = b"..".to_vec();
            } else {
                let (head, tail) = split(&path);
                path = if tail == b".." { join(&join(&head, b".."), b"..") } else { head };
            }
            continue;
        }
        let new_path = join(&path, name);
        if !islink(&new_path) {
            path = new_path;
            continue;
        }
        if let Some(known) = seen.get(&new_path) {
            match known {
                Some(resolved) => {
                    path = resolved.clone();
                    continue;
                }
                None => return (join(&new_path, rest), false),
            }
        }
        seen.insert(new_path.clone(), None);
        let Ok(target) = fs::read_link(as_path(&new_path)) else {
            seen.remove(&new_path);
            path = new_path;
            continue;
        };
        let (resolved, ok) = join_realpath(&path, target.as_os_str().as_bytes(), seen);
        if !ok {
            return (join(&resolved, rest), false);
        }
        path = resolved.clone();
        seen.insert(new_path, Some(resolved));
    }
    (path, true)
}

/// `os.path.realpath(path)`: links resolved, a missing or looping part left as it is.
pub fn realpath(path: &[u8]) -> Bytes {
    let (resolved, _) = join_realpath(b"", path, &mut HashMap::new());
    abspath(&resolved)
}

/// The parts of `str(pathlib.PurePosixPath(path))`: whether it is rooted with two slashes, and the parts without a `.`.
fn pure_parts(path: &[u8]) -> (usize, Vec<&[u8]>) {
    let leading = path.iter().take_while(|byte| **byte == b'/').count();
    let root = if leading == 2 { 2 } else { usize::from(leading > 0) };
    (root, path.split(|byte| *byte == b'/').filter(|part| !part.is_empty() && *part != b".").collect())
}

/// `str(Path(path))`: slashes collapsed (two leading are kept), `.` parts dropped, an empty path `.`.
pub fn pure_str(path: &[u8]) -> Bytes {
    let (root, parts) = pure_parts(path);
    let mut out = vec![b'/'; root];
    out.extend(parts.join(&b'/'));
    if out.is_empty() {
        b".".to_vec()
    } else {
        out
    }
}

/// `str(Path(first) / second)`.
pub fn pure_join(first: &[u8], second: &[u8]) -> Bytes {
    pure_str(&join(&pure_str(first), second))
}

/// `Path(path).name`.
pub fn pure_name(path: &[u8]) -> Bytes {
    pure_parts(path).1.last().map(|name| name.to_vec()).unwrap_or_default()
}

/// `str(Path(path).parent)`.
pub fn pure_parent(path: &[u8]) -> Bytes {
    let (root, mut parts) = pure_parts(path);
    parts.pop();
    let mut out = vec![b'/'; root];
    out.extend(parts.join(&b'/'));
    if out.is_empty() {
        b".".to_vec()
    } else {
        out
    }
}

/// Whether `child` is `ancestor` or lies below it, the way the classifier's `_under` reads two path strings.
pub fn under(child: &[u8], ancestor: &[u8]) -> bool {
    if child == ancestor {
        return true;
    }
    let mut prefix = ancestor.to_vec();
    while prefix.last() == Some(&b'/') {
        prefix.pop();
    }
    prefix.push(b'/');
    child.starts_with(&prefix)
}

/// What `os.walk(top)` yields for one directory, handed to the visitor, which may drop entries of `dirs` to prune.
pub struct Listing {
    pub here: Bytes,
    pub dirs: Vec<Bytes>,
    pub files: Vec<Bytes>,
}

fn list_one(top: &[u8]) -> Option<Listing> {
    let entries = fs::read_dir(as_path(top)).ok()?;
    let mut listing = Listing { here: top.to_vec(), dirs: Vec::new(), files: Vec::new() };
    for entry in entries {
        let entry = entry.ok()?;
        let name = entry.file_name().as_bytes().to_vec();
        let is_dir = match entry.file_type() {
            Ok(kind) if kind.is_symlink() => exists_as_dir(&entry.path()),
            Ok(kind) => kind.is_dir(),
            Err(_) => false,
        };
        if is_dir {
            listing.dirs.push(name);
        } else {
            listing.files.push(name);
        }
    }
    Some(listing)
}

fn exists_as_dir(path: &Path) -> bool {
    fs::metadata(path).map(|found| found.is_dir()).unwrap_or(false)
}

/// `os.walk(top)` from the top down without following links, calling `visit` on each readable directory in Python's order.
/// The visitor returns `true` to stop the whole walk. A directory that cannot be read is skipped without a call.
pub fn walk(top: &[u8], mut visit: impl FnMut(&mut Listing) -> bool) {
    let mut stack: Vec<Bytes> = vec![top.to_vec()];
    while let Some(here) = stack.pop() {
        let Some(mut listing) = list_one(&here) else {
            continue;
        };
        if visit(&mut listing) {
            return;
        }
        for name in listing.dirs.iter().rev() {
            let child = join(&here, name);
            if !islink(&child) {
                stack.push(child);
            }
        }
    }
}

/// `os.listdir(path)`: the names in the order the file system lists them, or `None` where Python raises `OSError`.
pub fn listdir(path: &[u8]) -> Option<Vec<Bytes>> {
    let entries = fs::read_dir(as_path(path)).ok()?;
    entries.map(|entry| entry.ok().map(|found| found.file_name().as_bytes().to_vec())).collect()
}
