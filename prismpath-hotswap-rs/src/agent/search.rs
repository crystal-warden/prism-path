// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The walk below a Grep or Glob search for a symbolic link that leaves the workspace
//! (`prismpath/agent/search_links.py`).
//!
//! The classifier reads the one path a call names. A search reads everything below it, and a search tool that
//! follows links reads through a link to a directory outside the workspace. So before a Grep or Glob is decided the
//! hook walks the searched directory and names the first link whose target resolves outside the workspace, and decides
//! the search as a listing of that link. The walk has its own bound, `SEARCH_WALK_LIMIT` entries or
//! `SEARCH_WALK_BUDGET` seconds, and past it the answer is that the walk did not finish, which the hook reads as
//! `unknown` and never as no link. What the walk reads is an observation of the disk at the moment of the call.

use std::collections::HashSet;
use std::os::unix::ffi::OsStringExt;
use std::time::{Duration, Instant};

use prismpath_rs::reading::posix::{self, Bytes};
use prismpath_rs::reading::tables::{GLOB_CHARS, WALK_SKIP};

/// Entries examined below a searched directory.
pub const SEARCH_WALK_LIMIT: usize = 1_000_000;
/// How long the walk may take, measured from its start.
pub const SEARCH_WALK_BUDGET: Duration = Duration::from_secs(2);
/// Entries between two readings of the clock, which is the costlier call.
const CLOCK_EVERY: usize = 1024;

/// What the walk found. `link` is the first link out of the workspace, or none. `finished` is false when the walk
/// stopped at its bound before it had seen every entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchWalk {
    pub link: Option<String>,
    pub finished: bool,
}

fn inside(resolved: &[u8], workspace_real: &[u8]) -> bool {
    let mut prefix = workspace_real.to_vec();
    while prefix.last() == Some(&b'/') {
        prefix.pop();
    }
    prefix.push(b'/');
    resolved == workspace_real || resolved.starts_with(&prefix)
}

fn text_of(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}

/// `link_out_of`: walk `top` for a symbolic link whose target resolves outside `workspace`. A `top` that does not
/// resolve inside the workspace is not walked, since the classifier reads it as outside on its own.
pub fn link_out_of(top: &str, workspace: &str) -> SearchWalk {
    let workspace_real = posix::realpath(workspace.as_bytes());
    let top_real = posix::realpath(top.as_bytes());
    if !inside(&top_real, &workspace_real) || !posix::isdir(&top_real) {
        return SearchWalk { link: None, finished: true };
    }
    let mut pending: Vec<Bytes> = vec![top_real.clone()];
    let mut walked: HashSet<Bytes> = HashSet::from([top_real]);
    let mut examined = 0usize;
    let started = Instant::now();
    while let Some(directory) = pending.pop() {
        let Ok(listing) = std::fs::read_dir(posix::os_str(&directory)) else { continue };
        let Ok(listed) = listing.collect::<Result<Vec<_>, _>>() else { continue };
        for entry in listed {
            examined += 1;
            if examined > SEARCH_WALK_LIMIT || (examined.is_multiple_of(CLOCK_EVERY) && started.elapsed() > SEARCH_WALK_BUDGET) {
                return SearchWalk { link: None, finished: false };
            }
            let name = entry.file_name().into_vec();
            let path = posix::join(&directory, &name);
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_symlink() {
                let target = posix::realpath(&path);
                if !inside(&target, &workspace_real) {
                    return SearchWalk { link: Some(text_of(&path)), finished: true };
                }
                if posix::isdir(&target) && walked.insert(target.clone()) {
                    pending.push(target);
                }
            } else if kind.is_dir() && !WALK_SKIP.iter().any(|skipped| skipped.as_bytes() == name.as_slice()) {
                walked.insert(path.clone());
                pending.push(path);
            }
        }
    }
    SearchWalk { link: None, finished: true }
}

/// `searched_directory`: the directory a search walks, the listed path up to its first component that holds a
/// pattern character, so a Glob of `src/**/*.py` walks `src`.
pub fn searched_directory(listed_path: &str) -> String {
    let kept: Vec<&str> = listed_path.split('/').take_while(|part| !part.chars().any(|character| GLOB_CHARS.contains(character))).collect();
    let joined = kept.join("/");
    if joined.is_empty() { "/".to_string() } else { joined }
}
