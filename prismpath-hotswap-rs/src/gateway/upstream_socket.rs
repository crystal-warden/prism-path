// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A unix socket upstream the gateway can check is reachable only by the gateway (`prismpath/gateway/upstream_socket.py`).
//!
//! ```text
//! prismpath gateway --upstream unix:/home/service/run/service.sock
//! ```
//!
//! A TCP upstream cannot be checked this way, since any process that can reach the address meets the service directly.
//! A socket is reached through the file system, so the file system says who can open it. `refusal_reason` answers why a
//! socket is not private to the gateway's user, or None when it is. The gateway asks at startup and again before every
//! request it forwards, because a socket and its directories can change while it runs.
//!
//! The socket must be a socket and not a link. The gateway's own user must own it. Neither it nor any directory above it,
//! to the root, may be writable by a group or by others, because whoever can write the directory can replace the socket.
//! A directory above the socket must belong to the gateway's user or to root, since its owner can rename entries inside
//! it whatever its mode. Finally the socket gives no group or other access, or its parent directory gives no group or
//! other search. A directory others can write is accepted when it is sticky. Links in the directories above the socket
//! are followed and the directories they lead to are the ones checked.

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

pub const SCHEME_PREFIX: &str = "unix:";
const GROUP_OR_OTHER_WRITE: u32 = 0o022;
const GROUP_OR_OTHER_SEARCH: u32 = 0o011;
const GROUP_OR_OTHER_ACCESS: u32 = 0o077;
const STICKY: u32 = 0o1000;

pub fn is_unix_upstream(upstream: &str) -> bool {
    upstream.starts_with(SCHEME_PREFIX)
}

/// The socket's path in `unix:/path`. Only an absolute path with no `..` names a socket the check can follow.
pub fn socket_path(upstream: &str) -> Result<String, String> {
    let path = upstream.strip_prefix(SCHEME_PREFIX).unwrap_or(upstream);
    if !path.starts_with('/') || path.split('/').any(|part| part == "..") || path.contains('\0') {
        return Err("a unix upstream is unix:/ABSOLUTE/PATH with no .. in it".into());
    }
    Ok(path.to_string())
}

/// The text of an OS error as Python's `strerror` gives it, without the code.
fn strerror(error: &std::io::Error) -> String {
    let text = error.to_string();
    text.split(" (os error").next().unwrap_or(&text).to_string()
}

fn directory_of(path: &str) -> &str {
    python_dirname(path)
}

/// Python's `os.path.dirname`: everything before the last `/`, with the slashes before it trimmed, and `/` for the root.
pub fn python_dirname(path: &str) -> &str {
    prismpath_rs::reading::pystr::dirname(path)
}

/// Why the socket at `path` is not reachable only by the user `uid`, or None when it is.
pub fn refusal_reason(path: &str, uid: u32) -> Option<String> {
    let status = match std::fs::symlink_metadata(path) {
        Ok(status) => status,
        Err(error) => return Some(format!("the socket {path} cannot be examined ({})", strerror(&error))),
    };
    if status.file_type().is_symlink() {
        return Some(format!("the socket {path} is a link"));
    }
    if !status.file_type().is_socket() {
        return Some(format!("{path} is not a socket"));
    }
    if status.uid() != uid {
        return Some(format!("the socket {path} is owned by user {} and not by the gateway's user {uid}", status.uid()));
    }
    let mode = status.mode();
    if mode & GROUP_OR_OTHER_WRITE != 0 {
        return Some(format!("the socket {path} can be written by a group or others"));
    }
    let parent: PathBuf = match std::fs::canonicalize(directory_of(path)) {
        Ok(parent) => parent,
        Err(_) => return Some(format!("the directory {} cannot be examined", directory_of(path))),
    };
    let parent_text = parent.to_string_lossy().into_owned();
    let parent_status = match std::fs::symlink_metadata(&parent) {
        Ok(status) => status,
        Err(error) => return Some(format!("the directory {parent_text} cannot be examined ({})", strerror(&error))),
    };
    if mode & GROUP_OR_OTHER_ACCESS != 0 && parent_status.mode() & GROUP_OR_OTHER_SEARCH != 0 {
        return Some(format!("the socket {path} gives a group or others access and its directory {parent_text} lets them search it, so another user can open it"));
    }
    unsafe_directory(&parent_text, uid)
}

/// Why `directory` or one above it lets another user replace what is inside it, or None.
pub fn unsafe_directory(directory: &str, uid: u32) -> Option<String> {
    let mut current = directory.to_string();
    loop {
        let status = match std::fs::symlink_metadata(&current) {
            Ok(status) => status,
            Err(error) => return Some(format!("the directory {current} cannot be examined ({})", strerror(&error))),
        };
        if !status.is_dir() {
            return Some(format!("{current} is not a directory"));
        }
        if status.uid() != uid && status.uid() != 0 {
            return Some(format!("the directory {current} is owned by user {}, who could replace the socket", status.uid()));
        }
        if status.mode() & GROUP_OR_OTHER_WRITE != 0 && status.mode() & STICKY == 0 {
            return Some(format!("the directory {current} can be written by a group or others, who could replace the socket"));
        }
        let above = Path::new(&current).parent().map_or_else(|| current.clone(), |parent| parent.to_string_lossy().into_owned());
        if above == current || above.is_empty() {
            return None;
        }
        current = above;
    }
}
