// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Whether the index, and the program that reads it, could have been written by the agent (`ContextCloudZones._distrust`
//! and `_exe_distrust`). An index the agent could have written proves nothing, so every path reads `unknown` while one
//! is in use, and the reason says which file and why.
//!
//! The index is trusted when the sandbox holds the agent to the workspace (Linux, with a profile that does not write
//! the host) and it lies outside the project or in a direct subdirectory of it. Everywhere else it is trusted only when
//! the agent's user neither owns it, nor its siblings, nor their directory, nor can write them. Whatever the route, it
//! and the siblings that exist must be plain files with one link, and its path must not go through a link. The program
//! must be the one the zone file recorded, and neither it nor its package may be inside the project.

use std::ffi::CString;
use std::os::unix::fs::MetadataExt;

use prismpath_rs::reading::posix;
use serde_json::Value;

use super::super::zones::python_io_name;

pub struct Trust<'a> {
    pub index: &'a str,
    pub project: &'a str,
    /// The per call sandbox holds the agent to the workspace here.
    pub confined: bool,
    /// The `program` of the zone document, which must name the program and its package.
    pub program: Option<&'a Value>,
    /// The real path of the program that runs.
    pub real_executable: &'a str,
}

fn pure(path: &str) -> String {
    String::from_utf8_lossy(&posix::pure_str(path.as_bytes())).to_string()
}

fn real(path: &str) -> String {
    String::from_utf8_lossy(&posix::realpath(path.as_bytes())).to_string()
}

fn can_write(path: &str) -> bool {
    let Ok(text) = CString::new(path.as_bytes()) else { return false };
    // SAFETY: `text` is a NUL terminated string that lives for the call.
    unsafe { libc::access(text.as_ptr(), libc::W_OK) == 0 }
}

impl Trust<'_> {
    /// Whether `path` is the project or below it.
    fn within_project(&self, path: &str) -> bool {
        posix::under(pure(path).as_bytes(), pure(self.project).as_bytes())
    }

    /// The first of `targets` that the agent's user owns or can write, or the empty text. An error is the name Python gives it.
    fn not_the_agents(targets: &[String]) -> Result<String, &'static str> {
        // SAFETY: `geteuid` has no arguments and cannot fail.
        let uid = unsafe { libc::geteuid() };
        for target in targets {
            let status = std::fs::metadata(target).map_err(|error| python_io_name(&error))?;
            if uid == 0 || status.uid() == uid || can_write(target) {
                return Ok(target.clone());
            }
        }
        Ok(String::new())
    }

    /// `_distrust`: why the index or the program cannot be trusted, or the empty text.
    pub fn distrust(&self) -> String {
        let index = pure(self.index);
        let attempt = || -> Result<String, &'static str> {
            if real(&index) != index {
                return Ok(format!("the index path {index} goes through a link"));
            }
            let parent = String::from_utf8_lossy(&posix::pure_parent(index.as_bytes())).to_string();
            let files: Vec<String> = ["", "-wal", "-shm"].iter().map(|suffix| format!("{index}{suffix}")).filter(|name| std::fs::symlink_metadata(name).is_ok()).collect();
            for name in &files {
                let status = std::fs::symlink_metadata(name).map_err(|error| python_io_name(&error))?;
                if !status.file_type().is_file() || status.nlink() != 1 {
                    return Ok(format!("{name} is not a plain file with one link, so another name could write it"));
                }
            }
            let grandparent = String::from_utf8_lossy(&posix::pure_parent(parent.as_bytes())).to_string();
            let by_sandbox = self.confined && (!self.within_project(&parent) || grandparent == pure(self.project));
            if !by_sandbox {
                let mut targets = files.clone();
                targets.push(parent.clone());
                let mine = Trust::not_the_agents(&targets)?;
                if !mine.is_empty() {
                    return Ok(format!(
                        "the agent's user owns or can write {mine}, so the index could have been changed by the agent; keep it in a direct subdirectory of the project, or outside it, on a host with the sandbox and a profile that does not write the host, or give it to another user"
                    ));
                }
            }
            self.executable_distrust()
        };
        match attempt() {
            Ok(why) => why,
            Err(name) => format!("the index at {index} cannot be examined ({name})"),
        }
    }

    /// `_exe_distrust`: why the program that answers cannot be trusted. It must be the one the zone document recorded, and
    /// it and its package directory must pass the same test (nothing is run).
    fn executable_distrust(&self) -> Result<String, &'static str> {
        let recorded = self.program.and_then(Value::as_object);
        let (Some(path), Some(package)) = (recorded.and_then(|object| object.get("path")).and_then(Value::as_str), recorded.and_then(|object| object.get("package")).and_then(Value::as_str)) else {
            return Ok("the zone file does not record the Context Cloud program and its package; run `prismpath agent zones set`".to_string());
        };
        if path != self.real_executable {
            return Ok(format!("the Context Cloud program is {}, not the {path} the zone file records; run `prismpath agent zones set`", self.real_executable));
        }
        let package_real = real(package);
        for (what, location) in [("program", self.real_executable), ("package", package_real.as_str())] {
            if self.within_project(location) {
                return Ok(format!("the Context Cloud {what} {location} is inside the project, where the agent can change it"));
            }
        }
        if self.confined {
            return Ok(String::new());
        }
        let parent_of = |location: &str| String::from_utf8_lossy(&posix::dirname(location.as_bytes())).to_string();
        let targets = [self.real_executable.to_string(), parent_of(self.real_executable), package_real.clone(), parent_of(&package_real)];
        let mine = Trust::not_the_agents(&targets)?;
        Ok(if mine.is_empty() { String::new() } else { format!("the agent's user owns or can write {mine}, part of the Context Cloud program") })
    }
}

