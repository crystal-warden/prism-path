// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The owner's protected files, held read only for every shell command the hook rewrites (`prismpath/agent/zone_hold.py`).
//!
//! The zone information point names the files that define protected code. The hook hands them to the per call runner,
//! which holds each one the way it holds a control path. A directory whose every entry is a protected file, or a
//! directory of the same kind, is held as one directory, which costs one mount where it would cost one per file.
//!
//! A hold by path misses two shapes of file: a symbolic link is never bound, and a file with a second hard link can be
//! written through the other name. A path that goes through a linked directory is no better. The hook does not run a
//! shell command silently while a protected file has one of these shapes: it asks the person and names the file
//! (`HoldPlan::linked`). The set is unknown when the zone information point cannot name it, and then nothing new is
//! held and the journal line of the call says why.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::sandbox::paths::{normpath, realpath};

/// The cause a shell command that runs while a protected file is a link asks with.
pub fn link_cause() -> &'static str {
    prismpath_rs::causes::name(prismpath_rs::causes::AGENT_ZONE_LINK_ASKED).unwrap_or_default()
}
/// What the held paths may add to the rewritten command. The command reaches a shell as one argument, which Linux caps at
/// 128 KiB, and Claude Code wraps it further, so a larger set is refused rather than cut.
pub const MAX_HELD_TEXT: usize = 64 * 1024;
/// How the reason for a file with more than one hard link begins.
const HARD_LINKED: &str = "has";
/// The held files a failure note names before it says how many more there are.
const MAX_NAMED: usize = 5;
const MAX_WHY: usize = 300;
const MAX_LINKED_RECORDED: usize = 16;
/// What a command's standard error says when the kernel refused a write to a held file or a rename of a pinned directory.
const REFUSED_WRITE_TEXTS: [&str; 4] = ["Read-only file system", "Device or resource busy", "Permission denied", "Operation not permitted"];

/// What one shell command holds. `state` says whether a zone is declared and whether the set is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldPlan {
    pub state: HoldState,
    /// Workspace relative paths, a directory with a trailing slash.
    pub held: Vec<String>,
    /// Protected files a hold by path does not cover, each with its reason.
    pub linked: Vec<(String, String)>,
    /// How many files the index says define protected code.
    pub protected: usize,
    pub why: String,
    /// How many more files are held because the index may not describe them as they are now.
    pub lagging: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldState {
    /// No zone is declared, so there is nothing to hold.
    None,
    /// The set is known.
    Held,
    /// The zone information point cannot name the set.
    Unknown,
}

impl HoldPlan {
    fn unknown(why: &str) -> HoldPlan {
        HoldPlan { state: HoldState::Unknown, held: Vec::new(), linked: Vec::new(), protected: 0, why: why.to_string(), lagging: 0 }
    }

    /// No zone is declared.
    pub fn undeclared() -> HoldPlan {
        HoldPlan { state: HoldState::None, held: Vec::new(), linked: Vec::new(), protected: 0, why: String::new(), lagging: 0 }
    }

    /// The journal line's `zone_hold`, or None for no zone, so a line with no zone is what it was before.
    pub fn record(&self) -> Option<Value> {
        match self.state {
            HoldState::None => None,
            HoldState::Unknown => {
                let collapsed = prismpath_rs::reading::pystr::split_whitespace(&self.why).join(" ");
                let kept: String = collapsed.chars().take(MAX_WHY).collect();
                Some(json!({"state": "unknown", "why": if kept.is_empty() { "the set is not known".to_string() } else { kept }}))
            }
            HoldState::Held => {
                let mut linked: Vec<&String> = self.linked.iter().map(|(path, _)| path).collect();
                linked.sort();
                linked.truncate(MAX_LINKED_RECORDED);
                Some(json!({"state": "held", "protected": self.protected, "lagging": self.lagging, "held": self.held.len(), "linked": linked}))
            }
        }
    }

    /// The linked files and why each is not held, for the question put to the person.
    pub fn link_detail(&self) -> String {
        self.linked.iter().map(|(path, reason)| format!("{path} {reason}")).collect::<Vec<_>>().join("; ")
    }
}

/// The files the index may not describe as they are now, and that could define a protected name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lagging {
    /// A zone information point with no index to lag (a fixed answer names no file at all).
    NoIndex,
    Files(BTreeSet<String>),
    /// It cannot tell, or failed to.
    Unknown,
}

/// What the plan asks of a zone information point.
pub trait ZoneNames {
    /// The protected files and why they are not known (`None` for the set), or the name of the error it failed with.
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String>;
    fn lagging_files(&self) -> Lagging;
}

/// The zone information point of the hook as the plan sees it.
pub enum ZoneInformationPoint<'a> {
    /// No zone is declared (`fixed.NO_ZONES`).
    Undeclared,
    /// One that names its files.
    Names(&'a dyn ZoneNames),
    /// One that has no way to name them.
    Unreadable,
}

/// A fixed answer for every path (`information.fixed.fixed`): `none` protects no file, any other answer cannot name the
/// files it protects.
pub struct FixedNames {
    pub answer: String,
    pub why: String,
}

impl ZoneNames for FixedNames {
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String> {
        Ok(if self.answer == "none" { (Some(BTreeSet::new()), String::new()) } else { (None, self.why.clone()) })
    }

    fn lagging_files(&self) -> Lagging {
        Lagging::NoIndex
    }
}

/// The hold for one shell command in `workspace`, from the zone information point the hook read the call with.
pub fn plan(information_point: &ZoneInformationPoint, workspace: &Path) -> HoldPlan {
    let names = match information_point {
        ZoneInformationPoint::Undeclared => return HoldPlan::undeclared(),
        ZoneInformationPoint::Unreadable => return HoldPlan::unknown("no zone information point could name the protected files for this call"),
        ZoneInformationPoint::Names(names) => names,
    };
    let files = match names.protected_files() {
        Err(kind) => return HoldPlan::unknown(&format!("the zone information point failed to name its protected files ({kind})")),
        Ok((None, why)) => return HoldPlan::unknown(&why),
        Ok((Some(files), _why)) => files,
    };
    let lagging = match names.lagging_files() {
        Lagging::NoIndex => BTreeSet::new(),
        Lagging::Files(files) => files,
        Lagging::Unknown => return HoldPlan::unknown("the zone information point could not tell which files the index lags behind"),
    };
    let root = realpath(workspace);
    let mut present: BTreeSet<String> = BTreeSet::new();
    let mut linked: Vec<(String, String)> = Vec::new();
    for relative in files.union(&lagging) {
        let reason = link_problem(&root, relative);
        if reason == "absent" {
            continue;
        }
        if !reason.is_empty() {
            linked.push((relative.clone(), reason.clone()));
        }
        if reason.is_empty() || reason.starts_with(HARD_LINKED) {
            present.insert(relative.clone()); // a hard linked file is still held by its own path
        }
    }
    let linked_paths: BTreeSet<&String> = linked.iter().map(|(path, _)| path).collect();
    let unlinked: BTreeSet<String> = present.iter().filter(|path| !linked_paths.contains(path)).cloned().collect();
    let held = collapse(&root, &present, &unlinked);
    HoldPlan { state: HoldState::Held, held, linked, protected: files.len(), why: String::new(), lagging: lagging.difference(&files).count() }
}

/// Why a hold by path does not cover the file `relative` below `root`: empty when it does, `absent` when there is no such
/// file, else a reason the person is shown.
pub fn link_problem(root: &Path, relative: &str) -> String {
    let path = root.join(relative);
    let Ok(status) = std::fs::symlink_metadata(&path) else { return "absent".to_string() };
    if status.file_type().is_symlink() {
        return "is a symbolic link".to_string();
    }
    if realpath(&path).as_os_str() != path.as_os_str() {
        return "goes through a linked directory".to_string();
    }
    if !status.file_type().is_file() {
        return "is not a plain file".to_string();
    }
    if status.nlink() != 1 {
        return format!("{HARD_LINKED} {} hard links, so another name could write it", status.nlink());
    }
    String::new()
}

fn parent_of(relative: &str) -> &str {
    relative.rfind('/').map_or("", |at| &relative[..at])
}

fn under(relative: &str, directories: &BTreeSet<String>) -> bool {
    let mut parent = parent_of(relative);
    while !parent.is_empty() {
        if directories.contains(parent) {
            return true;
        }
        parent = parent_of(parent);
    }
    false
}

/// `files` as the paths to hold, with every directory whose entries are all in `whole` (protected files a hold covers) or
/// are directories of the same kind held as one directory, slash ended. The workspace root is never one, since holding
/// it would hold the whole project.
pub fn collapse(root: &Path, files: &BTreeSet<String>, whole: &BTreeSet<String>) -> Vec<String> {
    let mut directories: BTreeSet<String> = BTreeSet::new();
    for relative in whole {
        let mut parent = parent_of(relative);
        while !parent.is_empty() {
            directories.insert(parent.to_string());
            parent = parent_of(parent);
        }
    }
    let mut ordered: Vec<&String> = directories.iter().collect();
    // deepest first, ties in name order, as `sorted(directories, key=count("/"), reverse=True)` gives them
    ordered.sort_by_key(|name| std::cmp::Reverse(name.matches('/').count()));
    let mut complete: BTreeSet<String> = BTreeSet::new();
    for directory in ordered {
        if is_complete(root, directory, whole, &complete) {
            complete.insert(directory.clone());
        }
    }
    let mut held: Vec<String> = complete.iter().filter(|directory| !under(directory, &complete)).map(|directory| format!("{directory}/")).collect();
    held.extend(files.iter().filter(|relative| !under(relative, &complete)).cloned());
    held
}

/// Whether every entry of `directory` is a protected file a hold covers or a directory already found complete.
fn is_complete(root: &Path, directory: &str, whole: &BTreeSet<String>, complete: &BTreeSet<String>) -> bool {
    let Ok(entries) = std::fs::read_dir(root.join(directory)) else { return false };
    let mut any = false;
    for entry in entries {
        let Ok(entry) = entry else { return false };
        any = true;
        let Ok(kind) = entry.file_type() else { return false };
        let relative = format!("{directory}/{}", entry.file_name().to_string_lossy());
        let covered = if kind.is_symlink() {
            false
        } else if kind.is_dir() {
            complete.contains(&relative)
        } else {
            whole.contains(&relative)
        };
        if !covered {
            return false;
        }
    }
    any
}

/// About what `held` adds to the rewritten command: each path, its flag and the quoting around it.
pub fn held_text_size(held: &[String]) -> usize {
    held.iter().map(|relative| relative.chars().count() + " --zone-hold ''".len()).sum()
}

/// Why a shell command cannot run with this hold, or None: the held paths are too many to name on the command line, or a
/// protected file is a link and the policy in force does not read `zone_hold`, so it cannot ask about it and the command
/// would run with that file unheld. Raised before any receipt is written.
pub fn check_runnable(hold: &HoldPlan, fields: &[String]) -> Option<String> {
    if held_text_size(&hold.held) > MAX_HELD_TEXT {
        return Some(format!(
            "the owner's zone protects {} files and directories, more than a shell command can name to the per call sandbox, so the command was not run; protect whole modules or packages so they are held as directories",
            hold.held.len()
        ));
    }
    if !hold.linked.is_empty() && !fields.iter().any(|name| name == "zone_hold") {
        return Some(format!(
            "a protected file cannot be held read only ({}) and the recorded policy does not read zone_hold, so it cannot ask about it; the command was not run. Record a current starter or add the zone_hold rule",
            hold.link_detail()
        ));
    }
    None
}

/// The hook's question with the protected files that are links named after the cause, so the person sees which file the
/// sandbox cannot hold. The decision and its cause stay the policy's, as the receipt records them.
pub fn linked_reason(reason: &str, hold: &HoldPlan) -> String {
    format!("{reason} The sandbox cannot hold these protected files read only: {}.", hold.link_detail())
}

/// The runner's absolute control paths for the workspace relative `held`. An entry that is not a plain relative path
/// below the workspace is an error, so a forged argument holds nothing outside it and runs nothing.
pub fn control_paths(workspace: &str, held: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for relative in held {
        let directory = relative.ends_with('/');
        let normal = normpath(Path::new(relative));
        let text = normal.to_string_lossy();
        if relative.is_empty() || relative.starts_with('/') || text == "." || text == ".." || text.starts_with("../") {
            return Err(format!("{} is not a path below the workspace", python_quoted(relative)));
        }
        let mut joined: PathBuf = Path::new(workspace).join(&normal);
        if directory {
            joined.push("");
        }
        out.push(joined.to_string_lossy().to_string());
    }
    Ok(out)
}

fn python_quoted(text: &str) -> String {
    crate::core_image::domain::python_repr_text(text)
}

/// A line for standard error when a command failed and said a write was refused while protected files were held, naming
/// the held files its error text names, else the first few held. Empty otherwise.
pub fn failure_note(held: &[String], stderr: &[u8], returncode: i32) -> Vec<u8> {
    if returncode == 0 || held.is_empty() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(stderr);
    if !REFUSED_WRITE_TEXTS.iter().any(|refused| text.contains(refused)) {
        return Vec::new();
    }
    let named: Vec<&String> = held.iter().filter(|relative| text.contains(relative.trim_end_matches('/')) || text.contains(base_name(relative.trim_end_matches('/')))).collect();
    let shown: Vec<&String> = if named.is_empty() { held.iter().collect() } else { named };
    let first: Vec<&str> = shown.iter().take(MAX_NAMED).map(|relative| relative.as_str()).collect();
    let more = if shown.len() > MAX_NAMED { format!(" and {} more", shown.len() - MAX_NAMED) } else { String::new() };
    let pronoun = if shown.len() == 1 { "it" } else { "them" };
    format!(
        "PrismPath holds {}{more} read only for shell commands because the owner's zone protects {pronoun}; change a protected file with the Write or Edit tool, which asks the person\n",
        first.join(", ")
    )
    .into_bytes()
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
