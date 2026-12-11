// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The classifier: one tool call an agent proposed, read into the typed fields a policy decides on.
//!
//! This is a second implementation of `prismpath/reading/classifier.py` and the adapters beside it
//! (`argv_reading.py`, `mcp_map.py`, `prismpath/agent/claude_code.py`). It is trusted code outside the kernel, like
//! the Python, and it is held to the Python by a frozen corpus (`prismpath/portable/conformance/reading.json`) and by
//! the differential harness (`formal/diff/classifier_diff.py`, which can run against the `classifier_batch` binary).
//!
//! The reading has two halves. The text half is a function of the call alone and is ported in full. The disk half
//! (what a path resolves to, whether a link is on the way, whether a file is a control file or a hard link to one) is
//! an observation, so it comes in through the [`Facts`] trait and is not computed here. A caller supplies the facts it
//! observed, as the Python harness does with its recorded tables. Nothing in this module touches the file system.
//!
//! Where a function has the same name as the Python one it reads the same bytes the same way. The string behaviour the
//! Python relies on is written out in [`pystr`] rather than taken from a library.

pub mod argv;
pub mod batch;
pub mod classify;
#[cfg(all(unix, feature = "merkle"))]
pub mod controls;
pub mod git;
pub mod hook;
pub mod http;
pub mod mcp;
#[cfg(unix)]
pub mod disk;
#[cfg(unix)]
pub mod disk_batch;
pub mod pystr;
pub mod pyjson;
#[cfg(unix)]
pub mod posix;
pub mod shell;
pub mod scan;
pub mod session;
pub mod tables;
pub mod unicode;
pub mod unicode_tables;
pub mod zone;

use serde_json::{json, Map, Value};

/// A place where Python raises an exception the classifier does not catch, so that the Rust function has no answer to give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raised;

/// What the classifier observed about one path on the disk. Not proved, bounded by the sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskFacts {
    pub inside: bool,
    pub toolchain: bool,
    pub symlink: bool,
    pub control: bool,
    pub holder: bool,
    pub dependency: bool,
    pub git_dir: bool,
}

/// What the zone information point says of a path.
pub const ZONE_ANSWERS: [&str; 3] = ["none", "protected", "unknown"];

/// The observations a reading needs that the call's text does not hold. Each answer is a fact about the world at the
/// moment of the call, so a caller that cannot answer reports the fact missing and reads again.
pub trait Facts {
    /// The disk facts of one raw path a call named.
    fn disk(&mut self, raw: &str) -> DiskFacts;
    /// The zone information point's answer for one path, `none`, `protected` or `unknown`. Any other text reads `unknown`.
    fn zone(&mut self, raw: &str) -> String;
    /// The zone information point's reading of a change against a contract statement, `none`, `breaks` or `unknown`, or
    /// `None` when it has no contract reading (which reads `none`).
    fn contract(&mut self, _raw: &str) -> Option<String> {
        None
    }
    /// Tell the zone information point why a reading of this call is `unknown` (its closed list of reasons). A caller with
    /// no information point that records reasons has nothing to do.
    fn note_unknown(&mut self, _reason: &str) {}
    /// Whether `path` resolves to `root` or below it (the hook's working directory against the workspace).
    fn inside(&mut self, path: &str, root: &str) -> bool;
    /// Whether `path` resolves to `root` itself.
    fn same(&mut self, path: &str, root: &str) -> bool;
    /// Whether something, a link included, is at `path`.
    fn exists(&mut self, path: &str) -> bool;
}

/// Whether and how a zone information point answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zones {
    /// No information point is set, so every changing call reads `unknown`.
    Unset,
    /// The workspace declared no zone, so a changing git call reads `none`.
    NoneDeclared,
    /// An information point answers through [`Facts::zone`].
    Asked,
}

/// What the classifier is told about the world beyond the call.
#[derive(Debug, Clone)]
pub struct Config {
    pub allowed_remotes: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub zones: Zones,
}

impl Config {
    /// A configuration with no remote or host allowed and no information point, as the differential harness builds one.
    pub fn bare() -> Config {
        Config { allowed_remotes: Vec::new(), allowed_hosts: Vec::new(), zones: Zones::Unset }
    }
}

/// One reading: every field the policy defines, in the form the Python classifier gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub tool: &'static str,
    pub path_scope: &'static str,
    pub path_in_toolchain: bool,
    pub path_control: bool,
    pub path_glob: bool,
    pub path_traversal: bool,
    pub path_symlink: bool,
    pub command_class: &'static str,
    pub kill_by_pattern: bool,
    pub git_op: &'static str,
    pub remote_class: &'static str,
    pub net_dest: &'static str,
    pub proc_class: &'static str,
    pub zone_reach: &'static str,
    pub zone_contract: &'static str,
    pub zone_hold: &'static str,
}

impl Reading {
    /// `base_reading()`: the reading of a call the classifier cannot read, which routes to the unclassifiable cause.
    pub fn unknown() -> Reading {
        Reading {
            tool: "unknown",
            path_scope: "none",
            path_in_toolchain: false,
            path_control: false,
            path_glob: false,
            path_traversal: false,
            path_symlink: false,
            command_class: "none",
            kill_by_pattern: false,
            git_op: "none",
            remote_class: "none",
            net_dest: "none",
            proc_class: "none",
            zone_reach: "none",
            zone_contract: "none",
            zone_hold: "none",
        }
    }

    /// The reading as the JSON object the Python classifier returns.
    pub fn to_value(&self) -> Value {
        let mut fields = Map::new();
        fields.insert("classifier_version".to_string(), json!(tables::CLASSIFIER_VERSION));
        fields.insert("tool".to_string(), json!(self.tool));
        fields.insert("path_scope".to_string(), json!(self.path_scope));
        fields.insert("path_in_toolchain".to_string(), json!(self.path_in_toolchain));
        fields.insert("path_control".to_string(), json!(self.path_control));
        fields.insert("path_glob".to_string(), json!(self.path_glob));
        fields.insert("path_traversal".to_string(), json!(self.path_traversal));
        fields.insert("path_symlink".to_string(), json!(self.path_symlink));
        fields.insert("command_class".to_string(), json!(self.command_class));
        fields.insert("kill_by_pattern".to_string(), json!(self.kill_by_pattern));
        fields.insert("git_op".to_string(), json!(self.git_op));
        fields.insert("remote_class".to_string(), json!(self.remote_class));
        fields.insert("net_dest".to_string(), json!(self.net_dest));
        fields.insert("proc_class".to_string(), json!(self.proc_class));
        fields.insert("zone_reach".to_string(), json!(self.zone_reach));
        fields.insert("zone_contract".to_string(), json!(self.zone_contract));
        fields.insert("zone_hold".to_string(), json!(self.zone_hold));
        Value::Object(fields)
    }
}

/// True when a word list holds `word`.
pub fn listed(list: &[&str], word: &str) -> bool {
    list.contains(&word)
}

/// The words a table maps `key` to, or `None` when the key is not in the table.
pub fn table_words<'a>(table: &'a [(&str, &'a [&str])], key: &str) -> Option<&'a [&'a str]> {
    table.iter().find(|(name, _)| *name == key).map(|(_, words)| *words)
}
