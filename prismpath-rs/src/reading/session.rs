// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The session's two reading fields, from the counts of what the session already did
//! (`prismpath/reading/session_state.py`). The journal that holds the receipts is not read here, so a caller supplies
//! each line's reading and whether its receipt was a refusal.

use serde_json::Value;

/// The shell runs of a session from which `session_shell_runs` reads `many`.
pub const SHELL_MANY: u64 = 20;

/// What a session's state is a function of: whether a protected change was not refused, and the shell runs not refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub changes: u8,
    pub shell: u64,
}

/// `band`: `none` for 0, `few` below `SHELL_MANY`, `many` from it.
pub fn band(shell_runs: u64) -> &'static str {
    if shell_runs == 0 {
        "none"
    } else if shell_runs < SHELL_MANY {
        "few"
    } else {
        "many"
    }
}

fn is_change(reading: &Value) -> bool {
    let text = |key: &str| reading.get(key).and_then(Value::as_str);
    matches!(text("tool"), Some("write_file") | Some("delete_path"))
        || text("command_class") == Some("mutating")
        || matches!(text("git_op"), Some("local_write") | Some("mutating"))
}

/// `counts` after one more journal line. A line is counted unless its receipt is a refusal. A change whose `zone_reach`
/// is missing or anything but `none` sets `changes`, and a `run_command` adds one to `shell`.
pub fn step(counts: Counts, refused: bool, reading: &Value) -> Counts {
    if refused {
        return counts;
    }
    let protected = is_change(reading) && reading.get("zone_reach").and_then(Value::as_str) != Some("none");
    Counts {
        changes: u8::from(counts.changes != 0 || protected),
        shell: counts.shell + u64::from(reading.get("tool").and_then(Value::as_str) == Some("run_command")),
    }
}

/// The two fields of a session's counts: `(session_protected_changes, session_shell_runs)`.
pub fn fields(counts: Counts) -> (&'static str, &'static str) {
    (if counts.changes != 0 { "some" } else { "none" }, band(counts.shell))
}

/// The most restrictive value of each field, which a session that cannot be read reads as.
pub const RESTRICTIVE: (&str, &str) = ("some", "many");
