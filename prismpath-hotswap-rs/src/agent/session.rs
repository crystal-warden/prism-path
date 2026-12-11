// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the session already did, read from its own receipts (`prismpath/reading/session_state.py`).
//!
//! The agent hands every run it opens a fold, so the journal's validated prefix record keeps two counts: whether a
//! protected change was not refused, and how many shell runs were not refused. The counts are the fold's, and the two
//! reading fields are a function of them (`prismpath_rs::reading::session`). A journal that cannot be read in full
//! reads as the most restrictive value of each field, never as the permissive one, and a session with no run
//! directory has not begun and reads as none.

use std::path::Path;
use std::sync::Arc;

use prismpath_rs::reading::session::{fields, step, Counts, RESTRICTIVE};
use serde_json::{json, Map, Value};

use crate::run_outcomes::receipt_kind;
use crate::run_store::{run_dir_name, Run, SessionFold, TORN};

/// The agent's fold: `{"changes": 0 or 1, "shell": count}` over the lines of a run.
pub struct AgentFold;

impl AgentFold {
    pub fn shared() -> Arc<dyn SessionFold> {
        Arc::new(AgentFold)
    }
}

fn counts_of(value: &Value) -> Option<Counts> {
    let members = value.as_object().filter(|members| members.len() == 2)?;
    let changes = members.get("changes")?.as_u64().filter(|changes| *changes <= 1)?;
    Some(Counts { changes: changes as u8, shell: members.get("shell")?.as_u64()? })
}

fn value_of(counts: Counts) -> Value {
    json!({"changes": counts.changes, "shell": counts.shell})
}

impl SessionFold for AgentFold {
    fn zero(&self) -> Value {
        value_of(Counts::default())
    }

    /// `session_state.step`: a line counts unless its receipt is a refusal.
    fn step(&self, counts: &Value, entry: &Map<String, Value>) -> Result<Value, String> {
        let held = counts_of(counts).ok_or("the counts are not the fold's")?;
        let receipt = entry.get("receipt").ok_or("a journal line without a receipt")?;
        if receipt_kind(receipt) == "refuse" {
            return Ok(value_of(held));
        }
        let bytes = entry.get("reading").and_then(Value::as_str).and_then(crate::pyval::from_hex).ok_or("a journal reading that is not hex")?;
        let reading = prismpath_rs::canon2::read(&bytes).map_err(|failure| failure.to_string())?.to_json();
        if !reading.is_object() {
            return Err("a journal reading is not an object".to_string());
        }
        Ok(value_of(step(held, false, &reading)))
    }

    fn valid(&self, counts: &Value) -> bool {
        counts_of(counts).is_some()
    }
}

/// The two fields the session's history gives a decision and the number of receipts of the session they were read
/// with, which the append names so a receipt a parallel call wrote meanwhile is noticed. The number is None when the
/// state could not be read, and then the fields are the restrictive ones (`session_state.read`). `launch` is the
/// sessions that came before this one under one launch.
pub fn read(runs: &Path, session: &str, launch: &[String]) -> (Map<String, Value>, Option<usize>) {
    let restrictive = || {
        let (changes, shell) = RESTRICTIVE;
        (named_fields(changes, shell), None)
    };
    let mut counts = Counts::default();
    let mut held = 0usize;
    let others = launch.iter().filter(|other| other.as_str() != session);
    for name in others.map(String::as_str).chain(std::iter::once(session)) {
        if !runs.join(run_dir_name(name)).exists() {
            continue; // a session with no run directory has not begun
        }
        let Ok(run) = Run::existing(runs, name, Some(AgentFold::shared())) else { return restrictive() };
        let Ok((count, more)) = run.session_counts() else { return restrictive() };
        if run.dir().join(TORN).exists() {
            return restrictive(); // a writer was killed inside an append, so its call may have run with no receipt
        }
        let Some(more) = counts_of(&more) else { return restrictive() };
        counts = Counts { changes: counts.changes | more.changes, shell: counts.shell + more.shell };
        if name == session {
            held = count;
        }
    }
    let (changes, shell) = fields(counts);
    (named_fields(changes, shell), Some(held))
}

fn named_fields(changes: &str, shell: &str) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("session_protected_changes".to_string(), json!(changes));
    out.insert("session_shell_runs".to_string(), json!(shell));
    out
}
