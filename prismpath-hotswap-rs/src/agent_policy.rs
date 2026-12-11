// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the two proxies of `agent run` decide with: the agent's reading domain, a signed core image as the governor's
//! policy, and the session fold the agent keeps in its runs. The Rust twin of `prismpath/reading/fields.py`
//! (`AGENT_DOMAIN`), of `prismpath/agent/policy.py` (`Policy`) and of the fold in `prismpath/reading/session_state.py`.
//!
//! The decision is the core image library's (`core_image::Policy`), reached through the governor's `GovernorPolicy` port,
//! and the receipt is the run store's, so the proxies hold no decision logic of their own.

use crate::governor::{Decision, GovernorPolicy, PolicyFailure};
use crate::core_image::{DecisionKind, Policy, PolicyError, ReadingDomain, Verdict};
use crate::run_store::{Run, RunError, RunStore, SessionFold};
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::reading::session;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// The value of a text list, for the table below.
fn words(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// The agent's reading domain: the values each classifier field takes and the two session fields
/// (`fields.AGENT_DOMAIN`). A corpus holds this to Python's, so a value added on one side alone fails a test.
pub fn agent_domain() -> ReadingDomain {
    let mut categories: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (field, values) in [
        ("tool", &["list_dir", "read_file", "write_file", "delete_path", "run_command", "git", "connect", "unknown"][..]),
        ("path_scope", &["none", "workspace", "outside", "unknown"]),
        ("command_class", &["none", "read_only", "mutating", "network", "git", "unknown"]),
        ("git_op", &["none", "local_read", "local_write", "mutating", "push", "network", "unknown"]),
        ("remote_class", &["none", "allowed", "other"]),
        ("net_dest", &["none", "model_api", "allowed_host", "other", "unknown"]),
        ("proc_class", &["none", "single", "tree", "unknown"]),
        ("zone_reach", &["none", "protected", "unknown"]),
        ("zone_contract", &["none", "breaks", "unknown"]),
        ("zone_hold", &["none", "linked"]),
        ("session_protected_changes", &["none", "some"]),
        ("session_shell_runs", &["none", "few", "many"]),
    ] {
        categories.insert(field.to_string(), words(values));
    }
    let mut domain = ReadingDomain::new("agent", categories);
    domain.unproduced = vec![
        ("net_dest".into(), "none".into(), "tool".into(), words(&["connect"])),
        ("proc_class".into(), "none".into(), "tool".into(), words(&["run_command"])),
        ("zone_reach".into(), "none".into(), "tool".into(), words(&["write_file", "delete_path", "run_command", "git"])),
        ("zone_contract".into(), "none".into(), "tool".into(), words(&["write_file", "delete_path", "run_command", "git"])),
    ];
    domain.name_field = Some("zone_name".to_string());
    domain.name_max = 512;
    domain.defaults.insert("session_protected_changes".into(), Doc::Str("some".into()));
    domain.defaults.insert("session_shell_runs".into(), Doc::Str("many".into()));
    domain
}

/// A signed agent policy image as the policy of a governor.
pub struct AgentPolicy {
    policy: Policy,
}

impl AgentPolicy {
    /// Load an image under the agent's reading domain, which must accept it (`policy.Policy(image)`).
    pub fn new(image: &[u8]) -> Result<AgentPolicy, PolicyError> {
        Ok(AgentPolicy { policy: Policy::new(image, agent_domain())? })
    }

    /// The image's bytes, as the run keeps them (without the closing line feed a file may carry).
    pub fn image(&self) -> &[u8] {
        &self.policy.image
    }
}

fn failure(kind: &str, message: impl Into<String>) -> PolicyFailure {
    PolicyFailure { kind: kind.to_string(), message: message.into() }
}

/// A reading object as the document the core reads: text, flags and whole numbers. Anything else is no reading.
fn reading_document(reading: &Value) -> Result<Vec<(String, Doc)>, PolicyFailure> {
    let Some(object) = reading.as_object() else {
        return Err(failure("TypeError", "a reading is not an object"));
    };
    let mut members = Vec::with_capacity(object.len());
    for (name, value) in object {
        let doc = match value {
            Value::String(text) => Doc::Str(text.clone()),
            Value::Bool(flag) => Doc::Bool(*flag),
            Value::Null => Doc::Null,
            Value::Number(number) => Doc::Int(number.as_i64().ok_or_else(|| failure("ValueError", "a reading number is not a whole 64 bit number"))?),
            _ => return Err(failure("TypeError", "a reading holds a list or an object")),
        };
        members.push((name.clone(), doc));
    }
    Ok(members)
}

/// The verdict as the oracle's shape (`core_reference.python_reading` without the policy check), which the run store
/// reads a receipt's decision from. A refusal of the out of domain kind carries no code, as Python's does not.
fn verdict_value(verdict: &Verdict) -> Value {
    match verdict {
        Verdict::Route { target } => json!({"verdict": "route", "target": target}),
        Verdict::Refuse(refusal) => {
            let mut object = Map::new();
            object.insert("verdict".into(), json!("refuse"));
            object.insert("cause".into(), json!(refusal.cause));
            if let Some(detail) = &refusal.detail {
                object.insert("detail".into(), json!(detail));
            } else {
                object.insert("code".into(), json!(refusal.code));
            }
            if let Some(field) = &refusal.field {
                object.insert("field".into(), json!(field));
            }
            if let Some(reason) = &refusal.reason {
                object.insert("reason".into(), json!(reason));
            }
            Value::Object(object)
        }
    }
}

impl GovernorPolicy for AgentPolicy {
    fn reading_bytes(&self, reading: &Value) -> Result<Vec<u8>, PolicyFailure> {
        let members = reading_document(reading)?;
        self.policy.reading_bytes(&members).map_err(|message| failure("Canon2Error", message))
    }

    fn decide(&self, reading: &[u8]) -> Result<Decision, PolicyFailure> {
        let decision = self.policy.decide(reading);
        let kind = match decision.kind {
            DecisionKind::Allow | DecisionKind::Refuse | DecisionKind::Escalate => decision.kind.name(),
        };
        Ok(Decision { kind: kind.to_string(), cause: decision.cause, cause_code: decision.cause_code, verdict: verdict_value(&decision.verdict) })
    }
}

/// The session fold of the agent's runs (`session_state.FOLD`): how many shell runs and whether a protected change
/// was not refused, kept in each journal's validated prefix so a decision reads only the lines since.
pub struct AgentSessionFold;

/// `run_store.receipt_kind`: what the hook would have answered a receipt's decision.
fn receipt_refused(receipt: &Value) -> bool {
    if receipt.get("decision").and_then(Value::as_str) != Some("route") {
        return true;
    }
    match receipt.get("target").and_then(Value::as_str) {
        Some("allow") => false,
        Some(target) => !target.starts_with("escalate_"),
        None => true,
    }
}

fn counts_of(value: &Value) -> Option<session::Counts> {
    let object = value.as_object().filter(|object| object.len() == 2)?;
    let whole = |name: &str| object.get(name).and_then(Value::as_i64).filter(|number| *number >= 0);
    let (changes, shell) = (whole("changes")?, whole("shell")?);
    (changes <= 1).then_some(session::Counts { changes: changes as u8, shell: shell as u64 })
}

impl SessionFold for AgentSessionFold {
    fn zero(&self) -> Value {
        json!({"changes": 0, "shell": 0})
    }

    fn step(&self, counts: &Value, entry: &Map<String, Value>) -> Result<Value, String> {
        let held = counts_of(counts).ok_or("the session counts are not shaped like the fold's")?;
        let receipt = entry.get("receipt").ok_or("a journal line has no receipt")?;
        if receipt_refused(receipt) {
            return Ok(counts.clone());
        }
        let bytes = crate::pyval::from_hex(entry.get("reading").and_then(Value::as_str).ok_or("a journal line has no reading")?)
            .ok_or("a journal reading is not hex")?;
        let reading = canon2::read(&bytes).map_err(|error| error.rule().to_string())?.to_json();
        if !reading.is_object() {
            return Err("a journal reading is not an object".to_string());
        }
        let after = session::step(held, false, &reading);
        Ok(json!({"changes": after.changes, "shell": after.shell}))
    }

    fn valid(&self, counts: &Value) -> bool {
        counts_of(counts).is_some()
    }
}

/// The agent's store of runs under `root`, each kept with the session fold (`session_state.store`).
pub fn agent_store(root: &Path) -> RunStore {
    RunStore::new(root, Some(Arc::new(AgentSessionFold)))
}

/// The run of `session` under `root` for an agent policy image, named for `decider` in its receipts.
pub fn open_run(root: &Path, session: &str, image: &[u8], decider: &str) -> Result<Run, RunError> {
    Ok(agent_store(root).open(session, image)?.with_decider(decider))
}
