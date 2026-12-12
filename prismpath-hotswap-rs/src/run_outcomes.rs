// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two hash chained files that sit beside a run's journal, the Rust twin of the observation and outcome half
//! of `prismpath/ledgers/run_store.py`.
//!
//! An observation records what a sandboxed command showed, bound to the receipt of the allowed call it is about.
//! An outcome records that an allowed call, or a call the person was asked about, did or did not run. Neither is
//! a decision and nothing that decides reads them. Each is kept in its own file with its own hashes, so
//! `core-receipt/1` and the root statement are unchanged, and the seal signs each file's line count and last hash
//! (`run_seal`). An outcome fails open: an event that cannot be bound is recorded as `unbound` with the reason.

use crate::run_extras::valid_tool_use_id;
use crate::run_store::{
    append_durable, complete_lines, dumps, error, loads, Run, RunError, OBSERVATIONS, OBSERVATION_FORMAT, OUTCOMES,
};
use crate::sha256_hex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const OUTCOME_FORMAT: &str = "prismpath.outcome/1";
pub const MAX_UNBOUND_OUTCOMES: usize = 256;
pub const MAX_TOOL_NAME: usize = 128;
pub const HOOK_EVENTS: [&str; 2] = ["PostToolUse", "PostToolUseFailure"];
pub const OUTCOME_SOURCES: [&str; 3] = ["hook", "runner", "session-end"];
pub const NO_OUTCOME_ALLOW: &str = "no outcome";
pub const NO_OUTCOME_ESCALATE: &str = "no outcome (declined or not run)";
const OUTCOME_CLASSES: [&str; 4] = ["ran", "failed", NO_OUTCOME_ALLOW, NO_OUTCOME_ESCALATE];
/// The reason an outcome of a refused call that was reported as run carries (`run_outcome_report`).
pub const REFUSED_REPORTED_RUN_REASON: &str = "receipt-was-a-refusal";
const UNBOUND_REASONS: [&str; 4] = ["no-tool-use-id", "no-receipt", REFUSED_REPORTED_RUN_REASON, "duplicate"];
/// What the runner reports of its own about the call it ran, apart from the hook: the id it was given (none when the
/// call had none) and the digest of the command text it ran.
#[derive(Debug, Clone, Copy)]
pub struct RunnerAccount<'a> {
    pub tool_use_id: Option<&'a str>,
    pub command_sha256: &'a str,
}

const BOUND_KEYS: [&str; 11] = ["format", "i", "source", "event", "tool", "outcome", "decision", "receipt", "receipt_sha256", "prev", "sha256"];
const UNBOUND_KEYS: [&str; 9] = ["format", "i", "source", "event", "tool", "outcome", "reason", "prev", "sha256"];
const OPTIONAL_OUTCOME_KEYS: [&str; 4] = ["tool_use_id", "failure", "command_sha256", "run_sequence"];
const OBSERVATION_KEYS: [&str; 9] = ["format", "i", "receipt", "receipt_sha256", "image_sha256", "profile_sha256", "observed", "prev", "sha256"];

/// `allow`, `escalate` or `refuse`: what the receipt's decision says the hook answered (`allow`, `ask`, `deny`).
pub fn receipt_kind(receipt: &Value) -> &'static str {
    if receipt.get("decision").and_then(Value::as_str) != Some("route") {
        return "refuse";
    }
    match receipt.get("target").and_then(Value::as_str) {
        Some("allow") => "allow",
        Some(target) if target.starts_with("escalate_") => "escalate",
        _ => "refuse",
    }
}

fn no_outcome_of(kind: &str) -> &'static str {
    if kind == "allow" { NO_OUTCOME_ALLOW } else { NO_OUTCOME_ESCALATE }
}

/// A tool name as it may be kept: letters, digits and `_.:-`, at most 128 of them; anything else is empty.
fn clean_tool(tool: &Value) -> String {
    match tool.as_str() {
        Some(name) if (1..=MAX_TOOL_NAME).contains(&name.chars().count()) && name.chars().all(|c| c.is_ascii_alphanumeric() || "_.:-".contains(c)) => name.to_string(),
        _ => String::new(),
    }
}

fn text_of<'a>(line: &'a Map<String, Value>, key: &str) -> &'a str {
    line.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Receipt index to `ran` or `failed` from the bound outcome lines a hook or the runner wrote (the hook's wins).
pub fn real_outcomes(lines: &[Map<String, Value>]) -> BTreeMap<i64, String> {
    let mut ordered: Vec<&Map<String, Value>> = lines.iter().filter(|line| text_of(line, "source") == "runner").collect();
    ordered.extend(lines.iter().filter(|line| text_of(line, "source") != "runner"));
    let mut done = BTreeMap::new();
    for line in ordered {
        if matches!(text_of(line, "outcome"), "ran" | "failed") {
            if let Some(receipt) = line.get("receipt").and_then(Value::as_i64) {
                done.insert(receipt, text_of(line, "outcome").to_string());
            }
        }
    }
    done
}

fn is_refused_reported_run(line: &Map<String, Value>) -> bool {
    text_of(line, "outcome") == "unbound" && text_of(line, "reason") == REFUSED_REPORTED_RUN_REASON
}

/// The totals `Run.outcome_counts` gives: allowed, asked and refused receipts, how many ran or were approved, how
/// many have no outcome, how many outcomes failed and how many events could not be bound.
pub fn outcome_counts(entries: &[Map<String, Value>], lines: &[Map<String, Value>]) -> Map<String, Value> {
    let done = real_outcomes(lines);
    let mut counts: BTreeMap<&str, i64> = [
        "allowed", "allowed_ran", "allowed_no_outcome", "asked", "asked_approved", "asked_failed", "asked_no_outcome", "refused", "failed",
        "refused_reported_run", "unbound",
    ]
    .into_iter()
    .map(|name| (name, 0))
    .collect();
    counts.insert("refused_reported_run", lines.iter().filter(|line| is_refused_reported_run(line)).count() as i64);
    counts.insert("unbound", lines.iter().filter(|line| text_of(line, "outcome") == "unbound" && !is_refused_reported_run(line)).count() as i64);
    for entry in entries {
        let kind = receipt_kind(&entry["receipt"]);
        if kind == "refuse" {
            *counts.entry("refused").or_default() += 1;
            continue;
        }
        let (key, ran) = if kind == "allow" { ("allowed", "allowed_ran") } else { ("asked", "asked_approved") };
        *counts.entry(key).or_default() += 1;
        match entry["i"].as_i64().and_then(|index| done.get(&index)) {
            Some(outcome) => {
                if outcome == "failed" && key == "asked" {
                    *counts.entry("asked_failed").or_default() += 1;
                } else {
                    *counts.entry(ran).or_default() += 1;
                }
                *counts.entry("failed").or_default() += i64::from(outcome == "failed");
            }
            None => *counts.entry(if key == "allowed" { "allowed_no_outcome" } else { "asked_no_outcome" }).or_default() += 1,
        }
    }
    counts.into_iter().map(|(name, count)| (name.to_string(), json!(count))).collect()
}

fn body_without_hash(entry: &Map<String, Value>) -> Value {
    Value::Object(entry.iter().filter(|(key, _)| key.as_str() != "sha256").map(|(key, value)| (key.clone(), value.clone())).collect())
}

/// The lines of an outcomes file's bytes, each checked for its own hash, its place in the chain, its format and its
/// shape, or `Corrupt`. Whether each is bound to the journal is `check_outcomes`.
pub fn outcome_lines(data: &[u8], session: &str) -> Result<Vec<Map<String, Value>>, RunError> {
    if !data.is_empty() && !data.ends_with(b"\n") {
        return Err(RunError::Corrupt(format!("session {session}: the outcomes file ends in a line that was not finished")));
    }
    let mut out = Vec::new();
    let mut previous = String::new();
    for (index, line) in complete_lines(data).into_iter().enumerate() {
        let entry = loads(line).ok().and_then(|value| if let Value::Object(map) = value { Some(map) } else { None });
        let Some(entry) = entry.filter(|entry| outcome_line_is_sound(entry, line, index, &previous)) else {
            return Err(RunError::Corrupt(format!("session {session}: outcome {index} is damaged")));
        };
        previous = text_of(&entry, "sha256").to_string();
        out.push(entry);
    }
    Ok(out)
}

fn outcome_line_is_sound(entry: &Map<String, Value>, line: &[u8], index: usize, previous: &str) -> bool {
    let bound = entry.get("outcome").and_then(Value::as_str) != Some("unbound");
    let required: &[&str] = if bound { &BOUND_KEYS } else { &UNBOUND_KEYS };
    let keys_ok = required.iter().all(|key| entry.contains_key(*key))
        && entry.keys().all(|key| required.contains(&key.as_str()) || OPTIONAL_OUTCOME_KEYS.contains(&key.as_str()));
    let outcome = text_of(entry, "outcome");
    keys_ok
        && dumps(&Value::Object(entry.clone())).is_ok_and(|bytes| bytes == line)
        && text_of(entry, "format") == OUTCOME_FORMAT
        && crate::run_store::equals_index(entry.get("i"), index)
        && entry.get("prev").and_then(Value::as_str) == Some(previous)
        && body_hash(entry).as_deref() == entry.get("sha256").and_then(Value::as_str)
        && OUTCOME_SOURCES.contains(&text_of(entry, "source"))
        && (OUTCOME_CLASSES.contains(&outcome) || outcome == "unbound")
        && entry.get("tool").and_then(Value::as_str).is_some_and(|tool| tool.chars().count() <= MAX_TOOL_NAME)
        && entry.get("tool_use_id").is_none_or(valid_tool_use_id)
        && (bound || UNBOUND_REASONS.contains(&text_of(entry, "reason")))
}

fn body_hash(entry: &Map<String, Value>) -> Option<String> {
    dumps(&body_without_hash(entry)).ok().map(|bytes| sha256_hex(&bytes))
}

/// Check outcome lines against the journal lines and return how many there are, or `Corrupt`: each bound one names
/// a receipt that exists and hashes to the recorded value, was an allow or an ask, carries the journal line's tool
/// use id, fits its source, and is the only one of its source for that receipt.
pub fn check_outcomes(lines: &[Map<String, Value>], entries: &[Map<String, Value>], session: &str) -> Result<usize, RunError> {
    let mut seen = BTreeSet::new();
    let mut unbound = 0;
    for line in lines {
        let where_ = format!("session {session}: outcome {}", line["i"]);
        let corrupt = |why: &str| RunError::Corrupt(format!("{where_} {why}"));
        if text_of(line, "outcome") == "unbound" {
            unbound += 1;
            if unbound > MAX_UNBOUND_OUTCOMES {
                return Err(corrupt("is past the cap on unbound events"));
            }
            continue;
        }
        let number = line["receipt"].as_i64().filter(|_| !line["receipt"].is_boolean()).filter(|index| (0..entries.len() as i64).contains(index));
        let Some(number) = number else { return Err(corrupt(&format!("names receipt {}, which does not exist", line["receipt"]))) };
        let journal = &entries[number as usize];
        let receipt = &journal["receipt"];
        if line["receipt_sha256"].as_str() != Some(sha256_hex(&dumps(receipt)?).as_str()) {
            return Err(corrupt("is not about the receipt it names"));
        }
        let kind = receipt_kind(receipt);
        if kind == "refuse" || line["decision"].as_str() != Some(kind) {
            return Err(corrupt("does not match the decision of the receipt it names"));
        }
        if line.get("tool_use_id") != journal.get("tool_use_id") {
            return Err(corrupt("carries a tool_use_id that is not the receipt's"));
        }
        let source = text_of(line, "source");
        let no_outcome = [NO_OUTCOME_ALLOW, NO_OUTCOME_ESCALATE].contains(&text_of(line, "outcome"));
        if (source == "session-end") != no_outcome {
            return Err(corrupt("has an outcome that does not fit its source"));
        }
        if source == "session-end" && text_of(line, "outcome") != no_outcome_of(kind) {
            return Err(corrupt("has a no outcome line that does not fit the decision"));
        }
        if !seen.insert((source.to_string(), number)) {
            return Err(corrupt(&format!("is a second {source} outcome for receipt {number}")));
        }
    }
    Ok(lines.len())
}

fn observation_line_is_sound(entry: &Map<String, Value>, line: &[u8], index: usize, previous: &str) -> bool {
    entry.len() == OBSERVATION_KEYS.len()
        && OBSERVATION_KEYS.iter().all(|key| entry.contains_key(*key))
        && dumps(&Value::Object(entry.clone())).is_ok_and(|bytes| bytes == line)
        && text_of(entry, "format") == OBSERVATION_FORMAT
        && crate::run_store::equals_index(entry.get("i"), index)
        && entry.get("prev").and_then(Value::as_str) == Some(previous)
        && body_hash(entry).as_deref() == entry.get("sha256").and_then(Value::as_str)
}

impl Run {
    /// The observation lines, each checked for its own hash, its place in the chain and its format. Call with the
    /// lock held.
    fn observation_lines(&self) -> Result<Vec<Map<String, Value>>, RunError> {
        let path = self.dir.join(OBSERVATIONS);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let data = std::fs::read(path)?;
        if !data.is_empty() && !data.ends_with(b"\n") {
            return Err(RunError::Corrupt(format!("session {}: the observations file ends in a line that was not finished", self.session)));
        }
        let mut out = Vec::new();
        let mut previous = String::new();
        for (index, line) in complete_lines(&data).into_iter().enumerate() {
            let entry = loads(line).ok().and_then(|value| if let Value::Object(map) = value { Some(map) } else { None });
            let Some(entry) = entry.filter(|entry| observation_line_is_sound(entry, line, index, &previous)) else {
                return Err(RunError::Corrupt(format!("session {}: observation {index} is damaged", self.session)));
            };
            previous = text_of(&entry, "sha256").to_string();
            out.push(entry);
        }
        Ok(out)
    }

    /// A receipt's index when it is a number the journal holds, else the error every binding names.
    fn receipt_in_range(&self, receipt: i64, entries: &[Map<String, Value>], what: &str) -> Result<usize, RunError> {
        if (0..entries.len() as i64).contains(&receipt) {
            Ok(receipt as usize)
        } else {
            Err(error(format!("session {}: there is no receipt {receipt} to bind {what} to", self.session)))
        }
    }

    fn check_binding(journal_entry: &Map<String, Value>, image_sha256: &str, profile_sha256: &str, observed: Option<&Value>) -> Result<(), RunError> {
        if journal_entry["receipt"]["image_sha256"].as_str() != Some(image_sha256) {
            return Err(error("the observation's image hash is not the receipt's"));
        }
        let sandbox = journal_entry.get("sandbox");
        if sandbox.and_then(|sandbox| sandbox.get("profile_sha256")).and_then(Value::as_str) != Some(profile_sha256) {
            return Err(error("the observation's profile hash is not the one the receipt's call was sandboxed under"));
        }
        let claimed = observed.and_then(|observed| observed.get("backend")).filter(|claimed| !claimed.is_null());
        let recorded = sandbox.and_then(|sandbox| sandbox.get("backend")).cloned().unwrap_or_else(|| json!("bwrap"));
        if claimed.is_some_and(|claimed| *claimed != recorded) {
            return Err(error("the observation names a per call sandbox other than the one the receipt's call was rewritten to use"));
        }
        Ok(())
    }

    /// Append one observation, bound to the receipt of the allowed call it is about, and return its sequence
    /// number. Refused when the receipt does not exist, or the image or profile hash is not the one that receipt
    /// and its journal line record.
    pub fn observe(&self, receipt: i64, image_sha256: &str, profile_sha256: &str, observed: &Value) -> Result<usize, RunError> {
        let _lock = self.lock()?;
        let entries = self.entries()?;
        let index = self.receipt_in_range(receipt, &entries, "an observation")?;
        Self::check_binding(&entries[index], image_sha256, profile_sha256, Some(observed))?;
        let lines = self.observation_lines()?;
        let previous = lines.last().map_or("", |line| text_of(line, "sha256")).to_string();
        let mut entry = json!({"format": OBSERVATION_FORMAT, "i": lines.len(), "receipt": receipt,
            "receipt_sha256": sha256_hex(&dumps(&entries[index]["receipt"])?), "image_sha256": image_sha256,
            "profile_sha256": profile_sha256, "observed": observed, "prev": previous});
        entry["sha256"] = json!(sha256_hex(&dumps(&entry)?));
        let mut data = dumps(&entry)?;
        data.push(b'\n');
        append_durable(&self.dir, OBSERVATIONS, &data)?;
        Ok(lines.len())
    }

    /// Every observation of the run, as written.
    pub fn observations(&self) -> Result<Vec<Map<String, Value>>, RunError> {
        let _lock = self.lock()?;
        self.observation_lines()
    }

    /// Check every observation against the journal and return how many there are.
    pub fn verify_observations(&self) -> Result<usize, RunError> {
        let _lock = self.lock()?;
        let lines = self.observation_lines()?;
        if lines.is_empty() {
            return Ok(0);
        }
        let entries = self.entries()?;
        for line in &lines {
            let corrupt = |why: String| RunError::Corrupt(format!("session {}: observation {} {why}", self.session, line["i"]));
            let Some(number) = line["receipt"].as_i64().filter(|_| !line["receipt"].is_boolean()).filter(|index| (0..entries.len() as i64).contains(index)) else {
                return Err(corrupt(format!("names receipt {}, which does not exist", line["receipt"])));
            };
            let journal = &entries[number as usize];
            Self::check_binding(journal, text_of(line, "image_sha256"), text_of(line, "profile_sha256"), line.get("observed"))
                .map_err(|reason| corrupt(format!(": {reason}")))?;
            if line["receipt_sha256"].as_str() != Some(sha256_hex(&dumps(&journal["receipt"])?).as_str()) {
                return Err(corrupt("is not about the receipt it names".to_string()));
            }
        }
        Ok(lines.len())
    }

    fn read_outcome_lines(&self) -> Result<Vec<Map<String, Value>>, RunError> {
        let path = self.dir.join(OUTCOMES);
        if !path.exists() {
            return Ok(Vec::new());
        }
        outcome_lines(&std::fs::read(path)?, &self.session)
    }

    /// Append one outcome line after `lines` (the lines already there). Call with the lock held.
    fn add_outcome(&self, lines: &mut Vec<Map<String, Value>>, fields: Map<String, Value>) -> Result<Map<String, Value>, RunError> {
        let mut entry = Map::new();
        entry.insert("format".into(), json!(OUTCOME_FORMAT));
        entry.insert("i".into(), json!(lines.len()));
        entry.extend(fields);
        entry.insert("prev".into(), json!(lines.last().map_or("", |line| text_of(line, "sha256"))));
        let hash = sha256_hex(&dumps(&Value::Object(entry.clone()))?);
        entry.insert("sha256".into(), json!(hash));
        let mut data = dumps(&Value::Object(entry.clone()))?;
        data.push(b'\n');
        append_durable(&self.dir, OUTCOMES, &data)?;
        lines.push(entry.clone());
        Ok(entry)
    }

    fn bound_fields(journal_entry: &Map<String, Value>, source: &str, event: &str, tool: &Value, outcome: &str, failure: Option<&str>) -> Result<Map<String, Value>, RunError> {
        let receipt = &journal_entry["receipt"];
        let mut fields = Map::new();
        fields.insert("source".into(), json!(source));
        fields.insert("event".into(), json!(event));
        fields.insert("tool".into(), json!(clean_tool(tool)));
        fields.insert("outcome".into(), json!(outcome));
        fields.insert("decision".into(), json!(receipt_kind(receipt)));
        fields.insert("receipt".into(), journal_entry["i"].clone());
        fields.insert("receipt_sha256".into(), json!(sha256_hex(&dumps(receipt)?)));
        if let Some(id) = journal_entry.get("tool_use_id") {
            fields.insert("tool_use_id".into(), id.clone());
        }
        if let Some(failure) = failure.filter(|failure| !failure.is_empty()) {
            fields.insert("failure".into(), json!(failure));
        }
        Ok(fields)
    }

    /// Record what a PostToolUse (`ran`) or PostToolUseFailure (`failed`, with a failure class and never the error
    /// text) event says about the call whose receipt carries `tool_use_id`. Returns the line written, or None when
    /// an unbound one would pass the cap. It fails open: an event that cannot be bound is recorded as `unbound`.
    pub fn outcome_of_hook(&self, tool_use_id: &Value, event: &str, tool: &Value, failure: Option<&str>) -> Result<Option<Map<String, Value>>, RunError> {
        if !HOOK_EVENTS.contains(&event) {
            return Err(error(format!("{event:?} is not an outcome event")));
        }
        let _lock = self.lock()?;
        let mut lines = self.read_outcome_lines()?;
        let mut target = None;
        let mut unbound = None;
        match tool_use_id.as_str().filter(|_| valid_tool_use_id(tool_use_id)) {
            None => unbound = Some("no-tool-use-id"),
            Some(id) => match self.last_entry_with_tool_use_id(id)? {
                None => unbound = Some("no-receipt"),
                Some(found) => {
                    if receipt_kind(&found["receipt"]) == "refuse" {
                        unbound = Some(REFUSED_REPORTED_RUN_REASON);
                    } else if lines.iter().any(|line| line.get("receipt") == found.get("i") && text_of(line, "source") == "hook") {
                        unbound = Some("duplicate");
                    }
                    target = Some(found);
                }
            },
        }
        if let Some(reason) = unbound {
            if lines.iter().filter(|line| text_of(line, "outcome") == "unbound").count() >= MAX_UNBOUND_OUTCOMES {
                return Ok(None);
            }
            let mut fields = Map::new();
            fields.insert("source".into(), json!("hook"));
            fields.insert("event".into(), json!(event));
            fields.insert("tool".into(), json!(clean_tool(tool)));
            fields.insert("outcome".into(), json!("unbound"));
            fields.insert("reason".into(), json!(reason));
            if valid_tool_use_id(tool_use_id) {
                fields.insert("tool_use_id".into(), tool_use_id.clone());
            }
            return self.add_outcome(&mut lines, fields).map(Some);
        }
        let target = target.ok_or_else(|| error("an outcome with no receipt"))?;
        let outcome = if event == "PostToolUse" { "ran" } else { "failed" };
        let fields = Self::bound_fields(&target, "hook", event, tool, outcome, failure)?;
        self.add_outcome(&mut lines, fields).map(Some)
    }

    /// Record that the per call sandbox's runner finished the allowed (or approved) shell command of `receipt`:
    /// `ran` for exit status 0, `failed` otherwise or at the time limit. A second report for one receipt is dropped.
    ///
    /// `account` is the runner's own account of the call, which it reports apart from the
    /// hook. With a digest the line keeps the runner's id (never the journal's) and its place among the runner's
    /// reports in `run_sequence`, so a reader can hold the report against the receipt. Without one the line is the
    /// older kind, which keeps the journal's id and nothing more.
    pub fn outcome_of_runner(&self, receipt: i64, image_sha256: &str, profile_sha256: &str, returncode: i64, timed_out: bool, account: Option<RunnerAccount>) -> Result<Option<Map<String, Value>>, RunError> {
        let _lock = self.lock()?;
        let entries = self.entries()?;
        let index = self.receipt_in_range(receipt, &entries, "an outcome")?;
        Self::check_binding(&entries[index], image_sha256, profile_sha256, None)?;
        if receipt_kind(&entries[index]["receipt"]) == "refuse" {
            return Err(error(format!("session {}: receipt {receipt} is a refusal, which does not run", self.session)));
        }
        let mut lines = self.read_outcome_lines()?;
        if lines.iter().any(|line| line.get("receipt").and_then(Value::as_i64) == Some(receipt) && text_of(line, "source") == "runner") {
            return Ok(None);
        }
        let failed = timed_out || returncode != 0;
        let failure = if timed_out { Some("timed-out") } else if failed { Some("exit-nonzero") } else { None };
        let mut fields = Self::bound_fields(&entries[index], "runner", "runner", &json!("Bash"), if failed { "failed" } else { "ran" }, failure)?;
        if let Some(RunnerAccount { tool_use_id, command_sha256: digest }) = account {
            if !crate::pyval::is_lower_hex(digest, 64) {
                return Err(error(format!("session {}: the runner's command digest is not a SHA-256", self.session)));
            }
            fields.insert("command_sha256".into(), json!(digest));
            fields.insert("run_sequence".into(), json!(lines.iter().filter(|line| text_of(line, "source") == "runner" && line.contains_key("run_sequence")).count()));
            match tool_use_id.filter(|id| valid_tool_use_id(&json!(id))) {
                Some(id) => fields.insert("tool_use_id".into(), json!(id)),
                None => fields.remove("tool_use_id"),
            };
        }
        self.add_outcome(&mut lines, fields).map(Some)
    }

    /// At the end of a session, record every allowed receipt that has no outcome as `no outcome` and every
    /// escalated one as `no outcome (declined or not run)`. A receipt that already has an outcome line of any kind
    /// is left alone, so a second end hook adds only the receipts since. Returns how many were recorded.
    pub fn infer_outcomes(&self) -> Result<usize, RunError> {
        let _lock = self.lock()?;
        let entries = self.entries()?;
        let mut lines = self.read_outcome_lines()?;
        let have: BTreeSet<i64> = lines.iter().filter(|line| text_of(line, "outcome") != "unbound").filter_map(|line| line["receipt"].as_i64()).collect();
        let mut added = 0;
        for entry in &entries {
            let kind = receipt_kind(&entry["receipt"]);
            if kind != "refuse" && !entry["i"].as_i64().is_some_and(|index| have.contains(&index)) {
                let fields = Self::bound_fields(entry, "session-end", "SessionEnd", &json!(""), no_outcome_of(kind), None)?;
                self.add_outcome(&mut lines, fields)?;
                added += 1;
            }
        }
        Ok(added)
    }

    /// Every outcome line of the run, as written.
    pub fn outcomes(&self) -> Result<Vec<Map<String, Value>>, RunError> {
        let _lock = self.lock()?;
        self.read_outcome_lines()
    }

    /// Receipt index to `ran` or `failed`, for each receipt with an outcome a hook or the runner reported.
    pub fn outcome_map(&self) -> Result<BTreeMap<i64, String>, RunError> {
        let _lock = self.lock()?;
        Ok(real_outcomes(&self.read_outcome_lines()?))
    }

    pub fn outcome_counts(&self) -> Result<Map<String, Value>, RunError> {
        let (entries, lines) = {
            let _lock = self.lock()?;
            (self.entries()?, self.read_outcome_lines()?)
        };
        Ok(outcome_counts(&entries, &lines))
    }

    /// Check every outcome line against the journal and return how many there are.
    pub fn verify_outcomes(&self) -> Result<usize, RunError> {
        let _lock = self.lock()?;
        let lines = self.read_outcome_lines()?;
        if lines.is_empty() {
            return Ok(0);
        }
        check_outcomes(&lines, &self.entries()?, &self.session)
    }
}
