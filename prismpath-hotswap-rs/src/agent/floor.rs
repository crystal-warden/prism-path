// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The action floor of a stream follower's home, asked first in every state (`prismpath/agent/decide.py`
//! `floor_decide`, `_floor_hook`, `floor_run`, the seals of a session's end, and `prismpath/onion/home.py`
//! `ask_home_floor`, with `prismpath/distribution/floor_ask.py`, `floor_match.py`, `floor_image.py` and
//! `floor_book.py` for the agent kind).
//!
//! The floor is an install set the PEP holds beside its ceiling. A hook call is read as the release reads it, with
//! the zone the call reaches named beside `zone_reach`, and the floor's `policy.core` decides it. The floor only
//! allows or escalates (AF2), by a rule it can name (AF8). An allow the release would not give is an override, and a
//! signed rate counts it. Past the rate the call escalates with `dist:floor-rate`. Every answer of the floor is a
//! receipt chained in the floor's own log, durable before anything is spent (SI11). A call the floor answers is also
//! a line of a run of its own, `floor-<session>`, under the floor's image, so each receipt replays under the set that
//! made it.
//!
//! ```text
//! ask               the answer of one core to one reading, with the rule that gave it
//! Book              the rate counts of AF8 and the open escalations of OP3, in both copies
//! ask_home_floor    the floor asked for a home, its receipt and its counts written
//! floor_hook        the whole PreToolUse step: read the call, ask the floor, answer and receipt it
//! end_of_session    the seals of a session's end: the floor's runs and the floor's receipts
//! ```
//!
//! A shell command is asked of the floor first, like every other call. When the answer lets it run on a platform that
//! has the sandbox, the step is `Step::Sandbox` and the hook rewrites the command to run under the per call sandbox
//! (`runs_in_sandbox`). What is left to the Python hook: the egress proxy's host question, the operator's answers, and
//! the local system log line of an unable rule.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::causes;
use prismpath_rs::reading::classify::classify;
use prismpath_rs::reading::disk::{DiskConfig, DiskReader};
use prismpath_rs::reading::hook::{hook_call, hook_reading, workspace_for};
use prismpath_rs::reading::posix::Bytes;
use prismpath_rs::reading::zone::{self, FixedInformationPoint, InformationPoint, ZoneSource};
use prismpath_rs::reading::{Config, Reading};
use serde_json::{json, Map, Value};

use super::answer::{self, pre_tool_use};
use super::follower::{self, ceiling_names, held_floor, install_dir, read_committed_release};
use super::home::agent_domain;
use super::hook::{verdict_value, Options, SandboxMode};
use super::evaluate::{zones_of_setting, ZoneSetting};
use super::search::{link_out_of, searched_directory};
use super::zones::{SharedInformationPoint, Terms};
use super::session::AgentFold;
use crate::core_image::{target_decision, Decision as CoreDecision, DecisionKind, Policy, Verdict};
use crate::dist::install::{AsName, Rate};
use crate::dist::ArtifactKind;
use crate::floor_log::{self, FloorLog};
use crate::host::atomic_write_private_bytes;
use crate::keys::{FileKey, Signer};
use crate::run_extras::Extras;
use crate::run_store::{Run, RunStore};

pub const ALLOW: &str = "allow";
pub const ESCALATE: &str = "escalate";
pub const ALLOWED: &str = "dist:floor-allowed";
pub const RATE: &str = "dist:floor-rate";
pub const UNABLE: &str = "dist:floor-unable";
const UNABLE_ZONE_UNKNOWN: &str = "zone_reach_unknown";
const UNABLE_SAVE_FAILED: &str = "save_failed";
const RATES_FORMAT: &str = "prismpath.dist-rates/1";
const MAX_OPEN: usize = 8;
const FLOOR_RUN: &str = "floor-";
const FLOOR_SPOOL: &str = "floor-answers.jsonl";
const FLOOR_UNABLE_SPOOL: &str = "floor-unable.jsonl";
const FLOOR_LOCK: &str = "floor.lock";
const FLOOR_RECEIPTS: &str = "floor-receipts.jsonl";
const SPOOL: &str = "recent.jsonl";
const SPOOL_KEEP: usize = 64;

// ------------------------------------------------------------------ the core's condition language

/// The constant a condition compares with: `["str", s]`, `["bool", b]` or `["num", n]` (`constant_value`).
fn constant_value(value: &Value) -> Option<Value> {
    let parts = value.as_array().filter(|parts| parts.len() == 2)?;
    match parts[0].as_str()? {
        "str" | "bool" => Some(parts[1].clone()),
        "num" => (parts[1].is_i64() || parts[1].is_u64()).then(|| parts[1].clone()),
        _ => None,
    }
}

/// The conjuncts of the whole rule: the operands of a top `and`, flattened.
fn rule_conjuncts(condition: &Value) -> Vec<Value> {
    match condition.as_array() {
        Some(parts) if parts.first().and_then(Value::as_str) == Some("and") => parts[1..].iter().flat_map(rule_conjuncts).collect(),
        _ => vec![condition.clone()],
    }
}

/// (field, value) of an equality test of one field against one constant, else None. A set, a range and a negation are
/// no equality (AF9).
fn conjunct_equality(conjunct: &Value) -> Option<(String, Value)> {
    let parts = conjunct.as_array().filter(|parts| parts.len() == 4 && parts[0] == "cmp" && parts[2] == "==")?;
    let value = constant_value(&parts[3])?;
    Some((parts[1].as_str()?.to_string(), value))
}

/// Every field a condition tests.
fn condition_fields(condition: &Value) -> Vec<String> {
    let Some(parts) = condition.as_array().filter(|parts| !parts.is_empty()) else { return Vec::new() };
    let tag = parts[0].as_str().unwrap_or("");
    match tag {
        "truthy" if parts.len() == 2 => parts[1].as_str().map(str::to_string).into_iter().collect(),
        "cmp" | "in" | "not in" if parts.len() >= 3 => {
            let mut out: Vec<String> = parts[1].as_str().map(str::to_string).into_iter().collect();
            let values: Vec<&Value> = if tag == "cmp" { parts[3..].iter().collect() } else { parts[2].as_array().map(|list| list.iter().collect()).unwrap_or_default() };
            for value in values {
                if let Some(pair) = value.as_array().filter(|pair| pair.first().and_then(Value::as_str) == Some("field")) {
                    if let Some(name) = pair.get(1).and_then(Value::as_str) {
                        out.push(name.to_string());
                    }
                }
            }
            out
        }
        "not" | "and" | "or" => parts[1..].iter().flat_map(condition_fields).collect(),
        _ => Vec::new(),
    }
}

/// The kind a rule's target names, `allow`, `refuse` or `escalate`.
fn rule_target(rule: &Value) -> Option<&'static str> {
    let target = rule.get("target").and_then(Value::as_str)?;
    target_decision(target).map(|(kind, _, _)| kind.name())
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
    }
}

/// A value equal to another of the same type, as `a == b and type(a) is type(b)` says it.
fn same_value(have: &Value, want: &Value) -> bool {
    std::mem::discriminant(have) == std::mem::discriminant(want) && have == want
}

fn plain_integer(value: &Value) -> Option<i64> {
    value.as_i64()
}

/// A core condition on `reading`, None where this reader cannot tell. Only the rule that answered is taken from it,
/// and the answer itself is the reference decision path's.
fn condition_holds(condition: &Value, reading: &Map<String, Value>) -> Option<bool> {
    let parts = condition.as_array().filter(|parts| !parts.is_empty())?;
    let tag = parts[0].as_str()?;
    match tag {
        "always" => Some(true),
        "never" => Some(false),
        "truthy" if parts.len() == 2 => reading.get(parts[1].as_str()?).map(truthy),
        "cmp" if parts.len() == 4 => {
            let value = constant_value(&parts[3])?;
            let have = reading.get(parts[1].as_str()?)?;
            let op = parts[2].as_str()?;
            if op == "==" || op == "!=" {
                return Some(same_value(have, &value) == (op == "=="));
            }
            let (have, value) = (plain_integer(have)?, plain_integer(&value)?);
            match op {
                "<" => Some(have < value),
                "<=" => Some(have <= value),
                ">" => Some(have > value),
                ">=" => Some(have >= value),
                _ => None,
            }
        }
        "in" | "not in" if parts.len() == 3 && parts[2].is_array() => {
            let have = reading.get(parts[1].as_str()?)?;
            let values: Vec<Option<Value>> = parts[2].as_array()?.iter().map(constant_value).collect();
            if values.iter().any(Option::is_none) {
                return None;
            }
            let inside = values.iter().flatten().any(|value| same_value(have, value));
            Some(inside == (tag == "in"))
        }
        "not" if parts.len() == 2 => condition_holds(&parts[1], reading).map(|inner| !inner),
        "and" | "or" => {
            let held: Vec<Option<bool>> = parts[1..].iter().map(|operand| condition_holds(operand, reading)).collect();
            if tag == "and" {
                if held.contains(&Some(false)) { Some(false) } else if held.contains(&None) { None } else { Some(true) }
            } else if held.contains(&Some(true)) {
                Some(true)
            } else if held.contains(&None) {
                None
            } else {
                Some(false)
            }
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ the answer of one core

/// What the floor says to one reading: `allow` or `escalate` by the rule that gave it, or silent (no outcome), with
/// the zone a floor rule overrode (AF1) and the unable reason when a matched rule could not answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub outcome: Option<&'static str>,
    pub cause: Option<String>,
    pub rule: Option<String>,
    pub zone: Option<String>,
    pub unable_reason: Option<&'static str>,
}

impl Answer {
    fn silent() -> Answer {
        Answer { outcome: None, cause: None, rule: None, zone: None, unable_reason: None }
    }

    fn of(kind: DecisionKind, cause: Option<String>, rule: Option<String>) -> Answer {
        Answer { outcome: Some(kind.name()), cause, rule, zone: None, unable_reason: None }
    }

    /// `Answer.document`: what the receipt holds of it as the `would` of another answer.
    fn document(&self, policy_sha256: Option<&str>) -> Value {
        match self.outcome {
            None => json!({"outcome": "none"}),
            Some(outcome) => json!({"cause": self.cause, "outcome": outcome, "policy_sha256": policy_sha256}),
        }
    }
}

fn rules_of(image: &[u8]) -> Option<Vec<Value>> {
    let bare = image.strip_suffix(b"\n").unwrap_or(image);
    match canon2::read(bare).ok()?.to_json() {
        Value::Object(mut members) => match members.remove("rules") {
            Some(Value::Array(rules)) => Some(rules),
            _ => None,
        },
        _ => None,
    }
}

/// The reference decision of a core policy on `reading`, and the rule that made it, the first whose condition holds.
/// The answer is the reference path's, and a rule this reader cannot find for it leaves the rule None.
fn ask_core(image: &[u8], reading: &Map<String, Value>, name: &str) -> (Answer, Option<Value>) {
    let Ok(policy) = Policy::new(image, agent_domain()) else { return (Answer::silent(), None) };
    let Ok(members) = reading.iter().map(|(key, value)| canon2::from_json(value).map(|doc| (key.clone(), doc))).collect::<Result<Vec<(String, Doc)>, _>>() else {
        return (Answer::silent(), None);
    };
    let Ok(raw) = policy.reading_bytes(&members) else { return (Answer::silent(), None) };
    let decision = policy.decide(&raw);
    let rules = rules_of(&policy.image).unwrap_or_default();
    for (index, rule) in rules.iter().enumerate() {
        match rule.get("when").and_then(|when| condition_holds(when, reading)) {
            None => break,
            Some(false) => continue,
            Some(true) => {
                let routed = match &decision.verdict {
                    Verdict::Route { target } => rule.get("target").and_then(Value::as_str) == Some(target.as_str()),
                    Verdict::Refuse(_) => false,
                };
                if rule_target(rule) == Some(decision.kind.name()) && (decision.kind == DecisionKind::Allow || routed) {
                    return (Answer::of(decision.kind, decision.cause.clone(), Some(format!("{name}:{index}"))), Some(rule.clone()));
                }
                break;
            }
        }
    }
    (Answer::of(decision.kind, decision.cause.clone(), None), None)
}

/// The first deciding core floor rule whose action field equality matched while it is unable to answer because the
/// reading's zone reach is unknown (`core_unable_rule`, the `protects_zones` branch).
fn unable_rule(image: &[u8], reading: &Map<String, Value>, name: &str) -> Option<String> {
    if reading.get("zone_reach").and_then(Value::as_str).unwrap_or("unknown") != "unknown" {
        return None;
    }
    let ignored = ["zone_reach", "zone_name"];
    for (index, rule) in rules_of(image)?.iter().enumerate() {
        if !matches!(rule_target(rule), Some(ALLOW | ESCALATE)) {
            continue;
        }
        let when = rule.get("when").cloned().unwrap_or(Value::Null);
        let conjuncts = rule_conjuncts(&when);
        let equal: BTreeMap<String, Value> = conjuncts.iter().filter_map(conjunct_equality).collect();
        let (Some(expected), Some(actual)) = (equal.get("tool"), reading.get("tool")) else { continue };
        if !same_value(actual, expected) {
            continue;
        }
        let holds = conjuncts.iter().filter(|conjunct| !condition_fields(conjunct).iter().any(|field| ignored.contains(&field.as_str()))).all(|conjunct| condition_holds(conjunct, reading) == Some(true));
        if holds {
            return Some(format!("{name}:{index}"));
        }
    }
    None
}

/// `floor_ask.ask` for the agent kind and a hook request, `{"reading": reading}`. With `floor` the set is an action
/// floor and only its narrow reading counts: a rule that answers a call reaching a protected zone tests `zone_reach`
/// for `protected` and `zone_name` for that one name, which no ceiling name is, and is silent otherwise and whenever
/// `zone_reach` is `unknown` (AF1). A rule that allows a `connect` is silent here, since only the egress proxy names
/// the host (AF9).
pub fn ask(image: Option<&[u8]>, request: &Map<String, Value>, floor: bool, ceiling: &[String]) -> Answer {
    let mut reading = request.clone();
    let Some(image) = image else { return Answer::silent() };
    let declared: Vec<String> = Policy::new(image, agent_domain()).map(|policy| policy.fields).unwrap_or_default();
    for (name, value) in [("zone_contract", "unknown"), ("zone_hold", "linked")] {
        if !reading.contains_key(name) && declared.iter().any(|field| field == name) {
            reading.insert(name.to_string(), json!(value));
        }
    }
    let (answer, rule) = ask_core(image, &reading, "policy.core");
    if !floor {
        return answer;
    }
    if !matches!(answer.outcome, Some(ALLOW | ESCALATE)) {
        return match unable_rule(image, &reading, "policy.core") {
            Some(key) => Answer { outcome: None, cause: Some(UNABLE.to_string()), rule: Some(key), zone: None, unable_reason: Some(UNABLE_ZONE_UNKNOWN) },
            None => answer,
        };
    }
    let Some(rule) = rule else { return Answer::silent() };
    let when = rule.get("when").cloned().unwrap_or(Value::Null);
    let equal: BTreeMap<String, Value> = rule_conjuncts(&when).iter().filter_map(conjunct_equality).collect();
    let reach = reading.get("zone_reach").and_then(Value::as_str).unwrap_or("unknown").to_string();
    let mut zone = None;
    if reach == "unknown" {
        return Answer { outcome: None, cause: Some(UNABLE.to_string()), rule: answer.rule, zone: None, unable_reason: Some(UNABLE_ZONE_UNKNOWN) };
    }
    if reach == "protected" {
        let named = equal.get("zone_name").and_then(Value::as_str).filter(|name| !name.is_empty()).map(str::to_string);
        let reached = reading.get("zone_name").and_then(Value::as_str);
        match named {
            Some(name) if equal.get("zone_reach").and_then(Value::as_str) == Some("protected") && reached == Some(name.as_str()) && !ceiling.contains(&name) => zone = Some(name),
            _ => return Answer::silent(),
        }
    }
    if equal.get("tool").and_then(Value::as_str) == Some("connect") {
        return Answer::silent();
    }
    Answer { zone, ..answer }
}

// ------------------------------------------------------------------ AF8, OP3: the rate counts

fn int_pair(value: &Value) -> Option<[i64; 2]> {
    let items = value.as_array().filter(|items| items.len() == 2)?;
    Some([items[0].as_i64()?, items[1].as_i64()?])
}

/// The durable rate counts of floor overrides and the open escalations an operator may answer, kept beside the
/// install record in both copies (IS10, AF8). `rules` maps a floor rule to [window start, overrides counted in it].
#[derive(Debug, Clone)]
pub struct Book {
    paths: [String; 2],
    rules: BTreeMap<String, [i64; 2]>,
    answers: [i64; 2],
    open: Vec<Map<String, Value>>,
    /// No copy reads, so every window starts spent (SI11, AF8).
    lost: bool,
}

impl Book {
    /// The book from the first copy that reads, else a lost one.
    pub fn load(paths: [String; 2]) -> Book {
        for path in &paths {
            let Ok(raw) = std::fs::read(path) else { continue };
            let Ok(Value::Object(doc)) = canon2::read(&raw).map(|doc| doc.to_json()) else { continue };
            if doc.get("format").and_then(Value::as_str) != Some(RATES_FORMAT) {
                continue;
            }
            let rules: Option<BTreeMap<String, [i64; 2]>> = doc.get("rules").and_then(Value::as_object).and_then(|members| members.iter().map(|(key, value)| int_pair(value).map(|pair| (key.clone(), pair))).collect());
            let answers = doc.get("answers").and_then(int_pair);
            let open: Option<Vec<Map<String, Value>>> = doc.get("open").and_then(Value::as_array).and_then(|items| items.iter().map(|item| item.as_object().cloned()).collect());
            if let (Some(rules), Some(answers), Some(open)) = (rules, answers, open) {
                return Book { paths, rules, answers, open, lost: false };
            }
        }
        Book { paths, rules: BTreeMap::new(), answers: [0, 0], open: Vec::new(), lost: true }
    }

    fn save(&self) -> std::io::Result<()> {
        let doc = json!({"encoding": "canon/2", "format": RATES_FORMAT, "answers": self.answers, "open": self.open, "rules": self.rules});
        let raw = canon2::write_json(&doc).map_err(|failure| std::io::Error::other(failure.rule().to_string()))?;
        for path in &self.paths {
            atomic_write_private_bytes(path, &raw).map_err(|failure| std::io::Error::other(failure.to_string()))?;
        }
        Ok(())
    }

    /// A fixed window of the PEP's own time: a new one starts once `window` seconds passed since the start. A time
    /// before the start, a clock set back, keeps the window and its count, so it never grants a fresh allowance.
    fn window(slot: [i64; 2], rate: Rate, now: i64) -> [i64; 2] {
        let [start, count] = slot;
        if count == 0 || now >= start + rate.window { [now, 0] } else { [start, count] }
    }

    /// AF8: count one override of `rule` under `rate` in memory, and answer (window start, count after it), or None
    /// when the rate is spent. A lost book starts each window spent at `now` (SI11). `save` makes it durable, which
    /// the floor does after its receipt is.
    fn count(&mut self, rule: &str, rate: Rate, now: i64) -> Option<(i64, i64)> {
        if self.lost && !self.rules.contains_key(rule) {
            self.rules.insert(rule.to_string(), [now, rate.allows]);
        }
        let [start, count] = Book::window(self.rules.get(rule).copied().unwrap_or([0, 0]), rate, now);
        if count >= rate.allows {
            return None;
        }
        self.rules.insert(rule.to_string(), [start, count + 1]);
        Some((start, count + 1))
    }

    /// Record an open floor escalation, dropping the oldest beyond the bound.
    fn escalated(&mut self, receipt_sha256: &str, policy_sha256: &str, now: i64, rule: Option<&str>) -> std::io::Result<()> {
        let mut entry = Map::new();
        entry.insert("answered".to_string(), json!(false));
        entry.insert("at".to_string(), json!(now));
        entry.insert("policy_sha256".to_string(), json!(policy_sha256));
        entry.insert("receipt".to_string(), json!(receipt_sha256));
        if let Some(rule) = rule {
            entry.insert("rule".to_string(), json!(rule));
        }
        let unanswered: Vec<Map<String, Value>> = self.open.iter().filter(|one| one.get("answered") != Some(&json!(true))).cloned().collect();
        let keep = unanswered.len().saturating_sub(MAX_OPEN - 1);
        self.open = unanswered[keep..].to_vec();
        self.open.push(entry);
        self.save()
    }
}

// ------------------------------------------------------------------ asking the floor of a home

/// What an unable floor tells the requester: the cause, the reason and the purpose of the rule, nothing more
/// (`requester_notice`).
#[derive(Debug, Clone, PartialEq)]
pub struct Notice(pub Map<String, Value>);

impl Notice {
    fn new(reason: &str, purpose: Option<&str>) -> Notice {
        let mut members = Map::new();
        members.insert("cause".to_string(), json!(UNABLE));
        members.insert("reason".to_string(), json!(reason));
        if let Some(purpose) = purpose {
            members.insert("purpose".to_string(), json!(purpose));
        }
        Notice(members)
    }

    /// The words appended to a refusal or a question: only the purpose and the reason.
    fn sentence(&self) -> String {
        let reason = self.0.get("reason").and_then(Value::as_str).unwrap_or("unknown");
        match self.0.get("purpose").and_then(Value::as_str) {
            Some(purpose) => format!(" Action floor unable (purpose: {purpose}, reason: {reason})."),
            None => format!(" Action floor unable (reason: {reason})."),
        }
    }
}

/// `_annotate_floor_unable`: the unable notice appended to a refusal or a question the release gave, naming only the
/// purpose and the reason. Any other answer is left as it is.
pub fn annotate(answer: String, notice: Option<&Notice>) -> String {
    let Some(notice) = notice else { return answer };
    let asks = answer.contains("\"permissionDecision\": \"deny\"") || answer.contains("\"permissionDecision\": \"ask\"");
    let Some(head) = answer.strip_suffix("\"}}").filter(|_| asks && answer.contains("\"permissionDecisionReason\": ")) else { return answer };
    let escaped = answer::json_string(&notice.sentence());
    format!("{head}{}\"}}}}", &escaped[1..escaped.len() - 1])
}

/// What went wrong asking the floor, with the unable notice a failed save carries.
#[derive(Debug, Clone)]
pub struct FloorFailure {
    pub message: String,
    pub notice: Option<Notice>,
}

fn failure(message: impl Into<String>) -> FloorFailure {
    FloorFailure { message: message.into(), notice: None }
}

/// Python's text of an `OSError`: `[Errno 28] No space left on device`.
fn os_text(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => {
            let text = error.to_string();
            let words = text.split(" (os error").next().unwrap_or(&text);
            format!("[Errno {code}] {words}")
        }
        None => error.to_string(),
    }
}

/// The floor's own answer to a call, as `ask_home_floor` gives it.
#[derive(Debug, Clone)]
pub struct Asked {
    pub decision: String,
    pub cause: String,
    pub receipt_sha256: String,
}

/// What asking the floor of a home came to.
#[derive(Debug, Clone)]
pub enum Floor {
    /// The floor is silent: it holds no answer for this call.
    Silent,
    /// A matched rule could not answer.
    Unable(Notice),
    Answered(Asked),
}

/// Log an unable matched rule locally and spool it for the PEP's state record (`record_floor_unable`). The local
/// system log line is the Python hook's.
fn record_unable(home: &Path, rule: Option<&str>, reason: &str, purpose: Option<&str>, now: i64) -> Notice {
    let entry = json!({"rule": rule.unwrap_or(""), "reason": reason, "purpose": purpose, "time": now});
    let directory = install_dir(home);
    let _ = std::fs::create_dir_all(&directory);
    if let Ok(line) = canon2::write_json(&entry) {
        let _ = append_line(&directory.join(FLOOR_UNABLE_SPOOL), &line);
    }
    Notice::new(reason, purpose)
}

fn append_line(path: &Path, line: &[u8]) -> std::io::Result<()> {
    let mut handle = std::fs::OpenOptions::new().append(true).create(true).open(path)?;
    handle.write_all(&[line, b"\n"].concat())?;
    handle.flush()?;
    handle.sync_all()
}

fn floor_receipts(home: &Path) -> FloorLog {
    FloorLog::new(install_dir(home).join(FLOOR_RECEIPTS))
}

/// The lock the floor holds while it counts and writes, `flock` on `dist/install/floor.lock` (SI11).
fn lock_floor(home: &Path) -> Result<crate::run_store::Lock, FloorFailure> {
    let directory = install_dir(home);
    std::fs::create_dir_all(&directory).map_err(|error| failure(os_text(&error)))?;
    crate::run_store::Lock::take(&directory.join(FLOOR_LOCK)).map_err(|error| failure(error.to_string()))
}

/// `ask_home_floor` for a hook request: ask the home's action floor before the release in every state. The floor's
/// receipt is durable before a count is saved or a spool line is written, and a save that fails voids the receipt and
/// reports the floor unable.
pub fn ask_home_floor(home: &Path, reading: &Map<String, Value>, now: i64, session: &str, tool: Option<&str>) -> Result<Floor, FloorFailure> {
    let (held, installed) = held_floor(home);
    let Some(held) = held else { return Ok(Floor::Silent) };
    let names = ceiling_names(&installed).map_err(|refused| failure(refused.0))?;
    let image = held.bodies.get(&AsName::Artifact(ArtifactKind::PolicyCore)).map(Vec::as_slice);
    let answer = ask(image, reading, true, &names);
    let rule = answer.rule.clone();
    let purpose = rule.as_deref().and_then(|rule| held.purpose(rule)).map(str::to_string);
    if !matches!(answer.outcome, Some(ALLOW | ESCALATE)) {
        return Ok(match answer.unable_reason {
            Some(reason) => Floor::Unable(record_unable(home, rule.as_deref(), reason, purpose.as_deref(), now)),
            None => Floor::Silent,
        });
    }
    let (would, would_policy) = match read_committed_release(home, now) {
        Ok(committed) => {
            let core = committed.release.bodies.get(&ArtifactKind::PolicyCore).map(Vec::as_slice);
            (ask(core, reading, false, &[]), Some(committed.release.policy_sha256.as_str().to_string()))
        }
        Err(_) => (Answer::silent(), None),
    };
    let overriding = would.outcome != Some(ALLOW);
    let _lock = lock_floor(home)?;
    let mut book = Book::load(installed.paths("rates.json"));
    let (mut outcome, mut cause, mut counted) = (answer.outcome.unwrap_or(ALLOW), answer.cause.clone(), None);
    if outcome == ALLOW && overriding {
        if let (Some(_), Some(rate)) = (rule.as_deref(), held.rate()) {
            counted = book.count(rule.as_deref().unwrap_or(""), rate, now);
            if counted.is_none() {
                // an agent floor escalates, so a spent rate asks the person (AF8)
                (outcome, cause) = (ESCALATE, Some(RATE.to_string()));
            }
        }
    }
    if outcome == ALLOW {
        cause = Some(ALLOWED.to_string());
    }
    let policy_sha256 = held.policy_sha256().as_str().to_string();
    let mut receipt = Map::new();
    receipt.insert("basis".to_string(), json!("floor"));
    receipt.insert("cause".to_string(), json!(cause));
    receipt.insert("outcome".to_string(), json!(outcome));
    receipt.insert("policy_sha256".to_string(), json!(policy_sha256));
    receipt.insert("would".to_string(), would.document(would_policy.as_deref()));
    receipt.insert("zone".to_string(), json!(answer.zone));
    receipt.insert("time".to_string(), json!(now));
    receipt.insert("session".to_string(), json!(session));
    receipt.insert("tool".to_string(), json!(tool));
    receipt.insert("rule".to_string(), json!(rule));
    receipt.insert("host".to_string(), Value::Null);
    if let Some(purpose) = &purpose {
        receipt.insert("purpose".to_string(), json!(purpose));
    }
    if let Some((window, count)) = counted {
        receipt.insert("window".to_string(), json!(window));
        receipt.insert("count".to_string(), json!(count));
    }
    let log = floor_receipts(home);
    let (_data, digest) = log.append(&receipt, &floor_log::receipt).map_err(|error| failure(error.to_string()))?;
    let saved = (|| -> std::io::Result<()> {
        if counted.is_some() {
            book.save()?;
        }
        if outcome == ESCALATE {
            book.escalated(&digest, &policy_sha256, now, rule.as_deref())?;
        }
        append_line(&install_dir(home).join(FLOOR_SPOOL), &canon2::write_json(&json!({"override": overriding})).map_err(|error| std::io::Error::other(error.rule().to_string()))?)
    })();
    if let Err(error) = saved {
        let notice = record_unable(home, rule.as_deref(), UNABLE_SAVE_FAILED, purpose.as_deref(), now);
        let voided = json!({"basis": "floor", "outcome": "refuse", "void": digest, "time": now, "session": session});
        let _ = log.append(voided.as_object().expect("a receipt is an object"), &floor_log::receipt);
        return Err(FloorFailure { message: os_text(&error), notice: Some(notice) });
    }
    Ok(Floor::Answered(Asked { decision: outcome.to_string(), cause: cause.unwrap_or_default(), receipt_sha256: digest }))
}

// ------------------------------------------------------------------ the hook's step

/// The `policy.core` of the action floor the home's PEP holds, or None (`dist_kind.floor_image`).
pub fn floor_image(home: &Path) -> Option<Vec<u8>> {
    if !follower::follows(home) {
        return None;
    }
    let (held, _installed) = held_floor(home);
    held?.bodies.get(&AsName::Artifact(ArtifactKind::PolicyCore)).cloned()
}

fn bytes_of(path: &str) -> Bytes {
    path.as_bytes().to_vec()
}

/// The walk of a Grep or Glob below its directory (`claude_code.decided_reading`), as the release's own reading does it.
fn searched_reading(input: &Value, call: &Value, workspace: &str, reading: Reading, config: &Config, reader: &mut DiskReader) -> Reading {
    let searching = matches!(input.get("tool_name").and_then(Value::as_str), Some("Grep" | "Glob"));
    if reading.tool != "list_dir" || !searching {
        return reading;
    }
    let Some(listed) = call.pointer("/args/path").and_then(Value::as_str) else { return reading };
    if listed.starts_with('~') {
        return reading;
    }
    let walk = link_out_of(&searched_directory(listed), workspace);
    if !walk.finished {
        return Reading::unknown();
    }
    match walk.link {
        Some(link) => classify(&json!({"tool": "list_dir", "args": {"path": link}}), config, reader),
        None => reading,
    }
}

fn source_of<'a>(fixed: &'a mut Option<FixedInformationPoint>, shared: &'a mut Option<SharedInformationPoint>) -> ZoneSource<'a> {
    match (fixed.as_mut(), shared.as_mut()) {
        (Some(information_point), _) => ZoneSource::InformationPoint(information_point as &mut dyn InformationPoint),
        (None, Some(information_point)) => ZoneSource::InformationPoint(information_point as &mut dyn InformationPoint),
        (None, None) => ZoneSource::NoneDeclared,
    }
}

/// The call read as the release reads it, with `zone_reach` and the one zone name the call reaches beside it
/// (`classifier.zone_of`), which the floor's rules test (AF1).
fn floor_reading(input: &Value, home: &Path, options: &Options, image: Option<&[u8]>, release_decides: bool) -> Result<Map<String, Value>, FloorFailure> {
    let environment = &options.environment;
    let workspace = workspace_for(input, environment.project_dir.as_deref(), &environment.working_directory);
    let config = DiskConfig::for_workspace(&bytes_of(&workspace), &bytes_of(&environment.user_home()), Some(&bytes_of(&home.to_string_lossy())), &options.hook_code);
    // the release's own zone reading (`ZoneSetting::FromHomeWith` and the zone file), so one code path reads zones; when no
    // release decides, no zone can be read and every path reads unknown
    let mut fixed = match (&options.zone_setting(), release_decides) {
        (_, false) => Some(FixedInformationPoint::answering("unknown")),
        (ZoneSetting::Fixed(answer), true) => Some(FixedInformationPoint::answering(answer)),
        _ => None,
    };
    let mut shared = match (image, release_decides) {
        (Some(image), true) => zones_of_setting(&options.zone_setting(), home, image, &workspace, &Terms::default()),
        _ => None,
    };
    let mut reader = DiskReader::new(config, source_of(&mut fixed, &mut shared));
    let hooked = hook_call(input, environment.project_dir.as_deref(), &environment.working_directory, &mut reader);
    let classifier_config = Config { allowed_remotes: Vec::new(), allowed_hosts: Vec::new(), zones: reader.zones() };
    let read = hook_reading(input, &hooked, &classifier_config, &mut reader);
    let read = searched_reading(input, &hooked.call, &hooked.workspace, read, &classifier_config, &mut reader);
    drop(reader);
    let mut source = source_of(&mut fixed, &mut shared);
    let (reach, name) = zone::zone_of(&hooked.call, &read, &mut source);
    let Value::Object(mut reading) = read.to_value() else { return Err(failure("a reading is not an object")) };
    reading.insert("zone_reach".to_string(), json!(reach));
    reading.insert("zone_name".to_string(), json!(name));
    Ok(reading)
}

/// What the PreToolUse step of a home that follows a stream comes to.
pub enum Step {
    /// The floor answered: the hook's answer, which is the floor's.
    Answered(String),
    /// The call would run in the per call sandbox, which this program cannot build from the release and the floor
    /// together: the hook refuses it with the sandbox cause, and the string says why.
    Sandbox(String),
    /// The floor did not answer, so the release decides, and the notice names an unable rule when there is one.
    Release(Option<Notice>),
}

fn floor_decision(policy: &Policy, reading: &Map<String, Value>) -> Result<(CoreDecision, Vec<u8>), FloorFailure> {
    let members = reading.iter().map(|(key, value)| canon2::from_json(value).map(|doc| (key.clone(), doc))).collect::<Result<Vec<(String, Doc)>, _>>().map_err(|error| failure(error.to_string()))?;
    let raw = policy.reading_bytes(&members).map_err(failure)?;
    let decision = policy.decide(&raw);
    Ok((decision, raw))
}

/// `floor_session_of`: the floor run of `session` under `image`. A floor replaced in the middle of a session answers in
/// a run of its own, named by the new floor's image hash, so the floor answers in every state (AF1).
fn floor_session_of(store: &RunStore, session: &str, image: &[u8]) -> String {
    let name = format!("{FLOOR_RUN}{session}");
    let Ok(held) = store.get(&name) else { return name };
    match std::fs::read(held.dir().join(crate::run_store::IMAGE)) {
        Ok(kept) if kept == image => name,
        Ok(_) => format!("{name}-{}", &crate::sha256_hex(image)[..16]),
        Err(_) => name,
    }
}

fn reason_of(kind: DecisionKind, cause: &str, code: Option<i64>, receipt: &str) -> String {
    let named = code.map_or_else(|| cause.to_string(), |code| format!("{code} {cause}"));
    match kind {
        DecisionKind::Allow => pre_tool_use("allow", None),
        DecisionKind::Refuse => pre_tool_use("deny", Some(&format!("PrismPath refused this call: cause {named}. It was not run. Receipt {receipt}."))),
        DecisionKind::Escalate => pre_tool_use("ask", Some(&format!("PrismPath asks you to decide this call: cause {named}. Receipt {receipt}."))),
    }
}

fn as_decision(decision: &CoreDecision) -> crate::governor::Decision {
    crate::governor::Decision { kind: decision.kind.name().to_string(), cause: decision.cause.clone(), cause_code: decision.cause_code, verdict: verdict_value(&decision.verdict) }
}

/// Why a shell command of a home that follows a stream is refused where the per call sandbox would confine it.
pub const SANDBOX_REASON: &str = "the per call sandbox of a home that follows a stream is built from the release and the action floor together, which the Rust hook cannot build; decide with the Python hook";

/// Whether an answer of allow, or a question the person approves, would run the shell command in the per call sandbox.
pub fn runs_in_sandbox(data: &Map<String, Value>, decision: &CoreDecision, options: &Options) -> bool {
    let has_command = data.get("tool_input").and_then(Value::as_object).is_some_and(|input| input.get("command").is_some_and(Value::is_string));
    let runs = decision.kind == DecisionKind::Allow || (decision.kind == DecisionKind::Escalate && has_command);
    runs && data.get("tool_name").and_then(Value::as_str) == Some("Bash") && options.sandbox == SandboxMode::Platform && cfg!(target_os = "linux")
}

/// `_floor_hook`: ask the home's action floor first in every state. When the floor answers, its decision is the
/// answer, written as a receipt of the floor's own run. When it is unable or silent the release still decides, and the
/// notice names only the purpose and the reason.
pub fn floor_hook(home: &Path, data: &Map<String, Value>, session: &str, options: &Options, now: i64) -> Result<Step, FloorFailure> {
    let in_force = follower::load_distributed(home, now).ok().map(|(policy, _committed)| policy);
    let input = Value::Object(data.clone());
    let reading = floor_reading(&input, home, options, in_force.as_ref().map(|policy| policy.image.as_slice()), in_force.is_some())?;
    let tool = reading.get("tool").and_then(Value::as_str).map(str::to_string);
    let asked = ask_home_floor(home, &reading, now, session, tool.as_deref())?;
    let asked = match asked {
        Floor::Silent => return Ok(Step::Release(None)),
        Floor::Unable(notice) => return Ok(Step::Release(Some(notice))),
        Floor::Answered(asked) => asked,
    };
    let image = floor_image(home).ok_or_else(|| failure("the home holds no action floor"))?;
    let policy = Policy::new(&image, agent_domain()).map_err(|error| failure(error.to_string()))?;
    let (mut decision, raw) = floor_decision(&policy, &reading)?;
    if decision.kind.name() != asked.decision {
        // past the signed rate the floor escalates with dist:floor-rate (AF8); its receipt is the floor's own
        let code = causes::code(&asked.cause).map(i64::from);
        decision = CoreDecision {
            kind: DecisionKind::Escalate,
            cause: Some(asked.cause.clone()),
            cause_code: code,
            verdict: Verdict::refuse(&asked.cause, None, None),
        };
    }
    if runs_in_sandbox(data, &decision, options) {
        return Ok(Step::Sandbox(SANDBOX_REASON.to_string()));
    }
    if asked.cause == RATE {
        let receipt = format!("floor receipt {}", asked.receipt_sha256);
        return Ok(Step::Answered(reason_of(decision.kind, decision.cause.as_deref().unwrap_or("None"), decision.cause_code, &receipt)));
    }
    let store = RunStore::new(home.join(super::home::RUNS_DIR), Some(AgentFold::shared()));
    let run_name = floor_session_of(&store, session, &image);
    let run: Run = store.open(&run_name, &image).map_err(|error| failure(error.to_string()))?.with_decider(&options.decider);
    let extras = Extras { tool_use_id: data.get("tool_use_id").and_then(Value::as_str).map(str::to_string), uncovered: options.uncovered.clone(), ..Extras::default() };
    let governed = as_decision(&decision);
    let index = run.append(&raw, &governed.verdict, &options.decider, &extras, None).map_err(|error| failure(error.to_string()))?;
    let receipt = answer::receipt_id(run.session(), index);
    Ok(Step::Answered(reason_of(decision.kind, decision.cause.as_deref().unwrap_or("None"), decision.cause_code, &receipt)))
}

// ------------------------------------------------------------------ the heartbeat's spool

/// `note`: a decider of a stream home hands the reading it decided to the PEP's ring for the next state record (H5).
/// The spool keeps the last 64, and a reading that cannot be written is dropped: the decision stands.
pub fn note(home: &Path, reading: &Map<String, Value>) {
    let path = follower::dist_dir(home).join(SPOOL);
    let Ok(line) = canon2::write_json(&Value::Object(reading.clone())) else { return };
    if append_line_unsynced(&path, &line).is_err() {
        return;
    }
    if std::fs::metadata(&path).is_ok_and(|status| status.len() > 64 * 1024) {
        let Ok(raw) = std::fs::read(&path) else { return };
        let lines: Vec<&[u8]> = raw.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).collect();
        let keep = lines.len().saturating_sub(SPOOL_KEEP);
        let kept: Vec<u8> = lines[keep..].iter().flat_map(|line| [*line, b"\n"].concat()).collect();
        let _ = atomic_write_private_bytes(&path.to_string_lossy(), &kept);
    }
}

fn append_line_unsynced(path: &Path, line: &[u8]) -> std::io::Result<()> {
    let mut handle = std::fs::OpenOptions::new().append(true).create(true).open(path)?;
    handle.write_all(&[line, b"\n"].concat())
}

// ------------------------------------------------------------------ the seals of a session's end

/// SI10: every floor answered run of `session`, sealed with the floor's install statement as its attestation. A run
/// whose floor the home no longer holds stays open, and `prismpath agent verify` says so.
pub fn seal_floor_runs(store: &RunStore, home: &Path, session: &str, options: &Options) {
    let prefix = format!("{FLOOR_RUN}{session}");
    for run in store.runs() {
        let Some(name) = run.dir().file_name().map(|name| name.to_string_lossy().into_owned()) else { continue };
        if name == prefix || name.starts_with(&format!("{prefix}-")) {
            let _ = run.seal(home, None, &options.decider, &super::hook::AgentImage);
        }
    }
}

/// SI11: the action floor's receipt chain sealed by the home's instance key at the end of a session.
pub fn seal_floor_receipts(home: &Path) -> Result<(), FloorFailure> {
    let key = home.join("instance.key");
    if !key.is_file() {
        return Ok(());
    }
    let (held, _installed) = held_floor(home);
    let signer = FileKey::load(&key).map_err(|error| failure(error.to_string()))?;
    let policy = held.map(|set| set.doc.policy_sha256.as_str().to_string());
    floor_receipts(home).seal(&signer as &dyn Signer, policy.as_deref()).map_err(|error| failure(error.to_string()))?;
    Ok(())
}
