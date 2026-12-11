// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The operator's read side of the receipts, the Rust twin of `prismpath/trail.py`. It summarises an append only
//! audit log over a window in cause code terms, says whether the log's Merkle root still verifies, and reports the
//! signing of the root statements beside it through `AuditLog::verify_statements`. One receipt can be checked on its
//! own, and a receipt bundle can be checked with no log.
//!
//! Left out on purpose: the command line parser, and the anchor step of `--verify-bundle`, which runs the external
//! `ots` program and needs Bitcoin block data (DIVERGENCES.md).

use crate::audit_log::{AuditError, AuditLog, AuditOptions};
use crate::pyval::{head as first_characters, py_str};
use crate::root_statement::{verify_receipt_bundle, FATAL_FINDINGS, INVALID, SIGNED_UNPINNED, UNSIGNED};
use prismpath_rs::causes;
use serde_json::{json, Map, Value};
use std::fmt;
use std::path::Path;

/// What a trail cannot report.
#[derive(Debug)]
pub enum TrailError {
    /// The log or its statements could not be read, or a statement is shaped so the reference raises on it.
    Audit(AuditError),
    /// A `since` bound, an event or a bundle that the reference raises on.
    Invalid(String),
}

impl fmt::Display for TrailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrailError::Audit(error) => write!(formatter, "{error}"),
            TrailError::Invalid(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for TrailError {}

impl From<AuditError> for TrailError {
    fn from(error: AuditError) -> Self {
        TrailError::Audit(error)
    }
}

fn invalid(reason: impl Into<String>) -> TrailError {
    TrailError::Invalid(reason.into())
}

/// What `run` is asked, the keyword arguments of `trail.run`.
#[derive(Default)]
pub struct TrailOptions<'a> {
    /// An ISO 8601 lower bound on event time, UTC when it names no zone.
    pub since: Option<&'a str>,
    /// Only the most recent N events (a negative number drops that many from the front, as a Python slice does).
    pub last: Option<i64>,
    /// The deployment's instance public keys, raw. With none, each statement is checked under the key it carries.
    pub pinned: &'a [Vec<u8>],
    /// The statements file, when not beside the log.
    pub statements_path: Option<&'a Path>,
    /// One receipt to check on its own.
    pub receipt: Option<usize>,
}

/// A tally in the order each name was first seen, which is the order Python's `Counter` keeps and a stable sort by
/// count breaks ties with.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tally(Vec<(String, u64)>);

impl Tally {
    fn add(&mut self, name: String) {
        match self.0.iter_mut().find(|(seen, _)| *seen == name) {
            Some((_, count)) => *count += 1,
            None => self.0.push((name, 1)),
        }
    }

    pub fn entries(&self) -> &[(String, u64)] {
        &self.0
    }

    fn by_count(&self) -> Vec<(String, u64)> {
        let mut sorted = self.0.clone();
        sorted.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        sorted
    }

    fn by_name(&self) -> Vec<(String, u64)> {
        let mut sorted = self.0.clone();
        sorted.sort();
        sorted
    }

    fn to_json(&self) -> Value {
        Value::Object(self.0.iter().map(|(name, count)| (name.clone(), json!(count))).collect())
    }
}

/// `summarise` of the events in a window.
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub events: usize,
    pub decisions: usize,
    pub first: Option<f64>,
    pub last: Option<f64>,
    pub by_action: Tally,
    pub outcomes: Tally,
    pub causes: Tally,
    pub rules: Tally,
    pub swaps: Vec<String>,
}

/// The report `trail.run` returns, with the order of its tallies kept for `render`.
#[derive(Debug, Clone, PartialEq)]
pub struct TrailReport {
    pub summary: Summary,
    pub path: String,
    pub total_events: usize,
    pub merkle_root: String,
    pub verifies: bool,
    /// The signing report of `AuditLog::verify_statements` with `statements_path`.
    pub signing: Value,
    /// The one receipt asked for, when one was.
    pub receipt: Option<Value>,
}

impl TrailReport {
    /// The dictionary `trail.run` returns, as the `--json` flag prints it.
    pub fn to_json(&self) -> Value {
        let summary = &self.summary;
        let mut report = json!({
            "events": summary.events, "decisions": summary.decisions,
            "window": {"first": summary.first, "last": summary.last},
            "by_action": summary.by_action.to_json(), "outcomes": summary.outcomes.to_json(),
            "causes": summary.causes.to_json(), "rules": summary.rules.to_json(), "swaps": summary.swaps,
            "log": {"path": self.path, "total_events": self.total_events, "merkle_root": self.merkle_root, "verifies": self.verifies},
            "signing": self.signing,
        });
        if let Some(receipt) = &self.receipt {
            report["receipt"] = receipt.clone();
        }
        report
    }

    /// Whether `prismpath trail` exits 0: the root verifies, the signing is not invalid, and a receipt asked for does.
    pub fn ok(&self) -> bool {
        self.verifies && self.signing["status"] != INVALID && self.receipt.as_ref().is_none_or(|receipt| receipt["ok"] == json!(true))
    }
}

/// An event's time in seconds, for display and filtering only: its `ts_us` over a million, or 0.0 for an event that
/// has none (`audit_log.event_seconds`). A boolean is not a time.
fn event_seconds(event: &Value) -> f64 {
    event.get("ts_us").and_then(Value::as_i64).map_or(0.0, |microseconds| microseconds as f64 / 1_000_000.0)
}

/// Python truthiness of a JSON value.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|float| float != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(members)) => !members.is_empty(),
        Some(Value::Bool(true)) => true,
    }
}

/// `(ev.get("data") or {})`: the data of an event when it has some. A list or text in its place is read as empty.
fn data_of(event: &Value) -> Map<String, Value> {
    event.get("data").and_then(Value::as_object).cloned().unwrap_or_default()
}

fn action_of(event: &Value) -> String {
    event.get("action").map_or_else(|| "?".to_string(), |value| py_str(Some(value)))
}

/// `int(code)` for the values a cause field can hold.
fn cause_number(code: &Value) -> Result<i64, TrailError> {
    match code {
        Value::Number(number) => number.as_i64().ok_or_else(|| invalid(format!("cause {code} is not an integer"))),
        Value::Bool(flag) => Ok(i64::from(*flag)),
        Value::String(text) => text.trim().parse::<i64>().map_err(|_| invalid(format!("invalid literal for int() with base 10: {text:?}"))),
        other => Err(invalid(format!("int() cannot read the cause {other}"))),
    }
}

fn cause_label(code: Option<&Value>) -> Result<String, TrailError> {
    let Some(code) = code.filter(|code| !code.is_null()) else { return Ok("unrecorded".to_string()) };
    let number = cause_number(code)?;
    if number == 0 {
        return Ok("0 clean".to_string()); // 0 is the clean decision, outside the registry's refusal bands
    }
    let name = u8::try_from(number).ok().and_then(causes::name).unwrap_or("unregistered");
    Ok(format!("{} {name}", py_str(Some(code))))
}

/// The date and time of whole seconds since the epoch in UTC, as `isoformat(timespec="seconds")` spells an aware
/// datetime.
fn iso_seconds(seconds: i64) -> Result<String, TrailError> {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return Err(invalid("year is out of range"));
    }
    Ok(format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00", rest / 3600, rest % 3600 / 60, rest % 60))
}

/// The proleptic Gregorian date of a day count from 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The event time `when` an event is shown at: the microsecond count's whole seconds.
fn when_of(event: &Value) -> Result<String, TrailError> {
    let microseconds = event.get("ts_us").and_then(Value::as_i64).unwrap_or(0);
    iso_seconds(microseconds.div_euclid(1_000_000))
}

fn overlay_note(data: &Map<String, Value>) -> String {
    if truthy(data.get("overlay_of")) { format!(" overlay of {}", py_str(data.get("overlay_of"))) } else { String::new() }
}

/// `','.join(data.get('reasons', []))`: a list of text, or a text, which joins its characters.
fn joined_reasons(data: &Map<String, Value>) -> Result<String, TrailError> {
    match data.get("reasons") {
        None => Ok(String::new()),
        Some(Value::String(text)) => Ok(text.chars().map(String::from).collect::<Vec<_>>().join(",")),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(|| invalid("a swap's reasons are not all text")))
            .collect::<Result<Vec<_>, _>>()
            .map(|reasons| reasons.join(",")),
        Some(_) => Err(invalid("a swap's reasons are not a list")),
    }
}

fn swap_line(event: &Value) -> Result<String, TrailError> {
    let data = data_of(event);
    let when = when_of(event)?;
    let hash = first_characters(&py_str(data.get("to_hash")), 12);
    Ok(match action_of(event).as_str() {
        "swap" => format!("{when} swap accepted -> version {} {hash}{}", py_str(data.get("version")), overlay_note(&data)),
        "swap_rejected" => format!("{when} swap refused: {}", joined_reasons(&data)?),
        "rollback" => format!("{when} rollback -> {hash}"),
        _ => format!("{when} attestation: version {}{}", py_str(data.get("version")), overlay_note(&data)),
    })
}

/// What the events in a window say (`trail.summarise`).
pub fn summarise(events: &[Value]) -> Result<Summary, TrailError> {
    let mut by_action = Tally::default();
    for event in events {
        by_action.add(action_of(event));
    }
    let decisions: Vec<&Value> = events.iter().filter(|event| action_of(event) == "decision").collect();
    let (mut outcomes, mut causes_tally, mut rules) = (Tally::default(), Tally::default(), Tally::default());
    for event in &decisions {
        outcomes.add(py_str(data_of(event).get("outcome")));
    }
    for event in &decisions {
        causes_tally.add(cause_label(data_of(event).get("cause"))?);
    }
    for event in &decisions {
        rules.add(py_str(data_of(event).get("rule")));
    }
    let mut swaps = Vec::new();
    for event in events.iter().filter(|event| matches!(action_of(event).as_str(), "swap" | "swap_rejected" | "rollback" | "attestation")) {
        swaps.push(swap_line(event)?);
    }
    let seconds: Vec<f64> = events.iter().map(event_seconds).collect();
    let first = seconds.iter().copied().reduce(f64::min);
    let last = seconds.iter().copied().reduce(f64::max);
    Ok(Summary { events: events.len(), decisions: decisions.len(), first, last, by_action, outcomes, causes: causes_tally, rules, swaps })
}

/// `trail.parse_since` for the forms an ISO 8601 bound takes in practice: `YYYY-MM-DD`, then optionally a `T` or a
/// space and `HH`, `HH:MM`, `HH:MM:SS` or with a fraction of up to six digits, then optionally `Z` or `+HH:MM`. A
/// bound with no zone is UTC. The seconds since the epoch, as a float, or None for an empty bound.
pub fn parse_since(text: Option<&str>) -> Result<Option<f64>, TrailError> {
    let Some(text) = text.filter(|text| !text.is_empty()) else { return Ok(None) };
    let normalized = text.replace('Z', "+00:00");
    let refuse = || invalid(format!("Invalid isoformat string: {normalized:?}"));
    let digits = |part: &str, width: usize| -> Option<i64> {
        (part.len() == width && part.bytes().all(|byte| byte.is_ascii_digit())).then(|| part.parse().ok()).flatten()
    };
    if normalized.len() < 10 || !normalized.is_char_boundary(10) {
        return Err(refuse());
    }
    let (date, rest) = normalized.split_at(10);
    let parts: Vec<&str> = date.split('-').collect();
    let [year, month, day] = parts.as_slice() else { return Err(refuse()) };
    let (year, month, day) = (digits(year, 4).ok_or_else(refuse)?, digits(month, 2).ok_or_else(refuse)?, digits(day, 2).ok_or_else(refuse)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 || day > month_days[(month - 1) as usize] {
        return Err(refuse());
    }
    let mut microseconds = days_from_civil(year, month, day) as i128 * 86_400 * 1_000_000;
    if !rest.is_empty() {
        let mut characters = rest.chars();
        characters.next(); // any one character separates the date from the time
        let clock = characters.as_str();
        let (time, offset) = match clock.find(['+', '-']) {
            Some(position) => (&clock[..position], Some(&clock[position..])),
            None => (clock, None),
        };
        let (whole, fraction) = time.split_once('.').map_or((time, None), |(whole, fraction)| (whole, Some(fraction)));
        let fields: Vec<&str> = whole.split(':').collect();
        if fields.is_empty() || fields.len() > 3 {
            return Err(refuse());
        }
        let hour = digits(fields[0], 2).filter(|hour| *hour < 24).ok_or_else(refuse)?;
        let minute = fields.get(1).map_or(Some(0), |minute| digits(minute, 2).filter(|minute| *minute < 60)).ok_or_else(refuse)?;
        let second = fields.get(2).map_or(Some(0), |second| digits(second, 2).filter(|second| *second < 60)).ok_or_else(refuse)?;
        let micro = match fraction {
            None => 0,
            Some(fraction) if fields.len() == 3 && (fraction.len() == 3 || fraction.len() == 6) && fraction.bytes().all(|byte| byte.is_ascii_digit()) => {
                format!("{fraction:0<6}").parse::<i64>().map_err(|_| refuse())?
            }
            Some(_) => return Err(refuse()),
        };
        microseconds += i128::from(hour * 3600 + minute * 60 + second) * 1_000_000 + i128::from(micro);
        if let Some(offset) = offset {
            let sign: i128 = if offset.starts_with('-') { -1 } else { 1 };
            let zone: Vec<&str> = offset[1..].split(':').collect();
            if zone.len() < 2 || zone.len() > 3 {
                return Err(refuse());
            }
            let zone_hour = digits(zone[0], 2).ok_or_else(refuse)?;
            let zone_minute = digits(zone[1], 2).filter(|minute| *minute < 60).ok_or_else(refuse)?;
            let zone_second = zone.get(2).map_or(Some(0), |second| digits(second, 2).filter(|second| *second < 60)).ok_or_else(refuse)?;
            if zone_hour >= 24 {
                return Err(refuse());
            }
            microseconds -= sign * i128::from(zone_hour * 3600 + zone_minute * 60 + zone_second) * 1_000_000;
        }
    }
    Ok(Some(microseconds as f64 / 1_000_000.0))
}

/// The report `prismpath trail` prints for the audit log at `path`, or for `log` when the caller already holds it
/// (Mission Control's readers build one from a bounded snapshot, and `path` then only names it).
pub fn run(path: &str, options: &TrailOptions, log: Option<&AuditLog>) -> Result<TrailReport, TrailError> {
    let opened;
    let log = match log {
        Some(log) => log,
        None => {
            opened = AuditLog::open(path, AuditOptions { statements_path: options.statements_path.map(Path::to_path_buf), ..AuditOptions::default() })?;
            &opened
        }
    };
    let mut events: Vec<Value> = log.events().to_vec();
    if let Some(bound) = parse_since(options.since)? {
        events.retain(|event| event_seconds(event) >= bound);
    }
    if let Some(last) = options.last.filter(|last| *last != 0) {
        let drop = if last > 0 { events.len().saturating_sub(last as usize) } else { (-last as usize).min(events.len()) };
        events.drain(..drop);
    }
    let summary = summarise(&events)?;
    let mut signing = log.verify_statements(options.pinned)?.to_json();
    signing["statements_path"] = json!(log.statements_path().map(|path| path.to_string_lossy().into_owned()));
    let receipt = options.receipt.map(|index| receipt_report(log, index, options.pinned)).transpose()?;
    Ok(TrailReport {
        summary,
        path: path.to_string(),
        total_events: log.events().len(),
        merkle_root: log.current_root(),
        verifies: log.verify_log(),
        signing,
        receipt,
    })
}

fn receipt_report(log: &AuditLog, index: usize, pinned: &[Vec<u8>]) -> Result<Value, TrailError> {
    match log.receipt_bundle(index) {
        Err(AuditError::NoSuchReceipt(uncovered)) => Ok(json!({"ok": false, "index": index, "uncovered": uncovered})),
        Err(other) => Err(other.into()),
        Ok(bundle) => {
            let mut checked = verify_receipt_bundle(&bundle, pinned).map_err(TrailError::Invalid)?.to_json();
            checked["bundle"] = bundle;
            Ok(checked)
        }
    }
}

/// `trail.check_bundle` without the anchor: a receipt bundle checked from the bundle and the pinned keys alone.
pub fn check_bundle(bundle: &Value, pinned: &[Vec<u8>]) -> Result<Value, TrailError> {
    let mut result = verify_receipt_bundle(bundle, pinned).map_err(TrailError::Invalid)?.to_json();
    result["bundle"] = bundle.clone();
    Ok(result)
}

fn finding_text(finding: &Value) -> String {
    let name = finding["finding"].as_str().unwrap_or("");
    let where_ = finding.get("statement").map_or_else(String::new, |statement| format!(" at statement {}", py_str(Some(statement))));
    let field = |key: &str| py_str(finding.get(key));
    match name {
        "log_truncated" => format!("log truncated{where_}: it signed {} leaves, the log holds {}", field("signed_leaves"), field("log_leaves")),
        "root_mismatch" => {
            let range = finding["leaf_range"].as_array().cloned().unwrap_or_default();
            format!("root does not match{where_}: a receipt with idx {} to {} changed after it was signed", py_str(range.first()), py_str(range.get(1)))
        }
        "unpinned_key" => format!("signed by key {}{where_}, which is not a pinned key", field("key")),
        "authority_key" => format!("signed{where_} by {}, a policy authority key, not an instance key", field("key")),
        "bad_signature" => format!("signature does not verify{where_}"),
        "chain_broken" => format!("statement chain broken{where_} (a statement was removed, reordered or edited)"),
        "no_statements" => "a key is pinned and the log has no root statements".to_string(),
        "interrupted_statement" => format!("the last statement line ({}) was cut short by a crash; ignored", field("line")),
        "old_merkle_scheme" => format!(
            "{}{where_}: its root is of the retired Merkle tree, and this verifier reads only prismpath-root-statement/3 (RFC 6962); re-sign the log under the new scheme",
            field("format")
        ),
        "bad_format" if finding.get("log_lines").is_some() => format!("unreadable log lines {}", python_list(&finding["log_lines"])),
        other => format!("{}{where_}", other.replace('_', " ")),
    }
}

/// A list the way Python prints it: `[3, 7]`.
fn python_list(value: &Value) -> String {
    match value.as_array() {
        Some(items) => format!("[{}]", items.iter().map(|item| py_str(Some(item))).collect::<Vec<_>>().join(", ")),
        None => py_str(Some(value)),
    }
}

fn is_fatal(finding: &Value) -> bool {
    finding["finding"].as_str().is_some_and(|name| FATAL_FINDINGS.contains(&name))
}

fn findings_of(signing: &Value) -> Vec<Value> {
    signing["findings"].as_array().cloned().unwrap_or_default()
}

fn signing_line(signing: &Value) -> String {
    let status = signing["status"].as_str().unwrap_or("");
    if status == UNSIGNED {
        return "signing: unsigned (no root statements beside this log; it was written without an instance key)".to_string();
    }
    if status == INVALID {
        let fatal: Vec<String> = findings_of(signing).iter().filter(|finding| is_fatal(finding)).map(finding_text).collect();
        return format!("signing: INVALID: {}", fatal.join("; "));
    }
    let keys = signing["keys"].as_array().map(|keys| keys.iter().map(|key| py_str(Some(key))).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    let pin = if signing["pinned"] == json!(true) { "pinned" } else { "not pinned: pass --pub to check it is the deployment's key" };
    let tail = match signing["unsigned_tail"].as_i64().unwrap_or(0) {
        0 => String::new(),
        count => format!(", {count} later receipts not yet covered"),
    };
    let count = signing["statements"].as_i64().unwrap_or(0);
    let covers = if count == 1 { " covers" } else { "s cover" };
    format!(
        "signing: signed by instance key {keys} ({pin}); {count} statement{covers} {} of {} events{tail}",
        py_str(Some(&signing["signed_leaves"])),
        py_str(Some(&signing["log_leaves"])),
    )
}

fn receipt_line(check: &Value) -> String {
    if let Some(uncovered) = check.get("uncovered") {
        return format!("receipt {}: not covered: {}", py_str(check.get("index")), py_str(Some(uncovered)));
    }
    let steps = &check["checks"];
    let word = |flag: &Value, yes: &str, no: &str| if *flag == json!(true) { yes.to_string() } else { no.to_string() };
    let pin = match &steps["pinned"] {
        Value::Bool(true) => "pinned",
        Value::Bool(false) => "NOT the pinned key",
        _ => "not pinned",
    };
    let chain = format!(
        "leaf {} -> inclusion {} -> statement {} -> signature {} -> key {} {pin}",
        word(&steps["leaf"], "ok", "CHANGED"),
        word(&steps["inclusion"], "ok", "FAILS"),
        py_str(check.get("statement")),
        word(&steps["signature"], "ok", "FAILS"),
        py_str(check.get("key")),
    );
    let mut line = format!(
        "receipt {}: {}: {chain}",
        py_str(check.get("index")),
        if check["ok"] == json!(true) { "verifies" } else { "DOES NOT VERIFY" }
    );
    let policy = &check["bundle"]["statement"]["policy"];
    if let Some(policy) = policy.as_object().filter(|policy| policy.contains_key("authorization")) {
        let flow = format!("flow {} {}", py_str(policy.get("flow")), first_characters(&py_str(policy.get("flow_sha256")), 16));
        match &policy["authorization"] {
            Value::Object(authorization) => line.push_str(&format!(
                "\n  the signed root names {flow}, authorized by authority key {} at version {} (flow manifest {}); `prismpath authorize verify` checks that manifest against the authority key",
                first_characters(&py_str(authorization.get("key_id")), 16),
                py_str(authorization.get("version")),
                first_characters(&py_str(authorization.get("manifest_sha256")), 16),
            )),
            other => line.push_str(&format!("\n  the signed root names {flow}, run {} (no verified flow manifest)", py_str(Some(other)))),
        }
    }
    line
}

fn iso_window(seconds: f64) -> Result<String, TrailError> {
    iso_seconds(seconds.floor() as i64)
}

/// The text `prismpath trail` prints (`trail.render`).
pub fn render(report: &TrailReport) -> Result<String, TrailError> {
    let summary = &report.summary;
    let root = first_characters(&report.merkle_root, 16);
    let mut lines = vec![format!(
        "trail: {}  events {} of {}  root {}  verifies {}",
        report.path,
        summary.events,
        report.total_events,
        if root.is_empty() { "(empty)".to_string() } else { root },
        if report.verifies { "True" } else { "False" },
    )];
    lines.push(signing_line(&report.signing));
    for finding in findings_of(&report.signing).iter().filter(|finding| !is_fatal(finding)) {
        lines.push(format!("  note: {}", finding_text(finding)));
    }
    if let Some(receipt) = &report.receipt {
        lines.push(receipt_line(receipt));
    }
    if let (Some(first), Some(last)) = (summary.first, summary.last) {
        lines.push(format!("window: {} to {}", iso_window(first)?, iso_window(last)?));
    }
    let tallies = |entries: Vec<(String, u64)>, joiner: &str| entries.iter().map(|(name, count)| format!("{name}{joiner}{count}")).collect::<Vec<_>>().join(", ");
    lines.push(format!("by action: {}", tallies(summary.by_action.by_name(), " ")));
    if summary.decisions > 0 {
        lines.push(format!("decisions {}:", summary.decisions));
        lines.push(format!("  outcomes: {}", tallies(summary.outcomes.by_count(), " ")));
        lines.push(format!("  causes:   {}", tallies(summary.causes.by_count(), " x")));
        lines.push(format!("  rules:    {}", tallies(summary.rules.by_count(), " ")));
    }
    lines.extend(summary.swaps.iter().map(|line| format!("  {line}")));
    Ok(lines.join("\n"))
}

/// The text of a checked bundle (`trail._bundle_text`).
pub fn bundle_text(result: &Value) -> String {
    if let Some(problem) = result.get("problem") {
        return format!("bundle: INVALID: not a receipt bundle: {}", py_str(Some(problem)));
    }
    let hash = first_characters(&py_str(result.get("statement_sha256")), 16);
    let mut lines = vec![format!(
        "bundle: receipt {} in statement {} (statement sha256 {hash}), status {}",
        py_str(result.get("index")),
        py_str(result.get("statement")),
        py_str(result.get("status"))
    )];
    lines.push(receipt_line(result));
    if result["status"] == json!(SIGNED_UNPINNED) {
        lines.push("  no key was pinned, so the key the statement carries was trusted: pass --pub with the deployment's instance public key to check it is theirs".to_string());
    }
    for name in ["index", "covered"] {
        if result["checks"][name] == json!(false) {
            lines.push(format!("  check failed: {name}"));
        }
    }
    lines.join("\n")
}
