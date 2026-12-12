// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Context Cloud zone adapter: the information point that asks the `contextcloud` program whether a change reaches
//! the owner's protected code (`prismpath/information/contextcloud.py`, `ContextCloudZones`).
//!
//! Like the Python adapter this runs Context Cloud as a subprocess for each function it asks about, reads the index
//! the program keeps, trusts neither until it has checked who could have written them, caches settled answers, and reads
//! every answer into the same reach, certainty and evidence fields. It does not port Context Cloud's own reasoning.
//!
//! An edit that changes the source of a file that defines no protected code is read from the syntax trees of the old and the
//! new text (`editreach`, over `pyast`), as the Python adapter reads it (`editreach.py` and the questions `_judge` puts,
//! here `judge`), and a contract in the zone document is checked the same way (`contracts`, `witnesses`). The other ways a
//! path reads are the Python adapter's too: a file that defines protected code is `protected` without a lookup, a file whose
//! text the edit leaves identical reads `none`, and a file the index does not hold, holds in another version, or that the call
//! gave no text for reads `unknown`. Where the Rust reader reads a text differently from Python the row is in DIVERGENCES.md.

mod answer;
mod cache;
mod contracts;
pub mod editreach;
mod facts;
mod identity;
mod index;
mod judge;
pub mod pyast;
mod python_text;
mod sqlite;
mod trust;
pub mod witnesses;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prismpath_rs::reading::disk::DiskConfig;
use prismpath_rs::reading::posix;
use prismpath_rs::reading::zone::{Evidence, InformationPoint, InformationPointFailure, Reach};
use serde_json::{json, Map, Value};

pub use answer::{Answer, Answers, Asker, Direction};
use identity::{identical_source, Identity};
use judge::Judged;
use trust::Trust;

use super::zones::{AdapterRequest, Edits, HookZoneInformationPoint, LaggingFiles, ZoneAdapter};

/// How many engines other than Context Cloud can agree or disagree: the most the fields count.
pub const MAX_ENGINES: i64 = 63;
/// The oldest version of Context Cloud's reach rules whose `no` the adapter believes (`MIN_WIDENING_RULES`). A `no` below
/// it reads `unknown`, fresh or cached.
pub const MIN_WIDENING_RULES: i64 = 8;
/// What one path may spend asking Context Cloud before it reads `unknown` (`DEFAULT_BUDGET_S`).
pub const DEFAULT_BUDGET: Duration = Duration::from_millis(100);
const REQUIRED_CERTAINTIES: [&str; 2] = ["likely", "certain"];
/// The directories a walk for lagging files does not enter, and how much of a file is read to test it.
const LAG_SKIPPED: [&str; 5] = ["__pycache__", "node_modules", "venv", "site-packages", "target"];
const LAG_READ_LIMIT: usize = 4 * 1024 * 1024;

/// Why a path reads `unknown`, the closed list (`contextcloud.UNKNOWN_REASONS`, held to it by a test).
pub const UNKNOWN_REASONS: [&str; 40] = [
    "untrusted_index", "unknown_index_schema", "bad_requirement", "no_host_path", "not_indexed", "stale_file", "no_edit_text", "unparsable", "index_unreadable", "outside_function", "implicit_function",
    "changed_not_in_index", "value_call", "computed_call", "computed_store", "module_store", "unresolved_attribute_call", "decorated_reference", "function_value", "stored_name_called", "special_method",
    "cc_unknown", "unknown_calls_in_reach", "unnamed_call", "dynamic_code", "name_lookup", "engine_disagreement", "engine_agreement", "required_certainty", "timeout", "cc_failed", "stale_closure",
    "unsupported_construct", "module_import", "module_value", "no_path", "outside_call", "general_none_not_trusted", "source_identity_unreadable", "git_writes_unnamed_paths",
];

fn rank(certainty: &str) -> i64 {
    match certainty {
        "likely" => 1,
        "certain" => 2,
        _ => 0,
    }
}

/// What an information point is built from.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The verified zone document.
    pub document: Value,
    pub home: PathBuf,
    pub executable: String,
    /// The project the call is read in, the base of a relative path.
    pub workspace: String,
    pub host_write: bool,
    /// Whether no per call sandbox confines the agent (`Some(true)`), or one does (`Some(false)`). `None` is not known.
    pub unconfined: Option<bool>,
    pub required_certainty: String,
    pub engine_agreement: i64,
    pub budget: Duration,
}

/// The zone information point of the Context Cloud adapter.
pub struct ContextCloudInformationPoint {
    settings: Settings,
    protected: Vec<String>,
    project: String,
    index: String,
    real_executable: String,
    zones_sha: String,
    contract: Option<Value>,
    config: DiskConfig,
    requirement_why: String,
    why: String,
    edits: Edits,
    stats: Map<String, Value>,
    unknown_log: Vec<Value>,
    contract_log: Vec<Value>,
    contract_facts: BTreeMap<String, String>,
    contract_fact: String,
    questions: i64,
    names: BTreeSet<String>,
    last_agreement: i64,
    last_disagreement: i64,
    last_forcing: i64,
    general_none: bool,
    named_way: bool,
    /// The contract each question of the change is asked with (the empty text for none), the statements an answer used,
    /// what the journal records of each statement, and Context Cloud's check of the contract by index version.
    contract_text: String,
    used: BTreeSet<String>,
    pending_log: Option<contracts::Pending>,
    contract_states: Option<(String, Option<contracts::Checked>)>,
    /// The disagreeing engines no widened `no` absorbed, from the last `judge` (none when it did not run).
    judged_forcing: Option<i64>,
    symbol_cache: Option<(String, Rc<facts::Facts>)>,
}

/// The files that define protected code, and every file the index holds.
type IndexTables = (BTreeSet<String>, BTreeSet<String>);

fn text_list(value: Option<&Value>) -> Vec<String> {
    value.and_then(Value::as_array).map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn pure(text: &str) -> String {
    String::from_utf8_lossy(&posix::pure_str(text.as_bytes())).to_string()
}

/// `_requirement_problem`: the empty text when the two requirements are values the grammar allows, else why not.
fn requirement_problem(required_certainty: &str, engine_agreement: i64) -> String {
    if !REQUIRED_CERTAINTIES.contains(&required_certainty) {
        return format!("the required certainty {} is not one of {}", python_text::repr_text(required_certainty), REQUIRED_CERTAINTIES.join(", "));
    }
    if !(1..=64).contains(&engine_agreement) {
        return format!("the required engine agreement {engine_agreement} is not a whole number from 1 to 64");
    }
    String::new()
}

/// The path of `real` below `project` as a relative path, or `None` when it is not inside (`Path.relative_to`).
fn below(real: &str, project: &str) -> Option<String> {
    if real == project {
        return Some(".".to_string());
    }
    let prefix = if project.ends_with('/') { project.to_string() } else { format!("{project}/") };
    real.strip_prefix(&prefix).map(str::to_string)
}

/// `Path.suffix`.
fn suffix(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or("");
    match name.rfind('.') {
        Some(at) if at > 0 && at + 1 < name.len() => &name[at..],
        _ => "",
    }
}

/// `could_define`: whether the Python file at `path` (`rel` below the project) could define a protected name. A file too
/// large or unreadable to test is taken to define one, so the test holds too much rather than too little.
fn could_define(path: &str, rel: &str, parts: &BTreeSet<String>, last_names: &BTreeSet<String>) -> bool {
    let stem = rel.strip_suffix(".py").unwrap_or(rel);
    if stem.split('/').filter(|piece| *piece != "__init__").any(|piece| parts.contains(piece)) {
        return true;
    }
    let Ok(bytes) = std::fs::read(path) else { return true };
    if bytes.len() > LAG_READ_LIMIT {
        return true;
    }
    let mut words: BTreeSet<&[u8]> = BTreeSet::new();
    let mut at = 0;
    while at < bytes.len() {
        let starts = bytes[at].is_ascii_alphabetic() || bytes[at] == b'_';
        if !starts {
            at += 1;
            continue;
        }
        let end = bytes[at..].iter().position(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'_')).map_or(bytes.len(), |length| at + length);
        words.insert(&bytes[at..end]);
        at = end;
    }
    last_names.iter().any(|name| words.contains(name.as_bytes()))
}

impl ContextCloudInformationPoint {
    pub fn new(settings: Settings) -> ContextCloudInformationPoint {
        let document = &settings.document;
        let protected = text_list(document.get("protected"));
        let project = pure(document.get("project").and_then(Value::as_str).unwrap_or(""));
        let index = pure(document.get("index").and_then(Value::as_str).unwrap_or(""));
        let real_executable = String::from_utf8_lossy(&posix::realpath(settings.executable.as_bytes())).to_string();
        let contract = document.get("contracts").filter(|value| value.as_object().is_some_and(|object| !object.is_empty())).cloned();
        let zones_sha = crate::sha256_hex(python_text::dumps_sorted(document).as_bytes());
        let config = DiskConfig::new(settings.workspace.as_bytes(), &[], None, &[]);
        let requirement_why = requirement_problem(&settings.required_certainty, settings.engine_agreement);
        let confined = !settings.host_write && settings.unconfined == Some(false);
        let why = Trust { index: &index, project: &project, confined, program: document.get("program"), real_executable: &real_executable }.distrust();
        ContextCloudInformationPoint {
            protected,
            project,
            index,
            real_executable,
            zones_sha,
            contract_fact: if contract.is_some() { "unknown" } else { "none" }.to_string(),
            contract,
            config,
            requirement_why,
            why,
            edits: Edits::new(),
            stats: Map::new(),
            unknown_log: Vec::new(),
            contract_log: Vec::new(),
            contract_facts: BTreeMap::new(),
            questions: 0,
            names: BTreeSet::new(),
            last_agreement: 0,
            last_disagreement: MAX_ENGINES,
            last_forcing: MAX_ENGINES,
            general_none: false,
            named_way: false,
            contract_text: String::new(),
            used: BTreeSet::new(),
            pending_log: None,
            contract_states: None,
            judged_forcing: None,
            symbol_cache: None,
            settings,
        }
    }

    /// Why the index, or the program that reads it, cannot be trusted. The empty text when they can.
    pub fn why(&self) -> &str {
        &self.why
    }

    /// Why the policy's Context Cloud requirement is not a value the grammar allows. The empty text when it is.
    pub fn requirement_why(&self) -> &str {
        &self.requirement_why
    }

    /// `_confined`: the per call sandbox holds the agent to the workspace here. Only a probe that answers exactly that says so.
    pub fn confined(&self) -> bool {
        !self.settings.host_write && self.settings.unconfined == Some(false)
    }

    // ------------------------------------------------------------------------------------------ asking Context Cloud

    fn asker(&self) -> Asker {
        Asker { program_argv: answer::program_argv(&self.real_executable), index: self.index.clone(), protected: self.protected.clone(), home: self.settings.home.clone() }
    }

    /// `_ask`: Context Cloud's answer to each (function, direction), from the cache where the sandbox holds and otherwise asked
    /// side by side within `budget`. A settled answer is cached, and one that did not come back is an answer that is not settled.
    pub fn ask(&mut self, queries: &[(String, Direction)], started: Instant, budget: Duration) -> Answers {
        let wanted: BTreeSet<(String, Direction)> = queries.iter().cloned().collect();
        let confined = self.confined();
        let signature = index::signature(&self.index);
        let table = if confined { cache::read_table(&self.settings.home) } else { Map::new() };
        let mut answers = Answers::new();
        let mut pending: VecDeque<(String, Direction)> = VecDeque::new();
        for query in wanted {
            let key = cache::key(&signature, &self.zones_sha, query.1, &query.0, &self.contract_text);
            match if confined { cache::get(&table, &key) } else { None } {
                Some(found) => {
                    self.used.extend(Self::contracts_used(&found));
                    answers.insert(query, found);
                }
                None => pending.push_back(query),
            }
        }
        let functions = self.stats.get("functions").and_then(Value::as_i64).unwrap_or(0) + pending.len() as i64;
        self.stats.insert("functions".to_string(), Value::from(functions));
        self.stats.insert("cached".to_string(), Value::Bool(pending.is_empty()));
        if pending.is_empty() {
            return answers;
        }
        let asked: Vec<(String, Direction)> = pending.iter().cloned().collect();
        let budget = if Path::new(&self.real_executable).is_file() { budget } else { Duration::from_secs(30) }; // a missing program fails at once, never late
        let (received, timed_out) = self.ask_side_by_side(pending, started + budget, self.contract_text.clone());
        answers.extend(received);
        if timed_out {
            self.stats.insert("timed_out".to_string(), Value::Bool(true));
        }
        for query in asked {
            let found = answers.entry(query.clone()).or_insert_with(Answer::timed_out);
            self.used.extend(Self::contracts_used(found));
            if found.settled && confined {
                cache::put(&self.settings.home, &cache::key(&signature, &self.zones_sha, query.1, &query.0, &self.contract_text), found);
            }
        }
        answers
    }

    /// The statements an answer says its walk used.
    fn contracts_used(answer: &Answer) -> Vec<String> {
        answer.info.get("contracts_used").and_then(Value::as_array).map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect()).unwrap_or_default()
    }

    /// `_facts`: what the index says that an edit's names are matched against, read once per version of the index.
    pub(super) fn facts(&mut self) -> Result<Rc<facts::Facts>, sqlite::Error> {
        let signature = index::signature(&self.index);
        if let Some((held, found)) = &self.symbol_cache {
            if *held == signature {
                return Ok(found.clone());
            }
        }
        let read = Rc::new(facts::Facts::read(&self.index, Path::new(&self.project))?);
        self.symbol_cache = Some((signature, read.clone()));
        Ok(read)
    }

    /// Put the questions to the program on several threads, each given what is left of the deadline when it starts.
    fn ask_side_by_side(&self, pending: VecDeque<(String, Direction)>, deadline: Instant, contract: String) -> (Answers, bool) {
        let total = pending.len();
        let workers = total.min(std::thread::available_parallelism().map_or(4, usize::from).min(16));
        let queue = Arc::new(Mutex::new(pending));
        let cancelled = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::channel();
        for _ in 0..workers {
            let (queue, cancelled, sender, asker, contract) = (queue.clone(), cancelled.clone(), sender.clone(), self.asker(), contract.clone());
            std::thread::spawn(move || loop {
                let next = queue.lock().ok().and_then(|mut waiting| waiting.pop_front());
                let Some((name, direction)) = next else { break };
                if cancelled.load(Ordering::Relaxed) {
                    break;
                }
                let found = asker.function(&name, direction, &contract, deadline.saturating_duration_since(Instant::now()));
                if sender.send(((name, direction), found)).is_err() {
                    break;
                }
            });
        }
        drop(sender);
        let mut received = Answers::new();
        while received.len() < total {
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok((query, found)) => {
                    received.insert(query, found);
                }
                Err(_) => break,
            }
        }
        cancelled.store(true, Ordering::Relaxed);
        let timed_out = received.len() < total;
        (received, timed_out)
    }

    // ------------------------------------------------------------------------------------------ why a path reads unknown

    /// `_because`: record one reason the path reads `unknown`, and the question that caused it.
    fn because(&mut self, reason: &str, name: Option<&str>, direction: Option<Direction>) {
        if !UNKNOWN_REASONS.contains(&reason) {
            return;
        }
        let entry = json!({"reason": reason, "name": name, "direction": direction.map(Direction::name)});
        let list = self.stats.entry("unknown_because").or_insert_with(|| json!([]));
        if let Some(found) = list.as_array_mut() {
            if !found.contains(&entry) {
                found.push(entry.clone());
            }
        }
        if !self.unknown_log.contains(&entry) {
            self.unknown_log.push(entry);
        }
    }

    fn reasons_other_than_general_none(&self) -> bool {
        self.stats.get("unknown_because").and_then(Value::as_array).is_some_and(|found| found.iter().any(|entry| entry["reason"] != "general_none_not_trusted"))
    }

    // ------------------------------------------------------------------------------------------ reading an answer

    /// `_reading`: `zone_reach` for Context Cloud's answer `certainty` under the information point's requirements.
    fn reading(&self, certainty: &str) -> &'static str {
        if !self.requirement_why.is_empty() || self.last_forcing > 0 {
            return "unknown";
        }
        let engines_met = 1 + self.last_agreement >= self.settings.engine_agreement;
        if certainty == "none" {
            if self.named_way {
                return "none";
            }
            if !engines_met {
                return "unknown";
            }
            // Context Cloud's general `none` is evidence, never an allow (the owner's decision of 2026-12-06)
            return if self.general_none { "unknown" } else { "none" };
        }
        if !["likely", "certain"].contains(&certainty) || rank(certainty) < rank(&self.settings.required_certainty) {
            return "unknown";
        }
        if engines_met {
            "protected"
        } else {
            "unknown"
        }
    }

    /// `_read`: `_reading`, recording why when a requirement turns the answer into `unknown`.
    fn read(&mut self, certainty: &str) -> &'static str {
        let fact = self.reading(certainty);
        let engines_met = 1 + self.last_agreement >= self.settings.engine_agreement;
        let general_none_held = certainty == "none" && self.general_none && engines_met;
        if fact == "unknown" && certainty != "unknown" && self.requirement_why.is_empty() && self.last_forcing == 0 && !self.named_way && !general_none_held {
            if ["likely", "certain"].contains(&certainty) && rank(certainty) < rank(&self.settings.required_certainty) {
                self.because("required_certainty", None, None);
            } else {
                self.because("engine_agreement", None, None);
            }
        }
        fact
    }

    // ------------------------------------------------------------------------------------------ one path

    /// `certainty_names`: Context Cloud's answer for the change to the path, whether it is complete. The protected names it
    /// reaches are left in `names`. The restrictive value on every error, with the reason in `stats["unknown_because"]`.
    /// It also reads `zone_contract` for the path and merges its statements into `contract_log`.
    fn certainty_names(&mut self, raw: &str, budget: Duration) -> (String, bool) {
        self.contract_text = String::new();
        self.used = BTreeSet::new();
        self.pending_log = None;
        self.contract_fact = if self.contract.is_some() { "unknown" } else { "none" }.to_string();
        let found = self.certainty_of(raw, budget);
        self.contract_facts.insert(raw.to_string(), self.contract_fact.clone());
        self.merge_contract_log();
        self.contract_text = String::new();
        found
    }

    fn certainty_of(&mut self, raw: &str, budget: Duration) -> (String, bool) {
        self.names = BTreeSet::new();
        self.last_agreement = 0;
        self.last_disagreement = MAX_ENGINES;
        self.last_forcing = MAX_ENGINES;
        self.judged_forcing = None;
        self.general_none = false;
        self.named_way = false;
        self.stats = Map::new();
        self.stats.insert("functions".to_string(), Value::from(0));
        self.stats.insert("cached".to_string(), Value::Bool(false));
        self.stats.insert("seconds".to_string(), Value::from(0.0));
        let schema_why = if self.why.is_empty() { index::schema_problem(&self.index) } else { String::new() };
        if !self.requirement_why.is_empty() || !self.why.is_empty() || !schema_why.is_empty() {
            self.contract_fact = "unknown".to_string();
            for (reason, text) in [("untrusted_index", self.why.clone()), ("bad_requirement", self.requirement_why.clone()), ("unknown_index_schema", schema_why)] {
                if !text.is_empty() {
                    self.stats.insert(reason.to_string(), Value::from(text));
                    self.because(reason, None, None);
                }
            }
            return ("unknown".to_string(), true);
        }
        let started = Instant::now();
        let outcome = self.certainty_of_path(raw, started, budget);
        self.stats.insert("seconds".to_string(), Value::from((started.elapsed().as_secs_f64() * 10000.0).round() / 10000.0));
        outcome
    }

    fn certainty_of_path(&mut self, raw: &str, started: Instant, budget: Duration) -> (String, bool) {
        let host = self.config.host_path(raw.as_bytes());
        let real = String::from_utf8_lossy(&posix::realpath(&host)).to_string();
        let relative = if raw.contains('\0') { None } else { below(&real, &self.project) };
        let Some(rel) = relative else {
            self.because("not_indexed", None, None);
            return ("unknown".to_string(), true);
        };
        let edited = self.edits.get(raw).cloned().flatten();
        let content = if suffix(&real) == ".py" && Path::new(&real).is_file() { std::fs::read(&real).ok() } else { None };
        // the statements each question is handed, and `zone_contract`
        self.contracts_for(&rel, content.as_deref(), edited.as_deref(), started, budget);
        let Some(content) = content else {
            self.because("not_indexed", None, None);
            return ("unknown".to_string(), true);
        };
        let judged = self.file_answer(&rel, &content, edited.as_deref(), started, budget);
        let forcing = self.judged_forcing.unwrap_or(judged.disagreement);
        self.last_agreement = judged.agreement;
        self.last_disagreement = judged.disagreement;
        self.last_forcing = forcing;
        let mut certainty = judged.certainty.clone();
        if !judged.disagreements.is_empty() {
            let engines: Vec<Value> = judged.disagreements.iter().map(|item| json!({"engine": item["engine"], "edges": item["edges"]})).collect();
            self.stats.insert("engine_disagreements".to_string(), Value::Array(engines));
        }
        if forcing > 0 {
            certainty = "unknown".to_string();
            for item in &judged.disagreements {
                self.because("engine_disagreement", item["engine"].as_str(), None);
            }
            if judged.disagreements.is_empty() && !self.reasons_other_than_general_none() {
                self.because("engine_disagreement", None, None); // counted, with no engine named
            }
        }
        (certainty, judged.complete)
    }

    /// `_file`: Context Cloud's answer for the change to one file, whether it is complete, the agreement and disagreement
    /// counts and the disagreeing engines. `certain` for a file that defines protected code. Otherwise the file on the disk
    /// must be the version the index holds and `edited` its text after the change, and the answer is `judge`'s.
    fn file_answer(&mut self, rel: &str, content: &[u8], edited: Option<&str>, started: Instant, budget: Duration) -> Judged {
        let unknown = || Judged::new("unknown", true, 0, MAX_ENGINES, Vec::new());
        let Some((module, indexed_sha, names)) = index::file_rows(&self.index, rel) else {
            self.because("not_indexed", None, None);
            return unknown();
        };
        if indexed_sha != crate::sha256_hex(content) {
            self.because("stale_file", None, None);
            return unknown();
        }
        if index::covered(&module, &self.protected) || names.iter().any(|name| index::covered(name, &self.protected)) {
            let mut covering = index::covering(&module, &self.protected);
            for name in &names {
                covering.extend(index::covering(name, &self.protected));
            }
            self.names = covering;
            return Judged::new("certain", true, 0, 0, Vec::new()); // the file defines protected code, no lookup needed
        }
        let Some(edited) = edited else {
            self.because("no_edit_text", None, None);
            return unknown();
        };
        match identical_source(content, edited.as_bytes()) {
            Identity::Identical => {
                // the one way an edit reads `none`: no engine is asked and no requirement of engines applies
                self.named_way = true;
                return Judged::new("none", true, 0, 0, Vec::new());
            }
            Identity::Unreadable(why) => {
                self.because("source_identity_unreadable", Some(why), None);
                return unknown();
            }
            Identity::Different => {}
        }
        let reading = match String::from_utf8(content.to_vec()).map_err(|_| ()).and_then(|before| editreach::read_edit(&before, edited, &module, rel.ends_with("__init__.py")).map_err(|_| ())) {
            Ok(reading) => reading,
            Err(()) => {
                self.because("unparsable", None, None);
                return unknown();
            }
        };
        let Ok(facts) = self.facts() else {
            self.because("index_unreadable", None, None);
            return unknown();
        };
        let judged = self.judge(&reading, &facts, started, budget);
        if judged.certainty == "none" {
            // Context Cloud's general reading said `no` to every question. It stays the evidence, but it does not allow an
            // edit (the owner's decision of 2026-12-06), so `zone_reach` reads `unknown`
            self.general_none = true;
            self.stats.insert("context_cloud_said".to_string(), Value::from("none"));
            self.because("general_none_not_trusted", Some(rel), None);
        }
        judged
    }

    // ------------------------------------------------------------------------------------------ the files the index lags behind

    fn index_tables(&self) -> (Option<IndexTables>, String) {
        if !self.why.is_empty() {
            return (None, self.why.clone());
        }
        if index::signature(&self.index).starts_with('-') {
            return (None, format!("no Context Cloud index at {}", self.index));
        }
        match index::tables(&self.index, &self.protected) {
            Ok(tables) => (Some(tables), String::new()),
            Err(error) => (None, format!("the index at {} cannot be read ({})", self.index, error.python_name())),
        }
    }

    fn lagging(&self) -> LaggingFiles {
        let (tables, _why) = self.index_tables();
        let Some((_, indexed)) = tables else { return LaggingFiles::Unknown };
        let index_time = index::written_at(&self.index);
        let parts: BTreeSet<String> = self.protected.iter().flat_map(|name| name.split('.').filter(|part| !part.is_empty()).map(str::to_string)).collect();
        let last_names: BTreeSet<String> = self.protected.iter().map(|name| name.rsplit('.').next().unwrap_or("").to_string()).collect();
        let project = self.project.as_bytes().to_vec();
        let mut found = BTreeSet::new();
        posix::walk(&project, |listing| {
            listing.dirs.retain(|name| !name.starts_with(b".") && !LAG_SKIPPED.iter().any(|skipped| skipped.as_bytes() == name.as_slice()));
            for name in &listing.files {
                if !name.ends_with(b".py") {
                    continue;
                }
                let path = posix::join(&listing.here, name);
                let path_text = String::from_utf8_lossy(&path).to_string();
                let relative_here = if listing.here == project { Vec::new() } else { listing.here[project.len() + 1..].to_vec() };
                let rel = String::from_utf8_lossy(&if relative_here.is_empty() { name.clone() } else { posix::join(&relative_here, name) }).to_string();
                let Ok(status) = std::fs::symlink_metadata(&path_text) else { continue };
                let changed = status.ctime() as i128 * 1_000_000_000 + status.ctime_nsec() as i128;
                if indexed.contains(&rel) && changed < index_time {
                    continue;
                }
                if could_define(&path_text, &rel, &parts, &last_names) {
                    found.insert(rel);
                }
            }
            false
        });
        LaggingFiles::Files(found)
    }
}

// ------------------------------------------------------------------------------------------------ the information point

impl InformationPoint for ContextCloudInformationPoint {
    fn reach(&mut self, raw: &str) -> Result<Value, InformationPointFailure> {
        Ok(self.reach_names(raw).and_then(|answer| answer.ok()).map(|(fact, _)| fact).unwrap_or_else(|| Value::from("unknown")))
    }

    fn contract_of(&mut self, raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        Some(Ok(Value::from(self.contract_facts.get(raw).cloned().unwrap_or_else(|| "unknown".to_string()))))
    }

    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        let (certainty, complete) = self.certainty_names(raw, self.settings.budget);
        let fact = self.read(certainty.as_str());
        let certainty = if complete { certainty } else { "unknown".to_string() };
        let contract = self.contract_facts.get(raw).cloned().filter(|state| ["none", "breaks", "unknown"].contains(&state.as_str())).unwrap_or_else(|| "unknown".to_string());
        let readings = json!({"zone_reach": fact, "zone_contract": contract, "cc_certainty": certainty, "cc_engine_agreement": self.last_agreement, "cc_engine_disagreement": self.last_disagreement});
        Some(Ok(Evidence { readings, stats: Value::Object(self.stats.clone()) }))
    }

    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        let (certainty, _complete) = self.certainty_names(raw, self.settings.budget);
        let fact = self.read(certainty.as_str());
        if fact != "protected" {
            self.names = BTreeSet::new();
            return Some(Ok((Value::from(fact), Vec::new())));
        }
        Some(Ok((Value::from(fact), self.names.iter().cloned().collect())))
    }

    fn note_unknown(&mut self, reason: &str) {
        self.because(reason, None, None);
    }

    fn control_paths(&self) -> Vec<Vec<u8>> {
        super::zones::control_paths_from(&self.index, &self.project).into_iter().map(String::into_bytes).collect()
    }
}

impl HookZoneInformationPoint for ContextCloudInformationPoint {
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String> {
        let (tables, why) = self.index_tables();
        Ok(match tables {
            Some((protected, _)) => (Some(protected), String::new()),
            None => (None, why),
        })
    }

    fn lagging_files(&self) -> LaggingFiles {
        self.lagging()
    }

    fn bind_edits(&mut self, edits: &Edits) {
        self.edits = edits.clone();
        self.unknown_log = Vec::new();
        self.contract_log = Vec::new();
        self.contract_facts = BTreeMap::new();
        self.questions = 0;
    }

    fn release_edits(&mut self) {
        self.edits = Edits::new();
    }

    fn stats(&self) -> Option<Value> {
        Some(Value::Object(self.stats.clone()))
    }

    fn unknown_log(&self) -> Option<Value> {
        Some(Value::Array(self.unknown_log.clone()))
    }

    fn unknown_reasons(&self) -> Option<Value> {
        Some(Value::Array(UNKNOWN_REASONS.iter().map(|reason| Value::from(*reason)).collect()))
    }

    fn questions(&self) -> Option<Value> {
        Some(Value::from(self.questions))
    }

    fn contract_log(&self) -> Option<Value> {
        Some(Value::Array(self.contract_log.clone()))
    }
}

// ------------------------------------------------------------------------------------------------ the adapter

/// Builds the Context Cloud information point for each verified zone file whose program and index are there.
pub struct ContextCloudAdapter;

impl ZoneAdapter for ContextCloudAdapter {
    fn build(&self, request: &AdapterRequest) -> Box<dyn HookZoneInformationPoint> {
        Box::new(ContextCloudInformationPoint::new(Settings {
            document: request.document.raw.clone(),
            home: request.home.to_path_buf(),
            executable: request.executable.to_string(),
            workspace: request.workspace.to_string(),
            host_write: request.host_write,
            unconfined: Some(request.unconfined),
            required_certainty: request.required_certainty.to_string(),
            engine_agreement: request.engine_agreement,
            budget: DEFAULT_BUDGET,
        }))
    }
}
