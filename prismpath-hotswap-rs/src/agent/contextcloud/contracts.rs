// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The contract the zone document may hold, kept true by the adapter: what Context Cloud says of each statement
//! (`statement_states`), which statements each question is handed (`_contracts_for`), whether an edit breaks one
//! (`_contract_edit`) and what the journal line records of each (`_contract_log`), as `ContextCloudZones` does in
//! `prismpath/information/contextcloud.py` with the statements of `contracts.py`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::answer::{self, program_argv};
use super::cache;
use super::editreach::ReadError;
use super::facts::Facts;
use super::judge::index_digest;
use super::pyast;
use super::python_text;
use super::witnesses::{added, matches_any, no_rebinding_witnesses, test_roots_witnesses, Broken, TestRoots};
use super::{index, ContextCloudInformationPoint};

/// The statements the adapter has an edit side for (`contracts.STATEMENTS`).
const STATEMENTS: [&str; 2] = ["test_roots", "no_rebinding"];

/// One statement of the contract with its state on this call.
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    pub statement: String,
    pub state: String,
    pub what: Option<String>,
}

/// Context Cloud's check of the contract: the digest it was checked on, and each statement's state.
#[derive(Debug, Clone, PartialEq)]
pub struct Checked {
    pub binding: String,
    pub statements: Vec<State>,
}

/// What `_contracts_for` leaves for the journal: the states (none when they could not be had), the statements that hold,
/// those the change breaks, and why a held one is not used.
#[derive(Debug, Clone, Default)]
pub struct Pending {
    pub states: Option<Vec<State>>,
    pub usable: BTreeMap<String, Value>,
    pub broken: Broken,
    pub why_not: BTreeMap<String, String>,
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn plain_integer(value: &Value) -> bool {
    value.is_i64() || value.is_u64()
}

/// `_clean_states`: a `contextcloud contracts --json` answer for the contract, checked.
fn clean_states(raw: &Value, names: &[String]) -> Option<Checked> {
    let object = raw.as_object()?;
    let binding = object.get("binding")?.as_str().filter(|binding| is_digest(binding))?;
    let items = object.get("statements")?.as_array()?;
    if items.len() != names.len() {
        return None;
    }
    let mut out = Vec::new();
    for (name, item) in names.iter().zip(items) {
        let item = item.as_object()?;
        if item.get("statement").and_then(Value::as_str) != Some(name) {
            return None;
        }
        let state = item.get("state").and_then(Value::as_str).filter(|state| ["holds", "broken", "unchecked"].contains(state))?;
        let witness = item.get("witness").filter(|witness| !witness.is_null());
        let reason = item.get("reason").filter(|reason| !reason.is_null());
        let what = if let Some(witness) = witness {
            let witness = witness.as_object()?;
            let (file, what) = (witness.get("file")?.as_str()?, witness.get("what")?.as_str()?);
            let (line, col) = (witness.get("line")?, witness.get("col")?);
            if !plain_integer(line) || !plain_integer(col) {
                return None;
            }
            Some(format!("{file}:{line}:{col} {what}"))
        } else if let Some(reason) = reason {
            Some(reason.as_str()?.to_string())
        } else {
            None
        };
        if state == "broken" && witness.is_none() {
            return None;
        }
        out.push(State { statement: name.clone(), state: state.to_string(), what });
    }
    Some(Checked { binding: binding.to_string(), statements: out })
}

/// `_contracts_cached`'s reading of one cache entry.
fn cached_states(entry: &Value, names: &[String]) -> Option<Checked> {
    let entry = entry.as_object().filter(|entry| entry.len() == 1)?;
    let found = entry.get("contracts")?.as_object()?;
    if found.len() != 2 {
        return None;
    }
    let binding = found.get("binding")?.as_str().filter(|binding| is_digest(binding))?;
    let items = found.get("statements")?.as_array().filter(|items| items.len() == names.len())?;
    let mut out = Vec::new();
    for (name, item) in names.iter().zip(items) {
        let item = item.as_object().filter(|item| item.len() == 3)?;
        if item.get("statement")?.as_str()? != name {
            return None;
        }
        let state = item.get("state")?.as_str().filter(|state| ["holds", "broken", "unchecked"].contains(state))?;
        let what = match item.get("what")? {
            Value::Null => None,
            Value::String(text) => Some(text.clone()),
            _ => return None,
        };
        out.push(State { statement: name.clone(), state: state.to_string(), what });
    }
    Some(Checked { binding: binding.to_string(), statements: out })
}

fn stored_states(checked: &Checked) -> Value {
    json!({"contracts": {"binding": checked.binding, "statements": checked.statements.iter().map(|item| json!({"statement": item.statement, "state": item.state, "what": item.what})).collect::<Vec<_>>()}})
}

/// `disk_shas`: (path, sha256) of each file as the disk holds it now (an empty sha256 for a file that cannot be read).
fn disk_shas(project: &str, files: impl Iterator<Item = String>) -> Vec<(String, String)> {
    files.map(|rel| std::fs::read(std::path::Path::new(project).join(&rel)).map(|data| (rel.clone(), crate::sha256_hex(&data))).unwrap_or((rel, String::new()))).collect()
}

impl ContextCloudInformationPoint {
    pub(super) fn contract_names(&self) -> Vec<String> {
        self.contract.as_ref().and_then(|contract| contract.get("statements")).and_then(Value::as_array).map(|items| items.iter().map(|item| item["statement"].as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
    }

    fn contract_format(&self) -> Value {
        self.contract.as_ref().map(|contract| contract["format"].clone()).unwrap_or(Value::Null)
    }

    /// `contract_rules.text`: the contract handed for one question, the statements it may use.
    fn contract_text_of(&self, statements: &[&Value]) -> String {
        let mut object = Map::new();
        object.insert("format".to_string(), self.contract_format());
        object.insert("statements".to_string(), Value::Array(statements.iter().map(|statement| (*statement).clone()).collect()));
        python_text::dumps_sorted(&Value::Object(object))
    }

    /// `_ask_contracts`: Context Cloud's check of every statement on the index, or none when it did not answer.
    fn ask_contracts(&self, timeout: Duration) -> Option<Checked> {
        let statements: Vec<Value> = self.contract.as_ref()?.get("statements")?.as_array()?.clone();
        let input = self.contract_text_of(&statements.iter().collect::<Vec<_>>());
        let mut argv = program_argv(&self.real_executable);
        argv.extend(["contracts", "--json", "--no-color", "--index", &self.index, "--contract", "-"].map(str::to_string));
        let stdout = answer::run_program(&argv, &self.settings.home, Some(&input), timeout.max(Duration::from_millis(1)))?;
        clean_states(&serde_json::from_slice::<Value>(&stdout).ok()?, &self.contract_names())
    }

    /// `statement_states`: each statement of the contract with its state on this call. `holds` when Context Cloud says
    /// it holds on the index and the disk gives the digest it was checked on, `unbound` when it holds and the digest
    /// differs. Empty with no contract; none when Context Cloud's check could not be had.
    pub(super) fn statement_states(&mut self, facts: &Facts, started: Instant, budget: Duration) -> Option<Vec<State>> {
        self.contract.as_ref()?;
        let signature = index::signature(&self.index);
        let known = self.contract_states.as_ref().is_some_and(|(held, _)| *held == signature);
        if !known {
            let key = crate::sha256_hex(&[signature.as_str(), self.zones_sha.as_str(), "contracts"].join("|").into_bytes());
            let confined = self.confined();
            let names = self.contract_names();
            let mut found = if confined { cache::read_table(&self.settings.home).get(&key).and_then(|entry| cached_states(entry, &names)) } else { None };
            if found.is_none() {
                let left = (started + budget).saturating_duration_since(Instant::now());
                found = self.ask_contracts(left);
                if let (Some(checked), true) = (&found, confined) {
                    cache::put_value(&self.settings.home, &key, stored_states(checked));
                }
            }
            self.contract_states = Some((signature, found));
        }
        let checked = self.contract_states.as_ref().and_then(|(_, found)| found.clone())?;
        let whole = index_digest(facts.shas.iter());
        let on_disk = disk_shas(&self.project, facts.shas.keys().cloned());
        let bound = checked.binding == whole && index_digest(on_disk.iter().map(|(file, sha)| (file, sha))) == whole;
        Some(checked.statements.into_iter().map(|item| if item.state == "holds" && !bound { State { state: "unbound".to_string(), ..item } } else { item }).collect())
    }

    fn roots_of(&self, statement: &Value, facts: &Facts) -> TestRoots {
        let globs: Vec<String> = statement["globs"].as_array().map(|items| items.iter().filter_map(|glob| glob.as_str().map(str::to_string)).collect()).unwrap_or_default();
        TestRoots::new(&globs, &facts.module_of, &facts.symbol_file)
    }

    /// `_contracts_for`: read the contract for the change to `rel`. The statements that hold and are bound and that the change
    /// does not break are the contract each question is asked with, and `zone_contract` is read.
    pub(super) fn contracts_for(&mut self, rel: &str, content: Option<&[u8]>, edited: Option<&str>, started: Instant, budget: Duration) {
        if self.contract.is_none() {
            return;
        }
        let Ok(facts) = self.facts() else { return };
        let states = self.statement_states(&facts, started, budget);
        let Some(states) = states else {
            self.pending_log = Some(Pending::default());
            return;
        };
        let statements: Vec<Value> = self.contract.as_ref().and_then(|contract| contract["statements"].as_array().cloned()).unwrap_or_default();
        let mut usable: BTreeMap<String, Value> = BTreeMap::new();
        let mut why_not: BTreeMap<String, String> = BTreeMap::new();
        for (statement, item) in statements.iter().zip(&states) {
            let name = statement["statement"].as_str().unwrap_or("").to_string();
            if item.state != "holds" || usable.contains_key(&name) {
                continue;
            }
            if !STATEMENTS.contains(&name.as_str()) {
                why_not.insert(name, "the point has no edit side for this statement".to_string());
            } else if name == "test_roots" && self.protected.iter().any(|protected| self.roots_of(statement, &facts).covers(protected)) {
                why_not.insert(name, "a protected name is in the test roots".to_string());
            } else {
                usable.insert(name, statement.clone());
            }
        }
        let (fact, broken) = self.contract_edit(rel, content, edited, &usable, &facts);
        self.contract_fact = fact;
        let asked: Vec<&Value> = usable.iter().filter(|(name, _)| !broken.contains_key(*name)).map(|(_, statement)| statement).collect();
        self.contract_text = if asked.is_empty() { String::new() } else { self.contract_text_of(&asked) };
        self.pending_log = Some(Pending { states: Some(states), usable, broken, why_not });
    }

    /// `_contract_edit`: (`zone_contract`, {statement: witness}) of the change to `rel` for the statements that hold and are
    /// bound. An edit inside a held test_roots breaks neither statement. Any other edit breaks a statement when its new
    /// text adds a witness of it, and reads `unknown` when it is not a Python file, no text was handed, or a text does not parse.
    fn contract_edit(&self, rel: &str, old: Option<&[u8]>, edited: Option<&str>, usable: &BTreeMap<String, Value>, facts: &Facts) -> (String, Broken) {
        if usable.is_empty() {
            return ("none".to_string(), Broken::new());
        }
        let roots = usable.get("test_roots").map(|statement| self.roots_of(statement, facts));
        if roots.as_ref().is_some_and(|roots| rel.ends_with(".py") && matches_any(rel, &roots.globs)) {
            return ("none".to_string(), Broken::new());
        }
        let (true, Some(edited)) = (rel.ends_with(".py"), edited) else { return ("unknown".to_string(), Broken::new()) };
        let parsed = (|| -> Result<(pyast::Tree, pyast::Tree), ReadError> {
            let before = String::from_utf8(old.unwrap_or(b"").to_vec()).map_err(|_| ReadError::Lines("not utf-8"))?;
            Ok((pyast::parse(&before).map_err(|error| ReadError::Parse(error.0))?, pyast::parse(edited).map_err(|error| ReadError::Parse(error.0))?))
        })();
        let Ok((old_tree, new_tree)) = parsed else { return ("unknown".to_string(), Broken::new()) };
        let module = facts.module_of.get(rel).cloned().unwrap_or_else(|| {
            let stem = rel.strip_suffix(".py").unwrap_or(rel);
            let stem = stem.strip_suffix("/__init__").unwrap_or(stem);
            let mut roots_by_length: Vec<&String> = facts.roots.iter().collect();
            roots_by_length.sort_by_key(|root| std::cmp::Reverse(root.len()));
            let root = roots_by_length.into_iter().find(|root| root.is_empty() || stem.starts_with(&format!("{root}/"))).cloned().unwrap_or_default();
            (if root.is_empty() { stem.to_string() } else { stem[root.len() + 1..].to_string() }).replace('/', ".")
        });
        let seen = pyast::on_large_stack(|| {
            let mut found = Broken::new();
            if let Some(roots) = &roots {
                let witnesses = added(&test_roots_witnesses(&old_tree, rel, &module, roots), &test_roots_witnesses(&new_tree, rel, &module, roots));
                if let Some(first) = witnesses.first() {
                    found.insert("test_roots".to_string(), first.clone());
                }
            }
            if usable.contains_key("no_rebinding") {
                let witnesses = added(&no_rebinding_witnesses(&old_tree), &no_rebinding_witnesses(&new_tree));
                if let Some(first) = witnesses.first() {
                    found.insert("no_rebinding".to_string(), first.clone());
                }
            }
            found
        });
        let Ok(found) = seen else { return ("unknown".to_string(), Broken::new()) };
        let broken = found;
        (if broken.is_empty() { "none" } else { "breaks" }.to_string(), broken)
    }

    /// `_contract_log`: merge one path's statements into `contract_log`: each statement's state, whether an answer used it,
    /// whether the change breaks it, and the witness or reason.
    pub(super) fn merge_contract_log(&mut self) {
        if self.contract.is_none() {
            return;
        }
        let pending = self.pending_log.clone().unwrap_or_default();
        for (position, name) in self.contract_names().into_iter().enumerate() {
            let state = pending.states.as_ref().map_or("unknown".to_string(), |states| states[position].state.clone());
            let mut what = pending.states.as_ref().and_then(|states| states[position].what.clone());
            if let Some(witness) = pending.broken.get(&name) {
                what = Some(witness.clone());
            } else if let Some(reason) = pending.why_not.get(&name) {
                what = Some(reason.clone());
            }
            let used = self.used.contains(&name) && pending.usable.contains_key(&name);
            let breaks = pending.broken.contains_key(&name);
            let entry = json!({"statement": name, "state": state, "used": used, "breaks": breaks, "what": what});
            match self.contract_log.iter_mut().find(|held| held["statement"] == name.as_str()) {
                None => self.contract_log.push(entry),
                Some(same) => {
                    same["used"] = Value::Bool(same["used"].as_bool().unwrap_or(false) || used);
                    same["breaks"] = Value::Bool(same["breaks"].as_bool().unwrap_or(false) || breaks);
                    if breaks && same["what"].as_str().is_none_or(str::is_empty) {
                        same["what"] = entry["what"].clone();
                    }
                    if same["state"] != entry["state"] {
                        let merged = if same["state"] == "unknown" || entry["state"] == "unknown" { Value::from("unknown") } else { same["state"].clone() };
                        same["state"] = merged;
                    }
                }
            }
        }
    }
}
