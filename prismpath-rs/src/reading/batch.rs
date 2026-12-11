// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The line protocol the differential harness speaks (`formal/diff/classifier_diff.py`): one JSON case per line in, one
//! JSON answer per line out.
//!
//! A case carries the input and the observations the Python recorded for it (disk facts, zone answers, the hook's
//! directory facts) as tables. The reading is made from those tables alone. A fact the tables do not hold is named in a
//! `missing` answer, and the harness asks its provider for it and sends the case again, as it does the Lean oracle.

use std::collections::HashMap;
use std::io::{BufRead, Write};

use serde_json::{json, Map, Value};

use super::classify::classify;
use super::hook::{hook_call, hook_reading};
use super::http;
use super::mcp;
use super::session;
use super::{Config, DiskFacts, Facts, Reading, Zones};

/// The facts of one case, answered from the recorded tables and remembering which ones were asked and not found.
#[derive(Default)]
struct Recorded {
    disk: HashMap<String, DiskFacts>,
    inside: HashMap<(String, String), bool>,
    same: HashMap<(String, String), bool>,
    exists: HashMap<String, bool>,
    zone: HashMap<String, String>,
    missing_disk: Vec<String>,
    missing_inside: Vec<(String, String)>,
    missing_same: Vec<(String, String)>,
    missing_exists: Vec<String>,
    missing_zone: Vec<String>,
}

impl Facts for Recorded {
    fn disk(&mut self, raw: &str) -> DiskFacts {
        match self.disk.get(raw) {
            Some(found) => *found,
            None => {
                self.missing_disk.push(raw.to_string());
                DiskFacts::default()
            }
        }
    }
    fn zone(&mut self, raw: &str) -> String {
        match self.zone.get(raw) {
            Some(found) => found.clone(),
            None => {
                self.missing_zone.push(raw.to_string());
                "unknown".to_string()
            }
        }
    }
    fn inside(&mut self, path: &str, root: &str) -> bool {
        let key = (path.to_string(), root.to_string());
        match self.inside.get(&key) {
            Some(found) => *found,
            None => {
                self.missing_inside.push(key);
                false
            }
        }
    }
    fn same(&mut self, path: &str, root: &str) -> bool {
        let key = (path.to_string(), root.to_string());
        match self.same.get(&key) {
            Some(found) => *found,
            None => {
                self.missing_same.push(key);
                false
            }
        }
    }
    fn exists(&mut self, path: &str) -> bool {
        match self.exists.get(path) {
            Some(found) => *found,
            None => {
                self.missing_exists.push(path.to_string());
                false
            }
        }
    }
}

fn flag(row: &[Value], at: usize) -> bool {
    row.get(at).and_then(Value::as_bool).unwrap_or(false)
}

fn text(row: &[Value], at: usize) -> String {
    row.get(at).and_then(Value::as_str).unwrap_or("").to_string()
}

fn rows<'a>(doc: &'a Value, key: &str) -> Vec<&'a [Value]> {
    doc.get(key).and_then(Value::as_array).map(|list| list.iter().filter_map(|row| row.as_array().map(Vec::as_slice)).collect()).unwrap_or_default()
}

/// The recorded tables of a case. A disk row is `[raw, inside, toolchain, symlink, control, holder]` and may add
/// `dependency` and `git_dir`, which the Lean oracle's rows do not have.
fn recorded_tables(doc: &Value) -> Recorded {
    let mut tables = Recorded::default();
    for row in rows(doc, "disk") {
        let facts = DiskFacts {
            inside: flag(row, 1),
            toolchain: flag(row, 2),
            symlink: flag(row, 3),
            control: flag(row, 4),
            holder: flag(row, 5),
            dependency: flag(row, 6),
            git_dir: flag(row, 7),
        };
        tables.disk.insert(text(row, 0), facts);
    }
    for row in rows(doc, "inside") {
        tables.inside.insert((text(row, 0), text(row, 1)), flag(row, 2));
    }
    for row in rows(doc, "same") {
        tables.same.insert((text(row, 0), text(row, 1)), flag(row, 2));
    }
    for row in rows(doc, "exists") {
        tables.exists.insert(text(row, 0), flag(row, 1));
    }
    for row in rows(doc, "zone") {
        tables.zone.insert(text(row, 0), text(row, 1));
    }
    tables
}

/// The remotes and hosts a case allows. The hosts ride in the same list with a `-host:` prefix, as the Lean oracle reads them.
fn config_of(doc: &Value, is_hook: bool) -> Config {
    let mut config = Config::bare();
    config.zones = Zones::Asked;
    if is_hook {
        return config;
    }
    for entry in doc.get("remotes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        match entry.strip_prefix("-host:") {
            Some(host) => config.allowed_hosts.push(host.to_string()),
            None => config.allowed_remotes.push(entry.to_string()),
        }
    }
    config
}

fn missing_answer(id: &Value, tables: &Recorded) -> Option<Value> {
    let nothing_missing = tables.missing_disk.is_empty()
        && tables.missing_inside.is_empty()
        && tables.missing_same.is_empty()
        && tables.missing_exists.is_empty()
        && tables.missing_zone.is_empty();
    if nothing_missing {
        return None;
    }
    let pairs = |list: &[(String, String)]| list.iter().map(|(first, second)| json!([first, second])).collect::<Vec<Value>>();
    Some(json!({"id": id, "missing": {
        "disk": tables.missing_disk, "inside": pairs(&tables.missing_inside), "same": pairs(&tables.missing_same),
        "exists": tables.missing_exists, "zone": tables.missing_zone}}))
}

/// The reading of an HTTP request case: `{"method", "target", "headers", "body_length", "routes", "workload", "agent"}`.
/// A route table that does not load answers `{"route_error": true}`.
fn http_result(input: &Value) -> Value {
    let null = Value::Null;
    let routes = match http::Routes::from_doc(input.get("routes").unwrap_or(&null)) {
        Ok(routes) => routes,
        Err(_) => return json!({"route_error": true}),
    };
    let body_length = input.get("body_length").and_then(Value::as_u64);
    let headers = input.get("headers").unwrap_or(&null);
    let values = |name: &str| headers.get(name).and_then(Value::as_array).map(|list| list.iter().filter_map(Value::as_str).collect::<Vec<_>>()).unwrap_or_default();
    let reading = http::read(
        input.get("method").unwrap_or(&null),
        input.get("target").unwrap_or(&null),
        headers,
        &routes,
        body_length,
        input.get("workload").and_then(Value::as_str),
        input.get("agent").and_then(Value::as_str),
    );
    let declared = http::declared_length(&values("content-length"), &values("transfer-encoding"));
    json!({"reading": reading, "declared_length": declared})
}

/// One journal line folded into a session's counts: `{"counts": {"changes", "shell"}, "refused", "reading"}`.
fn session_result(input: &Value) -> Value {
    let null = Value::Null;
    let counts = input.get("counts").unwrap_or(&null);
    let before = session::Counts {
        changes: counts.get("changes").and_then(Value::as_u64).map_or(0, |changes| u8::from(changes != 0)),
        shell: counts.get("shell").and_then(Value::as_u64).unwrap_or(0),
    };
    let refused = input.get("refused").and_then(Value::as_bool).unwrap_or(false);
    let after = session::step(before, refused, input.get("reading").unwrap_or(&null));
    let (changes, shell) = session::fields(after);
    json!({"counts": {"changes": after.changes, "shell": after.shell}, "session_protected_changes": changes, "session_shell_runs": shell})
}

/// The answer to one case line: the call and workspace where the kind makes one, and the reading, or the facts missing.
pub fn answer_line(line: &str) -> Value {
    let doc: Value = match serde_json::from_str(line) {
        Ok(doc) => doc,
        Err(error) => return json!({"error": error.to_string()}),
    };
    let id = doc.get("id").cloned().unwrap_or(Value::Null);
    let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("call");
    let nonscalar = doc.get("nonscalar").and_then(Value::as_bool).unwrap_or(false);
    let input = doc.get("input").cloned().unwrap_or(Value::Null);
    let proc_cwd = doc.get("proc_cwd").and_then(Value::as_str).unwrap_or("");
    let server_cwd = doc.get("server_cwd").and_then(Value::as_str).unwrap_or("");
    let project_dir = doc.get("project_dir").and_then(Value::as_str);
    if kind == "http" || kind == "session" {
        let result = if kind == "http" { http_result(&input) } else { session_result(&input) };
        return json!({"id": id, "result": result});
    }
    let config = config_of(&doc, kind == "hook");
    let mut tables = recorded_tables(&doc);
    let mut answer = Map::new();
    answer.insert("id".to_string(), id.clone());
    let reading: Reading;
    if nonscalar {
        reading = Reading::unknown();
        if kind != "call" {
            answer.insert("call".to_string(), json!({"tool": "unknown", "args": {}}));
        }
        if kind == "hook" {
            answer.insert("workspace".to_string(), json!(project_dir.filter(|dir| !dir.is_empty()).unwrap_or(proc_cwd)));
        }
    } else {
        match kind {
            "hook" => {
                let hook = hook_call(&input, project_dir, proc_cwd, &mut tables);
                reading = hook_reading(&input, &hook, &config, &mut tables);
                answer.insert("call".to_string(), hook.call);
                answer.insert("workspace".to_string(), json!(hook.workspace));
            }
            "request" => {
                let method = input.get("method").unwrap_or(&Value::Null);
                let call = mcp::request_call(method, input.get("params").unwrap_or(&Value::Null), server_cwd);
                reading = classify(&call, &config, &mut tables);
                answer.insert("call".to_string(), call);
            }
            "mcp" => {
                let call = mcp::classifier_call(&input, server_cwd);
                reading = classify(&call, &config, &mut tables);
                answer.insert("call".to_string(), call);
            }
            _ => reading = classify(&input, &config, &mut tables),
        }
    }
    if let Some(missing) = missing_answer(&id, &tables) {
        return missing;
    }
    answer.insert("reading".to_string(), reading.to_value());
    Value::Object(answer)
}

/// Read cases from `input` and write one answer line each to `output`, until the input ends.
pub fn run_batch(input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        writeln!(output, "{}", answer_line(&line))?;
    }
    Ok(())
}
