// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The line protocol the disk parity tests speak: one JSON request per line in, one JSON answer per line out.
//!
//! Python and Rust each read the same real directory tree and must answer the same. A request names the tree's paths and the
//! questions to ask of it (disk facts of paths, the hook's programs, the walks, the reading of calls and hook inputs, the
//! zone evidence), and the answer holds each reading. A path that may not be UTF-8 travels as hex. The tree itself is built by
//! the caller from data (`prismpath/portable/conformance/disk.json`), so nothing here makes a file. The scripted information
//! point answers from the request, as the Python one in `prismpath/portable/disk_answers.py` does.

use std::io::{BufRead, Write};

use serde_json::{json, Map, Value};

use super::classify::classify;
use super::disk::{git_sub_dirs, walk_names, DiskConfig, DiskReader};
use super::hook::{hook_call, hook_reading};
use super::posix::{self, Bytes};
use super::unicode::fold;
use super::zone::{self, Evidence, InformationPoint, PointFailure, Reach, ZoneSource};
use super::{Config, Reading, Zones};

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes_of_hex(text: &str) -> Bytes {
    (0..text.len() / 2).filter_map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).ok()).collect()
}

fn text_list(value: Option<&Value>) -> Vec<Bytes> {
    value.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(|text| text.as_bytes().to_vec()).collect()
}

/// An information point that answers from a table in the request. A table that is `null` is a method the point does not have.
pub struct ScriptedPoint {
    script: Value,
    pub notes: Vec<String>,
}

impl ScriptedPoint {
    pub fn new(script: Value) -> ScriptedPoint {
        ScriptedPoint { script, notes: Vec::new() }
    }

    fn lookup(&self, table: &str, raw: &str, default: Option<&str>) -> Option<Result<Value, PointFailure>> {
        let entries = self.script.get(table)?.as_object()?;
        let found = entries.get(raw).or_else(|| default.and_then(|key| self.script.get(key)));
        match found {
            Some(answer) if answer.get("$raise").is_some() => Some(Err(PointFailure)),
            Some(answer) => Some(Ok(answer.clone())),
            None => Some(Err(PointFailure)),
        }
    }
}

impl InformationPoint for ScriptedPoint {
    fn reach(&mut self, raw: &str) -> Result<Value, PointFailure> {
        self.lookup("reach", raw, Some("reach_default")).unwrap_or(Err(PointFailure))
    }

    fn contract_of(&mut self, raw: &str) -> Option<Result<Value, PointFailure>> {
        self.lookup("contract", raw, Some("contract_default"))
    }

    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, PointFailure>> {
        let answer = self.lookup("facts", raw, None)?;
        Some(answer.map(|value| Evidence {
            readings: value.get("readings").cloned().unwrap_or(Value::Null),
            stats: value.get("stats").cloned().unwrap_or(Value::Null),
        }))
    }

    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, PointFailure>> {
        let answer = self.lookup("names", raw, None)?;
        Some(answer.map(|value| {
            let reach = value.get("reach").cloned().unwrap_or(Value::Null);
            let names = value.get("names").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
            (reach, names)
        }))
    }

    fn note_unknown(&mut self, reason: &str) {
        self.notes.push(reason.to_string());
    }

    fn control_paths(&self) -> Vec<Vec<u8>> {
        text_list(self.script.get("control_paths"))
    }
}

fn disk_config(spec: &Value) -> DiskConfig {
    let workspace = spec.get("workspace").and_then(Value::as_str).unwrap_or("/");
    let home = spec.get("home").and_then(Value::as_str);
    DiskConfig::new(workspace.as_bytes(), &text_list(spec.get("toolchain")), home.map(str::as_bytes), &text_list(spec.get("hook_code")))
}

fn flags(facts: super::DiskFacts) -> Value {
    json!([facts.inside, facts.toolchain, facts.symlink, facts.control, facts.holder, facts.dependency, facts.git_dir])
}

fn fold_request(request: &Value) -> Value {
    let input = bytes_of_hex(request.get("hex").and_then(Value::as_str).unwrap_or(""));
    json!({"hex": hex_of(&fold(&input))})
}

fn path_request(request: &Value) -> Value {
    let input = bytes_of_hex(request.get("hex").and_then(Value::as_str).unwrap_or(""));
    json!({"realpath": hex_of(&posix::realpath(&input)), "normpath": hex_of(&posix::normpath(&input)), "pure": hex_of(&posix::pure_str(&input))})
}

fn shlex_request(request: &Value) -> Value {
    match super::shell::split(request.get("text").and_then(Value::as_str).unwrap_or("")) {
        Ok(words) => json!({"words": words}),
        Err(()) => json!({"error": true}),
    }
}

/// The reading and the notes of one tree request.
fn tree_request(request: &Value) -> Value {
    let config = disk_config(request.get("config").unwrap_or(&Value::Null));
    let mut point = ScriptedPoint::new(request.get("point").cloned().unwrap_or(Value::Null));
    let source = match request.get("zones").and_then(Value::as_str) {
        Some("none") => ZoneSource::NoneDeclared,
        Some("point") => ZoneSource::Point(&mut point),
        _ => ZoneSource::Unset,
    };
    let mut reader = DiskReader::new(config, source);
    let mut answer = Map::new();
    let raws: Vec<&str> = request.get("disk").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    answer.insert("disk".to_string(), Value::Array(raws.iter().map(|raw| flags(reader.disk_facts(raw.as_bytes()))).collect()));
    if request.get("programs").and_then(Value::as_bool).unwrap_or(false) {
        answer.insert("programs".to_string(), json!(reader.hook_programs().iter().map(|path| hex_of(path)).collect::<Vec<_>>()));
    }
    let tops = text_list(request.get("walk"));
    answer.insert("walk".to_string(), Value::Array(tops.iter().map(|top| json!(walk_names(top).iter().map(|path| hex_of(path)).collect::<Vec<_>>())).collect()));
    let roots = text_list(request.get("git_sub_dirs"));
    answer.insert(
        "git_sub_dirs".to_string(),
        Value::Array(roots.iter().map(|root| json!(git_sub_dirs(root).iter().map(|(path, worktree)| json!([hex_of(path), worktree])).collect::<Vec<_>>())).collect()),
    );
    let mode = reader.zones();
    let classifier_config = Config { allowed_remotes: Vec::new(), allowed_hosts: Vec::new(), zones: mode };
    let calls: Vec<&Value> = request.get("calls").and_then(Value::as_array).into_iter().flatten().collect();
    answer.insert("calls".to_string(), Value::Array(calls.iter().map(|call| classify(call, &classifier_config, &mut reader).to_value()).collect()));
    let hooks: Vec<&Value> = request.get("hooks").and_then(Value::as_array).into_iter().flatten().collect();
    let mut hook_answers = Vec::new();
    for hook_input in hooks {
        let input = hook_input.get("input").unwrap_or(&Value::Null);
        let project_dir = hook_input.get("project_dir").and_then(Value::as_str);
        let hook = hook_call(input, project_dir, "/", &mut reader);
        let reading = hook_reading(input, &hook, &Config { zones: mode, ..Config::bare() }, &mut reader);
        hook_answers.push(json!({"call": hook.call, "workspace": hook.workspace, "reading": reading.to_value()}));
    }
    answer.insert("hooks".to_string(), Value::Array(hook_answers));
    drop(reader);
    answer.insert("notes".to_string(), json!(point.notes));
    Value::Object(answer)
}

fn reading_of(value: &Value) -> Reading {
    let mut reading = Reading::unknown();
    let text = |name: &str| value.get(name).and_then(Value::as_str).unwrap_or("none");
    reading.tool = static_of(text("tool"));
    reading.command_class = static_of(text("command_class"));
    reading.git_op = static_of(text("git_op"));
    reading.zone_reach = static_of(text("zone_reach"));
    reading
}

fn static_of(word: &str) -> &'static str {
    const WORDS: [&str; 14] = [
        "none", "unknown", "run_command", "git", "read_file", "write_file", "list_dir", "delete_path", "mutating", "read_only", "local_write", "protected", "connect", "network",
    ];
    WORDS.iter().find(|known| **known == word).copied().unwrap_or("none")
}

/// The zone functions on a reading and a scripted point: the evidence fields, the zone name, the three cleaners.
fn zone_request(request: &Value) -> Value {
    let mut point = ScriptedPoint::new(request.get("point").cloned().unwrap_or(Value::Null));
    let mut source = match request.get("zones").and_then(Value::as_str) {
        Some("none") => ZoneSource::NoneDeclared,
        Some("point") => ZoneSource::Point(&mut point),
        _ => ZoneSource::Unset,
    };
    let call = request.get("call").unwrap_or(&Value::Null);
    let reading = reading_of(request.get("reading").unwrap_or(&Value::Null));
    let (fields, disagreements) = zone::evidence_details(call, &reading, &mut source);
    let (reach, name) = zone::zone_of(call, &reading, &mut source);
    drop(source);
    json!({"evidence": fields, "disagreements": disagreements, "zone_of": [reach, name], "notes": point.notes})
}

fn clean_request(request: &Value) -> Value {
    let null = Value::Null;
    let raw = request.get("raw").unwrap_or(&null);
    json!({
        "engine_disagreements": zone::clean_engine_disagreements(raw),
        "zone_contracts": zone::clean_zone_contracts(raw),
        "zone_unknown": zone::clean_zone_unknown(raw, request.get("reasons").unwrap_or(&null)),
    })
}

/// The answer to one request line.
pub fn answer_line(line: &str) -> Value {
    let request: Value = match serde_json::from_str(line) {
        Ok(request) => request,
        Err(error) => return json!({"error": error.to_string()}),
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match request.get("op").and_then(Value::as_str) {
        Some("fold") => fold_request(&request),
        Some("path") => path_request(&request),
        Some("shlex") => shlex_request(&request),
        Some("tree") => tree_request(&request),
        Some("zone") => zone_request(&request),
        Some("clean") => clean_request(&request),
        _ => return json!({"id": id, "error": "unknown op"}),
    };
    json!({"id": id, "result": result})
}

/// Read requests from `input` and write one answer line each to `output`, until the input ends.
pub fn run_batch(input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if !line.is_empty() {
            writeln!(output, "{}", answer_line(&line))?;
        }
    }
    Ok(())
}

/// The zone mode a request names, for a caller that builds its own reader.
pub fn zones_named(name: &str) -> Zones {
    match name {
        "none" => Zones::NoneDeclared,
        "point" => Zones::Asked,
        _ => Zones::Unset,
    }
}
