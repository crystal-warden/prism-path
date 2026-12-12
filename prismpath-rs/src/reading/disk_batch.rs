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
use super::zone::{self, Evidence, InformationPoint, InformationPointFailure, Reach, ZoneSource};
use super::{Config, Raised, Reading, Zones};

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
pub struct ScriptedInformationPoint {
    script: Value,
    pub notes: Vec<String>,
}

impl ScriptedInformationPoint {
    pub fn new(script: Value) -> ScriptedInformationPoint {
        ScriptedInformationPoint { script, notes: Vec::new() }
    }

    fn lookup(&self, table: &str, raw: &str, default: Option<&str>) -> Option<Result<Value, InformationPointFailure>> {
        let entries = self.script.get(table)?.as_object()?;
        let found = entries.get(raw).or_else(|| default.and_then(|key| self.script.get(key)));
        match found {
            Some(answer) if answer.get("$raise").is_some() => Some(Err(InformationPointFailure)),
            Some(answer) => Some(Ok(answer.clone())),
            None => Some(Err(InformationPointFailure)),
        }
    }
}

impl InformationPoint for ScriptedInformationPoint {
    fn reach(&mut self, raw: &str) -> Result<Value, InformationPointFailure> {
        self.lookup("reach", raw, Some("reach_default")).unwrap_or(Err(InformationPointFailure))
    }

    fn contract_of(&mut self, raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        self.lookup("contract", raw, Some("contract_default"))
    }

    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        let answer = self.lookup("facts", raw, None)?;
        Some(answer.map(|value| Evidence {
            readings: value.get("readings").cloned().unwrap_or(Value::Null),
            stats: value.get("stats").cloned().unwrap_or(Value::Null),
        }))
    }

    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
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

fn pathtext_request(request: &Value) -> Value {
    let input = bytes_of_hex(request.get("hex").and_then(Value::as_str).unwrap_or(""));
    json!({"normpath": hex_of(&posix::normpath(&input)), "pure": hex_of(&posix::pure_str(&input))})
}

fn shlex_request(request: &Value) -> Value {
    match super::shell::split(request.get("text").and_then(Value::as_str).unwrap_or("")) {
        Ok(words) => json!({"words": words}),
        Err(Raised) => json!({"error": true}),
    }
}

/// The reading and the notes of one tree request.
fn tree_request(request: &Value) -> Value {
    let config = disk_config(request.get("config").unwrap_or(&Value::Null));
    let mut information_point = ScriptedInformationPoint::new(request.get("information_point").cloned().unwrap_or(Value::Null));
    let source = match request.get("zones").and_then(Value::as_str) {
        Some("none") => ZoneSource::NoneDeclared,
        Some("point") => ZoneSource::InformationPoint(&mut information_point),
        _ => ZoneSource::Unset,
    };
    let mut reader = DiskReader::new(config, source);
    let mut answer = Map::new();
    let raws: Vec<&str> = request.get("disk").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    answer.insert("disk".to_string(), Value::Array(raws.iter().map(|raw| flags(reader.disk_facts(raw.as_bytes()))).collect()));
    if request.get("programs").and_then(Value::as_bool).unwrap_or(false) {
        answer.insert("programs".to_string(), json!(reader.hook_programs().iter().map(|path| hex_of(path)).collect::<Vec<_>>()));
    }
    let resolved: Vec<String> = text_list(request.get("realpaths")).iter().map(|raw| hex_of(&posix::realpath(raw))).collect();
    answer.insert("realpaths".to_string(), json!(resolved));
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
    answer.insert("notes".to_string(), json!(information_point.notes));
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
    let mut information_point = ScriptedInformationPoint::new(request.get("information_point").cloned().unwrap_or(Value::Null));
    let mut source = match request.get("zones").and_then(Value::as_str) {
        Some("none") => ZoneSource::NoneDeclared,
        Some("point") => ZoneSource::InformationPoint(&mut information_point),
        _ => ZoneSource::Unset,
    };
    let call = request.get("call").unwrap_or(&Value::Null);
    let reading = reading_of(request.get("reading").unwrap_or(&Value::Null));
    let (fields, disagreements) = zone::evidence_details(call, &reading, &mut source);
    let (reach, name) = zone::zone_of(call, &reading, &mut source);
    json!({"evidence": fields, "disagreements": disagreements, "zone_of": [reach, name], "notes": information_point.notes})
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

#[cfg(feature = "merkle")]
mod controls_ops {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    use serde_json::{json, Value};

    use super::{hex_of, text_list};

    /// The group and other write bits a process umask decides. A snapshot leaves them out, so a tree built under any
    /// umask reads the same (`disk_answers._snapshot` does the same).
    const UMASK_BITS: u32 = 0o022;
    use crate::reading::controls::{self, Controls, Found};
    use crate::reading::Raised;
    use crate::reading::posix;

    /// A path with the tree's directory written `{root}`, as hex.
    fn stripped(path: &[u8], root: &[u8]) -> String {
        hex_of(&replace_root(path, root))
    }

    /// The bytes with each place the tree's directory appears written `{root}`.
    fn replace_root(path: &[u8], root: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(path.len());
        let mut at = 0;
        while at < path.len() {
            if !root.is_empty() && path[at..].starts_with(root) {
                out.extend_from_slice(b"{root}");
                at += root.len();
            } else {
                out.push(path[at]);
                at += 1;
            }
        }
        out
    }

    fn found_of(found: &Found, root: &[u8]) -> Value {
        let list = |paths: &[Vec<u8>]| paths.iter().map(|path| stripped(path, root)).collect::<Vec<_>>();
        let mut seeds: Vec<Value> = found.seed_bytes.iter().map(|(path, seed)| json!([stripped(path, root), hex_of(seed)])).collect();
        seeds.sort_by_key(|seed| seed.to_string());
        json!({"binds": list(&found.binds), "create_files": list(&found.create_files), "create_dirs": list(&found.create_dirs), "seed_bytes": seeds,
               "workspace": stripped(&found.workspace, root), "pins": list(&found.pins)})
    }

    fn snapshot(top: &[u8], root: &[u8]) -> Value {
        let mut rows: Vec<Value> = Vec::new();
        posix::walk(top, |listing| {
            for name in listing.dirs.iter().chain(listing.files.iter()) {
                let path = posix::join(&listing.here, name);
                let Ok(info) = std::fs::symlink_metadata(posix::os_str(&path)) else {
                    continue;
                };
                let mode = info.mode() & 0o7777 & !UMASK_BITS;
                let kind = info.file_type();
                if kind.is_symlink() {
                    let target = std::fs::read_link(posix::os_str(&path)).map(|found| found.as_os_str().as_bytes().to_vec()).unwrap_or_default();
                    rows.push(json!([stripped(&path, root), "l", mode, stripped(&target, root)]));
                } else if kind.is_dir() {
                    rows.push(json!([stripped(&path, root), "d", mode, ""]));
                } else if is_marker_name(name) {
                    rows.push(json!([stripped(&posix::join(&listing.here, b"<key>.<pid>.<token>.json"), root), "f", mode, "marker"]));
                } else {
                    let data: Vec<u8> = std::fs::read(posix::os_str(&path)).unwrap_or_default().into_iter().take(1 << 20).collect();
                    let data = replace_root(&data, root);
                    let shown = if data.len() <= 64 { hex_of(&data) } else { String::new() };
                    rows.push(json!([stripped(&path, root), "f", mode, format!("{}:{shown}", data.len())]));
                }
            }
            false
        });
        rows.sort_by_key(|row| row.to_string());
        Value::Array(rows)
    }

    /// `<24 hex digits>.<digits>.<hex digits>.json`, the name of a marker file.
    fn is_marker_name(name: &[u8]) -> bool {
        let plain = String::from_utf8_lossy(name);
        let parts: Vec<&str> = plain.split('.').collect();
        parts.len() == 4
            && parts[0].len() == 24
            && parts[0].bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            && !parts[1].is_empty()
            && parts[1].bytes().all(|byte| byte.is_ascii_digit())
            && !parts[2].is_empty()
            && parts[2].bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            && parts[3] == "json"
    }

    fn markers(directory: &[u8], root: &[u8]) -> Value {
        let Some(mut names) = posix::listdir(directory) else {
            return json!([]);
        };
        names.sort();
        let mut rows: Vec<Value> = Vec::new();
        for name in names {
            let text = std::fs::read(posix::os_str(&posix::join(directory, &name))).unwrap_or_default();
            let mut shown = String::from_utf8_lossy(&text).replace(&String::from_utf8_lossy(root).to_string(), "{root}");
            shown = shown.replace(&format!("\"pid\": {}", std::process::id()), "\"pid\": \"self\"");
            let plain = String::from_utf8_lossy(&name).to_string();
            rows.push(json!([if is_marker_name(&name) { "<key>.<pid>.<token>.json".to_string() } else { plain }, shown]));
        }
        rows.sort_by_key(|row| row.to_string());
        Value::Array(rows)
    }

    pub fn request(request: &Value) -> Value {
        let text = |name: &str| request.get(name).and_then(Value::as_str).map(|value| value.as_bytes().to_vec());
        let root = text("strip").unwrap_or_default();
        let workspace = text("workspace").unwrap_or_default();
        let extra = text_list(request.get("extra"));
        let directory = text("marker_dir");
        let mut answer = serde_json::Map::new();
        match request.get("action").and_then(Value::as_str).unwrap_or("") {
            "discover" => {
                answer.insert("found".to_string(), controls::discover(&workspace, &extra).map(|found| found_of(&found, &root)).unwrap_or(Value::Null));
            }
            action @ ("prepare" | "prepare_remove") => {
                let mut out = Controls::default();
                match controls::prepare(&workspace, &mut out, directory.as_deref(), &extra) {
                    Ok(found) => {
                        answer.insert("found".to_string(), found_of(&found, &root));
                        let list = |paths: &[Vec<u8>]| paths.iter().map(|path| stripped(path, &root)).collect::<Vec<_>>();
                        answer.insert(
                            "out".to_string(),
                            json!({"binds": list(&out.binds), "created_files": list(&out.created_files), "created_dirs": list(&out.created_dirs), "pins": list(&out.pins), "marker": out.marker.is_some()}),
                        );
                        if action == "prepare_remove" {
                            out.remove_created();
                            answer.insert("removed_marker".to_string(), json!(out.marker.is_none()));
                        }
                    }
                    Err(Raised) => {
                        answer.insert("error".to_string(), json!(true));
                    }
                }
            }
            "sweep" => controls::sweep_stale(&workspace, directory.as_deref(), &extra),
            "pin" => {
                let binds = text_list(request.get("binds"));
                let gitdirs = text_list(request.get("gitdirs"));
                answer.insert("pins".to_string(), json!(controls::pin_dirs(&workspace, &binds, &gitdirs).iter().map(|path| stripped(path, &root)).collect::<Vec<_>>()));
            }
            "held" => {
                let held = text_list(request.get("paths")).iter().map(|path| controls::held_path(path, &workspace).map(|found| stripped(&found, &root))).collect::<Vec<_>>();
                answer.insert("held".to_string(), json!(held));
                let named = text_list(request.get("named")).iter().map(|name| controls::extra_path(name, &workspace).map(|(path, parent)| vec![stripped(&path, &root), stripped(&parent, &root)])).collect::<Vec<_>>();
                answer.insert("extra_path".to_string(), json!(named));
            }
            "read_only" => {
                answer.insert("read_only".to_string(), json!(text_list(request.get("paths")).iter().map(|path| controls::on_read_only_mount(path)).collect::<Vec<_>>()));
            }
            _ => {}
        }
        if let Some(directory) = request.get("marker_dir").and_then(Value::as_str) {
            answer.insert("markers".to_string(), markers(directory.as_bytes(), &root));
        }
        if let Some(top) = text("snapshot") {
            answer.insert("snapshot".to_string(), snapshot(&top, &root));
        }
        Value::Object(answer)
    }
}

#[cfg(feature = "merkle")]
fn controls_request(request: &Value) -> Value {
    controls_ops::request(request)
}

#[cfg(not(feature = "merkle"))]
fn controls_request(_request: &Value) -> Value {
    json!({"error": "the controls port needs the merkle feature"})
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
        Some("pathtext") => pathtext_request(&request),
        Some("shlex") => shlex_request(&request),
        Some("tree") => tree_request(&request),
        Some("zone") => zone_request(&request),
        Some("clean") => clean_request(&request),
        Some("controls") => controls_request(&request),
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
