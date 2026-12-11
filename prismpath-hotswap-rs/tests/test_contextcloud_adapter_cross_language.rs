// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust Context Cloud adapter against the Python adapter, over the same worlds.
//!
//! A world is a small project, an index of it in the shape Context Cloud writes and the stand in `contextcloud` program of
//! `prismpath/tests/test_zones.py`. The Python probe (`prismpath/tests/cc_adapter_probe.py`) builds each world and
//! describes it as JSON. The Rust adapter is built from that description and asked about every path, then the Python
//! adapter is asked the same, and every answer is compared: the readings, the names, the reasons and the questions the
//! journal line records, the files a shell command holds, the files the index lags behind, why the index is not
//! trusted. A second half puts the same questions to the program through each adapter's `_ask`, and compares the
//! answers, the cache each wrote, and that each reads the cache the other wrote.
//!
//! One part is not equal and is not meant to be: an edit that changes the source of a file that defines no protected
//! code. Python reads it with its own syntax tree reader and Rust has none, so Rust reads `unknown`. The test holds that
//! Rust never reads such a path as anything but `unknown`, and writes each of these paths with Python's reading to
//! `PRISMPATH_ADAPTER_DIVERGENCES` when that variable names a file.
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use prismpath_hotswap_rs::agent::contextcloud::{ContextCloudInformationPoint, Direction, Settings, UNKNOWN_REASONS};
use prismpath_hotswap_rs::agent::zones::{Edits, HookZoneInformationPoint, LaggingFiles};
use prismpath_rs::reading::zone::InformationPoint;
use serde_json::{json, Value};

const ABSENT: &str = "@absent";

struct Probe {
    python: String,
    repo: String,
    scratch: common::Scratch,
}

impl Probe {
    fn new(what: &str) -> Option<Probe> {
        let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
        let python = common::python_for_cross_language(&repo, what)?;
        Some(Probe { python, repo, scratch: common::Scratch::new("cc_adapter") })
    }

    fn call(&self, command: Value) -> Value {
        use std::io::Write;
        let mut child = std::process::Command::new(&self.python)
            .args(["-m", "prismpath.tests.cc_adapter_probe"])
            .current_dir(&*self.scratch)
            .env("PYTHONPATH", common::python_path_for_cross_language(&self.repo))
            .env("HOME", &*self.scratch)
            .env("PP_DEMO_HOME", std::env::var("HOME").unwrap_or_default())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("start the Python probe");
        child.stdin.take().unwrap().write_all(command.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "the Python probe failed on {command}: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&out.stdout)))
    }
}

fn settings(description: &Value) -> Settings {
    Settings {
        document: description["document"].clone(),
        home: PathBuf::from(description["home"].as_str().unwrap()),
        executable: description["executable"].as_str().unwrap().to_string(),
        workspace: description["workspace"].as_str().unwrap().to_string(),
        host_write: description["host_write"].as_bool().unwrap(),
        unconfined: Some(description["unconfined"].as_bool().unwrap()),
        required_certainty: description["required_certainty"].as_str().unwrap().to_string(),
        engine_agreement: description["engine_agreement"].as_i64().unwrap(),
        budget: Duration::from_secs_f64(description["budget"].as_f64().unwrap()),
    }
}

fn sorted_names(names: &[String]) -> Value {
    let mut sorted = names.to_vec();
    sorted.sort();
    json!(sorted)
}

/// What the probe records for one query, from the Rust adapter.
fn record(information_point: &mut ContextCloudInformationPoint, query: &Value) -> Value {
    let raw = query["raw"].as_str().unwrap();
    let mut edits = Edits::new();
    if query["edit"] != ABSENT {
        edits.insert(raw.to_string(), query["edit"].as_str().map(str::to_string));
    }
    information_point.bind_edits(&edits);
    let evidence = information_point.facts(raw).unwrap().unwrap();
    let stats = evidence.stats.clone();
    let (fact, names) = information_point.reach_names(raw).unwrap().unwrap();
    let reach = information_point.reach(raw).unwrap();
    let protected_by_facts = evidence.readings["zone_reach"] == "protected";
    let trust_texts: serde_json::Map<String, Value> = ["untrusted_index", "bad_requirement", "unknown_index_schema"].iter().filter_map(|key| stats.get(*key).map(|text| (key.to_string(), text.clone()))).collect();
    let out = json!({
        "readings": evidence.readings,
        "names": if protected_by_facts { sorted_names(&names) } else { json!([]) },
        "unknown_because": stats.get("unknown_because").cloned().unwrap_or_else(|| json!([])),
        "trust_texts": trust_texts,
        "reach_names": [fact, sorted_names(&names)],
        "reach": reach,
        "contract_of": information_point.contract_of(raw).unwrap().unwrap(),
        "unknown_log": information_point.unknown_log().unwrap(),
        "contract_log": information_point.contract_log().unwrap(),
        "questions": information_point.questions().unwrap(),
    });
    information_point.release_edits();
    out
}

fn files_record(found: Result<(Option<BTreeSet<String>>, String), String>) -> Value {
    let (files, why) = found.unwrap();
    json!([files.map(|set| set.into_iter().collect::<Vec<_>>()), why])
}

fn lagging_record(information_point: &ContextCloudInformationPoint) -> Value {
    match information_point.lagging_files() {
        LaggingFiles::Files(files) => json!([files.into_iter().collect::<Vec<_>>(), ""]),
        LaggingFiles::Unknown => json!([null, information_point.protected_files().unwrap().1]),
        LaggingFiles::NoIndex => panic!("the adapter has an index"),
    }
}

fn rust_answers(description: &Value) -> Value {
    let mut information_point = ContextCloudInformationPoint::new(settings(description));
    let _ = std::fs::remove_file(Path::new(description["home"].as_str().unwrap()).join("zones-cache.json"));
    let queries: Vec<Value> = description["queries"].as_array().unwrap().iter().map(|query| record(&mut information_point, query)).collect();
    json!({
        "why": information_point.why(),
        "requirement_why": information_point.requirement_why(),
        "control_paths": information_point.control_paths().iter().map(|path| String::from_utf8_lossy(path).to_string()).collect::<Vec<_>>(),
        "queries": queries,
        "protected_files": files_record(information_point.protected_files()),
        "lagging_files": lagging_record(&information_point),
    })
}

// ------------------------------------------------------------------------------------------------ asking the program

fn direction(name: &str) -> Direction {
    match name {
        "forward" => Direction::Forward,
        "reverse" => Direction::Reverse,
        "added" => Direction::Added,
        other => panic!("no direction {other}"),
    }
}

fn calls(description: &Value) -> usize {
    std::fs::read_to_string(description["log"].as_str().unwrap()).map(|text| text.split_whitespace().count()).unwrap_or(0)
}

fn answers_json(answers: &prismpath_hotswap_rs::agent::contextcloud::Answers) -> Value {
    Value::Object(answers.iter().map(|((name, way), answer)| (format!("{name}|{}", way.name()), answer.to_json())).collect())
}

fn stat(information_point: &ContextCloudInformationPoint, name: &str) -> Value {
    information_point.stats().unwrap().get(name).cloned().unwrap_or(Value::Null)
}

fn asked(description: &Value) -> Vec<(String, Direction)> {
    description["asks"].as_array().unwrap().iter().map(|pair| (pair[0].as_str().unwrap().to_string(), direction(pair[1].as_str().unwrap()))).collect()
}

fn clean(description: &Value) {
    let _ = std::fs::remove_file(description["log"].as_str().unwrap());
    let _ = std::fs::remove_file(Path::new(description["home"].as_str().unwrap()).join("zones-cache.json"));
}

fn cache_of(description: &Value) -> Value {
    std::fs::read(Path::new(description["home"].as_str().unwrap()).join("zones-cache.json")).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or(Value::Null)
}

/// `_ask` twice, as the Python probe does, on a information_point whose stats were cleared before each round.
fn rust_ask(description: &Value) -> Value {
    clean(description);
    let queries = asked(description);
    let budget = Duration::from_secs_f64(description["ask_budget"].as_f64().unwrap());
    let mut information_point = ContextCloudInformationPoint::new(settings(description));
    let started = Instant::now();
    let first = information_point.ask(&queries, started, budget);
    let (first_cached, first_functions, first_timed_out) = (stat(&information_point, "cached"), stat(&information_point, "functions"), stat(&information_point, "timed_out"));
    let first_fast = started.elapsed() < Duration::from_secs(3);
    let calls_after_first = calls(description);
    let cache_after_first = cache_of(description);
    let mut second_information_point = ContextCloudInformationPoint::new(settings(description));
    let second = second_information_point.ask(&queries, Instant::now(), budget);
    json!({
        "first": answers_json(&first), "second": answers_json(&second), "first_cached": first_cached, "first_functions": first_functions,
        "first_timed_out": if first_timed_out.is_null() { json!(false) } else { first_timed_out },
        "second_cached": stat(&second_information_point, "cached"), "second_functions": stat(&second_information_point, "functions"),
        "calls_after_first": calls_after_first, "calls_after_second": calls(description), "cache": cache_after_first, "first_fast": first_fast,
    })
}

// ------------------------------------------------------------------------------------------------ comparing

/// The first place two values differ, as a path, so a failure names the answer and not the whole of both.
fn first_difference(left: &Value, right: &Value, path: &str) -> Option<String> {
    match (left, right) {
        (Value::Object(one), Value::Object(other)) => {
            let keys: BTreeSet<&String> = one.keys().chain(other.keys()).collect();
            keys.into_iter().find_map(|key| match (one.get(key), other.get(key)) {
                (Some(a), Some(b)) => first_difference(a, b, &format!("{path}/{key}")),
                (a, b) => Some(format!("{path}/{key}: rust {a:?}, python {b:?}")),
            })
        }
        (Value::Array(one), Value::Array(other)) if one.len() == other.len() => one.iter().zip(other).enumerate().find_map(|(at, (a, b))| first_difference(a, b, &format!("{path}/{at}"))),
        _ if left == right => None,
        _ => Some(format!("{path}: rust {left}, python {right}")),
    }
}

fn assert_same(left: &Value, right: &Value, what: &str) {
    if let Some(difference) = first_difference(left, right, "") {
        let whole = if left.to_string().len() < 400 { format!("\n  rust   {left}\n  python {right}") } else { String::new() };
        panic!("{what}: {difference}{whole}");
    }
}

/// Whether Python's reading of a query is one Rust has no way to reach: an edit that changes the source of a file the index
/// holds in the version on the disk and that defines no protected code.
fn needs_the_edit_reader(python: &Value) -> bool {
    let reasons: Vec<&str> = python["unknown_because"].as_array().unwrap().iter().filter_map(|entry| entry["reason"].as_str()).collect();
    let python_asked_program = python["questions"].as_i64().unwrap_or(0) > 0;
    python_asked_program || reasons.iter().any(|reason| !["not_indexed", "stale_file", "no_edit_text", "source_identity_unreadable", "untrusted_index", "unknown_index_schema", "bad_requirement"].contains(reason))
}

#[test]
fn the_closed_list_of_reasons_is_pythons() {
    let Some(probe) = Probe::new("the reasons a path reads unknown") else { return };
    let python = probe.call(json!({"op": "reasons"}));
    let ours: Vec<&str> = UNKNOWN_REASONS.to_vec();
    assert_eq!(python, json!(ours));
}

#[test]
fn every_world_is_read_as_python_reads_it() {
    let Some(probe) = Probe::new("the Context Cloud adapter") else { return };
    let worlds: Vec<String> = probe.call(json!({"op": "worlds"})).as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect();
    assert!(worlds.len() >= 20, "the probe lists the worlds: {worlds:?}");
    let mut divergences: Vec<Value> = Vec::new();
    let (mut equal, mut different) = (0usize, 0usize);
    for world in &worlds {
        let root = probe.scratch.join(world);
        std::fs::create_dir_all(&root).unwrap();
        let description = probe.call(json!({"op": "build", "world": world, "root": root}));
        if let Some(reason) = description.get("skip") {
            eprintln!("SKIPPED (not run): world {world}: {reason}");
            continue;
        }
        if !description["asks"].as_array().unwrap().is_empty() {
            compare_asks(&probe, world, &description);
        }
        if description["queries"].as_array().unwrap().is_empty() {
            continue;
        }
        let ours = rust_answers(&description);
        let theirs = probe.call(json!({"op": "python", "description": description}));
        for key in ["why", "requirement_why", "control_paths", "protected_files", "lagging_files"] {
            assert_same(&ours[key], &theirs[key], &format!("world {world}: {key}"));
        }
        let (ours_each, theirs_each) = (ours["queries"].as_array().unwrap(), theirs["queries"].as_array().unwrap());
        assert_eq!(ours_each.len(), theirs_each.len());
        for (at, query) in description["queries"].as_array().unwrap().iter().enumerate() {
            if ours_each[at] == theirs_each[at] {
                equal += 1;
                continue;
            }
            assert!(needs_the_edit_reader(&theirs_each[at]), "world {world}, query {query}: {:?}", first_difference(&ours_each[at], &theirs_each[at], ""));
            assert_eq!(ours_each[at]["readings"]["zone_reach"], "unknown", "world {world}, query {query}: a path Rust cannot read must read unknown");
            assert!(ours_each[at]["unknown_because"].as_array().unwrap().iter().any(|entry| entry["reason"] == "unsupported_construct"), "world {world}, query {query}");
            different += 1;
            divergences.push(json!({"world": world, "raw": query["raw"], "rust": ours_each[at]["readings"]["zone_reach"], "python": theirs_each[at]["readings"]["zone_reach"], "python_reasons": theirs_each[at]["unknown_because"]}));
        }
    }
    eprintln!("{equal} queries read the same, {different} need the Python edit reader");
    if let Ok(path) = std::env::var("PRISMPATH_ADAPTER_DIVERGENCES") {
        std::fs::write(path, serde_json::to_string_pretty(&json!({"equal": equal, "different": different, "divergences": divergences})).unwrap()).unwrap();
    }
    assert!(equal > 300, "the worlds ask enough: {equal}");
    assert!(different > 0, "the worlds hold a change only the Python reader can read");
}

/// The questions put to the program through each adapter's `_ask`.
fn compare_asks(probe: &Probe, world: &str, description: &Value) {
    let ours = rust_ask(description);
    // Python reads the cache Rust just wrote
    let reads_rust_cache = probe.call(json!({"op": "python_ask_cached", "description": description}));
    let theirs = probe.call(json!({"op": "python", "description": description}));
    let theirs = &theirs["ask"];
    for key in ["first", "second", "first_cached", "first_functions", "first_timed_out", "second_cached", "second_functions", "calls_after_first", "calls_after_second", "cache", "first_fast"] {
        assert_same(&ours[key], &theirs[key], &format!("world {world}: {key}"));
    }
    let settled = ours["first"].as_object().unwrap().values().filter(|answer| answer["settled"] == true).count();
    eprintln!("world {world}: {} questions, {settled} answered, cache of {} entries", ours["first"].as_object().unwrap().len(), ours["cache"].as_object().map_or(0, |table| table.len()));
    let confined = !description["unconfined"].as_bool().unwrap();
    let counted = !description["log"].as_str().unwrap().is_empty();
    if confined {
        // an answer that did not come back is never cached, so it is asked again and every other answer is read
        let unsettled = ours["first"].as_object().unwrap().values().filter(|answer| answer["settled"] == false).count();
        assert_eq!(reads_rust_cache["cached"], unsettled == 0, "world {world}: Python did not take its settled answers from the cache Rust wrote");
        if counted {
            assert_eq!(reads_rust_cache["calls"], unsettled, "world {world}");
        }
        assert_same(&ours["first"], &reads_rust_cache["answers"], &format!("world {world}: Python reading the cache Rust wrote"));
        // Rust reads the cache Python wrote
        clean(description);
        let home_cache = Path::new(description["home"].as_str().unwrap()).join("zones-cache.json");
        std::fs::write(&home_cache, serde_json::to_vec(&theirs["cache"]).unwrap()).unwrap();
        let mut information_point = ContextCloudInformationPoint::new(settings(description));
        let again = information_point.ask(&asked(description), Instant::now(), Duration::from_secs_f64(description["ask_budget"].as_f64().unwrap()));
        assert_eq!(stat(&information_point, "cached"), unsettled == 0, "world {world}: Rust did not take its settled answers from the cache Python wrote");
        if counted {
            assert_eq!(calls(description), unsettled, "world {world}");
        }
        assert_same(&answers_json(&again), &theirs["second"], &format!("world {world}: Rust reading the cache Python wrote"));
    } else {
        assert!(theirs["cache"].is_null(), "world {world}: an unconfined information_point writes no cache");
    }
}
