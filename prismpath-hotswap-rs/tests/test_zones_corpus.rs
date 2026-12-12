// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The zone file reader reads every home of the zone corpus (`zones.json`) as Python's `prismpath/agent/zones.py` did:
//! the same verified document or the same reason it does not verify, and the same information point built from it. A
//! home is written from the corpus' recipe, signed with the key the corpus derives, and read from a temporary directory.
//! The Context Cloud adapter is a recorder here, as in the corpus: what it was handed is compared and nothing is run.
#![cfg(unix)]

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;
#[path = "common/zone_support.rs"]
mod zone_support;

use std::sync::{Arc, Mutex};

use prismpath_rs::reading::zone::InformationPoint;
use prismpath_hotswap_rs::agent::zones::{control_paths_of, information_point, load, AdapterRequest, Terms, ZoneAdapter, ZoneContext, HookZoneInformationPoint};
use serde_json::{json, Value};
use support::Arena;

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/zones.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read zones.json")).expect("parse zones.json")
}

/// The adapter of the corpus: it keeps what it was given and answers like the scripted point.
struct Recorder {
    last: Mutex<Option<Value>>,
}

impl ZoneAdapter for Recorder {
    fn build(&self, request: &AdapterRequest) -> Box<dyn HookZoneInformationPoint> {
        *self.last.lock().unwrap() = Some(json!({
            "document": request.document.raw, "executable": request.executable, "host_write": request.host_write,
            "required_certainty": request.required_certainty, "engine_agreement": request.engine_agreement,
        }));
        Box::new(zone_support::ScriptedZoneInformationPoint::new(&json!({}), control_paths_of(request.document)))
    }
}

fn terms_of(given: &Value) -> Terms {
    let default = Terms::default();
    Terms {
        protected: given["protected"].as_array().map(|names| names.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default(),
        required_certainty: given["required_certainty"].as_str().map(str::to_string).unwrap_or(default.required_certainty),
        engine_agreement: given["engine_agreement"].as_i64().unwrap_or(default.engine_agreement),
    }
}

/// What `gen_zones_fixtures.answer` records for one case.
fn answer(arena: &Arena, case: &Value) -> Value {
    let starter = case["starter"].as_str().unwrap();
    let home = arena.agent_dir(starter);
    let image = std::fs::read(home.join("policy.core.json")).unwrap();
    let sha = zone_support::image_sha256(arena, starter);
    let workspace = zone_support::expand(&case["workspace"], arena, starter, &sha);
    let environment = zone_support::expand(&case["environment"], arena, starter, &sha);
    let made = zone_support::apply(arena, starter, &case["recipe"]);
    let workspace = workspace.as_str().unwrap();
    let loaded = match load(&home, &image, Some(workspace)) {
        Ok(None) => json!({"state": "none"}),
        Ok(Some(document)) => json!({"state": "document", "document": document.raw}),
        Err(error) => json!({"state": "error", "text": error.0}),
    };
    let recorder = Arc::new(Recorder { last: Mutex::new(None) });
    let context = ZoneContext { environment: zone_support::zone_environment(arena, starter, &environment), adapter: Some(recorder.clone()), sandboxed: false };
    let information_point = match information_point(&home, &image, workspace, &context, &terms_of(&case["terms"])) {
        None => json!({"kind": "none"}),
        Some(information_point) => {
            let control_paths: Vec<String> = information_point.control_paths().iter().map(|path| String::from_utf8_lossy(path).to_string()).collect();
            match recorder.last.lock().unwrap().take() {
                Some(mut recorded) => {
                    recorded["kind"] = json!("adapter");
                    recorded["control_paths"] = json!(control_paths);
                    recorded
                }
                None => {
                    let why = information_point.with(|information_point| information_point.protected_files()).ok().and_then(|(files, why)| files.is_none().then_some(why)).unwrap_or_default();
                    json!({"kind": "unusable", "why": why, "control_paths": control_paths})
                }
            }
        }
    };
    zone_support::remove(&made);
    serde_json::from_str(&arena.tokens_back(&json!({"load": loaded, "point": information_point}).to_string(), starter)).unwrap()
}

#[test]
fn every_home_of_the_corpus_is_read_as_python_read_it() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let mut disagreements = Vec::new();
    let cases = corpus["cases"].as_array().unwrap();
    for case in cases {
        let got = answer(&arena, case);
        if got != case["expect"] {
            disagreements.push(format!("{}\n  python {}\n  rust   {}", case["name"], case["expect"], got));
        }
    }
    eprintln!("{} of {} zone homes are read as Python read them", cases.len() - disagreements.len(), cases.len());
    assert!(disagreements.is_empty(), "{} of {} disagree:\n{}", disagreements.len(), cases.len(), disagreements.iter().take(8).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn the_corpus_holds_the_cases_the_proof_counts() {
    assert_eq!(corpus()["cases"].as_array().unwrap().len(), 122);
}

/// A home whose zone file verifies and whose program and index are there, read by a program that has no adapter: every
/// path reads `unknown` and the index stays a control path. Python would have asked Context Cloud.
#[test]
fn a_program_with_no_adapter_reads_unknown_and_keeps_the_index_a_control_path() {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let case = &corpus["cases"][0];
    let starter = case["starter"].as_str().unwrap();
    let home = arena.agent_dir(starter);
    let image = std::fs::read(home.join("policy.core.json")).unwrap();
    let sha = zone_support::image_sha256(&arena, starter);
    let environment = zone_support::expand(&case["environment"], &arena, starter, &sha);
    let made = zone_support::apply(&arena, starter, &case["recipe"]);
    let context = ZoneContext { environment: zone_support::zone_environment(&arena, starter, &environment), adapter: None, sandboxed: false };
    let information_point = information_point(&home, &image, &arena.workspace.display().to_string(), &context, &Terms::default()).expect("a zone is declared");
    let held: Vec<String> = information_point.control_paths().iter().map(|path| String::from_utf8_lossy(path).to_string()).collect();
    let (files, why) = information_point.with(|information_point| information_point.protected_files()).unwrap();
    zone_support::remove(&made);
    assert!(files.is_none() && why.contains("no Context Cloud adapter"), "{why}");
    assert_eq!(held, vec![format!("{}/.contextcloud/", arena.workspace.display())]);
}
