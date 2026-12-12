// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the run store and governor tests share: the corpus, the core image behind the `CoreImage` port (the
//! corpus's own image, flow and decisions, which are the Python reference's), the fixed keys, and the session
//! fold the corpus counts with.
#![allow(dead_code)]

use prismpath_hotswap_rs::keys::{keygen_from_seed, Replace};
use prismpath_hotswap_rs::run_extras::Extras;
use prismpath_hotswap_rs::run_seal::CoreImage;
use prismpath_hotswap_rs::run_store::{RunError, SessionFold};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::path::Path;

pub fn run_store_corpus() -> Value {
    let path = format!("{}/tests/fixtures/run_store.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read run_store.json")).expect("parse run_store.json")
}

/// The one core image of the corpus, with the flow Python rendered for it and the verdict Python's reference gave
/// each reading the corpus names.
pub struct CorpusImage {
    pub image: Vec<u8>,
    flow: String,
    verdicts: HashMap<Vec<u8>, Value>,
}

impl CorpusImage {
    pub fn new(corpus: &Value) -> CorpusImage {
        let verdicts = corpus["readings"]
            .as_object()
            .unwrap()
            .values()
            .map(|reading| (hex::decode(reading["hex"].as_str().unwrap()).unwrap(), reading["verdict"].clone()))
            .collect();
        CorpusImage { image: hex::decode(corpus["image"]["hex"].as_str().unwrap()).unwrap(), flow: corpus["image"]["flow"].as_str().unwrap().to_string(), verdicts }
    }

    pub fn reading(corpus: &Value, name: &str) -> (Vec<u8>, Value) {
        let reading = &corpus["readings"][name];
        (hex::decode(reading["hex"].as_str().unwrap()).unwrap(), reading["verdict"].clone())
    }
}

impl CoreImage for CorpusImage {
    fn flow_of(&self, image: &[u8]) -> Option<String> {
        (image == self.image.as_slice()).then(|| self.flow.clone())
    }

    fn decide(&self, image: &[u8], reading: &[u8]) -> Result<Value, String> {
        if image != self.image.as_slice() {
            return Err("an image the corpus does not hold".to_string());
        }
        self.verdicts.get(reading).cloned().ok_or_else(|| "a reading the corpus does not hold".to_string())
    }
}

/// The authority and instance keys of the corpus, written as PKCS8 PEM files from its fixed seeds.
pub fn write_corpus_keys(corpus: &Value, directory: &Path) {
    for name in ["authority", "instance"] {
        let seed: [u8; 32] = hex::decode(corpus["seeds"][name].as_str().unwrap()).unwrap().try_into().unwrap();
        keygen_from_seed(directory, name, Replace::Yes, &seed).unwrap();
    }
}

/// The corpus's fold: how many lines, and how many of them refused.
pub struct CountFold;

impl SessionFold for CountFold {
    fn zero(&self) -> Value {
        json!({"lines": 0, "refused": 0})
    }

    fn step(&self, counts: &Value, entry: &Map<String, Value>) -> Result<Value, String> {
        let refused = entry["receipt"]["decision"] == "refuse";
        Ok(json!({"lines": counts["lines"].as_i64().ok_or("no count")? + 1, "refused": counts["refused"].as_i64().ok_or("no count")? + i64::from(refused)}))
    }

    fn valid(&self, counts: &Value) -> bool {
        counts.as_object().is_some_and(|map| map.len() == 2 && ["lines", "refused"].iter().all(|key| map.get(*key).is_some_and(|value| !value.is_boolean() && value.as_i64().is_some_and(|n| n >= 0))))
    }
}

/// The extras a corpus operation names, by the field names of Python's `Extras`.
pub fn extras_of(spec: Option<&Value>) -> Extras {
    let mut extras = Extras::default();
    let Some(spec) = spec.and_then(Value::as_object) else { return extras };
    let text = |key: &str| spec.get(key).and_then(Value::as_str).map(str::to_string);
    let list = |key: &str| spec.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
    extras.sandbox_profile = text("sandbox_profile");
    extras.sandbox_backend = text("sandbox_backend");
    extras.sandbox_command_sha256 = text("sandbox_command_sha256");
    extras.tool_use_id = text("tool_use_id");
    extras.grant = spec.get("grant").map(|grant| (grant["grant_id"].as_str().unwrap().to_string(), grant["grant_sha256"].as_str().unwrap().to_string()));
    extras.routes_sha256 = text("routes_sha256");
    extras.hosts_sha256 = text("hosts_sha256");
    extras.uncovered = list("uncovered").iter().map(|flag| flag.as_str().unwrap().to_string()).collect();
    extras.engine_disagreements = list("engine_disagreements");
    extras.zone_unknown = list("zone_unknown");
    extras.zone_questions = spec.get("zone_questions").and_then(Value::as_i64);
    extras.zone_contracts = list("zone_contracts");
    extras.enforcement_point = text("enforcement_point");
    extras.broker = spec.get("broker").cloned();
    extras.zone_hold = spec.get("zone_hold").cloned();
    extras
}

/// The name Python gives the error, which the corpus records.
pub fn error_name(error: &RunError) -> &'static str {
    match error {
        RunError::Error(_) => "RunError",
        RunError::Corrupt(_) => "RunCorrupt",
        RunError::Stale(_) => "RunStale",
        RunError::Unverified(_) => "Bad",
        RunError::Io(_) => "OSError",
    }
}
