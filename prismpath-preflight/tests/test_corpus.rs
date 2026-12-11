// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The preflight tool against the Python reference, on the `preflight` part of the telemetry tools
//! corpus. Each case is a flow, a sample and the options of one run, and the exit status, the Markdown
//! report and the JSON report of the Python tool are what this binary's library must write, the privacy
//! audit included. A difference is a defect unless DIVERGENCES.md names it.
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use prismpath_preflight::{run, Config};
use serde_json::Value;

/// A scratch directory removed when it goes out of scope, a failed assertion included.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!("pp_preflight_corpus_{name}_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        Scratch(directory)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn corpus() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/telemetry_tools.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read telemetry_tools.json")).expect("parse telemetry_tools.json")
}

/// The options of a Python command line, read the way its parser reads them.
fn config_of(argv: &[String], directory: &std::path::Path) -> Config {
    let mut config = Config {
        flow: directory.join("flow.md").to_string_lossy().into_owned(),
        sample: directory.join("sample.ndjson").to_string_lossy().into_owned(),
        field_paths: HashMap::new(),
        on_missing_skip: false,
        route_node: None,
        limit: None,
        privacy: false,
    };
    let mut words = argv[2..].iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--privacy" => config.privacy = true,
            "--on-missing" => config.on_missing_skip = words.next().unwrap() == "skip",
            "--route-node" => config.route_node = words.next().cloned(),
            "--limit" => config.limit = words.next().map(|limit| limit.parse().unwrap()),
            "--map" => {
                let (field, path) = words.next().unwrap().split_once('=').unwrap();
                config.field_paths.insert(field.to_string(), path.to_string());
            }
            "--json" => {
                words.next();
            }
            other => panic!("the corpus holds an option this test does not read: {other}"),
        }
    }
    config
}

#[test]
fn corpus_pinned() {
    assert_eq!(corpus()["preflight"]["cases"].as_array().unwrap().len(), 14);
}

#[test]
fn every_run_writes_the_reports_python_wrote() {
    for case in corpus()["preflight"]["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let scratch = Scratch::new("run");
        for (file, text) in case["files"].as_object().unwrap() {
            std::fs::write(scratch.0.join(file), text.as_str().unwrap()).unwrap();
        }
        let argv: Vec<String> = case["argv"].as_array().unwrap().iter().map(|word| word.as_str().unwrap().to_string()).collect();
        let config = config_of(&argv, &scratch.0);
        let outcome = match run(&config) {
            Ok(outcome) => outcome,
            Err(message) => {
                // a run the tool refuses prints its reason and exits 1, with no report written
                assert_eq!(case["status"].as_i64().unwrap(), 1, "[{name}] exit status");
                assert_eq!(message, case["markdown"].as_str().unwrap(), "[{name}] reason");
                assert!(case["report"].is_null(), "[{name}] a refusal writes no report");
                continue;
            }
        };

        let status = if outcome.ready { 0 } else { 1 };
        assert_eq!(status, case["status"].as_i64().unwrap(), "[{name}] exit status");
        let markdown = outcome.markdown.replace(&config.flow, "flow.md");
        assert_eq!(markdown, case["markdown"].as_str().unwrap(), "[{name}] markdown");
        let mut report = outcome.report.clone();
        report["flow"] = Value::String("flow.md".into());
        report["sample"] = Value::String("sample.ndjson".into());
        assert_eq!(report, case["report"], "[{name}] json report");
    }
}
