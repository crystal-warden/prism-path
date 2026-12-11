// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The canary verifier against the Python reference, on the `canary` part of the telemetry tools corpus.
//! Each case is a pair of captures and the options of one run. The exit status, the Markdown and the JSON
//! of the Python tool are what this crate writes, and the compiled binary exits as the corpus says.
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use prismpath_preflight::canary::{run, CanaryError, Config};
use serde_json::Value;

/// A scratch directory removed when it goes out of scope, a failed assertion included.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!("pp_canary_corpus_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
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

fn argv_of(case: &Value) -> Vec<String> {
    case["argv"].as_array().unwrap().iter().map(|word| word.as_str().unwrap().to_string()).collect()
}

/// The options of a Python command line, read the way its parser reads them, with the files made absolute.
fn config_of(argv: &[String], directory: &std::path::Path) -> Config {
    let path = |name: &str| directory.join(name).to_string_lossy().into_owned();
    let mut config = Config {
        flow: path(&argv[0]),
        raw: String::new(),
        decoded: String::new(),
        route_node: String::new(),
        route_field: "facet_route".into(),
        field_paths: HashMap::new(),
        id_field: None,
        decoded_id_field: None,
    };
    let mut words = argv[1..].iter();
    while let Some(word) = words.next() {
        let value = words.next().unwrap().clone();
        match word.as_str() {
            "--raw" => config.raw = path(&value),
            "--decoded" => config.decoded = path(&value),
            "--route-node" => config.route_node = value,
            "--route-field" => config.route_field = value,
            "--id-field" => config.id_field = Some(value),
            "--decoded-id-field" => config.decoded_id_field = Some(value),
            "--map" => {
                let (field, raw_path) = value.split_once('=').unwrap();
                config.field_paths.insert(field.to_string(), raw_path.to_string());
            }
            "--json" => {}
            other => panic!("the corpus holds an option this test does not read: {other}"),
        }
    }
    config
}

fn write_files(case: &Value, directory: &std::path::Path) {
    for (file, text) in case["files"].as_object().unwrap() {
        std::fs::write(directory.join(file), text.as_str().unwrap()).unwrap();
    }
}

#[test]
fn corpus_pinned() {
    assert_eq!(corpus()["canary"]["cases"].as_array().unwrap().len(), 26);
}

#[test]
fn every_comparison_writes_the_verdict_python_wrote() {
    for case in corpus()["canary"]["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let scratch = Scratch::new();
        write_files(case, &scratch.0);
        let config = config_of(&argv_of(case), &scratch.0);
        let expected_status = case["status"].as_i64().unwrap();
        match run(&config) {
            Ok(outcome) => {
                assert_eq!(if outcome.parity { 0 } else { 1 }, expected_status, "[{name}] exit status");
                assert_eq!(outcome.markdown, case["markdown"].as_str().unwrap(), "[{name}] markdown");
                let mut report = outcome.report;
                report["flow"] = Value::String("flow.md".into());
                assert_eq!(report, case["report"], "[{name}] json report");
            }
            Err(CanaryError::Usage(_)) => assert_eq!(expected_status, 2, "[{name}] a usage error exits 2"),
            Err(CanaryError::Failed(message)) => {
                // an input the tool cannot compare prints its reason and exits 1, with no report written
                assert_eq!(expected_status, 1, "[{name}] exit status");
                assert!(case["report"].is_null(), "[{name}] a refusal writes no report");
                let wanted = case["markdown"].as_str().unwrap();
                if wanted.starts_with("cannot read") {
                    // the operating system's words and the path differ, so only what could not be read is held
                    let what = if wanted.starts_with("cannot read flow") { "cannot read flow" } else { "cannot read" };
                    assert!(message.starts_with(what) && (what.ends_with("flow") || !message.starts_with("cannot read flow")), "[{name}] {message}");
                } else {
                    // the flow is named as the command line gave it, which is a scratch path here
                    assert_eq!(message.replace(&format!("\"{}\"", scratch.0.join("flow.md").display()), "'flow.md'"), wanted, "[{name}] reason");
                }
            }
        }
    }
}

#[test]
fn the_binary_exits_as_the_corpus_says_and_writes_the_json() {
    for case in corpus()["canary"]["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let scratch = Scratch::new();
        write_files(case, &scratch.0);
        let output = Command::new(env!("CARGO_BIN_EXE_prismpath-canary-verify")).args(argv_of(case)).current_dir(&scratch.0).output().unwrap();
        assert_eq!(output.status.code(), case["status"].as_i64().map(|status| status as i32), "[{name}] exit status");
        if let Some(expected) = case["report"].as_object() {
            let written: Value = serde_json::from_str(&std::fs::read_to_string(scratch.0.join("report.json")).unwrap()).unwrap();
            let mut written = written;
            written["flow"] = Value::String("flow.md".into());
            assert_eq!(written, Value::Object(expected.clone()), "[{name}] the file the binary wrote");
            let printed = String::from_utf8(output.stdout).unwrap();
            assert_eq!(printed, format!("{}\n\nwrote report.json\n", case["markdown"].as_str().unwrap()), "[{name}] stdout");
        }
    }
}
