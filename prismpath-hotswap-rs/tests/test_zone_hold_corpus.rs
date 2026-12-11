// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The zone hold plan held to Python by `prismpath/portable/conformance/zone_hold.json`: for each tree (directories,
//! files, symbolic links and hard links, built here in a temporary directory) and zone information point, the files the
//! plan holds, the files it cannot hold and why, and the line it records; and the pure parts of the module (the check
//! that a hold can be named to the runner, the words added to the question, the runner's control paths and the note on
//! a refused write).
#![cfg(target_os = "linux")]

#[path = "common/mod.rs"]
mod common;

use std::collections::BTreeSet;
use std::path::Path;

use prismpath_hotswap_rs::agent::zone_hold::{check_runnable, control_paths, failure_note, held_text_size, linked_reason, plan, FixedNames, HoldPlan, HoldState, Lagging, ZoneNames, ZoneInformationPoint};
use serde_json::{json, Value};

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/zone_hold.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read zone_hold.json")).expect("parse zone_hold.json")
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|item| item.as_str().unwrap().to_string()).collect()
}

/// The stand in for the Context Cloud adapter that the corpus describes.
struct Names {
    files: Option<BTreeSet<String>>,
    why: String,
    raises: bool,
    lagging: Value,
}

impl ZoneNames for Names {
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String> {
        if self.raises {
            return Err("RuntimeError".to_string());
        }
        Ok((self.files.clone(), self.why.clone()))
    }

    fn lagging_files(&self) -> Lagging {
        match self.lagging["kind"].as_str().unwrap() {
            "absent" => Lagging::NoIndex,
            "files" => Lagging::Files(strings(&self.lagging["files"]).into_iter().collect()),
            _ => Lagging::Unknown,
        }
    }
}

fn build(root: &Path, tree: &Value) {
    for entry in tree.as_array().unwrap() {
        let path = root.join(entry["path"].as_str().unwrap());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        match entry["kind"].as_str().unwrap() {
            "dir" => std::fs::create_dir_all(&path).unwrap(),
            "file" => std::fs::write(&path, "x\n").unwrap(),
            "symlink" => std::os::unix::fs::symlink(entry["target"].as_str().unwrap().replace("{root}", &root.display().to_string()), &path).unwrap(),
            "hardlink" => std::fs::hard_link(root.join(entry["of"].as_str().unwrap()), &path).unwrap(),
            other => panic!("a tree entry of kind {other}"),
        }
    }
}

fn planned(spec: &Value, workspace: &Path) -> HoldPlan {
    let names;
    let fixed;
    let information_point = match spec["kind"].as_str().unwrap() {
        "undeclared" => ZoneInformationPoint::Undeclared,
        "fixed" => {
            fixed = FixedNames { answer: spec["answer"].as_str().unwrap().to_string(), why: "a fixed answer".to_string() };
            ZoneInformationPoint::Names(&fixed)
        }
        "absent" | "unreadable" => ZoneInformationPoint::Unreadable,
        _ => {
            names = Names {
                files: spec["files"].as_array().map(|files| files.iter().map(|file| file.as_str().unwrap().to_string()).collect()),
                why: spec["why"].as_str().unwrap().to_string(),
                raises: spec["raises"].as_bool().unwrap(),
                lagging: spec["lagging"].clone(),
            };
            ZoneInformationPoint::Names(&names)
        }
    };
    plan(&information_point, workspace)
}

fn state_name(state: HoldState) -> &'static str {
    match state {
        HoldState::None => "none",
        HoldState::Held => "held",
        HoldState::Unknown => "unknown",
    }
}

#[test]
fn the_plan_holds_what_python_held_over_every_tree() {
    let corpus = corpus();
    let cases = corpus["plan"].as_array().unwrap();
    assert!(cases.len() > 150, "the corpus is thin");
    for case in cases {
        let scratch = common::Scratch::new("zone_hold");
        let root = std::fs::canonicalize(&*scratch).unwrap();
        let workspace = root.join(corpus["workspace"].as_str().unwrap());
        std::fs::create_dir_all(&workspace).unwrap();
        build(&root, &case["tree"]);
        let got = planned(&case["information_point"], &workspace);
        let wanted = &case["answer"];
        let name = &case["name"];
        assert_eq!(state_name(got.state), wanted["state"], "{name}: state");
        assert_eq!(json!(got.held), wanted["held"], "{name}: held");
        assert_eq!(json!(got.linked), wanted["linked"], "{name}: linked");
        assert_eq!(got.protected, wanted["protected"].as_u64().unwrap() as usize, "{name}: protected");
        assert_eq!(got.why, wanted["why"].as_str().unwrap(), "{name}: why");
        assert_eq!(got.lagging, wanted["lagging"].as_u64().unwrap() as usize, "{name}: lagging");
        assert_eq!(got.record().unwrap_or(Value::Null), wanted["record"], "{name}: record");
        assert_eq!(got.link_detail(), wanted["link_detail"].as_str().unwrap(), "{name}: link detail");
    }
}

#[test]
fn the_corpus_reaches_every_shape_of_plan() {
    let corpus = corpus();
    let answers: Vec<&Value> = corpus["plan"].as_array().unwrap().iter().map(|case| &case["answer"]).collect();
    assert!(answers.iter().any(|answer| answer["held"].as_array().unwrap().iter().any(|path| path.as_str().unwrap().ends_with('/'))), "a directory held whole");
    assert!(answers.iter().any(|answer| !answer["linked"].as_array().unwrap().is_empty()), "a link");
    assert!(answers.iter().any(|answer| answer["linked"].as_array().unwrap().iter().any(|pair| pair[1].as_str().unwrap().starts_with("has"))), "a hard link");
    assert!(answers.iter().any(|answer| answer["linked"].as_array().unwrap().iter().any(|pair| pair[1] == "goes through a linked directory")), "a linked directory");
    assert!(answers.iter().any(|answer| answer["lagging"].as_u64().unwrap() > 0), "a lagging file");
    for state in ["none", "held", "unknown"] {
        assert!(answers.iter().any(|answer| answer["state"] == state), "{state}");
    }
}

fn held_of(case: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for item in case["held"].as_array().unwrap() {
        match item.as_object() {
            Some(fill) => out.extend((0..fill["count"].as_u64().unwrap()).map(|number| format!("{}{number}", fill["fill"].as_str().unwrap()))),
            None => out.push(item.as_str().unwrap().to_string()),
        }
    }
    out
}

fn linked_of(case: &Value) -> Vec<(String, String)> {
    case["linked"].as_array().unwrap().iter().map(|pair| (pair[0].as_str().unwrap().to_string(), pair[1].as_str().unwrap().to_string())).collect()
}

fn hold_of(held: Vec<String>, linked: Vec<(String, String)>) -> HoldPlan {
    HoldPlan { state: HoldState::Held, held, linked, protected: 0, why: String::new(), lagging: 0 }
}

#[test]
fn a_hold_that_cannot_be_named_to_the_runner_is_refused_as_python_refused_it() {
    let corpus = corpus();
    for case in corpus["check_runnable"].as_array().unwrap() {
        let hold = hold_of(held_of(case), linked_of(case));
        assert_eq!(held_text_size(&hold.held) as u64, case["size"].as_u64().unwrap(), "{}", case["name"]);
        let got = check_runnable(&hold, &strings(&case["fields"]));
        assert_eq!(got.map_or(Value::Null, Value::String), case["answer"], "{}", case["name"]);
    }
}

#[test]
fn the_question_names_the_files_the_sandbox_cannot_hold_as_python_names_them() {
    let corpus = corpus();
    for case in corpus["name_linked"].as_array().unwrap() {
        let hold = hold_of(Vec::new(), linked_of(case));
        assert_eq!(linked_reason(case["reason"].as_str().unwrap(), &hold), case["answer"].as_str().unwrap());
    }
}

#[test]
fn the_runner_gets_the_control_paths_python_gave_it_and_refuses_what_python_refused() {
    let corpus = corpus();
    for case in corpus["control_paths"].as_array().unwrap() {
        let got = control_paths(case["workspace"].as_str().unwrap(), &strings(&case["held"]));
        let wanted = &case["answer"];
        match got {
            Ok(paths) => assert_eq!(json!(paths), wanted["paths"], "{case}"),
            Err(text) => assert_eq!(json!(text), wanted["error"], "{case}"),
        }
    }
}

#[test]
fn the_note_on_a_refused_write_is_python_s() {
    let corpus = corpus();
    for case in corpus["failure_note"].as_array().unwrap() {
        let stderr = hex::decode(case["stderr_hex"].as_str().unwrap()).unwrap();
        let got = failure_note(&strings(&case["held"]), &stderr, case["returncode"].as_i64().unwrap() as i32);
        assert_eq!(hex::encode(got), case["answer_hex"].as_str().unwrap(), "{case}");
    }
}
