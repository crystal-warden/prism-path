// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The run store and the governor held to Python by the frozen corpus `run_store.json`
//! (`prismpath/portable/gen_run_store_fixtures.py`). Every run case is replayed operation by operation against the
//! Rust run store, and what it returns and every file the run directory holds at the end must be the bytes Python
//! recorded: the journal, the prefix record, `journal.torn`, the two chained files and the sealed files. The
//! governor cases replay a scripted policy and journal and compare each outcome. The extras table and the
//! directory name table hold the checks that need no run.

#[path = "common/mod.rs"]
mod common;
#[path = "common/run_store_support.rs"]
mod support;

use prismpath_hotswap_rs::core_image::run_port::CoreImageLibrary;
use prismpath_hotswap_rs::run_seal::CoreImage;
use prismpath_hotswap_rs::governor::{Decision, ExtrasOf, Governor, GovernorPolicy, PolicyFailure, Proposal, ReceiptJournal, STATE_ATTEMPTS};
use prismpath_hotswap_rs::run_extras::Extras;
use prismpath_hotswap_rs::run_outcomes::RunnerAccount;
use prismpath_hotswap_rs::run_store::{run_dir_name, Run, RunError, RunStore};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use support::{error_name, extras_of, run_store_corpus, write_corpus_keys, CorpusImage, CountFold};

/// One result as the corpus records it: the value, or the error's name.
fn recorded(result: Result<Value, RunError>) -> Value {
    match result {
        Ok(value) => json!({"ok": value}),
        Err(error) => json!({"error": error_name(&error)}),
    }
}

fn option_map(line: Option<Map<String, Value>>) -> Value {
    line.map_or(Value::Null, Value::Object)
}

struct Harness<'a> {
    corpus: &'a Value,
    image: CorpusImage,
    /// The core image code the seal and the replay use: the corpus's own, or the library's.
    api: Box<dyn CoreImage>,
    root: PathBuf,
    keys: PathBuf,
    store: RunStore,
    run: Run,
    session: String,
    other: Vec<u8>,
}

impl Harness<'_> {
    fn new<'a>(corpus: &'a Value, spec: &Value, work: &std::path::Path, library: bool) -> Harness<'a> {
        let image = CorpusImage::new(corpus);
        let api: Box<dyn CoreImage> = if library { Box::new(CoreImageLibrary) } else { Box::new(CorpusImage::new(corpus)) };
        let root = work.join("runs");
        let keys = work.join("keys");
        write_corpus_keys(corpus, &keys);
        let fold: Option<Arc<dyn prismpath_hotswap_rs::run_store::SessionFold>> = spec["fold"].as_bool().unwrap_or(false).then(|| Arc::new(CountFold) as _);
        let store = RunStore::new(root.clone(), fold);
        let session = spec["session"].as_str().unwrap().to_string();
        let run = store.open(&session, &image.image).unwrap_or_else(|error| panic!("{session:?}: {error}")).with_decider("python");
        let other = hex::decode(corpus["other_image_hex"].as_str().unwrap()).unwrap();
        Harness { corpus, image, api, root, keys, store, run, session, other }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.run.dir().join(name)
    }

    fn operate(&mut self, op: &Value) -> Result<Value, RunError> {
        let name = op["op"].as_str().unwrap();
        let text = |key: &str| op[key].as_str().unwrap().to_string();
        let seal_time = op.get("time_us").and_then(Value::as_i64).unwrap_or_else(|| self.corpus["seal_time_us"].as_i64().unwrap());
        match name {
            "append" => {
                let (reading, verdict) = CorpusImage::reading(self.corpus, op["reading"].as_str().unwrap());
                let decider = op.get("decider").and_then(Value::as_str).unwrap_or("python");
                let expect = op.get("expect").and_then(Value::as_u64).map(|count| count as usize);
                self.run.append(&reading, &verdict, decider, &extras_of(op.get("extras")), expect).map(|index| json!(index))
            }
            "reopen" => {
                let image = if op["image"] == "other" { self.other.clone() } else { self.image.image.clone() };
                self.run = self.store.open(&self.session, &image)?.with_decider("python");
                Ok(Value::Null)
            }
            "tail" => {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new().append(true).create(true).open(self.file("journal.jsonl")).unwrap();
                file.write_all(&hex::decode(text("hex")).unwrap()).unwrap();
                Ok(Value::Null)
            }
            "write" => {
                std::fs::write(self.file(&text("name")), hex::decode(text("hex")).unwrap()).unwrap();
                Ok(Value::Null)
            }
            "edit" => {
                let path = self.file(&text("name"));
                let data = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
                assert!(data.contains(&text("old")), "{op}");
                std::fs::write(path, data.replacen(&text("old"), &text("new"), 1)).unwrap();
                Ok(Value::Null)
            }
            "truncate_by" => {
                let path = self.file(&text("name"));
                let mut data = std::fs::read(&path).unwrap();
                data.truncate(data.len() - op["bytes"].as_u64().unwrap() as usize);
                std::fs::write(path, data).unwrap();
                Ok(Value::Null)
            }
            "delete" => {
                std::fs::remove_file(self.file(&text("name"))).unwrap();
                Ok(Value::Null)
            }
            "forge_duplicate" => {
                self.forge_duplicate_outcome();
                Ok(Value::Null)
            }
            "snapshot" => self.run.snapshot().map(|(count, lines)| json!({"count": count, "lines": lines})),
            "session_counts" => self.run.session_counts().map(|(count, counts)| json!({"count": count, "counts": counts})),
            "observe" => self.run.observe(op["receipt"].as_i64().unwrap(), &text("image_sha256"), &text("profile_sha256"), &op["observed"]).map(|index| json!(index)),
            "hook" => self.run.outcome_of_hook(&op["tool_use_id"], &text("event"), &op["tool"], op.get("failure").and_then(Value::as_str)).map(option_map),
            "runner" => self
                .run
                .outcome_of_runner(op["receipt"].as_i64().unwrap(), &text("image_sha256"), &text("profile_sha256"), op["returncode"].as_i64().unwrap(), op.get("timed_out").and_then(Value::as_bool).unwrap_or(false), op.get("command_sha256").and_then(Value::as_str).map(|command_sha256| RunnerAccount { tool_use_id: op.get("tool_use_id").and_then(Value::as_str), command_sha256 }))
                .map(option_map),
            "infer" => self.run.infer_outcomes().map(|added| json!(added)),
            "outcomes" => self.run.outcomes().map(|lines| json!(lines)),
            "observations" => self.run.observations().map(|lines| json!(lines)),
            "outcome_counts" => self.run.outcome_counts().map(Value::Object),
            "outcome_map" => self.run.outcome_map().map(|done| Value::Object(done.into_iter().map(|(receipt, outcome)| (receipt.to_string(), json!(outcome))).collect())),
            "verify_outcomes" => self.run.verify_outcomes().map(|count| json!(count)),
            "verify_observations" => self.run.verify_observations().map(|count| json!(count)),
            "summary" => self.run.summary().map(Value::Object),
            "is_open" => self.run.is_open().map(|open| json!(open)),
            "bound_digests" => self.run.bound_digests().map(Value::Object),
            "seal" => self.run.seal(&self.keys, Some(seal_time), "python", &*self.api).map(Value::Object),
            "verify" => {
                let result = self.run.verify(&self.keys, &*self.api, op.get("seal").and_then(Value::as_bool).unwrap_or(true), true, Some(seal_time))?;
                let kept = ["cases", "excluded", "receipts", "root", "root_statement", "images", "observations", "outcomes", "sealed_now", "marks", "bound"];
                Ok(Value::Object(kept.iter().map(|key| (key.to_string(), result[*key].clone())).collect()))
            }
            "runs" => Ok(json!(self.store.runs().iter().map(|run| json!([run.session(), run.dir().file_name().unwrap().to_str().unwrap()])).collect::<Vec<_>>())),
            other => panic!("unknown operation {other} under {}", self.root.display()),
        }
    }

    /// Add an outcome line that repeats the last one's fields under a new place in the chain, as no honest writer
    /// does, to reach the check that refuses a second outcome of one source for one receipt.
    fn forge_duplicate_outcome(&self) {
        use std::io::Write;
        let path = self.file("outcomes.jsonl");
        let data = std::fs::read(&path).unwrap();
        let lines = prismpath_hotswap_rs::run_store::complete_lines_of(&data);
        let last: Value = prismpath_rs::canon2::read(lines.last().unwrap()).unwrap().to_json();
        let mut entry = last.as_object().unwrap().clone();
        entry.remove("sha256");
        entry.insert("i".into(), json!(lines.len()));
        entry.insert("prev".into(), last["sha256"].clone());
        let hash = prismpath_hotswap_rs::sha256_hex(&prismpath_rs::canon2::write_json(&Value::Object(entry.clone())).unwrap());
        entry.insert("sha256".into(), json!(hash));
        let mut line = prismpath_rs::canon2::write_json(&Value::Object(entry)).unwrap();
        line.push(b'\n');
        std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(&line).unwrap();
    }

    /// Every file the run directory holds but the lock, as bytes by name.
    fn files(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(self.run.dir())
            .unwrap()
            .map(|item| item.unwrap())
            .filter(|item| item.path().is_file() && item.file_name() != "lock")
            .map(|item| (item.file_name().into_string().unwrap(), std::fs::read(item.path()).unwrap()))
            .collect()
    }
}

fn expected_bytes(view: &Value) -> Vec<u8> {
    match (view["text"].as_str(), view["hex"].as_str()) {
        (Some(text), _) => text.as_bytes().to_vec(),
        (_, Some(hex_text)) => hex::decode(hex_text).unwrap(),
        _ => panic!("a file view with neither text nor hex"),
    }
}

#[test]
fn every_run_case_does_what_python_did() {
    replay_run_cases(false);
}

/// The same cases with the core image library behind the port in place of the corpus's recorded flow and verdicts:
/// the manifest's flow is the one Python rendered, and every replayed receipt is decided again as the oracle did.
#[test]
fn every_run_case_does_what_python_did_with_the_core_image_library() {
    replay_run_cases(true);
}

fn replay_run_cases(library: bool) {
    let corpus = run_store_corpus();
    let mut failures = Vec::new();
    for case in corpus["cases"].as_array().unwrap() {
        let work = common::Scratch::new("run_store_case");
        let mut harness = Harness::new(&corpus, case, &work, library);
        let results: Vec<Value> = case["ops"].as_array().unwrap().iter().map(|op| recorded(harness.operate(op))).collect();
        let expected = case["expect"]["results"].as_array().unwrap();
        for (index, (got, want)) in results.iter().zip(expected).enumerate() {
            if got != want {
                failures.push(format!("{} operation {index} ({}): expected {want} got {got}", case["name"], case["ops"][index]["op"]));
            }
        }
        let want_files: std::collections::BTreeMap<String, Vec<u8>> =
            case["expect"]["files"].as_object().unwrap().iter().map(|(name, view)| (name.clone(), expected_bytes(view))).collect();
        let got_files = harness.files();
        if got_files.keys().ne(want_files.keys()) {
            failures.push(format!("{}: files {:?} expected {:?}", case["name"], got_files.keys().collect::<Vec<_>>(), want_files.keys().collect::<Vec<_>>()));
        }
        for (name, want) in &want_files {
            if got_files.get(name) != Some(want) {
                failures.push(format!("{}: {name} differs:\n  want {}\n  got  {}", case["name"], String::from_utf8_lossy(want), got_files.get(name).map_or(String::new(), |got| String::from_utf8_lossy(got).to_string())));
            }
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ from Python:\n{}", failures.len(), corpus["cases"].as_array().unwrap().len(), failures.join("\n"));
}

#[test]
fn a_session_id_names_the_directory_python_names() {
    let corpus = run_store_corpus();
    for row in corpus["dir_names"].as_array().unwrap() {
        assert_eq!(run_dir_name(row["session"].as_str().unwrap()), row["name"].as_str().unwrap(), "{}", row["session"]);
    }
}

#[test]
fn a_journal_line_is_valid_exactly_when_python_says() {
    let corpus = run_store_corpus();
    let mut wrong = Vec::new();
    for row in corpus["extras"].as_array().unwrap() {
        let entry = row["entry"].as_object().unwrap();
        if Extras::valid(entry) != row["valid"].as_bool().unwrap() {
            wrong.push(row["name"].as_str().unwrap().to_string());
        }
    }
    assert!(wrong.is_empty(), "the validity of these lines differs from Python: {wrong:?}");
}

// ------------------------------------------------------------------ the governor

struct Scripted {
    table: HashMap<String, Decision>,
}

impl GovernorPolicy for Scripted {
    fn reading_bytes(&self, reading: &Value) -> Result<Vec<u8>, PolicyFailure> {
        prismpath_rs::canon2::write_json(reading).map_err(|rule| PolicyFailure { kind: "Canon2Error".into(), message: rule.rule().into() })
    }

    fn decide(&self, reading: &[u8]) -> Result<Decision, PolicyFailure> {
        let document: Value = prismpath_rs::canon2::read(reading).unwrap().to_json();
        let tool = document["tool"].as_str().unwrap();
        if tool == "boom" {
            return Err(PolicyFailure { kind: "ValueError".into(), message: "cannot".into() });
        }
        Ok(self.table[tool].clone())
    }
}

struct BrokenJournal;

impl ReceiptJournal for BrokenJournal {
    fn append(&self, _reading: &[u8], _verdict: &Value, _extras: Option<&Extras>, _expect: Option<usize>) -> Result<usize, RunError> {
        Err(RunError::Io(std::io::Error::other("disk full")))
    }
}

fn scripted_policy(corpus: &Value) -> Scripted {
    let table = corpus["governor"]["policy"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, entry)| {
            let decision = Decision {
                kind: entry["kind"].as_str().unwrap().to_string(),
                cause: entry["cause"].as_str().map(str::to_string),
                cause_code: entry["cause_code"].as_i64(),
                verdict: entry["verdict"].clone(),
            };
            (name.clone(), decision)
        })
        .collect();
    Scripted { table }
}

fn outcome_view(outcome: &prismpath_hotswap_rs::governor::Outcome) -> Value {
    json!({"kind": outcome.kind, "cause": outcome.cause, "cause_code": outcome.cause_code, "receipt": outcome.receipt,
        "failure": outcome.failure, "reading": outcome.reading.as_ref().map(hex::encode)})
}

fn governor_for(case: &Value, corpus: &Value, work: &std::path::Path, opened: &Arc<AtomicBool>) -> Governor {
    let image = CorpusImage::new(corpus).image;
    let store = RunStore::new(work.join("runs"), None);
    let policy = Box::new(scripted_policy(corpus));
    match case["journal"].as_str().unwrap() {
        "run" => Governor::new(policy, Box::new(store.open("g", &image).unwrap().with_decider("python"))).with_attempts(case["attempts"].as_u64().map_or(STATE_ATTEMPTS, |count| count as usize)),
        "broken" => Governor::new(policy, Box::new(BrokenJournal)),
        kind => {
            let (flag, fails) = (opened.clone(), kind == "lazy_fails");
            Governor::lazy(
                policy,
                Box::new(move || {
                    flag.store(true, Ordering::SeqCst);
                    if fails {
                        return Err(RunError::Io(std::io::Error::other("read only")));
                    }
                    Ok(Box::new(store.open("g", &image)?.with_decider("python")) as Box<dyn ReceiptJournal>)
                }),
            )
        }
    }
}

fn govern_step(governor: &Governor, policy: &Scripted, step: &Value) -> Value {
    let reading = step["govern"].clone();
    let override_tool = step.get("propose_decision").and_then(Value::as_str).map(str::to_string);
    let script: Mutex<VecDeque<Option<usize>>> = Mutex::new(step["state"].as_array().into_iter().flatten().map(|pair| pair[1].as_u64().map(|held| held as usize)).collect());
    let table = scripted_policy_for(policy);
    let propose = move |_fields: Option<&Value>| -> Result<Proposal<'static>, String> {
        let raw = table.reading_bytes(&reading).map_err(|failure| failure.message)?;
        let decision = table.decide(&raw).map_err(|failure| failure.message)?;
        let decision = match &override_tool {
            Some(tool) => table.decide(&table.reading_bytes(&json!({"tool": tool})).unwrap()).map_err(|failure| failure.message)?,
            None => decision,
        };
        Ok(Proposal { reading: raw, decision, extras: ExtrasOf::Nothing })
    };
    let state = || -> Result<(Option<Value>, Option<usize>), String> { Ok((None, script.lock().unwrap().pop_front().expect("a scripted state"))) };
    let has_state = step["state"].as_array().is_some_and(|list| !list.is_empty());
    match governor.govern(&propose, if has_state { Some(&state) } else { None }) {
        Ok(outcome) => outcome_view(&outcome),
        Err(raised) => json!({"raised": raised}),
    }
}

fn scripted_policy_for(policy: &Scripted) -> Scripted {
    Scripted { table: policy.table.clone() }
}

#[test]
fn every_governor_case_answers_as_python_did() {
    let corpus = run_store_corpus();
    let mut failures = Vec::new();
    for case in corpus["governor"]["cases"].as_array().unwrap() {
        let work = common::Scratch::new("governor_case");
        let opened = Arc::new(AtomicBool::new(false));
        let governor = governor_for(case, &corpus, &work, &opened);
        let policy = scripted_policy(&corpus);
        let mut results = Vec::new();
        for step in case["steps"].as_array().unwrap() {
            let result = if step.get("opened").is_some() {
                json!({"opened": if case["journal"] == "run" { true } else { opened.load(Ordering::SeqCst) }})
            } else if step.get("decide").is_some() {
                let extras = step.get("extras").map_or(ExtrasOf::Nothing, |spec| ExtrasOf::Fixed(Box::new(extras_of(Some(spec)))));
                outcome_view(&governor.decide(&step["decide"], extras, None, step.get("subject").and_then(Value::as_str).unwrap_or("reading")))
            } else {
                govern_step(&governor, &policy, step)
            };
            results.push(result);
        }
        let expected = case["expect"]["results"].as_array().unwrap();
        for (index, (got, want)) in results.iter().zip(expected).enumerate() {
            if got != want {
                failures.push(format!("{} step {index}: expected {want} got {got}", case["name"]));
            }
        }
        let directory = work.join("runs").join("g");
        let mut got_files = std::collections::BTreeMap::new();
        if directory.exists() {
            for item in std::fs::read_dir(&directory).unwrap().map(|item| item.unwrap()).filter(|item| item.file_name() != "lock") {
                got_files.insert(item.file_name().into_string().unwrap(), std::fs::read(item.path()).unwrap());
            }
        }
        let want_files: std::collections::BTreeMap<String, Vec<u8>> = case["expect"]["files"].as_object().unwrap().iter().map(|(name, view)| (name.clone(), expected_bytes(view))).collect();
        if got_files != want_files {
            failures.push(format!("{}: the run's files differ from Python's", case["name"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The governor's own policy, the library's `Policy` under the agent's reading domain, decides every reading of the
/// corpus as Python's reference did, and the verdict it hands the journal is the oracle's.
#[test]
fn the_core_image_library_decides_the_corpus_readings_as_the_reference_did() {
    use prismpath_hotswap_rs::core_image::run_port::GovernedPolicy;
    use prismpath_hotswap_rs::core_image::{Policy, ReadingDomain};
    let corpus = run_store_corpus();
    let image = CorpusImage::new(&corpus).image;
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(format!("{}/tests/fixtures/core_image.json", env!("CARGO_MANIFEST_DIR"))).unwrap()).unwrap();
    let domain = ReadingDomain::from_json(&fixture["domains"]["agent"]).unwrap();
    let policy = GovernedPolicy::new(Policy::new(&image, domain).expect("the corpus image is the agent's policy"));
    let library = CoreImageLibrary;
    assert_eq!(Some(corpus["image"]["flow"].as_str().unwrap().to_string()), library.flow_of(&image));
    for (name, reading) in corpus["readings"].as_object().unwrap() {
        let bytes = hex::decode(reading["hex"].as_str().unwrap()).unwrap();
        let decision = policy.decide(&bytes).unwrap();
        assert_eq!(decision.verdict, reading["verdict"], "{name}");
        let target = reading["verdict"]["target"].as_str().unwrap();
        assert_eq!(decision.kind, target.split('_').next().unwrap(), "{name}: the kind a target names");
        assert_eq!(decision.cause.is_some(), target != "allow", "{name}");
        assert_eq!(library.decide(&image, &bytes).unwrap(), reading["verdict"], "{name}");
    }
    // a reading the core cannot read is the core's refusal, in the oracle's shape, and a value outside the
    // domain is the policy's, with its detail and no code
    let unreadable = library.decide(&image, b"not canon").unwrap();
    assert_eq!(unreadable["verdict"], "refuse");
    assert!(unreadable["code"].is_i64(), "{unreadable}");
    assert!(policy.reading_bytes(&json!({"tool": "list_dir"})).is_ok());
    assert_eq!(policy.reading_bytes(&json!({"tool": 1.5})).unwrap_err().kind, "Canon2Error");
}
