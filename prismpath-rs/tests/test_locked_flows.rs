// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The frozen locked routing corpus (`tests/fixtures/locked_flows.json`, the crate copy of
//! `prismpath/portable/conformance/locked_flows.json`) replayed on a scripted embedMap, with no embedding
//! model and no network. JavaScript replays the same corpus in `run_p1_conformance.mjs`, so this is the
//! second implementation held to it.
//!
//! Two legs. The frozen leg needs nothing but the crate: every case must give its frozen path, stop reason,
//! pending node, would-be pick and cause. The Python leg runs the Python engine over the same cases and
//! needs the final state to match as well, the visit counters and the transcript, and the Python outcome to
//! match the frozen one, so the corpus cannot drift from the reference unseen. It runs when
//! `PRISMPATH_PYTHON` names an interpreter with the package importable; with
//! `PRISMPATH_REQUIRE_CROSS_LANGUAGE` set a missing interpreter is a failure, not a skip.

use prismpath_rs::{parse, run_locked, Lock, RunOpts, RunResult, RunState, Value, WorkerError};
use serde_json::{json, Value as Json};
use std::collections::HashMap;
use std::process::{Command, Stdio};

const ORACLE: &str = include_str!("support/engine_oracle.py");

fn locked_cases() -> Vec<Json> {
    let text = std::fs::read_to_string("tests/fixtures/locked_flows.json").expect("read locked_flows.json");
    let corpus: Json = serde_json::from_str(&text).expect("parse locked_flows.json");
    corpus["cases"].as_array().expect("cases").clone()
}

/// The worker the corpus scripts: the next outcome of the node's list, the last one repeating, and the
/// node's own name as text for a node with no script.
fn scripted_worker(case: &Json) -> impl FnMut(&str, &str, &RunState) -> Result<Value, WorkerError> {
    let script: HashMap<String, Vec<Json>> = case["script"]
        .as_object()
        .expect("script")
        .iter()
        .map(|(node, outcomes)| (node.clone(), outcomes.as_array().expect("outcomes").clone()))
        .collect();
    let mut used: HashMap<String, usize> = HashMap::new();
    move |node: &str, _instruction: &str, _state: &RunState| {
        let Some(outcomes) = script.get(node) else {
            return Ok(Value::Obj(vec![("text".to_string(), Value::Str(node.to_string()))]));
        };
        let index = *used.get(node).unwrap_or(&0);
        used.insert(node.to_string(), index + 1);
        Ok(Value::try_from_json(&outcomes[index.min(outcomes.len() - 1)]).expect("scripted outcome"))
    }
}

/// Run one case in Rust: the lock's conditions are its stored vectors and the embedMap stands in for the
/// embedding model, a text it does not hold embedding as the zero vector the way the Python stub does.
fn rust_run(case: &Json) -> RunResult {
    let graph = parse(case["flow"].as_str().expect("flow"));
    let lock = Lock::from_json(&case["lock"]).expect("lock");
    let dimension = lock.dim;
    let embed_map: HashMap<String, Vec<f32>> = case["embedMap"]
        .as_object()
        .expect("embedMap")
        .iter()
        .map(|(text, encoded)| (text.clone(), prismpath_rs::decode_b64_f32(encoded.as_str().expect("base64")).expect("vector")))
        .collect();
    let opts = RunOpts {
        max_steps: case.get("maxSteps").and_then(Json::as_u64).unwrap_or(25) as usize,
        start: case.get("start").and_then(Json::as_str).map(str::to_string),
        state: case.get("state").map(|state| Value::try_from_json(state).expect("state")),
        human_floor: case.get("humanFloor").and_then(Json::as_f64),
        ..Default::default()
    };
    run_locked(
        &graph,
        scripted_worker(case),
        |text: &str| embed_map.get(text).cloned().unwrap_or_else(|| vec![0.0f32; dimension]),
        &lock,
        opts,
    )
    .expect("locked run")
}

/// The five facts the corpus freezes, read from a run.
fn frozen_facts(result: &RunResult) -> Json {
    json!({
        "path": result.path,
        "stopped": result.stopped,
        "pending_node": result.pending.as_ref().map(|pending| pending.node.clone()),
        "would_pick": result.pending.as_ref().and_then(|pending| pending.would_pick.clone()),
        "cause": result.cause,
    })
}

#[test]
fn every_locked_case_gives_its_frozen_path_stop_pending_pick_and_cause() {
    let cases = locked_cases();
    assert!(cases.len() >= 8, "the corpus has {} cases", cases.len());
    for case in &cases {
        assert_eq!(frozen_facts(&rust_run(case)), case["expect"], "case {}", case["name"]);
    }
}

/// The Python engine's view of the corpus: its outcome and final state for each case.
fn python_outcomes(cases: &[Json]) -> Option<Vec<Json>> {
    let Ok(python) = std::env::var("PRISMPATH_PYTHON") else {
        assert!(
            std::env::var("PRISMPATH_REQUIRE_CROSS_LANGUAGE").is_err(),
            "PRISMPATH_REQUIRE_CROSS_LANGUAGE is set but PRISMPATH_PYTHON is not"
        );
        eprintln!("SKIP: PRISMPATH_PYTHON not set; the frozen leg still ran");
        return None;
    };
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let scenarios: Vec<Json> = cases
        .iter()
        .map(|case| {
            let mut scenario = json!({"flow": case["flow"], "script": case["script"], "lock": case["lock"], "embedMap": case["embedMap"]});
            for key in ["maxSteps", "start", "state", "humanFloor"] {
                if let Some(found) = case.get(key) {
                    scenario[key] = found.clone();
                }
            }
            scenario
        })
        .collect();
    let mut child = Command::new(python)
        .args(["-c", ORACLE])
        .env("PYTHONPATH", repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run python");
    {
        use std::io::Write;
        let request = json!({"scenarios": scenarios, "fuzz": {"seed": 0, "count": 0}});
        child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let pairs: Vec<Json> = serde_json::from_slice(&output.stdout).expect("oracle output");
    Some(pairs.into_iter().map(|pair| pair["python"].clone()).collect())
}

#[test]
fn python_and_rust_agree_on_every_locked_case_including_the_final_state() {
    let cases = locked_cases();
    let Some(outcomes) = python_outcomes(&cases) else { return };
    assert_eq!(outcomes.len(), cases.len());
    for (case, python) in cases.iter().zip(&outcomes) {
        let name = &case["name"];
        let rust = rust_run(case);
        let python_facts = json!({
            "path": python["path"], "stopped": python["stopped"], "pending_node": python["pending"]["node"],
            "would_pick": python["pending"]["would_pick"], "cause": python["cause"],
        });
        assert_eq!(python_facts, case["expect"], "Python against the frozen corpus, case {name}");
        assert_eq!(frozen_facts(&rust), python_facts, "Rust against Python, case {name}");
        let rust_transcript: Vec<Json> = rust.state.transcript.iter().map(Value::to_json).collect();
        assert_eq!(json!(rust_transcript), python["transcript"], "transcript, case {name}");
        let rust_visits: serde_json::Map<String, Json> = rust.state.visits.iter().map(|(node, count)| (node.clone(), json!(count))).collect();
        assert_eq!(Json::Object(rust_visits), python["visits"], "visit counters, case {name}");
    }
}
