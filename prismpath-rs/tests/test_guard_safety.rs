// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The guard's frozen safety vectors (`conformance/safety.json`): every case must give the verdict, the rule, the
//! policy and the citation the Python guard froze, and the policy documents the corpus embeds must parse here.
#![cfg(feature = "guard")]

use prismpath_rs::guard::policy::{compose, parse_policy, Direction, Policy};
use serde_json::Value;
use std::collections::HashMap;

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/safety.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read safety.json")).expect("parse safety.json")
}

fn policies(corpus: &Value) -> HashMap<String, Policy> {
    corpus["policy_sources"]
        .as_object()
        .expect("policy_sources")
        .iter()
        .map(|(name, source)| (name.clone(), parse_policy(source.as_str().expect("source text")).expect("a corpus policy parses")))
        .collect()
}

#[test]
fn every_frozen_safety_vector_gets_the_frozen_verdict() {
    let corpus = corpus();
    let parsed = policies(&corpus);
    let cases = corpus["cases"].as_array().expect("cases");
    assert!(cases.len() >= 136, "the corpus holds {} cases", cases.len());
    let mut failures = Vec::new();
    for case in cases {
        let names: Vec<&str> = case["policies"].as_array().unwrap().iter().map(|name| name.as_str().unwrap()).collect();
        let guard = compose(names.iter().map(|name| parsed[*name].clone()).collect()).expect("a floor policy composes");
        let direction = Direction::from_name(case["direction"].as_str().unwrap()).expect("direction");
        let verdict = guard.check(case["text"].as_str().unwrap(), direction);
        let expect = &case["expect"];
        let matches = verdict.allowed == expect["allowed"].as_bool().unwrap()
            && (verdict.allowed
                || (verdict.policy == expect["policy"].as_str().unwrap()
                    && verdict.rule == expect["rule"].as_str().unwrap()
                    && verdict.citation == expect["citation"].as_str().unwrap()));
        if !matches {
            failures.push(format!("{} {:?}: expected {expect}, got {verdict:?}", case["direction"], case["text"]));
        }
    }
    assert!(failures.is_empty(), "the guard diverged from the frozen boundary:\n  {}", failures.join("\n  "));
}
