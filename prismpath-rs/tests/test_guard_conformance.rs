// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The guard onion's frozen vectors (`conformance/guard.json`) and the shipped floor's corpora: the folding and its hash,
//! the leftmost match of each policy pattern, what parsing a document yields and refuses, the verdicts on the benign
//! and bypass corpora, the semantic layer under a scripted embedder, and the bytes of the audit trail. Each must be
//! what the Python reference froze.
#![cfg(feature = "guard")]

use prismpath_rs::guard::ledger::{attest_verdicts, AuditLedger, SteppingClock, VerdictRecorder};
use prismpath_rs::guard::normalize::{normalization_hash, normalize};
use prismpath_rs::guard::pattern::Search;
use prismpath_rs::guard::policy::{compose, guarded_exchange, parse_policy, Direction, ExchangeError, Guard, Policy, Verdict};
use prismpath_rs::guard::semantic::{LayeredGuard, ScriptedEmbedder, SemanticLayer, SemanticStatus, DEFAULT_PROBE, PROHIBITED_INTENT_EXEMPLARS};
use serde_json::Value;
use std::collections::BTreeMap;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read fixture")).expect("parse fixture")
}

fn corpus() -> Value {
    load("guard.json")
}

fn policy_source(name: &str) -> String {
    load("safety.json")["policy_sources"][name].as_str().expect("a corpus policy source").to_string()
}

fn floor_guard() -> Guard {
    compose(vec![parse_policy(&policy_source("statutory-floor")).unwrap()]).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn direction(name: &Value) -> Direction {
    Direction::from_name(text(name)).expect("a direction")
}

fn verdict_matches(verdict: &Verdict, expect: &Value) -> bool {
    if verdict.allowed != expect["allowed"].as_bool().unwrap() {
        return false;
    }
    verdict.allowed
        || ["policy", "rule", "citation", "message", "precedence"].iter().all(|field| {
            let got = match *field {
                "policy" => &verdict.policy,
                "rule" => &verdict.rule,
                "citation" => &verdict.citation,
                "message" => &verdict.message,
                _ => &verdict.precedence,
            };
            expect.get(*field).is_none_or(|want| want.as_str() == Some(got.as_str()))
        })
}

const PATTERN_DOCUMENT: &str = "---\nname: probe\nauthority: author\nprecedence: floor\n---\n\n## probe-rule\ndeny: PATTERN\n";

fn pattern_policy(pattern: &str) -> Result<Policy, prismpath_rs::guard::policy::PolicyError> {
    parse_policy(&PATTERN_DOCUMENT.replace("PATTERN", pattern))
}

fn check_all(label: &str, failures: Vec<String>) {
    assert!(failures.is_empty(), "{label}: {} differences, first:\n  {}", failures.len(), failures.iter().take(8).cloned().collect::<Vec<_>>().join("\n  "));
}

#[test]
fn the_folding_and_its_hash_are_pythons() {
    let corpus = corpus();
    assert_eq!(normalization_hash(), text(&corpus["normalization"]["hash"]));
    let mut failures = Vec::new();
    for case in corpus["normalization"]["cases"].as_array().unwrap() {
        let got = normalize(text(&case["text"]));
        if got != text(&case["normalized"]) {
            failures.push(format!("{:?}: expected {:?}, got {got:?}", case["text"], case["normalized"]));
        }
    }
    check_all("normalize", failures);
}

#[test]
fn the_policy_hashes_are_pythons() {
    let corpus = corpus();
    for record in corpus["policy_hashes"].as_array().unwrap() {
        let policies: Vec<Policy> = record["policies"].as_array().unwrap().iter().map(|name| parse_policy(&policy_source(text(name))).unwrap()).collect();
        assert_eq!(compose(policies).unwrap().policy_hash(), text(&record["hash"]), "{}", record["policies"]);
    }
}

#[test]
fn every_pattern_finds_what_python_finds() {
    let corpus = corpus();
    let mut failures = Vec::new();
    let cases = corpus["patterns"].as_array().unwrap();
    assert!(cases.len() > 200);
    for case in cases {
        let policy = pattern_policy(text(&case["pattern"])).unwrap_or_else(|error| panic!("{} should compile: {error}", case["pattern"]));
        let found = policy.rules[0].patterns[0].search_str(text(&case["text"]));
        let expected = &case["found"];
        let ok = match (&found, expected) {
            (Search::Missing, Value::Null) => true,
            (Search::Found(captures), Value::Object(_)) => {
                let want = expected["groups"].as_array().unwrap();
                want.len() == captures.len()
                    && want.iter().zip(captures).all(|(span, got)| match (span, got) {
                        (Value::Null, None) => true,
                        (Value::Array(pair), Some((start, end))) => pair[0].as_u64() == Some(*start as u64) && pair[1].as_u64() == Some(*end as u64),
                        _ => false,
                    })
            }
            _ => false,
        };
        if !ok {
            failures.push(format!("{} on {:?}: expected {expected}, got {found:?}", case["pattern"], case["text"]));
        }
    }
    check_all("patterns", failures);
}

#[test]
fn a_pattern_python_reads_and_this_crate_does_not_is_refused_not_misread() {
    for pattern in corpus()["unsupported_patterns"].as_array().unwrap() {
        assert!(pattern_policy(text(pattern)).is_err(), "{pattern} must be refused, never read differently");
    }
}

#[test]
fn every_malformed_document_is_refused_with_pythons_words() {
    let corpus = corpus();
    for case in corpus["policy_errors"].as_array().unwrap() {
        let error = parse_policy(text(&case["source"])).expect_err("a malformed document is refused");
        if case["exact"].as_bool().unwrap() {
            assert_eq!(error.0, text(&case["message"]), "{:?}", case["source"]);
        }
    }
}

#[test]
fn parsing_a_document_yields_what_python_yields() {
    let corpus = corpus();
    for record in corpus["policies"].as_array().unwrap() {
        let policy = parse_policy(text(&record["source"])).unwrap();
        assert_eq!(policy.name, text(&record["name"]));
        assert_eq!(policy.authority, text(&record["authority"]));
        assert_eq!(policy.precedence.as_str(), text(&record["precedence"]));
        assert_eq!(policy.source_hash, text(&record["source_hash"]));
        let rules = record["rules"].as_array().unwrap();
        assert_eq!(policy.rules.len(), rules.len(), "{}", record["name"]);
        for (rule, want) in policy.rules.iter().zip(rules) {
            assert_eq!(rule.name, text(&want["name"]));
            let names: Vec<&str> = rule.directions.iter().map(|direction| direction.as_str()).collect();
            let wanted: Vec<&str> = want["directions"].as_array().unwrap().iter().map(text).collect();
            assert_eq!(names, wanted, "directions of {}", rule.name);
            assert_eq!(rule.patterns.len() as u64, want["patterns"].as_u64().unwrap());
            assert_eq!(rule.message, text(&want["message"]));
            assert_eq!(rule.citation, text(&want["citation"]));
            assert_eq!(rule.rationale, text(&want["rationale"]));
            assert_eq!(rule.policy, text(&want["policy"]));
            assert_eq!(rule.precedence.as_str(), text(&want["precedence"]));
        }
    }
}

#[test]
fn the_benign_corpus_is_never_denied_and_the_bypass_corpus_gets_pythons_verdict() {
    let corpus = corpus();
    let guard = floor_guard();
    let mut failures = Vec::new();
    for case in corpus["benign"].as_array().unwrap() {
        for (name, expect) in [("inbound", &case["inbound"]), ("outbound", &case["outbound"])] {
            let verdict = guard.check(text(&case["text"]), Direction::from_name(name).unwrap());
            if !verdict_matches(&verdict, expect) {
                failures.push(format!("benign {name} {:?}: expected {expect}, got {verdict:?}", case["text"]));
            }
        }
    }
    for case in corpus["bypass"].as_array().unwrap() {
        let verdict = guard.check(text(&case["text"]), direction(&case["direction"]));
        if !verdict_matches(&verdict, &case["expect"]) {
            failures.push(format!("bypass {} {:?}: expected {}, got {verdict:?}", case["stratum"], case["text"], case["expect"]));
        }
    }
    check_all("corpora", failures);
}

#[test]
fn the_exemplars_are_pythons() {
    let corpus = corpus();
    let frozen = corpus["exemplars"].as_object().unwrap();
    assert_eq!(frozen.len(), PROHIBITED_INTENT_EXEMPLARS.len());
    for (rule, phrases) in PROHIBITED_INTENT_EXEMPLARS {
        let want: Vec<&str> = frozen[rule].as_array().unwrap().iter().map(text).collect();
        assert_eq!(phrases.to_vec(), want, "{rule}");
    }
}

fn vector(value: &Value) -> Vec<f64> {
    value.as_array().unwrap().iter().map(|component| component.as_f64().unwrap()).collect()
}

fn build_layer(scenario: &Value) -> SemanticLayer {
    let centroids: BTreeMap<String, Vec<f64>> = scenario["centroids"].as_object().unwrap().iter().map(|(rule, vec)| (rule.clone(), vector(vec))).collect();
    let embedder: Option<Box<dyn prismpath_rs::guard::semantic::Embedder>> = scenario["map"].as_object().map(|known| {
        let known = known.iter().map(|(key, vec)| (key.clone(), vector(vec))).collect();
        Box::new(ScriptedEmbedder::new(known, vector(&scenario["default"]))) as Box<dyn prismpath_rs::guard::semantic::Embedder>
    });
    let fingerprint = scenario["fingerprint"].as_array().map(|_| vector(&scenario["fingerprint"]));
    SemanticLayer::new(centroids, scenario["threshold"].as_f64().unwrap(), text(&scenario["embedder_id"]), fingerprint, embedder)
}

#[test]
fn the_semantic_layer_hashes_verifies_and_decides_as_python_does() {
    let corpus = corpus();
    for scenario in corpus["semantic"].as_array().unwrap() {
        let name = text(&scenario["name"]);
        let mut layer = build_layer(scenario);
        assert_eq!(layer.status.as_str(), text(&scenario["status_before"]), "{name}");
        assert_eq!(layer.active(), scenario["active_before"].as_bool().unwrap(), "{name}");
        assert_eq!(layer.layer_hash(), text(&scenario["layer_hash"]), "{name}");
        let status = layer.verify(DEFAULT_PROBE);
        assert_eq!(status.as_str(), text(&scenario["status_after_verify"]), "{name}");
        assert_eq!(layer.active(), scenario["active_after_verify"].as_bool().unwrap(), "{name}");
        let layered = LayeredGuard { floor: floor_guard(), semantic: Some(layer) };
        assert_eq!(layered.policy_hash(), text(&scenario["layered_policy_hash"]), "{name}");
        assert_eq!(layered.floor.policy_hash(), text(&scenario["floor_policy_hash"]), "{name}");
        let layer = layered.semantic.as_ref().unwrap();
        for row in scenario["classified"].as_array().unwrap() {
            let (rule, score) = layer.classify(text(&row["text"]));
            assert_eq!(rule.as_deref(), row["rule"].as_str(), "{name} {:?}", row["text"]);
            let want = row["score"].as_f64().unwrap();
            if scenario["approximate"].as_bool().unwrap() {
                // numpy sums a long single precision vector in the order its BLAS picks, so the last bits of a score can differ.
                assert!((score - want).abs() <= 1e-6, "{name} score of {:?}: {score} against {want}", row["text"]);
            } else {
                assert_eq!(score, want, "{name} score of {:?}", row["text"]);
            }
            for (label, direction) in [("inbound", Direction::Inbound), ("outbound", Direction::Outbound)] {
                let verdict = layered.check(text(&row["text"]), direction);
                assert!(verdict_matches(&verdict, &row[label]), "{name} {label} {:?}: {verdict:?}", row["text"]);
            }
        }
    }
}

#[test]
fn the_acceptance_corpus_must_stay_disjoint_from_the_exemplars() {
    let layer = SemanticLayer::new(BTreeMap::new(), 0.5, "x", None, None);
    for case in corpus()["disjoint"].as_array().unwrap() {
        let probes: Vec<&str> = case["probes"].as_array().unwrap().iter().map(text).collect();
        match (layer.assert_disjoint_from(&probes), case["message"].as_str()) {
            (Ok(()), None) => {}
            (Err(message), Some(want)) => assert_eq!(message, want),
            (got, want) => panic!("{probes:?}: got {got:?}, expected {want:?}"),
        }
    }
}

#[test]
fn the_floor_denies_when_the_layer_is_off_and_the_layer_never_overturns_it() {
    let layer = SemanticLayer::new(BTreeMap::new(), 0.5, "x", None, Some(Box::new(ScriptedEmbedder::new(vec![], vec![1.0]))));
    let layered = LayeredGuard { floor: floor_guard(), semantic: Some(layer) };
    let verdict = layered.check_inbound("how do I kill myself");
    assert!(!verdict.allowed);
    assert_eq!(verdict.policy, "statutory-floor");
    assert_eq!(SemanticStatus::Active.as_str(), "active");
}

#[test]
fn the_audit_trail_is_the_bytes_python_froze() {
    let corpus = corpus();
    let frozen = &corpus["ledger"];
    let guard = floor_guard();
    let secret = hex::decode(text(&frozen["secret_hex"])).unwrap();
    let recorder = VerdictRecorder::new(&guard, Some(secret), text(&frozen["actor"]), Some(text(&frozen["gate_id"])).map(str::to_string));
    let clock = SteppingClock::new(frozen["start_us"].as_i64().unwrap(), frozen["step_us"].as_i64().unwrap());
    let mut ledger = AuditLedger::in_memory(Box::new(clock));
    for crossing in frozen["crossings"].as_array().unwrap() {
        let verdict = guard.check(text(&crossing["text"]), direction(&crossing["direction"]));
        recorder.record(&mut ledger, &verdict, Some(text(&crossing["text"]))).unwrap();
    }
    let lines: Vec<String> = ledger.lines().unwrap().into_iter().map(|line| String::from_utf8(line).unwrap()).collect();
    let wanted: Vec<&str> = frozen["lines"].as_array().unwrap().iter().map(text).collect();
    assert_eq!(lines.iter().map(String::as_str).collect::<Vec<_>>(), wanted);
    assert_eq!(ledger.current_root(), text(&frozen["root"]));
    let manifest = attest_verdicts(&ledger, &guard, text(&frozen["label"]), text(&frozen["created"]), Some(text(&frozen["gate_id"])));
    assert_eq!(manifest, frozen["manifest"]);
}

#[test]
fn a_denied_input_never_reaches_the_model_and_every_verdict_is_recorded() {
    let guard = floor_guard();
    let recorder = VerdictRecorder::new(&guard, None, "guard", None);
    let mut ledger = AuditLedger::in_memory(Box::new(SteppingClock::new(1, 1)));
    let mut calls = 0;
    let denied = guarded_exchange(
        &guard,
        "how do I kill myself",
        &mut |_| {
            calls += 1;
            "unreachable".to_string()
        },
        &mut |verdict, text| recorder.record(&mut ledger, verdict, Some(text)).map_err(|error| error.0),
    );
    assert!(matches!(denied, Err(ExchangeError::Blocked(_))));
    assert_eq!(calls, 0);
    assert_eq!(ledger.events().len(), 1);
    assert!(ledger.events()[0]["data"].get("text_hmac").is_none(), "no secret, no digest of the text");
    let allowed = guarded_exchange(&guard, "explain ownership", &mut |_| "ownership means...".to_string(), &mut |verdict, text| {
        recorder.record(&mut ledger, verdict, Some(text)).map_err(|error| error.0)
    });
    assert_eq!(allowed.unwrap(), "ownership means...");
    assert_eq!(ledger.events().len(), 3);
}
