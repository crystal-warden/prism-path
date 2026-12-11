// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust hook answers every input of the hook corpus (`hook_io.json`) as Python's `prismpath agent hook` did: the
//! same standard output, exit code, journal lines and outcome lines, under each of the four starter policies, for the
//! recorded Claude Code inputs, the adversary probes, the calls generated across every tool and the sessions whose
//! answers depend on the calls before them.
//!
//! The corpus masks the per call sandbox rewrite and runs with the sandbox unsupported, so each run here does too
//! (`SandboxMode::Off`). Its receipts name `python` as their decider, so the Rust hook is told to write that name:
//! a receipt's hash covers it, and the outcome lines carry the receipt's hash.

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;
#[path = "common/zone_support.rs"]
mod zone_support;

use serde_json::Value;
use support::{corpus, Arena};

/// What differs between two recorded results, named by member.
fn differences(expected: &Value, got: &Value) -> String {
    ["stdout", "exit_code", "journal", "outcomes"]
        .iter()
        .filter(|member| expected[**member] != got[**member])
        .map(|member| format!("{member}: expected {} but got {}", expected[*member], got[*member]))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Every case and every sequence under one starter. Returns (cases run, cases that agree, what disagrees).
fn run_starter(starter: &str) -> (usize, Vec<String>) {
    let corpus = corpus();
    let arena = Arena::new(&corpus);
    let mut run = 0;
    let mut disagreements = Vec::new();
    for case in corpus["cases"].as_array().unwrap() {
        let got = match case.get("zone_home") {
            Some(recipe) if zone_support::needs_missing_adapter(recipe) => continue,
            Some(recipe) => zone_support::run_in_zone_home(&arena, starter, recipe, &case["stdin"], &case["environment"], (0, 0)),
            None => arena.run_one(starter, &case["stdin"], &case["environment"], case["zone"].as_str(), (0, 0)),
        };
        let expected = &case["results"][starter];
        run += 1;
        if &got != expected {
            disagreements.push(format!("{} under {starter}: {}", case["name"].as_str().unwrap(), differences(expected, &got)));
        }
    }
    for sequence in corpus["sequences"].as_array().unwrap() {
        let name = sequence["name"].as_str().unwrap();
        let session = sequence["inputs"][0]["json"]["session_id"].as_str().unwrap();
        let (mut seen_journal, mut seen_outcomes) = (0, 0);
        for (step, input) in sequence["inputs"].as_array().unwrap().iter().enumerate() {
            let zone = input["zone"].as_str();
            let empty = Value::Object(Default::default());
            let environment = input.get("environment").unwrap_or(&empty);
            let got = match input.get("zone_home") {
                Some(recipe) => zone_support::run_in_zone_home(&arena, starter, recipe, input, environment, (seen_journal, seen_outcomes)),
                None => arena.run_one(starter, input, environment, zone, (seen_journal, seen_outcomes)),
            };
            let (journal, outcomes) = arena.journal_of(starter, session);
            (seen_journal, seen_outcomes) = (journal.len(), outcomes.len());
            let expected = &sequence["results"][starter][step];
            run += 1;
            if &got != expected {
                disagreements.push(format!("sequence {name} step {step} under {starter}: {}", differences(expected, &got)));
            }
        }
    }
    (run, disagreements)
}

fn held_to_python(starter: &str) {
    let (run, disagreements) = run_starter(starter);
    eprintln!("{starter}: {} of {run} answers are Python's", run - disagreements.len());
    assert!(disagreements.is_empty(), "{} of {run} disagree under {starter}:\n{}", disagreements.len(), disagreements.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn the_strict_starter_answers_every_input_as_python_did() {
    held_to_python("strict");
}

#[test]
fn the_default_starter_answers_every_input_as_python_did() {
    held_to_python("default");
}

#[test]
fn the_review_starter_answers_every_input_as_python_did() {
    held_to_python("review");
}

#[test]
fn the_session_starter_answers_every_input_as_python_did() {
    held_to_python("session");
}

#[test]
fn the_corpus_holds_the_cases_the_proof_counts() {
    let corpus = corpus();
    assert_eq!(corpus["cases"].as_array().unwrap().len(), 683);
    assert_eq!(corpus["sequences"].as_array().unwrap().len(), 6);
}
