// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC

//! The Rust leg of the guard ledger differential (prismpath/tests/test_guard_rust_parity.py). An adapter, not part of
//! the crate: it reads one JSON request on stdin and prints one JSON answer.
//!
//! `write <path>` runs the crossings of the request through the floor of the request's policies and writes the
//! verdict ledger to `path` with a stepping clock, then prints its root, the policy hash and the provenance manifest.
//! `read <path>` reads a ledger Python wrote, prints its root, whether every line is what this crate writes for the
//! same event, the policy hash of the request's policies and this crate's verdict for each text of the request.
use prismpath_rs::guard::ledger::{attest_verdicts, AuditLedger, SteppingClock, VerdictRecorder};
use prismpath_rs::guard::policy::{compose, parse_policy, Direction, Guard};
use serde_json::{json, Value};
use std::io::Read;

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(2);
}

fn guard_of(request: &Value) -> Guard {
    let policies = request["policies"]
        .as_array()
        .unwrap_or_else(|| fail("no policies"))
        .iter()
        .map(|source| parse_policy(source.as_str().unwrap_or_default()).unwrap_or_else(|error| fail(&error.to_string())))
        .collect();
    compose(policies).unwrap_or_else(|error| fail(&error.to_string()))
}

fn direction_of(name: &Value) -> Direction {
    Direction::from_name(name.as_str().unwrap_or_default()).unwrap_or_else(|| fail("unknown direction"))
}

fn write(path: &str, request: &Value) -> Value {
    let guard = guard_of(request);
    let secret = request["secret_hex"].as_str().map(|text| hex::decode(text).unwrap_or_else(|_| fail("bad secret")));
    let gate_id = request["gate_id"].as_str().map(str::to_string);
    let recorder = VerdictRecorder::new(&guard, secret, request["actor"].as_str().unwrap_or("guard"), gate_id.clone());
    let clock = SteppingClock::new(request["start_us"].as_i64().unwrap_or(0), request["step_us"].as_i64().unwrap_or(1));
    let _ = std::fs::remove_file(path);
    let mut ledger = AuditLedger::open(path.into(), Box::new(clock)).unwrap_or_else(|error| fail(&error.to_string()));
    for crossing in request["crossings"].as_array().unwrap_or_else(|| fail("no crossings")) {
        let text = crossing["text"].as_str().unwrap_or_default();
        let verdict = guard.check(text, direction_of(&crossing["direction"]));
        recorder.record(&mut ledger, &verdict, Some(text)).unwrap_or_else(|error| fail(&error.to_string()));
    }
    let manifest = attest_verdicts(&ledger, &guard, request["label"].as_str().unwrap_or("guard"), request["created"].as_str().unwrap_or(""), gate_id.as_deref());
    json!({"root": ledger.current_root(), "policy_hash": guard.policy_hash(), "manifest": manifest})
}

fn read(path: &str, request: &Value) -> Value {
    let guard = guard_of(request);
    let ledger = AuditLedger::read(path.into()).unwrap_or_else(|error| fail(&error.to_string()));
    let on_disk = std::fs::read(path).unwrap_or_else(|error| fail(&error.to_string()));
    let written: Vec<u8> = ledger.lines().unwrap_or_else(|error| fail(&error.to_string())).into_iter().flat_map(|mut line| {
        line.push(b'\n');
        line
    }).collect();
    let verdicts: Vec<Value> = request["crossings"]
        .as_array()
        .map(|crossings| crossings.as_slice())
        .unwrap_or_default()
        .iter()
        .map(|crossing| {
            let verdict = guard.check(crossing["text"].as_str().unwrap_or_default(), direction_of(&crossing["direction"]));
            json!({"allowed": verdict.allowed, "policy": verdict.policy, "rule": verdict.rule, "citation": verdict.citation})
        })
        .collect();
    json!({"root": ledger.current_root(), "events": ledger.events().len(), "lines_identical": written == on_disk, "policy_hash": guard.policy_hash(), "verdicts": verdicts})
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let (Some(mode), Some(path)) = (arguments.get(1), arguments.get(2)) else { fail("usage: guard_ledger_diff write|read <path>") };
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap_or_else(|error| fail(&error.to_string()));
    let request: Value = serde_json::from_str(&input).unwrap_or_else(|error| fail(&error.to_string()));
    let answer = match mode.as_str() {
        "write" => write(path, &request),
        "read" => read(path, &request),
        _ => fail("unknown mode"),
    };
    println!("{answer}");
}
