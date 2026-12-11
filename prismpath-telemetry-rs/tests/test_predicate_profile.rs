// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust twin of the profile part of the telemetry tools corpus: every cell of every flow answers the
//! profile Python answered, byte for byte in its wire cost, and a request for a cell the policy does not
//! have is refused the way Python refuses it.
use prismpath_rs::parse;
use prismpath_telemetry_rs::predicate_profile::{cell_profile, profile_wire_bytes, ProfileError};
use prismpath_telemetry_rs::quantizer;
use serde_json::Value;

fn corpus() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/telemetry_tools.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read telemetry_tools.json")).expect("parse telemetry_tools.json")
}

fn error_name(error: &ProfileError) -> &'static str {
    match error {
        ProfileError::UnknownField(_) => "KeyError",
        ProfileError::SymbolOutsidePartition { .. } => "IndexError",
        ProfileError::NotComparable { .. } => "TypeError",
        ProfileError::NoAtoms(_) => "ValueError",
    }
}

#[test]
fn corpus_pinned() {
    let corpus = corpus();
    let flows = corpus["profile"]["flows"].as_array().unwrap();
    assert_eq!(flows.len(), 4);
    let probes: usize = flows.iter().map(|flow| flow["cases"].as_array().unwrap().len()).sum();
    assert_eq!(probes, 67);
}

#[test]
fn every_probe_answers_what_python_answered() {
    let corpus = corpus();
    for flow in corpus["profile"]["flows"].as_array().unwrap() {
        let name = flow["name"].as_str().unwrap();
        let graph = parse(flow["flow"].as_str().unwrap());
        let parts = quantizer::build_partitions(&graph).unwrap();
        for case in flow["cases"].as_array().unwrap() {
            let field = case["field"].as_str().unwrap();
            let symbol = case["symbol"].as_i64().unwrap();
            let answer = cell_profile(&graph, &parts, field, symbol);
            match (case.get("profile"), case.get("error")) {
                (Some(expected), None) => {
                    let profile = answer.unwrap_or_else(|error| panic!("[{name} {field} {symbol}] refused: {error}"));
                    assert_eq!(&profile, expected, "[{name} {field} {symbol}]");
                    let wire_bytes = profile_wire_bytes(&profile).unwrap();
                    assert_eq!(wire_bytes as u64, case["wire_bytes"].as_u64().unwrap(), "[{name} {field} {symbol}] wire cost");
                }
                (None, Some(expected)) => {
                    let error = answer.expect_err(&format!("[{name} {field} {symbol}] answered a cell the policy does not have"));
                    assert_eq!(error_name(&error), expected.as_str().unwrap(), "[{name} {field} {symbol}]");
                }
                _ => panic!("[{name} {field} {symbol}] the corpus case holds neither or both of a profile and an error"),
            }
        }
    }
}

#[test]
fn the_cells_of_a_categorical_field_follow_the_order_the_nodes_were_written_in() {
    // The reference reads nodes in document order, so `zeta` comes before `alpha` here and the cell of
    // "b" comes before the cell of "a". Sorting the node names, as this crate once did, swapped them.
    let flow = "---\nname: order\nstart: zeta\n---\n## zeta\n-> one: when kind == \"b\"\n-> two: else\n## alpha\n-> one: when kind == \"a\"\n-> two: else\n## one\n## two\n";
    let graph = parse(flow);
    let parts = quantizer::build_partitions(&graph).unwrap();
    let consts: Vec<Option<&str>> = parts["kind"].cells.iter().map(|cell| cell.const_val.as_deref()).collect();
    assert_eq!(consts[..2], [Some("b"), Some("a")]);
}
