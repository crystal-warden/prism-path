// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust twin of the spiral pack part of the telemetry tools corpus. Every baked flow gives Python's
//! sidecar byte for byte, every refusal says what Python says, a damaged sidecar reads the way Python
//! reads it, and the referee names what Python names in a tampered one.
use prismpath_rs::parse;
use prismpath_telemetry_rs::spiral_pack::{self, SidecarError, SidecarKind};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn corpus() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/telemetry_tools.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read telemetry_tools.json")).expect("parse telemetry_tools.json")
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(|item| item.as_str().unwrap().to_string()).collect()
}

/// A read sidecar as the corpus holds it, the shape Python's `parse_sidecar` returns.
fn parsed_json(sidecar: &spiral_pack::Sidecar) -> Value {
    let mut nodes = serde_json::Map::new();
    for (name, node) in &sidecar.nodes {
        let fields: Vec<Value> = node
            .fields
            .iter()
            .map(|field| {
                let cells: Vec<Value> = field.cells.iter().map(|cell| json!({"lo": cell.lo, "hi": cell.hi, "rep": cell.rep})).collect();
                json!({"field": field.field, "kind": field.kind.name(), "n": field.n, "cells": cells})
            })
            .collect();
        let bands: Vec<Value> = node.bands.iter().map(|band| json!({"base": band.base, "width": band.width, "route": band.route})).collect();
        nodes.insert(name.clone(), json!({"fields": fields, "bands": bands, "size": node.size, "cell_n": node.cell_n}));
    }
    json!({"version": sidecar.version, "nodes": nodes})
}

fn error_kind(error: &SidecarError) -> &'static str {
    match error {
        SidecarError::BadMagic => "bad_magic",
        SidecarError::BadVersion(_) => "bad_version",
        SidecarError::Truncated => "truncated",
        SidecarError::BadText => "bad_text",
        SidecarError::NoLayout(_) => "no_layout",
    }
}

#[test]
fn corpus_pinned() {
    let corpus = corpus();
    assert_eq!(corpus["spiral_pack"]["bake"].as_array().unwrap().len(), 12);
    assert_eq!(corpus["spiral_pack"]["damaged"].as_array().unwrap().len(), 14);
}

#[test]
fn every_flow_bakes_to_the_sidecar_python_baked_or_is_refused_in_its_words() {
    for case in corpus()["spiral_pack"]["bake"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let graph = parse(case["flow"].as_str().unwrap());
        let nodes: Option<Vec<String>> = case["nodes"].as_array().map(|_| strings(&case["nodes"]));
        let lint = strings(&case["lint_errors"]);
        let baked = spiral_pack::serialize_layouts(&graph, nodes.as_deref(), &lint);
        match case.get("refused") {
            Some(message) => {
                assert_eq!(baked.expect_err(&format!("[{name}] baked a flow Python refuses")), message.as_str().unwrap(), "[{name}]");
            }
            None => {
                let blob = baked.unwrap_or_else(|reason| panic!("[{name}] refused: {reason}"));
                assert_eq!(hex::encode(&blob), case["sidecar_hex"].as_str().unwrap(), "[{name}] sidecar bytes");
                assert_eq!(hex::encode(Sha256::digest(&blob)), case["sha256"].as_str().unwrap(), "[{name}]");
                assert_eq!(parsed_json(&spiral_pack::parse_sidecar(&blob).unwrap()), case["parsed"], "[{name}] parsed");
                assert_eq!(spiral_pack::verify_derived_equals_baked(&graph, &blob).unwrap(), strings(&case["referee"]), "[{name}] referee");
            }
        }
    }
}

#[test]
fn a_damaged_sidecar_reads_and_is_judged_as_python_judges_it() {
    for case in corpus()["spiral_pack"]["damaged"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let data = hex::decode(case["data_hex"].as_str().unwrap()).unwrap();
        let graph = parse(case["flow"].as_str().unwrap());
        match (case.get("parsed"), case.get("parse_error")) {
            (Some(expected), None) => {
                assert_eq!(&parsed_json(&spiral_pack::parse_sidecar(&data).unwrap()), expected, "[{name}] parsed");
                match case.get("referee") {
                    Some(findings) => {
                        assert_eq!(spiral_pack::verify_derived_equals_baked(&graph, &data).unwrap(), strings(findings), "[{name}] referee")
                    }
                    None => assert!(spiral_pack::verify_derived_equals_baked(&graph, &data).is_err(), "[{name}] referee did not refuse"),
                }
            }
            (None, Some(kind)) => {
                let error = spiral_pack::parse_sidecar(&data).expect_err(&format!("[{name}] read a damaged sidecar"));
                assert_eq!(error_kind(&error), kind.as_str().unwrap(), "[{name}]");
                assert!(spiral_pack::verify_derived_equals_baked(&graph, &data).is_err(), "[{name}] the referee accepted it");
            }
            _ => panic!("[{name}] the corpus case holds neither or both of a result and an error"),
        }
    }
}

#[test]
fn a_sidecar_is_written_beside_the_pack_and_named_in_the_manifest() {
    let case = &corpus()["spiral_pack"]["bake"][0];
    let graph = parse(case["flow"].as_str().unwrap());
    let directory = std::env::temp_dir().join(format!("pp_spiral_pack_{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let pack = directory.join("fusion.ppt");
    let written = spiral_pack::write_sidecar(&graph, pack.to_str().unwrap(), None, &[]).unwrap();
    let bytes = std::fs::read(format!("{}.spiral", pack.display())).unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(hex::encode(&bytes), case["sidecar_hex"].as_str().unwrap());
    assert_eq!(written.sha256, case["sha256"].as_str().unwrap());
    assert_eq!(written.nodes, vec!["decide".to_string()]);
    assert!(written.path.ends_with("fusion.ppt.spiral"));
}

#[test]
fn a_sidecar_that_claims_more_cells_than_it_holds_is_refused_not_allocated() {
    // The size word says four billion cells and the data ends, which must fail before anything is reserved.
    let case = &corpus()["spiral_pack"]["damaged"][0];
    let mut data = hex::decode(case["data_hex"].as_str().unwrap()).unwrap();
    let tail = data.len() - 4 * 4 - 4;
    data[tail..tail + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(spiral_pack::parse_sidecar(&data), Err(SidecarError::Truncated));
    assert_eq!(SidecarKind::Boolean.name(), "boolean");
}
