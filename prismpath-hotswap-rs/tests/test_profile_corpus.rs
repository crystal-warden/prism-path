// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The sandbox profile compile held to Python by `prismpath/portable/conformance/profile.json`: every image of
//! `prismpath/tests/test_profile_search.py` (the starters, its named test policies and its seeded sample of generated
//! policies) compiled for both roles, and the three valued reading of a rule at a partly assigned reading. The profile
//! is pure data, so its canonical bytes and its hash must be Python's.
#![cfg(target_os = "linux")]

use std::collections::{HashMap, HashSet};

use prismpath_hotswap_rs::agent::profile::{compile_profile, Role};
use prismpath_rs::partial::partial_holds;
use prismpath_rs::{canon2, Value};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

fn corpus() -> Json {
    let path = format!("{}/tests/fixtures/profile.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read profile.json")).expect("parse profile.json")
}

fn starter(corpus: &Json, name: &str) -> Json {
    let file = corpus["starters"][name].as_str().unwrap();
    let path = format!("{}/tests/fixtures/agent_starters/{file}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    serde_json::from_slice(bytes.strip_suffix(b"\n").unwrap_or(&bytes)).unwrap()
}

/// The image a recipe names: its base starter, with the rules and the fields the recipe says, in canon/2 bytes.
fn rebuild(corpus: &Json, recipe: &Json) -> Vec<u8> {
    let mut document = starter(corpus, recipe["base"].as_str().unwrap());
    document["rules"] = recipe["rules"].clone();
    for (name, text) in recipe["fields_added"].as_object().unwrap() {
        document["fields"][name] = text.clone();
    }
    for name in recipe["fields_removed"].as_array().unwrap() {
        document["fields"].as_object_mut().unwrap().remove(name.as_str().unwrap());
    }
    canon2::write_json(&document).unwrap()
}

#[test]
fn every_image_of_the_corpus_is_rebuilt_to_the_bytes_python_compiled() {
    let corpus = corpus();
    for recipe in corpus["images"].as_array().unwrap() {
        let image = rebuild(&corpus, recipe);
        assert_eq!(hex::encode(Sha256::digest(&image)), recipe["sha256"].as_str().unwrap(), "{}", recipe["name"]);
    }
}

#[test]
fn every_image_compiles_to_the_profile_python_compiled() {
    let corpus = corpus();
    let images: HashMap<&str, Vec<u8>> = corpus["images"].as_array().unwrap().iter().map(|recipe| (recipe["name"].as_str().unwrap(), rebuild(&corpus, recipe))).collect();
    let cases = corpus["compile"].as_array().unwrap();
    assert!(cases.len() > 200, "the corpus is thin");
    let mut errors = 0;
    for case in cases {
        let role = if case["role"] == "agent" { Role::Agent } else { Role::Bash };
        let image = &images[case["image"].as_str().unwrap()];
        let wanted = &case["answer"];
        let got = compile_profile(image, role);
        let label = format!("{} as {}", case["image"], case["role"]);
        match (&got, wanted.get("error")) {
            (Ok(profile), None) => {
                assert_eq!(profile.to_object(), wanted["profile"], "{label}");
                assert_eq!(String::from_utf8(profile.canonical().unwrap()).unwrap(), wanted["canonical"].as_str().unwrap(), "{label}");
                assert_eq!(profile.hash().unwrap(), wanted["hash"].as_str().unwrap(), "{label}");
            }
            (Err(failure), Some(text)) => {
                errors += 1;
                let text = text.as_str().unwrap();
                // the words of "does not load" are the core's own, which Python and Rust spell differently (DIVERGENCES.md), except for an
                // image that reads an information point's evidence, whose words are the agent policy's and are the same
                if text.starts_with("the image does not load") && !text.ends_with("and that point is not bound") {
                    assert!(failure.0.starts_with("the image does not load"), "{label}: {failure}");
                } else {
                    assert_eq!(failure.0, text, "{label}");
                }
            }
            _ => panic!("{label}: Rust gave {got:?}, Python gave {wanted}"),
        }
    }
    assert!(errors >= 4, "the corpus holds images that cannot be compiled");
}

fn assigned(reading: &Json) -> HashMap<String, Value> {
    reading
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| {
            let value = match value {
                Json::Bool(flag) => Value::Bool(*flag),
                Json::String(text) => Value::Str(text.clone()),
                other => panic!("a reading of the corpus holds {other}"),
            };
            (name.clone(), value)
        })
        .collect()
}

#[test]
fn a_rule_at_a_partly_assigned_reading_says_what_python_said() {
    let corpus = corpus();
    let cases = corpus["partial_holds"].as_array().unwrap();
    assert!(cases.len() > 500, "the corpus is thin");
    let mut kinds = HashSet::new();
    for case in cases {
        let condition = case["condition"].as_str().unwrap();
        let unknown: HashSet<String> = case["unknown"].as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect();
        let wanted = case["answer"].as_bool();
        assert_eq!(partial_holds(condition, &assigned(&case["reading"]), &unknown), wanted, "{condition} at {}", case["reading"]);
        kinds.insert(wanted);
    }
    assert_eq!(kinds.len(), 3, "settled true, settled false and not settled all occur");
}
