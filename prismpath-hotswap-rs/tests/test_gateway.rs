// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The gateway held to Python's by the frozen corpus `tests/fixtures/gateway.json`
//! (`prismpath/portable/gen_gateway_corpus.py`): grants, identity, agents, the gateway kind and its checks.

use prismpath_hotswap_rs::dist::trust::TrustStore;
use prismpath_hotswap_rs::gateway::grants::Verifier;
use prismpath_rs::canon2;
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn corpus() -> Value {
    let path = format!("{}/tests/fixtures/gateway.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("read gateway.json")).expect("parse gateway.json")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn raw32(hex_text: &str) -> [u8; 32] {
    hex::decode(hex_text).unwrap().try_into().unwrap()
}

fn fixed_clock(now: i64) -> Box<dyn Fn() -> f64 + Send + Sync> {
    Box::new(move || now as f64)
}

/// The verifier a grant case names, the legacy event counter beside it, and the directory holding its revocation list.
fn verifier_of(case: &Value) -> (Verifier, Arc<AtomicUsize>, tempfile_dir::Dir) {
    let events = Arc::new(AtomicUsize::new(0));
    let directory = tempfile_dir::Dir::new();
    let now = case["now"].as_i64().unwrap();
    let policy = text(&case["policy_sha256"]);
    if case["mode"] == "local" {
        let revoked_path = directory.path().join("grants.revoked");
        if let Some(listed) = case["revoked"].as_str() {
            std::fs::write(&revoked_path, listed.as_bytes()).unwrap();
        }
        let counter = events.clone();
        let verifier = Verifier::local(
            raw32(text(&case["authority"])),
            policy,
            Some(revoked_path),
            fixed_clock(now),
            Some(Box::new(move |_sha, _key| {
                counter.fetch_add(1, Ordering::SeqCst);
            })),
        );
        (verifier, events, directory)
    } else {
        let store = match case["trust"].as_object() {
            Some(_) => TrustStore::from_bytes(&canon2::write_json(&case["trust"]).unwrap()).expect("a readable store"),
            None => TrustStore::unreadable(),
        };
        (Verifier::following(store, policy, text(&case["stream"]), fixed_clock(now)), events, directory)
    }
}

mod tempfile_dir {
    /// A temporary directory removed when dropped, with no crate.
    pub struct Dir(std::path::PathBuf);

    impl Dir {
        pub fn new() -> Dir {
            static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!("gateway-test-{}-{}", std::process::id(), COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
            std::fs::create_dir_all(&path).unwrap();
            Dir(path)
        }

        pub fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// case_281 and the grant half of section 13: every grant header of the corpus reads as Python read it, to the same
/// state and the same record, and a legacy grant read as valid writes one `legacy_form` event.
#[test]
fn every_grant_of_the_corpus_reads_as_python_read_it() {
    let corpus = corpus();
    let cases = corpus["grants"]["cases"].as_array().unwrap();
    assert!(cases.len() >= 60);
    for case in cases {
        let (verifier, events, _directory) = verifier_of(case);
        let values: Vec<&str> = case["values"].as_array().unwrap().iter().map(text).collect();
        let (state, record) = verifier.read(&values, text(&case["path_class"]), text(&case["method_class"]));
        let expect = &case["expect"];
        let name = text(&case["name"]);
        assert_eq!(state, text(&expect["state"]), "{name}");
        let held = record.map(|record| serde_json::json!({"grant_id": record.grant_id, "grant_sha256": record.grant_sha256}));
        assert_eq!(held.unwrap_or(Value::Null), expect["record"], "{name}");
        if case["mode"] == "local" {
            assert_eq!(events.load(Ordering::SeqCst) as i64, expect["legacy_events"].as_i64().unwrap(), "{name}");
        }
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).expect("hex")
}

/// ID1 to ID3 names: a SPIFFE ID reads to its trust domain and segments, or not at all, as Python reads it.
#[test]
fn every_spiffe_id_of_the_corpus_parses_as_python_parsed_it() {
    use prismpath_hotswap_rs::gateway::identity::parse_id;
    for case in corpus()["identity"]["spiffe"].as_array().unwrap() {
        let id = text(&case["text"]);
        let found = parse_id(id).map(|(domain, segments)| serde_json::json!([domain, segments]));
        assert_eq!(found.unwrap_or(Value::Null), case["expect"], "{id:?}");
    }
}

/// case_283: an identity map reads to its ordered entries or is refused, and each ID is classified by the first entry
/// that matches.
#[test]
fn every_identity_map_of_the_corpus_reads_and_classifies_as_python_did() {
    use prismpath_hotswap_rs::gateway::identity::{classes, classify};
    use prismpath_hotswap_rs::gateway::kind::read_identity_map;
    for case in corpus()["identity"]["maps"].as_array().unwrap() {
        let name = text(&case["name"]);
        let expect = &case["expect"];
        match read_identity_map(&bytes(&case["body"])) {
            Err(refused) => assert_eq!(refused.cause, text(&expect["cause"]), "{name}"),
            Ok(entries) => {
                let rows: Vec<Value> = entries.iter().map(|entry| serde_json::json!([entry.domain, entry.segments, entry.prefix, entry.name])).collect();
                assert_eq!(Value::Array(rows), expect["entries"], "{name}");
                assert_eq!(serde_json::json!(classes(&entries)), expect["classes"], "{name}");
                for pair in expect["classified"].as_array().unwrap() {
                    assert_eq!(classify(&entries, text(&pair[0])), text(&pair[1]), "{name} {}", pair[0]);
                }
            }
        }
    }
}

/// case_282: an identity bundle reads only as sorted CA certificates per trust domain.
#[test]
fn every_identity_bundle_of_the_corpus_reads_as_python_read_it() {
    use prismpath_hotswap_rs::gateway::kind::read_identity_bundle;
    for case in corpus()["identity"]["bundles"].as_array().unwrap() {
        let name = text(&case["name"]);
        match read_identity_bundle(&bytes(&case["body"])) {
            Err(refused) => assert_eq!(refused.cause, text(&case["expect"]["cause"]), "{name}: {}", refused.detail),
            Ok(domains) => assert_eq!(serde_json::json!({"domains": domains}), case["expect"], "{name}"),
        }
    }
}

/// ID4: the header a front proxy passes the chain in, and the peers it is read from.
#[test]
fn every_identity_setting_of_the_corpus_reads_as_python_read_it() {
    use prismpath_hotswap_rs::gateway::identity::Setting;
    for case in corpus()["identity"]["settings"].as_array().unwrap() {
        let front: Vec<&str> = case["front"].as_array().unwrap().iter().map(text).collect();
        let header = case["header"].as_str();
        let found = match Setting::of(header, &front) {
            Err(_) => serde_json::json!("error"),
            Ok(None) => Value::Null,
            Ok(Some(setting)) => serde_json::json!({"header": setting.header, "front": setting.front}),
        };
        assert_eq!(found, case["expect"], "{header:?} {front:?}");
    }
}

/// case_284, case_285: a client certificate header reads as the workload class Python read it as.
#[test]
fn every_client_certificate_header_of_the_corpus_reads_as_python_read_it() {
    use prismpath_hotswap_rs::gateway::identity::{Identity, Setting};
    for case in corpus()["identity"]["reads"].as_array().unwrap() {
        let name = text(&case["name"]);
        let front: Vec<&str> = case["front"].as_array().unwrap().iter().map(text).collect();
        let setting = Setting::of(Some(text(&case["header"])), &front).unwrap().unwrap();
        let reader = Identity::from_bodies(&bytes(&case["bundle"]), &bytes(&case["map"]), setting, fixed_clock(case["now"].as_i64().unwrap())).expect("a reader");
        let values: Vec<&str> = case["values"].as_array().unwrap().iter().map(text).collect();
        let found = reader.read(&values, case["peer"].as_str()).unwrap_or_else(|_| "error".to_string());
        assert_eq!(found, text(&case["expect"]), "{name}");
    }
}
