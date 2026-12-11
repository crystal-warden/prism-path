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
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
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

// ------------------------------------------------------------------ agents (section 13.3)

/// The agents an enrollment reads to, as the corpus spells them.
fn enrollment_summary(body: &[u8]) -> Result<Value, &'static str> {
    use prismpath_hotswap_rs::gateway::agents::classes;
    use prismpath_hotswap_rs::gateway::kind::read_agent_enrollment;
    let read = read_agent_enrollment(body).map_err(|refused| refused.cause)?;
    let rows: Vec<Value> = read.agents.iter().map(|entry| serde_json::json!([entry.name, entry.key_id(), entry.expires, entry.attestation])).collect();
    Ok(serde_json::json!({"agents": rows, "revoked": read.revoked, "classes": classes(&read)}))
}

fn binding_summary(body: &[u8]) -> Result<Value, &'static str> {
    use prismpath_hotswap_rs::gateway::kind::read_agent_binding;
    let read = read_agent_binding(body).map_err(|refused| refused.cause)?;
    let roles: serde_json::Map<String, Value> = read.roles_of.iter().map(|(role, pairs)| (role.clone(), serde_json::json!(pairs.iter().map(|(route, secret)| [route, secret]).collect::<Vec<_>>()))).collect();
    Ok(serde_json::json!({"agents": read.agents, "roles": roles, "secrets": read.secrets, "routes": read.routes(), "headers": read.headers()}))
}

/// case_282 for the agent kinds: an enrollment reads only as sorted P-256 keys with their expiry and its revoked ids.
#[test]
fn every_agent_enrollment_of_the_corpus_reads_as_python_read_it() {
    for case in corpus()["agents"]["enrollments"].as_array().unwrap() {
        let name = text(&case["name"]);
        match enrollment_summary(&bytes(&case["body"])) {
            Ok(found) => assert_eq!(found, case["expect"], "{name}"),
            Err(cause) => assert_eq!(cause, text(&case["expect"]["cause"]), "{name}"),
        }
    }
}

/// An agent binding reads only as roles that exist, secrets that have headers, and no two secrets in one header.
#[test]
fn every_agent_binding_of_the_corpus_reads_as_python_read_it() {
    for case in corpus()["agents"]["bindings"].as_array().unwrap() {
        let name = text(&case["name"]);
        match binding_summary(&bytes(&case["body"])) {
            Ok(found) => assert_eq!(found, case["expect"], "{name}"),
            Err(cause) => assert_eq!(cause, text(&case["expect"]["cause"]), "{name}"),
        }
    }
}

fn check_value(check: &prismpath_hotswap_rs::gateway::agents::Check) -> Value {
    serde_json::json!({"agent": check.agent, "why": check.why, "key": check.key, "attestation": check.attestation})
}

/// The signature of a request reads as Python read it against an enrollment and a binding: the window, the start of
/// the gateway, expiry, revocation, a replay and every way the header can be malformed.
#[test]
fn every_agent_signature_of_the_corpus_reads_as_python_read_it() {
    use prismpath_hotswap_rs::gateway::agents::{Agents, Nonces};
    use prismpath_hotswap_rs::gateway::kind::{read_agent_binding, read_agent_enrollment};
    for case in corpus()["agents"]["checks"].as_array().unwrap() {
        let name = text(&case["name"]);
        let now = case["now"].as_i64().unwrap();
        let reader = Agents::from_docs(read_agent_enrollment(&bytes(&case["enrollment"])).unwrap(), read_agent_binding(&bytes(&case["binding"])).unwrap(), fixed_clock(now)).unwrap();
        let mut nonces = Nonces::new(fixed_clock(now));
        nonces.started = case["started"].as_i64().unwrap();
        for step in case["steps"].as_array().unwrap() {
            let values: Vec<&str> = step["values"].as_array().unwrap().iter().map(text).collect();
            let check = reader.read(&values, text(&step["method"]), text(&step["target"]), &bytes(&step["body"]), &nonces);
            assert_eq!(check_value(&check), step["expect"], "{name}");
        }
    }
}

/// The broker's record of a decision, what an allowed request attaches and why a request went without.
#[test]
fn every_broker_record_of_the_corpus_is_what_python_wrote() {
    use prismpath_hotswap_rs::gateway::agents::Check;
    use prismpath_hotswap_rs::gateway::decide::Broker;
    use prismpath_hotswap_rs::gateway::kind::read_agent_binding;
    use prismpath_hotswap_rs::governor::Decision;
    for case in corpus()["agents"]["brokers"].as_array().unwrap() {
        let name = text(&case["name"]);
        let directory = tempfile_dir::Dir::new();
        if let Some(secrets) = case["secrets"].as_object() {
            let held = secrets.iter().map(|(key, value)| (key.clone(), text(value).to_string())).collect();
            prismpath_hotswap_rs::gateway::secret_store::write(directory.path(), &held).unwrap();
        }
        let store = Arc::new(prismpath_hotswap_rs::gateway::secret_store::SecretStore::new(directory.path()));
        assert_eq!(store.failure().is_none(), case["secrets"].is_object(), "{name}: {:?}", store.failure());
        let binding = read_agent_binding(&bytes(&case["binding"])).unwrap();
        for item in case["requests"].as_array().unwrap() {
            let route = text(&item["route"]);
            let check = item["check"].as_object().map(|held| Check {
                agent: text(&held["agent"]).to_string(),
                why: ["ok", "none", "malformed", "unknown-key", "revoked", "expired", "stale", "bad-signature", "replay"].into_iter().find(|why| *why == text(&held["why"])).unwrap(),
                key: held.get("key").and_then(Value::as_str).map(str::to_string),
                attestation: held.get("attestation").and_then(Value::as_str).map(str::to_string),
            });
            let roles = match &check {
                Some(held) if held.why == "ok" => binding.roles(&held.agent),
                _ => Default::default(),
            };
            let broker = Broker::new(Some(store.clone()), check, route, binding.plan(&roles, route), binding.needs(route), binding.headers().into_iter().map(str::to_string).collect());
            let decision = Decision { kind: text(&item["decision"]).to_string(), cause: None, cause_code: None, verdict: Value::Null };
            let record = broker.record(&decision);
            let expect = &item["expect"];
            assert_eq!(record, expect["record"], "{name} {route}");
            assert_eq!(serde_json::json!(broker.values()), expect["values"], "{name} {route}");
            assert_eq!(broker.refused().map_or(Value::Null, |why| serde_json::json!(why)), expect["refused"], "{name} {route}");
        }
    }
}

// ------------------------------------------------------------------ the gateway kind

fn body_map(value: &Value) -> std::collections::BTreeMap<String, Vec<u8>> {
    value.as_object().unwrap().iter().map(|(name, body)| (name.clone(), bytes(body))).collect()
}

/// `gateway.routes` reads only as the canonical spelling of a route table, and its digest is the table's.
#[test]
fn every_route_table_of_the_corpus_reads_as_python_read_it() {
    use prismpath_hotswap_rs::gateway::kind::read_routes;
    for case in corpus()["kind"]["routes"].as_array().unwrap() {
        let name = text(&case["name"]);
        match read_routes(&bytes(&case["body"])) {
            Err(refused) => assert_eq!(refused.cause, text(&case["expect"]["cause"]), "{name}"),
            Ok(routes) => {
                let entries: Vec<Value> = routes.entries().iter().map(|(base, prefix, class)| serde_json::json!([base, prefix, class])).collect();
                assert_eq!(Value::Array(entries), case["expect"]["entries"], "{name}");
                assert_eq!(serde_json::json!(routes.classes()), case["expect"]["classes"], "{name}");
                assert_eq!(prismpath_hotswap_rs::sha256_hex(&routes.canonical()), text(&case["expect"]["digest"]), "{name}");
            }
        }
    }
}

/// W1 for the gateway's artifacts: each comparator says larger, not larger or cannot decide as Python says.
#[test]
fn every_comparison_of_the_corpus_is_what_python_decided() {
    use prismpath_hotswap_rs::dist::pep::Comparison;
    use prismpath_hotswap_rs::gateway::kind::*;
    for case in corpus()["kind"]["comparators"].as_array().unwrap() {
        let (active, staged) = (bytes(&case["active"]), bytes(&case["staged"]));
        let found = match text(&case["kind"]) {
            "routes" => compare_routes(&active, &staged),
            "bundle" => compare_bundles(&active, &staged),
            "map" => compare_maps(&active, &staged),
            "enrollment" => compare_enrollments(&active, &staged),
            "binding" => compare_bindings(&active, &staged),
            other => panic!("a comparator {other}"),
        };
        let name = match found {
            Comparison::Larger => "larger",
            Comparison::NotLarger => "not_larger",
            Comparison::CannotDecide => "cannot_decide",
        };
        assert_eq!(name, text(&case["expect"]), "{} {}", case["kind"], case["name"]);
    }
}

/// ID3 and section 13.3: the identity artifacts and the agent artifacts of a release agree with its policy.
#[test]
fn every_release_of_the_corpus_is_held_to_its_policy_as_python_held_it() {
    use prismpath_hotswap_rs::gateway::kind::{agent_refusal, identity_refusal};
    let cases = corpus()["kind"]["refusals"].as_array().unwrap().clone();
    assert!(cases.len() >= 80);
    for case in &cases {
        let (image, bodies) = (bytes(&case["image"]), body_map(&case["bodies"]));
        let label = format!("{} with {}", case["policy"], case["held"]);
        assert_eq!(identity_refusal(&image, &bodies).map_or(Value::Null, |cause| serde_json::json!(cause)), case["identity"], "identity of {label}");
        assert_eq!(agent_refusal(&image, &bodies).map_or(Value::Null, |cause| serde_json::json!(cause)), case["agent"], "agent of {label}");
    }
}

/// V11 for a gateway's `policy.core`, case_323's gateway half: its fields and values are the reading's.
#[test]
fn every_policy_core_of_the_corpus_is_checked_as_python_checked_it() {
    use prismpath_hotswap_rs::gateway::kind::check_policy_core;
    for case in corpus()["kind"]["policy_core"].as_array().unwrap() {
        let found = check_policy_core(&bytes(&case["image"]), text(&case["policy_sha256"]));
        assert_eq!(found.map_or(Value::Null, |cause| serde_json::json!(cause)), case["expect"], "{}", case["name"]);
    }
}

/// A release made from a manifest's side files holds the gateway's rules for what it carries.
#[test]
fn every_release_derived_in_the_corpus_is_what_python_derived() {
    use prismpath_hotswap_rs::gateway::kind::derive;
    for case in corpus()["kind"]["derive"].as_array().unwrap() {
        let found = derive(&bytes(&case["image"]), &body_map(&case["files"]));
        match found {
            Err(refused) => assert_eq!(refused.cause, text(&case["expect"]["cause"]), "{}", case["name"]),
            Ok(bodies) => {
                let held: serde_json::Map<String, Value> = bodies.iter().map(|(name, body)| (name.clone(), serde_json::json!(hex::encode(body)))).collect();
                assert_eq!(Value::Object(held), case["expect"]["bodies"], "{}", case["name"]);
            }
        }
    }
}

/// `prismpath policy compile --target gateway` tells the author what stops the gateway from running an image, with
/// the same words as Python.
#[test]
fn every_compile_check_of_the_corpus_says_what_python_said() {
    use prismpath_hotswap_rs::gateway::target::{compile_checks_with_points, Where};
    for case in corpus()["kind"]["compile"].as_array().unwrap() {
        let values: std::collections::BTreeMap<String, Vec<String>> =
            case["values"].as_object().unwrap().iter().map(|(name, list)| (name.clone(), list.as_array().unwrap().iter().map(|item| text(item).to_string()).collect())).collect();
        let points: Vec<String> = case["points"].as_array().unwrap().iter().map(|item| text(item).to_string()).collect();
        let found: Vec<Value> = compile_checks_with_points(&bytes(&case["image"]), &values, &points)
            .into_iter()
            .map(|(place, message)| match place {
                Where::Policy => serde_json::json!(["policy", null, message]),
                Where::Rule(index) => serde_json::json!(["rule", index, message]),
                Where::Field(name) => serde_json::json!(["field", name, message]),
            })
            .collect();
        assert_eq!(Value::Array(found), case["expect"], "{}", case["name"]);
    }
}
