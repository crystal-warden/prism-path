// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The authority threshold (spec-policy-distribution.md S4, S5, O2, O5) across the two runtimes. The corpus replay
//! in `test_distribution_conformance.rs` holds the verdicts of cases 371 to 376. This holds the parts a verdict does
//! not show: the trust store and the anchor each runtime writes with a threshold above one are the same bytes, a
//! rotation Python sealed that sets the threshold leaves Rust with the same store Python holds after it, and a
//! store or anchor whose keys cannot reach its threshold is refused. The Python half runs through
//! `PRISMPATH_PYTHON`, and CI sets `PRISMPATH_REQUIRE_CROSS_LANGUAGE` so it cannot skip there.

#[path = "common/mod.rs"]
mod common;

use ed25519_dalek::{Signer, SigningKey};
use prismpath_hotswap_rs::dist::envelope as env;
use prismpath_hotswap_rs::dist::trust::{anchor2_bytes_at, read_anchor, Role, TrustStore};
use prismpath_hotswap_rs::dist::{read_rotation, Stream, TargetKind, BELOW_THRESHOLD};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn test_key(name: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(format!("prismpath.dist test key {name}").as_bytes()).into())
}

fn public(name: &str) -> [u8; 32] {
    test_key(name).verifying_key().to_bytes()
}

fn store(threshold: i64, names: &[&str]) -> TrustStore {
    let keys: Vec<[u8; 32]> = names.iter().map(|name| public(name)).collect();
    let mut held = TrustStore::with_keys(&keys, &Role::authority());
    held.threshold = threshold;
    held
}

const PYTHON: &str = r#"
import hashlib, json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser
from prismpath import canon
from prismpath.distribution import envelope as env, trust
from prismpath.kernel import canon2

def key(name):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"prismpath.dist test key {name}".encode()).digest())

def public(name):
    return key(name).public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)

keys = [public(name) for name in ("A", "B", "C")]
held = trust.TrustStore.with_keys(keys, threshold=2)
anchor = trust.anchor_bytes(keys, target="host", stream="host/demo", controller=public("I"), threshold=2)
body = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-rotation/1",
                           "add": public("D").hex(), "retire": "", "threshold": 3})
doc = {"artifact": "trust.rotation", "body_sha256": canon.sha256_hex(body), "body_size": len(body),
       canon.ENCODING_KEY: canon.CANON2, "expires": 0, "format": env.FORMAT, "meta": {}, "not_before": 1_800_000_000,
       "policy_sha256": env.ZERO_HASH, "release": env.ZERO_HASH, "replaces": "", "seq": 1, "stream": env.TRUST_STREAM,
       "targets": ["host"], "widens": False}
envelope_bytes = canon2.dumps(doc)
sealed = env.seal(envelope_bytes, [key("A"), key("B"), key("D")])
after = held.apply_rotation(env.read(envelope_bytes), body)
print(json.dumps({"anchor": anchor.hex(), "before": held.to_bytes().hex(), "after": after.to_bytes().hex(),
                  "sealed": sealed.hex(), "body": body.hex()}))
"#;

fn python_report() -> Option<Value> {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let python = common::python_for_cross_language(&repo, "the threshold parity test")?;
    let out = std::process::Command::new(python)
        .arg("-c")
        .arg(PYTHON)
        .env("PYTHONPATH", common::python_path_for_cross_language(&repo))
        .env("PP_REPO", &repo)
        .output()
        .expect("run the Python half");
    assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
    Some(serde_json::from_slice(&out.stdout).expect("the Python half prints one JSON report"))
}

fn raw(report: &Value, member: &str) -> Vec<u8> {
    hex::decode(report[member].as_str().unwrap()).unwrap()
}

#[test]
fn the_anchor_and_the_store_at_a_threshold_of_two_are_the_bytes_python_writes() {
    let Some(report) = python_report() else { return };
    let keys: Vec<[u8; 32]> = ["A", "B", "C"].iter().map(|name| public(name)).collect();
    let anchor = anchor2_bytes_at(&keys, TargetKind::Host, &Stream::try_from("host/demo").unwrap(), &public("I"), 0, None, 2).unwrap();
    assert_eq!(anchor, raw(&report, "anchor"));
    assert_eq!(read_anchor(&anchor).unwrap().threshold, 2);
    assert_eq!(store(2, &["A", "B", "C"]).to_bytes().unwrap(), raw(&report, "before"));
}

#[test]
fn a_rotation_python_sealed_that_sets_the_threshold_leaves_rust_with_the_store_python_holds() {
    let Some(report) = python_report() else { return };
    let (sealed, body) = (raw(&report, "sealed"), raw(&report, "body"));
    let held = TrustStore::from_bytes(&raw(&report, "before")).unwrap();
    let (envelope_bytes, entries) = env::unseal(&sealed).unwrap();
    let message = env::signed_message(envelope_bytes);
    assert_eq!(held.counting(&entries, &message, "authority").cause, None);
    assert_eq!(held.check_rotation(&body, &entries, &message, None, &BTreeSet::new()), None);
    let after = held.apply_rotation(&env::read(envelope_bytes).unwrap(), &body).unwrap();
    assert_eq!(after.threshold, 3);
    assert_eq!(after.to_bytes().unwrap(), raw(&report, "after"));
    assert_eq!(read_rotation(&body).unwrap().threshold, Some(3));
}

#[test]
fn a_store_or_an_anchor_whose_keys_cannot_reach_its_threshold_is_refused() {
    let keys: Vec<[u8; 32]> = ["A", "B", "C"].iter().map(|name| public(name)).collect();
    let stream = Stream::try_from("host/demo").unwrap();
    for threshold in [0, 4, 5] {
        assert!(anchor2_bytes_at(&keys, TargetKind::Host, &stream, &public("I"), 0, None, threshold).is_err(), "{threshold}");
        let mut doc = serde_json::to_value(store(1, &["A", "B", "C"])).unwrap();
        doc["threshold"] = json!(threshold);
        assert!(TrustStore::from_bytes(&prismpath_rs::canon2::write_json(&doc).unwrap()).is_err(), "{threshold}");
    }
    let four: Vec<[u8; 32]> = ["A", "B", "C", "D"].iter().map(|name| public(name)).collect();
    assert!(anchor2_bytes_at(&four, TargetKind::Host, &stream, &public("I"), 0, None, 4).is_ok());
    assert!(TrustStore::from_bytes(&store(4, &["A", "B", "C", "D"]).to_bytes().unwrap()).is_ok());
}

#[test]
fn a_key_counts_once_and_a_short_envelope_is_below_the_threshold() {
    let held = store(2, &["A", "B", "C"]);
    let message = env::signed_message(b"an envelope");
    let entry = |name: &str| env::Entry { key_id: env::key_id(&public(name)).raw(), signature: test_key(name).sign(&message).to_bytes() };
    assert_eq!(held.counting(&[entry("A"), entry("B")], &message, "authority").cause, None);
    assert_eq!(held.counting(&[entry("A")], &message, "authority").cause.as_deref(), Some(BELOW_THRESHOLD));
    assert_eq!(held.counting(&[entry("A"), entry("A")], &message, "authority").cause.as_deref(), Some(BELOW_THRESHOLD));
    assert_eq!(held.counting(&[entry("U")], &message, "authority").cause.as_deref(), Some("dist:unknown-key"));
}
