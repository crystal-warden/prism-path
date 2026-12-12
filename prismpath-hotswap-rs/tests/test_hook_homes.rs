// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Rust hook reads the homes that hold a recorded policy manifest as Python's `prismpath agent hook` reads them
//! (`manifest_homes` of `hook_io.json`). Each home was made by the real `prismpath agent init --policy` with the seeded
//! keys, and most were then damaged the way a person or a crash would damage them: the copy edited or unsigned, the
//! signed floor missing, edited or put back from before, the attestation of another generation, the release ended,
//! a side file changed. The Rust hook gives the same words, exit code, journal lines and outcome lines for each.
//!
//! The attestation of a home carries times, so it is not in the corpus. This test writes it with the generation and the
//! manifest the corpus names, signed by the authority key the way `agent init` signs it.

#[path = "common/mod.rs"]
mod common;
#[path = "common/agent_support.rs"]
mod support;

use prismpath_hotswap_rs::dist::envelope::{self as env, EnvelopeDoc};
use prismpath_hotswap_rs::dist::{ArtifactKind, Canon2Tag, DistFormat, Hex64, MaybeHex64, TargetKind};
use prismpath_hotswap_rs::keys::{keygen_from_seed, FileKey, Replace};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use support::{agent_dir_of, corpus, Arena};

/// The attestation of `image` for generation `generation` naming `manifest_sha256` (`onion.home.attestation`), signed
/// with the authority key and valid from `start`, the moment the corpus holds the home at.
pub fn attest_naming(agent_dir: &Path, image: &[u8], generation: i64, manifest_sha256: &str, start: i64) {
    let digest = Hex64::of(image);
    let meta = if manifest_sha256.is_empty() { json!({}) } else { json!({"manifest_sha256": manifest_sha256}) };
    let doc = EnvelopeDoc {
        artifact: ArtifactKind::PolicyCore,
        body_sha256: Hex64::zero(),
        body_size: 0,
        encoding: Canon2Tag,
        expires: start + 10 * 365 * 24 * 3600,
        format: DistFormat,
        meta: prismpath_rs::canon2::from_json(&meta).unwrap(),
        not_before: start,
        policy_sha256: digest.clone(),
        release: env::release_id(&[(ArtifactKind::PolicyCore, digest)]).unwrap(),
        replaces: MaybeHex64::default(),
        seq: generation,
        stream: "local".to_string(),
        targets: [TargetKind::Agent].into_iter().collect(),
        widens: false,
    };
    let signer = FileKey::load(agent_dir.join("authority.key")).unwrap();
    let sealed = env::seal(&env::build(doc, image).unwrap(), &[signer.signing_key().clone()]).unwrap();
    std::fs::write(agent_dir.join("policy.attestation.json"), sealed).unwrap();
}

/// The home the corpus describes: seeded keys, its files, and the attestation.
pub fn build_manifest_home(agent_dir: &Path, label: &str, home: &Value, now: i64) {
    std::fs::create_dir_all(agent_dir).unwrap();
    std::fs::set_permissions(agent_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    for role in ["authority", "instance"] {
        let seed: [u8; 32] = Sha256::digest(format!("{label}/{role}").as_bytes()).into();
        keygen_from_seed(agent_dir, role, Replace::Yes, &seed).unwrap();
    }
    for (name, hex_text) in home["files"].as_object().unwrap() {
        let path = agent_dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, hex::decode(hex_text.as_str().unwrap()).unwrap()).unwrap();
    }
    if let Some(older) = home["attestation"]["legacy"].as_str() {
        // the older `prismpath.core-image/1` statement holds no time, so the corpus holds its bytes
        std::fs::write(agent_dir.join("policy.attestation.json"), hex::decode(older).unwrap()).unwrap();
        return;
    }
    let image = std::fs::read(agent_dir.join("policy.core.json")).unwrap();
    let named = home["attestation"]["manifest_sha256"].as_str().unwrap();
    attest_naming(agent_dir, &image, home["attestation"]["generation"].as_i64().unwrap(), named, now);
}

/// A hook error keeps the first 237 characters of what went wrong, and the words of a floor that does not verify name the
/// home's path, which is the arena of the run that wrote the corpus and of this one: the point where the words stop is
/// where the path ends, and the corpus holds the path as a token. Everything before the words that follow the path is
/// compared, and the words after it, which are cut, are not.
fn up_to_cut(stdout: &Value) -> Value {
    let text = stdout.as_str().unwrap_or_default();
    match text.find("record a policy with") {
        Some(at) if text.contains("...)") => Value::String(text[..at].to_string()),
        _ => stdout.clone(),
    }
}

fn same(member: &str, expected: &Value, got: &Value) -> bool {
    if member == "stdout" { up_to_cut(expected) == up_to_cut(got) } else { expected == got }
}

fn differences(expected: &Value, got: &Value) -> String {
    ["stdout", "exit_code", "journal", "outcomes"]
        .iter()
        .filter(|member| !same(member, &expected[**member], &got[**member]))
        .map(|member| format!("{member}: expected {} but got {}", expected[*member], got[*member]))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Every manifest home of the corpus, with the corpus' inputs in order. Returns (steps run, what disagrees).
pub fn run_homes(corpus: &Value) -> (usize, Vec<String>) {
    let mut arena = Arena::new(corpus);
    let base = std::fs::canonicalize(&*arena.root).unwrap();
    let label = corpus["home"]["key_seed_label"].as_str().unwrap().to_string();
    // the corpus holds these homes at one moment, so no answer depends on the day it is read (the home with a release
    // that counts 3650 days from its signing would otherwise stop reading as in force in 2036)
    let now = corpus["home"]["clock"].as_i64().unwrap();
    arena.now = Some(now);
    let (mut run, mut disagreements) = (0, Vec::new());
    for home in corpus["manifest_homes"].as_array().unwrap() {
        let name = home["name"].as_str().unwrap();
        let home_dir = base.join(format!("home-{name}"));
        build_manifest_home(&agent_dir_of(&home_dir), &label, home, now);
        arena.homes.insert(name.to_string(), home_dir);
        let session = home["inputs"][0]["json"]["session_id"].as_str().unwrap();
        let (mut seen_journal, mut seen_outcomes) = (0, 0);
        for (step, input) in home["inputs"].as_array().unwrap().iter().enumerate() {
            let got = arena.run_one(name, input, &Value::Object(Default::default()), None, (seen_journal, seen_outcomes));
            let (journal, outcomes) = arena.journal_of(name, session);
            (seen_journal, seen_outcomes) = (journal.len(), outcomes.len());
            let expected = &home["results"][step];
            run += 1;
            if !differences(expected, &got).is_empty() {
                disagreements.push(format!("{name} step {step}: {}", differences(expected, &got)));
            }
        }
    }
    (run, disagreements)
}

#[test]
fn every_home_with_a_manifest_answers_as_python_did() {
    let (run, disagreements) = run_homes(&corpus());
    eprintln!("{} of {run} answers are Python's", run - disagreements.len());
    assert!(disagreements.is_empty(), "{} of {run} disagree:\n{}", disagreements.len(), disagreements.iter().take(12).cloned().collect::<Vec<_>>().join("\n"));
}

#[test]
fn the_corpus_holds_the_homes_the_proof_counts() {
    let corpus = corpus();
    let homes = corpus["manifest_homes"].as_array().unwrap();
    assert_eq!(homes.len(), 47);
    let decided = |home: &Value| home["results"][0]["stdout"].as_str().unwrap().contains("\"allow\"");
    assert_eq!(homes.iter().filter(|home| decided(home)).count(), 13, "five homes of the manifests and eight that read the parse point decide, and every other is refused");
}

const AUDIT: &str = r#"
import json, os, sys
sys.path.insert(0, os.environ["PP_REPO"])
from prismpath.ledgers.audit_log import AuditLog
home = os.environ["PP_HOME"]
log = AuditLog(home + "/audit.log")
events = [event for event in log.events if event.get("action") == "legacy_form"]
status = log.verify_statements([open(home + "/instance.pub", "rb").read()])["status"]
print(json.dumps({"events": [event["data"] for event in events], "actors": sorted({event["actor"] for event in events}), "status": status}))
"#;

/// A home that reads the older form writes one signed `legacy_form` event for each call it decides, which Python's own
/// audit log reads and whose statements it verifies under the home's instance key.
#[test]
fn the_older_attestation_is_read_with_a_signed_event_each_time_and_python_verifies_the_log() {
    let repo = format!("{}/..", env!("CARGO_MANIFEST_DIR"));
    let Some(python) = common::python_for_cross_language(&repo, "Python reading the audit log the Rust hook signed") else { return };
    let corpus = corpus();
    let mut arena = Arena::new(&corpus);
    let base = std::fs::canonicalize(&*arena.root).unwrap();
    let home = corpus["manifest_homes"].as_array().unwrap().iter().find(|home| home["name"] == "legacy-held").unwrap();
    let home_dir = base.join("home-legacy-held");
    let now = corpus["home"]["clock"].as_i64().unwrap();
    arena.now = Some(now);
    build_manifest_home(&agent_dir_of(&home_dir), corpus["home"]["key_seed_label"].as_str().unwrap(), home, now);
    arena.homes.insert("legacy-held".to_string(), home_dir);
    let agent_dir = arena.agent_dir("legacy-held");
    for input in &home["inputs"].as_array().unwrap()[..2] {
        arena.run_one("legacy-held", input, &Value::Object(Default::default()), None, (0, 0));
    }
    let out = std::process::Command::new(&python)
        .arg("-c")
        .arg(AUDIT)
        .env("PP_REPO", &repo)
        .env("PP_HOME", &agent_dir)
        .env("PYTHONPATH", common::python_path_for_cross_language(&repo))
        .output()
        .expect("run the Python half");
    assert!(out.status.success(), "the Python half failed: {}", String::from_utf8_lossy(&out.stderr));
    let seen: Value = serde_json::from_slice(&out.stdout).unwrap();
    let image = std::fs::read(agent_dir.join("policy.core.json")).unwrap();
    let authority = std::fs::read(agent_dir.join("authority.pub")).unwrap();
    let event = json!({"form": "prismpath.core-image/1", "reader": "agent.load_checked", "sha256": hex::encode(Sha256::digest(&image)), "key_id": hex::encode(Sha256::digest(&authority))});
    assert_eq!(seen["events"], json!([event, event]), "one event for each call that read the older form");
    assert_eq!(seen["actors"], json!(["distribution"]));
    assert_eq!(seen["status"], "signed", "the statements verify under the instance key");
}
