// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Verifying a sealed run, the Rust twin of `Run.verify` and `core_evidence.check` for the one case a run store
//! writes.
//!
//! `verify` seals the run first when it is open or stale (recovery), then checks every file against the others and
//! against the keys the reader pins: the root statement over the receipts and the manifest it binds, the case and
//! image files the manifest names, the image attestation signature, every receipt's binding and decision shape, the
//! journal hash the seal covers and the two hash chained files. With `replay` every receipt is decided again through
//! the `CoreImage` port. A run that excludes a case, names a basis other than a release, or comes from a home that
//! follows a stream is refused as one this check does not read (DIVERGENCES.md), and the witness is not consulted.

use crate::deciders::{allowed_deciders, receipts_match};
use crate::merkle::merkle_root;
use crate::run_seal::{
    problem_with, read_manifest, root_signed_bytes, CoreImage, FILES, IMAGE_DOMAIN, IMAGE_FORMAT, JOURNAL_MEMBER, LOG_CORE_RUN, ROOT_FORMAT,
};
use crate::run_store::{complete_lines, dumps, loads, Run, RunError, JOURNAL};
use crate::{sha256_hex, verify_ed25519};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::Path;

const ROOT_MEMBERS: [&str; 10] = ["format", "log", "root", "leaves", "time_us", "trigger", "key_id", "public_key", "policy", "sig"];
const OLD_ROOT_FORMAT: &str = "prismpath.core-run-root/1";

fn is_hex_of(value: &Value, size: usize) -> bool {
    value.as_str().is_some_and(|text| text.len() == 2 * size && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

fn nonnegative(value: &Value) -> bool {
    !value.is_boolean() && value.as_i64().is_some_and(|number| number >= 0)
}

/// The run's root statement checked in full, as `core_evidence.verify_root_statement` checks it, or why not.
fn check_root_statement(data: &[u8], leaves: &[String], manifest_bytes: &[u8], instance_raw: &[u8]) -> Result<Value, String> {
    let line = data.strip_suffix(b"\n").filter(|line| !line.contains(&b'\n')).ok_or("the root statement is not one line")?;
    let statement = loads(line).map_err(|_| "the root statement is not in its canonical canon/2 spelling".to_string())?;
    if statement.get("format").and_then(Value::as_str) == Some(OLD_ROOT_FORMAT) {
        return Err(format!("the root statement is {OLD_ROOT_FORMAT}, whose root is of the retired Merkle tree; produce the run again"));
    }
    let members = statement.as_object().ok_or("the root statement is not in its canonical canon/2 spelling")?;
    let shaped = members.len() == ROOT_MEMBERS.len()
        && ROOT_MEMBERS.iter().all(|key| members.contains_key(*key))
        && members["format"] == ROOT_FORMAT
        && members["log"] == LOG_CORE_RUN
        && members["trigger"] == LOG_CORE_RUN;
    if !shaped {
        return Err(format!("the root statement is not a {ROOT_FORMAT} statement"));
    }
    for key in ["leaves", "time_us"] {
        if !nonnegative(&members[key]) {
            return Err(format!("the root statement's {key} is not a nonnegative integer"));
        }
    }
    if !members["root"].is_string() || !is_hex_of(&members["key_id"], 32) || !is_hex_of(&members["public_key"], 32) || !is_hex_of(&members["sig"], 64) {
        return Err("the root statement's root, key or signature is malformed".to_string());
    }
    if members["public_key"] != hex::encode(instance_raw).as_str() || members["key_id"] != sha256_hex(instance_raw).as_str() {
        return Err("the root statement is not signed with the run's instance key".to_string());
    }
    let signature = hex::decode(members["sig"].as_str().unwrap_or("")).map_err(|_| "the root statement's signature does not verify")?;
    let message = root_signed_bytes(&statement).map_err(|failure| failure.to_string())?;
    if !verify_ed25519(instance_raw, &message, &signature) {
        return Err("the root statement's signature does not verify".to_string());
    }
    if members["leaves"].as_i64() != Some(leaves.len() as i64) || members["root"].as_str() != Some(merkle_root(leaves)?.as_str()) {
        return Err("the root statement does not verify: its root is not the receipts' Merkle root".to_string());
    }
    if members["policy"] != json!({"core_run_sha256": sha256_hex(manifest_bytes)}) {
        return Err("the root statement does not bind this run.json".to_string());
    }
    Ok(statement)
}

struct SealedCase {
    id: String,
    image: Vec<u8>,
    readings: Vec<Vec<u8>>,
}

fn read_case(line: &[u8], image_api: &dyn CoreImage) -> Result<SealedCase, String> {
    let row = loads(line).map_err(|_| "cases.jsonl does not read as canon/2".to_string())?;
    let row = row.as_object().ok_or("a case is not an object")?;
    if row.keys().any(|key| !matches!(key.as_str(), "case" | "image" | "flow" | "readings")) {
        return Err("a case names a basis, an install or an answer, which this check does not read".to_string());
    }
    let id = row.get("case").and_then(Value::as_str).ok_or("a case has no id")?.to_string();
    let image = row.get("image").and_then(Value::as_str).and_then(crate::pyval::from_hex).ok_or("a case's image is not hex")?;
    let flow = row.get("flow").and_then(Value::as_str).map(str::to_string);
    let readings = row.get("readings").and_then(Value::as_array).ok_or("a case has no readings")?;
    let readings: Option<Vec<Vec<u8>>> = readings.iter().map(|reading| reading.as_str().and_then(crate::pyval::from_hex)).collect();
    if image_api.flow_of(&image) != flow {
        return Err(format!("case {id}: the stored flow is not the rendering of the signed image"));
    }
    Ok(SealedCase { id, image, readings: readings.ok_or("a reading is not hex")? })
}

fn check_receipt(receipt: &Value, want: &Map<String, Value>) -> Result<(), String> {
    let index = want["idx"].clone();
    if want.iter().any(|(key, value)| receipt.get(key) != Some(value)) {
        return Err(format!("receipt {index} does not bind its case and reading"));
    }
    let members = receipt.as_object().ok_or("a receipt is not an object")?;
    let extra = |allowed: &[&str]| members.keys().all(|key| want.contains_key(key) || allowed.contains(&key.as_str()));
    match members.get("decision").and_then(Value::as_str) {
        Some("route") if members.len() == want.len() + 2 && members.contains_key("target") => Ok(()),
        Some("route") => Err(format!("receipt {index}: a route names a target and nothing else")),
        Some("refuse") => {
            let code = members.get("cause_code").and_then(Value::as_i64).filter(|code| *code != 0);
            let named = members.get("cause").and_then(Value::as_str).and_then(prismpath_rs::causes::code).map(i64::from);
            if code.is_some() && code == named && extra(&["decision", "cause", "cause_code", "field", "reason"]) {
                Ok(())
            } else {
                Err(format!("receipt {index}: a refusal carries a registered nonzero cause code"))
            }
        }
        _ => Err(format!("receipt {index}: the decision is a route or a refusal")),
    }
}

/// A verdict in the oracle's shape, and a receipt's decision members, as one comparable value.
fn comparable_verdict(verdict: &Value) -> Value {
    let pick = |names: &[&str]| names.iter().find_map(|name| verdict.get(*name)).cloned().unwrap_or(Value::Null);
    let truthy = |value: Value| if value == json!("") || value == Value::Null { Value::Null } else { value };
    if pick(&["decision", "verdict"]) == "route" {
        return json!(["route", pick(&["target"])]);
    }
    json!(["refuse", pick(&["cause"]), pick(&["cause_code", "code"]), truthy(pick(&["field"])), truthy(pick(&["reason"]))])
}

fn bad(reason: impl std::fmt::Display) -> RunError {
    RunError::Unverified(format!("the run does not verify: {reason}"))
}

/// Every check of a sealed run in `directory` but the journal's own, or the first that fails. With `replay` every
/// receipt is decided again through `image_api`. The keys are the reader's own copies.
pub fn check_core_run(directory: &Path, pin_authority: &Path, pin_instance: &Path, image_api: &dyn CoreImage, replay: bool) -> Result<Map<String, Value>, RunError> {
    for name in FILES {
        if !directory.join(name).exists() {
            return Err(bad(format!("the run has no {name}")));
        }
    }
    let mut manifest_bytes = std::fs::read(directory.join("run.json"))?;
    while manifest_bytes.last() == Some(&b'\n') {
        manifest_bytes.pop();
    }
    let manifest = read_manifest(directory).map_err(|_| bad("run.json is not a canonical canon/2 document"))?;
    if manifest.get("format").and_then(Value::as_str) != Some(crate::run_seal::RUN_FORMAT) {
        return Err(bad("run.json is not a prismpath.core-run/1 manifest"));
    }
    let authority_raw = std::fs::read(directory.join("authority.pub"))?;
    let instance_raw = std::fs::read(directory.join("instance.pub"))?;
    if std::fs::read(pin_authority)? != authority_raw {
        return Err(bad("the run's authority key is not the pinned authority key"));
    }
    if std::fs::read(pin_instance)? != instance_raw {
        return Err(bad("the run's instance key is not the pinned instance key"));
    }
    let (authority_id, instance_id) = (sha256_hex(&authority_raw), sha256_hex(&instance_raw));
    if manifest.get("authority_key_id") != Some(&json!(authority_id)) || manifest.get("instance_key_id") != Some(&json!(instance_id)) {
        return Err(bad("run.json names other keys than the run carries"));
    }
    if authority_id == instance_id {
        return Err(bad("the instance key is also the authority key"));
    }
    let receipts = std::fs::read(directory.join("receipts.jsonl"))?;
    let receipt_lines = complete_lines(&receipts);
    let leaves: Vec<String> = receipt_lines.iter().map(|line| sha256_hex(line)).collect();
    let statement = check_root_statement(&std::fs::read(directory.join("receipts.roots.jsonl"))?, &leaves, &manifest_bytes, &instance_raw).map_err(bad)?;
    if manifest.get("receipts") != Some(&json!(leaves.len())) {
        return Err(bad("run.json counts other receipts than the run holds"));
    }
    let (cases_bytes, images_bytes) = (std::fs::read(directory.join("cases.jsonl"))?, std::fs::read(directory.join("images.jsonl"))?);
    if manifest.get("cases_sha256") != Some(&json!(sha256_hex(&cases_bytes))) {
        return Err(bad("cases.jsonl is not the file run.json names"));
    }
    if manifest.get("images_sha256") != Some(&json!(sha256_hex(&images_bytes))) {
        return Err(bad("images.jsonl is not the file run.json names"));
    }
    if manifest.get("excluded") != Some(&json!([])) {
        return Err(bad("the run excludes a case, which this check does not read"));
    }
    let cases: Vec<SealedCase> = complete_lines(&cases_bytes).into_iter().map(|line| read_case(line, image_api)).collect::<Result<_, _>>().map_err(bad)?;
    if manifest.get("cases") != Some(&json!(cases.len())) {
        return Err(bad("run.json counts other cases than cases.jsonl holds"));
    }
    let image_lines = complete_lines(&images_bytes);
    if image_lines.len() != cases.len() {
        return Err(bad("images.jsonl does not hold one attestation per case"));
    }
    for (case, line) in cases.iter().zip(&image_lines) {
        check_attestation(case, line, &authority_raw, &authority_id).map_err(bad)?;
    }
    let deciders = allowed_deciders(manifest.get("decider"), manifest.get("deciders")).map_err(bad)?;
    let mut seen = BTreeSet::new();
    let mut decided = 0;
    let mut index = 0;
    for case in &cases {
        for (reading_index, reading) in case.readings.iter().enumerate() {
            let line = receipt_lines.get(index).ok_or_else(|| bad(format!("{} receipts for more decisions", receipt_lines.len())))?;
            let receipt = loads(line).ok().filter(|receipt| dumps(receipt).is_ok_and(|bytes| bytes == *line)).ok_or_else(|| bad(format!("receipt {index} is not in its canonical canon/2 spelling")))?;
            let want: Map<String, Value> = [("format", json!(crate::run_store::RECEIPT_FORMAT)), ("idx", json!(index)), ("case", json!(case.id)), ("reading", json!(reading_index)),
                ("image_sha256", json!(sha256_hex(&case.image))), ("reading_sha256", json!(sha256_hex(reading))), ("decider", receipt.get("decider").cloned().unwrap_or(Value::Null))]
                .into_iter().map(|(key, value)| (key.to_string(), value)).collect();
            check_receipt(&receipt, &want).map_err(bad)?;
            let decider = receipt["decider"].as_str().ok_or_else(|| bad(format!("receipt {index} does not bind case {} reading {reading_index}", case.id)))?;
            seen.insert(decider.to_string());
            if replay {
                let verdict = image_api.decide(&case.image, reading).map_err(bad)?;
                if comparable_verdict(&verdict) != comparable_verdict(&receipt) {
                    return Err(bad(format!("receipt {index} decided again gives {verdict}")));
                }
                decided += 1;
            }
            index += 1;
        }
    }
    if index != receipt_lines.len() {
        return Err(bad(format!("{} receipts for {index} decisions", receipt_lines.len())));
    }
    if !receipts_match(&deciders, &seen) {
        return Err(bad("run.json names a decider no receipt names"));
    }
    let mut summary = Map::new();
    summary.insert("run".into(), json!(directory.display().to_string()));
    summary.insert("decider".into(), json!(deciders.join("+")));
    summary.insert("cases".into(), json!(cases.len()));
    summary.insert("excluded".into(), json!(0));
    summary.insert("receipts".into(), json!(index));
    summary.insert("root".into(), statement["root"].clone());
    summary.insert("root_statement".into(), json!("signed"));
    summary.insert("images".into(), json!(cases.len()));
    summary.insert("replayed".into(), json!(decided));
    Ok(summary)
}

fn check_attestation(case: &SealedCase, line: &[u8], authority_raw: &[u8], authority_id: &str) -> Result<(), String> {
    let attestation = loads(line).ok().filter(|attestation| dumps(attestation).is_ok_and(|bytes| bytes == line));
    let matches = attestation.as_ref().is_some_and(|attestation| {
        attestation.get("format") == Some(&json!(IMAGE_FORMAT))
            && attestation.get("case") == Some(&json!(case.id))
            && attestation.get("key_id") == Some(&json!(authority_id))
            && attestation.get("image_sha256") == Some(&json!(sha256_hex(&case.image)))
    });
    let Some(attestation) = attestation.filter(|_| matches) else {
        return Err(format!("case {}: the image attestation does not match the image", case.id));
    };
    let signature = attestation.get("sig").and_then(Value::as_str).and_then(crate::pyval::from_hex);
    let mut message = IMAGE_DOMAIN.to_vec();
    message.extend(&case.image);
    if !signature.is_some_and(|signature| verify_ed25519(authority_raw, &message, &signature)) {
        return Err(format!("case {}: the image signature does not verify", case.id));
    }
    Ok(())
}

impl Run {
    /// Whether the marks kept beside the receipts are under the signed root, and the files the seal counted still
    /// hold their lines: `covered`, or `not covered` for a manifest sealed before the journal's hash was a member.
    fn check_journal_bound(&self) -> Result<&'static str, RunError> {
        let _lock = self.lock()?;
        self.entries()?; // a torn tail is cut first, as it was before the seal
        let manifest = read_manifest(&self.dir)?;
        if let Some(problem) = problem_with(&self.dir, &manifest) {
            return Err(RunError::Corrupt(format!("session {}: {problem}", self.session)));
        }
        let Some(sealed) = manifest.get(JOURNAL_MEMBER) else { return Ok("not covered") };
        let path = self.dir.join(JOURNAL);
        let now = if path.exists() { sha256_hex(&std::fs::read(path)?) } else { sha256_hex(b"") };
        if sealed != &json!(now) {
            return Err(RunError::Corrupt(format!(
                "session {}: the journal is not the one the seal covered, so a mark kept beside a receipt was changed, or receipts came after the seal",
                self.session
            )));
        }
        Ok("covered")
    }

    /// Seal if the run is open or stale (recovery), then verify it: every receipt checked, both keys pinned. With
    /// `seal` false the run is verified as it stands. `time_us` is the clock of the root statement a recovery seal
    /// signs, the wall clock when None (Python always uses the wall clock, so a frozen corpus needs this one
    /// argument more). The witness is not consulted.
    pub fn verify(&self, keys: &Path, image_api: &dyn CoreImage, seal: bool, replay: bool, time_us: Option<i64>) -> Result<Map<String, Value>, RunError> {
        let mut sealed_now = Value::Null;
        if seal {
            let state = self.summary()?["seal"].as_str().unwrap_or("").to_string();
            if state != "sealed" {
                sealed_now = json!(state);
            }
            self.seal(keys, time_us, &self.decider, image_api)?;
        }
        let mut result = {
            let _lock = self.lock()?;
            check_core_run(&self.dir, &keys.join("authority.pub"), &keys.join("instance.pub"), image_api, replay)?
        };
        result.insert("observations".into(), json!(self.verify_observations()?));
        result.insert("outcomes".into(), json!(self.verify_outcomes()?));
        result.insert("bound".into(), Value::Object(self.bound_digests()?));
        result.insert("sealed_now".into(), sealed_now);
        result.insert("marks".into(), json!(self.check_journal_bound()?));
        Ok(result)
    }
}
