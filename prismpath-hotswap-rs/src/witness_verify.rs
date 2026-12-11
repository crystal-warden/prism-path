// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An outside witness's cosignatures, verified: what `prismpath/ledgers/witness.py` and the reading half of
//! `witness_service.py` do for a reader (`cosignature_problem`, `verify`, `verify_run`, `check_against_head` and
//! `report_for_run`), so a Rust verifier can check what a Python deployment writes. Nothing here cosigns, keeps a
//! head or asks a witness over a network: the witness service, its state file and its HTTP client stay Python.
//!
//! A cosignature is one canon/2 line the witness signed over `SIGNING_DOMAIN` and every member but `sig`. What
//! one proves and what it does not is in the Python module's documentation. Every verdict, finding and cause
//! text here is the Python word for word, and `tests/test_verify_proofs_cross_language.rs` holds the two to the
//! frozen corpus `verify_proofs.json`.
//!
//! The last part of the file is the third statement kind a witness reads, a home's generation
//! (`prismpath/ledgers/home_generation.py`): the statement an agent home signs with its authority key, the rule a
//! witness applies to its head for the home, the witness's cosignature of it and how a home stands against that
//! cosignature. `tests/test_home_generation_cross_language.rs` holds it to the frozen corpus `home_generation.json`.
//!
//! Where the reference raises on input it never checks (a cosignature whose `leaves` is a string, a statement
//! that has no canon/2 form) these functions return `Err`, so a damaged record is told apart from a verdict.

use crate::merkle::merkle_root;
use crate::pyval::{from_hex, py_int};
use crate::root_statement::{self, key_id_of, STATEMENT_FORMAT};
use crate::{sha256_hex, verify_ed25519};
use prismpath_rs::durable;
use prismpath_rs::merkle as tree;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

pub const FORMAT: &str = "prismpath-root-witness/1";
pub const SIGNING_DOMAIN: &[u8] = b"prismpath-root-witness/1\x00";
/// `core_evidence.ROOT_FORMAT`: a core run's root statement, which has no `seq`.
pub const CORE_RUN_ROOT_FORMAT: &str = "prismpath.core-run-root/2";
/// The one optional member of a cosignature: the governed run a core run root belongs to.
pub const RUN: &str = "run";
const BODY: [&str; 12] = [
    "format", "encoding", "statement_format", "statement_sha256", "log", "seq", "leaves", "root", "signer_key_id",
    "witness_key_id", "witness_public_key", "time_us",
];
const CORE_RUN_MEMBERS: [&str; 10] =
    ["format", "log", "root", "leaves", "time_us", "trigger", "key_id", "public_key", "policy", "sig"];

pub const WITNESSED: &str = "witnessed";
pub const UNWITNESSED: &str = "unwitnessed";
pub const INVALID: &str = "invalid";
const NOT_PINNED: &str = "not pinned";

/// Why a statement is not one the witness reads: the short word and the sentence the reference gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub reason: &'static str,
    pub message: String,
}

/// What `subject_of` finds in a statement: its format, its content address and, for a chain, its `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub format: &'static str,
    pub digest: String,
    pub sequence: Option<i64>,
}

/// A statement the witness cannot read is `Refused`; one the reference would raise on is `Raises`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectError {
    Refused(Refused),
    Raises(String),
}

fn refused(message: &str) -> SubjectError {
    SubjectError::Refused(Refused { reason: "bad_format", message: message.to_string() })
}

// ------------------------------------------------------------------ small readings the reference does

fn is_hex(value: Option<&Value>, size: usize) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| text.len() == 2 * size && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

/// `witness.valid_run_name`: Python's full match of `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, so a name with a line feed
/// after it is refused there and here.
fn valid_run_name(value: &Value) -> bool {
    let Some(name) = value.as_str() else { return false };
    let body = name;
    let mut characters = body.chars();
    let first_ok = characters.next().is_some_and(|first| first.is_ascii_alphanumeric());
    first_ok
        && body.chars().count() <= 128
        && characters.all(|next| next.is_ascii_alphanumeric() || matches!(next, '.' | '_' | '-'))
}

/// An integer as Python compares and slices with it: a boolean is one.
fn python_int(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::Bool(flag) => Some(i64::from(*flag)),
        _ => None,
    }
}

/// `==` between two JSON values as Python has it, where `True == 1`.
fn python_equal(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Bool(_), Value::Number(_)) | (Value::Number(_), Value::Bool(_)) => {
            python_int(left).is_some() && python_int(left) == python_int(right)
        }
        _ => left == right,
    }
}

/// `items[:count]`, with a negative count counted from the end.
fn prefix(items: &[String], count: i64) -> &[String] {
    let length = items.len() as i64;
    let end = if count < 0 { (length + count).max(0) } else { count.min(length) };
    &items[..end as usize]
}

fn leaves_root(leaves: &[String], count: &Value) -> Result<String, String> {
    let count = python_int(count).ok_or("a cosignature's leaves is not an integer")?;
    merkle_root(prefix(leaves, count))
}

fn member<'a>(object: &'a Map<String, Value>, key: &str) -> &'a Value {
    object.get(key).unwrap_or(&Value::Null)
}

// ------------------------------------------------------------------ one cosignature

/// The bytes the witness signed: the domain, then the canon/2 bytes of every member but `sig`.
pub fn signed_bytes(cosignature: &Map<String, Value>) -> Option<Vec<u8>> {
    let mut body = Map::new();
    for key in BODY.iter().chain(cosignature.contains_key(RUN).then_some(&RUN)) {
        body.insert((*key).to_string(), cosignature.get(*key)?.clone());
    }
    let mut bytes = SIGNING_DOMAIN.to_vec();
    bytes.extend(durable::canon2_bytes(&Value::Object(body)).ok()?);
    Some(bytes)
}

/// Why a cosignature is not well formed or does not verify under the key it carries, or `None`.
pub fn cosignature_problem(cosignature: &Value) -> Option<&'static str> {
    let Some(object) = cosignature.as_object() else { return Some("bad_cosignature") };
    let present: BTreeSet<&str> = object.keys().map(String::as_str).filter(|key| *key != RUN).collect();
    let expected: BTreeSet<&str> = BODY.iter().copied().chain(["sig"]).collect();
    if present != expected
        || member(object, "format").as_str() != Some(FORMAT)
        || member(object, "encoding").as_str() != Some(durable::CANON2)
    {
        return Some("bad_cosignature");
    }
    if let Some(run) = object.get(RUN) {
        if !valid_run_name(run) || member(object, "statement_format").as_str() != Some(CORE_RUN_ROOT_FORMAT) {
            return Some("bad_cosignature");
        }
    }
    if !is_hex(object.get("witness_public_key"), 32) || !is_hex(object.get("sig"), 64) || !is_hex(object.get("statement_sha256"), 32) {
        return Some("bad_cosignature");
    }
    let Some(public_key) = member(object, "witness_public_key").as_str().and_then(from_hex) else { return Some("bad_cosignature") };
    if member(object, "witness_key_id").as_str() != Some(key_id_of(&public_key).as_str()) {
        return Some("witness_key_id_mismatch");
    }
    let Some(message) = signed_bytes(object) else { return Some("bad_cosignature") };
    let Some(signature) = member(object, "sig").as_str().and_then(from_hex) else { return Some("bad_cosignature") };
    if !verify_ed25519(&public_key, &message, &signature) {
        return Some("bad_witness_signature");
    }
    None
}

/// The format, content address and `seq` of a statement the witness can read, or why it cannot.
pub fn subject_of(statement: &Value) -> Result<Subject, SubjectError> {
    let format = statement.get("format").and_then(Value::as_str);
    if format == Some(STATEMENT_FORMAT) {
        let log = statement.get("log").and_then(Value::as_str).unwrap_or("");
        if !root_statement::well_formed(statement, log) {
            return Err(refused("the statement is not a well formed prismpath-root-statement/3"));
        }
        let Some(digest) = root_statement::statement_hash(statement) else {
            return Err(refused("the statement has no canon/2 form"));
        };
        return Ok(Subject { format: STATEMENT_FORMAT, digest, sequence: statement["seq"].as_i64() });
    }
    if format == Some(CORE_RUN_ROOT_FORMAT) {
        let object = statement.as_object().ok_or_else(|| refused("not an object"))?;
        let members: BTreeSet<&str> = object.keys().map(String::as_str).collect();
        let expected: BTreeSet<&str> = CORE_RUN_MEMBERS.iter().copied().collect();
        if members != expected
            || py_int(&object["leaves"]).is_none()
            || !object["root"].is_string()
            || !is_hex(object.get("public_key"), 32)
            || !is_hex(object.get("sig"), 64)
        {
            return Err(refused("the statement is not a well formed prismpath.core-run-root/2"));
        }
        let bytes = durable::canon2_bytes(statement).map_err(|error| SubjectError::Raises(error.to_string()))?;
        return Ok(Subject { format: CORE_RUN_ROOT_FORMAT, digest: sha256_hex(&bytes), sequence: None });
    }
    Err(refused(&format!("the witness reads {STATEMENT_FORMAT} and {CORE_RUN_ROOT_FORMAT} statements")))
}

fn raises(error: SubjectError) -> String {
    match error {
        SubjectError::Refused(refusal) => refusal.message,
        SubjectError::Raises(message) => message,
    }
}

// ------------------------------------------------------------------ reading a witness file

/// Every cosignature in a witness file's text and the findings reading it produced (`witness.read`).
pub fn read_cosignatures(text: &str) -> (Vec<Value>, Vec<Value>) {
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let (mut cosignatures, mut findings) = (Vec::new(), Vec::new());
    for (index, line) in lines.iter().enumerate() {
        match durable::read_document(line) {
            Ok(document) if document.is_object() => cosignatures.push(document),
            _ => findings.push(json!({"finding": "bad_cosignature", "line": index + 1})),
        }
    }
    (cosignatures, findings)
}

// ------------------------------------------------------------------ a chain of statements

fn pinned_ids(pinned: &[Vec<u8>]) -> BTreeSet<String> {
    pinned.iter().map(|raw| key_id_of(raw)).collect()
}

fn is_pinned(pinned: &BTreeSet<String>, cosignature: &Value) -> bool {
    cosignature["witness_key_id"].as_str().is_some_and(|key_id| pinned.contains(key_id))
}

/// `witness.verify`: the cosignatures of a chain (or of one core run statement) under pinned witness keys. The
/// report holds `status`, `witnesses`, `witnessed_statements`, `statements`, `unwitnessed_tail` and `findings`.
pub fn verify(statements: &[Value], cosignatures: &[Value], pinned_witnesses: &[Vec<u8>], read_findings: &[Value]) -> Result<Value, String> {
    let pinned = pinned_ids(pinned_witnesses);
    let mut findings = read_findings.to_vec();
    let mut by_hash = std::collections::HashMap::new();
    for (index, statement) in statements.iter().enumerate() {
        match subject_of(statement) {
            Ok(subject) => {
                by_hash.insert(subject.digest.clone(), (index, statement, subject));
            }
            Err(SubjectError::Refused(_)) => {}
            Err(SubjectError::Raises(message)) => return Err(message),
        }
    }
    let mut witnessed_upto: i64 = -1;
    let mut witnesses: Vec<String> = Vec::new();
    for (line, cosignature) in cosignatures.iter().enumerate() {
        if let Some(problem) = cosignature_problem(cosignature) {
            findings.push(json!({"finding": problem, "cosignature": line}));
            continue;
        }
        if !is_pinned(&pinned, cosignature) {
            continue;
        }
        let Some(&(index, statement, ref subject)) = cosignature["statement_sha256"].as_str().and_then(|digest| by_hash.get(digest)) else {
            findings.push(json!({"finding": "statement_missing", "cosignature": line,
                "seq": cosignature["seq"], "leaves": cosignature["leaves"]}));
            continue;
        };
        let sequence = if subject.format == STATEMENT_FORMAT { statement["seq"].clone() } else { Value::Null };
        let matches = cosignature["statement_format"].as_str() == Some(subject.format)
            && python_equal(&cosignature["log"], &statement["log"])
            && python_equal(&cosignature["seq"], &sequence)
            && python_equal(&cosignature["leaves"], &statement["leaves"])
            && python_equal(&cosignature["root"], &statement["root"])
            && python_equal(&cosignature["signer_key_id"], &statement["key_id"]);
        if !matches {
            findings.push(json!({"finding": "cosignature_mismatch", "cosignature": line}));
            continue;
        }
        witnessed_upto = witnessed_upto.max(index as i64);
        let fingerprint = root_statement::fingerprint(cosignature["witness_key_id"].as_str().unwrap_or(""));
        if !witnesses.contains(&fingerprint) {
            witnesses.push(fingerprint);
        }
    }
    let count = statements.len() as i64;
    let status = if !findings.is_empty() {
        INVALID
    } else if count > 0 && witnessed_upto == count - 1 {
        WITNESSED
    } else {
        UNWITNESSED
    };
    Ok(json!({"status": status, "witnesses": witnesses, "witnessed_statements": witnessed_upto + 1,
        "statements": count, "unwitnessed_tail": count - witnessed_upto - 1, "findings": findings}))
}

// ------------------------------------------------------------------ a governed run

/// `witness.verify_run`: the cosignatures of a governed run, whose one root statement is replaced at each seal.
/// `leaves` are the leaf hashes of every receipt the statement covers and `run` the run's name.
pub fn verify_run(
    statement: &Value,
    leaves: &[String],
    run: &str,
    cosignatures: &[Value],
    pinned_witnesses: &[Vec<u8>],
    read_findings: &[Value],
) -> Result<Value, String> {
    let pinned = pinned_ids(pinned_witnesses);
    let mut findings = read_findings.to_vec();
    let digest = match subject_of(statement) {
        Ok(subject) => subject.digest,
        Err(SubjectError::Refused(_)) => {
            findings.push(json!({"finding": "bad_statement"}));
            return Ok(json!({"status": INVALID, "witnesses": [], "findings": findings}));
        }
        Err(SubjectError::Raises(message)) => return Err(message),
    };
    let mut current = false;
    let mut witnesses: Vec<String> = Vec::new();
    for (line, cosignature) in cosignatures.iter().enumerate() {
        if let Some(problem) = cosignature_problem(cosignature) {
            findings.push(json!({"finding": problem, "cosignature": line}));
            continue;
        }
        if !is_pinned(&pinned, cosignature) {
            continue;
        }
        let named = cosignature.get(RUN).and_then(Value::as_str);
        if let Some(other) = named.filter(|name| *name != run) {
            findings.push(json!({"finding": "other_run", "cosignature": line, "run": other}));
            continue;
        }
        if cosignature["statement_sha256"].as_str() == Some(digest.as_str()) {
            if !(python_equal(&cosignature["leaves"], &statement["leaves"]) && python_equal(&cosignature["root"], &statement["root"])) {
                findings.push(json!({"finding": "cosignature_mismatch", "cosignature": line}));
                continue;
            }
            current = current || named.is_some();
        } else {
            let held = python_int(&cosignature["leaves"]).ok_or("a cosignature's leaves is not an integer")?;
            let is_prefix = held < leaves.len() as i64 && Value::String(leaves_root(leaves, &cosignature["leaves"])?) == cosignature["root"];
            if !is_prefix {
                // the witness saw a root this run's receipts do not begin with: a cut, or another story told after
                findings.push(json!({"finding": "statement_missing", "cosignature": line,
                    "leaves": cosignature["leaves"], "run_leaves": leaves.len()}));
                continue;
            }
        }
        let fingerprint = root_statement::fingerprint(cosignature["witness_key_id"].as_str().unwrap_or(""));
        if !witnesses.contains(&fingerprint) {
            witnesses.push(fingerprint);
        }
    }
    let status = if !findings.is_empty() {
        INVALID
    } else if current {
        WITNESSED
    } else {
        UNWITNESSED
    };
    Ok(json!({"status": status, "witnesses": witnesses, "findings": findings}))
}

/// `witness.check_against_head`: why a run's record is not the run the witness last cosigned, or `None` when the
/// record holds that root and extends it. `cosignature` is what the witness answered for this run's signer, log
/// and name (`None` when it holds none).
pub fn check_against_head(
    cosignature: Option<&Value>,
    statement: &Value,
    leaves: &[String],
    run: &str,
    pinned_witness: &[u8],
) -> Result<Option<String>, String> {
    let Some(cosignature) = cosignature else {
        return Ok(Some("the witness holds no root of this run, so it never saw the run and cannot vouch for it".to_string()));
    };
    let problem = cosignature_problem(cosignature);
    if problem.is_some() || cosignature["witness_key_id"].as_str() != Some(key_id_of(pinned_witness).as_str()) {
        return Ok(Some(format!(
            "the witness's answer does not verify under the pinned witness key ({})",
            problem.unwrap_or("another key")
        )));
    }
    let statement_object = statement.as_object().ok_or("the statement is not an object")?;
    if cosignature.get(RUN).and_then(Value::as_str) != Some(run)
        || !python_equal(&cosignature["signer_key_id"], statement_object.get("key_id").unwrap_or(&Value::Null))
    {
        return Ok(Some("the witness answered for another run or another signer".to_string()));
    }
    let held = python_int(&cosignature["leaves"]).ok_or("a cosignature's leaves is not an integer")?;
    if held > leaves.len() as i64 {
        return Ok(Some(format!(
            "the witness cosigned a root over {held} receipts of this run and the record holds {}, so receipts were cut after the witness saw them",
            leaves.len()
        )));
    }
    if Value::String(leaves_root(leaves, &cosignature["leaves"])?) != cosignature["root"] {
        return Ok(Some(format!(
            "the record's first {held} receipts are not the {held} the witness cosigned, so the run was rewritten after the witness saw it"
        )));
    }
    if held == leaves.len() as i64 {
        let digest = subject_of(statement).map_err(raises)?.digest;
        if cosignature["statement_sha256"].as_str() != Some(digest.as_str()) {
            return Ok(Some("the record holds another root statement over the receipts the witness cosigned, so it was sealed again".to_string()));
        }
    }
    Ok(None)
}

// ------------------------------------------------------------------ a run directory's standing

/// What a reader of a run directory holds, as texts: the run's files, the witness named and the pin.
pub struct RunFiles<'a> {
    /// `receipts.roots.jsonl`.
    pub roots: &'a [u8],
    /// `receipts.jsonl`.
    pub receipts: &'a [u8],
    /// `receipts.roots.witness.jsonl`, or `None` when the run has no such file.
    pub witness_file: Option<&'a str>,
    /// `witness.attempt.json` as parsed, or `None` when it is absent or does not read.
    pub attempt: Option<&'a Value>,
    /// A witness is named (`witness.url`) in the keys directory.
    pub witness_named: bool,
}

/// `witness_service.read_attempt`: the seal's attempt record when it is for the statement with this hash.
fn attempt_for<'a>(attempt: Option<&'a Value>, digest: &str) -> Option<&'a Value> {
    attempt
        .filter(|record| record["format"].as_str() == Some("prismpath-witness-attempt/1") && record["statement_sha256"].as_str() == Some(digest))
}

/// `witness_service.report_for_run` without the network ask: the witness's standing for the run and `ok`,
/// whether it lets the run verify. `pin` is the reader's pinned witness key, or `None` for no key pinned.
pub fn report_for_run(files: &RunFiles, name: &str, pin: Option<&[u8]>) -> Result<Value, String> {
    let Some(public) = pin else {
        if files.witness_named {
            return Ok(json!({"status": INVALID, "ok": false, "findings": [],
                "cause": "a witness is named but no witness key is pinned (witness.pub), so nothing it cosigned can be checked"}));
        }
        return Ok(json!({"status": NOT_PINNED, "ok": true}));
    };
    if public.len() != 32 {
        return Ok(json!({"status": INVALID, "ok": false, "findings": [{"finding": "witness_key_not_32_bytes"}],
            "cause": "the pinned witness key is not a raw 32 byte public key"}));
    }
    let document = prismpath_rs::canon2::read(trim_line_feeds(files.roots)).map_err(|error| format!("canon/2 {}", error.rule()))?;
    let statement = document.to_json();
    let mut pieces: Vec<&[u8]> = files.receipts.split(|byte| *byte == b'\n').collect();
    pieces.pop();
    let leaves: Vec<String> = pieces.iter().map(|line| sha256_hex(line)).collect();
    let (cosignatures, findings) = files.witness_file.map(read_cosignatures).unwrap_or_default();
    let mut report = verify_run(&statement, &leaves, name, &cosignatures, &[public.to_vec()], &findings)?;
    let status = report["status"].as_str().unwrap_or("").to_string();
    if status == UNWITNESSED {
        let digest = subject_of(&statement).map_err(raises)?.digest;
        let recorded = attempt_for(files.attempt, &digest).and_then(|record| record.get("cause")).filter(|cause| !is_falsy(cause));
        report["cause"] = match recorded {
            Some(Value::String(cause)) => {
                let suffix = if files.witness_file.is_none() { " (and the run has no cosigned roots file)" } else { "" };
                Value::String(format!("{cause}{suffix}"))
            }
            Some(_) => return Err("a recorded cause is not text".to_string()),
            None if files.witness_file.is_none() => Value::String(
                "the run has no cosigned roots file though a witness is pinned, so a cut and a new seal cannot be ruled out".to_string(),
            ),
            None => Value::String("no cosignature of this root though a witness is pinned, and no seal recorded why".to_string()),
        };
    } else if status == INVALID {
        let names: BTreeSet<&str> =
            report["findings"].as_array().into_iter().flatten().filter_map(|finding| finding["finding"].as_str()).collect();
        report["cause"] = Value::String(format!("a cosignature contradicts the record: {}", names.into_iter().collect::<Vec<_>>().join(", ")));
    }
    report["ok"] = Value::Bool(status == WITNESSED);
    Ok(report)
}

/// `bytes.rstrip(b"\n")`.
fn trim_line_feeds(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|byte| *byte != b'\n').map_or(0, |last| last + 1);
    &bytes[..end]
}

fn is_falsy(value: &Value) -> bool {
    matches!(value, Value::Null | Value::Bool(false)) || value.as_str() == Some("") || value.as_i64() == Some(0)
        || value.as_array().is_some_and(Vec::is_empty) || value.as_object().is_some_and(Map::is_empty)
}

// ------------------------------------------------------------------ the consistency proof, in hex

fn hash_of(text: &str) -> Option<Vec<u8>> {
    (text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))).then(|| hex::decode(text).unwrap_or_default())
}

/// `root_statement.verify_consistency`: the RFC 9162 check with lowercase hex roots and proof, as a witness's
/// proof and a statement's root are written. False for anything that is not a proof, never an error. Sizes are
/// `u64`, which is the reference's own bound of less than 2^64.
pub fn verify_consistency(old_count: u64, new_count: u64, old_root: &str, new_root: &str, proof: &[String]) -> bool {
    if old_count == 0 || old_count > new_count {
        return false;
    }
    if old_count == new_count {
        return proof.is_empty() && !old_root.is_empty() && old_root == new_root;
    }
    let path: Option<Vec<Vec<u8>>> = proof.iter().map(|node| hash_of(node)).collect();
    match (path, hash_of(old_root), hash_of(new_root)) {
        (Some(path), Some(first), Some(second)) => tree::verify_consistency(old_count, new_count, &first, &second, &path),
        _ => false,
    }
}

// ------------------------------------------------------------------ a home's generation

pub const HOME_FORMAT: &str = "prismpath-home-generation/1";
pub const HOME_SIGNING_DOMAIN: &[u8] = b"prismpath-home-generation/1\x00";
pub const HOME_COSIGNATURE_FORMAT: &str = "prismpath-home-witness/1";
pub const HOME_COSIGNATURE_DOMAIN: &[u8] = b"prismpath-home-witness/1\x00";
/// `home_generation.EMPTY_FLOOR_SHA256`: the floor digest of a home that holds no floor, the SHA-256 of nothing.
pub const EMPTY_FLOOR_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// `home_generation.MAX_REASON` and `MAX_RESETS`.
const MAX_REASON: usize = 200;
const MAX_RESETS: usize = 64;
const HOME_STATEMENT_BODY: [&str; 9] =
    ["format", "encoding", "home", "generation", "floor_sha256", "reset_from", "reason", "time_us", "public_key"];
const HOME_COSIGNATURE_BODY: [&str; 10] = [
    "format", "encoding", "statement_sha256", "home", "generation", "floor_sha256", "reset_from", "witness_key_id",
    "witness_public_key", "time_us",
];

/// How a home stands against what its witness holds.
pub const HOME_AGREES: &str = "agrees";
pub const HOME_NOT_REPORTED: &str = "not reported";
pub const HOME_AHEAD: &str = "ahead";
pub const HOME_OLDER: &str = "older";
pub const HOME_FORKED: &str = "forked";
pub const HOME_EMPTIED: &str = "emptied";
pub const HOME_INVALID: &str = "invalid";

fn older_cause() -> &'static str {
    prismpath_rs::causes::name(prismpath_rs::causes::AGENT_HOME_GENERATION_OLDER).unwrap_or_default()
}

fn emptied_cause() -> &'static str {
    prismpath_rs::causes::name(prismpath_rs::causes::AGENT_HOME_EMPTIED).unwrap_or_default()
}

/// `home_generation._whole`: a whole number of one or more. A boolean, a float and a string are not one. Python's
/// integers have no top, and a generation past 2^64 is no number here (a recorded divergence, since no home gets there).
fn whole(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64().filter(|count| *count >= 1),
        _ => None,
    }
}

/// `type(value) is int`: any integer, a boolean excepted.
fn is_integer(value: &Value) -> bool {
    matches!(value, Value::Number(number) if number.is_i64() || number.is_u64())
}

fn canon_with_domain(domain: &[u8], object: &Map<String, Value>, body: &[&str]) -> Option<Vec<u8>> {
    let mut members = Map::new();
    for key in body {
        members.insert((*key).to_string(), object.get(*key)?.clone());
    }
    let mut bytes = domain.to_vec();
    bytes.extend(durable::canon2_bytes(&Value::Object(members)).ok()?);
    Some(bytes)
}

/// `home_generation._reset_problem`: a reset names `reset_from` and a short line of text for its reason, both or neither.
fn home_reset_problem(statement: &Map<String, Value>) -> Option<&'static str> {
    let (reset_from, reason) = (member(statement, "reset_from"), member(statement, "reason"));
    if reset_from.is_null() && reason.is_null() {
        return None;
    }
    if reset_from.is_null() || reason.is_null() || whole(reset_from).is_none() {
        return Some("bad_reset");
    }
    let Some(text) = reason.as_str() else { return Some("bad_reset") };
    let length = text.chars().count();
    if length == 0 || length > MAX_REASON || text.chars().any(|character| (character as u32) < 0x20 || character as u32 == 0x7f) {
        return Some("bad_reset");
    }
    None
}

/// `home_generation.statement_problem`: why a home's statement is not one the witness accepts, or `None`. The words are
/// `bad_format`, `bad_reset`, `unpinned_signer` and `bad_signature`.
pub fn home_statement_problem(statement: &Value, pinned_authorities: &[Vec<u8>]) -> Option<&'static str> {
    let Some(object) = statement.as_object() else { return Some("bad_format") };
    let present: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = HOME_STATEMENT_BODY.iter().copied().chain(["sig"]).collect();
    if present != expected
        || member(object, "format").as_str() != Some(HOME_FORMAT)
        || member(object, "encoding").as_str() != Some(durable::CANON2)
        || whole(member(object, "generation")).is_none()
        || !is_integer(member(object, "time_us"))
        || !is_hex(object.get("floor_sha256"), 32)
        || !is_hex(object.get("public_key"), 32)
        || !is_hex(object.get("sig"), 64)
        || !member(object, "home").is_string()
    {
        return Some("bad_format");
    }
    // a refusal is spelled out here, never `?`: in this function `None` means the statement is good
    let (Some(public_key), Some(signature)) =
        (member(object, "public_key").as_str().and_then(from_hex), member(object, "sig").as_str().and_then(from_hex))
    else {
        return Some("bad_format");
    };
    let home = member(object, "home").as_str().unwrap_or_default();
    if home != key_id_of(&public_key) {
        return Some("bad_format");
    }
    if let Some(problem) = home_reset_problem(object) {
        return Some(problem);
    }
    if !pinned_authorities.iter().any(|raw| key_id_of(raw) == home) {
        return Some("unpinned_signer");
    }
    let Some(message) = canon_with_domain(HOME_SIGNING_DOMAIN, object, &HOME_STATEMENT_BODY) else { return Some("bad_format") };
    if !verify_ed25519(&public_key, &message, &signature) {
        return Some("bad_signature");
    }
    None
}

/// The hash a cosignature of the statement names (`home_generation.statement_hash`).
pub fn home_statement_hash(statement: &Value) -> Option<String> {
    root_statement::statement_hash(statement)
}

/// `home_generation.head_refusal`: `(reason, sentence)` when the rule refuses an otherwise good statement against the
/// witness's head for the home, else `None`. A generation never goes down, one generation is one floor, and a reset must
/// be from the generation the witness holds.
pub fn home_head_refusal(head: Option<&Value>, statement: &Value) -> Option<(&'static str, String)> {
    let head = head?;
    let held = whole(&head["generation"])?;
    let generation = whole(&statement["generation"])?;
    if !statement["reset_from"].is_null() {
        let from = whole(&statement["reset_from"]);
        if from != Some(held) {
            let named = from.map_or_else(|| statement["reset_from"].to_string(), |count| count.to_string());
            return Some(("reset_not_current", format!("the reset is from generation {named} and the witness holds generation {held} for this home")));
        }
        return None;
    }
    if generation < held {
        return Some(("older", format!("generation {generation} is below generation {held}, the last the witness accepted for this home")));
    }
    if generation == held && statement["floor_sha256"] != head["floor_sha256"] {
        return Some(("fork", format!("generation {generation} is under another floor than the one the witness accepted at that generation")));
    }
    None
}

/// `home_generation.next_head`, without the cosignature a Python witness keeps beside it: the generation and floor, the
/// statement's hash and the resets so far with their reasons.
pub fn home_next_head(head: Option<&Value>, statement: &Value) -> Result<Value, String> {
    let digest = home_statement_hash(statement).ok_or("the statement has no canon/2 form")?;
    let mut resets: Vec<Value> = head.and_then(|held| held["resets"].as_array()).cloned().unwrap_or_default();
    if !statement["reset_from"].is_null() {
        resets.push(json!({"from": statement["reset_from"], "to": statement["generation"], "reason": statement["reason"],
            "statement_sha256": digest}));
    }
    let keep = resets.len().saturating_sub(MAX_RESETS);
    Ok(json!({"generation": statement["generation"], "floor_sha256": statement["floor_sha256"], "statement_sha256": digest,
        "resets": resets.split_off(keep)}))
}

/// What a witness does with a home's statement (`witness.Witness.cosign_home` without the signing and the state file):
/// the head it then holds, or the reason and sentence it refuses with. A refusal leaves the head where it was.
pub fn home_apply(head: Option<&Value>, statement: &Value, pinned_authorities: &[Vec<u8>]) -> Result<Value, (String, String)> {
    if let Some(problem) = home_statement_problem(statement, pinned_authorities) {
        return Err((problem.to_string(), format!("the home statement is refused ({problem})")));
    }
    if let Some((reason, sentence)) = home_head_refusal(head, statement) {
        return Err((reason.to_string(), sentence));
    }
    home_next_head(head, statement).map_err(|error| ("bad_format".to_string(), error))
}

/// `home_generation.cosignature_problem`: why a witness's cosignature of a home is not well formed or does not verify
/// under the key it carries, or `None`.
pub fn home_cosignature_problem(cosignature: &Value) -> Option<&'static str> {
    let Some(object) = cosignature.as_object() else { return Some("bad_cosignature") };
    let present: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = HOME_COSIGNATURE_BODY.iter().copied().chain(["sig"]).collect();
    let reset_from = member(object, "reset_from");
    if present != expected
        || member(object, "format").as_str() != Some(HOME_COSIGNATURE_FORMAT)
        || member(object, "encoding").as_str() != Some(durable::CANON2)
        || whole(member(object, "generation")).is_none()
        || !is_integer(member(object, "time_us"))
        || !(reset_from.is_null() || whole(reset_from).is_some())
        || !member(object, "home").is_string()
        || !is_hex(object.get("floor_sha256"), 32)
        || !is_hex(object.get("statement_sha256"), 32)
        || !is_hex(object.get("witness_public_key"), 32)
        || !is_hex(object.get("sig"), 64)
    {
        return Some("bad_cosignature");
    }
    let Some(public_key) = member(object, "witness_public_key").as_str().and_then(from_hex) else { return Some("bad_cosignature") };
    if member(object, "witness_key_id").as_str() != Some(key_id_of(&public_key).as_str()) {
        return Some("witness_key_id_mismatch");
    }
    let Some(message) = canon_with_domain(HOME_COSIGNATURE_DOMAIN, object, &HOME_COSIGNATURE_BODY) else { return Some("bad_cosignature") };
    let Some(signature) = member(object, "sig").as_str().and_then(from_hex) else { return Some("bad_cosignature") };
    if !verify_ed25519(&public_key, &message, &signature) {
        return Some("bad_witness_signature");
    }
    None
}

fn standing_report(status: &str, ok: bool, cause: Option<&str>, detail: String) -> Value {
    json!({"status": status, "ok": ok, "cause": cause, "detail": detail})
}

/// `home_generation.standing`: how a home stands against the cosignature its witness holds for it, and `ok`, whether the
/// home may go on. `answer` is the witness's last cosignature for this home, `None` when it holds none, and
/// `pinned_witness` the reader's own copy of the witness key.
pub fn home_standing(
    home_id: &str,
    generation: u64,
    floor_digest: &str,
    holds_floor: bool,
    answer: Option<&Value>,
    pinned_witness: &[u8],
) -> Value {
    let Some(answer) = answer else {
        return standing_report(HOME_NOT_REPORTED, true, None, "the witness holds no generation for this home yet".to_string());
    };
    let problem = home_cosignature_problem(answer);
    if problem.is_some() || answer["witness_key_id"].as_str() != Some(key_id_of(pinned_witness).as_str()) {
        return standing_report(
            HOME_INVALID,
            false,
            None,
            format!("the witness's answer does not verify under the pinned witness key ({})", problem.unwrap_or("another key")),
        );
    }
    if answer["home"].as_str() != Some(home_id) {
        return standing_report(HOME_INVALID, false, None, "the witness answered for another home".to_string());
    }
    let held = whole(&answer["generation"]).unwrap_or(0);
    if generation > held {
        return standing_report(HOME_AHEAD, true, None, format!("the home is at generation {generation} and the witness holds {held}"));
    }
    if generation < held {
        if !holds_floor {
            return standing_report(
                HOME_EMPTIED,
                false,
                Some(emptied_cause()),
                format!("the home holds no floor and the witness holds generation {held} for it, so it was emptied and initialised again"),
            );
        }
        return standing_report(
            HOME_OLDER,
            false,
            Some(older_cause()),
            format!("the home is at generation {generation} and the witness holds {held}, so an earlier set of its signed files was put back"),
        );
    }
    if answer["floor_sha256"].as_str() != Some(floor_digest) {
        return standing_report(
            HOME_FORKED,
            false,
            Some(older_cause()),
            format!("the home's floor at generation {generation} is not the floor the witness accepted at that generation"),
        );
    }
    standing_report(HOME_AGREES, true, None, format!("the home is at generation {generation}, as the witness holds it"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_name_is_the_pattern_python_has_and_no_trailing_line_feed() {
        for good in ["run-a", "a", "A.b_c-d"] {
            assert!(valid_run_name(&json!(good)), "{good:?}");
        }
        for bad in ["", ".", "..", "-a", "../up", "a b", "run-a\n", "run-a\n\n", "é"] {
            assert!(!valid_run_name(&json!(bad)), "{bad:?}");
        }
        assert!(valid_run_name(&json!("a".repeat(128))) && !valid_run_name(&json!("a".repeat(129))));
        assert!(!valid_run_name(&json!(7)));
    }

    #[test]
    fn a_prefix_counts_a_negative_length_from_the_end() {
        let items: Vec<String> = ["a", "b", "c"].map(String::from).to_vec();
        assert_eq!(prefix(&items, 2).len(), 2);
        assert_eq!(prefix(&items, -1).len(), 2);
        assert_eq!(prefix(&items, -9).len(), 0);
        assert_eq!(prefix(&items, 9).len(), 3);
    }

    #[test]
    fn true_equals_one_as_it_does_in_python() {
        assert!(python_equal(&json!(true), &json!(1)));
        assert!(!python_equal(&json!(true), &json!(2)));
        assert!(!python_equal(&json!("1"), &json!(1)));
    }
}
