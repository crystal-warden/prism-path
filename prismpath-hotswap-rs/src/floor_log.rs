// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The action floor's own receipts, chained and sealed, the Rust twin of `prismpath/ledgers/floor_log.py`.
//!
//! Each line is the canon/2 receipt with `index`, its place in the file from 0, and `prev`, the SHA-256 of the line
//! before it or 64 zeros for the first. A line a cut left half written is cut off before the next one is written,
//! so no receipt is ever joined to a fragment. `seal` signs the head, the count and the hash of the last line with
//! the instance key into `<file>.seal`, naming the floor's policy and each kept operator answer. `verify` checks the
//! chain, the seal and the kept files.
//!
//! An operator answer is kept whole in `<file>.answers`, its sealed envelope and its body, before the receipt that
//! names it is written. The Rust host never applies an operator answer (a `host` kind has no escalation, so the
//! verifier refuses it as `dist:target-mismatch`), so no Rust code path calls `keep_answer` today. The writer is
//! here because a log is one file format that either runtime must be able to read, write and seal, and because the
//! Python reader accepts a log Rust sealed and the reverse (`tests/test_floor_log.rs`).

use crate::intoto_verify::pae;
use crate::keys::Signer;
use crate::pyval::from_hex;
use crate::sha256_hex;
use crate::verify_ed25519;
use prismpath_rs::canon2;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const SEAL_FORMAT: &str = "prismpath.floor-receipts-seal/1";
pub const SEAL_PAYLOAD: &str = "application/vnd.prismpath.floor-receipts";
/// The directory of kept operator answers, beside the log and its seal.
pub const ANSWERS_SUFFIX: &str = ".answers";
pub const KEPT_SEALED: &str = ".sealed";
pub const KEPT_BODY: &str = ".body";
/// `prismpath/distribution/floor_vocabulary.py` `RECEIPT_FORMAT`, the one home of the name.
pub const RECEIPT_FORMAT: &str = "prismpath.dist-receipt/1";
const ENCODING_KEY: &str = "encoding";
const CANON2: &str = "canon/2";

/// A receipt's canon/2 bytes and their SHA-256.
pub type ReceiptBytes = (Vec<u8>, String);
/// A kept answer: its sealed envelope and its body.
pub type KeptAnswer = (Vec<u8>, Vec<u8>);
/// What builds a receipt's bytes from the document a line is made of.
pub type ReceiptMaker = dyn Fn(&Map<String, Value>) -> Result<ReceiptBytes, FloorLogError>;

/// What the log cannot do. A damaged seal or chain is a finding in `FloorVerdict`, never an error.
#[derive(Debug)]
pub enum FloorLogError {
    /// The caller gave something a log cannot hold, or a signed seal is shaped in a way Python raises on.
    Invalid(String),
    /// The disk refused.
    Io(std::io::Error),
}

impl fmt::Display for FloorLogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FloorLogError::Invalid(reason) => write!(formatter, "{reason}"),
            FloorLogError::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for FloorLogError {}

impl From<std::io::Error> for FloorLogError {
    fn from(error: std::io::Error) -> Self {
        FloorLogError::Io(error)
    }
}

fn invalid(reason: impl Into<String>) -> FloorLogError {
    FloorLogError::Invalid(reason.into())
}

/// The canon/2 bytes of a receipt and its SHA-256, which an operator's answer names (`floor.receipt`). A member that
/// is null is left out, as Python leaves out a `None`.
pub fn receipt(doc: &Map<String, Value>) -> Result<ReceiptBytes, FloorLogError> {
    let mut body = Map::new();
    body.insert("format".to_string(), json!(RECEIPT_FORMAT));
    for (key, value) in doc {
        if !value.is_null() {
            body.insert(key.clone(), value.clone());
        }
    }
    let data = canon2_bytes(&Value::Object(body))?;
    let digest = sha256_hex(&data);
    Ok((data, digest))
}

fn canon2_bytes(value: &Value) -> Result<Vec<u8>, FloorLogError> {
    canon2::write_json(value).map_err(|rule| invalid(format!("no canon/2 form ({})", rule.rule())))
}

fn read_canon2(bytes: &[u8]) -> Result<Value, String> {
    canon2::read(bytes).map(|document| document.to_json()).map_err(|rule| format!("not canon/2 ({})", rule.rule()))
}

/// `KEPT_NAME.match(name)` in Python: 64 lower case hex digits, a dot and `sealed` or `body`. The pattern ends in `$`,
/// which also lets one final line feed through, so the same is accepted here.
fn is_kept_name(name: &str) -> bool {
    let name = name.strip_suffix('\n').unwrap_or(name);
    let Some((stem, suffix)) = name.split_once('.') else { return false };
    stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) && (suffix == "sealed" || suffix == "body")
}

fn is_envelope_id(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The old file or the new one, never a torn one, at mode 0600 from before its first byte (`canon.atomic_write_bytes`).
fn atomic_write(path: &Path, data: &[u8], mode: Option<u32>) -> Result<(), FloorLogError> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    if let Some(mode) = mode {
        options.mode(mode);
    }
    let mut handle = options.open(&temporary)?;
    if let Some(mode) = mode {
        handle.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    handle.write_all(data)?;
    handle.flush()?;
    handle.sync_all()?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

fn fsync_directory(path: &Path) -> Result<(), FloorLogError> {
    let path = if path.as_os_str().is_empty() { Path::new(".") } else { path };
    File::open(path)?.sync_all()?;
    Ok(())
}

/// What `verify` found, field for field with Python's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct FloorVerdict {
    pub receipts: usize,
    pub sealed: Option<i64>,
    pub policy_sha256: Option<Value>,
    pub answers: Option<Value>,
    pub problems: Vec<String>,
}

impl FloorVerdict {
    pub fn to_json(&self) -> Value {
        json!({
            "receipts": self.receipts, "sealed": self.sealed, "policy_sha256": self.policy_sha256, "answers": self.answers,
            "problems": self.problems,
        })
    }
}

/// The chained receipt file at `path`. The caller holds the floor's lock around `append`.
#[derive(Debug, Clone)]
pub struct FloorLog {
    path: PathBuf,
    seal_path: PathBuf,
    answers_path: PathBuf,
}

impl FloorLog {
    pub fn new(path: impl Into<PathBuf>) -> FloorLog {
        let path = path.into();
        let suffixed = |suffix: &str| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        FloorLog { seal_path: suffixed(".seal"), answers_path: suffixed(ANSWERS_SUFFIX), path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn seal_path(&self) -> &Path {
        &self.seal_path
    }

    pub fn answers_path(&self) -> &Path {
        &self.answers_path
    }

    /// (the whole lines, whether a fragment with no line end follows them), and whether the file is there at all. The
    /// split is Python's: the text up to the last line feed, cut at each line feed, so a file that is one line feed
    /// holds one empty line.
    fn read(&self) -> Result<(Vec<Vec<u8>>, bool, bool), FloorLogError> {
        let raw = match std::fs::read(&self.path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), false, false)),
            Err(error) => return Err(error.into()),
        };
        let (whole, fragment) = match raw.iter().rposition(|byte| *byte == b'\n') {
            Some(last) => (&raw[..last], &raw[last + 1..]),
            None => (&raw[..0], &raw[..]),
        };
        let lines = if !whole.is_empty() || raw.first() == Some(&b'\n') { whole.split(|byte| *byte == b'\n').map(<[u8]>::to_vec).collect() } else { Vec::new() };
        Ok((lines, !fragment.is_empty(), true))
    }

    /// (how many whole lines, the SHA-256 of the last one or 64 zeros).
    pub fn head(&self) -> Result<(usize, String), FloorLogError> {
        let (lines, _torn, _there) = self.read()?;
        Ok((lines.len(), lines.last().map_or_else(|| ZERO.to_string(), |line| sha256_hex(line))))
    }

    /// A line a cut left half written is removed before the next line is written, durably.
    fn cut_fragment(&self) -> Result<(), FloorLogError> {
        let raw = match std::fs::read(&self.path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if raw.is_empty() || raw.ends_with(b"\n") {
            return Ok(());
        }
        let keep = raw.iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1);
        let handle = OpenOptions::new().write(true).open(&self.path)?;
        handle.set_len(keep as u64)?;
        handle.sync_all()?;
        Ok(())
    }

    /// Write the receipt `make({..doc, index, prev})` gives, (bytes, SHA-256), as one whole line, durably. It fails
    /// when it is not durable, and the caller then acts on nothing.
    pub fn append(
        &self,
        doc: &Map<String, Value>,
        make: &ReceiptMaker,
    ) -> Result<ReceiptBytes, FloorLogError> {
        self.cut_fragment()?;
        let (count, prev) = self.head()?;
        let mut numbered = doc.clone();
        numbered.insert("index".to_string(), json!(count));
        numbered.insert("prev".to_string(), json!(prev));
        let (data, digest) = make(&numbered)?;
        if let Some(parent) = self.path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut handle = OpenOptions::new().append(true).create(true).mode(0o600).open(&self.path)?;
        handle.write_all(&[data.as_slice(), b"\n"].concat())?;
        handle.flush()?;
        handle.sync_all()?;
        Ok((data, digest))
    }

    /// Keep the sealed operator answer and its body, each written whole and durably, before the receipt that names the
    /// answer is appended. A cut between the two leaves a kept answer no receipt names, never a receipt that names an
    /// answer that is not kept. Keeping the same answer again writes the same bytes.
    pub fn keep_answer(&self, envelope_id: &str, sealed: &[u8], body: &[u8]) -> Result<(), FloorLogError> {
        if !is_envelope_id(envelope_id) {
            return Err(invalid("an answer is kept under its envelope id, 64 lower case hex digits"));
        }
        if !self.answers_path.is_dir() {
            if let Some(parent) = self.answers_path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::DirBuilder::new().mode(0o700).create(&self.answers_path)?;
        }
        for (suffix, data) in [(KEPT_SEALED, sealed), (KEPT_BODY, body)] {
            atomic_write(&self.answers_path.join(format!("{envelope_id}{suffix}")), data, Some(0o600))?;
        }
        fsync_directory(&self.answers_path)?;
        fsync_directory(self.answers_path.parent().unwrap_or_else(|| Path::new(".")))?;
        Ok(())
    }

    /// {file name: SHA-256} of every kept answer file, empty when none is kept.
    pub fn kept_answers(&self) -> Result<BTreeMap<String, String>, FloorLogError> {
        let entries = match std::fs::read_dir(&self.answers_path) {
            Ok(entries) => entries,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return Ok(BTreeMap::new()),
            Err(error) => return Err(error.into()),
        };
        let mut names = Vec::new();
        for entry in entries {
            if let Ok(name) = entry?.file_name().into_string() {
                if is_kept_name(&name) {
                    names.push(name);
                }
            }
        }
        names.sort();
        let mut kept = BTreeMap::new();
        for name in names {
            kept.insert(name.clone(), sha256_hex(&std::fs::read(self.answers_path.join(&name))?));
        }
        Ok(kept)
    }

    /// (sealed envelope, body) of the answer kept under `envelope_id`, None when either file is not there.
    pub fn kept_answer(&self, envelope_id: &str) -> Result<Option<KeptAnswer>, FloorLogError> {
        let read = |suffix: &str| match std::fs::read(self.answers_path.join(format!("{envelope_id}{suffix}"))) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => Ok(None),
            Err(error) => Err(FloorLogError::from(error)),
        };
        match (read(KEPT_SEALED)?, read(KEPT_BODY)?) {
            (Some(sealed), Some(body)) => Ok(Some((sealed, body))),
            _ => Ok(None),
        }
    }

    /// Sign the head with `signer` (the instance key) into the seal file, naming `policy_sha256`, the floor's policy,
    /// when the caller holds one, and `answers`, each kept answer file with its SHA-256, when one is kept. A log with
    /// no kept answer gets the seal it had before answers were kept. Nothing to seal leaves none and answers
    /// `{"count": 0}`.
    pub fn seal(&self, signer: &dyn Signer, policy_sha256: Option<&str>) -> Result<Value, FloorLogError> {
        let (count, head) = self.head()?;
        if count == 0 {
            return Ok(json!({"count": 0}));
        }
        let mut doc = json!({
            ENCODING_KEY: CANON2, "format": SEAL_FORMAT, "count": count, "head": head, "node": hex::encode(signer.public_raw()),
        });
        if let Some(policy) = policy_sha256 {
            doc["policy_sha256"] = json!(policy);
        }
        let kept = self.kept_answers()?;
        if !kept.is_empty() {
            doc["answers"] = json!(kept);
        }
        let signature = signer.sign(&pae(SEAL_PAYLOAD, &canon2_bytes(&doc)?)).map_err(|failure| invalid(failure.to_string()))?;
        let mut signed = doc.clone();
        signed["sig"] = json!(hex::encode(signature));
        atomic_write(&self.seal_path, &canon2_bytes(&signed)?, None)?;
        std::fs::set_permissions(&self.seal_path, std::fs::Permissions::from_mode(0o600))?;
        fsync_directory(self.seal_path.parent().unwrap_or_else(|| Path::new(".")))?;
        Ok(doc)
    }

    /// Check the chain and the seal. `node` is the instance public key the seal must be signed by, the one it names
    /// when None. A kept file the seal names that is gone or whose bytes changed is a problem. A seal that does not
    /// read or verify is a problem too, with the same words where Python's own words are the rule and a stable
    /// description where the words came from Python's runtime (DIVERGENCES.md).
    pub fn verify(&self, node: Option<&[u8]>) -> Result<FloorVerdict, FloorLogError> {
        let (lines, torn, there) = self.read()?;
        let mut problems = chain_problems(&lines);
        if torn {
            problems.push("the last line is cut".to_string());
        }
        let (mut sealed, mut policy, mut answers) = (None, None, None);
        if self.seal_path.exists() {
            match self.read_seal(node) {
                Err(failure) => {
                    problems.push(format!("the seal does not hold: {}", failure.reason));
                    if let Some(seen) = failure.seen {
                        (sealed, policy, answers) = seen.reported();
                    }
                }
                Ok(seal) => {
                    (sealed, policy, answers) = seal.reported();
                    problems.extend(self.problems_against(&seal, &lines, there)?);
                }
            }
        }
        Ok(FloorVerdict { receipts: lines.len(), sealed, policy_sha256: policy, answers, problems })
    }

    /// The seal, read and checked as the `try` of Python's `verify` does: an error here is the text of a problem.
    fn read_seal(&self, node: Option<&[u8]>) -> Result<SealRead, SealFailure> {
        let bytes = std::fs::read(&self.seal_path).map_err(|error| error.to_string())?;
        let mut seal = read_canon2(&bytes)?;
        let object = seal.as_object_mut().ok_or_else(|| "the seal is not an object".to_string())?;
        let signature_hex = object.remove("sig").ok_or_else(|| "'sig'".to_string())?;
        let signature = from_hex(signature_hex.as_str().ok_or_else(|| "the signature is not text".to_string())?)
            .ok_or_else(|| "non-hexadecimal number found in fromhex() arg".to_string())?;
        let public_text = object.get("node").ok_or_else(|| "'node'".to_string())?;
        let public = from_hex(public_text.as_str().ok_or_else(|| "the node is not text".to_string())?)
            .ok_or_else(|| "non-hexadecimal number found in fromhex() arg".to_string())?;
        if node.is_some_and(|node| public != node) {
            return Err("another node's seal".to_string().into());
        }
        let signed = pae(SEAL_PAYLOAD, &canon2_bytes(&seal).map_err(|failure| failure.to_string())?);
        if seal.get("format").and_then(Value::as_str) != Some(SEAL_FORMAT) || !verify_ed25519(&public, &signed, &signature) {
            return Err("a seal that does not verify".to_string().into());
        }
        let count = seal.get("count").and_then(Value::as_i64).ok_or_else(|| "'count'".to_string())?;
        let answers = seal.get("answers").cloned().unwrap_or(Value::Null);
        let head = seal.get("head").cloned();
        let read = SealRead { count, head: head.clone().unwrap_or(Value::Null), policy: seal.get("policy_sha256").cloned().unwrap_or(Value::Null), answers };
        // Python takes the count, policy and answers before it checks the answers, so a seal whose answers do not
        // read still reports them
        if !read.answers.is_null() && !read.answers.as_object().is_some_and(|names| names.keys().all(|name| is_kept_name(name))) {
            return Err(SealFailure { reason: "a seal whose kept answers do not read".to_string(), seen: Some(Box::new(read)) });
        }
        if head.is_none() {
            return Err("'head'".to_string().into());
        }
        Ok(read)
    }

    /// The checks a seal that verified still has to pass: the file is there, its sealed head is in it, and each kept
    /// file the seal names is the one it names.
    fn problems_against(&self, seal: &SealRead, lines: &[Vec<u8>], there: bool) -> Result<Vec<String>, FloorLogError> {
        let mut problems = Vec::new();
        let place = seal.count - 1;
        let sealed_line = if place >= 0 { lines.get(place as usize) } else { lines.len().checked_sub((-place) as usize).and_then(|index| lines.get(index)) };
        if !there {
            problems.push("the receipt file is gone and its seal is there".to_string());
        } else if (lines.len() as i64) < seal.count || sealed_line.is_none_or(|line| Value::String(sha256_hex(line)) != seal.head) {
            problems.push("the sealed head is no longer in the file".to_string());
        }
        let kept = self.kept_answers()?;
        if let Some(named) = seal.answers.as_object() {
            let mut names: Vec<&String> = named.keys().collect();
            names.sort();
            for name in names {
                if kept.get(name).map(|digest| Value::String(digest.clone())).as_ref() != Some(&named[name]) {
                    problems.push(format!("the kept answer {name} is not the one the seal names"));
                }
            }
        }
        Ok(problems)
    }
}

/// Why a seal did not read, and what Python had taken from it by then.
struct SealFailure {
    reason: String,
    seen: Option<Box<SealRead>>,
}

impl From<String> for SealFailure {
    fn from(reason: String) -> Self {
        SealFailure { reason, seen: None }
    }
}

impl SealRead {
    /// (sealed count, policy, answers) as `verify` reports them: a member the seal does not carry is None.
    fn reported(&self) -> (Option<i64>, Option<Value>, Option<Value>) {
        (Some(self.count), Some(self.policy.clone()).filter(|value| !value.is_null()), Some(self.answers.clone()).filter(|value| !value.is_null()))
    }
}

struct SealRead {
    count: i64,
    head: Value,
    policy: Value,
    answers: Value,
}

/// A line equals its place when its `index` is that integer. Python compares with `==`, so `true` is the place 1 and
/// `false` the place 0.
fn is_place(value: Option<&Value>, index: usize) -> bool {
    match value {
        Some(Value::Number(number)) => number.as_i64() == i64::try_from(index).ok(),
        Some(Value::Bool(flag)) => index == usize::from(*flag),
        _ => false,
    }
}

fn chain_problems(lines: &[Vec<u8>]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut prev = ZERO.to_string();
    for (index, line) in lines.iter().enumerate() {
        match read_canon2(line) {
            Err(_) => problems.push(format!("line {index} does not read")),
            Ok(doc) => {
                let in_place = doc.as_object().is_some_and(|object| is_place(object.get("index"), index) && object.get("prev").and_then(Value::as_str) == Some(prev.as_str()));
                if !in_place {
                    problems.push(format!("line {index} is not the one after line {}", index as i64 - 1));
                }
            }
        }
        prev = sha256_hex(line);
    }
    problems
}
