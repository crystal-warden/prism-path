// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The root statement signer, the Rust twin of `make_statement` and `RootSigner` in
//! `prismpath/ledgers/root_statement.py`. `root_statement` reads and checks statements; this writes them.
//!
//! A statement is the deployment's own signature over the Merkle root of what it recorded: the log's name,
//! a sequence number, the root and leaf count, the hash of the statement before it, the time, what caused
//! it, the key and the policy in force. Each statement is one canon/2 line in the statements file beside the
//! log, and a `RootSigner` appends to that file and carries the chain on from what is already in it.
//!
//! The key separation rule lives in `keys::check_separation` and `root_statement::check_separation`: a host
//! that is handed an authority key as its instance key refuses it before it opens a signer.

use crate::keys::{KeyError, Signer};
use crate::root_statement::{read_statements_text, signed_bytes, statement_hash, STATEMENT_FORMAT};
use prismpath_rs::durable;
use serde_json::{json, Value};
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A statement could not be made or written.
#[derive(Debug)]
pub enum SignerError {
    /// The key could not sign.
    Key(KeyError),
    /// A field of the statement has no canon/2 form, such as a policy holding a float.
    NoCanonicalForm(String),
    /// The statements file could not be read or written.
    Io(std::io::Error),
    /// The statements file is not UTF-8, so the chain cannot be carried on from it.
    UnreadableChain(String),
}

impl fmt::Display for SignerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignerError::Key(error) => write!(formatter, "{error}"),
            SignerError::NoCanonicalForm(reason) => write!(formatter, "the statement has no canonical JSON form: {reason}"),
            SignerError::Io(error) => write!(formatter, "{error}"),
            SignerError::UnreadableChain(path) => write!(formatter, "the statements in {path} are not UTF-8, so no statement is added to them"),
        }
    }
}

impl std::error::Error for SignerError {}

impl From<std::io::Error> for SignerError {
    fn from(error: std::io::Error) -> Self {
        SignerError::Io(error)
    }
}

impl From<KeyError> for SignerError {
    fn from(error: KeyError) -> Self {
        SignerError::Key(error)
    }
}

/// The wall clock in microseconds since the epoch: a statement's `time_us`.
pub fn now_us() -> i64 {
    let elapsed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX)
}

/// What a statement says besides who signed it: `make_statement`'s keyword arguments.
#[derive(Debug, Clone)]
pub struct StatementFields<'a> {
    pub log: &'a str,
    pub seq: u64,
    pub root: &'a str,
    pub leaves: u64,
    pub prev: &'a str,
    pub trigger: &'a str,
    pub policy: Option<&'a Value>,
    pub time_us: i64,
}

/// One signed statement: the body, then its signature over the domain prefix and the body's canon/2 bytes.
pub fn make_statement(key: &dyn Signer, fields: &StatementFields) -> Result<Value, SignerError> {
    let mut body = json!({
        "format": STATEMENT_FORMAT, "encoding": durable::CANON2, "log": fields.log, "seq": fields.seq,
        "root": fields.root, "leaves": fields.leaves, "prev": fields.prev, "time_us": fields.time_us,
        "trigger": fields.trigger, "key_id": key.key_id(), "public_key": hex::encode(key.public_raw()),
        "policy": fields.policy.cloned().unwrap_or(Value::Null),
    });
    let message = signed_bytes(&body).ok_or_else(|| SignerError::NoCanonicalForm("a field has no canon/2 form".to_string()))?;
    body["sig"] = Value::String(hex::encode(key.sign(&message)?));
    // the whole line must have a canonical form too, which the policy alone could have spoiled
    durable::canon2_bytes(&body).map_err(|error| SignerError::NoCanonicalForm(error.to_string()))?;
    Ok(body)
}

/// A statements file's line for a statement: its canon/2 bytes and a line feed.
fn statement_line(statement: &Value) -> Result<Vec<u8>, SignerError> {
    let mut line = durable::canon2_bytes(statement).map_err(|error| SignerError::NoCanonicalForm(error.to_string()))?;
    line.push(b'\n');
    Ok(line)
}

/// The old file or the new one, never a torn one: a temporary file beside the target, flushed and synced,
/// then renamed over it (`canon.atomic_write`).
fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut file = std::fs::File::create(&temporary)?;
    file.write_all(data)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

/// Appends signed statements to one statements file, continuing the chain already in it.
pub struct RootSigner {
    key: Box<dyn Signer>,
    path: PathBuf,
    log: String,
    next_seq: u64,
    prev: String,
}

impl fmt::Debug for RootSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RootSigner({:?}, key {}, next seq {})", self.path, self.key.fingerprint(), self.next_seq)
    }
}

impl RootSigner {
    /// Open the statements file at `path` for `log`. A torn final line, a write a crash cut short, is
    /// dropped first so the next statement starts on a clean line: it was never a statement. A line
    /// anywhere else that is not a statement stays, and the chain goes on from it, so the verifier reports
    /// the damage and not a second one.
    pub fn open(key: Box<dyn Signer>, path: impl Into<PathBuf>, log: &str) -> Result<RootSigner, SignerError> {
        let path = path.into();
        let text = match std::fs::read(&path) {
            Ok(bytes) => String::from_utf8(bytes).map_err(|_| SignerError::UnreadableChain(path.display().to_string()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };
        let (statements, findings) = read_statements_text(&text);
        if findings.iter().any(|finding| finding["finding"] == "interrupted_statement") {
            // As the reference does it, to the byte: with a line feed after the last line only that empty
            // piece is dropped, and without one the last line is, and a blank line before it is kept.
            let mut lines: Vec<&str> = text.split('\n').collect();
            let kept: String = if lines.last() == Some(&"") {
                lines.pop();
                lines.iter().filter(|line| !line.is_empty()).map(|line| format!("{line}\n")).collect()
            } else {
                lines.pop();
                lines.iter().map(|line| format!("{line}\n")).collect()
            };
            atomic_write(&path, kept.as_bytes())?;
        }
        // A link that has no canon/2 form hashes as `unreadable`, so the next statement names that and a
        // verifier that finds the damage still finds this link intact.
        let prev = match statements.last() {
            Some(statement) => statement_hash(statement).unwrap_or_else(|| "unreadable".to_string()),
            None => String::new(),
        };
        Ok(RootSigner { key, path, log: log.to_string(), next_seq: statements.len() as u64, prev })
    }

    /// The number the next statement takes: how many the file holds.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Sign the root as of `leaves` leaves at `time_us`, append the statement to the file, flush and sync
    /// it, and return it. The chain moves on only once the line is on disk.
    pub fn sign_at(&mut self, root: &str, leaves: u64, trigger: &str, policy: Option<&Value>, time_us: i64) -> Result<Value, SignerError> {
        let statement = make_statement(
            self.key.as_ref(),
            &StatementFields { log: &self.log, seq: self.next_seq, root, leaves, prev: &self.prev, trigger, policy, time_us },
        )?;
        let line = statement_line(&statement)?;
        if let Some(parent) = self.path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::OpenOptions::new().append(true).create(true).open(&self.path)?;
        file.write_all(&line)?;
        file.flush()?;
        file.sync_all()?;
        self.prev = statement_hash(&statement).expect("a statement just written has a canon/2 form");
        self.next_seq += 1;
        Ok(statement)
    }

    /// `sign_at` at the wall clock.
    pub fn sign(&mut self, root: &str, leaves: u64, trigger: &str, policy: Option<&Value>) -> Result<Value, SignerError> {
        self.sign_at(root, leaves, trigger, policy, now_us())
    }
}
