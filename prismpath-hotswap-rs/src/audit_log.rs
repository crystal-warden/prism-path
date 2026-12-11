// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The signed audit log writer, the Rust twin of `prismpath/ledgers/audit_log.py`.
//!
//! Every event is one line of a JSONL file, its canon/2 bytes, and a Merkle leaf: the SHA-256 of those bytes.
//! The leaves form the RFC 6962 tree every ledger shares, so the log has a real root that changes when any
//! past event does, an inclusion proof for each event, and, beside the log, the root statements a deployment
//! signs over that root (`root_signer`). A log written here is read by the Python log and checked by its own
//! verifier, and the reverse, line for line.
//!
//! Persistence is part of the promise. `append` writes the event to the file, flushes and syncs it, and only
//! then commits it to the tree, so an event the file does not hold never has a leaf. A write that fails
//! leaves the log exactly as it was. A caller that must not act without evidence appends first and acts only
//! when `append` returned. The log is not shared between threads; a caller that shares one wraps it in a
//! `Mutex`, which stands where the reference's lock does.
//!
//! Out of this module on purpose: `anchor_target` (the log's timestamp record, which needs the external `ots`
//! program), and the signer daemon's resume of a statement it signed and the file lost.

use crate::keys::Signer;
use crate::merkle::{merkle_root, verify_leaf, PathStep};
use crate::pyval::{py_int, py_strip};
use crate::root_signer::{now_us, RootSigner, SignerError};
use crate::root_statement::{
    authority_key_ids_in, read_statements_text, statements_path_for, verify_chain, ChainOptions, ChainReport, LOG_AUDIT,
};
use crate::sha256_hex;
use prismpath_rs::durable;
use prismpath_rs::merkle::{self as tree, Accumulator};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Why an audit call did not do what it was asked.
#[derive(Debug)]
pub enum AuditError {
    /// The event could not be persisted, or has no canonical form. The log was not changed; nothing was
    /// committed (`AuditWriteError`).
    Write(String),
    /// The event was persisted and the root statement that should cover it was not. A caller that fails
    /// closed on `Write` still does; the next statement written covers the event (`StatementWriteError`).
    StatementWrite(String),
    /// A statement could not be made, for a reason that is not the file (the key, a field's form).
    Signing(String),
    /// The log or its statements could not be read for a check.
    Read(String),
    /// A receipt index outside the log, or a receipt no statement covers yet.
    NoSuchReceipt(String),
}

impl AuditError {
    /// True for a failure to write the event or the statement after it, the two `AuditWriteError`s.
    pub fn is_write_failure(&self) -> bool {
        matches!(self, AuditError::Write(_) | AuditError::StatementWrite(_))
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::Write(reason) | AuditError::StatementWrite(reason) | AuditError::Signing(reason)
            | AuditError::Read(reason) | AuditError::NoSuchReceipt(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for AuditError {}

/// The policy identity a log's owner knows, asked each time a statement is signed without one.
pub type PolicyOf = Box<dyn Fn() -> Option<Value> + Send>;

/// What a log is opened with: `AuditLog(...)`'s keyword arguments.
#[derive(Default)]
pub struct AuditOptions {
    /// The instance key. With it the log can sign; without it the log is unsigned, as every log was before
    /// root statements existed.
    pub instance_key: Option<Box<dyn Signer>>,
    /// Sign after every append, as the hosts do.
    pub sign_appends: bool,
    pub policy_of: Option<PolicyOf>,
    /// Where the statements go, when not beside the log.
    pub statements_path: Option<PathBuf>,
    /// The microsecond clock that stamps each event `append` writes, the wall clock when absent. Root statements
    /// are always stamped by the wall clock.
    pub event_clock: Option<EventClock>,
}

/// A clock the owner of a log supplies, so a trace can replay with the timestamps it recorded.
pub type EventClock = std::sync::Arc<dyn Fn() -> i64 + Send + Sync>;

enum Signing {
    Unsigned,
    Key(Box<dyn Signer>),
    Open(RootSigner),
}

/// The Merkle root as leaves arrive: the accumulator over hex leaves.
#[derive(Clone, Default)]
pub struct RunningRoot {
    accumulator: Accumulator,
}

impl RunningRoot {
    pub fn new() -> RunningRoot {
        RunningRoot::default()
    }

    /// Add a leaf given as hex.
    pub fn add_hex(&mut self, leaf_hex: &str) -> Result<(), String> {
        let leaf = hex::decode(leaf_hex).map_err(|_| format!("not a hex string: {leaf_hex:?}"))?;
        self.accumulator.add(&leaf).map_err(|_| "a tree holds at most 2^64 - 1 leaves".to_string())
    }

    pub fn count(&self) -> u64 {
        self.accumulator.count()
    }

    /// The root over the leaves so far as hex, or `""` for none.
    pub fn root_hex(&self) -> String {
        self.accumulator.root().map(hex::encode).unwrap_or_default()
    }
}

/// An inclusion proof as `prove` answers it: the path, and the root as the one peak.
#[derive(Debug, Clone, PartialEq)]
pub struct InclusionProof {
    pub path: Vec<PathStep>,
    pub peaks: Vec<String>,
}

impl InclusionProof {
    pub fn to_json(&self) -> Value {
        json!({"path": self.path.iter().map(|(side, sibling)| json!([side, sibling])).collect::<Vec<_>>(), "peaks": self.peaks})
    }
}

pub struct AuditLog {
    path: Option<PathBuf>,
    statements_path: Option<PathBuf>,
    statements_source: Option<Vec<u8>>,
    signing: Signing,
    sign_appends: bool,
    policy_of: Option<PolicyOf>,
    event_clock: Option<EventClock>,
    events: Vec<Value>,
    leaves: Vec<String>,
    skipped: Vec<usize>,
    running: RunningRoot,
}

/// The leaf of an event: the SHA-256 of its canon/2 bytes. An event that does not name canon/2 has none.
fn leaf_of(event: &Value) -> Result<String, String> {
    durable::document_bytes(event).map(|bytes| sha256_hex(&bytes)).map_err(|error| error.to_string())
}

impl AuditLog {
    /// Open the log at `path`, reading the events already in it. A line that is not an event stays out of the
    /// tree and is remembered by number (`skipped_lines`), and the log then does not verify.
    pub fn open(path: impl Into<PathBuf>, options: AuditOptions) -> Result<AuditLog, AuditError> {
        let path = path.into();
        let source = match std::fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(AuditError::Read(format!("{}: {error}", path.display()))),
        };
        Ok(AuditLog::build(Some(path), source.as_deref(), None, options))
    }

    /// A log that is never persisted: events only in memory, `verify_persisted` False.
    pub fn in_memory(options: AuditOptions) -> AuditLog {
        AuditLog::build(None, None, None, options)
    }

    /// A log read from the bytes a reader already holds, and its statements file's bytes, so every answer is
    /// about the one snapshot the reader took and nothing reopens a file.
    pub fn from_snapshot(source: &[u8], statements_source: Option<&[u8]>, options: AuditOptions) -> AuditLog {
        AuditLog::build(None, Some(source), statements_source, options)
    }

    fn build(path: Option<PathBuf>, source: Option<&[u8]>, statements_source: Option<&[u8]>, options: AuditOptions) -> AuditLog {
        let statements_path = options
            .statements_path
            .or_else(|| path.as_ref().map(|log| PathBuf::from(statements_path_for(&log.to_string_lossy()))));
        let mut log = AuditLog {
            path,
            statements_path,
            statements_source: statements_source.map(<[u8]>::to_vec),
            signing: options.instance_key.map_or(Signing::Unsigned, Signing::Key),
            sign_appends: options.sign_appends,
            policy_of: options.policy_of,
            event_clock: options.event_clock,
            events: Vec::new(),
            leaves: Vec::new(),
            skipped: Vec::new(),
            running: RunningRoot::new(),
        };
        if let Some(source) = source {
            // split at each line feed and nothing else, so a carriage return stays in its line, and a line
            // that is not UTF-8 is a line that is not an event (canon/2 refuses what it cannot spell)
            for (index, line) in source.split(|byte| *byte == b'\n').enumerate() {
                let Ok(line) = std::str::from_utf8(line) else {
                    log.skipped.push(index + 1);
                    continue;
                };
                if py_strip(line).is_empty() {
                    continue;
                }
                match durable::read_document(line).ok().and_then(|event| leaf_of(&event).ok().map(|leaf| (event, leaf))) {
                    Some((event, leaf)) => log.commit(event, leaf),
                    None => log.skipped.push(index + 1),
                }
            }
        }
        log
    }

    fn commit(&mut self, event: Value, leaf: String) {
        self.running.add_hex(&leaf).expect("a leaf this module hashed is hex");
        self.events.push(event);
        self.leaves.push(leaf);
    }

    pub fn events(&self) -> &[Value] {
        &self.events
    }

    /// The hex leaf of each event, in order.
    pub fn leaves(&self) -> &[String] {
        &self.leaves
    }

    /// The 1 based numbers of the lines that were not events.
    pub fn skipped_lines(&self) -> &[usize] {
        &self.skipped
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn statements_path(&self) -> Option<&Path> {
        self.statements_path.as_deref()
    }

    /// True when this log writes root statements: it has an instance key and a file to put them in.
    pub fn signing(&self) -> bool {
        !matches!(self.signing, Signing::Unsigned) && self.statements_path.is_some()
    }

    /// Persist the event, then commit it to the tree, as of the wall clock. See `append_at`.
    pub fn append(&mut self, actor: &str, action: &str, data: Value) -> Result<Value, AuditError> {
        let ts_us = self.event_clock.as_ref().map_or_else(now_us, |clock| clock());
        self.append_at(actor, action, data, ts_us)
    }

    /// Persist the event stamped `ts_us`, then commit it to the tree. Refuses an event with no canon/2 form
    /// (a float, an out of range integer) before anything is written. With `sign_appends` and an instance
    /// key, a statement follows. `Write` leaves the log unchanged; `StatementWrite` means the event is in.
    pub fn append_at(&mut self, actor: &str, action: &str, data: Value, ts_us: i64) -> Result<Value, AuditError> {
        let index = self.events.len();
        let event = json!({
            "idx": index, "id": index.to_string(), "ts_us": ts_us, "actor": actor, "action": action, "data": data,
            "encoding": durable::CANON2,
        });
        let mut line = durable::canon2_bytes(&event)
            .map_err(|error| AuditError::Write(format!("audit event has no canonical JSON form: {error}")))?;
        let leaf = sha256_hex(&line);
        line.push(b'\n');
        if let Some(path) = &self.path {
            let persist = || -> std::io::Result<()> {
                if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                let mut file = std::fs::OpenOptions::new().append(true).create(true).open(path)?;
                file.write_all(&line)?;
                file.flush()?;
                file.sync_all()
            };
            persist().map_err(|error| AuditError::Write(format!("audit event not persisted to {}: {error}", path.display())))?;
        }
        self.commit(event.clone(), leaf);
        if self.sign_appends && !matches!(self.signing, Signing::Unsigned) {
            self.sign_locked("append", None, now_us())?;
        }
        Ok(event)
    }

    fn sign_locked(&mut self, trigger: &str, policy: Option<Value>, time_us: i64) -> Result<Option<Value>, AuditError> {
        let Some(statements_path) = self.statements_path.clone().filter(|_| self.signing()) else { return Ok(None) };
        if self.leaves.is_empty() {
            return Ok(None);
        }
        let policy = policy.or_else(|| self.policy_of.as_ref().and_then(|policy_of| policy_of()));
        if let Signing::Key(_) = self.signing {
            let Signing::Key(key) = std::mem::replace(&mut self.signing, Signing::Unsigned) else { unreachable!() };
            match RootSigner::open(key, statements_path.clone(), LOG_AUDIT) {
                Ok(signer) => self.signing = Signing::Open(signer),
                Err(error) => return Err(statement_error(&statements_path, error)),
            }
        }
        let Signing::Open(signer) = &mut self.signing else { return Ok(None) };
        let root = self.running.root_hex();
        let count = self.running.count();
        signer
            .sign_at(&root, count, trigger, policy.as_ref(), time_us)
            .map(Some)
            .map_err(|error| statement_error(&statements_path, error))
    }

    /// Sign the root as it stands: one root statement covering every leaf so far. `None` when there is no
    /// instance key or nothing to cover.
    pub fn checkpoint(&mut self, trigger: &str, policy: Option<Value>) -> Result<Option<Value>, AuditError> {
        self.sign_locked(trigger, policy, now_us())
    }

    /// `checkpoint` with the statement's time given: what a replay of a frozen run needs.
    pub fn checkpoint_at(&mut self, trigger: &str, policy: Option<Value>, time_us: i64) -> Result<Option<Value>, AuditError> {
        self.sign_locked(trigger, policy, time_us)
    }

    /// The Merkle root over the first `leaf_count` leaves, as a statement of that count signed it, or `""`.
    pub fn root_at(&self, leaf_count: usize) -> String {
        merkle_root(&self.leaves[..leaf_count.min(self.leaves.len())]).expect("leaves are hashes this module wrote")
    }

    /// The Merkle root over all event leaves as hex, or `""` for an empty log.
    pub fn current_root(&self) -> String {
        self.running.root_hex()
    }

    fn leaf_bytes(&self, count: usize) -> Vec<Vec<u8>> {
        self.leaves[..count].iter().map(|leaf| hex::decode(leaf).expect("leaves are hex")).collect()
    }

    /// Every leaf's inclusion proof verifies against the current root: structural integrity of what is in
    /// memory, and nothing about the file. A log with a line that is not an event does not verify.
    pub fn verify_log(&self) -> bool {
        if !self.skipped.is_empty() {
            return false;
        }
        if self.leaves.is_empty() {
            return true;
        }
        let (root, paths) = tree::root_and_paths_of_bytes(&self.leaf_bytes(self.leaves.len()));
        let root = hex::encode(root.expect("there are leaves"));
        self.leaves.iter().zip(paths).all(|(leaf, path)| {
            let steps: Vec<PathStep> = path.into_iter().map(|(side, sibling)| (side.to_string(), sibling)).collect();
            verify_leaf(leaf, &steps, &root).unwrap_or(false)
        })
    }

    /// The inclusion proof of event `leaf_index`.
    pub fn prove(&self, leaf_index: usize) -> Result<InclusionProof, AuditError> {
        let (root, paths) = tree::root_and_paths_of_bytes(&self.leaf_bytes(self.leaves.len()));
        let path = paths.into_iter().nth(leaf_index).ok_or_else(|| AuditError::NoSuchReceipt(format!("leaf index out of range: {leaf_index}")))?;
        Ok(InclusionProof {
            path: path.into_iter().map(|(side, sibling)| (side.to_string(), sibling)).collect(),
            peaks: root.map(|root| vec![hex::encode(root)]).unwrap_or_default(),
        })
    }

    /// The file holds exactly the events in memory, line for line. A log with no path is never persisted and
    /// answers false, so a caller cannot mistake an in memory log for evidence.
    pub fn verify_persisted(&self) -> bool {
        let Some(path) = self.path.as_ref().filter(|path| path.exists()) else { return false };
        let Ok(bytes) = std::fs::read(path) else { return false };
        let mut on_disk = Vec::new();
        for line in bytes.split(|byte| *byte == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else { return false };
            if py_strip(line).is_empty() {
                continue;
            }
            match durable::read_document(line).ok().and_then(|event| leaf_of(&event).ok()) {
                Some(leaf) => on_disk.push(leaf),
                None => return false,
            }
        }
        on_disk == self.leaves
    }

    /// The statements beside the log, from the snapshot the log was built from or from the file, and the
    /// findings reading them produced.
    fn read_statements(&self) -> Result<(Vec<Value>, Vec<Value>), AuditError> {
        let bytes = match (&self.statements_source, &self.statements_path) {
            (Some(source), _) => source.clone(),
            (None, Some(path)) => match std::fs::read(path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
                Err(error) => return Err(AuditError::Read(format!("{}: {error}", path.display()))),
            },
            (None, None) => return Ok((Vec::new(), Vec::new())),
        };
        let text = String::from_utf8(bytes).map_err(|_| AuditError::Read("the statements are not UTF-8".to_string()))?;
        Ok(read_statements_text(&text))
    }

    /// Check the root statements beside the log against the log: status `signed`, `signed-unpinned`,
    /// `unsigned` or `invalid`, with every finding. One pass over the leaves gives the root at every signed
    /// count, so a log signed after every event is checked in linear time.
    pub fn verify_statements(&self, pinned: &[Vec<u8>]) -> Result<ChainReport, AuditError> {
        let (statements, mut read_findings) = self.read_statements()?;
        if !self.skipped.is_empty() {
            read_findings.push(json!({"finding": "bad_format", "log_lines": self.skipped}));
        }
        let mut wanted: Vec<usize> = statements
            .iter()
            .filter_map(|statement| py_int(&statement["leaves"]))
            .filter_map(|count| usize::try_from(count).ok())
            .filter(|count| *count <= self.leaves.len())
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        let mut roots: HashMap<usize, String> = HashMap::new();
        let mut running = RunningRoot::new();
        for count in wanted {
            while (running.count() as usize) < count {
                running.add_hex(&self.leaves[running.count() as usize]).expect("leaves are hex");
            }
            roots.insert(count, running.root_hex());
        }
        let authority = authority_key_ids_in(&self.events);
        Ok(verify_chain(
            &statements,
            read_findings,
            &|count| usize::try_from(count).ok().and_then(|count| roots.get(&count).cloned()).unwrap_or_default(),
            self.leaves.len(),
            ChainOptions { log: LOG_AUDIT, pinned, authority_key_ids: &authority },
        ))
    }

    /// One receipt with its inclusion path and the signed statement that covers it, checkable offline by
    /// `root_statement::verify_receipt_bundle`.
    pub fn receipt_bundle(&self, index: usize) -> Result<Value, AuditError> {
        if index >= self.events.len() {
            return Err(AuditError::NoSuchReceipt(format!(
                "receipt index out of range: {index} (the log holds {})",
                self.events.len()
            )));
        }
        let (statements, _findings) = self.read_statements()?;
        let covering = statements
            .iter()
            .find(|statement| statement.as_object().is_some_and(|object| !object.is_empty()) && py_int(&statement["leaves"]).is_some_and(|count| count > index as i64))
            .ok_or_else(|| {
                AuditError::NoSuchReceipt(format!(
                    "no root statement covers receipt {index} yet (the log has {} leaves; sign a checkpoint first)",
                    self.leaves.len()
                ))
            })?;
        let count = py_int(&covering["leaves"]).expect("found by its leaf count") as usize;
        let (_root, paths) = tree::root_and_paths_of_bytes(&self.leaf_bytes(count.min(self.leaves.len())));
        let path = paths.into_iter().nth(index).ok_or_else(|| AuditError::NoSuchReceipt(format!("the statement covers {count} leaves and the log holds fewer")))?;
        Ok(json!({
            "receipt": self.events[index], "index": index, "leaf": self.leaves[index],
            "path": path.into_iter().map(|(side, sibling)| json!([side.to_string(), sibling])).collect::<Vec<_>>(),
            "statement": covering,
        }))
    }
}

fn statement_error(path: &Path, error: SignerError) -> AuditError {
    match error {
        SignerError::Io(error) => AuditError::StatementWrite(format!("root statement not persisted to {}: {error}", path.display())),
        other => AuditError::Signing(other.to_string()),
    }
}

/// The RFC 6962 consistency proof that the tree over all of `leaves` (hex, as `merkle_root` takes them) holds
/// the tree over the first `old_count` unchanged: the hashes as hex, in the RFC's order. Empty when
/// `old_count` is 0 or every leaf. `root_statement.consistency_proof`.
pub fn consistency_proof(leaves: &[String], old_count: usize) -> Result<Vec<String>, String> {
    let bytes = leaves.iter().map(|leaf| hex::decode(leaf).map_err(|_| format!("not a hex string: {leaf:?}"))).collect::<Result<Vec<_>, _>>()?;
    tree::consistency_proof(&bytes, old_count)
        .map(|proof| proof.iter().map(hex::encode).collect())
        .ok_or_else(|| "the old size is an integer from 0 to the number of leaves".to_string())
}
