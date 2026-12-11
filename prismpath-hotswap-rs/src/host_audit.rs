// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The clock and the audit log the policy host and the distribution point share: events stamped by a [`Clock`], each a
//! canon/2 line, each a leaf of a Merkle tree (`ledger_ots.py`, `audit_log.py`), over `audit_log::AuditLog`.

use crate::audit_log::AuditOptions;
use crate::host_io::{io_text, AuditWriteError, HostError};
use crate::keys::Signer;
use prismpath_rs::durable;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ----------------------------------------------------------------------------------- clock

/// The two clocks the protocol reads: epoch microseconds for an event's `ts_us`, and the ISO-8601 second a
/// policy has been active `since`. Tests replace them with counters so timestamps are part of the
/// expected bytes.
#[derive(Clone)]
pub struct Clock {
    pub(crate) epoch: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub(crate) iso: Arc<dyn Fn() -> String + Send + Sync>,
}

impl Clock {
    pub fn system() -> Clock {
        Clock { epoch: Arc::new(now_epoch), iso: Arc::new(now_iso) }
    }

    pub fn new(
        epoch: impl Fn() -> i64 + Send + Sync + 'static,
        iso: impl Fn() -> String + Send + Sync + 'static,
    ) -> Clock {
        Clock { epoch: Arc::new(epoch), iso: Arc::new(iso) }
    }
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    iso_from_epoch(secs)
}

/// ISO-8601 UTC to the second, matching Python's `isoformat(timespec="seconds")` + `"+00:00"`.
pub fn iso_from_epoch(secs: u64) -> String {
    let days = secs / 86_400;
    let (hour, minute, second) = ((secs % 86_400) / 3600, (secs % 3600) / 60, secs % 60);
    // civil date from days-since-epoch (Howard Hinnant's algorithm)
    let shifted_days = days as i64 + 719_468;
    let era = shifted_days.div_euclid(146_097);
    let doe = shifted_days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mth <= 2 { year + 1 } else { year };
    format!("{year:04}-{mth:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

// -------------------------------------------------------------------- Merkle (ledger_ots.py)

/// One step of an inclusion path: the side the sibling is on (`'R'` or `'L'`) and its hash in hex.
pub type ProofStep = prismpath_rs::merkle::Step;

/// The RFC 6962 Merkle root over hex leaves (`prismpath_rs::merkle`). None for an empty list.
pub fn merkle_root(leaves_hex: &[String]) -> Option<String> {
    let leaves: Vec<Vec<u8>> = leaves_hex.iter().map(|leaf| hex::decode(leaf).unwrap_or_default()).collect();
    prismpath_rs::merkle::root_of_bytes(&leaves).map(hex::encode)
}

/// `ledger_ots.merkle_root_and_paths`: the root and an inclusion path for every leaf.
pub fn merkle_root_and_paths(leaves_hex: &[String]) -> (Option<String>, Vec<Vec<ProofStep>>) {
    let leaves: Vec<Vec<u8>> = leaves_hex.iter().map(|leaf| hex::decode(leaf).unwrap_or_default()).collect();
    let (root, paths) = prismpath_rs::merkle::root_and_paths_of_bytes(&leaves);
    (root.map(hex::encode), paths)
}

/// `ledger_ots.verify_leaf`: fold the path over the leaf and compare with the root.
pub fn verify_leaf(leaf_hex: &str, path: &[ProofStep], root_hex: &str) -> bool {
    let Ok(leaf) = hex::decode(leaf_hex) else { return false };
    let mut steps = Vec::with_capacity(path.len());
    for (side, sibling_hex) in path {
        let Ok(sibling) = hex::decode(sibling_hex) else { return false };
        steps.push((*side == 'R', sibling));
    }
    hex::encode(prismpath_rs::merkle::fold(&leaf, &steps)) == root_hex
}

/// `audit_log.verify`: a leaf's inclusion against a root. An empty root verifies nothing.
pub fn verify(leaf: &str, proof: &[ProofStep], root: &str) -> bool {
    !root.is_empty() && verify_leaf(leaf, proof, root)
}

/// `AuditLog.prove`'s result: `{"path": [...], "peaks": [root]}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub path: Vec<ProofStep>,
    pub peaks: Vec<String>,
}

impl Proof {
    pub fn to_value(&self) -> Value {
        json!({
            "path": self.path.iter().map(|(side, hash)| json!([side.to_string(), hash])).collect::<Vec<_>>(),
            "peaks": self.peaks,
        })
    }
}

// ------------------------------------------------------------------------------ AuditLog

/// The data of one event in insertion order, which is the order the line is written in.
pub type Fields = Vec<(&'static str, Value)>;

/// Append-only JSONL audit log with Merkle-leaf commitment per event, the host's face of
/// `audit_log::AuditLog`. `append` persists the event and only then commits it to the tree, so an event the
/// file does not hold never has a leaf. With an instance key it also signs a root statement after every
/// append, beside the log.
pub struct AuditLog {
    pub path: String,
    inner: Mutex<crate::audit_log::AuditLog>,
    clock: Clock,
}

/// A record the host writes and later reads back: tagged canon/2 and written as its canon/2 bytes, refused
/// with nothing written when it has no canon/2 form (a float, an integer beyond plus or minus 2^53 minus
/// 1), as `canon.canon2_bytes` refuses it in Python.
pub(crate) fn canonical_record(record: &Value) -> Result<Vec<u8>, HostError> {
    durable::canon2_bytes(&durable::tagged(record.clone())).map_err(|error| HostError::Canonical(error.to_string()))
}

/// The file's text, or `None` when there is no file. A file that cannot be read, or is not UTF-8, is an
/// error, as in the reference.
fn read_log_text(path: &str) -> Result<Option<String>, HostError> {
    if path.is_empty() || !std::path::Path::new(path).exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).map_err(|error| HostError::Io(io_text(path, &error)))?;
    String::from_utf8(bytes).map(Some).map_err(|error| HostError::Io(format!("{path}: not valid UTF-8: {error}")))
}

impl AuditLog {
    pub fn open(path: &str) -> Result<AuditLog, HostError> {
        AuditLog::open_with(path, Clock::system())
    }

    /// Read the log at `path` (empty path or no file: an empty log). A line that is not JSON is not
    /// an event: its number is recorded in `skipped` and the log no longer verifies. A file that
    /// cannot be read, or is not UTF-8, is an error, as in the reference.
    pub fn open_with(path: &str, clock: Clock) -> Result<AuditLog, HostError> {
        AuditLog::open_signing(path, clock, None)
    }

    /// `open_with` where every append is followed by a root statement signed by `instance_key`, in the file
    /// beside the log (`root_statement::statements_path_for`).
    pub fn open_signing(path: &str, clock: Clock, instance_key: Option<Box<dyn Signer>>) -> Result<AuditLog, HostError> {
        read_log_text(path)?;
        let options = AuditOptions { sign_appends: instance_key.is_some(), instance_key, ..AuditOptions::default() };
        let inner = if path.is_empty() {
            crate::audit_log::AuditLog::in_memory(options)
        } else {
            crate::audit_log::AuditLog::open(path, options).map_err(|error| HostError::Io(error.to_string()))?
        };
        Ok(AuditLog { path: path.to_string(), inner: Mutex::new(inner), clock })
    }

    pub fn events(&self) -> Vec<Value> {
        locked(&self.inner).events().to_vec()
    }

    /// The last event, without a copy of the rest.
    pub fn last_event(&self) -> Option<Value> {
        locked(&self.inner).events().last().cloned()
    }

    pub fn leaves(&self) -> Vec<String> {
        locked(&self.inner).leaves().to_vec()
    }

    /// Line numbers of the lines that were not events.
    pub fn skipped(&self) -> Vec<usize> {
        locked(&self.inner).skipped_lines().to_vec()
    }

    /// Persist the event, then commit it to the tree, then sign when the log signs. Returns
    /// `AuditWriteError` with the log unchanged when the file cannot take the event. When only the
    /// statement after it could not be written the event is in the log and the error is still returned, so
    /// the caller does not act on it.
    pub fn append(&self, actor: &str, action: &str, data: Fields) -> Result<Value, AuditWriteError> {
        let mut data_map = Map::new();
        for (key, value) in &data {
            data_map.insert((*key).to_string(), value.clone());
        }
        let ts_us = (self.clock.epoch)();
        locked(&self.inner)
            .append_at(actor, action, Value::Object(data_map), ts_us)
            .map_err(|error| AuditWriteError(error.to_string()))
    }

    /// True when the file holds exactly the events in memory, line for line. A log with no path is
    /// never persisted and answers false, so an in memory log cannot be mistaken for evidence. A file
    /// that cannot be read, or is not UTF-8, is an error and not a false, as in the reference.
    pub fn verify_persisted(&self) -> Result<bool, HostError> {
        if read_log_text(&self.path)?.is_none() {
            return Ok(false);
        }
        Ok(locked(&self.inner).verify_persisted())
    }

    /// The Merkle root over all event leaves (hex); empty string for an empty log.
    pub fn current_root(&self) -> String {
        locked(&self.inner).current_root()
    }

    /// Every leaf's inclusion proof verifies against the current root: structural integrity of what
    /// is in memory, and nothing about the file. A log with a line that was not an event does not
    /// verify. `verify_persisted` answers the persistence question.
    pub fn verify_log(&self) -> bool {
        locked(&self.inner).verify_log()
    }

    /// Inclusion proof for event `leaf_index`; `None` when the index is out of range (an `IndexError`).
    pub fn prove(&self, leaf_index: i64) -> Option<Proof> {
        let index = usize::try_from(leaf_index).ok()?;
        let proof = locked(&self.inner).prove(index).ok()?;
        let path = proof.path.into_iter().filter_map(|(side, sibling)| Some((side.chars().next()?, sibling))).collect();
        Some(Proof { path, peaks: proof.peaks.into_iter().next().into_iter().collect() })
    }

    /// The root statements this log has signed so far, checked against the log (status, findings), for the
    /// keys given as pinned. An unsigned log answers `unsigned`.
    pub fn verify_statements(&self, pinned: &[Vec<u8>]) -> Result<crate::root_statement::ChainReport, AuditWriteError> {
        locked(&self.inner).verify_statements(pinned).map_err(|error| AuditWriteError(error.to_string()))
    }
}
