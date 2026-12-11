// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The host's names for its one audit log, `audit_log::AuditLog` behind a lock: how a host opens it and what it
//! asks of it. The log holds all the logic.

use super::{locked, read_log_text, AuditWriteError, Clock, Fields, HostError, Proof};
use crate::audit_log::{AuditLog, AuditOptions};
use crate::keys::Signer;
use serde_json::{Map, Value};
use std::sync::{Arc, Mutex};

/// Open the log at `path` (empty path or no file: an empty log), its events stamped by the system clock. A
/// line that is not JSON is not an event: its number is recorded in `skipped` and the log no longer verifies. A
/// file that cannot be read, or is not UTF-8, is an error, as in the reference.
pub fn open_audit(path: &str) -> Result<Mutex<AuditLog>, HostError> {
    open_audit_with(path, Clock::system())
}

/// `open_audit` with the events stamped by `clock`.
pub fn open_audit_with(path: &str, clock: Clock) -> Result<Mutex<AuditLog>, HostError> {
    open_audit_signing(path, clock, None)
}

/// `open_audit_with` where every append is followed by a root statement signed by `instance_key`, in the file
/// beside the log (`root_statement::statements_path_for`).
pub fn open_audit_signing(path: &str, clock: Clock, instance_key: Option<Box<dyn Signer>>) -> Result<Mutex<AuditLog>, HostError> {
    read_log_text(path)?;
    let options = AuditOptions {
        sign_appends: instance_key.is_some(),
        instance_key,
        event_clock: Some(Arc::clone(&clock.epoch)),
        ..AuditOptions::default()
    };
    let log = if path.is_empty() {
        AuditLog::in_memory(options)
    } else {
        AuditLog::open(path, options).map_err(|error| HostError::Io(error.to_string()))?
    };
    Ok(Mutex::new(log))
}

/// What a host does with its one audit log, `audit_log::AuditLog` behind a lock so a host can be shared between
/// threads. The log holds all the logic. These are the host's names for it, answering with owned values and the
/// host's error types, and the clock that stamps each event travels in the log's own options.
pub trait HostAudit {
    /// Persist the event, then commit it to the tree, then sign when the log signs. Returns
    /// `AuditWriteError` with the log unchanged when the file cannot take the event. When only the
    /// statement after it could not be written the event is in the log and the error is still returned, so
    /// the caller does not act on it.
    fn append(&self, actor: &str, action: &str, data: Fields) -> Result<Value, AuditWriteError>;
    fn events(&self) -> Vec<Value>;
    /// The last event, without a copy of the rest.
    fn last_event(&self) -> Option<Value>;
    fn leaves(&self) -> Vec<String>;
    /// Line numbers of the lines that were not events.
    fn skipped(&self) -> Vec<usize>;
    /// The file the log persists to, empty for a log held in memory.
    fn path_text(&self) -> String;
    /// True when the file holds exactly the events in memory, line for line. A log with no path is
    /// never persisted and answers false, so an in memory log cannot be mistaken for evidence. A file
    /// that cannot be read, or is not UTF-8, is an error and not a false, as in the reference.
    fn verify_persisted(&self) -> Result<bool, HostError>;
    /// The Merkle root over all event leaves (hex); empty string for an empty log.
    fn current_root(&self) -> String;
    /// Every leaf's inclusion proof verifies against the current root: structural integrity of what
    /// is in memory, and nothing about the file. A log with a line that was not an event does not
    /// verify. `verify_persisted` answers the persistence question.
    fn verify_log(&self) -> bool;
    /// Inclusion proof for event `leaf_index`; `None` when the index is out of range (an `IndexError`).
    fn prove(&self, leaf_index: i64) -> Option<Proof>;
    /// The root statements this log has signed so far, checked against the log (status, findings), for the
    /// keys given as pinned. An unsigned log answers `unsigned`.
    fn verify_statements(&self, pinned: &[Vec<u8>]) -> Result<crate::root_statement::ChainReport, AuditWriteError>;
}

impl HostAudit for Mutex<AuditLog> {
    fn append(&self, actor: &str, action: &str, data: Fields) -> Result<Value, AuditWriteError> {
        let mut data_map = Map::new();
        for (key, value) in &data {
            data_map.insert((*key).to_string(), value.clone());
        }
        locked(self).append(actor, action, Value::Object(data_map)).map_err(|error| AuditWriteError(error.to_string()))
    }

    fn events(&self) -> Vec<Value> {
        locked(self).events().to_vec()
    }

    fn last_event(&self) -> Option<Value> {
        locked(self).events().last().cloned()
    }

    fn leaves(&self) -> Vec<String> {
        locked(self).leaves().to_vec()
    }

    fn skipped(&self) -> Vec<usize> {
        locked(self).skipped_lines().to_vec()
    }

    fn path_text(&self) -> String {
        locked(self).path().map(|path| path.to_string_lossy().into_owned()).unwrap_or_default()
    }

    fn verify_persisted(&self) -> Result<bool, HostError> {
        if read_log_text(&self.path_text())?.is_none() {
            return Ok(false);
        }
        Ok(locked(self).verify_persisted())
    }

    fn current_root(&self) -> String {
        locked(self).current_root()
    }

    fn verify_log(&self) -> bool {
        locked(self).verify_log()
    }

    fn prove(&self, leaf_index: i64) -> Option<Proof> {
        let index = usize::try_from(leaf_index).ok()?;
        let proof = locked(self).prove(index).ok()?;
        let path = proof.path.into_iter().filter_map(|(side, sibling)| Some((side.chars().next()?, sibling))).collect();
        Some(Proof { path, peaks: proof.peaks.into_iter().next().into_iter().collect() })
    }

    fn verify_statements(&self, pinned: &[Vec<u8>]) -> Result<crate::root_statement::ChainReport, AuditWriteError> {
        locked(self).verify_statements(pinned).map_err(|error| AuditWriteError(error.to_string()))
    }
}
