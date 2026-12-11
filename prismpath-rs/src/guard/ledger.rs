// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Guard verdicts in the attested trail. This is `prismpath/safety/guard_ledger.py` and the part of
//! `prismpath/ledgers/audit_log.py` it writes through.
//!
//! The ledger is the audit log's wire format: one canon/2 event per line (`idx`, `id`, `ts_us`, `actor`, `action`,
//! `data` and the `encoding` tag), each event's leaf the sha256 of its line, and the root the RFC 6962 tree over those
//! leaves. Python reads a file written here and Rust reads one written there, byte for byte. Root statements and
//! signing live beside the log in Python and are not written here; a log without them still reads and verifies.
//! The clock is injected, so a test or a replay can fix the time and the bytes are then the same on both sides.

use std::io::Write;
use std::path::PathBuf;

use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::canon2;
use crate::durable;
use crate::merkle;

use super::policy::{Guard, Verdict};

/// The action every guard verdict is logged under, so the trail is filterable.
pub const VERDICT_ACTION: &str = "guard.verdict";

/// An event could not be written, or a line could not be read as the audit log's wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError(pub String);

impl std::fmt::Display for LedgerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for LedgerError {}

/// The wall clock as a count of microseconds since the epoch, which an event records as `ts_us`.
pub trait Clock {
    fn now_microseconds(&mut self) -> i64;
}

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_microseconds(&mut self) -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_micros() as i64)
    }
}

/// A clock that answers a fixed start and then steps, for tests and replays.
pub struct SteppingClock {
    next: i64,
    step: i64,
}

impl SteppingClock {
    pub fn new(start: i64, step: i64) -> SteppingClock {
        SteppingClock { next: start, step }
    }
}

impl Clock for SteppingClock {
    fn now_microseconds(&mut self) -> i64 {
        let now = self.next;
        self.next += self.step;
        now
    }
}

/// An append only audit ledger with its Merkle root.
pub struct AuditLedger {
    path: Option<PathBuf>,
    clock: Box<dyn Clock>,
    events: Vec<Value>,
    leaves: Vec<Vec<u8>>,
}

fn leaf_of(line: &[u8]) -> Vec<u8> {
    Sha256::digest(line).to_vec()
}

impl AuditLedger {
    /// A ledger held in memory.
    pub fn in_memory(clock: Box<dyn Clock>) -> AuditLedger {
        AuditLedger { path: None, clock, events: Vec::new(), leaves: Vec::new() }
    }

    /// A ledger that appends each event to `path`, reading what the file already holds. A line that is not an event
    /// in its canonical spelling is an error here, where Python lists it as skipped and fails verification: a log
    /// that cannot be read whole is not one to append to.
    pub fn open(path: PathBuf, clock: Box<dyn Clock>) -> Result<AuditLedger, LedgerError> {
        let mut ledger = AuditLedger { path: Some(path.clone()), clock, events: Vec::new(), leaves: Vec::new() };
        if path.exists() {
            let text = std::fs::read_to_string(&path).map_err(|error| LedgerError(format!("cannot read {}: {error}", path.display())))?;
            for line in text.split('\n').filter(|line| !line.trim().is_empty()) {
                ledger.take_line(line)?;
            }
        }
        Ok(ledger)
    }

    /// Read a ledger file without opening it for appends.
    pub fn read(path: PathBuf) -> Result<AuditLedger, LedgerError> {
        AuditLedger::open(path, Box::new(SystemClock))
    }

    fn take_line(&mut self, line: &str) -> Result<(), LedgerError> {
        let document = canon2::read_str(line).map_err(|error| LedgerError(format!("a ledger line is not canonical: {}", error.rule())))?;
        self.events.push(document.to_json());
        self.leaves.push(leaf_of(line.as_bytes()));
        Ok(())
    }

    pub fn events(&self) -> &[Value] {
        &self.events
    }

    /// The canon/2 line of every event, as written.
    pub fn lines(&self) -> Result<Vec<Vec<u8>>, LedgerError> {
        self.events.iter().map(event_line).collect()
    }

    /// Persist the event, then commit it to the tree, so an event the file does not hold never has a leaf.
    pub fn append(&mut self, actor: &str, action: &str, data: Value) -> Result<usize, LedgerError> {
        let index = self.events.len();
        let event = json!({
            "idx": index,
            "id": index.to_string(),
            "ts_us": self.clock.now_microseconds(),
            "actor": actor,
            "action": action,
            "data": data,
            "encoding": "canon/2",
        });
        let line = event_line(&event)?;
        if let Some(path) = &self.path {
            let failed = |error: std::io::Error| LedgerError(format!("audit event not persisted to {}: {error}", path.display()));
            if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(failed)?;
            }
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(failed)?;
            let mut bytes = line.clone();
            bytes.push(b'\n');
            file.write_all(&bytes).and_then(|_| file.sync_all()).map_err(failed)?;
        }
        self.leaves.push(leaf_of(&line));
        self.events.push(event);
        Ok(index)
    }

    /// The Merkle root over every event leaf, hex, or an empty string for an empty log.
    pub fn current_root(&self) -> String {
        merkle::root_of_bytes(&self.leaves).map(hex::encode).unwrap_or_default()
    }
}

fn event_line(event: &Value) -> Result<Vec<u8>, LedgerError> {
    canon2::write_json(event).map_err(|error| LedgerError(format!("audit event has no canonical JSON form: {}", error.rule())))
}

/// HMAC of the text, or None when no secret is available. Without a secret nothing about the text is recorded, because
/// a plain digest of a short prompt can be recovered by brute force.
fn text_digest(text: &str, secret: Option<&[u8]>) -> Option<String> {
    let secret = secret?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(text.as_bytes());
    Some(hex::encode(mac.finalize().into_bytes()))
}

/// The `on_verdict` callback `guarded_exchange` expects, writing each verdict to a ledger.
pub struct VerdictRecorder {
    policy_hash: String,
    secret: Option<Vec<u8>>,
    actor: String,
    gate_id: Option<String>,
}

impl VerdictRecorder {
    pub fn new(guard: &Guard, secret: Option<Vec<u8>>, actor: &str, gate_id: Option<String>) -> VerdictRecorder {
        VerdictRecorder { policy_hash: guard.policy_hash(), secret, actor: actor.to_string(), gate_id }
    }

    /// Record one verdict, an allowed one too. The entry binds the policy hash, which covers the policy documents
    /// and the normalization, so the trail says which rules and which folding produced the answer.
    pub fn record(&self, ledger: &mut AuditLedger, verdict: &Verdict, text: Option<&str>) -> Result<(), LedgerError> {
        let mut data = json!({
            "direction": verdict.direction,
            "allowed": verdict.allowed,
            "policy_hash": self.policy_hash,
            "gate_id": self.gate_id,
        });
        if !verdict.allowed {
            data["rule"] = json!(verdict.rule);
            data["policy"] = json!(verdict.policy);
            data["citation"] = json!(verdict.citation);
            data["precedence"] = json!(verdict.precedence);
        }
        if let Some(digest) = text.and_then(|text| text_digest(text, self.secret.as_deref())) {
            data["text_hmac"] = json!(digest);
        }
        ledger.append(&self.actor, VERDICT_ACTION, data).map(|_| ())
    }
}

/// A provenance manifest over the verdicts recorded so far, the same document `attest_verdicts` builds. `created` is
/// the time the manifest says it was made, which the caller supplies.
pub fn attest_verdicts(ledger: &AuditLedger, guard: &Guard, label: &str, created: &str, gate_id: Option<&str>) -> Value {
    let ingestion: Vec<String> = ledger
        .events()
        .iter()
        .filter(|event| event["action"] == VERDICT_ACTION)
        .filter_map(|event| event["id"].as_str().map(str::to_string))
        .collect();
    let ingestion_refs: Vec<&str> = ingestion.iter().map(String::as_str).collect();
    durable::provenance_manifest(&ledger.current_root(), label, created, Some(&guard.policy_hash()), gate_id, &ingestion_refs, None)
}
