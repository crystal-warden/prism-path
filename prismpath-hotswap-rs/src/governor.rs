// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The governor: decide, write the receipt, and only then say what may happen. The Rust twin of
//! `prismpath/onion/governor.py`.
//!
//! The reading becomes its canonical bytes, the policy decides them, and the receipt of that decision is appended
//! to the session's journal. The outcome comes back only after the receipt is durable. When the receipt cannot be
//! written the outcome is a refusal with `failure` set and no receipt, so a caller never forwards what it has no
//! receipt for. A decision that reads the session's history is made against the number of receipts the journal
//! held when the history was read, and the append names that number. When a parallel call appended first the
//! append is refused with `Stale`, writing nothing, and the decision is made again from a fresh read, at most
//! `attempts` times; past that the outcome is a refusal and nothing was written.
//!
//! The policy is reached through the `GovernorPolicy` port and the journal through `ReceiptJournal`, so the Rust
//! core image code plugs in behind the first and `Run` is the second. One mutex is held while the journal is opened
//! and while a receipt is appended, so a governor several threads share writes one receipt at a time.

use crate::run_extras::Extras;
use crate::run_store::{Run, RunError};
use serde_json::Value;
use std::sync::Mutex;

/// How often a decision is made again when a parallel call appended a receipt first.
pub const STATE_ATTEMPTS: usize = 8;

/// What the harness does with one call: `allow`, `refuse` or `escalate`, with the registered cause of a refusal or
/// an escalation, and the core's own verdict it came from (`kernel.decision.Decision`).
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub kind: String,
    pub cause: Option<String>,
    pub cause_code: Option<i64>,
    pub verdict: Value,
}

/// A failure of the policy to read or decide, with the name of the kind of failure (what Python's exception type
/// names) and its message.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyFailure {
    pub kind: String,
    pub message: String,
}

impl std::fmt::Display for PolicyFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.kind, self.message)
    }
}

/// The policy a governor decides under.
pub trait GovernorPolicy: Send + Sync {
    /// The canonical bytes of a reading.
    fn reading_bytes(&self, reading: &Value) -> Result<Vec<u8>, PolicyFailure>;
    /// The decision on a reading's bytes.
    fn decide(&self, reading: &[u8]) -> Result<Decision, PolicyFailure>;
}

/// Where a decision's receipt is written (`ports.receipts.ReceiptJournal`): the index of the receipt once its line
/// is durable, or `Stale` when `expect` names another count than the journal holds.
pub trait ReceiptJournal: Send {
    fn append(&self, reading: &[u8], verdict: &Value, extras: Option<&Extras>, expect: Option<usize>) -> Result<usize, RunError>;
}

impl ReceiptJournal for Run {
    fn append(&self, reading: &[u8], verdict: &Value, extras: Option<&Extras>, expect: Option<usize>) -> Result<usize, RunError> {
        Run::append(self, reading, verdict, &self.decider, extras.unwrap_or(&Extras::default()), expect)
    }
}

/// What a governor answers: `allow`, `refuse` or `escalate`, the receipt's index in the journal (None when nothing
/// was written to it), and `failure` when it could not decide or could not write the receipt.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub kind: String,
    pub cause: Option<String>,
    pub cause_code: Option<i64>,
    pub receipt: Option<usize>,
    pub failure: Option<String>,
    pub decision: Option<Decision>,
    pub reading: Option<Vec<u8>>,
}

/// A refusal the governor makes itself, with no core decision and no receipt.
pub fn refused(failure: impl Into<String>) -> Outcome {
    Outcome { kind: "refuse".into(), cause: None, cause_code: None, receipt: None, failure: Some(failure.into()), decision: None, reading: None }
}

/// What a journal line keeps beside its receipt: nothing, a fixed set, or a function of the decision that gives it
/// when the line is written.
pub enum ExtrasOf<'a> {
    Nothing,
    Fixed(Box<Extras>),
    From(Box<dyn Fn(&Decision) -> Extras + 'a>),
}

/// What a caller of `govern` decided: the reading's canonical bytes, the policy's decision on them, and the extras.
pub struct Proposal<'a> {
    pub reading: Vec<u8>,
    pub decision: Decision,
    pub extras: ExtrasOf<'a>,
}

/// How a caller reads the session's history for a decision: the fields it reads and the count of receipts held.
pub type StateRead<'a> = &'a dyn Fn() -> Result<(Option<Value>, Option<usize>), String>;

/// What opens the journal, called when the first receipt is written so that a session that decides nothing leaves
/// no run behind.
pub type OpenJournal = Box<dyn Fn() -> Result<Box<dyn ReceiptJournal>, RunError> + Send>;

enum Journal {
    Open(Box<dyn ReceiptJournal>),
    Lazy(OpenJournal),
    Opened(Box<dyn ReceiptJournal>),
}

/// The decisions and receipts of one policy and one journal.
pub struct Governor {
    policy: Box<dyn GovernorPolicy>,
    journal: Mutex<Option<Journal>>,
    attempts: usize,
}

/// The name Python gives an exception of this kind, for the failure text.
fn type_name(failure: &RunError) -> &'static str {
    match failure {
        RunError::Error(_) => "RunError",
        RunError::Corrupt(_) => "RunCorrupt",
        RunError::Stale(_) => "RunStale",
        RunError::Unverified(_) => "Bad",
        RunError::Io(_) => "OSError",
    }
}

impl Governor {
    pub fn new(policy: Box<dyn GovernorPolicy>, journal: Box<dyn ReceiptJournal>) -> Governor {
        Governor { policy, journal: Mutex::new(Some(Journal::Open(journal))), attempts: STATE_ATTEMPTS }
    }

    /// A governor whose journal opens at the first receipt.
    pub fn lazy(policy: Box<dyn GovernorPolicy>, open: OpenJournal) -> Governor {
        Governor { policy, journal: Mutex::new(Some(Journal::Lazy(open))), attempts: STATE_ATTEMPTS }
    }

    pub fn with_attempts(mut self, attempts: usize) -> Governor {
        self.attempts = attempts;
        self
    }

    /// Decide `reading`, append its receipt with `extras`, and return the outcome. `decided`, when given, is told
    /// the decision after it is made and before the receipt is written. A reading the policy cannot decide is a
    /// refusal whose failure says the `subject` could not be decided.
    pub fn decide(&self, reading: &Value, extras: ExtrasOf, decided: Option<&dyn Fn(&Decision)>, subject: &str) -> Outcome {
        let attempt = self.policy.reading_bytes(reading).and_then(|raw| self.policy.decide(&raw).map(|decision| (raw, decision)));
        let (raw, decision) = match attempt {
            Ok(found) => found,
            Err(failure) => return refused(format!("the {subject} could not be decided ({failure})")),
        };
        if let Some(told) = decided {
            told(&decision);
        }
        match self.record(Proposal { reading: raw, decision, extras }, None) {
            Ok(outcome) => outcome,
            Err(_) => refused("the session's journal changed under this decision, so none was made"),
        }
    }

    /// Ask `propose` for the decision and append its receipt. With `state`, each attempt first reads the session's
    /// history, `(fields, held)`, hands `fields` to `propose`, and appends with `expect` set to `held`, so a receipt
    /// a parallel call appended between the read and the append makes the decision again. A `held` of None appends
    /// with no expectation. An error `propose` or `state` returns is the caller's and comes back as `Err`.
    pub fn govern(
        &self,
        propose: &dyn Fn(Option<&Value>) -> Result<Proposal<'static>, String>,
        state: Option<StateRead>,
    ) -> Result<Outcome, String> {
        for _attempt in 0..if state.is_some() { self.attempts } else { 1 } {
            let (fields, held) = match state {
                Some(read) => read()?,
                None => (None, None),
            };
            let proposal = propose(fields.as_ref())?;
            if state.is_none() {
                if let Some(disagreement) = self.disagreement(&proposal) {
                    return Ok(refused(disagreement));
                }
            }
            match self.record(proposal, held) {
                Ok(outcome) => return Ok(outcome),
                Err(()) => continue,
            }
        }
        Ok(refused(format!("the session's journal changed under {} decisions in a row, so none was made", self.attempts)))
    }

    /// Why the proposed decision is not the policy's own on the proposed bytes, or None when it is. A decision that
    /// read no session history is one policy call, so the governor makes that call again and refuses a receipt
    /// whose decision was made on other bytes.
    fn disagreement(&self, proposal: &Proposal) -> Option<String> {
        match self.policy.decide(&proposal.reading) {
            Err(failure) => Some(format!("the proposed decision could not be checked ({failure})")),
            Ok(again) if again != proposal.decision => {
                Some("the proposed decision is not the policy's decision on the proposed reading, so no receipt was written".to_string())
            }
            Ok(_) => None,
        }
    }

    /// Append the receipt of `proposal` and return the outcome, or a refusal when it cannot be written. A stale
    /// append is `Err(())` for the caller to decide again.
    fn record(&self, proposal: Proposal, expect: Option<usize>) -> Result<Outcome, ()> {
        let decision = proposal.decision.clone();
        match self.append(&proposal, expect) {
            Ok(index) => Ok(Outcome {
                kind: decision.kind.clone(),
                cause: decision.cause.clone(),
                cause_code: decision.cause_code,
                receipt: Some(index),
                failure: None,
                decision: Some(decision),
                reading: Some(proposal.reading),
            }),
            Err(RunError::Stale(_)) => Err(()),
            Err(failure) => Ok(refused(format!("its receipt could not be written ({}: {failure})", type_name(&failure)))),
        }
    }

    fn append(&self, proposal: &Proposal, expect: Option<usize>) -> Result<usize, RunError> {
        let mut guard = self.journal.lock().map_err(|_| crate::run_store::error("the journal lock is poisoned"))?;
        if let Some(Journal::Lazy(_)) = guard.as_ref() {
            let Some(Journal::Lazy(open)) = guard.take() else { return Err(crate::run_store::error("the journal state changed")) };
            let opened = open();
            match opened {
                Ok(journal) => *guard = Some(Journal::Opened(journal)),
                Err(failure) => {
                    *guard = Some(Journal::Lazy(open));
                    return Err(failure);
                }
            }
        }
        let (Some(Journal::Open(journal)) | Some(Journal::Opened(journal))) = guard.as_ref() else {
            return Err(crate::run_store::error("the governor has no journal"));
        };
        let extras = match &proposal.extras {
            ExtrasOf::Nothing => None,
            ExtrasOf::Fixed(extras) => Some(extras.as_ref().clone()),
            ExtrasOf::From(make) => Some(make(&proposal.decision)),
        };
        journal.append(&proposal.reading, &proposal.decision.verdict, extras.as_ref(), expect)
    }
}
