// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The commit with a delay (B8), the Rust twin of `prismpath/distribution/pep_commit.py`. A commit that names a delay
//! makes its checks now, keeps a due record, and answers a `beat`. The release becomes active at the PEP's own
//! monotonic time plus the delay and not before, so a group of PEPs flips together with no shared clock. The
//! checks run again when it falls due, because a revocation, a lapse or another commit may have come between.
//!
//! The due record is in memory only. A restart forgets it, as Python's does, and the controller offers the commit
//! again. A call to `check_active` (every entry point runs it first) or to `tick` makes a commit whose time has
//! come. The commit is split in two, `commit_refusal` for the checks that change nothing and `commit_now` for the
//! flip, so a delayed commit can ask the first now and run both when it falls due.

use super::super::{Hex64, ABOVE_CEILING, FLOOR_LOST, INCOMPLETE, NOT_STAGED, RECONCILING, UNKNOWN_KEY};
use super::super::verify::Floor;
use super::super::ArtifactKind;
use super::{whole, Adapter, Pep, PepError};
use serde_json::json;
use std::time::Instant;

/// A monotonic clock in seconds. Only differences mean anything.
pub type Monotonic = Box<dyn Fn() -> f64>;

/// A commit that waits for its time: the release it names and the monotonic second it falls due.
#[derive(Debug, Clone)]
pub(super) struct Due {
    stream: String,
    seq: i64,
    policy_sha256: Hex64,
    when: f64,
}

/// The process's monotonic clock, counted from the moment this is called.
pub fn system_monotonic() -> Monotonic {
    let started = Instant::now();
    Box::new(move || started.elapsed().as_secs_f64())
}

impl<A: Adapter> Pep<A> {
    /// Make the staged release named by `stream`, `seq` and `policy_sha256` active (C1 to C5). With a delay in
    /// milliseconds it becomes active at the PEP's own monotonic time plus the delay and not before (B8): the
    /// checks run now, and again when it falls due. A reconciling PEP answers `refused` with `dist:reconciling`,
    /// now and when a delay falls due, and keeps the staged release (C8). A second delayed commit replaces the
    /// first, as Python's does.
    pub fn commit(&mut self, stream: &str, seq: i64, policy_sha256: &Hex64, delay_ms: u16) -> Result<Vec<u8>, PepError> {
        self.check_active()?;
        if delay_ms == 0 {
            return self.commit_now(stream, seq, policy_sha256);
        }
        if let Some(refusal) = self.commit_refusal(stream, seq, policy_sha256)? {
            return Ok(refusal);
        }
        let when = (self.monotonic)() + f64::from(delay_ms) / 1000.0;
        self.due = Some(Due { stream: stream.to_string(), seq, policy_sha256: policy_sha256.clone(), when });
        self.make_record("beat", None)
    }

    /// Replace the clock a delayed commit is timed by. The default counts from the PEP's start.
    pub fn set_monotonic(&mut self, monotonic: Monotonic) {
        self.monotonic = monotonic;
    }

    /// Whether a delayed commit is waiting.
    pub fn has_due(&self) -> bool {
        self.due.is_some()
    }

    /// B8: a delayed commit whose time has come is made now, its checks run again. One whose release was dropped or
    /// replaced is forgotten.
    pub(super) fn fall_due(&mut self) -> Result<(), PepError> {
        let Some(due) = self.due.clone() else { return Ok(()) };
        let still_staged = self.staged.as_ref().is_some_and(|staged| staged.names(&due.stream, due.seq, &due.policy_sha256));
        if !still_staged {
            self.due = None;
        } else if (self.monotonic)() >= due.when {
            self.due = None; // cleared first, so a commit that fails does not fall due again
            self.commit_now(&due.stream, due.seq, &due.policy_sha256)?;
        }
        Ok(())
    }

    /// C1 to C3 without the flip: None when the named release may commit, else the refusal's record.
    fn commit_refusal(&mut self, stream: &str, seq: i64, policy_sha256: &Hex64) -> Result<Option<Vec<u8>>, PepError> {
        if self.locked {
            return self.refuse(FLOOR_LOST, Vec::new()).map(Some);
        }
        if self.reconciling.is_some() {
            return self.refuse(RECONCILING, vec![("seq", json!(seq))]).map(Some);
        }
        if let Some(cause) = self.bounds_refusal() {
            return self.refuse(cause, vec![("seq", json!(seq))]).map(Some); // IS3, IS10: a lost bound never fails open
        }
        if !self.trust.is_readable() {
            return self.refuse(UNKNOWN_KEY, Vec::new()).map(Some); // K1: decides nothing, commits nothing
        }
        if !self.staged.as_ref().is_some_and(|staged| staged.names(stream, seq, policy_sha256)) {
            return self.make_record("refused", Some(NOT_STAGED)).map(Some); // C1: nothing changes
        }
        Ok(None)
    }

    /// The commit itself: the refusals again, then C2, the adapter's checks, C3 and the flip.
    fn commit_now(&mut self, stream: &str, seq: i64, policy_sha256: &Hex64) -> Result<Vec<u8>, PepError> {
        if let Some(refusal) = self.commit_refusal(stream, seq, policy_sha256)? {
            return Ok(refusal);
        }
        let staged = self.staged.clone().ok_or_else(|| super::refused("the named release is staged and is not held"))?;
        if !self.target.needs.iter().all(|artifact| staged.held.contains_key(artifact)) {
            return self.refuse(INCOMPLETE, vec![("seq", json!(seq))]); // C2
        }
        for (artifact, body) in &staged.bodies {
            if let Some(cause) = self.adapter.check(*artifact, body, &staged) {
                return self.refuse(&cause, vec![("seq", json!(seq))]);
            }
        }
        if !whole(&staged) {
            return self.refuse(INCOMPLETE, vec![("seq", json!(seq))]); // C2, E10: an artifact of the release is not staged
        }
        let mut cause = self.still_valid(&staged, true); // C3
        if cause.is_none() && !self.inside_ceiling(&staged) {
            let body_hash = staged.bodies.get(&ArtifactKind::PolicyPpt).map(|bytes| Hex64::of(bytes));
            let stopped = json!({"kind": "release", "seq": staged.seq, "policy_sha256": staged.policy_sha256.as_str(), "release": staged.release.as_str()});
            self.audit_ceiling_triggered("commit", stopped, body_hash.as_ref())?;
            cause = Some(ABOVE_CEILING.to_string()); // CL2: the ceiling may have changed since staging
        }
        if let Some(cause) = cause {
            self.drop_staged()?;
            return self.refuse(&cause, vec![("seq", json!(seq))]);
        }
        // C3: V12 again against what is active now, since a lapse, a rollback or another commit may have changed it.
        // A refused release stays staged.
        let statements = (
            staged.bodies.get(&ArtifactKind::TrustWidening).map(Vec::as_slice),
            staged.bodies.get(&ArtifactKind::TrustChange).map(Vec::as_slice),
        );
        if let Some(cause) = self.widening(staged.widens, &staged.replaces, &staged.bodies, statements, true) {
            return self.refuse(cause, vec![("seq", json!(seq))]);
        }
        let floor = Floor { seq: staged.seq, ids: staged.envelope_ids() };
        let previous = self.active.clone();
        self.installed.mark(false, true, None)?; // L2: before the commit, in the anchor part
        self.flip("commit", staged, previous, floor)
    }
}
