// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Reconcile deadline policy, durable state, timeout containment, and reconciling retries for the
//! enforcement point machine.

use super::super::floor as floors;
use super::super::install::{self, InstallSet, SetKind};
use super::super::{state_record, Canon2Tag, TargetKind, FALLBACK, FLOOR_LOST, MAX_SEQ};
use crate::host_audit::HostAudit;
use super::{Adapter, Owed, PendingDoc, Pep, PepError, PepStep, Reconciling, Release};
use prismpath_rs::canon2::{codec, Doc};
use serde::de;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;

/// Default reconcile deadline in seconds when an action floor omits the reconcile member.
pub const DEFAULT_RECONCILE_SECONDS: i64 = 300;
const MAX_ERRORS: usize = 32;
const RECONCILE_FORMAT: &str = "prismpath.dist-reconcile/1";
const CONTAINED_FORMAT: &str = "prismpath.dist-contained/1";

/// Return the canonical registered name for the reconcile timeout cause from the generated registry.
pub fn reconcile_timeout_cause() -> &'static str {
    prismpath_rs::causes::name(prismpath_rs::causes::DIST_RECONCILE_TIMEOUT)
        .expect("reconcile timeout cause is registered")
}

/// Validate the signed `reconcile` action floor metadata field.
pub fn parse_reconcile_meta(value: Doc) -> Result<i64, codec::Error> {
    let seconds = codec::from_doc::<i64>(value)?;
    if !(1..=MAX_SEQ).contains(&seconds) {
        return Err(de::Error::custom("a floor reconcile deadline must be a positive whole number of seconds"));
    }
    Ok(seconds)
}

impl InstallSet {
    /// Signed reconcile deadline in seconds from the action floor metadata, if explicitly set.
    pub fn reconcile(&self) -> Option<i64> {
        self.envelopes.values().next().and_then(install::install_meta).and_then(|meta| meta.reconcile)
    }
}

/// Return the reconcile deadline in seconds and whether it was defaulted because the action floor omitted it.
pub fn effective_reconcile(held: Option<&InstallSet>) -> (i64, bool) {
    match held.and_then(InstallSet::reconcile) {
        Some(seconds) => (seconds, false),
        None => (DEFAULT_RECONCILE_SECONDS, true),
    }
}

/// Return whether the proposed action floor carries a longer reconcile deadline than the held action floor.
pub fn reconcile_longer(held: &InstallSet, new: &InstallSet) -> bool {
    effective_reconcile(Some(new)).0 > effective_reconcile(Some(held)).0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ReconcileFormat;

impl Serialize for ReconcileFormat {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(RECONCILE_FORMAT)
    }
}

impl<'de> Deserialize<'de> for ReconcileFormat {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value == RECONCILE_FORMAT {
            Ok(Self)
        } else {
            Err(de::Error::custom(format!("expected {RECONCILE_FORMAT}")))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ContainedFormat;

impl Serialize for ContainedFormat {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(CONTAINED_FORMAT)
    }
}

impl<'de> Deserialize<'de> for ContainedFormat {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value == CONTAINED_FORMAT {
            Ok(Self)
        } else {
            Err(de::Error::custom(format!("expected {CONTAINED_FORMAT}")))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconcileDoc {
    encoding: Canon2Tag,
    errors: Vec<String>,
    format: ReconcileFormat,
    since: i64,
    timed_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainedDoc {
    cause: String,
    encoding: Canon2Tag,
    format: ContainedFormat,
    since: i64,
}

impl<A: Adapter> Pep<A> {
    /// Return the reconcile deadline in seconds and whether it was defaulted because the floor omitted it.
    pub fn reconcile_deadline(&self) -> (i64, bool) {
        let held_floor = if self.installed.record_lost {
            None
        } else {
            self.installed.held(SetKind::Floor)
        };
        effective_reconcile(held_floor)
    }

    pub(super) fn reconcile_deadline_entry(&self) -> Option<state_record::ReconcileDeadlineEntry> {
        if !matches!(self.adapter.kind(), TargetKind::Host | TargetKind::Agent | TargetKind::Xdp) {
            return None;
        }
        if self.installed.record.is_none() && !self.installed.record_lost {
            return None;
        }
        let (seconds, defaulted) = self.reconcile_deadline();
        Some(state_record::ReconcileDeadlineEntry {
            seconds: u64::try_from(seconds).unwrap_or(DEFAULT_RECONCILE_SECONDS as u64),
            defaulted,
        })
    }

    /// The durable deadline and the contained document. C16: only a commit makes a release active in `contained`,
    /// and it removes the contained document just after it writes the active record, so a start that finds both
    /// finishes that commit's way out rather than report status 4 over a release that decides.
    pub(super) fn load_reconcile_state(&mut self) -> Result<(), PepError> {
        if self.store.exists("reconcile.json") {
            if let Ok(doc) = self.store.read::<ReconcileDoc>("reconcile.json") {
                if (0..=MAX_SEQ).contains(&doc.since) {
                    self.reconcile_since = Some(doc.since);
                    self.reconcile_timed_out = doc.timed_out;
                    let keep_from = doc.errors.len().saturating_sub(MAX_ERRORS);
                    self.reconcile_errors = doc.errors[keep_from..].to_vec();
                }
            }
        }
        if self.store.exists("contained.json") {
            self.contained = true;
        }
        if self.contained && self.active.is_some() {
            self.store.remove("contained.json")?;
            self.contained = false;
        }
        Ok(())
    }

    pub(super) fn reset_reconcile_on_provision(&mut self) {
        self.reconcile_since = None;
        self.reconcile_timed_out = false;
        self.reconcile_errors.clear();
        self.contained = false;
    }

    pub(super) fn start_fallback_cause(&self) -> &'static str {
        if self.locked {
            FLOOR_LOST
        } else if self.contained {
            reconcile_timeout_cause()
        } else {
            FALLBACK
        }
    }

    pub(super) fn recover_timed_out_reconcile(
        &mut self,
        running: Option<Release>,
        withdrawn: bool,
    ) -> Result<(), PepError> {
        self.reconciling = Some(Reconciling {
            owed: Owed::Lapsed(reconcile_timeout_cause().to_string()),
            running,
            withdrawn,
            running_fell: None,
        });
        self.handle_reconcile_timeout()?;
        Ok(())
    }

    pub(super) fn record_reconcile_error(&mut self, message: &str) {
        if !message.is_empty() && self.reconcile_errors.last().map(String::as_str) != Some(message) {
            self.reconcile_errors.push(message.to_string());
            if self.reconcile_errors.len() > MAX_ERRORS {
                let keep_from = self.reconcile_errors.len() - MAX_ERRORS;
                self.reconcile_errors.drain(..keep_from);
            }
        }
    }

    pub(super) fn save_reconcile(&self) -> Result<(), PepError> {
        if let Some(since) = self.reconcile_since.filter(|_| self.provisioned) {
            self.store.write(
                "reconcile.json",
                &ReconcileDoc {
                    encoding: Canon2Tag,
                    errors: self.reconcile_errors.clone(),
                    format: ReconcileFormat,
                    since,
                    timed_out: self.reconcile_timed_out,
                },
            )?;
        }
        Ok(())
    }

    pub(super) fn clear_reconcile(&mut self) -> Result<(), PepError> {
        self.reconcile_since = None;
        self.reconcile_timed_out = false;
        self.reconcile_errors.clear();
        self.store.remove("reconcile.json")?;
        Ok(())
    }

    pub(super) fn deadline_reached(&self) -> bool {
        let Some(since) = self.reconcile_since else { return false };
        if self.reconcile_timed_out {
            return true;
        }
        let (deadline_seconds, _defaulted) = self.reconcile_deadline();
        self.time() - since >= deadline_seconds
    }

    /// C14: a start is a try (C9), and a try past the saved deadline is the timeout. Testing only the flag a
    /// timeout sets would let a PEP that died reconciling and starts after its deadline leave the state by a
    /// runtime step that now works, which moves the deadline to never. A locked PEP stays under Q5 (C13).
    pub(super) fn start_past_deadline(&self) -> bool {
        !self.locked && self.deadline_reached()
    }

    pub(super) fn enter_reconciling(
        &mut self,
        owed: Owed,
        running: Option<Release>,
        error: &str,
    ) -> Result<Vec<u8>, PepError> {
        let stepped_withdrawal = self.locked || self.active.is_none() || !self.trust.is_readable();
        self.reconciling = Some(Reconciling { owed, running, withdrawn: false, running_fell: None });
        if self.reconcile_since.is_none() {
            self.reconcile_since = Some(self.time());
        }
        self.record_reconcile_error(error);
        if !stepped_withdrawal {
            match self.withdraw(&self.withdraw_cause()) {
                Ok(()) => self.note_withdrawn()?,
                Err(withdraw_error) => self.record_reconcile_error(&withdraw_error.to_string()),
            }
        }
        self.save_reconcile()?;
        let withdrawn = self.reconciling.as_ref().is_some_and(|state| state.withdrawn);
        self.audit.append(
            "distribution",
            "reconciling",
            vec![("error", json!(error)), ("withdrawn", json!(withdrawn)), ("result", json!("reconciling"))],
        )?;
        self.run_tests(true)?;
        self.make_record("reconciling", None)
    }

    fn speak_reset_failed(&mut self) -> Option<Vec<u8>> {
        let held_floor = if self.installed.record_lost {
            None
        } else {
            self.installed.held(SetKind::Floor).cloned()
        };
        let first_rule = held_floor
            .as_ref()
            .and_then(|set| set.envelopes.values().next())
            .and_then(install::install_meta)
            .and_then(|meta| meta.purpose.as_ref())
            .and_then(|map| map.keys().next())
            .cloned()
            .unwrap_or_else(|| "floor".to_string());
        let purpose = held_floor.as_ref().and_then(|set| set.purpose(&first_rule)).map(str::to_string);
        let before = self.outbox.len();
        let _ = self.record_floor_unable_with_force(&first_rule, floors::UNABLE_RUNTIME_MISMATCH, purpose.as_deref(), true);
        (self.outbox.len() > before).then(|| self.outbox.last().cloned()).flatten()
    }

    fn enter_contained(&mut self) -> Result<Vec<u8>, PepError> {
        let timeout_cause = reconcile_timeout_cause();
        let previous_reconciling = self.reconciling.take();
        let errors = self.reconcile_errors.clone();
        self.store.write(
            "contained.json",
            &ContainedDoc {
                cause: timeout_cause.to_string(),
                encoding: Canon2Tag,
                format: ContainedFormat,
                since: self.time(),
            },
        )?;
        self.contained = true;
        let event = self.owed_event(&Owed::Lapsed(timeout_cause.to_string()));
        let record = match self.make_record(event, Some(timeout_cause)) {
            Ok(record) => record,
            Err(error) => {
                self.reconciling = previous_reconciling;
                self.contained = false;
                return Err(error);
            }
        };
        self.audit.append(
            "distribution",
            "contained",
            vec![("cause", json!(timeout_cause)), ("errors", json!(errors)), ("result", json!("contained"))],
        )?;
        self.cleanup()?;
        Ok(record)
    }

    pub(super) fn handle_reconcile_timeout(&mut self) -> Result<Option<Vec<u8>>, PepError> {
        if self.reconciling.is_none() {
            return Ok(None);
        }
        let timeout_cause = reconcile_timeout_cause();
        if !self.reconcile_timed_out {
            let (deadline_seconds, _defaulted) = self.reconcile_deadline();
            let elapsed = self.reconcile_since.map_or(deadline_seconds, |since| self.time() - since);
            self.reconcile_timed_out = true;
            self.save_reconcile()?;
            self.audit.append(
                "distribution",
                "reconcile-timeout",
                vec![
                    ("cause", json!(timeout_cause)),
                    ("deadline", json!(deadline_seconds)),
                    ("elapsed", json!(elapsed)),
                    ("errors", json!(self.reconcile_errors)),
                    ("result", json!("reconcile-timeout")),
                ],
            )?;
            if self.active.is_some() {
                self.held_falls(timeout_cause, true)?;
            } else {
                if let Some(state) = self.reconciling.as_mut() {
                    state.owed = Owed::Lapsed(timeout_cause.to_string());
                }
                if let Ok(mut intent) = self.store.read::<PendingDoc>("pending.json") {
                    intent.cause = Some(timeout_cause.to_string());
                    let _ = self.store.write("pending.json", &intent);
                }
            }
        }
        let fallback_release = self
            .installed
            .held(SetKind::Fallback)
            .filter(|_| self.fallback_may_decide())
            .map(|set| self.release_of_set(set));
        let held_floor = if self.installed.record_lost {
            None
        } else {
            self.installed.held(SetKind::Floor).cloned()
        };
        if let Err(reset_error) = self.adapter.reset(fallback_release.as_ref(), timeout_cause, held_floor.as_ref()) {
            self.record_reconcile_error(&reset_error.to_string());
            self.save_reconcile()?;
            return Ok(self.speak_reset_failed());
        }
        self.enter_contained().map(Some)
    }

    pub(super) fn try_runtime(&mut self) -> Result<Option<Vec<u8>>, PepError> {
        if !self.locked && self.deadline_reached() {
            return self.handle_reconcile_timeout();
        }
        self.run_tests(true)?;
        let Some(state) = self.reconciling.clone() else { return Ok(None) };
        if !state.withdrawn {
            if let Err(withdraw_error) = self.withdraw(&self.withdraw_cause()) {
                self.record_reconcile_error(&withdraw_error.to_string());
                self.save_reconcile()?;
                return Ok(None);
            }
            self.note_withdrawn()?;
        }
        if let (None, Some(held)) = (self.own_refusal(), self.active.clone()) {
            self.note_running(&held)?;
            if let Err(activate_error) = self.adapter.activate(&held) {
                self.record_reconcile_error(&activate_error.to_string());
                if let Err(withdraw_error) = self.withdraw(&self.withdraw_cause()) {
                    self.record_reconcile_error(&withdraw_error.to_string());
                } else {
                    self.note_withdrawn()?;
                }
                self.save_reconcile()?;
                return Ok(None);
            }
        }
        self.leave().map(Some)
    }

    pub(super) fn end_if_switched(&mut self) -> Result<Option<Vec<u8>>, PepError> {
        match &self.reconciling {
            Some(state) if state.withdrawn && !self.locked && self.active.is_none() && !self.reconcile_timed_out => {
                self.leave().map(Some)
            }
            _ => Ok(None),
        }
    }

    pub(super) fn leave(&mut self) -> Result<Vec<u8>, PepError> {
        let state = self.reconciling.take().expect("only a reconciling PEP leaves the state");
        let event = self.owed_event(&state.owed);
        let record = match self.make_record_about(event, state.owed.cause(), state.owed.subject()) {
            Ok(record) => record,
            Err(error) => {
                self.reconciling = Some(state);
                return Err(error);
            }
        };
        self.audit.append("distribution", "reconciled", vec![("result", json!("reconciled"))])?;
        if !self.locked {
            self.fault(PepStep::Cleanup)?;
            self.cleanup()?;
        }
        Ok(record)
    }
}
