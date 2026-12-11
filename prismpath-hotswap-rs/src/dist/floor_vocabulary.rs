// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What both floors of this crate say, the one model `prismpath/distribution/floor_ask.py` and
//! `floor_vocabulary.py` hold in Python: the outcomes and the reasons a matched rule cannot answer, and the answer of
//! one set to one request. The table floor (`floor`, the host kind) and the core floor (`agent::floor`, the agent
//! kind) each build an `Answer` from the image form they read, and everything after that, the rate book, the receipt
//! and the notice, reads the one shape.

use serde_json::{json, Value};

pub const FLOOR_ALLOWED: &str = "dist:floor-allowed";
pub const FLOOR_RATE: &str = "dist:floor-rate";
pub const FLOOR_BROAD: &str = "dist:floor-broad";
/// Matched action floor rule that cannot answer because of staleness, spent rate, save error, or runtime mismatch.
pub const FLOOR_UNABLE: &str = "dist:floor-unable";
pub const ALLOW: &str = "allow";
pub const ESCALATE: &str = "escalate";
pub const REFUSE: &str = "refuse";
pub const UNABLE_INDEPENDENT_STALE: &str = "independent_field_stale";
pub const UNABLE_RATE_SPENT: &str = "rate_spent";
pub const UNABLE_SAVE_FAILED: &str = "save_failed";
pub const UNABLE_ZONE_UNKNOWN: &str = "zone_reach_unknown";
pub const UNABLE_RUNTIME_MISMATCH: &str = "runtime_floor_mismatch";

/// What one set answers one request: `allow`, `escalate` or `refuse`, or None when it cannot read it (silent), with
/// the cause, the rule that answered (the count key of the rate book), the zone a floor rule overrode (AF1) and the
/// unable reason when a matched floor rule could not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub outcome: Option<&'static str>,
    pub cause: Option<String>,
    pub rule: Option<String>,
    pub zone: Option<String>,
    pub unable_reason: Option<&'static str>,
}

impl Answer {
    pub const SILENT: Answer = Answer { outcome: None, cause: None, rule: None, zone: None, unable_reason: None };

    /// An answer with an outcome, the cause and the rule that gave it, and no zone.
    pub fn decided(outcome: &'static str, cause: Option<String>, rule: Option<String>) -> Answer {
        Answer { outcome: Some(outcome), cause, rule, zone: None, unable_reason: None }
    }

    /// No outcome, and the rule that matched could not answer for this reason.
    pub fn unable(cause: Option<String>, rule: Option<String>, reason: &'static str) -> Answer {
        Answer { outcome: None, cause, rule, zone: None, unable_reason: Some(reason) }
    }

    pub fn allows(&self) -> bool {
        self.outcome == Some(ALLOW)
    }

    /// `Answer.document`: what a receipt holds of it as the `would` of another answer.
    pub fn document(&self, policy_sha256: Option<&str>) -> Value {
        match self.outcome {
            None => json!({"outcome": "none"}),
            Some(outcome) => json!({"cause": self.cause, "outcome": outcome, "policy_sha256": policy_sha256}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_answer_documents_as_none_and_a_decided_one_names_its_cause() {
        assert_eq!(Answer::SILENT.document(Some("abc")), json!({"outcome": "none"}));
        let answer = Answer::decided(REFUSE, Some(FLOOR_RATE.to_string()), None);
        assert_eq!(answer.document(Some("abc")), json!({"cause": FLOOR_RATE, "outcome": "refuse", "policy_sha256": "abc"}));
        assert!(!answer.allows());
        assert!(Answer::decided(ALLOW, None, None).allows());
    }
}
