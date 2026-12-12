// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The one verdict on a reading and the decision a target kind makes of it
//! (`prismpath.kernel.decision`, `prismpath.kernel.core_reference`).
//!
//! A verdict is the core's own answer, the strict canon/2 reader, the system boundary and the first deterministic
//! rule that holds, composed as `prismpath-rs/examples/core_diff.rs` composes them. A rule's target says what a
//! target kind does with the request, and names the cause by its registered code:
//!
//!   allow            the request goes ahead
//!   refuse_<code>    it never does, with that registered cause
//!   escalate_<code>  it never does, it is held for the owner, with that registered cause

use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::field_definitions::system_boundary;
use prismpath_rs::{causes, first_deterministic, Graph, Value};
use std::collections::HashMap;

use crate::core_image::document::text;

/// A refusal of the core: its registered cause and code, and the field and reason where it has them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub cause: String,
    /// None for a cause the registry does not hold.
    pub code: Option<i64>,
    pub field: Option<String>,
    pub reason: Option<String>,
    /// A sentence of a refusal that is not the core's own, the out of domain one.
    pub detail: Option<String>,
}

/// The core's verdict on one reading's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Route { target: String },
    Refuse(Refusal),
}

impl Verdict {
    /// A refusal of the registered cause `cause`, with the field and reason it names.
    pub fn refuse(cause: &str, field: Option<&str>, reason: Option<&str>) -> Verdict {
        Verdict::Refuse(Refusal {
            cause: cause.to_string(),
            code: causes::code(cause).map(i64::from),
            field: field.map(str::to_string),
            reason: reason.map(str::to_string),
            detail: None,
        })
    }

    /// A receipt's decision members, in the order they are written (canon/2 sorts them): a route names its target,
    /// a refusal its registered cause and code and the field and reason where it has them and they are not empty.
    pub fn receipt_members(&self) -> Result<Vec<(&'static str, Doc)>, String> {
        match self {
            Verdict::Route { target } => Ok(vec![("decision", text("route")), ("target", text(target))]),
            Verdict::Refuse(refusal) => {
                let code = refusal.code.ok_or_else(|| format!("{} is not a registered cause", refusal.cause))?;
                let mut out = vec![("decision", text("refuse")), ("cause", text(&refusal.cause)), ("cause_code", Doc::Int(code))];
                if let Some(field) = refusal.field.as_deref().filter(|field| !field.is_empty()) {
                    out.push(("field", text(field)));
                }
                if let Some(reason) = refusal.reason.as_deref().filter(|reason| !reason.is_empty()) {
                    out.push(("reason", text(reason)));
                }
                Ok(out)
            }
        }
    }
}

/// What a target kind does with one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionKind {
    Allow,
    Refuse,
    Escalate,
}

impl DecisionKind {
    pub fn name(self) -> &'static str {
        match self {
            DecisionKind::Allow => "allow",
            DecisionKind::Refuse => "refuse",
            DecisionKind::Escalate => "escalate",
        }
    }
}

/// What the harness does with one call: `allow`, `refuse` or `escalate`, with the registered cause of a refusal or
/// an escalation, and the core's own verdict it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub kind: DecisionKind,
    pub cause: Option<String>,
    pub cause_code: Option<i64>,
    pub verdict: Verdict,
}

impl Decision {
    pub fn runs(&self) -> bool {
        self.kind == DecisionKind::Allow
    }
}

/// (kind, cause, code) a rule's target names, or None when it names nothing the harness knows
/// (`kernel.decision.target_decision`).
pub fn target_decision(target: &str) -> Option<(DecisionKind, Option<&'static str>, Option<i64>)> {
    if target == "allow" {
        return Some((DecisionKind::Allow, None, None));
    }
    let (kind, digits) = match (target.strip_prefix("refuse_"), target.strip_prefix("escalate_")) {
        (Some(digits), _) => (DecisionKind::Refuse, digits),
        (None, Some(digits)) => (DecisionKind::Escalate, digits),
        (None, None) => return None,
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let code: u8 = digits.parse().ok()?;
    let name = causes::name(code)?;
    Some((kind, Some(name), Some(i64::from(code))))
}

/// The cause of a reading the strict reader refuses: its own for a document that is not its canonical spelling,
/// `reading:unreadable` for a reader rule (spec section 3.2).
fn reading_cause(error: canon2::Canon2Error) -> &'static str {
    if error == canon2::Canon2Error::NotCanonical {
        "reading:not-canonical"
    } else {
        "reading:unreadable"
    }
}

/// One reading under a checked policy, composed as `core_diff.rs` composes it.
pub fn reading_verdict(graph: &Graph, bytes: &[u8]) -> Verdict {
    let document = match canon2::read(bytes) {
        Ok(document) => document,
        Err(error) => return Verdict::refuse(reading_cause(error), None, Some(error.rule())),
    };
    let Doc::Obj(members) = document else {
        return Verdict::refuse("reading:not-object", None, None);
    };
    let values: HashMap<String, Value> = members.iter().map(|(key, value)| (key.clone(), value.to_value())).collect();
    if let Some((field, reason)) = system_boundary(graph, &values) {
        return Verdict::refuse("route:contract-violation", Some(&field), Some(reason));
    }
    let edges = graph.nodes.get(&graph.start).map(|node| node.edges.as_slice()).unwrap_or(&[]);
    match first_deterministic(edges, &values) {
        Some((target, _)) => Verdict::Route { target: target.to_string() },
        None => Verdict::refuse("route:no-matching-edge", None, None),
    }
}

/// The decision a verdict comes to, as `Policy.decide` reads it: a route to a target the harness knows is that
/// target's decision, any other verdict a refusal that keeps the core's own cause.
pub fn decision_of(verdict: Verdict) -> Decision {
    match &verdict {
        Verdict::Route { target } => match target_decision(target) {
            Some((kind, cause, code)) => Decision { kind, cause: cause.map(str::to_string), cause_code: code, verdict },
            // a target no rule of a loaded policy can name, since the policy refuses an unknown one when it loads
            None => Decision { kind: DecisionKind::Refuse, cause: None, cause_code: None, verdict },
        },
        Verdict::Refuse(refusal) => {
            Decision { kind: DecisionKind::Refuse, cause: Some(refusal.cause.clone()), cause_code: refusal.code, verdict: verdict.clone() }
        }
    }
}
