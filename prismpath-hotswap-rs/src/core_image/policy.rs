// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A signed core policy image and the one decision on each reading, for any target kind
//! (`prismpath.kernel.decision.Policy`).
//!
//! `Policy::new(image, domain)` loads a `prismpath.core/1` image in its canonical canon/2 bytes the way the core
//! reads it:
//!
//!   * the image is checked by the port of the Lean oracle's `loadPolicy` (`core_policy`), which must accept it;
//!   * it is rendered to its canonical flow text (`core_render`) and parsed by the kernel;
//!   * every rule's target must name something the harness knows (`target_decision`), and every value a rule names
//!     must be inside the reading domain (`domain`), or the image is `policy:out-of-domain`.
//!
//! A reading is decided by the core's own path (`reading_verdict`), so a refusal of the core is a refusal too and
//! the policy fails closed by the core's own semantics. The domain is an argument, so a target kind of any name
//! calls the same API with the domain it registers.

use crate::core_image::core_policy::{self, Refused};
use crate::core_image::core_render;
use crate::core_image::decision::{decision_of, reading_verdict, target_decision, Decision, DecisionKind, Verdict};
use crate::core_image::domain::{outside_domain, reading_outside_domain, ReadingDomain};
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::field_definitions::system_boundary;
use prismpath_rs::{causes, first_deterministic, parse, Graph, Value};
use std::collections::HashMap;

/// Why an image is no policy of a target kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The core refuses the image (`prismpath.kernel.core_policy.load_policy`).
    Refused(Refused),
    /// The image has no faithful rendering (`core_render.Unrenderable`).
    Unrenderable,
    /// The rendered flow does not parse, or the image reads as no document.
    Unreadable(String),
    /// A rule names a target the harness does not know.
    UnknownTarget(String),
    /// A rule names a value outside the reading domain, cause `policy:out-of-domain`.
    OutsideDomain(String),
}

impl PolicyError {
    /// The registered cause the trust path gives the failure (`distribution.kinds.check_policy_core`): the core's
    /// own for an image it refuses, `policy:out-of-domain`, and `policy:unreadable` for the rest.
    pub fn cause(&self) -> &'static str {
        match self {
            PolicyError::Refused(refused) => refused.cause,
            PolicyError::OutsideDomain(_) => "policy:out-of-domain",
            PolicyError::Unrenderable | PolicyError::Unreadable(_) | PolicyError::UnknownTarget(_) => "policy:unreadable",
        }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Refused(refused) => write!(formatter, "the core refuses the policy: {}", refused.cause),
            PolicyError::Unrenderable => formatter.write_str("the policy has no rendering"),
            PolicyError::Unreadable(why) => write!(formatter, "the policy does not read: {why}"),
            PolicyError::UnknownTarget(target) => write!(formatter, "the policy names a target the harness does not know: {target}"),
            PolicyError::OutsideDomain(why) => write!(formatter, "policy:out-of-domain: {why}"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// A policy image loaded under one reading domain.
#[derive(Debug)]
pub struct Policy {
    pub image: Vec<u8>,
    pub domain: ReadingDomain,
    pub doc: Doc,
    pub flow: String,
    pub graph: Graph,
    /// The policy's field names, sorted.
    pub fields: Vec<String>,
    /// The policy opts in to the fields the domain gives defaults for (the agent's session history).
    pub stateful: bool,
}

impl Policy {
    pub fn new(image: &[u8], domain: ReadingDomain) -> Result<Policy, PolicyError> {
        let image = image.strip_suffix(b"\n").unwrap_or(image); // the one line feed a file may end with
        if let Some(refused) = core_policy::load_policy(image) {
            return Err(PolicyError::Refused(refused));
        }
        let doc = canon2::read(image).map_err(|error| PolicyError::Unreadable(error.rule().to_string()))?;
        let flow = core_render::render(&doc).map_err(|_unrenderable| PolicyError::Unrenderable)?;
        let graph = parse(&flow);
        if let Some(reason) = graph.refusal() {
            return Err(PolicyError::Unreadable(reason.to_string()));
        }
        let Some(Doc::Obj(declared)) = crate::core_image::document::member(&doc, "fields") else {
            return Err(PolicyError::Unreadable("no fields".to_string()));
        };
        let mut fields: Vec<String> = declared.iter().map(|(name, _)| name.clone()).collect();
        fields.sort();
        let stateful = declared.iter().any(|(name, _)| domain.defaults.contains_key(name));
        if let Some(Doc::Arr(rules)) = crate::core_image::document::member(&doc, "rules") {
            for rule in rules {
                let target = crate::core_image::document::str_of(rule, "target").map_err(PolicyError::Unreadable)?;
                if target_decision(target).is_none() {
                    return Err(PolicyError::UnknownTarget(target.to_string()));
                }
            }
        }
        if let Some(outside) = outside_domain(&doc, &domain) {
            return Err(PolicyError::OutsideDomain(outside));
        }
        Ok(Policy { image: image.to_vec(), domain, doc, flow, graph, fields, stateful })
    }

    /// The reading with the fields the domain gives defaults for added at their most restrictive value, when the
    /// policy opts in to them and the reading lacks any: a caller that did not read them cannot make a decision
    /// they would have restricted.
    fn with_defaults(&self, reading: &[(String, Doc)]) -> Vec<(String, Doc)> {
        let lacks = self.domain.defaults.keys().any(|name| !reading.iter().any(|(held, _)| held == name));
        if !self.stateful || !lacks {
            return reading.to_vec();
        }
        let mut merged: Vec<(String, Doc)> = self.domain.defaults.iter().map(|(name, value)| (name.clone(), value.clone())).collect();
        for (name, value) in reading {
            match merged.iter_mut().find(|(held, _)| held == name) {
                Some(slot) => slot.1 = value.clone(),
                None => merged.push((name.clone(), value.clone())),
            }
        }
        merged
    }

    /// A reading's canonical canon/2 bytes: the only spelling the core reads (see `with_defaults`).
    pub fn reading_bytes(&self, reading: &[(String, Doc)]) -> Result<Vec<u8>, String> {
        canon2::write(&Doc::Obj(self.with_defaults(reading))).map_err(|error| error.to_string())
    }

    /// The core's verdict on one reading's bytes, from the core's decision path.
    pub fn verdict(&self, raw: &[u8]) -> Verdict {
        reading_verdict(&self.graph, raw)
    }

    /// The decision on one reading's bytes. A reading with a value outside its field's reading domain is a
    /// resource nobody accounted for, so it is refused with `policy:out-of-domain` before the policy runs
    /// (spec-policy-distribution.md, 9.4).
    pub fn decide(&self, raw: &[u8]) -> Decision {
        let reading = canon2::read(raw).ok(); // a reading that does not read is the core's to refuse
        let declared: &[(String, Doc)] = match crate::core_image::document::member(&self.doc, "fields") {
            Some(Doc::Obj(declared)) => declared,
            _ => &[],
        };
        if let Some(outside) = reading.as_ref().and_then(|reading| reading_outside_domain(declared, reading, &self.domain)) {
            let refusal = crate::core_image::decision::Refusal {
                cause: "policy:out-of-domain".to_string(),
                code: causes::code("policy:out-of-domain").map(i64::from),
                field: None,
                reason: None,
                detail: Some(outside),
            };
            return Decision {
                kind: DecisionKind::Refuse,
                cause: Some(refusal.cause.clone()),
                cause_code: refusal.code,
                verdict: Verdict::Refuse(refusal),
            };
        }
        decision_of(self.verdict(raw))
    }

    /// The kind `decide` gives `reading`, by the core's two steps: the system boundary, then the first
    /// deterministic rule that holds, and the policy check left out, which does not change a verdict. A reading the
    /// domain's default fields are missing from is given them at their most restrictive, as `reading_bytes` does.
    /// The widening comparator walks a whole domain with it.
    pub fn kind_of(&self, reading: &[(String, Doc)]) -> DecisionKind {
        let values: HashMap<String, Value> = self.with_defaults(reading).iter().map(|(name, value)| (name.clone(), value.to_value())).collect();
        if system_boundary(&self.graph, &values).is_some() {
            return DecisionKind::Refuse;
        }
        let edges = self.graph.nodes.get(&self.graph.start).map(|node| node.edges.as_slice()).unwrap_or(&[]);
        match first_deterministic(edges, &values) {
            Some((target, _)) => target_decision(target).map_or(DecisionKind::Refuse, |(kind, _, _)| kind),
            None => DecisionKind::Refuse,
        }
    }
}

/// The cause the trust path gives a `policy.core` body for a target kind's reading domain, or None when the
/// image is that kind's policy (`distribution.kinds.check_policy_core` without the envelope's hash and the
/// install ceiling's scope): the core's own cause for an image it refuses, `policy:out-of-domain` for a value
/// outside the domain, `policy:unreadable` for an image the policy does not take.
pub fn policy_cause(image: &[u8], domain: &ReadingDomain) -> Option<&'static str> {
    Policy::new(image, domain.clone()).err().map(|error| error.cause())
}
