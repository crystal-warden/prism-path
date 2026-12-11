// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The core image library behind the run store's two ports: `run_seal::CoreImage`, which a seal and a replay use
//! to render and decide an image, and `governor::GovernorPolicy`, which a governor decides every reading under.
//!
//! The verdicts cross the ports as the oracle's JSON shape, `{"verdict": "route", "target"}` or `{"verdict":
//! "refuse", "cause", "code", "field", "reason"}` (`core_reference.python_decision`), because that is what a
//! receipt is written from. The out of domain refusal of `Policy::decide` carries a `detail` and no `code`, as it
//! does in Python, so a journal refuses to write its receipt as it does there.

use crate::core_image::core_render;
use crate::core_image::decision::Verdict;
use crate::core_image::policy::Policy;
use crate::governor::{Decision, GovernorPolicy, PolicyFailure};
use crate::run_seal::CoreImage;
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::parse;
use serde_json::{json, Map, Value};

/// The verdict as the oracle spells it.
pub fn verdict_json(verdict: &Verdict) -> Value {
    match verdict {
        Verdict::Route { target } => json!({"verdict": "route", "target": target}),
        Verdict::Refuse(refusal) => {
            let mut out = Map::new();
            out.insert("verdict".into(), json!("refuse"));
            out.insert("cause".into(), json!(refusal.cause));
            if let Some(detail) = &refusal.detail {
                out.insert("detail".into(), json!(detail));
                return Value::Object(out);
            }
            out.insert("code".into(), json!(refusal.code));
            for (name, member) in [("field", &refusal.field), ("reason", &refusal.reason)] {
                if let Some(text) = member {
                    out.insert(name.into(), json!(text));
                }
            }
            Value::Object(out)
        }
    }
}

/// The core image code a run is sealed and replayed with: the canonical rendering of an image, and the core's own
/// verdict on one reading, with no reading domain (the oracle knows none).
pub struct CoreImageLibrary;

impl CoreImage for CoreImageLibrary {
    fn flow_of(&self, image: &[u8]) -> Option<String> {
        core_render::flow_of(image)
    }

    fn decide(&self, image: &[u8], reading: &[u8]) -> Result<Value, String> {
        let flow = core_render::flow_of(image).ok_or("the image has no faithful rendering")?;
        let graph = parse(&flow);
        if let Some(reason) = graph.refusal() {
            return Err(format!("the image does not read: {reason}"));
        }
        Ok(verdict_json(&crate::core_image::decision::reading_verdict(&graph, reading)))
    }
}

/// A governor's policy: a `Policy` under its reading domain.
pub struct GovernedPolicy {
    policy: Policy,
}

impl GovernedPolicy {
    pub fn new(policy: Policy) -> GovernedPolicy {
        GovernedPolicy { policy }
    }
}

fn failure(kind: &str, message: impl std::fmt::Display) -> PolicyFailure {
    PolicyFailure { kind: kind.to_string(), message: message.to_string() }
}

impl GovernorPolicy for GovernedPolicy {
    fn reading_bytes(&self, reading: &Value) -> Result<Vec<u8>, PolicyFailure> {
        let document = canon2::from_json(reading).map_err(|error| failure("Canon2Error", error.rule()))?;
        let Doc::Obj(members) = document else { return Err(failure("TypeError", "a reading is an object")) };
        self.policy.reading_bytes(&members).map_err(|message| failure("Canon2Error", message))
    }

    fn decide(&self, reading: &[u8]) -> Result<Decision, PolicyFailure> {
        let decision = self.policy.decide(reading);
        Ok(Decision {
            kind: decision.kind.name().to_string(),
            cause: decision.cause,
            cause_code: decision.cause_code,
            verdict: verdict_json(&decision.verdict),
        })
    }
}
