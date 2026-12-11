// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The reading of one request and its decision under the core image (`prismpath/gateway/proxy.py`, `Gateway.decide`
//! and `Broker`, and `prismpath/reading/http_request.py`).
//!
//! A request becomes the finite reading of the HTTP reading (method, path, body size, content type and query
//! classes, the grant, and the workload and the agent when the policy reads them). The core image `Policy` decides the
//! reading's canonical bytes, and the governor writes the receipt before anything else happens to the request.

use super::agents::{Agents, Bound, Check, Nonces};
use super::grants::{GrantRecord, Verifier};
use super::identity::Identity;
use super::kind;
use super::secret_store::SecretStore;
use crate::core_image::{DecisionKind, Policy, Verdict};
use crate::governor::{Decision, GovernorPolicy, PolicyFailure};
use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::reading::http::{self, Routes};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

/// The core image behind the governor's port: the gateway's policy under the gateway's reading domain.
pub struct CorePolicy(pub Arc<Policy>);

fn failure(kind: &str, message: impl Into<String>) -> PolicyFailure {
    PolicyFailure { kind: kind.to_string(), message: message.into() }
}

/// The verdict as the receipt writer reads it (`kernel.decision.Decision.verdict`): a route names its target, a refusal
/// its cause and code and the field and reason where it has them. The out of domain refusal has a cause and a detail
/// and no code, as Python's does.
pub fn verdict_value(verdict: &Verdict) -> Value {
    match verdict {
        Verdict::Route { target } => json!({"verdict": "route", "target": target}),
        Verdict::Refuse(refusal) => {
            let mut out = Map::new();
            out.insert("verdict".into(), json!("refuse"));
            out.insert("cause".into(), json!(refusal.cause));
            if let Some(detail) = &refusal.detail {
                out.insert("detail".into(), json!(detail));
            } else if let Some(code) = refusal.code {
                out.insert("code".into(), json!(code));
            }
            if let Some(field) = &refusal.field {
                out.insert("field".into(), json!(field));
            }
            if let Some(reason) = &refusal.reason {
                out.insert("reason".into(), json!(reason));
            }
            Value::Object(out)
        }
    }
}

impl GovernorPolicy for CorePolicy {
    fn reading_bytes(&self, reading: &Value) -> Result<Vec<u8>, PolicyFailure> {
        let object = reading.as_object().ok_or_else(|| failure("TypeError", "a reading is an object"))?;
        let mut pairs: Vec<(String, Doc)> = Vec::new();
        for (name, value) in object {
            pairs.push((name.clone(), canon2::from_json(value).map_err(|error| failure("Canon2Error", error.to_string()))?));
        }
        self.0.reading_bytes(&pairs).map_err(|message| failure("Canon2Error", message))
    }

    fn decide(&self, reading: &[u8]) -> Result<Decision, PolicyFailure> {
        let decision = self.0.decide(reading);
        let kind = match decision.kind {
            DecisionKind::Allow => "allow",
            DecisionKind::Refuse => "refuse",
            DecisionKind::Escalate => "escalate",
        };
        Ok(Decision { kind: kind.to_string(), cause: decision.cause, cause_code: decision.cause_code, verdict: verdict_value(&decision.verdict) })
    }
}

// ------------------------------------------------------------------ the state one request is decided under

/// What one decision is made under: the route table, the grant verifier and the workload and agent readers, each None
/// under a policy that does not read its field.
pub struct State {
    pub routes: Routes,
    pub grants: Verifier,
    pub identity: Option<Identity>,
    pub agents: Option<Agents>,
}

/// Where the state of the next request comes from. A home that holds its own policy answers one state for ever. A home
/// that follows a stream answers the committed release, read again when its files change, or the reason it no longer
/// decides.
pub trait StateSource: Send + Sync {
    fn current(&self) -> Result<Arc<State>, String>;
}

/// The state of a home that holds its own policy.
pub struct FixedState(pub Arc<State>);

impl StateSource for FixedState {
    fn current(&self) -> Result<Arc<State>, String> {
        Ok(self.0.clone())
    }
}

// ------------------------------------------------------------------ the reading

/// A request as the gateway holds it, for the reading.
pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    /// Header values by lower case name.
    pub headers: &'a BTreeMap<String, Vec<String>>,
    /// The length of the body the proxy holds, or None when it could not take it whole.
    pub body_length: Option<u64>,
    pub body: &'a [u8],
    pub peer: Option<&'a str>,
}

/// The reading of a request that cannot be read, for a policy with these fields.
pub fn unreadable(fields: &[String]) -> Value {
    let mut out = json!({"http_reading_version": kind::READING_VERSION, "method_class": "unknown", "path_class": "unknown", "body_class": "unknown", "content_class": "unknown", "query": "unknown", "grant": "invalid"});
    for name in kind::OPTIONAL_FIELDS {
        if fields.iter().any(|held| held == name) {
            out[name] = json!("invalid");
        }
    }
    out
}

fn values_of<'a>(headers: &'a BTreeMap<String, Vec<String>>, name: &str) -> Vec<&'a str> {
    headers.get(name).map(|values| values.iter().map(String::as_str).collect()).unwrap_or_default()
}

/// What reading a request gave: the reading, the grant record its journal line keeps, and the agent check.
pub struct Read {
    pub reading: Value,
    pub grant: Option<GrantRecord>,
    pub check: Option<Check>,
}

/// Read a request under `state`. An error is a request that cannot be read, which the caller reads as `unreadable`.
pub fn read_request(state: &State, nonces: Option<&Nonces>, request: &Request) -> Result<Read, String> {
    let workload = match &state.identity {
        Some(identity) => Some(identity.read(&values_of(request.headers, identity.header()), request.peer).map_err(|error| error.to_string())?),
        None => None,
    };
    let check = match (&state.agents, nonces) {
        (Some(agents), Some(nonces)) => {
            Some(agents.read(&values_of(request.headers, &super::agents::HEADER.to_ascii_lowercase()), request.method, request.target, request.body, nonces))
        }
        (Some(_), None) => return Err("an agent reader without nonces".into()),
        _ => None,
    };
    let headers = Value::Object(request.headers.iter().map(|(name, values)| (name.clone(), json!(values))).collect());
    let mut reading = http::read(
        &json!(request.method),
        &json!(request.target),
        &headers,
        &state.routes,
        request.body_length,
        workload.as_deref(),
        check.as_ref().map(|held| held.agent.as_str()),
    );
    let path_class = reading["path_class"].as_str().unwrap_or("unknown").to_string();
    let method_class = reading["method_class"].as_str().unwrap_or("unknown").to_string();
    let (grant, record) = state.grants.read(&values_of(request.headers, "x-prismpath-grant"), &path_class, &method_class);
    reading["grant"] = json!(grant);
    Ok(Read { reading, grant: record, check })
}

// ------------------------------------------------------------------ the broker (section 13.3)

/// Why a request the policy allowed is still refused for want of a secret.
pub fn withheld_text(refused: &str) -> &'static str {
    match refused {
        "not-bound" => "its route class needs a secret and the agent's roles bind none there",
        "store-unreadable" => "its route class needs a secret and the gateway's secret store cannot be read",
        _ => "its route class needs a secret the gateway's secret store does not hold",
    }
}

#[derive(Default)]
struct Attached {
    values: BTreeMap<String, String>,
    refused: Option<&'static str>,
}

/// The secrets one request is given if the policy allows it. `record` is the receipt's broker record of a decision, and
/// it reads the store only when the decision is allow, so a refused request never touches it. `values` holds what an
/// allowed request attaches, header to secret.
pub struct Broker {
    store: Option<Arc<SecretStore>>,
    check: Option<Check>,
    route_class: String,
    bound: Vec<Bound>,
    needs: bool,
    pub headers: BTreeSet<String>,
    attached: Mutex<Attached>,
}

impl Broker {
    pub fn new(store: Option<Arc<SecretStore>>, check: Option<Check>, route_class: &str, bound: Vec<Bound>, needs: bool, headers: BTreeSet<String>) -> Broker {
        Broker { store, check, route_class: route_class.to_string(), bound, needs, headers, attached: Mutex::new(Attached::default()) }
    }

    /// What the gateway attaches to a request of `check` on `route_class` if the policy allows it.
    pub fn for_request(agents: Option<&Agents>, store: Option<Arc<SecretStore>>, check: Option<Check>, route_class: &str) -> Broker {
        let Some(agents) = agents else { return Broker::new(None, check, route_class, Vec::new(), false, BTreeSet::new()) };
        let roles = match &check {
            Some(held) if held.why == "ok" => agents.binding.roles(&held.agent),
            _ => BTreeSet::new(),
        };
        let binding = &agents.binding;
        Broker::new(store, check, route_class, binding.plan(&roles, route_class), binding.needs(route_class), binding.headers().into_iter().map(str::to_string).collect())
    }

    fn attach(&self, attached: &mut Attached) -> Option<&'static str> {
        if self.needs && self.bound.is_empty() {
            return Some("not-bound");
        }
        if self.bound.is_empty() {
            return None;
        }
        let Some(store) = self.store.as_ref().filter(|store| store.failure().is_none()) else { return Some("store-unreadable") };
        let mut values = BTreeMap::new();
        for one in &self.bound {
            match store.value(&one.secret) {
                Some(value) => {
                    values.insert(one.header.clone(), value);
                }
                None => return Some("secret-absent"),
            }
        }
        attached.values = values;
        None
    }

    /// The receipt's broker record of a decision, and what the request is given.
    pub fn record(&self, decision: &Decision) -> Value {
        let mut attached = self.attached.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *attached = Attached { values: BTreeMap::new(), refused: Some("policy") };
        if decision.kind == "allow" {
            let refused = self.attach(&mut attached);
            attached.refused = refused;
        }
        let (agent, why) = self.check.as_ref().map_or(("invalid", "malformed"), |check| (check.agent.as_str(), check.why));
        let rows: Vec<Value> = self.bound.iter().map(|one| json!({"header": one.header, "role": one.role, "secret": one.secret})).collect();
        let mut out = json!({"agent": agent, "attached": !attached.values.is_empty(), "bound": rows, "check": why, "route_class": self.route_class});
        if let Some(refused) = attached.refused {
            out["refused"] = json!(refused);
        }
        if let Some(key) = self.check.as_ref().and_then(|check| check.key.as_ref()) {
            out["key"] = json!(key);
        }
        if let Some(attestation) = self.check.as_ref().and_then(|check| check.attestation.as_ref()) {
            out["attestation"] = json!(attestation);
        }
        out
    }

    /// What an allowed request attaches, header to secret, as the last `record` left it.
    pub fn values(&self) -> BTreeMap<String, String> {
        self.attached.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).values.clone()
    }

    /// Why an allowed request went without its secrets, as the last `record` left it.
    pub fn refused(&self) -> Option<&'static str> {
        self.attached.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).refused
    }
}
