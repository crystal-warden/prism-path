// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The egress proxy's decision, read from the signed policy: the twin of `PolicyGate` in
//! `prismpath/agent/egress_policy.py`, for a proxy with no agent home (no action floor and no stream to follow).
//!
//! For each CONNECT the gate splits the target as written into a host and a port (a port that is not plain digits is 0),
//! reads it into a `connect` reading with the classifier, decides the reading with the core image under the policy, appends
//! the reading and the verdict as the next receipt of the run with the SHA-256 of the sandbox profile and of the allowed
//! host list on the journal line, and answers (allowed, reason). Only a decision of `allow` that the profile's `net` also
//! covers passes, and an escalation is a refusal, since nobody is at the proxy to answer it. Fail closed: if the receipt
//! cannot be written, or anything else fails, the connection is refused and no tunnel opens.

use crate::agent_policy::{agent_store, AgentPolicy};
use crate::governor::{ExtrasOf, Governor, OpenJournal};
use crate::run_extras::Extras;
use crate::sandbox::profile::Profile;
use prismpath_rs::canon2;
use prismpath_rs::reading::classify::classify;
use prismpath_rs::reading::disk::{DiskConfig, DiskReader};
use prismpath_rs::reading::zone::ZoneSource;
use prismpath_rs::reading::Config;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;

/// `PROXY_CLASSES`: the `net_dest` classes each state of a profile's `net` can reach.
fn proxy_classes(net: &str) -> &'static [&'static str] {
    match net {
        "proxy_model" => &["model_api"],
        "proxy_allow" => &["model_api", "allowed_host"],
        _ => &[],
    }
}

/// `split_authority`: (host, port) of a CONNECT target as written. No colon, or a port that is not 1 to 9 ASCII digits,
/// is port 0.
pub fn split_authority(authority: &str) -> (String, i64) {
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.len() <= 9 && port.bytes().all(|byte| byte.is_ascii_digit()) => (host.to_string(), port.parse().unwrap_or(0)),
        _ => (authority.to_string(), 0),
    }
}

/// `hosts_digest`: the digest of the allowed host list, lower case, sorted, without repeats, as canon/2 bytes.
pub fn hosts_digest(allowed_hosts: &[String]) -> String {
    let mut hosts: Vec<String> = allowed_hosts.iter().map(|host| host.to_lowercase()).collect();
    hosts.sort();
    hosts.dedup();
    let bytes = canon2::write_json(&json!(hosts)).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

/// What a gate is made from.
pub struct GateSetup<'a> {
    pub image: &'a [u8],
    pub runs: &'a Path,
    pub session: &'a str,
    pub workspace: &'a Path,
    pub user_home: &'a str,
    pub profile: &'a Profile,
    pub allowed_hosts: &'a [String],
    /// The name the receipts carry as their decider.
    pub decider: &'a str,
}

pub struct PolicyGate {
    /// Behind a lock so connections on several threads can share the gate, one decision and receipt at a time.
    governor: Mutex<Governor>,
    workspace: Vec<u8>,
    user_home: Vec<u8>,
    allowed_hosts: Vec<String>,
    net: String,
    profile_sha256: String,
    hosts_sha256: String,
}

impl PolicyGate {
    /// A gate whose run opens at the first receipt, so a proxy with no connection leaves no run behind.
    pub fn new(setup: GateSetup) -> Result<PolicyGate, String> {
        let policy = AgentPolicy::new(setup.image).map_err(|error| error.to_string())?;
        let image = policy.image().to_vec();
        let (runs, session, decider) = (setup.runs.to_path_buf(), setup.session.to_string(), setup.decider.to_string());
        let open: OpenJournal = Box::new(move || {
            let run = agent_store(&runs).open(&session, &image)?.with_decider(&decider);
            Ok(Box::new(run))
        });
        Ok(PolicyGate {
            governor: Mutex::new(Governor::lazy(Box::new(policy), open)),
            workspace: setup.workspace.to_string_lossy().into_owned().into_bytes(),
            user_home: setup.user_home.as_bytes().to_vec(),
            allowed_hosts: setup.allowed_hosts.to_vec(),
            net: setup.profile.net.clone(),
            profile_sha256: setup.profile.hash().map_err(|error| error.to_string())?,
            hosts_sha256: hosts_digest(setup.allowed_hosts),
        })
    }

    /// The `connect` reading of a target as written.
    fn reading(&self, authority: &str) -> Value {
        let (host, port) = split_authority(authority);
        let call = json!({"tool": "connect", "args": {"host": host, "port": port}});
        let config = DiskConfig::for_workspace(&self.workspace, &self.user_home, None, &[]);
        let mut reader = DiskReader::new(config, ZoneSource::NoneDeclared);
        let classifier = Config { allowed_remotes: Vec::new(), allowed_hosts: self.allowed_hosts.clone(), zones: reader.zones() };
        classify(&call, &classifier, &mut reader).to_value()
    }

    /// `__call__`: whether the connection may open, and the short reason that is logged and sent.
    pub fn check(&self, authority: &str) -> (bool, String) {
        let reading = self.reading(authority);
        let extras = Extras { sandbox_profile: Some(self.profile_sha256.clone()), hosts_sha256: Some(self.hosts_sha256.clone()), ..Extras::default() };
        let Ok(governor) = self.governor.lock() else {
            return (false, "receipt-error".to_string());
        };
        let outcome = governor.decide(&reading, ExtrasOf::Fixed(Box::new(extras)), None, "reading");
        if outcome.failure.is_some() {
            return (false, "receipt-error".to_string());
        }
        let Some(decision) = outcome.decision else {
            return (false, "receipt-error".to_string());
        };
        if decision.kind == "allow" {
            let class = reading.get("net_dest").and_then(Value::as_str).unwrap_or("");
            return if proxy_classes(&self.net).contains(&class) { (true, "policy-allow".to_string()) } else { (false, "profile-net".to_string()) };
        }
        let code = decision.cause_code.map_or("uncoded".to_string(), |code| code.to_string());
        (false, format!("{}-{code}", if decision.kind == "refuse" { "refused" } else { "escalated" }))
    }
}
