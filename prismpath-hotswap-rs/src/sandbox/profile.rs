// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The sandbox profile a call runs under: what `prismpath/agent/profile.py` calls `Profile`, without the compiler that
//! projects a signed policy image onto one (that is a walk of the reading domain and belongs to the agent part). The
//! canonical bytes and the hash are the same as Python's, so a profile recorded by either runtime names the same call.

use super::SandboxError;
use prismpath_rs::canon2;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const FORMAT: &str = "prismpath.profile/1";
pub const FORMAT_NET: &str = "prismpath.profile/2";
pub const SYSTEM_PREFIX: &str = "/usr";
pub const WORKSPACE: &str = "workspace";
pub const MAX_PROCESSES: u32 = 64;
pub const TIMEOUT_SECONDS: u64 = 30;
/// From the least to the widest, the order `join` takes the widest in.
pub const NET_STATES: [&str; 3] = ["none", "proxy_model", "proxy_allow"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub ro_mounts: Vec<String>,
    pub rw_path: String,
    pub host_write: bool,
    pub network: bool,
    pub max_processes: u32,
    pub timeout_s: u64,
    /// `none`, `proxy_model` or `proxy_allow`: the two proxy states reach only a proxy socket, never the host network.
    pub net: String,
}

impl Default for Profile {
    /// The strictest profile: the system prefix and the workspace, no network.
    fn default() -> Profile {
        Profile {
            ro_mounts: vec![SYSTEM_PREFIX.to_string()],
            rw_path: WORKSPACE.to_string(),
            host_write: false,
            network: false,
            max_processes: MAX_PROCESSES,
            timeout_s: TIMEOUT_SECONDS,
            net: "none".to_string(),
        }
    }
}

impl Profile {
    /// Refuses a profile that cannot exist, as `Profile.__post_init__` does.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !NET_STATES.contains(&self.net.as_str()) {
            return Err(SandboxError::Profile(format!("net must be one of {NET_STATES:?}, not {:?}", self.net)));
        }
        if self.net != "none" && self.network {
            return Err(SandboxError::Profile("a profile with a proxy cannot also share the host network".to_string()));
        }
        Ok(())
    }

    /// The canonical object: `ro_mounts` sorted, and `net` present only when it is not `none`, so every profile with
    /// none keeps the bytes and the hash it always had.
    pub fn to_object(&self) -> Value {
        let mut mounts = self.ro_mounts.clone();
        mounts.sort();
        let mut object = Map::new();
        let format = if self.net != "none" { FORMAT_NET } else { FORMAT };
        object.insert("format".into(), json!(format));
        object.insert("ro_mounts".into(), json!(mounts));
        object.insert("rw_path".into(), json!(self.rw_path));
        object.insert("host_write".into(), json!(self.host_write));
        object.insert("network".into(), json!(self.network));
        object.insert("max_processes".into(), json!(self.max_processes));
        object.insert("timeout_s".into(), json!(self.timeout_s));
        if self.net != "none" {
            object.insert("net".into(), json!(self.net));
        }
        Value::Object(object)
    }

    /// The profile's canon/2 bytes.
    pub fn canonical(&self) -> Result<Vec<u8>, SandboxError> {
        canon2::write_json(&self.to_object()).map_err(|error| SandboxError::Profile(format!("the profile has no canonical form: {error:?}")))
    }

    /// The SHA-256 of the canonical bytes, lowercase hex.
    pub fn hash(&self) -> Result<String, SandboxError> {
        Ok(hex::encode(Sha256::digest(self.canonical()?)))
    }

    /// True when more than the system prefix and the workspace is mounted.
    pub fn host_visible(&self) -> bool {
        self.ro_mounts != [SYSTEM_PREFIX.to_string()]
    }

    /// The profile a canonical object names, as `profile_from_json` reads it: the format must be one of the two and
    /// agree with the presence of `net`. Anything else is a `BadValue`.
    pub fn from_object(object: &Value) -> Result<Profile, SandboxError> {
        let bad = |why: &str| SandboxError::BadValue(why.to_string());
        let map = object.as_object().ok_or_else(|| bad("not a prismpath.profile/1 or /2 object"))?;
        let format = map.get("format").and_then(Value::as_str);
        if format != Some(FORMAT) && format != Some(FORMAT_NET) {
            return Err(bad("not a prismpath.profile/1 or /2 object"));
        }
        if (format == Some(FORMAT_NET)) != map.contains_key("net") {
            return Err(bad("the profile's format and its net field disagree"));
        }
        let text_list = |name: &str| -> Result<Vec<String>, SandboxError> {
            map.get(name).and_then(Value::as_array).ok_or_else(|| bad(&format!("the profile has no {name}")))?.iter().map(|item| item.as_str().map(str::to_string).ok_or_else(|| bad("a mount is not text"))).collect()
        };
        let number = |name: &str| -> Result<u64, SandboxError> { map.get(name).and_then(Value::as_u64).ok_or_else(|| bad(&format!("the profile's {name} is not a count"))) };
        let flag = |name: &str| -> Result<bool, SandboxError> { map.get(name).map(truthy).ok_or_else(|| bad(&format!("the profile has no {name}"))) };
        let profile = Profile {
            ro_mounts: text_list("ro_mounts")?,
            rw_path: map.get("rw_path").and_then(Value::as_str).ok_or_else(|| bad("the profile has no rw_path"))?.to_string(),
            host_write: flag("host_write")?,
            network: flag("network")?,
            max_processes: u32::try_from(number("max_processes")?).map_err(|_| bad("max_processes is too large"))?,
            timeout_s: number("timeout_s")?,
            net: map.get("net").and_then(Value::as_str).unwrap_or("none").to_string(),
        };
        profile.validate()?;
        Ok(profile)
    }

    /// `profile_from_json`: a canonical object as JSON text.
    pub fn from_json(text: &str) -> Result<Profile, SandboxError> {
        let value: Value = serde_json::from_str(text).map_err(|error| SandboxError::BadValue(error.to_string()))?;
        Profile::from_object(&value)
    }
}

/// Python's `bool(value)` for the values a profile flag can hold.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Null => false,
        Value::Number(number) => number.as_f64().is_some_and(|float| float != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(items) => !items.is_empty(),
    }
}

/// The least profile that permits what each of `profiles` permits: the mounts of each, the host mount read write where
/// one has it, the host network where one shares it, and the widest proxy state, which the host network replaces. The
/// limits are the first profile's.
pub fn join(profiles: &[Profile]) -> Result<Profile, SandboxError> {
    let first = profiles.first().ok_or_else(|| SandboxError::Profile("a join of no profiles".to_string()))?;
    let mounts: Vec<String> = if profiles.iter().any(|one| one.ro_mounts.iter().any(|mount| mount == "/")) {
        vec!["/".to_string()]
    } else {
        let mut all: Vec<String> = profiles.iter().flat_map(|one| one.ro_mounts.iter().cloned()).collect();
        all.sort();
        all.dedup();
        all
    };
    let network = profiles.iter().any(|one| one.network);
    let net = if network { "none".to_string() } else { profiles.iter().map(|one| one.net.as_str()).max_by_key(|state| NET_STATES.iter().position(|known| known == state)).unwrap_or("none").to_string() };
    let joined = Profile {
        ro_mounts: mounts,
        rw_path: first.rw_path.clone(),
        host_write: profiles.iter().any(|one| one.host_write),
        network,
        max_processes: first.max_processes,
        timeout_s: first.timeout_s,
        net,
    };
    joined.validate()?;
    Ok(joined)
}
