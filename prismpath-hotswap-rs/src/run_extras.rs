// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What a journal line carries beside its reading and receipt, the Rust twin of `Extras` in
//! `prismpath/ledgers/run_store.py`.
//!
//! Each extra is optional and sits on the line only when given. The receipt is exactly `prismpath.core-receipt/1`
//! and has no such member, so an extra is bound to its line by the journal's own canon/2 check and by the journal
//! hash the seal signs, and it is outside the sealed Merkle root. `valid` is the one check of a whole line's
//! members, and a reader of a journal line calls it after it has read the line.

use serde_json::{json, Map, Value};

/// The format a journal line is written in now, `prismpath.journal-line/1`.
pub const JOURNAL_LINE_FORMAT: &str = "prismpath.journal-line/1";
/// The member that holds it. A line written before journal lines were versioned has none.
pub const FORMAT_MEMBER: &str = "format";
/// The digests of a launcher or server argument that is not part of the signed policy.
pub const BOUND_DIGESTS: [&str; 2] = ["routes_sha256", "hosts_sha256"];
/// The enforcement points that hold an escalated request and name themselves on a line.
pub const HOLDING_ENFORCEMENT_POINTS: [&str; 1] = ["mcp-proxy"];
/// The `agent run` flags that change what a run allows by a value no signature names.
pub const UNCOVERED_FLAGS: [&str; 4] = ["--allow-host", "--local-model", "--max-processes", "--ro"];
const ZONE_CONTRACT_STATES: [&str; 5] = ["holds", "broken", "unchecked", "unbound", "unknown"];
const BROKER_CHECKS: [&str; 9] = ["ok", "none", "malformed", "unknown-key", "revoked", "expired", "stale", "bad-signature", "replay"];
const BROKER_REFUSALS: [&str; 4] = ["policy", "not-bound", "store-unreadable", "secret-absent"];
/// Every key a line may hold beside `i`, `reading` and `receipt`.
pub const EXTRA_KEYS: [&str; 13] = [
    "sandbox", "tool_use_id", "grant", "routes_sha256", "hosts_sha256", "uncovered", "engine_disagreements", "zone_unknown",
    "zone_questions", "zone_contracts", "enforcement_point", "broker", "zone_hold",
];

type ValueCheck = fn(&Value) -> bool;

pub(crate) fn is_hex(text: &str, size: usize) -> bool {
    text.len() == size && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// `re.fullmatch(r"[class]{1,max}")` as Python runs it: the whole text must be the pattern, so a valid body
/// followed by a line feed is not a match. The run directory name and the tool use id both read this way, and the
/// bytes of a directory name show it.
pub fn full_match(text: &str, first: impl Fn(char) -> bool, rest: impl Fn(char) -> bool, max: usize) -> bool {
    let mut chars = text.chars();
    match chars.next() {
        Some(head) if first(head) => {}
        _ => return false,
    }
    let mut count = 1;
    for next in chars {
        count += 1;
        if !rest(next) {
            return false;
        }
    }
    count <= max
}

fn tool_use_id_char(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_' || character == '-'
}

/// Whether `value` is shaped like a Claude Code tool use id: 1 to 128 of letters, digits, `_` and `-`.
pub fn valid_tool_use_id(value: &Value) -> bool {
    value.as_str().is_some_and(|text| full_match(text, tool_use_id_char, tool_use_id_char, 128))
}

fn python_int(value: &Value) -> Option<i64> {
    if value.is_boolean() {
        return None;
    }
    value.as_i64()
}

fn count(value: &Value) -> bool {
    python_int(value).is_some_and(|number| number >= 0)
}

fn name_pattern(text: &str, first: impl Fn(char) -> bool, rest: impl Fn(char) -> bool, max: usize) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(&first) && text.chars().count() <= max && chars.all(rest)
}

fn broker_name(value: &Value) -> bool {
    value.as_str().is_some_and(|text| name_pattern(text, |c| c.is_ascii_lowercase(), |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_', 32))
}

fn broker_header(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        (1..=64).contains(&text.len()) && text.chars().all(|c| "!#$%&'*+.^_`|~-".contains(c) || c.is_ascii_digit() || c.is_ascii_lowercase())
    })
}

fn grant_id(text: &str) -> bool {
    is_hex(text, 32) || is_hex(text, 64)
}

fn object_keys_are(object: &Map<String, Value>, wanted: &[&str]) -> bool {
    object.len() == wanted.len() && wanted.iter().all(|key| object.contains_key(*key))
}

fn valid_engine_disagreements(items: &Value) -> bool {
    let Some(items) = items.as_array().filter(|items| !items.is_empty()) else { return false };
    items.iter().all(|item| {
        let Some(item) = item.as_object().filter(|item| object_keys_are(item, &["engine", "edges"])) else { return false };
        if !item["engine"].as_str().is_some_and(|name| !name.is_empty()) {
            return false;
        }
        let Some(edges) = item["edges"].as_array() else { return false };
        edges.iter().all(|edge| {
            let Some(edge) = edge.as_object().filter(|edge| object_keys_are(edge, &["caller", "call", "file", "line", "col", "target"])) else { return false };
            ["caller", "call", "file", "target"].iter().all(|key| edge[*key].is_string())
                && ["line", "col"].iter().all(|key| python_int(&edge[*key]).is_some_and(|number| number >= 0))
        })
    })
}

fn valid_zone_contracts(items: &Value) -> bool {
    let Some(items) = items.as_array().filter(|items| !items.is_empty()) else { return false };
    items.iter().all(|item| {
        let Some(item) = item.as_object().filter(|item| object_keys_are(item, &["statement", "state", "used", "breaks", "what"])) else { return false };
        item["statement"].as_str().is_some_and(|name| !name.is_empty())
            && item["state"].as_str().is_some_and(|state| ZONE_CONTRACT_STATES.contains(&state))
            && item["used"].is_boolean()
            && item["breaks"].is_boolean()
            && (item["what"].is_null() || item["what"].is_string())
    })
}

fn valid_zone_hold(item: &Value) -> bool {
    let Some(item) = item.as_object() else { return false };
    if item.get("state").and_then(Value::as_str) == Some("unknown") {
        return object_keys_are(item, &["state", "why"]) && item["why"].as_str().is_some_and(|why| !why.is_empty() && why.chars().count() <= 300);
    }
    if item.get("state").and_then(Value::as_str) != Some("held") || !object_keys_are(item, &["state", "protected", "lagging", "held", "linked"]) {
        return false;
    }
    let Some(linked) = item["linked"].as_array() else { return false };
    let paths: Vec<&str> = linked.iter().filter_map(Value::as_str).collect();
    count(&item["protected"])
        && count(&item["lagging"])
        && count(&item["held"])
        && linked.len() <= 16
        && paths.len() == linked.len()
        && paths.iter().all(|path| !path.is_empty())
        && paths.windows(2).all(|pair| code_point_order(pair[0], pair[1]).is_le())
}

/// Python sorts text by code point, which is the order of UTF-8 bytes.
fn code_point_order(left: &str, right: &str) -> std::cmp::Ordering {
    left.as_bytes().cmp(right.as_bytes())
}

fn valid_zone_unknown(items: &Value) -> bool {
    let Some(items) = items.as_array().filter(|items| !items.is_empty()) else { return false };
    items.iter().all(|item| {
        let Some(item) = item.as_object().filter(|item| object_keys_are(item, &["reason", "name", "direction"])) else { return false };
        item["reason"].as_str().is_some_and(|reason| !reason.is_empty())
            && (item["name"].is_null() || item["name"].is_string())
            && (item["direction"].is_null() || matches!(item["direction"].as_str(), Some("forward" | "reverse" | "added")))
    })
}

fn valid_broker(item: &Value) -> bool {
    let Some(item) = item.as_object() else { return false };
    let required = ["agent", "attached", "bound", "check", "route_class"];
    let allowed = ["agent", "attached", "bound", "check", "route_class", "refused", "key", "attestation"];
    if !required.iter().all(|key| item.contains_key(*key)) || !item.keys().all(|key| allowed.contains(&key.as_str())) {
        return false;
    }
    if !broker_name(&item["agent"]) || !broker_name(&item["route_class"]) || !item["attached"].is_boolean() {
        return false;
    }
    if !item["check"].as_str().is_some_and(|check| BROKER_CHECKS.contains(&check)) {
        return false;
    }
    let Some(bound) = item["bound"].as_array() else { return false };
    let bound_ok = bound.iter().all(|one| {
        one.as_object().is_some_and(|one| {
            object_keys_are(one, &["header", "role", "secret"]) && broker_name(&one["role"]) && broker_name(&one["secret"]) && broker_header(&one["header"])
        })
    });
    if !bound_ok {
        return false;
    }
    if let Some(refused) = item.get("refused") {
        if !refused.as_str().is_some_and(|reason| BROKER_REFUSALS.contains(&reason)) {
            return false;
        }
    }
    if item["attached"] == json!(true) && (item.contains_key("refused") || bound.is_empty()) {
        return false;
    }
    if let Some(key) = item.get("key") {
        if !key.as_str().is_some_and(|text| is_hex(text, 64)) {
            return false;
        }
    }
    item.get("attestation").is_none_or(|attestation| attestation == "none")
}

/// What a journal line keeps beside its reading and receipt. The members are the ones `Extras` names in Python.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Extras {
    /// The SHA-256 of the sandbox profile the allowed call was rewritten to run under.
    pub sandbox_profile: Option<String>,
    /// `bwrap` or `landlock`. A line with a profile and no backend was written before the backend was recorded.
    pub sandbox_backend: Option<String>,
    /// The SHA-256 of the shell command text the runner is told to run, which the runner computes again and reports.
    pub sandbox_command_sha256: Option<String>,
    /// The id Claude Code gave the call. A value that is not shaped like an id is left off the line.
    pub tool_use_id: Option<String>,
    /// The `grant_id` and `grant_sha256` of the grant a gateway request presented.
    pub grant: Option<(String, String)>,
    pub routes_sha256: Option<String>,
    pub hosts_sha256: Option<String>,
    /// The `agent run` flags the signed policy does not cover, written sorted and without repeats.
    pub uncovered: Vec<String>,
    pub engine_disagreements: Vec<Value>,
    pub zone_unknown: Vec<Value>,
    pub zone_questions: Option<i64>,
    pub zone_contracts: Vec<Value>,
    pub enforcement_point: Option<String>,
    pub broker: Option<Value>,
    pub zone_hold: Option<Value>,
}

impl Extras {
    /// Add the given extras to the journal line `entry`, the members and order of `Extras.apply`.
    pub fn apply(&self, entry: &mut Map<String, Value>) {
        if let Some(profile) = &self.sandbox_profile {
            let mut sandbox = Map::new();
            sandbox.insert("profile_sha256".to_string(), json!(profile));
            if let Some(backend) = &self.sandbox_backend {
                sandbox.insert("backend".to_string(), json!(backend));
            }
            if let Some(digest) = &self.sandbox_command_sha256 {
                sandbox.insert("command_sha256".to_string(), json!(digest));
            }
            entry.insert("sandbox".to_string(), Value::Object(sandbox));
        }
        if let Some(id) = self.tool_use_id.as_ref().filter(|id| valid_tool_use_id(&json!(id))) {
            entry.insert("tool_use_id".to_string(), json!(id));
        }
        if let Some((id, digest)) = &self.grant {
            entry.insert("grant".to_string(), json!({"grant_id": id, "grant_sha256": digest}));
        }
        for (key, value) in [("routes_sha256", &self.routes_sha256), ("hosts_sha256", &self.hosts_sha256)] {
            if let Some(digest) = value {
                entry.insert(key.to_string(), json!(digest));
            }
        }
        if !self.uncovered.is_empty() {
            let mut flags = self.uncovered.clone();
            flags.sort();
            flags.dedup();
            entry.insert("uncovered".to_string(), json!(flags));
        }
        for (key, items) in [("engine_disagreements", &self.engine_disagreements), ("zone_unknown", &self.zone_unknown), ("zone_contracts", &self.zone_contracts)] {
            if !items.is_empty() {
                entry.insert(key.to_string(), Value::Array(items.clone()));
            }
        }
        if let Some(questions) = self.zone_questions {
            entry.insert("zone_questions".to_string(), json!(questions));
        }
        if let Some(holder) = &self.enforcement_point {
            entry.insert("enforcement_point".to_string(), json!(holder));
        }
        for (key, value) in [("broker", &self.broker), ("zone_hold", &self.zone_hold)] {
            if let Some(value) = value {
                entry.insert(key.to_string(), value.clone());
            }
        }
    }

    /// A journal line holds `i`, `reading`, `receipt`, a `format` and at most the extras' keys, each well formed.
    pub fn valid(entry: &Map<String, Value>) -> bool {
        let known = |key: &str| matches!(key, "format" | "i" | "reading" | "receipt") || EXTRA_KEYS.contains(&key);
        if !["i", "reading", "receipt"].iter().all(|key| entry.contains_key(*key)) || !entry.keys().all(|key| known(key)) {
            return false;
        }
        if BOUND_DIGESTS.iter().any(|key| entry.get(*key).is_some_and(|digest| !digest.as_str().is_some_and(|text| is_hex(text, 64)))) {
            return false;
        }
        if let Some(sandbox) = entry.get("sandbox") {
            if !Self::valid_sandbox(sandbox) {
                return false;
            }
        }
        if entry.get("tool_use_id").is_some_and(|id| !valid_tool_use_id(id)) {
            return false;
        }
        if let Some(uncovered) = entry.get("uncovered") {
            if !Self::valid_uncovered(uncovered) {
                return false;
            }
        }
        if let Some(grant) = entry.get("grant") {
            let valid = grant.as_object().is_some_and(|grant| {
                object_keys_are(grant, &["grant_id", "grant_sha256"])
                    && grant["grant_id"].as_str().is_some_and(grant_id)
                    && grant["grant_sha256"].as_str().is_some_and(|text| is_hex(text, 64))
            });
            if !valid {
                return false;
            }
        }
        let checks: [(&str, ValueCheck); 5] = [
            ("engine_disagreements", valid_engine_disagreements),
            ("zone_unknown", valid_zone_unknown),
            ("zone_contracts", valid_zone_contracts),
            ("broker", valid_broker),
            ("zone_hold", valid_zone_hold),
        ];
        if checks.iter().any(|(key, check)| entry.get(*key).is_some_and(|value| !check(value))) {
            return false;
        }
        if entry.get("zone_questions").is_some_and(|questions| !count(questions)) {
            return false;
        }
        entry.get("enforcement_point").is_none_or(|holder| holder.as_str().is_some_and(|name| HOLDING_ENFORCEMENT_POINTS.contains(&name)))
    }

    fn valid_sandbox(sandbox: &Value) -> bool {
        let Some(sandbox) = sandbox.as_object() else { return false };
        let shape = sandbox.contains_key("profile_sha256") && sandbox.keys().all(|key| ["profile_sha256", "backend", "command_sha256"].contains(&key.as_str()));
        shape
            && sandbox["profile_sha256"].as_str().is_some_and(|text| is_hex(text, 64))
            && sandbox.get("command_sha256").is_none_or(|digest| digest.as_str().is_some_and(|text| is_hex(text, 64)))
            && sandbox.get("backend").is_none_or(|backend| matches!(backend.as_str(), Some("bwrap" | "landlock")))
    }

    fn valid_uncovered(uncovered: &Value) -> bool {
        let Some(flags) = uncovered.as_array().filter(|flags| !flags.is_empty()) else { return false };
        let names: Vec<&str> = flags.iter().filter_map(Value::as_str).collect();
        names.len() == flags.len() && names.iter().all(|flag| UNCOVERED_FLAGS.contains(flag)) && names.windows(2).all(|pair| pair[0] < pair[1])
    }
}
