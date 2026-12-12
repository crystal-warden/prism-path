// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An agent's own key as one more field of the gateway's reading, and the roles the owner binds to it
//! (`prismpath/gateway/agents.py`, spec-policy-distribution.md section 13.3).
//!
//! An agent holds an ECDSA P-256 key that signs and never leaves it. The owner signs two artifacts, `identity.enrollment`
//! (each agent's public keys, until when each stands, and the keys the owner revoked) and `identity.binding` (agent
//! names to roles, roles to the named secrets given on a route class, secrets to the header each is attached in).
//!
//! Each request the agent sends carries one header, `X-PrismPath-Agent-Signature`, modelled on HTTP message signatures
//! (RFC 9421) and kept narrow, over the components `@method`, `@request-target` and `content-digest`. The reading's
//! `agent` is `none` without the header, `invalid` for anything that does not verify and was not taken once inside the
//! window, and the enrolled agent's name otherwise.

use super::base64;
use crate::pyval::is_class_name;
use crate::pyval::is_lower_hex;
use p256::ecdsa::signature::{Signer, Verifier};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

pub const FIELD: &str = "agent";
pub const HEADER: &str = "X-PrismPath-Agent-Signature";
pub const ALGORITHM: &str = "ecdsa-p256-sha256";
pub const ENROLLMENT_FORMAT: &str = "prismpath.dist-agent-enrollment/1";
pub const BINDING_FORMAT: &str = "prismpath.dist-agent-binding/1";
const ATTESTATION_NONE: &str = "none";
/// Values the reading gives itself, never an agent's name.
const RESERVED: [&str; 4] = ["invalid", "none", "other", "unknown"];
/// Seconds a signature's `created` may be from the gateway's clock.
pub const WINDOW: i64 = 30;
/// Nonces held at once, past which a signature reads invalid.
pub const NONCES: usize = 65536;
const MAX_AGENTS: usize = 1000;
const MAX_REVOKED: usize = 10000;
const MAX_ROLES: usize = 256;
const MAX_SECRETS: usize = 256;
const KEY_BYTES: usize = 65;
const MAX_TIME: i64 = (1 << 53) - 1;
/// The headers a binding may not attach a secret in: those the gateway reads or passes on for another purpose.
const HELD_HEADERS: [&str; 11] = [
    "accept", "accept-language", "content-type", "user-agent", "content-length", "transfer-encoding", "host", "connection", "x-prismpath-grant",
    "x-prismpath-agent-signature", "x-prismpath-run",
];

/// An enrollment, a binding or a key that does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError(pub String);

impl std::fmt::Display for AgentError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for AgentError {}

fn fail<T>(text: impl Into<String>) -> Result<T, AgentError> {
    Err(AgentError(text.into()))
}

// ------------------------------------------------------------------ the key

/// The id of a public key: the SHA-256 hex of its 65 byte uncompressed encoding.
pub fn key_id(key_bytes: &[u8]) -> String {
    crate::sha256_hex(key_bytes)
}

/// The P-256 public key of a 65 byte uncompressed encoding.
pub fn read_public_key(key_bytes: &[u8]) -> Result<p256::ecdsa::VerifyingKey, AgentError> {
    if key_bytes.len() != KEY_BYTES || key_bytes[0] != 4 {
        return fail("an agent key is the 65 byte uncompressed P-256 key");
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bytes).or_else(|_| fail("an agent key is not a key of P-256"))
}

/// Whether `signature`, 64 bytes r then s, is the key's ECDSA P-256 SHA-256 signature of `message`.
pub fn verify_signature(key_bytes: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = <&[u8; 64]>::try_from(signature).map(|raw| p256::ecdsa::Signature::from_slice(raw)) else { return false };
    let (Ok(signature), Ok(key)) = (signature, read_public_key(key_bytes)) else { return false };
    key.verify(message, &signature).is_ok()
}

// ------------------------------------------------------------------ the request signature

/// The `content-digest` value of a body (RFC 9530): `sha-256=:<base64>:`.
pub fn content_digest(body: &[u8]) -> String {
    use sha2::Digest;
    format!("sha-256=:{}:", base64::encode_standard(&sha2::Sha256::digest(body)))
}

/// The signature base of RFC 9421 section 2.5 over `@method`, `@request-target` and `content-digest`.
pub fn signature_base(method: &str, target: &str, body: &[u8], key_identifier: &str, created: i64, nonce: &str) -> Vec<u8> {
    let parameters = format!("(\"@method\" \"@request-target\" \"content-digest\");created={created};nonce=\"{nonce}\";keyid=\"{key_identifier}\";alg=\"{ALGORITHM}\"");
    format!("\"@method\": {method}\n\"@request-target\": {target}\n\"content-digest\": {}\n\"@signature-params\": {parameters}", content_digest(body)).into_bytes()
}

/// The value of the signature header for this request, signed by `key` at time `created`.
pub fn sign_request(key: &p256::ecdsa::SigningKey, method: &str, target: &str, body: &[u8], created: i64, nonce: &str) -> String {
    let encoded = key.verifying_key().to_encoded_point(false);
    let key_identifier = key_id(encoded.as_bytes());
    let signature: p256::ecdsa::Signature = key.sign(&signature_base(method, target, body, &key_identifier, created, nonce));
    format!("keyid=\"{key_identifier}\";created={created};nonce=\"{nonce}\";alg=\"{ALGORITHM}\";sig=:{}:", base64::encode_standard(&signature.to_bytes()))
}

/// The nonces a gateway took inside the window, each kept until its signature's window is over. One per gateway, kept
/// across releases, so a new release never forgets a nonce. A signature made before the gateway started reads invalid.
pub struct Nonces {
    clock: Box<dyn Fn() -> f64 + Send + Sync>,
    limit: usize,
    pub started: i64,
    seen: Mutex<BTreeMap<(String, String), i64>>,
}

impl Nonces {
    pub fn new(clock: Box<dyn Fn() -> f64 + Send + Sync>) -> Nonces {
        Nonces::with_limit(clock, NONCES)
    }

    pub fn with_limit(clock: Box<dyn Fn() -> f64 + Send + Sync>, limit: usize) -> Nonces {
        let started = clock() as i64;
        Nonces { clock, limit, started, seen: Mutex::new(BTreeMap::new()) }
    }

    /// Whether the nonce is new, which takes it. False for one taken inside the window, and when the gateway already
    /// holds `limit` nonces inside it.
    pub fn take(&self, key_identifier: &str, nonce: &str, created: i64) -> bool {
        let now = (self.clock)() as i64;
        let mut seen = self.seen.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if seen.len() >= self.limit {
            seen.retain(|_, until| *until >= now);
        }
        let key = (key_identifier.to_string(), nonce.to_string());
        if seen.get(&key).is_some_and(|until| *until >= now) || seen.len() >= self.limit {
            return false;
        }
        seen.insert(key, created + WINDOW + 1);
        true
    }
}

// ------------------------------------------------------------------ the enrollment

/// One enrolled key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    pub name: String,
    pub key: Vec<u8>,
    pub expires: i64,
    pub attestation: String,
}

impl Enrolled {
    pub fn key_id(&self) -> String {
        key_id(&self.key)
    }
}

/// A read enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub agents: Vec<Enrolled>,
    pub revoked: BTreeSet<String>,
}

impl Enrollment {
    pub fn by_key(&self) -> BTreeMap<String, &Enrolled> {
        self.agents.iter().map(|entry| (entry.key_id(), entry)).collect()
    }

    pub fn names(&self) -> BTreeSet<&str> {
        self.agents.iter().map(|entry| entry.name.as_str()).collect()
    }
}

fn checked_name(value: &Value, what: &str) -> Result<String, AgentError> {
    match value.as_str() {
        Some(name) if is_class_name(name) && !RESERVED.contains(&name) => Ok(name.to_string()),
        _ => fail(format!("{what} {value} must be lower case letters, digits and `_`, and not one of {RESERVED:?}")),
    }
}

fn members(object: &serde_json::Map<String, Value>, names: &[&str]) -> bool {
    object.len() == names.len() && names.iter().all(|name| object.contains_key(*name))
}

/// An enrollment document read. Each agent is a name, a P-256 key in canonical base64, an `expires` and the attestation
/// `none`; the agents are sorted by name and key, no key is listed twice and none is revoked, and the revoked keys are
/// sorted ids without repeats.
pub fn enrollment_doc(doc: &Value) -> Result<Enrollment, AgentError> {
    let shape = format!("an agent enrollment is {{\"agents\", \"encoding\": \"canon/2\", \"format\": \"{ENROLLMENT_FORMAT}\", \"revoked\"}}");
    let Some(object) = doc.as_object().filter(|object| members(object, &["agents", "encoding", "format", "revoked"])) else { return fail(shape) };
    if object["format"] != ENROLLMENT_FORMAT || object["encoding"] != "canon/2" {
        return fail(shape);
    }
    let Some(rows) = object["agents"].as_array().filter(|rows| rows.len() <= MAX_AGENTS) else {
        return fail(format!("an agent enrollment lists at most {MAX_AGENTS} keys"));
    };
    let revoked: Option<Vec<&str>> = object["revoked"].as_array().and_then(|list| list.iter().map(Value::as_str).collect());
    let revoked = revoked.filter(|list| list.len() <= MAX_REVOKED && list.windows(2).all(|pair| pair[0] < pair[1]) && list.iter().all(|id| is_lower_hex(id, 64)));
    let Some(revoked) = revoked else { return fail(format!("the revoked keys are at most {MAX_REVOKED} sorted key ids without repeats")) };
    let mut agents = Vec::new();
    let mut texts = Vec::new();
    for row in rows {
        let Some(row) = row.as_object().filter(|row| members(row, &["attestation", "expires", "key", "name"])) else {
            return fail(format!("an enrolled key is {{\"attestation\", \"expires\", \"key\", \"name\"}}, not {row}"));
        };
        let name = checked_name(&row["name"], "agent name")?;
        if row["attestation"] != ATTESTATION_NONE {
            return fail("an enrolled key's attestation is `none`: no attestation is checked yet, so none is taken");
        }
        let Some(expires) = row["expires"].as_i64().filter(|time| (1..=MAX_TIME).contains(time)) else {
            return fail("an enrolled key's `expires` is a time in unix seconds");
        };
        let text = row["key"].as_str().unwrap_or("");
        let Some(key_bytes) = base64::decode_standard(text).filter(|key_bytes| !key_bytes.is_empty()) else { return fail("an enrolled key is the canonical base64 of its encoding") };
        read_public_key(&key_bytes)?;
        texts.push((name.clone(), text.to_string()));
        agents.push(Enrolled { name, key: key_bytes, expires, attestation: ATTESTATION_NONE.to_string() });
    }
    let mut sorted = texts.clone();
    sorted.sort();
    if texts != sorted {
        return fail("an enrollment's keys are sorted by name and then key");
    }
    let identifiers: BTreeSet<String> = agents.iter().map(Enrolled::key_id).collect();
    if identifiers.len() != agents.len() {
        return fail("an enrollment lists a key twice");
    }
    let revoked: BTreeSet<String> = revoked.into_iter().map(str::to_string).collect();
    if identifiers.intersection(&revoked).next().is_some() {
        return fail("an enrollment enrolls a key it revokes");
    }
    Ok(Enrollment { agents, revoked })
}

// ------------------------------------------------------------------ the binding and the role source

/// One secret a role is given: the role, the secret's name and the header it goes in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bound {
    pub header: String,
    pub secret: String,
    pub role: String,
}

/// A read binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Agent name to roles.
    pub agents: BTreeMap<String, Vec<String>>,
    /// Role to (route class, secret).
    pub roles_of: BTreeMap<String, Vec<(String, String)>>,
    /// Secret to header.
    pub secrets: BTreeMap<String, String>,
}

impl Binding {
    /// The roles of an enrolled agent, none for any other (the one role source built).
    pub fn roles(&self, agent: &str) -> BTreeSet<String> {
        self.agents.get(agent).map(|held| held.iter().cloned().collect()).unwrap_or_default()
    }

    pub fn routes(&self) -> BTreeSet<&str> {
        self.roles_of.values().flat_map(|pairs| pairs.iter().map(|(route, _)| route.as_str())).collect()
    }

    pub fn headers(&self) -> BTreeSet<&str> {
        self.secrets.values().map(String::as_str).collect()
    }

    /// Whether some role is given a secret on this route class, so a request there goes only with one.
    pub fn needs(&self, route: &str) -> bool {
        self.routes().contains(route)
    }

    /// The secrets these roles are given on this route class, sorted, one per header.
    pub fn plan(&self, roles: &BTreeSet<String>, route: &str) -> Vec<Bound> {
        let mut out = BTreeSet::new();
        for role in roles {
            for (at, secret) in self.roles_of.get(role).into_iter().flatten() {
                if at == route {
                    if let Some(header) = self.secrets.get(secret) {
                        out.insert(Bound { header: header.clone(), secret: secret.clone(), role: role.clone() });
                    }
                }
            }
        }
        out.into_iter().collect()
    }
}

/// A header a secret may be attached in, lower case.
pub fn header_name(value: &Value) -> Result<String, AgentError> {
    let token = |name: &str| (1..=64).contains(&name.len()) && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"!#$%&'*+.^_`|~-".contains(&byte));
    match value.as_str() {
        Some(name) if token(name) && !HELD_HEADERS.contains(&name) && !name.starts_with("x-prismpath-") => Ok(name.to_string()),
        Some(name) if token(name) => fail(format!("{name} is a header the gateway reads or passes on for another purpose")),
        _ => fail(format!("{value} is not a lower case header name")),
    }
}

/// A binding document read. Every role an agent holds is defined, every secret a role names has a header, each role's
/// routes are sorted rows without repeats, no route class is `other` or `unknown`, and no agent is given two secrets in
/// one header on one route class.
pub fn binding_doc(doc: &Value) -> Result<Binding, AgentError> {
    let shape = format!("an agent binding is {{\"agents\", \"encoding\": \"canon/2\", \"format\": \"{BINDING_FORMAT}\", \"roles\", \"secrets\"}}");
    let Some(object) = doc.as_object().filter(|object| members(object, &["agents", "encoding", "format", "roles", "secrets"])) else { return fail(shape) };
    if object["format"] != BINDING_FORMAT || object["encoding"] != "canon/2" {
        return fail(shape);
    }
    let (Some(agents), Some(roles), Some(secrets)) = (object["agents"].as_object(), object["roles"].as_object(), object["secrets"].as_object()) else {
        return fail("a binding's agents, roles and secrets are objects");
    };
    if agents.len() > MAX_AGENTS || roles.len() > MAX_ROLES || secrets.len() > MAX_SECRETS {
        return fail(format!("a binding names at most {MAX_AGENTS} agents, {MAX_ROLES} roles and {MAX_SECRETS} secrets"));
    }
    let mut headers = BTreeMap::new();
    for (name, header) in secrets {
        checked_name(&Value::from(name.as_str()), "secret name")?;
        headers.insert(name.clone(), header_name(header)?);
    }
    let mut roles_of = BTreeMap::new();
    for (role, rows) in roles {
        checked_name(&Value::from(role.as_str()), "role")?;
        let Some(rows) = rows.as_array().filter(|rows| (1..=MAX_SECRETS).contains(&rows.len())) else { return fail(format!("role {role} binds 1 to {MAX_SECRETS} secrets")) };
        let mut pairs = Vec::new();
        for row in rows {
            let Some(row) = row.as_object().filter(|row| members(row, &["route", "secret"])) else {
                return fail(format!("a role binds {{\"route\": CLASS, \"secret\": NAME}}, not {row}"));
            };
            let route = row["route"].as_str().filter(|route| is_class_name(route) && *route != "other" && *route != "unknown");
            let Some(route) = route else { return fail(format!("{} is not a route class of the route table", row["route"])) };
            let secret = row["secret"].as_str().filter(|secret| headers.contains_key(*secret));
            let Some(secret) = secret else { return fail(format!("role {role} binds secret {}, which the binding gives no header", row["secret"])) };
            pairs.push((route.to_string(), secret.to_string()));
        }
        if !pairs.windows(2).all(|pair| pair[0] < pair[1]) {
            return fail(format!("role {role}'s rows are sorted by route and then secret, without repeats"));
        }
        roles_of.insert(role.clone(), pairs);
    }
    let mut bound = BTreeMap::new();
    for (agent, held) in agents {
        checked_name(&Value::from(agent.as_str()), "agent name")?;
        let held: Option<Vec<&str>> = held.as_array().and_then(|list| list.iter().map(Value::as_str).collect());
        let held = held.filter(|list| !list.is_empty() && list.windows(2).all(|pair| pair[0] < pair[1]) && list.iter().all(|role| roles_of.contains_key(*role)));
        let Some(held) = held else { return fail(format!("agent {agent} holds a sorted list of roles the binding defines, without repeats")) };
        bound.insert(agent.clone(), held.into_iter().map(str::to_string).collect::<Vec<_>>());
    }
    let binding = Binding { agents: bound, roles_of, secrets: headers };
    for (agent, held) in &binding.agents {
        let held: BTreeSet<String> = held.iter().cloned().collect();
        for route in binding.routes() {
            let plan = binding.plan(&held, route);
            let by_header: BTreeSet<&str> = plan.iter().map(|one| one.header.as_str()).collect();
            let by_pair: BTreeSet<(&str, &str)> = plan.iter().map(|one| (one.header.as_str(), one.secret.as_str())).collect();
            if by_header.len() != by_pair.len() {
                return fail(format!("agent {agent} is given two secrets in one header on route class {route}"));
            }
        }
    }
    Ok(binding)
}

// ------------------------------------------------------------------ the reader the gateway holds

/// What the signature of one request read as: the reading's `agent`, the key's id and attestation when the key is
/// enrolled, and `why`, one of ok, none, malformed, unknown-key, revoked, expired, stale, bad-signature, replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub agent: String,
    pub why: &'static str,
    pub key: Option<String>,
    pub attestation: Option<String>,
}

impl Check {
    fn plain(agent: &str, why: &'static str) -> Check {
        Check { agent: agent.to_string(), why, key: None, attestation: None }
    }

    fn held(agent: &str, why: &'static str, key: &str, attestation: Option<&str>) -> Check {
        Check { agent: agent.to_string(), why, key: Some(key.to_string()), attestation: attestation.map(str::to_string) }
    }
}

/// The agent reader of one release: its enrollment, its binding as the role source and the gateway's clock.
pub struct Agents {
    pub enrollment: Enrollment,
    pub binding: Binding,
    clock: Box<dyn Fn() -> f64 + Send + Sync>,
}

/// The parts of a signature header value, which is read whole or not at all.
struct SignatureValue<'a> {
    key_identifier: &'a str,
    created: i64,
    nonce: &'a str,
    signature: &'a str,
}

fn read_signature_value(text: &str) -> Option<SignatureValue<'_>> {
    let rest = text.strip_prefix("keyid=\"")?;
    let (key_identifier, rest) = rest.split_at_checked(64)?;
    let rest = rest.strip_prefix("\";created=")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (created, rest) = rest.split_at(digits);
    let rest = rest.strip_prefix(";nonce=\"")?;
    let nonce_length = rest.bytes().take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-').count();
    let (nonce, rest) = rest.split_at(nonce_length);
    let signature = rest.strip_prefix("\";alg=\"ecdsa-p256-sha256\";sig=:")?.strip_suffix("==:")?;
    let valid = is_lower_hex(key_identifier, 64)
        && (1..=16).contains(&created.len())
        && (16..=64).contains(&nonce.len())
        && signature.len() == 86
        && signature.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/');
    let created = created.parse().ok()?;
    valid.then_some(SignatureValue { key_identifier, created, nonce, signature })
}

impl Agents {
    /// An error when the binding names an agent the enrollment does not.
    pub fn from_docs(enrollment: Enrollment, binding: Binding, clock: Box<dyn Fn() -> f64 + Send + Sync>) -> Result<Agents, AgentError> {
        let enrolled = enrollment.names();
        let missing: Vec<&str> = binding.agents.keys().map(String::as_str).filter(|name| !enrolled.contains(name)).collect();
        if !missing.is_empty() {
            return fail(format!("the binding names agents the enrollment does not: {}", missing.join(", ")));
        }
        Ok(Agents { enrollment, binding, clock })
    }

    /// The check of a request with these values of the signature header, method, target and body, taking its nonce from
    /// `nonces`.
    pub fn read(&self, values: &[&str], method: &str, target: &str, body: &[u8], nonces: &Nonces) -> Check {
        if values.is_empty() {
            return Check::plain("none", "none");
        }
        let token = (1..=16).contains(&method.len()) && method.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&byte));
        let printable = (1..=8192).contains(&target.len()) && target.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        if values.len() != 1 || !token || !printable {
            return Check::plain("invalid", "malformed");
        }
        let stripped = values[0].trim_matches(prismpath_rs::reading::pystr::is_space);
        let Some(found) = read_signature_value(stripped) else { return Check::plain("invalid", "malformed") };
        let SignatureValue { key_identifier, created, nonce, signature } = found;
        if self.enrollment.revoked.contains(key_identifier) {
            return Check { agent: "invalid".into(), why: "revoked", key: Some(key_identifier.to_string()), attestation: None };
        }
        let Some(entry) = self.enrollment.agents.iter().find(|entry| entry.key_id() == key_identifier) else {
            return Check { agent: "invalid".into(), why: "unknown-key", key: Some(key_identifier.to_string()), attestation: None };
        };
        let held = |why: &'static str| Check::held("invalid", why, key_identifier, Some(&entry.attestation));
        let now = (self.clock)() as i64;
        if now >= entry.expires {
            return held("expired");
        }
        if (now - created).abs() > WINDOW || created < nonces.started {
            return held("stale");
        }
        let Some(raw) = base64::decode_standard_loose(&format!("{signature}==")) else { return held("bad-signature") };
        if !verify_signature(&entry.key, &signature_base(method, target, body, key_identifier, created, nonce), &raw) {
            return held("bad-signature");
        }
        if !nonces.take(key_identifier, nonce, created) {
            return held("replay");
        }
        Check::held(&entry.name, "ok", key_identifier, Some(&entry.attestation))
    }
}

/// Every value the reading's `agent` can take under this enrollment.
pub fn classes(enrollment: &Enrollment) -> Vec<String> {
    let names: BTreeSet<String> = enrollment.names().into_iter().map(str::to_string).chain(["invalid", "none"].map(str::to_string)).collect();
    names.into_iter().collect()
}
