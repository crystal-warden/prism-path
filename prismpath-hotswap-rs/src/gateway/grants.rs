// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Grants: what the owner of a resource signs to let a request through a rule that needs one
//! (`prismpath/gateway/grants.py`, spec-policy-distribution.md section 13).
//!
//! A grant names what it allows and not who holds it. The reading's `grant` is none, valid, invalid or expired, and the
//! policy decides what each is worth. A grant is a distribution envelope of artifact `grant` for target `gateway`,
//! sent as the sealed envelope and the body, each base64url without padding, joined by a dot (GR1).
//!
//! A request's grant reads
//!   none     without the header
//!   valid    with one header whose envelope verifies by the rules of GR2 against the gateway's trust store, issued
//!            under the policy the gateway runs, `not_before <= now < expires`, covering the request's classes
//!   expired  all of that except that `now >= expires`
//!   invalid  anything else
//!
//! A gateway home that follows a stream takes revocation from the signed `trust.revocation` its PEP applied and reads
//! no other list (GR3). A home that holds its own authority key holds a store of that key alone and lists in it the ids
//! of `grants.revoked`, one per line, read again whenever the file changes, so a list that cannot be read makes every
//! grant read invalid. The older form `prismpath.grant/1` is still read in such a home (L3) and never in a home that
//! follows a stream (L2).

use super::base64;
use crate::pyval::{anchored, is_class_name};
use crate::pyval::is_lower_hex;
use crate::dist::envelope::{self as env, Envelope};
use crate::dist::trust::{Role, TrustStore};
use crate::dist::{ArtifactKind, Hex64, TargetKind, AUTHORITY, BAD_FORMAT, BODY_MISMATCH, EXPIRED, NOT_YET_VALID, REVOKED, TARGET_MISMATCH, TOO_LARGE};
use prismpath_rs::canon2::{self, Doc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

pub const FORMAT: &str = "prismpath.grant/1";
pub const GRANT_FORMAT: &str = "prismpath.dist-grant/1";
/// The stream of a home that holds its own authority key.
pub const LOCAL_STREAM: &str = "gateway";
const GRANT_DOMAIN: &[u8] = b"prismpath.grant/1\x00";
pub const MAX_VALUE: usize = 4096;
pub const MAX_LIFETIME: i64 = 30 * 24 * 3600;
pub const REVOKED_FILE: &str = "grants.revoked";
pub const METHOD_CLASSES: [&str; 4] = ["delete", "other", "read", "write"];
/// V6: the clock of a PEP is within this many seconds of true time (section 7).
const SKEW: i64 = crate::dist::verify::SKEW;
const OLDER_KEYS: [&str; 8] = ["expires", "format", "grant_id", "key_id", "method_classes", "not_before", "path_classes", "policy_sha256"];

/// What a journal line keeps of a grant whose signature counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    pub grant_id: String,
    pub grant_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantError(pub String);

impl std::fmt::Display for GrantError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for GrantError {}

fn is_revoked_id(text: &str) -> bool {
    let whole = |text: &str| is_lower_hex(text, 32) || is_lower_hex(text, 64);
    anchored(text, whole)
}

// ------------------------------------------------------------------ the body of a grant (section 13)

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantBody {
    encoding: crate::dist::Canon2Tag,
    format: String,
    method_classes: Vec<String>,
    path_classes: Vec<String>,
}

/// The classes a grant body covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classes {
    pub path_classes: Vec<String>,
    pub method_classes: Vec<String>,
}

fn sorted_without_repeats(values: &[String]) -> bool {
    !values.is_empty() && values.windows(2).all(|pair| pair[0] < pair[1]) && values.iter().all(|value| is_class_name(value))
}

/// `kinds.read_grant`: a grant body, a canon/2 object with `encoding`, `format` `prismpath.dist-grant/1` and the classes
/// it covers, each sorted, without repeats and holding at least one. `dist:bad-format` otherwise.
pub fn read_grant(body: &[u8]) -> Result<Classes, &'static str> {
    let doc: GrantBody = crate::dist::load(body, "grant body").map_err(|refused| refused.cause)?;
    let methods_ok = sorted_without_repeats(&doc.method_classes) && doc.method_classes.iter().all(|name| METHOD_CLASSES.contains(&name.as_str()));
    let paths_ok = sorted_without_repeats(&doc.path_classes) && doc.path_classes.iter().all(|name| name != "other" && name != "unknown");
    if doc.format != GRANT_FORMAT || !methods_ok || !paths_ok {
        return Err(BAD_FORMAT);
    }
    Ok(Classes { path_classes: doc.path_classes, method_classes: doc.method_classes })
}

fn class_list(values: &[&str], allowed: Option<&[&str]>, what: &str) -> Result<Vec<String>, GrantError> {
    let mut out: Vec<String> = values.iter().map(|value| value.to_string()).collect();
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err(GrantError(format!("a grant covers at least one {what}")));
    }
    for value in &out {
        let reserved = what == "path class" && (value == "unknown" || value == "other");
        if !anchored(value, is_class_name) || reserved || allowed.is_some_and(|names| !names.contains(&value.as_str())) {
            return Err(GrantError(format!("{value:?} is not a {what} a grant can cover")));
        }
    }
    Ok(out)
}

/// The `prismpath.dist-grant/1` body of a grant covering these classes, or the error that says why not.
pub fn grant_body(path_classes: &[&str], method_classes: &[&str]) -> Result<Vec<u8>, GrantError> {
    let body = GrantBody {
        encoding: crate::dist::Canon2Tag,
        format: GRANT_FORMAT.to_string(),
        method_classes: class_list(method_classes, Some(&METHOD_CLASSES), "method class")?,
        path_classes: class_list(path_classes, None, "path class")?,
    };
    let bytes = prismpath_rs::canon2::codec::to_bytes(&body).map_err(|error| GrantError(error.to_string()))?;
    read_grant(&bytes).map_err(|cause| GrantError(format!("the grant would not be well formed ({cause})")))?;
    Ok(bytes)
}

/// Seal a grant envelope for the gateway on `stream`, signed by `signer`, valid from `start` for `lifetime` seconds.
/// Returns the header value a client sends as `X-PrismPath-Grant`.
pub fn issue(
    signer: &ed25519_dalek::SigningKey,
    policy_sha256: &str,
    path_classes: &[&str],
    method_classes: &[&str],
    lifetime: i64,
    start: i64,
    stream: &str,
) -> Result<String, GrantError> {
    if !(1..=MAX_LIFETIME).contains(&lifetime) {
        return Err(GrantError(format!("a grant lasts from 1 second to {MAX_LIFETIME} seconds, not {lifetime}")));
    }
    let policy = Hex64::try_from(policy_sha256).map_err(|_| GrantError(format!("{policy_sha256:?} is not a policy hash")))?;
    if !crate::dist::is_stream(stream) || stream == env::TRUST_STREAM {
        return Err(GrantError(format!("{stream:?} is not a gateway's stream")));
    }
    let body = grant_body(path_classes, method_classes)?;
    let refused = |cause: crate::dist::Refused| GrantError(format!("the grant would not be well formed ({})", cause.cause));
    let doc = env::EnvelopeDoc {
        artifact: ArtifactKind::Grant,
        body_sha256: Hex64::zero(),
        body_size: 0,
        encoding: crate::dist::Canon2Tag,
        expires: start + lifetime,
        format: crate::dist::DistFormat,
        meta: Doc::Obj(Vec::new()),
        not_before: start,
        policy_sha256: policy,
        release: env::release_id(&[(ArtifactKind::Grant, Hex64::of(&body))]).map_err(refused)?,
        replaces: crate::dist::MaybeHex64::default(),
        seq: 1,
        stream: stream.to_string(),
        targets: [TargetKind::Gateway].into_iter().collect(),
        widens: false,
    };
    let envelope_bytes = env::build(doc, &body).map_err(refused)?;
    let sealed = env::seal(&envelope_bytes, std::slice::from_ref(signer)).map_err(refused)?;
    Ok(format!("{}.{}", base64::encode_url(&sealed), base64::encode_url(&body)))
}

// ------------------------------------------------------------------ the verifier

/// Where the trust a grant is verified under comes from.
enum Source {
    /// A home that holds its own authority key: that key alone, with the ids `grants.revoked` lists.
    Local { authority: [u8; 32], key_id: String, revoked_path: Option<PathBuf>, legacy: Option<LegacyLog> },
    /// A home that follows a stream: the store its PEP keeps.
    Following { trust: TrustStore },
}

/// What a grant of the older form read as valid is recorded to: its sha256 and the key id that signed it.
pub type LegacyLog = Box<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Default)]
struct RevokedCache {
    stamp: Option<(i128, u64, u64)>,
    ids: Option<std::collections::BTreeSet<String>>,
}

/// Reads the grant header of a request for one gateway: its trust store, its stream and the policy it runs.
pub struct Verifier {
    source: Source,
    policy_sha256: String,
    stream: String,
    clock: Box<dyn Fn() -> f64 + Send + Sync>,
    cache: Mutex<RevokedCache>,
}

/// The wall clock in Unix seconds, the clock of a gateway that keeps none of its own.
pub fn wall_seconds() -> f64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

impl Verifier {
    /// A home that holds its own authority key (`Verifier(authority_pub, policy_sha256, revoked_path)`).
    pub fn local(authority: [u8; 32], policy_sha256: &str, revoked_path: Option<PathBuf>, clock: Box<dyn Fn() -> f64 + Send + Sync>, legacy: Option<LegacyLog>) -> Verifier {
        let key_id = crate::sha256_hex(&authority);
        Verifier {
            source: Source::Local { authority, key_id, revoked_path, legacy },
            policy_sha256: policy_sha256.to_string(),
            stream: LOCAL_STREAM.to_string(),
            clock,
            cache: Mutex::new(RevokedCache { stamp: None, ids: Some(Default::default()) }),
        }
    }

    /// A home that follows a stream: revocation is the store's alone (GR3) and the older form is refused (L2).
    pub fn following(trust: TrustStore, policy_sha256: &str, stream: &str, clock: Box<dyn Fn() -> f64 + Send + Sync>) -> Verifier {
        Verifier {
            source: Source::Following { trust },
            policy_sha256: policy_sha256.to_string(),
            stream: stream.to_string(),
            clock,
            cache: Mutex::new(RevokedCache::default()),
        }
    }

    /// The wall clock, for a gateway that keeps no clock of its own.
    pub fn wall_clock() -> Box<dyn Fn() -> f64 + Send + Sync> {
        Box::new(wall_seconds)
    }

    /// The ids `grants.revoked` lists in a home that holds its authority key, or None when the list exists and cannot
    /// be read. A home that follows a stream has no such list.
    pub fn revoked(&self) -> Option<std::collections::BTreeSet<String>> {
        let Source::Local { revoked_path: Some(path), .. } = &self.source else { return Some(Default::default()) };
        let mut cache = self.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                *cache = RevokedCache { stamp: None, ids: Some(Default::default()) };
                return cache.ids.clone();
            }
            Err(_) => return None,
        };
        use std::os::unix::fs::MetadataExt;
        let stamp = (i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec()), metadata.size(), metadata.ino());
        if cache.stamp != Some(stamp) {
            cache.ids = read_revoked(path);
            cache.stamp = Some(stamp);
        }
        cache.ids.clone()
    }

    /// The trust store a grant envelope is verified under, or None when its revocation cannot be read.
    fn trust(&self, revoked: Option<&std::collections::BTreeSet<String>>) -> Option<TrustStore> {
        match &self.source {
            Source::Following { trust } => trust.is_readable().then(|| trust.clone()),
            Source::Local { authority, .. } => {
                let revoked = revoked?;
                let mut store = TrustStore::with_keys(&[*authority], &Role::authority());
                store.revoked_envelopes = revoked.iter().filter(|id| id.len() == 64).filter_map(|id| Hex64::try_from(id.as_str()).ok()).collect();
                Some(store)
            }
        }
    }

    fn legacy(&self) -> bool {
        matches!(self.source, Source::Local { .. })
    }

    /// (state, record) of a request's grant header values.
    pub fn read(&self, values: &[&str], path_class: &str, method_class: &str) -> (&'static str, Option<GrantRecord>) {
        if values.is_empty() {
            return ("none", None);
        }
        if values.len() != 1 || values[0].chars().count() > MAX_VALUE {
            return ("invalid", None);
        }
        let stripped = values[0].trim_matches(prismpath_rs::reading::pystr::is_space);
        let Some((head, tail)) = stripped.split_once('.') else { return ("invalid", None) };
        // each part is one or more base64url characters, which an empty part is not
        let (Some(first), Some(second)) = (base64::decode_url(head).filter(|_| !head.is_empty()), base64::decode_url(tail).filter(|_| !tail.is_empty())) else {
            return ("invalid", None);
        };
        if first.starts_with(env::MAGIC) {
            return self.read_envelope(&first, &second, path_class, method_class);
        }
        if !self.legacy() {
            return ("invalid", None); // L2: a home under distribution reads no older form
        }
        self.read_older(&first, &second, path_class, method_class)
    }

    // ------------------------------------------------------------------ a grant envelope (GR1 to GR3)

    fn read_envelope(&self, sealed: &[u8], body: &[u8], path_class: &str, method_class: &str) -> (&'static str, Option<GrantRecord>) {
        let revoked = if self.legacy() { self.revoked() } else { None };
        let trust = self.trust(revoked.as_ref());
        let now = (self.clock)() as i64;
        let Some(trust) = trust else {
            // a revocation list that cannot be read revokes everything, but the record still names a grant whose signature counted
            let readable = if self.legacy() { self.trust(Some(&Default::default())) } else { None };
            let verdict = readable.map(|store| self.verify(sealed, body, &store, now));
            return ("invalid", record_of(sealed, verdict.as_ref()));
        };
        let verdict = self.verify(sealed, body, &trust, now);
        let record = record_of(sealed, Some(&verdict));
        let time_now = now.max(trust.time_floor);
        if verdict.cause.is_none() {
            let covers = verdict.envelope.as_ref().is_some_and(|envelope| self.covers(envelope, body, path_class, method_class, time_now));
            return (if covers { "valid" } else { "invalid" }, record);
        }
        if verdict.cause.as_deref() == Some(EXPIRED) {
            if let Some(envelope) = &verdict.envelope {
                // expired only when the grant is all a valid one is except for its time: read again just before it ended
                let before = envelope.expires - 1;
                let mut earlier = trust.clone();
                earlier.time_floor = 0;
                let again = self.verify(sealed, body, &earlier, before);
                if again.cause.is_none() && again.envelope.as_ref().is_some_and(|held| self.covers(held, body, path_class, method_class, before)) {
                    return ("expired", record);
                }
            }
        }
        ("invalid", record)
    }

    /// GR2: V2 to V7 and V9 for a grant, on this gateway's kind and stream.
    fn verify(&self, sealed: &[u8], body: &[u8], trust: &TrustStore, now: i64) -> GrantVerdict {
        let nothing = |cause: &str| GrantVerdict { cause: Some(cause.to_string()), envelope: None };
        let (envelope_bytes, entries) = match env::unseal(sealed) {
            Ok(unsealed) => unsealed,
            Err(refused) => return nothing(refused.cause),
        };
        let bound = crate::dist::envelope::MAX_BODY.max(crate::dist::TRUST_BOUND);
        if i64::try_from(body.len()).map_or(true, |length| length > bound) {
            return nothing(TOO_LARGE);
        }
        let message = env::signed_message(envelope_bytes);
        let counted = trust.counting(&entries, &message, AUTHORITY);
        if !counted.ok() {
            return GrantVerdict { cause: counted.cause, envelope: None };
        }
        let envelope = match env::read(envelope_bytes) {
            Ok(envelope) => envelope,
            Err(refused) => return nothing(refused.cause),
        };
        let with = |cause: Option<&str>, envelope: Envelope| GrantVerdict { cause: cause.map(str::to_string), envelope: Some(envelope) };
        // an install kind or an answer is read by its own rules, which a gateway has no install part to apply
        if envelope.artifact.is_install() || envelope.artifact == ArtifactKind::OperatorAnswer {
            return with(Some(crate::dist::UNKNOWN_KEY), envelope);
        }
        // GR2: a grant, for this gateway, on its stream
        if envelope.artifact != ArtifactKind::Grant || !envelope.targets.contains(&TargetKind::Gateway) || envelope.stream != self.stream {
            return with(Some(TARGET_MISMATCH), envelope);
        }
        if envelope.body_size > crate::dist::envelope::MAX_BODY {
            return with(Some(TOO_LARGE), envelope);
        }
        let time = now.max(trust.time_floor);
        if envelope.not_before - time > SKEW {
            return with(Some(NOT_YET_VALID), envelope);
        }
        if envelope.expires != 0 && time >= envelope.expires {
            return with(Some(EXPIRED), envelope);
        }
        if trust.revoked_envelopes.contains(&envelope.envelope_id()) || trust.revoked_policies.contains(&envelope.policy_sha256) {
            return with(Some(REVOKED), envelope);
        }
        if i64::try_from(body.len()).ok() != Some(envelope.body_size) || Hex64::of(body) != envelope.body_sha256 {
            return with(Some(BODY_MISMATCH), envelope);
        }
        with(None, envelope)
    }

    /// GR1 and the reading of section 13 beyond the verifier: the grant's form, `seq` 1, a lifetime of at most
    /// MAX_LIFETIME, the policy this gateway runs, in force at `now`, and the classes of this request.
    fn covers(&self, envelope: &Envelope, body: &[u8], path_class: &str, method_class: &str, now: i64) -> bool {
        let Ok(classes) = read_grant(body) else { return false };
        if envelope.seq != 1 || envelope.expires == 0 || envelope.not_before >= envelope.expires || envelope.expires - envelope.not_before > MAX_LIFETIME {
            return false;
        }
        if envelope.policy_sha256.as_str() != self.policy_sha256 || now < envelope.not_before {
            return false;
        }
        classes.path_classes.iter().any(|name| name == path_class) && classes.method_classes.iter().any(|name| name == method_class)
    }

    // ------------------------------------------------------------------ the older form (L3)

    fn read_older(&self, body: &[u8], signature: &[u8], path_class: &str, method_class: &str) -> (&'static str, Option<GrantRecord>) {
        let Source::Local { authority, key_id, legacy, .. } = &self.source else { return ("invalid", None) };
        let Some(doc) = older_document(body, key_id) else { return ("invalid", None) };
        if !crate::verify_ed25519(authority, &[GRANT_DOMAIN, body].concat(), signature) {
            return ("invalid", None);
        }
        let record = GrantRecord { grant_id: doc.grant_id.clone(), grant_sha256: crate::sha256_hex(body) };
        let revoked = self.revoked();
        if doc.policy_sha256 != self.policy_sha256 || revoked.as_ref().is_none_or(|ids| ids.contains(&doc.grant_id)) {
            return ("invalid", Some(record));
        }
        if !doc.path_classes.iter().any(|name| name == path_class) || !doc.method_classes.iter().any(|name| name == method_class) {
            return ("invalid", Some(record));
        }
        let now = (self.clock)() as i64;
        if now < doc.not_before {
            return ("invalid", Some(record));
        }
        if now >= doc.expires {
            return ("expired", Some(record));
        }
        if let Some(log) = legacy {
            log(&record.grant_sha256, key_id);
        }
        ("valid", Some(record))
    }
}

struct GrantVerdict {
    cause: Option<String>,
    envelope: Option<Envelope>,
}

/// What the journal line keeps of a grant whose signatures counted (V3 passed and the envelope read).
fn record_of(sealed: &[u8], verdict: Option<&GrantVerdict>) -> Option<GrantRecord> {
    let envelope = verdict?.envelope.as_ref()?;
    Some(GrantRecord { grant_id: envelope.envelope_id().to_string(), grant_sha256: crate::sha256_hex(sealed) })
}

fn read_revoked(path: &std::path::Path) -> Option<std::collections::BTreeSet<String>> {
    let raw = std::fs::read(path).ok()?;
    if !raw.is_ascii() {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    let ids: Vec<&str> = text.split('\n').map(|line| line.trim_matches(prismpath_rs::reading::pystr::is_space)).filter(|line| !line.is_empty()).collect();
    ids.iter().all(|id| is_revoked_id(id)).then(|| ids.into_iter().map(str::to_string).collect())
}

struct OlderGrant {
    grant_id: String,
    policy_sha256: String,
    path_classes: Vec<String>,
    method_classes: Vec<String>,
    not_before: i64,
    expires: i64,
}

/// `document_ok` of a document of the older form, held to its canonical spelling and to this gateway's key.
fn older_document(body: &[u8], key_id: &str) -> Option<OlderGrant> {
    let doc = canon2::read(body).ok()?;
    if canon2::write(&doc).ok()?.as_slice() != body {
        return None;
    }
    let value = doc.to_json();
    let object = value.as_object()?;
    let mut names: Vec<&str> = object.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names != OLDER_KEYS || object["format"] != FORMAT {
        return None;
    }
    let text = |name: &str| object[name].as_str().map(str::to_string);
    let grant_id = text("grant_id").filter(|id| anchored(id, |id| is_lower_hex(id, 32)))?;
    let (held_key, policy_sha256) = (text("key_id")?, text("policy_sha256")?);
    if !anchored(&held_key, |id| is_lower_hex(id, 64)) || !anchored(&policy_sha256, |id| is_lower_hex(id, 64)) || held_key != key_id {
        return None;
    }
    let time = |name: &str| object[name].as_i64().filter(|value| *value >= 0);
    let (not_before, expires) = (time("not_before")?, time("expires")?);
    if !(not_before < expires && expires <= not_before + MAX_LIFETIME) {
        return None;
    }
    let list = |name: &str, allowed: Option<&[&str]>, what: &str| -> Option<Vec<String>> {
        let values: Vec<&str> = object[name].as_array()?.iter().map(|item| item.as_str()).collect::<Option<_>>()?;
        let checked = class_list(&values, allowed, what).ok()?;
        (checked.iter().map(String::as_str).eq(values.iter().copied())).then_some(checked)
    };
    let path_classes = list("path_classes", None, "path class")?;
    let method_classes = list("method_classes", Some(&METHOD_CLASSES), "method class")?;
    Some(OlderGrant { grant_id, policy_sha256, path_classes, method_classes, not_before, expires })
}

/// Add `grant_id` to the revocation list `path` of a home that holds its authority key; false when it was already
/// there. A home that follows a stream takes its revocations from the signed list alone (GR3).
pub fn revoke(path: &std::path::Path, grant_id: &str) -> Result<bool, GrantError> {
    if !is_revoked_id(grant_id) {
        return Err(GrantError(format!("{grant_id:?} is not a grant id (64 lower case hex digits, or 32 for an older grant)")));
    }
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    if existing.split_whitespace().any(|held| held == grant_id) {
        return Ok(false);
    }
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path).map_err(|error| GrantError(error.to_string()))?;
    file.write_all(format!("{grant_id}\n").as_bytes()).and_then(|()| file.sync_all()).map_err(|error| GrantError(error.to_string()))?;
    Ok(true)
}
