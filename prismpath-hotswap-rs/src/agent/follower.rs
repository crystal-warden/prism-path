// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The home of a stream follower, read by a process that is not its PEP (`prismpath/distribution/pep_release.py`,
//! `read_release_in_force`, `read_fallback` and `read_committed_release`, with `onion.home.load_distributed` and
//! `agent.dist_kind.held_floor`).
//!
//! A home that follows a stream holds its instance key and no authority key. Its PEP keeps what it committed in
//! `dist/`: the anchor, the trust store, the counter, the floor, the setting and the active record, with every
//! envelope of the release as a blob. Every call of the hook reads all of it again and holds the release to what
//! the PEP holds it to, so a release that was revoked, replaced below a raised floor, or has expired decides
//! nothing. When no release stands and the PEP holds a fallback policy, the fallback set decides in its place.
//!
//! ```text
//! load_installed        the install part (the action floor, the fallback policy, the ceiling) as a start reads it
//! held_floor            the action floor the PEP holds, none while no ceiling is held or known lost
//! read_release_in_force the active release, held to its standing at `now`
//! read_committed_release it, or the fallback set when no release decides
//! load_distributed      the policy that decides, with the release it came from
//! ```
//!
//! A release or a ceiling that holds `agent.zones` is not read here, since the zone file is not an artifact kind of
//! this crate yet: the home is refused with a sentence that says so, which is a deny and never an allow.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use prismpath_rs::canon2;
use serde_json::{json, Map, Value};

use super::home::{error, is_distributed, policy_of_classifier_fields, AgentError, Checked, KEY_ROLES};
use super::install_read::{HeldSet, Installed, CEILING_KIND, FALLBACK_KIND, FLOOR_KIND};
use super::manifest::Terms;
use super::tables::AGENT_DOMAIN_JSON;
use crate::core_image::Policy;
use crate::dist::envelope::{self as env, Entry};
use crate::dist::pep::{HeldDoc, Release, ReleaseDoc};
use crate::dist::trust::{read_anchor, TrustStore};
use crate::dist::{Hex64, Refused, Stream, AUTHORITY, BAD_FORMAT};
use crate::keys::FileKey;

const POLICY_LAPSED: &str = "dist:policy-lapsed";
const UNKNOWN_KEY: &str = "dist:unknown-key";
const FLOOR_LOST: &str = "dist:floor-lost";
const REVOKED: &str = "dist:revoked";
const EXPIRED: &str = "dist:expired";
const COUNTER_FORMAT: &str = "prismpath.dist-counter/1";
const FLOOR_FORMAT: &str = "prismpath.dist-floor/1";
const SETTING_FORMAT: &str = "prismpath.dist-setting/1";
const ACTIVE_FORMAT: &str = "prismpath.dist-active/1";
const MAX_SEQ: i64 = canon2::EXACT_LIMIT;

/// `<home>/dist`, the PEP's store.
pub fn dist_dir(home: &Path) -> PathBuf {
    home.join("dist")
}

/// `<home>/dist/install`, where the install part, the rate counts and the floor's receipts are kept.
pub fn install_dir(home: &Path) -> PathBuf {
    dist_dir(home).join("install")
}

fn text_of(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The hash of the domain an agent PEP is built with (`install_record.kind_domain_sha256`): the values the
/// classifier produces for each category.
fn domain_sha256() -> Hex64 {
    let domain: Value = serde_json::from_str(AGENT_DOMAIN_JSON).expect("the generated agent domain is JSON");
    let document = json!({"kind": "agent", "categories": domain["categories"]});
    let bytes = canon2::write_json(&document).expect("the agent domain has a canon/2 form");
    Hex64::of(&bytes)
}

/// SI3: the instance public key a home keeps beside its `dist/` (`instance.pub`, 32 raw bytes), so a reader in
/// another process takes only this node's witness.
fn home_node(home: &Path) -> Option<[u8; 32]> {
    let raw = std::fs::read(home.join("instance.pub")).ok()?;
    <[u8; 32]>::try_from(raw.as_slice()).ok()
}

/// `install.load_installed`: the install part over `<home>/dist` read as a start reads it (IS10) and held to the
/// domain an agent PEP is built with (P4, CL4). Nothing is written.
pub fn load_installed(home: &Path) -> Installed {
    let mut installed = Installed::load(&dist_dir(home), home_node(home));
    installed.hold_domain(&domain_sha256());
    installed
}

/// IS3: the PEP holds a ceiling, or knows the one it held is lost. Until then a fallback set is refused, a fallback
/// policy it holds does not decide and an action floor it holds allows nothing.
fn ceiling_bound(installed: &Installed) -> bool {
    installed.held_unchecked(CEILING_KIND).is_some() || installed.ceiling_lost || installed.record_lost
}

/// `dist_kind.held_floor`: the action floor the home's PEP holds, read as a start reads it (IS10), or None when it
/// holds none, its install record is lost or of another domain, or the PEP holds no ceiling and does not know one is
/// lost (IS3). The install part comes beside it.
pub fn held_floor(home: &Path) -> (Option<HeldSet>, Installed) {
    let installed = load_installed(home);
    if installed.record.is_none() || installed.record_lost || !ceiling_bound(&installed) {
        return (None, installed);
    }
    let floor = installed.held_unchecked(FLOOR_KIND).cloned();
    (floor, installed)
}

/// The names `agent.zones` protects in the ceiling, none when it holds no zone file. A ceiling that holds one is not
/// read here, so the home is refused (see the module).
pub fn ceiling_names(installed: &Installed) -> Result<Vec<String>, AgentError> {
    if installed.held_unchecked(CEILING_KIND).is_some_and(|set| set.bodies.contains_key("agent.zones")) {
        return Err(error("the home's ceiling holds agent.zones, which the Rust hook does not read; decide with the Python hook"));
    }
    Ok(Vec::new())
}

// ------------------------------------------------------------------ the store

fn blob(dist: &Path, name: &Hex64) -> Option<Vec<u8>> {
    std::fs::read(dist.join("blobs").join(name.as_str())).ok().filter(|data| Hex64::of(data) == *name)
}

/// The document `name` of format `form`, or `Refused` when it is missing or does not read (`DirStore.read`).
fn read_document(dist: &Path, name: &str, form: &str) -> Result<Map<String, Value>, Refused> {
    let raw = std::fs::read(dist.join(name)).map_err(|_| Refused::new(BAD_FORMAT, format!("{name} cannot be read")))?;
    let doc = canon2::read(&raw).map_err(|failure| Refused::new(BAD_FORMAT, format!("the {name} is not canon/2 ({})", failure.rule())))?;
    match doc.to_json() {
        Value::Object(members) if members.get("format").and_then(Value::as_str) == Some(form) && members.get("encoding").and_then(Value::as_str) == Some("canon/2") => Ok(members),
        _ => Err(Refused::new(BAD_FORMAT, format!("{name} is not {form}"))),
    }
}

/// A key the store holds signed the envelope, whatever that key's standing: a blob changed on disk is caught when it
/// is read back, and revocation and retirement are judged after the load.
fn signed_by_a_held_key(trust: &TrustStore, entries: &[Entry], message: &[u8]) -> bool {
    entries.iter().any(|entry| {
        trust.keys.get(&entry.key_id_hex()).is_some_and(|key| crate::verify_ed25519(&key.public.raw(), message, &entry.signature))
    })
}

/// `read_release`: a release document read back with every blob it names.
fn read_release(dist: &Path, trust: &TrustStore, doc: &ReleaseDoc) -> Result<Release, Refused> {
    let mut release = Release {
        stream: doc.stream.clone(),
        seq: doc.seq,
        policy_sha256: doc.policy_sha256.clone(),
        release: doc.release.clone(),
        replaces: doc.replaces.clone(),
        widens: doc.widens,
        held: BTreeMap::new(),
        envelopes: BTreeMap::new(),
        bodies: BTreeMap::new(),
        paths: BTreeMap::new(),
    };
    for (artifact, held) in &doc.held {
        let (Some(sealed), Some(body)) = (blob(dist, &held.sealed), blob(dist, &held.body)) else {
            return Err(Refused::new(BAD_FORMAT, format!("a blob of {artifact} is missing or not its name's")));
        };
        let (envelope_bytes, entries) = env::unseal(&sealed)?;
        let envelope = env::read(envelope_bytes)?;
        if envelope.envelope_id() != held.envelope_id || envelope.artifact != *artifact {
            return Err(Refused::new(BAD_FORMAT, format!("the blob of {artifact} is another envelope")));
        }
        if trust.is_readable() && !signed_by_a_held_key(trust, &entries, &env::signed_message(envelope_bytes)) {
            return Err(Refused::new(BAD_FORMAT, format!("the stored blob of {artifact} is not signed by a key the store holds")));
        }
        release.held.insert(*artifact, held.clone());
        release.envelopes.insert(*artifact, envelope);
        release.bodies.insert(*artifact, body);
        release.paths.insert(*artifact, text_of(&dist.join("blobs").join(held.body.as_str())));
    }
    Ok(release)
}

/// R5: a release still stands when no envelope of it is listed by id or policy hash, its `seq` is not below a floor a
/// revocation raised, and every envelope of it is still signed by a key that holds it up.
fn stands(dist: &Path, trust: &TrustStore, release: &Release) -> bool {
    let raised = Stream::try_from(release.stream.as_str()).ok().and_then(|stream| trust.floors.get(&stream).copied()).unwrap_or(0);
    if release.seq < raised {
        return false;
    }
    release.held.values().all(|held: &HeldDoc| {
        if trust.revoked_envelopes.contains(&held.envelope_id) || trust.revoked_policies.contains(&release.policy_sha256) {
            return false;
        }
        let Some(sealed) = blob(dist, &held.sealed) else { return false };
        let Ok((envelope_bytes, entries)) = env::unseal(&sealed) else { return false };
        trust.holds_up(&entries, &env::signed_message(envelope_bytes), AUTHORITY)
    })
}

/// Why an active release no longer decides at `time`: `dist:revoked` when it no longer stands, `dist:expired` when an
/// envelope of it has expired (X1), else None.
fn standing(dist: &Path, trust: &TrustStore, release: &Release, time: i64) -> Option<&'static str> {
    if !stands(dist, trust, release) {
        return Some(REVOKED);
    }
    release.envelopes.values().any(|envelope| envelope.expires != 0 && time >= envelope.expires).then_some(EXPIRED)
}

fn in_range(value: Option<&Value>, low: i64, high: i64) -> bool {
    value.and_then(Value::as_i64).is_some_and(|number| (low..=high).contains(&number))
}

/// `read_release_in_force`: the release the PEP over `home` has active, held to the tests the machine holds it to on
/// every entry point. `Refused`: `dist:floor-lost` when the anchor, the setting, the counter or the floor does not
/// read, `dist:unknown-key` when the trust store does not read, `dist:policy-lapsed` with nothing active, and the
/// cause of `standing` when the release no longer decides. A release past its expiry is refused here.
pub fn read_release_in_force(home: &Path, now: i64) -> Result<Release, Refused> {
    let dist = dist_dir(home);
    if !dist.join("anchor.json").exists() {
        return Err(Refused::new(POLICY_LAPSED, "the PEP is not provisioned"));
    }
    let trust = TrustStore::load(&text_of(&dist.join("trust.json")));
    if !trust.is_readable() {
        return Err(Refused::new(UNKNOWN_KEY, "the trust store cannot be read"));
    }
    let lost = || Refused::new(FLOOR_LOST, "the PEP's anchor, setting, counter or floor cannot be read");
    let anchored = std::fs::read(dist.join("anchor.json")).ok().and_then(|raw| read_anchor(&raw).ok()).ok_or_else(lost)?;
    let counter = read_document(&dist, "counter.json", COUNTER_FORMAT).map_err(|_| lost())?;
    let floor = read_document(&dist, "floor.json", FLOOR_FORMAT).map_err(|_| lost())?;
    let setting = read_document(&dist, "setting.json", SETTING_FORMAT).map_err(|_| lost())?;
    let counter_ok = in_range(counter.get("counter"), 0, MAX_SEQ);
    if !counter_ok || setting.get("expiry").is_none() || floor.get("stream").and_then(Value::as_str) != Some(anchored.stream.as_str()) || !in_range(floor.get("seq"), 0, MAX_SEQ) {
        return Err(lost());
    }
    let active = read_document(&dist, "active.json", ACTIVE_FORMAT).ok().and_then(|doc| doc.get("release").cloned());
    let doc = active.filter(|value| !value.is_null()).and_then(|value| serde_json::from_value::<ReleaseDoc>(value).ok());
    let release = doc.and_then(|doc| read_release(&dist, &trust, &doc).ok());
    let Some(release) = release else { return Err(Refused::new(POLICY_LAPSED, "no release is active")) };
    match standing(&dist, &trust, &release, now.max(trust.time_floor)) {
        Some(cause) => Err(Refused::new(cause, "the active release no longer decides")),
        None => Ok(release),
    }
}

/// `read_fallback`: the fallback set the PEP over `home` holds, in the shape of a release, or None. None too while the
/// PEP holds no ceiling and does not know one is lost, since its fallback policy does not decide then (IS3). The names a
/// fallback keeps protected are the zone files of the fallback and the ceiling and the last committed release's, none
/// of which this reader gives a release body, since the zone file is not an artifact kind here.
pub fn read_fallback(home: &Path) -> Option<Release> {
    let installed = load_installed(home);
    if installed.record_lost || !ceiling_bound(&installed) {
        return None;
    }
    let set = installed.held_unchecked(FALLBACK_KIND)?;
    let mut release = Release {
        stream: set.envelopes.values().next().map_or_else(String::new, |envelope| envelope.stream.clone()),
        seq: set.seq,
        policy_sha256: Hex64::try_from(set.policy_sha256.as_str()).ok()?,
        release: Hex64::try_from(set.release.as_str()).ok()?,
        replaces: crate::dist::MaybeHex64::try_from(set.replaces.clone()).ok()?,
        widens: set.widens,
        held: BTreeMap::new(),
        envelopes: BTreeMap::new(),
        bodies: BTreeMap::new(),
        paths: BTreeMap::new(),
    };
    for (name, (envelope_id, sealed, body)) in &set.statements {
        let Some(artifact) = crate::dist::ArtifactKind::from_name(name) else { continue };
        let held = HeldDoc { body: Hex64::try_from(body.as_str()).ok()?, envelope_id: Hex64::try_from(envelope_id.as_str()).ok()?, sealed: Hex64::try_from(sealed.as_str()).ok()? };
        let first = format!("{}/blobs/{body}", installed.dir);
        release.paths.insert(artifact, if Path::new(&first).exists() { first } else { format!("{}/blobs/{body}", installed.copy) });
        release.held.insert(artifact, held);
        release.envelopes.insert(artifact, set.envelopes[name].clone());
        release.bodies.insert(artifact, set.bodies[name].clone());
    }
    Some(release)
}

/// What decides a follower home: the active release, or the fallback set.
#[derive(Debug, Clone)]
pub struct Committed {
    pub release: Release,
    pub fallback: bool,
}

/// `read_committed_release`: the release in force, or the fallback set when no release decides and the PEP holds a
/// fallback policy (FB1).
pub fn read_committed_release(home: &Path, now: i64) -> Result<Committed, Refused> {
    match read_release_in_force(home, now) {
        Ok(release) => Ok(Committed { release, fallback: false }),
        Err(refused) => {
            if !dist_dir(home).join("anchor.json").exists() {
                return Err(refused);
            }
            match read_fallback(home) {
                Some(release) => Ok(Committed { release, fallback: true }),
                None => Err(refused),
            }
        }
    }
}

/// The policy of a home that follows a stream, with the release it was read from (`onion.home.load_distributed`).
/// The home holds its instance key and no authority key, and every envelope of the release is checked again.
pub fn load_distributed(home: &Path, now: i64) -> Result<(Policy, Committed), AgentError> {
    if ["authority.key", "authority.pub"].iter().any(|name| home.join(name).exists()) {
        return Err(error(format!("{} follows a stream and must hold no authority key; remove authority.key", home.display())));
    }
    for name in ["instance.key", "instance.pub"] {
        if !home.join(name).is_file() {
            return Err(error(format!("no instance key at {}; run `prismpath agent init --follow`", home.join(name).display())));
        }
    }
    debug_assert!(KEY_ROLES.contains(&"instance"));
    let instance = FileKey::load(home.join("instance.key")).map_err(|failure| error(failure.to_string()))?;
    let public = std::fs::read(home.join("instance.pub")).ok().map(|raw| crate::sha256_hex(&raw));
    if public.as_deref() != Some(crate::keys::Signer::key_id(&instance).as_str()) {
        return Err(error("instance.key and instance.pub are not one key pair"));
    }
    let committed = read_committed_release(home, now).map_err(|refused| error(format!("the home's release does not stand: {refused}")))?;
    if committed.release.bodies.keys().any(|artifact| artifact.name() == "agent.zones") {
        return Err(error("the home's release holds agent.zones, which the Rust hook does not read; decide with the Python hook"));
    }
    let image = committed
        .release
        .bodies
        .get(&crate::dist::ArtifactKind::PolicyCore)
        .ok_or_else(|| error("the home's release holds no policy.core"))?;
    let policy = policy_of_classifier_fields(image)?;
    Ok((policy, committed))
}

/// `onion.home.load_checked` and the manifest check of `decide.load_checked` for a home that follows a stream: the
/// committed release, every envelope of it read again, and no manifest, since a stream home holds no authority key
/// to verify one with.
pub fn load_checked(home: &Path, now: i64) -> Result<Checked, AgentError> {
    let (policy, _committed) = load_distributed(home, now)?;
    if holds_manifest_files(home) {
        return Err(error("a home that follows a stream and holds a policy manifest is read by the Python hook, not by the Rust hook"));
    }
    Ok(Checked { policy, terms: Terms::default() })
}

/// Whether the home keeps files of a policy manifest, which a stream home never holds when it was made by the
/// tools, and which only the Python hook reads.
pub fn holds_manifest_files(home: &Path) -> bool {
    ["manifest", "manifest.floor.json", "policy.attestation.json"].iter().any(|name| home.join(name).exists())
}

/// Whether the home follows a stream (`onion.home.is_distributed`).
pub fn follows(home: &Path) -> bool {
    is_distributed(home)
}

/// SI10: the sealed `policy.core` envelope the home's PEP holds, active or kept, whose body is `image`, else None
/// (`run_store._sealed_policy_core`).
pub fn sealed_policy_core(home: &Path, image: &[u8]) -> Option<Vec<u8>> {
    let dist = dist_dir(home);
    let wanted = Hex64::of(image);
    let doc = canon2::read(&std::fs::read(dist.join("active.json")).ok()?).ok()?.to_json();
    for member in ["release", "previous"] {
        let Some(sealed_name) = doc.get(member).and_then(|release| release.get("held")).and_then(|held| held.get("policy.core")).and_then(|held| held.get("sealed")).and_then(Value::as_str) else {
            continue;
        };
        let Ok(sealed) = std::fs::read(dist.join("blobs").join(sealed_name)) else { continue };
        let Ok((envelope_bytes, _entries)) = env::unseal(&sealed) else { continue };
        if env::read(envelope_bytes).is_ok_and(|envelope| envelope.body_sha256 == wanted) {
            return Some(sealed);
        }
    }
    None
}

/// SI10: the sealed install statement of the action floor the home's PEP holds whose `policy.core` body is `image`,
/// else None (`run_store._sealed_floor`).
pub fn sealed_floor(home: &Path, image: &[u8]) -> Option<Vec<u8>> {
    let installed = load_installed(home);
    let floor = installed.held_unchecked(FLOOR_KIND)?;
    let (_envelope_id, sealed_name, _body_name) = floor.statements.get("policy.core")?;
    if floor.bodies.get("policy.core").map(Vec::as_slice) != Some(image) {
        return None;
    }
    let dist = dist_dir(home);
    for directory in [dist.join("install").join("blobs"), dist.join("install-copy").join("blobs")] {
        let Ok(sealed) = std::fs::read(directory.join(sealed_name)) else { continue };
        if &crate::sha256_hex(&sealed) == sealed_name {
            return Some(sealed);
        }
    }
    None
}
