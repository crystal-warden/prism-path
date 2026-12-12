// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The agent home the hook reads before it decides anything (`prismpath/onion/home.py`, `load_checked`, and the
//! check of `prismpath/agent/manifest_home.py` that a home holds no manifest).
//!
//! A home that holds its own authority key keeps two key pairs, the recorded policy image and its attestation, a sealed
//! `policy.core` distribution envelope signed with the authority key. Every call loads all of it again and checks it,
//! and a home that does not verify decides nothing. The home of a stream follower is read by `follower.rs`, a recorded
//! policy manifest by `manifest.rs` and the older `prismpath.core-image/1` attestation by `legacy.rs`. A zone file is
//! Python's to read, and this reader gives a sentence that says so, which is a deny and never an allow.

use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use prismpath_rs::canon2::Doc;

use super::legacy;
use super::manifest;
use super::information_points::{dominance_failure, implied_information_points};
use super::tables::{AGENT_DOMAIN_JSON, CLASSIFIER_FIELDS, PARSE_DOMAIN_JSON};
use crate::core_image::{Policy, ReadingDomain};
use crate::dist::envelope;
use crate::dist::{ArtifactKind, Meta, TargetKind, EXPIRED, NOT_YET_VALID, SIG_INVALID};
use crate::keys::{check_separation, load_public, FileKey, Signer};

/// Something the person can fix; the message says what (`onion.home.AgentError`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentError(pub String);

impl std::fmt::Display for AgentError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for AgentError {}

pub(crate) fn error(message: impl Into<String>) -> AgentError {
    AgentError(message.into())
}

pub const POLICY_FILE: &str = "policy.core.json";
pub const ATTESTATION_FILE: &str = "policy.attestation.json";
pub const RUNS_DIR: &str = "runs";
pub const KEY_ROLES: [&str; 2] = ["authority", "instance"];
/// How far a signed envelope's start may be ahead of the clock (section 7 of the distribution spec).
const SKEW_SECONDS: i64 = 300;

/// The variables of the process that move the agent home and the workspace, and its working directory
/// (`config_dir(env)` and `claude_code.workspace_for` read them).
#[derive(Debug, Clone, Default)]
pub struct Environment {
    pub home: Option<String>,
    pub user_profile: Option<String>,
    pub xdg_config_home: Option<String>,
    pub project_dir: Option<String>,
    pub working_directory: String,
}

impl Environment {
    pub fn from_process() -> Environment {
        let variable = |name: &str| std::env::var(name).ok();
        Environment {
            home: variable("HOME"),
            user_profile: variable("USERPROFILE"),
            xdg_config_home: variable("XDG_CONFIG_HOME"),
            project_dir: variable("CLAUDE_PROJECT_DIR"),
            working_directory: std::env::current_dir().map(|path| path.to_string_lossy().into_owned()).unwrap_or_else(|_| "/".to_string()),
        }
    }

    /// The home directory of the user: `HOME`, else `USERPROFILE`, else the root, where Python asks the password file.
    pub fn user_home(&self) -> String {
        [&self.home, &self.user_profile].into_iter().flatten().find(|text| !text.is_empty()).cloned().unwrap_or_else(|| "/".to_string())
    }

    /// `config_dir`: `<config>/prismpath/agent`.
    pub fn config_dir(&self) -> PathBuf {
        let home = PathBuf::from(self.user_home());
        let base = if cfg!(target_os = "macos") {
            home.join("Library").join("Application Support")
        } else {
            match self.xdg_config_home.as_deref() {
                Some(xdg) if Path::new(xdg).is_absolute() => PathBuf::from(xdg),
                _ => home.join(".config"),
            }
        };
        base.join("prismpath").join("agent")
    }
}

/// The agent's reading domain, read from the generated table.
pub fn agent_domain() -> ReadingDomain {
    let document: serde_json::Value = serde_json::from_str(AGENT_DOMAIN_JSON).expect("the generated agent domain is JSON");
    ReadingDomain::from_json(&document).expect("the generated agent domain is a reading domain")
}

/// `sha256` of a file, hex, or None when it is not a file.
fn file_digest(path: &Path) -> Option<String> {
    path.is_file().then(|| std::fs::read(path).ok()).flatten().map(|bytes| crate::sha256_hex(&bytes))
}

/// A home that follows a stream: its PEP store holds a trust store.
pub fn is_distributed(home: &Path) -> bool {
    home.join("dist").join("trust.json").is_file()
}

/// The sealed envelope of the recorded policy checked as the verifier's V2 to V9 check it, for a home that holds its
/// own authority key (`onion.home.check_sealed`). Returns the envelope's sequence number and the manifest hash its
/// `meta` names, "" for none.
fn check_sealed(sealed: &[u8], image: &[u8], authority: &VerifyingKey, now: i64) -> Result<(i64, String), AgentError> {
    let unreadable = |cause: &str| error(format!("the recorded policy's attestation envelope does not read ({cause})"));
    let (envelope_bytes, entries) = envelope::unseal(sealed).map_err(|refused| unreadable(refused.cause))?;
    let read = envelope::read(envelope_bytes).map_err(|refused| unreadable(refused.cause))?;
    let local_kinds = read.targets.iter().filter(|kind| matches!(kind, TargetKind::Agent | TargetKind::Gateway)).count();
    if read.artifact != ArtifactKind::PolicyCore || local_kinds != 1 {
        return Err(error("the recorded policy's attestation envelope is not a policy.core for an agent or gateway home"));
    }
    let message = envelope::signed_message(envelope_bytes);
    let signed = entries.iter().any(|entry| {
        ed25519_dalek::Signature::from_slice(&entry.signature).is_ok_and(|signature| authority.verify_strict(&message, &signature).is_ok())
    });
    let digest = crate::sha256_hex(image);
    let cause = if !signed {
        Some(SIG_INVALID)
    } else if read.not_before - now > SKEW_SECONDS {
        Some(NOT_YET_VALID)
    } else if now >= read.expires {
        Some(EXPIRED)
    } else if image.len() as i64 != read.body_size || read.body_sha256.as_str() != digest || read.policy_sha256.as_str() != digest {
        Some("image:sha256-mismatch")
    } else {
        None
    };
    if let Some(cause) = cause {
        return Err(error(format!("the recorded policy's attestation envelope does not verify under the authority key ({cause})")));
    }
    let named = match read.form() {
        Meta::PolicyCore(meta) => meta.manifest_sha256.as_ref().map(|hash| hash.as_str().to_string()).unwrap_or_default(),
        _ => String::new(),
    };
    Ok((read.seq, named))
}

/// The agent's reading domain with the evidence fields of the `parse` information point, read from the generated table
/// (`fields.agent_domain(("parse",))`).
pub fn parse_domain() -> ReadingDomain {
    let document: serde_json::Value = serde_json::from_str(PARSE_DOMAIN_JSON).expect("the generated parse domain is JSON");
    ReadingDomain::from_json(&document).expect("the generated parse domain is a reading domain")
}

/// The names of the fields an image declares.
fn declared_names(image: &Doc) -> Vec<String> {
    let Doc::Obj(members) = image else { return Vec::new() };
    match members.iter().find(|(name, _)| name == "fields") {
        Some((_, Doc::Obj(declared))) => declared.iter().map(|(name, _)| name.clone()).collect(),
        _ => Vec::new(),
    }
}

/// The information points an image reads the evidence of (`manifest_home.implied_information_points`), and only if the Rust
/// hook builds them: the `parse` point, whose fields the hook never supplies, so each reads its restrictive value exactly as
/// the Python hook reads it. A field of any other point is not built here, and the image is refused as it was before.
pub(crate) fn implied_of(image: &Doc) -> Vec<String> {
    implied_information_points(&declared_names(image))
}

/// Whether every field an image declares beyond the classifier's belongs to the `parse` point.
fn reads_parse_only(image: &Doc) -> bool {
    let implied = implied_of(image);
    implied == ["parse"]
        && declared_names(image).iter().all(|name| CLASSIFIER_FIELDS.contains(&name.as_str()) || super::information_points::catalog().get(name).is_some_and(|field| field.information_point == "parse"))
}

/// The reading domain an image is read under: the agent's with the `parse` point when the image reads its evidence, else the
/// agent's own. An image that reads any other point is read under the agent's, where its fields are outside the domain.
pub(crate) fn domain_of(image: &[u8]) -> ReadingDomain {
    let bare = image.strip_suffix(b"\n").unwrap_or(image);
    match prismpath_rs::canon2::read(bare) {
        Ok(document) if reads_parse_only(&document) => parse_domain(),
        _ => agent_domain(),
    }
}

/// An image that declares a field the classifier does not read declares an information point's evidence, and only the
/// `parse` point is built here: any other is refused, which is a deny and never an allow.
pub(crate) fn check_classifier_fields(image: &Doc) -> Result<(), AgentError> {
    if declared_names(image).iter().any(|name| !CLASSIFIER_FIELDS.contains(&name.as_str())) {
        return Err(error("the home's policy reads an information point's evidence, which the Rust hook does not read except for the parse point; decide with the Python hook"));
    }
    Ok(())
}

/// The policy an agent home decides with, built from `image`: the image read, held to the fields the classifier produces
/// and those of the `parse` point, bound to the agent's reading domain, and, when it reads the `parse` point, held to the
/// dominance check (`manifest_home.policy`, `manifest_home.governed`).
pub(crate) fn policy_of(image: &[u8]) -> Result<Policy, AgentError> {
    let bare = image.strip_suffix(b"\n").unwrap_or(image);
    let document = prismpath_rs::canon2::read(bare).map_err(|failure| error(format!("the recorded policy does not read ({})", failure.rule())))?;
    if !reads_parse_only(&document) {
        return policy_of_classifier_fields(image);
    }
    let policy = Policy::new(image, parse_domain()).map_err(|failure| error(failure.to_string()))?;
    match dominance_failure(&policy, &implied_of(&document)) {
        Some(why) => Err(error(why)),
        None => Ok(policy),
    }
}

/// The policy of an image that reads the classifier's fields alone: what a home that follows a stream is built with.
pub(crate) fn policy_of_classifier_fields(image: &[u8]) -> Result<Policy, AgentError> {
    let bare = image.strip_suffix(b"\n").unwrap_or(image);
    let document = prismpath_rs::canon2::read(bare).map_err(|failure| error(format!("the recorded policy does not read ({})", failure.rule())))?;
    check_classifier_fields(&document)?;
    Policy::new(image, agent_domain()).map_err(|failure| error(failure.to_string()))
}

/// The policy a hook decides under and the key files its runs are sealed with.
#[derive(Debug)]
pub struct Checked {
    pub policy: Policy,
    /// What the home's recorded manifest adds to the policy: the names it protects.
    pub terms: manifest::Terms,
}

fn declares(image: &Doc, field: &str) -> bool {
    let Doc::Obj(members) = image else { return false };
    matches!(members.iter().find(|(name, _)| name == "fields"), Some((_, Doc::Obj(declared))) if declared.iter().any(|(name, _)| name == field))
}

/// `onion.home.load_checked` and the manifest check of `decide.load_checked`: both key pairs present and read, the
/// instance key not the authority key, and the recorded policy's attestation verified under the authority key at
/// `now` (Unix seconds). The error is what the hook answers a deny with.
pub fn load_checked(home: &Path, now: i64) -> Result<Checked, AgentError> {
    if is_distributed(home) {
        return super::follower::load_checked(home, now);
    }
    for role in KEY_ROLES {
        for name in [format!("{role}.key"), format!("{role}.pub")] {
            if !home.join(&name).is_file() {
                return Err(error(format!("no {role} key at {}; run `prismpath agent init`", home.join(&name).display())));
            }
        }
    }
    let authority_raw = load_public(home.join("authority.pub")).map_err(|failure| error(failure.to_string()))?;
    let authority = VerifyingKey::from_bytes(&authority_raw).map_err(|failure| error(failure.to_string()))?;
    let authority_id = crate::sha256_hex(&authority_raw);
    FileKey::load(home.join("authority.key")).map_err(|failure| error(failure.to_string()))?; // the private half must read too
    let instance = FileKey::load(home.join("instance.key")).map_err(|failure| error(failure.to_string()))?;
    if Some(instance.key_id()) != file_digest(&home.join("instance.pub")) {
        return Err(error("instance.key and instance.pub are not one key pair"));
    }
    check_separation(Some(&instance), std::slice::from_ref(&authority_id)).map_err(error)?;
    let (policy_path, attestation_path) = (home.join(POLICY_FILE), home.join(ATTESTATION_FILE));
    if !policy_path.is_file() || !attestation_path.is_file() {
        return Err(error(format!("no recorded policy in {}; run `prismpath agent init`", home.display())));
    }
    let image = std::fs::read(&policy_path).map_err(|failure| error(failure.to_string()))?;
    let record = std::fs::read(&attestation_path).map_err(|failure| error(failure.to_string()))?;
    let (generation, named) = if record.starts_with(envelope::MAGIC) {
        check_sealed(&record, &image, &authority, now)?
    } else {
        // the older form names no manifest and goes with no floor (`attested_state`)
        legacy::check(home, &record, &image, &authority, &instance)?;
        (1, String::new())
    };
    let bare = image.strip_suffix(b"\n").unwrap_or(&image);
    let document = prismpath_rs::canon2::read(bare).map_err(|failure| error(format!("the recorded policy does not read ({})", failure.rule())))?;
    let policy = policy_of(&image)?;
    let facts = manifest::ImageFacts { sha256: crate::sha256_hex(bare), declares_zone_reach: declares(&document, "zone_reach"), implied_information_points: implied_of(&document) };
    let terms = manifest::recorded(home, &authority_raw, &facts, &manifest::Attested { named, generation }, now).map_err(error)?;
    Ok(Checked { policy, terms })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(fields: &[&str]) -> Doc {
        let mut sorted = fields.to_vec();
        sorted.sort_unstable();
        let members: Vec<String> = sorted.iter().map(|name| format!("\"{name}\":{{}}")).collect();
        prismpath_rs::canon2::read(format!("{{\"fields\":{{{}}}}}", members.join(",")).as_bytes()).expect("a canon/2 document")
    }

    // The Python hook builds an information point for a field the classifier does not produce. This reader does
    // not, so the whole home is refused, and the refusal names the Python hook as the one that decides it.
    #[test]
    fn an_image_that_declares_an_evidence_field_is_refused_and_the_words_name_the_python_hook() {
        let field = CLASSIFIER_FIELDS.first().copied().expect("the classifier produces fields");
        assert!(check_classifier_fields(&image(&[field])).is_ok());
        let refusal = check_classifier_fields(&image(&[field, "an_information_point_field"])).expect_err("a refusal");
        assert!(refusal.to_string().contains("which the Rust hook does not read except for the parse point; decide with the Python hook"), "{refusal}");
    }
}
