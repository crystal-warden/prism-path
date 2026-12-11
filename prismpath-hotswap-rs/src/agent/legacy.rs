// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The older attestation of a home's policy, `prismpath.core-image/1` (`onion.home.load_checked`, the older form of
//! L3 in the distribution spec): a signed statement that names the image and the authority key, which is read, and a
//! signed `legacy_form` event in the home's own audit log each time it is, as Python writes it.

use std::path::Path;

use ed25519_dalek::VerifyingKey;
use prismpath_rs::canon2::{self, Doc};
use serde_json::json;

use super::home::{error, AgentError};
use crate::audit_log::{AuditLog, AuditOptions};
use crate::keys::{FileKey, Signer};
use crate::run_store::Lock;

/// `core_evidence.IMAGE_FORMAT` and `IMAGE_DOMAIN`.
const IMAGE_FORMAT: &str = "prismpath.core-image/1";
const IMAGE_DOMAIN: &[u8] = b"prismpath.core-image/1\x00";
/// `legacy.AUDIT_FILE`, `ACTOR` and `EVENT`.
const AUDIT_FILE: &str = "audit.log";
const ACTOR: &str = "distribution";
const EVENT: &str = "legacy_form";

fn member<'a>(members: &'a [(String, Doc)], name: &str) -> Option<&'a Doc> {
    members.iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

/// The older attestation `record` of `image`, checked as `load_checked` checks it: it names this image and the
/// authority key, and its signature holds under the authority key. A read that passes is written down in the home's
/// audit log, signed with the instance key.
pub fn check(home: &Path, record: &[u8], image: &[u8], authority: &VerifyingKey, instance: &FileKey) -> Result<(), AgentError> {
    let end = record.iter().rposition(|byte| *byte != b'\n').map_or(0, |at| at + 1);
    let statement = canon2::read(&record[..end]).map_err(|failure| error(format!("canon/2 {}", failure.rule())))?;
    let authority_id = crate::sha256_hex(authority.as_bytes());
    let digest = crate::sha256_hex(image);
    let names_this = match &statement {
        Doc::Obj(members) => {
            member(members, "format") == Some(&Doc::Str(IMAGE_FORMAT.to_string()))
                && member(members, "key_id") == Some(&Doc::Str(authority_id.clone()))
                && member(members, "image_sha256") == Some(&Doc::Str(digest.clone()))
        }
        _ => false,
    };
    if !names_this {
        return Err(error("the recorded policy's attestation does not name this policy and authority key"));
    }
    let Doc::Obj(members) = &statement else { return Err(error("the recorded policy's attestation does not name this policy and authority key")) };
    let mut message = IMAGE_DOMAIN.to_vec();
    message.extend_from_slice(image);
    let holds = match member(members, "sig") {
        Some(Doc::Str(sig)) => crate::pyval::from_hex(sig)
            .is_some_and(|signature| ed25519_dalek::Signature::from_slice(&signature).is_ok_and(|signature| authority.verify_strict(&message, &signature).is_ok())),
        _ => false,
    };
    if !holds {
        return Err(error("the recorded policy's attestation signature does not verify"));
    }
    record_read(home, &digest, &authority_id, instance)
}

/// `legacy.record_at`: append the `legacy_form` event under the log's lock and sign it with the instance key.
fn record_read(home: &Path, digest: &str, authority_id: &str, instance: &FileKey) -> Result<(), AgentError> {
    let path = home.join(AUDIT_FILE);
    let _lock = Lock::take(&home.join(format!("{AUDIT_FILE}.lock"))).map_err(|failure| error(failure.to_string()))?;
    let key = FileKey::from_signing_key(instance.signing_key().clone());
    let options = AuditOptions { instance_key: Some(Box::new(key) as Box<dyn Signer>), sign_appends: true, ..AuditOptions::default() };
    let mut log = AuditLog::open(&path, options).map_err(|failure| error(failure.to_string()))?;
    let data = json!({"form": IMAGE_FORMAT, "reader": "agent.load_checked", "sha256": digest, "key_id": authority_id});
    log.append(ACTOR, EVENT, data).map_err(|failure| error(failure.to_string()))?;
    Ok(())
}
