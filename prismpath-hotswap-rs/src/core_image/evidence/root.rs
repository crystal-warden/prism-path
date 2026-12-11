// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The run's root statement: one canon/2 line over every receipt, signed with the instance key
//! (`core_evidence.make_root_statement`, `core_evidence.verify_root_statement`).

use crate::core_image::document::{int_of, member, obj, text, unhex};
use crate::core_image::evidence::LOG_CORE_RUN;
use crate::merkle::merkle_root;
use crate::{sha256_hex, verify_ed25519};
use ed25519_dalek::{Signer, SigningKey};
use prismpath_rs::canon2::{self, Doc};
use std::collections::BTreeSet;

/// The run's root statement: canon/2, its own format and domain prefix (`core_evidence.ROOT_FORMAT`).
/// `/2` states a root of the RFC 6962 tree; `/1` stated one of the retired tree and is refused by name.
pub(super) const ROOT_FORMAT: &str = "prismpath.core-run-root/2";
const ROOT_DOMAIN: &[u8] = b"prismpath.core-run-root/2\x00";
const OLD_ROOT_FORMATS: [&str; 1] = ["prismpath.core-run-root/1"];
const ROOT_MEMBERS: [&str; 10] = ["format", "log", "root", "leaves", "time_us", "trigger", "key_id", "public_key", "policy", "sig"];

/// The signer's clock as the run's root statement holds it: microseconds since the epoch, an integer.
fn now_us() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("a clock after 1970");
    i64::try_from(since.as_micros()).expect("a clock before the year 294,000")
}

/// What the root statement's signature covers: its domain prefix, then the canon/2 bytes of every member
/// but `sig`.
fn root_signed_bytes(statement: &Doc) -> Result<Vec<u8>, String> {
    let Doc::Obj(members) = statement else { return Err("the root statement is an object".to_string()) };
    let body = Doc::Obj(members.iter().filter(|(key, _)| key != "sig").cloned().collect());
    let mut out = ROOT_DOMAIN.to_vec();
    out.extend(canon2::write(&body).map_err(|error| error.to_string())?);
    Ok(out)
}

fn is_hex_of(value: &str, size: usize) -> bool {
    value.len() == 2 * size && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The run's root statement checked in full, as `core_evidence.verify_root_statement` checks it.
pub(super) fn verify_root_statement(data: &[u8], leaves: &[String], manifest_bytes: &[u8], instance_raw: &[u8]) -> Result<Doc, String> {
    let Some(line) = data.strip_suffix(b"\n").filter(|line| !line.contains(&b'\n')) else {
        return Err("the root statement is not one line".to_string());
    };
    let statement = canon2::read(line).map_err(|error| format!("the root statement is not a canon/2 document ({})", error.rule()))?;
    if canon2::write(&statement).ok().as_deref() != Some(line) {
        return Err("the root statement is not in its canonical canon/2 spelling".to_string());
    }
    let Doc::Obj(members) = &statement else { return Err("the root statement is not in its canonical canon/2 spelling".to_string()) };
    let keys: BTreeSet<&str> = members.iter().map(|(key, _)| key.as_str()).collect();
    let shaped = keys == ROOT_MEMBERS.iter().copied().collect()
        && member(&statement, "format") == Some(&text(ROOT_FORMAT))
        && member(&statement, "log") == Some(&text(LOG_CORE_RUN))
        && member(&statement, "trigger") == Some(&text(LOG_CORE_RUN));
    if let Some(Doc::Str(old)) = member(&statement, "format").filter(|format| matches!(format, Doc::Str(f) if OLD_ROOT_FORMATS.contains(&f.as_str()))) {
        return Err(format!("the root statement is {old}, whose root is of the retired Merkle tree (no domain prefixes, \
                            the last node of an odd layer duplicated); this verifier reads only {ROOT_FORMAT} ({}), so produce \
                            the run again", prismpath_rs::merkle::MERKLE_SCHEME));
    }
    if !shaped {
        return Err(format!("the root statement is not a {ROOT_FORMAT} statement"));
    }
    for key in ["leaves", "time_us"] {
        if !matches!(member(&statement, key), Some(Doc::Int(value)) if *value >= 0) {
            return Err(format!("the root statement's {key} is not a nonnegative integer"));
        }
    }
    let (root, key_id, public_key, sig) = match (member(&statement, "root"), member(&statement, "key_id"), member(&statement, "public_key"), member(&statement, "sig")) {
        (Some(Doc::Str(root)), Some(Doc::Str(key_id)), Some(Doc::Str(public_key)), Some(Doc::Str(sig))) if is_hex_of(key_id, 32) && is_hex_of(public_key, 32) && is_hex_of(sig, 64) => (root, key_id, public_key, sig),
        _ => return Err("the root statement's root, key or signature is malformed".to_string()),
    };
    if *public_key != hex::encode(instance_raw) || *key_id != sha256_hex(instance_raw) {
        return Err("the root statement is not signed with the run's instance key".to_string());
    }
    if !verify_ed25519(instance_raw, &root_signed_bytes(&statement)?, &unhex(sig)?) {
        return Err("the root statement's signature does not verify".to_string());
    }
    if int_of(&statement, "leaves")? != leaves.len() as i64 || *root != merkle_root(leaves)? {
        return Err("the root statement does not verify: its root is not the receipts' Merkle root".to_string());
    }
    if member(&statement, "policy") != Some(&obj(vec![("core_run_sha256", text(&sha256_hex(manifest_bytes)))])) {
        return Err("the root statement does not bind this run.json".to_string());
    }
    Ok(statement)
}

/// One canon/2 root statement over every receipt, signed with the instance key, as one line.
pub(super) fn make_root_statement(leaves: &[String], instance: &SigningKey, manifest_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let instance_raw = instance.verifying_key().to_bytes();
    let mut statement = obj(vec![
        ("format", text(ROOT_FORMAT)),
        ("log", text(LOG_CORE_RUN)),
        ("root", text(&merkle_root(leaves)?)),
        ("leaves", Doc::Int(leaves.len() as i64)),
        ("time_us", Doc::Int(now_us())),
        ("trigger", text(LOG_CORE_RUN)),
        ("key_id", text(&sha256_hex(&instance_raw))),
        ("public_key", text(&hex::encode(instance_raw))),
        ("policy", obj(vec![("core_run_sha256", text(&sha256_hex(manifest_bytes)))])),
    ]);
    let sig = hex::encode(instance.sign(&root_signed_bytes(&statement)?).to_bytes());
    if let Doc::Obj(members) = &mut statement {
        members.push(("sig".to_string(), text(&sig)));
    }
    let mut line = canon2::write(&statement).map_err(|error| error.to_string())?;
    line.push(b'\n');
    Ok(line)
}
