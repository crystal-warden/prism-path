// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Sealing a run, the Rust twin of `Run.seal` and its helpers in `prismpath/ledgers/run_store.py` and of
//! `prismpath/ledgers/run_seal_files.py`.
//!
//! `seal` writes the files `core_evidence.verify` reads, in the layout of `prismpath.ledgers.evidence`
//! (`run.json`, `cases.jsonl`, `images.jsonl`, `receipts.jsonl`, `receipts.roots.jsonl`, `authority.pub`,
//! `instance.pub`), from the journal alone: the same leaves, Merkle root, image attestation and root statement as
//! `EpisodeRun.close`. It is a function of the journal. When the sealed files already hold exactly the journal's
//! receipts it does nothing, and when more receipts were appended since it replaces the seal with one over all of
//! them. The files go to temporary names and are renamed into place, the root statement last.
//!
//! The core image is reached through the `CoreImage` port, because the manifest of a run holds the image's
//! canonical flow text and a replay needs the decision. The Rust core image code plugs in behind it.

use crate::deciders::decider_member;
use crate::keys::{check_separation, keygen, FileKey, KeyError, Replace, Signer};
use crate::merkle::merkle_root;
use crate::root_signer::now_us;
use crate::run_store::{
    complete_lines, dumps, error, fsync_directory, journal_receipt_bytes, loads, write_durable, Run, RunError, JOURNAL, OBSERVATIONS,
    OUTCOMES,
};
use crate::sha256_hex;
use serde_json::{json, Map, Value};
use std::path::Path;

pub const RUN_FORMAT: &str = "prismpath.core-run/1";
pub const IMAGE_FORMAT: &str = "prismpath.core-image/1";
pub const IMAGE_DOMAIN: &[u8] = b"prismpath.core-image/1\x00";
pub const ROOT_FORMAT: &str = "prismpath.core-run-root/2";
pub const ROOT_DOMAIN: &[u8] = b"prismpath.core-run-root/2\x00";
pub const LOG_CORE_RUN: &str = "core-run";
/// The member `run.json` gains at the seal: the journal's hash, so a mark kept beside a receipt is under the signature.
pub const JOURNAL_MEMBER: &str = "journal_sha256";
/// The files a run holds once sealed, in the order `core_evidence.FILES` names them.
pub const FILES: [&str; 7] = ["run.json", "cases.jsonl", "images.jsonl", "receipts.jsonl", "receipts.roots.jsonl", "authority.pub", "instance.pub"];
const STREAM_MARK: [&str; 2] = ["dist", "trust.json"];
/// Each file the seal counts, by the member of `run.json` that records it (`run_seal_files.SEALED_FILES`).
const SEALED_FILES: [(&str, &str); 2] = [("observations_sealed", OBSERVATIONS), ("outcomes_sealed", OUTCOMES)];

/// What the run store needs of the verified core's image code: the canonical flow of an image (the member
/// `cases.jsonl` holds, `core_render.flow_of`) and the decision on one reading (the oracle's verdict, as
/// `{"verdict": "route", "target"}` or `{"verdict": "refuse", "cause", "code", "field", "reason"}`).
pub trait CoreImage {
    /// The image's canonical rendering, or None for an image with no faithful one.
    fn flow_of(&self, image: &[u8]) -> Option<String>;
    /// The verdict on one reading under the image.
    fn decide(&self, image: &[u8], reading: &[u8]) -> Result<Value, String>;
    /// The sealed release or floor install statement a home that follows a stream holds for `image`, which only the
    /// agent's image code can find, since the distribution store is read above this layer. An image code that follows
    /// no stream holds none, so a stream home is never sealed under it and its run stays open.
    fn sealed_release(&self, _home: &Path, _image: &[u8]) -> Option<SealedRelease> {
        None
    }
}

/// What attests the image of a run of a home that follows a stream: the sealed envelope, and whether it is the action
/// floor's install statement and not a `policy.core` release.
pub struct SealedRelease {
    pub sealed: Vec<u8>,
    pub install: bool,
}

fn line_of(value: &Value) -> Result<Vec<u8>, RunError> {
    let mut line = dumps(value)?;
    line.push(b'\n');
    Ok(line)
}

/// The readings of the journal lines, decoded from their hex. A reading that is not hex is refused as the
/// run store refuses it (`RunCorrupt`), never sealed as empty bytes under the signed `cases` line. The lines
/// were checked when read, so this is the seal's own guard and not a second reader.
fn journal_readings(entries: &[Map<String, Value>]) -> Result<Vec<Vec<u8>>, RunError> {
    entries
        .iter()
        .map(|entry| {
            entry.get("reading").and_then(Value::as_str).and_then(crate::pyval::from_hex).ok_or_else(|| {
                RunError::Corrupt("a journal reading does not read as a reading, so the run is not sealed".to_string())
            })
        })
        .collect()
}

/// The complete lines of a sealed file, none when it is absent. A torn last line is not a line.
fn finished_lines(path: &Path) -> Vec<Vec<u8>> {
    std::fs::read(path).map(|data| complete_lines(&data).into_iter().map(<[u8]>::to_vec).collect()).unwrap_or_default()
}

/// The members the seal adds to `run.json`, one per hash chained file: its line count and the hash of its last
/// line (empty for a file with none).
pub fn seal_members(directory: &Path) -> Map<String, Value> {
    SEALED_FILES
        .iter()
        .map(|(member, name)| {
            let lines = finished_lines(&directory.join(name));
            (member.to_string(), json!({"lines": lines.len(), "last_sha256": lines.last().map_or(String::new(), |line| sha256_hex(line))}))
        })
        .collect()
}

/// Why a file no longer holds what the seal saw, or None. Fails closed on a member that is not the right shape.
pub fn problem_with(directory: &Path, manifest: &Map<String, Value>) -> Option<String> {
    for (member, name) in SEALED_FILES {
        let Some(sealed) = manifest.get(member) else { continue };
        let count = sealed.get("lines").filter(|count| !count.is_boolean()).and_then(Value::as_i64).filter(|count| *count >= 0);
        let last = sealed.get("last_sha256").and_then(Value::as_str);
        let (Some(count), Some(last)) = (count, last) else {
            return Some(format!("the seal's record of {name} is not readable"));
        };
        if count == 0 {
            continue;
        }
        let lines = finished_lines(&directory.join(name));
        if (lines.len() as i64) < count {
            return Some(format!("{name} holds {} lines and the seal saw {count}, so the end of it was cut after the seal", lines.len()));
        }
        if sha256_hex(&lines[count as usize - 1]) != last {
            return Some(format!("line {} of {name} is not the line the seal saw", count - 1));
        }
    }
    None
}

/// The signer's clock as the run's root statement holds it, signed over its domain prefix and its body.
pub(crate) fn make_root_statement(instance: &dyn Signer, root: &str, leaves: usize, manifest_bytes: &[u8], time_us: i64) -> Result<Value, RunError> {
    let mut statement = json!({"format": ROOT_FORMAT, "log": LOG_CORE_RUN, "root": root, "leaves": leaves, "time_us": time_us,
        "trigger": LOG_CORE_RUN, "key_id": instance.key_id(), "public_key": hex::encode(instance.public_raw()),
        "policy": {"core_run_sha256": sha256_hex(manifest_bytes)}});
    let signature = instance.sign(&root_signed_bytes(&statement)?).map_err(key_failure)?;
    statement["sig"] = json!(hex::encode(signature));
    Ok(statement)
}

/// What the root statement's signature covers: its domain prefix, then the canon/2 bytes of every member but `sig`.
pub(crate) fn root_signed_bytes(statement: &Value) -> Result<Vec<u8>, RunError> {
    let body: Map<String, Value> = statement.as_object().ok_or_else(|| error("the root statement is not an object"))?.iter().filter(|(key, _)| key.as_str() != "sig").map(|(key, value)| (key.clone(), value.clone())).collect();
    let mut out = ROOT_DOMAIN.to_vec();
    out.extend(dumps(&Value::Object(body))?);
    Ok(out)
}

fn key_failure(failure: KeyError) -> RunError {
    error(failure.to_string())
}

/// The authority key (which says which policy may run) and the instance key (which attests what the run recorded),
/// generated when absent: test keys, never a deployment's. A home that follows a stream holds no authority key.
fn ensure_keys(keys: &Path) -> Result<(), RunError> {
    if keys.join(STREAM_MARK[0]).join(STREAM_MARK[1]).is_file() {
        return Err(error(format!(
            "{} follows a stream and holds no authority key, so no run is sealed there; its receipts stay in the run's journal",
            keys.display()
        )));
    }
    std::fs::create_dir_all(keys)?;
    if !keys.join("authority.key").exists() {
        keygen(keys, "authority", Replace::Yes).map_err(key_failure)?;
    }
    if !keys.join("instance.key").exists() {
        keygen(keys, "instance", Replace::Never).map_err(key_failure)?;
    }
    Ok(())
}

impl Run {
    /// The files this run holds once sealed: a stream home's when it carries an anchor and no authority key
    /// (`core_evidence.files_of`).
    fn files_of(&self) -> &'static [&'static str; 7] {
        if self.dir.join("anchor.json").exists() && !self.dir.join("authority.pub").exists() { &STREAM_FILES } else { &FILES }
    }

    fn sealed_files_exist(&self) -> Vec<bool> {
        self.files_of().iter().map(|name| self.dir.join(name).exists()).collect()
    }

    fn sealed_matches(&self, entries: &[Map<String, Value>]) -> Result<bool, RunError> {
        if !self.sealed_files_exist().iter().all(|present| *present) {
            return Ok(false);
        }
        Ok(std::fs::read(self.dir.join("receipts.jsonl"))? == journal_receipt_bytes(entries)?)
    }

    /// The hash of the journal as the seal sees it, the extras beside each receipt included. Call with the lock
    /// held and after `entries`, which has cut a torn tail.
    fn journal_sha256(&self) -> Result<String, RunError> {
        Ok(sha256_hex(&std::fs::read(self.dir.join(JOURNAL))?))
    }

    /// The receipt count, whether the run is open, and how its seal stands against the journal, every line
    /// validated: `unsealed`, `partial` (a first seal interrupted), `sealed`, `behind` (receipts were appended
    /// after the seal) or `diverged` (a sealed file was changed, or a reseal was interrupted).
    pub fn summary(&self) -> Result<Map<String, Value>, RunError> {
        let _lock = self.lock()?;
        let entries = self.entries()?;
        let present = self.sealed_files_exist();
        let seal = if !present.iter().any(|one| *one) {
            "unsealed"
        } else if !present.iter().all(|one| *one) {
            "partial"
        } else {
            let sealed = std::fs::read(self.dir.join("receipts.jsonl"))?;
            let journal = journal_receipt_bytes(&entries)?;
            if sealed == journal { "sealed" } else if journal.starts_with(&sealed) { "behind" } else { "diverged" }
        };
        let mut out = Map::new();
        out.insert("receipts".into(), json!(entries.len()));
        out.insert("open".into(), json!(seal != "sealed"));
        out.insert("seal".into(), json!(seal));
        let marked = entries.iter().filter(|entry| entry.contains_key("uncovered")).count();
        if marked > 0 {
            out.insert("uncovered".into(), json!(marked));
        }
        Ok(out)
    }

    /// True when the sealed files do not hold exactly the journal's receipts.
    pub fn is_open(&self) -> Result<bool, RunError> {
        let _lock = self.lock()?;
        let entries = self.entries()?;
        Ok(!self.sealed_matches(&entries)?)
    }

    /// The distinct route table and allowed host list digests the journal's lines carry, each sorted.
    pub fn bound_digests(&self) -> Result<Map<String, Value>, RunError> {
        let entries = {
            let _lock = self.lock()?;
            self.entries()?
        };
        let mut out = Map::new();
        for key in crate::run_extras::BOUND_DIGESTS {
            let mut digests: Vec<&str> = entries.iter().filter_map(|entry| entry.get(key).and_then(Value::as_str)).collect();
            digests.sort_unstable();
            digests.dedup();
            out.insert(key.to_string(), json!(digests));
        }
        let mut marks: Vec<String> = entries
            .iter()
            .filter_map(|entry| entry.get("uncovered").and_then(Value::as_array))
            .map(|flags| flags.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "))
            .collect();
        marks.sort();
        marks.dedup();
        if !marks.is_empty() {
            out.insert("uncovered".into(), json!(marks));
        }
        Ok(out)
    }

    /// Seal every receipt so far with the root statement signed by the instance key, and return the manifest. Does
    /// nothing when the run is already sealed over exactly these receipts. A home that follows a stream (which
    /// holds an anchor and no authority key) is not sealed here, and the witness is never asked (DIVERGENCES.md).
    pub fn seal(&self, keys: &Path, time_us: Option<i64>, decider: &str, image_api: &dyn CoreImage) -> Result<Map<String, Value>, RunError> {
        let _lock = self.lock()?;
        let entries = self.entries()?;
        if self.sealed_matches(&entries)? {
            let manifest = std::fs::read(self.dir.join("run.json"))?;
            return manifest_of(&manifest);
        }
        let image = std::fs::read(self.dir.join(crate::run_store::IMAGE))?;
        if keys.join("dist").join("anchor.json").is_file() && !keys.join("authority.key").exists() {
            return self.seal_stream(keys, &entries, &image, time_us, decider, image_api);
        }
        ensure_keys(keys)?;
        let authority_public = std::fs::read(keys.join("authority.pub"))?;
        let instance = FileKey::load(keys.join("instance.key")).map_err(key_failure)?;
        let authority_id = sha256_hex(&authority_public);
        check_separation(Some(&instance), std::slice::from_ref(&authority_id)).map_err(error)?;
        let receipts = journal_receipt_bytes(&entries)?;
        let readings = journal_readings(&entries)?;
        let cases = line_of(&json!({"case": self.session, "image": hex::encode(&image), "flow": image_api.flow_of(&image),
            "readings": readings.iter().map(hex::encode).collect::<Vec<_>>()}))?;
        let authority = FileKey::load(keys.join("authority.key")).map_err(key_failure)?;
        let mut signed_image = IMAGE_DOMAIN.to_vec();
        signed_image.extend(&image);
        let images = line_of(&json!({"format": IMAGE_FORMAT, "case": self.session, "image_sha256": sha256_hex(&image),
            "key_id": authority_id, "sig": hex::encode(authority.sign(&signed_image).map_err(key_failure)?)}))?;
        let leaves: Vec<String> = complete_lines(&receipts).into_iter().map(sha256_hex).collect();
        let mut manifest = json!({"format": RUN_FORMAT, "cases": 1, "receipts": leaves.len(), "excluded": [],
            "cases_sha256": sha256_hex(&cases), "images_sha256": sha256_hex(&images), "authority_key_id": authority_id,
            "instance_key_id": instance.key_id(), "journal_sha256": self.journal_sha256()?});
        let (member, named) = decider_member(&entries.iter().filter_map(|entry| entry["receipt"]["decider"].as_str().map(str::to_string)).collect(), decider).map_err(error)?;
        manifest.as_object_mut().ok_or_else(|| error("the manifest is an object"))?.insert(member.to_string(), named);
        manifest.as_object_mut().ok_or_else(|| error("the manifest is an object"))?.extend(seal_members(&self.dir));
        let manifest_bytes = dumps(&manifest)?;
        let root = merkle_root(&leaves).map_err(error)?;
        let statement = make_root_statement(&instance, &root, leaves.len(), &manifest_bytes, time_us.unwrap_or_else(now_us))?;
        let mut run_json = manifest_bytes;
        run_json.push(b'\n');
        let files: [(&str, Vec<u8>); 6] = [
            ("run.json", run_json),
            ("cases.jsonl", cases),
            ("images.jsonl", images),
            ("receipts.jsonl", receipts),
            ("authority.pub", authority_public),
            ("instance.pub", std::fs::read(keys.join("instance.pub"))?),
        ];
        for (name, data) in &files {
            write_durable(&self.dir.join(name), data)?;
        }
        write_durable(&self.dir.join("receipts.roots.jsonl"), &line_of(&statement)?)?;
        fsync_directory(&self.dir)?;
        manifest.as_object().cloned().ok_or_else(|| error("the manifest is an object"))
    }
}

/// The files a run of a home that follows a stream holds (`core_evidence.STREAM_FILES`): its trust anchor in place of
/// an authority key.
pub const STREAM_FILES: [&str; 7] = ["run.json", "cases.jsonl", "images.jsonl", "receipts.jsonl", "receipts.roots.jsonl", "anchor.json", "instance.pub"];
const RELEASE_IMAGE_FORMAT: &str = "prismpath.core-image-release/1";
const INSTALL_IMAGE_FORMAT: &str = "prismpath.core-image-install/1";

impl Run {
    /// SI10: seal a run of a home that follows a stream, which holds no authority key. The root statement is signed by
    /// the home's instance key, and the image attestation is the sealed `policy.core` envelope of the release whose body
    /// is the run's image, read from the home's PEP store, or for a floor answered run the action floor's install
    /// statement. A run whose image no envelope there holds stays open, since nothing the anchor signed can attest it.
    /// The witness is never asked (DIVERGENCES.md).
    fn seal_stream(&self, home: &Path, entries: &[Map<String, Value>], image: &[u8], time_us: Option<i64>, decider: &str, image_api: &dyn CoreImage) -> Result<Map<String, Value>, RunError> {
        let Some(SealedRelease { sealed, install }) = image_api.sealed_release(home, image) else {
            return Err(error(format!("session {}: no release the home holds names this run's image, so the run stays open", self.session)));
        };
        let instance = FileKey::load(home.join("instance.key")).map_err(key_failure)?;
        let anchor = std::fs::read(home.join("dist").join("anchor.json"))?;
        let receipts = journal_receipt_bytes(entries)?;
        let readings = journal_readings(entries)?;
        let cases = line_of(&json!({"case": self.session, "image": hex::encode(image), "flow": image_api.flow_of(image),
            "readings": readings.iter().map(hex::encode).collect::<Vec<_>>()}))?;
        let images = line_of(&json!({"format": if install { INSTALL_IMAGE_FORMAT } else { RELEASE_IMAGE_FORMAT }, "case": self.session,
            "image_sha256": sha256_hex(image), "sealed": hex::encode(&sealed)}))?;
        let leaves: Vec<String> = complete_lines(&receipts).into_iter().map(sha256_hex).collect();
        let mut manifest = json!({"format": RUN_FORMAT, "cases": 1, "receipts": leaves.len(), "excluded": [],
            "cases_sha256": sha256_hex(&cases), "images_sha256": sha256_hex(&images), "authority_key_id": sha256_hex(&anchor),
            "instance_key_id": instance.key_id(), "journal_sha256": self.journal_sha256()?});
        let (member, named) = decider_member(&entries.iter().filter_map(|entry| entry["receipt"]["decider"].as_str().map(str::to_string)).collect(), decider).map_err(error)?;
        manifest.as_object_mut().ok_or_else(|| error("the manifest is an object"))?.insert(member.to_string(), named);
        manifest.as_object_mut().ok_or_else(|| error("the manifest is an object"))?.extend(seal_members(&self.dir));
        let manifest_bytes = dumps(&manifest)?;
        let root = merkle_root(&leaves).map_err(error)?;
        let statement = make_root_statement(&instance, &root, leaves.len(), &manifest_bytes, time_us.unwrap_or_else(now_us))?;
        let mut run_json = manifest_bytes;
        run_json.push(b'\n');
        let files: [(&str, Vec<u8>); 6] = [
            ("run.json", run_json),
            ("cases.jsonl", cases),
            ("images.jsonl", images),
            ("receipts.jsonl", receipts),
            ("anchor.json", anchor),
            ("instance.pub", std::fs::read(home.join("instance.pub"))?),
        ];
        for (name, data) in &files {
            write_durable(&self.dir.join(name), data)?;
        }
        write_durable(&self.dir.join("receipts.roots.jsonl"), &line_of(&statement)?)?;
        fsync_directory(&self.dir)?;
        manifest.as_object().cloned().ok_or_else(|| error("the manifest is an object"))
    }
}

fn manifest_of(run_json: &[u8]) -> Result<Map<String, Value>, RunError> {
    let trimmed = run_json.strip_suffix(b"\n").unwrap_or(run_json);
    match loads(trimmed)? {
        Value::Object(manifest) => Ok(manifest),
        _ => Err(error("run.json is not an object")),
    }
}

pub(crate) fn read_manifest(directory: &Path) -> Result<Map<String, Value>, RunError> {
    let mut data = std::fs::read(directory.join("run.json"))?;
    while data.last() == Some(&b'\n') {
        data.pop();
    }
    manifest_of(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(reading: Value) -> Map<String, Value> {
        let mut entry = Map::new();
        entry.insert("reading".to_string(), reading);
        entry
    }

    #[test]
    fn journal_readings_decode_hex_in_order() {
        let entries = [entry(json!("0a0b")), entry(json!(""))];
        assert_eq!(journal_readings(&entries).unwrap(), vec![vec![10u8, 11], vec![]]);
    }

    #[test]
    fn a_reading_that_is_not_hex_is_refused_not_sealed_as_empty() {
        for bad in [json!("zz"), json!("abc"), json!(7), Value::Null] {
            let result = journal_readings(&[entry(json!("00")), entry(bad.clone())]);
            assert!(matches!(result, Err(RunError::Corrupt(_))), "{bad} must be refused");
        }
        assert!(matches!(journal_readings(&[Map::new()]), Err(RunError::Corrupt(_))));
    }
}
