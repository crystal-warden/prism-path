// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The cache of answers (`zones-cache.json` in the agent home), kept the way the Python adapter keeps it so that either
//! one can read what the other wrote.
//!
//! A fact is cached for one version of the index and one zone file, so an answer is looked up by a digest of the index's
//! size and time, the digest of the zone document, the direction and the function. The cache is read and written only
//! where the sandbox holds the agent out of the home, since otherwise the agent could write the answers itself. A
//! cached answer is checked as closely as a fresh one, and a `no` from older widening rules is asked again.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::answer::{clean_disagreement, Answer, Direction};
use super::{MAX_ENGINES, MIN_WIDENING_RULES};

pub const CACHE_FILE: &str = "zones-cache.json";
const MAX_ENTRIES: usize = 5000;
const ENTRY_KEYS: [&str; 6] = ["certainty", "agreement", "disagreement", "disagreements", "unknown_calls", "info"];
const INFO_KEYS: [&str; 10] = ["reason", "files", "unknown_named", "unknown_unnamed", "value_calls_in_reach", "unknown_call_names", "absorbed", "rules", "digest", "contracts_used"];

pub fn sha256_hex(text: &str) -> String {
    sha256_bytes(text.as_bytes())
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The key of one question: the index version, the zone document, the direction, the function and the contract handed.
pub fn key(signature: &str, zones_sha: &str, direction: Direction, name: &str, contract: &str) -> String {
    let mut parts = vec![signature.to_string(), zones_sha.to_string(), direction.name().to_string(), name.to_string()];
    if !contract.is_empty() {
        parts.push(sha256_hex(contract));
    }
    sha256_hex(&parts.join("|"))
}

/// The whole cache file, `{}` when it cannot be read.
pub fn read_table(home: &Path) -> Map<String, Value> {
    std::fs::read(home.join(CACHE_FILE)).ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).and_then(|value| if let Value::Object(table) = value { Some(table) } else { None }).unwrap_or_default()
}

fn plain_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) if number.is_i64() || number.is_u64() => number.as_i64(),
        _ => None,
    }
}

/// `_stored_info`: an answer's `info` as the cache keeps it, checked; `None` when it is malformed.
fn stored_info(raw: &Value) -> Option<Map<String, Value>> {
    let object = raw.as_object()?;
    if object.keys().any(|key| !INFO_KEYS.contains(&key.as_str())) {
        return None;
    }
    if let Some(absorbed) = object.get("absorbed") {
        plain_integer(absorbed)?;
    }
    let reason = object.get("reason").cloned().unwrap_or(Value::Null);
    if !reason.is_null() && !reason.is_string() {
        return None;
    }
    let files = object.get("files")?.as_array()?;
    for pair in files {
        let pair = pair.as_array()?;
        if pair.len() != 2 || !pair.iter().all(Value::is_string) {
            return None;
        }
    }
    let mut info = Map::new();
    info.insert("reason".to_string(), reason);
    info.insert("files".to_string(), Value::Array(files.clone()));
    if let Some(digest) = object.get("digest") {
        digest.as_str()?;
        info.insert("digest".to_string(), digest.clone());
    }
    if let Some(absorbed) = object.get("absorbed").and_then(plain_integer) {
        if absorbed >= MIN_WIDENING_RULES {
            info.insert("absorbed".to_string(), Value::from(absorbed));
        }
    }
    if let Some(rules) = object.get("rules") {
        plain_integer(rules)?;
        info.insert("rules".to_string(), rules.clone());
    }
    for name in ["unknown_named", "unknown_unnamed", "value_calls_in_reach"] {
        if let Some(count) = object.get(name) {
            plain_integer(count).filter(|number| *number >= 0)?;
            info.insert(name.to_string(), count.clone());
        }
    }
    for name in ["unknown_call_names", "contracts_used"] {
        if let Some(names) = object.get(name) {
            if !names.as_array()?.iter().all(Value::is_string) {
                return None;
            }
            info.insert(name.to_string(), names.clone());
        }
    }
    Some(info)
}

/// `_cache_get`: the answer kept under `key`, or `None` when there is none or it cannot be believed.
pub fn get(table: &Map<String, Value>, key: &str) -> Option<Answer> {
    let entry = table.get(key)?.as_object()?;
    if entry.len() != ENTRY_KEYS.len() || !ENTRY_KEYS.iter().all(|name| entry.contains_key(*name)) {
        return None;
    }
    let info = stored_info(&entry["info"])?;
    let unknown_calls = plain_integer(&entry["unknown_calls"]).filter(|count| *count >= 0)?;
    let certainty = entry["certainty"].as_str().filter(|word| ["none", "likely", "certain", "unknown"].contains(word))?;
    if certainty == "none" && info.get("rules").and_then(plain_integer).unwrap_or(0) < MIN_WIDENING_RULES {
        return None;
    }
    let agree = plain_integer(&entry["agreement"]).filter(|count| (0..=MAX_ENGINES).contains(count))?;
    let disagree = plain_integer(&entry["disagreement"]).filter(|count| (0..=MAX_ENGINES).contains(count))?;
    let disagreements: Option<Vec<Value>> = entry["disagreements"].as_array()?.iter().map(clean_disagreement).collect();
    Some(Answer { certainty: certainty.to_string(), agree, disagree, disagreements: disagreements?, settled: true, unknown_calls, info })
}

/// What `_cache_put` writes for a settled answer.
fn stored(answer: &Answer) -> Value {
    json!({"certainty": answer.certainty, "agreement": answer.agree, "disagreement": answer.disagree, "disagreements": answer.disagreements,
           "unknown_calls": answer.unknown_calls, "info": answer.info})
}

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// `_cache_put`: add an answer, replacing the file whole. A cache that cannot be written only costs the next call its lookup.
pub fn put(home: &Path, key: &str, answer: &Answer) {
    let mut table = read_table(home);
    table.insert(key.to_string(), stored(answer));
    if table.len() > MAX_ENTRIES {
        let kept = table.remove(key);
        table.clear();
        table.extend(kept.map(|entry| (key.to_string(), entry)));
    }
    let _ = write_table(home, &table);
}

/// `_cache_put` for an entry that is not an answer (the check of a contract).
pub fn put_value(home: &Path, key: &str, entry: Value) {
    let mut table = read_table(home);
    table.insert(key.to_string(), entry.clone());
    if table.len() > MAX_ENTRIES {
        table.clear();
        table.insert(key.to_string(), entry);
    }
    let _ = write_table(home, &table);
}

fn write_table(home: &Path, table: &Map<String, Value>) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let unique = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary: PathBuf = home.join(format!("{CACHE_FILE}.{}.{unique}", std::process::id()));
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
    let written = file.write_all(&serde_json::to_vec(&Value::Object(table.clone()))?).and_then(|_| file.flush());
    if let Err(error) = written.and_then(|_| std::fs::rename(&temporary, home.join(CACHE_FILE))) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}
