// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the zone tests share: a home with a zone file written from a recipe, and the scripted zone point that stands in
//! for the Context Cloud adapter. This is the Rust twin of `prismpath/portable/zone_homes.py`, and the recipe is the same
//! data Python wrote its home from.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::Signer;
use prismpath_hotswap_rs::agent::zones::{
    control_paths_of, AdapterRequest, Edits, LaggingFiles, ZoneAdapter, ZoneContext, ZoneEnvironment, HookZoneInformationPoint, ZONE_DOMAIN,
};
use prismpath_hotswap_rs::agent::{hook, Options, ZoneSetting};
use prismpath_hotswap_rs::keys::FileKey;
use prismpath_rs::reading::disk_batch::ScriptedInformationPoint;
use prismpath_rs::reading::zone::{Evidence, InformationPoint, InformationPointFailure, Reach};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::support::{agent_dir_of, Arena};

const STUB: &str = "@DECOY@/contextcloud";
const ATTESTATION_FORMAT: &str = "prismpath.zones.attestation/1";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The scripted zone point: the scripted information point of the disk corpus, which also names the files it protects, the
/// files its index lags behind, the text a call gives a file and what the call left to record.
pub struct ScriptedZoneInformationPoint {
    inner: ScriptedInformationPoint,
    script: Value,
    control_paths: Vec<String>,
    bound: Option<Edits>,
}

impl ScriptedZoneInformationPoint {
    pub fn new(script: &Value, control_paths: Vec<String>) -> ScriptedZoneInformationPoint {
        ScriptedZoneInformationPoint { inner: ScriptedInformationPoint::new(script.clone()), script: script.clone(), control_paths, bound: None }
    }

    fn marker(&self) -> Option<&str> {
        self.script.get("edit_marker").and_then(Value::as_str)
    }
}

impl InformationPoint for ScriptedZoneInformationPoint {
    fn reach(&mut self, raw: &str) -> Result<Value, InformationPointFailure> {
        let Some(marker) = self.marker().map(str::to_string) else { return self.inner.reach(raw) };
        Ok(Value::from(match self.bound.as_ref().and_then(|bound| bound.get(raw)).and_then(Option::as_ref) {
            None => "unknown",
            Some(text) if text.contains(&marker) => "protected",
            Some(_) => "none",
        }))
    }
    fn contract_of(&mut self, raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        self.inner.contract_of(raw)
    }
    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        self.inner.facts(raw)
    }
    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        self.inner.reach_names(raw)
    }
    fn note_unknown(&mut self, reason: &str) {
        self.inner.note_unknown(reason);
    }
    fn control_paths(&self) -> Vec<Vec<u8>> {
        self.control_paths.iter().map(|path| path.as_bytes().to_vec()).collect()
    }
}

impl HookZoneInformationPoint for ScriptedZoneInformationPoint {
    fn protected_files(&self) -> Result<(Option<BTreeSet<String>>, String), String> {
        let protected = self.script.get("protected").cloned().unwrap_or_else(|| json!({"files": [], "why": ""}));
        if protected.get("raises").and_then(Value::as_bool).unwrap_or(false) {
            return Err("RuntimeError".to_string());
        }
        let files = protected["files"].as_array().map(|names| names.iter().filter_map(Value::as_str).map(str::to_string).collect());
        Ok((files, protected.get("why").and_then(Value::as_str).unwrap_or("").to_string()))
    }
    fn lagging_files(&self) -> LaggingFiles {
        let Some(lagging) = self.script.get("lagging") else { return LaggingFiles::NoIndex };
        match lagging["kind"].as_str() {
            Some("absent") => LaggingFiles::NoIndex,
            Some("files") => LaggingFiles::Files(lagging["files"].as_array().unwrap().iter().filter_map(Value::as_str).map(str::to_string).collect()),
            _ => LaggingFiles::Unknown,
        }
    }
    fn bind_edits(&mut self, edits: &Edits) {
        if self.marker().is_some() {
            self.bound = Some(edits.clone());
        }
    }
    fn release_edits(&mut self) {
        self.bound = None;
    }
    fn stats(&self) -> Option<Value> {
        self.script.get("stats").cloned()
    }
    fn unknown_log(&self) -> Option<Value> {
        self.script.get("unknown_log").cloned()
    }
    fn unknown_reasons(&self) -> Option<Value> {
        self.script.get("unknown_reasons").cloned()
    }
    fn questions(&self) -> Option<Value> {
        self.script.get("questions").cloned()
    }
    fn contract_log(&self) -> Option<Value> {
        self.script.get("contract_log").cloned()
    }
}

/// Builds a scripted point for each verified zone file, as the Context Cloud adapter is built.
pub struct ScriptedAdapter {
    pub script: Value,
}

impl ZoneAdapter for ScriptedAdapter {
    fn build(&self, request: &AdapterRequest) -> Box<dyn HookZoneInformationPoint> {
        Box::new(ScriptedZoneInformationPoint::new(&self.script, control_paths_of(request.document)))
    }
}

// ------------------------------------------------------------------------------------------------ writing a home

/// `recipe` with the arena's tokens and the policy tokens filled, in keys as well as in text.
pub fn expand(value: &Value, arena: &Arena, starter: &str, image_sha256: &str) -> Value {
    match value {
        Value::String(text) => Value::String(fill(text, arena, starter, image_sha256)),
        Value::Array(items) => Value::Array(items.iter().map(|item| expand(item, arena, starter, image_sha256)).collect()),
        Value::Object(members) => Value::Object(members.iter().map(|(key, item)| (fill(key, arena, starter, image_sha256), expand(item, arena, starter, image_sha256))).collect()),
        other => other.clone(),
    }
}

fn fill(text: &str, arena: &Arena, starter: &str, image_sha256: &str) -> String {
    arena.fill(text, Some(starter)).replace("@POLICY@", image_sha256).replace("@OTHER_POLICY@", &sha256_hex(b"a policy that is not recorded"))
}

pub fn image_sha256(arena: &Arena, starter: &str) -> String {
    sha256_hex(&std::fs::read(arena.agent_dir(starter).join("policy.core.json")).unwrap())
}

fn attestation_bytes(home: &Path, spec: &Value) -> Vec<u8> {
    let data = std::fs::read(home.join(spec["of"].as_str().unwrap())).unwrap();
    let role = spec.get("signer").and_then(Value::as_str).unwrap_or("authority");
    let key = FileKey::load(home.join(format!("{role}.key"))).unwrap();
    let authority_id = sha256_hex(&std::fs::read(home.join("authority.pub")).unwrap());
    let signature = key.signing_key().sign(&[ZONE_DOMAIN, data.as_slice()].concat());
    let mut statement = json!({"format": ATTESTATION_FORMAT, "key_id": authority_id, "sig": hex::encode(signature.to_bytes()), "zones_sha256": sha256_hex(&data)});
    if spec.get("spaced").and_then(Value::as_bool).unwrap_or(false) {
        let digits = statement["sig"].as_str().unwrap().to_string();
        statement["sig"] = json!(digits.as_bytes().chunks(2).map(|pair| std::str::from_utf8(pair).unwrap()).collect::<Vec<_>>().join(" "));
    }
    for (name, value) in spec.get("fields").and_then(Value::as_object).into_iter().flatten() {
        if value.is_null() {
            statement.as_object_mut().unwrap().remove(name);
        } else {
            statement[name] = value.clone();
        }
    }
    let mut bytes = prismpath_rs::canon2::write_json(&statement).unwrap();
    bytes.extend(std::iter::repeat_n(b'\n', spec.get("newlines").and_then(Value::as_u64).unwrap_or(1) as usize));
    bytes
}

fn write_step(home: &Path, step: &Value) {
    if let Some(name) = step.get("remove").and_then(Value::as_str) {
        let target = home.join(name);
        if target.is_dir() && !target.is_symlink() {
            std::fs::remove_dir_all(target).unwrap();
        } else {
            std::fs::remove_file(target).unwrap();
        }
        return;
    }
    let target = home.join(step["path"].as_str().unwrap());
    if let Some(spec) = step.get("attest") {
        std::fs::write(&target, attestation_bytes(home, spec)).unwrap();
    } else if let Some(doc) = step.get("doc") {
        let mut bytes = prismpath_rs::canon2::write_json(doc).unwrap();
        bytes.extend(std::iter::repeat_n(b'\n', step.get("newlines").and_then(Value::as_u64).unwrap_or(1) as usize));
        std::fs::write(&target, bytes).unwrap();
    } else if let Some(text) = step.get("text").and_then(Value::as_str) {
        std::fs::write(&target, text).unwrap();
    } else if let Some(text) = step.get("hex").and_then(Value::as_str) {
        std::fs::write(&target, hex::decode(text).unwrap()).unwrap();
    } else if let Some(link) = step.get("symlink").and_then(Value::as_str) {
        std::os::unix::fs::symlink(link, &target).unwrap();
    } else if step.get("directory").is_some() {
        std::fs::create_dir(&target).unwrap();
    } else if let Some(text) = step.get("append").and_then(Value::as_str) {
        use std::io::Write;
        std::fs::OpenOptions::new().append(true).open(&target).unwrap().write_all(text.as_bytes()).unwrap();
    } else {
        panic!("a step of a zone home that does nothing: {step}");
    }
}

/// Write the recipe's files for `starter`. Returns every path made, to take away again after the case.
pub fn apply(arena: &Arena, starter: &str, recipe: &Value) -> Vec<PathBuf> {
    apply_at(arena, starter, &arena.agent_dir(starter), recipe)
}

/// `apply` in another copy of the starter's home.
pub fn apply_at(arena: &Arena, starter: &str, home: &Path, recipe: &Value) -> Vec<PathBuf> {
    let sha = image_sha256(arena, starter);
    let mut made = Vec::new();
    for step in expand(&recipe["steps"], arena, starter, &sha).as_array().unwrap() {
        write_step(home, step);
        if let Some(name) = step.get("path").and_then(Value::as_str) {
            made.push(home.join(name));
        }
    }
    if recipe.get("executable").and_then(Value::as_bool).unwrap_or(false) {
        use std::os::unix::fs::PermissionsExt;
        let stub = PathBuf::from(fill(STUB, arena, starter, &sha));
        std::fs::write(&stub, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        made.push(stub);
    }
    for entry in expand(&recipe["files"], arena, starter, &sha).as_array().into_iter().flatten() {
        use std::os::unix::fs::PermissionsExt;
        let target = PathBuf::from(entry["path"].as_str().unwrap());
        let mut missing: Vec<PathBuf> = target.ancestors().skip(1).filter(|parent| !parent.exists()).map(Path::to_path_buf).collect();
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        if entry.get("directory").is_some() {
            std::fs::create_dir(&target).unwrap();
        } else if let Some(link) = entry.get("symlink").and_then(Value::as_str) {
            std::os::unix::fs::symlink(link, &target).unwrap();
        } else if let Some(bytes) = entry.get("hex").and_then(Value::as_str) {
            std::fs::write(&target, hex::decode(bytes).unwrap()).unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(entry.get("mode").and_then(Value::as_u64).unwrap_or(0o644) as u32)).unwrap();
        } else {
            std::fs::write(&target, entry.get("text").and_then(Value::as_str).unwrap_or("")).unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(entry.get("mode").and_then(Value::as_u64).unwrap_or(0o644) as u32)).unwrap();
        }
        made.push(target);
        made.append(&mut missing);
    }
    if let Some(index) = recipe.get("index").and_then(Value::as_str) {
        let index = PathBuf::from(fill(index, arena, starter, &sha));
        let mut created: Vec<PathBuf> = index.ancestors().skip(1).filter(|parent| !parent.exists()).map(Path::to_path_buf).collect();
        std::fs::create_dir_all(index.parent().unwrap()).unwrap();
        std::fs::write(&index, "index").unwrap();
        made.push(index);
        made.append(&mut created);
    }
    made
}

pub fn remove(made: &[PathBuf]) {
    for path in made.iter().rev() {
        if path.is_symlink() || path.is_file() {
            std::fs::remove_file(path).unwrap();
        } else if path.is_dir() {
            std::fs::remove_dir_all(path).unwrap();
        }
    }
}

/// The two variables of the process the case names for the program lookup.
pub fn zone_environment(arena: &Arena, starter: &str, environment: &Value) -> ZoneEnvironment {
    let filled = arena.fill_value(environment, starter);
    ZoneEnvironment { contextcloud: filled.get("CONTEXTCLOUD").and_then(Value::as_str).map(str::to_string), path: filled.get("PATH").and_then(Value::as_str).map(str::to_string) }
}

/// What a case in a zone home is decided with: the home's zone file and the scripted adapter of the recipe.
pub fn zone_setting(arena: &Arena, starter: &str, recipe: &Value, environment: &Value) -> ZoneSetting {
    let sha = image_sha256(arena, starter);
    let scripted: Option<Arc<dyn ZoneAdapter>> = recipe.get("script").filter(|script| !script.is_null()).map(|script| Arc::new(ScriptedAdapter { script: expand(script, arena, starter, &sha) }) as Arc<dyn ZoneAdapter>);
    // a recipe that names the Context Cloud adapter runs the real one, over the index and the stand in program it writes
    let adapter = match recipe.get("adapter").and_then(Value::as_str) {
        Some("contextcloud") => real_adapter(),
        Some(other) => panic!("no adapter named {other}"),
        None => scripted,
    };
    let sandboxed = recipe.get("confined").and_then(Value::as_bool).unwrap_or(false);
    ZoneSetting::FromHomeWith(ZoneContext { environment: zone_environment(arena, starter, environment), adapter, sandboxed })
}

#[cfg(target_os = "linux")]
fn real_adapter() -> Option<Arc<dyn ZoneAdapter>> {
    Some(Arc::new(prismpath_hotswap_rs::agent::contextcloud::ContextCloudAdapter))
}

/// The Context Cloud adapter is built on Linux only, so the cases that need it are not run elsewhere.
#[cfg(not(target_os = "linux"))]
fn real_adapter() -> Option<Arc<dyn ZoneAdapter>> {
    None
}

/// Whether a case needs the Context Cloud adapter, which this platform may not have.
pub fn needs_missing_adapter(recipe: &Value) -> bool {
    recipe.get("adapter").is_some() && real_adapter().is_none()
}

/// `Arena::run_one` for a case in a zone home: the home written, the hook run with the scripted adapter, the home put back.
pub fn run_in_zone_home(arena: &Arena, starter: &str, recipe: &Value, stdin: &Value, environment: &Value, skip: (usize, usize)) -> Value {
    let made = apply(arena, starter, recipe);
    let mut options: Options = arena.options(starter, environment, None);
    options.zone = zone_setting(arena, starter, recipe, environment);
    let stdout = format!("{}\n", hook(&arena.stdin_bytes(stdin, starter), &options));
    remove(&made);
    let session = stdin.pointer("/json/session_id").and_then(Value::as_str).filter(|text| !text.is_empty());
    let (journal, outcomes) = session.map_or((Vec::new(), Vec::new()), |session| arena.journal_of(starter, session));
    let journal: Vec<Value> = journal[skip.0..].iter().cloned().map(stub_failure_settled).collect();
    let result = json!({"stdout": stdout, "exit_code": 0, "journal": journal, "outcomes": outcomes[skip.1..]});
    serde_json::from_str(&arena.tokens_back(&result.to_string(), starter)).unwrap()
}

/// A journal line with its zone_unknown reading a `timeout` as `cc_failed` (`zone_homes.stub_failure_settled`): the stand
/// in program never answers, so whether its failure came back inside the budget is only how loaded the machine was.
fn stub_failure_settled(mut line: Value) -> Value {
    if let Some(found) = line.get("zone_unknown").and_then(Value::as_array) {
        let mut entries: Vec<Value> = Vec::new();
        for entry in found {
            let mut entry = entry.clone();
            if entry["reason"] == "timeout" {
                entry["reason"] = Value::from("cc_failed");
            }
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        }
        let key = |e: &Value| (e["reason"].as_str().unwrap_or("").to_string(), e["name"].as_str().unwrap_or("").to_string(), e["direction"].as_str().unwrap_or("").to_string());
        entries.sort_by_key(key);
        line["zone_unknown"] = Value::from(entries);
    }
    line
}

pub fn agent_dir(arena: &Arena, starter: &str) -> PathBuf {
    agent_dir_of(&arena.homes[starter])
}
