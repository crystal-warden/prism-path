// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The policy manifest an agent home runs under, verified again on every load (`prismpath/agent/manifest_home.py`,
//! `recorded`, and SPEC.md section 10).
//!
//! A home that holds its authority key holds, beside its image, a signed copy of the manifest it recorded (in
//! `<home>/manifest/`) and a signed floor (`manifest.floor.json`) that names the generation of the home's records, the
//! highest seq it recorded per stream and the manifest in force. The sealed attestation of the image names the same
//! manifest and generation. This module checks that the four agree and that the copy still verifies: the signature
//! under the authority key, the image and the side files it names, and that the release is in force now. Every
//! disagreement is a refusal worded as Python words it, which the hook answers with a deny.
//!
//! What it leaves to Python, as a deny and never an allow: a manifest that names an information point other than `parse`
//! (the image then declares that point's evidence fields, which the hook's reading does not hold), and a Context Cloud
//! requirement stricter than the default on an image that reads `zone_reach` (whether it widens the policy is a search
//! of the policy that only Python makes).

use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use prismpath_rs::canon2::{self, Doc};
use serde_json::Value;

use super::manifest_text::{self, Manifest};
use prismpath_rs::causes;

use super::pyerr::repr;

pub const MANIFEST_DIR: &str = "manifest";
const SUFFIX: &str = ".policy.md";
pub const FLOOR_FILE: &str = "manifest.floor.json";
const FLOOR_FORMAT: &str = "prismpath.manifest-floor/1";
const FLOOR_DOMAIN: &[u8] = b"prismpath.manifest-floor/1\x00";
const FLOOR_KEYS: [&str; 5] = ["format", "streams", "generation", "current", "sig"];
const LOOSENING_KEYS: [&str; 8] = ["unverified", "cc_required_certainty", "cc_engine_agreement", "cc_protected", "egress_hosts", "max_processes", "local_model", "points"];
const HELD_VALUES: [&str; 6] = ["points", "cc_required_certainty", "cc_engine_agreement", "cc_protected", "max_processes", "local_model"];
const HELD_FILES: [&str; 2] = ["egress_hosts", "zones"];
const DEFAULT_CERTAINTY: &str = "likely";
const DEFAULT_AGREEMENT: i64 = 1;
const READ_LIMIT: u64 = 16 * 1024 * 1024;
const ZONES_FORMAT: &str = "prismpath.dist-zones/1";
const ZONES_FORMAT_2: &str = "prismpath.dist-zones/2";
const ZONES_BODY: &str = "prismpath.dist-zones/1 body";

/// What the home decides under beside its image: the names the manifest protects, which move the zone information
/// point to `unknown` when the home holds no zone file to say where the project is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Terms {
    pub protected: Vec<String>,
    pub manifest_sha256: String,
}

/// The signed floor of a home (`Floor`).
#[derive(Debug, Clone)]
struct Floor {
    streams: Vec<(String, i64)>,
    generation: i64,
    current: String,
}

fn member<'a>(members: &'a [(String, Doc)], name: &str) -> Option<&'a Doc> {
    members.iter().find(|(key, _)| key == name).map(|(_, value)| value)
}

/// `read_floor`: the home's floor, verified under its authority key; None when the home never held a manifest. The
/// error is the sentence of `ManifestHomeError`, which names the class of what went wrong.
fn read_floor(home: &Path, authority: &VerifyingKey) -> Result<Option<Floor>, String> {
    let path = home.join(FLOOR_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let refused = |class: &str| {
        format!(
            "the home's manifest floor {} does not verify ({class}), so nothing the home holds can be told current; record a policy with `prismpath agent init --policy FILE --reset-floor`, which discards the floor",
            path.display()
        )
    };
    let raw = std::fs::read(&path).map_err(|_| refused("OSError"))?;
    let end = raw.iter().rposition(|byte| *byte != b'\n').map_or(0, |at| at + 1);
    let document = canon2::read(&raw[..end]).map_err(|_| refused("Canon2Error"))?;
    let Doc::Obj(members) = &document else { return Err(refused("AttributeError")) };
    let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
    let form_ok = member(members, "format") == Some(&Doc::Str(FLOOR_FORMAT.to_string()))
        && FLOOR_KEYS.iter().all(|key| names.contains(key))
        && names.iter().all(|name| FLOOR_KEYS.contains(name) || *name == "accepted_loosening");
    if !form_ok {
        return Err(refused("ValueError"));
    }
    let body: Vec<(String, Doc)> = members.iter().filter(|(name, _)| name != "sig").cloned().collect();
    let Some(Doc::Str(sig)) = member(members, "sig") else { return Err(refused("TypeError")) };
    let signature = crate::pyval::from_hex(sig).ok_or_else(|| refused("ValueError"))?;
    let mut message = FLOOR_DOMAIN.to_vec();
    message.extend(canon2::write(&Doc::Obj(body)).map_err(|_| refused("Canon2Error"))?);
    let signed = ed25519_dalek::Signature::from_slice(&signature).is_ok_and(|signature| authority.verify_strict(&message, &signature).is_ok());
    if !signed {
        return Err(refused("InvalidSignature"));
    }
    let streams = match member(members, "streams") {
        Some(Doc::Obj(entries)) => entries.iter().map(|(name, value)| if let Doc::Int(seq) = value { Some((name.clone(), *seq)) } else { None }).collect::<Option<Vec<_>>>(),
        _ => None,
    };
    let generation = if let Some(Doc::Int(generation)) = member(members, "generation") { Some(*generation) } else { None };
    let current = if let Some(Doc::Str(current)) = member(members, "current") { Some(current.clone()) } else { None };
    let accepted_fine = match member(members, "accepted_loosening") {
        None => true,
        Some(Doc::Arr(items)) => {
            let keys: Option<Vec<&str>> = items.iter().map(|item| if let Doc::Str(key) = item { Some(key.as_str()) } else { None }).collect();
            keys.is_some_and(|keys| !keys.is_empty() && keys.iter().all(|key| LOOSENING_KEYS.contains(key)) && keys.iter().collect::<std::collections::BTreeSet<_>>().len() == keys.len())
        }
        Some(_) => false,
    };
    match (streams, generation, current) {
        (Some(streams), Some(generation), Some(current)) if accepted_fine => Ok(Some(Floor { streams, generation, current })),
        _ => Err(refused("ValueError")),
    }
}

/// `recorded_path`: the one recorded copy of the manifest, None when the home recorded none.
fn recorded_path(home: &Path) -> Result<Option<PathBuf>, String> {
    let directory = home.join(MANIFEST_DIR);
    if !directory.is_dir() {
        return Ok(None);
    }
    let mut found: Vec<PathBuf> = std::fs::read_dir(&directory)
        .map_err(|failure| failure.to_string())?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.file_name().is_some_and(|name| name.to_string_lossy().ends_with(SUFFIX)))
        .collect();
    found.sort();
    if found.len() != 1 {
        return Err(format!("{} holds {} manifests, and a home records one; run `prismpath agent init --policy` again", directory.display(), found.len()));
    }
    Ok(found.pop())
}

/// `read_beside`: the bytes of the regular file `name` under `directory`, None when it is not there, resolves outside
/// the directory, is a link at its last part or is larger than the limit.
fn read_beside(directory: &Path, name: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let root = std::fs::canonicalize(directory).ok()?;
    let full = std::fs::canonicalize(root.join(name)).ok()?;
    if !full.starts_with(&root) {
        return None;
    }
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc_nofollow()).open(&full).ok()?;
    let status = file.metadata().ok()?;
    if !status.is_file() || status.len() > READ_LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(READ_LIMIT + 1).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

#[cfg(target_os = "linux")]
fn libc_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

#[cfg(not(target_os = "linux"))]
fn libc_nofollow() -> i32 {
    0
}

/// `signed_time`: Unix seconds of a verified flow manifest's `created`, which `datetime.fromisoformat` reads. A time
/// without a zone is UTC. The forms the signing tool writes (`2026-01-02T03:04:05+00:00`) and the plain variants of
/// them are read; a spelling only Python's reader takes is None here, so a release counted from it is not in force.
fn signed_time(signed: &Value) -> Option<i64> {
    let created = signed.get("created").and_then(Value::as_str)?;
    let (date, rest) = match created.split_once(['T', ' ']) {
        Some((date, rest)) => (date, Some(rest)),
        None => (created, None),
    };
    let parts: Vec<&str> = date.split('-').collect();
    let number = |text: &str, width: usize| (text.len() == width && text.bytes().all(|byte| byte.is_ascii_digit())).then(|| text.parse::<i64>().ok()).flatten();
    let [year, month, day] = parts.as_slice() else { return None };
    let (year, month, day) = (number(year, 4)?, number(month, 2)?, number(day, 2)?);
    let (mut hour, mut minute, mut second, mut offset) = (0, 0, 0, 0);
    if let Some(rest) = rest {
        let (clock, zone) = match rest.find(['+', '-', 'Z', 'z']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        let clock = clock.split_once('.').map_or(clock, |(whole, fraction)| if fraction.bytes().all(|byte| byte.is_ascii_digit()) && !fraction.is_empty() { whole } else { "?" });
        let pieces: Vec<&str> = clock.split(':').collect();
        let [h, m, s] = pieces.as_slice() else { return None };
        (hour, minute, second) = (number(h, 2)?, number(m, 2)?, number(s, 2)?);
        offset = match zone {
            "" | "Z" | "z" => 0,
            zone => {
                let sign = if zone.starts_with('-') { -1 } else { 1 };
                let (h, m) = zone[1..].split_once(':')?;
                sign * (number(h, 2)? * 3600 + number(m, 2)? * 60)
            }
        };
    }
    if !((1..=12).contains(&month) && (1..=days_of(year, month)).contains(&day) && hour < 24 && minute < 60 && second < 60 && year >= 1) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset)
}

fn days_of(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    era * 146097 + year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year - 719468
}

/// `Refused`'s text: the cause, then its detail.
fn refused(cause: u8, detail: &str) -> String {
    format!("{}: {detail}", causes::name(cause).unwrap_or_default())
}

/// The registry's `dist:bad-format`, which is cause 135.
fn bad_format(detail: &str) -> String {
    refused(causes::DIST_BAD_FORMAT, detail)
}

/// `kinds.load_canonical`: the canon/2 value of a body read strictly.
fn load_canonical(raw: &[u8], what: &str) -> Result<Doc, String> {
    canon2::read(raw).map_err(|failure| match failure {
        canon2::Canon2Error::NotCanonical => refused(causes::DOCUMENT_NOT_CANONICAL, &format!("the {what} is not its canonical spelling")),
        other => bad_format(&format!("the {what} is not canon/2 ({})", other.rule())),
    })
}

/// `kinds._trust_body`: an object with exactly `members`, whose `format` is `form` and `encoding` is canon/2.
fn trust_body(raw: &[u8], form: &str, members: &[&str]) -> Result<Vec<(String, Doc)>, String> {
    let bad = || bad_format(&format!("not a {form} body"));
    let Doc::Obj(entries) = load_canonical(raw, &format!("{form} body"))? else { return Err(bad()) };
    let mut names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    let mut wanted = members.to_vec();
    wanted.sort_unstable();
    let format_ok = member(&entries, "format") == Some(&Doc::Str(form.to_string()));
    let encoding_ok = member(&entries, "encoding") == Some(&Doc::Str("canon/2".to_string()));
    if names != wanted || !format_ok || !encoding_ok {
        return Err(bad());
    }
    Ok(entries)
}

/// `kinds.read_zones`: the names an `agent.zones` body protects.
fn read_zones(raw: &[u8]) -> Result<Vec<String>, String> {
    let first = load_canonical(raw, ZONES_BODY)?;
    let second = matches!(&first, Doc::Obj(entries) if member(entries, "format") == Some(&Doc::Str(ZONES_FORMAT_2.to_string())));
    let entries = if second {
        let entries = trust_body(raw, ZONES_FORMAT_2, &["contracts", "encoding", "format", "protected"])?;
        let contract_bad = || bad_format("agent.zones holds a contract of 1 to 64 named statements and its format");
        let Some(Doc::Obj(contract)) = member(&entries, "contracts") else { return Err(contract_bad()) };
        let statements = member(contract, "statements");
        let Some(Doc::Arr(items)) = statements else { return Err(contract_bad()) };
        let shape = contract.len() == 2 && matches!(member(contract, "format"), Some(Doc::Int(_))) && (1..=64).contains(&items.len());
        let named = items.iter().all(|item| matches!(item, Doc::Obj(item) if matches!(member(item, "statement"), Some(Doc::Str(name)) if !name.is_empty())));
        if !(shape && named) {
            return Err(contract_bad());
        }
        entries
    } else {
        trust_body(raw, ZONES_FORMAT, &["encoding", "format", "protected"])?
    };
    let names_bad = || bad_format("agent.zones protects sorted names without repeats, none of them a path");
    let Some(Doc::Arr(items)) = member(&entries, "protected") else { return Err(names_bad()) };
    let names: Option<Vec<String>> = items.iter().map(|item| if let Doc::Str(name) = item { Some(name.clone()) } else { None }).collect();
    let names = names.ok_or_else(names_bad)?;
    let mut sorted = names.clone();
    sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    sorted.dedup();
    let fine = names.len() <= 10000 && sorted == names && names.iter().all(|name| (1..=512).contains(&name.chars().count()) && !name.contains('/') && name != "." && name != "..");
    if fine { Ok(names) } else { Err(names_bad()) }
}

/// `egress.parse_authority(f"{name}:443") == (name, 443)`: a lower case host name the egress proxy reads as itself.
fn host_reads_as_itself(name: &str) -> bool {
    let authority = format!("{name}:443");
    if authority.len() > 300 || authority.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) || authority.contains('@') || authority.starts_with('[') || authority.matches(':').count() != 1 {
        return false;
    }
    let host = name.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let label_ok = |label: &str| {
        let bytes = label.as_bytes();
        let edge = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
        !bytes.is_empty() && bytes.len() <= 63 && edge(bytes[0]) && edge(bytes[bytes.len() - 1]) && bytes.iter().all(|byte| edge(*byte) || *byte == b'-')
    };
    let labels: Vec<&str> = host.split('.').collect();
    if !labels.iter().all(|label| label_ok(label)) {
        return false;
    }
    let last = labels[labels.len() - 1];
    if last.bytes().all(|byte| byte.is_ascii_digit()) || last.starts_with("0x") {
        return false;
    }
    host == name
}

/// `dist_kind.read_hosts`: a sorted list of host names without repeats, each read by the egress proxy as itself.
fn read_hosts(raw: &[u8]) -> Result<(), String> {
    let doc = load_canonical(raw, "egress.hosts")?;
    let names: Option<Vec<&str>> = match &doc {
        Doc::Arr(items) => items.iter().map(|item| if let Doc::Str(name) = item { Some(name.as_str()) } else { None }).collect(),
        _ => None,
    };
    let sorted_unique = |names: &[&str]| {
        let mut sorted = names.to_vec();
        sorted.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        sorted.dedup();
        sorted == names
    };
    let Some(names) = names.filter(|names| sorted_unique(names)) else {
        return Err(bad_format("egress.hosts is not a sorted list of names without repeats"));
    };
    for name in names {
        if !host_reads_as_itself(name) {
            // an authority the proxy refuses is "not a host name the egress proxy reads"; one it reads as another is "not lower case"
            let reads = host_reads_as_another(name);
            let shown = repr(&Value::String(name.to_string()));
            return Err(bad_format(&if reads { format!("{shown} is not a lower case host name") } else { format!("{shown} is not a host name the egress proxy reads") }));
        }
    }
    Ok(())
}

/// Whether the egress proxy reads `name` as a host, though not as the host `name` itself (an upper case letter or a
/// trailing dot): the difference between the two refusals of `read_hosts`.
fn host_reads_as_another(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    (trimmed != name) && host_reads_as_itself(trimmed)
}

/// `refusals` and `terms_of`: the terms a verified manifest gives, or why its terms cannot be held.
fn terms_of(manifest: &Manifest, files: &std::collections::BTreeMap<String, Vec<u8>>, declares_zone_reach: bool, implied: &[String]) -> Result<Terms, String> {
    let not_held = |key: &str| format!("policy.{key}: no reader of an agent home holds this yet, so it is not recorded");
    for key in manifest.files.keys() {
        if !HELD_FILES.contains(&key.as_str()) {
            return Err(not_held(key));
        }
    }
    for key in manifest_text::value_keys() {
        if manifest.values.contains_key(key) && !HELD_VALUES.contains(&key) {
            return Err(not_held(key));
        }
    }
    let mut named = manifest.list("points");
    named.sort();
    if named != implied {
        let spell = |names: &[String]| if names.is_empty() { "no point".to_string() } else { names.join(", ") };
        return Err(format!(
            "policy.points names {} and the rules read the fields of {}; a manifest names exactly the points its rules read, so the policy built from the image alone is the one it names",
            spell(&named),
            spell(implied)
        ));
    }
    let certainty = manifest.text("cc_required_certainty").unwrap_or(DEFAULT_CERTAINTY);
    let agreement = manifest.number("cc_engine_agreement").unwrap_or(DEFAULT_AGREEMENT);
    if (certainty, agreement) != (DEFAULT_CERTAINTY, DEFAULT_AGREEMENT) && declares_zone_reach {
        return Err("policy.cc_required_certainty and policy.cc_engine_agreement stricter than likely and 1 move zone_reach from protected to unknown, and the Rust hook does not search whether that widens this policy; decide with the Python hook".to_string());
    }
    let mut protected: std::collections::BTreeSet<String> = manifest.list("cc_protected").into_iter().collect();
    if let Some(zones) = files.get("zones") {
        protected.extend(read_zones(zones)?);
    }
    if let Some(hosts) = files.get("egress_hosts") {
        read_hosts(hosts)?;
    }
    Ok(Terms { protected: protected.into_iter().collect(), manifest_sha256: manifest.sha256.clone() })
}

/// What `recorded` is given of the home's attestation: the manifest hash it names ("" for none) and its generation.
pub struct Attested {
    pub named: String,
    pub generation: i64,
}

/// What the check reads of the image.
pub struct ImageFacts {
    /// The image without a closing line feed (`_bare`), whose sha256 a manifest names.
    pub sha256: String,
    pub declares_zone_reach: bool,
    /// The information points the image's evidence fields name (`implied_information_points`), sorted.
    pub implied_information_points: Vec<String>,
}

/// `manifest_home.recorded`: the terms of a home that holds its authority key. `DEFAULT` when its attestation names no
/// manifest, it holds no copy and its floor is not in force; else the recorded copy verified again. The error is the
/// sentence the hook answers a deny with.
pub fn recorded(home: &Path, authority_raw: &[u8; 32], image: &ImageFacts, attested: &Attested, now: i64) -> Result<Terms, String> {
    let authority = VerifyingKey::from_bytes(authority_raw).map_err(|failure| failure.to_string())?;
    let witness = read_floor(home, &authority)?;
    let again = "run `prismpath agent init --policy NAME.policy.md` again";
    if witness.is_some() && !home.join(super::home::ATTESTATION_FILE).is_file() {
        return Err(format!("the home has held a policy manifest and holds no attestation of its policy; {again}"));
    }
    let (named, generation) = (&attested.named, attested.generation);
    let Some(witness) = witness else {
        if !named.is_empty() || generation != 1 {
            return Err(format!("the home's attestation goes with a manifest floor and the home holds no signed floor; {again}"));
        }
        return recorded_without_floor(home, image, named);
    };
    if generation != witness.generation {
        return Err(format!(
            "the home's attestation is of generation {generation} and its signed floor of {}, so one of them is from another time; {again}",
            witness.generation
        ));
    }
    if *named != witness.current {
        return Err(format!("the home's attestation is not the one its signed floor says is in force (an attestation from before, or one half written); {again}"));
    }
    let Some(path) = recorded_path(home)? else {
        if !named.is_empty() {
            return Err(format!("the home's attestation names a policy manifest and the home holds no copy of it; {again}"));
        }
        return without_manifest(image);
    };
    if named.is_empty() {
        return Err(format!("the home holds a policy manifest its attestation does not name; {again}"));
    }
    let directory = path.parent().unwrap_or(home);
    let signed = verify_signature(&path, authority_raw)?;
    let text = std::fs::read(&path).map_err(|_| "the recorded manifest does not read (OSError)".to_string()).and_then(|bytes| {
        String::from_utf8(bytes).map_err(|_| "the recorded manifest does not read (UnicodeDecodeError)".to_string())
    })?;
    let manifest = manifest_text::parse(&crate::pyval::universal_newlines(&text)).ok_or_else(|| "the recorded manifest does not read (ManifestError)".to_string())?;
    if signed.get("flow_sha256").and_then(Value::as_str) != Some(manifest.sha256.as_str()) {
        return Err("the recorded manifest is not the text its signature covers".to_string());
    }
    if manifest.sha256 != *named {
        return Err(format!("the recorded manifest is not the one the home's attestation names (a copy from before, or one half written); {again}"));
    }
    let recorded_seq = witness.streams.iter().find(|(stream, _)| *stream == manifest.stream).map_or(0, |(_, seq)| *seq);
    if recorded_seq != manifest.seq {
        return Err(format!(
            "the recorded manifest is seq {} of {}, and the home's signed floor records seq {recorded_seq} for it, so it is a copy from before or one half written",
            manifest.seq, manifest.stream
        ));
    }
    if manifest.image_sha256 != image.sha256 {
        return Err("the recorded manifest names another image than the recorded policy; run `prismpath agent init --policy` again".to_string());
    }
    let end = manifest_text::expiry(&manifest, signed_time(&signed));
    if end.is_none_or(|end| now >= end) || manifest.not_before.is_some_and(|before| now < before) {
        return Err("the recorded manifest is not in force now (its release ended or has not begun); sign a new release and run `prismpath agent init --policy` again".to_string());
    }
    let mut files = std::collections::BTreeMap::new();
    for (key, reference) in &manifest.files {
        match read_beside(directory, &reference.path) {
            Some(data) if crate::sha256_hex(&data) == reference.sha256 => {
                files.insert(key.clone(), data);
            }
            _ => return Err(format!("the recorded manifest's {} is not the file its hash says", reference.path)),
        }
    }
    terms_of(&manifest, &files, image.declares_zone_reach, &image.implied_information_points).map_err(|why| format!("the recorded manifest's terms do not read ({why})"))
}

/// A home that holds no copy of a manifest runs the default terms, unless its image reads an evidence field, which only a
/// manifest may bind the point of (`recorded`).
fn without_manifest(image: &ImageFacts) -> Result<Terms, String> {
    if image.implied_information_points.is_empty() {
        return Ok(Terms::default());
    }
    Err("the recorded policy reads an evidence field and the home recorded no manifest that names its point; record it with `prismpath agent init --policy NAME.policy.md`".to_string())
}

/// A home with no signed floor and an attestation that names no manifest: the default terms, unless it holds a copy.
fn recorded_without_floor(home: &Path, image: &ImageFacts, named: &str) -> Result<Terms, String> {
    let again = "run `prismpath agent init --policy NAME.policy.md` again";
    match recorded_path(home)? {
        None => without_manifest(image),
        Some(_) if named.is_empty() => Err(format!("the home holds a policy manifest its attestation does not name; {again}")),
        Some(_) => Err(format!("the home's attestation goes with a manifest floor and the home holds no signed floor; {again}")),
    }
}

/// `flow_authority.verify_flow(path, [authority.pub])`: the signature on the recorded copy, and the flow manifest it
/// covers.
fn verify_signature(path: &Path, authority_raw: &[u8; 32]) -> Result<Value, String> {
    let beside = |suffix: &str| PathBuf::from(format!("{}{suffix}", path.display()));
    let (json_path, sig_path) = (beside(".manifest.json"), beside(".manifest.sig"));
    let (document, signature) = (std::fs::read(&json_path).ok(), std::fs::read(&sig_path).ok());
    let flow = std::fs::read(path).unwrap_or_default();
    let text = document.as_ref().map(|bytes| std::str::from_utf8(bytes).map_or("\u{0}".to_string(), str::to_string));
    let verdict = crate::flow_authority::verify_flow(&flow, text.as_deref(), signature.as_deref(), &[authority_raw.to_vec()], &[], None)?;
    if !verdict.ok {
        return Err(format!("the recorded manifest's signature does not hold ({})", verdict.causes.join(", ")));
    }
    Ok(verdict.manifest.unwrap_or(Value::Null))
}
