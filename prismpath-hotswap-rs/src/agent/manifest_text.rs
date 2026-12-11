// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The policy manifest's text read as `prismpath/kernel/policy_manifest.py`, `parse`, reads it: the front matter, the
//! fixed rule of the body and the checks between keys. A text that does not read is one refusal here, since the hook
//! names it by its class only (`ManifestError`), never by line.

use std::collections::{BTreeMap, BTreeSet};

use prismpath_rs::reading::pystr::is_space;

/// The largest sequence number and integer a manifest carries (`MAX_SEQ`, `MAX_INT`).
const MAX_SEQ: u128 = (1 << 53) - 1;
const MAX_INT: u128 = (1 << 31) - 1;
const MAX_LIST: usize = 256;
const ZONES_MAX: usize = 10000;
const ZONE_NAME_MAX: usize = 512;
const FIXED_RULE: &str = "-> refuse_135: always";
const SECONDS_PER_DAY: i64 = 86400;

/// The kinds of value a key holds (`KEYS`).
#[derive(Clone, Copy)]
enum Kind {
    Name,
    Stream,
    Token,
    Sha256,
    Path,
    Time,
    YesNo,
    Int(u128, u128),
    Enum(&'static [&'static str]),
    Reserved,
    ListTarget,
    ListToken,
    ListHostPath,
    ListGrantClass,
    ListZoneName,
}

/// Every key of a manifest, in the order of `KEYS`, with its kind and whether it is required.
const KEYS: &[(&str, Kind, bool)] = &[
    ("id", Kind::Name, true),
    ("stream", Kind::Stream, true),
    ("seq", Kind::Int(1, MAX_SEQ), true),
    ("targets", Kind::ListTarget, true),
    ("rules", Kind::Path, true),
    ("rules_sha256", Kind::Sha256, true),
    ("image", Kind::Path, true),
    ("image_sha256", Kind::Sha256, true),
    ("not_before", Kind::Time, false),
    ("expires", Kind::Time, false),
    ("valid_days", Kind::Int(1, 3650), false),
    ("widens", Kind::YesNo, true),
    ("replaces", Kind::Sha256, false),
    ("egress_hosts", Kind::Path, false),
    ("egress_hosts_sha256", Kind::Sha256, false),
    ("zones", Kind::Path, false),
    ("zones_sha256", Kind::Sha256, false),
    ("routes", Kind::Path, false),
    ("routes_sha256", Kind::Sha256, false),
    ("identity_bundle", Kind::Path, false),
    ("identity_bundle_sha256", Kind::Sha256, false),
    ("identity_map", Kind::Path, false),
    ("identity_map_sha256", Kind::Sha256, false),
    ("net_dests", Kind::Path, false),
    ("net_dests_sha256", Kind::Sha256, false),
    ("allowed_remotes", Kind::ListToken, false),
    ("max_processes", Kind::Int(1, MAX_INT), false),
    ("timeout_s", Kind::Int(1, MAX_INT), false),
    ("shell_many", Kind::Int(1, MAX_INT), false),
    ("toolchain_dirs", Kind::ListHostPath, false),
    ("ro_mounts", Kind::ListHostPath, false),
    ("local_model", Kind::Token, false),
    ("grant_classes", Kind::ListGrantClass, false),
    ("points", Kind::ListToken, false),
    ("cc_protected", Kind::ListZoneName, false),
    ("cc_index", Kind::Path, false),
    ("cc_index_sha256", Kind::Sha256, false),
    ("cc_freshness_s", Kind::Int(1, MAX_INT), false),
    ("cc_required_certainty", Kind::Enum(&["certain", "likely"]), false),
    ("cc_engine_agreement", Kind::Int(1, 64), false),
    ("domain", Kind::Reserved, false),
];

/// The side files: a path and its hash, both or neither.
pub const FILES: &[&str] = &["egress_hosts", "zones", "routes", "identity_bundle", "identity_map", "net_dests", "cc_index"];
/// The keys of the release itself (`RELEASE_KEYS`).
const RELEASE_KEYS: &[&str] =
    &["id", "stream", "seq", "targets", "rules", "rules_sha256", "image", "image_sha256", "not_before", "expires", "valid_days", "widens", "replaces"];

/// The value keys in the order of `KEYS` (`VALUE_KEYS`): every key that is not the release's, a side file, its hash or
/// reserved.
pub fn value_keys() -> impl Iterator<Item = &'static str> {
    KEYS.iter()
        .filter(|(name, kind, _)| {
            !RELEASE_KEYS.contains(name)
                && !FILES.contains(name)
                && !FILES.iter().any(|file| *name == format!("{file}_sha256"))
                && !matches!(kind, Kind::Reserved)
        })
        .map(|(name, _, _)| *name)
}

/// A value read from a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Number(i64),
    Flag(bool),
    List(Vec<String>),
}

/// A side file the manifest names: its path (relative to the manifest) and its sha256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    pub path: String,
    pub sha256: String,
}

/// What `recorded` reads of a manifest.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub stream: String,
    pub seq: i64,
    pub image_sha256: String,
    pub not_before: Option<i64>,
    pub expires: Option<i64>,
    pub valid_days: Option<i64>,
    pub files: BTreeMap<String, FileRef>,
    pub values: BTreeMap<String, Value>,
    /// The `flow_sha256` a signature covers: sha256 of the text, CR LF read as LF.
    pub sha256: String,
}

impl Manifest {
    pub fn list(&self, key: &str) -> Vec<String> {
        match self.values.get(key) {
            Some(Value::List(items)) => items.clone(),
            _ => Vec::new(),
        }
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        match self.values.get(key) {
            Some(Value::Text(text)) => Some(text),
            _ => None,
        }
    }

    pub fn number(&self, key: &str) -> Option<i64> {
        match self.values.get(key) {
            Some(Value::Number(number)) => Some(*number),
            _ => None,
        }
    }
}

/// `policy_manifest.expiry`: the Unix second a release ends, or None when it cannot be told.
pub fn expiry(manifest: &Manifest, created: Option<i64>) -> Option<i64> {
    if let Some(expires) = manifest.expires {
        return Some(expires);
    }
    let start = manifest.not_before.or(created)?;
    Some(start + manifest.valid_days? * SECONDS_PER_DAY)
}

fn all_of(text: &str, allowed: impl Fn(char) -> bool, low: usize, high: usize) -> bool {
    let count = text.chars().count();
    (low..=high).contains(&count) && text.chars().all(allowed)
}

fn int(text: &str, low: u128, high: u128) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    let value: u128 = text.parse().ok()?;
    ((low..=high).contains(&value)).then_some(value as i64)
}

fn path_part_ok(part: &str) -> bool {
    let mut characters = part.chars();
    let first = characters.next();
    let allowed_first = |c: char| c.is_ascii_alphanumeric() || "_.@+=,-".contains(c);
    first.is_some_and(allowed_first)
        && characters.all(|c| allowed_first(c) || c == ' ')
        && part.trim_matches(is_space) == part
}

fn path(text: &str) -> bool {
    let bytes = text.as_bytes();
    if text.is_empty() || text.starts_with('/') || text.contains('\\') || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') {
        return false;
    }
    text.split('/').all(|part| !matches!(part, "" | "." | "..") && path_part_ok(part))
}

fn host_path(text: &str) -> bool {
    let rest = if let Some(rest) = text.strip_prefix("workspace:") {
        rest
    } else if let Some(rest) = text.strip_prefix("~/") {
        rest
    } else if text.starts_with('/') && text != "/" {
        &text[1..]
    } else {
        return false;
    };
    if text.contains('\\') {
        return false;
    }
    rest.split('/').all(|part| !matches!(part, "" | "." | "..") && path_part_ok(part))
}

/// `calendar.timegm` of a valid civil time, from the days before a date (Howard Hinnant's algorithm).
fn timegm(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> i64 {
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    days * 86400 + hour * 3600 + minute * 60 + second
}

fn days_in(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

fn time(text: &str) -> Option<i64> {
    if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) {
        return int(text, 0, MAX_SEQ);
    }
    let bytes = text.as_bytes();
    let shape = bytes.len() == 20
        && bytes[4] == b'-' && bytes[7] == b'-' && bytes[10] == b'T' && bytes[13] == b':' && bytes[16] == b':' && bytes[19] == b'Z'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].iter().all(|at| bytes[*at].is_ascii_digit());
    if !shape {
        return None;
    }
    let number = |from: usize, to: usize| text[from..to].parse::<i64>().unwrap_or(0);
    let (year, month, day, hour, minute, second) = (number(0, 4), number(5, 7), number(8, 10), number(11, 13), number(14, 16), number(17, 19));
    let valid = (1970..=9999).contains(&year) && (1..=12).contains(&month) && (1..=days_in(year, month)).contains(&day) && hour < 24 && minute < 60 && second < 60;
    valid.then(|| timegm(year, month, day, hour, minute, second))
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_stream(text: &str) -> bool {
    all_of(text, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._/-".contains(c), 1, 64)
}

fn is_target(text: &str) -> bool {
    let mut characters = text.chars();
    characters.next().is_some_and(|c| c.is_ascii_lowercase()) && text.chars().count() <= 32 && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-".contains(c))
}

fn is_token(text: &str) -> bool {
    all_of(text, |c| c.is_ascii_alphanumeric() || "_.:@/-".contains(c), 1, 128)
}

fn is_name(text: &str) -> bool {
    all_of(text, |c| c.is_ascii_alphanumeric() || "_.-".contains(c), 1, 64)
}

fn is_grant_class(text: &str) -> bool {
    let mut characters = text.chars();
    characters.next().is_some_and(|c| c.is_ascii_lowercase()) && text.chars().count() <= 32 && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_zone_name(text: &str) -> bool {
    all_of(text, |c| c.is_ascii_alphanumeric() || "_.:@-".contains(c), 1, ZONE_NAME_MAX) && !matches!(text, "." | "..")
}

/// A scalar of the kind, or None when its text is not of that form.
fn scalar(kind: Kind, text: &str) -> Option<Value> {
    Some(match kind {
        Kind::Token if is_token(text) => Value::Text(text.to_string()),
        Kind::Name if is_name(text) => Value::Text(text.to_string()),
        Kind::Stream if is_stream(text) => Value::Text(text.to_string()),
        Kind::Sha256 if is_sha256(text) => Value::Text(text.to_string()),
        Kind::Path if path(text) => Value::Text(text.to_string()),
        Kind::Time => Value::Number(time(text)?),
        Kind::YesNo if matches!(text, "yes" | "no") => Value::Flag(text == "yes"),
        Kind::Int(low, high) => Value::Number(int(text, low, high)?),
        Kind::Enum(words) if words.contains(&text) => Value::Text(text.to_string()),
        _ => return None,
    })
}

fn value(kind: Kind, text: &str) -> Option<Value> {
    let (item_ok, limit, sorted_targets): (fn(&str) -> bool, usize, bool) = match kind {
        Kind::Reserved => return None,
        Kind::ListTarget => (is_target, MAX_LIST, true),
        Kind::ListToken => (is_token, MAX_LIST, false),
        Kind::ListHostPath => (host_path, MAX_LIST, false),
        Kind::ListGrantClass => (is_grant_class, MAX_LIST, false),
        Kind::ListZoneName => (is_zone_name, ZONES_MAX, false),
        other => return scalar(other, text),
    };
    let parts: Vec<&str> = if text.trim_matches(is_space).is_empty() { Vec::new() } else { text.split('|').map(|part| part.trim_matches(is_space)).collect() };
    if parts.len() > limit || !parts.iter().all(|part| item_ok(part)) {
        return None;
    }
    if sorted_targets && parts.is_empty() {
        return None;
    }
    if parts.iter().collect::<BTreeSet<_>>().len() != parts.len() {
        return None;
    }
    let mut items: Vec<String> = parts.iter().map(|part| part.to_string()).collect();
    if sorted_targets {
        items.sort();
    }
    Some(Value::List(items))
}

/// `str.isprintable` for a character, by what `repr` does to it: a printable character is written as itself.
fn printable(character: char) -> bool {
    if character.is_ascii() {
        return (' '..='~').contains(&character);
    }
    let shown = prismpath_rs::guard::unicode::py_repr(&character.to_string());
    shown.chars().count() == 3 && shown.chars().nth(1) == Some(character)
}

fn control_free(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    for (at, character) in characters.iter().enumerate() {
        if *character == '\n' || (*character == '\r' && characters.get(at + 1) == Some(&'\n')) {
            continue;
        }
        if character.is_control() || matches!(character, '\u{2028}' | '\u{2029}' | '\u{feff}') {
            return false;
        }
    }
    true
}

type Bucket = BTreeMap<String, String>;

/// The front matter's `policy.` keys and flow keys, or None for a block that does not read.
fn front(lines: &[&str]) -> Option<(Bucket, Bucket, usize)> {
    if lines.first() != Some(&"---") {
        return None;
    }
    let (mut keys, mut flow) = (Bucket::new(), Bucket::new());
    for (at, text) in lines.iter().enumerate().skip(1) {
        if *text == "---" {
            return Some((keys, flow, at + 1));
        }
        if text.trim_matches(is_space) == "---" {
            return None;
        }
        if text.trim_matches(' ').is_empty() {
            continue;
        }
        if !text.contains(':') || text.starts_with([' ', '\t']) {
            return None;
        }
        let (key, rest) = text.split_once(':')?;
        let rest = rest.trim_matches(' ');
        let mut key_characters = key.chars();
        let key_ok = key_characters.next().is_some_and(|c| c.is_ascii_alphabetic()) && key_characters.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        if !key_ok {
            return None;
        }
        let (name, bucket) = if let Some(name) = key.strip_prefix("policy.") {
            if !KEYS.iter().any(|(known, _, _)| *known == name) {
                return None;
            }
            (name.to_string(), &mut keys)
        } else if matches!(key, "name" | "description" | "start") {
            let fine = if key == "description" { rest.chars().all(printable) && rest.chars().count() <= 200 } else { is_stream(rest) };
            if !fine {
                return None;
            }
            (key.to_string(), &mut flow)
        } else {
            return None;
        };
        if bucket.insert(name, rest.to_string()).is_some() {
            return None;
        }
    }
    None
}

fn heading(text: &str) -> bool {
    let rest = text.trim_start_matches(is_space);
    let Some(rest) = rest.strip_prefix("##") else { return false };
    let after = rest.trim_start_matches(is_space);
    after.len() < rest.len() && after.chars().next().is_some_and(|c| !is_space(c))
}

fn rule_line(text: &str) -> bool {
    let rest = text.trim_start_matches(is_space);
    rest.starts_with("->") || rest.strip_prefix('-').is_some_and(|after| after.trim_start_matches(is_space).starts_with("->"))
}

fn policy_key_line(text: &str) -> bool {
    let rest = text.trim_start_matches(is_space);
    let Some(rest) = rest.strip_prefix("policy.") else { return false };
    let name_length = rest.bytes().take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_').count();
    name_length > 0 && rest[name_length..].trim_start_matches(is_space).starts_with(':')
}

/// The body holds the one fixed rule under a `##` heading and nothing that reads as a signed key.
fn body_ok(lines: &[&str], start: usize) -> bool {
    let mut under = false;
    let mut rules = Vec::new();
    for text in &lines[start.min(lines.len())..] {
        if policy_key_line(text) || text.trim_matches(is_space) == "---" {
            return false;
        }
        if heading(text) {
            under = true;
        }
        if rule_line(text) {
            rules.push((text.trim_matches(is_space), under));
        }
    }
    !rules.is_empty() && rules.iter().all(|(text, under)| *text == FIXED_RULE && *under) && rules.len() == 1
}

/// `policy_manifest.parse` of text already read through universal newlines. None is a `ManifestError`.
pub fn parse(text: &str) -> Option<Manifest> {
    if !control_free(text) {
        return None;
    }
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    let (keys, flow, body_at) = front(&lines)?;
    let mut values: BTreeMap<String, Value> = BTreeMap::new();
    for (name, written) in &keys {
        let kind = KEYS.iter().find(|(known, _, _)| known == name)?.1;
        values.insert(name.clone(), value(kind, written)?);
    }
    if !body_ok(&lines, body_at) {
        return None;
    }
    if KEYS.iter().any(|(name, _, required)| *required && !keys.contains_key(*name)) {
        return None;
    }
    let stream = match values.get("stream") {
        Some(Value::Text(stream)) => stream.clone(),
        _ => return None,
    };
    if flow.get("name") != Some(&stream) {
        return None;
    }
    if keys.contains_key("expires") == keys.contains_key("valid_days") {
        return None;
    }
    for name in FILES {
        if keys.contains_key(*name) != keys.contains_key(&format!("{name}_sha256")) {
            return None;
        }
    }
    let number = |key: &str| match values.get(key) {
        Some(Value::Number(number)) => Some(*number),
        _ => None,
    };
    if let (Some(before), Some(expires)) = (number("not_before"), number("expires")) {
        if expires <= before {
            return None;
        }
    }
    let replaces = matches!(values.get("replaces"), Some(Value::Text(text)) if !text.is_empty());
    if values.get("widens") == Some(&Value::Flag(false)) && !replaces {
        return None;
    }
    let mut seen = BTreeSet::new();
    for name in ["rules", "image"].iter().chain(FILES.iter()) {
        if let Some(Value::Text(file)) = values.get(*name) {
            if !seen.insert(file.clone()) {
                return None;
            }
        }
    }
    let text_of = |key: &str| match values.get(key) {
        Some(Value::Text(text)) => Some(text.clone()),
        _ => None,
    };
    let mut files = BTreeMap::new();
    for name in FILES {
        if let Some(path) = text_of(name) {
            files.insert(name.to_string(), FileRef { path, sha256: text_of(&format!("{name}_sha256"))? });
        }
    }
    Some(Manifest {
        stream,
        seq: number("seq")?,
        image_sha256: text_of("image_sha256")?,
        not_before: number("not_before"),
        expires: number("expires"),
        valid_days: number("valid_days"),
        files,
        values,
        sha256: crate::sha256_hex(text.as_bytes()),
    })
}
