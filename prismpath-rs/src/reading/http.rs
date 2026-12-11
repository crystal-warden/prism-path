// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The reading of one HTTP request (`prismpath/reading/http_request.py`), without a grant verifier.
//!
//! Python reads the method, target, query and headers with anchored regular expressions. Each pattern ends in `$`, which
//! in Python also matches before one final newline, so `GET\n` is a token and `/a\n` is a path. The patterns are written
//! out here as character tests with that same allowance rather than taken from a regex library.

use serde_json::{json, Map, Value};

use super::pystr;

const READING_VERSION: u64 = 1;
const GRANT_HEADER: &str = "x-prismpath-grant";
const SMALL_BODY: u64 = 64 * 1024;
const MAX_BODY: u64 = 1024 * 1024;
const MAX_TARGET: usize = 2048;

/// Python's `$` at the end of a pattern: the whole text, or the text before one final newline.
fn anchored(text: &str, inner: impl Fn(&str) -> bool) -> bool {
    inner(text) || text.strip_suffix('\n').is_some_and(inner)
}

fn is_token(text: &str) -> bool {
    let length = text.chars().count();
    (1..=16).contains(&length) && text.chars().all(|character| character.is_ascii_alphanumeric() || "!#$%&'*+.^_`|~-".contains(character))
}

fn is_path(text: &str) -> bool {
    text.strip_prefix('/')
        .is_some_and(|rest| rest.chars().all(|character| character.is_ascii_alphanumeric() || "._~+=@:,/-".contains(character)))
}

fn is_query(text: &str) -> bool {
    text.chars().all(|character| ('\u{21}'..='\u{7e}').contains(&character))
}

fn is_digits(text: &str) -> bool {
    (1..=12).contains(&text.len()) && text.chars().all(|character| character.is_ascii_digit())
}

fn is_class(text: &str) -> bool {
    let mut characters = text.chars();
    characters.next().is_some_and(|first| first.is_ascii_lowercase())
        && text.chars().count() <= 32
        && characters.all(|character| character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_')
}

fn is_media_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "!#$&^_.+-".contains(character)
}

/// `method_class`: `read`, `write`, `delete`, `other`, or `unknown` for a method that is not a token.
pub fn method_class(method: &Value) -> &'static str {
    let Some(method) = method.as_str().filter(|text| anchored(text, is_token)) else {
        return "unknown";
    };
    match method {
        "GET" | "HEAD" => "read",
        "POST" | "PUT" | "PATCH" => "write",
        "DELETE" => "delete",
        _ => "other",
    }
}

/// `(path or None when it cannot be read, query class)` of a request target.
pub fn split_target(target: &Value) -> (Option<String>, &'static str) {
    let Some(target) = target.as_str().filter(|text| pystr::char_length(text) <= MAX_TARGET && text.starts_with('/')) else {
        return (None, "unknown");
    };
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let query_class = match query {
        None => "none",
        Some("") => "none",
        Some(query) if anchored(query, is_query) && !query.contains('#') => "present",
        Some(_) => "unknown",
    };
    if !anchored(path, is_path) || path.split('/').any(|segment| segment == "." || segment == "..") || path.contains("//") {
        return (None, query_class);
    }
    (Some(path.to_string()), query_class)
}

/// `content_class` of the Content-Type values: `json`, `form`, `text`, `other`, `none` for no header or `unknown`.
pub fn content_class(values: &[&str]) -> &'static str {
    let [only] = values else {
        return if values.is_empty() { "none" } else { "unknown" };
    };
    let trimmed = only.trim_matches(pystr::is_space);
    let Some((kind, rest)) = trimmed.split_once('/') else {
        return "unknown";
    };
    let sub_end = rest.find(|character: char| !is_media_character(character)).unwrap_or(rest.len());
    let (sub, after) = rest.split_at(sub_end);
    if kind.is_empty() || sub.is_empty() || !kind.chars().all(is_media_character) {
        return "unknown";
    }
    let after = after.trim_start_matches(pystr::is_space);
    let parameters_fit = after.is_empty() || (after.starts_with(';') && !after.contains('\n'));
    if !parameters_fit {
        return "unknown";
    }
    let (kind, sub) = (kind.to_ascii_lowercase(), sub.to_ascii_lowercase());
    if kind == "application" && (sub == "json" || sub.ends_with("+json")) {
        "json"
    } else if kind == "application" && sub == "x-www-form-urlencoded" {
        "form"
    } else if kind == "text" {
        "text"
    } else {
        "other"
    }
}

/// The body length a request declares, 0 when it declares none, `None` when it cannot be read.
pub fn declared_length(lengths: &[&str], transfer_encoding: &[&str]) -> Option<u64> {
    if !transfer_encoding.is_empty() || lengths.len() > 1 {
        return None;
    }
    let Some(length) = lengths.first() else {
        return Some(0);
    };
    // `int()` strips the final newline the pattern allowed.
    let digits = if anchored(length, is_digits) { length.strip_suffix('\n').unwrap_or(length) } else { return None };
    digits.parse().ok()
}

/// `body_class` of a declared length.
pub fn body_class(length: Option<u64>) -> &'static str {
    match length {
        None => "unknown",
        Some(0) => "none",
        Some(length) if length <= SMALL_BODY => "small",
        Some(length) if length <= MAX_BODY => "large",
        Some(_) => "oversize",
    }
}

/// The owner's route table, in order: `(lower case path, prefix, class)`.
#[derive(Debug, Clone, Default)]
pub struct Routes {
    entries: Vec<(String, bool, String)>,
}

impl Routes {
    /// The table of `{"routes": [{"match": PATH, "class": NAME}, ...]}`, or the refusal text.
    pub fn from_doc(doc: &Value) -> Result<Routes, String> {
        let shape = "the route table is {\"routes\": [{\"match\": \"/admin/*\", \"class\": \"admin\"}, ...]}";
        let rows = doc.as_object().filter(|object| object.len() == 1).and_then(|object| object.get("routes")).and_then(Value::as_array);
        let Some(rows) = rows else {
            return Err(shape.to_string());
        };
        let mut entries = Vec::new();
        for row in rows {
            let pair = row.as_object().filter(|object| object.len() == 2);
            let (Some(matched), Some(name)) = (
                pair.and_then(|object| object.get("match")).and_then(Value::as_str),
                pair.and_then(|object| object.get("class")).and_then(Value::as_str),
            ) else {
                return Err(format!("a route is {{\"match\": PATH, \"class\": NAME}}, not {row}"));
            };
            let prefix = matched.ends_with("/*");
            let base = if prefix { &matched[..matched.len() - 2] } else { matched };
            let plain = (base.is_empty() && prefix)
                || (!base.is_empty() && anchored(base, is_path) && !base.contains("//") && (base == "/" || !base.ends_with('/')));
            if !plain {
                return Err(format!("route {matched:?} is not a path of plain characters, with `*` only as a closing `/*`"));
            }
            if !anchored(name, is_class) || name == "unknown" || name == "other" {
                return Err(format!("route class {name:?} must be lower case letters, digits and `_`, and not `other` or `unknown`"));
            }
            entries.push((base.to_ascii_lowercase(), prefix, name.to_string()));
        }
        Ok(Routes { entries })
    }

    /// The entries in order: `(lower case path, prefix, class)`.
    pub fn entries(&self) -> &[(String, bool, String)] {
        &self.entries
    }

    /// The table as canon/2 bytes, in order, with each path lower case, so the same table is the same bytes whatever its
    /// file's spacing or key order (`Routes.canonical`).
    pub fn canonical(&self) -> Vec<u8> {
        let rows: Vec<Value> = self.entries.iter().map(|(base, prefix, name)| json!({"match": format!("{base}{}", if *prefix { "/*" } else { "" }), "class": name})).collect();
        crate::canon2::write_json(&json!({"routes": rows})).expect("a route table is plain text")
    }

    /// Every class the table can give, sorted, with `other` and `unknown`.
    pub fn classes(&self) -> Vec<String> {
        let names: std::collections::BTreeSet<String> = self.entries.iter().map(|(_, _, name)| name.clone()).chain(["other".to_string(), "unknown".to_string()]).collect();
        names.into_iter().collect()
    }

    /// The class of a path: the first entry that matches, ignoring case, else `other`.
    pub fn classify(&self, path: &str) -> &str {
        let lower = path.to_ascii_lowercase();
        for (base, prefix, name) in &self.entries {
            if lower == *base || (*prefix && (lower.starts_with(&format!("{base}/")) || base.is_empty())) {
                return name;
            }
        }
        "other"
    }
}

/// The values a header map holds under a lower case name.
fn header_values<'a>(headers: &'a Value, name: &str) -> Vec<&'a str> {
    headers.get(name).and_then(Value::as_array).map(|values| values.iter().filter_map(Value::as_str).collect()).unwrap_or_default()
}

/// The reading of a request read without a grant verifier. `body_length` is the length the proxy holds, or `None`.
pub fn read(method: &Value, target: &Value, headers: &Value, routes: &Routes, body_length: Option<u64>, workload: Option<&str>, agent: Option<&str>) -> Value {
    let (path, query) = split_target(target);
    let path_class = match &path {
        None => "unknown".to_string(),
        Some(path) => routes.classify(path).to_string(),
    };
    let grant = if header_values(headers, GRANT_HEADER).is_empty() { "none" } else { "invalid" };
    let mut reading = Map::new();
    reading.insert("http_reading_version".to_string(), json!(READING_VERSION));
    reading.insert("method_class".to_string(), json!(method_class(method)));
    reading.insert("path_class".to_string(), json!(path_class));
    reading.insert("body_class".to_string(), json!(body_class(body_length)));
    reading.insert("content_class".to_string(), json!(content_class(&header_values(headers, "content-type"))));
    reading.insert("query".to_string(), json!(query));
    reading.insert("grant".to_string(), json!(grant));
    if let Some(workload) = workload {
        reading.insert("workload".to_string(), json!(workload));
    }
    if let Some(agent) = agent {
        reading.insert("agent".to_string(), json!(agent));
    }
    Value::Object(reading)
}
