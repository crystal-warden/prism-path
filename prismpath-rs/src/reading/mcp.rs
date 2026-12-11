// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An MCP request read into the classifier's call shape (`prismpath/reading/mcp_map.py`).

use serde_json::{json, Map, Value};

use super::pystr;
use super::scan::spell;
use super::tables;
use super::listed;

fn unknown_call() -> Value {
    json!({"tool": "unknown", "args": {}})
}

/// The absolute host path a filesystem tool's path names, spelled for the classifier, or `None`.
fn host_path(raw: &Value, server_cwd: &str) -> Option<String> {
    let raw = raw.as_str().filter(|text| !text.is_empty())?;
    if raw.starts_with('~') {
        return Some(raw.to_string()); // a home path: the classifier reads it as outside the workspace
    }
    if raw.starts_with('/') {
        return Some(spell(raw));
    }
    Some(spell(&pystr::join(server_cwd, raw)))
}

/// The classifier call of one `tools/call` request's params. What it does not know in full is the unknown call.
pub fn classifier_call(params: &Value, server_cwd: &str) -> Value {
    let Some(object) = params.as_object() else {
        return unknown_call();
    };
    let empty = Value::Object(Map::new());
    let arguments = object.get("arguments").unwrap_or(&empty);
    let (Some(name), Some(arguments)) = (object.get("name").and_then(Value::as_str), arguments.as_object()) else {
        return unknown_call();
    };
    if listed(tables::TOOLS, name) {
        if name == "run_command" && arguments.contains_key("literal") {
            return unknown_call(); // only the hook knows which words a shell left unexpanded
        }
        return json!({"tool": name, "args": Value::Object(arguments.clone())});
    }
    let Some((_, tool, required, optional)) = tables::MCP_FILESYSTEM_TOOLS.iter().find(|entry| entry.0 == name) else {
        return unknown_call();
    };
    let known = |key: &String| required.contains(&key.as_str()) || optional.contains(&key.as_str());
    if !required.iter().all(|key| arguments.contains_key(*key)) || !arguments.keys().all(known) {
        return unknown_call();
    }
    if required.is_empty() {
        return json!({"tool": tool, "args": {}}); // list_allowed_directories: the server's own configuration
    }
    let Some(mut path) = host_path(&arguments["path"], server_cwd) else {
        return unknown_call();
    };
    if name == "search_files" {
        let Some(pattern) = arguments["pattern"].as_str().filter(|text| !text.is_empty() && !text.starts_with(['~', '/'])) else {
            return unknown_call();
        };
        path = format!("{}/{pattern}", path.trim_end_matches('/'));
    }
    if *tool == "write_file" {
        return json!({"tool": "write_file", "args": {"path": path, "content": ""}});
    }
    json!({"tool": tool, "args": {"path": path}})
}

/// The bytes of `text` with each `%XX` of hex digits replaced by its byte, decoded as strict UTF-8, which is
/// `urllib.parse.unquote(text, errors="strict")`. `None` where Python raises.
fn unquote_strict(text: &str) -> Option<String> {
    if !text.contains('%') {
        return Some(text.to_string());
    }
    let bytes = text.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() && bytes[at + 1].is_ascii_hexdigit() && bytes[at + 2].is_ascii_hexdigit() {
            let pair = std::str::from_utf8(&bytes[at + 1..at + 3]).ok()?;
            decoded.push(u8::from_str_radix(pair, 16).ok()?);
            at += 3;
        } else {
            decoded.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// The path of a `file:` URI with no host (or `localhost`), no query and no fragment, spelled for the classifier. This
/// follows `urllib.parse.urlsplit` of Python 3.12 for the parts the reading uses: leading control characters and
/// spaces are stripped, tabs and line breaks are removed, and the scheme is read only when it starts with a letter and
/// holds letters, digits and `+-.`.
pub fn resource_path(uri: &str) -> Option<String> {
    if uri.is_empty() {
        return None;
    }
    let stripped: String = uri.trim_start_matches(|character: char| character <= ' ').chars().filter(|character| !matches!(character, '\t' | '\r' | '\n')).collect();
    let mut rest = stripped.as_str();
    let scheme_end = rest.find(':').filter(|at| *at > 0);
    let mut scheme = String::new();
    if let Some(at) = scheme_end {
        let candidate = &rest[..at];
        let starts_with_letter = candidate.chars().next().is_some_and(|first| first.is_ascii_alphabetic());
        if starts_with_letter && candidate.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')) {
            scheme = candidate.to_ascii_lowercase();
            rest = &rest[at + 1..];
        }
    }
    let mut netloc = "";
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let end = after_slashes.find(['/', '?', '#']).unwrap_or(after_slashes.len());
        netloc = &after_slashes[..end];
        rest = &after_slashes[end..];
    }
    if scheme != "file" || !(netloc.is_empty() || netloc == "localhost") {
        return None;
    }
    if uri.contains('?') || uri.contains('#') {
        return None;
    }
    let path = unquote_strict(rest)?;
    if path.contains('%') || !path.starts_with('/') {
        return None;
    }
    Some(spell(&path))
}

/// The classifier call of one client request the proxy decides. A `tools/call` is read by [`classifier_call`], a
/// resource request of a `file:` URI is a `read_file` of its path, and anything else is unknown.
pub fn request_call(method: &Value, params: &Value, server_cwd: &str) -> Value {
    let method = method.as_str().unwrap_or("");
    if method == "tools/call" {
        return classifier_call(params, server_cwd);
    }
    if listed(tables::MCP_RESOURCE_METHODS, method) {
        if let Some(path) = params.get("uri").and_then(Value::as_str).and_then(resource_path) {
            return json!({"tool": "read_file", "args": {"path": path}});
        }
    }
    unknown_call()
}
