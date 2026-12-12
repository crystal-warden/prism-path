// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the sandbox's own run of an allowed shell command shows about what the command tried and could not do, the port
//! of `prismpath/agent/observe.py`.
//!
//! An observation is evidence about the worker. It changes what the system knows and never what it is permitted to do.
//! The runner reads the command's own result, its exit status, whether it hit the time limit and the error texts on its
//! standard error, so every entry is labelled `method: "stderr-pattern"`. The observation and the outcome of the runner
//! are written to the run the receipt belongs to (`run_outcomes`), bound to that receipt; when the run directory is not
//! reachable the decider is asked over its unix socket instead.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use prismpath_rs::reading::pystr::split_whitespace;
use serde_json::{json, Value};

use crate::run_store::{Run, RunError};
use crate::run_outcomes::RunnerAccount;
use super::process_limit::METHODS;

pub const METHOD: &str = "stderr-pattern";
pub const MAX_SIGNALS: usize = 8;
pub const MAX_TEXT: usize = 200;
pub const EVENT: &str = "PrismPathObservation";
pub const MAX_STDERR: usize = 1 << 16;
pub const SOCKET_TIMEOUT_SECONDS: u64 = 10;

/// `str.splitlines()`: the line boundaries Python knows, none of them kept, and no empty line after a final boundary.
fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut characters = text.char_indices().peekable();
    while let Some((at, character)) = characters.next() {
        if matches!(character, '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            lines.push(&text[start..at]);
            let mut end = at + character.len_utf8();
            if character == '\r' && characters.peek().is_some_and(|(_, next)| *next == '\n') {
                characters.next();
                end += 1;
            }
            start = end;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// The kind a line of standard error is, or none. The table is `_PATTERNS` of `prismpath/agent/observe.py`, which is its
/// one authority, and `test_sandbox_runner_cross_language.rs` holds this copy to it by comparing the observations each
/// runner records. The order is the order of Python's table, and `path-absent` is deliberately not called a refusal.
fn kind_of(line: &str) -> Option<&'static str> {
    let holds = line.strip_prefix("PrismPath holds ").is_some_and(|rest| rest.match_indices(" read only for shell commands").any(|(at, _)| at >= 1));
    if holds {
        return Some("zone-held");
    }
    if line.starts_with(super::appeared::NOTE_START) {
        return Some("appeared");
    }
    let has = |texts: &[&str]| texts.iter().any(|text| line.contains(text));
    if has(&["Permission denied", "Operation not permitted"]) {
        return Some("access-denied");
    }
    if has(&["Read-only file system"]) {
        return Some("write-refused");
    }
    if has(&["No such file or directory"]) {
        return Some("path-absent");
    }
    if has(&["Network is unreachable", "Temporary failure in name resolution", "Name or service not known", "Could not resolve host", "Cannot assign requested address"]) {
        return Some("network-unreachable");
    }
    if has(&["Cannot fork", "fork: retry", "Resource temporarily unavailable"]) {
        return Some("process-limit");
    }
    None
}

/// The error texts in `stderr` that look like the sandbox stopping an access, one per line, at most `MAX_SIGNALS`, each
/// text cut to `MAX_TEXT` characters. A time-out is its own signal.
pub fn signals(stderr: &[u8], timed_out: bool) -> Vec<Value> {
    let mut found: Vec<Value> = Vec::new();
    let text = String::from_utf8_lossy(stderr);
    for line in split_lines(&text) {
        if let Some(kind) = kind_of(line) {
            let squeezed = split_whitespace(line).join(" ");
            found.push(json!({"kind": kind, "text": squeezed.chars().take(MAX_TEXT).collect::<String>()}));
        }
        if found.len() >= MAX_SIGNALS {
            break;
        }
    }
    if timed_out {
        found.push(json!({"kind": "time-limit", "text": "stopped at the time limit"}));
    }
    found
}

/// The `observed` body for one finished sandboxed command, or none when its standard error shows nothing. `backend` is
/// the per call sandbox that ran the command (`bwrap` or `landlock`).
pub fn observed(returncode: i64, stderr: &[u8], timed_out: bool, backend: Option<&str>, limit_method: Option<&str>) -> Option<Value> {
    let found = signals(stderr, timed_out);
    if found.is_empty() {
        return None;
    }
    let mut body = json!({"method": METHOD, "exit_status": returncode, "timed_out": timed_out, "signals": found});
    if let Some(name) = backend.filter(|name| !name.is_empty()) {
        body["backend"] = json!(name.chars().take(16).collect::<String>());
    }
    if let Some(method) = limit_method.filter(|method| METHODS.contains(method)) {
        body["limit_method"] = json!(method);
    }
    Some(body)
}

/// What the runner was told to bind an observation to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub session: String,
    pub receipt: i64,
    pub image_sha256: String,
    pub profile_sha256: String,
    pub tool_use_id: Option<String>,
    pub command_sha256: String,
}

/// What a finished command showed, as the runner reports it.
pub struct Finished<'a> {
    pub returncode: i64,
    pub stderr: &'a [u8],
    pub timed_out: bool,
    pub backend: Option<&'a str>,
    pub limit_method: Option<&'a str>,
}

/// Record the observation of one finished command on the run in `run_dir`, bound to the receipt of the allowed call, and
/// the fact that the runner finished it as an outcome of that receipt. Returns the observation's sequence number, or none
/// when there was nothing to observe.
pub fn record(run_dir: &Path, binding: &Binding, finished: &Finished) -> Result<Option<usize>, RunError> {
    let run = Run::at(run_dir, &binding.session, None);
    let number = match observed(finished.returncode, finished.stderr, finished.timed_out, finished.backend, finished.limit_method) {
        Some(body) => Some(run.observe(binding.receipt, &binding.image_sha256, &binding.profile_sha256, &body)?),
        None => None,
    };
    let account = RunnerAccount { tool_use_id: binding.tool_use_id.as_deref(), command_sha256: &binding.command_sha256 };
    run.outcome_of_runner(binding.receipt, &binding.image_sha256, &binding.profile_sha256, finished.returncode, finished.timed_out, Some(account))?;
    Ok(number)
}

/// Ask the decider to record the observation of one finished command. The decider reads the error texts itself, from
/// the tail of `stderr`, and refuses a receipt or a hash that is not the call's. What a caller inside the sandbox sends
/// is a claim, and it can only add knowledge, never widen anything.
pub fn send(socket_path: &str, binding: &Binding, finished: &Finished) -> Result<(), String> {
    let tail = &finished.stderr[finished.stderr.len().saturating_sub(MAX_STDERR)..];
    let body = json!({"hook_event_name": EVENT, "session_id": binding.session, "receipt": binding.receipt,
        "image_sha256": binding.image_sha256, "profile_sha256": binding.profile_sha256, "returncode": finished.returncode,
        "timed_out": finished.timed_out, "stderr": String::from_utf8_lossy(tail), "backend": finished.backend.unwrap_or(""),
        "limit_method": finished.limit_method.unwrap_or(""), "tool_use_id": binding.tool_use_id.as_deref().unwrap_or(""), "command_sha256": binding.command_sha256});
    let timeout = Some(Duration::from_secs(SOCKET_TIMEOUT_SECONDS));
    let mut socket = UnixStream::connect(socket_path).map_err(|failure| failure.to_string())?;
    socket.set_read_timeout(timeout).and_then(|()| socket.set_write_timeout(timeout)).map_err(|failure| failure.to_string())?;
    socket.write_all(body.to_string().as_bytes()).map_err(|failure| failure.to_string())?;
    socket.shutdown(std::net::Shutdown::Write).map_err(|failure| failure.to_string())?;
    let mut reply = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        let count = socket.read(&mut chunk).map_err(|failure| failure.to_string())?;
        if count == 0 {
            break;
        }
        reply.extend_from_slice(&chunk[..count]);
        if reply.len() > 65536 {
            break;
        }
    }
    let answer: Value = serde_json::from_slice(&reply).map_err(|failure| failure.to_string())?;
    match answer.get("recorded") {
        Some(Value::Bool(true)) => Ok(()),
        _ => Err(answer.get("systemMessage").and_then(Value::as_str).map_or_else(|| "not recorded".to_string(), str::to_string)),
    }
}

/// `' '.join(text.split())[:120]`: the words of an error, as the runner says it on standard error.
pub fn short_words(text: &str) -> String {
    split_whitespace(text).join(" ").chars().take(120).collect()
}
