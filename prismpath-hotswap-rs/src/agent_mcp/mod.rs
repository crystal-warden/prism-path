// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A stdio MCP proxy that decides every client request against a signed agent policy before the server sees it. The Rust
//! twin of `prismpath/agent/mcp_proxy.py`, held to it by a frozen corpus (`agent_proxies.json`) and by running one
//! scripted server and one client through both.
//!
//! The proxy starts the downstream MCP server command as a child process and relays newline delimited JSON-RPC between
//! its own standard streams (the client) and the child's. Every client message is one of three kinds, exactly as the
//! Python module lists them: a method on [`PASSED`] (relayed as the same bytes), a method on [`DECIDED`] (read into the
//! classifier's call shape by `prismpath_rs::reading::mcp`, classified against the workspace, decided by the core image
//! under the policy, receipted by the governor before anything else happens, and forwarded only when allowed), or any other
//! method (refused with a JSON-RPC error and no receipt). A line that is not one well formed JSON-RPC message is never
//! forwarded and is answered with an error that has a null id.
//!
//! What this proxy does not have is the agent home. Python decides under a home that holds the keys, the attested policy,
//! the action floor and the zone file. This proxy decides under a policy image and a runs directory alone, with no zone
//! declared and no action floor, which is the part of the Python proxy the core image library, the readings and the
//! governor are ported for. The rest belongs to the agent port beside this one. See DIVERGENCES.md.
//!
//! Threads and blocking IO only: one thread relays the server's lines to the client, one reads the client's lines, and the
//! proxy ends when either side closes.

mod json;

use crate::agent_policy::{open_run, AgentPolicy};
use crate::governor::{Governor, Outcome};
use crate::run_extras::Extras;
use crate::governor::ExtrasOf;
use crate::run_store::RunError;
use json::{encode_message, parse_message, Json, JsonError};
use prismpath_rs::reading::classify::classify;
use prismpath_rs::reading::disk::{DiskConfig, DiskReader};
use prismpath_rs::reading::zone::ZoneSource;
use prismpath_rs::reading::{mcp, Config};
use serde_json::Value;
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use json::float_repr;

pub const PROTOCOL_VERSION: &str = "2026-07-28";
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const PARSE_ERROR: i64 = -32700;
/// Bytes of a line before its newline. A longer line, from either side, is answered as a line that does not parse and dropped.
pub const MAX_LINE: usize = 4 * 1024 * 1024;
pub const INVALID_REQUEST: i64 = -32600;
/// A server error code of JSON-RPC: PrismPath refused the request.
pub const REFUSED: i64 = -32001;

/// The client methods with no effect on a resource, relayed with no decision, each with why. The list is closed: a method
/// that is neither here nor in [`DECIDED`] is refused.
pub const PASSED: [(&str, &str); 12] = [
    ("initialize", "the handshake, names the protocol version and the capabilities of each side"),
    ("notifications/initialized", "the handshake, says the client is ready"),
    ("server/discover", "the handshake of the 2026-07-28 revision, asks what the server supports"),
    ("ping", "asks whether the server is alive"),
    ("tools/list", "lists tools by name and schema, and calling one is decided"),
    ("resources/list", "lists resources by URI, and reading one is decided"),
    ("resources/templates/list", "lists resource URI templates, and reading one is decided"),
    ("prompts/list", "lists prompts by name, and getting one is decided"),
    ("logging/setLevel", "sets how much the server logs to the client"),
    ("notifications/cancelled", "asks the server to stop a request it was already let have"),
    ("notifications/progress", "reports progress on a request the client answers"),
    ("notifications/roots/list_changed", "says the client's roots changed, and the roots go only in the client's answer"),
];

/// The client methods that read or change a resource or hand the server arguments: each is read and decided as a call,
/// with a receipt, before the server sees it.
pub const DECIDED: [&str; 7] =
    ["tools/call", "resources/read", "resources/subscribe", "resources/unsubscribe", "prompts/get", "completion/complete", "sampling/createMessage"];

/// The methods relayed while the policy does not load. Everything else is refused then.
pub const HANDSHAKE: [&str; 4] = ["initialize", "notifications/initialized", "server/discover", "ping"];

fn passed(method: &str) -> bool {
    PASSED.iter().any(|(name, _)| *name == method)
}

/// The decision and the receipt of one decided request, against one policy and one run. The twin of
/// `mcp_proxy.Governor` for a proxy with no agent home.
pub struct McpGovernor {
    session: String,
    workspace: Vec<u8>,
    user_home: Vec<u8>,
    server_cwd: String,
    failure: Option<String>,
    /// Behind a lock so the proxy can be shared by its two threads: only the thread that reads the client decides.
    governor: Mutex<Option<Governor>>,
}

/// What a governor is made from.
pub struct McpSetup<'a> {
    /// The policy image, or None when the caller could not read one.
    pub image: Option<&'a [u8]>,
    /// The directory of runs, one per session.
    pub runs: &'a Path,
    pub session: &'a str,
    /// The workspace paths are classified against.
    pub workspace: &'a Path,
    /// Where the server runs, which a filesystem server's relative path points from.
    pub server_cwd: &'a str,
    /// The home directory the classifier's toolchain directories sit under.
    pub user_home: &'a str,
    /// The name the receipts carry as their decider (`rust` for this proxy).
    pub decider: &'a str,
    /// A reason the policy is not usable, in the caller's words. With it the governor refuses everything but the
    /// handshake from the start.
    pub failure: Option<String>,
}

impl McpGovernor {
    /// A governor for the setup's image with its run opened under `runs` as `session`. A policy that does not load, or a
    /// run that cannot be opened, leaves a governor that refuses every call but the handshake, with the reason in
    /// `failure()`.
    pub fn new(setup: McpSetup) -> McpGovernor {
        let mut governor = McpGovernor {
            session: setup.session.to_string(),
            workspace: setup.workspace.to_string_lossy().into_owned().into_bytes(),
            user_home: setup.user_home.as_bytes().to_vec(),
            server_cwd: setup.server_cwd.to_string(),
            failure: setup.failure,
            governor: Mutex::new(None),
        };
        if governor.failure.is_some() {
            return governor;
        }
        let Some(image) = setup.image else {
            governor.failure = Some("the policy could not be loaded (no policy was given)".to_string());
            return governor;
        };
        let policy = match AgentPolicy::new(image) {
            Ok(policy) => policy,
            Err(error) => {
                governor.failure = Some(format!("the policy could not be loaded (PolicyError: {error})"));
                return governor;
            }
        };
        let run = match open_run(setup.runs, setup.session, policy.image(), setup.decider) {
            Ok(run) => run,
            Err(error) => {
                governor.failure = Some(format!("the run could not be opened ({}: {error})", error_name(&error)));
                return governor;
            }
        };
        governor.governor = Mutex::new(Some(Governor::new(Box::new(policy), Box::new(run))));
        governor
    }

    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// The reading of one request: the classifier call of the method and its params, classified against the workspace
    /// with no zone declared.
    fn reading(&self, method: &str, params: &Value) -> Value {
        let call = mcp::request_call(&Value::String(method.to_string()), params, &self.server_cwd);
        let config = DiskConfig::for_workspace(&self.workspace, &self.user_home, None, &[]);
        let mut reader = DiskReader::new(config, ZoneSource::NoneDeclared);
        let classifier = Config { allowed_remotes: Vec::new(), allowed_hosts: Vec::new(), zones: reader.zones() };
        classify(&call, &classifier, &mut reader).to_value()
    }

    /// Decide one decided request and write its receipt before anything is forwarded.
    pub fn decide(&self, method: &str, params: &Value) -> Outcome {
        if let Some(failure) = &self.failure {
            return crate::governor::refused(failure.clone());
        }
        let Ok(guard) = self.governor.lock() else {
            return crate::governor::refused("the governor's lock is poisoned");
        };
        let Some(governor) = guard.as_ref() else {
            return crate::governor::refused("the policy could not be loaded");
        };
        let reading = self.reading(method, params);
        let extras = Extras { enforcement_point: Some("mcp-proxy".to_string()), ..Extras::default() };
        governor.decide(&reading, ExtrasOf::Fixed(Box::new(extras)), None, "call")
    }

    /// The sentence a refused or held call is answered with.
    pub fn text(&self, outcome: &Outcome) -> String {
        if let Some(failure) = &outcome.failure {
            return format!("PrismPath refused this call because {failure}. It was not sent to the server. No receipt was written.");
        }
        let cause = match (&outcome.cause, outcome.cause_code) {
            (cause, Some(code)) => format!("{} ({code})", cause.as_deref().unwrap_or("None")),
            (cause, None) => cause.clone().unwrap_or_else(|| "None".to_string()),
        };
        let receipt = match outcome.receipt {
            Some(index) => format!("Receipt {index} of run {}.", self.session),
            None => format!("Receipt None of run {}.", self.session),
        };
        if outcome.kind == "escalate" {
            return format!(
                "PrismPath holds this call for the person's approval: cause {cause}. The proxy cannot ask the person through MCP, so the call was not sent to the server. {receipt}"
            );
        }
        format!("PrismPath refused this call: cause {cause}. It was not sent to the server. {receipt}")
    }
}

fn error_name(error: &RunError) -> &'static str {
    match error {
        RunError::Error(_) => "RunError",
        RunError::Corrupt(_) => "RunCorrupt",
        RunError::Stale(_) => "RunStale",
        RunError::Unverified(_) => "Bad",
        RunError::Io(_) => "OSError",
    }
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(members.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

/// `tool_error`: the answer to a refused `tools/call`, which is an MCP tool error and not a JSON-RPC error.
fn tool_error(request: &Json, text: &str) -> Json {
    let mut result = vec![("content", Json::List(vec![object(vec![("type", Json::Text("text".into())), ("text", Json::Text(text.into()))])])), ("isError", Json::Bool(true))];
    let meta = request.get("params").and_then(|params| params.get("_meta"));
    if matches!(meta, Some(Json::Object(members)) if members.iter().any(|(key, _)| key == META_VERSION)) {
        result.insert(0, ("resultType", Json::Text("complete".into())));
    }
    object(vec![("jsonrpc", Json::Text("2.0".into())), ("id", request.get("id").cloned().unwrap_or(Json::Null)), ("result", object(result))])
}

/// `rpc_error`: a JSON-RPC error answer.
fn rpc_error(code: i64, message: &str, ident: Json) -> Json {
    object(vec![
        ("jsonrpc", Json::Text("2.0".into())),
        ("id", ident),
        ("error", object(vec![("code", Json::Int(code.to_string())), ("message", Json::Text(message.into()))])),
    ])
}

/// What the proxy does with one message it holds back: nothing to send (a dropped notification), or an answer.
enum Withheld {
    Forward,
    Drop,
    Answer(Json),
}

/// The proxy's two outputs and its governor. Shared by the thread that reads the client and the one that relays the
/// server, so each output has a lock.
pub struct Proxy {
    governor: McpGovernor,
    child_in: Mutex<Box<dyn Write + Send>>,
    client_out: Mutex<Box<dyn Write + Send>>,
}

impl Proxy {
    pub fn new(governor: McpGovernor, child_in: Box<dyn Write + Send>, client_out: Box<dyn Write + Send>) -> Proxy {
        Proxy { governor, child_in: Mutex::new(child_in), client_out: Mutex::new(client_out) }
    }

    pub fn governor(&self) -> &McpGovernor {
        &self.governor
    }

    /// Write bytes to the client, flushed, one writer at a time.
    pub fn to_client(&self, data: &[u8]) {
        if let Ok(mut out) = self.client_out.lock() {
            let _ = out.write_all(data).and_then(|()| out.flush());
        }
    }

    fn to_child(&self, data: &[u8]) {
        if let Ok(mut out) = self.child_in.lock() {
            let _ = out.write_all(data).and_then(|()| out.flush());
        }
    }

    fn withheld(&self, message: &Json) -> Withheld {
        let Json::Object(_) = message else {
            return Withheld::Answer(rpc_error(INVALID_REQUEST, "the message is not a JSON-RPC object", Json::Null));
        };
        let Some(method) = message.get("method") else {
            if message.get("id").is_some() && (message.get("result").is_some() || message.get("error").is_some()) {
                return Withheld::Forward; // the client's answer to a request of the server
            }
            return Withheld::Answer(rpc_error(INVALID_REQUEST, "the message is neither a request nor an answer", Json::Null));
        };
        let notification = message.get("id").is_none();
        let Json::Text(method) = method else {
            return Withheld::Answer(rpc_error(INVALID_REQUEST, "the method is not a string", Json::Null));
        };
        if DECIDED.contains(&method.as_str()) {
            let params = message.get("params").map_or(Value::Null, json::to_value);
            let outcome = self.governor.decide(method, &params);
            if outcome.kind == "allow" {
                return Withheld::Forward;
            }
            if notification {
                return Withheld::Drop;
            }
            let text = self.governor.text(&outcome);
            let ident = message.get("id").cloned().unwrap_or(Json::Null);
            return Withheld::Answer(if method == "tools/call" { tool_error(message, &text) } else { rpc_error(REFUSED, &text, ident) });
        }
        if passed(method) && (self.governor.failure().is_none() || HANDSHAKE.contains(&method.as_str())) {
            return Withheld::Forward;
        }
        if notification {
            return Withheld::Drop;
        }
        let text = if passed(method) {
            format!(
                "PrismPath refused this request because {}. Only the handshake is relayed then. It was not sent to the server. No receipt was written.",
                self.governor.failure().unwrap_or("the policy could not be loaded")
            )
        } else {
            format!(
                "PrismPath refused this request: the method {} is neither one the proxy decides nor one it passes. It was not sent to the server. No receipt was written.",
                python_repr(method)
            )
        };
        Withheld::Answer(rpc_error(REFUSED, &text, message.get("id").cloned().unwrap_or(Json::Null)))
    }

    /// A line of more than [`MAX_LINE`] bytes came from either side and was dropped: the client is told it did not parse.
    pub fn line_too_long(&self) {
        self.to_client(&encode_message(&rpc_error(PARSE_ERROR, &format!("the line is longer than {MAX_LINE} bytes"), Json::Null)));
    }

    /// One line from the client: decide it, and forward it, answer it or drop it.
    pub fn client_line(&self, line: &[u8]) {
        if line.iter().all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) {
            return; // `line.strip()` is empty
        }
        let mut body = line;
        while let Some(rest) = body.strip_suffix(b"\n").or_else(|| body.strip_suffix(b"\r")) {
            body = rest;
        }
        let message = match parse_message(body) {
            Ok(message) => message,
            Err(JsonError::Repeated) => {
                self.to_client(&encode_message(&rpc_error(INVALID_REQUEST, "a message with a repeated key is not forwarded", Json::Null)));
                return;
            }
            Err(JsonError::Invalid) => {
                self.to_client(&encode_message(&rpc_error(PARSE_ERROR, "the line is not one JSON value in UTF-8", Json::Null)));
                return;
            }
        };
        let with_newline = || if line.ends_with(b"\n") { line.to_vec() } else { [line, b"\n"].concat() };
        match &message {
            Json::Object(_) => match self.withheld(&message) {
                Withheld::Forward => self.to_child(&with_newline()),
                Withheld::Drop => {}
                Withheld::Answer(answer) => self.to_client(&encode_message(&answer)),
            },
            Json::List(elements) if !elements.is_empty() => {
                let (mut forward, mut answers) = (Vec::new(), Vec::new());
                for element in elements {
                    match self.withheld(element) {
                        Withheld::Forward => forward.push(element.clone()),
                        Withheld::Drop => {}
                        Withheld::Answer(answer) => answers.push(answer),
                    }
                }
                if forward.len() == elements.len() {
                    self.to_child(&with_newline());
                } else if !forward.is_empty() {
                    self.to_child(&encode_message(&Json::List(forward)));
                }
                if !answers.is_empty() {
                    self.to_client(&encode_message(&Json::List(answers)));
                }
            }
            _ => self.to_client(&encode_message(&rpc_error(INVALID_REQUEST, "the message is not a JSON-RPC object or batch", Json::Null))),
        }
    }
}

/// `repr(str)`: the text in single quotes unless it holds a single quote and no double quote, escaping what Python does.
pub fn python_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            same if same == quote => {
                out.push('\\');
                out.push(same);
            }
            control if (control as u32) < 0x20 || control as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push(quote);
    out
}

/// The exit status a finished child gives `serve`: its code, or the negated signal that ended it (`Popen.returncode`).
fn status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.code().unwrap_or_else(|| -status.signal().unwrap_or(0))
}

fn send_signal(pid: u32, signal: i32) {
    // SAFETY: `kill` takes two integers and touches no memory of ours.
    unsafe {
        libc::kill(pid as i32, signal);
    }
}

/// What `read_bounded_line` found.
#[derive(Debug, PartialEq, Eq)]
pub enum Bounded {
    /// Nothing more to read (or the read failed).
    End,
    /// A line, in the buffer, with its newline when it had one.
    Line,
    /// A line longer than [`MAX_LINE`], read to its end and dropped, so the buffer is empty.
    TooLong,
}

/// The next line of `source` into `line` (which it clears first), holding at most `MAX_LINE` bytes and the newline at once:
/// a longer line is thrown away as it arrives, in the pieces the reader's buffer gives, and the session goes on with the
/// next one.
pub fn read_bounded_line<R: BufRead>(source: &mut R, line: &mut Vec<u8>) -> Bounded {
    line.clear();
    match source.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', line) {
        Ok(0) | Err(_) => return Bounded::End,
        Ok(count) if count <= MAX_LINE || line.ends_with(b"\n") => return Bounded::Line,
        Ok(_) => {}
    }
    line.clear();
    loop {
        let (finished, used) = match source.fill_buf() {
            Ok([]) | Err(_) => (true, 0),
            Ok(piece) => match piece.iter().position(|byte| *byte == b'\n') {
                Some(end) => (true, end + 1),
                None => (false, piece.len()),
            },
        };
        source.consume(used);
        if finished {
            return Bounded::TooLong;
        }
    }
}

/// Run `command` as the MCP server and relay between it and `client_in` and `client_out` until either side closes.
/// Returns the server's exit status.
pub fn serve(command: &[String], governor: McpGovernor, client_in: Box<dyn Read + Send>, client_out: Box<dyn Write + Send>) -> std::io::Result<i32> {
    let (program, arguments) = command.split_first().ok_or_else(|| std::io::Error::other("no server command"))?;
    let mut child = Command::new(program).args(arguments).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let pid = child.id();
    let child_in = child.stdin.take().ok_or_else(|| std::io::Error::other("no child stdin"))?;
    let child_out = child.stdout.take().ok_or_else(|| std::io::Error::other("no child stdout"))?;
    let proxy = Arc::new(Proxy::new(governor, Box::new(child_in), client_out));
    let (done_tx, done_rx) = mpsc::channel::<&'static str>();
    let (relay_tx, relay_rx) = mpsc::channel::<()>();
    let relay_proxy = Arc::clone(&proxy);
    let relay_done = done_tx.clone();
    std::thread::spawn(move || {
        let mut source = std::io::BufReader::new(child_out);
        let mut line = Vec::new();
        loop {
            match read_bounded_line(&mut source, &mut line) {
                Bounded::End => break,
                Bounded::Line => relay_proxy.to_client(&line),
                Bounded::TooLong => relay_proxy.line_too_long(),
            }
        }
        let _ = relay_done.send("relay");
        let _ = relay_tx.send(());
    });
    let pump_proxy = Arc::clone(&proxy);
    std::thread::spawn(move || {
        let mut source = std::io::BufReader::new(client_in);
        let mut line = Vec::new();
        loop {
            match read_bounded_line(&mut source, &mut line) {
                Bounded::End => break,
                Bounded::Line => pump_proxy.client_line(&line),
                Bounded::TooLong => pump_proxy.line_too_long(),
            }
        }
        let _ = done_tx.send("pump");
    });
    let _ = done_rx.recv();
    // closing the child's standard input is how it is told the client is gone
    if let Ok(mut input) = proxy.child_in.lock() {
        *input = Box::new(std::io::sink());
    }
    let (wait_tx, wait_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = wait_tx.send(child.wait());
    });
    let status = match wait_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(status) => status,
        Err(_) => {
            send_signal(pid, libc::SIGTERM);
            match wait_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(status) => status,
                Err(_) => {
                    send_signal(pid, libc::SIGKILL);
                    wait_rx.recv().map_err(|_| std::io::Error::other("the wait thread ended"))?
                }
            }
        }
    }?;
    let _ = relay_rx.recv_timeout(Duration::from_secs(2));
    Ok(status_code(status))
}
