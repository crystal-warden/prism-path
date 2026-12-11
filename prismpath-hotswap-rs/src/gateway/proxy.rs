// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An HTTP reverse proxy in front of one service that has the core decide every request before the service sees it
//! (`prismpath/gateway/proxy.py`).
//!
//! Each request is read into the finite reading, the reading is decided by the core under the policy the gateway holds,
//! and the decision is appended to the gateway's run as a receipt, durably, before anything else happens to it.
//!
//!   allow    the request goes to the upstream as the reading says it is: the target that was read, the body that was
//!            read, and a short list of headers, plus `X-PrismPath-Run` and `X-PrismPath-Receipt`. Everything else the
//!            client sent, the grant header included, is dropped.
//!   refuse / escalate
//!            the client gets a 403 whose JSON names the registered cause and the receipt. An escalation has no person
//!            to ask at an HTTP boundary, so it is answered as a refusal that says it was held.
//!
//! Fail closed. The proxy forwards nothing it cannot read and nothing whose receipt the governor did not return. A policy
//! that is not loaded, a run that cannot be opened, a reading or decision that fails and a receipt that is not durable
//! all answer 403 with no receipt. A request the HTTP parser refuses reads as all `unknown` and is decided like any
//! other. An upstream that fails or answers too much is a 502; the request was decided and receipted.
//!
//! Bounds. A request line or header over 64 KiB, more than 100 header lines, a body over 1 MiB (never read, class
//! `oversize`), a client silent for `timeout` seconds or a connection open longer than `deadline`, more connections than
//! `max_connections`, an upstream that does not answer within `upstream_timeout` and an upstream answer over
//! `max_response` bytes are all cut off. A connection serves one request.
//!
//! What it does not do. It does not terminate TLS (so an `https` upstream is refused at the start, and the client
//! certificate comes in a header from a front proxy), pass websockets or streaming bodies, follow redirects, or run the
//! action floor of a home that follows a stream (the floor and the committed release belong to the home's own port).
//! With a `unix:/path` upstream it checks at startup, and before every request it forwards, that the socket is private to
//! its own user.

use super::agents::{self, Nonces};
use super::decide::{self, Broker, CorePolicy, Request, State, StateSource};
use super::secret_store::{self, SecretStore};
use super::{kind, upstream_socket};
use crate::core_image::Policy;
use crate::governor::{Governor, Outcome};
use crate::run_extras::Extras;
use crate::run_store::{Run, RunStore};
use prismpath_rs::causes;
use prismpath_rs::reading::http as reading_http;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// The cause of a request the gateway refuses for itself, by its registered number (`prismpath/kernel/causes.py`).
pub fn cause_name() -> &'static str {
    causes::name(causes::GATEWAY_REQUEST_REFUSED).expect("a registered cause")
}
pub const FLOOR_HEADER: &str = "PrismPath-Floor";
const FORWARDED_REQUEST_HEADERS: [&str; 4] = ["accept", "accept-language", "content-type", "user-agent"];
const FORWARDED_RESPONSE_HEADERS: [&str; 5] = ["content-type", "cache-control", "etag", "last-modified", "content-language"];
const MAX_LINE: usize = 65536;
const MAX_HEADER_LINES: usize = 100;
const MAX_BODY: u64 = 1024 * 1024;
const STATUS_PHRASES: &[(u16, &str)] = &[
    (100, "Continue"), (101, "Switching Protocols"), (102, "Processing"), (103, "Early Hints"), (200, "OK"), (201, "Created"), (202, "Accepted"),
    (203, "Non-Authoritative Information"), (204, "No Content"), (205, "Reset Content"), (206, "Partial Content"), (207, "Multi-Status"),
    (208, "Already Reported"), (226, "IM Used"), (300, "Multiple Choices"), (301, "Moved Permanently"), (302, "Found"), (303, "See Other"),
    (304, "Not Modified"), (305, "Use Proxy"), (307, "Temporary Redirect"), (308, "Permanent Redirect"), (400, "Bad Request"),
    (401, "Unauthorized"), (402, "Payment Required"), (403, "Forbidden"), (404, "Not Found"), (405, "Method Not Allowed"),
    (406, "Not Acceptable"), (407, "Proxy Authentication Required"), (408, "Request Timeout"), (409, "Conflict"), (410, "Gone"),
    (411, "Length Required"), (412, "Precondition Failed"), (413, "Request Entity Too Large"), (414, "Request-URI Too Long"),
    (415, "Unsupported Media Type"), (416, "Requested Range Not Satisfiable"), (417, "Expectation Failed"), (418, "I'm a Teapot"),
    (421, "Misdirected Request"), (422, "Unprocessable Entity"), (423, "Locked"), (424, "Failed Dependency"), (425, "Too Early"),
    (426, "Upgrade Required"), (428, "Precondition Required"), (429, "Too Many Requests"), (431, "Request Header Fields Too Large"),
    (451, "Unavailable For Legal Reasons"), (500, "Internal Server Error"), (501, "Not Implemented"), (502, "Bad Gateway"),
    (503, "Service Unavailable"), (504, "Gateway Timeout"), (505, "HTTP Version Not Supported"), (506, "Variant Also Negotiates"),
    (507, "Insufficient Storage"), (508, "Loop Detected"), (510, "Not Extended"), (511, "Network Authentication Required"),
];
const SUPPORTED_METHODS: [&str; 8] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"];

// ------------------------------------------------------------------ the options and the gateway

/// What a gateway is started with.
pub struct Options {
    /// `http://HOST[:PORT]` or `unix:/PATH`.
    pub upstream: String,
    /// The gateway's home: its runs directory and its secret store.
    pub home: PathBuf,
    pub session: Option<String>,
    pub forward_headers: Vec<String>,
    pub timeout: f64,
    pub deadline: f64,
    pub upstream_timeout: f64,
    pub max_response: usize,
    pub max_connections: usize,
    /// The name receipts give the decider: `rust`, or `python` to write the bytes the Python gateway writes.
    pub decider: String,
    /// The name of the certificate header, which is read here and never passed on.
    pub identity_header: Option<String>,
    /// A fixed clock in Unix seconds for the nonces of agent signatures, for a test that must not read the wall clock.
    pub fixed_clock: Option<f64>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            upstream: String::new(),
            home: PathBuf::new(),
            session: None,
            forward_headers: Vec::new(),
            timeout: 10.0,
            deadline: 30.0,
            upstream_timeout: 10.0,
            max_response: 8 * 1024 * 1024,
            max_connections: 64,
            decider: crate::run_store::DECIDER.to_string(),
            identity_header: None,
            fixed_clock: None,
        }
    }
}

enum Target {
    Tcp { host: String, port: u16 },
    Unix(String),
}

/// The decisions and the receipts of one gateway: one policy, one run.
pub struct Gateway {
    target: Target,
    pub session: String,
    forward_headers: Vec<String>,
    timeout: Duration,
    deadline: Duration,
    upstream_timeout: Duration,
    max_response: usize,
    max_connections: usize,
    pub failure: Option<String>,
    fields: Vec<String>,
    governor: Option<Governor>,
    source: Box<dyn StateSource>,
    nonces: Option<Nonces>,
    secrets: Option<Arc<SecretStore>>,
}

fn seconds(value: f64) -> Duration {
    Duration::from_secs_f64(value.max(0.0))
}

/// Parse `http://HOST[:PORT]`: no path, query, fragment or user.
fn parse_upstream(upstream: &str) -> Result<Target, String> {
    if upstream_socket::is_unix_upstream(upstream) {
        let path = upstream_socket::socket_path(upstream)?;
        if let Some(unsafe_reason) = upstream_socket::refusal_reason(&path, secret_store::effective_user()) {
            return Err(format!("the unix upstream is not reachable only by this gateway ({unsafe_reason})"));
        }
        return Ok(Target::Unix(path));
    }
    let shape = "the upstream is http://HOST[:PORT] with no path, or unix:/PATH to a socket (this gateway does not speak TLS to an upstream)";
    let rest = upstream.strip_prefix("http://").ok_or(shape)?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return Err(shape.into());
    }
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) if !host.ends_with(']') || host.starts_with('[') => (host.trim_matches(['[', ']']), port.parse::<u16>().map_err(|_| shape)?),
        _ => (rest.trim_matches(['[', ']']), 80),
    };
    if host.is_empty() {
        return Err(shape.into());
    }
    Ok(Target::Tcp { host: host.to_string(), port })
}

fn new_session() -> String {
    let (seconds, nanos) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or((0, 0), |elapsed| (elapsed.as_secs() as i64, elapsed.subsec_nanos()));
    let (year, month, day, hour, minute, second) = civil(seconds);
    format!("gateway-{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}-{:08x}", nanos ^ std::process::id())
}

impl Gateway {
    /// A gateway of `options` in front of its upstream, deciding under the policy `image` and reading each request under
    /// the state `source` answers. It never fails to be built: a gateway that cannot decide holds the reason in `failure`
    /// and refuses every request with it.
    pub fn new(options: Options, image: &[u8], source: Box<dyn StateSource>) -> Result<Gateway, String> {
        let image = image.strip_suffix(b"\n").unwrap_or(image); // the one line feed a recorded policy file may end with
        let target = parse_upstream(&options.upstream)?;
        let forward_headers: Vec<String> = {
            let mut names: Vec<String> = FORWARDED_REQUEST_HEADERS.iter().map(|name| name.to_string()).collect();
            for name in &options.forward_headers {
                let lower = name.to_ascii_lowercase();
                if !names.contains(&lower) {
                    names.push(lower);
                }
            }
            names
        };
        if let Some(header) = options.identity_header.as_ref().map(|name| name.to_ascii_lowercase()) {
            if forward_headers.contains(&header) {
                return Err(format!("the client certificate header {header} is read here and never passed on"));
            }
        }
        if forward_headers.contains(&agents::HEADER.to_ascii_lowercase()) {
            return Err(format!("the agent signature header {} is read here and never passed on", agents::HEADER));
        }
        let mut gateway = Gateway {
            target,
            session: options.session.clone().unwrap_or_else(new_session),
            forward_headers,
            timeout: seconds(options.timeout),
            deadline: seconds(options.deadline),
            upstream_timeout: seconds(options.upstream_timeout),
            max_response: options.max_response,
            max_connections: options.max_connections,
            failure: None,
            fields: Vec::new(),
            governor: None,
            source,
            nonces: None,
            secrets: None,
        };
        if let Err(why) = gateway.open(&options, image) {
            gateway.failure = Some(format!("the policy could not be loaded or the run opened ({why})"));
        }
        Ok(gateway)
    }

    fn open(&mut self, options: &Options, image: &[u8]) -> Result<(), String> {
        let policy = Policy::new(image, kind::domain()).map_err(|error| format!("PolicyError: {error}"))?;
        if !kind::fields_ok(&policy.fields) {
            return Err(format!("AgentError: the recorded policy's fields {:?} are not the gateway reading's", policy.fields));
        }
        if policy.fields.iter().any(|name| name == agents::FIELD) {
            let clock: Box<dyn Fn() -> f64 + Send + Sync> = match options.fixed_clock {
                Some(fixed) => Box::new(move || fixed),
                None => Box::new(super::grants::wall_seconds),
            };
            self.nonces = Some(Nonces::new(clock));
            self.secrets = Some(Arc::new(SecretStore::new(&options.home)));
        }
        let store = RunStore::new(options.home.join("runs"), None);
        let run: Run = store.open(&self.session, image).map_err(|error| format!("RunError: {error}"))?.with_decider(&options.decider);
        self.fields = policy.fields.clone();
        self.governor = Some(Governor::new(Box::new(CorePolicy(Arc::new(policy))), Box::new(run)));
        Ok(())
    }

    /// The state the next request is decided under, or why no request is.
    fn current(&self) -> Result<Arc<State>, String> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        if let Some(unsafe_reason) = self.socket_failure() {
            return Err(unsafe_reason);
        }
        self.source.current()
    }

    /// Why a unix upstream is no longer private to this gateway, or None (also for an upstream over TCP).
    fn socket_failure(&self) -> Option<String> {
        let Target::Unix(path) = &self.target else { return None };
        upstream_socket::refusal_reason(path, secret_store::effective_user()).map(|why| format!("its unix upstream is not reachable only by this gateway ({why})"))
    }

    /// The decision and receipt of `reading`, with the grant and route table the journal line keeps.
    fn decide(&self, reading: &Value, grant: Option<&super::grants::GrantRecord>, routes_digest: &str, broker: Option<&Broker>) -> Outcome {
        let Some(governor) = &self.governor else { return crate::governor::refused(self.failure.clone().unwrap_or_default()) };
        let default_broker;
        let broker = match broker {
            Some(held) => Some(held),
            None if reading.get(agents::FIELD).is_some() => {
                default_broker = Broker::new(None, None, reading["path_class"].as_str().unwrap_or("None"), Vec::new(), false, Default::default());
                Some(&default_broker)
            }
            None => None,
        };
        let grant = grant.map(|record| (record.grant_id.clone(), record.grant_sha256.clone()));
        let routes_digest = routes_digest.to_string();
        let extras = move |decision: &crate::governor::Decision| Extras {
            grant: grant.clone(),
            routes_sha256: Some(routes_digest.clone()),
            broker: broker.map(|held| held.record(decision)),
            ..Extras::default()
        };
        // the governor decides and writes the receipt with its lock held; a request whose receipt is not durable is
        // refused and never forwarded
        governor.decide(reading, crate::governor::ExtrasOf::From(Box::new(extras)), None, "request")
    }

    /// The answer to a request that was not allowed: (status, document in the order Python writes it).
    pub fn refusal(&self, outcome: &Outcome) -> (u16, Vec<(&'static str, Json)>) {
        let run = Json::Str(self.session.clone());
        if let Some(failure) = &outcome.failure {
            let code = Some(i64::from(causes::GATEWAY_REQUEST_REFUSED));
            return (
                403,
                vec![
                    ("refused", Json::Bool(true)),
                    ("decision", Json::Str("refuse".into())),
                    ("cause", Json::Str(cause_name().into())),
                    ("code", code.map_or(Json::Null, Json::Int)),
                    ("receipt", Json::Null),
                    ("run", run),
                    ("detail", Json::Str(format!("PrismPath refused this request because {failure}. It was not sent to the service. No receipt was written."))),
                ],
            );
        }
        let held = outcome.kind == "escalate";
        let detail = if held {
            "PrismPath holds this request for a person's approval, which an HTTP boundary cannot ask for, so it was not sent to the service."
        } else {
            "PrismPath refused this request. It was not sent to the service."
        };
        (
            403,
            vec![
                ("refused", Json::Bool(true)),
                ("decision", Json::Str(outcome.kind.clone())),
                ("cause", outcome.cause.clone().map_or(Json::Null, Json::Str)),
                ("code", outcome.cause_code.map_or(Json::Null, Json::Int)),
                ("receipt", outcome.receipt.map_or(Json::Null, |index| Json::Int(index as i64))),
                ("run", run),
                ("detail", Json::Str(detail.into())),
            ],
        )
    }

    /// The one run of this gateway, for sealing it when the gateway ends.
    pub fn run_directory(&self, options_home: &std::path::Path) -> PathBuf {
        options_home.join("runs").join(crate::run_store::run_dir_name(&self.session))
    }
}

// ------------------------------------------------------------------ JSON in Python's spelling

/// A value of the small documents the gateway answers with.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
}

fn python_string(text: &str) -> String {
    let mut out = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(character),
            other => {
                let mut units = [0u16; 2];
                for unit in other.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// `json.dumps(doc, separators=(",", ":"))` of a document whose members are in the order given.
pub fn python_json(document: &[(&'static str, Json)]) -> String {
    let members: Vec<String> = document
        .iter()
        .map(|(name, value)| {
            let text = match value {
                Json::Null => "null".to_string(),
                Json::Bool(flag) => flag.to_string(),
                Json::Int(number) => number.to_string(),
                Json::Str(text) => python_string(text),
            };
            format!("\"{name}\":{text}")
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

fn json_text<'a>(document: &'a [(&'static str, Json)], name: &str) -> Option<&'a Json> {
    document.iter().find(|(held, _)| *held == name).map(|(_, value)| value)
}

/// Python's `str(value)` of one of these.
fn python_text(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null) => "None".into(),
        Some(Json::Bool(flag)) => if *flag { "True" } else { "False" }.into(),
        Some(Json::Int(number)) => number.to_string(),
        Some(Json::Str(text)) => text.clone(),
    }
}

// ------------------------------------------------------------------ the answers

/// An answer written back to the client.
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    head: bool,
}

fn civil(seconds: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day, rest / 3600, rest % 3600 / 60, rest % 60)
}

/// The `Date` header value of now, as the standard library's handler writes it.
fn http_date() -> String {
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let seconds = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs() as i64);
    let (year, month, day, hour, minute, second) = civil(seconds);
    let weekday = (seconds.div_euclid(86_400) + 3).rem_euclid(7) as usize;
    format!("{}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} GMT", DAYS[weekday], MONTHS[(month - 1) as usize])
}

fn write_answer(stream: &mut TcpStream, answer: &Answer) {
    let phrase = STATUS_PHRASES.iter().find(|(code, _)| *code == answer.status).map_or("", |(_, phrase)| phrase);
    let mut head = format!("HTTP/1.1 {} {phrase}\r\nServer: PrismPathGateway \r\nDate: {}\r\n", answer.status, http_date());
    for (name, value) in &answer.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !answer.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-length")) {
        head.push_str(&format!("Content-Length: {}\r\n", answer.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut bytes: Vec<u8> = head.chars().map(|character| u32::from(character) as u8).collect(); // latin-1, as the standard library encodes it
    if !answer.head {
        bytes.extend_from_slice(&answer.body);
    }
    let _ = stream.write_all(&bytes).and_then(|()| stream.flush());
}

fn json_answer(status: u16, document: &[(&'static str, Json)], head: bool, extra: &[(&str, &str)], content_type: &str) -> Answer {
    let mut headers = vec![
        ("Content-Type".to_string(), content_type.to_string()),
        ("X-PrismPath-Run".to_string(), python_text(json_text(document, "run"))),
        ("X-PrismPath-Cause".to_string(), python_text(json_text(document, "code"))),
    ];
    if !matches!(json_text(document, "receipt"), None | Some(Json::Null)) {
        headers.push(("X-PrismPath-Receipt".to_string(), python_text(json_text(document, "receipt"))));
    }
    headers.extend(extra.iter().map(|(name, value)| (name.to_string(), value.to_string())));
    Answer { status, headers, body: python_json(document).into_bytes(), head }
}

// ------------------------------------------------------------------ the request

/// How a request line and headers came out of the parser.
enum Parsed {
    /// Nothing to answer: an empty line or a stream that ended.
    Silent,
    /// The parser refused it, which reads as all `unknown`.
    Refused,
    Request(Head),
}

struct Head {
    method: String,
    target: String,
    headers: BTreeMap<String, Vec<String>>,
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| char::from(*byte)).collect()
}

/// One line of at most `MAX_LINE` bytes and its line feed, or the bytes up to the limit. The standard library reads
/// `readline(65537)` and refuses a line that fills it.
fn read_line(reader: &mut BufReader<TcpStream>) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    reader.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line)?;
    Ok(line)
}

/// The headers of `email.parser` over the decoded lines: a line that begins a header (a name of printable characters
/// but space and colon, then a colon) or continues one, and the first line that is neither ends the headers, so what
/// follows it is not read.
fn parse_header_lines(lines: &[String]) -> Vec<(String, String)> {
    let begins = |line: &str| line.find(':').is_some_and(|at| line[..at].chars().all(|character| ('\u{21}'..='\u{7e}').contains(&character) && character != ':'));
    let mut headers: Vec<(String, Vec<String>)> = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, parts)) = headers.last_mut() {
                parts.push(line.clone());
            }
            continue;
        }
        if !begins(line) {
            break;
        }
        let at = line.find(':').unwrap_or(0);
        if at == 0 {
            continue;
        }
        headers.push((line[..at].to_string(), vec![line[at + 1..].trim_start_matches([' ', '\t']).to_string()]));
    }
    headers.into_iter().map(|(name, parts)| (name, parts.concat().trim_end_matches(['\r', '\n']).to_string())).collect()
}

fn parse_head(reader: &mut BufReader<TcpStream>) -> std::io::Result<Parsed> {
    let raw = read_line(reader)?;
    if raw.len() > MAX_LINE {
        return Ok(Parsed::Refused); // 414
    }
    if raw.is_empty() {
        return Ok(Parsed::Silent);
    }
    if !raw.ends_with(b"\n") {
        return Ok(Parsed::Refused); // a request line cut short by the end of the stream
    }
    let line = latin1(&raw);
    let line = line.trim_end_matches(['\r', '\n']);
    let words = prismpath_rs::reading::pystr::split_whitespace(line);
    if words.is_empty() {
        return Ok(Parsed::Silent);
    }
    // the version is read as the standard library reads it, and only HTTP/1.0 and HTTP/1.1 go on
    if words.len() >= 3 && words[words.len() - 1] != "HTTP/1.1" && words[words.len() - 1] != "HTTP/1.0" {
        return Ok(Parsed::Refused);
    }
    if words.len() != 3 {
        return Ok(Parsed::Refused);
    }
    let (method, mut target) = (words[0].to_string(), words[1].to_string());
    if target.starts_with("//") {
        target = format!("/{}", target.trim_start_matches('/'));
    }
    let mut lines: Vec<Vec<u8>> = Vec::new();
    loop {
        let next = read_line(reader)?;
        if next.len() > MAX_LINE {
            return Ok(Parsed::Refused); // 431
        }
        let blank = next.is_empty() || next == b"\r\n" || next == b"\n";
        lines.push(next);
        if lines.len() > MAX_HEADER_LINES {
            return Ok(Parsed::Refused); // 431
        }
        if blank {
            break;
        }
    }
    let decoded: Vec<String> = lines.iter().map(|bytes| latin1(bytes)).collect();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in parse_header_lines(&decoded) {
        headers.entry(name.to_ascii_lowercase()).or_default().push(value);
    }
    if !SUPPORTED_METHODS.contains(&method.as_str()) {
        return Ok(Parsed::Refused); // 501
    }
    Ok(Parsed::Request(Head { method, target, headers }))
}

/// The body of `length` bytes, read within `timeout` as a whole, or None when it could not be taken.
fn read_body(reader: &mut BufReader<TcpStream>, length: u64, timeout: Duration) -> Option<Vec<u8>> {
    let started = Instant::now();
    let mut out = Vec::with_capacity(length as usize);
    let mut left = length as usize;
    while left > 0 {
        if started.elapsed() > timeout {
            return None;
        }
        let mut chunk = vec![0u8; left.min(65536)];
        let count = reader.read(&mut chunk).ok()?;
        if count == 0 {
            return None;
        }
        out.extend_from_slice(&chunk[..count]);
        left -= count;
    }
    Some(out)
}

// ------------------------------------------------------------------ forwarding

/// The name of the Python exception an I/O failure of the upstream is, which the 502 answer names.
fn io_name(error: std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused => "ConnectionRefusedError",
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "TimeoutError",
        std::io::ErrorKind::ConnectionReset => "ConnectionResetError",
        std::io::ErrorKind::BrokenPipe => "BrokenPipeError",
        std::io::ErrorKind::NotFound => "FileNotFoundError",
        std::io::ErrorKind::UnexpectedEof => "IncompleteRead",
        _ => "OSError",
    }
    .to_string()
}

trait Wire: Read + Write {}
impl<T: Read + Write> Wire for T {}

struct Forwarded {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn illegal_header_value(value: &str) -> bool {
    // http.client refuses a value with a line break that is not followed by a space, a tab (or a line feed after a carriage return)
    let bytes: Vec<char> = value.chars().collect();
    bytes.iter().enumerate().any(|(at, character)| match character {
        '\n' => !matches!(bytes.get(at + 1), Some(' ' | '\t')),
        '\r' => !matches!(bytes.get(at + 1), Some(' ' | '\t' | '\n')),
        _ => false,
    })
}

fn read_until_blank(reader: &mut BufReader<Box<dyn Wire>>) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    loop {
        let mut line = Vec::new();
        let mut limited = reader.by_ref().take(MAX_LINE as u64 + 1);
        limited.read_until(b'\n', &mut line).map_err(io_name)?;
        if line.len() > MAX_LINE {
            return Err("LineTooLong".into());
        }
        let text = latin1(&line);
        if text.is_empty() || text == "\r\n" || text == "\n" {
            return Ok(lines);
        }
        lines.push(text);
        if lines.len() > MAX_HEADER_LINES {
            return Err("HTTPException".into());
        }
    }
}

impl Gateway {
    fn connect(&self) -> Result<Box<dyn Wire>, String> {
        match &self.target {
            Target::Unix(path) => {
                let stream = UnixStream::connect(path).map_err(io_name)?;
                let _ = stream.set_read_timeout(Some(self.upstream_timeout));
                let _ = stream.set_write_timeout(Some(self.upstream_timeout));
                Ok(Box::new(stream))
            }
            Target::Tcp { host, port } => {
                let address = (host.as_str(), *port).to_socket_addrs().map_err(io_name)?.next().ok_or("gaierror")?;
                let stream = TcpStream::connect_timeout(&address, self.upstream_timeout).map_err(io_name)?;
                let _ = stream.set_read_timeout(Some(self.upstream_timeout));
                let _ = stream.set_write_timeout(Some(self.upstream_timeout));
                Ok(Box::new(stream))
            }
        }
    }

    /// The upstream's answer. An error on any failure or an answer too large. Every header named in `strip` (the
    /// binding's secret headers) is dropped from what the client sent, and then `attach` adds each secret in its header.
    /// An answer that carries an attached secret back is refused, so the client never holds one.
    /// The error is the name of the Python exception the failure is, which the 502 answer names.
    fn forward(&self, head: &Head, body: &[u8], receipt: usize, attach: &BTreeMap<String, String>, strip: &std::collections::BTreeSet<String>) -> Result<Forwarded, String> {
        let dropped: std::collections::BTreeSet<String> = strip.iter().chain(attach.keys()).map(|name| name.to_ascii_lowercase()).collect();
        let mut out: Vec<(String, String)> = Vec::new();
        for name in &self.forward_headers {
            if let Some([only]) = head.headers.get(name).map(Vec::as_slice) {
                if !dropped.contains(name) {
                    out.push((name.clone(), only.clone()));
                }
            }
        }
        for (name, value) in attach {
            match out.iter_mut().find(|(held, _)| held == name) {
                Some(slot) => slot.1 = value.clone(),
                None => out.push((name.clone(), value.clone())),
            }
        }
        let host = match &self.target {
            Target::Tcp { host, port } => format!("{host}:{port}"),
            Target::Unix(_) => "localhost".to_string(),
        };
        let mut fixed: Vec<(String, String)> = vec![
            ("Host".into(), host),
            ("Content-Length".into(), body.len().to_string()),
            ("Connection".into(), "close".into()),
            ("X-PrismPath-Run".into(), self.session.clone()),
            ("X-PrismPath-Receipt".into(), receipt.to_string()),
        ];
        for (name, value) in fixed.drain(..) {
            match out.iter_mut().find(|(held, _)| *held == name) {
                Some(slot) => slot.1 = value,
                None => out.push((name, value)),
            }
        }
        if self.socket_failure().is_some() {
            return Err("ValueError".into());
        }
        if !head.target.is_ascii() {
            return Err("UnicodeEncodeError".into());
        }
        if head.target.chars().any(|character| character <= ' ' || character == '\u{7f}') || head.method.chars().any(|character| character < ' ') {
            return Err("InvalidURL".into());
        }
        let mut request = format!("{} {} HTTP/1.1\r\n", head.method, head.target);
        if !out.iter().any(|(name, _)| name.eq_ignore_ascii_case("accept-encoding")) {
            request.push_str("Accept-Encoding: identity\r\n");
        }
        for (name, value) in &out {
            if illegal_header_value(value) || value.chars().any(|character| u32::from(character) > 255) {
                return Err("ValueError".into());
            }
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut wire = self.connect()?;
        let mut bytes: Vec<u8> = request.chars().map(|character| u32::from(character) as u8).collect();
        bytes.extend_from_slice(body);
        wire.write_all(&bytes).and_then(|()| wire.flush()).map_err(io_name)?;
        let mut reader = BufReader::new(wire);
        let (status, lines) = loop {
            let mut line = Vec::new();
            reader.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line).map_err(io_name)?;
            let text = latin1(&line);
            let words: Vec<&str> = text.trim_end_matches(['\r', '\n']).splitn(3, ' ').collect();
            if text.is_empty() {
                return Err("RemoteDisconnected".into());
            }
            if words.len() < 2 || !words[0].starts_with("HTTP/") {
                return Err("BadStatusLine".into());
            }
            let status: u16 = words[1].parse().map_err(|_| "BadStatusLine".to_string())?;
            let lines = read_until_blank(&mut reader)?;
            if status != 100 {
                break (status, lines);
            }
        };
        self.read_answer(&mut reader, head, status, &lines, attach)
    }

    /// The upstream's answer after its status line: the headers it keeps, the body within the bound, and the check that no
    /// attached secret comes back to the client.
    fn read_answer(&self, reader: &mut BufReader<Box<dyn Wire>>, head: &Head, status: u16, lines: &[String], attach: &BTreeMap<String, String>) -> Result<Forwarded, String> {
        let pairs = parse_header_lines(lines);
        let named = |name: &str| -> Vec<&str> { pairs.iter().filter(|(held, _)| held.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str()).collect() };
        let chunked = named("transfer-encoding").iter().any(|value| value.trim().eq_ignore_ascii_case("chunked"));
        let no_body = head.method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status);
        let limit = self.max_response + 1;
        let mut data = Vec::new();
        if !no_body {
            if chunked {
                loop {
                    let mut size_line = Vec::new();
                    reader.by_ref().take(MAX_LINE as u64 + 1).read_until(b'\n', &mut size_line).map_err(io_name)?;
                    let text = latin1(&size_line);
                    let digits = text.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(digits, 16).map_err(|_| "IncompleteRead".to_string())?;
                    if size == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; size];
                    reader.read_exact(&mut chunk).map_err(io_name)?;
                    data.extend_from_slice(&chunk);
                    let mut separator = [0u8; 2];
                    reader.read_exact(&mut separator).map_err(io_name)?;
                    if data.len() >= limit {
                        break;
                    }
                }
            } else if let Some(length) = named("content-length").first().and_then(|value| value.trim().parse::<usize>().ok()) {
                // a short answer is what `read(amt)` returns at the end of the stream, not an error
                reader.by_ref().take(length.min(limit) as u64).read_to_end(&mut data).map_err(io_name)?;
            } else {
                reader.by_ref().take(limit as u64).read_to_end(&mut data).map_err(io_name)?;
            }
        }
        if data.len() > self.max_response {
            return Err("ValueError".into());
        }
        let mut kept: Vec<(String, String)> = pairs.iter().filter(|(name, _)| FORWARDED_RESPONSE_HEADERS.contains(&name.to_ascii_lowercase().as_str())).cloned().collect();
        if head.method == "HEAD" {
            let lengths = named("content-length");
            if !lengths.is_empty() {
                kept.push(("Content-Length".into(), lengths.join(", ")));
            }
        }
        for value in attach.values() {
            let secret = value.as_bytes();
            let in_header = kept.iter().any(|(_, held)| held.chars().map(|character| if u32::from(character) < 256 { u32::from(character) as u8 } else { b'?' }).collect::<Vec<u8>>().windows(secret.len().max(1)).any(|window| window == secret));
            if data.windows(secret.len().max(1)).any(|window| window == secret) || in_header {
                return Err("ValueError".into());
            }
        }
        Ok(Forwarded { status, headers: kept, body: data })
    }
}

// ------------------------------------------------------------------ one connection

/// The answer to a request the parser refused: it reads as all `unknown` and is decided like any other.
fn answer_unreadable(gateway: &Gateway) -> Answer {
    let reading = decide::unreadable(&if gateway.fields.is_empty() { kind::FIELDS.iter().map(|name| name.to_string()).collect() } else { gateway.fields.clone() });
    let outcome = match gateway.current() {
        Ok(state) => gateway.decide(&reading, None, &crate::sha256_hex(&state.routes.canonical()), None),
        Err(failure) => crate::governor::refused(failure),
    };
    let (status, document) = gateway.refusal(&outcome);
    json_answer(status, &document, false, &[], "application/json")
}

fn handle_request(gateway: &Gateway, head: Head, reader: &mut BufReader<TcpStream>, peer: Option<String>) -> Answer {
    let is_head = head.method == "HEAD";
    let lengths: Vec<&str> = head.headers.get("content-length").map(|values| values.iter().map(String::as_str).collect()).unwrap_or_default();
    let encodings: Vec<&str> = head.headers.get("transfer-encoding").map(|values| values.iter().map(String::as_str).collect()).unwrap_or_default();
    let length = reading_http::declared_length(&lengths, &encodings);
    let mut body = Vec::new();
    let mut held = length;
    if let Some(wanted) = length.filter(|wanted| *wanted > 0 && *wanted <= MAX_BODY) {
        match read_body(reader, wanted, gateway.timeout) {
            Some(taken) => body = taken,
            None => held = None,
        }
    }
    let state = match gateway.current() {
        Ok(state) => state,
        Err(failure) => {
            let (status, document) = gateway.refusal(&crate::governor::refused(failure));
            return json_answer(status, &document, is_head, &[], "application/json");
        }
    };
    let request = Request { method: &head.method, target: &head.target, headers: &head.headers, body_length: held, body: &body, peer: peer.as_deref() };
    let read = decide::read_request(&state, gateway.nonces.as_ref(), &request);
    let (reading, grant, check) = match read {
        Ok(read) => (read.reading, read.grant, read.check),
        Err(_) => (decide::unreadable(&gateway.fields), None, None), // a request that cannot be read is unknown, never forwarded
    };
    let path_class = reading["path_class"].as_str().unwrap_or("None").to_string();
    let broker = state.agents.as_ref().map(|agents| Broker::for_request(Some(agents), gateway.secrets.clone(), check, &path_class));
    let routes_digest = crate::sha256_hex(&state.routes.canonical());
    let mut outcome = gateway.decide(&reading, grant.as_ref(), &routes_digest, broker.as_ref());
    if outcome.kind == "allow" && outcome.failure.is_none() && (held.is_none() || length.is_none_or(|wanted| wanted > MAX_BODY)) {
        outcome = crate::governor::refused("its body could not be taken whole"); // belt and braces: the policy refused these
    }
    if outcome.kind != "allow" || outcome.failure.is_some() {
        let (status, document) = gateway.refusal(&outcome);
        return json_answer(status, &document, is_head, &[], "application/json");
    }
    let receipt = outcome.receipt.unwrap_or(0);
    if let Some(refused) = broker.as_ref().and_then(Broker::refused) {
        let document = vec![
            ("refused", Json::Bool(true)),
            ("decision", Json::Str("allow".into())),
            ("cause", Json::Str(cause_name().into())),
            ("code", Json::Int(i64::from(causes::GATEWAY_REQUEST_REFUSED))),
            ("receipt", Json::Int(receipt as i64)),
            ("run", Json::Str(gateway.session.clone())),
            ("detail", Json::Str(format!("PrismPath's policy allowed this request (receipt {receipt}), but the gateway refused it because {}. It was not sent to the service.", decide::withheld_text(refused)))),
        ];
        return json_answer(403, &document, is_head, &[], "application/json");
    }
    let attach = broker.as_ref().map(Broker::values).unwrap_or_default();
    let strip = broker.as_ref().map(|held| held.headers.clone()).unwrap_or_default();
    match gateway.forward(&head, &body, receipt, &attach, &strip) {
        Err(name) => {
            let document = vec![
                ("refused", Json::Bool(false)),
                ("decision", Json::Str("allow".into())),
                ("cause", Json::Null),
                ("code", Json::Null),
                ("receipt", Json::Int(receipt as i64)),
                ("run", Json::Str(gateway.session.clone())),
                ("detail", Json::Str(format!("PrismPath allowed this request (receipt {receipt}) but the service did not answer it ({name})."))),
            ];
            json_answer(502, &document, is_head, &[], "application/json")
        }
        Ok(answer) => {
            let mut headers = answer.headers;
            headers.push(("X-PrismPath-Receipt".into(), receipt.to_string()));
            headers.push(("X-PrismPath-Run".into(), gateway.session.clone()));
            Answer { status: answer.status, headers, body: answer.body, head: is_head }
        }
    }
}

/// Serve the one request of a connection.
pub fn handle_connection(gateway: &Gateway, stream: TcpStream) {
    let peer = stream.peer_addr().ok().map(|address| address.ip().to_string());
    let _ = stream.set_read_timeout(Some(gateway.timeout));
    let _ = stream.set_write_timeout(Some(gateway.timeout));
    // the connection is cut when it has been open for `deadline`, whatever it is doing
    let (cancel, wait) = mpsc::channel::<()>();
    if let Ok(cutter) = stream.try_clone() {
        let deadline = gateway.deadline;
        std::thread::spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = wait.recv_timeout(deadline) {
                let _ = cutter.shutdown(std::net::Shutdown::Both);
            }
        });
    }
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    let answer = match parse_head(&mut reader) {
        Ok(Parsed::Request(head)) => Some(handle_request(gateway, head, &mut reader, peer)),
        Ok(Parsed::Refused) => Some(answer_unreadable(gateway)),
        Ok(Parsed::Silent) | Err(_) => None,
    };
    if let Some(answer) = answer {
        write_answer(&mut writer, &answer);
    }
    let _ = writer.shutdown(std::net::Shutdown::Both);
    drop(cancel);
}

/// A running server: its address and a way to stop it.
pub struct Server {
    pub address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    /// Stop accepting and wait for the accept loop to end. A connection in flight finishes.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Serve `gateway` on `listener`, each connection on its own thread, at most `max_connections` at once. A connection
/// past the limit is answered 503 and closed.
pub fn serve(gateway: Arc<Gateway>, listener: TcpListener) -> std::io::Result<Server> {
    let address = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let open = Arc::new(AtomicUsize::new(0));
    let stopping = stop.clone();
    let thread = std::thread::spawn(move || {
        for incoming in listener.incoming() {
            if stopping.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = incoming else { continue };
            if open.fetch_add(1, Ordering::SeqCst) >= gateway.max_connections {
                open.fetch_sub(1, Ordering::SeqCst);
                let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                continue;
            }
            let (gateway, open) = (gateway.clone(), open.clone());
            std::thread::spawn(move || {
                handle_connection(&gateway, stream);
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(Server { address, stop, thread: Some(thread) })
}

/// Read the reload signal's work: the secret store again. None when it read, else why not.
pub fn reload_secrets(gateway: &Gateway) -> Option<String> {
    gateway.secrets.as_ref().and_then(|store| store.load())
}

/// The secrets file name, for a caller that writes one beside the home.
pub const SECRETS_FILE: &str = secret_store::FILE;
