// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! One question put to the `contextcloud` program, and the answer read back (`_function`, `_answer_info`,
//! `_contracts_used` and `_clean_disagreement` of the Python adapter).
//!
//! The program is run as a subprocess in a fixed environment, by its own interpreter when its first line names one,
//! with the agent home as its working directory. Whatever it says is checked before it is believed: a certainty that is
//! not one of its four words, a count that is not a whole number in range, an engine entry that is malformed, a `no`
//! that does not name the files and rules it rests on, all read as an answer that did not come, never as a `no`.

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::{MAX_ENGINES, MIN_WIDENING_RULES};

/// Which way a function is asked about: whether it reaches the protected set, whether the protected set reaches it,
/// or whether the protected reach could run a function of the name an edit adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    Forward,
    Reverse,
    Added,
}

impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Direction::Forward => "forward",
            Direction::Reverse => "reverse",
            Direction::Added => "added",
        }
    }
    fn flags(self) -> &'static [&'static str] {
        match self {
            Direction::Forward => &[],
            Direction::Reverse => &["--reverse"],
            Direction::Added => &["--reverse", "--added"],
        }
    }
}

/// Context Cloud's answer for one function and direction.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// `none`, `likely`, `certain` or `unknown`.
    pub certainty: String,
    pub agree: i64,
    pub disagree: i64,
    pub disagreements: Vec<Value>,
    /// Context Cloud answered. False for a timeout, an error or output that cannot be read.
    pub settled: bool,
    pub unknown_calls: i64,
    /// Context Cloud's reason, the files a `no` rests on, and what the protected reach calls through.
    pub info: Map<String, Value>,
}

impl Answer {
    fn failed(reason: &str) -> Answer {
        Answer { certainty: "unknown".to_string(), agree: 0, disagree: MAX_ENGINES, disagreements: Vec::new(), settled: false, unknown_calls: 0, info: reason_only(reason) }
    }
    /// An answer that did not come back, or came back unreadable (`_UNKNOWN`).
    pub fn unreadable() -> Answer {
        Answer::failed("cc_failed")
    }
    /// A question that was not answered within the budget (`_TIMED_OUT`).
    pub fn timed_out() -> Answer {
        Answer::failed("timeout")
    }
    pub fn to_json(&self) -> Value {
        json!({"certainty": self.certainty, "agree": self.agree, "disagree": self.disagree, "disagreements": self.disagreements,
               "settled": self.settled, "unknown_calls": self.unknown_calls, "info": self.info})
    }
}

fn reason_only(reason: &str) -> Map<String, Value> {
    let mut info = Map::new();
    info.insert("reason".to_string(), Value::from(reason));
    info
}

/// How the program is started: the interpreter its first line names, run with `-I`, or the program itself (`program_argv`).
pub fn program_argv(real: &str) -> Vec<String> {
    let mut first = Vec::new();
    if let Ok(file) = std::fs::File::open(real) {
        // `readline(512)`: up to the first line feed, and no more than 512 bytes
        let _ = std::io::BufReader::new(file.take(512)).read_until(b'\n', &mut first);
    }
    let text = String::from_utf8_lossy(&first).trim().to_string();
    let words: Vec<&str> = text.strip_prefix("#!").map(|rest| rest.split_whitespace().collect()).unwrap_or_default();
    if let Some(first_word) = words.first() {
        let name = Path::new(first_word).file_name().map(|name| name.to_string_lossy().to_string()).unwrap_or_default();
        if first_word.starts_with('/') && name.starts_with("python") {
            return vec![first_word.to_string(), "-I".to_string(), real.to_string()];
        }
    }
    vec![real.to_string()]
}

/// The directory a program's temporary files go in (`tempfile.gettempdir`): the first of `$TMPDIR`, `$TEMP` and `$TMP`
/// that names a directory, else `/tmp`, `/var/tmp` or `/usr/tmp`.
fn temporary_directory() -> String {
    for name in ["TMPDIR", "TEMP", "TMP"] {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() && Path::new(&value).is_dir() {
                return value;
            }
        }
    }
    ["/tmp", "/var/tmp", "/usr/tmp"].iter().find(|path| Path::new(path).is_dir()).unwrap_or(&"/tmp").to_string()
}

/// The only environment the program runs in (`clean_env`): no `PYTHON*` variable, a fixed system path, and the little a
/// program needs.
pub fn clean_environment(home: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".to_string(), "/usr/local/bin:/usr/bin:/bin".to_string()),
        ("HOME".to_string(), home.to_string_lossy().to_string()),
        ("LANG".to_string(), "C.UTF-8".to_string()),
        ("LC_ALL".to_string(), "C.UTF-8".to_string()),
        ("TMPDIR".to_string(), temporary_directory()),
    ]
}

/// Run `argv` for at most `timeout`, with `input` on its standard input, and return what it wrote to standard output when
/// it exited with status 0. Anything else (a program that is not there, a non zero status, a timeout) is `None`.
pub fn run_program(argv: &[String], home: &Path, input: Option<&str>, timeout: Duration) -> Option<Vec<u8>> {
    let started = Instant::now();
    let mut command = Command::new(argv.first()?);
    command.args(&argv[1..]).env_clear().envs(clean_environment(home)).current_dir(home).stdout(Stdio::piped()).stderr(Stdio::piped());
    command.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = command.spawn().ok()?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        let bytes = text.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
        });
    }
    let (stdout_sender, stdout_receiver) = mpsc::channel();
    let mut stdout = child.stdout.take()?;
    std::thread::spawn(move || {
        let mut collected = Vec::new();
        let _ = stdout.read_to_end(&mut collected);
        let _ = stdout_sender.send(collected);
    });
    let mut stderr = child.stderr.take()?;
    std::thread::spawn(move || {
        let mut ignored = Vec::new();
        let _ = stderr.read_to_end(&mut ignored);
    });
    // `Child::wait` has no limit, so the status is asked for at short intervals until the time is up, and the program
    // is killed then
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < timeout => std::thread::sleep(Duration::from_millis(2)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let remaining = timeout.saturating_sub(started.elapsed()).max(Duration::from_millis(50));
    let collected = stdout_receiver.recv_timeout(remaining).ok()?;
    status.success().then_some(collected)
}

fn plain_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) if number.is_i64() || number.is_u64() => number.as_i64(),
        _ => None,
    }
}

fn non_negative(value: &Value) -> Option<i64> {
    plain_integer(value).filter(|number| *number >= 0)
}

fn clean_edge(edge: &Value) -> Option<Value> {
    let object = edge.as_object()?;
    for key in ["caller", "call", "file", "target"] {
        object.get(key)?.as_str()?;
    }
    for key in ["line", "col"] {
        non_negative(object.get(key)?)?;
    }
    let mut clean = Map::new();
    for key in ["caller", "call", "file", "line", "col", "target"] {
        clean.insert(key.to_string(), object[key].clone());
    }
    Some(Value::Object(clean))
}

/// `_clean_disagreement`: one disagreeing engine and its edges, or `None` when it is malformed.
pub fn clean_disagreement(item: &Value) -> Option<Value> {
    let object = item.as_object()?;
    let engine = object.get("engine")?.as_str().filter(|name| !name.is_empty())?;
    let edges: Option<Vec<Value>> = object.get("edges")?.as_array()?.iter().map(clean_edge).collect();
    Some(json!({"engine": engine, "edges": edges?}))
}

fn is_digest(value: &Value) -> bool {
    value.as_str().is_some_and(|text| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

/// `_answer_info`: what a `reaches --json` answer says beside its certainty, checked. `None` when any of it is
/// malformed, or when a `no` lacks what it must carry.
fn answer_info(data: &Map<String, Value>, direction: Direction, certainty: &str) -> Option<Map<String, Value>> {
    let reason = data.get("reason").cloned().unwrap_or(Value::Null);
    if !reason.is_null() && !reason.is_string() {
        return None;
    }
    let mut info = Map::new();
    info.insert("reason".to_string(), reason);
    let absorbed = match data.get("disagreements_absorbed") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return None,
    };
    let rules = match data.get("widening_rules") {
        None => 0,
        Some(value) => plain_integer(value)?,
    };
    if certainty == "none" {
        if rules < MIN_WIDENING_RULES {
            return None;
        }
        info.insert("rules".to_string(), Value::from(rules));
        let digest = data.get("index_digest").filter(|value| is_digest(value))?;
        info.insert("digest".to_string(), digest.clone());
    }
    if absorbed && certainty == "none" {
        info.insert("absorbed".to_string(), Value::from(rules));
    }
    match data.get("files") {
        None | Some(Value::Null) if certainty == "none" => return None,
        None | Some(Value::Null) => {
            info.insert("files".to_string(), json!([]));
        }
        Some(Value::Array(items)) => {
            let mut pairs = Vec::new();
            for item in items {
                let object = item.as_object()?;
                pairs.push(json!([object.get("file")?.as_str()?, object.get("sha256")?.as_str()?]));
            }
            info.insert("files".to_string(), Value::Array(pairs));
        }
        Some(_) => return None,
    }
    if direction != Direction::Forward {
        for key in ["unknown_named", "unknown_unnamed", "value_calls_in_reach"] {
            let value = match data.get(key) {
                None | Some(Value::Null) if certainty != "none" => Value::from(0),
                other => other?.clone(),
            };
            info.insert(key.to_string(), Value::from(non_negative(&value)?));
        }
        let names = match data.get("unknown_call_names") {
            None if certainty != "none" => json!([]),
            other => other?.clone(),
        };
        if !names.as_array()?.iter().all(Value::is_string) {
            return None;
        }
        info.insert("unknown_call_names".to_string(), names);
    }
    Some(info)
}

/// `_contracts_used`: the statements a walk says it used, `Some(empty)` when no contract was handed, and `None` when one
/// was and the answer does not say how each statement was used.
fn contracts_used(data: &Map<String, Value>, contract: &str) -> Option<Vec<String>> {
    if contract.is_empty() {
        return Some(Vec::new());
    }
    let statements = data.get("contracts")?.as_object()?.get("statements")?.as_array()?;
    let handed: Vec<Value> = serde_json::from_str::<Value>(contract).ok()?.get("statements")?.as_array()?.iter().map(|item| item.get("statement").cloned().unwrap_or(Value::Null)).collect();
    let mut used: Vec<String> = Vec::new();
    for item in statements {
        let object = item.as_object()?;
        let flag = object.get("used")?.as_bool()?;
        let name = object.get("statement")?;
        if !handed.contains(name) {
            return None;
        }
        if flag {
            used.push(name.as_str()?.to_string());
        }
    }
    used.sort();
    used.dedup();
    Some(used)
}

/// The engines an answer lists: how many agree and the entries of those that disagree, or `None` when the list is malformed.
fn read_engines(raw: &Value) -> Option<(i64, Vec<Value>)> {
    let mut agreeing = 0;
    let mut disagreements = Vec::new();
    for entry in raw.as_array()? {
        let object = entry.as_object()?;
        let verdict = object.get("verdict")?.as_str()?;
        object.get("engine")?.as_str().filter(|name| !name.is_empty())?;
        match verdict {
            "agree" => agreeing += 1,
            "disagree" => disagreements.push(clean_disagreement(entry)?),
            "no_answer" => {}
            _ => return None,
        }
    }
    Some((agreeing, disagreements))
}

/// What `contextcloud reaches --json` wrote, read as an [`Answer`]. Everything the program says is checked, and anything
/// that does not hold reads as an answer that did not come.
pub fn read_answer(stdout: &[u8], direction: Direction, contract: &str) -> Answer {
    read_checked(stdout, direction, contract).unwrap_or_else(Answer::unreadable)
}

fn read_checked(stdout: &[u8], direction: Direction, contract: &str) -> Option<Answer> {
    let text = std::str::from_utf8(stdout).ok()?;
    let parsed: Value = serde_json::from_str(text).ok()?;
    let data = parsed.as_object()?;
    let raw = data.get("certainty")?.as_str().filter(|word| ["no", "certain", "likely", "unknown"].contains(word))?;
    if direction != Direction::Forward && data.get("direction").and_then(Value::as_str) != Some("reverse") {
        return None;
    }
    if direction == Direction::Added && data.get("added") != Some(&Value::Bool(true)) {
        return None;
    }
    let mut certainty = if raw == "no" { "none" } else { raw }.to_string();
    let unknown_calls = match data.get("unknown_calls_in_reach") {
        None | Some(Value::Null) => 0,
        Some(value) => non_negative(value)?,
    };
    let (mut agree_from_list, mut disagreements) = (0, Vec::new());
    if let Some(raw_engines) = data.get("engines") {
        (agree_from_list, disagreements) = read_engines(raw_engines)?;
    }
    let agree = match data.get("engines_agree") {
        Some(value) => Some(plain_integer(value).filter(|count| (0..=MAX_ENGINES).contains(count))?),
        None => None,
    }
    .unwrap_or(if data.contains_key("engines") { agree_from_list.min(MAX_ENGINES) } else { 0 });
    let disagree = match data.get("engines_disagree") {
        Some(value) => plain_integer(value).filter(|count| (0..=MAX_ENGINES).contains(count))?.max(disagreements.len() as i64).min(MAX_ENGINES),
        None if data.contains_key("engines") => (disagreements.len() as i64).min(MAX_ENGINES),
        None => 0,
    };
    let mut info = answer_info(data, direction, &certainty)?;
    let used = contracts_used(data, contract)?;
    if !used.is_empty() {
        info.insert("contracts_used".to_string(), json!(used));
    }
    if certainty == "none" && direction == Direction::Forward && unknown_calls > 0 {
        certainty = "unknown".to_string();
        info.insert("reason".to_string(), Value::from("unknown_calls_in_reach"));
    }
    Some(Answer { certainty, agree, disagree, disagreements, settled: true, unknown_calls, info })
}

/// What it takes to put a question: the program, the index, the protected names and the home it runs in.
#[derive(Debug, Clone)]
pub struct Asker {
    pub program_argv: Vec<String>,
    pub index: String,
    pub protected: Vec<String>,
    pub home: std::path::PathBuf,
}

impl Asker {
    /// `_function`: ask for `name` in `direction`, with `contract` (JSON text, or empty) on standard input, for at most `timeout`.
    pub fn function(&self, name: &str, direction: Direction, contract: &str, timeout: Duration) -> Answer {
        let mut argv = self.program_argv.clone();
        argv.extend(["reaches", name, "--json", "--no-color", "--index", &self.index, "--protected", &self.protected.join(",")].map(str::to_string));
        argv.extend(direction.flags().iter().map(|flag| flag.to_string()));
        if !contract.is_empty() {
            argv.extend(["--contract".to_string(), "-".to_string()]);
        }
        let limit = timeout.max(Duration::from_millis(1));
        match run_program(&argv, &self.home, (!contract.is_empty()).then_some(contract), limit) {
            Some(stdout) => read_answer(&stdout, direction, contract),
            None => Answer::unreadable(),
        }
    }
}

/// The answers to a set of questions, by function and direction.
pub type Answers = BTreeMap<(String, Direction), Answer>;
