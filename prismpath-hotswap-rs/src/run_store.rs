// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A governed session's receipts across processes, the Rust twin of the journal half of
//! `prismpath/ledgers/run_store.py`.
//!
//! A run is one directory per session id under a root. It holds `image.bin` (the policy image, written once),
//! `journal.jsonl` (one canon/2 line per decided reading, `prismpath.journal-line/1`), `lock` (taken exclusively
//! by every operation with `flock`), and `journal.prefix` (the validated prefix record that keeps an append's cost
//! independent of the run's length). The observations and outcomes files and the seal live in `run_outcomes` and
//! `run_seal`; the bytes of every file are the bytes Python writes, held by `tests/test_run_store.rs`.
//!
//! `append` writes the one line with a single write on an append mode descriptor, syncs the file (and the
//! directory when the journal is new) and only then returns the receipt's index, so a receipt a caller was told
//! about survives a crash. Recovery cuts a final line its writer never finished into `journal.torn` and truncates
//! the journal to the last complete line. A damaged line anywhere else is `RunError::Corrupt` and nothing is
//! dropped silently.

use crate::run_extras::{full_match, Extras, FORMAT_MEMBER, JOURNAL_LINE_FORMAT};
use crate::sha256_hex;
use prismpath_rs::canon2;
use serde_json::{json, Map, Value};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The decider a receipt written by this crate names. Python writes `python`; a handle can name another with
/// `Run::with_decider`, as the corpus replay does to reproduce Python's bytes.
pub const DECIDER: &str = "rust";
pub const JOURNAL: &str = "journal.jsonl";
pub const TORN: &str = "journal.torn";
pub const PREFIX: &str = "journal.prefix";
pub const IMAGE: &str = "image.bin";
pub const OBSERVATIONS: &str = "observations.jsonl";
pub const OUTCOMES: &str = "outcomes.jsonl";
pub const LOCK: &str = "lock";
pub const RECEIPT_FORMAT: &str = "prismpath.core-receipt/1";
pub const OBSERVATION_FORMAT: &str = "prismpath.observation/1";
/// Files a run holds only once it has a journal: a run that has one of them and no journal has lost it.
const JOURNAL_FILES: [&str; 6] = [PREFIX, TORN, OBSERVATIONS, OUTCOMES, "receipts.jsonl", "run.json"];

/// What the run store cannot do, in the three kinds Python raises and the file errors it lets through.
#[derive(Debug)]
pub enum RunError {
    /// No lock, another image, no such run: `RunError`.
    Error(String),
    /// The journal is damaged somewhere a killed writer cannot have damaged it: `RunCorrupt`.
    Corrupt(String),
    /// An append that named how many receipts the run held found another count: `RunStale`.
    Stale(String),
    /// A sealed run does not check out: what `core_evidence.Bad` is in Python.
    Unverified(String),
    /// The disk refused, as `OSError` does in Python.
    Io(std::io::Error),
}

impl fmt::Display for RunError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Error(reason) | RunError::Corrupt(reason) | RunError::Stale(reason) | RunError::Unverified(reason) => write!(formatter, "{reason}"),
            RunError::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<std::io::Error> for RunError {
    fn from(error: std::io::Error) -> Self {
        RunError::Io(error)
    }
}

pub(crate) fn error(reason: impl Into<String>) -> RunError {
    RunError::Error(reason.into())
}

/// What a target kind counts over its own journal lines, so that a decision reading the session's history reads
/// only the lines since the last count (`ports.receipts.SessionFold`). The journal keeps the counts in its prefix
/// record and never reads their meaning.
pub trait SessionFold: Send + Sync {
    /// The counts of a session with no receipt.
    fn zero(&self) -> Value;
    /// The counts after one more journal line, or an error when the line cannot be counted (they become unknown).
    fn step(&self, counts: &Value, entry: &Map<String, Value>) -> Result<Value, String>;
    /// Whether a recorded value is shaped like this fold's counts.
    fn valid(&self, counts: &Value) -> bool;
}

pub(crate) fn dumps(value: &Value) -> Result<Vec<u8>, RunError> {
    canon2::write_json(value).map_err(|rule| error(format!("no canon/2 form ({})", rule.rule())))
}

pub(crate) fn loads(bytes: &[u8]) -> Result<Value, RunError> {
    canon2::read(bytes).map(|document| document.to_json()).map_err(|rule| error(format!("not canon/2 ({})", rule.rule())))
}

fn safe_name_start(character: char) -> bool {
    character.is_ascii_alphanumeric()
}

fn safe_name_rest(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
}

/// The directory of a session: the id itself when it is a safe file name, else a digest of it. Python's pattern
/// is `re.fullmatch`, so an id with a trailing line feed is hashed and never names a directory (see `full_match`).
pub fn run_dir_name(session: &str) -> String {
    if full_match(session, safe_name_start, safe_name_rest, 128) && session != "." && session != ".." {
        session.to_string()
    } else {
        format!("x-{}", &sha256_hex(session.as_bytes())[..32])
    }
}

/// The exclusive lock of a run, released when the descriptor closes (and by the kernel when the process dies).
pub(crate) struct Lock {
    _file: File,
}

extern "C" {
    fn flock(descriptor: i32, operation: i32) -> i32;
}

impl Lock {
    pub(crate) fn take(path: &Path) -> Result<Lock, RunError> {
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path)?;
        loop {
            // SAFETY: flock takes a descriptor this process owns and an operation flag, and touches no memory.
            let status = unsafe { flock(file.as_raw_fd(), 2) };
            if status == 0 {
                return Ok(Lock { _file: file });
            }
            let failure = std::io::Error::last_os_error();
            if failure.kind() != std::io::ErrorKind::Interrupted {
                return Err(failure.into());
            }
        }
    }
}

pub(crate) fn fsync_directory(path: &Path) -> Result<(), RunError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Write the bytes to a temporary name, sync, and rename into place.
pub(crate) fn write_durable(path: &Path, data: &[u8]) -> Result<(), RunError> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut handle = File::create(&temporary)?;
    handle.write_all(data)?;
    handle.flush()?;
    handle.sync_all()?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

/// Append `data` to a file created at mode 0600, sync it, and sync the directory when the file is new. Returns the
/// file's length.
pub(crate) fn append_durable(directory: &Path, name: &str, data: &[u8]) -> Result<u64, RunError> {
    let path = directory.join(name);
    let new = !path.exists();
    let mut handle = OpenOptions::new().append(true).create(true).mode(0o600).open(&path)?;
    handle.write_all(data)?;
    handle.sync_all()?;
    let length = handle.metadata()?.len();
    drop(handle);
    if new {
        fsync_directory(directory)?;
    }
    Ok(length)
}

/// Whether a journal line's member is the integer `index`. A boolean is not one, though Python's `True == 1`.
pub(crate) fn equals_index(value: Option<&Value>, index: usize) -> bool {
    value.is_some_and(|member| !member.is_boolean() && member.as_u64() == Some(index as u64))
}

/// A journal line parsed and checked, or `Corrupt`: its canonical spelling, its index, a receipt of `session` for
/// its own reading under the image `image_sha256`, and well formed extras. The one check of a line that `Run` and
/// a read only reader both apply.
pub fn journal_line(line: &[u8], index: usize, session: &str, image_sha256: &str) -> Result<Map<String, Value>, RunError> {
    let damaged = || RunError::Corrupt(format!("session {session}: journal line {index} is damaged"));
    let entry = loads(line).ok().and_then(|value| if let Value::Object(map) = value { Some(map) } else { None }).ok_or_else(damaged)?;
    if entry.get(FORMAT_MEMBER).is_some_and(|format| format != JOURNAL_LINE_FORMAT) {
        return Err(damaged());
    }
    let reading = entry.get("reading").and_then(Value::as_str).and_then(crate::pyval::from_hex).ok_or_else(damaged)?;
    let receipt = entry.get("receipt").and_then(Value::as_object).ok_or_else(damaged)?;
    let sound = equals_index(entry.get("i"), index)
        && equals_index(receipt.get("idx"), index)
        && receipt.get("case").and_then(Value::as_str) == Some(session)
        && equals_index(receipt.get("reading"), index)
        && receipt.get("reading_sha256").and_then(Value::as_str) == Some(sha256_hex(&reading).as_str())
        && receipt.get("image_sha256").and_then(Value::as_str) == Some(image_sha256)
        && Extras::valid(&entry);
    if !sound || dumps(&Value::Object(entry.clone()))? != line {
        return Err(damaged());
    }
    Ok(entry)
}

/// Every complete line of a journal in `directory`, each checked by `journal_line`, read only: no lock is taken
/// and nothing is written, so a line its writer never finished is `Corrupt` here rather than cut off.
pub fn read_journal(directory: &Path, session: &str) -> Result<Vec<Map<String, Value>>, RunError> {
    let path = directory.join(JOURNAL);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let image_sha = sha256_hex(&std::fs::read(directory.join(IMAGE))?);
    let data = std::fs::read(path)?;
    if !data.is_empty() && !data.ends_with(b"\n") {
        return Err(RunError::Corrupt(format!("session {session}: the journal ends in a line that was not finished")));
    }
    complete_lines(&data).into_iter().enumerate().map(|(index, line)| journal_line(line, index, session, &image_sha)).collect()
}

/// The bytes `receipts.jsonl` holds when it is sealed over exactly these journal lines.
pub fn journal_receipt_bytes(entries: &[Map<String, Value>]) -> Result<Vec<u8>, RunError> {
    let mut out = Vec::new();
    for entry in entries {
        out.extend(dumps(&entry["receipt"])?);
        out.push(b'\n');
    }
    Ok(out)
}

/// `complete_lines` for a caller outside the crate that reads a chained file as the run store does.
pub fn complete_lines_of(data: &[u8]) -> Vec<&[u8]> {
    complete_lines(data)
}

/// `data.split(b"\n")[:-1]`: the lines of a text that ends in a line feed, without it.
pub(crate) fn complete_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = data.split(|byte| *byte == b'\n').collect();
    parts.pop();
    parts
}

/// A receipt's decision members from a verdict in the oracle's shape (`core_evidence.receipt_decision`).
pub fn receipt_decision(verdict: &Value) -> Result<Map<String, Value>, RunError> {
    let missing = |name: &str| error(format!("the verdict has no {name}"));
    let mut out = Map::new();
    if verdict.get("verdict").and_then(Value::as_str) == Some("route") {
        out.insert("decision".into(), json!("route"));
        out.insert("target".into(), verdict.get("target").cloned().ok_or_else(|| missing("target"))?);
        return Ok(out);
    }
    out.insert("decision".into(), json!("refuse"));
    out.insert("cause".into(), verdict.get("cause").cloned().ok_or_else(|| missing("cause"))?);
    out.insert("cause_code".into(), verdict.get("code").cloned().ok_or_else(|| missing("code"))?);
    for key in ["field", "reason"] {
        if let Some(value) = verdict.get(key).filter(|value| !is_falsy(value)) {
            out.insert(key.into(), value.clone());
        }
    }
    Ok(out)
}

/// Python truthiness of a verdict member: null, an empty text or list and a zero are false.
fn is_falsy(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(flag) => !flag,
        Value::Number(number) => number.as_i64() == Some(0),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(items) => items.is_empty(),
    }
}

/// What a scan of the journal found: how many lines the run holds, the lines it validated, and the session counts.
pub struct Scan {
    pub count: usize,
    pub entries: Vec<Map<String, Value>>,
    pub state: Option<Value>,
}

/// One session's run directory.
pub struct Run {
    pub(crate) dir: PathBuf,
    pub(crate) session: String,
    pub(crate) fold: Option<Arc<dyn SessionFold>>,
    /// The name the receipts of this handle carry as their decider.
    pub(crate) decider: String,
}

impl Run {
    /// The run of `session` under `root`, created with `image` when new. The image of an existing run must be the
    /// same bytes: one session is decided by one policy.
    pub fn open(root: impl AsRef<Path>, session: &str, image: &[u8], fold: Option<Arc<dyn SessionFold>>) -> Result<Run, RunError> {
        if session.is_empty() {
            return Err(error("a run needs a session id"));
        }
        let run = Run { dir: root.as_ref().join(run_dir_name(session)), session: session.to_string(), fold, decider: DECIDER.to_string() };
        std::fs::create_dir_all(&run.dir)?;
        let _lock = Lock::take(&run.dir.join(LOCK))?;
        let path = run.dir.join(IMAGE);
        if path.exists() {
            if std::fs::read(&path)? != image {
                return Err(error(format!("session {session}: the run was begun with another policy image")));
            }
        } else {
            write_durable(&path, image)?;
            fsync_directory(&run.dir)?;
        }
        Ok(run)
    }

    /// The run of `session` kept in `directory` itself (`Run(directory, session)` in Python), for a caller that was told
    /// the run's directory and not its root. Nothing is read or made, so the first operation says if there is no run.
    pub fn at(directory: impl AsRef<Path>, session: &str, fold: Option<Arc<dyn SessionFold>>) -> Run {
        Run { dir: directory.as_ref().to_path_buf(), session: session.to_string(), fold, decider: DECIDER.to_string() }
    }

    pub fn existing(root: impl AsRef<Path>, session: &str, fold: Option<Arc<dyn SessionFold>>) -> Result<Run, RunError> {
        let run = Run { dir: root.as_ref().join(run_dir_name(session)), session: session.to_string(), fold, decider: DECIDER.to_string() };
        if !run.dir.join(IMAGE).exists() {
            return Err(error(format!("no run for session {session}")));
        }
        Ok(run)
    }

    /// This handle, writing `decider` as the decider of the receipts it appends (a Rust decider says `rust`).
    pub fn with_decider(mut self, decider: &str) -> Run {
        self.decider = decider.to_string();
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    pub(crate) fn lock(&self) -> Result<Lock, RunError> {
        Lock::take(&self.dir.join(LOCK))
    }

    /// The validated prefix record, or None when it is absent or does not read.
    fn prefix(&self) -> Option<Map<String, Value>> {
        let Value::Object(record) = loads(&std::fs::read(self.dir.join(PREFIX)).ok()?).ok()? else { return None };
        let integer = |key: &str| record.get(key).filter(|value| !value.is_boolean()).and_then(Value::as_i64);
        let shaped = record.keys().all(|key| matches!(key.as_str(), "bytes" | "count" | "last" | "last_len" | "state"))
            && ["bytes", "count", "last", "last_len"].iter().all(|key| record.contains_key(*key));
        let (bytes, count, last_len) = (integer("bytes")?, integer("count")?, integer("last_len")?);
        let counts_ok = record.get("state").is_none_or(|state| self.fold.as_ref().is_none_or(|fold| fold.valid(state)));
        (shaped && record["last"].is_string() && 0 < last_len && last_len <= bytes && count > 0 && counts_ok).then_some(record)
    }

    fn zero(&self) -> Option<Value> {
        self.fold.as_ref().map(|fold| fold.zero())
    }

    /// Record that the first `length` bytes of the journal, `count` lines ending with `last`, were validated, and
    /// when known the session counts of those lines. Not synced: the record is a shortcut, and a lost or stale one
    /// only means more is validated.
    fn write_prefix(&self, length: u64, count: usize, last: &[u8], state: Option<&Value>) -> Result<(), RunError> {
        let mut record = json!({"bytes": length, "count": count, "last": sha256_hex(last), "last_len": last.len()});
        if let Some(state) = state {
            record["state"] = state.clone();
        }
        let temporary = self.dir.join(format!("{PREFIX}.tmp"));
        std::fs::write(&temporary, dumps(&record)?)?;
        std::fs::rename(&temporary, self.dir.join(PREFIX))?;
        Ok(())
    }

    /// The start of the part of the journal a scan must validate, given the prefix record: the byte, the line
    /// count, the last trusted line and the counts at that point. A record that does not match the file starts at
    /// zero.
    fn trusted_start(&self, handle: &mut File) -> Result<(u64, usize, Vec<u8>, Option<Value>), RunError> {
        let mut state = self.zero();
        let Some(record) = self.prefix() else { return Ok((0, 0, Vec::new(), state)) };
        let (bytes, last_len) = (record["bytes"].as_u64().unwrap_or(0), record["last_len"].as_u64().unwrap_or(0));
        if bytes > handle.metadata()?.len() {
            return Ok((0, 0, Vec::new(), state));
        }
        let at = bytes - last_len;
        handle.seek(SeekFrom::Start(at.saturating_sub(1)))?;
        let mut chunk = Vec::new();
        Read::by_ref(handle).take(last_len + u64::from(at > 0)).read_to_end(&mut chunk)?;
        let line = if at > 0 { chunk.get(1..).unwrap_or(&[]).to_vec() } else { chunk.clone() };
        let on_boundary = at == 0 || chunk.first() == Some(&b'\n');
        if on_boundary && line.ends_with(b"\n") && record["last"].as_str() == Some(sha256_hex(&line).as_str()) {
            state = if self.fold.is_some() { record.get("state").cloned() } else { None };
            return Ok((bytes, record["count"].as_u64().unwrap_or(0) as usize, line, state));
        }
        Ok((0, 0, Vec::new(), state))
    }

    /// The count, the validated lines and the session counts of the journal after dropping a torn tail. Call with
    /// the lock held. With `full` every line is validated and `entries` holds them all. Without it the lines the
    /// prefix record covers are trusted when the record still matches the file, only the bytes after it are
    /// validated, and `entries` holds only those.
    pub fn scan(&self, full: bool) -> Result<Scan, RunError> {
        let path = self.dir.join(JOURNAL);
        if !path.exists() {
            return Ok(Scan { count: 0, entries: Vec::new(), state: self.zero() });
        }
        let image_sha = sha256_hex(&std::fs::read(self.dir.join(IMAGE))?);
        let mut handle = File::open(&path)?;
        let (start, count, mut last, mut state) = if full { (0, 0, Vec::new(), self.zero()) } else { self.trusted_start(&mut handle)? };
        handle.seek(SeekFrom::Start(start))?;
        let mut data = Vec::new();
        handle.read_to_end(&mut data)?;
        let end = data.iter().rposition(|byte| *byte == b'\n').map_or(0, |at| at + 1);
        if end != data.len() {
            self.cut_torn_tail(&path, &data[end..], start + end as u64)?;
            data.truncate(end);
        }
        let mut entries = Vec::new();
        let lines = complete_lines(&data);
        for (offset, line) in lines.iter().enumerate() {
            let entry = journal_line(line, count + offset, &self.session, &image_sha)?;
            if let (Some(fold), Some(counts)) = (&self.fold, &state) {
                state = fold.step(counts, &entry).ok();
            }
            entries.push(entry);
        }
        let total = count + lines.len();
        if let Some(final_line) = lines.last() {
            last = [*final_line, b"\n"].concat();
        }
        if total > 0 && (!lines.is_empty() || full) {
            self.write_prefix(start + end as u64, total, &last, state.as_ref())?;
        }
        Ok(Scan { count: total, entries, state })
    }

    /// Keep what a writer killed inside `append` left, in `journal.torn`, and cut the journal back to its last
    /// complete line, so the torn tail never sits in front of later receipts.
    fn cut_torn_tail(&self, path: &Path, torn: &[u8], keep: u64) -> Result<(), RunError> {
        let mut record = OpenOptions::new().append(true).create(true).open(self.dir.join(TORN))?;
        record.write_all(torn)?;
        record.write_all(b"\n")?;
        record.sync_all()?;
        let journal = OpenOptions::new().write(true).open(path)?;
        journal.set_len(keep)?;
        journal.sync_all()?;
        Ok(())
    }

    /// Every complete journal line, parsed and validated, after dropping a torn tail. Call with the lock held.
    pub(crate) fn entries(&self) -> Result<Vec<Map<String, Value>>, RunError> {
        Ok(self.scan(true)?.entries)
    }

    fn require_journal_when_files_remain(&self) -> Result<bool, RunError> {
        if !self.dir.join(IMAGE).exists() {
            return Err(error(format!("no run for session {}", self.session)));
        }
        if self.dir.join(JOURNAL).exists() {
            return Ok(true);
        }
        if JOURNAL_FILES.iter().any(|name| self.dir.join(name).exists()) {
            return Err(RunError::Corrupt(format!("session {}: the journal is missing", self.session)));
        }
        Ok(false)
    }

    /// How many receipts the run holds and every journal line, each validated against its reading and the image,
    /// read under the lock. A run with no journal and none of the files only a journal leaves has none.
    pub fn snapshot(&self) -> Result<(usize, Vec<Map<String, Value>>), RunError> {
        let _lock = self.lock()?;
        if !self.require_journal_when_files_remain()? {
            return Ok((0, Vec::new()));
        }
        let scan = self.scan(true)?;
        Ok((scan.count, scan.entries))
    }

    /// How many receipts the run holds and the session counts of all of them, validating only the lines appended
    /// since the prefix record, which keeps the counts of the lines it covers.
    pub fn session_counts(&self) -> Result<(usize, Value), RunError> {
        let Some(fold) = &self.fold else {
            return Err(error(format!("session {}: this run was opened with no session fold, so it keeps no counts", self.session)));
        };
        let _lock = self.lock()?;
        if !self.require_journal_when_files_remain()? {
            return Ok((0, fold.zero()));
        }
        let mut scan = self.scan(false)?;
        if scan.state.is_none() {
            scan = self.scan(true)?;
        }
        let state = scan.state.ok_or_else(|| RunError::Corrupt(format!("session {}: a journal reading does not read as a reading", self.session)))?;
        Ok((scan.count, state))
    }

    /// Record one decided reading as the next receipt, durably, and return its index. `extras` is what the line
    /// keeps beside the receipt. `expect`, when given, is the number of receipts the caller's decision was made
    /// against: the append is refused with `Stale`, writing nothing, when the run holds another number.
    pub fn append(&self, reading: &[u8], verdict: &Value, decider: &str, extras: &Extras, expect: Option<usize>) -> Result<usize, RunError> {
        let _lock = self.lock()?;
        let scan = self.scan(false)?;
        let index = scan.count;
        if let Some(wanted) = expect.filter(|wanted| *wanted != index) {
            return Err(RunError::Stale(format!(
                "session {}: the run holds {index} receipts, not the {wanted} this decision was made against",
                self.session
            )));
        }
        let image = std::fs::read(self.dir.join(IMAGE))?;
        let mut receipt = Map::new();
        receipt.insert("format".into(), json!(RECEIPT_FORMAT));
        receipt.insert("idx".into(), json!(index));
        receipt.insert("case".into(), json!(self.session));
        receipt.insert("reading".into(), json!(index));
        receipt.insert("image_sha256".into(), json!(sha256_hex(&image)));
        receipt.insert("reading_sha256".into(), json!(sha256_hex(reading)));
        receipt.insert("decider".into(), json!(decider));
        receipt.extend(receipt_decision(verdict)?);
        let mut entry = Map::new();
        entry.insert(FORMAT_MEMBER.into(), json!(JOURNAL_LINE_FORMAT));
        entry.insert("i".into(), json!(index));
        entry.insert("reading".into(), json!(hex::encode(reading)));
        entry.insert("receipt".into(), Value::Object(receipt));
        extras.apply(&mut entry);
        if !Extras::valid(&entry) {
            return Err(error(format!("session {}: a journal line's sandbox or grant record is malformed", self.session)));
        }
        let mut line = dumps(&Value::Object(entry.clone()))?;
        line.push(b'\n');
        let length = append_durable(&self.dir, JOURNAL, &line)?;
        let counts = match (&self.fold, &scan.state) {
            (Some(fold), Some(counts)) => fold.step(counts, &entry).ok(),
            _ => None,
        };
        self.write_prefix(length, index + 1, &line, counts.as_ref())?;
        Ok(index)
    }

    /// The latest journal line that carries `tool_use_id`, or None. Call with the lock held. The scan validates
    /// only what was appended since the prefix record, and the journal is then read from its end a line at a time,
    /// parsing only a line that holds the id.
    pub(crate) fn last_entry_with_tool_use_id(&self, tool_use_id: &str) -> Result<Option<Map<String, Value>>, RunError> {
        self.scan(false)?;
        let path = self.dir.join(JOURNAL);
        if !path.exists() {
            return Ok(None);
        }
        let mut needle = b"\"tool_use_id\":".to_vec();
        needle.extend(dumps(&json!(tool_use_id))?);
        let data = std::fs::read(path)?;
        for line in complete_lines(&data).into_iter().rev() {
            if line.windows(needle.len()).any(|window| window == needle.as_slice()) {
                if let Ok(Value::Object(entry)) = loads(line) {
                    if entry.get("tool_use_id").and_then(Value::as_str) == Some(tool_use_id) && Extras::valid(&entry) {
                        return Ok(Some(entry));
                    }
                }
            }
        }
        Ok(None)
    }
}

/// The runs of a root directory, by session id.
pub struct RunStore {
    root: PathBuf,
    fold: Option<Arc<dyn SessionFold>>,
}

impl RunStore {
    pub fn new(root: impl Into<PathBuf>, fold: Option<Arc<dyn SessionFold>>) -> RunStore {
        RunStore { root: root.into(), fold }
    }

    pub fn open(&self, session: &str, image: &[u8]) -> Result<Run, RunError> {
        Run::open(&self.root, session, image, self.fold.clone())
    }

    pub fn get(&self, session: &str) -> Result<Run, RunError> {
        Run::existing(&self.root, session, self.fold.clone())
    }

    /// The directories under the root that hold an image, sorted.
    pub fn sessions(&self) -> Vec<String> {
        let Ok(listing) = std::fs::read_dir(&self.root) else { return Vec::new() };
        let mut names: Vec<String> =
            listing.filter_map(Result::ok).filter(|item| item.path().join(IMAGE).exists()).filter_map(|item| item.file_name().into_string().ok()).collect();
        names.sort();
        names
    }

    /// Every run under the root, each with its session id: the directory's name, or for a session id that is not a
    /// safe file name the `case` its first receipt names.
    pub fn runs(&self) -> Vec<Run> {
        self.sessions()
            .into_iter()
            .map(|name| {
                let named = if name.starts_with("x-") { self.session_named_in(&name).filter(|case| run_dir_name(case) == name) } else { None };
                Run { dir: self.root.join(&name), session: named.unwrap_or_else(|| name.clone()), fold: self.fold.clone(), decider: DECIDER.to_string() }
            })
            .collect()
    }

    fn session_named_in(&self, name: &str) -> Option<String> {
        let data = std::fs::read(self.root.join(name).join(JOURNAL)).ok()?;
        let first = data.split(|byte| *byte == b'\n').next()?;
        let Value::Object(entry) = loads(first).ok()? else { return None };
        entry.get("receipt")?.get("case")?.as_str().map(str::to_string)
    }
}
