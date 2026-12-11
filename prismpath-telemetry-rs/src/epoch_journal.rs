// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A durable journal around the epoch store, so retention and acknowledgment survive a restart.
//!
//! The edge seals stream windows into chained epochs ([`EpochStore`]) and forgets their bytes when the
//! ground acknowledges them. Held in memory, a power loss during an unreliable connection loses the
//! retained readings and the acknowledgment state together. This journal keeps the same objects and writes
//! each state change to a directory in a fixed order, so what a restart finds is either complete or
//! explicitly reported. It is the twin of `prismpath/telemetry/epoch_journal.py`, and a directory written
//! by either runtime opens in the other: the `epoch_journal` part of `telemetry_tools.json` replays
//! scripted histories, crashes included, and holds every file's bytes and every recovery finding.
//!
//! Files under the journal directory:
//!   chain.jsonl       one line per sealed epoch: id, Merkle root, chained root, sha256 and byte length of
//!                     the data file. Appended and fsynced after the data file is durable. The chain is
//!                     the authority of what was sealed.
//!   epochs/<id>.json  the epoch's blocks, written atomically before its chain line. Deleted on
//!                     acknowledgment or under pressure, never edited.
//!   acks.json         the acknowledgment state, written atomically after the tag and the sequence
//!                     verified and before any data file is deleted.
//!   gaps.jsonl        one line per epoch whose unacknowledged data was dropped under pressure, appended
//!                     and fsynced before the data file is deleted, so a loss is recorded before it
//!                     happens and never after the fact.
//!
//! Every line and file is canon/2 and names it. A journal written before canon/2 does not open, and a
//! complete line that is not canon/2 is `Corrupt`, never read and never discarded as a torn write.
//!
//! Recovery order, at every start: the chain is read (a torn final line is discarded and reported, a torn
//! line anywhere else refuses the open); every data file the chain names is loaded, or reported and
//! treated as a pressure drop when its hash or length is wrong; a data file the chain does not name is an
//! orphan of an interrupted seal, reported and removed; the acknowledgment state is applied, finishing an
//! interrupted deletion; the gap records mark the pressure drops; the retention caps are enforced.
//!
//! Not here: the signed root statements an instance key adds to the Python journal (`roots.jsonl`). This
//! crate has no root statement signer yet. Recovery does not read that file in either runtime, so a
//! directory a keyed Python journal wrote opens here and its statements stay for Python to verify.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::durable;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::ackchannel::{self, AckResponse, CanonicalError};
use crate::epochs::{chain_root, Epoch, EpochStore};
use crate::selfheal;

pub const CHAIN_FILE: &str = "chain.jsonl";
pub const ACKS_FILE: &str = "acks.json";
pub const GAPS_FILE: &str = "gaps.jsonl";
pub const EPOCH_DIRECTORY: &str = "epochs";

/// Why a journal call failed. A corrupt journal refuses to open and is never repaired by guessing.
#[derive(Debug)]
pub enum JournalError {
    /// The chain has a hole that is not a torn final line, or a file is not what the writer wrote.
    Corrupt(String),
    /// The journal's own arguments cannot work, such as a block size of zero.
    Misuse(String),
    /// A value has no canon/2 form.
    Canonical(CanonicalError),
    Io(std::io::Error),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JournalError::Corrupt(reason) | JournalError::Misuse(reason) => write!(formatter, "{reason}"),
            JournalError::Canonical(error) => write!(formatter, "{error}"),
            JournalError::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<std::io::Error> for JournalError {
    fn from(error: std::io::Error) -> Self {
        JournalError::Io(error)
    }
}

impl From<CanonicalError> for JournalError {
    fn from(error: CanonicalError) -> Self {
        JournalError::Canonical(error)
    }
}

/// One thing recovery found, in the words of the Python report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The last chain line was cut short, so the seal it belonged to never completed.
    InterruptedSeal { file: String, line: usize },
    /// The last gap line was cut short, so the drop it announced never happened.
    InterruptedGapRecord { file: String, line: usize },
    /// A data file whose hash or length does not match its chain line: the readings are lost.
    CorruptData { epoch_id: u64 },
    /// A data file the chain does not name, left by an interrupted seal and removed.
    OrphanData { epoch_id: u64 },
    /// An acknowledgment that was recorded but not finished, finished now.
    CompletedAck { epochs: Vec<u64> },
    /// A pressure drop that was recorded but not finished, finished now.
    CompletedGap { epoch_id: u64 },
}

impl Finding {
    /// The finding as the Python report holds it.
    pub fn to_json(&self) -> Value {
        match self {
            Finding::InterruptedSeal { file, line } => json!({"finding": "interrupted_seal", "file": file, "line": line}),
            Finding::InterruptedGapRecord { file, line } => {
                json!({"finding": "interrupted_gap_record", "file": file, "line": line})
            }
            Finding::CorruptData { epoch_id } => json!({"finding": "corrupt_data", "epoch_id": epoch_id, "lost": true}),
            Finding::OrphanData { epoch_id } => json!({"finding": "orphan_data", "epoch_id": epoch_id, "lost": true}),
            Finding::CompletedAck { epochs } => json!({"finding": "completed_ack", "epochs": epochs}),
            Finding::CompletedGap { epoch_id } => json!({"finding": "completed_gap", "epoch_id": epoch_id}),
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Whether `line` is complete JSON of any kind by Python's `json.loads`, which reads `NaN`, `Infinity`,
/// `-Infinity`, numbers of any size and lone surrogate escapes that a stricter reader refuses. A line that
/// is not is a torn write. The grammar is checked here and no value is built, so an error means the line
/// stops short or is not JSON at all.
fn is_json(line: &str) -> bool {
    struct Scanner<'a> {
        bytes: &'a [u8],
        at: usize,
    }
    impl Scanner<'_> {
        fn space(&mut self) {
            while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.at += 1;
            }
        }
        fn word(&mut self, word: &str) -> bool {
            let found = self.bytes[self.at..].starts_with(word.as_bytes());
            if found {
                self.at += word.len();
            }
            found
        }
        fn digits(&mut self) -> usize {
            let start = self.at;
            while matches!(self.bytes.get(self.at), Some(b'0'..=b'9')) {
                self.at += 1;
            }
            self.at - start
        }
        fn number(&mut self) -> bool {
            if self.bytes.get(self.at) == Some(&b'-') {
                self.at += 1;
                if self.word("Infinity") {
                    return true;
                }
            }
            match self.bytes.get(self.at) {
                Some(b'0') => self.at += 1,
                Some(b'1'..=b'9') => {
                    self.digits();
                }
                _ => return false,
            }
            if self.bytes.get(self.at) == Some(&b'.') {
                self.at += 1;
                if self.digits() == 0 {
                    return false;
                }
            }
            if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
                self.at += 1;
                if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                    self.at += 1;
                }
                if self.digits() == 0 {
                    return false;
                }
            }
            true
        }
        fn string(&mut self) -> bool {
            self.at += 1;
            loop {
                match self.bytes.get(self.at) {
                    None => return false,
                    Some(b'"') => {
                        self.at += 1;
                        return true;
                    }
                    Some(b'\\') => {
                        self.at += 1;
                        match self.bytes.get(self.at) {
                            Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => self.at += 1,
                            Some(b'u') => {
                                let hex = self.bytes.get(self.at + 1..self.at + 5);
                                if !hex.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit)) {
                                    return false;
                                }
                                self.at += 5;
                            }
                            _ => return false,
                        }
                    }
                    Some(byte) if *byte < 0x20 => return false,
                    Some(_) => self.at += 1,
                }
            }
        }
        fn value(&mut self, depth: usize) -> bool {
            if depth > 900 {
                return false;
            }
            self.space();
            match self.bytes.get(self.at) {
                Some(b'"') => self.string(),
                Some(b'{') => self.members(depth),
                Some(b'[') => self.items(depth),
                Some(b'-' | b'0'..=b'9') => self.number(),
                _ => self.word("true") || self.word("false") || self.word("null") || self.word("NaN") || self.word("Infinity"),
            }
        }
        fn items(&mut self, depth: usize) -> bool {
            self.at += 1;
            self.space();
            if self.bytes.get(self.at) == Some(&b']') {
                self.at += 1;
                return true;
            }
            loop {
                if !self.value(depth + 1) {
                    return false;
                }
                self.space();
                match self.bytes.get(self.at) {
                    Some(b',') => self.at += 1,
                    Some(b']') => {
                        self.at += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        fn members(&mut self, depth: usize) -> bool {
            self.at += 1;
            self.space();
            if self.bytes.get(self.at) == Some(&b'}') {
                self.at += 1;
                return true;
            }
            loop {
                self.space();
                if self.bytes.get(self.at) != Some(&b'"') || !self.string() {
                    return false;
                }
                self.space();
                if self.bytes.get(self.at) != Some(&b':') {
                    return false;
                }
                self.at += 1;
                if !self.value(depth + 1) {
                    return false;
                }
                self.space();
                match self.bytes.get(self.at) {
                    Some(b',') => self.at += 1,
                    Some(b'}') => {
                        self.at += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
        }
    }
    let mut scanner = Scanner { bytes: line.as_bytes(), at: 0 };
    let complete = scanner.value(0);
    scanner.space();
    complete && scanner.at == line.len()
}

/// Writes `data` so a reader sees the old file or the new one, never a torn one: a temp file beside the
/// target, flushed and fsynced, then renamed over it.
fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut file = fs::File::create(&temporary)?;
    file.write_all(data)?;
    file.flush()?;
    file.sync_all()?;
    fs::rename(&temporary, path)
}

/// Appends one canon/2 line, tagged, and fsyncs it, so the line is on disk before the caller moves on. A
/// crash mid write leaves a torn final line, which recovery discards and reports.
fn append_line(path: &Path, record: Value) -> Result<(), JournalError> {
    let mut line = durable::canon2_bytes(&durable::tagged(record))?;
    line.push(b'\n');
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(&line)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

fn corrupt(path: &Path, reason: &str) -> JournalError {
    JournalError::Corrupt(format!("{}: {reason}", path.display()))
}

/// A member a chain or gap line must hold, as the type it is read as.
fn member<'a>(record: &'a Value, name: &str, path: &Path) -> Result<&'a Value, JournalError> {
    record.get(name).ok_or_else(|| corrupt(path, &format!("a record has no `{name}`")))
}

fn text_member(record: &Value, name: &str, path: &Path) -> Result<String, JournalError> {
    member(record, name, path)?.as_str().map(str::to_string).ok_or_else(|| corrupt(path, &format!("`{name}` is not text")))
}

fn epoch_id_of(record: &Value, path: &Path) -> Result<u64, JournalError> {
    member(record, "epoch_id", path)?.as_u64().ok_or_else(|| corrupt(path, "`epoch_id` is not a whole number"))
}

/// What a chain line finds at its data file.
enum DataFile {
    Missing,
    /// The hash or the length differs from the chain line.
    Damaged,
    Blocks(Vec<String>),
}

pub struct EpochJournal {
    pub directory: PathBuf,
    pub block_bits: usize,
    pub max_data_epochs: usize,
    pub max_bytes: Option<u64>,
    pub store: EpochStore,
    pub last_seq: i64,
    pub acked_through: Option<String>,
    recovery: Vec<Finding>,
}

impl EpochJournal {
    /// Opens the journal at `directory`, creating it when it is not there, and recovers whatever an
    /// earlier run left. The findings are in [`EpochJournal::recovery_report`].
    pub fn open(directory: &Path, block_bits: usize, max_data_epochs: usize, max_bytes: Option<u64>) -> Result<EpochJournal, JournalError> {
        fs::create_dir_all(directory.join(EPOCH_DIRECTORY))?;
        let mut journal = EpochJournal {
            directory: directory.to_path_buf(),
            block_bits,
            max_data_epochs,
            max_bytes,
            store: EpochStore::new(block_bits, max_data_epochs),
            last_seq: -1,
            acked_through: None,
            recovery: Vec::new(),
        };
        journal.recover()?;
        Ok(journal)
    }

    fn chain_path(&self) -> PathBuf {
        self.directory.join(CHAIN_FILE)
    }

    fn acks_path(&self) -> PathBuf {
        self.directory.join(ACKS_FILE)
    }

    fn gaps_path(&self) -> PathBuf {
        self.directory.join(GAPS_FILE)
    }

    fn data_path(&self, epoch_id: usize) -> PathBuf {
        self.directory.join(EPOCH_DIRECTORY).join(format!("{epoch_id}.json"))
    }

    // ------------------------------------------------------------------ recovery
    /// The records of a JSON Lines file. A torn final line is discarded, reported with `torn_finding` and
    /// cut from the file. A torn line anywhere else, and a complete line that is not canon/2, refuse.
    fn read_jsonl(&mut self, path: &Path, torn_finding: fn(String, usize) -> Finding) -> Result<Vec<Value>, JournalError> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8(fs::read(path)?).map_err(|_| corrupt(path, "is not UTF-8"))?;
        let mut lines: Vec<&str> = text.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop();
        }
        let mut records = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let error = match durable::read_document(line) {
                Ok(record) => {
                    records.push(record);
                    continue;
                }
                Err(error) => error,
            };
            if is_json(line) {
                return Err(corrupt(path, &format!("line {} is not a canon/2 document: {error}", index + 1)));
            }
            if index + 1 != lines.len() {
                return Err(corrupt(path, &format!("line {} is not JSON and is not the last line", index + 1)));
            }
            let file = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            self.recovery.push(torn_finding(file, index + 1));
            let kept: String = lines[..index].iter().map(|kept| format!("{kept}\n")).collect();
            atomic_write(path, kept.as_bytes())?;
            break;
        }
        Ok(records)
    }

    /// The blocks a chain line's data file holds, when the file is there and is what the line says.
    fn load_data(&self, record: &Value, epoch_id: u64) -> Result<DataFile, JournalError> {
        let data_path = self.data_path(epoch_id as usize);
        if !data_path.exists() {
            return Ok(DataFile::Missing);
        }
        let data = fs::read(&data_path)?;
        let chain_path = self.chain_path();
        let length_matches = member(record, "data_length", &chain_path)?.as_u64() == Some(data.len() as u64);
        if !length_matches || sha256_hex(&data) != text_member(record, "data_sha256", &chain_path)? {
            return Ok(DataFile::Damaged);
        }
        match canon2::read(&data) {
            Ok(Doc::Arr(items)) => items
                .into_iter()
                .map(|item| match item {
                    Doc::Str(block) => Ok(block),
                    _ => Err(corrupt(&data_path, "a block is not text")),
                })
                .collect::<Result<Vec<String>, JournalError>>()
                .map(DataFile::Blocks),
            Ok(_) => Err(corrupt(&data_path, "is not a list of blocks")),
            Err(error) => Err(corrupt(&data_path, &format!("is not canon/2: {error}"))),
        }
    }

    fn recover(&mut self) -> Result<(), JournalError> {
        self.recovery.clear();
        let chain_path = self.chain_path();
        let chain = self.read_jsonl(&chain_path, |file, line| Finding::InterruptedSeal { file, line })?;
        let (last_seq, acked_through) = self.read_acks()?;
        let gaps_path = self.gaps_path();
        let gap_records = self.read_jsonl(&gaps_path, |file, line| Finding::InterruptedGapRecord { file, line })?;
        let mut gaps: HashSet<u64> = HashSet::new();
        for record in &gap_records {
            gaps.insert(epoch_id_of(record, &gaps_path)?);
        }

        let mut expected_previous = String::new();
        let mut named: HashSet<u64> = HashSet::new();
        for record in &chain {
            let epoch_id = epoch_id_of(record, &chain_path)?;
            let merkle_root = text_member(record, "merkle_root", &chain_path)?;
            let chained_root = text_member(record, "chained_root", &chain_path)?;
            if chain_root(&expected_previous, &merkle_root) != chained_root {
                return Err(corrupt(&chain_path, &format!("chain link broken at epoch {epoch_id}")));
            }
            expected_previous = chained_root.clone();
            named.insert(epoch_id);
            let blocks = match self.load_data(record, epoch_id)? {
                DataFile::Missing => None,
                DataFile::Blocks(blocks) => Some(blocks),
                DataFile::Damaged => {
                    self.recovery.push(Finding::CorruptData { epoch_id });
                    append_line(&gaps_path, json!({"epoch_id": epoch_id, "reason": "corrupt_data"}))?;
                    gaps.insert(epoch_id);
                    fs::remove_file(self.data_path(epoch_id as usize))?;
                    None
                }
            };
            self.store.epochs.push(Epoch {
                id: epoch_id as usize,
                blocks,
                merkle_root,
                chained_root,
                acked: false,
                dropped_under_pressure: false,
            });
        }
        self.remove_orphans(&named)?;

        self.last_seq = last_seq;
        self.acked_through = acked_through;
        if let Some(root) = self.acked_through.clone() {
            let completed = self.apply_ack_to_files(&root)?;
            if !completed.is_empty() {
                self.recovery.push(Finding::CompletedAck { epochs: completed });
            }
        }
        for position in 0..self.store.epochs.len() {
            let (epoch_id, acked, has_data) = {
                let epoch = &self.store.epochs[position];
                (epoch.id, epoch.acked, epoch.has_data())
            };
            if gaps.contains(&(epoch_id as u64)) && !acked {
                self.store.epochs[position].dropped_under_pressure = true;
                if has_data {
                    self.recovery.push(Finding::CompletedGap { epoch_id: epoch_id as u64 });
                    self.store.epochs[position].blocks = None;
                    self.remove_data(epoch_id)?;
                }
            }
        }
        self.enforce_caps()
    }

    /// The acknowledgment state: the last accepted sequence and the root acknowledged through. The file is
    /// written atomically, so one that does not read is a real fault and the journal refuses to open.
    fn read_acks(&self) -> Result<(i64, Option<String>), JournalError> {
        let path = self.acks_path();
        if !path.exists() {
            return Ok((-1, None));
        }
        let text = String::from_utf8(fs::read(&path)?).map_err(|_| corrupt(&path, "is not UTF-8"))?;
        let acks = durable::read_document(&text).map_err(|error| corrupt(&path, &format!("is not a canon/2 document: {error}")))?;
        let last_seq = match acks.get("last_seq") {
            None => -1,
            Some(value) => value.as_i64().ok_or_else(|| corrupt(&path, "`last_seq` is not a whole number"))?,
        };
        let acked_through = match acks.get("acked_through") {
            None | Some(Value::Null) => None,
            Some(Value::String(root)) => Some(root.clone()),
            Some(_) => return Err(corrupt(&path, "`acked_through` is not text")),
        };
        Ok((last_seq, acked_through))
    }

    /// A data file the chain does not name is what an interrupted seal left behind. It is reported and
    /// removed, never adopted.
    fn remove_orphans(&mut self, named: &HashSet<u64>) -> Result<(), JournalError> {
        let directory = self.directory.join(EPOCH_DIRECTORY);
        let mut names: Vec<String> = fs::read_dir(&directory)?
            .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        names.sort();
        for name in names {
            let Some(stem) = name.strip_suffix(".json") else { continue };
            let epoch_id: u64 = stem.parse().map_err(|_| corrupt(&directory.join(&name), "is not named for an epoch"))?;
            if !named.contains(&epoch_id) {
                self.recovery.push(Finding::OrphanData { epoch_id });
                fs::remove_file(directory.join(&name))?;
            }
        }
        Ok(())
    }

    /// Every finding of the last recovery, empty when the journal was found complete.
    pub fn recovery_report(&self) -> &[Finding] {
        &self.recovery
    }

    // ------------------------------------------------------------------ sealing
    /// Data file first, chain line second, caps third. A crash between the first two leaves an orphan that
    /// recovery reports and removes, and the chain never names an epoch it lacks.
    pub fn seal(&mut self, bits: &str) -> Result<Epoch, JournalError> {
        let blocks = selfheal::chunk(bits, self.block_bits).map_err(JournalError::Misuse)?;
        let (merkle_root, _proofs) = selfheal::commit(&blocks);
        let previous = self.store.epochs.last().map(|epoch| epoch.chained_root.clone()).unwrap_or_default();
        let epoch_id = self.store.epochs.len();
        let data = canon2::write(&Doc::Arr(blocks.iter().cloned().map(Doc::Str).collect()))
            .map_err(|error| JournalError::Corrupt(format!("the blocks have no canon/2 form: {error}")))?;
        atomic_write(&self.data_path(epoch_id), &data)?;
        let chained = chain_root(&previous, &merkle_root);
        append_line(
            &self.chain_path(),
            json!({"epoch_id": epoch_id, "merkle_root": merkle_root, "chained_root": chained,
                   "data_sha256": sha256_hex(&data), "data_length": data.len()}),
        )?;
        let epoch = Epoch { id: epoch_id, blocks: Some(blocks), merkle_root, chained_root: chained, acked: false, dropped_under_pressure: false };
        self.store.epochs.push(epoch.clone());
        self.enforce_caps()?;
        Ok(epoch)
    }

    fn remove_data(&self, epoch_id: usize) -> Result<(), JournalError> {
        match fs::remove_file(self.data_path(epoch_id)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    fn data_bytes_on_disk(&self) -> u64 {
        self.store.epochs.iter().filter_map(|epoch| fs::metadata(self.data_path(epoch.id)).ok()).map(|metadata| metadata.len()).sum()
    }

    /// Records the loss, then deletes. An acknowledged epoch's bytes are gone and nothing is lost. An
    /// unacknowledged one is a provable gap, recorded before the file goes.
    fn drop_under_pressure(&mut self, position: usize) -> Result<(), JournalError> {
        let (epoch_id, acked) = (self.store.epochs[position].id, self.store.epochs[position].acked);
        if !acked {
            append_line(&self.gaps_path(), json!({"epoch_id": epoch_id, "reason": "pressure"}))?;
            self.store.epochs[position].dropped_under_pressure = true;
        }
        self.store.epochs[position].blocks = None;
        self.remove_data(epoch_id)
    }

    fn enforce_caps(&mut self) -> Result<(), JournalError> {
        let mut with_data: Vec<usize> = (0..self.store.epochs.len()).filter(|position| self.store.epochs[*position].has_data()).collect();
        while with_data.len() > self.max_data_epochs {
            let oldest = with_data.remove(0);
            self.drop_under_pressure(oldest)?;
        }
        if let Some(limit) = self.max_bytes {
            while !with_data.is_empty() && self.data_bytes_on_disk() > limit {
                let oldest = with_data.remove(0);
                self.drop_under_pressure(oldest)?;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ acknowledgment
    /// Marks every epoch up to the root acknowledged and deletes its data file. It repeats safely, so
    /// recovery can finish an interrupted acknowledgment.
    fn apply_ack_to_files(&mut self, chained_root: &str) -> Result<Vec<u64>, JournalError> {
        let Some(index) = self.store.epochs.iter().position(|epoch| epoch.chained_root == chained_root) else {
            return Ok(Vec::new());
        };
        let mut completed = Vec::new();
        for position in 0..=index {
            let epoch_id = self.store.epochs[position].id;
            self.store.epochs[position].acked = true;
            if self.store.epochs[position].has_data() || self.data_path(epoch_id).exists() {
                self.store.epochs[position].blocks = None;
                self.remove_data(epoch_id)?;
                completed.push(epoch_id as u64);
            }
        }
        Ok(completed)
    }

    /// State first, deletion second. Only [`DurableAckReceiver`] should call this, after the tag and the
    /// sequence verified: the persisted sequence is what makes a replay stale after a restart. Returns the
    /// number of epochs whose data was dropped.
    pub fn ack(&mut self, chained_root: &str, seq: i64) -> Result<usize, JournalError> {
        if !self.store.epochs.iter().any(|epoch| epoch.chained_root == chained_root) {
            return Ok(0);
        }
        let state = durable::tagged(json!({"last_seq": seq, "acked_through": chained_root}));
        atomic_write(&self.acks_path(), &durable::canon2_bytes(&state)?)?;
        self.last_seq = seq;
        self.acked_through = Some(chained_root.to_string());
        Ok(self.apply_ack_to_files(chained_root)?.len())
    }

    // ------------------------------------------------------------------ queries, delegated
    pub fn chain(&self) -> Vec<String> {
        self.store.chain()
    }

    pub fn verify_chain(&self) -> bool {
        self.store.verify_chain()
    }

    pub fn gaps(&self) -> Vec<usize> {
        self.store.gaps()
    }

    pub fn retransmittable(&self) -> Vec<usize> {
        self.store.retransmittable()
    }

    /// The readings still recoverable: epoch id to its blocks.
    pub fn retained(&self) -> Vec<(usize, Vec<String>)> {
        self.store.epochs.iter().filter_map(|epoch| epoch.blocks.as_ref().map(|blocks| (epoch.id, blocks.clone()))).collect()
    }
}

/// The edge side of the acknowledgment channel over a journal: verify, persist, then delete.
pub struct DurableAckReceiver<'journal> {
    pub journal: &'journal mut EpochJournal,
    pub secret: Vec<u8>,
}

impl<'journal> DurableAckReceiver<'journal> {
    pub fn new(journal: &'journal mut EpochJournal, secret: &[u8]) -> Self {
        DurableAckReceiver { journal, secret: secret.to_vec() }
    }

    /// A forged tag deletes nothing, and neither does a sequence that does not advance past the persisted
    /// one, before or after a restart. A sequence with no canon/2 form is refused with an error.
    pub fn on_ack(&mut self, root: &str, seq: i64, tag: &str) -> Result<AckResponse, JournalError> {
        if !ackchannel::verify_ack(&self.secret, root, seq, tag)? {
            return Ok(AckResponse { accepted: false, reason: "bad-tag".to_string(), dropped: 0 });
        }
        if seq <= self.journal.last_seq {
            return Ok(AckResponse { accepted: false, reason: "stale-seq".to_string(), dropped: 0 });
        }
        let dropped = self.journal.ack(root, seq)?;
        Ok(AckResponse { accepted: true, reason: "ok".to_string(), dropped })
    }
}
