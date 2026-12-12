// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A read only reader of the SQLite file format, just large enough for the Context Cloud index.
//!
//! The Python adapter opens the index with `sqlite3`. The Rust crate has no SQLite library, and adding one would put
//! a C library into a hook that is meant to stay small, so this reads the file itself: the header, the table b-trees
//! (leaf and interior pages, with overflow chains) and the write ahead log. It reads a table by scanning it, which is
//! all the adapter asks of the index (two small tables and the declared columns of three). It refuses what it does not
//! read, an encoding other than UTF-8 or a table kept without a rowid, so the adapter reads the index as unreadable and
//! never as empty.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::rc::Rc;

const MAGIC: &[u8; 16] = b"SQLite format 3\0";
const HEADER_SIZE: usize = 100;
const LEAF_TABLE_PAGE: u8 = 0x0d;
const INTERIOR_TABLE_PAGE: u8 = 0x05;
const WAL_HEADER_SIZE: usize = 32;
const WAL_FRAME_HEADER_SIZE: usize = 24;
const WAL_MAGIC_LITTLE: u32 = 0x377f_0682;
const WAL_MAGIC_BIG: u32 = 0x377f_0683;
const DEEPEST_TREE: usize = 64;

/// Why the file could not be read, named by the exception `sqlite3` would raise, since the adapter's reasons say it.
#[derive(Debug)]
pub enum Error {
    /// The file is not a database, or one of its pages does not hold together (`sqlite3.DatabaseError`).
    NotADatabase,
    /// The file or a table is not there, or cannot be opened (`sqlite3.OperationalError`).
    Unavailable,
}

impl Error {
    pub fn python_name(&self) -> &'static str {
        match self {
            Error::NotADatabase => "DatabaseError",
            Error::Unavailable => "OperationalError",
        }
    }
}

/// One value of a row.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// A column the table declares, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    /// `INTEGER PRIMARY KEY`, which a row stores as its rowid.
    pub is_rowid: bool,
}

/// A database file, with its write ahead log applied when one holds committed frames.
pub struct Database {
    file: File,
    page_size: usize,
    usable: usize,
    version: u32,
    /// The file has no bytes, which SQLite reads as a database with no tables.
    empty: bool,
    log: Option<Log>,
    pages: RefCell<HashMap<u32, Rc<Vec<u8>>>>,
}

struct Log {
    file: File,
    /// The offset of the latest committed frame that holds each page.
    frames: HashMap<u32, u64>,
}

fn big_endian_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn big_endian_u16(bytes: &[u8]) -> usize {
    u16::from_be_bytes([bytes[0], bytes[1]]) as usize
}

fn unavailable(error: std::io::Error) -> Error {
    let _ = error;
    Error::Unavailable
}

impl Database {
    /// Open the file read only. A file of no bytes is a database with no tables, as SQLite reads it.
    pub fn open(path: &Path) -> Result<Database, Error> {
        let file = File::open(path).map_err(unavailable)?;
        let mut header = [0u8; HEADER_SIZE];
        let read = file.read_at(&mut header, 0).map_err(unavailable)?;
        if read == 0 {
            return Ok(Database { file, page_size: 4096, usable: 4096, version: 0, empty: true, log: None, pages: RefCell::new(HashMap::new()) });
        }
        if read < HEADER_SIZE || &header[..16] != MAGIC {
            return Err(Error::NotADatabase);
        }
        let raw_size = big_endian_u16(&header[16..18]);
        let page_size = if raw_size == 1 { 65536 } else { raw_size };
        if !page_size.is_power_of_two() || page_size < 512 {
            return Err(Error::NotADatabase);
        }
        let usable = page_size - header[20] as usize;
        let mut database = Database { file, page_size, usable, version: big_endian_u32(&header[60..64]), empty: false, log: None, pages: RefCell::new(HashMap::new()) };
        database.log = Log::read(path, page_size);
        // the log may hold a newer first page, which is where the version and the text encoding are kept
        let first = database.page(1)?;
        database.version = big_endian_u32(first.get(60..64).ok_or(Error::NotADatabase)?);
        // an encoding of 0 is a database nothing was written to yet, which SQLite reads as UTF-8
        if !matches!(big_endian_u32(first.get(56..60).ok_or(Error::NotADatabase)?), 0 | 1) {
            return Err(Error::NotADatabase);
        }
        Ok(database)
    }

    /// `PRAGMA user_version`.
    pub fn user_version(&self) -> u32 {
        self.version
    }

    fn page(&self, number: u32) -> Result<Rc<Vec<u8>>, Error> {
        if number == 0 {
            return Err(Error::NotADatabase);
        }
        if let Some(found) = self.pages.borrow().get(&number) {
            return Ok(found.clone());
        }
        let mut bytes = vec![0u8; self.page_size];
        let logged = self.log.as_ref().and_then(|log| log.frames.get(&number).map(|offset| (&log.file, *offset)));
        let (source, offset) = match logged {
            Some((file, frame)) => (file, frame + WAL_FRAME_HEADER_SIZE as u64),
            None => (&self.file, (number as u64 - 1) * self.page_size as u64),
        };
        let mut done = 0;
        while done < bytes.len() {
            let count = source.read_at(&mut bytes[done..], offset + done as u64).map_err(unavailable)?;
            if count == 0 {
                return Err(Error::NotADatabase);
            }
            done += count;
        }
        let page = Rc::new(bytes);
        self.pages.borrow_mut().insert(number, page.clone());
        Ok(page)
    }

    /// The declared columns of a table, as `PRAGMA table_info` lists them. Empty when there is no such table.
    pub fn columns(&self, table: &str) -> Result<Vec<Column>, Error> {
        Ok(self.schema_row(table)?.map(|(_, sql)| declared_columns(&sql)).unwrap_or_default())
    }

    /// The root page and the declaration of a table, or `None` when the database has none by that name.
    fn schema_row(&self, table: &str) -> Result<Option<(u32, String)>, Error> {
        if self.empty {
            return Ok(None);
        }
        let mut found = None;
        self.scan_tree(1, &mut |_, values| {
            let is_table = values.first().and_then(Value::text) == Some("table");
            let named = values.get(1).and_then(Value::text).is_some_and(|name| name.eq_ignore_ascii_case(table));
            if is_table && named {
                if let (Some(Value::Integer(root)), Some(Value::Text(sql))) = (values.get(3), values.get(4)) {
                    found = Some((*root as u32, sql.clone()));
                    return false;
                }
            }
            true
        })?;
        Ok(found)
    }

    /// Every row of a table in rowid order, the selected columns of each (a column the table lacks is an error, as it is for
    /// `SELECT`). `visit` returns false to stop.
    pub fn scan(&self, table: &str, wanted: &[&str], mut visit: impl FnMut(&[Value]) -> bool) -> Result<(), Error> {
        let Some((root, sql)) = self.schema_row(table)? else { return Err(Error::Unavailable) };
        if root == 0 || sql.to_ascii_uppercase().contains("WITHOUT ROWID") {
            return Err(Error::NotADatabase);
        }
        let columns = declared_columns(&sql);
        let mut positions = Vec::new();
        for name in wanted {
            positions.push(columns.iter().position(|column| column.name == *name).ok_or(Error::Unavailable)?);
        }
        self.scan_tree(root, &mut |rowid, values| {
            let picked: Vec<Value> = positions
                .iter()
                .map(|at| match (columns[*at].is_rowid, values.get(*at)) {
                    (true, _) => Value::Integer(rowid),
                    (false, Some(value)) => value.clone(),
                    (false, None) => Value::Null,
                })
                .collect();
            visit(&picked)
        })
    }

    fn scan_tree(&self, root: u32, visit: &mut dyn FnMut(i64, &[Value]) -> bool) -> Result<(), Error> {
        let mut stack: Vec<(u32, usize)> = vec![(root, 0)];
        let mut seen = 0usize;
        while let Some((number, depth)) = stack.pop() {
            seen += 1;
            if depth > DEEPEST_TREE || seen > 1 << 24 {
                return Err(Error::NotADatabase);
            }
            let page = self.page(number)?;
            let base = if number == 1 { HEADER_SIZE } else { 0 };
            let kind = *page.get(base).ok_or(Error::NotADatabase)?;
            let cells = big_endian_u16(page.get(base + 3..base + 5).ok_or(Error::NotADatabase)?);
            match kind {
                INTERIOR_TABLE_PAGE => {
                    let right = big_endian_u32(page.get(base + 8..base + 12).ok_or(Error::NotADatabase)?);
                    let mut children = Vec::new();
                    for cell in 0..cells {
                        let pointer = big_endian_u16(page.get(base + 12 + cell * 2..base + 14 + cell * 2).ok_or(Error::NotADatabase)?);
                        children.push(big_endian_u32(page.get(pointer..pointer + 4).ok_or(Error::NotADatabase)?));
                    }
                    children.push(right);
                    for child in children.into_iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
                LEAF_TABLE_PAGE => {
                    for cell in 0..cells {
                        let pointer = big_endian_u16(page.get(base + 8 + cell * 2..base + 10 + cell * 2).ok_or(Error::NotADatabase)?);
                        let (rowid, values) = self.leaf_cell(&page, pointer)?;
                        if !visit(rowid, &values) {
                            return Ok(());
                        }
                    }
                }
                _ => return Err(Error::NotADatabase),
            }
        }
        Ok(())
    }

    fn leaf_cell(&self, page: &[u8], start: usize) -> Result<(i64, Vec<Value>), Error> {
        let mut at = start;
        let size = varint(page, &mut at)? as usize;
        let rowid = varint(page, &mut at)? as i64;
        let maximum_local = self.usable - 35;
        let payload = if size <= maximum_local {
            page.get(at..at + size).ok_or(Error::NotADatabase)?.to_vec()
        } else {
            let minimum_local = (self.usable - 12) * 32 / 255 - 23;
            let spill = minimum_local + (size - minimum_local) % (self.usable - 4);
            let local = if spill <= maximum_local { spill } else { minimum_local };
            let mut bytes = page.get(at..at + local).ok_or(Error::NotADatabase)?.to_vec();
            let mut next = big_endian_u32(page.get(at + local..at + local + 4).ok_or(Error::NotADatabase)?);
            let mut hops = 0usize;
            while bytes.len() < size {
                hops += 1;
                if next == 0 || hops > size {
                    return Err(Error::NotADatabase);
                }
                let overflow = self.page(next)?;
                next = big_endian_u32(&overflow[..4]);
                let take = (size - bytes.len()).min(self.usable - 4);
                bytes.extend_from_slice(overflow.get(4..4 + take).ok_or(Error::NotADatabase)?);
            }
            bytes
        };
        Ok((rowid, record(&payload)?))
    }
}

fn varint(bytes: &[u8], at: &mut usize) -> Result<u64, Error> {
    let mut value: u64 = 0;
    for position in 0..9 {
        let byte = *bytes.get(*at).ok_or(Error::NotADatabase)?;
        *at += 1;
        if position == 8 {
            return Ok((value << 8) | byte as u64);
        }
        value = (value << 7) | (byte & 0x7f) as u64;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::NotADatabase)
}

fn record(payload: &[u8]) -> Result<Vec<Value>, Error> {
    let mut at = 0;
    let header_size = varint(payload, &mut at)? as usize;
    let mut types = Vec::new();
    while at < header_size {
        types.push(varint(payload, &mut at)?);
    }
    let mut cursor = header_size;
    let mut values = Vec::new();
    for serial in types {
        let width = match serial {
            0 | 8 | 9 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return Err(Error::NotADatabase),
            other => ((other - 12) / 2) as usize,
        };
        let bytes = payload.get(cursor..cursor + width).ok_or(Error::NotADatabase)?;
        cursor += width;
        values.push(match serial {
            0 => Value::Null,
            8 => Value::Integer(0),
            9 => Value::Integer(1),
            1..=6 => {
                let mut value: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
                for byte in bytes {
                    value = (value << 8) | *byte as i64;
                }
                Value::Integer(value)
            }
            7 => Value::Real(f64::from_bits(u64::from_be_bytes(bytes.try_into().map_err(|_| Error::NotADatabase)?))),
            other if other % 2 == 0 => Value::Blob(bytes.to_vec()),
            _ => Value::Text(String::from_utf8(bytes.to_vec()).map_err(|_| Error::NotADatabase)?),
        });
    }
    Ok(values)
}

// ------------------------------------------------------------------------------------------------ the declaration

/// The columns of a `CREATE TABLE` text, in order: the first word of each top level item that is not a table constraint.
fn declared_columns(sql: &str) -> Vec<Column> {
    let items = top_level_items(sql);
    let mut columns = Vec::new();
    for item in items {
        let words: Vec<String> = item.split_whitespace().map(str::to_string).collect();
        let Some(first) = words.first() else { continue };
        let upper = first.to_ascii_uppercase();
        if ["PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT"].contains(&upper.as_str()) {
            continue;
        }
        let name = first.trim_matches(|ch| ch == '"' || ch == '`' || ch == '[' || ch == ']' || ch == '\'').to_string();
        let upper_words: Vec<String> = words.iter().map(|word| word.to_ascii_uppercase()).collect();
        let is_rowid = upper_words.get(1).is_some_and(|word| word == "INTEGER") && upper_words.windows(2).any(|pair| pair[0] == "PRIMARY" && pair[1].starts_with("KEY"));
        columns.push(Column { name, is_rowid });
    }
    columns
}

/// The comma separated items inside the outer parentheses, with comments taken out and quoted text and nested
/// parentheses left whole.
fn top_level_items(sql: &str) -> Vec<String> {
    let text: Vec<char> = sql.chars().collect();
    let mut items = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut at = 0;
    while at < text.len() {
        let ch = text[at];
        match ch {
            '-' if text.get(at + 1) == Some(&'-') => {
                while at < text.len() && text[at] != '\n' {
                    at += 1;
                }
                continue;
            }
            '/' if text.get(at + 1) == Some(&'*') => {
                at += 2;
                while at + 1 < text.len() && !(text[at] == '*' && text[at + 1] == '/') {
                    at += 1;
                }
                at += 2;
                continue;
            }
            '\'' | '"' | '`' | '[' => {
                let close = if ch == '[' { ']' } else { ch };
                current.push(ch);
                at += 1;
                while at < text.len() && text[at] != close {
                    current.push(text[at]);
                    at += 1;
                }
                if at < text.len() {
                    current.push(text[at]);
                }
            }
            '(' => {
                depth += 1;
                if depth > 1 {
                    current.push(ch);
                }
            }
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if !current.trim().is_empty() {
                        items.push(std::mem::take(&mut current));
                    }
                    return items;
                }
                current.push(ch);
            }
            ',' if depth == 1 => items.push(std::mem::take(&mut current)),
            _ if depth >= 1 => current.push(ch),
            _ => {}
        }
        at += 1;
    }
    items
}

// ------------------------------------------------------------------------------------------------ the log

impl Log {
    /// The committed frames of `path-wal`, or `None` when there is no log or it holds none.
    fn read(path: &Path, page_size: usize) -> Option<Log> {
        let mut name = path.as_os_str().to_os_string();
        name.push("-wal");
        let mut file = File::open(&name).ok()?;
        let mut header = [0u8; WAL_HEADER_SIZE];
        file.read_exact(&mut header).ok()?;
        let magic = big_endian_u32(&header[0..4]);
        if (magic != WAL_MAGIC_LITTLE && magic != WAL_MAGIC_BIG) || big_endian_u32(&header[8..12]) as usize != page_size {
            return None;
        }
        let big = magic == WAL_MAGIC_BIG;
        let (first, second) = checksum(&header[..24], 0, 0, big);
        if first != big_endian_u32(&header[24..28]) || second != big_endian_u32(&header[28..32]) {
            return None;
        }
        let salt = (big_endian_u32(&header[16..20]), big_endian_u32(&header[20..24]));
        let mut frames: HashMap<u32, u64> = HashMap::new();
        let mut pending: Vec<(u32, u64)> = Vec::new();
        let (mut running_first, mut running_second) = (first, second);
        let mut offset = WAL_HEADER_SIZE as u64;
        let mut frame = vec![0u8; WAL_FRAME_HEADER_SIZE + page_size];
        let mut committed = false;
        while file.read_exact(&mut frame).is_ok() {
            if (big_endian_u32(&frame[8..12]), big_endian_u32(&frame[12..16])) != salt {
                break;
            }
            let (next_first, next_second) = checksum(&frame[..8], running_first, running_second, big);
            let (next_first, next_second) = checksum(&frame[WAL_FRAME_HEADER_SIZE..], next_first, next_second, big);
            if next_first != big_endian_u32(&frame[16..20]) || next_second != big_endian_u32(&frame[20..24]) {
                break;
            }
            (running_first, running_second) = (next_first, next_second);
            pending.push((big_endian_u32(&frame[0..4]), offset));
            if big_endian_u32(&frame[4..8]) != 0 {
                for (number, at) in pending.drain(..) {
                    frames.insert(number, at);
                }
                committed = true;
            }
            offset += (WAL_FRAME_HEADER_SIZE + page_size) as u64;
        }
        committed.then_some(Log { file, frames })
    }
}

/// The checksum SQLite keeps over the log: pairs of 32 bit words, in the byte order the log's magic names.
fn checksum(bytes: &[u8], mut first: u32, mut second: u32, big: bool) -> (u32, u32) {
    let word = |chunk: &[u8]| if big { u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) } else { u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) };
    for pair in bytes.as_chunks::<8>().0 {
        first = first.wrapping_add(word(&pair[..4])).wrapping_add(second);
        second = second.wrapping_add(word(&pair[4..])).wrapping_add(first);
    }
    (first, second)
}
