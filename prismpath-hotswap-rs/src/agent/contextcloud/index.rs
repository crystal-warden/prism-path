// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the adapter reads from the Context Cloud index, a SQLite file: which files it holds with the version of each,
//! which functions and methods each defines, and whether its schema is one this reader knows
//! (`prismpath/information/indexstatement.py` for the schema, `ContextCloudZones._index_rows` and `_read_index_tables`).
//!
//! The index is read through [`super::sqlite`], not through the `contextcloud` program, since the program has no
//! command that lists the tables. Nothing here writes.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use prismpath_rs::reading::posix;

use super::sqlite::{Database, Error, Value};

/// The schema versions this reader has been checked against (`indexstatement.KNOWN_SCHEMA_VERSIONS`). A version
/// that is not here reads `unknown`.
const KNOWN_SCHEMA_VERSIONS: [u32; 1] = [9];
const UNSTAMPED_VERSION: u32 = 0;
/// The tables the adapter reads, with the columns it reads (`indexstatement.REQUIRED_TABLES`).
const REQUIRED_TABLES: [(&str, &[&str]); 3] = [
    ("files", &["file", "module", "sha256", "tier"]),
    ("symbols", &["file", "symbol", "symbol_kind", "tier"]),
    ("edges", &["kind", "subject", "name", "target", "tier"]),
];

fn nanoseconds(seconds: i64, fraction: i64) -> i128 {
    seconds as i128 * 1_000_000_000 + fraction as i128
}

/// `_index_signature`: the size and modification time of the index and of its log, or `-` for one that cannot be examined.
pub fn signature(index: &str) -> String {
    ["", "-wal"]
        .iter()
        .map(|suffix| match std::fs::metadata(format!("{index}{suffix}")) {
            Ok(status) => format!("{}:{}", status.len(), nanoseconds(status.mtime(), status.mtime_nsec())),
            Err(_) => "-".to_string(),
        })
        .collect::<Vec<_>>()
        .join("|")
}

/// `_index_time`: when the index was last written, the later modification time of the index and its log.
pub fn written_at(index: &str) -> i128 {
    ["", "-wal"].iter().filter_map(|suffix| std::fs::metadata(format!("{index}{suffix}")).ok()).map(|status| nanoseconds(status.mtime(), status.mtime_nsec())).max().unwrap_or(0)
}

/// `schema_problem`: why the index's schema cannot be read, or the empty text when it can.
pub fn schema_problem(index: &str) -> String {
    let database = match Database::open(Path::new(index)) {
        Ok(database) => database,
        Err(error) => return format!("the index cannot be read ({})", error.python_name()),
    };
    let version = database.user_version();
    if version != UNSTAMPED_VERSION && !KNOWN_SCHEMA_VERSIONS.contains(&version) {
        let known: Vec<String> = KNOWN_SCHEMA_VERSIONS.iter().map(u32::to_string).collect();
        return format!("the index is stamped with schema version {version}, and this PrismPath knows only {}", known.join(", "));
    }
    for (table, wanted) in REQUIRED_TABLES {
        let have: BTreeSet<String> = match database.columns(table) {
            Ok(columns) => columns.into_iter().map(|column| column.name).collect(),
            Err(error) => return format!("the index cannot be read ({})", error.python_name()),
        };
        if have.is_empty() {
            return format!("the index has no table {table}");
        }
        let lacking: BTreeSet<&str> = wanted.iter().copied().filter(|name| !have.contains(*name)).collect();
        if !lacking.is_empty() {
            return format!("the table {table} of the index lacks the columns {}", lacking.into_iter().collect::<Vec<_>>().join(", "));
        }
    }
    String::new()
}

/// `_index_rows`: the module and sha256 the index holds for a file, and the functions and methods it defines, sorted and
/// without repeats. `None` for a file the index does not hold or an index that cannot be read.
pub fn file_rows(index: &str, rel: &str) -> Option<(String, String, Vec<String>)> {
    let database = Database::open(Path::new(index)).ok()?;
    let mut row = None;
    database
        .scan("files", &["file", "tier", "module", "sha256"], |values| {
            if values[0].text() == Some(rel) && values[1].text() == Some("saved") {
                row = Some((values[2].clone(), values[3].clone()));
                return false;
            }
            true
        })
        .ok()?;
    let (module, sha256) = match row? {
        (Value::Text(module), Value::Text(sha256)) => (module, sha256),
        _ => return None,
    };
    let mut names = BTreeSet::new();
    database
        .scan("symbols", &["file", "tier", "symbol", "symbol_kind"], |values| {
            if values[0].text() == Some(rel) && values[1].text() == Some("saved") && matches!(values[3].text(), Some("function" | "method")) {
                if let Some(name) = values[2].text() {
                    names.insert(name.to_string());
                }
            }
            true
        })
        .ok()?;
    Some((module, sha256, names.into_iter().collect()))
}

/// `name` is a protected name, or lies inside a protected module or class (`_covered`).
pub fn covered(name: &str, protected: &[String]) -> bool {
    protected.iter().any(|one| name == one || (name.starts_with(one.as_str()) && name[one.len()..].starts_with('.')))
}

/// The protected names that cover `name` (`_covering`).
pub fn covering(name: &str, protected: &[String]) -> BTreeSet<String> {
    protected.iter().filter(|one| name == one.as_str() || (name.starts_with(one.as_str()) && name[one.len()..].starts_with('.'))).cloned().collect()
}

/// `_inside`: the normalized relative paths of `files` that stay below the project.
fn inside(files: impl Iterator<Item = String>) -> BTreeSet<String> {
    let mut kept = BTreeSet::new();
    for file in files {
        if file.is_empty() || file.starts_with('/') {
            continue;
        }
        let normal = String::from_utf8_lossy(&posix::normpath(file.as_bytes())).to_string();
        if normal != "." && normal != ".." && !normal.starts_with("../") {
            kept.insert(normal);
        }
    }
    kept
}

/// The files that define protected code, and every file the index holds, each below the project (`_read_index_tables`).
pub fn tables(index: &str, protected: &[String]) -> Result<(BTreeSet<String>, BTreeSet<String>), Error> {
    let database = Database::open(Path::new(index))?;
    let mut modules: Vec<(String, String)> = Vec::new();
    database.scan("files", &["file", "module", "tier"], |values| {
        if values[2].text() == Some("saved") {
            if let (Some(file), Some(module)) = (values[0].text(), values[1].text()) {
                modules.push((file.to_string(), module.to_string()));
            }
        }
        true
    })?;
    let mut covered_files: Vec<String> = modules.iter().filter(|(_, module)| covered(module, protected)).map(|(file, _)| file.clone()).collect();
    database.scan("symbols", &["file", "symbol", "tier", "symbol_kind"], |values| {
        if values[2].text() == Some("saved") && matches!(values[3].text(), Some("function" | "method")) {
            if let (Some(file), Some(name)) = (values[0].text(), values[1].text()) {
                if covered(name, protected) {
                    covered_files.push(file.to_string());
                }
            }
        }
        true
    })?;
    Ok((inside(covered_files.into_iter()), inside(modules.into_iter().map(|(file, _)| file))))
}
