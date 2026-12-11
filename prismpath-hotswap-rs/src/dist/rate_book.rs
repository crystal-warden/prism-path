// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The durable rate counts of floor overrides and the open escalations an operator may answer, the one rate book
//! both floors of this crate use (`prismpath/distribution/floor_book.py` in Rust). The host kind counts overrides
//! of its table floor in it, and the agent kind counts overrides and records escalations of its core floor.
//!
//! One format name carries one shape (`prismpath.dist-rates/1`): `rules`, `answers` and `open`, written to both
//! copies beside the install record (IS10, AF8). Python writes and reads the same shape, so each runtime reads
//! the other's book to the same counts.
//!
//! A book no copy of which reads is a lost book, and a lost book starts every window spent (SI11 item 4, AF8), as
//! in the C core and in Python. A PEP writes the first book when its action floor is applied (`begin`), so a book
//! that is missing later was lost and is not new.

use super::install::Rate;
use crate::host_io::{atomic_write_private_bytes, HostError};
use prismpath_rs::canon2;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The format name of the rate book, with the shape named above.
pub const RATES_FORMAT: &str = "prismpath.dist-rates/1";
/// The open escalations a book keeps, the oldest dropped beyond it (OP3).
const MAX_OPEN: usize = 8;

fn int_pair(value: &Value) -> Option<[i64; 2]> {
    let items = value.as_array().filter(|items| items.len() == 2)?;
    Some([items[0].as_i64()?, items[1].as_i64()?])
}

/// The rate counts of one PEP and the open escalations, kept beside its install record in both copies (IS10, AF8).
/// `rules` maps a floor rule to [window start, overrides counted in it], `answers` is [window start, operator
/// allows counted in it] and `open` the open escalations, oldest first.
#[derive(Debug, Clone)]
pub struct Book {
    paths: [String; 2],
    rules: BTreeMap<String, [i64; 2]>,
    answers: [i64; 2],
    open: Vec<Map<String, Value>>,
    /// No copy reads, so every window starts spent (SI11, AF8).
    lost: bool,
}

impl Book {
    /// The book from the first copy that reads, else a lost one. A copy that is not canonical, names another format
    /// or lacks a member of the shape does not read.
    pub fn load(paths: [String; 2]) -> Book {
        for path in &paths {
            let Ok(raw) = std::fs::read(path) else { continue };
            let Ok(Value::Object(doc)) = canon2::read(&raw).map(|doc| doc.to_json()) else { continue };
            if doc.get("format").and_then(Value::as_str) != Some(RATES_FORMAT) {
                continue;
            }
            let rules: Option<BTreeMap<String, [i64; 2]>> = doc
                .get("rules")
                .and_then(Value::as_object)
                .and_then(|members| members.iter().map(|(key, value)| int_pair(value).map(|pair| (key.clone(), pair))).collect());
            let answers = doc.get("answers").and_then(int_pair);
            let open: Option<Vec<Map<String, Value>>> =
                doc.get("open").and_then(Value::as_array).and_then(|items| items.iter().map(|item| item.as_object().cloned()).collect());
            if let (Some(rules), Some(answers), Some(open)) = (rules, answers, open) {
                return Book { paths, rules, answers, open, lost: false };
            }
        }
        Book { paths, rules: BTreeMap::new(), answers: [0, 0], open: Vec::new(), lost: true }
    }

    /// SI11: the first book of a PEP, written when its action floor is applied and no copy is there, so a book no
    /// copy of which reads later is one that was lost and starts spent.
    pub fn begin(paths: [String; 2]) -> Result<(), HostError> {
        Book::begin_if(true, paths)
    }

    /// `begin` when `floor_held`, and nothing otherwise, so a caller that applies any set can say whether it was a floor.
    pub fn begin_if(floor_held: bool, paths: [String; 2]) -> Result<(), HostError> {
        if !floor_held || paths.iter().any(|path| std::path::Path::new(path).exists()) {
            return Ok(());
        }
        Book { paths, rules: BTreeMap::new(), answers: [0, 0], open: Vec::new(), lost: false }.save()
    }

    pub fn save(&self) -> Result<(), HostError> {
        let doc = json!({"encoding": "canon/2", "format": RATES_FORMAT, "answers": self.answers, "open": self.open, "rules": self.rules});
        let raw = canon2::write_json(&doc).map_err(|failure| HostError::Canonical(format!("rate counts: {}", failure.rule())))?;
        for path in &self.paths {
            atomic_write_private_bytes(path, &raw)?;
        }
        Ok(())
    }

    /// A fixed window of the PEP's own time: a new one starts once `window` seconds passed since the start. A time
    /// before the start, a clock set back, keeps the window and its count, so it never grants a fresh allowance.
    fn window(slot: [i64; 2], rate: Rate, now: i64) -> [i64; 2] {
        let [start, count] = slot;
        if count == 0 || now >= start + rate.window { [now, 0] } else { [start, count] }
    }

    /// AF8: count one override of `rule` under `rate` in memory, and answer (window start, count after it), or None
    /// when the rate is spent. A lost book starts each window spent at `now` (SI11). `save` makes it durable, which
    /// the floor does after its receipt is.
    pub fn count(&mut self, rule: &str, rate: Rate, now: i64) -> Option<(i64, i64)> {
        if self.lost && !self.rules.contains_key(rule) {
            self.rules.insert(rule.to_string(), [now, rate.allows]);
        }
        let [start, count] = Book::window(self.rules.get(rule).copied().unwrap_or([0, 0]), rate, now);
        if count >= rate.allows {
            return None;
        }
        self.rules.insert(rule.to_string(), [start, count + 1]);
        Some((start, count + 1))
    }

    /// AF8: count one override of `rule` under `rate`, durably, and answer (window start, count after it), or None
    /// when the rate is spent and nothing was counted.
    pub fn spend(&mut self, rule: &str, rate: Rate, now: i64) -> Result<Option<(i64, i64)>, HostError> {
        let counted = self.count(rule, rate, now);
        if counted.is_some() {
            self.save()?;
        }
        Ok(counted)
    }

    /// Record an open floor escalation, dropping the oldest beyond the bound.
    pub fn escalated(&mut self, receipt_sha256: &str, policy_sha256: &str, now: i64, rule: Option<&str>) -> Result<(), HostError> {
        let mut entry = Map::new();
        entry.insert("answered".to_string(), json!(false));
        entry.insert("at".to_string(), json!(now));
        entry.insert("policy_sha256".to_string(), json!(policy_sha256));
        entry.insert("receipt".to_string(), json!(receipt_sha256));
        if let Some(rule) = rule {
            entry.insert("rule".to_string(), json!(rule));
        }
        let unanswered: Vec<Map<String, Value>> = self.open.iter().filter(|one| one.get("answered") != Some(&json!(true))).cloned().collect();
        let keep = unanswered.len().saturating_sub(MAX_OPEN - 1);
        self.open = unanswered[keep..].to_vec();
        self.open.push(entry);
        self.save()
    }

    /// The window start and count of `rule`, for a reader that checks what a book holds.
    pub fn counted(&self, rule: &str) -> Option<(i64, i64)> {
        self.rules.get(rule).map(|[start, count]| (*start, *count))
    }

    /// The window start and count of the operator allows, and how many escalations are open.
    pub fn answers_and_open(&self) -> ((i64, i64), usize) {
        ((self.answers[0], self.answers[1]), self.open.len())
    }

    /// Whether no copy read when this book was loaded.
    pub fn is_lost(&self) -> bool {
        self.lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(name: &str) -> ([String; 2], std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("pp-book-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ([dir.join("a/rates.json").display().to_string(), dir.join("b/rates.json").display().to_string()], dir)
    }

    #[test]
    fn a_clock_set_back_keeps_the_rate_window_and_its_count() {
        // AF8: a time before the window's start, a clock set back, grants no fresh allowance
        let (paths, dir) = paths("clock");
        Book::begin(paths.clone()).unwrap();
        let mut book = Book::load(paths);
        let rate = Rate { allows: 1, window: 60 };
        let now = 1_800_003_600;
        assert_eq!(book.spend("r", rate, now).unwrap(), Some((now, 1)));
        assert_eq!(book.spend("r", rate, now - 100).unwrap(), None, "the window and its count stay");
        assert_eq!(book.spend("r", rate, now + 60).unwrap(), Some((now + 60, 1)), "the next window allows again");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_book_no_copy_of_which_reads_starts_every_window_spent() {
        // SI11 item 4: removed or damaged copies give back no allow
        let (paths, dir) = paths("lost");
        Book::begin(paths.clone()).unwrap();
        let rate = Rate { allows: 2, window: 60 };
        assert_eq!(Book::load(paths.clone()).spend("r", rate, 1_000).unwrap(), Some((1_000, 1)), "a new book allows");
        for path in &paths {
            std::fs::remove_file(path).unwrap();
        }
        let mut lost = Book::load(paths.clone());
        assert!(lost.is_lost());
        assert_eq!(lost.spend("r", rate, 1_001).unwrap(), None, "a removed book starts spent");
        std::fs::write(&paths[0], b"not a book").unwrap();
        std::fs::write(&paths[1], b"{}").unwrap();
        assert!(Book::load(paths.clone()).is_lost());
        assert_eq!(Book::load(paths).spend("r", rate, 1_002).unwrap(), None, "a damaged book starts spent");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn begin_writes_nothing_when_a_copy_is_there() {
        let (paths, dir) = paths("begin");
        std::fs::create_dir_all(dir.join("a")).unwrap();
        std::fs::write(&paths[0], b"damaged").unwrap();
        Book::begin(paths.clone()).unwrap();
        assert!(!std::path::Path::new(&paths[1]).exists(), "a copy that is there means the book was not lost by begin");
        let _ = std::fs::remove_dir_all(dir);
    }
}
