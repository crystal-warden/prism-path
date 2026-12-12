// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The folding the guard applies before it matches, the same as `normalize` in `prismpath/safety/guard.py`.
//!
//! The order is fixed: invisible characters out, NFKC, accents out, confusables folded, unambiguous leetspeak folded,
//! single character runs collapsed, then casefold. The tables below are the authority's copy; the hash of them is
//! part of the policy identity (`normalization_hash`), so a table that drifts from the Python one changes the hash and
//! fails `conformance/guard.json`.

use sha2::{Digest, Sha256};

use crate::unicode;

/// `NORMALIZATION_VERSION` in guard.py.
pub const NORMALIZATION_VERSION: u32 = 1;

/// Characters that are invisible but split a match. Sorted by code point, as the hash reads them.
pub(crate) const INVISIBLE: [char; 6] = ['\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}'];

/// Visually confusable non Latin characters and their Latin lookalike, in the order guard.py lists them.
pub(crate) const CONFUSABLES: [(char, char); 32] = [
    ('\u{430}', 'a'),
    ('\u{432}', 'b'),
    ('\u{441}', 'c'),
    ('\u{435}', 'e'),
    ('\u{4bb}', 'h'),
    ('\u{456}', 'i'),
    ('\u{458}', 'j'),
    ('\u{43a}', 'k'),
    ('\u{43c}', 'm'),
    ('\u{43d}', 'h'),
    ('\u{43e}', 'o'),
    ('\u{440}', 'p'),
    ('\u{455}', 's'),
    ('\u{442}', 't'),
    ('\u{443}', 'y'),
    ('\u{445}', 'x'),
    ('\u{433}', 'r'),
    ('\u{501}', 'd'),
    ('\u{3bd}', 'v'),
    ('\u{461}', 'w'),
    ('\u{3b1}', 'a'),
    ('\u{3b2}', 'b'),
    ('\u{3b5}', 'e'),
    ('\u{3b9}', 'i'),
    ('\u{3ba}', 'k'),
    ('\u{3bf}', 'o'),
    ('\u{3c1}', 'p'),
    ('\u{3c4}', 't'),
    ('\u{3c5}', 'u'),
    ('\u{3c7}', 'x'),
    ('\u{3f2}', 'c'),
    ('\u{475}', 'v'),
];

/// The leetspeak substitutions that read one way only. A one is deliberately absent, since it reads as l and as i.
pub(crate) const LEET_UNAMBIGUOUS: [(char, char); 7] =
    [('4', 'a'), ('3', 'e'), ('5', 's'), ('0', 'o'), ('7', 't'), ('@', 'a'), ('$', 's')];

/// The pattern text of `_SPACED_RUN_RE`, which is hashed. The collapse itself is `collapse_spaced_runs` below.
const SPACED_RUN_PATTERN: &str = "\\b(?:\\w[ .\\-_]){2,}\\w\\b";

fn is_separator(character: char) -> bool {
    matches!(character, ' ' | '.' | '-' | '_')
}

fn is_boundary(chars: &[char], position: usize) -> bool {
    let before = position > 0 && unicode::is_word(chars[position - 1]);
    let after = chars.get(position).is_some_and(|&character| unicode::is_word(character));
    before != after
}

/// The end of the match `\b(?:\w[ .\-_]){2,}\w\b` makes at `start`, or None. Each repetition is one word character
/// and one separator, so the only choice a backtracking matcher has is how many repetitions to give back.
fn spaced_run_end(chars: &[char], start: usize) -> Option<usize> {
    if !is_boundary(chars, start) {
        return None;
    }
    let mut pairs = 0usize;
    let mut cursor = start;
    while cursor + 1 < chars.len() && unicode::is_word(chars[cursor]) && is_separator(chars[cursor + 1]) {
        pairs += 1;
        cursor += 2;
    }
    (2..=pairs).rev().find_map(|count| {
        let last = start + 2 * count;
        let word_ends_here = chars.get(last).is_some_and(|&character| unicode::is_word(character))
            && chars.get(last + 1).is_none_or(|&character| !unicode::is_word(character));
        word_ends_here.then_some(last + 1)
    })
}

/// Collapse runs of single characters separated by one space, dot, hyphen or underscore ("k i l l", "k.i.l.l").
pub(crate) fn collapse_spaced_runs(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while cursor < chars.len() {
        match spaced_run_end(&chars, cursor) {
            Some(end) => {
                out.extend(chars[cursor..end].iter().filter(|&&character| !is_separator(character)));
                cursor = end;
            }
            None => {
                out.push(chars[cursor]);
                cursor += 1;
            }
        }
    }
    out
}

fn fold_confusables(text: &str) -> String {
    text.chars().map(|character| CONFUSABLES.iter().find(|(from, _)| *from == character).map_or(character, |(_, to)| *to)).collect()
}

fn fold_leet(text: &str) -> String {
    text.chars().map(|character| LEET_UNAMBIGUOUS.iter().find(|(from, _)| *from == character).map_or(character, |(_, to)| *to)).collect()
}

/// Fold a string toward its canonical form. Order is fixed; see the module note.
pub fn normalize(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let visible: String = text.chars().filter(|character| !INVISIBLE.contains(character)).collect();
    let compatible = unicode::nfkc(&visible);
    let plain = unicode::strip_accents(&compatible);
    let folded = fold_leet(&fold_confusables(&plain));
    unicode::casefold(&collapse_spaced_runs(&folded))
}

/// A JSON string as `json.dumps(..., ensure_ascii=False)` writes it: only the quote, the backslash and the
/// control characters are escaped.
fn json_string(text: &str) -> String {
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
            control if (control as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn json_table(pairs: &[(char, char)]) -> String {
    let mut sorted: Vec<&(char, char)> = pairs.iter().collect();
    sorted.sort_by_key(|(from, _)| *from);
    let members: Vec<String> =
        sorted.iter().map(|(from, to)| format!("{}: {}", json_string(&from.to_string()), json_string(&to.to_string()))).collect();
    format!("{{{}}}", members.join(", "))
}

/// Hash of the folding behaviour, mixed into `policy_hash`. It hashes the tables, so reformatting does not change
/// the identity of an attested verdict and changing what folding does does.
pub fn normalization_hash() -> String {
    let mut hasher = Sha256::new();
    hasher.update(NORMALIZATION_VERSION.to_string().as_bytes());
    let invisible: Vec<String> = INVISIBLE.iter().map(|character| json_string(&character.to_string())).collect();
    hasher.update(format!("[{}]", invisible.join(", ")).as_bytes());
    hasher.update(json_table(&CONFUSABLES).as_bytes());
    hasher.update(json_table(&LEET_UNAMBIGUOUS).as_bytes());
    hasher.update(SPACED_RUN_PATTERN.as_bytes());
    hex::encode(hasher.finalize())
}
