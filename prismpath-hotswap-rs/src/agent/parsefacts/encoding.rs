// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two facts about a text that decide whether a tree can be trusted to say what the interpreter would run
//! (`parsefacts.declared_encoding`, `utf8_declared` and `too_big`).
//!
//! Python honours a coding line when it imports a file from bytes and a parse of a `str` does not, so a text that
//! declares anything but plain utf-8 (`# coding: utf-7` hides code in a comment) cannot be read from its tree.

use super::tables::{MAX_CHARS, MAX_LINES};

/// `too_big` of one text.
pub fn is_too_big(text: &str) -> bool {
    text.chars().count() > MAX_CHARS || text.matches('\n').count() > MAX_LINES
}

/// `too_big(*texts)`.
pub fn too_big(texts: &[&str]) -> bool {
    texts.iter().any(|text| is_too_big(text))
}

/// The letters a coding name is made of in `cookie_re`, which is compiled with `re.ASCII`: `[-\w.]`.
fn is_name_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

/// The name `cookie_re` finds in one line: `^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)`. The lazy dot tries each
/// `coding` of the line in turn, so a `coding:` with no name after it does not end the search.
fn cookie_name(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let start = bytes.iter().position(|byte| !matches!(byte, b' ' | b'\t' | 0x0c)).unwrap_or(bytes.len());
    if bytes.get(start) != Some(&b'#') {
        return None;
    }
    // `.` does not match a line feed, so the text a name may follow ends at the first one
    let end = bytes[start..].iter().position(|byte| *byte == b'\n').map_or(bytes.len(), |at| start + at);
    let mut from = start + 1;
    while let Some(found) = line[from..end].find("coding") {
        let after = from + found + "coding".len();
        if matches!(bytes.get(after), Some(b':' | b'=')) {
            let mut at = after + 1;
            while matches!(bytes.get(at), Some(b' ' | b'\t')) {
                at += 1;
            }
            let name_end = (at..end).find(|index| !is_name_character(bytes[*index])).unwrap_or(end);
            if name_end > at {
                return Some(&line[at..name_end]);
            }
        }
        from += found + 1;
    }
    None
}

/// `blank_re`: `^[ \t\f]*(?:[#\r\n]|$)`, a line that holds nothing or a comment, so the coding line may be the next one.
fn is_blank_or_comment(line: &str) -> bool {
    let bytes = line.as_bytes();
    let start = bytes.iter().position(|byte| !matches!(byte, b' ' | b'\t' | 0x0c)).unwrap_or(bytes.len());
    start == bytes.len() || matches!(bytes[start], b'#' | b'\r' | b'\n')
}

/// Whether a coding name reads as plain utf-8 once `_get_normal_name` has had it. A name that normalizes to anything
/// else, or that no codec has, is not plain utf-8 either way.
fn names_utf8(name: &str) -> bool {
    let shortened: String = name.chars().take(12).collect::<String>().to_ascii_lowercase().replace('_', "-");
    shortened == "utf-8" || shortened.starts_with("utf-8-")
}

/// `declared_encoding(text) == "utf-8"`: no byte order mark, and the first line, or the second when the first holds
/// nothing or a comment, names no encoding but utf-8.
pub fn utf8_declared(text: &str) -> bool {
    if text.starts_with('\u{feff}') {
        return false;
    }
    let mut lines = text.split_inclusive('\n');
    let Some(first) = lines.next() else { return true };
    if let Some(name) = cookie_name(first) {
        return names_utf8(name);
    }
    if !is_blank_or_comment(first) {
        return true;
    }
    match lines.next().and_then(cookie_name) {
        Some(name) => names_utf8(name),
        None => true,
    }
}

/// `utf8_declared(*texts)`.
pub fn all_utf8_declared(texts: &[&str]) -> bool {
    texts.iter().all(|text| utf8_declared(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_coding_line_that_names_anything_but_utf8_is_not_plain() {
        assert!(utf8_declared("x = 1\n"));
        assert!(utf8_declared("# coding: utf-8\nx = 1\n"));
        assert!(utf8_declared("#!/usr/bin/python\n# -*- coding: UTF_8 -*-\n"));
        assert!(!utf8_declared("# coding: utf-7\nx = 1\n"));
        assert!(!utf8_declared("\u{feff}x = 1\n"));
        assert!(utf8_declared("\n\n# coding: latin-1\n"), "only the first two lines are read");
        assert!(!utf8_declared("# coding: !\n# coding= latin-1\n"));
        assert!(utf8_declared("x = 1\n# coding: latin-1\n"));
    }
}
