// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python's string behaviour, written out by hand where the classifier depends on it.
//!
//! The classifier reads strings with `str.split()`, `str.isspace()`, `os.path.basename`, `os.path.join` and two
//! regular expressions. Rust's standard library and regex crate differ from each of them at the edges (Python treats
//! the four information separator controls as white space, `os.path.dirname` keeps a leading double slash), so each
//! behaviour the reading relies on is written here against Python's definition and held by the cross language corpus.

/// `str.isspace()`: Python counts U+001C to U+001F as white space, which Rust's `char::is_whitespace` does not.
pub fn is_space(character: char) -> bool {
    matches!(
        character,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '\u{1c}'..='\u{1f}' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}'
            | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// `str.split()` with no argument: the runs of characters between white space.
pub fn split_whitespace(text: &str) -> Vec<&str> {
    text.split(is_space).filter(|piece| !piece.is_empty()).collect()
}

/// The number of Unicode scalar values, which is what Python's `len` counts.
pub fn char_length(text: &str) -> usize {
    text.chars().count()
}

/// `os.path.basename`: everything after the last slash.
pub fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(at) => &path[at + 1..],
        None => path,
    }
}

/// `os.path.dirname`: everything up to the last slash, without trailing slashes unless it is all slashes.
pub fn dirname(path: &str) -> &str {
    let head = match path.rfind('/') {
        Some(at) => &path[..at + 1],
        None => return "",
    };
    if head.chars().all(|character| character == '/') {
        head
    } else {
        head.trim_end_matches('/')
    }
}

/// `os.path.join(first, second)` for two parts.
pub fn join(first: &str, second: &str) -> String {
    if second.starts_with('/') {
        second.to_string()
    } else if first.is_empty() || first.ends_with('/') {
        format!("{first}{second}")
    } else {
        format!("{first}/{second}")
    }
}

/// True for the ASCII letters, digits and underscore, the word characters of an ASCII `\b` and of `[A-Za-z0-9_]`.
pub fn is_ascii_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// The runs of ASCII word characters, which is what `re.split(r"[^A-Za-z0-9_]", text)` leaves once empty pieces go.
pub fn ascii_words(text: &str) -> Vec<&str> {
    text.split(|character: char| !is_ascii_word(character)).filter(|piece| !piece.is_empty()).collect()
}

/// `re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://").search(text) is not None`. The scheme's set excludes `:`, so the run
/// before a `://` is exactly the maximal suffix of set characters, and the pattern matches when that run holds a letter
/// anywhere (the match may start at any letter of it).
pub fn contains_url(text: &str) -> bool {
    let mut search_from = 0;
    while let Some(offset) = text[search_from..].find("://") {
        let at = search_from + offset;
        let run = text[..at].chars().rev().take_while(|character| character.is_ascii_alphanumeric() || matches!(character, '+' | '.' | '-'));
        if run.into_iter().any(|character| character.is_ascii_alphabetic()) {
            return true;
        }
        search_from = at + 1;
    }
    false
}

/// `re.compile(r"\b(pkill|killall)\b", re.ASCII).search(text) is not None`.
pub fn contains_kill_word(text: &str) -> bool {
    for word in ["pkill", "killall"] {
        let mut search_from = 0;
        while let Some(offset) = text[search_from..].find(word) {
            let start = search_from + offset;
            let end = start + word.len();
            let before_ok = text[..start].chars().next_back().map_or(true, |character| !is_ascii_word(character));
            let after_ok = text[end..].chars().next().map_or(true, |character| !is_ascii_word(character));
            if before_ok && after_ok {
                return true;
            }
            search_from = start + 1;
        }
    }
    false
}

/// True when `text` is empty or holds only ASCII digits, the test `set(text) <= set("0123456789")` is, with the empty
/// string allowed as `set()` is a subset of anything.
pub fn all_ascii_digits(text: &str) -> bool {
    text.chars().all(|character| character.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_white_space_includes_the_separator_controls() {
        assert!(is_space('\u{1c}'));
        assert!(!'\u{1c}'.is_whitespace());
        assert_eq!(split_whitespace("a\u{1d}b c"), vec!["a", "b", "c"]);
    }

    #[test]
    fn dirname_and_basename_follow_posixpath() {
        assert_eq!(dirname("/usr/bin//x"), "/usr/bin");
        assert_eq!(dirname("//x"), "//");
        assert_eq!(dirname("x"), "");
        assert_eq!(basename("/usr/bin/"), "");
        assert_eq!(join("a/", "b"), "a/b");
        assert_eq!(join("", "b"), "b");
        assert_eq!(join("a", "/b"), "/b");
    }

    #[test]
    fn the_url_pattern_needs_a_letter_in_the_scheme_run() {
        assert!(contains_url("see http://x"));
        assert!(contains_url("1a://x"));
        assert!(!contains_url("1://x"));
        assert!(!contains_url("://x"));
        assert!(contains_url("a1+.-://b"));
    }

    #[test]
    fn the_kill_word_needs_ascii_boundaries() {
        assert!(contains_kill_word("a pkill b"));
        assert!(!contains_kill_word("pkillx"));
        assert!(contains_kill_word("\u{e9}pkill"));
        assert!(!contains_kill_word("xpkill"));
    }
}
