// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python's Unicode behaviour: the normalization forms, `str.casefold`, the canonical combining class, and the
//! character classes and case mappings a Python `re` pattern reads. The guard and the classifier's name fold both
//! stand on it, so there is one implementation of NFC and of the case fold in the crate.
//! Rust's standard library has no normalization and a different casefold, so every answer here comes from
//! the tables `prismpath/portable/gen_unicode_rs.py` takes from the Python reference.

use crate::unicode_tables as tables;

fn in_ranges(ranges: &[(u32, u32)], character: char) -> bool {
    let code = character as u32;
    let index = ranges.partition_point(|&(_, last)| last < code);
    index < ranges.len() && ranges[index].0 <= code
}

fn lookup_pair(table: &[(u32, u32)], character: char) -> Option<u32> {
    table.binary_search_by_key(&(character as u32), |&(key, _)| key).ok().map(|index| table[index].1)
}

fn lookup_text(table: &'static [(u32, &'static str)], character: char) -> Option<&'static str> {
    table.binary_search_by_key(&(character as u32), |&(key, _)| key).ok().map(|index| table[index].1)
}

/// A mapping the tables hold in two parts: the characters that map to one character, and the ones that map to text.
fn map_character(single: &[(u32, u32)], multiple: &'static [(u32, &'static str)], character: char, out: &mut Vec<char>) -> bool {
    if let Some(mapped) = lookup_pair(single, character).and_then(char::from_u32) {
        out.push(mapped);
        return true;
    }
    match lookup_text(multiple, character) {
        Some(text) => {
            out.extend(text.chars());
            true
        }
        None => false,
    }
}

/// What `\w` matches in a Python `str` pattern: `str.isalnum` or an underscore.
pub fn is_word(character: char) -> bool {
    if character.is_ascii() {
        return character.is_ascii_alphanumeric() || character == '_';
    }
    in_ranges(tables::WORD, character)
}

/// What `\s` matches, which is `str.isspace`. It is also the set `str.strip` and `str.split` use.
pub fn is_space(character: char) -> bool {
    if character.is_ascii() {
        return matches!(character, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | '\u{1c}'..='\u{20}');
    }
    in_ranges(tables::SPACE, character)
}

/// What `\d` matches, which is `str.isdecimal`.
pub fn is_decimal(character: char) -> bool {
    if character.is_ascii() {
        return character.is_ascii_digit();
    }
    in_ranges(tables::DECIMAL, character)
}

/// The simple lower case mapping `re` compares with when it ignores case.
pub fn simple_lower(character: char) -> char {
    if character.is_ascii() {
        return character.to_ascii_lowercase();
    }
    lookup_pair(tables::SIMPLE_LOWER, character).and_then(char::from_u32).unwrap_or(character)
}

/// The single character upper case mapping, or the character itself when it has none.
pub fn simple_upper(character: char) -> char {
    if character.is_ascii() {
        return character.to_ascii_uppercase();
    }
    lookup_pair(tables::SIMPLE_UPPER, character).and_then(char::from_u32).unwrap_or(character)
}

/// The characters whose simple lower case mapping is `lowered`, apart from `lowered` itself.
fn lower_preimages(lowered: char) -> impl Iterator<Item = char> {
    static INVERSE: std::sync::OnceLock<Vec<(u32, u32)>> = std::sync::OnceLock::new();
    let inverse = INVERSE.get_or_init(|| {
        let mut pairs: Vec<(u32, u32)> = tables::SIMPLE_LOWER.iter().map(|&(original, lower)| (lower, original)).collect();
        pairs.sort_unstable();
        pairs
    });
    let first = inverse.partition_point(|&(lower, _)| lower < lowered as u32);
    inverse[first..].iter().take_while(move |&&(lower, _)| lower == lowered as u32).filter_map(|&(_, original)| char::from_u32(original))
}

fn extra_case_row(lowered: char) -> Option<&'static [u32]> {
    tables::EXTRA_CASES.iter().copied().find(|row| row.contains(&(lowered as u32)))
}

/// Whether a character class that holds the range `low` to `high` matches `character` when `re` ignores case.
/// `re` lowers every character of the range into a table and adds the extra equivalences of each, so the character
/// matches when its lowered form, or a form equal to it, is the lowered form of something in the range. A range past
/// the Basic Multilingual Plane is tested by the lowered and the upper cased character instead, and both are allowed.
pub fn range_holds_ignoring_case(low: char, high: char, character: char) -> bool {
    let lowered = simple_lower(character);
    let in_range = |candidate: char| (low..=high).contains(&candidate);
    let reaches = |target: char| in_range(target) || lower_preimages(target).any(in_range);
    if reaches(lowered) || in_range(simple_upper(lowered)) {
        return true;
    }
    extra_case_row(lowered).is_some_and(|row| row.iter().filter_map(|&member| char::from_u32(member)).any(reaches))
}

/// Whether two characters match when `re` ignores case: equal after the simple lower mapping, or listed
/// together in the extra equivalences (dotless i with i, long s with s, and the rest).
pub fn equal_ignoring_case(left: char, right: char) -> bool {
    let (left, right) = (simple_lower(left), simple_lower(right));
    if left == right {
        return true;
    }
    if left.is_ascii() && right.is_ascii() {
        return false;
    }
    let (left, right) = (left as u32, right as u32);
    tables::EXTRA_CASES.iter().any(|row| row.contains(&left) && row.contains(&right))
}

/// The canonical combining class, which is zero for a starter. This is `unicodedata.combining`.
pub fn combining_class(character: char) -> u8 {
    let code = character as u32;
    if code < 0x300 {
        return 0;
    }
    let index = tables::COMBINING_CLASS.partition_point(|&(_, last, _)| last < code);
    match tables::COMBINING_CLASS.get(index) {
        Some(&(first, _, class)) if first <= code => class,
        _ => 0,
    }
}

const HANGUL_FIRST: u32 = 0xAC00;
const HANGUL_LAST: u32 = 0xD7A3;
const LEAD_BASE: u32 = 0x1100;
const VOWEL_BASE: u32 = 0x1161;
const TRAIL_BASE: u32 = 0x11A7;
const VOWEL_COUNT: u32 = 21;
const TRAIL_COUNT: u32 = 28;
const LEAD_COUNT: u32 = 19;

fn push_decomposition(character: char, compatible: bool, out: &mut Vec<char>) {
    let code = character as u32;
    if (HANGUL_FIRST..=HANGUL_LAST).contains(&code) {
        let offset = code - HANGUL_FIRST;
        out.push(char::from_u32(LEAD_BASE + offset / (VOWEL_COUNT * TRAIL_COUNT)).unwrap_or(character));
        out.push(char::from_u32(VOWEL_BASE + (offset % (VOWEL_COUNT * TRAIL_COUNT)) / TRAIL_COUNT).unwrap_or(character));
        let trail = offset % TRAIL_COUNT;
        if trail != 0 {
            out.push(char::from_u32(TRAIL_BASE + trail).unwrap_or(character));
        }
        return;
    }
    if character.is_ascii() {
        out.push(character);
        return;
    }
    let mapped = compatible && map_character(tables::COMPATIBILITY_DECOMPOSITION_SINGLE, tables::COMPATIBILITY_DECOMPOSITION_TEXT, character, out);
    if !mapped && !map_character(tables::CANONICAL_DECOMPOSITION_SINGLE, tables::CANONICAL_DECOMPOSITION_TEXT, character, out) {
        out.push(character);
    }
}

fn decompose(text: &str, compatible: bool) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    for character in text.chars() {
        push_decomposition(character, compatible, &mut out);
    }
    out
}

/// Canonical ordering: each run of characters with a non zero class is stably sorted by class.
fn order_marks(chars: &mut [char]) {
    let mut start = 0;
    while start < chars.len() {
        if combining_class(chars[start]) == 0 {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < chars.len() && combining_class(chars[end]) != 0 {
            end += 1;
        }
        chars[start..end].sort_by_key(|&mark| combining_class(mark));
        start = end;
    }
}

fn compose_pair(first: char, second: char) -> Option<char> {
    let (first_code, second_code) = (first as u32, second as u32);
    if (LEAD_BASE..LEAD_BASE + LEAD_COUNT).contains(&first_code) && (VOWEL_BASE..VOWEL_BASE + VOWEL_COUNT).contains(&second_code) {
        let syllable = HANGUL_FIRST + ((first_code - LEAD_BASE) * VOWEL_COUNT + (second_code - VOWEL_BASE)) * TRAIL_COUNT;
        return char::from_u32(syllable);
    }
    if (HANGUL_FIRST..=HANGUL_LAST).contains(&first_code)
        && (first_code - HANGUL_FIRST).is_multiple_of(TRAIL_COUNT)
        && (TRAIL_BASE + 1..TRAIL_BASE + TRAIL_COUNT).contains(&second_code)
    {
        return char::from_u32(first_code + (second_code - TRAIL_BASE));
    }
    tables::COMPOSITIONS
        .binary_search_by_key(&(first_code, second_code), |&(left, right, _)| (left, right))
        .ok()
        .and_then(|index| char::from_u32(tables::COMPOSITIONS[index].2))
}

/// Canonical composition of text already decomposed and ordered.
fn compose(chars: &[char]) -> String {
    let mut result: Vec<char> = Vec::with_capacity(chars.len());
    let Some(&first) = chars.first() else { return String::new() };
    result.push(first);
    let mut starter_position = 0usize;
    let mut starter = first;
    // A string that opens with a mark has no starter to compose onto, so the first class is pushed out of reach.
    let mut last_class: u32 = if combining_class(first) == 0 { 0 } else { 256 };
    for &character in &chars[1..] {
        let class = combining_class(character) as u32;
        if let Some(composite) = compose_pair(starter, character).filter(|_| last_class < class || last_class == 0) {
            result[starter_position] = composite;
            starter = composite;
            continue;
        }
        if class == 0 {
            starter_position = result.len();
            starter = character;
        }
        last_class = class;
        result.push(character);
    }
    result.into_iter().collect()
}

/// NFC, which `unicodedata.normalize("NFC", text)` returns.
pub fn nfc(text: &str) -> String {
    let mut chars = decompose(text, false);
    order_marks(&mut chars);
    compose(&chars)
}

/// NFKC, which `unicodedata.normalize("NFKC", text)` returns.
pub fn nfkc(text: &str) -> String {
    let mut chars = decompose(text, true);
    order_marks(&mut chars);
    compose(&chars)
}

/// The text with every combining mark removed: NFD, drop each character with a combining class, then NFC.
pub fn strip_accents(text: &str) -> String {
    let mut chars = decompose(text, false);
    order_marks(&mut chars);
    let kept: Vec<char> = chars.into_iter().filter(|&character| combining_class(character) == 0).collect();
    compose(&kept)
}

/// `str.casefold`.
pub fn casefold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_ascii() {
            out.push(character.to_ascii_lowercase());
        } else {
            let mut folded = Vec::new();
            if map_character(tables::CASEFOLD_SINGLE, tables::CASEFOLD_TEXT, character, &mut folded) {
                out.extend(folded);
            } else {
                out.push(character);
            }
        }
    }
    out
}

/// `str.isprintable` for one character: what `repr` writes as itself and not as an escape.
fn is_printable(character: char) -> bool {
    if character.is_ascii() {
        return (' '..='~').contains(&character);
    }
    !in_ranges(tables::NOT_PRINTABLE, character)
}

/// `repr(text)` for a Python `str`.
pub fn py_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other if other == quote => {
                out.push('\\');
                out.push(other);
            }
            other if is_printable(other) => out.push(other),
            other => {
                let code = other as u32;
                if code <= 0xff {
                    out.push_str(&format!("\\x{code:02x}"));
                } else if code <= 0xffff {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\U{code:08x}"));
                }
            }
        }
    }
    out.push(quote);
    out
}
