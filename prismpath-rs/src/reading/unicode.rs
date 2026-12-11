// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The fold the classifier compares names by: `unicodedata.normalize("NFC", text).casefold()`.
//!
//! A file name on the disk is bytes, and Python reads it as a string with `surrogateescape`, so a byte that is not
//! UTF-8 becomes a lone surrogate that no normalisation or folding changes. Names here are code point lists that can
//! hold those surrogates, and a folded name is returned as WTF-8 bytes (a surrogate written as three bytes), so that
//! comparing and prefix testing the bytes is comparing and prefix testing Python's strings. The tables are generated
//! from Python's `unicodedata` (`prismpath/portable/gen_unicode_rs.py`). Hangul is computed here, as the standard does.

use super::unicode_tables::{COMBINING_CLASSES, COMPOSITIONS, DECOMPOSITIONS, FOLDINGS};

const HANGUL_SYLLABLE_BASE: u32 = 0xAC00;
const HANGUL_LEAD_BASE: u32 = 0x1100;
const HANGUL_VOWEL_BASE: u32 = 0x1161;
const HANGUL_TRAIL_BASE: u32 = 0x11A7;
const HANGUL_LEAD_COUNT: u32 = 19;
const HANGUL_VOWEL_COUNT: u32 = 21;
const HANGUL_TRAIL_COUNT: u32 = 28;
const HANGUL_VOWEL_TRAIL_COUNT: u32 = HANGUL_VOWEL_COUNT * HANGUL_TRAIL_COUNT;
const HANGUL_SYLLABLE_COUNT: u32 = HANGUL_LEAD_COUNT * HANGUL_VOWEL_TRAIL_COUNT;
const FIRST_ESCAPE: u32 = 0xDC80;

/// The code points of `bytes` read as Python reads a file name: UTF-8, with each undecodable byte a lone surrogate.
pub fn decode_escaped(bytes: &[u8]) -> Vec<u32> {
    let mut scalars = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                scalars.extend(text.chars().map(u32::from));
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                let text = std::str::from_utf8(&rest[..valid]).unwrap_or("");
                scalars.extend(text.chars().map(u32::from));
                let bad = error.error_len().unwrap_or(rest.len() - valid);
                scalars.extend(rest[valid..valid + bad].iter().map(|byte| FIRST_ESCAPE - 0x80 + u32::from(*byte)));
                rest = &rest[valid + bad..];
            }
        }
    }
    scalars
}

/// The bytes of code points written as WTF-8, a lone surrogate as the three bytes UTF-8 would give it.
pub fn encode_wtf8(scalars: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(scalars.len());
    for scalar in scalars {
        let scalar = *scalar;
        if scalar < 0x80 {
            bytes.push(scalar as u8);
        } else if scalar < 0x800 {
            bytes.extend([0xC0 | (scalar >> 6) as u8, 0x80 | (scalar & 0x3F) as u8]);
        } else if scalar < 0x10000 {
            bytes.extend([0xE0 | (scalar >> 12) as u8, 0x80 | ((scalar >> 6) & 0x3F) as u8, 0x80 | (scalar & 0x3F) as u8]);
        } else {
            bytes.extend([
                0xF0 | (scalar >> 18) as u8,
                0x80 | ((scalar >> 12) & 0x3F) as u8,
                0x80 | ((scalar >> 6) & 0x3F) as u8,
                0x80 | (scalar & 0x3F) as u8,
            ]);
        }
    }
    bytes
}

/// `name` as the bytes Python's string of it would sort and compare by (WTF-8 of the escaped decoding).
pub fn sort_key(name: &[u8]) -> Vec<u8> {
    encode_wtf8(&decode_escaped(name))
}

fn combining_class(scalar: u32) -> u8 {
    match COMBINING_CLASSES.binary_search_by_key(&scalar, |entry| entry.0) {
        Ok(at) => COMBINING_CLASSES[at].1,
        Err(_) => 0,
    }
}

fn decompose_into(scalar: u32, out: &mut Vec<u32>) {
    if (HANGUL_SYLLABLE_BASE..HANGUL_SYLLABLE_BASE + HANGUL_SYLLABLE_COUNT).contains(&scalar) {
        let index = scalar - HANGUL_SYLLABLE_BASE;
        out.push(HANGUL_LEAD_BASE + index / HANGUL_VOWEL_TRAIL_COUNT);
        out.push(HANGUL_VOWEL_BASE + (index % HANGUL_VOWEL_TRAIL_COUNT) / HANGUL_TRAIL_COUNT);
        let trail = index % HANGUL_TRAIL_COUNT;
        if trail != 0 {
            out.push(HANGUL_TRAIL_BASE + trail);
        }
        return;
    }
    match DECOMPOSITIONS.binary_search_by_key(&scalar, |entry| entry.0) {
        Ok(at) => {
            let parts = DECOMPOSITIONS[at].1;
            decompose_into(parts[0], out);
            if parts[1] != 0 {
                decompose_into(parts[1], out);
            }
        }
        Err(_) => out.push(scalar),
    }
}

/// Put each run of marks in order of combining class, keeping the order of marks of one class.
fn reorder(scalars: &mut [u32]) {
    let mut start = 0;
    while start < scalars.len() {
        if combining_class(scalars[start]) == 0 {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < scalars.len() && combining_class(scalars[end]) != 0 {
            end += 1;
        }
        scalars[start..end].sort_by_key(|scalar| combining_class(*scalar));
        start = end;
    }
}

fn compose_pair(first: u32, second: u32) -> Option<u32> {
    if (HANGUL_LEAD_BASE..HANGUL_LEAD_BASE + HANGUL_LEAD_COUNT).contains(&first)
        && (HANGUL_VOWEL_BASE..HANGUL_VOWEL_BASE + HANGUL_VOWEL_COUNT).contains(&second)
    {
        let lead = first - HANGUL_LEAD_BASE;
        let vowel = second - HANGUL_VOWEL_BASE;
        return Some(HANGUL_SYLLABLE_BASE + (lead * HANGUL_VOWEL_COUNT + vowel) * HANGUL_TRAIL_COUNT);
    }
    let is_open_syllable = (HANGUL_SYLLABLE_BASE..HANGUL_SYLLABLE_BASE + HANGUL_SYLLABLE_COUNT).contains(&first)
        && (first - HANGUL_SYLLABLE_BASE).is_multiple_of(HANGUL_TRAIL_COUNT);
    if is_open_syllable && (HANGUL_TRAIL_BASE + 1..HANGUL_TRAIL_BASE + HANGUL_TRAIL_COUNT).contains(&second) {
        return Some(first + (second - HANGUL_TRAIL_BASE));
    }
    COMPOSITIONS
        .binary_search_by(|entry| (entry.0, entry.1).cmp(&(first, second)))
        .ok()
        .map(|at| COMPOSITIONS[at].2)
}

/// The canonical composition of points already decomposed and ordered.
fn compose(scalars: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(scalars.len());
    let mut starter_at: Option<usize> = None;
    let mut last_class: i32 = 0;
    for scalar in scalars {
        let scalar = *scalar;
        let class = i32::from(combining_class(scalar));
        if let Some(at) = starter_at {
            if last_class < class || last_class == 0 {
                if let Some(composite) = compose_pair(out[at], scalar) {
                    out[at] = composite;
                    continue;
                }
            }
        }
        if class == 0 {
            starter_at = Some(out.len());
        }
        last_class = class;
        out.push(scalar);
    }
    out
}

/// `unicodedata.normalize("NFC", ...)` of code points.
pub fn nfc(scalars: &[u32]) -> Vec<u32> {
    let mut decomposed = Vec::with_capacity(scalars.len());
    for scalar in scalars {
        decompose_into(*scalar, &mut decomposed);
    }
    reorder(&mut decomposed);
    compose(&decomposed)
}

/// `str.casefold()` of code points: the full case folding, one point at a time.
pub fn casefold(scalars: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(scalars.len());
    for scalar in scalars {
        match FOLDINGS.binary_search_by_key(scalar, |entry| entry.0) {
            Ok(at) => out.extend(FOLDINGS[at].1.iter().copied().filter(|part| *part != 0)),
            Err(_) => out.push(*scalar),
        }
    }
    out
}

/// The classifier's `fold(path)`: NFC then casefold, as WTF-8 bytes. A path whose bytes are not UTF-8 keeps each bad
/// byte as the lone surrogate Python gives it.
pub fn fold(path: &[u8]) -> Vec<u8> {
    encode_wtf8(&casefold(&nfc(&decode_escaped(path))))
}
