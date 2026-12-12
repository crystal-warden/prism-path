// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The fold the classifier compares names by: `unicodedata.normalize("NFC", text).casefold()`.
//!
//! A file name on the disk is bytes, and Python reads it as a string with `surrogateescape`, so a byte that is not
//! UTF-8 becomes a lone surrogate that no normalisation or folding changes. Names here are code point lists that can
//! hold those surrogates, and a folded name is returned as WTF-8 bytes (a surrogate written as three bytes), so that
//! comparing and prefix testing the bytes is comparing and prefix testing Python's strings. The normalization and the
//! fold are the crate's own (`crate::unicode`), which takes a Rust string, so this module cuts a name at each
//! surrogate, folds the text between, and puts the surrogates back. A lone surrogate is a starter that composes with
//! nothing, so the cut changes no answer.

use crate::unicode::{casefold, nfc};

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

/// NFC then casefold of code points, a lone surrogate left as it is.
fn fold_scalars(scalars: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(scalars.len());
    let mut text = String::new();
    let finish_text = |text: &mut String, out: &mut Vec<u32>| {
        out.extend(casefold(&nfc(text)).chars().map(u32::from));
        text.clear();
    };
    for scalar in scalars {
        match char::from_u32(*scalar) {
            Some(character) => text.push(character),
            None => {
                finish_text(&mut text, &mut out);
                out.push(*scalar);
            }
        }
    }
    finish_text(&mut text, &mut out);
    out
}

/// The classifier's `fold(path)`: NFC then casefold, as WTF-8 bytes. A path whose bytes are not UTF-8 keeps each bad
/// byte as the lone surrogate Python gives it.
pub fn fold(path: &[u8]) -> Vec<u8> {
    encode_wtf8(&fold_scalars(&decode_escaped(path)))
}
