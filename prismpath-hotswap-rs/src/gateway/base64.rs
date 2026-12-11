// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The two base64 spellings the gateway reads, each only in its canonical form: the same bytes always spell the same
//! text, so a value that decodes and does not encode back to itself is refused. Python's readers check this by
//! encoding again, and this reads the same way. No crate: the gateway's use is a few lines.

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode_with(alphabet: &[u8; 64], data: &[u8], padded: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let value = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for position in 0..=chunk.len() {
            out.push(char::from(alphabet[((value >> (18 - 6 * position)) & 63) as usize]));
        }
        if padded {
            for _ in chunk.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

/// The standard base64 of `data`, with padding.
pub fn encode_standard(data: &[u8]) -> String {
    encode_with(STANDARD, data, true)
}

/// The URL safe base64 of `data`, without padding.
pub fn encode_url(data: &[u8]) -> String {
    encode_with(URL_SAFE, data, false)
}

fn decode_with(alphabet: &[u8; 64], text: &str, padded: bool) -> Option<Vec<u8>> {
    let body = if padded {
        let digits = text.trim_end_matches('=');
        if !text.len().is_multiple_of(4) || text.len() - digits.len() > 2 {
            return None;
        }
        digits
    } else {
        text
    };
    if body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let (mut accumulator, mut bits) = (0u32, 0u32);
    for byte in body.bytes() {
        let value = alphabet.iter().position(|candidate| *candidate == byte)? as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    let canonical = encode_with(alphabet, &out, padded);
    (canonical == text).then_some(out)
}

/// The bytes of canonical standard base64 with padding, or None.
pub fn decode_standard(text: &str) -> Option<Vec<u8>> {
    decode_with(STANDARD, text, true)
}

/// The bytes of canonical URL safe base64 without padding, or None.
pub fn decode_url(text: &str) -> Option<Vec<u8>> {
    decode_with(URL_SAFE, text, false)
}

/// The bytes of standard base64 as Python's `b64decode` reads it without validation: the characters of the alphabet
/// and padding, the bits past the last whole byte dropped without a check. The agent signature header is read this
/// way, so a signature spelled with other trailing bits is the same signature.
pub fn decode_standard_loose(text: &str) -> Option<Vec<u8>> {
    let digits = text.trim_end_matches('=');
    if digits.len() % 4 == 1 {
        return None;
    }
    let (mut accumulator, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for byte in digits.bytes() {
        let value = STANDARD.iter().position(|candidate| *candidate == byte)? as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_spelling_round_trips_and_refuses_what_is_not_canonical() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"\xfb\xff\xfe"] {
            assert_eq!(decode_standard(&encode_standard(data)).as_deref(), Some(data));
            assert_eq!(decode_url(&encode_url(data)).as_deref(), Some(data));
        }
        assert_eq!(decode_standard("YQ=="), Some(b"a".to_vec()));
        assert_eq!(decode_standard("YR=="), None, "bits past the last byte");
        assert_eq!(decode_standard("YQ="), None);
        assert_eq!(decode_url("YQ=="), None);
        assert_eq!(decode_url("YQ\n"), None);
        assert_eq!(decode_url("Y"), None);
        assert_eq!(decode_url("-_8"), Some(vec![0xfb, 0xff]));
    }
}
