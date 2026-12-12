// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Whether an edit leaves the source text of a file exactly as it was (`identical_source` of the Python adapter).
//!
//! The one way an edit reads `none` is that the old and the new bytes decode, as Python decodes source, to the same
//! text. Python reads the encoding the way `tokenize.detect_encoding` does: a UTF-8 byte order mark, then a coding
//! cookie in a comment on one of the first two lines. Anything but UTF-8, a name Python has no codec for, a cookie line
//! the edit changes and bytes that do not decode are not compared, and each says why.

const UTF8_NAMES: [&str; 7] = ["utf-8", "utf_8", "utf8", "u8", "utf", "cp65001", "utf-8-sig"];
/// Codec names Python knows besides UTF-8. A cookie that names one of them reads `encoding_not_utf8`, any other name
/// reads `encoding_unreadable`. Either way the answer is `unknown`, so a name missing here costs only the word.
const OTHER_CODECS: [&str; 44] = [
    "ascii", "us-ascii", "latin-1", "latin1", "l1", "iso-8859-1", "iso-8859-2", "iso-8859-5", "iso-8859-7", "iso-8859-9", "iso-8859-15", "cp437", "cp850", "cp852", "cp866", "cp1250", "cp1251", "cp1252",
    "cp1253", "cp1254", "cp1255", "cp1256", "cp1257", "cp1258", "koi8-r", "koi8-u", "mac-roman", "macroman", "utf-16", "utf-32", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be", "gbk", "gb2312", "gb18030", "big5",
    "shift-jis", "shift_jis", "euc-jp", "euc-kr", "cp932", "cp949",
];
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

/// What `identical_source` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    Identical,
    Different,
    Unreadable(&'static str),
}

/// `tokenize._get_normal_name`.
fn normal_name(name: &str) -> String {
    let short: String = name.chars().take(12).collect::<String>().to_lowercase().replace('_', "-");
    if short == "utf-8" || short.starts_with("utf-8-") {
        return "utf-8".to_string();
    }
    if ["latin-1", "iso-8859-1", "iso-latin-1"].contains(&short.as_str()) || ["latin-1-", "iso-8859-1-", "iso-latin-1-"].iter().any(|prefix| short.starts_with(prefix)) {
        return "iso-8859-1".to_string();
    }
    name.to_string()
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// The name a coding cookie gives, as `^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)` finds it, or `None`.
fn cookie(line: &[u8]) -> Option<&[u8]> {
    let start = line.iter().position(|byte| !matches!(byte, b' ' | b'\t' | 0x0c))?;
    if line[start] != b'#' {
        return None;
    }
    let comment = &line[start + 1..];
    for at in 0..comment.len() {
        if !comment[at..].starts_with(b"coding") {
            continue;
        }
        let rest = &comment[at + 6..];
        if !matches!(rest.first(), Some(b':' | b'=')) {
            continue;
        }
        let rest = &rest[1..];
        let skipped = rest.iter().take_while(|byte| matches!(byte, b' ' | b'\t')).count();
        let name_length = rest[skipped..].iter().take_while(|byte| word_byte(**byte) || matches!(byte, b'-' | b'.')).count();
        if name_length > 0 {
            return Some(&rest[skipped..skipped + name_length]);
        }
    }
    None
}

/// `^[ \t\f]*(?:[#\r\n]|$)`: a line that is blank or only a comment, so a cookie may still follow.
fn blank_or_comment(line: &[u8]) -> bool {
    match line.iter().find(|byte| !matches!(byte, b' ' | b'\t' | 0x0c)) {
        None => true,
        Some(byte) => matches!(byte, b'#' | b'\r' | b'\n'),
    }
}

fn lines(source: &[u8]) -> (Option<&[u8]>, Option<&[u8]>) {
    let mut parts = source.split_inclusive(|byte| *byte == b'\n');
    (parts.next(), parts.next())
}

/// `tokenize.detect_encoding`: the codec name, or why it cannot be had.
fn detect(source: &[u8]) -> Result<String, &'static str> {
    let bom = source.starts_with(BYTE_ORDER_MARK);
    let body = if bom { &source[3..] } else { source };
    let default = if bom { "utf-8-sig" } else { "utf-8" };
    let (first, second) = lines(body);
    let Some(first) = first else { return Ok(default.to_string()) };
    for (at, line) in [Some(first), second].into_iter().enumerate() {
        let Some(line) = line else { break };
        if std::str::from_utf8(line).is_err() {
            return Err("encoding_unreadable");
        }
        if let Some(name) = cookie(line) {
            let name = normal_name(&String::from_utf8_lossy(name));
            let known = UTF8_NAMES.contains(&name.to_lowercase().as_str()) || OTHER_CODECS.contains(&name.to_lowercase().as_str()) || name == "iso-8859-1";
            if !known {
                return Err("encoding_unreadable");
            }
            if bom {
                // a byte order mark allows only a cookie whose codec is UTF-8 itself, and the name gains the `-sig` Python adds
                let utf8_itself = ["utf-8", "utf8", "u8", "utf", "cp65001"].contains(&name.to_lowercase().replace('_', "-").as_str());
                return if utf8_itself { Ok(format!("{name}-sig")) } else { Err("encoding_unreadable") };
            }
            return Ok(name);
        }
        if at == 0 && !blank_or_comment(first) {
            break;
        }
    }
    Ok(default.to_string())
}

/// What declares a source encoding: a byte order mark, and the cookie of each of the first two lines as written.
fn encoding_lines(source: &[u8]) -> (bool, Option<Vec<u8>>, Option<Vec<u8>>) {
    let mut head = source.splitn(3, |byte| *byte == b'\n').take(2);
    let mut found = [None, None];
    for slot in found.iter_mut() {
        *slot = head.next().and_then(|line| cookie(line).map(<[u8]>::to_vec));
    }
    let [first, second] = found;
    (source.starts_with(BYTE_ORDER_MARK), first, second)
}

fn decode(source: &[u8], codec: &str) -> Result<String, &'static str> {
    let body = if codec.ends_with("-sig") { source.strip_prefix(BYTE_ORDER_MARK).unwrap_or(source) } else { source };
    std::str::from_utf8(body).map(str::to_string).map_err(|_| "encoding_unreadable")
}

/// `identical_source(old, new)`.
pub fn identical_source(old: &[u8], new: &[u8]) -> Identity {
    let (old_codec, new_codec) = match (detect(old), detect(new)) {
        (Ok(old_codec), Ok(new_codec)) => (old_codec, new_codec),
        _ => return Identity::Unreadable("encoding_unreadable"),
    };
    if !UTF8_NAMES.contains(&old_codec.to_lowercase().as_str()) || !UTF8_NAMES.contains(&new_codec.to_lowercase().as_str()) {
        return Identity::Unreadable("encoding_not_utf8");
    }
    if encoding_lines(old) != encoding_lines(new) {
        return Identity::Unreadable("encoding_line_changed");
    }
    match (decode(old, &old_codec), decode(new, &new_codec)) {
        (Ok(old_text), Ok(new_text)) if old_text == new_text => Identity::Identical,
        (Ok(_), Ok(_)) => Identity::Different,
        _ => Identity::Unreadable("encoding_unreadable"),
    }
}
