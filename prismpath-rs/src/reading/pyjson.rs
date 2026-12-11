// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python's `json.loads`, which reads the settings file of an installed hook.
//!
//! The classifier takes the hook commands out of `.claude/settings.json` with `json.loads`, and what it takes depends on the
//! order of the keys and on what Python accepts that other parsers do not (`NaN`, `Infinity`, a lone surrogate escape,
//! a repeated key whose last value stays at the first one's place). `serde_json` orders keys by name and refuses those, so
//! the grammar is written out. A lone surrogate escape reads as U+FFFD, since a Rust string cannot hold one.

use super::Raised;

/// A JSON value with its objects in the order Python's dictionaries hold them.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// A number, with the text it was written as.
    Number(String),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

const MAX_DEPTH: usize = 900;

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn starts_with(&self, word: &str) -> bool {
        self.text[self.at..].starts_with(word.as_bytes())
    }

    fn value(&mut self, depth: usize) -> Result<Json, Raised> {
        if depth > MAX_DEPTH {
            return Err(Raised);
        }
        match self.text.get(self.at).copied().ok_or(Raised)? {
            b'"' => self.string().map(Json::Text),
            b'{' => self.object(depth),
            b'[' => self.list(depth),
            b'n' if self.starts_with("null") => self.word("null", Json::Null),
            b't' if self.starts_with("true") => self.word("true", Json::Bool(true)),
            b'f' if self.starts_with("false") => self.word("false", Json::Bool(false)),
            b'N' if self.starts_with("NaN") => self.word("NaN", Json::Number("NaN".to_string())),
            b'I' if self.starts_with("Infinity") => self.word("Infinity", Json::Number("Infinity".to_string())),
            b'-' if self.starts_with("-Infinity") => self.word("-Infinity", Json::Number("-Infinity".to_string())),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Raised),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, Raised> {
        self.at += word.len();
        Ok(value)
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.text.get(self.at), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?`, taking as much as matches.
    fn number(&mut self) -> Result<Json, Raised> {
        let start = self.at;
        if self.text.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.text.get(self.at) {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(Raised),
        }
        if self.text.get(self.at) == Some(&b'.') && matches!(self.text.get(self.at + 1), Some(b'0'..=b'9')) {
            self.at += 1;
            self.digits();
        }
        if matches!(self.text.get(self.at), Some(b'e' | b'E')) {
            let mut look = self.at + 1;
            if matches!(self.text.get(look), Some(b'+' | b'-')) {
                look += 1;
            }
            if matches!(self.text.get(look), Some(b'0'..=b'9')) {
                self.at = look;
                self.digits();
            }
        }
        Ok(Json::Number(String::from_utf8_lossy(&self.text[start..self.at]).to_string()))
    }

    fn hex4(&mut self) -> Result<u32, Raised> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Raised)?;
        let mut value = 0;
        for digit in digits {
            value = value * 16 + char::from(*digit).to_digit(16).ok_or(Raised)?;
        }
        self.at += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, Raised> {
        self.at += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.text.get(self.at).copied().ok_or(Raised)?;
            self.at += 1;
            match byte {
                b'"' => return String::from_utf8(out).map_err(|_| Raised),
                0..=0x1f => return Err(Raised),
                b'\\' => {
                    let escape = self.text.get(self.at).copied().ok_or(Raised)?;
                    self.at += 1;
                    let decoded = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape()?,
                        _ => return Err(Raised),
                    };
                    let mut buffer = [0u8; 4];
                    out.extend_from_slice(decoded.encode_utf8(&mut buffer).as_bytes());
                }
                other => out.push(other),
            }
        }
    }

    /// The character of `\uXXXX`, joined with a following low surrogate escape, and U+FFFD for a surrogate left alone.
    fn unicode_escape(&mut self) -> Result<char, Raised> {
        let first = self.hex4()?;
        if (0xD800..0xDC00).contains(&first) && self.starts_with("\\u") {
            let saved = self.at;
            self.at += 2;
            let second = self.hex4()?;
            if (0xDC00..0xE000).contains(&second) {
                return Ok(char::from_u32(0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)).unwrap_or('\u{fffd}'));
            }
            self.at = saved;
        }
        Ok(char::from_u32(first).unwrap_or('\u{fffd}'))
    }

    fn list(&mut self, depth: usize) -> Result<Json, Raised> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.text.get(self.at) == Some(&b']') {
            self.at += 1;
            return Ok(Json::List(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.text.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Json::List(items));
                }
                _ => return Err(Raised),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, Raised> {
        self.at += 1;
        let mut members: Vec<(String, Json)> = Vec::new();
        self.skip_space();
        if self.text.get(self.at) == Some(&b'}') {
            self.at += 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.skip_space();
            if self.text.get(self.at) != Some(&b'"') {
                return Err(Raised);
            }
            let key = self.string()?;
            self.skip_space();
            if self.text.get(self.at) != Some(&b':') {
                return Err(Raised);
            }
            self.at += 1;
            self.skip_space();
            let value = self.value(depth + 1)?;
            match members.iter_mut().find(|member| member.0 == key) {
                Some(member) => member.1 = value,
                None => members.push((key, value)),
            }
            self.skip_space();
            match self.text.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Json::Object(members));
                }
                _ => return Err(Raised),
            }
        }
    }
}

/// `json.loads(text)`, or `Err` where Python raises.
pub fn loads(text: &str) -> Result<Json, Raised> {
    let mut parser = Parser { text: text.as_bytes(), at: 0 };
    parser.skip_space();
    let value = parser.value(0)?;
    parser.skip_space();
    if parser.at == parser.text.len() {
        Ok(value)
    } else {
        Err(Raised)
    }
}
