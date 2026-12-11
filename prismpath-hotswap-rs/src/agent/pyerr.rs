// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What Python says when the hook input does not read: `bytes.decode("utf-8")`, `json.loads` and `repr`, with the
//! words and the positions of CPython 3.12.
//!
//! A hook that cannot read its input answers deny with the error's own text (`decide.hook`, through `home.detail`),
//! so the second implementation has to say the same words. The JSON reader is `_json.c`'s scanner, written out,
//! since `serde_json` words its errors another way and refuses what Python reads (`NaN`, `Infinity`).
//!
//! Two things a Rust string and a `serde_json` value cannot hold are met here and handed back to the caller. A lone
//! surrogate escape (`"\ud800"`) reads as U+FFFD with `lone_surrogate` set, so the caller can refuse the input
//! rather than decide a string that is not the one Python read. A number that is `NaN` or infinite reads as 0.

use prismpath_rs::reading::pystr;
use serde_json::{Map, Number, Value};

/// How deep a document may nest before Python's C scanner stops with a `RecursionError` (about the interpreter's limit).
const MAX_DEPTH: usize = 900;

/// A JSON document read as Python reads one.
pub struct Parsed {
    pub value: Value,
    /// A string held a lone surrogate escape, which this reading replaced with U+FFFD.
    pub lone_surrogate: bool,
}

/// `raw.decode("utf-8")` as Python words its failure: `'utf-8' codec can't decode byte 0xff in position 0: invalid start byte`.
pub fn decode_utf8(raw: &[u8]) -> Result<&str, String> {
    match std::str::from_utf8(raw) {
        Ok(text) => Ok(text),
        Err(error) => {
            let start = error.valid_up_to();
            Err(match error.error_len() {
                None => {
                    let last = raw.len() - 1;
                    if last == start {
                        format!("'utf-8' codec can't decode byte 0x{:02x} in position {start}: unexpected end of data", raw[start])
                    } else {
                        format!("'utf-8' codec can't decode bytes in position {start}-{last}: unexpected end of data")
                    }
                }
                Some(length) if length > 1 => {
                    format!("'utf-8' codec can't decode bytes in position {start}-{}: invalid continuation byte", start + length - 1)
                }
                Some(_) => {
                    let reason = if matches!(raw[start], 0x80..=0xc1 | 0xf5..=0xff) { "invalid start byte" } else { "invalid continuation byte" };
                    format!("'utf-8' codec can't decode byte 0x{:02x} in position {start}: {reason}", raw[start])
                }
            })
        }
    }
}

/// The position Python's `JSONDecodeError` prints: `line L column C (char P)`.
fn where_text(characters: &[char], position: usize) -> String {
    let before = &characters[..position.min(characters.len())];
    let line = before.iter().filter(|c| **c == '\n').count() + 1;
    let column = match before.iter().rposition(|c| *c == '\n') {
        Some(last_newline) => position - last_newline,
        None => position + 1,
    };
    format!("line {line} column {column} (char {position})")
}

struct Reader<'a> {
    text: &'a [char],
    lone_surrogate: bool,
}

/// What stops a scan: Python's `JSONDecodeError` text, or `StopIteration(position)` that the outermost call turns into "Expecting value".
enum Stop {
    Error(String),
    Value(usize),
}

impl Reader<'_> {
    fn fail<T>(&self, message: &str, position: usize) -> Result<T, Stop> {
        Err(Stop::Error(format!("{message}: {}", where_text(self.text, position))))
    }

    fn skip_space(&self, mut at: usize) -> usize {
        while matches!(self.text.get(at), Some(' ' | '\t' | '\n' | '\r')) {
            at += 1;
        }
        at
    }

    fn starts_with(&self, at: usize, word: &str) -> bool {
        word.chars().enumerate().all(|(offset, expected)| self.text.get(at + offset) == Some(&expected))
    }

    fn value(&mut self, at: usize, depth: usize) -> Result<(Value, usize), Stop> {
        let Some(&first) = self.text.get(at) else { return Err(Stop::Value(at)) };
        match first {
            '"' => self.string(at + 1).map(|(text, end)| (Value::String(text), end)),
            '{' => self.object(at + 1, depth + 1),
            '[' => self.array(at + 1, depth + 1),
            'n' if self.starts_with(at, "null") => Ok((Value::Null, at + 4)),
            't' if self.starts_with(at, "true") => Ok((Value::Bool(true), at + 4)),
            'f' if self.starts_with(at, "false") => Ok((Value::Bool(false), at + 5)),
            'N' if self.starts_with(at, "NaN") => Ok((number_of(f64::NAN), at + 3)),
            'I' if self.starts_with(at, "Infinity") => Ok((number_of(f64::INFINITY), at + 8)),
            '-' if self.starts_with(at, "-Infinity") => Ok((number_of(f64::NEG_INFINITY), at + 9)),
            '-' | '0'..='9' => self.number(at),
            _ => Err(Stop::Value(at)),
        }
    }

    /// `_match_number_unicode`: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?`, taking as much as matches.
    fn number(&mut self, start: usize) -> Result<(Value, usize), Stop> {
        let digit = |at: usize| self.text.get(at).is_some_and(char::is_ascii_digit);
        let mut at = start;
        if self.text.get(at) == Some(&'-') {
            at += 1;
        }
        match self.text.get(at) {
            Some('1'..='9') => {
                while digit(at) {
                    at += 1;
                }
            }
            Some('0') => at += 1,
            _ => return Err(Stop::Value(start)),
        }
        let mut is_float = false;
        if self.text.get(at) == Some(&'.') && digit(at + 1) {
            is_float = true;
            at += 1;
            while digit(at) {
                at += 1;
            }
        }
        if matches!(self.text.get(at), Some('e' | 'E')) {
            let mut look = at + 1;
            if matches!(self.text.get(look), Some('+' | '-')) {
                look += 1;
            }
            if digit(look) {
                is_float = true;
                at = look;
                while digit(at) {
                    at += 1;
                }
            }
        }
        let written: String = self.text[start..at].iter().collect();
        let value = if is_float {
            number_of(written.parse::<f64>().unwrap_or(0.0))
        } else if let Ok(integer) = written.parse::<i64>() {
            Value::Number(integer.into())
        } else if let Ok(integer) = written.parse::<u64>() {
            Value::Number(integer.into())
        } else {
            number_of(written.parse::<f64>().unwrap_or(0.0)) // an integer past 64 bits is still a number to every reader of a hook input
        };
        Ok((value, at))
    }

    /// `scanstring_unicode`, `at` just past the opening quote.
    fn string(&mut self, at: usize) -> Result<(String, usize), Stop> {
        let begin = at - 1;
        let mut out = String::new();
        let mut end = at;
        loop {
            let mut next = end;
            let mut stopper = None;
            while next < self.text.len() {
                let character = self.text[next];
                if character == '"' || character == '\\' {
                    stopper = Some(character);
                    break;
                }
                if (character as u32) <= 0x1f {
                    return self.fail("Invalid control character at", next);
                }
                out.push(character);
                next += 1;
            }
            let Some(stopper) = stopper else { return self.fail("Unterminated string starting at", begin) };
            next += 1;
            if stopper == '"' {
                return Ok((out, next));
            }
            let Some(&escape) = self.text.get(next) else { return self.fail("Unterminated string starting at", begin) };
            if escape != 'u' {
                end = next + 1;
                out.push(match escape {
                    '"' => '"',
                    '\\' => '\\',
                    '/' => '/',
                    'b' => '\u{8}',
                    'f' => '\u{c}',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    _ => return self.fail("Invalid \\escape", end - 2),
                });
                continue;
            }
            next += 1;
            end = next + 4;
            if end >= self.text.len() {
                return self.fail("Invalid \\uXXXX escape", next - 1);
            }
            let mut code = self.hex4(next, end)?;
            if (0xd800..0xdc00).contains(&code) && end + 6 < self.text.len() && self.text[end] == '\\' && self.text[end + 1] == 'u' {
                let second = self.hex4(end + 2, end + 6)?;
                end += 6;
                if (0xdc00..0xe000).contains(&second) {
                    code = 0x10000 + ((code - 0xd800) << 10) + (second - 0xdc00);
                } else {
                    end -= 6;
                }
            }
            match char::from_u32(code) {
                Some(character) => out.push(character),
                None => {
                    self.lone_surrogate = true;
                    out.push('\u{fffd}');
                }
            }
        }
    }

    /// Four hex digits from `from` to `to`, or the error Python raises for the first that is not one.
    fn hex4(&self, from: usize, to: usize) -> Result<u32, Stop> {
        let mut code = 0u32;
        for at in from..to {
            match self.text[at].to_digit(16) {
                Some(digit) => code = (code << 4) | digit,
                None => return self.fail("Invalid \\uXXXX escape", to - 5),
            }
        }
        Ok(code)
    }

    fn object(&mut self, start: usize, depth: usize) -> Result<(Value, usize), Stop> {
        if depth > MAX_DEPTH {
            return Err(Stop::Error("maximum recursion depth exceeded while decoding a JSON object from a unicode string".to_string()));
        }
        let mut members = Map::new();
        let mut at = self.skip_space(start);
        if self.text.get(at) != Some(&'}') {
            loop {
                if self.text.get(at) != Some(&'"') {
                    return self.fail("Expecting property name enclosed in double quotes", at);
                }
                let (key, after_key) = self.string(at + 1)?;
                at = self.skip_space(after_key);
                if self.text.get(at) != Some(&':') {
                    return self.fail("Expecting ':' delimiter", at);
                }
                at = self.skip_space(at + 1);
                let (value, after_value) = self.value(at, depth)?;
                members.insert(key, value);
                at = self.skip_space(after_value);
                if self.text.get(at) == Some(&'}') {
                    break;
                }
                if self.text.get(at) != Some(&',') {
                    return self.fail("Expecting ',' delimiter", at);
                }
                at = self.skip_space(at + 1);
            }
        }
        Ok((Value::Object(members), at + 1))
    }

    fn array(&mut self, start: usize, depth: usize) -> Result<(Value, usize), Stop> {
        if depth > MAX_DEPTH {
            return Err(Stop::Error("maximum recursion depth exceeded while decoding a JSON array from a unicode string".to_string()));
        }
        let mut items = Vec::new();
        let mut at = self.skip_space(start);
        if self.text.get(at) != Some(&']') {
            loop {
                let (value, after_value) = self.value(at, depth)?;
                items.push(value);
                at = self.skip_space(after_value);
                if self.text.get(at) == Some(&']') {
                    break;
                }
                if self.text.get(at) != Some(&',') {
                    return self.fail("Expecting ',' delimiter", at);
                }
                at = self.skip_space(at + 1);
            }
        }
        Ok((Value::Array(items), at + 1))
    }
}

fn number_of(value: f64) -> Value {
    Number::from_f64(value).map_or_else(|| Value::Number(0.into()), Value::Number)
}

/// `json.loads(text)` as CPython 3.12 reads it, or the text of the `JSONDecodeError` it raises.
pub fn loads(text: &str) -> Result<Parsed, String> {
    let characters: Vec<char> = text.chars().collect();
    if characters.first() == Some(&'\u{feff}') {
        return Err(format!("Unexpected UTF-8 BOM (decode using utf-8-sig): {}", where_text(&characters, 0)));
    }
    let mut reader = Reader { text: &characters, lone_surrogate: false };
    let start = reader.skip_space(0);
    let outcome = reader.value(start, 0);
    let (value, end) = match outcome {
        Ok(found) => found,
        Err(Stop::Error(message)) => return Err(message),
        Err(Stop::Value(position)) => return Err(format!("Expecting value: {}", where_text(&characters, position))),
    };
    let end = reader.skip_space(end);
    if end != characters.len() {
        return Err(format!("Extra data: {}", where_text(&characters, end)));
    }
    Ok(Parsed { value, lone_surrogate: reader.lone_surrogate })
}

/// `repr(value)` of what `json.loads` gives for it. An object's members come in key order, where Python's come in the
/// order the document wrote them.
pub fn repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(number) => match (number.as_i64(), number.as_u64(), number.as_f64()) {
            (Some(integer), _, _) => integer.to_string(),
            (None, Some(integer), _) => integer.to_string(),
            (None, None, Some(float)) if float.fract() == 0.0 && float.abs() < 1e16 => format!("{float:.1}"),
            (None, None, Some(float)) => format!("{float}"),
            _ => number.to_string(),
        },
        Value::String(text) => crate::core_image::domain::python_repr_text(text),
        Value::Array(items) => format!("[{}]", items.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Value::Object(members) => {
            format!("{{{}}}", members.iter().map(|(key, member)| format!("{}: {}", crate::core_image::domain::python_repr_text(key), repr(member))).collect::<Vec<_>>().join(", "))
        }
    }
}

/// `onion.home.detail`: the error's words with every run of white space as one space, at most 240 characters.
pub fn detail(message: &str) -> String {
    let collapsed = pystr::split_whitespace(message).join(" ");
    let text = if collapsed.is_empty() { "Exception".to_string() } else { collapsed };
    if text.chars().count() <= 240 {
        text
    } else {
        let kept: String = text.chars().take(237).collect();
        format!("{kept}...")
    }
}
