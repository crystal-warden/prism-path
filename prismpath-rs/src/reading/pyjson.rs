// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Python's `json.loads`, the one reader of it in the Rust crates.
//!
//! Three readers need what Python accepts that other parsers do not (`NaN`, `Infinity`, a lone surrogate escape, a
//! repeated key whose last value stays at the first one's place) and the order of the keys: the hook settings file the
//! classifier reads, the hook input the agent hook answers for, and the line the MCP proxy forwards. `serde_json` orders
//! keys by name and refuses those, so the grammar is written out once, here, and each caller names the options it needs.
//!
//! What the callers differ in is held in [`Options`]. The depth bound and whether a scalar counts toward it, whether a
//! repeated key is kept (the last value stays at the first place) or refused (which Python's object hook does), and
//! whether an integer has a digit limit. A lone surrogate escape always reads as U+FFFD, since a Rust string cannot hold
//! one, and [`Reading::lone_surrogate`] says it happened so a caller that must not decide a different string can refuse.
//! A failure is a [`Fault`] with the byte position it stopped at, and [`Fault::python_message`] words it as CPython 3.12
//! does for the caller that has to say the same words.
//!
//! A string is copied a run at a time between the bytes that need a decision, so a long line stays linear (a 4 MiB
//! line is read).

use super::Raised;
use std::collections::HashMap;

/// A JSON value with its objects in the order Python's dictionaries hold them.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// An integer as `str(int(text))` spells it, so `-0` is `0`.
    Int(String),
    Float(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The member of an object, or `None` for a missing key or a value that is not an object.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(name, _)| name == key).map(|(_, value)| value),
            _ => None,
        }
    }
}

/// What a repeated key in one object does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepeatedKeys {
    /// The last value stays at the first one's place, as a Python dictionary holds it.
    LastWins,
    /// The object is refused, as an object hook that raises on a repeat does. The hook runs when the object ends, so a
    /// fault inside the object comes before its repeat.
    Refuse,
}

/// Which values count toward the nesting bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepthCheck {
    /// Every value, so a scalar at depth `max_depth + 1` is refused.
    EveryValue,
    /// Only an object or a list, as CPython's scanner counts (it enters its recursion guard for those alone).
    ContainersOnly,
}

/// What a caller needs from the reader.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub max_depth: usize,
    pub depth_check: DepthCheck,
    pub repeated_keys: RepeatedKeys,
    /// Python 3.12 refuses to turn a string of more than this many digits into an integer.
    pub max_integer_digits: Option<usize>,
}

impl Options {
    /// The settings file of an installed hook, which the classifier reads.
    pub const HOOK_SETTINGS: Options =
        Options { max_depth: MAX_DEPTH, depth_check: DepthCheck::EveryValue, repeated_keys: RepeatedKeys::LastWins, max_integer_digits: None };
    /// The input a hook is handed, where CPython's own recursion bound applies.
    pub const HOOK_INPUT: Options =
        Options { max_depth: MAX_DEPTH, depth_check: DepthCheck::ContainersOnly, repeated_keys: RepeatedKeys::LastWins, max_integer_digits: None };
    /// One line the MCP proxy forwards, where a repeated key anywhere is refused.
    pub const PROXY_LINE: Options =
        Options { max_depth: MAX_DEPTH, depth_check: DepthCheck::EveryValue, repeated_keys: RepeatedKeys::Refuse, max_integer_digits: Some(4300) };
}

/// About the interpreter's recursion limit, where Python's C scanner stops with a `RecursionError`.
const MAX_DEPTH: usize = 900;

/// A document that read, and what the reading replaced.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub value: Json,
    /// A string held a lone surrogate escape, which the reading replaced with U+FFFD.
    pub lone_surrogate: bool,
}

/// Why a document does not read, with the byte position of the place it stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub kind: FaultKind,
    pub position: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    ExpectingValue,
    ExpectingPropertyName,
    ExpectingColon,
    ExpectingComma,
    ControlCharacter,
    UnterminatedString,
    InvalidEscape,
    InvalidUnicodeEscape,
    ExtraData,
    ByteOrderMark,
    /// An object nested past the bound.
    ObjectTooDeep,
    /// A list nested past the bound.
    ListTooDeep,
    /// A scalar nested past the bound, where every value counts.
    ValueTooDeep,
    /// An integer of more digits than the options allow.
    IntegerTooLong,
    /// An object with a repeated key, where a repeat is refused.
    RepeatedKey,
}

impl Fault {
    /// The text of the `JSONDecodeError` CPython 3.12 raises for it, positions in characters.
    pub fn python_message(&self, source: &str) -> String {
        let place = || where_text(source, self.position);
        match self.kind {
            FaultKind::ExpectingValue => format!("Expecting value: {}", place()),
            FaultKind::ExpectingPropertyName => format!("Expecting property name enclosed in double quotes: {}", place()),
            FaultKind::ExpectingColon => format!("Expecting ':' delimiter: {}", place()),
            FaultKind::ExpectingComma => format!("Expecting ',' delimiter: {}", place()),
            FaultKind::ControlCharacter => format!("Invalid control character at: {}", place()),
            FaultKind::UnterminatedString => format!("Unterminated string starting at: {}", place()),
            FaultKind::InvalidEscape => format!("Invalid \\escape: {}", place()),
            FaultKind::InvalidUnicodeEscape => format!("Invalid \\uXXXX escape: {}", place()),
            FaultKind::ExtraData => format!("Extra data: {}", place()),
            FaultKind::ByteOrderMark => format!("Unexpected UTF-8 BOM (decode using utf-8-sig): {}", place()),
            FaultKind::ObjectTooDeep => "maximum recursion depth exceeded while decoding a JSON object from a unicode string".to_string(),
            FaultKind::ListTooDeep => "maximum recursion depth exceeded while decoding a JSON array from a unicode string".to_string(),
            FaultKind::ValueTooDeep => "maximum recursion depth exceeded while decoding a JSON document".to_string(),
            FaultKind::IntegerTooLong => "Exceeds the limit (4300 digits) for integer string conversion".to_string(),
            FaultKind::RepeatedKey => "repeated key".to_string(),
        }
    }
}

/// The position Python's `JSONDecodeError` prints: `line L column C (char P)`.
fn where_text(source: &str, byte_position: usize) -> String {
    let before = &source[..byte_position.min(source.len())];
    let position = before.chars().count();
    let line = before.matches('\n').count() + 1;
    let column = match before.rfind('\n') {
        Some(last_newline) => before[last_newline..].chars().count(),
        None => position + 1,
    };
    format!("line {line} column {column} (char {position})")
}

/// The members of one object, with an index once it is long so a repeat is found without a scan of every member.
struct Members {
    list: Vec<(String, Json)>,
    index: HashMap<String, usize>,
}

/// Past this many members a key is looked up in the index.
const INDEX_FROM: usize = 32;

impl Members {
    fn new() -> Members {
        Members { list: Vec::new(), index: HashMap::new() }
    }

    /// Add a member. Returns whether the key was already there (kept in place with the new value, or left alone).
    fn insert(&mut self, key: String, value: Json, repeated_keys: RepeatedKeys) -> bool {
        let found = if self.list.len() < INDEX_FROM {
            self.list.iter().position(|(held, _)| *held == key)
        } else {
            if self.index.is_empty() {
                self.index = self.list.iter().enumerate().map(|(place, (held, _))| (held.clone(), place)).collect();
            }
            self.index.get(&key).copied()
        };
        match found {
            Some(place) => {
                if repeated_keys == RepeatedKeys::LastWins {
                    self.list[place].1 = value;
                }
                true
            }
            None => {
                if !self.index.is_empty() {
                    self.index.insert(key.clone(), self.list.len());
                }
                self.list.push((key, value));
                false
            }
        }
    }
}

struct Reader<'a> {
    source: &'a str,
    text: &'a [u8],
    at: usize,
    options: Options,
    lone_surrogate: bool,
}

type Step<T> = Result<T, Fault>;

impl Reader<'_> {
    fn fault<T>(&self, kind: FaultKind, position: usize) -> Step<T> {
        Err(Fault { kind, position })
    }

    fn skip_space(&mut self) {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn rest_starts_with(&self, word: &str) -> bool {
        self.text[self.at..].starts_with(word.as_bytes())
    }

    fn word(&mut self, word: &str, value: Json) -> Step<Json> {
        self.at += word.len();
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Step<Json> {
        if self.options.depth_check == DepthCheck::EveryValue && depth > self.options.max_depth {
            return self.fault(FaultKind::ValueTooDeep, self.at);
        }
        let Some(first) = self.text.get(self.at).copied() else { return self.fault(FaultKind::ExpectingValue, self.at) };
        match first {
            b'"' => self.string().map(Json::Text),
            b'{' => self.object(depth),
            b'[' => self.list(depth),
            b'n' if self.rest_starts_with("null") => self.word("null", Json::Null),
            b't' if self.rest_starts_with("true") => self.word("true", Json::Bool(true)),
            b'f' if self.rest_starts_with("false") => self.word("false", Json::Bool(false)),
            b'N' if self.rest_starts_with("NaN") => self.word("NaN", Json::Float(f64::NAN)),
            b'I' if self.rest_starts_with("Infinity") => self.word("Infinity", Json::Float(f64::INFINITY)),
            b'-' if self.rest_starts_with("-Infinity") => self.word("-Infinity", Json::Float(f64::NEG_INFINITY)),
            b'-' | b'0'..=b'9' => self.number(),
            _ => self.fault(FaultKind::ExpectingValue, self.at),
        }
    }

    fn digits(&mut self) {
        while matches!(self.text.get(self.at), Some(b'0'..=b'9')) {
            self.at += 1;
        }
    }

    /// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?`, taking as much as matches.
    fn number(&mut self) -> Step<Json> {
        let start = self.at;
        if self.text.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.text.get(self.at) {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return self.fault(FaultKind::ExpectingValue, start),
        }
        let integer_end = self.at;
        let mut is_float = false;
        if self.text.get(self.at) == Some(&b'.') && matches!(self.text.get(self.at + 1), Some(b'0'..=b'9')) {
            is_float = true;
            self.at += 1;
            self.digits();
        }
        if matches!(self.text.get(self.at), Some(b'e' | b'E')) {
            let mut probe = self.at + 1;
            if matches!(self.text.get(probe), Some(b'+' | b'-')) {
                probe += 1;
            }
            if matches!(self.text.get(probe), Some(b'0'..=b'9')) {
                is_float = true;
                self.at = probe;
                self.digits();
            }
        }
        let spelled = &self.source[start..self.at];
        if is_float {
            return match spelled.parse::<f64>() {
                Ok(number) => Ok(Json::Float(number)),
                Err(_) => self.fault(FaultKind::ExpectingValue, start),
            };
        }
        if let Some(limit) = self.options.max_integer_digits {
            if self.text[start..integer_end].iter().filter(|byte| byte.is_ascii_digit()).count() > limit {
                return self.fault(FaultKind::IntegerTooLong, start);
            }
        }
        Ok(Json::Int(if spelled == "-0" { "0".to_string() } else { spelled.to_string() }))
    }

    /// Four hex digits at `from`, or `None` where one is not a digit or the text ends.
    fn hex4(&self, from: usize) -> Option<u32> {
        let digits = self.text.get(from..from + 4)?;
        let mut value = 0u32;
        for byte in digits {
            value = value * 16 + (*byte as char).to_digit(16)?;
        }
        Some(value)
    }

    /// Whether at least `count` characters start at `from`.
    fn has_characters(&self, from: usize, count: usize) -> bool {
        self.source.get(from..).is_some_and(|rest| rest.chars().take(count).count() == count)
    }

    /// The character of `\uXXXX` with `escape_at` the place of its `u`, joined with a following low surrogate escape,
    /// and U+FFFD for a surrogate left alone. CPython joins only when a character follows the second escape.
    fn unicode_escape(&mut self, escape_at: usize) -> Step<char> {
        let digits_at = escape_at + 1;
        if !self.has_characters(digits_at, 5) {
            return self.fault(FaultKind::InvalidUnicodeEscape, escape_at);
        }
        let Some(first) = self.hex4(digits_at) else { return self.fault(FaultKind::InvalidUnicodeEscape, escape_at) };
        let after_first = digits_at + 4;
        let mut code = first;
        let mut end = after_first;
        if (0xD800..0xDC00).contains(&first) && self.has_characters(after_first, 7) && self.text[after_first..].starts_with(b"\\u") {
            let Some(second) = self.hex4(after_first + 2) else { return self.fault(FaultKind::InvalidUnicodeEscape, after_first + 1) };
            if (0xDC00..0xE000).contains(&second) {
                code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                end = after_first + 6;
            }
        }
        self.at = end;
        Ok(char::from_u32(code).unwrap_or_else(|| {
            self.lone_surrogate = true;
            '\u{fffd}'
        }))
    }

    /// A string, `at` on its opening quote.
    fn string(&mut self) -> Step<String> {
        let begin = self.at;
        self.at += 1;
        let mut out = String::new();
        loop {
            let Some(byte) = self.text.get(self.at).copied() else { return self.fault(FaultKind::UnterminatedString, begin) };
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    let Some(escape) = self.text.get(self.at + 1).copied() else { return self.fault(FaultKind::UnterminatedString, begin) };
                    let decoded = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let decoded = self.unicode_escape(self.at + 1)?;
                            out.push(decoded);
                            continue;
                        }
                        _ => return self.fault(FaultKind::InvalidEscape, self.at),
                    };
                    out.push(decoded);
                    self.at += 2;
                }
                0..=0x1f => return self.fault(FaultKind::ControlCharacter, self.at),
                _ => {
                    // the text is UTF-8 already and the run ends at an ASCII byte, so it is whole characters
                    let run = self.text[self.at..].iter().position(|byte| matches!(byte, b'"' | b'\\' | 0..=0x1f)).unwrap_or(self.text.len() - self.at);
                    out.push_str(&self.source[self.at..self.at + run]);
                    self.at += run;
                }
            }
        }
    }

    fn too_deep(&self, depth: usize) -> bool {
        self.options.depth_check == DepthCheck::ContainersOnly && depth + 1 > self.options.max_depth
    }

    fn list(&mut self, depth: usize) -> Step<Json> {
        if self.too_deep(depth) {
            return self.fault(FaultKind::ListTooDeep, self.at);
        }
        self.at += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.text.get(self.at) == Some(&b']') {
            self.at += 1;
            return Ok(Json::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.text.get(self.at) {
                Some(b',') => {
                    self.at += 1;
                    self.skip_space();
                }
                Some(b']') => {
                    self.at += 1;
                    return Ok(Json::List(items));
                }
                _ => return self.fault(FaultKind::ExpectingComma, self.at),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Step<Json> {
        if self.too_deep(depth) {
            return self.fault(FaultKind::ObjectTooDeep, self.at);
        }
        self.at += 1;
        let mut members = Members::new();
        let mut repeated = false;
        self.skip_space();
        if self.text.get(self.at) == Some(&b'}') {
            self.at += 1;
            return Ok(Json::Object(members.list));
        }
        loop {
            if self.text.get(self.at) != Some(&b'"') {
                return self.fault(FaultKind::ExpectingPropertyName, self.at);
            }
            let key = self.string()?;
            self.skip_space();
            if self.text.get(self.at) != Some(&b':') {
                return self.fault(FaultKind::ExpectingColon, self.at);
            }
            self.at += 1;
            self.skip_space();
            let value = self.value(depth + 1)?;
            repeated |= members.insert(key, value, self.options.repeated_keys);
            self.skip_space();
            match self.text.get(self.at) {
                Some(b',') => {
                    self.at += 1;
                    self.skip_space();
                }
                Some(b'}') => {
                    self.at += 1;
                    // the hook runs when the object is complete, so a fault inside it came first
                    return if repeated && self.options.repeated_keys == RepeatedKeys::Refuse {
                        self.fault(FaultKind::RepeatedKey, self.at)
                    } else {
                        Ok(Json::Object(members.list))
                    };
                }
                _ => return self.fault(FaultKind::ExpectingComma, self.at),
            }
        }
    }
}

/// `json.loads(text)` read with `options`, or the fault where Python raises.
pub fn read(text: &str, options: &Options) -> Result<Reading, Fault> {
    let mut reader = Reader { source: text, text: text.as_bytes(), at: 0, options: *options, lone_surrogate: false };
    if text.starts_with('\u{feff}') {
        return reader.fault(FaultKind::ByteOrderMark, 0);
    }
    reader.skip_space();
    let value = reader.value(0)?;
    reader.skip_space();
    if reader.at != reader.text.len() {
        return reader.fault(FaultKind::ExtraData, reader.at);
    }
    Ok(Reading { value, lone_surrogate: reader.lone_surrogate })
}

/// `json.loads(text)` for the hook settings, or `Err` where Python raises.
pub fn loads(text: &str) -> Result<Json, Raised> {
    read(text, &Options::HOOK_SETTINGS).map(|reading| reading.value).map_err(|_| Raised)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(levels: usize) -> String {
        format!("{}{}", "[".repeat(levels), "]".repeat(levels))
    }

    #[test]
    fn the_bound_counts_what_each_caller_counts() {
        // 900 containers read either way. At 901 only the rule that counts scalars still reads an empty innermost list.
        assert!(read(&nested(900), &Options::HOOK_INPUT).is_ok());
        assert_eq!(read(&nested(901), &Options::HOOK_INPUT).unwrap_err().kind, FaultKind::ListTooDeep);
        assert!(read(&nested(901), &Options::HOOK_SETTINGS).is_ok());
        assert_eq!(read(&format!("{}1{}", "[".repeat(901), "]".repeat(901)), &Options::HOOK_SETTINGS).unwrap_err().kind, FaultKind::ValueTooDeep);
    }

    #[test]
    fn a_repeated_key_is_kept_or_refused_as_asked() {
        let document = r#"{"a":1,"b":2,"a":3}"#;
        let kept = read(document, &Options::HOOK_SETTINGS).unwrap().value;
        assert_eq!(kept, Json::Object(vec![("a".into(), Json::Int("3".into())), ("b".into(), Json::Int("2".into()))]));
        assert_eq!(read(document, &Options::PROXY_LINE).unwrap_err().kind, FaultKind::RepeatedKey);
        assert_eq!(read(r#"{"a":{"b":1,"b":2},"c":}"#, &Options::PROXY_LINE).unwrap_err().kind, FaultKind::RepeatedKey);
        assert_eq!(read(r#"{"a":1,"a":2,"c":}"#, &Options::PROXY_LINE).unwrap_err().kind, FaultKind::ExpectingValue);
    }

    #[test]
    fn a_lone_surrogate_reads_as_the_replacement_character_and_says_so() {
        let reading = read(r#""\ud800x""#, &Options::HOOK_INPUT).unwrap();
        assert_eq!(reading.value, Json::Text("\u{fffd}x".into()));
        assert!(reading.lone_surrogate);
        let pair = read(r#""😀""#, &Options::HOOK_INPUT).unwrap();
        assert_eq!(pair.value, Json::Text("\u{1f600}".into()));
        assert!(!pair.lone_surrogate);
    }

    #[test]
    fn a_fault_is_worded_as_cpython_words_it() {
        let text = "{\n  \"a\": }";
        assert_eq!(read(text, &Options::HOOK_INPUT).unwrap_err().python_message(text), "Expecting value: line 2 column 8 (char 9)");
    }
}
