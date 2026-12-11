// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The JSON the MCP proxy reads and writes the way Python's `json` does, since the proxy answers with the request's own
//! `id` and re-encodes the part of a batch it forwards, and a client can tell the difference.
//!
//! Reading is `json.loads` of the UTF-8 text with an object hook that refuses a repeated key anywhere (the hook runs
//! when an object ends, so a repeat inside an object is found before a fault after it, and a fault in the same object
//! before its repeat is found first). Writing is `json.dumps(ensure_ascii=False, separators=(",", ":"))`: integers as
//! Python spells them, floats as `repr` does, `NaN` and `Infinity` as words, control characters escaped and every other
//! character as it is.
//!
//! A string with a lone surrogate escape cannot be held in a Rust string, so it reads as U+FFFD (the same stand in
//! `prismpath-rs` uses for the hook settings). Nesting deeper than 900 is refused, where Python raises `RecursionError`
//! near its own limit.

/// A JSON value with its objects in the order Python's dictionaries hold them.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// An integer as `str(int(text))` spells it.
    Int(String),
    Float(f64),
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
}

/// Why a line is not one JSON value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    /// Not one JSON value in UTF-8 (`ValueError`).
    Invalid,
    /// An object with a repeated key (`mcp_proxy.Repeated`).
    Repeated,
}

const MAX_DEPTH: usize = 900;
/// Python 3.12 refuses to turn a string of more than this many digits into an integer.
const MAX_INT_DIGITS: usize = 4300;

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(name, _)| name == key).map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value as `serde_json` holds it, for the classifier. A float that is not finite has no JSON spelling, so it
    /// reads as null, which is no more a text, a number of the kind a schema wants or a list than the float was.
    pub fn to_value(&self) -> serde_json::Value {
        match self {
            Json::Null => serde_json::Value::Null,
            Json::Bool(flag) => serde_json::Value::Bool(*flag),
            Json::Int(digits) => serde_json::from_str(digits).unwrap_or(serde_json::Value::Null),
            Json::Float(number) => serde_json::Number::from_f64(*number).map_or(serde_json::Value::Null, serde_json::Value::Number),
            Json::Text(text) => serde_json::Value::String(text.clone()),
            Json::List(items) => serde_json::Value::Array(items.iter().map(Json::to_value).collect()),
            Json::Object(members) => serde_json::Value::Object(members.iter().map(|(key, value)| (key.clone(), value.to_value())).collect()),
        }
    }
}

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn skip_space(&mut self) {
        while matches!(self.text.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn rest_starts_with(&self, word: &str) -> bool {
        self.text[self.at..].starts_with(word.as_bytes())
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, JsonError> {
        self.at += word.len();
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError::Invalid);
        }
        match self.text.get(self.at).copied().ok_or(JsonError::Invalid)? {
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
            _ => Err(JsonError::Invalid),
        }
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.at;
        if self.text.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.text.get(self.at) {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.text.get(self.at), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(JsonError::Invalid),
        }
        let integer_end = self.at;
        let mut is_float = false;
        if self.text.get(self.at) == Some(&b'.') && matches!(self.text.get(self.at + 1), Some(b'0'..=b'9')) {
            is_float = true;
            self.at += 1;
            while matches!(self.text.get(self.at), Some(b'0'..=b'9')) {
                self.at += 1;
            }
        }
        if matches!(self.text.get(self.at), Some(b'e' | b'E')) {
            let mut probe = self.at + 1;
            if matches!(self.text.get(probe), Some(b'+' | b'-')) {
                probe += 1;
            }
            if matches!(self.text.get(probe), Some(b'0'..=b'9')) {
                is_float = true;
                while matches!(self.text.get(probe), Some(b'0'..=b'9')) {
                    probe += 1;
                }
                self.at = probe;
            }
        }
        let spelled = std::str::from_utf8(&self.text[start..self.at]).map_err(|_| JsonError::Invalid)?;
        if is_float {
            return spelled.parse::<f64>().map(Json::Float).map_err(|_| JsonError::Invalid);
        }
        let digits = &self.text[start..integer_end];
        if digits.iter().filter(|byte| byte.is_ascii_digit()).count() > MAX_INT_DIGITS {
            return Err(JsonError::Invalid);
        }
        Ok(Json::Int(if spelled == "-0" { "0".to_string() } else { spelled.to_string() }))
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(JsonError::Invalid)?;
        let mut value = 0u32;
        for byte in digits {
            value = value * 16 + (*byte as char).to_digit(16).ok_or(JsonError::Invalid)?;
        }
        self.at += 4;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let byte = *self.text.get(self.at).ok_or(JsonError::Invalid)?;
            match byte {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let escape = *self.text.get(self.at).ok_or(JsonError::Invalid)?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) && self.rest_starts_with("\\u") {
                                let resume = self.at;
                                self.at += 2;
                                let second = self.hex4()?;
                                if (0xDC00..0xE000).contains(&second) {
                                    0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                                } else {
                                    self.at = resume;
                                    first
                                }
                            } else {
                                first
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return Err(JsonError::Invalid),
                    }
                }
                0..=0x1f => return Err(JsonError::Invalid),
                _ => {
                    // the text is UTF-8 already and the run ends at an ASCII byte, so it is whole characters. Copying a
                    // run at a time keeps a long string linear (a 4 MiB line is read).
                    let run = self.text[self.at..].iter().position(|byte| matches!(byte, b'"' | b'\\' | 0..=0x1f)).unwrap_or(self.text.len() - self.at);
                    out.push_str(std::str::from_utf8(&self.text[self.at..self.at + run]).map_err(|_| JsonError::Invalid)?);
                    self.at += run;
                }
            }
        }
    }

    fn list(&mut self, depth: usize) -> Result<Json, JsonError> {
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
                _ => return Err(JsonError::Invalid),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.at += 1;
        let mut members: Vec<(String, Json)> = Vec::new();
        let mut repeated = false;
        self.skip_space();
        if self.text.get(self.at) == Some(&b'}') {
            self.at += 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.skip_space();
            if self.text.get(self.at) != Some(&b'"') {
                return Err(JsonError::Invalid);
            }
            let key = self.string()?;
            self.skip_space();
            if self.text.get(self.at) != Some(&b':') {
                return Err(JsonError::Invalid);
            }
            self.at += 1;
            self.skip_space();
            let value = self.value(depth + 1)?;
            repeated |= members.iter().any(|(held, _)| *held == key);
            members.push((key, value));
            self.skip_space();
            match self.text.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    // the hook runs when the object is complete, so a fault inside it came first
                    return if repeated { Err(JsonError::Repeated) } else { Ok(Json::Object(members)) };
                }
                _ => return Err(JsonError::Invalid),
            }
        }
    }
}

/// `parse_message`: the JSON value of one line, strict. UTF-8, one value, no repeated key in any object.
pub fn parse_message(line: &[u8]) -> Result<Json, JsonError> {
    let text = std::str::from_utf8(line).map_err(|_| JsonError::Invalid)?;
    let mut reader = Reader { text: text.as_bytes(), at: 0 };
    reader.skip_space();
    let value = reader.value(0)?;
    reader.skip_space();
    if reader.at != text.len() {
        return Err(JsonError::Invalid);
    }
    Ok(value)
}

/// `repr(float)`: the shortest text that reads back as the same number, in the notation Python picks.
pub fn float_repr(number: f64) -> String {
    if number.is_nan() {
        return "nan".to_string();
    }
    if number.is_infinite() {
        return if number > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let scientific = format!("{:e}", number.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|character| *character != '.').collect();
    let sign = if number.is_sign_negative() { "-" } else { "" };
    if number == 0.0 {
        return format!("{sign}0.0");
    }
    if !(-4..16).contains(&exponent) {
        let tail = &digits[1..];
        let fraction = if tail.is_empty() { String::new() } else { format!(".{tail}") };
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        return format!("{sign}{}{fraction}e{exponent_sign}{:02}", &digits[..1], exponent.abs());
    }
    let whole_digits = exponent + 1;
    let body = if whole_digits <= 0 {
        format!("0.{}{digits}", "0".repeat((-whole_digits) as usize))
    } else if (whole_digits as usize) >= digits.len() {
        format!("{digits}{}.0", "0".repeat(whole_digits as usize - digits.len()))
    } else {
        format!("{}.{}", &digits[..whole_digits as usize], &digits[whole_digits as usize..])
    };
    format!("{sign}{body}")
}

fn write_text(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            control if (control as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", control as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
}

fn write_value(out: &mut String, value: &Json) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Int(digits) => out.push_str(digits),
        Json::Float(number) if number.is_nan() => out.push_str("NaN"),
        Json::Float(number) if number.is_infinite() => out.push_str(if *number > 0.0 { "Infinity" } else { "-Infinity" }),
        Json::Float(number) => out.push_str(&float_repr(*number)),
        Json::Text(text) => write_text(out, text),
        Json::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            for (index, (key, item)) in members.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_text(out, key);
                out.push(':');
                write_value(out, item);
            }
            out.push('}');
        }
    }
}

/// `encode_message`: the value as one compact line with its line feed.
pub fn encode_message(value: &Json) -> Vec<u8> {
    let mut out = String::new();
    write_value(&mut out, value);
    out.push('\n');
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_are_spelled_as_python_spells_them() {
        for (number, text) in [(1.5, "1.5"), (100.0, "100.0"), (1e-7, "1e-07"), (1e22, "1e+22"), (1e16, "1e+16"), (1e15, "1000000000000000.0"),
                               (0.0001, "0.0001"), (0.00001, "1e-05"), (-0.0, "-0.0"), (123456.789, "123456.789"), (1.2345e-10, "1.2345e-10"),
                               (5e-324, "5e-324"), (1.7976931348623157e308, "1.7976931348623157e+308")] {
            assert_eq!(float_repr(number), text);
        }
    }

    #[test]
    fn a_repeat_inside_an_object_comes_before_a_fault_after_it() {
        assert_eq!(parse_message(br#"{"a":{"b":1,"b":2},"c":}"#), Err(JsonError::Repeated));
        assert_eq!(parse_message(br#"{"a":1,"a":2,"c":}"#), Err(JsonError::Invalid));
    }
}
