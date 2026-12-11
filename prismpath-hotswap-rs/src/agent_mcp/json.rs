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
//! The reader is the one in `prismpath_rs::reading::pyjson`, with the options that refuse a repeated key and an integer
//! of more than 4300 digits. A string with a lone surrogate escape cannot be held in a Rust string, so it reads as
//! U+FFFD. Nesting deeper than 900 is refused, where Python raises `RecursionError` near its own limit.

pub use prismpath_rs::reading::pyjson::Json;
use prismpath_rs::reading::pyjson::{self, FaultKind, Options};

/// Why a line is not one JSON value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    /// Not one JSON value in UTF-8 (`ValueError`).
    Invalid,
    /// An object with a repeated key (`mcp_proxy.Repeated`).
    Repeated,
}

/// The value as `serde_json` holds it, for the classifier. A float that is not finite has no JSON spelling, so it
/// reads as null, which is no more a text, a number of the kind a schema wants or a list than the float was.
pub fn to_value(json: &Json) -> serde_json::Value {
    match json {
        Json::Null => serde_json::Value::Null,
        Json::Bool(flag) => serde_json::Value::Bool(*flag),
        Json::Int(digits) => serde_json::from_str(digits).unwrap_or(serde_json::Value::Null),
        Json::Float(number) => serde_json::Number::from_f64(*number).map_or(serde_json::Value::Null, serde_json::Value::Number),
        Json::Text(text) => serde_json::Value::String(text.clone()),
        Json::List(items) => serde_json::Value::Array(items.iter().map(to_value).collect()),
        Json::Object(members) => serde_json::Value::Object(members.iter().map(|(key, value)| (key.clone(), to_value(value))).collect()),
    }
}

/// `parse_message`: the JSON value of one line, strict. UTF-8, one value, no repeated key in any object.
pub fn parse_message(line: &[u8]) -> Result<Json, JsonError> {
    let text = std::str::from_utf8(line).map_err(|_| JsonError::Invalid)?;
    match pyjson::read(text, &Options::PROXY_LINE) {
        Ok(reading) => Ok(reading.value),
        Err(fault) if fault.kind == FaultKind::RepeatedKey => Err(JsonError::Repeated),
        Err(_) => Err(JsonError::Invalid),
    }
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
