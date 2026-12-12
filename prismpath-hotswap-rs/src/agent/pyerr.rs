// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What Python says when the hook input does not read: `bytes.decode("utf-8")`, `json.loads` and `repr`, with the
//! words and the positions of CPython 3.12.
//!
//! A hook that cannot read its input answers deny with the error's own text (`decide.hook`, through `home.detail`),
//! so the second implementation has to say the same words. The JSON reader is the one in `prismpath_rs::reading::pyjson`,
//! since `serde_json` words its errors another way and refuses what Python reads (`NaN`, `Infinity`).
//!
//! Two things a Rust string and a `serde_json` value cannot hold are met here and handed back to the caller. A lone
//! surrogate escape (`"\ud800"`) reads as U+FFFD with `lone_surrogate` set, so the caller can refuse the input
//! rather than decide a string that is not the one Python read. A number that is `NaN` or infinite reads as 0.

use prismpath_rs::reading::pyjson::{self, Json, Options};
use prismpath_rs::reading::pystr;
use serde_json::{Map, Number, Value};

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

/// A number as a hook input holds it. An integer past 64 bits is still a number to every reader of a hook input, and
/// one that is not finite reads as 0.
fn number_of(value: f64) -> Value {
    Number::from_f64(value).map_or_else(|| Value::Number(0.into()), Value::Number)
}

fn to_value(json: &Json) -> Value {
    match json {
        Json::Null => Value::Null,
        Json::Bool(flag) => Value::Bool(*flag),
        Json::Int(digits) => {
            if let Ok(integer) = digits.parse::<i64>() {
                Value::Number(integer.into())
            } else if let Ok(integer) = digits.parse::<u64>() {
                Value::Number(integer.into())
            } else {
                number_of(digits.parse::<f64>().unwrap_or(0.0))
            }
        }
        Json::Float(number) => number_of(*number),
        Json::Text(text) => Value::String(text.clone()),
        Json::List(items) => Value::Array(items.iter().map(to_value).collect()),
        Json::Object(members) => {
            let mut map = Map::new();
            for (key, member) in members {
                map.insert(key.clone(), to_value(member));
            }
            Value::Object(map)
        }
    }
}

/// `json.loads(text)` as CPython 3.12 reads it, or the text of the `JSONDecodeError` it raises.
pub fn loads(text: &str) -> Result<Parsed, String> {
    let reading = pyjson::read(text, &Options::HOOK_INPUT).map_err(|fault| fault.python_message(text))?;
    Ok(Parsed { value: to_value(&reading.value), lone_surrogate: reading.lone_surrogate })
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
