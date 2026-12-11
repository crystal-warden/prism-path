// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! An image's canonical rendering as the flow text the kernels parse, the port of
//! `prismpath.kernel.core_render.render` with no random source (every choice takes its plainest spelling),
//! or None for an image with no faithful rendering. A run stores this text beside each image, and `verify`
//! refuses a run whose stored flow is not it: the decisions come from the flow, so a flow edited away from
//! the signed image would decide a policy the authority never signed. `core_evidence render` prints it for
//! every case, so the Python suite holds the two renderings equal.

use prismpath_rs::canon2::{self, Doc};

const FORMAT: &str = "prismpath.core/1";
const START: &str = "core_decision";
const ALWAYS: [&str; 6] = ["always", "true", "else", "otherwise", "default", "_"];
const NEVER: [&str; 2] = ["false", "never"];
const OPERATORS: [&str; 6] = ["<", "<=", ">", ">=", "==", "!="];
const BREAKS: [char; 10] = ['\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}'];

/// An image with no faithful rendering (`core_render.Unrenderable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unrenderable;

type R = Result<String, Unrenderable>;

fn ident(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn name_of(doc: &Doc) -> R {
    match doc {
        Doc::Str(name) if ident(name) => Ok(name.clone()),
        _ => Err(Unrenderable),
    }
}

fn py_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        let code = ch as u32;
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ if code < 0x20 || code == 0x7f || code == 0x85 || code == 0x2028 || code == 0x2029 => {
                out.push_str(&if code < 0x100 { format!("\\x{code:02x}") } else { format!("\\u{code:04x}") })
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// `-?[1-9][0-9]*`
fn plain_integer(text: &str) -> bool {
    let body = text.strip_prefix('-').unwrap_or(text);
    body.as_bytes().first().is_some_and(|first| (b'1'..=b'9').contains(first)) && digits(body) 
}

/// `[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?`
fn decimal(text: &str) -> bool {
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(at) => (&body[..at], Some(&body[at + 1..])),
        None => (body, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((whole, fraction)) => (digits(whole) && (fraction.is_empty() || digits(fraction))) || (whole.is_empty() && digits(fraction)),
        None => digits(mantissa),
    };
    let exponent_ok = exponent.is_none_or(|exp| digits(exp.strip_prefix(['+', '-']).unwrap_or(exp)));
    mantissa_ok && exponent_ok
}

fn constant(k: &Doc) -> R {
    let Doc::Arr(items) = k else { return Err(Unrenderable) };
    let Some(Doc::Str(tag)) = items.first() else { return Err(Unrenderable) };
    match (tag.as_str(), &items[1..]) {
        ("num", [Doc::Int(value)]) => Ok(value.to_string()),
        ("num", [Doc::Str(value)]) if plain_integer(value) || (decimal(value) && value.contains(['.', 'e', 'E'])) => Ok(value.clone()),
        ("bool", [Doc::Bool(value)]) => Ok(if *value { "True" } else { "False" }.to_string()),
        ("str", [Doc::Str(value)]) => Ok(py_string(value)),
        ("none", []) => Ok("None".to_string()),
        ("field", [Doc::Str(name)]) if ident(name) => Ok(name.clone()),
        _ => Err(Unrenderable),
    }
}

fn is_junction(doc: &Doc) -> bool {
    matches!(doc, Doc::Arr(items) if matches!(items.first(), Some(Doc::Str(tag)) if tag == "and" || tag == "or"))
}

fn condition(c: &Doc, top: bool) -> R {
    let Doc::Arr(items) = c else { return Err(Unrenderable) };
    let Some(Doc::Str(tag)) = items.first() else { return Err(Unrenderable) };
    match tag.as_str() {
        "truthy" if items.len() == 2 => {
            let name = name_of(&items[1])?;
            let lower = name.to_lowercase();
            Ok(if top && (ALWAYS.contains(&lower.as_str()) || NEVER.contains(&lower.as_str())) { format!("({name})") } else { name })
        }
        "cmp" if items.len() == 4 && matches!(items[2], Doc::Str(_)) => {
            let Doc::Str(op) = &items[2] else { unreachable!() };
            if !OPERATORS.contains(&op.as_str()) {
                return Err(Unrenderable);
            }
            let name = name_of(&items[1])?;
            Ok(format!("{name} {op} {}", constant(&items[3])?))
        }
        "in" | "not in" if items.len() == 3 && matches!(items[2], Doc::Arr(_)) => {
            let name = name_of(&items[1])?;
            let Doc::Arr(set) = &items[2] else { unreachable!() };
            let members = set.iter().map(constant).collect::<Result<Vec<_>, _>>()?;
            Ok(format!("{name} {tag} [{}]", members.join(", ")))
        }
        "not" if items.len() == 2 => {
            let inner = condition(&items[1], false)?;
            Ok(if is_junction(&items[1]) { format!("not ({inner})") } else { format!("not {inner}") })
        }
        "and" | "or" if items.len() >= 3 => {
            let parts = items[1..]
                .iter()
                .map(|operand| condition(operand, false).map(|text| if is_junction(operand) { format!("({text})") } else { text }))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(parts.join(&format!(" {tag} ")))
        }
        _ => Err(Unrenderable),
    }
}

fn member<'a>(members: &'a [(String, Doc)], key: &str) -> Option<&'a Doc> {
    members.iter().find(|(name, _)| name == key).map(|(_, value)| value)
}

fn python_space(ch: char) -> bool {
    ch.is_whitespace() || ('\x1c'..='\x1f').contains(&ch)
}

/// The canonical rendering of a canon/2 document in the core's abstract syntax, or Err.
pub fn render(doc: &Doc) -> R {
    let Doc::Obj(members) = doc else { return Err(Unrenderable) };
    let mut keys: Vec<&str> = members.iter().map(|(key, _)| key.as_str()).collect();
    keys.sort_unstable();
    if keys != ["fields", "format", "rules"] || member(members, "format") != Some(&Doc::Str(FORMAT.to_string())) {
        return Err(Unrenderable);
    }
    let (Some(Doc::Obj(fields)), Some(Doc::Arr(rules))) = (member(members, "fields"), member(members, "rules")) else { return Err(Unrenderable) };
    let mut lines = vec!["---".to_string(), "name: core".to_string(), format!("start: {START}")];
    for (name, definition) in fields {
        let Doc::Str(definition) = definition else { return Err(Unrenderable) };
        if name.is_empty() || name.contains(':') || name.chars().chain(definition.chars()).any(|ch| BREAKS.contains(&ch))
            || name.trim_matches(python_space) != name || name.starts_with('-')
        {
            return Err(Unrenderable);
        }
        lines.push(format!("field.{name}: {definition}"));
    }
    lines.push("---".to_string());
    lines.push(format!("## {START}"));
    let mut targets: Vec<String> = Vec::new();
    for rule in rules {
        let Doc::Obj(parts) = rule else { return Err(Unrenderable) };
        let mut keys: Vec<&str> = parts.iter().map(|(key, _)| key.as_str()).collect();
        keys.sort_unstable();
        let (Some(Doc::Str(target)), Some(when)) = (member(parts, "target"), member(parts, "when")) else { return Err(Unrenderable) };
        if keys != ["target", "when"] || target.is_empty() || !target.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-') {
            return Err(Unrenderable);
        }
        let single = |word: &str| matches!(when, Doc::Arr(items) if items.len() == 1 && items[0] == Doc::Str(word.to_string()));
        let cond = if single("always") {
            "always".to_string()
        } else if single("never") {
            "never".to_string()
        } else {
            format!("when {}", condition(when, true)?)
        };
        lines.push(format!("-> {target}: {cond}"));
        let lower = target.to_lowercase();
        if lower != START && !targets.contains(&lower) {
            targets.push(lower);
        }
    }
    for target in targets {
        lines.push(format!("## {target}"));
    }
    Ok(lines.join("\n") + "\n")
}

/// The canonical flow of an image's bytes, or None when it has none (unreadable or unrenderable).
pub fn flow_of(image: &[u8]) -> Option<String> {
    render(&canon2::read(image).ok()?).ok()
}
