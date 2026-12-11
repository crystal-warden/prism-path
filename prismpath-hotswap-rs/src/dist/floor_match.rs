// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The core condition language the core floor reads, the Rust twin of `prismpath/distribution/floor_match.py` and
//! `floor_image.py`: which rule of a `policy.core` image answered a reading, and which fields and equalities a rule
//! tests. The decision itself is the reference path's. This reader only names the rule that gave it, and says None
//! wherever it cannot tell, so a rule it cannot read is never credited with an answer.

use prismpath_rs::canon2;
use serde_json::{Map, Value};

use crate::core_image::target_decision;

/// The constant a condition compares with: `["str", s]`, `["bool", b]` or `["num", n]` (`constant_value`).
pub(crate) fn constant_value(value: &Value) -> Option<Value> {
    let parts = value.as_array().filter(|parts| parts.len() == 2)?;
    match parts[0].as_str()? {
        "str" | "bool" => Some(parts[1].clone()),
        "num" => (parts[1].is_i64() || parts[1].is_u64()).then(|| parts[1].clone()),
        _ => None,
    }
}

/// The conjuncts of the whole rule: the operands of a top `and`, flattened.
pub(crate) fn rule_conjuncts(condition: &Value) -> Vec<Value> {
    match condition.as_array() {
        Some(parts) if parts.first().and_then(Value::as_str) == Some("and") => parts[1..].iter().flat_map(rule_conjuncts).collect(),
        _ => vec![condition.clone()],
    }
}

/// (field, value) of an equality test of one field against one constant, else None. A set, a range and a negation are
/// no equality (AF9).
pub(crate) fn conjunct_equality(conjunct: &Value) -> Option<(String, Value)> {
    let parts = conjunct.as_array().filter(|parts| parts.len() == 4 && parts[0] == "cmp" && parts[2] == "==")?;
    let value = constant_value(&parts[3])?;
    Some((parts[1].as_str()?.to_string(), value))
}

/// Every field a condition tests.
pub(crate) fn condition_fields(condition: &Value) -> Vec<String> {
    let Some(parts) = condition.as_array().filter(|parts| !parts.is_empty()) else { return Vec::new() };
    let tag = parts[0].as_str().unwrap_or("");
    match tag {
        "truthy" if parts.len() == 2 => parts[1].as_str().map(str::to_string).into_iter().collect(),
        "cmp" | "in" | "not in" if parts.len() >= 3 => {
            let mut out: Vec<String> = parts[1].as_str().map(str::to_string).into_iter().collect();
            let values: Vec<&Value> = if tag == "cmp" { parts[3..].iter().collect() } else { parts[2].as_array().map(|list| list.iter().collect()).unwrap_or_default() };
            for value in values {
                if let Some(pair) = value.as_array().filter(|pair| pair.first().and_then(Value::as_str) == Some("field")) {
                    if let Some(name) = pair.get(1).and_then(Value::as_str) {
                        out.push(name.to_string());
                    }
                }
            }
            out
        }
        "not" | "and" | "or" => parts[1..].iter().flat_map(condition_fields).collect(),
        _ => Vec::new(),
    }
}

/// The kind a rule's target names, `allow`, `refuse` or `escalate`.
pub(crate) fn rule_target(rule: &Value) -> Option<&'static str> {
    let target = rule.get("target").and_then(Value::as_str)?;
    target_decision(target).map(|(kind, _, _)| kind.name())
}

pub(crate) fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(members) => !members.is_empty(),
    }
}

/// A value equal to another of the same type, as `a == b and type(a) is type(b)` says it.
pub(crate) fn same_value(have: &Value, want: &Value) -> bool {
    std::mem::discriminant(have) == std::mem::discriminant(want) && have == want
}

pub(crate) fn plain_integer(value: &Value) -> Option<i64> {
    value.as_i64()
}

/// A core condition on `reading`, None where this reader cannot tell. Only the rule that answered is taken from it,
/// and the answer itself is the reference decision path's.
pub(crate) fn condition_holds(condition: &Value, reading: &Map<String, Value>) -> Option<bool> {
    let parts = condition.as_array().filter(|parts| !parts.is_empty())?;
    let tag = parts[0].as_str()?;
    match tag {
        "always" => Some(true),
        "never" => Some(false),
        "truthy" if parts.len() == 2 => reading.get(parts[1].as_str()?).map(truthy),
        "cmp" if parts.len() == 4 => {
            let value = constant_value(&parts[3])?;
            let have = reading.get(parts[1].as_str()?)?;
            let op = parts[2].as_str()?;
            if op == "==" || op == "!=" {
                return Some(same_value(have, &value) == (op == "=="));
            }
            let (have, value) = (plain_integer(have)?, plain_integer(&value)?);
            match op {
                "<" => Some(have < value),
                "<=" => Some(have <= value),
                ">" => Some(have > value),
                ">=" => Some(have >= value),
                _ => None,
            }
        }
        "in" | "not in" if parts.len() == 3 && parts[2].is_array() => {
            let have = reading.get(parts[1].as_str()?)?;
            let values: Vec<Option<Value>> = parts[2].as_array()?.iter().map(constant_value).collect();
            if values.iter().any(Option::is_none) {
                return None;
            }
            let inside = values.iter().flatten().any(|value| same_value(have, value));
            Some(inside == (tag == "in"))
        }
        "not" if parts.len() == 2 => condition_holds(&parts[1], reading).map(|inner| !inner),
        "and" | "or" => {
            let held: Vec<Option<bool>> = parts[1..].iter().map(|operand| condition_holds(operand, reading)).collect();
            if tag == "and" {
                if held.contains(&Some(false)) { Some(false) } else if held.contains(&None) { None } else { Some(true) }
            } else if held.contains(&Some(true)) {
                Some(true)
            } else if held.contains(&None) {
                None
            } else {
                Some(false)
            }
        }
        _ => None,
    }
}

pub(crate) fn rules_of(image: &[u8]) -> Option<Vec<Value>> {
    let bare = image.strip_suffix(b"\n").unwrap_or(image);
    match canon2::read(bare).ok()?.to_json() {
        Value::Object(mut members) => match members.remove("rules") {
            Some(Value::Array(rules)) => Some(rules),
            _ => None,
        },
        _ => None,
    }
}
