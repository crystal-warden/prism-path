// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The predicate profile behind a Facet symbol, the first rung of escalation.
//!
//! A symbol on the wire is a cell index. When a consumer needs to look closer, the first rung is not raw
//! data but this: the cell's full membership, the policy atoms that cut that field's domain, and each
//! atom's truth over the cell. Everything in it comes from the signed policy, and nothing is transmitted,
//! retained or invented. The twin of `prismpath/telemetry/predicate_profile.py`, held to it by the
//! `profile` part of `telemetry_tools.json`.

use std::collections::HashMap;

use prismpath_rs::{canon2, Graph, V};
use serde_json::{json, Value};

use crate::quantizer::{self, Atom, AtomConst, Cell, FieldKind, FieldPartition};

/// Why a profile was not made. Each variant is the exception the reference raises, so a request for a
/// cell the policy does not have is refused, never answered with a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// The policy never routes on this field (`KeyError`).
    UnknownField(String),
    /// The symbol is not a cell of the field's partition (`IndexError`).
    SymbolOutsidePartition { field: String, symbol: i64, cells: usize },
    /// An atom compares an order with a value that has none, as an ordering atom does with the absent
    /// cell (`TypeError`).
    NotComparable { field: String, symbol: i64, op: String },
    /// The flow's conditions are outside what the codec carries, so its atoms are not defined.
    NoAtoms(String),
}

impl std::fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProfileError::UnknownField(field) => write!(formatter, "{field}: the policy never routes on this field"),
            ProfileError::SymbolOutsidePartition { field, symbol, cells } => {
                write!(formatter, "{field}: symbol {symbol} outside partition (n={cells})")
            }
            ProfileError::NotComparable { field, symbol, op } => {
                write!(formatter, "{field}: symbol {symbol} has no order to compare with `{op}`")
            }
            ProfileError::NoAtoms(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for ProfileError {}

fn kind_name(kind: &FieldKind) -> &'static str {
    match kind {
        FieldKind::Numeric => "numeric",
        FieldKind::Boolean => "boolean",
        FieldKind::Categorical => "categorical",
    }
}

/// The number a value stands for in a comparison. A boolean is 0 or 1, as the engine compares it.
fn as_number(value: &V) -> Option<f64> {
    match value {
        V::Num(number) => Some(*number),
        V::Bool(flag) => Some(f64::from(u8::from(*flag))),
        _ => None,
    }
}

fn constant_number(constant: &AtomConst) -> Option<f64> {
    match constant {
        AtomConst::Num(number) => Some(*number as f64),
        AtomConst::Bool(flag) => Some(f64::from(u8::from(*flag))),
        _ => None,
    }
}

/// Python's `==` between a representative and a scalar constant: numbers and booleans by value, strings
/// by text, None with None, and nothing else.
fn equals(value: &V, constant: &AtomConst) -> bool {
    match (value, constant) {
        (V::Null, AtomConst::None) => true,
        (V::Str(text), AtomConst::Str(other)) => text == other,
        (value, constant) => match (as_number(value), constant_number(constant)) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        },
    }
}

/// Python's `<`, `<=`, `>` and `>=`. A number orders with a number and text with text, and any other
/// pair has no order, which Python raises as a `TypeError`.
fn ordered(op: &str, value: &V, constant: &AtomConst) -> Option<bool> {
    let ordering = match (value, constant) {
        (V::Str(text), AtomConst::Str(other)) => text.chars().cmp(other.chars()),
        (value, constant) => as_number(value)?.partial_cmp(&constant_number(constant)?)?,
    };
    Some(match op {
        "<" => ordering.is_lt(),
        "<=" => ordering.is_le(),
        ">" => ordering.is_gt(),
        _ => ordering.is_ge(),
    })
}

fn truthy(value: &V) -> bool {
    match value {
        V::Null | V::Ellipsis => false,
        V::Bool(flag) => *flag,
        V::Num(number) => *number != 0.0,
        V::Str(text) => !text.is_empty(),
        V::List(items) => !items.is_empty(),
        V::Obj(members) => !members.is_empty(),
    }
}

/// Whether `value OP constant` holds, the quantizer's own evaluator for any representative, or `None`
/// where Python raises because the two have no order.
pub fn atom_truth(op: &str, constant: &AtomConst, value: &V) -> Option<bool> {
    match op {
        "<" | "<=" | ">" | ">=" => ordered(op, value, constant),
        "==" => Some(equals(value, constant)),
        "!=" => Some(!equals(value, constant)),
        "in" => Some(constant.flat_consts().iter().any(|member| equals(value, member))),
        "not in" => Some(!constant.flat_consts().iter().any(|member| equals(value, member))),
        "truthy" => Some(truthy(value)),
        _ => None,
    }
}

fn constant_json(constant: &AtomConst) -> Value {
    match constant {
        AtomConst::None => Value::Null,
        AtomConst::Bool(flag) => json!(flag),
        AtomConst::Num(number) => json!(number),
        AtomConst::Str(text) => json!(text),
        AtomConst::List(members) => Value::Array(members.iter().map(constant_json).collect()),
    }
}

/// The cell as the reference's dictionary holds it: the membership fields of its kind and the
/// representative, and for the absent cell only the mark that says so.
fn cell_json(partition: &FieldPartition, symbol: usize, cell: &Cell) -> Value {
    if partition.absent_symbol == Some(symbol) {
        return json!({"rep": Value::Null, "absent": true});
    }
    match partition.kind {
        FieldKind::Numeric => json!({"lo": cell.lo, "hi": cell.hi, "rep": cell.rep.to_json()}),
        FieldKind::Boolean => json!({"rep": cell.rep.to_json()}),
        FieldKind::Categorical => json!({"const": cell.const_val, "rep": cell.rep.to_json()}),
    }
}

fn atom_json(atom: &Atom, truth: bool) -> Value {
    json!({"op": atom.op, "const": constant_json(&atom.const_val), "truth": truth})
}

/// The fuller predicate profile behind `(field, symbol)`, derived from the signed policy. A field the
/// policy never routes on and a symbol outside the field's partition are refused, because a profile
/// request must never invent a cell.
pub fn cell_profile(
    graph: &Graph,
    parts: &HashMap<String, FieldPartition>,
    field: &str,
    symbol: i64,
) -> Result<Value, ProfileError> {
    let partition = parts.get(field).ok_or_else(|| ProfileError::UnknownField(field.to_string()))?;
    let index = usize::try_from(symbol)
        .ok()
        .filter(|index| *index < partition.n)
        .ok_or_else(|| ProfileError::SymbolOutsidePartition { field: field.to_string(), symbol, cells: partition.n })?;
    let cell = &partition.cells[index];
    let all_atoms = quantizer::extract_flow_atoms(graph).map_err(ProfileError::NoAtoms)?;
    let mut atoms = Vec::new();
    for atom in all_atoms.get(field).map(Vec::as_slice).unwrap_or_default() {
        let truth = atom_truth(&atom.op, &atom.const_val, &cell.rep).ok_or_else(|| ProfileError::NotComparable {
            field: field.to_string(),
            symbol,
            op: atom.op.clone(),
        })?;
        atoms.push(atom_json(atom, truth));
    }
    Ok(json!({
        "field": field,
        "kind": kind_name(&partition.kind),
        "symbol": symbol,
        "n_cells": partition.n,
        "cell": cell_json(partition, index, cell),
        "atoms": atoms,
    }))
}

/// The canonical serialized size of a profile, the measured cost of promoting one symbol to it. A symbol
/// costs a few bits and its profile tens of bytes, and that ratio is the price of the first rung.
pub fn profile_wire_bytes(profile: &Value) -> Result<usize, canon2::Canon2Error> {
    canon2::write_json(profile).map(|bytes| bytes.len())
}
