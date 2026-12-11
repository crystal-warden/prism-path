// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What a rule says of a reading some of whose fields are not assigned yet (`prismpath/agent/profile_search.py`,
//! `partial_holds` and `condition_names`). The profile compiler walks a policy's reading domain one field at a time
//! and stops below a subtree the rules already settle, so it needs the rule's answer under three values: true for
//! every completion of the reading, false for every one, or not settled.
//!
//! The reading is a map of the assigned fields, and `unknown` names the fields left out of it. A name outside
//! `unknown` is read from the map (an absent one reads as null, as it does in the predicate evaluator). `and`, `or`
//! and `not` combine the three values the way Kleene logic does, and anything else that reads an unknown field is
//! not settled. An expression that reads no unknown field is evaluated by the evaluator itself, so what it says is
//! the evaluator's answer and a failure of the evaluator is not settled.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::condition::{check_predicate, ev_node, expr_of, is_deterministic, parse_expr, py_truthy, Ast, ALWAYS, NEVER};
use crate::value::Value;

/// How a condition reads at a partial reading.
enum Shape {
    /// A rule the screen skips because it is not deterministic: it never fires.
    Skipped,
    Constant(bool),
    /// A condition the static check flags, unknown everywhere.
    Opaque,
    Expression(Ast),
}

fn shape_of(condition: &str) -> Shape {
    if !is_deterministic(condition) {
        return Shape::Skipped;
    }
    let expression = expr_of(condition);
    let lowered = expression.to_lowercase();
    if ALWAYS.contains(&lowered.as_str()) || NEVER.contains(&lowered.as_str()) {
        return Shape::Constant(ALWAYS.contains(&lowered.as_str()));
    }
    if !check_predicate(condition).is_empty() {
        return Shape::Opaque;
    }
    parse_expr(&expression).map_or(Shape::Opaque, Shape::Expression)
}

fn collect_names<'a>(node: &'a Ast, into: &mut BTreeSet<&'a str>) {
    match node {
        Ast::Const(..) => {}
        Ast::Name(name) => {
            into.insert(name);
        }
        Ast::And(items) | Ast::Or(items) | Ast::List(items) => items.iter().for_each(|item| collect_names(item, into)),
        Ast::Not(inner) => collect_names(inner, into),
        Ast::Cmp { left, rights, .. } => {
            collect_names(left, into);
            rights.iter().for_each(|item| collect_names(item, into));
        }
    }
}

fn reads_unknown(node: &Ast, unknown: &HashSet<String>) -> bool {
    let mut names = BTreeSet::new();
    collect_names(node, &mut names);
    names.iter().any(|name| unknown.contains(*name))
}

/// True, false, or None for unknown: what the evaluator gives `node` for every value of the unknown names.
fn truth(node: &Ast, reading: &HashMap<String, Value>, unknown: &HashSet<String>) -> Option<bool> {
    if !reads_unknown(node, unknown) {
        return ev_node(node, reading, 0).ok().map(|value| py_truthy(&value));
    }
    match node {
        Ast::And(operands) | Ast::Or(operands) => {
            let parts: Vec<Option<bool>> = operands.iter().map(|operand| truth(operand, reading, unknown)).collect();
            let (settled, other) = if matches!(node, Ast::And(_)) { (false, true) } else { (true, false) };
            if parts.contains(&Some(settled)) {
                return Some(settled);
            }
            if parts.iter().all(|part| *part == Some(other)) {
                Some(other)
            } else {
                None
            }
        }
        Ast::Not(inner) => truth(inner, reading, unknown).map(|settled| !settled),
        _ => None,
    }
}

/// Whether the condition holds for every completion of `reading` over the `unknown` names (`Some(true)`), for none
/// (`Some(false)`), or is not settled (`None`). A condition the screen skips answers false, since it never fires.
pub fn partial_holds(condition: &str, reading: &HashMap<String, Value>, unknown: &HashSet<String>) -> Option<bool> {
    match shape_of(condition) {
        Shape::Skipped => Some(false),
        Shape::Constant(value) => Some(value),
        Shape::Opaque => None,
        Shape::Expression(tree) => truth(&tree, reading, unknown),
    }
}

/// The names a condition reads, sorted, so the walk assigns the fields an open rule needs next. A condition that is
/// not an expression reads none.
pub fn condition_names(condition: &str) -> Vec<String> {
    match shape_of(condition) {
        Shape::Expression(tree) => {
            let mut names = BTreeSet::new();
            collect_names(&tree, &mut names);
            names.into_iter().map(str::to_string).collect()
        }
        _ => Vec::new(),
    }
}
