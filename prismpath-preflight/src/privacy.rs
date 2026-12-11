// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The privacy audit of `--privacy`: measured, not asserted.
//!
//! Two questions about what a Facet frame reveals, both answered from the codebook alone. The
//! reconstruction bound asks how precisely a raw value can be recovered from the cell the wire carries:
//! wide cells hide it and singleton cells leak it. The aggregation asks how many joint input cells
//! produce each route at each decision node: a route produced by many cells hides which inputs made it
//! (information theoretic, so it holds even against a holder of the policy), and one produced by a single
//! cell pins them.
//!
//! The scope is a single decision's reading of a field value. It does not measure what the decision
//! stream reveals over time (timing, activity level, transition patterns), and the report says so. The
//! twin of `_reconstruction_bound` and `_aggregation_privacy` in `prismpath/telemetry/preflight.py`.

use std::collections::HashMap;

use prismpath_rs::{Graph, V};
use prismpath_telemetry_rs::quantizer::{self, FieldKind, FieldPartition};
use prismpath_telemetry_rs::wire;
use serde_json::{json, Value};

/// Past this many joint input cells the audit does not enumerate, and says so.
const ENUMERATION_CAP: u128 = 200_000;

pub const SCOPE: &str = "per-decision field-value recoverability only; does NOT measure stream/behavioral leakage \
(timing, activity level, state-transition patterns)";

/// How a field's value can be recovered from its cell.
pub enum Reconstruction {
    Boolean,
    Categorical { exact_values: usize },
    Numeric { leak: &'static str, max_bounded_width: Option<i64>, unbounded_cells: usize, singleton_cells: usize },
}

/// The routes each decision node takes across every joint input cell, each node's routes in the order the
/// enumeration met them (the report breaks a tie of counts by that order).
pub enum Aggregation {
    TooLarge { joint_cells: u128 },
    Counted { joint_cells: u128, per_node: Vec<(String, Vec<(String, usize)>)> },
}

pub struct Privacy {
    pub reconstruction: Vec<(String, Reconstruction)>,
    pub aggregation: Option<Aggregation>,
}

impl Reconstruction {
    fn note(&self) -> String {
        match self {
            Reconstruction::Boolean => "exact (1 bit): a boolean has no hidden information, the cell IS the value".to_string(),
            Reconstruction::Categorical { exact_values } => format!(
                "{exact_values} enumerated values exact; every other value collapses to the 'other' cell (an unbounded set, unrecoverable)"
            ),
            Reconstruction::Numeric { max_bounded_width: None, .. } => {
                "only a >=/< threshold is learned (all cells unbounded); the value is not recoverable".to_string()
            }
            Reconstruction::Numeric { max_bounded_width: Some(widest), unbounded_cells, singleton_cells, .. } => {
                let mut notes = vec![format!("recoverable to +/- {widest} at worst (widest bounded cell)")];
                if *singleton_cells > 0 {
                    notes.push(format!("{singleton_cells} cell(s) exact (leak the value)"));
                }
                if *unbounded_cells > 0 {
                    notes.push(format!("{unbounded_cells} unbounded cell(s) (only a threshold learned)"));
                }
                notes.join("; ")
            }
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Reconstruction::Boolean => json!({"kind": "boolean", "leak": "exact", "note": self.note()}),
            Reconstruction::Categorical { exact_values } => {
                json!({"kind": "categorical", "leak": "mixed", "exact_values": exact_values, "note": self.note()})
            }
            Reconstruction::Numeric { leak, max_bounded_width, unbounded_cells, singleton_cells } => json!({
                "kind": "numeric", "leak": leak, "max_bounded_width": max_bounded_width,
                "unbounded_cells": unbounded_cells, "singleton_cells": singleton_cells, "note": self.note()}),
        }
    }
}

fn reconstruction_bound(partition: &FieldPartition) -> Result<Reconstruction, String> {
    match partition.kind {
        FieldKind::Boolean => Ok(Reconstruction::Boolean),
        FieldKind::Categorical => {
            let exact_values = partition
                .cells
                .iter()
                .filter(|cell| cell.const_val.as_deref().is_some_and(|constant| constant != quantizer::OTHER))
                .count();
            Ok(Reconstruction::Categorical { exact_values })
        }
        FieldKind::Numeric => {
            let (mut widths, mut unbounded, mut singletons) = (Vec::new(), 0usize, 0usize);
            for (symbol, cell) in partition.cells.iter().enumerate() {
                // The absent cell of a field that allows absence has no bounds to measure. Python raises a
                // KeyError there, so the audit refuses rather than guess a width for it.
                if partition.absent_symbol == Some(symbol) {
                    return Err(format!(
                        "the privacy audit cannot measure field `{}`: its absent cell has no bounds",
                        partition.field
                    ));
                }
                match (cell.lo, cell.hi) {
                    (Some(low), Some(high)) => {
                        widths.push(high - low + 1);
                        singletons += usize::from(high == low);
                    }
                    _ => unbounded += 1,
                }
            }
            let leak = if unbounded == partition.n {
                "coarse"
            } else if singletons == partition.n {
                "exact"
            } else {
                "bounded"
            };
            Ok(Reconstruction::Numeric { leak, max_bounded_width: widths.iter().copied().max(), unbounded_cells: unbounded, singleton_cells: singletons })
        }
    }
}

/// How many joint input cells produce each route at each of `branch_nodes`. Enumerates every combination
/// of one cell per field, the last field varying fastest, as Python's `itertools.product` does.
fn aggregation(graph: &Graph, parts: &HashMap<String, FieldPartition>, order: &[String], branch_nodes: &[String]) -> Aggregation {
    let joint_cells = order.iter().fold(1u128, |total, field| total.saturating_mul(parts[field].n as u128));
    if joint_cells > ENUMERATION_CAP {
        return Aggregation::TooLarge { joint_cells };
    }
    let mut per_node: Vec<(String, Vec<(String, usize)>)> = branch_nodes.iter().map(|node| (node.clone(), Vec::new())).collect();
    let mut symbols = vec![0usize; order.len()];
    for _ in 0..joint_cells {
        let reading: HashMap<String, V> =
            order.iter().zip(&symbols).map(|(field, symbol)| (field.clone(), parts[field].representative(*symbol))).collect();
        for (node, counts) in &mut per_node {
            let route = wire::route_node(graph, node, &reading).unwrap_or_else(|| "(no match)".to_string());
            match counts.iter_mut().find(|(seen, _)| *seen == route) {
                Some((_, count)) => *count += 1,
                None => counts.push((route, 1)),
            }
        }
        for position in (0..symbols.len()).rev() {
            symbols[position] += 1;
            if symbols[position] < parts[&order[position]].n {
                break;
            }
            symbols[position] = 0;
        }
    }
    Aggregation::Counted { joint_cells, per_node }
}

/// Measures the codebook. `nodes` are the decision nodes the report covers, and only those that route to
/// more than one target are aggregated, since a node with one outcome hides nothing.
pub fn audit(graph: &Graph, parts: &HashMap<String, FieldPartition>, order: &[String], nodes: &[String]) -> Result<Privacy, String> {
    let reconstruction = order
        .iter()
        .map(|field| reconstruction_bound(&parts[field]).map(|bound| (field.clone(), bound)))
        .collect::<Result<Vec<_>, String>>()?;
    let branch_nodes: Vec<String> = nodes
        .iter()
        .filter(|node| {
            let targets: std::collections::HashSet<&str> = graph.nodes[*node].edges.iter().map(|(target, _condition)| target.as_str()).collect();
            targets.len() > 1
        })
        .cloned()
        .collect();
    let aggregation = (!branch_nodes.is_empty()).then(|| aggregation(graph, parts, order, &branch_nodes));
    Ok(Privacy { reconstruction, aggregation })
}

/// The report's `privacy_*` members.
pub fn json_members(privacy: &Privacy) -> Vec<(&'static str, Value)> {
    let reconstruction: serde_json::Map<String, Value> =
        privacy.reconstruction.iter().map(|(field, bound)| (field.clone(), bound.to_json())).collect();
    let aggregation = match &privacy.aggregation {
        None => Value::Null,
        Some(Aggregation::TooLarge { joint_cells }) => json!({"joint_cells": *joint_cells as u64, "enumerated": false}),
        Some(Aggregation::Counted { joint_cells, per_node }) => {
            let counted: serde_json::Map<String, Value> = per_node
                .iter()
                .map(|(node, counts)| (node.clone(), Value::Object(counts.iter().map(|(route, count)| (route.clone(), json!(count))).collect())))
                .collect();
            json!({"joint_cells": *joint_cells as u64, "enumerated": true, "per_node": counted})
        }
    };
    vec![("privacy_scope", json!(SCOPE)), ("privacy_reconstruction", Value::Object(reconstruction)), ("privacy_aggregation", aggregation)]
}

fn aggregation_section(joint_cells: u128, per_node: &[(String, Vec<(String, usize)>)]) -> Vec<String> {
    let mut md = vec![
        "### Aggregation (how much a route hides its inputs)".to_string(),
        String::new(),
        format!(
            "Across {joint_cells} joint input cells, how many produce each route. A route produced by many input \
cells hides which inputs made it (information theoretic, holds even against a policy holder); one produced by a \
single cell pins the inputs."
        ),
        String::new(),
    ];
    for (node, counts) in per_node {
        if counts.len() <= 1 {
            continue;
        }
        md.push(format!("from `{node}`:"));
        let worst = counts.iter().map(|(_route, count)| *count).min().unwrap_or(0);
        let mut by_count: Vec<&(String, usize)> = counts.iter().collect();
        by_count.sort_by_key(|entry| std::cmp::Reverse(entry.1)); // stable, so a tie keeps the order the routes were met in
        for (route, count) in by_count {
            let flag = if *count == worst { "  <-- most revealing" } else { "" };
            md.push(format!("- `{route}`: consistent with {count} of {joint_cells} input cells{flag}"));
        }
        md.push(String::new());
    }
    md
}

/// The `## Privacy audit` section of the Markdown report.
pub fn markdown_section(privacy: &Privacy) -> Vec<String> {
    let mut md: Vec<String> = vec![
        "## Privacy audit".into(),
        String::new(),
        "**Scope: this bounds what a single decision reveals about field _values_. It does not measure what the \
decision _stream_ reveals over time.** Timing, activity level, and state transition patterns are a behavioral \
signal that survives coarse cells, so read the numbers below as a value reconstruction bound, not a claim that \
the stream is private."
            .into(),
        String::new(),
        "### Reconstruction bound (measured, not asserted)".into(),
        String::new(),
        "How precisely a raw reading is recoverable from what the wire carries. Information loss: coarse cells \
hide, singleton cells leak."
            .into(),
        String::new(),
        "| field | recoverable to |".into(),
        "|---|---|".into(),
    ];
    for (field, bound) in &privacy.reconstruction {
        md.push(format!("| `{field}` | {} |", bound.note()));
    }
    md.push(String::new());
    match &privacy.aggregation {
        Some(Aggregation::Counted { joint_cells, per_node }) => md.extend(aggregation_section(*joint_cells, per_node)),
        Some(Aggregation::TooLarge { joint_cells }) => md.extend([
            "### Aggregation".to_string(),
            String::new(),
            format!(
                "Joint input space is {joint_cells} cells, too large to enumerate here (a coarse policy would be small; \
a large space means fine cells, which leak more, not less)."
            ),
            String::new(),
        ]),
        None => {}
    }
    md
}
