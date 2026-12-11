// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! canary-verify: prove the Facet leg of a canary routes exactly like the pipeline you trust.
//!
//! During a canary one source fans out to the existing JSON sink (the raw capture) and to a Facet sink
//! whose wire an aggregator decodes back to events (the decoded capture). This verifier computes, for
//! every raw event, the route the policy takes on it, and compares that with the route the decoded leg
//! carried. It checks that the two captures carry the same number of events, that every position routes
//! identically, and that the per route distributions agree. Any daylight between the legs is listed with
//! the offending events.
//!
//! Route parity alone cannot see a lost event replaced by a duplicate that takes the same route. When both
//! legs carry an event identity, strict mode requires the identities of the encodable raw events and of the
//! decoded events to be the same sequence, with no duplicate, none missing and none reordered.
//!
//! The twin of `prismpath/telemetry/canary_verify.py`, held to it by the `canary` part of
//! `telemetry_tools.json`: the exit status, the Markdown and the JSON are the Python tool's.

use std::collections::{BTreeMap, HashMap};

use prismpath_rs::{parse, V};
use prismpath_telemetry_rs::{quantizer, wire};
use serde_json::{json, Value};

use crate::{extract_reading, py_repr};

/// One run of the verifier, as the command line states it.
pub struct Config {
    pub flow: String,
    pub raw: String,
    pub decoded: String,
    pub route_node: String,
    pub route_field: String,
    pub field_paths: HashMap<String, String>,
    pub id_field: Option<String>,
    pub decoded_id_field: Option<String>,
}

pub struct Outcome {
    pub markdown: String,
    pub report: Value,
    pub parity: bool,
}

/// Why no verdict was reached. A usage error is the command line's fault and a failure is the input's.
#[derive(Debug)]
pub enum CanaryError {
    Usage(String),
    Failed(String),
}

/// How many mismatches the report lists.
const MISMATCH_LIMIT: usize = 10;
/// How many lost or duplicated identities the Markdown names.
const IDENTITY_LIMIT: usize = 10;

fn read_ndjson(path: &str) -> Result<(Vec<Value>, usize), CanaryError> {
    let text = std::fs::read_to_string(path).map_err(|error| CanaryError::Failed(format!("cannot read {path:?}: {error}")))?;
    let (mut events, mut bad) = (Vec::new(), 0usize);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match prismpath_rs::value::parse_plain(line) {
            Ok(event @ Value::Object(_)) => events.push(event),
            _ => bad += 1,
        }
    }
    Ok((events, bad))
}

/// The value at a dotted path in a raw event, `None` when any segment is absent. A JSON null is a value
/// here, as it is in Python.
fn lookup<'a>(event: &'a Value, dotted_path: &str) -> Option<&'a Value> {
    let mut value = event;
    for segment in dotted_path.split('.') {
        value = value.as_object()?.get(segment)?;
    }
    Some(value)
}

/// Python's `str` of a JSON value, which is how the report prints a route or an identity.
fn python_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => {
            let written = number.to_string();
            if written.bytes().all(|byte| byte.is_ascii_digit() || byte == b'-') {
                written
            } else {
                written.parse::<f64>().map_or(written, prismpath_rs::contract::py_float_repr)
            }
        }
        other => py_repr(&V::from_json(other)),
    }
}

/// What makes two identities the same: Python compares `1`, `1.0` and `True` as equal, so numbers and
/// booleans are keyed by value. A list or an object has no identity (Python cannot hash it).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum IdentityKey {
    Missing,
    Number(u64),
    Text(String),
}

fn identity_key(value: Option<&Value>) -> Result<IdentityKey, CanaryError> {
    let number = |value: f64| IdentityKey::Number(if value == 0.0 { 0 } else { value.to_bits() });
    match value {
        None | Some(Value::Null) => Ok(IdentityKey::Missing),
        Some(Value::Bool(flag)) => Ok(number(f64::from(u8::from(*flag)))),
        Some(Value::Number(written)) => Ok(number(written.to_string().parse::<f64>().unwrap_or(f64::NAN))),
        Some(Value::String(text)) => Ok(IdentityKey::Text(text.clone())),
        Some(_) => Err(CanaryError::Failed("an event identity must be a string, a number, a boolean or null".to_string())),
    }
}

/// An identity as the capture held it, with the key that compares it.
struct Identity {
    key: IdentityKey,
    text: String,
}

fn identity_of(value: Option<&Value>) -> Result<Identity, CanaryError> {
    Ok(Identity { key: identity_key(value)?, text: value.map_or_else(|| "None".to_string(), python_text) })
}

/// The strict comparison: the decoded identities must be the raw identities in order, each once. A lost
/// event that a duplicate stands in for keeps the route counts intact and fails here, because the lost
/// identity is missing and the duplicate's identity appears twice. An event without an identity on either
/// leg is counted, never guessed.
fn compare_identities(raw: &[Identity], decoded: &[Identity]) -> Value {
    let count_of = |identities: &[Identity], key: &IdentityKey| identities.iter().filter(|identity| &identity.key == key).count();
    let unidentified = raw.iter().chain(decoded).filter(|identity| identity.key == IdentityKey::Missing).count();
    let missing: Vec<&Identity> = raw.iter().filter(|identity| count_of(decoded, &identity.key) == 0).collect();
    let mut seen: Vec<&Identity> = Vec::new();
    for identity in decoded {
        if !seen.iter().any(|earlier| earlier.key == identity.key) {
            seen.push(identity);
        }
    }
    let mut duplicated: Vec<&Identity> =
        seen.into_iter().filter(|identity| identity.key != IdentityKey::Missing && count_of(decoded, &identity.key) > 1).collect();
    duplicated.sort_by(|left, right| left.text.cmp(&right.text));
    let extra: Vec<&Identity> = decoded.iter().filter(|identity| count_of(raw, &identity.key) == 0).collect();
    let reordered = raw.iter().zip(decoded).filter(|(raw_id, decoded_id)| raw_id.key != decoded_id.key).count();
    let ok = missing.is_empty() && duplicated.is_empty() && extra.is_empty() && unidentified == 0 && reordered == 0 && raw.len() == decoded.len();
    let texts = |identities: Vec<&Identity>| identities.into_iter().map(|identity| identity.text.clone()).collect::<Vec<_>>();
    json!({"ok": ok, "missing": texts(missing), "duplicated": texts(duplicated), "extra": texts(extra),
           "unidentified": unidentified, "reordered": reordered})
}

fn distribution(routes: &[String]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for route in routes {
        *counts.entry(route.clone()).or_default() += 1;
    }
    counts
}

fn plural_mark(count: usize) -> &'static str {
    if count == MISMATCH_LIMIT {
        "+"
    } else {
        ""
    }
}

/// Everything the legs were compared on, before any wording.
struct Comparison {
    raw_events: usize,
    decoded_events: usize,
    raw_bad: usize,
    decoded_bad: usize,
    unencodable: usize,
    expected: Vec<String>,
    got: Vec<String>,
    mismatches: Vec<(usize, String, String)>,
    identity: Option<Value>,
    parity: bool,
}

fn compare(config: &Config) -> Result<Comparison, CanaryError> {
    let flow_text = std::fs::read_to_string(&config.flow).map_err(|error| CanaryError::Failed(format!("cannot read flow {:?}: {error}", config.flow)))?;
    let graph = parse(&flow_text);
    let parts = quantizer::build_partitions(&graph).map_err(|reason| {
        CanaryError::Failed(format!("NOT READY: policy {:?} cannot be carried by the codec: {reason}", config.flow))
    })?;
    if !wire::decision_nodes(&graph).contains(&config.route_node) {
        return Err(CanaryError::Usage(format!("--route-node {:?} is not a decision node of the flow", config.route_node)));
    }
    let order = wire::order(&parts);
    let (raw, raw_bad) = read_ndjson(&config.raw)?;
    let (decoded, decoded_bad) = read_ndjson(&config.decoded)?;

    // One entry per raw event: its route, or None where the encoder would drop it and no decoded twin exists.
    let mut expected_by_event: Vec<Option<String>> = Vec::new();
    let mut unencodable = 0usize;
    for event in &raw {
        let (reading, missing) = extract_reading(event, &order, &config.field_paths);
        if !missing.is_empty() || wire::encode_reading(&parts, &reading).is_err() {
            unencodable += 1;
            expected_by_event.push(None);
            continue;
        }
        expected_by_event.push(Some(wire::route_node(&graph, &config.route_node, &reading).unwrap_or_else(|| "(no match)".to_string())));
    }
    let expected: Vec<String> = expected_by_event.iter().flatten().cloned().collect();
    let got: Vec<String> = decoded.iter().map(|event| event.get(&config.route_field).map_or_else(|| "(absent)".to_string(), python_text)).collect();

    let identity = match &config.id_field {
        None => None,
        Some(id_field) => {
            let decoded_field = config.decoded_id_field.clone().unwrap_or_else(|| id_field.rsplit('.').next().unwrap_or_default().to_string());
            let raw_ids = raw
                .iter()
                .zip(&expected_by_event)
                .filter(|(_, route)| route.is_some())
                .map(|(event, _)| identity_of(lookup(event, id_field)))
                .collect::<Result<Vec<_>, _>>()?;
            let decoded_ids = decoded.iter().map(|event| identity_of(event.get(&decoded_field))).collect::<Result<Vec<_>, _>>()?;
            Some(compare_identities(&raw_ids, &decoded_ids))
        }
    };

    let mismatches: Vec<(usize, String, String)> = expected
        .iter()
        .zip(&got)
        .enumerate()
        .filter(|(_, (wanted, carried))| wanted != carried)
        .map(|(position, (wanted, carried))| (position, wanted.clone(), carried.clone()))
        .take(MISMATCH_LIMIT)
        .collect();
    let parity = mismatches.is_empty()
        && expected.len() == got.len()
        && distribution(&expected) == distribution(&got)
        && !expected.is_empty()
        && raw_bad == 0
        && decoded_bad == 0
        && identity.as_ref().is_none_or(|identity| identity["ok"] == true);
    Ok(Comparison {
        raw_events: raw.len(),
        decoded_events: decoded.len(),
        raw_bad,
        decoded_bad,
        unencodable,
        expected,
        got,
        mismatches,
        identity,
        parity,
    })
}

fn identity_lines(config: &Config, identity: &Value) -> Vec<String> {
    let id_field = config.id_field.as_deref().unwrap_or_default();
    let list = |name: &str| identity[name].as_array().map(|items| items.iter().map(|item| item.as_str().unwrap_or_default().to_string()).collect::<Vec<_>>()).unwrap_or_default();
    let (missing, duplicated) = (list("missing"), list("duplicated"));
    let verdict = if identity["ok"] == true {
        "every decoded event is the raw event at the same position, none lost, none duplicated.".to_string()
    } else {
        format!(
            "{} lost, {} duplicated, {} without identity, {} out of sequence.",
            missing.len(),
            duplicated.len(),
            identity["unidentified"],
            identity["reordered"]
        )
    };
    let mut md = vec![format!("**IDENTITY** (strict mode on `{id_field}`): {verdict}")];
    md.extend(missing.iter().take(IDENTITY_LIMIT).map(|identifier| format!("- raw event `{identifier}` has no decoded twin")));
    md.extend(duplicated.iter().take(IDENTITY_LIMIT).map(|identifier| format!("- decoded identity `{identifier}` appears more than once")));
    md.push(String::new());
    md
}

fn markdown(config: &Config, comparison: &Comparison) -> String {
    let flow_name = std::path::Path::new(&config.flow).file_name().map_or_else(|| config.flow.clone(), |name| name.to_string_lossy().into_owned());
    let count_drift = comparison.expected.len() as i64 - comparison.got.len() as i64;
    let raw_note = if comparison.raw_bad > 0 { format!(" ({} unparseable lines)", comparison.raw_bad) } else { String::new() };
    let unencodable_note = if comparison.unencodable > 0 {
        format!(", {} not encodable (no decoded twin expected)", comparison.unencodable)
    } else {
        String::new()
    };
    let decoded_note = if comparison.decoded_bad > 0 { format!(" ({} unparseable lines)", comparison.decoded_bad) } else { String::new() };
    let mut md = vec![
        format!("# canary-verify: {flow_name} at `{}`", config.route_node),
        String::new(),
        format!("- raw leg: {} events{raw_note}{unencodable_note}", comparison.raw_events),
        format!("- decoded leg: {} events{decoded_note}", comparison.decoded_events),
        String::new(),
    ];
    if count_drift != 0 {
        md.push(format!(
            "**COUNT DRIFT**: {} encodable raw events vs {} decoded ({count_drift:+}). Positional comparison below covers the overlap; look for drops or a reconnect between the legs.",
            comparison.expected.len(),
            comparison.got.len()
        ));
        md.push(String::new());
    }
    md.push("| route | raw leg | decoded leg |".to_string());
    md.push("|---|---|---|".to_string());
    let (expected, got) = (distribution(&comparison.expected), distribution(&comparison.got));
    let mut routes: Vec<&String> = expected.keys().chain(got.keys()).collect();
    routes.sort();
    routes.dedup();
    for route in routes {
        let (raw_count, decoded_count) = (expected.get(route).copied().unwrap_or(0), got.get(route).copied().unwrap_or(0));
        let flag = if raw_count == decoded_count { "" } else { "  <-- differs" };
        md.push(format!("| `{route}` | {raw_count} | {decoded_count}{flag} |"));
    }
    md.push(String::new());
    if !comparison.mismatches.is_empty() {
        md.push(format!(
            "**{}{} POSITIONAL MISMATCHES** (first shown; usual causes: flow version skew between the legs, an unpinned policy edited on one side, or field_paths that differ from the encoder's):",
            comparison.mismatches.len(),
            plural_mark(comparison.mismatches.len())
        ));
        for (position, wanted, carried) in &comparison.mismatches {
            md.push(format!("- event {position}: raw leg routes `{wanted}`, decoded leg carried `{carried}`"));
        }
        md.push(String::new());
    }
    if let Some(identity) = &comparison.identity {
        md.extend(identity_lines(config, identity));
    }
    md.push(if comparison.parity {
        "**PARITY.** Every decoded route matches the raw leg; the Facet wire is carrying your decisions faithfully.".to_string()
    } else {
        "**NO PARITY.** Do not cut over; resolve the findings above and rerun.".to_string()
    });
    md.join("\n")
}

fn report(config: &Config, comparison: &Comparison) -> Value {
    let counts = |routes: &[String]| Value::Object(distribution(routes).into_iter().map(|(route, count)| (route, json!(count))).collect());
    let mismatches: Vec<Value> = comparison
        .mismatches
        .iter()
        .map(|(position, wanted, carried)| json!({"position": position, "expected": wanted, "decoded": carried}))
        .collect();
    json!({
        "flow": config.flow, "route_node": config.route_node,
        "raw_events": comparison.raw_events, "decoded_events": comparison.decoded_events,
        "unencodable_raw": comparison.unencodable,
        "count_drift": comparison.expected.len() as i64 - comparison.got.len() as i64,
        "raw_distribution": counts(&comparison.expected), "decoded_distribution": counts(&comparison.got),
        "mismatches": mismatches, "identity": comparison.identity, "parity": comparison.parity,
    })
}

/// Compares the two captures and says whether the Facet leg routes as the raw leg does.
pub fn run(config: &Config) -> Result<Outcome, CanaryError> {
    let comparison = compare(config)?;
    Ok(Outcome { markdown: markdown(config, &comparison), report: report(config, &comparison), parity: comparison.parity })
}
