// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The zone information point of a reading: the question the classifier asks it, and the evidence fields built from its answers.
//!
//! In Python the information point is an object (`prismpath/ports/information.py`) that the classifier asks through
//! `reach`, `contract_of`, `facts` and `reach_names`, and tells through `note_unknown`. Here it is the trait
//! [`InformationPoint`]. A method returns `None` where the Python object has no such attribute, and `Err` where it raises,
//! and an answer is a JSON value because Python checks the type of what it is given and a point may answer anything.
//! The functions below are `zone_evidence_details`, `zone_of` and the three `clean_*` of `classifier.py`, held to Python by
//! the zone corpus (`prismpath/portable/conformance/disk.json`).

use serde_json::{Map, Value};

use super::classify::{git_changing, is_integer, path_like_args, path_ok};
use super::{Reading, Zones};
use super::Raised;

/// An information point that raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InformationPointFailure;

/// What `InformationPoint.facts` returns: the reading fields it supplies, the names reached and its statistics.
#[derive(Debug, Clone)]
pub struct Evidence {
    pub readings: Value,
    pub stats: Value,
}

/// The protected names a path reaches, with the answer for the path.
pub type Reach = (Value, Vec<String>);

/// The most engines the Context Cloud fields count (`cc_engine_disagreement` reads this when the engines cannot be trusted).
pub const MAX_ENGINES: u64 = 63;
const CONTRACT_ANSWERS: [&str; 3] = ["none", "breaks", "unknown"];
const CERTAINTIES: [&str; 4] = ["none", "likely", "certain", "unknown"];
const DISAGREEMENT_EDGE_KEYS: [&str; 6] = ["caller", "call", "file", "line", "col", "target"];
const CONTRACT_KEYS: [&str; 5] = ["statement", "state", "used", "breaks", "what"];
const CONTRACT_STATES: [&str; 5] = ["holds", "broken", "unchecked", "unbound", "unknown"];
const UNKNOWN_KEYS: [&str; 3] = ["reason", "name", "direction"];
const UNKNOWN_DIRECTIONS: [&str; 3] = ["forward", "reverse", "added"];

/// The questions the classifier asks the zone information point of a workspace.
pub trait InformationPoint {
    /// What the point says of one path: `none`, `protected` or `unknown`.
    fn reach(&mut self, raw: &str) -> Result<Value, InformationPointFailure>;
    /// The reading of a change against a contract statement, or `None` for a point with no contract reading.
    fn contract_of(&mut self, _raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        None
    }
    /// The evidence fields for one path, or `None` for a point that does not supply them.
    fn facts(&mut self, _raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        None
    }
    /// The answer for one path with the protected names it reaches, or `None` for a point that cannot name them.
    fn reach_names(&mut self, _raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        None
    }
    /// Why a reading is `unknown`, for a point that records the reasons.
    fn note_unknown(&mut self, _reason: &str) {}
    /// The control paths the point names (the directory of its index), absolute.
    fn control_paths(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

/// An information point that answers the same for every path (`prismpath/information/fixed.py`).
pub struct FixedInformationPoint {
    answer: &'static str,
}

impl FixedInformationPoint {
    /// The point of an owner who declared no zone: nothing is protected.
    pub fn no_zones() -> FixedInformationPoint {
        FixedInformationPoint { answer: "none" }
    }
    /// A point that answers `answer` for every path, one of `none`, `protected` or `unknown`.
    pub fn answering(answer: &'static str) -> FixedInformationPoint {
        FixedInformationPoint { answer }
    }
    fn contract(&self) -> &'static str {
        if self.answer == "unknown" {
            "unknown"
        } else {
            "none"
        }
    }
}

impl InformationPoint for FixedInformationPoint {
    fn reach(&mut self, _raw: &str) -> Result<Value, InformationPointFailure> {
        Ok(Value::from(self.answer))
    }
    fn contract_of(&mut self, _raw: &str) -> Option<Result<Value, InformationPointFailure>> {
        Some(Ok(Value::from(self.contract())))
    }
    fn facts(&mut self, _raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        let none = self.answer == "none";
        let mut readings = Map::new();
        readings.insert("zone_reach".to_string(), Value::from(self.answer));
        readings.insert("zone_contract".to_string(), Value::from(self.contract()));
        readings.insert("cc_certainty".to_string(), Value::from(if none { "none" } else { "unknown" }));
        readings.insert("cc_engine_agreement".to_string(), Value::from(0));
        readings.insert("cc_engine_disagreement".to_string(), Value::from(if none { 0 } else { MAX_ENGINES }));
        Some(Ok(Evidence { readings: Value::Object(readings), stats: Value::Object(Map::new()) }))
    }
    fn reach_names(&mut self, _raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        Some(Ok((Value::from(self.answer), Vec::new())))
    }
}

/// Where a call's zone answers come from: no point at all, the owner's declaration of no zone, or a point.
pub enum ZoneSource<'a> {
    Unset,
    NoneDeclared,
    InformationPoint(&'a mut dyn InformationPoint),
}

impl ZoneSource<'_> {
    /// The [`Zones`] mode a [`super::Config`] holds for this source.
    pub fn mode(&self) -> Zones {
        match self {
            ZoneSource::Unset => Zones::Unset,
            ZoneSource::NoneDeclared => Zones::NoneDeclared,
            ZoneSource::InformationPoint(_) => Zones::Asked,
        }
    }
    pub(super) fn note(&mut self, reason: &str) {
        if let ZoneSource::InformationPoint(information_point) = self {
            information_point.note_unknown(reason);
        }
    }
    fn facts(&mut self, raw: &str) -> Option<Result<Evidence, InformationPointFailure>> {
        match self {
            ZoneSource::Unset => None,
            ZoneSource::NoneDeclared => FixedInformationPoint::no_zones().facts(raw),
            ZoneSource::InformationPoint(information_point) => information_point.facts(raw),
        }
    }
    /// `zone_fact`: one of `none`, `protected`, `unknown`, and `unknown` (noted) for a failure or any other answer.
    pub(super) fn fact(&mut self, raw: &str) -> &'static str {
        let answer = match self {
            ZoneSource::Unset => return "unknown",
            ZoneSource::NoneDeclared => return "none",
            ZoneSource::InformationPoint(information_point) => information_point.reach(raw),
        };
        match answer.as_ref().ok().and_then(Value::as_str) {
            Some("none") => "none",
            Some("protected") => "protected",
            Some("unknown") => "unknown",
            _ => {
                self.note("cc_failed");
                "unknown"
            }
        }
    }
    /// `zone_contract_fact`: the contract answer for a path, or `None` when the point holds no contract reading.
    pub(super) fn contract(&mut self, raw: &str) -> Option<String> {
        let answer = match self {
            ZoneSource::Unset => return None,
            ZoneSource::NoneDeclared => FixedInformationPoint::no_zones().contract_of(raw),
            ZoneSource::InformationPoint(information_point) => information_point.contract_of(raw),
        }?;
        let known = answer.ok().and_then(|value| value.as_str().map(str::to_string)).filter(|text| CONTRACT_ANSWERS.contains(&text.as_str()));
        Some(known.unwrap_or_else(|| "unknown".to_string()))
    }
    /// The control paths the source names.
    pub(super) fn control_paths(&self) -> Vec<Vec<u8>> {
        match self {
            ZoneSource::InformationPoint(information_point) => information_point.control_paths(),
            _ => Vec::new(),
        }
    }
    fn reach_names(&mut self, raw: &str) -> Option<Result<Reach, InformationPointFailure>> {
        match self {
            ZoneSource::Unset => None,
            ZoneSource::NoneDeclared => FixedInformationPoint::no_zones().reach_names(raw),
            ZoneSource::InformationPoint(information_point) => information_point.reach_names(raw),
        }
    }
}

// ----------------------------------------------------------------- the evidence fields

fn integer_text(value: &Value) -> Option<(bool, String)> {
    if !is_integer(value) {
        return None;
    }
    let text = value.to_string();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits.to_string()),
        None => (false, text),
    };
    let trimmed = digits.trim_start_matches('0');
    let digits = if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() };
    Some((negative && digits != "0", digits))
}

/// An integer of the JSON text as Python holds it, for ordering and for the value written back: no sign on zero.
fn nonnegative_integer(value: &Value) -> Option<(usize, String)> {
    match integer_text(value) {
        Some((false, digits)) => Some((digits.len(), digits)),
        _ => None,
    }
}

fn normal_integer(value: &Value) -> Value {
    match integer_text(value) {
        Some((negative, digits)) => {
            let text = if negative { format!("-{digits}") } else { digits };
            serde_json::from_str(&text).unwrap_or_else(|_| value.clone())
        }
        None => value.clone(),
    }
}

fn is_text(value: &Value) -> bool {
    value.is_string()
}

/// One disagreement edge, read: the six keys, four texts and two non negative integers, in a fixed key order.
fn clean_edge(edge: &Value) -> Option<Map<String, Value>> {
    let object = edge.as_object()?;
    if !DISAGREEMENT_EDGE_KEYS.iter().all(|key| object.contains_key(*key)) {
        return None;
    }
    if !["caller", "call", "file", "target"].iter().all(|key| is_text(&object[*key])) {
        return None;
    }
    if !["line", "col"].iter().all(|key| nonnegative_integer(&object[*key]).is_some()) {
        return None;
    }
    let mut clean = Map::new();
    for key in DISAGREEMENT_EDGE_KEYS {
        let value = if key == "line" || key == "col" { normal_integer(&object[key]) } else { object[key].clone() };
        clean.insert(key.to_string(), value);
    }
    Some(clean)
}

fn edge_text(edge: &Map<String, Value>, key: &str) -> String {
    edge[key].as_str().unwrap_or_default().to_string()
}

fn edge_number(edge: &Map<String, Value>, key: &str) -> (usize, String) {
    nonnegative_integer(&edge[key]).unwrap_or((0, String::new()))
}

/// `clean_engine_disagreements`: the `engine_disagreements` of a point's statistics, checked, merged by engine without
/// repeats, and in a fixed order. Anything that is not a list of well formed entries leaves out what it spoils.
pub fn clean_engine_disagreements(raw: &Value) -> Vec<Value> {
    let Some(items) = raw.as_array() else {
        return Vec::new();
    };
    let mut engines: Vec<String> = Vec::new();
    let mut buckets: Vec<Vec<Map<String, Value>>> = Vec::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        let Some(engine) = object.get("engine").and_then(Value::as_str).filter(|engine| !engine.is_empty()) else {
            continue;
        };
        let Some(raw_edges) = object.get("edges").and_then(Value::as_array) else {
            continue;
        };
        let cleaned: Option<Vec<Map<String, Value>>> = raw_edges.iter().map(clean_edge).collect();
        let Some(edges) = cleaned else {
            continue;
        };
        let at = match engines.iter().position(|known| known == engine) {
            Some(at) => at,
            None => {
                engines.push(engine.to_string());
                buckets.push(Vec::new());
                engines.len() - 1
            }
        };
        for edge in edges {
            if !buckets[at].contains(&edge) {
                buckets[at].push(edge);
            }
        }
    }
    let mut order: Vec<usize> = (0..engines.len()).collect();
    order.sort_by(|left, right| engines[*left].cmp(&engines[*right]));
    order
        .into_iter()
        .map(|at| {
            let mut edges = buckets[at].clone();
            edges.sort_by(|left, right| {
                let key = |edge: &Map<String, Value>| {
                    (edge_text(edge, "file"), edge_number(edge, "line"), edge_number(edge, "col"), edge_text(edge, "caller"), edge_text(edge, "call"), edge_text(edge, "target"))
                };
                key(left).cmp(&key(right))
            });
            let mut entry = Map::new();
            entry.insert("engine".to_string(), Value::from(engines[at].clone()));
            entry.insert("edges".to_string(), Value::Array(edges.into_iter().map(Value::Object).collect()));
            Value::Object(entry)
        })
        .collect()
}

fn has_exactly_keys(object: &Map<String, Value>, keys: &[&str]) -> bool {
    object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
}

fn listed_text(value: &Value, list: &[&str]) -> bool {
    value.as_str().is_some_and(|text| list.contains(&text))
}

/// `clean_zone_contracts`: a point's `contract_log`, each entry well formed and once, in order of statement.
pub fn clean_zone_contracts(raw: &Value) -> Vec<Value> {
    let Some(items) = raw.as_array() else {
        return Vec::new();
    };
    let mut kept: Vec<Value> = Vec::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        if !has_exactly_keys(object, &CONTRACT_KEYS) {
            continue;
        }
        let statement_ok = object["statement"].as_str().is_some_and(|text| !text.is_empty());
        if !statement_ok || !listed_text(&object["state"], &CONTRACT_STATES) {
            continue;
        }
        if !object["used"].is_boolean() || !object["breaks"].is_boolean() {
            continue;
        }
        if !object["what"].is_null() && !object["what"].is_string() {
            continue;
        }
        let entry = Value::Object(object.clone());
        if !kept.contains(&entry) {
            kept.push(entry);
        }
    }
    kept.sort_by(|left, right| left["statement"].as_str().cmp(&right["statement"].as_str()));
    kept
}

/// `clean_zone_unknown`: why a point read `unknown`, each entry well formed, its reason one of `reasons`, once, in order.
pub fn clean_zone_unknown(raw: &Value, reasons: &Value) -> Vec<Value> {
    let (Some(items), Some(allowed)) = (raw.as_array(), reasons.as_array()) else {
        return Vec::new();
    };
    let mut kept: Vec<Value> = Vec::new();
    for item in items {
        let Some(object) = item.as_object() else {
            continue;
        };
        if !has_exactly_keys(object, &UNKNOWN_KEYS) || !allowed.contains(&object["reason"]) {
            continue;
        }
        if !object["name"].is_null() && !object["name"].is_string() {
            continue;
        }
        if !object["direction"].is_null() && !listed_text(&object["direction"], &UNKNOWN_DIRECTIONS) {
            continue;
        }
        let entry = Value::Object(object.clone());
        if !kept.contains(&entry) {
            kept.push(entry);
        }
    }
    let key = |entry: &Value| {
        let text = |name: &str| entry[name].as_str().unwrap_or_default().to_string();
        (text("reason"), text("name"), text("direction"))
    };
    kept.sort_by_key(key);
    kept
}

/// The paths a call changes, as the evidence reads them, or `None` for a call that changes no file by name.
/// `Err` is a mutating command whose words were not a list (a reading the hazard scan made).
fn changed_raws(reading: &Reading, args: &Value) -> Result<Option<Vec<Value>>, Raised> {
    match reading.tool {
        "write_file" | "delete_path" => Ok(Some(vec![args.get("path").cloned().unwrap_or_else(|| Value::from("."))])),
        "run_command" if reading.command_class == "mutating" => {
            let words: Option<Vec<&str>> = args.get("argv").and_then(Value::as_array).and_then(|list| list.iter().map(Value::as_str).collect());
            match words {
                Some(words) => Ok(Some(path_like_args(words.get(1..).unwrap_or(&[])).into_iter().map(Value::from).collect())),
                None => Err(Raised),
            }
        }
        _ => Ok(None),
    }
}

/// A number that Python reads as true: a non zero integer or float, or `true`, which Python counts as the integer 1.
fn is_truthy_number(value: &Value) -> bool {
    match value {
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64() != Some(0.0),
        _ => false,
    }
}

fn evidence_fields(reach: &str, contract: &str, certainty: &str, agreement: u64, disagreement: u64) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("zone_reach".to_string(), Value::from(reach));
    fields.insert("zone_contract".to_string(), Value::from(contract));
    fields.insert("cc_certainty".to_string(), Value::from(certainty));
    fields.insert("cc_engine_agreement".to_string(), Value::from(agreement));
    fields.insert("cc_engine_disagreement".to_string(), Value::from(disagreement));
    fields
}

fn restrictive_fields() -> Map<String, Value> {
    evidence_fields("unknown", "unknown", "unknown", 0, MAX_ENGINES)
}

fn quiet_fields() -> Map<String, Value> {
    evidence_fields("none", "none", "none", 0, 0)
}

fn contract_rank(answer: &str) -> u8 {
    match answer {
        "none" => 0,
        "unknown" => 1,
        _ => 2,
    }
}

/// A count of engines that Python holds as an int from 0 to 63 and not a bool.
fn engine_count(value: Option<&Value>) -> Option<u64> {
    let (digits_length, digits) = nonnegative_integer(value?)?;
    if digits_length > 2 {
        return None;
    }
    digits.parse::<u64>().ok().filter(|count| *count <= MAX_ENGINES)
}

struct PathEvidence {
    reach: String,
    contract: String,
    certainty: String,
    agreement: u64,
    disagreement: u64,
}

fn read_evidence(readings: &Value) -> Option<PathEvidence> {
    let object = readings.as_object()?;
    let contract = object.get("zone_contract").cloned().unwrap_or_else(|| Value::from("none"));
    let reach = object.get("zone_reach");
    let certainty = object.get("cc_certainty");
    let agreement = engine_count(object.get("cc_engine_agreement"));
    let disagreement = engine_count(object.get("cc_engine_disagreement"));
    if !listed_text(&contract, &CONTRACT_ANSWERS) {
        return None;
    }
    let reach_ok = reach.is_some_and(|answer| listed_text(answer, &["none", "protected", "unknown"]));
    let certainty_ok = certainty.is_some_and(|answer| listed_text(answer, &CERTAINTIES));
    if !reach_ok || !certainty_ok {
        return None;
    }
    Some(PathEvidence {
        reach: reach.and_then(Value::as_str).unwrap_or_default().to_string(),
        contract: contract.as_str().unwrap_or_default().to_string(),
        certainty: certainty.and_then(Value::as_str).unwrap_or_default().to_string(),
        agreement: agreement?,
        disagreement: disagreement?,
    })
}

/// `zone_evidence_details`: `zone_reach`, `zone_contract` and the three Context Cloud fields of a call that was read, with
/// the engine disagreements the point reported. Every path the reading asks about is asked once, through `facts`, so the
/// fields come from one answer per path. Paths that disagree read the restrictive value of each field.
pub fn evidence_details(call: &Value, reading: &Reading, source: &mut ZoneSource) -> (Map<String, Value>, Vec<Value>) {
    if git_changing(reading) {
        if matches!(source, ZoneSource::NoneDeclared) {
            return (quiet_fields(), Vec::new());
        }
        source.note("git_writes_unnamed_paths");
        return (restrictive_fields(), Vec::new());
    }
    let empty = Value::Object(Map::new());
    let args = call.get("args").filter(|args| args.is_object()).unwrap_or(&empty);
    let raws = match changed_raws(reading, args) {
        Ok(Some(raws)) => raws,
        Ok(None) => return (quiet_fields(), Vec::new()),
        Err(Raised) => return (restrictive_fields(), Vec::new()),
    };
    let queried: Vec<String> = raws.iter().filter_map(Value::as_str).filter(|raw| path_ok(raw)).map(str::to_string).collect();
    if queried.is_empty() {
        return (restrictive_fields(), Vec::new());
    }
    let mut details: Vec<Value> = Vec::new();
    let mut found: Vec<PathEvidence> = Vec::new();
    for raw in &queried {
        let Some(Ok(evidence)) = source.facts(raw) else {
            return (restrictive_fields(), clean_engine_disagreements(&Value::Array(details)));
        };
        if !evidence.readings.is_object() {
            return (restrictive_fields(), clean_engine_disagreements(&Value::Array(details)));
        }
        let reported = evidence.stats.get("engine_disagreements");
        if reported.is_some_and(is_truthy_number) {
            // the field holds a list of disagreement records, so a number is an answer the point got wrong
            return (restrictive_fields(), clean_engine_disagreements(&Value::Array(details)));
        }
        if let Some(reported) = reported.and_then(Value::as_array) {
            details.extend(reported.iter().cloned());
        }
        let Some(read) = read_evidence(&evidence.readings) else {
            return (restrictive_fields(), clean_engine_disagreements(&Value::Array(details)));
        };
        found.push(read);
    }
    let cleaned = clean_engine_disagreements(&Value::Array(details));
    let reach = if found.iter().any(|one| one.reach == "protected") {
        "protected"
    } else if found.iter().any(|one| one.reach == "unknown") {
        "unknown"
    } else {
        "none"
    };
    let all_alike = |pick: &dyn Fn(&PathEvidence) -> String| found.iter().all(|one| pick(one) == pick(&found[0]));
    let certainty = if all_alike(&|one| one.certainty.clone()) { found[0].certainty.clone() } else { "unknown".to_string() };
    let agreement = if all_alike(&|one| one.agreement.to_string()) { found[0].agreement } else { 0 };
    let disagreement = if all_alike(&|one| one.disagreement.to_string()) { found[0].disagreement } else { MAX_ENGINES };
    let mut contract = found[0].contract.clone();
    for one in &found {
        if contract_rank(&one.contract) > contract_rank(&contract) {
            contract = one.contract.clone();
        }
    }
    (evidence_fields(reach, &contract, &certainty, agreement, disagreement), cleaned)
}

/// `zone_of`: `zone_reach` and the one protected name a call reaches, empty when it reaches none. A call that reaches more
/// than one name, or whose point cannot say which, has no name, and one that reaches more than one reads `unknown`.
pub fn zone_of(call: &Value, reading: &Reading, source: &mut ZoneSource) -> (String, String) {
    let reach = reading.zone_reach.to_string();
    if reading.tool == "unknown" || reach != "protected" {
        return (reach, String::new());
    }
    let empty = Value::Object(Map::new());
    let args = call.get("args").filter(|args| args.is_object()).unwrap_or(&empty);
    let raws = match changed_raws(reading, args) {
        Ok(Some(raws)) => raws,
        Ok(None) => return (reach, String::new()),
        // a protected command whose words are not known could reach any zone
        Err(Raised) => return ("unknown".to_string(), String::new()),
    };
    let mut names: Vec<String> = Vec::new();
    for raw in raws.iter().filter_map(Value::as_str).filter(|raw| path_ok(raw)) {
        let (answer, reached) = match source.reach_names(raw) {
            Some(Ok((answer, reached))) => (answer, reached),
            Some(Err(_)) => return ("unknown".to_string(), String::new()),
            None => {
                let fact = source.fact(raw);
                (Value::from(fact), Vec::new())
            }
        };
        match answer.as_str() {
            Some("unknown") => return ("unknown".to_string(), String::new()),
            Some("protected") => {
                if reached.is_empty() {
                    return (reach, String::new());
                }
                for name in reached {
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
            _ => {}
        }
    }
    if names.len() > 1 {
        return ("unknown".to_string(), String::new());
    }
    (reach, names.pop().unwrap_or_default())
}
