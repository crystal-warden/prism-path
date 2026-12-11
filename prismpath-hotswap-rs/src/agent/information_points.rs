// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The information points a policy image reads the evidence of, and the check that holds its rules to them
//! (`prismpath/agent/manifest_home.py` `implied_information_points` and `governed`, `prismpath/agent/target.py` `dominance`).
//!
//! A policy that declares a field the classifier does not produce reads an information point's evidence. Which point
//! supplies each field is declared once, by the point (`prismpath.information.catalog`), and written to `tables.rs`
//! from it. A policy that reads the evidence of a point must decide a weaker value of a field no more permissively than
//! a stronger one, and the restrictive value, which is what a field reads when its point cannot answer, below every other.
//! The check walks the finite domain of the policy's fields by classes of values, as the Python check does, and says which
//! pair of values a rule decides the wrong way round.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use prismpath_rs::canon2::Doc;
use serde_json::Value;

use super::tables::{CLASSIFIER_FIELDS, EVIDENCE_FIELDS_JSON};
use crate::core_image::decision::target_decision;
use crate::core_image::domain::{atom_true, domain_classes, names_read, python_repr_text, unproduced, DomainWalk, FieldValue};
use crate::core_image::{DecisionKind, Policy};

/// One evidence field as its information point declares it.
#[derive(Debug, Clone)]
pub struct EvidenceField {
    pub name: String,
    pub information_point: String,
    pub values: Vec<FieldValue>,
    pub restrictive: FieldValue,
    /// The (weaker, stronger) pairs of values the check holds a policy to (`catalog.weaker_pairs`).
    pub pairs: Vec<(FieldValue, FieldValue)>,
}

fn value_of(json: &Value) -> FieldValue {
    match json {
        Value::Bool(flag) => FieldValue::Bool(*flag),
        Value::Number(number) => FieldValue::Int(i128::from(number.as_i64().expect("an evidence value is a small integer"))),
        Value::String(text) => FieldValue::Str(text.clone()),
        _ => FieldValue::Null,
    }
}

/// Every evidence field of every information point, by name.
pub fn catalog() -> &'static BTreeMap<String, EvidenceField> {
    static CATALOG: OnceLock<BTreeMap<String, EvidenceField>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let document: Value = serde_json::from_str(EVIDENCE_FIELDS_JSON).expect("the generated evidence fields are JSON");
        document
            .as_object()
            .expect("the generated evidence fields are an object")
            .iter()
            .map(|(name, field)| {
                let values = field["values"].as_array().expect("values").iter().map(value_of).collect();
                let pairs = field["pairs"].as_array().expect("pairs").iter().map(|pair| (value_of(&pair[0]), value_of(&pair[1]))).collect();
                let held = EvidenceField { name: name.clone(), information_point: field["point"].as_str().expect("point").to_string(), values, restrictive: value_of(&field["restrictive"]), pairs };
                (name.clone(), held)
            })
            .collect()
    })
}

/// `implied_information_points`: the points whose evidence fields the image declares, sorted. A field that is neither the
/// classifier's nor a point's names no point here, and the image's own checks refuse it.
pub fn implied_information_points(declared: &[String]) -> Vec<String> {
    let known: Vec<&String> = declared.iter().filter(|name| !CLASSIFIER_FIELDS.contains(&name.as_str())).collect();
    let mut information_points: Vec<String> = known.iter().filter_map(|name| catalog().get(name.as_str())).map(|field| field.information_point.clone()).collect();
    information_points.sort();
    information_points.dedup();
    information_points
}

/// The ranks of a decision, `target.ORDER`: refuse below escalate below allow.
fn rank(kind: DecisionKind) -> u8 {
    match kind {
        DecisionKind::Refuse => 0,
        DecisionKind::Escalate => 1,
        DecisionKind::Allow => 2,
    }
}

/// What a partial reading says of a condition: true, false, or not yet known because a field it needs is not assigned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    Yes,
    No,
    Unknown,
}

/// A rule of a form the search does not read, which the caller refuses and does not walk over every reading.
struct Unreadable;

type Assignment = BTreeMap<String, FieldValue>;

/// `_holds`: a rule condition's truth under a partial reading.
fn holds(when: &Doc, assign: &Assignment) -> Result<Truth, Unreadable> {
    let Doc::Arr(parts) = when else { return Err(Unreadable) };
    let Some(Doc::Str(head)) = parts.first() else { return Err(Unreadable) };
    match head.as_str() {
        "always" => Ok(Truth::Yes),
        "never" => Ok(Truth::No),
        "not" => Ok(match holds(parts.get(1).ok_or(Unreadable)?, assign)? {
            Truth::Yes => Truth::No,
            Truth::No => Truth::Yes,
            Truth::Unknown => Truth::Unknown,
        }),
        word @ ("and" | "or") => {
            let mut unknown = false;
            for part in &parts[1..] {
                match holds(part, assign)? {
                    Truth::Unknown => unknown = true,
                    // an `or` that holds in one part, and an `and` that fails in one, are decided there
                    Truth::Yes if word == "or" => return Ok(Truth::Yes),
                    Truth::No if word == "and" => return Ok(Truth::No),
                    _ => {}
                }
            }
            Ok(if unknown {
                Truth::Unknown
            } else if word == "and" {
                Truth::Yes
            } else {
                Truth::No
            })
        }
        "cmp" | "in" | "not in" | "truthy" => {
            let Some(Doc::Str(field)) = parts.get(1) else { return Ok(Truth::Unknown) };
            let Some(value) = assign.get(field) else { return Ok(Truth::Unknown) };
            match atom_true(when, value) {
                Some(true) => Ok(Truth::Yes),
                Some(false) => Ok(Truth::No),
                None => Err(Unreadable),
            }
        }
        _ => Err(Unreadable),
    }
}

/// The kind of the first rule that holds under a partial reading, `refuse` when none can, or the first rule whose truth is
/// not yet known.
enum First<'a> {
    Kind(DecisionKind),
    Needs(&'a Doc),
}

fn first<'a>(rules: &'a [(Doc, DecisionKind)], assign: &Assignment) -> Result<First<'a>, Unreadable> {
    for (when, kind) in rules {
        match holds(when, assign)? {
            Truth::Unknown => return Ok(First::Needs(when)),
            Truth::Yes => return Ok(First::Kind(*kind)),
            Truth::No => {}
        }
    }
    Ok(First::Kind(DecisionKind::Refuse))
}

fn doc_of(value: &FieldValue) -> Doc {
    match value {
        FieldValue::Null => Doc::Null,
        FieldValue::Bool(flag) => Doc::Bool(*flag),
        FieldValue::Int(number) => Doc::Int(i64::try_from(*number).unwrap_or(i64::MAX)),
        FieldValue::Str(text) => Doc::Str(text.clone()),
    }
}

/// The search of `target.counterexample` for a reading at which the policy decides `value` of the field more permissively than
/// `other`, each decision confirmed by `Policy::decide`.
struct Search<'a> {
    policy: &'a Policy,
    name: &'a str,
    value: &'a FieldValue,
    other: &'a FieldValue,
    constant: &'a BTreeMap<String, FieldValue>,
    /// The classes of every field the rules read but this one, in the order the walk names them.
    classes: Vec<(&'a String, &'a Vec<Vec<FieldValue>>)>,
    rules: Vec<(Doc, DecisionKind)>,
    gated: Vec<String>,
}

impl Search<'_> {
    fn representative(assign: &[(String, Vec<FieldValue>)]) -> Assignment {
        assign.iter().map(|(name, class)| (name.clone(), class[0].clone())).collect()
    }

    /// Whether the producer of readings never gives this combination of classes (`kdomain.unproduced`).
    fn never_produced(&self, chosen: &[(String, Vec<FieldValue>)]) -> bool {
        let mut names: Vec<String> = chosen.iter().map(|(name, _)| name.clone()).collect();
        names.push(self.name.to_string());
        let single = [self.value.clone()];
        let mut groups: Vec<&[FieldValue]> = chosen.iter().map(|(_, class)| class.as_slice()).collect();
        groups.push(&single);
        unproduced(&names, &groups, &self.policy.domain)
    }

    fn kind_at(&self, reading: &Assignment, value: &FieldValue) -> DecisionKind {
        let mut members: Vec<(String, Doc)> = reading.iter().map(|(name, held)| (name.clone(), doc_of(held))).collect();
        members.push((self.name.to_string(), doc_of(value)));
        match self.policy.reading_bytes(&members) {
            Ok(raw) => self.policy.decide(&raw).kind,
            Err(_) => DecisionKind::Refuse,
        }
    }

    /// `complete`: a produced completion of `assign` whose kinds `Policy::decide` confirms. The kinds are already fixed by
    /// `assign`, so only the fields `unproduced` reads are enumerated and every other field takes its first class.
    fn complete(&self, assign: &[(String, Vec<FieldValue>)]) -> bool {
        let rest: Vec<&(&String, &Vec<Vec<FieldValue>>)> = self.classes.iter().filter(|(name, _)| !assign.iter().any(|(held, _)| held == *name)).collect();
        let varied: Vec<&(&String, &Vec<Vec<FieldValue>>)> = rest.iter().copied().filter(|(name, _)| self.gated.contains(name)).collect();
        let fixed: Vec<(String, Vec<FieldValue>)> = rest.iter().filter(|(name, _)| !self.gated.contains(name)).map(|(name, classes)| ((*name).clone(), classes[0].clone())).collect();
        let mut counters = vec![0usize; varied.len()];
        loop {
            let mut chosen: Vec<(String, Vec<FieldValue>)> = assign.to_vec();
            chosen.extend(fixed.iter().cloned());
            chosen.extend(varied.iter().zip(&counters).map(|((name, classes), at)| ((*name).clone(), classes[*at].clone())));
            if !self.never_produced(&chosen) {
                let mut reading: Assignment = self.constant.clone();
                reading.extend(Self::representative(&chosen));
                if rank(self.kind_at(&reading, self.value)) > rank(self.kind_at(&reading, self.other)) {
                    return true;
                }
            }
            let mut place = varied.len();
            loop {
                if place == 0 {
                    return false;
                }
                place -= 1;
                counters[place] += 1;
                if counters[place] < varied[place].1.len() {
                    break;
                }
                counters[place] = 0;
            }
        }
    }

    /// `search`: branch only on a field a rule still needs, stopping when both kinds are known.
    fn search(&self, assign: &[(String, Vec<FieldValue>)]) -> Result<bool, Unreadable> {
        if self.never_produced(assign) {
            return Ok(false);
        }
        let mut at = Self::representative(assign);
        at.insert(self.name.to_string(), self.value.clone());
        let for_value = first(&self.rules, &at)?;
        at.insert(self.name.to_string(), self.other.clone());
        let for_other = first(&self.rules, &at)?;
        let need = match (for_value, for_other) {
            (First::Kind(at_value), First::Kind(at_other)) => return Ok(rank(at_value) > rank(at_other) && self.complete(assign)),
            (First::Needs(need), _) | (_, First::Needs(need)) => need,
        };
        let declared: Vec<(String, Doc)> = self.policy.fields.iter().map(|field| (field.clone(), Doc::Null)).collect();
        let mut candidates = names_read(need, &declared);
        candidates.sort();
        let Some(field) = candidates.into_iter().find(|candidate| self.classes.iter().any(|(name, _)| *name == candidate) && !assign.iter().any(|(held, _)| held == candidate)) else {
            return Err(Unreadable);
        };
        let Some((_, classes)) = self.classes.iter().find(|(name, _)| **name == field) else { return Err(Unreadable) };
        for members in classes.iter() {
            let mut next = assign.to_vec();
            next.push((field.clone(), members.clone()));
            if self.search(&next)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// `counterexample` for the dominance check: whether the policy decides `value` of `name` more permissively than `other` at
/// some reading the classifier gives, or that the policy has a rule the search does not read.
fn more_permissive(policy: &Policy, walk: &DomainWalk, name: &str, value: &FieldValue, other: &FieldValue) -> Result<bool, Unreadable> {
    let Some(Doc::Arr(rule_docs)) = member(&policy.doc, "rules") else { return Err(Unreadable) };
    let mut rules = Vec::new();
    for rule in rule_docs {
        let Some(Doc::Str(target)) = member(rule, "target") else { return Err(Unreadable) };
        let (kind, _, _) = target_decision(target).ok_or(Unreadable)?;
        rules.push((member(rule, "when").ok_or(Unreadable)?.clone(), kind));
    }
    let gated: Vec<String> = policy.domain.unproduced.iter().flat_map(|row| [row.0.clone(), row.2.clone()]).collect();
    let classes: Vec<(&String, &Vec<Vec<FieldValue>>)> = walk.names.iter().zip(&walk.groups).filter(|(held, _)| held.as_str() != name).collect();
    let search = Search { policy, name, value, other, constant: &walk.constant, classes, rules, gated };
    search.search(&[])
}

/// The member of an object document.
fn member<'a>(doc: &'a Doc, key: &str) -> Option<&'a Doc> {
    match doc {
        Doc::Obj(members) => members.iter().find(|(name, _)| name == key).map(|(_, value)| value),
        _ => None,
    }
}

fn repr(value: &FieldValue) -> String {
    match value {
        FieldValue::Null => "None".to_string(),
        FieldValue::Bool(true) => "True".to_string(),
        FieldValue::Bool(false) => "False".to_string(),
        FieldValue::Int(number) => number.to_string(),
        FieldValue::Str(text) => python_repr_text(text),
    }
}

/// `dominance`: the first field, in name order, whose weaker values the policy decides more permissively than its stronger
/// ones, as the sentence `manifest_home.governed` raises, or None when the rules hold. A field the rules cannot be
/// checked over, or a rule the search does not read, is a finding too: such a policy is refused and not walked over every reading.
pub fn dominance_failure(policy: &Policy, information_points: &[String]) -> Option<String> {
    let bound: Vec<&EvidenceField> = catalog().values().filter(|field| information_points.contains(&field.information_point) && policy.fields.contains(&field.name)).collect();
    for field in bound {
        let name = field.name.as_str();
        let message = match domain_classes(std::slice::from_ref(&policy.doc), &policy.domain, &[name], false) {
            Err(error) => Some(format!("the rules over {name} cannot be checked because a field of this policy has no finite domain to check them over ({error}); declare each field with the values the classifier gives (an int with a range of at most 64)")),
            Ok(walk) => finding(policy, &walk, field),
        };
        if let Some(message) = message {
            return Some(format!("the policy's rules over {name} fail closed only as allows: {message}"));
        }
    }
    None
}

fn finding(policy: &Policy, walk: &DomainWalk, field: &EvidenceField) -> Option<String> {
    let name = field.name.as_str();
    let at = walk.names.iter().position(|held| held == name)?;
    let class_of = |value: &FieldValue| walk.groups[at].iter().position(|members| members.contains(value));
    let mut seen: Vec<(usize, usize)> = Vec::new();
    for (weaker, stronger) in &field.pairs {
        let (Some(weaker_class), Some(stronger_class)) = (class_of(weaker), class_of(stronger)) else { continue };
        if weaker_class == stronger_class || seen.contains(&(weaker_class, stronger_class)) {
            continue;
        }
        seen.push((weaker_class, stronger_class));
        match more_permissive(policy, walk, name, weaker, stronger) {
            Err(Unreadable) => {
                return Some(format!("a rule of this policy has a condition form the check of the rules over {name} cannot read, so it is refused rather than walked over every reading; write the condition with ==, !=, in, not in, the order operators on numbers, and, or and not"));
            }
            Ok(true) => {
                return Some(format!(
                    "{name} read as {} is decided more permissively than {name} read as {}, so weaker evidence would get past a rule written for stronger evidence; write the rules over {name} as allows (refuse < escalate < allow)",
                    repr(weaker),
                    repr(stronger)
                ));
            }
            Ok(false) => {}
        }
    }
    None
}
