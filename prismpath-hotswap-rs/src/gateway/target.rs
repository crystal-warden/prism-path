// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The checks `prismpath policy compile --target gateway` runs on a compiled image, before anything records it
//! (`prismpath/gateway/target.py`).
//!
//! The core accepts any image that is well formed. The gateway needs more: a policy whose fields are not the gateway
//! reading's is refused when the home is made, and a rule that names a value the reading never gives decides nothing.
//! Each check here is the gateway's own, run on the image the compiler just made, so the author learns it with the line
//! it is about.
//!
//!   fields          the seven fields of the reading, with `workload` and `agent` when the policy reads them, and no other
//!   kinds           each field is declared as the kind the reading gives it, and `http_reading_version` holds the version
//!   outside domain  every rule is asked `outside_domain` on its own, under the classes the reading gives
//!   listed values   a category whose `a|b|c` list is not the reading's classes
//!   loading         the image loads under the policy the gateway decides with
//!
//! A finding is (field or rule index, message). `path_class`, `workload` and `agent` take the classes of the owner's
//! route table, identity map and agent enrollment, so no list is held for them.

use super::kind::{self, READING_VERSION};
use crate::core_image::decision::target_decision;
use crate::core_image::outside_domain;
use prismpath_rs::canon2::{self, Doc};
use std::collections::BTreeMap;

/// Where a finding is: the whole policy, a field's declaration or a rule's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Where {
    Policy,
    Field(String),
    Rule(usize),
}

pub type Finding = (Where, String);

fn declared_kind(name: &str) -> &'static str {
    if name == "http_reading_version" {
        "int"
    } else {
        "category"
    }
}

fn member<'a>(doc: &'a Doc, key: &str) -> Option<&'a Doc> {
    match doc {
        Doc::Obj(members) => members.iter().find(|(name, _)| name == key).map(|(_, value)| value),
        _ => None,
    }
}

/// What stops a gateway from running this image as its policy, in source order. Empty when nothing does.
pub fn check(image: &[u8]) -> Vec<Finding> {
    let Ok(doc) = canon2::read(image) else { return vec![(Where::Policy, "the image is not canon/2".to_string())] };
    let (Some(Doc::Obj(declared)), Some(Doc::Arr(rules))) = (member(&doc, "fields"), member(&doc, "rules")) else {
        return vec![(Where::Policy, "the image has no fields and rules".to_string())];
    };
    let mut found = Vec::new();
    for (name, text) in declared {
        let known = kind::all_fields().contains(&name.as_str());
        let words: Vec<&str> = match text {
            Doc::Str(text) => prismpath_rs::reading::pystr::split_whitespace(text),
            _ => Vec::new(),
        };
        if !known {
            found.push((Where::Field(name.clone()), format!("the gateway's reading has no field {name}, so every request would be refused as a contract violation (route:contract-violation)")));
        } else if words.first().copied() != Some(declared_kind(name)) {
            found.push((Where::Field(name.clone()), format!("the gateway's reading gives {name} as a {}, not a {}", declared_kind(name), words.first().copied().unwrap_or("nothing"))));
        }
    }
    for name in kind::FIELDS {
        if !declared.iter().any(|(held, _)| held == name) {
            found.push((Where::Policy, format!("the policy declares no {name} field, which every gateway policy reads")));
        }
    }
    if let Some(Doc::Str(text)) = declared.iter().find(|(name, _)| name == "http_reading_version").map(|(_, value)| value) {
        let words: Vec<&str> = prismpath_rs::reading::pystr::split_whitespace(text);
        if words.first() == Some(&"int") {
            let options: BTreeMap<&str, &str> = words[1..].iter().filter_map(|word| word.split_once('=')).collect();
            let bounds = options.get("min").zip(options.get("max")).and_then(|(low, high)| Some((low.parse::<i64>().ok()?, high.parse::<i64>().ok()?)));
            if !bounds.is_some_and(|(low, high)| low <= READING_VERSION && READING_VERSION <= high) {
                found.push((Where::Field("http_reading_version".to_string()), format!("the gateway's reading carries http_reading_version {READING_VERSION}, which this definition does not hold")));
            }
        }
    }
    let domain = kind::domain();
    for (index, rule) in rules.iter().enumerate() {
        let alone = Doc::Obj(vec![("fields".to_string(), Doc::Obj(declared.clone())), ("rules".to_string(), Doc::Arr(vec![rule.clone()]))]);
        if let Some(outside) = outside_domain(&alone, &domain) {
            found.push((Where::Rule(index), format!("{outside} (policy:out-of-domain)")));
        }
    }
    for (index, rule) in rules.iter().enumerate() {
        let target = match member(rule, "target") {
            Some(Doc::Str(target)) => target.as_str(),
            _ => "",
        };
        if target_decision(target).is_none() {
            found.push((Where::Rule(index), format!("the gateway acts on allow, refuse and escalate only, not the route {target}")));
        }
    }
    if !found.is_empty() {
        return found; // the load below needs a policy that reads the gateway's fields
    }
    match kind::policy_of(image) {
        Err(error) => vec![(Where::Policy, format!("the gateway cannot load this policy ({error})"))],
        Ok(loaded) if !kind::fields_ok(&loaded.fields) => {
            let mut sorted: Vec<&str> = kind::FIELDS.to_vec();
            sorted.sort_unstable();
            vec![(Where::Policy, format!("the policy's fields {:?} are not the gateway reading's {sorted:?}, with or without {}", loaded.fields, kind::OPTIONAL_FIELDS.join(" and ")))]
        }
        Ok(_) => found,
    }
}

/// A category whose source lists values other than the classes the reading gives, named on its declaration. The list
/// never reaches the image, so this runs on the source (`Compiled.values`).
pub fn check_listed(values: &BTreeMap<String, Vec<String>>) -> Vec<Finding> {
    let domain = kind::domain();
    let mut found = Vec::new();
    for (name, listed) in values {
        if let Some(known) = domain.categories.get(name) {
            if listed != known {
                found.push((Where::Field(name.clone()), format!("{name} lists {}, but the gateway's reading gives {}", listed.join("|"), known.join("|"))));
            }
        }
    }
    found
}

/// `prismpath policy compile --target gateway`: the listed values of the source, then the image's own checks.
pub fn compile_checks(image: &[u8], values: &BTreeMap<String, Vec<String>>) -> Vec<Finding> {
    let mut found = check_listed(values);
    found.extend(check(image));
    found
}

/// A gateway reads no information point, so one a manifest names in `policy.points` is refused.
pub fn compile_checks_with_points(image: &[u8], values: &BTreeMap<String, Vec<String>>, information_points: &[String]) -> Vec<Finding> {
    if !information_points.is_empty() {
        return vec![(Where::Policy, "a gateway reads no information point, so `policy.points` does not apply to it".to_string())];
    }
    compile_checks(image, values)
}
