// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Asking the `parse` information point about the edit a call makes (`prismpath/agent/parse_evidence.py`).
//!
//! A policy that declares `edit_kind` or `behaviour_preserving` reads the point's evidence, and the hook asks the point once
//! per call. The point reads the file's text before and after the edit, which only a Write, Edit or MultiEdit read into
//! `write_file` gives. Every other call, an edit that cannot be applied to the file on the disk, a file that is not Python,
//! a text the point cannot read and any doubt read both fields at their restrictive values, which is what the reading
//! domain gives a field nobody supplied.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use super::information_points::catalog;
use crate::core_image::Policy;

/// The point's name in the catalog (`ParseFacts.name`) and the reading of `edit_kind` it gives when it cannot answer; the
/// point itself is built only where the parser is (`parsefacts`).
const PARSE_INFORMATION_POINT: &str = "parse";
const RESTRICTIVE_EDIT_KIND: &str = "code";

/// `asked_by`: whether the policy declares a field the parse point supplies.
pub fn asked_by(policy: &Policy) -> bool {
    policy.fields.iter().any(|name| catalog().get(name).is_some_and(|field| field.information_point == PARSE_INFORMATION_POINT))
}

/// `readings`: `edit_kind` and `behaviour_preserving` for a call read as `tool`, given the files it edits. Both are always
/// given, so the receipt's reading holds both.
pub fn readings(tool: &str, edits: &BTreeMap<String, Option<(String, String)>>) -> Map<String, Value> {
    let answer = match (tool, edits.iter().collect::<Vec<_>>().as_slice()) {
        ("write_file", [(raw, pair)]) => answer_for(raw, pair.as_ref()),
        _ => None,
    };
    let (kind, preserving) = answer.unwrap_or_else(|| (RESTRICTIVE_EDIT_KIND.to_string(), false));
    let mut out = Map::new();
    out.insert("edit_kind".to_string(), json!(kind));
    out.insert("behaviour_preserving".to_string(), json!(preserving));
    out
}

#[cfg(target_os = "linux")]
fn answer_for(raw: &str, pair: Option<&(String, String)>) -> Option<(String, bool)> {
    use super::parsefacts::{facts, Edit};
    use std::time::Duration;
    let edit = pair.map(|(old, new)| Edit { relative: raw, old, new });
    let evidence = facts(edit, Duration::from_secs(super::parsefacts::BUDGET_SECONDS));
    Some((evidence.edit_kind, evidence.behaviour_preserving))
}

/// The point reads Python text with a parser this build has only on Linux, so elsewhere every field reads restrictive.
#[cfg(not(target_os = "linux"))]
fn answer_for(_raw: &str, _pair: Option<&(String, String)>) -> Option<(String, bool)> {
    None
}
