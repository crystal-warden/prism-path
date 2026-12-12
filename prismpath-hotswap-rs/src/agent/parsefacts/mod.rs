// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The `parse` information point: what an edit to a Python file is, read from the file's text before and after it and
//! never from the model (`prismpath/information/parsefacts.py`, `ParseFacts`). Two reading fields, `edit_kind` and
//! `behaviour_preserving`, over the syntax trees of `agent::contextcloud::pyast`.
//!
//!   encoding   a coding line for anything but utf-8 hides code from a parse of the text, and a text too big is not read
//!   strip      docstrings and annotations as far as the file and the node allow
//!   rename     alpha renaming of the locals of one function
//!   kinds      `edit_kind` and `behaviour_preserving`
//!   recursion  where Python's `RecursionError` falls
//!
//! The point never says more than the text shows. A change with no edit, a file that is not Python, a text that is too big
//! and any doubt read both fields at their restrictive values, `code` and `false`. Where this reading differs from Python's
//! the row is in DIVERGENCES.md.

mod encoding;
mod kinds;
mod names;
mod recursion;
mod rename;
mod strip;
mod tables;
mod tree_edit;

use std::time::{Duration, Instant};

use serde_json::{json, Value};

pub use tables::BUDGET_SECONDS;
pub use encoding::{all_utf8_declared, is_too_big, too_big, utf8_declared};
pub use kinds::{behaviour_preserving, edit_kind, exception_name, EDIT_KINDS};

/// The name of the information point, as the policy's manifest names it in `policy.points`.
pub const NAME: &str = "parse";
/// The reading of `edit_kind` when the point cannot answer.
pub const RESTRICTIVE_EDIT_KIND: &str = "code";

/// The text of a file edit: the path below the project, the text now and the text with the edit applied.
#[derive(Debug, Clone, Copy)]
pub struct Edit<'a> {
    pub relative: &'a str,
    pub old: &'a str,
    pub new: &'a str,
}

/// What the point answers for one change (`prismpath.ports.information.Evidence` of `ParseFacts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseEvidence {
    pub edit_kind: String,
    pub behaviour_preserving: bool,
    /// Empty when the point answered.
    pub why: String,
    /// `stats["behaviour"]`, absent when the point did not answer.
    pub behaviour: Option<String>,
}

impl ParseEvidence {
    /// The answer of a point that can say nothing, at the restrictive values.
    fn nothing(why: &str) -> ParseEvidence {
        ParseEvidence { edit_kind: RESTRICTIVE_EDIT_KIND.to_string(), behaviour_preserving: false, why: why.to_string(), behaviour: None }
    }

    /// The answer as the corpus writes it.
    pub fn to_json(&self) -> Value {
        json!({
            "readings": {"edit_kind": self.edit_kind, "behaviour_preserving": self.behaviour_preserving},
            "why": self.why,
            "stats": self.behaviour.as_ref().map_or_else(|| json!({}), |behaviour| json!({"behaviour": behaviour})),
        })
    }
}

/// `ParseFacts.facts`. `None` is a change whose edit could not be applied to the file. An answer that took longer than
/// `budget` is the restrictive one.
pub fn facts(edit: Option<Edit<'_>>, budget: Duration) -> ParseEvidence {
    let started = Instant::now();
    let Some(edit) = edit else { return ParseEvidence::nothing("the edit cannot be applied to the file") };
    if !edit.relative.ends_with(".py") {
        return ParseEvidence::nothing("not a Python file");
    }
    if too_big(&[edit.old, edit.new]) {
        return ParseEvidence::nothing("the file is too big to read");
    }
    let mut kind = edit_kind(edit.old, edit.new);
    let (value, behaviour) = behaviour_preserving(edit.old, edit.new);
    if matches!(kind, "docstring" | "annotation") && !value {
        // a kind that sounds inert is read only for an edit that is
        kind = RESTRICTIVE_EDIT_KIND;
    }
    if started.elapsed() > budget {
        return ParseEvidence::nothing("the reading took longer than its budget");
    }
    let why = if value || behaviour == "the syntax trees differ" { String::new() } else { behaviour.clone() };
    ParseEvidence { edit_kind: kind.to_string(), behaviour_preserving: value, why, behaviour: Some(behaviour) }
}
