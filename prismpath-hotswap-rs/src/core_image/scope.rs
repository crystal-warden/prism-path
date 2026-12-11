// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! Whether a `policy.core` uses grammar outside the scope a held ceiling states, the Rust twin of the ceiling
//! branch of `prismpath.distribution.install_ceiling.out_of_scope` (spec-policy-distribution.md, CL4).
//!
//! A ceiling holding a `policy.core` states the grammar its PEP may be sent. A release or an install set under it
//! uses only fields the ceiling defines, each defined as the ceiling defines it, and an int or a fixed field within
//! the ceiling's bounds. A category's values are the built ones, and no ceiling narrows them.

use crate::core_image::core_policy::{parse_def, split_words, Def};
use crate::core_image::document::member;
use prismpath_rs::canon2::{self, Doc};
use std::collections::BTreeMap;

/// A definition as the core reads it, with its options as written (the unit is compared as written).
struct Defined {
    def: Def,
    unit: Option<String>,
}

/// The definitions of a `policy.core` that loads, by field name. None when the image does not read as one.
fn definitions(body: &[u8]) -> Option<BTreeMap<String, Defined>> {
    let doc = canon2::read(body.strip_suffix(b"\n").unwrap_or(body)).ok()?;
    let Some(Doc::Obj(fields)) = member(&doc, "fields") else { return None };
    let mut out = BTreeMap::new();
    for (name, text) in fields {
        let Doc::Str(text) = text else { return None };
        let def = parse_def(name, text).ok()?;
        // `dict(word.split("=", 1) for word in words[1:])`: the last of a repeated option wins
        let unit = split_words(text).iter().skip(1).filter_map(|word| word.split_once('=')).filter(|(option, _)| *option == "unit").map(|(_, value)| value.to_string()).next_back();
        out.insert(name.clone(), Defined { def, unit });
    }
    Some(out)
}

/// A field the set uses is in the grammar the ceiling states for it: the same definition but for an int or a fixed
/// field, whose `min` and `max` may lie inside the ceiling's.
fn within(stated: &Defined, used: &Defined) -> bool {
    let (ceiling, field) = (&stated.def, &used.def);
    if (ceiling.kind, ceiling.scale, ceiling.rounding, ceiling.absent_ok) != (field.kind, field.scale, field.rounding, field.absent_ok) {
        return false;
    }
    if stated.unit != used.unit {
        return false;
    }
    if matches!(field.kind, "int" | "fixed") {
        return ceiling.lo <= field.lo && field.lo <= field.hi && field.hi <= ceiling.hi;
    }
    true
}

/// True when `body` uses grammar outside the scope of `ceiling`, the body of the ceiling's `policy.core`. With no
/// ceiling body the built domain alone is the scope, which the caller checked. A body that does not read as a
/// policy has no scope to be inside of, and a ceiling that does not read states nothing a field could be within.
pub fn out_of_scope(body: &[u8], ceiling: Option<&[u8]>) -> bool {
    let Some(ceiling) = ceiling else { return false };
    let Some(used) = definitions(body) else { return true };
    let Some(stated) = definitions(ceiling) else { return true };
    used.iter().any(|(name, one)| stated.get(name).is_none_or(|held| !within(held, one)))
}
