// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The core's scope: which cases are decisions of the core and which a run leaves out, and the listings the
//! Python suite holds to its own.

use crate::core_image::core_policy;
use crate::core_image::core_render;
use crate::core_image::document::{member, obj, text};
use crate::core_image::evidence::cases::read_cases;
use prismpath_rs::canon2::{self, Doc};
use std::path::Path;

/// The canonical rendering of every case's image, one canon/2 line each (`{"case", "flow"}`), for the
/// Python suite to hold to `core_render.flow_of`.
pub fn render_lines(source: &Path) -> Result<String, String> {
    let cases = read_cases(&std::fs::read(source).map_err(|error| error.to_string())?)?;
    let mut out = Vec::new();
    for case in &cases {
        let flow = core_render::flow_of(&case.image).map_or(Doc::Null, Doc::Str);
        let line = canon2::write(&obj(vec![("case", text(&case.id)), ("flow", flow)])).map_err(|error| error.to_string())?;
        out.push(String::from_utf8(line).map_err(|error| error.to_string())?);
    }
    Ok(out.join("\n"))
}

/// Why a case is not a decision of the core, or None, as `core_evidence.outside_core` decides it from the
/// image alone: `engine-counter` when the oracle refuses the image for reading an engine counter (the
/// oracle's own check, ported in `core_policy`), `unrenderable` or `inferred-path`.
pub fn outside_core(image: &[u8], flow: Option<&str>) -> Option<&'static str> {
    let doc = canon2::read(image).ok()?;
    if core_policy::refuses_for_counter(image) {
        return Some("engine-counter");
    }
    if flow.is_none() {
        return Some("unrenderable");
    }
    let whens: Vec<&Doc> = match member(&doc, "rules") {
        Some(Doc::Arr(rules)) => rules.iter().filter_map(|rule| if let Doc::Obj(_) = rule { member(rule, "when") } else { None }).collect(),
        _ => Vec::new(),
    };
    let catch_all = |when: &Doc| matches!(when, Doc::Arr(items) if items.len() == 1 && (items[0] == text("always") || items[0] == text("never")));
    if matches!(member(&doc, "fields"), Some(Doc::Obj(fields)) if fields.is_empty()) && whens.iter().any(|when| !catch_all(when)) {
        return Some("inferred-path");
    }
    None
}

/// The ported check's result on every case, one canon/2 line each, for `core_evidence.py scope-check
/// --rust`, which holds it to the Python port and so to the oracle.
pub fn policy_lines(source: &Path) -> Result<String, String> {
    let cases = read_cases(&std::fs::read(source).map_err(|error| error.to_string())?)?;
    let mut out = Vec::new();
    for case in &cases {
        let mut members = vec![("case", text(&case.id))];
        match core_policy::load_policy(&case.image) {
            None => members.push(("policy", text("accepted"))),
            Some(refused) => {
                members.extend([("policy", text("refused")), ("cause", text(refused.cause)), ("code", Doc::Int(refused.code()))]);
                if let Some(field) = &refused.field {
                    members.push(("field", text(field)));
                }
                if let Some(reason) = &refused.reason {
                    members.push(("reason", text(reason)));
                }
            }
        }
        out.extend(canon2::write(&obj(members)).map_err(|error| error.to_string())?);
        out.push(b'\n');
    }
    String::from_utf8(out).map(|text| text.trim_end().to_string()).map_err(|error| error.to_string())
}
