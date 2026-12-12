// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The cases of a run: an image, the flow it renders to, and readings (`cases.jsonl`).

use crate::core_image::core_render;
use crate::core_image::document::{str_of, unhex, lines, member};
use prismpath_rs::canon2::{self, Doc};

pub struct Case {
    pub id: String,
    pub image: Vec<u8>,
    pub flow: Option<String>,
    pub readings: Vec<Vec<u8>>,
}

pub fn read_cases(bytes: &[u8]) -> Result<Vec<Case>, String> {
    let mut cases = Vec::new();
    for line in lines(bytes) {
        let row = canon2::read(line).map_err(|error| format!("cases.jsonl: {error}"))?;
        let readings = match member(&row, "readings") {
            Some(Doc::Arr(items)) => items
                .iter()
                .map(|item| match item {
                    Doc::Str(value) => unhex(value),
                    _ => Err("a reading is hex".to_string()),
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("cases.jsonl: no readings".to_string()),
        };
        let flow = match member(&row, "flow") {
            Some(Doc::Str(flow)) => Some(flow.clone()),
            Some(Doc::Null) => None,
            _ => return Err("cases.jsonl: the flow is text or null".to_string()),
        };
        cases.push(Case { id: str_of(&row, "case")?.to_string(), image: unhex(str_of(&row, "image")?)?, flow, readings });
    }
    Ok(cases)
}

/// Why a case's stored flow is not the canonical rendering of its signed image (`core_evidence.flow_problem`).
pub(super) fn flow_problem(case: &Case) -> Option<String> {
    let flow = core_render::flow_of(&case.image);
    if case.flow == flow {
        return None;
    }
    Some(match flow {
        None => format!("case {}: the stored flow renders no image: the signed image has no rendering", case.id),
        Some(_) => format!("case {}: the stored flow is not the rendering of the signed image", case.id),
    })
}
