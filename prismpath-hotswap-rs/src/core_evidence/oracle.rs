// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The Lean oracle as a child process: the decisions of a sample of a run, replayed through it.

use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

/// A decision as comparable members: route and target, or refuse with cause, code, field and reason (an
/// empty field, the oracle's spelling of a threshold on no field, is no field).
pub(super) fn normal_decision(decision: &serde_json::Value) -> Vec<String> {
    let get = |key: &str| decision.get(key).map(|value| match value {
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    });
    let verdict = get("decision").or_else(|| get("verdict")).unwrap_or_default();
    if verdict == "route" {
        return vec![verdict, get("target").unwrap_or_default()];
    }
    let code = get("cause_code").or_else(|| get("code")).unwrap_or_default();
    vec![verdict, get("cause").unwrap_or_default(), code, get("field").unwrap_or_default(), get("reason").unwrap_or_default()]
}

/// The oracle's answer to every frame, by the id the frame was sent under. `frames` is what `core-oracle --batch`
/// reads: for each case `case ID 1`, then the image, then the reading, each framed by its byte length.
pub(super) fn replay(oracle: &Path, frames: Vec<u8>) -> Result<HashMap<String, serde_json::Value>, String> {
    use std::io::Write;
    let mut child = Command::new(oracle)
        .arg("--batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("the oracle {}: {error}", oracle.display()))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = std::thread::spawn(move || stdin.write_all(&frames));
    let output = child.wait_with_output().map_err(|error| error.to_string())?;
    writer.join().expect("the writer thread").map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err("the oracle failed".to_string());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .map(|row| (row["id"].as_str().unwrap_or_default().to_string(), row))
        .collect())
}
