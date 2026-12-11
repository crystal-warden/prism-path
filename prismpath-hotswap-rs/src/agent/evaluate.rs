// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! One hook input read into a reading and decided under the home's policy (`claude_code.evaluate`).
//!
//! The adapter turns the input into the classifier's call, the classifier (`prismpath_rs::reading`) reads the call off
//! the disk and the zone information point, a Grep or Glob is walked for a link out of the workspace, and the
//! session's two history fields join the reading when the policy reads them. The decision is the policy's own.

use std::path::Path;

use prismpath_rs::canon2;
use prismpath_rs::reading::classify::classify;
use prismpath_rs::reading::disk::{DiskConfig, DiskReader};
use prismpath_rs::reading::hook::{hook_call, hook_reading};
use prismpath_rs::reading::posix::Bytes;
use prismpath_rs::reading::zone::{FixedInformationPoint, InformationPoint, ZoneSource};
use prismpath_rs::reading::{Config, Reading};
use serde_json::{json, Map, Value};

use super::home::Environment;
use super::search::{link_out_of, searched_directory};
use crate::core_image::{Decision, Policy};

/// Where the zone information point comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneSetting {
    /// The home's own zone file (`zones.information_point`): no file declares no zone, and a file this reader does not
    /// verify reads `unknown` for every path, so the policy asks.
    FromHome,
    /// One answer for every path, `none`, `protected` or `unknown`: a recorded input, as `information.fixed.fixed`.
    Fixed(&'static str),
}

/// What one hook input came to.
#[derive(Debug)]
pub struct Evaluation {
    pub decision: Decision,
    /// The reading as decided, session fields included.
    pub reading: Map<String, Value>,
    /// The reading's canonical bytes, which the receipt records.
    pub raw: Vec<u8>,
    pub engine_disagreements: Vec<Value>,
    pub zone_unknown: Vec<Value>,
    /// The workspace the call was read in (`HookResult.workspace`).
    pub workspace: String,
    /// What a shell command the hook rewrites holds of the owner's protected files, or why that cannot be planned
    /// here. Only a Bash call evaluated with `hold_files` has one.
    #[cfg(target_os = "linux")]
    pub hold: Option<Result<super::zone_hold::HoldPlan, String>>,
}

/// What a call is evaluated with besides its input and the policy.
pub struct CallOptions<'a> {
    /// The paths the hook's own code is loaded from, which are control paths when they sit inside the workspace.
    pub hook_code: &'a [Bytes],
    /// Set where a Bash call is rewritten into the per call sandbox: the hold on the owner's protected files is then
    /// planned before the decision, and the reading's `zone_hold` reads `linked` when a protected file is a link.
    pub hold_files: bool,
}

/// A failure to read or decide that the hook answers a deny with.
#[derive(Debug)]
pub struct EvaluationFailure(pub String);

/// The information point of the home: no zone file is no zone, a zone file this reader cannot verify says `unknown`.
fn home_information_point(home: &Path) -> Option<FixedInformationPoint> {
    let declared = home.join("zones.json").exists() || home.join("zones.attestation.json").exists();
    declared.then(|| FixedInformationPoint::answering("unknown"))
}

fn bytes_of(path: &str) -> Bytes {
    path.as_bytes().to_vec()
}

/// The walk of a Grep or Glob below its directory (`claude_code.decided_reading`): a link out of the workspace makes the
/// reading that of a listing of the link, and a walk that stopped at its bound reads `unknown`.
fn searched_reading(
    input: &Value,
    call: &Value,
    workspace: &str,
    reading: Reading,
    config: &Config,
    reader: &mut DiskReader,
) -> Reading {
    let searching = matches!(input.get("tool_name").and_then(Value::as_str), Some("Grep" | "Glob"));
    if reading.tool != "list_dir" || !searching {
        return reading;
    }
    let Some(listed) = call.pointer("/args/path").and_then(Value::as_str) else { return reading };
    if listed.starts_with('~') {
        return reading; // a home pattern already reads as outside the workspace and names nothing to walk
    }
    let walk = link_out_of(&searched_directory(listed), workspace);
    if !walk.finished {
        return Reading::unknown();
    }
    match walk.link {
        Some(link) => classify(&json!({"tool": "list_dir", "args": {"path": link}}), config, reader),
        None => reading,
    }
}

/// `claude_code.evaluate`. `session` is the session's history fields, which a policy that reads them takes as part of the
/// reading; a policy that reads them and is given none reads the most restrictive state.
pub fn evaluate(
    input: &Value,
    environment: &Environment,
    policy: &Policy,
    home: &Path,
    zone: &ZoneSetting,
    session: Option<&Map<String, Value>>,
    call: &CallOptions,
) -> Result<Evaluation, EvaluationFailure> {
    let (hook_code, hold_files) = (call.hook_code, call.hold_files);
    let workspace = prismpath_rs::reading::hook::workspace_for(input, environment.project_dir.as_deref(), &environment.working_directory);
    let user_home = environment.user_home();
    let config = DiskConfig::for_workspace(&bytes_of(&workspace), &bytes_of(&user_home), Some(&bytes_of(&home.to_string_lossy())), hook_code);
    let mut fixed = match zone {
        ZoneSetting::Fixed(answer) => Some(FixedInformationPoint::answering(answer)),
        ZoneSetting::FromHome => home_information_point(home),
    };
    let source = match fixed.as_mut() {
        Some(information_point) => ZoneSource::InformationPoint(information_point as &mut dyn InformationPoint),
        None => ZoneSource::NoneDeclared,
    };
    let mut reader = DiskReader::new(config, source);
    let hooked = hook_call(input, environment.project_dir.as_deref(), &environment.working_directory, &mut reader);
    let classifier_config = Config { allowed_remotes: Vec::new(), allowed_hosts: Vec::new(), zones: reader.zones() };
    let read = hook_reading(input, &hooked, &classifier_config, &mut reader);
    let mut read = searched_reading(input, &hooked.call, &hooked.workspace, read, &classifier_config, &mut reader);
    drop(reader);
    #[cfg(target_os = "linux")]
    let hold = (hold_files && input.get("tool_name").and_then(Value::as_str) == Some("Bash")).then(|| plan_hold(zone, home, &workspace));
    #[cfg(target_os = "linux")]
    if let Some(planned) = &hold {
        // the policy decides on whether a protected file is a link the sandbox cannot hold, and the receipt records it
        read.zone_hold = if planned.as_ref().is_ok_and(|plan| !plan.linked.is_empty()) { "linked" } else { "none" };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (hold_files, &mut read);
    let mut reading = match read.to_value() {
        Value::Object(members) => members,
        _ => return Err(EvaluationFailure("a reading is not an object".to_string())),
    };
    // a fixed point records no unknown log (`unknown_log`), so nothing is kept of why a path read unknown
    let zone_unknown = Vec::new();
    if policy.stateful {
        let history = session.cloned().unwrap_or_else(restrictive_session);
        reading.extend(history);
    }
    let doc = canon2::from_json(&Value::Object(reading.clone())).map_err(|failure| EvaluationFailure(failure.to_string()))?;
    let canon2::Doc::Obj(members) = doc else { return Err(EvaluationFailure("a reading is not an object".to_string())) };
    let raw = policy.reading_bytes(&members).map_err(EvaluationFailure)?;
    let decision = policy.decide(&raw);
    Ok(Evaluation {
        decision,
        reading,
        raw,
        engine_disagreements: Vec::new(),
        zone_unknown,
        workspace,
        #[cfg(target_os = "linux")]
        hold,
    })
}

/// `zone_hold.plan` of the zone information point this port has: no zone file declares none, and a fixed answer is the
/// recorded input's. A zone file is read by the Python hook, so a shell command whose hold would depend on it is not
/// planned here and the call cannot run in the sandbox.
#[cfg(target_os = "linux")]
fn plan_hold(zone: &ZoneSetting, home: &Path, workspace: &str) -> Result<super::zone_hold::HoldPlan, String> {
    use super::zone_hold::{plan, FixedNames, ZoneInformationPoint};
    match zone {
        ZoneSetting::Fixed(answer) => {
            let names = FixedNames { answer: answer.to_string(), why: "a fixed answer".to_string() };
            Ok(plan(&ZoneInformationPoint::Names(&names), Path::new(workspace)))
        }
        ZoneSetting::FromHome if home_information_point(home).is_none() => Ok(plan(&ZoneInformationPoint::Undeclared, Path::new(workspace))),
        ZoneSetting::FromHome => Err("the home declares a zone file, which the Python hook reads to hold the owner's protected files, so this command was not decided here and was not run; use `prismpath agent hook` on this platform".to_string()),
    }
}

/// `session_state.RESTRICTIVE`.
fn restrictive_session() -> Map<String, Value> {
    let (changes, shell) = prismpath_rs::reading::session::RESTRICTIVE;
    let mut out = Map::new();
    out.insert("session_protected_changes".to_string(), json!(changes));
    out.insert("session_shell_runs".to_string(), json!(shell));
    out
}
