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
use prismpath_rs::reading::zone::{clean_engine_disagreements, clean_zone_contracts, clean_zone_unknown, FixedInformationPoint, InformationPoint, ZoneSource};
use prismpath_rs::reading::{Config, Reading};
use serde_json::{json, Map, Value};

use super::home::Environment;
use super::parse_evidence;
use super::search::{link_out_of, searched_directory};
use super::zones::{self, SharedInformationPoint, Terms, ZoneContext};
use crate::core_image::{Decision, Policy};

/// Where the zone information point comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneSetting {
    /// The home's own zone file (`zones.information_point`): no file declares no zone, and a file that does not verify
    /// reads `unknown` for every path, so the policy asks. The program's `CONTEXTCLOUD` and `PATH` say whether Context
    /// Cloud is there, and on Linux the Context Cloud adapter asks it (`zones` and `contextcloud` modules).
    FromHome,
    /// The home's zone file, with the variables and the Context Cloud adapter the caller names.
    FromHomeWith(ZoneContext),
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
    /// How many questions the point put to Context Cloud, for a call whose `zone_reach` reads `none`.
    pub zone_questions: Option<i64>,
    /// Each contract statement as the call read it.
    pub zone_contracts: Vec<Value>,
    /// The control paths the zone information point names, which the per call sandbox holds read only.
    pub zone_control_paths: Vec<String>,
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
    /// What the home's manifest adds to the zone information point (`manifest_home.Terms`).
    pub terms: &'a Terms,
}

/// A failure to read or decide that the hook answers a deny with.
#[derive(Debug)]
pub struct EvaluationFailure(pub String);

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
    let (hook_code, hold_files, terms) = (call.hook_code, call.hold_files, call.terms);
    let workspace = prismpath_rs::reading::hook::workspace_for(input, environment.project_dir.as_deref(), &environment.working_directory);
    let user_home = environment.user_home();
    let config = DiskConfig::for_workspace(&bytes_of(&workspace), &bytes_of(&user_home), Some(&bytes_of(&home.to_string_lossy())), hook_code);
    let mut fixed = match zone {
        ZoneSetting::Fixed(answer) => Some(FixedInformationPoint::answering(answer)),
        _ => None,
    };
    let mut shared = zones_of_setting(zone, home, &policy.image, &workspace, terms);
    let observer: Option<SharedInformationPoint> = shared.clone();
    let source = match (fixed.as_mut(), shared.as_mut()) {
        (Some(information_point), _) => ZoneSource::InformationPoint(information_point as &mut dyn InformationPoint),
        (None, Some(information_point)) => ZoneSource::InformationPoint(information_point as &mut dyn InformationPoint),
        (None, None) => ZoneSource::NoneDeclared,
    };
    let mut reader = DiskReader::new(config, source);
    let hooked = hook_call(input, environment.project_dir.as_deref(), &environment.working_directory, &mut reader);
    let classifier_config = Config { allowed_remotes: Vec::new(), allowed_hosts: Vec::new(), zones: reader.zones() };
    // the point is handed the text the call gives each file before the call is read, and forgets it when it is decided
    if let Some(information_point) = &observer {
        let edits = zones::edit_texts(input, &hooked.call);
        information_point.with(|information_point| information_point.bind_edits(&edits));
    }
    let read = hook_reading(input, &hooked, &classifier_config, &mut reader);
    let files = parse_evidence::asked_by(policy).then(|| zones::edit_files(input, &hooked.call));
    let mut read = searched_reading(input, &hooked.call, &hooked.workspace, read, &classifier_config, &mut reader);
    drop(reader);
    let noted = observer.as_ref().map(|information_point| information_point_notes(information_point, &read));
    if let Some(information_point) = &observer {
        information_point.with(|information_point| information_point.release_edits());
    }
    #[cfg(target_os = "linux")]
    let hold = (hold_files && input.get("tool_name").and_then(Value::as_str) == Some("Bash")).then(|| plan_hold(zone, observer.as_ref(), &workspace));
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
    if let Some(files) = &files {
        // the parse point's evidence, or its restrictive values for a call it cannot read (`claude_code.evaluate`)
        reading.extend(parse_evidence::readings(read.tool, files));
    }
    let (engine_disagreements, zone_unknown, zone_questions, zone_contracts) = noted.unwrap_or_default();
    let zone_control_paths = observer.as_ref().map(|information_point| information_point.control_paths().iter().map(|path| String::from_utf8_lossy(path).to_string()).collect()).unwrap_or_default();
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
        engine_disagreements,
        zone_unknown,
        zone_questions,
        zone_contracts,
        zone_control_paths,
        workspace,
        #[cfg(target_os = "linux")]
        hold,
    })
}

/// What the point says of the call it read, which the receipt records: the engines that disagreed (`stats`), why a path
/// read `unknown`, how many questions a path that reads `none` took, and each contract statement. A point that has no such
/// answer, a fixed one, has nothing to record.
type Noted = (Vec<Value>, Vec<Value>, Option<i64>, Vec<Value>);

fn information_point_notes(information_point: &SharedInformationPoint, read: &Reading) -> Noted {
    information_point.with(|information_point| {
        let engines = match information_point.stats() {
            Some(Value::Object(stats)) => clean_engine_disagreements(stats.get("engine_disagreements").unwrap_or(&Value::Null)),
            _ => Vec::new(),
        };
        let unknown = if read.zone_reach == "unknown" {
            clean_zone_unknown(&information_point.unknown_log().unwrap_or(Value::Null), &information_point.unknown_reasons().unwrap_or_else(|| json!([])))
        } else {
            Vec::new()
        };
        let questions = if read.zone_reach == "none" { information_point.questions().and_then(|count| count.as_i64()).filter(|count| *count >= 0) } else { None };
        let contracts = if read.tool == "unknown" { Vec::new() } else { clean_zone_contracts(&information_point.contract_log().unwrap_or(Value::Null)) };
        (engines, unknown, questions, contracts)
    })
}

/// `zones.information_point` for the setting: the one place a home's zone file is read, for the release and for the
/// action floor of a home that follows a stream alike. A fixed answer reads no file.
pub(crate) fn zones_of_setting(zone: &ZoneSetting, home: &Path, image: &[u8], workspace: &str, terms: &Terms) -> Option<SharedInformationPoint> {
    match zone {
        ZoneSetting::Fixed(_) => None,
        ZoneSetting::FromHome => zones::information_point(home, image, workspace, &ZoneContext::from_process(), terms),
        ZoneSetting::FromHomeWith(context) => zones::information_point(home, image, workspace, context, terms),
    }
}

/// `zone_hold.plan` of the zone information point of the call: no zone file declares none, a fixed answer is the recorded
/// input's, and a point names its own files.
#[cfg(target_os = "linux")]
fn plan_hold(zone: &ZoneSetting, information_point: Option<&SharedInformationPoint>, workspace: &str) -> Result<super::zone_hold::HoldPlan, String> {
    use super::zone_hold::{plan, FixedNames, ZoneInformationPoint};
    if let ZoneSetting::Fixed(answer) = zone {
        let names = FixedNames { answer: answer.to_string(), why: "a fixed answer".to_string() };
        return Ok(plan(&ZoneInformationPoint::Names(&names), Path::new(workspace)));
    }
    Ok(match information_point {
        None => plan(&ZoneInformationPoint::Undeclared, Path::new(workspace)),
        Some(information_point) => plan(&ZoneInformationPoint::Names(information_point), Path::new(workspace)),
    })
}

/// `session_state.RESTRICTIVE`.
fn restrictive_session() -> Map<String, Value> {
    let (changes, shell) = prismpath_rs::reading::session::RESTRICTIVE;
    let mut out = Map::new();
    out.insert("session_protected_changes".to_string(), json!(changes));
    out.insert("session_shell_runs".to_string(), json!(shell));
    out
}
