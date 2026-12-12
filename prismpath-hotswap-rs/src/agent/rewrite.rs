// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the hook does to an allowed shell command, or one the person approves, on Linux: the call runs inside the
//! per call sandbox the same policy compiles to (`prismpath/agent/decide.py`, the part of `hook` around
//! `sandbox_hook`).
//!
//! `prepare` is what happens before the receipt is written: compile (or read the cached) profile of the policy, and
//! check the hold on the owner's protected files can be named to the runner. A command that cannot run in the sandbox
//! is a `SandboxRefused` reason, which the hook answers with cause 129 and writes no receipt for. `answer` is what
//! happens after: the receipt exists, so the rewritten command can name it, and the answer carries `updatedInput`.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use prismpath_rs::reading::controls::extra_path;
use prismpath_rs::reading::posix::Bytes;
use serde_json::{Map, Value};

use super::answer::{self, receipt_id};
use super::evaluate::Evaluation;
use super::profile::{compile_profile, Role};
use super::zone_hold::{self, HoldPlan};
use crate::core_image::{DecisionKind, Policy};
use crate::run_store::run_dir_name;
use crate::sandbox::hook::{sandbox_input, sandbox_profile_for_call, InputOptions, Observe};
use crate::sandbox::profile::Profile;

/// The per call sandbox the rewritten command names. Either the interpreter and Python's `sandbox_exec.py`, or, with an
/// empty `python`, a runner program of its own that needs no interpreter (`prismpath-sandbox-run`, named in `script`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runner {
    pub python: String,
    pub script: String,
}

/// The name of the runner program that is installed beside the hook.
pub const NATIVE_RUNNER: &str = "prismpath-sandbox-run";

impl Runner {
    /// The native runner program at `program`, run with no interpreter.
    pub fn native(program: impl Into<String>) -> Runner {
        Runner { python: String::new(), script: program.into() }
    }

    /// The runner program installed beside `hook`, when it is there as a file.
    pub fn beside(hook: &Path) -> Option<Runner> {
        let program = hook.parent()?.join(NATIVE_RUNNER);
        program.is_file().then(|| Runner::native(program.to_string_lossy().to_string()))
    }
}

/// What a hook that was given no runner says when a shell command would have to be rewritten.
pub const NO_RUNNER: &str = "no per call sandbox runner is configured for this hook (prismpath-sandbox-run beside the hook, or PRISMPATH_SANDBOX_PYTHON and PRISMPATH_SANDBOX_RUNNER), so the command was not run";

impl Runner {
    /// The runner the hook's environment names, or None when it names none. Whoever sets the hook's environment would
    /// otherwise choose the program that is supposed to confine the command, so each of the two paths must be absolute,
    /// name a regular file, and be writable by its owner alone. A path that is not is refused with its reason, and the
    /// hook then refuses the command as it does when no sandbox can start.
    pub fn from_environment(python: Option<String>, script: Option<String>) -> Option<Result<Runner, String>> {
        if python.is_none() && script.is_none() {
            return None;
        }
        let (Some(python), Some(script)) = (python, script) else {
            return Some(Err("the sandbox runner needs both PRISMPATH_SANDBOX_PYTHON and PRISMPATH_SANDBOX_RUNNER, and only one is set, so the command was not run".to_string()));
        };
        for (name, path) in [("PRISMPATH_SANDBOX_PYTHON", &python), ("PRISMPATH_SANDBOX_RUNNER", &script)] {
            if let Err(reason) = pinned_program(path) {
                return Some(Err(format!("{name} is refused ({reason}), so the command was not run")));
            }
        }
        Some(Ok(Runner { python, script }))
    }
}

/// Whether `path` is an absolute path to a regular file that neither the group nor others can write.
fn pinned_program(path: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    if !Path::new(path).is_absolute() {
        return Err("the path is not absolute".to_string());
    }
    let status = std::fs::metadata(path).map_err(|error| format!("the file cannot be read: {error}"))?;
    if !status.is_file() {
        return Err("it is not a regular file".to_string());
    }
    if status.permissions().mode() & 0o022 != 0 {
        return Err("the group or others can write it".to_string());
    }
    Ok(())
}

/// The backend the per call sandbox of a hook not nested in `prismpath agent run` is recorded with.
pub const BACKEND: &str = "bwrap";

/// What a shell command that runs in the sandbox needs once its receipt is written.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub profile: Profile,
    pub profile_sha256: String,
    pub hold: HoldPlan,
    /// The control paths the zone information point names (the directory of its index), held before the runtime's own.
    pub zone_controls: Vec<String>,
}

/// The profile and the hold of one shell command, or why it cannot run in the sandbox.
pub fn prepare(data: &Map<String, Value>, home: &Path, policy: &Policy, evaluation: &Evaluation, runner: Result<&Runner, &str>) -> Result<Prepared, String> {
    let compile = |image: &[u8]| compile_profile(image, Role::Bash).map_err(|failure| failure.0);
    let input = Value::Object(data.clone());
    let profile = sandbox_profile_for_call(&input, home, &policy.image, None, None, &compile).map_err(|refused| refused.0)?;
    let hold = match evaluation.hold.clone() {
        Some(Ok(plan)) => plan,
        Some(Err(reason)) => return Err(reason),
        None => return Err("the hold on the owner's protected files was not planned for this call".to_string()),
    };
    if let Some(reason) = zone_hold::check_runnable(&hold, &policy.fields) {
        return Err(reason);
    }
    if let Err(reason) = runner {
        return Err(reason.to_string());
    }
    let profile_sha256 = profile.hash().map_err(|failure| failure.to_string())?;
    Ok(Prepared { profile, profile_sha256, hold, zone_controls: evaluation.zone_control_paths.clone() })
}

/// `_runtime_control_paths`: the PrismPath home and any hook code path sitting inside `workspace`, as sandbox control paths.
fn runtime_control_paths(home: &Path, workspace: &str, hook_code: &[Bytes]) -> Vec<String> {
    let workspace_bytes = workspace.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut covered: Vec<Vec<u8>> = Vec::new();
    let home_text = home.to_string_lossy();
    let home_control = format!("{}/", home_text.trim_end_matches('/'));
    if extra_path(home_control.as_bytes(), workspace_bytes).is_some() {
        out.push(home_control);
    }
    for raw in hook_code {
        let path = Path::new(std::ffi::OsStr::from_bytes(raw));
        if std::fs::symlink_metadata(path).is_err() {
            continue;
        }
        let is_directory = path.is_dir() && !path.is_symlink();
        let mut entry = raw.clone();
        if is_directory {
            while entry.last() == Some(&b'/') {
                entry.pop();
            }
            entry.push(b'/');
        }
        if extra_path(&entry, workspace_bytes).is_none() || covered.iter().any(|directory| raw.starts_with(directory)) {
            continue;
        }
        let text = String::from_utf8_lossy(&entry).to_string();
        if !out.contains(&text) {
            out.push(text);
            if is_directory {
                covered.push(entry);
            }
        }
    }
    out
}

/// The answer of a call that runs in the sandbox: `updatedInput` is the whole tool input with only the command replaced.
#[allow(clippy::too_many_arguments)]
pub fn answer(
    prepared: &Prepared,
    data: &Map<String, Value>,
    home: &Path,
    policy: &Policy,
    workspace: &str,
    runner: &Runner,
    hook_code: &[Bytes],
    session: &str,
    index: usize,
    kind: DecisionKind,
    cause: Option<&str>,
    cause_code: Option<i64>,
) -> Result<String, String> {
    let run_dir = home.join("runs").join(run_dir_name(session)).to_string_lossy().to_string();
    let observe = Observe::Run {
        run_dir,
        session: session.to_string(),
        receipt: index as u64,
        image_sha256: crate::sha256_hex(&policy.image),
        profile_sha256: prepared.profile_sha256.clone(),
        tool_use_id: None,
    };
    let mut control_paths = prepared.zone_controls.clone();
    control_paths.extend(runtime_control_paths(home, workspace, hook_code));
    let options = InputOptions {
        python: &runner.python,
        runner: &runner.script,
        observe: Some(&observe),
        backend: Some(BACKEND),
        control_paths: &control_paths,
        held: &prepared.hold.held,
    };
    let updated = sandbox_input(&Value::Object(data.clone()), workspace, &prepared.profile, &options).map_err(|refused| refused.0)?;
    let receipt = receipt_id(session, index);
    let cause_text = match cause_code {
        Some(code) => format!("{code} {}", cause.unwrap_or("None")),
        None => cause.unwrap_or("None").to_string(),
    };
    let (permission, reason) = match kind {
        DecisionKind::Allow => ("allow", None),
        DecisionKind::Escalate => ("ask", Some(format!("PrismPath asks you to decide this call: cause {cause_text}. Receipt {receipt}. If you approve it, it runs inside the PrismPath sandbox."))),
        DecisionKind::Refuse => return Err("a refusal never runs, so it is not rewritten".to_string()),
    };
    let reason = match reason {
        Some(text) if !prepared.hold.linked.is_empty() && cause == Some(zone_hold::link_cause()) => Some(zone_hold::linked_reason(&text, &prepared.hold)),
        other => other,
    };
    Ok(format!(
        "{{\"hookSpecificOutput\": {{\"hookEventName\": \"PreToolUse\", \"permissionDecision\": \"{permission}\"{}, \"updatedInput\": {}}}}}",
        reason.map_or(String::new(), |text| format!(", \"permissionDecisionReason\": {}", answer::json_string(&text))),
        python_dumps(&updated)
    ))
}

/// `json.dumps(value)`: members as `"key": value` separated by `, `, every character past ASCII as `\uXXXX`. An object's
/// members come in key order, where Python's come in the order the document wrote them (DIVERGENCES.md).
pub fn python_dumps(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => (if *flag { "true" } else { "false" }).to_string(),
        Value::Number(number) => number_text(number),
        Value::String(text) => answer::json_string(text),
        Value::Array(items) => format!("[{}]", items.iter().map(python_dumps).collect::<Vec<_>>().join(", ")),
        Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort();
            format!("{{{}}}", keys.into_iter().map(|key| format!("{}: {}", answer::json_string(key), python_dumps(&members[key]))).collect::<Vec<_>>().join(", "))
        }
    }
}

fn number_text(number: &serde_json::Number) -> String {
    if number.is_i64() || number.is_u64() {
        return number.to_string();
    }
    number.as_f64().map_or_else(|| number.to_string(), float_repr)
}

/// `repr(float)`: the shortest digits that read back, in fixed notation from 1e-4 up to 1e16 and in exponent form outside.
pub fn float_repr(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return (if value < 0.0 { "-Infinity" } else { "Infinity" }).to_string();
    }
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|character| *character != '.').collect();
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if (-4..16).contains(&exponent) {
        let body = if exponent >= 0 {
            let whole = exponent as usize + 1;
            let padded = if digits.len() < whole { format!("{digits}{}", "0".repeat(whole - digits.len())) } else { digits.clone() };
            let (integer, fraction) = padded.split_at(whole);
            format!("{integer}.{}", if fraction.is_empty() { "0" } else { fraction })
        } else {
            format!("0.{}{digits}", "0".repeat((-exponent - 1) as usize))
        };
        return format!("{sign}{body}");
    }
    let (first, rest) = digits.split_at(1);
    let fraction = if rest.is_empty() { String::new() } else { format!(".{rest}") };
    format!("{sign}{first}{fraction}e{}{:02}", if exponent < 0 { '-' } else { '+' }, exponent.abs())
}

#[cfg(test)]
mod tests {
    use super::float_repr;

    #[test]
    fn a_float_is_spelled_as_python_spells_it() {
        let cases: [(f64, &str); 14] = [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (2500.5, "2500.5"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-5, "1.5e-05"),
            (123456789012345.0, "123456789012345.0"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e300, "1.5e+300"),
            (5e-324, "5e-324"),
            (0.1 + 0.2, "0.30000000000000004"),
            (-12345.678, "-12345.678"),
        ];
        for (value, wanted) in cases {
            assert_eq!(float_repr(value), wanted, "{value:e}");
        }
    }
}
