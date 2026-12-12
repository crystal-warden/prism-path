// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The decision use case of the governed agent: load the checked policy, decide one call, write its receipt, answer
//! (`prismpath/agent/decide.py`, `hook`, with `commands.hook_main` around it).
//!
//! `hook` takes the bytes Claude Code sends on standard input and returns the text the command prints, which is a
//! single JSON object. It FAILS CLOSED: whatever goes wrong (input that does not read, a missing or broken key, a
//! policy whose attestation does not verify, any error at all) the answer is `deny` with the registered cause 126
//! `agent:hook-error`, never an allow. An allowed call has a receipt in its session's journal before the answer is
//! given, and an answer that names a receipt names one that was written.
//!
//! A home that follows a stream is read as Python reads it (`follower.rs`), and its action floor is asked first in every
//! state (`floor.rs`), with the floor's receipts, its rate counts and its own run, which the end of the session seals.
//!
//! On Linux an allowed shell command, or one the person approves, runs in the per call sandbox the same policy compiles
//! to: the answer carries `updatedInput` (`rewrite`, `profile` and `zone_hold`).
//!
//! What this port leaves to the Python hook, and says so with a deny and never an allow: a release that holds
//! `agent.zones` of a home that follows a stream and the nested sandbox of `prismpath agent run`. A zone file whose
//! program and index are there is read by the Context Cloud adapter on Linux (`contextcloud`), which reads an edit that
//! changes the source of a file that defines no protected code as `unknown`. The answer of a
//! call it does decide is Python's byte for byte (`prismpath/portable/conformance/hook_io.json`).

use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use prismpath_rs::canon2::{self, Doc};
use prismpath_rs::causes;
use prismpath_rs::reading::posix::Bytes;
use prismpath_rs::reading::pystr;
use serde_json::{json, Map, Value};

use super::answer::{self, HOOK_ERROR, SANDBOX_ERROR};
use super::evaluate::{evaluate, CallOptions, ZoneSetting};
use super::{floor, follower};
use super::home::{load_checked, AgentError, Environment, RUNS_DIR};
use super::pyerr::{decode_utf8, detail, loads, repr};
use super::session::{read as read_session, AgentFold};
use super::zones::{Terms, ZoneContext};
use crate::core_image::{core_render, Decision as CoreDecision, DecisionKind, Policy, Verdict};
use crate::governor::{Decision, ExtrasOf, Governor, GovernorPolicy, PolicyFailure, Proposal, ReceiptJournal, StateRead};
use crate::run_extras::Extras;
use crate::run_seal::{CoreImage, SealedRelease};
use crate::run_store::{run_dir_name, Run, RunStore};

/// The events whose hook only reports what already happened.
pub const OUTCOME_EVENTS: [&str; 2] = ["PostToolUse", "PostToolUseFailure"];
/// How long a decision may take before the hook answers for it (`HOOK_DEADLINE_S`). Claude Code's own limit is 600
/// seconds and fails open, so the hook keeps a shorter one.
pub const HOOK_DEADLINE: Duration = Duration::from_secs(30);
/// The most a hook error line keeps of its detail.
const MAX_ERROR_DETAIL: usize = 200;
/// The hook error file stops growing at this size, so a failure that repeats cannot fill the disk.
const MAX_ERROR_FILE: u64 = 1 << 20;

/// Whether an allowed shell command is rewritten to run in the per call sandbox, which is what Python does where the
/// platform has one (`sandbox_hook.supported`, Linux).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// As the platform does: Linux has a sandbox, so a shell command the policy allows (or asks the person about) is
    /// rewritten to run in it, and refused with `agent:sandbox-unavailable` when it cannot be.
    Platform,
    /// No sandbox, the decision path of a platform that has none (and of the recorded corpus): a shell command is
    /// decided and not confined.
    Off,
}

impl SandboxMode {
    fn supported(self) -> bool {
        self == SandboxMode::Platform && cfg!(target_os = "linux")
    }
}

/// What a hook run is given besides the bytes on standard input.
#[derive(Debug, Clone)]
pub struct Options {
    pub environment: Environment,
    /// What the receipts of this process say decided them: `rust`. A corpus recorded by Python says `python`.
    pub decider: String,
    pub zone: ZoneSetting,
    pub sandbox: SandboxMode,
    /// The `agent run` flags the signed policy does not cover, written on every receipt.
    pub uncovered: Vec<String>,
    /// The paths the hook's own code is loaded from, which are control paths when they sit inside the workspace.
    pub hook_code: Vec<Bytes>,
    /// The clock, Unix seconds, for a test that holds it still. None is the system clock.
    pub now: Option<i64>,
    /// The interpreter and runner program the rewritten shell command names. None refuses every shell command that
    /// would have been rewritten, since nothing could run it.
    #[cfg(target_os = "linux")]
    pub runner: Option<super::rewrite::Runner>,
    /// Why the environment's runner was refused, when it was (`Runner::from_environment`). The command is then refused
    /// with this reason in place of the one for a hook with no runner.
    #[cfg(target_os = "linux")]
    pub runner_refusal: Option<String>,
}

impl Options {
    /// The zone setting this run reads zones with. A run that does not apply the per call sandbox does not confine the
    /// agent, whatever platform it is on, and the Context Cloud adapter is told so (`sandbox_hook.supported`).
    pub fn zone_setting(&self) -> ZoneSetting {
        match (&self.zone, self.sandbox.supported()) {
            (ZoneSetting::FromHome, false) => ZoneSetting::FromHomeWith(ZoneContext { sandboxed: false, ..ZoneContext::from_process() }),
            (other, _) => other.clone(),
        }
    }

    pub fn new(environment: Environment) -> Options {
        Options { environment, decider: crate::run_store::DECIDER.to_string(), zone: ZoneSetting::FromHome, sandbox: SandboxMode::Platform,
            uncovered: Vec::new(),
            hook_code: Vec::new(),
            now: None,
            #[cfg(target_os = "linux")]
            runner: None,
            #[cfg(target_os = "linux")]
            runner_refusal: None,
        }
    }
}

/// What stops a hook run, and which answer it gets.
enum Stop {
    /// Any failure: a deny (or a message for an event that denies nothing) with the hook error cause.
    Failed(String),
    /// An allowed shell command that cannot run in the sandbox: a deny with its own cause, and no hook error record.
    Sandbox(String),
}

impl From<AgentError> for Stop {
    fn from(failure: AgentError) -> Stop {
        Stop::Failed(failure.0)
    }
}

/// The hook's clock: the option's, or the system's.
fn clock(options: &Options) -> i64 {
    options.now.unwrap_or_else(now_seconds)
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// `hook_errors.record`: one unsigned line for a hook error answer, so `agent status` can count them. Best effort,
/// because the answer matters more than its record.
fn record_error(environment: &Environment, message: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = environment.config_dir().join("hook-errors.jsonl");
    if std::fs::metadata(&path).is_ok_and(|status| status.len() >= MAX_ERROR_FILE) {
        return;
    }
    let collapsed = pystr::split_whitespace(message).join(" ");
    let kept: String = collapsed.chars().take(MAX_ERROR_DETAIL).collect();
    let line = format!("{{\"time\": {}, \"detail\": {}}}\n", now_seconds(), answer::json_string(&kept));
    let _ = path.parent().map(std::fs::create_dir_all);
    let _ = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(&path).and_then(|mut file| file.write_all(line.as_bytes()));
}

/// `decide.deny_answer`: the deny with the hook error cause, recorded.
fn deny_answer(environment: &Environment, message: &str) -> String {
    record_error(environment, message);
    answer::deny(message, HOOK_ERROR, causes::code(HOOK_ERROR).map(i64::from))
}

/// The oracle's shape of a verdict (`{"verdict": "route", "target"}` or the refusal's members).
pub fn verdict_value(verdict: &Verdict) -> Value {
    match verdict {
        Verdict::Route { target } => json!({"verdict": "route", "target": target}),
        Verdict::Refuse(refusal) => {
            let mut members = Map::new();
            members.insert("verdict".to_string(), json!("refuse"));
            members.insert("cause".to_string(), json!(refusal.cause));
            if let Some(code) = refusal.code {
                members.insert("code".to_string(), json!(code));
            }
            for (name, value) in [("field", &refusal.field), ("reason", &refusal.reason), ("detail", &refusal.detail)] {
                if let Some(text) = value {
                    members.insert(name.to_string(), json!(text));
                }
            }
            Value::Object(members)
        }
    }
}

fn governor_decision(decision: &CoreDecision) -> Decision {
    Decision { kind: decision.kind.name().to_string(), cause: decision.cause.clone(), cause_code: decision.cause_code, verdict: verdict_value(&decision.verdict) }
}

/// The policy as the governor reaches it.
struct AgentPolicy(Arc<Policy>);

impl GovernorPolicy for AgentPolicy {
    fn reading_bytes(&self, reading: &Value) -> Result<Vec<u8>, PolicyFailure> {
        let failure = |message: String| PolicyFailure { kind: "ValueError".to_string(), message };
        let Doc::Obj(members) = canon2::from_json(reading).map_err(|error| failure(error.to_string()))? else {
            return Err(failure("a reading is not an object".to_string()));
        };
        self.0.reading_bytes(&members).map_err(failure)
    }

    fn decide(&self, reading: &[u8]) -> Result<Decision, PolicyFailure> {
        Ok(governor_decision(&self.0.decide(reading)))
    }
}

/// The core image code the run store asks of a seal: the flow of an image and the verdict on a reading.
pub struct AgentImage;

impl CoreImage for AgentImage {
    fn flow_of(&self, image: &[u8]) -> Option<String> {
        core_render::flow_of(image)
    }

    fn decide(&self, image: &[u8], reading: &[u8]) -> Result<Value, String> {
        let policy = Policy::new(image, super::home::domain_of(image)).map_err(|failure| failure.to_string())?;
        Ok(verdict_value(&policy.verdict(reading)))
    }

    fn sealed_release(&self, home: &Path, image: &[u8]) -> Option<SealedRelease> {
        match super::follower::sealed_policy_core(home, image) {
            Some(sealed) => Some(SealedRelease { sealed, install: false }),
            None => super::follower::sealed_floor(home, image).map(|sealed| SealedRelease { sealed, install: true }),
        }
    }
}

/// `classifier_mismatch`: why this policy cannot decide any reading the classifier makes, or None. An image recorded
/// for an older classifier bounds `classifier_version` below the current one, so the core would refuse every call as a
/// contract violation, and the hook says so in words with the fix instead.
fn classifier_mismatch(policy: &Policy) -> Option<String> {
    let Some(Doc::Obj(fields)) = policy_member(&policy.doc, "fields") else { return None };
    let bound = fields.iter().find(|(name, _)| name == "classifier_version").and_then(|(_, value)| if let Doc::Str(text) = value { Some(text.as_str()) } else { None }).unwrap_or("");
    let low = bound_of(bound, "min=");
    let high = bound_of(bound, "max=");
    let version = prismpath_rs::reading::tables::CLASSIFIER_VERSION as i128;
    if low.is_some_and(|low| version < low) || high.is_some_and(|high| version > high) {
        let made_for = high.or(low).map(|number| number.to_string()).unwrap_or_default();
        return Some(format!(
            "the recorded policy was made for classifier version {made_for} and this PrismPath reads calls as version {version}, so it can decide none of them; run `prismpath agent init` to record a current starter"
        ));
    }
    None
}

fn policy_member<'a>(doc: &'a Doc, name: &str) -> Option<&'a Doc> {
    match doc {
        Doc::Obj(members) => members.iter().find(|(key, _)| key == name).map(|(_, value)| value),
        _ => None,
    }
}

/// The first `-?[0-9]+` after `marker` in `text`, the way `re.search(r"min=(-?\d+)")` finds it.
fn bound_of(text: &str, marker: &str) -> Option<i128> {
    let mut from = 0;
    while let Some(found) = text[from..].find(marker) {
        let after = &text[from + found + marker.len()..];
        let digits_at = usize::from(after.starts_with('-'));
        let length = after[digits_at..].bytes().take_while(u8::is_ascii_digit).count();
        if length > 0 {
            return after[..digits_at + length].parse().ok();
        }
        from += found + marker.len();
    }
    None
}

/// `failure_class`: the class of a PostToolUseFailure, from fields the hooks reference documents. The error text itself is never kept.
fn failure_class(data: &Map<String, Value>) -> &'static str {
    if data.get("is_interrupt") == Some(&Value::Bool(true)) {
        return "interrupt";
    }
    let exit_code = data.get("error").and_then(Value::as_str).and_then(|text| text.strip_prefix("Exit code ")).is_some_and(|rest| {
        let digits = rest.strip_prefix('-').unwrap_or(rest);
        digits.chars().next().is_some_and(|first| first.is_ascii_digit())
    });
    if exit_code { "exit-nonzero" } else { "error" }
}

/// What the governor said in its own words, as Python's `str(exc)` of the error behind it: the part inside the
/// parentheses of "its receipt could not be written (RunError: ...)".
fn error_text(failure: &str) -> String {
    for lead in ["its receipt could not be written (", "the proposed decision could not be checked (", "the reading could not be decided ("] {
        if let Some(inner) = failure.strip_prefix(lead).and_then(|rest| rest.strip_suffix(')')) {
            return inner.split_once(": ").map_or(inner, |(_, message)| message).to_string();
        }
    }
    failure.to_string()
}

fn runs_dir(home: &Path) -> PathBuf {
    home.join(RUNS_DIR)
}

fn run_of(home: &Path, session: &str, options: &Options) -> Result<Run, Stop> {
    let store = RunStore::new(runs_dir(home), Some(AgentFold::shared()));
    store.get(session).map(|run| run.with_decider(&options.decider)).map_err(|failure| Stop::Failed(failure.to_string()))
}

/// SessionEnd: the outcomes the run never heard of recorded as such, then the run sealed. A run that cannot be sealed stays open.
fn end_session(home: &Path, session: &str, options: &Options) -> Result<String, Stop> {
    let follows = follower::follows(home);
    if runs_dir(home).join(run_dir_name(session)).exists() {
        let run = run_of(home, session, options)?;
        let _ = run.infer_outcomes(); // allowed and asked receipts with no outcome, recorded as such; never blocks the seal
        // a home that follows a stream seals with its instance key alone, and a run nothing the anchor signed attests stays open
        if let Err(failure) = run.seal(home, None, &options.decider, &AgentImage) {
            if !follows {
                return Err(Stop::Failed(failure.to_string()));
            }
        }
    }
    if follows {
        let store = RunStore::new(runs_dir(home), Some(AgentFold::shared()));
        floor::seal_floor_runs(&store, home, session, options);
        floor::seal_floor_receipts(home).map_err(|failure| Stop::Failed(failure.message))?;
    }
    Ok(answer::NOTHING.to_string())
}

/// A PostToolUse or PostToolUseFailure, recorded as the outcome of the call whose receipt carries the same `tool_use_id`.
/// An outcome is read only and decides nothing: the call already ran, so the answer is always `{}`.
fn record_outcome(home: &Path, data: &Map<String, Value>, session: &str, event: &str, options: &Options) -> Result<String, Stop> {
    if runs_dir(home).join(run_dir_name(session)).exists() {
        let run = run_of(home, session, options)?;
        let failure = (event == "PostToolUseFailure").then(|| failure_class(data));
        let null = Value::Null;
        run.outcome_of_hook(data.get("tool_use_id").unwrap_or(&null), event, data.get("tool_name").unwrap_or(&null), failure)
            .map_err(|problem| Stop::Failed(problem.to_string()))?;
    }
    Ok(answer::NOTHING.to_string())
}

/// Whether the call is an allowed shell command, or a question the person approves, which runs inside the sandbox.
#[cfg(target_os = "linux")]
fn needs_sandbox(data: &Map<String, Value>, decision: &CoreDecision, options: &Options) -> bool {
    let has_command = data.get("tool_input").and_then(Value::as_object).is_some_and(|input| input.get("command").is_some_and(Value::is_string));
    let runs = decision.kind == DecisionKind::Allow || (decision.kind == DecisionKind::Escalate && has_command);
    runs && data.get("tool_name").and_then(Value::as_str) == Some("Bash") && options.sandbox.supported()
}

/// PreToolUse: read the call, decide it, write its receipt, and answer.
fn decide_call(home: &Path, data: &Map<String, Value>, session: &str, policy: Arc<Policy>, terms: &Terms, options: &Options) -> Result<String, Stop> {
    if let Some(mismatch) = classifier_mismatch(&policy) {
        return Err(Stop::Failed(mismatch));
    }
    let input = Value::Object(data.clone());
    let refused_for_sandbox = std::cell::RefCell::new(None::<String>);
    let decided_reading = std::cell::RefCell::new(None::<serde_json::Map<String, Value>>);
    #[cfg(target_os = "linux")]
    let sandboxed = std::cell::RefCell::new(None::<(super::rewrite::Prepared, String)>);
    let runs = runs_dir(home);
    let propose = |state: Option<&Value>| -> Result<Proposal<'static>, String> {
        let history = state.and_then(Value::as_object);
        let hold_files = data.get("tool_name").and_then(Value::as_str) == Some("Bash") && options.sandbox.supported();
        let evaluation = evaluate(&input, &options.environment, &policy, home, &options.zone_setting(), history, &CallOptions { hook_code: &options.hook_code, hold_files, terms }).map_err(|failure| failure.0)?;
        #[cfg(target_os = "linux")]
        {
            *sandboxed.borrow_mut() = None;
            if needs_sandbox(data, &evaluation.decision, options) {
                if follower::follows(home) {
                    // the profile of a home that follows a stream holds the floor too, which this program cannot build
                    *refused_for_sandbox.borrow_mut() = Some(floor::SANDBOX_REASON.to_string());
                    return Err("sandbox".to_string());
                }
                match super::rewrite::prepare(data, home, &policy, &evaluation, options.runner.as_ref().ok_or(options.runner_refusal.as_deref().unwrap_or(super::rewrite::NO_RUNNER))) {
                    Ok(prepared) => *sandboxed.borrow_mut() = Some((prepared, evaluation.workspace.clone())),
                    Err(reason) => {
                        *refused_for_sandbox.borrow_mut() = Some(reason);
                        return Err("sandbox".to_string());
                    }
                }
            }
        }
        *decided_reading.borrow_mut() = Some(evaluation.reading.clone());
        #[allow(unused_mut)]
        let mut extras = Extras {
            tool_use_id: data.get("tool_use_id").and_then(Value::as_str).map(str::to_string),
            uncovered: options.uncovered.clone(),
            engine_disagreements: evaluation.engine_disagreements,
            zone_unknown: evaluation.zone_unknown,
            zone_questions: evaluation.zone_questions,
            zone_contracts: evaluation.zone_contracts,
            ..Extras::default()
        };
        #[cfg(target_os = "linux")]
        if let Some((prepared, _)) = sandboxed.borrow().as_ref() {
            extras.sandbox_profile = Some(prepared.profile_sha256.clone());
            extras.sandbox_backend = Some(super::rewrite::BACKEND.to_string());
            // the runner computes this digest again from the command it runs and reports it (the second observer)
            extras.sandbox_command_sha256 = data.get("tool_input").and_then(|input| input.get("command")).and_then(Value::as_str).map(|command| crate::sha256_hex(command.as_bytes()));
            extras.zone_hold = prepared.hold.record();
        }
        Ok(Proposal { reading: evaluation.raw, decision: governor_decision(&evaluation.decision), extras: ExtrasOf::Fixed(Box::new(extras)) })
    };
    let (image, decider, session_name) = (policy.image.clone(), options.decider.clone(), session.to_string());
    let open_runs = runs.clone();
    let opener: crate::governor::OpenJournal = Box::new(move || {
        let run = Run::open(&open_runs, &session_name, &image, Some(AgentFold::shared()))?.with_decider(&decider);
        Ok(Box::new(run) as Box<dyn ReceiptJournal>)
    });
    let governor = Governor::lazy(Box::new(AgentPolicy(policy.clone())), opener);
    let read_state = || -> Result<(Option<Value>, Option<usize>), String> {
        let (fields, held) = read_session(&runs, session, &[]);
        Ok((Some(Value::Object(fields)), held))
    };
    let state: Option<StateRead> = if policy.stateful { Some(&read_state) } else { None };
    let outcome = match governor.govern(&propose, state) {
        Ok(outcome) => outcome,
        Err(message) => {
            return Err(match refused_for_sandbox.into_inner() {
                Some(reason) => Stop::Sandbox(reason),
                None => Stop::Failed(message),
            })
        }
    };
    if let Some(failure) = outcome.failure {
        return Err(Stop::Failed(error_text(&failure)));
    }
    let (Some(index), Some(decision)) = (outcome.receipt, outcome.decision) else { return Err(Stop::Failed("the governor gave no receipt".to_string())) };
    if let Some(reading) = decided_reading.borrow().as_ref() {
        floor::note(home, reading); // the decision made, for a following home's heartbeat (H5)
    }
    let kind = match decision.kind.as_str() {
        "allow" => DecisionKind::Allow,
        "escalate" => DecisionKind::Escalate,
        _ => DecisionKind::Refuse,
    };
    #[cfg(target_os = "linux")]
    if let (Some((prepared, workspace)), Some(runner)) = (sandboxed.into_inner(), options.runner.as_ref()) {
        return super::rewrite::answer(&prepared, data, home, &policy, &workspace, runner, &options.hook_code, session, index, kind, decision.cause.as_deref(), decision.cause_code).map_err(Stop::Sandbox);
    }
    Ok(answer::decision_answer(kind, decision.cause.as_deref(), decision.cause_code, &answer::receipt_id(session, index)))
}

/// What the hook does with one parsed input.
fn run(raw: &[u8], options: &Options, event: &mut Option<Value>, unable: &mut Option<floor::Notice>) -> Result<String, Stop> {
    let text = decode_utf8(raw).map_err(Stop::Failed)?;
    let parsed = loads(text).map_err(Stop::Failed)?;
    if parsed.lone_surrogate {
        return Err(Stop::Failed("the hook input holds a lone surrogate escape, which the Rust hook does not read".to_string()));
    }
    let Value::Object(data) = parsed.value else { return Err(Stop::Failed("the hook input is not a JSON object".to_string())) };
    *event = Some(data.get("hook_event_name").cloned().unwrap_or(Value::Null));
    let session = match data.get("session_id") {
        Some(Value::String(session)) if !session.is_empty() => session.clone(),
        _ => return Err(Stop::Failed("the hook input names no session_id".to_string())),
    };
    let home = options.environment.config_dir();
    let now = clock(options);
    let name = event.as_ref().and_then(Value::as_str).unwrap_or("");
    // a home that follows a stream asks its action floor first in every state, before its release is read
    if name == "PreToolUse" && follower::follows(&home) && floor::floor_image(&home).is_some() {
        match floor::floor_hook(&home, &data, &session, options, now) {
            Ok(floor::Step::Answered(answer)) => return Ok(answer),
            Ok(floor::Step::Sandbox(reason)) => return Err(Stop::Sandbox(reason)),
            Ok(floor::Step::Release(notice)) => *unable = notice,
            Err(failure) => {
                *unable = failure.notice;
                return Err(Stop::Failed(failure.message));
            }
        }
    }
    let checked = load_checked(&home, now)?;
    // the names the home's manifest protects join the zone file's own (`zones.information_point`)
    let terms = Terms { protected: checked.terms.protected.clone(), ..Terms::default() };
    if name == "SessionEnd" {
        return end_session(&home, &session, options);
    }
    if OUTCOME_EVENTS.contains(&name) {
        return record_outcome(&home, &data, &session, name, options);
    }
    if name != "PreToolUse" {
        let shown = repr(event.as_ref().unwrap_or(&Value::Null));
        return Err(Stop::Failed(format!("the hook was called for {shown}; it answers PreToolUse and SessionEnd")));
    }
    decide_call(&home, &data, &session, Arc::new(checked.policy), &terms, options)
}

/// The answer to one hook input. It never fails: whatever goes wrong is a deny with cause 126, or for an event that
/// only reports what happened a message and nothing changed.
pub fn hook(raw: &[u8], options: &Options) -> String {
    let mut event: Option<Value> = None;
    let mut unable: Option<floor::Notice> = None;
    match run(raw, options, &mut event, &mut unable) {
        Ok(answer) => floor::annotate(answer, unable.as_ref()),
        Err(Stop::Sandbox(reason)) => answer::deny(&detail(&reason), SANDBOX_ERROR, causes::code(SANDBOX_ERROR).map(i64::from)),
        Err(Stop::Failed(reason)) => floor::annotate(failure_answer(options, event.as_ref(), &detail(&reason)), unable.as_ref()),
    }
}

/// The answer a failed run gives for each event: the call is denied, and an event that only reports is told so.
fn failure_answer(options: &Options, event: Option<&Value>, message: &str) -> String {
    match event.and_then(Value::as_str) {
        Some("SessionEnd") => answer::system_message(&format!(
            "PrismPath could not seal this session's run: cause {HOOK_ERROR} ({message}). `prismpath agent verify` seals it later."
        )),
        Some(name) if OUTCOME_EVENTS.contains(&name) => answer::system_message(&format!("PrismPath could not record this outcome ({message}). Nothing was changed.")),
        _ => deny_answer(&options.environment, message),
    }
}

/// `hook_within`: `hook(raw)`, or the answer that stands in for it when it takes longer than `deadline`. Claude Code
/// cancels a command hook that outlives its timeout and lets a tool call go on, so the hook keeps its own deadline and
/// answers before that. A call that was not decided is a deny with the hook error cause, and an event that only reports
/// gets the answer its failure path gives. The slow decision keeps running on a thread that the process leaving ends.
pub fn hook_within(raw: &[u8], options: &Options, deadline: Duration) -> String {
    let (sender, receiver) = mpsc::channel();
    let (held, worker_options) = (raw.to_vec(), options.clone());
    std::thread::spawn(move || {
        let _ = sender.send(hook(&held, &worker_options));
    });
    if let Ok(answer) = receiver.recv_timeout(deadline) {
        return answer;
    }
    let message = format!("the decision took longer than {} seconds", seconds_text(deadline));
    let event = decode_utf8(raw).ok().and_then(|text| loads(text).ok()).and_then(|parsed| parsed.value.get("hook_event_name").cloned());
    failure_answer(options, event.as_ref(), &message)
}

/// `{seconds:g}`: 30 for thirty seconds, 0.5 for half of one.
fn seconds_text(deadline: Duration) -> String {
    let seconds = deadline.as_secs_f64();
    if seconds.fract() == 0.0 { format!("{}", seconds as u64) } else { format!("{seconds}") }
}

/// The answer when standard input could not be read at all (`hook_main`): the deny with the hook error cause.
pub fn unreadable_input(options: &Options, message: &str) -> String {
    deny_answer(&options.environment, &detail(message))
}
