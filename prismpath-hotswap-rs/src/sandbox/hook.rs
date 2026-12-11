// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What the Claude Code hook does to a Bash call the policy allowed, the port of `prismpath/agent/sandbox_hook.py`: the
//! call's command is replaced by a command that runs the original under the sandbox runner, with every other field of
//! the tool input carried over. Each argument, the original command above all, is quoted as `shlex.quote` quotes it,
//! so whatever the agent wrote is one argument to the runner and is read by a shell only inside the sandbox.
//!
//! Not ported here, because it is the agent part's work: compiling a signed policy image to a profile. A caller gives
//! `profile_for` the function that does it. The cache the Python hook keeps beside the recorded policy is read and
//! written the same way, so either runtime reuses the other's entries.

use crate::run_extras::valid_tool_use_id;
use super::bwrap;
use super::profile::{join, Profile};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const PROFILES_DIR: &str = "profiles";
pub const SANDBOX_CAUSE: &str = "agent:sandbox-unavailable";
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 120;
pub const MAX_TIMEOUT_SECONDS: u64 = 600;
/// The compiler version of `prismpath/agent/profile.py`, which this port does not run. A cache entry names the version
/// that compiled it, so an entry from an older compiler is never used.
pub const COMPILER_VERSION: u64 = 1;

/// The call was allowed but cannot be run inside the sandbox; the hook denies it with cause `agent:sandbox-unavailable`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRefused(pub String);

impl std::fmt::Display for SandboxRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SandboxRefused {}

/// Where the per call sandbox runs: inside the outer agent sandbox of `prismpath agent run`. The rewrite names the system
/// interpreter and a runner the launcher bound read only, and the runner reaches the launcher's decider over `socket`.
/// When `available` is false every shell command is refused, never run under the outer profile alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nested {
    pub python: String,
    pub runner: String,
    pub socket: String,
    pub available: bool,
    pub reason: String,
    pub backend: String,
}

/// Where the runner records what the command showed, bound to the call's receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observe {
    /// The run directory is reachable, so the runner records it.
    Run { run_dir: String, session: String, receipt: u64, image_sha256: String, profile_sha256: String, tool_use_id: Option<String> },
    /// Nested: the run directory is outside, so the decider records it.
    Socket { socket: String, session: String, receipt: u64, image_sha256: String, profile_sha256: String, tool_use_id: Option<String> },
}

impl Observe {
    fn arguments(&self) -> Vec<String> {
        let (first_flag, first, session, receipt, image, profile, tool_use_id) = match self {
            Observe::Run { run_dir, session, receipt, image_sha256, profile_sha256, tool_use_id } => ("--observe-run", run_dir, session, receipt, image_sha256, profile_sha256, tool_use_id),
            Observe::Socket { socket, session, receipt, image_sha256, profile_sha256, tool_use_id } => ("--observe-socket", socket, session, receipt, image_sha256, profile_sha256, tool_use_id),
        };
        let mut words: Vec<String> = [first_flag, first, "--observe-session", session, "--observe-receipt", &receipt.to_string(), "--observe-image", image, "--observe-profile", profile].iter().map(|word| word.to_string()).collect();
        // the id Claude Code gave the call, which the runner reports back as its own account of which call it ran
        if let Some(id) = tool_use_id {
            words.extend(["--observe-tool-use-id".to_string(), id.clone()]);
        }
        words
    }

    /// The same record with the id of the call it is for.
    fn naming(&self, call_id: Option<String>) -> Observe {
        let mut named = self.clone();
        match &mut named {
            Observe::Run { tool_use_id, .. } | Observe::Socket { tool_use_id, .. } => *tool_use_id = call_id,
        }
        named
    }
}

/// True where the sandbox applies: Linux. This module exists only there.
pub fn supported() -> bool {
    true
}

/// The time limit of one call: the Bash `timeout` (milliseconds, as Claude Code sends it) when it is a positive number,
/// else 120 s, never past 600 s.
pub fn call_timeout_seconds(tool_input: &Map<String, Value>) -> u64 {
    let Some(Value::Number(value)) = tool_input.get("timeout") else {
        return DEFAULT_TIMEOUT_SECONDS;
    };
    if let Some(whole) = value.as_i64() {
        return if whole > 0 { ((whole as i128 + 999) / 1000).clamp(1, MAX_TIMEOUT_SECONDS as i128) as u64 } else { DEFAULT_TIMEOUT_SECONDS };
    }
    if let Some(whole) = value.as_u64() {
        return ((whole as u128).div_ceil(1000)).clamp(1, MAX_TIMEOUT_SECONDS as u128) as u64;
    }
    let float = value.as_f64().unwrap_or(0.0);
    if float > 0.0 {
        (-((-float / 1000.0).floor())).clamp(1.0, MAX_TIMEOUT_SECONDS as f64) as u64
    } else {
        DEFAULT_TIMEOUT_SECONDS
    }
}

/// `shlex.quote`: a word of only `[A-Za-z0-9_@%+=:,./-]` is left as it is, an empty one is `''`, anything else is
/// wrapped in single quotes with each single quote written `'"'"'`.
pub fn shell_quote(word: &str) -> String {
    if word.is_empty() {
        return "''".to_string();
    }
    if word.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&byte)) {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', "'\"'\"'"))
}

/// `json.dumps(value, sort_keys=True, separators=(",", ":"))` with its default `ensure_ascii`.
pub fn python_json(value: &Value) -> String {
    let mut out = String::new();
    write_python_json(value, &mut out);
    out
}

fn write_python_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_python_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (position, item) in items.iter().enumerate() {
                if position > 0 {
                    out.push(',');
                }
                write_python_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (position, key) in keys.into_iter().enumerate() {
                if position > 0 {
                    out.push(',');
                }
                write_python_string(key, out);
                out.push(':');
                write_python_json(&map[key], out);
            }
            out.push('}');
        }
    }
}

fn write_python_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(character),
            _ => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// The one argument list of a rewritten command, ready to be quoted: what `rewrite_command` joins.
#[allow(clippy::too_many_arguments)]
pub fn rewrite_command(command: &str, workspace: &str, cwd: &str, profile: &Profile, python: &str, runner: &str, timeout_s: Option<u64>, observe: Option<&Observe>, backend: Option<&str>, control_paths: &[String], held: &[String]) -> String {
    // an empty `python` names a runner that is a program of its own (`prismpath-sandbox-run`), run with no interpreter
    let mut parts: Vec<String> = if python.is_empty() { vec![runner.to_string()] } else { vec![python.to_string(), "-I".to_string(), runner.to_string()] };
    parts.extend(["--workspace".to_string(), workspace.to_string(), "--cwd".to_string(), cwd.to_string(), "--profile".to_string(), python_json(&profile.to_object())]);
    if let Some(seconds) = timeout_s {
        parts.extend(["--timeout".to_string(), seconds.to_string()]);
    }
    if let Some(name) = backend.filter(|name| !name.is_empty()) {
        parts.extend(["--backend".to_string(), name.to_string()]); // nested: the launcher measured which per call sandbox works inside
    }
    for path in control_paths {
        parts.extend(["--control-path".to_string(), path.clone()]); // held read only beside the fixed control paths
    }
    for relative in held {
        parts.extend(["--zone-hold".to_string(), relative.clone()]);
    }
    if let Some(observed) = observe {
        parts.extend(observed.arguments());
    }
    parts.extend(["--".to_string(), command.to_string()]);
    parts.iter().map(|part| shell_quote(part)).collect::<Vec<_>>().join(" ")
}

/// The pieces `sandbox_input` takes besides the hook's own input.
pub struct InputOptions<'a> {
    pub python: &'a str,
    pub runner: &'a str,
    pub observe: Option<&'a Observe>,
    pub backend: Option<&'a str>,
    pub control_paths: &'a [String],
    pub held: &'a [String],
}

/// `updatedInput` for an allowed Bash call: the original tool input, whole, with only `command` replaced.
pub fn sandbox_input(hook_input: &Value, workspace: &str, profile: &Profile, options: &InputOptions) -> Result<Value, SandboxRefused> {
    let no_command = || SandboxRefused("the Bash call has no command to sandbox".to_string());
    let tool_input = hook_input.get("tool_input").and_then(Value::as_object).ok_or_else(no_command)?;
    let command = tool_input.get("command").and_then(Value::as_str).ok_or_else(no_command)?;
    let cwd = hook_input.get("cwd").and_then(Value::as_str).filter(|text| !text.is_empty()).unwrap_or(workspace);
    let mut out = tool_input.clone();
    let call_id = hook_input.get("tool_use_id").filter(|id| valid_tool_use_id(id)).and_then(Value::as_str).map(str::to_string);
    let observe = options.observe.map(|observe| observe.naming(call_id));
    let rewritten = rewrite_command(command, workspace, cwd, profile, options.python, options.runner, Some(call_timeout_seconds(tool_input)), observe.as_ref(), options.backend, options.control_paths, options.held);
    out.insert("command".to_string(), Value::String(rewritten));
    Ok(Value::Object(out))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// What ties a cached profile to the policy image it was compiled from and to the compiler that compiled it.
fn binding(image_sha: &str, compiler: u64, profile_sha: &str) -> String {
    sha256_hex(format!("prismpath.profile-cache/1\0{image_sha}\0{compiler}\0{profile_sha}").as_bytes())
}

fn cache_path(home: &Path, image_sha: &str) -> PathBuf {
    home.join(PROFILES_DIR).join(format!("{image_sha}.json"))
}

/// The cached profile of an image, when its entry parses, names this image and this compiler, and its profile hashes to
/// the hash the entry records.
fn cached_profile(home: &Path, image_sha: &str) -> Option<Profile> {
    let entry: Value = serde_json::from_slice(&std::fs::read(cache_path(home, image_sha)).ok()?).ok()?;
    let stored = entry.get("profile")?;
    let truthy = |name: &str| stored.get(name).is_some_and(|value| value.as_bool().unwrap_or_else(|| !value.is_null() && value != &json!(0)));
    let loaded = Profile {
        ro_mounts: stored.get("ro_mounts")?.as_array()?.iter().map(|item| item.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?,
        rw_path: stored.get("rw_path")?.as_str()?.to_string(),
        host_write: truthy("host_write"),
        network: truthy("network"),
        max_processes: u32::try_from(stored.get("max_processes")?.as_u64()?).ok()?,
        timeout_s: stored.get("timeout_s")?.as_u64()?,
        net: "none".to_string(),
    };
    let profile_sha = loaded.hash().ok()?;
    let intact = entry.get("image_sha256")?.as_str()? == image_sha
        && entry.get("profile_sha256")?.as_str()? == profile_sha
        && entry.get("compiler")?.as_u64()? == COMPILER_VERSION
        && entry.get("binding")?.as_str()? == binding(image_sha, COMPILER_VERSION, &profile_sha)
        && loaded.to_object() == *stored;
    intact.then_some(loaded)
}

/// The profile of `image`, from the cache in `home` or compiled by `compile` and cached. A cache that cannot be written
/// only costs the next call a compile. A profile that does not compile is a refusal, never a guess.
pub fn profile_for(home: &Path, image: &[u8], compile: &dyn Fn(&[u8]) -> Result<Profile, String>) -> Result<Profile, SandboxRefused> {
    let image_sha = sha256_hex(image);
    if let Some(loaded) = cached_profile(home, &image_sha) {
        return Ok(loaded);
    }
    let compiled = compile(image).map_err(|why| SandboxRefused(format!("the policy's sandbox profile did not compile: {}", why.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(160).collect::<String>())))?;
    let profile_sha = compiled.hash().map_err(|why| SandboxRefused(why.to_string()))?;
    let entry = json!({"image_sha256": image_sha, "profile_sha256": profile_sha, "compiler": COMPILER_VERSION,
                       "binding": binding(&image_sha, COMPILER_VERSION, &profile_sha), "profile": compiled.to_object()});
    let path = cache_path(home, &image_sha);
    let _ = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(path.parent().unwrap_or(home))?;
        let temporary = path.with_file_name(format!("{image_sha}.json.{}.tmp", std::process::id()));
        std::fs::write(&temporary, python_json(&entry))?;
        std::fs::rename(&temporary, &path)
    })();
    Ok(compiled)
}

/// The profile an allowed Bash call runs under, after the checks that make it runnable. Nested, it also refuses when
/// the outer sandbox cannot host the per call one, and when the profile asks for a view of the host (`/` read only):
/// inside, `/` is the outer sandbox's own root, which holds the model credential. `floor` is the `policy.core` of the
/// action floor a home that follows a stream holds: the profile is then the one joined from `image` and the floor, and a
/// floor that does not compile to a profile adds nothing.
pub fn sandbox_profile_for_call(hook_input: &Value, home: &Path, image: &[u8], nested: Option<&Nested>, floor: Option<&[u8]>, compile: &dyn Fn(&[u8]) -> Result<Profile, String>) -> Result<Profile, SandboxRefused> {
    let has_command = hook_input.get("tool_input").and_then(Value::as_object).is_some_and(|input| input.get("command").is_some_and(Value::is_string));
    if !has_command {
        return Err(SandboxRefused("the Bash call has no command to sandbox".to_string()));
    }
    if let Some(inside) = nested.filter(|inside| !inside.available) {
        let because = if inside.reason.is_empty() { String::new() } else { format!(" ({})", inside.reason) };
        return Err(SandboxRefused(format!("a per call sandbox cannot be nested inside the agent sandbox on this host, so the command was not run{because}")));
    }
    if !bwrap::available() {
        return Err(SandboxRefused(format!("{} is missing, so the command cannot be sandboxed", bwrap::BWRAP)));
    }
    let mut profile = profile_for(home, image, compile)?;
    if let Some(floor_image) = floor.filter(|floor_image| *floor_image != image) {
        if let Ok(floor_profile) = profile_for(home, floor_image, compile) {
            profile = join(&[profile.clone(), floor_profile]).map_err(|why| SandboxRefused(why.to_string()))?;
        }
    }
    if nested.is_some() && profile.ro_mounts.iter().any(|mount| mount == "/") {
        return Err(SandboxRefused("the policy lets a shell command see the host, and inside the agent sandbox that view would include the model credential, so the command was not run".to_string()));
    }
    Ok(profile)
}

/// (updatedInput, profile hash) for an allowed Bash call.
pub fn sandbox_allowed_bash(hook_input: &Value, workspace: &str, home: &Path, image: &[u8], python: &str, runner: &str, compile: &dyn Fn(&[u8]) -> Result<Profile, String>) -> Result<(Value, String), SandboxRefused> {
    if !bwrap::available() {
        return Err(SandboxRefused(format!("{} is missing, so the command cannot be sandboxed", bwrap::BWRAP)));
    }
    let profile = profile_for(home, image, compile)?;
    let options = InputOptions { python, runner, observe: None, backend: None, control_paths: &[], held: &[] };
    let updated = sandbox_input(hook_input, workspace, &profile, &options)?;
    let hash = profile.hash().map_err(|why| SandboxRefused(why.to_string()))?;
    Ok((updated, hash))
}
