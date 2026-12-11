// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! A Claude Code PreToolUse hook input read into the classifier's call (`hook_call` and its helpers in
//! `prismpath/agent/claude_code.py`), and the reading of the hook input as a whole.

use serde_json::{json, Map, Value};

use super::classify::classify;
use super::pystr;
use super::scan::{hazard_scan, spell};
use super::tables;
use super::{listed, Config, Facts, Reading};

/// The classifier call for one hook input and the workspace root it is classified against.
pub struct HookCall {
    pub call: Value,
    pub workspace: String,
}

fn unknown_call() -> Value {
    json!({"tool": "unknown", "args": {}})
}

/// `CLAUDE_PROJECT_DIR` when set and not empty, else the input's `cwd`, else the process's.
pub fn workspace_for(hook_input: &Value, project_dir: Option<&str>, process_cwd: &str) -> String {
    let root = match project_dir {
        Some(directory) if !directory.is_empty() => directory,
        _ => hook_input.get("cwd").and_then(Value::as_str).unwrap_or(""),
    };
    if root.is_empty() { process_cwd.to_string() } else { root.to_string() }
}

fn absolute(raw: &str, cwd: &str) -> Option<String> {
    if raw.is_empty() {
        None
    } else if raw.starts_with('~') {
        Some(raw.to_string()) // a home path: the classifier reads it as outside the workspace, never expanded
    } else if raw.starts_with('/') {
        Some(spell(raw))
    } else {
        Some(spell(&pystr::join(cwd, raw)))
    }
}

/// The words of a command in the plain word grammar, or `None` when the command is outside it. Each word carries
/// whether a pattern character of it stood outside quotes, where the shell expands it against the disk.
fn split_marked(command: &str) -> Option<Vec<(String, bool)>> {
    let characters: Vec<char> = command.chars().collect();
    let mut words: Vec<(String, bool)> = Vec::new();
    let mut word: Option<(String, bool)> = None;
    let mut at = 0;
    while at < characters.len() {
        let character = characters[at];
        if character == ' ' || character == '\t' {
            if let Some(finished) = word.take() {
                words.push(finished);
            }
            at += 1;
        } else if tables::PLAIN.contains(character) {
            let (mut text, bare) = word.take().unwrap_or((String::new(), false));
            text.push(character);
            word = Some((text, bare || tables::GLOB_CHARS.contains(character)));
            at += 1;
        } else if character == '\'' || character == '"' {
            let close = characters[at + 1..].iter().position(|candidate| *candidate == character)? + at + 1;
            let other = if character == '\'' { '"' } else { '\'' };
            let quoted: String = characters[at + 1..close].iter().collect();
            if quoted.chars().any(|inside| !(tables::QUOTED.contains(inside) || inside == other)) {
                return None;
            }
            let (mut text, bare) = word.take().unwrap_or((String::new(), false));
            text.push_str(&quoted);
            word = Some((text, bare));
            at = close + 1;
        } else {
            return None;
        }
    }
    if let Some(finished) = word {
        words.push(finished);
    }
    Some(words)
}

/// The positions of the words of a Bash command that hold a pattern character with every one of them quoted, so the
/// shell passes the word as typed and never expands it.
fn literal_words(command: &str) -> Vec<usize> {
    let Some(marked) = split_marked(command) else {
        return Vec::new();
    };
    marked
        .iter()
        .enumerate()
        .filter(|(_, (text, bare))| !bare && text.chars().any(|character| tables::GLOB_CHARS.contains(character)))
        .map(|(position, _)| position)
        .collect()
}

/// `word.partition("=")` for a word that starts with `-`, else `("", "", word)`.
fn partition_option(word: &str) -> (&str, &str, &str) {
    if word.starts_with('-') {
        match word.split_once('=') {
            Some((head, value)) => (head, "=", value),
            None => (word, "", ""),
        }
    } else {
        ("", "", word)
    }
}

fn spell_word(word: &str) -> String {
    let (head, equals, value) = partition_option(word);
    if value.starts_with('/') { format!("{head}{equals}{}", spell(value)) } else { word.to_string() }
}

/// A word of a command run from a directory below the workspace root, spelled as the path it names. A bare word is a
/// path only when something of that name is there, so a subcommand or a pattern is left alone.
fn from_cwd(word: &str, cwd: &str, facts: &mut dyn Facts) -> String {
    let (head, equals, value) = partition_option(word);
    if word.starts_with('-') && !(!equals.is_empty() && value.contains('/')) {
        return word.to_string();
    }
    if value.starts_with('/') {
        return format!("{head}{equals}{}", spell(value));
    }
    if value.contains('/') || value.starts_with('.') || facts.exists(&pystr::join(cwd, value)) {
        return format!("{head}{equals}{}", spell(&pystr::join(cwd, value)));
    }
    word.to_string()
}

fn bash_argv(command: &Value, cwd: &str, workspace: &str, facts: &mut dyn Facts) -> Option<Vec<String>> {
    let command = command.as_str()?;
    if command.chars().any(|character| tables::SHELL_OPERATORS.contains(character)) {
        return None;
    }
    let words: Vec<String> = split_marked(command)?.into_iter().map(|(text, _)| text).collect();
    let (first, rest) = words.split_first()?;
    if !facts.inside(cwd, workspace) {
        return None; // a command run from outside the workspace acts on the directory it is in
    }
    let here = facts.same(cwd, workspace); // then the classifier's own join is the right one
    let mut argv = vec![first.clone()];
    for word in rest {
        if word.starts_with('~') || word.contains('{') {
            return None;
        }
        argv.push(if here { spell_word(word) } else { from_cwd(word, cwd, facts) });
    }
    Some(argv)
}

/// Every file a file tool names. A path that is missing or not a string makes the call unreadable.
fn file_paths<'a>(tool_input: &'a Map<String, Value>) -> Option<Vec<&'a str>> {
    let first_path = |holder: &'a Map<String, Value>| -> Option<&'a Value> {
        ["file_path", "notebook_path"].iter().find_map(|key| holder.get(*key))
    };
    let mut paths: Vec<Option<&Value>> = Vec::new();
    if let Some(top) = first_path(tool_input).filter(|value| !value.is_null()) {
        paths.push(Some(top));
    }
    if let Some(Value::Array(edits)) = tool_input.get("edits") {
        for edit in edits {
            if let Value::Object(entry) = edit {
                if ["file_path", "notebook_path"].iter().any(|key| entry.contains_key(*key)) {
                    paths.push(first_path(entry));
                }
            }
        }
    }
    if paths.is_empty() {
        return None;
    }
    paths.into_iter().map(|path| path.and_then(Value::as_str).filter(|text| !text.is_empty())).collect()
}

fn list_call(name: &str, tool_input: &Map<String, Value>, cwd: &str) -> Value {
    if tool_input.contains_key("paths") {
        return unknown_call(); // one call names one path; a search of several is read by a person
    }
    let base = match tool_input.get("path") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) if !text.is_empty() => Some(text.as_str()),
        Some(_) => return unknown_call(),
    };
    let base_absolute = match base {
        Some(text) => match absolute(text, cwd) {
            Some(path) => path,
            None => return unknown_call(),
        },
        None => spell(cwd),
    };
    if name == "Glob" {
        let Some(pattern) = tool_input.get("pattern").and_then(Value::as_str).filter(|text| !text.is_empty()) else {
            return unknown_call();
        };
        let path = if pattern.starts_with('~') {
            pattern.to_string() // a home pattern reads as outside the workspace, like a home path
        } else if pattern.starts_with('/') {
            spell(pattern)
        } else {
            format!("{}/{pattern}", base_absolute.trim_end_matches('/'))
        };
        return json!({"tool": "list_dir", "args": {"path": path}});
    }
    json!({"tool": "list_dir", "args": {"path": base_absolute}})
}

fn call_of(hook_input: &Value, workspace: &str, facts: &mut dyn Facts) -> Value {
    let Some(object) = hook_input.as_object() else {
        return unknown_call();
    };
    let (Some(name), Some(Value::Object(tool_input))) = (object.get("tool_name").and_then(Value::as_str), object.get("tool_input")) else {
        return unknown_call();
    };
    let cwd = object.get("cwd").and_then(Value::as_str).filter(|text| !text.is_empty()).unwrap_or(workspace);
    if name == "Read" {
        return match tool_input.get("file_path").and_then(Value::as_str).and_then(|raw| absolute(raw, cwd)) {
            Some(path) => json!({"tool": "read_file", "args": {"path": path}}),
            None => unknown_call(),
        };
    }
    if listed(tables::WRITE_TOOLS, name) {
        let Some(paths) = file_paths(tool_input) else {
            return unknown_call();
        };
        let mut spelled: Vec<String> = paths.iter().filter_map(|raw| absolute(raw, cwd)).collect();
        spelled.sort();
        spelled.dedup();
        return if spelled.len() == 1 {
            json!({"tool": "write_file", "args": {"path": spelled[0], "content": ""}})
        } else {
            unknown_call()
        };
    }
    if matches!(name, "Glob" | "Grep" | "LS") {
        return list_call(name, tool_input, cwd);
    }
    if name == "Bash" {
        let command = tool_input.get("command").unwrap_or(&Value::Null);
        let Some(argv) = bash_argv(command, cwd, workspace, facts) else {
            return unknown_call();
        };
        let literal = literal_words(command.as_str().unwrap_or(""));
        return if literal.is_empty() {
            json!({"tool": "run_command", "args": {"argv": argv}})
        } else {
            json!({"tool": "run_command", "args": {"argv": argv, "literal": literal}})
        };
    }
    unknown_call()
}

/// The classifier call for one PreToolUse hook input. What it cannot read is `unknown`.
pub fn hook_call(hook_input: &Value, project_dir: Option<&str>, process_cwd: &str, facts: &mut dyn Facts) -> HookCall {
    let workspace = workspace_for(hook_input, project_dir, process_cwd);
    let call = call_of(hook_input, &workspace, facts);
    HookCall { call, workspace }
}

/// The reading of a hook input: its call classified, or, for a Bash command that reads unknown, the hazard scan's
/// reading when it finds evidence.
pub fn hook_reading(hook_input: &Value, hook: &HookCall, config: &Config, facts: &mut dyn Facts) -> Reading {
    let reading = classify(&hook.call, config, facts);
    let call_unknown = hook.call.get("tool").and_then(Value::as_str) == Some("unknown");
    let command = hook_input
        .get("tool_name")
        .and_then(Value::as_str)
        .filter(|name| *name == "Bash")
        .and_then(|_| hook_input.get("tool_input"))
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str);
    if let (true, Some(command)) = (call_unknown, command) {
        let cwd = hook_input.get("cwd").and_then(Value::as_str).filter(|text| !text.is_empty()).unwrap_or(&hook.workspace);
        if let Some(scanned) = hazard_scan(command, &hook.workspace, cwd, facts) {
            return scanned;
        }
    }
    reading
}
