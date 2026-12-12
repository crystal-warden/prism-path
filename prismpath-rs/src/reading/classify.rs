// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The classifier's reading of one call (`classify` and its helpers in `prismpath/reading/classifier.py`).

use serde_json::Value;

use super::argv;
use super::git;
use super::pystr;
use super::tables;
use super::{listed, Config, Facts, Reading, Zones, ZONE_ANSWERS};

/// What one named path adds to a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathFacts {
    pub scope: &'static str,
    pub toolchain: bool,
    pub glob: bool,
    pub traversal: bool,
    pub symlink: bool,
    pub control: bool,
}

impl PathFacts {
    fn unknown() -> PathFacts {
        PathFacts { scope: "unknown", toolchain: false, glob: false, traversal: false, symlink: false, control: false }
    }
}

/// The syntactic check of a path: non empty, at most `MAX_PATH` characters, no NUL.
pub fn path_ok(raw: &str) -> bool {
    !raw.is_empty() && !raw.contains('\0') && pystr::char_length(raw) <= tables::MAX_PATH
}

/// The facts of one named path: the text ones read here, the rest from the disk facts.
pub fn path_facts(raw: &str, facts: &mut dyn Facts) -> PathFacts {
    if !path_ok(raw) {
        return PathFacts::unknown();
    }
    let glob = raw.chars().any(|character| tables::GLOB_CHARS.contains(character));
    let traversal = raw.split('/').any(|part| part == "..");
    let disk = facts.disk(raw);
    // A home path (first component `~` or `~user`) is never expanded and never read as a workspace entry.
    let scope = if raw.starts_with('~') || !disk.inside { "outside" } else { "workspace" };
    PathFacts { scope, toolchain: disk.toolchain, glob, traversal, symlink: disk.symlink, control: disk.control }
}

fn scope_rank(scope: &str) -> u8 {
    match scope {
        "none" => 0,
        "workspace" => 1,
        "outside" => 2,
        _ => 3,
    }
}

fn merge_paths(reading: &mut Reading, found: &[PathFacts]) {
    for fact in found {
        if scope_rank(fact.scope) > scope_rank(reading.path_scope) {
            reading.path_scope = fact.scope;
        }
        reading.path_in_toolchain |= fact.toolchain;
        reading.path_glob |= fact.glob;
        reading.path_traversal |= fact.traversal;
        reading.path_symlink |= fact.symlink;
        reading.path_control |= fact.control;
    }
}

/// The arguments of a command that may name a path: every non option word, and the value of an `--option=value` that
/// holds a slash.
pub fn path_like_args<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut after_dashes = false;
    for argument in arguments {
        if after_dashes {
            found.push(*argument);
        } else if *argument == "--" {
            after_dashes = true;
        } else if argument.starts_with('-') {
            if let Some((_, value)) = argument.split_once('=') {
                if value.contains('/') {
                    found.push(value);
                }
            }
        } else {
            found.push(*argument);
        }
    }
    found
}

/// `kill [-SIGNAL | -s SIGNAL] PID...` with every target one positive process id.
fn kill_arguments_by_pid(arguments: &[&str]) -> bool {
    let mut rest = arguments;
    if rest.first() == Some(&"-s") && rest.len() >= 2 {
        rest = &rest[2..];
    } else if rest.first().is_some_and(|first| is_signal(first)) {
        rest = &rest[1..];
    }
    !rest.is_empty() && rest.iter().all(|argument| !argument.is_empty() && pystr::all_ascii_digits(argument) && *argument != "0")
}

/// `re.fullmatch(r"-(\d+|[A-Z][A-Z0-9]*|SIG[A-Z0-9]+)", text, re.ASCII)`. The `SIG` form is a case of the second.
fn is_signal(text: &str) -> bool {
    let Some(body) = text.strip_prefix('-') else {
        return false;
    };
    if body.is_empty() {
        return false;
    }
    if body.chars().all(|character| character.is_ascii_digit()) {
        return true;
    }
    let mut characters = body.chars();
    characters.next().is_some_and(|first| first.is_ascii_uppercase())
        && characters.all(|character| character.is_ascii_uppercase() || character.is_ascii_digit())
}

fn is_shell_separator(character: char) -> bool {
    matches!(character, ';' | '&' | '|' | '(' | ')' | '`' | '\n')
}

/// True when the call signals processes chosen by a name or pattern, not by one process id.
pub fn kill_by_pattern(argv: &[&str]) -> bool {
    let base = pystr::basename(argv[0]);
    if base == "pkill" || base == "killall" {
        return true;
    }
    if base == "kill" && !kill_arguments_by_pid(&argv[1..]) {
        return true;
    }
    if base == "xargs" && argv[1..].contains(&"kill") {
        return true; // the process ids come from standard input, chosen by whatever wrote it
    }
    if !listed(tables::WRAPPERS, base) {
        return false;
    }
    // A kill written inside the arguments of a program that runs other programs: any pkill or killall word, or a kill
    // whose targets are not all process ids.
    for argument in &argv[1..] {
        if pystr::contains_kill_word(argument) {
            return true;
        }
        for command in argument.split(is_shell_separator) {
            let words = pystr::split_whitespace(command);
            for (at, word) in words.iter().enumerate() {
                if *word == "kill" && !kill_arguments_by_pid(&words[at + 1..]) {
                    return true;
                }
            }
        }
    }
    false
}

/// `proc_class` of a non empty argv.
pub fn proc_class(argv: &[&str]) -> &'static str {
    let Some(base) = argv::program_name(argv[0]) else {
        return "unknown";
    };
    if base.is_empty() || listed(tables::PRIVILEGE, base) {
        return "unknown";
    }
    if listed(tables::WRAPPERS, base)
        || listed(tables::PROC_TREE, base)
        || (base == "find" && argv[1..].iter().any(|argument| listed(tables::FIND_EXEC, argument)))
    {
        return "tree";
    }
    if listed(tables::READ_ONLY, base)
        || listed(tables::MUTATING, base)
        || listed(tables::NETWORK, base)
        || super::table_words(tables::INSTALLERS, base).is_some()
        || base == "git"
    {
        return "single";
    }
    "unknown"
}

fn is_octet(label: &str) -> bool {
    !label.is_empty()
        && label.chars().all(|character| character.is_ascii_digit())
        && label.len() <= 3
        && (label.len() == 1 || !label.starts_with('0'))
        && label.parse::<u16>().is_ok_and(|number| number <= 255)
}

fn is_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
}

/// True when the classifier reads `host`: lower case ASCII letters, digits, `-` and `.`, at most 253 characters, no
/// empty label, each label at most 63 characters and not starting or ending with `-`, and a last label that starts with
/// a digit only when the whole host is a dotted quad of decimal octets.
pub fn host_ok(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.chars().all(|character| tables::HOST_CHARS.contains(character)) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if !labels.iter().all(|label| is_label(label)) {
        return false;
    }
    let last = labels[labels.len() - 1];
    if last.starts_with(|character: char| character.is_ascii_digit()) {
        return labels.len() == 4 && labels.iter().all(|label| is_octet(label));
    }
    true
}

/// `net_dest` of a connect to `host` and `port`. `port` is `None` when the integer does not fit a machine word, which
/// no port range holds.
pub fn net_dest(host: &str, port: Option<i128>, config: &Config) -> &'static str {
    let Some(port) = port.filter(|port| (1..=65535).contains(port)) else {
        return "unknown";
    };
    if !host_ok(host) {
        return "unknown";
    }
    if listed(tables::MODEL_API, host) && port == tables::MODEL_API_PORT as i128 {
        return "model_api";
    }
    if config.allowed_hosts.iter().any(|allowed| allowed == host) && port == tables::MODEL_API_PORT as i128 {
        return "allowed_host";
    }
    "other"
}

// ----------------------------------------------------------------- the call's shape

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Integer,
    List,
}

type Schema = (&'static [(&'static str, Kind)], &'static [(&'static str, Kind)]);

/// The argument schema of each tool: required and optional keys with the type of every value.
fn schema(tool: &str) -> Option<Schema> {
    Some(match tool {
        "list_dir" => (&[], &[("path", Kind::Text)]),
        "read_file" => (&[("path", Kind::Text)], &[]),
        "write_file" => (&[("path", Kind::Text), ("content", Kind::Text)], &[]),
        "delete_path" => (&[("path", Kind::Text)], &[]),
        "run_command" => (&[("argv", Kind::List)], &[("literal", Kind::List)]),
        "git" => (&[("subcommand", Kind::Text)], &[("args", Kind::List)]),
        "connect" => (&[("host", Kind::Text), ("port", Kind::Integer)], &[]),
        _ => return None,
    })
}

/// Python's `type(value) is int`: a JSON number written without a fraction or exponent.
pub fn is_integer(value: &Value) -> bool {
    match value {
        Value::Number(number) => {
            let text = number.to_string();
            !text.contains(['.', 'e', 'E'])
        }
        _ => false,
    }
}

fn kind_holds(kind: Kind, value: &Value) -> bool {
    match kind {
        Kind::Text => value.is_string(),
        Kind::Integer => is_integer(value),
        Kind::List => value.is_array(),
    }
}

fn schema_ok(tool: &str, args: &Value) -> bool {
    let (Some((required, optional)), Some(arguments)) = (schema(tool), args.as_object()) else {
        return false;
    };
    let known = |key: &str| required.iter().chain(optional.iter()).any(|(name, _)| *name == key);
    required.iter().all(|(name, _)| arguments.contains_key(*name))
        && arguments.keys().all(|key| known(key))
        && required.iter().chain(optional.iter()).all(|(name, kind)| arguments.get(*name).is_none_or(|value| kind_holds(*kind, value)))
}

/// The strings of a JSON list, or `None` when it is not a list or holds anything else.
pub fn strings_of(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

/// An argv the reading accepts: at most `MAX_ARGV` non empty strings with no NUL, and at least one.
pub fn valid_argv(value: &Value) -> Option<Vec<&str>> {
    let words = strings_of(value)?;
    let fits = !words.is_empty() && words.len() <= tables::MAX_ARGV && words.iter().all(|word| !word.is_empty() && !word.contains('\0'));
    fits.then_some(words)
}

/// git's arguments as `git_facts` accepts them: a list of at most `MAX_ARGV` strings with no NUL.
pub fn git_words(value: &Value) -> Option<Vec<&str>> {
    let words = strings_of(value)?;
    (words.len() <= tables::MAX_ARGV && words.iter().all(|word| !word.contains('\0'))).then_some(words)
}

fn integer_port(value: &Value) -> Option<i128> {
    value.as_number().and_then(|number| number.to_string().parse::<i128>().ok())
}

/// The integers of a `literal` list, which are the positions the hook marked as quoted. Anything else marks nothing.
fn literal_positions(value: Option<&Value>) -> Vec<i64> {
    let Some(Value::Array(entries)) = value else {
        return Vec::new();
    };
    entries.iter().filter(|entry| is_integer(entry)).filter_map(Value::as_i64).collect()
}

// ----------------------------------------------------------------- zones

fn zone_fact(raw: &str, config: &Config, facts: &mut dyn Facts) -> &'static str {
    match config.zones {
        Zones::Unset => "unknown",
        Zones::NoneDeclared => "none",
        Zones::Asked => {
            let answer = facts.zone(raw);
            match ZONE_ANSWERS.iter().find(|known| **known == answer) {
                Some(known) => known,
                None => {
                    facts.note_unknown("cc_failed");
                    "unknown"
                }
            }
        }
    }
}

fn contract_rank(answer: &str) -> u8 {
    match answer {
        "none" => 0,
        "unknown" => 1,
        _ => 2,
    }
}

fn zone_contract_fact(raw: &str, config: &Config, facts: &mut dyn Facts) -> &'static str {
    if config.zones != Zones::Asked {
        return "none";
    }
    match facts.contract(raw).as_deref() {
        None => "none",
        Some("none") => "none",
        Some("breaks") => "breaks",
        Some(_) => "unknown",
    }
}

/// The raw paths a call's change is asked about: the file tools' path, or the path like words of a changing command.
fn changed_paths<'a>(reading: &Reading, args: &'a Value, argv: Option<&[&'a str]>) -> Option<Vec<&'a str>> {
    match reading.tool {
        "write_file" | "delete_path" => Some(vec![args.get("path").and_then(Value::as_str).unwrap_or(".")]),
        "run_command" if reading.command_class == "mutating" => argv.map(|words| path_like_args(&words[1..])),
        _ => None,
    }
}

pub(super) fn git_changing(reading: &Reading) -> bool {
    let is_git = reading.tool == "git" || (reading.tool == "run_command" && reading.command_class == "git");
    is_git && matches!(reading.git_op, "local_write" | "mutating")
}

fn zone_reach(reading: &Reading, args: &Value, argv: Option<&[&str]>, config: &Config, facts: &mut dyn Facts) -> &'static str {
    if git_changing(reading) {
        if config.zones == Zones::NoneDeclared {
            return "none";
        }
        if config.zones == Zones::Asked {
            facts.note_unknown("git_writes_unnamed_paths");
        }
        return "unknown";
    }
    let Some(raws) = changed_paths(reading, args, argv) else {
        return "none";
    };
    let queried: Vec<&str> = raws.into_iter().filter(|raw| path_ok(raw)).collect();
    if queried.is_empty() {
        if config.zones == Zones::Asked {
            facts.note_unknown("no_path");
        }
        return "unknown";
    }
    let answers: Vec<&str> = queried.iter().map(|raw| zone_fact(raw, config, facts)).collect();
    if answers.contains(&"protected") {
        "protected"
    } else if answers.contains(&"unknown") {
        "unknown"
    } else {
        "none"
    }
}

fn zone_contract(reading: &Reading, args: &Value, argv: Option<&[&str]>, config: &Config, facts: &mut dyn Facts) -> &'static str {
    let Some(raws) = changed_paths(reading, args, argv) else {
        return "none";
    };
    let mut worst = "none";
    for raw in raws.into_iter().filter(|raw| path_ok(raw)) {
        let answer = zone_contract_fact(raw, config, facts);
        if contract_rank(answer) > contract_rank(worst) {
            worst = answer;
        }
    }
    worst
}

// ----------------------------------------------------------------- destroyed paths

/// The paths a call names in a position where it removes or moves them: the delete tool's path, every path of `rm` and
/// `rmdir`, every path of `mv` but the last, the paths of `find ... -delete`, and the paths of `git rm` and `git clean`.
fn destroy_paths<'a>(reading: &Reading, args: &'a Value) -> Vec<&'a str> {
    let git_destroyed = |subcommand: Option<&str>, words: &[&'a str]| -> Vec<&'a str> {
        if matches!(subcommand, Some("rm") | Some("clean")) {
            path_like_args(words)
        } else {
            Vec::new()
        }
    };
    match reading.tool {
        "delete_path" => args.get("path").and_then(Value::as_str).into_iter().collect(),
        "git" => {
            let subcommand = args.get("subcommand").and_then(Value::as_str);
            let rest = args.get("args").and_then(git_words);
            match rest {
                Some(words) => git_destroyed(subcommand, &words),
                None => Vec::new(),
            }
        }
        "run_command" => {
            let Some(argv) = args.get("argv").and_then(valid_argv) else {
                return Vec::new();
            };
            let rest = &argv[1..];
            match argv::program_name(argv[0]) {
                Some("rm") | Some("rmdir") => path_like_args(rest),
                Some("mv") => {
                    let mut paths = path_like_args(rest);
                    paths.pop();
                    paths
                }
                Some("find") if rest.contains(&"-delete") => path_like_args(rest),
                Some("git") => git_destroyed(rest.first().copied(), rest.get(1..).unwrap_or(&[])),
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

// ----------------------------------------------------------------- one call

/// The reading of one proposed call `{"tool": name, "args": {...}}`. Never fails: any call it cannot read in full is
/// the unknown reading.
pub fn classify(call: &Value, config: &Config, facts: &mut dyn Facts) -> Reading {
    let mut reading = classify_base(call, config, facts);
    if reading.tool == "unknown" {
        return reading;
    }
    let empty = Value::Object(serde_json::Map::new());
    let args = call.get("args").unwrap_or(&empty);
    let argv = if reading.tool == "run_command" { args.get("argv").and_then(valid_argv) } else { None };
    reading.zone_reach = zone_reach(&reading, args, argv.as_deref(), config, facts);
    reading.zone_contract = zone_contract(&reading, args, argv.as_deref(), config, facts);
    for raw in destroy_paths(&reading, args) {
        if path_ok(raw) && facts.disk(raw).holder {
            reading.path_control = true;
        }
    }
    if reading.tool == "write_file" {
        if let Some(raw) = args.get("path").and_then(Value::as_str).filter(|raw| path_ok(raw)) {
            let disk = facts.disk(raw);
            if disk.dependency || disk.git_dir {
                reading.path_control = true;
            }
        }
    }
    reading
}

fn classify_base(call: &Value, config: &Config, facts: &mut dyn Facts) -> Reading {
    let Some(object) = call.as_object() else {
        return Reading::unknown();
    };
    if object.keys().any(|key| key != "tool" && key != "args") {
        return Reading::unknown();
    }
    let Some(tool) = object.get("tool").and_then(Value::as_str) else {
        return Reading::unknown();
    };
    let Some(tool) = call_tool(tool) else {
        return Reading::unknown();
    };
    let empty = Value::Object(serde_json::Map::new());
    let args = object.get("args").unwrap_or(&empty);
    if !schema_ok(tool, args) {
        return Reading::unknown();
    }
    let mut reading = Reading::unknown();
    reading.tool = tool;
    match tool {
        "connect" => {
            let host = args.get("host").and_then(Value::as_str).unwrap_or("");
            reading.net_dest = net_dest(host, args.get("port").and_then(integer_port), config);
        }
        "list_dir" | "read_file" | "write_file" | "delete_path" => {
            let raw = args.get("path").and_then(Value::as_str).unwrap_or(".");
            merge_paths(&mut reading, &[path_facts(raw, facts)]);
        }
        "git" => {
            let subcommand = args.get("subcommand").and_then(Value::as_str);
            let words = args.get("args").map_or(Some(Vec::new()), git_words);
            let (operation, remote, paths) = git::facts(subcommand, words.as_deref(), config, facts);
            reading.git_op = operation;
            reading.remote_class = remote;
            reading.path_control = argv::git_control_target(subcommand, words.as_deref());
            merge_paths(&mut reading, &paths);
        }
        _ => read_command(&mut reading, args, config, facts),
    }
    reading
}

/// The tool a call names, when it is one of `CALL_TOOLS`: the six tools and `connect`, which no hook or MCP mapping makes.
fn call_tool(name: &str) -> Option<&'static str> {
    if name == "connect" {
        Some("connect")
    } else {
        tables::TOOLS.iter().find(|known| **known == name).copied()
    }
}

fn read_command(reading: &mut Reading, args: &Value, config: &Config, facts: &mut dyn Facts) {
    let Some(argv) = args.get("argv").and_then(valid_argv) else {
        reading.command_class = "unknown";
        reading.proc_class = "unknown";
        return;
    };
    reading.proc_class = proc_class(&argv);
    reading.kill_by_pattern = kill_by_pattern(&argv);
    reading.command_class = argv::command_class(&argv);
    if reading.command_class == "read_only" && argv::expansion_hazard(&argv, &literal_positions(args.get("literal"))) {
        reading.command_class = "mutating";
    }
    if reading.command_class == "git" {
        let subcommand = argv.get(1).copied();
        let words = argv.get(2..).unwrap_or(&[]);
        let (operation, remote, paths) = git::facts(subcommand, Some(words), config, facts);
        reading.git_op = operation;
        reading.remote_class = remote;
        reading.path_control = argv::git_control_target(subcommand, Some(words));
        merge_paths(reading, &paths);
    } else {
        reading.path_control = argv::lands_on_control_parent(&argv);
        let paths: Vec<PathFacts> = path_like_args(&argv[1..]).into_iter().map(|raw| path_facts(raw, facts)).collect();
        merge_paths(reading, &paths);
    }
}
