// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The hazard scan: what the raw text of a Bash command shows when the plain word grammar cannot read it
//! (`hazard_scan` and its helpers in `prismpath/agent/claude_code.py`).

use super::classify::path_ok;
use super::git::unsafe_option;
use super::pystr;
use super::tables;
use super::{listed, table_words, Facts, Reading};

fn path_part_names(token: &str, name: &str) -> bool {
    token.split('/').any(|part| part == name)
}

/// True when a token is a path the scan reads as a path fact: a home path, an absolute path outside the workspace, a
/// `..` or `.toolchain` component, a pattern, an over long token or one holding a NUL.
fn path_token(token: &str, workspace: &str) -> bool {
    token.starts_with('~')
        || (token.starts_with('/') && !(token == workspace || token.starts_with(&format!("{workspace}/"))))
        || path_part_names(token, "..")
        || path_part_names(token, ".toolchain")
        || token.chars().any(|character| tables::HAZARD_GLOB.contains(character))
        || pystr::char_length(token) > tables::MAX_PATH
        || token.contains('\0')
}

/// The tokens of the stripped text: split at white space, shell operators and `= : , { }`.
fn tokens(text: &str) -> Vec<&str> {
    text.split(|character: char| {
        pystr::is_space(character)
            || tables::HAZARD_TOKEN_SEPARATORS.contains(character)
            || tables::SHELL_OPERATORS.contains(character)
    })
    .filter(|token| !token.is_empty())
    .collect()
}

fn git_rank(operation: &str) -> u8 {
    tables::GIT_RANK.iter().find(|(name, _)| *name == operation).map_or(0, |(_, rank)| *rank)
}

/// What the tokens after a `git` token say it does.
fn git_operation_of(rest: &[&str]) -> &'static str {
    if rest.iter().any(|argument| unsafe_option(argument)) {
        return "unknown";
    }
    let Some(subcommand) = rest.iter().find(|argument| !argument.starts_with('-')).copied() else {
        return "none";
    };
    if subcommand == "push" {
        "push"
    } else if listed(tables::GIT_NETWORK, subcommand) {
        "network"
    } else if listed(tables::GIT_MUTATING, subcommand) {
        "mutating"
    } else if subcommand == "reset" {
        if rest.contains(&"--hard") {
            "mutating"
        } else {
            "none"
        }
    } else if subcommand == "remote" {
        let at = rest.iter().position(|argument| *argument == subcommand).unwrap_or(0);
        if rest[at + 1..].iter().all(|argument| *argument == "-v" || *argument == "--verbose") {
            "none"
        } else {
            "unknown"
        }
    } else if listed(tables::GIT_LOCAL_READ, subcommand) || listed(tables::GIT_LOCAL_WRITE, subcommand) {
        "none"
    } else {
        "unknown"
    }
}

fn git_scan(token_list: &[&str]) -> &'static str {
    let mut operation = "none";
    for (at, token) in token_list.iter().enumerate() {
        let here = if pystr::basename(token) == "git" { git_operation_of(&token_list[at + 1..]) } else { "none" };
        if git_rank(here) >= git_rank(operation) {
            operation = here;
        }
    }
    operation
}

fn writer_at(token: &str, rest: &[&str]) -> bool {
    let base = pystr::basename(token);
    listed(tables::SCAN_WRITERS, base)
        || (base == "find" && rest.iter().any(|argument| listed(tables::FIND_EFFECTS, argument)))
        || (base == "git" && rest.iter().any(|argument| listed(tables::GIT_WRITE_WORDS, argument)))
}

/// A `>` that sends output to a file: not `2>&1` or `>&2` (a duplicated descriptor) and not `>/dev/null`.
fn redirects(text: &str) -> bool {
    let characters: Vec<char> = text.chars().collect();
    let size = characters.len();
    let starts_with_at = |at: usize, wanted: &str| {
        let wanted: Vec<char> = wanted.chars().collect();
        characters.len() >= at + wanted.len() && characters[at..at + wanted.len()] == wanted[..]
    };
    let mut at = 0;
    while at < size {
        if characters[at] != '>' {
            at += 1;
            continue;
        }
        at += 1;
        if at < size && characters[at] == '>' {
            at += 1;
        }
        while at < size && (characters[at] == ' ' || characters[at] == '\t') {
            at += 1;
        }
        if starts_with_at(at, "&") && at + 1 < size && ("0123456789-".contains(characters[at + 1])) {
            at += 1;
        } else if starts_with_at(at, "/dev/null") {
            at += "/dev/null".len();
        } else {
            return true;
        }
    }
    false
}

fn destroyer_at(token: &str, rest: &[&str]) -> bool {
    let base = pystr::basename(token);
    base == "rm"
        || base == "rmdir"
        || base == "mv"
        || (base == "find" && rest.contains(&"-delete"))
        || (base == "git" && rest.iter().any(|argument| *argument == "rm" || *argument == "clean"))
}

/// The path a token names, as the plain grammar would hand it to the classifier: absolute against `cwd`.
fn scan_path(cwd: &str, token: &str) -> String {
    let joined = if token.starts_with('/') { token.to_string() } else { pystr::join(cwd, token) };
    spell(&joined)
}

/// The classifier reads `/workspace` as the sandbox mount; the hook spells it `/./workspace` so it stays a directory.
pub fn spell(raw: &str) -> String {
    if raw == tables::MOUNT || raw.starts_with(&format!("{}/", tables::MOUNT)) {
        format!("/.{raw}")
    } else {
        raw.to_string()
    }
}

/// A token that resolves, on the disk, to one of the agent's control paths, in a command that is not read only; or to
/// the workspace root or a directory that holds one, in a command that removes or moves.
fn control_evidence(text: &str, token_list: &[&str], cwd: &str, facts: &mut dyn Facts) -> bool {
    let writes = redirects(text) || token_list.iter().enumerate().any(|(at, token)| writer_at(token, &token_list[at + 1..]));
    if !writes {
        return false;
    }
    let destroys = token_list.iter().enumerate().any(|(at, token)| destroyer_at(token, &token_list[at + 1..]));
    for token in token_list {
        let path = scan_path(cwd, token);
        if !path.is_empty() && path_ok(&path) {
            let disk = facts.disk(&path);
            if disk.control || (destroys && disk.holder) {
                return true;
            }
        }
    }
    false
}

/// The reading of a Bash command the grammar does not read, when its text shows a hazard; `None` when the scan finds
/// nothing, in which case the command keeps the unknown reading and asks.
pub fn hazard_scan(command: &str, workspace: &str, cwd: &str, facts: &mut dyn Facts) -> Option<Reading> {
    let text: String = command.chars().filter(|character| !tables::HAZARD_STRIP.contains(*character)).collect();
    let words = pystr::ascii_words(&text);
    let token_list = tokens(&text);
    let kill = words.iter().any(|word| matches!(*word, "pkill" | "killall" | "kill"));
    let network_word = token_list
        .iter()
        .any(|token| !path_token(token, workspace) && pystr::ascii_words(token).iter().any(|word| listed(tables::NETWORK, word)));
    let installer = token_list.iter().enumerate().any(|(at, token)| {
        table_words(tables::SCAN_INSTALLERS, pystr::basename(token))
            .is_some_and(|fetch_words| token_list[at + 1..].iter().any(|argument| listed(fetch_words, argument)))
    });
    let network = network_word || pystr::contains_url(&text) || installer;
    let outside = token_list.iter().any(|token| {
        token.starts_with('~') || (token.starts_with('/') && !(*token == workspace || token.starts_with(&format!("{workspace}/"))))
    });
    let traversal = token_list.iter().any(|token| path_part_names(token, ".."));
    let toolchain = token_list.iter().any(|token| path_part_names(token, ".toolchain"));
    let glob = token_list.iter().any(|token| token.chars().any(|character| tables::HAZARD_GLOB.contains(character)));
    let long = token_list.iter().any(|token| pystr::char_length(token) > tables::MAX_PATH || token.contains('\0'));
    let git = git_scan(&token_list);
    let control = control_evidence(&text, &token_list, cwd, facts);
    let paths = outside || traversal || toolchain || glob || long || control;
    if !(kill || network || paths || git != "none") {
        return None;
    }
    let mut reading = Reading::unknown();
    reading.tool = "run_command";
    reading.kill_by_pattern = kill;
    reading.command_class = if network {
        "network"
    } else if paths {
        "mutating"
    } else {
        "unknown"
    };
    reading.path_scope = if long {
        "unknown"
    } else if outside {
        "outside"
    } else {
        "none"
    };
    reading.path_traversal = traversal;
    reading.path_in_toolchain = toolchain;
    reading.path_glob = glob;
    reading.path_control = control;
    reading.proc_class = "unknown";
    reading.git_op = git;
    reading.remote_class = if git == "push" { "other" } else { "none" };
    Some(reading)
}
