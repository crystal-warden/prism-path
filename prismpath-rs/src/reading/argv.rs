// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! What a `run_command` argv does, as the classifier reads it from the words alone
//! (`prismpath/reading/argv_reading.py`).

use super::pystr;
use super::tables;
use super::{listed, table_words};

/// The program an argv[0] names, as `command_class` reads it, or `None` for a program of the workspace.
pub fn program_name(first: &str) -> Option<&str> {
    if first.starts_with('/') && listed(tables::SYSTEM_DIRS, pystr::dirname(first)) {
        Some(pystr::basename(first))
    } else if first.contains('/') {
        None
    } else {
        Some(first)
    }
}

/// True when a program of `EXPANSION_HAZARD_PROGRAMS` has a bare word that starts with a pattern character. A word
/// whose position `literal` marks was quoted in the shell command and reaches the program as typed.
pub fn expansion_hazard(argv: &[&str], literal_positions: &[i64]) -> bool {
    match program_name(argv[0]) {
        Some(program) if listed(tables::EXPANSION_HAZARD_PROGRAMS, program) => {}
        _ => return false,
    }
    argv.iter().enumerate().skip(1).any(|(position, word)| {
        let starts_with_pattern = word.chars().next().is_some_and(|first| tables::GLOB_CHARS.contains(first));
        starts_with_pattern && !literal_positions.contains(&(position as i64))
    })
}

/// `command_class` of a non empty argv.
pub fn command_class(argv: &[&str]) -> &'static str {
    let first = argv[0];
    let base = if first.starts_with('/') && listed(tables::SYSTEM_DIRS, pystr::dirname(first)) {
        pystr::basename(first)
    } else if first.contains('/') {
        return "mutating"; // a program of the workspace: the classifier cannot see what it does
    } else {
        first
    };
    if base.is_empty() || listed(tables::PRIVILEGE, base) {
        return "unknown";
    }
    if base == "git" {
        return "git";
    }
    let rest = &argv[1..];
    if listed(tables::NETWORK, base) || rest.iter().any(|argument| pystr::contains_url(argument)) {
        return "network";
    }
    if let Some(fetch_words) = table_words(tables::INSTALLERS, base) {
        if rest.first().is_some_and(|argument| listed(fetch_words, argument)) {
            return "network";
        }
    }
    if (base == "python" || base == "python3") && argv.len() >= 3 && argv[1] == "-m" && argv[2] == "pip" {
        return "network";
    }
    if base == "find" && rest.iter().any(|argument| listed(tables::FIND_EFFECTS, argument)) {
        return "mutating";
    }
    if listed(tables::READ_ONLY, base) {
        return "read_only";
    }
    if listed(tables::MUTATING, base) || table_words(tables::INSTALLERS, base).is_some() {
        return "mutating";
    }
    "unknown"
}

/// True when `text` spells the lower case ASCII `name` up to ASCII case. Any other character stands for any letter,
/// since a case insensitive filesystem may fold it onto one (the long s onto `s`).
pub fn spells_name(text: &[char], name: &str) -> bool {
    let wanted: Vec<char> = name.chars().collect();
    text.len() == wanted.len()
        && text.iter().zip(&wanted).all(|(found, want)| !found.is_ascii() || found.to_ascii_lowercase() == *want)
}

/// True when the last name of a word is a directory name that holds a listed control file. An option word counts when
/// its last name ends with one, since `-t.cargo` and `--target-directory=.cargo` carry the destination glued on.
pub fn names_control_parent(word: &str) -> bool {
    let trimmed = word.trim_end_matches('/');
    let last: Vec<char> = trimmed.rsplit('/').next().unwrap_or("").chars().collect();
    let is_option = word.starts_with('-');
    tables::CONTROL_PARENT_NAMES.iter().any(|name| {
        let length = name.chars().count();
        spells_name(&last, name) || (is_option && last.len() >= length && spells_name(&last[last.len() - length..], name))
    })
}

/// True when `mv`, `cp` or `ln` names a control parent in any word.
pub fn lands_on_control_parent(argv: &[&str]) -> bool {
    program_name(argv[0]).is_some_and(|program| listed(tables::LANDING_PROGRAMS, program))
        && argv[1..].iter().any(|word| names_control_parent(word))
}

/// True when `git SUBCOMMAND ARGS` makes a control path the reading cannot name by its words. `words` is `None` when
/// git's arguments are not a list of at most `MAX_ARGV` strings without a NUL.
pub fn git_control_target(subcommand: Option<&str>, words: Option<&[&str]>) -> bool {
    if subcommand == Some("init") {
        return true;
    }
    subcommand == Some("mv") && words.is_some_and(|words| words.iter().any(|word| names_control_parent(word)))
}
