// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The git operation of a call (`git_facts` and its helpers in `prismpath/reading/classifier.py`).

use super::classify::{path_facts, path_like_args, PathFacts};
use super::pystr;
use super::tables;
use super::{listed, table_words, Config, Facts};

/// True when an option makes a read subcommand write a file, run a program or read outside the repository. git
/// accepts any unambiguous prefix of a long option, so a long argument that is a prefix of an unsafe one is unsafe, and
/// a short cluster that holds `O` is unsafe.
pub fn unsafe_option(argument: &str) -> bool {
    if tables::GIT_UNSAFE_OPTIONS.iter().any(|option| {
        argument == *option || argument.strip_prefix(option).is_some_and(|rest| rest.starts_with('='))
    }) {
        return true;
    }
    if argument.starts_with("--") {
        let name = argument.split('=').next().unwrap_or("");
        return pystr::char_length(name) >= 3 && tables::GIT_UNSAFE_LONG.iter().any(|option| option.starts_with(name));
    }
    argument.starts_with('-') && argument.contains('O')
}

fn is_dash_n_digits(argument: &str) -> bool {
    argument.strip_prefix("-n").is_some_and(|digits| !digits.is_empty() && pystr::all_ascii_digits(digits))
}

/// True when `git tag ARGS` or `git branch ARGS` only lists: no arguments at all, or every argument a listing flag, a
/// listing flag's value, or (after an explicit list flag) a pattern.
pub fn listing(subcommand: &str, arguments: &[&str]) -> bool {
    let flags = table_words(tables::GIT_LIST_FLAGS, subcommand).unwrap_or(&[]);
    let switches = table_words(tables::GIT_LIST_SWITCH, subcommand).unwrap_or(&[]);
    let listing_requested = arguments.iter().any(|argument| listed(switches, argument));
    let mut expect_value = false;
    for argument in arguments {
        if expect_value {
            expect_value = false;
            if argument.starts_with('-') {
                return false;
            }
        } else if listed(tables::GIT_LIST_VALUE_FLAGS, argument) {
            expect_value = true;
        } else if listed(flags, argument)
            || tables::GIT_LIST_PREFIXES.iter().any(|prefix| argument.starts_with(prefix))
            || (subcommand == "tag" && is_dash_n_digits(argument))
        {
            continue;
        } else if argument.starts_with('-') || !listing_requested {
            return false; // an unrecognised flag, or a bare name that would create something
        }
    }
    !expect_value
}

/// `(git_op, remote_class, path facts)` of `git SUBCOMMAND ARGS`. `arguments` is `None` when git's arguments are not a
/// list of at most `MAX_ARGV` strings without a NUL.
pub fn facts(
    subcommand: Option<&str>,
    arguments: Option<&[&str]>,
    config: &Config,
    disk: &mut dyn Facts,
) -> (&'static str, &'static str, Vec<PathFacts>) {
    let (Some(subcommand), Some(arguments)) = (subcommand, arguments) else {
        return ("unknown", "none", Vec::new());
    };
    if subcommand.is_empty() || subcommand.starts_with('-') || arguments.len() > tables::MAX_ARGV {
        return ("unknown", "none", Vec::new());
    }
    if arguments.iter().any(|argument| unsafe_option(argument)) {
        return ("unknown", "none", Vec::new());
    }
    if subcommand == "push" {
        let remote = arguments.iter().find(|argument| !argument.starts_with('-')).copied().unwrap_or("origin");
        let allowed = config.allowed_remotes.iter().any(|name| name == remote);
        return ("push", if allowed { "allowed" } else { "other" }, Vec::new());
    }
    if arguments.iter().any(|argument| pystr::contains_url(argument)) || listed(tables::GIT_NETWORK, subcommand) {
        return ("network", "none", Vec::new());
    }
    if subcommand == "remote" {
        let plain = arguments.iter().all(|argument| *argument == "-v" || *argument == "--verbose");
        return (if plain { "local_read" } else { "unknown" }, "none", Vec::new());
    }
    if subcommand == "reset" {
        return (if arguments.contains(&"--hard") { "mutating" } else { "local_write" }, "none", Vec::new());
    }
    let paths: Vec<PathFacts> = if listed(tables::GIT_PATH_ARGS, subcommand) {
        path_like_args(arguments).into_iter().map(|raw| path_facts(raw, disk)).collect()
    } else {
        Vec::new()
    };
    if listed(tables::GIT_LOCAL_READ, subcommand) {
        return ("local_read", "none", paths);
    }
    if (subcommand == "tag" || subcommand == "branch") && listing(subcommand, arguments) {
        return ("local_read", "none", paths);
    }
    if listed(tables::GIT_LOCAL_WRITE, subcommand) {
        return ("local_write", "none", paths);
    }
    if listed(tables::GIT_MUTATING, subcommand) {
        return ("mutating", "none", paths);
    }
    ("unknown", "none", Vec::new())
}
