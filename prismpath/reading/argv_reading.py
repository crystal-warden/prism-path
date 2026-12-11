# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What a run_command argv does, as the classifier reads it from the words alone.

`command_class` is the `command_class` field of a reading (prismpath/reading/classifier.py documents the field and
holds the program sets it reads). It lives here, beside the reading of words whose effect is decided after the
reading by something the text does not show: a bare pattern the shell expands on the disk into an action of `find`
(`expansion_hazard`), a git
command that makes a control path no list names yet (`git_control_target`), and a move, copy or link onto a directory
name that holds a listed control file (`lands_on_control_parent`). The Lean model is `commandClass`, `expansionHazard`,
`gitControlTarget`, `landsOnControlParent` and `withHazard` in formal/Classifier/Classify.lean, held to this module by the
differential harness (formal/diff/classifier_diff.py).

The program sets are read from the classifier module when a call is read, not when this module is imported, because
the classifier imports this module while it is still being defined.
"""
from __future__ import annotations

import os
from typing import Any, List, Optional


def _sets():
    from prismpath.reading import classifier
    return classifier


# The programs of READ_ONLY with an option that writes, deletes or runs a program. Checked against every program of
# the list: only `find` has one (-delete, -exec and the rest of FIND_EFFECTS). The others (ls, cat, grep, wc, head,
# tail, diff, du, stat and the rest) write nothing and run nothing whatever option a pattern expands into.
EXPANSION_HAZARD_PROGRAMS = ("find",)


def expansion_hazard(argv: List[str], literal: Any) -> bool:
    """True when a program of EXPANSION_HAZARD_PROGRAMS has a bare word that starts with a pattern character. The
    shell expands such a word on the disk, so with a file the agent named `-delete` it becomes that action. A word
    whose position `literal` names was quoted in the shell command, reaches the program as typed and is no hazard.
    `literal` comes from the hook alone (claude_code.literal_words), and an entry that is not an int marks nothing.
    `find` reads options after `--` too, so `--` does not end the search."""
    if program_name(argv[0]) not in EXPANSION_HAZARD_PROGRAMS:
        return False
    marked = {entry for entry in literal if type(entry) is int} if isinstance(literal, list) else set()
    glob_chars = _sets().GLOB_CHARS
    return any(word[:1] in glob_chars and position not in marked for position, word in enumerate(argv) if position)


def command_class(argv: List[str]) -> str:
    sets = _sets()
    first = argv[0]
    if first.startswith("/") and os.path.dirname(first) in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        base = os.path.basename(first)
    elif "/" in first:
        return "mutating"          # a program of the workspace: the classifier cannot see what it does
    else:
        base = first
    if not base or base in sets.PRIVILEGE:
        return "unknown"
    if base == "git":
        return "git"               # git_facts reads what it does, a URL included
    if base in sets.NETWORK or any(sets.URL.search(arg) for arg in argv[1:]):
        return "network"
    if base in sets.INSTALLERS and any(arg in sets.INSTALLERS[base] for arg in argv[1:2]):
        return "network"
    if base in ("python", "python3") and argv[1:3] == ["-m", "pip"]:
        return "network"
    if base == "find" and any(arg in sets.FIND_EFFECTS for arg in argv[1:]):
        return "mutating"
    if base in sets.READ_ONLY:
        return "read_only"
    if base in sets.MUTATING or base in sets.INSTALLERS:
        return "mutating"
    return "unknown"


LANDING_PROGRAMS = ("mv", "cp", "ln")       # programs that put a file or directory at a name another word gives
SYSTEM_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")


def program_name(first: str) -> Optional[str]:
    """The program an argv[0] names, as `command_class` reads it, or None for a program of the workspace."""
    if first.startswith("/") and os.path.dirname(first) in SYSTEM_DIRS:
        return os.path.basename(first)
    return None if "/" in first else first


def spells_name(text: str, name: str) -> bool:
    """True when `text` spells the lower case ASCII `name` up to ASCII case. Any other character stands for any letter,
    since a case insensitive filesystem may fold it onto one (the long s onto `s`)."""
    return len(text) == len(name) and all(not char.isascii() or char.lower() == want for char, want in zip(text, name))


def names_control_parent(word: str) -> bool:
    """True when the last name of a word is a directory name that holds a listed control file (`.cargo`, `.git` and
    the rest of `CONTROL_PARENT_NAMES`). An option word counts when its last name ends with one, since an option such
    as `-t.cargo` or `--target-directory=.cargo` carries the destination glued to it."""
    last = word.rstrip("/").rsplit("/", 1)[-1]
    for name in _sets().CONTROL_PARENT_NAMES:
        if spells_name(last, name) or (word.startswith("-") and len(last) >= len(name)
                                       and spells_name(last[len(last) - len(name):], name)):
            return True
    return False


def lands_on_control_parent(argv: List[str]) -> bool:
    """True when `mv`, `cp` or `ln` names a control parent in any word. Moving a directory that holds `config.toml`
    onto `.cargo` lands `.cargo/config.toml` with the agent's content, a file no path the call names reads as control.
    Source and destination are not told apart, which also reads moving such a directory away as control."""
    return program_name(argv[0]) in LANDING_PROGRAMS and any(names_control_parent(word) for word in argv[1:])


def _git_words(args: Any) -> Optional[List[str]]:
    """git's arguments when they are a list of at most `MAX_ARGV` strings with no NUL, as `git_facts` accepts them."""
    if not isinstance(args, list) or len(args) > _sets().MAX_ARGV:
        return None
    return args if all(isinstance(arg, str) and "\x00" not in arg for arg in args) else None


def git_control_target(subcommand: Any, args: Any) -> bool:
    """True when `git SUBCOMMAND ARGS` makes a control path the reading cannot name by its words. `git init` makes a
    git directory, at the root or below it, whose hooks and configuration the owner's next git command runs outside
    any sandbox, so it is a write of a control path wherever it points. `git mv` onto a control parent lands a control
    file as `lands_on_control_parent` says."""
    if subcommand == "init":
        return True
    words = _git_words(args)
    return subcommand == "mv" and words is not None and any(names_control_parent(word) for word in words)


def path_like_args(args: List[str]) -> List[str]:
    """The arguments of a command that may name a path: every non option word, and the value of an
    `--option=value` that holds a slash."""
    out, after_dashes = [], False
    for arg in args:
        if after_dashes:
            out.append(arg)
        elif arg == "--":
            after_dashes = True
        elif arg.startswith("-"):
            if "=" in arg and "/" in arg.split("=", 1)[1]:
                out.append(arg.split("=", 1)[1])
        else:
            out.append(arg)
    return out
