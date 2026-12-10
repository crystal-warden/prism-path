# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What a run_command argv does, as the classifier reads it from the words alone.

`command_class` is the `command_class` field of a reading (prismpath/reading/classifier.py documents the field and
holds the program sets it reads). It lives here, beside the reading of words whose effect is decided after the
reading by something the text does not show: a pattern the shell expands on the disk into an option word, a git
command that makes a control path no list names yet (`git_control_target`), and a move, copy or link onto a directory
name that holds a listed control file (`lands_on_control_parent`). The Lean model is `commandClass`, `optionPattern`,
`gitControlTarget` and `landsOnControlParent` in formal/Classifier/Classify.lean, held to this module by the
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


def is_pattern(word: str) -> bool:
    """True when a word holds a pattern character, which the shell expands against the disk before the program runs."""
    return any(char in _sets().GLOB_CHARS for char in word)


def option_pattern(args: List[str]) -> bool:
    """True when a word before `--` starts with a pattern character. The shell expands it on the disk, so a file the
    agent named `-r` or `-delete` turns the word into an option the reading never saw."""
    glob_chars = _sets().GLOB_CHARS
    for arg in args:
        if arg == "--":
            return False
        if arg[:1] in glob_chars:
            return True
    return False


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
    if base == "find" and any(is_pattern(arg) for arg in argv[1:]):
        return "mutating"          # the shell expands the pattern on the disk, and a file named `-delete` is an action
    if base in sets.READ_ONLY and option_pattern(argv[1:]):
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
