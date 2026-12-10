# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What a run_command argv does, as the classifier reads it from the words alone.

`command_class` is the `command_class` field of a reading (prismpath/reading/classifier.py documents the field and
holds the program sets it reads). It lives here, beside the reading of words whose effect is decided after the
reading by something the text does not show: a pattern the shell expands on the disk into an option word, and a git
command that makes a control path no list names yet (`git_control_target`). The Lean model is `commandClass`,
`optionPattern` and `gitControlTarget` in formal/Classifier/Classify.lean, held to this module by the differential
harness (formal/diff/classifier_diff.py).

The program sets are read from the classifier module when a call is read, not when this module is imported, because
the classifier imports this module while it is still being defined.
"""
from __future__ import annotations

import os
from typing import Any, List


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


def git_control_target(subcommand: Any, args: Any) -> bool:
    """True when `git SUBCOMMAND ARGS` makes a control path the reading cannot name by its words. `git init` makes a
    git directory, at the root or below it, whose hooks and configuration the owner's next git command runs outside
    any sandbox, so it is a write of a control path wherever it points."""
    return subcommand == "init"
