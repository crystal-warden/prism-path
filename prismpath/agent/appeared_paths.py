# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What a shell command made appear that nothing held while it ran, written as a line the observation records.

The per call sandbox holds what exists when a command starts. Under bubblewrap a command can still make a control
path that did not exist (a nested CLAUDE.md, a `.claude` directory, a tool configuration file, `.git` at the
workspace root), replace a control path that is a link with a real one, or make a module or package beside a held
protected module that Python imports ahead of it (a package directory `pkg/auth/` beside `pkg/auth.py`, or a compiled
extension module `pkg/auth.cpython-310-x86_64-linux-gnu.so`). The runner (sandbox_exec.py) lists these names before
and after each command (`snapshot`), and when one appeared or changed kind it writes a line on standard error
(`note`), which observe.py records as `appeared` on the observation bound to the call's receipt.

This is detection and not prevention. The new path is still there after the command. The next shell command holds a
new control path, since `controls.discover` walks for control names before every command, and a new Python file that
could define a protected name, by the lag rule (zone_hold.py). A compiled extension module is not a Python file and is
not held, so the observation is what shows it. The control names are the ones `classifier.walk_names` finds,
so the list covers the first `classifier.WALK_LIMIT` entries of the workspace and not what lies below the
directories that walk skips.
"""
from __future__ import annotations

import importlib.machinery
import os
import stat
from typing import FrozenSet, List, Optional, Sequence, Tuple

from prismpath.reading import classifier

NOTE_START = "PrismPath saw this command create "      # observe.py reads a line that starts so as `appeared`
MAX_NAMED = 5
ROOT_NAMES = (".git",)      # walk_names skips `.git`, so a new one at the root is looked for by name

Entry = Tuple[str, str]     # (workspace relative path, its kind: file, directory or link)


def _kind(path: str) -> Optional[str]:
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return None
    if stat.S_ISLNK(mode):
        return "link"
    return "directory" if stat.S_ISDIR(mode) else "file"


def shadow_names(held: Sequence[str]) -> List[str]:
    """The workspace relative names that would shadow a held protected module if they appeared beside it: the
    package directory of the same name and each compiled extension module of it, which Python's path finder tries
    before the source file. A held directory and a package's `__init__.py` have none, since a package directory is
    found before any file beside it."""
    names: List[str] = []
    for rel in held:
        if rel.endswith("/") or not rel.endswith(".py") or os.path.basename(rel) == "__init__.py":
            continue
        module = rel[:-len(".py")]
        names.append(module)
        names.extend(module + suffix for suffix in importlib.machinery.EXTENSION_SUFFIXES)
    return names


def snapshot(workspace: str, held: Sequence[str]) -> FrozenSet[Entry]:
    """The control names below `workspace` and the shadow names of `held` that exist now, each with its kind."""
    entries = set()
    for path in classifier.walk_names(workspace):
        kind = _kind(path)
        if kind is not None:
            entries.add((os.path.relpath(path, workspace), kind))
    for rel in (*ROOT_NAMES, *shadow_names(held)):
        kind = _kind(os.path.join(workspace, rel))
        if kind is not None:
            entries.add((rel, kind))
    return frozenset(entries)


def appeared(before: FrozenSet[Entry], after: FrozenSet[Entry]) -> List[str]:
    """The paths in `after` that were not in `before` with the same kind, sorted."""
    return sorted({rel for rel, kind in after - before})


def note(paths: Sequence[str]) -> bytes:
    """The line for standard error naming what appeared, or empty when nothing did."""
    if not paths:
        return b""
    listed = ", ".join(paths[:MAX_NAMED]) + (f" and {len(paths) - MAX_NAMED} more" if len(paths) > MAX_NAMED else "")
    return (NOTE_START + f"{listed}, which no hold covered while it ran\n").encode("utf-8")
