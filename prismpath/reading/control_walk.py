# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The bounded walk below the control trees, and the two checks of a zone reading that used to raise.

The decision path reads a hard linked file by walking every control tree for its inode, so that walk has to end. It
examines at most the limit it is given over all the trees, and it leaves out a control name that is a link out of the
workspace, since a link named `.mcp.json` that points at `/` says nothing about the workspace and would take the walk over
a disk. A walk that passes the limit gives no answer, and the caller reads that as unknown."""
import os
from pathlib import Path
from typing import Any, List, Optional


def _inside(path: str, workspace: Path) -> bool:
    root = str(workspace).rstrip("/")
    return path == str(workspace) or path.startswith(root + "/")


def escapes_workspace(tree: str, workspace: Path) -> bool:
    """True for a control tree inside the workspace that is a link leading out of it."""
    return _inside(tree, workspace) and os.path.islink(tree) and not _inside(os.path.realpath(tree), workspace)


def tree_files(trees: List[str], workspace: Path, limit: int) -> Optional[List[str]]:
    """Every file below the trees, counting each entry once over all of them, or None when more than `limit` are met."""
    found: List[str] = []
    seen = 0
    for tree in dict.fromkeys(trees):       # a tree named twice is walked, and counted, once
        if escapes_workspace(tree, workspace):
            continue
        for here, dirs, names in os.walk(tree):
            seen += len(dirs) + len(names)
            if seen > limit:
                return None
            found.extend(os.path.join(here, name) for name in names)
    return found


def argv_words(args: Any) -> Optional[List[str]]:
    """The words of a mutating command, or None when `argv` is not a list of text (a reading the hazard scan made)."""
    words = args.get("argv") if isinstance(args, dict) else None
    return words if isinstance(words, list) and all(isinstance(word, str) for word in words) else None


def reported_as_number(stats: Any) -> bool:
    """True when a point's `engine_disagreements` is a number that is not zero. The field holds a list of records."""
    reported = stats.get("engine_disagreements") if isinstance(stats, dict) else None
    return isinstance(reported, (int, float)) and bool(reported)
