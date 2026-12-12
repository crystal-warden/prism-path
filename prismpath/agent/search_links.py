# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The walk below a Grep or Glob search for a symbolic link that leaves the workspace.

The classifier reads the one path a call names. A search reads everything below that path, and a search tool that
follows links reads through a link to a directory outside the workspace. So before a Grep or Glob is decided, the hook
walks the searched directory and names the first link whose target resolves outside the workspace. The hook then
decides the search as a listing of that link, which the classifier reads as outside the workspace.

The walk has its own bound, `SEARCH_WALK_LIMIT` entries or `SEARCH_WALK_BUDGET_S` seconds, whichever comes first
(design decision 2026-12-10), far above the control file walk's `classifier.WALK_LIMIT` so a search of a large project
decides normally, and well inside the hook's 30 second deadline. It skips the directories the control file walk skips
(`classifier.WALK_SKIP`, such as `.git`, `node_modules` and `.venv`). Past the bound the answer is that the walk did
not finish, which the hook reads as `unknown` and never as no link. A link whose target
stays inside the workspace is walked through, once for each target, so a link out behind it is found and a link loop
ends. A directory the hook cannot read is passed over, since a search run as the same user cannot read it either.
What the walk reads is an observation of the disk at the moment of the call, like the classifier's `disk_facts`.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import List, Optional, Set

from prismpath.reading import classifier

SEARCH_WALK_LIMIT = 1_000_000       # entries examined below a searched directory
SEARCH_WALK_BUDGET_S = 2.0          # seconds the walk may take, measured from its start
CLOCK_EVERY = 1024                  # entries between two readings of the clock, which is the costlier call


@dataclass(frozen=True)
class SearchWalk:
    """What the walk below a searched directory found. `link` is the first link out of the workspace, or None.
    `finished` is False when the walk stopped at the bound before it had seen every entry."""
    link: Optional[str]
    finished: bool


def _inside(resolved: str, workspace_real: str) -> bool:
    return resolved == workspace_real or resolved.startswith(workspace_real.rstrip("/") + "/")


def link_out_of(top: str, workspace: str) -> SearchWalk:
    """Walk `top` for a symbolic link whose target resolves outside `workspace`. A `top` that does not resolve inside
    the workspace is not walked, since the classifier reads it as outside on its own."""
    workspace_real = os.path.realpath(workspace)
    top_real = os.path.realpath(top)
    if not _inside(top_real, workspace_real) or not os.path.isdir(top_real):
        return SearchWalk(None, True)
    pending: List[str] = [top_real]
    walked: Set[str] = {top_real}
    examined = 0
    deadline = time.monotonic() + SEARCH_WALK_BUDGET_S
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                listed = list(entries)
        except OSError:
            continue
        for entry in listed:
            examined += 1
            if examined > SEARCH_WALK_LIMIT:
                return SearchWalk(None, False)
            if examined % CLOCK_EVERY == 0 and time.monotonic() > deadline:
                return SearchWalk(None, False)
            if entry.is_symlink():
                target = os.path.realpath(entry.path)
                if not _inside(target, workspace_real):
                    return SearchWalk(entry.path, True)
                if os.path.isdir(target) and target not in walked:
                    walked.add(target)
                    pending.append(target)
            elif entry.is_dir(follow_symlinks=False) and entry.name not in classifier.WALK_SKIP:
                walked.add(entry.path)
                pending.append(entry.path)
    return SearchWalk(None, True)


def searched_directory(listed_path: str) -> str:
    """The directory a search walks: the listed path up to its first component that holds a pattern character, so a
    Glob of `src/**/*.py` walks `src`."""
    kept: List[str] = []
    for part in listed_path.split("/"):
        if any(char in classifier.GLOB_CHARS for char in part):
            break
        kept.append(part)
    return "/".join(kept) or "/"
