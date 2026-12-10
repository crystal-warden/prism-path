# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The agent's control paths as prose lists, written from the classifier's constants.

The classifier decides which names count as control paths (`CONTROL_NAMES`, `GIT_CONTROL_FILES`, `GIT_CONTROL_TREES`,
`TOOL_CONTROL_NAMES`, `TOOL_CONTROL_FILES` and `DEPENDENCY_TREES` in prismpath/reading/classifier.py). SPEC.md, the
Dictionary's control file entry and the governed agent guide say the same names in sentences, and the meaning of the
`path_control` field in prismpath/reading/fields.py says them again. This module is the one place that turns the constants
into those lists, so that no copy is typed by hand. tools/gen_control_lists.py writes each list into the documents
between marker comments, and fields.py calls the same functions.
"""
from __future__ import annotations

from typing import Callable, Dict, Sequence

from prismpath.reading import classifier


def _joined(names: Sequence[str], quote: bool) -> str:
    shown = [f"`{name}`" if quote else name for name in names]
    if len(shown) < 2:
        return "".join(shown)
    return ", ".join(shown[:-1]) + " and " + shown[-1]


def git_paths(quote: bool = True) -> str:
    """The paths under a git directory that change what git runs or reads, the files then the directories, a
    directory with a closing slash."""
    names = list(classifier.GIT_CONTROL_FILES) + [f"{tree}/" for tree in classifier.GIT_CONTROL_TREES]
    return _joined(names, quote)


def tool_files(quote: bool = True) -> str:
    """The workspace tool configuration files, matched at any depth."""
    return _joined(list(classifier.TOOL_CONTROL_NAMES) + list(classifier.TOOL_CONTROL_FILES), quote)


def dependency_trees(quote: bool = True) -> str:
    """The dependency trees a direct Write or Edit may not reach into."""
    return _joined([f"{tree}/" for tree in classifier.DEPENDENCY_TREES], quote)


# The span name each generated block carries, and the function that writes it.
SPANS: Dict[str, Callable[[], str]] = {
    "control-git-paths": git_paths,
    "control-tool-files": tool_files,
    "control-dependency-trees": dependency_trees,
}
