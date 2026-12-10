# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What the seal says about the two files that sit beside the signed receipts.

`observations.jsonl` and `outcomes.jsonl` are hash chained but not under the root statement, so a cut at their end
cannot be told from a file that never had more lines. At the seal each one's line count and the hash of its last line
go into `run.json`, which the root statement signs. At verify each file must still hold at least that many lines, with
that hash at that place. Lines that came after the seal may still be appended, so a file is allowed to grow and never
to lose or change a line the seal saw. A line that comes after the last seal is not covered until the next one.

A manifest sealed before these members existed has none of them, and nothing is checked for it."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from prismpath.ledgers import core_evidence

SEALED_FILES = {"observations_sealed": "observations.jsonl", "outcomes_sealed": "outcomes.jsonl"}


def _finished_lines(path: Path) -> List[bytes]:
    """The complete lines of a file, none when it is absent. A torn last line is not a line."""
    if not path.exists():
        return []
    return path.read_bytes().split(b"\n")[:-1]


def seal_members(directory: Path) -> Dict[str, Dict[str, Any]]:
    """The members the seal adds to `run.json`, one per file: its line count and the hash of its last line (empty
    for a file with none)."""
    members: Dict[str, Dict[str, Any]] = {}
    for member, name in SEALED_FILES.items():
        lines = _finished_lines(directory / name)
        members[member] = {"lines": len(lines), "last_sha256": core_evidence.sha256_hex(lines[-1]) if lines else ""}
    return members


def problem_with(directory: Path, manifest: Dict[str, Any]) -> Optional[str]:
    """Why a file no longer holds what the seal saw, or None. Fails closed on a member that is not the right shape."""
    for member, name in SEALED_FILES.items():
        if member not in manifest:
            continue
        sealed = manifest[member]
        count = sealed.get("lines") if isinstance(sealed, dict) else None
        last = sealed.get("last_sha256") if isinstance(sealed, dict) else None
        if not isinstance(count, int) or isinstance(count, bool) or count < 0 or not isinstance(last, str):
            return f"the seal's record of {name} is not readable"
        if count == 0:
            continue
        lines = _finished_lines(directory / name)
        if len(lines) < count:
            return f"{name} holds {len(lines)} lines and the seal saw {count}, so the end of it was cut after the seal"
        if core_evidence.sha256_hex(lines[count - 1]) != last:
            return f"line {count - 1} of {name} is not the line the seal saw"
    return None


def require_unchanged(directory: Path, manifest: Dict[str, Any], error_type: type, session: str) -> None:
    """Raise `error_type` when a sealed file lost or changed a line the seal saw (`problem_with`)."""
    problem = problem_with(directory, manifest)
    if problem is not None:
        raise error_type(f"session {session}: {problem}")
