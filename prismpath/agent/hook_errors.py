# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A record of each hook error answer.

When the hook cannot decide a call in time or at all, it answers deny with cause 126 and writes no receipt, so the
refusal leaves nothing in a run. This file keeps one unsigned line for each such answer in the agent home, so
`agent status` and `agent doctor` can say how many there were. It is a count for the owner and decides nothing. It is
written by the process that answers, and a hook client inside the `agent run` sandbox has no home to write, so the
decider outside it writes for the calls that reach it.

Recording never raises and never delays the answer. The file stops growing at a size cap, since a failure that repeats
must not fill the disk, and the count then reads as at least the number of lines held."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Optional

from prismpath.onion import home as onion_home

HOOK_ERRORS_FILE = "hook-errors.jsonl"
MAX_FILE_BYTES = 1 << 20
MAX_DETAIL = 200


def default_home() -> Path:
    """The agent home of the running user, where an answer with no home of its own records. The test suite points
    it at a throwaway directory so a test that makes the hook fail never writes the developer's own home."""
    return onion_home.config_dir()


def record(detail: str, home: Optional[Path] = None) -> None:
    """Append one line for a hook error answer. Best effort, because the answer matters more than its record."""
    try:
        path = (home if home is not None else default_home()) / HOOK_ERRORS_FILE
        if path.exists() and path.stat().st_size >= MAX_FILE_BYTES:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps({"time": int(time.time()), "detail": " ".join(str(detail).split())[:MAX_DETAIL]})
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, line.encode("utf-8") + b"\n")
        finally:
            os.close(descriptor)
    except Exception:  # noqa: BLE001 - never let a record change what the hook answers
        return


def count(home: Path) -> int:
    """How many hook error answers the home has recorded. A file that cannot be read counts as none."""
    try:
        return (Path(home) / HOOK_ERRORS_FILE).read_bytes().count(b"\n")
    except OSError:
        return 0
