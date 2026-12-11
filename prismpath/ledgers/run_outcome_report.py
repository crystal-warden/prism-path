# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A refused call that Claude Code reported as run.

A PostToolUse event for a call whose receipt was a refusal means the host ran what PrismPath refused. The run store
files that event as an unbound outcome with one reason. This module gives that reason its own name, so a count, a
verify line and an export can say what it is instead of lumping it with an event that merely had no receipt.

`refused_reported_run` is the public function for a reader of outcome lines (the Gemara export calls it). The reason
text is written into outcome files already, so it never changes."""
from __future__ import annotations

from typing import Any, Dict, List

REFUSED_REPORTED_RUN_REASON = "receipt-was-a-refusal"


def is_refused_reported_run(line: Dict[str, Any]) -> bool:
    """True for one outcome line that records a refused call reported as run."""
    return line.get("outcome") == "unbound" and line.get("reason") == REFUSED_REPORTED_RUN_REASON


def refused_reported_run(lines: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The outcome lines (as `Run.outcomes` returns them) that record a refused call reported as run."""
    return [line for line in lines if is_refused_reported_run(line)]
