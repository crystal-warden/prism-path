# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The words `agent verify` and `agent status` use for what became of a run's calls.

A refused call that Claude Code reported as run is named on its own in both, apart from an event that only had no
receipt to bind to, because it means the host ran what PrismPath refused. `verify` fails the run for it."""
from __future__ import annotations

from typing import Any, Dict

REFUSED_RAN_WORDS = "refused call reported as run"


def outcome_line(counts: Dict[str, int]) -> str:
    """One line of what became of the calls: `allowed 5 (4 ran, 1 no outcome); asked 3 (1 approved and ran, 1 failed
    or interrupted, 1 no outcome); refused 3`. A call still waiting for its outcome shows as no outcome."""
    return (f"allowed {counts['allowed']} ({counts['allowed_ran']} ran, {counts['allowed_no_outcome']} no outcome); "
            f"asked {counts['asked']} ({counts['asked_approved']} approved and ran, {counts['asked_failed']} failed or "
            f"interrupted, {counts['asked_no_outcome']} no outcome); refused {counts['refused']}"
            + (f"; {counts['refused_reported_run']} {REFUSED_RAN_WORDS}" if counts.get("refused_reported_run") else "")
            + (f"; {counts['unbound']} outcome events could not be bound" if counts.get("unbound") else ""))


def verify_clause(row: Dict[str, Any]) -> str:
    """The outcome part of a verify line for one run row, or nothing when the run has no outcome entries."""
    total = row.get("outcomes") or 0
    if not total:
        return ""
    refused_ran = row.get("refused_reported_run", 0)
    unbound = row.get("outcomes_unbound", 0)
    text = f"; {total} outcome entries chained, {total - refused_ran - unbound} bound to their receipts"
    if unbound:
        text += f", {unbound} could not be bound"
    if refused_ran:
        text += (f", {refused_ran} {REFUSED_RAN_WORDS} (Claude Code ran a call PrismPath refused, so this run is "
                 f"refused)")
    return text + " (counted and last hash sealed, none of them a decision)"


def observer_clause(row: Dict[str, Any]) -> str:
    """The second observer's part of a verify line for one run row (`run_observer.check`): what it matched, what it
    found with no receipt, or that it did not apply and why. Nothing when the row holds no observer report."""
    observer = row.get("observer")
    if not observer:
        return ""
    if observer["unmatched"]:
        from prismpath.ledgers import run_observer
        return (f"; SECOND OBSERVER REFUSED cause {run_observer.CAUSE}: "
                + "; ".join(f"the runner reported a command for receipt {item['receipt']} that no receipt allowed "
                            f"({', '.join(item['problems'])})" for item in observer["unmatched"]))
    if not observer["applied"]:
        return f"; second observer did not apply: {observer['note']}"
    return (f"; second observer: {observer['reports']} commands the runner reported, each matched to a receipt that "
            f"allowed it by tool use id and command digest, which cannot show a command run outside the runner")
