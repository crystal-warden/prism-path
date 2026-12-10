# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_refused_reported: a refused call Claude Code then reported as run is a finding.

When the hook answers deny, Claude Code is trusted not to run the call. If a PostToolUse or PostToolUseFailure event
then arrives for that call's id, the run records an unbound outcome line with the reason `receipt-was-a-refusal`
(`run_store.Run.outcome_of_hook`), because an outcome never binds to a refusal. That line is the one sign in the
record that the deny may not have been obeyed. The export reads it, attaches it to the refusal whose journal line
carries the same tool use id, and exports that refusal as Undetermined, never Enforced, so the AuditLog types its
rule a Finding. The code lives here because `gemara.py` may not grow.

The reason text is matched here on its own. A shared test for such a line is being added beside the run's outcome
lines (`run_outcome_report.is_refused_reported_run`), and this module should call it once both are on main."""
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from prismpath.kernel import canon2
from prismpath.ledgers import run_store

# One of `run_store.UNBOUND_REASONS`, the authority for the reasons an outcome line stays unbound.
REFUSED_REPORTED_RUN_REASON = "receipt-was-a-refusal"


def is_refused_reported_run(line: Mapping[str, Any]) -> bool:
    """Whether an outcome line records an event Claude Code sent for a call the hook refused."""
    return line.get("outcome") == "unbound" and line.get("reason") == REFUSED_REPORTED_RUN_REASON


def by_tool_use_id(directory: Path) -> Dict[str, Dict[str, Any]]:
    """The run's refused reported run lines by the tool use id they name, read only. A line that names no id cannot
    be put to a refusal and is left out, and a file that is absent holds none."""
    path = directory / run_store.OUTCOMES
    if not path.is_file():
        return {}
    found: Dict[str, Dict[str, Any]] = {}
    for raw in path.read_bytes().split(b"\n"):
        if not raw:
            continue
        line = canon2.loads(raw)
        if isinstance(line, dict) and line.get("format") == run_store.OUTCOME_FORMAT \
                and is_refused_reported_run(line) and isinstance(line.get("tool_use_id"), str):
            found[line["tool_use_id"]] = line
    return found


def for_entry(entry: Mapping[str, Any], receipt: Mapping[str, Any],
              reported: Mapping[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The refused reported run line for this journal entry, when the entry is a refusal whose tool use id one names."""
    if run_store.receipt_kind(receipt) != "refuse" or not isinstance(entry.get("tool_use_id"), str):
        return None
    return reported.get(entry["tool_use_id"])


def disposition(decision_kind: str, outcome: Optional[Mapping[str, Any]], chosen: str,
                note: str) -> Tuple[str, str]:
    """(the disposition, the note) of an action. A refusal with a refused reported run line is Undetermined and the
    note names the event, since the record shows a deny and a report that the call ran or failed after it."""
    if decision_kind != "refuse" or not isinstance(outcome, Mapping) or not is_refused_reported_run(outcome):
        return chosen, note
    return ("Undetermined",
            f"{note} Claude Code then sent {outcome.get('event')} for this call's tool use id, which the run recorded "
            f"as an unbound outcome ({REFUSED_REPORTED_RUN_REASON}), so the deny may not have been obeyed and the "
            "refusal is not counted as enforced.")
