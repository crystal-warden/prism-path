# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The second observer of a run's shell commands: what the per call sandbox's runner reports, held against the receipts.

A signed root, an anchor and a witness each show that nothing under the root changed after it was stated. None of
them shows that nothing was left out before it was stated. The runner writes its own outcome line for every command it
runs (`Run.outcome_of_runner`), from a process apart from the hook that wrote the receipt, and it reports what it knows
itself: the tool use id it was given, the digest of the command it ran, and the place of its report in the run. The
hook wrote the same two facts on the receipt's journal line. This module holds the two accounts together.

A command the runner reports must have a journal line that allowed it (or that asked the person, who approved), with
the same tool use id and the same command digest, and the runner's reports must count up from zero without a gap. A
report with no such line is unreceipted and the run is not complete.

What this shows, and what it does not. It shows a command the runner ran that no receipt allowed. It does not show a
command that ran outside the runner, which the sandbox's confinement is there to stop, and it does not show a runner
report that was removed, because only the reports the file still holds are read against the journal (the seal's count
guards the end of the file). A run with no runner report at all (the hook did not rewrite a command, or no shell
command ran) is not checked, and says so. A report written before the runner sent its own digest cannot be tied to a
receipt and is counted apart, never passed or failed."""
from __future__ import annotations

from typing import Any, Dict, List

from prismpath.kernel import canon2, causes
from prismpath.ledgers import core_evidence, run_store

CAUSE = causes.UNRECEIPTED_RUN
RUNNER = "runner"


def _problems_with(line: Dict[str, Any], entries: List[Dict[str, Any]]) -> List[str]:
    """Why one runner report is not tied to a receipt that allowed it, empty when it is."""
    number = line.get("receipt")
    if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number < len(entries):
        return [f"no receipt {number} in the journal"]
    journal = entries[number]
    receipt = journal["receipt"]
    problems = []
    if line.get("receipt_sha256") != core_evidence.sha256_hex(canon2.dumps(receipt)):
        problems.append(f"receipt {number} is not the one the report was written against")
    if run_store.receipt_kind(receipt) == "refuse":
        problems.append(f"receipt {number} refused the call")
    if line.get("tool_use_id") != journal.get("tool_use_id"):
        problems.append(f"the report's tool use id is not receipt {number}'s")
    if line.get("command_sha256") != journal.get("sandbox", {}).get("command_sha256"):
        problems.append(f"the report's command digest is not the one receipt {number} recorded")
    return problems


def check(entries: List[Dict[str, Any]], lines: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Hold the runner's reports (`lines`, the outcome lines) against the journal `entries`. Returns `applied` (false
    when no runner report carries the fields, with the reason in `note`), `reports` (how many it checked),
    `predating` (runner reports from before the fields, not checked) and `unmatched`, one item per report that is not
    tied to a receipt that allowed it, each with its `receipt`, `tool_use_id`, `command_sha256` and `problems`."""
    reports = [line for line in lines if line.get("source") == RUNNER]
    checked = [line for line in reports if "command_sha256" in line]
    predating = len(reports) - len(checked)
    if not checked:
        note = ("the runner reported no command in this run (the hook did not rewrite one, or none ran), so the "
                "second observer did not apply" if not reports else
                f"the runner's {predating} reports predate the fields that tie a report to a receipt, so the second "
                "observer did not apply")
        return {"applied": False, "note": note, "reports": 0, "predating": predating, "unmatched": []}
    unmatched = []
    expected = 0
    for line in checked:
        problems = _problems_with(line, entries)
        if line.get("run_sequence") != expected:
            problems.append(f"the report's place in the run is {line.get('run_sequence')} where {expected} was expected")
        expected = line["run_sequence"] + 1 if isinstance(line.get("run_sequence"), int) else expected + 1
        if problems:
            unmatched.append({"receipt": line.get("receipt"), "tool_use_id": line.get("tool_use_id"),
                              "command_sha256": line.get("command_sha256"), "problems": problems})
    return {"applied": True, "note": "", "reports": len(checked), "predating": predating, "unmatched": unmatched}


def of_run(run: "run_store.Run") -> Dict[str, Any]:
    """`check` over a run's own journal and outcome lines, read under its lock."""
    entries, lines = run.journal_and_outcomes()
    return check(entries, lines)


def findings(report: Dict[str, Any]) -> List[str]:
    """The line `agent verify` and `agent doctor` give for a report with unmatched entries, none for one without."""
    if not report["unmatched"]:
        return []
    return [f"cause {CAUSE}: {len(report['unmatched'])} commands the runner reported running have no receipt that allowed "
            f"them (receipt {', '.join(str(item['receipt']) for item in report['unmatched'])})"]


def require_receipted(lines: List[Dict[str, Any]], entries: List[Dict[str, Any]], session: str) -> List[Dict[str, Any]]:
    """The outcome `lines` themselves, or `RunCorrupt` naming the cause when a runner report has no receipt in `entries`
    that allowed it, for a reader that accepts a run only when it is complete (the Gemara export)."""
    found = findings(check(entries, lines))
    if found:
        raise run_store.RunCorrupt(f"session {session}: {found[0]}")
    return lines
