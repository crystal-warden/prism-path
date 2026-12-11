# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Why a governed agent run does not verify: the one judgement `prismpath agent verify` and `prismpath agent doctor`
both make of a run that `Run.verify` has read, so the two never disagree about the same run."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from prismpath.ledgers import run_observer


def verify_findings(result: Dict[str, Any], counts: Dict[str, int], witness: bool = True,
                    observer: Optional[Dict[str, Any]] = None) -> List[str]:
    """Why a run that `Run.verify` read does not verify, empty when it does. `verify` and `doctor` both judge a run by
    this. `counts` is the run's `outcome_counts`. With `witness` false the witness's standing is left out, for a reader
    that sealed a copy of an open run and so could not ask the witness about the root it signed. `observer` is
    `run_observer.of_run` of the run: a command the runner reported with no receipt that allowed it fails the run."""
    findings = []
    if result["disagree"]:
        findings.append(f"{result['disagree']} receipts disagree with the reference kernel")
    if result["root_statement"] != "signed":
        findings.append(f"the root statement is {result['root_statement']}")
    if witness and not result["witness"]["ok"]:
        standing = result["witness"]
        findings.append(f"the pinned witness reads it {standing.get('status')}"
                        + (f" ({standing['cause']})" if standing.get("cause") else ""))
    if counts["refused_reported_run"]:
        findings.append(f"{counts['refused_reported_run']} refused calls were reported as run")
    if observer is not None:
        findings.extend(run_observer.findings(observer))
    return findings
