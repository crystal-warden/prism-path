# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The receipts and the unable floor events of an enforcement point (spec-policy-distribution.md, RC1, AF7). Each part
is given what it reads and writes, the install part, the release group and the reporting group, and a way to ask the
PEP for its time or to send a state record. Neither part reads any other state of the PEP."""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, Optional

from prismpath import canon
from prismpath.distribution import floor as floors
from prismpath.distribution.pep_release import plain_value
from prismpath.distribution.pep_state import Releases, Reporting


class DecisionReceipts:
    """The receipt a PEP that holds an install record writes for every decision (RC1)."""

    def __init__(self, installed, kind: str, releases: Releases, reporting: Reporting, *, time: Callable[[], int]):
        self.installed, self.kind, self.releases, self.reporting, self.time = installed, kind, releases, reporting, time

    def receipted(self, out: dict, request: Optional[Dict[str, Any]], *, unable: Optional[dict] = None) -> dict:
        """RC1: a PEP that holds an install record writes the receipt of every decision, with its basis, and a
        refusal made with no set carries no basis. The release's own outcome is named when the request reads."""
        if unable is not None:
            out = {**out, "floor_unable": unable}
        if self.installed.record is None and not self.installed.record_lost:
            return out
        outcome = None
        if request is not None and out.get("basis") in ("release", "fallback"):
            decided = self.releases.active if out["basis"] == "release" else self.installed.fallback
            outcome = floors.ask(self.kind, decided.bodies, request).document(None)
        doc = {"basis": out.get("basis"), "cause": out["cause"], "mark": out["mark"],
               "decided": outcome, "policy_sha256": out.get("policy_sha256"),
               **self.place(request)}
        if unable is not None:
            doc["floor_unable"] = unable
        data, digest = floors.receipt(doc)
        return {**out, "receipt": data, "receipt_sha256": digest}

    def place(self, request: Optional[Dict[str, Any]]) -> dict:
        """What sets one receipt apart from the next: the PEP's time, its count of receipts since start and the hash
        of the request. The PEP id is not in it, so two PEPs may write the same bytes, which is why an answer names its
        PEP (OP2)."""
        self.reporting.receipts += 1
        try:
            asked = canon.sha256_hex(canon.canon2_bytes(plain_value(request))) if request is not None else None
        except (TypeError, ValueError):
            asked = None
        return {"time": self.time(), "n": self.reporting.receipts, "request": asked}


class FloorUnable:
    """The count, the audit line and the state record of an action floor rule that could not answer. `send_record`
    makes one state record of an event and a cause."""

    def __init__(self, installed, audit, kind: str, reporting: Reporting, *, time: Callable[[], int],
                 send_record: Callable[[str, Optional[str]], bytes]):
        self.installed, self.audit, self.kind, self.reporting = installed, audit, kind, reporting
        self.time, self.send_record = time, send_record

    def record(self, rule: str, reason: str, purpose: Optional[str], *, emit_record: bool = True,
               force_record: bool = False) -> dict:
        """Count an unable action floor rule, write the local audit entry and warning, and send one floor-unable
        state record per heartbeat interval per rule."""
        from prismpath.kernel import causes as cause_registry
        record = self.installed.record
        if record is not None:
            updated = replace(record, unable=min(record.unable + 1, 2 ** 32 - 1))
            try:
                self.installed.save(updated)
            except OSError:
                self.installed.record = updated
        self.reporting.floor_unable_flag = True
        detail: Dict[str, Any] = {
            "cause": floors.UNABLE,
            "code": cause_registry.code(floors.UNABLE),
            "rule": rule,
            "reason": reason,
        }
        if purpose in floors.PURPOSES:
            detail["purpose"] = purpose
        self.audit.append("distribution", "floor_unable", {**detail, "result": "floor-unable"})
        floors.log_unable_warning(self.kind, reason, purpose)
        if emit_record:
            now = self.time()
            last = self.reporting.floor_unable_sent.get(rule)
            if force_record or last is None or now - last >= self.reporting.heartbeat_interval:
                self.reporting.floor_unable_sent[rule] = now
                self.send_record("floor-unable", floors.UNABLE)
        return detail
