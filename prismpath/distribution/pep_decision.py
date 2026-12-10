# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Deciding for the PEP: a decision under the held release or the fallback policy, the action floor asked first on
every request, and the receipts every decision carries."""
from __future__ import annotations

import os
from dataclasses import replace
from typing import Any, Mapping, Callable, Dict, Optional, Tuple

from prismpath import canon
from prismpath.distribution import install, kinds
from prismpath.distribution import floor as floors
from prismpath.distribution.pep_release import (
    plain_value,
)


class DecisionMixin:
    """The decision and action floor half of the enforcement point."""

    def receipt_mark(self) -> Optional[str]:
        """X7: `held` on every receipt written while the PEP holds an expired release, else None."""
        return "held" if self.held else None

    def decide(self, under_release: Callable[[], Any], reading: Optional[Dict[str, Any]] = None, *,
               request: Optional[Dict[str, Any]] = None) -> dict:
        """One decision through the PEP, after the expiry check (X1). A PEP that holds an action floor asks it first
        on `request`, the reading of the request in the form of its kind (`floors.ask`), in every state (AF1): when
        the floor allows or escalates, nothing else decides (`_floor_answer`). Otherwise, with no active release,
        locked or reconciling, it is refused with the cause of X3 or C8 and `under_release` is not called, unless the
        fallback policy decides (FB1), and no decision tries the runtime. Otherwise its answer is the decision, and
        the receipt carries the hold mark while the PEP is held (X7). The adapter hands the `reading` it decided,
        which the next state record carries in its Facet body when the active release has a `policy.core` (H5). A
        reading the Facet codec refuses is decided and not carried. A PEP that holds an install record names the
        basis and the policy hash of the set that decided on every receipt (RC1), and `receipt` is its bytes."""
        self._check_active()
        held = self.floor_set()
        unable: Optional[dict] = None
        if held is not None and request is not None and self._ceiling_bound():   # IS3: a floor alone allows nothing
            answered, unable = self._ask_floor_with_voice(held, request)
            if answered is not None:
                return answered
        cause = self.refusal()
        if cause is not None:
            if self.fallback_decides():                               # FB1: the runtime runs the fallback set
                return self._receipted({"decision": under_release(), "cause": None, "mark": None, "basis": "fallback",
                                        "policy_sha256": self.installed.fallback.policy_sha256}, request, unable=unable)
            return self._receipted({"decision": None, "cause": cause, "mark": None}, request, unable=unable)
        decision = under_release()
        image = self.active.bodies.get("policy.core") if reading is not None else None
        if image is not None:
            self._keep(image, reading)
        out = {"decision": decision, "cause": None, "mark": self.receipt_mark()}
        if self.installed.record is not None or self.installed.record_lost:
            out.update(basis="release", policy_sha256=self.active.policy_sha256)
        return self._receipted(out, request, unable=unable)

    def floor_set(self) -> Optional["install.HeldSet"]:
        """The action floor the PEP asks, None when it holds none or its install record is lost (IS10)."""
        return None if self.installed.record_lost else self.installed.held(install.FLOOR)

    def _receipted(self, out: dict, request: Optional[Dict[str, Any]], *, unable: Optional[dict] = None) -> dict:
        """RC1: a PEP that holds an install record writes the receipt of every decision, with its basis, and a
        refusal made with no set carries no basis. The release's own outcome is named when the request reads."""
        if unable is not None:
            out = {**out, "floor_unable": unable}
        if self.installed.record is None and not self.installed.record_lost:
            return out
        outcome = None
        if request is not None and out.get("basis") in ("release", "fallback"):
            decided = self.active if out["basis"] == "release" else self.installed.fallback
            outcome = floors.ask(self.adapter.kind, decided.bodies, request).document(None)
        doc = {"basis": out.get("basis"), "cause": out["cause"], "mark": out["mark"],
               "decided": outcome, "policy_sha256": out.get("policy_sha256"),
               **self._receipt_place(request)}
        if unable is not None:
            doc["floor_unable"] = unable
        data, digest = floors.receipt(doc)
        return {**out, "receipt": data, "receipt_sha256": digest}

    def _receipt_place(self, request: Optional[Dict[str, Any]]) -> dict:
        """What sets one receipt apart from the next: the PEP's time, its count of receipts since start and the hash
        of the request. The PEP id is not in it, so two PEPs may write the same bytes, which is why an answer names its
        PEP (OP2)."""
        self.receipts += 1
        try:
            asked = canon.sha256_hex(canon.canon2_bytes(plain_value(request))) if request is not None else None
        except (TypeError, ValueError):
            asked = None
        return {"time": self.time(), "n": self.receipts, "request": asked}

    def _would(self, request: Dict[str, Any]) -> Tuple["floors.Answer", Optional[str]]:
        """AF7: what the active release, or the fallback policy when that decides, answers the request, and the policy
        hash of the set it asked. None when no set would have decided."""
        if self.refusal() is None:
            return floors.ask(self.adapter.kind, self.active.bodies, request), self.active.policy_sha256
        if self.fallback_decides():
            fallback = self.installed.fallback
            return floors.ask(self.adapter.kind, fallback.bodies, request), fallback.policy_sha256
        return floors.SILENT, None

    def _ceiling_names(self) -> Tuple[str, ...]:
        ceiling = self.installed.ceiling
        if ceiling is None or "agent.zones" not in ceiling.bodies:
            return ()
        return tuple(kinds.read_zones(ceiling.bodies["agent.zones"])["protected"])

    def _above_new_ceiling_bodies(self, new_ceiling: "install.HeldSet", record: "install.Record") -> Mapping[str, bytes]:
        """Return the held floor or fallback bodies that exceed a proposed narrower ceiling."""
        for other in (install.FLOOR, install.FALLBACK):
            held = self._held_in(record, other)
            if held is not None and not held.empty and not install.inside(
                    self.adapter.kind, new_ceiling, held.bodies, whole=other != install.FLOOR):
                return held.bodies
        return {}

    def _audit_ceiling_triggered(self, *, trigger: str, stopped: dict, ceiling: Optional["install.HeldSet"],
                                 bodies: Mapping[str, bytes], whole: bool = True) -> None:
        """Write a ceiling trigger ledger entry carrying the stopped release or set, the ceiling set id, and its
        witness. The witness stays in the ledger and is never placed in state records or user notices."""
        witness = install.ceiling_witness(self.adapter.kind, ceiling, bodies, whole=whole)
        if witness is None:
            witness = {"reason": "above_ceiling"}
        self.audit.append("distribution", "ceiling-triggered", {
            "cause": install.ABOVE_CEILING,
            "ceiling_set_id": ceiling.set_id if ceiling is not None else "",
            "stopped": stopped,
            "trigger": trigger,
            "witness": witness,
            "result": "ceiling-triggered",
        })

    def _record_floor_unable(self, rule: str, reason: str, purpose: Optional[str], *,
                             emit_record: bool = True, force_record: bool = False) -> dict:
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
        self.floor_unable_flag = True
        detail: Dict[str, Any] = {
            "cause": floors.UNABLE,
            "code": cause_registry.code(floors.UNABLE),
            "rule": rule,
            "reason": reason,
        }
        if purpose in floors.PURPOSES:
            detail["purpose"] = purpose
        self.audit.append("distribution", "floor_unable", {**detail, "result": "floor-unable"})
        floors.log_unable_warning(self.adapter.kind, reason, purpose)
        if emit_record:
            now = self.time()
            last = self.floor_unable_sent.get(rule)
            if force_record or last is None or now - last >= self.heartbeat_interval:
                self.floor_unable_sent[rule] = now
                self._record("floor-unable", floors.UNABLE)
        return detail

    def _expire_escalations(self) -> None:
        """Close open floor escalations past the answer lifetime and report each as unable."""
        if (self.installed.record is None or self.installed.record_lost
                or not kinds.floor_form(self.adapter.kind).escalates):
            return
        book = self.book()
        expired = book.expire_unanswered(self.time())
        if not expired:
            return
        held = self.floor_set()
        meta = next(iter(held.envelopes.values())).meta if held and held.envelopes else {}
        for entry in expired:
            rule = entry.get("rule") or "floor"
            self._record_floor_unable(rule, floors.UNABLE_ESCALATION_UNANSWERED, floors.rule_purpose(meta, rule))

    def _drain_adapter_unable(self) -> None:
        """Consume unable floor events spooled by another process of the home or by the edge loader."""
        if self.installed.record is None or self.installed.record_lost:
            return
        if not hasattr(self.adapter, "floor_unable_events"):
            return
        for event in self.adapter.floor_unable_events():
            if isinstance(event, dict):
                self._record_floor_unable(str(event.get("rule") or "floor"), str(event.get("reason") or "save_failed"),
                                          event.get("purpose"))
            else:
                rule, reason, purpose = event
                self._record_floor_unable(rule, reason, purpose)

    def _floor_answer(self, held: "install.HeldSet", request: Dict[str, Any]) -> Optional[dict]:
        """Ask the action floor and return its decision when it answers, or None when silent or unable."""
        answered, _unable = self._ask_floor_with_voice(held, request)
        return answered

    def _ask_floor_with_voice(self, held: "install.HeldSet",
                              request: Dict[str, Any]) -> Tuple[Optional[dict], Optional[dict]]:
        """Ask the action floor and return (answered, unable). When a matched rule cannot answer because the runtime
        does not hold the floor, an independent field is absent or stale, zone reach is unknown, the rate is spent
        with no escalation, or the durable save failed, record the unable event and return (None, unable) so the
        fallback or release still decides without failing open."""
        kind = self.adapter.kind
        meta = next(iter(held.envelopes.values())).meta if held.envelopes else {}
        layout = getattr(self.adapter, "floor_layout", None)
        if (self.reconciling is not None and self.reconciling.get("running_floor") is not None
                and self.reconciling.get("running_floor") != held.set_id):
            matched = floors.matched_action_rule(kind, held.bodies, request, layout=layout)
            if matched is not None:
                return None, self._record_floor_unable(
                    matched, floors.UNABLE_RUNTIME_MISMATCH, floors.rule_purpose(meta, matched))
        answer = floors.ask(kind, held.bodies, request, floor=True, layout=layout,
                            ceiling_names=self._ceiling_names())
        if answer.unable_reason is not None:
            rule_key = answer.rule or "floor"
            return None, self._record_floor_unable(
                rule_key, answer.unable_reason, floors.rule_purpose(meta, rule_key))
        if answer.outcome not in (floors.ALLOW, floors.ESCALATE):
            return None, None
        would, would_policy = self._would(request)
        override = would.outcome != floors.ALLOW
        outcome, cause, counted = answer.outcome, answer.cause, None
        purpose = floors.rule_purpose(meta, answer.rule)
        book = self.book()
        if outcome == floors.ALLOW and override and meta.get("rate") is not None:
            try:
                counted = book.spend(answer.rule, meta["rate"], self.time())
            except OSError:
                return None, self._record_floor_unable(
                    answer.rule or "floor", floors.UNABLE_SAVE_FAILED, purpose)
            if counted is None:
                if answer.allow_only or not kinds.floor_form(kind).escalates:
                    return None, self._record_floor_unable(
                        answer.rule or "floor", floors.UNABLE_RATE_SPENT, purpose)
                outcome, cause = floors.ESCALATE, floors.RATE
        if outcome == floors.ALLOW:
            cause = floors.ALLOWED
        record = self.installed.record
        try:
            self.installed.save(replace(record, answers=min(record.answers + 1, 2 ** 32 - 1),
                                        overrides=min(record.overrides + (1 if override else 0), 2 ** 32 - 1)))
        except OSError:
            return None, self._record_floor_unable(
                answer.rule or "floor", floors.UNABLE_SAVE_FAILED, purpose)
        mark = self.receipt_mark()
        doc = {"basis": "floor", "cause": cause, "mark": mark, "outcome": outcome, "policy_sha256": held.policy_sha256,
               "purpose": purpose, "would": would.document(would_policy), "zone": answer.zone,
               **self._receipt_place(request)}
        if counted is not None:
            doc.update(rule=answer.rule, window=counted[0], count=counted[1])
        data, digest = floors.receipt(doc)
        if outcome == floors.ESCALATE:
            try:
                book.escalated(digest, held.policy_sha256, self.time(), rule=answer.rule)
            except OSError:
                return None, self._record_floor_unable(
                    answer.rule or "floor", floors.UNABLE_SAVE_FAILED, purpose)
        return {"decision": outcome, "cause": cause, "mark": mark, "basis": "floor",
                "policy_sha256": held.policy_sha256, "purpose": purpose, "would": would.document(would_policy),
                "zone": answer.zone, "override": override, "receipt": data, "receipt_sha256": digest,
                **({"rule": answer.rule, "window": counted[0], "count": counted[1]}
                   if counted is not None else {})}, None

    def book(self) -> "floors.Book":
        """AF8, OP3, OP4: the rate counts and the open escalations, beside the install record in both copies."""
        return floors.Book.load(self._book_paths())

    def _book_paths(self) -> Tuple[str, str]:
        return os.path.join(self.installed.dir, "rates.json"), os.path.join(self.installed.copy, "rates.json")

