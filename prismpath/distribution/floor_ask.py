# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The answer of one install set to one request, the entry point of the action floor. It decides with the reference
decision of the set's policy, names the rule that answered, and goes silent or reports an unable rule where the floor
may not answer."""
from __future__ import annotations

import functools
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from prismpath.distribution import kinds
from prismpath.distribution.floor_image import (
    condition_fields, conjunct_equality, read_table, rule_conjuncts, rule_target, tree_atoms)
from prismpath.distribution.floor_layout import layout_fields_by, read_layout
from prismpath.distribution.floor_match import condition_holds, core_unable_rule, table_unable_edge
from prismpath.distribution.floor_vocabulary import (
    ALLOW, ESCALATE, REFUSE, REQUEST_HOST, UNABLE, UNABLE_INDEPENDENT_STALE, UNABLE_ZONE_UNKNOWN)


@dataclass(frozen=True)
class Answer:
    """What one set answers one request: `allow`, `escalate` or `refuse`, or None when it cannot read it, with the
    cause, the rule that answered (the count key of AF8), the zone a floor rule overrode (AF1), whether that rule
    is one the floor may only allow, a host list's entry or a table's edge (AF2), and the unable reason when a
    matched floor rule could not answer."""
    outcome: Optional[str]
    cause: Optional[str] = None
    rule: Optional[str] = None
    zone: Optional[str] = None
    allow_only: bool = False
    unable_reason: Optional[str] = None

    def document(self, policy_sha256: Optional[str]) -> dict:
        if self.outcome is None:
            return {"outcome": "none"}
        return {"cause": self.cause, "outcome": self.outcome, "policy_sha256": policy_sha256}


SILENT = Answer(None)


@functools.lru_cache(maxsize=64)
def _policy(image: bytes):
    from prismpath.kernel.decision import Policy
    return Policy(bytes(image), kinds.reading_domain())      # the fallback kind's domain for every kind (Q4)


def _ask_core(image: bytes, reading: Mapping[str, Any], name: str) -> Tuple[Answer, Optional[dict]]:
    """The reference decision of a core policy on `reading`, and the rule that made it, the first whose condition
    holds. The answer is the reference path's, and a rule this reader cannot find for it leaves the rule None."""
    try:
        policy = _policy(bytes(image))
        decision = policy.decide(policy.reading_bytes(dict(reading)))
    except Exception:  # noqa: BLE001 - a request the policy cannot read is no answer
        return SILENT, None
    for index, rule in enumerate(policy.doc["rules"]):
        held = condition_holds(rule.get("when"), reading)
        if held is None:
            break
        if held:
            if rule_target(rule) == decision.kind and (decision.kind == ALLOW or decision.verdict.get("target") == rule.get("target")):
                return Answer(decision.kind, decision.cause, f"{name}:{index}"), rule
            break
    return Answer(decision.kind, decision.cause), None


def _table_answer(image: bytes, regs: bytes) -> Tuple[Answer, Optional[int]]:
    from prismpath.hotswap import policy_pack, ppt_eval
    try:
        start = policy_pack.read_ppt_header(image)["start"]
        step = ppt_eval.evaluate(image, regs, start)
    except (ValueError, IndexError, KeyError, ppt_eval.EvalError):
        return SILENT, None
    if step is None:
        return Answer(REFUSE, "route:no-matching-edge"), None
    return Answer(ALLOW, None, f"policy.ppt:{step[0]}", allow_only=True), step[0]


def _independent(request: Mapping[str, Any], layout: Optional[dict], reading: Dict[str, Any]) -> Tuple[Dict[str, Any], set]:
    """AF10: the reading with each independent field taken from its own source, and the fields whose value is absent
    or older than its staleness bound."""
    out, stale = dict(reading), set()
    given = request.get("independent") or {}
    for one in (layout or {"fields": []})["fields"]:
        if one["role"] != "independent":
            continue
        name = one["name"]
        out.pop(name, None)
        value = given.get(name)
        if not (isinstance(value, (list, tuple)) and len(value) == 2) or not isinstance(value[1], (int, float)) \
                or value[1] > one["stale"] or value[1] < 0:
            stale.add(name)
            continue
        out[name] = value[0]
    return out, stale


def ask(kind: str, bodies: Mapping[str, bytes], request: Mapping[str, Any], *, floor: bool = False,
        layout: Optional[bytes] = None, ceiling_names: Sequence[str] = ()) -> Answer:
    """The answer of the set `bodies`, in the form of a release of `kind`, to `request`. With `floor` the set is an
    action floor and only its narrow reading counts: an `agent` floor rule that answers a call reaching a protected
    zone tests `zone_reach` for `protected` and `zone_name` for that one name, which no ceiling name is, and is silent
    otherwise and whenever `zone_reach` is `unknown` (AF1); its `connect` reaches only a host of its own
    `egress.hosts` (AF9); and a rule that tests an independent field with no fresh value is silent (AF10)."""
    form = kinds.floor_form(kind)
    read = read_layout(layout) if layout is not None and form.layout_required else None
    if form.registers:
        image = bodies.get("policy.ppt")
        regs = request.get("regs")
        if image is None or not isinstance(regs, (bytes, bytearray)):
            return SILENT
        answer, edge = _table_answer(bytes(image), bytes(regs))
        if floor and read is not None:
            table = read_table(bytes(image))
            ages = request.get("ages") or {}
            by_register = layout_fields_by(read, "register")
            if edge is not None:
                for index in tree_atoms(table.edges[edge][1]):
                    one = by_register.get(table.atoms[index][0])
                    if one is not None and one["role"] == "independent":
                        age = ages.get(one["register"])
                        if not isinstance(age, (int, float)) or age < 0 or age > one["stale"]:
                            return Answer(None, UNABLE, f"policy.ppt:{edge}", allow_only=True,
                                          unable_reason=UNABLE_INDEPENDENT_STALE)
            else:
                unable_edge = table_unable_edge(table, bytes(regs), read, ages)
                if unable_edge is not None:
                    return Answer(None, UNABLE, f"policy.ppt:{unable_edge}", allow_only=True,
                                  unable_reason=UNABLE_INDEPENDENT_STALE)
        return answer
    if form.egress_artifact is not None and REQUEST_HOST in request:
        hosts = bodies.get(form.egress_artifact)
        host = request.get(REQUEST_HOST)
        if hosts is None or not isinstance(host, str):
            return SILENT
        listed = host in kinds.read(form.egress_artifact, bytes(hosts))
        return Answer(ALLOW, None, f"{form.egress_artifact}:{host}", allow_only=True) if listed else Answer(REFUSE, None)
    reading = dict(request.get("reading") or {})
    if form.classified_by is not None:
        routes = bodies.get(form.classified_by)
        path = request.get("path")
        if routes is None or not isinstance(path, str):
            return SILENT
        path_class = kinds.read(form.classified_by, bytes(routes)).classify(path)
        if floor and path_class in ("other", "unknown"):
            return SILENT
        reading[form.action_field] = path_class
        image = bodies.get("policy.core")
        name = "policy.core"
    elif form.core_artifact is not None:
        data = bodies.get(form.core_artifact)
        if data is None:
            return SILENT
        image, name = form.core_of(bytes(data)), form.core_artifact
        stale: set = set()
        if floor:
            reading, stale = _independent(request, read, reading)
    else:
        image, name = bodies.get("policy.core"), "policy.core"
    if image is None:
        return SILENT
    absent = sorted(set(form.value_when_absent) - set(reading))
    if absent:
        # a reading from a client that predates a field reads it at its restrictive value (a contract effect not known,
        # a protected file the sandbox cannot hold), so a rule that asks on it still asks, rather than the core refusing
        # to read it and the floor falling silent
        try:
            declared = set(_policy(bytes(image)).doc["fields"])
        except Exception:  # noqa: BLE001 - an image that does not read is _ask_core's to answer
            declared = set()
        for field_name in absent:
            if field_name in declared:
                reading[field_name] = form.value_when_absent[field_name]
    answer, rule = _ask_core(bytes(image), reading, name)
    if not floor:
        return answer
    if answer.outcome not in (ALLOW, ESCALATE):
        unable_match = core_unable_rule(
            kind, bytes(image), reading, name, layout=read,
            stale=frozenset(stale) if form.layout_command else frozenset())
        if unable_match is not None:
            rule_key, reason = unable_match
            return Answer(None, UNABLE, rule_key, unable_reason=reason)
        return answer
    if rule is None:
        return SILENT                                  # the floor answers only by a rule it can name (AF8)
    tested = set(condition_fields(rule.get("when")))
    if form.layout_command and tested & stale:
        return Answer(None, UNABLE, answer.rule, unable_reason=UNABLE_INDEPENDENT_STALE)
    if form.protects_zones:
        equal = dict(one for one in (conjunct_equality(conjunct) for conjunct in rule_conjuncts(rule.get("when"))) if one is not None)
        reach = reading.get("zone_reach", "unknown")     # an absent reading is not one that reaches nothing
        zone = None
        if reach == "unknown":
            return Answer(None, UNABLE, answer.rule, unable_reason=UNABLE_ZONE_UNKNOWN)
        if reach == "protected":
            zone = equal.get("zone_name")
            if equal.get("zone_reach") != "protected" or not isinstance(zone, str) or not zone \
                    or reading.get("zone_name") != zone or zone in set(ceiling_names):
                return SILENT
        if form.egress_artifact is not None and equal.get(form.action_field) == form.egress_action:
            hosts = bodies.get(form.egress_artifact)
            host = request.get("connect_host")
            if hosts is None or not isinstance(host, str) or host not in kinds.read(form.egress_artifact, bytes(hosts)):
                return SILENT
        return Answer(answer.outcome, answer.cause, answer.rule, zone)
    return answer
