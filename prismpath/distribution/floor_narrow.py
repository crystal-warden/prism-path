# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Whether an action floor statement is narrow, and which rules of a floor decide. A floor may only allow or escalate,
so each statement is held to a short list of rules that each test one command for equality and bound every parameter
from both sides. The rule keys it names are the keys the rate counts and the receipts use."""
from __future__ import annotations

from typing import Any, List, Mapping, Optional, Sequence, Tuple

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.floor_image import (
    condition_fields, conjunct_equality, constant_value, read_core_doc, read_table, rule_conjuncts, rule_target,
    tree_atoms, tree_conjuncts)
from prismpath.distribution.floor_layout import layout_fields_by, read_layout
from prismpath.distribution.floor_vocabulary import ALLOW, BROAD, ESCALATE, MAX_RULES
from prismpath.distribution.kinds import Refused


def _bounds(conjuncts: Sequence[Any], name: str) -> Tuple[Optional[int], Optional[int]]:
    """The lower and the upper bound the conjuncts put on the int field `name`, each None when none does. An
    equality bounds it from both sides."""
    low = high = None
    for conjunct in conjuncts:
        if not (isinstance(conjunct, list) and len(conjunct) == 4 and conjunct[0] == "cmp" and conjunct[1] == name):
            continue
        known, value = constant_value(conjunct[3])
        if not known or not isinstance(value, int) or isinstance(value, bool):
            continue
        op = conjunct[2]
        if op in ("==", ">=", ">"):
            bound = value + (1 if op == ">" else 0)
            low = bound if low is None else max(low, bound)
        if op in ("==", "<=", "<"):
            bound = value - (1 if op == "<" else 0)
            high = bound if high is None else min(high, bound)
    return low, high


def _bounded(conjuncts: Sequence[Any], name: str, field_min: int, field_max: int) -> bool:
    """AF9: the field is bounded from both sides, and the bound is not its whole domain."""
    low, high = _bounds(conjuncts, name)
    return low is not None and high is not None and not (low <= field_min and high >= field_max)


def zone_problem(when: Any) -> bool:
    """AF1: `domain.name_problem`, a test of `zone_name` that is not an equality with one readable name, under the agent
    kind's reading domain, which every kind is checked against (Q4)."""
    from prismpath.kernel import domain
    return domain.name_problem(when, kinds.reading_domain())


def _layout_rule_problem(conjuncts: List[Any], equal: Mapping[str, Any], tested: set, layout: dict) -> Optional[str]:
    """AF10 for one rule of a kind whose action field is the layout's command: the command tested for equality, only
    independent fields tested, and every parameter bounded from both sides."""
    by_name = layout_fields_by(layout, "name")
    command = next(one["name"] for one in layout["fields"] if one["role"] == "command")
    if command not in equal:
        return f"the rule tests the command field `{command}` for equality with one value as no conjunct"
    for name in tested:
        if name not in by_name or by_name[name]["role"] == "proposer":
            return f"the rule tests `{name}`, which the layout does not mark independent (AF10)"
    for one in layout["fields"]:
        if one["role"] == "parameter" and one["max"] - one["min"] > 1 and not _bounded(
                conjuncts, one["name"], one["min"], one["max"]):
            return f"the rule does not bound the parameter `{one['name']}` from both sides"
    return None


def _core_rule_problem(kind: str, rule: dict, layout: Optional[dict]) -> Optional[str]:
    """AF9 and AF10 for one rule of a core policy that allows or escalates, None when it is narrow."""
    when = rule.get("when")
    conjuncts = rule_conjuncts(when)
    equal = dict(one for one in (conjunct_equality(conjunct) for conjunct in conjuncts) if one is not None)
    form = kinds.floor_form(kind)
    if form.layout_command:
        return _layout_rule_problem(conjuncts, equal, set(condition_fields(when)), layout)
    action = form.action_field
    if action not in equal:
        return f"the rule tests `{action}` for equality with one value as no conjunct of the whole rule"
    if form.rule_problem is None:
        return None
    return form.rule_problem(equal, [condition_fields(conjunct) for conjunct in conjuncts])


def _holder_of_core(artifact: str):
    """The registered kind whose table holds a core image in `artifact`. `Refused` (so the floor is broad, never
    narrow) when no registered kind does, since the image cannot then be read."""
    holder = kinds.core_holder(artifact)
    if holder is None or holder.floor.core_of is None or holder.floor.table_image is None:
        raise Refused(BROAD, f"no registered kind holds a core image in {artifact}")
    return holder


def narrow_core(kind: str, image: bytes, layout: Optional[dict] = None) -> Optional[str]:
    """AF9, AF10 for the `policy.core` of a floor of a kind with an action field or the core image of a table floor.
    None when it is narrow, else `dist:floor-broad` (or `policy:out-of-domain` for a test of `zone_name` that is not
    an equality with one name, AF1)."""
    doc = read_core_doc(image)
    if any(zone_problem(rule.get("when")) for rule in doc["rules"] if isinstance(rule, dict)):
        return "policy:out-of-domain"
    deciding = [rule for rule in doc["rules"] if rule_target(rule) in (ALLOW, ESCALATE)]
    if len(deciding) > MAX_RULES:
        return BROAD
    for rule in deciding:
        problem = _core_rule_problem(kind, rule, layout)
        if problem == "policy:out-of-domain":
            return problem
        if problem is not None:
            return BROAD
    return None


def can_escalate(image: bytes) -> bool:
    """OP4: a core policy with a rule that escalates."""
    try:
        return any(rule_target(rule) == ESCALATE for rule in read_core_doc(image)["rules"])
    except Refused:
        return False


def narrow_table(image: bytes, command: Any, layout: Optional[dict]) -> Optional[str]:
    """AF9, AF10 for the `policy.ppt` of a `host` or a `mesh` floor. There is one decision node, the start node, and
    each of its edges is a rule: at most 8, each with an equality test of the command register against one value as a
    conjunct of the whole program, each parameter register bounded from both sides by less than its whole domain,
    and no test of a register the layout does not label or marks the proposer's. `command` is the register the
    floor's `meta` names, which is the one the layout labels its command field. None when it is narrow."""
    from prismpath.kernel import ppt_compile as ppt        # the table's operators and types, as the mesh reads them
    if layout is None:
        return BROAD
    by_register = layout_fields_by(layout, "register")
    labelled = next(one["register"] for one in layout["fields"] if one["role"] == "command")
    if command != labelled:
        return BROAD
    try:
        table = read_table(image)
    except Refused:
        return BROAD
    if table.decision_nodes != (table.start,) or not table.edges or len(table.edges) > MAX_RULES:
        return BROAD
    for _target_node, tree in table.edges:
        conjuncts = tree_conjuncts(tree)
        tests = []
        for conjunct in conjuncts:
            if conjunct[0] == "atom":
                register, op, kind, value = table.atoms[conjunct[1]]
                tests.append((register, op, kind, value))
        if not any(register == labelled and op == ppt.OP_EQ and kind == ppt.TY_INT for register, op, kind, _v in tests):
            return BROAD
        for index in tree_atoms(tree):
            register = table.atoms[index][0]
            if register not in by_register or by_register[register]["role"] == "proposer":
                return BROAD
        for one in layout["fields"]:
            if one["role"] != "parameter":
                continue
            low = high = None
            for register, op, kind, value in tests:
                if register != one["register"] or kind != ppt.TY_INT:
                    continue
                if op in (ppt.OP_EQ, ppt.OP_GE, ppt.OP_GT):
                    bound = value + (1 if op == ppt.OP_GT else 0)
                    low = bound if low is None else max(low, bound)
                if op in (ppt.OP_EQ, ppt.OP_LE, ppt.OP_LT):
                    bound = value - (1 if op == ppt.OP_LT else 0)
                    high = bound if high is None else min(high, bound)
            if low is None or high is None or (low <= one["min"] and high >= one["max"]):
                return BROAD
    return None


def narrow(kind: str, named: str, body: bytes, meta: Mapping[str, Any], layout: Optional[bytes]) -> Optional[str]:
    """AF9, AF10: the narrowness of one statement of an action floor whose `as` is `named`, as a PEP checks it at IS5
    and the sealing tool and a controller check it before. None when it is narrow. A table floor names the layout the
    PEP was built with (`dist:target-mismatch` otherwise) and a PEP built with none takes no table floor."""
    if named == "egress.hosts":
        listed = kinds.load_canonical(body, "egress.hosts")
        if isinstance(listed, list) and (len(listed) > MAX_RULES or any(
                not isinstance(host, str) or "*" in host or "." not in host.strip(".") for host in listed)):
            return BROAD                               # AF9: at most 8 entries, each one full name
        kinds.read("egress.hosts", body)
        return None
    if named == "net.dests" and named in kinds.floor_form(kind).own_artifacts:
        table = kinds.load_canonical(body, "net.dests")
        classes = [hosts for name, hosts in table.items() if name != "format"] if isinstance(table, dict) else [None]
        if not all(isinstance(hosts, dict) for hosts in classes):
            return BROAD
        entries = [(host, addresses) for hosts in classes for host, addresses in hosts.items()]
        if len(entries) > MAX_RULES or any(not isinstance(host, str) or "*" in host or "." not in host.strip(".")
                                           or not isinstance(addresses, list) or len(addresses) != 1
                                           for host, addresses in entries):
            return BROAD                               # AF9: at most 8 entries, each one full name at one address
        return None
    if named == "net.edge" and named in kinds.floor_form(kind).own_artifacts:
        return None                                    # AF9: held byte for byte to what the two above compile to (V11)
    if named == "gateway.routes":
        routes = kinds.read("gateway.routes", body)
        return BROAD if len(routes.entries) > MAX_RULES or any(prefix for _b, prefix, _n in routes.entries) else None
    if named == "policy.core":
        return narrow_core(kind, body) if kinds.floor_form(kind).action_field is not None else BROAD
    if named in ("policy.ppt", "cfs.table"):
        if layout is None or meta.get("layout") != canon.sha256_hex(layout):
            return "dist:target-mismatch"
        read = read_layout(layout)
        if named == "cfs.table":
            holder = _holder_of_core(named)
            labelled = next(one["register"] for one in read["fields"] if one["role"] == "command")
            if meta.get("command") != labelled:
                return BROAD                           # AF9: the command the floor names is the layout's
            image = holder.floor.table_image(body)
            try:
                compiled = read_table(image)
            except Refused:
                return BROAD
            if compiled.decision_nodes != (compiled.start,):
                return BROAD                           # AF9: a table with more than one decision node
            return narrow_core(holder.name, holder.floor.core_of(body), read)
        return narrow_table(body, meta.get("command"), read)
    if named == "policy.spiral":
        return None
    return BROAD


def floor_rules(kind: str, named: str, body: bytes) -> Tuple[str, ...]:
    """Canonical rule keys of one action floor artifact, matching the rule keys used for rate counting and receipts."""
    if named == "egress.hosts":
        return tuple(f"egress.hosts:{host}" for host in kinds.read("egress.hosts", body))
    if named == "net.dests" and named in kinds.floor_form(kind).own_artifacts:
        table = kinds.load_canonical(body, "net.dests")
        if not isinstance(table, dict):
            return ()
        return tuple(f"net.dests:{host}" for name, hosts in sorted(table.items())
                     if name != "format" and isinstance(hosts, dict) for host in sorted(hosts))
    if named == "policy.core":
        doc = read_core_doc(body)
        return tuple(f"policy.core:{index}" for index, rule in enumerate(doc["rules"])
                     if rule_target(rule) in (ALLOW, ESCALATE))
    if named == "cfs.table":
        doc = read_core_doc(_holder_of_core(named).floor.core_of(body))
        return tuple(f"cfs.table:{index}" for index, rule in enumerate(doc["rules"])
                     if rule_target(rule) in (ALLOW, ESCALATE))
    if named == "policy.ppt":
        parsed = read_table(body)
        return tuple(f"policy.ppt:{index}" for index in range(len(parsed.edges)))
    return ()


def needs_answer_rate(kind: str, named: str, body: bytes, meta: Mapping[str, Any]) -> bool:
    """OP4: a floor that can escalate, on a kind with escalation, carries `answer_rate`. It can escalate when its
    policy holds a rule that escalates or when it has a `rate`, past which it escalates an override (AF8)."""
    if not kinds.floor_form(kind).escalates:
        return False
    if "rate" in meta:
        return True
    if named == "policy.core":
        return can_escalate(body)
    if named == "cfs.table":
        return can_escalate(_holder_of_core(named).floor.core_of(body))
    return False


def _holder_of_core(artifact: str):
    """The registered kind whose table holds a core image in `artifact`. `Refused` (so the floor is broad, never
    narrow) when no registered kind does, since the image cannot then be read."""
    holder = kinds.core_holder(artifact)
    if holder is None or holder.floor.core_of is None or holder.floor.table_image is None:
        raise Refused(BROAD, f"no registered kind holds a core image in {artifact}")
    return holder
