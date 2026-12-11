# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Matching a reading against the rules of a floor. It finds the deciding rule whose command equality holds, and the rule
that is unable to answer because an independent field is stale or a zone's reach is unknown. It reads the floor's
image through `floor_image` and answers with a rule key, never with a decision."""
from __future__ import annotations

from typing import Any, Mapping, Optional, Sequence, Tuple

from prismpath.distribution import kinds
from prismpath.distribution.floor_image import (
    Table, condition_fields, conjunct_equality, constant_value, decode_registers, read_core_doc, read_table,
    rule_conjuncts, rule_target, tree_atoms, tree_conjuncts)
from prismpath.distribution.floor_layout import layout_fields_by, read_layout
from prismpath.distribution.floor_vocabulary import (
    ALLOW, ESCALATE, REQUEST_HOST, UNABLE_INDEPENDENT_STALE, UNABLE_ZONE_UNKNOWN)
from prismpath.distribution.kinds import Refused


def _atom_holds(atom: Tuple[int, int, int, int], registers: Sequence[Tuple[int, int]]) -> bool:
    """Evaluate one compiled table atom against decoded register pairs."""
    from prismpath.kernel import ppt_compile as ppt
    field_index, op_code, atom_type, atom_value = atom
    reg_type, reg_value = registers[field_index] if field_index < len(registers) else (ppt.TY_NONE, 0)
    left_num = reg_type in (ppt.TY_BOOL, ppt.TY_INT)
    right_num = atom_type in (ppt.TY_BOOL, ppt.TY_INT)
    if op_code in (ppt.OP_EQ, ppt.OP_NE):
        if (left_num and right_num) or (reg_type == ppt.TY_STR and atom_type == ppt.TY_STR):
            equal = reg_value == atom_value
        else:
            equal = reg_type == ppt.TY_NONE and atom_type == ppt.TY_NONE
        return equal == (op_code == ppt.OP_EQ)
    if op_code in (ppt.OP_LT, ppt.OP_LE, ppt.OP_GT, ppt.OP_GE) and left_num and right_num:
        if op_code == ppt.OP_LT:
            return reg_value < atom_value
        if op_code == ppt.OP_LE:
            return reg_value <= atom_value
        if op_code == ppt.OP_GT:
            return reg_value > atom_value
        return reg_value >= atom_value
    if op_code == ppt.OP_TRUTHY:
        return reg_type != ppt.TY_NONE and reg_value != 0
    return False


def _tree_holds(tree: Any, atoms: Sequence[Tuple[int, int, int, int]],
                registers: Sequence[Tuple[int, int]]) -> bool:
    """Evaluate a reconstructed edge expression tree against decoded registers."""
    tag = tree[0]
    if tag == "atom":
        return _atom_holds(atoms[tree[1]], registers)
    if tag == "const":
        return bool(tree[1])
    if tag == "not":
        return not _tree_holds(tree[1], atoms, registers)
    if tag == "and":
        return _tree_holds(tree[1], atoms, registers) and _tree_holds(tree[2], atoms, registers)
    if tag == "or":
        return _tree_holds(tree[1], atoms, registers) or _tree_holds(tree[2], atoms, registers)
    return False


def _table_edge_has_stale_independent(edge_tree: Any, atoms: Sequence[Tuple[int, int, int, int]],
                                      by_register: Mapping[int, dict], ages: Mapping[Any, Any],
                                      registers: Sequence[Tuple[int, int]]) -> bool:
    """True when an edge tests an independent register whose reading is absent or stale."""
    from prismpath.kernel import ppt_compile as ppt
    for atom_index in tree_atoms(edge_tree):
        reg_index = atoms[atom_index][0]
        field_info = by_register.get(reg_index)
        if field_info is None or field_info["role"] != "independent":
            continue
        reg_type = registers[reg_index][0] if reg_index < len(registers) else ppt.TY_NONE
        age = ages.get(reg_index)
        if reg_type == ppt.TY_NONE or not isinstance(age, (int, float)) or age < 0 or age > field_info["stale"]:
            return True
    return False


def table_unable_edge(table: Table, regs: bytes, layout_doc: dict, ages: Mapping[Any, Any]) -> Optional[int]:
    """Find the first floor table edge whose command equality and non-independent conjuncts hold while a tested
    independent register is absent or stale."""
    from prismpath.kernel import ppt_compile as ppt
    registers = decode_registers(regs)
    by_register = layout_fields_by(layout_doc, "register")
    command_register = next(one["register"] for one in layout_doc["fields"] if one["role"] == "command")
    independent_registers = {one["register"] for one in layout_doc["fields"] if one["role"] == "independent"}
    for edge_index, (_target_node, edge_tree) in enumerate(table.edges):
        conjuncts = tree_conjuncts(edge_tree)
        command_matched = False
        other_conjuncts_hold = True
        for conjunct in conjuncts:
            tested_regs = {table.atoms[idx][0] for idx in tree_atoms(conjunct)}
            if conjunct[0] == "atom":
                atom = table.atoms[conjunct[1]]
                if atom[0] == command_register and atom[1] == ppt.OP_EQ and atom[2] == ppt.TY_INT:
                    if _atom_holds(atom, registers):
                        command_matched = True
                        continue
                    other_conjuncts_hold = False
                    break
            if tested_regs & independent_registers:
                continue
            if not _tree_holds(conjunct, table.atoms, registers):
                other_conjuncts_hold = False
                break
        if command_matched and other_conjuncts_hold and _table_edge_has_stale_independent(
                edge_tree, table.atoms, by_register, ages, registers):
            return edge_index
    return None


def core_unable_rule(kind: str, image: bytes, reading: Mapping[str, Any], name: str, *,
                      layout: Optional[dict] = None, stale: frozenset = frozenset()) -> Optional[Tuple[str, str]]:
    """Find the first deciding core floor rule whose action-field equality matched while unable because of a stale
    independent field or an unknown zone reach."""
    try:
        doc = read_core_doc(image)
    except Refused:
        return None
    form = kinds.floor_form(kind)
    if form.layout_command:
        if not stale or layout is None:
            return None
        action_field = next(one["name"] for one in layout["fields"] if one["role"] == "command")
        reason = UNABLE_INDEPENDENT_STALE
        ignored_fields = set(stale)
    elif form.protects_zones:
        if reading.get("zone_reach", "unknown") != "unknown":
            return None
        action_field = form.action_field
        reason = UNABLE_ZONE_UNKNOWN
        ignored_fields = {"zone_reach", "zone_name"}
    else:
        return None
    for index, rule in enumerate(doc["rules"]):
        if rule_target(rule) not in (ALLOW, ESCALATE):
            continue
        when = rule.get("when")
        conjuncts = rule_conjuncts(when)
        equal = dict(one for one in (conjunct_equality(conjunct) for conjunct in conjuncts) if one is not None)
        if action_field not in equal or action_field not in reading:
            continue
        expected_action = equal[action_field]
        actual_action = reading[action_field]
        if not (actual_action == expected_action and type(actual_action) is type(expected_action)):
            continue
        if form.layout_command and not (set(condition_fields(when)) & ignored_fields):
            continue
        non_ignored_hold = True
        for conjunct in conjuncts:
            if set(condition_fields(conjunct)) & ignored_fields:
                continue
            held = condition_holds(conjunct, reading)
            if held is not True:
                non_ignored_hold = False
                break
        if non_ignored_hold:
            return f"{name}:{index}", reason
    return None


def matched_action_rule(kind: str, bodies: Mapping[str, bytes], request: Mapping[str, Any], *,
                        layout: Optional[bytes] = None) -> Optional[str]:
    """Return the first deciding floor rule whose action-field equality matches the request, or None."""
    from prismpath.kernel import ppt_compile as ppt
    form = kinds.floor_form(kind)
    if form.registers:
        image = bodies.get("policy.ppt")
        regs = request.get("regs")
        if image is None or not isinstance(regs, (bytes, bytearray)) or layout is None:
            return None
        try:
            layout_doc = read_layout(layout)
            table = read_table(bytes(image))
        except Refused:
            return None
        command_register = next(one["register"] for one in layout_doc["fields"] if one["role"] == "command")
        registers = decode_registers(bytes(regs))
        for edge_index, (_target_node, edge_tree) in enumerate(table.edges):
            for conjunct in tree_conjuncts(edge_tree):
                if conjunct[0] == "atom":
                    atom = table.atoms[conjunct[1]]
                    if atom[0] == command_register and atom[1] == ppt.OP_EQ and atom[2] == ppt.TY_INT:
                        if _atom_holds(atom, registers):
                            return f"policy.ppt:{edge_index}"
        return None
    if form.egress_artifact is not None and REQUEST_HOST in request:
        hosts = bodies.get(form.egress_artifact)
        host = request.get(REQUEST_HOST)
        if hosts is not None and isinstance(host, str) and host in kinds.read(form.egress_artifact, bytes(hosts)):
            return f"{form.egress_artifact}:{host}"
        return None
    reading = dict(request.get("reading") or {})
    if form.classified_by is not None:
        routes = bodies.get(form.classified_by)
        path = request.get("path")
        if routes is None or not isinstance(path, str):
            return None
        path_class = kinds.read(form.classified_by, bytes(routes)).classify(path)
        if path_class in ("other", "unknown"):
            return None
        reading[form.action_field] = path_class
        image, name, action_field = bodies.get("policy.core"), "policy.core", form.action_field
    elif form.core_artifact is not None:
        data = bodies.get(form.core_artifact)
        if data is None or layout is None:
            return None
        layout_doc = read_layout(layout)
        image, name = form.core_of(bytes(data)), form.core_artifact
        action_field = next(one["name"] for one in layout_doc["fields"] if one["role"] == "command")
    else:
        image, name, action_field = bodies.get("policy.core"), "policy.core", form.action_field
    if image is None or action_field is None or action_field not in reading:
        return None
    try:
        doc = read_core_doc(bytes(image))
    except Refused:
        return None
    actual = reading[action_field]
    for index, rule in enumerate(doc["rules"]):
        if rule_target(rule) not in (ALLOW, ESCALATE):
            continue
        equal = dict(one for one in (conjunct_equality(conjunct) for conjunct in rule_conjuncts(rule.get("when")))
                     if one is not None)
        if action_field in equal and actual == equal[action_field] and type(actual) is type(equal[action_field]):
            return f"{name}:{index}"
    return None


def condition_holds(condition: Any, reading: Mapping[str, Any]) -> Optional[bool]:
    """A core condition on `reading`, None where this reader cannot tell. Only the rule that answered is taken from it,
    and the answer itself is the reference decision path's."""
    if not isinstance(condition, list) or not condition:
        return None
    tag = condition[0]
    if tag in ("always",):
        return True
    if tag in ("never",):
        return False
    if tag == "truthy" and len(condition) == 2:
        value = reading.get(condition[1])
        return None if value is None else bool(value)
    if tag == "cmp" and len(condition) == 4:
        known, value = constant_value(condition[3])
        if not known or condition[1] not in reading:
            return None
        have = reading[condition[1]]
        op = condition[2]
        if op in ("==", "!="):
            return (have == value and type(have) is type(value)) == (op == "==")
        if not all(isinstance(one, int) and not isinstance(one, bool) for one in (have, value)):
            return None
        return {"<": have < value, "<=": have <= value, ">": have > value, ">=": have >= value}.get(op)
    if tag in ("in", "not in") and len(condition) == 3 and isinstance(condition[2], list):
        if condition[1] not in reading:
            return None
        values = [constant_value(one) for one in condition[2]]
        if not all(known for known, _v in values):
            return None
        inside = any(reading[condition[1]] == value and type(reading[condition[1]]) is type(value) for _k, value in values)
        return inside == (tag == "in")
    if tag == "not" and len(condition) == 2:
        inner = condition_holds(condition[1], reading)
        return None if inner is None else not inner
    if tag in ("and", "or"):
        parts = [condition_holds(operand, reading) for operand in condition[1:]]
        if tag == "and":
            return False if False in parts else (None if None in parts else True)
        return True if True in parts else (None if None in parts else False)
    return None


def deciding_core_rule(rules: Sequence[Any], reading: Mapping[str, Any]) -> Optional[Tuple[int, Mapping[str, Any]]]:
    """The first rule of a core policy whose condition holds on `reading`, with its position, and None where a rule
    ahead of it cannot be told or none holds. The floor names the rule that answered with this, and so does the Gemara
    export, which is how the two always cite the same rule. The rule's target is for the caller to check against the
    decision, since the decision is the reference path's and not this reader's."""
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        held = condition_holds(rule.get("when"), reading)
        if held is None:
            return None
        if held:
            return index, rule
    return None
