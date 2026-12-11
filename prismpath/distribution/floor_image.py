# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Reading the image of a floor policy. A core policy is a canonical document of rules whose conditions this module takes
apart, and a table policy is a compiled `.ppt` image whose edges and atoms it decodes. Nothing here decides a request
or judges a floor. Narrowness is `floor_narrow`, matching is `floor_match`."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from prismpath.distribution.floor_vocabulary import BROAD
from prismpath.distribution.kinds import Refused


def rule_conjuncts(condition: Any) -> List[Any]:
    """The conjuncts of the whole rule: the operands of a top `and`, flattened."""
    if isinstance(condition, list) and condition and condition[0] == "and":
        return [part for operand in condition[1:] for part in rule_conjuncts(operand)]
    return [condition]


def constant_value(value: Any) -> Tuple[bool, Any]:
    if isinstance(value, list) and len(value) == 2 and value[0] in ("str", "bool"):
        return True, value[1]
    if isinstance(value, list) and len(value) == 2 and value[0] == "num" and isinstance(value[1], int) \
            and not isinstance(value[1], bool):
        return True, value[1]
    return False, None


def conjunct_equality(conjunct: Any) -> Optional[Tuple[str, Any]]:
    """(field, value) of an equality test of one field against one constant, else None. A set, a range and a
    negation are no equality (AF9)."""
    if isinstance(conjunct, list) and len(conjunct) == 4 and conjunct[0] == "cmp" and conjunct[2] == "==":
        known, value = constant_value(conjunct[3])
        if known and isinstance(conjunct[1], str):
            return conjunct[1], value
    return None


def condition_fields(condition: Any) -> List[str]:
    """Every field a condition tests."""
    if not isinstance(condition, list) or not condition:
        return []
    tag = condition[0]
    if tag == "truthy" and len(condition) == 2:
        return [condition[1]]
    if tag in ("cmp", "in", "not in") and len(condition) >= 3:
        out = [condition[1]]
        values = condition[3:] if tag == "cmp" else condition[2]
        out += [value[1] for value in values if isinstance(value, list) and value[:1] == ["field"]]
        return out
    if tag in ("not", "and", "or"):
        return [name for operand in condition[1:] for name in condition_fields(operand)]
    return []


def rule_target(rule: Any) -> Optional[str]:
    from prismpath.kernel.decision import target_decision
    target = rule.get("target") if isinstance(rule, dict) else None
    decision = target_decision(target) if isinstance(target, str) else None
    return None if decision is None else decision[0]


def read_core_doc(image: bytes) -> dict:
    from prismpath.kernel import canon2
    try:
        doc = canon2.loads(bytes(image).rstrip(b"\n"))
    except Exception:  # noqa: BLE001 - an image that does not read is the artifact check's to refuse
        raise Refused(BROAD, "the floor's policy does not read") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
        raise Refused(BROAD, "the floor's policy holds no rule list")
    return doc


# The deepest tree a program may build, as `MAX_TREE_DEPTH` in prismpath-hotswap-rs/src/dist/floor.rs. A stack machine makes
# a tree as deep as the image is long (`NOT NOT NOT ...`) and the walks below recurse, so a deeper one is refused.
MAX_TREE_DEPTH = 64


def _program(image: bytes, offset: int, count: int, words: int) -> Any:
    """The tree of one edge program: ("atom", index), ("not", t), ("and", a, b), ("or", a, b), ("const", bool)."""
    from prismpath.hotswap import policy_pack
    from prismpath.kernel import ppt_compile as ppt        # the table's opcodes, as the mesh evaluator reads them
    stack: List[Any] = []
    depths: List[int] = []                  # the depth of each tree on the stack
    for position in range(count):
        (word,) = policy_pack.WORD.unpack_from(image, words + policy_pack.WORD.size * (offset + position))
        if word < 0x8000:
            stack.append(("atom", word))
            depths.append(1)
        elif word in (ppt.OPC_TRUE, ppt.OPC_FALSE):
            stack.append(("const", word == ppt.OPC_TRUE))
            depths.append(1)
        elif word == ppt.OPC_NOT and stack:
            stack[-1] = ("not", stack[-1])
            depths[-1] += 1
        elif word in (ppt.OPC_AND, ppt.OPC_OR) and len(stack) >= 2:
            right = stack.pop()
            stack[-1] = ("and" if word == ppt.OPC_AND else "or", stack[-1], right)
            right_depth = depths.pop()
            depths[-1] = max(depths[-1], right_depth) + 1
        else:
            raise Refused(BROAD, "a floor edge whose program does not read")
        if depths[-1] > MAX_TREE_DEPTH:
            raise Refused(BROAD, "a floor edge whose program is deeper than the bound")
    if len(stack) != 1:
        raise Refused(BROAD, "a floor edge whose program does not leave one value")
    return stack[0]


def tree_conjuncts(tree: Any) -> List[Any]:
    if tree[0] == "and":
        return tree_conjuncts(tree[1]) + tree_conjuncts(tree[2])
    return [tree]


def tree_atoms(tree: Any) -> List[int]:
    if tree[0] == "atom":
        return [tree[1]]
    if tree[0] == "const":
        return []
    return [index for part in tree[1:] for index in tree_atoms(part)]


@dataclass(frozen=True)
class Table:
    """A `.ppt` table read for the floor: its start node and, per edge of it, the target, the program tree and the
    atoms (register, op, type, value) the program reads."""
    start: int
    nodes: int
    decision_nodes: Tuple[int, ...]
    edges: Tuple[Tuple[int, Any], ...]
    atoms: Tuple[Tuple[int, int, int, int], ...]


def read_table(image: bytes) -> Table:
    from prismpath.hotswap import policy_pack
    try:
        header = policy_pack.read_ppt_header(image)
    except ValueError:
        raise Refused(BROAD, "the floor's table does not read") from None
    atoms_at = policy_pack.HEADER.size
    nodes_at = atoms_at + policy_pack.ATOM.size * header["atoms"]
    edges_at = nodes_at + policy_pack.NODE.size * header["nodes"]
    words_at = edges_at + policy_pack.EDGE.size * header["edges"]
    atoms = tuple(policy_pack.ATOM.unpack_from(image, atoms_at + policy_pack.ATOM.size * index)
                  for index in range(header["atoms"]))
    deciding, edges = [], []
    for node in range(header["nodes"]):
        offset, count = policy_pack.NODE.unpack_from(image, nodes_at + policy_pack.NODE.size * node)
        if count:
            deciding.append(node)
        if node != header["start"]:
            continue
        for index in range(count):
            target, program_offset, program_count = policy_pack.EDGE.unpack_from(
                image, edges_at + policy_pack.EDGE.size * (offset + index))
            edges.append((target, _program(image, program_offset, program_count, words_at)))
    return Table(header["start"], header["nodes"], tuple(deciding), tuple(edges), atoms)


def decode_registers(regs: bytes) -> List[Tuple[int, int]]:
    """Decode the 8-byte (type, value) register entries following the 4-byte node header."""
    import struct
    body = regs[4:]
    count = len(body) // 8
    return [struct.unpack_from("<ii", body, 8 * index) for index in range(count)]
