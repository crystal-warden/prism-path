# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The profile compiler's walk of a reading domain, pruned by what the rules already settle.

`prismpath.agent.profile.needs_all` asks one question of a policy's finite domain: over every combination of value
classes the policy allows, which sandbox needs do the readings of that combination have. Asking it of every
combination took millions of rule evaluations for a starter, and seconds to a minute a compile, because most of the
domain is refused by an early rule that reads two or three fields. This walk assigns one field's class at a time and,
before going deeper, evaluates each rule on the fields assigned so far, with every unassigned field unknown. A rule
over assigned fields alone is evaluated exactly; `and`, `or` and `not` combine true, false and unknown the way Kleene
logic does; anything else that reads an unknown field is unknown. A subtree is left unwalked only when that proves
the answer could not change:

  no allow     scanning the rules in order, no rule that could still hold targets allow before the first rule that
               holds for certain, so every reading below is refused or escalated by the screen the full walk runs
               first (`profile._first_allows`), and the full walk would not have counted it either;
  no new need  every need a reading below could add is already found, the skip the full walk made per combination;
  unproduced   the classifier never gives the combination, which the full walk skipped too.

Every combination that survives is decided exactly as the full walk decided it, by the screen and then by the
reference decision path, with the same representative reading. So the walk finds the same union of needs and the
compiled profile is byte for byte the one the full walk gave, which `prismpath/tests/test_profile_search.py` holds
for every starter and every test policy by compiling each both ways. Nothing here decides a reading.
"""
from __future__ import annotations

import ast
import itertools
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from prismpath.kernel import predicates

# How a condition reads at a partial reading: a rule that is not deterministic is skipped by the screen, a keyword
# rule is a constant, a condition the static check flags is unknown everywhere (the screen's own reading of it is
# left to the leaves), and every other condition is its parsed expression.
_SHAPES: Dict[str, Tuple[str, Any]] = {}
_NAMES: Dict[int, frozenset] = {}


def _shape(condition: str) -> Tuple[str, Any]:
    shape = _SHAPES.get(condition)
    if shape is None:
        lowered = predicates.expr_of(condition).lower()
        if not predicates.is_deterministic(condition):
            shape = ("skipped", None)
        elif lowered in predicates.ALWAYS or lowered in predicates.NEVER:
            shape = ("constant", lowered in predicates.ALWAYS)
        elif predicates.check_predicate(condition):
            shape = ("opaque", None)
        else:
            body = predicates.expr_ast(condition)
            shape = ("expression", body) if body is not None else ("opaque", None)
        _SHAPES[condition] = shape
    return shape


def _names_in(node) -> frozenset:
    """The names an expression node reads, kept by node, since the parsed expressions live as long as `_SHAPES`."""
    names = _NAMES.get(id(node))
    if names is None:
        names = frozenset(child.id for child in ast.walk(node) if isinstance(child, ast.Name))
        _NAMES[id(node)] = names
    return names


def _truth(node, reading: Dict[str, Any], unknown: frozenset) -> Optional[bool]:
    """True, False, or None for unknown: what `predicates.ev` gives `node` for every value of the unknown names."""
    if not _names_in(node) & unknown:
        try:
            return bool(predicates.ev(node, reading, 0))
        except predicates.PredicateError:
            return None
    if isinstance(node, ast.BoolOp):
        parts = [_truth(operand, reading, unknown) for operand in node.values]
        settled, other = (False, True) if isinstance(node.op, ast.And) else (True, False)
        if settled in parts:
            return settled
        return other if all(part is other for part in parts) else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _truth(node.operand, reading, unknown)
        return None if inner is None else not inner
    return None


def partial_holds(condition: str, reading: Dict[str, Any], unknown: frozenset) -> Optional[bool]:
    """Whether `predicates.holds(condition, full)` is true for every reading `full` that agrees with `reading` on the
    names outside `unknown` (True), false for every one (False), or not settled (None). A condition the screen skips
    answers False, since it never fires."""
    kind, value = _shape(condition)
    if kind == "skipped":
        return False
    if kind == "constant":
        return value
    if kind == "opaque":
        return None
    return _truth(value, reading, unknown)


def condition_names(condition: str) -> Tuple[str, ...]:
    """The names a condition reads, in a stable order, so the walk assigns the fields an open rule needs next."""
    kind, value = _shape(condition)
    return tuple(sorted(_names_in(value))) if kind == "expression" else ()


def _allow_possible(edges: Sequence[Tuple[str, str]], reading: Dict[str, Any], unknown: frozenset
                    ) -> Tuple[bool, Tuple[str, ...]]:
    """(an allow could still come first, the names of the first rule left open). The screen fires the first rule that
    holds, so the subtree can allow only if an allow rule that could hold comes before every rule that holds for
    certain."""
    open_names: Tuple[str, ...] = ()
    for target, condition in edges:
        truth = partial_holds(condition, reading, unknown)
        if truth is False:
            continue
        if not open_names and truth is None:
            open_names = tuple(name for name in condition_names(condition) if name in unknown)
        if target == "allow":
            return True, open_names
        if truth is True:
            return False, open_names
    return False, open_names


def union_of_needs(names: List[str], constant: Dict[str, Any], groups: List[List[List[Any]]],
                   edges: Sequence[Tuple[str, str]], need_fields: Sequence[str],
                   needs_of: Callable[[Dict[str, Any]], Tuple[bool, ...]],
                   allowed: Callable[[Dict[str, Any]], bool],
                   unproduced: Callable[[List[str], List[List[Any]]], bool], width: int) -> List[bool]:
    """The union over the allowed combinations of class `groups` of the needs of each reading of the combination.

    `names`, `constant` and `groups` are `kernel.domain.domain_classes`. `edges` are the policy's rules as the screen
    reads them, `(target, condition)` in order. `need_fields` are the fields `needs_of` reads, and `needs_of` gives the
    `width` needs of one reading. `allowed` decides the representative reading of a whole combination, as the full walk
    did. `unproduced` is the classifier's exclusion over a partial assignment, exact for any assignment that holds both
    of the fields it pairs."""
    position = {name: index for index, name in enumerate(names)}
    need_order = [name for name in need_fields if name in position]
    found = [False] * width
    chosen: Dict[str, List[Any]] = {}

    def representative() -> Dict[str, Any]:
        # the full walk's reading of a combination: each field's first value, in `names` order, then the constants
        return dict(((name, chosen[name][0]) for name in names if name in chosen), **constant)

    def gave_of() -> List[bool]:
        gave = [False] * width
        member_lists = [chosen[name] for name in need_order]
        for members in itertools.product(*member_lists):
            reading = dict(zip(need_order, members), **constant)
            gave = [had or has for had, has in zip(gave, needs_of(reading))]
        return gave

    def visit(gave: Optional[List[bool]]) -> None:
        assigned = [name for name in names if name in chosen]
        if unproduced(assigned, [chosen[name] for name in assigned]):
            return
        if gave is None and all(name in chosen for name in need_order):
            gave = gave_of()
        if gave is not None and all(had or not has for had, has in zip(found, gave)):
            return          # nothing a reading below needs is still unknown
        reading = representative()
        unknown = frozenset(name for name in names if name not in chosen)
        possible, open_names = _allow_possible(edges, reading, unknown)
        if not possible:
            return
        if not unknown:
            if allowed(reading):
                found[:] = [had or has for had, has in zip(found, gave)]
            return
        following = next((name for name in need_order if name not in chosen), None) \
            or next(iter(open_names), None) or next(name for name in names if name not in chosen)
        for group in groups[position[following]]:
            chosen[following] = group
            visit(gave)
            del chosen[following]

    visit(None)
    return found
