# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Level M, the match action fragment (SPEC section 4.3 and section 7): the classifier that says
whether a deterministic `when` condition is table encodable, the per edge report, and the per flow
verdict. This is the definition every compiler and interpreter target follows (prismpath-hw's
ppt_compile imports the chain desugar from here through model_check), so it sits below the analyzer
and the model checker and imports only the parser and the predicates."""
from __future__ import annotations

import ast
from typing import List, Optional, Tuple

from prismpath.kernel import predicates
from prismpath.kernel.parser import reachable as _reachable
from prismpath.kernel.predicates import expr_ast as _parse


# reason codes for non-membership (stable, machine-readable)
R_CHAINED = "chained-comparison"
R_FIELD_VS_FIELD = "field-vs-field"
R_SUBSTRING = "substring-in"
R_NONLITERAL = "non-literal-collection"
R_STRING_ORDER = "string-ordering"
R_CONSTANT = "constant-only"
R_NESTED = "nested-container"
R_SYNTAX = "disallowed-or-unparseable"

ORDER_OPS = (ast.Lt, ast.LtE, ast.Gt, ast.GtE)
EQ_OPS = (ast.Eq, ast.NotEq)


def scalar_const(node) -> bool:
    # float is EXCLUDED: the Level M / hardware match-action fragment is an i32 value domain, so a float
    # constant is not table-representable (the PPT compiler delegates here and so rejects it too, as
    # `not-level-m:disallowed-or-unparseable`). bool is a subclass of int, so `isinstance(True, int)` is
    # True — booleans stay in-fragment.
    return isinstance(node, ast.Constant) and (
        node.value is None or (isinstance(node.value, (bool, int, str))
                               and not isinstance(node.value, float)))


def atom_reason(node) -> Optional[str]:
    """None if `node` is a Level M atom; else the reason code it is not."""
    if isinstance(node, ast.Name):
        return None                                        # bare field (scalar truthiness)
    if isinstance(node, ast.Constant):
        return R_CONSTANT                                 # `when True`: no field, not a row
    if isinstance(node, ast.Compare):
        if len(node.ops) != 1:
            return R_CHAINED                              # defensive: is_level_m desugars chains
            #                                                first (SPEC §4.3), so this is unreachable
            #                                                on that path - kept so a raw classify
            #                                                call can't silently read only ops[0].
        left, op, right = node.left, node.ops[0], node.comparators[0]
        if not isinstance(op, ORDER_OPS + EQ_OPS + (ast.In, ast.NotIn)):
            return R_SYNTAX                               # `is`/`is not`: eval rejects them too
        # membership: field in/not in [scalar literals]
        if isinstance(op, (ast.In, ast.NotIn)):
            if not isinstance(left, ast.Name):
                return R_FIELD_VS_FIELD if not isinstance(left, ast.Constant) else R_CONSTANT
            if isinstance(right, ast.Constant) and isinstance(right.value, str):
                return R_SUBSTRING                        # string RHS = substring test
            if isinstance(right, (ast.List, ast.Tuple)):
                for elt in right.elts:
                    if isinstance(elt, (ast.List, ast.Tuple)):
                        return R_NESTED
                    if not scalar_const(elt):
                        return R_NONLITERAL
                return None
            return R_NONLITERAL                           # membership in a runtime collection
        # comparison: field OP constant (either orientation)
        if isinstance(left, ast.Name) and scalar_const(right):
            var_c = right
        elif isinstance(right, ast.Name) and scalar_const(left):
            var_c = left
        elif isinstance(left, ast.Name) and isinstance(right, ast.Name):
            return R_FIELD_VS_FIELD
        else:
            return R_CONSTANT if (scalar_const(left) and scalar_const(right)) else R_SYNTAX
        if isinstance(op, ORDER_OPS) and isinstance(var_c.value, str):
            return R_STRING_ORDER                         # string *ordering* is excluded
        return None
    return R_SYNTAX


def desugar_chains(node):
    """`a < b < c` -> `a < b and b < c`, recursively (SPEC §4.3: tooling SHOULD desugar chained
    comparisons before classifying/compiling). Exact under the engine's semantics: operands are pure
    (names/constants, evaluated identically each time), every pairwise comparison is total, and BoolOp
    evaluates all operands - so the desugared form cannot diverge from Python's chain evaluation on any
    context. This is the ONE desugar both the classifier (`is_level_m`) and the PPT compiler
    (`prismpath/kernel/ppt_compile`, which imports this) use, so they can never disagree about chains."""
    if isinstance(node, ast.BoolOp):
        return ast.BoolOp(op=node.op, values=[desugar_chains(val) for val in node.values])
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return ast.UnaryOp(op=node.op, operand=desugar_chains(node.operand))
    if isinstance(node, ast.Compare) and len(node.ops) > 1:
        operands = [node.left] + list(node.comparators)
        return ast.BoolOp(op=ast.And(), values=[
            ast.Compare(left=operands[index], ops=[node.ops[index]], comparators=[operands[index + 1]])
            for index in range(len(node.ops))])
    return node


def classify(node) -> Optional[str]:
    """None if the whole expression is a boolean combination of Level M atoms; else a reason."""
    if isinstance(node, ast.BoolOp):
        for val in node.values:
            reason = classify(val)
            if reason is not None:
                return reason
        return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return classify(node.operand)
    return atom_reason(node)


def is_level_m(cond: str) -> Tuple[bool, Optional[str]]:
    """Is a deterministic condition in the match-action fragment? Keyword catch-alls
    (`always`/`else`/`false`…) are trivially table-encodable (the default / disabled row) and
    count as in-fragment. Non-deterministic conditions are (False, tier-name)."""
    if not predicates.is_deterministic(cond):
        if predicates.is_error(cond):
            expr = predicates.error_expr(cond)             # '' | 'when <expr>'
            if not expr:
                return True, None                          # bare `on error`: a table default row
            if not expr.lower().startswith("when "):
                expr = "when " + expr
            return is_level_m(expr)
        return False, "not-deterministic"
    expr = predicates.expr_of(cond)
    if expr.lower() in predicates.ALWAYS or expr.lower() in predicates.NEVER:
        return True, None
    node = _parse(cond)
    if node is None:
        return False, R_SYNTAX
    node = desugar_chains(node)             # SPEC §4.3: chained comparisons normalize into the fragment
    reason = classify(node)
    return (reason is None), reason


def level_m_report(graph) -> List[dict]:
    """Per-edge fragment membership for every reachable deterministic edge (SPEC §4.3: tooling
    SHOULD report this). Rows: {node, target, condition, level_m, reason}."""
    out = []
    reach = _reachable(graph)
    for name in sorted(reach):
        node = graph.nodes.get(name)
        if node is None:
            continue
        for target, condition in node.edges:
            if not predicates.is_deterministic(condition):
                continue
            ok, reason = is_level_m(condition)
            out.append({"node": name, "target": target, "condition": condition,
                        "level_m": ok, "reason": reason})
    return out


def flow_level_m(graph) -> Tuple[bool, List[dict]]:
    """SPEC §7: within P0, Level M marks flows whose deterministic edges are ALL in the
    fragment. Returns (all_in_fragment, non-member rows)."""
    rows = level_m_report(graph)
    bad = [row for row in rows if not row["level_m"]]
    return (not bad), bad

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_EQ_OPS = EQ_OPS
_ORDER_OPS = ORDER_OPS
_R_CHAINED = R_CHAINED
_R_CONSTANT = R_CONSTANT
_R_FIELD_VS_FIELD = R_FIELD_VS_FIELD
_R_NESTED = R_NESTED
_R_NONLITERAL = R_NONLITERAL
_R_STRING_ORDER = R_STRING_ORDER
_R_SUBSTRING = R_SUBSTRING
_R_SYNTAX = R_SYNTAX
_atom_reason = atom_reason
_classify = classify
_desugar_chains = desugar_chains
_scalar_const = scalar_const
