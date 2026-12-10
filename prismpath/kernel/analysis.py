# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.kernel.analysis: static analysis over the flow graph ("your flow compiles").

Lives in the kernel group with the parser, the predicates, the engine, the Level M classifier and
the model checker; `errors(graph)` is the validation entry point the CLI and the tests call.

Because the flow *is* the graph (a Markdown file, not code smeared across Python), the whole
control structure is inspectable without running anything. This module is that inspection: a set
of **decidable** checks - no model, no embeddings, no execution - that catch the structural
mistakes an author actually makes. It is the guarantee LangGraph structurally cannot give,
because its graph only exists at runtime.

Each check yields `Finding`s at one of two severities:
  * **error**   : the flow is broken (won't run correctly): undefined targets, no reachable
                  terminal, an unsafe/unparseable predicate. `validate` exits non-zero on these.
  * **warning** : a likely authoring mistake that still "runs": unreachable nodes, a
                  deterministic-only node that isn't provably exhaustive (can get stuck), an edge
                  shadowed by an earlier catch-all, an unbounded cycle, an always-false edge, or
                  duplicate semantic conditions. Advisory: surfaced, not fatal.

The predicate reasoning is deliberately confined to the tiny decidable fragment the `when`
language allows (comparisons of a variable against literals, joined by and/or/not); anything
outside that fragment is left un-analyzed rather than guessed at, so there are **no false
positives** on real flows.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from prismpath.kernel import predicates
from prismpath.kernel import level_m
from prismpath.kernel import parser as parser_mod
@dataclass
class Finding:
    severity: str            # "error" | "warning"
    code: str                # stable machine code, e.g. "unreachable-node"
    node: Optional[str]      # the node it concerns (or None for whole-graph)
    message: str

    def as_dict(self) -> dict:
        return {"severity": self.severity, "code": self.code,
                "node": self.node, "message": self.message}

    def __str__(self) -> str:
        mark = "✗" if self.severity == "error" else "⚠"
        where = f"[{self.node}] " if self.node else ""
        return f"  {mark} {where}{self.message}  ({self.code})"


# --------------------------------------------------------------------------------------
# Predicate-fragment helpers (the decidable core). All operate on a deterministic condition
# string; they return conservative answers - "unknown" collapses to "no finding".
# --------------------------------------------------------------------------------------

parse = predicates.expr_ast          # shared with level_m and model_check (predicates.expr_ast)


def _is_always_true(cond: str) -> bool:
    """True only when the condition ALWAYS matches: a catch-all keyword, or a truthy constant."""
    if not predicates.is_deterministic(cond):
        return False
    expr = predicates.expr_of(cond).lower()
    if expr in predicates.ALWAYS:
        return True
    node = parse(cond)
    return isinstance(node, ast.Constant) and bool(node.value)


def _references_visits(cond: str) -> bool:
    node = parse(cond)
    if node is None:
        return False
    return any(isinstance(descendant, ast.Name) and descendant.id == "visits"
               for descendant in ast.walk(node))


def _negates(first_condition: str, second_condition: str) -> bool:
    """True if deterministic conditions `a` and `b` are exact logical negations: the common
    `X` / `not X` (and comparison-operator) pairs that make a two-way branch exhaustive."""
    na, nb = parse(first_condition), parse(second_condition)
    if na is None or nb is None:
        return False

    def _not_of(expr_x, expr_y):   # is expr_x == `not (expr_y)` ?
        return isinstance(expr_x, ast.UnaryOp) and isinstance(expr_x.op, ast.Not) \
            and ast.dump(expr_x.operand) == ast.dump(expr_y)

    if _not_of(na, nb) or _not_of(nb, na):
        return True
    # comparison-operator negation: `p == q` vs `p != q`, `p < q` vs `p >= q`, etc.
    _OPP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt,
            ast.Gt: ast.LtE, ast.LtE: ast.Gt}
    if (isinstance(na, ast.Compare) and isinstance(nb, ast.Compare)
            and len(na.ops) == 1 and len(nb.ops) == 1
            and ast.dump(na.left) == ast.dump(nb.left)
            and ast.dump(na.comparators[0]) == ast.dump(nb.comparators[0])
            and _OPP.get(type(na.ops[0])) is type(nb.ops[0])):
        return True
    return False


def _as_simple_compare(node):
    """`var OP literal` or `literal OP var` -> (var, op_type, number) for a single numeric
    comparison, else None."""
    if not (isinstance(node, ast.Compare) and len(node.ops) == 1):
        return None
    left, op, right = node.left, node.ops[0], node.comparators[0]
    if isinstance(left, ast.Name) and isinstance(right, ast.Constant) \
            and isinstance(right.value, (int, float)) and not isinstance(right.value, bool):
        return left.id, type(op), right.value
    if isinstance(right, ast.Name) and isinstance(left, ast.Constant) \
            and isinstance(left.value, (int, float)) and not isinstance(left.value, bool):
        flip = {ast.Lt: ast.Gt, ast.Gt: ast.Lt, ast.LtE: ast.GtE, ast.GtE: ast.LtE,
                ast.Eq: ast.Eq, ast.NotEq: ast.NotEq}
        return right.id, flip[type(op)], left.value
    return None


def _flatten_and(node) -> Optional[list]:
    """Flatten a pure conjunction into a list of conjuncts; None if any OR is present (we only
    prove UNSAT over conjunctions: a disjunction can rescue satisfiability)."""
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return None
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        out = []
        for val in node.values:
            sub = _flatten_and(val)
            if sub is None:
                return None
            out.extend(sub)
        return out
    return [node]


def _is_always_false(cond: str) -> bool:
    """True when the condition can NEVER match: a falsy constant, or a conjunction with a
    single-variable interval contradiction (e.g. `visits < 4 and visits > 10`). The literal
    `false`/`never` keyword is a deliberate edge-disable and is NOT reported here."""
    node = parse(cond)
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return not bool(node.value)
    conj = _flatten_and(node)
    if conj is None:
        return False
    lower: Dict[str, tuple] = {}   # var -> (value, inclusive)  tightest lower bound
    upper: Dict[str, tuple] = {}   # var -> (value, inclusive)  tightest upper bound
    for conjunct in conj:
        parsed = _as_simple_compare(conjunct)
        if parsed is None:
            continue
        var, op, num = parsed
        def tighten_lower(val, inc):
            cur = lower.get(var)
            if cur is None or val > cur[0] or (val == cur[0] and cur[1] and not inc):
                lower[var] = (val, inc)
        def tighten_upper(val, inc):
            cur = upper.get(var)
            if cur is None or val < cur[0] or (val == cur[0] and cur[1] and not inc):
                upper[var] = (val, inc)
        if op is ast.Gt:
            tighten_lower(num, False)
        elif op is ast.GtE:
            tighten_lower(num, True)
        elif op is ast.Lt:
            tighten_upper(num, False)
        elif op is ast.LtE:
            tighten_upper(num, True)
        elif op is ast.Eq:
            tighten_lower(num, True)
            tighten_upper(num, True)
        # `!=` doesn't tighten an interval (it punches a hole) -> ignored for UNSAT
    for var in set(lower) & set(upper):
        (low_value, low_inclusive), (high_value, high_inclusive) = lower[var], upper[var]
        if low_value > high_value or (low_value == high_value and not (low_inclusive and high_inclusive)):
            return True
    return False


# --------------------------------------------------------------------------------------
# Graph helpers
# --------------------------------------------------------------------------------------

reachable = parser_mod.reachable     # graph traversal lives in the parser


def _upstream_nodes(graph, node_name: str) -> set:
    """Returns the set of all node names that have a path to node_name and are reachable from start."""
    rev_adj = {}
    for name, node_obj in graph.nodes.items():
        for tgt, _ in node_obj.edges:
            rev_adj.setdefault(tgt, set()).add(name)
            
    seen = set()
    stack = [node_name]
    while stack:
        cur = stack.pop()
        for parent in rev_adj.get(cur, []):
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    reach = reachable(graph)
    return seen & reach



def _sccs(graph) -> List[set]:
    """Tarjan's strongly-connected components over the node graph.

    The depth-first search carries its own stack instead of recursing, because a flow may hold a
    single chain of PRISMPATH_MAX_NODES nodes and a Python recursion that deep overflows the
    interpreter's C stack (a segfault, not a RecursionError) once the limit is raised to admit it.
    The heap has no such cliff, so the parser's input bound is the only bound that matters here."""
    index = {}
    low = {}
    onstack = {}
    stack: List[str] = []
    out: List[set] = []
    counter = 0
    for root in graph.nodes:
        if root in index:
            continue
        # each entry is the node being explored and the position of its next unvisited edge
        work = [(root, 0)]
        while work:
            node_name, edge_pos = work[-1]
            if edge_pos == 0:
                index[node_name] = low[node_name] = counter
                counter += 1
                stack.append(node_name)
                onstack[node_name] = True
            edges = graph.nodes[node_name].edges
            descended = False
            while edge_pos < len(edges):
                edge_node = edges[edge_pos][0]
                edge_pos += 1
                if edge_node not in graph.nodes:
                    continue
                if edge_node not in index:
                    work[-1] = (node_name, edge_pos)
                    work.append((edge_node, 0))
                    descended = True
                    break
                if onstack.get(edge_node):
                    low[node_name] = min(low[node_name], index[edge_node])
            if descended:
                continue
            work.pop()
            if low[node_name] == index[node_name]:
                comp = set()
                while True:
                    member = stack.pop()
                    onstack[member] = False
                    comp.add(member)
                    if member == node_name:
                        break
                out.append(comp)
            if work:
                # the recursive form folded the child's low-link into the parent on return
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node_name])
    return out


def _has_self_loop(graph, node: str) -> bool:
    return any(tgt == node for tgt, _ in graph.nodes[node].edges)


# --------------------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------------------

def _check_structure(graph) -> List[Finding]:
    """Errors: undefined start, undefined edge targets, unsafe/unparseable predicates."""
    out: List[Finding] = []
    if graph.start not in graph.nodes:
        out.append(Finding("error", "undefined-start", None,
                           f"start node '{graph.start}' is not defined"))
    for name, node_obj in graph.nodes.items():
        for edge_node, condition in node_obj.edges:
            if edge_node not in graph.nodes:
                out.append(Finding("error", "undefined-target", name,
                                   f"edge -> '{edge_node}' points at an undefined node"))
            for problem in predicates.check_predicate(condition):
                out.append(Finding("error", "unsafe-predicate", name, problem))
    return out


def _check_reachability(graph) -> List[Finding]:
    if graph.start not in graph.nodes:
        return []
    reach = reachable(graph)
    out = [Finding("warning", "unreachable-node", name,
                   "node is unreachable from the start node")
           for name in graph.nodes if name not in reach]
    if not any(graph.nodes[name].terminal for name in reach):
        out.append(Finding("error", "no-terminal", None,
                           "no terminal node is reachable from the start - the flow can only "
                           "end at max_steps"))
    return out


def _check_stuck(graph) -> List[Finding]:
    """A node whose edges are ALL deterministic and not provably exhaustive can halt as
    `stuck` at runtime. A complementary `X`/`not X` pair, or a catch-all, makes it total."""
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        if node_obj.terminal:
            continue
        det = [(edge_node, condition) for edge_node, condition in node_obj.edges if predicates.is_deterministic(condition)]
        sem = [(edge_node, condition) for edge_node, condition in node_obj.edges if predicates.is_semantic(condition)]
        if sem or not det:
            continue  # a semantic edge always routes; a no-edge node is terminal
        if any(_is_always_true(condition) for _, condition in det):
            continue
        conds = [condition for _, condition in det]
        exhaustive = any(_negates(conds[earlier], conds[later])
                         for earlier in range(len(conds)) for later in range(earlier + 1, len(conds)))
        if not exhaustive:
            out.append(Finding("warning", "possible-stuck", name,
                               "deterministic-only node whose conditions are not provably "
                               "exhaustive - add an `else`/`always` edge (or a complementary "
                               "`when not …`) so it can't halt as stuck"))
    return out


def _check_shadowing(graph) -> List[Finding]:
    """Deterministic edges run first, in document order, first-true-wins. An always-true
    deterministic edge makes every later deterministic edge - and ALL semantic edges - dead."""
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        det = [(earlier, edge_node, condition) for earlier, (edge_node, condition) in enumerate(node_obj.edges) if predicates.is_deterministic(condition)]
        first_true = next((earlier for (earlier, _target, condition) in det if _is_always_true(condition)), None)
        if first_true is None:
            continue
        for later, (edge_node, condition) in enumerate(node_obj.edges):
            if later == first_true:
                continue
            # error/event edges route on their OWN tiers (a raise / a delivered event), so a
            # deterministic catch-all never shadows them - only when-predicates and semantic
            # edges compete with it.
            if predicates.is_error(condition) or predicates.is_event(condition):
                continue
            is_det = predicates.is_deterministic(condition)
            if is_det and later > first_true:
                out.append(Finding("warning", "shadowed-edge", name,
                                   f"edge -> '{edge_node}' is unreachable: an earlier catch-all edge "
                                   f"always matches first"))
            elif not is_det:
                out.append(Finding("warning", "shadowed-edge", name,
                                   f"semantic edge -> '{edge_node}' is unreachable: a deterministic "
                                   f"catch-all on this node always matches first"))
    return out


def _check_error_shadowing(graph) -> List[Finding]:
    """Error edges are tried in document order, first-match-wins (the engine wraps the agent call and
    takes the first `on error` whose `when` holds). A BARE `on error` (no `when`) matches every
    exception, so any later conditional `on error [when …]` on the same node is dead - the same
    first-match hazard as a deterministic catch-all, in the error tier."""
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        err = [(earlier, edge_node, condition) for earlier, (edge_node, condition) in enumerate(node_obj.edges) if predicates.is_error(condition)]
        first_bare = next((earlier for (earlier, _target, condition) in err if not predicates.error_expr(condition)), None)
        if first_bare is None:
            continue
        for later, edge_node, condition in err:
            if later > first_bare:
                out.append(Finding("warning", "shadowed-error-edge", name,
                                   f"error edge -> '{edge_node}' is unreachable: an earlier unconditional "
                                   f"`on error` always matches first - order `on error when …` edges "
                                   f"before the bare `on error` catch-all"))
    return out


def _check_event_shadowing(graph) -> List[Finding]:
    """Event edges resume on a delivered signal, first-match-wins by event name (the engine's
    `eventTarget` returns the first `on event <name>` edge). Two edges on one node awaiting the SAME
    event make the second unreachable - the same first-match hazard as a deterministic catch-all or a
    bare `on error`, in the event tier. (Surfaced by the Journeyman cross-kernel comparison.)"""
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        seen: Dict[str, str] = {}
        for edge_node, condition in node_obj.edges:
            if not predicates.is_event(condition):
                continue
            ev = predicates.event_name(condition)
            if ev in seen:
                out.append(Finding("warning", "shadowed-event-edge", name,
                                   f"event edge -> '{edge_node}' is unreachable: an earlier edge on this "
                                   f"node already awaits '{ev}' (first-match-wins)"))
            else:
                seen[ev] = edge_node
    return out


def _check_cycles(graph) -> List[Finding]:
    """A cycle with no `visits`-based cap on any node in it is bounded only by max_steps."""
    out: List[Finding] = []
    for comp in _sccs(graph):
        is_cycle = len(comp) > 1 or any(_has_self_loop(graph, node_name) for node_name in comp)
        if not is_cycle:
            continue
        capped = any(_references_visits(condition)
                     for node_name in comp for _, condition in graph.nodes[node_name].edges)
        if not capped:
            members = ", ".join(sorted(comp))
            out.append(Finding("warning", "unbounded-cycle", sorted(comp)[0],
                               f"cycle ({members}) has no `visits`-based cap - it is bounded "
                               f"only by max_steps; add e.g. `-> give_up: when visits > N`"))
    return out


def _check_dead_and_dup(graph) -> List[Finding]:
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        for edge_node, condition in node_obj.edges:
            if _is_always_false(condition):
                out.append(Finding("warning", "always-false-edge", name,
                                   f"edge -> '{edge_node}' has a condition that is always false "
                                   f"(dead edge): {condition!r}"))
        sem = [condition for _target, condition in node_obj.edges if predicates.is_semantic(condition)]
        seen = set()
        for condition in sem:
            key = condition.strip().lower()
            if key in seen:
                out.append(Finding("warning", "duplicate-condition", name,
                                   f"duplicate semantic condition {condition!r} - the two edges are a "
                                   f"guaranteed near-tie for the router"))
            seen.add(key)
    return out


ERROR_CODES = {"undefined-start", "undefined-target", "unsafe-predicate", "no-terminal",
               "spiral-no-baseline", "spiral-baseline-not-last",
               "refresh-missing-param", "refresh-bad-param", "refresh-stale-bound"}


def _check_provenance(graph) -> List[Finding]:
    """Field provenance (opt-in, per `@emits`): every field a node's `when` edges READ must be a field
    the node DECLARES its worker emits, OR declared by an upstream node. A field read but never declared
    means the worker won't produce it and it is not in the state, so those edges fall through."""
    from prismpath.kernel import contract
    out: List[Finding] = []
    contracts = contract.derive_contract(graph)
    for name, node in graph.nodes.items():
        node_declared = contract.declared_emits(node)
        if node_declared is None:
            continue
        
        # Collect upstream declared fields
        upstream = _upstream_nodes(graph, name)
        upstream_declared = set()
        for upstream_name in upstream:
            upstream_node = graph.nodes[upstream_name]
            udec = contract.declared_emits(upstream_node)
            if udec:
                upstream_declared.update(udec)
                
        for field_name in sorted(set(contracts.get(name, {})) - node_declared - upstream_declared):
            out.append(Finding("warning", "undeclared-field", name,
                               f"a `when` edge reads field {field_name!r}, but neither this node's `@emits` "
                               f"nor any upstream node's `@emits` declares it"))
    return out



# declared @emits type token -> the derived-contract type family it must agree with
_EMIT_TYPE_FAMILY = {
    "bool": "boolean", "boolean": "boolean",
    "str": "string", "string": "string", "text": "string",
    "int": "number", "float": "number", "num": "number", "number": "number",
}


def _derived_family(spec: dict) -> Optional[str]:
    """Collapse a derived FieldSpec to a type family comparable with a declared token. An enum's
    family is that of its value literals; mixed/unknown collapses to None (no finding - the
    analyzer never guesses)."""
    spec_type = spec.get("type")
    if spec_type in ("boolean", "number", "string"):
        return spec_type
    if spec_type == "enum":
        vals = spec.get("values") or []
        if vals and all(isinstance(val, str) for val in vals):
            return "string"
        if vals and all(isinstance(val, (int, float)) and not isinstance(val, bool) for val in vals):
            return "number"
    return None


def _check_emits_types(graph) -> List[Finding]:
    """Cross-check a TYPED `@emits(x=bool, ...)` declaration against the type the node's own `when`
    predicates INFER for the field (contract.derive_contract). A declaration that contradicts how the
    edges actually read the field means one of them is wrong - and the type_gate would enforce the
    inferred one, so surface the drift at author time. Untyped (bare) tokens and unrecognized type
    words are skipped: no false positives."""
    from prismpath.kernel import contract
    out: List[Finding] = []
    contracts = contract.derive_contract(graph)
    for name, node in graph.nodes.items():
        emits = node.annotations.get("emits") or {}
        derived = contracts.get(name, {})
        for field_name, token in sorted(emits.items()):
            if not token:
                continue                                   # bare @emits(x) - untyped, nothing to check
            want = _EMIT_TYPE_FAMILY.get(str(token).strip().lower())
            if want is None:
                continue                                   # unrecognized type word - don't guess
            spec = derived.get(field_name)
            if not spec:
                continue                                   # field not read by any predicate
            have = _derived_family(spec)
            if have is not None and have != want:
                out.append(Finding("warning", "emits-type-mismatch", name,
                                   f"`@emits({field_name}={token})` declares {want}, but this node's "
                                   f"`when` edges read {field_name!r} as {have} - the declaration and "
                                   f"the predicates disagree (the type_gate enforces the inferred "
                                   f"{have})"))
                                   
        # Upstream type checks (Task 3)
        upstream = _upstream_nodes(graph, name)
        upstream_emits = {}
        for upstream_name in upstream:
            upstream_node = graph.nodes[upstream_name]
            uemits = upstream_node.annotations.get("emits") or {}
            for field_name, token in uemits.items():
                if token:
                    want = _EMIT_TYPE_FAMILY.get(str(token).strip().lower())
                    if want:
                        # Store type family and node name that declared it
                        upstream_emits[field_name] = (want, upstream_name)
                        
        for field_name, spec in derived.items():
            if field_name not in emits and field_name in upstream_emits:
                want, u_node = upstream_emits[field_name]
                have = _derived_family(spec)
                if have is not None and have != want:
                    out.append(Finding("warning", "upstream-type-mismatch", name,
                                       f"a `when` edge reads field {field_name!r} as {have}, but upstream node "
                                       f"'{u_node}' declares it as {want} via `@emits` - the downstream "
                                       f"usage and upstream declaration disagree"))
    return out



def _check_field_only(graph) -> List[Finding]:
    """Field-only nodes (`@field_only`) route ONLY on declared structured fields, never on the worker's
    raw outcome text - the security property that keeps attacker-influenced free text out of routing. A
    semantic edge on such a node routes on raw text and is a violation; and its `when` fields must all be
    declared (an undeclared field would fall through to nothing)."""
    from prismpath.kernel import contract
    out: List[Finding] = []
    for name, node in graph.nodes.items():
        if "field_only" not in node.annotations:
            continue
        for edge_node, condition in node.edges:
            if predicates.is_semantic(condition):
                out.append(Finding("error", "field-only-violation", name,
                                   f"`@field_only` node routes on RAW TEXT via a semantic edge -> "
                                   f"{edge_node!r} ({condition!r}); field-only nodes may route only on declared "
                                   f"structured fields (`when`/error/event edges)"))
        if contract.declared_emits(node) is None:
            out.append(Finding("error", "field-only-violation", name,
                               "`@field_only` node has no `@emits` declaration - nothing constrains "
                               "what the worker may emit, so 'field-only' cannot be enforced"))
    return out


def _check_spawn(graph) -> List[Finding]:
    """Fan-out / sub-flow composition checks decidable from THIS graph alone (roadmap item #4). A node
    that declares `@spawn(...)` will suspend awaiting its join event, so it MUST have the matching
    `on event <join>` edge or it deadlocks forever - the highest-value cross-nothing check (a missing
    join edge is the classic fan-out deadlock). The cross-FILE checks (does the child flow exist / have
    a terminal / satisfy `@expect`) need I/O and live in `analyze_composition`."""
    out: List[Finding] = []
    for name, node in graph.nodes.items():
        spawn = node.annotations.get("spawn")
        if spawn is None:
            continue
        if not spawn.get("child"):
            out.append(Finding("error", "spawn-no-child", name,
                               "`@spawn` requires `child=<flow.md>` naming the sub-flow to run per item"))
        want = predicates.spawn_join_event(spawn.get("join") or "all_done")
        have = {predicates.event_name(condition) for _, condition in node.edges if predicates.is_event(condition)}
        if want not in have:
            out.append(Finding("error", "spawn-no-join-edge", name,
                               f"`@spawn` declares join={spawn.get('join') or 'all_done'!r} but the node "
                               f"has no `on event {want}` edge - it would suspend forever; add "
                               f"`-> <next>: on event {want}`"))
    return out


def _check_terminal_body(graph) -> List[Finding]:
    """A terminal node (no outgoing edges) with a non-trivial instruction body (prompt) is never
    executed by the engine (run ends on arrival at a terminal node). Short outcome labels
    (<= 200 chars) are permitted; longer worker prompts (> 200 chars) trigger a warning."""
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        if node_obj.terminal:
            body = node_obj.instruction.strip()
            if len(body) > 200:
                out.append(Finding("warning", "terminal-with-body", name,
                                   f"terminal node has a non-trivial instruction body ({len(body)} chars, "
                                   f"threshold > 200 chars); terminal nodes are never executed by the engine"))
    return out


def _check_spiral_profile(graph) -> List[Finding]:
    """The spiral packing profile's authoring rules (fires ONLY when the flow declares
    ``packing: spiral`` in its frontmatter). The layout derivation (prismpath/telemetry/spiral.py
    ``_route_order``) REVERSES edge-declaration order so the baseline lands at the dense center and
    severity radiates outward; that only means what it says if the flow honors two conventions,
    promoted here to checked rules for every materialization (derived and baked alike):

      * severity order IS edge-declaration order (most severe first) - definitional under this
        profile; stated in the finding text so authors know what they are signing;
      * the baseline catch-all is the LAST deterministic edge of every packed node - otherwise the
        spiral's center is not the baseline and progressive transmission silently loses its meaning
        (band membership still routes correctly; the CENTER-OUTWARD semantics are what degrade).

    The two structural rules are ERRORS: the profile's gate rule is that a convention-violating
    flow must fail `validate` and be refused at bake/admission in every materialization. The
    filters mirror the derivation's own (`is_deterministic` + always-true detection) so the lint
    and `_route_order` cannot disagree. Field-partition coverage is enforced at pack admission
    where the partition builder lives - the core cannot import the telemetry adapter."""
    if graph.meta.get("packing", "").strip().lower() != "spiral":
        return []
    out: List[Finding] = []
    for name, node_obj in graph.nodes.items():
        det = [(edge_node, condition) for edge_node, condition in node_obj.edges if predicates.is_deterministic(condition)]
        if not det:
            continue                                     # terminal or host-tier node: nothing packed
        baselines = [index for index, (_target, condition) in enumerate(det) if _is_always_true(condition)]
        if not baselines:
            out.append(Finding("error", "spiral-no-baseline", name,
                               "packing: spiral requires a baseline catch-all as this node's last "
                               "deterministic edge - without one the spiral's dense center is the "
                               "last specific branch, not the baseline, and unrouted cells fall "
                               "outermost (severity order is edge order under this profile)"))
        elif baselines[-1] != len(det) - 1:
            out.append(Finding("error", "spiral-baseline-not-last", name,
                               f"packing: spiral requires the baseline catch-all LAST; edge "
                               f"{baselines[-1] + 1} of {len(det)} is a catch-all with specific "
                               f"branches after it - the layout reverses edge order, so a non-final "
                               f"baseline puts a specific branch at the dense center"))
        if len(baselines) > 1:
            out.append(Finding("warning", "spiral-multi-baseline", name,
                               "multiple catch-all edges: the earlier one shadows the later, and "
                               "only the FINAL deterministic edge is the spiral's center band"))
    return out


_REFRESH_KEYS = ("refresh_keyframe_ms", "refresh_stale_ms")


def _check_refresh_profile(graph) -> List[Finding]:
    """The refresh profile's declaration rules (PROTOCOL.md section 2.7; fires ONLY when a
    ``refresh_*`` key is present in the frontmatter). The profile bounds staleness under loss for
    send-on-delta and resident-state streams: the sender keyframes at least every
    ``refresh_keyframe_ms`` and a consumer treats state older than ``refresh_stale_ms`` as stale,
    acting on the policy's signed fail-safe instead. The declaration is only meaningful when both
    parameters exist and the stale bound can actually be reached on a healthy link:

      * both keys required (a cadence without a stale bound, or a bound without a cadence,
        promises nothing a consumer can act on) - ERROR;
      * positive integer milliseconds - ERROR;
      * ``stale >= keyframe`` - otherwise a lossless link trips stale between keyframes - ERROR;
      * ``stale >= 2 * keyframe`` SHOULD hold, so a single lost keyframe does not park the
        consumer on the fail-safe - WARNING when violated."""
    present = [key_name for key_name in _REFRESH_KEYS if key_name in graph.meta]
    if not present:
        return []
    out: List[Finding] = []
    missing = [key_name for key_name in _REFRESH_KEYS if key_name not in graph.meta]
    if missing:
        out.append(Finding("error", "refresh-missing-param", None,
                           f"refresh profile declared but {missing[0]} is missing - both "
                           f"refresh_keyframe_ms and refresh_stale_ms are required"))
        return out
    vals = {}
    for key_name in _REFRESH_KEYS:
        raw = graph.meta[key_name].strip()
        if not raw.isdigit() or int(raw) <= 0:
            out.append(Finding("error", "refresh-bad-param", None,
                               f"{key_name} must be a positive integer (milliseconds); got {raw!r}"))
        else:
            vals[key_name] = int(raw)
    if len(vals) == len(_REFRESH_KEYS):
        kf, st = vals["refresh_keyframe_ms"], vals["refresh_stale_ms"]
        if st < kf:
            out.append(Finding("error", "refresh-stale-bound", None,
                               f"refresh_stale_ms ({st}) < refresh_keyframe_ms ({kf}): a lossless "
                               f"link would trip stale between keyframes - the bound is "
                               f"unsatisfiable by a conforming sender"))
        elif st < 2 * kf:
            out.append(Finding("warning", "refresh-stale-tight", None,
                               f"refresh_stale_ms ({st}) < 2 * refresh_keyframe_ms ({kf}): a "
                               f"single lost keyframe parks the consumer on the fail-safe; "
                               f"intended only for links where that aggressiveness is the point"))
    return out


_MIGRATION_STRATEGIES = ("by-name", "reset-to")


def _check_stateful_migration(graph) -> List[Finding]:
    """Statefulness is an OPT-IN signed profile, exactly like ``packing: spiral`` - not the default. A
    policy declares ``stateful: true`` to take the resident-FSM LAYER over the stateless, self-healing
    base; the evaluator is identical either way (one option, one conformance oracle), only state
    management differs, so the mode must never change the decision. A stateful pack must be complete -
    it declares a signed hot-swap migration strategy (``migration: by-name``/``reset-to``, alongside a
    ``safe:`` fail-safe), because a resident node index carried across a reset or a reindexing swap
    would otherwise reinterpret the posture. The default (no ``stateful:``) is the self-healing base and
    needs neither; declaring resident-state fields there is a mode mismatch, flagged so the choice stays
    explicit - declared, not negotiated."""
    stateful = str(graph.meta.get("stateful", "")).strip().lower() in ("true", "1", "yes")
    mig = str(graph.meta.get("migration", "")).strip().split("=", 1)[0].strip().lower()
    has_resident = bool(str(graph.meta.get("safe", "")).strip()) or bool(mig)
    if stateful:
        if mig not in _MIGRATION_STRATEGIES:
            return [Finding("error", "stateful-migration-undeclared", None,
                            "a `stateful: true` policy must declare `migration: by-name` or "
                            "`migration: reset-to` - a resident node index carried across a signed "
                            "hot-swap reinterprets the posture; declare how state migrates or resets")]
    elif has_resident:
        return [Finding("warning", "stateless-with-resident-fields", None,
                        "this policy is stateless (no `stateful: true`) but declares resident-state "
                        "fields (`safe:`/`migration:`); they are inert on the self-healing base - remove "
                        "them, or declare `stateful: true` to opt into the resident-FSM layer")]
    return []


def analyze(graph) -> List[Finding]:
    """Run every decidable, IN-GRAPH check and return all findings (errors first, then warnings).
    Cross-flow-boundary composition checks (which read child flow FILES) are in `analyze_composition`,
    which the CLI runs additionally when it has the flow's path."""
    findings: List[Finding] = []
    findings += _check_structure(graph)
    findings += _check_reachability(graph)
    findings += _check_stuck(graph)
    findings += _check_shadowing(graph)
    findings += _check_event_shadowing(graph)
    findings += _check_error_shadowing(graph)
    findings += _check_provenance(graph)
    findings += _check_emits_types(graph)
    findings += _check_field_only(graph)
    findings += _check_spawn(graph)
    findings += _check_spiral_profile(graph)
    findings += _check_refresh_profile(graph)
    findings += _check_stateful_migration(graph)
    findings += _check_cycles(graph)
    findings += _check_dead_and_dup(graph)
    findings += _check_terminal_body(graph)
    findings.sort(key=lambda finding: (finding.severity != "error", finding.code, finding.node or ""))
    return findings


def _has_reachable_terminal(graph) -> bool:
    reach = reachable(graph)
    return any(graph.nodes[node_name].terminal for node_name in reach if node_name in graph.nodes)


def _child_emitted_fields(graph) -> set:
    """The fields a child flow DECLARES it emits (union of every node's `@emits(...)`). Empty if the
    child never declares - in which case the `@expect` cross-check stays silent (no false positives)."""
    out: set = set()
    for node_obj in graph.nodes.values():
        emits = node_obj.annotations.get("emits")
        if emits:
            out |= set(emits.keys())
    return out


def _child_emitted_types(graph) -> Dict[str, str]:
    """Returns a dict of {field_name: type_family} declared in the child flow's nodes."""
    out = {}
    for node_obj in graph.nodes.values():
        emits = node_obj.annotations.get("emits") or {}
        for field_name, token in emits.items():
            if token:
                family = _EMIT_TYPE_FAMILY.get(str(token).strip().lower())
                if family:
                    out[field_name] = family
    return out


def analyze_composition(graph, flow_path, files=None) -> List[Finding]:
    """Cross-FLOW-BOUNDARY checks for `@spawn` nodes (roadmap item #4, hard part 2). Unlike the pure
    `analyze()`, these do I/O - they resolve the child flow path (relative to `flow_path`'s dir), parse
    it, and reason across the two documents:
      * spawn-missing-child / spawn-child-unparseable - the referenced sub-flow must exist and parse;
      * spawn-child-no-terminal - the child must be able to REACH a terminal, else its runs never
        finish and the parent's join event never fires (a cross-file deadlock);
      * spawn-expect-unmet (warning) - a parent `@expect(fields)` must be covered by the child's
        `@emits` declarations, so the composition contract is checkable across the boundary.
    Composition is the stress test of the data-not-code thesis: the whole call tree is inspectable
    statically, no run required."""
    if files is None:
        raise TypeError("analyze_composition requires a file reader; call prismpath.flow_files or pass files=")
    out: List[Finding] = []
    base = files.abspath(flow_path)
    for name, node_obj in graph.nodes.items():
        spawn = node_obj.annotations.get("spawn")
        if spawn is None or not spawn.get("child"):
            continue
        child = spawn["child"]
        cpath = files.child_path(base, child)
        if not files.exists(cpath):
            out.append(Finding("error", "spawn-missing-child", name,
                               f"`@spawn(child={child!r})` does not resolve to a file ({cpath})"))
            continue
        try:
            child_graph = files.parse(cpath)
        except Exception as exc:                        # noqa: BLE001
            out.append(Finding("error", "spawn-child-unparseable", name,
                               f"child flow {child!r} failed to parse: {exc}"))
            continue
        if not _has_reachable_terminal(child_graph):
            out.append(Finding("error", "spawn-child-no-terminal", name,
                               f"child flow {child!r} has no reachable terminal node - its runs never "
                               f"finish, so the join event never fires"))
        expect = node_obj.annotations.get("expect")
        emitted = _child_emitted_fields(child_graph)
        if expect and emitted:                        # only check when the child declares its outputs
            missing = [field_name for field_name in expect if field_name not in emitted]
            if missing:
                out.append(Finding("warning", "spawn-expect-unmet", name,
                                   f"`@expect{tuple(expect)}` but child {child!r} never `@emits` "
                                   f"{missing} - the composition contract is unmet (fix the field name "
                                   f"or declare it in the child)"))
            
            # Cross-check types (Task 3)
            child_types = _child_emitted_types(child_graph)
            for field_name, token in expect.items():
                if token and field_name in child_types:
                    want = _EMIT_TYPE_FAMILY.get(str(token).strip().lower())
                    have = child_types[field_name]
                    if want and have and want != have:
                        out.append(Finding("warning", "spawn-expect-type-mismatch", name,
                                           f"`@expect({field_name}={token})` expects {want}, but child {child!r} "
                                           f"declares {field_name!r} as {have} via `@emits` - the parent and child "
                                           f"types disagree"))
    return out


# --------------------------------------------------------------------------------------
# Portability (roadmap item #5): the ML-free subset. A flow is PORTABLE iff every edge on
# every REACHABLE node is decidable without a model - a `when` predicate, an error edge, or
# an event edge. Semantic (natural-language) edges need the embedder/LLM tier, so they are
# exactly the portability violations. A portable flow runs on the reference port
# (portable/prismpath.mjs - browser/edge/appliance) with routing identical to this engine.
# --------------------------------------------------------------------------------------

def portability(graph) -> List[Finding]:
    """Findings for every semantic edge on a reachable node (`not-portable-edge`, severity
    "warning" - a semantic edge is perfectly legal in the full engine; it only excludes the
    flow from the ML-free subset). Empty list == the flow is portable."""
    out: List[Finding] = []
    reach = reachable(graph)
    for name in sorted(reach):
        node_obj = graph.nodes.get(name)
        if node_obj is None:
            continue
        for edge_node, condition in node_obj.edges:
            if predicates.is_semantic(condition):
                out.append(Finding("warning", "not-portable-edge", name,
                                   f"semantic edge -> {edge_node!r} ({condition!r}) needs the embedding/LLM tier; "
                                   f"rewrite as a `when <field …>` predicate (see @emits/@field_only) "
                                   f"to keep the flow in the ML-free portable subset"))
    return out


def portability_tree(graph, flow_path, _seen=None, files=None) -> List[Finding]:
    """`portability` across the WHOLE composition tree: this flow plus, recursively, every
    `@spawn` child (a portable parent spawning a non-portable child is not portable). Missing/
    unparseable children are already errors in `analyze_composition`, so here they're skipped;
    cyclic compositions are visited once (guarded), not looped."""
    if files is None:
        raise TypeError("portability_tree requires a file reader; call prismpath.flow_files or pass files=")
    _seen = _seen or set()
    ap = files.abspath(flow_path)
    if ap in _seen:
        return []
    _seen = _seen | {ap}
    out = list(portability(graph))
    base = ap
    for name, node_obj in graph.nodes.items():
        spawn = node_obj.annotations.get("spawn")
        if spawn is None or not spawn.get("child"):
            continue
        child = spawn["child"]
        cpath = files.child_path(base, child)
        try:
            child_graph = files.parse(cpath)
        except Exception:                             # noqa: BLE001 - analyze_composition owns this error
            continue
        for finding in portability_tree(child_graph, cpath, _seen, files):
            out.append(Finding(finding.severity, finding.code, f"{child}:{finding.node}" if finding.node else child, finding.message))
    return out


def portability_tier(graph, flow_path, files=None) -> dict:
    """Stratify portability into the three deployment TIERS (a lint-computable flow property):

      * **P0** - every reachable edge is decidable (when/error/event). Zero ML: runs on the
        reference port (portable/prismpath.mjs) anywhere JavaScript runs.
      * **P1** - reachable semantic edges exist, but EVERY one of them is pinned in the flow's
        routing lockfile: the condition side is committed vectors, so routing needs only an
        OUTCOME-side embedder at runtime (an ONNX-able, ~35MB dependency) - portable to any
        appliance/edge host that can run a small encoder. Escalation stays optional.
      * **P2** - reachable semantic edges not fully covered by a lock: needs the full stack
        (live condition embedding and/or LLM escalation).

    Returns {tier, semantic_edges: [(node, target, condition)], unlocked: [condition, ...],
    lock: path|None, lock_error: reason|None, level_m: bool}. `lock_error` is set when a lockfile
    exists but could not be read: the tier degrades to P2 either way, and this says which of the two
    reasons it was. `level_m` marks the compile-to-hardware subset (SPEC §7):
    a P0 flow whose deterministic edges are all in the match-action fragment (§4.3). Decidable
    from the document + its sidecar lock - no model, no execution."""
    if files is None:
        raise TypeError("portability_tier requires a file reader; call prismpath.flow_files or pass files=")
    reach = reachable(graph)
    semantic = []
    for name in sorted(reach):
        node_obj = graph.nodes.get(name)
        if node_obj is None:
            continue
        for edge_node, condition in node_obj.edges:
            if predicates.is_semantic(condition):
                semantic.append((name, edge_node, condition))
    lm_all, _lm_bad = level_m.flow_level_m(graph)
    if not semantic:
        return {"tier": "P0", "semantic_edges": [], "unlocked": [], "lock": None,
                "lock_error": None, "level_m": lm_all}
    # the reader answers with the conditions the lockfile pins, the lock's path when it read, and the reason when a
    # lock is present and broken: the tier degrades to P2 either way, but that is not the same answer as no lock at
    # all, so the reason travels with the verdict for the operator
    locked_conds, lock_found, lock_error = files.lock_conditions(flow_path)
    unlocked = sorted({condition for _, _, condition in semantic if condition not in locked_conds})
    tier = "P1" if lock_found and not unlocked else "P2"
    return {"tier": tier, "semantic_edges": semantic, "unlocked": unlocked, "lock": lock_found,
            "lock_error": lock_error,
            "level_m": False}       # Level M is a within-P0 stratum (SPEC §7)


def portability_tier_tree(graph, flow_path, _seen=None, files=None) -> dict:
    """The tier of a WHOLE composition tree: the max (worst) tier across this flow and,
    recursively, every `@spawn` child - a P0 parent spawning a P2 child deploys as P2. Returns
    {tier, flows: {path_or_ref: per-flow tier dict}}. Cycle-guarded like portability_tree."""
    if files is None:
        raise TypeError("portability_tier_tree requires a file reader; call prismpath.flow_files or pass files=")
    order = {"P0": 0, "P1": 1, "P2": 2}
    _seen = _seen or set()
    ap = files.abspath(flow_path)
    if ap in _seen:
        return {"tier": "P0", "flows": {}}
    _seen = _seen | {ap}
    mine = portability_tier(graph, flow_path, files)
    flows = {files.text(flow_path): mine}
    worst = mine["tier"]
    for name, node_obj in graph.nodes.items():
        spawn = node_obj.annotations.get("spawn")
        if spawn is None or not spawn.get("child"):
            continue
        child = spawn["child"]
        cpath = files.child_path(ap, child)
        try:
            child_graph = files.parse(cpath)
        except Exception:                             # noqa: BLE001 - analyze_composition owns this error
            continue
        sub = portability_tier_tree(child_graph, cpath, _seen, files)
        flows.update(sub["flows"])
        if order[sub["tier"]] > order[worst]:
            worst = sub["tier"]
    return {"tier": worst, "flows": flows}


def errors(graph) -> list:
    """The error severity findings as strings, the list `Graph.validate()` used to return before the
    parser stopped importing the analyzer: `node 'x': message` or the bare message."""
    return [f"node '{finding.node}': {finding.message}" if finding.node else finding.message
            for finding in analyze(graph) if finding.severity == "error"]


# --------------------------------------------------------------------------------------
# Authoring slips the parser accepts silently (`validate` only). A front matter key no reader knows is kept
# in `graph.meta` and changes nothing, and a line that starts with `->` but is not an edge is prose. Both
# are usually a typo (`strat: x`, `-> fix when ...` with no colon), so validate warns. They are kept out of
# `analyze` because its findings are the cross language conformance surface.
# --------------------------------------------------------------------------------------

# The front matter keys a reader of a flow acts on: the parser (`name`, `start`, `field.<name>`), the
# profiles checked above (`packing`, `refresh_*`, `stateful`, `safe`, `migration`), and two labels that
# shipped flows carry for the reader (`description`, `version`).
KNOWN_FRONT_KEYS = ("name", "start", "description", "version", "packing", "stateful", "safe", "migration",
                    "refresh_keyframe_ms", "refresh_stale_ms")
_ARROW_PROSE = re.compile(r"^\s*-?\s*->")


def analyze_authoring(graph) -> List[Finding]:
    """Warnings for a front matter key no reader acts on and for prose that starts like an edge."""
    import difflib
    out: List[Finding] = []
    for key in graph.meta:
        if key in KNOWN_FRONT_KEYS or key.startswith("field."):
            continue
        near = difflib.get_close_matches(key, KNOWN_FRONT_KEYS, n=1, cutoff=0.7)
        hint = f" Did you mean `{near[0]}`?" if near else ""
        out.append(Finding("warning", "unknown-front-matter-key", None,
                           f"`{key}` is not a front matter key PrismPath reads, so it changes nothing.{hint}"))
    for node_name, node in graph.nodes.items():
        for line in node.instruction.splitlines():
            if _ARROW_PROSE.match(line):
                out.append(Finding("warning", "arrow-in-prose", node_name,
                                   f"`{line.strip()}` starts like an edge but is not one, so it is prose. An edge "
                                   f"is `-> target: condition` with a colon after the target."))
    return out

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_parse = parse
_reachable = reachable
