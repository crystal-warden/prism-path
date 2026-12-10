# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Parse a workflow markdown file into a graph.

Format (human-authored, git-diffable):

    ---
    name: bugfix
    start: triage
    ---

    ## triage
    Understand the bug report and decide what to do next.
    -> implement: the bug is reproduced and the root cause is clear
    -> gather_info: it cannot be reproduced or more information is needed
    -> close: it is a duplicate or invalid

    ## done
    Summarize and finish.

Each `## heading` is a node; the prose under it is the node's instruction. Lines of the form
`-> node: condition` are outgoing edges (natural-language conditions). A node with no edges
is terminal.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

EDGE_RE = re.compile(r"^\s*-?\s*->\s*([A-Za-z0-9_\-]+)\s*:\s*(.+?)\s*$")
HEAD_RE = re.compile(r"^\s*##\s+(.+?)\s*$")
# Node annotation, e.g. `@checkpoint(unit=alert.id, proof=verdict, gate=staged_ok)` — an extension
# slot on a node (the control plane reads it; the kernel just parses it). Keeps the heading clean.
ANNO_RE = re.compile(r"^\s*@(\w+)\s*\((.*)\)\s*$")
# A rule of a rules source (prismpath/kernel/policy_source.py): `-> refuse <cause name>: ...` or `-> escalate
# <cause name>: ...`. The space after the decision means EDGE_RE never reads it, so without this check a rules
# source would parse as a flow whose refusals are prose. The parser refuses the file instead.
RULES_LINE_RE = re.compile(r"^\s*-?\s*->\s*(refuse|escalate)\s+\S+?:(\s|$)")
RULES_SUFFIX = ".rules.md"

# Input bounds. A flow is human-authored routing config, not a data payload: real ones are a handful
# of nodes and a few KiB. These caps keep an untrusted or accidental oversized document from
# exhausting memory or driving the polynomial static analysis (and the SCC recursion, whose limit
# scales with node count) off a cliff. All override via env, mirroring the Mission Control caps.
MAX_FLOW_BYTES = int(os.environ.get("PRISMPATH_MAX_FLOW_BYTES", str(2 * 1024 * 1024)))  # 2 MiB
MAX_NODES = int(os.environ.get("PRISMPATH_MAX_NODES", "5000"))
MAX_EDGES = int(os.environ.get("PRISMPATH_MAX_EDGES", "20000"))


class ParseError(ValueError):
    """A flow document could not be parsed within its input bounds. Subclasses ValueError so callers
    that already funnel bad input to a client error (e.g. Mission Control's 400 envelope) route it
    without special-casing."""


class FlowInputError(ValueError):
    """A request about a flow that the flow cannot answer, such as a node name it does not have. The message is the
    one line the person at the terminal can act on; `prismpath.cli` prints it and exits 2, so the kernel does not
    import the CLI to say so."""


class RulesSourceError(ParseError):
    """The document is a rules source, not a flow. Its rules are compiled by `prismpath policy compile`, and
    reading them as flow edges would drop every refusal and escalation."""


def _rules_source(line_number: int) -> RulesSourceError:
    return RulesSourceError(
        f"line {line_number} is a rule of a rules source, not a flow edge. A rules source is compiled with "
        f"`prismpath policy compile` and read back with `prismpath policy render`")


def _parse_anno_args(argstr: str) -> dict:
    """`key=value` pairs (e.g. @checkpoint(unit=alert.id)) AND bare tokens mapped to None (e.g.
    @emits(recommended_action, rule_level)). Backward-compatible: existing key=value annotations are
    unchanged."""
    args = {}
    for part in argstr.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            key = key.strip()
            if key:                       # ignore a malformed `=value` with no key
                args[key] = val.strip()
        else:
            args[part] = None
    return args


@dataclass
class Node:
    name: str
    instruction: str = ""
    edges: List[Tuple[str, str]] = field(default_factory=list)  # (the node the edge leads to, condition)
    annotations: Dict[str, dict] = field(default_factory=dict)  # {name: {arg: value}}

    @property
    def terminal(self) -> bool:
        return len(self.edges) == 0


@dataclass
class Graph:
    name: str
    start: str
    nodes: Dict[str, Node]
    meta: Dict[str, str] = field(default_factory=dict)  # frontmatter beyond name/start (e.g. packing)
    # the field definitions from `field.<name>` front matter lines (SPEC section 4.5), keyed by name;
    # empty for a flow that defines none
    fields: Dict[str, object] = field(default_factory=dict)



def parse(text: str) -> Graph:
    # Bound before doing any work. len(text) is a character count — a tight lower proxy for bytes
    # (>= 1 byte/char) and the figure that actually governs the in-memory string and the line scan.
    if len(text) > MAX_FLOW_BYTES:
        raise ParseError(f"flow document exceeds PRISMPATH_MAX_FLOW_BYTES ({MAX_FLOW_BYTES} bytes)")
    meta = {}
    body = text
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text, re.DOTALL)
    if match:
        for line in match.group(1).splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                meta[key.strip()] = val.strip()
        body = match.group(2)

    nodes: Dict[str, Node] = {}
    cur: Node | None = None
    instr_lines: List[str] = []
    edge_count = 0

    def flush():
        if cur is not None:
            cur.instruction = "\n".join(instr_lines).strip()

    body_offset = text[:len(text) - len(body)].count("\n")
    for line_number, line in enumerate(body.splitlines(), start=body_offset + 1):
        if RULES_LINE_RE.match(line):
            raise _rules_source(line_number)
        head_match = HEAD_RE.match(line)
        if head_match:
            flush()
            name = head_match.group(1).strip().lower().replace(" ", "_")
            # Count distinct node names — a new heading that reuses a name isn't a new node.
            if name not in nodes and len(nodes) >= MAX_NODES:
                raise ParseError(f"flow document exceeds PRISMPATH_MAX_NODES ({MAX_NODES} nodes)")
            cur = Node(name=name)
            nodes[name] = cur
            instr_lines = []
            continue
        if cur is None:
            continue
        edge_match = EDGE_RE.match(line)
        anno_match = ANNO_RE.match(line)
        if edge_match:
            edge_count += 1
            if edge_count > MAX_EDGES:
                raise ParseError(f"flow document exceeds PRISMPATH_MAX_EDGES ({MAX_EDGES} edges)")
            cur.edges.append((edge_match.group(1).strip(), edge_match.group(2).strip()))
        elif anno_match:
            # merge repeated annotations of the same name (e.g. @emits split across two lines) rather
            # than overwriting, so a later declaration doesn't silently drop the earlier fields.
            cur.annotations.setdefault(anno_match.group(1).strip(), {}).update(_parse_anno_args(anno_match.group(2)))
        else:
            instr_lines.append(line)
    flush()

    start = meta.get("start") or (next(iter(nodes)) if nodes else "")
    parsed_graph = Graph(name=meta.get("name", "flow"), start=start, nodes=nodes, meta=meta)
    # Field definitions are applied here, at parse, so every consumer of a graph sees decimal thresholds
    # on fixed fields already lowered to canonical integers, and a flow that breaks its definitions is
    # refused before anything can run, compile or encode it. Imported here because the module reads
    # the predicate layer, which itself imports this parser.
    from prismpath.kernel import field_definitions
    field_definitions.apply_definitions(parsed_graph)
    return parsed_graph


def parse_file(path: str) -> Graph:
    # Gate on the on-disk size before reading the file into memory — a huge file never gets slurped.
    sz = os.path.getsize(path)
    if sz > MAX_FLOW_BYTES:
        raise ParseError(
            f"flow file {os.path.basename(path)!r} is {sz} bytes, exceeds "
            f"PRISMPATH_MAX_FLOW_BYTES ({MAX_FLOW_BYTES})")
    if os.path.basename(path).endswith(RULES_SUFFIX):
        raise RulesSourceError(
            f"{os.path.basename(path)} is a rules source, not a flow. A rules source is compiled with "
            f"`prismpath policy compile` and read back with `prismpath policy render`")
    with open(path, encoding="utf-8") as file_handle:
        return parse(file_handle.read())


def reachable(graph) -> set:
    """Node names reachable from the start node by any edge (graph traversal only, no predicate
    evaluation). Shared by the analyzer, the Level M classifier, and the model checker."""
    seen, stack = set(), [graph.start]
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in graph.nodes:
            continue
        seen.add(cur)
        for edge_node, _cond in graph.nodes[cur].edges:
            stack.append(edge_node)
    return seen
