# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""annotate.py — blind human labeling of the routing benchmark for inter-annotator κ (gate zero).

Steps a human through each benchmark case with the AI label HIDDEN: it shows the node's instruction,
the worker's outcome, and the node's out-edges (numbered), and records which edge the annotator picks.
Output is benchmark-shaped (`{flow, node, outcome, label, stratum}`) so two annotators' files feed
`prismpath kappa` directly and the adjudicated gold is a drop-in `reproduce.py` dataset.

Resumable (skips cases already in the output file) and I/O-injectable (input_fn/print_fn) so the loop
is unit-testable without a TTY. See `prismpath.evals.kappa` for the agreement math.
"""
from __future__ import annotations

import json
import os
from typing import Callable, Iterator, List, Optional

from prismpath.kernel.parser import parse_file

_FLOWS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "flows")


class AnnotateError(ValueError):
    """A benchmark row the annotator cannot present; `main` prints it as one line."""


def _key(case: dict):
    return (case.get("flow", ""), case.get("node", ""), (case.get("outcome") or "").strip())


def blind_cases(benchmark_path: str, flows_dir: Optional[str] = None) -> Iterator[dict]:
    """Yield each labeled benchmark case with its LABEL STRIPPED and the node's out-edges resolved from
    the flow (target + condition), so an annotator sees only the decision, never the intended answer."""
    flows_dir = flows_dir or _FLOWS
    graphs = {}
    for line in open(benchmark_path, encoding="utf-8"):
        if not line.strip():
            continue
        case = json.loads(line)
        missing = [key for key in ("flow", "node", "outcome") if key not in case]
        if missing:
            raise AnnotateError(f"{benchmark_path}: a benchmark row has no {', '.join(repr(k) for k in missing)} "
                                f"(each row is {{flow, node, outcome, label, stratum}}): {line.strip()[:100]}")
        flow = case["flow"]
        if flow not in graphs:
            graphs[flow] = parse_file(os.path.join(flows_dir, f"{flow}.md"))
        if case["node"] not in graphs[flow].nodes:
            raise AnnotateError(f"{benchmark_path}: flow {flow!r} has no node {case['node']!r} "
                                f"(its nodes: {', '.join(graphs[flow].nodes)})")
        node = graphs[flow].nodes[case["node"]]
        yield {"flow": flow, "node": case["node"], "outcome": case["outcome"], "stratum": case.get("stratum"),
               "instruction": node.instruction, "edges": list(node.edges),
               "targets": [edge_target for edge_target, _ in node.edges]}


def _done_keys(out_path: str) -> set:
    if not os.path.exists(out_path):
        return set()
    return {_key(json.loads(raw_line)) for raw_line in open(out_path, encoding="utf-8")
            if raw_line.strip()}


def resolve(raw: str, targets: List[str]) -> Optional[str]:
    """Map a raw entry (edge number 1..N, or an exact target name) to a target, or None to skip."""
    raw = raw.strip()
    if raw.isdigit() and 1 <= int(raw) <= len(targets):
        return targets[int(raw) - 1]
    return raw if raw in targets else None


def present(case: dict) -> str:
    """The blind prompt for one case (used by the loop and testable on its own)."""
    lines = [f"[{case['flow']}/{case['node']}]  ({case.get('stratum', '?')})",
             f"  instruction: {case['instruction'][:200]}",
             f"  OUTCOME: {case['outcome']}",
             "  which edge should this route to?"]
    for edge_index, (edge_target, condition) in enumerate(case["edges"], 1):
        lines.append(f"    {edge_index}. -> {edge_target}: {condition}")
    return "\n".join(lines)


def annotate_loop(benchmark_path: str, out_path: str, flows_dir: Optional[str] = None,
                  input_fn: Callable[[str], str] = input, print_fn: Callable[[str], None] = print,
                  limit: Optional[int] = None) -> int:
    """Interactive blind-annotation loop. Appends one benchmark-shaped record per pick; blank input
    skips a case, 'q' saves and quits. Returns the number of cases labeled this session."""
    cases = list(blind_cases(benchmark_path, flows_dir))
    done = _done_keys(out_path)
    todo = [case for case in cases if _key(case) not in done]
    if limit is not None:
        todo = todo[:limit]
    print_fn(f"{len(done)} already labeled, {len(todo)} to go ({len(cases)} total). "
             f"Enter the edge number (or name); blank = skip, q = save & quit.")
    labeled_count = 0
    with open(out_path, "a", encoding="utf-8") as handle:
        for case in todo:
            print_fn("\n" + present(case))
            try:
                raw = input_fn("pick> ")
            except EOFError:                      # input ended (a closed pipe): save what is labeled and stop
                break
            if raw.strip().lower() in ("q", "quit"):
                break
            pick = resolve(raw, case["targets"])
            if pick is None:
                print_fn("  (skipped)")
                continue
            handle.write(json.dumps({"flow": case["flow"], "node": case["node"],
                                     "outcome": case["outcome"],
                                "label": pick, "stratum": case.get("stratum")}) + "\n")
            handle.flush()
            labeled_count += 1
    print_fn(f"\nlabeled {labeled_count} case(s) this session -> {out_path}")
    return labeled_count

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_resolve = resolve
