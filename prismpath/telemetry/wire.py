# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Facet wire (Facet/1, PROTOCOL.md §2): a reading <-> a self framing Fibonacci bitstream, through Figueroa quantization.

Field order is canonical (sorted field names), so encode and decode agree with **zero header**. Symbols
are 0-based cell indices; the Fibonacci codec is defined for positive integers, so each is sent as
``symbol + 1``. The composition is the whole point: quantize (decision-preserving) -> Fibonacci-code
(self-framing) -> decode -> reconstruct routes identically to the original reading.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from prismpath.kernel import causes, predicates
from prismpath.telemetry import quantizer
from prismpath.telemetry import zeckendorf as zeck


def field_order(parts: Dict[str, "q.FieldPartition"]) -> List[str]:
    return sorted(parts.keys())


def encode_reading(parts: Dict[str, "q.FieldPartition"], reading: Dict[str, Any]) -> str:
    """Reading -> bitstream, or `quantizer.InputRefused` naming the first field, in canonical order,
    that is missing or whose value acceptance refuses. Since October 2026 this and
    `encode_reading_checked` are one encoder: the permissive path no longer parsed, truncated or
    coerced anything, so the two could not be told apart, and a missing field is a refusal with the
    reason `missing` rather than a KeyError. A flow that defines its fields encodes a missing field as
    its absent cell when the definition allows absence."""
    order = field_order(parts)
    syms = quantizer.checked_quantize(parts, reading)
    return zeck.encode_stream([syms[field] + 1 for field in order])


def encode_reading_checked(parts: Dict[str, "q.FieldPartition"], reading: Dict[str, Any]) -> str:
    """`encode_reading`, kept under its earlier name for callers that chose the checked boundary."""
    return encode_reading(parts, reading)


class CodebookMismatch(ValueError):
    """A stream that does not decode under the policy it is bound to (invariant I3): its symbol count is not
    the policy's field count. The message is the decoder's own and `cause` is the registry code
    `wire:codebook-mismatch` (51, docs/design/spec-cause-codes.md)."""

    cause = causes.NAMES["wire:codebook-mismatch"]


def decode_reading(parts: Dict[str, "q.FieldPartition"], bits: str) -> Dict[str, Any]:
    """Bitstream -> a representative reading that routes identically to the original."""
    order = field_order(parts)
    wire = zeck.decode_stream(bits)
    if len(wire) != len(order):
        raise CodebookMismatch(f"symbol count {len(wire)} != decision fields {len(order)}")
    syms = {field: wire[field_index] - 1 for field_index, field in enumerate(order)}
    return quantizer.reconstruct(parts, syms)


# --------------------------------------------------------- reference routing (the deterministic tier)
def route_node(graph, node: str, reading: Dict[str, Any]) -> Optional[str]:
    """First-match deterministic routing from `node` over a reading  -  the engine's field-routing tier."""
    for target, cond in graph.nodes[node].edges:
        if predicates.is_deterministic(cond) and predicates.eval_condition(cond, reading):
            return target
    return None


def decision_nodes(graph) -> List[str]:
    """Nodes with at least one deterministic (field-routing) edge."""
    return [name for name, node in graph.nodes.items()
            if any(predicates.is_deterministic(cond) for _t, cond in node.edges)]

# The old private names stay importable. Patching one of them does not reach this module's own readers.
_order = field_order
