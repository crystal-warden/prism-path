# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Python's answers to the HTTP request and session cases of the reading corpus, in the shape the Rust batch answers.

Both the corpus generator (gen_reading_corpus.py) and the test that replays the corpus read them here, so the Python side
of those cases is written once. They call only the reading modules, not the differential harness."""
from __future__ import annotations

from typing import Any, Dict

from prismpath.kernel import canon2
from prismpath.reading import http_request, session_state


def http_result(value: Dict[str, Any]) -> Dict[str, Any]:
    """What the Rust batch answers for an HTTP request case: the reading and the declared body length."""
    try:
        routes = http_request.Routes.from_doc(value["routes"])
    except http_request.RouteError:
        return {"route_error": True}
    headers = value["headers"]
    reading, _record = http_request.read(value["method"], value["target"], headers, routes, value["body_length"], None,
                                         value.get("workload"), value.get("agent"))
    declared = http_request.declared_length(headers.get("content-length", ()), headers.get("transfer-encoding", ()))
    return {"reading": reading, "declared_length": declared}


def session_result(value: Dict[str, Any]) -> Dict[str, Any]:
    """What the Rust batch answers for one journal line folded into a session's counts."""
    receipt = {"decision": "refuse"} if value["refused"] else {"decision": "route", "target": "allow"}
    entry = {"receipt": receipt, "reading": canon2.dumps(value["reading"]).hex()}
    counts = session_state.step(value["counts"], entry)
    fields = session_state.fields(counts)
    return {"counts": counts, **fields}
