# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The shapes of the journal line extras that carry a record of their own (`run_store.Extras`): the Context Cloud second
engine disagreements, the zone information point's unknown reasons, the zone contract states, the zone hold and the
gateway's broker record. Each `_valid_*` function says whether a value read from a journal line has the shape its
writer gives it, so a line with any other shape is not a journal line."""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

_HEX64 = re.compile(r"[0-9a-f]{64}")

_DISAGREEMENT_EDGE_KEYS = {"caller", "call", "file", "line", "col", "target"}


def valid_engine_disagreements(items: Any) -> bool:
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or set(item) != {"engine", "edges"}:
            return False
        if not isinstance(item["engine"], str) or not item["engine"]:
            return False
        edges = item["edges"]
        if not isinstance(edges, list):
            return False
        for edge in edges:
            if not isinstance(edge, dict) or set(edge) != _DISAGREEMENT_EDGE_KEYS:
                return False
            if any(not isinstance(edge[k], str) for k in ("caller", "call", "file", "target")):
                return False
            if any(isinstance(edge[k], bool) or not isinstance(edge[k], int) or edge[k] < 0 for k in ("line", "col")):
                return False
    return True


ZONE_CONTRACT_STATES = ("holds", "broken", "unchecked", "unbound", "unknown")


_BROKER_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_BROKER_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]{1,64}")
BROKER_CHECKS = ("ok", "none", "malformed", "unknown-key", "revoked", "expired", "stale", "bad-signature", "replay")
BROKER_REFUSALS = ("policy", "not-bound", "store-unreadable", "secret-absent")


def broker_record(agent: str, check: str, route_class: str, bound, attached: bool, refused: Optional[str],
                  key: Optional[str] = None, attestation: Optional[str] = None) -> Dict[str, Any]:
    """The `broker` extra of a gateway request under a policy that reads `agent`: the agent and why its signature
    read so, the enrolled key's id and attestation, the route class, each (role, secret, header) the agent's roles
    bind there, by name, whether the secrets were attached and, when the request went without them, why. Never a
    secret's value."""
    out: Dict[str, Any] = {"agent": agent, "attached": bool(attached), "bound": [dict(one) for one in bound],
                           "check": check, "route_class": route_class}
    if refused is not None:
        out["refused"] = refused
    if key is not None:
        out["key"] = key
    if attestation is not None:
        out["attestation"] = attestation
    return out


def valid_broker(item: Any) -> bool:
    if not isinstance(item, dict) or not {"agent", "attached", "bound", "check", "route_class"} <= set(item) \
            <= {"agent", "attached", "bound", "check", "route_class", "refused", "key", "attestation"}:
        return False
    if not isinstance(item["agent"], str) or not _BROKER_NAME.fullmatch(item["agent"]):
        return False
    if item["check"] not in BROKER_CHECKS or not isinstance(item["attached"], bool):
        return False
    if not isinstance(item["route_class"], str) or not _BROKER_NAME.fullmatch(item["route_class"]):
        return False
    bound = item["bound"]
    if not isinstance(bound, list) or not all(
            isinstance(one, dict) and set(one) == {"header", "role", "secret"}
            and isinstance(one["role"], str) and _BROKER_NAME.fullmatch(one["role"])
            and isinstance(one["secret"], str) and _BROKER_NAME.fullmatch(one["secret"])
            and isinstance(one["header"], str) and _BROKER_HEADER.fullmatch(one["header"]) for one in bound):
        return False
    if "refused" in item and item["refused"] not in BROKER_REFUSALS:
        return False
    if item["attached"] and ("refused" in item or not bound):
        return False
    if "key" in item and not (isinstance(item["key"], str) and _HEX64.fullmatch(item["key"])):
        return False
    return "attestation" not in item or item["attestation"] == "none"


def valid_zone_contracts(items: Any) -> bool:
    """`zone_contracts`: a non empty list of `{"statement", "state", "used", "breaks", "what"}`, each statement a name,
    its state one of `ZONE_CONTRACT_STATES`, `used` and `breaks` booleans and `what` a text or null."""
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or set(item) != {"statement", "state", "used", "breaks", "what"}:
            return False
        if not isinstance(item["statement"], str) or not item["statement"] or \
                item["state"] not in ZONE_CONTRACT_STATES:
            return False
        if not isinstance(item["used"], bool) or not isinstance(item["breaks"], bool):
            return False
        if item["what"] is not None and not isinstance(item["what"], str):
            return False
    return True


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def valid_zone_hold(item: Any) -> bool:
    """`zone_hold`: `{"state": "held", "protected", "lagging", "held", "linked"}` with three counts and a sorted list
    of paths, or `{"state": "unknown", "why"}` with a text."""
    if not isinstance(item, dict):
        return False
    if item.get("state") == "unknown":
        return set(item) == {"state", "why"} and isinstance(item["why"], str) and 0 < len(item["why"]) <= 300
    if item.get("state") != "held" or set(item) != {"state", "protected", "lagging", "held", "linked"}:
        return False
    linked = item["linked"]
    return (_count(item["protected"]) and _count(item["lagging"]) and _count(item["held"]) and isinstance(linked, list)
            and len(linked) <= 16
            and all(isinstance(path, str) and path for path in linked) and linked == sorted(linked))


def valid_zone_unknown(items: Any) -> bool:
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or set(item) != {"reason", "name", "direction"}:
            return False
        if not isinstance(item["reason"], str) or not item["reason"]:
            return False
        if item["name"] is not None and not isinstance(item["name"], str):
            return False
        if item["direction"] not in (None, "forward", "reverse", "added"):
            return False
    return True
