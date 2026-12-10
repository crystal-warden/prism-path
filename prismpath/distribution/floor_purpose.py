# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The signed purpose of each deciding floor rule, and the notice and local warning a rule that is unable to answer
gives. A purpose is `safe` or `recover`, and a rule with none is a floor that is too broad."""
from __future__ import annotations

import logging
from typing import Any, Dict, Mapping, Optional

from prismpath.distribution import kinds
from prismpath.distribution.floor_narrow import floor_rules
from prismpath.distribution.floor_vocabulary import BROAD, PURPOSES, UNABLE
from prismpath.distribution.kinds import Refused

_FLOOR_LOGGER = logging.getLogger("prismpath.distribution.floor")


def default_purposes(kind: str, bodies: Mapping[str, bytes], word: str = "safe") -> Dict[str, str]:
    """Map every deciding rule across the floor bodies to one purpose word."""
    if word not in PURPOSES:
        raise Refused(kinds.BAD_FORMAT, "a floor rule purpose must be safe or recover")
    mapping: Dict[str, str] = {}
    for named, body in sorted(bodies.items()):
        if named == kinds.NONE:
            continue
        for rule_key in floor_rules(kind, named, body):
            mapping[rule_key] = word
    return mapping


def purpose_problem(kind: str, named: str, body: bytes, meta: Mapping[str, Any]) -> Optional[str]:
    """Refuse an action floor artifact whose deciding rule has no signed purpose of safe or recover."""
    rules = floor_rules(kind, named, body)
    if not rules:
        return None
    purposes = meta.get("purpose")
    if not isinstance(purposes, dict):
        return BROAD
    for rule_key in rules:
        if purposes.get(rule_key) not in PURPOSES:
            return BROAD
    return None


def rule_purpose(meta: Mapping[str, Any], rule: Optional[str]) -> Optional[str]:
    """Signed purpose word for one floor rule, or None when absent."""
    if rule is None:
        return None
    purposes = meta.get("purpose")
    if not isinstance(purposes, dict):
        return None
    word = purposes.get(rule)
    return word if word in PURPOSES else None


def requester_notice(reason: str, purpose: Optional[str]) -> Dict[str, Any]:
    """Requester-visible summary of an unable floor rule, naming only the reason and the rule purpose."""
    notice: Dict[str, Any] = {"cause": UNABLE, "reason": reason}
    if purpose in PURPOSES:
        notice["purpose"] = purpose
    return notice


def log_unable_warning(kind: str, reason: str, purpose: Optional[str]) -> None:
    """Emit a local warning naming only the kind, purpose, and reason when an action floor rule is unable."""
    purpose_text = purpose if purpose in PURPOSES else "unspecified"
    message = f"prismpath action floor unable kind={kind} purpose={purpose_text} reason={reason}"
    _FLOOR_LOGGER.warning(message)
    if kinds.floor_form(kind).warns_locally:
        try:
            import syslog
            syslog.syslog(syslog.LOG_WARNING, message)
        except Exception:  # noqa: BLE001 - local warning delivery must never block a fail-closed decision
            pass
