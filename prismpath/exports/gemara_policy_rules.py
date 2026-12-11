# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""prismpath.exports.gemara_policy_rules: the rule of a policy image that answered a receipt, and how a rule's condition reads.

The rule is found by the action floor's own matcher (`floor.deciding_core_rule`), so the export cites the rule the floor
would, and a condition's constants are read by the floor's own reader (`floor.constant_value`).
"""
from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional, Tuple

from prismpath.distribution import floor


def match_policy_rule(
    policy_doc: Optional[Mapping[str, Any]],
    reading: Mapping[str, Any],
    expected_target: Optional[str],
) -> Tuple[Optional[int], Optional[Dict[str, Any]]]:
    """The rule of the policy image that answered, by the floor's own matcher, so the export cites the rule the floor
    would. A rule whose target is not the receipt's, or one the matcher cannot tell, is no attribution."""
    if not isinstance(policy_doc, Mapping) or expected_target is None or not reading:
        return None, None
    rules = policy_doc.get("rules")
    if not isinstance(rules, list):
        return None, None
    found = floor.deciding_core_rule(rules, reading)
    if found is None or found[1].get("target") != expected_target:
        return None, None
    return found


def format_when(condition: Any) -> str:
    """Compact human readable rendering of a `prismpath.core/1` `when` expression."""
    if not isinstance(condition, list) or not condition:
        return str(condition)
    tag = condition[0]
    if tag in ("always", "never"):
        return tag
    if tag == "truthy" and len(condition) == 2:
        return str(condition[1])
    if tag == "cmp" and len(condition) == 4:
        known, value = floor.constant_value(condition[3])
        rhs = json.dumps(value) if known else str(condition[3])
        return f"{condition[1]} {condition[2]} {rhs}"
    if tag in ("in", "not in") and len(condition) == 3 and isinstance(condition[2], list):
        items = [json.dumps(v) if k else str(raw) for raw, (k, v) in ((r, floor.constant_value(r)) for r in condition[2])]
        return f"{condition[1]} {tag} [{', '.join(items)}]"
    if tag == "not" and len(condition) == 2:
        return f"not ({format_when(condition[1])})"
    if tag in ("and", "or"):
        return "(" + f" {tag} ".join(format_when(part) for part in condition[1:]) + ")"
    return json.dumps(condition, sort_keys=True)
