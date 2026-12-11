# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Asking the `parse` information point about the edit a call makes (prismpath/information/parsefacts.py).

A policy that declares `edit_kind` or `behaviour_preserving` reads the point's evidence, and the hook asks the point once
per call, as the zone information point is asked (`classifier.zone_evidence_details`). The point reads the file's text
before and after the edit, which only a Write, Edit or MultiEdit read into `write_file` gives (`claude_code.edit_files`).
Every other call, an edit that cannot be applied to the file on the disk, a file that is not Python, a text the point
cannot read and any failure read both fields at their restrictive values, which is what the reading domain gives a field
nobody supplied, so asking can only make a rule that allows on the evidence hold when the text shows it should.
The Rust hook asks the same question (`agent/parse_evidence.rs`), and the hook corpus holds the two to each other.
"""
from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple

from prismpath.information.parsefacts import ParseFacts
from prismpath.ports.information import Change, Edit


def asked_by(policy: Any) -> bool:
    """True when the policy declares a field the parse point supplies."""
    declared = policy.doc["fields"]
    return any(name in declared for name in ParseFacts.fields)


def readings(reading: Mapping[str, Any], edits: Mapping[str, Optional[Tuple[str, str]]]) -> Dict[str, Any]:
    """`edit_kind` and `behaviour_preserving` for a call read as `reading`, given the files it edits
    (`claude_code.edit_files`). Both fields are always given, so the receipt's reading holds both."""
    restrictive = dict(ParseFacts.restrictive)
    if reading.get("tool") != "write_file" or len(edits) != 1:
        return restrictive
    (raw, pair), = edits.items()
    edit = None if pair is None else Edit(raw, pair[0], pair[1])
    try:
        answered = ParseFacts().facts(Change(raw, None, edit), ParseFacts.budget_s).readings
    except Exception:   # noqa: BLE001 - a point that fails says nothing, which is its restrictive value
        return restrictive
    for name, allowed in ParseFacts.fields.items():
        value = answered.get(name)
        if value not in allowed or isinstance(value, bool) != isinstance(allowed[0], bool):
            return restrictive
    return {name: answered[name] for name in ParseFacts.fields}
