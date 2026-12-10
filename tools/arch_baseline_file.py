# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The ratchet file of the architecture guard (tools/arch_baseline.json): its sections, how it is read and written
whole, one sorted line per entry, and how a tree's findings are compared with it. Dependency free (stdlib only)."""
import json
import os

BASELINE_SECTIONS = ("import_direction", "private_use", "decides_outside_onion", "decision_flow", "kind_names", "model_calls")


def read_baseline(path):
    if not os.path.exists(path):
        return {section: [] for section in BASELINE_SECTIONS}
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return {section: list(data.get(section, [])) for section in BASELINE_SECTIONS}


def write_baseline(path, sections):
    """One line per entry, sorted, so two branches that delete different lines merge by line."""
    doc = ("The ratchet. One line per offending import pair, per private use and per file that decides outside the onion, per decision flow, per kind name literal and per model call no guard routes. "
           "A line that is not here fails tools/arch_guard.py, and so does a line here that no longer exists. "
           "The file only loses lines. Delete them with python tools/arch_guard.py --shrink-baseline.")
    lines = ["{", f'  "_doc": {json.dumps(doc)},']
    for index, section in enumerate(BASELINE_SECTIONS):
        entries = sorted(set(sections.get(section, [])))
        lines.append(f'  "{section}": [' + ("]" if not entries else ""))
        if entries:
            lines += ["    " + json.dumps(entry) + ("," if position < len(entries) - 1 else "") for position, entry in enumerate(entries)]
            lines.append("  ]")
        lines[-1] += "," if index < len(BASELINE_SECTIONS) - 1 else ""
    lines.append("}")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def compare_baseline(found, baseline):
    """({section: new lines}, {section: stale lines})."""
    new = {section: sorted(set(found[section]) - set(baseline[section])) for section in BASELINE_SECTIONS}
    stale = {section: sorted(set(baseline[section]) - set(found[section])) for section in BASELINE_SECTIONS}
    return new, stale
