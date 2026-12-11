# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Python half of the cross language test of the `parse` information point
(`prismpath-hotswap-rs/tests/test_parse_facts_cross_language.rs`).

It reads one JSON command from standard input, `{"seed", "per_file", "files"}`, makes edits to each file with the edit generator
of the frozen corpus (`prismpath/portable/gen_parse_facts_fixtures.py`) under a seed the corpus does not use, reads each with the
Python point, and prints the sources, the patches and what Python read of each, in the shape the corpus holds its generated
cases in. The Rust test applies the same patches and reads the same edits, so the two points are compared on edits neither
was tuned on. A file that does not parse as Python 3.12 is left out.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import sys
from pathlib import Path


def _generator():
    path = Path(__file__).resolve().parent.parent / "portable" / "gen_parse_facts_fixtures.py"
    spec = importlib.util.spec_from_file_location("gen_parse_facts_fixtures", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    command = json.load(sys.stdin)
    generator = _generator()
    rng = generator.Rng(command["seed"])
    sources, cases = [], []
    for file in command["files"]:
        text = Path(file).read_text(encoding="utf-8")
        try:
            ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        name = Path(file).name
        index = len(sources)
        sources.append({"path": name, "text": text})
        edits = generator.ParseEdits(text, rng)
        made = 0
        for round_index in range(command["per_file"] * 4):
            if made == command["per_file"]:
                break
            found = edits.make_parse(round_index) if rng.below(100) < 70 else edits.make(round_index)
            if found is None:
                continue
            kind, patch = found
            new = generator.apply_patch(text, patch)
            cases.append({"label": f"{name} {kind} {made}", "path": name, "source": index, "patch": patch, "budget": 1e9,
                          **generator.reading_of(name, text, new, 1e9)})
            made += 1
    json.dump({"sources": sources, "generated": cases}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
