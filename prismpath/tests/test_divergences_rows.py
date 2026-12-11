# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""DIVERGENCES.md promises, for every row, the test that holds the difference. This reads the table and checks
that each row names something that runs: a test file under a tests directory (by path or by
file name), a Go test file, a test function by name, or a source file that carries unit tests and is followed by
the word tests, or a function carrying a unit test by name. A row that names only a README, a source module or nothing fails here, so the promise at the top
of the file stays true as rows are added."""
import re
from pathlib import Path

import pytest

from prismpath.tests._repo import REPO_ROOT, repo_file

SKIP_DIRS = {"target", "node_modules", ".git", ".venv", "venv", "build", "dist", "research", "results", "docs"}
CODE_SUFFIXES = {".rs", ".py", ".go", ".mjs", ".js"}


def _walk() -> list:
    found = []
    stack = [REPO_ROOT]
    while stack:
        folder = stack.pop()
        for entry in folder.iterdir():
            if entry.is_dir():
                if entry.name not in SKIP_DIRS and not entry.name.startswith(".lake"):
                    stack.append(entry)
            elif entry.suffix in CODE_SUFFIXES:
                found.append(entry)
    return found


def _is_test_file(path: Path) -> bool:
    relative = path.relative_to(REPO_ROOT).as_posix()
    return "/tests/" in "/" + relative or path.name.endswith("_test.go") or path.name.startswith("test_")


def _rows() -> list:
    table = [line for line in repo_file("DIVERGENCES.md").read_text(encoding="utf-8").split("\n")
             if line.startswith("|")]
    return table[2:]


def _names_a_test(cell: str, files: list, test_text: dict) -> bool:
    declared = set()
    for text in test_text.values():
        declared.update(re.findall(r"\b(?:fn|def|func)\s+(\w+)", text))
    return _names_a_test_in(cell, files, declared)


def _names_a_test_in(cell: str, files: list, declared: set) -> bool:
    for token in re.findall(r"`([^`]+)`", cell):
        token = token.strip()
        if "/" in token or re.search(r"\.(rs|py|go|mjs|js)$", token):
            for path in files:
                relative = path.relative_to(REPO_ROOT).as_posix()
                if relative == token or relative.endswith("/" + token):
                    if _is_test_file(path):
                        return True
                    if re.search(rf"`{re.escape(token)}`\s+tests?\b", cell) and "#[test]" in path.read_text(encoding="utf-8"):
                        return True
        elif token in declared:
            return True
    return False


def test_every_divergence_row_names_a_test():
    files = _walk()
    test_text = {path: path.read_text(encoding="utf-8", errors="replace") for path in files if _is_test_file(path)}
    for path in files:
        if path.suffix == ".rs" and path not in test_text:
            text = path.read_text(encoding="utf-8", errors="replace")
            if "#[test]" in text:
                test_text[path] = text
    declared = set()
    for text in test_text.values():
        declared.update(re.findall(r"\b(?:fn|def|func)\s+(\w+)", text))
    unnamed = []
    for row in _rows():
        cells = [cell.strip() for cell in row.strip().strip("|").split(" | ")]
        if not _names_a_test_in(" | ".join(cells), files, declared):
            unnamed.append(cells[0][:80])
    assert not unnamed, "rows with no test named in their last cell:\n  " + "\n  ".join(unnamed)


def test_the_checker_reads_a_row_that_names_nothing_as_unnamed():
    assert not _names_a_test("the crate drives no process", [], {})
    assert not _names_a_test("see `prismpath-hotswap-rs/README.md`", [], {})
