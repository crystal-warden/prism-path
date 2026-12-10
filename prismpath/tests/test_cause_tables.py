# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A cause table written in a spec names only causes the registry holds, under the same number.

The registry (prismpath/kernel/causes.py) is the one place a cause number and name are defined. A spec that lists
causes in a table of `| code | name |` rows states the same fact a second time, and nothing else reads the copy. This
test reads every such row in docs/design and SPEC.md and requires the registry to hold that name at that number, so a
reserved or misspelled row fails here. A number reserved in prose does not count as registered."""
import re
from pathlib import Path

from prismpath.kernel import causes
from prismpath.tests._repo import repo_file

REPO = repo_file("pyproject.toml").parent

# A cause table opens with a header row whose first two cells are Code and Name. Other tables of numbered rows, such as
# the layers of the architecture or the members of a frame, are not cause tables and are not read.
CAUSE_HEADER = re.compile(r"^\|\s*Code\s*\|\s*Name\s*\|")
CAUSE_ROW = re.compile(r"^\|\s*(?P<code>\d+)\s*\|\s*`(?P<name>[^`]+)`\s*\|\s*(?P<class>[a-z]+)\s*\|")


def spec_files() -> list:
    return sorted((REPO / "docs" / "design").glob("*.md")) + [REPO / "SPEC.md"]


def cause_table_rows(path: Path) -> list:
    rows = []
    in_cause_table = False
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if CAUSE_HEADER.match(line):
            in_cause_table = True
        elif not line.startswith("|"):
            in_cause_table = False
        match = CAUSE_ROW.match(line) if in_cause_table else None
        if in_cause_table and line.startswith("| ") and match is None and line[2:3].isdigit():
            raise AssertionError(f"{path}:{line_number} is a row of a cause table that this test cannot read")
        if match:
            rows.append((line_number, int(match.group("code")), match.group("name"), match.group("class")))
    return rows


def disagreements() -> list:
    found = []
    for path in spec_files():
        for line_number, code, name, class_name in cause_table_rows(path):
            registered = (causes.name(code), causes.cause_class(code))
            if registered != (name, class_name):
                found.append(
                    f"{path.relative_to(REPO)}:{line_number} says {code} is {name} ({class_name}), registry says {registered}"
                )
    return found


def test_cause_tables_are_found():
    # A parser that matched nothing would let every spec drift pass, so the one table known to exist must be read.
    rows = cause_table_rows(REPO / "docs" / "design" / "spec-policy-distribution.md")
    assert len(rows) >= 39


def test_every_spec_cause_row_is_registered_under_its_number():
    assert disagreements() == []
