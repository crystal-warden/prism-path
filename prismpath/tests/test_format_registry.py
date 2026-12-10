# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every `prismpath.<name>/<version>` format string in production source is in one table, and the table names no
format that source does not spell.

A format string is the name a signed or hashed document carries so a reader knows what it is reading. It is spelled
again in every language that reads or writes the document, so a rename or a new version in one place and not another
breaks a reader, and only a corpus case notices. tools/format_registry.json is the one list. Each row gives the
format's name and version, the module that owns it, the other production files that spell it, and the tests or
corpora that hold it. The scan reads Python, Rust, C, Go, Lean and JavaScript sources, counting any spelling, in code
or in a comment, since a comment that names a format is a claim a reader will rely on. Test code is not scanned, since
a test spells a format on purpose, and committed results are not source.

The table is kept in the repository and is not exported, because its rows name research paths. The whole module skips
where the table is absent.

The owner is the module that defines the format. Where another file spells it again as its own constant, that second
spelling is listed as a reader and the owner stays the authority."""
import json
import os
import re
from pathlib import Path

from prismpath.tests._repo import repo_file

REPO = repo_file("tools", "format_registry.json").parent.parent
TABLE_PATH = REPO / "tools" / "format_registry.json"

SKIPPED_DIRECTORIES = {".git", "target", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
                       ".ruff_cache", "build", "results"}
SOURCE_SUFFIXES = (".py", ".rs", ".c", ".h", ".go", ".lean", ".js", ".mjs", ".cjs")
FORMAT_LITERAL = re.compile(r"prismpath\.[A-Za-z0-9_.-]*[A-Za-z0-9_]/[0-9]+(?![0-9])")
ROW_KEYS = {"name", "version", "owner", "readers", "held_by"}


def _is_test_code(relative_path):
    parts = relative_path.split("/")
    return "tests" in parts[:-1] or parts[-1].startswith("test_") or parts[-1] == "conftest.py"


def spelled_formats(root):
    """{format string: sorted production files that spell it} under `root`."""
    found = {}
    for directory, subdirectories, filenames in os.walk(root):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        for filename in sorted(filenames):
            if not filename.endswith(SOURCE_SUFFIXES):
                continue
            relative_path = Path(directory, filename).relative_to(root).as_posix()
            if _is_test_code(relative_path):
                continue
            text = (Path(directory) / filename).read_text(encoding="utf-8", errors="ignore")
            for literal in set(FORMAT_LITERAL.findall(text)):
                found.setdefault(literal, []).append(relative_path)
    return {literal: sorted(paths) for literal, paths in found.items()}


def table_rows():
    return json.loads(TABLE_PATH.read_text(encoding="utf-8"))["formats"]


def row_format(row):
    return f"{row['name']}/{row['version']}"


def missing_and_unused(spelled, rows):
    """(formats source spells that the table lacks, formats the table names that no source spells)."""
    registered = {row_format(row) for row in rows}
    return sorted(set(spelled) - registered), sorted(registered - set(spelled))


def test_every_format_string_in_source_is_in_the_table():
    missing, _unused = missing_and_unused(spelled_formats(REPO), table_rows())
    assert missing == [], (
        "a format string is spelled in production source and is not in tools/format_registry.json. Add a row with "
        "its owner module, the other files that spell it and the tests or corpora that hold it. If the string is "
        f"not a format, spell it another way. Missing: {missing}")


def test_no_table_row_names_a_format_no_source_spells():
    _missing, unused = missing_and_unused(spelled_formats(REPO), table_rows())
    assert unused == [], f"these rows of tools/format_registry.json name a format no source spells, so delete them: {unused}"


def test_each_row_is_well_formed_and_unique():
    rows = table_rows()
    names = [row_format(row) for row in rows]
    assert len(names) == len(set(names)), sorted({name for name in names if names.count(name) > 1})
    for row in rows:
        assert set(row) == ROW_KEYS, row
        assert isinstance(row["version"], int) and row["version"] >= 1, row
        assert row["name"].startswith("prismpath."), row
        assert isinstance(row["readers"], list) and row["held_by"] and isinstance(row["held_by"], list), row


def test_each_row_names_files_that_exist_and_spell_the_format():
    spelled = spelled_formats(REPO)
    for row in table_rows():
        format_string = row_format(row)
        spellers = set(spelled.get(format_string, []))
        assert row["owner"] in spellers, f"{format_string}: owner {row['owner']} does not spell it"
        for reader in row["readers"]:
            assert reader in spellers, f"{format_string}: reader {reader} does not spell it"
        assert row["owner"] not in row["readers"], format_string
        for holder in row["held_by"]:
            assert (REPO / holder).is_file(), f"{format_string}: held_by {holder} is not a file"


def test_the_scan_reads_every_language_and_skips_tests_and_results(tmp_path):
    files = {
        "a.py": 'FORMAT = "prismpath.alpha/1"',
        "b.rs": 'const FORMAT: &str = "prismpath.beta-two/2";',
        "c.c": 'static const char kFormat[] = "prismpath.gamma/3";',
        "d.go": 'const Format = "prismpath.delta/4"',
        "e.lean": 'def format : String := "prismpath.epsilon/5"',
        "f.js": 'const format = "prismpath.zeta/6";',
        "tests/test_g.py": 'FORMAT = "prismpath.in-test/7"',
        "results/h.py": 'FORMAT = "prismpath.in-results/8"',
        "i.py": '"prismpath.module.name" and "prismpath.no-version/"',
    }
    for relative_path, text in files.items():
        target = tmp_path / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    assert sorted(spelled_formats(tmp_path)) == [
        "prismpath.alpha/1", "prismpath.beta-two/2", "prismpath.delta/4", "prismpath.epsilon/5",
        "prismpath.gamma/3", "prismpath.zeta/6"]


def test_a_spelled_format_missing_from_the_table_and_a_row_nothing_spells_are_both_reported():
    rows = [{"name": "prismpath.kept", "version": 1}, {"name": "prismpath.stale", "version": 1}]
    missing, unused = missing_and_unused({"prismpath.kept/1": ["x.py"], "prismpath.new/2": ["y.py"]}, rows)
    assert missing == ["prismpath.new/2"] and unused == ["prismpath.stale/1"]
