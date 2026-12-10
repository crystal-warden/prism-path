# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The zone information point reads Context Cloud's SQLite index, and only the schema it knows. An index stamped with a
schema version the point does not know reads `unknown` for every zone field, never `none`. An index that carries no
stamp reads as the current version only when every table the point reads is declared and present. The tables the point
reads are declared in `prismpath.information.indexstatement`, and a table the point reads that the declaration does
not list fails a test here."""
import ast
import re
from pathlib import Path

import pytest

from prismpath.information import contextcloud, indexstatement
from prismpath.tests.test_zones import World, _facts, _readings, home, image  # noqa: F401 - fixtures


# what Context Cloud stamps today (INDEX_VERSION in contextcloud/journeyman.py of the Context Cloud repository)
CONTEXT_CLOUD_STAMP = 9


@pytest.fixture()
def world(tmp_path, monkeypatch, home, image):  # noqa: F811
    return World(tmp_path, monkeypatch, home, image)


def _stamp(world, version):
    world.db.execute(f"PRAGMA user_version = {version}")
    world.db.commit()


def _readings_of_a_clean_file(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    information_point = world.information_point()
    return _readings(_facts(information_point, world.config())), information_point


def _everything_unknown():
    return dict(contextcloud.ContextCloudZones.restrictive)


@pytest.mark.parametrize("version", [1, 8, 10, 99])
def test_an_index_of_an_unknown_schema_version_reads_unknown_for_every_zone_field(world, version):
    _stamp(world, version)
    readings, information_point = _readings_of_a_clean_file(world)
    assert readings == _everything_unknown()
    reasons = {entry["reason"] for entry in information_point.stats.get("unknown_because", ())}
    assert "unknown_index_schema" in reasons


@pytest.mark.parametrize("version", [0, CONTEXT_CLOUD_STAMP])
def test_an_index_of_a_known_or_unstamped_version_with_every_table_reads_what_the_index_says(world, version):
    _stamp(world, version)
    readings, _ = _readings_of_a_clean_file(world)
    assert readings["zone_reach"] == "none" and readings["cc_certainty"] == "none"


@pytest.mark.parametrize("version", [0, CONTEXT_CLOUD_STAMP])
def test_an_index_that_lacks_a_required_table_reads_unknown_whatever_it_is_stamped(world, version):
    _stamp(world, version)
    world.db.execute("DROP TABLE edges")
    world.db.commit()
    readings, information_point = _readings_of_a_clean_file(world)
    assert readings == _everything_unknown()
    assert "unknown_index_schema" in {entry["reason"] for entry in information_point.stats.get("unknown_because", ())}


def test_an_index_that_lacks_a_required_column_reads_unknown(world):
    world.add("pkg/a.py", "def f(): pass\n", ["f"])
    world.db.execute("ALTER TABLE symbols DROP COLUMN symbol_kind")
    world.db.commit()
    readings = _readings(_facts(world.information_point(), world.config()))
    assert readings == _everything_unknown()


def test_the_schema_problem_says_nothing_for_a_complete_index_and_something_for_a_missing_file(world, tmp_path):
    assert indexstatement.schema_problem(str(world.index)) == ""
    assert indexstatement.schema_problem(str(tmp_path / "absent.sqlite")) != ""


def _tables_the_information_point_reads():
    """Every table named after FROM or JOIN in a SQL string of the information point."""
    tree = ast.parse(Path(contextcloud.__file__).read_text())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("SELECT "):
            found.update(re.findall(r"\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_]*)", node.value))
    return found


def test_every_table_the_information_point_reads_is_declared():
    declared = set(indexstatement.REQUIRED_TABLES) | set(indexstatement.OPTIONAL_TABLES)
    read = _tables_the_information_point_reads()
    assert read, "the scan found no SQL, so it checks nothing"
    assert read <= declared, f"the point reads {sorted(read - declared)}, which indexstatement does not declare"


def test_the_declaration_lists_no_table_the_information_point_never_reads():
    declared = set(indexstatement.REQUIRED_TABLES) | set(indexstatement.OPTIONAL_TABLES)
    assert declared <= _tables_the_information_point_reads()
