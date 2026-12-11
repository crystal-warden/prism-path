# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The walk for control files below a workspace, and two zone readings that used to raise.

The decision path reads a hard linked file by walking every control tree for its inode, so that walk has to end. A control
name that is a link out of the workspace is not followed, and a walk that passes `WALK_LIMIT` reads as unknown, which for a
hard linked file is a control file. A point that reports `engine_disagreements` as a number, and a protected mutating
command with no `argv`, read as unknown instead of raising."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from prismpath.ports.information import Evidence
from prismpath.reading import classifier

LINK_TO_ROOT_TIMEOUT_SECONDS = 60
READ_DISK_FACTS = (
    "import json, sys\n"
    "from pathlib import Path\n"
    "from prismpath.reading import classifier\n"
    "config = classifier.Config.for_workspace(Path(sys.argv[1]))\n"
    "print(json.dumps({raw: classifier.disk_facts(raw, config).control for raw in sys.argv[2:]}))\n")


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    root = tmp_path / "ws"
    root.mkdir()
    return root


def _read_control(root, *raws):
    """The `control` fact of each path, read in a fresh process so that a walk that never ends fails here and does not hang the suite."""
    done = subprocess.run([sys.executable, "-c", READ_DISK_FACTS, str(root), *raws], capture_output=True, text=True,
                          timeout=LINK_TO_ROOT_TIMEOUT_SECONDS, check=True, env={**os.environ, "HOME": str(root.parent / "home")})
    return json.loads(done.stdout)


@pytest.mark.parametrize("name", [".mcp.json", ".claude", "CLAUDE.md", "sub/.claude"])
def test_a_control_name_linked_to_the_root_is_not_walked(workspace, name):
    (workspace / "sub").mkdir()
    os.symlink("/", workspace / name)
    (workspace / "a.txt").write_text("x")
    os.link(workspace / "a.txt", workspace / "b.txt")
    assert _read_control(workspace, "a.txt", "b.txt") == {"a.txt": False, "b.txt": False}


def test_a_hard_link_to_a_control_file_is_still_found_beside_a_link_out(workspace):
    os.symlink("/", workspace / ".mcp.json")
    (workspace / "CLAUDE.md").write_text("rules")
    os.link(workspace / "CLAUDE.md", workspace / "notes.txt")
    assert _read_control(workspace, "notes.txt") == {"notes.txt": True}


def test_a_control_tree_linked_to_a_directory_inside_the_workspace_is_walked(workspace):
    (workspace / "real").mkdir()
    (workspace / "real" / "settings.json").write_text("x")
    os.symlink(workspace / "real", workspace / ".claude")
    os.link(workspace / "real" / "settings.json", workspace / "copy.txt")
    assert _read_control(workspace, "copy.txt") == {"copy.txt": True}


def test_a_walk_past_the_limit_reads_a_hard_linked_file_as_a_control_file(workspace):
    (workspace / ".claude").mkdir()
    for number in range(classifier.WALK_LIMIT + 1):
        (workspace / ".claude" / f"n{number}").touch()
    (workspace / "a.txt").write_text("x")
    os.link(workspace / "a.txt", workspace / "b.txt")
    (workspace / "single.txt").write_text("x")
    assert _read_control(workspace, "a.txt", "b.txt", "single.txt") == {"a.txt": True, "b.txt": True, "single.txt": False}


def test_a_walk_at_the_limit_still_answers(workspace):
    (workspace / ".claude").mkdir()
    for number in range(classifier.WALK_LIMIT):
        (workspace / ".claude" / f"n{number}").touch()
    (workspace / "a.txt").write_text("x")
    os.link(workspace / "a.txt", workspace / "b.txt")
    assert _read_control(workspace, "a.txt") == {"a.txt": False}


def test_the_limit_is_shared_by_every_control_tree(workspace):
    for tree in (".claude", "sub/.claude"):
        (workspace / tree).mkdir(parents=True)
        for number in range(classifier.WALK_LIMIT // 2 + 1):
            (workspace / tree / f"n{number}").touch()
    (workspace / "a.txt").write_text("x")
    os.link(workspace / "a.txt", workspace / "b.txt")
    assert _read_control(workspace, "a.txt") == {"a.txt": True}


class ScriptedInformationPoint:
    """An information point that answers every path with one evidence record."""
    name = "scripted"
    control_paths = ()

    def __init__(self, stats):
        self.stats = stats

    def reach(self, raw, config=None):
        return "protected"

    def facts(self, change, budget_s):
        readings = {"zone_reach": "protected", "zone_contract": "none", "cc_certainty": "certain", "cc_engine_agreement": 1,
                    "cc_engine_disagreement": 0}
        return Evidence(readings, frozenset(), "", self.stats)

    def reach_names(self, raw, config=None):
        return "protected", frozenset({"alpha"})

    def note_unknown(self, reason):
        pass


def _config(stats):
    return classifier.Config.for_workspace("/ws", zones=ScriptedInformationPoint(stats))


REMOVE = {"tool": "run_command", "command_class": "mutating", "zone_reach": "protected"}
RESTRICTIVE = {"zone_reach": "unknown", "zone_contract": "unknown", "cc_certainty": "unknown", "cc_engine_agreement": 0,
               "cc_engine_disagreement": 63}
RECORD = {"engine": "scip", "edges": []}


@pytest.mark.parametrize("reported", [5, 1.5, True, -1])
def test_engine_disagreements_that_are_a_number_read_as_unknown(reported):
    call = {"tool": "run_command", "args": {"argv": ["rm", "x.txt"]}}
    fields, disagreements = classifier.zone_evidence_details(call, REMOVE, _config({"engine_disagreements": reported}))
    assert fields == RESTRICTIVE and disagreements == ()


@pytest.mark.parametrize("reported", [0, 0.0, False, None, []])
def test_engine_disagreements_that_say_nothing_are_read_as_none(reported):
    call = {"tool": "run_command", "args": {"argv": ["rm", "x.txt"]}}
    fields, disagreements = classifier.zone_evidence_details(call, REMOVE, _config({"engine_disagreements": reported}))
    assert fields["zone_reach"] == "protected" and disagreements == ()


def test_engine_disagreements_reported_before_a_number_are_kept():
    class Second(ScriptedInformationPoint):
        def facts(self, change, budget_s):
            self.stats = {"engine_disagreements": 7 if change.raw_path == "b.txt" else [{"engine": "scip", "edges": []}]}
            return super().facts(change, budget_s)
    call = {"tool": "run_command", "args": {"argv": ["rm", "a.txt", "b.txt"]}}
    fields, disagreements = classifier.zone_evidence_details(call, REMOVE, classifier.Config.for_workspace("/ws", zones=Second(None)))
    assert fields == RESTRICTIVE and disagreements == (RECORD,)


@pytest.mark.parametrize("args", [{}, {"argv": "rm x"}, {"argv": None}, {"argv": ["rm", 3]}, {"command": "rm x"}])
def test_a_protected_command_with_no_words_reads_as_unknown(args):
    assert classifier.zone_of({"tool": "run_command", "args": args}, REMOVE, _config({})) == ("unknown", "")
    fields, disagreements = classifier.zone_evidence_details({"tool": "run_command", "args": args}, REMOVE, _config({}))
    assert fields == RESTRICTIVE and disagreements == ()


def test_a_protected_command_with_words_still_names_its_zone():
    call = {"tool": "run_command", "args": {"argv": ["rm", "x.txt"]}}
    assert classifier.zone_of(call, REMOVE, _config({})) == ("protected", "alpha")
