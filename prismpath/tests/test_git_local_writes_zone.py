# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Local git commands that can change working tree files read `zone_reach` `unknown` with reason
`git_writes_unnamed_paths` whenever a zone information point is set, so the hook asks under default and strict
without trying to compute which paths git will rewrite. With no zone information point declared, behaviour is unchanged, and
read-only git commands stay `local_read` and `zone_reach` `none`."""
import json
import os
import sqlite3
from pathlib import Path

import pytest

from prismpath.agent import claude_code, zones
from prismpath.reading import classifier
from prismpath.information import fixed as fixed_points
from prismpath.agent.policy import Policy, starter_path
from prismpath.information import contextcloud

HOOK_INPUT = {"session_id": "s1", "transcript_path": "/tmp/t.jsonl", "hook_event_name": "PreToolUse",
              "tool_use_id": "toolu_1"}

# Every git local_write command that can rewrite working tree files without naming paths the zone information point can check.
GIT_LOCAL_WRITE_COMMANDS = [
    "git checkout HEAD -- f",
    "git checkout other",
    "git stash pop",
    "git stash apply",
    "git merge other",
    "git switch other",
    "git reset HEAD",
    "git mv a b",
    "git add f",
    "git commit -m msg",
]

# Git commands classified as mutating: also read zone_reach unknown with a zone information point, and stay refused (cause 112).
GIT_MUTATING_COMMANDS = [
    "git restore f",
    "git reset --hard",
    "git rebase main",
    "git cherry-pick abc123",
    "git revert HEAD",
    "git apply p.patch",
    "git am m.patch",
    "git clean -fd",
]

GIT_READ_ONLY_COMMANDS = [
    "git status",
    "git diff",
    "git log",
]


class RecordingInformationPoint:
    """A zone information point that calls every path protected and records classifier unknown reasons."""
    unknown_reasons = contextcloud.UNKNOWN_REASONS

    def __init__(self):
        self.asked = []
        self.unknown_log = []

    def reach(self, raw, config=None):
        self.asked.append(raw)
        return "protected"

    def note_unknown(self, reason):
        assert reason in self.unknown_reasons
        entry = {"reason": reason, "name": None, "direction": None}
        if entry not in self.unknown_log:
            self.unknown_log.append(entry)


def _eval_bash(tmp_path: Path, command: str, starter: str, information_point):
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    hook_input = {**HOOK_INPUT, "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": command}}
    policy = Policy.load(starter_path(starter))
    return claude_code.evaluate(hook_input, {"CLAUDE_PROJECT_DIR": str(ws)}, policy, zones=information_point, home=home)


@pytest.mark.parametrize("starter", ["default", "strict"])
@pytest.mark.parametrize("command", GIT_LOCAL_WRITE_COMMANDS)
def test_git_local_writes_read_unknown_and_hook_asks_with_zone_information_point(tmp_path, starter, command):
    """Reproduces the gap: with a zone information point calling every path protected, each local git write command reads
    zone_reach unknown with reason git_writes_unnamed_paths and the hook asks under default and strict."""
    fixed_result = _eval_bash(tmp_path, command, starter, fixed_points.fixed("protected"))
    assert fixed_result.reading["git_op"] == "local_write"
    assert fixed_result.reading["zone_reach"] == "unknown"
    assert (fixed_result.decision.kind, fixed_result.decision.cause_code) == ("escalate", 132)
    assert fixed_result.answer["hookSpecificOutput"]["permissionDecision"] == "ask"

    information_point = RecordingInformationPoint()
    recorded = _eval_bash(tmp_path, command, starter, information_point)
    assert recorded.reading["zone_reach"] == "unknown"
    assert (recorded.decision.kind, recorded.decision.cause_code) == ("escalate", 132)
    assert recorded.answer["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert information_point.asked == []
    assert {"reason": "git_writes_unnamed_paths", "name": None, "direction": None} in recorded.zone_unknown


@pytest.mark.parametrize("starter", ["default", "strict"])
@pytest.mark.parametrize("command", GIT_MUTATING_COMMANDS)
def test_git_mutating_writes_read_unknown_and_stay_refused_with_zone_information_point(tmp_path, starter, command):
    """Git mutating commands read zone_reach unknown with reason git_writes_unnamed_paths when a zone information point is set,
    while keeping their earlier shell-mutation refusal (cause 112) under default and strict."""
    information_point = RecordingInformationPoint()
    result = _eval_bash(tmp_path, command, starter, information_point)
    assert result.reading["git_op"] == "mutating"
    assert result.reading["zone_reach"] == "unknown"
    assert (result.decision.kind, result.decision.cause_code) == ("refuse", 112)
    assert result.answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert information_point.asked == []
    assert {"reason": "git_writes_unnamed_paths", "name": None, "direction": None} in result.zone_unknown


@pytest.mark.parametrize("starter", ["default", "strict"])
def test_git_pull_stays_refused_as_network_with_zone_information_point(tmp_path, starter):
    """git pull reads git_op network and stays refused under default and strict."""
    result = _eval_bash(tmp_path, "git pull", starter, fixed_points.fixed("protected"))
    assert result.reading["git_op"] == "network"
    assert (result.decision.kind, result.decision.cause_code) == ("refuse", 106)
    assert result.answer["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("starter", ["default", "strict"])
@pytest.mark.parametrize("subcommand,args", [
    ("checkout", ["HEAD", "--", "f"]),
    ("checkout", ["other"]),
    ("stash", ["pop"]),
    ("stash", ["apply"]),
    ("merge", ["other"]),
    ("switch", ["other"]),
])
def test_git_tool_local_write_reads_unknown_with_zone_information_point(tmp_path, starter, subcommand, args):
    """Direct tool='git' local_write calls also read zone_reach unknown and ask under default and strict."""
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    information_point = RecordingInformationPoint()
    config = classifier.Config.for_workspace(ws, zones=information_point)
    reading = classifier.classify({"tool": "git", "args": {"subcommand": subcommand, "args": args}}, config)
    assert reading["git_op"] == "local_write"
    assert reading["zone_reach"] == "unknown"
    assert information_point.asked == []
    assert {"reason": "git_writes_unnamed_paths", "name": None, "direction": None} in information_point.unknown_log
    policy = Policy.load(starter_path(starter))
    decision = policy.decide(policy.reading_bytes(reading))
    assert (decision.kind, decision.cause_code) == ("escalate", 132)


@pytest.mark.parametrize("starter", ["default", "strict"])
@pytest.mark.parametrize("command", GIT_LOCAL_WRITE_COMMANDS)
def test_with_no_zone_information_point_git_local_writes_are_unchanged(tmp_path, starter, command):
    """With no zone information point declared (None / NO_ZONES), local git writes keep zone_reach none and allow."""
    for information_point in (None, fixed_points.NO_ZONES):
        result = _eval_bash(tmp_path, command, starter, information_point)
        assert result.reading["git_op"] == "local_write"
        assert result.reading["zone_reach"] == "none"
        assert result.decision.kind == "allow"
        assert result.answer["hookSpecificOutput"]["permissionDecision"] == "allow"


@pytest.mark.parametrize("starter", ["default", "strict"])
@pytest.mark.parametrize("command", GIT_READ_ONLY_COMMANDS)
def test_read_only_git_commands_are_unchanged(tmp_path, starter, command):
    """git status, git diff and git log still read local_read, zone_reach none and allow with or without a zone information point."""
    for information_point in (None, fixed_points.NO_ZONES, fixed_points.fixed("protected"), fixed_points.UNKNOWN_ZONES, RecordingInformationPoint()):
        result = _eval_bash(tmp_path, command, starter, information_point)
        assert result.reading["git_op"] == "local_read"
        assert result.reading["zone_reach"] == "none"
        assert result.decision.kind == "allow"
        assert result.answer["hookSpecificOutput"]["permissionDecision"] == "allow"
        if isinstance(information_point, RecordingInformationPoint):
            assert information_point.asked == []
            assert result.zone_unknown == ()


def test_context_cloud_zone_information_point_records_git_writes_unnamed_paths_reason(tmp_path):
    """End to end with ContextCloudZones: git checkout reads zone_reach unknown with git_writes_unnamed_paths."""
    ws = tmp_path / "ws"
    ws.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    index = tmp_path / "index.sqlite"
    sqlite3.connect(index).close()
    exe = tmp_path / "cc"
    exe.write_text("#!/bin/sh\nexit 0\n")
    exe.chmod(0o755)
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    image = starter_path("default").read_bytes().rstrip(b"\n")
    doc = zones.zone_document(("pkg.auth.verify",), ws, index, image,
                              program={"path": os.path.realpath(exe), "package": os.path.realpath(pkg)})
    information_point = zones.ContextCloudZones(doc, home, str(exe), host_write=False, unconfined=lambda: False)
    for starter in ("default", "strict"):
        result = _eval_bash(tmp_path, "git checkout HEAD -- f", starter, information_point)
        assert result.reading["zone_reach"] == "unknown"
        assert (result.decision.kind, result.decision.cause_code) == ("escalate", 132)
        assert result.answer["hookSpecificOutput"]["permissionDecision"] == "ask"
        assert {"reason": "git_writes_unnamed_paths", "name": None, "direction": None} in result.zone_unknown
