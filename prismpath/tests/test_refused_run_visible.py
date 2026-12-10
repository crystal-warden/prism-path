# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A refused call that Claude Code reported as run is named, printed and fails verify. The seal counts the outcome and
observation files so a cut of their end is caught. A hook error answer leaves a line in the home, counted by status
and doctor.

Every process runs with HOME set to a throwaway directory."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.kernel import canon2  # noqa: E402
from prismpath.ledgers import run_seal_files  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CURL = ("Bash", {"command": "curl http://example.com"})                       # refused (agent:network)
READ_NAME = "notes.txt"


def _cli(home, *args, stdin=b""):
    env = {k: v for k, v in os.environ.items()
           if k not in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR", "PRISMPATH_DEBUG")}
    env.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=str(REPO), TMPDIR=str(home / "tmp"))
    (home / "tmp").mkdir(parents=True, exist_ok=True)
    return subprocess.run([sys.executable, "-m", "prismpath", *args], input=stdin, capture_output=True, env=env,
                          cwd=str(home), timeout=120)


def _send(home, ws, event, tool, tool_input, use_id):
    payload = {"session_id": "s", "transcript_path": "/x/t.jsonl", "cwd": str(ws), "permission_mode": "default",
               "hook_event_name": event, "tool_name": tool, "tool_input": tool_input, "tool_use_id": use_id}
    if event == "PostToolUse":
        payload["tool_response"] = {"content": "x"}
    done = _cli(home, "agent", "hook", stdin=json.dumps(payload).encode())
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _agent_dir(home):
    return home / ".config" / "prismpath" / "agent"


def _run_dir(home):
    return _agent_dir(home) / "runs" / "s"


def _verify(home):
    _cli(home, "agent", "verify")          # a run this call has to seal exits 2, so seal it first
    done = _cli(home, "agent", "verify")
    return done.returncode, done.stdout.decode()


def _status_text(home):
    return _cli(home, "agent", "status", "--project", str(home)).stdout.decode()


def _status_json(home):
    return json.loads(_cli(home, "agent", "status", "--json", "--project", str(home)).stdout)


@pytest.fixture()
def project(tmp_path):
    home, ws = tmp_path / "home", tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    (ws / READ_NAME).write_text("a note\n")
    done = _cli(home, "agent", "init", "--project", str(ws), "--yes")
    assert done.returncode == 0, done.stderr
    return home, ws


@pytest.fixture()
def refused_ran(project):
    """A run holding a read that ran and a refused shell call that Claude Code then reported as run."""
    home, ws = project
    read = ("Read", {"file_path": str(ws / READ_NAME)})
    assert _send(home, ws, "PreToolUse", *read, "toolu_A")["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert _send(home, ws, "PostToolUse", *read, "toolu_A") == {}
    assert _send(home, ws, "PreToolUse", *CURL, "toolu_B")["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert _send(home, ws, "PostToolUse", *CURL, "toolu_B") == {}
    return home, ws


# ------------------------------------------------------------------------------ the seal counts the two files
def test_a_cut_at_the_end_of_the_outcomes_file_after_the_seal_is_refused(refused_ran):
    home, _ = refused_ran
    _verify(home)                                      # seals the run with both outcome lines in it
    path = _run_dir(home) / "outcomes.jsonl"
    lines = path.read_bytes().split(b"\n")[:-1]
    path.write_bytes(b"\n".join(lines[:-1]) + b"\n")   # the line that said a refused call ran is gone
    code, text = _verify(home)
    assert code == 1 and "cut after the seal" in text


def test_a_changed_last_line_the_seal_saw_is_refused(refused_ran):
    home, _ = refused_ran
    _verify(home)
    path = _run_dir(home) / "outcomes.jsonl"
    lines = path.read_bytes().split(b"\n")[:-1]
    path.write_bytes(b"\n".join([lines[0], lines[0]]) + b"\n")
    code, text = _verify(home)
    assert code == 1 and "REFUSED" in text


def test_the_outcomes_file_may_still_grow_after_the_seal(project):
    home, ws = project
    read = ("Read", {"file_path": str(ws / READ_NAME)})
    _send(home, ws, "PreToolUse", *read, "toolu_A")
    _send(home, ws, "PostToolUse", *read, "toolu_A")
    assert _verify(home)[0] == 0
    _send(home, ws, "PostToolUse", *read, "toolu_A")        # a duplicate, filed as unbound after the seal
    assert _verify(home)[0] == 0


def test_the_seal_names_each_file_in_the_manifest_the_root_statement_signs(project):
    home, ws = project
    read = ("Read", {"file_path": str(ws / READ_NAME)})
    _send(home, ws, "PreToolUse", *read, "toolu_A")
    _send(home, ws, "PostToolUse", *read, "toolu_A")
    _verify(home)
    manifest = canon2.loads((_run_dir(home) / "run.json").read_bytes().rstrip(b"\n"))
    assert manifest["outcomes_sealed"]["lines"] == 1 and len(manifest["outcomes_sealed"]["last_sha256"]) == 64
    assert manifest["observations_sealed"] == {"lines": 0, "last_sha256": ""}


def test_a_file_the_seal_counted_that_is_gone_is_refused(tmp_path):
    manifest = {"outcomes_sealed": {"lines": 2, "last_sha256": "0" * 64}}
    assert "cut after the seal" in run_seal_files.problem_with(tmp_path, manifest)


def test_an_unreadable_seal_member_is_refused_and_an_old_seal_checks_nothing(tmp_path):
    assert "not readable" in run_seal_files.problem_with(tmp_path, {"outcomes_sealed": {"lines": "two"}})
    assert run_seal_files.problem_with(tmp_path, {}) is None


def test_a_cut_at_the_end_of_the_observations_file_is_refused(tmp_path):
    (tmp_path / "observations.jsonl").write_bytes(b'{"i":0}\n{"i":1}\n')
    members = run_seal_files.seal_members(tmp_path)
    (tmp_path / "observations.jsonl").write_bytes(b'{"i":0}\n')
    assert "cut after the seal" in run_seal_files.problem_with(tmp_path, members)


