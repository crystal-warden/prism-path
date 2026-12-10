# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The second Gemara review's probes, each as a test: the AuditLog reads the witness the way `agent verify` does, a
run put back to an earlier cosigned seal is a stated limit, the logs carry the marks a journal line holds, `--kind
audit` writes what it cites, and the AuditLog names its keys, its maker and the limit on a hook's deny.

The runs are built the way the review built them, from real classifier readings and policy decisions, sealed with
real keys, and where a witness is needed it is a real witness service on loopback."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator, List

import pytest

from prismpath.agent import policy as agent_policy
from prismpath.exports import gemara, gemara_journal_marks
from prismpath.information import fixed as fixed_points
from prismpath.ledgers.run_store import Extras, Run
from prismpath.reading import classifier
from prismpath.tests import test_distribution_gemara as gemara_tests

SANDBOX_PROFILE = "5a" * 32
GRANT_ID = "7c" * 16
GRANT_SHA256 = "6b" * 32


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    yield home


def _one_call_run(tmp_path: Path, session: str, call: dict, extras: Extras) -> Path:
    """A sealed run of one call, its journal line carrying `extras`, sealed under `keys-<session>`."""
    workspace = tmp_path / f"ws-{session}"
    workspace.mkdir()
    image = gemara_tests._default_policy_image()
    decider = agent_policy.Policy(image)
    run = Run.open(tmp_path / "runs", session, image)
    config = classifier.Config.for_workspace(workspace, zones=fixed_points.NO_ZONES)
    raw = decider.reading_bytes(classifier.classify(call, config))
    run.append(raw, decider.decide(raw).verdict, extras=extras)
    run.seal(gemara_tests._keys_of(tmp_path, session), time_us=gemara_tests.SEAL_TIME_US)
    return run.dir


MARKS = Extras(sandbox_profile=SANDBOX_PROFILE, sandbox_backend="landlock",
               grant={"grant_id": GRANT_ID, "grant_sha256": GRANT_SHA256},
               zone_hold={"state": "held", "protected": 3, "lagging": 1, "held": 4, "linked": ["src/linked.py"]},
               zone_unknown=({"reason": "index-stale", "name": "charge", "direction": "reverse"},))
COMMAND = {"tool": "run_command", "args": {"command": "ls"}}


# ------------------------------------------------------------------ the logs carry the marks of a journal line

def test_every_mark_the_export_carries_is_a_key_a_journal_line_may_hold():
    from prismpath.ledgers import run_store
    assert set(gemara_journal_marks.ENFORCEMENT_MARKS) <= set(run_store.Extras.KEYS)
    # the broker record has its own evidence item, and the reading, receipt and index are carried already
    assert "broker" not in gemara_journal_marks.ENFORCEMENT_MARKS


def test_the_sandbox_zone_hold_grant_and_zone_unknown_marks_reach_the_enforcement_log(tmp_path: Path):
    """The review's probe three: a sandboxed call and a hook only call of one command exported the same action."""
    marked = gemara.export_run(_one_call_run(tmp_path, "marked", COMMAND, MARKS),
                               keys=gemara_tests._keys_of(tmp_path, "marked"))
    plain = gemara.export_run(_one_call_run(tmp_path, "plain", COMMAND, Extras()),
                              keys=gemara_tests._keys_of(tmp_path, "plain"))
    text = json.dumps(marked)
    for needle in (SANDBOX_PROFILE, "landlock", GRANT_ID, GRANT_SHA256, "linked.py", "index-stale"):
        assert needle in text, needle
    action = marked["enforcement_log"]["actions"][0]
    assert f'"profile_sha256": "{SANDBOX_PROFILE}"' in action["message"] and "landlock" in action["message"]
    items = [item for item in marked["evaluation_log"]["evaluations"][0]["assessment-logs"][0]["evidence"]
             if item["type"] == gemara_journal_marks.MARKS_EVIDENCE_TYPE]
    assert len(items) == 1 and items[0]["payload"]["sandbox"] == {"profile_sha256": SANDBOX_PROFILE,
                                                                   "backend": "landlock"}
    assert items[0]["payload"]["zone_unknown"][0]["reason"] == "index-stale"
    plain_action = plain["enforcement_log"]["actions"][0]
    assert "journal marks" not in plain_action["message"] and SANDBOX_PROFILE not in json.dumps(plain)
    assert action["message"] != plain_action["message"].replace("plain", "marked")


def test_an_allowed_call_names_the_outcome_line_bound_to_it(tmp_path: Path):
    workspace = tmp_path / "ws-outcome"
    run_dir = gemara_tests._build_real_run(tmp_path, "outcome", [
        ({"tool": "read_file", "args": {"path": str(workspace / "ran.py")}}, fixed_points.NO_ZONES, "toolu_01Ran",
         "PostToolUse"),
        ({"tool": "read_file", "args": {"path": str(workspace / "failed.py")}}, fixed_points.NO_ZONES,
         "toolu_02Failed", "PostToolUseFailure"),
        ({"tool": "read_file", "args": {"path": str(workspace / "silent.py")}}, fixed_points.NO_ZONES, None, None),
    ])
    actions = gemara.export_run(run_dir, keys=gemara_tests._keys_of(tmp_path, "outcome"))["enforcement_log"]["actions"]
    assert [action["disposition"] for action in actions] == ["Clear", "Clear", "Clear"]
    assert "the outcome line bound to it says ran (source hook)" in actions[0]["message"]
    assert "the outcome line bound to it says failed (source hook)" in actions[1]["message"]
    assert "outcome line" not in actions[2]["message"]
