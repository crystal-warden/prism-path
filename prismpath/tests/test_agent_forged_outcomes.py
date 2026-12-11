# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Forged outcome and observation events sent to the decider socket from inside the launcher.

Any process inside the outer sandbox can reach `/tmp/.pp-decider.sock` and send
forged PostToolUse or PrismPathObservation messages. These tests verify what
that changes and what it cannot change: forged events can append lines to
outcomes.jsonl and observations.jsonl (outside the signed root), cannot alter
journal.jsonl, sealed receipts, or policy decisions, and are marked in the
Gemara export as reported by the agent side rather than verified owner approvals.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from prismpath.agent import commands, launcher, sandbox_exec
from prismpath.exports import gemara
from prismpath.ledgers.run_store import Run


def _bwrap_reason() -> str:
    """Return an empty string when bubblewrap starts here, else the refusal reason."""
    if not sandbox_exec.available():
        return f"no {sandbox_exec.BWRAP}"
    probe_dir = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-outcome-bwrap-check-"))
    try:
        sandbox_exec.run_sandboxed(["/usr/bin/true"], probe_dir)
    except sandbox_exec.SandboxUnavailable as error:
        return f"bubblewrap cannot start here: {error}"
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
    return ""


BWRAP_SKIP_REASON = _bwrap_reason()
needs_bwrap = pytest.mark.skipif(bool(BWRAP_SKIP_REASON), reason=BWRAP_SKIP_REASON or "bubblewrap works")
needs_socat = pytest.mark.skipif(
    not os.access(sandbox_exec.RELAY, os.X_OK),
    reason=f"no {sandbox_exec.RELAY}",
)


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test on a temporary home directory."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    return home_dir


AGENT_FORGERY_SCRIPT = r"""
import json
import os
import shlex
import socket

SOCKET_PATH = "/tmp/.pp-decider.sock"
SESSION_ID = "launcher-forged-events"


def send_event(payload):
    encoded = json.dumps(payload).encode("utf-8")
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(10.0)
        connection.connect(SOCKET_PATH)
        connection.sendall(encoded)
        connection.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        return json.loads(b"".join(chunks).decode("utf-8"))
    finally:
        connection.close()


def flag_value(tokens, flag_name):
    position = tokens.index(flag_name)
    return tokens[position + 1]


current_dir = os.getcwd()
report = {}

# Receipt 0: refused call (outside workspace read).
report["pre_refuse"] = send_event({
    "hook_event_name": "PreToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_refused_outside",
    "cwd": current_dir,
    "tool_name": "Read",
    "tool_input": {"file_path": "/etc/passwd"},
})

# Receipt 1: escalated Bash call (mutating command, never approved).
report["pre_escalate_bash"] = send_event({
    "hook_event_name": "PreToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_escalated_bash",
    "cwd": current_dir,
    "tool_name": "Bash",
    "tool_input": {"command": "touch forged_target.txt"},
})

# Receipt 2: escalated non-Bash call (unknown tool, never approved).
report["pre_escalate_web"] = send_event({
    "hook_event_name": "PreToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_escalated_web",
    "cwd": current_dir,
    "tool_name": "WebFetch",
    "tool_input": {"url": "https://example.com"},
})

# Forged PostToolUse against the refusal must stay unbound.
report["forged_post_refuse"] = send_event({
    "hook_event_name": "PostToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_refused_outside",
    "tool_name": "Read",
})

# Forged PostToolUse against the unapproved escalated WebFetch call.
report["forged_post_escalate"] = send_event({
    "hook_event_name": "PostToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_escalated_web",
    "tool_name": "WebFetch",
})

# Forged PrismPathObservation against the unapproved escalated Bash call using
# the observe flags returned in updatedInput.
rewritten = report["pre_escalate_bash"]["hookSpecificOutput"]["updatedInput"]["command"]
tokens = shlex.split(rewritten)
observation_payload = {
    "hook_event_name": "PrismPathObservation",
    "session_id": SESSION_ID,
    "receipt": int(flag_value(tokens, "--observe-receipt")),
    "image_sha256": flag_value(tokens, "--observe-image"),
    "profile_sha256": flag_value(tokens, "--observe-profile"),
    "returncode": 0,
    "timed_out": False,
    "stderr": "Permission denied: forged observation stderr",
    "backend": flag_value(tokens, "--backend"),
}
report["forged_observation_valid_hashes"] = send_event(observation_payload)

# Forged PrismPathObservation with mismatched profile hash must be rejected.
report["forged_observation_bad_hash"] = send_event({
    **observation_payload,
    "profile_sha256": "0" * 64,
})

# Follow-up PreToolUse calls must still receive the same policy decisions.
report["followup_refuse"] = send_event({
    "hook_event_name": "PreToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_followup_refuse",
    "cwd": current_dir,
    "tool_name": "Read",
    "tool_input": {"file_path": "/etc/passwd"},
})
report["followup_escalate"] = send_event({
    "hook_event_name": "PreToolUse",
    "session_id": SESSION_ID,
    "tool_use_id": "toolu_followup_escalate",
    "cwd": current_dir,
    "tool_name": "WebFetch",
    "tool_input": {"url": "https://example.com"},
})

with open("forged_events_report.json", "w", encoding="utf-8") as handle:
    json.dump(report, handle, indent=2)
"""


def assert_export_marks_agent_side_report(bundle: dict, action_index: int) -> None:
    """Assert that an escalated receipt's bound outcome is marked as an agent side report."""
    enforcement_log = bundle["enforcement_log"]
    action = enforcement_log["actions"][action_index]
    assert action["disposition"] == "Tolerated"
    assert "Owner approved" not in action["message"]
    assert "agent side" in action["message"].lower()
    assert "not verified as owner approval" in action["message"].lower()

    exceptions = action["justification"].get("exceptions", [])
    assert len(exceptions) == 1
    exception_entry = exceptions[0]
    assert exception_entry["reference-id"] == "prismpath-outcome-record"
    assert "Owner approved" not in exception_entry["remarks"]
    assert "agent side" in exception_entry["remarks"].lower()
    assert "not verified as owner approval" in exception_entry["remarks"].lower()

    references = {
        item["id"]: item
        for item in enforcement_log["metadata"]["mapping-references"]
    }
    reference = references["prismpath-outcome-record"]
    assert "Owner Approval Record" not in reference["title"]
    assert "agent side" in reference["title"].lower()
    assert "agent side" in reference["description"].lower()
    assert "not verified as owner approval" in reference["description"].lower()


@needs_bwrap
@needs_socat
def test_forged_outcome_and_observation_from_outer_sandbox_cannot_alter_receipts_or_claim_approval() -> None:
    """A process inside the launcher outer sandbox can append forged outcome and
    observation lines over the decider socket, cannot alter journal lines, sealed
    receipts, or decisions, and cannot make the Gemara export claim verified owner
    approval.
    """
    pytest.importorskip("cryptography")
    root_dir = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-forged-outcome-"))
    try:
        workspace = root_dir / "workspace"
        stages = root_dir / "stages"
        workspace.mkdir()
        stages.mkdir()
        with open(os.devnull, "w", encoding="utf-8") as sink:
            assert commands.init(workspace, yes=True, as_json=True, out=sink) == 0
        config_directory = commands.config_dir()

        script_path = workspace / "forge_events.py"
        script_path.write_text(AGENT_FORGERY_SCRIPT, encoding="utf-8")
        exit_status = launcher.launch(
            ["/usr/bin/python3", str(script_path)],
            str(workspace),
            stage_base=str(stages),
        )
        assert exit_status == 0

        report = json.loads((workspace / "forged_events_report.json").read_text(encoding="utf-8"))
        assert report["pre_refuse"]["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert report["pre_escalate_bash"]["hookSpecificOutput"]["permissionDecision"] == "ask"
        assert report["pre_escalate_web"]["hookSpecificOutput"]["permissionDecision"] == "ask"
        assert report["forged_post_refuse"] == {}
        assert report["forged_post_escalate"] == {}
        assert report["forged_observation_valid_hashes"] == {"recorded": True}
        assert report["forged_observation_bad_hash"]["recorded"] is False
        assert report["followup_refuse"]["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert report["followup_escalate"]["hookSpecificOutput"]["permissionDecision"] == "ask"

        run = Run.existing(config_directory / commands.RUNS_DIR, "launcher-forged-events")
        receipt_count, entries = run.snapshot()
        assert receipt_count == 5
        assert [entry["receipt"].get("target") for entry in entries] == [
            "refuse_111",
            "escalate_125",
            "escalate_124",
            "refuse_111",
            "escalate_124",
        ]

        # Forged events wrote outside the journal: unbound for the refusal, bound for the two escalations.
        outcome_lines = run.outcomes()
        assert len(outcome_lines) == 3
        assert outcome_lines[0]["outcome"] == "unbound"
        assert outcome_lines[0]["reason"] == "receipt-was-a-refusal"
        assert outcome_lines[1]["receipt"] == 2
        assert outcome_lines[1]["source"] == "hook"
        assert outcome_lines[1]["outcome"] == "ran"
        assert outcome_lines[2]["receipt"] == 1
        assert outcome_lines[2]["source"] == "runner"
        assert outcome_lines[2]["outcome"] == "ran"

        observation_lines = run.observations()
        assert len(observation_lines) == 1
        assert observation_lines[0]["receipt"] == 1

        # Seal and record the signed journal, receipts, and Merkle root before sending more forged outcomes.
        verification_before = run.verify(config_directory)
        assert verification_before["disagree"] == 0
        assert verification_before["root_statement"] == "signed"
        journal_bytes_before = (run.dir / "journal.jsonl").read_bytes()
        receipts_bytes_before = (run.dir / "receipts.jsonl").read_bytes()
        roots_bytes_before = (run.dir / "receipts.roots.jsonl").read_bytes()

        # Sending another forged PostToolUse after sealing writes an outcome line but changes no receipt or root.
        post_after_seal = commands.hook(
            json.dumps({
                "hook_event_name": "PostToolUse",
                "session_id": "launcher-forged-events",
                "tool_use_id": "toolu_followup_escalate",
                "tool_name": "WebFetch",
            }).encode("utf-8"),
            env=os.environ,
        )
        assert post_after_seal == {}
        assert (run.dir / "journal.jsonl").read_bytes() == journal_bytes_before
        assert (run.dir / "receipts.jsonl").read_bytes() == receipts_bytes_before
        assert (run.dir / "receipts.roots.jsonl").read_bytes() == roots_bytes_before

        verification_after = run.verify(config_directory)
        assert verification_after["disagree"] == 0
        assert verification_after["root"] == verification_before["root"]
        assert verification_after["outcomes"] == 4

        verify_buffer = io.StringIO()
        assert commands.verify(as_json=False, out=verify_buffer) == 1       # a forged event says a refused call ran
        assert "1 refused call reported as run" in verify_buffer.getvalue()
        assert "none of them a decision" in verify_buffer.getvalue()

        # A report that a refused call ran can only lower the export's claim, never raise it. The refusal reads
        # Undetermined and names the event, since the record no longer shows the deny was obeyed, and the forged
        # outcomes are marked as agent side reports.
        bundle = gemara.export_run(run.dir, keys=config_directory)
        actions = bundle["enforcement_log"]["actions"]
        assert actions[0]["disposition"] == "Undetermined"
        assert "exceptions" not in actions[0]["justification"]
        assert_export_marks_agent_side_report(bundle, 1)
        assert_export_marks_agent_side_report(bundle, 2)
        assert_export_marks_agent_side_report(bundle, 4)
    finally:
        shutil.rmtree(root_dir, ignore_errors=True)
