# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The direct hook entry fails closed when a decision takes too long, whatever Claude Code does with its own timeout,
and the entry that `prismpath agent init` writes carries the timeout and the blocking field Claude Code documents."""
import io
import json
import threading

import pytest

pytest.importorskip("cryptography")

from prismpath.agent import commands, decide, hook_settings  # noqa: E402

PRE_TOOL_USE = json.dumps({"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "Bash"}).encode()


def slow_decision(release: threading.Event):
    def decide_slowly(raw):
        release.wait(10)
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
    return decide_slowly


def test_a_decision_slower_than_the_deadline_answers_deny_with_the_hook_error_cause():
    release = threading.Event()
    try:
        answer = decide.hook_within(PRE_TOOL_USE, deadline_s=0.05, decide=slow_decision(release))
    finally:
        release.set()
    output = answer["hookSpecificOutput"]
    assert output["permissionDecision"] == "deny"
    assert "126 agent:hook-error" in output["permissionDecisionReason"]
    assert "longer than 0.05 seconds" in output["permissionDecisionReason"]


def test_a_decision_within_the_deadline_is_returned_unchanged():
    expected = {"hookSpecificOutput": {"permissionDecision": "allow"}}
    assert decide.hook_within(PRE_TOOL_USE, deadline_s=5, decide=lambda raw: expected) == expected


def test_a_slow_event_that_only_reports_is_not_turned_into_a_deny():
    release = threading.Event()
    raw = json.dumps({"hook_event_name": "PostToolUse", "session_id": "s"}).encode()
    try:
        answer = decide.hook_within(raw, deadline_s=0.05, decide=slow_decision(release))
    finally:
        release.set()
    assert "hookSpecificOutput" not in answer and "Nothing was changed" in answer["systemMessage"]


def test_the_direct_hook_command_uses_the_deadline(monkeypatch, capsys):
    release = threading.Event()
    monkeypatch.setattr(decide, "hook", slow_decision(release))
    monkeypatch.setattr(decide, "HOOK_DEADLINE_S", 0.05)
    monkeypatch.setattr("sys.stdin", type("Stdin", (), {"buffer": io.BytesIO(PRE_TOOL_USE)})())
    try:
        assert commands.hook_main() == 0
    finally:
        release.set()
    answer = json.loads(capsys.readouterr().out)
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_the_deadline_is_the_hook_clients_bound_and_below_the_entry_timeout():
    from prismpath.agent import hook_client
    assert decide.HOOK_DEADLINE_S == hook_client.TIMEOUT_S
    assert decide.HOOK_DEADLINE_S < hook_settings.ENTRY_TIMEOUT_S


def test_the_installed_entry_that_decides_carries_the_timeout_and_the_blocking_field():
    settings = hook_settings.merged_settings({}, "prismpath agent hook || exit 2")
    handler = settings["hooks"]["PreToolUse"][0]["hooks"][0]
    assert handler["timeout"] == hook_settings.ENTRY_TIMEOUT_S and handler["onFailure"] == "block"
    for event in ("SessionEnd", "PostToolUse", "PostToolUseFailure"):
        assert "onFailure" not in settings["hooks"][event][0]["hooks"][0]


def test_an_entry_installed_earlier_gains_the_fields_in_place():
    old = {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "prismpath agent hook"}]}]}}
    handler = hook_settings.merged_settings(old, "prismpath agent hook")["hooks"]["PreToolUse"][0]["hooks"][0]
    assert handler["onFailure"] == "block" and handler["timeout"] == hook_settings.ENTRY_TIMEOUT_S
