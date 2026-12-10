# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Hook answers for Grep and Glob when the workspace holds a symlink pointing outside it.

PrismPath classifies only the path the tool call names. A Grep or Glob naming a
symlink that points outside the workspace is refused with agent:outside-workspace.
A Grep or Glob naming the workspace root or a subdirectory that holds such a
symlink is allowed because the hook does not walk descendant directories for
symlinks and does not control Claude Code's search flags, a stated limit of hook
only mode recorded in SPEC.md.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from prismpath.agent import claude_code, commands, policy as agent_policy


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test on a temporary home directory."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    return home_dir


def make_workspace_with_outside_symlink(root_dir: Path) -> Tuple[Path, Path, Path]:
    """Create a workspace containing symlinks to a sibling directory outside it."""
    outside_dir = root_dir / "outside_secrets"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("TOP_SECRET_VALUE\n", encoding="utf-8")

    workspace = root_dir / "workspace"
    workspace.mkdir()
    subdirectory = workspace / "src"
    subdirectory.mkdir()
    (subdirectory / "app.py").write_text("value = 1\n", encoding="utf-8")

    (workspace / "link_out").symlink_to(outside_dir)
    (subdirectory / "nested_link_out").symlink_to(outside_dir)
    return workspace, subdirectory, outside_dir


def hook_request(workspace: Path, tool_name: str, tool_input: Dict[str, Any]) -> Dict[str, Any]:
    """Build one PreToolUse hook payload rooted in workspace."""
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "grep-glob-symlink-session",
        "cwd": str(workspace),
        "tool_name": tool_name,
        "tool_input": tool_input,
    }


def test_grep_and_glob_naming_outside_symlink_directly_are_refused_under_starters(
    tmp_path: Path,
    isolated_home: Path,
) -> None:
    """Grep and Glob calls whose named path traverses an outside symlink are refused."""
    workspace, _subdirectory, _outside_dir = make_workspace_with_outside_symlink(tmp_path)
    hook_env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    config_directory = commands.config_dir(hook_env)

    direct_cases = (
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET", "path": str(workspace / "link_out")}),
        hook_request(workspace, "Glob", {"pattern": "link_out/*.txt"}),
        hook_request(workspace, "Glob", {"pattern": "*.txt", "path": str(workspace / "link_out")}),
    )

    for starter_name in agent_policy.STARTERS:
        loaded_policy = agent_policy.Policy.load(agent_policy.starter_path(starter_name))
        for payload in direct_cases:
            result = claude_code.evaluate(payload, env=hook_env, policy=loaded_policy, home=config_directory)
            assert result.decision.kind == "refuse", (starter_name, payload, result.decision)
            assert result.decision.cause == "agent:outside-workspace"
            assert result.answer["hookSpecificOutput"]["permissionDecision"] == "deny"
            assert result.reading["path_scope"] == "outside"
            assert result.reading["path_symlink"] is True

    with open(os.devnull, "w", encoding="utf-8") as sink:
        assert commands.init(workspace, yes=True, as_json=True, out=sink) == 0
    for payload in direct_cases:
        answer = commands.hook(json.dumps(payload).encode("utf-8"), env=hook_env)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "agent:outside-workspace" in answer["hookSpecificOutput"]["permissionDecisionReason"]


def test_grep_and_glob_on_workspace_holding_outside_symlink_are_allowed_as_stated_limit(
    tmp_path: Path,
    isolated_home: Path,
) -> None:
    """Grep and Glob on a workspace path holding a descendant outside symlink are allowed.

    This asserts the known gap stated in SPEC.md: PrismPath decides only the
    path named in the tool call and does not walk descendant directories for
    symlinks or control whether Claude Code's search follows them in hook only mode.
    """
    workspace, subdirectory, _outside_dir = make_workspace_with_outside_symlink(tmp_path)
    hook_env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    config_directory = commands.config_dir(hook_env)

    ancestor_cases = (
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET"}),
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET", "path": str(workspace)}),
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET", "path": str(subdirectory)}),
        hook_request(workspace, "Glob", {"pattern": "**/*.txt"}),
        hook_request(workspace, "Glob", {"pattern": "**/*.txt", "path": str(subdirectory)}),
    )

    for starter_name in agent_policy.STARTERS:
        loaded_policy = agent_policy.Policy.load(agent_policy.starter_path(starter_name))
        for payload in ancestor_cases:
            result = claude_code.evaluate(payload, env=hook_env, policy=loaded_policy, home=config_directory)
            assert result.decision.kind == "allow", (starter_name, payload, result.decision)
            assert result.answer["hookSpecificOutput"]["permissionDecision"] == "allow"
            assert result.reading["path_scope"] == "workspace"
            assert result.reading["path_symlink"] is False

    with open(os.devnull, "w", encoding="utf-8") as sink:
        assert commands.init(workspace, yes=True, as_json=True, out=sink) == 0
    for payload in ancestor_cases:
        answer = commands.hook(json.dumps(payload).encode("utf-8"), env=hook_env)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "allow"
