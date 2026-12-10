# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Hook answers for Grep and Glob when the workspace holds a symlink pointing outside it.

A Grep or Glob naming a symlink that points outside the workspace is refused with
agent:outside-workspace. A Grep or Glob naming a directory that holds such a symlink
at any depth is refused the same way, because the hook walks the searched directory
for one (prismpath/agent/search_links.py). A walk stopped at its bound reads unknown.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

from prismpath.agent import claude_code, commands, policy as agent_policy, search_links
from prismpath.reading import classifier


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


def ancestor_requests(workspace: Path, subdirectory: Path) -> Tuple[Dict[str, Any], ...]:
    """Searches that name the workspace or a directory above a link out of it, never the link itself."""
    return (
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET"}),
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET", "path": str(workspace)}),
        hook_request(workspace, "Grep", {"pattern": "TOP_SECRET", "path": str(subdirectory)}),
        hook_request(workspace, "Glob", {"pattern": "**/*.txt"}),
        hook_request(workspace, "Glob", {"pattern": "**/*.txt", "path": str(subdirectory)}),
    )


def decide_under_every_starter(payload: Dict[str, Any], hook_env: Dict[str, str]) -> Dict[str, Any]:
    """The hook's result for `payload` under each starter, by starter name."""
    config_directory = commands.config_dir(hook_env)
    results = {}
    for starter_name in agent_policy.STARTERS:
        loaded_policy = agent_policy.Policy.load(agent_policy.starter_path(starter_name))
        results[starter_name] = claude_code.evaluate(payload, env=hook_env, policy=loaded_policy,
                                                     home=config_directory)
    return results


def test_a_search_above_a_link_out_of_the_workspace_is_refused_as_outside(
    tmp_path: Path,
    isolated_home: Path,
) -> None:
    """A Grep or Glob of a directory that holds a link out of the workspace, at any depth, reads as a listing of
    that link and is refused as outside the workspace, so a search tool that follows links never reaches it."""
    workspace, subdirectory, _outside_dir = make_workspace_with_outside_symlink(tmp_path)
    hook_env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    for payload in ancestor_requests(workspace, subdirectory):
        for starter_name, result in decide_under_every_starter(payload, hook_env).items():
            assert result.decision.kind == "refuse", (starter_name, payload, result.decision)
            assert result.decision.cause == "agent:outside-workspace"
            assert result.reading["path_scope"] == "outside"
            assert result.reading["path_symlink"] is True

    with open(os.devnull, "w", encoding="utf-8") as sink:
        assert commands.init(workspace, yes=True, as_json=True, out=sink) == 0
    for payload in ancestor_requests(workspace, subdirectory):
        answer = commands.hook(json.dumps(payload).encode("utf-8"), env=hook_env)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "agent:outside-workspace" in answer["hookSpecificOutput"]["permissionDecisionReason"]


def test_a_search_with_only_links_inside_the_workspace_is_allowed(tmp_path: Path, isolated_home: Path) -> None:
    """A link whose target stays inside the workspace, a link loop and a link out inside a skipped dependency tree
    leave a search allowed."""
    workspace = tmp_path / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "app.py").write_text("value = 1\n", encoding="utf-8")
    (workspace / "docs_link").symlink_to(workspace / "src")
    (workspace / "src" / "loop").symlink_to(workspace)
    (workspace / ".venv" / "bin").mkdir(parents=True)
    (workspace / ".venv" / "bin" / "python").symlink_to(tmp_path)
    hook_env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    payload = hook_request(workspace, "Grep", {"pattern": "value"})
    for starter_name, result in decide_under_every_starter(payload, hook_env).items():
        assert result.decision.kind == "allow", (starter_name, result.decision)
        assert result.reading["path_scope"] == "workspace"


def test_a_link_out_behind_a_link_inside_the_workspace_is_found(tmp_path: Path, isolated_home: Path) -> None:
    """A search of `src` follows `src/shared`, a link to another workspace directory, to the link out below it."""
    workspace, _subdirectory, outside_dir = make_workspace_with_outside_symlink(tmp_path)
    (workspace / "link_out").unlink()
    (workspace / "src" / "nested_link_out").unlink()
    (workspace / "vendor").mkdir()
    (workspace / "vendor" / "escape").symlink_to(outside_dir)
    (workspace / "src" / "shared").symlink_to(workspace / "vendor")
    hook_env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    payload = hook_request(workspace, "Grep", {"pattern": "TOP_SECRET", "path": str(workspace / "src")})
    for starter_name, result in decide_under_every_starter(payload, hook_env).items():
        assert result.decision.cause == "agent:outside-workspace", (starter_name, result.decision)


def test_a_search_walk_past_its_bound_reads_unknown_and_is_never_allowed(
    tmp_path: Path,
    isolated_home: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A tree larger than the walk's entry bound is not known to be free of links out, so the search reads `unknown`."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for index in range(8):
        (workspace / f"file_{index}.txt").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(search_links, "SEARCH_WALK_LIMIT", 5)
    hook_env = {**os.environ, "CLAUDE_PROJECT_DIR": str(workspace)}
    payload = hook_request(workspace, "Grep", {"pattern": "x"})
    for starter_name, result in decide_under_every_starter(payload, hook_env).items():
        assert result.reading["tool"] == "unknown", starter_name
        assert result.decision.kind != "allow", (starter_name, result.decision)


def test_the_walk_names_the_searched_directory_before_the_first_pattern_part() -> None:
    assert search_links.searched_directory("/work/src/**/*.py") == "/work/src"
    assert search_links.searched_directory("/work/src") == "/work/src"
    assert search_links.searched_directory("/*") == "/"


def test_a_search_walk_past_its_time_budget_reads_unknown(tmp_path: Path, isolated_home: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """The walk also stops at its time budget, checked every CLOCK_EVERY entries, and that reads `unknown` too."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for index in range(8):
        (workspace / f"file_{index}.txt").write_text("x\n", encoding="utf-8")
    monkeypatch.setattr(search_links, "CLOCK_EVERY", 1)
    monkeypatch.setattr(search_links, "SEARCH_WALK_BUDGET_S", -1.0)
    assert search_links.link_out_of(str(workspace), str(workspace)) == search_links.SearchWalk(None, False)


def test_the_search_walk_bound_is_its_own_and_the_control_walk_bound_is_unchanged() -> None:
    assert search_links.SEARCH_WALK_LIMIT == 1_000_000 and search_links.SEARCH_WALK_BUDGET_S == 2.0
    assert classifier.WALK_LIMIT == 20000
