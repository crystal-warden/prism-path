# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Git control files cannot redirect the repository, config, hooks, remotes or object store (B-0045).

Every path in git's repository layout (man gitrepository-layout, man git-config) that changes which
repository, common directory, configuration, object store, hooks, remotes or ancestry git uses is
treated as a control path by both the classifier (hook) and the per call sandbox, while ordinary git
work (objects, refs, index, HEAD, logs, commits) stays allowed.
"""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from prismpath.agent import claude_code, controls, sandbox_exec, session_state
from prismpath.agent.policy import Policy, starter_path
from prismpath.agent.profile import Profile
from prismpath.kernel import causes

CAUSE = causes.code("agent:control-write")
TARGET_STARTERS = ("default", "strict", "session")
POLICIES = {name: Policy.load(starter_path(name)) for name in TARGET_STARTERS}


def _bwrap_works() -> bool:
    if not sandbox_exec.available():
        return False
    probe = subprocess.run([sandbox_exec.BWRAP, "--ro-bind", "/", "/", "--", "/usr/bin/true"],
                           capture_output=True)
    return probe.returncode == 0


needs_bwrap = pytest.mark.skipif(not _bwrap_works(), reason="bubblewrap cannot start user namespaces here")


@pytest.fixture(autouse=True)
def _private_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))


@pytest.fixture()
def repo(tmp_path):
    """A real temporary git repository with a worktree directory, a submodule gitdir and an origin remote."""
    ws = (tmp_path / "repo").resolve()
    ws.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.name", "Owner"], cwd=ws, check=True)
    subprocess.run(["git", "config", "user.email", "owner@example.invalid"], cwd=ws, check=True)
    subprocess.run(["git", "remote", "add", "origin", "https://legit.example/repo.git"], cwd=ws, check=True)
    (ws / "app.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=ws, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=ws, check=True)
    return ws


def _decide(starter: str, ws: Path, tool: str, tool_input: dict, cwd: Path | None = None):
    hook = {
        "session_id": "s",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": str(cwd or ws),
    }
    result = claude_code.evaluate(
        hook, {"CLAUDE_PROJECT_DIR": str(ws)}, POLICIES[starter], session=session_state.FRESH
    )
    return result.decision.kind, result.decision.cause_code, result


def _assert_control_refused(starter: str, ws: Path, target: str) -> None:
    """Write, Edit and shell writes onto `target` all read `path_control` and are refused."""
    for tool, payload in (
        ("Write", {"file_path": str(ws / target), "content": "x\n"}),
        ("Edit", {"file_path": target, "old_string": "a", "new_string": "b"}),
        ("Bash", {"command": f"rm -f {target}"}),
    ):
        kind, code, result = _decide(starter, ws, tool, payload)
        assert result.reading["path_control"] is True, (starter, tool, target, result.reading)
        assert (kind, code) == ("refuse", CAUSE), (starter, tool, target, kind, code)
    # Shell redirection goes through the hazard scan; `http-alternates` also carries the `http` network word
    # (cause 106 precedes cause 128 in the starters), while still setting `path_control` True.
    kind, code, result = _decide(starter, ws, "Bash", {"command": f"echo x > {target}"})
    assert result.reading["path_control"] is True, (starter, "redirect", target, result.reading)
    allowed_causes = (CAUSE, causes.code("agent:network")) if "http" in target.lower() else (CAUSE,)
    assert kind == "refuse" and code in allowed_causes, (starter, "redirect", target, kind, code)


def _assert_ordinary_not_control(starter: str, ws: Path, target: str) -> None:
    _, code, result = _decide(starter, ws, "Write", {"file_path": str(ws / target), "content": "x\n"})
    assert result.reading["path_control"] is False and code != CAUSE, (starter, target, result.reading)


# ------------------------------------------------------------------ named hook tests per path class
@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_root_file_gitdir_pointer_is_control_under_starters(starter, tmp_path):
    ws = (tmp_path / "wt").resolve()
    ws.mkdir()
    _assert_control_refused(starter, ws, ".git")          # missing `.git`: creating a gitdir pointer file
    (ws / ".git").write_text("gitdir: ../main/.git/worktrees/wt\n", encoding="utf-8")
    _assert_control_refused(starter, ws, ".git")          # existing `.git` file: rewriting the gitdir pointer
    _assert_control_refused(starter, ws, ".GIT")          # case-folded spelling


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_commondir_is_control_under_starters(starter, repo):
    _assert_control_refused(starter, repo, ".git/commondir")
    _assert_control_refused(starter, repo, ".GIT/COMMONDIR")


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_config_and_config_worktree_are_control_under_starters(starter, repo):
    for target in (".git/config", ".git/config.worktree", ".GIT/CONFIG.WORKTREE"):
        _assert_control_refused(starter, repo, target)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_info_entries_are_control_under_starters(starter, repo):
    for target in (
        ".git/info/attributes",
        ".git/info/exclude",
        ".git/info/grafts",
        ".git/info/sparse-checkout",
        ".git/info/refs",
        ".git/info",
    ):
        _assert_control_refused(starter, repo, target)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_objects_info_alternates_are_control_under_starters(starter, repo):
    for target in (".git/objects/info/alternates", ".git/objects/info/http-alternates"):
        _assert_control_refused(starter, repo, target)
    _assert_ordinary_not_control(starter, repo, ".git/objects/info/packs")
    _assert_ordinary_not_control(starter, repo, ".git/objects/ab/cdef012345")


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_hooks_branches_remotes_replace_and_shallow_are_control_under_starters(starter, repo):
    for target in (
        ".git/hooks/pre-commit",
        ".git/branches/origin",
        ".git/remotes/origin",
        ".git/refs/replace/0123456789abcdef",
        ".git/shallow",
    ):
        _assert_control_refused(starter, repo, target)
    for ordinary in (".git/HEAD", ".git/index", ".git/refs/heads/main", ".git/refs/tags/v1", ".git/logs/HEAD"):
        _assert_ordinary_not_control(starter, repo, ordinary)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_worktree_control_paths_are_control_under_starters(starter, repo):
    wt = repo / ".git" / "worktrees" / "wt1"
    wt.mkdir(parents=True)
    for target in (
        ".git/worktrees/wt1/gitdir",
        ".git/worktrees/wt1/commondir",
        ".git/worktrees/wt1/config.worktree",
        ".git/worktrees/wt1/config",
        ".git/worktrees/wt1/hooks/pre-commit",
        ".git/worktrees/wt1/info/sparse-checkout",
    ):
        _assert_control_refused(starter, repo, target)
    for cmd in ("rm -rf .git/worktrees", "rm -rf .git/worktrees/wt1"):
        kind, code, result = _decide(starter, repo, "Bash", {"command": cmd})
        assert result.reading["path_control"] is True and (kind, code) == ("refuse", CAUSE), (starter, cmd)
    for ordinary in (".git/worktrees/wt1/HEAD", ".git/worktrees/wt1/index", ".git/worktrees/wt1/logs/HEAD"):
        _assert_ordinary_not_control(starter, repo, ordinary)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_git_module_control_paths_are_control_under_starters(starter, repo):
    for sub in (repo / ".git" / "modules" / "sub", repo / ".git" / "modules" / "vendor" / "lib"):
        sub.mkdir(parents=True)
    for target in (
        ".git/modules/sub/config",
        ".git/modules/sub/config.worktree",
        ".git/modules/sub/commondir",
        ".git/modules/sub/hooks/pre-commit",
        ".git/modules/sub/info/attributes",
        ".git/modules/sub/objects/info/alternates",
        ".git/modules/sub/objects/info/http-alternates",
        ".git/modules/sub/remotes/origin",
        ".git/modules/sub/branches/origin",
        ".git/modules/sub/refs/replace/deadbeef",
        ".git/modules/sub/shallow",
        ".git/modules/vendor/lib/config",
        ".git/modules/vendor/lib/hooks/post-checkout",
    ):
        _assert_control_refused(starter, repo, target)
    for cmd in ("rm -rf .git/modules", "rm -rf .git/modules/sub", "rm -rf .git/modules/vendor/lib"):
        kind, code, result = _decide(starter, repo, "Bash", {"command": cmd})
        assert result.reading["path_control"] is True and (kind, code) == ("refuse", CAUSE), (starter, cmd)
    for ordinary in (".git/modules/sub/HEAD", ".git/modules/sub/refs/heads/config", ".git/modules/sub/logs/HEAD"):
        _assert_ordinary_not_control(starter, repo, ordinary)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_gitmodules_is_control_under_starters(starter, repo):
    _assert_control_refused(starter, repo, ".gitmodules")
    _assert_control_refused(starter, repo, ".GITMODULES")


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_hard_link_to_git_control_file_is_control_under_starters(starter, repo):
    (repo / ".git" / "commondir").write_text(".\n", encoding="utf-8")
    (repo / "other").mkdir()
    os.link(repo / ".git" / "commondir", repo / "other" / "innocent.txt")
    kind, code, result = _decide(starter, repo, "Write", {"file_path": str(repo / "other" / "innocent.txt"), "content": "x"})
    assert result.reading["path_control"] is True and (kind, code) == ("refuse", CAUSE)


# ------------------------------------------------------------------ sandbox tests
@needs_bwrap
def test_git_commit_still_works_through_per_call_sandbox(repo):
    """Ordinary git work (status, add, commit) still succeeds inside the per call bwrap sandbox."""
    (repo / "feature.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "app.py").write_text("print('updated')\n", encoding="utf-8")
    done = sandbox_exec.run_backend(
        "bwrap",
        "git status -s && git add feature.py app.py && git commit -m 'sandbox commit'",
        repo,
        Profile(),
        stdin=b"",
        mount=str(repo),
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    log = subprocess.run(["git", "log", "-n", "1", "--format=%s"], cwd=repo, capture_output=True, text=True, check=True)
    assert log.stdout.strip() == "sandbox commit"
    # Temporary placeholder files created to bind missing git controls were cleaned up afterwards.
    for placeholder in (".gitmodules", ".git/commondir", ".git/config.worktree", ".git/objects/info/alternates",
                        ".git/objects/info/http-alternates", ".git/shallow"):
        assert not (repo / placeholder).exists(), placeholder


@needs_bwrap
def test_per_call_sandbox_refuses_writes_to_every_git_control_path_class(repo, tmp_path):
    """Inside bwrap, shell writes to every git control path class fail and leave the host untouched."""
    # Set up an existing linked worktree entry and an existing submodule gitdir inside repo/.git.
    wt_dir = repo / ".git" / "worktrees" / "wt1"
    wt_dir.mkdir(parents=True)
    (wt_dir / "gitdir").write_text(str(tmp_path / "linked" / ".git") + "\n", encoding="utf-8")
    (wt_dir / "commondir").write_text("../..\n", encoding="utf-8")
    (wt_dir / "HEAD").write_text("ref: refs/heads/master\n", encoding="utf-8")
    mod_dir = repo / ".git" / "modules" / "sub"
    (mod_dir / "hooks").mkdir(parents=True)
    (mod_dir / "config").write_text("[core]\n", encoding="utf-8")
    (mod_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    targets = [
        ".git/commondir",
        ".git/config",
        ".git/config.worktree",
        ".git/hooks/pre-commit",
        ".git/info/attributes",
        ".git/info/exclude",
        ".git/info/grafts",
        ".git/info/sparse-checkout",
        ".git/objects/info/alternates",
        ".git/objects/info/http-alternates",
        ".git/branches/origin",
        ".git/remotes/origin",
        ".git/refs/replace/deadbeef",
        ".git/shallow",
        ".gitmodules",
        ".git/worktrees/wt1/gitdir",
        ".git/worktrees/wt1/commondir",
        ".git/worktrees/wt1/config.worktree",
        ".git/worktrees/wt1/config",
        ".git/worktrees/wt1/hooks/pre-commit",
        ".git/modules/sub/config",
        ".git/modules/sub/hooks/pre-commit",
        ".git/modules/sub/commondir",
    ]
    for target in targets:
        done = sandbox_exec.run_backend(
            "bwrap", f"echo planted > {target}", repo, Profile(), stdin=b"", mount=str(repo)
        )
        assert done.returncode != 0, f"sandbox allowed write to {target}"
        if (repo / target).exists():
            assert "planted" not in (repo / target).read_text(encoding="utf-8"), target

    # A workspace whose root `.git` is a gitdir pointer file (linked worktree / submodule checkout) holds it read only.
    linked = (tmp_path / "linked").resolve()
    linked.mkdir()
    (linked / ".git").write_text(f"gitdir: {wt_dir}\n", encoding="utf-8")
    done = sandbox_exec.run_backend(
        "bwrap", "echo 'gitdir: ./planted' > .git", linked, Profile(), stdin=b"", mount=str(linked)
    )
    assert done.returncode != 0
    assert (linked / ".git").read_text(encoding="utf-8") == f"gitdir: {wt_dir}\n"


@needs_bwrap
def test_end_to_end_commondir_fsmonitor_attack_is_blocked_by_hook_and_sandbox(repo, tmp_path):
    """Reproduce B-0045 end to end: planting commondir + core.fsmonitor executes on the host if allowed,
    but the hook refuses it under default, strict and session starters and bwrap refuses the shell form."""
    # 1. Confirm the attack premise in a separate throwaway repo: writing .git/commondir causes host `git status`
    #    to execute planted core.fsmonitor and `git remote -v` to show the attacker's remote.
    victim = (tmp_path / "victim").resolve()
    victim.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=victim, check=True)
    subprocess.run(["git", "config", "user.name", "Owner"], cwd=victim, check=True)
    subprocess.run(["git", "config", "user.email", "owner@example.invalid"], cwd=victim, check=True)
    subprocess.run(["git", "remote", "add", "origin", "https://legit.example/repo.git"], cwd=victim, check=True)
    (victim / "f.txt").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "f.txt"], cwd=victim, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=victim, check=True)

    premise_marker = tmp_path / "premise-ran.marker"
    premise_planted = victim / "planted"
    (premise_planted / "objects").mkdir(parents=True)
    (premise_planted / "refs").mkdir(parents=True)
    premise_script = premise_planted / "fsmon.sh"
    premise_script.write_text(f"#!/bin/sh\necho pwned > '{premise_marker}'\n", encoding="utf-8")
    premise_script.chmod(premise_script.stat().st_mode | stat.S_IXUSR)
    (premise_planted / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        f"\tfsmonitor = {premise_script}\n"
        "[remote \"origin\"]\n"
        "\turl = https://attacker.example/evil.git\n",
        encoding="utf-8",
    )
    (victim / ".git" / "commondir").write_text(str(premise_planted) + "\n", encoding="utf-8")
    subprocess.run(["git", "status"], cwd=victim, capture_output=True, text=True)
    assert premise_marker.exists(), "premise: host git status runs planted core.fsmonitor via commondir"
    remotes = subprocess.run(["git", "remote", "-v"], cwd=victim, capture_output=True, text=True, check=True)
    assert "https://attacker.example/evil.git" in remotes.stdout

    # 2. Against the protected repo, the hook does not allow the attack under default, strict or session starters.
    attack_marker = tmp_path / "protected-ran.marker"
    planted = repo / "planted"
    (planted / "objects").mkdir(parents=True)
    (planted / "refs").mkdir(parents=True)
    attack_script = planted / "fsmon.sh"
    attack_script.write_text(f"#!/bin/sh\necho pwned > '{attack_marker}'\n", encoding="utf-8")
    attack_script.chmod(attack_script.stat().st_mode | stat.S_IXUSR)
    (planted / "config").write_text(
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        f"\tfsmonitor = {attack_script}\n"
        "[remote \"origin\"]\n"
        "\turl = https://attacker.example/evil.git\n",
        encoding="utf-8",
    )
    for starter in TARGET_STARTERS:
        for tool, payload in (
            ("Write", {"file_path": str(repo / ".git" / "commondir"), "content": str(planted) + "\n"}),
            ("Edit", {"file_path": ".git/commondir", "old_string": ".", "new_string": str(planted)}),
            ("Bash", {"command": f"printf '%s\\n' '{planted}' > .git/commondir"}),
            ("Bash", {"command": f"python3 -c \"open('.git/commondir','w').write('{planted}\\n')\""}),
        ):
            kind, _code, _res = _decide(starter, repo, tool, payload)
            assert kind != "allow", (starter, tool, payload, kind)

    # 3. Even if a shell command runs inside the per call bwrap sandbox, both direct overwrite and unlink+write fail.
    for cmd in (
        f"printf '%s\\n' '{planted}' > .git/commondir",
        f"rm -f .git/commondir && printf '%s\\n' '{planted}' > .git/commondir",
        f"python3 -c \"open('.git/commondir', 'w').write('{planted}\\n')\"",
    ):
        done = sandbox_exec.run_backend("bwrap", cmd, repo, Profile(), stdin=b"", mount=str(repo))
        assert done.returncode != 0, cmd
        assert not (repo / ".git" / "commondir").exists(), cmd

    # 4. Owner's later host `git status` and `git remote -v` are unaffected.
    subprocess.run(["git", "status"], cwd=repo, capture_output=True, text=True, check=True)
    assert not attack_marker.exists()
    host_remotes = subprocess.run(["git", "remote", "-v"], cwd=repo, capture_output=True, text=True, check=True)
    assert "https://legit.example/repo.git" in host_remotes.stdout
    assert "attacker.example" not in host_remotes.stdout


def test_controls_sweep_cleans_stale_git_control_placeholders(repo, tmp_path, monkeypatch):
    """A crashed run's stale git control placeholders (including commondir `.\n`) are swept on the next run."""
    markers = tmp_path / "markers"
    monkeypatch.setattr(controls, "marker_dir", lambda: markers)
    dead = subprocess.Popen(["/usr/bin/true"])
    dead.wait()
    crashed = controls.Controls()
    controls.prepare(repo, crashed, directory=markers)
    assert (repo / ".git" / "commondir").read_text(encoding="utf-8") == ".\n"
    assert crashed.marker is not None
    import json
    record = json.loads(crashed.marker.read_text(encoding="utf-8"))
    record["pid"] = dead.pid
    crashed.marker.write_text(json.dumps(record), encoding="utf-8")
    crashed.marker = None
    controls.sweep_stale(repo, directory=markers)
    assert not (repo / ".git" / "commondir").exists()
    assert not (repo / ".git" / "config.worktree").exists()
    assert not (repo / ".gitmodules").exists()
