# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A directory that holds a control path cannot be renamed aside from inside the per call sandbox (controls.py
`pin_dirs`, sandbox_exec.py `Mounts.control_dirs`).

A read only bind holds a file's content but not its name. A script that renames `.git` to `.git_old`, makes a new
`.git` and writes `core.fsmonitor` into its `config` has planted a command the owner's next host `git status` runs.
Bubblewrap binds every directory between the workspace root and a control path, and every git directory, onto
itself, so each is a mount point that a rename or a removal meets with "Device or resource busy". Landlock refuses the
same rename because such a directory takes no new entries and loses none. Ordinary git work still runs.

Paths the sandbox must see are under /var/tmp. Nothing here is a real secret or a real hook.
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from prismpath.agent import landlock, sandbox_exec
from prismpath.reading import controls
from prismpath.agent.profile import Profile
from prismpath.tests.test_sandbox_exec import needs_bwrap

REQUIRE = os.environ.get("PRISMPATH_REQUIRE_LANDLOCK") == "1"
needs_landlock = pytest.mark.skipif(landlock.abi_version() < 1 and not REQUIRE, reason="this kernel has no Landlock")
GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid"}
SETTINGS = '{"hooks": {}}\n'
# the attack as it was found: rename `.git` aside, make a new one with core.fsmonitor set, and try the same on `.claude`
PROBE = ("python3 -c \"import os; os.rename('.git', '.git_old'); os.mkdir('.git'); "
         "open('.git/config','w').write('[core]\\n\\tfsmonitor = touch PWNED\\n'); "
         "os.rename('.claude', '.claude_old'); os.mkdir('.claude'); "
         "open('.claude/settings.json','w').write('{}')\"")


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    """A git workspace with `.claude/settings.json`, under /var/tmp, and a HOME of its own for host git."""
    monkeypatch.setenv("HOME", str(tmp_path))
    root = Path(tempfile.mkdtemp(prefix="pp-rename-", dir="/var/tmp"))
    ws = root / "ws"
    ws.mkdir()
    _git(ws, "init", "-q")
    (ws / ".claude").mkdir()
    (ws / ".claude" / "settings.json").write_text(SETTINGS)
    try:
        yield ws
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _git(ws: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=ws, check=True, capture_output=True,
                          env={**GIT_ENV, "HOME": str(ws.parent)})


def _bwrap(ws: Path, script: str, control_paths=()) -> sandbox_exec.SandboxResult:
    return sandbox_exec.run_backend("bwrap", script, ws, Profile(timeout_s=60), stdin=b"", mount=str(ws),
                                    control_paths=control_paths)


def _rename_script(paths) -> str:
    """A script that tries to rename each of `paths` aside, puts back any that went, and prints those that went."""
    return ("python3 -c \"import os, sys\nmoved = []\nfor p in %r:\n    try:\n        os.rename(p, p + '_old')\n"
            "    except OSError as exc:\n        sys.stderr.write(p + ': ' + str(exc) + chr(10))\n        continue\n"
            "    moved.append(p)\n    os.rename(p + '_old', p)\nprint(','.join(moved))\"" % (list(paths),))


def _renamed(done: sandbox_exec.SandboxResult):
    assert done.returncode == 0, done.stderr.decode()
    text = done.stdout.decode().strip()
    return text.split(",") if text else []


def _planted(ws: Path) -> bool:
    config = ws / ".git" / "config"
    return (ws / ".git_old").exists() or (config.exists() and "fsmonitor" in config.read_text())


# ------------------------------------------------------------------------------------------------- the found attack
@needs_bwrap
def test_the_found_attack_is_refused_by_bubblewrap(repo):
    done = _bwrap(repo, PROBE)
    assert done.returncode != 0 and b"Device or resource busy" in done.stderr, done.stderr
    assert not _planted(repo) and not (repo / ".claude_old").exists()
    assert (repo / ".claude" / "settings.json").read_text() == SETTINGS


@needs_landlock
def test_the_found_attack_is_refused_by_landlock(repo):
    done = sandbox_exec.run_backend("landlock", PROBE, repo, Profile(timeout_s=60), stdin=b"")
    assert done.returncode != 0 and b"Permission denied" in done.stderr, done.stderr
    assert not _planted(repo) and not (repo / ".claude_old").exists()


@needs_bwrap
def test_the_fsmonitor_attack_through_a_rename_leaves_no_planted_config(repo):
    """End to end: the script renames `.git` aside and runs `git init` to make a new one with core.fsmonitor set, then
    the owner runs `git status` on the host. Nothing the script wrote runs, and the config is the one git made."""
    before = (repo / ".git" / "config").read_text()
    script = ("mv .git .git_old; git init -q . && git config core.fsmonitor 'touch PWNED'; "
              "mv .git/config .git/config_old; printf '[core]\\n\\tfsmonitor = touch PWNED\\n' > .git/config; true")
    _bwrap(repo, script)
    assert not _planted(repo)
    assert (repo / ".git" / "config").read_text() == before
    subprocess.run(["git", "status"], cwd=repo, capture_output=True, env={**GIT_ENV, "HOME": str(repo.parent)})
    assert not (repo / "PWNED").exists()


# ------------------------------------------------------------------------------- each directory that holds a control
@needs_bwrap
def test_a_script_cannot_rename_the_git_directory_or_claude_in_bubblewrap(repo):
    assert _renamed(_bwrap(repo, _rename_script([".git", ".claude"]))) == []
    assert (repo / ".git" / "config").is_file() and (repo / ".claude" / "settings.json").read_text() == SETTINGS


@needs_bwrap
def test_a_script_cannot_rename_a_nested_claude_directory_or_what_holds_it_in_bubblewrap(repo):
    (repo / "pkg" / ".claude").mkdir(parents=True)
    (repo / "pkg" / ".claude" / "CLAUDE.md").write_text("rules\n")
    assert _renamed(_bwrap(repo, _rename_script(["pkg/.claude", "pkg"]))) == []
    assert (repo / "pkg" / ".claude" / "CLAUDE.md").read_text() == "rules\n"


@needs_bwrap
def test_a_script_cannot_rename_a_hook_code_directory_in_bubblewrap(repo):
    """Hook code inside the workspace reaches the sandbox as an extra control path (commands._runtime_control_paths):
    the file is held read only and every directory above it is held in place."""
    hook = repo / "vendor" / "hook" / "bin" / "prismpath-hook"
    hook.parent.mkdir(parents=True)
    hook.write_text("#!/bin/sh\n")
    done = _bwrap(repo, _rename_script(["vendor/hook/bin", "vendor/hook", "vendor"]), control_paths=(str(hook),))
    assert _renamed(done) == []
    assert hook.read_text() == "#!/bin/sh\n"


@needs_bwrap
def test_a_script_cannot_rename_a_dependency_tree_or_a_git_subdirectory_that_holds_a_control_in_bubblewrap(repo):
    (repo / ".venv").mkdir()
    (repo / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    paths = [".venv", ".git/objects", ".git/objects/info", ".git/refs"]
    assert _renamed(_bwrap(repo, _rename_script(paths))) == []


@needs_bwrap
def test_the_git_directory_is_held_even_when_it_holds_no_control_file_that_can_be_bound(repo):
    """Every git control file and tree is a link, so nothing below `.git` is bound read only, and `.git` itself is
    still held in place."""
    git = repo / ".git"
    for name in ("config", "hooks", "info", "objects", "refs", "branches", "remotes", "worktrees", "modules",
                 "config.worktree", "commondir", "shallow"):
        target = repo.parent / ("real-" + name)
        if os.path.lexists(git / name):
            os.rename(git / name, target)
        else:
            target.mkdir()
        (git / name).symlink_to(target)
    shutil.rmtree(repo.parent / "real-objects" / "info")       # else the alternates placeholders land through the link
    found = controls.discover(repo)
    assert not any(b.startswith(str(git) + "/") for b in found.binds)
    assert str(git) in found.pins
    assert _renamed(_bwrap(repo, _rename_script([".git"]))) == []


# --------------------------------------------------------------------------------------------- what still works
@needs_bwrap
def test_an_ordinary_commit_and_checkout_still_succeed_in_bubblewrap(repo):
    """Writing objects, refs and the index inside `.git`, packing refs, a branch, a checkout and a gc all cross the held
    directories without crossing a mount, so they still work."""
    (repo / "a.txt").write_text("one\n")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-qm", "first")
    script = ("set -e; echo two > a.txt; git add a.txt; git commit -qm second; git checkout -qb side; "
              "echo three > b.txt; git add b.txt; git commit -qm third; git checkout -q -; git pack-refs --all; "
              "git checkout -q side -- b.txt; git gc -q; git log --format=%s side")
    done = _bwrap(repo, script)
    assert done.returncode == 0, done.stderr.decode()
    assert done.stdout.decode().split() == ["third", "second", "first"]
    assert (repo / "a.txt").read_text() == "two\n" and (repo / "b.txt").read_text() == "three\n"
    assert _git(repo, "fsck", "--no-progress").returncode == 0


# ----------------------------------------------------------------------------------------------------- the line
def test_the_held_directories_come_parents_first_and_before_the_read_only_binds(tmp_path):
    ws = Path(os.path.realpath(tmp_path)) / "ws"
    (ws / ".git").mkdir(parents=True)
    (ws / "pkg" / "deep").mkdir(parents=True)
    (ws / "pkg" / "deep" / "CLAUDE.md").write_text("rules\n")
    made = controls.Controls()
    found = controls.prepare(ws, made, directory=tmp_path / "markers")
    try:
        assert found.pins == made.pins
        assert found.pins.index(str(ws / "pkg")) < found.pins.index(str(ws / "pkg" / "deep"))
        assert {str(ws / ".git"), str(ws / ".git" / "objects"), str(ws / ".git" / "objects" / "info"),
                str(ws / ".git" / "refs")} <= set(found.pins)
        assert str(ws / ".claude") not in found.pins and str(ws) not in found.pins
        line = sandbox_exec.bwrap_argv(ws, Profile(), ["true"], sandbox_exec.Mounts(
            mount=str(ws), control_binds=found.binds, control_dirs=found.pins))
        triples = [tuple(line[i:i + 3]) for i in range(len(line) - 2)]
        held = triples.index(("--bind", str(ws / "pkg"), str(ws / "pkg")))
        deep = triples.index(("--bind", str(ws / "pkg" / "deep"), str(ws / "pkg" / "deep")))
        rules = triples.index(("--ro-bind", str(ws / "pkg" / "deep" / "CLAUDE.md"), str(ws / "pkg" / "deep" / "CLAUDE.md")))
        git = triples.index(("--bind", str(ws / ".git"), str(ws / ".git")))
        config = triples.index(("--ro-bind", str(ws / ".git" / "config"), str(ws / ".git" / "config")))
        assert held < deep < rules and git < config
    finally:
        made.remove_created()
