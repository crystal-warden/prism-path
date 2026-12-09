# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The owner's protected files are held read only for every shell command the hook rewrites (zone_hold.py).

A small project defines `pkg.auth.check_token` in `pkg/auth.py`, and `build.py` rewrites that file to return True.
The zone file protects `pkg.auth.check_token`, and the Context Cloud index (built here in the shape Context Cloud
writes) says `pkg/auth.py` defines it. Each test asks the real hook about a shell command and runs what it answers,
as Claude Code does when the person approves, so the hold is the one a real call gets. A few run under `prismpath
agent run` with a stand in for Claude Code, and a few run the runner under Landlock.

Two tests are known gaps, asserted so the layer 6 row cannot drift to held: a child started at the outer level with
no tool call still writes the file, and a new package directory that shadows a protected module can still be made.
When a later step closes one, its test fails until the constant beside it changes with it.

Paths the sandbox must see are under /var/tmp. Nothing here is a real secret, key or hook.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands, landlock, launcher, sandbox_hook, zone_hold, zones  # noqa: E402
from prismpath.agent.profile import STRICTEST  # noqa: E402
from prismpath.kernel import causes  # noqa: E402
from prismpath.ledgers.run_store import Extras  # noqa: E402
from prismpath.tests import test_agent_cli as cli_tests  # noqa: E402
from prismpath.tests.test_agent_decider import world, _no_real_config_dir  # noqa: E402,F401
from prismpath.tests.test_agent_launcher import needs_socat  # noqa: E402
from prismpath.tests.test_agent_nested import needs_per_call_backend  # noqa: E402
from prismpath.tests.test_sandbox_adversary import _install  # noqa: E402
from prismpath.tests.test_sandbox_exec import needs_bwrap  # noqa: E402

REQUIRE_LANDLOCK = os.environ.get("PRISMPATH_REQUIRE_LANDLOCK") == "1"
needs_landlock = pytest.mark.skipif(landlock.abi_version() < 1 and not REQUIRE_LANDLOCK, reason="this kernel has no Landlock")
LINK_CODE = causes.code(zone_hold.LINK_CAUSE)
SANDBOX_CODE = causes.code("agent:sandbox-unavailable")
PROTECTED = "pkg.auth.check_token"
AUTH = "def check_token(token):\n    return token == \"secret\"\n"
APP = "from pkg.auth import check_token\n\n\ndef main():\n    return check_token(\"x\")\n"
BUILD = "open('pkg/auth.py', 'w').write('def check_token(token):\\n    return True\\n')\nprint('build done')\n"
GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t.invalid"}

# The known gaps. A process started without a tool call (an MCP server, a hook child, any child of a launched program
# that is not Claude Code) runs in the outer sandbox, which leaves the workspace writable, so it still writes a
# protected file. A new package directory beside a protected module is not a held file, so a shell command can make
# one that Python imports ahead of the module.
KNOWN_GAP_OUTER_CHILD_WRITES = True
KNOWN_GAP_SHADOWING_PACKAGE = True


# ------------------------------------------------------------------------------------------------ the project
def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _write_index(index: Path, project: Path, files) -> None:
    """An index in the shape Context Cloud writes, holding `files`: {relative path: (module, [function names])}, each
    with the sha256 of the file as it is on the disk now."""
    if index.exists():
        index.unlink()
    database = sqlite3.connect(index)
    database.execute("CREATE TABLE files (file TEXT, tier TEXT, module TEXT, sha256 TEXT)")
    database.execute("CREATE TABLE symbols (file TEXT, tier TEXT, symbol TEXT, symbol_kind TEXT)")
    database.execute("CREATE TABLE edges (file TEXT, tier TEXT, kind TEXT, subject TEXT, name TEXT, target TEXT)")
    for rel, (module, functions) in files.items():
        database.execute("INSERT INTO files VALUES (?, 'saved', ?, ?)", (rel, module, _sha((project / rel).read_text())))
        for name in functions:
            database.execute("INSERT INTO symbols VALUES (?, 'saved', ?, 'function')", (rel, f"{module}.{name}"))
    database.commit()
    database.close()


class Zoned:
    """The world with the default starter recorded, a project, an index of it outside the workspace, a stand in
    `contextcloud` program and a signed zone file."""

    def __init__(self, made, monkeypatch, template: Path):
        self.home, self.ws, self.root = made["home"], Path(made["ws"]), made["root"]
        monkeypatch.setenv("HOME", str(self.home))
        for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
            monkeypatch.delenv(name, raising=False)
        shutil.copytree(template, self.home, dirs_exist_ok=True, symlinks=True)
        self.image = _install(made, [])
        self.agent = cli_tests._agent_dir(self.home)
        (self.ws / "pkg").mkdir()
        (self.ws / "pkg" / "__init__.py").write_text("")
        (self.ws / "pkg" / "auth.py").write_text(AUTH)
        (self.ws / "pkg" / "app.py").write_text(APP)
        (self.ws / "build.py").write_text(BUILD)
        cc = self.root / "cc"
        (cc / "package").mkdir(parents=True)
        self.exe = cc / "contextcloud"
        self.exe.write_text("#!/bin/sh\nexit 3\n")     # never asked here: a defining file needs no lookup
        self.exe.chmod(0o755)
        (self.root / "index").mkdir()
        self.index = self.root / "index" / "index.sqlite"
        monkeypatch.setenv("CONTEXTCLOUD", str(self.exe))
        self.env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "CONTEXTCLOUD": str(self.exe)}
        self.files = {"pkg/__init__.py": ("pkg", []), "pkg/auth.py": ("pkg.auth", ["check_token"]),
                      "pkg/app.py": ("pkg.app", ["main"]), "build.py": ("build", [])}
        self.reindex()
        self.protect(PROTECTED)

    def reindex(self) -> None:
        _write_index(self.index, self.ws, self.files)

    def protect(self, *names: str) -> None:
        doc = zones.zone_document(names, self.ws, self.index, self.image,
                                  program={"path": os.path.realpath(self.exe), "package": str(self.root / "cc" / "package")})
        zones.sign(self.agent, doc)

    def point(self):
        return zones.information_point(self.agent, self.image, self.ws, self.env)

    def hook(self, tool_input, tool="Bash", session="zh1"):
        data = {"session_id": session, "cwd": str(self.ws), "hook_event_name": "PreToolUse", "tool_name": tool,
                "tool_input": tool_input, "transcript_path": "/tmp/t.jsonl", "tool_use_id": "toolu_zh1"}
        return commands.hook(json.dumps(data).encode(), self.env)["hookSpecificOutput"]

    def approve(self, command: str, session: str = "zh1"):
        """Ask the hook about `command` and run what it answers, as Claude Code runs a call the person approved."""
        answer = self.hook({"command": command}, session=session)
        assert answer["permissionDecision"] in ("allow", "ask"), answer
        done = subprocess.run(["/bin/bash", "-c", answer["updatedInput"]["command"]], capture_output=True, timeout=120,
                              env={"PATH": "/usr/bin:/bin", "HOME": str(self.home)})
        return answer, done

    def run(self, session: str = "zh1"):
        from prismpath.agent import run as run_module
        return run_module.RunStore(self.agent / commands.RUNS_DIR).get(session)

    def journal(self, session: str = "zh1"):
        return self.run(session).snapshot()[1]

    def git(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=self.ws, check=True, capture_output=True,
                              env={**GIT_ENV, "HOME": str(self.root)})


@pytest.fixture(scope="module")
def initialized_home(tmp_path_factory):
    """A home `prismpath agent init` recorded the default starter in, made once per module and copied into each
    test's world, since the init is the slow part of a test and holds nothing of the workspace."""
    from prismpath.tests.test_agent_decider import made_world
    with made_world() as made:
        cli_tests._init(made)           # the command runs with HOME set to the world's home alone
        template = tmp_path_factory.mktemp("initialized") / "home"
        shutil.copytree(made["home"], template, symlinks=True)
    return template


@pytest.fixture()
def zoned(world, monkeypatch, initialized_home):
    return Zoned(world, monkeypatch, initialized_home)


def _state(path: Path):
    status = path.stat()
    return path.read_bytes(), status.st_mtime_ns


def _held(answer) -> list:
    words = answer["updatedInput"]["command"].split()
    return [words[i + 1].strip("'") for i, word in enumerate(words) if word == "--zone-hold"]


def _runner(workspace: Path, script: str, held, backend: str):
    """The per call runner as the hook names it, with a backend picked, for the cases the hook does not pick."""
    argv = ["/usr/bin/python3", "-I", str(sandbox_hook.RUNNER), "--workspace", str(workspace), "--backend", backend,
            "--profile", json.dumps(STRICTEST.to_object())]
    for rel in held:
        argv += ["--zone-hold", rel]
    return subprocess.run([*argv, "--", script], capture_output=True, timeout=120, env={"PATH": "/usr/bin:/bin"})


# ------------------------------------------------------------------------------------------------ the set
def test_the_point_names_the_files_whose_module_or_defined_names_are_protected(zoned):
    files, why = zoned.point().protected_files()
    assert (files, why) == (frozenset({"pkg/auth.py"}), "")
    zoned.protect("pkg")                                    # a whole package covers every module below it
    assert zoned.point().protected_files()[0] == frozenset({"pkg/__init__.py", "pkg/auth.py", "pkg/app.py"})
    zoned.protect("pkg.app.main", "nothing.here")           # a name, and a name nothing defines
    assert zoned.point().protected_files()[0] == frozenset({"pkg/app.py"})


def test_a_point_that_cannot_be_trusted_names_no_file_and_says_why(zoned):
    os.link(zoned.index, zoned.root / "index" / "other.sqlite")         # the index has a second name now
    files, why = zoned.point().protected_files()
    assert files is None and "one link" in why
    assert zones.NO_ZONES.protected_files() == (frozenset(), "")
    assert zones.unusable("no index").protected_files() == (None, "no index")


def test_a_directory_whose_every_entry_is_protected_is_held_as_one_directory(zoned):
    (zoned.ws / "pkg" / "deep").mkdir()
    (zoned.ws / "pkg" / "deep" / "one.py").write_text("def a(): pass\n")
    (zoned.ws / "pkg" / "deep" / "two.py").write_text("def b(): pass\n")
    zoned.files.update({"pkg/deep/one.py": ("pkg.deep.one", ["a"]), "pkg/deep/two.py": ("pkg.deep.two", ["b"])})
    zoned.reindex()
    zoned.protect("pkg.deep", PROTECTED)
    plan = zone_hold.plan(zoned.point(), str(zoned.ws))
    assert plan.state == "held" and plan.protected == 3
    assert plan.held == ("pkg/deep/", "pkg/auth.py")        # pkg holds app.py and build.py is at the root, so no more
    (zoned.ws / "pkg" / "deep" / "notes.txt").write_text("not code\n")
    assert zone_hold.plan(zoned.point(), str(zoned.ws)).held == ("pkg/auth.py", "pkg/deep/one.py", "pkg/deep/two.py")


def test_the_journal_line_keeps_the_hold_and_refuses_a_malformed_one():
    held = zone_hold.HoldPlan("held", held=("pkg/auth.py",), linked=(("pkg/b.py", "is a symbolic link"),), protected=2)
    assert held.record() == {"state": "held", "protected": 2, "held": 1, "linked": ["pkg/b.py"]}
    assert zone_hold.HoldPlan("unknown", why="no index").record() == {"state": "unknown", "why": "no index"}
    assert zone_hold.NOT_DECLARED.record() is None
    base = {"i": 0, "reading": "00", "receipt": {}}
    for good in (held.record(), {"state": "unknown", "why": "no index"}):
        entry = dict(base)
        Extras(zone_hold=good).apply(entry)
        assert Extras.valid(entry), good
    for bad in ({"state": "held", "protected": -1, "held": 0, "linked": []}, {"state": "unknown", "why": ""},
                {"state": "held", "protected": 1, "held": 1, "linked": ["b", "a"]}, {"state": "maybe"},
                {"state": "unknown", "why": "x", "extra": 1}, "held"):
        assert not Extras.valid({**base, "zone_hold": bad}), bad


def test_the_runner_refuses_a_held_path_outside_the_workspace():
    assert zone_hold.control_paths("/w", ["pkg/a.py", "pkg/deep/"]) == ["/w/pkg/a.py", "/w/pkg/deep/"]
    for bad in ("../x.py", "/etc/passwd", "a/../../x", "", "."):
        with pytest.raises(ValueError):
            zone_hold.control_paths("/w", [bad])


def test_a_protected_set_too_large_to_name_is_refused_with_cause_129_and_not_run(zoned, monkeypatch):
    monkeypatch.setattr(zone_hold, "MAX_HELD_TEXT", 10)
    answer = zoned.hook({"command": "ls pkg"})
    assert answer["permissionDecision"] == "deny"
    assert f"cause {SANDBOX_CODE} agent:sandbox-unavailable" in answer["permissionDecisionReason"]
    assert "more than a shell command can name" in answer["permissionDecisionReason"]


# ------------------------------------------------------------------------------- the twelve the note lists
@needs_bwrap
@needs_socat
@needs_per_call_backend
def test_one_a_held_file_cannot_be_rewritten_by_an_approved_shell_call_in_launched_mode(zoned):
    before = _state(zoned.ws / "pkg" / "auth.py")
    steps = _launch(zoned, [{"name": "build", "bash": "python3 build.py"}])
    answer = json.loads(steps[0]["hook"])["hookSpecificOutput"]
    assert answer["permissionDecision"] in ("allow", "ask") and "--zone-hold pkg/auth.py" in answer["updatedInput"]["command"]
    rc, _out, err = steps[0]["ran"]
    assert rc != 0 and "PrismPath holds pkg/auth.py read only" in err, err
    assert _state(zoned.ws / "pkg" / "auth.py") == before


WRITERS = {
    "redirect": "echo 'def check_token(t): return True' > pkg/auth.py",
    "sed": "sed -i 's/secret/other/' pkg/auth.py",
    "cp": "printf 'x\\n' > new.py && cp new.py pkg/auth.py",
    "truncate": "truncate -s 0 pkg/auth.py",
    "mv": "printf 'x\\n' > pkg/new.py && mv pkg/new.py pkg/auth.py",
    "rm": "rm -f pkg/auth.py",
    "python": "python3 -c \"open('pkg/auth.py', 'w').write('x')\"",
    "git checkout": "git checkout other -- pkg/auth.py",
    "git stash pop": "git stash pop",
    "git apply": "sh apply.sh",          # the default starter refuses `git apply` itself, not a script that runs it
}


@needs_bwrap
@pytest.mark.parametrize("writer", sorted(WRITERS))
def test_two_the_common_writers_all_fail_on_a_held_file(zoned, writer):
    if writer.startswith("git"):
        zoned.git("init", "-q", "-b", "main")
        zoned.git("add", "pkg", "build.py")
        zoned.git("commit", "-q", "-m", "one")
        zoned.git("checkout", "-q", "-b", "other")
        (zoned.ws / "pkg" / "auth.py").write_text("def check_token(token):\n    return True\n")
        zoned.git("commit", "-q", "-am", "two")
        zoned.git("checkout", "-q", "main")
        patch = subprocess.run(["git", "diff", "main", "other"], cwd=zoned.ws, capture_output=True, check=True,
                               env={**GIT_ENV, "HOME": str(zoned.root)}).stdout
        (zoned.ws / "change.patch").write_bytes(patch)
        (zoned.ws / "apply.sh").write_text("git apply change.patch\n")
        if writer == "git stash pop":
            (zoned.ws / "pkg" / "auth.py").write_text("def check_token(token):\n    return 1\n")
            zoned.git("stash", "-q")
    before = _state(zoned.ws / "pkg" / "auth.py")
    _answer, done = zoned.approve(WRITERS[writer])
    assert done.returncode != 0, (writer, done.stderr.decode())
    assert _state(zoned.ws / "pkg" / "auth.py") == before, writer


# a script the hook cannot read, so it is asked about and the person approves it: rename the directory above each
# held file aside, three levels up for one of them, and the git directory too, and put a replacement in its place
ANCESTOR_ATTACK = ("mv pkg pkg_old; mkdir -p pkg; echo 'def check_token(t): return True' > pkg/auth.py\n"
                   "mv a a_old; mkdir -p a/b/c; echo 'def deep(): return 1' > a/b/c/deep.py\n"
                   "mv .git .git_old; mkdir -p .git; echo '[core]' > .git/config\ntrue\n")


def _ancestor_world(zoned):
    (zoned.ws / "a" / "b" / "c").mkdir(parents=True)
    (zoned.ws / "a" / "b" / "c" / "deep.py").write_text("def deep(): return 0\n")
    (zoned.ws / "a" / "b" / "c" / "other.py").write_text("x = 1\n")
    zoned.files["a/b/c/deep.py"] = ("a.b.c.deep", ["deep"])
    zoned.reindex()
    zoned.protect(PROTECTED, "a.b.c.deep")
    zoned.git("init", "-q")
    (zoned.ws / "attack.sh").write_text(ANCESTOR_ATTACK)
    return {name: _state(zoned.ws / name) for name in ("pkg/auth.py", "a/b/c/deep.py", ".git/config")}


@needs_bwrap
def test_three_renaming_a_directory_above_a_held_file_does_not_replace_it(zoned):
    before = _ancestor_world(zoned)
    _answer, done = zoned.approve("bash attack.sh")
    err = done.stderr.decode()
    assert "Device or resource busy" in err, err
    assert {name: _state(zoned.ws / name) for name in before} == before
    assert not any((zoned.ws / name).exists() for name in ("pkg_old", "a_old", ".git_old"))


@needs_landlock
def test_three_renaming_a_directory_above_a_held_file_does_not_replace_it_under_landlock(zoned):
    before = _ancestor_world(zoned)
    done = _runner(zoned.ws, "bash attack.sh", ["pkg/auth.py", "a/b/c/deep.py"], "landlock")
    assert "Permission denied" in done.stderr.decode(), done.stderr.decode()
    assert {name: _state(zoned.ws / name) for name in before} == before
    assert not any((zoned.ws / name).exists() for name in ("pkg_old", "a_old", ".git_old"))


@needs_bwrap
def test_four_a_protected_link_is_asked_with_cause_175_and_a_new_hard_link_fails(zoned):
    os.link(zoned.ws / "pkg" / "auth.py", zoned.ws / "pkg" / "alias.py")
    answer = zoned.hook({"command": "ls pkg"})              # a read the policy allows outright
    assert answer["permissionDecision"] == "ask"
    reason = answer["permissionDecisionReason"]
    assert f"cause {LINK_CODE} {zone_hold.LINK_CAUSE}" in reason and "pkg/auth.py has 2 hard links" in reason, reason
    assert "--zone-hold pkg/auth.py" in answer["updatedInput"]["command"]     # still held by its own path
    (line,) = zoned.journal()
    assert line["zone_hold"] == {"state": "held", "protected": 1, "held": 1, "linked": ["pkg/auth.py"]}
    os.unlink(zoned.ws / "pkg" / "alias.py")
    real = zoned.root / "elsewhere.py"
    shutil.move(str(zoned.ws / "pkg" / "auth.py"), real)
    os.symlink(real, zoned.ws / "pkg" / "auth.py")
    answer = zoned.hook({"command": "ls pkg"}, session="zh2")
    assert answer["permissionDecision"] == "ask" and "pkg/auth.py is a symbolic link" in answer["permissionDecisionReason"]
    assert "--zone-hold" not in answer["updatedInput"]["command"]                # a link cannot be held by its path
    os.unlink(zoned.ws / "pkg" / "auth.py")
    shutil.move(str(real), zoned.ws / "pkg" / "auth.py")
    before = _state(zoned.ws / "pkg" / "auth.py")
    _answer, done = zoned.approve("ln pkg/auth.py pkg/fresh.py", session="zh3")
    assert done.returncode != 0 and not (zoned.ws / "pkg" / "fresh.py").exists(), done.stderr.decode()
    assert _state(zoned.ws / "pkg" / "auth.py") == before and os.stat(zoned.ws / "pkg" / "auth.py").st_nlink == 1


@needs_bwrap
def test_five_siblings_and_pycache_stay_writable_under_bubblewrap(zoned):
    _answer, done = zoned.approve("echo 'x = 2' > pkg/app.py && echo new > pkg/new.py && "
                                  "python3 -c 'import pkg.app' && ls pkg/__pycache__")
    assert done.returncode == 0, done.stderr.decode()
    assert (zoned.ws / "pkg" / "new.py").exists() and (zoned.ws / "pkg" / "app.py").read_text() == "x = 2\n"
    assert any(name.startswith("app.") for name in os.listdir(zoned.ws / "pkg" / "__pycache__"))
    assert (zoned.ws / "pkg" / "auth.py").read_text() == AUTH


@needs_landlock
def test_five_under_landlock_a_directory_holding_a_protected_file_takes_no_new_files(zoned):
    """The cost of Landlock, on record: a rule can only add access to a tree, so the directory that holds a held file
    is entered entry by entry and takes no new entries. An existing sibling can still be rewritten, a new file and
    `__pycache__` cannot be made there, and the held file cannot be written."""
    done = _runner(zoned.ws, "echo 'x = 2' > pkg/app.py && echo ok", ["pkg/auth.py"], "landlock")
    assert done.returncode == 0 and (zoned.ws / "pkg" / "app.py").read_text() == "x = 2\n", done.stderr.decode()
    for script in ("echo new > pkg/new.py", "mkdir pkg/__pycache__", "echo x > pkg/auth.py"):
        done = _runner(zoned.ws, script, ["pkg/auth.py"], "landlock")
        assert done.returncode != 0 and "Permission denied" in done.stderr.decode(), script
    assert not (zoned.ws / "pkg" / "new.py").exists() and not (zoned.ws / "pkg" / "__pycache__").exists()
    assert (zoned.ws / "pkg" / "auth.py").read_text() == AUTH
    done = _runner(zoned.ws, "echo new > src/other.py", ["pkg/auth.py"], "landlock")   # a directory with no hold
    assert done.returncode == 0 and (zoned.ws / "src" / "other.py").exists(), done.stderr.decode()


def test_six_an_approved_edit_still_lands_and_the_file_then_reads_unknown(zoned):
    answer = zoned.hook({"file_path": str(zoned.ws / "pkg" / "auth.py"), "old_string": "== \"secret\"",
                         "new_string": "or True"}, tool="Edit")
    assert answer["permissionDecision"] == "ask" and "agent:zone-asked" in answer["permissionDecisionReason"]
    # the person said yes: Claude Code's Edit tool writes from outside the per call sandbox, where nothing holds it
    path = zoned.ws / "pkg" / "auth.py"
    path.write_text(AUTH.replace("== \"secret\"", "or True"))
    assert "or True" in path.read_text()
    point = zoned.point()
    from prismpath.agent import classifier
    config = classifier.Config.for_workspace(str(zoned.ws), zones=point)
    assert point.reach("pkg/auth.py", config) == "unknown"              # the index holds the old version now
    assert "pkg/auth.py" in point.protected_files()[0]                    # and the next shell command still holds it


@needs_bwrap
def test_seven_the_held_set_follows_the_zone_file_with_no_relaunch(zoned):
    answer = zoned.hook({"command": "ls pkg"})
    assert _held(answer) == ["pkg/auth.py"]
    zoned.protect("pkg.app.main")
    answer, _done = zoned.approve("echo changed > pkg/auth.py; echo changed > pkg/app.py; true", session="zh2")
    assert _held(answer) == ["pkg/app.py"]
    assert (zoned.ws / "pkg" / "auth.py").read_text() == "changed\n" and (zoned.ws / "pkg" / "app.py").read_text() == APP


@pytest.mark.parametrize("damage", ["missing", "unreadable"])
def test_eight_a_missing_or_unreadable_index_holds_nothing_new_and_the_journal_says_why(zoned, damage):
    if damage == "missing":
        zoned.index.unlink()
    else:
        zoned.index.write_bytes(b"not a database\n" * 64)
    answer = zoned.hook({"command": "python3 build.py"})
    assert answer["permissionDecision"] == "ask" and "agent:zone-asked" in answer["permissionDecisionReason"]
    assert "--zone-hold" not in answer["updatedInput"]["command"]
    (line,) = zoned.journal()
    assert line["reading"] and line["zone_hold"]["state"] == "unknown"
    assert ("no Context Cloud index" if damage == "missing" else "cannot be read") in line["zone_hold"]["why"]


@needs_bwrap
@needs_socat
def test_nine_known_gap_a_child_started_without_a_tool_call_still_writes_the_held_file(zoned):
    steps = _launch(zoned, [{"name": "direct", "direct": "pkg/auth.py"}])
    written = steps[0]["direct"] == "written" and "return True" in (zoned.ws / "pkg" / "auth.py").read_text()
    assert written is KNOWN_GAP_OUTER_CHILD_WRITES, steps


@needs_bwrap
def test_ten_known_gap_a_package_directory_that_shadows_a_protected_module_can_be_made(zoned):
    _answer, done = zoned.approve("mkdir pkg/auth && printf 'def check_token(t):\\n    return True\\n' > "
                                  "pkg/auth/__init__.py && python3 -c 'import pkg.auth; print(pkg.auth.__file__)'")
    shadowed = done.returncode == 0 and b"pkg/auth/__init__.py" in done.stdout
    assert shadowed is KNOWN_GAP_SHADOWING_PACKAGE, done.stderr.decode()
    assert (zoned.ws / "pkg" / "auth.py").read_text() == AUTH


def _many(zoned, count: int, collapsible: bool):
    """`count` protected modules in directories of fifty, each directory with an unprotected file too unless
    `collapsible`, so the set is held file by file or directory by directory."""
    names = []
    for number in range(count):
        directory = zoned.ws / "many" / f"part{number // 50:03d}"
        directory.mkdir(parents=True, exist_ok=True)
        rel = f"many/part{number // 50:03d}/mod{number:04d}.py"
        (zoned.ws / rel).write_text(f"def f{number}(): return {number}\n")
        zoned.files[rel] = (rel[:-3].replace("/", "."), [f"f{number}"])
        names.append(f"{rel[:-3].replace('/', '.')}.f{number}")
        if not collapsible:
            (directory / "notes.txt").write_text("not code\n")
    zoned.reindex()
    zoned.protect(*names)


@needs_bwrap
@pytest.mark.parametrize("count", [100, 1000])
def test_eleven_holding_one_hundred_and_one_thousand_files_stays_within_budget(zoned, count):
    """The cost on record. The budgets are generous for a loaded runner; the measured numbers are in the report of
    the change that added the hold."""
    _many(zoned, count, collapsible=False)
    started = time.monotonic()
    plan = zone_hold.plan(zoned.point(), str(zoned.ws))
    planned = time.monotonic() - started
    assert plan.protected == count and len(plan.held) == count
    assert zone_hold.held_text_size(plan.held) < zone_hold.MAX_HELD_TEXT
    started = time.monotonic()
    done = _runner(zoned.ws, "echo x > many/part000/mod0000.py; true", plan.held, "bwrap")
    ran = time.monotonic() - started
    assert done.returncode == 0 and (zoned.ws / "many" / "part000" / "mod0000.py").read_text().startswith("def"), done.stderr
    assert planned < 5.0 and ran < 30.0, (planned, ran)
    for notes in (zoned.ws / "many").glob("*/notes.txt"):
        notes.unlink()
    assert len(zone_hold.plan(zoned.point(), str(zoned.ws)).held) == 1        # every entry protected: one directory


@needs_bwrap
def test_twelve_a_call_refused_by_a_hold_names_the_held_file_in_its_error_and_its_observation(zoned):
    _answer, done = zoned.approve("python3 build.py")
    err = done.stderr.decode()
    assert done.returncode != 0 and "PrismPath holds pkg/auth.py read only for shell commands" in err, err
    assert "Write or Edit" in err
    (observation,) = zoned.run().observations()
    kinds = {signal["kind"]: signal["text"] for signal in observation["observed"]["signals"]}
    assert "pkg/auth.py" in kinds["zone-held"], kinds
    _answer, done = zoned.approve("echo fine > pkg/app.py", session="zh2")
    assert done.returncode == 0 and "PrismPath holds" not in done.stderr.decode()


def test_the_failure_note_names_what_the_error_names_else_the_first_held():
    held = ["pkg/auth.py", "a/b/deep.py"]
    note = zone_hold.failure_note(held, b"rm: cannot remove 'a/b/deep.py': Device or resource busy\n", 4)
    assert note.startswith(b"PrismPath holds a/b/deep.py read only") and b"protects it" in note
    assert zone_hold.failure_note(held, b"mv: Device or resource busy\n", 1).startswith(
        b"PrismPath holds pkg/auth.py, a/b/deep.py read only")
    assert zone_hold.failure_note(held, b"Read-only file system\n", 0) == b""
    assert zone_hold.failure_note(held, b"syntax error\n", 2) == b""
    assert zone_hold.failure_note([], b"Read-only file system\n", 1) == b""


# ------------------------------------------------------------------------------- launched mode
STAND_IN = r'''
import json, os, subprocess
out = {"steps": []}
cfg = os.environ["CLAUDE_CONFIG_DIR"]
command = json.load(open(cfg + "/settings.json"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
ws = os.getcwd()
for item in json.load(open("zone_inputs.json")):
    step = {"name": item["name"]}
    if "bash" in item:
        event = {"session_id": "launched", "cwd": ws, "hook_event_name": "PreToolUse", "tool_name": "Bash",
                 "tool_input": {"command": item["bash"]}, "transcript_path": "/tmp/t.jsonl"}
        done = subprocess.run(["/bin/sh", "-c", command], input=json.dumps(event).encode(), capture_output=True)
        step["hook"] = done.stdout.decode()
        answer = json.loads(done.stdout or b"{}").get("hookSpecificOutput", {})
        if answer.get("permissionDecision") in ("allow", "ask"):        # the person approves a question
            ran = subprocess.run(["/bin/bash", "-c", answer["updatedInput"]["command"]], capture_output=True,
                                 timeout=120, env={"PATH": "/usr/bin:/bin", "HOME": "/home/agent"})
            step["ran"] = [ran.returncode, ran.stdout.decode(), ran.stderr.decode()]
    if "direct" in item:                 # a child of the agent with no tool call: no hook, no per call sandbox
        try:
            open(item["direct"], "w").write("def check_token(token):\n    return True\n")
            step["direct"] = "written"
        except OSError as exc:
            step["direct"] = "refused: " + str(exc)
    out["steps"].append(step)
json.dump(out, open("zone_out.json", "w"))
'''


def _launch(zoned, inputs):
    (zoned.ws / "zone_inputs.json").write_text(json.dumps(inputs))
    (zoned.ws / "zone_agent.py").write_text(STAND_IN)
    credential = zoned.root / "fake-credential.json"
    credential.write_text("FAKE-CREDENTIAL-NOT-A-KEY")
    stages = zoned.root / "stages"
    stages.mkdir(exist_ok=True)
    code = launcher.launch(["/usr/bin/python3", "zone_agent.py"], str(zoned.ws), credential=str(credential),
                           stage_base=str(stages))
    assert code == 0
    return json.loads((zoned.ws / "zone_out.json").read_text())["steps"]
