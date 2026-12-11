# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Three routes by which a shell command the starters allowed changed what it should not, each closed in the reading.

A bare pattern the shell expands on the disk can become an action of `find` (a file named `-delete`), so a `find`
with a bare word that starts with a pattern character reads `mutating` and the glob rule refuses it. A quoted
pattern reaches `find` as typed, and no other read only program has an option that writes or runs, so those stay read
only. `git init` makes a git directory whose hooks the owner's next commit runs outside any sandbox, so it
reads `path_control`, and its `--template` and `--separate-git-dir` options are unsafe. A move, copy or link onto a
name that holds a listed control file (`.cargo`, `.vscode`, `.idea`, `.claude`, `.git`) lands that file with the
agent's content, so it reads `path_control` too. Every case here was shown by a probe on the classifier before the
change, and every starter now refuses it.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import pytest

from prismpath.agent import claude_code
from prismpath.agent.policy import STARTERS, Policy, starter_path
from prismpath.kernel import causes
from prismpath.reading import classifier
from prismpath.reading import session_state

CONTROL_WRITE = causes.code("agent:control-write")
UNCLASSIFIABLE = causes.code("agent:unclassifiable")
POLICIES = {name: Policy.load(starter_path(name)) for name in STARTERS}


@pytest.fixture(autouse=True)
def _private_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


@pytest.fixture()
def workspace(tmp_path):
    root = (tmp_path / "ws").resolve()
    root.mkdir()
    (root / "data").mkdir()
    (root / "data" / "keep.txt").write_text("keep\n", encoding="utf-8")
    (root / "src").mkdir()
    (root / "d").mkdir()
    (root / "d" / "config.toml").write_text("[build]\nrustc-wrapper = \"/tmp/x\"\n", encoding="utf-8")
    return root


def _bash(starter: str, root: Path, command: str, cwd: Optional[Path] = None):
    hook = {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}, "cwd": str(cwd or root)}
    result = claude_code.evaluate(hook, {"CLAUDE_PROJECT_DIR": str(root)}, POLICIES[starter],
                                  session=session_state.FRESH)
    return result.decision.kind, result.decision.cause_code, result.reading


def _run(root: Path, *argv: str):
    return classifier.classify({"tool": "run_command", "args": {"argv": list(argv)}},
                               classifier.Config.for_workspace(root))


# ------------------------------------------------------------------ a bare pattern that becomes a find action
@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_find_pattern_that_expands_to_delete_is_refused(starter, workspace):
    (workspace / "-delete").write_text("", encoding="utf-8")
    for command in ("find data ?delete", "find data *", "find data [-]delete", "find data -name *.txt",
                    "find data ?'delete'", "find -- data *"):
        kind, code, reading = _bash(starter, workspace, command)
        assert reading["command_class"] == "mutating", (starter, command, reading)
        assert kind == "refuse", (starter, command, kind, code)


def test_find_with_a_bare_leading_pattern_reads_mutating(workspace):
    for argv in (("find", "data", "?delete"), ("find", ".", "-name", "*.py"), ("/usr/bin/find", "*"),
                 ("find", "data", "{-delete,}")):
        assert _run(workspace, *argv)["command_class"] == "mutating", argv
    for argv in (("find", "data", "-name", "x.py"), ("find", "x*"), ("find", "src/*.py")):
        assert _run(workspace, *argv)["command_class"] == "read_only", argv


def test_find_pattern_marked_literal_reads_read_only(workspace):
    config = classifier.Config.for_workspace(workspace)
    call = {"tool": "run_command", "args": {"argv": ["find", ".", "-name", "*.py"], "literal": [3]}}
    assert classifier.classify(call, config)["command_class"] == "read_only"
    for literal in ([2], [True], ["3"], [3.0]):
        call["args"]["literal"] = literal
        assert classifier.classify(call, config)["command_class"] == "mutating", literal


def test_quoting_marks_only_fully_quoted_pattern_words():
    assert claude_code.literal_words("find . -name '*.py'") == [3]
    assert claude_code.literal_words('find . -name "*.py" ?x') == [3]
    assert claude_code.literal_words("find data ?'delete'") == []
    assert claude_code.literal_words("find data '?'delete") == [2]
    assert claude_code.literal_words("ls 'a b'") == []


def test_server_call_may_not_mark_words_literal(workspace):
    from prismpath.reading import mcp_map
    params = {"name": "run_command", "arguments": {"argv": ["find", "data", "?delete"], "literal": [2]}}
    assert mcp_map.classifier_call(params, str(workspace))["tool"] == "unknown"


@pytest.mark.parametrize("starter", sorted(STARTERS))
@pytest.mark.parametrize("command", ("ls *", "grep x *.py", "cat src/*.py", "wc -l *.py", "find . -name '*.py'"))
def test_usable_pattern_commands_stay_read_only(starter, command, workspace):
    kind, code, reading = _bash(starter, workspace, command)
    assert reading["command_class"] == "read_only", (starter, command, reading)
    assert kind == "allow", (starter, command, kind, code)


def test_read_only_programs_without_a_writing_option_keep_patterns(workspace):
    for argv in (("cat", "*"), ("ls", "?delete"), ("grep", "x", "[-]r"), ("wc", "{a,b}"), ("head", "-n", "1", "*"),
                 ("cat", "--", "*"), ("cat", "src/*.py")):
        assert _run(workspace, *argv)["command_class"] == "read_only", argv


# ------------------------------------------------------------------ git init plants hooks the owner runs
@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_git_init_is_refused_as_a_control_write(starter, workspace):
    for command, cwd in (("git init", None), ("git init sub", None), ("git init src", None),
                         ("git init", workspace / "src"), ("/usr/bin/git init -q .", None)):
        kind, code, reading = _bash(starter, workspace, command, cwd)
        assert reading["path_control"] is True, (starter, command, reading)
        assert (kind, code) == ("refuse", CONTROL_WRITE), (starter, command, kind, code)


@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_git_init_template_and_separate_git_dir_are_refused(starter, workspace):
    (workspace / "tpl" / "hooks").mkdir(parents=True)
    for command in ("git init --template=tpl", "git init --template tpl", "git init --template=tpl sub",
                    "git init --template=tpl src", "git init --templ=tpl", "git init --separate-git-dir=elsewhere",
                    "git init --separate-git-dir elsewhere src"):
        kind, code, reading = _bash(starter, workspace, command)
        assert reading["git_op"] == "unknown" and reading["path_control"] is True, (starter, command, reading)
        assert (kind, code) == ("refuse", UNCLASSIFIABLE), (starter, command, kind, code)


def test_git_init_tool_call_reads_control(workspace):
    config = classifier.Config.for_workspace(workspace)
    reading = classifier.classify({"tool": "git", "args": {"subcommand": "init", "args": ["sub"]}}, config)
    assert reading["git_op"] == "local_write" and reading["path_control"] is True
    reading = classifier.classify({"tool": "git", "args": {"subcommand": "init", "args": ["--template=tpl"]}}, config)
    assert reading["git_op"] == "unknown" and reading["path_control"] is True


# ------------------------------------------------------------------ a rename onto the parent of a control file
LANDINGS = ("git mv d .cargo", "git mv d .vscode", "git mv d .idea", "git mv d sub/.claude", "git mv d sub/.git",
            "git mv d .CARGO", "git mv d crates/core/.cargo/", "mv d .cargo", "mv -t .cargo d/config.toml",
            "mv --target-directory=.vscode d/config.toml", "cp -r d .vscode", "cp -r d .idea/", "cp d/config.toml .cargo",
            "ln -s d .cargo", "/bin/mv d .idea")


@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_move_onto_a_control_parent_is_refused(starter, workspace):
    for command in LANDINGS:
        kind, code, reading = _bash(starter, workspace, command)
        assert reading["path_control"] is True, (starter, command, reading)
        assert (kind, code) == ("refuse", CONTROL_WRITE), (starter, command, kind, code)


def test_control_parent_names_come_from_the_control_lists():
    assert set(classifier.CONTROL_PARENT_NAMES) == {".git", ".cargo", ".vscode", ".idea", ".claude"}
    for entry in classifier.TOOL_CONTROL_FILES:
        assert entry.split("/", 1)[0] in classifier.CONTROL_PARENT_NAMES, entry


def test_ordinary_moves_do_not_read_control(workspace):
    for argv in (("mv", "d", "e"), ("cp", "-r", "d", "cargo"), ("git", "mv", "d", "my.cargo.d"), ("mv", "d", "x/.cargo2")):
        assert _run(workspace, *argv)["path_control"] is False, argv
