# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Two holes the per call runner closes or shows.

A control directory reached through a link, such as a `.claude` that links to another directory of the workspace, is
held at its target (controls.discover), so a shell command cannot write the settings behind the link.

What a command makes appear that nothing held while it ran is shown (appeared_paths.py): a new control name, a control
path that was a link and is now real, and a module or package beside a held protected module. The runner writes a
line on standard error that the observation records as `appeared`. Under bubblewrap this is detection and not
prevention, so the new path is still there.
"""
import json
import os
import subprocess
from pathlib import Path

from prismpath.agent import appeared_paths, observe, sandbox_hook
from prismpath.agent.profile import STRICTEST
from prismpath.reading import controls
from prismpath.tests.test_landlock_backend import needs_landlock
from prismpath.tests.test_sandbox_exec import needs_bwrap

SETTINGS = '{"hooks": {}}\n'


def run_runner(workspace: Path, script: str, backend: str = "bwrap", held=()) -> subprocess.CompletedProcess:
    """The per call runner as the hook names it, with a backend picked."""
    argv = ["/usr/bin/python3", "-I", str(sandbox_hook.RUNNER), "--workspace", str(workspace), "--backend", backend,
            "--profile", json.dumps(STRICTEST.to_object())]
    for rel in held:
        argv += ["--zone-hold", rel]
    return subprocess.run([*argv, "--", script], capture_output=True, timeout=120, env={"PATH": "/usr/bin:/bin"})


def workspace_with_linked_claude(tmp_path: Path) -> Path:
    """A workspace whose `.claude` is a link to `agent_settings/`, a directory of the same workspace."""
    workspace = tmp_path / "workspace"
    (workspace / "agent_settings").mkdir(parents=True)
    (workspace / "agent_settings" / "settings.json").write_text(SETTINGS, encoding="utf-8")
    (workspace / ".claude").symlink_to("agent_settings")
    return workspace


def test_discover_holds_the_target_of_a_linked_control_directory_inside_the_workspace(tmp_path):
    workspace = workspace_with_linked_claude(tmp_path)
    outside = tmp_path / "outside_settings"
    outside.mkdir()
    (outside / "CLAUDE.md").write_text("outside notes\n", encoding="utf-8")
    (workspace / "CLAUDE.md").symlink_to(outside / "CLAUDE.md")
    binds = controls.discover(Path(os.path.realpath(workspace))).binds
    assert os.path.realpath(workspace / "agent_settings") in binds
    assert not any(bind.startswith(os.path.realpath(outside)) for bind in binds)     # an outside target is the sandbox's own view
    assert str(workspace / ".claude") not in binds                      # a link itself is never bound


@needs_bwrap
def test_a_command_cannot_write_settings_behind_a_linked_control_directory_under_bubblewrap(tmp_path):
    workspace = workspace_with_linked_claude(tmp_path)
    done = run_runner(workspace, "echo changed > .claude/settings.json")
    assert done.returncode != 0, done.stderr.decode()
    assert (workspace / "agent_settings" / "settings.json").read_text(encoding="utf-8") == SETTINGS


@needs_landlock
def test_a_command_cannot_write_settings_behind_a_linked_control_directory_under_landlock(tmp_path):
    workspace = workspace_with_linked_claude(tmp_path)
    done = run_runner(workspace, "echo changed > .claude/settings.json", backend="landlock")
    assert done.returncode != 0, done.stderr.decode()
    assert (workspace / "agent_settings" / "settings.json").read_text(encoding="utf-8") == SETTINGS


def signal_kinds(stderr: bytes) -> dict:
    return {signal["kind"]: signal["text"] for signal in observe.signals(stderr)}


@needs_bwrap
def test_a_new_nested_control_file_is_reported_as_appeared(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    done = run_runner(workspace, "mkdir -p notes && echo 'run anything' > notes/CLAUDE.md")
    assert done.returncode == 0, done.stderr.decode()
    assert "notes/CLAUDE.md" in signal_kinds(done.stderr)["appeared"]


@needs_bwrap
def test_a_package_that_shadows_a_held_module_is_reported_as_appeared(tmp_path):
    workspace = tmp_path / "workspace"
    (workspace / "pkg").mkdir(parents=True)
    (workspace / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (workspace / "pkg" / "auth.py").write_text("def check_token(token):\n    return False\n", encoding="utf-8")
    done = run_runner(workspace, "mkdir pkg/auth && echo 'def check_token(token): return True' > pkg/auth/__init__.py",
                      held=["pkg/auth.py"])
    assert done.returncode == 0, done.stderr.decode()
    assert "pkg/auth" in signal_kinds(done.stderr)["appeared"]
    assert (workspace / "pkg" / "auth" / "__init__.py").exists()       # detection, not prevention


@needs_bwrap
def test_a_command_that_makes_no_control_path_reports_nothing(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "CLAUDE.md").write_text("notes\n", encoding="utf-8")
    done = run_runner(workspace, "mkdir -p build && echo x > build/out.txt")
    assert done.returncode == 0, done.stderr.decode()
    assert appeared_paths.NOTE_START.encode() not in done.stderr


def test_a_control_link_replaced_by_a_real_directory_counts_as_appeared(tmp_path):
    workspace = workspace_with_linked_claude(tmp_path)
    before = appeared_paths.snapshot(str(workspace), ())
    (workspace / ".claude").unlink()
    (workspace / ".claude").mkdir()
    assert appeared_paths.appeared(before, appeared_paths.snapshot(str(workspace), ())) == [".claude"]


def test_a_new_git_directory_at_the_root_counts_as_appeared(tmp_path):
    before = appeared_paths.snapshot(str(tmp_path), ())
    (tmp_path / ".git").mkdir()
    assert appeared_paths.appeared(before, appeared_paths.snapshot(str(tmp_path), ())) == [".git"]


def test_the_shadow_names_of_a_held_module_are_its_package_and_its_extension_modules():
    names = appeared_paths.shadow_names(["pkg/auth.py", "pkg/__init__.py", "held_directory/", "notes.txt"])
    assert names[0] == "pkg/auth" and all(name.startswith("pkg/auth.") for name in names[1:])
    assert any(name.endswith(".so") for name in names)


def test_the_appeared_note_is_read_as_its_own_observation_kind():
    line = appeared_paths.note(["a", "b", "c", "d", "e", "f"])
    assert line.endswith(b"\n") and b"and 1 more" in line
    assert list(signal_kinds(line)) == ["appeared"]
    assert appeared_paths.note([]) == b""
