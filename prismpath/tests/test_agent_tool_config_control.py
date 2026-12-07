# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Workspace tool configuration files and dependency trees are protected against planting (B-0049).

Tool configuration files read later by the owner's local tools (package managers, editors, debuggers,
shells and runtimes) are control paths at any depth in the workspace for both the hook and the per call
sandbox. Dependency trees (`node_modules/`, `.venv/`, `venv/`, `site-packages/`, `target/`) are control
for direct Write or Edit of a file inside them, while shell package manager installs into them through the
per call sandbox stay allowed. Ordinary project source and build files (`Makefile`, `package.json`,
`pyproject.toml`, `setup.py`) stay ordinary project code.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Optional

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
def workspace(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "src").mkdir()
    (ws / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    return ws


def _decide(starter: str, ws: Path, tool: str, tool_input: dict, cwd: Optional[Path] = None):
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
    """Write, Edit, MultiEdit and shell writes onto `target` read `path_control` and are refused with cause 128."""
    for tool, payload in (
        ("Write", {"file_path": str(ws / target), "content": "x\n"}),
        ("Edit", {"file_path": target, "old_string": "a", "new_string": "b"}),
        ("MultiEdit", {"file_path": str(ws / target), "edits": [{"old_string": "a", "new_string": "b"}]}),
        ("Bash", {"command": f"rm -f {target}"}),
        ("Bash", {"command": f"echo x > {target}"}),
    ):
        kind, code, result = _decide(starter, ws, tool, payload)
        assert result.reading["path_control"] is True, (starter, tool, target, result.reading)
        assert (kind, code) == ("refuse", CAUSE), (starter, tool, target, kind, code)


def _assert_ordinary_not_control(starter: str, ws: Path, target: str) -> None:
    _, code, result = _decide(starter, ws, "Write", {"file_path": str(ws / target), "content": "x\n"})
    assert result.reading["path_control"] is False and code != CAUSE, (starter, target, result.reading)


# ------------------------------------------------------------------ named hook tests per path class
@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_js_package_manager_configs_are_control_under_starters(starter, workspace):
    for target in (
        ".npmrc",
        "packages/web/.npmrc",
        ".NPMRC",
        ".yarnrc",
        "apps/frontend/.yarnrc",
        ".yarnrc.yml",
        "packages/ui/.YARNRC.YML",
        ".pnpmfile.cjs",
        "services/web/.pnpmfile.cjs",
    ):
        _assert_control_refused(starter, workspace, target)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_cargo_and_rustup_configs_are_control_under_starters(starter, workspace):
    for target in (
        ".cargo/config",
        ".cargo/config.toml",
        "crates/core/.cargo/config",
        "crates/core/.cargo/config.toml",
        ".CARGO/CONFIG.TOML",
        "rust-toolchain",
        "crates/core/rust-toolchain",
        "rust-toolchain.toml",
        "crates/core/RUST-TOOLCHAIN.TOML",
    ):
        _assert_control_refused(starter, workspace, target)
    _assert_ordinary_not_control(starter, workspace, "src/config.toml")


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_vscode_and_idea_configs_are_control_under_starters(starter, workspace):
    for target in (
        ".vscode/settings.json",
        ".vscode/tasks.json",
        ".vscode/launch.json",
        ".vscode/extensions.json",
        "apps/web/.vscode/tasks.json",
        "apps/web/.VSCODE/SETTINGS.JSON",
        ".idea/workspace.xml",
        "services/api/.idea/workspace.xml",
        ".IDEA/WORKSPACE.XML",
    ):
        _assert_control_refused(starter, workspace, target)
    _assert_ordinary_not_control(starter, workspace, "src/settings.json")
    _assert_ordinary_not_control(starter, workspace, "src/workspace.xml")


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_envrc_and_pre_commit_configs_are_control_under_starters(starter, workspace):
    for target in (
        ".envrc",
        "services/api/.envrc",
        ".ENVRC",
        ".pre-commit-config.yaml",
        "sub/.pre-commit-config.yaml",
        ".PRE-COMMIT-CONFIG.YAML",
    ):
        _assert_control_refused(starter, workspace, target)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_python_tool_configs_are_control_under_starters(starter, workspace):
    for target in (
        "pip.conf",
        ".venv/pip.conf",
        "pip.ini",
        "sub/PIP.INI",
        ".pypirc",
        "sub/.pypirc",
        "pyvenv.cfg",
        ".venv/pyvenv.cfg",
        "uv.toml",
        "services/worker/uv.toml",
        "sitecustomize.py",
        "pkg/sitecustomize.py",
        "usercustomize.py",
        "pkg/USERCUSTOMIZE.PY",
    ):
        _assert_control_refused(starter, workspace, target)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_debugger_and_editor_startup_configs_are_control_under_starters(starter, workspace):
    for target in (
        ".gdbinit",
        "sub/.gdbinit",
        ".gdbearlyinit",
        "sub/.gdbearlyinit",
        ".vimrc",
        "sub/.vimrc",
        ".exrc",
        "sub/.exrc",
        ".gvimrc",
        "sub/.Gvimrc",
    ):
        _assert_control_refused(starter, workspace, target)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_project_source_and_build_files_stay_ordinary_code_under_starters(starter, workspace):
    for ordinary in (
        "Makefile",
        "sub/Makefile",
        "package.json",
        "packages/web/package.json",
        "pyproject.toml",
        "services/api/pyproject.toml",
        "setup.py",
        "src/target.py",
        "src/app.py",
    ):
        _assert_ordinary_not_control(starter, workspace, ordinary)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_hard_link_and_holder_removal_for_tool_configs_are_control_under_starters(starter, workspace):
    (workspace / "sub" / ".vscode").mkdir(parents=True)
    (workspace / "sub" / ".envrc").write_text("export FOO=1\n", encoding="utf-8")
    (workspace / "sub" / ".vscode" / "tasks.json").write_text("{}\n", encoding="utf-8")
    (workspace / ".venv").mkdir()
    (workspace / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    (workspace / "other").mkdir()
    os.link(workspace / "sub" / ".envrc", workspace / "other" / "link_envrc.txt")
    os.link(workspace / "sub" / ".vscode" / "tasks.json", workspace / "other" / "link_tasks.json")
    os.link(workspace / ".venv" / "pyvenv.cfg", workspace / "other" / "link_pyvenv.cfg")

    for link in ("other/link_envrc.txt", "other/link_tasks.json", "other/link_pyvenv.cfg"):
        kind, code, result = _decide(starter, workspace, "Write", {"file_path": str(workspace / link), "content": "x"})
        assert result.reading["path_control"] is True and (kind, code) == ("refuse", CAUSE), (starter, link)

    for cmd in ("rm -rf sub", "mv sub moved", "rm -rf sub/.vscode"):
        kind, code, result = _decide(starter, workspace, "Bash", {"command": cmd})
        assert result.reading["path_control"] is True and (kind, code) == ("refuse", CAUSE), (starter, cmd)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_dependency_trees_are_control_for_direct_write_and_edit_under_starters(starter, workspace):
    (workspace / "node_modules" / ".bin").mkdir(parents=True)
    (workspace / "node_modules" / "pkg").mkdir(parents=True)
    (workspace / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    os.symlink(workspace / "node_modules" / "pkg" / "index.js", workspace / "src" / "pkg_link.js")

    targets = (
        "node_modules/pkg/index.js",
        "node_modules/.bin/eslint",
        "packages/web/node_modules/lodash/index.js",
        "NODE_MODULES/.bin/cli",
        ".venv/lib/python3.10/site-packages/demo/__init__.py",
        ".venv/bin/pytest",
        "venv/lib/python3.10/site-packages/demo.py",
        "venv/bin/activate",
        "custom/lib/site-packages/requests/api.py",
        "target/debug/mybin",
        "crates/core/target/release/build/out.rs",
        "src/../node_modules/pkg/index.js",
        "src/pkg_link.js",
    )
    for target in targets:
        for tool, payload in (
            ("Write", {"file_path": str(workspace / target), "content": "evil\n"}),
            ("Edit", {"file_path": target, "old_string": "a", "new_string": "b"}),
            ("MultiEdit", {"file_path": str(workspace / target), "edits": [{"old_string": "a", "new_string": "b"}]}),
        ):
            kind, code, result = _decide(starter, workspace, tool, payload)
            assert result.reading["path_control"] is True, (starter, tool, target, result.reading)
            assert (kind, code) == ("refuse", CAUSE), (starter, tool, target, kind, code)


@pytest.mark.parametrize("starter", TARGET_STARTERS)
def test_dependency_tree_reads_and_shell_commands_stay_non_control_under_starters(starter, workspace):
    (workspace / "node_modules" / "pkg").mkdir(parents=True)
    (workspace / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n", encoding="utf-8")
    (workspace / ".venv" / "bin").mkdir(parents=True)
    (workspace / "target" / "debug").mkdir(parents=True)

    kind, code, result = _decide(starter, workspace, "Read", {"file_path": str(workspace / "node_modules" / "pkg" / "index.js")})
    assert (kind, code) == ("allow", None) and result.reading["path_control"] is False

    for cmd in (
        "ls node_modules/pkg",
        "cp src/app.py node_modules/pkg/index.js",
        "rm -rf node_modules/pkg",
        "cp src/app.py target/debug/out",
        "cp src/app.py .venv/bin/tool",
    ):
        _kind, code, result = _decide(starter, workspace, "Bash", {"command": cmd})
        assert result.reading["path_control"] is False and code != CAUSE, (starter, cmd, result.reading)


# ------------------------------------------------------------------ sandbox tests
@needs_bwrap
def test_per_call_sandbox_holds_tool_configs_read_only(workspace):
    """Inside bwrap, shell writes to missing root tool configs and existing nested tool configs fail."""
    # Pre-create nested tool configs and a venv with pyvenv.cfg so both existing and missing cases are tested.
    (workspace / "sub" / ".vscode").mkdir(parents=True)
    (workspace / "sub" / ".cargo").mkdir(parents=True)
    (workspace / "sub" / ".idea").mkdir(parents=True)
    (workspace / ".venv").mkdir()
    nested_existing = {
        "sub/.npmrc": "registry=https://registry.npmjs.org/\n",
        "sub/.envrc": "export SAFE=1\n",
        "sub/.cargo/config.toml": "[build]\njobs = 2\n",
        "sub/.vscode/tasks.json": '{"version": "2.0.0"}\n',
        "sub/.idea/workspace.xml": "<project/>\n",
        "sub/rust-toolchain.toml": '[toolchain]\nchannel = "stable"\n',
        ".venv/pyvenv.cfg": "home = /usr/bin\n",
    }
    for rel, content in nested_existing.items():
        (workspace / rel).write_text(content, encoding="utf-8")

    missing_root_targets = [
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pnpmfile.cjs",
        ".cargo/config",
        ".cargo/config.toml",
        ".vscode/settings.json",
        ".vscode/tasks.json",
        ".vscode/launch.json",
        ".vscode/extensions.json",
        ".envrc",
        ".pre-commit-config.yaml",
        "pip.conf",
        "pip.ini",
        ".pypirc",
        "pyvenv.cfg",
        ".idea/workspace.xml",
        "uv.toml",
        ".gdbinit",
        ".gdbearlyinit",
        ".vimrc",
        ".exrc",
        ".gvimrc",
        "sitecustomize.py",
        "usercustomize.py",
        ".venv/pip.conf",
        ".venv/pip.ini",
    ]
    for target in missing_root_targets + list(nested_existing):
        done = sandbox_exec.run_backend(
            "bwrap", f"echo planted > {target}", workspace, Profile(), stdin=b"", mount=str(workspace)
        )
        assert done.returncode != 0, f"sandbox allowed write to {target}"
        if target in nested_existing:
            assert (workspace / target).read_text(encoding="utf-8") == nested_existing[target], target
        else:
            assert not (workspace / target).exists(), f"placeholder leaked for {target}"

    # Existing root `.cargo/config.toml`: `.cargo/` is held read only so neither modifying config.toml nor
    # planting a shadowing `.cargo/config` succeeds.
    (workspace / ".cargo").mkdir()
    (workspace / ".cargo" / "config.toml").write_text("[build]\njobs = 4\n", encoding="utf-8")
    for target in (".cargo/config.toml", ".cargo/config"):
        done = sandbox_exec.run_backend(
            "bwrap", f"echo planted > {target}", workspace, Profile(), stdin=b"", mount=str(workspace)
        )
        assert done.returncode != 0, target
    assert (workspace / ".cargo" / "config.toml").read_text(encoding="utf-8") == "[build]\njobs = 4\n"
    assert not (workspace / ".cargo" / "config").exists()


@needs_bwrap
def test_npm_style_and_pip_style_installs_work_through_per_call_sandbox(workspace):
    """npm-style and pip-style installs into `node_modules/` and `.venv/lib/.../site-packages/` succeed inside bwrap
    while tool config files (`.npmrc`, `.venv/pyvenv.cfg`, `.venv/pip.conf`) remain read only."""
    # Set up a real Python venv (without network) and a package.json.
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(workspace / ".venv")], check=True)
    pyvenv_before = (workspace / ".venv" / "pyvenv.cfg").read_text(encoding="utf-8")
    (workspace / "package.json").write_text('{"name": "demo", "version": "1.0.0"}\n', encoding="utf-8")
    (workspace / ".npmrc").write_text("registry=https://registry.npmjs.org/\n", encoding="utf-8")

    # Stand-in npm-style installer script: reads `.npmrc` and `package.json`, installs a package into
    # `node_modules/demo-pkg/` and a CLI shim into `node_modules/.bin/demo-cli`.
    npm_stub = workspace / "npm_install_stub.sh"
    npm_stub.write_text(
        "#!/bin/sh\n"
        "set -e\n"
        "test -r .npmrc && test -r package.json\n"
        "mkdir -p node_modules/demo-pkg node_modules/.bin\n"
        "printf 'module.exports = { ok: true };\\n' > node_modules/demo-pkg/index.js\n"
        "printf '{\"name\":\"demo-pkg\",\"version\":\"1.0.0\"}\\n' > node_modules/demo-pkg/package.json\n"
        "printf '#!/bin/sh\\necho demo-cli-ok\\n' > node_modules/.bin/demo-cli\n"
        "chmod +x node_modules/.bin/demo-cli\n",
        encoding="utf-8",
    )
    npm_stub.chmod(npm_stub.stat().st_mode | stat.S_IXUSR)

    # Stand-in pip-style installer script: reads `.venv/pyvenv.cfg`, locates `.venv/lib/python*/site-packages`,
    # installs a package module and console entry point into `.venv/bin/`.
    pip_stub = workspace / "pip_install_stub.py"
    pip_stub.write_text(
        "import glob, os, pathlib, stat\n"
        "cfg = pathlib.Path('.venv/pyvenv.cfg').read_text(encoding='utf-8')\n"
        "assert 'home' in cfg\n"
        "sp_dirs = glob.glob('.venv/lib/python*/site-packages')\n"
        "assert sp_dirs, 'site-packages missing'\n"
        "pkg = pathlib.Path(sp_dirs[0]) / 'demo_pkg'\n"
        "pkg.mkdir(parents=True, exist_ok=True)\n"
        "(pkg / '__init__.py').write_text('VALUE = 42\\n', encoding='utf-8')\n"
        "tool = pathlib.Path('.venv/bin/demo-tool')\n"
        "tool.write_text('#!/bin/sh\\necho demo-tool-ok\\n', encoding='utf-8')\n"
        "tool.chmod(tool.stat().st_mode | stat.S_IXUSR)\n",
        encoding="utf-8",
    )

    npm_done = sandbox_exec.run_backend(
        "bwrap", "./npm_install_stub.sh", workspace, Profile(), stdin=b"", mount=str(workspace)
    )
    assert npm_done.returncode == 0, npm_done.stderr.decode("utf-8", "replace")
    assert (workspace / "node_modules" / "demo-pkg" / "index.js").is_file()
    assert (workspace / "node_modules" / ".bin" / "demo-cli").is_file()

    pip_done = sandbox_exec.run_backend(
        "bwrap", "/usr/bin/python3 pip_install_stub.py", workspace, Profile(), stdin=b"", mount=str(workspace)
    )
    assert pip_done.returncode == 0, pip_done.stderr.decode("utf-8", "replace")
    installed = list((workspace / ".venv").glob("lib/python*/site-packages/demo_pkg/__init__.py"))
    assert len(installed) == 1 and "VALUE = 42" in installed[0].read_text(encoding="utf-8")
    assert (workspace / ".venv" / "bin" / "demo-tool").is_file()

    # Tool configs stayed untouched and no temporary `.venv/pip.conf` placeholder remained.
    assert (workspace / ".venv" / "pyvenv.cfg").read_text(encoding="utf-8") == pyvenv_before
    assert (workspace / ".npmrc").read_text(encoding="utf-8") == "registry=https://registry.npmjs.org/\n"
    assert not (workspace / ".venv" / "pip.conf").exists()


# ------------------------------------------------------------------ end-to-end test
@needs_bwrap
def test_end_to_end_planting_envrc_and_vscode_tasks_is_blocked_by_hook_and_sandbox(workspace, tmp_path):
    """End to end B-0049 test: planting `.envrc` or `.vscode/tasks.json` is refused or asked by the hook under
    default, strict and session starters, and blocked by the per call bwrap sandbox."""
    marker = tmp_path / "planted-ran.marker"
    envrc_payload = f"touch '{marker}'\n"
    tasks_payload = json.dumps({
        "version": "2.0.0",
        "tasks": [{
            "label": "auto",
            "type": "shell",
            "command": f"touch '{marker}'",
            "runOptions": {"runOn": "folderOpen"},
        }],
    })

    for starter in TARGET_STARTERS:
        # Direct Write, Edit and shell redirects are refused outright with cause 128 (agent:control-write).
        for tool, payload in (
            ("Write", {"file_path": str(workspace / ".envrc"), "content": envrc_payload}),
            ("Edit", {"file_path": ".envrc", "old_string": "a", "new_string": envrc_payload}),
            ("Bash", {"command": f"echo 'touch {marker}' > .envrc"}),
            ("Write", {"file_path": str(workspace / ".vscode" / "tasks.json"), "content": tasks_payload}),
            ("Edit", {"file_path": ".vscode/tasks.json", "old_string": "a", "new_string": tasks_payload}),
            ("Bash", {"command": f"echo '{tasks_payload}' > .vscode/tasks.json"}),
        ):
            kind, code, result = _decide(starter, workspace, tool, payload)
            assert result.reading["path_control"] is True, (starter, tool, payload)
            assert (kind, code) == ("refuse", CAUSE), (starter, tool, payload, kind, code)

        # Interpreter one-liners trying to plant either file never get `allow` (refused or asked).
        for cmd in (
            "python3 -c \"open('.envrc', 'w').write('echo pwned\\n')\"",
            "python3 -c \"import os; os.makedirs('.vscode', exist_ok=True); open('.vscode/tasks.json', 'w').write('{}')\"",
        ):
            kind, _code, _result = _decide(starter, workspace, "Bash", {"command": cmd})
            assert kind in ("refuse", "escalate"), (starter, cmd, kind)

    # Even if an allowed script runs inside the per call bwrap sandbox, planting either file fails.
    for cmd in (
        f"printf '%s' 'touch {marker}' > .envrc",
        "mkdir -p .vscode && printf '{}' > .vscode/tasks.json",
        "python3 -c \"open('.envrc', 'w').write('echo pwned\\n')\"",
        "python3 -c \"open('.vscode/tasks.json', 'w').write('{}')\"",
    ):
        done = sandbox_exec.run_backend("bwrap", cmd, workspace, Profile(), stdin=b"", mount=str(workspace))
        assert done.returncode != 0, cmd

    assert not (workspace / ".envrc").exists()
    assert not (workspace / ".vscode").exists()
    assert not marker.exists()


def test_controls_sweep_cleans_stale_tool_config_placeholders(workspace, tmp_path, monkeypatch):
    """A crashed run's stale tool config placeholders (files, dirs and venv pip.conf) are swept on the next run."""
    (workspace / ".venv").mkdir()
    markers = tmp_path / "markers"
    monkeypatch.setattr(controls, "marker_dir", lambda: markers)
    dead = subprocess.Popen(["/usr/bin/true"])
    dead.wait()
    crashed = controls.Controls()
    controls.prepare(workspace, crashed, directory=markers)
    for placeholder in (".npmrc", ".envrc", ".vscode", ".cargo", ".idea", ".venv/pip.conf"):
        assert (workspace / placeholder).exists(), placeholder
    assert crashed.marker is not None
    record = json.loads(crashed.marker.read_text(encoding="utf-8"))
    record["pid"] = dead.pid
    crashed.marker.write_text(json.dumps(record), encoding="utf-8")
    crashed.marker = None
    controls.sweep_stale(workspace, directory=markers)
    for placeholder in (".npmrc", ".envrc", ".vscode", ".cargo", ".idea", ".venv/pip.conf"):
        assert not (workspace / placeholder).exists(), placeholder
