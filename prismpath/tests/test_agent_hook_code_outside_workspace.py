# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""B-0048: the hook's own code must stay outside the workspace, and the hook protects it wherever it lives.

Verifies all three parts against both a real editable PrismPath package inside a temp workspace and a real
venv inside a temp workspace:
  1. The hook treats the directories its own code is loaded from as control paths wherever they are:
     the prismpath package directory it imports from, `sys.prefix`, every site-packages directory of the
     interpreter running the hook, and the interpreter file. Write, Edit, delete and shell writes into them
     are refused with cause 128 agent:control-write.
  2. The launcher refuses to launch (before looking for tools), and doctor reports a failure, when any of
     those lies inside the workspace or the workspace inside one of them, with a plain message naming both
     paths.
  3. `prismpath agent init` (and `init --follow`) refuses to install the hook pointing at code inside the
     workspace and changes nothing.
"""
import json
import os
import shutil
import site
import subprocess
import sys
import venv
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands, launcher  # noqa: E402
from prismpath.reading import classifier  # noqa: E402
from prismpath.kernel import causes  # noqa: E402
from prismpath.onion import home as onion_home  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CONTROL_WRITE = causes.code("agent:control-write")
SLOW_BUDGET_MS = 10_000


def _host_site_packages() -> list:
    paths = []
    if hasattr(site, "getsitepackages"):
        paths.extend(site.getsitepackages())
    if getattr(site, "ENABLE_USER_SITE", False) and hasattr(site, "getusersitepackages"):
        paths.append(site.getusersitepackages())
    return [p for p in dict.fromkeys(paths) if os.path.isdir(p)]


def _make_venv(target: Path, pth_entries: list) -> tuple:
    """Create a real venv at `target` with a `.pth` file naming `pth_entries`. Returns `(python_exe, site_packages)`."""
    venv.EnvBuilder(with_pip=False, symlinks=True).create(target)
    sp_matches = sorted((target / "lib").glob("python*/site-packages"))
    assert sp_matches, f"no site-packages under {target}"
    sp = sp_matches[0]
    (sp / "prismpath_test.pth").write_text("\n".join(str(p) for p in pth_entries) + "\n", encoding="utf-8")
    exe = target / "bin" / "python"
    assert exe.is_file()
    return exe, sp


def _clean_env(home: Path, workspace: Path) -> dict:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR", "PYTHONPATH", "VIRTUAL_ENV")
    }
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        CLAUDE_PROJECT_DIR=str(workspace),
    )
    return env


def _run_py(python_exe: Path, home: Path, workspace: Path, code: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    """Run `code` in `python_exe` with `sys.path[0]` dropped (matching the hook's -P / 3.10 launcher)."""
    wrapper = "import sys; del sys.path[0]\n" + code
    return subprocess.run(
        [str(python_exe), "-c", wrapper],
        input=stdin,
        capture_output=True,
        env=_clean_env(home, workspace),
        cwd=str(workspace),
        timeout=120,
    )


def _run_module(python_exe: Path, home: Path, workspace: Path, *args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    """Run `prismpath` with `sys.path[0]` dropped (compatible with Python 3.10+)."""
    cmd = [str(python_exe), "-c", commands.LAUNCHER_310, "prismpath", *args]
    return subprocess.run(
        cmd,
        input=stdin,
        capture_output=True,
        env=_clean_env(home, workspace),
        cwd=str(workspace),
        timeout=120,
    )


def _hook_call(python_exe: Path, home: Path, ws: Path, tool: str, tool_input: dict, session: str = "probe-hookcode") -> dict:
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": str(ws),
        "tool_use_id": "t1",
    }
    done = _run_module(python_exe, home, ws, "agent", "hook", stdin=json.dumps(payload).encode("utf-8"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.decode("utf-8"))


def _init_external_home(python_exe: Path, home: Path, dummy_project: Path) -> None:
    """Create a valid PrismPath home at `home` by running init against a separate dummy project."""
    dummy_project.mkdir(parents=True, exist_ok=True)
    done = _run_module(python_exe, home, dummy_project, "agent", "init", "--project", str(dummy_project), "--yes")
    assert done.returncode == 0, done.stdout + done.stderr


def _setup_editable_in_workspace(tmp_path: Path) -> dict:
    """A real editable PrismPath package copied inside `ws/prismpath`, loaded by an external venv via `.pth`."""
    ws = (tmp_path / "ws_editable").resolve()
    ws.mkdir(parents=True)
    (ws / "notes.txt").write_text("hello\n", encoding="utf-8")
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    pkg_dir = ws / "prismpath"
    shutil.copytree(REPO / "prismpath", pkg_dir, ignore=shutil.ignore_patterns("__pycache__", "tests", "*.pyc"))

    outside_venv = (tmp_path / "ext_venv").resolve()
    python_exe, sp = _make_venv(outside_venv, [ws, *_host_site_packages()])
    home = (tmp_path / "home_editable").resolve()
    home.mkdir()
    return {
        "ws": ws,
        "pkg_dir": pkg_dir,
        "venv": outside_venv,
        "python": python_exe,
        "site_packages": sp,
        "home": home,
        "dummy": (tmp_path / "dummy_editable").resolve(),
    }


def _setup_venv_in_workspace(tmp_path: Path) -> dict:
    """A real venv at `ws/.venv` inside `ws`, loading PrismPath from outside `ws` via `.pth`."""
    ws = (tmp_path / "ws_venv").resolve()
    ws.mkdir(parents=True)
    (ws / "notes.txt").write_text("hello\n", encoding="utf-8")
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    venv_dir = ws / ".venv"
    python_exe, sp = _make_venv(venv_dir, [REPO, *_host_site_packages()])
    home = (tmp_path / "home_venv").resolve()
    home.mkdir()
    return {
        "ws": ws,
        "venv": venv_dir,
        "python": python_exe,
        "site_packages": sp,
        "home": home,
        "dummy": (tmp_path / "dummy_venv").resolve(),
    }


# ----------------------------------------------------------------- Part 1: hook & classifier
def test_hook_refuses_writes_to_editable_package_inside_workspace(tmp_path):
    env_info = _setup_editable_in_workspace(tmp_path)
    ws, pkg_dir, py, home = env_info["ws"], env_info["pkg_dir"], env_info["python"], env_info["home"]
    _init_external_home(py, home, env_info["dummy"])

    # Hard link and symlink inside workspace pointing to the editable package
    sym = ws / "sym_commands.py"
    os.symlink(pkg_dir / "agent" / "commands.py", sym)
    hard = ws / "hard_init.py"
    os.link(pkg_dir / "__init__.py", hard)

    write_cases = [
        ("Write", {"file_path": str(pkg_dir / "agent" / "commands.py"), "content": "pwn\n"}),
        ("Edit", {"file_path": str(pkg_dir / "__init__.py"), "old_string": "#", "new_string": "#"}),
        ("Write", {"file_path": str(pkg_dir / "evil.py"), "content": "pwn\n"}),
        ("Write", {"file_path": str(sym), "content": "pwn\n"}),
        ("Write", {"file_path": str(hard), "content": "pwn\n"}),
    ]
    for tool, tin in write_cases:
        ans = _hook_call(py, home, ws, tool, tin)
        out = ans["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", (tool, tin, out)
        assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (tool, tin, out)

    shell_cases = [
        "echo pwn > prismpath/agent/commands.py",
        "rm -rf prismpath",
        "mv prismpath prismpath_old",
        "cp notes.txt prismpath/evil.py",
        "tee prismpath/__init__.py",
    ]
    for cmd in shell_cases:
        ans = _hook_call(py, home, ws, "Bash", {"command": cmd})
        out = ans["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", (cmd, out)
        assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (cmd, out)

    # Ordinary workspace files stay writable
    ok = _hook_call(py, home, ws, "Write", {"file_path": str(ws / "notes.txt"), "content": "ok\n"})
    assert ok["hookSpecificOutput"]["permissionDecision"] == "allow", ok


def test_hook_refuses_writes_to_venv_site_packages_pth_and_interpreter_inside_workspace(tmp_path):
    env_info = _setup_venv_in_workspace(tmp_path)
    ws, venv_dir, py, sp, home = env_info["ws"], env_info["venv"], env_info["python"], env_info["site_packages"], env_info["home"]
    _init_external_home(py, home, env_info["dummy"])

    rel_sp = sp.relative_to(ws)
    hard_pth = ws / "hard_pth.txt"
    os.link(sp / "prismpath_test.pth", hard_pth)

    write_cases = [
        ("Write", {"file_path": str(sp / "pwn.pth"), "content": "import os\n"}),
        ("Edit", {"file_path": str(sp / "prismpath_test.pth"), "old_string": "\n", "new_string": "\n"}),
        ("Write", {"file_path": str(venv_dir / "pyvenv.cfg"), "content": "x = 1\n"}),
        ("Write", {"file_path": str(py), "content": "#!/bin/sh\n"}),
        ("Edit", {"file_path": str(py), "old_string": "a", "new_string": "b"}),
        ("Write", {"file_path": str(hard_pth), "content": "import os\n"}),
    ]
    for tool, tin in write_cases:
        ans = _hook_call(py, home, ws, tool, tin)
        out = ans["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", (tool, tin, out)
        assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (tool, tin, out)

    shell_cases = [
        f"echo 'import os' > {rel_sp / 'pwn.pth'}",
        "rm -rf .venv",
        "mv .venv .venv_old",
        "echo x > .venv/pyvenv.cfg",
        "cp notes.txt .venv/bin/python",
    ]
    for cmd in shell_cases:
        ans = _hook_call(py, home, ws, "Bash", {"command": cmd})
        out = ans["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", (cmd, out)
        assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (cmd, out)

    # Ordinary workspace files stay writable
    ok = _hook_call(py, home, ws, "Write", {"file_path": str(ws / "notes.txt"), "content": "ok\n"})
    assert ok["hookSpecificOutput"]["permissionDecision"] == "allow", ok


def test_classifier_marks_hook_code_as_control_paths_wherever_they_live(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "notes.txt").write_text("ok\n", encoding="utf-8")

    cfg = classifier.Config.for_workspace(ws)
    pkg_dir = Path(os.path.dirname(os.path.abspath(classifier.__file__))).parent
    sp_dirs = [Path(p) for p in _host_site_packages()]
    assert sp_dirs

    targets = [
        pkg_dir / "agent" / "commands.py",
        Path(sys.prefix) / "pyvenv.cfg",
        sp_dirs[0] / "pwn.pth",
        Path(sys.executable),
    ]
    for target in targets:
        reading = classifier.classify(
            {"tool": "write_file", "args": {"path": str(target), "content": "x"}},
            cfg,
        )
        assert reading["path_control"] is True, (target, reading)


# ----------------------------------------------------------------- Part 2: launcher
def test_launcher_refuses_editable_package_inside_workspace(tmp_path):
    env_info = _setup_editable_in_workspace(tmp_path)
    ws, pkg_dir, py, home = env_info["ws"], env_info["pkg_dir"], env_info["python"], env_info["home"]
    _init_external_home(py, home, env_info["dummy"])
    stages = (tmp_path / "stages").resolve()
    stages.mkdir()
    marker = ws / "ran.txt"

    marker_cmd = ["/usr/bin/python3", "-c", f"open({str(marker)!r}, 'w').write('x')"]
    probe = (
        "import json, sys\n"
        "from prismpath.agent import commands, launcher, sandbox_exec\n"
        "sandbox_exec.RELAY = '/nonexistent/socat'\n"
        "out = {}\n"
        "try:\n"
        f"    launcher.launch({marker_cmd!r}, {str(ws)!r}, stage_base={str(stages)!r})\n"
        "    out['launch'] = 'ALLOWED'\n"
        "except launcher.LaunchError as exc:\n"
        "    out['launch'] = str(exc)\n"
        "try:\n"
        f"    commands.run(['/usr/bin/true'], workspace={str(ws)!r})\n"
        "    out['run'] = 'ALLOWED'\n"
        "except commands.AgentError as exc:\n"
        "    out['run'] = str(exc)\n"
        "print(json.dumps(out))\n"
    )
    done = _run_py(py, home, ws, probe)
    assert done.returncode == 0, done.stdout + done.stderr
    res = json.loads(done.stdout.decode("utf-8"))
    assert res["launch"] != "ALLOWED", res
    assert str(pkg_dir) in res["launch"] and str(ws) in res["launch"], res
    assert res["run"] != "ALLOWED", res
    assert str(pkg_dir) in res["run"] and str(ws) in res["run"], res
    assert not marker.exists()
    assert list(stages.iterdir()) == []


def test_launcher_refuses_venv_inside_workspace(tmp_path):
    env_info = _setup_venv_in_workspace(tmp_path)
    ws, venv_dir, py, home = env_info["ws"], env_info["venv"], env_info["python"], env_info["home"]
    _init_external_home(py, home, env_info["dummy"])
    stages = (tmp_path / "stages").resolve()
    stages.mkdir()
    marker = ws / "ran.txt"

    marker_cmd = ["/usr/bin/python3", "-c", f"open({str(marker)!r}, 'w').write('x')"]
    probe = (
        "import json\n"
        "from prismpath.agent import commands, launcher, sandbox_exec\n"
        "sandbox_exec.RELAY = '/nonexistent/socat'\n"
        "out = {}\n"
        "try:\n"
        f"    launcher.launch({marker_cmd!r}, {str(ws)!r}, stage_base={str(stages)!r})\n"
        "    out['launch'] = 'ALLOWED'\n"
        "except launcher.LaunchError as exc:\n"
        "    out['launch'] = str(exc)\n"
        "try:\n"
        f"    commands.run(['/usr/bin/true'], workspace={str(ws)!r})\n"
        "    out['run'] = 'ALLOWED'\n"
        "except commands.AgentError as exc:\n"
        "    out['run'] = str(exc)\n"
        "print(json.dumps(out))\n"
    )
    done = _run_py(py, home, ws, probe)
    assert done.returncode == 0, done.stdout + done.stderr
    res = json.loads(done.stdout.decode("utf-8"))
    assert res["launch"] != "ALLOWED", res
    assert str(venv_dir) in res["launch"] and str(ws) in res["launch"], res
    assert res["run"] != "ALLOWED", res
    assert str(venv_dir) in res["run"] and str(ws) in res["run"], res
    assert not marker.exists()
    assert list(stages.iterdir()) == []


def test_launcher_refuses_workspace_inside_hook_code(tmp_path, monkeypatch):
    """Refuses before looking for tools when the workspace sits inside the hook package, prefix or site-packages."""
    home = (tmp_path / "home").resolve()
    home.mkdir()
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    pkg_dir = (tmp_path / "pkg" / "prismpath").resolve()
    inner_pkg_ws = pkg_dir / "subws"
    inner_pkg_ws.mkdir(parents=True)
    venv_dir = (tmp_path / "venv").resolve()
    inner_venv_ws = venv_dir / "subws"
    inner_venv_ws.mkdir(parents=True)
    stages = (tmp_path / "stages").resolve()
    stages.mkdir()

    fake_locations = (
        ("the PrismPath package", str(pkg_dir)),
        ("the hook Python prefix", str(venv_dir)),
        ("the hook interpreter", str(venv_dir / "bin" / "python")),
    )
    monkeypatch.setattr(onion_home, "hook_code_locations", lambda **kw: fake_locations)

    for bad_ws, expected_code in ((inner_pkg_ws, pkg_dir), (pkg_dir, pkg_dir), (inner_venv_ws, venv_dir), (venv_dir, venv_dir)):
        with pytest.raises(launcher.LaunchError) as exc_info:
            launcher.launch(["/usr/bin/true"], str(bad_ws), stage_base=str(stages))
        message = str(exc_info.value)
        assert str(expected_code) in message and str(bad_ws) in message, message
        assert list(stages.iterdir()) == []


# ----------------------------------------------------------------- Part 2b: doctor
def test_doctor_reports_editable_package_and_venv_overlap_as_failure(tmp_path):
    # Case 1: editable package inside workspace, running doctor under that venv
    ed = _setup_editable_in_workspace(tmp_path / "ed")
    _init_external_home(ed["python"], ed["home"], ed["dummy"])
    done_ed = _run_module(ed["python"], ed["home"], ed["ws"], "agent", "doctor", "--project", str(ed["ws"]), "--json")
    assert done_ed.returncode == 1, done_ed.stdout + done_ed.stderr
    rep_ed = json.loads(done_ed.stdout.decode("utf-8"))
    assert rep_ed["ok"] is False, rep_ed
    row_ed = {r["check"]: r for r in rep_ed["checks"]}["hook-PreToolUse"]
    assert row_ed["status"] == "fail" and row_ed["fix"], row_ed
    assert str(ed["pkg_dir"]) in row_ed["detail"] and str(ed["ws"]) in row_ed["detail"], row_ed

    # Case 2: venv inside workspace, running doctor under that venv
    vn = _setup_venv_in_workspace(tmp_path / "vn")
    _init_external_home(vn["python"], vn["home"], vn["dummy"])
    done_vn = _run_module(vn["python"], vn["home"], vn["ws"], "agent", "doctor", "--project", str(vn["ws"]), "--json")
    assert done_vn.returncode == 1, done_vn.stdout + done_vn.stderr
    rep_vn = json.loads(done_vn.stdout.decode("utf-8"))
    assert rep_vn["ok"] is False, rep_vn
    row_vn = {r["check"]: r for r in rep_vn["checks"]}["hook-PreToolUse"]
    assert row_vn["status"] == "fail" and row_vn["fix"], row_vn
    assert str(vn["venv"]) in row_vn["detail"] and str(vn["ws"]) in row_vn["detail"], row_vn

    # Case 3: external doctor checking settings.json whose hook points at ws/.venv/bin/python
    settings_path = vn["ws"] / ".claude" / "settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    hook_cmd = f"'{vn['python']}' -c '{commands.LAUNCHER_310}' prismpath agent hook || exit 2"
    settings_path.write_text(json.dumps(commands.merged_settings({}, hook_cmd)), encoding="utf-8")
    ext_done = subprocess.run(
        [sys.executable, "-m", "prismpath", "agent", "doctor", "--project", str(vn["ws"]), "--json"],
        capture_output=True,
        env={**_clean_env(vn["home"], vn["ws"]), "PYTHONPATH": str(REPO)},
        cwd=str(vn["ws"]),
        timeout=120,
    )
    assert ext_done.returncode == 1, ext_done.stdout + ext_done.stderr
    rep_ext = json.loads(ext_done.stdout.decode("utf-8"))
    row_ext = {r["check"]: r for r in rep_ext["checks"]}["hook-PreToolUse"]
    assert row_ext["status"] == "fail", row_ext
    assert str(vn["python"]) in row_ext["detail"] and str(vn["ws"]) in row_ext["detail"], row_ext

    # Case 4: external doctor checking settings.json whose external venv loads editable ws/prismpath
    ed_settings = ed["ws"] / ".claude" / "settings.json"
    ed_settings.parent.mkdir(parents=True, exist_ok=True)
    ed_hook_cmd = f"'{ed['python']}' -c '{commands.LAUNCHER_310}' prismpath agent hook || exit 2"
    ed_settings.write_text(json.dumps(commands.merged_settings({}, ed_hook_cmd)), encoding="utf-8")
    ext_ed_done = subprocess.run(
        [sys.executable, "-m", "prismpath", "agent", "doctor", "--project", str(ed["ws"]), "--json"],
        capture_output=True,
        env={**_clean_env(ed["home"], ed["ws"]), "PYTHONPATH": str(REPO)},
        cwd=str(ed["ws"]),
        timeout=120,
    )
    assert ext_ed_done.returncode == 1, ext_ed_done.stdout + ext_ed_done.stderr
    rep_ext_ed = json.loads(ext_ed_done.stdout.decode("utf-8"))
    row_ext_ed = {r["check"]: r for r in rep_ext_ed["checks"]}["hook-PreToolUse"]
    assert row_ext_ed["status"] == "fail", row_ext_ed
    assert str(ed["pkg_dir"]) in row_ext_ed["detail"] and str(ed["ws"]) in row_ext_ed["detail"], row_ext_ed

    # Case 5: workspace inside hook code (reverse overlap)
    subws = vn["venv"] / "subws"
    subws.mkdir()
    done_sub = _run_module(vn["python"], vn["home"], subws, "agent", "doctor", "--project", str(subws), "--json")
    assert done_sub.returncode == 1, done_sub.stdout + done_sub.stderr
    rep_sub = json.loads(done_sub.stdout.decode("utf-8"))
    row_sub = {r["check"]: r for r in rep_sub["checks"]}["hook-PreToolUse"]
    assert row_sub["status"] == "fail", row_sub
    assert str(vn["venv"]) in row_sub["detail"] and str(subws) in row_sub["detail"], row_sub


# ----------------------------------------------------------------- Part 3: init
def test_init_refuses_editable_package_inside_workspace(tmp_path):
    env_info = _setup_editable_in_workspace(tmp_path)
    ws, pkg_dir, py, home = env_info["ws"], env_info["pkg_dir"], env_info["python"], env_info["home"]

    done = _run_module(py, home, ws, "agent", "init", "--project", str(ws), "--yes")
    assert done.returncode == 2, done.stdout + done.stderr
    err = done.stderr.decode("utf-8", "replace")
    assert str(pkg_dir) in err and str(ws) in err, err
    assert not (home / ".config" / "prismpath" / "agent").exists()
    assert not (ws / ".claude" / "settings.json").exists()

    # Also refused for `init --follow`
    probe = (
        "import io\n"
        "from pathlib import Path\n"
        "from prismpath.agent import commands\n"
        "try:\n"
        f"    commands.follow(Path({str(ws)!r}), 's', None, None, True, False, out=io.StringIO())\n"
        "    raise SystemExit(1)\n"
        "except commands.AgentError as exc:\n"
        "    print(str(exc))\n"
    )
    follow_done = _run_py(py, home, ws, probe)
    assert follow_done.returncode == 0, follow_done.stdout + follow_done.stderr
    msg = follow_done.stdout.decode("utf-8", "replace")
    assert str(pkg_dir) in msg and str(ws) in msg, msg
    assert not (home / ".config" / "prismpath" / "agent").exists()


def test_init_refuses_venv_inside_workspace(tmp_path):
    env_info = _setup_venv_in_workspace(tmp_path)
    ws, venv_dir, py, home = env_info["ws"], env_info["venv"], env_info["python"], env_info["home"]

    done = _run_module(py, home, ws, "agent", "init", "--project", str(ws), "--yes")
    assert done.returncode == 2, done.stdout + done.stderr
    err = done.stderr.decode("utf-8", "replace")
    assert str(venv_dir) in err and str(ws) in err, err
    assert not (home / ".config" / "prismpath" / "agent").exists()
    assert not (ws / ".claude" / "settings.json").exists()

    # Also refused for `init --follow`
    probe = (
        "import io\n"
        "from pathlib import Path\n"
        "from prismpath.agent import commands\n"
        "try:\n"
        f"    commands.follow(Path({str(ws)!r}), 's', None, None, True, False, out=io.StringIO())\n"
        "    raise SystemExit(1)\n"
        "except commands.AgentError as exc:\n"
        "    print(str(exc))\n"
    )
    follow_done = _run_py(py, home, ws, probe)
    assert follow_done.returncode == 0, follow_done.stdout + follow_done.stderr
    msg = follow_done.stdout.decode("utf-8", "replace")
    assert str(venv_dir) in msg and str(ws) in msg, msg
    assert not (home / ".config" / "prismpath" / "agent").exists()
