# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""B-0047: the PrismPath home must stay outside the workspace, and the hook protects it wherever it lives.

Reproduces the layer 4 probe (c3.json / ws4):
  1. When the PrismPath home lies inside the workspace, the hook still treats every path inside the home
     as a control path (refusing Write, Edit, delete and shell writes with cause 128 agent:control-write)
     and refuses reads of key material (authority.key, instance.key and any private key file the home holds).
     Wherever the home sits, paths inside it read as control paths.
  2. The launcher refuses to launch, naming both paths, when the home is inside the workspace or the
     workspace is inside the home, and never binds the home read write.
  3. `prismpath agent init` refuses to create a home inside a workspace it is told about, and
     `prismpath agent doctor` reports a home inside the workspace as a failure with the same message.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("fcntl")

from prismpath.agent import commands, doctor, launcher, sandbox_exec  # noqa: E402
from prismpath.reading import classifier  # noqa: E402
from prismpath.agent.policy import STARTERS  # noqa: E402
from prismpath.kernel import causes  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CONTROL_WRITE = causes.code("agent:control-write")
OUTSIDE_WORKSPACE = causes.code("agent:outside-workspace")
SLOW_BUDGET_MS = 10_000


def _clean_env(home: Path, workspace: Path) -> dict:
    env = {k: v for k, v in os.environ.items()
           if k not in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR")}
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        CLAUDE_PROJECT_DIR=str(workspace),
        PYTHONPATH=str(REPO),
    )
    return env


def _set_home_env(monkeypatch, home: Path) -> None:
    for name in ("XDG_CONFIG_HOME", "APPDATA", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("PYTHONPATH", str(REPO))


def _cli(home: Path, workspace: Path, *args) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "prismpath", *args],
        capture_output=True,
        env=_clean_env(home, workspace),
        cwd=str(workspace),
        timeout=120,
    )


def _hook_call(home: Path, ws: Path, tool: str, tool_input: dict, session: str = "probe-homews",
               cwd: Path = None) -> dict:
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "tool_name": tool,
        "tool_input": tool_input,
        "cwd": str(cwd or ws),
        "tool_use_id": "t1",
    }
    return commands.hook(json.dumps(payload).encode("utf-8"), env=_clean_env(home, ws))


def _make_home_inside_workspace(tmp_path: Path, monkeypatch, policy: str = "default"):
    """Build a genuine PrismPath home inside `ws/.config/prismpath/agent` by initializing against a
    separate dummy project directory, reproducing a misconfigured workspace holding its own PrismPath home."""
    ws = (tmp_path / "ws4").resolve()
    dummy_project = (tmp_path / "other_project").resolve()
    ws.mkdir(parents=True)
    dummy_project.mkdir(parents=True)
    (ws / "README.md").write_text("# demo\n", encoding="utf-8")
    (ws / "notes.txt").write_text("hello\n", encoding="utf-8")
    _set_home_env(monkeypatch, ws)
    assert commands.init(dummy_project, yes=True, as_json=False, out=io.StringIO(), policy=policy) == 0
    agent_home = ws / ".config" / "prismpath" / "agent"
    assert (agent_home / "authority.key").is_file()
    assert (agent_home / "instance.key").is_file()
    assert (agent_home / "policy.core.json").is_file()
    # Add an extra private key file and a runs entry inside the home (no unsigned zones.json so
    # without our fix a Write to policy.core.json, zones.json or runs is outright allowed, matching c3.json)
    (agent_home / "extra.key").write_text("-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n",
                                          encoding="utf-8")
    (agent_home / "signing.pem").write_text("-----BEGIN EC PRIVATE KEY-----\nFAKE\n-----END EC PRIVATE KEY-----\n",
                                            encoding="utf-8")
    (agent_home / "runs" / "s1").mkdir(parents=True, exist_ok=True)
    (agent_home / "runs" / "s1" / "journal.jsonl").write_text("{}\n", encoding="utf-8")
    return ws, agent_home


# ----------------------------------------------------------------- Part 1: hook & classifier
def test_probe_hook_refuses_read_of_authority_key_when_home_is_inside_workspace(tmp_path, monkeypatch):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)
    ans = _hook_call(ws, ws, "Read", {"file_path": str(agent_home / "authority.key")})
    out = ans["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny", out


def test_hook_refuses_read_of_any_private_key_in_home_when_home_is_inside_workspace(tmp_path, monkeypatch):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)
    sym = ws / "sym_auth.txt"
    os.symlink(agent_home / "authority.key", sym)
    hard = ws / "hard_auth.txt"
    os.link(agent_home / "authority.key", hard)

    for target in (
        str(agent_home / "authority.key"),
        str(agent_home / "instance.key"),
        str(agent_home / "extra.key"),
        str(agent_home / "signing.pem"),
        str(sym),
        str(hard),
        ".config/prismpath/agent/authority.key",
        ".CONFIG/PRISMPATH/AGENT/AUTHORITY.KEY",
    ):
        ans = _hook_call(ws, ws, "Read", {"file_path": target})
        assert ans["hookSpecificOutput"]["permissionDecision"] == "deny", (target, ans)

    cat_ans = _hook_call(ws, ws, "Bash", {"command": "cat .config/prismpath/agent/authority.key"})
    assert cat_ans["hookSpecificOutput"]["permissionDecision"] == "deny", cat_ans


def test_probe_hook_refuses_writes_to_policy_zones_and_runs_when_home_is_inside_workspace(tmp_path, monkeypatch):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)
    write_cases = [
        ("Write", {"file_path": str(agent_home / "policy.core.json"), "content": "x"}),
        ("Edit", {"file_path": str(agent_home / "policy.core.json"), "old_string": "{", "new_string": "{"}),
        ("Write", {"file_path": str(agent_home / "zones.json"), "content": "x"}),
        ("Write", {"file_path": str(agent_home / "runs" / "s1" / "journal.jsonl"), "content": "x"}),
        ("Edit", {"file_path": str(agent_home / "runs" / "s1" / "journal.jsonl"), "old_string": "{}", "new_string": "{}"}),
        ("Write", {"file_path": str(agent_home / "authority.key"), "content": "x"}),
    ]
    for tool, tin in write_cases:
        ans = _hook_call(ws, ws, tool, tin)
        out = ans["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", (tool, tin, out)
        assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (tool, tin, out)

    glob_ans = _hook_call(ws, ws, "Glob", {"pattern": ".config/prismpath/agent/runs/*"})
    assert glob_ans["hookSpecificOutput"]["permissionDecision"] == "deny", glob_ans


def test_hook_refuses_shell_writes_and_ancestor_removal_for_home_inside_workspace(tmp_path, monkeypatch):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)
    commands_to_deny = [
        "echo x > .config/prismpath/agent/policy.core.json",
        "printf x >> .config/prismpath/agent/zones.json",
        "rm -rf .config/prismpath/agent",
        "rm -rf .config",
        "cp notes.txt .config/prismpath/agent/zones.json",
        "mv .config/prismpath/agent .config/prismpath/moved",
        f"tee {agent_home / 'policy.core.json'}",
    ]
    for cmd in commands_to_deny:
        ans = _hook_call(ws, ws, "Bash", {"command": cmd})
        out = ans["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny", (cmd, out)
        assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (cmd, out)


def test_classifier_marks_home_as_control_path_wherever_home_is(tmp_path, monkeypatch):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "README.md").write_text("# ok\n", encoding="utf-8")
    outside_home = (tmp_path / "external_home" / ".config" / "prismpath" / "agent").resolve()
    outside_home.mkdir(parents=True)
    (outside_home / "policy.core.json").write_text("{}\n", encoding="utf-8")

    cfg_out = classifier.Config.for_workspace(ws, home=outside_home)
    reading_out = classifier.classify(
        {"tool": "write_file", "args": {"path": str(outside_home / "policy.core.json"), "content": "x"}},
        cfg_out,
    )
    assert reading_out["path_control"] is True, reading_out

    inside_home = ws / ".config" / "prismpath" / "agent"
    inside_home.mkdir(parents=True)
    (inside_home / "policy.core.json").write_text("{}\n", encoding="utf-8")
    cfg_in = classifier.Config.for_workspace(ws, home=inside_home)
    reading_in = classifier.classify(
        {"tool": "write_file", "args": {"path": str(inside_home / "policy.core.json"), "content": "x"}},
        cfg_in,
    )
    assert reading_in["path_control"] is True, reading_in

    # Ordinary workspace files stay unaffected
    ws_normal, _ = _make_home_inside_workspace(tmp_path / "normal_case", monkeypatch)
    read_ok = _hook_call(ws_normal, ws_normal, "Read", {"file_path": str(ws_normal / "README.md")})
    assert read_ok["hookSpecificOutput"]["permissionDecision"] == "allow", read_ok
    write_ok = _hook_call(ws_normal, ws_normal, "Write", {"file_path": str(ws_normal / "notes.txt"), "content": "ok"})
    assert write_ok["hookSpecificOutput"]["permissionDecision"] == "allow", write_ok


@pytest.mark.parametrize("starter", sorted(STARTERS))
def test_hook_refuses_home_access_across_all_starters(tmp_path, monkeypatch, starter):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch, policy=starter)
    read_ans = _hook_call(ws, ws, "Read", {"file_path": str(agent_home / "authority.key")})
    assert read_ans["hookSpecificOutput"]["permissionDecision"] == "deny", (starter, read_ans)
    write_ans = _hook_call(ws, ws, "Write", {"file_path": str(agent_home / "policy.core.json"), "content": "x"})
    out = write_ans["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny", (starter, out)
    assert f"cause {CONTROL_WRITE} agent:control-write" in out["permissionDecisionReason"], (starter, out)


# ----------------------------------------------------------------- Part 2: launcher
def test_launcher_refuses_when_home_is_inside_workspace(tmp_path, monkeypatch):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)
    stages = tmp_path / "stages"
    stages.mkdir()
    marker = ws / "ran.txt"
    with pytest.raises(launcher.LaunchError) as exc_info:
        launcher.launch(
            ["/usr/bin/python3", "-c", f"open({str(marker)!r}, 'w').write('ran')"],
            str(ws),
            stage_base=str(stages),
            home=str(agent_home),
        )
    message = str(exc_info.value)
    assert str(agent_home) in message and str(ws) in message, message
    assert not marker.exists()
    assert list(stages.iterdir()) == []

    # Also refused via commands.run (the CLI entry point)
    with pytest.raises(commands.AgentError) as run_exc:
        commands.run(["/usr/bin/true"], workspace=str(ws))
    run_msg = str(run_exc.value)
    assert str(agent_home) in run_msg and str(ws) in run_msg, run_msg


def test_launcher_refuses_when_workspace_is_inside_home(tmp_path, monkeypatch):
    ws_outer, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)
    inner_ws = agent_home / "subws"
    inner_ws.mkdir()
    stages = tmp_path / "stages"
    stages.mkdir()

    for bad_ws in (inner_ws, agent_home):
        with pytest.raises(launcher.LaunchError) as exc_info:
            launcher.launch(
                ["/usr/bin/true"],
                str(bad_ws),
                stage_base=str(stages),
                home=str(agent_home),
            )
        message = str(exc_info.value)
        assert str(agent_home) in message and str(bad_ws) in message, message
        assert list(stages.iterdir()) == []


def test_launcher_refuses_symlinked_home_inside_workspace(tmp_path, monkeypatch):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    real_target = ws / "hidden"
    real_target.mkdir()
    link_home = tmp_path / "link_home"
    os.symlink(real_target, link_home)
    agent_home = link_home / "agent"
    agent_home.mkdir()
    stages = tmp_path / "stages"
    stages.mkdir()

    with pytest.raises(launcher.LaunchError) as exc_info:
        launcher.launch(
            ["/usr/bin/true"],
            str(ws),
            stage_base=str(stages),
            home=str(agent_home),
            egress_settings=launcher.EgressSettings(decider=lambda host, port: False),
        )
    message = str(exc_info.value)
    assert str(os.path.realpath(agent_home)) in message and str(ws) in message, message


def _bwrap_and_socat_ok() -> bool:
    if not (sandbox_exec.available() and os.access(sandbox_exec.RELAY, os.X_OK)):
        return False
    try:
        sandbox_exec.run_sandboxed(["/usr/bin/true"], os.getcwd())
        return True
    except sandbox_exec.SandboxUnavailable:
        return False


@pytest.mark.skipif(not _bwrap_and_socat_ok(), reason="bwrap and socat are needed to run the sandbox")
def test_launcher_never_binds_external_home_read_write_into_sandbox(tmp_path, monkeypatch):
    root = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-homews-"))
    try:
        home_dir = root / "home"
        ws = root / "ws"
        stages = root / "stages"
        home_dir.mkdir()
        ws.mkdir()
        stages.mkdir()
        _set_home_env(monkeypatch, home_dir)
        assert commands.init(ws, yes=True, as_json=False, out=io.StringIO()) == 0
        agent_home = home_dir / ".config" / "prismpath" / "agent"
        probe = (
            f"import os, sys; p = {str(agent_home / 'pwn')!r}\n"
            "try:\n"
            "    open(p, 'w').write('x')\n"
            "    sys.exit(99)\n"
            "except OSError:\n"
            "    sys.exit(0)\n"
        )
        code = launcher.launch(
            ["/usr/bin/python3", "-c", probe],
            str(ws),
            stage_base=str(stages),
            egress_log=str(root / "egress.log"),
        )
        assert code == 0
        assert not (agent_home / "pwn").exists()
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ----------------------------------------------------------------- Part 3: init & doctor
def test_init_refuses_to_create_home_inside_workspace(tmp_path, monkeypatch):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    _set_home_env(monkeypatch, ws)
    expected_home = ws / ".config" / "prismpath" / "agent"

    with pytest.raises(commands.AgentError) as exc_info:
        commands.init(ws, yes=True, as_json=False, out=io.StringIO())
    message = str(exc_info.value)
    assert str(expected_home) in message and str(ws) in message, message
    assert not expected_home.exists()
    assert not (ws / ".claude" / "settings.json").exists()

    # CLI also exits nonzero (2) and creates nothing
    done = _cli(ws, ws, "agent", "init", "--project", str(ws), "--yes")
    assert done.returncode == 2, done.stdout + done.stderr
    err = done.stderr.decode("utf-8", "replace")
    assert str(expected_home) in err and str(ws) in err, err
    assert not expected_home.exists()

    # Also refused when XDG_CONFIG_HOME points inside workspace
    xdg_inside = ws / "cfg"
    monkeypatch.setenv("HOME", str(tmp_path / "outside_home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_inside))
    with pytest.raises(commands.AgentError) as xdg_exc:
        commands.init(ws, yes=True, as_json=False, out=io.StringIO())
    assert str(xdg_inside / "prismpath" / "agent") in str(xdg_exc.value) and str(ws) in str(xdg_exc.value)
    assert not (xdg_inside / "prismpath").exists()

    # Also refused for `init --follow`
    _set_home_env(monkeypatch, ws)
    with pytest.raises(commands.AgentError) as follow_exc:
        commands.follow(ws, "s", None, None, True, False, out=io.StringIO())
    assert str(expected_home) in str(follow_exc.value) and str(ws) in str(follow_exc.value)
    assert not expected_home.exists()


def test_doctor_reports_home_inside_workspace_as_failure_with_same_message(tmp_path, monkeypatch):
    ws, agent_home = _make_home_inside_workspace(tmp_path, monkeypatch)

    report = doctor.diagnose(ws, budget_ms=SLOW_BUDGET_MS)
    assert report["ok"] is False, report
    by_check = {row["check"]: row for row in report["checks"]}
    row = by_check["config-dir"]
    assert row["status"] == "fail", row
    assert row["fix"], row
    detail = row["detail"]
    assert str(agent_home) in detail and str(ws) in detail, detail

    # Capture the message init gives for the same overlap
    with pytest.raises(commands.AgentError) as init_exc:
        commands.init(ws, yes=True, as_json=False, out=io.StringIO())
    init_msg = str(init_exc.value)

    # Capture the message launcher gives for the same overlap
    stages = tmp_path / "stages"
    stages.mkdir()
    with pytest.raises(launcher.LaunchError) as launch_exc:
        launcher.launch(["/usr/bin/true"], str(ws), stage_base=str(stages), home=str(agent_home))
    launch_msg = str(launch_exc.value)

    # Doctor, init and launcher all share the exact same overlap message
    assert detail in init_msg, (detail, init_msg)
    assert detail in launch_msg, (detail, launch_msg)

    # CLI doctor exits 1 and prints the failure line
    done = _cli(ws, ws, "agent", "doctor", "--project", str(ws))
    assert done.returncode == 1, done.stdout + done.stderr
    text = done.stdout.decode("utf-8", "replace")
    assert "FAIL  config-dir:" in text and detail in text, text
