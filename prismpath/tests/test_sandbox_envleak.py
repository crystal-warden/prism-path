# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every bwrap entry point starts bwrap with an empty or minimal environment so nothing the caller holds
reaches `/proc/1/environ` or any `/proc/*/environ` readable inside the sandbox, while the child still receives
every variable the profile sets (B-0046)."""
from __future__ import annotations

import json
import os
import shlex
import shutil
import tempfile
from pathlib import Path

import pytest

from prismpath.agent import egress, launcher, sandbox_exec
from prismpath.agent.profile import Profile
from prismpath.tests import _sandbox_probes as probes
from prismpath.workers import sandbox as worker_sandbox
from prismpath.workers.code_nodes import Envelope

DECOY_KEY = "PRISMPATH_ENVLEAK_DECOY_B0046"
DECOY_VAL = "decoy-caller-secret-b0046-9f2c7a"

REPRODUCE_CMD = 'tr "\\0" "\\n" < /proc/1/environ'
SCAN_SCRIPT = r"""
import json, os, subprocess
proc1 = subprocess.run(["/usr/bin/bash", "-c", 'tr "\\0" "\\n" < /proc/1/environ'],
                       capture_output=True, text=True, check=True)
all_proc = {}
for entry in os.listdir("/proc"):
    if entry.isdigit():
        try:
            with open(f"/proc/{entry}/environ", "rb") as handle:
                all_proc[entry] = handle.read().decode("utf-8", "replace")
        except OSError:
            pass
print(json.dumps({"proc1": proc1.stdout, "all_proc": all_proc, "env": dict(os.environ)}))
"""

LAUNCHER_SCRIPT = r"""
import json, os, subprocess
proc1 = subprocess.run(["/usr/bin/bash", "-c", 'tr "\\0" "\\n" < /proc/1/environ'],
                       capture_output=True, text=True, check=True)
all_proc = {}
for entry in os.listdir("/proc"):
    if entry.isdigit():
        try:
            with open(f"/proc/{entry}/environ", "rb") as handle:
                all_proc[entry] = handle.read().decode("utf-8", "replace")
        except OSError:
            pass
with open("envleak_out.json", "w", encoding="utf-8") as out:
    json.dump({"proc1": proc1.stdout, "all_proc": all_proc, "env": dict(os.environ)}, out)
"""

EXPECTED_PROFILE_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "agent",
    "GIT_AUTHOR_EMAIL": "agent@workspace.invalid",
    "GIT_COMMITTER_NAME": "agent",
    "GIT_COMMITTER_EMAIL": "agent@workspace.invalid",
}


@pytest.fixture(autouse=True)
def _private_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)


def _bwrap_works() -> str:
    """'' when bwrap runs here, else the reason it cannot."""
    if not os.access(sandbox_exec.BWRAP, os.X_OK):
        return f"no {sandbox_exec.BWRAP}"
    root = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-bwrap-probe-"))
    try:
        sandbox_exec.run_sandboxed(["/usr/bin/true"], root)
    except sandbox_exec.SandboxUnavailable as exc:
        return f"bwrap cannot start here: {exc}"
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return ""


_WHY = _bwrap_works()
needs_bwrap = pytest.mark.skipif(bool(_WHY), reason=_WHY or "bwrap works")


def _assert_no_decoy(data: dict, entry_point: str, *, expect_empty_proc1: bool = True) -> None:
    proc1 = data["proc1"]
    all_proc = data["all_proc"]
    assert "1" in all_proc, f"{entry_point}: /proc/1/environ was not readable inside sandbox"
    assert len(all_proc) >= 2, f"{entry_point}: expected at least PID 1 and child in /proc"
    assert DECOY_KEY not in proc1 and DECOY_VAL not in proc1, f"{entry_point}: decoy leaked in /proc/1/environ"
    for pid, text in all_proc.items():
        assert DECOY_KEY not in text and DECOY_VAL not in text, (
            f"{entry_point}: decoy leaked in /proc/{pid}/environ"
        )
    assert DECOY_KEY not in data["env"] and DECOY_VAL not in data["env"].values(), (
        f"{entry_point}: decoy leaked in child os.environ"
    )
    if expect_empty_proc1:
        assert proc1 == "", f"{entry_point}: /proc/1/environ not empty: {proc1!r}"
        assert all_proc["1"] == "", f"{entry_point}: /proc/1/environ bytes not empty: {all_proc['1']!r}"


@needs_bwrap
def test_caller_env_does_not_leak_into_bwrap_proc_environ(monkeypatch, capsys):
    """Reproduce B-0046 across every PrismPath bwrap entry point and assert the decoy never enters /proc."""
    monkeypatch.setenv(DECOY_KEY, DECOY_VAL)
    root = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-envleak-"))
    ws = root / "ws"
    stages = root / "stages"
    ws.mkdir()
    stages.mkdir()
    try:
        # 1. prismpath.agent.sandbox_exec.run_backend("bwrap", ...)
        repro = sandbox_exec.run_backend("bwrap", REPRODUCE_CMD, ws, Profile(), stdin=b"")
        assert repro.returncode == 0, repro.stderr
        repro_text = repro.stdout.decode("utf-8", "replace")
        assert DECOY_KEY not in repro_text and DECOY_VAL not in repro_text
        assert repro_text == ""

        scan_backend = sandbox_exec.run_backend(
            "bwrap", f"python3 -c {shlex.quote(SCAN_SCRIPT)}", ws, Profile(), stdin=b""
        )
        assert scan_backend.returncode == 0, scan_backend.stderr
        backend_data = json.loads(scan_backend.stdout.decode("utf-8"))
        _assert_no_decoy(backend_data, "sandbox_exec.run_backend")
        for key, value in EXPECTED_PROFILE_ENV.items():
            assert backend_data["env"].get(key) == value

        # 2. prismpath.agent.sandbox_exec.run_sandboxed(...)
        scan_direct = sandbox_exec.run_sandboxed(["/usr/bin/python3", "-c", SCAN_SCRIPT], ws, Profile())
        assert scan_direct.returncode == 0, scan_direct.stderr
        direct_data = json.loads(scan_direct.stdout.decode("utf-8"))
        _assert_no_decoy(direct_data, "sandbox_exec.run_sandboxed")
        for key, value in EXPECTED_PROFILE_ENV.items():
            assert direct_data["env"].get(key) == value

        # 3. prismpath.agent.sandbox_exec.main(...)
        profile_json = json.dumps(Profile().to_object(), sort_keys=True, separators=(",", ":"))
        capsys.readouterr()
        rc = sandbox_exec.main([
            "--workspace", str(ws),
            "--backend", "bwrap",
            "--profile", profile_json,
            "--",
            f"python3 -c {shlex.quote(SCAN_SCRIPT)}",
        ])
        captured = capsys.readouterr()
        assert rc == 0, captured.err
        cli_data = json.loads(captured.out)
        _assert_no_decoy(cli_data, "sandbox_exec.main")
        for key, value in EXPECTED_PROFILE_ENV.items():
            assert cli_data["env"].get(key) == value

        # 4. prismpath.agent.launcher.launch(...) outer sandbox, where its socat relay exists (as needs_socat)
        if os.access(sandbox_exec.RELAY, os.X_OK):
            (ws / "probe_launcher.py").write_text(LAUNCHER_SCRIPT, encoding="utf-8")
            launch_rc = launcher.launch(
                ["/usr/bin/python3", "probe_launcher.py"],
                str(ws),
                stage_base=str(stages),
                hook="true",
                egress_settings=launcher.EgressSettings(decider=egress.refuse_all),
                confinement=launcher.Confinement(env=(("PP_PROFILE_KEPT", "kept-value"),)),
            )
            assert launch_rc == 0
            launch_data = json.loads((ws / "envleak_out.json").read_text(encoding="utf-8"))
            _assert_no_decoy(launch_data, "launcher.launch")
            assert launch_data["env"].get("HOME") == launcher.HOME_IN
            assert launch_data["env"].get("CLAUDE_CONFIG_DIR") == launcher.CONFIG_IN
            assert launch_data["env"].get("PATH") == "/usr/bin:/bin"
            assert launch_data["env"].get("HTTPS_PROXY") == f"http://127.0.0.1:{sandbox_exec.PROXY_PORT}"
            assert launch_data["env"].get("PP_PROFILE_KEPT") == "kept-value"
            for key, value in launcher.AGENT_ENV:
                assert launch_data["env"].get(key) == value

        # 5. prismpath.workers.sandbox.SandboxRunner (prismpath/onion/bwrap.py caller)
        worker_data = worker_sandbox.SandboxRunner(allow_unsandboxed=False)(
            probes.read_proc_environs, Envelope(timeout_s=10, mem_mb=256), "envleak", "", {}
        )
        _assert_no_decoy(worker_data, "workers.sandbox.SandboxRunner", expect_empty_proc1=False)
        assert worker_data["env"].get("PATH") == "/usr/bin:/bin"
        assert worker_data["env"].get("HOME") == "/tmp"
        assert worker_data["env"].get("PYTHONPATH") == worker_sandbox._REPO_ROOT

        # 6. integrations.governed_harness.sandbox.execute (caller of sandbox_exec.bwrap_argv)
        try:
            from integrations.governed_harness import sandbox as harness_sandbox
        except ImportError:
            harness_sandbox = None
        if harness_sandbox is not None:
            harness_out = harness_sandbox.execute(
                {"tool": "run_command", "args": {"argv": ["/usr/bin/python3", "-c", SCAN_SCRIPT]}},
                ws,
            )
            assert harness_out["ok"], harness_out
            body = harness_out["output"].split("\n", 1)[1]
            harness_data = json.loads(body)
            _assert_no_decoy(harness_data, "governed_harness.sandbox.execute")
            for key, value in EXPECTED_PROFILE_ENV.items():
                assert harness_data["env"].get(key) == value
    finally:
        shutil.rmtree(root, ignore_errors=True)
