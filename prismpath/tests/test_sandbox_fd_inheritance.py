# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Inherited file descriptors are closed before a sandboxed command runs.

Both per call sandbox backends (bubblewrap and Landlock) and the launcher outer
sandbox must prevent a confined command from reading any file or socket
descriptor left open and inheritable by the caller, hook client, or decider.
"""
from __future__ import annotations

import contextlib
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterator, Tuple

import pytest

from prismpath.agent import commands, landlock, launcher, sandbox_exec
from prismpath.agent.profile import Profile

FILE_SECRET = "inherited-file-descriptor-secret-payload"
SOCKET_SECRET = "inherited-socket-descriptor-secret-payload"
REQUIRE_LANDLOCK = os.environ.get("PRISMPATH_REQUIRE_LANDLOCK") == "1"
LANDLOCK_ABI = landlock.abi_version()


def _bwrap_reason() -> str:
    """Return an empty string when bubblewrap starts here, else the refusal reason."""
    if not sandbox_exec.available():
        return f"no {sandbox_exec.BWRAP}"
    probe_dir = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-fd-bwrap-check-"))
    try:
        sandbox_exec.run_sandboxed(["/usr/bin/true"], probe_dir)
    except sandbox_exec.SandboxUnavailable as error:
        return f"bubblewrap cannot start here: {error}"
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
    return ""


BWRAP_SKIP_REASON = _bwrap_reason()
needs_bwrap = pytest.mark.skipif(bool(BWRAP_SKIP_REASON), reason=BWRAP_SKIP_REASON or "bubblewrap works")
needs_landlock = pytest.mark.skipif(
    LANDLOCK_ABI < 1 and not REQUIRE_LANDLOCK,
    reason="this kernel has no Landlock",
)
needs_socat = pytest.mark.skipif(
    not os.access(sandbox_exec.RELAY, os.X_OK),
    reason=f"no {sandbox_exec.RELAY}",
)


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test on a temporary home directory."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    return home_dir


@contextlib.contextmanager
def open_inheritable_descriptors(root_dir: Path) -> Iterator[Tuple[int, int, int]]:
    """Open an inheritable file, a connected socketpair end, and a listening Unix socket."""
    secret_path = root_dir / "host_secret.txt"
    secret_path.write_text(FILE_SECRET, encoding="utf-8")
    file_descriptor = os.open(secret_path, os.O_RDONLY)
    os.set_inheritable(file_descriptor, True)

    peer_writer, peer_reader = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    peer_writer.sendall(SOCKET_SECRET.encode("utf-8"))
    socket_descriptor = peer_reader.fileno()
    os.set_inheritable(socket_descriptor, True)

    listener_path = root_dir / "decider_like.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(listener_path))
    listener.listen(4)
    listener_descriptor = listener.fileno()
    os.set_inheritable(listener_descriptor, True)

    try:
        yield file_descriptor, socket_descriptor, listener_descriptor
    finally:
        os.close(file_descriptor)
        peer_writer.close()
        peer_reader.close()
        listener.close()


def build_descriptor_probe(
    file_descriptor: int,
    socket_descriptor: int,
    listener_descriptor: int,
    scan_limit: int = 64,
    output_file: str = "",
) -> str:
    """Build a small Python probe that checks direct reads by number and /proc/self/fd."""
    emit = (
        f"with open({output_file!r}, 'w', encoding='utf-8') as handle:\n"
        f"    json.dump(report, handle)\n"
        if output_file
        else "print(json.dumps(report))\n"
    )
    return (
        "import errno, json, os\n"
        "open_above_stdio = []\n"
        f"for number in range(3, {int(scan_limit)}):\n"
        "    try:\n"
        "        os.fstat(number)\n"
        "        open_above_stdio.append(number)\n"
        "    except OSError:\n"
        "        pass\n"
        "direct = {}\n"
        f"targets = (('file', {int(file_descriptor)}), ('socket', {int(socket_descriptor)}), "
        f"('listener', {int(listener_descriptor)}))\n"
        "for label, descriptor in targets:\n"
        "    entry = {}\n"
        "    try:\n"
        "        os.fstat(descriptor)\n"
        "        entry['fstat'] = 'open'\n"
        "    except OSError as error:\n"
        "        entry['fstat_error'] = errno.errorcode.get(error.errno, str(error.errno))\n"
        "    try:\n"
        "        entry['read'] = os.read(descriptor, 64).decode('utf-8', 'replace')\n"
        "    except OSError as error:\n"
        "        entry['read_error'] = errno.errorcode.get(error.errno, str(error.errno))\n"
        "    direct[label] = entry\n"
        "proc_self_fd = None\n"
        "proc_self_fd_error = None\n"
        "try:\n"
        "    proc_self_fd = sorted(int(item) for item in os.listdir('/proc/self/fd') if item.isdigit())\n"
        "except OSError as error:\n"
        "    proc_self_fd_error = errno.errorcode.get(error.errno, str(error.errno))\n"
        "report = {\n"
        "    'open_above_stdio': open_above_stdio,\n"
        "    'direct': direct,\n"
        "    'proc_self_fd': proc_self_fd,\n"
        "    'proc_self_fd_error': proc_self_fd_error,\n"
        "}\n"
        + emit
    )


def assert_descriptors_closed(report: Dict[str, object], *, expect_proc_denied: bool) -> None:
    """Assert that no inherited descriptor survived into the confined process."""
    assert report["open_above_stdio"] == []
    direct = report["direct"]
    assert isinstance(direct, dict)
    for label in ("file", "socket", "listener"):
        entry = direct[label]
        assert entry.get("fstat_error") == "EBADF"
        assert entry.get("read_error") == "EBADF"
        assert "read" not in entry
    if expect_proc_denied:
        assert report["proc_self_fd"] is None
        assert report["proc_self_fd_error"] == "EACCES"
    else:
        proc_entries = report["proc_self_fd"]
        assert isinstance(proc_entries, list)
        # os.listdir opens one temporary directory descriptor above stdin, stdout, and stderr.
        above_stdio = [entry for entry in proc_entries if entry > 2]
        assert len(above_stdio) <= 1


def run_runner_subprocess(
    backend: str,
    workspace: Path,
    command: str,
    passed_descriptors: Tuple[int, int, int],
) -> Dict[str, object]:
    """Run sandbox_exec.py as a child process with explicit pass_fds to simulate a leaky caller."""
    profile_json = json.dumps(Profile().to_object(), sort_keys=True, separators=(",", ":"))
    runner_path = Path(sandbox_exec.__file__).resolve()
    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            str(runner_path),
            "--workspace",
            str(workspace),
            "--backend",
            backend,
            "--profile",
            profile_json,
            "--",
            command,
        ],
        capture_output=True,
        pass_fds=passed_descriptors,
    )
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")
    stdout_text = completed.stdout.decode("utf-8", "replace")
    stderr_text = completed.stderr.decode("utf-8", "replace")
    assert FILE_SECRET not in stdout_text and SOCKET_SECRET not in stdout_text
    assert FILE_SECRET not in stderr_text and SOCKET_SECRET not in stderr_text
    return json.loads(stdout_text)


@needs_bwrap
def test_bwrap_closes_inherited_file_and_socket_descriptors() -> None:
    """A bubblewrap sandboxed command cannot see or read inherited file or socket descriptors."""
    root_dir = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-fd-bwrap-"))
    try:
        workspace = root_dir / "workspace"
        workspace.mkdir()
        with open_inheritable_descriptors(root_dir) as descriptors:
            file_descriptor, socket_descriptor, listener_descriptor = descriptors
            probe_code = build_descriptor_probe(file_descriptor, socket_descriptor, listener_descriptor)
            shell_command = f"python3 -c {shlex.quote(probe_code)}"

            backend_result = sandbox_exec.run_backend("bwrap", shell_command, workspace, Profile(), stdin=b"")
            assert backend_result.returncode == 0, backend_result.stderr.decode("utf-8", "replace")
            backend_stdout = backend_result.stdout.decode("utf-8", "replace")
            assert FILE_SECRET not in backend_stdout and SOCKET_SECRET not in backend_stdout
            assert_descriptors_closed(json.loads(backend_stdout), expect_proc_denied=False)

            subprocess_report = run_runner_subprocess("bwrap", workspace, shell_command, descriptors)
            assert_descriptors_closed(subprocess_report, expect_proc_denied=False)
    finally:
        shutil.rmtree(root_dir, ignore_errors=True)


@needs_landlock
def test_landlock_closes_inherited_file_and_socket_descriptors() -> None:
    """A Landlock sandboxed command cannot see or read inherited file or socket descriptors."""
    root_dir = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-fd-landlock-"))
    try:
        workspace = root_dir / "workspace"
        workspace.mkdir()
        with open_inheritable_descriptors(root_dir) as descriptors:
            file_descriptor, socket_descriptor, listener_descriptor = descriptors
            probe_code = build_descriptor_probe(file_descriptor, socket_descriptor, listener_descriptor)
            shell_command = f"python3 -c {shlex.quote(probe_code)}"

            backend_result = sandbox_exec.run_backend("landlock", shell_command, workspace, Profile(), stdin=b"")
            assert backend_result.returncode == 0, backend_result.stderr.decode("utf-8", "replace")
            backend_stdout = backend_result.stdout.decode("utf-8", "replace")
            assert FILE_SECRET not in backend_stdout and SOCKET_SECRET not in backend_stdout
            assert_descriptors_closed(json.loads(backend_stdout), expect_proc_denied=True)

            subprocess_report = run_runner_subprocess("landlock", workspace, shell_command, descriptors)
            assert_descriptors_closed(subprocess_report, expect_proc_denied=True)
    finally:
        shutil.rmtree(root_dir, ignore_errors=True)


@needs_bwrap
@needs_socat
def test_launcher_outer_sandbox_closes_inherited_file_and_socket_descriptors() -> None:
    """The launcher outer sandbox closes caller, decider, and egress descriptors before running the agent."""
    root_dir = Path(tempfile.mkdtemp(dir="/var/tmp", prefix="pp-fd-launcher-"))
    try:
        workspace = root_dir / "workspace"
        stages = root_dir / "stages"
        workspace.mkdir()
        stages.mkdir()
        with open(os.devnull, "w", encoding="utf-8") as sink:
            assert commands.init(workspace, yes=True, as_json=True, out=sink) == 0

        with open_inheritable_descriptors(root_dir) as descriptors:
            file_descriptor, socket_descriptor, listener_descriptor = descriptors
            probe_script = workspace / "probe_outer_descriptors.py"
            probe_script.write_text(
                build_descriptor_probe(
                    file_descriptor,
                    socket_descriptor,
                    listener_descriptor,
                    scan_limit=128,
                    output_file="outer_descriptors.json",
                ),
                encoding="utf-8",
            )
            exit_status = launcher.launch(
                ["/usr/bin/python3", str(probe_script)],
                str(workspace),
                stage_base=str(stages),
            )
            assert exit_status == 0
            report = json.loads((workspace / "outer_descriptors.json").read_text(encoding="utf-8"))
            assert_descriptors_closed(report, expect_proc_denied=False)
    finally:
        shutil.rmtree(root_dir, ignore_errors=True)
