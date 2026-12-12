# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The bubblewrap command lines are pinned word for word.

Each fixed profile (the per call sandbox in each of its network states, the outer agent sandbox and governed harness
lines that reuse its builder, and the code node worker sandbox) builds exactly the argument list written below. A flag
dropped, added or moved fails here. The host dependent words (the workspace, the proxy socket, the interpreter) are
written as placeholders, and the two host checks the builder makes (`/usr/lib64` and `/workspace`) are fixed by the
test, so the lists are the same on every machine. Nothing here runs bubblewrap.
"""
import os
import sys
from pathlib import Path

import pytest

from prismpath.agent import process_limit, sandbox_exec
from prismpath.agent.profile import Profile
from prismpath.workers import sandbox as worker_sandbox
from prismpath.workers.code_nodes import Envelope

BWRAP = "/usr/bin/bwrap"


@pytest.fixture(autouse=True)
def _private_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))


def _host(monkeypatch, lib64: bool, workspace_dir: bool) -> None:
    real = os.path.isdir

    def isdir(path):
        if path == "/usr/lib64":
            return lib64
        if path == "/workspace":
            return workspace_dir
        return real(path)
    monkeypatch.setattr(os.path, "isdir", isdir)
    monkeypatch.setattr(sandbox_exec, "BWRAP", BWRAP)


def _subs(argv, pairs):
    out = []
    for word in argv:
        for value, name in pairs:
            word = word.replace(value, name)
        out.append(word)
    return out


def _workspace(tmp_path) -> Path:
    ws = Path(os.path.realpath(tmp_path)) / "ws"
    (ws / "sub").mkdir(parents=True)
    return ws


def _per_call(tmp_path, monkeypatch, profile, *, lib64=True, workspace_dir=False, mount=None, cwd="sub",
              toolchain=False, control_paths=()):
    """The line `run_backend("bwrap", ...)` hands to bubblewrap, caught before it runs."""
    _host(monkeypatch, lib64, workspace_dir)
    ws = _workspace(tmp_path)
    if toolchain:
        (ws / ".toolchain").mkdir()
    sock = str(Path(os.path.realpath(tmp_path)) / "egress.sock")
    seen = []

    def capture(argv, timeout_s, stdin, limit):
        seen.append((list(argv), timeout_s, stdin))
        return sandbox_exec.SandboxResult(0, b"", b"")
    monkeypatch.setattr(sandbox_exec, "_run", capture)
    monkeypatch.setattr(process_limit, "CGROUP_ROOT", tmp_path / "no-cgroups")         # the line pinned here is the one that holds
    monkeypatch.setattr(process_limit, "SYSTEMD_RUN", str(tmp_path / "no-systemd-run"))     # the limit with `ulimit`, wherever the test runs
    sandbox_exec.run_backend("bwrap", "echo hi", ws, profile, stdin=b"", mount=str(ws) if mount is None else mount,
                             cwd=cwd, proxy_socket=sock if profile.net != "none" else "", control_paths=control_paths)
    assert len(seen) == 1
    argv, timeout_s, stdin = seen[0]
    assert (timeout_s, stdin) == (profile.timeout_s, b"")
    return _subs(argv, [(sock, "<SOCK>"), (str(ws), "<WS>")])


def _direct(tmp_path, monkeypatch, profile, mounts_of, *, lib64=True, workspace_dir=False, cwd="", env=()):
    """`bwrap_argv` called as the launcher and the governed harness call it."""
    _host(monkeypatch, lib64, workspace_dir)
    ws = _workspace(tmp_path)
    (ws / ".claude").mkdir()
    sock = str(Path(os.path.realpath(tmp_path)) / "egress.sock")
    argv = sandbox_exec.bwrap_argv(ws, profile, ["/usr/bin/true", "x"], mounts_of(ws), cwd=cwd,
                                   proxy_socket=sock if profile.net != "none" else "", env=env)
    return _subs(argv, [(sock, "<SOCK>"), (str(ws), "<WS>")])


def _worker(tmp_path, monkeypatch, envelope, *, scratch=False, prefix_in_tmp=False):
    scratch_dir = str(tmp_path / "scratch") if scratch else None
    runner = worker_sandbox.SandboxRunner(allow_unsandboxed=False, scratch_dir=scratch_dir)
    runner.bwrap = BWRAP
    prefix = "/tmp/pp-venv" if prefix_in_tmp else "/opt/pp-venv"
    monkeypatch.setattr(sys, "prefix", prefix)
    argv = runner._profile(envelope)
    pairs = [(sys.executable, "<PY>"), (prefix, "<PREFIX>")]
    if scratch_dir:
        pairs.insert(0, (scratch_dir, "<SCRATCH>"))
    return _subs(argv, pairs)


_HEAD = [BWRAP, "--unshare-all"]
_PROC = ["--die-with-parent", "--new-session", "--cap-drop", "ALL",
         "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
         "--setenv", "LANG", "C.UTF-8", "--setenv", "GIT_CONFIG_NOSYSTEM", "1",
         "--setenv", "GIT_AUTHOR_NAME", "agent", "--setenv", "GIT_AUTHOR_EMAIL", "agent@workspace.invalid",
         "--setenv", "GIT_COMMITTER_NAME", "agent", "--setenv", "GIT_COMMITTER_EMAIL", "agent@workspace.invalid"]
_LINKS = ["--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/sbin", "/sbin"]
_LIB64 = ["--symlink", "usr/lib64", "/lib64"]
_FS = ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
_CONTROLS = ["--ro-bind", "<WS>/.claude", "<WS>/.claude", "--ro-bind", "<WS>/.mcp.json", "<WS>/.mcp.json",
             "--ro-bind", "<WS>/CLAUDE.md", "<WS>/CLAUDE.md", "--ro-bind", "<WS>/CLAUDE.local.md", "<WS>/CLAUDE.local.md",
             "--ro-bind", "<WS>/AGENTS.md", "<WS>/AGENTS.md"]
_PROXY_ENV = ["--setenv", "HTTPS_PROXY", "http://127.0.0.1:3128", "--setenv", "https_proxy", "http://127.0.0.1:3128",
              "--setenv", "HTTP_PROXY", "http://127.0.0.1:3128", "--setenv", "http_proxy", "http://127.0.0.1:3128",
              "--setenv", "NO_PROXY", "", "--setenv", "no_proxy", ""]


def _limited(*inner):
    return ["/usr/bin/bash", "-c", 'ulimit -u 64 && exec "$@"', "bash", *inner]


_SHELL = ["/usr/bin/bash", "-c", "echo hi"]
_RELAY = ["/usr/bin/bash", "-c",
          "/usr/bin/socat TCP-LISTEN:3128,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:/tmp/.pp-egress.sock & "
          'for i in $(seq 50); do grep -q ":0C38 .* 0A " /proc/net/tcp && break; sleep 0.1; done; '
          'grep -q ":0C38 .* 0A " /proc/net/tcp || { echo "the relay on port 3128 did not start" >&2; exit 125; }; '
          'exec "$@"', "bash"]


def test_the_profile_default_limit_is_the_one_the_lines_below_name():
    assert Profile().max_processes == 64


def test_per_call_with_no_network(tmp_path, monkeypatch):
    assert _per_call(tmp_path, monkeypatch, Profile()) == [
        *_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_LIB64, *_FS, "--bind", "<WS>", "<WS>",
        *_CONTROLS, "--chdir", "<WS>/sub", *_limited(*_SHELL)]


def test_per_call_with_no_network_where_there_is_no_lib64(tmp_path, monkeypatch):
    assert _per_call(tmp_path, monkeypatch, Profile(), lib64=False, cwd="") == [
        *_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_FS, "--bind", "<WS>", "<WS>",
        *_CONTROLS, "--chdir", "<WS>", *_limited(*_SHELL)]


def test_per_call_sharing_the_host_network(tmp_path, monkeypatch):
    assert _per_call(tmp_path, monkeypatch, Profile(network=True)) == [
        *_HEAD, "--share-net", *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_LIB64, *_FS, "--bind", "<WS>", "<WS>",
        *_CONTROLS, "--chdir", "<WS>/sub", *_limited(*_SHELL)]


@pytest.mark.parametrize("net", ["proxy_model", "proxy_allow"])
def test_per_call_through_the_proxy(tmp_path, monkeypatch, net):
    assert _per_call(tmp_path, monkeypatch, Profile(net=net)) == [
        *_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_LIB64, *_FS, "--bind", "<WS>", "<WS>",
        "--bind", "<SOCK>", "/tmp/.pp-egress.sock", *_PROXY_ENV,
        *_CONTROLS, "--chdir", "<WS>/sub", *_limited(*_RELAY, *_SHELL)]


def test_per_call_with_the_host_read_only_and_the_default_mount(tmp_path, monkeypatch):
    profile = Profile(ro_mounts=("/", "/usr", "/opt"))
    assert _per_call(tmp_path, monkeypatch, profile, mount=sandbox_exec.MOUNT, workspace_dir=False) == [
        *_HEAD, *_PROC, "--ro-bind", "/", "/", "--ro-bind", "/usr", "/usr", "--ro-bind", "/opt", "/opt",
        *_FS, "--bind", "<WS>", "<WS>", *_CONTROLS, "--chdir", "<WS>/sub", *_limited(*_SHELL)]


def test_per_call_with_the_host_writable_onto_a_workspace_mount_point(tmp_path, monkeypatch):
    profile = Profile(ro_mounts=("/",), host_write=True)
    controls = [word.replace("<WS>/", "/workspace/") if i % 3 == 2 else word for i, word in enumerate(_CONTROLS)]
    assert _per_call(tmp_path, monkeypatch, profile, mount=sandbox_exec.MOUNT, workspace_dir=True) == [
        *_HEAD, *_PROC, "--bind", "/", "/", *_FS, "--bind", "<WS>", "/workspace", *controls,
        "--chdir", "/workspace/sub", *_limited(*_SHELL)]


def test_per_call_with_a_toolchain_and_a_zone_index(tmp_path, monkeypatch):
    index = str(Path(os.path.realpath(tmp_path)) / "ws" / ".contextcloud")
    got = _per_call(tmp_path, monkeypatch, Profile(), toolchain=True, control_paths=[index])
    assert got == [
        *_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_LIB64, *_FS, "--bind", "<WS>", "<WS>",
        "--ro-bind", "<WS>/.toolchain", "<WS>/.toolchain",
        *_CONTROLS, "--ro-bind", "<WS>/.contextcloud", "<WS>/.contextcloud", "--chdir", "<WS>/sub", *_limited(*_SHELL)]


def test_the_outer_agent_sandbox_line(tmp_path, monkeypatch):
    profile = Profile(ro_mounts=("/usr", "/etc"), net="proxy_allow")

    def mounts(ws):
        return sandbox_exec.Mounts(extra_ro_binds=[("/srv/a", "/run/a"), ("/srv/b", "/run/b")], mount=str(ws),
                                   control_binds=[str(ws / ".claude"), str(ws / "missing"), "/elsewhere/x"],
                                   extra_args=["--bind", "/srv/home", "/home/agent", "--setenv", "HOME", "/home/agent"],
                                   control_dirs=[str(ws / "sub"), str(ws / "missing"), str(ws), "/elsewhere"])
    assert _direct(tmp_path, monkeypatch, profile, mounts, env=[("PP_A", "1"), ("PP_B", "two words")]) == [
        *_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", "--ro-bind", "/etc", "/etc", *_LINKS, *_LIB64, *_FS,
        "--bind", "<WS>", "<WS>", "--bind", "<SOCK>", "/tmp/.pp-egress.sock", *_PROXY_ENV,
        "--setenv", "PP_A", "1", "--setenv", "PP_B", "two words",
        "--bind", "/srv/home", "/home/agent", "--setenv", "HOME", "/home/agent",
        "--bind", "<WS>/sub", "<WS>/sub",
        "--ro-bind", "<WS>/.claude", "<WS>/.claude",
        "--ro-bind", "/srv/a", "/run/a", "--ro-bind", "/srv/b", "/run/b",
        "--chdir", "<WS>", "/usr/bin/true", "x"]


def test_the_governed_harness_line(tmp_path, monkeypatch):
    def mounts(ws):
        return sandbox_exec.Mounts(extra_ro_binds=[("/srv/exec_tool.py", "/run/exec_tool.py")])
    assert _direct(tmp_path, monkeypatch, Profile(timeout_s=30), mounts, cwd="/sub/") == [
        *_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_LIB64, *_FS, "--bind", "<WS>", "/workspace",
        "--ro-bind", "/srv/exec_tool.py", "/run/exec_tool.py", "--chdir", "/workspace/sub", "/usr/bin/true", "x"]


def test_a_proxy_profile_with_no_socket_is_refused_before_any_line_is_built(tmp_path, monkeypatch):
    _host(monkeypatch, True, False)
    with pytest.raises(sandbox_exec.SandboxUnavailable):
        sandbox_exec.bwrap_argv(_workspace(tmp_path), Profile(net="proxy_model"), ["/usr/bin/true"])


_WORKER_HEAD = [BWRAP, "--die-with-parent", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--new-session",
                "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
_WORKER_TAIL = ["--", "<PY>", "-m", "prismpath.workers._sandbox_child"]


@pytest.mark.parametrize("envelope, scratch, prefix_in_tmp, middle", [
    (Envelope(), False, False, ["--unshare-net"]),
    (Envelope(net=True, fs="ro"), False, False, []),
    (Envelope(fs="rw"), True, False, ["--unshare-net", "--bind", "<SCRATCH>", "<SCRATCH>"]),
    (Envelope(fs="rw"), False, False, ["--unshare-net"]),
    (Envelope(fs="ro"), True, False, ["--unshare-net"]),
    (Envelope(net=True, fs="rw"), True, True, ["--bind", "<SCRATCH>", "<SCRATCH>", "--ro-bind", "<PREFIX>", "<PREFIX>"]),
    (Envelope(), False, True, ["--unshare-net", "--ro-bind", "<PREFIX>", "<PREFIX>"]),
])
def test_the_worker_sandbox_line(tmp_path, monkeypatch, envelope, scratch, prefix_in_tmp, middle):
    assert _worker(tmp_path, monkeypatch, envelope, scratch=scratch, prefix_in_tmp=prefix_in_tmp) == [
        *_WORKER_HEAD, *middle, *_WORKER_TAIL]


_PLAIN = [*_HEAD, *_PROC, "--ro-bind", "/usr", "/usr", *_LINKS, *_LIB64, *_FS]


def test_a_toolchain_that_is_a_link_is_not_bound(tmp_path, monkeypatch):
    _host(monkeypatch, True, False)
    ws = _workspace(tmp_path)
    real = tmp_path / "elsewhere-toolchain"
    real.mkdir()
    (ws / ".toolchain").symlink_to(real)
    argv = _subs(sandbox_exec.bwrap_argv(ws, Profile(), ["/usr/bin/true"]), [(str(ws), "<WS>")])
    assert argv == [*_PLAIN, "--bind", "<WS>", "/workspace", "--chdir", "/workspace", "/usr/bin/true"]


def test_an_existing_control_path_outside_the_workspace_is_not_bound(tmp_path, monkeypatch):
    _host(monkeypatch, True, False)
    ws = _workspace(tmp_path)
    outside = Path(os.path.realpath(tmp_path)) / "outside"
    outside.mkdir()
    sibling = Path(os.path.realpath(tmp_path)) / "ws-sibling"       # shares the workspace's name as a prefix
    sibling.mkdir()
    assert outside.exists() and sibling.exists()
    mounts = sandbox_exec.Mounts(control_binds=[str(outside), str(sibling), str(ws / ".." / "outside"), str(tmp_path)])
    argv = _subs(sandbox_exec.bwrap_argv(ws, Profile(), ["/usr/bin/true"], mounts), [(str(ws), "<WS>")])
    assert argv == [*_PLAIN, "--bind", "<WS>", "/workspace", "--chdir", "/workspace", "/usr/bin/true"]


def test_the_proxy_socket_is_bound_from_its_real_path(tmp_path, monkeypatch):
    _host(monkeypatch, True, False)
    ws = _workspace(tmp_path)
    real_dir = Path(os.path.realpath(tmp_path)) / "real-run"
    real_dir.mkdir()
    (real_dir / "egress.sock").touch()
    link_dir = Path(os.path.realpath(tmp_path)) / "link-run"
    link_dir.symlink_to(real_dir)
    argv = sandbox_exec.bwrap_argv(ws, Profile(net="proxy_model"), ["/usr/bin/true"],
                                   proxy_socket=str(link_dir / "egress.sock"))
    at = argv.index("/tmp/.pp-egress.sock")
    assert argv[at - 2:at] == ["--bind", str(real_dir / "egress.sock")]
    assert not any("link-run" in word for word in argv)


def test_the_workspace_is_bound_from_its_real_path(tmp_path, monkeypatch):
    _host(monkeypatch, True, False)
    ws = _workspace(tmp_path)
    (ws / ".claude").mkdir()
    (ws / ".toolchain").mkdir()
    link = Path(os.path.realpath(tmp_path)) / "ws-link"
    link.symlink_to(ws)
    mounts = sandbox_exec.Mounts(mount=str(link), control_binds=[str(ws / ".claude")])
    argv = sandbox_exec.bwrap_argv(link, Profile(), ["/usr/bin/true"], mounts)
    got = _subs(argv, [(str(link), "<LINK>"), (str(ws), "<WS>")])
    assert got == [*_PLAIN, "--bind", "<WS>", "<LINK>", "--ro-bind", "<WS>/.toolchain", "<LINK>/.toolchain",
                   "--ro-bind", "<WS>/.claude", "<LINK>/.claude", "--chdir", "<LINK>", "/usr/bin/true"]
