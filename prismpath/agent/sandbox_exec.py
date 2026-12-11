# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Run one command inside bubblewrap, so that what it can reach is set by a profile and not by the command.

Every namespace is unshared, so the command has no view of the host's processes and, unless the profile
asks for a network, no network. The profile's read only paths are bound read only, the workspace is the
one read write path (at `/workspace`, or where the caller says), `/tmp` is private and empty, the environment
is empty but for a fixed PATH and HOME, a new session removes the terminal, all capabilities are dropped, and
the sandbox dies with its parent.

The profile is `prismpath.agent.profile.Profile`, the one type that `compile_profile` projects a signed
policy image onto: `ro_mounts` (a profile with the host's `/` there has the whole host read only, and read
write when `host_write` is set, with `/tmp`, `/proc`, `/dev` and the workspace on top; one with only the
system prefix has nothing else), `network`, `max_processes` and `timeout_s`. `rw_path` is a role (the
workspace); the caller says where it is mounted.

`max_processes` is held by a cgroup `pids.max` or a systemd scope's `TasksMax` when the host allows either, which counts
exactly the command's tasks (prismpath/agent/process_limit.py says which and when). When neither is there it is held
inside the sandbox by `ulimit -u` (RLIMIT_NPROC) in a small `bash` (dash has no `ulimit -u`) that then `exec`s the
command, because bwrap has no process limit of its own. The sandbox is a new user namespace, so the count is of the
processes started inside it, not of the host user's, and every capability is dropped, so the limit cannot be raised
again. `run_sandboxed` applies it; `bwrap_argv` stays the bare bwrap line (the governed harness builds its own command
around it). A fork past the limit fails with EAGAIN.

It fails closed. A missing bwrap, or a bwrap that cannot set up its namespaces, raises `SandboxUnavailable`.
The command is never run without the sandbox.

This module is the bubblewrap backend of the sandbox port (prismpath/ports/sandbox.py, `BwrapSandbox`), and
`run_backend` picks between it and the Landlock backend (prismpath/agent/landlock.py, `LandlockSandbox`). The words
of the bwrap line are spelled by the one builder that the code node worker sandbox uses too (prismpath/onion/bwrap.py).

As a program, `python3 -I sandbox_exec.py --workspace W --cwd C --profile JSON COMMAND`, it runs one shell
command string under the profile and exits with the command's status. This is what the Claude Code hook
rewrites an allowed Bash call into (prismpath/agent/commands.py). A sandbox that cannot start exits 126 with
the reason on standard error and the command is not run. With `--observe-*` flags it also records what a
finished command's exit status and standard error show (prismpath/agent/observe.py), bound to the receipt of the
call; that record changes no output, no exit status and no decision. Before and after the command it lists the control
names and the names that would shadow a held module, and says on standard error which appeared (appeared_paths.py).
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

if __name__ == "__main__":      # run by path under `python -I`, which puts nothing on sys.path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from prismpath.agent import appeared_paths, landlock, process_limit, zone_hold                # noqa: E402
from prismpath.reading import controls                # noqa: E402
from prismpath.agent.landlock import LandlockSandbox, landlock_refusal, run_landlock     # noqa: E402,F401 - the Landlock backend, named here as before
from prismpath.agent.profile import Profile, ProfileError      # noqa: E402
from prismpath.onion.bwrap import BwrapLine, empty_env          # noqa: E402
from prismpath.ports.sandbox import SandboxResult, SandboxUnavailable     # noqa: E402,F401 - the port's types, named here as before

BWRAP = "/usr/bin/bwrap"
MOUNT = "/workspace"
PROXY_PORT = 3128                       # the relay's loopback port inside the sandbox (its own network namespace, so it cannot clash)
MODEL_SOCKET_IN = "/tmp/.pp-model.sock"     # the fixed local model route's socket (prismpath/agent/local_route.py)
PROXY_SOCKET_IN = "/tmp/.pp-egress.sock"    # where the proxy's unix socket appears inside; a bind mount cannot be unlinked from inside
RELAY = "/usr/bin/socat"
SHELL = "/usr/bin/bash"
BACKENDS = ("bwrap", "landlock")        # in the order the runner prefers them
BWRAP_WRAPPER_TASKS = 2                 # bwrap itself and the init it forks for the sandbox's PID namespace, both in the command's cgroup


def available() -> bool:
    """True when bwrap is there to be run (it may still fail to start; that is `SandboxUnavailable` at run)."""
    return os.access(BWRAP, os.X_OK)


@dataclass(frozen=True)
class Mounts:
    """What the sandbox mounts beside the profile's own read only paths. `extra_ro_binds` are (source, destination)
    pairs bound read only after the workspace, so they sit on top of it. The workspace is mounted at `mount`.
    `control_binds` are host paths below the workspace (its control paths, controls.py) bound read only over the
    writable workspace, at the same place below `mount`. `control_dirs` are host directories below the workspace
    (controls.py `pin_dirs`, parents first) each bound onto itself read write before the control binds, so that as
    mount points they cannot be renamed, moved or removed from inside. `extra_args` are bwrap arguments placed after the
    workspace and proxy mounts and before `extra_ro_binds` (the launcher's private home and its staged files)."""
    extra_ro_binds: Sequence[Tuple[str, str]] = ()
    mount: str = MOUNT
    control_binds: Sequence[str] = ()
    extra_args: Sequence[str] = ()
    control_dirs: Sequence[str] = ()


def bwrap_argv(workspace: Path, profile: Profile, command: Sequence[str], mounts: Mounts = Mounts(),
               cwd: str = "", proxy_socket: str = "", env: Sequence[Tuple[str, str]] = ()) -> List[str]:
    """The full bwrap command line, with the mounts of `mounts`. The command starts in
    `cwd` (a path below the workspace, relative, or empty for its root). A profile whose `net` is a proxy state
    needs `proxy_socket`, the host path of the proxy's unix socket, which is bound in; the sandbox keeps its
    own network namespace with only `lo`, and `--share-net` is never added for these states. The caller
    starts the relay (`with_relay`). `env` is (name, value) pairs set after the fixed ones, so they win."""
    extra_ro_binds, mount, control_binds, extra_args = mounts.extra_ro_binds, mounts.mount, mounts.control_binds, mounts.extra_args
    workspace = Path(os.path.realpath(workspace))
    if profile.net != "none" and not proxy_socket:
        raise SandboxUnavailable("the profile asks for a proxy and no proxy socket was given, so the command was not run")
    line = BwrapLine(BWRAP).unshare_all()
    if profile.network and profile.net == "none":
        line.share_net()
    line.die_with_parent().new_session().cap_drop("ALL").clearenv()
    for name, value in (("PATH", "/usr/bin:/bin"), ("HOME", "/tmp"), ("LANG", "C.UTF-8"), ("GIT_CONFIG_NOSYSTEM", "1"),
                        ("GIT_AUTHOR_NAME", "agent"), ("GIT_AUTHOR_EMAIL", "agent@workspace.invalid"),
                        ("GIT_COMMITTER_NAME", "agent"), ("GIT_COMMITTER_EMAIL", "agent@workspace.invalid")):
        line.setenv(name, value)
    host = "/" in profile.ro_mounts
    if host and mount == MOUNT and not os.path.isdir(MOUNT):
        mount = str(workspace)      # a read only host root has no /workspace to mount on, so the workspace stays at its own path
    if host:                    # the whole host, read only (read write when the policy lets a change reach it)
        (line.bind if profile.host_write else line.ro_bind)("/", "/")
    for path in profile.ro_mounts:
        if path != "/":
            line.ro_bind(path, path)
    if not host:
        line.symlink("usr/bin", "/bin").symlink("usr/lib", "/lib").symlink("usr/sbin", "/sbin")
        if os.path.isdir("/usr/lib64"):     # x86_64 finds its dynamic loader at /lib64; without it nothing starts
            line.symlink("usr/lib64", "/lib64")
    line.proc("/proc").dev("/dev").tmpfs("/tmp").bind(str(workspace), mount)
    if profile.net != "none":
        proxy = f"http://127.0.0.1:{PROXY_PORT}"
        line.bind(os.path.realpath(proxy_socket), PROXY_SOCKET_IN)
        for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            line.setenv(name, proxy)
        line.setenv("NO_PROXY", "").setenv("no_proxy", "")
    for name, value in env:
        line.setenv(name, value)
    line.raw(extra_args)
    toolchain = workspace / ".toolchain"
    if toolchain.is_dir() and not toolchain.is_symlink():
        line.ro_bind(str(toolchain), mount + "/.toolchain")
    for source in mounts.control_dirs:
        rel = os.path.relpath(source, workspace)
        if rel not in (".", "..") and not rel.startswith("../") and os.path.isdir(source) and not os.path.islink(source):
            line.bind(source, mount + "/" + rel)
    for source in control_binds:
        rel = os.path.relpath(source, workspace)
        if rel != ".." and not rel.startswith("../") and os.path.lexists(source):
            line.ro_bind(source, mount + "/" + rel)
    for source, destination in extra_ro_binds:
        line.ro_bind(source, destination)
    line.chdir(mount + ("/" + cwd.strip("/") if cwd.strip("/") else ""))
    return line.command(command)


def limited(command: Sequence[str], max_processes: int) -> List[str]:
    """`command` run by a `bash` that first sets the process limit, then replaces itself with the command."""
    return [SHELL, "-c", f'ulimit -u {int(max_processes)} && exec "$@"', "bash", *command]


def with_relay(command: Sequence[str], model_port: int = 0) -> List[str]:
    """`command` run after a `socat` relay from 127.0.0.1:PROXY_PORT to the bound proxy socket is listening.
    With `model_port`, a second relay from 127.0.0.1:model_port to the bound local model socket as well.
    The relays live in the sandbox's process namespace and die with it. One that does not come up
    within about five seconds stops the command, so nothing runs with a route it cannot reach."""
    ports = [(PROXY_PORT, PROXY_SOCKET_IN)] + ([(model_port, MODEL_SOCKET_IN)] if model_port else [])
    script = ""
    for port, sock in ports:
        script += f'{RELAY} TCP-LISTEN:{port},bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:{sock} & '
    for port, _sock in ports:
        script += (f'for i in $(seq 50); do grep -q ":{port:04X} .* 0A " /proc/net/tcp && break; sleep 0.1; done; '
                   f'grep -q ":{port:04X} .* 0A " /proc/net/tcp || {{ echo "the relay on port {port} did not start" >&2; exit 125; }}; ')
    script += 'exec "$@"'
    return [SHELL, "-c", script, "bash", *command]


def run_sandboxed(command: Sequence[str], workspace: Path, profile: Optional[Profile] = None,
                  stdin: Optional[bytes] = None, mount: str = MOUNT, cwd: str = "",
                  proxy_socket: str = "", control_binds: Sequence[str] = (), control_dirs: Sequence[str] = (),
                  limit_methods: Sequence[str] = process_limit.METHODS) -> SandboxResult:
    """Run `command` (an argv list) in the sandbox and return what it did. A command that fails is a
    result. A sandbox that cannot start is `SandboxUnavailable`. `limit_methods` are the ways to hold the process limit
    that may be tried, in order (the tests narrow it to show each way on its own)."""
    profile = profile or Profile()
    if not command:
        raise ValueError("an empty command")
    limit = process_limit.acquire(profile.max_processes, BWRAP_WRAPPER_TASKS, limit_methods)
    try:
        inner = with_relay(command) if profile.net != "none" else list(command)
        if limit.uses_rlimit:
            inner = limited(inner, profile.max_processes)
        argv = bwrap_argv(workspace, profile, inner, Mounts(mount=mount, control_binds=control_binds, control_dirs=control_dirs), cwd=cwd, proxy_socket=proxy_socket)
        return _run(argv, profile.timeout_s, stdin, limit)
    finally:
        limit.close()


def _run(argv: List[str], timeout_s: int, stdin: Optional[bytes], limit: Optional[process_limit.ProcessLimit] = None) -> SandboxResult:
    """Run a built bwrap line. `--info-fd` makes bwrap write a line once its sandbox exists, so a start
    failure (no user namespaces, a bad mount) is told apart from the command failing. bwrap itself runs with an
    empty environment so nothing the caller holds appears in `/proc/1/environ` inside. A line that carries its own
    `ulimit` (the launcher's) is run with no `limit` of ours."""
    limit = limit or process_limit.ProcessLimit(process_limit.METHOD_RLIMIT, 0)
    if not os.access(BWRAP, os.X_OK):
        raise SandboxUnavailable(f"{BWRAP} is missing or not executable, so the command was not run")
    read_fd, write_fd = os.pipe()
    argv = [*limit.prefix(join_in_shell=True, clear_environment=True), argv[0], "--info-fd", str(write_fd), *argv[1:]]
    try:
        try:
            done = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout_s, pass_fds=(write_fd,),
                                  env=limit.environment(empty_env()))
            timed_out, returncode, out, err = False, done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired as expired:
            timed_out, returncode, out, err = True, -9, expired.stdout or b"", expired.stderr or b""
        except OSError as exc:
            raise SandboxUnavailable(f"{BWRAP} could not be started: {exc}") from exc
        finally:
            os.close(write_fd)
        info = os.read(read_fd, 65536)
    finally:
        os.close(read_fd)
    try:
        started = "child-pid" in json.loads(info.decode("utf-8", "replace") or "null")
    except (ValueError, TypeError):
        started = False
    if not started:
        raise SandboxUnavailable("bwrap did not start the sandbox: " + err.decode("utf-8", "replace")[:500])
    return SandboxResult(returncode, out, err, timed_out, limit_method=limit.method)


# ------------------------------------------------------------------------------------------ the Landlock child
def _landlock_child(job_text: str) -> None:
    """The other half of `run_landlock`, run as `sandbox_exec.py --landlock-child JOB` in a fresh interpreter: confine
    this process, then replace it with `bash -c COMMAND`. Whatever fails is told to the parent over the error pipe and
    the command is not run. It does nothing the caller could not do by running the command itself, and it only narrows."""
    job = json.loads(job_text)
    errfd = int(job["errfd"])
    try:
        os.set_inheritable(errfd, False)        # closed by the exec, so the parent reads end of file when the command started
        os.closerange(3, errfd)
        os.closerange(errfd + 1, 1 << 16)
        os.chdir(job["cwd"])
        rules = [landlock.Rule(path, int(access)) for path, access in job["rules"]]
        layers = job["layers"]
        if job["cgroup_procs"]:         # joined before the confinement, which forbids opening the file, and before any task is made
            with open(job["cgroup_procs"], "w", encoding="utf-8") as procs:
                procs.write("0")
        landlock.enforce(rules, job["abi"], net_rules=bool(layers["net_rules"]), seccomp=bool(layers["seccomp"]),
                         scope_rules=bool(layers["scope_rules"]), nproc=job["nproc"])
        os.execve(SHELL, [SHELL, "-c", job["command"]], job["env"])
    except BaseException as exc:    # noqa: BLE001
        try:
            os.write(errfd, f"{type(exc).__name__}: {exc}".encode("utf-8", "replace")[:500])
        finally:
            os._exit(127)


class BwrapSandbox:
    """The bubblewrap backend of the sandbox port (prismpath/ports/sandbox.py). The workspace is mounted at `mount` and a
    profile whose `net` is a proxy state reaches the proxy at `proxy_socket`."""
    backend = "bwrap"

    def __init__(self, mount: str = MOUNT, proxy_socket: str = "") -> None:
        self.mount, self.proxy_socket = mount, proxy_socket

    def supported(self) -> bool:
        return available()

    def refusal(self, profile: Profile, workspace: Path) -> str:
        return "" if available() else f"{BWRAP} is missing or not executable"

    def run(self, command: str, workspace: Path, profile: Profile, *, stdin: Optional[bytes] = None, cwd: str = "",
            control_paths: Sequence[str] = ()) -> SandboxResult:
        """Run one shell command string with the workspace's control paths (and `control_paths`) bound read only and
        the directories that hold them held as mount points."""
        made = controls.Controls()
        try:
            try:
                found = controls.prepare(Path(os.path.realpath(workspace)), made, extra=control_paths)      # so a missing `.claude/` or CLAUDE.md can be bound read only too
            except OSError as exc:
                raise SandboxUnavailable(f"the workspace's control paths cannot be protected ({exc}), so the command was not run") from exc
            return run_sandboxed([SHELL, "-c", command], workspace, profile, stdin=stdin, mount=self.mount, cwd=cwd,
                                 proxy_socket=self.proxy_socket, control_binds=found.binds, control_dirs=found.pins)
        finally:
            made.remove_created()


def run_backend(backend: str, command: str, workspace: Path, profile: Profile, stdin: Optional[bytes] = None,
                mount: str = MOUNT, cwd: str = "", proxy_socket: str = "",
                control_paths: Sequence[str] = ()) -> SandboxResult:
    """Run one shell command string with the backend named. `control_paths` are the extra control paths the hook read
    off the signed zone file (the zone index), held read only beside the fixed ones. `auto` tries bubblewrap and, only when its sandbox could
    not be started (so nothing ran), Landlock; a host with neither is `SandboxUnavailable`. A named backend that is
    not available is `SandboxUnavailable` too, and never another backend."""
    if backend not in ("auto",) + BACKENDS:
        raise ValueError(f"unknown backend {backend!r}")
    fallback = LandlockSandbox()
    if backend in ("bwrap", "auto"):
        try:
            return BwrapSandbox(mount=mount, proxy_socket=proxy_socket).run(command, workspace, profile, stdin=stdin, cwd=cwd,
                                                                           control_paths=control_paths)
        except SandboxUnavailable as first:
            if backend == "bwrap":
                raise
            if fallback.refusal(profile, workspace):
                raise first
    return fallback.run(command, workspace, profile, stdin=stdin, cwd=cwd, control_paths=control_paths)


# ------------------------------------------------------------------------------------------ as a program
def profile_from_json(text: str) -> Profile:
    """The profile a canonical object names. Raises ValueError on anything that is not a profile."""
    from prismpath.agent import profile as profile_module
    obj = json.loads(text)
    if not isinstance(obj, dict) or obj.get("format") not in (profile_module.FORMAT, profile_module.FORMAT_NET):
        raise ValueError("not a prismpath.profile/1 or /2 object")
    if (obj["format"] == profile_module.FORMAT_NET) != ("net" in obj):    # /2 is the format that carries net, and only it
        raise ValueError("the profile's format and its net field disagree")
    return Profile(ro_mounts=tuple(obj["ro_mounts"]), rw_path=obj["rw_path"], host_write=bool(obj["host_write"]),
                   network=bool(obj["network"]), max_processes=int(obj["max_processes"]),
                   timeout_s=int(obj["timeout_s"]), net=obj.get("net", "none"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    if argv is None and len(sys.argv) == 3 and sys.argv[1] == "--landlock-child":
        _landlock_child(sys.argv[2])
        return 127
    parser = argparse.ArgumentParser(prog="sandbox_exec.py")
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--cwd", default="", help="below the workspace, relative")
    parser.add_argument("--profile", required=True, help="a prismpath.profile/1 or /2 object as JSON")
    parser.add_argument("--proxy-socket", default="", help="host path of the egress proxy's unix socket (for a proxy profile)")
    parser.add_argument("--timeout", type=int, default=None, help="seconds; the profile's timeout_s when not given")
    parser.add_argument("--backend", default="auto", choices=("auto",) + BACKENDS,
                        help="bwrap, landlock, or auto (bubblewrap, then Landlock where bubblewrap cannot start)")
    parser.add_argument("--control-path", action="append", default=[],
                        help="a further path below the workspace held read only, as the hook names it (the zone index)")
    parser.add_argument("--zone-hold", action="append", default=[],
                        help="a workspace relative file (or directory, slash ended) the owner's zone protects, held read only")
    parser.add_argument("--observe-socket", default=None, help="the decider's unix socket, for a runner inside the agent sandbox")
    for flag in ("run", "session", "receipt", "image", "profile", "tool-use-id"):    # observe.py: bind what the command shows to its receipt
        parser.add_argument(f"--observe-{flag}", default=None)
    parser.add_argument("command", help="one shell command string")
    args = parser.parse_args(argv)
    try:
        profile = profile_from_json(args.profile)
        if args.timeout is not None:
            if args.timeout < 1:
                raise ValueError("the time limit is not positive")
            profile = dataclasses.replace(profile, timeout_s=args.timeout)
        workspace = os.path.realpath(args.workspace)
        rel = os.path.relpath(os.path.realpath(os.path.join(workspace, args.cwd)), workspace)
        if rel == ".." or rel.startswith("../"):
            raise ValueError("the working directory is outside the workspace")
        held = zone_hold.control_paths(workspace, args.zone_hold)
        before = appeared_paths.snapshot(workspace, args.zone_hold)
        done = run_backend(args.backend, args.command, Path(workspace), profile, stdin=b"", mount=workspace,
                           cwd="" if rel == "." else rel, proxy_socket=args.proxy_socket,
                           control_paths=[*args.control_path, *held])
    except (SandboxUnavailable, ValueError, KeyError, TypeError, ProfileError) as exc:
        sys.stderr.write(f"PrismPath did not run this command: the sandbox could not be set up ({exc})\n")
        return 126
    sys.stdout.buffer.write(done.stdout)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(done.stderr)
    note = zone_hold.failure_note(args.zone_hold, done.stderr, done.returncode)
    if note:        # a hold refused the command, and the agent, the person and the observation are told which file
        sys.stderr.buffer.write(note)
        done = dataclasses.replace(done, stderr=done.stderr + note)
    seen = appeared_paths.note(appeared_paths.appeared(before, appeared_paths.snapshot(workspace, args.zone_hold)))
    if seen:        # what the command made that nothing held while it ran is shown, and the observation records it
        sys.stderr.buffer.write(seen)
        done = dataclasses.replace(done, stderr=done.stderr + seen)
    sys.stderr.flush()
    _observe(args, done)
    if done.timed_out:
        sys.stderr.write(f"PrismPath stopped this command after {profile.timeout_s} seconds\n")
        return 124
    return done.returncode if done.returncode >= 0 else 128 - done.returncode


def _observe(args, done: SandboxResult) -> None:
    """Record what the finished command showed, when the hook asked for it. An observation never changes the
    command's output or exit status, and a failure to record one only says so on standard error."""
    if args.observe_run is None and args.observe_socket is None:
        return
    try:
        from prismpath.agent import observe
        if args.observe_socket is not None:     # nested: the run directory is outside, the decider records it
            observe.send(args.observe_socket, args.observe_session, int(args.observe_receipt), args.observe_image,
                         args.observe_profile, done.returncode, done.stderr, done.timed_out, done.backend,
                         args.observe_tool_use_id, observe.command_digest(args.command), done.limit_method)
            return
        observe.record(args.observe_run, args.observe_session, int(args.observe_receipt), args.observe_image,
                       args.observe_profile, done.returncode, done.stderr, done.timed_out, done.backend,
                       args.observe_tool_use_id, observe.command_digest(args.command), done.limit_method)
    except Exception as exc:    # noqa: BLE001 - the command ran; the record is best effort and says so
        sys.stderr.write(f"PrismPath could not record an observation ({' '.join(str(exc).split())[:120]})\n")


if __name__ == "__main__":
    sys.exit(main())
