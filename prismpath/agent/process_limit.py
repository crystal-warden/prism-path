# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""How the per call sandbox holds a command to `policy.max_processes`, and which way it held it.

The limit is the number of tasks (processes and threads) the command may have at once, the command's own first process
included. There are three ways to hold it, tried in this order, and the one that held is named in the result and in
the observation (`limit_method`).

  * `cgroup`: a new cgroup v2 below a cgroup the user owns (under systemd, below `user@UID.service`, the subtree the
    user manager delegates), with `pids.max` set to the limit. The kernel counts only the command's tasks, so the cap is
    exact whatever else the user runs. The command joins it before it can start anything.
  * `systemd-scope`: the command is started by `systemd-run --user --scope -p TasksMax=N`, which makes the same kind of
    cgroup through the user's systemd manager, when the user's tree cannot be written but the manager can be reached.
  * `rlimit`: `RLIMIT_NPROC`, set from the user's task count at the start plus the limit. The kernel counts every task
    of the user, so when other tasks of the user end during the command it can start that many more. This is a soft
    cap and the only way left on a host with neither of the other two.

Nothing here writes a cgroup the user does not own. A candidate parent has to be owned by the caller, writable, at or
below `user@UID.service` when the caller runs under one, and a child of it has to offer the pids controller. This
module never turns a controller on in another cgroup and never edits a unit.

The runner adds tasks of its own around the command (bubblewrap's two, none for Landlock), and the caller says how
many (`wrapper_tasks`) so the cap counts the command's tasks and not the runner's.
"""
from __future__ import annotations

import functools
import os
import select
import signal
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

METHOD_CGROUP = "cgroup"
METHOD_SYSTEMD_SCOPE = "systemd-scope"
METHOD_RLIMIT = "rlimit"
METHODS = (METHOD_CGROUP, METHOD_SYSTEMD_SCOPE, METHOD_RLIMIT)      # in the order they are tried; the last always holds

CGROUP_ROOT = Path("/sys/fs/cgroup")
SYSTEMD_RUN = "/usr/bin/systemd-run"
ENV = "/usr/bin/env"
SHELL = "/usr/bin/bash"                 # the same bash as sandbox_exec.SHELL, which imports this module and so cannot be imported here
CGROUP_NAME_PREFIX = "prismpath-sandbox-"
SCOPE_PROBE_SECONDS = 10
EVENTS_WAIT_MS = 2000
# systemd-run needs these to find the user's manager; nothing else of the caller's environment is handed on
MANAGER_VARIABLES = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
# the join step of a command started through a shell: write "0" (the writer itself) to cgroup.procs, then exec the command
JOIN_SCRIPT = 'echo 0 > "$1" || exit 125; shift; exec /usr/bin/env -i "$@"'   # env -i: the shell's own PWD and SHLVL must not reach bwrap


@dataclass
class ProcessLimit:
    """One call's hold on its process limit. `prefix` is the argv put before the command, `procs_file` the file an
    in process caller writes "0" to (the Landlock child, which cannot be wrapped once it is confined), and
    `uses_rlimit` says the caller must still apply RLIMIT_NPROC itself."""
    method: str
    allowance: int
    cgroup: Optional[Path] = None
    scope_environment: Dict[str, str] = field(default_factory=dict)
    scope_tasks: int = 0

    @property
    def uses_rlimit(self) -> bool:
        return self.method == METHOD_RLIMIT

    @property
    def procs_file(self) -> Optional[str]:
        return str(self.cgroup / "cgroup.procs") if self.cgroup is not None else None

    def environment(self, base: Dict[str, str]) -> Dict[str, str]:
        """`base` with what systemd-run needs to reach the user's manager, for the scope method."""
        return {**base, **self.scope_environment} if self.method == METHOD_SYSTEMD_SCOPE else dict(base)

    def prefix(self, join_in_shell: bool, clear_environment: bool = False) -> List[str]:
        """The argv to put before the command. A cgroup is joined by a shell step when `join_in_shell` (bubblewrap,
        whose command line is built outside), and by the caller itself otherwise. `clear_environment` starts the
        command through `env -i`, for a runner that must not hand the caller's environment on."""
        if self.method == METHOD_SYSTEMD_SCOPE:
            argv = [SYSTEMD_RUN, "--user", "--scope", "--quiet", "--collect", "-p", f"TasksMax={self.scope_tasks}", "--"]
            return argv + [ENV, "-i"] if clear_environment else argv
        if self.method == METHOD_CGROUP and join_in_shell:
            return [SHELL, "-c", JOIN_SCRIPT, "bash", str(self.procs_file)]
        return []

    def close(self) -> None:
        """End whatever is left in the cgroup and remove it. The scope method has nothing to remove."""
        if self.cgroup is not None:
            _remove_cgroup(self.cgroup)
            self.cgroup = None


def acquire(allowance: int, wrapper_tasks: int, methods: Sequence[str] = METHODS, root: Optional[Path] = None) -> ProcessLimit:
    """Hold a command to `allowance` tasks with the first of `methods` that works here. `wrapper_tasks` are the tasks the
    runner puts around the command. `rlimit` is always possible, so a list that ends with it never fails."""
    if allowance < 1:
        raise ValueError("the process limit is not positive")
    tasks = allowance + wrapper_tasks
    for method in methods:
        if method == METHOD_CGROUP:
            made = _make_cgroup(tasks, CGROUP_ROOT if root is None else root)
            if made is not None:
                return ProcessLimit(METHOD_CGROUP, allowance, cgroup=made)
        elif method == METHOD_SYSTEMD_SCOPE:
            environment = _scope_environment()
            if environment is not None and _scope_reachable(tuple(sorted(environment.items()))):
                return ProcessLimit(METHOD_SYSTEMD_SCOPE, allowance, scope_environment=environment, scope_tasks=tasks)
        elif method == METHOD_RLIMIT:
            return ProcessLimit(METHOD_RLIMIT, allowance)
        else:
            raise ValueError(f"unknown process limit method {method!r}")
    raise ValueError("no process limit method of those asked for can hold the limit here")


# ------------------------------------------------------------------------------------------------ the cgroup method
def _own_cgroup(cgroup_file: str = "/proc/self/cgroup") -> Optional[str]:
    """This process's cgroup v2 path (`0::/user.slice/...`), or None when it is not under the unified hierarchy."""
    try:
        with open(cgroup_file, encoding="utf-8") as handle:
            for line in handle.read().splitlines():
                if line.startswith("0::"):
                    return line[3:]
    except OSError:
        return None
    return None


def candidate_parents(root: Optional[Path] = None, own: Optional[str] = None, uid: Optional[int] = None) -> List[Path]:
    """The cgroups this user may make a child in, nearest first: the caller's own cgroup and each ancestor of it, up to
    `user@UID.service` when the caller runs under one and up to the cgroup root otherwise, keeping only those the user
    owns and may write. Nothing above `user@UID.service` is ever listed, whoever owns it."""
    root = CGROUP_ROOT if root is None else root
    own = _own_cgroup() if own is None else own
    uid = os.geteuid() if uid is None else uid
    if own is None or not (root / "cgroup.controllers").exists():
        return []
    parts = [part for part in own.split("/") if part]
    boundary = f"user@{uid}.service"
    lowest = parts.index(boundary) + 1 if boundary in parts else 0      # the delegated directory itself, or the root
    found = []
    for depth in range(len(parts), lowest - 1, -1):
        directory = root.joinpath(*parts[:depth])
        try:
            if os.stat(directory).st_uid == uid and os.access(directory, os.W_OK | os.X_OK):
                found.append(directory)
        except OSError:
            continue
    return found


def cgroup_parent(root: Optional[Path] = None) -> Optional[Path]:
    """The first parent below which a child with the pids controller can be made, or None. The child is removed again."""
    for parent in candidate_parents(root):
        probe = _make_child(parent, 1)
        if probe is not None:
            _remove_cgroup(probe)
            return parent
    return None


def _make_child(parent: Path, tasks: int) -> Optional[Path]:
    """A new cgroup below `parent` that can limit tasks, with `pids.max` set, or None (and nothing left behind)."""
    child = parent / f"{CGROUP_NAME_PREFIX}{os.getpid()}-{os.urandom(4).hex()}"
    try:
        child.mkdir(mode=0o700)
    except OSError:
        return None
    try:
        # the child offers the pids controller only when the parent turned it on for its children; this module never
        # turns one on, since that would edit a cgroup it did not make
        if "pids" not in (child / "cgroup.controllers").read_text(encoding="utf-8").split():
            raise OSError("no pids controller")
        (child / "pids.max").write_text(str(tasks), encoding="utf-8")
        if (child / "pids.max").read_text(encoding="utf-8").strip() != str(tasks):
            raise OSError("pids.max was not set")
    except OSError:
        _remove_cgroup(child)
        return None
    return child


def _make_cgroup(tasks: int, root: Path) -> Optional[Path]:
    for parent in candidate_parents(root):
        child = _make_child(parent, tasks)
        if child is not None:
            return child
    return None


def _kill_all(cgroup: Path) -> None:
    """SIGKILL every task in `cgroup`: `cgroup.kill` (Linux 5.14 and up) or, without it, each pid the cgroup lists."""
    if (cgroup / "cgroup.kill").exists():
        try:
            (cgroup / "cgroup.kill").write_text("1", encoding="utf-8")
        except OSError:
            pass
        return
    try:
        for pid in (cgroup / "cgroup.procs").read_text(encoding="utf-8").split():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except OSError:
                pass
    except OSError:
        pass


def _remove_cgroup(cgroup: Path) -> None:
    """Kill what is left in a cgroup this module made, wait once for it to be empty, and remove it. A cgroup that will not
    go is left, since removing it would need more than this user may do."""
    _kill_all(cgroup)
    try:
        with open(cgroup / "cgroup.events", "rb") as events:
            if b"populated 1" in events.read():
                poller = select.poll()
                poller.register(events.fileno(), select.POLLPRI | select.POLLERR)
                poller.poll(EVENTS_WAIT_MS)
    except OSError:
        pass
    try:
        cgroup.rmdir()
    except OSError:
        pass


# ------------------------------------------------------------------------------------------------ the scope method
def _scope_environment() -> Optional[Dict[str, str]]:
    """What systemd-run needs to reach this user's manager, or None when the program or the manager's socket is absent."""
    if not os.access(SYSTEMD_RUN, os.X_OK):
        return None
    environment = {name: os.environ[name] for name in MANAGER_VARIABLES if os.environ.get(name)}
    runtime = environment.get("XDG_RUNTIME_DIR")
    if not runtime or not os.path.isdir(os.path.join(runtime, "systemd")):
        return None
    return environment


@functools.lru_cache(maxsize=8)
def _scope_reachable(environment_items: tuple) -> bool:
    """Whether `systemd-run --user --scope` can start a command with a task limit, asked once by running `true`."""
    try:
        done = subprocess.run([SYSTEMD_RUN, "--user", "--scope", "--quiet", "--collect", "-p", "TasksMax=64", "--", "/usr/bin/true"],
                              env=dict(environment_items), capture_output=True, timeout=SCOPE_PROBE_SECONDS)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0
