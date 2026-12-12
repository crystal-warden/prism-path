# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The sandbox port: run one shell command so that what it can reach is set by a profile and not by the command.

A backend confines the command or does not run it. One that cannot confine it here raises `SandboxUnavailable`, and
the command was not run. A command that runs and fails is a `SandboxResult`, never an exception.

The profile is the agent's `Profile` (`prismpath.agent.profile`), the one type a signed policy image is projected
onto. The port names it as `Any` because a port imports no adapter.

The adapters are `prismpath.agent.sandbox_exec.BwrapSandbox` (bubblewrap) and
`prismpath.agent.landlock.LandlockSandbox` (Landlock, for a profile with no network, where bubblewrap cannot nest).
The code node worker sandbox (`prismpath.workers.sandbox`) runs a handler, not a command, and keeps its own envelope;
it shares the bubblewrap line builder (`prismpath.onion.bwrap`) and not this port.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Protocol, Sequence, runtime_checkable


class SandboxUnavailable(RuntimeError):
    """The sandbox is missing or could not start, so nothing was run."""


@dataclass(frozen=True)
class SandboxResult:
    returncode: int
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    backend: str = "bwrap"
    limit_method: str = "rlimit"        # how the process limit was held: cgroup, systemd-scope or rlimit (prismpath/agent/process_limit.py)


@runtime_checkable
class Sandbox(Protocol):
    backend: str                                    # "bwrap" or "landlock"

    def supported(self) -> bool:
        """True when the backend is there to be used. It may still fail to start, which `run` raises."""
        ...

    def refusal(self, profile: Any, workspace: Path) -> str:
        """Why this backend cannot hold a call under `profile` here, or '' when it can."""
        ...

    def run(self, command: str, workspace: Path, profile: Any, *, stdin: Optional[bytes] = None, cwd: str = "",
            control_paths: Sequence[str] = ()) -> SandboxResult:
        """Run one shell command string in `workspace`, starting in `cwd` below it, with the further `control_paths`
        held read only beside the fixed ones. `SandboxUnavailable` when it cannot be confined."""
        ...
