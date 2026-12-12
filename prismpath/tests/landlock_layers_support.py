# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Test support: run a command under the Landlock backend with one layer of the confinement off, through the test's own
child entry point (landlock_layers_child.py), since the production child refuses such a job.

The tests that show each layer stops what it should on its own need this. No production signature takes a layer
switch (prismpath/agent/landlock.py), so this module is the one place that reaches the private runner, and a test that
imports it says plainly that it is weakening a sandbox on purpose."""
from pathlib import Path
from typing import Optional, Sequence

from prismpath.agent import landlock
from prismpath.agent.profile import Profile
from prismpath.ports.sandbox import SandboxResult

CHILD = Path(__file__).resolve().parent / "landlock_layers_child.py"


def run_landlock_with_layers(command: str, workspace: Path, profile: Optional[Profile] = None, stdin: Optional[bytes] = None,
                             cwd: str = "", control_paths: Sequence[str] = (), net_rules: bool = True,
                             seccomp: bool = True, scope_rules: bool = True) -> SandboxResult:
    layers = {"net_rules": net_rules, "seccomp": seccomp, "scope_rules": scope_rules}
    return landlock._run_landlock_layers(command, workspace, profile, stdin, cwd, control_paths, layers, CHILD)
