# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The one bubblewrap command line builder. Every sandbox that starts bwrap spells its options here.

A profile builds its line by calling the methods in the order its words go on the line, so the order is the
profile's and the spelling of each option is this module's. There are two profiles. The per call sandbox
(`prismpath.agent.sandbox_exec.bwrap_argv`, which the outer agent sandbox and the governed harness also use) and the
code node worker sandbox (`prismpath.workers.sandbox`), which keeps its own envelope. The builder adds no option
a profile did not ask for and takes no decision. It reads nothing from the host.
"""
from __future__ import annotations

from typing import Dict, List, Sequence


def empty_env() -> Dict[str, str]:
    """An empty process environment for bwrap itself.

    Inside a bwrap PID namespace `/proc/1/environ` is bwrap's own process environment; `--clearenv` only clears the
    child's. Starting bwrap with this keeps everything the caller holds out of `/proc` inside the sandbox.
    """
    return {}


class BwrapLine:
    """One bwrap command line, built word by word."""

    def __init__(self, binary: str) -> None:
        self._words: List[str] = [binary]

    def _add(self, *words: str) -> "BwrapLine":
        self._words.extend(words)
        return self

    # namespaces and the process
    def unshare_all(self) -> "BwrapLine":
        return self._add("--unshare-all")

    def unshare(self, *namespaces: str) -> "BwrapLine":
        """`--unshare-NAME` for each of `namespaces` (pid, ipc, uts, net, ...), in that order."""
        return self._add(*(f"--unshare-{name}" for name in namespaces))

    def share_net(self) -> "BwrapLine":
        return self._add("--share-net")

    def die_with_parent(self) -> "BwrapLine":
        return self._add("--die-with-parent")

    def new_session(self) -> "BwrapLine":
        return self._add("--new-session")

    def cap_drop(self, capability: str) -> "BwrapLine":
        return self._add("--cap-drop", capability)

    # the environment
    def clearenv(self) -> "BwrapLine":
        return self._add("--clearenv")

    def setenv(self, name: str, value: str) -> "BwrapLine":
        return self._add("--setenv", name, value)

    # the filesystem
    def bind(self, source: str, destination: str) -> "BwrapLine":
        return self._add("--bind", source, destination)

    def ro_bind(self, source: str, destination: str) -> "BwrapLine":
        return self._add("--ro-bind", source, destination)

    def symlink(self, target: str, link: str) -> "BwrapLine":
        return self._add("--symlink", target, link)

    def proc(self, path: str) -> "BwrapLine":
        return self._add("--proc", path)

    def dev(self, path: str) -> "BwrapLine":
        return self._add("--dev", path)

    def tmpfs(self, path: str) -> "BwrapLine":
        return self._add("--tmpfs", path)

    def chdir(self, path: str) -> "BwrapLine":
        return self._add("--chdir", path)

    def raw(self, words: Sequence[str]) -> "BwrapLine":
        """Words a caller built itself (the launcher's private home and its staged files), placed as they are."""
        return self._add(*words)

    # the end of the line
    def command(self, argv: Sequence[str], *, separator: bool = False) -> List[str]:
        """The whole line with `argv` as the command, after `--` when `separator` is set."""
        return [*self._words, *(["--"] if separator else []), *argv]
