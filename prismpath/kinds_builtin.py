# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Every built in target kind, loaded once by each surface that starts a process.

A target kind registers itself when its module is imported (`prismpath.distribution.kinds.register`), and the trust
path imports no kind. So a process knows the kinds its surface loaded and no other: a PEP of a kind that was never
loaded is refused with "no enforcement point of kind", and an artifact whose reader was never registered does not
read. `load_cfs` registers the `cfs` kind from a source tree when `policy compile --target cfs` asks for it. `load` imports the `agent` and `gateway` kinds, and registers the reader of `net.dests` that finds the XDP
edge's own reader (`prismpath-ebpf/net_dist.py`) beside the package when a destination table is first read. That
module registers its reader and its comparator itself when it is imported. A tree that does not carry it refuses the
artifact rather than guessing at it. Neither tree is put on `sys.path`; `prismpath.tree_modules` reaches them.

`prismpath.cli.main`, `python -m prismpath.mission_control`, the agent's hook (through `prismpath.agent.commands`)
and the gateway (through `prismpath.gateway.proxy`) load what they use. A tool that verifies or compares envelopes
of every kind calls `load` first.
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

from prismpath import tree_modules

EDGE_DIR = Path(__file__).resolve().parents[1] / "prismpath-ebpf"


def edge_reader():
    """`net_dist`, the XDP edge's reader of `net.dests` and its loader adapter, from `prismpath-ebpf/` beside the
    package. `Refused` with `dist:bad-format` in a tree that does not carry it, so a destination table is never
    taken unread."""
    from prismpath.distribution import kinds
    if "net_dist" in sys.modules:
        return sys.modules["net_dist"]
    if not (EDGE_DIR / "net_dist.py").is_file():
        raise kinds.Refused(kinds.BAD_FORMAT, "this tree has no reader of the XDP edge's destination table")
    tree_modules.serve_flat_modules(EDGE_DIR)
    return importlib.import_module("net_dist")


def read_dests(body: bytes):
    """`net.dests`, read by the edge's own reader (`net_dist.read_dests`)."""
    return edge_reader().read_dests(body)


REPO_DIR = Path(__file__).resolve().parents[1]


class CfsUnavailable(RuntimeError):
    """The tree carries a cFS app that cannot be loaded, so a command that asked for it refuses."""


def load_cfs() -> None:
    """Register the `cfs` kind from `integrations/cfs/dist_kind.py` beside the package, for a command that asks for it
    (`prismpath policy compile --target cfs`). Only a source tree carries the cFS app, and the kind is not one of the
    built in kinds `load` registers, so it is loaded when it is asked for and nowhere else. A tree that does not carry
    it leaves the kind unregistered, and the command that asked refuses rather than check nothing."""
    if not (REPO_DIR / "integrations" / "cfs" / "dist_kind.py").is_file():
        return
    try:
        tree_modules.load_package("integrations", REPO_DIR / "integrations")
        module = importlib.import_module("integrations.cfs.dist_kind")
    except ImportError as error:
        raise CfsUnavailable(f"the cFS app in this tree could not be loaded ({error})") from error
    if not str(Path(module.__file__).resolve()).startswith(str(REPO_DIR)):
        raise CfsUnavailable(f"the integrations package found is not this tree's ({module.__file__})")


def load() -> None:
    """Register every built in kind. Loading again changes nothing."""
    from prismpath.agent import dist_kind as _agent  # noqa: F401 - registers the agent kind
    from prismpath.distribution import kinds
    from prismpath.gateway import dist_kind as _gateway  # noqa: F401 - registers the gateway kind
    if "net.dests" not in kinds.READERS:
        kinds.register_reader("net.dests", read_dests)
