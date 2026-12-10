# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Tests that assert what the product repository's export does not carry are not collected in the
research repository, which carries all of it. The research repository is told by the standalone
JavaScript kernel beside the package; the export has no such file, so there every test is collected."""
from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent.parent
_CARRIES_THE_JAVASCRIPT_KERNEL = (_PACKAGE / "portable" / "prismpath.mjs").exists()

# each of these asserts an absence the export guarantees: no JavaScript engine in the package
_ASSERTS_AN_ABSENCE = ("test_cli_without_js_engine.py",)

collect_ignore = list(_ASSERTS_AN_ABSENCE) if _CARRIES_THE_JAVASCRIPT_KERNEL else []


# The profile's walk over a policy's reading domain (`profile.needs_all`) is a pure
# function of the policy document and the fields read besides it, and dozens of tests compile the same starter images.
# Within one test session each (document, fields) pair is walked once and the answer shared. A test that checks the
# walk itself gives the same answer twice is marked `fresh_needs` and walks every time.
import json as _json

import pytest as _pytest

from prismpath.agent import profile as _profile

_WALK = _profile.needs_all
_WALKED = {}


def _shared_needs_all(policy, read_also=()):
    key = (_json.dumps(policy.doc, sort_keys=True), tuple(read_also))
    if key not in _WALKED:
        _WALKED[key] = _WALK(policy, read_also)
    return _WALKED[key]


_profile.needs_all = _shared_needs_all


@_pytest.fixture(autouse=True)
def _fresh_needs(request, monkeypatch):
    if request.node.get_closest_marker("fresh_needs"):
        monkeypatch.setattr(_profile, "needs_all", _WALK)
    yield


@_pytest.fixture(autouse=True)
def _hook_errors_in_a_throwaway_home(monkeypatch, tmp_path_factory):
    """A hook error answer records a line in the agent home (prismpath/agent/hook_errors.py). Without this, a test that
    makes the hook fail in its own process would write the developer's real home."""
    from prismpath.agent import hook_errors
    directory = tmp_path_factory.mktemp("hook-errors")
    monkeypatch.setattr(hook_errors, "default_home", lambda: directory)
    yield


# Every built in target kind, as each surface loads them (prismpath/kinds_builtin.py). A test that needs a process
# without them runs one (tests/test_kinds_registry.py).
from prismpath import kinds_builtin as _kinds_builtin  # noqa: E402

_kinds_builtin.load()


# CI splits the installed package suite across runners. PRISMPATH_TEST_SHARD is "index/count", for example "0/3",
# and each runner keeps the test files whose path hashes to its index, so every file runs on exactly one runner and
# a file's tests stay together for --dist loadfile. Unset, every test runs. A malformed value is an error, never a
# silent full or empty run.
def pytest_collection_modifyitems(config, items):
    import os
    import zlib

    shard = os.environ.get("PRISMPATH_TEST_SHARD", "").strip()
    if not shard:
        return
    try:
        index_text, count_text = shard.split("/")
        index, count = int(index_text), int(count_text)
    except ValueError:
        raise _pytest.UsageError(f"PRISMPATH_TEST_SHARD must be index/count, got {shard!r}")
    if count < 1 or not 0 <= index < count:
        raise _pytest.UsageError(f"PRISMPATH_TEST_SHARD index must be in 0..{count - 1}, got {shard!r}")
    kept, dropped = [], []
    for item in items:
        file_name = item.nodeid.split("::", 1)[0]
        (kept if zlib.crc32(file_name.encode("utf-8")) % count == index else dropped).append(item)
    if dropped:
        config.hook.pytest_deselected(items=dropped)
    items[:] = kept
