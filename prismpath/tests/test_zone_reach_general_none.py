# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Context Cloud's general `none` is evidence, not an allow (the owner's decision of 2026-12-06).

Review rounds kept finding edits that Context Cloud's general reading answers `no` and that do reach protected code. So
a `none` that rests on that reading reads `unknown` (`general_none_not_trusted`), and Context Cloud's answer stays in
the record (`cc_certainty`, `stats["context_cloud_said"]`). Exactly two ways still read `none`. The program is
unchanged (`contextcloud.unchanged_tree`, which decodes the source as Python does), or the edit is confined to the test
roots of a held test_roots statement (`_held_test_roots`, a hook the contract profiles branch fills).

The fixtures run the Claude Code hook's own function under `agent_default` with the stand-in `contextcloud` of
prismpath/tests/test_zones.py. The cases of the review of rules version 8 are named by the review's own names."""
import pytest

from prismpath.information import contextcloud
from prismpath.tests.test_zone_reach_allowlist import _edit, _index, default, world  # noqa: F401 - fixtures
from prismpath.tests.test_zones import home, image  # noqa: F401 - fixtures


def _reasons(result):
    return {entry["reason"] for entry in result.zone_unknown}


SIMPLE = {"safe.py": "def entry(t):\n    return t + 1\n", "shapes.py": "def loud(t):\n    fee = 3\n    return t + fee\n"}


def test_a_general_none_reads_unknown_and_keeps_what_context_cloud_said(world, default):
    _index(world, SIMPLE)
    result, point = _edit(world, "shapes.py", "fee = 3", "fee = 300", default, ("safe.entry",))
    assert result.reading["zone_reach"] == "unknown" and result.decision.kind != "allow"
    assert _reasons(result) == {"general_none_not_trusted"}
    assert point.stats["context_cloud_said"] == "none"
    assert point.stats["questions"] >= 1  # Context Cloud was asked, and its answer is kept as evidence


@pytest.mark.parametrize("old,new", [("fee = 3", "fee = 3  # a note"), ("    return t + fee\n", "    return t + fee\n\n\n"),
                                     ("fee = 3", "fee = (3)")])
def test_an_unchanged_program_reads_none_and_asks_nothing(world, default, old, new):
    """The first way: the old and new texts parse to the same tree, so nothing that runs can differ."""
    _index(world, SIMPLE)
    result, point = _edit(world, "shapes.py", old, new, default, ("safe.entry",))
    assert result.reading["zone_reach"] == "none" and result.decision.kind == "allow"
    assert "context_cloud_said" not in point.stats and not point.stats.get("questions")


def test_the_test_roots_hook_holds_nothing_until_the_contract_branch_fills_it(world, default):
    """The second way is a hook the contract profiles branch fills when it merges. Here no statement is held."""
    _index(world, SIMPLE)
    result, point = _edit(world, "shapes.py", "fee = 3", "fee = 300", default, ("safe.entry",))
    assert point._held_test_roots("shapes.py", None) is False


def test_the_unchanged_tree_rule_compares_trees_not_text():
    assert contextcloud.unchanged_tree(b"x = 1\n", b"x  =  1   # c\n") == "unchanged"
    assert contextcloud.unchanged_tree(b"x = 1\n", b"x = 2\n") == "changed"
