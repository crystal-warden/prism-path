# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The frozen vectors of the widening comparators (portable/conformance/widening_compare.json) are what the live
reference produces, and cover every answer of each comparator.

`prismpath.distribution.widening.compare_policies` and the agent kind's `compare_hosts` and `compare_zones` are the
reference. `prismpath-hotswap-rs/tests/test_widening_compare.rs` replays the vectors from its crate copy, and
`tools/fixture_sync.py` holds the copy to this file."""
import importlib.util
import json

from prismpath.tests._repo import repo_file

VECTORS = repo_file("prismpath", "portable", "conformance", "widening_compare.json")
DOC = json.loads(VECTORS.read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("gen_widening_fixtures", VECTORS.parent.parent / "gen_widening_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_silent_drift():
    assert _generator().render() == VECTORS.read_text(encoding="utf-8"), (
        "widening_compare.json no longer matches what the live reference produces. If the change is intended, "
        "run `python prismpath/portable/gen_widening_fixtures.py` and review the diff.")


def test_every_comparator_has_every_answer_in_the_vectors():
    for part in ("policies", "hosts", "zones"):
        assert {row["answer"] for row in DOC[part]} == {"larger", "not-larger", "cannot-decide"}, part
    assert all(name in DOC["domains"] for name in DOC["bodies"].values() if name is not None)
