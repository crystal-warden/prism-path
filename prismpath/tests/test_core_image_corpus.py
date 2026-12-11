# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The frozen vectors of the core image library (portable/conformance/core_image.json) are what the live reference
produces, and cover what the Rust port is held to.

`prismpath.kernel.decision.Policy` and `prismpath.kernel.domain` are the reference. The vectors record how each seeded
image is built under a reading domain, every reading's decision, the reading domain walk and the policy.core cases of the
distribution corpus that name a value outside a domain. `prismpath-hotswap-rs/tests/test_core_image.rs` replays them
from its crate copy, and `tools/fixture_sync.py` holds the copy to this file."""
import importlib.util
import json

from prismpath.tests._repo import repo_file

VECTORS = repo_file("prismpath", "portable", "conformance", "core_image.json")
DOC = json.loads(VECTORS.read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("gen_core_image_fixtures", VECTORS.parent.parent / "gen_core_image_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_silent_drift():
    assert _generator().render() == VECTORS.read_text(encoding="utf-8"), (
        "core_image.json no longer matches what the live reference produces. If the change is intended, "
        "run `python prismpath/portable/gen_core_image_fixtures.py` and review the diff.")


def test_the_domains_are_the_ones_the_kinds_register():
    from prismpath.distribution import kinds
    import prismpath.agent.dist_kind  # noqa: F401 - registers the agent kind
    import prismpath.gateway.dist_kind  # noqa: F401 - registers the gateway kind
    generator = _generator()
    for kind, name in DOC["kinds"].items():
        assert DOC["domains"][name] == generator.domain_json(kinds.reading_domain(kind)), kind
    assert set(DOC["kinds"]) == set(kinds.KINDS) - generator.INTEGRATION_KINDS


def test_the_vectors_cover_every_way_an_image_is_built_and_every_decision():
    results = {case["build"]["result"] for case in DOC["images"]}
    assert {"accepted", "refused", "outside-domain", "unreadable"} <= results
    decisions = [row["decision"] for case in DOC["images"] for row in case.get("readings", ())]
    assert {decision["kind"] for decision in decisions} == {"allow", "refuse", "escalate"}
    causes = {decision["cause"] for decision in decisions}
    assert {"policy:out-of-domain", "route:contract-violation", "route:no-matching-edge", "reading:not-object"} <= causes
    assert any("error" in walk["result"] for walk in DOC["walks"]) and any("names" in walk["result"] for walk in DOC["walks"])
    assert any(len(walk["images"]) == 2 and "names" in walk["result"] for walk in DOC["walks"])
    assert len(DOC["distribution"]) >= 5 and DOC["adapter_checked"]
