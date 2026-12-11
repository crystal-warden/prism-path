# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Where the reference refuses instead of raising, held for the Rust port to match
(`prismpath/portable/conformance/core_image.json` holds the same walks)."""
import pytest

from prismpath.agent import policy as agent_policy
from prismpath.kernel import canon2, domain as kernel_domain
from prismpath.ledgers import core_evidence

WIDE = "int min=0 max=100000000000 absent=allowed"
PLAIN = kernel_domain.ReadingDomain(name="plain", categories={"color": ("red", "green")})


def _document(fields, when):
    return {"fields": fields, "rules": [{"when": when, "effect": "allow"}]}


@pytest.mark.parametrize("when", [
    ["cmp", "count", "==", ["none"]],
    ["in", "count", [["int", 3], ["none"]]],
])
def test_the_boundary_walk_of_a_wide_integer_with_an_absence_test_is_refused(when):
    with pytest.raises(kernel_domain.DomainError):
        kernel_domain.domain_classes([_document({"count": WIDE}, when)], PLAIN, boundary_ints=True)


@pytest.mark.parametrize("constant", [["str", ["red"]], ["str", {"a": 1}]])
def test_a_list_or_an_object_as_a_rule_constant_is_outside_the_domain(constant):
    document = _document({"color": "category"}, ["cmp", "color", "==", constant])
    assert "outside the field's reading domain" in kernel_domain.outside_domain(document, PLAIN)


def test_a_list_as_a_bool_constant_is_outside_the_domain():
    document = _document({"flag": "bool"}, ["in", "flag", [["bool", [1]]]])
    assert "outside the field's reading domain" in kernel_domain.outside_domain(document, PLAIN)


def test_the_outside_domain_verdict_carries_its_code_for_a_receipt():
    policy = agent_policy.Policy(agent_policy.starter_path(next(iter(agent_policy.STARTERS))).read_bytes())
    category = next(name for name, text in policy.doc["fields"].items() if text.split()[:1] == ["category"]
                    and name in policy.domain.categories)
    decision = policy.decide(canon2.dumps({category: "no-such-value"}))
    assert decision.cause == "policy:out-of-domain"
    assert decision.verdict["code"] == decision.cause_code
    assert core_evidence.receipt_decision(decision.verdict)["cause_code"] == decision.cause_code
