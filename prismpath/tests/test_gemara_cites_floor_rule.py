# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The Gemara export names the rule that answered, and which outcome line speaks for a receipt, from the same code the
action floor and the run store use, so it can never cite a rule the floor did not pick.

The authorities are `prismpath.distribution.floor_match.deciding_core_rule` (the first rule whose condition holds) and
`run_store.OUTCOME_SOURCES` (strongest source first). The exporter keeps no evaluator and no ranking of its own."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any, Iterator, List, Mapping, Optional

import pytest

from prismpath import kinds_builtin  # noqa: F401  registers the agent kind the floor reads policies under
from prismpath.agent import policy as agent_policy, profile
from prismpath.distribution import floor, floor_match
from prismpath.exports import gemara
from prismpath.information import fixed as fixed_points
from prismpath.kernel import canon2
from prismpath.ledgers import run_store
from prismpath.tests import test_distribution_gemara as gemara_tests

CORE_RECEIPT = "prismpath.core-receipt/1"


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    yield home


def _record_for(policy_doc: Mapping[str, Any], reading: Mapping[str, Any], target: str) -> gemara.DecisionRecord:
    receipt = {"format": CORE_RECEIPT, "decision": "route", "target": target}
    return gemara.record_from_dict({"receipt": receipt, "reading": dict(reading)}, policy_doc=policy_doc)


def test_the_export_cites_the_rule_the_floors_own_matcher_picks():
    image = gemara_tests._default_policy_image()
    policy = agent_policy.Policy(image)
    names, constant, groups = profile.domain_classes([policy.doc])
    rng = random.Random(20261211)
    compared = 0
    for _ in range(600):
        combo = [rng.choice(group) for group in groups]
        reading = dict(zip(names, (rng.choice(members) for members in combo)), **constant)
        verdict = policy.decide(policy.reading_bytes(reading)).verdict
        if verdict.get("verdict") != "route":
            continue
        answered = floor.ask("agent", {"policy.core": image}, {"reading": reading})
        if answered.rule is None:
            continue
        record = _record_for(policy.doc, reading, verdict["target"])
        assert answered.rule == f"policy.core:{record.policy_rule_index}", reading
        compared += 1
    assert compared > 300


def _two_rule_policy() -> dict:
    return {"rules": [{"when": ["truthy", "flag"], "target": "refuse_a"}, {"when": ["always"], "target": "allow_b"}]}


def test_the_export_follows_the_floors_matcher_when_the_matcher_reads_a_condition_differently(
        monkeypatch: pytest.MonkeyPatch):
    policy_doc, reading = _two_rule_policy(), {"other": 1}
    # the floor cannot tell whether an absent flag holds, so no rule is attributed
    assert floor.deciding_core_rule(policy_doc["rules"], reading) is None
    assert _record_for(policy_doc, reading, "allow_b").policy_rule_index is None
    real = floor_match.condition_holds

    def absent_is_false(condition: Any, given: Mapping[str, Any]) -> Optional[bool]:
        held = real(condition, given)
        return False if held is None else held

    monkeypatch.setattr(floor_match, "condition_holds", absent_is_false)
    picked = floor.deciding_core_rule(policy_doc["rules"], reading)
    assert picked is not None and picked[0] == 1
    assert _record_for(policy_doc, reading, "allow_b").policy_rule_index == 1


def test_a_rule_whose_target_is_not_the_receipts_is_no_attribution():
    policy_doc = _two_rule_policy()
    assert _record_for(policy_doc, {"flag": True}, "refuse_a").policy_rule_index == 0
    assert _record_for(policy_doc, {"flag": True}, "allow_b").policy_rule_index is None


def _escalation_run_with_outcomes(tmp_path: Path, sources: List[str]) -> Path:
    """An unsealed run of one escalated write, with an outcome line of each of `sources` bound to its receipt."""
    ws = tmp_path / "ws-unsealed"
    run_dir = gemara_tests._build_real_run(tmp_path, "unsealed", [
        ({"tool": "write_file", "args": {"path": str(ws / "a.py"), "content": "x"}}, fixed_points.fixed("protected"),
         "toolu_01Rank", None)], seal=False)
    lines = [canon2.dumps({"format": run_store.OUTCOME_FORMAT, "i": number, "source": source, "event": source,
                           "tool": "Write", "outcome": "ran", "decision": "escalate", "receipt": 0})
             for number, source in enumerate(sources)]
    (run_dir / run_store.OUTCOMES).write_bytes(b"\n".join(lines) + b"\n")
    return run_dir


def _outcome_source_cited(run_dir: Path) -> str:
    bundle = gemara.export_run(run_dir, unverified=True, fallback_timestamp="2025-12-06T05:46:40Z")
    message = bundle["enforcement_log"]["actions"][0]["message"]
    return message.split("source=")[1].split(",")[0].split(")")[0]


def test_the_outcome_the_export_cites_is_the_strongest_source_run_store_declares(tmp_path: Path):
    run_dir = _escalation_run_with_outcomes(tmp_path, ["session-end", "hook", "runner"])
    assert run_store.OUTCOME_SOURCES[0] == "hook"
    assert _outcome_source_cited(run_dir) == "hook"


def test_the_export_ranks_outcome_sources_in_the_order_run_store_declares(tmp_path: Path,
                                                                           monkeypatch: pytest.MonkeyPatch):
    run_dir = _escalation_run_with_outcomes(tmp_path, ["hook", "runner"])
    monkeypatch.setattr(run_store, "OUTCOME_SOURCES", ("runner", "hook", "session-end"))
    assert _outcome_source_cited(run_dir) == "runner"
