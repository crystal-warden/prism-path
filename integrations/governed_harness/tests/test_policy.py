# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The agent policy: a checked core image in its canonical bytes, every target naming a registered cause,
and on EVERY reading of its field space the decision the owner's rules give (owner_rules.py), by the
Python reference and, when it is built, by the Lean oracle."""
import itertools
import json
import os
import subprocess
from pathlib import Path

import pytest

from integrations.governed_harness import classifier, owner_rules, policy
from prismpath.kernel import canon2, causes

ENUMS = {"tool": ["list_dir", "read_file", "write_file", "delete_path", "run_command", "git", "connect", "unknown"],
         "path_scope": ["none", "workspace", "outside", "unknown"],
         "command_class": ["none", "read_only", "mutating", "network", "git", "unknown"],
         "git_op": ["none", "local_read", "local_write", "mutating", "push", "network", "unknown"],
         "remote_class": ["none", "allowed", "other"],
         "net_dest": ["none", "model_api", "allowed_host", "other", "unknown"],
         "proc_class": ["none", "single", "tree", "unknown"],
         "zone_reach": ["none", "protected", "unknown"],
         "zone_contract": ["none", "breaks", "unknown"],
         "zone_hold": ["none", "linked"]}
BOOLS = ["path_in_toolchain", "path_control", "path_glob", "path_traversal", "path_symlink", "kill_by_pattern"]


# The field space is walked in slices so pytest-xdist can spread it over workers. A slice is a set of leading
# combinations (tool, path_scope, command_class), dealt out round robin in their fixed product order, and a slice walks
# every reading under its combinations. Two slices never share a combination, so no reading is in two, and every
# combination is in one, so none is in none. `test_the_slices_are_disjoint_and_cover_the_field_space` holds that.
SHARD_COUNT = 16
LEADING_FIELD_COUNT = 3


def _leading_combinations(shard_index, shard_count):
    leading_values = list(ENUMS.values())[:LEADING_FIELD_COUNT]
    return list(itertools.product(*leading_values))[shard_index::shard_count]


def _is_classifier_reading(reading):
    """The classifier gives a `net_dest` other than none only with a `connect`, a `proc_class` other than none only
    with a `run_command`, and so on, so a reading outside these pairings is not one it can give."""
    return not ((reading["net_dest"] != "none" and reading["tool"] != "connect") or
                (reading["proc_class"] != "none" and reading["tool"] != "run_command") or
                (reading["zone_reach"] != "none" and reading["tool"] not in ("write_file", "delete_path", "run_command")) or
                (reading["zone_contract"] != "none" and reading["tool"] not in ("write_file", "delete_path", "run_command")) or
                (reading["zone_hold"] != "none" and reading["tool"] not in ("run_command", "git")))


def field_space(shard_index=0, shard_count=1):
    """Every reading the classifier can give, or one slice of them: a `net_dest` other than none only with a `connect`,
    a `proc_class` other than none only with a `run_command`, a `zone_hold` other than none only with a shell command
    read as a `run_command` or `git` (a policy decides the others too, `test_the_other_readings_are_decided_as_well`).
    The default slice of one is the whole space, in the order the product gives."""
    names = list(ENUMS) + BOOLS
    remaining_values = [*list(ENUMS.values())[LEADING_FIELD_COUNT:], *([[False, True]] * len(BOOLS))]
    for leading in _leading_combinations(shard_index, shard_count):
        for values in itertools.product(*remaining_values):
            reading = dict(zip(names, (*leading, *values)))
            if _is_classifier_reading(reading):
                yield {"classifier_version": classifier.CLASSIFIER_VERSION, **reading}


@pytest.fixture(scope="module")
def agent_policy():
    return policy.Policy.load()


def test_the_image_is_its_canonical_bytes_and_the_source_canonicalizes_to_it():
    image = policy.POLICY_PATH.read_bytes()
    assert image.endswith(b"\n") and canon2.dumps(canon2.loads(image[:-1])) == image[:-1]
    from prismpath.kernel import policy_source
    assert policy_source.compile_source(policy.SOURCE_PATH.read_text(encoding="utf-8")) + b"\n" == image


def test_the_lean_port_accepts_the_image_and_every_target_names_a_registered_cause(agent_policy):
    import sys
    # core_policy is the Lean port's Python reference in formal/diff, which this test names itself rather than
    # rely on another integration's test having put it on the path first.
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "formal" / "diff"))
    import core_policy
    assert core_policy.load_policy(agent_policy.image) is None
    seen = set()
    for rule in agent_policy.doc["rules"]:
        kind, cause, code = policy.target_decision(rule["target"])
        if kind != "allow":
            assert causes.code(cause) == code and causes.cause_class(code) == "routing"
            seen.add(cause)
    assert seen == {name for code, name, _k, _d in causes._REGISTRY if 104 <= code <= 113 or code in (128, 130, 132, 174, 175)}


def test_the_reading_fields_are_the_policy_fields(agent_policy):
    assert sorted(classifier.base_reading()) == agent_policy.fields


def test_an_unknown_target_or_cause_is_no_decision():
    assert policy.target_decision("refuse_250") is None
    assert policy.target_decision("run") is None
    assert policy.target_decision("refuse_108") == ("refuse", "agent:glob-path", 108)
    assert policy.target_decision("escalate_113") == ("escalate", "agent:push-escalated", 113)


def _want(reading):
    kind, cause = owner_rules.expected(reading)
    return kind, cause


@pytest.mark.parametrize("shard_index", range(SHARD_COUNT))
def test_every_reading_decides_as_the_owner_rules_say(agent_policy, shard_index):
    """One slice of the whole field space the classifier gives, through the reference: the image and the rules
    agree. The slices together are the 3,225,600 readings (`test_the_slices_are_disjoint_and_cover_the_field_space`)."""
    disagree = []
    for reading in field_space(shard_index, SHARD_COUNT):
        decision = agent_policy.decide(agent_policy.reading_bytes(reading))
        if (decision.kind, decision.cause) != _want(reading):
            disagree.append((reading, decision))
    assert disagree == []


def test_the_slices_are_disjoint_and_cover_the_field_space():
    """No leading combination is in two slices and every one is in a slice, so no reading is walked twice or missed,
    and the slices hold exactly the readings the classifier gives."""
    all_combinations = _leading_combinations(0, 1)
    dealt = [combination for shard_index in range(SHARD_COUNT)
             for combination in _leading_combinations(shard_index, SHARD_COUNT)]
    assert len(dealt) == len(set(dealt)) and set(dealt) == set(all_combinations)
    in_slices = sum(1 for shard_index in range(SHARD_COUNT) for _reading in field_space(shard_index, SHARD_COUNT))
    assert in_slices == 100 * 4 * 6 * 7 * 3 * 2 ** 6    # 100 tool, net_dest, proc_class, zone_reach, zone_contract and zone_hold


def test_the_other_readings_are_decided_as_well(agent_policy):
    """The readings the classifier never gives (a destination without a connect, a process class without a command),
    a seeded sample of the whole product: the image and the rules agree on them too."""
    import random
    rng = random.Random(20261120)
    for _ in range(6000):
        reading = {"classifier_version": classifier.CLASSIFIER_VERSION,
                   **{name: rng.choice(values) for name, values in ENUMS.items()},
                   **{name: rng.random() < 0.5 for name in BOOLS}}
        decision = agent_policy.decide(agent_policy.reading_bytes(reading))
        assert (decision.kind, decision.cause) == _want(reading), reading


def _oracle():
    path = os.environ.get("PRISMPATH_CORE_ORACLE") or str(Path(__file__).resolve().parents[3] / "formal" / ".lake" / "build" / "bin" / "core-oracle")
    if not Path(path).exists():
        pytest.skip("the Lean oracle is not built (cd formal && lake build core-oracle)")
    return path


def test_the_lean_oracle_decides_every_reading_as_the_reference(agent_policy):
    oracle = _oracle()
    readings = [agent_policy.reading_bytes(reading) for reading in field_space()]
    image = agent_policy.image
    batch = 262144          # readings per oracle process: one process on every reading holds too much memory
    for start in range(0, len(readings), batch):
        part = readings[start:start + batch]
        data = bytearray(f"case all {len(part)}\n{len(image)}\n".encode() + image + b"\n")
        for raw in part:
            data += f"{len(raw)}\n".encode() + raw + b"\n"
        out = subprocess.run([oracle, "--batch"], input=bytes(data), capture_output=True, check=True).stdout
        row = json.loads(out.decode())     # the oracle's own output, not a hashed document
        assert row["policy"] == {"policy": "accepted"}
        assert len(row["readings"]) == len(part)
        for raw, lean in zip(part, row["readings"]):
            mine = agent_policy.verdict(raw)
            assert (lean["verdict"], lean.get("target"), lean.get("cause")) == \
                (mine["verdict"], mine.get("target"), mine.get("cause"))


@pytest.mark.parametrize("change,cause", [
    ({"classifier_version": 4}, "route:contract-violation"),
    ({"path_glob": 1}, "route:contract-violation"),
    ({"tool": None}, "route:contract-violation"),
])
def test_a_reading_the_boundary_refuses_never_runs(agent_policy, change, cause):
    reading = {**classifier.base_reading(), "tool": "list_dir", "path_scope": "workspace", **change}
    decision = agent_policy.decide(canon2.dumps(reading))
    assert (decision.kind, decision.cause) == ("refuse", cause) and not decision.runs


def test_a_missing_field_is_refused_and_an_undefined_one_changes_nothing(agent_policy):
    reading = {**classifier.base_reading(), "tool": "list_dir", "path_scope": "workspace"}
    del reading["path_glob"]
    assert agent_policy.decide(canon2.dumps(reading)).cause == "route:contract-violation"
    extra = {**classifier.base_reading(), "tool": "list_dir", "path_scope": "workspace", "trust_me": True}
    assert agent_policy.decide(canon2.dumps(extra)).kind == "allow"


def test_a_reading_not_in_its_canonical_bytes_or_with_a_float_is_refused(agent_policy):
    reading = {**classifier.base_reading(), "tool": "list_dir", "path_scope": "workspace"}
    spaced = canon2.dumps(reading).replace(b",", b", ")
    assert agent_policy.decide(spaced).cause == "reading:not-canonical"
    floated = canon2.dumps(reading).replace(b'"classifier_version":3', b'"classifier_version":3.0')
    assert agent_policy.decide(floated).cause == "reading:unreadable"
    assert agent_policy.decide(b"[1]").cause == "reading:not-object"


def test_what_no_rule_allows_is_refused_by_the_core(agent_policy):
    reading = {**classifier.base_reading(), "tool": "run_command", "command_class": "none"}
    decision = agent_policy.decide(canon2.dumps(reading))
    assert (decision.kind, decision.cause, decision.cause_code) == ("refuse", "route:no-matching-edge", 32)
