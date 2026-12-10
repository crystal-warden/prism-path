"""A floor asked with a reading that lacks `zone_contract`, as a hook client or proxy that predates the field sends
one, reads the field as `unknown`: a floor rule that asks on an unknown contract still asks, and the floor does not
fall silent and leave the call to the release alone."""
from __future__ import annotations

from prismpath.distribution import floor as floors
from prismpath.tests import _dist
from prismpath.tests.test_distribution_agent_home import DEFAULT


def _floor(*rules):
    from prismpath.kernel.policy_source import compile_source
    head = "".join(f"field.{name}: {definition}\n" for name, definition in sorted(_dist.fields_of(DEFAULT).items()))
    return compile_source("---\nname: floor\nstart: core_decision\n" + head + "---\n## core_decision\n"
                          + "".join(rule + "\n" for rule in rules))


FLOOR = _floor('-> escalate agent:zone-contract-asked: when tool == "write_file" and zone_contract in ["breaks", "unknown"]',
               '-> allow: when tool == "write_file" and path_scope == "workspace"')
WRITE = {"tool": "write_file", "path_scope": "workspace", "command_class": "none", "git_op": "none",
         "net_dest": "none", "path_control": False, "zone_reach": "none", "classifier_version": 3,
         "kill_by_pattern": False, "path_glob": False, "path_in_toolchain": False, "path_symlink": False,
         "path_traversal": False, "proc_class": "none", "remote_class": "none", "zone_hold": "none"}


def test_a_reading_without_zone_contract_asks_the_floor_as_unknown():
    assert "zone_contract" in _dist.fields_of(DEFAULT)
    absent = floors.ask("agent", {"policy.core": FLOOR}, {"reading": dict(WRITE)}, floor=True)
    unknown = floors.ask("agent", {"policy.core": FLOOR}, {"reading": {**WRITE, "zone_contract": "unknown"}}, floor=True)
    assert absent.outcome == floors.ESCALATE and (absent.outcome, absent.cause) == (unknown.outcome, unknown.cause)
    held = floors.ask("agent", {"policy.core": FLOOR}, {"reading": {**WRITE, "zone_contract": "none"}}, floor=True)
    assert held.outcome == floors.ALLOW


def test_a_reading_without_zone_reach_never_reads_as_reaching_nothing():
    """The same for `zone_reach`: a reading without it is not one that reaches nothing, so no floor rule allows on it."""
    from prismpath.reading import classifier
    without = {k: v for k, v in WRITE.items() if k != "zone_reach"}
    answer = floors.ask("agent", {"policy.core": FLOOR}, {"reading": {**without, "zone_contract": "none"}}, floor=True)
    assert answer.outcome != floors.ALLOW
    assert classifier.zone_of({}, {"tool": "write_file"}, None)[0] == "unknown"


def test_a_reading_without_zone_hold_asks_the_floor_as_linked():
    """The same for `zone_hold`: a reading from a client that predates it reads as one run while a protected file is a
    link, so a floor rule that asks on that asks, and one that allows only an unlinked call does not allow it."""
    floor = _floor('-> escalate agent:zone-link-asked: when tool == "write_file" and zone_hold == "linked"',
                   '-> allow: when tool == "write_file" and path_scope == "workspace"')
    without = {k: v for k, v in WRITE.items() if k != "zone_hold"}
    absent = floors.ask("agent", {"policy.core": floor}, {"reading": {**without, "zone_contract": "none"}}, floor=True)
    linked = floors.ask("agent", {"policy.core": floor}, {"reading": {**WRITE, "zone_contract": "none",
                                                                        "zone_hold": "linked"}}, floor=True)
    assert absent.outcome == floors.ESCALATE and (absent.outcome, absent.cause) == (linked.outcome, linked.cause)
