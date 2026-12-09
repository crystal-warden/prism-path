# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`prismpath policy compile --target gateway` runs the gateway's own checks at compile time, on the line each one is
about (prismpath/gateway/target.py), through the kind registry."""
import subprocess
import sys
from pathlib import Path

from prismpath import kinds_builtin
from prismpath.gateway import target
from prismpath.kernel import policy_source as ps

kinds_builtin.load()
POLICIES = Path(__file__).resolve().parents[1] / "gateway" / "policy"
HEAD = ("---\nfield.http_reading_version: int min=1 max=1\nfield.method_class: category\nfield.path_class: category\n"
        "field.body_class: category\nfield.content_class: category\nfield.query: category\nfield.grant: category\n"
        "---\n## core_decision\n")


def _found(text, **kwargs):
    compiled = ps.compile_full(text)
    return [(ps.line_of(where, compiled.field_lines, compiled.rule_lines), message)
            for where, message in ps.COMPILE_CHECKS["gateway"](compiled.image, compiled.values, **kwargs)]


def test_the_gateway_registers_its_checks_with_the_registry():
    assert ps.COMPILE_CHECKS["gateway"].__module__ == "prismpath.gateway.dist_kind"


def test_every_shipped_gateway_source_passes_its_own_check():
    sources = sorted(POLICIES.glob("*.rules.md"))
    assert sources
    for source in sources:
        assert _found(source.read_text(encoding="utf-8")) == [], source.name


def test_a_value_outside_the_reading_is_named_on_its_rule_line():
    found = _found(HEAD + '-> allow: when method_class == "reed" and path_class == "orders"\n-> refuse gateway:request-refused: always\n')
    assert found == [(11, "a rule names method_class 'reed', which is outside the field's reading domain "
                          "(policy:out-of-domain)")]


def test_a_field_the_reading_does_not_give_is_named_on_its_declaration():
    found = _found(HEAD.replace("---\n## core", "field.tool: category\n---\n## core") + "-> allow: always\n")
    assert [line for line, _m in found] == [9]
    assert "the gateway's reading has no field tool" in found[0][1]


def test_a_missing_field_is_named_for_the_whole_policy():
    found = _found(HEAD.replace("field.grant: category\n", "") + "-> allow: always\n")
    assert found == [(0, "the policy declares no grant field, which every gateway policy reads")]


def test_a_field_of_another_kind_is_named():
    found = _found(HEAD.replace("field.query: category", "field.query: bool") + "-> allow: always\n")
    assert found == [(7, "the gateway's reading gives query as a category, not a bool")]


def test_a_version_range_the_reading_is_outside_is_named():
    found = _found(HEAD.replace("min=1 max=1", "min=2 max=2") + "-> allow: always\n")
    assert found and found[0][0] == 2 and "http_reading_version" in found[0][1]


def test_a_category_list_that_is_not_the_readings_classes_is_named():
    found = _found(HEAD.replace("method_class: category", "method_class: category read|write") + "-> allow: always\n")
    assert found == [(3, "method_class lists read|write, but the gateway's reading gives read|write|delete|other|unknown")]


def test_a_gateway_reads_no_information_point():
    found = _found(HEAD + "-> allow: always\n", information_points=("tests",))
    assert found and "no information point" in found[0][1]


def test_the_command_checks_a_gateway_source_and_refuses_a_bad_one(tmp_path):
    bad = tmp_path / "bad.rules.md"
    bad.write_text(HEAD.replace("---\n## core", "field.tool: category\n---\n## core") + "-> allow: always\n")
    run = [sys.executable, "-m", "prismpath", "policy", "compile"]
    good = subprocess.run(run + [str(POLICIES / "demo.rules.md"), "--target", "gateway"], capture_output=True)
    assert good.returncode == 0 and good.stdout.rstrip(b"\n") == (POLICIES / "demo.core.json").read_bytes().rstrip(b"\n")
    refused = subprocess.run(run + [str(bad), "--target", "gateway", "-o", str(tmp_path / "out.json")],
                             capture_output=True, text=True)
    assert refused.returncode == 2 and ":9:" in refused.stderr and not (tmp_path / "out.json").exists()


ABSENT = (POLICIES / "demo.rules.md").read_text(encoding="utf-8").replace(
    "field.grant: category", "field.grant: category absent=allowed").replace(
    "-> refuse gateway:request-refused: always", "-> allow: when grant == None\n-> refuse gateway:request-refused: always")


def test_a_field_that_allows_absence_is_checked_and_decides_as_the_gateway_runtime_does():
    assert _found(ABSENT) == []
    from prismpath.onion import home as onion_home
    policy = onion_home.policy_of("gateway", ps.compile_source(ABSENT))
    reading = {"http_reading_version": 1, "method_class": "write", "path_class": "other", "body_class": "none",
               "content_class": "none", "query": "none"}                       # no grant: absent
    assert policy.decide(policy.reading_bytes(reading)).kind == "allow"


def test_a_route_target_is_named_on_its_rule_line():
    found = _found(HEAD + '-> review: when method_class == "read"\n-> allow: always\n')
    assert found == [(11, "the gateway acts on allow, refuse and escalate only, not the route review")]


def test_gateway_init_runs_the_same_checks(tmp_path):
    import pytest
    from prismpath.gateway import cli as gateway_cli
    from prismpath.onion import home as onion_home
    bad = tmp_path / "bad.rules.md"
    bad.write_text(HEAD + '-> allow: when method_class == "reed"\n', encoding="utf-8")
    with pytest.raises(onion_home.AgentError, match="rule 1: a rule names method_class 'reed'"):
        gateway_cli.init(tmp_path / "home", str(bad))
    assert not (tmp_path / "home").exists()
