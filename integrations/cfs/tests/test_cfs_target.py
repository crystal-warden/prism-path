# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""`prismpath policy compile --target cfs` runs the cFS app's own checks at compile time, on the line each one is
about (integrations/cfs/target.py), through the kind registry."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from integrations.cfs import dist_kind  # noqa: E402,F401 - registers the cfs kind
from prismpath.kernel import policy_source as ps  # noqa: E402

POLICIES = ROOT / "integrations" / "cfs" / "prismpath_app" / "policy"
HEAD = ("---\nfield.cmd_class: int min=0 max=10\nfield.thrust_pct: int min=0 max=200\nfield.slew_deg: int min=0 max=180\n"
        "field.ground_contact: bool\nfield.monitor_ok: bool\n---\n## core_decision\n")


def _found(text, **kwargs):
    compiled = ps.compile_full(text)
    return [(ps.line_of(where, compiled.field_lines, compiled.rule_lines), message)
            for where, message in ps.COMPILE_CHECKS["cfs"](compiled.image, compiled.values, **kwargs)]


def test_the_cfs_kind_registers_its_checks_with_the_registry():
    assert ps.COMPILE_CHECKS["cfs"].__module__ == "integrations.cfs.dist_kind"


def test_every_shipped_cfs_source_passes_its_own_check():
    sources = sorted(POLICIES.glob("*.rules.md"))
    assert sources
    for source in sources:
        assert _found(source.read_text(encoding="utf-8")) == [], source.name


def test_a_field_the_layout_does_not_hold_is_named_on_its_declaration():
    found = _found(HEAD.replace("---\n## core", "field.fuel: int min=0 max=9\n---\n## core") + "-> allow: always\n")
    assert [line for line, _m in found] == [7] and "has no field fuel" in found[0][1]


def test_a_missing_layout_field_is_named_for_the_whole_policy():
    found = _found(HEAD.replace("field.monitor_ok: bool\n", "") + "-> allow: always\n")
    assert found == [(0, "the policy declares no monitor_ok field, which the cFS app's reading layout holds")]


def test_a_field_with_other_bounds_than_the_layout_is_named():
    found = _found(HEAD.replace("min=0 max=200", "min=0 max=300") + "-> allow: always\n")
    assert found == [(3, "the cFS app's layout gives thrust_pct as `int min=0 max=200`, not `int min=0 max=300`")]


def test_a_category_field_is_named():
    found = _found(HEAD.replace("field.ground_contact: bool", "field.ground_contact: category") + "-> allow: always\n")
    assert found == [(5, "the cFS app reads only bool and int fields, not category")]


def test_more_rules_than_the_table_holds_are_named_on_the_first_one_over():
    rules = "".join(f"-> refuse route:contract-violation: when cmd_class == {n % 10} and slew_deg == {n}\n"
                    for n in range(17))
    found = _found(HEAD + rules + "-> allow: always\n")
    assert found == [(25, "the table holds 16 rules and this is rule 17")] + [(26, "the table holds 16 rules and this is rule 18")]


def test_the_cfs_app_reads_no_information_point():
    found = _found(HEAD + "-> allow: always\n", information_points=("tests",))
    assert found and "no information point" in found[0][1]


def test_the_command_loads_the_cfs_kind_and_checks_a_source(tmp_path):
    run = [sys.executable, "-m", "prismpath", "policy", "compile"]
    good = subprocess.run(run + [str(POLICIES / "example.rules.md"), "--target", "cfs"], capture_output=True, cwd=ROOT)
    assert good.returncode == 0 and good.stdout.rstrip(b"\n") == (POLICIES / "example.core.json").read_bytes().rstrip(b"\n")
    bad = tmp_path / "bad.rules.md"
    bad.write_text(HEAD.replace("min=0 max=200", "min=0 max=300") + "-> allow: always\n")
    refused = subprocess.run(run + [str(bad), "--target", "cfs"], capture_output=True, text=True, cwd=ROOT)
    assert refused.returncode == 2 and ":3:" in refused.stderr


def test_a_field_that_allows_absence_is_checked_without_a_crash():
    text = HEAD.replace("field.monitor_ok: bool", "field.monitor_ok: bool absent=allowed") + \
        "-> escalate route:needs-human: when monitor_ok == None\n-> allow: always\n"
    assert _found(text) == []
