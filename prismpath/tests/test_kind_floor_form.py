# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What each target kind says of its action floor, on its own registration (`TargetKind.floor`), is what the floor
machine used to hold as lists of kind names (`ESCALATING`, `ACTION`, the table kinds, the kinds that warn locally),
so a change of one kind's row changes the machine's behaviour for that kind and no other. The generic machine
holds no kind name at all, which `tools/arch_guard.py` checks (`kind_names`)."""
from __future__ import annotations

from pathlib import Path

import pytest

from prismpath import kinds_builtin
from prismpath.distribution import floor, kinds

kinds_builtin.load_cfs()

# The cfs kind registers from integrations/cfs beside the package, which an installed wheel does not carry. There every
# other kind is still checked, and a claim about cfs is checked only where cfs loads.
ALL = tuple(name for name in ("agent", "cfs", "gateway", "host", "mesh", "xdp") if name in kinds.KINDS)
CFS_LOADED = "cfs" in kinds.KINDS


def _expected(*names) -> frozenset:
    return frozenset(name for name in names if name in ALL)


def _kinds_where(attribute) -> frozenset:
    return frozenset(name for name in ALL if attribute(kinds.registered(name)))


def test_every_built_in_kind_has_a_registration():
    assert {"agent", "gateway", "host", "mesh", "xdp"} <= set(ALL)
    assert CFS_LOADED or not (Path(kinds_builtin.__file__).resolve().parents[1] / "integrations" / "cfs").is_dir()


def test_the_kinds_whose_policy_form_escalates_are_agent_gateway_and_cfs():
    assert _kinds_where(lambda kind: kind.floor.escalates) == _expected("agent", "gateway", "cfs")


def test_the_action_field_of_each_kind_is_the_field_its_rules_test():
    fields = {name: kinds.floor_form(name).action_field for name in ALL}
    assert fields == {name: field for name, field in {"agent": "tool", "gateway": "path_class", "xdp": "net_dest", "cfs": None, "host": None,
                      "mesh": None}.items() if name in ALL}


def test_the_kinds_whose_floor_needs_a_layout_are_the_table_kinds():
    assert _kinds_where(lambda kind: kind.floor.layout_required) == _expected("host", "mesh", "cfs")


def test_the_kinds_that_warn_locally_are_host_and_xdp():
    assert _kinds_where(lambda kind: kind.floor.warns_locally) == _expected("host", "xdp")


def test_the_kinds_that_take_install_change_statements_are_host_and_mesh():
    assert _kinds_where(lambda kind: kind.change_statements) == _expected("host", "mesh")


def test_the_other_attributes_belong_to_the_one_kind_that_had_them():
    assert _kinds_where(lambda kind: kind.keeps_zones) == _expected("agent")
    assert _kinds_where(lambda kind: kind.needs_qualification) == _expected("host")
    assert _kinds_where(lambda kind: kind.slow_link) == _expected("mesh")
    assert _kinds_where(lambda kind: kind.takes_grants) == _expected("gateway")
    assert _kinds_where(lambda kind: kind.floor.forbids_rate) == _expected("xdp")
    assert _kinds_where(lambda kind: kind.floor.protects_zones) == _expected("agent")
    assert kinds.registered("gateway").routed_by == "gateway.routes"


def test_a_kind_that_never_registered_has_no_escalation_no_field_and_no_layout():
    form = kinds.floor_form("toaster")
    assert (form.escalates, form.action_field, form.layout_required, form.registers) == (False, None, False, False)


def test_a_floor_of_a_kind_with_no_action_field_is_broad_never_narrow():
    assert floor.narrow("toaster", "policy.core", b"{}", {}, None) == floor.BROAD


def test_the_machine_asks_a_kind_whether_it_escalates_and_not_what_its_name_is():
    assert not floor.needs_answer_rate("host", "policy.core", b"{}", {"rate": {"allows": 1, "window": 1}})
    assert floor.needs_answer_rate("agent", "policy.core", b"{}", {"rate": {"allows": 1, "window": 1}})


@pytest.mark.parametrize("name", ["agent", "gateway", "xdp"])
def test_a_kind_with_a_rule_check_refuses_a_floor_rule_that_tests_an_unknown_value(name):
    problem = kinds.floor_form(name).rule_problem
    equal = {"agent": {"tool": "unknown"}, "gateway": {"path_class": "other", "method_class": "get"},
             "xdp": {"net_dest": "other"}}[name]
    assert problem is not None and problem(equal, [[field] for field in equal]) is not None


@pytest.mark.skipif(not CFS_LOADED, reason="the cfs kind lives in integrations/cfs, which an installed wheel does not carry")
def test_the_core_holder_is_the_kind_whose_table_holds_a_core_image():
    assert kinds.core_holder("cfs.table").name == "cfs"
    assert kinds.core_holder("policy.core") is None
