# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The `cfs` target of policy distribution in the Python machine (integrations/cfs/dist_kind.py): the table check
and the hold cases on a modelled cFS app. The mesh half of each hold case is in prismpath/tests."""
from dataclasses import dataclass
import hashlib

import pytest

pytest.importorskip("cryptography")

from integrations.cfs import dist_kind  # noqa: E402
from integrations.cfs.ground import table  # noqa: E402
from integrations.cfs.prismpath_app.policy import gen_image  # noqa: E402
from prismpath.distribution import kinds, state_record  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

CORE = gen_image.CORE.read_bytes().rstrip(b"\n")
READING = dict(cmd_class=2, ground_contact=1, slew_deg=10, thrust_pct=60)


def _body(version: int) -> bytes:
    data = table.pack(gen_image.build(CORE))
    table.set_version(data, version)
    return bytes(data[:dist_kind.BODY_SIZE])


@dataclass
class CfsPep(_dist.EnforcementPoint):
    kind: str = "cfs"
    artifact: str = "cfs.table"

    def adapter(self):
        return dist_kind.CfsAdapter()

    def policy_of(self, body: bytes) -> str:
        return hashlib.sha256(table.core_of(body)).hexdigest()

    def bound_sets(self) -> list:
        """IS3: a ceiling that lists every table a test here stages. An app built with no layout that labels a
        command field takes no action floor, so a ceiling is all it needs."""
        from prismpath.distribution import install
        return self.install_set("install.ceiling", {kinds.POLICY_LIST: install.ceiling_body(_bound_tables())}, 1)


def _escalating_table(version: int) -> bytes:
    """The app's table whose last allow asks instead, at `version`."""
    from prismpath.kernel import canon2
    doc = canon2.loads(gen_image.CORE.read_bytes().rstrip(b"\n"))
    doc["rules"][-1]["target"] = "escalate_34"
    data = table.pack(gen_image.build(canon2.dumps(doc)))
    table.set_version(data, version)
    return bytes(data[:dist_kind.BODY_SIZE])


def _bound_tables() -> list:
    return [_body(version) for version in (1, 2, 3)] + [_escalating_table(2)]


def _cfs(tmp_path):
    counter = iter(range(100))

    def make(**settings):
        return CfsPep(tmp_path / f"app{next(counter)}", **settings)
    return make, [_body(1), _body(2)], (lambda pep: pep.adapter.decide(READING))


def test_the_cfs_row_is_registered_once_with_hold_and_the_table_bound():
    target = kinds.TARGETS["cfs"]
    assert target.expiry_hold and target.needs == {"cfs.table"} and target.body_bound == table.OFF["ImageSig"]
    kinds.register(dist_kind.KIND)                                   # the same registration again changes nothing
    with pytest.raises(ValueError):
        kinds.register_target("cfs", kinds.Target(needs=frozenset({"cfs.table"}), decides=True,
                                                  checks={"cfs.table": dist_kind.check_cfs_table}))
    with pytest.raises(ValueError):
        kinds.register_target("toaster", dist_kind.TARGET)


def test_a_cfs_table_is_checked_as_the_app_checks_it(tmp_path):
    """V11: the app's kernel check with its cause, and the core image's hash against the policy hash."""
    enforcement_point = CfsPep(tmp_path)
    good = _body(1)
    assert state_record.read(enforcement_point.stage(good), enforcement_point.key.public_raw).event == "staged"
    for broken, cause in ((good[:-1], "image:truncated-header"),
                          (bytes(bytearray(good[:8]) + b"\x00\x00" + good[10:]), "image:truncated-header"),
                          (_body(0), "image:truncated-header")):
        signed = enforcement_point.seal(broken, seq=2, policy_sha256=enforcement_point.policy_of(good))
        assert state_record.read(enforcement_point.pep.stage(signed, broken), enforcement_point.key.public_raw).cause == cause
    other = enforcement_point.seal(_body(3), seq=4, policy_sha256="ab" * 32)
    assert state_record.read(enforcement_point.pep.stage(other, _body(3)), enforcement_point.key.public_raw).cause == "image:sha256-mismatch"


def test_case_106_a_cfs_app_left_at_refuse_lapses_at_expiry(tmp_path):
    """case_106: X6, X1, on a modelled cFS app."""
    _dist.case_106_refuse_lapses(*_cfs(tmp_path))


def test_case_107_a_cfs_app_on_hold_keeps_deciding_and_marks_everything(tmp_path):
    """case_107: X6, X7, on a modelled cFS app."""
    _dist.case_107_hold_keeps_deciding_and_marks_everything(*_cfs(tmp_path))


def test_case_108_a_revocation_ends_a_cfs_app_s_hold(tmp_path):
    """case_108: X8, R5, on a modelled cFS app."""
    _dist.case_108_a_revocation_ends_a_hold(*_cfs(tmp_path))


def test_case_110_a_held_cfs_app_never_widens(tmp_path):
    """case_110: X9, on a modelled cFS app."""
    _dist.case_110_a_held_pep_never_widens(*_cfs(tmp_path))


def test_case_112_no_message_changes_a_cfs_app_s_setting(tmp_path):
    """case_112: X10, on a modelled cFS app."""
    _dist.case_112_no_message_changes_the_setting(*_cfs(tmp_path))


def test_case_113_a_controller_files_a_cfs_app_held_while_its_records_carry_bit_5(tmp_path):
    """case_113: H8, the cFS half. A cFS app on hold past expiry reports bit 5, which the controller files as
    dist:held, and its first record without the bit clears it."""
    from prismpath.distribution.controller import Controller
    enforcement_point = CfsPep(tmp_path / "app", expiry_response="hold")
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=enforcement_point.clock)
    controller.add_anchor(enforcement_point.anchor())
    pep_id = controller.enroll(enforcement_point.key.public_raw, "cfs", _dist.STREAM,
                               install_envelopes=enforcement_point.handed(controller))
    first, second = _body(1), _body(2)
    enforcement_point.commit(first)
    enforcement_point.clock.now = _dist.EXPIRES
    controller.tick()
    enforcement_point.pep.take_statement(controller.statement(_dist.STREAM))
    enforcement_point.pep.tick()
    controller.members[pep_id].expected = (enforcement_point.policy_of(first), enforcement_point.pep.active.release, 1)
    held = enforcement_point.pep.drain()
    assert held and controller.receive(held[-1]) is None and "dist:held" in controller.members[pep_id].findings
    later = enforcement_point.seal(second, seq=2, not_before=_dist.EXPIRES, expires=_dist.EXPIRES + 1000)
    enforcement_point.pep.stage(later, second)
    enforcement_point.pep.commit(_dist.STREAM, 2, enforcement_point.policy_of(second))
    controller.members[pep_id].expected = (enforcement_point.policy_of(second), enforcement_point.pep.active.release, 2)
    for record in enforcement_point.pep.drain():
        controller.receive(record)
    assert "dist:held" not in controller.members[pep_id].findings


def test_a_cfs_table_is_ordered_by_its_core_image_and_any_other_change_is_larger():
    """case_136, the cFS part (W1): a table whose core image allows less is not larger, a table with the same core
    image and other rules is larger, and the same table is not."""
    from prismpath.distribution import widening
    core = gen_image.CORE.read_bytes().rstrip(b"\n")
    base = _body(1)
    assert dist_kind.compare_cfs_tables(base, base) == widening.NOT_LARGER
    other_rules = bytearray(base)
    other_rules[table.OFF["ImageSig"] - 1] ^= 1                         # a byte outside the core image
    assert table.core_of(bytes(other_rules)) == table.core_of(base)
    assert dist_kind.compare_cfs_tables(base, bytes(other_rules)) == widening.LARGER
    assert widening.COMPARATORS["cfs.table"] is dist_kind.compare_cfs_tables
    from prismpath.kernel import canon2
    doc = canon2.loads(core)
    doc["rules"][-1]["target"] = "escalate_34"                          # the last allow asks instead
    narrower = table.pack(gen_image.build(canon2.dumps(doc)))
    table.set_version(narrower, 1)
    narrower = bytes(narrower[:dist_kind.BODY_SIZE])
    assert dist_kind.compare_cfs_tables(base, narrower) == widening.NOT_LARGER
    assert dist_kind.compare_cfs_tables(narrower, base) == widening.LARGER


def test_a_cfs_table_with_another_core_image_is_taken_on_the_signers_word():
    """case_060, the cFS half (W2): the cFS app compares nothing itself, so a table whose core image differs, with
    `widens` false and `replaces` its active hash, commits on its signature alone."""
    import tempfile
    from pathlib import Path
    from prismpath.kernel import canon2
    enforcement_point = CfsPep(Path(tempfile.mkdtemp()) / "app")
    base = _body(1)
    enforcement_point.commit(base)
    doc = canon2.loads(gen_image.CORE.read_bytes().rstrip(b"\n"))
    doc["rules"][-1]["target"] = "escalate_34"
    other = table.pack(gen_image.build(canon2.dumps(doc)))
    table.set_version(other, 2)
    other = bytes(other[:dist_kind.BODY_SIZE])
    active = enforcement_point.policy_of(base)
    record = state_record.read(enforcement_point.pep.stage(enforcement_point.seal(other, seq=2, replaces=active, widens=False), other),
                               enforcement_point.key.public_raw)
    assert record.event == "staged"
    committed = enforcement_point.pep.commit(_dist.STREAM, 2, enforcement_point.policy_of(other))
    assert state_record.read(committed, enforcement_point.key.public_raw).event == "committed"


def test_case_269_a_cfs_app_with_hold_cut_off_past_its_fresh_statement_is_held(tmp_path):
    """case_269: H16, X7, the `cfs` half. With `fresh` 3600 and HOLD, a cFS app that took a fresh statement and is
    cut off for 3901 seconds is held, with bit 5 set, and keeps deciding under its release."""
    from prismpath.distribution.controller import Controller
    enforcement_point = CfsPep(tmp_path / "app", expiry_response="hold", controller="C", fresh=3600)
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=enforcement_point.clock)
    controller.add_anchor(enforcement_point.anchor())
    controller.enroll(enforcement_point.key.public_raw, "cfs", _dist.STREAM,
                               install_envelopes=enforcement_point.handed(controller))
    first = _body(1)
    for sealed, body in _dist.release_with_statement(enforcement_point, first, 1, widen=True, replaces=""):
        controller.put(sealed, body)
    enforcement_point.commit(first)
    assert enforcement_point.pep.take_statement(controller.statement(_dist.STREAM)) and enforcement_point.pep.kept is not None
    enforcement_point.clock.now += 3901
    held = state_record.read(enforcement_point.pep.tick(), enforcement_point.key.public_raw)
    assert (held.event, held.cause, held.held, held.state) == ("held", "dist:held", True, "active")
    assert enforcement_point.pep.decide(lambda: enforcement_point.pep.adapter.decide(READING))["mark"] == "held"


# ------------------------------------------------------------------ section 21 on a modelled cFS app

def _install(tmp_path, name="app", **settings):
    """A cFS app with install keys that holds the ceiling its releases need (IS3)."""
    settings.setdefault("install_keys", ["N1", "N2", "N3"])
    settings.setdefault("install_threshold", 2)
    enforcement_point = CfsPep(tmp_path / name, **settings)
    assert _ceiled(enforcement_point)[-1].event == "install-applied"
    return enforcement_point


def _ceiled(enforcement_point, *floors, seq=1):
    """IS3: send `enforcement_point` a ceiling at `seq` that lists every table a test here stages and the floor tables `floors`,
    since an action floor is held inside the ceiling too (CL3)."""
    from prismpath.distribution import install
    body = install.ceiling_body(_bound_tables() + list(floors))
    return enforcement_point.send(enforcement_point.install_set("install.ceiling", {kinds.POLICY_LIST: body}, seq))


def _fallback(enforcement_point, body, seq=1, **args):
    args.setdefault("widens", True)
    return enforcement_point.install_set("install.fallback", {"cfs.table": body}, seq, **args)


def test_case_200_hold_and_a_fallback_policy_on_a_cfs_app(tmp_path):
    """case_200: FB6, X7, X8. A cFS app with HOLD and a fallback policy is held at expiry with bit 5 set and bit 4
    clear, and a revocation of its release then hands it to its fallback policy with bit 4 set, bit 5 clear and event
    `fallback` with `dist:revoked`."""
    enforcement_point = _install(tmp_path, expiry_response="hold")
    assert enforcement_point.send(_fallback(enforcement_point, _body(2)))[-1].event == "install-widened"
    enforcement_point.commit(_body(1))
    enforcement_point.clock.now = _dist.EXPIRES
    held = state_record.read(enforcement_point.pep.tick(), enforcement_point.key.public_raw)
    assert (held.event, held.held, held.fallback) == ("held", True, False)
    assert enforcement_point.pep.decide(lambda: enforcement_point.pep.adapter.table)["decision"] == _body(1)
    enforcement_point.pep.drain()
    enforcement_point.revoke(1, policies=[enforcement_point.policy_of(_body(1))])
    sent = [state_record.read(one, enforcement_point.key.public_raw) for one in enforcement_point.pep.drain()]
    fallback = [one for one in sent if one.event == "fallback"]
    assert [(one.cause, one.held, one.fallback) for one in fallback] == [("dist:revoked", False, True)]
    decided = enforcement_point.pep.decide(lambda: enforcement_point.pep.adapter.table)
    assert decided["basis"] == "fallback" and decided["decision"] == _body(2)


def test_case_226_a_cfs_app_keeps_its_second_copy_in_a_critical_data_store_area(tmp_path):
    """case_226: IS10, the cFS half. A cFS app whose second copy of its install record is in a Critical Data Store
    area loses the file that holds the first, uses the second copy and holds its sets."""
    enforcement_point = _install(tmp_path, install_copy=tmp_path / "cds")
    enforcement_point.send(_fallback(enforcement_point, _body(2)))
    import shutil
    shutil.rmtree(enforcement_point.state_dir / "dist" / "install")
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.fallback is not None and not enforcement_point.pep.installed.record_lost
    decided = enforcement_point.pep.decide(lambda: enforcement_point.pep.adapter.table)
    assert decided["basis"] == "fallback" and decided["decision"] == _body(2)


# ------------------------------------------------------------------ the action floor on a modelled cFS app (21.2)

from prismpath.distribution import floor  # noqa: E402
from prismpath.kernel import canon2  # noqa: E402

FIELDS = canon2.loads(CORE)["fields"]
CFS_LAYOUT = floor.layout_body([
    {"name": "cmd_class", "register": 0, "role": "command", "min": 0, "max": 10, "stale": 0},
    {"name": "ground_contact", "register": 1, "role": "proposer", "min": 0, "max": 1, "stale": 0},
    {"name": "monitor_ok", "register": 2, "role": "independent", "min": 0, "max": 1, "stale": 5},
    {"name": "slew_deg", "register": 3, "role": "parameter", "min": 0, "max": 180, "stale": 0},
    {"name": "thrust_pct", "register": 4, "role": "parameter", "min": 0, "max": 200, "stale": 0}])
OTHER_LAYOUT = floor.layout_body([{"name": "cmd_class", "register": 0, "role": "command", "min": 0, "max": 10,
                                   "stale": 0}])


def _cmd(value, *more):
    """A rule body: the command `value`, both parameters bounded, and `more`."""
    return ["and", ["cmp", "cmd_class", "==", ["num", value]], ["cmp", "slew_deg", ">=", ["num", 0]],
            ["cmp", "slew_deg", "<=", ["num", 10]], ["cmp", "thrust_pct", ">=", ["num", 0]],
            ["cmp", "thrust_pct", "<=", ["num", 20]], *more]


def _table_of(*rules, image=None) -> bytes:
    """A `cfs.table` of the core policy `rules` over the app's fields."""
    built = gen_image.build(canon2.dumps({"fields": FIELDS, "format": "prismpath.core/1",
                                          "rules": [{"target": target, "when": when} for target, when in rules]}))
    if image is not None:
        built["image"] = image(built["image"])
    data = table.pack(built)
    table.set_version(data, 1)
    return bytes(data[:dist_kind.BODY_SIZE])


@dataclass
class CfsFloor(CfsPep):
    def adapter(self):
        adapter = dist_kind.CfsAdapter()
        adapter.floor_layout = CFS_LAYOUT
        return adapter


def _floor_enforcement_point(tmp_path, name="app", **settings):
    settings.setdefault("install_keys", ["N1", "N2", "N3"])
    settings.setdefault("install_threshold", 2)
    return CfsFloor(tmp_path / name, **settings)


ANSWERS = {"allows": 4, "window": 600}


def _cfs_floor(enforcement_point, body, seq=1, *, layout=CFS_LAYOUT, command=0, check=False, **args):
    args.setdefault("widens", True)
    args.setdefault("answer_rate", ANSWERS)
    return enforcement_point.install_set("install.floor", {"cfs.table": body}, seq, metas={"cfs.table": {"command": command}},
                             layout=layout, check=check, **args)


def _ask(cmd_class, monitor=(True, 1), **reading):
    """A proposal of `cmd_class`, and the monitor's own verdict with its age, or none."""
    proposal = {"cmd_class": cmd_class, "ground_contact": False, "slew_deg": 5, "thrust_pct": 10, "monitor_ok": True,
                **reading}
    return {"reading": proposal, "independent": {} if monitor is None else {"monitor_ok": list(monitor)}}


ALLOW_3 = _table_of(("allow", _cmd(3)))
ALLOW_4 = _table_of(("allow", _cmd(4)))


def _decide(enforcement_point, request):
    return enforcement_point.pep.decide(lambda: enforcement_point.pep.adapter.table, request=request)


def test_case_186_a_held_cfs_app_still_asks_its_floor(tmp_path):
    """case_186: AF1, the held `cfs` half. A held cFS app allows what its floor allows with basis `floor`."""
    enforcement_point = _floor_enforcement_point(tmp_path, expiry_response="hold")
    _ceiled(enforcement_point, ALLOW_3)
    assert enforcement_point.send(_cfs_floor(enforcement_point, ALLOW_3))[-1].event == "install-widened"
    enforcement_point.commit(_body(1))
    enforcement_point.clock.now = _dist.EXPIRES
    enforcement_point.pep.tick()
    decided = _decide(enforcement_point, _ask(3))
    assert enforcement_point.pep.held and (decided["basis"], decided["mark"]) == ("floor", "held")


def test_case_188_a_cfs_floor_escalates_with_its_own_cause(tmp_path):
    """case_188: AF2, the `cfs` half. A request the floor escalates is escalated with basis `floor` and the floor's
    cause on a cFS app whose release allows it."""
    enforcement_point = _floor_enforcement_point(tmp_path)
    escalating = _table_of(("escalate_34", _cmd(2)))
    _ceiled(enforcement_point, escalating)
    enforcement_point.send(_cfs_floor(enforcement_point, escalating))
    enforcement_point.commit(_body(1))
    request = _ask(2, ground_contact=True)
    assert floor.ask("cfs", enforcement_point.pep.active.bodies, request).outcome == "allow"
    decided = _decide(enforcement_point, request)
    assert (decided["decision"], decided["basis"], decided["cause"]) == ("escalate", "floor", "route:needs-human")


def test_case_192_a_cfs_floor_reads_the_monitor_as_the_engineer_chose(tmp_path):
    """case_192: AF6, AF2. A cFS app whose floor allows a command only when the monitor agrees allows it with basis
    `floor` when the monitor's verdict is good, and with no release and no fallback policy refuses it with
    `dist:policy-lapsed` when the verdict is bad. The app holds a ceiling that lists the floor first."""
    enforcement_point = _floor_enforcement_point(tmp_path)
    monitored = _table_of(("allow", _cmd(3, ["truthy", "monitor_ok"])))
    assert _ceiled(enforcement_point, monitored)[-1].event == "install-applied"
    enforcement_point.send(_cfs_floor(enforcement_point, monitored))
    assert _decide(enforcement_point, _ask(3))["basis"] == "floor"
    assert _decide(enforcement_point, _ask(3, monitor=(False, 1)))["cause"] == "dist:policy-lapsed"


def test_case_194_a_cfs_floor_counts_overrides_per_rule_in_durable_windows(tmp_path):
    """case_194: AF8, AF5, the `cfs` half. A floor with two rules and a rate of 3 in 60 seconds is asked for the
    first rule's action, which the release refuses, five times in one window with a restart after the second:
    allowed three times and escalated twice with `dist:floor-rate` and basis `floor`, the restart changing nothing.
    The second rule's action is allowed once, an action the release allows is decided ten times with no count, and
    the first is allowed again in the next window."""
    enforcement_point = _floor_enforcement_point(tmp_path)
    two = _table_of(("allow", _cmd(4)), ("allow", _cmd(5)))
    _ceiled(enforcement_point, two)
    enforcement_point.send(_cfs_floor(enforcement_point, two, rate={"allows": 3, "window": 60}))
    enforcement_point.commit(_body(1))
    answers = []
    for index in range(5):
        if index == 2:
            enforcement_point.pep = enforcement_point.open()
        decided = _decide(enforcement_point, _ask(4))
        answers.append((decided["decision"], decided["cause"], decided["basis"]))
    assert answers == [("allow", "dist:floor-allowed", "floor")] * 3 + [("escalate", "dist:floor-rate", "floor")] * 2
    assert _decide(enforcement_point, _ask(5))["decision"] == "allow"
    rules = dict(enforcement_point.pep.book().rules)
    for _ in range(10):
        assert _decide(enforcement_point, _ask(1, ground_contact=True))["basis"] == "release"
    assert enforcement_point.pep.book().rules == rules == {"cfs.table:0": [_dist.NOW, 3], "cfs.table:1": [_dist.NOW, 1]}
    enforcement_point.clock.now += 60
    decided = _decide(enforcement_point, _ask(4))
    assert (decided["decision"], decided["count"], decided["window"]) == ("allow", 1, _dist.NOW + 60)


def _two_nodes(image: bytes) -> bytes:
    """The table image with its first terminal node given the start node's first edge, a second decision node."""
    from prismpath.hotswap import policy_pack
    data = bytearray(image)
    header = policy_pack.read_ppt_header(image)
    nodes = policy_pack.HEADER.size + policy_pack.ATOM.size * header["atoms"]
    start_offset, _count = policy_pack.NODE.unpack_from(image, nodes + policy_pack.NODE.size * header["start"])
    other = 1 if header["start"] == 0 else 0
    policy_pack.NODE.pack_into(data, nodes + policy_pack.NODE.size * other, start_offset, 1)
    return bytes(data)


BROAD_CFS = [
    dict(body=_table_of(("allow", ["always"]))),
    dict(body=_table_of(("allow", ["and", ["cmp", "slew_deg", "<=", ["num", 10]], ["cmp", "slew_deg", ">=", ["num", 0]]]))),
    dict(body=_table_of(("allow", _cmd(3)), ("allow", _cmd(4)), image=lambda image: _two_nodes(image))),
    dict(body=_table_of(*[("allow", ["cmp", "cmd_class", "==", ["num", value]]) for value in range(9)])),
    dict(body=ALLOW_3, command=3),
    dict(body=_table_of(("allow", ["cmp", "cmd_class", "==", ["num", 3]]))),
    dict(body=_table_of(("allow", ["and", ["cmp", "cmd_class", "==", ["num", 3]], ["cmp", "slew_deg", ">=", ["num", 0]],
                                  ["cmp", "slew_deg", "<=", ["num", 180]], ["cmp", "thrust_pct", ">=", ["num", 0]],
                                  ["cmp", "thrust_pct", "<=", ["num", 200]]]))),
]


def test_case_213_a_cfs_floor_is_narrow(tmp_path):
    """case_213: AF9, AF10, the `cfs` half. A floor whose outcome with no matching rule is the allow, one whose rule
    tests no command, one with two decision nodes, one with nine allowing rules, one whose `command` names a field
    the layout does not label as the command, one with no bound on a parameter and one whose bound is the whole
    domain are `dist:floor-broad`, one whose `layout` is another layout's hash is `dist:target-mismatch`, and one with
    eight rules each of one command with its parameters bounded is applied, allowing a command inside the bound with
    basis `floor` and leaving it to the release outside. The app holds a ceiling that lists the narrow floor first."""
    enforcement_point = _floor_enforcement_point(tmp_path)
    eight = _table_of(*[("allow", _cmd(value)) for value in range(3, 11)])
    assert _ceiled(enforcement_point, eight)[-1].event == "install-applied"
    for seq, change in enumerate(BROAD_CFS, 1):
        assert enforcement_point.send(_cfs_floor(enforcement_point, seq=seq, **change))[-1].cause == floor.BROAD, seq
    assert enforcement_point.send(_cfs_floor(enforcement_point, ALLOW_3, 8, layout=OTHER_LAYOUT))[-1].cause == "dist:target-mismatch"
    assert enforcement_point.send(_cfs_floor(enforcement_point, eight, 9, check=True))[-1].event == "install-widened"
    assert _decide(enforcement_point, _ask(6))["basis"] == "floor"
    assert _decide(enforcement_point, _ask(6, slew_deg=50))["cause"] == "dist:policy-lapsed"


def test_case_216_a_cfs_floor_tests_only_what_the_proposer_cannot_write(tmp_path):
    """case_216: AF10. With `monitor_ok` independent with a staleness bound of 5 seconds and `ground_contact` the
    proposer's, a floor whose rule tests `ground_contact` is `dist:floor-broad` and one whose rule tests `monitor_ok`
    is applied. It is silent for a proposal that claims the monitor agrees while the monitor's own message says it
    does not, with the monitor's last message 6 seconds old, and with none ever received. The sealing tool refuses a
    layout with a staleness bound of 0. The app holds a ceiling that lists the applied floor first."""
    enforcement_point = _floor_enforcement_point(tmp_path)
    monitored = _table_of(("allow", _cmd(3, ["truthy", "monitor_ok"])))
    assert _ceiled(enforcement_point, monitored)[-1].event == "install-applied"
    assert enforcement_point.send(_cfs_floor(enforcement_point, _table_of(("allow", _cmd(3, ["truthy", "ground_contact"])))))[-1].cause \
        == floor.BROAD
    assert enforcement_point.send(_cfs_floor(enforcement_point, monitored, 2))[-1].event == "install-widened"
    assert _decide(enforcement_point, _ask(3))["basis"] == "floor"
    for monitor in ((False, 1), (True, 6), None):
        assert _decide(enforcement_point, _ask(3, monitor=monitor))["cause"] == "dist:policy-lapsed"
    with pytest.raises(kinds.Refused):
        floor.layout_body([{"name": "cmd_class", "register": 0, "role": "command", "min": 0, "max": 10, "stale": 0},
                           {"name": "monitor_ok", "register": 2, "role": "independent", "min": 0, "max": 1,
                            "stale": 0}])


# ------------------------------------------------------------------ the operator's answer on a modelled cFS app (21.5)

from prismpath.distribution import envelope as env  # noqa: E402


def _answer(enforcement_point, receipt, answer="allow", **args):
    return _dist.answer(enforcement_point, receipt, answer, **args)


def _escalating(tmp_path, name="app", **settings):
    """A cFS app with an install threshold of 2 and one operator key whose floor allows command 4 once in 60 seconds
    past its release, which refuses it, so the next asks escalate with `dist:floor-rate`."""
    settings.setdefault("operators", ["O1"])
    enforcement_point = _floor_enforcement_point(tmp_path, name, **settings)
    _ceiled(enforcement_point, ALLOW_4)
    enforcement_point.send(_cfs_floor(enforcement_point, ALLOW_4, rate={"allows": 1, "window": 60}))
    assert enforcement_point.commit(_body(1)) and enforcement_point.pep.active is not None
    assert _decide(enforcement_point, _ask(4))["decision"] == "allow"
    return enforcement_point


def _escalate(enforcement_point):
    decided = _decide(enforcement_point, _ask(4))
    assert (decided["decision"], decided["cause"], decided["basis"]) == ("escalate", "dist:floor-rate", "floor")
    return decided["receipt_sha256"]


def _said(enforcement_point, pair):
    return state_record.read(enforcement_point.pep.stage(*pair), enforcement_point.key.public_raw)


def test_case_220_an_answer_is_signed_by_an_operator_used_once_and_bound_to_one_escalation(tmp_path):
    """case_220: OP2, OP3, AF8. A cFS app with an install threshold of 2 escalates a floor action with
    `dist:floor-rate`. An answer `allow` by an enrolled operator key lets the request pass once and leaves a receipt
    with basis `operator`, the answer's envelope id and the escalation's hash, and the same answer again, also after a
    restart, is `dist:answer-unbound`. Answers signed by an install key and by an authority key are
    `dist:unknown-key`, one whose lifetime is 601 seconds `dist:bad-format`, one past `expires` `dist:expired`, one
    whose `receipt` names no escalation and one for an escalation older than 600 seconds `dist:answer-unbound`, an
    unsigned message that claims to be an answer changes nothing, and an answer `refuse` keeps its request refused
    with its own `operator` receipt."""
    enforcement_point = _escalating(tmp_path)
    receipt = _escalate(enforcement_point)
    good = _answer(enforcement_point, receipt)
    answered = _said(enforcement_point, good)
    assert (answered.event, answered.install.subject) == ("answered", "operator.answer")
    [passed] = enforcement_point.pep.operator_receipts
    envelope_id = env.envelope_id(env.unseal(good[0])[0])
    assert (passed["decision"], passed["basis"], passed["answer"], passed["answers"]) == ("allow", "operator",
                                                                                        envelope_id, receipt)
    assert _said(enforcement_point, good).cause == "dist:answer-unbound"
    enforcement_point.pep = enforcement_point.open()
    assert _said(enforcement_point, good).cause == "dist:answer-unbound"
    other = _escalate(enforcement_point)
    assert _said(enforcement_point, _answer(enforcement_point, other, signer="N1")).cause == "dist:unknown-key"
    assert _said(enforcement_point, _answer(enforcement_point, other, signer="A")).cause == "dist:unknown-key"
    assert _said(enforcement_point, _answer(enforcement_point, other, lifetime=601)).cause == "dist:bad-format"
    assert _said(enforcement_point, _answer(enforcement_point, other, not_before=enforcement_point.clock.now - 400)).cause == "dist:expired"
    assert _said(enforcement_point, _answer(enforcement_point, "ab" * 32)).cause == "dist:answer-unbound"
    old = other
    enforcement_point.clock.now += 601
    assert _said(enforcement_point, _answer(enforcement_point, old)).cause == "dist:answer-unbound"
    assert _decide(enforcement_point, _ask(4))["decision"] == "allow"                # a new window of the floor's rate
    fresh = _escalate(enforcement_point)
    unsigned = env.seal_entries(env.unseal(_answer(enforcement_point, fresh)[0])[0], [])
    before = enforcement_point.pep.book().open
    enforcement_point.pep.stage(unsigned, floor.answer_body("allow", state_record.pep_id(enforcement_point.key.public_raw).hex(), fresh))
    assert enforcement_point.pep.book().open == before and len(enforcement_point.pep.operator_receipts) == 0
    refused = _said(enforcement_point, _answer(enforcement_point, fresh, "refuse"))
    assert refused.event == "answered" and enforcement_point.pep.operator_receipts[-1]["decision"] == "refuse"


def test_case_225_an_answer_reaches_only_a_kind_with_escalation_and_never_moves_the_time_floor(tmp_path):
    """case_225: V5, V13, OP1, OP2, the `host`, `mesh` and `cfs` halves. A `host` and a `mesh` PEP are each sent a
    well signed `operator.answer` and refuse it with `dist:target-mismatch`, and a cFS app with an install threshold
    of 2 and an open floor escalation applies a good answer whose `not_before` is above its time floor, which does
    not move. The `xdp` half is in prismpath/tests/test_distribution_xdp.py."""
    from prismpath.tests.test_distribution_floor import HostFloor, MeshFloor
    for cls, kind in ((HostFloor, "host"), (MeshFloor, "mesh")):
        other = cls(tmp_path / kind, install_keys=["N1", "N2", "N3"], install_threshold=2, operators=["O1"])
        assert _said(other, _answer(other, "ab" * 32, kind=kind)).cause == "dist:target-mismatch"
    enforcement_point = _escalating(tmp_path)
    receipt = _escalate(enforcement_point)
    before = enforcement_point.pep.trust.time_floor
    assert _said(enforcement_point, _answer(enforcement_point, receipt, not_before=enforcement_point.clock.now + 100)).event == "answered"
    assert enforcement_point.pep.trust.time_floor == before


def test_case_231_an_answer_binds_to_one_pep_and_one_escalation(tmp_path):
    """case_231: OP1, OP2. A cFS app whose install threshold is 1 refuses a well signed answer with
    `dist:target-mismatch`, and one with a threshold of 2 refuses an answer whose `pep` is another PEP's id with
    `dist:answer-unbound`. Two cFS apps write receipts of the same bytes for one escalation each, and an answer for
    the first is applied there and is `dist:answer-unbound` on the second."""
    lone = _floor_enforcement_point(tmp_path, "lone", install_threshold=1, operators=["O1"])
    lone.pep.provision_install(_cfs_floor(lone, ALLOW_3, signers=["N1"]))
    assert _said(lone, _answer(lone, "ab" * 32)).cause == "dist:target-mismatch"
    first = _escalating(tmp_path, "first")
    second = _escalating(tmp_path, "second", key=_dist.instance_key("I2"))
    receipts = [_decide(one, _ask(4)) for one in (first, second)]
    assert receipts[0]["receipt"] == receipts[1]["receipt"]
    other_pep = state_record.pep_id(second.key.public_raw).hex()
    assert _said(first, _answer(first, receipts[0]["receipt_sha256"], pep=other_pep)).cause == "dist:answer-unbound"
    answer = _answer(first, receipts[0]["receipt_sha256"])
    assert _said(first, answer).event == "answered"
    assert _said(second, answer).cause == "dist:answer-unbound"


def test_case_232_operator_answers_are_counted_against_a_signed_rate(tmp_path):
    """case_232: OP4, H1, AF8. A cFS app whose floor has an `answer_rate` of 2 in 600 seconds applies two good
    `allow` answers for three open escalations, each with a record with event `answered` and subject 5, a restart
    after the second changing nothing, refuses the third with `dist:floor-rate` with its escalation still open, and
    applies a `refuse`. An `agent` PEP refuses a floor that can escalate and has no `answer_rate` with
    `dist:bad-format`."""
    enforcement_point = _floor_enforcement_point(tmp_path, operators=["O1"])
    _ceiled(enforcement_point, ALLOW_4)
    enforcement_point.send(_cfs_floor(enforcement_point, ALLOW_4, rate={"allows": 1, "window": 60}, answer_rate={"allows": 2, "window": 600}))
    enforcement_point.commit(_body(1))
    assert enforcement_point.pep.active is not None
    _decide(enforcement_point, _ask(4))
    receipts = [_escalate(enforcement_point) for _ in range(3)]
    sent = [_said(enforcement_point, _answer(enforcement_point, receipts[0]))]
    enforcement_point.pep = enforcement_point.open()
    sent.append(_said(enforcement_point, _answer(enforcement_point, receipts[1])))
    assert [(one.event, one.install.subject) for one in sent] == [("answered", "operator.answer")] * 2
    third = _said(enforcement_point, _answer(enforcement_point, receipts[2]))
    assert (third.cause, third.install.subject) == ("dist:floor-rate", "operator.answer")
    assert enforcement_point.pep.book().find(receipts[2], enforcement_point.pep.floor_set().policy_sha256, enforcement_point.clock.now) is not None
    assert _said(enforcement_point, _answer(enforcement_point, receipts[2], "refuse")).event == "answered"
    from prismpath.tests.test_distribution_floor import _agent, _set, core
    agent = _agent(tmp_path, "agent")
    escalating = core('-> escalate agent:change-asked: when tool == "delete_path" and path_scope == "workspace" '
                      'and not path_control')
    answers = agent.send(_set(agent, "install.floor", escalating, check=False))
    assert "dist:bad-format" in [one.cause for one in answers]


# ------------------------------------------------------------------ H13 and IS12 on `cfs`: the controller compares

def _ids(pairs):
    return [env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in pairs]


def _controller(tmp_path, enforcement_point):
    from prismpath.distribution.controller import Controller
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=enforcement_point.clock)
    controller.add_anchor(enforcement_point.anchor(), layout=CFS_LAYOUT)
    return controller


NARROWER = ["and", ["cmp", "cmd_class", "==", ["num", 3]], ["cmp", "slew_deg", ">=", ["num", 0]],
            ["cmp", "slew_deg", "<=", ["num", 5]], ["cmp", "thrust_pct", ">=", ["num", 0]],
            ["cmp", "thrust_pct", "<=", ["num", 20]]]


def test_case_185_a_controller_offers_a_cfs_floor_whose_core_image_allows_less_at_once(tmp_path):
    """case_185: H13, IS12, the `cfs` floor. The cFS app takes a table on its signers' word, so the controller compares
    it by the core image inside it (section 9.4): a floor whose core image allows less than the offered one, with
    `widens` false, is offered at once, and one whose core image is the same with other rules is larger and
    refused."""
    enforcement_point = _floor_enforcement_point(tmp_path)
    controller = _controller(tmp_path, enforcement_point)
    first = _cfs_floor(enforcement_point, ALLOW_3)
    for sealed, body in first:
        controller.put(sealed, body)
    assert len(controller.install_findings) == 1
    controller.acknowledge(_ids(first), by="engineer")
    policy = env.read(env.unseal(first[0][0])[0]).policy_sha256
    narrower = _cfs_floor(enforcement_point, _table_of(("allow", NARROWER)), 2, widens=False, replaces=policy)
    for sealed, body in narrower:
        controller.put(sealed, body)
    assert [one["state"] for one in controller.install_view()[_dist.STREAM]["sets"]] == ["offered", "offered"]
    assert not controller.install_findings
    renumbered = bytearray(_table_of(("allow", NARROWER)))
    table.set_version(renumbered, 2)
    other = _cfs_floor(enforcement_point, bytes(renumbered), 3, widens=False,
                       replaces=env.read(env.unseal(narrower[0][0])[0]).policy_sha256)
    with pytest.raises(kinds.Refused) as refused:
        controller.put(*other[0])
    assert refused.value.cause == "dist:widening-unsigned"


def test_case_184_a_held_cfs_app_takes_a_widening_floor_and_its_finding_waits_for_the_acknowledgement(tmp_path):
    """case_184: IS12, X9, H13, the held `cfs` part. A held cFS app takes a floor with `widens` true with event
    `install-widened` and bit 5 still set, and the controller's finding against it waits for its acknowledgement. A
    local rollback is `dist:held`, and a wider table with `widens` false and `replaces` the held policy hash is applied
    with `install-applied` on the signers' word."""
    enforcement_point = _floor_enforcement_point(tmp_path, expiry_response="hold")
    controller = _controller(tmp_path, enforcement_point)
    from prismpath.distribution import install
    narrow, wider_table = _table_of(("allow", NARROWER)), _table_of(("allow", _cmd(3)), ("allow", _cmd(4)))
    ceiling = enforcement_point.install_set("install.ceiling", {kinds.POLICY_LIST: install.ceiling_body(
        _bound_tables() + [narrow, ALLOW_3, wider_table])}, 1)
    first = _cfs_floor(enforcement_point, narrow)
    for sealed, body in ceiling + first:                          # IS3: the bounds come before the release
        controller.put(sealed, body)
    enforcement_point.send(ceiling + first)
    pep_id = controller.enroll(enforcement_point.key.public_raw, "cfs", _dist.STREAM, install_envelopes=_ids(ceiling + first))
    enforcement_point.commit(_body(1))
    controller.members[pep_id].expected = (enforcement_point.policy_of(_body(1)), enforcement_point.pep.active.release, 1)
    enforcement_point.clock.now = _dist.EXPIRES
    enforcement_point.pep.tick()
    assert enforcement_point.pep.held
    enforcement_point.pep.drain()
    floor_pairs = _cfs_floor(enforcement_point, ALLOW_3, 2, replaces=enforcement_point.pep.floor_set().policy_sha256)
    applied = enforcement_point.send(floor_pairs)[-1]
    assert (applied.event, applied.cause, applied.held) == ("install-widened", "dist:install-widened", True)
    enforcement_point.pep.take_statement(controller.statement(_dist.STREAM))
    for record in enforcement_point.pep.drain():
        controller.receive(record)
    controller.receive(_beat(enforcement_point, controller))
    assert "dist:install-widened" in controller.members[pep_id].findings
    assert state_record.read(enforcement_point.pep.rollback(), enforcement_point.key.public_raw).cause == "dist:held"
    for sealed, body in floor_pairs:
        controller.put(sealed, body)
    controller.acknowledge(_ids(floor_pairs), by="engineer")
    assert "dist:install-widened" not in controller.members[pep_id].findings
    wider = _cfs_floor(enforcement_point, wider_table, 3, widens=False, replaces=enforcement_point.pep.floor_set().policy_sha256)
    assert enforcement_point.send(wider)[-1].event == "install-applied"


def _beat(enforcement_point, controller):
    enforcement_point.pep.take_statement(controller.statement(_dist.STREAM))
    signed = enforcement_point.pep.record("beat")
    enforcement_point.pep.drain()
    return signed


def test_case_203_a_cfs_app_with_a_list_takes_only_the_tables_on_it(tmp_path):
    """case_203: CL1, CL2, IS12, the `cfs` part. A cFS app with a list stages a table whose body hash is on it and
    refuses one off it, including one with the listed core image and other rules, refuses a floor table off it,
    refuses a list that adds that floor's hash with `widens` false, applies it with `widens` true, and then the
    floor. It holds an action floor on the list from the start, since it takes no release without one (IS3)."""
    from prismpath.distribution import install
    enforcement_point = _floor_enforcement_point(tmp_path)
    first = _body(1)
    renumbered = _body(2)                                       # the same core image, another table

    def listed(seq, *tables, widens=False):
        held = enforcement_point.pep.installed.record.sets["install.ceiling"]
        return enforcement_point.install_set("install.ceiling", {kinds.POLICY_LIST: install.ceiling_body(tables)}, seq,
                                 widens=widens, replaces=held.policy_sha256 if held else "")
    narrow = _table_of(("allow", NARROWER))
    assert enforcement_point.send(listed(1, first, narrow))[-1].event == "install-applied"
    assert enforcement_point.send(_cfs_floor(enforcement_point, narrow))[-1].event == "install-widened"
    assert state_record.read(enforcement_point.stage(first, 1), enforcement_point.key.public_raw).event == "staged"
    assert state_record.read(enforcement_point.stage(renumbered, 2), enforcement_point.key.public_raw).cause == "dist:above-ceiling"
    held = enforcement_point.pep.floor_set().policy_sha256
    assert enforcement_point.send(_cfs_floor(enforcement_point, ALLOW_3, 2, replaces=held))[-1].cause == "dist:above-ceiling"
    assert enforcement_point.send(listed(2, first, narrow, ALLOW_3))[-1].cause == "dist:widening-unsigned"
    assert enforcement_point.send(listed(2, first, narrow, ALLOW_3, widens=True))[-1].event == "install-widened"
    assert enforcement_point.send(_cfs_floor(enforcement_point, ALLOW_3, 2, replaces=held))[-1].event == "install-widened"


# ------------------------------------------------------------------ RC4: a cFS core run with one case per basis

def _reading(cmd, slew=5):
    from prismpath.kernel import canon2 as c2
    return c2.dumps({"cmd_class": cmd, "ground_contact": False, "monitor_ok": True, "slew_deg": slew, "thrust_pct": 10})


def _resign(run, keys, *, cases=None, receipts=None, install_lines=None, rates=None):
    """The run rewritten as a producer holding its instance key could rewrite it: the files changed, run.json's
    hashes and counts made to match, and the root statement signed again, so only RC4's checks can refuse it."""
    from prismpath.kernel import canon2 as c2
    from prismpath.ledgers import core_evidence, root_statement
    for name, lines in (("cases.jsonl", cases), ("receipts.jsonl", receipts), ("install.jsonl", install_lines),
                        ("rates.jsonl", rates)):
        if lines is not None:
            (run / name).write_bytes(b"".join(line + b"\n" for line in lines))
    manifest = c2.loads((run / "run.json").read_bytes().rstrip(b"\n"))
    receipt_lines = core_evidence._lines(run / "receipts.jsonl")
    manifest.update(cases_sha256=core_evidence.sha256_hex((run / "cases.jsonl").read_bytes()),
                    install_sha256=core_evidence.sha256_hex((run / "install.jsonl").read_bytes()),
                    rates_sha256=core_evidence.sha256_hex((run / "rates.jsonl").read_bytes()),
                    receipts=len(receipt_lines))
    manifest_bytes = c2.dumps(manifest)
    (run / "run.json").write_bytes(manifest_bytes + b"\n")
    leaves = [core_evidence.sha256_hex(line) for line in receipt_lines]
    instance = root_statement.InstanceKey.load(str(keys / "instance.key"))
    statement = core_evidence.make_root_statement(instance, root_statement.merkle_root(leaves), len(leaves),
                                                  manifest_bytes, time_us=1)
    (run / "receipts.roots.jsonl").write_bytes(c2.dumps(statement) + b"\n")


def test_case_209_a_cfs_core_run_is_verified_per_basis_under_the_pinned_install_keys(tmp_path):
    """case_209: RC4, RC3, AF7. A cFS core run with a case for each basis, its not enacted lines and its
    `rates.jsonl`, whose floor changed across an `install.trust` that dropped a key (and added the one the later
    floor is signed with), at an install threshold of 2, verifies with the authority key and the starting install key
    set pinned. It is refused with a floor receipt moved to the release's case, a `would` line whose outcome is
    changed, a rate count that skips a number, the `install.trust` left out, a floor case with one signature, and no
    install key pinned."""
    import json
    import shutil
    from prismpath.distribution import install
    from prismpath.kernel import canon2 as c2
    from prismpath.ledgers import core_evidence
    enforcement_point = _floor_enforcement_point(tmp_path)
    rate = {"allows": 3, "window": 60}
    first = _cfs_floor(enforcement_point, ALLOW_3, rate=rate)
    fallback = enforcement_point.install_set("install.fallback", {"cfs.table": _body(2)}, 1, widens=True)
    trust = enforcement_point.install_trust(1, ["N1", "N2", "N4"], threshold=2, signers=["N1", "N2", "N4"])
    allow_4 = _table_of(("allow", _cmd(4)))
    second = _cfs_floor(enforcement_point, allow_4, 2, rate=rate, signers=["N1", "N4"])
    statements = [*first, *fallback, trust, *second]
    eid = lambda pairs: env.envelope_id(env.unseal(pairs[0][0])[0])          # noqa: E731
    core = table.core_of
    cases = [{"id": "release", "image": core(_body(1)), "readings": [_reading(1), _reading(2)]},
             {"id": "floor-1", "image": core(ALLOW_3), "readings": [_reading(3)], "basis": "floor", "install": eid(first)},
             {"id": "floor-2", "image": core(allow_4), "readings": [_reading(4, 1), _reading(4, 2), _reading(4, 3)],
              "basis": "floor", "install": eid(second)},
             {"id": "fallback", "image": core(_body(2)), "readings": [_reading(1)], "basis": "fallback",
              "install": eid(fallback)},
             {"id": "would", "image": core(_body(1)), "enacted": False,
              "readings": [_reading(3), _reading(4, 1), _reading(4, 2), _reading(4, 3)]}]
    cases_path = tmp_path / "cases.jsonl"
    core_evidence.write_cases(cases, cases_path)
    keys = tmp_path / "keys"
    window = _dist.NOW // 60 * 60
    rates = [{"rule": 0, "window": window, "count": count, "case": "floor-2", "reading": count - 1} for count in (1, 2)]
    core_evidence.produce(cases_path, tmp_path / "run", keys, install=statements, rates=rates, time_us=1)
    pin = tmp_path / "install.json"
    pin.write_text(json.dumps(install.anchor_part([_dist.public(name) for name in ("N1", "N2", "N3")], threshold=2,
                                                  domain="0" * 64)))
    pins = {"pin_authority": keys / "authority.pub", "pin_instance": keys / "instance.pub", "pin_install": pin}
    summary = core_evidence.verify(tmp_path / "run", sample=None, **pins)
    assert summary["disagree"] == 0 and summary["receipts"] == 11

    def copy(name):
        target = tmp_path / name
        shutil.copytree(tmp_path / "run", target)
        return target

    def lines(run, name):
        return core_evidence._lines(run / name)

    def refused(run, **changes):
        _resign(run, keys, **changes)
        with pytest.raises(core_evidence.Bad) as bad:
            core_evidence.verify(run, sample=None, **pins)
        return str(bad.value)
    # a floor receipt moved to the release's case
    moved = copy("moved")
    rows = [c2.loads(line) for line in lines(moved, "cases.jsonl")]
    taken = rows[2]["readings"].pop()
    rows[0]["readings"].append(taken)
    receipts = [c2.loads(line) for line in lines(moved, "receipts.jsonl")]
    floor_receipt = next(one for one in receipts if one["case"] == "floor-2" and one["reading"] == 2)
    receipts.remove(floor_receipt)
    receipts.insert(2, {**floor_receipt, "case": "release", "reading": 2, "image_sha256": receipts[0]["image_sha256"]})
    for index, one in enumerate(receipts):
        one["idx"] = index
    leaf = {(one["case"], one["reading"]): core_evidence.sha256_hex(c2.dumps(one)) for one in receipts}
    counted = [c2.dumps({**c2.loads(line), "receipt_sha256": leaf[("floor-2", c2.loads(line)["count"] - 1)]})
               for line in lines(moved, "rates.jsonl")]
    assert "differ" in refused(moved, cases=[c2.dumps(row) for row in rows],
                               receipts=[c2.dumps(one) for one in receipts], rates=counted)
    # a would line whose outcome is changed
    changed = copy("changed")
    receipts = [c2.loads(line) for line in lines(changed, "receipts.jsonl")]
    would = next(one for one in receipts if one["case"] == "would" and one["reading"] == 1)
    assert would["decision"] == "route"
    would["target"] = "allow"
    assert "differ" in refused(changed, receipts=[c2.dumps(one) for one in receipts])
    # a rate count that skips a number
    skipped = copy("skipped")
    rows = [c2.loads(line) for line in lines(skipped, "rates.jsonl")]
    rows[1]["count"] = 3
    assert "the count is 3 where 2 is next" in refused(skipped, rates=[c2.dumps(row) for row in rows])
    # the install.trust left out
    left = copy("left")
    kept = [line for line in lines(left, "install.jsonl")
            if env.read(env.unseal(bytes.fromhex(c2.loads(line)["sealed"]))[0]).artifact != "install.trust"]
    assert "not signed at the threshold" in refused(left, install_lines=kept)
    # a floor case with one signature
    single = copy("single")
    rows = [c2.loads(line) for line in lines(single, "install.jsonl")]
    envelope_bytes, entries = env.unseal(bytes.fromhex(rows[-1]["sealed"]))
    rows[-1]["sealed"] = env.seal_entries(envelope_bytes, entries[:1]).hex()
    assert "not signed at the threshold" in refused(single, install_lines=[c2.dumps(row) for row in rows])
    # no install key pinned
    with pytest.raises(core_evidence.Bad) as bad:
        core_evidence.verify(tmp_path / "run", sample=None, pin_authority=pins["pin_authority"],
                             pin_instance=pins["pin_instance"])
    assert "install key set pinned" in str(bad.value)
    from prismpath import cli
    args = cli.build_parser().parse_args(["evidence", "verify", str(tmp_path / "run"), "--sample", "all",
                                          "--pin-authority", str(pins["pin_authority"]),
                                          "--pin-instance", str(pins["pin_instance"]), "--pin-install", str(pin)])
    assert args.func(args) == 0


def test_case_161_a_cfs_app_provisioned_with_install_statements_prints_and_keeps_them(tmp_path):
    """case_161: IS1, IS2, IS8, IS10, P4, the `cfs` half. A cFS app is provisioned with an anchor that holds two
    install keys, a ceiling, an action floor and a fallback policy, prints their envelope ids beside the fingerprint,
    names them in its `provisioned` audit event and holds all three after a restart."""
    from prismpath.distribution import install
    from prismpath.tests.test_distribution_install_controller import case_161_provisioned_with_a_floor_and_a_fallback
    enforcement_point = _floor_enforcement_point(tmp_path, install_keys=["N1", "N2"])
    ceiling = enforcement_point.install_set("install.ceiling", {kinds.POLICY_LIST: install.ceiling_body([ALLOW_3, _body(2)])}, 1)
    fallback = enforcement_point.install_set("install.fallback", {"cfs.table": _body(2)}, 1, widens=True)
    case_161_provisioned_with_a_floor_and_a_fallback(enforcement_point, ceiling, _cfs_floor(enforcement_point, ALLOW_3), fallback)
