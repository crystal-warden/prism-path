# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The action floor and the receipts of policy distribution (spec-policy-distribution.md, section 21.2 and 21.6) in
the Python machine, on `agent`, `gateway`, `host` and `mesh`. The `cfs` halves are in
integrations/cfs/tests/test_cfs_dist.py. Each test names the conformance case of section 20 it covers."""
from dataclasses import dataclass

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import floor, install, kinds, state_record  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.kernel import ppt_compile  # noqa: E402
from prismpath.kernel.policy_source import compile_source  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import EXPIRES, GEN, NOT_BEFORE, NOW, STREAM, image  # noqa: E402

H = canon.sha256_hex
KEYS = ["N1", "N2", "N3"]
FLOOR, FALLBACK, CEILING = "install.floor", "install.fallback", "install.ceiling"
HOSTS = canon.canon2_bytes(["api.example.com"])
FIELDS = ("tool", "path_scope", "command_class", "path_control", "zone_reach", "zone_name")


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


def core(*rules, fields=FIELDS) -> bytes:
    """A core policy of `rules` over the agent fields `fields`."""
    kinds_of = {"path_control": "bool"}
    head = "".join(f"field.{name}: {kinds_of.get(name, 'category')}\n" for name in fields)
    return compile_source("---\nname: floor\nstart: core_decision\n" + head + "---\n## core_decision\n"
                          + "".join(rule + "\n" for rule in rules))


# the release refuses everything but a read in the workspace
RELEASE = core('-> refuse agent:unclassifiable: when tool == "unknown" or path_scope == "unknown"',
               '-> allow: when tool == "read_file" and path_scope == "workspace"')
LIST = '-> allow: when tool == "list_dir" and path_scope == "workspace"'
NARROW = core(LIST)
ASK = {"reading": {"tool": "list_dir", "path_scope": "workspace", "command_class": "none", "path_control": False,
                   "zone_reach": "none", "zone_name": ""}}
READ = {"reading": {**ASK["reading"], "tool": "read_file"}}
OTHER = {"reading": {**ASK["reading"], "tool": "delete_path"}}


def _agent(tmp_path, name="agent", **settings):
    settings.setdefault("install_keys", KEYS)
    settings.setdefault("install_threshold", 2)
    return _dist.AgentPep(tmp_path / name, **settings)


def _set(enforcement_point, kind, policy, seq=1, hosts=HOSTS, zones=None, **args):
    bodies = {"policy.core": policy, "egress.hosts": hosts}
    if zones is not None:
        bodies["agent.zones"] = zones
    args.setdefault("widens", kind != CEILING)
    return enforcement_point.install_set(kind, bodies, seq, **args)


def _floor(enforcement_point, policy=NARROW, seq=1, **args):
    return enforcement_point.send(_set(enforcement_point, FLOOR, policy, seq, **args))[-1]


WIDE = core('-> allow: when tool != "unknown" or tool == "unknown"')     # any reading over FIELDS


def _ceiled(enforcement_point, seq=1, **args):
    """IS3: send `enforcement_point` a ceiling over FIELDS that allows any reading and HOSTS, which every set here is inside, so
    the PEP takes a release once it holds an action floor too."""
    args.setdefault("widens", False)
    return enforcement_point.send(_set(enforcement_point, CEILING, WIDE, seq, **args))[-1]


def _zones(*names):
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT,
                               "protected": sorted(names)})


def _lock(enforcement_point):
    (enforcement_point.state_dir / "dist" / "floor.json").write_bytes(b"not a floor")
    enforcement_point.pep = enforcement_point.open(provision=False)
    assert enforcement_point.pep.state() == "locked"


def _decide(enforcement_point, request=ASK):
    return enforcement_point.pep.decide(lambda: "release", request=request)


# ------------------------------------------------------------------ a table kind with its layout (AF10)

LAYOUT = floor.layout_body([
    {"name": "cmd", "register": 0, "role": "command", "min": 0, "max": 255, "stale": 0},
    {"name": "p", "register": 1, "role": "parameter", "min": 0, "max": 100, "stale": 0},
    {"name": "w", "register": 2, "role": "independent", "min": 0, "max": 1, "stale": 5},
    {"name": "q", "register": 3, "role": "proposer", "min": 0, "max": 1, "stale": 0}])
OTHER_LAYOUT = floor.layout_body([{"name": "cmd", "register": 0, "role": "command", "min": 0, "max": 9, "stale": 0}])


def table(*conditions, nodes=None) -> bytes:
    """A table whose start node holds one edge per condition to a terminal node, over the registers cmd, p, w and q
    in that order."""
    img = ppt_compile.TableImage(max_steps=1)
    for index, name in enumerate(("cmd", "p", "w", "q")):
        img.fields[name] = index
    img.nodes = nodes(img) if nodes else [("p", [(1, cond, img.compile_condition("when " + cond)) for cond in conditions]),
                                         ("t", [])]
    img.start = 0
    return img.serialize()


def regs(cmd=0, p=0, w=0, q=0) -> bytes:
    import struct
    return struct.pack("<I", 0) + b"".join(struct.pack("<ii", 2, value) for value in (cmd, p, w, q))


GOOD_TABLE = table("cmd == 3 and p >= 2 and p <= 5")


class _Layout:
    def adapter(self):
        adapter = super().adapter()
        adapter.floor_layout = LAYOUT
        return adapter


@dataclass
class MeshFloor(_Layout, _dist.MeshPep):
    pass


@dataclass
class HostFloor(_Layout, _dist.HostPep):
    pass


def _table_enforcement_point(cls, tmp_path, name, **settings):
    settings.setdefault("install_keys", KEYS)
    settings.setdefault("install_threshold", 2)
    return cls(tmp_path / name, **settings)


def _table_floor(enforcement_point, body=GOOD_TABLE, seq=1, *, layout=LAYOUT, command=0, check=False, **args):
    args.setdefault("widens", True)
    meta = {**GEN.image_meta(body), "command": command}
    return enforcement_point.install_set(FLOOR, {"policy.ppt": body}, seq, metas={"policy.ppt": meta}, layout=layout,
                             check=check, **args)


# ------------------------------------------------------------------ AF1, AF2: asked first, allow or escalate

def test_case_186_the_floor_allows_in_every_state(tmp_path):
    """case_186: AF1. A request the action floor allows is allowed with basis `floor` by a PEP whose active release
    refuses it, in `no-policy`, in `locked` and under the fallback policy. Each PEP holds a ceiling first. The held
    `cfs` half is in integrations/cfs/tests/test_cfs_dist.py."""
    enforcement_point = _agent(tmp_path)
    assert _ceiled(enforcement_point).event == "install-applied"
    assert _floor(enforcement_point).event == "install-widened"
    assert _decide(enforcement_point)["basis"] == "floor" and enforcement_point.pep.state() == "no-policy"
    enforcement_point.commit(RELEASE)
    assert floor.ask("agent", enforcement_point.pep.active.bodies, ASK).outcome == "refuse"
    decided = _decide(enforcement_point)
    assert (decided["decision"], decided["basis"], decided["cause"]) == ("allow", "floor", "dist:floor-allowed")
    under = _agent(tmp_path, "fallback")
    _ceiled(under)
    _floor(under)
    under.send(_set(under, FALLBACK, RELEASE))
    assert under.pep.fallback_decides() and _decide(under)["basis"] == "floor"
    assert _decide(under, READ)["basis"] == "fallback"
    _lock(under)
    assert _decide(under)["basis"] == "floor" and _decide(under, READ)["basis"] == "fallback"


def test_case_188_the_floor_allows_or_escalates_and_is_silent_otherwise(tmp_path):
    """case_188: AF2. A request the floor refuses and one it cannot read leave the release's own answer, and in
    `no-policy` with no fallback policy `dist:policy-lapsed`, the floor's refusal cause never reported. An
    escalation is escalated with the floor's own cause and basis `floor`. A `mesh` floor is silent for a request it
    does not allow. Each PEP holds a ceiling first. The escalation on a `cfs` PEP whose release allows it is in
    test_cfs_dist.py."""
    refusing = core(LIST, '-> refuse agent:network: when tool == "read_file"',
                    '-> escalate agent:change-asked: when tool == "delete_path" and path_scope == "workspace" '
                    'and not path_control')
    enforcement_point = _agent(tmp_path)
    _ceiled(enforcement_point)
    assert _floor(enforcement_point, refusing, answer_rate={"allows": 1, "window": 60}).event == "install-widened"
    for request in (READ, {"reading": {"tool": "read_file"}}):
        decided = _decide(enforcement_point, request)
        assert (decided["decision"], decided["cause"]) == (None, "dist:policy-lapsed") and "basis" not in decided
    enforcement_point.commit(RELEASE)
    decided = _decide(enforcement_point, READ)
    assert (decided["decision"], decided["basis"], decided["cause"]) == ("release", "release", None)
    assert _decide(enforcement_point, {"reading": {"tool": "read_file"}})["basis"] == "release"
    escalated = _decide(enforcement_point, OTHER)
    assert (escalated["decision"], escalated["basis"], escalated["cause"]) == (
        "escalate", "floor", "agent:change-asked")
    mesh = _table_enforcement_point(MeshFloor, tmp_path, "mesh")
    assert mesh.send(_listed(mesh, 1, GOOD_TABLE))[-1].event == "install-applied"
    assert mesh.send(_table_floor(mesh))[-1].event == "install-widened"
    assert mesh.pep.decide(lambda: "release", request={"regs": regs(cmd=4, p=3)})["cause"] == "dist:policy-lapsed"
    assert mesh.pep.decide(lambda: "release", request={"regs": regs(cmd=3, p=3)})["basis"] == "floor"


def test_case_189_nothing_but_the_engineer_changes_the_floor(tmp_path):
    """case_189: AF3. The floor allows the same request after its release expires, after a revocation of everything
    the authority signed, with its floor of section 6 lost, after every unsigned message type, after the install key
    that signed it is retired, and ten years past its `not_before`."""
    enforcement_point = _agent(tmp_path)
    _floor(enforcement_point)
    _ceiled(enforcement_point)
    enforcement_point.commit(RELEASE, expires=NOW + 100)
    assert enforcement_point.pep.active is not None

    def allows():
        assert _decide(enforcement_point)["basis"] == "floor"
    enforcement_point.clock.now = NOW + 100
    enforcement_point.pep.tick()
    allows()
    enforcement_point.revoke(1, keys=[_dist.key_id("A")], envelopes=sorted(enforcement_point.pep.installed.statement_ids()),
                 policies=[enforcement_point.pep.floor_set().policy_sha256])
    allows()
    enforcement_point.pep.commit(STREAM, 9, "00" * 32)
    enforcement_point.pep.abort(STREAM, 9, "00" * 32)
    enforcement_point.pep.tick()
    allows()
    sealed, body = enforcement_point.install_trust(1, ["N2", "N3"], threshold=2, signers=["N1", "N2"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-applied"
    assert _dist.key_id("N1") in enforcement_point.pep.installed.record.retired
    allows()
    enforcement_point.pep = enforcement_point.open()
    allows()
    _lock(enforcement_point)
    allows()
    enforcement_point.clock.now = NOT_BEFORE + 10 * 365 * 86400
    allows()


def test_case_197_a_floor_and_no_fallback_policy_lapse_to_no_policy(tmp_path):
    """case_197: FB1, X3. A PEP with an action floor and no fallback policy whose release expires goes to `no-policy`
    with `lapsed` and `dist:expired`, bit 4 clear, and every request the floor is silent on is `dist:policy-lapsed`."""
    enforcement_point = _agent(tmp_path)
    _floor(enforcement_point)
    _ceiled(enforcement_point)
    enforcement_point.commit(RELEASE, expires=NOW + 100)
    enforcement_point.clock.now = NOW + 100
    record = _read(enforcement_point, enforcement_point.pep.tick())
    assert (record.event, record.cause, record.state, record.fallback) == ("lapsed", "dist:expired", "no-policy",
                                                                         False)
    assert _decide(enforcement_point, READ)["cause"] == "dist:policy-lapsed" and _decide(enforcement_point)["basis"] == "floor"


# ------------------------------------------------------------------ IS4, IS6, IS11, IS13 with an action floor

def test_case_166_an_install_threshold_of_1_takes_a_floor_by_provisioning_only(tmp_path):
    """case_166: IS4, IS2. On a PEP whose install threshold is 1 a well signed action floor and a well signed
    `install.trust` in a message are each `dist:target-mismatch` and change nothing, and the same floor brought by an
    install provisioning is then held."""
    enforcement_point = _agent(tmp_path, install_threshold=1)
    pairs = _set(enforcement_point, FLOOR, NARROW)
    before = enforcement_point.pep.installed.record
    assert [one.cause for one in enforcement_point.send(pairs)] == ["dist:target-mismatch", "dist:target-mismatch"]
    sealed, body = enforcement_point.install_trust(1, ["N1", "N2"], threshold=1, signers=["N1"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:target-mismatch"
    assert enforcement_point.pep.installed.record == before and enforcement_point.pep.floor_set() is None
    records = [_read(enforcement_point, one) for one in enforcement_point.pep.provision_install(pairs)]
    assert records[-1].event == "install-widened" and enforcement_point.pep.floor_set() is not None


def test_case_169_an_action_floor_is_taken_only_at_a_seq_above_the_held_one(tmp_path):
    """case_169: IS6. A PEP that holds a floor at `seq` 3 refuses one at 2 and another at 3 with `dist:seq-replay`,
    the same one again changes nothing, one at 5 is applied, one at 4 is then `dist:seq-replay`, and a fallback
    policy at 1 is applied, since each install kind keeps its own sequence. The PEP holds a ceiling first."""
    enforcement_point = _agent(tmp_path)
    assert _ceiled(enforcement_point).event == "install-applied"
    same = _set(enforcement_point, FLOOR, NARROW, 3)
    assert enforcement_point.send(same)[-1].event == "install-widened"
    wider = core(LIST, '-> allow: when tool == "read_file" and path_scope == "workspace"')
    assert enforcement_point.send(_set(enforcement_point, FLOOR, wider, 2))[-1].cause == "dist:seq-replay"
    assert enforcement_point.send(_set(enforcement_point, FLOOR, wider, 3))[-1].cause == "dist:seq-replay"
    assert [one.event for one in enforcement_point.send(same)] == ["beat", "beat"]
    assert enforcement_point.send(_set(enforcement_point, FLOOR, wider, 5))[-1].event == "install-widened"
    assert enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 4, widens=False))[-1].cause == "dist:seq-replay"
    assert enforcement_point.send(_set(enforcement_point, FALLBACK, RELEASE, 1))[-1].event == "install-widened"
    assert enforcement_point.pep.floor_set().seq == 5 and enforcement_point.pep.installed.fallback.seq == 1


def test_case_174_an_install_key_retired_later_does_not_remove_what_it_signed(tmp_path):
    """case_174: IS11, AF3. An `install.trust` signed by two old keys and a new one adds it, a floor signed with the
    new key follows, a second `install.trust` drops an old key, a floor signed by the dropped key and one other is
    `sig:revoked-key`, and a PEP that restarts holding a fallback policy the dropped key signed still holds it. The PEP holds a ceiling
    first."""
    enforcement_point = _agent(tmp_path)
    assert _ceiled(enforcement_point).event == "install-applied"
    enforcement_point.send(_set(enforcement_point, FALLBACK, RELEASE, 1, signers=["N1", "N2"]))
    sealed, body = enforcement_point.install_trust(1, ["N1", "N2", "N3", "N4"], threshold=2, signers=["N1", "N2", "N4"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-widened"
    assert enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 1, signers=["N4", "N3"]))[-1].event == "install-widened"
    sealed, body = enforcement_point.install_trust(2, ["N2", "N3", "N4"], threshold=2, signers=["N2", "N3"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-applied"
    assert enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 2, signers=["N1", "N4"], widens=False))[-1].cause \
        == "sig:revoked-key"
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.fallback is not None and enforcement_point.pep.floor_set().seq == 1


def test_case_177_the_ninth_retirement_forgets_the_first_id(tmp_path):
    """case_177: IS11. Nine install keys are retired one after another, and a floor signed by the first retired key
    and one current key is then `dist:unknown-key`, since the ninth retirement forgot the first id."""
    enforcement_point = _agent(tmp_path, install_keys=["K0", "K1"], install_threshold=2)
    current = ["K0", "K1"]
    for index in range(9):
        new = f"K{index + 2}"
        sealed, body = enforcement_point.install_trust(index + 1, [current[1], new], threshold=2,
                                           signers=[current[0], current[1], new])
        assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-widened"
        current = [current[1], new]
    record = enforcement_point.pep.installed.record
    assert _dist.key_id("K0") not in record.retired and len(record.retired) == 8
    assert enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 1, signers=["K0", current[1]]))[-1].cause == "dist:unknown-key"
    assert enforcement_point.pep.floor_set() is None


def test_case_178_a_floor_and_a_ceiling_have_no_empty_set_and_the_fallback_policy_does(tmp_path):
    """case_178: IS1, IS6, IS12. A PEP holding an action floor, a fallback policy and a ceiling is sent the empty set
    of the action floor and of the ceiling, each sealed by hand at a `seq` above the held one's: `dist:bad-format`
    twice with both still held at their `seq`. The held floor sent again changes nothing, and the empty set of the
    fallback policy withdraws it with event `install-applied`, so the PEP holds none."""
    enforcement_point = _agent(tmp_path)
    held = _set(enforcement_point, FLOOR, NARROW, 1)
    enforcement_point.send(held)
    assert enforcement_point.send(_set(enforcement_point, CEILING, core(LIST, '-> allow: when tool == "read_file"'), 1))[-1].event \
        == "install-applied"
    assert enforcement_point.send(_set(enforcement_point, FALLBACK, NARROW, 1))[-1].event == "install-widened"
    floor_id, ceiling_id = enforcement_point.pep.floor_set().set_id, enforcement_point.pep.installed.ceiling.set_id
    for kind, widens in ((FLOOR, False), (CEILING, True)):
        refused = enforcement_point.send(_dist.empty_set(enforcement_point, kind, 2, widens=widens))[-1]
        assert (refused.event, refused.cause) == ("refused", "dist:bad-format"), kind
    assert (enforcement_point.pep.floor_set().seq, enforcement_point.pep.floor_set().set_id) == (1, floor_id)
    assert (enforcement_point.pep.installed.ceiling.seq, enforcement_point.pep.installed.ceiling.set_id) == (1, ceiling_id)
    with pytest.raises(Refused, match="no empty set"):
        enforcement_point.install_set(FLOOR, {"none": b""}, 2)                 # the writer refuses it too
    record = enforcement_point.pep.installed.record
    assert enforcement_point.send(held)[-1].event != "refused" and enforcement_point.pep.installed.record == record
    empty = enforcement_point.send(enforcement_point.install_set(FALLBACK, {"none": b""}, 2))[-1]
    assert (empty.event, empty.cause) == ("install-applied", None) and enforcement_point.pep.installed.fallback is None
    assert enforcement_point.pep.installed.record.seqs[FALLBACK] == 2 and enforcement_point.pep.floor_set().seq == 1


def test_case_227_an_install_provisioning_brings_a_floor_and_changes_nothing_else(tmp_path):
    """case_227: IS13, IS6, P3. A PEP with an install threshold of 1, a floor of section 6 at 7, a time floor a day
    ahead of its clock and an action floor at 2 takes an install provisioning with a floor at 3 with event
    `install-applied`, its floor of section 6, trust sequence and time floor unchanged; the same again changes nothing,
    one at 2 is `dist:seq-replay`, a release at `seq` 6 is then `dist:seq-replay`, and a `locked` PEP takes a floor by
    install provisioning and stays `locked`, which first took a ceiling by install provisioning."""
    from dataclasses import replace
    enforcement_point = _agent(tmp_path, install_threshold=1)
    enforcement_point.pep.provision_install(_set(enforcement_point, FLOOR, NARROW, 2, signers=["N1"]))
    enforcement_point.pep.provision_install(_set(enforcement_point, CEILING, WIDE, 1, signers=["N1"], widens=False))     # IS3
    enforcement_point.commit(RELEASE, 7)
    enforcement_point.pep.trust = replace(enforcement_point.pep.trust, time_floor=NOW + 86400).save()
    assert enforcement_point.pep.floor.seq == 7
    trust, time_floor = enforcement_point.pep.trust.trust_seq, enforcement_point.pep.trust.time_floor
    three = _set(enforcement_point, FLOOR, NARROW, 3, signers=["N1"], widens=False, replaces=H(NARROW))
    records = [_read(enforcement_point, one) for one in enforcement_point.pep.provision_install(three)]
    assert records[-1].event == "install-applied" and enforcement_point.pep.floor_set().seq == 3
    assert (enforcement_point.pep.floor.seq, enforcement_point.pep.trust.trust_seq, enforcement_point.pep.trust.time_floor) == (7, trust, time_floor)
    assert [one.event for one in map(lambda r: _read(enforcement_point, r), enforcement_point.pep.provision_install(three))] == ["beat", "beat"]
    two = _set(enforcement_point, FLOOR, NARROW, 2, signers=["N1"], widens=False)
    assert _read(enforcement_point, enforcement_point.pep.provision_install(two)[-1]).cause == "dist:seq-replay"
    assert _read(enforcement_point, enforcement_point.pep.stage(enforcement_point.seal(RELEASE, 6), RELEASE)).cause == "dist:seq-replay"
    locked = _agent(tmp_path, "locked", install_threshold=1)
    _lock(locked)
    locked.pep.provision_install(_set(locked, CEILING, WIDE, 1, signers=["N1"], widens=False))
    records = [_read(locked, one) for one in locked.pep.provision_install(_set(locked, FLOOR, NARROW, 1, signers=["N1"]))]
    assert records[-1].event == "install-widened" and locked.pep.state() == "locked"
    assert _decide(locked)["basis"] == "floor"


def test_case_218_a_looser_rate_widens_and_an_install_trust_says_so(tmp_path):
    """case_218: IS11, IS12, AF8. An `install.trust` that adds a key with `widens` false is `dist:widening-unsigned`,
    one that lowers the threshold with `widens` true is applied with event `install-widened`, and a floor at a higher
    `seq` with the same policy and a looser `rate` and `widens` false is `dist:widening-unsigned`."""
    enforcement_point = _agent(tmp_path)
    rated = dict(rate={"allows": 3, "window": 60}, answer_rate={"allows": 1, "window": 600})
    enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 1, **rated))
    sealed, body = enforcement_point.install_trust(1, KEYS + ["N4"], threshold=2, widens=False)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:widening-unsigned"
    sealed, body = enforcement_point.install_trust(1, KEYS, threshold=1, widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-widened"
    enforcement_point.install_threshold = 2
    sealed, body = enforcement_point.install_trust(2, KEYS, threshold=2, signers=["N1"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:target-mismatch"     # IS4: threshold 1
    enforcement_point.pep.provision_install([(sealed, body)])
    assert enforcement_point.pep.installed.record.threshold == 2
    looser = enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 2, widens=False, replaces=H(NARROW),
                             rate={"allows": 4, "window": 60}, answer_rate=rated["answer_rate"]))
    assert looser[-1].cause == "dist:widening-unsigned"
    same = enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 2, widens=False, replaces=H(NARROW), **rated))
    assert same[-1].event == "install-applied"


# ------------------------------------------------------------------ CL3 with an action floor, and AF1's zones

def test_case_205_everything_a_pep_decides_under_is_inside_its_ceiling(tmp_path):
    """case_205: CL3, IS12, AF1. A PEP with a ceiling refuses a floor above it, a fallback policy above it and a
    ceiling its held floor is above, each `dist:above-ceiling` with nothing changed. A ceiling its active release is
    above, with `widens` false, narrows, so it is applied with event `install-applied` and the release lapses with
    `dist:above-ceiling`, to the fallback policy and to `no-policy`. An `agent` PEP whose ceiling protects a name is
    asked for a call on that name that a floor rule testing `zone_reach` allows, and the floor is silent."""
    ceiling = core(LIST, '-> allow: when tool == "read_file" and path_scope == "workspace"')
    for name, fallback in (("with", True), ("without", False)):
        enforcement_point = _agent(tmp_path, name)
        enforcement_point.send(_set(enforcement_point, CEILING, ceiling))
        assert _floor(enforcement_point).event == "install-widened"                 # IS3: a release needs both bounds
        enforcement_point.commit(RELEASE)
        assert enforcement_point.pep.active is not None
        above = core('-> allow: when tool == "delete_path" and path_scope == "workspace" and not path_control')
        held = enforcement_point.pep.installed.record
        assert enforcement_point.send(_set(enforcement_point, FLOOR, above, 2))[-1].cause == "dist:above-ceiling"
        assert enforcement_point.send(_set(enforcement_point, FALLBACK, above))[-1].cause == "dist:above-ceiling"
        assert enforcement_point.pep.installed.record == held
        assert enforcement_point.send(_set(enforcement_point, FLOOR, NARROW, 3))[-1].event == "install-widened"    # seq 2 holds a staged
        if fallback:                                                                       # statement (V10)
            assert enforcement_point.send(_set(enforcement_point, FALLBACK, NARROW, 2))[-1].event == "install-widened"
        narrower = core('-> allow: when tool == "read_file" and path_scope == "workspace"')
        assert enforcement_point.send(_set(enforcement_point, CEILING, narrower, 2, widens=False))[-1].cause == "dist:above-ceiling"
        enforcement_point.pep.drain()
        applied = enforcement_point.send(_set(enforcement_point, CEILING, NARROW, 2, widens=False))[-1]
        assert (applied.event, applied.cause) == ("install-applied", None)               # IS12: it narrows
        lapsed = [_read(enforcement_point, one) for one in enforcement_point.pep.drain()][-1]
        assert (lapsed.event, lapsed.cause) == (("fallback" if fallback else "lapsed"), "dist:above-ceiling")
        assert enforcement_point.pep.state() == "no-policy" and enforcement_point.pep.fallback_decides() == fallback
    zoned = _agent(tmp_path, "zoned")
    write = ('-> allow: when tool == "write_file" and path_scope == "workspace" and not path_control '
             'and zone_reach == "protected" and zone_name == "keys"')
    zoned.send(_set(zoned, CEILING, core(LIST, write), zones=_zones("keys")))
    assert _floor(zoned, core(write)).event == "install-widened"
    call = {"reading": {**ASK["reading"], "tool": "write_file", "zone_reach": "protected", "zone_name": "keys"}}
    assert _decide(zoned, call)["cause"] == "dist:policy-lapsed"


def _write(*tests):
    return ('-> allow: when tool == "write_file" and path_scope == "workspace" and not path_control'
            + "".join(f" and {test}" for test in tests))


def test_case_214_a_floor_rule_overrides_a_zone_only_where_it_names_it(tmp_path):
    """case_214: AF1, IS12, RC1. An `agent` PEP whose release protects `keys` and `ledger` is asked for a
    `write_file` call that reaches `keys`. A floor rule that tests no zone, one that tests `zone_reach` alone and one
    that names `ledger` are silent and the call is refused as the release says; one that names `keys` allows it with
    basis `floor` and the zone override mark naming `keys`; with that rule a call that reaches both zones, whose
    `zone_reach` is `unknown`, is silent. A floor that newly names `keys` and drops two tools is sent with `widens`
    false and is `dist:widening-unsigned`."""
    enforcement_point = _agent(tmp_path)
    release = core('-> refuse agent:change-asked: when zone_reach != "none"',
                   '-> allow: when tool == "read_file" and path_scope == "workspace"')
    _ceiled(enforcement_point)
    assert _floor(enforcement_point).event == "install-widened"                     # IS3: a floor silent on every call here
    enforcement_point.commit(release)
    call = {"reading": {**ASK["reading"], "tool": "write_file", "zone_reach": "protected", "zone_name": "keys"}}
    floors = [core(_write()), core(_write('zone_reach == "protected"')),
              core(_write('zone_reach == "protected"', 'zone_name == "ledger"'), LIST,
                   '-> allow: when tool == "read_file" and path_scope == "workspace"')]
    for seq, policy in enumerate(floors, 2):
        assert _floor(enforcement_point, policy, seq).event in ("install-widened", "install-applied")
        decided = _decide(enforcement_point, call)
        assert (decided["basis"], decided["cause"]) == ("release", None)
        assert floor.ask("agent", enforcement_point.pep.active.bodies, call).cause == "agent:change-asked"
    keys = core(_write('zone_reach == "protected"', 'zone_name == "keys"'))
    assert _floor(enforcement_point, keys, 5, widens=False, replaces=H(floors[-1])).cause == "dist:widening-unsigned"
    assert _floor(enforcement_point, keys, 5).event == "install-widened"
    decided = _decide(enforcement_point, call)
    assert (decided["basis"], decided["zone"], decided["decision"]) == ("floor", "keys", "allow")
    assert b'"zone":"keys"' in decided["receipt"]
    both = {"reading": {**call["reading"], "zone_reach": "unknown", "zone_name": ""}}
    assert _decide(enforcement_point, both)["basis"] == "release"


def test_case_229_zone_name_is_tested_for_equality_with_one_readable_name(tmp_path):
    """case_229: AF1, W1, W6. An `agent` PEP refuses a floor whose rule tests `zone_name` as not equal to `keys` and
    one that names a zone name the zone information point cannot read with `policy:out-of-domain`. A release that allows
    `write_file` where `zone_name` is `keys`, offered over one that allows it where `zone_name` is `ledger` with
    `widens` false, is `dist:widening-unsigned`, since the walk finds `keys` allowed where it was not."""
    enforcement_point = _agent(tmp_path)
    for seq, test in enumerate(('zone_name != "keys"', 'zone_name == "a/b"'), 1):
        policy = core(_write('zone_reach == "protected"', test))
        assert "policy:out-of-domain" in [one.cause for one in enforcement_point.send(_set(enforcement_point, FLOOR, policy, seq, check=False))]
    assert floor.narrow("agent", "policy.core", core(_write('not zone_name == "keys"')), {}, None) \
        == "policy:out-of-domain"
    _ceiled(enforcement_point)
    assert _floor(enforcement_point, NARROW, 3).event == "install-widened"           # IS3: a release needs both bounds
    enforcement_point.commit(core(_write('zone_name == "ledger"')))
    assert enforcement_point.pep.active is not None
    staged = _read(enforcement_point, enforcement_point.stage(core(_write('zone_name == "keys"')), 2, widens=False))
    assert staged.cause == "dist:widening-unsigned"


# ------------------------------------------------------------------ AF9, AF10: narrowness

BROAD_AGENT = [
    (core('-> allow: always'), HOSTS),
    (core('-> allow: when path_scope == "workspace"'), HOSTS),
    (core('-> allow: when tool == "list_dir" or path_scope == "workspace"'), HOSTS),
    (core('-> allow: when tool == "unknown"'), HOSTS),
    (core('-> allow: when tool == "run_command"'), HOSTS),
    (core('-> allow: when tool == "write_file" and not path_control'), HOSTS),
    (core('-> allow: when tool == "write_file" and path_scope == "workspace"'), HOSTS),
    (core(*[f'-> allow: when tool == "list_dir" and path_scope == "{scope}"' for scope in ("workspace", "outside",
                                                                                           "none")] * 3), HOSTS),
    (NARROW, canon.canon2_bytes(["*.example.com"])),
    (NARROW, canon.canon2_bytes(sorted(f"h{index}.example.com" for index in range(9)))),
]


def test_case_212_an_agent_floor_is_narrow_at_the_pep_and_the_sealing_tool(tmp_path):
    """case_212: AF9, IS5. An `agent` PEP and the sealing tool each refuse with `dist:floor-broad` a floor that allows
    what no rule matched, one whose rule allows every tool of a category, one whose rule tests `tool` only in one
    branch of an or, one that allows `tool` `unknown`, one that allows `run_command` with no test of
    `command_class`, `write_file` with no test of `path_scope`, `write_file` with no `path_control`, nine allowing
    rules, an `egress.hosts` with a wildcard and one with nine hosts. One with eight rules, of which one allows
    `run_command` with `command_class` `read_only`, is applied and sealed, and a read only command is allowed with
    basis `floor` while a mutating one is left to the release."""
    enforcement_point = _agent(tmp_path)
    for seq, (policy, hosts) in enumerate(BROAD_AGENT, 1):
        with pytest.raises(Refused) as refused:
            enforcement_point.install_set(FLOOR, {"policy.core": policy, "egress.hosts": hosts}, seq, widens=True, check=True)
        assert refused.value.cause == floor.BROAD
        answers = enforcement_point.send(enforcement_point.install_set(FLOOR, {"policy.core": policy, "egress.hosts": hosts}, seq,
                                               widens=True, check=False))
        assert floor.BROAD in [one.cause for one in answers], seq
        assert enforcement_point.pep.floor_set() is None
    eight = core('-> allow: when tool == "run_command" and command_class == "read_only"',
                 *[f'-> allow: when tool == "{tool}" and path_scope == "workspace"'
                   for tool in ("list_dir", "read_file")],
                 *[f'-> allow: when tool == "{tool}" and path_scope == "workspace" and not path_control'
                   for tool in ("write_file", "delete_path")],
                 '-> allow: when tool == "git" and path_scope == "workspace" and path_control == False',
                 '-> allow: when tool == "list_dir" and path_scope == "outside"',
                 '-> allow: when tool == "read_file" and path_scope == "outside"')
    sealed = enforcement_point.install_set(FLOOR, {"policy.core": eight, "egress.hosts": HOSTS}, 20, widens=True, check=True)
    assert enforcement_point.send(sealed)[-1].event == "install-widened"
    _ceiled(enforcement_point)
    enforcement_point.commit(RELEASE)
    command = {"reading": {**ASK["reading"], "tool": "run_command", "command_class": "read_only"}}
    assert _decide(enforcement_point, command)["basis"] == "floor"
    assert _decide(enforcement_point, {"reading": {**command["reading"], "command_class": "mutating"}})["basis"] == "release"


BROAD_TABLES = [
    dict(body=table("True")),
    dict(body=table("p >= 2 and p <= 5")),
    dict(body=table(nodes=lambda img: [("a", [(1, "", img.compile_condition("when cmd == 3 and p >= 2 and p <= 5"))]),
                                       ("b", [(2, "", img.compile_condition("when cmd == 4 and p >= 2 and p <= 5"))]),
                                       ("t", [])])),
    dict(body=table(*[f"cmd == {index} and p >= 2 and p <= 5" for index in range(9)])),
    dict(command=7),
    dict(body=table("cmd == 3")),
    dict(body=table("cmd == 3 and p >= 0 and p <= 100")),
]
EIGHT_TABLE = table(*[f"cmd == {index} and p >= 2 and p <= 5" for index in range(8)])


def case_213_table_floors(enforcement_point):
    """case_213 on one table kind: seven broad floors, a floor naming another layout, then eight narrow edges."""
    for seq, change in enumerate(BROAD_TABLES, 1):
        assert enforcement_point.send(_table_floor(enforcement_point, seq=seq, **change))[-1].cause == floor.BROAD, (seq, change)
    assert enforcement_point.send(_table_floor(enforcement_point, seq=8, layout=OTHER_LAYOUT))[-1].cause == "dist:target-mismatch"
    assert enforcement_point.pep.floor_set() is None
    with pytest.raises(Refused):
        _table_floor(enforcement_point, seq=9, check=True, **BROAD_TABLES[1])
    assert enforcement_point.send(_table_floor(enforcement_point, EIGHT_TABLE, seq=9, check=True))[-1].event == "install-widened"
    inside = enforcement_point.pep.decide(lambda: "release", request={"regs": regs(cmd=6, p=3)})
    outside = enforcement_point.pep.decide(lambda: "release", request={"regs": regs(cmd=6, p=7)})
    assert inside["basis"] == "floor" and outside["cause"] == "dist:policy-lapsed"


def test_case_213_host_and_mesh_table_floors_are_narrow(tmp_path):
    """case_213: AF9, AF10, the `host` and `mesh` halves. A floor table whose outcome with no matching edge is the
    allow, one with an edge that tests no command, one with two decision nodes, one with nine edges, one whose
    `command` names a register the layout does not label, one that allows a command with no bound on a parameter and
    one whose bound is the field's whole domain are `dist:floor-broad`, one whose `layout` is another layout's hash
    is `dist:target-mismatch`, and one with eight edges that each test one command and bound the parameter is applied,
    allowing that command inside the bound with basis `floor` and leaving it to the release outside. The `cfs` half
    is in test_cfs_dist.py. Each PEP holds a ceiling that lists the narrow table first."""
    for make, name in ((MeshFloor, "mesh"), (HostFloor, "host")):
        enforcement_point = _table_enforcement_point(make, tmp_path, name)
        assert enforcement_point.send(_listed(enforcement_point, 1, EIGHT_TABLE))[-1].event == "install-applied"
        case_213_table_floors(enforcement_point)


def test_a_pep_built_with_no_layout_takes_no_table_floor(tmp_path):
    """AF9: the register a table floor names as its command is the one the layout labels, and a PEP built with none
    takes no action floor."""
    enforcement_point = _table_enforcement_point(_dist.MeshPep, tmp_path, "bare")
    assert enforcement_point.send(_table_floor(enforcement_point))[-1].cause == "dist:target-mismatch"


def test_a_layout_document_is_refused_with_a_staleness_bound_of_0():
    """AF10: an independent field has a staleness bound in seconds that is never 0, and the sealing tool refuses a
    layout that gives one."""
    with pytest.raises(Refused):
        floor.layout_body([{"name": "cmd", "register": 0, "role": "command", "min": 0, "max": 9, "stale": 0},
                           {"name": "w", "register": 1, "role": "independent", "min": 0, "max": 1, "stale": 0}])


def test_case_180_a_floor_never_moves_the_time_floor_of_a_pep_with_no_clock(tmp_path):
    """case_180: IS5, T1. A `mesh` PEP with no clock whose release expires in a month applies an action floor whose
    `not_before` is a year ahead, its time floor does not move and the release is still active."""
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "mesh", has_clock=False)
    enforcement_point.send(_listed(enforcement_point, 1, table("cmd == 1"), GOOD_TABLE) + _table_floor(enforcement_point))     # IS3: both bounds
    enforcement_point.commit(table("cmd == 1"), expires=NOW + 30 * 86400)
    before = enforcement_point.pep.trust.time_floor
    assert enforcement_point.send(_table_floor(enforcement_point, seq=2, not_before=NOW + 365 * 86400))[-1].event == "install-widened"
    assert enforcement_point.pep.trust.time_floor == before and enforcement_point.pep.state() == "active"


# ------------------------------------------------------------------ AF7, AF8, RC1 to RC3: receipts and rates

def test_case_193_a_floor_receipt_records_what_it_overrode(tmp_path):
    """case_193: AF7, RC1, the `agent` part. A floor allow where the release would allow, refuse and escalate records
    `would` with the release's outcome, its cause and its policy hash, and the override count rises by two; with no
    release and no fallback policy `would` is none. The `cfs` lines are in test_distribution_c_cfs.py and the `xdp`
    count in test_distribution_xdp.py."""
    enforcement_point = _agent(tmp_path)
    _ceiled(enforcement_point)
    _floor(enforcement_point)
    wills = [("allow", None, core(LIST)), ("refuse", "agent:network", core('-> refuse agent:network: when tool == "list_dir"')),
             ("escalate", "agent:change-asked", core('-> escalate agent:change-asked: when tool == "list_dir"'))]
    for seq, (outcome, cause, release) in enumerate(wills, 1):
        if seq == 1:
            enforcement_point.commit(release)
        else:
            enforcement_point.widen(release, seq, widens=True)
            enforcement_point.stage(release, seq, widens=True)
            enforcement_point.pep.commit(STREAM, seq, H(release))
        assert enforcement_point.pep.active.seq == seq
        decided = _decide(enforcement_point)
        assert decided["would"] == {"outcome": outcome, "cause": cause, "policy_sha256": H(release)}
        assert decided["basis"] == "floor" and decided["override"] == (outcome != "allow")
    assert (enforcement_point.pep.installed.record.answers, enforcement_point.pep.installed.record.overrides) == (3, 2)
    alone = _agent(tmp_path, "alone")
    _ceiled(alone)
    _floor(alone)
    assert _decide(alone)["would"] == {"outcome": "none"}


def test_case_207_every_receipt_names_its_basis_and_the_set_that_decided(tmp_path):
    """case_207: RC1. Receipts for a request the release allows and one it refuses carry basis `release`, one the
    floor allows `floor`, one the fallback policy allows and one it refuses `fallback`, each with the policy hash of
    the set that decided, and a PEP with no fallback policy refuses in `no-policy` with no basis and
    `dist:policy-lapsed`."""
    enforcement_point = _agent(tmp_path)
    _floor(enforcement_point)
    fallback = core('-> allow: when tool == "read_file" and path_scope == "workspace"',
                    '-> refuse agent:network: when tool == "delete_path"')
    _ceiled(enforcement_point)
    enforcement_point.send(_set(enforcement_point, FALLBACK, fallback))
    enforcement_point.commit(RELEASE, expires=NOW + 100)
    seen = [(_decide(enforcement_point, request)["basis"], _decide(enforcement_point, request)["policy_sha256"]) for request in (READ, OTHER, ASK)]
    assert seen == [("release", H(RELEASE)), ("release", H(RELEASE)), ("floor", H(NARROW))]
    assert floor.ask("agent", enforcement_point.pep.active.bodies, OTHER).outcome == "refuse"
    enforcement_point.clock.now = NOW + 100
    enforcement_point.pep.tick()
    for request, outcome in ((READ, "allow"), (OTHER, "refuse")):
        decided = _decide(enforcement_point, request)
        assert (decided["basis"], decided["policy_sha256"]) == ("fallback", H(fallback))
        assert f'"outcome":"{outcome}"'.encode() in decided["receipt"]
    bare = _agent(tmp_path, "bare")
    decided = _decide(bare, READ)
    assert decided["cause"] == "dist:policy-lapsed" and "basis" not in decided and b'"basis"' not in decided["receipt"]


def test_case_194_a_signed_rate_limits_overrides_on_a_kind_with_no_escalation(tmp_path):
    """case_194: AF8, AF5, the `mesh` half. A `mesh` PEP whose floor has a rate of 3 in 60 seconds is asked five
    times for an action its release refuses, and the last two are decided by the release, since a kind with no
    escalation is silent past the rate. A release whose `not_before` is two windows ahead arrives in mid window and
    the window ends early. The `cfs` half is in test_cfs_dist.py and the `xdp` half in test_distribution_xdp.py."""
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "mesh", has_clock=False)
    assert enforcement_point.send(_table_floor(enforcement_point, rate={"allows": 3, "window": 60}))[-1].event == "install-widened"
    enforcement_point.send(_listed(enforcement_point, 1, table("cmd == 1"), table("cmd == 2"), GOOD_TABLE))     # IS3: and a ceiling
    enforcement_point.commit(table("cmd == 1"), expires=NOW + 86400)
    ask = {"regs": regs(cmd=3, p=3)}
    bases = [enforcement_point.pep.decide(lambda: "release", request=ask)["basis"] for _ in range(5)]
    assert bases == ["floor", "floor", "floor", "release", "release"]
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.decide(lambda: "release", request=ask)["basis"] == "release"
    enforcement_point.stage(table("cmd == 2"), 2, not_before=NOW + 120, expires=NOW + 86400)
    assert enforcement_point.pep.time() == NOW + 120
    assert enforcement_point.pep.decide(lambda: "release", request=ask)["basis"] == "floor"


def test_case_377_lost_rate_counts_of_a_table_floor_start_spent(tmp_path):
    """case_377: SI11, AF8. A `mesh` PEP whose floor has a rate of one override in 60 seconds spends it. With every
    copy of its rate counts removed, and then damaged, the next request the release refuses is decided by the release
    and the floor does not override again."""
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "mesh", has_clock=False)
    assert enforcement_point.send(_table_floor(enforcement_point, rate={"allows": 1, "window": 60}))[-1].event == "install-widened"
    enforcement_point.send(_listed(enforcement_point, 1, table("cmd == 1"), table("cmd == 2"), GOOD_TABLE))
    enforcement_point.commit(table("cmd == 1"), expires=NOW + 86400)
    copies = sorted(tmp_path.rglob("rates.json"))
    assert copies, "applying a rated floor writes the first book"
    ask = {"regs": regs(cmd=3, p=3)}
    assert enforcement_point.pep.decide(lambda: "release", request=ask)["basis"] == "floor"
    assert enforcement_point.pep.decide(lambda: "release", request=ask)["basis"] == "release"
    for how in ("removed", "damaged"):
        for path in copies:
            if how == "removed":
                path.unlink()
            else:
                path.write_bytes(b"not a rate book")
        assert enforcement_point.pep.decide(lambda: "release", request=ask)["basis"] == "release", how


def test_case_208_a_held_pep_marks_its_receipts_apart_from_their_basis(tmp_path):
    """case_208: RC2, RC3. A held PEP writes a receipt for a request its release allows with basis `release` and the
    hold mark, and one the action floor allows with basis `floor`, the hold mark and `dist:floor-allowed`."""
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "mesh", expiry_response="hold")
    enforcement_point.send(_table_floor(enforcement_point) + _listed(enforcement_point, 1, table("cmd == 1"), GOOD_TABLE))
    enforcement_point.commit(table("cmd == 1"))
    enforcement_point.clock.now = EXPIRES
    enforcement_point.pep.tick()
    assert enforcement_point.pep.held
    release = enforcement_point.pep.decide(lambda: "release", request={"regs": regs(cmd=1)})
    floor_allowed = enforcement_point.pep.decide(lambda: "release", request={"regs": regs(cmd=3, p=3)})
    assert (release["basis"], release["mark"]) == ("release", "held")
    assert (floor_allowed["basis"], floor_allowed["mark"], floor_allowed["cause"]) == ("floor", "held",
                                                                                         "dist:floor-allowed")
    assert b'"mark":"held"' in floor_allowed["receipt"] and b'dist:floor-allowed' in floor_allowed["receipt"]


# ------------------------------------------------------------------ C8: the floor answers while reconciling

def test_case_265_a_reconciling_pep_asks_its_floor_first(tmp_path):
    """case_265: C8, AF1, FB1, FB2. A `host` PEP with an action floor and a fallback policy, reconciling with its
    runtime withdrawn, allows a request the floor allows with basis `floor` and has the fallback policy decide one
    the floor is silent on, with bit 4 set and status 3. A second such PEP whose withdrawal failed allows the first
    with basis `floor` and refuses the second with `dist:reconciling`."""
    from prismpath.tests.test_distribution_reconciling import Flaky, FlakyHost

    class FloorFlaky(Flaky):
        floor_layout = LAYOUT

        def withdraw_to(self, fallback, cause):
            self.switches.withdrawals += 1
            if self.switches.withdraw:
                raise RuntimeError("the runtime did not withdraw")
            HostAdapter.activate(self, fallback)

    from prismpath.distribution.adapters.host import HostAdapter

    @dataclass
    class FloorHost(FlakyHost):
        def adapter(self):
            return FloorFlaky(self.host(), self.switches)

    for name, withdraws in (("withdrawn", True), ("stuck", False)):
        enforcement_point = _table_enforcement_point(FloorHost, tmp_path, name)
        enforcement_point.send(_listed(enforcement_point, 1, *(table(f"cmd == {one}") for one in (1, 2, 4)), GOOD_TABLE))
        enforcement_point.send(_table_floor(enforcement_point))
        enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.ppt": table("cmd == 1")}, widens=True))
        enforcement_point.commit(table("cmd == 2"))
        enforcement_point.stage(table("cmd == 4"), 2)
        enforcement_point.switches.set(True, not withdraws)
        assert enforcement_point.read(enforcement_point.pep.commit(STREAM, 2, H(table("cmd == 4")))).state == "reconciling"
        assert enforcement_point.pep.decide(lambda: "fallback", request={"regs": regs(cmd=3, p=3)})["basis"] == "floor"
        silent = enforcement_point.pep.decide(lambda: "fallback", request={"regs": regs(cmd=1)})
        beat = enforcement_point.read(enforcement_point.pep.record("beat"))
        if withdraws:
            assert silent["basis"] == "fallback" and (beat.fallback, beat.state) == (True, "reconciling")
        else:
            assert silent["cause"] == "dist:reconciling" and not beat.fallback


# ------------------------------------------------------------------ OP1, K4: the operator keys

def test_case_224_no_key_is_held_in_two_roles(tmp_path):
    """case_224: K4, O4, IS11. An anchor whose operator key is an authority key and one whose operator key is an
    install key are refused at provisioning. A `trust.rotation` whose `add` is an operator key and one whose `add` is
    a retired operator key, an `install.trust` that puts one key in `keys` and in `operators` and one that adds to
    `operators` a key the PEP retired as an install key are `dist:rotation-invalid`. One that drops an operator key
    is applied with the key retired, and one that adds it again is `dist:rotation-invalid`."""
    from prismpath.distribution.pep import PepRefused
    fresh = _agent(tmp_path, "fresh", install_keys=[], bounds=False)
    for changes in (dict(keys=["N1", "N2"], operators=["A"]), dict(keys=["N1", "N2"], operators=["N1"])):
        with pytest.raises((Refused, PepRefused)):
            fresh.pep.provision(_agent(tmp_path, "template").anchor(**changes))
    assert fresh.pep.installed.record is None
    enforcement_point = _agent(tmp_path, operators=["O1", "O2"])
    assert _read(enforcement_point, enforcement_point.rotate(1, "O1")).cause == "dist:rotation-invalid"
    sealed, body = enforcement_point.install_trust(1, KEYS, threshold=2, operators=["O1"], signers=["N1", "N2"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-applied"
    assert _dist.key_id("O2") in enforcement_point.pep.installed.record.retired
    assert _read(enforcement_point, enforcement_point.rotate(1, "O2")).cause == "dist:rotation-invalid"
    both = install.trust_body([_dist.public(name) for name in KEYS], threshold=2,
                              operators=[_dist.public("O1"), _dist.public("N3")])
    raw = env.build("install.trust", both, stream=STREAM, seq=2, targets=("agent",), not_before=NOT_BEFORE,
                    expires=0, policy_sha256=env.ZERO_HASH, release=env.ZERO_HASH, widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(env.seal(raw, [GEN.test_key(name) for name in ("N1", "N2")]), both)).cause \
        == "dist:rotation-invalid"
    sealed, body = enforcement_point.install_trust(2, ["N1", "N2"], threshold=2, operators=["O1"], signers=["N1", "N2"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-applied"
    sealed, body = enforcement_point.install_trust(3, ["N1", "N2"], threshold=2, operators=["N3", "O1"],
                                       signers=["N1", "N2", "N3"], widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:rotation-invalid"
    sealed, body = enforcement_point.install_trust(3, ["N1", "N2"], threshold=2, operators=["O1", "O2"],
                                       signers=["N1", "N2", "O2"], widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:rotation-invalid"


def test_case_233_an_install_provisioning_takes_an_operator_key_back(tmp_path):
    """case_233: IS13, IS11. A PEP with an install threshold of 1 and two operator keys takes an install provisioning
    whose `install.trust` drops one of them, which is retired with its trust state and floor unchanged, and an answer
    that key signs is `dist:target-mismatch`, as the threshold is 1."""
    enforcement_point = _agent(tmp_path, install_threshold=1, operators=["O1", "O2"])
    trust, sequence = enforcement_point.pep.trust.to_bytes(), enforcement_point.pep.floor
    sealed, body = enforcement_point.install_trust(1, KEYS, threshold=1, operators=["O1"], signers=["N1"])
    records = [_read(enforcement_point, one) for one in enforcement_point.pep.provision_install([(sealed, body)])]
    assert records[-1].event == "install-applied" and _dist.key_id("O2") in enforcement_point.pep.installed.record.retired
    assert enforcement_point.pep.trust.to_bytes() == trust and enforcement_point.pep.floor == sequence
    assert _read(enforcement_point, enforcement_point.pep.stage(*_dist.answer(enforcement_point, "ab" * 32, signer="O2"))).cause == "dist:target-mismatch"


def test_case_236_an_anchor_keeps_the_instance_key_out_of_every_role(tmp_path):
    """case_236: P2, K4. An anchor whose operator key is the PEP's instance key, one whose install key is also an
    operator key, and one whose install key is the instance key are each refused at provisioning and the PEP is
    unchanged."""
    from prismpath.distribution.pep import PepRefused
    enforcement_point = _agent(tmp_path)
    before = (enforcement_point.pep.trust.to_bytes(), enforcement_point.pep.installed.record)
    template = _agent(tmp_path, "template")
    for changes in (dict(operators=["I"]), dict(keys=["N1", "N2"], operators=["N2"]), dict(keys=["I", "N2"])):
        with pytest.raises((Refused, PepRefused)):
            enforcement_point.pep.provision(template.anchor(**changes))
    assert (enforcement_point.pep.trust.to_bytes(), enforcement_point.pep.installed.record) == before


def test_case_235_an_anchor_without_an_install_part_leaves_the_install_record(tmp_path):
    """case_235: P4, P2, K4. An anchor whose `keys` holds an entry in the role `install` is `dist:bad-format`. A PEP
    that holds an install record is provisioned with a `/1` anchor and with a `/2` anchor with no `install` member,
    its install record, sets and sequences unchanged each time, and refuses a `/1` anchor whose authority key is a
    held install key and one whose authority key is an operator key it retired."""
    from prismpath.distribution import trust as trust_module
    from prismpath.distribution.pep import PepRefused
    enforcement_point = _agent(tmp_path, operators=["O1", "O2"])
    doc = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-trust/1",
                              "keys": {_dist.key_id("A"): {"public": _dist.public("A").hex(), "role": "install"}},
                              "stream": STREAM, "target": "agent", "threshold": 1})
    with pytest.raises(Refused) as refused:
        trust_module.read_anchor(doc)
    assert refused.value.cause == "dist:bad-format"
    _floor(enforcement_point)
    sealed, body = enforcement_point.install_trust(1, KEYS, threshold=2, operators=["O1"], signers=["N1", "N2"])
    enforcement_point.pep.stage(sealed, body)
    held = enforcement_point.pep.installed.record
    for anchor in (trust_module.anchor_bytes([_dist.public("A")], target="agent", stream=STREAM),
                   trust_module.anchor_bytes([_dist.public("A")], target="agent", stream=STREAM,
                                             controller=_dist.public("C"))):
        enforcement_point.pep.confirm(enforcement_point.pep.provision(anchor))
        record = enforcement_point.pep.installed.record
        assert (record.sets, record.seqs, record.keys, record.trust_seq) == (held.sets, held.seqs, held.keys,
                                                                             held.trust_seq)
    for authority in ("N1", "O2"):
        with pytest.raises((Refused, PepRefused)):
            enforcement_point.pep.provision(trust_module.anchor_bytes([_dist.public(authority)], target="agent", stream=STREAM))


# ------------------------------------------------------------------ IS14, IS15: the install change statement

NARROWER = table("cmd == 3 and p >= 3 and p <= 5")      # allows less than GOOD_TABLE, by W8


def _change(enforcement_point, pairs, *, signers=None):
    """The install change statement the install keys sign for the set whose first statement is in `pairs`."""
    names = signers if signers is not None else enforcement_point.install_keys[:enforcement_point.install_threshold]
    return install.seal_change(pairs[0][0], [GEN.test_key(name) for name in names])


def _change_doc(enforcement_point, kind, carried, seq, source, *, replaces=None, widens=False, policy=None, signers=None,
                not_before=NOT_BEFORE, targets=None):
    """An install change statement sealed by hand, so a test can make one the tool never writes."""
    body = canon.canon2_bytes({"basis": kinds.CHANGE_BASIS, canon.ENCODING_KEY: canon.CANON2,
                               "format": kinds.INSTALL_CHANGE_FORMAT, "from": source, "set": kind})
    envelope = env.build(install.CHANGE, body, stream=enforcement_point.stream, seq=seq, targets=list(targets or [enforcement_point.kind]),
                         not_before=not_before, expires=0, policy_sha256=policy or H(carried),
                         release=env.install_release_id([("policy.ppt", H(carried))]),
                         replaces=source if replaces is None else replaces, widens=widens)
    names = signers if signers is not None else enforcement_point.install_keys[:enforcement_point.install_threshold]
    return env.seal(envelope, [GEN.test_key(name) for name in names]), body


@pytest.mark.parametrize("cls", [MeshFloor, HostFloor])
def test_case_296_an_install_change_statement_out_of_its_form_is_refused(tmp_path, cls):
    """case_296: IS14, IS2, V5, IS4. A `host` and a `mesh` PEP holding an action floor refuse an install change
    statement that says it widens, replaces nothing, names another hash than its replaces, carries a ceiling or the
    empty set with `dist:bad-format`, one signed by authority keys with `dist:unknown-key`, and a second one for a set
    that has one staged with `dist:incomplete`. An `agent` PEP and a PEP whose install threshold is 1 take none in a
    message. Nothing is staged."""
    enforcement_point = _table_enforcement_point(cls, tmp_path, "p")
    enforcement_point.send(_table_floor(enforcement_point))
    held = H(GOOD_TABLE)
    wrong = [_change_doc(enforcement_point, FLOOR, NARROWER, 2, held, widens=True),
             _change_doc(enforcement_point, FLOOR, NARROWER, 2, held, replaces=""),
             _change_doc(enforcement_point, FLOOR, NARROWER, 2, held, replaces=H(image(9))),
             _change_doc(enforcement_point, CEILING, NARROWER, 2, held),
             _change_doc(enforcement_point, FLOOR, NARROWER, 2, held, policy=env.ZERO_HASH)]
    assert [enforcement_point.send([one])[-1].cause for one in wrong] == ["dist:bad-format"] * 5
    assert enforcement_point.send([_change_doc(enforcement_point, FLOOR, NARROWER, 2, held, signers=["A"])])[-1].cause == "dist:unknown-key"
    assert enforcement_point.pep.installed.staged == {}
    staged = enforcement_point.send([_change_doc(enforcement_point, FLOOR, NARROWER, 2, held)])[-1]
    assert (staged.event, staged.install.subject) == ("staged", FLOOR)
    again = enforcement_point.send([_change_doc(enforcement_point, FLOOR, NARROWER, 2, held, not_before=NOT_BEFORE + 1)])[-1]
    assert (again.cause, again.install.subject) == ("dist:incomplete", FLOOR)
    agent = _agent(tmp_path, "agent")
    agent.send(_set(agent, FLOOR, NARROW))
    assert agent.send([_change_doc(agent, FLOOR, NARROWER, 2, H(NARROW))])[-1].cause == "dist:target-mismatch"
    one = _table_enforcement_point(cls, tmp_path, "one", install_threshold=1)
    one.pep.provision_install(_table_floor(one))
    assert one.send([_change_doc(one, FLOOR, NARROWER, 2, held)])[-1].cause == "dist:target-mismatch"


@pytest.mark.parametrize("cls", [MeshFloor, HostFloor])
def test_case_297_a_narrower_floor_or_fallback_carried_by_a_change_statement_is_applied(tmp_path, cls):
    """case_297: IS15, IS12. With a change statement from the held set's policy hash, a floor table and a fallback
    table that allow less with `widens` false are applied with event `install-applied` and no cause, with the
    statement named in the audit event, and a narrower floor with no change statement is `dist:widening-unsigned`
    with the floor before it still held. The PEP holds a ceiling that lists every table first."""
    enforcement_point = _table_enforcement_point(cls, tmp_path, "p")
    assert enforcement_point.send(_listed(enforcement_point, 1, GOOD_TABLE, NARROWER, table("cmd == 3 and p >= 4 and p <= 5"), image(9),
                              image(10)))[-1].event == "install-applied"
    enforcement_point.send(_table_floor(enforcement_point))
    enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.ppt": image(9)}, 1, widens=True))
    narrow = _table_floor(enforcement_point, NARROWER, 2, widens=False, replaces=H(GOOD_TABLE))
    records = enforcement_point.send([_change(enforcement_point, narrow)] + narrow)
    assert [(one.event, one.cause) for one in records] == [("staged", None), ("install-applied", None)]
    assert enforcement_point.pep.installed.held(FLOOR).policy_sha256 == H(NARROWER)
    fallback = enforcement_point.install_set(FALLBACK, {"policy.ppt": image(10)}, 2, widens=False, replaces=H(image(9)))
    records = enforcement_point.send([_change(enforcement_point, fallback)] + fallback)
    assert [(one.event, one.cause) for one in records] == [("staged", None), ("install-applied", None)]
    applied = [event for event in enforcement_point.pep.audit.events if event["action"] == "install-applied"][-1]
    assert applied["data"]["change"] == env.envelope_id(env.unseal(_change(enforcement_point, fallback)[0])[0])
    alone = _table_floor(enforcement_point, table("cmd == 3 and p >= 4 and p <= 5"), 3, widens=False, replaces=H(NARROWER))
    assert enforcement_point.send(alone)[-1].cause == "dist:widening-unsigned"
    assert enforcement_point.pep.installed.held(FLOOR).policy_sha256 == H(NARROWER)


@pytest.mark.parametrize("cls", [MeshFloor, HostFloor])
def test_case_298_a_change_statement_stands_only_for_a_set_it_can_carry(tmp_path, cls):
    """case_298: IS15, AF8, V10. A change statement on a PEP with no floor, and one from another hash, are
    `dist:widening-unsigned` with nothing staged. Beside a change statement a floor with a looser rate is
    `dist:widening-unsigned`, and a set that says it widens is `dist:incomplete`."""
    enforcement_point = _table_enforcement_point(cls, tmp_path, "p")
    held = H(GOOD_TABLE)
    assert enforcement_point.send([_change_doc(enforcement_point, FLOOR, NARROWER, 2, held)])[-1].cause == "dist:widening-unsigned"
    enforcement_point.send(_table_floor(enforcement_point, rate={"allows": 3, "window": 60}))
    other = H(image(9))
    assert enforcement_point.send([_change_doc(enforcement_point, FLOOR, NARROWER, 2, other)])[-1].cause == "dist:widening-unsigned"
    assert enforcement_point.pep.installed.staged == {}
    looser = _table_floor(enforcement_point, NARROWER, 2, widens=False, replaces=held, rate={"allows": 5, "window": 60})
    assert [one.cause for one in enforcement_point.send([_change(enforcement_point, looser)] + looser)] == [None, "dist:widening-unsigned"]
    carried = _table_floor(enforcement_point, NARROWER, 3, widens=False, replaces=held, rate={"allows": 3, "window": 60})
    widens = _table_floor(enforcement_point, NARROWER, 3, widens=True, replaces=held, rate={"allows": 3, "window": 60})
    assert [one.cause for one in enforcement_point.send([_change(enforcement_point, carried)] + widens)] == [None, "dist:incomplete"]


def test_a_floor_read_with_another_command_register_is_not_carried(tmp_path):
    """IS15, AF9: beside a change statement, a floor whose `command` is not the held floor's is larger, as the PEP
    compares it itself, so with `widens` false it is `dist:widening-unsigned`."""
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "p")
    assert enforcement_point.send(_table_floor(enforcement_point))[-1].event == "install-widened"
    held, narrow = H(GOOD_TABLE), NARROWER
    new = enforcement_point.install_set(FLOOR, {"policy.ppt": narrow}, 2, widens=False, replaces=held,
                            metas={"policy.ppt": {**GEN.image_meta(narrow), "command": 3}}, layout=LAYOUT, check=False)
    envelopes = {"policy.ppt": env.read(env.unseal(new[0][0])[0])}
    body = install.change_body(FLOOR, held)
    assert install.widens_ok("mesh", FLOOR, enforcement_point.pep.installed.held(FLOOR), {"policy.ppt": narrow}, widens=False,
                             replaces=held, envelopes=envelopes, change=body) == (install.UNSIGNED, True)
    same = enforcement_point.install_set(FLOOR, {"policy.ppt": narrow}, 2, widens=False, replaces=held,
                             metas={"policy.ppt": {**GEN.image_meta(narrow), "command": 0}}, layout=LAYOUT, check=False)
    envelopes = {"policy.ppt": env.read(env.unseal(same[0][0])[0])}
    assert install.widens_ok("mesh", FLOOR, enforcement_point.pep.installed.held(FLOOR), {"policy.ppt": narrow}, widens=False,
                             replaces=held, envelopes=envelopes, change=body) == (None, False)


@pytest.mark.parametrize("cls", [MeshFloor, HostFloor])
def test_case_299_a_staged_change_statement_survives_a_restart(tmp_path, cls):
    """case_299: IS15, IS4. A change statement staged survives a restart, and the narrower floor it carries is then
    applied with event `install-applied`."""
    enforcement_point = _table_enforcement_point(cls, tmp_path, "p")
    enforcement_point.send(_table_floor(enforcement_point))
    narrow = _table_floor(enforcement_point, NARROWER, 2, widens=False, replaces=H(GOOD_TABLE))
    enforcement_point.send([_change(enforcement_point, narrow)])
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.staged[FLOOR].change is not None
    applied = enforcement_point.send(narrow)[-1]
    assert (applied.event, applied.cause) == ("install-applied", None)


def test_a_clock_set_back_keeps_the_rate_window_and_its_count(tmp_path):
    """AF8, OP4, T1: a time before the start of a window, a clock set back, keeps the window and its count, so the
    override and the operator `allow` it spent are not granted again, and the next window allows again."""
    book = floor.Book((str(tmp_path / "a" / "rates.json"), str(tmp_path / "b" / "rates.json")))
    rate = {"allows": 1, "window": 60}
    assert book.spend("r", rate, NOW) == (NOW, 1) and book.spend_answer(rate, NOW) == (NOW, 1)
    assert book.spend("r", rate, NOW - 100) is None and book.spend_answer(rate, NOW - 100) is None
    assert book.spend("r", rate, NOW + 60) == (NOW + 60, 1) and book.spend_answer(rate, NOW + 60) == (NOW + 60, 1)


# ------------------------------------------------------------------ AF5, IS5: the cost of the floor

def _full_table(first: int, narrow: bool = False) -> bytes:
    """A table of exactly 640 bytes, the bound of a `mesh` artifact (E6). A fallback policy is 37 edges on `cmd`. A
    narrow table, which an action floor must be (AF9), has 8 rules and is filled out to the bound with 99 nodes no
    edge reaches."""
    if not narrow:
        body = table(*(f"cmd == {first + index}" for index in range(36)), "cmd == 90 and p > 2")
    else:
        rules = [f"cmd == {first + index} and p >= 2 and p <= 5" for index in range(8)]
        body = table(nodes=lambda img: [("p", [(1, cond, img.compile_condition("when " + cond)) for cond in rules])]
                     + [("t", [])] * 100)
    assert len(body) == 640
    return body


def test_case_191_a_decision_asks_two_sets_and_a_full_install_part_fits_the_store(tmp_path, monkeypatch):
    """case_191: AF5, IS5. A `mesh` PEP with an action floor and a fallback policy of 640 bytes each, a ceiling that
    lists 64 hashes and no release decides a request the floor is silent on: the floor and the fallback policy are
    asked and nothing else, every sealed envelope is at most 2,440 bytes and held in both copies, the two copies of
    the install record are the same bytes and a restart reads all three sets from them, and an action floor of 641
    bytes is `dist:too-large` from its signed `body_size` with no body given, the held floor unchanged."""
    from pathlib import Path
    from prismpath.distribution import pep as pep_module
    full_floor, full_fallback = _full_table(1, narrow=True), _full_table(100)
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "mesh")
    ceiling = install.ceiling_body([full_floor, full_fallback] + [b"filler %d" % index for index in range(62)])
    assert len(kinds.read_ceiling_list(ceiling)["bodies"]) == 64
    sent = [enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: ceiling}, 1, widens=False), _table_floor(enforcement_point, full_floor),
            enforcement_point.install_set(FALLBACK, {"policy.ppt": full_fallback}, 1, widens=True)]
    assert [enforcement_point.send(pairs)[-1].event for pairs in sent] == ["install-applied", "install-widened", "install-widened"]
    assert enforcement_point.pep.state() == "no-policy" and enforcement_point.pep.fallback_decides()
    asked, ask = [], pep_module.floors.ask
    monkeypatch.setattr(pep_module.floors, "ask", lambda kind, bodies, request, **args: asked.append(dict(bodies))
                        or ask(kind, bodies, request, **args))
    decided = enforcement_point.pep.decide(lambda: "fallback", request={"regs": regs(cmd=100)})
    monkeypatch.undo()
    assert (decided["basis"], decided["policy_sha256"]) == ("fallback", H(full_fallback))
    assert asked == [{"policy.ppt": full_floor}, {"policy.ppt": full_fallback}]
    installed = enforcement_point.pep.installed
    for [(sealed, _body)] in sent:
        assert len(sealed) <= 2440
        for directory in (installed.dir, installed.copy):
            assert (Path(directory) / "blobs" / H(sealed)).read_bytes() == sealed
    first, second = (Path(path).read_bytes() for path in installed._paths())
    assert first == second
    reopened = enforcement_point.open().installed
    assert [reopened.held(kind).policy_sha256 for kind in (FLOOR, FALLBACK, CEILING)] \
        == [H(full_floor), H(full_fallback), H(ceiling)]
    held = installed.record.sets[FLOOR].policy_sha256
    [(sealed, _body)] = _table_floor(enforcement_point, full_floor + b"\0", 2, replaces=held, widens=False)
    refused = enforcement_point.send([(sealed, b"")])[-1]
    assert refused.cause == "dist:too-large" and installed.record.sets[FLOOR].policy_sha256 == held


# ------------------------------------------------------------------ IS3: no release until both bounds are held

MISSING = ("dist:bounds-missing",) * 3


def _listed(enforcement_point, seq, *tables, **args):
    """A ceiling of `enforcement_point` that lists `tables` at `seq` (CL1)."""
    args.setdefault("widens", False)
    return enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body(tables)}, seq, **args)


def _offered(enforcement_point, body, seq=1):
    """The causes a release of `body` at `seq` meets at staging, at commit and at a rollback."""
    return (_read(enforcement_point, enforcement_point.stage(body, seq)).cause, _read(enforcement_point, enforcement_point.pep.commit(STREAM, seq, H(body))).cause,
            _read(enforcement_point, enforcement_point.pep.rollback()).cause)


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_344_a_pep_with_a_layout_takes_no_release_until_it_holds_a_floor_and_a_ceiling(make, tmp_path):
    """case_344: IS3, AF9. A `host` and a `mesh` PEP built with a layout that labels a command field are offered a
    release while they hold nothing, then only a ceiling, and another only an action floor, and each time staging,
    commit and the rollback are `dist:bounds-missing`. Holding both, the release stages."""
    body = image(5)
    enforcement_point = _table_enforcement_point(make, tmp_path, "both")
    assert _offered(enforcement_point, body) == MISSING
    assert enforcement_point.send(_listed(enforcement_point, 1, body, GOOD_TABLE))[-1].event == "install-applied"
    assert _offered(enforcement_point, body) == MISSING
    floored = _table_enforcement_point(make, tmp_path, "floor")
    assert floored.send(_table_floor(floored))[-1].event == "install-widened"
    assert _offered(floored, body) == MISSING
    assert enforcement_point.send(_table_floor(enforcement_point))[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(body, 1)).event == "staged"
    assert _read(enforcement_point, enforcement_point.pep.commit(STREAM, 1, H(body))).event == "committed"


@pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])
def test_case_344_a_pep_whose_layout_labels_no_command_needs_only_a_ceiling(make, tmp_path):
    """case_344: IS3, AF9. A `host` and a `mesh` PEP built with no layout that labels a command field cannot hold an
    action floor, so a release is `dist:bounds-missing` only until they hold a ceiling, and then stages."""
    body = image(5)
    enforcement_point = make(tmp_path / "pep", install_keys=KEYS, install_threshold=2)
    assert not install.takes_floor(enforcement_point.kind, getattr(enforcement_point.pep.adapter, "floor_layout", None))
    assert _offered(enforcement_point, body) == MISSING
    assert enforcement_point.send(_listed(enforcement_point, 1, body))[-1].event == "install-applied"
    assert _read(enforcement_point, enforcement_point.stage(body, 1)).event == "staged"


def _bounded(make, tmp_path, name="pep", *tables):
    """A PEP of `make` with a layout that holds a ceiling listing `tables` and GOOD_TABLE, and GOOD_TABLE as its
    action floor."""
    enforcement_point = _table_enforcement_point(make, tmp_path, name)
    assert enforcement_point.send(_listed(enforcement_point, 1, *tables, GOOD_TABLE))[-1].event == "install-applied"
    assert enforcement_point.send(_table_floor(enforcement_point))[-1].event == "install-widened"
    return enforcement_point


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_344_the_empty_floor_and_the_empty_ceiling_are_bad_format_with_both_still_held(make, tmp_path):
    """case_344: IS1, IS6. A PEP holding both bounds is sent the empty set of each, sealed by hand at a new `seq`:
    `dist:bad-format` twice, and both are still held at their `seq`."""
    enforcement_point = _bounded(make, tmp_path, "pep", image(5))
    held = {kind: enforcement_point.pep.installed.held(kind).set_id for kind in (FLOOR, CEILING)}
    for kind, widens in ((FLOOR, False), (CEILING, True)):
        refused = enforcement_point.send(_dist.empty_set(enforcement_point, kind, 2, widens=widens))[-1]
        assert (refused.event, refused.cause) == ("refused", "dist:bad-format"), kind
    assert {kind: enforcement_point.pep.installed.held(kind).set_id for kind in (FLOOR, CEILING)} == held
    assert enforcement_point.pep.installed.record.seqs[FLOOR] == enforcement_point.pep.installed.record.seqs[CEILING] == 1


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_344_a_lost_floor_freezes_the_pep_until_a_floor_comes_at_a_new_seq(make, tmp_path):
    """case_344: IS10, SI7. A PEP holding both bounds and an active release starts with no copy of its action floor.
    It reports event `refused` with `dist:install-lost` and the floor's subject, at the start and in a beat, and its
    release keeps deciding. A release offer, a rollback and a fallback policy are `dist:install-lost`. A ceiling and an
    action floor at a new `seq` are applied, and the release then stages."""
    first, second = image(5), image(6)
    enforcement_point = _bounded(make, tmp_path, "pep", first, second)
    enforcement_point.commit(first)
    held = enforcement_point.pep.installed.held(FLOOR)
    blobs = {name for _envelope, sealed, body in held.statements.values() for name in (sealed, body)}
    for copy in ("install", "install-copy"):
        for name in blobs:
            path = enforcement_point.state_dir / "dist" / copy / "blobs" / name
            if path.exists():
                path.write_bytes(b"gone")
    enforcement_point.pep = enforcement_point.open()
    started = [_read(enforcement_point, one) for one in enforcement_point.pep.drain()]
    assert ("refused", "dist:install-lost", FLOOR) in [(one.event, one.cause, one.install.subject) for one in started]
    assert enforcement_point.pep.installed.floor_lost and enforcement_point.pep.floor_set() is None
    assert enforcement_point.pep.install_status()["frozen"] and FLOOR in enforcement_point.pep.install_status()["lost"]
    beat = _read(enforcement_point, enforcement_point.pep.record("beat"))
    assert (beat.cause, beat.install.subject) == ("dist:install-lost", FLOOR)
    assert enforcement_point.pep.decide(lambda: "release")["basis"] == "release" and enforcement_point.pep.active.seq == 1
    assert _read(enforcement_point, enforcement_point.stage(second, 2)).cause == "dist:install-lost"
    assert _read(enforcement_point, enforcement_point.pep.rollback()).cause == "dist:install-lost"
    fallback = enforcement_point.install_set(FALLBACK, {"policy.ppt": second}, 1, widens=True)
    assert enforcement_point.send(fallback)[-1].cause == "dist:install-lost"
    ceiling = enforcement_point.pep.installed.ceiling
    assert enforcement_point.send(_listed(enforcement_point, 2, first, second, GOOD_TABLE, replaces=ceiling.policy_sha256))[-1].event \
        == "install-applied"
    assert enforcement_point.pep.installed.floor_lost                          # the ceiling alone does not end the freeze
    assert enforcement_point.send(_table_floor(enforcement_point, seq=2))[-1].event == "install-widened"
    assert not enforcement_point.pep.installed.floor_lost and not enforcement_point.pep.install_status()["frozen"]
    assert _read(enforcement_point, enforcement_point.stage(second, 2)).event == "staged"


# ------------------------------------------------------------------ IS3: no fallback policy and no floor answer unbounded

@pytest.mark.parametrize("make", [HostFloor, MeshFloor, _dist.HostPep, _dist.MeshPep],
                         ids=["host", "mesh", "host-no-layout", "mesh-no-layout"])
def test_case_346_a_pep_that_holds_no_ceiling_refuses_a_fallback_set(make, tmp_path):
    """case_352: IS3. A PEP that holds no ceiling, built with a layout that labels a command field or with none, is sent
    a fallback policy: `dist:bounds-missing` with the fallback's subject, nothing held, and with no release it keeps
    plain refusal. Holding a ceiling, the same set is applied and decides."""
    body = image(5)
    enforcement_point = _table_enforcement_point(make, tmp_path, "pep")
    fallback = enforcement_point.install_set(FALLBACK, {"policy.ppt": body}, 1, widens=True)
    refused = enforcement_point.send(fallback)[-1]
    assert (refused.event, refused.cause, refused.install.subject) == ("refused", "dist:bounds-missing", FALLBACK)
    assert enforcement_point.pep.installed.fallback is None and not enforcement_point.pep.fallback_decides()
    decided = enforcement_point.pep.decide(lambda: "fallback")
    assert (decided["decision"], decided["cause"]) == (None, "dist:policy-lapsed") and "basis" not in decided
    assert enforcement_point.send(_listed(enforcement_point, 1, body, GOOD_TABLE))[-1].event == "install-applied"
    assert enforcement_point.send(fallback)[-1].event == "install-widened"
    assert enforcement_point.pep.fallback_decides() and enforcement_point.pep.decide(lambda: "fallback")["basis"] == "fallback"


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_346_an_action_floor_alone_allows_nothing_and_a_held_fallback_does_not_decide(make, tmp_path, monkeypatch):
    """case_352: IS3, AF1, FB1. A PEP that holds an action floor and no ceiling is asked for a request the floor allows:
    plain refusal with no basis. A fallback policy held with no ceiling, as a PEP of an earlier version may hold one,
    does not decide. Once a ceiling is applied the floor allows the request and the fallback policy decides."""
    body = image(5)
    enforcement_point = _table_enforcement_point(make, tmp_path, "pep")
    assert enforcement_point.send(_table_floor(enforcement_point))[-1].event == "install-widened"
    asked = {"regs": regs(cmd=3, p=3)}
    decided = enforcement_point.pep.decide(lambda: "release", request=asked)
    assert (decided["decision"], decided["cause"]) == (None, "dist:policy-lapsed") and "basis" not in decided
    monkeypatch.setattr(enforcement_point.pep.staging, "ceiling_bound", lambda: True)           # a fallback held from before the rule
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.ppt": body}, 1, widens=True))[-1].event \
        == "install-widened"
    monkeypatch.delattr(enforcement_point.pep.staging, "ceiling_bound")
    assert enforcement_point.pep.installed.fallback is not None and not enforcement_point.pep.fallback_decides()
    decided = enforcement_point.pep.decide(lambda: "fallback", request={"regs": regs(cmd=4, p=3)})
    assert (decided["decision"], decided["cause"]) == (None, "dist:policy-lapsed") and "basis" not in decided
    assert enforcement_point.send(_listed(enforcement_point, 1, body, GOOD_TABLE))[-1].event == "install-applied"
    assert enforcement_point.pep.decide(lambda: "release", request=asked)["basis"] == "floor"
    assert enforcement_point.pep.decide(lambda: "fallback", request={"regs": regs(cmd=4, p=3)})["basis"] == "fallback"


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_346_a_runtime_is_never_given_a_fallback_policy_with_no_ceiling(make, tmp_path, monkeypatch):
    """case_352: IS3, FB1, the runtime. A PEP that holds a fallback policy and no ceiling, as a PEP of an earlier
    version may hold one, starts again: its runtime is withdrawn to nothing, as the C core's is, and is never given the
    fallback set to run."""
    body = image(5)
    enforcement_point = _table_enforcement_point(make, tmp_path, "pep")
    with monkeypatch.context() as patched:                       # a fallback held from before the rule
        patched.setattr(type(enforcement_point.pep.staging), "ceiling_bound", lambda self: True)
        assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.ppt": body}, 1, widens=True))[-1].event \
            == "install-widened"
    calls = []
    real = enforcement_point.adapter

    def adapter():
        one = real()
        for name in ("activate", "deactivate", "withdraw_to"):
            def wrapped(*args, _name=name, _real=getattr(one, name)):
                calls.append((_name, getattr(args[0], "policy_sha256", None) if args else None))
                return _real(*args)
            setattr(one, name, wrapped)
        return one
    monkeypatch.setattr(enforcement_point, "adapter", adapter)
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.fallback is not None and not enforcement_point.pep.fallback_decides()
    assert calls and all(name == "deactivate" for name, _what in calls), calls
    assert H(body) not in [what for _name, what in calls]


# ------------------------------------------------------------------ IS16: the bound pair

PAIR_FLOOR = table("cmd == 3 and p >= 3 and p <= 4")


def _pair(enforcement_point, floor_body=PAIR_FLOOR, listed=(PAIR_FLOOR,), seq=2, ceiling_widens=True):
    """IS16: (ceiling, floor) of a bound pair at `seq` for a table PEP, the ceiling listing `listed` and the floor
    `floor_body`, each naming the other by its `seq` and release id. The ceiling says it widens when
    `ceiling_widens`."""
    ceiling_body = install.ceiling_body(listed)
    ceiling_release = env.install_release_id([(kinds.POLICY_LIST, H(ceiling_body))])
    floor_release = env.install_release_id([("policy.ppt", H(floor_body))])
    held = enforcement_point.pep.installed.held(FLOOR)
    ceiling = enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: ceiling_body}, seq, widens=ceiling_widens,
                                metas={kinds.POLICY_LIST: {"pair_seq": seq, "pair_release": floor_release}})
    floor_meta = {**GEN.image_meta(floor_body), "command": 0, "pair_seq": seq, "pair_release": ceiling_release}
    floor_set = enforcement_point.install_set(FLOOR, {"policy.ppt": floor_body}, seq, metas={"policy.ppt": floor_meta},
                                  layout=LAYOUT, check=False, widens=True,
                                  replaces=held.policy_sha256 if held is not None else "")
    return ceiling, floor_set


def _bounds_held(pep) -> tuple:
    return tuple(pep.installed.held(kind).set_id if pep.installed.held(kind) is not None else None
                 for kind in (FLOOR, CEILING))


@pytest.mark.parametrize("first", [CEILING, FLOOR])
@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_345_a_bound_pair_moves_the_floor_and_the_ceiling_together(make, first, tmp_path):
    """case_345: IS16, IS4, CL3. A PEP holding GOOD_TABLE as its action floor, a ceiling that lists it and the release,
    and the release active, is sent a bound pair, a floor of another table and a ceiling that lists only that table.
    The first set is `staged`, then both are applied, the ceiling's `install-widened` first and then the floor's, and
    the active release lapses with `dist:above-ceiling`. Sent alone to a PEP holding the same, the ceiling and the
    floor are each `dist:above-ceiling`, and a set that names a pair is staged and never applied."""
    release = image(5)
    enforcement_point = _bounded(make, tmp_path, "pep", release)
    enforcement_point.commit(release)
    enforcement_point.pep.drain()
    ceiling, floor_set = _pair(enforcement_point)
    for pairs in ((ceiling, floor_set) if first == CEILING else (floor_set, ceiling)):
        enforcement_point.send(pairs)
    events = [(one.event, one.cause, one.install.subject) for one in (_read(enforcement_point, raw) for raw in enforcement_point.pep.drain())]
    assert events[0] == ("staged", None, first)
    assert [one for one in events if one[0] != "staged"] == [
        ("install-widened", "dist:install-widened", CEILING), ("install-widened", "dist:install-widened", FLOOR),
        ("lapsed", "dist:above-ceiling", "none")]
    assert enforcement_point.pep.active is None
    assert enforcement_point.pep.installed.held(FLOOR).policy_sha256 == H(PAIR_FLOOR)
    assert enforcement_point.pep.installed.held(CEILING).policy_sha256 == H(install.ceiling_body([PAIR_FLOOR]))
    alone = _bounded(make, tmp_path, "alone", release)
    held = _bounds_held(alone.pep)
    plain_ceiling = _listed(alone, 2, PAIR_FLOOR, widens=True)
    plain_floor = _table_floor(alone, PAIR_FLOOR, 2, replaces=alone.pep.installed.held(FLOOR).policy_sha256)
    assert [alone.send(one)[-1].cause for one in (plain_ceiling, plain_floor)] == ["dist:above-ceiling"] * 2
    ceiling, floor_set = _pair(alone)
    assert alone.send(ceiling)[-1].event == "staged"
    assert _bounds_held(alone.pep) == held and _bounds_held(alone.open()) == held


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_345_a_pair_whose_ceiling_does_not_list_its_floor_is_refused_whole(make, tmp_path):
    """case_345: IS16, CL3. A bound pair whose ceiling does not list its own floor is `refused` with
    `dist:above-ceiling` for both sets, and nothing is applied or left staged."""
    release = image(5)
    enforcement_point = _bounded(make, tmp_path, "pep", release)
    held = _bounds_held(enforcement_point.pep)
    ceiling, floor_set = _pair(enforcement_point, listed=(release,))
    enforcement_point.send(ceiling)
    enforcement_point.pep.drain()
    enforcement_point.send(floor_set)
    events = [(one.event, one.cause, one.install.subject) for one in (_read(enforcement_point, raw) for raw in enforcement_point.pep.drain())]
    assert [one for one in events if one[0] == "refused"] == [("refused", "dist:above-ceiling", CEILING),
                                                             ("refused", "dist:above-ceiling", FLOOR)]
    assert _bounds_held(enforcement_point.pep) == held and not enforcement_point.pep.installed.staged


class _Cut(Exception):
    """A power loss at one write of the install part."""


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_345_a_cut_at_any_write_of_a_pair_leaves_both_old_sets_or_both_new_ones(make, tmp_path, monkeypatch):
    """case_345: IS16, SI4. The apply of a bound pair is cut by a power loss after every count of writes of the install
    part in turn. At the next start the PEP holds both old sets or both new ones, never one of each, and once a cut
    comes after the last write it holds both new ones."""
    release = image(5)
    count, outcomes = 0, set()
    while True:
        enforcement_point = _bounded(make, tmp_path, f"cut{count}", release)
        old = _bounds_held(enforcement_point.pep)
        ceiling, floor_set = _pair(enforcement_point)
        enforcement_point.send(ceiling)
        real, done = install._write, []

        def write(path, data, real=real, done=done, limit=count):
            if len(done) >= limit:
                raise _Cut(path)
            done.append(path)
            return real(path, data)
        cut = False
        with monkeypatch.context() as patched:
            patched.setattr(install, "_write", write)
            try:
                enforcement_point.send(floor_set)
            except _Cut:
                cut = True
        after = _bounds_held(enforcement_point.open())
        new = tuple(env.set_id(env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in pairs)
                    for pairs in (floor_set, ceiling))
        assert after in (old, new), (count, after)
        outcomes.add("old" if after == old else "new")
        if not cut:
            assert after != old
            break
        count += 1
    assert outcomes == {"old", "new"} and count > 2


def test_case_345_an_agent_pep_moves_to_another_field_set_with_a_bound_pair(tmp_path):
    """case_345: IS16, CL1, CL3, CL4. An `agent` PEP holding bounds over one field set and an active release over it is
    sent a bound pair over another field set, which neither set could reach alone. Both are applied, the release
    lapses with `dist:above-ceiling`, and a release over the new field set then stages."""
    new_fields = FIELDS[:-1]                              # the field set without zone_name
    enforcement_point = _agent(tmp_path)
    assert _ceiled(enforcement_point).event == "install-applied" and _floor(enforcement_point).event == "install-widened"
    enforcement_point.commit(RELEASE)
    assert enforcement_point.pep.active is not None
    enforcement_point.pep.drain()
    wide = core('-> allow: when tool != "unknown" or tool == "unknown"', fields=new_fields)
    narrow = core(LIST, fields=new_fields)
    ceiling_bodies = {"policy.core": wide, "egress.hosts": canon.canon2_bytes(_dist.BOUND_HOSTS)}
    floor_bodies = {"policy.core": narrow, "egress.hosts": HOSTS}

    def release_of(bodies):
        return env.install_release_id([(name, H(body)) for name, body in bodies.items()])
    plain = enforcement_point.install_set(CEILING, ceiling_bodies, 2, widens=True)
    assert enforcement_point.send(plain)[-1].cause == "dist:above-ceiling"          # the held floor is over the other fields
    plain = enforcement_point.install_set(FLOOR, floor_bodies, 2, widens=True,
                              replaces=enforcement_point.pep.installed.held(FLOOR).policy_sha256)
    assert enforcement_point.send(plain)[-1].cause in ("dist:above-ceiling", "policy:out-of-domain")
    enforcement_point.pep.drain()
    # the pair at seq 3, above the floor statement of seq 2 still staged, which a pair at seq 2 would contradict (V10)
    pair_ceiling = {name: {"pair_seq": 3, "pair_release": release_of(floor_bodies)} for name in ceiling_bodies}
    pair_floor = {name: {"pair_seq": 3, "pair_release": release_of(ceiling_bodies)} for name in floor_bodies}
    enforcement_point.send(enforcement_point.install_set(CEILING, ceiling_bodies, 3, widens=True, metas=pair_ceiling))
    enforcement_point.send(enforcement_point.install_set(FLOOR, floor_bodies, 3, widens=True, metas=pair_floor,
                                 replaces=enforcement_point.pep.installed.held(FLOOR).policy_sha256))
    events = [(one.event, one.cause, one.install.subject) for one in (_read(enforcement_point, raw) for raw in enforcement_point.pep.drain())]
    assert [one for one in events if one[0].startswith("install-")] == [
        ("install-widened", "dist:install-widened", CEILING), ("install-widened", "dist:install-widened", FLOOR)]
    assert ("lapsed", "dist:above-ceiling") in [one[:2] for one in events] and enforcement_point.pep.active is None
    moved = core('-> refuse agent:unclassifiable: when tool == "unknown" or path_scope == "unknown"',
                 '-> allow: when tool == "read_file" and path_scope == "workspace"', fields=new_fields)
    assert _read(enforcement_point, enforcement_point.stage(moved, 3)).event == "staged"


def test_case_345_the_sealing_tool_and_the_controller_hold_a_pair_s_floor_to_its_own_ceiling(tmp_path, capsys):
    """case_345: IS16, CL3. `prismpath dist install --pair-seq --pair-set` seals a bound pair whose statements name each
    other, holds the floor to the pair's ceiling and not to the held one, and refuses a pair whose ceiling does not
    list its floor. The controller holds the pair's floor to the pair's ceiling, refuses it with `dist:incomplete`
    before that ceiling is stored, and stores both. A `mesh` PEP holding GOOD_TABLE and its ceiling applies the pair."""
    from cryptography.hazmat.primitives import serialization as ser
    from prismpath import cli
    from prismpath.distribution.controller import Controller
    from prismpath.kernel import canon2
    enforcement_point = _bounded(MeshFloor, tmp_path, "pep", image(5))
    for name in KEYS[:2]:
        (tmp_path / f"{name}.pem").write_bytes(GEN.test_key(name).private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    (tmp_path / "floor.ppt").write_bytes(PAIR_FLOOR)
    (tmp_path / "layout.json").write_bytes(LAYOUT)
    (tmp_path / "qualification.json").write_text(__import__("json").dumps(GEN.QUALIFICATION))
    common = ["--stream", STREAM, "--target", "mesh", "--seq", "2", "--not-before", str(NOT_BEFORE), "--widens",
              "--key", str(tmp_path / "N1.pem"), "--key", str(tmp_path / "N2.pem")]

    def run(*argv):
        args = cli.build_parser().parse_args(["dist", *argv])
        return args.func(args)
    assert run("install", "--kind", "ceiling", "--list", str(tmp_path / "floor.ppt"), "--pair-seq", "2",
               "--pair-set", f"policy.ppt={tmp_path / 'floor.ppt'}", "--yes", *common,
               "--out", str(tmp_path / "ceiling")) == 0
    floor_args = ["--kind", "floor", "--set", f"policy.ppt={tmp_path / 'floor.ppt'}", "--layout",
                  str(tmp_path / "layout.json"), "--command", "0", "--purpose", "safe", "--qualification",
                  str(tmp_path / "qualification.json"), "--pair-seq", "2", *common]
    (tmp_path / "other.list").write_bytes(install.ceiling_body([image(5)]))
    assert run("install", *floor_args, "--pair-set", f"policy.list={tmp_path / 'other.list'}",
               "--out", str(tmp_path / "outside")) == 1
    assert "dist:above-ceiling" in capsys.readouterr().err
    assert run("install", *floor_args, "--pair-set", f"policy.list={tmp_path / 'ceiling' / 'policy.list.body'}",
               "--out", str(tmp_path / "floor")) == 0
    ceiling, floor_set = (_dist_pairs(tmp_path / name) for name in ("ceiling", "floor"))
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=lambda: NOW)
    controller.add_anchor(enforcement_point.anchor(), layout=LAYOUT)
    for pairs in (_listed(enforcement_point, 1, image(5), GOOD_TABLE), _table_floor(enforcement_point)):
        for sealed, body in pairs:
            controller.put(sealed, body)
    with pytest.raises(Refused, match="dist:incomplete"):
        controller.put(*floor_set[0])
    for sealed, body in ceiling + floor_set:
        controller.put(sealed, body)
    for pairs in (ceiling, floor_set):
        enforcement_point.send(pairs)
    assert enforcement_point.pep.installed.held(FLOOR).policy_sha256 == H(PAIR_FLOOR)
    assert enforcement_point.pep.installed.held(CEILING).policy_sha256 == H(install.ceiling_body([PAIR_FLOOR]))


def _dist_pairs(directory):
    return [((directory / name).read_bytes(), (directory / (name[:-len(".sealed")] + ".body")).read_bytes())
            for name in sorted(path.name for path in directory.iterdir() if path.name.endswith(".sealed"))]


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_345_a_pep_at_install_threshold_one_takes_a_pair_by_provisioning(make, tmp_path):
    """case_345: IS16, IS13, P4. A PEP at install threshold 1 takes install sets by provisioning only. A bound pair
    brought by an install provisioning is applied as one unit, the pair's ceiling brought alone is not applied, and a
    pair brought beside an anchor passes the provisioning's check and is applied."""
    enforcement_point = _table_enforcement_point(make, tmp_path, "pep", install_threshold=1)
    enforcement_point.pep.provision_install(_listed(enforcement_point, 1, image(5), GOOD_TABLE) + _table_floor(enforcement_point))
    held = _bounds_held(enforcement_point.pep)
    assert None not in held
    ceiling, floor_set = _pair(enforcement_point)
    enforcement_point.pep.provision_install(ceiling)
    assert _bounds_held(enforcement_point.pep) == held
    enforcement_point.pep.provision_install(floor_set)
    assert enforcement_point.pep.installed.held(FLOOR).policy_sha256 == H(PAIR_FLOOR)
    again = _table_enforcement_point(make, tmp_path, "again", install_threshold=1)
    again.pep.provision_install(_listed(again, 1, image(5), GOOD_TABLE) + _table_floor(again))
    ceiling, floor_set = _pair(again)
    again.pep.confirm(again.pep.provision(again.anchor(), floor_set + ceiling))
    assert again.pep.installed.held(CEILING).policy_sha256 == H(install.ceiling_body([PAIR_FLOOR]))
    assert again.pep.installed.held(FLOOR).policy_sha256 == H(PAIR_FLOOR)


@pytest.mark.parametrize("signed", [True, False], ids=["signed", "unsigned"])
@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_case_345_a_pair_whole_while_the_ceiling_is_lost_restores_it(make, signed, tmp_path):
    """case_345: IS16, IS10. A PEP holding both bounds stages the floor of a bound pair, then starts with no copy of its
    ceiling. The pair's ceiling is then sent. Signed as a widening, with the floor inside it, the pair is applied, the
    ceiling's `install-widened` first and then the floor's, and the lost ceiling is restored. Not signed as a widening,
    both members are refused with `dist:widening-unsigned`, nothing of the pair is held, and the ceiling stays lost."""
    release = image(5)
    enforcement_point = _bounded(make, tmp_path, "pep", release)
    old = _bounds_held(enforcement_point.pep)
    ceiling, floor_set = _pair(enforcement_point, ceiling_widens=signed)
    assert enforcement_point.send(floor_set)[-1].event == "staged"
    held = enforcement_point.pep.installed.held(CEILING)
    blobs = {name for _envelope, sealed, body in held.statements.values() for name in (sealed, body)}
    for copy in ("install", "install-copy"):
        for name in blobs:
            path = enforcement_point.state_dir / "dist" / copy / "blobs" / name
            if path.exists():
                path.write_bytes(b"gone")
    enforcement_point.pep = enforcement_point.open()
    enforcement_point.pep.drain()
    assert enforcement_point.pep.installed.ceiling_lost
    enforcement_point.send(ceiling)
    made = [(one.event, one.cause, one.install.subject) for one in (_read(enforcement_point, raw) for raw in enforcement_point.pep.drain())
            if one.event in ("refused", "install-widened", "install-applied")]
    if signed:
        assert made[:2] == [("install-widened", "dist:install-widened", CEILING),
                            ("install-widened", "dist:install-widened", FLOOR)], made
        assert not enforcement_point.pep.installed.ceiling_lost and enforcement_point.pep.installed.staged == {}
        assert enforcement_point.pep.installed.held(CEILING).policy_sha256 == H(install.ceiling_body([PAIR_FLOOR]))
        assert enforcement_point.pep.installed.held(FLOOR).policy_sha256 == H(PAIR_FLOOR)
        again = enforcement_point.open()
        assert not again.installed.ceiling_lost
        assert _bounds_held(again) == _bounds_held(enforcement_point.pep)
    else:
        unsigned = install.UNSIGNED
        assert ("refused", unsigned, CEILING) in made and ("refused", unsigned, FLOOR) in made, made
        assert enforcement_point.pep.installed.ceiling_lost and enforcement_point.pep.installed.staged == {}
        assert _bounds_held(enforcement_point.pep) == (old[0], None)


# ------------------------------------------------------------------ floor voice and ceiling ledger

INDEP_TABLE = table("cmd == 3 and p >= 2 and p <= 5 and w == 1")


@pytest.mark.parametrize("make", [HostFloor, MeshFloor], ids=["host", "mesh"])
def test_floor_unable_stale_and_absent_independent_field(make, tmp_path):
    """A matched action floor rule whose independent register is stale or absent leaves the release to decide,
    records cause dist:floor-unable on the decision, increments the unable count, and emits event 15."""
    enforcement_point = _table_enforcement_point(make, tmp_path, "pep")
    enforcement_point.send(_listed(enforcement_point, 1, image(5), INDEP_TABLE))
    enforcement_point.send(_table_floor(enforcement_point, INDEP_TABLE))
    enforcement_point.commit(image(5), 1)
    enforcement_point.pep.drain()
    stale_request = {"regs": regs(3, 4, 1), "ages": {2: 31}}
    stale_decision = enforcement_point.pep.decide(lambda: "release", request=stale_request)
    assert stale_decision["basis"] == "release"
    assert stale_decision["floor_unable"]["cause"] == floor.UNABLE
    assert stale_decision["floor_unable"]["code"] == 171
    assert stale_decision["floor_unable"]["rule"] == "policy.ppt:0"
    assert stale_decision["floor_unable"]["reason"] == floor.UNABLE_INDEPENDENT_STALE
    assert stale_decision["floor_unable"]["purpose"] == "safe"
    records = [_read(enforcement_point, raw) for raw in enforcement_point.pep.drain()]
    assert any(record.event == "floor-unable" and record.cause == floor.UNABLE and record.install.unable == 1
               for record in records)
    enforcement_point.clock.now += 60
    absent_request = {"regs": regs(3, 4, 1), "ages": {}}
    absent_decision = enforcement_point.pep.decide(lambda: "release", request=absent_request)
    assert absent_decision["basis"] == "release"
    assert absent_decision["floor_unable"]["reason"] == floor.UNABLE_INDEPENDENT_STALE
    assert enforcement_point.pep.installed.record.unable == 2
    records = [_read(enforcement_point, raw) for raw in enforcement_point.pep.drain()]
    assert any(record.event == "floor-unable" and record.install.unable == 2 for record in records)


def test_floor_unable_event_throttled_once_per_heartbeat_interval(tmp_path):
    """Ten unable requests for one rule in one heartbeat interval emit one floor-unable event while counting all ten,
    and the next interval emits a second event."""
    enforcement_point = _table_enforcement_point(HostFloor, tmp_path, "pep")
    enforcement_point.send(_listed(enforcement_point, 1, image(5), INDEP_TABLE))
    enforcement_point.send(_table_floor(enforcement_point, INDEP_TABLE))
    enforcement_point.commit(image(5), 1)
    enforcement_point.pep.drain()
    stale_request = {"regs": regs(3, 4, 1), "ages": {2: 31}}
    for _ in range(10):
        decision = enforcement_point.pep.decide(lambda: "release", request=stale_request)
        assert decision["floor_unable"]["cause"] == floor.UNABLE
    records = [_read(enforcement_point, raw) for raw in enforcement_point.pep.drain()]
    unable_events = [record for record in records if record.event == "floor-unable"]
    assert len(unable_events) == 1
    assert enforcement_point.pep.installed.record.unable == 10
    heartbeat = _read(enforcement_point, enforcement_point.pep.record("beat"))
    assert heartbeat.install.unable == 10
    enforcement_point.clock.now += enforcement_point.pep.heartbeat_interval
    enforcement_point.pep.decide(lambda: "release", request=stale_request)
    next_events = [record for record in (_read(enforcement_point, raw) for raw in enforcement_point.pep.drain())
                   if record.event == "floor-unable"]
    assert len(next_events) == 1 and next_events[0].install.unable == 11


def test_floor_unable_rate_spent_without_escalation(tmp_path):
    """On a target without escalation, a matched floor rule whose override rate is spent records dist:floor-unable
    with reason rate_spent, lets the release decide, and increments the unable count."""
    enforcement_point = _table_enforcement_point(MeshFloor, tmp_path, "pep")
    enforcement_point.send(_listed(enforcement_point, 1, image(5), GOOD_TABLE))
    enforcement_point.send(_table_floor(enforcement_point, rate={"allows": 1, "window": 600}))
    enforcement_point.commit(image(5), 1)
    enforcement_point.pep.drain()
    fresh_request = {"regs": regs(3, 4, 1), "ages": {2: 5}}
    first = enforcement_point.pep.decide(lambda: "release", request=fresh_request)
    assert first["basis"] == "floor" and first["decision"] == "allow"
    second = enforcement_point.pep.decide(lambda: "release", request=fresh_request)
    assert second["basis"] == "release"
    assert second["floor_unable"]["cause"] == floor.UNABLE
    assert second["floor_unable"]["reason"] == floor.UNABLE_RATE_SPENT
    assert second["floor_unable"]["rule"] == "policy.ppt:0"
    records = [_read(enforcement_point, raw) for raw in enforcement_point.pep.drain()]
    assert any(record.event == "floor-unable" and record.install.unable == 1 for record in records)


def test_floor_unable_save_failed_stays_fail_closed(tmp_path, monkeypatch):
    """When saving the floor rate book fails, the floor does not fail open: without a release the call is refused,
    with a release the release decides, and dist:floor-unable with reason save_failed is recorded."""
    enforcement_point = _table_enforcement_point(HostFloor, tmp_path, "pep")
    enforcement_point.send(_listed(enforcement_point, 1, image(5), GOOD_TABLE))
    enforcement_point.send(_table_floor(enforcement_point, rate={"allows": 2, "window": 600}))
    enforcement_point.pep.drain()

    def broken_save(self):
        raise OSError("disk full")

    monkeypatch.setattr(floor.Book, "save", broken_save)
    decision = enforcement_point.pep.decide(lambda: "release", request={"regs": regs(3, 4, 1), "ages": {2: 5}})
    assert decision["decision"] is None and decision["cause"] == "dist:policy-lapsed"
    assert decision["floor_unable"]["cause"] == floor.UNABLE
    assert decision["floor_unable"]["reason"] == floor.UNABLE_SAVE_FAILED
    records = [_read(enforcement_point, raw) for raw in enforcement_point.pep.drain()]
    assert any(record.event == "floor-unable" and record.install.unable == 1 for record in records)


def test_floor_unable_zone_unknown_runtime_mismatch_and_escalation_timeout(tmp_path):
    """Unknown zone_reach, a runtime holding a different floor while reconciling, and an escalation left unanswered
    past 600 seconds each record dist:floor-unable and raise the unable count."""
    enforcement_point = _agent(tmp_path, "agent")
    ceiling_policy = core(LIST, '-> allow: when tool == "read_file" and path_scope == "workspace"')
    enforcement_point.send(_set(enforcement_point, CEILING, ceiling_policy))
    enforcement_point.send(_set(enforcement_point, FLOOR, NARROW))
    enforcement_point.pep.drain()
    unknown_zone_request = {"reading": {**ASK["reading"], "zone_reach": "unknown"}}
    zone_decision = enforcement_point.pep.decide(lambda: "release", request=unknown_zone_request)
    assert zone_decision["decision"] is None and zone_decision["cause"] == "dist:policy-lapsed"
    assert zone_decision["floor_unable"]["reason"] == floor.UNABLE_ZONE_UNKNOWN
    assert enforcement_point.pep.installed.record.unable == 1

    # Simulate an unanswered escalation expiring after 600 seconds.
    escalating = core('-> escalate agent:change-asked: when tool == "list_dir" and path_scope == "workspace"')
    escalate_enforcement_point = _agent(tmp_path, "escalate")
    escalate_enforcement_point.send(_set(escalate_enforcement_point, CEILING, ceiling_policy))
    escalate_enforcement_point.send(_set(escalate_enforcement_point, FLOOR, escalating, answer_rate={"allows": 2, "window": 600}))
    escalate_enforcement_point.pep.drain()
    asked = escalate_enforcement_point.pep.decide(lambda: "release", request=ASK)
    assert asked["decision"] == "escalate"
    escalate_enforcement_point.clock.now += floor.ANSWER_LIFE + 1
    escalate_enforcement_point.pep.tick()
    records = [_read(escalate_enforcement_point, raw) for raw in escalate_enforcement_point.pep.drain()]
    assert any(record.event == "floor-unable" and record.install.unable == 1 for record in records)

    # Simulate runtime floor mismatch while reconciling on a host PEP.
    host = _bounded(HostFloor, tmp_path, "mismatch", image(5))
    host.pep.reconciling = {"owed": "install-widened", "cause": None, "running": None, "running_fell": None,
                            "withdrawn": False, "running_floor": "11" * 32}
    host.pep.drain()
    mismatch_decision = host.pep.decide(lambda: "release", request={"regs": regs(3, 4, 1), "ages": {2: 5}})
    assert mismatch_decision["decision"] is None and mismatch_decision["cause"] == "dist:reconciling"
    assert mismatch_decision["floor_unable"]["reason"] == floor.UNABLE_RUNTIME_MISMATCH
    assert host.pep.installed.record.unable == 1


def test_floor_rule_purpose_enforced_by_sealer_and_controller_and_carried_on_receipt(tmp_path):
    """The sealing tool and controller refuse an action floor lacking a signed purpose for any rule with
    dist:floor-broad, and floor receipts carry the matched rule purpose."""
    from prismpath.distribution.controller import Controller
    from prismpath.kernel import canon2
    enforcement_point = _bounded(HostFloor, tmp_path, "pep", image(5))
    keys = [GEN.test_key(name) for name in KEYS[:2]]
    with pytest.raises(Refused) as sealed_err:
        install.seal_set(FLOOR, {"policy.ppt": GOOD_TABLE}, stream=STREAM, seq=2, target="host", signers=keys,
                         widens=True, not_before=NOT_BEFORE, layout=LAYOUT,
                         metas={"policy.ppt": {**GEN.image_meta(GOOD_TABLE), "command": 0}},
                         purpose={})
    assert sealed_err.value.cause == floor.BROAD

    # Build a raw floor envelope without purpose in meta and confirm the controller refuses it.
    unpurposed = enforcement_point.install_set(FLOOR, {"policy.ppt": GOOD_TABLE}, 2, widens=True,
                                   metas={"policy.ppt": {**GEN.image_meta(GOOD_TABLE), "command": 0}},
                                   layout=LAYOUT, check=False, purpose=None)
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=enforcement_point.clock)
    controller.add_anchor(enforcement_point.anchor(), qualification=GEN.QUALIFICATION, layout=LAYOUT)
    for sealed, body in _listed(enforcement_point, 1, image(5), GOOD_TABLE):
        controller.put(sealed, body)
    with pytest.raises(Refused) as ctrl_err:
        controller.put(*unpurposed[0])
    assert ctrl_err.value.cause == floor.BROAD

    # When a floor answers, its receipt carries the rule purpose.
    enforcement_point.commit(image(5), 1)
    answered = enforcement_point.pep.decide(lambda: "release", request={"regs": regs(3, 4, 1), "ages": {2: 5}})
    assert answered["basis"] == "floor" and answered["purpose"] == "safe"
    receipt_doc = canon2.loads(answered["receipt"])
    assert receipt_doc["purpose"] == "safe"


def test_ceiling_triggered_ledger_records_witness_without_state_record_leak(tmp_path):
    """A ceiling refusal and a ceiling lapse each write a ceiling-triggered audit event with the stopped target,
    ceiling set id, and witness, while state records report dist:above-ceiling with no witness."""
    from prismpath.ledgers.audit_log import AuditLog
    enforcement_point = _agent(tmp_path, "agent")
    ceiling_policy = core(LIST)
    enforcement_point.send(_set(enforcement_point, CEILING, ceiling_policy))
    enforcement_point.send(_set(enforcement_point, FLOOR, NARROW))
    enforcement_point.pep.drain()
    wider_release = core(LIST, '-> allow: when tool == "read_file" and path_scope == "workspace"')
    refused_raw = enforcement_point.stage(wider_release, 1, widens=True)
    refused_record = _read(enforcement_point, refused_raw)
    assert refused_record.event == "refused" and refused_record.cause == "dist:above-ceiling"
    assert b"read_file" not in refused_raw
    events = [event for event in AuditLog(str(enforcement_point.state_dir / "dist" / "audit.log")).events
              if event["action"] == "ceiling-triggered"]
    assert len(events) == 1
    trigger_data = events[0]["data"]
    assert trigger_data["ceiling_set_id"] == enforcement_point.pep.installed.ceiling.set_id
    assert trigger_data["stopped"]["seq"] == 1
    assert trigger_data["witness"]["reading"]["tool"] == "read_file"

    # Now commit a release under the ceiling and tighten the ceiling so the active release lapses.
    both_policy = core(LIST, '-> allow: when tool == "read_file" and path_scope == "workspace"')
    assert enforcement_point.send(_set(enforcement_point, CEILING, both_policy, seq=2, widens=True,
                           replaces=enforcement_point.pep.installed.ceiling.policy_sha256))[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.commit(both_policy, 2)).event == "committed"
    assert enforcement_point.pep.active is not None
    enforcement_point.pep.drain()
    enforcement_point.send(_set(enforcement_point, CEILING, ceiling_policy, seq=3, widens=False,
                    replaces=enforcement_point.pep.installed.ceiling.policy_sha256))
    lapsed = [_read(enforcement_point, raw) for raw in enforcement_point.pep.drain()]
    assert any(record.event == "lapsed" and record.cause == "dist:above-ceiling" for record in lapsed)
    events = [event for event in AuditLog(str(enforcement_point.state_dir / "dist" / "audit.log")).events
              if event["action"] == "ceiling-triggered"]
    assert len(events) >= 2 and events[-1]["data"]["trigger"] == "lapse" and events[-1]["data"]["witness"] is not None


def test_a_floor_answer_names_its_rule_by_the_image_even_when_the_reading_lacks_a_later_field():
    """A reading from a client that predates `zone_hold` and `zone_contract` reads them at their restrictive values, and
    the answer still names the rule by its image, `policy.core:N`. A loop over the absent fields once reused the image's
    name and labelled the rule `zone_hold:N`, so the floor's receipt and its unable notice named a rule that is not."""
    fields = (*FIELDS, "zone_contract", "zone_hold")
    image = core(LIST, fields=fields)
    assert "zone_hold" not in ASK["reading"] and "zone_contract" not in ASK["reading"]
    answer = floor.ask("agent", {"policy.core": image}, ASK, floor=True)
    assert answer.outcome == "allow"
    assert answer.rule == "policy.core:0"
