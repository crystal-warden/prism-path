# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The install statements, the fallback policy and the ceiling of policy distribution (spec-policy-distribution.md,
section 21.1, 21.3 and 21.4) in the Python machine, on `host`, `mesh` and `agent`. The `cfs` halves are in
integrations/cfs/tests/test_cfs_dist.py. Each test names the conformance case of section 20 it covers."""
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import frames, install, kinds, state_record  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.distribution.pep import PepRefused, read_committed_release  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import EXPIRES, GEN, NOT_BEFORE, NOW, STREAM, image, public, seal  # noqa: E402

H = canon.sha256_hex
KEYS = ["N1", "N2", "N3"]
FALLBACK, CEILING, TRUST, FLOOR = "install.fallback", "install.ceiling", "install.trust", "install.floor"


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


def _host(tmp_path, name="host", **settings):
    settings.setdefault("install_keys", KEYS)
    settings.setdefault("install_threshold", 2)
    return _dist.HostPep(tmp_path / name, **settings)


def _mesh(tmp_path, name="mesh", **settings):
    settings.setdefault("install_keys", KEYS)
    settings.setdefault("install_threshold", 2)
    return _dist.MeshPep(tmp_path / name, **settings)


def _fallback(enforcement_point, body, seq=1, **args):
    """The fallback set of `body` on a table kind, said to widen unless the caller says otherwise."""
    args.setdefault("widens", True)
    return enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: body}, seq, **args)


def _held(enforcement_point, kind):
    return enforcement_point.pep.installed.held(kind)


def _bounds(enforcement_point):
    """IS3: the state records of the bounds `enforcement_point` is sent before any release, its `bound_sets` by message."""
    return enforcement_point.send(enforcement_point.bound_sets())


def _agent_ceiling(enforcement_point, seq=1):
    """IS3: send an `agent` point a ceiling over SMALL that allows any reading and the hosts of its bounds, which every
    set its tests send is inside, since a fallback policy is refused until the PEP holds a ceiling."""
    return enforcement_point.send(enforcement_point.install_set(CEILING, _dist.agent_bounds(SMALL)[0], seq))[-1]


def _raw_statement(enforcement_point, changes, *, body=b"", signers=("N1", "N2")):
    """An install statement written as raw canon/2 bytes, so a member the writer refuses can be sent."""
    doc = {"artifact": FALLBACK, "body_sha256": H(body), "body_size": len(body), "encoding": "canon/2", "expires": 0,
           "format": env.FORMAT, "meta": {"as": "policy.ppt", **GEN.image_meta(image(9))}, "not_before": NOT_BEFORE,
           "policy_sha256": H(body), "release": env.install_release_id([("policy.ppt", H(body))]), "replaces": "",
           "seq": 1, "stream": STREAM, "targets": [enforcement_point.kind], "widens": True}
    doc.update(changes)
    raw = canon.canon2_bytes(doc)
    return env.seal_entries(raw, sorted((_dist.key_id(name), GEN.test_key(name).sign(env.signed_message(raw)))
                                        for name in signers))


# ------------------------------------------------------------------ IS1, IS2, IS5: what an install statement is

def test_case_162_an_install_statement_is_checked_as_its_rules_say(tmp_path):
    """case_162: IS1, IS2, IS5. Signed only by an authority key, with `expires` set, naming two kinds, for another
    stream, with a body one byte short, a body that fails its artifact's check, no `as`, and `not_before` 301 seconds
    ahead of a PEP with a clock, each is refused with its cause and the PEP holds what it held. The PEP holds a ceiling
    first."""
    enforcement_point = _host(tmp_path)
    assert _bounds(enforcement_point)[-1].event == "install-applied"
    body = image(9)
    before = enforcement_point.pep.installed.record

    def answer(sealed, data=body):
        record = _read(enforcement_point, enforcement_point.pep.stage(sealed, data))
        assert enforcement_point.pep.installed.record == before and not enforcement_point.pep.installed.staged
        return record.cause

    good = _fallback(enforcement_point, body)[0][0]
    by_authority = enforcement_point.install_set(FALLBACK, {"policy.ppt": body}, signers=["A"], widens=True)[0][0]
    assert answer(by_authority) == "dist:unknown-key"
    assert answer(_raw_statement(enforcement_point, {"expires": NOT_BEFORE + 30 * 86400}, body=body)) == "dist:bad-format"
    assert answer(_raw_statement(enforcement_point, {"targets": ["host", "mesh"]}, body=body)) == "dist:bad-format"
    other = enforcement_point.install_set(FALLBACK, {"policy.ppt": body}, widens=True)
    other_stream = install.seal_set(FALLBACK, {"policy.ppt": body}, stream="other", seq=1, target="host",
                                    signers=[GEN.test_key("N1"), GEN.test_key("N2")], widens=True,
                                    metas={"policy.ppt": GEN.image_meta(body)}, not_before=NOT_BEFORE)
    assert answer(other_stream[0][0]) == "dist:target-mismatch"
    assert answer(other[0][0], body[:-1]) == "dist:body-mismatch"
    broken = b"PPT1" + b"\x00" * 40
    failing = enforcement_point.install_set(FALLBACK, {"policy.ppt": broken}, metas={"policy.ppt": GEN.image_meta(body)},
                                widens=True)
    from prismpath.hotswap import policy_pack
    expected = install.kinds.causes.reason_name(policy_pack.validate_image(broken)[1][0])
    assert answer(failing[0][0], broken) == expected
    no_as = _raw_statement(enforcement_point, {"meta": GEN.image_meta(body)}, body=body)
    assert answer(no_as) == "dist:bad-format"
    early = enforcement_point.install_set(FALLBACK, {"policy.ppt": body}, widens=True, not_before=NOW + 301)
    assert answer(early[0][0]) == "dist:not-yet-valid"
    assert _read(enforcement_point, enforcement_point.pep.stage(good, body)).event == "install-widened"


def test_case_163_the_install_role_and_the_authority_role_are_strictly_apart(tmp_path):
    """case_163: IS2, K4, O4. An anchor that holds one key in both roles and one whose install key is the PEP's
    instance key are refused at provisioning. A release, a widening statement, a revocation and a rotation signed
    only by install keys are `dist:unknown-key`, and a rotation that adds an install key or a retired install key is
    `dist:rotation-invalid`."""
    fresh = _host(tmp_path, "fresh", install_keys=[], bounds=False)
    with pytest.raises((Refused, PepRefused)):
        fresh.pep.provision(_host(tmp_path, "template").anchor(keys=["A", "N2"]))
    with pytest.raises(PepRefused):
        fresh.pep.provision(_host(tmp_path, "template2").anchor(keys=["I"], threshold=1))
    enforcement_point = _host(tmp_path)
    body = image(9)
    release = seal("policy.ppt", body, signer="N1", targets=("host",), widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(release, body)).cause == "dist:unknown-key"
    statement = _dist.widening()
    widening = seal("trust.widening", statement, signer="N1", targets=("host",),
                    release=env.release_id([("policy.ppt", H(body))]), policy_sha256=H(body), widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(widening, statement)).cause == "dist:unknown-key"
    assert _read(enforcement_point, enforcement_point.revoke(1, signer="N1")).cause == "dist:unknown-key"
    assert _read(enforcement_point, enforcement_point.rotate(1, "B", signers=("N1", "B"))).cause == "dist:unknown-key"
    assert _read(enforcement_point, enforcement_point.rotate(1, "N3")).cause == "dist:rotation-invalid"
    sealed, trust_body = enforcement_point.install_trust(1, ["N1", "N2"], threshold=2)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, trust_body)).event == "install-applied"
    assert _dist.key_id("N3") in enforcement_point.pep.installed.record.retired
    assert _read(enforcement_point, enforcement_point.rotate(1, "N3")).cause == "dist:rotation-invalid"
    assert enforcement_point.pep.trust.trust_seq == 0


def test_case_165_an_install_statement_counts_against_the_install_threshold(tmp_path):
    """case_165: IS2. With three install keys and an install threshold of 2, one good signature is
    `dist:unknown-key`, two are applied, and one good one beside one by a retired install key is
    `sig:revoked-key`. The PEP holds a ceiling first."""
    enforcement_point = _host(tmp_path)
    assert _bounds(enforcement_point)[-1].event == "install-applied"
    assert enforcement_point.send(_fallback(enforcement_point, image(9), signers=["N1"]))[-1].cause == "dist:unknown-key"
    assert enforcement_point.send(_fallback(enforcement_point, image(9), signers=["N1", "N2"]))[-1].event == "install-widened"
    sealed, body = enforcement_point.install_trust(1, ["N1", "N2", "N4"], threshold=2, signers=["N1", "N2", "N4"])
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).cause == "dist:install-widened"
    retired = _fallback(enforcement_point, image(8), 2, signers=["N1", "N3"])
    assert _read(enforcement_point, enforcement_point.pep.stage(*retired[0])).cause == "sig:revoked-key"
    assert _held(enforcement_point, FALLBACK).seq == 1


# ------------------------------------------------------------------ IS4, IS6: staging and applying a set

def _agent(tmp_path, name="agent", **settings):
    settings.setdefault("install_keys", KEYS)
    settings.setdefault("install_threshold", 2)
    return _dist.AgentPep(tmp_path / name, **settings)


def _policy(*rules):
    from prismpath.kernel.policy_source import compile_source
    return compile_source("---\nname: small\nstart: core_decision\nfield.tool: category\nfield.path_scope: category\n"
                          "---\n## core_decision\n"
                          '-> refuse agent:unclassifiable: when tool == "unknown" or path_scope == "unknown"\n'
                          '-> allow: when tool == "read_file" and path_scope == "workspace"\n'
                          + "".join(rule + "\n" for rule in rules))


NARROW = _policy()
SMALL = ("tool", "path_scope")                     # the fields of every agent policy here, and of its bounds (9.4)
# IS3: an action floor that allows a read in the workspace, inside every ceiling an agent point here holds
FLOOR_READ = _dist.agent_core('-> allow: when tool == "read_file" and path_scope == "workspace"', fields=SMALL)
WIDER = _policy('-> allow: when tool == "write_file" and path_scope == "workspace"')
WIDEST = _policy('-> allow: when tool == "write_file" and path_scope == "workspace"',
                 '-> allow: when tool == "list_dir" and path_scope == "workspace"')
HOSTS = canon.canon2_bytes(["api.example.com"])
MORE_HOSTS = canon.canon2_bytes(["api.example.com", "docs.example.com"])


def _zones(*names):
    return canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT,
                               "protected": sorted(names)})


def _agent_set(enforcement_point, kind, core, seq, hosts=HOSTS, zones=None, **args):
    bodies = {"policy.core": core, "egress.hosts": hosts}
    if zones is not None:
        bodies["agent.zones"] = zones
    args.setdefault("widens", kind == FALLBACK)
    return enforcement_point.install_set(kind, bodies, seq, **args)


def test_case_168_a_set_is_staged_a_statement_at_a_time_and_applied_whole(tmp_path):
    """case_168: IS4, G1, G2. The fallback policy of an `agent` PEP arrives one statement at a time. The held one
    decides throughout, each statement is staged with event `staged` and survives a restart, and the set is applied
    when its last statement arrives. A set at a higher `seq` replaces the staged one, a lower one is then
    `dist:seq-replay`, and no reader ever sees a mix of two sets. The PEP holds a ceiling first."""
    enforcement_point = _agent(tmp_path)
    assert _agent_ceiling(enforcement_point).event == "install-applied"
    assert enforcement_point.send(_agent_set(enforcement_point, FALLBACK, NARROW, 1))[-1].event == "install-widened"
    held = _held(enforcement_point, FALLBACK)

    def deciding():
        assert enforcement_point.pep.fallback_decides() and enforcement_point.pep.adapter.running.policy_sha256 == _held(enforcement_point, FALLBACK).policy_sha256
        bodies = read_committed_release(str(enforcement_point.state_dir), "agent", NOW).bodies
        assert (bodies["policy.core"], bodies["egress.hosts"]) in ((NARROW, HOSTS), (WIDER, MORE_HOSTS),
                                                                    (WIDEST, MORE_HOSTS))
        return bodies["policy.core"]

    second = _agent_set(enforcement_point, FALLBACK, WIDER, 2, MORE_HOSTS)
    core = [pair for pair in second if pair[1] == WIDER][0]
    staged = enforcement_point.send([core])[-1]
    assert (staged.event, staged.install.subject) == ("staged", "install.fallback") and deciding() == NARROW
    enforcement_point.pep = enforcement_point.open()                                                    # a restart before the last statement
    assert enforcement_point.pep.installed.staged[FALLBACK].seq == 2 and _held(enforcement_point, FALLBACK) == held and deciding() == NARROW
    hosts = [pair for pair in second if pair[1] == MORE_HOSTS][0]
    assert enforcement_point.send([hosts])[-1].event == "install-widened" and deciding() == WIDER
    third, fourth = _agent_set(enforcement_point, FALLBACK, NARROW, 3, MORE_HOSTS, widens=True), \
        _agent_set(enforcement_point, FALLBACK, WIDEST, 4, MORE_HOSTS)
    assert enforcement_point.send([third[1]])[-1].event == "staged" and deciding() == WIDER
    assert enforcement_point.send([fourth[1]])[-1].event == "staged" and enforcement_point.pep.installed.staged[FALLBACK].seq == 4
    assert enforcement_point.send([third[0]])[-1].cause == "dist:seq-replay" and deciding() == WIDER
    assert enforcement_point.send([fourth[0]])[-1].event == "install-widened" and deciding() == WIDEST


def _lock(enforcement_point):
    (enforcement_point.state_dir / "dist" / "floor.json").write_bytes(b"not a floor")
    enforcement_point.pep = enforcement_point.open(provision=False)
    assert enforcement_point.pep.state() == "locked"


def test_a_provisioning_refuses_a_brought_set_its_staging_would_refuse_and_keeps_a_seq_replay_record(tmp_path):
    """P2 step 3, CL3, V10: a statement brought with an anchor is held, before anything changes, to what staging it
    meets in order: the ceiling the provisioning leaves or one brought before it, and the statements of its set staged
    before it. A fallback policy outside the held ceiling, one outside a ceiling brought first, and a second statement
    of one set that disagrees with the first each refuse the provisioning and leave the PEP as it was. A set below the
    held `seq` is `dist:seq-replay` and the provisioning goes on (case 170), and that refusal is reported beside the
    `provisioned` record."""
    enforcement_point = _host(tmp_path)
    enforcement_point.send(enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body([image(5)])}, 1, widens=False))
    record = enforcement_point.pep.installed.record

    def refused(*brought):
        with pytest.raises(PepRefused) as raised:
            enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(), [pair for pairs in brought for pair in pairs]))
        assert enforcement_point.pep.installed.record == record and enforcement_point.pep.installed.fallback is None
        return str(raised.value)
    assert "dist:above-ceiling" in refused(_fallback(enforcement_point, image(9)))
    narrower = enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body([])}, 2, widens=False,
                                 replaces=H(install.ceiling_body([image(5)])))
    assert "dist:above-ceiling" in refused(narrower, _fallback(enforcement_point, image(5)))
    spiral = b"a spiral sidecar"
    first = enforcement_point.install_set(FALLBACK, {"policy.ppt": image(5), "policy.spiral": spiral}, 1, widens=True)
    other = enforcement_point.install_set(FALLBACK, {"policy.ppt": image(5)}, 1, widens=True)
    assert "dist:incomplete" in refused([pair for pair in first if H(pair[1]) == H(spiral)], other)
    enforcement_point.send(_fallback(enforcement_point, image(5), 2))
    enforcement_point.pep.drain()
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(), _fallback(enforcement_point, image(5), 1)))
    sent = [_read(enforcement_point, one) for one in enforcement_point.pep.drain()]
    assert [(one.event, one.cause) for one in sent] == [("refused", "dist:seq-replay"), ("provisioned", None)]
    assert _held(enforcement_point, FALLBACK).seq == 2


def test_an_authority_signed_answer_on_host_is_unknown_key_and_a_trust_body_with_no_key_is_bad_format(tmp_path):
    """K4, V5: the role an answer needs is checked before the kind it is for, so an answer signed only by an authority
    key is `dist:unknown-key` on `host`, and one by an operator key, no key held or one install key below the
    threshold is `dist:target-mismatch`, as in Rust and the C core. IS11: an install trust body with no install key
    and 5 operator keys is `dist:bad-format`, read before the bound of either list."""
    enforcement_point = _host(tmp_path, operators=["O1"])
    for signer, cause in (("A", "dist:unknown-key"), ("O1", "dist:target-mismatch"), ("O9", "dist:target-mismatch"),
                          ("N1", "dist:target-mismatch")):
        assert _read(enforcement_point, enforcement_point.pep.stage(*_dist.answer(enforcement_point, "ab" * 32, signer=signer))).cause == cause, signer

    def body(keys, operators):
        return canon.canon2_bytes({"encoding": "canon/2", "format": kinds.INSTALL_TRUST_FORMAT,
                                   "keys": sorted(public(name).hex() for name in keys),
                                   "operators": sorted(public(name).hex() for name in operators), "threshold": 1})
    five = ["O1", "O2", "O3", "O4", "O5"]
    for keys, operators, cause in (([], five, "dist:bad-format"), (["N1"], five, "dist:too-large"),
                                   (["N1", "N2", "N3", "N4", "N5"], [], "dist:too-large")):
        with pytest.raises(Refused) as raised:
            kinds.read_install_trust(body(keys, operators))
        assert raised.value.cause == cause


def test_case_171_a_locked_pep_still_takes_install_statements(tmp_path):
    """case_171: IS6, FB1. A `locked` PEP with an install threshold of 2 applies a fallback policy at a higher `seq`
    and stays `locked`, deciding under it. The PEP holds a ceiling first."""
    enforcement_point = _host(tmp_path)
    assert _bounds(enforcement_point)[-1].event == "install-applied"
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    _lock(enforcement_point)
    applied = enforcement_point.send(_fallback(enforcement_point, image(8), 2))[-1]
    assert (applied.event, applied.state) == ("install-widened", "locked")
    assert enforcement_point.pep.state() == "locked" and _held(enforcement_point, FALLBACK).seq == 2
    assert enforcement_point.pep.decide(lambda: "runs")["basis"] == "fallback"
    assert enforcement_point.pep.adapter.host.active()["active"] == H(image(8))


# ------------------------------------------------------------------ IS11: the install trust statement

def test_case_175_an_install_trust_statement_is_held_to_its_rules(tmp_path):
    """case_175: IS11, IS7. Two above the install trust sequence, without the signature of the key it adds, with fewer
    signatures than the install threshold, with five keys, with a threshold of 0, adding the PEP's instance key, a
    trusted authority key, a key id on the revocation list or a retired install key, and signed only by authority
    keys: each refused with its cause, and the trust store of section 5 unchanged."""
    enforcement_point = _host(tmp_path, authorities=["A", "B"])
    enforcement_point.revoke(1, keys=[_dist.key_id("R")])
    store = enforcement_point.pep.trust
    sealed, body = enforcement_point.install_trust(1, ["N1", "N2"], threshold=2)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, body)).event == "install-applied"          # N3 retired

    def answer(sealed, body):
        record = _read(enforcement_point, enforcement_point.pep.stage(sealed, body))
        assert enforcement_point.pep.trust.to_bytes() == store.to_bytes()
        return record.cause

    enforcement_point.install_keys = ["N1", "N2"]
    assert answer(*enforcement_point.install_trust(3, ["N1", "N2", "N4"], threshold=2)) == "dist:trust-replay"
    assert answer(*enforcement_point.install_trust(2, ["N1", "N2", "N4"], threshold=2, signers=["N1", "N2"])) \
        == "dist:rotation-invalid"
    assert answer(*enforcement_point.install_trust(2, ["N1", "N2", "N4"], threshold=2, signers=["N1", "N4"])) \
        == "dist:unknown-key"
    five = install.kinds.INSTALL_TRUST_FORMAT
    too_many = canon.canon2_bytes({"encoding": "canon/2", "format": five,
                                   "keys": sorted(public(name).hex() for name in ("N1", "N2", "N4", "N5", "N6")),
                                   "operators": [], "threshold": 2})
    assert answer(_trust_raw(enforcement_point, 2, too_many, ["N1", "N2"]), too_many) == "dist:too-large"
    zero = canon.canon2_bytes({"encoding": "canon/2", "format": five,
                               "keys": sorted(public(name).hex() for name in ("N1", "N2")), "operators": [],
                               "threshold": 0})
    assert answer(_trust_raw(enforcement_point, 2, zero, ["N1", "N2"]), zero) == "dist:bad-format"
    for added in ("I", "A", "R", "N3"):
        assert answer(*enforcement_point.install_trust(2, ["N1", "N2", added], threshold=2)) == "dist:rotation-invalid", added
    assert answer(*enforcement_point.install_trust(2, ["N1", "N2", "N4"], threshold=2, signers=["A", "B"])) == "dist:unknown-key"
    assert enforcement_point.pep.installed.record.trust_seq == 1


def _trust_raw(enforcement_point, seq, body, signers, widens=True):
    """An `install.trust` written as raw canon/2 bytes, for a body the writer refuses."""
    envelope_bytes = canon.canon2_bytes({
            "artifact": TRUST, "body_sha256": H(body), "body_size": len(body), "encoding": "canon/2", "expires": 0,
            "format": env.FORMAT, "meta": {}, "not_before": NOT_BEFORE, "policy_sha256": env.ZERO_HASH,
            "release": env.ZERO_HASH, "replaces": "", "seq": seq, "stream": STREAM, "targets": ["host"],
            "widens": widens})
    return env.seal(envelope_bytes, [GEN.test_key(name) for name in signers])


def test_case_176_a_statement_that_needs_five_signatures_is_made_in_two(tmp_path):
    """case_176: IS11. Four install keys at a threshold of 4 adding a fifth key would need five signatures, which a
    sealed envelope cannot hold, so the sealing tool refuses it. The engineer drops a key with the threshold at 3,
    then adds the new one, and the PEP applies both."""
    enforcement_point = _host(tmp_path, install_keys=["N1", "N2", "N3", "N4"], install_threshold=4)
    record = enforcement_point.pep.installed.record
    body = install.trust_body([public(name) for name in ("N1", "N2", "N3", "N5")], threshold=4)
    with pytest.raises(Refused) as refused:
        install.seal_trust(record, body, stream=STREAM, seq=1, targets=["host"],
                           signers=[GEN.test_key(name) for name in ("N1", "N2", "N3", "N4", "N5")],
                           not_before=NOT_BEFORE)
    assert refused.value.cause == "dist:too-large" and "5 signatures" in str(refused.value)
    first = install.trust_body([public(name) for name in ("N1", "N2", "N3")], threshold=3)
    sealed = install.seal_trust(record, first, stream=STREAM, seq=1, targets=["host"],
                                signers=[GEN.test_key(name) for name in ("N1", "N2", "N3", "N4")], not_before=NOT_BEFORE)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, first)).event == "install-widened"           # a lower threshold
    record = enforcement_point.pep.installed.record
    second = install.trust_body([public(name) for name in ("N1", "N2", "N3", "N5")], threshold=3)
    sealed = install.seal_trust(record, second, stream=STREAM, seq=2, targets=["host"],
                                signers=[GEN.test_key(name) for name in ("N1", "N2", "N3", "N5")], not_before=NOT_BEFORE)
    assert _read(enforcement_point, enforcement_point.pep.stage(sealed, second)).event == "install-widened"
    assert set(enforcement_point.pep.installed.record.keys) == {_dist.key_id(name) for name in ("N1", "N2", "N3", "N5")}


# ------------------------------------------------------------------ FB1 to FB9: the fallback policy

def test_case_196_the_runtime_decides_under_the_fallback_set_and_without_one_refuses(tmp_path, monkeypatch):
    """case_196: FB1, X3. A `host` PEP with a fallback policy lapses and its runtime decides under the fallback
    `policy.ppt`; an `agent` home with one lapses and its hook, its egress proxy and its MCP proxy all read the
    fallback set. The same two with none lapse, the host withdraws its policy and every part of the home refuses."""
    from prismpath.agent import commands, egress_policy, mcp_proxy
    from prismpath.agent.profile import compile_profile
    from prismpath.agent import dist_kind as agent_home
    from prismpath.tests.test_distribution_agent_home import ALLOW_HOSTS, DEFAULT, HomePep
    for with_fallback in (True, False):
        host = _host(tmp_path, f"host{with_fallback}")
        _bounds(host)
        if with_fallback:
            host.send(_fallback(host, image(9)))
        host.commit(image(5))
        assert host.pep.adapter.host.active()["active"] == H(image(5))
        host.clock.now = EXPIRES
        lapsed = _read(host, host.pep.tick())
        if with_fallback:
            assert (lapsed.event, lapsed.fallback) == ("fallback", True)
            assert host.pep.adapter.host.active()["active"] == H(image(9))
        else:
            assert (lapsed.event, lapsed.fallback) == ("lapsed", False)
            assert host.pep.adapter.host.active().get("active") is None
        home = HomePep(tmp_path / f"home{with_fallback}", install_keys=KEYS, install_threshold=2)
        _bounds(home)
        if with_fallback:
            home.send(home.install_set(FALLBACK, {"policy.core": DEFAULT, "egress.hosts": MORE_HOSTS}, 1, widens=True))
        assert home.release(ALLOW_HOSTS, 1)[-1].event == "committed"
        monkeypatch.setattr(agent_home.onion_home, "clock", lambda: EXPIRES)
        home.clock.now = EXPIRES
        home.pep.tick()
        workspace = tmp_path / f"ws{with_fallback}"
        workspace.mkdir()
        (workspace / "f.txt").write_text("x")
        if not with_fallback:
            with pytest.raises(commands.AgentError):
                commands.load_checked(home.state_dir)
            with pytest.raises(commands.AgentError):
                commands.Committed(home.state_dir).current()
            governor = mcp_proxy.Governor(home.state_dir, tmp_path / "runs-none", "s1", workspace, str(workspace))
            assert governor.decide({"name": "read_file", "arguments": {"path": str(workspace / "f.txt")}}).kind == "refuse"
            monkeypatch.undo()
            continue
        policy, store = commands.load_checked(home.state_dir)                  # the hook's policy
        assert policy.image == DEFAULT and commands.hosts_of(home.state_dir) == ("api.example.com", "docs.example.com")
        gate = egress_policy.PolicyGate(policy, store, "egress-s", workspace, compile_profile(policy, "agent"),
                                        commands.hosts_of(home.state_dir), follow=commands.Committed(home.state_dir))
        assert commands.Committed(home.state_dir).current()[0].image == DEFAULT
        governor = mcp_proxy.Governor(home.state_dir, tmp_path / "runs", "s1", workspace, str(workspace))
        assert governor.decide({"name": "read_file", "arguments": {"path": str(workspace / "f.txt")}}).kind == "allow"
        assert gate("docs.example.com:443")[1] != "policy-lapsed"
        monkeypatch.undo()


def test_case_198_a_pep_that_goes_to_its_fallback_policy_sends_its_record_and_nothing_else(tmp_path):
    """case_198: FB4. On a medium where every frame it sends is recorded, a `mesh` PEP that goes to its fallback
    policy sends one state frame, its `fallback` record, and its runtime is handed the fallback table and nothing
    else, so no command leaves it that was not proposed to it."""
    enforcement_point = _mesh(tmp_path)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    enforcement_point.commit(image(5))
    calls = []
    adapter = enforcement_point.pep.adapter
    for name in ("activate", "deactivate", "withdraw_to"):
        original = getattr(adapter, name)
        setattr(adapter, name, (lambda original, name: lambda *args: (calls.append(name), original(*args))[1])(
            original, name))
    enforcement_point.pep.drain()
    enforcement_point.clock.now = EXPIRES
    enforcement_point.pep.tick()
    medium = [frames.encode(frames.State(0, record), limit=1024) for record in enforcement_point.pep.drain()]
    assert len(medium) == 1 and _read(enforcement_point, frames.decode(medium[0], limit=1024).record).event == "fallback"
    assert calls == ["withdraw_to", "activate"] and adapter.table == image(9)


def test_case_199_the_only_way_out_of_the_fallback_policy_is_a_release_that_passes_every_rule(tmp_path):
    """case_199: FB5, FB2. Under its fallback policy a PEP refuses a release with no widening statement and one whose
    statement names the fallback policy's hash, and commits one whose statement's `from` is empty, with bit 4 clear. A
    `locked` PEP under its fallback policy admits no release and decides under it until it is provisioned."""
    enforcement_point = _host(tmp_path)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    assert _read(enforcement_point, enforcement_point.pep.record("beat")).fallback
    body = image(5)
    assert _read(enforcement_point, enforcement_point.pep.stage(enforcement_point.seal(body, 1, widens=True), body)).cause == "dist:widening-unsigned"
    enforcement_point.widen(body, 1, froms=[H(image(9))], widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(enforcement_point.seal(body, 1, widens=True), body)).cause == "dist:widening-unsigned"
    enforcement_point.widen(body, 1, froms=[], widens=True)
    assert _read(enforcement_point, enforcement_point.pep.stage(enforcement_point.seal(body, 1, widens=True), body)).event == "staged"
    committed = _read(enforcement_point, enforcement_point.pep.commit(STREAM, 1, H(body)))
    assert (committed.event, committed.fallback, committed.state) == ("committed", False, "active")
    locked = _host(tmp_path, "locked")
    _bounds(locked)
    locked.send(_fallback(locked, image(9)))
    _lock(locked)
    assert _read(locked, locked.pep.record("beat")).fallback
    assert _read(locked, locked.pep.stage(locked.seal(body, 1, widens=True), body)).cause == "dist:floor-lost"
    assert locked.pep.decide(lambda: "fallback")["basis"] == "fallback"
    locked.pep.confirm(locked.pep.provision(locked.anchor()))
    assert locked.pep.state() == "no-policy" and locked.pep.decide(lambda: "fallback")["basis"] == "fallback"
    assert _read(locked, locked.commit(body)).event == "committed"


def test_case_201_a_cut_off_pep_decides_under_its_release_then_under_its_fallback_policy(tmp_path):
    """case_201: FB7, X2. A cut off PEP decides under its release until it expires and then under its fallback
    policy for a whole year with no message."""
    enforcement_point = _host(tmp_path)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    enforcement_point.commit(image(5))
    enforcement_point.clock.now = EXPIRES - 1
    assert enforcement_point.pep.decide(lambda: "release")["basis"] == "release"
    for now in (EXPIRES, EXPIRES + 86400, EXPIRES + 365 * 86400):
        enforcement_point.clock.now = now
        enforcement_point.pep.tick()
        assert enforcement_point.pep.decide(lambda: "fallback")["basis"] == "fallback"
        assert enforcement_point.pep.adapter.host.active()["active"] == H(image(9))


def test_case_202_a_new_fallback_policy_decides_at_once_or_waits_behind_the_release(tmp_path):
    """case_202: FB8, IS12. A PEP under its fallback policy decides under a narrower one and then a wider one at once,
    with bit 4 still set and the wider one reported `install-widened`; a PEP with an active release holds the wider
    one with the same event while its release keeps deciding. Each PEP holds a ceiling first."""
    enforcement_point = _agent(tmp_path)
    assert _agent_ceiling(enforcement_point).event == "install-applied"
    enforcement_point.send(_agent_set(enforcement_point, FALLBACK, WIDER, 1, MORE_HOSTS))
    narrower = enforcement_point.send(_agent_set(enforcement_point, FALLBACK, NARROW, 2, HOSTS, widens=False))[-1]
    assert (narrower.event, narrower.fallback) == ("install-applied", True)
    assert enforcement_point.pep.adapter.running.policy_sha256 == H(NARROW)
    wider = enforcement_point.send(_agent_set(enforcement_point, FALLBACK, WIDEST, 3, MORE_HOSTS))[-1]
    assert (wider.event, wider.cause, wider.fallback) == ("install-widened", "dist:install-widened", True)
    assert enforcement_point.pep.adapter.running.policy_sha256 == H(WIDEST)
    other = _agent(tmp_path, "active", bound_fields=SMALL)
    _bounds(other)
    other.send(_agent_set(other, FALLBACK, NARROW, 1))
    other.commit(NARROW)
    held = other.send(_agent_set(other, FALLBACK, WIDEST, 2, MORE_HOSTS))[-1]
    assert (held.event, held.fallback, held.state) == ("install-widened", False, "active")
    assert other.pep.adapter.running.policy_sha256 == H(NARROW) and _held(other, FALLBACK).policy_sha256 == H(WIDEST)
    three = canon.canon2_bytes(["api.example.com", "docs.example.com", "x.example.com"])
    assert other.send(_agent_set(other, FALLBACK, WIDEST, 3, three, widens=False))[-1].cause \
        == "dist:widening-unsigned"


def test_case_222_zone_protection_never_drops_with_the_release(tmp_path):
    """case_222: FB9. An `agent` PEP whose release protects `keys` lapses. With a ceiling whose zones protect
    `ledger`, `ledger` is protected; with a ceiling that has none the release's `keys` stays protected; and a restart
    after the lapse changes nothing."""
    for ceiling_zones, protected in ((_zones("ledger"), {"ledger"}), (None, {"keys"})):
        enforcement_point = _agent(tmp_path, f"agent{protected}")
        enforcement_point.send(_agent_set(enforcement_point, CEILING, WIDEST, 1, MORE_HOSTS, zones=ceiling_zones))
        enforcement_point.send(_agent_set(enforcement_point, FLOOR, FLOOR_READ, 1, widens=True))
        enforcement_point.send(_agent_set(enforcement_point, FALLBACK, NARROW, 1, zones=ceiling_zones))
        zones = _zones("keys", "ledger") if ceiling_zones is not None else _zones("keys")
        release = env.release_id([("agent.zones", H(zones)), ("egress.hosts", H(HOSTS)), ("policy.core", H(NARROW))])
        enforcement_point.stage(NARROW, 1, release=release)
        enforcement_point.pep.stage(seal("agent.zones", zones, seq=1, targets=("agent",), release=release,
                             policy_sha256=H(NARROW), widens=True), zones)
        assert _read(enforcement_point, enforcement_point.pep.commit(STREAM, 1, H(NARROW))).event == "committed"
        enforcement_point.clock.now = EXPIRES
        assert _read(enforcement_point, enforcement_point.pep.tick()).event == "fallback"
        for _restart in range(2):
            bodies = read_committed_release(str(enforcement_point.state_dir), "agent", EXPIRES).bodies
            names = set(kinds.read_zones(bodies["agent.zones"])["protected"])
            assert protected <= names and (ceiling_zones is None) == ("ledger" not in names), names
            enforcement_point.pep = enforcement_point.open()


# ------------------------------------------------------------------ CL1 to CL3: the ceiling

def _list(enforcement_point, seq, *tables, widens=False):
    """A ceiling list of `tables`, which replaces the held ceiling (IS12)."""
    held = enforcement_point.pep.installed.record.sets[CEILING] or enforcement_point.pep.installed.lost_ceiling
    return enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body(tables)}, seq, widens=widens,
                             replaces=held.policy_sha256 if held else "")


def test_case_204_a_staged_and_a_kept_release_meet_a_newer_ceiling_at_commit_and_rollback(tmp_path):
    """case_204: CL2, C3, RB2. A release inside the ceiling is staged, a narrower ceiling it is above is applied, and
    the release is still staged, then `dist:above-ceiling` at its commit and dropped. The same for a kept release at
    a rollback."""
    first, second, third = image(5), image(6), image(7)
    enforcement_point = _host(tmp_path)
    assert enforcement_point.send(_list(enforcement_point, 1, first, second))[-1].event == "install-applied"
    enforcement_point.commit(first)
    enforcement_point.stage(second, 2)
    assert enforcement_point.send(_list(enforcement_point, 2, first))[-1].event == "install-applied"
    assert enforcement_point.pep.staged is not None and enforcement_point.pep.staged.seq == 2
    assert _read(enforcement_point, enforcement_point.pep.commit(STREAM, 2, H(second))).cause == "dist:above-ceiling"
    assert enforcement_point.pep.staged is None
    kept = _host(tmp_path, "kept")
    kept.send(_list(kept, 1, first, second))
    kept.commit(second)
    kept.commit(first, 2)
    assert kept.send(_list(kept, 2, first, third, widens=True))[-1].event == "install-widened"
    assert kept.pep.previous is not None and kept.pep.previous.seq == 1
    assert _read(kept, kept.pep.rollback()).cause == "dist:above-ceiling"
    assert kept.pep.previous is None and kept.pep.active.seq == 2


def test_case_204_a_release_above_the_ceiling_is_refused_at_staging(tmp_path):
    """case_204: CL2. A release off the ceiling's list is `dist:above-ceiling` at V11, before it is staged."""
    enforcement_point = _host(tmp_path)
    enforcement_point.send(_list(enforcement_point, 1, image(5)))
    assert _read(enforcement_point, enforcement_point.stage(image(6), 1)).cause == "dist:above-ceiling"
    assert "policy.ppt" not in enforcement_point.pep.staged.held


def test_case_237_a_staged_set_is_held_to_the_ceiling_held_when_it_is_applied(tmp_path):
    """case_237: IS4, CL3. An `agent` PEP stages a fallback set whose release id covers an `agent.zones` that has not
    arrived, is given a ceiling the staged set is above, and the zones statement arrives: the ceiling is applied, then
    the set is dropped with `dist:above-ceiling` and the held fallback policy still decides. The PEP holds a wide
    ceiling first, so the ceiling it is given later is at `seq` 2 and narrows it."""
    enforcement_point = _agent(tmp_path)
    assert _agent_ceiling(enforcement_point).event == "install-applied"
    enforcement_point.send(_agent_set(enforcement_point, FALLBACK, NARROW, 1))
    staged = _agent_set(enforcement_point, FALLBACK, WIDEST, 2, MORE_HOSTS, zones=_zones("keys"))
    by_name = {envelope_as(sealed): (sealed, body) for sealed, body in staged}
    assert enforcement_point.send([by_name["policy.core"], by_name["egress.hosts"]])[-1].event == "staged"
    first = _held(enforcement_point, CEILING).policy_sha256
    assert enforcement_point.send(_agent_set(enforcement_point, CEILING, WIDER, 2, MORE_HOSTS, replaces=first))[-1].event == "install-applied"
    assert _read(enforcement_point, enforcement_point.pep.stage(*by_name["agent.zones"])).cause == "dist:above-ceiling"
    assert FALLBACK not in enforcement_point.pep.installed.staged and _held(enforcement_point, FALLBACK).seq == 1
    assert enforcement_point.pep.adapter.running.policy_sha256 == H(NARROW)


def envelope_as(sealed):
    return env.read(env.unseal(sealed)[0]).meta["as"]


def test_case_217_a_set_is_whole_only_when_its_signed_release_id_is_computed_again(tmp_path):
    """case_217: IS4. An `agent` set whose signed release id covers an `agent.zones` is not applied until the zones
    statement arrives. A set whose release id covers none is applied without a stray `agent.zones` of another release
    id, which is `dist:incomplete`. The PEP holds a ceiling first."""
    enforcement_point = _agent(tmp_path)
    assert _agent_ceiling(enforcement_point).event == "install-applied"
    with_zones = {envelope_as(sealed): (sealed, body)
                  for sealed, body in _agent_set(enforcement_point, FALLBACK, NARROW, 1, zones=_zones("keys"))}
    assert enforcement_point.send([with_zones["policy.core"], with_zones["egress.hosts"]])[-1].event == "staged"
    assert _held(enforcement_point, FALLBACK) is None
    assert enforcement_point.send([with_zones["agent.zones"]])[-1].event == "install-widened"
    stray = {envelope_as(sealed): (sealed, body)
             for sealed, body in _agent_set(enforcement_point, FALLBACK, WIDER, 2, MORE_HOSTS, zones=_zones("keys"))}
    plain = _agent_set(enforcement_point, FALLBACK, WIDER, 2, MORE_HOSTS)
    assert enforcement_point.send([plain[0]])[-1].event == "staged"
    assert enforcement_point.send([stray["agent.zones"]])[-1].cause == "dist:incomplete"
    assert enforcement_point.send([plain[1]])[-1].event == "install-widened"
    assert "agent.zones" not in _held(enforcement_point, FALLBACK).bodies


def test_a_ceiling_the_active_release_is_above_lapses_it_to_the_fallback_policy(tmp_path):
    """CL3, IS12, FB3: a ceiling the active release is above narrows, so it is applied with `install-applied` and no
    cause, and the release lapses with `dist:above-ceiling` to the fallback policy, which must be inside the ceiling."""
    enforcement_point = _host(tmp_path)
    enforcement_point.send(_list(enforcement_point, 1, image(5), image(9)))
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    enforcement_point.commit(image(5))
    enforcement_point.pep.drain()
    applied = enforcement_point.send(_list(enforcement_point, 2, image(9)))[-1]
    sent = [_read(enforcement_point, one) for one in enforcement_point.pep.drain()]
    assert (applied.event, applied.cause) == ("install-applied", None)
    assert [(one.event, one.cause) for one in sent][-2:] == [("install-applied", None),
                                                             ("fallback", "dist:above-ceiling")]
    assert enforcement_point.pep.active is None and enforcement_point.pep.decide(lambda: 1)["basis"] == "fallback"
    above = enforcement_point.send(_list(enforcement_point, 3, image(5)))[-1]
    assert above.cause == "dist:above-ceiling" and _held(enforcement_point, CEILING).seq == 2


def test_the_fallback_policy_is_bounded_by_the_ceiling(tmp_path):
    """CL3: a fallback policy above the held ceiling is refused, on a list and on a kind that can decide."""
    enforcement_point = _host(tmp_path)
    enforcement_point.send(_list(enforcement_point, 1, image(5)))
    assert enforcement_point.send(_fallback(enforcement_point, image(9)))[-1].cause == "dist:above-ceiling"
    agent = _agent(tmp_path)
    agent.send(_agent_set(agent, CEILING, WIDER, 1, HOSTS))
    assert "dist:above-ceiling" in [one.cause for one in agent.send(_agent_set(agent, FALLBACK, WIDEST, 1, HOSTS))]
    assert "dist:above-ceiling" in [one.cause for one in agent.send(_agent_set(agent, FALLBACK, NARROW, 2, MORE_HOSTS))]
    assert agent.send(_agent_set(agent, FALLBACK, NARROW, 3, HOSTS))[-1].event == "install-widened"


def test_an_agent_release_is_held_to_the_ceiling_s_policy_hosts_and_zones(tmp_path):
    """CL1, CL2: an `agent` release whose policy allows what the ceiling's refuses, with a host the ceiling's lacks,
    or dropping a name the ceiling's zones protect is `dist:above-ceiling`, and one inside it commits."""
    enforcement_point = _agent(tmp_path)
    enforcement_point.send(_agent_set(enforcement_point, CEILING, WIDER, 1, HOSTS, zones=_zones("keys")))
    assert enforcement_point.send(_agent_set(enforcement_point, FLOOR, FLOOR_READ, 1, widens=True))[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(WIDEST, 1)).cause == "dist:above-ceiling"
    assert _read(enforcement_point, enforcement_point.stage(NARROW, 2, hosts=MORE_HOSTS)).cause == "dist:above-ceiling"
    enforcement_point.stage(NARROW, 3)
    assert _read(enforcement_point, enforcement_point.pep.commit(STREAM, 3, H(NARROW))).cause == "dist:above-ceiling"   # no zones
    zones = _zones("keys", "other")
    release = env.release_id([("agent.zones", H(zones)), ("egress.hosts", H(HOSTS)), ("policy.core", H(NARROW))])
    enforcement_point.stage(NARROW, 4, release=release)
    enforcement_point.pep.stage(seal("agent.zones", zones, seq=4, targets=("agent",), release=release,
                         policy_sha256=H(NARROW), widens=True), zones)
    assert _read(enforcement_point, enforcement_point.pep.commit(STREAM, 4, H(NARROW))).event == "committed"


def test_a_gateway_route_table_is_inside_the_ceiling_when_every_path_keeps_its_class():
    """CL1: a route table that names fewer or narrower routes with the ceiling's classes is inside, one that gives a
    path another class or a path the ceiling leaves to `other` is not."""
    def table(*rows):
        return canon.canon2_bytes({"routes": [{"match": match, "class": name} for match, name in rows]})
    ceiling = table(("/admin/*", "admin"), ("/api/*", "api"))
    assert install.artifact_inside("gateway.routes", ceiling, table(("/api/v1", "api")))
    assert install.artifact_inside("gateway.routes", ceiling, table(("/api/v1/*", "api")))
    assert not install.artifact_inside("gateway.routes", ceiling, table(("/api/v1", "admin")))
    assert not install.artifact_inside("gateway.routes", ceiling, table(("/public", "api")))
    assert not install.artifact_inside("gateway.routes", table(("/api/v1", "api"), ("/api/*", "api")),
                                       table(("/api/*", "admin")))


def test_a_lost_ceiling_never_fails_open(tmp_path):
    """IS10: a PEP that starts with every copy of its ceiling unreadable keeps its release, reports
    `dist:install-lost`, and stages, commits and rolls back nothing until it holds a ceiling again."""
    enforcement_point = _host(tmp_path)
    enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))
    enforcement_point.commit(image(5))
    for directory in (enforcement_point.state_dir / "dist" / "install" / "blobs", enforcement_point.state_dir / "dist" / "install-copy" / "blobs"):
        for blob in directory.iterdir():
            blob.write_bytes(b"gone")
    enforcement_point.pep = enforcement_point.open()
    sent = [_read(enforcement_point, one) for one in enforcement_point.pep.drain()]
    assert ("refused", "dist:install-lost") in [(one.event, one.cause) for one in sent]
    assert sent[-1].install.subject == "install.ceiling" and enforcement_point.pep.active is not None
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"
    assert _read(enforcement_point, enforcement_point.pep.rollback() if enforcement_point.pep.previous else enforcement_point.pep.commit(STREAM, 2, H(image(6)))).cause \
        == "dist:install-lost"
    assert enforcement_point.send(_fallback(enforcement_point, image(5)))[-1].cause == "dist:install-lost"
    lost = enforcement_point.pep.installed.lost_ceiling.policy_sha256
    resend = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6)])}
    assert enforcement_point.send(enforcement_point.install_set(CEILING, resend, 2, widens=False, replaces=""))[-1].cause \
        == "dist:widening-unsigned"                                  # IS12: it follows the lost set, not none
    assert enforcement_point.send(enforcement_point.install_set(CEILING, resend, 2, widens=False, replaces=lost))[-1].event == "install-applied"
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).event == "staged"


class _Cut(BaseException):
    """A power loss: the process is gone, and no step of the machine catches it."""


def _cut_lapse(monkeypatch):
    """Make the next lapse a power loss, after whatever was durable before it."""
    from prismpath.distribution.pep_commit import Commit

    def lapse(self, cause):
        raise _Cut(cause)
    monkeypatch.setattr(Commit, "lapse", lapse)


def test_case_306_a_power_loss_between_a_narrower_ceiling_and_its_lapse_still_lapses_the_release(tmp_path,
                                                                                              monkeypatch):
    """case_306: CL3, C10, IS12. A `host` and a `mesh` PEP commit a release inside their ceiling, and the power is
    lost after a narrower ceiling the release is above is durable and before the lapse. At the restart the release
    lapses with `dist:above-ceiling`, and one that is not restarted lapses at its next tick. A reconciling `host`
    PEP whose ceiling comes the same way lapses its held release at its next try and never installs it."""
    for make in (_host, _mesh):
        for how in ("start", "tick"):
            enforcement_point = make(tmp_path, f"{make.__name__}-{how}")
            enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))
            enforcement_point.commit(image(5))
            with monkeypatch.context() as patch:
                _cut_lapse(patch)
                with pytest.raises(_Cut):
                    enforcement_point.send(_list(enforcement_point, 2, image(6)))
            assert enforcement_point.pep.installed.record.seqs[CEILING] == 2 and enforcement_point.pep.active is not None
            if how == "start":
                enforcement_point.pep = enforcement_point.open()
                sent = [_read(enforcement_point, one) for one in enforcement_point.pep.drain()]
            else:
                enforcement_point.pep.drain()
                sent = [_read(enforcement_point, enforcement_point.pep.tick())]
            assert [(one.event, one.cause) for one in sent if one.event == "lapsed"] == \
                [("lapsed", "dist:above-ceiling")], (make.__name__, how)
            assert enforcement_point.pep.active is None and enforcement_point.pep.state() == "no-policy"
            enforcement_point.pep = enforcement_point.open()
            assert enforcement_point.pep.active is None
    from prismpath.tests.test_distribution_reconciling import NEW, OLD, FlakyHost
    rig = FlakyHost(tmp_path / "reconciling", install_keys=KEYS, install_threshold=2)
    rig.send(rig.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body([OLD, NEW])}, 1))
    rig.commit(OLD)
    rig.stage(NEW, 2)
    rig.switches.set(True, False)
    rig.pep.commit(STREAM, 2, H(NEW))
    rig.pep.drain()
    held = rig.pep.installed.record.sets[CEILING].policy_sha256
    with monkeypatch.context() as patch:
        _cut_lapse(patch)
        with pytest.raises(_Cut):
            rig.send(rig.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body([OLD])}, 2, replaces=held))
    rig.switches.set(False, False)                                   # the runtime would now take the release
    activations = rig.switches.activations
    rig.pep.tick()
    fell = [(one.event, one.cause) for one in rig.records() if one.event in ("lapsed", "committed")]
    assert fell == [("lapsed", "dist:above-ceiling")] and rig.switches.activations == activations
    assert rig.pep.state() == "no-policy" and rig.host_active() is None


def test_case_307_a_ceiling_after_a_lost_one_stands_out_unless_it_is_the_lost_one_again(tmp_path):
    """case_307: IS10, IS12. A `host` and a `mesh` PEP whose ceiling no copy holds are sent, with `widens` false, an
    empty list, a wider list, a narrower list whose `replaces` is the lost list's policy hash, and the lost list
    again with `replaces` empty: `dist:widening-unsigned` each time and still lost. The lost list again naming the
    lost hash is `install-applied`, and on another such PEP a narrower list with `widens` true is `install-widened`.
    A PEP whose ceiling is lost and that is provisioned with an anchor sharing its install keys stays lost, also
    after a restart, until a ceiling is applied."""
    def lose(enforcement_point):
        for directory in (enforcement_point.state_dir / "dist" / "install" / "blobs",
                          enforcement_point.state_dir / "dist" / "install-copy" / "blobs"):
            for blob in directory.iterdir():
                blob.write_bytes(b"gone")
        enforcement_point.pep = enforcement_point.open()
        assert enforcement_point.pep.installed.ceiling_lost

    def ceiling(enforcement_point, seq, *tables, widens=False, replaces=""):
        bodies = {kinds.POLICY_LIST: install.ceiling_body(tables)}         # a list that may hold no table
        return enforcement_point.send(enforcement_point.install_set(CEILING, bodies, seq, widens=widens, replaces=replaces))[-1]

    for make in (_host, _mesh):
        enforcement_point = make(tmp_path, make.__name__)
        enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))
        enforcement_point.commit(image(5))
        lost_hash = enforcement_point.pep.installed.record.sets[CEILING].policy_sha256
        lose(enforcement_point)
        assert ceiling(enforcement_point, 2).cause == "dist:widening-unsigned"
        assert ceiling(enforcement_point, 2, image(5), image(6), image(7), replaces=lost_hash).cause == "dist:widening-unsigned"
        assert ceiling(enforcement_point, 2, image(5), replaces=lost_hash).cause == "dist:widening-unsigned"
        assert ceiling(enforcement_point, 2, image(5), image(6)).cause == "dist:widening-unsigned"
        assert enforcement_point.pep.installed.ceiling_lost
        enforcement_point.pep = enforcement_point.open()                                     # still named, still lost after a restart
        assert enforcement_point.pep.installed.ceiling_lost and enforcement_point.pep.installed.lost_ceiling.policy_sha256 == lost_hash
        applied = ceiling(enforcement_point, 2, image(5), image(6), replaces=lost_hash)
        assert (applied.event, applied.cause) == ("install-applied", None)
        assert not enforcement_point.pep.installed.ceiling_lost
        other = make(tmp_path, f"{make.__name__}-widened")
        other.send(_list(other, 1, image(5), image(6)))
        lose(other)
        widened = ceiling(other, 2, image(5), widens=True)
        assert (widened.event, widened.cause) == ("install-widened", "dist:install-widened")
    enforcement_point = _host(tmp_path, "provisioned")
    enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))
    enforcement_point.commit(image(5))
    lose(enforcement_point)
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(seq=1)))      # IS6: a higher install trust seq, the same keys
    assert enforcement_point.pep.installed.ceiling_lost
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.ceiling_lost
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"


def test_case_226_a_host_with_one_file_system_loses_both_copies_of_its_install_record(tmp_path):
    """case_226: IS10. A `host` PEP whose two copies are on one file system loses both: it holds no set, reports
    `dist:install-lost`, keeps deciding under its release, and takes no install statement by message and no release
    until it is provisioned. It held a ceiling, so it is then frozen until a ceiling comes at a new `seq` (IS10)."""
    enforcement_point = _host(tmp_path)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    enforcement_point.commit(image(5))
    for path in (enforcement_point.state_dir / "dist" / "install" / "record.json",
                 enforcement_point.state_dir / "dist" / "install-copy" / "record.json"):
        path.write_bytes(b"gone")
    enforcement_point.pep = enforcement_point.open()
    assert [(one.event, one.cause) for one in map(lambda data: _read(enforcement_point, data), enforcement_point.pep.drain())][-1] \
        == ("refused", "dist:install-lost")
    assert enforcement_point.pep.installed.fallback is None and enforcement_point.pep.decide(lambda: "release")["basis"] == "release"
    assert enforcement_point.send(_fallback(enforcement_point, image(8), 2))[-1].cause == "dist:install-lost"
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).cause == "dist:install-lost"
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor()))
    assert enforcement_point.pep.installed.record is not None and not enforcement_point.pep.installed.record_lost
    # IS10: the mark says it held a ceiling, so it is still frozen until a ceiling comes at a new seq
    assert enforcement_point.pep.installed.ceiling_lost
    assert enforcement_point.send(_fallback(enforcement_point, image(8), 2))[-1].cause == "dist:install-lost"
    assert enforcement_point.send(_list(enforcement_point, 2, image(5), image(8), widens=True))[-1].event == "install-widened"
    # SI5: the provisioning starts the sequence at the witness's floor, so the set at seq 1 never applies again
    assert enforcement_point.send(_fallback(enforcement_point, image(8), 1))[-1].cause == "dist:seq-replay"
    assert enforcement_point.send(_fallback(enforcement_point, image(8), 2))[-1].event == "install-widened"


def test_case_226_a_host_with_a_second_medium_keeps_its_sets(tmp_path):
    """IS10: with its second copy on another file system, a PEP that loses the first keeps its sets."""
    enforcement_point = _host(tmp_path, install_copy=tmp_path / "second")
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    (enforcement_point.state_dir / "dist" / "install" / "record.json").write_bytes(b"gone")
    for blob in (enforcement_point.state_dir / "dist" / "install" / "blobs").iterdir():
        blob.unlink()
    enforcement_point.pep = enforcement_point.open()
    assert _held(enforcement_point, FALLBACK) is not None and not enforcement_point.pep.installed.record_lost
    assert enforcement_point.pep.decide(lambda: "fallback")["basis"] == "fallback"


# ------------------------------------------------------------------ P4: the anchor's install part

def test_case_230_the_anchor_brings_the_install_keys_to_the_install_record(tmp_path):
    """case_230: P4, CL4, K3, K4. A `/1` anchor that holds an `install` member and a `/2` anchor whose `domain` is
    not the hash of the domain the PEP was built with are refused at provisioning. A good `/2` anchor puts the install
    keys in the install record and none in the trust store, and a release signed by an install key is
    `dist:unknown-key`."""
    enforcement_point = _host(tmp_path, install_keys=[], bounds=False)
    good = _host(tmp_path, "template")
    from prismpath.kernel import canon2
    second = canon2.loads(good.anchor())
    doc = canon.canon2_bytes({name: value for name, value in second.items() if name not in ("controller", "fresh")}
                             | {"format": "prismpath.dist-trust/1"})
    with pytest.raises((Refused, PepRefused)):
        enforcement_point.pep.provision(doc)
    with pytest.raises(PepRefused):
        enforcement_point.pep.provision(good.anchor(domain="00" * 32))
    enforcement_point.pep.confirm(enforcement_point.pep.provision(good.anchor()))
    record = enforcement_point.pep.installed.record
    assert set(record.keys) == {_dist.key_id(name) for name in KEYS}
    assert not set(record.keys) & set(enforcement_point.pep.trust.keys)
    body = image(5)
    assert _read(enforcement_point, enforcement_point.pep.stage(seal("policy.ppt", body, signer="N1", widens=True), body)).cause \
        == "dist:unknown-key"


def test_an_anchor_at_a_lower_install_trust_sequence_or_another_key_set_at_the_same_is_refused(tmp_path):
    """IS6: a provisioning whose install trust sequence is below the PEP's is refused, one at the same number brings
    the same key set, and one above it that shares no key starts the sequences again and drops the held sets."""
    enforcement_point = _host(tmp_path, install_seq=3)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9), 4))
    with pytest.raises(PepRefused):
        enforcement_point.pep.provision(enforcement_point.anchor(seq=2))
    with pytest.raises(PepRefused):
        enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(keys=["N1", "N2", "N4"])))
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(seq=4, keys=["N1", "N2", "N4"])))
    assert _held(enforcement_point, FALLBACK).seq == 4 and _dist.key_id("N3") in enforcement_point.pep.installed.record.retired
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(seq=5, keys=["N5", "N6"])))
    assert _held(enforcement_point, FALLBACK) is None and enforcement_point.pep.installed.record.seqs[FALLBACK] == 0


def test_an_install_provisioning_changes_the_install_part_and_nothing_else(tmp_path):
    """IS13: on a PEP whose install threshold is 1 an install statement in a message is `dist:target-mismatch`, and
    an install provisioning applies it with its event while the trust store, the floor and the state stay."""
    enforcement_point = _host(tmp_path, install_threshold=1)
    assert enforcement_point.send(_fallback(enforcement_point, image(9), signers=["N1"]))[-1].cause == "dist:target-mismatch"
    enforcement_point.pep.provision_install(enforcement_point.bound_sets())                  # IS3: its ceiling, by provisioning
    enforcement_point.commit(image(5))
    trust, floor = enforcement_point.pep.trust.to_bytes(), enforcement_point.pep.floor
    records = [_read(enforcement_point, one) for one in enforcement_point.pep.provision_install(_fallback(enforcement_point, image(9), signers=["N1"]))]
    assert records[-1].event == "install-widened" and enforcement_point.pep.state() == "active"
    assert enforcement_point.pep.trust.to_bytes() == trust and enforcement_point.pep.floor == floor


def test_a_mesh_pep_compares_its_fallback_tables_byte_for_byte(tmp_path):
    """IS12: a `mesh` PEP takes `widens` false only when `replaces` is the held set's policy hash and the table is
    the held one, so only a renewal goes in on its signature."""
    enforcement_point = _mesh(tmp_path)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    assert enforcement_point.send(_fallback(enforcement_point, image(8), 2, widens=False, replaces=H(image(9))))[-1].cause \
        == "dist:widening-unsigned"
    assert enforcement_point.send(_fallback(enforcement_point, image(9), 2, widens=False, replaces=""))[-1].cause == "dist:widening-unsigned"
    assert enforcement_point.send(_fallback(enforcement_point, image(9), 2, widens=False, replaces=H(image(9))))[-1].event == "install-applied"


def _older_pack(tmp_path, name: str) -> str:
    """A valid `ppt-pack/1` of a newer version than anything the host ran, signed by a key of its own."""
    from prismpath.hotswap import policy_pack as pp
    keys = pp.keygen(str(tmp_path / f"{name}-keys"))
    ppt = tmp_path / f"{name}.ppt"
    ppt.write_bytes(image(7))
    pp.build_pack(str(ppt), {"x": "int"}, 99, "dist-demo", keys["private"], keys["public"])
    return str(ppt), keys["public"]


def _swap_older(enforcement_point, pack) -> dict:
    from prismpath.hotswap.policy_host import PolicyHost
    path, key = pack
    return PolicyHost(str(enforcement_point.state_dir), [key], dict(GEN.QUALIFICATION), instance_key=enforcement_point.key).swap(path)


def test_case_182_234_the_older_forms_stay_refused(tmp_path):
    """case_182: IS9, L2. A host PEP that holds an install statement and committed nothing refuses a `ppt-pack/1`,
    again after a second provisioning and after its install record is made unreadable. case_234: L2, P3. A host PEP
    that committed refuses it on the stream it committed on, also after it is provisioned again, while one that was
    provisioned from a `/1` anchor and committed nothing still takes it. A PEP takes no release until it holds its
    bounds (IS3), so the one that committed holds an install statement too."""
    refused = {"ok": False, "reasons": ["dist:legacy-refused"]}
    enforcement_point = _host(tmp_path)
    _bounds(enforcement_point)
    enforcement_point.send(_fallback(enforcement_point, image(9)))
    pack = _older_pack(tmp_path, "pack")
    assert enforcement_point.pep.floor.seq == 0 and _swap_older(enforcement_point, pack) == refused
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor()))
    assert _swap_older(enforcement_point, pack) == refused
    for path in enforcement_point.pep.installed._paths():
        Path(path).write_bytes(b"not a record")
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.record_lost and _swap_older(enforcement_point, pack) == refused

    plain = _dist.HostPep(tmp_path / "plain")
    assert _read(plain, plain.commit(image(5))).event == "committed"
    assert _swap_older(plain, pack) == refused
    plain.pep.confirm(plain.pep.provision(plain.anchor()))
    assert plain.pep.floor.seq == 0 and _swap_older(plain, pack) == refused
    fresh = _dist.HostPep(tmp_path / "fresh", bounds=False)
    fresh.pep.confirm(fresh.pep.provision(fresh.anchor()))
    assert _swap_older(fresh, pack)["ok"]


def test_the_state_record_carries_the_install_entry_and_the_fallback_bit(tmp_path):
    """H10, FB2: a PEP that holds install keys sends the install entry in every record, its install id changing with
    every set it applies, and bit 4 while its fallback policy decides, with zeros for the active fields. The PEP holds
    a ceiling first, so the fallback policy is the second set it applies."""
    enforcement_point = _host(tmp_path)
    assert _bounds(enforcement_point)[-1].event == "install-applied"
    first = _read(enforcement_point, enforcement_point.pep.record("beat"))
    assert first.install is not None and first.install.subject == "none" and not first.fallback
    applied = enforcement_point.send(_fallback(enforcement_point, image(9)))[-1]
    assert applied.install.install_id != first.install.install_id and applied.fallback
    assert applied.active_policy == b"\x00" * 16 and applied.active_seq == 0
    plain = _dist.HostPep(tmp_path / "plain", bounds=False)              # a /1 anchor, with no install keys
    assert _read(plain, plain.pep.record("beat")).extensions == b""


def test_a_gateway_routes_by_its_fallback_set_when_its_release_lapses(tmp_path, monkeypatch):
    """FB1: a `gateway` home whose release lapses routes by its fallback set, as its long running gateway reads it,
    and one with none refuses."""
    from prismpath.agent import commands
    from prismpath.agent import dist_kind as agent_home
    from prismpath.gateway.dist_kind import Following
    from prismpath.tests.test_distribution_gateway import DEMO, FEWER, ROUTES, GatewayHome
    monkeypatch.setattr(agent_home.onion_home, "clock", lambda: NOW)
    for with_fallback in (True, False):
        enforcement_point = GatewayHome(tmp_path / f"gateway{with_fallback}", install_keys=KEYS, install_threshold=2)
        _bounds(enforcement_point)
        if with_fallback:
            assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {"policy.core": DEMO, "gateway.routes": FEWER}, 1,
                                                widens=True))[-1].event == "install-widened"
        assert enforcement_point.release(DEMO, 1)[-1].event == "committed"
        following = Following(enforcement_point.state_dir)
        assert following.current().routes.canonical() == ROUTES
        enforcement_point.clock.now = EXPIRES
        monkeypatch.setattr(agent_home.onion_home, "clock", lambda: EXPIRES)
        enforcement_point.pep.tick()
        if with_fallback:
            assert following.current().routes.canonical() == FEWER
        else:
            with pytest.raises(commands.AgentError):
                following.current()
        monkeypatch.setattr(agent_home.onion_home, "clock", lambda: NOW)


def test_the_engineer_s_tool_writes_the_anchor_s_install_part_sets_and_install_trust(tmp_path):
    """P4, IS11, IS12, CL1, CL2, K4: `prismpath dist anchor --install-pub` writes the install part a PEP takes,
    `dist install` seals a ceiling list and a fallback set the PEP applies, refuses a larger set sealed without
    `--widens` and a fallback above the ceiling, `dist seal --ceiling` refuses a release above it, and
    `dist install-trust` keeps the retired ids and refuses to add one back. A set sealed to follow the empty set names
    the empty string as `replaces`, since the empty set withdrew its kind (IS6)."""
    from prismpath import cli
    from cryptography.hazmat.primitives import serialization as ser
    keys = {}
    for name in ("A", "C", "N1", "N2", "N3"):
        keys[name] = tmp_path / f"{name}.pem"
        keys[name].write_bytes(GEN.test_key(name).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                                 ser.NoEncryption()))
        (tmp_path / f"{name}.pub").write_bytes(public(name))

    def run(*argv):
        args = cli.build_parser().parse_args(["dist", *argv])
        return args.func(args)

    assert run("anchor", "--pub", str(tmp_path / "A.pub"), "--controller", str(tmp_path / "C.pub"), "--target", "mesh",
               "--stream", STREAM, "--install-pub", str(tmp_path / "N1.pub"), "--install-pub", str(tmp_path / "N2.pub"),
               "--install-threshold", "2", "--out", str(tmp_path / "anchor.json")) == 0
    enforcement_point = _dist.MeshPep(tmp_path / "mesh", install_keys=[], bounds=False)
    enforcement_point.pep.confirm(enforcement_point.pep.provision((tmp_path / "anchor.json").read_bytes()))
    assert enforcement_point.pep.installed.record.threshold == 2
    for seq, threshold in ((5, 5), (6, 6), (9, 9)):
        (tmp_path / f"t{threshold}.ppt").write_bytes(image(threshold))
    (tmp_path / "qualification.json").write_text(__import__("json").dumps(GEN.QUALIFICATION))
    common = ["--stream", STREAM, "--target", "mesh", "--key", str(keys["N1"]), "--key", str(keys["N2"]),
              "--not-before", str(NOT_BEFORE), "--qualification", str(tmp_path / "qualification.json")]
    assert run("install", "--kind", "ceiling", "--list", str(tmp_path / "t5.ppt"), "--list", str(tmp_path / "t9.ppt"),
               "--seq", "1", "--yes", *common, "--out", str(tmp_path / "ceiling")) == 0
    ceiling = install_pairs(tmp_path / "ceiling")
    assert enforcement_point.send(ceiling)[-1].event == "install-applied"
    assert run("install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't6.ppt'}", "--seq", "1",
               "--ceiling", str(tmp_path / "ceiling"), "--widens", *common, "--out", str(tmp_path / "above")) == 1
    assert run("install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't9.ppt'}", "--seq", "1",
               "--ceiling", str(tmp_path / "ceiling"), *common, "--out", str(tmp_path / "unsaid")) == 1
    assert run("install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't9.ppt'}", "--seq", "1",
               "--ceiling", str(tmp_path / "ceiling"), "--widens", *common, "--out", str(tmp_path / "fallback")) == 0
    assert enforcement_point.send(install_pairs(tmp_path / "fallback"))[-1].event == "install-widened"
    assert run("install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't9.ppt'}", "--seq", "2",
               "--follows", str(tmp_path / "fallback"), *common, "--out", str(tmp_path / "renewal")) == 0
    assert enforcement_point.send(install_pairs(tmp_path / "renewal"))[-1].event == "install-applied"
    for kind in ("ceiling", "floor"):                  # IS1, IS6: neither is ever withdrawn, so neither is sealed
        assert run("install", "--kind", kind, "--empty", "--seq", "2", "--follows", str(tmp_path / "ceiling"),
                   "--widens", "--yes", *common, "--out", str(tmp_path / f"empty-{kind}")) == 1
        assert not (tmp_path / f"empty-{kind}").exists()
    assert run("install", "--kind", "fallback", "--empty", "--seq", "3", "--follows", str(tmp_path / "renewal"),
               *common, "--out", str(tmp_path / "withdrawn")) == 0
    assert enforcement_point.send(install_pairs(tmp_path / "withdrawn"))[-1].event == "install-applied"
    assert enforcement_point.pep.installed.fallback is None
    assert run("install", "--kind", "ceiling", "--list", str(tmp_path / "t9.ppt"), "--seq", "3", "--follows",
               str(tmp_path / "ceiling"), "--yes", *common, "--out", str(tmp_path / "again")) == 0
    assert enforcement_point.send(install_pairs(tmp_path / "again"))[-1].event == "install-applied"   # IS12: it narrows
    (tmp_path / "meta.json").write_text(__import__("json").dumps(GEN.image_meta(image(6))))
    assert run("seal", "--artifact", "policy.ppt", "--body", str(tmp_path / "t6.ppt"), "--stream", STREAM, "--seq", "1",
               "--target", "mesh", "--key", str(keys["A"]), "--meta", str(tmp_path / "meta.json"),
               "--ceiling", str(tmp_path / "ceiling"), "--out", str(tmp_path / "r.sealed")) == 1
    trust = ["--stream", STREAM, "--target", "mesh", "--seq", "1", "--retired", str(tmp_path / "retired"),
             "--current-pub", str(tmp_path / "N1.pub"), "--current-pub", str(tmp_path / "N2.pub"),
             "--current-threshold", "2", "--not-before", str(NOT_BEFORE)]
    assert run("install-trust", *trust, "--install-pub", str(tmp_path / "N1.pub"), "--threshold", "1",
               "--key", str(keys["N1"]), "--key", str(keys["N2"]), "--out", str(tmp_path / "drop.sealed")) == 0
    assert (tmp_path / "retired").read_text().split() == [_dist.key_id("N2")]
    assert run("install-trust", *trust[:-6], "--seq", "2", "--current-pub", str(tmp_path / "N1.pub"),
               "--current-threshold", "1", "--not-before", str(NOT_BEFORE), "--install-pub", str(tmp_path / "N1.pub"),
               "--install-pub", str(tmp_path / "N2.pub"), "--threshold", "1", "--key", str(keys["N1"]),
               "--key", str(keys["N2"]), "--out", str(tmp_path / "back.sealed")) == 1


def test_case_301_the_engineer_s_tool_signs_an_install_change_statement_only_on_a_yes(tmp_path, capsys):
    """case_301: IS15, W8, W9. `prismpath dist install --kind fallback` given a `mesh` fallback table that allows less
    than the one it follows writes nothing without a yes and says `dist:widening-unsigned` with the comparison shown,
    and with `--yes` seals the set with `widens` false and an install change statement beside it, which a node takes
    with event `install-applied`. A table that allows more is refused without `--widens`, and with it is sealed with
    `widens` true and no change statement."""
    import json
    from prismpath import cli
    from cryptography.hazmat.primitives import serialization as ser
    keys = {}
    for name in ("N1", "N2"):
        keys[name] = tmp_path / f"{name}.pem"
        keys[name].write_bytes(GEN.test_key(name).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                                 ser.NoEncryption()))

    def run(*argv):
        args = cli.build_parser().parse_args(["dist", *argv])
        return args.func(args)

    for threshold in (8, 9, 10):
        (tmp_path / f"t{threshold}.ppt").write_bytes(image(threshold))
    (tmp_path / "qualification.json").write_text(json.dumps(GEN.QUALIFICATION))
    common = ["--stream", STREAM, "--target", "mesh", "--key", str(keys["N1"]), "--key", str(keys["N2"]),
              "--not-before", str(NOT_BEFORE), "--qualification", str(tmp_path / "qualification.json")]
    enforcement_point = _dist.MeshPep(tmp_path / "mesh", install_keys=["N1", "N2"], install_threshold=2)
    assert _bounds(enforcement_point)[-1].event == "install-applied"
    assert run("install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't9.ppt'}", "--seq", "1",
               "--widens", *common, "--out", str(tmp_path / "first")) == 0
    assert enforcement_point.send(install_pairs(tmp_path / "first"))[-1].event == "install-widened"
    capsys.readouterr()
    narrower = ["install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't10.ppt'}", "--seq", "2",
                "--follows", str(tmp_path / "first"), *common]
    assert run(*narrower, "--out", str(tmp_path / "unconfirmed")) == 1
    shown = capsys.readouterr()
    assert "dist:widening-unsigned" in shown.err and '"answer": "not-larger"' in shown.err
    assert not (tmp_path / "unconfirmed").exists()
    assert run(*narrower, "--yes", "--out", str(tmp_path / "narrow")) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["widens"] is False and printed["scope"] == "change, not larger"
    assert printed["change"]["basis"] == "prismpath.table-compare/1"
    pairs = install_pairs(tmp_path / "narrow")
    assert env.read(env.unseal(pairs[0][0])[0]).artifact == "install.change"     # sorted first: offered first
    assert [(one.event, one.cause) for one in enforcement_point.send(pairs)] == [("staged", None), ("install-applied", None)]
    wider = ["install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't8.ppt'}", "--seq", "3",
             "--follows", str(tmp_path / "narrow"), *common]
    assert run(*wider, "--yes", "--out", str(tmp_path / "unsaid")) == 1
    capsys.readouterr()
    assert run(*wider, "--widens", "--out", str(tmp_path / "wider")) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["widens"] is True and printed["scope"] == "widening" and "change" not in printed
    assert not (tmp_path / "wider" / "install.change.sealed").exists()


def install_pairs(directory: Path):
    return [((directory / name).read_bytes(), (directory / (name[:-len(".sealed")] + ".body")).read_bytes())
            for name in sorted(path.name for path in directory.iterdir() if path.name.endswith(".sealed"))]


# ------------------------------------------------------------------ CL5 to CL7: the sealing tool and a ceiling

class CeilingFleet:
    """A controller serving a `mesh` stream to two nodes, `m1` and `m2`, in the groups named, each pulling through
    `LocalTransport`, with a first ceiling listing image(5) and image(9) that the tool sealed, and release image(5)
    seq 1 committed on both. `run` is `prismpath dist` with the engineer's keys in `common`."""

    def __init__(self, tmp_path, groups=("fleet", "fleet")):
        from prismpath import cli
        from prismpath.distribution.controller import Controller
        from prismpath.distribution.http import LocalTransport, PullClient
        from cryptography.hazmat.primitives import serialization as ser
        self.tmp, self.cli = tmp_path, cli
        keys = {}
        for name in ("N1", "N2"):
            keys[name] = tmp_path / f"{name}.pem"
            keys[name].write_bytes(GEN.test_key(name).private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                                     ser.NoEncryption()))
        for threshold in (5, 6, 9):
            (tmp_path / f"t{threshold}.ppt").write_bytes(image(threshold))
        (tmp_path / "qualification.json").write_text(__import__("json").dumps(GEN.QUALIFICATION))
        self.common = ["--stream", STREAM, "--target", "mesh", "--key", str(keys["N1"]), "--key", str(keys["N2"]),
                       "--not-before", str(NOT_BEFORE), "--qualification", str(tmp_path / "qualification.json")]
        self.clock = _dist.Clock()
        self.dir = tmp_path / "controller"
        self.controller = Controller(str(self.dir), _dist.instance_key("C"), clock=self.clock)
        self.enforcement_points = {name: _dist.MeshPep(tmp_path / name, install_keys=["N1", "N2"], install_threshold=2,
                                           clock=self.clock, key=_dist.instance_key(name)) for name in ("m1", "m2")}
        self.controller.add_anchor(self.enforcement_points["m1"].anchor())
        self.ids = {name: self.controller.enroll(enforcement_point.key.public_raw, "mesh", STREAM, group,
                                                install_envelopes=enforcement_point.handed(self.controller))
                    for (name, enforcement_point), group in zip(self.enforcement_points.items(), groups)}
        self.clients = {name: PullClient(enforcement_point.pep, LocalTransport(self.controller))
                        for name, enforcement_point in self.enforcement_points.items()}
        assert self.run("install", "--kind", "ceiling", "--list", str(tmp_path / "t5.ppt"), "--list",
                        str(tmp_path / "t9.ppt"), "--seq", "1", "--yes", *self.common,
                        "--out", str(tmp_path / "ceiling1")) == 0
        self.put(tmp_path / "ceiling1")
        self.rounds()
        self.release(image(5), 1)
        assert all(enforcement_point.pep.active is not None for enforcement_point in self.enforcement_points.values())
        self.controller.save()

    def run(self, *argv):
        args = self.cli.build_parser().parse_args(["dist", *argv])
        return args.func(args)

    def put(self, directory):
        for sealed, body in install_pairs(directory):
            self.controller.put(sealed, body)

    def rounds(self, *names, times=2):
        for _ in range(times):
            for name in names or self.clients:
                self.clients[name].poll()

    def release(self, body, seq, replaces="", offer=True):
        for sealed, sealed_body in _dist.release_with_statement(self.enforcement_points["m1"], body, seq, widen=True,
                                                                replaces=replaces):
            self.controller.put(sealed, sealed_body)
        if not offer:
            return
        for group in sorted(set(self.controller.groups)):
            self.controller.offer(group, STREAM, seq)
        self.rounds(times=3)
        for group in sorted(set(self.controller.groups)):
            if any(rollout.open and rollout.group == group for rollout in self.controller.rollouts):
                self.controller.commit(group)
        self.rounds(times=3)

    def ceiling(self, *tables, seq=2, extra=(), out="ceiling2"):
        listed = [part for table in tables for part in ("--list", str(self.tmp / f"t{table}.ppt"))]
        return self.run("install", "--kind", "ceiling", *listed, "--seq", str(seq), "--follows",
                        str(self.tmp / "ceiling1"), *extra, *self.common, "--out", str(self.tmp / out))


def _preview(err: str) -> dict:
    import json
    start = err.index("{")
    doc, _end = json.JSONDecoder().raw_decode(err[start:])
    return doc["ceiling preview"]


def test_case_302_the_tool_shows_a_ceiling_s_lapse_preview_and_signs_only_on_a_yes(tmp_path, capsys):
    """case_302: CL5, CL3, IS12. Against a controller's state, `dist install --kind ceiling` given a list that drops the
    table both nodes run shows the release it lapses and the two machines that run it, writes nothing without a yes,
    and seals the ceiling with `--yes`. A list that lapses nothing shows zero and still needs the yes."""
    import json
    fleet = CeilingFleet(tmp_path)
    capsys.readouterr()
    held = ["--held", str(fleet.dir)]
    assert fleet.ceiling(9, extra=held) == 1
    shown = capsys.readouterr().err
    preview = _preview(shown)
    assert (preview["fleet"], preview["machines"], preview["lapsing"]) == ("known", 2, 2)
    (lapse,) = preview["lapses"]
    assert (lapse["seq"], lapse["machines"], sorted(lapse["peps"])) == (1, 2, sorted(fleet.ids.values()))
    assert "lapses 2 of 2 machine(s)" in shown and "not signed" in shown
    assert not (tmp_path / "ceiling2").exists()
    assert fleet.ceiling(9, extra=[*held, "--yes"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["preview"]["lapsing"] == 2 and "rollout" not in printed
    assert [env.read(env.unseal(sealed)[0]).artifact for sealed, _body in install_pairs(tmp_path / "ceiling2")] == [
        CEILING]
    assert fleet.ceiling(5, extra=held, out="kept") == 1
    preview = _preview(capsys.readouterr().err)
    assert (preview["fleet"], preview["lapsing"], preview["lapses"]) == ("known", 0, [])
    assert not (tmp_path / "kept").exists()
    assert fleet.ceiling(5, extra=[*held, "--yes"], out="kept") == 0


def test_case_303_unknown_fleet_information_is_said_to_be_unknown_and_still_needs_a_yes(tmp_path, capsys):
    """case_303: CL5. With no controller state, with a directory that holds none, and with a controller that serves no
    PEP of the target on the stream, the preview says the fleet is unknown and that this is not nothing lapsing, writes
    nothing without a yes, and with `--yes` seals the ceiling with the unknown preview in its output."""
    import json
    fleet = CeilingFleet(tmp_path)
    (tmp_path / "empty").mkdir()
    capsys.readouterr()
    for extra in ((), ("--held", str(tmp_path / "empty"))):
        assert fleet.ceiling(9, extra=extra) == 1
        shown = capsys.readouterr().err
        assert _preview(shown)["fleet"] == "unknown" and "not the same as nothing lapsing" in shown
        assert not (tmp_path / "ceiling2").exists()
    hosts = ["--target", "host"]
    assert fleet.run("install", "--kind", "ceiling", "--list", str(tmp_path / "t9.ppt"), "--seq", "2", "--held",
                     str(fleet.dir), *fleet.common, *hosts, "--out", str(tmp_path / "host")) == 1
    assert "serves no host stream" in _preview(capsys.readouterr().err)["reason"]
    assert fleet.ceiling(9, extra=["--yes"]) == 0
    assert json.loads(capsys.readouterr().out)["preview"]["fleet"] == "unknown"


def test_case_304_the_tool_warns_when_no_release_inside_the_ceiling_reaches_a_machine_it_lapses(tmp_path, capsys):
    """case_304: CL6, FB1. Nodes that would lapse with no release inside the new ceiling staged or offered are warned
    of, first as refusing everything, since they hold no fallback policy, then, once they hold one, as running on that
    fallback policy, named by its install seq and set id. A release inside the ceiling stored at the controller and
    then offered to them ends the warning, and the preview names it. The warning never stops the yes."""
    fleet = CeilingFleet(tmp_path)
    held = ["--held", str(fleet.dir)]
    capsys.readouterr()
    assert fleet.ceiling(9, extra=held) == 1
    shown = capsys.readouterr().err
    assert "warning: 2 machine(s) on seq 1" in shown and "hold no fallback policy and refuse everything" in shown
    fallback = fleet.enforcement_points["m1"].install_set(FALLBACK, {"policy.ppt": image(9)}, 1, widens=True)
    for sealed, body in fallback:
        fleet.controller.put(sealed, body)
    fleet.controller.acknowledge([env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in fallback],
                                 by="engineer")
    fleet.rounds()
    assert all(enforcement_point.pep.installed.held(FALLBACK) is not None for enforcement_point in fleet.enforcement_points.values())
    fleet.controller.save()
    assert fleet.ceiling(9, extra=held) == 1
    shown = capsys.readouterr().err
    set_id = env.set_id([env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in fallback])
    assert f"run on their fallback policy, install seq 1 (set {set_id[:16]})" in shown
    (group,) = _preview(shown)["lapses"][0]["retiring"]
    assert group["fallback"]["inside"] is True and len(group["peps"]) == 2
    fleet.release(image(9), 2, replaces=fleet.enforcement_points["m1"].policy_of(image(5)), offer=False)
    fleet.controller.save()
    assert fleet.ceiling(9, extra=held) == 1
    shown = capsys.readouterr().err
    lapse = _preview(shown)["lapses"][0]
    assert "warning:" not in shown and lapse["retiring"] == []
    assert {one["state"] for one in lapse["replaced"]} == {"stored, not offered"}
    fleet.controller.offer("fleet", STREAM, 2)
    fleet.controller.save()
    assert fleet.ceiling(9, extra=[*held, "--yes"]) == 0
    assert {one["state"] for one in _preview(capsys.readouterr().err)["lapses"][0]["replaced"]} == {"offered"}


def test_case_305_a_staged_ceiling_goes_to_the_canary_group_first_and_to_the_rest_once_it_reports(tmp_path, capsys):
    """case_305: CL7, CL5, F3. `dist install --kind ceiling --staged` writes the unsigned rollout option beside the set.
    The controller takes it from its inbox with the set, offers the ceiling to the canary node alone and holds it from
    the other node until the canary node reports it applied and a record after with no lapse it did not expect, then
    offers it to the rest. A second staged ceiling under which the canary node lapses where the controller did not
    expect it stops, and the other node is never offered it. `--staged` for another install kind is a usage error."""
    import json
    import shutil
    from prismpath.distribution.cli import ingest
    fleet = CeilingFleet(tmp_path, groups=("canary", "fleet"))
    capsys.readouterr()
    assert fleet.ceiling(5, 9, 6, extra=["--held", str(fleet.dir), "--staged", "--widens", "--yes"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["rollout"]["canary"] == "canary"
    option = json.loads((tmp_path / "ceiling2" / "install.ceiling.rollout.json").read_text())
    assert option == {"canary": "canary", "format": "prismpath.dist-install-rollout/1", "set_id": printed["rollout"]
                      ["set_id"], "staged": True}
    # a ceiling that adds a table widens and waits for its acknowledgement; this one narrows, as a planned change does
    assert fleet.ceiling(5, extra=["--held", str(fleet.dir), "--staged", "--yes"], out="narrow") == 0
    capsys.readouterr()
    narrow = json.loads((tmp_path / "narrow" / "install.ceiling.rollout.json").read_text())["set_id"]
    inbox = fleet.dir / "inbox"
    inbox.mkdir()
    for path in (tmp_path / "narrow").iterdir():
        shutil.copy(path, inbox / path.name)
    with fleet.controller.locked() as controller:
        done = ingest(controller)
    assert done[0] == {"staged": narrow, "canary": "canary"} and not list(inbox.iterdir())
    ceiling_ids = [env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in install_pairs(tmp_path / "narrow")]
    offered = {name: [one["envelope_id"] for one in fleet.controller.answer(pep)["offers"]]
               for name, pep in fleet.ids.items()}
    assert set(ceiling_ids) <= set(offered["m1"]) and not set(ceiling_ids) & set(offered["m2"])
    fleet.rounds("m1", times=1)
    shown = next(one for one in fleet.controller.install_view()[STREAM]["sets"] if one["set_id"] == narrow)
    assert shown["rollout"]["state"] == "canary" and fleet.ids["m1"] in shown["rollout"]["applied"]
    assert fleet.enforcement_points["m2"].pep.installed.held(CEILING).seq == 1
    fleet.rounds("m1", times=1)
    shown = next(one for one in fleet.controller.install_view()[STREAM]["sets"] if one["set_id"] == narrow)
    assert shown["rollout"]["state"] == "all" and shown["rollout"]["settled"] == [fleet.ids["m1"]]
    fleet.rounds("m2")
    assert fleet.enforcement_points["m2"].pep.installed.held(CEILING).seq == 2
    assert all(enforcement_point.pep.active is not None for enforcement_point in fleet.enforcement_points.values())
    # the next staged ceiling, the empty list, lapses every release; the controller is made to have expected no lapse
    third = fleet.enforcement_points["m1"].install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body([])}, 3,
                                           replaces=fleet.enforcement_points["m1"].pep.installed.held(CEILING).policy_sha256)
    third_id = env.set_id(env.envelope_id(env.unseal(sealed)[0]) for sealed, _body in third)
    fleet.controller.pace(third_id, "canary")
    for sealed, body in third:
        fleet.controller.put(sealed, body)
    key = next(key for key, info in fleet.controller.install_sets.items() if info["set_id"] == third_id)
    assert sorted(fleet.controller.install_sets[key]["lapses"]) == sorted(fleet.ids.values())
    fleet.controller.install_sets[key]["lapses"] = []
    fleet.rounds("m1", times=3)
    pacing = fleet.controller.install_pacing[third_id]
    assert pacing["state"] == "stopped" and "did not expect" in pacing["detail"]
    assert install.ABOVE_CEILING in fleet.controller.members[fleet.ids["m1"]].findings
    fleet.rounds("m2", times=3)
    assert fleet.enforcement_points["m2"].pep.installed.held(CEILING).seq == 2 and fleet.enforcement_points["m2"].pep.active is not None
    with pytest.raises(ValueError):
        fleet.controller.pace(third_id, "nobody")
    assert fleet.run("install", "--kind", "fallback", "--set", f"policy.ppt={tmp_path / 't9.ppt'}", "--seq", "1",
                     "--widens", "--staged", "--yes", *fleet.common, "--out", str(tmp_path / "fb")) == 2
    assert not (tmp_path / "fb").exists()


def test_dist_install_keeps_the_subcommand_whether_or_not_a_command_register_is_given():
    """`prismpath dist install` dispatches on `args.command`; the floor's `--command` register (AF9) has its own
    destination, so it never overwrites the subcommand and the top level CLI reaches `dist`."""
    from prismpath import cli
    base = ["dist", "install", "--kind", "floor", "--stream", STREAM, "--target", "mesh", "--key", "k", "--seq", "1",
            "--out", "o"]
    for extra in ([], ["--command", "7"]):
        args = cli.build_parser().parse_args(base + extra)
        assert args.command == "dist"
        assert args.command_register == (7 if extra else None)
