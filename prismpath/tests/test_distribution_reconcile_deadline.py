# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Tests for the action floor reconcile deadline, runtime reset, containment, audit events, and controller finding."""
from __future__ import annotations

import json
import os

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath import cli as prismpath_cli  # noqa: E402
from prismpath.distribution import controller as controller_module  # noqa: E402
from prismpath.distribution import envelope as env  # noqa: E402
from prismpath.distribution import floor, install, kinds, state_record  # noqa: E402
from prismpath.distribution.kinds import Refused  # noqa: E402
from prismpath.kernel import ppt_compile  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import GEN, NOT_BEFORE, STREAM  # noqa: E402

INSTALL_KEYS = ["N1", "N2", "N3"]
FLOOR = install.FLOOR
CEILING = install.CEILING
FALLBACK = install.FALLBACK

LAYOUT = floor.layout_body([
    {"name": "cmd", "register": 0, "role": "command", "min": 0, "max": 10, "stale": 0},
    {"name": "pressure", "register": 1, "role": "parameter", "min": 0, "max": 10, "stale": 0},
])


def table_for(*conditions: str) -> bytes:
    """Compile a minimal table policy over cmd and pressure allowing each condition."""
    table_image = ppt_compile.TableImage(max_steps=1)
    for index, name in enumerate(("cmd", "pressure")):
        table_image.fields[name] = index
    table_image.nodes = [
        ("p", [(1, condition, table_image.compile_condition("when " + condition)) for condition in conditions]),
        ("t", []),
    ]
    table_image.start = 0
    return table_image.serialize()


FLOOR_TABLE = table_for("cmd == 3 and pressure >= 2 and pressure <= 5")
RELEASE_TABLE = table_for("cmd == 3")
FALLBACK_TABLE = table_for("cmd == 4")


def _read(enforcement_point, signed: bytes) -> state_record.StateRecord:
    return state_record.read(signed, enforcement_point.key.public_raw)


class TableHostPep(_dist.HostPep):
    """A host enforcement point whose adapter carries the demo floor layout across restarts."""

    def adapter(self):
        adapter = super().adapter()
        adapter.floor_layout = LAYOUT
        return adapter


def _table_host(tmp_path, name: str = "host", *, key=None):
    """Provision a host enforcement point with install keys and a floor layout."""
    kwargs = {"install_keys": INSTALL_KEYS, "install_threshold": 2, "bounds": False}
    if key is not None:
        kwargs["key"] = key
    return TableHostPep(tmp_path / name, **kwargs)


def _floor_pairs(enforcement_point, seq: int, *, reconcile=None, widens: bool = True, replaces: str = ""):
    meta = {**GEN.image_meta(FLOOR_TABLE), "command": 0}
    return enforcement_point.install_set(
        FLOOR, {"policy.ppt": FLOOR_TABLE}, seq, widens=widens, replaces=replaces,
        layout=LAYOUT, reconcile=reconcile, purpose={"policy.ppt:0": "safe"},
        metas={"policy.ppt": meta})


def _ceiling_pairs(enforcement_point, seq: int, *tables: bytes):
    return enforcement_point.install_set(
        CEILING, {kinds.POLICY_LIST: install.ceiling_body(tables)}, seq, widens=False)


def _enroll_controller(tmp_path, enforcement_point):
    controller = controller_module.Controller(
        str(tmp_path / "controller"), _dist.instance_key("ctrl"), clock=enforcement_point.clock)
    controller.add_anchor(enforcement_point.anchor(), qualification=enforcement_point.pep.adapter.qualification, layout=LAYOUT)
    controller.enroll(enforcement_point.key.public_raw, kind=enforcement_point.kind, stream=STREAM, group="fleet")
    return controller


def test_unset_reconcile_deadline_reads_default_300_and_defaulted(tmp_path, monkeypatch, capsys):
    """An action floor that omits reconcile defaults to 300 seconds and reports defaulted on heartbeat, status, and fleet."""
    from cryptography.hazmat.primitives import serialization
    from prismpath.onion import keys as onion_keys
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    key_path = tmp_path / "instance.pem"
    key_path.write_bytes(GEN.test_key("I-unset").private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(key_path, 0o600)
    instance_key = onion_keys.FileKey.load(str(key_path))
    enforcement_point = _table_host(tmp_path, "unset", key=instance_key)
    assert enforcement_point.send(_ceiling_pairs(enforcement_point, 1, RELEASE_TABLE, FLOOR_TABLE))[-1].event == "install-applied"
    assert enforcement_point.send(_floor_pairs(enforcement_point, 1, reconcile=None))[-1].event == "install-widened"

    assert enforcement_point.pep.reconcile_deadline() == (300, True)
    status = enforcement_point.pep.install_status()
    assert status["reconcile"] == 300 and status["reconcile_defaulted"] is True

    beat_raw = enforcement_point.pep.record("beat")
    beat = _read(enforcement_point, beat_raw)
    assert beat.reconcile_deadline is not None
    assert beat.reconcile_deadline.seconds == 300 and beat.reconcile_deadline.defaulted is True

    controller = _enroll_controller(tmp_path, enforcement_point)
    controller.receive(beat_raw)
    reported = controller.fleet()["peps"][0]["reported"]
    assert reported["reconcile"] == 300 and reported["reconcile_defaulted"] is True

    qual_path = tmp_path / "qualification.json"
    qual_path.write_text(json.dumps(enforcement_point.pep.adapter.qualification), encoding="utf-8")
    exit_code = prismpath_cli.main([
        "dist", "pep", "status", "--state", str(enforcement_point.state_dir),
        "--qualification", str(qual_path), "--key", str(key_path),
    ])
    assert exit_code == 0, capsys.readouterr().err
    cli_status = json.loads(capsys.readouterr().out)
    assert cli_status["reconcile"] == 300 and cli_status["reconcile_defaulted"] is True
    assert cli_status["install"]["reconcile"] == 300 and cli_status["install"]["reconcile_defaulted"] is True


def test_set_reconcile_deadline_is_sealed_and_honoured(tmp_path, monkeypatch, capsys):
    """A positive reconcile deadline sealed by the CLI tool is read by the enforcement point and reported as non-defaulted."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    from cryptography.hazmat.primitives import serialization
    key_paths = []
    for key_name in ("N1", "N2"):
        path = tmp_path / f"{key_name}.pem"
        path.write_bytes(GEN.test_key(key_name).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(path, 0o600)
        key_paths.append(str(path))

    enforcement_point = _table_host(tmp_path, "set")
    assert enforcement_point.send(_ceiling_pairs(enforcement_point, 1, RELEASE_TABLE, FLOOR_TABLE))[-1].event == "install-applied"

    ceiling_dir = tmp_path / "ceiling_dir"
    ceiling_dir.mkdir()
    for sealed, body in _ceiling_pairs(enforcement_point, 1, RELEASE_TABLE, FLOOR_TABLE):
        (ceiling_dir / "policy.list.sealed").write_bytes(sealed)
        (ceiling_dir / "policy.list.body").write_bytes(body)

    floor_ppt = tmp_path / "floor.ppt"
    floor_ppt.write_bytes(FLOOR_TABLE)
    layout_path = tmp_path / "layout.json"
    layout_path.write_bytes(LAYOUT)
    qual_path = tmp_path / "qualification.json"
    qual_path.write_text(json.dumps(enforcement_point.pep.adapter.qualification), encoding="utf-8")
    out_dir = tmp_path / "floor_out"

    exit_code = prismpath_cli.main([
        "dist", "install", "--kind", "floor", "--set", f"policy.ppt={floor_ppt}",
        "--stream", STREAM, "--seq", "1", "--target", "host", "--widens",
        "--ceiling", str(ceiling_dir), "--layout", str(layout_path), "--command", "0",
        "--qualification", str(qual_path), "--purpose", "safe", "--reconcile", "90",
        "--not-before", str(NOT_BEFORE),
        "--key", key_paths[0], "--key", key_paths[1], "--out", str(out_dir),
    ])
    assert exit_code == 0, capsys.readouterr().err
    capsys.readouterr()

    sealed = (out_dir / "policy.ppt.sealed").read_bytes()
    body = (out_dir / "policy.ppt.body").read_bytes()
    envelope = env.read(env.unseal(sealed)[0])
    assert envelope.meta["reconcile"] == 90

    applied = _read(enforcement_point, enforcement_point.pep.stage(sealed, body))
    assert applied.event == "install-widened"
    assert enforcement_point.pep.reconcile_deadline() == (90, False)
    status = enforcement_point.pep.install_status()
    assert status["reconcile"] == 90 and status["reconcile_defaulted"] is False

    beat_raw = enforcement_point.pep.record("beat")
    beat = _read(enforcement_point, beat_raw)
    assert beat.reconcile_deadline is not None
    assert beat.reconcile_deadline.seconds == 90 and beat.reconcile_deadline.defaulted is False

    controller = _enroll_controller(tmp_path, enforcement_point)
    controller.receive(beat_raw)
    reported = controller.fleet()["peps"][0]["reported"]
    assert reported["reconcile"] == 90 and reported["reconcile_defaulted"] is False


def test_invalid_reconcile_deadline_values_are_refused(tmp_path):
    """Zero, negative, boolean, float, string, and non-floor reconcile values fail closed with bad format."""
    enforcement_point = _table_host(tmp_path, "invalid")
    signers = [GEN.test_key("N1"), GEN.test_key("N2")]
    meta = {**GEN.image_meta(FLOOR_TABLE), "command": 0}
    for bad_value in (0, -5, True, False, 1.5, "60"):
        with pytest.raises(Refused) as raised:
            install.seal_set(
                FLOOR, {"policy.ppt": FLOOR_TABLE}, stream=STREAM, seq=1, target="host",
                signers=signers, widens=True, not_before=NOT_BEFORE, layout=LAYOUT,
                purpose={"policy.ppt:0": "safe"}, reconcile=bad_value, metas={"policy.ppt": meta})
        assert raised.value.cause == kinds.BAD_FORMAT

    with pytest.raises(Refused) as raised:
        install.seal_set(
            FALLBACK, {"policy.ppt": FALLBACK_TABLE}, stream=STREAM, seq=1, target="host",
            signers=signers, widens=True, not_before=NOT_BEFORE, reconcile=60,
            metas={"policy.ppt": GEN.image_meta(FALLBACK_TABLE)})
    assert raised.value.cause == kinds.BAD_FORMAT

    with pytest.raises(Refused) as raised:
        env.build(
            FLOOR, FLOOR_TABLE, stream=STREAM, seq=1, targets=["host"], not_before=NOT_BEFORE, expires=0,
            policy_sha256=canon.sha256_hex(FLOOR_TABLE),
            release=env.install_release_id([("policy.ppt", canon.sha256_hex(FLOOR_TABLE))]),
            widens=True,
            meta={"as": "policy.ppt", **meta, "layout": canon.sha256_hex(LAYOUT),
                  "purpose": {"policy.ppt:0": "safe"}, "reconcile": 0})
    assert raised.value.cause == kinds.BAD_FORMAT
    assert enforcement_point.pep.reconcile_deadline() == (300, True)


def test_longer_reconcile_deadline_requires_widening_and_shorter_applies_at_once(tmp_path):
    """Increasing reconcile (or removing a shorter value back to default 300) is refused without a widening, while shortening applies at once."""
    enforcement_point = _table_host(tmp_path, "widening")
    assert enforcement_point.send(_ceiling_pairs(enforcement_point, 1, RELEASE_TABLE, FLOOR_TABLE))[-1].event == "install-applied"
    assert enforcement_point.send(_floor_pairs(enforcement_point, 1, reconcile=120, widens=True))[-1].event == "install-widened"
    held_policy = enforcement_point.pep.floor_set().policy_sha256

    longer_without_widening = enforcement_point.send(
        _floor_pairs(enforcement_point, 2, reconcile=180, widens=False, replaces=held_policy))[-1]
    assert longer_without_widening.event == "refused" and longer_without_widening.cause == install.UNSIGNED
    assert enforcement_point.pep.reconcile_deadline() == (120, False)

    removed_without_widening = enforcement_point.send(
        _floor_pairs(enforcement_point, 3, reconcile=None, widens=False, replaces=held_policy))[-1]
    assert removed_without_widening.event == "refused" and removed_without_widening.cause == install.UNSIGNED
    assert enforcement_point.pep.reconcile_deadline() == (120, False)

    shorter = enforcement_point.send(
        _floor_pairs(enforcement_point, 4, reconcile=60, widens=False, replaces=held_policy))[-1]
    assert shorter.event == "install-applied"
    assert enforcement_point.pep.reconcile_deadline() == (60, False)

    longer_with_widening = enforcement_point.send(
        _floor_pairs(enforcement_point, 5, reconcile=240, widens=True, replaces=held_policy))[-1]
    assert longer_with_widening.event == "install-widened"
    assert enforcement_point.pep.reconcile_deadline() == (240, False)

    # Unset (default 300) to longer (600) is also refused without widening.
    second_enforcement_point = _table_host(tmp_path, "from_default")
    assert second_enforcement_point.send(_ceiling_pairs(second_enforcement_point, 1, RELEASE_TABLE, FLOOR_TABLE))[-1].event == "install-applied"
    assert second_enforcement_point.send(_floor_pairs(second_enforcement_point, 1, reconcile=None, widens=True))[-1].event == "install-widened"
    second_policy = second_enforcement_point.pep.floor_set().policy_sha256
    refused = second_enforcement_point.send(
        _floor_pairs(second_enforcement_point, 2, reconcile=600, widens=False, replaces=second_policy))[-1]
    assert refused.event == "refused" and refused.cause == install.UNSIGNED
    assert second_enforcement_point.pep.reconcile_deadline() == (300, True)


class FailingHostAdapter:
    """HostAdapter wrapper that injects failures into activate and deactivate while delegating reset."""

    @staticmethod
    def build(state_dir, key, *, fail_activate: bool = False, fail_deactivate: bool = False, restart_runtime=None):
        from prismpath.distribution.adapters.host import HostAdapter
        from prismpath.hotswap.policy_host import PolicyHost

        class ControllableHostAdapter(HostAdapter):
            def __init__(self, host):
                super().__init__(host, restart_runtime=restart_runtime)
                self.floor_layout = LAYOUT
                self.fail_activate = fail_activate
                self.fail_deactivate = fail_deactivate

            def activate(self, release) -> None:
                if self.fail_activate:
                    raise RuntimeError("injected host activate failure")
                super().activate(release)

            def deactivate(self, cause: str) -> None:
                if self.fail_deactivate:
                    raise RuntimeError("injected host deactivate failure")
                super().deactivate(cause)

        host = PolicyHost(str(state_dir), [], dict(GEN.QUALIFICATION), instance_key=key)
        return ControllableHostAdapter(host)


def _commit_table(enforcement_point, table: bytes, seq: int, *, widens: bool = True, replaces: str = ""):
    from prismpath.tests._dist import EXPIRES, seal
    release_id = env.release_id([("policy.ppt", canon.sha256_hex(table))])
    if widens:
        statement = canon.canon2_bytes({
            canon.ENCODING_KEY: canon.CANON2,
            "format": "prismpath.dist-widening/1",
            "from": [] if not replaces else [replaces],
        })
        sealed_statement = seal(
            "trust.widening", statement, stream=STREAM, seq=seq, targets=[enforcement_point.kind],
            not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(table),
            release=release_id, replaces=replaces, widens=True)
        enforcement_point.pep.stage(sealed_statement, statement)
    sealed_body = seal(
        "policy.ppt", table, stream=STREAM, seq=seq, targets=[enforcement_point.kind],
        not_before=NOT_BEFORE, expires=EXPIRES, policy_sha256=canon.sha256_hex(table),
        release=release_id, replaces=replaces, widens=widens, meta=GEN.image_meta(table))
    enforcement_point.pep.stage(sealed_body, table)
    return _read(enforcement_point, enforcement_point.pep.commit(STREAM, seq, canon.sha256_hex(table)))


def test_restart_and_high_epoch_do_not_move_reconcile_deadline(tmp_path):
    """A restart midway through reconciling and a high controller epoch statement do not move the reconcile deadline."""
    from prismpath.distribution import statement as statements
    from prismpath.distribution.pep import Pep, RECONCILE_TIMEOUT

    key = _dist.instance_key("restart-host")
    clock = _dist.Clock()
    state_dir = tmp_path / "restart"

    adapter_state = {"fail_activate": False, "fail_deactivate": False}

    def open_pep():
        adapter = FailingHostAdapter.build(
            state_dir, key,
            fail_activate=adapter_state["fail_activate"],
            fail_deactivate=adapter_state["fail_deactivate"])
        return Pep(str(state_dir), adapter, key, clock)

    enforcement_point = _table_host(tmp_path, "anchor_src", key=key)
    anchor_bytes = enforcement_point.anchor()
    pep = open_pep()
    fingerprint = pep.provision(anchor_bytes)
    pep.confirm(fingerprint)
    pep.drain()

    for sealed, body in _ceiling_pairs(enforcement_point, 1, RELEASE_TABLE, FLOOR_TABLE, FALLBACK_TABLE):
        pep.stage(sealed, body)
    for sealed, body in _floor_pairs(enforcement_point, 1, reconcile=120, widens=True):
        pep.stage(sealed, body)
    pep.drain()

    release_one = _dist.seal(
        "policy.ppt", RELEASE_TABLE, stream=STREAM, seq=1, targets=["host"],
        not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(RELEASE_TABLE),
        release=env.release_id([("policy.ppt", canon.sha256_hex(RELEASE_TABLE))]),
        widens=True, meta=GEN.image_meta(RELEASE_TABLE))
    widening_one = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    sealed_w1 = _dist.seal(
        "trust.widening", widening_one, stream=STREAM, seq=1, targets=["host"],
        not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(RELEASE_TABLE),
        release=env.release_id([("policy.ppt", canon.sha256_hex(RELEASE_TABLE))]),
        widens=True)
    pep.stage(sealed_w1, widening_one)
    pep.stage(release_one, RELEASE_TABLE)
    assert state_record.read(pep.commit(STREAM, 1, canon.sha256_hex(RELEASE_TABLE)), key.public_raw).event == "committed"
    pep.drain()

    # Fail both activate and deactivate on a second commit to enter reconciling at clock().
    entry_time = clock()
    pep.adapter.fail_activate = True
    pep.adapter.fail_deactivate = True
    adapter_state["fail_activate"] = True
    adapter_state["fail_deactivate"] = True

    release_two = _dist.seal(
        "policy.ppt", FALLBACK_TABLE, stream=STREAM, seq=2, targets=["host"],
        not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(FALLBACK_TABLE),
        release=env.release_id([("policy.ppt", canon.sha256_hex(FALLBACK_TABLE))]),
        replaces=canon.sha256_hex(RELEASE_TABLE), widens=True, meta=GEN.image_meta(FALLBACK_TABLE))
    widening_two = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    sealed_w2 = _dist.seal(
        "trust.widening", widening_two, stream=STREAM, seq=2, targets=["host"],
        not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(FALLBACK_TABLE),
        release=env.release_id([("policy.ppt", canon.sha256_hex(FALLBACK_TABLE))]),
        replaces=canon.sha256_hex(RELEASE_TABLE), widens=True)
    pep.stage(sealed_w2, widening_two)
    pep.stage(release_two, FALLBACK_TABLE)
    entered = state_record.read(pep.commit(STREAM, 2, canon.sha256_hex(FALLBACK_TABLE)), key.public_raw)
    assert entered.event == "reconciling" and pep.state() == "reconciling"
    assert pep.reconcile_since == entry_time

    # Advance halfway and restart, then feed a high controller epoch statement.
    clock.now = entry_time + 60
    pep = open_pep()
    assert pep.state() == "reconciling" and pep.reconcile_since == entry_time
    high_epoch = statements.build(
        statements.Statement(stream=state_record.stream_prefix(STREAM), epoch=999999, key_seq=0),
        _dist.instance_key("C"))
    assert pep.take_statement(high_epoch) is True
    assert pep.epoch == 999999

    # One second before the deadline: still reconciling.
    clock.now = entry_time + 119
    assert pep.tick() is None
    assert pep.state() == "reconciling" and pep.active is not None

    # At the exact deadline: held release lapses with reconcile timeout and reset runs.
    clock.now = entry_time + 120
    result = state_record.read(pep.tick(), key.public_raw)
    assert result.event == "lapsed" and result.cause == RECONCILE_TIMEOUT
    assert pep.active is None


def test_deadline_lapse_runs_host_reset_with_floor_and_fallback(tmp_path):
    """At the reconcile deadline, host lapses its held release with reconcile timeout and restarts its runtime with floor and fallback."""
    from prismpath.distribution.pep import Pep, RECONCILE_TIMEOUT

    key = _dist.instance_key("host-reset")
    clock = _dist.Clock()
    state_dir = tmp_path / "host_reset"
    reset_calls = []

    def fake_restart(old_host, held_floor, fallback_release, cause):
        reset_calls.append({
            "old_host": old_host,
            "floor_policy": held_floor.policy_sha256 if held_floor is not None else None,
            "fallback_policy": fallback_release.policy_sha256 if fallback_release is not None else None,
            "cause": cause,
        })
        return old_host

    anchor_src = _table_host(tmp_path, "host_reset_src", key=key)
    adapter = FailingHostAdapter.build(state_dir, key, restart_runtime=fake_restart)
    pep = Pep(str(state_dir), adapter, key, clock)
    pep.confirm(pep.provision(anchor_src.anchor()))
    pep.drain()

    for sealed, body in _ceiling_pairs(anchor_src, 1, RELEASE_TABLE, FLOOR_TABLE, FALLBACK_TABLE):
        pep.stage(sealed, body)
    for sealed, body in _floor_pairs(anchor_src, 1, reconcile=60, widens=True):
        pep.stage(sealed, body)
    for sealed, body in anchor_src.install_set(FALLBACK, {"policy.ppt": FALLBACK_TABLE}, 1, widens=True):
        pep.stage(sealed, body)
    pep.drain()

    # Commit release 1 cleanly, then fail withdrawal on a lapse.
    rel_id = env.release_id([("policy.ppt", canon.sha256_hex(RELEASE_TABLE))])
    widening_doc = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    pep.stage(_dist.seal("trust.widening", widening_doc, stream=STREAM, seq=1, targets=["host"],
                         not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(RELEASE_TABLE),
                         release=rel_id, widens=True), widening_doc)
    pep.stage(_dist.seal("policy.ppt", RELEASE_TABLE, stream=STREAM, seq=1, targets=["host"],
                         not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(RELEASE_TABLE),
                         release=rel_id, widens=True, meta=GEN.image_meta(RELEASE_TABLE)), RELEASE_TABLE)
    assert state_record.read(pep.commit(STREAM, 1, canon.sha256_hex(RELEASE_TABLE)), key.public_raw).event == "committed"

    # Fail activate (used by withdraw_to on HostAdapter) so entering reconciling cannot withdraw.
    adapter.fail_activate = True
    adapter.fail_deactivate = True
    rel2_id = env.release_id([("policy.ppt", canon.sha256_hex(FALLBACK_TABLE))])
    pep.stage(_dist.seal("trust.widening", widening_doc, stream=STREAM, seq=2, targets=["host"],
                         not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(FALLBACK_TABLE),
                         release=rel2_id, replaces=canon.sha256_hex(RELEASE_TABLE), widens=True), widening_doc)
    pep.stage(_dist.seal("policy.ppt", FALLBACK_TABLE, stream=STREAM, seq=2, targets=["host"],
                         not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(FALLBACK_TABLE),
                         release=rel2_id, replaces=canon.sha256_hex(RELEASE_TABLE), widens=True,
                         meta=GEN.image_meta(FALLBACK_TABLE)), FALLBACK_TABLE)
    assert state_record.read(pep.commit(STREAM, 2, canon.sha256_hex(FALLBACK_TABLE)), key.public_raw).event == "reconciling"
    assert reset_calls == []

    clock.now += 60
    outcome = state_record.read(pep.tick(), key.public_raw)
    assert outcome.event == "fallback" and outcome.cause == RECONCILE_TIMEOUT
    assert len(reset_calls) == 1
    assert reset_calls[0]["floor_policy"] == canon.sha256_hex(FLOOR_TABLE)
    assert reset_calls[0]["fallback_policy"] == canon.sha256_hex(FALLBACK_TABLE)
    assert reset_calls[0]["cause"] == RECONCILE_TIMEOUT


def test_agent_reset_kills_stuck_sessions_past_deadline(tmp_path):
    """An agent enforcement point whose sandboxed session refuses normal termination kills it at the reconcile deadline."""
    from prismpath.agent import dist_kind as agent_dist
    from prismpath.distribution.pep import Pep, RECONCILE_TIMEOUT
    from prismpath.tests.test_distribution_floor import HOSTS, NARROW, RELEASE, WIDE

    key = _dist.instance_key("agent-reset")
    clock = _dist.Clock()
    home_dir = tmp_path / "agent_home"
    home_dir.mkdir()
    ended_calls = []
    killed_calls = []

    def stubborn_end(pid, identity, tries):
        ended_calls.append((pid, tries))
        return False

    def force_kill(pid, identity):
        killed_calls.append(pid)
        return True

    adapter = agent_dist.AgentHomeAdapter(home_dir, end_session=stubborn_end, kill_session=force_kill)
    agent_helper = _dist.AgentPep(tmp_path / "agent_helper", install_keys=INSTALL_KEYS, install_threshold=2, bounds=False)
    pep = Pep(str(home_dir), adapter, key, clock)
    pep.confirm(pep.provision(agent_helper.anchor()))
    pep.drain()

    for sealed, body in agent_helper.install_set(CEILING, {"policy.core": WIDE, "egress.hosts": HOSTS}, 1, widens=False):
        pep.stage(sealed, body)
    for sealed, body in agent_helper.install_set(
            FLOOR, {"policy.core": NARROW, "egress.hosts": HOSTS}, 1, widens=True, reconcile=45):
        pep.stage(sealed, body)
    pep.drain()

    rel_id = env.release_id([("policy.core", canon.sha256_hex(RELEASE)), ("egress.hosts", canon.sha256_hex(HOSTS))])
    widening_doc = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    pep.stage(_dist.seal("trust.widening", widening_doc, stream=STREAM, seq=1, targets=["agent"],
                         not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(RELEASE),
                         release=rel_id, widens=True), widening_doc)
    pep.stage(_dist.seal("policy.core", RELEASE, stream=STREAM, seq=1, targets=["agent"],
                         not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(RELEASE),
                         release=rel_id, widens=True), RELEASE)
    pep.stage(_dist.seal("egress.hosts", HOSTS, stream=STREAM, seq=1, targets=["agent"],
                         not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(RELEASE),
                         release=rel_id, widens=True), HOSTS)
    assert state_record.read(pep.commit(STREAM, 1, canon.sha256_hex(RELEASE)), key.public_raw).event == "committed"

    # Register a sandboxed session that refuses normal withdrawal on lapse.
    sessions_dir = home_dir / "dist" / "sessions"
    sessions_dir.mkdir(exist_ok=True)
    (sessions_dir / "9001.json").write_bytes(canon.canon2_bytes({"pid": 9001, "policy_sha256": canon.sha256_hex(RELEASE)}))
    entered = state_record.read(pep.lapse("dist:expired"), key.public_raw)
    assert entered.event == "reconciling" and pep.state() == "reconciling"
    assert killed_calls == []

    clock.now += 44
    assert pep.tick() is None and killed_calls == []
    clock.now += 1
    outcome = state_record.read(pep.tick(), key.public_raw)
    assert outcome.event == "lapsed" and outcome.cause == RECONCILE_TIMEOUT
    assert killed_calls == [9001]
    assert agent_dist.sessions(home_dir) == []


@pytest.mark.parametrize("floor_attach_fails,expected_mode", [(False, "floor"), (True, "drop-all")])
def test_xdp_reset_attaches_pinned_floor_or_drop_all_and_never_detaches(tmp_path, floor_attach_fails, expected_mode):
    """When XDP swap and withdrawal fail past the deadline, reset attaches the pinned floor program or falls back to drop all without detaching."""
    import subprocess
    from pathlib import Path
    from prismpath.distribution.pep import RECONCILE_TIMEOUT
    from prismpath.tests import test_distribution_xdp as xdp_test

    class ResetLoader:
        def __init__(self):
            self.calls = []
            self.fail_updates = False
            self.fail_floor_attach = False

        def __call__(self, argv, capture_output=True, text=True, env=None):
            if argv[2] == "netstats":
                return subprocess.CompletedProcess(argv, 0, "\n[ppt_net histogram]\n  ----\n", "")
            path_name = Path(argv[1]).name
            verb = argv[2]
            self.calls.append((verb, path_name))
            if verb == "netupdate" and self.fail_updates:
                return subprocess.CompletedProcess(argv, 2, "", "netupdate refused\n")
            if verb == "netattach" and path_name == "floor-pinned.ppt" and self.fail_floor_attach:
                return subprocess.CompletedProcess(argv, 2, "", "floor attach refused\n")
            return subprocess.CompletedProcess(argv, 0, "OK\n", "")

    loader = ResetLoader()
    enforcement_point = xdp_test.EdgePep(
        tmp_path / f"xdp_{expected_mode}", loader=loader,
        install_keys=INSTALL_KEYS, install_threshold=2, bounds=False)
    ceiling_edge = xdp_test.net_dist.compiled_edge(xdp_test.BOUND_CEILING, xdp_test.BOUND_DESTS, xdp_test.GOVERNED)
    ceiling_bodies = {
        "policy.core": xdp_test.BOUND_CEILING,
        "net.dests": xdp_test.BOUND_DESTS,
        "net.edge": ceiling_edge.ppt,
    }
    ceiling_metas = {"net.edge": xdp_test.net_dist.edge_meta(ceiling_edge, "xdp-qual")}
    assert enforcement_point.send(
        enforcement_point.install_set(CEILING, ceiling_bodies, 1, widens=False, metas=ceiling_metas))[-1].event == "install-applied"

    floor_edge = xdp_test.net_dist.compiled_edge(xdp_test.BOUND_FLOOR, xdp_test.BOUND_FLOOR_DESTS, xdp_test.GOVERNED)
    floor_bodies = {
        "policy.core": xdp_test.BOUND_FLOOR,
        "net.dests": xdp_test.BOUND_FLOOR_DESTS,
        "net.edge": floor_edge.ppt,
    }
    floor_metas = {"net.edge": xdp_test.net_dist.edge_meta(floor_edge, "xdp-qual")}
    assert enforcement_point.send(
        enforcement_point.install_set(
            FLOOR, floor_bodies, 1, widens=True, reconcile=30,
            purpose=floor.default_purposes("xdp", floor_bodies, "safe"),
            metas=floor_metas))[-1].event == "install-widened"
    assert (enforcement_point.state_dir / "xdp" / "floor-pinned.ppt").exists()

    # Commit release 1 so the kernel is attached via netattach; subsequent loads use netupdate.
    policy_doc = xdp_test.DEFAULT
    dests_body = xdp_test.DESTS
    edge_body = xdp_test.net_dist.compiled_edge(policy_doc, dests_body, xdp_test.GOVERNED)
    bodies = {"policy.core": policy_doc, "net.dests": dests_body, "net.edge": edge_body.ppt}
    metas = {"net.edge": xdp_test.net_dist.edge_meta(edge_body, "xdp-qual")}
    rel_pairs = [(name, canon.sha256_hex(payload)) for name, payload in sorted(bodies.items())]
    rel_id = env.release_id(rel_pairs)
    widening_doc = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    enforcement_point.pep.stage(_dist.seal(
        "trust.widening", widening_doc, stream=STREAM, seq=1, targets=["xdp"],
        not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(policy_doc),
        release=rel_id, widens=True), widening_doc)
    for name, payload in bodies.items():
        enforcement_point.pep.stage(_dist.seal(
            name, payload, stream=STREAM, seq=1, targets=["xdp"],
            not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(policy_doc),
            release=rel_id, widens=True, meta=metas.get(name, {})), payload)
    assert _read(enforcement_point, enforcement_point.pep.commit(STREAM, 1, canon.sha256_hex(policy_doc))).event == "committed"

    # Fail netupdate on lapse so withdrawal fails and enters reconciling.
    loader.fail_updates = True
    loader.fail_floor_attach = floor_attach_fails
    entered = _read(enforcement_point, enforcement_point.pep.lapse("dist:expired"))
    assert entered.event == "reconciling"

    enforcement_point.clock.now += 30
    outcome = _read(enforcement_point, enforcement_point.pep.tick())
    assert outcome.event == "lapsed" and outcome.cause == RECONCILE_TIMEOUT
    assert enforcement_point.pep.adapter.last_reset_mode == expected_mode
    assert not any("detach" in verb for verb, _name in loader.calls)
    if floor_attach_fails:
        assert ("netattach", "floor-pinned.ppt") in loader.calls
        assert ("netattach", "drop-all.ppt") in loader.calls
    else:
        assert ("netattach", "floor-pinned.ppt") in loader.calls
        assert ("netattach", "drop-all.ppt") not in loader.calls


def test_shorter_reconcile_deadline_applied_while_reconciling_takes_effect_at_once(tmp_path):
    """Applying a shorter reconcile deadline while already reconciling governs the active episode immediately."""
    from prismpath.distribution.pep import Pep, RECONCILE_TIMEOUT

    key = _dist.instance_key("shorter-live")
    clock = _dist.Clock()
    state_dir = tmp_path / "shorter_live"
    anchor_src = _table_host(tmp_path, "shorter_src", key=key)
    adapter = FailingHostAdapter.build(state_dir, key)
    pep = Pep(str(state_dir), adapter, key, clock)
    pep.confirm(pep.provision(anchor_src.anchor()))
    pep.drain()

    for sealed, body in _ceiling_pairs(anchor_src, 1, RELEASE_TABLE, FLOOR_TABLE):
        pep.stage(sealed, body)
    for sealed, body in _floor_pairs(anchor_src, 1, reconcile=None, widens=True):
        pep.stage(sealed, body)
    pep.drain()

    rel_id = env.release_id([("policy.ppt", canon.sha256_hex(RELEASE_TABLE))])
    widening_doc = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": "prismpath.dist-widening/1", "from": []})
    pep.stage(_dist.seal("trust.widening", widening_doc, stream=STREAM, seq=1, targets=["host"],
                         not_before=NOT_BEFORE, expires=0, policy_sha256=canon.sha256_hex(RELEASE_TABLE),
                         release=rel_id, widens=True), widening_doc)
    pep.stage(_dist.seal("policy.ppt", RELEASE_TABLE, stream=STREAM, seq=1, targets=["host"],
                         not_before=NOT_BEFORE, expires=_dist.EXPIRES, policy_sha256=canon.sha256_hex(RELEASE_TABLE),
                         release=rel_id, widens=True, meta=GEN.image_meta(RELEASE_TABLE)), RELEASE_TABLE)
    assert state_record.read(pep.commit(STREAM, 1, canon.sha256_hex(RELEASE_TABLE)), key.public_raw).event == "committed"

    adapter.fail_deactivate = True
    assert state_record.read(pep.lapse("dist:expired"), key.public_raw).event == "reconciling"
    clock.now += 40
    assert pep.tick() is None

    held_policy = pep.floor_set().policy_sha256
    for sealed, body in _floor_pairs(anchor_src, 2, reconcile=30, widens=False, replaces=held_policy):
        applied = state_record.read(pep.stage(sealed, body), key.public_raw)
    assert applied.event == "install-applied"
    assert pep.reconcile_deadline() == (30, False)

    # Elapsed is 40s >= 30s, so the next tick lapses and resets immediately.
    outcome = state_record.read(pep.tick(), key.public_raw)
    assert outcome.event == "lapsed" and outcome.cause == RECONCILE_TIMEOUT

