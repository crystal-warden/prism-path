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
