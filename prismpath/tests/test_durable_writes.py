# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A file the agent home or the gateway keeps is written durably: the file is fsynced, renamed into place, and the
directory is fsynced, so after a power cut a new name never holds no data. The write is `canon.durable_write_bytes`,
the one durable writer, and the secret store keeps its mode of 0600."""
import io
import os
import stat
from pathlib import Path

import pytest

from prismpath import canon
from prismpath.agent import commands, manifest_home, zones
from prismpath.agent.policy import starter_path
from prismpath.gateway import secret_store
from prismpath.ledgers import run_store

pytestmark = pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="the order is read from /proc")


@pytest.fixture
def ops(monkeypatch):
    """The ordered ("fsync", path) and ("replace", from, to) calls, with the full paths."""
    seq = []
    real_sync, real_replace = os.fsync, os.replace

    def fsync(descriptor):
        seq.append(("fsync", os.readlink(f"/proc/self/fd/{descriptor}")))
        return real_sync(descriptor)

    def replace(source, target, *rest, **more):
        seq.append(("replace", os.fspath(source), os.fspath(target)))
        return real_replace(source, target, *rest, **more)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return seq


def _assert_durable(ops, target: Path) -> None:
    """The target was reached by: fsync of the temporary file, the rename onto it, then fsync of its directory."""
    target = str(target)
    renames = [i for i, op in enumerate(ops) if op[0] == "replace" and op[2] == target]
    assert renames, f"{target} was not renamed into place"
    at = renames[-1]
    assert ("fsync", ops[at][1]) in ops[:at], f"{target}: the file was not fsynced before the rename"
    assert ("fsync", os.path.dirname(target)) in ops[at:], f"{target}: the directory was not fsynced after the rename"


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


def test_the_secret_store_is_durable_and_stays_private(tmp_path, ops):
    path = secret_store.write(tmp_path, {"token": "value"})
    _assert_durable(ops, path)
    assert _mode(path) == 0o600


@pytest.fixture
def home(tmp_path):
    home = tmp_path / "config"
    home.mkdir(mode=0o700)
    for role in commands.KEY_ROLES:
        commands._ensure_key(home, role)
    return home


def test_the_zones_file_its_attestation_and_the_local_settings_are_durable(home, tmp_path, ops):
    image = starter_path("default").read_bytes().rstrip(b"\n")
    project = tmp_path / "proj"
    project.mkdir()
    zones.sign(home, zones.zone_document(("pkg.secure.check",), project, None, image))
    for name in (zones.ZONES_FILE, zones.ATTESTATION_FILE):
        _assert_durable(ops, home / name)
        assert _mode(home / name) == 0o600
    ops.clear()
    zones.set_local(home, project, None, {"package": "p", "path": "/x"})
    _assert_durable(ops, home / zones.LOCAL_SETTINGS)
    assert _mode(home / zones.LOCAL_SETTINGS) == 0o600


def test_init_writes_the_policy_image_and_its_attestation_durably(tmp_path, monkeypatch, ops):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    project = tmp_path / "project"
    project.mkdir()
    assert commands.init(project, True, True, out=io.StringIO()) == 0
    home = tmp_path / "config" / "prismpath" / "agent"
    for name in (commands.POLICY_FILE, commands.ATTESTATION_FILE):
        _assert_durable(ops, home / name)
        assert _mode(home / name) == 0o600


def test_no_second_copy_of_the_durable_writer_is_left():
    assert not hasattr(manifest_home, "_atomic")
    assert not hasattr(run_store, "_write_durable") and not hasattr(run_store, "_fsync_dir")
    assert canon.durable_write_bytes is not None
