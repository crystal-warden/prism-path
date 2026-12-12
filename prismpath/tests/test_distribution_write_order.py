# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""One rule for every state change of the Python PEP machine (spec-policy-distribution.md, IS4, IS10, RC4, C4): memory
that a decision reads changes only after the write it depends on is durable, so a write that fails leaves the PEP as
it was before. Each test fails one write at one site and checks the PEP's memory is what it was, then that the same
message once the store takes writes again does what it would have done. These are the halves of case 322 that are
about a failed write, and each names it."""
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import install, kinds, state_record  # noqa: E402
from prismpath.onion.dir_store import DirStore  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import STREAM, image  # noqa: E402

KEYS = ["N1", "N2", "N3"]
HOSTS = canon.canon2_bytes(["api.example.com"])
POLICY = Path(__file__).resolve().parents[1] / "agent" / "policy"


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "user"))


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


def _failing(name_part):
    """A replacement for `install._write` that fails the write of a path holding `name_part`, once."""
    real, hits = install._write, []

    def write(path, data):
        if name_part in str(path) and not hits:
            hits.append(path)
            raise OSError(5, f"the write of {name_part} fails once")
        return real(path, data)
    return write, hits


def _core() -> bytes:
    from prismpath.kernel import policy_source
    return policy_source.read_image_bytes((POLICY / "agent_rules.core.json").read_bytes())


def test_case_322_a_staged_install_statement_whose_write_fails_is_not_staged(tmp_path, monkeypatch):
    """case_322: IS4, the staging of one statement of a set. The write of staged.json fails, the PEP raises, and nothing
    is staged in memory. Sent again, the statement is staged, and the set's other statement applies it. The PEP holds
    a ceiling first."""
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    assert enforcement_point.send(enforcement_point.install_set(install.CEILING, {"policy.core": _core(), "egress.hosts": HOSTS}, 1,
                                        widens=False))[-1].event == "install-applied"
    first, second = enforcement_point.install_set(install.FALLBACK, {"policy.core": _core(), "egress.hosts": HOSTS}, 1,
                                      widens=True)
    write, hits = _failing("staged.json")
    with monkeypatch.context() as patched:
        patched.setattr(install, "_write", write)
        with pytest.raises(OSError):
            enforcement_point.pep.stage(*first)
    assert hits and enforcement_point.pep.installed.staged == {}
    assert _read(enforcement_point, enforcement_point.pep.stage(*first)).event == "staged"
    assert _read(enforcement_point, enforcement_point.pep.stage(*second)).event == "install-widened"


def test_case_322_a_set_whose_record_write_fails_stays_staged_and_unapplied(tmp_path, monkeypatch):
    """case_322: IS4, IS10, the apply of a whole set. The write of the record fails, the PEP raises, the set is not
    held and is still staged in memory as on disk, and the statement sent again applies it. The PEP holds a ceiling
    first."""
    enforcement_point = _dist.HostPep(tmp_path / "host", install_keys=KEYS, install_threshold=2)
    assert enforcement_point.send(enforcement_point.install_set(install.CEILING, {kinds.POLICY_LIST: install.ceiling_body([image(9), image(10)])},
                                        1, widens=False))[-1].event == "install-applied"
    pairs = enforcement_point.install_set(install.FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True)
    write, hits = _failing("record.json")
    with monkeypatch.context() as patched:
        patched.setattr(install, "_write", write)
        with pytest.raises(OSError):
            enforcement_point.send(pairs)
    assert hits and enforcement_point.pep.installed.fallback is None and install.FALLBACK in enforcement_point.pep.installed.staged
    assert enforcement_point.send(pairs)[-1].event == "install-widened"


def test_case_322_an_install_change_statement_whose_write_fails_is_not_staged(tmp_path, monkeypatch):
    """case_322: IS15, the staging of an install change statement. The write fails, the PEP raises, and nothing is
    staged in memory. The PEP holds a ceiling first."""
    enforcement_point = _dist.HostPep(tmp_path / "host", install_keys=KEYS, install_threshold=2)
    assert enforcement_point.send(enforcement_point.install_set(install.CEILING, {kinds.POLICY_LIST: install.ceiling_body([image(9), image(10)])},
                                        1, widens=False))[-1].event == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(install.FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True))[-1].event \
        == "install-widened"
    narrower = enforcement_point.install_set(install.FALLBACK, {enforcement_point.artifact: image(10)}, 2, widens=False,
                                 replaces=canon.sha256_hex(image(9)))
    change = install.seal_change(narrower[0][0], [_dist.GEN.test_key(name) for name in KEYS[:2]])
    write, hits = _failing("staged.json")
    with monkeypatch.context() as patched:
        patched.setattr(install, "_write", write)
        with pytest.raises(OSError):
            enforcement_point.pep.stage(*change)
    assert hits and enforcement_point.pep.installed.staged == {}


def test_case_322_a_refused_set_whose_clean_up_write_fails_is_still_staged(tmp_path, monkeypatch):
    """case_322: IS4, CL1, a refused set's clean up. An `agent` PEP's ceiling protects the zone `billing`, and a
    fallback policy that names no zone file is refused when it is whole. The write that drops it from staged.json then
    fails. The PEP raises and still holds it staged in memory, as the disk does."""
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    zones = canon.canon2_bytes({canon.ENCODING_KEY: canon.CANON2, "format": kinds.ZONES_FORMAT,
                                "protected": ["billing"]})
    ceiling = {"policy.core": _core(), "egress.hosts": HOSTS, "agent.zones": zones}
    assert enforcement_point.send(enforcement_point.install_set(install.CEILING, ceiling, 1))[-1].event == "install-applied"
    pairs = enforcement_point.install_set(install.FALLBACK, {"policy.core": _core(), "egress.hosts": HOSTS}, 1, widens=True)
    real, calls = install._write, []

    def write(path, data):
        if "staged.json" in str(path):
            calls.append(path)
            if len(calls) == 3:                  # two statements staged, then the clean up after the refusal
                raise OSError(5, "the clean up write fails")
        return real(path, data)
    with monkeypatch.context() as patched:
        patched.setattr(install, "_write", write)
        with pytest.raises(OSError):
            enforcement_point.send(pairs)
    assert len(calls) == 3 and install.FALLBACK in enforcement_point.pep.installed.staged
    assert enforcement_point.pep.installed.fallback is None


def test_case_322_a_staged_release_whose_write_fails_is_as_it_was(tmp_path, monkeypatch):
    """case_322: G1, G2, the staging of a release. The second artifact of a staged release is sent while the write of
    staged.json fails. The PEP raises, and its staged release still holds only the first artifact."""
    core = _core()
    enforcement_point = _dist.AgentPep(tmp_path / "agent", bound_fields=_dist.fields_of(core))     # IS3: bounds over its fields
    assert _read(enforcement_point, enforcement_point.stage(core, 1)).event == "staged"
    before = dict(enforcement_point.pep.staged.held)
    hosts = enforcement_point.seal_hosts(core, 1, widens=True)
    real = DirStore.write_bytes

    def write(self, name, data):
        if name == "staged.json":
            raise OSError(5, "the write of staged.json fails")
        return real(self, name, data)
    with monkeypatch.context() as patched:
        patched.setattr(DirStore, "write_bytes", write)
        with pytest.raises(OSError):
            enforcement_point.pep.stage(hosts, enforcement_point.hosts)
    assert enforcement_point.pep.staged is not None and enforcement_point.pep.staged.held == before
    assert _read(enforcement_point, enforcement_point.pep.stage(hosts, enforcement_point.hosts)).event == "staged"
    assert set(enforcement_point.pep.staged.held) == set(before) | {"egress.hosts"}


def test_case_322_a_staged_release_dropped_while_its_file_cannot_be_removed_is_still_staged(tmp_path, monkeypatch):
    """case_322: G2, the drop of a staged release. A commit of a staged release is refused with `dist:incomplete`
    and the removal of staged.json fails. The PEP raises and still holds the release staged, as the disk does."""
    core = _core()
    enforcement_point = _dist.AgentPep(tmp_path / "agent", bound_fields=_dist.fields_of(core))     # IS3: bounds over its fields
    assert _read(enforcement_point, enforcement_point.stage(core, 1)).event == "staged"
    real = DirStore.remove

    def remove(self, name):
        if name == "staged.json":
            raise OSError(5, "the removal of staged.json fails")
        return real(self, name)
    with monkeypatch.context() as patched:
        patched.setattr(DirStore, "remove", remove)
        with pytest.raises(OSError):
            enforcement_point.pep.staging.drop_staged()
    assert enforcement_point.pep.staged is not None and "policy.core" in enforcement_point.pep.staged.held


def test_case_322_a_provisioning_whose_staged_write_fails_keeps_what_is_staged(tmp_path, monkeypatch):
    """case_322: P2, IS4, a provisioning that writes its empty staged state. That write fails, the provisioning raises,
    and the statement staged before is still staged in memory, as on disk."""
    enforcement_point = _dist.AgentPep(tmp_path / "agent", install_keys=KEYS, install_threshold=2)
    first = enforcement_point.install_set(install.CEILING, {"policy.core": _core(), "egress.hosts": HOSTS})[0]
    assert _read(enforcement_point, enforcement_point.pep.stage(*first)).event == "staged"
    write, hits = _failing("staged.json")
    with monkeypatch.context() as patched:
        patched.setattr(install, "_write", write)
        with pytest.raises(OSError):
            enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor()))
    assert hits and install.CEILING in enforcement_point.pep.installed.staged


def test_case_322_a_kept_release_dropped_while_its_record_cannot_be_written_is_still_kept(tmp_path, monkeypatch):
    """case_322: RB1, CL2, a rollback to a kept release above the ceiling. The PEP drops the kept release, and the write
    of active.json that says so fails. The PEP raises and still keeps the release, as the disk does, and the rollback
    asked again is `dist:above-ceiling`."""
    enforcement_point = _dist.HostPep(tmp_path / "host", install_keys=KEYS, install_threshold=2)
    wide = enforcement_point.install_set(install.CEILING, {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6)])}, 1)
    assert enforcement_point.send(wide)[-1].event == "install-applied"            # IS3: a host with no layout needs a ceiling
    enforcement_point.commit(image(5), 1)
    enforcement_point.commit(image(6), 2)
    assert enforcement_point.pep.previous is not None
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(6)])}
    replaces = enforcement_point.pep.installed.ceiling.policy_sha256
    assert enforcement_point.send(enforcement_point.install_set(install.CEILING, listed, 2, replaces=replaces))[-1].event == "install-applied"
    real = DirStore.write_bytes

    def write(self, name, data):
        if name == "active.json":
            raise OSError(5, "the write of active.json fails")
        return real(self, name, data)
    with monkeypatch.context() as patched:
        patched.setattr(DirStore, "write_bytes", write)
        with pytest.raises(OSError):
            enforcement_point.pep.rollback()
    assert enforcement_point.pep.previous is not None
    assert _read(enforcement_point, enforcement_point.pep.rollback()).cause == "dist:above-ceiling" and enforcement_point.pep.previous is None


def test_case_322_a_fresh_statement_whose_write_fails_is_not_kept(tmp_path, monkeypatch):
    """case_322: H16, a fresh controller statement. The write of fresh.json fails, the PEP raises, and it keeps no fresh
    statement in memory, as the disk keeps none, so it decides under nothing the store does not hold."""
    from prismpath.tests.test_distribution_statement import controller_for
    enforcement_point = _dist.HostPep(tmp_path / "on", controller="C", fresh=3600)
    controller, _member = controller_for(tmp_path, enforcement_point)
    statement = controller.statement(STREAM)
    real = DirStore.write_bytes

    def write(self, name, data):
        if name == "fresh.json":
            raise OSError(5, "the write of fresh.json fails")
        return real(self, name, data)
    with monkeypatch.context() as patched:
        patched.setattr(DirStore, "write_bytes", write)
        with pytest.raises(OSError):
            enforcement_point.pep.take_statement(statement)
    assert enforcement_point.pep.kept is None


def test_case_322_a_ceiling_that_heals_a_lost_one_is_not_lost_when_its_staged_write_fails(tmp_path, monkeypatch):
    """case_322: IS10, a lost ceiling healed by a ceiling at a new seq. The record that holds the new ceiling is written,
    then the write of install/staged.json that drops the statement fails. The PEP raises. It holds the new ceiling, as
    the disk does, so the ceiling is no longer lost and a release inside it stages."""
    enforcement_point = _dist.HostPep(tmp_path / "host", install_keys=KEYS, install_threshold=2)
    listed = {kinds.POLICY_LIST: install.ceiling_body([image(5), image(6)])}
    assert enforcement_point.send(enforcement_point.install_set(install.CEILING, listed, 1))[-1].event == "install-applied"
    enforcement_point.commit(image(5), 1)
    for copy in ("install", "install-copy"):
        for blob in (enforcement_point.state_dir / "dist" / copy / "blobs").iterdir():
            blob.unlink()
    enforcement_point.pep = enforcement_point.open()
    enforcement_point.pep.drain()
    assert enforcement_point.pep.installed.ceiling_lost
    [statement] = enforcement_point.install_set(install.CEILING, listed, 2, widens=True)
    real, writes = install._write, []

    def write(path, data):
        writes.append(str(path))
        if str(path).endswith("staged.json") and any(one.endswith("record.json") for one in writes[:-1]):
            raise OSError(5, "the write of install/staged.json fails")
        return real(path, data)
    with monkeypatch.context() as patched:
        patched.setattr(install, "_write", write)
        with pytest.raises(OSError):
            enforcement_point.pep.stage(*statement)
    assert enforcement_point.pep.installed.ceiling is not None and not enforcement_point.pep.installed.ceiling_lost
    assert _read(enforcement_point, enforcement_point.stage(image(6), 2)).event == "staged"
