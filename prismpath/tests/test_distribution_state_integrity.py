# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The state integrity of a PEP (spec-policy-distribution.md section 21.8) in the Python machine, on `host` and
`mesh`: the witness that binds the install state to the node (SI2, SI3), the sequence floor a lost record does not
lower (SI5), owner only file modes (SI6), what a frozen or locked PEP reports (SI7), the owed install event (SI8)
and the counter write (SI9). Each test names the conformance case of section 20 it covers."""
import os
import shutil
import stat

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import install, kinds, state_record  # noqa: E402
from prismpath.distribution.pep import Pep  # noqa: E402
from prismpath.tests import _dist  # noqa: E402
from prismpath.tests._dist import image  # noqa: E402

KEYS = ["N1", "N2", "N3"]
FALLBACK, CEILING = install.FALLBACK, install.CEILING


def _read(enforcement_point, signed):
    return state_record.read(signed, enforcement_point.key.public_raw)


def _make(make, tmp_path, name, **settings):
    settings.setdefault("install_keys", KEYS)
    settings.setdefault("install_threshold", 2)
    return make(tmp_path / name, **settings)


def _list(enforcement_point, seq, *tables, widens=False, replaces=None):
    if replaces is None:
        held = enforcement_point.pep.installed.record.sets[CEILING] if enforcement_point.pep.installed.record else None
        replaces = held.policy_sha256 if held is not None and not held.empty else ""
    return enforcement_point.install_set(CEILING, {kinds.POLICY_LIST: install.ceiling_body(tables)}, seq, widens=widens,
                             replaces=replaces)


def _events(enforcement_point, pep=None):
    return [(one.event, one.cause) for one in (_read(enforcement_point, data) for data in (pep or enforcement_point.pep).drain())]


def _reopen(enforcement_point, domain=None):
    adapter = enforcement_point.adapter()
    if domain is not None:
        adapter.domain = domain
    return Pep(str(enforcement_point.state_dir), adapter, enforcement_point.key, enforcement_point.clock, has_clock=enforcement_point.has_clock,
               install_copy=str(enforcement_point.install_copy) if enforcement_point.install_copy else None)


def _remove(*paths):
    for path in paths:
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()


MAKES = pytest.mark.parametrize("make", [_dist.HostPep, _dist.MeshPep], ids=["host", "mesh"])


@MAKES
def test_case_326_a_pep_whose_record_and_marks_are_removed_is_frozen_not_new(tmp_path, make):
    """case_326: SI3, IS10, P1. A PEP holding a ceiling and a release loses both copies of its install record and its
    marks file. It starts `dist:install-lost` and frozen, and a release outside the old ceiling never commits. Before
    the witness it started as a PEP that never held an install part, and that release committed."""
    enforcement_point = _make(make, tmp_path, "pep")
    assert enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))[-1].event == "install-applied"
    enforcement_point.commit(image(5))
    dist = enforcement_point.state_dir / "dist"
    _remove(dist / "install" / "record.json", dist / "install-copy" / "record.json", dist / "marks.json")
    enforcement_point.pep = enforcement_point.open()
    assert ("refused", "dist:install-lost") in _events(enforcement_point)
    assert enforcement_point.pep.installed.record_lost and enforcement_point.pep.installed.ceiling_lost
    assert _read(enforcement_point, enforcement_point.stage(image(8), 2)).cause == "dist:install-lost"
    assert enforcement_point.pep.active.bodies[enforcement_point.artifact] == image(5)


@MAKES
def test_case_327_a_removed_marks_file_keeps_a_ceiling_lost_by_a_domain_change_lost(tmp_path, make):
    """case_327: SI3, IS10, P4. A ceiling lost by a domain change is known only by its mark. Removing the marks file
    after the provisioning, and before it, leaves the ceiling lost, and a release outside it is `dist:install-lost`."""
    for when in ("after", "before"):
        enforcement_point = _make(make, tmp_path, f"pep-{when}")
        assert enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))[-1].event == "install-applied"
        enforcement_point.commit(image(5))
        other = b"another domain this PEP is built with"
        enforcement_point.pep = _reopen(enforcement_point, other)
        if when == "before":
            _remove(enforcement_point.state_dir / "dist" / "marks.json")
        enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor(domain=canon.sha256_hex(other))))
        if when == "after":
            _remove(enforcement_point.state_dir / "dist" / "marks.json")
        enforcement_point.pep = _reopen(enforcement_point, other)
        assert enforcement_point.pep.installed.ceiling_lost
        assert ("refused", "dist:install-lost") in _events(enforcement_point)
        assert _read(enforcement_point, enforcement_point.stage(image(8), 2)).cause == "dist:install-lost"


@MAKES
def test_case_328_an_older_install_part_is_found_and_a_whole_older_copy_is_the_named_limit(tmp_path, make):
    """case_328: SI1, SI3. The install part copied while a wider ceiling was held, put back after a narrower
    ceiling was applied, is not the record the witness names: `dist:install-lost` and frozen, so the release outside
    the ceiling never commits. The whole state copied with its witness on every medium is taken, the limit SI1
    names, which the controller's counter check catches."""
    enforcement_point = _make(make, tmp_path, "pep")
    assert enforcement_point.send(_list(enforcement_point, 1, image(5), image(6), image(8)))[-1].event == "install-applied"
    dist = enforcement_point.state_dir / "dist"
    older = tmp_path / "older"
    shutil.copytree(dist, older / "dist")
    assert enforcement_point.send(_list(enforcement_point, 2, image(5), image(6)))[-1].event == "install-applied"
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:above-ceiling"
    for name in ("install", "install-copy"):
        _remove(dist / name)
        shutil.copytree(older / "dist" / name, dist / name)
    shutil.copy(older / "dist" / "marks.json", dist / "marks.json")
    enforcement_point.pep = enforcement_point.open()
    assert ("refused", "dist:install-lost") in _events(enforcement_point)
    assert enforcement_point.pep.installed.record_lost
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:install-lost"
    _remove(dist)
    shutil.copytree(older / "dist", dist)                           # the whole older state, the witness with it
    enforcement_point.pep = enforcement_point.open()
    assert not enforcement_point.pep.installed.record_lost and enforcement_point.pep.installed.ceiling.seq == 1
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).event == "staged"


@MAKES
def test_case_329_another_nodes_state_is_not_taken(tmp_path, make):
    """case_329: SI2, SI3. Node X starts over node Y's install part, and over Y's whole state. Y's record is not the
    one X's witness names and Y's witness names another node, so X is `dist:install-lost`, frozen, every mark set."""
    for part in ("install", "whole"):
        x = _make(make, tmp_path, f"x-{part}")
        y = _make(make, tmp_path, f"y-{part}", key=_dist.instance_key("Y"))
        for enforcement_point in (x, y):
            assert enforcement_point.send(_list(enforcement_point, 1, image(5), image(6)))[-1].event == "install-applied"
        assert y.send(_list(y, 2, image(5), image(6), image(8), widens=True))[-1].event == "install-widened"
        names = ("install", "install-copy") if part == "install" else ("",)
        for name in names:
            source, target = y.state_dir / "dist" / name, x.state_dir / "dist" / name
            _remove(target)
            shutil.copytree(source, target)
        x.pep = x.open()
        assert ("refused", "dist:install-lost") in _events(x)
        assert x.pep.installed.record_lost and x.pep.installed.marks == {"ceiling": True, "install": True}
        assert _read(x, x.stage(image(8), 1)).cause == "dist:install-lost"


@MAKES
def test_case_330_a_provisioning_over_a_lost_record_starts_at_the_sequence_floor(tmp_path, make):
    """case_330: SI5, IS6, IS10, IS12, the known gap N2. A PEP holds a ceiling at seq 2 that replaced a wider one at
    seq 1, and a fallback policy at seq 3. Both copies of its record are lost and it is provisioned with the same
    install keys. Each install sequence starts at the witness's floor, so the old ceilings are `dist:seq-replay`, the
    ceiling stays lost and a release outside it is `dist:install-lost`, and a new ceiling at seq 3 stands out. Before
    the floor the sequences started at 0 and the ceiling at seq 1 applied again."""
    enforcement_point = _make(make, tmp_path, "pep")
    wide = _list(enforcement_point, 1, image(5), image(6), image(8))
    assert enforcement_point.send(wide)[-1].event == "install-applied"
    assert enforcement_point.send(_list(enforcement_point, 2, image(5), image(6)))[-1].event == "install-applied"
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: image(5)}, 3, widens=True))[-1].event \
        == "install-widened"
    dist = enforcement_point.state_dir / "dist"
    for path in (dist / "install" / "record.json", dist / "install-copy" / "record.json"):
        path.write_bytes(b"gone")
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.record_lost
    enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor()))
    record = enforcement_point.pep.installed.record
    assert record.seqs == {install.FLOOR: 0, FALLBACK: 3, CEILING: 2}
    assert enforcement_point.pep.installed.ceiling_lost
    assert enforcement_point.send(wide)[-1].cause == "dist:seq-replay"
    assert enforcement_point.send(_list(enforcement_point, 2, image(5), image(6), replaces=""))[-1].cause == "dist:seq-replay"
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:install-lost"
    assert enforcement_point.send(_list(enforcement_point, 3, image(5), image(6), widens=True, replaces=""))[-1].event == "install-widened"
    assert _read(enforcement_point, enforcement_point.stage(image(8), 1)).cause == "dist:above-ceiling"


def test_case_330_a_trust_sequence_below_the_floor_is_refused_over_a_lost_record(tmp_path):
    """case_330: SI5. Over a lost record, an anchor whose install trust sequence is below the witness's floor is
    `dist:trust-replay`."""
    enforcement_point = _make(_dist.HostPep, tmp_path, "pep", install_seq=2)
    dist = enforcement_point.state_dir / "dist"
    for path in (dist / "install" / "record.json", dist / "install-copy" / "record.json"):
        path.write_bytes(b"gone")
    enforcement_point.pep = enforcement_point.open()
    with pytest.raises(Exception, match="trust-replay"):
        enforcement_point.pep.provision(enforcement_point.anchor(seq=1))


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_case_331_the_state_is_owner_only_and_an_exposed_one_locks(tmp_path):
    """case_331: SI6, Q5. A new PEP's directories are 0700 and its files 0600. A start over a `dist/` the group can
    write, and over a second medium others can write, is locked with `dist:floor-lost` and its install record lost,
    and a provisioning sets the modes again and unlocks it."""
    enforcement_point = _make(_dist.HostPep, tmp_path, "pep", install_copy=tmp_path / "second")
    assert enforcement_point.send(enforcement_point.bound_sets())[-1].event == "install-applied"            # IS3: its ceiling
    assert enforcement_point.send(enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True))[-1].event \
        == "install-widened"
    assert _read(enforcement_point, enforcement_point.commit(image(5))).event == "committed"
    for top in (enforcement_point.state_dir / "dist", tmp_path / "second"):
        for directory, subdirectories, files in os.walk(top):
            assert _mode(directory) == 0o700, directory
            for name in files:
                if name != "audit.log" and not name.endswith(".tmp"):
                    assert _mode(os.path.join(directory, name)) == 0o600, name
    for exposed in (enforcement_point.state_dir / "dist", tmp_path / "second"):
        os.chmod(exposed, 0o770)
        enforcement_point.pep = enforcement_point.open()
        events = _events(enforcement_point)
        assert ("refused", "dist:install-lost") in events
        assert enforcement_point.pep.state() == "locked" and enforcement_point.pep.installed.record_lost
        assert enforcement_point.pep.install_status()["exposed"] == [str(exposed)]
        assert _read(enforcement_point, enforcement_point.pep.record("beat")).cause == "dist:floor-lost"
        enforcement_point.pep.confirm(enforcement_point.pep.provision(enforcement_point.anchor()))
        assert _mode(exposed) == 0o700 and enforcement_point.pep.state() != "locked"
        enforcement_point.pep = enforcement_point.open()
        assert enforcement_point.pep.state() != "locked" and not enforcement_point.pep.installed.record_lost


@MAKES
def test_case_332_a_frozen_or_locked_pep_says_so_in_every_beat_and_in_status(tmp_path, make):
    """case_332: SI7, H1, H10. A PEP whose ceiling is lost beats with `dist:install-lost` and subject 3, one whose
    record is lost with subject 0, one that is locked with `dist:floor-lost`, each beat as long as a plain one. Status
    says frozen with the lost kinds."""
    from prismpath.distribution.cli import _status
    plain = _make(make, tmp_path, "plain")
    assert plain.send(_list(plain, 1, image(5), image(6)))[-1].event == "install-applied"
    normal = plain.pep.record("beat")
    assert _read(plain, normal).cause is None

    ceiling = _make(make, tmp_path, "ceiling")
    assert ceiling.send(_list(ceiling, 1, image(5), image(6)))[-1].event == "install-applied"
    for name in ("install", "install-copy"):
        for blob in (ceiling.state_dir / "dist" / name / "blobs").iterdir():
            blob.write_bytes(b"gone")
    ceiling.pep = ceiling.open()
    beat = ceiling.pep.record("beat")
    read = _read(ceiling, beat)
    assert (read.event, read.cause, read.install.subject) == ("beat", "dist:install-lost", CEILING)
    assert len(beat) == len(normal)
    status = _status(ceiling.pep)
    assert status["install"]["frozen"] and status["install"]["lost"] == [CEILING]

    lost = _make(make, tmp_path, "lost")
    assert lost.send(_list(lost, 1, image(5), image(6)))[-1].event == "install-applied"
    for path in (lost.state_dir / "dist" / "install" / "record.json",
                 lost.state_dir / "dist" / "install-copy" / "record.json"):
        path.write_bytes(b"gone")
    lost.pep = lost.open()
    beat = lost.pep.record("beat")
    read = _read(lost, beat)
    assert (read.event, read.cause, read.install.subject) == ("beat", "dist:install-lost", "none")
    assert len(beat) == len(normal) and _status(lost.pep)["install"]["record_lost"]

    locked = _make(make, tmp_path, "locked")
    assert locked.send(_list(locked, 1, image(5), image(6)))[-1].event == "install-applied"
    (locked.state_dir / "dist" / "floor.json").write_bytes(b"gone")
    locked.pep = locked.open()
    beat = locked.pep.record("beat")
    assert _read(locked, beat).cause == "dist:floor-lost" and len(beat) == len(normal)


@MAKES
@pytest.mark.parametrize("then", ["resend", "restart"])
@pytest.mark.parametrize("applied", ["widening", "empty"])
def test_case_333_a_set_in_force_after_a_late_failed_write_makes_its_event(tmp_path, monkeypatch, make, then, applied):
    """case_333: SI8, SF4, IS12. The apply of a fallback policy that widens, or of the empty set of the fallback policy
    after one, fails at the write after its record. The set is in force, and the resend of its statement, or the next
    start, makes `install-widened` or `install-applied` once, never a beat for it. The PEP holds a ceiling first."""
    enforcement_point = _make(make, tmp_path, "pep")
    assert enforcement_point.send(_list(enforcement_point, 1, image(9)))[-1].event == "install-applied"
    pairs = enforcement_point.install_set(FALLBACK, {enforcement_point.artifact: image(9)}, 1, widens=True)
    event = "install-widened"
    if applied == "empty":
        assert enforcement_point.send(pairs)[-1].event == "install-widened"
        pairs = enforcement_point.install_set(FALLBACK, {"none": b""}, 2, replaces=canon.sha256_hex(image(9)))
        event = "install-applied"
    real = install.Installed.save_staged
    calls = {"n": 0}

    def failing(self, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:                 # the first stages the statement, the second follows the record
            raise OSError("the disk is full")
        return real(self, *args, **kwargs)
    monkeypatch.setattr(install.Installed, "save_staged", failing)
    with pytest.raises(OSError):
        enforcement_point.send(pairs)
    monkeypatch.setattr(install.Installed, "save_staged", real)
    assert (enforcement_point.pep.installed.held(FALLBACK) is not None) == (applied == "widening")
    assert enforcement_point.pep.installed.record.seqs[FALLBACK] == (1 if applied == "widening" else 2)
    enforcement_point.pep.drain()
    if then == "restart":
        enforcement_point.pep = enforcement_point.open()
        assert [one for one, _cause in _events(enforcement_point)].count(event) == 1
    else:
        assert enforcement_point.send(pairs[-1:])[-1].event == event
    assert enforcement_point.send(pairs[-1:])[-1].event == "beat"
    enforcement_point.pep = enforcement_point.open()
    assert all(one != event for one, _cause in _events(enforcement_point))


def test_case_334_a_python_provisioning_whose_file_step_fails_says_no_policy(tmp_path, monkeypatch):
    """case_334: SI7, P5. A provisioning over a committed release whose file steps fail one at a time leaves the PEP
    `no-policy`, as its runtime is withdrawn, never `active`."""
    from prismpath.onion import dir_store
    real = dir_store.DirStore.write_bytes
    for step in ("floor.json", "counter.json", "setting.json", "anchor.json"):
        enforcement_point = _dist.HostPep(tmp_path / f"pep-{step.split('.')[0]}")        # provisioned with its bounds (IS3)
        enforcement_point.commit(image(5))
        assert enforcement_point.pep.state() == "active"
        fingerprint = enforcement_point.pep.provision(enforcement_point.anchor(seq=1))

        def failing(self, name, data, _step=step):
            if name == _step:
                raise OSError("the disk is full")
            return real(self, name, data)
        monkeypatch.setattr(dir_store.DirStore, "write_bytes", failing)
        with pytest.raises(OSError):
            enforcement_point.pep.confirm(fingerprint)
        monkeypatch.setattr(dir_store.DirStore, "write_bytes", real)
        assert enforcement_point.pep.state() == "no-policy", step


@MAKES
def test_case_335_a_record_whose_counter_write_fails_is_not_sent(tmp_path, monkeypatch, make):
    """case_335: SI9, H3. The counter write of a record fails: no record is sent. After a restart every counter sent
    is above every counter sent before."""
    from prismpath.onion import dir_store
    enforcement_point = _make(make, tmp_path, "pep")
    sent = [_read(enforcement_point, one).counter for one in enforcement_point.pep.drain()]
    sent.append(_read(enforcement_point, enforcement_point.pep.record("beat")).counter)
    enforcement_point.pep.drain()
    real = dir_store.DirStore.write_bytes

    def failing(self, name, data):
        if name == "counter.json":
            raise OSError("the disk is full")
        return real(self, name, data)
    monkeypatch.setattr(dir_store.DirStore, "write_bytes", failing)
    with pytest.raises(OSError):
        enforcement_point.pep.record("beat")
    assert enforcement_point.pep.drain() == []
    monkeypatch.setattr(dir_store.DirStore, "write_bytes", real)
    enforcement_point.pep = enforcement_point.open()
    later = [_read(enforcement_point, one).counter for one in enforcement_point.pep.drain()]
    later.append(_read(enforcement_point, enforcement_point.pep.record("beat")).counter)
    assert min(later) > max(sent)


@MAKES
def test_case_343_an_anchor_with_no_install_part_never_clears_a_lost_record_or_ceiling(tmp_path, monkeypatch, make):
    """case_343: P4, CL4, SI5, IS10. An anchor with no install part is refused while the install record is lost or
    the ceiling is lost, whether or not any set is held. A release outside the ceiling stays `dist:install-lost`
    before and after a restart. A healthy PEP that holds a ceiling, and then another that replaced it at a higher
    `seq`, takes the anchor each time as on main."""
    from prismpath.distribution.pep import PepRefused
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    # 1. Held ceiling + lose both record copies + restart -> bare anchor refused, release outside ceiling refused.
    enforcement_point = _make(make, tmp_path, "lost-ceiling")
    assert enforcement_point.send(_list(enforcement_point, 1, image(5), image(7)))[-1].event == "install-applied"
    dist = enforcement_point.state_dir / "dist"
    _remove(dist / "install" / "record.json", dist / "install-copy" / "record.json")
    enforcement_point.pep = enforcement_point.open()
    assert enforcement_point.pep.installed.record_lost and enforcement_point.pep.installed.ceiling_lost
    bare = enforcement_point.anchor(keys=[])
    with pytest.raises(PepRefused, match="target-mismatch"):
        enforcement_point.pep.provision(bare)
    assert enforcement_point.pep.installed.record_lost and enforcement_point.pep.installed.ceiling_lost
    assert _read(enforcement_point, enforcement_point.stage(image(6), 1)).cause == "dist:install-lost"
    enforcement_point.pep = enforcement_point.open()
    assert _read(enforcement_point, enforcement_point.stage(image(6), 1)).cause == "dist:install-lost"

    # 2. Lost record with no ceiling ever held -> bare anchor still refused while record is lost.
    no_ceil = _make(make, tmp_path, "lost-no-ceiling")
    dist2 = no_ceil.state_dir / "dist"
    _remove(dist2 / "install" / "record.json", dist2 / "install-copy" / "record.json")
    no_ceil.pep = no_ceil.open()
    assert no_ceil.pep.installed.record_lost and not no_ceil.pep.installed.ceiling_lost
    with pytest.raises(PepRefused, match="target-mismatch"):
        no_ceil.pep.provision(no_ceil.anchor(keys=[]))

    # 3. Wiped dist/ with a second medium witness holding a ceiling (SI3.4: the record is not lost, the ceiling is).
    wiped = _make(make, tmp_path, "wiped-dist", install_copy=tmp_path / "second-medium")
    assert wiped.send(_list(wiped, 1, image(5), image(7)))[-1].event == "install-applied"
    _remove(wiped.state_dir / "dist")
    wiped.pep = _reopen(wiped)
    assert not wiped.pep.provisioned and not wiped.pep.installed.record_lost and wiped.pep.installed.ceiling_lost
    with pytest.raises(PepRefused, match="target-mismatch"):
        wiped.pep.provision(wiped.anchor(keys=[]))

    # 4. An intact record holding a ceiling, then one whose ceiling was replaced at a higher seq: the anchor is taken
    # (P4). A ceiling is never withdrawn (IS6).
    intact = _make(make, tmp_path, "intact-ceiling")
    assert intact.send(_list(intact, 1, image(5), image(7)))[-1].event == "install-applied"
    assert _read(intact, intact.pep.confirm(intact.pep.provision(intact.anchor(keys=[])))).event == "provisioned"
    assert intact.pep.installed.held(CEILING) is not None and not intact.pep.installed.ceiling_lost
    assert intact.send(_list(intact, 2, image(5)))[-1].event == "install-applied"
    assert intact.pep.installed.floors()[CEILING] == 2
    assert _read(intact, intact.pep.confirm(intact.pep.provision(intact.anchor(keys=[])))).event == "provisioned"

    # 5. Control: fresh PEP with no ceiling and intact record still accepts a bare anchor (P4).
    fresh = _make(make, tmp_path, "fresh-control")
    assert _read(fresh, fresh.pep.confirm(fresh.pep.provision(fresh.anchor(keys=[])))).event == "provisioned"
