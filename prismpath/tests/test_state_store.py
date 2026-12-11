# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The state store port. Both adapters answer the same contract, and the directory store's syncs are counted and
pinned, so a refactor that drops an fsync or a directory sync fails here and not in a crash nobody saw. The
counts were measured on the store as it was before it moved out of `distribution/pep.py`."""
import os
import re
import stat
import threading

import pytest

pytest.importorskip("cryptography")

from prismpath import canon  # noqa: E402
from prismpath.distribution import kinds  # noqa: E402
from prismpath.distribution.controller import Controller  # noqa: E402
from prismpath.onion.dir_store import DirStore  # noqa: E402
from prismpath.onion.memory_store import MemoryStore  # noqa: E402
from prismpath.ports.store import StateStore  # noqa: E402
from prismpath.tests import _dist  # noqa: E402

FORM = "prismpath.test-document/1"


@pytest.fixture
def syncs(monkeypatch):
    """Every os.fsync, counted apart as a file's or a directory's."""
    counts = {"file": 0, "dir": 0}
    real = os.fsync

    def counting(descriptor):
        counts["dir" if stat.S_ISDIR(os.fstat(descriptor).st_mode) else "file"] += 1
        return real(descriptor)

    monkeypatch.setattr(os, "fsync", counting)
    return counts


@pytest.fixture
def ops(monkeypatch):
    """The ordered fsync (by the path behind the descriptor) and replace calls, as ("fsync", "dir/name") and
    ("replace", "dir/from", "dir/to") with the last directory and the file name only."""
    seq = []
    real_sync, real_replace = os.fsync, os.replace

    def short(path):
        parts = os.fspath(path).split(os.sep)
        # a temporary name is unique per write (process id and a token), so it is read as `.tmp`
        return re.sub(r"\.\d+\.[0-9a-f]{8}\.tmp$", ".tmp", "/".join(parts[-2:]))

    def fsync(descriptor):
        seq.append(("fsync", short(os.readlink(f"/proc/self/fd/{descriptor}"))))
        return real_sync(descriptor)

    def replace(source, target, *rest, **more):
        seq.append(("replace", short(source), short(target)))
        return real_replace(source, target, *rest, **more)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return seq


def _measure(counts, action):
    counts["file"] = counts["dir"] = 0
    result = action()
    return (counts["file"], counts["dir"]), result


@pytest.fixture(params=("directory", "memory"))
def store(request, tmp_path):
    return DirStore(str(tmp_path / "dist")) if request.param == "directory" else MemoryStore()


# ---------------------------------------------------------------- the contract, on both adapters

def test_both_stores_are_state_stores(tmp_path):
    assert isinstance(DirStore(str(tmp_path / "a")), StateStore) and isinstance(MemoryStore(), StateStore)


def test_a_document_reads_back_in_its_format_and_no_other(store):
    store.write("a.json", FORM, {"x": 1})
    assert store.exists("a.json") and store.read("a.json", FORM)["x"] == 1
    with pytest.raises(kinds.Refused) as refused:
        store.read("a.json", "prismpath.other/1")
    assert refused.value.cause == kinds.BAD_FORMAT
    with pytest.raises(kinds.Refused):
        store.read("missing.json", FORM)


def test_bytes_are_kept_as_written_and_removal_of_nothing_is_quiet(store):
    assert store.read_bytes("b") is None
    store.write_bytes("b", b"raw")
    assert store.read_bytes("b") == b"raw"
    store.remove("b")
    store.remove("b")
    assert not store.exists("b") and store.read_bytes("b") is None


def test_a_blob_is_named_by_its_hash_and_kept_only_when_listed(store):
    first, second = store.put(b"one"), store.put(b"two")
    assert first == canon.sha256_hex(b"one") and store.put(b"one") == first
    assert store.get(first) == b"one" and store.get("0" * 64) is None
    with open(store.blob_path(first), "rb") as handle:
        assert handle.read() == b"one"
    store.keep_only([first])
    assert store.get(first) == b"one" and store.get(second) is None


def test_a_blob_whose_bytes_are_not_its_name_is_missing(tmp_path):
    held = DirStore(str(tmp_path / "dist"))
    name = held.put(b"one")
    with open(held.blob_path(name), "wb") as handle:
        handle.write(b"torn")
    assert held.get(name) is None
    assert held.put(b"one") == name and held.get(name) == b"one"        # put writes it again


def test_the_lock_is_exclusive(store):
    asking, order = threading.Event(), []

    def other():
        asking.set()
        with store.locked():
            order.append("other")

    with store.locked():
        thread = threading.Thread(target=other)
        thread.start()
        assert asking.wait(5)
        order.append("first")
    thread.join(5)
    assert order == ["first", "other"]


# ---------------------------------------------------------------- the syncs of the directory store, pinned

def test_each_directory_store_write_is_synced_as_it_always_was(tmp_path, syncs):
    held = DirStore(str(tmp_path / "dist"))
    expect = [
        ("write", lambda: held.write("a.json", FORM, {"x": 1}), (1, 1)),
        ("write_bytes", lambda: held.write_bytes("b", b"x"), (1, 1)),
        ("remove", lambda: held.remove("b"), (0, 1)),
        ("remove of nothing", lambda: held.remove("nothing"), (0, 0)),
        ("put of a new blob", lambda: held.put(b"blob one"), (1, 1)),
        ("put of a blob held", lambda: held.put(b"blob one"), (0, 0)),
    ]
    for label, action, counts in expect:
        assert _measure(syncs, action)[0] == counts, label
    keep = canon.sha256_hex(b"blob one")
    held.put(b"blob two")
    assert _measure(syncs, lambda: held.keep_only([keep]))[0] == (0, 1), "keep_only that removes"
    assert _measure(syncs, lambda: held.keep_only([keep]))[0] == (0, 0), "keep_only that removes nothing"


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="the order is read from /proc")
def test_each_directory_store_write_syncs_in_order_and_on_the_right_directory(tmp_path, ops):
    """The file is synced before the rename, and the directory that holds the name after it."""
    held = DirStore(str(tmp_path / "dist"))
    cases = [
        ("write", lambda: held.write("a.json", FORM, {"x": 1}),
         [("fsync", "dist/a.json.tmp"), ("replace", "dist/a.json.tmp", "dist/a.json"), ("fsync", "tmp0/dist")]),
        ("write_bytes", lambda: held.write_bytes("b", b"x"),
         [("fsync", "dist/b.tmp"), ("replace", "dist/b.tmp", "dist/b"), ("fsync", "tmp0/dist")]),
        ("remove", lambda: held.remove("b"), [("fsync", "tmp0/dist")]),
    ]
    name = canon.sha256_hex(b"blob")
    cases.append(("put", lambda: held.put(b"blob"),
                  [("fsync", f"blobs/{name}.tmp"), ("replace", f"blobs/{name}.tmp", f"blobs/{name}"),
                   ("fsync", "dist/blobs")]))
    for label, action, expect in cases:
        ops.clear()
        action()
        # the directory's own name is the pytest temp directory's, so compare the last part only
        got = [tuple(part.replace(os.path.basename(str(tmp_path)), "tmp0") for part in one) for one in ops]
        assert got == expect, label


def test_the_directory_lock_refuses_where_there_is_no_fcntl(tmp_path, monkeypatch):
    from prismpath.onion import dir_store
    monkeypatch.setattr(dir_store, "fcntl", None)
    with pytest.raises(RuntimeError):
        with DirStore(str(tmp_path / "dist")).locked():
            pytest.fail("ran unlocked")


def test_a_nested_lock_is_not_granted_on_either_store(store):
    with store.locked():
        other = threading.Thread(target=lambda: store.locked().__enter__(), daemon=True)
        other.start()
        other.join(0.3)
        assert other.is_alive(), "a second hold of the lock must wait"


def test_the_memory_store_syncs_nothing(syncs):
    held = MemoryStore()
    held.write("a.json", FORM, {"x": 1})
    held.put(b"blob")
    held.remove("a.json")
    assert syncs == {"file": 0, "dir": 0}


def test_the_controller_saves_with_one_file_sync_and_one_directory_sync(tmp_path, syncs):
    controller = Controller(str(tmp_path / "controller"), _dist.instance_key("C"), clock=lambda: 1000)
    assert _measure(syncs, controller.save)[0] == (1, 1)

    def locked():
        with controller.locked():
            pass

    assert _measure(syncs, locked)[0] == (1, 1)                       # the lock itself syncs nothing, the save does


def test_a_whole_life_of_a_pep_syncs_as_it_always_did(tmp_path, syncs):
    """Provisioning and two commits on a host PEP, every write of the PEP counted together (documents, blobs,
    the trust store, the audit log, the host's own files)."""
    # SI2, SI4: provisioning writes the witness in two copies, twice, and the first commit marks the stream in it
    assert _measure(syncs, lambda: _dist.HostPep(tmp_path / "bare", bounds=False))[0] == (16, 14), "provisioning"
    # IS3: the ceiling a PEP needs before any release, brought with the anchor, adds the writes of its apply
    counts, enforcement_point = _measure(syncs, lambda: _dist.HostPep(tmp_path / "bounded"))
    assert counts == (45, 39), "provisioning with the ceiling"
    assert _measure(syncs, lambda: enforcement_point.commit(_dist.image(5), seq=1))[0] == (28, 23), "first commit"
    assert _measure(syncs, lambda: enforcement_point.commit(_dist.image(7), seq=2))[0] == (23, 19), "second commit"


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="the order is read from /proc")
def test_a_trust_store_save_syncs_its_rename_so_a_crash_keeps_the_new_time_floor(tmp_path, ops):
    """T1: the time floor only rises. Both ways the trust store is written sync the directory after the rename, so a
    crash after the save returns cannot bring back an older trust.json with a lower floor."""
    from prismpath.distribution.pep import save_trust
    from prismpath.distribution.trust import TrustStore
    held = DirStore(str(tmp_path / "dist"))
    trust = TrustStore.with_keys([bytes(32)])
    ops.clear()
    save_trust(held, trust)
    assert ops == [("fsync", "dist/trust.json.tmp"), ("replace", "dist/trust.json.tmp", "dist/trust.json"),
                   ("fsync", f"{tmp_path.name}/dist")]
    ops.clear()
    trust.save(str(tmp_path / "dist" / "trust.json"))
    assert ops == [("fsync", "dist/trust.json.tmp"), ("replace", "dist/trust.json.tmp", "dist/trust.json"),
                   ("fsync", f"{tmp_path.name}/dist")]


def test_an_atomic_write_replaces_the_target_whole_with_a_temp_name_of_its_own_and_leaves_none_behind(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    seen = []
    real_replace = os.replace
    monkeypatch.setattr(os, "replace", lambda source, to, *a, **k: (seen.append(os.fspath(source)), real_replace(source, to, *a, **k))[1])
    canon.atomic_write_bytes(target, b"one")
    canon.atomic_write_bytes(target, b"two", mode=0o600)
    canon.atomic_write(target, "three")
    assert target.read_bytes() == b"three"
    assert sorted(os.listdir(tmp_path)) == ["state.json"], "no temporary file is left"
    assert len(set(seen)) == 3 and all(name.endswith(".tmp") and f".{os.getpid()}." in name for name in seen)


def test_a_failed_atomic_write_keeps_the_old_file_and_removes_its_temp_file(tmp_path, monkeypatch):
    target = tmp_path / "state.json"
    canon.atomic_write_bytes(target, b"old")

    def refuse(source, to, *a, **k):
        raise OSError("disk gone")
    monkeypatch.setattr(os, "replace", refuse)
    for write in (lambda: canon.atomic_write_bytes(target, b"new"), lambda: canon.atomic_write(target, "new")):
        with pytest.raises(OSError):
            write()
    assert target.read_bytes() == b"old" and sorted(os.listdir(tmp_path)) == ["state.json"]
