# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The state store port. Both adapters answer the same contract, and the directory store's syncs are counted and
pinned, so a refactor that drops an fsync or a directory sync fails here and not in a crash nobody saw. The
counts were measured on the store as it was before it moved out of `distribution/pep.py`."""
import os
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
    inside, order = threading.Event(), []

    def other():
        with store.locked():
            order.append("other")

    with store.locked():
        thread = threading.Thread(target=other)
        thread.start()
        inside.wait(0.2)
        order.append("first")
    thread.join(5)
    assert order == ["first", "other"]


# ---------------------------------------------------------------- the syncs of the directory store, pinned

def test_each_directory_store_write_is_synced_as_it_always_was(tmp_path, syncs):
    held = DirStore(str(tmp_path / "dist"))
    expect = [
        ("write", lambda: held.write("a.json", FORM, {"x": 1}), (1, 1)),
        ("write_bytes", lambda: held.write_bytes("b", b"x"), (1, 1)),
        ("write_bytes without the directory", lambda: held.write_bytes("c", b"x", sync_dir=False), (1, 0)),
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
    counts, point = _measure(syncs, lambda: _dist.HostPep(tmp_path))
    assert counts == (12, 9), "provisioning"
    assert _measure(syncs, lambda: point.commit(_dist.image(5), seq=1))[0] == (26, 20), "first commit"
    assert _measure(syncs, lambda: point.commit(_dist.image(7), seq=2))[0] == (23, 19), "second commit"
