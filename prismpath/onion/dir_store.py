# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The directory adapter of the `StateStore` port: whole canon/2 documents and content addressed blobs in one
directory, each write synced. A document is written to a temporary file, synced and renamed, and then the directory
is synced so the rename survives a crash. `tests/test_state_store.py` counts those syncs and pins them."""
from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Iterable, Iterator, Optional

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.kinds import Refused

try:
    import fcntl
except ImportError:                                     # pragma: no cover - Windows
    fcntl = None


PRIVATE_DIR, PRIVATE_FILE = 0o700, 0o600          # SI6: a store is its owner's alone


def make_private_dirs(path: str) -> None:
    """Make `path` and the directories above it that do not exist yet, each owner only (SI6). A directory that is
    there already keeps its mode, so a start can still see one that others could write."""
    path = os.path.abspath(path)
    missing = []
    while path and not os.path.isdir(path):
        missing.append(path)
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    for one in reversed(missing):
        try:
            os.mkdir(one, PRIVATE_DIR)
        except FileExistsError:
            continue
        if os.name != "nt":
            os.chmod(one, PRIVATE_DIR)


def _private_file(path: str) -> None:
    """SI6: a file of the store is its owner's alone. Its directory is already, so this is the second guard."""
    if os.name != "nt":
        os.chmod(path, PRIVATE_FILE)


class DirStore:
    def __init__(self, directory: str):
        self.dir = directory
        self.blobs = os.path.join(directory, "blobs")
        make_private_dirs(self.blobs)

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def exists(self, name: str) -> bool:
        return os.path.exists(self.path(name))

    def read_bytes(self, name: str) -> Optional[bytes]:
        """The bytes of `name`, None when it is not there. Another failure to read raises, so that a file that
        cannot be read is never taken for one that was never written."""
        try:
            with open(self.path(name), "rb") as handle:
                return handle.read()
        except FileNotFoundError:
            return None

    def read(self, name: str, form: str) -> dict:
        """The document `name` of format `form`, or `Refused` when it is missing or does not read."""
        try:
            raw = self.read_bytes(name)
        except OSError:
            raw = None
        if raw is None:
            raise Refused(kinds.BAD_FORMAT, f"{name} cannot be read")
        doc = kinds.load_canonical(raw, name)
        if not isinstance(doc, dict) or doc.get("format") != form or doc.get(canon.ENCODING_KEY) != canon.CANON2:
            raise Refused(kinds.BAD_FORMAT, f"{name} is not {form}")
        return doc

    def write(self, name: str, form: str, doc: dict) -> None:
        self.write_bytes(name, canon.canon2_bytes({**doc, "format": form, canon.ENCODING_KEY: canon.CANON2}))

    def write_bytes(self, name: str, data: bytes) -> None:
        canon.atomic_write_bytes(self.path(name), data)
        _private_file(self.path(name))
        canon.fsync_dir(self.dir)

    def remove(self, name: str) -> None:
        try:
            os.remove(self.path(name))
        except FileNotFoundError:
            return
        canon.fsync_dir(self.dir)

    def put(self, data: bytes) -> str:
        name = canon.sha256_hex(data)
        path = os.path.join(self.blobs, name)
        if not os.path.exists(path) or self.get(name) is None:
            canon.atomic_write_bytes(path, data)
            _private_file(path)
            canon.fsync_dir(self.blobs)
        return name

    def get(self, name: str) -> Optional[bytes]:
        """The blob `name`, or None when it is missing or its bytes are not its name's."""
        try:
            with open(os.path.join(self.blobs, name), "rb") as handle:
                data = handle.read()
        except OSError:
            return None
        return data if canon.sha256_hex(data) == name else None

    def blob_path(self, name: str) -> str:
        return os.path.join(self.blobs, name)

    def keep_only(self, names: Iterable[str]) -> None:
        """Remove every blob not in `names`. A removal that fails leaves a file nothing reads."""
        keep = set(names)
        removed = False
        for name in os.listdir(self.blobs):
            if name not in keep:
                try:
                    os.remove(os.path.join(self.blobs, name))
                    removed = True
                except OSError:
                    pass
        if removed:
            canon.fsync_dir(self.blobs)

    @contextmanager
    def locked(self) -> Iterator[None]:
        """The directory's exclusive lock (`lock` in the directory), shared by every process over it. It is not
        reentrant. Where there is no `fcntl` it raises, as the run journal does, and never runs unlocked."""
        if fcntl is None:
            raise RuntimeError("this platform has no fcntl, so the state directory's lock cannot be taken and a "
                               "second process could overwrite what this one saves")
        with open(self.path("lock"), "a+b") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)
