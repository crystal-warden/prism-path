# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The memory adapter of the `StateStore` port: documents and blobs in dictionaries, for tests. Handing one
`MemoryStore` to a second enforcement point stands for a restart over the same state. It keeps nothing past the
process, so it is never a production store. A dictionary cannot tear, so a memory case shows only that the code's
ordering does not depend on a directory. Every crash case run on a memory store needs a directory twin. The lock is
not reentrant, as the directory's is not, so a nested `locked()` hangs here as it would on disk."""
from __future__ import annotations

import os
import tempfile
import threading
from contextlib import contextmanager
from typing import Dict, Iterable, Iterator, Optional

from prismpath import canon
from prismpath.distribution import kinds
from prismpath.distribution.kinds import Refused


class MemoryStore:
    def __init__(self):
        self.documents: Dict[str, bytes] = {}
        self.blobs: Dict[str, bytes] = {}
        self._lock = threading.Lock()
        self._files: Optional[tempfile.TemporaryDirectory] = None

    def exists(self, name: str) -> bool:
        return name in self.documents

    def read_bytes(self, name: str) -> Optional[bytes]:
        return self.documents.get(name)

    def read(self, name: str, form: str) -> dict:
        raw = self.documents.get(name)
        if raw is None:
            raise Refused(kinds.BAD_FORMAT, f"{name} cannot be read")
        doc = kinds.load_canonical(raw, name)
        if not isinstance(doc, dict) or doc.get("format") != form or doc.get(canon.ENCODING_KEY) != canon.CANON2:
            raise Refused(kinds.BAD_FORMAT, f"{name} is not {form}")
        return doc

    def write(self, name: str, form: str, doc: dict) -> None:
        self.write_bytes(name, canon.canon2_bytes({**doc, "format": form, canon.ENCODING_KEY: canon.CANON2}))

    def write_bytes(self, name: str, data: bytes, *, sync_dir: bool = True) -> None:
        self.documents[name] = bytes(data)

    def remove(self, name: str) -> None:
        self.documents.pop(name, None)

    def put(self, data: bytes) -> str:
        name = canon.sha256_hex(data)
        if self.get(name) is None:
            self.blobs[name] = bytes(data)
        return name

    def get(self, name: str) -> Optional[bytes]:
        data = self.blobs.get(name)
        return data if data is not None and canon.sha256_hex(data) == name else None

    def blob_path(self, name: str) -> str:
        """A file holding the blob, made when asked for, since a runtime that reads files cannot read a dictionary."""
        if self._files is None:
            self._files = tempfile.TemporaryDirectory(prefix="prismpath-memory-store-")
        path = os.path.join(self._files.name, name)
        data = self.blobs.get(name)
        if data is not None and not os.path.exists(path):
            with open(path, "wb") as handle:
                handle.write(data)
        return path

    def keep_only(self, names: Iterable[str]) -> None:
        keep = set(names)
        for name in [one for one in self.blobs if one not in keep]:
            del self.blobs[name]
            if self._files is not None:
                try:
                    os.remove(os.path.join(self._files.name, name))
                except OSError:
                    pass

    @contextmanager
    def locked(self) -> Iterator[None]:
        with self._lock:
            yield
