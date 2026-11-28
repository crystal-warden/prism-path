# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The `StateStore` port: where a policy enforcement point keeps what must survive a restart.

A store holds whole named documents (canon/2 documents of a stated format, or raw bytes) and content addressed
blobs, and it hands out the one lock that serialises the processes sharing it. Every write is durable before it
returns, and a write is atomic: a reader sees the old document or the new one, never a torn one. A store that
cannot promise that is not an adapter of this port.

The adapters are in `prismpath.onion.dir_store` (a directory, each write synced) and
`prismpath.onion.memory_store` (a dictionary, for tests and for a restart simulated by handing one store to two
enforcement points). Both answer the same crash recovery tests.
"""
from __future__ import annotations

from typing import ContextManager, Iterable, Optional, Protocol, runtime_checkable


@runtime_checkable
class StateStore(Protocol):
    def exists(self, name: str) -> bool:
        """True when the document `name` is held."""
        ...

    def read(self, name: str, form: str) -> dict:
        """The canon/2 document `name` of format `form`. `Refused(dist:bad-format)` when it is missing, does not
        read, or is another format."""
        ...

    def read_bytes(self, name: str) -> Optional[bytes]:
        """The bytes of `name` as written, or None when it is missing."""
        ...

    def write(self, name: str, form: str, doc: dict) -> None:
        """Replace `name` with `doc` as a canon/2 document of format `form`, atomically and synced."""
        ...

    def write_bytes(self, name: str, data: bytes, *, sync_dir: bool = True) -> None:
        """Replace `name` with `data`, atomically and synced. `sync_dir` False leaves the rename itself to the
        next directory sync, as the trust store's own writes always did."""
        ...

    def remove(self, name: str) -> None:
        """Remove `name`. Removing what is not there is not an error."""
        ...

    def put(self, data: bytes) -> str:
        """Keep `data` as a blob named by its sha256 hex, and answer the name."""
        ...

    def get(self, name: str) -> Optional[bytes]:
        """The blob `name`, or None when it is missing or its bytes are not its name's."""
        ...

    def blob_path(self, name: str) -> str:
        """A file path a runtime that reads files can open the blob `name` at."""
        ...

    def keep_only(self, names: Iterable[str]) -> None:
        """Remove every blob not in `names`. A removal that fails leaves a blob nothing reads."""
        ...

    def locked(self) -> ContextManager[None]:
        """Hold the store's lock, across threads and processes sharing it."""
        ...
