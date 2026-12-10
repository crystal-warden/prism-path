# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The `ReceiptJournal` port: where an enforcement point writes the receipt of a decision before it acts.

A journal holds one session's receipts in order, each a `prismpath.core-receipt/1` of a reading and the verdict the
policy gave it. `append` returns the receipt's index only once the line is durable, and with `expect` it refuses
(`RunStale`) when the journal holds another number of receipts than the decision was made against, which is how a
parallel call that appended first is noticed. `snapshot` is the count and the lines, `seal` signs the root over
every receipt so far, and `verify` checks a run against the pinned keys. A `ReceiptStore` holds the journals of
one root by session id.

The adapter is the file journal in `prismpath.ledgers.run_store` (`Run` and `RunStore`). The governor
(`prismpath.onion.governor`) is the one caller that decides and appends.

A `SessionFold` is what a target kind counts over its own journal lines, so that a decision which reads the
session's history reads only the lines since the last count. The journal keeps the counts in its validated-prefix
record and never reads their meaning. The agent's fold is `prismpath.reading.session_state.FOLD`.
"""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Protocol, Tuple, runtime_checkable

if TYPE_CHECKING:
    from prismpath.ledgers.run_store import Extras


@runtime_checkable
class SessionFold(Protocol):
    zero: Mapping[str, int]         # the counts of a session with no receipt

    def step(self, counts: Mapping[str, int], entry: Mapping[str, Any]) -> Dict[str, int]:
        """The counts after one more journal line. Raises when the line cannot be counted, which leaves them unknown."""
        ...

    def valid(self, counts: Any) -> bool:
        """Whether a recorded value is shaped like this fold's counts."""
        ...


@runtime_checkable
class ReceiptJournal(Protocol):
    session: str

    def append(self, reading: bytes, verdict: Dict[str, Any], decider: str = ...,
               extras: "Extras" = ..., expect: Optional[int] = None) -> int:
        """Write the receipt of one decided reading, durably, and return its index. `RunStale` when `expect` is
        given and the journal holds another number of receipts."""
        ...

    def snapshot(self) -> Tuple[int, List[Dict[str, Any]]]:
        """How many receipts the journal holds, and every line, validated."""
        ...

    def seal(self, keys: Path, time_us: Optional[int] = None, decider: str = ...) -> Dict[str, Any]:
        """Sign the root over every receipt so far and return the manifest."""
        ...

    def verify(self, keys: Path, oracle: Any = None, replay: Any = None, seal: bool = True) -> Dict[str, Any]:
        """Check the sealed run against the pinned keys, every receipt replayed."""
        ...


@runtime_checkable
class ReceiptStore(Protocol):
    def open(self, session: str, image: bytes) -> ReceiptJournal:
        """The journal of `session`, begun with `image` when new."""
        ...

    def get(self, session: str) -> ReceiptJournal:
        """The journal of `session`, which must exist."""
        ...

    def runs(self) -> List[ReceiptJournal]:
        """Every journal of the store."""
        ...
