# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The controller statement part of an enforcement point (spec-policy-distribution.md, H9, H15, H16). It takes the
epoch id of a statement that verifies, keeps the latest fresh statement durably and answers whether freshness ran
out. It reads and writes the standing and the freshness groups it is given and the store's `fresh.json`, and nothing
else of the PEP."""
from __future__ import annotations

from dataclasses import replace
from typing import Callable, Optional

from prismpath.distribution import kinds, state_record
from prismpath.distribution import statement as statements
from prismpath.distribution.kinds import Refused
from prismpath.distribution.pep_release import FRESH_STATEMENT_FORMAT, save_trust
from prismpath.distribution.pep_state import Freshness, Standing
from prismpath.distribution.verify import SKEW
from prismpath.ports.store import StateStore


class FreshStatements:
    """`time` answers the PEP's time (T1), `reported_floor` the floor V8 holds (R4) and `has_clock` is false for a PEP
    with no real time clock (T2, T3)."""

    def __init__(self, standing: Standing, freshness: Freshness, store: StateStore, *, time: Callable[[], int],
                 reported_floor: Callable[[], int], has_clock: bool):
        self.standing, self.freshness, self.store = standing, freshness, store
        self.time, self.reported_floor, self.has_clock = time, reported_floor, has_clock

    def take(self, data: bytes) -> bool:
        """H9: take the epoch id of a controller statement that reads, names this PEP's stream, verifies under the
        controller key the trust store holds (not revoked, K6) and carries the key sequence the store holds for it,
        when that id is above the one held. Any other statement changes nothing and sends no record. Where
        freshness is on (H16), a statement that passes those checks may also give freshness. Returns whether the
        epoch id was taken. A statement changes nothing but the epoch id, the kept fresh statement and, once per
        start on a PEP with no clock, the time floor."""
        standing, freshness = self.standing, self.freshness
        if not standing.provisioned or standing.locked or not standing.trust.readable or not standing.stream:
            return False
        read = statements.verify(data, standing.trust.controller_public())
        if (read is None or read.stream != state_record.stream_prefix(standing.stream)
                or read.key_seq != standing.trust.key_seq):
            return False
        taken = read.epoch > freshness.epoch
        if taken:
            freshness.epoch = read.epoch                              # H9: never lowered
        if freshness.fresh:
            self._freshen(read, bytes(data))
        return taken

    def _freshen(self, read: "statements.Statement", data: bytes) -> None:
        """H16: a fresh statement has `fresh` 1, a trust sequence not below the PEP's, a stream seq not below its
        floor, an `expires` later than the kept one's and at most `fresh` plus SKEW ahead of the PEP's time. A PEP
        with no clock takes, from the first statement after each start that passes every other check, its
        `expires` less `fresh` as a raise of its time floor (T1). The latest fresh statement is kept durably,
        written before it counts, and a newer one is written only when the kept one has used half its life. An
        `expires` past what a canon/2 document holds exactly gives no freshness and no time, as in Rust and the C core."""
        standing, freshness = self.standing, self.freshness
        if (not read.fresh or read.expires > kinds.MAX_SEQ or read.trust_seq < standing.trust.trust_seq
                or read.stream_seq < self.reported_floor()):
            return                                                    # past what canon/2 holds: no freshness, no time
        kept = freshness.kept
        if kept is not None and read.expires <= kept["expires"]:
            return
        if not self.has_clock and not freshness.time_taken:
            floor = read.expires - freshness.fresh
            if floor > standing.trust.time_floor:
                standing.trust = save_trust(self.store, replace(standing.trust, time_floor=floor))
            freshness.time_taken = True                               # once per start, and only once it is written
        time = self.time()
        if read.expires - time > freshness.fresh + SKEW:
            return
        if kept is not None and time - kept["at"] < (kept["expires"] - kept["at"]) / 2:
            return                                                    # the kept one has not used half its life
        kept = {"statement": data.hex(), "expires": read.expires, "at": time}
        self.store.write("fresh.json", FRESH_STATEMENT_FORMAT, dict(kept))
        freshness.kept = kept                                         # held once it is written

    def read_kept(self) -> Optional[dict]:
        """The kept fresh statement (H16), or None. One that does not read is none, so the PEP lapses at its next
        statement's lapse rather than on a file it cannot trust; it is checked again under the controller key."""
        if not self.freshness.fresh or not self.store.exists("fresh.json"):
            return None
        try:
            doc = self.store.read("fresh.json", FRESH_STATEMENT_FORMAT)
            read = statements.verify(bytes.fromhex(doc["statement"]), self.standing.trust.controller_public())
            if read is None or read.expires != doc["expires"] or not kinds.is_int(doc["at"], 0, 2 ** 64 - 1):
                return None
            return {"statement": doc["statement"], "expires": doc["expires"], "at": doc["at"]}
        except (Refused, KeyError, TypeError, ValueError):
            return None

    def stale(self) -> bool:
        """H16: freshness is on and the PEP's time passed the kept statement's `expires` plus SKEW."""
        return bool(self.freshness.fresh) and self.freshness.kept is not None and self.time() > self.freshness.kept["expires"] + SKEW
