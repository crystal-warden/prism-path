# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""A start's read of the durable state of an enforcement point (`prismpath.distribution.pep` lists the files). It
fills the state groups of `prismpath.distribution.pep_state` from the store and answers, by what it could not read,
whether the PEP is locked (Q5) or has lost an install set (IS10). It writes nothing but the audit line of an active
record it could not restore."""
from __future__ import annotations

import os
from typing import Callable, Optional

from prismpath.distribution import install, kinds, reconcile
from prismpath.distribution.kinds import Refused
from prismpath.distribution.pep_release import (
    ACTIVE_RECORD_FORMAT,
    COUNTER_RECORD_FORMAT,
    FLOOR_RECORD_FORMAT,
    PENDING_RECORD_FORMAT,
    STAGED_RELEASE_FORMAT,
    TRUST_FILE,
    Release,
    load_trust,
    read_release,
    stored_anchor_bytes,
)
from prismpath.distribution.pep_fresh import FreshStatements
from prismpath.distribution.pep_state import (
    Freshness, InstallHealth, Reconciliation, Releases, Standing, current_time)
from prismpath.distribution.trust import read_anchor
from prismpath.distribution.verify import Floor


def load_state(*, store, directory: str, installed, adapter, audit, clock: Callable[[], int], reads_meta: bool,
               standing: Standing, releases: Releases, freshness: Freshness, reconciliation: Reconciliation,
               health: InstallHealth, fresh_statements: FreshStatements) -> None:
    """Read what the store holds into the groups, which a new PEP hands over holding their defaults. A state that
    cannot be read locks the PEP and ends the read there (Q5)."""
    standing.provisioned = store.exists("anchor.json")
    if not standing.provisioned:
        # P1: nothing to believe yet but a witness on the second medium, whose floors and marks a provisioning
        # keeps (SI3 item 4, SI5)
        installed.read_witness()
        installed.ceiling_lost = installed.witness is not None and installed.marks["ceiling"]
        return
    health.lost = installed.load()                               # apart from the store Q5 can lose (IS10)
    if installed.hold_domain(install.domain_sha256(adapter)):
        health.lost = []                                         # P4, CL4: a record of another domain holds no set
    standing.trust = load_trust(store, os.path.join(directory, TRUST_FILE))

    def release_of(doc: Optional[dict]) -> Optional[Release]:
        return read_release(store, standing.trust, reads_meta, doc)

    try:                                                         # H3: the counter is kept apart from the floor
        counter = store.read("counter.json", COUNTER_RECORD_FORMAT)["counter"]
        if not kinds.is_int(counter, 0, 2 ** 64 - 1):
            raise Refused(kinds.BAD_FORMAT, "counter.json")
        standing.counter = counter
    except (Refused, KeyError, TypeError):
        # A counter that cannot be read must still never repeat: the PEP locks, and its records count on
        # from its time in microseconds, above any counter it can have sent one record at a time.
        standing.counter, standing.locked = current_time(clock, standing.trust) * 1_000_000, True
    try:
        anchor = read_anchor(stored_anchor_bytes(store, "anchor.json"))
        standing.stream, freshness.fresh = anchor.stream, anchor.fresh
        floor = store.read("floor.json", FLOOR_RECORD_FORMAT)
        if floor["stream"] != standing.stream or not kinds.is_int(floor["seq"], 0, kinds.MAX_SEQ):
            raise Refused(kinds.BAD_FORMAT, "floor.json")
        standing.floor = Floor(floor["seq"], frozenset(floor["ids"]))
    except (OSError, Refused, KeyError, TypeError):
        standing.locked = True                                   # Q5
    if standing.locked:
        return
    if store.exists("active.json"):
        try:
            doc = store.read("active.json", ACTIVE_RECORD_FORMAT)
            releases.active = release_of(doc["release"])
            releases.previous = release_of(doc["previous"])
        except (Refused, KeyError, TypeError) as refused:
            releases.active = releases.previous = None
            audit.append("distribution", "active_unreadable", {"reason": str(refused), "result": "not_restored"})
    if store.exists("staged.json"):
        try:
            releases.staged = release_of(store.read("staged.json", STAGED_RELEASE_FORMAT)["release"])
        except (Refused, KeyError, TypeError):
            releases.staged = None
    if store.exists("pending.json"):
        try:
            releases.pending = store.read("pending.json", PENDING_RECORD_FORMAT)
        except Refused:
            releases.pending = {"op": "unknown", "release": None}
    (reconciliation.reconcile_since, reconciliation.reconcile_timed_out, reconciliation.reconcile_errors,
     reconciliation.contained) = reconcile.load_state(store)
    reconciliation.contained = reconcile.finish_leaving_contained(store, reconciliation.contained,
                                                                  releases.active is not None)
    freshness.kept = fresh_statements.read_kept()
