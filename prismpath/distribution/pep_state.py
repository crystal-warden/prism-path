# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""What an enforcement point holds in memory, in the small groups it forms. The machine (`prismpath.distribution.pep`)
owns one of each and hands a part the group it needs, so a part reads and writes the state it names and no other.

Each group is a plain record with no behaviour. The durable files they are read from and written to are described in
`prismpath.distribution.pep`, and the code that reads them at a start is `prismpath.distribution.pep_load`.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from prismpath.distribution import heartbeat
from prismpath.distribution.pep_release import Release
from prismpath.distribution.trust import TrustStore
from prismpath.distribution.verify import Floor


@dataclass
class Standing:
    """What the PEP believes about its stream. `provisioned` is true once an anchor was confirmed, and `locked`
    once a store Q5 needs could not be read. `trust` is the trust store, `floor` the committed floor and `counter`
    the last state record counter (H3). `held` is true while a hold at expiry (X6) is in force."""
    provisioned: bool = False
    locked: bool = False
    stream: Optional[str] = None
    trust: TrustStore = field(default_factory=lambda: TrustStore(readable=False))
    floor: Floor = field(default_factory=Floor)
    counter: int = 0
    held: bool = False


@dataclass
class Releases:
    """The releases the PEP holds and the transition it owes. `due` is a commit with a delay and when it falls (B8),
    as the stream, the seq, the policy hash and a monotonic instant. `pending` is the intent record of a transition
    that was cut short (C7)."""
    active: Optional[Release] = None
    previous: Optional[Release] = None
    staged: Optional[Release] = None
    pending: Optional[dict] = None
    due: Optional[Tuple[str, int, str, float]] = None


@dataclass
class Freshness:
    """The controller statement state (H9, H15, H16). `epoch` is in memory only, 0 at every start. `fresh` is the
    freshness window the anchor sets, 0 for off, and `kept` the latest fresh statement. `time_taken` is true once a
    PEP with no clock took time from a statement in this start."""
    epoch: int = 0
    fresh: int = 0
    kept: Optional[dict] = None
    time_taken: bool = False


@dataclass
class Reconciliation:
    """Whether the runtime may differ from what the PEP holds (section 9.5). `reconciling` is the state while it may,
    and `retry_runtime` a renewal's failed runtime step (C10). `since` and `timed_out` are the deadline's clock
    (C14), `errors` what the runtime step raised, and `contained` the state after a timeout reset the runtime."""
    reconciling: Optional[dict] = None
    retry_runtime: bool = False
    reconcile_since: Optional[int] = None
    reconcile_timed_out: bool = False
    reconcile_errors: list = field(default_factory=list)
    contained: bool = False


@dataclass
class Reporting:
    """What the PEP has to say and has said. `outbox` holds the records made since the last drain (H4) and `recent`
    the readings decided since the last record (H5). `bad_readings` counts the readings the Facet codec refused.
    `receipts` counts the receipts written since the start (RC1) and `operator_receipts` keeps those of the answers
    applied (OP3). `floor_unable_sent` is the last time each rule's unable event went out, which the heartbeat
    interval rates, and `floor_unable_flag` says one went out since the last record. `printed` is what a provisioning
    printed for the operator to confirm (P2)."""
    heartbeat_interval: int = 30
    printed: Optional[dict] = None
    outbox: list = field(default_factory=list)
    recent: deque = field(default_factory=lambda: deque(maxlen=heartbeat.MAX_FRAMES))
    bad_readings: int = 0
    receipts: int = 0
    operator_receipts: list = field(default_factory=list)
    floor_unable_sent: Dict[str, int] = field(default_factory=dict)
    floor_unable_flag: bool = False


@dataclass
class InstallHealth:
    """What the install part could not be believed about (SI6, IS10). `exposed` are the directories others can write
    or another user owns, and `lost` the kinds of install set no copy of which reads."""
    exposed: List[str] = field(default_factory=list)
    lost: List[str] = field(default_factory=list)


def current_time(clock, trust: TrustStore) -> int:
    """T1: the larger of the clock and the time floor the trust store holds, when it reads."""
    return max(int(clock()), trust.time_floor if trust.readable else 0)


class Through:
    """A name of the PEP that is a field of one of its state groups. It keeps the PEP's public attributes
    (`pep.active`, `pep.locked`, `pep.epoch`) reading and writing the group that owns them, so a caller, a kind and
    a test never learns where the state lives."""

    def __init__(self, group: str):
        self.group = group
        self.name = ""

    def __set_name__(self, owner, name: str) -> None:
        self.name = name

    def __get__(self, instance, owner=None):
        if instance is None:
            return self
        return getattr(getattr(instance, self.group), self.name)

    def __set__(self, instance, value) -> None:
        setattr(getattr(instance, self.group), self.name, value)
