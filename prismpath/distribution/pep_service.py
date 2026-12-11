# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The shared operations of an enforcement point, the one object each part of it (`pep_commit`, `pep_staging`,
`pep_provision`, `pep_decision`, `pep_recorder`, `pep_start`) is given instead of the others. It holds the small questions
the parts all ask (the state, the refusal, the time) and forwards the rest to the part that owns it."""
from __future__ import annotations

from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from prismpath.distribution import install, reconcile
from prismpath.distribution import floor as floors  # the floor module stays reachable as `pep.floors`
from prismpath.distribution.trust import TrustStore
from prismpath.distribution.verify import Floor, InstallView, PepView, Staged
from prismpath.ledgers.audit_log import AuditLog
from prismpath.ports.store import StateStore
from prismpath.distribution.pep_release import (
    RECONCILING,
    POLICY_LAPSED,
    FLOOR_LOST,
    read_release,
    Release,
)
from prismpath.distribution.pep_state import (
    Freshness, InstallHealth, Reconciliation, Releases, Reporting, Standing, current_time)
from dataclasses import dataclass


@dataclass
class PepInputs:
    """Everything an enforcement point is built from, handed to each part so the part names the inputs it uses. The
    first group is what the PEP was given, the second the state groups of `prismpath.distribution.pep_state`, and the
    last three the collaborators the machine builds over them."""
    adapter: Any
    target: Any
    instance_key: Any
    clock: Callable[[], int]
    monotonic: Callable[[], float]
    has_clock: bool
    expiry_response: str
    dir: str
    store: StateStore
    audit: AuditLog
    installed: Any
    standing: Standing
    releases: Releases
    freshness: Freshness
    reconciliation: Reconciliation
    reporting: Reporting
    health: InstallHealth
    receipt_writer: Any = None
    floor_unable: Any = None
    fresh_statements: Any = None


class ReconcileSurface:
    """What the reconcile functions read and write of an enforcement point (`reconcile.ReconcileSubject`), built over the
    state groups and the services so those functions never see the PEP."""

    def __init__(self, inputs: PepInputs, services: "PepServices"):
        self.adapter, self.audit, self.store = inputs.adapter, inputs.audit, inputs.store
        self._standing, self._releases = inputs.standing, inputs.releases
        self._reconciliation, self._services = inputs.reconciliation, services

    @property
    def active(self):
        return self._releases.active

    @property
    def locked(self) -> bool:
        return self._standing.locked

    @property
    def provisioned(self) -> bool:
        return self._standing.provisioned

    @property
    def contained(self) -> bool:
        return self._reconciliation.contained

    @contained.setter
    def contained(self, value: bool) -> None:
        self._reconciliation.contained = value

    @property
    def reconciling(self) -> Optional[dict]:
        return self._reconciliation.reconciling

    @reconciling.setter
    def reconciling(self, value: Optional[dict]) -> None:
        self._reconciliation.reconciling = value

    @property
    def reconcile_errors(self) -> list:
        return self._reconciliation.reconcile_errors

    @reconcile_errors.setter
    def reconcile_errors(self, value: list) -> None:
        self._reconciliation.reconcile_errors = value

    @property
    def reconcile_since(self) -> Optional[int]:
        return self._reconciliation.reconcile_since

    @reconcile_since.setter
    def reconcile_since(self, value: Optional[int]) -> None:
        self._reconciliation.reconcile_since = value

    @property
    def reconcile_timed_out(self) -> bool:
        return self._reconciliation.reconcile_timed_out

    @reconcile_timed_out.setter
    def reconcile_timed_out(self, value: bool) -> None:
        self._reconciliation.reconcile_timed_out = value

    def time(self) -> int:
        return self._services.time()

    def own_refusal(self) -> Optional[str]:
        return self._services.own_refusal()

    def floor_set(self):
        return self._services.floor_set()

    def reconcile_deadline(self) -> Tuple[int, bool]:
        return self._services.reconcile_deadline()


class PepServices:
    """The shared operations the parts of an enforcement point call each other for. A part holds this object and never another part."""

    def __init__(self, inputs: PepInputs):
        self.adapter = inputs.adapter
        self.clock = inputs.clock
        self.fresh_statements = inputs.fresh_statements
        self.reconcile_subject = ReconcileSurface(inputs, self)
        self.has_clock = inputs.has_clock
        self.health = inputs.health
        self.installed = inputs.installed
        self.instance_key = inputs.instance_key
        self.reconciliation = inputs.reconciliation
        self.releases = inputs.releases
        self.standing = inputs.standing
        self.store = inputs.store
        self.target = inputs.target

    def bind(self, **parts) -> None:
        """Hand over the parts once all are built, since each is built holding these services."""
        for name, part in parts.items():
            setattr(self, name, part)

    def release(self, doc: Optional[dict]) -> Optional[Release]:
        """A release document read back with every blob it names (`read_release`)."""
        return read_release(self.store, self.standing.trust, self.target.reads_meta, doc)

    def step(self, cause: Optional[str] = None) -> None:
        """The runtime step: run the held release, or the fallback set or nothing when none is held or the PEP is
        locked (X3, C13, FB1). Raises whatever the runtime raised."""
        refusal = self.own_refusal()
        if refusal is None:
            self.adapter.activate(self.releases.active)
        else:
            self.withdraw(cause or refusal)

    def withdraw(self, cause: str) -> None:
        """C10, FB1: make the runtime run no release: the fallback set where the PEP holds one that may decide, else
        nothing. A fallback policy held on a PEP that holds no ceiling, or under a hold, is never run (IS3, FB6)."""
        fallback = self.installed.fallback if self.fallback_may_decide() else None
        if fallback is None:
            self.adapter.deactivate(cause)
        else:
            self.adapter.withdraw_to(self.installed.release_of(fallback), cause)

    def lapse_event(self) -> str:
        """FB3: a PEP that goes to its fallback policy reports `fallback` in place of `lapsed`."""
        return "fallback" if self.installed.fallback is not None and not self.installed.record_lost else "lapsed"

    def fallback_may_decide(self) -> bool:
        """FB6, IS3: the PEP holds a fallback policy that may decide once no release does: its record reads, no hold is
        on and it holds its ceiling or knows the one it held is lost."""
        return (self.installed.fallback is not None and not self.installed.record_lost and not self.standing.held
                and self.ceiling_bound())

    def fallback_decides(self) -> bool:
        """FB1, FB2, C8: the fallback policy decides while no release does, in `no-policy`, in `locked` and while
        reconciling once the runtime is withdrawn, and never under a hold (FB6)."""
        if not self.fallback_may_decide():
            return False                                              # IS3: no fallback policy decides unbounded
        if self.reconciliation.reconciling is not None:
            return bool(self.reconciliation.reconciling["withdrawn"])
        return self.own_refusal() is not None

    def fallback_reported(self) -> bool:
        """H1: the fallback bit of a state record. A contained PEP whose runtime reset attached the floor alone (C15,
        `xdp`) does not report the fallback policy, because the runtime does not run it."""
        if self.reconciliation.contained and not self.adapter.reset_runs_fallback:
            return False
        return self.fallback_decides()

    def state(self) -> str:
        if self.standing.locked:
            return "locked"
        if self.reconciliation.reconciling is not None:
            return "reconciling"
        if self.reconciliation.contained:
            return "contained"
        return "active" if self.releases.active is not None and self.standing.trust.readable else "no-policy"

    def refusal(self) -> Optional[str]:
        """X3, C8: None while a release decides, else the cause every decision is refused with."""
        if not self.standing.locked and self.reconciliation.reconciling is not None:
            return RECONCILING
        return self.own_refusal()

    def own_refusal(self) -> Optional[str]:
        """The refusal of what the PEP holds, whatever its runtime runs: what the runtime step makes it do."""
        if self.standing.locked:
            return FLOOR_LOST
        return None if self.releases.active is not None and self.standing.trust.readable else POLICY_LAPSED

    def reconcile_deadline(self) -> Tuple[int, bool]:
        """Return the reconcile deadline in seconds and whether it was defaulted because the floor omitted it."""
        held = self.floor_set()
        return reconcile.effective_reconcile(held.envelopes if held is not None else None)

    def reconcile_deadline_entry(self) -> bytes:
        """Encode the reconcile deadline extension for reconciling target kinds that hold an install record."""
        seconds, defaulted = self.reconcile_deadline()
        return reconcile.deadline_extension(self.adapter.kind, self.installed, seconds, defaulted)

    def install_status(self) -> dict:
        """SI7: what the install part holds and whether it froze the PEP, for status."""
        installed = self.installed
        lost = sorted(set(self.health.lost) | ({install.CEILING} if installed.ceiling_lost else set())
                      | ({install.FLOOR} if installed.floor_lost else set()))
        record = installed.record
        deadline, defaulted = self.reconcile_deadline()
        return {"frozen": bool(installed.record_lost or installed.ceiling_lost or installed.floor_lost),
                "bounds_missing": self.bounds_refusal() == install.BOUNDS_MISSING,     # IS3: bounds never held
                "record_lost": installed.record_lost,
                "ceiling_lost": installed.ceiling_lost, "lost": lost, "witness_lost": installed.witness_lost,
                "exposed": list(self.health.exposed),
                "reconcile": deadline, "reconcile_defaulted": defaulted,
                "install_id": record.install_id().hex() if record is not None and not installed.record_lost else None}

    def running(self) -> Optional[Release]:
        """C10: the release the runtime may still run while the withdrawal has not worked, else None."""
        state = self.reconciliation.reconciling
        return None if state is None or state["withdrawn"] else state["running"]

    def time(self) -> int:
        """T1: the larger of the clock and the time floor."""
        return current_time(self.clock, self.standing.trust)

    def view(self, message: bool = True) -> PepView:
        staged = self.releases.staged
        return PepView(kind=self.adapter.kind, stream=self.standing.stream, floor=self.standing.floor,
                       active=self.releases.active.policy_sha256 if self.releases.active else None,
                       staged=None if staged is None else Staged(staged.stream, staged.seq, staged.policy_sha256,
                                                                 staged.release, staged.replaces, staged.widens),
                       qualification=self.adapter.qualification, body_bound=self.adapter.body_bound,
                       has_clock=self.has_clock, instance_key_id=self.instance_key.key_id,
                       install=InstallView(record=self.installed.record, staged=dict(self.installed.staged),
                                           ceiling=self.installed.ceiling, message=message,
                                           layout=self.adapter.floor_layout,
                                           lost=self.installed.lost_ids()))

    def stale(self) -> bool:
        """H16: freshness is on and the PEP's time passed the kept statement's `expires` plus SKEW."""
        return self.fresh_statements.stale()

    # ---- operations of the other parts, forwarded
    def above_new_ceiling_bodies(self, new_ceiling: 'install.HeldSet', record: 'install.Record') -> Mapping[str, bytes]:
        """Forwards to the deciding part."""
        return self.deciding.above_new_ceiling_bodies(new_ceiling, record)

    def audit_ceiling_triggered(self, *, trigger: str, stopped: dict, ceiling: Optional['install.HeldSet'], bodies: Mapping[str, bytes], whole: bool = True) -> None:
        """Forwards to the deciding part."""
        return self.deciding.audit_ceiling_triggered(trigger=trigger, stopped=stopped, ceiling=ceiling, bodies=bodies, whole=whole)

    def book_paths(self) -> Tuple[str, str]:
        """Forwards to the deciding part."""
        return self.deciding.book_paths()

    def bounds_refusal(self) -> Optional[str]:
        """Forwards to the staging part."""
        return self.staging.bounds_refusal()

    def ceiling_bound(self) -> bool:
        """Forwards to the staging part."""
        return self.staging.ceiling_bound()

    def check_active(self) -> Optional[bytes]:
        """Forwards to the committing part."""
        return self.committing.check_active()

    def check_ground(self) -> Optional[bytes]:
        """Forwards to the committing part."""
        return self.committing.check_ground()

    def check_separation(self, trust: TrustStore) -> None:
        """Forwards to the starting part."""
        return self.starting.check_separation(trust)

    def clear_reconcile(self) -> None:
        """Forwards to the committing part."""
        return self.committing.clear_reconcile()

    def deadline_reached(self) -> bool:
        """Forwards to the committing part."""
        return self.committing.deadline_reached()

    def drain_adapter_unable(self) -> None:
        """Forwards to the deciding part."""
        return self.deciding.drain_adapter_unable()

    def drop_fallen_staged(self) -> None:
        """Forwards to the staging part."""
        return self.staging.drop_fallen_staged()

    def drop_staged(self) -> None:
        """Forwards to the staging part."""
        return self.staging.drop_staged()

    def enter(self, owed: Tuple[str, Optional[str]], running: Optional[Release], error: Exception, *, withdrawn: bool = False, floor_before: Optional[str] = None) -> bytes:
        """Forwards to the committing part."""
        return self.committing.enter(owed, running, error, withdrawn=withdrawn, floor_before=floor_before)

    def expire_escalations(self) -> None:
        """Forwards to the deciding part."""
        return self.deciding.expire_escalations()

    def flip(self, op: str, release: Release, *, previous: Optional[Release], floor: Floor) -> bytes:
        """Forwards to the committing part."""
        return self.committing.flip(op, release, previous=previous, floor=floor)

    def handle_reconcile_timeout(self) -> Optional[bytes]:
        """Forwards to the committing part."""
        return self.committing.handle_reconcile_timeout()

    def held_in(self, record: 'install.Record', kind: str) -> Optional['install.HeldSet']:
        """Forwards to the staging part."""
        return self.staging.held_in(record, kind)

    def keep_reading(self, image: bytes, reading: Any) -> bool:
        """Forwards to the recording part."""
        return self.recording.keep_reading(image, reading)

    def keep_blobs(self) -> None:
        """Forwards to the staging part."""
        return self.staging.keep_blobs()

    def write_record(self, event: str, cause: Optional[str] = None, subject: Optional[str] = None) -> bytes:
        """Forwards to the recording part."""
        return self.recording.write_record(event, cause, subject)

    def refuse(self, cause: str, subject: Optional[str] = None, **details) -> bytes:
        """Forwards to the staging part."""
        return self.staging.refuse(cause, subject, **details)

    def report_owed(self, kind: str) -> bytes:
        """Forwards to the staging part."""
        return self.staging.report_owed(kind)

    def run_tests(self, *, never_ran: bool) -> None:
        """Forwards to the committing part."""
        return self.committing.run_tests(never_ran=never_ran)

    def runtime_step(self, owed: Tuple[str, Optional[str]], running: Optional[Release], *, floor_before: Optional[str] = None) -> bytes:
        """Forwards to the committing part."""
        return self.committing.runtime_step(owed, running, floor_before=floor_before)

    def set_refusal(self, staged: 'install.Staged', record: 'install.Record', *, ceiling_lost: bool, paired: bool = False) -> Tuple[Optional[str], bool]:
        """Forwards to the staging part."""
        return self.staging.set_refusal(staged, record, ceiling_lost=ceiling_lost, paired=paired)

    def settle(self, owed: Tuple[str, Optional[str]]) -> bytes:
        """Forwards to the committing part."""
        return self.committing.settle(owed)

    def stage_statement(self, sealed: bytes, body: bytes, *, message: bool) -> bytes:
        """Forwards to the staging part."""
        return self.staging.stage_statement(sealed, body, message=message)

    def reconcile_state(self, owed: Tuple[str, Optional[str]], running: Optional[Release], withdrawn: bool) -> dict:
        """Forwards to the starting part."""
        return self.starting.reconcile_state(owed, running, withdrawn)

    def still_valid(self, release: Release, *, early: bool) -> Optional[str]:
        """Forwards to the staging part."""
        return self.staging.still_valid(release, early=early)

    def widening(self, widens: bool, replaces: str, artifacts: Dict[str, bytes], staged: Dict[str, bytes], *, whole: bool) -> Optional[str]:
        """Forwards to the staging part."""
        return self.staging.widening(widens, replaces, artifacts, staged, whole=whole)

    def withdraw_cause(self) -> str:
        """Forwards to the committing part."""
        return self.committing.withdraw_cause()

    def book(self) -> 'floors.Book':
        """Forwards to the deciding part."""
        return self.deciding.book()

    def floor_set(self) -> Optional['install.HeldSet']:
        """Forwards to the deciding part."""
        return self.deciding.floor_set()

    def lapse(self, cause: str) -> bytes:
        """Forwards to the committing part."""
        return self.committing.lapse(cause)

    def receipt_mark(self) -> Optional[str]:
        """Forwards to the deciding part."""
        return self.deciding.receipt_mark()

    def reported_floor(self) -> int:
        """Forwards to the recording part."""
        return self.recording.reported_floor()
