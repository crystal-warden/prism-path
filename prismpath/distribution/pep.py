# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""The enforcement point machine of policy distribution (spec-policy-distribution.md, section 9), one per
stream, the same for every Python target. What a target does with a committed release is its adapter's
(`prismpath.distribution.adapters`). The machine verifies, keeps the floor, the time floor and the trust
store, stages, commits, aborts, rolls back, lapses at expiry or holds, and signs a state record for every
transition.

Its durable store is `<state>/dist/`, each file canon/2 and written whole (the old one or the new one):

    anchor.json    the confirmed trust anchor (P2), which names the target kind and the stream
    anchor.pending an anchor the operator has not confirmed yet (P2 step 4)
    trust.json     the trust store (K1)
    floor.json     the floor (Q1)
    counter.json   the state record counter (H3)
    setting.json   the expiry response the PEP was provisioned with (X10)
    staged.json    the staged release
    pending.json   the intent record of a commit, a rollback or a lapse (C7): the transition, the release it
                   makes active or none, the cause of a lapse, the release the runtime ran when it started and
                   whether the runtime was withdrawn since (C10)
    active.json    the active release and the one it replaced (RB1)
    fresh.json     the latest fresh controller statement, where freshness is on (H16)
    blobs/         sealed envelopes and bodies under their SHA-256
    audit.log      the audit log, signed by the instance key

A commit is durable in the order of C4: the intent, the floor, the audit event, the artifacts under content
addressed names (staging already wrote them, each synced), the active record, the runtime switch, the clean
up. A restart reads only what the active record names, and finishes or reports an interrupted commit.

When the last step of a transition, making the runtime run what the PEP now holds, fails after the record is
durable, the PEP is `reconciling` (section 9.5): it withdraws the runtime at once, refuses every decision, commit
and rollback with `dist:reconciling`, and only a tick or a start tries the runtime again. Its records carry status
3 and the reconciling entry of H14, and the record the transition owed goes once a try works. A withdrawal makes the
runtime run the fallback set where the PEP holds one, and nothing otherwise (C10, FB1).

The install part (section 21, `prismpath.distribution.install`) is kept apart from this store, with two copies of the
install record and of every held statement. The PEP stages install statements, applies a set when it is whole (IS4),
holds every release, action floor and fallback policy inside the held ceiling (CL2, CL3), and decides under its
fallback policy while no release decides (FB1). Its records carry bit 4 while the fallback policy decides and the
install entry of H10 once it holds install keys. It asks its action floor first on every request in every state, and
applies an operator's signed answer to an escalation the floor made (`prismpath.distribution.floor`, AF1, OP2). Every
receipt of a PEP that holds an install record names the basis and the policy hash of the set that decided (RC1).

The epoch id (H9) is taken only from a controller statement that verifies under the controller key the trust store
holds at its key sequence, and is kept in memory only (H15). Where the anchor sets `fresh`, a fresh statement is
kept durably and the PEP lapses at expiry when it is not renewed in time (H16).

A store that cannot be read is answered by failing closed: an unreadable trust store refuses every envelope
and decides nothing (K1, X3), and an unreadable floor, counter or anchor locks the PEP (Q5) until it is
provisioned again (P3).
"""
from __future__ import annotations

import os
import time as _time
from dataclasses import replace
from typing import Any, Callable, Optional, Tuple

from prismpath.distribution import devbuild, heartbeat, install, kinds, reconcile, state_record
from prismpath.distribution import envelope as env
from prismpath.distribution import floor as floors  # the floor module stays reachable as `pep.floors`
from prismpath.distribution.kinds import Refused
from prismpath.distribution.trust import TrustStore
from prismpath.distribution.verify import InstallView, PepView, Staged
from prismpath.ledgers.audit_log import AuditLog
from prismpath.onion.dir_store import DirStore
from prismpath.ports.store import StateStore
# Everything pep_release holds is re-exported here so callers and tests keep importing it from `pep`.
from prismpath.distribution.pep_release import (
    REFUSE,
    HOLD,
    RECONCILING,
    POLICY_LAPSED,
    FLOOR_LOST,
    EXPIRED,
    REVOKED,
    RECONCILE_TIMEOUT,
    FRESH_STATEMENT_FORMAT,
    K2_SCAN,
    K2_SKIP,
    FLOOR_RECORD_FORMAT,
    ACTIVE_RECORD_FORMAT,
    STAGED_RELEASE_FORMAT,
    PENDING_RECORD_FORMAT,
    COUNTER_RECORD_FORMAT,
    SETTING_RECORD_FORMAT,
    TRUST_FILE,
    load_trust,
    save_trust,
    read_release,
    stands,
    standing,
    read_committed,
    read_committed_release,
    read_fallback,
    stored_anchor_bytes,
    read_release_in_force,
    plain_value,
    PepRefused,
    Held,
    Release,
    change_subject_of,
)
from prismpath.distribution.pep_fresh import FreshStatements
from prismpath.distribution.pep_load import load_state
from prismpath.distribution.pep_receipts import DecisionReceipts, FloorUnable
from prismpath.distribution.pep_state import (
    Freshness, InstallHealth, Reconciliation, Releases, Reporting, Standing, Through, current_time)
from prismpath.distribution.pep_staging import StagingMixin
from prismpath.distribution.pep_commit import CommitMixin
from prismpath.distribution.pep_decision import DecisionMixin
from prismpath.distribution.pep_provision import ProvisionMixin


class Pep(StagingMixin, CommitMixin, DecisionMixin, ProvisionMixin):
    """One enforcement point following one stream. `adapter` is the target's, `instance_key` the PEP's own
    `root_statement.InstanceKey`, `clock` a function answering Unix seconds. `has_clock` False is a PEP with
    no real time clock (T2, T3). `expiry_response` is the deployment's setting (X6), `refuse` unless the
    target kind allows `hold`, and it is fixed for the life of the object (X10). `starts` False opens the PEP to read
    or to act on its state from a command and not as the PEP starting, so it finishes no cut write and forgets no set
    of a record of another domain (CL4)."""

    # The PEP's public attributes, each a field of the state group that owns it (`pep_state`)
    provisioned = Through("standing")
    locked = Through("standing")
    stream = Through("standing")
    trust = Through("standing")
    floor = Through("standing")
    counter = Through("standing")
    held = Through("standing")
    active = Through("releases")
    previous = Through("releases")
    staged = Through("releases")
    pending = Through("releases")
    due = Through("releases")
    epoch = Through("freshness")
    fresh = Through("freshness")
    kept = Through("freshness")
    time_taken = Through("freshness")
    reconciling = Through("reconciliation")
    retry_runtime = Through("reconciliation")
    reconcile_since = Through("reconciliation")
    reconcile_timed_out = Through("reconciliation")
    reconcile_errors = Through("reconciliation")
    contained = Through("reconciliation")
    heartbeat_interval = Through("reporting")
    printed = Through("reporting")
    outbox = Through("reporting")
    recent = Through("reporting")
    bad_readings = Through("reporting")
    receipts = Through("reporting")
    operator_receipts = Through("reporting")
    floor_unable_sent = Through("reporting")
    floor_unable_flag = Through("reporting")
    exposed = Through("health")
    lost = Through("health")

    def __init__(self, state_dir: str, adapter, instance_key, clock: Callable[[], int], *,
                 expiry_response: str = REFUSE, has_clock: bool = True,
                 monotonic: Callable[[], float] = _time.monotonic, install_copy: Optional[str] = None,
                 store: Optional[StateStore] = None, starts: bool = True, heartbeat_interval: int = 30):
        target = kinds.TARGETS.get(adapter.kind)
        if target is None:
            raise PepRefused(f"no enforcement point of kind {adapter.kind!r} is built")
        if expiry_response not in (REFUSE, HOLD):
            raise PepRefused(f"the expiry response is {REFUSE} or {HOLD}, not {expiry_response!r}")
        if expiry_response == HOLD and not target.expiry_hold:
            raise PepRefused(f"a {adapter.kind} PEP has no HOLD setting; it always refuses at expiry (X6, X10)")
        if instance_key is None:
            raise PepRefused("a PEP needs its own instance key (K2)")
        self.adapter, self.target, self.instance_key, self.clock = adapter, target, instance_key, clock
        self.expiry_response, self.has_clock = expiry_response, has_clock
        self.dir = os.path.join(state_dir, "dist")        # the audit log and the install record keep their own files here
        self.store: StateStore = store if store is not None else DirStore(self.dir)
        self.audit = AuditLog(os.path.join(self.dir, "audit.log"), instance_key=instance_key, sign_appends=True)
        # IS10: the install part, its second copy on `install_copy`, a second medium where the deployment gives one
        self.installed = install.Installed(self.dir, install_copy, reads_meta=target.reads_meta, signer=instance_key)
        self.monotonic = monotonic
        # The state groups, each filled by the start's read or by the transitions that own it (`pep_state`)
        self.standing, self.releases, self.freshness = Standing(), Releases(), Freshness()
        self.reconciliation, self.health = Reconciliation(), InstallHealth()
        self.reporting = Reporting(heartbeat_interval=max(1, int(heartbeat_interval)))
        # SI6: a store others can write, or another user owns, cannot be believed until a provisioning
        self.health.exposed = install.exposed([self.dir, *[one for one in (getattr(self.store, "blobs", None),)
                                                           if isinstance(one, str)], self.installed.dir,
                                               self.installed.copy, os.path.join(self.installed.dir, "blobs"),
                                               os.path.join(self.installed.copy, "blobs")])
        self.receipt_writer = DecisionReceipts(self.installed, adapter.kind, self.releases, self.reporting,
                                               time=self.time)
        self.floor_unable = FloorUnable(self.installed, self.audit, adapter.kind, self.reporting, time=self.time,
                                        send_record=self._record)
        self.fresh_statements = FreshStatements(self.standing, self.freshness, self.store, time=self.time,
                                                reported_floor=self.reported_floor, has_clock=has_clock)
        load_state(store=self.store, directory=self.dir, installed=self.installed, adapter=adapter, audit=self.audit,
                   clock=clock, reads_meta=target.reads_meta, standing=self.standing, releases=self.releases,
                   freshness=self.freshness, reconciliation=self.reconciliation, health=self.health,
                   fresh_statements=self.fresh_statements)
        self._check_setting()
        if self.health.exposed:                                      # SI6: locked, and the install record lost
            self.standing.locked = True
            self.installed.lose_all()
            self.health.lost = []
        self._check_separation(self.standing.trust)
        if starts and not self.health.exposed:
            # SI4, CL4: a start the checks above did not refuse, over a store it can believe, finishes the write of
            # the record a cut ended after its first copy, then forgets on disk the sets a record of another domain
            # held, so no later start reads them again. Only the PEP starting does this, never a command that reads
            # its state (`status`)
            self.installed.settle_copies()
            self.installed.forget_domain()
        self._recover()
        for kind in self.health.lost:                                       # IS10: a set no copy of which reads
            self._refuse(install.INSTALL_LOST, subject=kind)
        if self.installed.record_lost:
            self._refuse(install.INSTALL_LOST)
        elif self.installed.ceiling_lost and install.CEILING not in self.health.lost:
            self._refuse(install.INSTALL_LOST, subject=install.CEILING)   # SI7, case 322: a ceiling lost by its mark
        if self.installed.floor_lost and install.FLOOR not in self.health.lost:
            self._refuse(install.INSTALL_LOST, subject=install.FLOOR)     # SI7, IS10: a floor lost by its sequence
        for kind in sorted(self.installed.owed):                    # SI8: a set in force whose event is owed
            self._report_owed(kind)

    # ------------------------------------------------------------------ the durable state
    def _check_setting(self) -> None:
        """X10: the expiry response is fixed at provisioning. A start with another one is refused, and one that
        cannot be read locks the PEP."""
        if not self.standing.provisioned:
            return
        try:
            provisioned = self.store.read("setting.json", SETTING_RECORD_FORMAT)["expiry"]
        except (Refused, KeyError):
            self.standing.locked = True
            return
        if provisioned != self.expiry_response:
            raise PepRefused(f"this PEP was provisioned to {provisioned} at expiry, not to {self.expiry_response} (X10)")

    def _release(self, doc: Optional[dict]) -> Optional[Release]:
        """A release document read back with every blob it names (`read_release`)."""
        return read_release(self.store, self.standing.trust, self.target.reads_meta, doc)

    def _check_separation(self, trust: TrustStore) -> None:
        """K2, K4: the instance key is never a key the store holds in any role, and the home holds no private half
        of a trusted authority key."""
        if self.instance_key.key_id in trust.keys:
            raise PepRefused("the instance key is also a key the trust store holds (K2, K4)")
        home = self.adapter.home
        if not home or not trust.keys or not os.path.isdir(home):
            return
        from prismpath.onion import keys
        keys.require()
        looked = 0
        for directory, subdirectories, files in os.walk(home):
            # the scan is bounded: not the PEP's own store, not the runs a home keeps, no deeper than two levels,
            # and at most K2_SCAN files, since a private key is a small file among the home's own
            depth = os.path.relpath(directory, home).count(os.sep) + (directory != home)
            subdirectories[:] = [] if depth >= 2 else [
                name for name in subdirectories
                if os.path.join(directory, name) != self.dir and name not in K2_SKIP]
            for name in files:
                looked += 1
                if looked > K2_SCAN:
                    return
                path = os.path.join(directory, name)
                try:
                    if os.path.getsize(path) > 16384:
                        continue
                    with open(path, "rb") as handle:
                        head = handle.read(64)
                    if not (head.startswith(b"-----BEGIN") and b"PRIVATE KEY" in head):
                        continue
                    public = keys.FileKey.load(path).public_raw
                except (OSError, ValueError, TypeError, AttributeError):
                    continue
                if env.key_id(public) in trust.keys:
                    raise PepRefused(f"{path} holds the private half of a trusted authority key (K2)")

    def _recover(self) -> None:
        """A start: finish or report an interrupted transition (C4, C7), hold the staged and the active release to
        the revocation test again (R5) and check expiry (X1), then make the runtime run what the active record
        names. A transition the intent record shows durable is owed its record, which goes once the runtime step
        works, and the intent record with it (C12). A held release that fell while the PEP was down is never
        installed (C10). A start whose runtime step fails still starts, `reconciling` (C6)."""
        owed: Tuple[str, Optional[str]] = ("beat", None)
        running = self.releases.active                     # C7: with no intent record the held release may still run
        withdrawn = False
        if self.releases.pending is not None:              # a locked PEP read no intent record: provisioning removes it
            intent, self.releases.pending = self.releases.pending, None
            op, target = intent.get("op"), intent.get("release")
            if op in ("commit", "rollback"):
                flipped = self.releases.active is not None and target is not None and self.releases.active.document() == target
            else:
                flipped = op == "lapse" and self.releases.active is None and target is None
            if flipped:
                owed = ({"commit": "committed", "rollback": "rolled-back"}.get(op, self._lapse_event()),
                        (intent.get("cause") or POLICY_LAPSED) if op == "lapse" else None)
                withdrawn = intent.get("withdrawn") is True
                running = None if withdrawn else self._running_of(intent.get("running"))
            else:
                self.audit.append("distribution", "commit_incomplete", {"op": op, "result": "incomplete"})
                self.store.remove("pending.json")
        if (self.releases.staged is not None and self.releases.active is not None and self.releases.staged.stream == self.releases.active.stream
                and self.releases.staged.seq <= self.releases.active.seq):
            self._drop_staged()                   # a flip that died before its clean up: the staged release is done
        self._drop_fallen_staged()
        if owed[0] == "beat":
            before = self.releases.active
            self._check_ground()
            if before is not None and self.releases.active is None or self.reconciliation.reconciling is not None:
                return                            # a lapse made its own runtime step
        else:
            self.reconciliation.reconciling = self._state(owed, running, withdrawn)
            self._run_tests(never_ran=False)      # C10: the tests come before the step, as in every try
            state, self.reconciliation.reconciling = self.reconciliation.reconciling, None
            owed, running, withdrawn = (state["owed"], state["cause"]), state["running"], state["withdrawn"]
        # C14: a start is a try (C9), and a try past the saved deadline is the timeout. Testing only the flag a
        # timeout sets would let a PEP that died reconciling and starts after its deadline leave the state by a
        # runtime step that now works, which moves the deadline to never.
        if not self.standing.locked and self._deadline_reached():
            self.reconciliation.reconciling = self._state((self._lapse_event(), RECONCILE_TIMEOUT), running, withdrawn)
            self._handle_reconcile_timeout()
            return
        try:
            self._step(owed[1])
        except Exception as error:  # noqa: BLE001 - any failure of the runtime is a failed runtime step (C6)
            self._enter(owed, running, error)       # withdrawn again: a runtime may restore what it ran
            return
        self._clear_reconcile()
        if owed[0] != "beat":
            self._settle(owed)
        elif self.fallback_decides():               # FB3: a start with nothing committed goes to its fallback policy
            start_cause = FLOOR_LOST if self.standing.locked else (RECONCILE_TIMEOUT if self.reconciliation.contained else "dist:fallback")
            self._record("fallback", start_cause)

    def _running_of(self, doc: Optional[dict]) -> Optional[Release]:
        """C7: the release the intent record says the runtime ran. Its blobs are read when they still are, and it is
        still named when they are not (C11)."""
        if doc is None:
            return None
        try:
            return self._release(doc)
        except (Refused, KeyError, TypeError):
            return Release(doc["stream"], doc["seq"], doc["policy_sha256"], doc["release"], doc["replaces"],
                           doc["widens"], held={artifact: Held(one["envelope_id"], one["sealed"], one["body"])
                                                for artifact, one in doc["held"].items()})

    @staticmethod
    def _state(owed: Tuple[str, Optional[str]], running: Optional[Release], withdrawn: bool) -> dict:
        return {"owed": owed[0], "cause": owed[1], "running": None if withdrawn else running,
                "withdrawn": withdrawn, "running_fell": None, "running_floor": None}

    def _step(self, cause: Optional[str] = None) -> None:
        """The runtime step: run the held release, or the fallback set or nothing when none is held or the PEP is
        locked (X3, C13, FB1). Raises whatever the runtime raised."""
        refusal = self.own_refusal()
        if refusal is None:
            self.adapter.activate(self.releases.active)
        else:
            self._withdraw(cause or refusal)

    def _withdraw(self, cause: str) -> None:
        """C10, FB1: make the runtime run no release: the fallback set where the PEP holds one that may decide, else
        nothing. A fallback policy held on a PEP that holds no ceiling, or under a hold, is never run (IS3, FB6)."""
        fallback = self.installed.fallback if self._fallback_may_decide() else None
        if fallback is None:
            self.adapter.deactivate(cause)
        else:
            self.adapter.withdraw_to(self.installed.release_of(fallback), cause)

    def _lapse_event(self) -> str:
        """FB3: a PEP that goes to its fallback policy reports `fallback` in place of `lapsed`."""
        return "fallback" if self.installed.fallback is not None and not self.installed.record_lost else "lapsed"

    def _fallback_may_decide(self) -> bool:
        """FB6, IS3: the PEP holds a fallback policy that may decide once no release does: its record reads, no hold is
        on and it holds its ceiling or knows the one it held is lost."""
        return (self.installed.fallback is not None and not self.installed.record_lost and not self.standing.held
                and self._ceiling_bound())

    def fallback_decides(self) -> bool:
        """FB1, FB2, C8: the fallback policy decides while no release does, in `no-policy`, in `locked` and while
        reconciling once the runtime is withdrawn, and never under a hold (FB6)."""
        if not self._fallback_may_decide():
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

    # ------------------------------------------------------------------ what the PEP is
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
                "bounds_missing": self._bounds_refusal() == install.BOUNDS_MISSING,     # IS3: bounds never held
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

    def record(self, event: str, cause: Optional[str] = None) -> bytes:
        """A signed state record of the PEP as it is now (H1), after the expiry check every report comes
        after (X1)."""
        self._check_active()
        return self._record(event, cause)

    def drain(self) -> list:
        """Every state record made since the last drain, oldest first: what the PEP sends (H4). A transition
        found on the way into a call, such as a lapse, is in it before the call's own record."""
        sent, self.reporting.outbox = self.reporting.outbox, []
        return sent

    def _record(self, event: str, cause: Optional[str] = None, subject: Optional[str] = None) -> bytes:
        """Make one record, its counter durable first (H3), and put it in the outbox. The active fields name the
        held release in every state, and a reconciling PEP's record carries the entry of H14. A beat of a frozen PEP
        carries `dist:install-lost` and the lost kind, and one of a locked PEP its lock cause (SI7)."""
        if event == "beat" and cause is None:
            if self.standing.locked:
                cause = FLOOR_LOST
            elif self.installed.record_lost:
                cause, subject = install.INSTALL_LOST, None
            elif self.installed.ceiling_lost:
                cause, subject = install.INSTALL_LOST, install.CEILING
            elif self.installed.floor_lost:
                cause, subject = install.INSTALL_LOST, install.FLOOR
            elif self.standing.provisioned and self._bounds_refusal() == install.BOUNDS_MISSING:
                cause = install.BOUNDS_MISSING                         # IS3, SI7: bounds never held, so no release
        self.standing.counter += 1
        if self.standing.provisioned:
            self.store.write("counter.json", COUNTER_RECORD_FORMAT, {"counter": self.standing.counter})
        active, staged = self.releases.active, self.releases.staged
        image = active.bodies.get("policy.core") if active is not None and self.state() == "active" else None
        if image is not None:
            for reading in self.adapter.readings():                   # decided in another process of the home
                self._keep(image, reading)
        try:
            body = heartbeat.body(image, self.reporting.recent) if image is not None else b""
        except (ValueError, KeyError, TypeError, AttributeError):
            self.reporting.bad_readings += len(self.reporting.recent)                     # never a ring that stops every record
            body = b""
        self.reporting.recent.clear()
        entry = self.reconciling_entry()
        record = state_record.StateRecord(
            event=event, state=self.state(), cause=cause, pep_id=state_record.pep_id(self.instance_key.public_raw),
            counter=self.standing.counter, time=self.time(), epoch=self.freshness.epoch,
            stream=state_record.stream_prefix(self.standing.stream or ""),
            active_policy=state_record.prefix(active.policy_sha256 if active else None),
            active_release=state_record.prefix(active.release if active else None),
            active_seq=active.seq if active else 0, floor=self.reported_floor(),
            staged_release=state_record.prefix(staged.release if staged else None),
            staged_seq=staged.seq if staged else 0, trust_seq=self.standing.trust.trust_seq if self.standing.trust.readable else 0,
            staged=staged is not None, dev_build=devbuild.is_dev_build(), held=self.standing.held,
            fallback=self.fallback_reported(), body=body,
            extensions=(self.install_entry(event, subject)
                        + (entry.extension() if entry is not None else b"")
                        + self.reconcile_deadline_entry()))
        signed = state_record.build(record, self.instance_key)
        self.reporting.outbox.append(signed)
        return signed

    def install_entry(self, event: str, subject: Optional[str]) -> bytes:
        """H10: the install entry of a PEP that holds an install record, empty otherwise. The subject names what an
        event of `staged`, `refused`, `answered`, `install-applied` or `install-widened` is about."""
        record = self.installed.record
        if record is None and not self.installed.record_lost:
            return b""
        if self.installed.record_lost:
            # IS10, H10: a record that is lost, or of another domain (P4), names no set and no install trust state, and
            # the counts it held go on, since a lost record loses nothing
            return state_record.InstallEntry(
                install_id=b"\x00" * 16, trust_seq=0,
                subject=(subject if event in ("staged", "refused", "answered", "install-applied", "install-widened",
                                              "beat") else None) or "none",
                answers=record.answers if record is not None else 0,
                overrides=record.overrides if record is not None else 0,
                unable=record.unable if record is not None else 0).extension()
        if record is not None:
            answers, overrides = self.adapter.floor_counts()         # AF7: answered in another process of the home
            if answers:
                record = replace(record, answers=min(record.answers + answers, 2 ** 32 - 1),
                                 overrides=min(record.overrides + overrides, 2 ** 32 - 1))
                self.installed.save(record)
        about = subject if event in ("staged", "refused", "answered", "install-applied", "install-widened", "beat") \
            else None
        return state_record.InstallEntry(
            install_id=record.install_id() if record is not None else b"\x00" * 16,
            trust_seq=record.trust_seq if record is not None else 0, subject=about or "none",
            answers=record.answers if record is not None else 0,
            overrides=record.overrides if record is not None else 0,
            unable=record.unable if record is not None else 0).extension()

    def reconciling_entry(self) -> Optional[state_record.ReconcilingEntry]:
        """H14: the reconciling entry, or None outside the state. A locked PEP names `dist:floor-lost` and no
        running release (C13). The floor field is the set id of the action floor the runtime holds, zeros for none.
        That is the floor the PEP holds and asks, except on a runtime that loads the floor (`xdp`) after a step that
        installs a new floor fails and the withdrawal fails too. The runtime may still hold the floor before (C10)."""
        state = self.reconciliation.reconciling
        if state is None:
            return None
        running = self.running()
        cause = FLOOR_LOST if self.standing.locked else (state["cause"] or state["running_fell"])
        return state_record.ReconcilingEntry(
            owed=state["owed"], cause=cause,
            running_policy=state_record.prefix(running.policy_sha256 if running else None),
            running_release=state_record.prefix(running.release if running else None),
            running_seq=running.seq if running else 0, floor=self._runtime_floor(state))

    def _runtime_floor(self, state: dict) -> bytes:
        """H14, C10: the first 16 bytes of the set id of the action floor the runtime holds, zeros for none."""
        floor_id = state["running_floor"]
        if floor_id is None:
            held = self.floor_set()
            floor_id = held.set_id if held is not None else ""
        return bytes.fromhex(floor_id)[:16] if floor_id else b"\x00" * 16

    def _keep(self, image: bytes, reading: Any) -> bool:
        """H5: put `reading` in the ring when the Facet codec of `image` encodes it, as `decide` and the readings
        another process of the home noted are both held. A reading it refuses is counted in `bad_readings` and
        not carried."""
        from prismpath.telemetry.spiral_groups import TIER_BAND
        try:
            if not isinstance(reading, dict):
                raise TypeError("a reading is an object")
            heartbeat.facet(image).encode_reading(reading, TIER_BAND)
        except (ValueError, KeyError, TypeError, AttributeError):
            self.reporting.bad_readings += 1
            return False
        self.reporting.recent.append(dict(reading))
        return True

    def reported_floor(self) -> int:
        """H1, R4: the floor V8 holds, the larger of the committed floor and the one a revocation raised."""
        raised = self.standing.trust.floors.get(self.standing.stream, 0) if self.standing.trust.readable and self.standing.stream else 0
        return max(self.standing.floor.seq, raised)

    # ------------------------------------------------------------------ H9, H15, H16: the controller statement
    def take_statement(self, data: bytes) -> bool:
        """H9, H16: take the epoch id and the freshness of a controller statement (`pep_fresh`). Returns whether the
        epoch id was taken."""
        return self.fresh_statements.take(data)

    def _stale(self) -> bool:
        """H16: freshness is on and the PEP's time passed the kept statement's `expires` plus SKEW."""
        return self.fresh_statements.stale()
