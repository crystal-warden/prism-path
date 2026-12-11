# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Committing for the PEP: the commit and abort of a staged release, the reconcile try and its deadline, the tick and
the lapse."""
from __future__ import annotations

from typing import Optional, Tuple

from prismpath.distribution import install, kinds, reconcile
from prismpath.distribution import envelope as env
from prismpath.distribution import floor as floors
from prismpath.distribution.verify import Floor
from prismpath.distribution.pep_release import (
    HOLD,
    RECONCILING,
    FLOOR_LOST,
    EXPIRED,
    REVOKED,
    FLOOR_RECORD_FORMAT,
    ACTIVE_RECORD_FORMAT,
    PENDING_RECORD_FORMAT,
    standing,
    Release,
)
from prismpath.distribution.pep_service import PepInputs, PepServices


class Commit:
    """The commit, abort, rollback, lapse and runtime step half of the enforcement point. It reads and writes the groups it is given and asks the shared services for what the other parts do."""

    def __init__(self, inputs: PepInputs, services: "PepServices"):
        self.services = services
        self.adapter = inputs.adapter
        self.audit = inputs.audit
        self.expiry_response = inputs.expiry_response
        self.floor_unable = inputs.floor_unable
        self.installed = inputs.installed
        self.monotonic = inputs.monotonic
        self.reconciliation = inputs.reconciliation
        self.releases = inputs.releases
        self.reporting = inputs.reporting
        self.standing = inputs.standing
        self.store = inputs.store
        self.target = inputs.target

    def commit(self, stream: str, seq: int, policy_sha256: str, delay_ms: int = 0) -> bytes:
        """Make the staged release named by `stream`, `seq` and `policy_sha256` active (C1 to C5). With a delay
        it becomes active at the PEP's own monotonic time plus the delay and not before (B8), so a group flips
        together with no shared clock: the checks run now, and again when it falls due. A reconciling PEP answers
        `refused` with `dist:reconciling`, now and when a delay falls due, and keeps the staged release (C8)."""
        self.check_active()
        if not kinds.is_int(delay_ms, 0, 65535):
            raise ValueError("a commit delay is 0 to 65535 milliseconds")
        if delay_ms:
            cause = self._commit_refusal(stream, seq, policy_sha256)
            if cause is not None:
                return cause
            self.releases.due = (stream, seq, policy_sha256, self.monotonic() + delay_ms / 1000.0)
            return self.services.write_record("beat")
        return self._commit_now(stream, seq, policy_sha256)

    def _commit_refusal(self, stream: str, seq: int, policy_sha256: str) -> Optional[bytes]:
        """C1 to C3 without the flip: None when the named release may commit, else the refusal's record."""
        if self.standing.locked:
            return self.services.refuse("dist:floor-lost")
        if self.reconciliation.reconciling is not None:
            return self.services.refuse(RECONCILING, seq=seq)                 # C8: nothing changes
        bounds = self.services.bounds_refusal()
        if bounds is not None:
            return self.services.refuse(bounds, seq=seq)                       # IS3, IS10: a lost bound never fails open
        if not self.standing.trust.readable:
            return self.services.refuse("dist:unknown-key")                 # K1: decides nothing, commits nothing
        staged = self.releases.staged
        if staged is None or not staged.names(stream, seq, policy_sha256):
            return self.services.write_record("refused", "dist:not-staged")        # C1: nothing changes
        return None

    def _fall_due(self) -> None:
        """B8: a delayed commit whose time has come is made now, its checks run again."""
        if self.releases.due is None:
            return
        stream, seq, policy_sha256, when = self.releases.due
        if self.releases.staged is None or not self.releases.staged.names(stream, seq, policy_sha256):
            self.releases.due = None                                          # its release was dropped or replaced
        elif self.monotonic() >= when:
            self.releases.due = None
            self._commit_now(stream, seq, policy_sha256)

    def _commit_now(self, stream: str, seq: int, policy_sha256: str) -> bytes:
        cause = self._commit_refusal(stream, seq, policy_sha256)
        if cause is not None:
            return cause
        staged = self.releases.staged
        if not self.target.needs <= set(staged.held):
            return self.services.refuse("dist:incomplete", seq=seq)          # C2
        whole = {artifact: (staged.envelopes[artifact], staged.bodies[artifact]) for artifact in staged.held}
        for artifact in sorted(staged.held):
            cause = self.adapter.check(artifact, staged.bodies[artifact], whole)
            if cause is not None:
                return self.services.refuse(cause, seq=seq)
        if not self._whole(staged):
            return self.services.refuse("dist:incomplete", seq=seq)          # C2, E10: an artifact of the release is not staged
        cause = self.services.still_valid(staged, early=True)                 # C3
        if cause is None and not install.inside(self.adapter.kind, self.installed.ceiling, staged.bodies):
            cause = install.ABOVE_CEILING                             # CL2: the ceiling may have changed since staging
            self.services.audit_ceiling_triggered(
                trigger="refusal",
                stopped={"release": staged.release, "seq": staged.seq, "policy_sha256": staged.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=staged.bodies,
                whole=True)
        if cause is not None:
            self.services.drop_staged()
            return self.services.refuse(cause, seq=seq)
        cause = self.services.widening(staged.widens, staged.replaces, staged.bodies, staged.bodies, whole=True)
        if cause is not None:
            return self.services.refuse(cause, seq=seq)                       # V12 again, against what is active now
        return self.flip("commit", staged, previous=self.releases.active, floor=Floor(staged.seq, staged.envelope_ids))

    @staticmethod
    def _whole(staged: Release) -> bool:
        """C2, E10: the artifacts staged, trust kinds left out, are the whole release the authority signed. Their
        release id, computed again over what is staged, is the `release` every envelope carries, so a transport
        that withholds one artifact of a signed release, such as its `agent.zones`, cannot commit the rest."""
        pairs = [(artifact, envelope.body_sha256) for artifact, envelope in staged.envelopes.items()
                 if artifact not in kinds.TRUST_ARTIFACTS]
        return bool(pairs) and env.release_id(pairs) == staged.release

    def _intent(self, op: str, release: Optional[Release], cause: Optional[str], running: Optional[Release],
                withdrawn: bool) -> None:
        """C7: the intent record of a transition, with the release the runtime runs when it starts, in full."""
        self.store.write("pending.json", PENDING_RECORD_FORMAT, {
            "op": op, "release": release.document() if release else None, "cause": cause,
            "running": running.document() if running else None, "withdrawn": withdrawn})

    def flip(self, op: str, release: Release, *, previous: Optional[Release], floor: Floor) -> bytes:
        """C4, one step after another, each synced: intent, floor (a commit only), evidence, the artifacts
        (already blobs), the active record, the runtime step, the state record, the clean up."""
        running = self.releases.active                     # the runtime runs the held release, since the PEP is not reconciling
        self._intent(op, release, None, running, False)
        if op == "commit":
            self.installed.mark_stream(self.standing.stream)                 # L2: before the floor, so no provisioning reopens
            self.store.write("floor.json", FLOOR_RECORD_FORMAT, {"stream": self.standing.stream, "seq": floor.seq, "ids": sorted(floor.ids)})
            self.standing.floor = floor
        event = "committed" if op == "commit" else "rolled-back"
        self.audit.append("distribution", event, {"stream": release.stream, "seq": release.seq,
                                                  "release": release.release, "policy_sha256": release.policy_sha256,
                                                  "envelopes": sorted(release.envelope_ids), "result": event})
        self.store.write("active.json", ACTIVE_RECORD_FORMAT, {"release": release.document(),
                                                 "previous": previous.document() if previous else None})
        if op == "commit" and self.reconciliation.contained:
            self.store.remove("contained.json")
            self.reconciliation.contained = False
        self._end_ring(release)
        self.releases.active, self.releases.previous, self.standing.held, self.reconciliation.retry_runtime = release, previous, False, False
        if kinds.registered(self.adapter.kind).keeps_zones:          # FB9: kept with the install record
            zones = release.bodies.get("agent.zones")
            self.installed.keep_zones(kinds.read_zones(zones)["protected"] if zones is not None else [])
        if self.releases.staged is not None and self.releases.staged.seq <= release.seq:
            self.releases.staged = None
        return self.runtime_step((event, None), running)

    def runtime_step(self, owed: Tuple[str, Optional[str]], running: Optional[Release], *,
                      floor_before: Optional[str] = None) -> bytes:
        """The runtime step of a transition whose record is durable. When it works the state record goes, then the
        clean up. When it fails between two releases whose bodies are the same the PEP stays as it is and each tick
        tries again, and otherwise it is reconciling (C6, C10). A step that loads a new action floor, `floor_before`
        the set id of the one before, changes what the runtime decides with, so it is never such a switch."""
        try:
            self.services.step(owed[1])
        except Exception as error:  # noqa: BLE001 - any failure of the runtime is a failed runtime step (C6)
            if floor_before is not None or not self._same_bodies(running):   # a new floor is no renewal (C10)
                return self.enter(owed, running, error, floor_before=floor_before)
            self.audit.append("distribution", "runtime_failed", {"error": str(error),
                                                                 "result": "tried again at the next tick"})
            self.reconciliation.retry_runtime = True
        return self.settle(owed)

    def _same_bodies(self, running: Optional[Release]) -> bool:
        """C10: the held release and `running` have the same bodies, as a renewal's are (X5), so a switch between
        them changes nothing the runtime decides with. The trust kinds are not run, so they are left out."""
        held = self.releases.active
        if held is None or running is None:
            return False
        run = lambda release: {name: body for name, body in release.bodies.items()  # noqa: E731
                               if name not in kinds.TRUST_ARTIFACTS}
        return bool(run(held)) and run(held) == run(running)

    def settle(self, owed: Tuple[str, Optional[str]]) -> bytes:
        """The state record a transition owes, then the clean up, which takes the intent record (C12)."""
        record = self.services.write_record(*owed)
        self._cleanup()
        return record

    def _end_ring(self, release: Optional[Release]) -> None:
        """H5: the decisions in the ring were made under the active policy, and the next record's stream is built
        from the policy `release` makes active. When that is another policy or none, they are dropped, so no
        decision is reported under a policy that did not make it."""
        before = self.releases.active.bodies.get("policy.core") if self.releases.active is not None else None
        after = release.bodies.get("policy.core") if release is not None else None
        if before is None or before != after:
            self.reporting.recent.clear()
            self.adapter.readings()                               # and what the home's other deciders noted

    def _cleanup(self) -> None:
        if self.releases.staged is None:
            self.store.remove("staged.json")
        self.services.keep_blobs()
        self.store.remove("pending.json")
        self.clear_reconcile()

    def clear_reconcile(self) -> None:
        self.reconciliation.reconcile_since, self.reconciliation.reconcile_timed_out, self.reconciliation.reconcile_errors = reconcile.clear_state(self.store)

    def deadline_reached(self) -> bool:
        deadline_seconds, _defaulted = self.services.reconcile_deadline()
        return reconcile.is_deadline_reached(self.reconciliation.reconcile_since, self.reconciliation.reconcile_timed_out, self.services.time(), deadline_seconds)

    def withdraw_cause(self) -> str:
        return reconcile.withdraw_cause(self.services.reconcile_subject, floor_lost=FLOOR_LOST, reconciling_cause=RECONCILING)

    def enter(self, owed: Tuple[str, Optional[str]], running: Optional[Release], error: Exception, *,
               withdrawn: bool = False, floor_before: Optional[str] = None) -> bytes:
        return reconcile.enter_reconciling(
            self.services.reconcile_subject, owed, running, error, withdrawn=withdrawn, floor_before=floor_before,
            make_state=self.services.reconcile_state, withdraw_fn=self.services.withdraw, withdraw_cause_fn=self.withdraw_cause,
            note_withdrawn_fn=self._note_withdrawn, drain_unable=self.services.drain_adapter_unable,
            record_floor_unable=self.floor_unable.record, run_tests=self.run_tests, emit_record=self.services.write_record)

    def _note_withdrawn(self) -> None:
        reconcile.note_withdrawn(self.services.reconcile_subject, PENDING_RECORD_FORMAT)

    def _fell(self, release: Release) -> Optional[str]:
        """Why `release` falls, the test of R5, then expiry (X1, and H16's freshness), then the ceiling (CL3), else
        None. HOLD is for `mesh` and `cfs`, which never reconcile, so expiry always fells a release here (C10)."""
        if release.envelopes.keys() != release.held.keys():
            return None                           # a running release whose blobs do not read: still named (C11)
        cause = standing(self.standing.trust, release, self.store.get, self.services.time())
        cause = cause or (EXPIRED if self.services.stale() else None)
        return cause or (None if self._inside_ceiling(release) else install.ABOVE_CEILING)

    def _inside_ceiling(self, release: Release) -> bool:
        """CL3: `release` is inside the ceiling the PEP holds and reads. A lost ceiling bounds nothing here: the PEP
        keeps the release it has, which was inside it when it was committed (IS10)."""
        return install.inside(self.adapter.kind, self.installed.ceiling, release.bodies)

    def run_tests(self, *, never_ran: bool) -> None:
        """C10: hold the held release, and the running one while the withdrawal has not worked, to the tests. A
        held release that falls becomes a lapse with the cause it fell for, never installed. A PEP whose trust
        store does not read treats the held release as none and runs no test. No runtime is tried here."""
        state = self.reconciliation.reconciling
        if state is None or self.standing.locked or not self.standing.trust.readable:
            return
        running = self.services.running()
        if running is not None and state["running_fell"] is None:
            state["running_fell"] = self._fell(running)
        cause = self._fell(self.releases.active) if self.releases.active is not None else None
        if cause is not None:
            self._held_falls(cause, never_ran)

    def _held_falls(self, cause: str, never_ran: bool) -> None:
        """C10: a held release that falls was never run. Its transition becomes a lapse: the intent record is
        written again, the `lapsed` audit event, then an active record that names no release. The PEP owes `lapsed`
        with that cause and no longer the record of the commit or the rollback, and the floor stays (Q4)."""
        fell, state = self.releases.active, self.reconciliation.reconciling
        if cause == install.ABOVE_CEILING and fell is not None:
            self.services.audit_ceiling_triggered(
                trigger="lapse",
                stopped={"release": fell.release, "seq": fell.seq, "policy_sha256": fell.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=fell.bodies,
                whole=True)
        self._intent("lapse", None, cause, state["running"], state["withdrawn"])
        details = {"seq": fell.seq, "cause": cause, **({"ran": False} if never_ran else {}), "result": "lapsed"}
        self.audit.append("distribution", "lapsed", details)
        self.store.write("active.json", ACTIVE_RECORD_FORMAT, {"release": None,
                                                 "previous": self.releases.previous.document() if self.releases.previous else None})
        self._end_ring(None)
        self.releases.active, self.standing.held = None, False
        state["owed"], state["cause"] = self.services.lapse_event(), cause
        self.services.keep_blobs()

    def _speak_reset_failed(self) -> Optional[bytes]:
        first_rule, purpose = reconcile.first_floor_rule(self.adapter.kind, self.services.floor_set())
        before = len(self.reporting.outbox)
        self.floor_unable.record(first_rule, floors.UNABLE_RUNTIME_MISMATCH, purpose,
                                  emit_record=True, force_record=True)
        return self.reporting.outbox[-1] if len(self.reporting.outbox) > before else None

    def handle_reconcile_timeout(self) -> Optional[bytes]:
        fallback_set = self.installed.fallback if self.services.fallback_may_decide() else None
        fallback_release = self.installed.release_of(fallback_set) if fallback_set is not None else None
        return reconcile.handle_timeout(
            self.services.reconcile_subject, lapse_event=self.services.lapse_event(), pending_format=PENDING_RECORD_FORMAT, held_falls=self._held_falls,
            fallback_release=fallback_release, emit_reset_failed=self._speak_reset_failed,
            emit_record=self.services.write_record, cleanup=self._cleanup)

    def try_runtime(self) -> Optional[bytes]:
        return reconcile.try_reconcile(
            self.services.reconcile_subject, deadline_reached_fn=self.deadline_reached, handle_timeout_fn=self.handle_reconcile_timeout,
            run_tests=self.run_tests, withdraw_fn=self.services.withdraw, withdraw_cause_fn=self.withdraw_cause,
            note_withdrawn_fn=self._note_withdrawn, leave_fn=self._leave)

    def _end_if_switched(self) -> Optional[bytes]:
        state = self.reconciliation.reconciling
        if state is not None and state["withdrawn"] and not self.standing.locked and self.releases.active is None and not self.reconciliation.reconcile_timed_out:
            return self._leave()
        return None

    def _leave(self) -> bytes:
        return reconcile.leave_reconciling(self.services.reconcile_subject, emit_record=self.services.write_record, cleanup=self._cleanup)

    def abort(self, stream: str, seq: int, policy_sha256: str) -> bytes:
        """Drop the staged release when the abort names it, and change nothing otherwise (A1)."""
        self.check_active()
        if self.releases.staged is None or not self.releases.staged.names(stream, seq, policy_sha256):
            return self.services.write_record("beat")
        self.services.drop_staged()
        self.audit.append("distribution", "aborted", {"stream": stream, "seq": seq, "result": "aborted"})
        return self.services.write_record("aborted")

    def tick(self) -> Optional[bytes]:
        """X1: check the active release's expiry, at least once a minute. It lapses to `no-policy`, or under
        HOLD is held (X7). Returns the state record of a transition, None when nothing changed. A tick is one of
        the two calls that try the runtime again (C9), and the one that tries again the failed runtime step of a
        renewal (C10)."""
        self._fall_due()
        self.services.drain_adapter_unable()
        self.services.expire_escalations()
        if self.reconciliation.reconciling is not None:
            return self.try_runtime()
        record = self.check_active()
        if self.reconciliation.retry_runtime and self.reconciliation.reconciling is None:
            try:
                if self.releases.active is not None:
                    self.adapter.activate(self.releases.active)
                self.reconciliation.retry_runtime = False
            except Exception:  # noqa: BLE001 - still the same bodies; the next tick tries again
                pass
        return record

    def check_active(self) -> Optional[bytes]:
        self._fall_due()
        self.services.drain_adapter_unable()
        self.services.expire_escalations()
        return self.check_ground()

    def check_ground(self) -> Optional[bytes]:
        """What every entry point and the periodic tick run first: an active release that no longer stands lapses
        with `dist:revoked` (R5), one above the held ceiling with `dist:above-ceiling` (CL3), and an expired one, or one whose freshness ran out (H16), lapses or is held (X1,
        X7). A reconciling PEP runs the tests of C10 instead, which try no runtime. A staged release is held to the
        same test when a revocation is applied and at a restart, and again at its commit (C3)."""
        if self.reconciliation.reconciling is not None:
            self.run_tests(never_ran=True)
            return self._end_if_switched()
        if self.standing.locked or not self.standing.trust.readable:
            return None
        if self.releases.active is None:
            return None
        cause = standing(self.standing.trust, self.releases.active, self.store.get, self.services.time())
        if cause == REVOKED:
            return self.lapse(cause)
        if not self._inside_ceiling(self.releases.active):
            return self.lapse(install.ABOVE_CEILING)                 # CL3: also when a restart came between the two
        if cause != EXPIRED and not self.services.stale():
            return None
        if self.expiry_response == HOLD:
            if self.standing.held:
                return None
            self.standing.held = True
            self.audit.append("distribution", "held", {"seq": self.releases.active.seq, "cause": "dist:held", "result": "held"})
            return self.services.write_record("held", "dist:held")
        return self.lapse(EXPIRED)

    def lapse(self, cause: str) -> bytes:
        """X1, R5: go to `no-policy` with `cause`, durably in the order of C7, and make the runtime run nothing. A
        reconciling PEP lapses its held release as C10 does one that fell."""
        if self.reconciliation.reconciling is not None:
            if not self.standing.locked and self.releases.active is not None:
                self._held_falls(cause, True)
            switched = self._end_if_switched()
            return switched if switched is not None else self.services.write_record("beat")
        running = self.releases.active
        if cause == install.ABOVE_CEILING and running is not None:
            self.services.audit_ceiling_triggered(
                trigger="lapse",
                stopped={"release": running.release, "seq": running.seq, "policy_sha256": running.policy_sha256},
                ceiling=self.installed.ceiling,
                bodies=running.bodies,
                whole=True)
        self._intent("lapse", None, cause, running, False)
        self.audit.append("distribution", "lapsed", {"seq": running.seq if running else None, "cause": cause,
                                                     "result": "lapsed"})
        self.store.write("active.json", ACTIVE_RECORD_FORMAT, {"release": None,
                                                 "previous": self.releases.previous.document() if self.releases.previous else None})
        self._end_ring(None)
        self.releases.active, self.standing.held, self.reconciliation.retry_runtime = None, False, False
        return self.runtime_step((self.services.lapse_event(), cause), running)
