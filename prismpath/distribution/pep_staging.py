# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Crystal Warden Supply Chain Labs LLC
"""Staging for the PEP: verifying an offered envelope, the widening and bound checks, and applying a staged envelope
of every kind to the durable state."""
from __future__ import annotations

import contextlib
import os
from dataclasses import replace
from typing import Dict, Iterable, Optional, Tuple

from prismpath.distribution import install, kinds, state_record, widening
from prismpath.distribution.adapters import LARGER, NOT_LARGER
from prismpath.distribution import envelope as env
from prismpath.distribution import floor as floors
from prismpath.distribution.trust import TrustStore
from prismpath.distribution.verify import SKEW, verify
from prismpath.distribution.pep_release import (
    STAGED_RELEASE_FORMAT,
    save_trust,
    stands,
    Held,
    Release,
    change_subject_of,
)
from prismpath.distribution.pep_service import PepInputs, PepServices


class Staging:
    """Staging and applying releases and install statements."""

    def __init__(self, inputs: PepInputs, services: "PepServices"):
        self.services = services
        self.adapter = inputs.adapter
        self.audit = inputs.audit
        self.clock = inputs.clock
        self.freshness = inputs.freshness
        self.has_clock = inputs.has_clock
        self.installed = inputs.installed
        self.instance_key = inputs.instance_key
        self.receipt_writer = inputs.receipt_writer
        self.reconciliation = inputs.reconciliation
        self.releases = inputs.releases
        self.reporting = inputs.reporting
        self.standing = inputs.standing
        self.store = inputs.store
        self.target = inputs.target

    def needs(self, blob_sha256s: Iterable[str]) -> Tuple[str, ...]:
        """X5, B5: which of the offered blobs this PEP does not hold. An offer is a hint and changes nothing."""
        return tuple(name for name in blob_sha256s if self.store.get(name) is None)

    def refuse(self, cause: str, subject: Optional[str] = None, **details) -> bytes:
        self.audit.append("distribution", "refused", {**details, "cause": cause, "result": "refused",
                                                      **({"subject": subject} if subject else {})})
        return self.services.write_record("refused", cause, subject)

    def refuse_fetched(self, cause: str, name: str) -> bytes:
        """B4, B9: the binding refused the blob `name` before anything was staged, for a hash that is not the
        one asked for or more bytes than were promised. The refusal is the PEP's own, in its audit log and its
        records, and nothing else changes."""
        self.services.check_active()
        return self.refuse(cause, blob=name)

    def blob(self, name: str) -> Optional[bytes]:
        """X5: a blob the PEP already holds under its SHA-256, so a renewal fetches no body it has."""
        return self.store.get(name)

    def stage(self, sealed: bytes, body: bytes) -> bytes:
        """Verify one sealed envelope and its body and hold it (G1). Returns the stage-ack state record. A
        reconciling PEP stages as in any other state, and the widening rule compares with the held release (C8)."""
        self.services.check_active()
        if not self.standing.provisioned:
            return self.refuse("dist:unknown-key")                 # P1, P2 step 4
        if self.standing.locked and self.standing.stream is None:
            return self.refuse("dist:floor-lost")
        return self.stage_statement(sealed, body, message=True)

    def stage_statement(self, sealed: bytes, body: bytes, *, message: bool) -> bytes:
        """`stage` once the PEP is provisioned. `message` false is a statement brought by provisioning (IS4, IS13)."""
        verdict = verify(sealed, body, trust=self.standing.trust, pep=self.services.view(message), now=int(self.clock()))
        envelope = verdict.envelope
        envelope_id = envelope.envelope_id if envelope is not None else None
        answer = envelope is not None and envelope.artifact == kinds.ANSWER
        installing = envelope is not None and envelope.artifact in kinds.INSTALL_ARTIFACTS
        subject = envelope.artifact if installing or answer else None
        if subject == install.CHANGE:
            subject = change_subject_of(bytes(body))                  # H10: the set an install change statement carries
        if self.installed.record_lost and (envelope is None or envelope.artifact not in kinds.ON_TRUST_STREAM):
            return self.refuse(install.INSTALL_LOST, envelope_id=envelope_id, subject=subject)   # IS10
        if self.standing.locked and not (installing or answer):
            return self.refuse("dist:floor-lost")                   # Q5: a locked PEP still takes install statements
        if (self.installed.ceiling_lost and envelope is not None and envelope.artifact not in kinds.ON_TRUST_STREAM
                and envelope.artifact not in (install.CEILING, install.TRUST, kinds.ANSWER)):
            return self.refuse(install.INSTALL_LOST, envelope_id=envelope_id, subject=subject)   # IS10: frozen
        if (self.installed.floor_lost and envelope is not None and envelope.artifact not in kinds.ON_TRUST_STREAM
                and envelope.artifact not in (install.FLOOR, install.CEILING, install.TRUST, kinds.ANSWER)):
            return self.refuse(install.INSTALL_LOST, envelope_id=envelope_id, subject=subject)   # IS10: frozen
        if verdict.time_floor is not None and self.standing.trust.readable and verdict.time_floor > self.standing.trust.time_floor:
            self.standing.trust = save_trust(self.store, replace(self.standing.trust, time_floor=verdict.time_floor))      # V13, T1
        if not verdict.ok:
            if verdict.cause == install.ABOVE_CEILING and envelope is not None:
                artifact_key = envelope.meta.get("as", envelope.artifact) if installing else envelope.artifact
                self.services.audit_ceiling_triggered(
                    trigger="refusal",
                    stopped={"artifact": envelope.artifact, "seq": envelope.seq, "release": envelope.release,
                             "envelope_id": envelope_id, "policy_sha256": envelope.policy_sha256},
                    ceiling=self.installed.ceiling,
                    bodies={artifact_key: bytes(body)},
                    whole=not installing or envelope.artifact != install.FLOOR)
            return self.refuse(verdict.cause, envelope_id=envelope_id, subject=subject)
        if verdict.unchanged:
            if installing and envelope.artifact in self.installed.owed:
                return self.report_owed(envelope.artifact)          # SI8: the resend makes the owed event
            return self.services.write_record("beat")                               # Q3, R1, IS6: changes nothing, reports its state
        if installing and subject == install.FALLBACK and not self.ceiling_bound():
            return self.refuse(install.BOUNDS_MISSING, envelope_id=envelope_id, subject=subject)  # IS3: no ceiling
        if installing:
            return self._stage_install(envelope, bytes(sealed), bytes(body))
        if answer:
            return self._apply_answer(envelope, bytes(sealed), bytes(body))
        if envelope.artifact == "trust.revocation":
            return self._apply_revocation(envelope, body)
        if envelope.artifact == "trust.rotation":
            return self._apply_rotation(envelope, body)
        if envelope.artifact == "trust.controller":
            return self._apply_controller(envelope, body)
        bounds = self.bounds_refusal()
        if bounds is not None:
            return self.refuse(bounds, envelope_id=envelope_id)    # IS3: no release until both bounds are held
        staged = self.releases.staged
        if staged is not None and staged.stream == envelope.stream and envelope.seq < staged.seq:
            return self.refuse("dist:seq-replay", envelope_id=envelope_id)   # G2
        if envelope.artifact in kinds.STATEMENTS and staged is not None and staged.stream == envelope.stream \
                and staged.seq == envelope.seq and (kinds.STATEMENTS - {envelope.artifact}) & set(staged.bodies):
            return self.refuse(kinds.BAD_FORMAT, envelope_id=envelope_id)      # W11: one statement a release
        if envelope.artifact == "trust.change" and not widening.changes(bytes(body), self.releases.active and
                                                                        self.releases.active.policy_sha256):
            return self.refuse(widening.UNSIGNED, envelope_id=envelope_id)    # W11: a first install widens
        if envelope.artifact not in kinds.STATEMENTS:
            same = staged is not None and staged.stream == envelope.stream and staged.seq == envelope.seq
            cause = self.widening(envelope.widens, envelope.replaces,
                                   {envelope.artifact: bytes(body)}, staged.bodies if same else {}, whole=False)
            if cause is not None:
                return self.refuse(cause, envelope_id=envelope_id)           # V12
        if staged is None or staged.seq != envelope.seq:
            staged = Release(envelope.stream, envelope.seq, envelope.policy_sha256, envelope.release,
                             envelope.replaces, envelope.widens)
        else:
            staged = staged.copy()                # changed in memory only once staged.json is written
        names = Held(envelope_id, self.store.put(bytes(sealed)), self.store.put(bytes(body)))
        staged.held[envelope.artifact] = names
        staged.envelopes[envelope.artifact], staged.bodies[envelope.artifact] = envelope, bytes(body)
        staged.paths[envelope.artifact] = self.store.blob_path(names.body)
        self.store.write("staged.json", STAGED_RELEASE_FORMAT, {"release": staged.document()})
        self.releases.staged = staged
        self.keep_blobs()                                           # a replaced release's blobs go (G2), not C11's
        self.audit.append("distribution", "staged", {"envelope_id": envelope_id, "artifact": envelope.artifact,
                                                     "seq": envelope.seq, "release": envelope.release,
                                                     "result": "staged"})
        return self.services.write_record("staged")

    def ceiling_bound(self) -> bool:
        """IS3: the PEP holds a ceiling, or knows the one it held is lost (IS10). Until then a fallback set is refused,
        a fallback policy it holds does not decide and an action floor it holds allows nothing."""
        return self.installed.ceiling_bound

    def bounds_missing(self) -> Optional[str]:
        """IS3: the cause every release is refused with while the PEP lacks a bound it needs, None when it holds them.
        What a setup command warns about after a provisioning."""
        return self.bounds_refusal()

    def bounds_refusal(self) -> Optional[str]:
        """IS3, IS10: the refusal of every release, at staging, at commit and at a rollback, while the PEP does not hold
        both an action floor and a ceiling. A lost record, ceiling or floor freezes it (`dist:install-lost`), and one
        that never held both refuses with `dist:bounds-missing`. A PEP whose layout labels no command field takes no
        action floor (AF9), so it needs only a ceiling. None when it holds what it needs."""
        installed = self.installed
        if installed.record_lost or installed.ceiling_lost or installed.floor_lost:
            return install.INSTALL_LOST
        floor = install.takes_floor(self.adapter.kind, self.adapter.floor_layout)
        if installed.record is None or installed.ceiling is None or (floor and installed.held(install.FLOOR) is None):
            return install.BOUNDS_MISSING
        return None

    def widening(self, widens: bool, replaces: str, artifacts: Dict[str, bytes], staged: Dict[str, bytes], *,
                  whole: bool) -> Optional[str]:
        """V12 against the active release. `artifacts` are the bodies being judged and `staged` what is already
        staged of the same release, where its widening statement is. A PEP that can decide compares one artifact
        at staging and, at commit (`whole`), the whole release, which also sees an artifact the release drops."""
        active = self.releases.active
        answer = None
        if not self.target.decides and active is not None:              # W2: the comparisons it can make (W6)
            for name in sorted(self.target.compares & set(artifacts)):
                if name in active.bodies and widening.compare_artifact(name, active.bodies[name],
                                                                       artifacts[name]) != NOT_LARGER:
                    answer = LARGER
        if self.target.decides:
            if whole:
                answer = widening.compare_release(None if active is None else active.bodies, artifacts)
            elif active is None:
                answer = LARGER
            else:
                ((name, body),) = artifacts.items()
                answer = widening.compare_artifact(name, active.bodies.get(name), body)
        return widening.check(self.target, widens=widens, replaces=replaces,
                              active_policy=active.policy_sha256 if active else None, answer=answer,
                              statement=staged.get("trust.widening"), change=staged.get("trust.change"))

    def _stage_install(self, envelope, sealed: bytes, body: bytes) -> bytes:
        """IS4: an `install.trust` is applied as soon as it verifies (IS11). A statement of a set is staged durably, as
        G1 stages an envelope, with event `staged`, a set at a higher `seq` replacing the staged one of its kind, and
        the set is applied when it is whole."""
        kind = envelope.artifact
        if kind == install.TRUST:
            return self._apply_install_trust(envelope, body)
        if kind == install.CHANGE:
            return self._stage_install_change(envelope, sealed, body)
        named = envelope.meta["as"]
        staged = self.installed.staged.get(kind)
        if staged is None or staged.seq != envelope.seq:
            staged = install.Staged(kind, envelope.seq, envelope.policy_sha256, envelope.release, envelope.replaces,
                                    envelope.widens)
        else:
            staged = install.copy_staged(staged)  # changed in memory only once staged.json is written
        names = self.installed.put(sealed, body, both=False)
        staged.statements[named] = (envelope.envelope_id, *names)
        staged.envelopes[named], staged.bodies[named] = envelope, bytes(body)
        self.installed.save_staged({**self.installed.staged, kind: staged})
        self.audit.append("distribution", "staged", {"envelope_id": envelope.envelope_id, "artifact": kind,
                                                     "as": named, "seq": envelope.seq, "release": envelope.release,
                                                     "result": "staged"})
        ack = self.services.write_record("staged", subject=kind)
        if not staged.whole(self.adapter.kind):
            return ack
        if staged.pair() is None:
            return self._apply_set(staged)
        # IS16: a set of a bound pair waits for its partner, whole and naming it back, and goes only with it
        partner = self.installed.staged.get(install.CEILING if kind == install.FLOOR else install.FLOOR)
        if (partner is None or not partner.whole(self.adapter.kind) or staged.pair() != (partner.seq, partner.release)
                or partner.pair() != (staged.seq, staged.release)):
            return ack
        return self._apply_pair(*((staged, partner) if kind == install.CEILING else (partner, staged)))

    def _stage_install_change(self, envelope, sealed: bytes, body: bytes) -> bytes:
        """IS15: an install change statement is staged before the set it carries, durably and with event `staged`
        whose subject is that set's kind. One staged on a PEP that holds no set of the kind, or whose `from` is not
        the held set's policy hash, is `dist:widening-unsigned`, and at apply the rule is held again."""
        kind = kinds.read_install_change(body)["set"]
        held = self.installed.held(kind)
        if not install.changes_set(body, kind, held.policy_sha256 if held is not None else None):
            return self.refuse(install.UNSIGNED, envelope_id=envelope.envelope_id, subject=kind)
        staged = self.installed.staged.get(kind)
        if staged is None or staged.seq != envelope.seq:
            staged = install.Staged(kind, envelope.seq, envelope.policy_sha256, envelope.release, envelope.replaces,
                                    envelope.widens)
        else:
            staged = install.copy_staged(staged)  # changed in memory only once staged.json is written
        staged.change, staged.change_body = (envelope.envelope_id, *self.installed.put(sealed, body, both=False)), body
        self.installed.save_staged({**self.installed.staged, kind: staged})
        self.audit.append("distribution", "staged", {"envelope_id": envelope.envelope_id, "artifact": install.CHANGE,
                                                     "set": kind, "seq": envelope.seq, "release": envelope.release,
                                                     "result": "staged"})
        return self.services.write_record("staged", subject=kind)

    def _drop_install_staged(self, kind: str) -> None:
        self.installed.save_staged({one: staged for one, staged in self.installed.staged.items() if one != kind})

    def _apply_set(self, staged: "install.Staged") -> bytes:
        """IS4, IS6, IS12, CL3: apply a whole set. It is held to its `seq` again, to the kind's own checks over the whole
        set, to the ceiling the PEP holds now (an action floor and a fallback policy inside it, and a ceiling the held
        ones are inside), and to the widening rule of IS12. The record and both copies of every statement are durable
        before the event, `install-widened` for a set that stands out and `install-applied` otherwise. A ceiling the
        active release is above lapses it (CL3), and a fallback policy that now decides is run (FB8)."""
        kind, target = staged.kind, self.adapter.kind
        record = self.installed.record
        refuse = lambda cause: (self._drop_install_staged(kind), self.refuse(cause, subject=kind, seq=staged.seq))[1]  # noqa: E731
        cause, stands_out = self.set_refusal(staged, record, ceiling_lost=self.installed.ceiling_lost)
        if cause is not None:
            if cause == install.ABOVE_CEILING:
                ceiling_ref = staged.held() if kind == install.CEILING else self.held_in(record, install.CEILING)
                bodies_checked = (
                    {name: body for name, body in staged.bodies.items() if name != kinds.NONE}
                    if kind != install.CEILING else self.services.above_new_ceiling_bodies(staged.held(), record))
                self.services.audit_ceiling_triggered(
                    trigger="refusal",
                    stopped={"artifact": kind, "seq": staged.seq, "release": staged.release,
                             "policy_sha256": staged.policy_sha256},
                    ceiling=ceiling_ref,
                    bodies=bodies_checked,
                    whole=kind != install.FLOOR)
            return refuse(cause)
        bodies = {name: body for name, body in staged.bodies.items() if name != kinds.NONE}
        new = staged.held()
        floor_before = self.held_in(record, install.FLOOR)
        floor_before = floor_before.set_id if floor_before is not None else ""
        # CL3: a ceiling that narrows below the active release is no widening; the release lapses and says so itself
        lapses = (kind == install.CEILING and self.releases.active is not None and bodies
                  and not install.inside(target, new, self.releases.active.bodies))
        before, bound_before = self.services.fallback_decides(), self.ceiling_bound()
        self.installed.mark(install=True, **({"ceiling": True} if kind == install.CEILING and bodies else {}))
        self._keep_both(staged, new)
        sets, seqs = dict(record.sets), dict(record.seqs)
        sets[kind], seqs[kind] = new, staged.seq
        event = "install-widened" if stands_out else "install-applied"
        self.installed.save(replace(record, sets=sets, seqs=seqs), owed={kind: event})   # SI8: owed until it is made
        if kind == install.CEILING:
            self.installed.ceiling_lost = False                      # IS10: the record that holds the ceiling is written
        self.installed.save_staged({one: held for one, held in self.installed.staged.items() if one != kind})
        if kind == install.FLOOR and bodies:
            floors.Book.begin(self.services.book_paths())        # SI11: a book no copy of which reads later was lost
            self.adapter.pin_floor(new)
        detail = {"artifact": kind, "seq": staged.seq, "set_id": new.set_id,
                  "envelopes": self.installed.statement_ids(), "result": event}
        if staged.change is not None and not stands_out:
            detail["change"] = staged.change[0]                      # IS15: the statement the set was taken on
        self.audit.append("distribution", event, detail)
        owed = (event, install.WIDENED if stands_out else None, kind)
        if lapses:
            applied = self.services.write_record(*owed)
            self.installed.settle(kind)
            self.services.lapse(install.ABOVE_CEILING)                        # CL3, as under R5
            return applied
        made = self._apply_runtime(kind, owed, before, floor_before, bound_before=bound_before)
        self.installed.settle(kind)                                  # SI8: the event is made
        return made

    def _keep_both(self, staged: "install.Staged", new: "install.HeldSet") -> None:
        """IS10: both copies of every statement of a set about to be applied, before the record names it."""
        for name, (_envelope_id, sealed_name, _body_name) in new.statements.items():
            sealed = install._get(os.path.join(self.installed.dir, "blobs"), sealed_name)
            self.installed.put(sealed, staged.bodies[name], both=True)

    def _apply_pair(self, ceiling: "install.Staged", floor: "install.Staged") -> bytes:
        """IS16: apply a bound pair as one unit or not at all. Each set is held to IS6, IS10 and IS12 as if it came
        alone, the ceiling to the held fallback policy and the floor to the pair's ceiling (CL3, CL4). When either is
        refused both are dropped, each with its record. One write of the install record names both, with both events
        owed (SI4, SI8), so no cut leaves a floor outside its ceiling. The ceiling's event comes first, then the
        floor's, and a release the new ceiling is above lapses (CL3)."""
        target, record = self.adapter.kind, self.installed.record
        cause, ceiling_out = self.set_refusal(ceiling, record, ceiling_lost=self.installed.ceiling_lost, paired=True)
        new_ceiling = ceiling.held()
        floor_out = False
        if cause is None and "policy.core" in floor.bodies:
            cause = install.out_of_scope(target, install.FLOOR, floor.bodies["policy.core"], new_ceiling)   # CL4
        if cause is None:
            under = replace(record, sets={**record.sets, install.CEILING: new_ceiling})
            cause, floor_out = self.set_refusal(floor, under, ceiling_lost=False)
        if cause is not None:
            if cause == install.ABOVE_CEILING:
                self.services.audit_ceiling_triggered(
                    trigger="refusal",
                    stopped={"artifact": install.FLOOR, "seq": floor.seq, "release": floor.release,
                             "ceiling_seq": ceiling.seq, "ceiling_release": ceiling.release},
                    ceiling=new_ceiling,
                    bodies={name: body for name, body in floor.bodies.items() if name != kinds.NONE},
                    whole=False)
            self._drop_install_staged(install.CEILING)
            self._drop_install_staged(install.FLOOR)
            for one in (ceiling, floor):
                made = self.refuse(cause, subject=one.kind, seq=one.seq)
            return made
        new_floor = floor.held()
        floor_before = self.held_in(record, install.FLOOR)
        floor_before = floor_before.set_id if floor_before is not None else ""
        lapses = self.releases.active is not None and not install.inside(target, new_ceiling, self.releases.active.bodies)
        before, bound_before = self.services.fallback_decides(), self.ceiling_bound()
        self.installed.mark(install=True, ceiling=True)
        for staged, new in ((ceiling, new_ceiling), (floor, new_floor)):
            self._keep_both(staged, new)
        events = {install.CEILING: "install-widened" if ceiling_out else "install-applied",
                  install.FLOOR: "install-widened" if floor_out else "install-applied"}
        sets = {**record.sets, install.CEILING: new_ceiling, install.FLOOR: new_floor}
        seqs = {**record.seqs, install.CEILING: ceiling.seq, install.FLOOR: floor.seq}
        self.installed.save(replace(record, sets=sets, seqs=seqs), owed=events)   # SI4, SI8: one write names both
        self.installed.ceiling_lost = False
        self.installed.save_staged({one: held for one, held in self.installed.staged.items()
                                    if one not in (install.CEILING, install.FLOOR)})
        floors.Book.begin(self.services.book_paths())                        # SI11: as for a floor applied alone
        self.adapter.pin_floor(new_floor)
        for kind, staged, new in ((install.CEILING, ceiling, new_ceiling), (install.FLOOR, floor, new_floor)):
            detail = {"artifact": kind, "seq": staged.seq, "set_id": new.set_id,
                      "envelopes": self.installed.statement_ids(), "pair": True, "result": events[kind]}
            if kind == install.FLOOR and staged.change is not None and events[kind] != "install-widened":
                detail["change"] = staged.change[0]                  # IS15: the statement the set was taken on
            self.audit.append("distribution", events[kind], detail)
        owed = {kind: (events[kind], install.WIDENED if events[kind] == "install-widened" else None, kind)
                for kind in events}
        self.services.write_record(*owed[install.CEILING])
        self.installed.settle(install.CEILING)
        if lapses:
            applied = self.services.write_record(*owed[install.FLOOR])
            self.installed.settle(install.FLOOR)
            self.services.lapse(install.ABOVE_CEILING)                        # CL3, as under R5
            return applied
        made = self._apply_runtime(install.FLOOR, owed[install.FLOOR], before, floor_before, bound_before=bound_before)
        self.installed.settle(install.FLOOR)
        return made

    def report_owed(self, kind: str) -> bytes:
        """SI8: make the event owed for the set of `kind` in force, then clear it in the witness."""
        event = self.installed.owed[kind]
        made = self.services.write_record(event, install.WIDENED if event == "install-widened" else None, kind)
        self.installed.settle(kind)
        return made

    def _apply_runtime(self, kind: str, owed: Tuple[str, Optional[str], str], before: bool, floor_before: str, *,
                       bound_before: bool = True) -> bytes:
        """FB8, C6: the runtime step after an install set is applied, which makes the set's record. The first ceiling,
        `bound_before` false, lets a held action floor allow (IS3), so it runs the runtime step where the runtime holds
        the floor (`xdp`)."""
        floor_in_runtime = self.adapter.floor_in_runtime
        bound_now = (not bound_before and floor_in_runtime and self.ceiling_bound()
                     and self.services.floor_set() is not None)
        # FB8, C6: a set the runtime runs, a fallback policy, or an action floor where the runtime holds it (`xdp`)
        in_runtime = kind == install.FALLBACK or (kind == install.FLOOR and floor_in_runtime) or bound_now
        if in_runtime and self.reconciliation.reconciling is not None:
            state = self.reconciliation.reconciling
            if state["withdrawn"]:                                   # C8: the withdrawn runtime runs the new set
                try:
                    self.services.withdraw(self.services.withdraw_cause())
                except Exception:  # noqa: BLE001 - not withdrawn after all; the next tick tries again (C9)
                    state["withdrawn"] = False
            if kind == install.FLOOR and not state["withdrawn"] and state["running_floor"] is None:
                state["running_floor"] = floor_before                # C10, H14: the runtime may hold the floor before
            return self.services.write_record(*owed)
        if kind == install.FALLBACK and (before or self.services.fallback_decides()):
            return self.services.runtime_step(owed, None)                    # FB8: the new fallback set decides at once
        if in_runtime and (kind == install.FLOOR or bound_now):
            return self.services.runtime_step(owed, self.releases.active, floor_before=floor_before)   # C6, AF1: the runtime loads it
        return self.services.write_record(*owed)

    @staticmethod
    def held_in(record: "install.Record", kind: str) -> Optional["install.HeldSet"]:
        held = record.sets[kind]
        return None if held is None or held.empty else held

    def set_refusal(self, staged: "install.Staged", record: "install.Record", *,
                     ceiling_lost: bool, paired: bool = False) -> Tuple[Optional[str], bool]:
        """IS4, IS6, IS12, CL3: what applying the whole set `staged` over `record` meets, (cause or None, whether it
        stands out). It is held to its `seq` again, to the kind's own checks over the whole set, to the ceiling
        `record` holds (an action floor and a fallback policy inside it, and a ceiling the held ones are inside), and
        to the widening rule of IS12, under which a ceiling after a lost one, `ceiling_lost`, is larger unless it is
        the lost one sent again (IS10). The ceiling of a bound pair, `paired`, is not held to the held floor, which
        its pair replaces (IS16)."""
        kind, target = staged.kind, self.adapter.kind
        if staged.seq <= record.seqs[kind]:
            return "dist:seq-replay", False
        bodies = {name: body for name, body in staged.bodies.items() if name != kinds.NONE}
        whole = {name: (staged.envelopes[name], body) for name, body in bodies.items()}
        for name in sorted(bodies):
            if name in kinds.INSTALL_AS:
                cause = self.adapter.check(name, bodies[name], whole)
                if cause is not None:
                    return cause, False
        new = staged.held()
        if kind != install.CEILING and bodies and not install.inside(target, self.held_in(record, install.CEILING),
                                                                     bodies, whole=kind != install.FLOOR):
            return install.ABOVE_CEILING, False                      # CL3, IS4: the ceiling held at apply
        if kind == install.CEILING and bodies:
            for other in ((install.FALLBACK,) if paired else (install.FLOOR, install.FALLBACK)):
                held = self.held_in(record, other)
                if held is not None and not install.inside(target, new, held.bodies, whole=other != install.FLOOR):
                    return install.ABOVE_CEILING, False              # CL3: the engineer narrows those first
        lost = kind == install.CEILING and ceiling_lost                      # IS10, IS12: a ceiling after a lost one
        return install.widens_ok(target, kind, record.sets[kind], staged.bodies, widens=staged.widens,
                                 replaces=staged.replaces, envelopes=staged.envelopes, change=staged.change_body,
                                 lost=lost, lost_set=self.installed.lost_ceiling if lost else None)

    def _apply_install_trust(self, envelope, body: bytes) -> bytes:
        """IS11: apply a verified `install.trust` at once, durably before its event. It widens when it adds a key of
        either role or lowers the threshold."""
        record = self.installed.record
        widened = envelope.widens or install.trust_widens(record, body)
        self.installed.mark(install=True)
        self.installed.save(record.apply_trust(envelope, body))
        event = "install-widened" if widened else "install-applied"
        self.audit.append("distribution", event, {"artifact": install.TRUST, "seq": envelope.seq,
                                                  "envelope_id": envelope.envelope_id, "result": event})
        return self.services.write_record(event, install.WIDENED if widened else None, install.TRUST)

    def _apply_answer(self, envelope, sealed: bytes, body: bytes) -> bytes:
        """OP2 to OP4: an answer that verified names this PEP's id and an open escalation the action floor made under
        the floor it still holds, `dist:answer-unbound` otherwise. An `allow` past the signed `answer_rate` is
        `dist:floor-rate` and the escalation stays open. Otherwise, with the count durable, the PEP keeps the sealed
        answer it verified beside its floor log, then writes the escalation as answered before it acts, and then the
        answer's receipt, with basis `operator`, the answer's envelope id, the receipt hash it answered and `kept`,
        goes into the floor log, which the PEP seals again so the seal covers the receipt and the kept answer. The
        PEP sends `answered` with subject 5. An `allow` lets the one request of that escalation through once,
        uncounted by AF8, and a `refuse` keeps it refused."""
        doc = kinds.read_answer(body)
        held = self.services.floor_set()
        book = self.services.book()
        now = self.services.time()
        own = state_record.pep_id(self.instance_key.public_raw).hex()
        bound = (doc["pep"] == own and held is not None and held.policy_sha256 == envelope.policy_sha256)
        open_one = book.find(doc["receipt"], held.policy_sha256, now) if bound else None
        if open_one is None:
            return self.refuse(floors.UNBOUND, subject=kinds.ANSWER, envelope_id=envelope.envelope_id)
        if doc["answer"] == floors.ALLOW:
            meta = next(iter(held.envelopes.values())).meta if held.envelopes else {}
            rate = meta.get("answer_rate")
            if rate is None or book.spend_answer(rate, now) is None:
                return self.refuse(floors.RATE, subject=kinds.ANSWER, envelope_id=envelope.envelope_id)   # OP4
        log = self._floor_log()
        with self._floor_log_lock():
            log.keep_answer(envelope.envelope_id, sealed, body)      # before any receipt names it
            book.answered(open_one)                                  # OP3: before the PEP acts on it
            data, digest = log.append({"basis": "operator", "outcome": doc["answer"], "answer": envelope.envelope_id,
                                       "answers": doc["receipt"], "policy_sha256": held.policy_sha256, "kept": True,
                                       "mark": self.services.receipt_mark(), **self.receipt_writer.place(None)}, floors.receipt)
            log.seal(self.instance_key, held.policy_sha256)
        self.reporting.operator_receipts.append({"decision": doc["answer"], "basis": "operator",
                                       "answer": envelope.envelope_id, "answers": doc["receipt"],
                                       "policy_sha256": held.policy_sha256, "receipt": data, "receipt_sha256": digest})
        self.audit.append("distribution", "answered", {"envelope_id": envelope.envelope_id, "answer": doc["answer"],
                                                      "receipt": doc["receipt"], "result": "answered"})
        return self.services.write_record("answered", None, kinds.ANSWER)

    def _floor_log(self):
        """SI11: the floor log beside the install record, the one a home's deciders write its floor receipts into."""
        from prismpath.ledgers.floor_log import FloorLog
        from prismpath.onion.home import FLOOR_RECEIPTS
        return FloorLog(os.path.join(self.installed.dir, FLOOR_RECEIPTS))

    @contextlib.contextmanager
    def _floor_log_lock(self):
        """The floor's lock, which a home's deciders hold around each line they append, so the PEP's line and seal never
        interleave with theirs. A system with no `fcntl` has no such deciders and takes no lock."""
        from prismpath.onion.home import FLOOR_LOCK
        try:
            import fcntl
        except ImportError:
            yield
            return
        os.makedirs(self.installed.dir, exist_ok=True)
        with open(os.path.join(self.installed.dir, FLOOR_LOCK), "a+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def _adopt(self, envelope, store: TrustStore) -> None:
        """Make the store a verified trust statement leaves durable before anything reports it (B2, R3)."""
        self.standing.trust = save_trust(self.store, store)
        self.audit.append("distribution", "trust-applied", {"envelope_id": envelope.envelope_id, "seq": envelope.seq,
                                                           "artifact": envelope.artifact, "result": "applied"})

    def _apply_revocation(self, envelope, body: bytes) -> bytes:
        """Apply a verified revocation at once, then drop the staged release and lapse the active one when the
        revocation removed the ground they stand on (R5). A held PEP lapses the same way, which ends the hold
        (X8). A reconciling PEP holds both its releases to the test (C10) and tries no runtime."""
        self._adopt(envelope, self.standing.trust.apply_revocation(envelope, body, self.standing.stream))
        self.drop_fallen_staged()
        self.services.check_active()
        return self.services.write_record("trust-applied")

    def _apply_rotation(self, envelope, body: bytes) -> bytes:
        """Apply a verified rotation at once (O3). A release active under a key it retires stays active until it
        expires or is replaced, and a staged one that no longer has a counting signature is dropped (S5)."""
        self._adopt(envelope, self.standing.trust.apply_rotation(envelope, body))
        self.drop_fallen_staged()
        self.services.check_active()
        return self.services.write_record("trust-applied")

    def _apply_controller(self, envelope, body: bytes) -> bytes:
        """Apply a verified `trust.controller` at once (K7). The epoch id starts again at 0 (H15), so the next
        statement under the new key sequence is taken whatever id it carries."""
        self._adopt(envelope, self.standing.trust.apply_controller(envelope, body))
        self.freshness.epoch = 0
        self.services.check_active()
        return self.services.write_record("trust-applied")

    def drop_fallen_staged(self) -> None:
        """R5: a staged release that no longer stands is dropped."""
        if self.releases.staged is not None and self.standing.trust.readable and not self._stands(self.releases.staged, active=False):
            self.drop_staged()

    def _stands(self, release: Release, *, active: bool = True) -> bool:
        """R5 for `release` under the store as it is now (`stands`)."""
        return stands(self.standing.trust, release, self.store.get, active=active)

    def drop_staged(self) -> None:
        self.store.remove("staged.json")          # the file first, so a removal that fails leaves the PEP as it was
        self.releases.staged = None
        self.keep_blobs()

    def keep_blobs(self) -> None:
        """The blobs of the active, the kept and the staged release stay, and those of the running release until
        the withdrawal works (C11). Every other blob goes."""
        held = [release for release in (self.releases.active, self.releases.previous, self.releases.staged, self.services.running()) if release is not None]
        self.store.keep_only(name for release in held for one in release.held.values() for name in (one.sealed, one.body))

    def still_valid(self, release: Release, *, early: bool) -> Optional[str]:
        """C3, RB2: time (T3 when `early`, T4) and revocation (V7) again for every envelope of `release`, and at a
        commit (`early`) a counting signature again (V3), since a rotation may have retired its key."""
        time = self.services.time()
        for artifact, envelope in release.envelopes.items():
            if early:
                sealed = self.store.get(release.held[artifact].sealed)
                envelope_bytes, entries = env.unseal(sealed) if sealed is not None else (b"", [])
                counted = self.standing.trust.counting(entries, env.signed_message(envelope_bytes), kinds.AUTHORITY)
                if not counted.ok:
                    return counted.cause
            if early and self.has_clock and envelope.not_before - time > SKEW:
                return "dist:not-yet-valid"
            if envelope.expires and time >= envelope.expires:
                return "dist:expired"
            if (envelope.envelope_id in self.standing.trust.revoked_envelopes
                    or envelope.policy_sha256 in self.standing.trust.revoked_policies):
                return "dist:revoked"
        return None
